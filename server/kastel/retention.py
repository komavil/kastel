"""Rétention : un point est gardé s'il fait partie des N derniers OU s'il a moins de D jours OU s'il est le plus récent
de l'un des M derniers mois ou des A dernières années (rétention mensuelle et annuelle des niveaux de reprise, 0.6.2) ;
le dernier point vérifié est toujours gardé (il porte le RPO prouvé). Les points retirés sont oubliés dans le dépôt
(forget) ; les blocs qui ne sont plus référencés sont libérés par le nettoyage du dépôt (gc), lancé ensuite."""
from __future__ import annotations

import json
import time

from . import db, engine, jobs, repos


def periodiques(points: list[dict], keep_monthly: int, keep_yearly: int) -> set[str]:
    """Points gardés par la rétention mensuelle et annuelle (heure locale) : le plus récent point de chacun des M
    derniers mois et des A dernières années qui ont un point. points triés du plus récent au plus ancien."""
    garde: set[str] = set()
    for n, cle in ((keep_monthly, lambda t: (t.tm_year, t.tm_mon)), (keep_yearly, lambda t: t.tm_year)):
        vus: list = []
        for p in points:
            if len(vus) >= n:
                break
            k = cle(time.localtime(p['created']))
            if k not in vus:
                vus.append(k)
                garde.add(p['id'])
    return garde


def to_forget(points: list[dict], keep_n: int, keep_days: int, now: int | None = None, keep_monthly: int = 0,
              keep_yearly: int = 0) -> list[dict]:
    """points triés du plus récent au plus ancien."""
    now = int(now if now is not None else time.time())
    last_verified = next((p['id'] for p in points if p['verified'] == 'vérifié'), None)
    gfs = periodiques(points, keep_monthly, keep_yearly)
    out = []
    for i, p in enumerate(points):
        if i < max(1, keep_n) or now - p['created'] < keep_days * 86400 or p['id'] == last_verified or p['id'] in gfs:
            continue
        if p['verified'] == 'test en cours':
            continue
        out.append(p)
    return out


def apply_vm(vm_uuid: str, sla: dict, ctx=None) -> list[str]:
    pts = db.q('SELECT * FROM point WHERE vm_uuid=? AND repository_id=? AND forgotten IS NULL ORDER BY created DESC',
               (vm_uuid, sla['repository_id']))
    rc = json.loads(sla.get('recovery') or '{}')
    gone = to_forget(pts, sla['retention_points'], sla['retention_days'], keep_monthly=int(rc.get('keep_monthly') or 0),
                     keep_yearly=int(rc.get('keep_yearly') or 0))
    if not gone:
        return []
    repo = repos.get(sla['repository_id'])
    for p in gone:
        engine.run(repo, ['forget', '--vm', vm_uuid, '--point', p['id']])
        db.x('UPDATE point SET forgotten=? WHERE id=?', (int(time.time()), p['id']))
        db.x('DELETE FROM file_entry WHERE point_id=?', (p['id'],))
        if ctx:
            ctx.log(f'rétention : point {p["id"]} retiré')
    db.audit('planificateur', '-', 'retention', vm_uuid, {'points': [p['id'] for p in gone]})
    jobs.submit('nettoyage', f'depot:{repo["id"]}', repo['name'], 'planificateur', {'repository_id': repo['id']})
    return [p['id'] for p in gone]


@jobs.register('nettoyage')
def run_gc(ctx: jobs.Ctx) -> dict:
    repo = repos.get(ctx.params['repository_id'])
    from . import bandes
    bandes.init()
    if bandes.restauration_en_cours(repo['id']):
        # une restauration depuis bande pose des blocs que le manifeste n'a pas encore : le nettoyage les retirerait
        ctx.log(f'nettoyage du dépôt {repo["name"]} reporté : restauration depuis bande en cours')
        return {'reporte': 'restauration depuis bande en cours'}
    repos.mount(repo)
    r = engine.run(repo, ['gc'], cancel=ctx.cancel)
    ctx.log(f'nettoyage du dépôt {repo["name"]} : {r}')
    return r


def forget_point(point_id: str, actor: str) -> None:
    p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (point_id,))
    if not p:
        raise RuntimeError('point inconnu')
    repo = repos.get(p['repository_id'])
    engine.run(repo, ['forget', '--vm', p['vm_uuid'], '--point', p['id']])
    db.x('UPDATE point SET forgotten=? WHERE id=?', (int(time.time()), point_id))
    db.x('DELETE FROM file_entry WHERE point_id=?', (point_id,))
    db.audit(actor, '-', 'point.supprimer', p['vm_name'], {'point': point_id})
    jobs.submit('nettoyage', f'depot:{repo["id"]}', repo['name'], actor, {'repository_id': repo['id']})

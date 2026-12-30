# SPDX-License-Identifier: AGPL-3.0-or-later
"""Module Reprise (0.6.2) : niveaux de service Bronze / Silver / Gold / Platinum, PRA, PCA en option, conformité par
VM, règle 3-2-1-1-0, vue globale par dossier, plans de reprise (groupes, ordre de démarrage, dépendances, délais,
changement d'adresse), test du plan et reprise orchestrée, exceptions datées, fenêtres d'interdiction, estimation.

Bâti sur l'existant, sans le recréer :
- un niveau est un SLA (sla.py) que kastel crée et tient à jour à partir des valeurs du niveau (fréquence, rétention,
  cohérence applicative, test de restaurabilité) ; ses objectifs de reprise vont dans la colonne sla.recovery
  (RPO/RTO visés, rétention mensuelle/annuelle appliquée par retention.py, copie hors site, test du plan, PCA) ;
- l'affectation d'un niveau est l'affectation du SLA (VM, dossier, étiquette, règle sur le nom) ;
- le test du plan enchaîne les tests de restaurabilité existants (verify.py, Proxmox VE, Hyper-V) dans l'ordre du
  plan et mesure le RTO ; la reprise enchaîne les restaurations existantes (restore.py…) ;
- l'immuabilité vient des fonctions des nœuds kstore (coffre immuable), le site du nœud distingue le hors site.

Copie hors site (horssite.py), copie sur bandes LTO (bandes.py, politique GFS du niveau) et réplique du PCA
(pca.py, moteur commun avec kigrate) sont faites par kastel ; la conformité et la règle 3-2-1-1-0 comptent ce qui
existe réellement (copies réussies, cartouches WORM ou au coffre, réplique à jour), jamais ce qui est seulement
déclaré."""
from __future__ import annotations

import ipaddress
import json
import math
import re
import threading
import time

from . import adresses, db, jobs, travaux

NIVEAUX = ('bronze', 'silver', 'gold', 'platinum')
LIBELLES = {'bronze': 'Bronze', 'silver': 'Silver', 'gold': 'Gold', 'platinum': 'Platinum'}
RANG = {n: i for i, n in enumerate(NIVEAUX)}

# valeurs livrées ; modifiables par niveau
DEFAUTS = {
    'bronze': {'frequency_hours': 24, 'retention_days': 14, 'keep_monthly': 0, 'keep_yearly': 0,
               'app_consistency': 'preferred', 'vss_type': 'copy', 'truncate_sql': False,
               'sql_logs': False, 'sql_log_minutes': 15, 'sql_log_retention_days': 7,
               'offsite_every_days': 7, 'offsite_keep_days': 28, 'offsite_immutable': False, 'rpo_hours': 24,
               'rto_hours': 24,
               'verify_every_days': 30, 'plan_test_days': 0, 'pca': False, 'pca_rpo_minutes': 15,
               'pca_rto_minutes': 15,
               # bandes : rien par défaut (la bibliothèque est choisie par niveau) ; jour : vendredi (0 = lundi)
               'tape_weekly_keep': 0, 'tape_monthly_keep': 0, 'tape_yearly_keep': 0, 'tape_weekday': 4,
               'tape_worm': False},
    'silver': {'frequency_hours': 6, 'retention_days': 30, 'keep_monthly': 12, 'keep_yearly': 0,
               'app_consistency': 'required', 'vss_type': 'copy', 'truncate_sql': False,
               'sql_logs': False, 'sql_log_minutes': 15, 'sql_log_retention_days': 14,
               'offsite_every_days': 1, 'offsite_keep_days': 30, 'offsite_immutable': False, 'rpo_hours': 6,
               'rto_hours': 4,
               'verify_every_days': 7, 'plan_test_days': 0, 'pca': False, 'pca_rpo_minutes': 15,
               'pca_rto_minutes': 15,
               'tape_weekly_keep': 4, 'tape_monthly_keep': 12, 'tape_yearly_keep': 0, 'tape_weekday': 4,
               'tape_worm': False},
    'gold': {'frequency_hours': 1, 'retention_days': 30, 'keep_monthly': 12, 'keep_yearly': 7,
             # journaux SQL sauvegardés par kastel toutes les 15 min (restauration à une heure précise) ; la
             # troncature (VSS complète) reste désactivée par défaut : elle casse la chaîne de tout autre outil
             'app_consistency': 'required', 'vss_type': 'copy', 'truncate_sql': False,
             'sql_logs': True, 'sql_log_minutes': 15, 'sql_log_retention_days': 30,
             'offsite_every_days': 1, 'offsite_keep_days': 90, 'offsite_immutable': True, 'rpo_hours': 1,
             'rto_hours': 1,
             'verify_every_days': 7, 'plan_test_days': 7, 'pca': True, 'pca_rpo_minutes': 15,
             'pca_rto_minutes': 15,
             'tape_weekly_keep': 4, 'tape_monthly_keep': 12, 'tape_yearly_keep': 7, 'tape_weekday': 4,
             'tape_worm': False},
}
DEFAUTS['platinum'] = {**DEFAUTS['gold'], 'pca': True}          # Platinum = Gold + PCA

ENTIERS = {'frequency_hours': (1, 744), 'retention_days': (1, 3650), 'keep_monthly': (0, 120), 'keep_yearly': (0, 30),
           'offsite_every_days': (0, 31), 'offsite_keep_days': (1, 3650), 'rpo_hours': (1, 744), 'rto_hours': (1, 744),
           'verify_every_days': (0, 365), 'plan_test_days': (0, 365), 'pca_rpo_minutes': (5, 1440),
           'pca_rto_minutes': (5, 1440), 'sql_log_minutes': (5, 60), 'sql_log_retention_days': (1, 365),
           'tape_weekly_keep': (0, 520), 'tape_monthly_keep': (0, 240), 'tape_yearly_keep': (0, 30),
           'tape_weekday': (0, 6)}
BOOLEENS = ('truncate_sql', 'offsite_immutable', 'pca', 'sql_logs', 'tape_worm')
# références vers d'autres objets de kastel : gardées à la remise aux valeurs livrées, oubliées si l'objet disparaît
REFS = ('repository_id', 'offsite_repository_id', 'offsite_target_id', 'tape_library_id')
BANDE = ('tape_weekly_keep', 'tape_monthly_keep', 'tape_yearly_keep', 'tape_weekday', 'tape_worm')
CHOIX = {'app_consistency': ('required', 'preferred', 'disabled'), 'vss_type': ('copy', 'full')}
# poids des contrôles de la note de conformité (0 à 100 %)
POIDS = {'rpo': 25, 'rpo_prouve': 20, 'test': 10, 'hors_site': 15, 'immuable': 10, 'rto': 20, 'pca': 15, 'bande': 10}

NOM_PLAN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
OBJET = re.compile(r'^[A-Za-z0-9 ._()/:-]{1,80}$')
SUFFIXE = re.compile(r'^[A-Za-z0-9._()-]{0,20}$')
HEURE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d$')
TERMINE = ('réussie', 'échec', 'annulée')


class RepriseError(ValueError):
    pass


def _entier(d: dict, k: str, lo: int, hi: int) -> int:
    try:
        v = int(d[k])
    except (TypeError, ValueError):
        raise RepriseError(f'{k} : entier attendu') from None
    if not lo <= v <= hi:
        raise RepriseError(f'{k} : entre {lo} et {hi}')
    return v


# ============================================================================================== niveaux
def valider_niveau(niveau: str, d: dict) -> dict:
    """Valeurs d'un niveau (complétées par les valeurs livrées) ; dépôt et dépôt hors site facultatifs."""
    if niveau not in NIVEAUX:
        raise RepriseError('niveau : bronze, silver, gold ou platinum')
    base = {**DEFAUTS[niveau], **{k: v for k, v in (d or {}).items() if v is not None}}
    out = {}
    for k, (lo, hi) in ENTIERS.items():
        out[k] = _entier(base, k, lo, hi)
    for k in BOOLEENS:
        out[k] = bool(base[k])
    for k, ok in CHOIX.items():
        if base[k] not in ok:
            raise RepriseError(f'{k} : {", ".join(ok)}')
        out[k] = base[k]
    if niveau == 'platinum':
        out['pca'] = True
    if out['rpo_hours'] < out['frequency_hours']:
        raise RepriseError('RPO visé : au moins la fréquence des sauvegardes')
    if out['truncate_sql'] and (out['vss_type'] != 'full' or out['app_consistency'] == 'disabled'):
        raise RepriseError('troncature SQL : VSS complète et cohérence applicative requises')
    if out['truncate_sql'] and out['sql_logs']:
        raise RepriseError('troncature SQL et journaux SQL sauvegardés par kastel : l\'une ou l\'autre')
    if out['offsite_immutable'] and not out['offsite_every_days']:
        raise RepriseError('copie hors site immuable : fréquence de copie requise')
    for k in ('repository_id', 'offsite_repository_id'):
        rid = base.get(k) or None
        if rid and not db.one('SELECT 1 FROM repository WHERE id=?', (rid,)):
            raise RepriseError('dépôt inconnu')
        out[k] = rid
    if out['repository_id'] and out['repository_id'] == out['offsite_repository_id']:
        raise RepriseError('le dépôt hors site doit être un autre dépôt')
    out['offsite_target_id'] = _cible_hors_site(base.get('offsite_target_id'), out['repository_id'])
    out['tape_library_id'] = _bibliotheque(base.get('tape_library_id'))
    return out


def _bibliotheque(lid: str | None) -> str | None:
    """Bandothèque de la copie sur bandes (bandes.py)."""
    if not lid:
        return None
    from . import bandes
    try:
        bandes.bibliotheque(lid)
    except bandes.BandeError:
        raise RepriseError('bandothèque inconnue') from None
    return lid


def _cible_hors_site(tid: str | None, repository_id: str | None) -> str | None:
    """Destination de la copie hors site faite par kastel (horssite.py) : dépôt distant, S3 ou SFTP."""
    if not tid:
        return None
    from . import horssite
    try:
        t = horssite.cible(tid)
    except horssite.HorsSiteError:
        raise RepriseError('destination hors site inconnue') from None
    if t['kind'] == 'depot' and repository_id and json.loads(t['params']).get('repository_id') == repository_id:
        raise RepriseError('la destination hors site doit être un autre dépôt que le dépôt du niveau')
    return tid


def niveaux() -> dict[str, dict]:
    """Valeurs effectives des quatre niveaux (valeurs livrées + modifications enregistrées)."""
    enr = db.get_setting('reprise_niveaux', {}) or {}
    out = {}
    for n in NIVEAUX:
        try:
            out[n] = valider_niveau(n, enr.get(n) or {})
        except RepriseError:            # dépôt ou destination retirés depuis : valeurs gardées, références oubliées
            out[n] = valider_niveau(n, {k: v for k, v in (enr.get(n) or {}).items() if k not in REFS})
    return out


def retention_points(v: dict) -> int:
    """Nombre de points couvrant la rétention en jours (la rétention garde l'union des deux règles)."""
    return max(1, min(10000, math.ceil(v['retention_days'] * 24 / v['frequency_hours'])))


def valider_recovery(rc: dict, frequency_hours: int, repository_id: str | None) -> dict:
    """Objectifs de reprise d'un SLA (colonne sla.recovery). {} : SLA sans niveau ni objectif."""
    if not rc:
        return {}
    niveau = rc.get('level') or ''
    if niveau and niveau not in NIVEAUX:
        raise RepriseError('niveau : bronze, silver, gold ou platinum')
    out = {'level': niveau}
    for k in ('keep_monthly', 'keep_yearly', 'offsite_every_days', 'plan_test_days', 'pca_rpo_minutes',
              'pca_rto_minutes', 'offsite_keep_days'):
        lo, hi = ENTIERS[k]
        defaut = DEFAUTS['bronze'][k] if k.startswith('pca_') else 30 if k == 'offsite_keep_days' else 0
        out[k] = _entier({k: rc.get(k, defaut)}, k, lo, hi)
    for k in ('rpo_hours', 'rto_hours'):
        v = rc.get(k)
        out[k] = _entier({k: v}, k, 1, 744) if v not in (None, '', 0) else 0
    if out['rpo_hours'] and out['rpo_hours'] < frequency_hours:
        raise RepriseError('RPO visé : au moins la fréquence des sauvegardes')
    out['offsite_immutable'] = bool(rc.get('offsite_immutable'))
    out['pca'] = True if niveau == 'platinum' else bool(rc.get('pca'))
    off = rc.get('offsite_repository_id') or None
    if off and not db.one('SELECT 1 FROM repository WHERE id=?', (off,)):
        raise RepriseError('dépôt hors site inconnu')
    if off and off == repository_id:
        raise RepriseError('le dépôt hors site doit être un autre dépôt')
    out['offsite_repository_id'] = off
    out['offsite_target_id'] = _cible_hors_site(rc.get('offsite_target_id'), repository_id)
    lid = rc.get('tape_library_id') or None
    out['tape_library_id'] = _bibliotheque(lid)
    if lid:
        for k in BANDE[:-1]:
            lo, hi = ENTIERS[k]
            out[k] = _entier({k: rc.get(k, 0)}, k, lo, hi)
        out['tape_worm'] = bool(rc.get('tape_worm'))
    return out


def recovery(s: dict | None) -> dict:
    if not s:
        return {}
    try:
        return json.loads(s.get('recovery') or '{}')
    except (TypeError, ValueError):
        return {}


def niveau_du_sla(s: dict | None) -> str | None:
    return recovery(s).get('level') or None


def sla_du_niveau(niveau: str) -> dict | None:
    for s in db.q('SELECT * FROM sla ORDER BY created'):
        if niveau_du_sla(s) == niveau:
            return s
    return None


def valeurs_sla(niveau: str, v: dict, repository_id: str) -> dict:
    """SLA qui porte un niveau : réglages de sauvegarde + objectifs de reprise (recovery)."""
    return {'name': LIBELLES[niveau], 'frequency_hours': v['frequency_hours'], 'retention_points': retention_points(v),
            'retention_days': v['retention_days'], 'repository_id': repository_id,
            'verify_every_days': v['verify_every_days'], 'app_consistency': v['app_consistency'],
            'vss_type': v['vss_type'], 'truncate_sql': v['truncate_sql'], 'sql_logs': v['sql_logs'],
            'sql_log_minutes': v['sql_log_minutes'], 'sql_log_retention_days': v['sql_log_retention_days'],
            'index_files': True, 'enabled': True,
            'recovery': {'level': niveau, **{k: v[k] for k in (
                'keep_monthly', 'keep_yearly', 'offsite_every_days', 'offsite_immutable', 'rpo_hours', 'rto_hours',
                'plan_test_days', 'pca', 'pca_rpo_minutes', 'pca_rto_minutes', 'offsite_repository_id',
                'offsite_keep_days', 'offsite_target_id', 'tape_library_id')},
                **({k: v[k] for k in BANDE} if v.get('tape_library_id') else {})}}


def assurer_sla(niveau: str, actor: str) -> str:
    """SLA du niveau créé s'il manque, mis en accord avec les valeurs du niveau sinon. Renvoie son id."""
    from . import sla
    v = niveaux()[niveau]
    s = sla_du_niveau(niveau)
    rid = v['repository_id'] or (s['repository_id'] if s else None) or \
        (db.one('SELECT id FROM repository ORDER BY created LIMIT 1') or {}).get('id')
    if not rid:
        raise RepriseError('ajouter d\'abord un dépôt')
    if v['offsite_repository_id'] == rid:
        v = {**v, 'offsite_repository_id': None}
    d = valeurs_sla(niveau, v, rid)
    try:
        if s:
            cur = sla.public(s)
            if any(cur.get(k) != d[k] for k in d if k not in ('recovery', 'index_files', 'enabled')) or \
                    recovery(s) != valider_recovery(d['recovery'], d['frequency_hours'], rid):
                sla.update(s['id'], {k: x for k, x in d.items() if k not in ('index_files', 'enabled')}, actor)
            return s['id']
        if db.one('SELECT 1 FROM sla WHERE name=?', (d['name'],)):
            raise RepriseError(f'un SLA nommé {d["name"]} existe déjà sans niveau : le renommer d\'abord')
        return sla.create(d, actor)
    except sla.SlaError as e:
        raise RepriseError(str(e)) from None


def modifier_niveau(niveau: str, d: dict, actor: str) -> dict:
    v = valider_niveau(niveau, d)
    enr = db.get_setting('reprise_niveaux', {}) or {}
    enr[niveau] = {k: x for k, x in v.items() if k in REFS or x != DEFAUTS[niveau].get(k)}
    db.set_setting('reprise_niveaux', enr)
    db.audit(actor, '-', 'reprise.niveau', LIBELLES[niveau], v)
    if sla_du_niveau(niveau):
        assurer_sla(niveau, actor)
    return v


def reinitialiser_niveau(niveau: str, actor: str) -> dict:
    if niveau not in NIVEAUX:
        raise RepriseError('niveau : bronze, silver, gold ou platinum')
    enr = db.get_setting('reprise_niveaux', {}) or {}
    garde = {k: x for k, x in (enr.get(niveau) or {}).items() if k in REFS}
    enr[niveau] = garde
    db.set_setting('reprise_niveaux', enr)
    db.audit(actor, '-', 'reprise.niveau.defaut', LIBELLES[niveau])
    if sla_du_niveau(niveau):
        assurer_sla(niveau, actor)
    return niveaux()[niveau]


def affecter(niveau: str | None, vcenter_id: str, kind: str, ref: str, label: str, actor: str,
             pca: bool | None = None, ip: str = '-', origine: str | None = None) -> dict:
    """Niveau donné à une VM, un dossier, une étiquette ou une règle sur le nom (vCenter) : affectation du SLA du
    niveau. niveau None : affectation retirée. PCA facultatif pour une VM désignée (Gold : coché par défaut)."""
    from . import sla
    if niveau is not None and niveau not in NIVEAUX:
        raise RepriseError('niveau : bronze, silver, gold ou platinum')
    sid = assurer_sla(niveau, actor) if niveau else None
    try:
        sla.assign(sid, vcenter_id, kind, ref, label, actor)
    except sla.SlaError as e:
        raise RepriseError(str(e)) from None
    if kind == 'vm' and niveau:
        vm = db.one('SELECT uuid FROM vm WHERE vcenter_id=? AND moid=?', (vcenter_id, ref))
        if vm:
            choix = pca if pca is not None else niveaux()[niveau]['pca']
            modifier_vm(vm['uuid'], {'pca': choix}, actor)
    db.audit(actor, ip, 'reprise.affecter', label,
             {'niveau': niveau, 'objet': kind, 'ref': ref, **({'origine': origine} if origine else {})})
    return {'sla_id': sid}


# ============================================================================================ PCA et exceptions par VM
def ligne_vm(uuid: str) -> dict:
    r = db.one('SELECT * FROM reprise_vm WHERE vm_uuid=?', (uuid,))
    if not r:
        return {'vm_uuid': uuid, 'pca': None, 'pca_target': {}, 'exception': {}}
    return {'vm_uuid': uuid, 'pca': None if r['pca'] is None else bool(r['pca']),
            'pca_target': json.loads(r['pca_target'] or '{}'), 'exception': json.loads(r['exception'] or '{}')}


def valider_cible(t: dict | None) -> dict:
    """Cible du PCA (site B) ou de la reprise : vCenter, hôte, datastore, réseau, suffixe du nom."""
    out = {}
    for k in ('vcenter_id', 'host', 'datastore', 'network'):
        v = (t or {}).get(k)
        if v:
            if not OBJET.fullmatch(str(v)):
                raise RepriseError(f'cible : {k} invalide')
            out[k] = str(v)
    if out.get('vcenter_id') and not db.one('SELECT 1 FROM vcenter WHERE id=?', (out['vcenter_id'],)):
        raise RepriseError('cible : vCenter inconnu')
    suf = (t or {}).get('suffix')
    if suf is not None:
        if not SUFFIXE.fullmatch(str(suf)):
            raise RepriseError('suffixe du nom : 20 caractères (lettres, chiffres, . _ - ( ))')
        out['suffix'] = str(suf)
    return out


def valider_exception(e: dict | None, niveau_actuel: str | None, now: float) -> dict:
    if not e:
        return {}
    niv = e.get('level')
    if niv not in NIVEAUX:
        raise RepriseError('exception : niveau bronze, silver, gold ou platinum')
    if not niveau_actuel:
        raise RepriseError('exception : la VM n\'a pas de niveau')
    if RANG[niv] >= RANG[niveau_actuel]:
        raise RepriseError('exception : niveau inférieur à celui de la VM requis')
    motif = (e.get('reason') or '').strip()
    if not 3 <= len(motif) <= 200 or any(ord(c) < 32 for c in motif):
        raise RepriseError('exception : motif de 3 à 200 caractères')
    try:
        fin = int(e.get('until'))
    except (TypeError, ValueError):
        raise RepriseError('exception : date de fin requise') from None
    if not now < fin <= now + 366 * 86400:
        raise RepriseError('exception : date de fin dans l\'année à venir')
    return {'level': niv, 'reason': motif, 'until': fin}


def niveau_nominal(uuid: str) -> str | None:
    """Niveau donné par l'affectation (hors exception) : SLA résolu, ou celui de l'exception en cours."""
    vm = db.one('SELECT sla_id, sla_source FROM vm WHERE uuid=?', (uuid,))
    if not vm:
        return None
    e = ligne_vm(uuid)['exception']
    if e and (vm['sla_source'] or '').startswith('exception'):
        return e.get('from')
    return niveau_du_sla(db.one('SELECT * FROM sla WHERE id=?', (vm['sla_id'],)))


def modifier_vm(uuid: str, d: dict, actor: str, now: float | None = None) -> dict:
    """PCA (case, cible) et exception datée d'une VM. Clés absentes : inchangées."""
    now = now or time.time()
    if not db.one('SELECT 1 FROM vm WHERE uuid=?', (uuid,)):
        raise RepriseError('VM inconnue')
    cur = ligne_vm(uuid)
    pca = cur['pca'] if 'pca' not in d else (None if d['pca'] is None else bool(d['pca']))
    cible = cur['pca_target'] if 'pca_target' not in d else valider_cible(d['pca_target'])
    exc = cur['exception']
    if 'exception' in d:
        nominal = niveau_nominal(uuid)
        exc = valider_exception(d['exception'], nominal, now)
        if exc:
            exc.update(actor=actor, created=int(now), **{'from': nominal})
    db.x('INSERT INTO reprise_vm(vm_uuid, pca, pca_target, exception, updated) VALUES(?,?,?,?,?) '
         'ON CONFLICT(vm_uuid) DO UPDATE SET pca=excluded.pca, pca_target=excluded.pca_target, '
         'exception=excluded.exception, updated=excluded.updated',
         (uuid, None if pca is None else int(pca), json.dumps(cible, sort_keys=True),
          json.dumps(exc, ensure_ascii=False, sort_keys=True), int(now)))
    name = db.one('SELECT name FROM vm WHERE uuid=?', (uuid,))['name']
    db.audit(actor, '-', 'reprise.vm', name, {k: d[k] for k in d if k in ('pca', 'pca_target', 'exception')})
    if 'exception' in d:
        appliquer_exceptions(actor, now)
    return ligne_vm(uuid)


def appliquer_exceptions(actor: str = 'planificateur', now: float | None = None) -> int:
    """Exception en cours : la VM suit le SLA du niveau inférieur (sauvegardes et objectifs) jusqu'à la date de
    fin ; exception échue : retirée et signalée, l'inventaire suivant rend son niveau à la VM."""
    now = now or time.time()
    n = 0
    for r in db.q("SELECT * FROM reprise_vm WHERE exception NOT IN ('', '{}')"):
        e = json.loads(r['exception'])
        vm = db.one('SELECT * FROM vm WHERE uuid=?', (r['vm_uuid'],))
        if not vm:
            continue
        if e.get('until', 0) <= now:
            db.x("UPDATE reprise_vm SET exception='{}', updated=? WHERE vm_uuid=?", (int(now), r['vm_uuid']))
            if (vm['sla_source'] or '').startswith('exception') and e.get('from'):
                s = sla_du_niveau(e['from'])
                db.x('UPDATE vm SET sla_id=?, sla_source=? WHERE uuid=?',
                     (s['id'] if s else None, 'VM' if s else None, vm['uuid']))
            db.audit(actor, '-', 'reprise.exception.fin', vm['name'], {'niveau': e.get('level')})
            db.alert('info', 'reprise', vm['name'], 'exception de niveau échue : niveau d\'origine rétabli')
            continue
        sid = assurer_sla(e['level'], actor)
        src = f'exception {LIBELLES[e["level"]]}'
        if vm['sla_id'] != sid or vm['sla_source'] != src:
            db.x('UPDATE vm SET sla_id=?, sla_source=? WHERE uuid=?', (sid, src, vm['uuid']))
            n += 1
    return n


# ============================================================================================== fenêtres d'interdiction
def valider_interdictions(lst: list) -> list[dict]:
    out = []
    if not isinstance(lst, list) or len(lst) > 50:
        raise RepriseError('fenêtres d\'interdiction : liste de 50 au plus')
    for w in lst:
        nom = (w.get('name') or '').strip()
        if not 1 <= len(nom) <= 60 or any(ord(c) < 32 for c in nom):
            raise RepriseError('fenêtre d\'interdiction : nom de 1 à 60 caractères')
        jours = sorted({int(j) for j in (w.get('days') or [])})
        if not jours or any(not 0 <= j <= 6 for j in jours):
            raise RepriseError(f'fenêtre {nom} : jours de 0 (lundi) à 6 (dimanche)')
        a, b = w.get('start') or '', w.get('end') or ''
        if not HEURE.fullmatch(a) or not HEURE.fullmatch(b) or a == b:
            raise RepriseError(f'fenêtre {nom} : début et fin HH:MM différents')
        lv = sorted({x for x in (w.get('levels') or []) if x in NIVEAUX}, key=RANG.get)
        out.append({'name': nom, 'days': jours, 'start': a, 'end': b, 'levels': lv})
    return out


def interdictions() -> list[dict]:
    return db.get_setting('reprise_interdictions', []) or []


def _minutes(hm: str) -> int:
    h, m = hm.split(':')
    return int(h) * 60 + int(m)


def en_interdiction(niveau: str | None, now: float, fenetres: list[dict] | None = None) -> dict | None:
    """Fenêtre en cours pour ce niveau (aucune sauvegarde ni test n'y démarre). Une fenêtre qui passe minuit
    appartient au jour de son début."""
    t = time.localtime(now)
    m, jour, veille = t.tm_hour * 60 + t.tm_min, t.tm_wday, (t.tm_wday - 1) % 7
    for w in fenetres if fenetres is not None else interdictions():
        if w['levels'] and niveau not in w['levels']:
            continue
        a, b = _minutes(w['start']), _minutes(w['end'])
        if a < b and jour in w['days'] and a <= m < b:
            return w
        if a > b and ((jour in w['days'] and m >= a) or (veille in w['days'] and m < b)):
            return w
    return None


def duree_interdiction_h(niveau: str | None, fenetres: list[dict] | None = None) -> float:
    """Plus longue fenêtre qui s'applique au niveau : tolérance ajoutée au RPO (la VM ne sort pas de son niveau)."""
    d = 0
    for w in fenetres if fenetres is not None else interdictions():
        if w['levels'] and niveau not in w['levels']:
            continue
        d = max(d, (_minutes(w['end']) - _minutes(w['start'])) % 1440)
    return d / 60


# ============================================================================================== conformité
def faits_vm(vm: dict, now: float | None = None) -> dict:
    """Tout ce que kastel sait de la protection d'une VM, relu dans sa base (aucun appel extérieur)."""
    from . import kstorenodes
    now = now or time.time()
    s = db.one('SELECT * FROM sla WHERE id=?', (vm['sla_id'],)) if vm.get('sla_id') else None
    rc = recovery(s)
    niv = rc.get('level') or None
    rv = ligne_vm(vm['uuid'])
    pts = db.q('SELECT id, created, verified, verified_at, verify_detail, repository_id FROM point WHERE vm_uuid=? '
               'AND forgotten IS NULL ORDER BY created DESC', (vm['uuid'],))
    prim = [p for p in pts if s and p['repository_id'] == s['repository_id']] if s else pts
    off_id = rc.get('offsite_repository_id')
    off = [p for p in pts if off_id and p['repository_id'] == off_id]
    tests = [p for p in prim if p['verified'] in ('vérifié', 'échec du test') and p['verified_at']]
    dernier_test = max(tests, key=lambda p: p['verified_at']) if tests else None
    det = json.loads(dernier_test['verify_detail']) if dernier_test and dernier_test['verify_detail'] else {}
    fn_prim = kstorenodes.fonction_du_depot(s['repository_id']) if s else None
    fn_off = kstorenodes.fonction_du_depot(off_id) if off_id else None
    plans = [p for p in db.q('SELECT * FROM reprise_plan ORDER BY name')
             if any(x['vm_uuid'] == vm['uuid'] for x in json.loads(p['steps']))]
    pca = True if niv == 'platinum' else (rv['pca'] if rv['pca'] is not None else bool(rc.get('pca')))
    return {
        'uuid': vm['uuid'], 'name': vm['name'], 'level': niv,
        'sla': {k: s[k] for k in ('id', 'name', 'frequency_hours', 'verify_every_days', 'retention_points',
                                  'retention_days')} if s else None,
        'sla_source': vm.get('sla_source'),
        'rpo_hours': rc.get('rpo_hours') or (s['frequency_hours'] if s else None),
        'rto_hours': rc.get('rto_hours') or None,
        'keep_monthly': rc.get('keep_monthly', 0), 'keep_yearly': rc.get('keep_yearly', 0),
        'tolerance_h': duree_interdiction_h(niv),
        'last_point': prim[0]['created'] if prim else None, 'points': len(prim),
        'proven_point': next((p['created'] for p in prim if p['verified'] == 'vérifié'), None),
        'last_test': dernier_test and {'at': dernier_test['verified_at'], 'ok': dernier_test['verified'] == 'vérifié',
                                       'total_s': det.get('total_s'), 'error': det.get('error')},
        'repository': _repo(s['repository_id']) if s else None,
        'repository_immutable': bool(fn_prim and fn_prim.get('immutable_effective')),
        'repository_site': _site(s['repository_id']) if s else None,
        'offsite': (_hors_site_kastel(vm['uuid'], rc) or
                    {'repository': _repo(off_id), 'every_days': rc.get('offsite_every_days', 0),
                     'immutable_required': bool(rc.get('offsite_immutable')),
                     'immutable': bool(fn_off and fn_off.get('immutable_effective')),
                     'site': _site(off_id), 'kind': 'depot-externe' if off_id else None,
                     'last_copy': off[0]['created'] if off else None, 'copies': len(off)}) if s else None,
        'plans': [{'id': p['id'], 'name': p['name'], 'last_test': p['last_test'],
                   'last_test_ok': None if p['last_test_ok'] is None else bool(p['last_test_ok']),
                   'last_rto_s': p['last_rto_s'], 'test_every_days': p['test_every_days']} for p in plans],
        'plan_test_days': rc.get('plan_test_days', 0),
        'pca': {'requested': pca, 'target': rv['pca_target'], 'rpo_minutes': rc.get('pca_rpo_minutes', 15),
                'rto_minutes': rc.get('pca_rto_minutes', 15),
                'replica': _replique_pca(vm['uuid'], rc.get('pca_rpo_minutes', 15), now)},
        'exception': rv['exception'] or None,
        'tape': _bandes_vm(vm['uuid'], rc, now) if s else None,
        'now': int(now),
        'pause_s': travaux.temps_de_pause(prim[0]['created'], now) if prim else 0,      # bascule : pas un retard
    }


def _replique_pca(uuid: str, rpo_minutes: int, now: float) -> dict | None:
    """État de la réplique PCA (pca.py) : None si aucune réplique n'est demandée pour la VM."""
    from . import pca
    return pca.public(pca.replique(uuid), rpo_minutes, now)


def _bandes_vm(uuid: str, rc: dict, now: float) -> dict | None:
    from . import bandes
    return bandes.faits_vm(uuid, rc, now)


def _hors_site_kastel(uuid: str, rc: dict) -> dict | None:
    """Copie hors site faite par kastel (horssite.py) vers la destination du niveau : dernière copie réussie, sa
    vérification, immuabilité réelle de la destination. None : le niveau ne désigne pas de destination."""
    tid = rc.get('offsite_target_id')
    if not tid:
        return None
    from . import horssite
    try:
        t = horssite.cible(tid)
    except horssite.HorsSiteError:
        return None
    p = json.loads(t['params'] or '{}')
    c = horssite.derniere_copie(uuid, tid)
    n = db.one("SELECT COUNT(*) n FROM offsite_copy WHERE vm_uuid=? AND target_id=? AND state='copiée'",
               (uuid, tid))['n']
    refaire = db.one("SELECT verified_at FROM offsite_copy WHERE vm_uuid=? AND target_id=? AND state='à refaire' "
                     'ORDER BY verified_at DESC LIMIT 1', (uuid, tid))
    if t['kind'] == 'depot':
        serveur, site = (_repo(p.get('repository_id')) or {}).get('server'), _site(p.get('repository_id'))
    else:
        serveur = p.get('host') or _hote_url(p.get('endpoint'))
        site = 'distant'
    return {'repository': {'id': t['id'], 'name': t['name'], 'server': serveur}, 'kind': t['kind'],
            'every_days': rc.get('offsite_every_days', 0), 'keep_days': rc.get('offsite_keep_days', 30),
            'immutable_required': bool(rc.get('offsite_immutable')), 'immutable': horssite.immuable(t),
            'site': site, 'last_copy': c['copied_at'] if c else None, 'copies': n,
            'lock_until': c['lock_until'] if c else None,
            'verified_at': c['verified_at'] if c else None,
            'verify_ok': None if not c or c['verify_ok'] is None else bool(c['verify_ok']),
            'altered_at': refaire['verified_at'] if refaire else None}


def _hote_url(url: str | None) -> str | None:
    from urllib.parse import urlsplit
    return urlsplit(url).hostname if url else None


def _site(rid: str | None) -> str | None:
    """Site du nœud kstore qui porte le dépôt (None : dépôt hors kstore)."""
    if not rid:
        return None
    r = db.one('SELECT n.site FROM kstore_function f JOIN kstore_node n ON n.id=f.node_id WHERE f.repository_id=?',
               (rid,))
    return r['site'] if r else None


def _repo(rid: str | None) -> dict | None:
    return db.one('SELECT id, name, server FROM repository WHERE id=?', (rid,)) if rid else None


def _ctl(cle: str, etat: str, libelle: str, detail: str = '') -> dict:
    return {'key': cle, 'state': etat, 'label': libelle, 'detail': detail}


def conformite(f: dict) -> dict:
    """Note de conformité d'une VM (0 à 100 %) et ses contrôles (ok / warn / ko / na). Fonction pure : f vient de
    faits_vm (testée avec des faits construits)."""
    now = f['now']
    c = []
    if not f.get('sla'):
        return {'score': 0, 'checks': [_ctl('rpo', 'ko', 'Aucun niveau de service', 'VM non protégée')]}
    rpo_s = f['rpo_hours'] * 3600 + f.get('tolerance_h', 0) * 3600 + f.get('pause_s', 0)
    age = now - f['last_point'] if f['last_point'] else None
    c.append(_ctl('rpo', 'ko' if age is None else 'ok' if age <= rpo_s else 'warn' if age <= 2 * rpo_s else 'ko',
                  'RPO tenu', 'aucun point' if age is None else f'dernier point il y a {int(age // 60)} min'))
    ver = (f['sla']['verify_every_days'] or 0) * 86400
    page = now - f['proven_point'] if f['proven_point'] else None
    c.append(_ctl('rpo_prouve', 'ko' if page is None else 'ok' if page <= rpo_s + ver else 'warn',
                  'RPO prouvé',
                  'aucun point vérifié' if page is None else f'point vérifié il y a {int(page // 60)} min'))
    t = f.get('last_test')
    if not ver:
        c.append(_ctl('test', 'ko', 'Test de restaurabilité', 'aucun test planifié'))
    elif not t:
        c.append(_ctl('test', 'ko', 'Test de restaurabilité', 'jamais testé'))
    else:
        c.append(_ctl('test', 'ko' if not t['ok'] else 'ok' if now - t['at'] <= 1.5 * ver else 'warn',
                      'Test de restaurabilité', 'échec du dernier test' if not t['ok'] else 'dernier test réussi'))
    o = f.get('offsite') or {}
    if not o.get('every_days'):
        c.append(_ctl('hors_site', 'na' if f['level'] is None else 'ko', 'Copie hors site',
                      'non prévue par le niveau' if f['level'] else 'non prévue'))
    elif not o.get('repository'):
        c.append(_ctl('hors_site', 'ko', 'Copie hors site', 'aucun dépôt hors site'))
    elif not o.get('last_copy'):
        c.append(_ctl('hors_site', 'ko', 'Copie hors site', 'aucune copie dans le dépôt hors site'))
    elif o.get('altered_at') and o['altered_at'] >= (o.get('verified_at') or 0):
        c.append(_ctl('hors_site', 'ko', 'Copie hors site', 'dernière vérification en échec : copie à refaire'))
    else:
        lim = o['every_days'] * 86400
        etat = 'ok' if now - o['last_copy'] <= 1.5 * lim else 'warn'
        detail = 'copie récente' if etat == 'ok' else 'copie en retard'
        if etat == 'ok' and o.get('kind') in ('s3', 'sftp', 'depot') and o.get('verify_ok') is None:
            detail = 'copie récente, pas encore vérifiée'
        c.append(_ctl('hors_site', etat, 'Copie hors site', detail))
    immu = f.get('repository_immutable') or (o.get('immutable') and o.get('last_copy'))
    if o.get('immutable_required'):
        c.append(_ctl('immuable', 'ok' if o.get('immutable') and o.get('last_copy') else 'ko', 'Copie immuable',
                      'coffre immuable kstore' if o.get('immutable') else 'dépôt hors site non immuable'))
    else:
        c.append(_ctl('immuable', 'ok' if immu else 'na', 'Copie immuable',
                      'coffre immuable kstore' if immu else 'non exigée par le niveau'))
    rto = (f.get('rto_hours') or 0) * 3600
    testes = [p for p in f.get('plans', []) if p['last_test']]
    mesure, src = None, ''
    if testes:
        p = max(testes, key=lambda x: x['last_test'])
        mesure = p['last_rto_s'] if p['last_test_ok'] else None
        src = 'plan ' + p['name']
    elif t and t['ok'] and t.get('total_s'):
        mesure, src = t['total_s'], 'test de restaurabilité'
    if not rto:
        c.append(_ctl('rto', 'na', 'RTO tenu', 'aucun RTO visé'))
    elif testes and mesure is None:
        c.append(_ctl('rto', 'ko', 'RTO tenu', 'dernier test du plan en échec'))
    elif mesure is None:
        c.append(_ctl('rto', 'warn' if f.get('plans') or t else 'ko', 'RTO tenu', 'RTO non mesuré'))
    else:
        c.append(_ctl('rto', 'ok' if mesure <= rto else 'ko', 'RTO tenu', f'{int(mesure // 60)} min mesurées ({src})'))
    if f['level'] and f.get('plan_test_days') and not testes:
        c[-1] = _ctl('rto', 'ko', 'RTO tenu', 'plan de reprise jamais testé')
    pca = f.get('pca') or {}
    if pca.get('requested'):
        if not pca.get('target'):
            c.append(_ctl('pca', 'ko', 'PCA', 'aucune cible : PRA seul'))
        elif not pca.get('replica'):
            c.append(_ctl('pca', 'ko', 'PCA', 'réplique non créée'))
        else:
            rp_ = pca['replica']
            if rp_['state'] == 'basculee':
                c.append(_ctl('pca', 'warn', 'PCA', 'production basculée sur la réplique'))
            elif rp_['state'] in ('retour', 'test'):
                c.append(_ctl('pca', 'warn', 'PCA', 'test en cours' if rp_['state'] == 'test' else 'retour arrière en cours'))
            elif rp_['up_to_date']:
                c.append(_ctl('pca', 'ok', 'PCA', 'réplique à jour'))
            elif rp_['state'] == 'inventoriee':
                c.append(_ctl('pca', 'ko', 'PCA', 'réplique en cours d\'amorçage' if not rp_.get('last_error')
                              else f'amorçage en échec : {rp_["last_error"][:80]}'))
            else:
                c.append(_ctl('pca', 'ko', 'PCA', 'réplique en retard sur le RPO PCA' if rp_.get('last_sync_ok') is not False
                              else f'dernière passe en échec : {(rp_.get("last_error") or "")[:80]}'))
    bd = f.get('tape')
    if bd:
        pol = bd['policy']
        # intervalle attendu entre deux copies : la plus fréquente des classes prévues
        lim = 7 if pol['weekly'] else 31 if pol['monthly'] else 366 if pol['yearly'] else 0
        if not lim:
            c.append(_ctl('bande', 'na', 'Copie sur bande', 'aucune classe GFS prévue'))
        elif not bd['last_copy']:
            c.append(_ctl('bande', 'ko', 'Copie sur bande', 'aucune copie sur bande'))
        elif bd['verify_failed']:
            c.append(_ctl('bande', 'ko', 'Copie sur bande', 'relecture d\'une cartouche en échec'))
        elif pol['worm'] and not bd['worm']:
            c.append(_ctl('bande', 'warn', 'Copie sur bande', 'WORM exigé : aucune copie sur cartouche WORM'))
        else:
            age = now - bd['last_copy']
            c.append(_ctl('bande', 'ok' if age <= (lim + 1) * 86400 else 'warn' if age <= 2 * lim * 86400 else 'ko',
                          'Copie sur bande', 'copie récente' if age <= (lim + 1) * 86400 else 'copie en retard'))
    poids = sum(POIDS[x['key']] for x in c if x['state'] != 'na')
    gagne = sum(POIDS[x['key']] * (1 if x['state'] == 'ok' else .5 if x['state'] == 'warn' else 0)
                for x in c if x['state'] != 'na')
    return {'score': round(100 * gagne / poids) if poids else 0, 'checks': c}


def regle_32110(f: dict) -> list[dict]:
    """Règle 3-2-1-1-0 : 3 copies, 2 supports, 1 hors site, 1 immuable ou hors ligne, 0 erreur au test. Chaque
    élément dit ce qui manque."""
    o = f.get('offsite') or {}
    bd = f.get('tape') or {}
    a_point, a_copie, a_bande = bool(f.get('last_point')), bool(o.get('last_copy')), bool(bd.get('last_copy'))
    copies = 1 + a_point + a_copie + a_bande
    serveur = (f.get('repository') or {}).get('server')
    # la bande est un autre support que le disque du dépôt ; au coffre, elle est hors site et hors ligne
    deux = a_point and ((a_copie and (o.get('repository') or {}).get('server') != serveur) or a_bande)
    site_b = (a_copie and (not f.get('repository_site') or not o.get('site') or o['site'] != f['repository_site'])) \
        or (a_bande and bd.get('in_vault'))
    immu = f.get('repository_immutable') or (a_copie and o.get('immutable')) or \
        (a_bande and (bd.get('worm') or bd.get('in_vault')))
    t = f.get('last_test')
    return [
        {'key': '3', 'ok': copies >= 3, 'label': '3 copies des données', 'detail': f'{copies} sur 3',
         'missing': None if copies >= 3 else 'copie hors site à ajouter' if a_point else 'aucune sauvegarde'},
        {'key': '2', 'ok': bool(deux), 'label': '2 supports différents',
         'missing': None if deux else 'dépôt hors site sur un autre serveur ou copie sur bande'},
        {'key': '1', 'ok': bool(site_b), 'label': '1 copie hors site',
         'missing': None if site_b else 'dépôt hors site (site distant) ou cartouche au coffre'},
        {'key': '1i', 'ok': bool(immu), 'label': '1 copie immuable ou hors ligne',
         'missing': None if immu else 'coffre immuable kstore, cartouche WORM ou cartouche au coffre'},
        {'key': '0', 'ok': bool(t and t['ok']), 'label': '0 erreur au test de restauration',
         'missing': None if t and t['ok'] else 'test de restaurabilité réussi'},
    ]


def etat_vm(uuid: str, now: float | None = None) -> dict:
    vm = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not vm:
        raise RepriseError('VM inconnue')
    f = faits_vm(vm, now)
    return {**f, 'conformity': conformite(f), 'rule_32110': regle_32110(f), 'vm': {
        k: vm[k] for k in ('vcenter_id', 'moid', 'host', 'guest_os', 'power')}, 'folder': chemin_dossier(vm)}


# ============================================================================================== vue globale par dossier
def chemin_dossier(vm: dict) -> str:
    """Chemin lisible du dossier de la VM : dossier vCenter relevé à l'inventaire ; Proxmox VE : cluster/pool ou
    nœud ; Hyper-V : hôte."""
    u = vm['uuid']
    if u.startswith('pve-'):
        cl = db.one('SELECT name FROM pve_cluster WHERE id=?', (vm['vcenter_id'],))
        return f'Proxmox VE {cl["name"] if cl else "?"}/{vm["folder"] or vm["host"] or "?"}'
    if u.startswith('hv-'):
        return f'Hyper-V/{vm["host"] or "?"}'
    f = db.one('SELECT path FROM vm_folder WHERE vcenter_id=? AND moid=?', (vm['vcenter_id'], vm['folder'] or ''))
    return f['path'] if f else (vm['folder'] or '?')


def vue_dossiers(now: float | None = None, uuids: set[str] | None = None) -> dict:
    """Totaux par dossier (sous-dossiers compris) : VM par niveau, sans niveau, note moyenne, VM en défaut (une
    note sous 50 %), RPO non tenu, sans test réussi. Pas de liste VM par VM. uuids : seulement ces VM (plugin du
    vSphere Client : les VM que l'utilisateur voit sous l'objet affiché)."""
    now = now or time.time()
    dossiers: dict[str, dict] = {}

    def vide(p):
        return {'path': p, 'vms': 0, 'levels': {n: 0 for n in (*NIVEAUX, 'custom', 'none')}, 'score_sum': 0,
                'scored': 0, 'failing': 0, 'rpo_ko': 0, 'untested': 0, 'pca': 0, 'exceptions': 0}
    tout = vide('')
    for vm in db.q('SELECT * FROM vm ORDER BY name'):
        if uuids is not None and vm['uuid'] not in uuids:
            continue
        f = faits_vm(vm, now)
        cf = conformite(f)
        chemin = chemin_dossier(vm)
        parts = chemin.split('/')
        cibles = [tout] + [dossiers.setdefault('/'.join(parts[:i]), vide('/'.join(parts[:i])))
                           for i in range(1, len(parts) + 1)]
        etats = {x['key']: x['state'] for x in cf['checks']}
        for d in cibles:
            d['vms'] += 1
            d['levels'][f['level'] or ('custom' if f['sla'] else 'none')] += 1
            if f['sla']:
                d['score_sum'] += cf['score']
                d['scored'] += 1
                d['failing'] += cf['score'] < 50
                d['rpo_ko'] += etats.get('rpo') == 'ko'
                d['untested'] += etats.get('test') != 'ok'
                d['pca'] += bool(f['pca']['requested'])
                d['exceptions'] += bool(f['exception'])
    out = []
    for d in [tout] + [dossiers[k] for k in sorted(dossiers)]:
        d['score'] = round(d['score_sum'] / d['scored']) if d['scored'] else None
        out.append({k: v for k, v in d.items() if k not in ('score_sum', 'scored')})
    return {'total': out[0], 'folders': out[1:]}


# ============================================================================================== estimation
def estimer(uuids: list[str], niveau: str) -> dict:
    """Avant de valider un niveau : espace dans le dépôt, débit vers le site distant, charge sur la production. Tiré
    de l'historique des points de chaque VM (VM jamais sauvegardée : comptée à part)."""
    v = niveaux()[niveau]
    par_jour = 24 / v['frequency_hours']
    garde = retention_points(v) + v['keep_monthly'] + v['keep_yearly']
    espace = lu = inc_jour = 0
    inconnues = 0
    for u in uuids[:5000]:
        pts = db.q('SELECT kind, bytes_read, bytes_stored, provisioned, created FROM point WHERE vm_uuid=? AND '
                   'forgotten IS NULL ORDER BY created DESC LIMIT 30', (u,))
        if not pts:
            inconnues += 1
            continue
        full = next((p['bytes_stored'] for p in reversed(pts) if p['kind'] == 'complet'), None) or \
            max(p['bytes_stored'] for p in pts)
        incs = [p for p in pts if p['kind'] != 'complet'] or pts
        # blocs nouveaux par heure de sauvegarde, rapportés à la fréquence du niveau
        if len(incs) >= 2:
            heures = max(1.0, (incs[0]['created'] - incs[-1]['created']) / 3600)
            par_h = sum(p['bytes_stored'] for p in incs[:-1]) / heures
            lu_h = sum(p['bytes_read'] for p in incs[:-1]) / heures
        else:
            par_h = incs[0]['bytes_stored'] / 24
            lu_h = incs[0]['bytes_read'] / 24
        inc = par_h * v['frequency_hours']
        espace += full + inc * (garde - 1)
        inc_jour += inc * par_jour
        lu += lu_h * v['frequency_hours'] * par_jour
    return {'level': niveau, 'vms': len(uuids), 'unknown': inconnues, 'snapshots_per_day': round(par_jour * len(uuids)),
            'points_kept': garde, 'space_bytes': int(espace), 'read_per_day_bytes': int(lu),
            'offsite_per_day_bytes': int(inc_jour) if v['offsite_every_days'] else 0,
            'offsite_mbps': round(inc_jour * 8 / 86400 / 1e6, 2) if v['offsite_every_days'] else 0}


# ============================================================================================== plans de reprise
def valider_plan(d: dict) -> dict:
    nom = (d.get('name') or '').strip()
    if not NOM_PLAN.fullmatch(nom):
        raise RepriseError('nom du plan : lettres, chiffres, espace, . _ - ( ) (63 caractères)')
    desc = (d.get('description') or '').strip()
    if len(desc) > 500 or any(ord(c) < 32 and c not in '\n\t' for c in desc):
        raise RepriseError('description : 500 caractères au plus')
    etapes = d.get('steps') or []
    if not isinstance(etapes, list) or not 1 <= len(etapes) <= 200:
        raise RepriseError('plan : de 1 à 200 VM')
    vus: dict[str, int] = {}
    out = []
    for e in etapes:
        u = e.get('vm_uuid') or ''
        if not db.one('SELECT 1 FROM vm WHERE uuid=?', (u,)):
            raise RepriseError('plan : VM inconnue')
        if u in vus:
            raise RepriseError('plan : VM en double')
        ordre = _entier({'ordre': e.get('order', 1)}, 'ordre', 1, 99)
        delai = _entier({'délai': e.get('delay_s', 0)}, 'délai', 0, 3600)
        vus[u] = ordre
        ip = e.get('ip') or None
        if ip:
            try:
                net = ipaddress.ip_interface(f'{ip.get("address")}/{int(ip.get("prefix"))}')
                gw = ipaddress.ip_address(ip['gateway']) if ip.get('gateway') else None
                dns = [adresses.ip(x) for x in (ip.get('dns') or [])][:4]
            except (TypeError, ValueError, KeyError):
                raise RepriseError('changement d\'adresse : adresse, préfixe, passerelle ou DNS invalide') from None
            if gw and gw not in net.network:
                raise RepriseError('changement d\'adresse : passerelle hors du réseau')
            ip = {'address': str(net.ip), 'prefix': net.network.prefixlen, 'gateway': str(gw) if gw else None,
                  'dns': dns}
        out.append({'vm_uuid': u, 'order': ordre, 'delay_s': delai, 'depends_on': list(e.get('depends_on') or []),
                    'ip': ip})
    for e in out:
        for dep in e['depends_on']:
            if dep not in vus:
                raise RepriseError('dépendance hors du plan')
            if vus[dep] >= e['order']:
                raise RepriseError('une VM ne dépend que de VM démarrées avant elle (ordre inférieur)')
    test = _entier({'test': d.get('test_every_days', 0)}, 'test', 0, 365)
    return {'name': nom, 'description': desc, 'steps': sorted(out, key=lambda e: e['order']),
            'target': valider_cible(d.get('target')), 'test_every_days': test}


def groupes(steps: list[dict]) -> list[list[dict]]:
    """Étapes regroupées par ordre de démarrage (groupe 1 d'abord)."""
    out: dict[int, list] = {}
    for e in steps:
        out.setdefault(e['order'], []).append(e)
    return [out[k] for k in sorted(out)]


def plan_public(p: dict) -> dict:
    steps = json.loads(p['steps'])
    noms = {v['uuid']: v for v in db.q('SELECT uuid, name, sla_id FROM vm')}
    slas = {s['id']: s for s in db.q('SELECT * FROM sla')}
    for e in steps:
        v = noms.get(e['vm_uuid']) or {}
        e['vm_name'] = v.get('name') or e['vm_uuid']
        e['level'] = niveau_du_sla(slas.get(v.get('sla_id')))
    rto = [niveaux()[e['level']]['rto_hours'] for e in steps if e['level']]
    return {**{k: p[k] for k in ('id', 'name', 'description', 'test_every_days', 'created', 'updated', 'last_test',
                                'last_test_session', 'last_rto_s', 'last_run', 'last_run_session')},
            'last_test_ok': None if p['last_test_ok'] is None else bool(p['last_test_ok']),
            'steps': steps, 'target': json.loads(p['target'] or '{}'),
            'rto_target_s': min(rto) * 3600 if rto else None,
            'active': jobs.active_for(f'reprise:{p["id"]}')}


def creer_plan(d: dict, actor: str) -> str:
    v = valider_plan(d)
    if db.one('SELECT 1 FROM reprise_plan WHERE name=?', (v['name'],)):
        raise RepriseError('un plan de ce nom existe')
    pid = db.new_id('p')
    now = int(time.time())
    db.x('INSERT INTO reprise_plan(id, name, description, steps, target, test_every_days, created, updated) '
         'VALUES(?,?,?,?,?,?,?,?)', (pid, v['name'], v['description'], json.dumps(v['steps']),
                                     json.dumps(v['target'], sort_keys=True), v['test_every_days'], now, now))
    db.audit(actor, '-', 'reprise.plan.creer', v['name'], {'vms': len(v['steps'])})
    return pid


def modifier_plan(pid: str, d: dict, actor: str) -> None:
    old = db.one('SELECT * FROM reprise_plan WHERE id=?', (pid,))
    if not old:
        raise RepriseError('plan inconnu')
    v = valider_plan(d)
    if v['name'] != old['name'] and db.one('SELECT 1 FROM reprise_plan WHERE name=?', (v['name'],)):
        raise RepriseError('un plan de ce nom existe')
    db.x('UPDATE reprise_plan SET name=?, description=?, steps=?, target=?, test_every_days=?, updated=? WHERE id=?',
         (v['name'], v['description'], json.dumps(v['steps']), json.dumps(v['target'], sort_keys=True),
          v['test_every_days'], int(time.time()), pid))
    db.audit(actor, '-', 'reprise.plan.modifier', v['name'], {'vms': len(v['steps'])})


def supprimer_plan(pid: str, actor: str) -> None:
    old = db.one('SELECT * FROM reprise_plan WHERE id=?', (pid,))
    if not old:
        raise RepriseError('plan inconnu')
    if jobs.active_for(f'reprise:{pid}'):
        raise RepriseError('plan en cours de test ou de reprise')
    db.x('DELETE FROM reprise_plan WHERE id=?', (pid,))
    db.audit(actor, '-', 'reprise.plan.supprimer', old['name'])


def _point(uuid: str) -> dict | None:
    """Point repris : le plus récent point vérifié, sinon le plus récent point."""
    return db.one("SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL AND verified='vérifié' "
                  'ORDER BY created DESC LIMIT 1', (uuid,)) or \
        db.one('SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL ORDER BY created DESC LIMIT 1', (uuid,))


def _sous_session(ctx: jobs.Ctx, sid: str) -> dict:
    """Session existante (test, restauration) exécutée dans ce fil si aucun fil ne l'a prise, sinon attendue : un
    plan n'occupe jamais deux fils à la fois (pas d'interblocage quand plusieurs plans tournent)."""
    if db.x("UPDATE session SET state='en cours', started=? WHERE id=? AND state='en attente'",
            (int(time.time()), sid)) == 1:
        with jobs._lock:
            jobs._running.add(sid)
        jobs._run(db.one('SELECT * FROM session WHERE id=?', (sid,)))
    vu = None
    while True:
        jobs.rattraper()                                 # fin que la base n'a pas prise : ce fil est peut-être le seul libre
        s = db.one('SELECT * FROM session WHERE id=?', (sid,))
        if s['state'] in TERMINE:
            return s
        if (s['progress'], len(s['log'])) != vu:         # la session attendue avance : le plan aussi
            vu = (s['progress'], len(s['log']))
            ctx.avance()
        if ctx.cancel.wait(3):
            jobs.cancel(sid)


def _executer(ctx: jobs.Ctx, mode: str) -> dict:
    """mode test : chaque VM restaurée sur le réseau isolé, démarrée, contrôlée puis détruite (tests existants) ;
    mode reprise : chaque VM restaurée et démarrée sur la cible du plan. Dans l'ordre des groupes, délais et
    dépendances respectés ; une VM dont une dépendance a échoué n'est pas lancée. RTO mesuré = durée totale."""
    from . import restore, verify
    p = db.one('SELECT * FROM reprise_plan WHERE id=?', (ctx.params['plan_id'],))
    if not p:
        raise RuntimeError('plan inconnu')
    steps = json.loads(p['steps'])
    cible = json.loads(p['target'] or '{}')
    debut = time.time()
    etat: dict[str, str] = {}
    res = []
    for gi, g in enumerate(groupes(steps), 1):
        ctx.log(f'groupe {gi} : {len(g)} VM')
        for e in g:
            ctx.check()
            vm = db.one('SELECT name FROM vm WHERE uuid=?', (e['vm_uuid'],)) or {'name': e['vm_uuid']}
            r = {'vm_uuid': e['vm_uuid'], 'vm_name': vm['name'], 'group': gi}
            ko = [d for d in e['depends_on'] if etat.get(d) != 'ok']
            pt = _point(e['vm_uuid'])
            if ko:
                r.update(state='ignorée', error='dépendance en échec')
            elif not pt:
                r.update(state='échec', error='aucun point de restauration')
            else:
                if e['delay_s']:
                    ctx.log(f'{vm["name"]} : attente de {e["delay_s"]} s')
                    if ctx.cancel.wait(e['delay_s']):
                        ctx.check()
                t0 = time.time()
                try:
                    if mode == 'test':
                        sid = verify.submit(pt['id'], ctx.session['actor'])
                    else:
                        sid = restore.submit(pt['id'], (vm['name'] + cible.get('suffix', '-pra'))[:80],
                                             ctx.session['actor'], host=cible.get('host'),
                                             datastore=cible.get('datastore'), network=cible.get('network'),
                                             power_on=True)
                    s = _sous_session(ctx, sid)
                    r.update(state='ok' if s['state'] == 'réussie' else 'échec', session=sid, point=pt['id'],
                             error=s['error'])
                except Exception as ex:  # noqa: BLE001 - une VM en échec n'arrête pas les VM indépendantes
                    r.update(state='échec', error=str(ex), point=pt['id'])
                r['seconds'] = int(time.time() - t0)
            etat[e['vm_uuid']] = r['state']
            ctx.log(f'{vm["name"]} : {r["state"]}' + (f' ({r["error"]})' if r.get('error') else ''))
            if mode == 'reprise' and r['state'] == 'ok' and r.get('session'):
                # adresse du plan, sinon règles d'adressage par réseau (reip.py), par les VMware Tools
                from . import reip
                moid = (json.loads(db.one('SELECT result FROM session WHERE id=?', (r['session'],))['result']
                                   or '{}')).get('moid')
                if moid and (e.get('ip') or reip.regles()):
                    ip = reip.apres_reprise(ctx, e['vm_uuid'], moid, f'plan {p["name"]}', e.get('ip'),
                                            cible.get('network'))
                    r['reip'] = {'id': ip.get('id'), 'state': ip['state']}
                    ctx.log(f'{vm["name"]} : changement d\'adresse {ip["state"]}')
            res.append(r)
            ctx.progress(len(res) / len(steps))
    duree = int(time.time() - debut)
    ok = all(r['state'] == 'ok' for r in res)
    champ = 'last_test' if mode == 'test' else 'last_run'
    db.x(f'UPDATE reprise_plan SET {champ}=?, {champ}_session=? WHERE id=?', (int(time.time()), ctx.id, p['id']))
    if mode == 'test':
        db.x('UPDATE reprise_plan SET last_test_ok=?, last_rto_s=? WHERE id=?', (int(ok), duree, p['id']))
    db.audit(ctx.session['actor'], '-', f'reprise.plan.{mode}', p['name'], {'ok': ok, 'rto_s': duree})
    if not ok:
        db.alert('warning', 'reprise', p['name'], f'plan {p["name"]} : {mode} avec des VM en échec')
    return {'ok': ok, 'rto_s': duree, 'steps': res}


@jobs.register('reprise-test')
def run_test(ctx: jobs.Ctx) -> dict:
    return _executer(ctx, 'test')


@jobs.register('reprise')
def run_reprise(ctx: jobs.Ctx) -> dict:
    return _executer(ctx, 'reprise')


def lancer(pid: str, mode: str, actor: str) -> str:
    p = db.one('SELECT * FROM reprise_plan WHERE id=?', (pid,))
    if not p:
        raise RepriseError('plan inconnu')
    if jobs.active_for(f'reprise:{pid}'):
        raise RepriseError('plan déjà en cours')
    kind = 'reprise-test' if mode == 'test' else 'reprise'
    return jobs.submit(kind, f'reprise:{pid}', p['name'], actor, {'plan_id': pid})


# ============================================================================================== planificateur
_dernier = {'t': 0.0}
_verrou = threading.Lock()
TOUR_S = 600


def tick(now: float | None = None) -> None:
    """Toutes les 10 min : exceptions (fin), tests de plan dus, alerte des VM sans niveau de service."""
    now = now or time.time()
    with _verrou:
        if now - _dernier['t'] < TOUR_S:
            return
        _dernier['t'] = now
    appliquer_exceptions('planificateur', now)
    nivs = niveaux()
    for p in db.q('SELECT * FROM reprise_plan'):
        jours = p['test_every_days']
        if not jours:
            lv = [niveau_du_sla(db.one('SELECT s.* FROM vm v JOIN sla s ON s.id=v.sla_id WHERE v.uuid=?',
                                       (e['vm_uuid'],))) for e in json.loads(p['steps'])]
            jours = min((nivs[x]['plan_test_days'] for x in lv if x and nivs[x]['plan_test_days']), default=0)
        if jours and now - (p['last_test'] or 0) >= jours * 86400 - 600 and not jobs.active_for(f'reprise:{p["id"]}') \
                and not en_interdiction(None, now):
            lancer(p['id'], 'test', 'planificateur')
    if db.get_setting('reprise_alerte_sans_niveau', True):
        n = db.one('SELECT COUNT(*) n FROM vm WHERE sla_id IS NULL')['n']
        if n:
            db.alert('warning', 'reprise', 'kastel', 'VM sans niveau de service : voir Reprise')

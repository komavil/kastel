# SPDX-License-Identifier: AGPL-3.0-or-later
"""Frise des sauvegardes passées (plugin du vSphere Client, onglet kastel de la VM et vue globale par dossier) :
une case par jour sur les N derniers jours (30 par défaut), calculée depuis les points de restauration et les
sessions de sauvegarde de kastel, sans appel extérieur.

État d'un jour (fin du jour, ou maintenant pour aujourd'hui) :
  ko    RPO dépassé à la fin du jour (aucun point assez récent) ou seulement des échecs ce jour-là ;
  warn  des points, mais aussi des sauvegardes en échec ce jour-là ;
  ok    au moins un point ce jour-là, aucun échec ;
  idle  aucun point ce jour-là mais le RPO tient (sauvegarde moins fréquente qu'un jour) ;
  none  avant la protection de la VM (avant son premier point ou sa première session) ou VM sans niveau.

Les fonctions frise_vm et frise_groupe sont pures (testées avec des données construites) ; charger_vm lit la base."""
from __future__ import annotations

import bisect
import time

from . import db

JOURS_DEFAUT = 30
JOURS_MAX = 90
ETATS = ('ok', 'warn', 'ko', 'idle', 'none')


class FriseError(ValueError):
    pass


def valider(jours: int | None, decalage_min: int | None) -> tuple[int, int]:
    """Nombre de jours (1 à 90) et décalage du fuseau du navigateur en minutes (UTC − local, -840 à 840, comme
    Date.getTimezoneOffset())."""
    j = JOURS_DEFAUT if jours is None else jours
    d = 0 if decalage_min is None else decalage_min
    if not isinstance(j, int) or not 1 <= j <= JOURS_MAX:
        raise FriseError(f'jours : entre 1 et {JOURS_MAX}')
    if not isinstance(d, int) or not -840 <= d <= 840:
        raise FriseError('décalage horaire : entre -840 et 840 minutes')
    return j, d


def bornes_jours(now: float, jours: int, decalage_min: int) -> list[tuple[int, int]]:
    """(début, fin) en secondes UTC de chaque jour local, du plus ancien à aujourd'hui (fin d'aujourd'hui = now)."""
    off = -decalage_min * 60                      # local = UTC + off
    loc = int(now) + off
    debut_auj = loc - loc % 86400 - off
    out = []
    for i in range(jours - 1, -1, -1):
        a = debut_auj - i * 86400
        out.append((a, min(a + 86400, int(now))))
    return out


def frise_vm(points: list[dict], sessions: list[dict], rpo_hours: float | None, now: float,
             jours: int = JOURS_DEFAUT, decalage_min: int = 0) -> dict:
    """points : {created, verified}, sessions de sauvegarde : {created, ended, state}. rpo_hours None : VM sans
    niveau ni SLA (tous les jours « none », points et échecs comptés quand même)."""
    pts = sorted(int(p['created']) for p in points)
    ver_t = sorted(int(p['created']) for p in points if p.get('verified') == 'vérifié')
    ech_t = sorted(int(s.get('ended') or s['created']) for s in sessions if s.get('state') == 'échec')
    dates = pts[:1] + [int(s['created']) for s in sessions]
    debut = min(dates) if dates else None
    rpo_s = rpo_hours * 3600 if rpo_hours else None
    fin_now = int(now)
    cases = []
    # recherche dichotomique : coût en jours × log(points), quel que soit le nombre de points (2 000 VM × 90 jours)
    for a, b in bornes_jours(now, jours, decalage_min):
        haut = bisect.bisect_right(pts, b) if b == fin_now else bisect.bisect_left(pts, b)
        n = haut - bisect.bisect_left(pts, a)
        ver = bisect.bisect_left(ver_t, b) - bisect.bisect_left(ver_t, a)
        ech = bisect.bisect_left(ech_t, b) - bisect.bisect_left(ech_t, a)
        i = bisect.bisect_right(pts, b)
        dernier = pts[i - 1] if i else None
        if rpo_s is None or debut is None or b <= debut:
            etat = 'none'
        elif dernier is None or b - dernier > rpo_s:
            etat = 'ko'
        elif ech and not n:
            etat = 'ko'
        elif ech:
            etat = 'warn'
        elif n:
            etat = 'ok'
        else:
            etat = 'idle'
        cases.append({'start': a, 'end': b, 'points': n, 'verified': ver, 'failed': ech, 'state': etat})
    return {'days': cases, 'counts': {e: sum(1 for c in cases if c['state'] == e) for e in ETATS}}


def frise_groupe(frises: list[dict]) -> dict:
    """Vue globale d'un dossier : pour chaque jour, nombre de VM dans chaque état (pas de liste VM par VM)."""
    if not frises:
        return {'days': [], 'vms': 0}
    out = []
    for i, c in enumerate(frises[0]['days']):
        compte = {e: 0 for e in ETATS}
        for f in frises:
            compte[f['days'][i]['state']] += 1
        pire = 'ko' if compte['ko'] else 'warn' if compte['warn'] else 'ok' if compte['ok'] else \
            'idle' if compte['idle'] else 'none'
        out.append({'start': c['start'], 'end': c['end'], **compte, 'state': pire,
                    'points': sum(f['days'][i]['points'] for f in frises),
                    'failed': sum(f['days'][i]['failed'] for f in frises)})
    return {'days': out, 'vms': len(frises)}


def charger_vm(uuid: str, now: float | None = None, jours: int = JOURS_DEFAUT, decalage_min: int = 0) -> dict:
    """Frise d'une VM depuis la base : RPO visé du niveau (sinon fréquence du SLA), tolérance des fenêtres
    d'interdiction comprise."""
    from . import reprise
    now = now or time.time()
    vm = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not vm:
        raise FriseError('VM inconnue')
    f = reprise.faits_vm(vm, now)
    rpo = (f['rpo_hours'] + (f.get('tolerance_h') or 0)) if f.get('sla') else None
    a = now - jours * 86400 - 86400
    pts = db.q('SELECT created, verified FROM point WHERE vm_uuid=? AND forgotten IS NULL AND created>=? '
               'ORDER BY created', (uuid, int(a - (rpo or 0) * 3600)))
    sess = db.q("SELECT created, ended, state FROM session WHERE kind='sauvegarde' AND target=? AND created>=?",
                (uuid, int(a)))
    premier = db.one('SELECT MIN(created) t FROM point WHERE vm_uuid=? AND forgotten IS NULL', (uuid,))['t']
    premiere = db.one("SELECT MIN(created) t FROM session WHERE kind='sauvegarde' AND target=?", (uuid,))['t']
    # le début de la protection vient de tout l'historique, pas seulement de la fenêtre lue
    if premier is not None and (not pts or premier < pts[0]['created']):
        pts = [{'created': premier, 'verified': None}] + pts
    if premiere is not None and (not sess or premiere < min(s['created'] for s in sess)):
        sess = sess + [{'created': premiere, 'ended': premiere, 'state': None}]
    out = frise_vm(pts, sess, rpo, now, jours, decalage_min)
    out['level'] = f['level']
    out['rpo_hours'] = f['rpo_hours'] if f.get('sla') else None
    return out

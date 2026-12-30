# SPDX-License-Identifier: AGPL-3.0-or-later
"""Infrastructure de sauvegarde : schéma généré depuis la configuration réelle de kastel (pas un dessin figé), le même
dans l'interface web (Infrastructure › Infrastructure de sauvegarde, GET /api/v1/infrastructure) et dans la vue
globale du plugin du vSphere Client (GET /plugin/api/infrastructure).

Colonnes : production (vCenter, clusters Proxmox VE, hôtes Hyper-V) → appliance kastel → dépôts du site principal
(nœuds kstore : dépôt, coffre immuable ; autres NFS) → hors site (dépôts hors site, bandothèques LTO, site B du PCA).
Chaque élément porte son état (ok, warn, ko, off), sa capacité utilisée et sa dernière activité ; le détail de
chaque boîte (clic ou Entrée au clavier) est renvoyé à part, déjà traduit.

Mise en page et style : composant commun des schémas de ksocle (ksocle.ports.schema : colonnes, zones, icônes,
palettes claire et sombre contrôlées pour le contraste) ; ce module n'ajoute que l'état (pastille de forme différente
par état, lien coloré) et l'accès au détail. Rien n'est inventé : ce que kastel ne fait pas encore (copie vers le
dépôt hors site, bandothèque, réplique du PCA) n'est dessiné que tel qu'il existe : un élément non déclaré est
inactif et dit tel quel."""
from __future__ import annotations

import json
import socket
import sqlite3
import re
import time
from html import escape as _escape

# caractères de contrôle et de sens d'écriture : interdits en XML 1.0 (SVG non affichable) ou trompeurs
# (U+202E inverse le texte affiché) ; retirés de tout texte venu de la base (noms de dépôts, de clusters…)
_CONTROLES = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]')


def propre(t) -> str:
    return _CONTROLES.sub('', str(t))


def escape(t) -> str:
    return _escape(propre(t))

from fastapi import APIRouter, Depends, HTTPException

from . import __version__, auth, db, travaux
from ._vendor.ksocle.ports import schema as ps

ETATS = ('ok', 'warn', 'ko', 'off')
LIB_ETAT = {'fr': {'ok': 'Normal', 'warn': 'À surveiller', 'ko': 'En défaut', 'off': 'Inactif'},
            'en': {'ok': 'Healthy', 'warn': 'Needs attention', 'ko': 'Failed', 'off': 'Inactive'}}
UNITES = {'fr': ('o', 'Ko', 'Mo', 'Go', 'To', 'Po'), 'en': ('B', 'KB', 'MB', 'GB', 'TB', 'PB')}
ICONE_KASTEL = ('M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0z '
                'M2.3 14.5H5.5V11H9V14.5H15V11H18.5V14.5H21.7')      # même icône que tools/docs/ports_data.py
J = 86400
FONCTIONS_EN = {'depot': 'Backup repository', 'immuable': 'Immutable vault', 'horssite': 'Off-site copy',
                'reprise': 'Recovery target', 'tampon': 'Staging area'}      # libellés de kstorenodes.FONCTIONS


def L(fr: str, en: str) -> dict:
    return {'fr': fr, 'en': en}


def octets(n: int | None, lang: str) -> str:
    if n is None:
        return '—'
    u, x, i = UNITES[lang], float(n), 0
    while x >= 1024 and i < len(u) - 1:
        x /= 1024
        i += 1
    s = f'{x:.1f}' if i and x < 100 else f'{x:.0f}'
    return (s.replace('.', ',') if lang == 'fr' else s) + ' ' + u[i]


def _table(nom: str) -> bool:
    return bool(db.one("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (nom,)))


# ============================================================================================== modèle
def _prod(vms: list[dict], now: float) -> dict:
    """Protection d'un groupe de VM (un hyperviseur) : protégées, en échec, RPO dépassé, dernière activité."""
    slas = {s['id']: s for s in db.q('SELECT id, frequency_hours FROM sla')}
    prot = [v for v in vms if v['sla_id'] in slas]
    echec = rpo_ko = 0
    dernier = None
    for v in prot:
        p = db.one('SELECT MAX(created) t FROM point WHERE vm_uuid=? AND forgotten IS NULL', (v['uuid'],))['t']
        dernier = max(dernier or 0, p or 0) or None
        if v['last_error']:
            echec += 1
        elif p is None or now - p - travaux.temps_de_pause(p, now) > 2 * slas[v['sla_id']]['frequency_hours'] * 3600:
            rpo_ko += 1
    etat = 'off' if not prot else 'ko' if echec else 'warn' if rpo_ko else 'ok'
    return {'vms': len(vms), 'protected': len(prot), 'failed': echec, 'rpo_ko': rpo_ko, 'last': dernier,
            'state': etat}


def _detail_prod(st: dict) -> list[dict]:
    return [{'k': L('VM', 'VMs'), 'v': st['vms'], 'type': 'int'},
            {'k': L('VM protégées', 'Protected VMs'), 'v': st['protected'], 'type': 'int'},
            {'k': L('En échec', 'Failed'), 'v': st['failed'], 'type': 'int'},
            {'k': L('RPO dépassé', 'RPO exceeded'), 'v': st['rpo_ko'], 'type': 'int'},
            {'k': L('Dernier point', 'Last restore point'), 'v': st['last'], 'type': 'date'}]


def _sub_prod(st: dict) -> list[dict]:
    a = L(f'{st["protected"]} VM protégée(s) sur {st["vms"]}', f'{st["protected"]} of {st["vms"]} VM(s) protected')
    if st['failed']:
        b = L(f'{st["failed"]} en échec', f'{st["failed"]} failed')
    elif st['rpo_ko']:
        b = L(f'{st["rpo_ko"]} RPO dépassé', f'{st["rpo_ko"]} RPO exceeded')
    else:
        b = L('aucune erreur', 'no error') if st['protected'] else L('aucune VM protégée', 'no protected VM')
    return [a, b]


def _hyperviseurs(now: float) -> list[dict]:
    out = []
    for vc in db.q('SELECT * FROM vcenter ORDER BY host'):
        st = _prod(db.q('SELECT * FROM vm WHERE vcenter_id=?', (vc['id'],)), now)
        out.append({'id': f'vc-{vc["id"]}', 'kind': 'vcenter', 'label': 'vCenter', 'icon': 'vmware',
                    'sub': [vc['host'], *_sub_prod(st)[:1]], 'state': st['state'],
                    'detail': [{'k': L('Adresse', 'Address'), 'v': vc['host'], 'type': 'text'}, *_detail_prod(st)],
                    '_st': st})
    for cl in db.q('SELECT * FROM pve_cluster ORDER BY name'):
        st = _prod(db.q('SELECT * FROM vm WHERE vcenter_id=?', (cl['id'],)), now)
        out.append({'id': f'pve-{cl["id"]}', 'kind': 'proxmox', 'label': f'Proxmox VE {cl["name"]}',
                    'icon': 'proxmox', 'sub': [cl['host'], *_sub_prod(st)[:1]], 'state': st['state'],
                    'detail': [{'k': L('Adresse', 'Address'), 'v': cl['host'], 'type': 'text'}, *_detail_prod(st)],
                    '_st': st})
    if _table('hv_agent'):
        agents = db.q('SELECT * FROM hv_agent ORDER BY host')
        if agents:
            ids = [a['id'] for a in agents]
            vms = db.q(f'SELECT * FROM vm WHERE vcenter_id IN ({",".join("?" * len(ids))})', ids)
            st = _prod(vms, now)
            en_ligne = sum(1 for a in agents if a['last_seen'] and now - a['last_seen'] <= 90)
            if en_ligne < len(agents) and st['state'] == 'ok':
                st['state'] = 'warn'
            out.append({'id': 'hyperv', 'kind': 'hyperv', 'label': 'Hyper-V', 'icon': 'hyperviseur',
                        'sub': [L(f'{len(agents)} hôte(s), {en_ligne} en ligne',
                                  f'{len(agents)} host(s), {en_ligne} online'), *_sub_prod(st)[:1]],
                        'state': st['state'],
                        'detail': [{'k': L('Hôtes', 'Hosts'), 'v': len(agents), 'type': 'int'},
                                   {'k': L('Agents en ligne', 'Agents online'), 'v': en_ligne, 'type': 'int'},
                                   *_detail_prod(st)], '_st': st})
    return out


def _roles_depots() -> tuple[set[str], dict[str, set[str]]]:
    """(dépôts hors site, dépôt principal → dépôts hors site qui le copient) d'après les niveaux et les SLA."""
    from . import reprise
    hors, liens = set(), {}
    for s in db.q('SELECT * FROM sla'):
        off = reprise.recovery(s).get('offsite_repository_id')
        if off:
            hors.add(off)
            liens.setdefault(s['repository_id'], set()).add(off)
    from . import horssite
    for v in reprise.niveaux().values():
        tid = v.get('offsite_target_id')
        if tid:
            try:
                t = horssite.cible(tid)
            except horssite.HorsSiteError:
                t = None
            rid = json.loads(t['params']).get('repository_id') if t and t['kind'] == 'depot' else None
            if rid:
                hors.add(rid)
                if v.get('repository_id'):
                    liens.setdefault(v['repository_id'], set()).add(rid)
        if v.get('offsite_repository_id'):
            hors.add(v['offsite_repository_id'])
            if v.get('repository_id'):
                liens.setdefault(v['repository_id'], set()).add(v['offsite_repository_id'])
    if _table('kstore_function'):
        for f in db.q("SELECT repository_id FROM kstore_function WHERE function='horssite' AND repository_id IS NOT NULL"):
            hors.add(f['repository_id'])
    return hors, liens


def _depot(r: dict, now: float, hors: bool) -> dict:
    from . import kstorenodes
    fn = kstorenodes.fonction_du_depot(r['id']) if _table('kstore_function') else None
    total, libre = r.get('total') or 0, r.get('free') or 0
    utilise = total - libre if total else None
    dernier = db.one('SELECT MAX(created) t FROM point WHERE repository_id=? AND forgotten IS NULL', (r['id'],))['t']
    if not r.get('mounted'):
        etat = 'ko'
    elif total and libre / total < .1:
        etat = 'warn'
    elif hors and not r.get('points'):
        etat = 'off'                 # dépôt hors site déclaré, aucune copie encore (copie par kastel à venir)
    else:
        etat = 'ok'
    immuable = bool(fn and fn.get('immutable_effective'))
    type_ = (L(f'kstore · {fn["label"]}', f'kstore · {FONCTIONS_EN.get(fn["function"], fn["function"])}') if fn
             else L('Dépôt NFS', 'NFS repository'))
    cap = (L(f'{octets(libre, "fr")} libres sur {octets(total, "fr")}',
             f'{octets(libre, "en")} free of {octets(total, "en")}') if total else
           L('non monté', 'not mounted') if not r.get('mounted') else L('capacité inconnue', 'capacity unknown'))
    return {'id': f'depot-{r["id"]}', 'kind': 'repository', 'label': r['name'],
            'icon': 'stockage', 'sub': [type_, cap], 'state': etat, 'immutable': immuable,
            'detail': [{'k': L('Serveur', 'Server'), 'v': f'{r["server"]}:{r["export"]}', 'type': 'text'},
                       {'k': L('Rôle', 'Role'), 'v': L('hors site', 'off-site') if hors else
                        L('site principal', 'primary site'), 'type': 'text'},
                       {'k': L('Fonction kstore', 'kstore function'),
                        'v': type_ if fn else L('aucune (NFS)', 'none (NFS)'), 'type': 'text'},
                       {'k': L('Immuable', 'Immutable'), 'v': L('oui', 'yes') if immuable else L('non', 'no'),
                        'type': 'text'},
                       {'k': L('Monté', 'Mounted'), 'v': L('oui', 'yes') if r.get('mounted') else L('non', 'no'),
                        'type': 'text'},
                       {'k': L('Utilisé', 'Used'), 'v': utilise, 'type': 'bytes'},
                       {'k': L('Capacité', 'Capacity'), 'v': total or None, 'type': 'bytes'},
                       {'k': L('Points de restauration', 'Restore points'), 'v': r.get('points', 0), 'type': 'int'},
                       {'k': L('Dernier point', 'Last restore point'), 'v': dernier, 'type': 'date'}],
            '_used': utilise, '_total': total or None, '_last': dernier}


def _pca(now: float) -> dict:
    """Site B : VM au PCA demandé, répliques réelles (pca.py) et leur état."""
    from . import pca, reprise
    demandes, cibles = 0, set()
    for vm in db.q('SELECT * FROM vm WHERE sla_id IS NOT NULL'):
        f = reprise.faits_vm(vm, now)
        if f['pca']['requested']:
            demandes += 1
            t = f['pca']['target'] or {}
            if t.get('host') or t.get('vcenter_id'):
                cibles.add((t.get('vcenter_id') or '', t.get('host') or ''))
    reps = pca.repliques()
    etats: dict[str, int] = {}
    for r in reps:
        etats[r['state']] = etats.get(r['state'], 0) + 1
    a_jour = sum(1 for r in reps if (pca.public(r, 15, now) or {}).get('up_to_date'))
    en_echec = sum(1 for r in reps if r.get('last_sync_ok') == 0)
    basculees = etats.get('basculee', 0)
    if not demandes and not reps:
        etat = 'off'
    elif en_echec or (demandes and not reps):
        etat = 'ko'
    elif basculees or a_jour < len(reps):
        etat = 'warn'
    else:
        etat = 'ok'
    return {'id': 'pca', 'kind': 'pca', 'label': L('Site B (PCA)', 'Site B (BCP)'), 'icon': 'hyperviseur',
            'sub': [L(f'{demandes} VM avec PCA', f'{demandes} VM(s) with BCP'),
                    L(f'{len(reps)} répliques, {a_jour} à jour', f'{len(reps)} replica(s), {a_jour} up to date')],
            'state': etat, '_basculees': basculees,
            'detail': [{'k': L('VM avec PCA demandé', 'VMs with BCP requested'), 'v': demandes, 'type': 'int'},
                       {'k': L('Cibles déclarées', 'Declared targets'), 'v': len(cibles), 'type': 'int'},
                       {'k': L('Répliques', 'Replicas'), 'v': len(reps), 'type': 'int'},
                       {'k': L('À jour (RPO PCA)', 'Up to date (BCP RPO)'), 'v': a_jour, 'type': 'int'},
                       {'k': L('Dernière passe en échec', 'Last pass failed'), 'v': en_echec, 'type': 'int'},
                       {'k': L('Basculées sur le site B', 'Failed over to site B'), 'v': basculees, 'type': 'int'}]}


def _destinations(now: float) -> list[dict]:
    """Destinations S3 et SFTP de la copie hors site (horssite.py) ; les dépôts distants sont dessinés comme dépôts."""
    from . import horssite
    out = []
    for t in horssite.cibles():
        if t['kind'] == 'depot':
            continue
        der = t.get('last_copy')
        ko = db.one("SELECT COUNT(*) n FROM offsite_copy WHERE target_id=? AND state IN ('à refaire','échec')",
                    (t['id'],))['n']
        etat = 'ko' if ko else 'ok' if der and now - der <= 2 * J else 'warn' if der else 'off'
        p = t['params']
        lieu = p.get('endpoint', '').replace('https://', '') + '/' + p.get('bucket', '') if t['kind'] == 's3' \
            else f'{p.get("host")}:{p.get("port")}'
        out.append({'id': f'horssite-{t["id"]}', 'kind': 'offsite-' + t['kind'], 'label': t['name'],
                    'icon': 'stockage', 'state': etat, '_last': der,
                    'sub': [('S3 · ' if t['kind'] == 's3' else 'SFTP · ') + lieu[:40],
                            L('immuable', 'immutable') if t['immutable'] else L('non immuable', 'not immutable')],
                    'detail': [{'k': L('Copies', 'Copies'), 'v': t['copies'], 'type': 'int'},
                               {'k': L('Volume stocké', 'Stored'), 'v': t['stored'], 'type': 'bytes'},
                               {'k': L('Dernière copie', 'Last copy'), 'v': der, 'type': 'date'},
                               {'k': L('Copies à refaire', 'Copies to redo'), 'v': ko, 'type': 'int'},
                               {'k': L('Immuable', 'Immutable'), 'v': L('oui', 'yes') if t['immutable'] else
                                L('non', 'no'), 'type': 'text'}]})
    return out


def _bandes(now: float) -> list[dict]:
    """Une boîte par bandothèque déclarée (bandes.py) : cartouches dans la bibliothèque et au coffre, WORM,
    dernière copie, relectures en échec ; une boîte inactive si aucune n'est déclarée."""
    from . import bandes, reprise
    libs = bandes.bibliotheques()
    if not libs:
        return [{'id': 'bandes', 'kind': 'tape', 'label': L('Bandes LTO', 'LTO tapes'), 'icon': 'bande',
                 'sub': [L('copie sur bande', 'copy to tape'), L('aucune bandothèque déclarée', 'no tape library')],
                 'state': 'off',
                 'detail': [{'k': L('État', 'State'), 'v': L('aucune bandothèque déclarée (Infrastructure › '
                                                            'Bandothèques)', 'no tape library declared '
                                                            '(Infrastructure › Tape libraries)'), 'type': 'text'}]}]
    nivs = reprise.niveaux()
    out = []
    for b in libs:
        utilise = [reprise.LIBELLES[n] for n, v in nivs.items() if v.get('tape_library_id') == b['id']]
        c, f = b['cartridges'], b['copies']
        der = f['last']
        erreurs = bandes.db.one("SELECT COUNT(*) n FROM tape_cartridge WHERE library_id=? AND state IN "
                                "('erreur','étrangère')", (b['id'],))['n']
        echec = bandes.db.one("SELECT COUNT(*) n FROM session WHERE target=? AND state='échec' AND created>?",
                              (f'bande:{b["id"]}', now - 7 * J))['n']
        if f['verify_failed'] or echec:
            etat = 'ko'
        elif not utilise:
            etat = 'off'
        elif not der or now - der > 8 * J or erreurs or not c['free'] and not f['total']:
            etat = 'warn'
        else:
            etat = 'ok'
        p = b['params']
        # adresse du portail réservée aux opérateurs (API des bandes) : le schéma, lisible des lecteurs, dit le transport
        lieu = (L('iSCSI, CHAP mutuel', 'iSCSI, mutual CHAP') if p.get('chap_in_user') else
                L('iSCSI, CHAP', 'iSCSI, CHAP') if p.get('chap_user') else L('iSCSI sans CHAP', 'iSCSI without CHAP'))\
            if p.get('transport') == 'iscsi' else L('attachée localement', 'locally attached')
        out.append({'id': f'bande-{b["id"]}', 'kind': 'tape', 'label': b['name'], 'icon': 'bande', 'state': etat,
                    'sub': [L(f'{c["inside"]} cartouche(s), {c["vault"]} au coffre',
                              f'{c["inside"]} cartridge(s), {c["vault"]} in the vault'),
                            L(f'{f["total"]} copie(s), {c["worm"]} WORM', f'{f["total"]} copy(ies), {c["worm"]} WORM')],
                    '_last': der,
                    'detail': [{'k': L('Accès', 'Access'), 'v': lieu, 'type': 'text'},
                               {'k': L('Cartouches dans la bibliothèque', 'Cartridges in the library'),
                                'v': c['inside'], 'type': 'int'},
                               {'k': L('Cartouches au coffre', 'Cartridges in the vault'), 'v': c['vault'],
                                'type': 'int'},
                               {'k': L('Cartouches WORM', 'WORM cartridges'), 'v': c['worm'], 'type': 'int'},
                               {'k': L('Cartouches libres', 'Free cartridges'), 'v': c['free'], 'type': 'int'},
                               {'k': L('Cartouches écartées', 'Rejected cartridges'), 'v': erreurs, 'type': 'int'},
                               {'k': L('Volume écrit', 'Written'), 'v': c['bytes'], 'type': 'bytes'},
                               {'k': L('Copies conservées', 'Kept copies'), 'v': f['total'], 'type': 'int'},
                               {'k': L('Dernière copie', 'Last copy'), 'v': der, 'type': 'date'},
                               {'k': L('Relectures en échec', 'Failed verifications'), 'v': f['verify_failed'],
                                'type': 'int'},
                               {'k': L('Sessions en échec (7 jours)', 'Failed sessions (7 days)'), 'v': echec,
                                'type': 'int'},
                               {'k': L('Niveaux', 'Levels'), 'v': ', '.join(utilise) or L('aucun', 'none'),
                                'type': 'text'},
                               {'k': L('Coffre', 'Vault'), 'v': p.get('vault_name') or '—', 'type': 'text'}]})
    return out


def _appliance(now: float) -> dict:
    run = db.one("SELECT COUNT(*) n FROM session WHERE state='en cours'")['n']
    att = db.one("SELECT COUNT(*) n FROM session WHERE state='en attente'")['n']
    ech = db.one("SELECT COUNT(*) n FROM session WHERE state='échec' AND created>?", (now - J,))['n']
    err = db.one("SELECT COUNT(*) n FROM alert WHERE acked=0 AND level='error'")['n']
    der = db.one("SELECT MAX(COALESCE(ended, started, created)) t FROM session")['t']
    etat = 'warn' if ech or err else 'ok'
    return {'id': 'appliance', 'kind': 'appliance', 'label': 'kastel', 'icon': 'self',
            'sub': [L(f'{socket.gethostname()} · {__version__}', f'{socket.gethostname()} · {__version__}'),
                    L(f'{run} en cours, {att} en attente', f'{run} running, {att} queued')], 'state': etat,
            'detail': [{'k': L('Machine', 'Host'), 'v': socket.gethostname(), 'type': 'text'},
                       {'k': L('Version', 'Version'), 'v': __version__, 'type': 'text'},
                       {'k': L('Sessions en cours', 'Running sessions'), 'v': run, 'type': 'int'},
                       {'k': L('Sessions en attente', 'Queued sessions'), 'v': att, 'type': 'int'},
                       {'k': L('Échecs sur 24 h', 'Failures in 24 h'), 'v': ech, 'type': 'int'},
                       {'k': L('Alertes en erreur', 'Error alerts'), 'v': err, 'type': 'int'},
                       {'k': L('Dernière activité', 'Last activity'), 'v': der, 'type': 'date'}]}


def modele(now: float | None = None, depots: list[dict] | None = None) -> dict:
    """Nœuds (colonne, rangée, état, détail), liens et zones. depots : sortie de repos.all_repos() (lue si absente)."""
    from . import repos
    now = now or time.time()
    depots = repos.all_repos() if depots is None else depots
    hors, copies = _roles_depots()
    prod = _hyperviseurs(now) or [{'id': 'aucun-hyperviseur', 'kind': 'none', 'label': L('Aucun hyperviseur',
                                   'No hypervisor'), 'icon': 'hyperviseur', 'sub': [L('à ajouter dans kastel',
                                   'to add in kastel')], 'state': 'off', 'detail': []}]
    prim = [_depot(r, now, False) for r in depots if r['id'] not in hors]
    off = {r['id']: _depot(r, now, True) for r in depots if r['id'] in hors}
    if not prim and not off:
        prim = [{'id': 'aucun-depot', 'kind': 'none', 'label': L('Aucun dépôt', 'No repository'), 'icon': 'stockage',
                 'sub': [L('à ajouter dans kastel', 'to add in kastel')], 'state': 'ko', 'detail': []}]
    nodes, links = [], []
    for i, n in enumerate(prod):
        nodes.append({**n, 'col': 0, 'row': 2 * i, 'rows': 2})
    # colonne 2 : dépôts principaux ; colonne 3 : leur(s) dépôt(s) hors site sur la même rangée quand c'est possible
    lignes3: dict[int, str] = {}
    places = set()
    for i, n in enumerate(prim):
        nodes.append({**n, 'col': 2, 'row': 2 * i, 'rows': 2})
        rid = n['id'][len('depot-'):]
        for oid in sorted(copies.get(rid, ())):
            if oid in off and oid not in places and 2 * i not in lignes3:
                lignes3[2 * i] = oid
                places.add(oid)
                links.append({'from': n['id'], 'to': f'depot-{oid}', 'label': L('copie hors site', 'off-site copy'),
                              'state': 'ok' if off[oid]['_last'] and now - off[oid]['_last'] <= 2 * J else
                              'warn' if off[oid]['_last'] else 'off'})
    bas = 2 * max(len(prim), len(prod))
    reste = [oid for oid in sorted(off) if oid not in places]
    for r, oid in lignes3.items():
        nodes.append({**off[oid], 'col': 3, 'row': r, 'rows': 2})
    for oid in reste:                               # hors site sans dépôt principal relié : lien depuis kastel
        nodes.append({**off[oid], 'col': 3, 'row': bas, 'rows': 2})
        links.append({'from': 'appliance', 'to': f'depot-{oid}', 'label': L('copie hors site', 'off-site copy'),
                      'state': 'ok' if off[oid]['_last'] else 'off'})
        bas += 2
    for n in _destinations(now):                   # copie hors site vers S3 / SFTP
        nodes.append({**n, 'col': 3, 'row': bas, 'rows': 2})
        links.append({'from': 'appliance', 'to': n['id'], 'label': L('copie hors site', 'off-site copy'),
                      'state': n['state']})
        bas += 2
    for n in (*_bandes(now), _pca(now)):
        nodes.append({**n, 'col': 3, 'row': bas, 'rows': 2})
        links.append({'from': 'appliance', 'to': n['id'],
                      'label': L('copie sur bande', 'tape copy') if n['kind'] == 'tape' else
                      L('réplique PCA', 'BCP replica'), 'state': n['state']})
        bas += 2
    nodes.append({**_appliance(now), 'col': 1, 'row': 0, 'rows': max(bas, 2)})
    for n in prod:
        st = n.get('_st') or {'state': 'off'}
        links.append({'from': n['id'], 'to': 'appliance', 'label': L('sauvegarde', 'backup'),
                      'state': st['state']})
    for n in prim:
        links.append({'from': 'appliance', 'to': n['id'], 'label': L('blocs chiffrés', 'encrypted blocks'),
                      'state': 'ko' if n['state'] == 'ko' else 'ok' if n['state'] in ('ok', 'warn') else 'off'})
    zones = [{'label': L('Production', 'Production'), 'nodes': [n['id'] for n in prod]},
             {'label': L('Site principal', 'Primary site'), 'nodes': [n['id'] for n in prim]},
             {'label': L('Hors site', 'Off-site'), 'nodes': [n['id'] for n in nodes if n['col'] == 3]}]
    return {'nodes': nodes, 'links': links, 'zones': [z for z in zones if z['nodes']], 'now': int(now)}


# ============================================================================================== rendu
FORMES = {  # pastille d'état : la forme change avec l'état (lisible sans les couleurs)
    'ok': '<circle cx="{x}" cy="{y}" r="5.5" class="ki-d ki-{e}"/>',
    'warn': '<path d="M{x} {y0}L{x1} {y1}H{x2}z" class="ki-d ki-{e}"/>',
    'ko': '<rect x="{xr}" y="{yr}" width="10" height="10" transform="rotate(45 {x} {y})" class="ki-d ki-{e}"/>',
    'off': '<circle cx="{x}" cy="{y}" r="5" class="ki-d ki-{e}"/>',
}


def _pastille(e: str, x: float, y: float) -> str:
    return FORMES[e].format(x=f'{x:.1f}', y=f'{y:.1f}', e=e, y0=f'{y - 6:.1f}', x1=f'{x + 6.5:.1f}',
                            y1=f'{y + 5:.1f}', x2=f'{x - 6.5:.1f}', xr=f'{x - 5:.1f}', yr=f'{y - 5:.1f}')


class SchemaInfra(ps.Schema):
    """Mise en page du composant commun ; rendu avec l'état des nœuds et des liens."""

    def __init__(self, m: dict, lang: str):
        self.m = m
        dep = {'id': 'infra', 'title': L('Infrastructure de sauvegarde', 'Backup infrastructure'),
               'nodes': [{k: n[k] for k in ('id', 'col', 'row', 'rows', 'label', 'icon')} |
                         {'sub': n.get('sub', [])[:2]} for n in m['nodes']],
               'links': [{'from': li['from'], 'to': li['to'], 'proto': 'autre', 'autre': li['label'], 'port': ''}
                         for li in m['links']],
               'zones': m['zones']}
        self.etats = {n['id']: n['state'] for n in m['nodes']}
        self.etats_liens = {(li['from'], li['to']): li['state'] for li in m['links']}
        super().__init__(dep, lang, {'icon_app': ICONE_KASTEL})

    def svg(self, autonome=False, style=False) -> str:
        lang = self.lang
        o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.W} {self.H}" width="{self.W}" '
             f'height="{self.H}" role="group" aria-label="{escape(ps.T(self.dep["title"], lang))}" '
             'class="ps-svg ki-svg">',
             '<defs>' + ''.join(
                 f'<marker id="ki-m-{e}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                 f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" class="ki-mk ki-{e}"/></marker>'
                 for e in ETATS) + '</defs>',
             f'<rect class="ps-fond" x="0" y="0" width="{self.W}" height="{self.H}"/>']
        for z in self.zones:
            x0, y0, x1, y1 = z['_r']
            o.append(f'<rect class="bx-zone" x="{x0}" y="{y0}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="6"/>')
            o.append(f'<text class="ps-t ps-z" x="{x0 + 12}" y="{y0 + 18}">{escape(z["_titre"])}</text>')
        for li in self.liens:
            ra, rb = self.nodes[li['from']]['_r'], self.nodes[li['to']]['_r']
            xa, xb = (ra[2], rb[0]) if ra[0] < rb[0] else (ra[0], rb[2])
            e = self.etats_liens.get((li['from'], li['to']), 'off')
            o.append(f'<path class="l ki-l ki-{e}" data-de="{escape(li["from"])}" data-vers="{escape(li["to"])}" '
                     f'd="M{xa:.1f} {li["_y"]}H{xb:.1f}" marker-end="url(#ki-m-{e})"/>')
        for n in self.nodes.values():
            x0, y0, x1, y1 = n['_r']
            e = self.etats.get(n['id'], 'off')
            titre = f'{n["_titre"]} — {LIB_ETAT[lang][e]}'
            o.append(f'<g class="ki-n ki-n-{e}" data-boite="{escape(n["id"])}" tabindex="0" role="button" '
                     f'aria-label="{escape(titre)}"><title>{escape(titre)}</title>')
            o.append(f'<rect class="bx ki-bx" x="{x0:.1f}" y="{y0}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="6"/>')
            haut = ps.F_TITRE + len(n['_lignes']) * (ps.F_TEXTE + 5)
            cy = y0 + (y1 - y0) / 2
            o.append(ps.icone(n.get('icon'), self.d, x0 + ps.PAD, cy))
            tx = x0 + ps.PAD + ps.larg_icone(n.get('icon')) + 10
            ty = cy - haut / 2 + ps.F_TITRE - 2
            o.append(f'<text class="ps-t ps-n" x="{tx:.1f}" y="{ty:.1f}">{escape(n["_titre"])}</text>')
            for i, s in enumerate(n['_lignes']):
                o.append(f'<text class="ps-t ps-s" x="{tx:.1f}" y="{ty + (i + 1) * (ps.F_TEXTE + 5):.1f}">'
                         f'{escape(s)}</text>')
            # pastille d'état posée sur l'icône (coin bas droit), cerclée du fond de la boîte
            bx, by = x0 + ps.PAD + ps.larg_icone(n.get('icon')) - 3, cy + 11
            o.append(f'<circle class="ki-halo" cx="{bx:.1f}" cy="{by:.1f}" r="8.5"/>' + _pastille(e, bx, by))
            o.append('</g>')
        for li in self.liens:
            g, y = li['_gap'], li['_y']
            e = self.etats_liens.get((li['from'], li['to']), 'off')
            w = ps.largeur(li['_texte'], ps.F_PILL, True) + 18
            cx = (self.xcol[g] + self.lc[g] + self.xcol[g + 1]) / 2
            o.append(f'<rect class="bx-pill ki-p ki-{e}" x="{cx - w / 2:.1f}" y="{y - 10}" width="{w:.1f}" '
                     f'height="20" rx="10"/>')
            o.append(f'<text class="ps-t ps-p" x="{cx:.1f}" y="{y + 4.3}" text-anchor="middle">'
                     f'{escape(li["_texte"])}</text>')
        o.append('</svg>')
        return ''.join(o)


# Couleurs d'état (contraste ≥ 3:1 sur les boîtes claires #ffffff et sombres #21333b, contrôlé par
# tests/test_infra_sauvegarde.py) ; vert, orange, rouge, gris, chacun avec une forme différente.
ETAT_CLAIR = {'ok': '#2f7a12', 'warn': '#a94400', 'ko': '#c0221a', 'off': '#66737d'}
ETAT_SOMBRE = {'ok': '#6cbf2c', 'warn': '#ff8c11', 'ko': '#ff6b5e', 'off': '#93a3ae'}


def _vars(p: dict) -> str:
    return ';'.join(f'--ki-{k}:{v}' for k, v in p.items())


def css() -> str:
    """Feuille du schéma : composant commun (palettes, boîtes, textes) + état des nœuds et des liens."""
    base = ps.css_ui()
    extra = (
        f'.psv{{{_vars(ETAT_CLAIR)}}}.psv.psv-dark{{{_vars(ETAT_SOMBRE)}}}'
        f'@media (prefers-color-scheme:dark){{.psv.psv-auto{{{_vars(ETAT_SOMBRE)}}}}}'
        + ''.join(f'.psv .ki-{e}{{stroke:var(--ki-{e})}}.psv .ki-d.ki-{e},.psv .ki-mk.ki-{e}{{fill:var(--ki-{e})}}'
                  for e in ETATS)
        + '.psv .ki-l{fill:none;stroke-width:2}.psv .ki-l.ki-off{stroke-dasharray:6 5;stroke-width:1.5}'
          '.psv .ki-halo{fill:var(--ps-bx)}.psv .ki-d{stroke:none}.psv .ki-d.ki-off{fill:none;stroke:var(--ki-off);stroke-width:2}'
          '.psv .ki-p{fill:var(--ps-pill);stroke-width:1.3}.psv .ki-p.ki-off{stroke-dasharray:4 3}'
          '.psv .ki-n{cursor:pointer;outline:none}.psv .ki-n:hover .ki-bx{stroke:var(--ps-tcp);stroke-width:1.5}'
          '.psv .ki-n:focus-visible .ki-bx,.psv .ki-n.ki-sel .ki-bx{stroke:var(--ps-tcp);stroke-width:2.5}'
          '.psv .ki-n-off .ki-bx{stroke-dasharray:5 4}'
          '.psv .ki-n-ko .ki-bx{stroke:var(--ki-ko);stroke-width:1.5}'
    )
    return base + extra


def _loc(v, lang: str):
    if isinstance(v, dict) and set(v) == {'fr', 'en'}:
        return v[lang]
    return v


def public(lang: str = 'fr', now: float | None = None, depots: list[dict] | None = None) -> dict:
    """Réponse de l'API : SVG (dans la langue demandée, thème par la classe psv-light / psv-dark du conteneur),
    feuille de style, détail traduit de chaque boîte, libellés des états."""
    if lang not in ps.LANGS:
        raise ValueError('langue : fr ou en')
    m = modele(now, depots)
    def txt(v):
        return propre(v) if isinstance(v, str) else v
    nodes = [{'id': n['id'], 'kind': n['kind'], 'label': propre(_loc(n['label'], lang)), 'state': n['state'],
              'state_label': LIB_ETAT[lang][n['state']],
              'detail': [{'k': _loc(d['k'], lang), 'v': txt(_loc(d['v'], lang)), 'type': d['type']}
                         for d in n['detail']]} for n in m['nodes']]
    return {'lang': lang, 'svg': SchemaInfra(m, lang).svg(), 'css': css(), 'nodes': nodes,
            'states': LIB_ETAT[lang], 'now': m['now']}


router = APIRouter(tags=['infrastructure'])


@router.get('/api/v1/infrastructure')
def infrastructure(lang: str = 'fr', _: auth.User = Depends(auth.need('reader'))):
    """Page Infrastructure › Infrastructure de sauvegarde : schéma généré depuis la configuration réelle."""
    if lang not in ps.LANGS:
        raise HTTPException(400, 'langue : fr ou en')
    try:
        return public(lang)
    except (sqlite3.Error, ValueError) as e:
        raise HTTPException(400, f'schéma de l\'infrastructure indisponible : {e}') from None

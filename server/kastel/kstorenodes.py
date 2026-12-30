# SPDX-License-Identifier: AGPL-3.0-or-later
"""Nœuds kstore (0.6.2) : kastel ajoute un kstore par son adresse et un jeton d'API, lui donne une fonction (dépôt de
sauvegarde, coffre immuable, copie hors site, cible de reprise, zone tampon) qui le paramètre, puis contrôle en
continu que l'état réel du nœud correspond à cette fonction.

Ce que kastel pilote sur le kstore (API REST de kstore, jeton « Bearer ks_… », certificat épinglé) :
- l'état désiré déclaratif de kstore (GET /api/state → POST /api/plan → POST /api/apply → GET /api/jobs/<id>) : volume
  (dataset ZFS, zvol ou volume LVM), export NFS ou cible iSCSI, compte de service, politique de snapshots ; kastel
  n'envoie jamais un plan qui demande une confirmation (suppression de volume, de données) ;
- le secret CHAP d'une cible iSCSI (POST /api/secrets/chap) ;
- le mot de passe SMB du compte de service d'un partage SMB : champ « secrets » ({"user:<compte>": …}) de /api/plan et
  /api/apply, jamais écrit dans l'état désiré ;
- ses propres jetons (POST /api/access/tokens, DELETE /api/access/tokens/<id>) : le coffre immuable remplace le jeton
  administrateur par un jeton en lecture seule.

Cluster haute disponibilité à 2 nœuds : la base de l'API de kstore (comptes, jetons) est propre à chaque nœud (seul le
disque des données est répliqué) ; kastel garde donc UN JETON PAR NŒUD, chacun envoyé seulement au nœud qui l'a créé
(et à son certificat épinglé). Le coffre immuable remplace le jeton Administrateur des deux nœuds.
Lecture (rôle Lecture suffisant) : /api/health, /api/v1/me, /api/host, /api/ha, /api/observe, /api/ha/maj-cluster,
/api/updates/last.

Nommage (spécification docs/idee-kastel-noeuds-kstore-2026-12-26.md) : kastel-<fonction>-<site>-<nn>, en minuscules,
modifiable avant validation, unique sur le nœud et dans kastel ; le même nom sert au volume, à l'export ou à la cible,
à la politique de snapshots, au dépôt kastel. Compte de service : svc-kastel-<fonction>. Cible iSCSI :
iqn.<année-mois>.<domaine inversé>:kastel-<fonction>-<nn>.

Coffre immuable : un seul par nœud, jamais avec une autre fonction ; système immuable de kstore (mode maintenance)
et horloge synchronisée exigés ; snapshots quotidiens gardés N jours sur le kstore ; une fois le paramétrage fait,
kastel crée un jeton Lecture, supprime son jeton Administrateur et garde seulement l'écriture NFS des sauvegardes :
ni suppression des snapshots ni réduction de la rétention depuis kastel (le rôle Opérateur de kstore suffirait à
supprimer un snapshot)."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time

from . import adresses, config, db, jobs

CONTROLE_S = 900                 # contrôle de conformité : toutes les 15 minutes
ECHANTILLON_S = 3600             # un relevé d'occupation par heure et par fonction pour la prévision
GARDE_ECHANTILLONS_S = 90 * 86400
ALERTE_PCT = 85                  # occupation qui déclenche l'alerte de remplissage
ALERTE_JOURS = 30                # remplissage estimé à moins de N jours : alerte
JETON_JOURS = 730                # durée du jeton Lecture créé pour un coffre immuable (maximum de kstore)
JETON_ALERTE_S = 30 * 86400
JOB_MAX_S = 1800
REPONSE_MAX = 16 << 20
SRV = '/srv/kstore'

FONCTIONS = {
    'depot': {'label': 'Dépôt de sauvegarde', 'protocoles': ('nfs',), 'depot': True},
    'immuable': {'label': 'Coffre immuable', 'protocoles': ('nfs',), 'depot': True},
    'horssite': {'label': 'Copie hors site', 'protocoles': ('nfs',), 'depot': True},
    'reprise': {'label': 'Cible de reprise', 'protocoles': ('nfs', 'iscsi', 'smb'), 'depot': False},
    'tampon': {'label': 'Zone tampon', 'protocoles': ('nfs', 'smb'), 'depot': False},
}
SERVICE_DU_PROTOCOLE = {'nfs': 'nfs', 'smb': 'smb', 'iscsi': 'iscsi'}
QUOTAS = ('refquota', 'quota')     # ZFS : données du partage seules, ou snapshots compris (OpenZFS zfsprops(7))

HOTE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$')
NOM_NOEUD = re.compile(r'^[a-z0-9][a-z0-9.-]{0,62}$')
SITE = re.compile(r'^[a-z0-9]{1,8}$')
NOM = re.compile(r'^[a-z][a-z0-9-]{0,30}$')          # NOM de kstore (volume, politique) ∩ nom de dépôt kastel
SUPPORT = re.compile(r'^(zpool|vg):([a-z][a-z0-9-]{0,30})$')
IQN = re.compile(r'^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$')
EMPREINTE = re.compile(r'^([0-9A-F]{2}:){31}[0-9A-F]{2}$')
JETON = re.compile(r'^ks_([0-9a-f]{6,32})_[A-Za-z0-9_-]{20,100}$')
# principal SMB de kstore (groupe local ou DOMAINE\\groupe) ; « $ » (compte ordinateur) n'y est pas admis par kstore :
# les hôtes Hyper-V sont donnés par un groupe AD qui contient leurs comptes ordinateur
PRINCIPAL = re.compile(r'^(?:[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\)?[A-Za-z0-9_][A-Za-z0-9 _.-]{0,63}$')


class KstoreError(RuntimeError):
    pass


class PairAConfirmer(KstoreError):
    """Nœud d'un cluster haute disponibilité : l'empreinte du certificat du second nœud doit être confirmée."""

    def __init__(self, peer_host: str, peer_fingerprint: str):
        super().__init__(f'cluster haute disponibilité : confirmer l\'empreinte du nœud {peer_host}')
        self.peer_host, self.peer_fingerprint = peer_host, peer_fingerprint


# ---------------------------------------------------------------------------------------------- outils purs
def fmt_fp(hexd: str) -> str:
    h = hexd.replace(':', '').upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def site_defaut(hostname: str) -> str:
    m = re.search(r'(\d{2}[a-z])$', hostname or '')
    return m.group(1) if m else '01a'


def nom_propose(fonction: str, site: str, pris: set[str]) -> str:
    for nn in range(1, 100):
        n = f'kastel-{fonction}-{site}-{nn:02d}'
        if n not in pris:
            return n
    raise KstoreError(f'plus de numéro libre pour kastel-{fonction}-{site}')


def domaine_inverse(fqdn: str) -> str:
    parts = [p for p in (fqdn or '').lower().split('.')[1:] if p]
    if not parts or not all(re.fullmatch(r'[a-z0-9-]{1,63}', p) for p in parts):
        parts = ['kastel', 'local']
    return '.'.join(reversed(parts))


def iqn_propose(fonction: str, nom: str, fqdn: str, maintenant: float | None = None) -> str:
    nn = nom.rsplit('-', 1)[-1] if re.search(r'-\d{2}$', nom) else '01'
    return f'iqn.{time.strftime("%Y-%m", time.localtime(maintenant or time.time()))}.{domaine_inverse(fqdn)}' \
           f':kastel-{fonction}-{nn}'


def _ip_valide(v: str) -> str:
    try:
        return adresses.ip(v)
    except ValueError:
        raise KstoreError(f'adresse de l\'appliance {v!r} invalide (adresse IP attendue)') from None


def hote_nfs(h: str) -> str:
    """Client NFS sous la forme rendue par kstore (NfsClient : réseau normalisé, ex. 192.0.2.10/32) ; « * » tel quel."""
    if h == '*':
        return h
    try:
        return str(ipaddress.ip_network(h, strict=False))
    except ValueError:
        return h


def prefixe_client(c: str) -> None:
    """Client supplémentaire d'une cible de reprise NFS (rw, no_root_squash) : adresse ou petit réseau seulement."""
    try:
        net = ipaddress.ip_network(c, strict=False)
    except ValueError:
        raise KstoreError(f'client {c} : adresse ou réseau CIDR attendu') from None
    if net.prefixlen < (24 if net.version == 4 else 64):
        raise KstoreError(f'client {c} : réseau trop large (/24 en IPv4, /64 en IPv6 au plus), donner les hyperviseurs')


def compte_service(fonction: str) -> str:
    return f'svc-kastel-{fonction}'


def noms_pris(desired: dict) -> set[str]:
    """Noms déjà utilisés sur le nœud (volumes, partages SMB, politiques de snapshots, suffixes des cibles iSCSI)."""
    pris = {v['name'] for v in desired.get('volumes', [])}
    pris |= {s['name'].lower() for s in desired.get('smb_shares', [])}
    pris |= {p['name'] for p in desired.get('snapshot_policies', [])}
    pris |= {t['iqn'].rsplit(':', 1)[-1] for t in desired.get('iscsi_targets', []) if ':' in t['iqn']}
    return pris


def supports(desired: dict, observe: dict) -> list[dict]:
    """Supports possibles d'un volume : pools ZFS et groupes LVM déclarés sur le nœud, avec la place libre lue."""
    out = []
    for p in desired.get('zpools', []):
        o = (observe.get('zpools') or {}).get(p['name'], {})
        out.append({'id': f'zpool:{p["name"]}', 'kind': 'zpool', 'name': p['name'], 'free': o.get('free'),
                    'size': o.get('size'), 'snapshots': True})
    for g in desired.get('volume_groups', []):
        o = (observe.get('vgs') or {}).get(g['name'], {})
        thin = bool(g.get('thin_pool'))
        out.append({'id': f'vg:{g["name"]}', 'kind': 'vg', 'name': g['name'], 'free': o.get('free'),
                    'size': o.get('size'), 'thin': thin, 'snapshots': thin})
    return out


def _uid_libre(desired: dict) -> int:
    pris = {u['uid'] for u in desired.get('users', [])}
    for uid in range(10900, 60000):
        if uid not in pris:
            return uid
    raise KstoreError('plus d\'UID libre sur le nœud')


def _assurer_service(d: dict, proto: str) -> None:
    """Service de partage de la fonction : s'il est déclaré arrêté sur le nœud, il est rallumé (jamais arrêté)."""
    for s in d.get('services', []):
        if s.get('name') == SERVICE_DU_PROTOCOLE[proto] and not s.get('enabled'):
            s['enabled'] = True


def appliquer_fonction(desired: dict, f: dict, kastel_ip: str) -> dict:
    """État désiré du kstore avec la fonction f en place (« assurer » : ajoute ce qui manque, ne retire rien, ne
    remplace pas un objet de même nom). f : function, name, protocol, support, size_gib, params.

    Volume : dataset ZFS (taille = quota : refquota par défaut, ou quota snapshots compris ; réservation facultative),
    zvol pour une cible iSCSI, ou volume LVM. Compression lz4 sur ZFS (bloc stocké tel quel s'il ne gagne pas assez,
    zfsprops(7)) ; déduplication jamais (les dépôts kastel sont déjà dédupliqués, compressés et chiffrés)."""
    d = copy.deepcopy(desired)
    for k in ('volumes', 'users', 'nfs_exports', 'iscsi_targets', 'snapshot_policies', 'smb_shares'):
        d.setdefault(k, [])
    nom, fn, p = f['name'], f['function'], f.get('params') or {}
    m = SUPPORT.fullmatch(f['support'])
    if not m:
        raise KstoreError('support invalide (zpool:<nom> ou vg:<nom>)')
    proto = f['protocol']
    bloc = proto == 'iscsi'
    if not any(v['name'] == nom for v in d['volumes']):
        if (bloc or m.group(1) == 'vg') and not f.get('size_gib'):
            raise KstoreError('taille requise (volume LVM ou volume bloc iSCSI)')
        v = {'name': nom}
        if m.group(1) == 'zpool':
            v.update(zpool=m.group(2), fs='none' if bloc else 'zfs', compression='lz4')
            if not bloc:
                if p.get('quota_mode', 'refquota') != 'refquota':
                    v['zfs_quota'] = p['quota_mode']
                if p.get('reserve_gib'):
                    v['reserve_gib'] = int(p['reserve_gib'])
        else:
            v.update(vg=m.group(2), fs='none' if bloc else 'xfs', thin=bool(p.get('thin')))
        if f.get('size_gib'):
            v['size_gib'] = f['size_gib']
        d['volumes'].append(v)
    svc = compte_service(fn)
    u = next((u for u in d['users'] if u['name'] == svc), None)
    if u is None:
        d['users'].append({'name': svc, 'uid': _uid_libre(d), 'comment': f'compte de service kastel {fn}',
                           'smb': proto == 'smb'})
    elif proto == 'smb':
        u['smb'] = True
        u['disabled'] = False
    _assurer_service(d, proto)
    if bloc:
        iqn = p['iqn']
        t = next((t for t in d['iscsi_targets'] if t['iqn'] == iqn), None)
        if t is not None and t.get('chap_user') != svc:
            raise KstoreError(f'cible {iqn} déjà présente sur le nœud et non créée par kastel')
        if t is None:
            t = {'iqn': iqn, 'auth': 'chap', 'chap_user': svc, 'chap_secret': f'chap-{nom}',
                 'luns': [{'lun': 0, 'volume': nom}], 'acls': []}
            d['iscsi_targets'].append(t)
        acls = t.setdefault('acls', [])
        for ini in p.get('initiators', []):
            if not any(a['initiator'] == ini for a in acls):
                acls.append({'initiator': ini, 'luns': [0]})
    elif proto == 'smb':
        s = next((s for s in d['smb_shares'] if s['name'].lower() == nom), None)
        if s is not None and s.get('comment') != f'kastel {fn}':
            raise KstoreError(f'partage SMB {nom} déjà présent sur le nœud et non créé par kastel (choisir un autre nom)')
        if s is None:
            # partage masqué (pas dans la liste du serveur), jamais invité, sans corbeille ni versions précédentes :
            # le contenu est géré par kastel ou par les hôtes Hyper-V
            s = {'name': nom, 'volume': nom, 'subpath': '', 'comment': f'kastel {fn}', 'browseable': False,
                 'read_only': False, 'abe': True, 'guest_ok': False, 'acl': []}
            d['smb_shares'].append(s)
        acl = s.setdefault('acl', [])
        for pr, kind in [(svc, 'user')] + [(x, 'group') for x in p.get('smb_principals', [])]:
            if not any(a['principal'].lower() == pr.lower() for a in acl):
                acl.append({'principal': pr, 'kind': kind, 'perm': 'full'})
    else:
        clients = [kastel_ip] + [c for c in p.get('clients', []) if hote_nfs(c) != hote_nfs(kastel_ip)]
        e = next((e for e in d['nfs_exports'] if e['volume'] == nom and not e.get('subpath')), None)
        if e is None:
            e = {'volume': nom, 'subpath': '', 'clients': []}
            d['nfs_exports'].append(e)
        elif not _export_de_kastel(e, kastel_ip, p):
            raise KstoreError(f'volume {nom} déjà exporté pour d\'autres clients sur le nœud : kastel ne reprend pas '
                              'un export qu\'il n\'a pas créé (choisir un autre nom)')
        for c in clients:
            if not any(hote_nfs(x['host']) == hote_nfs(c) for x in e['clients']):
                # kastel écrit en root (montage NFS 4 de l'appliance) ; un hyperviseur aussi (datastore NFS)
                e['clients'].append({'host': c, 'access': 'rw', 'squash': 'no_root_squash', 'sec': 'sys'})
    if fn == 'immuable' and not any(x['name'] == nom for x in d['snapshot_policies']):
        d['snapshot_policies'].append({'name': nom, 'volume': nom, 'schedule': 'daily', 'at': p.get('at', '23:30'),
                                       'keep': int(p['retention_days'])})
    return d


def _export_de_kastel(e: dict, kastel_ip: str, p: dict) -> bool:
    """Export créé par kastel : tous ses clients sont l'appliance ou les clients déclarés de la fonction."""
    permis = {hote_nfs(kastel_ip)} | {hote_nfs(c) for c in p.get('clients', [])}
    return all(hote_nfs(c['host']) in permis for c in e.get('clients', []))


def retirer_fonction(desired: dict, f: dict, compte_libre: bool = False, kastel_ip: str | None = None) -> dict:
    """Retire l'export, la cible, le partage SMB et la politique de snapshots de la fonction ; le volume et ses données
    restent (kastel n'envoie jamais de suppression de volume ni de compte : kstore les fait confirmer). compte_libre :
    plus aucune fonction du nœud n'utilise le compte de service, son accès SMB est désactivé (le compte reste)."""
    d = copy.deepcopy(desired)
    nom, p = f['name'], f.get('params') or {}
    svc = compte_service(f.get('function', ''))
    # seulement ce que kastel a créé (revue de sécurité A3) : un export d'un autre usage, un partage ou une cible
    # homonymes restent
    d['nfs_exports'] = [e for e in d.get('nfs_exports', []) if e['volume'] != nom or e.get('subpath') or
                        (kastel_ip is not None and not _export_de_kastel(e, kastel_ip, p))]
    iqn = p.get('iqn')
    d['iscsi_targets'] = [t for t in d.get('iscsi_targets', []) if t['iqn'] != iqn or t.get('chap_user') != svc]
    if 'smb_shares' in d:
        d['smb_shares'] = [s for s in d['smb_shares'] if s['name'].lower() != nom or
                           s.get('comment') != f'kastel {f.get("function")}']
    d['snapshot_policies'] = [p for p in d.get('snapshot_policies', []) if p['name'] != nom]
    if compte_libre:
        for u in d.get('users', []):
            if u['name'] == compte_service(f['function']) and u.get('smb', True):
                u['disabled'] = True
    return d


def occupation(observe: dict, nom: str) -> tuple[int, int] | None:
    v = (observe.get('volumes') or {}).get(nom)
    if not v:
        return None
    used = v.get('used') or 0
    size = v.get('fs_size') or v.get('size') or ((v.get('used') or 0) + (v.get('avail') or 0))
    return (int(used), int(size)) if size else None


def ecarts(desired: dict, observe: dict, f: dict, kastel_ip: str) -> list[str]:
    """Écarts entre l'état réel du nœud et la fonction f (vide : conforme)."""
    out = []
    nom, p = f['name'], f.get('params') or {}
    vol = next((v for v in desired.get('volumes', []) if v['name'] == nom), None)
    if not vol:
        out.append(f'volume {nom} absent de la configuration du nœud')
    else:
        o = (observe.get('volumes') or {}).get(nom)
        if not o:
            out.append(f'volume {nom} absent du nœud')
        elif f['protocol'] != 'iscsi' and o.get('mounted') is False:
            out.append(f'volume {nom} non monté')
        if f.get('size_gib') and vol.get('size_gib') and vol['size_gib'] < f['size_gib']:
            out.append(f'taille (quota) de {nom} réduite sur le nœud : {vol["size_gib"]} Gio au lieu de '
                       f'{f["size_gib"]} Gio')
        if p.get('quota_mode') == 'quota' and vol.get('zfs_quota', 'refquota') != 'quota':
            out.append(f'quota de {nom} : snapshots plus comptés (refquota au lieu de quota)')
    svc = compte_service(f['function'])
    u = next((u for u in desired.get('users', []) if u['name'] == svc), None)
    if not u:
        out.append(f'compte de service {svc} absent')
    elif f['protocol'] == 'smb' and (not u.get('smb', True) or u.get('disabled')):
        out.append(f'compte de service {svc} : accès SMB désactivé')
    serv = next((s for s in desired.get('services', []) if s.get('name') == SERVICE_DU_PROTOCOLE[f['protocol']]),
                None)
    if serv is not None and not serv.get('enabled'):
        out.append(f'service {serv["name"]} arrêté sur le nœud')
    if f['protocol'] == 'iscsi':
        t = next((t for t in desired.get('iscsi_targets', []) if t['iqn'] == p.get('iqn')), None)
        if not t:
            out.append(f'cible iSCSI {p.get("iqn")} absente')
        else:
            if not any(lun['volume'] == nom for lun in t.get('luns', [])):
                out.append(f'cible iSCSI {p.get("iqn")} : LUN du volume {nom} absente')
            if t.get('auth') == 'none':
                out.append(f'cible iSCSI {p.get("iqn")} sans authentification CHAP')
            manque = set(p.get('initiators', [])) - {a['initiator'] for a in t.get('acls', [])}
            if manque:
                out.append('cible iSCSI : initiateurs absents des ACL : ' + ', '.join(sorted(manque)))
    elif f['protocol'] == 'smb':
        s = next((s for s in desired.get('smb_shares', []) if s['name'].lower() == nom), None)
        if not s:
            out.append(f'partage SMB {nom} absent')
        else:
            if s.get('volume') != nom or s.get('subpath'):
                out.append(f'partage SMB {nom} : ne pointe plus sur le volume {nom}')
            if s.get('read_only'):
                out.append(f'partage SMB {nom} en lecture seule')
            if s.get('guest_ok'):
                out.append(f'partage SMB {nom} ouvert aux invités')
            droits = {a['principal'].lower(): a.get('perm') for a in s.get('acl', [])}
            for pr in [svc] + list(p.get('smb_principals', [])):
                if droits.get(pr.lower()) != 'full':
                    out.append(f'partage SMB {nom} : contrôle total absent pour {pr}')
    else:
        e = next((e for e in desired.get('nfs_exports', []) if e['volume'] == nom and not e.get('subpath')), None)
        if not e:
            out.append(f'export NFS de {nom} absent')
        else:
            attendus = [kastel_ip] + list(p.get('clients', []))
            hotes = {hote_nfs(c['host']): c for c in e.get('clients', [])}
            for c in attendus:
                if hote_nfs(c) not in hotes:
                    out.append(f'export NFS de {nom} : client {c} absent')
                elif hotes[hote_nfs(c)].get('access') != 'rw':
                    out.append(f'export NFS de {nom} : client {c} en lecture seule')
            if f['function'] == 'immuable':
                if '*' in hotes:
                    out.append(f'export NFS de {nom} ouvert à tous (*)')
                extra = sorted(set(hotes) - {hote_nfs(kastel_ip), '*'})
                if extra:
                    out.append(f'export du coffre {nom} élargi à ' + ', '.join(extra))
    if f['function'] == 'immuable':
        sous = [e.get('subpath') for e in desired.get('nfs_exports', []) if e['volume'] == nom and e.get('subpath')]
        if sous:
            out.append(f'coffre {nom} : autre export d\'un sous-dossier ({", ".join(sous)})')
        if any(x.get('volume') == nom for x in desired.get('smb_shares', [])):
            out.append(f'coffre {nom} exposé en SMB')
        s3 = desired.get('s3') or {}
        if any((b or {}).get('volume') == nom for b in (s3.get('buckets') or [] if isinstance(s3, dict) else [])):
            out.append(f'coffre {nom} exposé en S3')
    if f['function'] == 'immuable':
        pol = next((x for x in desired.get('snapshot_policies', []) if x['name'] == nom), None)
        if not pol:
            out.append(f'politique de snapshots {nom} absente : rétention non tenue')
        elif pol.get('volume') != nom:
            out.append(f'politique de snapshots {nom} : pointe sur le volume {pol.get("volume")} au lieu de {nom}')
        elif pol.get('keep', 0) < int(p.get('retention_days', 0)) or pol.get('schedule') != 'daily':
            out.append(f'rétention réduite sur le nœud : {pol.get("keep")} snapshots '
                       f'({pol.get("schedule")}) au lieu de {p.get("retention_days")} jours')
    u = occupation(observe, nom)
    if u and u[1] and u[0] * 100 >= int(p.get('alerte_pct', ALERTE_PCT)) * u[1]:
        out.append(f'volume {nom} rempli à {u[0] * 100 // u[1]} %')
    return out


def prevision(samples: list[tuple[int, int, int]], maintenant: float) -> int | None:
    """Date estimée du remplissage (régression linéaire de l'occupation sur 30 jours) ; None : pas de croissance ou
    pas assez de relevés (2 relevés espacés d'au moins un jour)."""
    pts = [(ts, used, size) for ts, used, size in samples if ts >= maintenant - 30 * 86400]
    if len(pts) < 2 or pts[-1][0] - pts[0][0] < 86400:
        return None
    n = len(pts)
    mx = sum(t for t, _, _ in pts) / n
    my = sum(u for _, u, _ in pts) / n
    den = sum((t - mx) ** 2 for t, _, _ in pts)
    if not den:
        return None
    pente = sum((t - mx) * (u - my) for t, u, _ in pts) / den        # octets par seconde
    if pente <= 0:
        return None
    t_dernier, u_dernier, taille = pts[-1]
    return int(t_dernier + max(0, taille - u_dernier) / pente)


# ---------------------------------------------------------------------------------------------- transport HTTPS
def probe(host: str, port: int = 443) -> str:
    """Empreinte SHA-256 du certificat présenté (à comparer avec celle du kstore avant de l'épingler)."""
    from .vsphere import fetch_thumbprint
    try:
        return fetch_thumbprint(host.strip('[]'), port)[0]
    except OSError as e:
        raise KstoreError(f'{host}:{port} injoignable : {e}') from None


def adresse_locale(vers: str) -> str:
    """Adresse de l'appliance vue par le nœud (route vers cette adresse) : le client NFS autorisé."""
    fam = socket.AF_INET6 if ':' in vers else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.connect((vers.strip('[]'), 2049))        # UDP : aucun paquet envoyé, seule la route est choisie
        return s.getsockname()[0]
    except OSError as e:
        raise KstoreError(f'route vers {vers} introuvable : {e} (donner l\'adresse de kastel vue par le nœud)') from None
    finally:
        s.close()


def _https(host: str, port: int, pins: list[str], method: str, path: str, token: str, body, timeout: float):
    """Une requête HTTPS : certificat comparé aux empreintes épinglées sur la connexion elle-même, AVANT l'envoi du
    jeton (pas de seconde connexion de contrôle)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host.strip('[]'), port, timeout=timeout, context=ctx)
    try:
        conn.connect()
        fp = fmt_fp(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest())
        if fp not in pins:
            raise KstoreError(f'certificat de {host}:{port} inattendu ({fp}) : connexion refusée')
        data = json.dumps(body).encode() if body is not None else None
        hd = {'Authorization': f'Bearer {token}', 'Accept': 'application/json'}
        if data is not None:
            hd['Content-Type'] = 'application/json'
        sock = conn.sock                 # gardé : getresponse() peut lâcher conn.sock (Connection: close)
        conn.request(method, path, body=data, headers=hd)
        r = conn.getresponse()
        # échéance de TOUTE la réponse (revue de sécurité, X4/S10) : le délai du socket ne vaut que par lecture, un
        # nœud ou un relais qui envoie un octet à la fois ne doit pas bloquer le planificateur
        fin = time.monotonic() + timeout
        morceaux, total = [], 0
        while True:
            reste = fin - time.monotonic()
            if reste <= 0:
                raise KstoreError(f'kstore {host}:{port} : réponse trop lente (plus de {int(timeout)} s)')
            if r.isclosed():                 # réponse entière déjà lue (longueur connue)
                break
            with contextlib.suppress(OSError):
                sock.settimeout(reste)
            try:
                b = r.read1(1 << 16)
            except TimeoutError:
                raise KstoreError(f'kstore {host}:{port} : réponse trop lente (plus de {int(timeout)} s)') from None
            if not b:
                break
            total += len(b)
            if total > REPONSE_MAX:
                raise KstoreError(f'réponse de {host} trop grande')
            morceaux.append(b)
        raw = b''.join(morceaux)
        try:
            out = json.loads(raw.decode() or 'null')
        except (ValueError, RecursionError):
            out = {'detail': raw.decode(errors='replace')[:300]}
        return r.status, out
    except (OSError, http.client.HTTPException) as e:
        raise KstoreError(f'kstore {host}:{port} injoignable : {e}') from None
    finally:
        conn.close()


TRANSPORT = _https          # remplacé par un kstore simulé dans les tests
_dormir = time.sleep


def _detail(out) -> str:
    d = out.get('detail', out) if isinstance(out, dict) else out
    if isinstance(d, dict):
        d = d.get('message') or d.get('key') or json.dumps(d, ensure_ascii=False)
    return str(d)[:500]


class Client:
    """Client de l'API d'un nœud kstore. Cluster haute disponibilité à 2 nœuds : un jeton par nœud (la base des jetons
    de kstore n'est pas répliquée), chacun envoyé seulement à son nœud ; les modifications vont au nœud actif (le
    passif les refuse), lu par GET /api/ha sur chaque nœud."""

    def __init__(self, node: dict, token: str | None = None, peer_token: str | None = None):
        self.node = node
        tok = token or db.read_secret(f'kstore-token-{node["id"]}')
        if not tok:
            raise KstoreError(f'jeton d\'API du nœud {node["name"]} absent')
        self.pins = [x for x in (node['fingerprint'], node.get('peer_fingerprint')) if x]
        self.hosts = [x for x in (node['host'], node.get('peer_host')) if x]
        self.tokens = {node['host']: tok}
        if node.get('peer_host'):
            self.tokens[node['peer_host']] = peer_token or db.read_secret(f'kstore-token-{node["id"]}-pair')
        self._actif: str | None = None

    def _pin(self, host: str) -> list[str]:
        """Empreinte attendue de CE nœud seulement : le jeton d'un nœud n'est jamais présenté au certificat de l'autre."""
        if host == self.node['host']:
            return [self.node['fingerprint']]
        return [self.node.get('peer_fingerprint') or '']

    def _call(self, host: str, method: str, path: str, body=None, timeout: float = 60):
        tok = self.tokens.get(host)
        if not tok:
            raise KstoreError(f'jeton d\'API du nœud {host} absent (cluster haute disponibilité : un jeton par nœud)')
        st, out = TRANSPORT(host, self.node['port'], self._pin(host), method, path, tok, body, timeout)
        if st >= 400:
            raise KstoreError(f'kstore {self.node["name"]} ({host}) : {method} {path} refusé ({st}) : {_detail(out)}')
        return out

    def actif(self) -> str:
        if self._actif:
            return self._actif
        if len(self.hosts) == 1:
            self._actif = self.hosts[0]
            return self._actif
        erreurs = []
        for h in self.hosts:
            try:
                st = (self._call(h, 'GET', '/api/ha', timeout=20) or {}).get('agent') or {}
            except KstoreError as e:
                erreurs.append(str(e))
                continue
            if st.get('enabled') and st.get('role') == 'active':
                self._actif = h
                return h
            if not st.get('enabled'):
                erreurs.append(f'{h} : haute disponibilité désactivée (cluster dissous ?)')
        raise KstoreError('aucun nœud actif joignable : ' + ('; '.join(erreurs) or 'deux nœuds passifs'))

    def get(self, path: str, timeout: float = 60, hote: str | None = None):
        return self._call(hote or self.actif(), 'GET', path, timeout=timeout)

    def post(self, path: str, body=None, timeout: float = 120, hote: str | None = None):
        return self._call(hote or self.actif(), 'POST', path, body if body is not None else {}, timeout=timeout)

    def delete(self, path: str, hote: str | None = None):
        return self._call(hote or self.actif(), 'DELETE', path)

    def appliquer(self, desired: dict, raison: str, log=None, secrets_kstore: dict | None = None) -> list[str]:
        """plan puis apply de l'état désiré ; refus si kstore demande une confirmation (action destructive).
        secrets_kstore : mots de passe SMB ({"user:<compte>": …}), envoyés au plan et à l'application seulement."""
        log = log or (lambda m: None)
        extra = {'secrets': secrets_kstore} if secrets_kstore else {}
        plan = self.post('/api/plan', {'desired': desired, **extra}, timeout=300)
        titres = [u.get('title', '?') for u in plan.get('units', [])]
        if plan.get('confirm'):
            raise KstoreError('le plan de kstore demande une confirmation (' + ', '.join(plan['confirm']) +
                              ') : kastel n\'applique jamais une action destructive')
        if not titres:
            log('kstore : rien à changer')
            return []
        for t in titres:
            log(f'kstore : {t}')
        jid = self.post('/api/apply', {'desired': desired, 'hash': plan['hash'], 'plan': plan,
                                       'reason': raison[:200], **extra})['job']
        fin = time.time() + JOB_MAX_S
        while True:
            j = self.get(f'/api/jobs/{jid}')
            if j.get('state') != 'running':
                break
            if time.time() > fin:
                raise KstoreError(f'application sur {self.node["name"]} : pas finie après {JOB_MAX_S // 60} min')
            _dormir(2)
        res = j.get('result') or {}
        if j.get('state') != 'done' or res.get('result') != 'applied':
            raise KstoreError(f'application refusée par {self.node["name"]} : '
                              f'{res.get("error") or j.get("state")}' +
                              (' (retour arrière fait)' if j.get('state') == 'rolled_back' else ''))
        return titres


def roles(n: dict) -> dict[str, str]:
    """Rôle du jeton de kastel sur chaque nœud (adresse → admin / reader)."""
    out = {n['host']: n['token_role']}
    if n.get('peer_host'):
        out[n['peer_host']] = n.get('peer_token_role') or 'admin'
    return out


def droits_admin(n: dict) -> bool:
    """kastel administre le nœud : jeton Administrateur sur chacun des nœuds du cluster."""
    return all(r == 'admin' for r in roles(n).values())


# ---------------------------------------------------------------------------------------------- nœuds
def get(nid: str) -> dict:
    r = db.one('SELECT * FROM kstore_node WHERE id=?', (nid,))
    if not r:
        raise KstoreError('nœud kstore inconnu')
    return r


def get_fonction(fid: str) -> dict:
    r = db.one('SELECT * FROM kstore_function WHERE id=?', (fid,))
    if not r:
        raise KstoreError('fonction inconnue')
    r['params'] = json.loads(r['params'] or '{}')
    return r


def _fonctions(nid: str) -> list[dict]:
    out = []
    for f in db.q('SELECT * FROM kstore_function WHERE node_id=? ORDER BY created', (nid,)):
        f['params'] = json.loads(f['params'] or '{}')
        out.append(f)
    return out


def _points(rid: str | None) -> int:
    if not rid:
        return 0
    return db.one('SELECT COUNT(*) n FROM point WHERE repository_id=? AND forgotten IS NULL', (rid,))['n']


def public_fonction(f: dict) -> dict:
    p = dict(f['params'])
    d = {k: f[k] for k in ('id', 'node_id', 'function', 'name', 'protocol', 'support', 'size_gib', 'repository_id',
                           'state', 'error', 'checked', 'created')}
    d['label'] = FONCTIONS.get(f['function'], {}).get('label', f['function'])
    d['params'] = p
    d['gaps'] = json.loads(f['gaps'] or '[]')
    d['service_account'] = compte_service(f['function'])
    d['points'] = _points(f['repository_id'])
    rep = db.one('SELECT name FROM repository WHERE id=?', (f['repository_id'],)) if f['repository_id'] else None
    d['repository'] = rep['name'] if rep else None
    s = [(r['ts'], r['used'], r['size']) for r in
         db.q('SELECT ts, used, size FROM kstore_usage WHERE function_id=? ORDER BY ts', (f['id'],))]
    d['usage'] = {'used': s[-1][1], 'size': s[-1][2], 'at': s[-1][0]} if s else None
    d['full_at'] = prevision(s, time.time())
    if f['protocol'] == 'iscsi':
        d['chap_set'] = bool(db.read_secret(f'kstore-chap-{f["id"]}'))
    if f['protocol'] == 'smb':
        n = db.one('SELECT id FROM kstore_node WHERE id=?', (f['node_id'],))
        d['smb_set'] = bool(n and db.read_secret(_cle_smb(n, f)))
    return d


def public(n: dict) -> dict:
    d = {k: n[k] for k in ('id', 'name', 'host', 'port', 'fingerprint', 'peer_host', 'peer_fingerprint', 'data_host',
                           'kastel_address', 'site', 'version', 'token_role', 'token_expires', 'state', 'checked',
                           'last_error', 'created')}
    d['peer_token_role'] = (n.get('peer_token_role') or 'admin') if n['peer_host'] else None
    d['peer_token_expires'] = n.get('peer_token_expires') if n['peer_host'] else None
    d['tokens'] = [{'host': n['host'], 'role': n['token_role'], 'expires': n['token_expires']}]
    if n['peer_host']:
        d['tokens'].append({'host': n['peer_host'], 'role': d['peer_token_role'], 'expires': d['peer_token_expires'],
                            'set': bool(db.read_secret(f'kstore-token-{n["id"]}-pair'))})
    d['ha'] = json.loads(n['ha'] or '{}')
    d['immutable_os'] = bool(n['immutable_os'])
    d['gaps'] = json.loads(n['gaps'] or '[]')
    d['admin_rights'] = droits_admin(n)
    d['functions'] = [public_fonction(f) for f in _fonctions(n['id'])]
    d['url'] = f'https://{n["host"]}' + (f':{n["port"]}' if n['port'] != 443 else '') + '/'
    return d


def liste() -> list[dict]:
    return [public(n) for n in db.q('SELECT * FROM kstore_node ORDER BY name')]


def _infos(c: Client, hote: str | None = None) -> dict:
    """Contrôles de l'ajout : version, santé, rôle du jeton, système immuable, horloge, haute disponibilité."""
    sante = c.get('/api/health', hote=hote)
    v = sante.get('version', '')
    if sante.get('agent') not in (None, 'ok'):
        raise KstoreError(f'kstore {v} en mauvaise santé : moteur {sante.get("agent")}')
    if not VERSION_LUE.fullmatch(v):
        raise KstoreError('version du kstore illisible')
    me = c.get('/api/v1/me', hote=hote)
    # ce que kastel utilise (système immuable, jetons par rôle) se lit dans la réponse, jamais dans le numéro : ceux de
    # kstore sont repartis de 0.0.1-alpha
    if 'socle' not in me:
        raise KstoreError(f'kstore {v} trop ancien : mettre kstore à jour')
    hote_info = c.get('/api/host', hote=hote)
    ha = (c.get('/api/ha', hote=hote) or {}).get('agent') or {}
    if not isinstance(ha, dict):
        ha = {}
    for k in ('mgmt_ip', 'peer_mgmt', 'vip'):            # adresses lues sur le nœud : validées avant tout usage
        if ha.get(k) and not HOTE.fullmatch(str(ha[k]).split('/')[0]):
            raise KstoreError(f'haute disponibilité : {k} illisible')
    return {'version': v, 'role': me.get('role'), 'socle': bool(me.get('socle')),
            'hostname': hote_info.get('hostname', ''), 'ntp': bool(hote_info.get('ntp_synchronized')), 'ha': ha}


VERSION_LUE = re.compile(r'\d+\.\d+\.\d+[\w.+-]{0,20}')


def _meme_cluster(ha: dict, pha: dict, host: str) -> bool:
    """Deux nœuds se déclarent l'un l'autre du même cluster actif/passif : même nom de cluster, chacun nomme
    l'autre (peer), et l'adresse d'administration annoncée par le second est celle du premier."""
    return bool(pha.get('enabled')) and bool(ha.get('cluster')) and pha.get('cluster') == ha.get('cluster') and \
        (not ha.get('peer') or pha.get('node') == ha.get('peer')) and \
        (not pha.get('peer') or pha.get('peer') == ha.get('node')) and \
        pha.get('peer_mgmt') in {host, ha.get('mgmt_ip')} - {None, ''}


def _expiration(c: Client, tid: str, hote: str | None = None) -> int | None:
    try:
        acc = c.get('/api/access', hote=hote)
        return next((t['expires'] for t in acc.get('tokens', []) if t['id'] == tid), None)
    except KstoreError:
        return None


def _noeud_seul(host: str, port: int, fp: str) -> dict:
    return {'id': 'k-pending', 'name': host, 'host': host, 'port': port, 'fingerprint': fp, 'peer_host': '',
            'peer_fingerprint': ''}


def _controler_pair(peer: str, port: int, peer_fp: str, peer_token: str, ha: dict, host: str) -> tuple[dict, str]:
    """Second nœud d'un cluster : son propre jeton Administrateur, et il se déclare du même cluster que le premier."""
    m = JETON.fullmatch(peer_token)
    if not m:
        raise KstoreError(f'cluster haute disponibilité : jeton d\'API du second nœud {peer} attendu (ks_…, créé sur '
                          f'{peer} lui-même : les jetons ne sont pas répliqués entre les nœuds)')
    c = Client(_noeud_seul(peer, port, peer_fp), peer_token)
    try:
        info = _infos(c)
    except KstoreError as e:
        raise KstoreError(f'jeton du second nœud refusé par {peer} (un jeton par nœud, créé sur {peer} lui-même) : '
                          f'{e}') from None
    if info['role'] != 'admin':
        raise KstoreError(f'jeton du second nœud {peer} : rôle {info["role"]}, rôle Administrateur requis')
    if not _meme_cluster(ha, info['ha'], host):
        raise KstoreError(f'{peer} ne se déclare pas second nœud du même cluster que {host} : ajout refusé')
    return info, m.group(1)


def ajouter(b: dict, actor: str, ip: str = '-') -> dict:
    """Ajout d'un nœud : adresse + jeton d'API Administrateur créé sur le kstore + empreinte confirmée ; cluster haute
    disponibilité : empreinte ET jeton propre du second nœud."""
    host, port = (b.get('host') or '').strip(), int(b.get('port') or 443)
    token, fp = (b.get('token') or '').strip(), fmt_fp((b.get('fingerprint') or '').strip())
    if not HOTE.fullmatch(host) or not 1 <= port <= 65535:
        raise KstoreError('adresse invalide')
    m = JETON.fullmatch(token)
    if not m:
        raise KstoreError('jeton d\'API kstore attendu (ks_…, créé dans kstore › Accès › Jetons, rôle Administrateur)')
    if not EMPREINTE.fullmatch(fp):
        raise KstoreError('empreinte SHA-256 du certificat attendue (lire l\'empreinte d\'abord)')
    if db.one('SELECT 1 FROM kstore_node WHERE host=? OR peer_host=?', (host, host)):
        raise KstoreError(f'{host} est déjà un nœud kstore de kastel')
    node = _noeud_seul(host, port, fp)
    c = Client(node, token)
    info = _infos(c)
    if info['role'] != 'admin':
        raise KstoreError(f'jeton de rôle {info["role"]} : rôle Administrateur requis pour paramétrer le nœud')
    ha = info['ha']
    peer, peer_fp, data_host, peer_tid, peer_exp = '', '', host, '', None
    peer_token = (b.get('peer_token') or '').strip()
    if ha.get('enabled') and (ha.get('mode') or 'ap') != 'ap':
        raise KstoreError(f'cluster kstore en mode {ha.get("mode")} : seul le mode actif/passif à deux nœuds est géré')
    if ha.get('enabled') and not ha.get('peer_mgmt'):
        raise KstoreError('cluster haute disponibilité sans adresse du second nœud : ajout refusé')
    if ha.get('enabled') and ha.get('peer_mgmt'):
        peer = ha['peer_mgmt']
        if not HOTE.fullmatch(peer):
            raise KstoreError('adresse du second nœud illisible')
        if db.one('SELECT 1 FROM kstore_node WHERE host=? OR peer_host=?', (peer, peer)):
            raise KstoreError(f'{peer} est déjà un nœud kstore de kastel')
        vu = probe(peer, port)
        donne = fmt_fp((b.get('peer_fingerprint') or '').strip())
        if donne != vu or not peer_token:
            raise PairAConfirmer(peer, vu)
        peer_fp = vu
        _, peer_tid = _controler_pair(peer, port, peer_fp, peer_token, ha, host)
        peer_exp = _expiration(Client(_noeud_seul(peer, port, peer_fp), peer_token), peer_tid)
        data_host = (ha.get('vip') or host).split('/')[0]
    nom = (b.get('name') or info['hostname'] or host).strip().lower()
    if not NOM_NOEUD.fullmatch(nom):
        raise KstoreError('nom du nœud : minuscules, chiffres, points, tirets')
    site = (b.get('site') or site_defaut(info['hostname'])).strip().lower()
    if not SITE.fullmatch(site):
        raise KstoreError('site : 1 à 8 minuscules ou chiffres (ex. 01a)')
    kip = (b.get('kastel_address') or '').strip() or adresse_locale(data_host)
    _ip_valide(kip)
    if db.one('SELECT 1 FROM kstore_node WHERE name=?', (nom,)):
        raise KstoreError(f'le nœud {nom} existe déjà')
    expire = _expiration(c, m.group(1))
    nid = db.new_id('k')
    db.write_secret(f'kstore-token-{nid}', token)
    if peer:
        db.write_secret(f'kstore-token-{nid}-pair', peer_token)
    hainfo = {k: ha.get(k) for k in ('cluster', 'node', 'peer', 'vip', 'role', 'mgmt_ip', 'peer_mgmt')} \
        if ha.get('enabled') else {}
    db.x('INSERT INTO kstore_node(id, name, host, port, fingerprint, peer_host, peer_fingerprint, data_host, '
         'kastel_address, site, version, ha, immutable_os, token_id, token_role, token_expires, peer_token_id, '
         'peer_token_role, peer_token_expires, state, checked, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
         (nid, nom, host, port, fp, peer, peer_fp, data_host, kip, site, info['version'], json.dumps(hainfo),
          int(info['socle']), m.group(1), 'admin', expire, peer_tid, 'admin', peer_exp, 'conforme', int(time.time()),
          int(time.time())))
    db.audit(actor, ip, 'kstore.noeud.ajouter', nom, {'host': host, 'version': info['version'],
                                                     'ha': bool(hainfo), 'fingerprint': fp,
                                                     'second_noeud': peer or None})
    return public(get(nid))


def modifier(nid: str, b: dict, actor: str, ip: str = '-') -> dict:
    n = get(nid)
    sets = {}
    if b.get('site') is not None:
        if not SITE.fullmatch(b['site']):
            raise KstoreError('site : 1 à 8 minuscules ou chiffres (ex. 01a)')
        sets['site'] = b['site']
    if b.get('kastel_address') is not None:
        _ip_valide(b['kastel_address'])
        sets['kastel_address'] = b['kastel_address']
    epingles = {}
    # ré-épinglage (certificat du kstore renouvelé, ou recopié entre les nœuds d'un cluster) : empreinte relue sur
    # le nœud et confirmée, jeton stocké vérifié avec la nouvelle épingle ; permis aussi sur un coffre (jeton Lecture)
    for cle, hote, suffixe, col in (('fingerprint', n['host'], '', 'fingerprint'),
                                    ('peer_fingerprint', n['peer_host'], '-pair', 'peer_fingerprint')):
        if not b.get(cle):
            continue
        if not hote:
            raise KstoreError('nœud sans second nœud : pas d\'empreinte du second nœud')
        fp = fmt_fp(b[cle].strip())
        if not EMPREINTE.fullmatch(fp):
            raise KstoreError('empreinte SHA-256 du certificat attendue')
        vu = probe(hote, n['port'])
        if vu != fp:
            raise KstoreError(f'{hote} présente le certificat {vu}, pas celui confirmé : rien changé')
        tok = b.get('token' if suffixe == '' else 'peer_token') or db.read_secret(f'kstore-token-{nid}{suffixe}')
        if _infos(Client(_noeud_seul(hote, n['port'], fp), (tok or '').strip()))['role'] != roles(n)[hote]:
            raise KstoreError(f'{hote} : le jeton de kastel n\'a plus le rôle attendu avec ce certificat')
        if fp != n[col]:
            epingles[hote] = {'avant': n[col], 'apres': fp}
            sets[col] = fp
            n[col] = fp
    remplaces, anciens_gardes = [], []
    for cle, hote, suffixe, col in (('token', n['host'], '', 'token'), ('peer_token', n['peer_host'], '-pair',
                                                                         'peer_token')):
        if not b.get(cle):
            continue
        if not hote:
            raise KstoreError('nœud sans second nœud : pas de jeton du second nœud')
        if roles(n)[hote] != 'admin':
            raise KstoreError('coffre immuable : kastel n\'a plus de droits d\'administration sur ce nœud ; '
                              'son jeton Lecture reste le seul')
        t = b[cle].strip()
        m = JETON.fullmatch(t)
        if not m:
            raise KstoreError('jeton d\'API kstore attendu (ks_…)')
        fp = n['fingerprint'] if hote == n['host'] else n['peer_fingerprint']
        info = _infos(Client(_noeud_seul(hote, n['port'], fp), t))
        if info['role'] != 'admin':
            raise KstoreError('rôle Administrateur requis')
        db.write_secret(f'kstore-token-{nid}{suffixe}', t)
        sets[f'{col}_id'] = m.group(1)
        sets[f'{col}_expires'] = _expiration(Client(_noeud_seul(hote, n['port'], fp), t), m.group(1))
        remplaces.append(hote)
        ancien = n[f'{col}_id']
        if ancien and ancien != m.group(1):           # l'ancien jeton Administrateur ne reste pas valide sur le kstore
            try:
                Client(_noeud_seul(hote, n['port'], fp), t).delete(f'/api/access/tokens/{ancien}')
            except KstoreError:
                anciens_gardes.append(hote)
    for k, v in sets.items():
        db.x(f'UPDATE kstore_node SET {k}=? WHERE id=?', (v, nid))      # colonnes fixes ci-dessus
    db.audit(actor, ip, 'kstore.noeud.modifier', n['name'],
             {k: v for k, v in sets.items() if k in ('site', 'kastel_address')} |
             ({'jetons_remplaces': remplaces} if remplaces else {}) |
             ({'anciens_jetons_a_supprimer_sur': anciens_gardes} if anciens_gardes else {}) |
             ({'empreintes': epingles} if epingles else {}))
    return public(get(nid)) | ({'old_token_kept_on': anciens_gardes} if anciens_gardes else {})


def supprimer(nid: str, actor: str, ip: str = '-') -> dict:
    """Retrait du nœud (fonctions retirées d'abord) : le jeton de kastel est supprimé sur chaque nœud où kastel en a
    encore le droit (Administrateur) ; un jeton Lecture d'un coffre reste à supprimer sur le kstore (signalé)."""
    n = get(nid)
    if _fonctions(nid):
        raise KstoreError('retirer d\'abord les fonctions du nœud')
    revoques, restants = [], []
    try:
        c = Client(n)
    except KstoreError:
        c = None
    ids = {n['host']: n['token_id'], n['peer_host']: n.get('peer_token_id')}
    for hote, role in roles(n).items():
        tid = ids.get(hote)
        if c is not None and role == 'admin' and tid:
            try:
                c.delete(f'/api/access/tokens/{tid}', hote=hote)
                revoques.append(hote)
                continue
            except KstoreError:
                pass                            # jeton à supprimer sur le kstore (signalé dans la réponse)
        restants.append(hote)
    db.delete_secret(f'kstore-token-{nid}')
    db.delete_secret(f'kstore-token-{nid}-pair')
    for r in db.q('SELECT k FROM secret WHERE k LIKE ?', (f'kstore-smb-{nid}-%',)):
        db.delete_secret(r['k'])
    db.x('DELETE FROM kstore_node WHERE id=?', (nid,))
    db.audit(actor, ip, 'kstore.noeud.retirer', n['name'], {'jetons_supprimes_sur': revoques,
                                                            'jetons_a_supprimer_sur': restants})
    return {'ok': True, 'token_revoked': not restants, 'revoked_on': revoques, 'remaining_on': restants}


# ---------------------------------------------------------------------------------------------- fonctions
def _valider_demande(n: dict, b: dict, desired: dict, observe: dict, info: dict | None) -> dict:
    """Demande d'ajout de fonction → fonction normalisée (nom proposé, IQN, paramètres) ; refus explicites."""
    fn = b.get('function')
    if fn not in FONCTIONS:
        raise KstoreError('fonction inconnue')
    if not droits_admin(n):
        raise KstoreError('coffre immuable : kastel n\'a plus de droits d\'administration sur ce nœud')
    autres = _fonctions(n['id'])
    if fn == 'immuable' and autres:
        raise KstoreError('coffre immuable : un nœud qui porte déjà une fonction ne peut pas devenir coffre '
                          '(une seule fonction sur un coffre immuable)')
    if fn != 'immuable' and any(f['function'] == 'immuable' for f in autres):
        raise KstoreError('ce nœud est un coffre immuable : aucune autre fonction possible')
    proto = b.get('protocol') or FONCTIONS[fn]['protocoles'][0]
    if proto not in FONCTIONS[fn]['protocoles']:
        raise KstoreError(f'protocole {proto} impossible pour la fonction {FONCTIONS[fn]["label"]}')
    sup = supports(desired, observe)
    sid = b.get('support') or (sup[0]['id'] if sup else '')
    s = next((x for x in sup if x['id'] == sid), None)
    if not s:
        raise KstoreError('support absent du nœud : créer d\'abord un pool ZFS ou un groupe LVM sur le kstore')
    if fn == 'immuable' and not s['snapshots']:
        raise KstoreError('coffre immuable : pool ZFS ou groupe LVM à pool fin requis (snapshots)')
    size = b.get('size_gib')
    size = int(size) if size not in (None, '') else None
    if size is not None and not 1 <= size <= 1_000_000:
        raise KstoreError('taille : 1 à 1 000 000 Gio')
    if (s['kind'] == 'vg' or proto == 'iscsi') and not size:
        raise KstoreError('taille requise (volume LVM ou volume bloc iSCSI)')
    pris = noms_pris(desired) | {r['name'] for r in db.q('SELECT name FROM kstore_function')} | \
        {r['name'] for r in db.q('SELECT name FROM repository')}
    nom = (b.get('name') or '').strip() or nom_propose(fn, n['site'], pris)
    if not NOM.fullmatch(nom):
        raise KstoreError('nom : minuscule en tête, puis minuscules, chiffres et tirets (31 caractères)')
    if nom in pris:
        raise KstoreError(f'le nom {nom} est déjà utilisé sur le nœud ou dans kastel')
    params: dict = {'alerte_pct': int(b.get('alert_pct') or ALERTE_PCT)}
    if not 50 <= params['alerte_pct'] <= 99:
        raise KstoreError('seuil d\'alerte : 50 à 99 %')
    if s['kind'] == 'vg':
        params['thin'] = bool(s.get('thin'))
    dataset = s['kind'] == 'zpool' and proto != 'iscsi'
    # coffre : quota snapshots compris par défaut (des écritures puis suppressions répétées ne gonflent pas les
    # snapshots jusqu'à remplir le pool ; revue de sécurité S7/X5)
    qm = b.get('quota_mode') or ('quota' if fn == 'immuable' and dataset and size else 'refquota')
    if qm not in QUOTAS:
        raise KstoreError('quota : refquota (données seules) ou quota (snapshots compris)')
    rg = b.get('reserve_gib')
    rg = int(rg) if rg not in (None, '', 0) else None
    if (qm != 'refquota' or rg) and not dataset:
        raise KstoreError('quota avec snapshots et réservation : dataset ZFS seulement (pas de zvol ni de LVM)')
    if qm == 'quota' and not size:
        raise KstoreError('quota snapshots compris : taille requise')
    if rg is not None and (rg < 1 or (size and rg > size)):
        raise KstoreError('réservation : 1 Gio à la taille du volume')
    if qm != 'refquota':
        params['quota_mode'] = qm
    if rg:
        params['reserve_gib'] = rg
    if fn == 'immuable':
        rd = int(b.get('retention_days') or 30)
        if not 1 <= rd <= 1000:
            raise KstoreError('rétention : 1 à 1000 jours')
        params['retention_days'] = rd
        if info is not None:
            if not info['socle']:
                raise KstoreError('coffre immuable : le kstore doit démarrer en système immuable (accès '
                                  'd\'administration fermé hors mode maintenance)')
            if not info['ntp']:
                raise KstoreError('coffre immuable : horloge du kstore non synchronisée (NTP) ; la rétention en '
                                  'dépend')
    clients = [str(c).strip() for c in (b.get('clients') or []) if str(c).strip()]
    for c in clients:
        prefixe_client(c)
    if clients and (fn != 'reprise' or proto != 'nfs'):
        raise KstoreError('clients supplémentaires : seulement pour une cible de reprise NFS (hyperviseurs)')
    params['clients'] = clients
    principaux = [str(x).strip() for x in (b.get('smb_principals') or []) if str(x).strip()]
    if principaux and proto != 'smb':
        raise KstoreError('groupes SMB : seulement pour un partage SMB')
    for x in principaux:
        if not PRINCIPAL.fullmatch(x):
            raise KstoreError(f'groupe SMB {x} : groupe local ou DOMAINE\\groupe attendu (un compte ordinateur '
                              '« $ » se donne par un groupe AD qui le contient)')
    if len({x.lower() for x in principaux}) != len(principaux):
        raise KstoreError('groupe SMB en double')
    if proto == 'smb' and fn == 'reprise' and not principaux:
        raise KstoreError('cible de reprise SMB : groupe AD des hôtes Hyper-V requis (contrôle total exigé par '
                          'Hyper-V sur SMB pour les comptes ordinateur des hôtes)')
    if principaux:
        params['smb_principals'] = principaux
    if proto == 'iscsi':
        inis = [str(x).strip() for x in (b.get('initiators') or []) if str(x).strip()]
        for x in inis:
            if not IQN.fullmatch(x):
                raise KstoreError(f'initiateur {x} : IQN attendu')
        if not inis:
            raise KstoreError('cible iSCSI : au moins un initiateur (IQN des hyperviseurs)')
        iqn = (b.get('iqn') or '').strip() or iqn_propose(fn, nom, socket.getfqdn())
        if not IQN.fullmatch(iqn):
            raise KstoreError('IQN invalide')
        if any(t['iqn'] == iqn for t in desired.get('iscsi_targets', [])):
            raise KstoreError(f'la cible {iqn} existe déjà sur le nœud')
        params.update(iqn=iqn, initiators=inis)
    phrase = b.get('passphrase') or ''
    if FONCTIONS[fn]['depot'] and len(phrase) < 12:
        raise KstoreError('phrase de passe du dépôt : 12 caractères minimum')
    return {'function': fn, 'name': nom, 'protocol': proto, 'support': sid, 'size_gib': size, 'params': params}


def _droits(n: dict, f: dict) -> list[str]:
    p, out = f['params'], []
    svc = compte_service(f['function'])
    if f['protocol'] == 'iscsi':
        out.append(f'cible {p["iqn"]} : CHAP {svc}, initiateurs ' + ', '.join(p['initiators']))
    elif f['protocol'] == 'smb':
        out.append(f'partage SMB {f["name"]} (masqué, sans invité) : contrôle total pour ' +
                   ', '.join([svc] + p.get('smb_principals', [])))
    else:
        out.append('export NFS en lecture-écriture pour ' + ', '.join([n['kastel_address']] + p['clients']))
    out.append(f'compte de service {svc} (mot de passe SMB tiré au hasard, gardé chiffré par kastel)'
               if f['protocol'] == 'smb' else f'compte de service {svc} (sans mot de passe SMB)')
    if f['function'] == 'immuable':
        out.append('après le paramétrage, kastel remplace son jeton Administrateur par un jeton Lecture' +
                   (' sur chacun des deux nœuds' if n['peer_host'] else '') +
                   ' : il garde seulement l\'écriture des sauvegardes')
    return out


def _volume(f: dict) -> dict:
    """Ce que le volume sera sur le kstore (aperçu)."""
    p = f['params']
    zfs = f['support'].startswith('zpool:')
    bloc = f['protocol'] == 'iscsi'
    return {'kind': ('zvol' if bloc else 'dataset') if zfs else 'lvm', 'size_gib': f['size_gib'],
            'quota': (p.get('quota_mode', 'refquota') if zfs and not bloc else None),
            'reserve_gib': p.get('reserve_gib'), 'compression': 'lz4' if zfs else None, 'dedup': False,
            'thin': p.get('thin')}


def _avertissements(n: dict, f: dict, desired: dict, annuaire: dict | None = None) -> list[str]:
    out = []
    if f['protocol'] == 'smb':
        g = desired.get('smb_globals') or {}
        if f['function'] == 'reprise' and g.get('min_protocol', 'SMB2') != 'SMB3':
            out.append('Hyper-V sur SMB demande SMB 3 : le kstore accepte encore SMB 2 (réglage global du kstore, '
                       'que kastel ne change pas)')
        # annuaire du kstore (GET /api/directory, lisible en Lecture) : mode « ad » une fois joint au domaine
        if any('\\' in x for x in f['params'].get('smb_principals', [])) and (annuaire or {}).get('mode') != 'ad':
            out.append('groupe AD donné : le kstore doit être joint au domaine (sinon le plan du kstore le refuse)')
    if f['function'] in ('depot', 'immuable', 'horssite') and f['support'].startswith('vg:'):
        out.append('volume LVM : ni compression ni snapshots ZFS (les dépôts kastel sont déjà compressés)')
    if f['function'] == 'immuable':
        out.append('coffre immuable : l\'export NFS n\'est autorisé que par l\'adresse IP de kastel (NFS sec=sys) ; '
                   'le placer sur un réseau de stockage dédié, et garder une rétention plus longue que le délai de '
                   'détection d\'une attaque (les données écrites depuis le dernier snapshot ne sont pas protégées)')
    if n['peer_host']:
        out.append('cluster haute disponibilité : données par l\'adresse flottante ' + n['data_host'])
    return out


def _annuaire(c: Client, f: dict) -> dict | None:
    if f['protocol'] != 'smb' or not any('\\' in x for x in f['params'].get('smb_principals', [])):
        return None
    try:
        return c.get('/api/directory')
    except KstoreError:
        return None


def _secrets_apercu(desired: dict, f: dict) -> dict:
    """Mot de passe SMB jetable pour le plan d'aperçu (kstore exige le mot de passe pour créer un compte SMB)."""
    if f['protocol'] != 'smb':
        return {}
    svc = compte_service(f['function'])
    u = next((u for u in desired.get('users', []) if u['name'] == svc), None)
    if u is not None and u.get('smb', True):
        return {}
    return {f'user:{svc}': secrets.token_urlsafe(18)}


def apercu(nid: str, b: dict) -> dict:
    """Aperçu avant validation : nom, taille, protocole, rétention, droits, et unités du plan de kstore."""
    n = get(nid)
    c = Client(n)
    info = _infos(c)
    desired = c.get('/api/state')['desired']
    observe = c.get('/api/observe', timeout=120)
    f = _valider_demande(n, b, desired, observe, info)
    sec = _secrets_apercu(desired, f)
    plan = c.post('/api/plan', {'desired': appliquer_fonction(desired, f, n['kastel_address']),
                                **({'secrets': sec} if sec else {})}, timeout=300)
    return {**f, 'label': FONCTIONS[f['function']]['label'], 'service_account': compte_service(f['function']),
            'export': f'{n["data_host"]}:{SRV}/{f["name"]}' if f['protocol'] == 'nfs' else None,
            'share': f'\\\\{n["data_host"]}\\{f["name"]}' if f['protocol'] == 'smb' else None,
            'repository': f['name'] if FONCTIONS[f['function']]['depot'] else None,
            'volume': _volume(f), 'warnings': _avertissements(n, f, desired, _annuaire(c, f)),
            'rights': _droits(n, f), 'plan': [u.get('title') for u in plan.get('units', [])],
            'confirm': plan.get('confirm') or [], 'supports': supports(desired, observe)}


def proposer(nid: str) -> dict:
    """Valeurs proposées pour l'assistant : supports, nom par fonction, IQN, adresse de l'appliance."""
    n = get(nid)
    c = Client(n)
    desired = c.get('/api/state')['desired']
    observe = c.get('/api/observe', timeout=120)
    pris = noms_pris(desired) | {r['name'] for r in db.q('SELECT name FROM kstore_function')} | \
        {r['name'] for r in db.q('SELECT name FROM repository')}
    noms = {fn: nom_propose(fn, n['site'], pris) for fn in FONCTIONS}
    return {'supports': supports(desired, observe), 'names': noms,
            'iqn': {fn: iqn_propose(fn, noms[fn], socket.getfqdn()) for fn in FONCTIONS},
            'kastel_address': n['kastel_address'],
            'functions': {k: {**v, 'protocoles': list(v['protocoles'])} for k, v in FONCTIONS.items()},
            'existing': [f['function'] for f in _fonctions(nid)], 'admin_rights': droits_admin(n)}


def creer_fonction(nid: str, b: dict, actor: str, ip: str = '-') -> dict:
    """Valide, enregistre la fonction et lance la session de paramétrage (journal dans Sessions)."""
    n = get(nid)
    c = Client(n)
    info = _infos(c)
    desired = c.get('/api/state')['desired']
    observe = c.get('/api/observe', timeout=120)
    with db._wlock:          # deux demandes simultanées : la seconde revoit la première (un coffre reste seul)
        f = _valider_demande(get(nid), b, desired, observe, info)
        fid = db.new_id('f')
        db.x('INSERT INTO kstore_function(id, node_id, function, name, protocol, support, size_gib, params, state, '
             'created) VALUES(?,?,?,?,?,?,?,?,?,?)',
             (fid, nid, f['function'], f['name'], f['protocol'], f['support'], f['size_gib'],
              json.dumps(f['params']), 'en préparation', int(time.time())))
    if FONCTIONS[f['function']]['depot']:
        db.write_secret(f'kstore-phrase-{fid}', b['passphrase'])        # lue puis effacée par la session
    db.audit(actor, ip, 'kstore.fonction.creer', f['name'],
             {'noeud': n['name'], 'fonction': f['function'], 'protocole': f['protocol'], 'support': f['support'],
              'taille_gib': f['size_gib'], 'retention_jours': f['params'].get('retention_days'),
              'quota': f['params'].get('quota_mode', 'refquota'), 'reservation_gib': f['params'].get('reserve_gib'),
              'groupes_smb': f['params'].get('smb_principals')})
    sid = jobs.submit('kstore-fonction', f'kstore:{nid}', f['name'], actor, {'function_id': fid})
    return {'id': fid, 'session': sid, 'name': f['name']}


def _bascule_inachevee(n: dict, f: dict) -> bool:
    """Coffre déjà paramétré dont le jeton Administrateur n'a pas encore été retiré sur un des nœuds."""
    return f['function'] == 'immuable' and f['state'] != 'en préparation' and \
        any(r == 'admin' for r in roles(n).values()) and not droits_admin(n)


def rejouer(fid: str, actor: str, ip: str = '-') -> dict:
    """« Rétablir » : la fonction est réappliquée (ce qui manque est recréé) ; impossible sans droits admin, sauf pour
    finir le retrait des droits d'un coffre resté à moitié (un nœud encore Administrateur)."""
    f = get_fonction(fid)
    n = get(f['node_id'])
    depot_a_creer = FONCTIONS[f['function']]['depot'] and not f['repository_id'] and \
        bool(db.read_secret(f'kstore-phrase-{fid}'))
    if not droits_admin(n) and not _bascule_inachevee(n, f) and not depot_a_creer:
        raise KstoreError('coffre immuable : kastel n\'a plus de droits d\'administration ; corriger l\'écart sur le '
                          'kstore lui-même (mode maintenance)')
    if FONCTIONS[f['function']]['depot'] and not f['repository_id'] and \
            not db.read_secret(f'kstore-phrase-{fid}'):
        raise KstoreError('dépôt pas encore créé et phrase de passe effacée : retirer la fonction et la recréer')
    db.audit(actor, ip, 'kstore.fonction.retablir', f['name'], {'noeud': n['name']})
    return {'session': jobs.submit('kstore-fonction', f'kstore:{n["id"]}', f['name'], actor, {'function_id': fid})}


def _bascule_lecture(c: Client, n: dict, log) -> None:
    """Coffre immuable : sur chaque nœud encore Administrateur, jeton Lecture créé et vérifié, puis jeton
    Administrateur de kastel supprimé sur ce nœud. Un nœud après l'autre : un échec laisse l'autre nœud dans son état,
    signalé par le contrôle de conformité, « Rétablir » finit le travail."""
    nom = f'kastel-lecture-{n["site"]}'[:41]
    for hote, role in roles(n).items():
        if role != 'admin':
            continue
        premier = hote == n['host']
        ancien = n['token_id'] if premier else n.get('peer_token_id')
        # dernier geste possible avec les droits Administrateur : aucun autre jeton d'API capable d'écrire ne doit
        # survivre au coffre (un jeton Opérateur modifie exports et politiques de snapshots ; revue de sécurité X1/S6).
        # Après la bascule, le jeton Lecture ne peut plus lister les jetons du kstore.
        acces = c.get('/api/access', hote=hote).get('tokens') or []
        autres = [t for t in acces if t.get('id') != ancien and t.get('role') != 'reader']
        db.audit('kastel', '-', 'kstore.coffre.inventaire_jetons', n['name'],
                 {'noeud': hote, 'jetons': [{'id': t.get('id'), 'role': t.get('role')} for t in acces]})
        if autres:
            raise KstoreError(f'{hote} : jeton(s) d\'API ' + ', '.join(f'{t.get("name") or t.get("id")} '
                                                                   f'({t.get("role")})' for t in autres) +
                              ' capables d\'écrire : les supprimer sur le kstore (Accès › Jetons) avant de sceller '
                              'le coffre, puis « Rétablir »')
        tok = c.post('/api/access/tokens', {'name': nom, 'role': 'reader', 'days': JETON_JOURS}, hote=hote)['token']
        m = JETON.fullmatch(tok or '')
        if not m:
            raise KstoreError(f'jeton Lecture renvoyé par {hote} illisible')
        lecteur = Client(n, tok) if premier else Client(n, c.tokens[n['host']], tok)
        if lecteur.get('/api/v1/me', hote=hote).get('role') != 'reader':
            raise KstoreError(f'le jeton créé sur {hote} n\'est pas en lecture seule : arrêt avant de supprimer le '
                              'jeton admin')
        try:
            c.delete(f'/api/access/tokens/{ancien}', hote=hote)
        except KstoreError:
            try:
                c.delete(f'/api/access/tokens/{m.group(1)}', hote=hote)   # jeton Lecture inutilisé retiré
            except KstoreError:
                pass
            raise
        expire = int(time.time()) + JETON_JOURS * 86400
        if premier:
            db.write_secret(f'kstore-token-{n["id"]}', tok)
            db.x("UPDATE kstore_node SET token_id=?, token_role='reader', token_expires=? WHERE id=?",
                 (m.group(1), expire, n['id']))
        else:
            db.write_secret(f'kstore-token-{n["id"]}-pair', tok)
            db.x("UPDATE kstore_node SET peer_token_id=?, peer_token_role='reader', peer_token_expires=? WHERE id=?",
                 (m.group(1), expire, n['id']))
        c.tokens[hote] = tok
        log(f'droits d\'administration retirés sur {hote} : jeton {ancien} supprimé, jeton Lecture {m.group(1)} '
            f'gardé (contrôle de conformité)')


def _cle_smb(n: dict, f: dict) -> str:
    return f'kstore-smb-{n["id"]}-{compte_service(f["function"])}'


@jobs.register('kstore-fonction')
def run_fonction(ctx: jobs.Ctx) -> dict:
    from . import repos
    f = get_fonction(ctx.params['function_id'])
    n = get(f['node_id'])
    db.x("UPDATE kstore_function SET state='en préparation', error=NULL WHERE id=?", (f['id'],))
    try:
        c = Client(n)
        ctx.log(f'nœud {n["name"]} ({c.actif()}) : fonction {FONCTIONS[f["function"]]["label"]}, nom {f["name"]}')
        info = _infos(c)
        ctx.log(f'kstore {info["version"]}, jeton {info["role"]}, système immuable {"oui" if info["socle"] else "non"}')
        ctx.progress(0.1)
        if droits_admin(n):
            if f['protocol'] == 'iscsi':
                sec = db.read_secret(f'kstore-chap-{f["id"]}')
                if not sec:
                    sec = secrets.token_urlsafe(12)[:16]
                    db.write_secret(f'kstore-chap-{f["id"]}', sec)
                c.post('/api/secrets/chap', {'ref': f'chap-{f["name"]}', 'value': sec})
                ctx.log(f'secret CHAP chap-{f["name"]} posé sur le nœud')
            desired = c.get('/api/state')['desired']
            sec_k = {}
            if f['protocol'] == 'smb':
                svc = compte_service(f['function'])
                u = next((u for u in desired.get('users', []) if u['name'] == svc), None)
                pw = db.read_secret(_cle_smb(n, f))
                if u is None or not u.get('smb', True) or not pw:
                    pw = pw or secrets.token_urlsafe(18)
                    db.write_secret(_cle_smb(n, f), pw)
                    sec_k = {f'user:{svc}': pw}
                    ctx.log(f'mot de passe SMB de {svc} tiré au hasard (gardé chiffré par kastel)')
            voulu = appliquer_fonction(desired, f, n['kastel_address'])
            ctx.progress(0.2)
            c.appliquer(voulu, f'kastel : fonction {f["function"]} {f["name"]}', ctx.log, sec_k or None)
        else:
            ctx.log('paramétrage déjà fait : seul le retrait des droits d\'administration reste à finir')
        ctx.progress(0.6)
        # coffre : droits d'administration retirés AVANT que le dépôt existe (un dépôt utilisable n'est jamais porté
        # par un coffre où kastel garde un jeton Administrateur ; revue de sécurité X2)
        if f['function'] == 'immuable' and any(r == 'admin' for r in roles(get(n['id'])).values()):
            _bascule_lecture(c, get(n['id']), ctx.log)
        ctx.progress(0.7)
        if FONCTIONS[f['function']]['depot'] and not f['repository_id']:
            phrase = db.read_secret(f'kstore-phrase-{f["id"]}')
            if not phrase:
                raise KstoreError('phrase de passe du dépôt absente')
            r = repos.create(f['name'], n['data_host'], f'{SRV}/{f["name"]}', phrase, '', ctx.session['actor'])
            db.x('UPDATE kstore_function SET repository_id=? WHERE id=?', (r['id'], f['id']))
            db.delete_secret(f'kstore-phrase-{f["id"]}')
            ctx.log(f'dépôt kastel {f["name"]} créé sur {n["data_host"]}:{SRV}/{f["name"]}')
        ctx.progress(0.8)
        db.x("UPDATE kstore_function SET state='active', error=NULL WHERE id=?", (f['id'],))
        db.audit(ctx.session['actor'], '-', 'kstore.fonction.parametree', f['name'], {'noeud': n['name']})
    except Exception as e:
        db.x("UPDATE kstore_function SET state='échec', error=? WHERE id=?", (str(e)[:500], f['id']))
        db.audit(ctx.session['actor'], '-', 'kstore.fonction.parametree', f['name'], {'erreur': str(e)[:300]},
                 result='échec')
        raise
    controler(n['id'])
    return {'function': f['name']}


def retirer_fonction_api(fid: str, actor: str, ip: str = '-') -> dict:
    """Changement de fonction guidé : vider ou migrer les sauvegardes avant ; refusé pour un coffre immuable tant que
    la rétention court. Le volume et ses données restent sur le kstore ; l'export, la cible ou le partage et la
    politique de snapshots sont retirés ; le compte de service reste (sa suppression se confirme sur le kstore), son
    accès SMB est désactivé quand plus aucune fonction ne s'en sert."""
    from . import repos
    f = get_fonction(fid)
    n = get(f['node_id'])
    pts = _points(f['repository_id'])
    if pts:
        raise KstoreError(f'{pts} point(s) de restauration dans le dépôt {f["name"]} : les supprimer ou les laisser '
                          'expirer (rétention des SLA) avant de changer la fonction')
    if f['repository_id']:
        sl = db.q('SELECT name FROM sla WHERE repository_id=?', (f['repository_id'],))
        if sl:
            raise KstoreError('dépôt utilisé par les SLA ' + ', '.join(s['name'] for s in sl) +
                              ' : leur donner un autre dépôt d\'abord')
    fait_sur_noeud = False
    if f['function'] == 'immuable':
        fin = f['created'] + int(f['params'].get('retention_days', 0)) * 86400
        dernier = db.one('SELECT MAX(created) t FROM point WHERE repository_id=?', (f['repository_id'] or '',))
        if dernier and dernier['t']:
            fin = max(fin, dernier['t'] + int(f['params'].get('retention_days', 0)) * 86400)
        if time.time() < fin:
            raise KstoreError('coffre immuable : rétention en cours jusqu\'au ' +
                              time.strftime('%d/%m/%Y', time.localtime(fin)) + ' ; aucun changement de fonction avant')
    libre = not any(x['function'] == f['function'] and x['id'] != fid for x in _fonctions(n['id']))
    if droits_admin(n):
        c = Client(n)
        desired = c.get('/api/state')['desired']
        c.appliquer(retirer_fonction(desired, f, compte_libre=libre, kastel_ip=n['kastel_address']),
                    f'kastel : fonction {f["name"]} retirée')
        fait_sur_noeud = True
    if f['repository_id']:
        try:
            r = repos.get(f['repository_id'])
            repos.umount(r)
            db.x('DELETE FROM point WHERE repository_id=?', (r['id'],))
            db.delete_secret(f'repo-{r["id"]}')
            db.x('DELETE FROM repository WHERE id=?', (r['id'],))
        except repos.RepoError:
            pass
    db.delete_secret(f'kstore-chap-{fid}')
    db.delete_secret(f'kstore-phrase-{fid}')
    if libre and fait_sur_noeud:
        db.delete_secret(_cle_smb(n, f))
    db.x('DELETE FROM kstore_usage WHERE function_id=?', (fid,))
    db.x('DELETE FROM kstore_function WHERE id=?', (fid,))
    db.audit(actor, ip, 'kstore.fonction.retirer', f['name'], {'noeud': n['name'], 'sur_le_noeud': fait_sur_noeud})
    return {'ok': True, 'removed_on_node': fait_sur_noeud, 'kept_on_node': [f['name'], compte_service(f['function'])],
            'note': None if fait_sur_noeud else 'kastel n\'a plus de droits d\'administration sur ce nœud : retirer '
                                                'l\'export sur le kstore lui-même'}


def secret_acces(fid: str, actor: str, ip: str = '-') -> dict:
    """Secret d'accès à saisir côté hyperviseur : CHAP d'une cible iSCSI ou mot de passe SMB du compte de service."""
    f = get_fonction(fid)
    n = get(f['node_id'])
    if f['protocol'] == 'iscsi':
        sec = db.read_secret(f'kstore-chap-{fid}')
        if not sec:
            raise KstoreError('pas de secret CHAP pour cette fonction')
        db.audit(actor, ip, 'kstore.fonction.chap', f['name'])
        return {'user': compte_service(f['function']), 'secret': sec, 'iqn': f['params'].get('iqn')}
    if f['protocol'] == 'smb':
        sec = db.read_secret(_cle_smb(n, f))
        if not sec:
            raise KstoreError('pas de mot de passe SMB pour cette fonction')
        db.audit(actor, ip, 'kstore.fonction.smb', f['name'])
        return {'user': compte_service(f['function']), 'secret': sec,
                'share': f'\\\\{n["data_host"]}\\{f["name"]}'}
    raise KstoreError('pas de secret pour cette fonction (export NFS sans mot de passe)')


secret_chap = secret_acces


# ---------------------------------------------------------------------------------------------- contrôle
def controler(nid: str, maintenant: float | None = None) -> dict:
    """Contrôle de conformité d'un nœud : état réel comparé à chaque fonction, version, droits du jeton, haute
    disponibilité (bascule suivie), occupation et date de remplissage estimée. Écart → alerte."""
    now = maintenant or time.time()
    n = get(nid)
    gaps_noeud: list[str] = []
    try:
        c = Client(n)
        info = _infos(c)
        desired = c.get('/api/state')['desired']
        observe = c.get('/api/observe', timeout=120)
    except KstoreError as e:
        db.x("UPDATE kstore_node SET state='injoignable', checked=?, last_error=? WHERE id=?",
             (int(now), str(e)[:500], nid))
        db.alert('error', 'kstore', n['name'], f'nœud kstore injoignable : {e}')
        return public(get(nid))
    fonctions = _fonctions(nid)
    coffre = any(f['function'] == 'immuable' and (f['repository_id'] or f['state'] != 'en préparation')
                 for f in fonctions)
    # CHAQUE nœud relu sur lui-même (un jeton par nœud) : rôle réel du jeton de kastel, système immuable, horloge,
    # appartenance au même cluster (revue de sécurité S2/S3 : le passif porte le coffre après une bascule)
    a_coffre = any(f['function'] == 'immuable' for f in fonctions)
    has = {}
    for hote, attendu in roles(n).items():
        try:
            ih = info if hote == c.actif() else _infos(c, hote=hote)
        except KstoreError as e:
            gaps_noeud.append(f'jeton de kastel refusé par {hote} : {e}')
            continue
        has[hote] = ih['ha']
        vu = ih['role']
        if coffre and vu == 'admin':
            gaps_noeud.append(f'coffre immuable : le jeton de kastel a encore le rôle Administrateur sur {hote}')
        elif not coffre and vu != 'admin' and attendu == 'admin':
            gaps_noeud.append(f'jeton de kastel sur {hote} : rôle {vu}, Administrateur attendu')
        if a_coffre and not ih['socle']:
            gaps_noeud.append(f'coffre immuable : {hote} ne démarre plus en système immuable')
        if a_coffre and not ih['ntp']:
            gaps_noeud.append(f'coffre immuable : horloge de {hote} non synchronisée')
    if n['peer_host'] and len(has) == 2 and \
            (not _meme_cluster(has[n['host']], has[n['peer_host']], n['host']) or
             not _meme_cluster(has[n['peer_host']], has[n['host']], n['peer_host'])):
        gaps_noeud.append(f'{n["host"]} et {n["peer_host"]} ne se déclarent plus du même cluster')
    for hote, exp in ((n['host'], n['token_expires']), (n['peer_host'], n.get('peer_token_expires'))):
        if hote and exp and exp - now < JETON_ALERTE_S:
            gaps_noeud.append(f'jeton d\'API de kastel sur {hote} expiré ou proche de l\'expiration : ' +
                              time.strftime('%d/%m/%Y', time.localtime(exp)))
    ha_avant = json.loads(n['ha'] or '{}')
    ha = info['ha']
    hainfo = {k: ha.get(k) for k in ('cluster', 'node', 'peer', 'vip', 'role', 'mgmt_ip', 'peer_mgmt')} \
        if ha.get('enabled') else {}
    if hainfo:
        hainfo['active_host'] = c.actif()
        if ha_avant.get('active_host') and ha_avant['active_host'] != hainfo['active_host']:
            db.alert('info', 'kstore', n['name'], f'bascule suivie : nœud actif {hainfo["active_host"]} '
                                                  f'(avant {ha_avant["active_host"]})')
    for f in fonctions:
        if f['state'] == 'en préparation':
            continue
        g = ecarts(desired, observe, f, n['kastel_address'])
        u = occupation(observe, f['name'])
        if u:
            last = db.one('SELECT MAX(ts) t FROM kstore_usage WHERE function_id=?', (f['id'],))['t']
            if not last or now - last >= ECHANTILLON_S:
                db.x('INSERT OR REPLACE INTO kstore_usage(function_id, ts, used, size) VALUES(?,?,?,?)',
                     (f['id'], int(now), u[0], u[1]))
            db.x('DELETE FROM kstore_usage WHERE function_id=? AND ts<?', (f['id'], int(now - GARDE_ECHANTILLONS_S)))
            s = [(r['ts'], r['used'], r['size']) for r in
                 db.q('SELECT ts, used, size FROM kstore_usage WHERE function_id=? ORDER BY ts', (f['id'],))]
            plein = prevision(s, now)
            if plein and plein - now < ALERTE_JOURS * 86400:
                g.append(f'remplissage de {f["name"]} estimé au ' + time.strftime('%d/%m/%Y', time.localtime(plein)))
        etat = 'échec' if f['state'] == 'échec' else ('écart' if g else 'active')
        db.x('UPDATE kstore_function SET gaps=?, checked=?, state=? WHERE id=?',
             (json.dumps(g, ensure_ascii=False), int(now), etat, f['id']))
        for m in g:
            db.alert('warning', 'kstore', f['name'], m)
    for m in gaps_noeud:
        db.alert('warning', 'kstore', n['name'], m)
    tous = gaps_noeud or any(json.loads(x['gaps'] or '[]') for x in
                             db.q('SELECT gaps FROM kstore_function WHERE node_id=?', (nid,)))
    db.x('UPDATE kstore_node SET state=?, checked=?, last_error=NULL, version=?, immutable_os=?, ha=?, gaps=? '
         'WHERE id=?', ('écart' if tous else 'conforme', int(now), info['version'], int(info['socle']),
                        json.dumps(hainfo), json.dumps(gaps_noeud, ensure_ascii=False), nid))
    return public(get(nid))


_dernier = {'t': 0.0}


def tick(now: float | None = None) -> None:
    now = now or time.time()
    if now - _dernier['t'] < CONTROLE_S:
        return
    _dernier['t'] = now
    for n in db.q('SELECT id, name FROM kstore_node'):
        try:
            controler(n['id'], now)
        except Exception as e:  # noqa: BLE001 - un nœud en erreur n'empêche pas le contrôle des autres
            db.alert('error', 'kstore', n['name'], f'contrôle impossible : {e}')


# ---------------------------------------------------------------------------------------------- mise à jour, schéma
def mise_a_jour(nid: str) -> dict:
    """État de « Mettre à jour le cluster » de kstore (1.9.7) et dernière vérification des mises à jour du nœud."""
    n = get(nid)
    c = Client(n)
    out = {'node': n['name'], 'version': n['version'], 'url': public(n)['url'] + '#/ha'}
    try:
        out['last_check'] = c.get('/api/updates/last')
    except KstoreError as e:
        out['last_check_error'] = str(e)
    if n['peer_host']:
        try:
            out['cluster_update'] = c.get('/api/ha/maj-cluster')
        except KstoreError as e:
            out['cluster_update_error'] = str(e)
    return out


def essai_maj(nid: str, actor: str, ip: str = '-') -> dict:
    """Essai à blanc de la mise à jour roulante (contrôles préalables, rien de modifié). Le lancement réel exige une
    ré-authentification interactive sur le kstore (un jeton d'API n'y est jamais admis) : bouton « Ouvrir kstore »."""
    n = get(nid)
    if not n['peer_host']:
        raise KstoreError('mise à jour roulante : seulement pour un cluster haute disponibilité')
    if not droits_admin(n):
        raise KstoreError('coffre immuable : kastel n\'a plus de droits d\'administration sur ce nœud')
    r = Client(n).post('/api/ha/maj-cluster/essai', {}, timeout=900)
    db.audit(actor, ip, 'kstore.maj_cluster.essai', n['name'], {'ok': r.get('ok')})
    return r


def depot_conseille(fonction: str = 'depot') -> dict | None:
    """Dépôt d'une fonction donnée le moins chargé (date de remplissage la plus lointaine, puis le plus de place
    libre) : proposé à la création d'un SLA."""
    best = None
    for f in db.q("SELECT * FROM kstore_function WHERE function=? AND repository_id IS NOT NULL AND state!='échec'",
                  (fonction,)):
        f['params'] = json.loads(f['params'] or '{}')
        pf = public_fonction(f)
        u = pf['usage']
        libre = (u['size'] - u['used']) if u else 0
        cle = (pf['full_at'] or float('inf'), libre)
        if best is None or cle > best[0]:
            best = (cle, {'repository_id': f['repository_id'], 'repository': pf['repository'], 'free': libre,
                          'full_at': pf['full_at']})
    return best[1] if best else None


def resume_schema() -> list[dict]:
    """Nœuds et fonctions pour le schéma « Architecture » (GET /api/v1/schema)."""
    return [{'name': n['name'], 'state': n['state'], 'ha': bool(json.loads(n['ha'] or '{}')),
             'functions': [{'function': f['function'], 'label': FONCTIONS[f['function']]['label'], 'name': f['name'],
                            'repository_id': f['repository_id']} for f in _fonctions(n['id'])]}
            for n in db.q('SELECT * FROM kstore_node ORDER BY name')]


def fonction_du_depot(rid: str) -> dict | None:
    """Fonction kstore qui porte un dépôt ; immutable_effective : coffre dont kastel n'a plus que des jetons Lecture
    sur TOUS les nœuds (un coffre resté à moitié basculé n'est pas compté immuable)."""
    f = db.one('SELECT f.function, f.name, f.node_id, n.name AS node FROM kstore_function f JOIN kstore_node n '
               'ON n.id = f.node_id WHERE f.repository_id=?', (rid,))
    if f:
        f['label'] = FONCTIONS[f['function']]['label']
        n = db.one('SELECT * FROM kstore_node WHERE id=?', (f.pop('node_id'),))
        f['immutable_effective'] = f['function'] == 'immuable' and bool(n) and \
            all(r == 'reader' for r in roles(n).values())
    return f


# ---------------------------------------------------------------------------------------------- fichier de configuration
def exporter() -> tuple[list[dict], dict[str, str], dict[str, str]]:
    """Nœuds pour le fichier de configuration, jetons du premier nœud et jetons du second nœud (par nom de nœud)."""
    nodes, jetons, jetons_pair = [], {}, {}
    rname = {r['id']: r['name'] for r in db.q('SELECT id, name FROM repository')}
    for n in db.q('SELECT * FROM kstore_node ORDER BY name'):
        e = {'name': n['name'], 'host': n['host'], 'port': n['port'], 'fingerprint': n['fingerprint'],
             'site': n['site'], 'data_host': n['data_host'], 'kastel_address': n['kastel_address'],
             'token_role': n['token_role']}
        if n['peer_host']:
            e.update(peer_host=n['peer_host'], peer_fingerprint=n['peer_fingerprint'],
                     peer_token_role=n['peer_token_role'] or 'admin')
        e['functions'] = []
        for f in _fonctions(n['id']):
            x = {'function': f['function'], 'name': f['name'], 'protocol': f['protocol'], 'support': f['support']}
            if f['size_gib']:
                x['size_gib'] = f['size_gib']
            p = f['params']
            for k in ('retention_days', 'clients', 'initiators', 'iqn', 'alerte_pct', 'thin', 'smb_principals',
                      'quota_mode', 'reserve_gib'):
                if p.get(k) not in (None, [], ''):
                    x[{'alerte_pct': 'alert_pct'}.get(k, k)] = p[k]
            if f['repository_id'] and f['repository_id'] in rname:
                x['repository'] = rname[f['repository_id']]
            e['functions'].append(x)
        nodes.append(e)
        t = db.read_secret(f'kstore-token-{n["id"]}')
        if t:
            jetons[n['name']] = t
        t = db.read_secret(f'kstore-token-{n["id"]}-pair') if n['peer_host'] else None
        if t:
            jetons_pair[n['name']] = t
    return nodes, jetons, jetons_pair


def importer(e: dict, jeton: str | None, actor: str, log: list, jeton_pair: str | None = None) -> None:
    """Fichier de configuration : nœud et fonctions enregistrés dans kastel tels que décrits (aucune modification
    du kstore ; le contrôle de conformité compare ensuite le nœud au fichier, « Rétablir » corrige un écart)."""
    row = db.one('SELECT * FROM kstore_node WHERE name=?', (e['name'],))
    if e.get('peer_host') and not jeton_pair and not (row and db.read_secret(f'kstore-token-{row["id"]}-pair')):
        raise KstoreError(f'nœud kstore {e["name"]} : jeton du second nœud {e["peer_host"]} absent '
                          '(secrets.kstore_peer_tokens ; un jeton par nœud)')
    if row:
        nid = row['id']
        # adresse ou empreinte changée : les jetons stockés ne partent jamais vers un autre hôte ou certificat sans
        # être redonnés (revue de sécurité A2/S9)
        premier = [k for k in ('host', 'port', 'fingerprint', 'data_host') if str(e.get(k) or '') != str(row[k] or '')]
        second = [k for k in ('peer_host', 'peer_fingerprint') if (e.get(k) or '') != (row[k] or '')]
        if premier and not jeton:
            raise KstoreError(f'nœud kstore {e["name"]} : {", ".join(premier)} changé, jeton du nœud à redonner '
                              '(secrets.kstore_tokens)')
        if (second or premier) and e.get('peer_host') and not jeton_pair:
            raise KstoreError(f'nœud kstore {e["name"]} : {", ".join(second or premier)} changé, jeton du second nœud '
                              'à redonner (secrets.kstore_peer_tokens)')
        db.x('UPDATE kstore_node SET host=?, port=?, fingerprint=?, peer_host=?, peer_fingerprint=?, data_host=?, '
             'kastel_address=?, site=? WHERE id=?',
             (e['host'], e['port'], e['fingerprint'], e.get('peer_host') or '', e.get('peer_fingerprint') or '',
              e['data_host'], e['kastel_address'], e['site'], nid))
        if jeton:
            db.write_secret(f'kstore-token-{nid}', jeton)
            m = JETON.fullmatch(jeton)
            db.x('UPDATE kstore_node SET token_id=?, token_role=? WHERE id=?', (m.group(1), e['token_role'], nid))
        log.append(f'nœud kstore {e["name"]} modifié')
        if not e.get('peer_host'):
            db.delete_secret(f'kstore-token-{nid}-pair')
            db.x("UPDATE kstore_node SET peer_token_id='', peer_token_role='admin', peer_token_expires=NULL "
                 "WHERE id=?", (nid,))
    else:
        if not jeton:
            raise KstoreError(f'nœud kstore {e["name"]} : jeton absent (secrets.kstore_tokens)')
        nid = db.new_id('k')
        db.write_secret(f'kstore-token-{nid}', jeton)
        db.x('INSERT INTO kstore_node(id, name, host, port, fingerprint, peer_host, peer_fingerprint, data_host, '
             'kastel_address, site, token_id, token_role, state, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (nid, e['name'], e['host'], e['port'], e['fingerprint'], e.get('peer_host') or '',
              e.get('peer_fingerprint') or '', e['data_host'], e['kastel_address'], e['site'],
              JETON.fullmatch(jeton).group(1), e['token_role'], 'inconnu', int(time.time())))
        log.append(f'nœud kstore {e["name"]} ajouté')
    if e.get('peer_host'):
        if jeton_pair:
            db.write_secret(f'kstore-token-{nid}-pair', jeton_pair)
            db.x('UPDATE kstore_node SET peer_token_id=?, peer_token_role=? WHERE id=?',
                 (JETON.fullmatch(jeton_pair).group(1), e.get('peer_token_role') or 'admin', nid))
        elif e.get('peer_token_role'):
            db.x('UPDATE kstore_node SET peer_token_role=? WHERE id=?', (e['peer_token_role'], nid))
    for x in e.get('functions', []):
        rep = db.one('SELECT id FROM repository WHERE name=?', (x['repository'],)) if x.get('repository') else None
        p = {k: x[k] for k in ('retention_days', 'clients', 'initiators', 'iqn', 'thin', 'smb_principals',
                               'quota_mode', 'reserve_gib') if k in x}
        p['alerte_pct'] = x.get('alert_pct', ALERTE_PCT)
        p.setdefault('clients', [])
        cur = db.one('SELECT id FROM kstore_function WHERE name=?', (x['name'],))
        if cur:
            db.x('UPDATE kstore_function SET node_id=?, function=?, protocol=?, support=?, size_gib=?, params=?, '
                 'repository_id=? WHERE id=?', (nid, x['function'], x['protocol'], x['support'], x.get('size_gib'),
                                               json.dumps(p), rep['id'] if rep else None, cur['id']))
        else:
            db.x('INSERT INTO kstore_function(id, node_id, function, name, protocol, support, size_gib, params, '
                 'repository_id, state, created) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                 (db.new_id('f'), nid, x['function'], x['name'], x['protocol'], x['support'], x.get('size_gib'),
                  json.dumps(p), rep['id'] if rep else None, 'active', int(time.time())))
            log.append(f'fonction {x["name"]} ({x["function"]}) enregistrée sur {e["name"]}')
    db.audit(actor, '-', 'config.kstore', e['name'], {'fonctions': [x['name'] for x in e.get('functions', [])]})
    if not config.SIMULATION:
        try:
            controler(nid)
        except Exception as er:  # noqa: BLE001 - nœud injoignable : contrôlé au prochain tour
            log.append(f'nœud kstore {e["name"]} : contrôle impossible ({er})')

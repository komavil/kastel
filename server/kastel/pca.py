# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réplique PCA (plan de continuité) : copie tenue à jour d'une VM sur le site B, prête à démarrer en quelques minutes.

Moteur : la bibliothèque commune de réplication « repli » de kigrate (copie figée dans _vendor/repli, voir
_vendor/REPLI et tools/vendre-repli.sh) : zones modifiées lues par CBT (QueryChangedDiskAreas, par pages), flux de
blocs KGR1 et copie locale avec empreinte SHA-256, verrou de démarrage (DisableMethods), automate du cycle
(inventoriee → synchro ⇄ test → basculee → retour / migree) et agent mandataire du site B. Choix d'une bibliothèque
partagée plutôt que d'un appel à l'API de kigrate : kigrate est une appli de migration vers d'autres hyperviseurs
avec sa propre base et son propre cycle ; la réplique PCA de kastel reste vSphere vers vSphere, sans dépendance
entre les deux applis à l'exécution (une seule source du code, testée une fois, dans kigrate).

Déroulé :
- amorçage depuis le dernier point de sauvegarde (restauration en VM éteinte, cartes déconnectées, démarrage
  verrouillé), puis passe incrémentale depuis le changeId du point : aucune copie complète par le réseau ;
- passes directes (source → réplique) à la fréquence du RPO PCA du niveau (15 min par défaut) : instantané de la
  source (sans mise au repos : cohérence en cas d'arrêt brutal), zones modifiées copiées sur les disques de la
  réplique éteinte rattachés en écriture, empreintes comparées, instantané supprimé ;
- test : instantané de la réplique, cartes sur le réseau isolé contrôlé (aucun uplink), démarrage ; fin du test :
  arrêt, retour à l'instantané, cartes remises, verrou reposé ;
- basculement : arrêt propre de la source, passe finale, source verrouillée, suivi des blocs de la réplique remis à
  zéro, démarrage de la réplique, adresses changées selon les règles par réseau (reip.py) ;
- retour arrière : passes inverses (réplique → source éteinte ; la première complète), arrêt de la réplique, passe
  finale, puis confirmation du retour : suivi des blocs de la source remis à zéro, démarrage de la source, adresses
  d'origine rétablies ;
- confirmation : la réplique devient la production (source laissée verrouillée).
Invariant (repli.cycle) : jamais les deux VM allumées sur leur réseau de production.

Modes de copie : « local » (l'appliance voit les datastores des deux VM : les deux disques lui sont rattachés) ou
« mandataire » (les disques de la réplique sont rattachés à une VM Linux du site B qui exécute l'agent repli ;
flux par SSH, clé d'hôte épinglée). La réplique est créée dans le vCenter de la source (hôte, datastore et réseau
du site B) ou dans un second vCenter (site B géré à part) : mode mandataire obligatoire (l'appliance ne voit pas les
datastores de l'autre vCenter), mandataire déclaré pour ce vCenter, et correspondance entre les sites (« site de
reprise » : réseaux, datastores, dossiers et pools de ressources de A vers B, valeurs par défaut) résolue à la
demande puis de nouveau à l'amorçage. Chaque côté est piloté par la connexion de son vCenter (instantanés, verrou de
démarrage, réseau de test, DRS, cartes) ; le changement d'adresse et son retour visent le vCenter de la VM concernée.

Rien n'a tourné sur un vCenter réel (docs/compatibilite-testee.md) : le moteur est testé avec une plateforme simulée
(disques en fichiers) dans tests/test_pca.py."""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shlex
import socket
import stat
import subprocess
import threading
import time

from . import config, db, jobs, travaux

from repli import cbt, cycle, flux, garde, zones  # noqa: E402 - copie figée (_vendor/repli, ajoutée au chemin par kastel)

SCHEMA = """
CREATE TABLE IF NOT EXISTS pca_replica(
  vm_uuid TEXT PRIMARY KEY, vm_name TEXT NOT NULL, vcenter_id TEXT NOT NULL, replica_moid TEXT, replica_name TEXT,
  mode TEXT NOT NULL DEFAULT 'local', state TEXT NOT NULL DEFAULT 'inventoriee', disks TEXT NOT NULL DEFAULT '[]',
  target TEXT NOT NULL DEFAULT '{}', seeded_point TEXT, last_sync INTEGER, last_sync_ok INTEGER, last_sync_s INTEGER,
  last_bytes INTEGER, last_full INTEGER, last_error TEXT, test TEXT NOT NULL DEFAULT '{}', reip_id TEXT,
  source_locked INTEGER, replica_locked INTEGER, created INTEGER NOT NULL, updated INTEGER NOT NULL);
"""
_init = {'fait': None}
_verrou = threading.Lock()
NOM_CLICHE = 'kastel-pca'
NOM_TEST = 'kastel-pca-test'
SOURCE_VERROU = 'kastel-pca'
AGENT_DEFAUT = '/usr/lib/kastel/kastel/_vendor/repli/agent.py'
log = logging.getLogger('kastel.pca')
AGENT = re.compile(r'^/[A-Za-z0-9._/-]{1,200}/agent\.py$')
HOTE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$')      # jamais « - » en tête (option ssh)
UTILISATEUR = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
CLE_HOTE = re.compile(r'^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|rsa-sha2-512|'
                      r'rsa-sha2-256) [A-Za-z0-9+/=]{40,1000}$')
MOID = re.compile(r'^vm-[0-9]{1,12}$')
NOM_SITE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
OBJET = re.compile(r'^[A-Za-z0-9 ._()/:-]{1,80}$')         # nom d'hôte, datastore, réseau, chemin de dossier ou pool
SUFFIXE = re.compile(r'^[A-Za-z0-9._()-]{0,20}$')
CORRESPONDANCES = ('networks', 'datastores', 'folders', 'pools')
MAX_CORRESPONDANCES = 200
OPERATIONS = tuple(cycle.OPERATIONS)


class PcaError(RuntimeError):
    pass


def init() -> None:
    if _init['fait'] != config.DB:
        with _verrou:
            db.conn().executescript(SCHEMA)
            _init['fait'] = config.DB


# ============================================================================================== état
def replique(uuid: str) -> dict | None:
    init()
    r = db.one('SELECT * FROM pca_replica WHERE vm_uuid=?', (uuid,))
    if r:
        for k in ('disks', 'target', 'test'):
            r[k] = json.loads(r[k] or ('[]' if k == 'disks' else '{}'))
    return r


def repliques() -> list[dict]:
    init()
    return [replique(r['vm_uuid']) for r in db.q('SELECT vm_uuid FROM pca_replica ORDER BY vm_name')]


def _enregistrer(r: dict, **kw) -> None:
    r.update(kw)
    db.x('UPDATE pca_replica SET replica_moid=?, replica_name=?, mode=?, state=?, disks=?, target=?, seeded_point=?, '
         'last_sync=?, last_sync_ok=?, last_sync_s=?, last_bytes=?, last_full=?, last_error=?, test=?, reip_id=?, '
         'source_locked=?, replica_locked=?, updated=? WHERE vm_uuid=?',
         (r.get('replica_moid'), r.get('replica_name'), r['mode'], r['state'], json.dumps(r['disks']),
          json.dumps(r['target'], sort_keys=True), r.get('seeded_point'), r.get('last_sync'), r.get('last_sync_ok'),
          r.get('last_sync_s'), r.get('last_bytes'), r.get('last_full'), r.get('last_error'), json.dumps(r['test']),
          r.get('reip_id'), r.get('source_locked'), r.get('replica_locked'), int(time.time()), r['vm_uuid']))


def public(r: dict | None, rpo_minutes: int = 15, now: float | None = None) -> dict | None:
    """Résumé pour la conformité, l'interface et le schéma : état, âge de la dernière passe réussie, à jour ou non."""
    if not r:
        return None
    now = now or time.time()
    age = int(now - r['last_sync']) if r.get('last_sync') and r.get('last_sync_ok') else None
    return {'state': r['state'], 'replica_name': r.get('replica_name'), 'replica_moid': r.get('replica_moid'),
            'mode': r['mode'], 'last_sync': r.get('last_sync'), 'last_sync_ok': None if r.get('last_sync_ok') is None
            else bool(r['last_sync_ok']), 'age_s': age, 'last_bytes': r.get('last_bytes'),
            'last_error': r.get('last_error'), 'disks': len(r['disks']),
            'up_to_date': r['state'] in ('synchro', 'test', 'basculee') and age is not None and
            age - travaux.temps_de_pause(r['last_sync'], now) <= rpo_minutes * 60 * 2,
            'source_locked': bool(r.get('source_locked')), 'replica_locked': bool(r.get('replica_locked')),
            'test': r['test'] or None, 'reip_id': r.get('reip_id'),
            'vcenter_id': _vc_replique(r), 'cross_vcenter': _vc_replique(r) != r['vcenter_id'],
            'site_id': (r.get('target') or {}).get('site_id')}


def demander(uuid: str, cible: dict, mode: str, actor: str) -> dict:
    """Réplique demandée pour une VM (cible du site B : hôte, datastore, réseau, suffixe ; mode local ou
    mandataire). Créée au premier passage (amorçage depuis le dernier point)."""
    init()
    vm = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not vm:
        raise PcaError('VM inconnue')
    if uuid.startswith(('pve-', 'hv-')):
        raise PcaError('réplique PCA : VM vSphere seulement dans cette version')
    from . import annuaire_dc
    if annuaire_dc.connu(uuid):
        # une réplique basculée serait un DC restauré hors des gardes anti-retour USN (deux DC de même identité)
        raise PcaError('réplique PCA d\'un contrôleur de domaine refusée : ajouter un DC sur le site B (réplication AD) '
                       'ou utiliser la reprise de forêt')
    if mode not in ('local', 'mandataire'):
        raise PcaError('mode : local ou mandataire')
    if cible.get('site_id'):
        cible = {**cible, **resoudre_cible(site(cible['site_id']), infos_vm(uuid))}
    vb = cible.get('vcenter_id') or vm['vcenter_id']
    if not db.one('SELECT 1 FROM vcenter WHERE id=?', (vb,)):
        raise PcaError('vCenter du site B inconnu')
    if vb != vm['vcenter_id'] and mode != 'mandataire':
        raise PcaError('réplique dans un autre vCenter : mode mandataire requis (VM Linux du site B qui reçoit les '
                       'disques ; l\'appliance ne voit pas les datastores de l\'autre vCenter)')
    if mode == 'mandataire' and not mandataire(vb, meme_vcenter=vb == vm['vcenter_id']):
        raise PcaError('mandataire du site B non configuré' + ('' if vb == vm['vcenter_id'] else
                                                               ' pour le vCenter du site B'))
    if not cible.get('host') or not cible.get('datastore'):
        raise PcaError('cible du PCA : hôte et datastore du site B requis')
    now = int(time.time())
    cur = replique(uuid)
    if cur and cur['state'] not in ('inventoriee', 'migree'):
        if cur['target'] != cible or cur['mode'] != mode:
            raise PcaError(f'réplique en état {cur["state"]} : cible et mode non modifiables')
        return cur
    db.x('INSERT INTO pca_replica(vm_uuid, vm_name, vcenter_id, mode, state, target, created, updated) '
         "VALUES(?,?,?,?, 'inventoriee', ?,?,?) ON CONFLICT(vm_uuid) DO UPDATE SET mode=excluded.mode, "
         "target=excluded.target, state='inventoriee', updated=excluded.updated",
         (uuid, vm['name'], vm['vcenter_id'], mode, json.dumps(cible, sort_keys=True), now, now))
    db.audit(actor, '-', 'pca.demander', vm['name'], {'mode': mode, **cible})
    return replique(uuid)


def retirer(uuid: str, actor: str) -> None:
    """Oublie une réplique en état inventoriee, synchro ou migree (la VM réplique reste dans vCenter, verrouillée)."""
    r = replique(uuid)
    if not r:
        raise PcaError('aucune réplique')
    if r['state'] not in ('inventoriee', 'synchro', 'migree'):
        raise PcaError(f'réplique en état {r["state"]} : terminer le test ou le basculement d\'abord')
    if jobs.active_for(f'pca:{uuid}'):
        raise PcaError('opération en cours sur la réplique')
    db.x('DELETE FROM pca_replica WHERE vm_uuid=?', (uuid,))
    db.audit(actor, '-', 'pca.retirer', r['vm_name'], {'replique': r.get('replica_name')})


def _vc_replique(r: dict) -> str:
    """vCenter qui porte la réplique : celui de la cible (site B dans un second vCenter), sinon celui de la source."""
    return (r.get('target') or {}).get('vcenter_id') or r['vcenter_id']


# ============================================================================================== sites de reprise
def _nom_objet(v, champ: str, requis: bool = False) -> str | None:
    v = (v or '').strip() if isinstance(v, str) or v is None else None
    if v is None:
        raise PcaError(f'site : {champ} invalide')
    if not v:
        if requis:
            raise PcaError(f'site : {champ} requis')
        return None
    if not OBJET.fullmatch(v) or '..' in v:
        raise PcaError(f'site : {champ} invalide')
    return v


def valider_site(d: dict) -> dict:
    """Site de reprise : vCenter de la source (A) et du site B, valeurs par défaut du site B (hôte, datastore,
    dossier, pool, réseau, réseau de test) et correspondances A → B (réseaux, datastores, dossiers, pools)."""
    nom = (d.get('name') or '').strip()
    if not NOM_SITE.fullmatch(nom):
        raise PcaError('site : nom invalide (63 caractères : lettres, chiffres, espace, . _ - ( ))')
    out: dict = {'name': nom}
    for k in ('source_vcenter_id', 'target_vcenter_id'):
        v = (d.get(k) or '').strip()
        if not v or not db.one('SELECT 1 FROM vcenter WHERE id=?', (v,)):
            raise PcaError(f'site : vCenter {"de la source" if k.startswith("source") else "du site B"} inconnu')
        out[k] = v
    out['host'] = _nom_objet(d.get('host'), 'hôte du site B', True)
    out['datastore'] = _nom_objet(d.get('datastore'), 'datastore du site B', True)
    for k, lib in (('folder', 'dossier'), ('pool', 'pool de ressources'), ('network', 'réseau'),
                   ('test_network', 'réseau de test')):
        out[k] = _nom_objet(d.get(k), lib)
    out['test_network_isolated'] = bool(d.get('test_network_isolated'))
    suf = d.get('suffix')
    if suf is not None and not SUFFIXE.fullmatch(str(suf)):
        raise PcaError('site : suffixe du nom (20 caractères : lettres, chiffres, . _ - ( ))')
    out['suffix'] = str(suf) if suf is not None else '-pca'
    maps = d.get('maps') or {}
    if not isinstance(maps, dict) or set(maps) - set(CORRESPONDANCES):
        raise PcaError('site : correspondances networks, datastores, folders, pools')
    out['maps'] = {}
    for k in CORRESPONDANCES:
        m = maps.get(k) or {}
        if not isinstance(m, dict) or len(m) > MAX_CORRESPONDANCES:
            raise PcaError(f'site : {k} ({MAX_CORRESPONDANCES} correspondances au plus)')
        out['maps'][k] = {_nom_objet(a, f'{k} (site A)', True): _nom_objet(b, f'{k} (site B)', True)
                          for a, b in m.items()}
    return out


def sites() -> list[dict]:
    return sorted((db.get_setting('pca_sites', {}) or {}).values(), key=lambda x: x['name'])


def site(sid: str) -> dict:
    s = (db.get_setting('pca_sites', {}) or {}).get(sid)
    if not s:
        raise PcaError('site de reprise inconnu')
    return s


def poser_site(d: dict, actor: str, sid: str | None = None) -> dict:
    """Crée (sid absent) ou modifie un site de reprise. Une modification ne touche pas les répliques déjà amorcées
    (leur cible est figée à l'amorçage) ; le vCenter du site B n'est plus modifiable dès qu'une réplique l'utilise."""
    v = valider_site(d)
    tous = db.get_setting('pca_sites', {}) or {}
    if any(x['name'] == v['name'] and x['id'] != sid for x in tous.values()):
        raise PcaError('un site de reprise de ce nom existe')
    if sid:
        ancien = site(sid)
        if (ancien['source_vcenter_id'], ancien['target_vcenter_id']) != \
                (v['source_vcenter_id'], v['target_vcenter_id']) and _repliques_du_site(sid):
            raise PcaError('vCenter non modifiables : des répliques utilisent ce site (les retirer d\'abord)')
    else:
        sid = db.new_id('ps')
    v['id'] = sid
    tous[sid] = v
    db.set_setting('pca_sites', tous)
    db.audit(actor, '-', 'pca.site', v['name'], {k: v[k] for k in ('source_vcenter_id', 'target_vcenter_id', 'host',
                                                                   'datastore')} |
             {'correspondances': {k: len(v['maps'][k]) for k in CORRESPONDANCES}})
    return v


def _repliques_du_site(sid: str) -> list[str]:
    return [r['vm_name'] for r in repliques() if (r.get('target') or {}).get('site_id') == sid]


def retirer_site(sid: str, actor: str) -> None:
    s = site(sid)
    en = _repliques_du_site(sid)
    if en:
        raise PcaError('site utilisé par des répliques (' + ', '.join(en[:5]) + ') : les retirer d\'abord')
    tous = db.get_setting('pca_sites', {}) or {}
    tous.pop(sid, None)
    db.set_setting('pca_sites', tous)
    db.audit(actor, '-', 'pca.site.retirer', s['name'])


def infos_vm(uuid: str, manifeste: dict | None = None) -> dict:
    """Ce que la correspondance a besoin de savoir de la VM du site A : vCenter, datastore, chemin du dossier, chemin
    du pool de ressources, réseaux des cartes (du manifeste du dernier point, sinon aucun)."""
    vm = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,)) or {}
    if manifeste is None:
        p = db.one('SELECT manifest FROM point WHERE vm_uuid=? AND forgotten IS NULL ORDER BY created DESC LIMIT 1',
                   (uuid,))
        manifeste = json.loads(p['manifest']) if p else {}
    cfg = (manifeste or {}).get('vm') or {}
    dossier = db.one('SELECT path FROM vm_folder WHERE vcenter_id=? AND moid=?',
                     (vm.get('vcenter_id'), vm.get('folder') or cfg.get('folder') or ''))
    pool = db.one('SELECT path FROM vm_pool WHERE vcenter_id=? AND moid=?', (vm.get('vcenter_id'), vm.get('pool') or ''))
    return {'vcenter_id': vm.get('vcenter_id'), 'datastore': cfg.get('datastore'),
            'folder': dossier['path'] if dossier else None, 'pool': pool['path'] if pool else None,
            'networks': sorted({n.get('network') for n in cfg.get('nics') or [] if n.get('network')})}


def resoudre_cible(s: dict, vm: dict, inventaire=None) -> dict:
    """Cible de la réplique d'une VM sur le site s : correspondance si elle existe, sinon valeur par défaut du site.
    Un réseau d'une carte sans correspondance ni réseau par défaut est refusé (la réplique ne démarrerait pas sur le
    bon réseau). inventaire(kind, vcenter_id, chemin) → moid (dossier, pool) ; par défaut la base de kastel.
    Fonction pure pour les tests (inventaire fourni)."""
    if vm.get('vcenter_id') and vm['vcenter_id'] != s['source_vcenter_id']:
        raise PcaError('site de reprise : il part d\'un autre vCenter que celui de la VM')
    m = s.get('maps') or {}
    reseaux = {}
    for n in vm.get('networks') or []:
        cible = (m.get('networks') or {}).get(n) or s.get('network')
        if not cible:
            raise PcaError(f'réseau « {n} » sans correspondance sur le site B (et aucun réseau par défaut)')
        reseaux[n] = cible
    ds = (m.get('datastores') or {}).get(vm.get('datastore') or '') or s['datastore']
    dossier = (m.get('folders') or {}).get(vm.get('folder') or '') or s.get('folder')
    pool = (m.get('pools') or {}).get(vm.get('pool') or '') or s.get('pool')
    look = inventaire or _moid_inventaire
    out = {'site_id': s['id'], 'vcenter_id': s['target_vcenter_id'], 'host': s['host'], 'datastore': ds,
           'network': s.get('network'), 'network_map': reseaux, 'suffix': s.get('suffix') or '-pca',
           'folder': dossier, 'pool': pool, 'folder_moid': None, 'pool_moid': None}
    if s.get('test_network'):
        out['test_network'] = s['test_network']
        if s.get('test_network_isolated'):
            out['test_network_isolated'] = True
    if dossier:
        out['folder_moid'] = look('folder', s['target_vcenter_id'], dossier)
        if not out['folder_moid']:
            raise PcaError(f'dossier « {dossier} » introuvable dans l\'inventaire du vCenter du site B')
    if pool:
        out['pool_moid'] = look('pool', s['target_vcenter_id'], pool)
        if not out['pool_moid']:
            raise PcaError(f'pool de ressources « {pool} » introuvable dans l\'inventaire du vCenter du site B')
    return {k: v for k, v in out.items() if v not in (None, {}) or k in ('network_map',)}


def _moid_inventaire(kind: str, vcenter_id: str, chemin: str) -> str | None:
    table = 'vm_folder' if kind == 'folder' else 'vm_pool'
    r = db.one(f'SELECT moid FROM {table} WHERE vcenter_id=? AND path=?', (vcenter_id, chemin))  # noqa: S608 - table fixe
    return r['moid'] if r else None


# ============================================================================================== moteur
class Plateforme:
    """Opérations de l'hyperviseur dont le moteur a besoin (côté « source » ou « replique »). PlateformeVsphere les
    réalise par vCenter ; les tests les simulent avec des disques en fichiers."""

    def allumee(self, cote: str) -> bool: raise NotImplementedError
    def eteindre(self, cote: str, log) -> None: raise NotImplementedError
    def allumer(self, cote: str) -> None: raise NotImplementedError
    def bloquer(self, cote: str, motif: str) -> bool: raise NotImplementedError
    def autoriser(self, cote: str) -> bool: raise NotImplementedError
    def cliche(self, cote: str, nom: str): raise NotImplementedError
    def supprimer_cliche(self, cote: str, snap) -> None: raise NotImplementedError
    def revenir_cliche(self, cote: str, snap) -> None: raise NotImplementedError
    def disques(self, cote: str, snap=None) -> list[dict]: raise NotImplementedError
    def zones(self, cote: str, snap, key: int, capacite: int, change_id: str) -> list[list[int]]: raise NotImplementedError
    def copier(self, lecteur: str, snap, d: dict, ecrivain: str, w: dict, ext, zeros, ctx) -> dict: raise NotImplementedError
    def reinitialiser_cbt(self, cote: str, log) -> None: raise NotImplementedError
    def reseau_test(self, cote: str, reseau: str): raise NotImplementedError

    def drs_figer(self, cote: str):          # DRS désactivé pour la VM (test) ; renvoie l'ancien réglage
        return None

    def drs_retablir(self, cote: str, sauve) -> None:
        return None
    def reseau_retablir(self, cote: str, sauvegarde) -> None: raise NotImplementedError
    def cartes(self, cote: str, connecter: bool) -> None: raise NotImplementedError
    def moid(self, cote: str) -> str: raise NotImplementedError
    def fermer(self) -> None: pass


def passe(ctx, r: dict, plat: Plateforme, sens: str) -> dict:
    """Une passe de réplication : « directe » (source → réplique) ou « inverse » (réplique → source). Le côté écrit
    doit être éteint. Zones modifiées depuis le changeId de la passe précédente (continuité vérifiée), sinon zones
    allouées (« * ») et reste du disque mis à zéro. Les changeId ne sont retenus qu'après la passe complète."""
    aller = sens == 'directe'
    lecteur, ecrivain = ('source', 'replique') if aller else ('replique', 'source')
    champ, cle_l, cle_e = ('fwd', 'src', 'rep') if aller else ('rev', 'rep', 'src')
    if plat.allumee(ecrivain):
        raise PcaError(f'passe {sens} refusée : la VM {ecrivain} est allumée')
    t0 = time.time()
    snap = plat.cliche(lecteur, NOM_CLICHE)
    nouveaux, total, complets = {}, 0, 0
    try:
        dl = {d['key']: d for d in plat.disques(lecteur, snap)}
        dw = {d['key']: d for d in plat.disques(ecrivain)}
        for i, m in enumerate(r['disks']):
            ctx.check()
            d, w = dl.get(m[cle_l]), dw.get(m[cle_e])
            if not d or not w:
                raise PcaError(f'disque {m[cle_l]} → {m[cle_e]} absent (configuration de la VM changée ?)')
            if d['capacity'] != w['capacity']:
                raise PcaError(f'{d.get("label", d["key"])} : tailles différentes ({d["capacity"]} et {w["capacity"]} '
                               'octets ; disque agrandi : réplique à recréer)')
            cap = d['capacity']
            prev = m.get(champ)
            if prev and cbt.changeid_suit(prev, d.get('change_id')):
                ext, zer = plat.zones(lecteur, snap, d['key'], cap, prev), []
            else:
                ext = plat.zones(lecteur, snap, d['key'], cap, '*')
                ext = zones.clip(zones.merge(ext), cap)
                zer = [] if m.get(f'vierge_{ecrivain}') else zones.complement(ext, cap)
                complets += 1
                ctx.log(f'{d.get("label", d["key"])} : copie complète ({"première passe" if not prev else "suivi des blocs réinitialisé"})')
            ext = zones.clip(zones.merge(ext), cap)
            res = plat.copier(lecteur, snap, d, ecrivain, w, ext, zer, ctx)
            if res['sha_src'] != res['sha_dst']:
                raise PcaError(f'{d.get("label", d["key"])} : empreintes différentes après copie')
            nouveaux[i] = d.get('change_id')
            total += zones.total(ext)
            ctx.log(f'{d.get("label", d["key"])} : {zones.total(ext) >> 20} Mio copiés ({len(ext)} zones)')
            ctx.progress((i + 1) / max(1, len(r['disks'])))
    finally:
        plat.supprimer_cliche(lecteur, snap)
    for i, cid in nouveaux.items():
        r['disks'][i][champ] = cid
        r['disks'][i].pop(f'vierge_{ecrivain}', None)
    return {'sens': sens, 'bytes': total, 'full_disks': complets, 'seconds': round(time.time() - t0, 1)}


def _allumer(r: dict, plat: Plateforme, cote: str, etat: str) -> None:
    autre = 'replique' if cote == 'source' else 'source'
    if not cycle.allumage_permis(etat, cote):
        raise PcaError(f'démarrage de la {cote} interdit dans l\'état {etat}')
    cycle.controle_deux_cotes(cote == 'source' or plat.allumee('source'),
                              cote == 'replique' or plat.allumee('replique'))
    if plat.allumee(autre):
        raise PcaError(f'démarrage refusé : la VM {autre} est allumée')
    plat.autoriser(cote)
    r[f'{"source" if cote == "source" else "replica"}_locked'] = 0
    plat.allumer(cote)


def _verrou_ou_refus(ctx, r: dict, plat: Plateforme, cote: str, motif: str, sans_verrou: bool) -> int:
    """Verrou de démarrage vCenter posé AVANT tout arrêt ou écriture ; sans lui (compte sans Global.Disable), un
    utilisateur de vCenter pourrait rallumer l'autre côté : refus, sauf dérogation explicite de l'administrateur
    (alerte permanente tant que la VM n'est pas verrouillée)."""
    if plat.bloquer(cote, motif):
        return 1
    if not sans_verrou:
        raise PcaError(f'verrou de démarrage impossible sur la {"source" if cote == "source" else "réplique"} '
                       '(privilège Global.Disable du compte de service) : opération refusée ; dérogation possible '
                       '(« sans verrou », administrateur)')
    ctx.log(f'ATTENTION : {cote} non verrouillée dans vCenter (dérogation de l\'administrateur)')
    db.alert('error', 'pca', r['vm_name'], f'PCA {r["vm_name"]} : {cote} sans verrou de démarrage (dérogation) : '
             'ne pas la démarrer à la main')
    return 0


def executer(ctx, r: dict, plat: Plateforme, op: str, amorcer=None, reip_apres=None, reip_annuler=None,
             sans_verrou: bool = False) -> dict:
    """Une opération du cycle sur la réplique r (états de repli.cycle). amorcer(ctx, r) crée la réplique (état
    inventoriee) ; reip_apres(ctx, r) / reip_annuler(ctx, r) changent / rétablissent les adresses dans l'invité ;
    sans_verrou : dérogation au verrou de démarrage (basculement, retour arrière)."""
    etat = r['state']
    if op == 'test' and etat == 'retour':
        raise PcaError('retour arrière en cours : le confirmer d\'abord, puis tester')
    nouvel = cycle.suivant(op, etat)
    out: dict = {'op': op, 'from': etat, 'to': nouvel}
    if op == 'sync':
        if etat == 'inventoriee':
            if not amorcer:
                raise PcaError('amorçage impossible')
            amorcer(ctx, r)
            r['replica_locked'] = int(bool(plat.bloquer('replique', 'réplique PCA kastel : démarrage réservé au '
                                                                    'basculement')))
            if not r['replica_locked']:
                db.alert('error', 'pca', r['vm_name'], f'PCA {r["vm_name"]} : réplique non verrouillée dans vCenter '
                         '(privilège Global.Disable) ; le basculement sera refusé sans dérogation')
        t0 = time.time()
        try:
            res = passe(ctx, r, plat, cycle.sens_sync(etat))
        except Exception as e:
            r.update(last_sync=int(t0), last_sync_ok=0, last_error=str(e)[:500])
            raise
        r.update(last_sync=int(t0), last_sync_ok=1, last_sync_s=int(res['seconds']), last_bytes=res['bytes'],
                 last_full=res['full_disks'], last_error=None)
        out.update(res)
    elif op == 'test':
        if plat.allumee('replique'):
            raise PcaError('réplique allumée : test refusé')
        reseau = r['target'].get('test_network')
        if not reseau:
            raise PcaError('réseau de test isolé non défini dans la cible du PCA')
        snap = plat.cliche('replique', NOM_TEST)
        sauve = plat.reseau_test('replique', reseau)
        drs = plat.drs_figer('replique')         # pas de migration vers un hôte où le réseau n'est pas isolé
        r['test'] = {'snapshot': getattr(snap, '_moId', None) or str(snap), 'network': reseau, 'nics': sauve,
                     'drs': drs, 'started': int(time.time())}
        r['_snap_test'] = snap
        plat.autoriser('replique')
        r['replica_locked'] = 0
        plat.cartes('replique', True)
        plat.allumer('replique')
        ctx.log(f'réplique démarrée sur le réseau isolé {reseau} (production intacte)')
    elif op == 'test-cancel':
        if plat.allumee('replique'):
            plat.eteindre('replique', ctx.log)
        snap = r.pop('_snap_test', None) or r['test'].get('snapshot')
        plat.revenir_cliche('replique', snap)
        plat.supprimer_cliche('replique', snap)
        plat.reseau_retablir('replique', r['test'].get('nics'))
        plat.drs_retablir('replique', r['test'].get('drs'))
        plat.cartes('replique', False)
        r['replica_locked'] = int(bool(plat.bloquer('replique', 'réplique PCA kastel : démarrage réservé au '
                                                                'basculement')))
        out['test'] = {**r['test'], 'ended': int(time.time())}
        r['test'] = {}
    elif op == 'cutover':
        if plat.allumee('replique'):
            raise PcaError('réplique déjà allumée : basculement refusé')
        r['source_locked'] = _verrou_ou_refus(ctx, r, plat, 'source', 'kastel : production basculée sur la réplique '
                                              'PCA', sans_verrou)
        if plat.allumee('source'):
            ctx.log('arrêt propre de la source')
            plat.eteindre('source', ctx.log)
        res = passe(ctx, r, plat, 'directe')
        out['final'] = res
        r.update(last_sync=int(time.time()), last_sync_ok=1, last_bytes=res['bytes'], last_error=None)
        plat.reinitialiser_cbt('replique', ctx.log)
        for m in r['disks']:
            m['rev'] = None                      # première passe inverse complète (suivi neuf de la réplique)
        plat.cartes('replique', True)
        _allumer(r, plat, 'replique', nouvel)
        ctx.log('réplique démarrée : production sur le site B')
        if reip_apres:
            out['reip'] = reip_apres(ctx, r)
    elif op == 'rollback':
        if plat.allumee('source'):
            raise PcaError('source allumée : retour arrière refusé')
        r['replica_locked'] = _verrou_ou_refus(ctx, r, plat, 'replique', 'réplique PCA kastel : retour arrière en '
                                               'cours', sans_verrou)
        if plat.allumee('replique'):
            ctx.log('arrêt propre de la réplique')
            plat.eteindre('replique', ctx.log)
        out['final'] = passe(ctx, r, plat, 'inverse')
    elif op == 'confirm-return':
        plat.reinitialiser_cbt('source', ctx.log)
        for m in r['disks']:
            m['fwd'] = None                      # disques de la source écrits hors de la VM : suivi neuf, passe complète
        _allumer(r, plat, 'source', nouvel)
        ctx.log('source redémarrée : production revenue sur le site A')
        if reip_annuler:
            out['reip'] = reip_annuler(ctx, r)
        r['replica_locked'] = int(bool(plat.bloquer('replique', 'réplique PCA kastel : démarrage réservé au '
                                                                'basculement')))
    elif op == 'confirm':
        out['note'] = 'la réplique est la production ; la source reste verrouillée'
    r['state'] = nouvel
    return out


# ============================================================================================== mandataire du site B
def mandataire(vcenter_id: str | None = None, meme_vcenter: bool = True) -> dict | None:
    """Mandataire du site B pour le vCenter vcenter_id (pca_mandataires) ; sinon le mandataire historique
    (pca_mandataire, sans vCenter : seulement pour une réplique dans le vCenter de la source)."""
    par_vc = db.get_setting('pca_mandataires', {}) or {}
    if vcenter_id and par_vc.get(vcenter_id):
        return par_vc[vcenter_id]
    leg = db.get_setting('pca_mandataire') or None
    if not leg:
        return None
    # mandataire historique sans vCenter : seulement tant qu'un seul vCenter est déclaré (son moid n'est unique que
    # dans son vCenter : avec deux vCenters, il pourrait désigner une autre VM)
    if vcenter_id is None or leg.get('vcenter_id') == vcenter_id or \
            (meme_vcenter and not leg.get('vcenter_id') and db.one('SELECT COUNT(*) n FROM vcenter')['n'] <= 1):
        return leg
    return None


def mandataires() -> list[dict]:
    """Tous les mandataires déclarés (historique en tête, puis un par vCenter)."""
    leg = db.get_setting('pca_mandataire') or None
    return ([leg] if leg else []) + [m for _k, m in sorted((db.get_setting('pca_mandataires', {}) or {}).items())]


def poser_mandataire(d: dict, actor: str) -> dict:
    """VM Linux du site B qui reçoit les disques de la réplique (mode mandataire) : sa VM vCenter (moid), son adresse
    SSH, son compte (root, ou compte avec sudo sans mot de passe limité à l'agent), la clé d'hôte épinglée et le
    chemin de l'agent repli sur elle."""
    moid = (d.get('vm_moid') or '').strip()
    if not MOID.fullmatch(moid):
        raise PcaError('mandataire : identifiant vCenter de sa VM (vm-N) attendu')
    host = (d.get('host') or '').strip()
    if not HOTE.fullmatch(host):
        raise PcaError('mandataire : adresse invalide')
    try:
        port = int(d.get('port') or 22)
    except (TypeError, ValueError):
        raise PcaError('mandataire : port entier') from None
    if not 1 <= port <= 65535:
        raise PcaError('mandataire : port de 1 à 65535')
    user = (d.get('username') or 'root').strip()
    if not UTILISATEUR.fullmatch(user):
        raise PcaError('mandataire : compte invalide')
    cle = (d.get('host_key') or '').strip()
    if not CLE_HOTE.fullmatch(cle):
        raise PcaError('mandataire : clé d\'hôte « type base64 » relevée puis confirmée (épinglage obligatoire)')
    agent = (d.get('agent_path') or AGENT_DEFAUT).strip()
    if not AGENT.fullmatch(agent) or '..' in agent:
        raise PcaError('mandataire : chemin de l\'agent invalide')
    vcid = (d.get('vcenter_id') or '').strip() or None
    if vcid and not db.one('SELECT 1 FROM vcenter WHERE id=?', (vcid,)):
        raise PcaError('mandataire : vCenter inconnu')
    if not vcid and db.one('SELECT COUNT(*) n FROM vcenter')['n'] > 1:
        raise PcaError('mandataire : choisir son vCenter (plusieurs vCenters déclarés)')
    v = {'vm_moid': moid, 'host': host, 'port': port, 'username': user, 'host_key': cle, 'agent_path': agent}
    if vcid:
        v['vcenter_id'] = vcid
        avant = (db.get_setting('pca_mandataires', {}) or {}).get(vcid) or {}
    else:
        avant = db.get_setting('pca_mandataire') or {}
    if avant and {k: avant.get(k) for k in v} != v:      # premier mandataire de ce vCenter : rien en service
        en_cours = [r['vm_name'] for r in repliques() if r['mode'] == 'mandataire' and r['state'] != 'inventoriee'
                    and mandataire(_vc_replique(r), _vc_replique(r) == r['vcenter_id']) == (avant or None)]
        if en_cours:
            raise PcaError('mandataire utilisé par des répliques en service (' + ', '.join(en_cours[:5]) + ') : '
                           'non modifiable (retirer ou terminer ces répliques d\'abord)')
    verifier_adresse_mandataire(moid, host, vcid)
    if vcid:
        par_vc = db.get_setting('pca_mandataires', {}) or {}
        par_vc[vcid] = v
        db.set_setting('pca_mandataires', par_vc)
    else:
        db.set_setting('pca_mandataire', v)
    db.audit(actor, '-', 'pca.mandataire', host, {**{k: v[k] for k in ('vm_moid', 'port', 'username', 'agent_path')},
                                                   'host_key': cle[:24] + '…' + hashlib.sha256(cle.encode())
                                                   .hexdigest()[:16], 'avant': avant.get('host')})
    return v


def adresses_vm(moid: str, vcenter_id: str | None = None) -> set[str]:
    """Adresses IP de la VM moid relevées par les VMware Tools (guest.net), dans le vCenter donné (un moid n'est
    unique que dans son vCenter), sinon celui de la VM inventoriée."""
    from . import vsphere
    vm = None if vcenter_id else db.one('SELECT vcenter_id FROM vm WHERE moid=? LIMIT 1', (moid,))
    c = vsphere.open_vc(vcenter_id or (vm['vcenter_id'] if vm else None))
    try:
        o = c.by_moid(vsphere.vim.VirtualMachine, moid)
        return {a for n in (o.guest.net or []) for a in (n.ipAddress or [])}
    finally:
        c.close()


def verifier_adresse_mandataire(moid: str, host: str, vcenter_id: str | None = None) -> None:
    """L'adresse SSH doit être celle de la VM du mandataire (sinon les disques de production partiraient vers un
    autre serveur) : nom résolu ou adresse comparé aux adresses de la VM dans l'inventaire."""
    if config.SIMULATION:
        return
    try:
        cibles = {i[4][0] for i in socket.getaddrinfo(host, 22, type=socket.SOCK_STREAM)}
    except OSError:
        raise PcaError(f'mandataire : {host} ne se résout pas') from None
    try:
        vues = adresses_vm(moid, vcenter_id)
    except Exception as e:  # noqa: BLE001 - vCenter injoignable : refus, jamais d'acceptation par défaut
        raise PcaError(f'mandataire : adresses de la VM {moid} illisibles ({str(e)[:120]})') from None
    if not cibles & vues:
        raise PcaError(f'mandataire : {host} n\'est pas une adresse de la VM {moid} (VMware Tools : '
                       f'{", ".join(sorted(vues)) or "aucune"})')


def _etc() -> str:
    d = os.path.join(config.ETC, 'pca')
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def cle_publique() -> str:
    """Clé SSH de kastel pour le mandataire (créée au premier appel), à poser dans son authorized_keys."""
    k = os.path.join(_etc(), 'id_ed25519')
    if not os.path.exists(k):
        if config.SIMULATION:
            return 'ssh-ed25519 AAAA-simulation kastel-pca'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'kastel-pca', '-f', k], check=True,
                       capture_output=True, timeout=30)
    with open(k + '.pub') as f:
        return f.read().strip()


def commande_agent(m: dict, verbe: str, dev: str) -> list[str]:
    """Ligne SSH vers l'agent du mandataire (clé d'hôte épinglée, jamais d'acceptation automatique). Fonction pure."""
    if verbe not in ('write', 'read', 'size', 'digest'):
        raise PcaError('verbe de l\'agent inconnu')
    if not re.fullmatch(r'^/dev/disk/by-id/wwn-0x[0-9a-f]{16,32}$', dev):
        raise PcaError('disque du mandataire invalide')
    nom = m['host'] if m['port'] == 22 else f'[{m["host"]}]:{m["port"]}'
    # un fichier par mandataire : deux répliques vers deux sites ne se réécrivent jamais leur clé épinglée
    kh = os.path.join(_etc(), 'known_hosts-' + hashlib.sha256(nom.encode()).hexdigest()[:16])
    fd = os.open(kh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(f'{nom} {m["host_key"]}\n')
    os.chmod(kh, 0o600)
    distant = ' '.join(shlex.quote(x) for x in ['/usr/bin/python3', '-I', m['agent_path'], verbe, dev])
    if m['username'] != 'root':
        distant = 'sudo -n ' + distant
    # -F /dev/null : aucune option de /etc/ssh/ssh_config ; clés d'hôte jamais mises à jour par le serveur
    return ['ssh', '-F', '/dev/null', '-o', 'UpdateHostKeys=no', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={kh}',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=20',
            '-o', 'ServerAliveInterval=15', '-i', os.path.join(_etc(), 'id_ed25519'), '-p', str(m['port']),
            '-l', m['username'], '--', m['host'], distant]


def _dit(err: bytes) -> str:
    """Dernière ligne dite par l'agent, pour l'écran ; le reste (trace Python) au journal."""
    lignes = [x.strip() for x in err.decode(errors='replace').splitlines() if x.strip()]
    if len(lignes) > 1:
        log.warning('agent du mandataire : %s', ' | '.join(lignes)[-4000:])
    return lignes[-1][:300] if lignes else ''


class _Lecture(threading.Thread):
    """Sortie d'un processus lue en fond (jamais de blocage si l'agent écrit beaucoup sur stderr pendant le flux),
    gardée bornée (dernier Mio)."""

    def __init__(self, f):
        super().__init__(daemon=True)
        self.f, self.buf = f, b''
        self.start()

    def run(self):
        for blk in iter(lambda: self.f.read(65536), b''):
            self.buf = (self.buf + blk)[-(1 << 20):]

    def fin(self, delai: float) -> bytes:
        self.join(delai)
        return self.buf


def _arret(ctx):
    """Arrêt demandé ? Lu par le flux avant chaque bloc : chaque appel prouve donc aussi que la copie avance."""
    def f() -> bool:
        travaux.avance()
        c = getattr(ctx, 'cancel', None)
        return bool(c and c.is_set())
    return f


def _flux_vers_agent(m: dict, src_dev: str, dst_path: str, ext, zeros, ctx) -> dict:
    """Écriture distante : zones lues sur le disque local, flux KGR1 vers l'agent (write) du mandataire."""
    p = subprocess.Popen(commande_agent(m, 'write', dst_path), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    fd = os.open(src_dev, os.O_RDONLY)
    lo, le = _Lecture(p.stdout), _Lecture(p.stderr)
    try:
        res = flux.encode(lambda o, n: os.pread(fd, n, o), ext, p.stdin, zero_extents=zeros or None,
                          cancel=_arret(ctx))
        p.stdin.close()
        p.wait(timeout=3600)
        out, err = lo.fin(60), le.fin(60)
    except BaseException:
        p.kill()
        raise
    finally:
        os.close(fd)
    if p.returncode:
        raise PcaError(f'agent du mandataire : {_dit(err) or p.returncode}')
    rep = json.loads(out.decode().strip().splitlines()[-1])
    return {'sha_src': res['sha256'], 'sha_dst': rep['sha256'], 'bytes': res['bytes']}


def _flux_depuis_agent(m: dict, src_path: str, dst_dev: str, ext, zeros, ctx) -> dict:
    """Lecture distante (réplication inverse) : l'agent (read) du mandataire envoie les zones, écrites ici."""
    p = subprocess.Popen(commande_agent(m, 'read', src_path), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    fd = os.open(dst_dev, os.O_WRONLY | (os.O_EXCL if dst_dev.startswith('/dev/') else 0))
    le = _Lecture(p.stderr)
    try:
        p.stdin.write(json.dumps({'extents': ext, 'zero': zeros or []}).encode() + b'\n')
        p.stdin.close()
        is_blk = stat.S_ISBLK(os.fstat(fd).st_mode)
        # flux d'un mandataire : seules les zones demandées sont acceptées, taille des enregistrements bornée
        res = flux.decode(p.stdout, lambda o, b: flux.pwrite_all(fd, o, b),
                          lambda o, n: flux.zero_range(fd, o, n, is_blk), flux.size_of(fd),
                          cancel=_arret(ctx),
                          attendues=[*ext, *(zeros or [])])
        os.fsync(fd)
        p.wait(timeout=600)
        err = le.fin(60)
    except BaseException:
        p.kill()
        raise
    finally:
        os.close(fd)
    if p.returncode:
        raise PcaError(f'agent du mandataire : {_dit(err) or p.returncode}')
    fin = json.loads(err.decode().strip().splitlines()[-1])
    return {'sha_src': fin['sha256'], 'sha_dst': res['sha256'], 'bytes': res['bytes']}


# ============================================================================================== vSphere
class PlateformeVsphere(Plateforme):
    """Source dans le vCenter de la VM, réplique dans le même vCenter ou dans celui du site B (deux connexions) ;
    disques rattachés à l'appliance (hot-add, côté de son vCenter) ou au mandataire du site B."""

    def __init__(self, r: dict):
        from . import vsphere
        self.vs = vsphere
        self.r = r
        self.c = vsphere.open_vc(r['vcenter_id'])
        vb = _vc_replique(r)
        try:
            self.cb = self.c if vb == r['vcenter_id'] else vsphere.open_vc(vb)
        except Exception:
            self.c.close()
            raise
        self._vm = {'source': self.c.vm_by_uuid(r['vm_uuid'])}
        if r.get('replica_moid'):
            self._vm['replique'] = self.cb.by_moid(vsphere.vim.VirtualMachine, r['replica_moid'])
        self._appliance = None

    def fermer(self):
        self.c.close()
        if self.cb is not self.c:
            self.cb.close()

    def conn(self, cote):
        """Connexion du vCenter qui porte la VM de ce côté."""
        return self.cb if cote == 'replique' else self.c

    def vm(self, cote):
        if cote == 'replique' and 'replique' not in self._vm:
            self._vm['replique'] = self.cb.by_moid(self.vs.vim.VirtualMachine, self.r['replica_moid'])
        return self._vm[cote]

    def moid(self, cote):
        return self.vm(cote)._moId

    def appliance(self):
        if self._appliance is None:
            from . import hotadd
            self._appliance = hotadd.self_vm(self.c)
        return self._appliance

    def allumee(self, cote):
        return self.vm(cote).runtime.powerState == 'poweredOn'

    def eteindre(self, cote, log, delai: int = 600):
        vm = self.vm(cote)
        if vm.runtime.powerState != 'poweredOn':
            return
        if vm.guest.toolsRunningStatus == 'guestToolsRunning':
            with contextlib.suppress(self.vs.vmodl.MethodFault):
                vm.ShutdownGuest()
            t0 = time.time()
            while vm.runtime.powerState == 'poweredOn' and time.time() - t0 < delai:
                time.sleep(5)
        if vm.runtime.powerState == 'poweredOn':
            log(f'{vm.name} : arrêt propre non terminé en {delai} s, mise hors tension')
            self.conn(cote).wait(vm.PowerOffVM_Task(), f'mise hors tension de {vm.name}')

    def allumer(self, cote):
        vm = self.vm(cote)
        self.conn(cote).wait(vm.PowerOnVM_Task(), f'démarrage de {vm.name}')

    def _soap(self, op: str, corps: str, cote: str = 'source'):
        c = self.conn(cote)
        env = garde.enveloppe(op, c.content.authorizationManager._moId, corps)
        stub = c.si._stub
        # cookie de session du compte de service : jamais envoyé à un certificat non épinglé (celui du vCenter de
        # ce côté : le cookie d'un vCenter ne part jamais vers l'autre)
        r = self.vs.https_epingle(f'https://{c.vc["host"]}/sdk', c.vc['thumbprint'], 'POST',
                                  body=env.encode(), timeout=60,
                                  headers={'Content-Type': 'text/xml; charset=utf-8', 'Cookie': stub.cookie,
                                           'SOAPAction': stub.versionId})
        err = garde.faute(r.status_code, r.text)
        if err:
            raise PcaError(f'{op} : {err}')

    def bloquer(self, cote, motif):
        """Verrou de démarrage (privilège Global.Disable) ; False si le compte n'a pas le privilège (le contrôle de
        kastel avant tout démarrage reste)."""
        vm = self.vm(cote)
        try:
            self._soap('DisableMethods', garde.corps_bloquer(vm._moId, motif, SOURCE_VERROU), cote)
        except PcaError as e:
            if garde.sans_droit(str(e)):
                return False
            raise
        return garde.bloquee(vm.disabledMethod)

    def autoriser(self, cote):
        vm = self.vm(cote)
        try:
            self._soap('EnableMethods', garde.corps_autoriser(vm._moId, SOURCE_VERROU), cote)
        except PcaError:
            return False
        return not garde.bloquee(vm.disabledMethod)

    def cliche(self, cote, nom):
        vm = self.vm(cote)
        return self.conn(cote).wait(vm.CreateSnapshot_Task(name=nom, description='réplique PCA kastel', memory=False,
                                                           quiesce=False), f'instantané {nom} de {vm.name}',
                                    timeout=1800)

    def _snap(self, snap, cote='source'):
        if isinstance(snap, str):
            return self.conn(cote).by_moid(self.vs.vim.vm.Snapshot, snap)
        return snap

    def supprimer_cliche(self, cote, snap):
        self.conn(cote).remove_snapshot(self._snap(snap, cote))

    def revenir_cliche(self, cote, snap):
        self.conn(cote).wait(self._snap(snap, cote).RevertToSnapshot_Task(suppressPowerOn=True),
                             'retour à l\'instantané de test')

    def disques(self, cote, snap=None):
        obj = snap if snap is not None else self.vm(cote)
        if snap is None and self.vm(cote).snapshot is not None:
            raise PcaError(f'{self.vm(cote).name} : instantanés présents, écriture refusée (chaîne de disques)')
        return cbt.disques_snapshot(obj, erreur=PcaError)

    def zones(self, cote, snap, key, capacite, change_id):
        try:
            return cbt.zones_modifiees(self.vm(cote), snap, key, capacite, change_id)
        except self.vs.vmodl.MethodFault:
            if change_id != '*':
                raise
            # « * » refusé (instantanés antérieurs à l'activation du CBT, KB 1033816) : disque entier
            return [[0, capacite]]

    def mandataire(self):
        vb = _vc_replique(self.r)
        m = mandataire(vb, meme_vcenter=vb == self.r['vcenter_id'])
        if not m:
            raise PcaError('mandataire du site B non configuré pour ce vCenter')
        return m

    def _rattacher(self, cote, disk, ecriture: bool, log):
        from . import hotadd
        distant = self.r['mode'] == 'mandataire' and cote == 'replique'
        c = self.conn(cote)
        if distant:
            vm = c.by_moid(self.vs.vim.VirtualMachine, self.mandataire()['vm_moid'])
            return c, vm, hotadd.attach_distant(c, vm, disk, log, writable=ecriture)
        if c is not self.c:
            raise PcaError('réplique dans un autre vCenter : mode mandataire requis')
        return c, self.appliance(), hotadd.attach(c, self.appliance(), disk, log, writable=ecriture)

    def copier(self, lecteur, snap, d, ecrivain, w, ext, zeros, ctx):
        from . import hotadd
        ouverts = []
        try:
            cl, vl, hl = self._rattacher(lecteur, d, False, ctx.log)
            ouverts.append((cl, vl, hl))
            ce, ve, he = self._rattacher(ecrivain, w, True, ctx.log)
            ouverts.append((ce, ve, he))
            if 'device' in hl and 'device' in he:
                res = flux.copy_local(hl['device'], he['device'], ext, zeros or None, cancel=_arret(ctx))
                return {'sha_src': res['sha256'], 'sha_dst': res['sha256'], 'bytes': res['bytes']}
            m = self.mandataire()
            if 'device' in hl:
                return _flux_vers_agent(m, hl['device'], he['path'], ext, zeros, ctx)
            return _flux_depuis_agent(m, hl['path'], he['device'], ext, zeros, ctx)
        finally:
            for c, vm, h in reversed(ouverts):
                with contextlib.suppress(Exception):
                    hotadd.detach(c, vm, h, ctx.log)

    def reinitialiser_cbt(self, cote, log):
        vm = self.vm(cote)
        if vm.runtime.powerState != 'poweredOff':
            raise PcaError(f'{vm.name} : suivi des blocs réinitialisé seulement VM éteinte')
        ConfigSpec = self.vs.vim.vm.ConfigSpec
        c = self.conn(cote)
        c.wait(vm.ReconfigVM_Task(ConfigSpec(changeTrackingEnabled=False)), 'arrêt du suivi des blocs')
        c.wait(vm.ReconfigVM_Task(ConfigSpec(changeTrackingEnabled=True)), 'reprise du suivi des blocs')
        log(f'{vm.name} : suivi des blocs modifiés remis à zéro')

    def _cartes(self, vm):
        return [d for d in vm.config.hardware.device if isinstance(d, self.vs.vim.vm.device.VirtualEthernetCard)]

    def reseau_test(self, cote, reseau):
        vim = self.vs.vim
        vm = self.vm(cote)
        host = vm.runtime.host
        pg = self.conn(cote).find_network(host, reseau)
        declare = bool(self.r['target'].get('test_network_isolated'))
        if getattr(getattr(pg, 'config', None), 'backingType', 'standard') not in (None, 'standard') and not declare:
            raise PcaError(f'{reseau} : segment NSX, isolement non vérifiable par kastel ; le déclarer isolé dans la '
                           'cible du PCA (administrateur) ou choisir un groupe de ports sans uplink')
        if isinstance(pg, vim.dvs.DistributedVirtualPortgroup):
            order = pg.config.defaultPortConfig.uplinkTeamingPolicy.uplinkPortOrder
            if (order.activeUplinkPort or []) or (order.standbyUplinkPort or []):
                raise PcaError(f'le groupe de ports distribué {reseau} a des uplinks : test refusé (réseau non isolé)')
            backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo(
                port=vim.dvs.PortConnection(portgroupKey=pg.key, switchUuid=pg.config.distributedVirtualSwitch.uuid))
        else:
            sw = next((p for p in host.config.network.portgroup if p.spec.name == reseau), None)
            vs = next((s for s in host.config.network.vswitch if sw and s.name == sw.spec.vswitchName), None)
            if not declare and (not sw or not vs or vs.pnic):
                raise PcaError(f'le groupe de ports {reseau} a un uplink ou son vSwitch est introuvable : test refusé '
                               '(réseau non isolé)')
            backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(deviceName=reseau, network=pg)
        sauve, specs = [], []
        for n in self._cartes(vm):
            b = n.backing
            if isinstance(b, vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo):
                sauve.append({'key': n.key, 'dvs': b.port.switchUuid, 'pg': b.port.portgroupKey})
            else:
                sauve.append({'key': n.key, 'network': getattr(b, 'deviceName', None)})
            n.backing = backing
            specs.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=n))
        self.conn(cote).wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=specs)), 'cartes sur le réseau isolé')
        return sauve

    def reseau_retablir(self, cote, sauvegarde):
        vim = self.vs.vim
        vm = self.vm(cote)
        par_cle = {s['key']: s for s in sauvegarde or []}
        specs = []
        for n in self._cartes(vm):
            s = par_cle.get(n.key)
            if not s:
                continue
            if s.get('dvs'):
                n.backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo(
                    port=vim.dvs.PortConnection(portgroupKey=s['pg'], switchUuid=s['dvs']))
            else:
                n.backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(
                    deviceName=s['network'], network=self.conn(cote).find_network(vm.runtime.host, s['network']))
            specs.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=n))
        if specs:
            self.conn(cote).wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=specs)), 'cartes remises')

    def _cluster(self, vm):
        cr = vm.runtime.host.parent if vm.runtime.host else None
        return cr if isinstance(cr, self.vs.vim.ClusterComputeResource) else None

    def drs_figer(self, cote):
        """DRS désactivé pour la VM de test (pas de migration vers un hôte où le groupe de ports de même nom aurait
        un uplink) ; renvoie l'ancien réglage de la VM pour drs_retablir."""
        vim = self.vs.vim
        vm = self.vm(cote)
        cl = self._cluster(vm)
        if not cl or not cl.configurationEx.drsConfig.enabled:
            return None
        ancien = next((x for x in cl.configurationEx.drsVmConfig or [] if x.key._moId == vm._moId), None)
        sauve = {'cluster': cl._moId, 'existait': bool(ancien),
                 'enabled': getattr(ancien, 'enabled', None), 'behavior': getattr(ancien, 'behavior', None)}
        spec = vim.cluster.ConfigSpecEx(drsVmConfigSpec=[vim.cluster.DrsVmConfigSpec(
            operation='edit' if ancien else 'add', info=vim.cluster.DrsVmConfigInfo(key=vm, enabled=False))])
        self.conn(cote).wait(cl.ReconfigureComputeResource_Task(spec, True), 'DRS désactivé pour la réplique de test')
        return sauve

    def drs_retablir(self, cote, sauve):
        if not sauve:
            return
        vim = self.vs.vim
        vm = self.vm(cote)
        cl = self.conn(cote).by_moid(vim.ClusterComputeResource, sauve['cluster'])
        if sauve['existait']:
            op = vim.cluster.DrsVmConfigSpec(operation='edit', info=vim.cluster.DrsVmConfigInfo(
                key=vm, enabled=sauve['enabled'], behavior=sauve['behavior']))
        else:
            op = vim.cluster.DrsVmConfigSpec(operation='remove', removeKey=vm)
        self.conn(cote).wait(cl.ReconfigureComputeResource_Task(vim.cluster.ConfigSpecEx(drsVmConfigSpec=[op]), True),
                             'DRS de la réplique rétabli')

    def cartes(self, cote, connecter):
        vim = self.vs.vim
        vm = self.vm(cote)
        specs = []
        for n in self._cartes(vm):
            n.connectable = vim.vm.device.VirtualDevice.ConnectInfo(startConnected=connecter, connected=False,
                                                                   allowGuestControl=True)
            specs.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=n))
        if specs:
            self.conn(cote).wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=specs)),
                                 'cartes connectées au démarrage' if connecter else 'cartes déconnectées au démarrage')


def amorcer_vsphere(ctx, r: dict) -> None:
    """Réplique créée depuis le dernier point de sauvegarde de la VM (restauration éteinte, cartes déconnectées au
    démarrage) ; changeId du point retenu pour la première passe incrémentale."""
    from . import restore, vsphere
    p = db.one("SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL ORDER BY created DESC LIMIT 1",
               (r['vm_uuid'],))
    if not p:
        raise PcaError('aucun point de sauvegarde : la réplique s\'amorce depuis le dernier point (sauvegarder d\'abord)')
    from . import annuaire_dc
    if annuaire_dc.connu(r['vm_uuid']):
        raise PcaError('réplique PCA d\'un contrôleur de domaine refusée (anti-retour USN)')
    man = json.loads(p['manifest'])
    if r['target'].get('site_id'):
        # correspondance du site relue à l'amorçage (elle a pu changer depuis la demande) ; réseaux du point
        r['target'] = {**r['target'], **resoudre_cible(site(r['target']['site_id']), infos_vm(r['vm_uuid'], man))}
    t = r['target']
    vb = _vc_replique(r)
    nom = (r['vm_name'] + (t.get('suffix') or '-pca'))[:80]
    ctx.log(f'amorçage de la réplique {nom} depuis le point {p["id"]}'
            + ('' if vb == r['vcenter_id'] else ' dans le vCenter du site B'))
    res = restore.restore_vm(ctx, p, nom, t.get('host'), t.get('datastore'), t.get('network'), power_on=False,
                             connect_nics=False, vcenter_id=vb, network_map=t.get('network_map') or None,
                             folder_moid=t.get('folder_moid'), pool_moid=t.get('pool_moid'))
    c = vsphere.open_vc(vb)
    try:
        rep = c.by_moid(vsphere.vim.VirtualMachine, res['moid'])
        dr = sorted(cbt.disques_snapshot(rep, erreur=PcaError), key=lambda d: d['key'])
    finally:
        c.close()
    ds = man.get('disks') or []
    if len(ds) != len(dr) or any(a['capacity'] != b['capacity'] for a, b in zip(ds, dr)):
        raise PcaError('disques de la réplique différents de ceux du point')
    r.update(replica_moid=res['moid'], replica_name=nom, seeded_point=p['id'],
             disks=[{'src': a['key'], 'rep': b['key'], 'capacity': a['capacity'], 'fwd': a.get('change_id'),
                     'rev': None} for a, b in zip(ds, dr)])


def _reip_apres(ctx, r: dict):
    from . import reip
    res = reip.apres_reprise(ctx, r['vm_uuid'], r['replica_moid'], 'PCA basculement', None, r['target'].get('network'),
                             vcenter_id=_vc_replique(r))
    r['reip_id'] = res.get('id') if res.get('state') == 'appliqué' else None
    return {'state': res['state']}


def _reip_annuler(ctx, r: dict):
    from . import reip
    if not r.get('reip_id'):
        return None
    src = db.one('SELECT moid FROM vm WHERE uuid=?', (r['vm_uuid'],))
    try:
        # le disque de la source porte la configuration changée sur la réplique (passes inverses) : retour sur elle
        res = reip.annuler(r['reip_id'], ctx.session['actor'], moid=src['moid'] if src else None, attente_s=600,
                           vcenter_id=r['vcenter_id'])
    except reip.ReipError as e:
        ctx.log(f'adresses d\'origine : {e}')
        return {'ok': False}
    r['reip_id'] = None
    return {'ok': res['ok']}


# ============================================================================================== démarrage
def nettoyer_restes(conn, log=print) -> dict:
    """Après un arrêt brutal du service : disques de répliques restés rattachés au mandataire (écriture) détachés,
    instantanés kastel-pca restés sur les sources supprimés ; jamais pendant une opération PCA en cours."""
    from . import hotadd, vsphere
    init()
    vim = vsphere.vim
    out = {'disks': 0, 'snapshots': 0}
    libres = [r for r in repliques() if not jobs.active_for(f'pca:{r["vm_uuid"]}')]
    rs = [r for r in libres if r['vcenter_id'] == conn.vc['id']]                 # sources de ce vCenter
    cote_b = [r for r in libres if _vc_replique(r) == conn.vc['id']]             # répliques de ce vCenter
    m = mandataire(conn.vc['id'], meme_vcenter=any(_vc_replique(r) == r['vcenter_id'] for r in cote_b))
    fichiers = set()
    for r in cote_b:
        if r['mode'] != 'mandataire' or not r.get('replica_moid'):
            continue
        with contextlib.suppress(Exception):
            rep = conn.by_moid(vim.VirtualMachine, r['replica_moid'])
            fichiers |= {d.backing.fileName for d in rep.config.hardware.device
                         if isinstance(d, vim.vm.device.VirtualDisk)}
    if m and fichiers:
        with contextlib.suppress(Exception):
            prox = conn.by_moid(vim.VirtualMachine, m['vm_moid'])
            for d in list(prox.config.hardware.device):
                if isinstance(d, vim.vm.device.VirtualDisk) and d.backing.fileName in fichiers:
                    hotadd.detach(conn, prox, {'key': d.key, 'label': d.deviceInfo.label}, log)
                    out['disks'] += 1
    for r in rs:
        with contextlib.suppress(Exception):
            vm = conn.vm_by_uuid(r['vm_uuid'])

            def tous(lst):
                for t in lst or []:
                    yield t
                    yield from tous(t.childSnapshotList)
            for t in list(tous(vm.snapshot.rootSnapshotList if vm.snapshot else [])):
                if t.name == NOM_CLICHE:
                    conn.remove_snapshot(t.snapshot)
                    out['snapshots'] += 1
                    log(f'{vm.name} : instantané {NOM_CLICHE} laissé par une passe interrompue supprimé')
    return out


# ============================================================================================== sessions
@jobs.register('pca')
def run(ctx) -> dict:
    r = replique(ctx.params['vm_uuid'])
    if not r:
        raise PcaError('aucune réplique demandée pour cette VM')
    op = ctx.params['op']
    plat = PlateformeVsphere(r)
    try:
        out = executer(ctx, r, plat, op, amorcer=amorcer_vsphere, reip_apres=_reip_apres,
                       reip_annuler=_reip_annuler, sans_verrou=bool(ctx.params.get('sans_verrou')))
    except Exception:
        r.pop('_snap_test', None)
        _enregistrer(r)
        raise
    finally:
        plat.fermer()
    r.pop('_snap_test', None)
    _enregistrer(r)
    db.audit(ctx.session['actor'], '-', f'pca.{op}', r['vm_name'], {'etat': r['state']})
    if op in ('cutover', 'rollback', 'confirm-return', 'confirm'):
        db.alert('warning', 'pca', r['vm_name'], f'PCA {r["vm_name"]} : {op} ({out["from"]} → {out["to"]})')
    return out


def lancer(uuid: str, op: str, actor: str, sans_verrou: bool = False) -> str:
    r = replique(uuid)
    if not r:
        raise PcaError('aucune réplique demandée pour cette VM')
    if op not in OPERATIONS:
        raise PcaError('opération inconnue')
    if not cycle.permis(op, r['state']):
        raise PcaError(f'{op} impossible dans l\'état {r["state"]}')
    if op == 'test' and r['state'] == 'retour':
        # le moteur commun l'autorise, mais l'annulation du test ramènerait en « synchro » sans la confirmation du
        # retour par un administrateur (source jamais redémarrée, suivi des blocs et adresses jamais remis)
        raise PcaError('retour arrière en cours : le confirmer d\'abord, puis tester')
    if jobs.active_for(f'pca:{uuid}'):
        raise PcaError('opération déjà en cours sur cette réplique')
    if sans_verrou and op not in ('cutover', 'rollback'):
        raise PcaError('dérogation au verrou : basculement ou retour arrière seulement')
    return jobs.submit('pca', f'pca:{uuid}', r['vm_name'], actor, {'vm_uuid': uuid, 'op': op,
                                                                   'sans_verrou': bool(sans_verrou)})


_dernier = {'t': 0.0}
TOUR_S = 60


def dues(now: float | None = None) -> list[str]:
    """VM dont la passe est due : réplique demandée pour une VM au PCA actif (niveau ou choix par VM), état
    inventoriee, synchro ou basculee (réplication inverse), dernière passe plus vieille que le RPO PCA du niveau."""
    from . import reprise
    now = now or time.time()
    out = []
    for r in repliques():
        if r['state'] not in ('inventoriee', 'synchro', 'basculee'):
            continue
        vm = db.one('SELECT * FROM vm WHERE uuid=?', (r['vm_uuid'],))
        if not vm:
            continue
        f = reprise.faits_vm(vm, now)
        if not f['pca']['requested']:
            continue
        rpo = int(f['pca'].get('rpo_minutes') or 15) * 60
        if r.get('last_sync') and now - r['last_sync'] < rpo - 30:
            continue
        if r['state'] == 'inventoriee' and r.get('last_sync') and not r.get('last_sync_ok') and \
                now - r['last_sync'] < 3600:
            continue                              # amorçage en échec : nouvel essai dans une heure
        out.append(r['vm_uuid'])
    return out


def tick(now: float | None = None) -> list[str]:
    """Chaque minute : passes dues (une session par VM)."""
    now = now or time.time()
    if now - _dernier['t'] < TOUR_S:
        return []
    _dernier['t'] = now
    init()
    sids = []
    for u in dues(now):
        if not jobs.active_for(f'pca:{u}'):
            with contextlib.suppress(PcaError):
                sids.append(lancer(u, 'sync', 'planificateur'))
    return sids

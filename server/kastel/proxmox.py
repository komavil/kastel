"""Proxmox VE (0.4.0) : sauvegarde des VM QEMU et des conteneurs LXC d'un nœud ou d'un cluster Proxmox VE, sans
rien installer sur les nœuds.

Deux canaux, tous deux natifs de Proxmox VE (voir docs/proxmox.md, « Pourquoi SSH en plus de l'API ») :

- **API REST** (8006/TCP, jeton API, rôle `KastelBackup`, certificat épinglé) : inventaire (nœuds, VM, conteneurs,
  pools, étiquettes → SLA), configuration des invités, gel / dégel des systèmes de fichiers par l'agent QEMU
  (`agent/fsfreeze-freeze`, `-thaw`), création des VM et conteneurs restaurés, démarrage / arrêt / suppression des
  invités de test, écriture de fichiers restaurés dans une VM par l'agent (`agent/file-write`, `agent/exec`).
- **SSH** (22/TCP, clé de l'appliance, compte root, adresse source restreinte) pour le chemin des données, que l'API
  n'expose pas : l'API n'a aucune commande de bitmap de blocs modifiés, et ses commandes `nbd_server_*` sont
  réservées à root@pam (refusées à tout jeton). Par SSH, kastel appelle la bibliothèque de Proxmox VE déjà
  présente sur le nœud (`PVE::QemuServer::Monitor::mon_cmd` → QMP de la VM) et les outils livrés avec Proxmox VE
  (`qemu-img`, `qemu-nbd`, `vzdump`, `pct`).

VM QEMU, VM allumée :
1. gel par l'agent QEMU (si présent et demandé par le SLA ; sinon cohérence brute et alerte) ;
2. transaction QMP atomique : nouvelle bitmap de blocs modifiés `kastel-<point>`, ancienne bitmap figée, image
   figée « fleecing » (`blockdev-backup sync=none` vers une image qcow2 temporaire dont l'image vivante est la
   base) ; dégel aussitôt (gel de l'ordre de la seconde) ;
3. export NBD en lecture seule de l'image figée sur un socket Unix du nœud, avec la bitmap du point précédent,
   relayé par SSH jusqu'à l'appliance ;
4. le moteur lit seulement les zones modifiées (contexte NBD `qemu:dirty-bitmap:kastel-<point précédent>`), ou les
   zones allouées (`base:allocation`) pour un premier point ou après un redémarrage de la VM (les bitmaps QEMU
   sur volume brut ne survivent pas à l'arrêt) ;
5. nettoyage : export, travail de sauvegarde, image temporaire supprimés ; ancienne bitmap supprimée (succès) ou
   fusionnée dans la nouvelle (échec : le point suivant relira aussi ces zones).

VM éteinte : volumes ouverts en lecture seule par `qemu-nbd` sur le nœud (VM verrouillée pendant la lecture),
zones allouées seulement.

Conteneur LXC : `vzdump --stdout --mode snapshot` (snapshot du stockage géré par Proxmox VE, repli « suspend »
sur un stockage sans snapshot) envoie l'archive tar par SSH au moteur, qui en fait un point de fichiers (recherche,
navigation, restauration de fichiers, déduplication bloc par bloc).

Restauration : VM recréée par l'API (configuration, disques alloués sur le stockage choisi, cartes réseau sur le
pont choisi, nouvelles adresses MAC sauf demande), puis chaque disque écrit par le moteur dans un export
`qemu-nbd` du volume neuf ; conteneur recréé par l'API (`restore=1`) depuis l'archive produite par le moteur."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse

import httpx
from ksocle.admin import lecture as _lecture

from . import config, db, engine, jobs, repos, tls, travaux

SNAP_PREFIX = 'kastel-'
NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$')
REPONSE_MAX = 64 << 20           # octets d'une réponse de l'API Proxmox VE
HOTE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$|^\[?[0-9a-fA-F:]{2,45}\]?$')
JETON_ID = re.compile(r'^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z][A-Za-z0-9._-]{1,63}$')
JETON_SECRET = re.compile(r'^[0-9a-fA-F-]{36}$')
STOCKAGE = re.compile(r'^[A-Za-z][A-Za-z0-9._-]{0,99}$')
PONT = re.compile(r'^[A-Za-z][A-Za-z0-9._-]{0,15}$')
NOEUD = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$')
DOSSIER = re.compile(r'^/[A-Za-z0-9._/-]{1,200}$')
DISQUE = re.compile(r'^(ide[0-3]|sata[0-5]|scsi([0-9]|[12][0-9]|30)|virtio([0-9]|1[0-5])|efidisk0|tpmstate0)$')
# numéro de disque stable dans le dépôt : bus × 100 + numéro
BUS = {'ide': 100, 'sata': 200, 'scsi': 300, 'virtio': 400, 'efidisk': 500, 'tpmstate': 600}
# clés de configuration jamais reprises à la restauration (gérées par Proxmox VE ou par kastel)
CLES_ECARTEES = re.compile(r'^(digest|lock|parent|snaptime|vmstate|runningmachine|runningcpu|meta|vmgenid|unused\d+|'
                           r'pending|delete|revert|template|name|description|hostname)$')
TEST_NOM = re.compile(r'-kastel-test-\d{8}T\d{6}Z$')
NOTE = 'Restaurée par kastel'


class PveError(RuntimeError):
    pass


# ---------------------------------------------------------------------------------------------- utilitaires purs
def guest_uuid(cluster_id: str, vmid: int) -> str:
    return f'pve-{cluster_id}-{int(vmid)}'


def is_pve(uuid: str | None) -> bool:
    return bool(uuid) and uuid.startswith('pve-')


def disk_key(label: str) -> int:
    m = re.fullmatch(r'([a-z]+)(\d+)', label)
    if not m or m.group(1) not in BUS:
        raise PveError(f'disque inconnu : {label}')
    return BUS[m.group(1)] + int(m.group(2))


def parse_prop(v: str) -> tuple[str | None, dict]:
    """« local-lvm:vm-101-disk-0,discard=on,size=16G » → ('local-lvm:vm-101-disk-0', {discard: on, size: 16G}).
    Le premier élément sans « = » est la valeur principale (volume, modèle de carte…)."""
    main, opts = None, {}
    for i, part in enumerate(v.split(',')):
        if '=' in part:
            k, x = part.split('=', 1)
            opts[k] = x
        elif i == 0:
            main = part
    return main, opts


def join_prop(main: str | None, opts: dict) -> str:
    parts = [main] if main else []
    parts += [f'{k}={v}' for k, v in opts.items()]
    return ','.join(parts)


def size_bytes(s: str | None) -> int:
    m = re.fullmatch(r'(\d+(?:\.\d+)?)([KMGT]?)', s or '')
    if not m:
        return 0
    return int(float(m.group(1)) * {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}[m.group(2)])


def agent_enabled(cfg: dict) -> bool:
    """Option « agent » d'une VM : « 1 », « enabled=1,fstrim_cloned_disks=0 »… (valeur seule ou clé enabled)."""
    main, o = parse_prop(str(cfg.get('agent', '0')))
    return (main or o.get('enabled') or '0') in ('1', 'on', 'yes', 'true')


def vm_disks(cfg: dict) -> list[dict]:
    """Disques à sauvegarder d'une configuration de VM (lecteurs CD, disques cloud-init et « none » exclus)."""
    out = []
    for k in sorted(cfg, key=lambda x: (BUS.get(re.sub(r'\d+$', '', x), 999), x)):
        if not DISQUE.fullmatch(k):
            continue
        vol, o = parse_prop(str(cfg[k]))
        if not vol or vol == 'none' or o.get('media') == 'cdrom' or 'cloudinit' in vol:
            continue
        if ':' not in vol:
            continue          # chemin absolu (disque de passage) : non pris en charge
        out.append({'key': disk_key(k), 'label': k, 'volume': vol, 'storage': vol.split(':', 1)[0], 'options': o,
                    'size_hint': size_bytes(o.get('size'))})
    return out


def vm_nics(cfg: dict) -> list[dict]:
    out = []
    for k in sorted(x for x in cfg if re.fullmatch(r'net\d+', x)):
        main, o = parse_prop(str(cfg[k]))
        model, mac = (main.split('=', 1) + [''])[:2] if main and '=' in main else (main, '')
        for m in ('virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3'):
            if m in o:
                model, mac = m, o[m]
        out.append({'label': k, 'type': model or 'virtio', 'network': o.get('bridge', ''), 'mac': mac,
                    'tag': o.get('tag'), 'firewall': o.get('firewall')})
    return out


def ct_nics(cfg: dict) -> list[dict]:
    out = []
    for k in sorted(x for x in cfg if re.fullmatch(r'net\d+', x)):
        _, o = parse_prop(str(cfg[k]))
        out.append({'label': k, 'type': 'veth', 'network': o.get('bridge', ''), 'mac': o.get('hwaddr', ''),
                    'ip': o.get('ip'), 'name': o.get('name')})
    return out


def restore_params(cfg: dict, name: str, storage: str, bridge: str | None, keep_mac: bool, connect: bool,
                   sizes: dict[str, int], note: str) -> dict:
    """Paramètres de POST /nodes/{node}/qemu pour recréer la VM : configuration reprise, disques alloués à neuf sur
    `storage` (taille arrondie au Gio supérieur), cartes sur `bridge` (ou leur pont d'origine), MAC d'origine
    seulement si keep_mac, cartes coupées (link_down=1) si connect est faux. Fonction pure (testée)."""
    # nouveau VM-Generation ID à chaque VM recréée (« vmgenid: 1 » = généré par Proxmox VE) : un contrôleur de domaine
    # Windows Server 2012 ou suivant y voit une restauration et se protège du retour arrière USN
    out: dict = {'vmgenid': '1'} if 'vmgenid' in cfg or str(cfg.get('ostype') or '').startswith('win') else {}
    for k, v in cfg.items():
        if CLES_ECARTEES.fullmatch(k):
            continue
        if DISQUE.fullmatch(k):
            vol, o = parse_prop(str(v))
            if vol and 'cloudinit' in vol:          # lecteur cloud-init (media=cdrom) : régénéré par Proxmox VE
                out[k] = f'{storage}:cloudinit'
                continue
            if not vol or vol == 'none' or o.get('media') == 'cdrom':
                out[k] = 'none,media=cdrom' if o.get('media') == 'cdrom' else str(v)
                continue
            o = {x: y for x, y in o.items() if x not in ('size', 'import-from', 'backup', 'replicate')}
            gib = max(1, math.ceil(sizes.get(k, 0) / (1 << 30))) if not k.startswith(('efidisk', 'tpmstate')) else 1
            out[k] = join_prop(f'{storage}:{gib}', o)
            continue
        if re.fullmatch(r'net\d+', k):
            main, o = parse_prop(str(v))
            model = main.split('=', 1)[0] if main else 'virtio'
            for m in ('virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3'):
                if m in o:
                    model = m
                    mac = o.pop(m)
                    break
            else:
                mac = main.split('=', 1)[1] if main and '=' in main else ''
            if bridge:
                o['bridge'] = bridge
            if connect:
                o.pop('link_down', None)
            else:
                o['link_down'] = '1'
            out[k] = join_prop(f'{model}={mac}' if keep_mac and mac else model, o)
            continue
        if k == 'smbios1' and not keep_mac:
            _, o = parse_prop(str(v))
            o.pop('uuid', None)
            if o:
                out[k] = join_prop(None, o)
            continue
        if k == 'boot' or k == 'bootdisk':
            out[k] = str(v)
            continue
        out[k] = v
    out['name'] = name
    out['description'] = ((cfg.get('description') or '') + '\n\n' + note).strip()
    return out


def sla_resolve(guests: list[dict], assignments: list[dict], slas: dict[str, str]) -> dict[int, tuple[str, str]]:
    """vmid → (sla_id, source). Ordre : invité, étiquette Proxmox (affectée dans kastel ou « kastel-<sla> »), pool.
    `slas` : nom de SLA en minuscules → id. Fonction pure (testée)."""
    direct = {a['ref']: a for a in assignments if a['kind'] == 'pve-guest'}
    tags = {a['ref'].lower(): a for a in assignments if a['kind'] == 'pve-tag'}
    pools = {a['ref']: a for a in assignments if a['kind'] == 'pve-pool'}
    out = {}
    for g in guests:
        vid = int(g['vmid'])
        a = direct.get(str(vid))
        if a:
            out[vid] = (a['sla_id'], 'VM' if g.get('type') == 'qemu' else 'conteneur')
            continue
        gt = [t.strip().lower() for t in re.split(r'[;,\s]+', g.get('tags') or '') if t.strip()]
        hit = next((tags[t] for t in gt if t in tags), None)
        if hit:
            out[vid] = (hit['sla_id'], f'étiquette {hit["label"]}')
            continue
        auto = next((t for t in gt if t.startswith('kastel-') and t[7:] in slas), None)
        if auto:
            out[vid] = (slas[auto[7:]], f'étiquette {auto}')
            continue
        if g.get('pool') and g['pool'] in pools:
            out[vid] = (pools[g['pool']]['sla_id'], f'pool {g["pool"]}')
    return out


def sla_tag(name: str) -> str:
    """Étiquette Proxmox qui affecte le SLA « name » : kastel-<nom en minuscules, [a-z0-9_+.-]>."""
    return 'kastel-' + re.sub(r'[^a-z0-9_+.-]', '-', name.lower())


# ---------------------------------------------------------------------------------------------- certificat
def fetch_fingerprint(host: str, port: int = 8006) -> str:
    from .vsphere import fetch_thumbprint
    return fetch_thumbprint(host.strip('[]'), port)[0]


# ---------------------------------------------------------------------------------------------- clusters
def public(r: dict) -> dict:
    d = {k: r[k] for k in ('id', 'name', 'host', 'port', 'token_id', 'fingerprint', 'ssh_user', 'ssh_port',
                           'work_dir', 'test_bridge', 'transfer_storage', 'created')}
    d['nodes'] = json.loads(r['nodes'] or '{}')
    d['guests'] = db.one('SELECT COUNT(*) n FROM vm WHERE vcenter_id=?', (r['id'],))['n']
    d['protected'] = db.one('SELECT COUNT(*) n FROM vm WHERE vcenter_id=? AND sla_id IS NOT NULL', (r['id'],))['n']
    d['ssh_public_key'] = ssh_public_key()
    return d


def get(cid: str) -> dict:
    r = db.one('SELECT * FROM pve_cluster WHERE id=?', (cid,))
    if not r:
        raise PveError('cluster Proxmox VE inconnu')
    return r


def liste() -> list[dict]:
    return [public(r) for r in db.q('SELECT * FROM pve_cluster ORDER BY name')]


def valider(b: dict) -> dict:
    out = {}
    if not NOM.fullmatch(b.get('name') or ''):
        raise PveError('nom : 1 à 64 caractères (lettres, chiffres, espace . _ -)')
    out['name'] = b['name']
    host = (b.get('host') or '').strip()
    if not HOTE.fullmatch(host):
        raise PveError('adresse du nœud Proxmox VE invalide')
    out['host'] = host
    out['port'] = int(b.get('port') or 8006)
    if not 1 <= out['port'] <= 65535:
        raise PveError('port invalide')
    if not JETON_ID.fullmatch(b.get('token_id') or ''):
        raise PveError('identifiant du jeton : utilisateur@domaine!nom (ex. kastel@pve!kastel)')
    out['token_id'] = b['token_id']
    fp = (b.get('fingerprint') or '').upper()
    if not re.fullmatch(r'([0-9A-F]{2}:){31}[0-9A-F]{2}', fp):
        raise PveError('empreinte SHA-256 du certificat attendue (lire l\'empreinte d\'abord)')
    out['fingerprint'] = fp
    out['ssh_user'] = b.get('ssh_user') or 'root'
    if not re.fullmatch(r'^[a-z_][a-z0-9_-]{0,31}$', out['ssh_user']):
        raise PveError('compte SSH invalide')
    out['ssh_port'] = int(b.get('ssh_port') or 22)
    if not 1 <= out['ssh_port'] <= 65535:
        raise PveError('port SSH invalide')
    out['work_dir'] = b.get('work_dir') or '/var/tmp/kastel'
    if not DOSSIER.fullmatch(out['work_dir']) or '..' in out['work_dir']:
        raise PveError('dossier de travail des nœuds : chemin absolu simple')
    out['test_bridge'] = b.get('test_bridge') or ''
    if out['test_bridge'] and not PONT.fullmatch(out['test_bridge']):
        raise PveError('pont des tests invalide')
    out['transfer_storage'] = b.get('transfer_storage') or 'local'
    if not STOCKAGE.fullmatch(out['transfer_storage']):
        raise PveError('stockage de transfert invalide')
    return out


def creer(b: dict, actor: str) -> dict:
    d = valider(b)
    jeton = (b.get('token_secret') or '').strip()
    if not JETON_SECRET.fullmatch(jeton):
        raise PveError('secret du jeton : UUID affiché par Proxmox VE à la création du jeton')
    if db.one('SELECT 1 FROM pve_cluster WHERE name=? OR host=?', (d['name'], d['host'])):
        raise PveError('un cluster de ce nom ou de cette adresse existe déjà')
    cid = db.new_id('p')
    db.write_secret(f'pve-token-{cid}', jeton)
    db.x('INSERT INTO pve_cluster(id, name, host, port, token_id, fingerprint, ssh_user, ssh_port, work_dir, '
         'test_bridge, transfer_storage, nodes, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
         (cid, d['name'], d['host'], d['port'], d['token_id'], d['fingerprint'], d['ssh_user'], d['ssh_port'],
          d['work_dir'], d['test_bridge'], d['transfer_storage'], '{}', int(time.time())))
    try:
        api = Api(get(cid))
        api.get('/version')
    except Exception:
        db.x('DELETE FROM pve_cluster WHERE id=?', (cid,))
        db.delete_secret(f'pve-token-{cid}')
        raise
    db.audit(actor, '-', 'proxmox.ajouter', d['host'], {'name': d['name'], 'token': d['token_id']})
    return public(get(cid))


def modifier(cid: str, b: dict, actor: str) -> dict:
    cur = get(cid)
    d = valider({**cur, **{k: v for k, v in b.items() if v is not None}})
    # le jeton enregistré n'est jamais envoyé à une autre adresse, ni sous un autre identifiant
    if any(d[k] != cur[k] for k in ('host', 'port', 'token_id')) and not b.get('token_secret'):
        raise PveError('adresse, port ou identifiant du jeton modifié : ressaisir le secret du jeton')
    if b.get('token_secret'):
        if not JETON_SECRET.fullmatch(b['token_secret'].strip()):
            raise PveError('secret du jeton invalide')
        db.write_secret(f'pve-token-{cid}', b['token_secret'].strip())
    db.x('UPDATE pve_cluster SET name=?, host=?, port=?, token_id=?, fingerprint=?, ssh_user=?, ssh_port=?, '
         'work_dir=?, test_bridge=?, transfer_storage=? WHERE id=?',
         (d['name'], d['host'], d['port'], d['token_id'], d['fingerprint'], d['ssh_user'], d['ssh_port'],
          d['work_dir'], d['test_bridge'], d['transfer_storage'], cid))
    db.audit(actor, '-', 'proxmox.modifier', d['host'], {k: d[k] for k in ('name', 'work_dir', 'test_bridge')})
    return public(get(cid))


def supprimer(cid: str, actor: str) -> None:
    r = get(cid)
    db.x('DELETE FROM sla_assignment WHERE vcenter_id=?', (cid,))
    db.x('DELETE FROM vm WHERE vcenter_id=?', (cid,))
    db.x('DELETE FROM pve_cluster WHERE id=?', (cid,))
    db.delete_secret(f'pve-token-{cid}')
    kh = known_hosts(cid)
    if os.path.exists(kh):
        os.unlink(kh)
    db.audit(actor, '-', 'proxmox.retirer', r['host'], {'name': r['name']})


# ---------------------------------------------------------------------------------------------- API REST
class Api:
    """Client de l'API REST de Proxmox VE (jeton API ; certificat épinglé vérifié à chaque connexion, avant l'envoi du jeton)."""

    def __init__(self, cl: dict, timeout: float = 60):
        self.cl = cl
        jeton = db.read_secret(f'pve-token-{cl["id"]}')
        if not jeton:
            raise PveError(f'secret du jeton de {cl["name"]} absent')
        h = cl['host'] if ':' not in cl['host'] or cl['host'].startswith('[') else f'[{cl["host"]}]'
        self.base = f'https://{h}:{cl["port"]}/api2/json'
        self.c = httpx.Client(verify=tls.contexte_epingle(cl['fingerprint']), timeout=timeout,
                              headers={'Authorization': f'PVEAPIToken={cl["token_id"]}={jeton}', **_lecture.ENTETES})

    def close(self):
        self.c.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def call(self, method: str, path: str, params: dict | None = None, data: dict | None = None):
        # réponse jamais décompressée (CVE-2026-142228), octets reçus bornés
        try:
            with self.c.stream(method, self.base + path, params=params, data=data) as r:
                corps = _lecture.lire(r, REPONSE_MAX)
        except _lecture.ReponseRefusee as e:
            raise PveError(f'Proxmox VE {self.cl["host"]}, {method} {path} : {e}') from None
        except httpx.HTTPError as e:
            if got := tls.empreinte_vue(e):
                raise PveError(f'certificat de {self.cl["host"]}:{self.cl["port"]} inattendu ({got}, épinglé '
                               f'{self.cl["fingerprint"]}) : connexion refusée') from None
            raise PveError(f'Proxmox VE {self.cl["host"]} injoignable : {e}') from None
        if r.status_code >= 400:
            try:
                j = _lecture.json_de(corps)
                det = j.get('errors') or j.get('message') or ''
            except ValueError:
                det = ''
            raise PveError(f'{method} {path} : HTTP {r.status_code} {r.reason_phrase} {det}'.strip())
        return _lecture.json_de(corps).get('data')

    def get(self, path, **params):
        return self.call('GET', path, params=params or None)

    def post(self, path, **data):
        return self.call('POST', path, data=_form(data))

    def put(self, path, **data):
        return self.call('PUT', path, data=_form(data))

    def delete(self, path, **params):
        return self.call('DELETE', path, params=params or None)

    def wait(self, node: str, upid: str, what: str, timeout: int = 7200, log=None) -> dict:
        """Attend la fin d'une tâche Proxmox VE (UPID) ; erreur si son état de sortie n'est pas OK."""
        t0 = time.time()
        while True:
            st = self.get(f'/nodes/{node}/tasks/{urllib.parse.quote(upid, safe="")}/status')
            if st.get('status') == 'stopped':
                if st.get('exitstatus') != 'OK':
                    tail = ''
                    try:
                        lines = self.get(f'/nodes/{node}/tasks/{urllib.parse.quote(upid, safe="")}/log', limit=20,
                                         start=max(0, int(st.get('lines', 0) or 0) - 20)) or []
                        tail = ' | '.join(x.get('t', '') for x in lines[-6:])
                    except PveError:
                        pass
                    raise PveError(f'{what} : {st.get("exitstatus")} {tail}'.strip())
                return st
            if time.time() - t0 > timeout:
                raise PveError(f'{what} : délai dépassé')
            time.sleep(1)

    def guest_cfg(self, node: str, typ: str, vmid: int) -> dict:
        return self.get(f'/nodes/{node}/{typ}/{vmid}/config')

    def status(self, node: str, typ: str, vmid: int) -> dict:
        return self.get(f'/nodes/{node}/{typ}/{vmid}/status/current')

    def agent(self, node: str, vmid: int, cmd: str, method: str = 'POST', **kw):
        p = f'/nodes/{node}/qemu/{vmid}/agent/{cmd}'
        return self.post(p, **kw) if method == 'POST' else self.get(p, **kw)

    def resources(self) -> list[dict]:
        return [r for r in (self.get('/cluster/resources', type='vm') or []) if not r.get('template')]

    def locate(self, vmid: int) -> dict | None:
        return next((r for r in self.resources() if int(r['vmid']) == int(vmid)), None)


def _form(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        if v is None:
            continue
        if isinstance(v, bool):
            out[k] = '1' if v else '0'
        elif isinstance(v, (list, tuple)):
            out[k] = list(v)
        else:
            out[k] = str(v)
    return out


# ---------------------------------------------------------------------------------------------- SSH
def ssh_key_path() -> str:
    return os.path.join(config.ETC, 'ssh', 'kastel-pve_ed25519')


def ssh_public_key() -> str | None:
    p = ssh_key_path() + '.pub'
    if config.SIMULATION and not os.path.exists(p):
        return None
    if not os.path.exists(p):
        ensure_ssh_key()
    try:
        with open(p) as f:
            return f.read().strip()
    except OSError:
        return None


def ensure_ssh_key() -> str:
    """Clé SSH de l'appliance pour les nœuds Proxmox VE (créée une fois, 0600, jamais exportée)."""
    p = ssh_key_path()
    if not os.path.exists(p):
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'kastel@{socket.gethostname()}',
                        '-f', p], check=True, capture_output=True, timeout=60)
    return p


def known_hosts(cid: str) -> str:
    return os.path.join(config.VAR, 'pve', f'{cid}.known_hosts')


def scan_host_key(addr: str, port: int = 22) -> tuple[str, str]:
    """Clé d'hôte ed25519 du nœud (ligne known_hosts) et son empreinte SHA256, à faire confirmer."""
    r = subprocess.run(['ssh-keyscan', '-T', '8', '-t', 'ed25519', '-p', str(port), addr], capture_output=True,
                       text=True, timeout=30)
    line = next((l for l in r.stdout.splitlines() if l and not l.startswith('#')), None)
    if not line:
        raise PveError(f'clé SSH de {addr}:{port} illisible ({r.stderr.strip()[:200]})')
    blob = base64.b64decode(line.split()[2])
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return line, fp


class Ssh:
    """Commandes sur un nœud par SSH (clé de l'appliance, clé d'hôte épinglée dans known_hosts)."""

    def __init__(self, cl: dict, node: str):
        nodes = json.loads(cl['nodes'] or '{}')
        n = nodes.get(node)
        if not n or not n.get('ip') or not n.get('host_key'):
            raise PveError(f'nœud {node} : accès SSH non configuré (Infrastructure › Proxmox VE › Nœuds)')
        self.cl, self.node, self.addr = cl, node, n['ip']
        kh = known_hosts(cl['id'])
        self.base = ['ssh', '-i', ensure_ssh_key(), '-p', str(cl['ssh_port']), '-o', 'BatchMode=yes',
                     '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={kh}', '-o', 'ConnectTimeout=15',
                     '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8', '-o', 'LogLevel=ERROR',
                     f'{cl["ssh_user"]}@{self.addr}']

    def popen(self, cmd: str, **kw) -> subprocess.Popen:
        return subprocess.Popen(self.base + ['--', cmd], **kw)

    def run(self, cmd: str, input: bytes | None = None, timeout: int = 300, check: bool = True) -> str:
        try:
            r = subprocess.run(self.base + ['--', cmd], input=input, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise PveError(f'{self.node} : commande trop longue ({cmd[:80]})') from None
        if check and r.returncode != 0:
            raise PveError(f'{self.node} : {cmd.split()[0]} en échec ({r.returncode}) : '
                           f'{r.stderr.decode(errors="replace").strip()[-400:]}')
        return r.stdout.decode(errors='replace')

    def tunnel(self, local: str, remote: str) -> subprocess.Popen:
        """Relais d'un socket Unix du nœud vers un socket Unix local (ssh -L)."""
        if os.path.exists(local):
            os.unlink(local)
        p = subprocess.Popen(self.base[:-1] + ['-N', '-o', 'ExitOnForwardFailure=yes', '-o',
                                               'StreamLocalBindUnlink=yes', '-L', f'{local}:{remote}',
                                               self.base[-1]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE)
        t0 = time.time()
        while not os.path.exists(local):
            if p.poll() is not None:
                raise PveError(f'relais SSH vers {self.node} refusé : '
                               f'{p.stderr.read().decode(errors="replace").strip()[-300:]}')
            if time.time() - t0 > 30:
                p.kill()
                raise PveError(f'relais SSH vers {self.node} : délai dépassé')
            time.sleep(0.1)
        return p

    # bibliothèque de Proxmox VE présente sur le nœud (rien n'y est installé : script lu sur l'entrée standard)
    def qmp(self, vmid: int, cmds: list[dict], timeout: int = 120) -> list[dict]:
        arg = base64.b64encode(json.dumps(cmds).encode()).decode()
        out = self.run(f'perl - {int(vmid)} {arg}', input=PERL_QMP.encode(), timeout=timeout)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise PveError(f'réponse QMP illisible : {out[-300:]}') from None

    def storage(self, action: str, volids: list[str]) -> dict:
        arg = base64.b64encode(json.dumps(volids).encode()).decode()
        out = self.run(f'perl - {shlex.quote(action)} {arg}', input=PERL_STORAGE.encode(), timeout=300)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise PveError(f'réponse du stockage illisible : {out[-300:]}') from None


PERL_QMP = r'''use strict; use warnings;
use JSON; use MIME::Base64;
use PVE::QemuServer::Monitor qw(mon_cmd);
my $vmid = shift @ARGV;
my $cmds = decode_json(decode_base64(shift @ARGV));
my @out;
for my $c (@$cmds) {
    my $r = eval { mon_cmd($vmid, $c->{execute}, %{$c->{arguments} // {}}) };
    if (my $e = $@) { $e =~ s/\s+$//; push @out, { error => "$e" }; last unless $c->{continue}; }
    else { push @out, { ok => JSON::true, return => $r }; }
}
print encode_json(\@out), "\n";
'''

PERL_STORAGE = r'''use strict; use warnings;
use JSON; use MIME::Base64;
use PVE::Storage;
my $action = shift @ARGV;
my $vols = decode_json(decode_base64(shift @ARGV));
my $cfg = PVE::Storage::config();
my %out;
if ($action eq 'activate' || $action eq 'info') {
    PVE::Storage::activate_volumes($cfg, $vols);
}
if ($action eq 'deactivate') {
    eval { PVE::Storage::deactivate_volumes($cfg, $vols) };
    print encode_json({ ok => JSON::true }), "\n"; exit 0;
}
for my $v (@$vols) {
    my ($path) = PVE::Storage::path($cfg, $v);
    my @p = PVE::Storage::parse_volname($cfg, $v);
    my $fmt = $p[6] // 'raw';
    my $size = eval { PVE::Storage::volume_size_info($cfg, $v, 30) };
    $out{$v} = { path => $path, format => $fmt, size => ($size // 0) + 0 };
}
print encode_json(\%out), "\n";
'''


def qmp_ok(res: list[dict], what: str) -> list:
    errs = [r['error'] for r in res if 'error' in r]
    if errs:
        raise PveError(f'{what} : {errs[0][:400]}')
    return [r.get('return') for r in res]


# ---------------------------------------------------------------------------------------------- nœuds et inventaire
def refresh_nodes(cid: str, actor: str | None = None) -> dict:
    """Nœuds du cluster (nom, adresse) d'après /cluster/status ; les clés SSH déjà confirmées sont gardées."""
    cl = get(cid)
    cur = json.loads(cl['nodes'] or '{}')
    with Api(cl) as api:
        try:
            st = api.get('/cluster/status') or []
            nodes = {n['name']: n.get('ip') for n in st if n.get('type') == 'node'}
        except PveError:
            nodes = {}
        if not nodes:
            nodes = {n['node']: None for n in api.get('/nodes') or []}
    out = {}
    for name, ip in nodes.items():
        old = cur.get(name, {})
        out[name] = {'ip': old.get('ip') or ip or (cl['host'] if len(nodes) == 1 else None),
                     'host_key': old.get('host_key'), 'host_fp': old.get('host_fp')}
    db.x('UPDATE pve_cluster SET nodes=? WHERE id=?', (json.dumps(out), cid))
    _write_known_hosts(cid, out)
    return out


def _write_known_hosts(cid: str, nodes: dict):
    p = known_hosts(cid)
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    with open(p, 'w') as f:
        for n in nodes.values():
            if n.get('host_key'):
                f.write(n['host_key'].strip() + '\n')
    os.chmod(p, 0o600)


def node_probe(cid: str, node: str, ip: str | None = None) -> dict:
    cl = get(cid)
    nodes = json.loads(cl['nodes'] or '{}')
    if node not in nodes:
        raise PveError('nœud inconnu (actualiser les nœuds)')
    addr = ip or nodes[node].get('ip')
    if not addr or not HOTE.fullmatch(addr):
        raise PveError('adresse du nœud requise')
    line, fp = scan_host_key(addr, cl['ssh_port'])
    return {'node': node, 'ip': addr, 'host_key': line, 'host_fp': fp}


def node_trust(cid: str, node: str, ip: str, host_fp: str, actor: str) -> dict:
    """Épingle la clé d'hôte SSH confirmée par l'administrateur puis vérifie l'accès (clé de l'appliance)."""
    cl = get(cid)
    nodes = json.loads(cl['nodes'] or '{}')
    if node not in nodes:
        raise PveError('nœud inconnu')
    line, fp = scan_host_key(ip, cl['ssh_port'])
    if fp != host_fp:
        raise PveError(f'clé SSH de {ip} changée entre la lecture et la confirmation ({fp})')
    nodes[node] = {'ip': ip, 'host_key': line, 'host_fp': fp}
    db.x('UPDATE pve_cluster SET nodes=? WHERE id=?', (json.dumps(nodes), cid))
    _write_known_hosts(cid, nodes)
    out = Ssh(get(cid), node).run('pveversion; qemu-img --version | head -1', timeout=30)
    db.audit(actor, '-', 'proxmox.noeud', node, {'ip': ip, 'cle': fp})
    return {'node': node, 'ok': True, 'version': out.strip()}


def sync(cid: str, log=lambda m: None) -> dict:
    """Inventaire (VM QEMU et conteneurs LXC hors modèles) → table vm ; résolution des SLA."""
    cl = get(cid)
    with Api(cl) as api:
        res = api.resources()
        try:            # version de Proxmox VE pour les retours de compatibilité (gardée localement)
            from . import retours
            retours.noter_proxmox(cid, api.get('/version'))
        except Exception:  # noqa: BLE001 - facultatif : l'inventaire continue
            pass
        agents = {}
        for g in res:
            if g['type'] == 'qemu':
                try:
                    c = api.guest_cfg(g['node'], 'qemu', g['vmid'])
                    agents[int(g['vmid'])] = agent_enabled(c)
                    g['ostype'] = c.get('ostype')
                except PveError:
                    pass
            else:
                try:
                    g['ostype'] = api.guest_cfg(g['node'], 'lxc', g['vmid']).get('ostype')
                except PveError:
                    pass
    slas = {s['name'].lower(): s['id'] for s in db.q('SELECT id, name FROM sla')}
    slas.update({re.sub(r'[^a-z0-9_+.-]', '-', k): v for k, v in list(slas.items())})
    assigns = db.q('SELECT * FROM sla_assignment WHERE vcenter_id=?', (cid,))
    resv = sla_resolve(res, assigns, slas)
    now = int(time.time())
    seen = set()
    for g in res:
        vid = int(g['vmid'])
        uuid = guest_uuid(cid, vid)
        seen.add(uuid)
        sid, src = resv.get(vid, (None, None))
        tools = ('agent QEMU' if agents.get(vid) else 'sans agent') if g['type'] == 'qemu' else 'conteneur'
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, sla_source, guest_os, power, tools, host, folder, '
             'seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uuid) DO UPDATE SET moid=excluded.moid, '
             'name=excluded.name, sla_id=excluded.sla_id, sla_source=excluded.sla_source, guest_os=excluded.guest_os, '
             'power=excluded.power, tools=excluded.tools, host=excluded.host, folder=excluded.folder, '
             'seen=excluded.seen',
             (uuid, cid, f'{g["type"]}/{vid}', g.get('name') or f'{g["type"]}-{vid}', sid, src,
              g.get('ostype') or g['type'], 'poweredOn' if g.get('status') == 'running' else 'poweredOff', tools,
              g['node'], g.get('pool') or '', now))
    db.x(f'DELETE FROM vm WHERE vcenter_id=? AND uuid NOT IN ({",".join("?" * len(seen)) or "NULL"})',
         (cid, *seen))
    return {'vms': len(res), 'protected': len(resv)}


def pools_and_tags(cid: str) -> dict:
    with Api(get(cid)) as api:
        pools = [p['poolid'] for p in api.get('/pools') or []]
        res = api.resources()
    tags = sorted({t.strip() for g in res for t in re.split(r'[;,\s]+', g.get('tags') or '') if t.strip()})
    return {'pools': pools, 'tags': tags, 'guests': [{'vmid': g['vmid'], 'name': g.get('name'), 'type': g['type'],
                                                      'node': g['node']} for g in res]}


def targets(cid: str, node: str | None = None) -> dict:
    """Nœuds, stockages (images / rootdir) et ponts réseau, pour la restauration."""
    with Api(get(cid)) as api:
        nodes = [n['node'] for n in api.get('/nodes') or [] if n.get('status') == 'online']
        out = {'nodes': nodes, 'storages': {}, 'bridges': {}}
        for n in ([node] if node else nodes):
            out['storages'][n] = [{'storage': s['storage'], 'type': s.get('type'), 'content': s.get('content', ''),
                                   'avail': s.get('avail'), 'shared': s.get('shared')}
                                  for s in api.get(f'/nodes/{n}/storage', enabled=1) or []
                                  if {'images', 'rootdir'} & set((s.get('content') or '').split(','))]
            out['bridges'][n] = [{'iface': b['iface'], 'ports': b.get('bridge_ports') or '',
                                  'cidr': b.get('cidr') or ''}
                                 for b in api.get(f'/nodes/{n}/network', type='any_bridge') or []]
    return out


# ---------------------------------------------------------------------------------------------- sauvegarde
def _row(uuid: str) -> tuple[dict, dict, str, int]:
    row = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not row or not is_pve(uuid):
        raise PveError('invité Proxmox VE inconnu de kastel (inventaire)')
    typ, vid = row['moid'].split('/', 1)
    return row, get(row['vcenter_id']), typ, int(vid)


def _locate(api: Api, row: dict, vid: int) -> str:
    """Nœud actuel de l'invité (il a pu migrer depuis l'inventaire)."""
    r = api.locate(vid)
    if not r:
        raise PveError(f'invité {vid} introuvable dans Proxmox VE')
    if r['node'] != row['host']:
        db.x('UPDATE vm SET host=? WHERE uuid=?', (r['node'], row['uuid']))
    return r['node']


def _work(cl: dict) -> str:
    return cl['work_dir'].rstrip('/')


@jobs.register('pve-sauvegarde')
def run_backup(ctx: jobs.Ctx) -> dict:
    from .backup import last_point, point_id_now
    uuid = ctx.session['target']
    row, cl, typ, vid = _row(uuid)
    sla = db.one('SELECT * FROM sla WHERE id=?', (ctx.params.get('sla_id') or row['sla_id'],))
    if not sla:
        raise PveError('aucun SLA affecté à l\'invité')
    repo = repos.get(sla['repository_id'])
    repos.mount(repo)
    db.x('UPDATE vm SET last_attempt=? WHERE uuid=?', (int(time.time()), uuid))
    try:
        with Api(cl) as api:
            node = _locate(api, row, vid)
            ctx.log(f'{"VM" if typ == "qemu" else "conteneur"} {row["name"]} ({vid}) sur le nœud {node} de '
                    f'{cl["name"]}, SLA {sla["name"]}, dépôt {repo["name"]}')
            pid = point_id_now()
            parent = last_point(uuid, repo['id'])
            if typ == 'qemu':
                manifest, stats = _backup_vm(ctx, api, cl, node, vid, row, sla, repo, pid, parent)
            else:
                manifest, stats = _backup_ct(ctx, api, cl, node, vid, row, sla, repo, pid, parent)
        mf = _tmp(json.dumps(manifest))
        try:
            engine.run(repo, ['point', 'commit', '--vm', uuid, '--point', pid, '--manifest-file', mf])
        finally:
            os.unlink(mf)
        ctx.log(f'point {pid} enregistré dans le dépôt ({manifest["kind"]})')
        prov = sum(d['capacity'] for d in manifest['vm']['disks']) if typ == 'qemu' else stats.get('bytes_total', 0)
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, parent, sla_id, consistency, '
             'bytes_read, bytes_stored, provisioned, session_id, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (pid, uuid, row['name'], repo['id'], manifest['created'], manifest['kind'], manifest['parent'],
              sla['id'], manifest['consistency'], stats.get('bytes_read', 0), stats.get('bytes_stored', 0), prov,
              ctx.id, json.dumps(manifest)))
        db.x('UPDATE vm SET last_error=NULL WHERE uuid=?', (uuid,))
        result = {'point': pid, 'kind': manifest['kind'], 'consistency': manifest['consistency'], **stats}
    except BaseException as e:
        db.x('UPDATE vm SET last_error=? WHERE uuid=?', (str(e)[:500], uuid))
        raise
    if sla['index_files']:
        try:
            ctx.log('index des fichiers du point…')
            if typ == 'qemu':
                from . import fileindex
                n = fileindex.index_point(pid, ctx)
            else:
                from . import partages
                n = partages.indexer(pid)
            result['files'] = n
            ctx.log(f'{n} entrées indexées')
        except Exception as e:  # noqa: BLE001 - l'index manquant n'invalide pas le point
            ctx.log(f'index des fichiers impossible : {e}')
            db.alert('warning', 'index', row['name'], f'index des fichiers du point {pid} impossible : {e}')
    ctx.progress(0.97)
    from . import retention
    retention.apply_vm(uuid, sla, ctx)
    return result


def _tmp(data: str) -> str:
    os.makedirs(config.TRAVAIL, exist_ok=True)
    fd, p = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.k-')
    with os.fdopen(fd, 'w') as f:
        f.write(data)
    return p


def block_nodes(qb: list[dict]) -> dict[str, dict]:
    """query-block → disque Proxmox (scsi0…) : nœud de bloc (node-name), taille, bitmaps présentes."""
    out = {}
    for b in qb or []:
        ins = b.get('inserted')
        if not ins:
            continue
        names = [b.get('device') or '', b.get('qdev') or '']
        label = None
        for n in names:
            m = re.search(r'(ide[0-3]|sata\d+|scsi\d+|virtio\d+|efidisk0)', n)
            if m:
                label = m.group(1)
                break
        if not label:
            continue
        out[label] = {'node': ins.get('node-name'), 'device': b.get('device') or ins.get('node-name'),
                      'size': int((ins.get('image') or {}).get('virtual-size') or 0),
                      'bitmaps': [x.get('name') for x in (ins.get('dirty-bitmaps') or b.get('dirty-bitmaps') or [])]}
    return out


def _freeze(ctx, api: Api, node: str, vid: int, row: dict) -> bool:
    try:
        api.agent(node, vid, 'ping')
    except PveError as e:
        ctx.log(f'agent QEMU injoignable ({e}) : cohérence brute')
        db.alert('warning', 'sauvegarde', row['name'], 'agent QEMU injoignable : point en cohérence brute')
        return False
    try:
        n = api.agent(node, vid, 'fsfreeze-freeze')
        ctx.log(f'systèmes de fichiers gelés par l\'agent QEMU ({(n or {}).get("result", n)})')
        return True
    except PveError as e:
        ctx.log(f'gel par l\'agent QEMU refusé ({e}) : cohérence brute')
        db.alert('warning', 'sauvegarde', row['name'], f'gel par l\'agent QEMU impossible : {e}')
        try:
            api.agent(node, vid, 'fsfreeze-thaw')
        except PveError:
            pass
        return False


def _thaw(ctx, api: Api, node: str, vid: int):
    for _ in range(3):
        try:
            api.agent(node, vid, 'fsfreeze-thaw')
            ctx.log('systèmes de fichiers dégelés')
            return
        except PveError as e:
            err = e
    ctx.log(f'dégel impossible : {err}')
    db.alert('error', 'sauvegarde', str(vid), f'dégel par l\'agent QEMU impossible : {err} (vérifier la VM)')


def _backup_vm(ctx, api: Api, cl: dict, node: str, vid: int, row: dict, sla: dict, repo: dict, pid: str,
               parent: dict | None) -> tuple[dict, dict]:
    cfg = api.guest_cfg(node, 'qemu', vid)
    if cfg.get('lock'):
        raise PveError(f'VM verrouillée par Proxmox VE ({cfg["lock"]}) : sauvegarde refusée')
    st = api.status(node, 'qemu', vid)
    running = st.get('status') == 'running'
    disks = vm_disks(cfg)
    if not disks:
        raise PveError('aucun disque à sauvegarder')
    ssh = Ssh(cl, node)
    pman = json.loads(parent['manifest']) if parent else None
    pdisks = {d['label']: d for d in (pman or {}).get('vm', {}).get('disks', [])}
    work = _work(cl)
    tag = f'{vid}-{pid}'
    rsock = f'/run/kastel-nbd-{tag}.sock'
    lsock = os.path.join(config.TRAVAIL, f'nbd-{ctx.id}.sock')
    os.makedirs(config.TRAVAIL, exist_ok=True)
    stats = {'bytes_read': 0, 'bytes_stored': 0, 'chunks_new': 0, 'chunks_reused': 0, 'chunks_zero': 0}
    out_disks = []
    warnings = []
    agent_on = agent_enabled(cfg)
    consistency = 'arrêt'
    tunnel = None
    state = {'fleece': [], 'exports': [], 'server': False, 'bitmaps_new': [], 'bitmaps_old': [], 'nbd_pid': None,
             'locked': False, 'volumes': []}
    ok = False
    try:
        ssh.run(f'qm set {vid} --lock backup', timeout=60)
        state['locked'] = True
        if running:
            qb = block_nodes(qmp_ok(ssh.qmp(vid, [{'execute': 'query-block'}]), 'query-block')[0])
            missing = [d['label'] for d in disks if d['label'] not in qb]
            for d in list(disks):
                if d['label'] == 'tpmstate0':
                    disks.remove(d)
                    warnings.append('tpmstate0 : état TPM (swtpm) non lu sur une VM allumée')
            if [m for m in missing if m != 'tpmstate0']:
                raise PveError(f'disques sans nœud QEMU : {", ".join(missing)}')
            quiesce = bool(sla['quiesce']) and agent_on
            consistency = 'brute'
            ssh.run(f'mkdir -p {shlex.quote(work)} && chmod 700 {shlex.quote(work)}', timeout=30)
            actions = []
            pre = []
            for d in disks:
                b = qb[d['label']]
                d['capacity'] = b['size']
                prev = pdisks.get(d['label'])
                old = prev.get('bitmap') if prev else None
                d['parent_bitmap'] = old if (old and old in b['bitmaps'] and prev['capacity'] == b['size']) else None
                d['bitmap'] = f'{SNAP_PREFIX}{pid}'
                d['fleece'] = f'{work}/fl-{tag}-{d["label"]}.qcow2'
                d['fnode'] = f'kfl{d["key"]}x{pid[-7:-1]}'
                d['bnode'] = b['node']
                pre.append(f'qemu-img create -q -f qcow2 {shlex.quote(d["fleece"])} {b["size"]}')
            ssh.run(' && '.join(pre), timeout=120)
            state['fleece'] = [d['fleece'] for d in disks]
            adds = [{'execute': 'blockdev-add', 'arguments': {
                'driver': 'qcow2', 'node-name': d['fnode'], 'backing': d['bnode'], 'discard': 'unmap',
                'file': {'driver': 'file', 'filename': d['fleece']}}} for d in disks]
            qmp_ok(ssh.qmp(vid, adds), 'image figée (blockdev-add)')
            state['fnodes'] = [d['fnode'] for d in disks]
            for d in disks:
                actions.append({'type': 'block-dirty-bitmap-add',
                                'data': {'node': d['bnode'], 'name': d['bitmap'], 'persistent': False}})
                if d['parent_bitmap']:
                    actions.append({'type': 'block-dirty-bitmap-disable',
                                    'data': {'node': d['bnode'], 'name': d['parent_bitmap']}})
                actions.append({'type': 'blockdev-backup', 'data': {
                    'device': d['bnode'], 'target': d['fnode'], 'sync': 'none', 'job-id': f'{d["fnode"]}j'}})
            frozen = _freeze(ctx, api, node, vid, row) if quiesce else False
            if not quiesce and sla['quiesce'] and not agent_on:
                ctx.log('agent QEMU non activé dans la VM (option agent) : cohérence brute')
                db.alert('warning', 'sauvegarde', row['name'], 'agent QEMU non activé : point en cohérence brute')
            try:
                t0 = time.time()
                qmp_ok(ssh.qmp(vid, [{'execute': 'transaction', 'arguments': {'actions': actions}}]),
                       'point figé (transaction QMP)')
                state['jobs'] = [f'{d["fnode"]}j' for d in disks]
                state['bitmaps_new'] = [(d['bnode'], d['bitmap']) for d in disks]
                state['bitmaps_old'] = [(d['bnode'], d['parent_bitmap']) for d in disks if d['parent_bitmap']]
            finally:
                if frozen:
                    _thaw(ctx, api, node, vid)
                    ctx.log(f'gel de {round(time.time() - t0 + 0.0005, 3)} s autour de la transaction QMP')
            consistency = 'applicative' if frozen else 'brute'
            ctx.log(f'point figé {pid} : {len(disks)} disque(s), image temporaire sous {work} (cohérence '
                    f'{consistency})')
            # nbd-server-start prend l'ancienne forme d'adresse (SocketAddressLegacy : type + data)
            cmds = [{'execute': 'nbd-server-start', 'arguments': {'addr': {'type': 'unix', 'data': {'path': rsock}}}}]
            for d in disks:
                exp = {'type': 'nbd', 'id': f'{d["fnode"]}e', 'node-name': d['fnode'], 'name': d['label'],
                       'writable': False}
                if d['parent_bitmap']:
                    exp['bitmaps'] = [d['parent_bitmap']]
                cmds.append({'execute': 'block-export-add', 'arguments': exp})
            res = ssh.qmp(vid, cmds)
            state['server'] = 'error' not in res[0]
            state['exports'] = [f'{d["fnode"]}e' for d, r in zip(disks, res[1:]) if 'error' not in r]
            qmp_ok(res, 'export NBD')
        else:
            vols = ssh.storage('activate', [d['volume'] for d in disks])
            state['volumes'] = [d['volume'] for d in disks]
            ssh.run(f'mkdir -p {shlex.quote(work)} && chmod 700 {shlex.quote(work)}', timeout=30)
            # un export par disque (qemu-nbd n'exporte qu'une image) : sockets distincts
            pids = []
            for d in disks:
                v = vols[d['volume']]
                d['capacity'] = int(v['size']) or d['size_hint']
                d['parent_bitmap'] = None
                d['bitmap'] = None
                s = f'{rsock}.{d["label"]}'
                pf = f'{work}/nbd-{tag}-{d["label"]}.pid'
                ssh.run(f'qemu-nbd --fork --read-only --persistent --shared=8 --pid-file={shlex.quote(pf)} '
                        f'--socket={shlex.quote(s)} --export-name={shlex.quote(d["label"])} '
                        f'--format={shlex.quote(v["format"])} {shlex.quote(v["path"])}', timeout=60)
                pids.append(pf)
            state['nbd_pid'] = pids
            ctx.log(f'VM éteinte : {len(disks)} volume(s) ouverts en lecture seule par qemu-nbd sur {node}')
        total = sum(d['capacity'] for d in disks) or 1
        done = 0
        for d in disks:
            ctx.check()
            remote = rsock if running else f'{rsock}.{d["label"]}'
            if tunnel:
                tunnel.terminate()
            tunnel = ssh.tunnel(lsock, remote)
            uri = f'nbd+unix:///{d["label"]}?socket={urllib.parse.quote(lsock)}'
            prev = pdisks.get(d['label'])
            use_parent = bool(d['parent_bitmap'] and parent)
            ctxname = f'qemu:dirty-bitmap:{d["parent_bitmap"]}' if use_parent else 'base:allocation'
            m = engine.run(repo, ['nbd-map', '--source', uri, '--context', ctxname])
            areas = m.get('areas') or []
            changed = int(m.get('bytes') or 0)
            if int(m.get('size') or 0) and int(m['size']) != d['capacity']:
                d['capacity'] = int(m['size'])
            if not use_parent and prev and parent:
                why = ('VM éteinte' if not running else
                       'bitmap absente (VM redémarrée ou migrée depuis le point précédent)'
                       if prev.get('bitmap') else 'point précédent sans bitmap')
                ctx.log(f'{d["label"]} : lecture des zones allouées ({why})')
            ctx.log(f'{d["label"]} ({d["volume"]}) : {d["capacity"] >> 20} Mio, {changed >> 20} Mio '
                    f'{"modifiés depuis le point " + parent["id"] if use_parent else "alloués"}')
            af = _tmp(json.dumps(areas))
            base = done

            def prog(p, o, base=base, cap=d['capacity']):
                ctx.progress((base + p * cap) / total * 0.9)
            args = ['backup-disk', '--vm', row['uuid'], '--point', pid, '--disk-key', str(d['key']),
                    '--capacity', str(d['capacity']), '--source', uri, '--areas-file', af, '--threads', '4']
            if use_parent or (parent and prev and prev.get('capacity') == d['capacity']):
                # zones non relues reprises du point précédent : seulement si la bitmap couvre tout l'écart
                if use_parent:
                    args += ['--parent', parent['id']]
            try:
                r = engine.run(repo, args, progress=prog, cancel=ctx.cancel)
            finally:
                os.unlink(af)
            for k in stats:
                stats[k] += int(r.get(k, 0))
            ctx.log(f'{d["label"]} : lus {int(r.get("bytes_read", 0)) >> 20} Mio, nouveaux blocs {r.get("chunks_new")}, '
                    f'repris {r.get("chunks_reused")}, nuls {r.get("chunks_zero")}, stockés '
                    f'{int(r.get("bytes_stored", 0)) >> 20} Mio en {r.get("seconds")} s')
            out_disks.append({'key': d['key'], 'label': d['label'], 'capacity': d['capacity'], 'volume': d['volume'],
                              'storage': d['storage'], 'options': d['options'], 'bitmap': d['bitmap'],
                              'changed_bytes': changed, 'parent_used': use_parent,
                              'controller': re.sub(r'\d+$', '', d['label']), 'thin': True})
            done += d['capacity']
        ok = True
    finally:
        if tunnel:
            tunnel.terminate()
            try:
                tunnel.wait(5)
            except subprocess.TimeoutExpired:
                tunnel.kill()
        if os.path.exists(lsock):
            os.unlink(lsock)
        _cleanup_vm(ctx, ssh, vid, state, ok)
    kind = 'incrémental' if parent and any(d['parent_used'] for d in out_disks) else ('complet' if not parent
                                                                                       else 'incrémental')
    nics = vm_nics(cfg)
    manifest = {
        'format': 'kastel-point', 'version': 1, 'type': 'pve-vm', 'point': pid, 'created': int(time.time()),
        'kind': kind, 'parent': parent['id'] if parent else None, 'consistency': consistency,
        'sla': sla['name'], 'stats': stats, 'warnings': warnings or None,
        'pve': {'cluster': cl['id'], 'cluster_name': cl['name'], 'host': cl['host'], 'node': node, 'vmid': vid,
                'type': 'qemu', 'config': cfg, 'running': running},
        'vm': {'name': row['name'], 'guest_id': cfg.get('ostype'), 'guest_full_name': cfg.get('ostype'),
               'num_cpu': int(cfg.get('cores', 1)) * int(cfg.get('sockets', 1)), 'memory_mb': int(cfg.get('memory', 512)),
               'firmware': 'efi' if cfg.get('bios') == 'ovmf' else 'bios', 'host': node,
               'datastore': disks[0]['storage'], 'disks': out_disks, 'nics': nics}}
    return manifest, stats


def _cleanup_vm(ctx, ssh: Ssh, vid: int, state: dict, ok: bool):
    """Retire export, travail de sauvegarde, image temporaire ; bitmaps : l'ancienne supprimée (succès) ou fusionnée
    dans la nouvelle (échec). Toujours exécuté ; chaque étape est indépendante."""
    cmds = []
    for e in state.get('exports', []):
        cmds.append({'execute': 'block-export-del', 'arguments': {'id': e, 'mode': 'hard'}, 'continue': True})
    if state.get('server'):
        cmds.append({'execute': 'nbd-server-stop', 'continue': True})
    for j in state.get('jobs', []):
        cmds.append({'execute': 'block-job-cancel', 'arguments': {'device': j, 'force': True}, 'continue': True})
    if cmds:
        try:
            ssh.qmp(vid, cmds)
        except PveError as e:
            ctx.log(f'nettoyage QMP : {e}')
    if state.get('fnodes'):
        # le travail annulé libère l'image figée de façon asynchrone : quelques essais courts
        left = list(state['fnodes'])
        for _ in range(20):
            res = ssh.qmp(vid, [{'execute': 'blockdev-del', 'arguments': {'node-name': n}, 'continue': True}
                                for n in left])
            left = [n for n, r in zip(left, res) if 'error' in r and 'not found' not in r['error'].lower()
                    and 'no node' not in r['error'].lower()]
            if not left:
                break
            time.sleep(0.5)
        if left:
            ctx.log(f'image figée non retirée de QEMU : {", ".join(left)}')
    bm = []
    if ok:
        for node, name in state.get('bitmaps_old', []):
            bm.append({'execute': 'block-dirty-bitmap-remove', 'arguments': {'node': node, 'name': name},
                       'continue': True})
    else:
        olds = dict(state.get('bitmaps_old', []))
        for node, name in state.get('bitmaps_new', []):
            if node in olds:
                # zones du point précédent non sauvegardées : reportées sur la nouvelle bitmap
                bm.append({'execute': 'block-dirty-bitmap-merge', 'arguments': {
                    'node': node, 'target': name, 'bitmaps': [olds[node]]}, 'continue': True})
                bm.append({'execute': 'block-dirty-bitmap-remove', 'arguments': {'node': node, 'name': olds[node]},
                           'continue': True})
            else:
                bm.append({'execute': 'block-dirty-bitmap-remove', 'arguments': {'node': node, 'name': name},
                           'continue': True})
    if bm:
        try:
            ssh.qmp(vid, bm)
        except PveError as e:
            ctx.log(f'bitmaps : {e}')
    sh = []
    if state.get('nbd_pid'):
        for pf in state['nbd_pid']:
            sh.append(f'[ -f {shlex.quote(pf)} ] && kill "$(cat {shlex.quote(pf)})" 2>/dev/null; '
                      f'rm -f {shlex.quote(pf)}')
    for f in state.get('fleece', []):
        sh.append(f'rm -f {shlex.quote(f)}')
    if sh:
        try:
            ssh.run('; '.join(sh) + '; true', timeout=60)
        except PveError as e:
            ctx.log(f'nettoyage du nœud : {e}')
    if state.get('volumes'):
        try:
            ssh.storage('deactivate', state['volumes'])
        except PveError:
            pass
    if state.get('locked'):
        try:
            ssh.run(f'qm unlock {vid}', timeout=60)
        except PveError as e:
            ctx.log(f'déverrouillage de la VM impossible : {e}')
            db.alert('error', 'sauvegarde', str(vid), f'VM {vid} restée verrouillée (qm unlock {vid}) : {e}')


def _backup_ct(ctx, api: Api, cl: dict, node: str, vid: int, row: dict, sla: dict, repo: dict, pid: str,
               parent: dict | None) -> tuple[dict, dict]:
    cfg = api.guest_cfg(node, 'lxc', vid)
    if cfg.get('lock'):
        raise PveError(f'conteneur verrouillé par Proxmox VE ({cfg["lock"]}) : sauvegarde refusée')
    st = api.status(node, 'lxc', vid)
    ssh = Ssh(cl, node)
    running = st.get('status') == 'running'
    mode = 'snapshot' if running else 'stop'
    expected = int(st.get('disk') or 0)
    ctx.log(f'archive vzdump (mode {mode}) lue en flux par SSH, {expected >> 20} Mio utilisés')
    # dossier temporaire par défaut de vzdump : il le rend accessible à l'utilisateur décalé d'un conteneur non
    # privilégié (un dossier 0700 de root le bloquerait : « tar: …/vzdumptmp…: Cannot open: Permission denied »)
    dump = ssh.popen(f'vzdump {vid} --stdout 1 --mode {mode} --compress 0 --lockwait 5', stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    err_lines: list[str] = []

    def read_err():
        for l in dump.stderr:
            err_lines.append(l.decode(errors='replace').rstrip())
    th = threading.Thread(target=read_err, daemon=True)
    th.start()
    args = ['files', 'backup', '--vm', row['uuid'], '--point', pid, '--tar-stdin', '--expected-size', str(expected)]
    if parent:
        args += ['--parent', parent['id']]
    try:
        r = engine.run(repo, args, progress=lambda p, o: ctx.progress(p * 0.9), cancel=ctx.cancel,
                       stdin_file=dump.stdout)
    except BaseException:
        dump.kill()
        raise
    finally:
        dump.stdout.close()
    rc = dump.wait(timeout=600)
    th.join(5)
    for l in err_lines[-12:]:
        if l.strip():
            ctx.log(f'vzdump : {l.strip()[:300]}')
    if rc != 0:
        raise PveError(f'vzdump en échec (code {rc}) : {" | ".join(err_lines[-3:])[:400]}')
    consistency = 'arrêt' if not running else (
        'brute' if any('suspend' in l for l in err_lines) and 'snapshot' not in ' '.join(err_lines) else 'snapshot')
    if any('falling back to suspend' in l.lower() or 'mode failure' in l.lower() for l in err_lines):
        consistency = 'suspension'
    stats = {k: r.get(k) for k in ('files', 'dirs', 'links', 'skipped', 'bytes_total', 'files_read',
                                   'files_reused', 'bytes_read', 'chunks_total', 'chunks_new', 'bytes_stored',
                                   'seconds')}
    ctx.log(f'{r.get("files")} fichiers, {r.get("dirs")} dossiers, {int(r.get("bytes_read") or 0) >> 20} Mio lus, '
            f'{r.get("chunks_new")} blocs nouveaux sur {r.get("chunks_total")} ({int(r.get("bytes_stored") or 0) >> 20} '
            f'Mio stockés) en {r.get("seconds")} s')
    for e in (r.get('errors') or [])[:20]:
        ctx.log(f'avertissement : {e}')
    manifest = {
        'format': 'kastel-point', 'version': 1, 'type': 'pve-ct', 'point': pid, 'created': int(time.time()),
        'kind': 'incrémental' if parent else 'complet', 'parent': parent['id'] if parent else None,
        'consistency': consistency, 'sla': sla['name'], 'stats': stats,
        'pve': {'cluster': cl['id'], 'cluster_name': cl['name'], 'host': cl['host'], 'node': node, 'vmid': vid,
                'type': 'lxc', 'config': cfg, 'running': running},
        'vm': {'name': row['name'], 'guest_id': cfg.get('ostype'), 'guest_full_name': cfg.get('ostype'),
               'num_cpu': int(cfg.get('cores', 1)), 'memory_mb': int(cfg.get('memory', 512)), 'host': node,
               'datastore': (parse_prop(str(cfg.get('rootfs', '')))[0] or ':').split(':')[0], 'disks': [],
               'nics': ct_nics(cfg)},
        'share': None}
    return manifest, {'bytes_read': r.get('bytes_read') or 0, 'bytes_stored': r.get('bytes_stored') or 0,
                      'chunks_new': r.get('chunks_new') or 0, 'files': r.get('files') or 0,
                      'bytes_total': r.get('bytes_total') or 0}


def submit_backup(uuid: str, actor: str, reason: str = 'manuel') -> str:
    row = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not row:
        raise PveError('invité inconnu')
    a = jobs.active_for(uuid)
    if a:
        return a['id']
    return jobs.submit('pve-sauvegarde', uuid, row['name'], actor, {'reason': reason})


# ---------------------------------------------------------------------------------------------- restauration
def _point(pid: str) -> tuple[dict, dict]:
    p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (pid,))
    if not p:
        raise PveError('point inconnu')
    m = json.loads(p['manifest'])
    if m.get('type') not in ('pve-vm', 'pve-ct'):
        raise PveError('point d\'un autre type que Proxmox VE')
    return p, m


def submit_restore(pid: str, name: str, actor: str, node: str | None = None, storage: str | None = None,
                   bridge: str | None = None, power_on: bool = False, keep_mac: bool = False,
                   connect_nics: bool | None = None, cluster_id: str | None = None) -> str:
    p, m = _point(pid)
    if m['type'] == 'pve-vm' and not re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$', name or ''):
        raise PveError('nom de VM Proxmox : lettres, chiffres, « . » et « - » (nom DNS), 63 caractères')
    if m['type'] == 'pve-ct' and not re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$', name or ''):
        raise PveError('nom d\'hôte du conteneur : lettres, chiffres, « . » et « - », 63 caractères')
    for v, rx, what in ((node, NOEUD, 'nœud'), (storage, STOCKAGE, 'stockage'), (bridge, PONT, 'pont')):
        if v and not rx.fullmatch(v):
            raise PveError(f'{what} invalide')
    return jobs.submit('pve-restauration', f'restauration:{name}', name, actor, {
        'point_id': pid, 'name': name, 'node': node, 'storage': storage, 'bridge': bridge, 'power_on': power_on,
        'keep_mac': keep_mac, 'connect_nics': connect_nics, 'cluster_id': cluster_id or m['pve']['cluster']})


@jobs.register('pve-restauration')
def run_restore(ctx: jobs.Ctx) -> dict:
    pr = ctx.params
    p, m = _point(pr['point_id'])
    cl = get(pr.get('cluster_id') or m['pve']['cluster'])
    connect = pr.get('connect_nics')
    with Api(cl) as api:
        if connect is None:
            orig = api.locate(m['pve']['vmid'])
            same = orig and orig.get('name') == m['vm']['name']
            connect = not same
            if same:
                ctx.log('invité d\'origine présent : cartes réseau de l\'invité restauré coupées (link_down)')
    r = restore_guest(ctx, p, m, cl, pr['name'], pr.get('node'), pr.get('storage'), pr.get('bridge'),
                      bool(pr.get('power_on')), bool(pr.get('keep_mac')), bool(connect))
    db.audit(ctx.session['actor'], '-', 'vm.restaurer', p['vm_name'],
             {'point': p['id'], 'vers': r['name'], 'vmid': r['vmid'], 'noeud': r['node']})
    return r


def restore_guest(ctx, p: dict, m: dict, cl: dict, name: str, node: str | None, storage: str | None,
                  bridge: str | None, power_on: bool, keep_mac: bool, connect: bool, test: bool = False) -> dict:
    repo = repos.get(p['repository_id'])
    repos.mount(repo)
    with Api(cl) as api:
        nodes = [n['node'] for n in api.get('/nodes') or [] if n.get('status') == 'online']
        node = node or (m['pve']['node'] if m['pve']['node'] in nodes else (nodes[0] if nodes else None))
        if node not in nodes:
            raise PveError(f'nœud {node} absent ou hors ligne')
        stores = {s['storage']: s for s in api.get(f'/nodes/{node}/storage', enabled=1) or []}
        storage = storage or m['vm'].get('datastore')
        want = 'images' if m['type'] == 'pve-vm' else 'rootdir'
        if storage not in stores or want not in (stores[storage].get('content') or ''):
            raise PveError(f'stockage {storage} absent du nœud {node} ou sans contenu « {want} »')
        if any((g.get('name') == name) for g in api.resources()):
            raise PveError(f'un invité « {name} » existe déjà')
        vmid = int(api.get('/cluster/nextid'))
        note = f'{NOTE} depuis le point {p["id"]} de {m["vm"]["name"]} ({m["pve"]["vmid"]}).'
        ctx.log(f'restauration de {m["vm"]["name"]} (point {p["id"]}) vers « {name} » ({vmid}) sur {node} / '
                f'{storage}, pont {bridge or "d’origine"}')
        if m['type'] == 'pve-vm':
            return _restore_vm(ctx, api, cl, repo, p, m, name, node, storage, bridge, vmid, power_on, keep_mac,
                               connect, note)
        return _restore_ct(ctx, api, cl, repo, p, m, name, node, storage, bridge, vmid, power_on, keep_mac,
                           connect, note)


def _restore_vm(ctx, api, cl, repo, p, m, name, node, storage, bridge, vmid, power_on, keep_mac, connect, note):
    cfg = m['pve']['config']
    sizes = {d['label']: d['capacity'] for d in m['vm']['disks']}
    params = restore_params(cfg, name, storage, bridge, keep_mac, connect, sizes, note)
    # disques non sauvegardés (tpmstate0 d'une VM allumée) : alloués vides
    params['vmid'] = vmid
    upid = api.post(f'/nodes/{node}/qemu', **params)
    api.wait(node, upid, 'création de la VM')
    ctx.log(f'VM {vmid} créée par l\'API (configuration, {len(m["vm"]["disks"])} disque(s) alloué(s))')
    created = {'vmid': vmid, 'node': node, 'name': name, 'type': 'qemu', 'storage': storage}
    try:
        new = api.guest_cfg(node, 'qemu', vmid)
        ssh = Ssh(cl, node)
        vols = {d['label']: parse_prop(str(new[d['label']]))[0] for d in m['vm']['disks'] if d['label'] in new}
        info = ssh.storage('activate', list(vols.values()))
        work = _work(cl)
        ssh.run(f'mkdir -p {shlex.quote(work)} && chmod 700 {shlex.quote(work)}', timeout=30)
        total = sum(d['capacity'] for d in m['vm']['disks']) or 1
        done = 0
        for d in m['vm']['disks']:
            ctx.check()
            vol = vols.get(d['label'])
            if not vol:
                raise PveError(f'{d["label"]} absent de la VM créée')
            v = info[vol]
            rs = f'/run/kastel-nbdw-{vmid}-{d["label"]}.sock'
            pf = f'{work}/nbdw-{vmid}-{d["label"]}.pid'
            ls = os.path.join(config.TRAVAIL, f'nbdw-{ctx.id}.sock')
            ssh.run(f'qemu-nbd --fork --persistent --pid-file={shlex.quote(pf)} --socket={shlex.quote(rs)} '
                    f'--export-name={shlex.quote(d["label"])} --format={shlex.quote(v["format"])} '
                    f'--discard=unmap --detect-zeroes=unmap --shared=8 {shlex.quote(v["path"])}', timeout=60)
            tun = None
            try:
                tun = ssh.tunnel(ls, rs)
                base = done

                def prog(x, o, base=base, cap=d['capacity']):
                    ctx.progress((base + x * cap) / total * 0.95)
                r = engine.run(repo, ['restore-disk', '--vm', p['vm_uuid'], '--point', p['id'], '--disk-key',
                                      str(d['key']), '--threads', '4', '--nbd-target',
                                      f'nbd+unix:///{d["label"]}?socket={urllib.parse.quote(ls)}'],
                               progress=prog, cancel=ctx.cancel)
                ctx.log(f'{d["label"]} écrit dans {vol} ({int(r.get("bytes_out", 0)) >> 20} Mio de données, '
                        f'{int(r.get("bytes_zero", 0)) >> 20} Mio de zéros, {r.get("seconds")} s)')
            finally:
                if tun:
                    tun.terminate()
                if os.path.exists(ls):
                    os.unlink(ls)
                ssh.run(f'[ -f {shlex.quote(pf)} ] && kill "$(cat {shlex.quote(pf)})"; rm -f {shlex.quote(pf)}; '
                        'true', timeout=60, check=False)
            done += d['capacity']
        ssh.storage('deactivate', list(vols.values()))
        if power_on:
            api.wait(node, api.post(f'/nodes/{node}/qemu/{vmid}/status/start'), 'démarrage de la VM restaurée')
            ctx.log(f'{name} démarrée')
        return created
    except BaseException:
        ctx.log(f'restauration interrompue : VM {vmid} incomplète supprimée')
        _destroy(api, node, 'qemu', vmid, ctx, force=True)
        raise


def _restore_ct(ctx, api, cl, repo, p, m, name, node, storage, bridge, vmid, power_on, keep_mac, connect, note):
    cfg = m['pve']['config']
    ssh = Ssh(cl, node)
    ts = time.strftime('%Y_%m_%d-%H_%M_%S', time.gmtime())
    tst = cl['transfer_storage']
    volid = f'{tst}:backup/vzdump-lxc-{vmid}-{ts}.tar'
    path = ssh.storage('path', [volid])[volid]['path']
    if not path.startswith('/'):
        raise PveError(f'stockage de transfert {tst} : chemin de fichier attendu')
    ctx.log(f'archive du point envoyée vers {volid}')
    eng, pf = _engine_popen(repo, ['files', 'tar', '--vm', p['vm_uuid'], '--point', p['id']])
    try:
        put = ssh.popen(f'umask 077; cat > {shlex.quote(path)}.part && mv {shlex.quote(path)}.part '
                        f'{shlex.quote(path)}', stdin=eng.stdout, stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE)
        eng.stdout.close()
        with travaux.surveiller(eng.pid):
            rc_put = put.wait(timeout=86400)
        rc_eng = eng.wait(timeout=60)
        if rc_eng != 0:
            raise PveError(f'moteur : archive du point en échec ({eng.stderr.read().decode(errors="replace")[-300:]})')
        if rc_put != 0:
            raise PveError(f'envoi de l\'archive en échec ({put.stderr.read().decode(errors="replace")[-300:]})')
    finally:
        os.unlink(pf)
    created = {'vmid': vmid, 'node': node, 'name': name, 'type': 'lxc', 'storage': storage}
    try:
        params = {'vmid': vmid, 'ostemplate': volid, 'restore': 1, 'storage': storage, 'hostname': name,
                  'description': ((cfg.get('description') or '') + '\n\n' + note).strip()}
        if cfg.get('unprivileged'):
            params['unprivileged'] = 1
        for n in ct_nics(cfg):
            _, o = parse_prop(str(cfg[n['label']]))
            if bridge:
                o['bridge'] = bridge
            if not keep_mac:
                o.pop('hwaddr', None)
            if connect:
                o.pop('link_down', None)
            else:
                o['link_down'] = '1'
            params[n['label']] = join_prop(None, o)
        upid = api.post(f'/nodes/{node}/lxc', **params)
        api.wait(node, upid, 'création du conteneur (restore=1)')
        ctx.log(f'conteneur {vmid} recréé par l\'API depuis l\'archive')
        if power_on:
            api.wait(node, api.post(f'/nodes/{node}/lxc/{vmid}/status/start'), 'démarrage du conteneur restauré')
            ctx.log(f'{name} démarré')
        return created
    except BaseException:
        if api.locate(vmid):
            _destroy(api, node, 'lxc', vmid, ctx, force=True)
        raise
    finally:
        try:
            api.delete(f'/nodes/{node}/storage/{tst}/content/{urllib.parse.quote(volid, safe="")}')
        except PveError:
            ssh.run(f'rm -f {shlex.quote(path)}', timeout=30, check=False)


def _engine_popen(repo: dict, args: list[str]) -> tuple[subprocess.Popen, str]:
    pw = db.read_secret(f'repo-{repo["id"]}')
    os.makedirs(config.TRAVAIL, exist_ok=True)
    fd, pf = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.pass-')
    with os.fdopen(fd, 'w') as f:
        f.write(pw or '')
    cmd = [config.ENGINE] + args[:2] + ['--repo', engine.repo_path(repo), '--passphrase-file', pf, '--quiet'] + args[2:]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL), pf


def _destroy(api: Api, node: str, typ: str, vmid: int, ctx, force: bool = False):
    try:
        cfg = api.guest_cfg(node, typ, vmid)
        if not force and NOTE not in (cfg.get('description') or ''):
            raise PveError(f'suppression refusée : {vmid} n\'est pas un invité restauré par kastel')
        st = api.status(node, typ, vmid)
        if st.get('status') == 'running':
            api.wait(node, api.post(f'/nodes/{node}/{typ}/{vmid}/status/stop'), 'arrêt')
        api.wait(node, api.delete(f'/nodes/{node}/{typ}/{vmid}', purge=1, **{'destroy-unreferenced-disks': 1}),
                 'suppression')
        ctx.log(f'invité {vmid} arrêté et supprimé')
    except Exception as e:  # noqa: BLE001 - signalé
        ctx.log(f'invité {vmid} non supprimé : {e}')
        db.alert('warning', 'test', str(vmid), f'invité Proxmox VE {vmid} non supprimé : {e}')


# ---------------------------------------------------------------------------------------------- test
@jobs.register('pve-test')
def run_test(ctx: jobs.Ctx) -> dict:
    """Test de restaurabilité : invité restauré sous « <nom>-kastel-test-<point> », cartes coupées (link_down) ou
    sur le pont isolé du cluster (sans port physique), démarré ; réussi quand l'agent QEMU répond et rapporte ses
    adresses (VM) ou quand le conteneur exécute une commande (LXC). Invité supprimé ensuite."""
    p, m = _point(ctx.params['point_id'])
    cl = get(m['pve']['cluster'])
    name = re.sub(r'[^A-Za-z0-9.-]', '-', f'{m["vm"]["name"]}-kastel-test-{p["id"]}')[:63].strip('-')
    detail = {'started': int(time.time())}
    bridge = cl['test_bridge'] or None
    with Api(cl) as api:
        if bridge:
            br = [b for n in [m['pve']['node']] for b in api.get(f'/nodes/{n}/network', type='any_bridge') or []
                  if b['iface'] == bridge]
            if br and (br[0].get('bridge_ports') or '').strip():
                raise PveError(f'pont {bridge} relié à {br[0]["bridge_ports"]} : test refusé (réseau non isolé)')
    detail['network'] = bridge or 'cartes coupées (link_down)'
    db.x("UPDATE point SET verified='test en cours', verify_session=? WHERE id=?", (ctx.id, p['id']))
    t0 = time.time()
    created = None
    try:
        created = restore_guest(ctx, p, m, cl, name, None, None, bridge, True, False, bool(bridge), test=True)
        detail.update({'vm': name, 'vmid': created['vmid'], 'node': created['node'],
                       'restore_s': round(time.time() - t0, 1)})
        ctx.log(f'invité de test démarré après {detail["restore_s"]} s de restauration')
        with Api(cl) as api:
            t1 = time.time()
            if m['type'] == 'pve-vm':
                agent = agent_enabled(m['pve']['config'])
                if not agent:
                    raise PveError('VM sans agent QEMU : démarrage du système non vérifiable')
                while True:
                    ctx.check()
                    try:
                        api.agent(created['node'], created['vmid'], 'ping')
                        break
                    except PveError:
                        if time.time() - t1 > 900:
                            raise PveError('l\'agent QEMU ne répond pas après 15 min (démarrage de l\'OS à vérifier)')
                        time.sleep(5)
                detail['agent_s'] = round(time.time() - t1, 1)
                ctx.log(f'agent QEMU joignable après {detail["agent_s"]} s')
                addrs = []
                t2 = time.time()
                while time.time() - t2 < 180:
                    try:
                        r = api.agent(created['node'], created['vmid'], 'network-get-interfaces', method='GET')
                        for i in (r or {}).get('result', []):
                            for a in i.get('ip-addresses') or []:
                                ip = a.get('ip-address')
                                if ip and not ipaddress.ip_address(ip.split('%')[0]).is_loopback:
                                    addrs.append(ip)
                    except (PveError, ValueError):
                        pass
                    if addrs:
                        break
                    time.sleep(5)
                detail['addresses'] = addrs
                if not addrs:
                    raise PveError('l\'agent QEMU ne rapporte aucune adresse : réseau de l\'invité non démarré')
                ctx.log(f'adresses rapportées par l\'agent : {", ".join(addrs[:6])}')
            else:
                ssh = Ssh(cl, created['node'])
                out = ssh.run(f'pct exec {created["vmid"]} -- /bin/sh -c "cat /etc/os-release | head -1; '
                              f'hostname"', timeout=120)
                detail['exec'] = out.strip()[:200]
                ctx.log(f'commande exécutée dans le conteneur : {detail["exec"]}')
        detail['ok'] = True
        detail['total_s'] = round(time.time() - t0, 1)
        db.x("UPDATE point SET verified='vérifié', verified_at=?, verify_detail=? WHERE id=?",
             (int(time.time()), json.dumps(detail), p['id']))
        db.audit(ctx.session['actor'], '-', 'point.tester', p['vm_name'], {'point': p['id'], 'ok': True})
        return detail
    except BaseException as e:
        detail['ok'] = False
        detail['error'] = str(e)
        db.x("UPDATE point SET verified='échec du test', verified_at=?, verify_detail=? WHERE id=?",
             (int(time.time()), json.dumps(detail), p['id']))
        raise
    finally:
        if created:
            with Api(cl) as api:
                _destroy(api, created['node'], created['type'], created['vmid'], ctx)


def submit_test(pid: str, actor: str) -> str:
    p, _ = _point(pid)
    return jobs.submit('pve-test', f'test:{p["vm_uuid"]}', p['vm_name'], actor, {'point_id': pid})


def cleanup_orphans(cid: str) -> list[str]:
    """Au démarrage : invités de test laissés par une session interrompue (nom « …-kastel-test-<point> » ET note
    de restauration kastel) arrêtés et supprimés."""
    cl = get(cid)
    gone = []

    class _C:
        def log(self, m):
            pass
    with Api(cl) as api:
        for g in api.resources():
            if TEST_NOM.search(g.get('name') or ''):
                _destroy(api, g['node'], g['type'], int(g['vmid']), _C())
                gone.append(g.get('name'))
    for n in gone:
        db.audit('kastel', '-', 'test.nettoyage', n)
    return gone


# ---------------------------------------------------------------------------------------------- fichiers
def _write_guest_file(api: Api, node: str, vid: int, path: str, data: bytes, windows: bool, log) -> None:
    """Fichier écrit dans la VM par l'agent QEMU (API agent/file-write, 61 440 caractères par appel) : morceaux
    base64 écrits côte à côte puis réunis par une commande de l'invité (agent/exec)."""
    step = 45 * 1024
    parts = [data[i:i + step] for i in range(0, len(data), step)] or [b'']
    names = []
    for i, part in enumerate(parts):
        n = f'{path}.p{i:05d}'
        api.agent(node, vid, 'file-write', file=n, content=base64.b64encode(part).decode(), encode=0)
        names.append(n)
    if windows:
        lst = ','.join("'" + x.replace("'", "''") + "'" for x in names)
        ps = (f"$o=[IO.File]::Create('{path}'); foreach($p in @({lst})){{$b=[IO.File]::ReadAllBytes($p);"
              f"$o.Write($b,0,$b.Length); Remove-Item -LiteralPath $p}}; $o.Close()")
        rc = _guest_exec(api, node, vid, ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps])
    else:
        sh = 'cat ' + ' '.join(shlex.quote(x) for x in names) + f' > {shlex.quote(path)} && rm -f ' + \
             ' '.join(shlex.quote(x) for x in names)
        rc = _guest_exec(api, node, vid, ['/bin/sh', '-c', sh])
    if rc != 0:
        raise PveError(f'assemblage du fichier dans l\'invité en échec (code {rc})')
    log(f'{len(data) >> 10} Kio écrits dans l\'invité par l\'agent QEMU ({len(parts)} morceau(x))')


def _guest_exec(api: Api, node: str, vid: int, cmd: list[str], timeout: int = 900) -> int:
    r = api.agent(node, vid, 'exec', command=cmd)
    pid = (r or {}).get('pid')
    t0 = time.time()
    while True:
        s = api.agent(node, vid, 'exec-status', method='GET', pid=pid) or {}
        if s.get('exited'):
            return int(s.get('exitcode', 1))
        if time.time() - t0 > timeout:
            raise PveError('commande dans l\'invité trop longue')
        time.sleep(0.5)


def file_restore_vm(ctx, s: dict, vol: str, paths: list[str], target_uuid: str, dest: str, mode: str) -> dict:
    """Restauration de fichiers d'un point monté (VM) vers une VM Proxmox VE par l'agent QEMU (aucun compte de
    l'invité : l'agent agit en root / SYSTEM)."""
    from . import filerestore
    row, cl, typ, vid = _row(target_uuid)
    if typ != 'qemu':
        raise PveError('cible : VM QEMU (conteneur : restaurer depuis un point de conteneur)')
    suf = time.strftime('.kastel-%Y%m%d-%H%M%S')
    with Api(cl) as api:
        node = _locate(api, row, vid)
        try:
            info = api.agent(node, vid, 'get-osinfo', method='GET') or {}
        except PveError as e:
            raise PveError(f'agent QEMU injoignable dans {row["name"]} : {e}') from None
        windows = 'windows' in json.dumps(info).lower() or dest[1:3] == ':\\'
        buf = io.BytesIO()
        if windows:
            fi = filerestore.build_zip(s, vol, paths, buf)
            tmp = f'C:\\Windows\\Temp\\kastel-{ctx.id}'
            _write_guest_file(api, node, vid, tmp + '.zip', buf.getvalue(), True, ctx.log)
            _write_guest_file(api, node, vid, tmp + '.ps1', filerestore.WIN_SCRIPT.encode('utf-8-sig'), True,
                              ctx.log)
            rc = _guest_exec(api, node, vid, ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy',
                                              'Bypass', '-File', tmp + '.ps1', '-A', tmp + '.zip', '-Mode', mode,
                                              '-Suf', suf, '-Dest', dest.rstrip('\\')])
            _guest_exec(api, node, vid, ['powershell.exe', '-NoProfile', '-Command',
                                         f"Remove-Item -Force -ErrorAction SilentlyContinue '{tmp}.ps1','{tmp}.zip',"
                                         f"'{tmp}.zip.err'"], timeout=60)
        else:
            fi = filerestore.build_tar(s, vol, paths, buf)
            tmp = f'/tmp/kastel-{ctx.id}'
            _write_guest_file(api, node, vid, tmp + '.tar.gz', buf.getvalue(), False, ctx.log)
            _write_guest_file(api, node, vid, tmp + '.sh', filerestore.LINUX_SCRIPT.encode(), False, ctx.log)
            rc = _guest_exec(api, node, vid, ['/bin/sh', tmp + '.sh', tmp + '.tar.gz', mode, suf, dest])
            _guest_exec(api, node, vid, ['/bin/rm', '-f', tmp + '.sh', tmp + '.tar.gz'], timeout=60)
    if rc != 0:
        raise PveError(f'extraction dans l\'invité en échec (code {rc})')
    ctx.log(f'fichiers restaurés dans {row["name"]} sous {dest} (mode {mode}) par l\'agent QEMU')
    return {'files': fi['files'], 'dest': dest, 'mode': mode, 'vm': row['name']}


def submit_ct_files(pid: str, paths: list[str], target_uuid: str | None, dest: str, mode: str, actor: str) -> str:
    from .filerestore import MODES
    p, m = _point(pid)
    if m['type'] != 'pve-ct':
        raise PveError('point de conteneur attendu')
    if mode not in MODES:
        raise PveError('mode : garder, ecraser ou ignorer')
    paths = [x.strip('/') for x in paths]
    if any('..' in x.split('/') for x in paths):
        raise PveError('chemin invalide')
    dest = dest or '/'
    if not re.fullmatch(r'^/[^\x00]*$', dest) or '..' in dest.split('/'):
        raise PveError('destination : chemin absolu du conteneur')
    target = target_uuid or p['vm_uuid']
    row = db.one('SELECT * FROM vm WHERE uuid=?', (target,))
    if not row or not row['moid'].startswith('lxc/'):
        raise PveError('conteneur cible inconnu')
    return jobs.submit('pve-fichiers', f'fichiers:{target}', row['name'], actor,
                       {'point': pid, 'paths': paths, 'target': target, 'dest': dest, 'mode': mode})


@jobs.register('pve-fichiers')
def run_ct_files(ctx: jobs.Ctx) -> dict:
    """Fichiers d'un point de conteneur vers un conteneur : archive tar.gz du point, `pct push` puis extraction par
    le script de restauration de kastel dans le conteneur (`pct exec`), modes garder / écraser / ignorer."""
    from .filerestore import LINUX_SCRIPT
    pr = ctx.params
    p, m = _point(pr['point'])
    row, cl, typ, vid = _row(pr['target'])
    repo = repos.get(p['repository_id'])
    repos.mount(repo)
    with Api(cl) as api:
        node = _locate(api, row, vid)
        if api.status(node, 'lxc', vid).get('status') != 'running':
            raise PveError(f'conteneur {row["name"]} arrêté : le démarrer d\'abord')
    ssh = Ssh(cl, node)
    work = _work(cl)
    args = ['files', 'tar', '--vm', p['vm_uuid'], '--point', p['id']]
    for x in pr['paths']:
        args += ['--path', x]
    eng, pf = _engine_popen(repo, args)
    tmp = f'{work}/ct-{ctx.id}'
    try:
        ssh.run(f'mkdir -p {shlex.quote(work)} && chmod 700 {shlex.quote(work)}', timeout=30)
        put = ssh.popen(f'umask 077; gzip -1 > {shlex.quote(tmp)}.tar.gz', stdin=eng.stdout,
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        eng.stdout.close()
        with travaux.surveiller(eng.pid):
            put.wait(timeout=86400)
        if put.returncode != 0 or eng.wait(timeout=60) != 0:
            raise PveError('archive des fichiers non transmise : ' +
                           (eng.stderr.read() + put.stderr.read()).decode(errors='replace')[-300:])
    finally:
        os.unlink(pf)
    suf = time.strftime('.kastel-%Y%m%d-%H%M%S')
    try:
        ssh.run(f'cat > {shlex.quote(tmp)}.sh', input=LINUX_SCRIPT.encode(), timeout=30)
        ssh.run(f'pct push {vid} {shlex.quote(tmp)}.tar.gz /tmp/kastel-{ctx.id}.tar.gz && '
                f'pct push {vid} {shlex.quote(tmp)}.sh /tmp/kastel-{ctx.id}.sh', timeout=3600)
        out = ssh.run(f'pct exec {vid} -- /bin/sh /tmp/kastel-{ctx.id}.sh /tmp/kastel-{ctx.id}.tar.gz '
                      f'{shlex.quote(pr["mode"])} {shlex.quote(suf)} {shlex.quote(pr["dest"])}; '
                      f'r=$?; pct exec {vid} -- rm -f /tmp/kastel-{ctx.id}.sh /tmp/kastel-{ctx.id}.tar.gz; exit $r',
                      timeout=3600, check=False)
    finally:
        ssh.run(f'rm -f {shlex.quote(tmp)}.tar.gz {shlex.quote(tmp)}.sh', timeout=30, check=False)
    ctx.log(f'{len(pr["paths"]) or "tous les"} élément(s) restauré(s) dans {row["name"]} sous {pr["dest"]} '
            f'(mode {pr["mode"]}) {out.strip()[:200]}')
    db.audit(ctx.session['actor'], '-', 'fichiers.restaurer', row['name'],
             {'point': p['id'], 'chemins': pr['paths'][:50], 'destination': pr['dest'], 'mode': pr['mode']})
    return {'dest': pr['dest'], 'mode': pr['mode'], 'vm': row['name']}

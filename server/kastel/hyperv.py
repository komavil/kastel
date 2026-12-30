"""Microsoft Hyper-V (0.4.0) : sauvegarde des VM d'hôtes Hyper-V (Windows Server 2016 et suivants, hôte seul ou
cluster de basculement) par un petit agent Rust installé sur chaque hôte (`agent-hyperv/`, service Windows
`kastel-hv-agent`).

L'agent ne reçoit aucune connexion : il interroge l'appliance (HTTPS 443 sortant, certificat de l'appliance épinglé
par son empreinte SHA-256, jeton propre à l'agent remis à l'enrôlement) par longue interrogation, exécute les
commandes et pousse les blocs lus. Rien n'est ouvert sur l'hôte.

Sauvegarde d'une VM :
1. point de contrôle de récupération (type 32768) cohérent avec les applications (VSS dans l'invité, comme un point
   de contrôle de production ; repli « cohérent après plantage » si les services d'intégration ne répondent pas,
   avec alerte) ;
2. zones modifiées de chaque disque depuis le point de référence RCT du point précédent
   (QueryChangesVirtualDisk) ; premier point ou suivi RCT perdu : disque entier (blocs nuls non transmis) ;
3. l'agent attache le disque figé en lecture seule et pousse les blocs (flux « kframes ») ; l'appliance les passe
   au moteur (source `stream:-`) qui ne réécrit que les blocs changés (point incrémental permanent, chaque point
   est complet) ;
4. le point de contrôle est converti en point de référence RCT (ConvertToReferencePoint : ses différences sont
   fusionnées, il disparaît de la liste des points de contrôle) ; l'ancien point de référence est détruit.

Restauration : l'agent crée des VHDX dynamiques vides, les écrit depuis le flux du moteur
(`restore-disk --format frames`), puis recrée la VM autour (génération, processeurs, mémoire, contrôleurs,
cartes et commutateurs, VLAN, démarrage sécurisé, rôle de cluster si demandé). Test de restaurabilité : VM de test
sans réseau (ou sur un commutateur privé), démarrée, preuve = pulsation des services d'intégration, puis supprimée.
Restauration de fichiers : volumes du point montés par l'appliance (comme pour vSphere) ; dans une VM Windows par
PowerShell Direct (VMBus, sans réseau ; droits NTFS et dates repris), dans une VM Linux par le service invité
Hyper-V (Copy-VMFile, démon de copie de fichiers de l'invité).

SLA : affectation directe d'une VM, d'un hôte ou d'un cluster ; ou étiquette `#kastel-<sla>` dans les notes de la
VM (prioritaire sur l'hôte et le cluster)."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import threading
import time

from . import config, db, engine, jobs, repos, scelles

SCHEMA = """
CREATE TABLE IF NOT EXISTS hv_agent(
  id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, last_seen INTEGER, address TEXT NOT NULL DEFAULT '', cluster TEXT,
  inventory TEXT NOT NULL DEFAULT '{}', inventory_at INTEGER, test_switch TEXT);
CREATE TABLE IF NOT EXISTS hv_enrolment(
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  actor TEXT NOT NULL, used INTEGER);
"""

ENROL_TTL = 24 * 3600
ONLINE_S = 90
NOM_VM = re.compile(r'^[A-Za-z0-9 ._()-]{1,80}$')
NOM_COMMUTATEUR = re.compile(r'^[^\x00-\x1f"\'`$;|&<>]{1,100}$')
DOSSIER = re.compile(r'^[A-Za-z]:\\[^\x00-\x1f"\'`$;|&<>*?]{0,240}$|^\\\\[^\x00-\x1f"\'`$;|&<>*?]{3,240}$')
GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
HOTE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$')
ETIQUETTE = re.compile(r'#kastel-([a-z0-9_+.-]{1,64})', re.I)
TEST_NOM = re.compile(r'-kastel-test-\d{8}T\d{6}Z$')
# contrôleurs : numéro de disque stable dans le dépôt
CONTROLEURS = {'IDE': 1000, 'SCSI': 2000}
CMD_TIMEOUT = 900
REDELIVER_S = 3


class HvError(RuntimeError):
    pass


def init():
    with db._wlock:
        db.conn().executescript(SCHEMA)
    # tests interrompus par un redémarrage du service
    db.x("UPDATE point SET verified='non vérifié' WHERE verified='test en cours' AND vm_uuid LIKE 'hv-%'")


# ---------------------------------------------------------------------------------------------- utilitaires purs
def vm_uuid(vm_id: str) -> str:
    return 'hv-' + vm_id.lower()


def is_hv(uuid: str | None) -> bool:
    return bool(uuid) and uuid.startswith('hv-')


def disk_key(d: dict) -> int:
    t = str(d.get('controller_type') or '').upper()
    if t not in CONTROLEURS:
        raise HvError(f'contrôleur de disque inconnu : {t}')
    return CONTROLEURS[t] + int(d['controller_number']) * 100 + int(d['controller_location'])


def disk_label(d: dict) -> str:
    return f'{str(d["controller_type"]).upper()} {d["controller_number"]}:{d["controller_location"]}'


def aligned_runs(areas: list, capacity: int, cs: int) -> list[list[int]]:
    """Blocs du dépôt à lire pour couvrir des zones : alignés, fusionnés, bornés à la capacité (même calcul que
    frames::aligned_chunks du moteur et de l'agent)."""
    idx = set()
    for off, ln in areas:
        off, ln = int(off), int(ln)
        if ln <= 0 or off >= capacity:
            continue
        end = min(off + ln, capacity)
        idx.update(range(off // cs, (end - 1) // cs + 1))
    out: list[list[int]] = []
    for i in sorted(idx):
        o = i * cs
        ln = min(cs, capacity - o)
        if out and out[-1][0] + out[-1][1] == o:
            out[-1][1] += ln
        else:
            out.append([o, ln])
    return out


def sla_resolve(vms: list[dict], host: str, cluster: str | None, assignments: list[dict],
                slas: dict[str, str]) -> dict[str, tuple[str, str]]:
    """VMId → (sla_id, source). Ordre : VM, étiquette #kastel-<sla> des notes, hôte, cluster. `slas` : nom de SLA en
    minuscules (et forme d'étiquette) → id. Fonction pure (testée)."""
    direct = {a['ref'].lower(): a for a in assignments if a['kind'] == 'hv-vm'}
    hosts = {a['ref'].lower(): a for a in assignments if a['kind'] == 'hv-host'}
    clusters = {a['ref'].lower(): a for a in assignments if a['kind'] == 'hv-cluster'}
    out = {}
    for v in vms:
        vid = v['id'].lower()
        a = direct.get(vid)
        if a:
            out[vid] = (a['sla_id'], 'VM')
            continue
        tag = next((m.group(1).lower() for m in ETIQUETTE.finditer(v.get('notes') or '')
                    if m.group(1).lower() in slas), None)
        if tag:
            out[vid] = (slas[tag], f'étiquette #kastel-{tag}')
            continue
        a = hosts.get(host.lower())
        if a:
            out[vid] = (a['sla_id'], f'hôte {host}')
            continue
        if cluster and cluster.lower() in clusters:
            out[vid] = (clusters[cluster.lower()]['sla_id'], f'cluster {cluster}')
    return out


def sla_tag(name: str) -> str:
    """Étiquette à poser dans les notes d'une VM pour lui affecter le SLA « name »."""
    return '#kastel-' + re.sub(r'[^a-z0-9_+.-]', '-', name.lower())


def heartbeat_ok(hb: str | None) -> bool:
    return bool(hb) and str(hb).startswith('Ok')


def _drive(i: str) -> str:
    """« Microsoft:<VM>\\<contrôleur>\\0\\1\\D » (lecteur) ou « …\\L » (disque du point de référence) → partie
    commune : contrôleur, numéro, emplacement (le premier élément nomme la VM ou le point de contrôle)."""
    return '\\'.join(str(i).split('\\')[1:-1]).lower()


def rct_for_disks(disks: list[dict], ref: dict | None) -> dict[int, str]:
    """Identifiant RCT du point de référence pour chaque disque (clé) : par l'identifiant du lecteur (VirtualDisk-
    Identifiers du point de référence, même ordre que ResilientChangeTrackingIdentifiers), sinon dans l'ordre (un
    seul disque), sinon l'identifiant lu sur le disque figé."""
    out: dict[int, str] = {}
    ids = [_drive(x) for x in (ref or {}).get('disk_ids') or []]
    rcts = list((ref or {}).get('rct_ids') or [])
    for d in disks:
        drive = _drive(d.get('id') or '') if d.get('id') else ''
        if drive and drive in ids and ids.index(drive) < len(rcts):
            out[d['key']] = rcts[ids.index(drive)]
        elif len(disks) == 1 and len(rcts) == 1:
            out[d['key']] = rcts[0]
        elif (d.get('info') or {}).get('rct_id'):
            out[d['key']] = d['info']['rct_id']
    return out


def _hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


# ---------------------------------------------------------------------------------------------- agents
def public(a: dict) -> dict:
    inv = json.loads(a['inventory'] or '{}')
    now = time.time()
    return {'id': a['id'], 'host': a['host'], 'version': a['version'], 'created': a['created'],
            'last_seen': a['last_seen'], 'online': bool(a['last_seen'] and now - a['last_seen'] < ONLINE_S),
            'address': a['address'], 'cluster': a['cluster'], 'inventory_at': a['inventory_at'],
            'test_switch': a['test_switch'],
            'os': inv.get('os'), 'build': inv.get('build'), 'domain': inv.get('domain'),
            'vm_path': inv.get('vm_path'), 'vhd_path': inv.get('vhd_path'), 'csv': inv.get('csv') or [],
            'switches': inv.get('switches') or [], 'logical_processors': inv.get('logical_processors'),
            'memory': inv.get('memory'),
            'vms': db.one('SELECT COUNT(*) n FROM vm WHERE vcenter_id=?', (a['id'],))['n'],
            'protected': db.one('SELECT COUNT(*) n FROM vm WHERE vcenter_id=? AND sla_id IS NOT NULL', (a['id'],))['n']}


def agents() -> list[dict]:
    return [public(a) for a in db.q('SELECT * FROM hv_agent ORDER BY host')]


def get_agent(aid: str) -> dict:
    a = db.one('SELECT * FROM hv_agent WHERE id=?', (aid,))
    if not a:
        raise HvError('agent Hyper-V inconnu')
    return a


def agent_for_host(host: str) -> dict | None:
    return db.one('SELECT * FROM hv_agent WHERE lower(host)=lower(?)', (host,))


def create_enrolment(actor: str) -> dict:
    tok = 'kev1.' + secrets.token_urlsafe(24)
    now = int(time.time())
    db.x('DELETE FROM hv_enrolment WHERE expires < ?', (now,))
    eid = db.new_id('hve')
    db.x('INSERT INTO hv_enrolment(id, token_hash, created, expires, actor) VALUES(?,?,?,?,?)',
         (eid, _hash(tok), now, now + ENROL_TTL, actor))
    return {'id': eid, 'token': tok, 'expires': now + ENROL_TTL}


def enrol(token: str, host: str, version: str, address: str) -> dict:
    if not HOTE.fullmatch(host or ''):
        raise HvError('nom d\'hôte invalide')
    now = int(time.time())
    with db._wlock:
        e = db.one('SELECT * FROM hv_enrolment WHERE token_hash=?', (_hash(token or ''),))
        if not e or e['used'] or e['expires'] < now:
            raise HvError('jeton d\'enrôlement inconnu, expiré ou déjà utilisé')
        db.x('UPDATE hv_enrolment SET used=? WHERE id=?', (now, e['id']))
        cle = secrets.token_urlsafe(32)
        old = agent_for_host(host)
        aid = old['id'] if old else db.new_id('hva')
        tok = f'{aid}.{cle}'
        if old:
            db.x('UPDATE hv_agent SET token_hash=?, version=?, last_seen=?, address=? WHERE id=?',
                 (_hash(tok), version[:32], now, address, aid))
        else:
            db.x('INSERT INTO hv_agent(id, host, token_hash, version, created, last_seen, address) '
                 'VALUES(?,?,?,?,?,?,?)', (aid, host, _hash(tok), version[:32], now, now, address))
    db.audit(e['actor'], address, 'hyperv.agent.enroler', host, {'agent': aid, 'version': version[:32],
                                                                 'reenrolement': bool(old)})
    return {'agent_id': aid, 'token': tok}


def authenticate(authorization: str | None, address: str) -> dict:
    """Agent du jeton « Bearer <id>.<secret> » ; met à jour sa dernière présence."""
    if not authorization or not authorization.startswith('Bearer '):
        raise HvError('jeton d\'agent absent')
    tok = authorization[7:].strip()
    aid = tok.split('.', 1)[0]
    a = db.one('SELECT * FROM hv_agent WHERE id=?', (aid,))
    if not a or not hmac.compare_digest(a['token_hash'], _hash(tok)):
        raise HvError('jeton d\'agent refusé')
    if not scelles.agent_conforme(a):
        raise HvError('agent modifié hors de kastel : refusé')
    now = int(time.time())
    if not a['last_seen'] or now - a['last_seen'] >= 5 or a['address'] != address:
        db.x('UPDATE hv_agent SET last_seen=?, address=? WHERE id=?', (now, address, aid))
    return a


def hello(a: dict, host: str, version: str):
    if version and version != a['version']:
        db.x('UPDATE hv_agent SET version=? WHERE id=?', (version[:32], a['id']))
    if host and host.lower() != a['host'].lower():
        db.alert('warning', 'hyperv', a['host'], f'l\'agent annonce un autre nom d\'hôte : {host}')


def delete_agent(aid: str, actor: str):
    a = get_agent(aid)
    db.x('DELETE FROM vm WHERE vcenter_id=?', (aid,))
    db.x("DELETE FROM sla_assignment WHERE vcenter_id=?", (aid,))
    db.x('DELETE FROM hv_agent WHERE id=?', (aid,))
    db.audit(actor, '-', 'hyperv.agent.supprimer', a['host'], {'agent': aid})


def set_test_switch(aid: str, switch: str | None, actor: str):
    a = get_agent(aid)
    if switch:
        if not NOM_COMMUTATEUR.fullmatch(switch):
            raise HvError('nom de commutateur invalide')
        sw = {s['name']: s for s in json.loads(a['inventory'] or '{}').get('switches') or []}
        if switch not in sw:
            raise HvError(f'commutateur {switch} absent de l\'hôte {a["host"]}')
        if sw[switch].get('type') not in ('Private', '0'):
            raise HvError(f'le commutateur {switch} n\'est pas privé : test refusé (réseau non isolé)')
    db.x('UPDATE hv_agent SET test_switch=? WHERE id=?', (switch or None, aid))
    db.audit(actor, '-', 'hyperv.agent.reseau-test', a['host'], {'commutateur': switch})


# ---------------------------------------------------------------------------------------------- inventaire
def store_inventory(a: dict, inv: dict) -> dict:
    if not isinstance(inv, dict) or not isinstance(inv.get('vms'), list):
        raise HvError('inventaire illisible')
    now = int(time.time())
    db.x('UPDATE hv_agent SET inventory=?, inventory_at=?, cluster=? WHERE id=?',
         (json.dumps(inv), now, inv.get('cluster'), a['id']))
    return sync(a['id'])


def sync(aid: str) -> dict:
    """Inventaire reçu de l'agent → table vm ; résolution des SLA."""
    a = get_agent(aid)
    inv = json.loads(a['inventory'] or '{}')
    vms = [v for v in inv.get('vms') or [] if GUID.fullmatch(str(v.get('id', '')))]
    slas = {s['name'].lower(): s['id'] for s in db.q('SELECT id, name FROM sla')}
    slas.update({re.sub(r'[^a-z0-9_+.-]', '-', k): v for k, v in list(slas.items())})
    assigns = db.q("SELECT * FROM sla_assignment WHERE kind LIKE 'hv-%'")
    resv = sla_resolve(vms, a['host'], a['cluster'], assigns, slas)
    now = int(time.time())
    seen = []
    for v in vms:
        uuid = vm_uuid(v['id'])
        seen.append(uuid)
        sid, src = resv.get(v['id'].lower(), (None, None))
        ic = {i.get('key'): i for i in v.get('integration') or []}
        tools = 'services d\'intégration' if heartbeat_ok(v.get('heartbeat')) else (
            'sans pulsation' if v.get('state') == 'Running' else 'éteinte')
        if ic.get('vss') and not ic['vss'].get('enabled'):
            tools += ' (VSS désactivé)'
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, sla_source, guest_os, power, tools, host, folder, '
             'seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uuid) DO UPDATE SET vcenter_id=excluded.vcenter_id, '
             'moid=excluded.moid, name=excluded.name, sla_id=excluded.sla_id, sla_source=excluded.sla_source, '
             'guest_os=excluded.guest_os, power=excluded.power, tools=excluded.tools, host=excluded.host, '
             'folder=excluded.folder, seen=excluded.seen',
             (uuid, aid, 'hv/' + v['id'].lower(), v.get('name') or v['id'], sid, src,
              f'Hyper-V génération {v.get("generation")}', 'poweredOn' if v.get('state') == 'Running' else 'poweredOff',
              tools, a['host'], a['cluster'] or '', now))
    db.x(f'DELETE FROM vm WHERE vcenter_id=? AND uuid NOT IN ({",".join("?" * len(seen)) or "NULL"})',
         (aid, *seen))
    return {'vms': len(vms), 'protected': len(resv)}


def sync_all():
    for a in db.q('SELECT id FROM hv_agent'):
        try:
            sync(a['id'])
        except Exception as e:  # noqa: BLE001 - un agent en erreur n'empêche pas les autres
            db.alert('warning', 'hyperv', a['id'], f'résolution des SLA impossible : {e}')


def assign(sla_id: str | None, kind: str, ref: str, label: str, actor: str) -> dict:
    if kind not in ('hv-vm', 'hv-host', 'hv-cluster'):
        raise HvError('type d\'affectation : hv-vm, hv-host ou hv-cluster')
    if kind == 'hv-vm' and not GUID.fullmatch(ref):
        raise HvError('VM : identifiant Hyper-V (VMId) attendu')
    if kind != 'hv-vm' and not HOTE.fullmatch(ref):
        raise HvError('nom d\'hôte ou de cluster invalide')
    if sla_id and not db.one('SELECT 1 FROM sla WHERE id=?', (sla_id,)):
        raise HvError('SLA inconnu')
    ref = ref.lower()
    db.x('DELETE FROM sla_assignment WHERE vcenter_id=? AND kind=? AND ref=?', ('hyperv', kind, ref))
    if sla_id:
        db.x('INSERT INTO sla_assignment(id, sla_id, vcenter_id, kind, ref, label, created) VALUES(?,?,?,?,?,?,?)',
             (db.new_id('a'), sla_id, 'hyperv', kind, ref, (label or ref)[:200], int(time.time())))
    db.audit(actor, '-', 'hyperv.sla.affecter', label or ref, {'type': kind, 'ref': ref, 'sla': sla_id})
    sync_all()
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- canal des commandes
class _Bus:
    """File de commandes par agent (longue interrogation) et résultats attendus."""

    def __init__(self):
        self.cv = threading.Condition()
        self.queues: dict[str, list[dict]] = {}
        self.waiting: dict[str, dict] = {}
        self.delivered: dict[str, tuple[str, dict, float]] = {}   # remises : id → (agent, commande, instant)

    def call(self, aid: str, op: str, params: dict, timeout: int = CMD_TIMEOUT, cid: str | None = None,
             cancel: threading.Event | None = None) -> dict:
        a = get_agent(aid)
        if not a['last_seen'] or time.time() - a['last_seen'] > ONLINE_S:
            raise HvError(f'agent de {a["host"]} hors ligne (dernière présence : '
                          f'{time.strftime("%d/%m %H:%M", time.localtime(a["last_seen"])) if a["last_seen"] else "jamais"})')
        cid = cid or db.new_id('c')
        w = {'done': threading.Event(), 'result': None, 'agent': aid, 'op': op}
        with self.cv:
            self.waiting[cid] = w
            self.queues.setdefault(aid, []).append({'id': cid, 'op': op, 'params': params})
            self.cv.notify_all()
        t0 = time.time()
        try:
            while not w['done'].wait(1):
                if cancel is not None and cancel.is_set():
                    raise jobs.Cancelled()
                if time.time() - t0 > timeout:
                    raise HvError(f'{op} : pas de réponse de l\'agent de {a["host"]} en {timeout} s')
            r = w['result'] or {}
        finally:
            with self.cv:
                self.waiting.pop(cid, None)
                self.delivered.pop(cid, None)
                q = self.queues.get(aid) or []
                self.queues[aid] = [c for c in q if c['id'] != cid]
        if not r.get('ok'):
            raise HvError(f'{op} sur {a["host"]} : {r.get("error") or "échec"}')
        return r.get('result') or {}

    def poll(self, aid: str, wait: float, running: set[str] | None = None) -> dict | None:
        end = time.time() + max(0.0, min(wait, 25.0))
        with self.cv:
            if running is not None:
                # remise perdue (connexion coupée, agent redémarré) : la commande n'a pas été reçue, elle est renvoyée
                now = time.time()
                for cid, (a2, cmd, t) in list(self.delivered.items()):
                    if a2 == aid and cid not in running and now - t > REDELIVER_S and cid in self.waiting \
                            and not self.waiting[cid]["done"].is_set():
                        del self.delivered[cid]
                        self.queues.setdefault(aid, []).insert(0, cmd)
            while True:
                q = self.queues.get(aid)
                if q:
                    cmd = q.pop(0)
                    self.delivered[cmd['id']] = (aid, cmd, time.time())
                    return cmd
                left = end - time.time()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def result(self, aid: str, cid: str, body: dict) -> bool:
        with self.cv:
            w = self.waiting.get(cid)
        if not w or w['agent'] != aid:
            return False
        w['result'] = body if isinstance(body, dict) else {'ok': False, 'error': 'résultat illisible'}
        w['done'].set()
        return True


BUS = _Bus()
# flux attendus : identifiant de commande → contexte (sauvegarde : tuyau vers le moteur ; restauration : point)
_streams: dict[str, dict] = {}
_slock = threading.Lock()


def stream_expect(cid: str, ctx: dict):
    with _slock:
        _streams[cid] = ctx


def stream_take(cid: str, aid: str, kind: str) -> dict:
    with _slock:
        s = _streams.get(cid)
    if not s or s['agent'] != aid or s['kind'] != kind:
        raise HvError('flux inattendu')
    return s


def stream_drop(cid: str):
    with _slock:
        _streams.pop(cid, None)


# ---------------------------------------------------------------------------------------------- moteur
_chunk_sizes: dict[str, int] = {}


def chunk_size(repo: dict) -> int:
    if repo['id'] not in _chunk_sizes:
        r = engine.run(repo, ['repo', 'info'])
        _chunk_sizes[repo['id']] = int(r['chunk_size'])
    return _chunk_sizes[repo['id']]


def _tmp(data: str) -> str:
    from .backup import _tmpfile
    return _tmpfile(data)


# ---------------------------------------------------------------------------------------------- sauvegarde
def _row(uuid: str) -> tuple[dict, dict]:
    row = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not row or not is_hv(uuid):
        raise HvError('VM Hyper-V inconnue de kastel (inventaire)')
    return row, get_agent(row['vcenter_id'])


def vm_id_of(uuid: str) -> str:
    return uuid[3:]


def manifest_vm(cfg: dict, out_disks: list[dict], host: str) -> dict:
    """Configuration de la VM gardée dans le manifeste du point : celle de l'inventaire de l'agent, plus les champs
    communs aux autres sources (firmware efi / bios, num_cpu, memory_mb…). « firmware » vaut efi / bios comme pour
    vSphere (affichage, export) ; démarrage sécurisé et modèle Hyper-V (MicrosoftWindows,
    MicrosoftUEFICertificateAuthority…) sont gardés à part dans hv_firmware pour la restauration."""
    return {**cfg, 'disks': [{'key': d['key'], 'label': d['label'], 'capacity': d['capacity'],
                              'controller_type': d['controller_type'], 'controller_number': d['controller_number'],
                              'controller_location': d['controller_location']} for d in out_disks],
            'host': host, 'guest_full_name': f'Hyper-V génération {cfg.get("generation")}',
            'num_cpu': cfg.get('cpu'), 'memory_mb': int(cfg.get('memory_startup') or 0) >> 20,
            'firmware': 'efi' if int(cfg.get('generation') or 1) == 2 else 'bios',
            'hv_firmware': cfg.get('firmware')}


@jobs.register('hv-sauvegarde')
def run_backup(ctx: jobs.Ctx) -> dict:
    from .backup import last_point, point_id_now
    uuid = ctx.session['target']
    row, ag = _row(uuid)
    sla = db.one('SELECT * FROM sla WHERE id=?', (ctx.params.get('sla_id') or row['sla_id'],))
    if not sla:
        raise HvError('aucun SLA affecté à la VM')
    repo = repos.get(sla['repository_id'])
    repos.mount(repo)
    db.x('UPDATE vm SET last_attempt=? WHERE uuid=?', (int(time.time()), uuid))
    vid = vm_id_of(uuid)
    aid = ag['id']
    snap = None
    tmp: list[str] = []
    try:
        ctx.log(f'VM {row["name"]} sur l\'hôte Hyper-V {ag["host"]}, SLA {sla["name"]}, dépôt {repo["name"]}')
        cs = chunk_size(repo)
        pid = point_id_now()
        prep = BUS.call(aid, 'prepare', {'vm_id': vid, 'consistency': 'app' if sla['quiesce'] else 'crash',
                                         'allow_crash': True}, cancel=ctx.cancel)
        snap = prep['snapshot_id']
        level = int(prep.get('level') or 2)
        off = prep.get('state') == 'Off'
        consistency = 'arrêt' if off else ('applicative' if level == 1 else 'brute')
        if prep.get('warning'):
            ctx.log(f'point de contrôle cohérent avec les applications refusé ({prep["warning"]}) : cohérence brute')
            db.alert('warning', 'sauvegarde', row['name'], f'VSS de l\'invité indisponible : {prep["warning"]}'[:500])
        ctx.log(f'point de contrôle de récupération {snap} créé (cohérence {consistency})')
        cfg = prep['vm']
        disks = []
        for d in prep.get('disks') or []:
            if d.get('info_error'):
                raise HvError(f'{disk_label(d)} ({d.get("path")}) : {d["info_error"]}')
            d['key'] = disk_key(d)
            d['label'] = disk_label(d)
            d['capacity'] = int(d['info']['capacity'])
            disks.append(d)
        if not disks:
            raise HvError('la VM n\'a aucun disque virtuel sauvegardable (VHDX)')
        parent = last_point(uuid, repo['id'])
        pman = json.loads(parent['manifest']) if parent else None
        pdisks = {d['key']: d for d in (pman or {}).get('disks', [])}
        total = sum(d['capacity'] for d in disks) or 1
        done = 0
        out_disks = []
        stats = {'bytes_read': 0, 'bytes_stored': 0, 'chunks_new': 0, 'chunks_reused': 0, 'chunks_zero': 0}
        kind = 'incrémental' if parent else 'complet'
        for d in disks:
            ctx.check()
            prev = pdisks.get(d['key'])
            use_parent = bool(prev and prev.get('rct_id') and prev['capacity'] == d['capacity'])
            areas = None
            how = ''
            if use_parent:
                try:
                    q = BUS.call(aid, 'query', {'path': d['path'], 'since': prev['rct_id']}, cancel=ctx.cancel)
                    areas = [[int(o), int(n)] for o, n in q['ranges']]
                    how = f'{q["bytes"] >> 20} Mio modifiés depuis le point {parent["id"]} (RCT, {q["count"]} zones)'
                except HvError as e:
                    ctx.log(f'{d["label"]} : RCT inutilisable depuis le point parent ({e}) : lecture complète')
                    db.alert('warning', 'sauvegarde', row['name'], f'suivi RCT perdu sur {d["label"]} : lecture complète')
                    use_parent = False
            if areas is None:
                areas = [[0, d['capacity']]]
                how = 'disque entier (premier point ou suivi RCT perdu ; blocs nuls non stockés)'
            runs = aligned_runs(areas, d['capacity'], cs)
            changed = sum(r[1] for r in runs)
            ctx.log(f'{d["label"]} ({d["path"]}) : {d["capacity"] >> 30} Gio, {how}')
            af = _tmp(json.dumps(areas))
            tmp.append(af)
            base = done

            def prog(p, o, base=base, cap=d['capacity']):
                ctx.progress((base + p * cap) / total * 0.9)
            args = ['backup-disk', '--vm', uuid, '--point', pid, '--disk-key', str(d['key']),
                    '--capacity', str(d['capacity']), '--source', 'stream:-', '--areas-file', af, '--threads', '4']
            if use_parent:
                args += ['--parent', parent['id']]
            r = _read_disk(ctx, aid, repo, args, prog, {'path': d['path'], 'capacity': d['capacity'],
                                                         'chunk_size': cs, 'runs': runs})
            for k in stats:
                stats[k] += int(r.get(k, 0))
            ctx.log(f'{d["label"]} : lus {int(r.get("bytes_read", 0)) >> 20} Mio, nouveaux blocs '
                    f'{r.get("chunks_new")}, repris {r.get("chunks_reused")}, nuls {r.get("chunks_zero")}, '
                    f'stockés {int(r.get("bytes_stored", 0)) >> 20} Mio en {r.get("seconds")} s')
            out_disks.append({'key': d['key'], 'label': d['label'], 'capacity': d['capacity'],
                              'controller_type': d['controller_type'], 'controller_number': d['controller_number'],
                              'controller_location': d['controller_location'], 'file': os.path.basename(
                                  str(d['path']).replace('\\', '/')),
                              'logical_sector': d['info'].get('logical_sector'),
                              'physical_sector': d['info'].get('physical_sector'),
                              'identifier': d['info'].get('identifier'), 'id': d.get('id'),
                              'frozen_rct': d['info'].get('rct_id'), 'changed_bytes': changed,
                              'parent_used': use_parent})
            done += d['capacity']
        ctx.progress(0.92)
        fin = BUS.call(aid, 'finish', {'vm_id': vid, 'snapshot_id': snap, 'convert': True}, cancel=ctx.cancel)
        snap = None
        ref = fin.get('reference_point') or {}
        rcts = rct_for_disks([{**d, 'info': {'rct_id': d.pop('frozen_rct', None)}} for d in out_disks], ref)
        for d in out_disks:
            d['rct_id'] = rcts.get(d['key'])
        missing = [d['label'] for d in out_disks if not d['rct_id']]
        ctx.log(f'point de contrôle converti en point de référence RCT {ref.get("id")}'
                + (f' ; identifiant RCT inconnu pour {", ".join(missing)} (lecture complète au point suivant)' if missing else ''))
        vmcfg = manifest_vm(cfg, out_disks, ag['host'])
        manifest = {'format': 'kastel-point', 'version': 1, 'point': pid, 'created': int(time.time()),
                    'kind': kind, 'parent': parent['id'] if parent else None, 'consistency': consistency,
                    'type': 'vm', 'source': 'hyperv', 'hyperv': {'host': ag['host'], 'cluster': ag['cluster'],
                                                                 'agent': aid, 'reference_point': ref.get('id'),
                                                                 'level': level,
                                                                 'reference_consistency': ref.get('consistency')},
                    'sla': sla['name'], 'vm': vmcfg, 'disks': out_disks, 'stats': stats}
        mf = _tmp(json.dumps(manifest))
        tmp.append(mf)
        engine.run(repo, ['point', 'commit', '--vm', uuid, '--point', pid, '--manifest-file', mf])
        ctx.log(f'point {pid} enregistré dans le dépôt ({kind})')
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, parent, sla_id, consistency, '
             'bytes_read, bytes_stored, provisioned, session_id, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (pid, uuid, row['name'], repo['id'], manifest['created'], kind, manifest['parent'], sla['id'],
              consistency, stats['bytes_read'], stats['bytes_stored'], sum(d['capacity'] for d in out_disks), ctx.id,
              json.dumps(manifest)))
        # anciens points de référence : seul celui du point le plus récent sert au suivant
        old = [x for x in fin.get('reference_points') or [] if x != ref.get('id')]
        if old:
            try:
                r = BUS.call(aid, 'finish', {'vm_id': vid, 'destroy': old}, cancel=ctx.cancel)
                if r.get('destroyed'):
                    ctx.log(f'{len(r["destroyed"])} ancien(s) point(s) de référence RCT supprimé(s)')
            except HvError as e:
                ctx.log(f'anciens points de référence non supprimés : {e}')
        db.x('UPDATE vm SET last_error=NULL WHERE uuid=?', (uuid,))
        result = {'point': pid, 'kind': kind, 'consistency': consistency, **stats}
    except BaseException as e:
        db.x('UPDATE vm SET last_error=? WHERE uuid=?', (str(e)[:500], uuid))
        raise
    finally:
        for p in tmp:
            if os.path.exists(p):
                os.unlink(p)
        if snap is not None:
            try:
                BUS.call(aid, 'finish', {'vm_id': vid, 'snapshot_id': snap, 'convert': False}, timeout=300)
                ctx.log('point de contrôle de récupération supprimé (fin en erreur)')
            except Exception as e:  # noqa: BLE001 - signalé ; le suivant repartira du point de référence précédent
                ctx.log(f'point de contrôle de récupération non supprimé : {e}')
                db.alert('warning', 'sauvegarde', row['name'], f'point de contrôle {snap} laissé sur {ag["host"]} : {e}')
    if sla['index_files']:
        from . import fileindex
        try:
            ctx.log('index des fichiers du point…')
            n = fileindex.index_point(pid, ctx)
            result['files'] = n
            ctx.log(f'{n} entrées indexées')
        except Exception as e:  # noqa: BLE001 - l'index manquant n'invalide pas le point
            ctx.log(f'index des fichiers impossible : {e}')
            db.alert('warning', 'index', row['name'], f'index des fichiers du point {pid} impossible : {e}')
    ctx.progress(0.97)
    from . import retention
    retention.apply_vm(uuid, sla, ctx)
    return result


def _read_disk(ctx, aid: str, repo: dict, args: list[str], prog, params: dict) -> dict:
    """Moteur lancé sur un tuyau ; l'agent lit le disque figé et pousse les trames (POST /agent/stream/<id>), que
    l'appliance écrit dans le tuyau. Renvoie le résultat du moteur."""
    r_fd, w_fd = os.pipe()
    cid = db.new_id('c')
    res: dict = {}

    def run_engine():
        try:
            res['r'] = engine.run(repo, args, progress=prog, cancel=ctx.cancel, stdin_file=r_fd)
        except BaseException as e:  # noqa: BLE001 - relayée par le fil de la session
            res['e'] = e
        finally:
            os.close(r_fd)
    th = threading.Thread(target=run_engine, daemon=True, name=f'kastel-hv-moteur-{cid}')
    stream_expect(cid, {'agent': aid, 'kind': 'backup', 'fd': w_fd, 'closed': False})
    th.start()
    try:
        agent_r = BUS.call(aid, 'read', params, timeout=7 * 24 * 3600, cid=cid, cancel=ctx.cancel)
    except BaseException:
        _close_stream(cid)
        th.join(30)
        if 'e' in res and not isinstance(res['e'], engine.EngineError):
            raise res['e']
        if 'e' in res:
            raise HvError(f'moteur : {res["e"]}') from None
        raise
    finally:
        stream_drop(cid)
    _close_stream(cid, {'fd': w_fd})
    th.join()
    if 'e' in res:
        raise res['e']
    r = res.get('r') or {}
    ctx.log(f'agent : {int(agent_r.get("bytes_read", 0)) >> 20} Mio lus sur l\'hôte en '
            f'{round(float(agent_r.get("seconds", 0)), 1)} s ({agent_r.get("zero_chunks")} blocs nuls non transmis)')
    return r


def _close_stream(cid: str, s: dict | None = None):
    with _slock:
        s = s or _streams.get(cid)
        if s and not s.get('closed'):
            s['closed'] = True
            try:
                os.close(s['fd'])
            except OSError:
                pass


def stream_write_blocking(s: dict, data: bytes):
    """Écrit une portion du flux de l'agent dans le tuyau du moteur (appelé hors de la boucle asyncio)."""
    mv = memoryview(data)
    while mv:
        n = os.write(s['fd'], mv)
        mv = mv[n:]


def stream_finish(cid: str):
    _close_stream(cid)


def submit_backup(uuid: str, actor: str, reason: str = 'manuel') -> str:
    row = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not row:
        raise HvError('VM inconnue')
    a = jobs.active_for(uuid)
    if a:
        return a['id']
    return jobs.submit('hv-sauvegarde', uuid, row['name'], actor, {'reason': reason})


# ---------------------------------------------------------------------------------------------- restauration
def _point(pid: str) -> tuple[dict, dict]:
    p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (pid,))
    if not p or not is_hv(p['vm_uuid']):
        raise HvError('point Hyper-V inconnu')
    return p, json.loads(p['manifest'])


def resolve_target(m: dict, target: str | None) -> dict:
    """Agent de l'hôte cible : identifiant d'agent, nom d'hôte, ou hôte d'origine du point."""
    if target:
        a = db.one('SELECT * FROM hv_agent WHERE id=? OR lower(host)=lower(?)', (target, target))
        if not a:
            raise HvError(f'hôte Hyper-V {target} inconnu (agent non enrôlé)')
        return a
    a = agent_for_host((m.get('hyperv') or {}).get('host') or '') or db.one(
        'SELECT * FROM hv_agent WHERE id=?', ((m.get('hyperv') or {}).get('agent'),))
    if not a:
        raise HvError('hôte d\'origine du point sans agent : choisir l\'hôte cible')
    return a


def submit_restore(pid: str, name: str, actor: str, target: str | None = None, dest_dir: str | None = None,
                   switch: str | None = None, power_on: bool = False, keep_mac: bool = False,
                   connect_nics: bool | None = None, cluster_ha: bool = False) -> str:
    p, m = _point(pid)
    if not NOM_VM.fullmatch(name or ''):
        raise HvError('nom de VM invalide (80 caractères : lettres, chiffres, espace . _ - ( ))')
    if dest_dir and not DOSSIER.fullmatch(dest_dir):
        raise HvError('dossier de destination : chemin absolu Windows (D:\\Hyper-V, C:\\ClusterStorage\\…)')
    if switch and not NOM_COMMUTATEUR.fullmatch(switch):
        raise HvError('nom de commutateur invalide')
    a = resolve_target(m, target)
    return jobs.submit('hv-restauration', f'restauration:{name}', name, actor,
                       {'point_id': pid, 'name': name, 'agent': a['id'], 'dest_dir': dest_dir, 'switch': switch,
                        'power_on': bool(power_on), 'keep_mac': bool(keep_mac), 'connect_nics': connect_nics,
                        'cluster_ha': bool(cluster_ha), 'submitted': int(time.time())})


def restore_vm(ctx, p: dict, m: dict, aid: str, name: str, dest_dir: str | None, switch: str | None,
               power_on: bool, keep_mac: bool, connect: bool, cluster_ha: bool, marker: str,
               test: bool = False) -> dict:
    repo = repos.get(p['repository_id'])
    repos.mount(repo)
    cfg = m['vm']
    disks = []
    for d in m['disks']:
        disks.append({'key': d['key'], 'file': _disk_file(name, d, len(m['disks'])), 'capacity': d['capacity'],
                      'allocated': d['capacity'] // 4, 'logical_sector': d.get('logical_sector'),
                      'physical_sector': d.get('physical_sector'), 'controller_type': d['controller_type'],
                      'controller_number': d['controller_number'], 'controller_location': d['controller_location']})
    nics = []
    for n in cfg.get('nics') or []:
        nics.append({'name': n.get('name'), 'switch': (switch or n.get('switch')) if connect else None,
                     'mac': n.get('mac'), 'dynamic_mac': n.get('dynamic_mac', True),
                     'vlan': n.get('vlan') if connect else None})
    note = (f'{cfg.get("notes") or ""}\n' if not test else '') + \
        f'Restaurée par kastel depuis le point {p["id"]} de {cfg.get("name")}. {marker}'
    params = {'name': name, 'dest_dir': dest_dir, 'marker': marker, 'disks': disks, 'vm': cfg, 'nics': nics,
              'keep_mac': keep_mac, 'power_on': power_on, 'notes': note.strip(), 'cluster_ha': cluster_ha}
    ag = get_agent(aid)
    ctx.log(f'restauration de {cfg.get("name")} (point {p["id"]}) vers « {name} » sur {ag["host"]}'
            f'{" dans " + dest_dir if dest_dir else ""}, '
            f'{"cartes réseau sur " + (switch or "les commutateurs d’origine") if connect else "cartes réseau déconnectées"}')
    cid = db.new_id('c')
    stream_expect(cid, {'agent': aid, 'kind': 'restore', 'repo': repo, 'vm_uuid': p['vm_uuid'], 'point': p['id'],
                        'keys': {int(d['key']) for d in m['disks']}, 'ctx': ctx,
                        'total': sum(d['capacity'] for d in m['disks']) or 1, 'done': 0})
    try:
        r = BUS.call(aid, 'restore', params, timeout=7 * 24 * 3600, cid=cid, cancel=ctx.cancel)
    finally:
        stream_drop(cid)
    for w in r.get('disks_written') or []:
        ctx.log(f'disque {w.get("key")} écrit : {int(w.get("bytes", 0)) >> 20} Mio ({w.get("path")})')
    for n in r.get('nics') or []:
        if n.get('wanted') and n.get('wanted') != n.get('switch'):
            ctx.log(f'carte {n.get("name")} : commutateur {n["wanted"]} absent de {ag["host"]}, carte non connectée')
    ctx.log(f'VM « {r.get("name")} » créée ({r.get("vm_id")}), état {r.get("state")}'
            f'{", rôle de cluster " + r["cluster_role"] if r.get("cluster_role") else ""}')
    return {**r, 'agent': aid, 'host': ag['host']}


def _disk_file(name: str, d: dict, n: int) -> str:
    base = re.sub(r'[^A-Za-z0-9._()-]', '_', name)
    return f'{base}.vhdx' if n == 1 else f'{base}-{d["key"]}.vhdx'


def restore_stream(cid: str, aid: str, key: int):
    """Générateur du flux de restauration d'un disque (trames du moteur) pour l'agent."""
    s = stream_take(cid, aid, 'restore')
    if int(key) not in s['keys']:
        raise HvError('disque inconnu dans ce point')
    repo = s['repo']
    ctx = s['ctx']
    cap = next((d['capacity'] for d in json.loads(db.one('SELECT manifest FROM point WHERE id=?', (s['point'],))[
        'manifest'])['disks'] if int(d['key']) == int(key)), 1)
    p, pf = engine.spawn_out(repo, ['restore-disk', '--vm', s['vm_uuid'], '--point', s['point'], '--disk-key',
                                    str(key), '--format', 'frames', '--out', '-'])

    def gen():
        sent = 0
        try:
            while True:
                b = p.stdout.read(1 << 20)
                if not b:
                    break
                sent += len(b)
                ctx.progress(min(0.95, (s['done'] + min(sent, cap)) / s['total'] * 0.95))
                yield b
            p.wait()
            if p.returncode != 0:
                err = p.stderr.read().decode(errors='replace')[-500:]
                raise HvError(f'moteur : {err or p.returncode}')
            s['done'] += cap
        finally:
            if p.poll() is None:
                p.kill()
            try:
                os.unlink(pf)
            except OSError:
                pass
    return gen()


@jobs.register('hv-restauration')
def run_restore(ctx: jobs.Ctx) -> dict:
    prm = ctx.params
    p, m = _point(prm['point_id'])
    connect = prm.get('connect_nics')
    if connect is None:
        orig = db.one('SELECT * FROM vm WHERE uuid=?', (p['vm_uuid'],))
        connect = not orig
        if orig:
            ctx.log('VM d\'origine présente : cartes réseau de la VM restaurée non connectées (pas de conflit d\'adresse)')
    r = restore_vm(ctx, p, m, prm['agent'], prm['name'], prm.get('dest_dir'), prm.get('switch'),
                   bool(prm.get('power_on')), bool(prm.get('keep_mac')), bool(connect), bool(prm.get('cluster_ha')),
                   marker=f'[kastel {p["id"]}]')
    db.audit(ctx.session['actor'], '-', 'vm.restaurer', p['vm_name'],
             {'point': p['id'], 'vers': r.get('name'), 'hote': r.get('host'), 'source': 'hyperv'})
    try:
        store_inventory(get_agent(prm['agent']), BUS.call(prm['agent'], 'inventory', {}, timeout=120))
    except Exception:  # noqa: BLE001 - l'inventaire suivant la fera apparaître
        pass
    return r


# ---------------------------------------------------------------------------------------------- test de restaurabilité
HB_TIMEOUT = 900


@jobs.register('hv-test')
def run_test(ctx: jobs.Ctx) -> dict:
    p, m = _point(ctx.params['point_id'])
    a = resolve_target(m, ctx.params.get('agent'))
    switch = ctx.params.get('switch') or a['test_switch']
    name = f'{p["vm_name"]}-kastel-test-{p["id"]}'[:80]
    marker = f'[kastel-test {p["id"]}]'
    detail = {'host': a['host'], 'network': switch or 'aucun (cartes non connectées)', 'vm': name,
              'started': int(time.time())}
    t0 = time.time()
    db.x("UPDATE point SET verified='test en cours', verify_session=? WHERE id=?", (ctx.id, p['id']))
    created = None
    try:
        created = restore_vm(ctx, p, m, a['id'], name, None, switch, power_on=True, keep_mac=False,
                             connect=bool(switch), cluster_ha=False, marker=marker, test=True)
        detail['restore_s'] = round(time.time() - t0, 1)
        ctx.log(f'VM de test démarrée après {detail["restore_s"]} s de restauration')
        t1 = time.time()
        st = {}
        while True:
            ctx.check()
            st = BUS.call(a['id'], 'vmstate', {'vm_id': created['vm_id']}, timeout=120, cancel=ctx.cancel)
            if heartbeat_ok(st.get('heartbeat')):
                break
            if time.time() - t1 > HB_TIMEOUT:
                raise HvError(f'aucune pulsation des services d\'intégration après {HB_TIMEOUT // 60} min '
                              f'(état {st.get("state")}, pulsation {st.get("heartbeat")}) : démarrage de l\'OS à vérifier')
            ctx.cancel.wait(5)
        detail['tools_s'] = round(time.time() - t1, 1)
        detail['heartbeat'] = st.get('heartbeat')
        detail['addresses'] = {'ipv4': [x for x in st.get('ips') or [] if ':' not in x],
                               'ipv6': [x for x in st.get('ips') or [] if ':' in x]}
        ctx.log(f'services d\'intégration : pulsation {st.get("heartbeat")} après {detail["tools_s"]} s '
                f'(système démarré){", adresses " + ", ".join(st.get("ips") or []) if st.get("ips") else ""}')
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
            try:
                BUS.call(a['id'], 'removevm', {'vm_id': created['vm_id'], 'marker': marker}, timeout=600)
                ctx.log(f'VM de test {name} arrêtée et supprimée (disques et dossier compris)')
            except Exception as e:  # noqa: BLE001 - le résultat du test reste acquis ; la VM restante est signalée
                ctx.log(f'VM de test non supprimée : {e}')
                db.alert('warning', 'test', name, f'VM de test Hyper-V non supprimée sur {a["host"]} : {e}')


def submit_test(pid: str, actor: str, switch: str | None = None) -> str:
    p, _ = _point(pid)
    return jobs.submit('hv-test', f'test:{p["vm_uuid"]}', p['vm_name'], actor, {'point_id': pid, 'switch': switch})


# ---------------------------------------------------------------------------------------------- fichiers
_files: dict[str, bytes] = {}

GUEST_COPY_HINT = ('VM Linux : le service invité Hyper-V doit être activé (services d\'intégration « Interface de '
                   'services d\'invité ») et le démon de copie de fichiers Hyper-V lancé dans l\'invité '
                   '(hv_fcopy_daemon, ou hv_fcopy_uio_daemon depuis Linux 6.10)')


def file_restore(ctx: jobs.Ctx, s: dict, vmrow: dict, user: str | None, pw: str | None) -> dict:
    """Fichiers d'un point monté vers une VM Hyper-V : Windows par PowerShell Direct (archive zip, script de
    kastel : droits NTFS, dates, modes), Linux par Copy-VMFile (service invité)."""
    from . import filerestore
    prm = ctx.params
    ag = get_agent(vmrow['vcenter_id'])
    windows = prm['dest'][1:3] == ':\\'
    suf = time.strftime('.kastel-%Y%m%d-%H%M%S')
    buf = io.BytesIO()
    if windows:
        if not pw:
            raise HvError('identifiants de l\'invité absents (session relancée après un redémarrage : la refaire)')
        info = filerestore.build_zip(s, prm['volume'], prm['paths'], buf)
    else:
        info = filerestore.build_tar(s, prm['volume'], prm['paths'], buf)
    cid = db.new_id('c')
    _files[cid] = buf.getvalue()
    stream_expect(cid, {'agent': ag['id'], 'kind': 'file'})
    try:
        if windows:
            ctx.log(f'{info["files"]} fichiers ({len(_files[cid]) >> 10} Kio, {info.get("acls", 0)} ACL NTFS) envoyés à '
                    f'l\'agent de {ag["host"]}, copiés dans {vmrow["name"]} par PowerShell Direct')
            BUS.call(ag['id'], 'guest_files', {'vm_id': vm_id_of(vmrow['uuid']), 'user': user, 'password': pw,
                                                'mode': prm['mode'], 'suffix': suf, 'dest': prm['dest'].rstrip('\\'),
                                                'script': filerestore.WIN_SCRIPT, 'os': 'windows'},
                     timeout=3600, cid=cid, cancel=ctx.cancel)
        else:
            ctx.log(f'{info["files"]} fichiers ({len(_files[cid]) >> 10} Kio) envoyés à l\'agent de {ag["host"]}, '
                    f'copiés dans {vmrow["name"]} par le service invité Hyper-V')
            r = BUS.call(ag['id'], 'guest_files', {'vm_id': vm_id_of(vmrow['uuid']), 'mode': prm['mode'],
                                                    'suffix': suf, 'dest': prm['dest'], 'os': 'linux'},
                         timeout=3600, cid=cid, cancel=ctx.cancel)
            for f in (r.get('renamed') or [])[:20]:
                ctx.log(f'existant gardé, copie sous {f}')
    except HvError as e:
        if not windows and ('Copy-VMFile' in str(e) or 'fcopy' in str(e).lower()):
            raise HvError(f'{e} ({GUEST_COPY_HINT})') from None
        raise
    finally:
        _files.pop(cid, None)
        stream_drop(cid)
    ctx.log(f'fichiers restaurés dans {vmrow["name"]} sous {prm["dest"]} (mode {prm["mode"]})')
    return info


def file_data(cid: str, aid: str) -> bytes:
    stream_take(cid, aid, 'file')
    d = _files.get(cid)
    if d is None:
        raise HvError('archive absente')
    return d


# ---------------------------------------------------------------------------------------------- appliance
def fingerprint() -> str:
    """Empreinte SHA-256 du certificat de l'appliance (épinglée par l'agent)."""
    import ssl
    with open(config.TLS_CERT) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def agent_binary() -> str | None:
    p = config.HV_AGENT
    return p if os.path.isfile(p) else None


def install_command(url: str, fp: str, token: str) -> str:
    return (f'.\\kastel-hv-agent.exe install --appliance {url} --fingerprint {fp} --token {token}')

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Nœuds kstore (0.6.2) : nommage, état désiré produit pour chaque fonction (validé par le schéma réel de kstore quand
le dépôt kstore est à côté), ajout d'un nœud (version, santé, rôle du jeton, empreinte, haute disponibilité),
paramétrage par session, coffre immuable (droits d'administration retirés), conformité, prévision de remplissage,
retrait guidé, fichier de configuration, épinglage TLS sur la connexion même. Le kstore est simulé (FakeKstore) :
aucun kstore réel n'est joint."""
import copy
import datetime
import hashlib
import http.server
import importlib
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
import types

import pytest
from compte import AUDIT, navigateur, simuler
from kastel import auth, config, db, jobs, repos
from kastel import configfile as cf
from kastel import kstorenodes as ks

FP_A = ':'.join(['AA'] * 32)
FP_B = ':'.join(['BB'] * 32)
KASTEL_IP = '192.0.2.10'
GIB = 1 << 30
KSTORE_SCHEMA = os.path.join(os.path.dirname(__file__), '..', '..', '..', 'kstore', 'kstore', 'schema.py')


def _schema_kstore():
    if not os.path.exists(KSTORE_SCHEMA):
        return None
    # paquet réduit à son dossier : schema.py importe ses voisins, mais le démarrage de kstore (son ksocle figé) n'est pas exécuté
    paquet = types.ModuleType('kstore_reel')
    paquet.__path__ = [os.path.dirname(KSTORE_SCHEMA)]
    sys.modules['kstore_reel'] = paquet
    return importlib.import_module('kstore_reel.schema')


SCHEMA = _schema_kstore()
DISQUES = ['/dev/disk/by-id/ata-DISQUE-A', '/dev/disk/by-id/ata-DISQUE-B']


class FakeKstore:
    """kstore simulé : routes de l'API utilisées par kastel, jetons par rôle, état désiré, tâches d'application."""

    def __init__(self, host='192.0.2.50', version='1.9.7', socle=True, ntp=True, fp=FP_A):
        self.host, self.version, self.socle, self.ntp, self.fp = host, version, socle, ntp, fp
        self.ancien = False              # kstore d'avant le système immuable : « socle » absent de /api/v1/me
        self.tokens = {}
        self.desired = {'format': 1, 'zpools': [{'name': 'tank', 'layout': 'mirror', 'disks': DISQUES}],
                        'volumes': [], 'users': [], 'nfs_exports': [], 'iscsi_targets': [], 'snapshot_policies': []}
        self.used = {}
        self.jobs = {}
        self.ha = {'enabled': False}
        self.secrets = {}
        self.mots_de_passe = {}
        self.refuse_suppression_jeton = set()      # identifiants de jetons dont la suppression échoue
        self.appels = []
        self.peer = None            # second nœud (haute disponibilité)
        self.annuaire = 'local'     # GET /api/directory : « ad » une fois joint au domaine

    def jeton(self, role='admin', name='') -> str:
        tid = os.urandom(6).hex()
        sec = 'S' * 32
        self.tokens[tid] = {'role': role, 'hash': sec, 'expires': int(time.time()) + 90 * 86400, 'name': name}
        return f'ks_{tid}_{sec}'

    def role(self, token):
        m = ks.JETON.fullmatch(token or '')
        t = self.tokens.get(m.group(1)) if m else None
        return t['role'] if t else None

    def _units(self, d):
        units = []
        for k, titre in (('volumes', 'Volume'), ('nfs_exports', 'Export NFS'), ('iscsi_targets', 'Cible iSCSI'),
                         ('users', 'Utilisateur'), ('snapshot_policies', 'Snapshots'), ('smb_shares', 'Partage SMB'),
                         ('services', 'Service')):
            av = {json.dumps(x, sort_keys=True) for x in self.desired.get(k, [])}
            for x in d.get(k, []):
                if json.dumps(x, sort_keys=True) not in av:
                    units.append({'title': f'{titre} {x.get("name") or x.get("volume") or x.get("iqn")}',
                                  'confirm': []})
        for k, titre in (('nfs_exports', 'Retrait de l\'export'), ('iscsi_targets', 'Retrait de la cible'),
                         ('snapshot_policies', 'Retrait des snapshots'), ('smb_shares', 'Retrait du partage')):
            apres = {json.dumps(x, sort_keys=True) for x in d.get(k, [])}
            for x in self.desired.get(k, []):
                if json.dumps(x, sort_keys=True) not in apres:
                    units.append({'title': f'{titre} {x.get("name") or x.get("volume") or x.get("iqn")}',
                                  'confirm': []})
        avant = {v['name'] for v in self.desired['volumes']}
        apres = {v['name'] for v in d.get('volumes', [])}
        conf = sorted(avant - apres)
        # comme kstore (agent/identity.py) : supprimer un compte se confirme
        conf += sorted({u['name'] for u in self.desired.get('users', [])} - {u['name'] for u in d.get('users', [])})
        if conf:
            units.append({'title': 'Suppression de volume', 'confirm': conf})
        return units, conf

    def _valider(self, d):
        if SCHEMA is not None:
            SCHEMA.DesiredState.model_validate(d)

    def _mots_de_passe(self, d, secrets_):
        """Comme kstore : un compte SMB créé, ou passé en SMB, exige son mot de passe dans « secrets »."""
        avant = {u['name']: u for u in self.desired.get('users', [])}
        for u in d.get('users', []):
            if u.get('smb', True) and not avant.get(u['name'], {}).get('smb', False) and \
                    not (secrets_ or {}).get(f'user:{u["name"]}'):
                return f'utilisateur {u["name"]} : mot de passe SMB requis'
        return None

    def __call__(self, host, port, pins, method, path, token, body, timeout):
        if self.fp not in pins:
            raise ks.KstoreError(f'certificat de {host}:{port} inattendu : connexion refusée')
        self.appels.append((method, path))
        role = self.role(token)
        if path == '/api/health':
            return 200, {'version': self.version, 'agent': 'ok'}
        if role is None:
            return 401, {'detail': 'jeton invalide ou expiré'}
        lvl = {'reader': 1, 'operator': 2, 'admin': 3}[role]

        def need(n):
            return lvl >= {'reader': 1, 'operator': 2, 'admin': 3}[n]
        if method == 'GET' and path == '/api/v1/me':
            return 200, {'role': role} | ({} if self.ancien else {'socle': self.socle})
        if method == 'GET' and path == '/api/directory':
            return 200, {'mode': self.annuaire}
        if method == 'GET' and path == '/api/host':
            return 200, {'hostname': 'kstore-01a', 'ntp_synchronized': self.ntp}
        if method == 'GET' and path == '/api/ha':
            return 200, {'agent': self.ha}
        if method == 'GET' and path == '/api/state':
            return 200, {'desired': copy.deepcopy(self.desired)}
        if method == 'GET' and path == '/api/observe':
            vols = {v['name']: {'name': v['name'], 'used': self.used.get(v['name'], GIB),
                                'size': (v.get('size_gib') or 100) * GIB, 'mounted': True}
                    for v in self.desired['volumes']}
            return 200, {'volumes': vols, 'zpools': {'tank': {'free': 500 * GIB, 'size': 1000 * GIB}}, 'vgs': {}}
        if method == 'GET' and path == '/api/access':
            if not need('admin'):
                return 403, {'detail': 'droit insuffisant'}
            return 200, {'tokens': [{'id': k, 'role': v['role'], 'expires': v['expires'], 'name': v['name']}
                                    for k, v in self.tokens.items()]}
        if method == 'POST' and path == '/api/plan':
            if not need('operator'):
                return 403, {'detail': 'droit insuffisant'}
            self._valider(body['desired'])
            err = self._mots_de_passe(body['desired'], body.get('secrets'))
            if err:
                return 400, {'detail': err}
            units, conf = self._units(body['desired'])
            h = hashlib.sha256(json.dumps(body['desired'], sort_keys=True).encode()).hexdigest()
            return 200, {'hash': h, 'units': units, 'confirm': conf}
        if method == 'POST' and path == '/api/apply':
            if not need('operator'):
                return 403, {'detail': 'droit insuffisant'}
            h = hashlib.sha256(json.dumps(body['desired'], sort_keys=True).encode()).hexdigest()
            if h != body['hash']:
                return 400, {'detail': 'le plan a changé'}
            err = self._mots_de_passe(body['desired'], body.get('secrets'))
            if err:
                return 400, {'detail': err}
            for k_, v in (body.get('secrets') or {}).items():
                self.mots_de_passe[k_.split(':', 1)[1]] = v
            self.desired = copy.deepcopy(body['desired'])
            for e in self.desired.get('nfs_exports', []):            # comme kstore (NfsClient) : réseau normalisé
                for c in e.get('clients', []):
                    if c['host'] != '*':
                        c['host'] = str(ipaddress.ip_network(c['host'], strict=False))
            jid = os.urandom(4).hex()
            self.jobs[jid] = {'state': 'done', 'result': {'result': 'applied'}}
            return 200, {'job': jid}
        if method == 'GET' and path.startswith('/api/jobs/'):
            return 200, self.jobs[path.rsplit('/', 1)[1]]
        if method == 'POST' and path == '/api/secrets/chap':
            if not need('admin'):
                return 403, {'detail': 'droit insuffisant'}
            self.secrets[body['ref']] = body['value']
            return 200, {'ok': True}
        if method == 'POST' and path == '/api/access/tokens':
            if not need('admin'):
                return 403, {'detail': 'droit insuffisant'}
            return 200, {'token': self.jeton(body['role'], body.get('name', ''))}
        if method == 'DELETE' and path.startswith('/api/access/tokens/'):
            if not need('admin'):
                return 403, {'detail': 'droit insuffisant'}
            if path.rsplit('/', 1)[1] in self.refuse_suppression_jeton:
                return 503, {'detail': 'base occupée'}
            self.tokens.pop(path.rsplit('/', 1)[1], None)
            return 200, {'ok': True}
        if method == 'GET' and path == '/api/updates/last':
            return 200, {'ts': 1, 'kstore': {'available': '1.9.8'}}
        if method == 'GET' and path == '/api/ha/maj-cluster':
            return 200, {'etat': 'inactive'}
        if method == 'POST' and path == '/api/ha/maj-cluster/essai':
            if not need('admin'):
                return 403, {'detail': 'droit insuffisant'}
            return 200, {'ok': True, 'controles': []}
        return 404, {'detail': f'route {method} {path} inconnue'}


class Reseau:
    """Plusieurs kstore simulés, aiguillés par adresse."""

    def __init__(self, *nodes):
        self.nodes = {n.host: n for n in nodes}

    def __call__(self, host, *a):
        if host not in self.nodes:
            raise ks.KstoreError(f'kstore {host} injoignable')
        return self.nodes[host](host, *a)


@pytest.fixture()
def banc(fresh_db, monkeypatch, tmp_path):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    k = FakeKstore()
    net = Reseau(k)
    monkeypatch.setattr(ks, 'TRANSPORT', net)
    monkeypatch.setattr(ks, 'adresse_locale', lambda vers: KASTEL_IP)
    monkeypatch.setattr(ks, '_dormir', lambda s: None)
    crees = []

    def fake_create(name, server, export, passphrase, options, actor):
        rid = db.new_id('r')
        db.write_secret(f'repo-{rid}', passphrase)
        db.x('INSERT INTO repository(id, name, kind, server, export, options, created) VALUES(?,?,?,?,?,?,?)',
             (rid, name, 'nfs', server, export, options, int(time.time())))
        crees.append((name, server, export))
        return {'id': rid, 'info': {}, 'passphrase': None}
    monkeypatch.setattr(repos, 'create', fake_create)
    return {'k': k, 'net': net, 'repos': crees}


def _ajouter(k, **kw):
    b = {'host': k.host, 'token': k.jeton('admin'), 'fingerprint': k.fp}
    b.update(kw)
    return ks.ajouter(b, 'essai')


def _executer(sid):
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
    jobs._run(s)
    return db.one('SELECT * FROM session WHERE id=?', (sid,))


# ============================================================================================== fonctions pures
def test_nommage():
    assert ks.nom_propose('depot', '01a', set()) == 'kastel-depot-01a-01'
    assert ks.nom_propose('depot', '01a', {'kastel-depot-01a-01'}) == 'kastel-depot-01a-02'
    assert ks.nom_propose('immuable', '02a', set()) == 'kastel-immuable-02a-01'
    for fn in ks.FONCTIONS:                         # le plus long tient dans un nom de volume kstore (31)
        assert ks.NOM.fullmatch(ks.nom_propose(fn, 'abcdefgh', set()))
    assert ks.domaine_inverse('kastel.prod.exemple.eu') == 'eu.exemple.prod'
    assert ks.domaine_inverse('kastel') == 'local.kastel'
    t = time.mktime((2026, 12, 27, 12, 0, 0, 0, 0, -1))
    assert ks.iqn_propose('reprise', 'kastel-reprise-01a-03', 'kastel.exemple.lan', t) == \
        'iqn.2026-12.lan.exemple:kastel-reprise-03'
    assert ks.IQN.fullmatch(ks.iqn_propose('reprise', 'kastel-reprise-01a-03', 'kastel.exemple.lan', t))
    assert ks.site_defaut('prodkstorebk01a') == '01a' and ks.site_defaut('kstore') == '01a'
    assert ks.site_defaut('kstore-02b') == '02b'
    assert ks.compte_service('horssite') == 'svc-kastel-horssite'


def test_noms_pris_sur_le_noeud():
    d = {'volumes': [{'name': 'kastel-depot-01a-01'}], 'smb_shares': [{'name': 'Kastel-Tampon-01a-01'}],
         'iscsi_targets': [{'iqn': 'iqn.2026-12.lan.x:kastel-reprise-01a-01'}], 'snapshot_policies': [{'name': 'p'}]}
    assert ks.noms_pris(d) == {'kastel-depot-01a-01', 'kastel-tampon-01a-01', 'kastel-reprise-01a-01', 'p'}


def _base():
    return {'format': 1, 'zpools': [{'name': 'tank', 'layout': 'mirror', 'disks': DISQUES}],
            'volume_groups': [{'name': 'vg0', 'pvs': ['/dev/disk/by-id/ata-DISQUE-C'],
                               'thin_pool': {'name': 'tp0', 'size_gib': 500}}]}


def test_etat_desire_par_fonction():
    d = ks.appliquer_fonction(_base(), {'function': 'depot', 'name': 'kastel-depot-01a-01', 'protocol': 'nfs',
                                        'support': 'zpool:tank', 'size_gib': 2000, 'params': {}}, KASTEL_IP)
    assert d['volumes'] == [{'name': 'kastel-depot-01a-01', 'zpool': 'tank', 'fs': 'zfs', 'compression': 'lz4',
                             'size_gib': 2000}]
    assert d['nfs_exports'] == [{'volume': 'kastel-depot-01a-01', 'subpath': '', 'clients': [
        {'host': KASTEL_IP, 'access': 'rw', 'squash': 'no_root_squash', 'sec': 'sys'}]}]
    assert d['users'][0]['name'] == 'svc-kastel-depot' and d['users'][0]['smb'] is False
    assert not d['snapshot_policies']
    # « assurer » : rejouer ne duplique rien
    assert ks.appliquer_fonction(d, {'function': 'depot', 'name': 'kastel-depot-01a-01', 'protocol': 'nfs',
                                     'support': 'zpool:tank', 'size_gib': 2000, 'params': {}}, KASTEL_IP) == d
    im = ks.appliquer_fonction(_base(), {'function': 'immuable', 'name': 'kastel-immuable-01a-01', 'protocol': 'nfs',
                                         'support': 'vg:vg0', 'size_gib': 300,
                                         'params': {'retention_days': 45, 'thin': True}}, KASTEL_IP)
    assert im['volumes'][0] == {'name': 'kastel-immuable-01a-01', 'vg': 'vg0', 'fs': 'xfs', 'thin': True,
                                'size_gib': 300}
    assert im['snapshot_policies'] == [{'name': 'kastel-immuable-01a-01', 'volume': 'kastel-immuable-01a-01',
                                        'schedule': 'daily', 'at': '23:30', 'keep': 45}]
    rp = ks.appliquer_fonction(_base(), {'function': 'reprise', 'name': 'kastel-reprise-01a-01', 'protocol': 'iscsi',
                                         'support': 'zpool:tank', 'size_gib': 500,
                                         'params': {'iqn': 'iqn.2026-12.lan.exemple:kastel-reprise-01',
                                                    'initiators': ['iqn.1998-01.com.vmware:esxi-01']}}, KASTEL_IP)
    assert rp['volumes'][0]['fs'] == 'none'
    t = rp['iscsi_targets'][0]
    assert t['auth'] == 'chap' and t['chap_user'] == 'svc-kastel-reprise' and t['chap_secret'] == \
        'chap-kastel-reprise-01a-01'
    assert t['acls'] == [{'initiator': 'iqn.1998-01.com.vmware:esxi-01', 'luns': [0]}]
    rn = ks.appliquer_fonction(_base(), {'function': 'reprise', 'name': 'kastel-reprise-01a-02', 'protocol': 'nfs',
                                         'support': 'zpool:tank', 'size_gib': None,
                                         'params': {'clients': ['198.51.100.0/28']}}, KASTEL_IP)
    assert [c['host'] for c in rn['nfs_exports'][0]['clients']] == [KASTEL_IP, '198.51.100.0/28']
    with pytest.raises(ks.KstoreError, match='taille requise'):
        ks.appliquer_fonction(_base(), {'function': 'depot', 'name': 'x', 'protocol': 'nfs', 'support': 'vg:vg0',
                                        'size_gib': None, 'params': {}}, KASTEL_IP)
    if SCHEMA is not None:          # l'état produit passe le schéma réel de kstore
        for x in (d, im, rp, rn):
            SCHEMA.DesiredState.model_validate(x)
    r = ks.retirer_fonction(im, {'name': 'kastel-immuable-01a-01', 'params': {}})
    assert not r['nfs_exports'] and not r['snapshot_policies'] and r['volumes'] == im['volumes']


def test_ecarts():
    f = {'function': 'immuable', 'name': 'v1', 'protocol': 'nfs', 'params': {'retention_days': 30, 'clients': []}}
    d = ks.appliquer_fonction(_base(), {**f, 'support': 'zpool:tank', 'size_gib': 10}, KASTEL_IP)
    obs = {'volumes': {'v1': {'used': GIB, 'size': 10 * GIB, 'mounted': True}}}
    assert ks.ecarts(d, obs, f, KASTEL_IP) == []
    d['snapshot_policies'][0]['keep'] = 3
    d['nfs_exports'][0]['clients'].append({'host': '*', 'access': 'rw'})
    obs['volumes']['v1']['used'] = 9 * GIB
    g = ks.ecarts(d, obs, f, KASTEL_IP)
    assert any('rétention réduite' in x for x in g) and any('ouvert à tous' in x for x in g)
    assert any('rempli à 90 %' in x for x in g)
    assert ks.ecarts({}, {}, f, KASTEL_IP)[0] == 'volume v1 absent de la configuration du nœud'


def test_prevision_de_remplissage():
    t0 = 1_800_000_000
    s = [(t0 + i * 86400, (10 + i) * GIB, 100 * GIB) for i in range(10)]      # +1 Gio par jour
    plein = ks.prevision(s, t0 + 9 * 86400)
    assert abs(plein - (t0 + 9 * 86400 + 81 * 86400)) < 60
    assert ks.prevision(s[:1], t0) is None
    assert ks.prevision([(t0, 10, 100), (t0 + 86400, 9, 100)], t0 + 86400) is None    # décroissance


# ============================================================================================== ajout d'un nœud
def test_ajout_controles(banc):
    k = banc['k']
    with pytest.raises(ks.KstoreError, match='certificat'):
        _ajouter(k, fingerprint=FP_B)
    with pytest.raises(ks.KstoreError, match='Administrateur requis'):
        _ajouter(k, token=k.jeton('reader'))
    with pytest.raises(ks.KstoreError, match='jeton d\'API kstore attendu'):
        _ajouter(k, token='-'.join(('pas', 'un', 'jeton')))  # noqa: FLY002 - littéral découpé (contrôle anti-secret)
    for v in ('1.7.5', '0.0.1-alpha'):               # la fonction absente décide, jamais le numéro
        k.version, k.ancien = v, True
        with pytest.raises(ks.KstoreError, match='trop ancien'):
            _ajouter(k)
    k.version, k.ancien = '0.0.1-alpha', False
    n = _ajouter(k)
    assert n['name'] == 'kstore-01a' and n['site'] == '01a' and n['kastel_address'] == KASTEL_IP
    assert n['version'] == '0.0.1-alpha' and n['admin_rights'] and n['token_expires']
    assert 'ks_' not in json.dumps(n)                                  # jeton jamais renvoyé
    assert db.read_secret(f'kstore-token-{n["id"]}').startswith('ks_')
    with pytest.raises(ks.KstoreError, match='déjà'):
        _ajouter(k)
    assert db.one(f"SELECT action FROM {AUDIT} WHERE action='kstore.noeud.ajouter'")


def test_ajout_cluster_ha(banc, monkeypatch):
    k = banc['k']
    k.ha = {'enabled': True, 'cluster': 'cl-01', 'node': 'kstore-01a', 'peer': 'kstore-01b', 'role': 'passive',
            'vip': '192.0.2.60/24', 'mgmt_ip': k.host, 'peer_mgmt': '192.0.2.51'}
    pair = FakeKstore(host='192.0.2.51', fp=FP_B)                     # base des jetons propre à chaque nœud
    pair.ha = dict(k.ha, role='active', node='kstore-01b', peer='kstore-01a', mgmt_ip='192.0.2.51', peer_mgmt=k.host)
    banc['net'].nodes[pair.host] = pair
    monkeypatch.setattr(ks, 'probe', lambda host, port=443: FP_B if host == pair.host else FP_A)
    with pytest.raises(ks.PairAConfirmer) as e:
        _ajouter(k)
    assert e.value.peer_host == '192.0.2.51' and e.value.peer_fingerprint == FP_B
    with pytest.raises(ks.PairAConfirmer):                             # empreinte sans jeton du second nœud
        _ajouter(k, peer_fingerprint=FP_B)
    with pytest.raises(ks.KstoreError, match='second nœud'):          # jeton du premier nœud présenté au second
        _ajouter(k, peer_fingerprint=FP_B, peer_token=k.jeton('admin'))
    with pytest.raises(ks.KstoreError, match='Administrateur requis'):
        _ajouter(k, peer_fingerprint=FP_B, peer_token=pair.jeton('reader'))
    n = _ajouter(k, peer_fingerprint=FP_B, peer_token=pair.jeton('admin'))
    assert [t['host'] for t in n['tokens']] == [k.host, pair.host] and n['admin_rights']
    assert db.read_secret(f'kstore-token-{n["id"]}-pair') != db.read_secret(f'kstore-token-{n["id"]}')
    assert n['peer_host'] == '192.0.2.51' and n['data_host'] == '192.0.2.60'
    c = ks.Client(ks.get(n['id']))
    assert c.actif() == '192.0.2.51'                                   # modifications envoyées au nœud actif
    pair.desired = k.desired
    ks.controler(n['id'])
    # bascule : l'autre nœud devient actif, kastel la suit et l'annonce
    k.ha['role'], pair.ha['role'] = 'active', 'passive'
    ks.controler(n['id'])
    assert db.one("SELECT 1 FROM alert WHERE kind='kstore' AND message LIKE 'bascule suivie%'")
    assert json.loads(ks.get(n['id'])['ha'])['active_host'] == k.host


def test_api_ajout_409_pair(banc, monkeypatch):
    simuler(monkeypatch, {'role': 'admin'})
    monkeypatch.setattr(auth, 'require_reauth', lambda u, t, jetons=True: None)
    k = banc['k']
    k.ha = {'enabled': True, 'role': 'active', 'vip': '192.0.2.60/24', 'peer_mgmt': '192.0.2.51'}
    monkeypatch.setattr(ks, 'probe', lambda host, port=443: FP_B)
    c = navigateur()
    r = c.post('/api/v1/kstore/nodes', json={'host': k.host, 'token': k.jeton(), 'fingerprint': FP_A})
    assert r.status_code == 409 and r.json()['peer_fingerprint'] == FP_B
    assert c.get('/api/v1/kstore/nodes').json()['nodes'] == []
    assert c.post('/api/v1/kstore/probe', json={'host': 'a b'}).status_code == 400


# ============================================================================================== fonctions
def test_depot_de_sauvegarde_de_bout_en_bout(banc):
    k = banc['k']
    n = _ajouter(k)
    p = ks.proposer(n['id'])
    assert p['names']['depot'] == 'kastel-depot-01a-01' and p['supports'][0]['id'] == 'zpool:tank'
    with pytest.raises(ks.KstoreError, match='12 caractères'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'passphrase': 'court'}, 'essai')
    a = ks.apercu(n['id'], {'function': 'depot', 'size_gib': 2000, 'passphrase': 'phrase-depot-longue'})
    assert a['name'] == 'kastel-depot-01a-01' and a['export'] == '192.0.2.50:/srv/kstore/kastel-depot-01a-01'
    assert a['service_account'] == 'svc-kastel-depot' and a['plan'] and not a['confirm']
    assert any(KASTEL_IP in x for x in a['rights'])
    assert k.desired['volumes'] == []                                  # aperçu : rien d'appliqué
    r = ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 2000, 'passphrase': 'phrase-depot-longue'},
                          'essai')
    assert db.read_secret(f'kstore-phrase-{r["id"]}') == 'phrase-depot-longue'
    s = _executer(r['session'])
    assert s['state'] == 'réussie', s['log']
    assert 'kstore : Volume kastel-depot-01a-01' in s['log']
    assert banc['repos'] == [('kastel-depot-01a-01', '192.0.2.50', '/srv/kstore/kastel-depot-01a-01')]
    assert db.read_secret(f'kstore-phrase-{r["id"]}') is None           # phrase effacée une fois le dépôt créé
    assert 'phrase-depot-longue' not in s['params'] + s['log']
    f = ks.public(ks.get(n['id']))['functions'][0]
    assert f['state'] == 'active' and f['repository'] == 'kastel-depot-01a-01' and f['usage']['used'] == GIB
    assert ks.get(n['id'])['state'] == 'conforme'
    # deuxième dépôt : numéro suivant ; nom en double refusé
    assert ks.proposer(n['id'])['names']['depot'] == 'kastel-depot-01a-02'
    with pytest.raises(ks.KstoreError, match='déjà utilisé'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'name': 'kastel-depot-01a-01',
                                    'passphrase': 'phrase-depot-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='minuscule'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'name': 'Depot', 'passphrase': 'phrase-depot-longue'}, 'essai')
    # écart créé à la main sur le kstore → contrôle → alerte → « Rétablir »
    k.desired['nfs_exports'] = []
    ks.controler(n['id'])
    assert ks.get(n['id'])['state'] == 'écart'
    assert db.one("SELECT 1 FROM alert WHERE kind='kstore' AND message LIKE 'export NFS de kastel-depot-01a-01 absent'")
    s = _executer(ks.rejouer(r['id'], 'essai')['session'])
    assert s['state'] == 'réussie', s['log']
    assert k.desired['nfs_exports'] and ks.get(n['id'])['state'] == 'conforme'
    assert len(banc['repos']) == 1                                     # dépôt non recréé
    # le schéma « Architecture » affiche le nœud et sa fonction
    assert ks.resume_schema()[0]['functions'][0]['label'] == 'Dépôt de sauvegarde'
    rid = db.one('SELECT id FROM repository')['id']
    assert ks.fonction_du_depot(rid)['node'] == 'kstore-01a'
    assert ks.depot_conseille()['repository'] == 'kastel-depot-01a-01'


def test_coffre_immuable(banc):
    k = banc['k']
    n = _ajouter(k)
    k.socle = False
    with pytest.raises(ks.KstoreError, match='système immuable'):
        ks.creer_fonction(n['id'], {'function': 'immuable', 'passphrase': 'phrase-coffre-longue'}, 'essai')
    k.socle, k.ntp = True, False
    with pytest.raises(ks.KstoreError, match='horloge'):
        ks.creer_fonction(n['id'], {'function': 'immuable', 'passphrase': 'phrase-coffre-longue'}, 'essai')
    k.ntp = True
    admin_tid = ks.get(n['id'])['token_id']
    r = ks.creer_fonction(n['id'], {'function': 'immuable', 'retention_days': 45,
                                    'passphrase': 'phrase-coffre-longue'}, 'essai')
    s = _executer(r['session'])
    assert s['state'] == 'réussie', s['log']
    assert k.desired['snapshot_policies'][0]['keep'] == 45
    node = ks.get(n['id'])
    assert node['token_role'] == 'reader' and admin_tid not in k.tokens              # jeton admin supprimé
    assert k.role(db.read_secret(f'kstore-token-{n["id"]}')) == 'reader'
    assert 'droits d\'administration retirés' in s['log']
    assert node['state'] == 'conforme', node['gaps']
    # plus aucune modification possible depuis kastel
    with pytest.raises(ks.KstoreError, match='plus de droits'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'passphrase': 'phrase-depot-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='plus de droits'):
        ks.rejouer(r['id'], 'essai')
    with pytest.raises(ks.KstoreError):
        ks.Client(node).post('/api/plan', {'desired': k.desired})          # refusé par le kstore lui-même
    # rétention réduite sur le kstore (compromission) → écart signalé
    k.desired['snapshot_policies'][0]['keep'] = 2
    ks.controler(n['id'])
    assert any('rétention réduite' in g for g in ks.public(ks.get(n['id']))['functions'][0]['gaps'])
    # changement de fonction refusé tant que la rétention court
    with pytest.raises(ks.KstoreError, match='rétention en cours'):
        ks.retirer_fonction_api(r['id'], 'essai')


def test_coffre_seul_sur_son_noeud(banc):
    k = banc['k']
    n = _ajouter(k)
    _executer(ks.creer_fonction(n['id'], {'function': 'tampon'}, 'essai')['session'])
    with pytest.raises(ks.KstoreError, match='seule fonction|une seule fonction|déjà une fonction'):
        ks.creer_fonction(n['id'], {'function': 'immuable', 'passphrase': 'phrase-coffre-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='protocole iscsi impossible'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'protocol': 'iscsi', 'passphrase': 'phrase-x-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='seulement pour une cible de reprise'):
        ks.creer_fonction(n['id'], {'function': 'tampon', 'clients': ['198.51.100.1']}, 'essai')


def test_cible_de_reprise_iscsi(banc):
    k = banc['k']
    n = _ajouter(k)
    with pytest.raises(ks.KstoreError, match='initiateur'):
        ks.creer_fonction(n['id'], {'function': 'reprise', 'protocol': 'iscsi', 'size_gib': 500}, 'essai')
    r = ks.creer_fonction(n['id'], {'function': 'reprise', 'protocol': 'iscsi', 'size_gib': 500,
                                    'initiators': ['iqn.1998-01.com.vmware:esxi-01']}, 'essai')
    s = _executer(r['session'])
    assert s['state'] == 'réussie', s['log']
    sec = db.read_secret(f'kstore-chap-{r["id"]}')
    assert 12 <= len(sec) <= 16 and k.secrets == {'chap-kastel-reprise-01a-01': sec}
    assert sec not in s['log']
    assert k.desired['iscsi_targets'][0]['iqn'].endswith(':kastel-reprise-01')
    assert banc['repos'] == []                                         # pas de dépôt kastel pour une reprise
    assert ks.secret_chap(r['id'], 'essai')['secret'] == sec


def test_retrait_guide(banc):
    k = banc['k']
    n = _ajouter(k)
    r = ks.creer_fonction(n['id'], {'function': 'depot', 'passphrase': 'phrase-depot-longue'}, 'essai')
    _executer(r['session'])
    rid = db.one('SELECT id FROM repository')['id']
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
         "VALUES('p1', 'vm', 'vm', ?, 1, 'full', 'app', '{}')", (rid,))
    with pytest.raises(ks.KstoreError, match='1 point'):
        ks.retirer_fonction_api(r['id'], 'essai')
    db.x("UPDATE point SET forgotten=1")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created) "
         "VALUES('s1', 'or', 24, 14, 0, ?, 1)", (rid,))
    with pytest.raises(ks.KstoreError, match='SLA or'):
        ks.retirer_fonction_api(r['id'], 'essai')
    db.x("DELETE FROM sla")
    out = ks.retirer_fonction_api(r['id'], 'essai')
    assert out['removed_on_node'] and not k.desired['nfs_exports']
    assert k.desired['volumes']                                        # données gardées sur le kstore
    assert not db.q('SELECT 1 FROM repository') and not db.q('SELECT 1 FROM kstore_function')
    with pytest.raises(ks.KstoreError):
        ks.retirer_fonction(k.desired, {'name': 'x', 'params': {}}) and ks.supprimer('inconnu', 'essai')
    out = ks.supprimer(n['id'], 'essai')
    assert out['token_revoked'] and not k.tokens and db.read_secret(f'kstore-token-{n["id"]}') is None


def test_plan_destructif_refuse(banc):
    k = banc['k']
    n = _ajouter(k)
    k.desired['volumes'].append({'name': 'autre', 'zpool': 'tank', 'fs': 'zfs'})
    d = copy.deepcopy(k.desired)
    d['volumes'] = []
    with pytest.raises(ks.KstoreError, match='destructive'):
        ks.Client(ks.get(n['id'])).appliquer(d, 'essai')
    assert k.desired['volumes']


def test_injoignable_et_capacite(banc, monkeypatch):
    k = banc['k']
    n = _ajouter(k)
    _executer(ks.creer_fonction(n['id'], {'function': 'tampon', 'size_gib': 100}, 'essai')['session'])
    fid = db.one('SELECT id FROM kstore_function')['id']
    t0 = time.time()
    for i in range(6):                                                 # +5 Gio par jour sur un volume de 100 Gio
        k.used['kastel-tampon-01a-01'] = (40 + 5 * i) * GIB
        ks.controler(n['id'], t0 + i * 86400)
    f = ks.public_fonction(ks.get_fonction(fid))
    assert f['full_at'] and f['full_at'] - (t0 + 5 * 86400) < 12 * 86400
    assert db.one("SELECT 1 FROM alert WHERE message LIKE 'remplissage de kastel-tampon-01a-01 estimé%'")
    del banc['net'].nodes[k.host]
    ks.controler(n['id'])
    assert ks.get(n['id'])['state'] == 'injoignable'


def test_mise_a_jour_cluster(banc):
    k = banc['k']
    n = _ajouter(k)
    m = ks.mise_a_jour(n['id'])
    assert m['last_check']['kstore']['available'] == '1.9.8' and 'cluster_update' not in m
    with pytest.raises(ks.KstoreError, match='haute disponibilité'):
        ks.essai_maj(n['id'], 'essai')


def test_routes_api(banc, monkeypatch):
    simuler(monkeypatch, {'role': 'admin'})
    monkeypatch.setattr(auth, 'require_reauth', lambda u, t, jetons=True: None)
    k = banc['k']
    c = navigateur()
    n = c.post('/api/v1/kstore/nodes', json={'host': k.host, 'token': k.jeton(), 'fingerprint': FP_A}).json()
    assert n['name'] == 'kstore-01a'
    assert c.get('/api/v1/kstore/nodes').json()['nodes'][0]['id'] == n['id']
    assert c.get(f'/api/v1/kstore/nodes/{n["id"]}/proposal').json()['names']['reprise'] == 'kastel-reprise-01a-01'
    r = c.post(f'/api/v1/kstore/nodes/{n["id"]}/functions/preview', json={'function': 'tampon'})
    assert r.status_code == 200 and r.json()['name'] == 'kastel-tampon-01a-01'
    r = c.post(f'/api/v1/kstore/nodes/{n["id"]}/functions', json={'function': 'nimporte'})
    assert r.status_code == 400 and 'inconnue' in r.json()['detail']
    r = c.post(f'/api/v1/kstore/nodes/{n["id"]}/functions', json={'function': 'tampon'})
    assert r.status_code == 200 and r.json()['session']
    assert c.put(f'/api/v1/kstore/nodes/{n["id"]}', json={'kastel_address': 'x'}).status_code == 400
    assert c.put(f'/api/v1/kstore/nodes/{n["id"]}', json={'site': '02a'}).json()['site'] == '02a'
    assert c.delete(f'/api/v1/kstore/nodes/{n["id"]}').status_code == 400        # fonction encore présente
    assert c.post(f'/api/v1/kstore/functions/{r.json()["id"]}/remove', json={}).json()['ok']
    assert c.delete(f'/api/v1/kstore/nodes/{n["id"]}').json()['ok']


def test_lecteur_ne_modifie_rien(banc, monkeypatch):
    simuler(monkeypatch, {'role': 'reader', 'nom': 'lecteur'})
    c = navigateur()
    assert c.get('/api/v1/kstore/nodes').status_code == 200
    for path in ('/api/v1/kstore/nodes', '/api/v1/kstore/probe'):
        assert c.post(path, json={'host': 'x', 'token': 'y', 'fingerprint': 'z'}).status_code == 403


# ============================================================================================== configuration
def test_fichier_de_configuration_aller_retour(banc, tmp_path, monkeypatch):
    k = banc['k']
    n = _ajouter(k)
    _executer(ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 2000,
                                          'passphrase': 'phrase-depot-longue'}, 'essai')['session'])
    _executer(ks.creer_fonction(n['id'], {'function': 'reprise', 'clients': ['198.51.100.0/28']}, 'essai')['session'])
    jeton = db.read_secret(f'kstore-token-{n["id"]}')
    d = cf.export_dict()
    assert d['kstore_nodes'][0]['functions'][0]['repository'] == 'kastel-depot-01a-01'
    assert jeton not in json.dumps(d)                                  # sans phrase : aucun jeton
    avant = cf.export_dict('phrase-config-longue')
    sec = cf.decrypt_secrets(cf.EncryptedSecrets(**avant['secrets']), 'phrase-config-longue')
    assert sec.kstore_tokens == {'kstore-01a': jeton}
    txt = cf.dump_yaml(avant)
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'neuve.db'))
    monkeypatch.setattr(config, 'SECRET_KEY', str(tmp_path / 'neuve.key'))
    db.init()
    db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES('rX', "
         "'kastel-depot-01a-01', 'nfs', '192.0.2.50', '/srv/kstore/kastel-depot-01a-01', '', 1)")
    cfg = cf.load(txt)
    r = cf.apply(cfg, 'phrase-config-longue', 'essai')
    assert any('nœud kstore kstore-01a ajouté' in x for x in r['applied'])
    apres = cf.export_dict()
    assert apres['kstore_nodes'] == d['kstore_nodes']
    assert db.read_secret('kstore-token-' + db.one('SELECT id FROM kstore_node')['id']) == jeton
    assert cf.preview(cf.load(txt)) == []
    assert not [x for x in cf.apply(cf.load(txt), 'phrase-config-longue', 'essai')['applied'] if 'kstore' in x]
    # refus : coffre immuable avec une autre fonction, dépôt inconnu
    bad = copy.deepcopy(cf.to_dict(cfg))
    bad.pop('secrets', None)
    bad['kstore_nodes'][0]['functions'].append({'function': 'immuable', 'name': 'kastel-immuable-01a-01',
                                                'support': 'zpool:tank', 'retention_days': 30,
                                                'repository': 'kastel-depot-01a-01'})
    with pytest.raises(Exception, match='seule fonction'):
        cf.validate(bad)
    bad = copy.deepcopy(cf.to_dict(cfg))
    bad.pop('secrets', None)
    bad['kstore_nodes'][0]['functions'][0]['repository'] = 'inconnu'
    with pytest.raises(Exception, match='dépôt inconnu'):
        cf.validate(bad)


# ============================================================================================== épinglage TLS
def _certificat(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    cle = ec.generate_private_key(ec.SECP256R1())
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'kstore-essai')])
    maintenant = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
            .serial_number(1).not_valid_before(maintenant - datetime.timedelta(days=1))
            .not_valid_after(maintenant + datetime.timedelta(days=1)).sign(cle, hashes.SHA256()))
    (tmp_path / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / 'k.pem').write_bytes(cle.private_bytes(serialization.Encoding.PEM,
                                                        serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    return ks.fmt_fp(hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest())


def test_epinglage_sur_la_connexion_meme(tmp_path):
    fp = _certificat(tmp_path)
    vus = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            vus.append(self.headers.get('Authorization'))
            b = b'{"version": "1.9.7"}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / 'c.pem', tmp_path / 'k.pem')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with pytest.raises(ks.KstoreError, match='inattendu'):
            ks._https('127.0.0.1', port, [FP_A], 'GET', '/api/health', 'ks_secret', None, 5)
        assert vus == []                                               # jeton jamais envoyé à un faux kstore
        st, out = ks._https('127.0.0.1', port, [fp], 'GET', '/api/health', 'ks_secret', None, 5)
        assert st == 200 and out == {'version': '1.9.7'} and vus == ['Bearer ks_secret']
    finally:
        srv.shutdown()


# ============================================================================================== partages SMB, quotas
def test_cible_de_reprise_smb_hyperv(banc):
    k = banc['k']
    n = _ajouter(k)
    with pytest.raises(ks.KstoreError, match='groupe AD des hôtes Hyper-V'):
        ks.creer_fonction(n['id'], {'function': 'reprise', 'protocol': 'smb'}, 'essai')
    with pytest.raises(ks.KstoreError, match='compte ordinateur'):
        ks.creer_fonction(n['id'], {'function': 'reprise', 'protocol': 'smb',
                                    'smb_principals': ['EXEMPLE\\hv-01$']}, 'essai')
    with pytest.raises(ks.KstoreError, match='protocole smb impossible'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'protocol': 'smb', 'passphrase': 'phrase-depot-longue'},
                          'essai')
    with pytest.raises(ks.KstoreError, match='seulement pour un partage SMB'):
        ks.creer_fonction(n['id'], {'function': 'reprise', 'smb_principals': ['EXEMPLE\\hyperv']}, 'essai')
    b = {'function': 'reprise', 'protocol': 'smb', 'size_gib': 800, 'smb_principals': ['EXEMPLE\\hotes-hyperv']}
    a = ks.apercu(n['id'], b)
    assert a['share'] == '\\\\192.0.2.50\\kastel-reprise-01a-01' and a['export'] is None
    assert any('SMB 3' in w for w in a['warnings'])                   # min_protocol du kstore encore SMB 2
    assert any('joint au domaine' in w for w in a['warnings'])
    k.annuaire = 'ad'                                                  # joint au domaine (GET /api/directory)
    assert not any('joint au domaine' in w for w in ks.apercu(n['id'], b)['warnings'])
    k.annuaire = 'local'
    assert any('EXEMPLE\\hotes-hyperv' in x for x in a['rights'])
    assert a['volume'] == {'kind': 'dataset', 'size_gib': 800, 'quota': 'refquota', 'reserve_gib': None,
                           'compression': 'lz4', 'dedup': False, 'thin': None}
    assert not k.mots_de_passe and not k.desired['volumes']            # aperçu : rien d'appliqué
    r = ks.creer_fonction(n['id'], b, 'essai')
    s = _executer(r['session'])
    assert s['state'] == 'réussie', s['log']
    sh = k.desired['smb_shares'][0]
    assert sh['name'] == 'kastel-reprise-01a-01' and sh['volume'] == sh['name'] and not sh['guest_ok']
    assert not sh['browseable'] and not sh['read_only']
    assert {(x['principal'], x['perm']) for x in sh['acl']} == {('svc-kastel-reprise', 'full'),
                                                                ('EXEMPLE\\hotes-hyperv', 'full')}
    u = next(u for u in k.desired['users'] if u['name'] == 'svc-kastel-reprise')
    assert u['smb'] is True
    pw = k.mots_de_passe['svc-kastel-reprise']                         # passé par « secrets », jamais dans l'état
    assert pw not in json.dumps(k.desired) and pw not in s['log'] and len(pw) >= 20
    assert ks.public(ks.get(n['id']))['functions'][0]['smb_set']
    acc = ks.secret_acces(r['id'], 'essai')
    assert acc['secret'] == pw and acc['share'].endswith('\\kastel-reprise-01a-01')
    assert db.one(f"SELECT 1 FROM {AUDIT} WHERE action='kstore.fonction.smb'")
    assert ks.get(n['id'])['state'] == 'conforme', ks.public(ks.get(n['id']))['functions'][0]['gaps']
    # « Rétablir » ne change pas le mot de passe (compte SMB déjà là, mot de passe connu)
    k.mots_de_passe.clear()
    assert _executer(ks.rejouer(r['id'], 'essai')['session'])['state'] == 'réussie' and not k.mots_de_passe
    # écarts sur le partage
    sh = k.desired['smb_shares'][0]
    sh['guest_ok'] = True
    sh['acl'] = [x for x in sh['acl'] if x['principal'] != 'EXEMPLE\\hotes-hyperv']
    gaps = ks.public(ks.controler(n['id']) and ks.get(n['id']))['functions'][0]['gaps']
    assert any('invités' in g for g in gaps) and any('contrôle total absent pour EXEMPLE' in g for g in gaps)
    # zone tampon SMB sur le même nœud : compte de service de sa propre fonction
    t = ks.creer_fonction(n['id'], {'function': 'tampon', 'protocol': 'smb'}, 'essai')
    assert _executer(t['session'])['state'] == 'réussie'
    assert 'svc-kastel-tampon' in k.mots_de_passe
    # retrait : partage retiré, accès SMB du compte désactivé (le compte et le volume restent), mot de passe effacé
    out = ks.retirer_fonction_api(r['id'], 'essai')
    assert out['removed_on_node'] and out['kept_on_node'] == ['kastel-reprise-01a-01', 'svc-kastel-reprise']
    assert [x['name'] for x in k.desired['smb_shares']] == ['kastel-tampon-01a-01']
    u = next(u for u in k.desired['users'] if u['name'] == 'svc-kastel-reprise')
    assert u['disabled'] is True
    assert any(v['name'] == 'kastel-reprise-01a-01' for v in k.desired['volumes'])
    assert db.read_secret(f'kstore-smb-{n["id"]}-svc-kastel-reprise') is None
    if SCHEMA is not None:
        SCHEMA.DesiredState.model_validate(k.desired)


def test_quota_reservation_et_service(banc):
    k = banc['k']
    k.desired['services'] = [{'name': 'nfs', 'enabled': False}]
    k.desired['volume_groups'] = [{'name': 'vg0', 'pvs': ['/dev/disk/by-id/ata-DISQUE-C']}]
    n = _ajouter(k)
    with pytest.raises(ks.KstoreError, match='dataset ZFS seulement'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'support': 'vg:vg0', 'size_gib': 100, 'quota_mode': 'quota',
                                    'passphrase': 'phrase-depot-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='taille requise'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'quota_mode': 'quota', 'passphrase': 'phrase-depot-longue'},
                          'essai')
    with pytest.raises(ks.KstoreError, match='réservation'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 100, 'reserve_gib': 200,
                                    'passphrase': 'phrase-depot-longue'}, 'essai')
    with pytest.raises(ks.KstoreError, match='quota'):
        ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 100, 'quota_mode': 'autre',
                                    'passphrase': 'phrase-depot-longue'}, 'essai')
    r = ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 1000, 'quota_mode': 'quota',
                                    'reserve_gib': 200, 'passphrase': 'phrase-depot-longue'}, 'essai')
    s = _executer(r['session'])
    assert s['state'] == 'réussie', s['log']
    v = k.desired['volumes'][0]
    assert v['zfs_quota'] == 'quota' and v['reserve_gib'] == 200 and v['compression'] == 'lz4'
    assert 'dedup' not in v or v['dedup'] is False
    assert k.desired['services'] == [{'name': 'nfs', 'enabled': True}]  # service rallumé, jamais arrêté
    assert ks.get(n['id'])['state'] == 'conforme'
    # taille réduite et service arrêté à la main sur le kstore → écarts
    v['size_gib'] = 500
    v.pop('zfs_quota')
    k.desired['services'][0]['enabled'] = False
    ks.controler(n['id'])
    gaps = ks.public(ks.get(n['id']))['functions'][0]['gaps']
    assert any('réduite' in g and '500 Gio' in g for g in gaps)
    assert any('snapshots plus comptés' in g for g in gaps) and any('service nfs arrêté' in g for g in gaps)
    if SCHEMA is not None:
        SCHEMA.DesiredState.model_validate(ks.appliquer_fonction(
            k.desired, {'function': 'tampon', 'name': 'kastel-tampon-01a-01', 'protocol': 'smb',
                        'support': 'vg:vg0', 'size_gib': 50, 'params': {}}, KASTEL_IP))


# ============================================================================================== cluster HA
def _cluster(banc, monkeypatch):
    k = banc['k']
    k.ha = {'enabled': True, 'cluster': 'cl-01', 'node': 'kstore-01a', 'peer': 'kstore-01b', 'role': 'active',
            'vip': '192.0.2.60/24', 'mgmt_ip': k.host, 'peer_mgmt': '192.0.2.51'}
    pair = FakeKstore(host='192.0.2.51', fp=FP_B)
    pair.ha = dict(k.ha, role='passive', node='kstore-01b', peer='kstore-01a', mgmt_ip='192.0.2.51', peer_mgmt=k.host)
    pair.desired = k.desired                                            # données répliquées : même état désiré
    banc['net'].nodes[pair.host] = pair
    monkeypatch.setattr(ks, 'probe', lambda host, port=443: FP_B if host == pair.host else FP_A)
    n = _ajouter(k, peer_fingerprint=FP_B, peer_token=pair.jeton('admin'))
    return k, pair, n


def test_cluster_un_jeton_par_noeud(banc, monkeypatch):
    k, pair, n = _cluster(banc, monkeypatch)
    vus = []
    reseau = banc['net']

    def espion(host, port, pins, method, path, token, body, timeout):
        vus.append((host, token, tuple(pins)))
        return reseau(host, port, pins, method, path, token, body, timeout)
    monkeypatch.setattr(ks, 'TRANSPORT', espion)
    ks.controler(n['id'])
    j1, j2 = db.read_secret(f'kstore-token-{n["id"]}'), db.read_secret(f'kstore-token-{n["id"]}-pair')
    assert {t for h, t, _ in vus if h == k.host} == {j1} and {t for h, t, _ in vus if h == pair.host} == {j2}
    assert {p for h, _, p in vus if h == k.host} == {(FP_A,)}          # chaque jeton à son seul certificat
    assert ks.get(n['id'])['state'] == 'conforme', ks.get(n['id'])['gaps']
    # jeton du second nœud révoqué sur le kstore → écart nommant le nœud
    pair.tokens.clear()
    ks.controler(n['id'])
    assert any('refusé par 192.0.2.51' in g for g in json.loads(ks.get(n['id'])['gaps']))
    # jeton du second nœud remplacé
    ks.modifier(n['id'], {'peer_token': pair.jeton('admin')}, 'essai')
    ks.controler(n['id'])
    assert ks.get(n['id'])['state'] == 'conforme'
    with pytest.raises(ks.KstoreError, match='Administrateur requis'):
        ks.modifier(n['id'], {'peer_token': pair.jeton('reader')}, 'essai')


def test_cluster_coffre_immuable_deux_noeuds(banc, monkeypatch):
    k, pair, n = _cluster(banc, monkeypatch)
    admin_a, admin_b = ks.get(n['id'])['token_id'], ks.get(n['id'])['peer_token_id']
    pair.refuse_suppression_jeton = {admin_b}                           # le second nœud échoue d'abord
    r = ks.creer_fonction(n['id'], {'function': 'immuable', 'retention_days': 30,
                                    'passphrase': 'phrase-coffre-longue'}, 'essai')
    s = _executer(r['session'])
    assert s['state'] == 'échec'
    node = ks.get(n['id'])
    assert node['token_role'] == 'reader' and node['peer_token_role'] == 'admin' and admin_a not in k.tokens
    assert not ks.droits_admin(node)
    assert pair.role(db.read_secret(f'kstore-token-{n["id"]}-pair')) == 'admin'
    assert [t['role'] for t in pair.tokens.values()] == ['admin']        # jeton Lecture inutilisé retiré
    ks.controler(n['id'])
    assert any('encore le rôle Administrateur sur 192.0.2.51' in g for g in json.loads(ks.get(n['id'])['gaps']))
    # « Rétablir » finit le retrait des droits sur le second nœud seulement
    pair.refuse_suppression_jeton = set()
    s = _executer(ks.rejouer(r['id'], 'essai')['session'])
    assert s['state'] == 'réussie', s['log']
    assert 'seul le retrait des droits' in s['log']
    node = ks.get(n['id'])
    assert node['peer_token_role'] == 'reader' and admin_b not in pair.tokens
    assert pair.role(db.read_secret(f'kstore-token-{n["id"]}-pair')) == 'reader'
    assert ks.get(n['id'])['state'] == 'conforme', ks.get(n['id'])['gaps']
    with pytest.raises(ks.KstoreError, match='plus de droits'):
        ks.rejouer(r['id'], 'essai')
    # un administrateur recréé sur un nœud (compromission) est vu au contrôle
    db.write_secret(f'kstore-token-{n["id"]}-pair', pair.jeton('admin'))
    ks.controler(n['id'])
    assert any('Administrateur sur 192.0.2.51' in g for g in json.loads(ks.get(n['id'])['gaps']))


def test_cluster_retrait_du_noeud(banc, monkeypatch):
    k, pair, n = _cluster(banc, monkeypatch)
    out = ks.supprimer(n['id'], 'essai')
    assert out['token_revoked'] and sorted(out['revoked_on']) == sorted([k.host, pair.host])
    assert not k.tokens and not pair.tokens
    assert db.read_secret(f'kstore-token-{n["id"]}-pair') is None


def test_cluster_fichier_de_configuration(banc, monkeypatch, tmp_path):
    _k, _pair, n = _cluster(banc, monkeypatch)
    j2 = db.read_secret(f'kstore-token-{n["id"]}-pair')
    d = cf.export_dict('phrase-config-longue')
    assert d['kstore_nodes'][0]['peer_token_role'] == 'admin'
    sec = cf.decrypt_secrets(cf.EncryptedSecrets(**d['secrets']), 'phrase-config-longue')
    assert sec.kstore_peer_tokens == {'kstore-01a': j2}
    txt = cf.dump_yaml(d)
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'neuve.db'))
    monkeypatch.setattr(config, 'SECRET_KEY', str(tmp_path / 'neuve.key'))
    db.init()
    cf.apply(cf.load(txt), 'phrase-config-longue', 'essai')
    nid = db.one('SELECT id FROM kstore_node')['id']
    assert db.read_secret(f'kstore-token-{nid}-pair') == j2
    # fichier sans le jeton du second nœud : refus clair
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'neuve2.db'))
    db.init()
    sans = cf.to_dict(cf.load(txt))
    sans.pop('secrets', None)
    with pytest.raises(Exception, match='second nœud'):
        cf.apply(cf.load(cf.dump_yaml(sans)), None, 'essai')


# ============================================================================================== faux serveur HTTPS local
def _serveur_https(fake, cert, cle, adresse, port, vus):
    """Le kstore simulé derrière un vrai serveur HTTPS local (certificat propre) : kastel passe par son transport réel
    (ks._https : épinglage, jeton Bearer, JSON)."""
    class H(http.server.BaseHTTPRequestHandler):
        def _rep(self):
            n = int(self.headers.get('Content-Length') or 0)
            body = json.loads(self.rfile.read(n)) if n else None
            tok = (self.headers.get('Authorization') or '').removeprefix('Bearer ')
            vus.append((adresse, tok))
            st, out = fake(adresse, port, [fake.fp], self.command, self.path, tok, body, 30)
            b = json.dumps(out).encode()
            self.send_response(st)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        do_GET = do_POST = do_DELETE = _rep

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer((adresse, port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, cle)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_faux_serveur_https_cluster_de_bout_en_bout(fresh_db, monkeypatch, tmp_path):
    import socket as _s
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    monkeypatch.setattr(ks, '_dormir', lambda s: None)

    def creer(name, server, export, passphrase, options, actor):
        rid = db.new_id('r')
        db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES(?,?,?,?,?,?,1)",
             (rid, name, 'nfs', server, export, options))
        return {'id': rid}
    monkeypatch.setattr(repos, 'create', creer)
    (tmp_path / 'a').mkdir()
    (tmp_path / 'b').mkdir()
    fa, fb = _certificat(tmp_path / 'a'), _certificat(tmp_path / 'b')
    t = _s.socket()
    t.bind(('127.0.0.1', 0))
    port = t.getsockname()[1]
    t.close()
    a = FakeKstore(host='127.0.0.1', fp=fa)
    b = FakeKstore(host='127.0.0.2', fp=fb)
    a.ha = {'enabled': True, 'cluster': 'cl-01', 'role': 'active', 'vip': '127.0.0.1/8', 'mgmt_ip': a.host,
            'peer_mgmt': b.host}
    b.ha = dict(a.ha, role='passive', mgmt_ip=b.host, peer_mgmt=a.host)
    b.desired = a.desired
    vus = []
    try:
        sb = _serveur_https(b, tmp_path / 'b' / 'c.pem', tmp_path / 'b' / 'k.pem', b.host, port, vus)
    except OSError:
        pytest.skip('127.0.0.2 indisponible')
    sa = _serveur_https(a, tmp_path / 'a' / 'c.pem', tmp_path / 'a' / 'k.pem', a.host, port, vus)
    try:
        assert ks.probe(a.host, port) == fa and ks.probe(b.host, port) == fb
        ja, jb = a.jeton('admin'), b.jeton('admin')
        with pytest.raises(ks.PairAConfirmer) as e:
            ks.ajouter({'host': a.host, 'port': port, 'token': ja, 'fingerprint': fa,
                        'kastel_address': '127.0.0.1'}, 'essai')
        assert e.value.peer_fingerprint == fb
        n = ks.ajouter({'host': a.host, 'port': port, 'token': ja, 'fingerprint': fa, 'peer_fingerprint': fb,
                        'peer_token': jb, 'kastel_address': '127.0.0.1', 'name': 'kstore-essai'}, 'essai')
        assert n['admin_rights'] and n['data_host'] == '127.0.0.1'
        r = ks.creer_fonction(n['id'], {'function': 'depot', 'size_gib': 100, 'passphrase': 'phrase-depot-longue'},
                              'essai')
        s = _executer(r['session'])
        assert s['state'] == 'réussie', s['log']
        assert a.desired['volumes'][0]['name'] == 'kastel-depot-01a-01'
        assert {t for h, t in vus if h == a.host} == {ja} and {t for h, t in vus if h == b.host} == {jb}
        # bascule : le second nœud devient actif, kastel y envoie ses modifications avec SON jeton
        a.ha['role'], b.ha['role'] = 'passive', 'active'
        vus.clear()
        a.appels.clear()
        b.appels.clear()
        t2 = ks.creer_fonction(n['id'], {'function': 'tampon'}, 'essai')
        assert _executer(t2['session'])['state'] == 'réussie'
        assert ('POST', '/api/apply') in b.appels and ('POST', '/api/apply') not in a.appels
        assert {t for h, t in vus if h == b.host} == {jb}
        # mauvais certificat sur le second nœud : aucun jeton envoyé
        db.x("UPDATE kstore_node SET peer_fingerprint=? WHERE id=?", (FP_A, n['id']))
        vus.clear()
        ks.controler(n['id'])
        assert not [x for x in vus if x[0] == b.host]
    finally:
        sa.shutdown()
        sb.shutdown()


# ============================================================================================== revue de sécurité 0.6.2
def test_secu_jetons_d_api_kastel_refuses(banc, monkeypatch):
    """A1/S8, A5 : export des secrets, secret d'accès, ajout de nœud et remplacement de jeton : session interactive
    ré-authentifiée, jamais un jeton d'API kastel."""
    k = banc['k']
    n = _ajouter(k)
    r = ks.creer_fonction(n['id'], {'function': 'reprise', 'protocol': 'iscsi', 'iqn': 'iqn.2026-12.test.example:r1',
                                    'initiators': ['iqn.1998-01.com.vmware:esx-01'], 'size_gib': 100}, 'essai')
    _executer(r['session'])
    simuler(monkeypatch, {'role': 'admin', 'nom': 'automate', 'source': 'token'})
    c = navigateur()
    assert c.post('/api/v1/config/export', json={'passphrase': 'phrase-config-longue'}).status_code == 401
    assert c.post(f'/api/v1/kstore/functions/{r["id"]}/secret', json={}).status_code == 401
    assert c.post('/api/v1/kstore/nodes', json={'host': k.host, 'token': k.jeton(), 'fingerprint': FP_A}
                  ).status_code == 401
    assert c.put(f'/api/v1/kstore/nodes/{n["id"]}', json={'token': k.jeton()}).status_code == 401
    assert c.put(f'/api/v1/kstore/nodes/{n["id"]}', json={'site': '02a'}).status_code == 200   # sans secret : permis
    assert c.post('/api/v1/config/export', json={'comment': 'sans secret'}).status_code == 200
    assert db.one(f"SELECT 1 FROM {AUDIT} WHERE action='reauth' AND result='refusé'")


def test_secu_remplacement_de_jeton_revoque_l_ancien(banc):
    k = banc['k']
    n = _ajouter(k)
    ancien = ks.get(n['id'])['token_id']
    out = ks.modifier(n['id'], {'token': k.jeton('admin')}, 'essai')
    assert ancien not in k.tokens and ks.get(n['id'])['token_id'] != ancien and 'old_token_kept_on' not in out


def test_secu_coffre_refuse_un_jeton_operateur_qui_survivrait(banc):
    """X1/S6 : un jeton Opérateur (exports, politiques de snapshots) présent sur le nœud bloque le scellement du coffre,
    et aucun dépôt n'existe tant que le coffre n'est pas scellé (X2)."""
    k = banc['k']
    n = _ajouter(k)
    k.jeton('operator', 'planque')
    r = ks.creer_fonction(n['id'], {'function': 'immuable', 'retention_days': 30,
                                    'passphrase': 'phrase-coffre-longue'}, 'essai')
    s = _executer(r['session'])
    f = ks.get_fonction(r['id'])
    assert s['state'] == 'échec' and 'planque (operator)' in f['error']
    assert f['repository_id'] is None and banc['repos'] == []           # pas de dépôt sur un coffre non scellé
    assert ks.get(n['id'])['token_role'] == 'admin'                      # rien retiré : l'administrateur corrige
    assert db.one(f"SELECT 1 FROM {AUDIT} WHERE action='kstore.coffre.inventaire_jetons'")
    for tid in [t for t, v in k.tokens.items() if v['role'] == 'operator']:
        k.tokens.pop(tid)
    s = _executer(ks.rejouer(r['id'], 'essai')['session'])
    assert s['state'] == 'réussie', s['log']
    f = ks.get_fonction(r['id'])
    assert f['repository_id'] and ks.get(n['id'])['token_role'] == 'reader'
    assert ks.fonction_du_depot(f['repository_id'])['immutable_effective']


def test_secu_conformite_du_coffre(banc):
    """S1/X3/A4 : politique repointée, client en plus, sous-dossier exporté, partage SMB sur le coffre : vus ; client
    normalisé par kstore (192.0.2.10/32) : pas de faux écart."""
    k = banc['k']
    n = _ajouter(k)
    r = ks.creer_fonction(n['id'], {'function': 'immuable', 'retention_days': 30,
                                    'passphrase': 'phrase-coffre-longue'}, 'essai')
    assert _executer(r['session'])['state'] == 'réussie'
    ks.controler(n['id'])
    assert ks.get(n['id'])['state'] == 'conforme', ks.get(n['id'])['gaps']
    nom = ks.get_fonction(r['id'])['name']
    k.desired['snapshot_policies'][0]['volume'] = 'leurre'
    k.desired['nfs_exports'][0]['clients'].append({'host': '198.51.100.66/32', 'access': 'rw', 'squash': 'none'})
    k.desired['nfs_exports'].append({'volume': nom, 'subpath': 'sous', 'clients': [{'host': '*'}]})
    k.desired.setdefault('smb_shares', []).append({'name': 'x', 'volume': nom})
    ks.controler(n['id'])
    g = ' | '.join(ks.public(ks.get(n['id']))['functions'][0]['gaps'])
    for attendu in ('pointe sur le volume leurre', 'élargi à 198.51.100.66/32', 'sous-dossier (sous)',
                    'exposé en SMB'):
        assert attendu in g, g


def test_secu_import_ne_repointe_pas_les_jetons(banc, monkeypatch):
    """A2/S9 : un fichier qui change l'adresse ou l'empreinte d'un nœud connu exige le jeton redonné."""
    k = banc['k']
    n = _ajouter(k)
    row = ks.get(n['id'])
    e = {'name': row['name'], 'host': '203.0.113.66', 'port': 443, 'fingerprint': row['fingerprint'],
         'data_host': row['data_host'], 'kastel_address': row['kastel_address'], 'site': row['site'],
         'token_role': 'admin', 'functions': []}
    with pytest.raises(ks.KstoreError, match='host changé, jeton du nœud à redonner'):
        ks.importer(e, None, 'essai', [])
    assert ks.get(n['id'])['host'] == k.host
    with pytest.raises(ks.KstoreError, match='fingerprint changé'):
        ks.importer(dict(e, host=k.host, fingerprint=FP_B), None, 'essai', [])


def test_secu_clients_et_objets_etrangers(banc):
    """A3/S5 : réseau trop large refusé (API et fichier) ; export, partage ou cible d'un autre usage jamais repris ni
    retirés par kastel."""
    k = banc['k']
    n = _ajouter(k)
    with pytest.raises(ks.KstoreError, match='trop large'):
        ks.apercu(n['id'], {'function': 'reprise', 'clients': ['10.0.0.0/8']})
    with pytest.raises(ValueError, match='trop large'):
        cf.KstoreFunction(function='reprise', name='kastel-reprise-01a-01', support='zpool:tank',
                          clients=['0.0.0.0/0'])
    with pytest.raises(ValueError, match='cible de reprise NFS'):
        cf.KstoreFunction(function='depot', name='kastel-depot-01a-01', support='zpool:tank',
                          clients=['198.51.100.1'], repository='kastel-depot-01a-01')
    f = {'function': 'depot', 'name': 'compta', 'protocol': 'nfs', 'support': 'zpool:tank', 'size_gib': None,
         'params': {'clients': []}}
    d = {'volumes': [{'name': 'compta', 'pool': 'tank'}], 'users': [], 'snapshot_policies': [],
         'nfs_exports': [{'volume': 'compta', 'subpath': '', 'clients': [{'host': '10.1.1.1/32', 'access': 'rw'}]}]}
    with pytest.raises(ks.KstoreError, match='pas créé'):
        ks.appliquer_fonction(d, f, KASTEL_IP)
    apres = ks.retirer_fonction(d, f, kastel_ip=KASTEL_IP)
    assert apres['nfs_exports'] == d['nfs_exports']                      # l'export d'origine reste
    d2 = dict(d, smb_shares=[{'name': 'compta', 'volume': 'compta', 'comment': 'service compta'}])
    assert ks.retirer_fonction(d2, f, kastel_ip=KASTEL_IP)['smb_shares'] == d2['smb_shares']


def test_secu_reponse_lente_ou_piegee(tmp_path):
    """X4/S10 : échéance sur TOUTE la réponse (un octet à la fois ne bloque pas le planificateur) ; JSON trop imbriqué
    rendu comme une erreur lisible."""
    fp = _certificat(tmp_path)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            if self.path == '/lent':
                self.send_header('Content-Length', '100')
                self.end_headers()
                for _ in range(100):
                    try:
                        self.wfile.write(b' ')
                        self.wfile.flush()
                    except OSError:
                        return
                    time.sleep(0.2)
            else:
                b = b'[' * 100000 + b']' * 100000
                self.send_header('Content-Length', str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / 'c.pem', tmp_path / 'k.pem')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        t0 = time.monotonic()
        with pytest.raises(ks.KstoreError, match='trop lente'):
            ks._https('127.0.0.1', port, [fp], 'GET', '/lent', 'ks_x', None, 1.0)
        assert time.monotonic() - t0 < 3
        st, out = ks._https('127.0.0.1', port, [fp], 'GET', '/imbrique', 'ks_x', None, 5)
        assert st == 200 and 'detail' in out
    finally:
        srv.shutdown()


def test_secu_cluster_actif_et_identite(banc, monkeypatch):
    """S3 : un nœud qui répond « haute disponibilité désactivée » n'est jamais pris pour l'actif ; deux nœuds qui ne
    se déclarent plus du même cluster : écart ; cluster d'un autre mode refusé à l'ajout."""
    k, pair, n = _cluster(banc, monkeypatch)
    k.ha = dict(k.ha, enabled=False)                     # le premier se dit isolé, le second est passif
    with pytest.raises(ks.KstoreError, match='aucun nœud actif'):
        ks.Client(ks.get(n['id'])).actif()
    pair.ha['role'] = 'active'
    assert ks.Client(ks.get(n['id'])).actif() == pair.host
    pair.ha['role'] = 'passive'
    k.ha = dict(k.ha, enabled=True, cluster='autre')
    ks.controler(n['id'])
    assert any('ne se déclarent plus du même cluster' in g for g in json.loads(ks.get(n['id'])['gaps']))
    k2 = FakeKstore(host='192.0.2.70')
    k2.ha = {'enabled': True, 'mode': 'aa', 'cluster': 'c2', 'role': 'active', 'peer_mgmt': '192.0.2.71'}
    banc['net'].nodes[k2.host] = k2
    with pytest.raises(ks.KstoreError, match='mode aa'):
        _ajouter(k2)


def test_secu_reepinglage(banc, monkeypatch):
    """S4 : certificat renouvelé : nouvelle empreinte relue et confirmée, jeton vérifié avec elle, permis sur un
    coffre (jeton Lecture)."""
    k = banc['k']
    n = _ajouter(k)
    k.fp = FP_B
    monkeypatch.setattr(ks, 'probe', lambda host, port=443: FP_B)
    with pytest.raises(ks.KstoreError, match='pas celui confirmé'):
        ks.modifier(n['id'], {'fingerprint': FP_A.replace('A', 'C')}, 'essai')
    out = ks.modifier(n['id'], {'fingerprint': FP_B}, 'essai')
    assert out['fingerprint'] == FP_B
    assert ks.Client(ks.get(n['id'])).get('/api/v1/me')['role'] == 'admin'

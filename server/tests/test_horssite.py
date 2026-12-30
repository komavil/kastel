# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copie hors site (horssite.py) : signature S3 v4 (vecteurs de la documentation AWS), validation des destinations,
copie d'un point vers une destination simulée (blocs dédupliqués, manifeste en dernier, verrou prolongé), points dus
selon le niveau, vérification par échantillon (altération détectée, renvoi), élagage qui respecte les verrous,
rapatriement contrôlé, client S3 (en-têtes Object Lock, essai) sur un transport httpx simulé, faits de conformité.
Aucune destination réelle (ni S3, ni SFTP, ni kstore)."""
import datetime as dt
import hashlib
import json
import os
import random
import time

import pytest

from kastel import config, db, horssite as hs, reprise as rp

J = 86400


# ============================================================================================== signature v4
def test_signature_v4_vecteurs_de_la_documentation_aws():
    """https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html (exemples GET Object et GET
    Bucket Lifecycle ; identifiants d'exemple publiés par AWS)."""
    quand = dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc)
    vide = hashlib.sha256(b'').hexdigest()
    acces, cle = 'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
    h = hs.signer('GET', 'examplebucket.s3.amazonaws.com', '/test.txt', {}, {'Range': 'bytes=0-9'}, vide,
                  acces, cle, 'us-east-1', quand)
    assert h['authorization'] == (
        'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, '
        'SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, '
        'Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41')
    h = hs.signer('GET', 'examplebucket.s3.amazonaws.com', '/', {'lifecycle': ''}, {}, vide, acces, cle,
                  'us-east-1', quand)
    assert h['authorization'].endswith('Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543')


# ============================================================================================== destinations
@pytest.fixture()
def base(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(config, 'TRAVAIL', str(tmp_path / 'travail'))
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot', 'nfs', '192.0.2.40', "
         "'/srv/depot', 1)")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r2', 'site-b', 'nfs', "
         "'198.51.100.40', '/srv/site-b', 2)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', ?, 1)",
         (':'.join(['AA'] * 32),))
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, seen) VALUES('u0','v1','vm-1','sql-01','esx',"
         "'group-v1',1)")
    yield db


def _s3(**kw):
    return {'kind': 's3', 'name': 'objet', 'endpoint': 'https://s3.example.test', 'bucket': 'kastel-pra',
            'access_key': 'AKEXAMPLE01', 'secret_key': 'exemple-de-cle-secrete', **kw}


def test_validation_des_destinations(base):
    for bad, msg in (({'endpoint': 'http://s3.example.test'}, 'TLS'),
                     ({'endpoint': 'https://u:p@s3.example.test'}, 'TLS'),
                     ({'bucket': 'A_B'}, 'seau'),
                     ({'lock_mode': 'PARFOIS'}, 'verrouillage'),
                     ({'ca_pem': 'pas un certificat'}, 'PEM')):
        with pytest.raises(hs.HorsSiteError, match=msg):
            hs.creer(_s3(**bad), 'admin')
    with pytest.raises(hs.HorsSiteError, match='clé secrète'):
        hs.creer({**_s3(), 'secret_key': ''}, 'admin')
    with pytest.raises(hs.HorsSiteError, match='épinglage'):
        hs.creer({'kind': 'sftp', 'name': 'sftp', 'host': 'sftp.example.test', 'username': 'kastel'}, 'admin')
    with pytest.raises(hs.HorsSiteError, match='inconnu'):
        hs.creer({'kind': 'depot', 'name': 'b', 'repository_id': 'zz'}, 'admin')
    tid = hs.creer(_s3(), 'admin')
    pub = next(t for t in hs.cibles() if t['id'] == tid)
    assert pub['secret_set'] and 'secret_key' not in json.dumps(pub) and pub['params']['lock_mode'] == 'COMPLIANCE'
    assert not pub['immutable']                              # pas encore essayée : Object Lock non relevé
    db.x('UPDATE offsite_target SET probe=? WHERE id=?', (json.dumps({'ok': True, 'object_lock': True}), tid))
    assert hs.immuable(hs.cible(tid))
    sid = hs.creer({'kind': 'sftp', 'name': 'sftp', 'host': 'sftp.example.test', 'username': 'kastel',
                    'host_key': 'ssh-ed25519 ' + 'A' * 68}, 'admin')
    assert not hs.immuable(hs.cible(sid))                    # SFTP : jamais immuable
    hs.modifier(tid, {'name': 'objet', 'endpoint': 'https://s3.example.test', 'bucket': 'kastel-pra',
                      'access_key': 'AKEXAMPLE01'}, 'admin')
    assert db.read_secret('horssite-' + tid + '-secret_key') == 'exemple-de-cle-secrete'   # secret gardé


# ============================================================================================== copie
class FausseDest:
    def __init__(self):
        self.objets, self.ordre, self.verrous, self.prolonges = {}, [], {}, []

    def put(self, rel, chemin, sha, md5, lock):
        with open(chemin, 'rb') as f:
            self.objets[rel] = f.read()
        self.ordre.append(rel)
        self.verrous[rel] = lock
        return f'v{len(self.ordre)}'

    def prolonger(self, rel, version, lock):
        self.prolonges.append(rel)
        self.verrous[rel] = lock

    def get(self, rel, chemin, version=None, limite=None):
        with open(chemin, 'wb') as f:
            f.write(self.objets[rel])

    def supprimer(self, rel, version):
        if (self.verrous.get(rel) or 0) > time.time():
            raise hs.HorsSiteError('verrouillé')
        self.objets.pop(rel, None)

    def close(self):
        pass


class Ctx:
    id = 'sess'
    session = {'actor': 'essai'}

    def __init__(self, params=None):
        self.params = params or {}
        self.logs = []

    def check(self):
        pass

    def progress(self, x):
        pass

    def log(self, m):
        self.logs.append(m)


def _bloc(n):
    h = hashlib.sha256(str(n).encode()).hexdigest()
    return f'chunks/{h[:2]}/{h[2:4]}/{h}'


def _depot(pts):
    """Arborescence d'un dépôt : description, blocs, index, manifeste ; pts = {point: [n° de bloc]}."""
    racine = os.path.join(config.DEPOTS, 'r1')
    os.makedirs(racine, exist_ok=True)
    with open(os.path.join(racine, 'kastel-repo.json'), 'w') as f:
        f.write('{"format": 1}')
    listes = {}
    for pid, blocs in pts.items():
        rels = []
        for n in blocs:
            rels.append(_bloc(n))
            p = os.path.join(racine, _bloc(n))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb') as f:
                f.write(f'bloc chiffré {n}'.encode() * 10)
        objs = [f'points/u0/{pid}/disk-2000.kidx', f'points/u0/{pid}/manifest.kpt']
        for o in objs:
            p = os.path.join(racine, o)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb') as f:
                f.write(f'{o}'.encode())
        listes[pid] = {'chunks': rels, 'objects': objs}
        db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
             "VALUES(?, 'u0', 'sql-01', 'r1', ?, 'complet', 'applicative', '{}')", (pid, int(time.time())))
    return lambda repo, point: listes[point['id']]


def test_copie_dedupliquee_manifeste_en_dernier_et_verrou(base, monkeypatch):
    lister = _depot({'p1': [1, 2, 3], 'p2': [2, 3, 4]})
    tid = hs.creer(_s3(), 'admin')
    monkeypatch.setattr(hs, 'immuable', lambda t: True)
    dest = FausseDest()
    t = hs.cible(tid)
    now = time.time()
    r = hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p1'"), 'gold', 30, now, lister)
    assert r['files'] == 6 and r['already'] == 0
    assert dest.ordre[-1] == 'r1/points/u0/p1/manifest.kpt' and dest.ordre[0] == 'r1/kastel-repo.json'
    assert r['lock_until'] == int(now + 30 * J) + hs.MARGE_S
    assert all(v == r['lock_until'] for v in dest.verrous.values())
    c = db.one("SELECT * FROM offsite_copy WHERE point_id='p1'")
    assert c['state'] == 'copiée' and c['keep_until'] == int(now + 30 * J)
    # point suivant, conservé plus longtemps : blocs communs non renvoyés mais leur verrou est prolongé
    r = hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p2'"), 'gold', 60, now, lister)
    assert r['already'] == 3                                  # description + blocs 2 et 3
    assert set(dest.prolonges) == {'r1/kastel-repo.json', 'r1/' + _bloc(2), 'r1/' + _bloc(3)}
    assert dest.ordre[-1] == 'r1/points/u0/p2/manifest.kpt'
    assert len([o for o in dest.ordre if o.endswith(_bloc(2))]) == 1


def test_points_dus_selon_le_niveau(base, monkeypatch):
    lister = _depot({'p1': [1]})
    tid = hs.creer(_s3(), 'admin')
    rp.modifier_niveau('gold', {'repository_id': 'r1', 'offsite_target_id': tid, 'offsite_every_days': 1,
                                'offsite_keep_days': 45}, 'essai')
    assert rp.niveaux()['gold']['offsite_target_id'] == tid
    with pytest.raises(rp.RepriseError):
        rp.modifier_niveau('silver', {'repository_id': 'r1', 'offsite_target_id': 'inconnue'}, 'essai')
    rp.assurer_sla('gold', 'essai')
    db.x("UPDATE vm SET sla_id=? WHERE uuid='u0'", (rp.sla_du_niveau('gold')['id'],))
    assert hs.dues() == {tid: [{'point_id': 'p1', 'level': 'gold', 'keep_days': 45}]}
    hs.copier_point(Ctx(), hs.cible(tid), FausseDest(), db.one("SELECT * FROM point WHERE id='p1'"), 'gold', 45,
                    lister=lister)
    assert hs.dues() == {}                                    # copie du jour faite
    assert hs.dues(time.time() + 2 * J) == {}                 # plus de nouveau point : rien à refaire
    with pytest.raises(hs.HorsSiteError, match='niveau'):
        hs.supprimer(tid, 'admin')                            # destination utilisée par Gold
    f = rp.faits_vm(db.one("SELECT * FROM vm WHERE uuid='u0'"))
    o = f['offsite']
    assert o['kind'] == 's3' and o['copies'] == 1 and o['last_copy'] and o['keep_days'] == 45


def test_verification_detecte_l_alteration_et_renvoie(base):
    lister = _depot({'p1': list(range(80))})
    tid = hs.creer(_s3(), 'admin')
    t, dest = hs.cible(tid), FausseDest()
    r = hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p1'"), None, 30, lister=lister)
    v = hs.verifier_copie(Ctx(), t, dest, r['copy'], complet=True)
    assert v['ok'] and v['checked'] == 83
    dest.objets['r1/' + _bloc(7)] = b'altere'
    v = hs.verifier_copie(Ctx(), t, dest, r['copy'], complet=True)
    assert not v['ok'] and v['errors'] == [{'rel': 'r1/' + _bloc(7), 'error': 'empreinte différente'}]
    c = db.one('SELECT * FROM offsite_copy WHERE id=?', (r['copy'],))
    assert c['state'] == 'à refaire' and c['verify_ok'] == 0
    assert db.one("SELECT 1 FROM alert WHERE kind='horssite'")
    # renvoi : le bloc altéré est oublié du catalogue des objets, la copie suivante le renvoie
    avant = len(dest.ordre)
    hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p1'"), None, 30, lister=lister)
    assert dest.ordre[avant:] == ['r1/' + _bloc(7), 'r1/points/u0/p1/disk-2000.kidx', 'r1/points/u0/p1/manifest.kpt']
    assert hs.verifier_copie(Ctx(), t, dest, r['copy'], complet=True)['ok']


def test_echantillon_tous_les_index_et_une_part_des_blocs():
    rels = ['p/kastel-repo.json'] + [f'p/chunks/{i:064x}' for i in range(1000)] + ['p/points/v/p/manifest.kpt']
    e = hs.echantillon(rels, 5, False, random.Random(1))
    assert 'p/kastel-repo.json' in e and 'p/points/v/p/manifest.kpt' in e
    assert len([x for x in e if '/chunks/' in x]) == 50
    assert len(hs.echantillon(rels[:20], 5, False, random.Random(1))) == 20
    assert hs.echantillon(rels, 5, True) == rels


def test_elagage_respecte_les_verrous(base, monkeypatch):
    lister = _depot({'p1': [1, 2], 'p2': [2, 3]})
    tid = hs.creer(_s3(), 'admin')
    t, dest = hs.cible(tid), FausseDest()
    vieux = time.time() - 40 * J
    hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p1'"), None, 30, vieux, lister)
    hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p2'"), None, 30, lister=lister)
    r = hs.elaguer(t, dest)
    assert r == {'copies': 1, 'objects': 3}                   # bloc 1, index et manifeste de p1 (p2 garde le bloc 2)
    assert 'r1/' + _bloc(1) not in dest.objets and 'r1/' + _bloc(2) in dest.objets
    assert db.one("SELECT state FROM offsite_copy WHERE point_id='p1'")['state'] == 'élaguée'
    # destination immuable : un fichier encore verrouillé n'est jamais supprimé
    db.x("UPDATE offsite_copy SET keep_until=0 WHERE point_id='p2'")
    db.x('UPDATE offsite_object SET lock_until=? WHERE target_id=?', (int(time.time() + J), tid))
    r = hs.elaguer(t, dest)
    assert r['objects'] == 0 and 'r1/' + _bloc(3) in dest.objets


def test_rapatriement_controle(base, monkeypatch):
    lister = _depot({'p1': [1, 2]})
    tid = hs.creer(_s3(), 'admin')
    t, dest = hs.cible(tid), FausseDest()
    r = hs.copier_point(Ctx(), t, dest, db.one("SELECT * FROM point WHERE id='p1'"), None, 30, lister=lister)
    monkeypatch.setattr(hs, 'ouvrir', lambda t: dest)
    from kastel import repos
    monkeypatch.setattr(repos, 'mount', lambda r: None)
    perdu = os.path.join(config.DEPOTS, 'r1', _bloc(2))
    contenu = open(perdu, 'rb').read()
    os.unlink(perdu)
    out = hs.run_rapatrier(Ctx({'copy_id': r['copy'], 'repository_id': 'r1'}))
    assert out['files'] == 1 and open(perdu, 'rb').read() == contenu
    with pytest.raises(hs.HorsSiteError, match='autre identité'):
        hs.run_rapatrier(Ctx({'copy_id': r['copy'], 'repository_id': 'r2'}))
    os.unlink(perdu)
    dest.objets['r1/' + _bloc(2)] = b'faux'
    with pytest.raises(hs.HorsSiteError, match='empreinte'):
        hs.run_rapatrier(Ctx({'copy_id': r['copy'], 'repository_id': 'r1'}))
    assert not os.path.exists(perdu)                          # jamais de fichier non contrôlé dans le dépôt


# ============================================================================================== client S3
def test_client_s3_object_lock_et_essai(base, tmp_path):
    httpx = pytest.importorskip('httpx')
    vus = []

    def rep(req):
        vus.append(req)
        if req.method == 'PUT':
            return httpx.Response(200, headers={'x-amz-version-id': 'ver-1'})
        if req.method == 'HEAD':
            return httpx.Response(200)
        if 'object-lock' in str(req.url):
            return httpx.Response(200, text='<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                                            '<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>')
        return httpx.Response(404, text='<Error><Code>NoSuchKey</Code><Message>absent</Message></Error>')

    tid = hs.creer(_s3(prefix='pra'), 'admin')
    s3 = hs.S3(hs.cible(tid), client=httpx.Client(transport=httpx.MockTransport(rep)))
    f = tmp_path / 'bloc'
    f.write_bytes(b'donnees')
    sha, md5, _n = hs.empreintes(str(f))
    assert s3.put('r1/chunks/aa', str(f), sha, md5, 1767225600) == 'ver-1'
    h = vus[-1].headers
    assert vus[-1].url.path == '/kastel-pra/pra/r1/chunks/aa'
    assert h['content-md5'] == md5 and h['x-amz-object-lock-mode'] == 'COMPLIANCE'
    assert h['x-amz-object-lock-retain-until-date'] == '2026-01-01T00:00:00Z'
    assert 'x-amz-checksum-sha256' in h['authorization'] or 'x-amz-checksum-sha256' in h
    assert h['authorization'].startswith('AWS4-HMAC-SHA256 Credential=AKEXAMPLE01/')
    s3.prolonger('r1/chunks/aa', 'ver-1', 1767225600 + J)
    assert vus[-1].url.params['versionId'] == 'ver-1' and b'<Mode>COMPLIANCE</Mode>' in vus[-1].content
    assert s3.essai() == {'reachable': True, 'object_lock': True}
    with pytest.raises(hs.HorsSiteError, match='NoSuchKey'):
        s3.get('r1/absent', str(tmp_path / 'x'))


# ============================================================================================== débit par plage horaire
def test_debit_limite_par_plage_horaire(base, monkeypatch, tmp_path):
    """Fonction « Copie hors site » des nœuds kstore : débit limité par plage horaire (lien inter-sites partagé)."""
    for bad, msg in (({'debit_mbps': -1}, 'débit'), ({'debit_mbps': 100, 'plage': '8h-20h'}, 'plage horaire'),
                     ({'debit_mbps': 100, 'plage': '08:00-08:00'}, 'identiques'),
                     ({'plage': '08:00-20:00'}, 'sans débit')):
        with pytest.raises(hs.HorsSiteError, match=msg):
            hs.creer({'kind': 'depot', 'name': 'site-b', 'repository_id': 'r2', **bad}, 'admin')
    tid = hs.creer({'kind': 'depot', 'name': 'site-b', 'repository_id': 'r2', 'debit_mbps': 80,
                    'plage': '22:00-06:00'}, 'admin')
    p = json.loads(hs.cible(tid)['params'])
    assert p['debit_mbps'] == 80 and p['plage'] == '22:00-06:00'
    hs.modifier(tid, {'repository_id': 'r2', 'verify_every_days': 3}, 'admin')   # débit absent : valeurs gardées
    p = json.loads(hs.cible(tid)['params'])
    assert p['debit_mbps'] == 80 and p['plage'] == '22:00-06:00'

    def a(h, m):
        return time.mktime((2026, 12, 28, h, m, 0, 0, 0, -1))
    assert hs.limite_octets(p, a(23, 0)) == 10_000_000 and hs.limite_octets(p, a(5, 59)) == 10_000_000
    assert hs.limite_octets(p, a(6, 0)) == 0 and hs.limite_octets(p, a(12, 0)) == 0      # hors plage : sans limite
    assert hs.limite_octets({'debit_mbps': 8, 'plage': ''}, a(12, 0)) == 1_000_000      # plage vide : toute la journée
    assert hs.limite_octets({'debit_mbps': 0}, a(12, 0)) == 0
    # limiteur : 4 Mo à 1 Mo/s → environ 4 s d'attente cumulée, rien sans limite
    attentes, horloge = [], [0.0]

    def dormir(x):
        attentes.append(x)
        horloge[0] += x
    monkeypatch.setattr(hs, '_dormir', dormir)
    monkeypatch.setattr(hs, '_horloge', lambda: horloge[0])
    d = hs.Debit({'debit_mbps': 8, 'plage': ''})
    for _ in range(4):
        d.compter(1_000_000)
    assert 3.5 < sum(attentes) <= 4.0
    attentes.clear()
    d = hs.Debit({'debit_mbps': 0})
    d.compter(10**9)
    assert attentes == []
    # envoi vers un dépôt kastel distant : le fichier passe par le limiteur, contenu intact
    monkeypatch.setattr(hs, 'limite_octets', lambda p, maintenant=None: 1_000_000)
    dest = hs.ouvrir(hs.cible(tid))
    src = tmp_path / 'bloc'
    src.write_bytes(os.urandom(3_000_000))
    dest.put('points/u0/p1/manifest.kpt', str(src), '', '', None)
    assert open(os.path.join(dest.racine, 'points/u0/p1/manifest.kpt'), 'rb').read() == src.read_bytes()
    assert sum(attentes) > 2.0

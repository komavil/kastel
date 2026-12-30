# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité de la partie 2 du module Reprise (copie hors site, réplique PCA, changement d'adresse ;
2026-12-28, rapport docs/securite/0.6.2-profondeur-2.md) : un test par correction. Aucun vCenter, aucune destination
réelle : objets et transports simulés."""
import gzip
import json
import os
import subprocess
from types import SimpleNamespace as NS

import pytest

from compte import AUDIT, navigateur, simuler
from kastel import auth, config, db, horssite as hs, hotadd, pca, reip, vsphere

THUMB = ':'.join(['AA'] * 32)


@pytest.fixture()
def base(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(config, 'TRAVAIL', str(tmp_path / 'travail'))
    monkeypatch.setattr(config, 'ETC', str(tmp_path / 'etc'))
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot', 'nfs', '192.0.2.40', "
         "'/srv/depot', 1)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', ?, 1)",
         (THUMB,))
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, seen) VALUES('u0','v1','vm-1','sql-01','esx',"
         "'group-v1',1)")
    yield db


def _s3(**kw):
    return {'kind': 's3', 'name': 'objet', 'endpoint': 'https://s3.example.test', 'bucket': 'kastel-pra',
            'access_key': 'AKEXAMPLE01', 'secret_key': 'exemple-de-cle-secrete', **kw}


def _sftp(**kw):
    return {'kind': 'sftp', 'name': 'sftp', 'host': 'sftp.example.test', 'username': 'kastel', 'auth': 'password',
            'password': 'exemple-mot-de-passe', 'host_key': 'ssh-ed25519 ' + 'A' * 68, **kw}


# ============================================================================================== H1 / S-3
def test_h1_https_epingle_avant_tout_envoi(monkeypatch):
    """Certificat différent de l'empreinte : connexion fermée sans rien envoyer (cookie, identifiants)."""
    envoye = []

    class Conn:
        def __init__(self, *a, **k):
            self.sock = NS(getpeercert=lambda binary_form=False: b'certificat-de-l-attaquant')

        def connect(self):
            pass

        def request(self, *a, **k):
            envoye.append(a)

        def close(self):
            pass
    monkeypatch.setattr(vsphere.http.client, 'HTTPSConnection', Conn)
    with pytest.raises(vsphere.VsphereError, match='épinglée'):
        vsphere.https_epingle('https://vc.example.test/sdk', THUMB, 'POST', body=b'<x/>',
                              headers={'Cookie': 'vmware_soap_session=secret'})
    assert envoye == []
    with pytest.raises(vsphere.VsphereError, match='aucune empreinte'):
        vsphere.https_epingle('https://vc.example.test/api/session', '', 'POST')
    with pytest.raises(vsphere.VsphereError, match='refusée'):
        vsphere.https_epingle('http://vc.example.test/sdk', THUMB)


def test_h1_smartconnect_epingle_sur_la_connexion(base, monkeypatch):
    vu = {}
    monkeypatch.setattr(vsphere.db, 'read_secret', lambda k: 'mdp')
    monkeypatch.setattr(vsphere, 'check_pinned', lambda h, e: None)
    monkeypatch.setattr(vsphere, 'SmartConnect', lambda **kw: vu.update(kw) or NS(content=None))
    vsphere.Conn({'id': 'v1', 'host': '192.0.2.10', 'username': 'svc', 'thumbprint': THUMB})
    assert vu['thumbprint'] == 'aa' * 32


def test_h1_transfert_invite_epingle_par_le_certificat_de_l_hote(monkeypatch):
    with pytest.raises(vsphere.VsphereError, match='absent'):
        vsphere.empreinte_hote(NS(name='esx-01', config=NS(certificate=None)))


# ============================================================================================== M1
def test_m1_nom_de_connexion_networkmanager_jamais_execute(tmp_path):
    """Fichier « x$(touch PREUVE).nmconnection » et « Wired connection 1.nmconnection » : adresse remplacée dans les
    deux, aucune commande exécutée (pas d'eval, liste lue ligne à ligne, sed -f)."""
    r = tmp_path / 'racine'
    nm = r / 'etc/NetworkManager/system-connections'
    nm.mkdir(parents=True)
    preuve = tmp_path / 'PREUVE'
    piege = nm / 'x$(touch PREUVE).nmconnection'
    espace = nm / 'Wired connection 1.nmconnection'
    for f in (piege, espace):
        f.write_text('[ipv4]\naddress1=10.1.20.15/24,10.1.20.254\n')
    ch = [{'mac': '00:50:56:aa:bb:cc', 'old': {'ip': '10.1.20.15', 'prefix': 24},
           'new': {'ip': '10.2.20.15', 'prefix': 24, 'gateway': '10.2.20.254', 'dns': []}}]
    sc = reip.script_linux(ch, '20261228T120000-abcdef')
    p = subprocess.run(['sh', '-c', sc], cwd=str(tmp_path), env={**os.environ, 'KASTEL_REIP_RACINE': str(r),
                                             'KASTEL_REIP_PASSERELLE': '10.1.20.254'},
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert not preuve.exists()
    for f in (piege, espace):
        assert f.read_text() == '[ipv4]\naddress1=10.2.20.15/24,10.2.20.254\n'
    assert 'eval' not in sc
    with pytest.raises(reip.ReipError):
        reip._sed_ip("1.2.3.4'; id", '5.6.7.8')


# ============================================================================================== M2 / O3
def test_m2_changer_le_serveur_efface_ou_exige_le_secret(base):
    tid = hs.creer(_sftp(), 'admin')
    with pytest.raises(hs.HorsSiteError, match='ressaisir'):
        hs.modifier(tid, {**_sftp(), 'password': None, 'host': 'attaquant.example.test'}, 'admin')
    assert db.read_secret(f'horssite-{tid}-password') == 'exemple-mot-de-passe'
    hs.modifier(tid, {**_sftp(), 'host': 'nouveau.example.test', 'password': 'nouveau-mdp'}, 'admin')
    assert db.read_secret(f'horssite-{tid}-password') == 'nouveau-mdp'
    sid = hs.creer(_s3(name='s3b'), 'admin')
    with pytest.raises(hs.HorsSiteError, match='ressaisir'):
        hs.modifier(sid, {**_s3(name='s3b'), 'secret_key': None, 'endpoint': 'https://autre.example.test'}, 'admin')


def test_o3_prefixe_non_modifiable_quand_des_copies_existent(base):
    tid = hs.creer(_s3(prefix='pra'), 'admin')
    hs.init()
    db.x("INSERT INTO offsite_object(target_id, rel, size, sha256, uploaded) VALUES(?, 'r1/kastel-repo.json', 1, "
         "'x', 1)", (tid,))
    with pytest.raises(hs.HorsSiteError, match='préfixe'):
        hs.modifier(tid, _s3(prefix='autre'), 'admin')


# ============================================================================================== M3
def test_m3_destination_avec_copies_non_supprimable(base):
    tid = hs.creer(_s3(), 'admin')
    hs.init()
    db.x("INSERT INTO offsite_copy(id, target_id, point_id, vm_uuid, vm_name, repository_id, state, started) "
         "VALUES('c1', ?, 'p1', 'u0', 'sql-01', 'r1', 'copiée', 1)", (tid,))
    with pytest.raises(hs.HorsSiteError, match='copies existent'):
        hs.supprimer(tid, 'admin')
    assert hs.cible(tid)


# ============================================================================================== O1
def test_o1_essai_rate_ne_retire_pas_l_immuabilite(base, monkeypatch):
    tid = hs.creer(_s3(), 'admin')
    db.x('UPDATE offsite_target SET probe=? WHERE id=?', (json.dumps({'ok': True, 'object_lock': True}), tid))

    class Panne:
        def essai(self):
            raise hs.HorsSiteError('S3 HEAD : 503 SlowDown')

        def close(self):
            pass
    monkeypatch.setattr(hs, 'ouvrir', lambda t: Panne())
    r = hs.essayer(tid, 'operateur')
    assert not r['ok'] and r['object_lock'] is True and hs.immuable(hs.cible(tid))
    # verrou posé dès que le mode est choisi, même sans essai réussi
    sid = hs.creer(_s3(name='neuve'), 'admin')
    assert hs.verrou_demande(hs.cible(sid)) and not hs.immuable(hs.cible(sid))

    class Desactive:
        def essai(self):
            return {'reachable': True, 'object_lock': False}

        def close(self):
            pass
    monkeypatch.setattr(hs, 'ouvrir', lambda t: Desactive())
    hs.essayer(tid, 'operateur')
    assert db.one("SELECT 1 FROM alert WHERE kind='horssite' AND message LIKE '%Object Lock%'")


# ============================================================================================== O2
def test_o2_catalogue_dans_la_base_et_rapatriement_sans_catalogue_refuse(base, monkeypatch):
    tid = hs.creer(_s3(), 'admin')
    hs.init()
    db.x("INSERT INTO offsite_copy(id, target_id, point_id, vm_uuid, vm_name, repository_id, state, started) "
         "VALUES('c1', ?, 'p1', 'u0', 'sql-01', 'r1', 'copiée', 1)", (tid,))
    hs.ecrire_catalogue(tid, 'c1', ['r1/kastel-repo.json', 'r1/points/u0/p1/manifest.kpt'])
    brut = db.one("SELECT catalogue FROM offsite_copy WHERE id='c1'")['catalogue']
    assert json.loads(gzip.decompress(brut))[1].endswith('manifest.kpt')       # dans la base, donc dans le .kbak
    assert not os.path.exists(os.path.join(config.VAR, 'horssite', tid))
    db.x("UPDATE offsite_copy SET catalogue=NULL WHERE id='c1'")
    from kastel import repos
    monkeypatch.setattr(repos, 'mount', lambda r: None)

    class Ctx:
        params = {'copy_id': 'c1', 'repository_id': 'r1'}
        session = {'actor': 'admin'}
    with pytest.raises(hs.HorsSiteError, match='catalogue'):
        hs.run_rapatrier(Ctx())


# ============================================================================================== O8
def test_o8_alteration_garde_la_version_d_origine(base):
    tid = hs.creer(_s3(), 'admin')
    hs.init()
    db.x("INSERT INTO offsite_object(target_id, rel, size, sha256, version, uploaded, lock_until) "
         "VALUES(?, 'r1/x', 1, 'a', 'v-origine', 1, 9999999999)", (tid,))
    db.x("UPDATE offsite_object SET altered=1 WHERE target_id=?", (tid,))
    # renvoi : même requête que copier_point
    db.x('INSERT INTO offsite_object(target_id, rel, size, sha256, version, uploaded, lock_until) '
         'VALUES(?,?,?,?,?,?,?) ON CONFLICT(target_id, rel) DO UPDATE SET size=excluded.size, '
         'sha256=excluded.sha256, version=excluded.version, uploaded=excluded.uploaded, '
         'lock_until=MAX(COALESCE(offsite_object.lock_until, 0), COALESCE(excluded.lock_until, 0)), '
         'altered=0, previous=CASE WHEN offsite_object.version IS NOT NULL AND offsite_object.version IS NOT '
         "excluded.version THEN json_insert(COALESCE(offsite_object.previous, '[]'), '$[#]', "
         'offsite_object.version) ELSE offsite_object.previous END', (tid, 'r1/x', 1, 'a', 'v-neuve', 2, 5))
    o = db.one('SELECT * FROM offsite_object WHERE target_id=?', (tid,))
    assert o['version'] == 'v-neuve' and json.loads(o['previous']) == ['v-origine']
    assert o['lock_until'] == 9999999999 and o['altered'] == 0          # verrou jamais raccourci
    src = open(hs.__file__).read()
    assert "UPDATE offsite_object SET altered=1" in src and 'DELETE FROM offsite_object WHERE target_id=? AND ' \
        "rel=?', (t['id'], e['rel'])" not in src


# ============================================================================================== B1
def test_b1_tiret_en_tete_refuse():
    assert not hs.UTILISATEUR.fullmatch('-oProxyCommand=x')
    assert not pca.HOTE.fullmatch('-oProxyCommand=x')
    assert pca.HOTE.fullmatch('10.2.0.5') and hs.UTILISATEUR.fullmatch('kastel')


# ============================================================================================== B3 / B4
def test_b3_points_refuses_dans_prefixe_et_chemin_sftp():
    assert not hs.PREFIXE.fullmatch('a/../b') and not hs.PREFIXE.fullmatch('..') and not hs.PREFIXE.fullmatch('./a')
    assert hs.PREFIXE.fullmatch('pra/site-b') and hs.PREFIXE.fullmatch('a.b')
    assert hs.chemin_distant_sur('r1/chunks/aa/bb/' + 'a' * 64)
    assert hs.chemin_distant_sur('kastel-essai-0a1b2c3d')
    for bad in ('../etc/passwd', 'r1/../../x', 'r1/points/u0/p1/../../manifest.kpt', 'quelconque.txt', 'r1/a"b'):
        assert not hs.chemin_distant_sur(bad), bad


def test_b4_lien_symbolique_du_depot_distant_refuse(base, tmp_path):
    racine = tmp_path / 'distant' / 'kastel-copie'
    (racine / 'r1').mkdir(parents=True)
    dehors = tmp_path / 'dehors'
    dehors.mkdir()
    os.symlink(dehors, racine / 'r1' / 'chunks')
    d = hs.Depot.__new__(hs.Depot)
    d.racine = str(racine)
    with pytest.raises(hs.HorsSiteError, match='lien symbolique'):
        d._abs('r1/chunks/aa/bb/' + 'a' * 64)
    with pytest.raises(hs.HorsSiteError):
        d._abs('../../etc/passwd')


# ============================================================================================== B5 / O7
def test_b5_s3_en_flux_et_lecture_bornee(base, tmp_path):
    httpx = pytest.importorskip('httpx')

    def rep(req):
        if req.method == 'PUT':
            assert req.headers['content-length'] == str(3 << 20)
            return httpx.Response(200, headers={'x-amz-version-id': 'v1'})
        return httpx.Response(200, content=b'x' * (5 << 20))
    tid = hs.creer(_s3(), 'admin')
    s3 = hs.S3(hs.cible(tid), client=httpx.Client(transport=httpx.MockTransport(rep)))
    f = tmp_path / 'bloc'
    f.write_bytes(os.urandom(3 << 20))
    sha, md5, _n = hs.empreintes(str(f))
    assert s3.put('r1/chunks/aa', str(f), sha, md5, None) == 'v1'
    with pytest.raises(hs.HorsSiteError, match='plus grosse'):
        s3.get('r1/chunks/aa', str(tmp_path / 'lu'), limite=1 << 20)


# ============================================================================================== B6 / O6 / S-1 (API)
@pytest.fixture()
def api(base, monkeypatch):

    qui = {'role': 'reader', 'source': 'local'}
    reauth = []
    simuler(monkeypatch, qui)

    def ra(u, t, jetons=True):
        reauth.append(jetons)
        if u.source == 'token' and not jetons:
            from fastapi import HTTPException
            raise HTTPException(401, 'session interactive requise')
    monkeypatch.setattr(auth, 'require_reauth', ra)
    c = navigateur()
    c.qui, c.reauth = qui, reauth
    return c


def test_b6_parametres_des_destinations_et_du_mandataire_reserves_a_l_operateur(api):
    assert api.get('/api/v1/reprise/offsite/targets').status_code == 403
    assert api.get('/api/v1/reprise/pca-proxy').status_code == 403
    api.qui['role'] = 'operator'
    assert api.get('/api/v1/reprise/offsite/targets').status_code == 200


def test_o6_jetons_d_api_refuses_pour_les_operations_critiques(api, monkeypatch):
    api.qui.update(role='admin', source='token')
    tid = hs.creer(_s3(), 'admin')
    assert api.put(f'/api/v1/reprise/offsite/targets/{tid}', json=_s3()).status_code == 401
    assert api.request('DELETE', f'/api/v1/reprise/offsite/targets/{tid}', json={}).status_code == 401
    assert api.post('/api/v1/reprise/offsite/copies/c1/repatriate', json={'repository_id': 'r1'}).status_code == 401
    pca.demander('u0', {'host': 'esx-b', 'datastore': 'ds-b'}, 'local', 'admin')
    db.x("UPDATE pca_replica SET state='synchro' WHERE vm_uuid='u0'")
    assert api.post('/api/v1/reprise/pca/u0/cutover', json={'confirm': 'sql-01'}).status_code == 401
    assert api.put('/api/v1/reprise/pca-proxy', json={'vm_moid': 'vm-9', 'host': '10.2.0.5',
                                                      'host_key': 'ssh-ed25519 ' + 'A' * 68}).status_code == 401
    assert api.reauth and all(j is False for j in api.reauth)


def test_s1_mandataire_lie_a_sa_vm_et_fige_pendant_le_service(base, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', False)
    cle = 'ssh-ed25519 ' + 'A' * 68
    monkeypatch.setattr(pca, 'adresses_vm', lambda moid, vc=None: {'10.2.0.5'})
    with pytest.raises(pca.PcaError, match="n'est pas une adresse"):
        pca.poser_mandataire({'vm_moid': 'vm-9', 'host': '198.51.100.66', 'host_key': cle}, 'admin')
    m = pca.poser_mandataire({'vm_moid': 'vm-9', 'host': '10.2.0.5', 'host_key': cle}, 'admin')
    assert m['host'] == '10.2.0.5'
    a = db.one(f"SELECT details FROM {AUDIT} WHERE action='pca.mandataire' ORDER BY id DESC LIMIT 1")
    assert 'host_key' in a['details']
    monkeypatch.setattr(config, 'SIMULATION', True)
    pca.demander('u0', {'host': 'esx-b', 'datastore': 'ds-b'}, 'mandataire', 'admin')
    db.x("UPDATE pca_replica SET state='synchro' WHERE vm_uuid='u0'")
    with pytest.raises(pca.PcaError, match='en service'):
        pca.poser_mandataire({'vm_moid': 'vm-9', 'host': '10.2.0.6', 'host_key': cle}, 'admin')


# ============================================================================================== S-2
class SansVerrou(pca.Plateforme):
    def __init__(self):
        self.on = {'source': True, 'replique': False}
        self.arrets = []

    def allumee(self, c): return self.on[c]

    def eteindre(self, c, log):
        self.arrets.append(c)
        self.on[c] = False

    def bloquer(self, c, m): return False


class Ctx:
    session = {'actor': 'admin'}

    def __init__(self):
        self.logs = []

    def log(self, m): self.logs.append(m)


def test_s2_basculement_refuse_sans_verrou_et_rien_n_est_arrete(base):
    plat = SansVerrou()
    r = {'state': 'synchro', 'vm_name': 'sql-01', 'disks': [], 'target': {}}
    with pytest.raises(pca.PcaError, match='Global.Disable'):
        pca.executer(Ctx(), r, plat, 'cutover')
    assert plat.arrets == [] and plat.on['source']                   # refus avant tout arrêt de la production
    r2 = {'state': 'basculee', 'vm_name': 'sql-01', 'disks': [], 'target': {}}
    plat.on = {'source': False, 'replique': True}
    with pytest.raises(pca.PcaError, match='Global.Disable'):
        pca.executer(Ctx(), r2, plat, 'rollback')
    assert plat.arrets == []
    pca.demander('u0', {'host': 'esx-b', 'datastore': 'ds-b'}, 'local', 'admin')
    db.x("UPDATE pca_replica SET state='synchro' WHERE vm_uuid='u0'")
    with pytest.raises(pca.PcaError, match='dérogation'):
        pca.lancer('u0', 'sync', 'admin', sans_verrou=True)       # dérogation : basculement / retour seulement


def test_s2_derogation_explicite_alerte(base):
    plat = SansVerrou()
    plat.on = {'source': False, 'replique': True}
    r = {'state': 'basculee', 'vm_name': 'sql-01', 'disks': [], 'target': {}}
    out = pca._verrou_ou_refus(Ctx(), r, plat, 'replique', 'x', True)
    assert out == 0 and db.one("SELECT 1 FROM alert WHERE kind='pca' AND message LIKE '%sans verrou%'")


# ============================================================================================== S-4 / M4 / S-6
def test_s4_disque_de_replique_rattache_en_independant(monkeypatch):
    from pyVmomi import vim
    vus = []
    ds = vim.Datastore('datastore-1')
    ctrl = vim.vm.device.ParaVirtualSCSIController(key=1000, busNumber=1)

    class App:
        runtime = NS(host=NS(name='esx', datastore=[ds]))

        def __init__(self):
            self.config = NS(hardware=NS(device=[ctrl]))

        def ReconfigVM_Task(self, spec):
            d = spec.deviceChange[0].device
            vus.append(d.backing.diskMode)
            self.config.hardware.device.append(d)
    monkeypatch.setattr(hotadd, '_controller', lambda c, a: ctrl)
    conn = NS(wait=lambda t, m: None)
    hotadd._ajouter(conn, App(), {'datastore': ds, 'file': '[ds-b] r/r.vmdk', 'label': 'Disque 1'}, True)
    hotadd._ajouter(conn, App(), {'datastore': ds, 'file': '[ds-b] r/r.vmdk', 'label': 'Disque 1'}, False)
    assert vus == ['independent_persistent', 'independent_nonpersistent']


def test_m4_etiquettes_illisibles_ou_d_appliance_refusees(monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', False)

    def illisible(dev):
        raise hotadd.bacasable.BacASableError('panne')
    monkeypatch.setattr(hotadd.bacasable, 'etiquettes', illisible)
    with pytest.raises(hotadd.HotAddError, match='écriture refusée'):
        hotadd._etiquettes('/dev/sdz')
    monkeypatch.setattr(hotadd.bacasable, 'etiquettes', lambda dev: {'KSTORE-DATA'})
    e = hotadd._etiquettes('/dev/sdz')
    assert hotadd.etiquette_interdite(e) and not hotadd.etiquette_interdite({'data', 'ROOT'})


# ============================================================================================== S-5
def test_s5_restes_d_une_passe_interrompue_nettoyes(base, monkeypatch):
    from pyVmomi import vim
    cle = 'ssh-ed25519 ' + 'A' * 68
    pca.poser_mandataire({'vm_moid': 'vm-9', 'host': '10.2.0.5', 'host_key': cle}, 'admin')
    pca.demander('u0', {'host': 'esx-b', 'datastore': 'ds-b'}, 'mandataire', 'admin')
    db.x("UPDATE pca_replica SET state='synchro', replica_moid='vm-7' WHERE vm_uuid='u0'")
    disque = vim.vm.device.VirtualDisk(key=2001, deviceInfo=vim.Description(label='Disque 1', summary=''),
                                       backing=vim.vm.device.VirtualDisk.FlatVer2BackingInfo(fileName='[ds-b] r/r.vmdk'))
    rep = NS(config=NS(hardware=NS(device=[disque])))
    prox = NS(_moId='vm-9', config=NS(hardware=NS(device=[disque])))
    snap = NS(name=pca.NOM_CLICHE, snapshot='snap-1', childSnapshotList=[])
    src = NS(name='sql-01', snapshot=NS(rootSnapshotList=[snap]))
    detaches, supprimes = [], []
    monkeypatch.setattr(hotadd, 'detach', lambda c, vm, info, log: detaches.append((vm._moId, info['key'])))
    conn = NS(vc={'id': 'v1'}, by_moid=lambda t, m: {'vm-7': rep, 'vm-9': prox}[m], vm_by_uuid=lambda u: src,
              remove_snapshot=supprimes.append)
    out = pca.nettoyer_restes(conn, log=lambda m: None)
    assert detaches == [('vm-9', 2001)] and supprimes == ['snap-1'] and out == {'disks': 1, 'snapshots': 1}


# ============================================================================================== S-8
def test_s8_dossier_windows_protege_et_enregistrement_controle():
    ch = [{'mac': '00:50:56:aa:bb:cc', 'old': {'ip': '10.1.20.15', 'prefix': 24},
           'new': {'ip': '10.2.20.15', 'prefix': 24, 'gateway': '10.2.20.254', 'dns': ['10.2.0.10']}}]
    s = reip.script_windows(ch, '20261228T120000-abcdef')
    assert "/inheritance:r" in s and "*S-1-5-18:(OI)(CI)F" in s and "/setowner '*S-1-5-32-544'" in s
    r = reip.script_windows_retour('20261228T120000-abcdef')
    assert 'propriétaire inattendu' in r and 'Test-Ip4' in r and 'écriture permise' in r


# ============================================================================================== S-9 / O9
def test_s9_drs_fige_pendant_le_test_et_retabli():
    appels = []

    class P(pca.Plateforme):
        on = {'source': True, 'replique': False}

        def allumee(self, c): return self.on[c]
        def cliche(self, c, n): return 'snap-t'
        def reseau_test(self, c, r): return [{'key': 4000, 'network': 'prod'}]
        def drs_figer(self, c):
            appels.append('figer')
            return {'cluster': 'domain-c1'}
        def drs_retablir(self, c, s): appels.append(('retablir', s))
        def autoriser(self, c): return True
        def cartes(self, c, x): pass

        def allumer(self, c): self.on[c] = True

        def eteindre(self, c, log): self.on[c] = False
        def revenir_cliche(self, c, s): pass
        def supprimer_cliche(self, c, s): pass
        def reseau_retablir(self, c, s): pass
        def bloquer(self, c, m): return True
    p = P()
    r = {'state': 'synchro', 'vm_name': 'sql-01', 'disks': [], 'target': {'test_network': 'isole'}, 'test': {}}
    pca.executer(Ctx(), r, p, 'test')
    assert r['test']['drs'] == {'cluster': 'domain-c1'}
    r['state'] = 'test'
    pca.executer(Ctx(), r, p, 'test-cancel')
    assert appels[0] == 'figer' and appels[1][0] == 'retablir'


def test_o9_segment_nsx_refuse_sauf_declaration(monkeypatch):
    plat = pca.PlateformeVsphere.__new__(pca.PlateformeVsphere)
    plat.vs = vsphere
    plat.r = {'target': {}}
    pg = NS(config=NS(backingType='nsx'))
    plat.c = plat.cb = NS(find_network=lambda h, n: pg)              # même vCenter des deux côtés
    plat.vm = lambda c: NS(runtime=NS(host=NS(config=NS(network=NS(portgroup=[], vswitch=[])))))
    with pytest.raises(pca.PcaError, match='NSX'):
        plat.reseau_test('replique', 'seg-test')
    plat.c = plat.cb = NS(find_network=lambda h, n: NS())  # groupe standard au vSwitch introuvable
    with pytest.raises(pca.PcaError, match='introuvable'):
        plat.reseau_test('replique', 'pg-test')


# ============================================================================================== O5
def test_o5_adresse_confirmee_par_vcenter_pas_par_l_invite():
    ch = [{'mac': '00:50:56:AA:BB:CC', 'new': {'ip': '10.2.20.15'}}]
    assert reip.adresses_absentes(ch, [{'mac': '00:50:56:aa:bb:cc', 'ip': '10.1.20.15'}]) == ['10.2.20.15']
    assert reip.adresses_absentes(ch, [{'mac': '00:50:56:aa:bb:cc', 'ip': '10.2.20.15'}]) == []


# ============================================================================================== O4 (copie figée)
def test_o4_flux_du_mandataire_borne_aux_zones_demandees():
    import io
    import struct

    from repli import flux
    b = io.BytesIO(flux.MAGIC + flux.REC.pack(1, 0, 512) + bytes(512) + flux.REC.pack(0, 0, 0) + struct.pack('>Q', 512))
    with pytest.raises(flux.FluxError, match='non demandée'):
        flux.decode(b, lambda o, d: None, lambda o, n: None, 1 << 30, attendues=[[1 << 20, 4096]])
    assert "attendues=[*ext, *(zeros or [])]" in open(pca.__file__).read()

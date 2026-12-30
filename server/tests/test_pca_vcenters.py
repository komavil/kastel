# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réplique PCA vers un second vCenter (pca.py) : sites de reprise (validation, correspondances réseaux, datastores,
dossiers et pools, refus d'un réseau sans correspondance), demande de réplique (mode mandataire obligatoire,
mandataire par vCenter), aiguillage de chaque opération vers la connexion du vCenter de son côté (instantanés,
démarrage, verrou SOAP avec le cookie et l'empreinte du bon vCenter, rattachement des disques), amorçage dans le
vCenter du site B avec la correspondance résolue, changement d'adresse et retour visant le bon vCenter.
Aucun vCenter réel : connexions simulées."""
import json
from types import SimpleNamespace

import pytest

from kastel import pca

TA, TB = ':'.join(['AA'] * 32), ':'.join(['BB'] * 32)


@pytest.fixture()
def base(fresh_db):
    db = fresh_db
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('va', 'vc-a.example.test', 'svc', ?, 1)",
         (TA,))
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('vb', 'vc-b.example.test', 'svc', ?, 2)",
         (TB,))
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, pool, seen) VALUES('u1', 'va', 'vm-10', 'erp-01', "
         "'esx-a-01', 'group-v5', 'resgroup-7', 1)")
    db.x("INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES('va', 'group-v5', 'Prod/ERP', 'vm', 1)")
    db.x("INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES('vb', 'group-v90', 'Reprise/ERP', 'vm', 1)")
    db.x("INSERT INTO vm_pool(vcenter_id, moid, path, kind, seen) VALUES('va', 'resgroup-7', 'Cluster-A/Prod', "
         "'pool', 1)")
    db.x("INSERT INTO vm_pool(vcenter_id, moid, path, kind, seen) VALUES('vb', 'resgroup-70', 'Cluster-B/Reprise', "
         "'pool', 1)")
    man = {'vm': {'name': 'erp-01', 'datastore': 'ds-a-ssd', 'folder': 'group-v5', 'disks': [],
                  'nics': [{'label': 'Network adapter 1', 'network': 'vlan-erp'},
                           {'label': 'Network adapter 2', 'network': 'vlan-sauvegarde'}]}}
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
         "VALUES('p1', 'u1', 'erp-01', 'r1', 100, 'full', 'crash', ?)", (json.dumps(man),))
    yield db


def _site(**kw):
    return {'name': 'Site B', 'source_vcenter_id': 'va', 'target_vcenter_id': 'vb', 'host': 'esx-b-01',
            'datastore': 'ds-b-defaut', 'network': 'vlan-b-defaut', 'test_network': 'isole-b',
            'maps': {'networks': {'vlan-erp': 'vlan-b-erp'}, 'datastores': {'ds-a-ssd': 'ds-b-ssd'},
                     'folders': {'Prod/ERP': 'Reprise/ERP'}, 'pools': {'Cluster-A/Prod': 'Cluster-B/Reprise'}},
            **kw}


def _mandataire_b(db):
    db.set_setting('pca_mandataires', {'vb': {'vm_moid': 'vm-900', 'host': 'proxy-b.example.test', 'port': 22,
                                              'username': 'repli', 'host_key': 'ssh-ed25519 ' + 'A' * 68,
                                              'agent_path': pca.AGENT_DEFAUT, 'vcenter_id': 'vb'}})


# ============================================================================================== sites de reprise
def test_validation_du_site(base):
    for bad, msg in (({'name': ''}, 'nom'), ({'target_vcenter_id': 'vz'}, 'site B inconnu'),
                     ({'source_vcenter_id': None}, 'source inconnu'), ({'host': ''}, 'hôte du site B requis'),
                     ({'datastore': 'ds;rm'}, 'datastore'), ({'folder': '../x'}, 'dossier'),
                     ({'maps': {'reseaux': {}}}, 'correspondances'),
                     ({'maps': {'networks': {f'n{i}': 'x' for i in range(201)}}}, '200'),
                     ({'maps': {'networks': {'vlan-erp': '<script>'}}}, 'networks'),
                     ({'suffix': 'x' * 21}, 'suffixe')):
        with pytest.raises(pca.PcaError, match=msg):
            pca.valider_site(_site(**bad))
    s = pca.poser_site(_site(), 'admin')
    assert s['id'].startswith('ps') and pca.site(s['id'])['maps']['networks'] == {'vlan-erp': 'vlan-b-erp'}
    with pytest.raises(pca.PcaError, match='existe'):
        pca.poser_site(_site(), 'admin')
    assert [x['name'] for x in pca.sites()] == ['Site B']


def test_resolution_des_correspondances(base):
    s = pca.poser_site(_site(), 'admin')
    info = pca.infos_vm('u1')
    assert info == {'vcenter_id': 'va', 'datastore': 'ds-a-ssd', 'folder': 'Prod/ERP', 'pool': 'Cluster-A/Prod',
                    'networks': ['vlan-erp', 'vlan-sauvegarde']}
    c = pca.resoudre_cible(s, info)
    assert c['vcenter_id'] == 'vb' and c['host'] == 'esx-b-01' and c['datastore'] == 'ds-b-ssd'
    # réseau sans correspondance : réseau par défaut du site B
    assert c['network_map'] == {'vlan-erp': 'vlan-b-erp', 'vlan-sauvegarde': 'vlan-b-defaut'}
    assert (c['folder_moid'], c['pool_moid']) == ('group-v90', 'resgroup-70')        # inventaire du vCenter B
    assert c['test_network'] == 'isole-b' and c['site_id'] == s['id']
    # sans réseau par défaut : refus nommé (la réplique ne démarrerait pas sur le bon réseau)
    sans = pca.poser_site(_site(name='Site C', network=None), 'admin')
    with pytest.raises(pca.PcaError, match='vlan-sauvegarde.*sans correspondance'):
        pca.resoudre_cible(sans, info)
    # dossier ou pool cible absent de l'inventaire du site B
    with pytest.raises(pca.PcaError, match='dossier « Reprise/ERP » introuvable'):
        pca.resoudre_cible(s, info, inventaire=lambda k, vc, p: None)
    # valeurs par défaut quand la VM n'a pas de correspondance
    c2 = pca.resoudre_cible(s, {'vcenter_id': 'va', 'datastore': 'ds-autre', 'networks': []},
                            inventaire=lambda k, vc, p: 'x')
    assert c2['datastore'] == 'ds-b-defaut' and 'folder' not in c2 and c2['network_map'] == {}
    with pytest.raises(pca.PcaError, match='autre vCenter'):
        pca.resoudre_cible(s, {'vcenter_id': 'vb', 'networks': []})


def test_demande_vers_un_second_vcenter(base):
    s = pca.poser_site(_site(), 'admin')
    with pytest.raises(pca.PcaError, match='mode mandataire requis'):
        pca.demander('u1', {'site_id': s['id']}, 'local', 'admin')
    with pytest.raises(pca.PcaError, match='pour le vCenter du site B'):
        pca.demander('u1', {'site_id': s['id']}, 'mandataire', 'admin')
    # le mandataire historique (sans vCenter) ne sert jamais pour un autre vCenter
    base.set_setting('pca_mandataire', {'vm_moid': 'vm-5', 'host': 'proxy-a.example.test', 'port': 22,
                                        'username': 'root', 'host_key': 'ssh-ed25519 ' + 'A' * 68,
                                        'agent_path': pca.AGENT_DEFAUT})
    with pytest.raises(pca.PcaError, match='pour le vCenter du site B'):
        pca.demander('u1', {'site_id': s['id']}, 'mandataire', 'admin')
    _mandataire_b(base)
    r = pca.demander('u1', {'site_id': s['id']}, 'mandataire', 'admin')
    assert r['target']['vcenter_id'] == 'vb' and r['target']['datastore'] == 'ds-b-ssd'
    pub = pca.public(r)
    assert pub['cross_vcenter'] and pub['vcenter_id'] == 'vb' and pub['site_id'] == s['id']
    assert pca.mandataire('vb', meme_vcenter=False)['host'] == 'proxy-b.example.test'
    # deux vCenters : le mandataire historique (sans vCenter) n'est plus pris, son moid serait ambigu
    assert pca.mandataire('va') is None
    with pytest.raises(pca.PcaError, match='choisir son vCenter'):
        pca.poser_mandataire({'vm_moid': 'vm-5', 'host': 'proxy-a.example.test', 'host_key': 'ssh-ed25519 ' + 'A' * 68},
                             'admin')
    # site utilisé : vCenter non modifiables, site non retirable
    with pytest.raises(pca.PcaError, match='vCenter non modifiables'):
        pca.poser_site(_site(target_vcenter_id='va'), 'admin', s['id'])
    with pytest.raises(pca.PcaError, match='utilisé par des répliques'):
        pca.retirer_site(s['id'], 'admin')
    pca.retirer('u1', 'admin')
    pca.retirer_site(s['id'], 'admin')
    assert pca.sites() == []


def test_mandataire_par_vcenter(base, monkeypatch):
    monkeypatch.setattr(pca, 'verifier_adresse_mandataire', lambda moid, host, vc=None: None)
    with pytest.raises(pca.PcaError, match='vCenter inconnu'):
        pca.poser_mandataire({'vm_moid': 'vm-900', 'host': 'proxy-b.example.test', 'vcenter_id': 'vz',
                              'host_key': 'ssh-ed25519 ' + 'A' * 68}, 'admin')
    pca.poser_mandataire({'vm_moid': 'vm-900', 'host': 'proxy-b.example.test', 'vcenter_id': 'vb',
                          'host_key': 'ssh-ed25519 ' + 'A' * 68}, 'admin')
    assert pca.mandataire('vb', meme_vcenter=False)['vm_moid'] == 'vm-900'
    assert pca.mandataire('va') is None                    # rien pour le vCenter A
    assert [m['host'] for m in pca.mandataires()] == ['proxy-b.example.test']


# ============================================================================================== connexions simulées
class FauxVm:
    def __init__(self, moid, vc):
        self._moId, self.vc, self.name = moid, vc, f'{moid}@{vc.vc["id"]}'
        self.runtime = SimpleNamespace(powerState='poweredOff', host=None)
        self.disabledMethod = ['PowerOnVM_Task']
        self.snapshot = None

    def PowerOnVM_Task(self):
        self.vc.appels.append(('allumer', self._moId))
        return 'tâche'

    def CreateSnapshot_Task(self, **kw):
        self.vc.appels.append(('cliché', self._moId, kw['name']))
        return SimpleNamespace(_moId='snapshot-1')


class FauxVc:
    def __init__(self, vc):
        self.vc = vc
        self.appels = []
        self.ferme = False
        self.content = SimpleNamespace(authorizationManager=SimpleNamespace(_moId='AuthorizationManager'))
        self.si = SimpleNamespace(_stub=SimpleNamespace(cookie=f'session-{vc["id"]}', versionId='urn:vim25/8.0.3.0'))

    def vm_by_uuid(self, u):
        return FauxVm('vm-10', self)

    def by_moid(self, typ, moid):
        return FauxVm(moid, self)

    def wait(self, task, label, timeout=None):
        return task

    def remove_snapshot(self, snap):
        self.appels.append(('suppression du cliché', snap._moId))

    def close(self):
        self.ferme = True


@pytest.fixture()
def deux_vc(base, monkeypatch):
    from kastel import vsphere
    ouverts = {}

    def ouvrir(vid=None):
        row = base.one('SELECT * FROM vcenter WHERE id=?', (vid,))
        ouverts[vid] = FauxVc(row)
        return ouverts[vid]
    monkeypatch.setattr(vsphere, 'open_vc', ouvrir)
    return ouverts


def _replique_b(db):
    s = pca.poser_site(_site(), 'admin')
    _mandataire_b(db)
    r = pca.demander('u1', {'site_id': s['id']}, 'mandataire', 'admin')
    r['replica_moid'] = 'vm-500'
    return r


def test_chaque_cote_sur_son_vcenter(deux_vc, base, monkeypatch):
    from kastel import hotadd, vsphere
    r = _replique_b(base)
    plat = pca.PlateformeVsphere(r)
    a, b = deux_vc['va'], deux_vc['vb']
    assert plat.conn('source') is a and plat.conn('replique') is b
    plat.allumer('replique')
    snap = plat.cliche('source', pca.NOM_CLICHE)
    plat.supprimer_cliche('source', snap)
    assert ('allumer', 'vm-500') in b.appels and not any(x[0] == 'allumer' for x in a.appels)
    assert ('cliché', 'vm-10', 'kastel-pca') in a.appels and not any(x[0] == 'cliché' for x in b.appels)
    # verrou de démarrage : SOAP envoyé au vCenter de la réplique, avec SON cookie et SON empreinte épinglée
    envois = []

    def https(url, empreinte, meth, body, timeout, headers):
        envois.append((url, empreinte, headers['Cookie']))
        return SimpleNamespace(status_code=200, text='')
    monkeypatch.setattr(vsphere, 'https_epingle', https)
    assert plat.bloquer('replique', 'essai') is True
    plat.bloquer('source', 'essai')
    assert envois[0] == ('https://vc-b.example.test/sdk', TB, 'session-vb')
    assert envois[1] == ('https://vc-a.example.test/sdk', TA, 'session-va')
    # disques : la réplique (vCenter B) va au mandataire déclaré pour B, jamais à l'appliance du vCenter A
    vus = []
    monkeypatch.setattr(hotadd, 'attach_distant', lambda c, vm, d, log, writable: vus.append((c, vm._moId)) or
                        {'path': '/dev/disk/by-id/wwn-0x6000c29a1b2c3d4e5f60718293a4b5c6'})
    c, vm, h = plat._rattacher('replique', {'key': 2000}, True, print)
    assert c is b and vus == [(b, 'vm-900')]
    r2 = dict(r, mode='local')
    plat2 = pca.PlateformeVsphere(r2)
    with pytest.raises(pca.PcaError, match='mode mandataire requis'):
        plat2._rattacher('replique', {'key': 2000}, True, print)
    plat.fermer()
    assert a.ferme and b.ferme


def test_amorcage_dans_le_vcenter_du_site_b(deux_vc, base, monkeypatch):
    from kastel import restore
    from repli import cbt
    r = _replique_b(base)
    r['replica_moid'] = None
    vu = {}

    def restaurer(ctx, p, nom, host, ds, net, **kw):
        vu.update(nom=nom, host=host, ds=ds, net=net, **kw)
        return {'moid': 'vm-501', 'name': nom}
    monkeypatch.setattr(restore, 'restore_vm', restaurer)
    monkeypatch.setattr(cbt, 'disques_snapshot', lambda obj, erreur: [])
    ctx = SimpleNamespace(log=lambda m: None)
    pca.amorcer_vsphere(ctx, r)
    assert vu['vcenter_id'] == 'vb' and vu['ds'] == 'ds-b-ssd' and vu['host'] == 'esx-b-01'
    assert vu['network_map'] == {'vlan-erp': 'vlan-b-erp', 'vlan-sauvegarde': 'vlan-b-defaut'}
    assert (vu['folder_moid'], vu['pool_moid']) == ('group-v90', 'resgroup-70')
    assert vu['power_on'] is False and vu['connect_nics'] is False and vu['nom'] == 'erp-01-pca'
    assert 'vb' in deux_vc and r['replica_moid'] == 'vm-501'


def test_changement_d_adresse_vers_le_bon_vcenter(base, monkeypatch):
    from kastel import reip
    r = _replique_b(base)
    vu = {}
    monkeypatch.setattr(reip, 'apres_reprise', lambda ctx, u, moid, o, f, net, vcenter_id=None:
                        vu.update(apres=(moid, vcenter_id)) or {'state': 'appliqué', 'id': 'j1'})
    monkeypatch.setattr(reip, 'annuler', lambda jid, actor, moid=None, attente_s=0, vcenter_id=None:
                        vu.update(annuler=(moid, vcenter_id)) or {'ok': True})
    ctx = SimpleNamespace(log=lambda m: None, session={'actor': 'admin'})
    pca._reip_apres(ctx, r)
    pca._reip_annuler(ctx, r)
    assert vu['apres'] == ('vm-500', 'vb') and vu['annuler'] == ('vm-10', 'va')


def test_pas_de_test_pendant_un_retour(base):
    """Un test lancé dans l'état « retour » puis annulé ramènerait la réplique en « synchro » sans la confirmation du
    retour par un administrateur : refusé par lancer() et par executer()."""
    r = {'vm_uuid': 'u1', 'state': 'retour', 'disks': [], 'target': {}, 'test': {}}
    with pytest.raises(pca.PcaError, match='retour arrière en cours'):
        pca.executer(None, r, None, 'test')
    assert r['state'] == 'retour'

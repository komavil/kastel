# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reprise de forêt : choix du DC par domaine, ordre racine → parents → enfants, étapes, pool RID, lecture et
contrôle des sorties, garde des VM de test, scripts sans interprétation des paramètres, planification. Données
synthétiques, aucun DC ni vCenter."""
import json
import time
from typing import ClassVar

import pytest

NOW = 2_000_000_000


def _dc(db, uuid, name, domain, fsmo=(), rodc=False, gc=False, root='exemple.lan', tsl=180):
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest, rodc, gc, fsmo, tombstone_days) VALUES(?,?,?,?,?,?,?,?)",
         (uuid, name, domain, 'exemple.lan', int(rodc), int(gc), json.dumps(list(fsmo)), tsl))
    db.set_setting(f'ad-dc-extra:{uuid}', {'forest_root': root, 'parent_domain': '', 'domain_dn': ''})


def _pt(db, pid, uuid, age_j, usable=True):
    c = NOW - int(age_j * 86400)
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) VALUES"
         "(?,?,?,?,?,?,?,?)", (pid, uuid, uuid, 'r', c, 'complet', 'applicative', '{}'))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons, invocation_id) VALUES(?,?,?,?,?,?)",
         (pid, uuid, c, int(usable), '[]', '0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b'))


@pytest.fixture()
def foret(fresh_db):
    from kastel import annuaire_dc, annuaire_foret, db
    annuaire_dc.init()
    annuaire_foret.init()
    _dc(db, 'u1', 'dc01', 'exemple.lan', fsmo=['SchemaMaster', 'DomainNamingMaster'], gc=True)
    _dc(db, 'u2', 'dc02', 'exemple.lan', fsmo=['PDCEmulator', 'RIDMaster', 'InfrastructureMaster'], gc=True)
    _dc(db, 'u3', 'rodc01', 'exemple.lan', rodc=True)
    _dc(db, 'u4', 'dc11', 'paris.exemple.lan', fsmo=['PDCEmulator'], gc=True)
    _dc(db, 'u5', 'dc21', 'nord.paris.exemple.lan', gc=False)
    _pt(db, 'p1', 'u1', 1)
    _pt(db, 'p2', 'u2', 2)
    _pt(db, 'p3', 'u3', 0.5)
    _pt(db, 'p4', 'u4', 1)
    _pt(db, 'p5', 'u5', 1)
    return db


def test_plan_un_dc_par_domaine_racine_d_abord(foret):
    from kastel import annuaire_foret as f
    p = f.plan('exemple.lan', NOW)
    assert p['errors'] == [] and p['multi_domain']
    assert [d['domain'] for d in p['domains']] == ['exemple.lan', 'paris.exemple.lan', 'nord.paris.exemple.lan']
    racine = p['domains'][0]
    assert racine['dc']['name'] == 'dc02' and racine['root']              # PDC préféré, jamais le RODC
    assert racine['others'] == ['dc01', 'rodc01']
    ids = [s['id'] for s in racine['steps']]
    assert ids[:3] == ['demarrage', 'sysvol', 'fsmo'] and 'catalogue' in ids and ids[-1] == 'controle'
    assert ids.index('rid_relever') < ids.index('rid_invalider') < ids.index('krbtgt')
    assert 'catalogue' not in [s['id'] for s in p['domains'][2]['steps']]  # DC sans catalogue global


def test_points_trop_vieux_ou_seulement_des_rodc(foret):
    from kastel import annuaire_foret as f
    foret.x("UPDATE ad_point SET created=? WHERE vm_uuid IN ('u1','u2')", (NOW - 200 * 86400,))
    p = f.plan('exemple.lan', NOW)
    assert any('racine' in e for e in p['errors'])
    d, _pt, r = f.choisir([{'vm_uuid': 'x', 'rodc': True}], {'x': [{'created': NOW}]}, NOW)
    assert d is None and 'RODC' in r
    assert f.plan('autre.lan', NOW)['errors']


def test_foret_a_un_domaine_garde_le_catalogue(fresh_db):
    from kastel import annuaire_dc, db
    from kastel import annuaire_foret as f
    annuaire_dc.init()
    _dc(db, 'u1', 'dc01', 'exemple.lan', fsmo=['PDCEmulator'], gc=True)
    _pt(db, 'p1', 'u1', 1)
    p = f.plan('exemple.lan', NOW)
    assert not p['multi_domain'] and 'catalogue' not in [s['id'] for s in p['domains'][0]['steps']]


def test_pool_rid_releve_de_100000():
    from kastel import annuaire_foret as f
    v = 4611686014132422708                              # exemple de la documentation Microsoft
    r = f.verifier_rid(str(v), str(v + 100000))
    assert r == {'ok': True, 'low_before': 2100, 'low_after': 102100, 'high': 1073741823}
    assert not f.verifier_rid(str(v), str(v + 5))['ok']
    assert not f.verifier_rid('x', '1')['ok']


def test_sorties_controlees_par_kastel():
    from kastel import annuaire_foret as f
    inv = '0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b'
    assert not f.evaluer('demarrage', {'ok': True, 'invocation_id': inv}, {'invocation_id': inv})['ok']
    assert f.evaluer('demarrage', {'ok': True, 'invocation_id': '1' * 8 + inv[8:]}, {'invocation_id': inv})['ok']
    v = 4611686014132422708
    assert not f.evaluer('rid_relever', {'ok': True, 'before': str(v), 'after': str(v + 1)}, {})['ok']
    assert not f.evaluer('controle', {'ok': True, 'new_rid': 3000}, {'test': True, 'rid_low_after': 102100})['ok']
    assert f.evaluer('controle', {'ok': True, 'new_rid': 102105}, {'test': True, 'rid_low_after': 102100})['ok']
    assert not f.evaluer('sysvol', {'ok': False, 'error': 'FRS'}, {})['ok']
    assert f.lire_sortie('x ' + json.dumps({'ok': True, 'a' * 60: 1}) ) == {'ok': True}


def test_scripts_parametres_sans_interpretation():
    from kastel import annuaire_foret as f
    for e in f.ETAPES:
        s = f.script(e, {'others': ["dc'@02", '$(Remove-Item C:\\)'], 'root': True, 'plus': 100000, 'test': True,
                         'fsmo': True, 'ntp': '', 'root_ip': None})
        assert "@'\n{" in s and "\n'@\n" in s and s.count("\n'@") == 1          # un seul ici-document
        assert '$(Remove-Item' not in s.split("@'\n", 1)[0]
        assert s.strip().endswith('}')


class _Backing:
    def __init__(self, nom):
        self.deviceName = nom


def _vm(nom, note, reseaux):
    from pyVmomi import vim

    class Cfg:
        annotation = note

        class hardware:
            device: ClassVar[list] = []
    for r in reseaux:
        d = vim.vm.device.VirtualVmxnet3()
        d.backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(deviceName=r)
        Cfg.hardware.device.append(d)

    class Vm:
        name = nom
        config = Cfg
        network: ClassVar[list] = []
    return Vm


def test_garde_des_vm_de_reprise():
    from kastel import annuaire_foret as f
    ok = _vm('dc02-kastel-test-p2', 'Restaurée par kastel depuis le point p2', ['isole'])
    f._garde(ok, 'test', 'isole')
    with pytest.raises(f.ForetError, match='VM de test'):
        f._garde(_vm('dc02', 'Restaurée par kastel', ['isole']), 'test', 'isole')
    with pytest.raises(f.ForetError, match='restaurée par kastel'):
        f._garde(_vm('dc02-kastel-test-p2', 'DC de production', ['isole']), 'test', 'isole')
    with pytest.raises(f.ForetError, match='hors du réseau isolé'):
        f._garde(_vm('dc02-kastel-test-p2', 'Restaurée par kastel', ['isole', 'production']), 'test', 'isole')
    f._garde(_vm('dc02-kastel-reprise-p2', 'Restaurée par kastel', ['isole']), 'reprise', 'isole')


def test_reglages_et_planification(foret, monkeypatch):
    from kastel import annuaire_foret as f
    from kastel import annuaire_journal as j
    from kastel import db, jobs, reprise
    fid = j.creer({'name': 'exemple.lan', 'servers': ['ldaps://dc01.exemple.lan'], 'bind_user': 'svc@exemple.lan',
                   'password': 'x'}, 'essai')
    assert f.reglages(fid)['test_every_days'] == 7                          # chaque semaine par défaut
    with pytest.raises(f.ForetError):
        f.modifier_reglages(fid, {'test_every_days': 400}, 'essai')
    with pytest.raises(f.ForetError):
        f.modifier_reglages(fid, {'ntp': 'a;b'}, 'essai')
    f.modifier_reglages(fid, {'network': 'pg-isole', 'ntp': 'ntp1.exemple.lan ntp2.exemple.lan'}, 'essai')
    assert f.reglages(fid)['network'] == 'pg-isole'
    monkeypatch.setattr(reprise, 'en_interdiction', lambda n, now, fen=None: None)
    f._dernier['t'] = 0
    lances = f.tick(NOW)
    assert len(lances) == 1 and jobs.active_for(f'adforet:{fid}')
    with pytest.raises(f.ForetError, match='déjà en cours'):
        f.lancer(fid, 'test', 'essai')
    db.x("UPDATE session SET state='réussie'")
    db.x("INSERT INTO ad_forest_test(id, forest_id, mode, started, ok) VALUES('t1',?,'test',?,1)", (fid, NOW - 3600))
    f._dernier['t'] = 0
    assert f.tick(NOW) == []                                                # test récent : rien


def test_ordre_des_domaines():
    from kastel import annuaire_foret as f
    doms = ['nord.paris.exemple.lan', 'exemple.lan', 'lyon.exemple.lan', 'paris.exemple.lan']
    assert min(doms, key=lambda d: f.profondeur(d, 'exemple.lan')) == 'exemple.lan'
    assert max(doms, key=lambda d: f.profondeur(d, 'exemple.lan')) == 'nord.paris.exemple.lan'
    assert time.time() > 0


# ---------------------------------------------------------------------------------------------- revue de sécurité
def test_isolement_prouve_depuis_l_invite():
    from kastel import annuaire_foret as f
    v = f.evaluer('demarrage', {'ok': True, 'invocation_id': '1' * 36, 'reachable': ['dc01.exemple.lan:389']},
                  {'invocation_id': '0' * 36})
    assert not v['ok'] and 'non isolé' in v['detail']['error']
    assert '$p.prod' in f.script('demarrage', {'prod': ['dc01.exemple.lan']})


def test_garde_compare_l_identifiant_du_reseau():
    from kastel import annuaire_foret as f
    vm = _vm('dc02-kastel-test-p2', 'Restaurée par kastel', ['isole'])
    from pyVmomi import vim
    for d in vm.config.hardware.device:
        d.backing.network = vim.Network('network-7')
    f._garde(vm, 'test', 'isole', 'network-7')
    with pytest.raises(f.ForetError, match='hors du réseau isolé'):
        f._garde(vm, 'test', 'isole', 'network-8')                           # homonyme : autre réseau


def test_nettoyage_par_nom_dns_complet_et_temps_selon_le_guide():
    from kastel import annuaire_foret as f
    m = f.script('metadonnees', {})
    assert 'HostName -ne $moi' in m and "'(&(objectClass=server)(cn='" not in m
    t = f.script('temps', {'root': False, 'ntp': ''})
    assert '/syncfromflags:domhier /reliable:no' in t and 'nohierarchy' not in t and '$LASTEXITCODE' in t
    assert "LDAP://localhost/RootDSE" in f.script('rid_invalider', {})


def test_reprise_reelle_demande_un_compte_garde_en_memoire(foret, monkeypatch):
    from kastel import annuaire_foret as f
    from kastel import annuaire_journal as j
    from kastel import db
    fid = j.creer({'name': 'exemple.lan', 'servers': ['ldaps://dc01.exemple.lan'], 'bind_user': 'svc@exemple.lan',
                   'password': 'x'}, 'essai')
    with pytest.raises(f.ForetError, match='compte'):
        f.lancer(fid, 'reprise', 'essai', 'pg-isole')
    sid = f.lancer(fid, 'reprise', 'essai', 'pg-isole', 'EXEMPLE\\adm-ea', 'secret-ea')
    assert 'secret-ea' not in db.one('SELECT params FROM session WHERE id=?', (sid,))['params']
    assert j.reprendre_identifiants(f._IDENTIFIANTS, sid) == ('EXEMPLE\\adm-ea', 'secret-ea')


def test_isolement_strict_du_reseau_de_reprise(monkeypatch):
    from pyVmomi import vim

    from kastel import hotadd, verify

    class C:
        def __init__(self, pg):
            self.pg = pg

        def find_network(self, host, nom):
            return self.pg

    hote = type('H', (), {'name': 'esx01', 'config': type('Cfg', (), {'network': type('N', (), {
        'portgroup': [], 'vswitch': []})()})()})()
    with pytest.raises(RuntimeError, match='segment NSX'):
        verify.verifier_isolement(C(vim.OpaqueNetwork('network-o')), hote, 'isole', strict=True)
    with pytest.raises(RuntimeError, match='introuvable'):
        verify.verifier_isolement(C(vim.Network('network-1')), hote, 'isole', strict=True)

    class Ordre:
        activeUplinkPort: ClassVar[list] = []
        standbyUplinkPort: ClassVar[list] = []

    class Pg:
        _moId = 'pg-essai-1'
        key = 'pg-essai-1'
        vm: ClassVar[list] = []

        class config:
            backingType = 'nsx'

            class defaultPortConfig:
                class uplinkTeamingPolicy:
                    uplinkPortOrder = Ordre
    monkeypatch.setattr(vim.dvs, 'DistributedVirtualPortgroup', Pg)
    with pytest.raises(RuntimeError, match='NSX'):
        verify.verifier_isolement(C(Pg()), hote, 'isole', strict=True)
    Pg.config.backingType = 'standard'
    Pg.vm = [type('V', (), {'_moId': 'vm-9', 'name': 'serveur-de-production'})()]
    monkeypatch.setattr(hotadd, 'self_vm', lambda c: type('A', (), {'_moId': 'vm-1'})())
    with pytest.raises(RuntimeError, match='autres VM'):
        verify.verifier_isolement(C(Pg()), hote, 'isole', strict=True)
    Pg.vm = [type('V', (), {'_moId': 'vm-1', 'name': 'kastel'})()]
    assert verify.verifier_isolement(C(Pg()), hote, 'isole', strict=True)

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôleurs de domaine : lecture de l'inventaire (sorties d'invité validées), contrôles avant sauvegarde, point
utilisable pour l'AD, âge face à la durée de vie des tombstones, garde de restauration anti-retour USN, identifiant
« ad ». Données synthétiques, aucun DC."""
import json
import time

import pytest

INV = {'name': 'dc01', 'domain': 'exemple.lan', 'forest': 'exemple.lan', 'forest_root': 'exemple.lan',
       'parent_domain': '', 'domain_dn': 'DC=exemple,DC=lan', 'site': 'Siege', 'rodc': False, 'gc': True,
       'os': 'Windows Server 2025 Datacenter', 'fsmo': ['PDCEmulator', 'RIDMaster'],
       'invocation_id': '0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b', 'generation_id': 'A1B2C3D4E5F60718',
       'highest_usn': 123456, 'tombstone_days': 180, 'deleted_object_days': 180, 'recycle_bin': True,
       'dsa_not_writable': 0, 'events_2095': 0, 'netlogon': 'Running',
       'showrepl_csv': 'showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,'
                       'Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,'
                       'Last Failure Status\n'
                       'showrepl_INFO,Siege,DC01,"DC=exemple,DC=lan",Siege,DC02,RPC,0,0,2026-12-28 09:00:00,0\n'
                       'showrepl_INFO,Siege,DC01,"CN=Configuration,DC=exemple,DC=lan",Siege,DC02,RPC,3,'
                       '2026-12-28 09:00:00,2026-12-20 09:00:00,8524\n'}
NTDS = {'id': 'b2014c9e-8711-4c5c-a5a9-3cf384484757', 'name': 'NTDS', 'succeeded': True}


def _sortie(**kw):
    return 'bruit avant ' + json.dumps({**INV, **kw})


def test_inventaire_lu_et_valide():
    from kastel import annuaire_dc as d
    inv = d.lire_inventaire(_sortie())
    assert inv['name'] == 'dc01' and inv['fsmo'] == ['PDCEmulator', 'RIDMaster'] and inv['gc']
    assert inv['invocation_id'] == INV['invocation_id'] and inv['tombstone_days'] == 180
    assert len(inv['replication']) == 2 and inv['replication'][1]['failures'] == 3
    for mauvais in ({'invocation_id': "x'; drop"}, {'fsmo': ['Maitre']}, {'domain': 'pas un domaine !'},
                    {'name': 'dc01\r\nINJ'}, {'tombstone_days': 10 ** 9}, {'generation_id': 'zz'}):
        with pytest.raises(d.AdError):
            d.lire_inventaire(_sortie(**mauvais))
    with pytest.raises(d.AdError):
        d.lire_inventaire('pas de json')


def test_controles_avant_sauvegarde():
    from kastel import annuaire_dc as d
    now = time.mktime((2026, 12, 28, 10, 0, 0, 0, 0, -1))
    inv = d.lire_inventaire(_sortie())
    c = {x['id']: x for x in d.controles(inv, now)}
    assert c['usn']['ok'] and c['replication']['ok'] is False and not c['replication']['blocking']
    c = {x['id']: x for x in d.controles({**inv, 'dsa_not_writable': 4}, now)}
    assert c['usn']['ok'] is False and c['usn']['blocking'] and 'Dsa Not Writable' in c['usn']['message']
    c = {x['id']: x for x in d.controles({**inv, 'events_2095': 2, 'netlogon': 'Paused', 'rodc': True,
                                          'replication': []}, now)}
    assert c['usn']['ok'] is False and c['netlogon']['ok'] is False and c['rodc']['ok'] is None
    assert c['replication']['ok'] is None


def test_point_utilisable_pour_l_ad():
    from kastel import annuaire_dc as d
    inv = d.lire_inventaire(_sortie())
    ch = d.controles(inv, time.time())
    det = {'level': 'applicative', 'writers': [NTDS], 'writers_failed': []}
    assert d.est_dc(det) and d.evaluer_point(det, inv, ch) == (True, [])
    ok, r = d.evaluer_point({'level': 'système de fichiers', 'writers': []}, inv, ch)
    assert not ok and any('NTDS absent' in x for x in r) and any('système de fichiers' in x for x in r)
    ok, r = d.evaluer_point({**det, 'writers': [{**NTDS, 'succeeded': False}]}, inv, ch)
    assert not ok and any('NTDS en échec' in x for x in r)
    ok, r = d.evaluer_point(det, None, [])
    assert not ok and any('usage « ad »' in x for x in r)
    ok, r = d.evaluer_point(det, {**inv, 'dsa_not_writable': 4}, d.controles({**inv, 'dsa_not_writable': 4}, 0))
    assert not ok


def _point(db, pid, vm, created, hw='vmx-19', guest='windows2022srvNext_64Guest'):
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) VALUES"
         "(?,?,?,?,?,?,?,?)", (pid, vm, 'dc01', 'r', created, 'complet', 'applicative',
                               json.dumps({'vm': {'hw_version': hw, 'guest_id': guest}})))
    return db.one('SELECT * FROM point WHERE id=?', (pid,))


def test_decouverte_puis_point_enregistre(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    det = {'level': 'applicative', 'writers': [NTDS], 'writers_failed': []}
    r = d.apres_point('p1', 'u1', 1000, det, None, 'dc01')
    assert not r['usable'] and d.connu('u1')                                  # découvert, inventaire à faire
    assert db.one("SELECT COUNT(*) n FROM alert WHERE kind='ad' AND level='info'")['n'] == 1
    assert d.apres_point('p0', 'u-autre', 1000, {'level': 'applicative', 'writers': []}, None, 'web01') is None
    inv = d.lire_inventaire(_sortie())
    r = d.apres_point('p2', 'u1', 2000, det, {'inv': inv, 'checks': d.controles(inv, time.time())}, 'dc01')
    assert r['usable']
    a = db.one("SELECT * FROM ad_point WHERE point_id='p2'")
    assert a['invocation_id'] == INV['invocation_id'] and a['tombstone_days'] == 180


def test_age_des_points_face_aux_tombstones(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    now = 2_000_000_000
    assert d.etat_age(None, 180, now) == 'aucun'
    assert d.etat_age(now - 10 * 86400, 180, now) == 'ok'
    assert d.etat_age(now - 95 * 86400, 180, now) == 'alerte'
    assert d.etat_age(now - 175 * 86400, 180, now) == 'critique'
    assert d.etat_age(now - 181 * 86400, 180, now) == 'périmé'
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest, tombstone_days) VALUES('u1','dc01','exemple.lan',"
         "'exemple.lan',180)")
    _point(db, 'p1', 'u1', now - 100 * 86400)
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons, tombstone_days) VALUES"
         "('p1','u1',?,1,'[]',180)", (now - 100 * 86400,))
    e = d.etat_points(now)
    assert e[0]['state'] == 'alerte' and e[0]['last_point'] == 'p1'
    d._dernier['t'] = 0
    d.tick(now)
    assert db.one("SELECT COUNT(*) n FROM alert WHERE kind='ad' AND target='exemple.lan'")['n'] == 1


def test_garde_de_restauration_anti_retour_usn(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    now = time.time()
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest, tombstone_days) VALUES('u1','dc01','exemple.lan',"
         "'exemple.lan',180)")
    bon = _point(db, 'p1', 'u1', int(now - 86400))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons, tombstone_days) VALUES"
         "('p1','u1',?,1,'[]',180)", (bon['created'],))
    assert d.utilisable(bon, now) == (True, [])
    d.garde_restauration(bon, True, False, True)                              # DC d'origine allumé, cartes coupées
    with pytest.raises(d.AdError, match='existe encore'):
        d.garde_restauration(bon, True, True, True)
    with pytest.raises(d.AdError, match='existe encore'):                     # même éteint : il peut être rallumé
        d.garde_restauration(bon, False, True, False, True)
    d.garde_restauration(bon, True, True, False, False)                       # original supprimé : cartes permises
    vieux = _point(db, 'p2', 'u1', int(now - 200 * 86400))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons, tombstone_days) VALUES"
         "('p2','u1',?,1,'[]',180)", (vieux['created'],))
    assert any('tombstones' in r for r in d.utilisable(vieux, now)[1])
    hw = _point(db, 'p3', 'u1', int(now - 86400), hw='vmx-08')
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p3','u1',?,1,'[]')", (hw['created'],))
    assert any('VM-Generation ID' in r for r in d.utilisable(hw, now)[1])
    w2008 = _point(db, 'p4', 'u1', int(now - 86400), guest='windows7Server64Guest')
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p4','u1',?,1,'[]')",
         (w2008['created'],))
    assert any('2012' in r for r in d.utilisable(w2008, now)[1])
    nonad = _point(db, 'p5', 'u1', int(now - 86400))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p5','u1',?,0,?)",
         (nonad['created'], json.dumps(['writer NTDS absent du snapshot'])))
    with pytest.raises(d.AdError, match='NTDS absent'):
        d.garde_restauration(nonad, False, False, False)
    sans = _point(db, 'p6', 'u1', int(now - 86400))
    assert any('sans contrôle AD' in r for r in d.utilisable(sans, now)[1])
    web = _point(db, 'p7', 'u-web', int(now - 86400), hw='vmx-04')
    d.garde_restauration(web, True, True, True)                               # pas un DC : rien


def test_restauration_d_un_point_de_dc_refusee_a_la_demande(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db, restore
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest) VALUES('u1','dc01','exemple.lan','exemple.lan')")
    _point(db, 'p1', 'u1', int(time.time() - 86400))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p1','u1',?,0,?)",
         (int(time.time() - 86400), json.dumps(['writer NTDS en échec pendant le snapshot'])))
    with pytest.raises(RuntimeError, match='contrôleur de domaine refusée'):
        restore.submit('p1', 'dc01-restaure', 'essai')


def test_controle_apres_restauration():
    from kastel import annuaire_dc as d
    inv = '0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b'
    v = d.verdict_apres(inv, {'invocation_id': 'aaaaaaaa-4b5a-6978-8a9b-0c1d2e3f4a5b', 'dsa_not_writable': 0,
                              'events_2095': 0, 'ntds': 'Running'})
    assert v['ok']
    v = d.verdict_apres(inv, {'invocation_id': inv.upper(), 'dsa_not_writable': 4, 'events_2095': 1,
                              'ntds': 'Stopped'})
    assert not v['ok'] and len(v['problems']) == 4 and 'inchangé' in v['problems'][0]


def test_identifiant_ad_jamais_par_le_compte_partage_du_sla(fresh_db):
    from kastel import coherence, db
    from kastel import comptes_invites as ci
    sla = {'id': 's1', 'name': 'or', 'guest_processing': json.dumps({'guest_user_windows': 'EXEMPLE\\adm',
                                                                    'guest_shared': True})}
    db.write_secret(coherence.secret_key('s1', 'windows'), 'mdp')
    assert ci.resoudre('u1', True, 'vss', sla)['source'] == 'sla'
    assert ci.resoudre('u1', True, 'ad', sla) is None
    cid = ci.creer({'name': 'dc-exemple', 'os_kind': 'windows', 'username': 'EXEMPLE\\adm-kastel', 'usages': ['ad'],
                    'password': 'secret'}, 'essai')
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, seen, guest_os) VALUES('u1','v','vm-1','dc01',0,"
         "'windows2022srvNext_64Guest')")
    ci.lier(cid, ['u1'], 'essai')
    assert ci.resoudre('u1', True, 'ad', sla)['source'] == 'vm'
    assert ci.resoudre('u1', True, 'vss', sla) is None                       # usage non permis : jamais le SLA


def test_avant_snapshot_ignore_une_vm_qui_n_est_pas_un_dc(fresh_db):
    from kastel import annuaire_dc as d
    assert d.avant_snapshot(None, None, None, {}, 'u-inconnue') is None


# ---------------------------------------------------------------------------------------------- revue de sécurité
def test_inventaire_refuse_pour_une_vm_qui_n_est_pas_un_dc(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, seen) VALUES('u9','v','vm-9','web01',0)")
    _point(db, 'p9', 'u9', int(time.time()))
    with pytest.raises(d.AdError, match='non reconnue'):
        d.soumettre_inventaire('u9', 'essai')
    assert not d.connu('u9')
    faux = {'consistency_detail': {'writers': [{'id': 'aaaaaaaa-0000-0000-0000-000000000000', 'name': 'NTDS'}]}}
    db.x("UPDATE point SET manifest=? WHERE id='p9'", (json.dumps(faux),))
    with pytest.raises(d.AdError):                                            # writer nommé NTDS mais faux GUID
        d.soumettre_inventaire('u9', 'essai')
    vrai = {'consistency_detail': {'writers': [NTDS]}}
    db.x("UPDATE point SET manifest=? WHERE id='p9'", (json.dumps(vrai),))
    assert d.soumettre_inventaire('u9', 'essai')


def test_retirer_un_dc_rend_ses_points_ordinaires(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest) VALUES('u1','dc01','exemple.lan','exemple.lan')")
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p1','u1',1,0,'[]')")
    d.retirer('u1', 'essai')
    assert not d.connu('u1') and not db.one("SELECT 1 FROM ad_point WHERE vm_uuid='u1'")


def test_duree_des_tombstones_declaree_plafonnee_ou_lue_par_ldap(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db
    assert d.tsl_effective('exemple.lan', 100000) == 180                    # DC compromis : 180 j au plus
    db.set_setting('ad-durees:exemple.lan', {'tsl': 365, 'dol': 365})
    assert d.tsl_effective('exemple.lan', 100000) == 365                    # valeur lue par le journal : fait foi


def test_restauration_d_un_dc_proxmox_ou_hyperv_refusee(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db, restore
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest) VALUES('pve-1-100','dc01','exemple.lan','exemple.lan')")
    _point(db, 'p1', 'pve-1-100', int(time.time() - 3600))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p1','pve-1-100',?,1,'[]')",
         (int(time.time() - 3600),))
    with pytest.raises(RuntimeError, match='vSphere seulement'):
        restore.submit('p1', 'dc01-r', 'essai')


def test_replique_pca_d_un_dc_refusee(fresh_db):
    from kastel import annuaire_dc as d
    from kastel import db, pca
    d.init()
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, seen) VALUES('u1','v','vm-1','dc01',0)")
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest) VALUES('u1','dc01','exemple.lan','exemple.lan')")
    with pytest.raises(pca.PcaError, match='contrôleur de domaine'):
        pca.demander('u1', {'host': 'esx-b', 'datastore': 'ds-b'}, 'local', 'essai')

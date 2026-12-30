# SPDX-License-Identifier: AGPL-3.0-or-later
"""Module Reprise (0.6.2) : niveaux Bronze / Silver / Gold / Platinum (valeurs livrées, modifiables), SLA du niveau,
rétention mensuelle et annuelle, règle sur le nom, conformité et règle 3-2-1-1-0, PCA en option, exceptions datées,
fenêtres d'interdiction, vue globale par dossier, estimation, plans de reprise (validation, test orchestré avec RTO
mesuré, dépendances), fichier de configuration et API. Aucun vCenter ni aucune VM réelle : tests et restaurations
remplacés par des sessions simulées."""
import json
import time

import pytest

from compte import AUDIT, navigateur, simuler
from kastel import auth, config, db, jobs, reprise as rp, retention, sla

H = 3600
J = 86400


@pytest.fixture()
def base(fresh_db, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot', 'nfs', '192.0.2.40', "
         "'/srv/depot', 1)")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r2', 'horssite', 'nfs', "
         "'198.51.100.40', '/srv/horssite', 2)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', ?, 1)",
         (':'.join(['AA'] * 32),))
    for i, (nom, dossier) in enumerate([('sql-01', 'group-v10'), ('web-01', 'group-v10'), ('web-02', 'group-v11'),
                                        ('dc-01', 'group-v12')]):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, seen) VALUES(?,?,?,?,?,?,?)',
             (f'u{i}', 'v1', f'vm-{i}', nom, 'esx-01', dossier, 1))
    for moid, path, kind in (('group-v10', 'DC1/Prod/SQL', 'folder'), ('group-v11', 'DC1/Prod/Web', 'folder'),
                             ('group-v12', 'DC1/Infra', 'folder'), ('group-v9', 'DC1/Prod', 'folder')):
        db.x('INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES(?,?,?,?,?)', ('v1', moid, path, kind, 1))
    yield db


def _point(pid, uuid, created, repo='r1', verified='non vérifié', verified_at=None, detail=None, kind='incrémental',
           stored=100 << 20, read=400 << 20, prov=10 << 30):
    db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, bytes_read, bytes_stored, '
         'provisioned, verified, verified_at, verify_detail, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
         (pid, uuid, uuid, repo, int(created), kind, 'applicative', read, stored, prov, verified, verified_at,
          json.dumps(detail) if detail else None, '{}'))


# ============================================================================================== niveaux
def test_valeurs_livrees_et_platinum():
    assert rp.DEFAUTS['bronze']['frequency_hours'] == 24 and rp.DEFAUTS['bronze']['retention_days'] == 14
    assert (rp.DEFAUTS['silver']['frequency_hours'], rp.DEFAUTS['silver']['keep_monthly']) == (6, 12)
    g = rp.DEFAUTS['gold']
    assert (g['frequency_hours'], g['keep_monthly'], g['keep_yearly']) == (1, 12, 7)
    assert (g['rpo_hours'], g['rto_hours']) == (1, 1)
    assert g['offsite_immutable'] and g['pca']          # PCA proposé coché en Gold
    # journaux SQL sauvegardés par kastel en Gold ; troncature (VSS complète) désactivée par défaut partout
    assert g['sql_logs'] and g['sql_log_minutes'] == 15 and not g['truncate_sql'] and g['vss_type'] == 'copy'
    assert not any(rp.DEFAUTS[n]['truncate_sql'] for n in rp.NIVEAUX)
    assert not rp.DEFAUTS['bronze']['pca'] and not rp.DEFAUTS['silver']['pca']
    assert {k: v for k, v in rp.DEFAUTS['platinum'].items() if k != 'pca'} == {k: v for k, v in g.items() if k != 'pca'}
    assert (rp.DEFAUTS['bronze']['rpo_hours'], rp.DEFAUTS['bronze']['rto_hours']) == (24, 24)
    assert (rp.DEFAUTS['silver']['rpo_hours'], rp.DEFAUTS['silver']['rto_hours']) == (6, 4)


def test_niveau_modifiable_et_valide(base):
    v = rp.modifier_niveau('silver', {'frequency_hours': 4, 'rpo_hours': 4, 'repository_id': 'r1',
                                      'offsite_repository_id': 'r2'}, 'essai')
    assert v['frequency_hours'] == 4 and rp.niveaux()['silver']['offsite_repository_id'] == 'r2'
    with pytest.raises(rp.RepriseError, match='RPO'):
        rp.modifier_niveau('silver', {'frequency_hours': 12, 'rpo_hours': 6}, 'essai')
    with pytest.raises(rp.RepriseError, match='troncature'):
        rp.modifier_niveau('bronze', {'truncate_sql': True}, 'essai')
    with pytest.raises(rp.RepriseError, match='autre dépôt'):
        rp.modifier_niveau('gold', {'repository_id': 'r1', 'offsite_repository_id': 'r1'}, 'essai')
    assert rp.modifier_niveau('platinum', {'pca': False}, 'essai')['pca'] is True      # Platinum = Gold + PCA
    assert rp.reinitialiser_niveau('silver', 'essai')['frequency_hours'] == 6
    assert rp.niveaux()['silver']['repository_id'] == 'r1'           # le dépôt choisi reste


def test_sla_du_niveau_cree_puis_suivi(base):
    sid = rp.assurer_sla('gold', 'essai')
    s = db.one('SELECT * FROM sla WHERE id=?', (sid,))
    assert s['name'] == 'Gold' and s['frequency_hours'] == 1 and s['retention_days'] == 30
    assert s['retention_points'] == 720 and s['verify_every_days'] == 7
    rc = json.loads(s['recovery'])
    assert rc['level'] == 'gold' and rc['keep_yearly'] == 7 and rc['rto_hours'] == 1 and rc['pca'] is True
    pub = sla.public(s)
    assert pub['app_consistency'] == 'required' and pub['vss_type'] == 'copy' and pub['truncate_sql'] is False
    assert pub['sql_logs'] is True and pub['sql_log_retention_days'] == 30
    assert rp.assurer_sla('gold', 'essai') == sid                      # pas de doublon
    rp.modifier_niveau('gold', {'frequency_hours': 2, 'rpo_hours': 2}, 'essai')
    s = db.one('SELECT * FROM sla WHERE id=?', (sid,))
    assert s['frequency_hours'] == 2 and json.loads(s['recovery'])['rpo_hours'] == 2
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created) "
         "VALUES('x', 'Bronze', 24, 7, 0, 'r1', 1)")
    with pytest.raises(rp.RepriseError, match='existe déjà'):
        rp.assurer_sla('bronze', 'essai')


def test_sans_depot_refuse(fresh_db):
    with pytest.raises(rp.RepriseError, match='dépôt'):
        rp.assurer_sla('bronze', 'essai')


def test_objectifs_de_reprise_valides_par_le_sla(base):
    with pytest.raises(sla.SlaError, match='niveau'):
        sla.create({'name': 'Perso', 'repository_id': 'r1', 'recovery': {'level': 'diamant'}}, 'essai')
    with pytest.raises(sla.SlaError, match='RPO'):
        sla.create({'name': 'Perso', 'repository_id': 'r1', 'frequency_hours': 12, 'recovery': {'rpo_hours': 2}},
                   'essai')
    sid = sla.create({'name': 'Perso', 'repository_id': 'r1', 'frequency_hours': 12,
                      'recovery': {'rto_hours': 8, 'offsite_repository_id': 'r2', 'offsite_every_days': 7}}, 'essai')
    sla.update(sid, {'retention_points': 30}, 'essai')                 # recovery gardé si absent
    rc = json.loads(db.one('SELECT recovery FROM sla WHERE id=?', (sid,))['recovery'])
    assert rc['rto_hours'] == 8 and rc['offsite_repository_id'] == 'r2' and rc['level'] == ''


# ================================================================================== rétention mensuelle / annuelle
def test_retention_mensuelle_et_annuelle():
    now = time.mktime((2026, 12, 27, 12, 0, 0, 0, 0, -1))
    pts = []
    for m in range(36):                    # deux points par mois sur trois ans, du plus récent au plus ancien
        for d in (20, 5):
            idx = 2026 * 12 + 11 - m
            y, mo = idx // 12, idx % 12 + 1
            pts.append({'id': f'{y}-{mo:02d}-{d:02d}', 'created': time.mktime((y, mo, d, 3, 0, 0, 0, 0, -1)),
                        'verified': 'non vérifié'})
    pts.sort(key=lambda p: -p['created'])
    garde = retention.periodiques(pts, 12, 3)
    assert len([p for p in garde if p.startswith('2026')]) == 12       # le plus récent point de chaque mois
    assert '2026-12-20' in garde and '2026-12-05' not in garde
    assert {'2025-12-20', '2024-12-20'} <= garde                       # le plus récent de chaque année
    gone = {p['id'] for p in retention.to_forget(pts, 3, 30, now, keep_monthly=12, keep_yearly=3)}
    assert not gone & garde and '2026-12-05' not in gone               # 30 jours gardés
    assert '2025-06-05' in gone


# ============================================================================================== règle sur le nom
def test_regle_sur_le_nom_et_priorite():
    inv = [{'moid': 'vm-1', 'name': 'SQL-01', 'parent': 'f1'}, {'moid': 'vm-2', 'name': 'sql-test-01', 'parent': 'f1'},
           {'moid': 'vm-3', 'name': 'web', 'parent': 'f1'}]
    a = [{'kind': 'folder', 'ref': 'f1', 'sla_id': 'bronze', 'label': 'Prod'},
         {'kind': 'name', 'ref': 'sql-*', 'sla_id': 'gold', 'label': 'sql-*'},
         {'kind': 'name', 'ref': 'sql-test-*', 'sla_id': 'silver', 'label': 'sql-test-*'}]
    r = sla.resolve(inv, {}, {}, a)
    assert r['vm-1'] == ('gold', 'règle sql-*')                         # sans casse
    assert r['vm-2'][0] == 'silver'                                     # la règle la plus précise
    assert r['vm-3'] == ('bronze', 'dossier Prod')
    assert sla.resolve(inv, {}, {}, a + [{'kind': 'vm', 'ref': 'vm-1', 'sla_id': 'x', 'label': ''}])['vm-1'][0] == 'x'


def test_regle_sur_le_nom_validee(base):
    sid = rp.assurer_sla('bronze', 'essai')
    with pytest.raises(sla.SlaError, match='règle'):
        sla.assign(sid, 'v1', 'name', '*', '*', 'essai')
    with pytest.raises(sla.SlaError, match='règle'):
        sla.assign(sid, 'v1', 'name', 'a;b', 'a;b', 'essai')
    sla.assign(sid, 'v1', 'name', 'web-??', 'web-??', 'essai')
    assert db.one("SELECT ref FROM sla_assignment WHERE kind='name'")['ref'] == 'web-??'


# ============================================================================================== conformité
def _faits(**kw):
    now = 1_800_000_000
    f = {'now': now, 'level': 'gold', 'sla': {'verify_every_days': 7}, 'rpo_hours': 1, 'rto_hours': 1,
         'tolerance_h': 0, 'last_point': now - 1800, 'proven_point': now - 3 * H,
         'last_test': {'at': now - J, 'ok': True, 'total_s': 600, 'error': None},
         'repository': {'server': 'a'}, 'repository_immutable': False, 'repository_site': '01a',
         'offsite': {'repository': {'server': 'b'}, 'every_days': 1, 'immutable_required': True, 'immutable': True,
                     'site': '02a', 'last_copy': now - 6 * H, 'copies': 3},
         'plans': [{'name': 'ERP', 'last_test': now - J, 'last_test_ok': True, 'last_rto_s': 1800}],
         'plan_test_days': 7, 'pca': {'requested': False, 'target': {}, 'replica': None}}
    f.update(kw)
    return f


def test_conformite_complete_puis_degradee():
    c = rp.conformite(_faits())
    assert c['score'] == 100 and all(x['state'] in ('ok', 'na') for x in c['checks'])
    assert all(x['ok'] for x in rp.regle_32110(_faits()))
    now = 1_800_000_000
    c = rp.conformite(_faits(last_point=now - 5 * H, offsite={'every_days': 1, 'repository': None}))
    st = {x['key']: x['state'] for x in c['checks']}
    assert st['rpo'] == 'ko' and st['hors_site'] == 'ko' and st['immuable'] == 'na' and c['score'] < 60
    c = rp.conformite(_faits(plans=[{'name': 'ERP', 'last_test': now, 'last_test_ok': True, 'last_rto_s': 2 * H}]))
    assert {x['key']: x['state'] for x in c['checks']}['rto'] == 'ko'
    c = rp.conformite(_faits(plans=[]))                  # Gold : plan de reprise exigé et jamais testé
    assert {x['key']: x['detail'] for x in c['checks']}['rto'] == 'plan de reprise jamais testé'
    assert rp.conformite({'now': now, 'sla': None})['score'] == 0


def test_pca_jamais_annonce_actif_sans_replique_a_jour():
    c = rp.conformite(_faits(pca={'requested': True, 'target': {}, 'replica': None}))
    pca = next(x for x in c['checks'] if x['key'] == 'pca')
    assert pca['state'] == 'ko' and 'PRA seul' in pca['detail']
    c = rp.conformite(_faits(pca={'requested': True, 'target': {'host': 'esx-b'}, 'replica': None}))
    assert 'réplique non créée' in next(x for x in c['checks'] if x['key'] == 'pca')['detail']
    assert 'pca' not in {x['key'] for x in rp.conformite(_faits())['checks']}
    # réplique réelle (pca.py) : à jour = ok ; en retard ou en échec = ko ; basculée = avertissement
    rep = {'state': 'synchro', 'up_to_date': True, 'last_sync_ok': True, 'last_error': None}
    etat = lambda r: next(x for x in rp.conformite(_faits(pca={'requested': True, 'target': {'host': 'esx-b'},
                                                               'replica': r}))['checks'] if x['key'] == 'pca')
    assert etat(rep)['state'] == 'ok'
    assert etat({**rep, 'up_to_date': False})['state'] == 'ko'
    assert 'échec' in etat({**rep, 'up_to_date': False, 'last_sync_ok': False, 'last_error': 'x'})['detail']
    assert etat({**rep, 'state': 'basculee'})['state'] == 'warn'


def test_regle_32110_dit_ce_qui_manque():
    r = {x['key']: x for x in rp.regle_32110(_faits(offsite={'repository': None, 'last_copy': None},
                                                    last_test={'at': 1, 'ok': False}))}
    assert not r['3']['ok'] and r['3']['missing'] == 'copie hors site à ajouter'
    assert not r['1']['ok'] and not r['1i']['ok'] and not r['0']['ok']
    r = {x['key']: x for x in rp.regle_32110(_faits(offsite={**_faits()['offsite'], 'site': '01a'}))}
    assert not r['1']['ok']                                             # même site : pas hors site


def test_tolerance_de_la_fenetre_d_interdiction():
    now = 1_800_000_000
    f = _faits(last_point=now - 3 * H)
    assert {x['key']: x['state'] for x in rp.conformite(f)['checks']}['rpo'] == 'ko'
    f['tolerance_h'] = 3
    assert {x['key']: x['state'] for x in rp.conformite(f)['checks']}['rpo'] == 'ok'


def test_etat_vm_depuis_la_base(base, monkeypatch):
    sid = rp.assurer_sla('silver', 'essai')
    rp.modifier_niveau('silver', {'offsite_repository_id': 'r2'}, 'essai')
    db.x('UPDATE vm SET sla_id=? WHERE uuid=?', (sid, 'u0'))
    now = time.time()
    _point('p1', 'u0', now - 2 * H, verified='vérifié', verified_at=now - H, detail={'total_s': 900})
    _point('p2', 'u0', now - 3 * H, repo='r2')
    e = rp.etat_vm('u0')
    assert e['level'] == 'silver' and e['folder'] == 'DC1/Prod/SQL' and e['offsite']['copies'] == 1
    st = {x['key']: x['state'] for x in e['conformity']['checks']}
    assert st['rpo'] == st['rpo_prouve'] == st['test'] == st['hors_site'] == st['rto'] == 'ok'
    assert e['conformity']['score'] == 100
    assert {x['key']: x['ok'] for x in e['rule_32110']} == {'3': True, '2': True, '1': True, '1i': False, '0': True}


# ============================================================================================== exceptions, PCA par VM
def test_exception_datee_descend_d_un_niveau(base):
    gold = rp.assurer_sla('gold', 'essai')
    db.x("UPDATE vm SET sla_id=?, sla_source='dossier Prod' WHERE uuid='u0'", (gold,))
    now = time.time()
    with pytest.raises(rp.RepriseError, match='inférieur'):
        rp.modifier_vm('u0', {'exception': {'level': 'platinum', 'reason': 'essai', 'until': now + J}}, 'essai', now)
    with pytest.raises(rp.RepriseError, match='motif'):
        rp.modifier_vm('u0', {'exception': {'level': 'silver', 'reason': '', 'until': now + J}}, 'essai', now)
    with pytest.raises(rp.RepriseError, match='date'):
        rp.modifier_vm('u0', {'exception': {'level': 'silver', 'reason': 'migration', 'until': now - 1}}, 'essai', now)
    rp.modifier_vm('u0', {'exception': {'level': 'silver', 'reason': 'migration de baie', 'until': now + J}},
                   'essai', now)
    vm = db.one("SELECT * FROM vm WHERE uuid='u0'")
    assert vm['sla_id'] == rp.sla_du_niveau('silver')['id'] and vm['sla_source'] == 'exception Silver'
    assert rp.niveau_nominal('u0') == 'gold'
    db.x("UPDATE vm SET sla_id=?, sla_source='dossier Prod' WHERE uuid='u0'", (gold,))   # inventaire suivant
    assert rp.appliquer_exceptions('essai', now) == 1
    rp.appliquer_exceptions('essai', now + 2 * J)                       # échue : niveau d'origine rétabli
    vm = db.one("SELECT * FROM vm WHERE uuid='u0'")
    assert vm['sla_id'] == gold and rp.ligne_vm('u0')['exception'] == {}
    assert db.one(f"SELECT 1 FROM {AUDIT} WHERE action='reprise.exception.fin'")


def test_pca_par_vm_et_niveau(base):
    rp.affecter('gold', 'v1', 'vm', 'vm-1', 'web-01', 'essai')          # Gold : PCA proposé coché
    assert rp.ligne_vm('u1')['pca'] is True
    rp.affecter('gold', 'v1', 'vm', 'vm-2', 'web-02', 'essai', pca=False)
    assert rp.ligne_vm('u2')['pca'] is False
    r = rp.modifier_vm('u1', {'pca_target': {'host': 'esx-b-01', 'datastore': 'ds-b', 'network': 'prod-b'}}, 'essai')
    assert r['pca_target']['host'] == 'esx-b-01'
    with pytest.raises(rp.RepriseError, match='cible'):
        rp.modifier_vm('u1', {'pca_target': {'host': 'esx;rm'}}, 'essai')


# ============================================================================================== fenêtres d'interdiction
def test_fenetres_d_interdiction():
    w = rp.valider_interdictions([{'name': 'Paie', 'days': [4], 'start': '22:00', 'end': '02:00', 'levels': ['gold']},
                                  {'name': 'Midi', 'days': [0, 1, 2, 3, 4], 'start': '12:00', 'end': '13:30'}])
    ven_23h = time.mktime((2026, 12, 25, 23, 0, 0, 0, 0, -1))           # vendredi
    sam_01h = time.mktime((2026, 12, 26, 1, 0, 0, 0, 0, -1))
    assert rp.en_interdiction('gold', ven_23h, w)['name'] == 'Paie'
    assert rp.en_interdiction('gold', sam_01h, w)['name'] == 'Paie'    # passe minuit : jour du début
    assert rp.en_interdiction('silver', ven_23h, w) is None
    assert rp.en_interdiction('bronze', time.mktime((2026, 12, 21, 12, 30, 0, 0, 0, -1)), w)['name'] == 'Midi'
    assert rp.duree_interdiction_h('gold', w) == 4 and rp.duree_interdiction_h('bronze', w) == 1.5
    for mauvais in ({'name': 'x', 'days': [7], 'start': '01:00', 'end': '02:00'},
                    {'name': 'x', 'days': [1], 'start': '01:00', 'end': '01:00'}, {'name': '', 'days': [1]}):
        with pytest.raises(rp.RepriseError):
            rp.valider_interdictions([mauvais])


def test_planificateur_respecte_la_fenetre(base, monkeypatch):
    from kastel import backup, scheduler
    sid = rp.assurer_sla('bronze', 'essai')
    db.x("UPDATE vm SET sla_id=? WHERE uuid='u0'", (sid,))
    parties = []
    monkeypatch.setattr(backup, 'submit_backup', lambda u, a, r: parties.append(u))
    monkeypatch.setattr(scheduler, '_last_inv', {'t': time.time()})
    monkeypatch.setattr('kastel.appbackup.tick', lambda now: None)
    monkeypatch.setattr('kastel.kstorenodes.tick', lambda now: None)
    now = time.mktime((2026, 12, 21, 12, 30, 0, 0, 0, -1))
    db.set_setting('reprise_interdictions', rp.valider_interdictions(
        [{'name': 'Midi', 'days': [0], 'start': '12:00', 'end': '13:00'}]))
    scheduler.tick(now)
    assert parties == []
    scheduler.tick(now + H)
    assert parties == ['u0']


# ======================================================================================== vue par dossier, estimation
def test_vue_globale_par_dossier(base):
    g, b = rp.assurer_sla('gold', 'essai'), rp.assurer_sla('bronze', 'essai')
    db.x("UPDATE vm SET sla_id=? WHERE uuid IN ('u0','u1')", (g,))
    db.x("UPDATE vm SET sla_id=? WHERE uuid='u2'", (b,))
    _point('p1', 'u0', time.time() - 600, verified='vérifié', verified_at=time.time())
    v = rp.vue_dossiers()
    assert v['total']['vms'] == 4 and v['total']['levels']['gold'] == 2 and v['total']['levels']['none'] == 1
    d = {x['path']: x for x in v['folders']}
    assert d['DC1/Prod']['vms'] == 3 and d['DC1/Prod']['levels'] == {**{k: 0 for k in d['DC1/Prod']['levels']},
                                                                     'gold': 2, 'bronze': 1}
    assert d['DC1/Prod/SQL']['vms'] == 2 and d['DC1/Infra']['levels']['none'] == 1 and d['DC1/Infra']['score'] is None
    assert 0 <= d['DC1/Prod']['score'] <= 100 and d['DC1/Prod']['rpo_ko'] == 2     # web-01, web-02 sans point
    assert 'vms_list' not in d['DC1/Prod']                                          # totaux, pas VM par VM


def test_estimation_avant_validation(base):
    now = time.time()
    _point('a0', 'u0', now - 72 * H, kind='complet', stored=8 << 30, read=10 << 30)
    _point('a1', 'u0', now - 48 * H, stored=240 << 20, read=1 << 30)
    _point('a2', 'u0', now - 24 * H, stored=240 << 20, read=1 << 30)
    e = rp.estimer(['u0', 'u3'], 'silver')
    assert e['vms'] == 2 and e['unknown'] == 1 and e['snapshots_per_day'] == 8
    assert e['points_kept'] == 120 + 12
    assert e['space_bytes'] > 8 << 30 and e['offsite_per_day_bytes'] == pytest.approx(240 << 20, rel=.01)
    assert e['offsite_mbps'] > 0 and rp.estimer(['u0'], 'bronze')['snapshots_per_day'] == 1


# ============================================================================================== plans de reprise
def _plan(**kw):
    d = {'name': 'ERP', 'steps': [{'vm_uuid': 'u3', 'order': 1}, {'vm_uuid': 'u0', 'order': 2, 'depends_on': ['u3'],
                                                                   'delay_s': 0},
                                  {'vm_uuid': 'u1', 'order': 3, 'depends_on': ['u0'],
                                   'ip': {'address': '10.20.0.11', 'prefix': 24, 'gateway': '10.20.0.254',
                                          'dns': ['10.20.0.10']}}],
         'target': {'host': 'esx-b-01', 'network': 'prod-b', 'suffix': '-pra'}}
    d.update(kw)
    return d


def test_plan_valide(base):
    v = rp.valider_plan(_plan())
    assert [len(g) for g in rp.groupes(v['steps'])] == [1, 1, 1] and v['steps'][2]['ip']['gateway'] == '10.20.0.254'
    for steps, msg in (([{'vm_uuid': 'u0', 'order': 1, 'depends_on': ['u1']}, {'vm_uuid': 'u1', 'order': 1}], 'avant'),
                       ([{'vm_uuid': 'u0'}, {'vm_uuid': 'u0'}], 'double'), ([{'vm_uuid': 'zz'}], 'inconnue'),
                       ([{'vm_uuid': 'u0', 'ip': {'address': '10.0.0.1', 'prefix': 24, 'gateway': '10.9.0.1'}}],
                        'passerelle'), ([], '1 à 200')):
        with pytest.raises(rp.RepriseError, match=msg):
            rp.valider_plan(_plan(steps=steps))
    pid = rp.creer_plan(_plan(), 'essai')
    with pytest.raises(rp.RepriseError, match='existe'):
        rp.creer_plan(_plan(), 'essai')
    p = rp.plan_public(db.one('SELECT * FROM reprise_plan WHERE id=?', (pid,)))
    assert [s['vm_name'] for s in p['steps']] == ['dc-01', 'sql-01', 'web-01']


@pytest.fixture()
def faux_tests(monkeypatch):
    """Tests de restaurabilité et restaurations simulés : une session par VM, réussie sauf pour les VM listées."""
    echecs: set[str] = set()
    lances: list = []

    @jobs.register('faux-test')
    def _faux(ctx):
        lances.append((ctx.session['target'], ctx.params['point_id']))
        if ctx.session['target'] in echecs:
            raise RuntimeError('VM de test sans VMware Tools')
        return {'ok': True, 'moid': 'vm-9' + ctx.session['target'][-1:]}
    from kastel import restore, verify
    monkeypatch.setattr(verify, 'submit', lambda pid, actor, network=None: jobs.submit(
        'faux-test', db.one('SELECT vm_uuid FROM point WHERE id=?', (pid,))['vm_uuid'], 'x', actor, {'point_id': pid}))
    monkeypatch.setattr(restore, 'submit', lambda pid, name, actor, **kw: jobs.submit(
        'faux-test', db.one('SELECT vm_uuid FROM point WHERE id=?', (pid,))['vm_uuid'], name, actor,
        {'point_id': pid, **kw}))
    yield echecs, lances


def test_test_du_plan_mesure_le_rto(base, faux_tests):
    echecs, lances = faux_tests
    now = time.time()
    for i, u in enumerate(('u0', 'u1', 'u3')):
        _point(f'p{i}', u, now - H)
    _point('p9', 'u0', now - 2 * H, verified='vérifié', verified_at=now)
    pid = rp.creer_plan(_plan(), 'essai')
    s = jobs.run_inline('reprise-test', f'reprise:{pid}', 'ERP', 'essai', {'plan_id': pid})
    r = json.loads(s['result'])
    assert s['state'] == 'réussie' and r['ok'] and [x['state'] for x in r['steps']] == ['ok', 'ok', 'ok']
    assert [x[0] for x in lances] == ['u3', 'u0', 'u1']                 # ordre des groupes
    assert ('u0', 'p9') in lances                                       # point vérifié repris en priorité
    p = db.one('SELECT * FROM reprise_plan WHERE id=?', (pid,))
    assert p['last_test_ok'] == 1 and p['last_rto_s'] is not None and p['last_test_session'] == s['id']
    echecs.add('u0')
    s = jobs.run_inline('reprise-test', f'reprise:{pid}', 'ERP', 'essai', {'plan_id': pid})
    r = json.loads(s['result'])
    assert [x['state'] for x in r['steps']] == ['ok', 'échec', 'ignorée']    # dépendance en échec : non lancée
    assert db.one('SELECT last_test_ok FROM reprise_plan WHERE id=?', (pid,))['last_test_ok'] == 0
    assert db.one("SELECT 1 FROM alert WHERE kind='reprise'")


def test_reprise_orchestree_sur_la_cible(base, faux_tests, monkeypatch):
    _, lances = faux_tests
    for i, u in enumerate(('u0', 'u1', 'u3')):
        _point(f'p{i}', u, time.time() - H)
    from kastel import reip
    appels = []
    monkeypatch.setattr(reip, 'apres_reprise', lambda ctx, u, moid, origine, fixe, reseau: appels.append(
        (u, moid, fixe and fixe['address'], reseau)) or {'id': 'j1', 'state': 'appliqué'})
    pid = rp.creer_plan(_plan(), 'essai')
    s = jobs.run_inline('reprise', f'reprise:{pid}', 'ERP', 'essai', {'plan_id': pid})
    # adresse fixée par le plan appliquée dans l'invité de la VM restaurée (reip.py), pas laissée au runbook
    assert s['state'] == 'réussie' and "changement d'adresse appliqué" in s['log']
    assert any(a[2] == '10.20.0.11' and a[1].startswith('vm-9') for a in appels)
    ses = db.q("SELECT * FROM session WHERE kind='faux-test' ORDER BY created")
    assert {x['target_name'] for x in ses} == {'dc-01-pra', 'sql-01-pra', 'web-01-pra'}
    assert json.loads(ses[0]['params'])['host'] == 'esx-b-01' and json.loads(ses[0]['params'])['power_on'] is True
    assert db.one('SELECT last_run FROM reprise_plan WHERE id=?', (pid,))['last_run']


# ======================================================================================== fichier de configuration
def test_fichier_de_configuration_aller_retour(base):
    from kastel import configfile as cf
    rp.modifier_niveau('gold', {'rto_hours': 2, 'repository_id': 'r1', 'offsite_repository_id': 'r2'}, 'essai')
    rp.assurer_sla('gold', 'essai')
    db.set_setting('reprise_interdictions', rp.valider_interdictions(
        [{'name': 'Paie', 'days': [4], 'start': '22:00', 'end': '02:00', 'levels': ['gold']}]))
    db.x("UPDATE vm SET sla_id=? WHERE uuid='u0'", (rp.sla_du_niveau('gold')['id'],))
    rp.modifier_vm('u0', {'pca': True, 'pca_target': {'host': 'esx-b-01', 'vcenter_id': 'v1'},
                          'exception': {'level': 'silver', 'reason': 'migration', 'until': time.time() + J}}, 'essai')
    rp.creer_plan(_plan(), 'essai')
    d = cf.export_dict()
    rec = d['recovery']
    assert rec['levels']['gold'] == {'rto_hours': 2, 'repository': 'depot', 'offsite_repository': 'horssite'}
    assert rec['blackout_windows'][0]['name'] == 'Paie'
    assert rec['vms'][0]['vm'] == 'sql-01' and rec['vms'][0]['pca_target']['vcenter'] == '192.0.2.10'
    assert rec['plans'][0]['steps'][1] == {'vm': 'sql-01', 'order': 2, 'delay_s': 0, 'depends_on': ['dc-01']}
    gold = next(s for s in d['slas'] if s['name'] == 'Gold')
    assert gold['recovery']['level'] == 'gold' and gold['recovery']['offsite_repository'] == 'horssite'
    cfg = cf.validate(d)
    assert cf.preview(cfg) == []                                        # rien à changer sur la même appliance
    # appliqué sur une base vidée de ces objets : tout revient
    db.x('DELETE FROM reprise_plan')
    db.x('DELETE FROM reprise_vm')
    db.x("UPDATE vm SET sla_id=?, sla_source='VM' WHERE uuid='u0'", (rp.sla_du_niveau('gold')['id'],))
    db.set_setting('reprise_niveaux', {})
    db.set_setting('reprise_interdictions', [])
    r = cf.apply(cfg, None, 'essai')
    assert 'plan ERP créé' in r['applied'] and rp.niveaux()['gold']['rto_hours'] == 2
    assert rp.interdictions()[0]['name'] == 'Paie' and rp.ligne_vm('u0')['pca_target']['host'] == 'esx-b-01'
    assert rp.ligne_vm('u0')['exception']['level'] == 'silver'


def test_fichier_vm_absente_passee(base):
    from kastel import configfile as cf
    cfg = cf.validate({'format': 'kastel-config', 'version': 1, 'recovery': {
        'vms': [{'vm': 'absente', 'pca': True}], 'plans': [{'name': 'P', 'steps': [{'vm': 'absente'}]}]}})
    r = cf.apply(cfg, None, 'essai')
    assert any('absente' in x for x in r['applied']) and not db.q('SELECT * FROM reprise_plan')
    with pytest.raises(Exception, match='dépend'):
        cf.validate({'format': 'kastel-config', 'version': 1, 'recovery': {'plans': [
            {'name': 'P', 'steps': [{'vm': 'a', 'order': 1, 'depends_on': ['b']}, {'vm': 'b', 'order': 2}]}]}})


# ============================================================================================== API
@pytest.fixture()
def api(base, monkeypatch):

    role = {'r': 'admin'}
    simuler(monkeypatch, role)
    monkeypatch.setattr(auth, 'require_reauth', lambda u, t, jetons=True: None)
    monkeypatch.setattr(sla, 'sync', lambda vc, log=None: {'vms': 4, 'protected': 1, 'tags_changed': 0})
    c = navigateur()
    c.role = role
    return c


def test_api_niveaux_affectation_vm_dossiers(api):
    lv = api.get('/api/v1/reprise/levels').json()
    assert [x['level'] for x in lv] == ['bronze', 'silver', 'gold', 'platinum'] and lv[2]['label'] == 'Gold'
    r = api.put('/api/v1/reprise/levels/silver', json={'frequency_hours': 12, 'rpo_hours': 6})
    assert r.status_code == 400 and 'RPO' in r.json()['detail']
    assert api.put('/api/v1/reprise/levels/silver', json={'rto_hours': 3}).json()['rto_hours'] == 3
    r = api.post('/api/v1/reprise/assign', json={'level': 'silver', 'vcenter_id': 'v1', 'kind': 'name',
                                                  'ref': 'web-*', 'label': 'web-*'})
    assert r.status_code == 200 and r.json()['sla_id']
    e = api.post('/api/v1/reprise/estimate', json={'level': 'silver', 'vcenter_id': 'v1', 'kind': 'name',
                                                    'ref': 'web-*'}).json()
    assert e['vms'] == 2
    e = api.post('/api/v1/reprise/estimate', json={'level': 'gold', 'vcenter_id': 'v1', 'kind': 'folder',
                                                    'ref': 'group-v9'}).json()
    assert e['vms'] == 3                                                # dossier et sous-dossiers
    db.x("UPDATE vm SET sla_id=? WHERE uuid='u1'", (rp.sla_du_niveau('silver')['id'],))
    d = api.get('/api/v1/reprise/vms/u1').json()
    assert d['level'] == 'silver' and 'conformity' in d and len(d['rule_32110']) == 5
    assert api.get('/api/v1/reprise/vms/zz').status_code == 404
    r = api.put('/api/v1/reprise/vms/u1', json={'pca': True, 'pca_target': {'host': 'esx-b-01'}})
    assert r.json()['pca']['requested'] is True and r.json()['pca']['target'] == {'host': 'esx-b-01'}
    f = api.get('/api/v1/reprise/folders').json()
    assert f['total']['vms'] == 4 and any(x['path'] == 'DC1/Prod' for x in f['folders'])
    rep = api.get('/api/v1/reprise/report').json()
    assert len(rep['vms']) == 4 and len(rep['levels']) == 4


def test_api_plans_et_droits(api, faux_tests):
    r = api.post('/api/v1/reprise/plans', json=_plan())
    assert r.status_code == 200
    pid = r.json()['id']
    assert api.get('/api/v1/reprise/plans').json()[0]['name'] == 'ERP'
    assert api.post(f'/api/v1/reprise/plans/{pid}/run', json={'confirm': 'erp'}).status_code == 400
    assert api.post(f'/api/v1/reprise/plans/{pid}/run', json={'confirm': 'ERP'}).json()['session']
    assert api.post(f'/api/v1/reprise/plans/{pid}/test').status_code == 400          # déjà en cours
    assert api.put('/api/v1/reprise/windows', json={'windows': [{'name': 'Paie', 'days': [9], 'start': '01:00',
                                                                 'end': '02:00'}]}).status_code == 400
    api.role['r'] = 'operator'
    assert api.post(f'/api/v1/reprise/plans/{pid}/run', json={'confirm': 'ERP'}).status_code == 403
    assert api.put('/api/v1/reprise/levels/gold', json={'rto_hours': 2}).status_code == 403
    assert api.post('/api/v1/reprise/assign', json={'level': 'bronze', 'vcenter_id': 'v1', 'kind': 'vm',
                                                     'ref': 'vm-3'}).status_code == 403  # 1er usage du niveau
    api.role['r'] = 'reader'
    assert api.post(f'/api/v1/reprise/plans/{pid}/test').status_code == 403
    assert api.get('/api/v1/reprise/folders').status_code == 200


# ======================================================================================== profondeur 2 (non construit)
def test_niveau_par_pool_de_ressources(base):
    """Une VM hérite du niveau de son pool (le plus proche, sous-pools compris) ; exception par VM prioritaire ;
    estimation par pool depuis les pools relevés à l'inventaire."""
    inv = [{'moid': 'vm-0', 'name': 'sql-01', 'parent': 'group-v10', 'pool': 'resgroup-21'},
           {'moid': 'vm-1', 'name': 'web-01', 'parent': 'group-v10', 'pool': 'resgroup-20'},
           {'moid': 'vm-2', 'name': 'web-02', 'parent': 'group-v11', 'pool': 'resgroup-8'},
           {'moid': 'vm-3', 'name': 'dc-01', 'parent': 'group-v12', 'pool': 'resgroup-21'}]
    pools = {'resgroup-8': None, 'resgroup-20': 'resgroup-8', 'resgroup-21': 'resgroup-20'}
    a = [{'kind': 'pool', 'ref': 'resgroup-20', 'sla_id': 'gold', 'label': 'DC1/C1/Prod'},
         {'kind': 'pool', 'ref': 'resgroup-8', 'sla_id': 'bronze', 'label': 'DC1/C1'},
         {'kind': 'folder', 'ref': 'group-v11', 'sla_id': 'silver', 'label': 'DC1/Prod/Web'},
         {'kind': 'vm', 'ref': 'vm-3', 'sla_id': 'platinum', 'label': 'dc-01'}]
    r = sla.resolve(inv, {'group-v10': 'group-v9', 'group-v11': 'group-v9', 'group-v12': 'group-v9'}, {}, a, pools)
    assert r['vm-0'] == ('gold', 'pool DC1/C1/Prod')                      # sous-pool : niveau du pool parent
    assert r['vm-1'] == ('gold', 'pool DC1/C1/Prod')
    assert r['vm-2'] == ('bronze', 'pool DC1/C1')                         # pool avant dossier
    assert r['vm-3'][0] == 'platinum'                                     # exception par VM
    with pytest.raises(sla.SlaError, match='pool'):
        sla.assign(None, 'v1', 'pool', 'group-v10', 'x', 'essai')
    db.x("INSERT INTO vm_pool(vcenter_id, moid, path, parent, kind, seen) VALUES('v1','resgroup-8','DC1/C1',NULL,"
         "'cluster',1), ('v1','resgroup-20','DC1/C1/Prod','resgroup-8','pool',1)")
    db.x("UPDATE vm SET pool='resgroup-20' WHERE uuid IN ('u0','u1')")
    db.x("UPDATE vm SET pool='resgroup-8' WHERE uuid='u2'")
    from kastel import configfile as cf
    a = cf.Assignment(sla='Gold', vcenter='192.0.2.10', kind='pool', target='DC1/C1/Prod')
    assert cf.resolve_target(a, [], [], [], [{'moid': 'resgroup-20', 'path': 'DC1/C1/Prod'}]) == ('pool', 'resgroup-20')


def test_api_pool_hors_site_pca_et_adresses(api):
    e = api.post('/api/v1/reprise/estimate', json={'level': 'gold', 'vcenter_id': 'v1', 'kind': 'pool',
                                                    'ref': 'resgroup-8'}).json()
    assert e['vms'] == 0
    db.x("INSERT INTO vm_pool(vcenter_id, moid, path, parent, kind, seen) VALUES('v1','resgroup-8','DC1/C1',NULL,"
         "'cluster',1), ('v1','resgroup-20','DC1/C1/Prod','resgroup-8','pool',1)")
    db.x("UPDATE vm SET pool='resgroup-20' WHERE uuid IN ('u0','u1')")
    e = api.post('/api/v1/reprise/estimate', json={'level': 'gold', 'vcenter_id': 'v1', 'kind': 'pool',
                                                    'ref': 'resgroup-8'}).json()
    assert e['vms'] == 2
    r = api.post('/api/v1/reprise/offsite/targets', json={'name': 'site-c', 'kind': 'depot', 'repository_id': 'r2'})
    assert r.status_code == 200
    tid = r.json()['id']
    assert api.post('/api/v1/reprise/offsite/targets', json={'name': 'x', 'kind': 's3',
                                                              'endpoint': 'http://s3.test'}).status_code == 400
    assert api.put('/api/v1/reprise/levels/gold', json={'repository_id': 'r1', 'offsite_target_id': tid,
                                                         'offsite_keep_days': 60}).json()['offsite_keep_days'] == 60
    t = api.get('/api/v1/reprise/offsite/targets').json()
    assert t[0]['name'] == 'site-c' and t[0]['copies'] == 0
    assert api.delete(f'/api/v1/reprise/offsite/targets/{tid}').status_code == 400   # utilisée par Gold
    r = api.put('/api/v1/reprise/pca/u0', json={'host': 'esx-b-01', 'datastore': 'ds-b', 'test_network': 'isole'})
    assert r.status_code == 200 and r.json()['state'] == 'inventoriee'
    assert api.get('/api/v1/reprise/pca').json()[0]['vm_name'] == 'sql-01'
    r = api.post('/api/v1/reprise/pca/u0/cutover', json={'confirm': 'pas-le-nom'})
    assert r.status_code == 400 and 'retaper' in r.json()['detail']
    assert api.post('/api/v1/reprise/pca/u0/effacer', json={}).status_code == 404
    r = api.put('/api/v1/reprise/reip/rules', json={'rules': [{'name': 'web', 'source': '10.1.20.0/24',
                                                               'target': '10.2.20.0/24'}]})
    assert r.status_code == 200 and api.get('/api/v1/reprise/reip/rules').json()[0]['target'] == '10.2.20.0/24'
    assert api.put('/api/v1/reprise/reip/rules', json={'rules': [{'name': 'x', 'source': '10.1.20.0/24',
                                                                  'target': '10.2.0.0/16'}]}).status_code == 400

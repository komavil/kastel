"""Hyper-V : fonctions pures, enrôlement et jeton des agents, canal des commandes (longue interrogation)."""
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from compte import compte, entrer, navigateur
from kastel import config, db, hyperv

PW = 'motdepasse-essai-12'
VM1 = '11111111-2222-3333-4444-555555555555'
VM2 = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'


def test_blocs_alignes():
    cs = 1 << 20
    cap = 10 * cs + 4096
    assert hyperv.aligned_runs([[5, 1]], cap, cs) == [[0, cs]]
    assert hyperv.aligned_runs([[cs - 1, 2], [3 * cs, 10]], cap, cs) == [[0, 2 * cs], [3 * cs, cs]]
    assert hyperv.aligned_runs([[10 * cs + 1, 1 << 40]], cap, cs) == [[10 * cs, 4096]]
    assert hyperv.aligned_runs([[cap, 5], [0, 0]], cap, cs) == []
    assert hyperv.aligned_runs([[0, cap]], cap, cs) == [[0, cap]]


def test_cles_de_disque():
    assert hyperv.disk_key({'controller_type': 'SCSI', 'controller_number': 0, 'controller_location': 1}) == 2001
    assert hyperv.disk_key({'controller_type': 'IDE', 'controller_number': 1, 'controller_location': 0}) == 1100
    with pytest.raises(hyperv.HvError):
        hyperv.disk_key({'controller_type': 'NVMe', 'controller_number': 0, 'controller_location': 0})
    assert hyperv.is_hv(hyperv.vm_uuid(VM1.upper())) and hyperv.vm_uuid(VM1.upper()) == 'hv-' + VM1


def test_resolution_sla():
    vms = [{'id': VM1, 'notes': 'base compta #kastel-or'}, {'id': VM2, 'notes': ''},
           {'id': '99999999-2222-3333-4444-555555555555', 'notes': '#kastel-inconnu'}]
    slas = {'or': 's-or', 'argent': 's-ag'}
    a = [{'kind': 'hv-host', 'ref': 'hv-01a', 'sla_id': 's-ag', 'label': 'hv-01a'}]
    r = hyperv.sla_resolve(vms, 'HV-01A', None, a, slas)
    assert r[VM1] == ('s-or', 'étiquette #kastel-or')
    assert r[VM2] == ('s-ag', 'hôte HV-01A')
    a.append({'kind': 'hv-vm', 'ref': VM1, 'sla_id': 's-ag', 'label': 'x'})
    assert hyperv.sla_resolve(vms, 'autre', 'clu', a, slas)[VM1] == ('s-ag', 'VM')
    assert VM2 not in hyperv.sla_resolve(vms, 'autre', None, a, slas)
    a.append({'kind': 'hv-cluster', 'ref': 'clu', 'sla_id': 's-or', 'label': 'clu'})
    assert hyperv.sla_resolve(vms, 'autre', 'CLU', a, slas)[VM2] == ('s-or', 'cluster CLU')
    assert hyperv.sla_tag('Or Plus') == '#kastel-or-plus'


def test_rct_par_disque():
    v = 'Microsoft:E195E7DB-1A77\\13C86339-A157'
    disks = [{'key': 2000, 'id': v + '\\0\\0\\D', 'info': {'rct_id': 'x'}},
             {'key': 2001, 'id': 'Microsoft:AUTRE-ID\\13c86339-a157' + '\\0\\1\\D', 'info': {'rct_id': 'y'}}]
    ref = {'disk_ids': [v + '\\0\\1\\L', v + '\\0\\0\\L'], 'rct_ids': ['rct-b', 'rct-a']}
    assert hyperv.rct_for_disks(disks, ref) == {2000: 'rct-a', 2001: 'rct-b'}
    assert hyperv.rct_for_disks(disks, None) == {2000: 'x', 2001: 'y'}
    assert hyperv.rct_for_disks([{'key': 1, 'info': {}}], {'rct_ids': ['r']}) == {1: 'r'}
    assert hyperv.heartbeat_ok('OkApplicationsUnknown') and not hyperv.heartbeat_ok('NoContact')


@pytest.fixture()
def env(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'VAR', str(tmp_path))
    hyperv.init()
    compte('kastel-admin', PW, 'admin')
    from kastel.app import app
    c = navigateur(app)
    assert entrer(c).status_code == 200
    return c, app


INV = {'host': 'KASTEL-HV-01A', 'cluster': None, 'os': 'Windows Server 2025', 'switches': [
    {'name': 'kastel-interne', 'type': 'Internal'}, {'name': 'isole', 'type': 'Private'}],
    'vms': [{'id': VM1, 'name': 'compta', 'state': 'Running', 'generation': 2, 'heartbeat': 'OkApplicationsUnknown',
             'notes': '#kastel-or', 'integration': []},
            {'id': VM2, 'name': 'web', 'state': 'Off', 'generation': 1, 'heartbeat': 'NoContact', 'notes': ''}]}


def test_enrolement_jeton_et_inventaire(env):
    c, app = env
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1','d','nfs','s','/e',0)")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created) "
         "VALUES('s-or','or',24,7,30,'r1',0)")
    e = hyperv.create_enrolment('kastel-admin')
    ag = TestClient(app, base_url='https://testserver')
    assert ag.post('/api/v1/hyperv/agent/enroll', json={'token': 'kev1.faux-jeton', 'host': 'h'}).status_code == 403
    r = ag.post('/api/v1/hyperv/agent/enroll', json={'token': e['token'], 'host': 'KASTEL-HV-01A', 'version': '0.4.0'})
    assert r.status_code == 200
    tok = r.json()['token']
    # jeton d'enrôlement à usage unique
    assert ag.post('/api/v1/hyperv/agent/enroll', json={'token': e['token'], 'host': 'x'}).status_code == 403
    assert ag.get('/api/v1/hyperv/agent/poll?wait=0').status_code == 401
    ag.headers['authorization'] = 'Bearer ' + r.json()['agent_id'] + '.faux'
    assert ag.get('/api/v1/hyperv/agent/poll?wait=0').status_code == 401
    ag.headers['authorization'] = 'Bearer ' + tok
    assert ag.get('/api/v1/hyperv/agent/poll?wait=0').status_code == 204
    r = ag.post('/api/v1/hyperv/agent/inventory', json=INV)
    assert r.status_code == 200 and r.json() == {'vms': 2, 'protected': 1}
    v = db.one('SELECT * FROM vm WHERE uuid=?', ('hv-' + VM1,))
    assert (v['name'], v['sla_id'], v['power'], v['host']) == ('compta', 's-or', 'poweredOn', 'KASTEL-HV-01A')
    lst = c.get('/api/v1/hyperv/agents').json()['agents']
    assert lst[0]['online'] and lst[0]['vms'] == 2 and lst[0]['protected'] == 1
    # affectation par hôte : la seconde VM est protégée aussi
    r = c.post('/api/v1/hyperv/assignments', json={'sla_id': 's-or', 'kind': 'hv-host', 'ref': 'KASTEL-HV-01A'})
    assert r.status_code == 200
    assert db.one('SELECT sla_id, sla_source FROM vm WHERE uuid=?', ('hv-' + VM2,)) == {
        'sla_id': 's-or', 'sla_source': 'hôte KASTEL-HV-01A'}
    # commutateur de test : privé seulement
    aid = lst[0]['id']
    assert c.put(f'/api/v1/hyperv/agents/{aid}/test-switch', json={'switch': 'kastel-interne'}).status_code == 400
    assert c.put(f'/api/v1/hyperv/agents/{aid}/test-switch', json={'switch': 'isole'}).status_code == 200
    # VM disparue de l'inventaire : retirée
    inv = json.loads(json.dumps(INV))
    inv['vms'] = inv['vms'][:1]
    ag.post('/api/v1/hyperv/agent/inventory', json=inv)
    assert not db.one('SELECT 1 FROM vm WHERE uuid=?', ('hv-' + VM2,))
    # réenrôlement du même hôte : même agent, ancien jeton refusé
    e2 = hyperv.create_enrolment('kastel-admin')
    r2 = TestClient(app, base_url='https://testserver').post(
        '/api/v1/hyperv/agent/enroll', json={'token': e2['token'], 'host': 'kastel-hv-01a'})
    assert r2.json()['agent_id'] == aid
    assert ag.get('/api/v1/hyperv/agent/poll?wait=0').status_code == 401


def test_canal_des_commandes(env):
    c, app = env
    e = hyperv.create_enrolment('kastel-admin')
    ag = TestClient(app, base_url='https://testserver')
    r = ag.post('/api/v1/hyperv/agent/enroll', json={'token': e['token'], 'host': 'hv-02a'}).json()
    ag.headers['authorization'] = 'Bearer ' + r['token']
    out = {}

    def appel():
        try:
            out['r'] = hyperv.BUS.call(r['agent_id'], 'ping', {'x': 1}, timeout=20)
        except Exception as ex:  # noqa: BLE001
            out['e'] = ex
    th = threading.Thread(target=appel)
    th.start()
    cmd = None
    t0 = time.time()
    while cmd is None and time.time() - t0 < 10:
        rr = ag.get('/api/v1/hyperv/agent/poll?wait=2')
        cmd = rr.json() if rr.status_code == 200 else None
    assert cmd['op'] == 'ping' and cmd['params'] == {'x': 1}
    assert ag.post(f'/api/v1/hyperv/agent/result/{cmd["id"]}', json={'ok': True, 'result': {'pong': 1}}).json() == {
        'accepted': True}
    th.join(10)
    assert out == {'r': {'pong': 1}}
    # erreur de l'agent : remontée telle quelle
    th = threading.Thread(target=appel)
    th.start()
    cmd = None
    while cmd is None:
        rr = ag.get('/api/v1/hyperv/agent/poll?wait=2')
        cmd = rr.json() if rr.status_code == 200 else None
    ag.post(f'/api/v1/hyperv/agent/result/{cmd["id"]}', json={'ok': False, 'error': 'VM introuvable'})
    th.join(10)
    assert 'VM introuvable' in str(out['e'])
    # flux inattendu refusé
    assert ag.post('/api/v1/hyperv/agent/stream/c-inconnu', content=b'KFRAMES1').status_code == 404
    # agent hors ligne : refus immédiat
    db.x('UPDATE hv_agent SET last_seen=1')
    with pytest.raises(hyperv.HvError, match='hors ligne'):
        hyperv.BUS.call(r['agent_id'], 'ping', {}, timeout=5)


def test_remise_perdue_renvoyee(env, monkeypatch):
    c, app = env
    monkeypatch.setattr(hyperv, 'REDELIVER_S', 0)
    e = hyperv.create_enrolment('kastel-admin')
    ag = TestClient(app, base_url='https://testserver')
    r = ag.post('/api/v1/hyperv/agent/enroll', json={'token': e['token'], 'host': 'hv-03a'}).json()
    ag.headers['authorization'] = 'Bearer ' + r['token']
    out = {}
    th = threading.Thread(target=lambda: out.update(r=hyperv.BUS.call(r['agent_id'], 'ping', {}, timeout=20)))
    th.start()
    first = None
    while first is None:
        rr = ag.get('/api/v1/hyperv/agent/poll?wait=2&running=')
        first = rr.json() if rr.status_code == 200 else None
    # l'agent a redémarré sans la recevoir : elle ne figure pas dans ses commandes en cours → renvoyée
    time.sleep(0.05)
    again = ag.get('/api/v1/hyperv/agent/poll?wait=2&running=').json()
    assert again['id'] == first['id']
    # reçue cette fois (annoncée en cours) : plus renvoyée
    assert ag.get(f'/api/v1/hyperv/agent/poll?wait=0&running={first["id"]}').status_code == 204
    ag.post(f'/api/v1/hyperv/agent/result/{first["id"]}', json={'ok': True, 'result': {'v': 2}})
    th.join(10)
    assert out == {'r': {'v': 2}}


def test_manifeste_garde_le_modele_de_demarrage_securise():
    # régression du banc : « firmware » écrasé par « efi » → VM Linux restaurée avec le modèle MicrosoftWindows,
    # refusée au démarrage (« The signed image's hash is not allowed (DB) »)
    cfg = {'generation': 2, 'cpu': 2, 'memory_startup': 2 << 30,
           'firmware': {'secure_boot': 'On', 'template': 'MicrosoftUEFICertificateAuthority'}}
    disks = [{'key': 2000, 'label': 'SCSI 0:0', 'capacity': 1 << 30, 'controller_type': 'SCSI',
              'controller_number': 0, 'controller_location': 0, 'path': 'x'}]
    m = hyperv.manifest_vm(cfg, disks, 'HV-01A')
    assert m['firmware'] == 'efi' and m['memory_mb'] == 2048 and m['num_cpu'] == 2
    assert m['hv_firmware'] == {'secure_boot': 'On', 'template': 'MicrosoftUEFICertificateAuthority'}
    assert m['disks'] == [{k: v for k, v in disks[0].items() if k != 'path'}]
    assert hyperv.manifest_vm({'generation': 1}, [], 'h')['firmware'] == 'bios'

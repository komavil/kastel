"""Source Proxmox VE (0.4.0) : fonctions pures (configuration, disques, cartes, SLA, restauration), table et
affectations, fichier kastel-config (aller-retour), routes de l'API et aiguillage des sessions (sans Proxmox VE)."""
import json

import pytest

from compte import navigateur, simuler
from kastel import auth, config, configfile as cf, proxmox as px

CFG_VM = {
    'name': 'web-01', 'ostype': 'l26', 'cores': 2, 'sockets': 1, 'memory': 2048, 'agent': 'enabled=1,fstrim_cloned_disks=0',
    'scsihw': 'virtio-scsi-single', 'boot': 'order=scsi0', 'digest': 'abc', 'vmgenid': 'x', 'meta': 'creation-qemu=11',
    'scsi0': 'local-lvm:vm-101-disk-0,iothread=1,size=16G',
    'scsi1': 'kastel-qcow:101/vm-101-disk-0.qcow2,iothread=1,size=4G',
    'ide2': 'local-lvm:vm-101-cloudinit,media=cdrom',
    'ide0': 'none,media=cdrom',
    'efidisk0': 'local-lvm:vm-101-disk-2,efitype=4m,size=4M',
    'net0': 'virtio=BC:24:11:04:55:A9,bridge=vmbr1,firewall=1',
    'smbios1': 'uuid=03bc2234-7b19-44f4-b249-0a742f8d7dae',
    'description': 'VM web',
}


def test_disques_et_cles():
    d = px.vm_disks(CFG_VM)
    assert [x['label'] for x in d] == ['scsi0', 'scsi1', 'efidisk0']
    assert [x['key'] for x in d] == [300, 301, 500]
    assert d[0]['storage'] == 'local-lvm' and d[0]['size_hint'] == 16 << 30
    assert d[1]['volume'] == 'kastel-qcow:101/vm-101-disk-0.qcow2'
    with pytest.raises(px.PveError):
        px.disk_key('nvme0')
    assert px.parse_prop('local-lvm:vm-1-disk-0,discard=on,size=8G') == ('local-lvm:vm-1-disk-0',
                                                                       {'discard': 'on', 'size': '8G'})
    assert px.size_bytes('1.5G') == 3 << 29 and px.size_bytes('') == 0


def test_agent_qemu():
    assert px.agent_enabled(CFG_VM) and px.agent_enabled({'agent': '1'})
    assert px.agent_enabled({'agent': '1,fstrim_cloned_disks=1'})
    assert not px.agent_enabled({}) and not px.agent_enabled({'agent': 'enabled=0'}) and not px.agent_enabled({'agent': '0'})


def test_cartes():
    n = px.vm_nics(CFG_VM)
    assert n == [{'label': 'net0', 'type': 'virtio', 'network': 'vmbr1', 'mac': 'BC:24:11:04:55:A9', 'tag': None,
                  'firewall': '1'}]
    c = px.ct_nics({'net0': 'name=eth0,bridge=vmbr1,hwaddr=BC:24:11:0B:76:4B,ip=10.87.1.21/24,type=veth'})
    assert c[0]['mac'] == 'BC:24:11:0B:76:4B' and c[0]['ip'] == '10.87.1.21/24'


def test_parametres_de_restauration():
    sizes = {'scsi0': 16 << 30, 'scsi1': (4 << 30) - 1, 'efidisk0': 4 << 20}
    p = px.restore_params(CFG_VM, 'web-01-r', 'local-lvm', 'vmbr9', False, False, sizes, 'Restaurée par kastel.')
    assert p['name'] == 'web-01-r'
    assert p['scsi0'] == 'local-lvm:16,iothread=1' and p['scsi1'] == 'local-lvm:4,iothread=1'
    assert p['efidisk0'] == 'local-lvm:1,efitype=4m'
    assert p['ide2'] == 'local-lvm:cloudinit' and p['ide0'] == 'none,media=cdrom'
    assert p['net0'] == 'virtio,bridge=vmbr9,firewall=1,link_down=1'      # nouvelle MAC, carte coupée
    assert 'smbios1' not in p                                               # nouvel UUID SMBIOS
    for k in ('digest', 'meta'):
        assert k not in p
    assert p['vmgenid'] == '1'                  # nouveau VM-Generation ID généré par Proxmox VE (anti-retour USN)
    assert p['description'].endswith('Restaurée par kastel.')
    q = px.restore_params(CFG_VM, 'web-01', 'ssd', None, True, True, sizes, 'n')
    assert q['net0'] == 'virtio=BC:24:11:04:55:A9,bridge=vmbr1,firewall=1'
    assert q['smbios1'] == 'uuid=03bc2234-7b19-44f4-b249-0a742f8d7dae'


def test_resolution_des_sla():
    guests = [{'vmid': 101, 'type': 'qemu', 'tags': 'web;prod'}, {'vmid': 102, 'type': 'qemu', 'pool': 'compta'},
              {'vmid': 201, 'type': 'lxc', 'tags': 'kastel-argent'}, {'vmid': 300, 'type': 'qemu'},
              {'vmid': 301, 'type': 'qemu', 'tags': 'prod', 'pool': 'compta'}]
    assign = [{'kind': 'pve-tag', 'ref': 'prod', 'sla_id': 's-or', 'label': 'prod'},
              {'kind': 'pve-pool', 'ref': 'compta', 'sla_id': 's-bronze', 'label': 'compta'},
              {'kind': 'pve-guest', 'ref': '301', 'sla_id': 's-argent', 'label': '301'}]
    r = px.sla_resolve(guests, assign, {'argent': 's-argent'})
    assert r[101] == ('s-or', 'étiquette prod')
    assert r[102] == ('s-bronze', 'pool compta')
    assert r[201] == ('s-argent', 'étiquette kastel-argent')
    assert 300 not in r
    assert r[301] == ('s-argent', 'VM')                                     # invité avant étiquette et pool
    assert px.sla_tag('Or Premium') == 'kastel-or-premium'


def test_noeuds_qemu():
    qb = [{'device': '', 'qdev': '/machine/peripheral/scsi0/virtio-backend', 'inserted': {
        'node-name': 'drive-scsi0', 'image': {'virtual-size': 17179869184},
        'dirty-bitmaps': [{'name': 'kastel-20261226T100000Z'}]}},
          {'device': 'drive-ide2', 'qdev': 'ide2', 'inserted': None}]
    b = px.block_nodes(qb)
    assert b == {'scsi0': {'node': 'drive-scsi0', 'device': 'drive-scsi0', 'size': 17179869184,
                           'bitmaps': ['kastel-20261226T100000Z']}}
    assert px.qmp_ok([{'ok': True, 'return': {}}], 'x') == [{}]
    with pytest.raises(px.PveError, match='transaction'):
        px.qmp_ok([{'error': 'bitmap absente'}], 'transaction')


def test_validation_du_cluster():
    ok = {'name': 'pve lab', 'host': '192.0.2.10', 'token_id': 'kastel@pve!kastel',
          'fingerprint': ':'.join(['ab'] * 32)}
    d = px.valider(ok)
    assert d['fingerprint'] == ':'.join(['AB'] * 32) and d['port'] == 8006 and d['ssh_user'] == 'root'
    assert d['work_dir'] == '/var/tmp/kastel' and d['transfer_storage'] == 'local'
    for k, v, msg in (('token_id', 'root@pam', 'jeton'), ('host', 'a b', 'adresse'),
                      ('work_dir', '/var/../etc', 'dossier'), ('test_bridge', 'vmbr 1', 'pont'),
                      ('fingerprint', 'AB:CD', 'empreinte')):
        with pytest.raises(px.PveError, match=msg):
            px.valider({**ok, k: v})


def _cluster(db, cid='p1', name='pve-lab'):
    nodes = {'pve-01a': {'ip': '192.0.2.10', 'host_fp': 'SHA256:' + 'A' * 43,
                         'host_key': '192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'B' * 43}}
    db.x('INSERT INTO pve_cluster(id, name, host, port, token_id, fingerprint, nodes, created) '
         'VALUES(?,?,?,?,?,?,?,1)', (cid, name, '192.0.2.10', 8006, 'kastel@pve!kastel', ':'.join(['AB'] * 32),
                                     json.dumps(nodes)))
    db.write_secret(f'pve-token-{cid}', '0f0e0d0c-0b0a-4908-8706-050403020100')


def test_config_aller_retour(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    db = fresh_db
    db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES('r1','depot-a','nfs',"
         "'192.0.2.40','/srv/kstore/depot','',1)")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created) "
         "VALUES('s1','Or',24,14,0,'r1',1)")
    _cluster(db)
    from kastel import sla
    sla.assign('s1', 'p1', 'pve-tag', 'prod', 'prod', 'test')
    sla.assign('s1', 'p1', 'pve-guest', '101', '101', 'test')
    avant = cf.export_dict('phrase-de-passe-exemple')
    assert avant['proxmox'][0]['nodes'][0]['name'] == 'pve-01a'
    assert {(a['kind'], a['target']) for a in avant['proxmox_assignments']} == {('tag', 'prod'), ('guest', '101')}
    txt = cf.dump_yaml(avant)
    assert '0f0e0d0c' not in txt                                           # secret du jeton chiffré
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'neuve.db'))
    monkeypatch.setattr(config, 'SECRET_KEY', str(tmp_path / 'neuve.key'))
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    db.init()
    db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES('rX','depot-a','nfs',"
         "'192.0.2.40','/srv/kstore/depot','',1)")
    cfg = cf.load(txt)
    r = cf.apply(cfg, 'phrase-de-passe-exemple', 'test')
    assert any('Proxmox VE pve-lab ajouté' in x for x in r['applied'])
    c = db.one('SELECT * FROM pve_cluster')
    assert db.read_secret(f'pve-token-{c["id"]}') == '0f0e0d0c-0b0a-4908-8706-050403020100'
    n = json.loads(c['nodes'])['pve-01a']
    assert n['host_fp'] and n['host_fp'].startswith('SHA256:') and n['ip'] == '192.0.2.10'
    assert open(px.known_hosts(c['id'])).read().strip() == n['host_key']
    apres = cf.export_dict()
    assert apres['proxmox'] == avant['proxmox'] and apres['proxmox_assignments'] == avant['proxmox_assignments']
    assert cf.preview(cf.load(txt)) == []


def test_config_refus():
    base = {'format': 'kastel-config', 'version': 1}
    with pytest.raises(cf.ConfigError, match='inconnu'):
        cf.validate({**base, 'proxmox_assignments': [{'sla': 'Or', 'cluster': 'x', 'kind': 'tag', 'target': 'a'}]})
    with pytest.raises(cf.ConfigError):
        cf.validate({**base, 'proxmox': [{'name': 'a', 'host': 'h', 'token_id': 'root@pam',
                                          'fingerprint': ':'.join(['AB'] * 32)}]})


def test_aiguillage_des_sessions(fresh_db, monkeypatch):
    """Sauvegarde, test, restauration d'un invité Proxmox VE : sessions Proxmox (pas vSphere)."""
    from kastel import backup, jobs, restore, verify
    db = fresh_db
    _cluster(db)
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, seen) VALUES('pve-p1-101','p1','qemu/101','web-01',1)")
    m = {'type': 'pve-vm', 'vm': {'name': 'web-01', 'disks': []}, 'pve': {'cluster': 'p1', 'vmid': 101}}
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
         "VALUES('20261226T100000Z','pve-p1-101','web-01','r1',1,'complet','applicative',?)", (json.dumps(m),))
    sub = []
    monkeypatch.setattr(jobs, 'submit', lambda kind, target, name, actor, params: sub.append((kind, target, params))
                        or 'S')
    monkeypatch.setattr(jobs, 'active_for', lambda t: None)
    backup.submit_backup('pve-p1-101', 'test')
    verify.submit('20261226T100000Z', 'test')
    restore.submit('20261226T100000Z', 'web-01-r', 'test', host='pve-01a', datastore='local-lvm', network='vmbr1')
    assert [s[0] for s in sub] == ['pve-sauvegarde', 'pve-test', 'pve-restauration']
    assert sub[2][2]['node'] == 'pve-01a' and sub[2][2]['storage'] == 'local-lvm' and sub[2][2]['bridge'] == 'vmbr1'
    with pytest.raises(px.PveError, match='nom'):
        restore.submit('20261226T100000Z', 'nom invalide', 'test')


def test_point_de_conteneur_comme_partage(fresh_db):
    from kastel import partages
    db = fresh_db
    m = {'type': 'pve-ct', 'vm': {'name': 'ct', 'disks': []}, 'pve': {'cluster': 'p1', 'vmid': 201}}
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
         "VALUES('P','pve-p1-201','ct','r1',1,'complet','snapshot',?)", (json.dumps(m),))
    assert partages.point_de('P')['vm_uuid'] == 'pve-p1-201'
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
         "VALUES('Q','pve-p1-101','vm','r1',1,'complet','brute','{\"type\": \"pve-vm\"}')")
    with pytest.raises(partages.ShareError):
        partages.point_de('Q')


@pytest.fixture()
def client(fresh_db, monkeypatch):
    simuler(monkeypatch, {'role': 'admin'})
    monkeypatch.setattr(auth, 'require_reauth', lambda u, t, jetons=True: None)
    yield navigateur()


def test_routes_api(client, fresh_db):
    """Routes de l'API sans joindre Proxmox VE : liste, validation, détail d'un cluster, affectations."""
    assert client.get('/api/v1/proxmox/clusters').json() == []
    assert client.get('/api/v1/proxmox/probe', params={'host': 'a b'}).status_code == 400
    r = client.post('/api/v1/proxmox/clusters', json={'name': 'x', 'host': '192.0.2.1', 'token_id': 'root@pam',
                                                      'fingerprint': 'AB'})
    assert r.status_code == 400 and 'jeton' in r.json()['detail']
    _cluster(fresh_db)
    d = client.get('/api/v1/proxmox/clusters/p1').json()
    assert d['name'] == 'pve-lab' and d['nodes']['pve-01a']['ip'] == '192.0.2.10' and '0f0e0d0c' not in json.dumps(d)
    assert client.post('/api/v1/proxmox/clusters/p1/assignments',
                       json={'sla_id': None, 'kind': 'pve-guest', 'ref': 'abc'}).status_code == 400
    assert client.post('/api/v1/proxmox/clusters/p1/nodes/pve-01a/trust',
                       json={'ip': '192.0.2.10', 'host_fp': 'md5:00'}).status_code == 400
    assert client.get('/api/v1/proxmox/clusters/inconnu').status_code == 400


def test_ports_proxmox():
    import json
    from kastel import ports
    lignes = json.dumps(ports.public()['fr']['lignes'], ensure_ascii=False)
    assert 'Nœuds Proxmox VE' in lignes and '8006' in lignes

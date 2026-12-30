"""Tests du contrôleur : LVM, rétention, résolution des SLA, planification, audit chaîné, recherche de fichiers."""
import struct
import time

import pytest

from compte import AUDIT
from kastel import lvmmeta, retention, scheduler, sla

LVM_TEXT = '''vg0 {
id = "aaaa"
seqno = 3
status = ["RESIZEABLE", "READ", "WRITE"]
extent_size = 8192
physical_volumes {
pv0 {
id = "AbCd-EfGh"
device = "/dev/sdb"
pe_start = 2048
pe_count = 255
}
pv1 {
id = "IjKl-MnOp"
pe_start = 2048
pe_count = 255
}
}
logical_volumes {
racine {
id = "x"
status = ["READ", "WRITE", "VISIBLE"]
segment_count = 2
segment1 {
start_extent = 0
extent_count = 10
type = "striped"
stripe_count = 1
stripes = ["pv0", 0]
}
segment2 {
start_extent = 10
extent_count = 4
type = "striped"
stripe_count = 2
stripe_size = 128
stripes = ["pv0", 10, "pv1", 0]
}
}
cache_masque {
status = ["READ"]
segment_count = 1
segment1 {
start_extent = 0
extent_count = 1
type = "striped"
stripe_count = 1
stripes = ["pv0", 50]
}
}
}
}
# commentaire
contents = "Text Format Volume Group"
'''


def test_lvm_tables():
    name, vg = lvmmeta.volume_group(LVM_TEXT)
    assert name == 'vg0'
    t, refus = lvmmeta.tranches(vg, {'AbCdEfGh': 'a', 'IjKlMnOp': 'b'})
    assert list(t) == ['racine'] and refus == []
    assert t['racine'][:4] == [('a', 2048 << 9, 81920 << 9), ('a', 83968 << 9, 65536), ('b', 2048 << 9, 65536), ('a', (83968 << 9) + 65536, 65536)]
    assert sum(n for *_, n in t['racine']) == (81920 + 32768) << 9


def test_lvm_pv_absent_et_thin():
    _, vg = lvmmeta.volume_group(LVM_TEXT)
    t, refus = lvmmeta.tranches(vg, {'AbCdEfGh': 'a'})
    assert t == {} and 'absent du point' in refus[0]
    vg['logical_volumes']['racine']['segment1']['type'] = 'thin'
    t, refus = lvmmeta.tranches(vg, {'AbCdEfGh': 'a', 'IjKlMnOp': 'b'})
    assert t == {} and 'thin' in refus[0]


def _pv_image(text: bytes) -> bytes:
    """Image minimale d'un PV LVM2 : étiquette au secteur 1, zone de métadonnées à 4096."""
    img = bytearray(1 << 20)
    lab = bytearray(512)
    lab[0:8] = b'LABELONE'
    struct.pack_into('<Q', lab, 8, 1)
    struct.pack_into('<I', lab, 20, 32)
    lab[24:32] = b'LVM2 001'
    pvh = bytearray()
    pvh += b'AbCdEfGh' + b'0' * 24
    pvh += struct.pack('<Q', 1 << 20)
    pvh += struct.pack('<QQ', 1 << 20, 0) + struct.pack('<QQ', 0, 0)          # zones de données
    pvh += struct.pack('<QQ', 4096, 65536) + struct.pack('<QQ', 0, 0)       # zones de métadonnées
    lab[32:32 + len(pvh)] = pvh
    img[512:1024] = lab
    mda = bytearray(512)
    mda[4:20] = lvmmeta.MDA_MAGIC
    struct.pack_into('<I', mda, 20, 1)
    struct.pack_into('<QQ', mda, 24, 4096, 65536)
    struct.pack_into('<QQII', mda, 40, 512, len(text), 0, 0)
    img[4096:4608] = mda
    img[4096 + 512:4096 + 512 + len(text)] = text
    return bytes(img)


def test_lvm_read_pv():
    img = _pv_image(LVM_TEXT.encode())
    r = lvmmeta.read_pv(lambda o, n: img[o:o + n])
    assert r and r['uuid'].startswith('AbCdEfGh')
    assert 'vg0' in r['text']
    assert lvmmeta.read_pv(lambda o, n: bytes(n)) is None


def _p(i, age_days, verified='non vérifié', now=1_000_000_000):
    return {'id': f'p{i}', 'created': now - age_days * 86400, 'verified': verified}


def test_retention_garde_n_derniers_et_dernier_verifie():
    now = 1_000_000_000
    pts = [_p(0, 0), _p(1, 1), _p(2, 2, 'vérifié'), _p(3, 3), _p(4, 4, 'vérifié')]
    gone = [p['id'] for p in retention.to_forget(pts, 2, 0, now)]
    assert gone == ['p3', 'p4']
    gone = [p['id'] for p in retention.to_forget(pts, 1, 4, now)]
    assert gone == ['p4']
    assert retention.to_forget(pts[:1], 0, 0, now) == []


def test_resolution_sla_priorites():
    inv = [{'moid': 'vm-1', 'parent': 'group-v10'}, {'moid': 'vm-2', 'parent': 'group-v11'},
           {'moid': 'vm-3', 'parent': 'group-v11'}, {'moid': 'vm-4', 'parent': 'group-v99'}]
    parents = {'group-v11': 'group-v10', 'group-v10': 'group-v3', 'group-v3': 'datacenter-1',
               'group-v99': 'group-v98'}
    a = [{'kind': 'folder', 'ref': 'group-v10', 'sla_id': 'or', 'label': 'Prod'},
         {'kind': 'tag', 'ref': 'urn:tag:1', 'sla_id': 'argent', 'label': 'argent'},
         {'kind': 'vm', 'ref': 'vm-3', 'sla_id': 'bronze', 'label': 'vm3'}]
    r = sla.resolve(inv, parents, {'urn:tag:1': ['vm-2', 'vm-3']}, a)
    assert r['vm-1'] == ('or', 'dossier Prod')
    assert r['vm-2'] == ('argent', 'étiquette argent')
    assert r['vm-3'] == ('bronze', 'VM')
    assert 'vm-4' not in r
    assert sla.datacenter_of('group-v11', parents) == 'datacenter-1'
    assert sla.datacenter_of('group-v99', parents) is None


def test_planification_sauvegarde():
    s = {'enabled': 1, 'frequency_hours': 24, 'window_start': None}
    now = time.time()
    assert scheduler.due_backup({}, s, None, now)
    assert not scheduler.due_backup({}, s, {'created': now - 3600}, now)
    assert scheduler.due_backup({}, s, {'created': now - 86400}, now)
    assert not scheduler.due_backup({}, {**s, 'enabled': 0}, None, now)


def test_planification_fenetre():
    lt = time.localtime()
    s = {'enabled': 1, 'frequency_hours': 24, 'window_start': '00:00'}
    start = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    now = start + 7200
    assert scheduler.due_backup({}, s, {'created': start - 600}, now)
    assert not scheduler.due_backup({}, s, {'created': start + 60}, now)


def test_planification_test():
    s = {'verify_every_days': 1, 'enabled': 1}
    now = time.time()
    pts = [{'id': 'a', 'verified': 'non vérifié', 'verified_at': None, 'created': now}]
    assert scheduler.due_test(s, pts, now)['id'] == 'a'
    pts2 = [pts[0], {'id': 'b', 'verified': 'vérifié', 'verified_at': now - 3600, 'created': now - 86400}]
    assert scheduler.due_test(s, pts2, now) is None
    assert scheduler.due_test({'verify_every_days': 0, 'enabled': 1}, pts, now) is None


def test_audit_chaine(fresh_db):
    db = fresh_db
    db.audit('a', '-', 'x', 't1')
    db.audit('b', '-', 'y', 't2', {'k': 1})
    v = db.audit_verify()
    assert (v['ok'], v['lines'], v['last']) == (True, 2, db.q(f'SELECT hash FROM {AUDIT} ORDER BY id DESC')[0]['hash'])
    db.x("UPDATE socle_audit SET objet='falsifié' WHERE id=1")
    r = db.audit_verify()
    assert r['ok'] is False and r['broken_at'] == 1


def test_secrets(fresh_db):
    db = fresh_db
    db.write_secret('k', 'valeur')
    assert db.read_secret('k') == 'valeur'
    assert b'valeur' not in db.one('SELECT v FROM secret WHERE k=?', ('k',))['v']
    db.delete_secret('k')
    assert db.read_secret('k') is None


def test_recherche_fichiers(fresh_db):
    from kastel import fileindex
    db = fresh_db
    now = int(time.time())
    for pid, created in (('p1', now - 86400), ('p2', now)):
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) '
             "VALUES(?, 'u1', 'web', 'r', ?, 'incrémental', 'applicative', '{}')", (pid, created))
        db.many('INSERT INTO file_entry(point_id, vm_uuid, volume, path, name, size, mtime, mode, uid, gid, is_dir) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                [(pid, 'u1', 'v0', '/etc/nginx/nginx.conf', 'nginx.conf', 100 if pid == 'p1' else 120, now, 0o100644,
                  0, 0, 0),
                 (pid, 'u1', 'v0', '/home/rapport-annuel.docx', 'rapport-annuel.docx', 5000, now, 0o100644, 1000,
                  1000, 0)])
    r = fileindex.search('nginx')
    assert r['count'] == 1 and len(r['results'][0]['versions']) == 2
    assert r['results'][0]['versions'][0]['point_id'] == 'p2'
    assert fileindex.search('*.docx')['count'] == 1
    assert fileindex.search('rapport', size_min=6000)['count'] == 0
    assert fileindex.search('annuel')['count'] == 1
    with pytest.raises(ValueError):
        fileindex.search('  ')


def test_acl_posix_en_texte():
    import struct as st
    from kastel import filerestore
    raw = st.pack('<I', 2) + b''.join(st.pack('<HHI', t, p, i) for t, p, i in (
        (0x01, 6, 0xffffffff), (0x02, 4, 65534), (0x04, 4, 0xffffffff), (0x08, 5, 1000), (0x10, 5, 0xffffffff),
        (0x20, 0, 0xffffffff)))
    assert filerestore.posix_acl_text(raw) == 'user::rw-,user:65534:r--,group::r--,group:1000:r-x,mask::r-x,other::---'
    with pytest.raises(ValueError):
        filerestore.posix_acl_text(st.pack('<I', 1))


def test_script_linux_dossiers_sans_doublon(tmp_path):
    """Script d'extraction dans l'invité (VM par VMware Tools / agent QEMU, conteneur par pct exec) : une archive
    qui porte les dossiers parents ne doit créer chaque fichier qu'une fois, sous destination + chemin d'origine
    (régression : « cp -a --attributes-only » recopiait l'arborescence dans chaque dossier existant)."""
    import subprocess
    import tarfile
    from kastel.filerestore import LINUX_SCRIPT
    src = tmp_path / 'src'
    (src / 'srv' / 'donnees').mkdir(parents=True)
    (src / 'srv' / 'donnees' / 'a.txt').write_text('un\n')
    (src / 'srv' / 'donnees').chmod(0o750)
    arc = tmp_path / 'a.tar.gz'
    with tarfile.open(arc, 'w:gz') as t:
        for rel in ('srv', 'srv/donnees', 'srv/donnees/a.txt'):
            t.add(src / rel, arcname=rel, recursive=False)
    sh = tmp_path / 'r.sh'
    sh.write_text(LINUX_SCRIPT)
    dest = tmp_path / 'dest'
    for passe in (1, 2):    # la 2e passe trouve les dossiers et le fichier déjà présents (mode garder)
        subprocess.run(['/bin/sh', str(sh), str(arc), 'garder', '.k', str(dest)], check=True)
        if passe == 1:
            # le script supprime l'archive après extraction
            assert not arc.exists()
            with tarfile.open(arc, 'w:gz') as t:
                for rel in ('srv', 'srv/donnees', 'srv/donnees/a.txt'):
                    t.add(src / rel, arcname=rel, recursive=False)
    fichiers = sorted(str(p.relative_to(dest)) for p in dest.rglob('*') if p.is_file())
    assert fichiers == ['srv/donnees/a.txt', 'srv/donnees/a.txt.k']
    assert (dest / 'srv' / 'donnees' / 'a.txt').read_text() == 'un\n'
    assert oct((dest / 'srv' / 'donnees').stat().st_mode & 0o777) == oct(0o750)

"""Volumes sauvegardés lus sans montage (kastel/lecteurs.py), dans le bac à sable de l'appliance : chaque image est écrite par l'outil de
son système de fichiers, et comparée à l'arborescence d'origine vue par le noyau."""
import hashlib
import io
import json
import lzma
import os
import random
import shutil
import tarfile
import zipfile
from pathlib import Path

import images as I
import pytest

from kastel import bacasable, filerestore, lecteurs, mounts

ICI = Path(__file__).parent
pytestmark = pytest.mark.skipif(not I.outils('unshare', 'newuidmap', 'mke2fs', 'mkfs.vfat', 'mcopy', 'sfdisk', 'debugfs'),
                                reason='espaces de noms ou outils de systèmes de fichiers absents')
avec_xfs = pytest.mark.skipif(not shutil.which('mkfs.xfs'), reason='xfsprogs absent')
avec_ntfs = pytest.mark.skipif(not all(map(shutil.which, ('mkntfs', 'ntfs-3g'))) or not os.access('/dev/fuse', os.W_OK),
                               reason='ntfs-3g ou FUSE absent')


@pytest.fixture(scope='module')
def ici(tmp_path_factory):
    d = tmp_path_factory.mktemp('images')
    yield d
    I.efface(d / 'arbre')


@pytest.fixture(scope='module')
def arbre(ici):
    return I.arbre(ici / 'arbre')


@pytest.fixture(scope='module')
def attendu(arbre):
    return I.vu(arbre)


@pytest.fixture(autouse=True)
def compte_ordinaire(monkeypatch):
    """« unshare » tient lieu du root de l'appliance."""
    for f in ('examiner', 'etiquettes', 'parcourir', 'lister', 'apercu', 'archiver'):
        monkeypatch.setattr(bacasable, f, lambda *a, _f=getattr(bacasable, f), **k: _f(*a, **{'uid': I.UID, 'prefixe': I.RACINE} | k))


def point(*disques) -> dict:
    s = {'id': 'm', 'state': 'prêt', 'indexation': False, 'volumes': [], 'errors': [], 'disques': [str(d) for d in disques], 'travail': None}
    vols, s['errors'] = bacasable.examiner(s['disques'])
    for v in vols:
        mounts._add_volume(s, v, f'LVM {v["lv"]}' if 'lv' in v else f'disque {v["disque"]} – partition {v["partition"]}', '2000')
    return s


def lire_archive(s, vol='0', paths=('',)):
    """{chemin: [mode, uid, gid, date, taille, sha256, lien, attributs]} et liste jointe."""
    t, out = io.BytesIO(), {}
    filerestore.build_tar(s, vol, list(paths), t, joindre=True)
    t.seek(0)
    with tarfile.open(fileobj=t, encoding='utf-8', errors='surrogateescape') as a:
        for m in a:
            if m.name == filerestore.LISTE:
                return out, json.loads(a.extractfile(m).read())
            x = {k[13:]: v.encode('utf-8', 'surrogateescape').hex() for k, v in m.pax_headers.items() if k.startswith('SCHILY.xattr.')}
            acl = {k: v for k, v in m.pax_headers.items() if k.startswith('SCHILY.acl.')}
            c = a.extractfile(m).read() if m.isreg() or m.islnk() else b''
            out[m.name] = [m.mode, m.uid, m.gid, m.mtime, len(c), hashlib.sha256(c).hexdigest() if m.isreg() or m.islnk() else '',
                           m.linkname if m.issym() else '', x, acl]
    pytest.fail('archive sans sa liste')


def comparer(lu, attendu, attributs=True):
    """mke2fs et mkfs.xfs n'écrivent que les secondes des dates ; mkfs.xfs ni les dates, ni les liens durs, ni les attributs."""
    lu = {k: v for k, v in lu.items() if k != 'lost+found'}
    assert set(lu) == set(attendu)
    acl = filerestore.posix_acl_text(I.ACL)
    for k, (mode, uid, gid, mtime, taille, sha, lien, x) in attendu.items():
        m = lu[k]
        assert m[:3] == [mode & 0o7777, uid, gid] and m[4:7] == [taille, sha, lien], k
        if attributs:
            assert int(m[3]) == mtime // 10**9, k
            assert m[7] == {a: v for a, v in x.items() if not a.startswith('system.')}, k
            assert m[8] == {'SCHILY.acl.' + a[17:]: acl for a in x if a.startswith('system.')}, k


EXT = [('ext4', ['-b', '4096']), ('ext4', ['-b', '1024', '-O', 'inline_data,^metadata_csum', '-I', '512']),
       ('ext4', ['-b', '2048', '-O', '^extents,^64bit,^flex_bg,meta_bg,^resize_inode']), ('ext4', ['-b', '4096', '-O', 'bigalloc', '-N', '8192']),
       ('ext3', ['-b', '1024', '-I', '128']), ('ext2', ['-b', '4096', '-I', '256'])]


@pytest.mark.parametrize('typ, options', EXT)
def test_ext(ici, arbre, attendu, typ, options):
    f = I.ext(ici / 'ext', arbre, typ, options)
    s = point(f)
    assert s['errors'] == [] and s['volumes'][0]['fstype'] == typ and s['volumes'][0]['label'] == 'racine'
    lu, liste = lire_archive(s)
    if 'inline_data' in str(options):
        lu['creux.bin'] = lu['court']                          # taille fausse dans l'image : défaut de mke2fs avec « inline_data »
        attendu = attendu | {'creux.bin': attendu['court']}
    comparer(lu, attendu)
    assert liste['complete'] and {x['path']: x['sha256'] for x in liste['files']}['court'] == hashlib.sha256(b'abc').hexdigest()
    b = bacasable.Bilan()
    noms = {bacasable.lisible(k) for k in attendu}
    assert {e[0] for e in bacasable.parcourir(s['disques'], 0, b)} - {'lost+found'} == noms and b.total == 0


XFS = [(), ('-m', 'crc=0', '-n', 'size=8192'), ('-m', 'bigtime=0,reflink=0,rmapbt=0', '-i', 'nrext64=0,size=1024', '-n', 'size=65536'),
       ('-b', 'size=1024', '-i', 'size=512'), ('-b', 'size=16384', '-i', 'size=2048')]


@avec_xfs
@pytest.mark.parametrize('options', XFS)
def test_xfs(ici, arbre, attendu, options):
    f = I.xfs(ici / 'xfs', arbre, *options)
    s = point(f)
    assert s['errors'] == [] and s['volumes'][0]['fstype'] == 'xfs' and s['volumes'][0]['label'] == 'donnees'
    lu, _ = lire_archive(s)
    comparer(lu, attendu, attributs=False)



def test_dates_ext4(ici):
    """Nanosecondes et dates après 2038 (champ mtime_extra), dates avant 1970."""
    f = I.ext(ici / 'dates', None)
    (ici / 'x').write_bytes(b'x')
    for n, mtime, extra in (('a', 1_700_000_000, 123456789 << 2), ('b', 4_102_444_800 - 2**32, 1), ('c', -86400, 0)):
        for r in (f'write {ici / "x"} {n}', f'set_inode_field {n} mtime {mtime & 0xFFFFFFFF:#x}', f'set_inode_field {n} mtime_extra {extra:#x}'):
            I.lance('debugfs', '-w', '-R', r, f)
    x = {ti.name: ti.mtime for ti, *_ in bacasable.archiver([str(f)], 0, ['a', 'b', 'c'], True, bacasable.Bilan())}
    assert x == {'a': pytest.approx(1_700_000_000.123456789), 'b': 4_102_444_800, 'c': -86400}


@avec_xfs
def test_attributs_xfs(ici, arbre):
    """Attributs dans l'inode, dans une feuille, dans plusieurs, et valeur dans ses propres blocs."""
    f = I.xfs(ici / 'xfs-attr', arbre)

    def poser(nom, *cmd):
        I.lance('xfs_db', '-x', *[x for c in (f'path /{nom}', *cmd) for x in ('-c', c)], f)
    poser('court', 'attr_set -u -v 5 petit')
    poser('suid', 'attr_set -u -v 700 a', 'attr_set -r -v 900 b', 'attr_set -s -v 20 capability')
    poser('gros.bin', 'attr_set -u -v 20000 loin')
    poser('vide', *[f'attr_set -u -v 90 numero-{i:04d}' for i in range(300)])
    acl = ici / 'acl'
    acl.write_bytes(bytes.fromhex('00000006') + b''.join(t.to_bytes(4) + i.to_bytes(4) + d.to_bytes(2) + bytes(2) for t, i, d in (
        (1, 0, 6), (2, 1000, 4), (4, 0, 4), (8, 1001, 5), (16, 0, 5), (32, 0, 0))))
    poser('etc', f'attr_set -r -V {acl} SGI_ACL_FILE')
    x = {ti.name: {k: v for k, v in x.items() if not k.startswith('user.system.')}         # noms faussés par mkfs.xfs -p
         for ti, _, x, _ in bacasable.archiver([str(f)], 0, ['court', 'suid', 'gros.bin', 'vide', 'etc'], True, bacasable.Bilan())}
    assert x['court']['user.petit'] == b'v' * 5
    assert x['suid'] == {'user.a': b'v' * 700, 'trusted.b': b'v' * 900, 'security.capability': b'v' * 20}
    assert x['gros.bin'] == {'user.loin': b'v' * 20000}
    assert x['vide'] == {f'user.numero-{i:04d}': b'v' * 90 for i in range(300)}
    assert x['etc'] == {'system.posix_acl_access': I.ACL}


@pytest.fixture(scope='module')
def simple(ici):
    """Arborescence sans rien que FAT refuse."""
    d = ici / 'simple'
    (d / 'Été à la mer').mkdir(parents=True)
    (d / 'Été à la mer/naïve café.txt').write_bytes('déjà vu'.encode())
    (d / 'COURT.TXT').write_bytes(b'court')
    (d / 'minus.txt').write_bytes(b'')
    (d / 'gros.bin').write_bytes(random.Random(2).randbytes((3 << 20) + 17))
    (d / 'beaucoup').mkdir()
    for i in range(200):
        (d / f'beaucoup/fichier numéro {i:04d} au nom long.dat').write_bytes(b'%d' % i)
    return d


@pytest.mark.parametrize('bits, taille', [(12, 7), (16, 40), (32, 300)])
def test_fat(ici, simple, bits, taille):
    f = I.fat(ici / 'fat', bits, simple, taille << 20)
    s = point(f)
    assert s['volumes'][0]['fstype'] == 'vfat' and s['volumes'][0]['label'] == 'DONNEES'
    lu, liste = lire_archive(s)
    assert {k: v[5] for k, v in lu.items() if v[5]} == {str(p.relative_to(simple)): hashlib.sha256(p.read_bytes()).hexdigest()
                                                       for p in simple.rglob('*') if p.is_file()}
    assert liste['complete'] and abs(lu['COURT.TXT'][3] - os.stat(simple / 'COURT.TXT').st_mtime) < 86400


@avec_ntfs
def test_ntfs(ici, simple):
    """Deuxième partition d'un disque : ntfs-3g reçoit le volume servi comme un fichier."""
    f = I.ntfs(ici / 'ntfs', simple)
    avant = Path('/proc/self/mountinfo').read_text()
    s = point(I.disque(ici / 'disque-ntfs', [I.ext(ici / 'petit', None, taille=8 << 20), f]))
    assert [(v['fstype'], v['label'], v.get('error')) for v in s['volumes']] == [('ext4', 'racine', None), ('ntfs', 'Système', None)]
    lu, liste = lire_archive(s, '1')
    fichiers = {str(p.relative_to(simple)): p for p in simple.rglob('*') if p.is_file()} | {'dur.bin': simple / 'gros.bin'}
    assert {k: v[5] for k, v in lu.items() if v[5]} == {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in fichiers.items()}
    assert lu['gros.bin'][7]['system.ntfs_acl'] and liste['complete']
    z = io.BytesIO()
    assert filerestore.build_zip(s, '1', ['gros.bin'], z, joindre=True)['acls'] == 1
    assert zipfile.ZipFile(z).namelist() == ['gros.bin', '.kastel-acl.json', filerestore.LISTE]
    monte = [e[0] for e in bacasable.lister(s['disques'], 1, '')]
    assert {'gros.bin', 'Été à la mer'} <= set(monte)
    assert Path('/proc/self/mountinfo').read_text() == avant            # rien de monté dans l'appliance


@pytest.mark.parametrize('table', ['gpt', 'dos'])
def test_partitions(ici, simple, table):
    a, b = I.fat(ici / 'a', 16, simple), I.ext(ici / 'b', None, taille=16 << 20)
    s = point(b, I.disque(ici / 'disque', [a, b, b], table))
    assert s['errors'] == []
    assert [(v['name'], v['fstype']) for v in s['volumes']] == [('disque 0 – partition 0', 'ext4'), ('disque 1 – partition 1', 'vfat'),
                                                                ('disque 1 – partition 2', 'ext4'), ('disque 1 – partition 3', 'ext4')]
    assert {'COURT.TXT', 'gros.bin'} <= {e[0] for e in bacasable.lister(s['disques'], 1, '')}
    if table == 'gpt':
        assert bacasable.etiquettes(s['disques'][1]) == {'partie-0', 'partie-1', 'partie-2', 'DONNEES', 'racine'}


def test_partitions_logiques(ici):
    f = I.vide(ici / 'logique', 64 << 20)
    I.lance('sfdisk', '-q', '--no-reread', '--no-tell-kernel', f,
            input=b'label: dos\nstart=2048,size=8192,type=83\nstart=12288,type=5\nstart=14336,size=8192,type=83\nstart=24576,size=8192,type=83\n')
    fd = os.open(f, os.O_RDONLY)
    try:
        assert lecteurs.partitions(lecteurs.disque(fd)) == [(1, 1 << 20, 4 << 20), (5, 7 << 20, 4 << 20), (6, 12 << 20, 4 << 20)]
    finally:
        os.close(fd)


def test_lvm(ici, arbre, attendu):
    """Volume logique linéaire puis en bandes sur deux disques ; un voisin non lu n'empêche pas de le lire."""
    s = point(*I.lvm([ici / 'pv0', ici / 'pv1'], I.ext(ici / 'lv', arbre, options=['-b', '4096'], taille=64 << 20)))
    assert [(v['name'], v['fstype']) for v in s['volumes']] == [('LVM vg-0/racine', 'ext4')]
    assert len(s['errors']) == 1 and 'fin : segment « thin » non pris en charge' in s['errors'][0]
    comparer(lire_archive(s)[0], attendu)


def test_lvm_disque_absent(ici, arbre):
    a, _ = I.lvm([ici / 'pv0', ici / 'pv1'], I.ext(ici / 'lv', None, taille=64 << 20))
    s = point(a)
    assert s['volumes'] == [] and any('pv1 absent du point' in e for e in s['errors'])


@pytest.mark.parametrize('outil', ['mkfs.btrfs', 'mkfs.exfat', 'mkswap'])
def test_systeme_de_fichiers_non_lu(ici, outil):
    """Signalé avec son nom, jamais donné à un programme de l'appliance."""
    if not shutil.which(outil):
        pytest.skip(f'{outil} absent')
    f = I.vide(ici / 'autre', 200 << 20)
    I.lance(outil, f)
    v, = point(f)['volumes']
    typ = {'mkfs.btrfs': 'btrfs', 'mkfs.exfat': 'exfat', 'mkswap': 'swap'}[outil]
    assert v['fstype'] == typ and not v['lisible']
    assert v.get('error') == (None if typ == 'swap' else f'système de fichiers {typ} non lu : restaurer le disque ou la VM')


# ------------------------------------------------------------------------------------------------ images abîmées ou fabriquées
def _tout_lire(z, typ):
    """Tout ce que fait le bac à sable sur un volume, sans lui : seules les erreurs prévues sortent."""
    bacasable.lecteurs = lecteurs
    b = bacasable._Rendu()
    b.octets = lambda x: None
    try:
        lecteur = lecteurs.ouvrir(z, typ)
        lecteur.stat(lecteur.racine)
        bacasable._index(b, lecteur)
        bacasable._archive(b, lecteur, [''], True)
    except lecteurs.ERREURS as e:
        b.total += 1
        b.lignes = [str(e)]
    return b.total


@pytest.mark.parametrize('typ', ['ext4', 'ext2', 'vfat', pytest.param('xfs', marks=avec_xfs)])
def test_images_abimees(ici, arbre, simple, typ, monkeypatch):
    """Octets changés au hasard dans les métadonnées : toujours une fin, jamais d'autre exception qu'une erreur de lecture."""
    vrais = lecteurs._zeros

    def zeros(n):                            # une taille abîmée donne un fichier creux de plusieurs Tio, juste mais trop long ici
        if n > 1 << 28:
            raise lecteurs.Illisible('trop de zéros pour l\'essai')
        return vrais(n)
    monkeypatch.setattr(lecteurs, '_zeros', zeros)
    petit = ici / 'peu'
    if not petit.exists():
        petit.mkdir()
        for i in range(40):
            (petit / f'fichier {i} au nom assez long pour deux entrées').write_bytes(bytes([i]) * (i * 700))
        (petit / 'd').mkdir()
        (petit / 'd/e').write_bytes(b'e')
        os.symlink('d', petit / 'lien')
    if typ == 'vfat':
        (petit / 'lien').unlink(missing_ok=True)
        f = I.fat(ici / 'base', 16, petit, 9 << 20)
    elif typ == 'xfs':
        f = I.xfs(ici / 'base', petit)
    else:
        f = I.ext(ici / 'base', petit, typ, taille=8 << 20)
    fd = os.open(f, os.O_RDONLY)
    essai = os.open(ici / 'abime', os.O_RDWR | os.O_CREAT)
    try:
        taille = os.fstat(fd).st_size
        plein = [i for i in range(0, taille, 512) if (b := os.pread(fd, 512, i)) and b.strip(b'\0')]
        os.ftruncate(essai, taille)
        for i in plein:
            os.pwrite(essai, os.pread(fd, 512, i), i)
        z = lecteurs.disque(essai)
        assert _tout_lire(z, typ) == 0
        h, vus = random.Random(typ), 0
        for _ in range(int(os.environ.get('ESSAIS_ABIMES', 250))):
            poses = []
            for _ in range(h.choice((1, 3, 30))):
                pos = h.choice(plein[:200] if h.random() < 0.7 else plein) + h.randrange(512)
                poses.append(pos)
                os.pwrite(essai, h.choice((b'\xff', b'\0', b'\x80', bytes([h.randrange(256)]))) * h.choice((1, 1, 4)), pos)
            vus += _tout_lire(z, typ) > 0
            for pos in poses:
                d = pos // 512 * 512
                os.pwrite(essai, os.pread(fd, 1024, d).ljust(min(1024, taille - d), b'\0'), d)
        assert vus > 10
        assert _tout_lire(z, typ) == 0
    finally:
        os.close(fd)
        os.close(essai)


@pytest.mark.parametrize('debut', [512, 1024, 446, 4096 + 512])
def test_tables_abimees(ici, debut):
    """Table de partitions et métadonnées LVM : octets au hasard."""
    lv = I.ext(ici / 'lv', None, taille=16 << 20)
    disques = [I.disque(ici / 'd', [lv], 'gpt'), *I.lvm([ici / 'pv0', ici / 'pv1'], lv)]
    h = random.Random(debut)
    for d in disques:
        with open(d, 'r+b') as f:
            origine = os.pread(f.fileno(), 1024, debut)
            for _ in range(60):
                b = bytearray(origine)
                for _ in range(h.choice((1, 4, 40))):
                    b[h.randrange(len(b))] = h.randrange(256)
                os.pwrite(f.fileno(), b, debut)
                vols, erreurs = lecteurs.volumes([lecteurs.disque(f.fileno())])
                assert all(isinstance(e, str) for e in erreurs)
            os.pwrite(f.fileno(), origine, debut)


@pytest.mark.parametrize('typ', ['ext4', 'ntfs'])
def test_volume_abime_refuse(ici, typ):
    if typ == 'ntfs' and not shutil.which('mkntfs'):
        pytest.skip('ntfs-3g absent')
    f = (I.ntfs if typ == 'ntfs' else lambda f: I.ext(f, None, options=['-b', '4096']))(ici / 'refus')
    with open(f, 'r+b') as h:
        h.seek(4096 * 4 if typ == 'ntfs' else 4096)
        h.write(random.Random(3).randbytes(4096 * 36))
    v, = point(f)['volumes']
    assert not v['lisible'] and v['error'].startswith('lecture du volume : ')


def test_element_illisible_signale(ici, arbre):
    """Un dossier abîmé : le reste est rendu, l'archive dit ce qui manque."""
    f = I.ext(ici / 'trou', arbre, options=['-b', '4096'])
    I.lance('debugfs', '-w', '-R', 'set_inode_field beaucoup block[0] 0', f)
    s = point(f)
    lu, liste = lire_archive(s)
    assert 'beaucoup' in lu and not any(k.startswith('beaucoup/') for k in lu) and 'gros.bin' in lu
    assert liste['complete'] is False and liste['unreadable'][0]['path'] == 'beaucoup'
    b = bacasable.Bilan()
    list(bacasable.parcourir(s['disques'], 0, b))
    assert b.total == 1 and b.exemples[0][0] == 'beaucoup'


def test_xfs_gardee_avec_les_essais(ici):
    """Image écrite par mkfs.xfs et xfs_db 6.13 : lue même là où xfsprogs n'est pas installé."""
    f = I.vide(ici / 'xfs-garde', 0)
    f.write_bytes(lzma.decompress((ICI / 'donnees/volume-xfs.xz').read_bytes()))
    lu, liste = lire_archive(point(f))
    attendu = {f'beaucoup/fichier numéro {i:03d} au nom assez long': b'%d' % i for i in range(400)}
    attendu |= {'suite.bin': bytes(range(256)) * 1024, 'attributs': b'a'}
    assert {k: v[5] for k, v in lu.items() if v[5]} == {k: hashlib.sha256(b).hexdigest() for k, b in attendu.items()}
    assert set(lu) - set(attendu) == {'beaucoup', 'lien'} and lu['lien'][6] == 'suite.bin' and liste['complete']
    assert {k: len(v) // 2 for k, v in lu['attributs'][7].items()} == {'user.petit': 5, 'trusted.loin': 20000} | {
        f'user.numero-{i:03d}': 90 for i in range(100)}

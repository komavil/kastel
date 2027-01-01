"""Vraies images de disques pour les essais de lecture (lecteurs.py, bacasable.py) : écrites par les outils de chaque système de
fichiers, sous un compte ordinaire, sans montage."""
import contextlib
import functools
import json
import os
import shutil
import signal
import struct
import subprocess
import zlib
from pathlib import Path

os.environ['PATH'] += ':/usr/sbin:/sbin'
RACINE = ('unshare', '-Ur', '--map-auto')
UID = 1234
SECRET = bytes(range(256))
ACL = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', t, p, i) for t, p, i in (
    (1, 6, 0xFFFFFFFF), (2, 4, 1000), (4, 4, 0xFFFFFFFF), (8, 5, 1001), (16, 5, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)))


def borne(*cmd, delai=120, input=None, **k):
    """Commande bornée, tout son groupe arrêté ensuite : refusé (Docker), « unshare --map-auto » laisse un enfant qui garde la sortie
    ouverte, et subprocess.run n'en revient jamais."""
    with subprocess.Popen([str(x) for x in cmd], stdin=subprocess.DEVNULL if input is None else subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **k) as p:
        try:
            sortie, erreurs = p.communicate(input, timeout=delai)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
    return subprocess.CompletedProcess(cmd, p.returncode, sortie, erreurs)


@functools.cache
def espaces() -> bool:
    """Espaces de noms permis ici : d'abord sans --map-auto, qui répond tout de suite."""
    return (borne('unshare', '--map-root-user', '-m', 'true', delai=20).returncode == 0
            and borne('unshare', '--map-root-user', '--map-auto', '-m', 'true', delai=20).returncode == 0)


def outils(*noms) -> bool:
    return all(shutil.which(x) for x in noms) and espaces()


def lance(*a, **k):
    r = borne(*a, **k)
    assert r.returncode == 0, (a, r.stderr[-600:])
    return r


# arborescence de référence, créée sous « unshare » : propriétaires, droits, dates, attributs
ARBRE = r'''
import os, random, sys, struct
d = sys.argv[1]; acl = bytes.fromhex(sys.argv[2]); os.umask(0); os.chdir(d)
def f(p, b, mode=0o644, uid=0, gid=0, t=1_700_000_000):
    with open(p, 'wb') as h: h.write(b)
    os.chown(p, uid, gid); os.chmod(p, mode); os.utime(p, ns=(t * 10**9, t * 10**9 + 123456789))
os.makedirs('etc'); f('etc/fstab', b'UUID=0 / ext4 defaults 0 1\n')
os.makedirs('été/à la mer'); f('été/à la mer/naïve café.txt', 'déjà vu'.encode(), 0o640, 1000, 1001)
f(b'latin-\xe9.txt', b'latin')
f('gros.bin', random.Random(1).randbytes(2 << 20), 0o600)
with open('creux.bin', 'wb') as h:
    h.seek(5 << 20); h.write(b'milieu'); h.truncate(9 << 20)
f('vide', b''); f('suid', b'x', 0o4755, 3, 4)
f('court', b'abc')
os.symlink('court', 'lien'); os.symlink('/' + 'x' * 200, 'lien long')
os.link('gros.bin', 'été/dur.bin')
os.mkfifo('tube')
os.makedirs('beaucoup')
for i in range(3000): f(f'beaucoup/fichier numéro {i:05d} avec un nom assez long', b'%d' % i)
os.setxattr('court', 'user.octets', bytes(range(256))); os.setxattr('court', 'user.vide', b'')
os.setxattr('court', 'user.grand', b'g' * 600)
os.setxattr('suid', 'system.posix_acl_access', acl)
os.setxattr('etc', 'system.posix_acl_default', acl)
os.chmod('etc', 0o755)
'''


def arbre(d: Path) -> Path:
    d.mkdir()
    lance(*RACINE, 'python3', '-c', ARBRE, d, ACL.hex())
    return d


def efface(d: Path) -> None:
    lance(*RACINE, 'rm', '-rf', d)


def vide(f: Path, taille: int) -> Path:
    with open(f, 'wb') as h:
        h.truncate(taille)
    f.chmod(0o644)
    return f


def ext(f: Path, source: Path | None, typ='ext4', options=(), taille=300 << 20) -> Path:
    vide(f, taille)
    a = ['mke2fs', '-q', '-F', '-t', typ, '-L', 'racine', *options]
    lance(*RACINE, *a, *(['-d', source] if source else []), f)
    return f


def fat(f: Path, bits: int, source: Path | None = None, taille=40 << 20) -> Path:
    vide(f, taille)
    lance('mkfs.vfat', '-F', bits, '-n', 'DONNEES', f)
    if source:
        lance('mcopy', '-s', '-m', '-i', f, *sorted(source.iterdir()), '::', env=os.environ | {'MTOOLS_SKIP_CHECK': '1', 'LC_ALL': 'C.UTF-8'})
    return f


def ntfs(f: Path, source: Path | None = None, taille=32 << 20) -> Path:
    """Rempli par ntfs-3g, monté dans un espace de noms à part."""
    vide(f, taille)
    lance('mkntfs', '-F', '-q', '-s', '512', '-p', '0', '-H', '255', '-S', '63', '-L', 'Système', f)
    if source:
        m = Path(f'{f}.m')
        m.mkdir()
        lance('unshare', '-Urm', '--map-auto', 'sh', '-ec',
              'ntfs-3g "$1" "$2"; cp -r "$3"/. "$2"/; ln "$2/gros.bin" "$2/dur.bin"; umount "$2"; while pgrep -f "ntfs-3g $1"; do :; done', 'sh',
              f, m, source)
        m.rmdir()
    return f


def disque(f: Path, parties: list[Path], table='gpt') -> Path:
    """Disque partitionné par sfdisk ; chaque partie à 1 Mio de la précédente."""
    M, debut, lignes, places = 1 << 20, 1, [f'label: {table}'], []
    for i, p in enumerate(parties):
        n = -(-p.stat().st_size // M)
        lignes.append(f'start={debut * 2048}, size={n * 2048}' + (f', name=partie-{i}' if table == 'gpt' else ', type=83'))
        places.append(debut)
        debut += n + 1
    vide(f, (debut + 1) * M)
    lance('sfdisk', '-q', '--no-reread', '--no-tell-kernel', f, input='\n'.join(lignes).encode())
    with open(f, 'r+b') as h:
        for p, d in zip(parties, places):
            h.seek(d * M)
            with open(p, 'rb') as s:
                shutil.copyfileobj(s, h, M)
    return f


def lvm(sortie: list[Path], volume: Path) -> list[Path]:
    """Deux volumes physiques LVM2 (format écrit à la main : les outils LVM exigent root) : « racine » linéaire sur le premier puis en
    bandes sur les deux, « fin » d'un type non lu."""
    ext_, data = 4 << 20, volume.read_bytes()
    n = -(-len(data) // ext_)
    n += n % 2 == 1
    lin = n // 2 + n // 2 % 2                     # le reste, pair, en bandes de 64 Kio
    bandes = n - lin
    assert bandes > 0 and bandes % 2 == 0
    ids = ['A' * 32, 'B' * 32]

    def tir(u):
        return '-'.join((u[:6], u[6:10], u[10:14], u[14:18], u[18:22], u[22:26], u[26:]))
    texte = f"""vg-0 {{
id = "x"
seqno = 3
status = ["RESIZEABLE", "READ", "WRITE"]
extent_size = 8192
physical_volumes {{
pv0 {{ id = "{tir(ids[0])}" device = "/dev/sda" pe_start = 2048 pe_count = {n} }}
pv1 {{ id = "{tir(ids[1])}" device = "/dev/sdb" pe_start = 2048 pe_count = {n} }}
}}
logical_volumes {{
racine {{ id = "y" status = ["READ", "WRITE", "VISIBLE"] segment_count = 2
segment1 {{ start_extent = 0 extent_count = {lin} type = "striped" stripe_count = 1 stripes = [ "pv0", 0 ] }}
segment2 {{ start_extent = {lin} extent_count = {bandes} type = "striped" stripe_count = 2 stripe_size = 128 stripes = [ "pv0", {lin}, "pv1", 0 ] }}
}}
fin {{ id = "z" status = ["READ", "WRITE", "VISIBLE"] segment_count = 1
segment1 {{ start_extent = 0 extent_count = 1 type = "thin" }}
}}
}}
}}
contents = "Text Format Volume Group"
""".encode() + b'\0'
    images = [bytearray((1 << 20) + n * ext_) for _ in sortie]
    images[0][1 << 20:(1 << 20) + lin * ext_] = data[:lin * ext_].ljust(lin * ext_, b'\0')
    for k, i in enumerate(range(lin * ext_, n * ext_, 65536)):
        base = (1 << 20) + (lin * ext_ if k % 2 == 0 else 0) + k // 2 * 65536
        images[k % 2][base:base + 65536] = data[i:i + 65536].ljust(65536, b'\0')
    for f, img, u in zip(sortie, images, ids):
        img[512:520], img[536:544] = b'LABELONE', b'LVM2 001'
        struct.pack_into('<QII', img, 520, 1, 0, 32)
        p = 512 + 32
        img[p:p + 32] = u.encode()
        struct.pack_into('<9Q', img, p + 32, len(img), 1 << 20, 0, 0, 0, 4096, (1 << 20) - 4096, 0, 0)
        img[4096 + 4:4096 + 20] = b' LVM2 x[5A%r0N*>'
        struct.pack_into('<IQQQQII', img, 4096 + 20, 1, 4096, (1 << 20) - 4096, 512, len(texte), zlib.crc32(texte), 0)
        img[4096 + 512:4096 + 512 + len(texte)] = texte
        f.write_bytes(img)
        f.chmod(0o644)
    return sortie


def xfs(f: Path, source: Path | None, *options, taille=320 << 20) -> Path:
    vide(f, taille)
    a = ['mkfs.xfs', '-q', '-L', 'donnees', *options]
    if source:
        liens = Path(f'{f}.liens')
        liens.mkdir()
        Path(f'{f}.proto').write_bytes(lance(*RACINE, 'python3', '-c', PROTO, source, liens).stdout)
        a += ['-p', f'file={f}.proto,slashes_are_spaces=1']
    lance(*RACINE, *a, f)
    if source:
        efface(liens)
    return f


# plan d'un système XFS (mkfs.xfs -p) : une barre tient lieu d'espace dans un nom
PROTO = r'''
import os, stat, sys
e = lambda b: b.replace(b' ', b'/')
o = sys.stdout.buffer
def droits(s):
    m = s.st_mode
    t = {stat.S_IFREG: '-', stat.S_IFDIR: 'd', stat.S_IFLNK: 'l', stat.S_IFIFO: 'p'}[stat.S_IFMT(m)]
    return f"{t}{'u' if m & 0o4000 else '-'}{'g' if m & 0o2000 else '-'}{m & 0o777:03o} {s.st_uid} {s.st_gid}".encode()
def dossier(d):
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n); s = os.lstat(p); x = droits(s)
        if stat.S_ISREG(s.st_mode):
            q = f"{sys.argv[2]}/{s.st_ino}"                      # sans espace dans le chemin
            if not os.path.exists(q): os.link(p, q)
            x += b' ' + q.encode()
        if stat.S_ISLNK(s.st_mode): x += b' ' + os.readlink(p)
        o.write(e(n) + b' ' + x + b'\n')
        if stat.S_ISDIR(s.st_mode): dossier(p); o.write(b'$\n')
r = os.fsencode(sys.argv[1])
o.write(b'/\n0 0\n' + droits(os.lstat(r)) + b'\n'); dossier(r); o.write(b'$\n')
'''


# ce que voit le noyau dans l'arborescence de référence
VU = r'''
import hashlib, json, os, stat, sys
r = {}
def x(p):
    return {k: os.getxattr(p, k, follow_symlinks=False).hex() for k in os.listxattr(p, follow_symlinks=False) if k != 'security.selinux'}
def voir(d, rel):
    for n in os.listdir(d):
        p = os.path.join(d, n); s = os.lstat(p); q = rel + n
        reg = stat.S_ISREG(s.st_mode)
        r[q] = [s.st_mode, s.st_uid, s.st_gid, s.st_mtime_ns, s.st_size if reg else 0,
                hashlib.sha256(open(p, 'rb').read()).hexdigest() if reg else '', os.readlink(p) if stat.S_ISLNK(s.st_mode) else '', x(p)]
        if stat.S_ISDIR(s.st_mode): voir(p, q + '/')
voir(sys.argv[1], ''); print(json.dumps(r))
'''


def vu(source: Path) -> dict:
    return json.loads(lance(*RACINE, 'python3', '-c', VU, source).stdout)

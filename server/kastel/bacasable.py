"""Disques sauvegardés, lus dans un bac à sable : volumes d'un point, liste pour l'index, navigation, fichiers à restaurer.

Le disque d'une VM est une donnée d'attaquant : table de partitions, métadonnées LVM ou système de fichiers peuvent être fabriqués
pour exploiter une faille de ce qui les lit, et l'indexation les lit après chaque sauvegarde, sans que personne n'ait rien demandé.
Le noyau de l'appliance ne les monte donc jamais et aucun programme ne les lit en root. Le programme qui les lit n'a ici :

- aucun fichier de l'appliance : racine en mémoire, avec /usr en lecture seule, /dev/fuse et rien d'autre (ni /etc, ni secrets, ni
  base, ni dépôt de sauvegardes, ni /proc) ; les disques lui sont donnés déjà ouverts, en lecture seule ;
- aucun droit : espace d'utilisateurs à part, dont le « root » est un compte inexistant de l'appliance, réduit au montage FUSE ;
- aucun réseau, aucun processus visible, mémoire bornée, durée bornée ; rien n'apparaît jamais dans les montages de l'appliance.

ext2/3/4, XFS et FAT sont lus par lecteurs.py, NTFS par ntfs-3g, monté dans le bac à sable seulement.

La demande arrive en JSON sur l'entrée ; il ne revient que des lignes de texte, contrôlées une à une, et le contenu des fichiers.
Seulement la bibliothèque standard : ce fichier est aussi le programme lancé (`python3 bacasable.py <uid> <descripteur>…`)."""
from __future__ import annotations

import base64
import contextlib
import ctypes
import json
import os
import re
import resource
import select
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

UID = 2_000_000_000        # hors de toute plage attribuée (comptes, comptes dynamiques de systemd, conteneurs)
MEMOIRE = 1 << 30
SILENCE = 600              # secondes sans aucune entrée
DUREE = 6 * 3600           # pour un volume
DUREE_ARCHIVE = 24 * 3600
DELAI = 120                # un dossier, un aperçu, la liste des volumes
LIGNE_MAX = 1 << 20
SKIP_DIRS = {b'proc', b'sys', b'dev', b'run'}
LUS = ('ext2', 'ext3', 'ext4', 'xfs', 'vfat', 'ntfs')
EXEMPLES = 1000            # éléments illisibles nommés ; au-delà, seulement comptés

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REMOUNT = 1, 2, 4, 8, 32
MS_BIND, MS_REC, MS_PRIVATE, MNT_DETACH = 4096, 16384, 1 << 18, 2
SYS_PIVOT_ROOT = {'x86_64': 155, 'aarch64': 41}
CAPACITES = {6, 21}         # SETGID (ntfs-3g vide sa liste de groupes en montant) et SYS_ADMIN (le montage), dans cet espace seulement
_libc = ctypes.CDLL(None, use_errno=True)


class BacASableError(RuntimeError):
    pass


def lisible(nom: str) -> str:
    """Nom affichable : un octet qui n'est pas de l'UTF-8 devient « \ufffd »."""
    return nom.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')


# ================================================================================================ côté appliance
INVALIDE = 'réponse invalide du bac à sable'


def _json(ligne: bytes):
    try:
        return json.loads(ligne)
    except (ValueError, RecursionError):
        raise BacASableError(INVALIDE) from None


def _entree(o, brut: bool = False) -> tuple:
    """Entrée rendue par le bac à sable (donnée d'attaquant) → (chemin relatif, nom, mode, taille, date, uid, gid). `brut` : un nom peut
    porter des octets qui ne sont pas de l'UTF-8 (surrogateescape)."""
    try:
        rel, *n = o
        if len(n) != 5 or not isinstance(rel, str) or any(type(x) is not int or not -2**62 < x < 2**62 for x in n):
            raise ValueError
        parts = rel.split('/')
        if '\0' in rel or any(p in ('', '.', '..') for p in parts):
            raise ValueError
        rel.encode('utf-8', 'surrogateescape' if brut else 'strict')
    except (ValueError, TypeError):
        raise BacASableError(INVALIDE) from None
    return (rel, parts[-1], *n)


class Bilan:
    """Fin d'une lecture : nombre d'éléments illisibles, et [(chemin, raison)] des premiers."""

    def __init__(self):
        self.total, self.exemples = 0, []

    def lire(self, ligne: bytes) -> bool:
        """Vrai si la ligne est la fin."""
        if ligne[:1] != b'{':
            return False
        try:
            o = _json(ligne)
            n, ex = o['fin'], o['exemples']
            if type(n) is not int or not 0 <= n < 2**62 or not isinstance(ex, list) or len(ex) > min(n, EXEMPLES):
                raise ValueError
            self.exemples = [(_propre(c), _propre(r)) for c, r in ex]
            self.total = n
        except (ValueError, TypeError, KeyError):
            raise BacASableError(INVALIDE) from None
        return True


def _propre(t, maxi: int = 5000) -> str:
    """Texte à montrer ou à écrire au journal : une ligne, sans caractère de commande."""
    if not isinstance(t, str) or len(t) > maxi:
        raise ValueError
    return ''.join(c if c.isprintable() else '\ufffd' for c in t)


class _Flux:
    """Ce que rend le bac à sable : lignes puis octets, dans des délais bornés."""

    def __init__(self, p, err, silence: float, duree: float):
        self.p, self.err, self.fd, self.silence, self.fin = p, err, p.stdout.fileno(), silence, time.monotonic() + duree
        self.tampon, self.pos = b'', 0

    def _suite(self) -> None:
        reste = min(self.silence, self.fin - time.monotonic())
        if reste <= 0 or not select.select([self.fd], [], [], reste)[0]:
            raise BacASableError('lecture du volume trop longue : arrêtée')
        b = os.read(self.fd, 1 << 18)
        if not b:
            self.p.wait(30)
            self.err.seek(0)
            msg = ''.join(c if c.isprintable() else ' ' for c in self.err.read(4096).decode('utf-8', 'replace')).strip()
            raise BacASableError(f'lecture du volume : {msg[-300:] or "arrêt inattendu"}')
        self.tampon, self.pos = self.tampon[self.pos:] + b, 0

    def ligne(self) -> bytes:
        while (n := self.tampon.find(b'\n', self.pos)) < 0:
            if len(self.tampon) - self.pos > LIGNE_MAX:
                raise BacASableError(INVALIDE)
            self._suite()
        x, self.pos = self.tampon[self.pos:n], n + 1
        return x

    def octets(self, n: int) -> bytes:
        """1 à n octets."""
        if self.pos == len(self.tampon):
            self._suite()
        b = self.tampon[self.pos:self.pos + n]
        self.pos += len(b)
        return b


class Contenu:
    """Contenu d'un fichier, à lire une seule fois et avant l'élément suivant."""

    def __init__(self, flux: _Flux, taille: int):
        self.flux, self.reste = flux, taille

    def read(self, n: int = -1) -> bytes:
        n = self.reste if n is None or n < 0 else min(n, self.reste)
        out = []
        while n:
            b = self.flux.octets(n)
            out.append(b)
            n -= len(b)
            self.reste -= len(b)
        return b''.join(out)


@contextlib.contextmanager
def _ouvrir(disques: list[str], demande: list, uid: int, prefixe: tuple, silence: float, duree: float):
    fds = []
    with tempfile.TemporaryFile() as err:
        try:
            for d in disques:
                fds.append(os.open(d, os.O_RDONLY | os.O_CLOEXEC))
            p = subprocess.Popen([*prefixe, sys.executable or '/usr/bin/python3', '-P', '-s', '-S', '-B', os.path.abspath(__file__),
                                  str(uid), *map(str, fds)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, cwd='/',
                                 start_new_session=True, pass_fds=fds, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'})
        except OSError as e:
            raise BacASableError(f'lecture du volume : {e.strerror}') from None
        finally:
            for f in fds:
                os.close(f)
        try:
            with contextlib.suppress(BrokenPipeError):             # déjà mort : sa raison est lue par _Flux
                p.stdin.write(json.dumps(demande).encode())
                p.stdin.close()
            yield _Flux(p, err, silence, duree)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            p.stdout.close()
            p.wait()


def examiner(disques: list[str], uid: int = UID, prefixe: tuple = ()) -> tuple[list[dict], list[str]]:
    """Volumes des disques d'un point (partitions et volumes LVM) et erreurs. Un volume : {n, disque, partition ou lv, type, etiquette,
    uuid, taille} ; `n` le désigne dans les autres demandes."""
    with _ouvrir(disques, ['volumes'], uid, prefixe, DELAI, DELAI) as f:
        out, b = [], Bilan()
        while not b.lire(x := f.ligne()):
            if len(out) >= 4096:
                raise BacASableError(INVALIDE)
            out.append(_volume(_json(x), len(out), len(disques)))
        return out, [r for _, r in b.exemples]


def _volume(o, n: int, nb: int) -> dict:
    try:
        i, partition, lv, typ, etiquette, uuid, taille = o
        if (type(i) is not int or not 0 <= i < nb or type(taille) is not int or not 0 <= taille < 2**62 or (partition is None) == (lv is None)
                or not re.fullmatch(r'[A-Za-z0-9_]{1,30}', typ) or not re.fullmatch(r'[0-9A-Fa-f-]{0,40}', uuid)):
            raise ValueError
        v = {'n': n, 'disque': i, 'type': typ, 'etiquette': _propre(etiquette, 256), 'uuid': uuid, 'taille': taille}
        if lv is None:
            if type(partition) is not int or not 0 <= partition <= 1024:
                raise ValueError
            return v | {'partition': partition}
        if not re.fullmatch(r'[A-Za-z0-9_.+-]{1,128}/[A-Za-z0-9_.+-]{1,128}', lv):
            raise ValueError
        return v | {'lv': lv}
    except (ValueError, TypeError):
        raise BacASableError(INVALIDE) from None


def etiquettes(disque: str, uid: int = UID, prefixe: tuple = ()) -> set[str]:
    """Étiquettes des systèmes de fichiers et noms des partitions GPT d'un disque ; BacASableError si une partie est illisible."""
    with _ouvrir([disque], ['etiquettes'], uid, prefixe, DELAI, DELAI) as f:
        out, b = set(), Bilan()
        while not b.lire(x := f.ligne()):
            try:
                out.add(_propre(_json(x), 256))
            except ValueError:
                raise BacASableError(INVALIDE) from None
        if b.total:
            raise BacASableError(b.exemples[0][1] if b.exemples else INVALIDE)
        return out


def parcourir(disques: list[str], n: int, bilan: Bilan, uid: int = UID, prefixe: tuple = (), silence: float = SILENCE,
              duree: float = DUREE):
    """Entrées du volume `n`, une à une ; `bilan` est rempli à la fin. BacASableError si la lecture s'arrête avant."""
    with _ouvrir(disques, ['index', n], uid, prefixe, silence, duree) as f:
        while not bilan.lire(x := f.ligne()):
            yield _entree(_json(x))


def lister(disques: list[str], n: int, rel: str, uid: int = UID, prefixe: tuple = ()) -> list[tuple] | None:
    """Entrées du dossier `rel` : (nom, mode, taille, date, uid, gid) ; None si ce n'est pas un dossier du volume."""
    with _ouvrir(disques, ['ls', n, rel], uid, prefixe, DELAI, DELAI) as f:
        out, b = [], Bilan()
        while not b.lire(x := f.ligne()):
            if x == b'absent':
                return None
            e = _entree(_json(x))
            if e[0] != e[1]:
                raise BacASableError(INVALIDE)
            out.append(e[1:])
        return out


def apercu(disques: list[str], n: int, rel: str, limite: int, uid: int = UID, prefixe: tuple = ()) -> tuple[int, bytes] | None:
    """(taille, premiers octets) d'un fichier ordinaire ; None s'il n'y en a pas à ce chemin."""
    with _ouvrir(disques, ['lire', n, rel, limite], uid, prefixe, DELAI, DELAI) as f:
        x = f.ligne()
        if x == b'absent':
            return None
        if not re.fullmatch(rb'[0-9]{1,18}', x):
            raise BacASableError(INVALIDE)
        return int(x), Contenu(f, min(int(x), limite)).read()


def archiver(disques: list[str], n: int, chemins: list[str], liens: bool, bilan: Bilan, uid: int = UID, prefixe: tuple = (),
             silence: float = SILENCE, duree: float = DUREE_ARCHIVE):
    """(TarInfo, mode complet, attributs étendus, contenu ou None) de chaque élément de `chemins` et de leur contenu, dans l'ordre
    d'une archive. `liens` : un fichier déjà rendu sous un autre nom est un lien vers lui (tar), sinon son contenu est répété.
    `bilan` est rempli à la fin : éléments absents ou incomplets."""
    vus = set()
    with _ouvrir(disques, ['archive', n, chemins, liens], uid, prefixe, silence, duree) as f:
        while not bilan.lire(x := f.ligne()):
            ti, mode, x = _element(_json(x), chemins, vus)
            c = Contenu(f, ti.size) if ti.isreg() else None
            yield ti, mode, x, c
            if c:
                while c.reste:
                    c.read(1 << 20)


def _element(o, chemins: list[str], vus: set) -> tuple:
    try:
        rel, mode, taille, date, uid, gid, typ, lien, majeur, mineur, attributs = o
        if (typ not in ('0', '1', '2', '3', '4', '5', '6') or any(type(n) is not int or not 0 <= n < 2**32 for n in (majeur, mineur))
                or not isinstance(lien, str) or not isinstance(attributs, dict) or '\0' in lien or type(date) is not int
                or not -2**40 < date // 10**9 < 2**40):
            raise ValueError
        _entree([rel, mode, taille, 0, uid, gid], brut=True)
        r = lisible(rel)
        if (not any(c in ('', r) or r.startswith(c + '/') for c in map(lisible, chemins)) or min(taille, uid, gid, mode) < 0
                or (typ == '1' and lien not in vus)):
            raise ValueError
        lien.encode('utf-8', 'surrogateescape')
        x = {}
        for k, v in attributs.items():
            if not 0 < len(k) < 256 or '=' in k or '\0' in k or '\n' in k or not k.startswith(('user.', 'trusted.', 'security.', 'system.')):
                raise ValueError
            k.encode('utf-8')
            x[k] = base64.b64decode(v, validate=True)
    except (ValueError, TypeError):
        raise BacASableError(INVALIDE) from None
    ti = tarfile.TarInfo(rel)
    ti.mode, ti.size, ti.mtime, ti.uid, ti.gid, ti.type, ti.linkname = (stat.S_IMODE(mode), taille if typ == '0' else 0, date / 10**9,
                                                                       uid, gid, typ.encode(), lien)
    ti.devmajor, ti.devminor = majeur, mineur
    if typ == '0':
        vus.add(rel)
    return ti, mode, x


# ================================================================================================ côté bac à sable
def _ok(r: int, quoi: str) -> None:
    if r != 0:
        e = ctypes.get_errno()
        raise OSError(e, f'{quoi} : {os.strerror(e)}')


def _monter(src, cible: str, typ, drapeaux: int, data=None) -> None:
    c = [None if x is None else os.fsencode(x) for x in (src, cible, typ, data)]
    _ok(_libc.mount(c[0], c[1], c[2], ctypes.c_ulong(drapeaux), c[3]), f'montage de {cible}')


def _fichier(p: str, contenu: str = '') -> str:
    with open(p, 'x', encoding='ascii') as f:
        f.write(contenu)
    return p


def _racine() -> None:
    """Racine en mémoire, puis disparition de celle de l'appliance."""
    os.unshare(os.CLONE_NEWNS)
    _monter(None, '/', None, MS_REC | MS_PRIVATE)
    os.umask(0o022)
    r = '/tmp'
    fuse = os.open('/dev/fuse', os.O_PATH) if os.path.exists('/dev/fuse') else None      # sans lui, tout sauf NTFS
    _monter('tmpfs', r, 'tmpfs', MS_NOSUID | MS_NOEXEC, 'size=1m,mode=0755')         # sans « nodev » : il porte /dev/fuse
    for d in ('usr', 'dev', 'proc', 'mnt', 'ancien'):
        os.mkdir(f'{r}/{d}')
    for n in ('lib', 'lib64', 'bin', 'sbin'):
        os.symlink(f'usr/{n}', f'{r}/{n}')
    _monter('/usr', f'{r}/usr', None, MS_BIND | MS_REC)
    _monter(None, f'{r}/usr', None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)
    if fuse is not None:
        _monter(f'/proc/self/fd/{fuse}', _fichier(f'{r}/dev/fuse'), None, MS_BIND)
        os.close(fuse)
    _fichier(f'{r}/dev/null')
    _fichier(f'{r}/dev/volume')
    # ntfs-3g choisit « fuseblk » s'il le voit ici : ce type est interdit hors du root de l'appliance, « fuse » ne l'est pas
    _fichier(f'{r}/proc/filesystems', 'nodev\tfuse\n')
    _fichier(f'{r}/proc/mounts')
    _ok(_libc.syscall(SYS_PIVOT_ROOT[os.uname().machine], r.encode(), f'{r}/ancien'.encode()), 'pivot_root')
    os.chdir('/')
    _ok(_libc.umount2(b'/ancien', MNT_DETACH), 'racine de l\'appliance')
    os.rmdir('/ancien')
    _monter(None, '/', None, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NOEXEC, 'size=1m,mode=0755')


def _borner() -> None:
    """Plus aucun droit que le montage dans cet espace, mémoire bornée, mort avec le parent."""
    for c in range(64):
        if c not in CAPACITES and _libc.prctl(24, c, 0, 0, 0) != 0:      # PR_CAPBSET_DROP ; échoue après la dernière capacité
            break
    _ok(_libc.prctl(38, 1, 0, 0, 0), 'no_new_privs')
    _ok(_libc.prctl(1, signal.SIGKILL, 0, 0, 0), 'pdeathsig')
    resource.setrlimit(resource.RLIMIT_AS, (MEMOIRE, MEMOIRE))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def _servir(fds: list[int]) -> int:
    """Premier processus du bac à sable : l'opération demandée."""
    _borner()
    demande = json.loads(os.fdopen(0, 'rb', closefd=False).read())
    b = _Rendu()
    disques = [lecteurs.disque(f) for f in fds]
    if demande[0] in ('volumes', 'etiquettes'):
        {'volumes': _volumes, 'etiquettes': _etiquettes}[demande[0]](b, disques)
        b.fin()
        return 0
    op, n, *reste = demande
    v = lecteurs.volumes(disques)[0][n]
    surveiller = None
    if v['type'] == 'ntfs':
        surveiller = _monter_ntfs(v['zone'])
        lecteur = lecteurs.Monte('/mnt')
    else:
        lecteur = lecteurs.ouvrir(v['zone'], v['type'])
    lecteur.stat(lecteur.racine)
    {'index': _index, 'ls': _ls, 'lire': _lire, 'archive': _archive}[op](b, lecteur, *reste)
    if surveiller:
        surveiller()
    b.fin()
    return 0


def _monter_ntfs(z):
    """Volume servi à ntfs-3g comme un fichier, puis monté sur /mnt. Rend un contrôle : ntfs-3g mort en route est une erreur, pas une
    liste incomplète."""
    nul = os.open('/dev/null', os.O_RDONLY)
    fuse = os.open('/dev/fuse', os.O_RDWR)
    _monter('volume', '/dev/volume', 'fuse', MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
            f'fd={fuse},rootmode=100400,user_id=0,group_id=0')
    serveur = os.fork()
    if serveur == 0:
        _sortir(_fichier_fuse, fuse, z)
    os.close(fuse)
    avant = os.stat('/mnt').st_dev
    n = os.fork()
    if n == 0:
        os.dup2(nul, 0)
        os.dup2(2, 1)
        os.execv('/usr/bin/ntfs-3g', ['ntfs-3g', '-o', 'ro,nosuid,nodev,noexec,no_detach', '/dev/volume', '/mnt'])
    os.close(nul)

    def vivant() -> bool:
        return not os.waitpid(n, os.WNOHANG)[0] and not os.waitpid(serveur, os.WNOHANG)[0]
    while os.stat('/mnt').st_dev == avant:
        if not vivant():
            raise OSError('volume NTFS refusé par ntfs-3g')              # sa raison est déjà sur la sortie d'erreur
        time.sleep(0.02)

    def surveiller() -> None:
        os.listdir('/mnt')
        if not vivant():
            raise OSError('arrêt de ntfs-3g pendant la lecture')
    return surveiller


def _fichier_fuse(fd: int, z) -> int:
    """Serveur FUSE d'un seul fichier, en lecture seule : la zone `z` (include/uapi/linux/fuse.h, protocole 7.31)."""
    attr = struct.pack('<QIIQQQQQQIIIIIIIIII', 3600, 0, 0, 1, z.taille, 0, 0, 0, 0, 0, 0, 0, stat.S_IFREG | 0o400, 1, 0, 0, 0, 4096, 0)
    while True:
        try:
            b = os.read(fd, 1 << 17)
        except OSError as e:
            if e.errno in (2, 4):                                        # ENOENT : demande interrompue ; EINTR
                continue
            return 0                                                     # démonté
        _, op, unique = struct.unpack_from('<IIQ', b)
        code, corps = 0, b''
        if op == 26:                                                     # INIT
            lecture = min(struct.unpack_from('<4I', b, 40)[2], 1 << 20)
            corps = struct.pack('<4IHHIIHH8I', 7, 31, lecture, 1, 12, 12, 4096, 1, 0, 0, *[0] * 8)      # FUSE_ASYNC_READ
        elif op == 3:                                                    # GETATTR
            corps = attr
        elif op == 14:                                                   # OPEN, contenu gardé en cache
            corps = struct.pack('<QII', 0, 2, 0)
        elif op == 15:                                                   # READ
            pos, taille = struct.unpack_from('<QI', b, 48)
            try:
                corps = z.lire(pos, max(0, min(taille, z.taille - pos)))
            except (OSError, ValueError):
                code = -5
        elif op in (2, 36, 42):                                          # FORGET, INTERRUPT, BATCH_FORGET : sans réponse
            continue
        elif op not in (18, 25):                                         # RELEASE, FLUSH
            code = -38
        with contextlib.suppress(FileNotFoundError):
            os.writev(fd, [struct.pack('<IiQ', 16 + len(corps), code, unique), corps])


class _Rendu:
    """Lignes rendues à l'appliance, et ce qui n'a pas pu être lu."""

    def __init__(self):
        self.lignes, self.total, self.exemples = [], 0, []

    def ligne(self, x) -> None:
        self.lignes.append(x if isinstance(x, str) else json.dumps(x))
        if len(self.lignes) >= 1000:
            self.vider()

    def illisible(self, rel: bytes, e) -> None:
        self.total += 1
        if len(self.exemples) < EXEMPLES:
            self.exemples.append([_texte(rel)[-300:], str(e)[:200]])

    def vider(self) -> None:
        if self.lignes:
            self.octets(('\n'.join(self.lignes) + '\n').encode())
            self.lignes.clear()

    @staticmethod
    def octets(b) -> None:
        b = memoryview(b)
        while b:
            b = b[os.write(1, b):]

    def fin(self) -> None:
        self.ligne({'fin': self.total, 'exemples': self.exemples})
        self.vider()


def _texte(b: bytes) -> str:
    return b.decode('utf-8', 'replace')


def _volumes(b: _Rendu, disques: list) -> None:
    vols, erreurs = lecteurs.volumes(disques)
    for v in vols:
        b.ligne([v['disque'], v.get('partition'), v.get('lv'), v['type'], v['etiquette'], v['uuid'], v['taille']])
    for e in erreurs:
        b.illisible(b'', e)


def _etiquettes(b: _Rendu, disques: list) -> None:
    for x in lecteurs.etiquettes(disques[0]):
        b.ligne(json.dumps(x))


def _entree_de(rel: bytes, s) -> list:
    return [_texte(rel), s.mode, s.size, s.mtime_ns // 10**9, s.uid, s.gid]


def _parcours(b: _Rendu, lecteur, rel: bytes, n, tri: bool = False):
    """(chemin, nœud, stat) de tout le contenu du dossier `n`, sans suivre les liens ; un élément illisible est noté et sauté."""
    vus, pile = {lecteur.stat(n).ino}, [(rel, n)]
    while pile:
        ici, d = pile.pop()
        dossiers = []
        try:
            entrees = sorted(lecteur.entrees(d), key=lambda e: e[0]) if tri else lecteur.entrees(d)
            for nom, x in entrees:
                r = ici + b'/' + nom if ici else nom
                try:
                    if b'/' in nom or b'\0' in nom:
                        raise ValueError('nom interdit')
                    s = lecteur.stat(x)
                    dossier = stat.S_ISDIR(s.mode)
                    if dossier and s.ino in vus:
                        raise ValueError('dossier contenu dans lui-même')
                except lecteurs.ERREURS as e:
                    b.illisible(r, e)
                    continue
                yield r, x, s
                if dossier and not (ici == b'' and nom in SKIP_DIRS):
                    vus.add(s.ino)
                    dossiers.append((r, x))
        except lecteurs.ERREURS as e:
            b.illisible(ici, e)
        pile += reversed(dossiers)


def _index(b: _Rendu, lecteur) -> None:
    for rel, _, s in _parcours(b, lecteur, b'', lecteur.racine):
        b.ligne(_entree_de(rel, s))


def _chemin(lecteur, rel: str) -> tuple | None:
    """(chemin exact, nœud) ; None s'il n'existe pas ou si un de ses dossiers est un lien."""
    n, exact = lecteur.racine, b''
    for p in [p for p in rel.split('/') if p]:
        if p in ('.', '..') or not stat.S_ISDIR(lecteur.stat(n).mode):
            return None
        voulu = p.encode('utf-8', 'surrogateescape')
        trouve = proche = None
        for nom, x in lecteur.entrees(n):
            if nom == voulu:
                trouve = nom, x
                break
            if '\ufffd' in p and proche is None and _texte(nom) == p:
                proche = nom, x
        if not (trouve or proche):
            return None
        nom, n = trouve or proche
        exact = exact + b'/' + nom if exact else nom
    return exact, n


def _ls(b: _Rendu, lecteur, rel: str) -> None:
    c = _chemin(lecteur, rel)
    if c is None or not stat.S_ISDIR(lecteur.stat(c[1]).mode):
        b.ligne('absent')
        return
    for nom, x in lecteur.entrees(c[1]):
        try:
            b.ligne(_entree_de(nom, lecteur.stat(x)))
        except lecteurs.ERREURS as e:
            b.illisible(nom, e)


def _lire(b: _Rendu, lecteur, rel: str, limite: int) -> None:
    c = _chemin(lecteur, rel)
    s = c and lecteur.stat(c[1])
    if not s or not stat.S_ISREG(s.mode):
        b.ligne('absent')
        return
    b.ligne(str(s.size))
    b.vider()
    for m in lecteur.morceaux(c[1], 0, min(s.size, limite)):
        b.octets(m)


TYPES = {stat.S_IFREG: '0', stat.S_IFLNK: '2', stat.S_IFCHR: '3', stat.S_IFBLK: '4', stat.S_IFDIR: '5', stat.S_IFIFO: '6'}


def _archive(b: _Rendu, lecteur, chemins: list, liens: bool) -> None:
    deja = {}
    for rel in chemins:
        c = _chemin(lecteur, rel)
        if c is None:
            raise OSError(f'{rel} : introuvable dans le volume')
        s = lecteur.stat(c[1])
        if c[0]:                                                         # racine du volume : son contenu seulement
            _rendre(b, lecteur, *c, s, liens, deja)
        if stat.S_ISDIR(s.mode):
            for x in _parcours(b, lecteur, *c, tri=True):
                _rendre(b, lecteur, *x, liens, deja)


def _rendre(b: _Rendu, lecteur, rel: bytes, n, s, liens: bool, deja: dict) -> None:
    typ, lien, contenu = TYPES.get(stat.S_IFMT(s.mode)), b'', None
    if typ is None:
        return                                                           # socket : tar n'en a pas
    try:
        if typ == '2':
            lien = lecteur.lien(n)
            if not lien or b'\0' in lien:
                raise ValueError('lien illisible')
        elif typ == '0' and liens and s.nlink > 1 and s.ino in deja:
            typ, lien = '1', deja[s.ino]
        elif typ == '0':
            contenu = lecteur.morceaux(n)
            premier = next(contenu, b'')                                 # un fichier illisible se voit ici, avant de l'annoncer
    except lecteurs.ERREURS as e:
        b.illisible(rel, e)
        return
    try:
        x = {k: base64.b64encode(v).decode() for k, v in lecteur.xattrs(n).items()}
        json.dumps(list(x)).encode()
    except lecteurs.ERREURS as e:
        b.illisible(rel, f'restauré sans ses droits étendus : {e}')
        x = {}

    def nom(o):
        return o.decode('utf-8', 'surrogateescape')
    b.ligne([nom(rel), s.mode, s.size if typ == '0' else 0, s.mtime_ns, s.uid, s.gid, typ, nom(lien), os.major(s.rdev), os.minor(s.rdev), x])
    b.vider()
    if contenu:
        deja.setdefault(s.ino, rel)
        fait = 0
        while premier:
            b.octets(premier)
            fait += len(premier)
            premier = next(contenu, b'')
        if fait != s.size:
            raise OSError('fichier plus court que sa taille')


def _dedans(uid: int, fds: list[int], a: int, b: int) -> int:
    _racine()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWIPC | os.CLONE_NEWUTS | os.CLONE_NEWPID
               | os.CLONE_NEWCGROUP)
    os.write(a, b'1')
    if os.read(b, 1) != b'1':
        return 1
    os.close(a)
    os.close(b)
    os.setgroups([])
    os.setresgid(0, 0, 0)
    os.setresuid(0, 0, 0)
    _ok(_libc.prctl(1, signal.SIGKILL, 0, 0, 0), 'pdeathsig')
    n = os.fork()                                                        # premier processus du nouvel espace : sa fin tue les autres
    if n == 0:
        _sortir(_servir, fds)
    return os.waitstatus_to_exitcode(os.waitpid(n, 0)[1])


def _sortir(f, *a) -> None:
    """Fin d'un processus fils, sans jamais revenir dans le code du père."""
    c = 1
    try:
        c = f(*a)
    except BaseException as e:  # noqa: BLE001 - rendu sur la sortie d'erreur
        print(e if isinstance(e, (OSError, ValueError)) else f'{type(e).__name__} : {e}', file=sys.stderr, flush=True)
    finally:
        os._exit(c if 0 <= c < 256 else 1)


def _lancer(uid: int, fds: list[int]) -> int:
    """Ce processus garde la vue de l'appliance et ne lit rien des disques : il pose les identités."""
    pret, suite = os.pipe(), os.pipe()
    n = os.fork()
    if n == 0:
        os.close(pret[0])
        os.close(suite[1])
        _sortir(_dedans, uid, fds, pret[1], suite[0])
    os.close(pret[1])
    os.close(suite[0])
    if os.read(pret[0], 1) == b'1':
        for f in ('uid_map', 'gid_map'):
            with open(f'/proc/{n}/{f}', 'w', encoding='ascii') as m:
                m.write(f'0 {uid} 1\n')
        os.write(suite[1], b'1')
    return os.waitstatus_to_exitcode(os.waitpid(n, 0)[1])


if __name__ == '__main__':
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kastel import lecteurs          # lu ici : après, seul /usr est visible
    for _c in ('utf-16-le', 'cp437', 'cp850'):
        b''.decode(_c)
    sys.exit(_lancer(int(sys.argv[1]), [int(x) for x in sys.argv[2:]]) != 0)

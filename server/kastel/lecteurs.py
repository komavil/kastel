"""Lecture directe des disques d'un point de restauration : tables de partitions, LVM2, ext2/3/4, XFS, FAT12/16/32.

Ces octets viennent d'une VM : ils peuvent être fabriqués pour exploiter une faille. Ils ne sont donc jamais montés ni sondés par le
noyau de l'appliance, et ce module ne tourne que dans le bac à sable (bacasable.py). Lecture seule, bibliothèque standard seule ; une
structure incohérente lève une exception, jamais une boucle sans fin.

Le journal n'est pas rejoué (sauvegarde prise à chaud) : l'état lu est celui du disque, comme avec « noload » (ext) et
« norecovery » (XFS). Un système de fichiers qui a une option incompatible inconnue est refusé, comme le fait le noyau.

Formats : Documentation/filesystems/ext4 (noyau Linux), XFS Algorithms & Data Structures (xfsprogs), spécification FAT de Microsoft,
UEFI 2.x § 5 (GPT)."""
from __future__ import annotations

import bisect
import calendar
import os
import stat
import struct
import uuid
import zlib
from collections import namedtuple
from functools import lru_cache

from . import lvmmeta

St = namedtuple('St', 'mode size mtime_ns uid gid ino nlink rdev')
MORCEAU = 1 << 20
ENTREES_MAX = 1 << 24           # extents d'un fichier ou entrées d'un dossier


class Illisible(ValueError):
    pass


# ce que lève la lecture d'une structure abîmée ou fabriquée
ERREURS = (ValueError, OSError, IndexError, KeyError, TypeError, ArithmeticError, RecursionError, MemoryError)


def _u(fmt: str, b: bytes, off: int = 0) -> tuple:
    try:
        return struct.unpack_from(fmt, b, off)
    except struct.error:
        raise Illisible('structure tronquée') from None


def _acl(entrees) -> bytes:
    """(étiquette, droits, identifiant ou None) → attribut system.posix_acl_* tel que le rend le noyau (version 2)."""
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', t, p, 0xFFFFFFFF if i is None else i) for t, p, i in entrees)


# ================================================================================================ disques et volumes
class Zone:
    """Suite d'octets faite de tranches de fichiers : [(début, longueur, fichier, position)], triées et jointives."""

    def __init__(self, tranches: list[tuple]):
        self.t = tranches
        self.debuts = [x[0] for x in tranches]
        self.taille = tranches[-1][0] + tranches[-1][1] if tranches else 0

    def lire(self, off: int, n: int) -> bytes:
        """Exactement n octets, sinon Illisible."""
        if off < 0 or n < 0 or off + n > self.taille:
            raise Illisible('lecture hors du volume')
        out = []
        while n:
            debut, longueur, fd, pos = self.t[bisect.bisect_right(self.debuts, off) - 1]
            b = os.pread(fd, min(n, debut + longueur - off), pos + off - debut)
            if not b:
                raise Illisible('image plus courte que prévu')
            out.append(b)
            off += len(b)
            n -= len(b)
        return out[0] if len(out) == 1 else b''.join(out)

    def partie(self, off: int, n: int) -> 'Zone':
        if off < 0 or n <= 0 or off + n > self.taille:
            raise Illisible('zone hors du disque')
        out, fait = [], 0
        while fait < n:
            debut, longueur, fd, pos = self.t[bisect.bisect_right(self.debuts, off + fait) - 1]
            dedans = off + fait - debut
            m = min(n - fait, longueur - dedans)
            out.append((fait, m, fd, pos + dedans))
            fait += m
        return Zone(out)


def disque(fd: int) -> Zone:
    n = os.lseek(fd, 0, os.SEEK_END)
    return Zone([(0, n, fd, 0)] if n else [])


def _gpt(z: Zone, s: int) -> list[tuple] | None:
    for lba in (1, z.taille // s - 1):
        try:
            h = z.lire(lba * s, 512)
        except Illisible:
            continue
        taille, crc = _u('<II', h, 12)
        if h[:8] != b'EFI PART' or not 92 <= taille <= 512 or zlib.crc32(h[:16] + bytes(4) + h[20:taille]) != crc:
            continue
        table, nombre, pas, crc = _u('<QIII', h, 72)
        if not 128 <= pas <= 4096 or not 0 < nombre <= 1024:
            continue
        t = z.lire(table * s, nombre * pas)
        if zlib.crc32(t) != crc:
            continue
        out = []
        for i in range(nombre):
            e = t[i * pas:i * pas + 128]
            a, b = _u('<QQ', e, 32)
            if e[:16] != bytes(16) and a <= b and (b + 1) * s <= z.taille:
                out.append((i + 1, a * s, (b + 1 - a) * s, e[56:128].decode('utf-16-le', 'replace').split('\0')[0]))
        return out
    return None


def _mbr(z: Zone) -> list[tuple] | None:
    s = z.lire(0, 512)
    if s[510:] != b'\x55\xaa' or any(s[446 + 16 * i] not in (0, 0x80) for i in range(4)):
        return None
    out, etendue = [], None
    for i in range(4):
        typ, debut, n = s[446 + 16 * i + 4], *_u('<II', s, 446 + 16 * i + 8)
        if typ and n and debut and (debut + n) * 512 <= z.taille:
            if typ in (5, 0xF, 0x85):
                etendue = etendue or debut
            else:
                out.append((i + 1, debut * 512, n * 512))
    vus, ici, num = set(), etendue, 5
    while ici and ici not in vus and num < 128:              # chaîne des partitions logiques
        vus.add(ici)
        e = z.lire(ici * 512, 512)
        if e[510:] != b'\x55\xaa':
            break
        suite = None
        for i in range(4):
            typ, debut, n = e[446 + 16 * i + 4], *_u('<II', e, 446 + 16 * i + 8)
            if typ in (5, 0xF, 0x85):
                suite = suite or (etendue + debut if n else None)
            elif typ and n and (ici + debut + n) * 512 <= z.taille:
                out.append((num, (ici + debut) * 512, n * 512))
                num += 1
        ici = suite
    return out


def partitions(z: Zone) -> list[tuple]:
    """[(numéro, début, longueur)], numéros du noyau Linux ; [(0, 0, taille)] pour un disque sans table."""
    if z.taille < 1024:
        return []
    s = z.lire(0, 512)
    entier = [(0, 0, z.taille)]
    if s[3:11] in (b'NTFS    ', b'EXFAT   ', b'-FVE-FS-') or (s[0] in (0xEB, 0xE9) and _fat_possible(s)):
        return entier
    if s[510:] == b'\x55\xaa' and any(s[446 + 16 * i + 4] == 0xEE for i in range(4)):
        for t in (512, 4096):
            p = _gpt(z, t)
            if p is not None:
                return [x[:3] for x in p]
    return _mbr(z) or entier


def _noms_gpt(z: Zone) -> list[str]:
    for t in (512, 4096):
        p = _gpt(z, t) if z.taille >= 8 * t else None
        if p is not None:
            return [x[3] for x in p]
    return []


def _fat_possible(s: bytes) -> bool:
    octets, par, reserves, nb = _u('<HBHB', s, 11)
    return (octets in (512, 1024, 2048, 4096) and par > 0 and par & (par - 1) == 0 and reserves > 0 and nb in (1, 2)
            and s[21] >= 0xF0 and (s[54:57] == b'FAT' or s[82:85] == b'FAT'))


def _texte(b: bytes) -> str:
    return b.split(b'\0')[0].decode('utf-8', 'replace').strip()


SIGNATURES = ((0x10040, b'_BHRfS_M', 'btrfs'), (0, b'LUKS\xba\xbe', 'crypto_LUKS'), (3, b'EXFAT   ', 'exfat'), (3, b'-FVE-FS-', 'BitLocker'),
              (3, b'ReFS\0\0\0\0', 'ReFS'), (4086, b'SWAPSPACE2', 'swap'), (4096, b'\xfc\x4e\x2b\xa9', 'linux_raid_member'),
              (0, b'\xfc\x4e\x2b\xa9', 'linux_raid_member'), (0x8001, b'CD001', 'iso9660'), (0, b'hsqs', 'squashfs'))


def identifier(z: Zone) -> dict:
    """{type, etiquette, uuid} d'un volume ; type « inconnu » si rien n'est reconnu."""
    def en(off, n):
        try:
            return z.lire(off, n)
        except Illisible:
            return bytes(n)
    s = en(0, 512)
    if s[:4] == b'XFSB':
        return {'type': 'xfs', 'etiquette': _texte(s[108:120]), 'uuid': str(uuid.UUID(bytes=s[32:48]))}
    if s[3:11] == b'NTFS    ':
        return {'type': 'ntfs', 'etiquette': _etiquette_ntfs(z, s), 'uuid': f'{_u("<Q", s, 72)[0]:016X}'}
    if s[510:] == b'\x55\xaa' and _fat_possible(s):
        serie = _u('<I', s, 67 if s[82:85] == b'FAT' else 39)[0]
        try:
            nom = Fat(z).etiquette
        except Illisible:
            nom = ''
        return {'type': 'vfat', 'etiquette': nom, 'uuid': f'{serie >> 16:04X}-{serie & 0xFFFF:04X}'}
    for i in range(4):
        x = en(i * 512, 512)
        if x[:8] == b'LABELONE' and x[24:32] == b'LVM2 001':
            return {'type': 'LVM2_member', 'etiquette': '', 'uuid': ''}
    for off, magie, nom in SIGNATURES:
        if en(off, len(magie)) == magie:
            return {'type': nom, 'etiquette': '', 'uuid': ''}
    x = en(1024, 1024)
    if x[56:58] == b'\x53\xef':
        compat, incompat = _u('<II', x, 92)
        typ = 'ext4' if incompat & ~(Ext.FILETYPE | Ext.RECOVER) else 'ext3' if compat & 4 else 'ext2'
        return {'type': typ, 'etiquette': _texte(x[120:136]), 'uuid': str(uuid.UUID(bytes=x[104:120]))}
    return {'type': 'inconnu', 'etiquette': '', 'uuid': ''}


def _etiquette_ntfs(z: Zone, s: bytes) -> str:
    """Nom du volume : attribut 0x60 de l'enregistrement 3 ($Volume) de la $MFT."""
    try:
        octets, par = _u('<HB', s, 11)
        mft, = _u('<Q', s, 48)
        n, = _u('<b', s, 64)
        grappe = octets * (par if par < 0x80 else 1 << (256 - par))
        taille = n * grappe if n > 0 else 1 << -n
        if not 512 <= taille <= 65536:
            return ''
        e = z.lire(mft * grappe + 3 * taille, taille)
        pos, = _u('<H', e, 20)
        while pos + 24 <= 510:
            typ, longueur = _u('<II', e, pos)
            if typ == 0x60 and not e[pos + 8]:
                m, debut = _u('<IH', e, pos + 16)
                return e[pos + debut:pos + debut + m].decode('utf-16-le', 'replace')
            if typ == 0xFFFFFFFF or longueur < 16:
                break
            pos += longueur
    except (Illisible, ValueError):
        pass
    return ''


def volumes(disques: list[Zone]) -> tuple[list[dict], list[str]]:
    """Volumes de tous les disques, toujours dans le même ordre, et erreurs. Un volume : {disque, partition ou lv, type, etiquette, uuid,
    taille, zone}."""
    out, erreurs, pvs = [], [], {}

    def ajouter(z, i, **k):
        out.append({'disque': i, **k, **identifier(z), 'taille': z.taille, 'zone': z})
    for i, d in enumerate(disques):
        try:
            ps = partitions(d)
        except Illisible as e:
            erreurs.append(f'disque {i} : {e}')
            continue
        for num, debut, n in ps:
            z = d.partie(debut, n)
            if identifier(z)['type'] != 'LVM2_member':
                ajouter(z, i, partition=num)
                continue
            try:
                pv = lvmmeta.read_pv(lambda o, m, z=z: z.lire(o, m))
            except ERREURS as e:
                erreurs.append(f'LVM, disque {i}, partition {num} : {e}')
                continue
            if pv:
                pvs[pv['uuid']] = (z, pv['text'], i)
    groupes: dict[str, tuple] = {}
    for uid, (z, texte, i) in pvs.items():
        try:
            nom, vg = lvmmeta.volume_group(texte)
        except ERREURS as e:
            erreurs.append(f'LVM, disque {i} : {e}')
            continue
        g = groupes.setdefault(nom, (vg, {}, i))
        g[1][uid] = z
    for nom, (vg, zones, i) in groupes.items():
        try:
            plans, refus = lvmmeta.tranches(vg, zones)
        except ERREURS as e:
            erreurs.append(f'LVM {nom} : {e}' if isinstance(e, ValueError) else f'LVM {nom} : métadonnées incohérentes')
            continue
        erreurs += [f'LVM {nom} : {r}' for r in refus]
        for lv, plan in plans.items():
            t, debut = [], 0
            try:
                for z, off, n in plan:
                    for _, m, fd, pos in z.partie(off, n).t:
                        t.append((debut, m, fd, pos))
                        debut += m
                if t:
                    ajouter(Zone(t), i, lv=f'{nom}/{lv}')
            except Illisible as e:
                erreurs.append(f'LVM {nom}/{lv} : {e}')
    return out, erreurs


def etiquettes(d: Zone) -> set[str]:
    """Étiquettes des systèmes de fichiers et noms des partitions GPT d'un disque ; lève une exception si une partie est illisible."""
    out = {identifier(d)['etiquette']} | set(_noms_gpt(d))
    for _, debut, n in partitions(d):
        out.add(identifier(d.partie(debut, n))['etiquette'])
    return out - {''}


def ouvrir(z: Zone, typ: str):
    classes = {'ext2': Ext, 'ext3': Ext, 'ext4': Ext, 'xfs': Xfs, 'vfat': Fat}
    if typ not in classes:
        raise Illisible(f'système de fichiers non lu : {typ}')
    return classes[typ](z)


# ================================================================================================ commun aux systèmes de fichiers
class _Lecteur:
    bloc: int
    z: Zone

    def _plages(self, n) -> list[tuple]:                     # [(bloc logique, nombre, position en octets ou None)], triées
        raise NotImplementedError

    def morceaux(self, n, debut: int = 0, fin: int | None = None):
        """Contenu du fichier entre deux positions, par morceaux ; les trous et les blocs réservés jamais écrits valent zéro."""
        fin = self.stat(n).size if fin is None else min(fin, self.stat(n).size)
        for logique, nombre, pos in self._plages(n):
            a, b = logique * self.bloc, (logique + nombre) * self.bloc
            if b <= debut:
                continue
            if debut >= fin:
                return
            if a > debut:
                yield from _zeros(min(a, fin) - debut)
                debut = min(a, fin)
            b = min(b, fin)
            if pos is None:
                yield from _zeros(b - debut)
                debut = max(debut, b)
            while debut < b:
                m = min(MORCEAU, b - debut)
                yield self.z.lire(pos + debut - a, m)
                debut += m
        if debut < fin:
            yield from _zeros(fin - debut)

    def _tout(self, n, maxi: int = 64 << 20) -> bytes:
        if self.stat(n).size > maxi:
            raise Illisible('objet trop grand')
        return b''.join(self.morceaux(n))


def _zeros(n: int):
    z = bytes(min(n, MORCEAU)) if n > 0 else b''
    while n > 0:
        yield z[:n] if n < len(z) else z
        n -= len(z)


def _trier(plages: list[tuple]) -> list[tuple]:
    if len(plages) > ENTREES_MAX:
        raise Illisible('trop de fragments')
    plages.sort(key=lambda p: p[0])
    fin = 0
    for logique, nombre, _ in plages:
        if logique < fin or nombre <= 0:
            raise Illisible('fragments incohérents')
        fin = logique + nombre
    return plages


# ================================================================================================ ext2, ext3, ext4
class Ext(_Lecteur):
    FILETYPE, RECOVER, META_BG, BIT64 = 2, 4, 0x10, 0x80
    CONNUES = 2 | 4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000
    F_EXTENTS, F_CHIFFRE, F_INLINE = 0x80000, 0x800, 0x10000000
    PREFIXES = {1: 'user.', 4: 'trusted.', 6: 'security.', 7: 'system.', 8: 'system.richacl'}

    def __init__(self, z: Zone):
        self.z = z
        s = z.lire(1024, 1024)
        if s[56:58] != b'\x53\xef':
            raise Illisible('superbloc ext absent')
        self.inodes, blocs = _u('<II', s)
        self.premier, log = _u('<II', s, 20)
        self.par_groupe, _, self.inodes_groupe = _u('<III', s, 32)
        rev, = _u('<I', s, 76)
        self.taille_inode = _u('<H', s, 88)[0] if rev else 128
        _, incompat, ro = _u('<III', s, 92)
        if not rev:
            incompat = ro = 0
        if incompat & ~self.CONNUES:
            raise Illisible(f'option ext4 non prise en charge ({incompat & ~self.CONNUES:#x})')
        if (log > 6 or not self.par_groupe or not self.inodes_groupe or not 128 <= self.taille_inode <= 1024 << log
                or self.taille_inode & (self.taille_inode - 1)
                or incompat & self.BIT64 and _u('<H', s, 254)[0] > 1024 << log):
            raise Illisible('superbloc ext incohérent')
        self.bloc = 1024 << log
        if incompat & self.BIT64:
            blocs |= _u('<I', s, 336)[0] << 32
        self.taille_desc = max(_u('<H', s, 254)[0], 32) if incompat & self.BIT64 else 32
        self.incompat, self.creux = incompat, ro & 1
        self.meta_bg = _u('<I', s, 260)[0] if incompat & self.META_BG else None
        self.copies = _u('<II', s, 588) if _u('<I', s, 92)[0] & 0x200 else None        # sparse_super2
        self.groupes = (blocs - self.premier + self.par_groupe - 1) // self.par_groupe
        self.racine = 2
        self._table = lru_cache(65536)(self._table)
        self._inode = lru_cache(8192)(self._inode)

    def _super(self, g: int) -> bool:
        if g == 0:
            return True
        if self.copies:
            return g in self.copies
        if not self.creux or g == 1:
            return True
        return any(_puissance(g, b) for b in (3, 5, 7))

    def _table(self, g: int) -> int:
        """Premier bloc de la table des inodes du groupe."""
        if not 0 <= g < self.groupes:
            raise Illisible('groupe hors du volume')
        par_bloc = self.bloc // self.taille_desc
        i = g // par_bloc
        if self.meta_bg is None or i < self.meta_bg:
            b = self.premier + 1 + i
        else:
            debut = i * par_bloc
            b = self.premier + debut * self.par_groupe + self._super(debut)
        d = self.z.lire(b * self.bloc + g % par_bloc * self.taille_desc, self.taille_desc)
        return _u('<I', d, 8)[0] | (_u('<I', d, 40)[0] << 32 if self.taille_desc >= 64 else 0)

    def _inode(self, n: int) -> bytes:
        if not 0 < n <= self.inodes:
            raise Illisible('inode hors du volume')
        g, i = divmod(n - 1, self.inodes_groupe)
        return self.z.lire(self._table(g) * self.bloc + i * self.taille_inode, self.taille_inode)

    def stat(self, n: int) -> St:
        b = self._inode(n)
        mode, uid, taille, _, _, mtime, _, gid, liens = _u('<HHIIIiIHH', b)
        uid, gid = uid | _u('<H', b, 120)[0] << 16, gid | _u('<H', b, 122)[0] << 16
        if not mode or not liens:
            raise Illisible(f'inode {n} libre')
        if stat.S_ISREG(mode) or self.incompat & 0x4000:
            taille |= _u('<I', b, 108)[0] << 32
        ns = 0
        if self.taille_inode >= 140 and _u('<H', b, 128)[0] >= 12:
            x, = _u('<I', b, 136)
            mtime, ns = mtime + ((x & 3) << 32), min(x >> 2, 999_999_999)
        rdev = 0
        if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            a, d = _u('<II', b, 40)
            rdev = os.makedev(a >> 8 & 0xFF, a & 0xFF) if a else os.makedev(d >> 8 & 0xFFF, d & 0xFF | d >> 12 & 0xFFF00)
        return St(mode, taille, mtime * 10**9 + ns, uid, gid, n, liens, rdev)

    def _plages(self, n: int) -> list[tuple]:
        b = self._inode(n)
        drapeaux, = _u('<I', b, 32)
        if drapeaux & self.F_CHIFFRE:
            raise Illisible('fichier chiffré par ext4 (fscrypt)')
        if drapeaux & self.F_EXTENTS:
            out = []
            self._extents(b[40:100], None, out)
            return _trier(out)
        nb = (self.stat(n).size + self.bloc - 1) // self.bloc
        directs = _u('<15I', b, 40)
        out: list[tuple] = []
        for i in range(min(nb, 12)):
            self._bloc(out, i, directs[i])
        par, base = self.bloc // 4, 12
        for niveau in (1, 2, 3):
            if base < nb:
                self._indirect(directs[11 + niveau], niveau, base, nb, out)
            base += par ** niveau
        return _trier(out)

    def _bloc(self, out: list, logique: int, b: int) -> None:
        if not b:
            return
        if out and out[-1][0] + out[-1][1] == logique and out[-1][2] + out[-1][1] * self.bloc == b * self.bloc:
            out[-1] = (out[-1][0], out[-1][1] + 1, out[-1][2])
        else:
            out.append((logique, 1, b * self.bloc))
        if len(out) > ENTREES_MAX:
            raise Illisible('trop de fragments')

    def _indirect(self, b: int, niveau: int, base: int, nb: int, out: list) -> None:
        if not b:
            return                                            # trou : tout ce que ce bloc décrirait est vide
        par = self.bloc // 4
        for i, x in enumerate(_u(f'<{par}I', self.z.lire(b * self.bloc, self.bloc))):
            logique = base + i * par ** (niveau - 1)
            if logique >= nb:
                return
            if niveau == 1:
                self._bloc(out, logique, x)
            else:
                self._indirect(x, niveau - 1, logique, nb, out)

    def _extents(self, b: bytes, attendu: int | None, out: list) -> None:
        magie, nb, _, prof = _u('<HHHH', b)
        if magie != 0xF30A or prof > 5 or attendu not in (None, prof) or 12 + 12 * nb > len(b):
            raise Illisible('arbre des extents incohérent')
        for i in range(nb):
            if prof:
                bas, haut = _u('<IH', b, 12 + 12 * i + 4)
                self._extents(self.z.lire((haut << 32 | bas) * self.bloc, self.bloc), prof - 1, out)
            else:
                logique, n, haut, bas = _u('<IHHI', b, 12 + 12 * i)
                # plus de 32768 : bloc réservé, jamais écrit
                out.append((logique, n, (haut << 32 | bas) * self.bloc) if n <= 32768 else (logique, n - 32768, None))
            if len(out) > ENTREES_MAX:
                raise Illisible('trop de fragments')

    def morceaux(self, n: int, debut: int = 0, fin: int | None = None):
        b = self._inode(n)
        if _u('<I', b, 32)[0] & self.F_INLINE:
            taille = self.stat(n).size
            d = (b[40:100] + self._bruts(n).get((7, b'data'), b''))[:taille]
            yield d.ljust(taille, b'\0')[debut:fin]
        else:
            yield from super().morceaux(n, debut, fin)

    def lien(self, n: int) -> bytes:
        s = self.stat(n)
        if s.size < 60 and not _u('<I', self._inode(n), 32)[0] & (self.F_INLINE | self.F_CHIFFRE):
            return self._inode(n)[40:40 + s.size]
        return self._tout(n, 65536)

    def entrees(self, n: int):
        b = self._inode(n)
        if _u('<I', b, 32)[0] & self.F_INLINE:
            yield from self._dirents(b[44:100])
            suite = self._bruts(n).get((7, b'data'))
            if suite:
                yield from self._dirents(suite)
            return
        reste = b''
        for m in self.morceaux(n):
            reste += m
            for i in range(0, len(reste) - self.bloc + 1, self.bloc):
                yield from self._dirents(reste[i:i + self.bloc])
            reste = reste[len(reste) // self.bloc * self.bloc:]

    def _dirents(self, b: bytes):
        i = 0
        while i + 8 <= len(b):
            n, longueur, nom = _u('<IHB', b, i)
            if longueur in (0, 65535) and len(b) == 65536:
                longueur = 65536
            elif len(b) == 65536:
                longueur = longueur & 0xFFFC | (longueur & 3) << 16
            if longueur < 8 or i + longueur > len(b) or nom + 8 > longueur:
                raise Illisible('dossier ext incohérent')
            x = b[i + 8:i + 8 + nom]
            if n and x not in (b'', b'.', b'..'):
                yield x, n
            i += longueur

    def _bruts(self, n: int) -> dict[tuple, bytes]:
        """Attributs étendus : {(préfixe, nom): valeur}."""
        b, out = self._inode(n), {}
        if self.taille_inode > 128:
            d = 128 + _u('<H', b, 128)[0]
            if d + 4 <= len(b) and b[d:d + 4] == b'\0\0\x02\xea':
                self._liste(b[d + 4:], 0, out)
        bloc = _u('<I', b, 104)[0] | (_u('<H', b, 118)[0] << 32)
        if bloc:
            x = self.z.lire(bloc * self.bloc, self.bloc)
            if x[:4] != b'\0\0\x02\xea':
                raise Illisible('attributs étendus incohérents')
            self._liste(x, 32, out)
        return out

    def _liste(self, b: bytes, i: int, out: dict) -> None:
        while i + 4 <= len(b) and b[i:i + 4] != bytes(4):
            nom, prefixe, off, ino, taille = _u('<BBHII', b, i)
            cle = (prefixe, b[i + 16:i + 16 + nom])
            if ino:
                v = self._tout(ino, 1 << 20)[:taille]
            else:
                v = b[off:off + taille] if taille else b''
            if len(v) != taille:
                raise Illisible('attributs étendus incohérents')
            out[cle] = v
            i += (16 + nom + 3) & ~3

    def xattrs(self, n: int) -> dict[str, bytes]:
        out = {}
        for (p, nom), v in self._bruts(n).items():
            if p in (2, 3):
                out['system.posix_acl_' + ('access' if p == 2 else 'default')] = self._acl(v)
            elif (p, nom) != (7, b'data') and p in self.PREFIXES:
                out[self.PREFIXES[p] + nom.decode('utf-8', 'surrogateescape')] = v
        return out

    @staticmethod
    def _acl(v: bytes) -> bytes:
        out, i = [], 4
        while i < len(v):
            t, p = _u('<HH', v, i)
            i += 4
            ident = None
            if t in (2, 8):
                ident, = _u('<I', v, i)
                i += 4
            out.append((t, p, ident))
        return _acl(out)


def _puissance(n: int, b: int) -> bool:
    while n % b == 0:
        n //= b
    return n == 1


# ================================================================================================ XFS
class Xfs(_Lecteur):
    def __init__(self, z: Zone):
        self.z = z
        s = z.lire(0, 512)
        if s[:4] != b'XFSB':
            raise Illisible('superbloc XFS absent')
        self.bloc, = _u('>I', s, 4)
        self.racine, = _u('>Q', s, 56)
        self.blocs_ag, self.nb_ag = _u('>II', s, 84)
        self.version = _u('>H', s, 100)[0] & 15
        self.taille_inode, self.par_bloc = _u('>HH', s, 104)
        self.log_inode, self.log_ag = s[123], s[124]
        f2, = _u('>I', s, 200)
        incompat = _u('>I', s, 216)[0] if self.version == 5 else 0
        if self.version not in (4, 5) or incompat & ~0xFF:
            raise Illisible(f'version ou option XFS non prise en charge (v{self.version}, {incompat & ~0xFF:#x})')
        if (not 512 <= self.bloc <= 65536 or self.bloc & (self.bloc - 1) or not 256 <= self.taille_inode <= 2048
                or self.taille_inode * self.par_bloc != self.bloc or 1 << self.log_inode != self.par_bloc or s[192] > 7
                or not self.nb_ag or not 0 < self.blocs_ag <= 1 << self.log_ag <= 1 << 31):
            raise Illisible('superbloc XFS incohérent')
        self.type_dossier = bool(incompat & 1 if self.version == 5 else f2 & 0x200)
        self.bloc_dossier = self.bloc << s[192]
        self.v5 = self.version == 5
        self._inode = lru_cache(8192)(self._inode)

    def _position(self, fsb: int) -> int:
        ag, b = fsb >> self.log_ag, fsb & (1 << self.log_ag) - 1
        if ag >= self.nb_ag or b >= self.blocs_ag:
            raise Illisible('bloc XFS hors du volume')
        return (ag * self.blocs_ag + b) * self.bloc

    def _inode(self, n: int) -> bytes:
        b = self.z.lire(self._position(n >> self.log_inode) + (n & self.par_bloc - 1) * self.taille_inode, self.taille_inode)
        if b[:2] != b'IN' or b[4] not in (1, 2, 3):
            raise Illisible(f'inode {n} incohérent')
        return b

    @staticmethod
    def _drapeaux2(b: bytes) -> int:
        return _u('>Q', b, 120)[0] if b[4] == 3 else 0

    def stat(self, n: int) -> St:
        b = self._inode(n)
        mode, _, _, liens1, uid, gid, liens = _u('>HBBHIII', b, 2)
        if not mode:
            raise Illisible(f'inode {n} libre')
        if self._drapeaux2(b) & 8:
            ns = _u('>Q', b, 40)[0] - (1 << 31) * 10**9
        else:
            s, r = _u('>iI', b, 40)
            ns = s * 10**9 + min(r, 999_999_999)
        rdev = 0
        if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            d, = _u('>I', b, self._coeur(b))
            rdev = os.makedev(d >> 18, d & 0x3FFFF)
        return St(mode, _u('>Q', b, 56)[0], ns, uid, gid, n, liens1 if b[4] == 1 else liens, rdev)

    @staticmethod
    def _coeur(b: bytes) -> int:
        return 176 if b[4] == 3 else 100

    def _fourche(self, b: bytes, attributs: bool) -> tuple[bytes, int, int]:
        """(octets, format, nombre d'extents) de la partie « données » ou « attributs » de l'inode."""
        d, decalage = self._coeur(b), b[82] * 8
        if d + decalage > len(b):
            raise Illisible('inode XFS incohérent')
        if self._drapeaux2(b) & 16:
            nb, nb_a = _u('>Q', b, 24)[0], _u('>I', b, 76)[0]
        else:
            nb, nb_a = _u('>IH', b, 76)
        if attributs:
            return (b[d + decalage:], b[83], nb_a) if decalage else (b'', 1, 0)
        return b[d:d + decalage] if decalage else b[d:], b[5], nb

    def _plages(self, n: int, attributs: bool = False) -> list[tuple]:
        b = self._inode(n)
        if not attributs and _u('>H', b, 90)[0] & 1:
            raise Illisible('fichier XFS sur un volume temps réel')
        f, fmt, nb = self._fourche(b, attributs)
        out: list[tuple] = []
        if fmt == 2:
            if nb * 16 > len(f):
                raise Illisible('inode XFS incohérent')
            self._extents(f, 0, nb, out)
        elif fmt == 3:
            niveau, nb = _u('>HH', f)
            maxi = (len(f) - 4) // 16
            if not 0 < niveau < 10 or nb > maxi:
                raise Illisible('arbre XFS incohérent')
            for p in _u(f'>{nb}Q', f, 4 + maxi * 8):
                self._arbre(p, niveau - 1, out)
        else:
            raise Illisible('format d\'inode XFS inattendu')
        return _trier(out)

    def _arbre(self, fsb: int, niveau: int, out: list) -> None:
        b = self.z.lire(self._position(fsb), self.bloc)
        magie, ici, nb = _u('>4sHH', b)
        tete = 72 if self.v5 else 24
        maxi = (self.bloc - tete) // 16
        if magie != (b'BMA3' if self.v5 else b'BMAP') or ici != niveau or nb > maxi:
            raise Illisible('arbre XFS incohérent')
        if niveau == 0:
            self._extents(b, tete, nb, out)
            return
        for p in _u(f'>{nb}Q', b, tete + maxi * 8):
            self._arbre(p, niveau - 1, out)

    def _extents(self, b: bytes, d: int, nb: int, out: list) -> None:
        for i in range(nb):
            x, y = _u('>QQ', b, d + 16 * i)
            logique, fsb, n = x >> 9 & (1 << 54) - 1, (x & 511) << 43 | y >> 21, y & (1 << 21) - 1
            pos = None if x >> 63 else self._position(fsb)        # bit 63 : réservé, jamais écrit
            out.append((logique, n, pos))
        if len(out) > ENTREES_MAX:
            raise Illisible('trop de fragments')

    def morceaux(self, n: int, debut: int = 0, fin: int | None = None):
        b = self._inode(n)
        f, fmt, _ = self._fourche(b, False)
        if fmt == 1:
            yield f[:self.stat(n).size][debut:fin]
        else:
            yield from super().morceaux(n, debut, fin)

    def _bloc(self, plages: list[tuple], logique: int, n: int = 1) -> bytes:
        """n blocs consécutifs d'un fichier (métadonnées : jamais dans un trou)."""
        out = []
        i = bisect.bisect_right(plages, logique, key=lambda p: p[0]) - 1
        while n:
            if not 0 <= i < len(plages):
                raise Illisible('bloc XFS absent')
            a, nb, pos = plages[i]
            if pos is None or not a <= logique < a + nb:
                raise Illisible('bloc XFS absent')
            m = min(n, a + nb - logique)
            out.append(self.z.lire(pos + (logique - a) * self.bloc, m * self.bloc))
            logique, n, i = logique + m, n - m, i + 1
        return b''.join(out)

    def lien(self, n: int) -> bytes:
        taille = self.stat(n).size
        if taille > 65536:
            raise Illisible('lien trop long')
        f, fmt, _ = self._fourche(self._inode(n), False)
        if fmt == 1:
            return f[:taille]
        if not self.v5:
            return self._tout(n, 65536)
        plages, out = self._plages(n), b''
        for logique in range(plages[-1][0] + plages[-1][1] if plages else 0):
            b = self._bloc(plages, logique)
            magie, _, m = _u('>4sII', b)
            if magie != b'XSLM' or m > self.bloc - 56:
                raise Illisible('lien XFS incohérent')
            out += b[56:56 + m]
            if len(out) >= taille:
                break
        return out[:taille]

    def entrees(self, n: int):
        b = self._inode(n)
        f, fmt, _ = self._fourche(b, False)
        t = int(self.type_dossier)
        if fmt == 1:
            nb, grands = _u('>BB', f)
            i, taille = 2 + (8 if grands else 4), 8 if grands else 4
            for _ in range(nb):
                nom, = _u('>B', f, i)
                fin = i + 3 + nom + t
                ino, = _u('>Q' if grands else '>I', f, fin)
                yield f[i + 3:i + 3 + nom], ino
                i = fin + taille
            return
        plages = self._plages(n)
        par, tete = self.bloc_dossier // self.bloc, 64 if self.v5 else 16
        limite, dernier = (1 << 35) // self.bloc, -1            # au-delà : index du dossier
        for a, nb, _ in plages:
            for d in range(max(a // par, dernier + 1), (min(a + nb, limite) + par - 1) // par):
                dernier = d
                x = self._bloc(plages, d * par, par)
                magie, i, fin = x[:4], tete, len(x)
                if magie in (b'XDB3', b'XD2B'):
                    fin -= 8 + 8 * _u('>I', x, len(x) - 8)[0]
                elif magie not in (b'XDD3', b'XD2D'):
                    raise Illisible('dossier XFS incohérent')
                while i + 8 <= fin:
                    if x[i:i + 2] == b'\xff\xff':
                        longueur, = _u('>H', x, i + 2)
                        if longueur < 8 or longueur & 7:
                            raise Illisible('dossier XFS incohérent')
                        i += longueur
                        continue
                    ino, nom = _u('>QB', x, i)
                    v = x[i + 9:i + 9 + nom]
                    if not nom or i + 9 + nom + t + 2 > fin:
                        raise Illisible('dossier XFS incohérent')
                    if v not in (b'.', b'..'):
                        yield v, ino
                    i += (9 + nom + t + 2 + 7) & ~7

    def _attributs(self, n: int):
        """(drapeaux, nom, valeur) de chaque attribut étendu."""
        f, fmt, _ = self._fourche(self._inode(n), True)
        if not f:
            return
        if fmt == 1:
            if len(f) < 4:
                return
            nb, i = f[2], 4
            for _ in range(nb):
                nom, val, d = _u('>BBB', f, i)
                x = f[i + 3:i + 3 + nom + val]
                if len(x) != nom + val:
                    raise Illisible('attributs XFS incohérents')
                yield d, x[:nom], x[nom:]
                i += 3 + nom + val
            return
        plages = self._plages(n, True)
        if not plages:
            return
        t = 56 if self.v5 else 12
        ici, vus = 0, set()
        b = self._bloc(plages, 0)
        while _u('>H', b, 8)[0] in (0xFEBE, 0x3EBE):                 # descend jusqu'à la première feuille
            vus.add(ici)
            ici, = _u('>I', b, t + (8 if self.v5 else 4) + 4)
            if ici in vus:
                raise Illisible('attributs XFS incohérents')
            b = self._bloc(plages, ici)
        while True:
            suite, _, magie = _u('>IIH', b)
            if magie not in (0xFBEE, 0x3BEE) or ici in vus:
                raise Illisible('attributs XFS incohérents')
            vus.add(ici)
            for i in range(_u('>H', b, t)[0]):
                off, d = _u('>HB', b, (80 if self.v5 else 32) + 8 * i + 4)
                if d & 0x80:
                    continue                                         # écriture interrompue
                if d & 1:
                    val, nom = _u('>HB', b, off)
                    x = b[off + 3:off + 3 + nom + val]
                    if len(x) != nom + val:
                        raise Illisible('attributs XFS incohérents')
                    yield d, x[:nom], x[nom:]
                else:
                    bloc, val, nom = _u('>IIB', b, off)
                    yield d, b[off + 9:off + 9 + nom], self._distante(plages, bloc, val)
            if not suite:
                return
            ici, b = suite, self._bloc(plages, suite)

    def _distante(self, plages: list[tuple], bloc: int, taille: int) -> bytes:
        if taille > 65536:
            raise Illisible('attributs XFS incohérents')
        out = b''
        while len(out) < taille:
            b = self._bloc(plages, bloc)
            if self.v5:
                magie, _, m = _u('>4sII', b)
                if magie != b'XARM' or not 0 < m <= self.bloc - 56:
                    raise Illisible('attributs XFS incohérents')
                b = b[56:56 + m]
            out, bloc = out + b, bloc + 1
        return out[:taille]

    def xattrs(self, n: int) -> dict[str, bytes]:
        out = {}
        for d, nom, v in self._attributs(n):
            if d & 8:
                continue                                             # lien vers le dossier parent, interne à XFS
            if d & 2 and nom in (b'SGI_ACL_FILE', b'SGI_ACL_DEFAULT'):
                nb, = _u('>I', v)
                e = [_u('>IIH', v, 4 + 12 * i) for i in range(nb)] if nb <= len(v) // 12 else []
                out['system.posix_acl_' + ('access' if nom.endswith(b'FILE') else 'default')] = _acl(
                    (t, p, i if t in (2, 8) else None) for t, i, p in e)
            else:
                out[('trusted.' if d & 2 else 'security.' if d & 4 else 'user.') + nom.decode('utf-8', 'surrogateescape')] = v
        return out


# ================================================================================================ FAT12, FAT16, FAT32
class Fat(_Lecteur):
    """Un nœud est la position de son entrée de dossier (0 : la racine). Ni propriétaire ni droits : ceux d'un montage par root."""

    def __init__(self, z: Zone):
        self.z = z
        s = z.lire(0, 512)
        self.secteur, par, reserves, nb, racine, total, _, par_fat = _u('<HBHBHHBH', s, 11)
        total = total or _u('<I', s, 32)[0]
        par_fat = par_fat or _u('<I', s, 36)[0]
        if self.secteur not in (512, 1024, 2048, 4096) or not par or par & (par - 1) or not reserves or not nb or not par_fat:
            raise Illisible('secteur de démarrage FAT incohérent')
        self.bloc = self.secteur * par
        self.table = reserves * self.secteur
        fixe = self.table + nb * par_fat * self.secteur
        self.donnees = fixe + (racine * 32 + self.secteur - 1) // self.secteur * self.secteur
        self.grappes = (total * self.secteur - self.donnees) // self.bloc
        self.bits = 12 if self.grappes < 4085 else 16 if self.grappes < 65525 else 32
        if not _u('<H', s, 22)[0]:
            self.bits = 32
        if self.grappes <= 0 or (self.grappes + 2) * self.bits > par_fat * self.secteur * 8:
            raise Illisible('secteur de démarrage FAT incohérent')
        self.fixe = None if self.bits == 32 else (fixe, racine * 32)
        self.debut_racine = _u('<I', s, 44)[0] if self.bits == 32 else 0
        self.racine = 0
        self._noeuds: dict[int, tuple] = {}
        self._fat = lru_cache(256)(self._fat)
        self.etiquette = ''
        for e in self._bruts(0):
            if e[11] & 0x3F & 0x18 == 8 and e[11] & 15 != 15:
                self.etiquette = e[:11].decode('cp437').strip()
                break

    def _fat(self, i: int) -> bytes:
        n = 65536 * 3
        debut = self.table + i * n
        fin = self.table + ((self.grappes + 2) * self.bits + 7) // 8
        return self.z.lire(debut, min(n, fin - debut) + (1 if debut + n < fin else 0))

    def _suivante(self, c: int) -> int:
        pos = c * self.bits // 8
        b = self._fat(pos // 196608)
        i = pos % 196608
        if self.bits == 32:
            return _u('<I', b, i)[0] & 0x0FFFFFFF
        if self.bits == 16:
            return _u('<H', b, i)[0]
        v = b[i] | (b[i + 1] if i + 1 < len(b) else 0) << 8
        return v >> 4 if c & 1 else v & 0xFFF

    def _chaine(self, c: int, maxi: int) -> list[tuple]:
        out, logique, vues = [], 0, 0
        fin = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.bits]
        while c < fin and logique < maxi:
            if not 2 <= c < self.grappes + 2 or vues > self.grappes:
                raise Illisible('chaîne FAT incohérente')
            pos = self.donnees + (c - 2) * self.bloc
            if out and out[-1][2] + out[-1][1] * self.bloc == pos:
                out[-1] = (out[-1][0], out[-1][1] + 1, out[-1][2])
            else:
                out.append((logique, 1, pos))
            logique, vues, c = logique + 1, vues + 1, self._suivante(c)
        return out

    def _bruts(self, n: int):
        """Entrées de 32 octets d'un dossier ; leur position est notée dans self._pos."""
        if n == 0 and self.fixe:
            zones = [self.fixe]
        else:
            zones = [(p, nb * self.bloc) for _, nb, p in self._chaine(self.debut_racine if n == 0 else self._noeud(n)[1], 65536)]
        for pos, taille in zones:
            for k in range(0, taille, MORCEAU):
                b = self.z.lire(pos + k, min(MORCEAU, taille - k))
                for i in range(0, len(b), 32):
                    e = b[i:i + 32]
                    if e[0] == 0:
                        return
                    self._pos = pos + k + i
                    if e[0] != 0xE5:
                        yield e

    def _noeud(self, n: int) -> tuple:
        if n not in self._noeuds:
            if len(self._noeuds) > 65536:
                self._noeuds.clear()
            e = self.z.lire(n, 32)
            haut, heure, jour, bas, taille = _u('<HHHHI', e, 20)
            self._noeuds[n] = (e[11], bas | (haut << 16 if self.bits == 32 else 0), taille, heure, jour)
        return self._noeuds[n]

    def stat(self, n: int) -> St:
        if n == 0:
            return St(stat.S_IFDIR | 0o755, 0, 0, 0, 0, 0, 1, 0)
        attr, _, taille, h, j = self._noeud(n)
        try:
            t = calendar.timegm((1980 + (j >> 9), max(j >> 5 & 15, 1), max(j & 31, 1), h >> 11, h >> 5 & 63, (h & 31) * 2))
        except (ValueError, OverflowError):
            t = 0
        mode = 0o755 & ~(0o222 if attr & 1 else 0)
        return St(stat.S_IFDIR | mode if attr & 16 else stat.S_IFREG | mode, 0 if attr & 16 else taille, t * 10**9, 0, 0, n, 1, 0)

    def _plages(self, n: int) -> list[tuple]:
        _, c, taille, *_ = self._noeud(n)
        nb = (taille + self.bloc - 1) // self.bloc
        p = self._chaine(c, nb) if nb else []
        if nb and (not p or p[-1][0] + p[-1][1] < nb):
            raise Illisible('chaîne FAT plus courte que le fichier')
        return p

    def entrees(self, n: int):
        long: dict[int, bytes] = {}
        somme = None
        for e in self._bruts(n):
            if e[11] & 15 == 15:
                if e[0] & 0x40:
                    long, somme = {}, e[13]
                if e[13] == somme:
                    long[e[0] & 31] = e[1:11] + e[14:26] + e[28:32]
                continue
            nom, parties, s = None, long, 0
            long = {}
            if e[11] & 8 or e[0] == 0x2E:
                continue
            for c in e[:11]:
                s = ((s & 1) << 7) + (s >> 1) + c & 0xFF
            if parties and s == somme and sorted(parties) == list(range(1, len(parties) + 1)):
                nom = b''.join(parties[i] for i in sorted(parties)).decode('utf-16-le', 'replace').split('\0')[0]
            if not nom:
                base = (b'\xe5' + e[1:8] if e[0] == 5 else e[:8]).decode('cp850').rstrip(' ')
                suffixe = e[8:11].decode('cp850').rstrip(' ')
                nom = (base.lower() if e[12] & 8 else base) + ('.' + (suffixe.lower() if e[12] & 16 else suffixe) if suffixe else '')
            yield nom.replace('/', '_').encode(), self._pos

    def lien(self, n: int) -> bytes:
        raise Illisible('FAT n\'a pas de lien')

    def xattrs(self, n: int) -> dict[str, bytes]:
        return {}


# ================================================================================================ volume déjà monté dans le bac à sable (NTFS)
class Monte:
    """Même interface sur un dossier du bac à sable ; un nœud est son chemin."""

    def __init__(self, racine: str):
        self.racine = os.fsencode(racine)

    def stat(self, n: bytes) -> St:
        s = os.lstat(n)
        return St(s.st_mode, s.st_size, s.st_mtime_ns, s.st_uid, s.st_gid, s.st_ino, s.st_nlink, s.st_rdev)

    def entrees(self, n: bytes):
        with os.scandir(n) as it:
            for e in it:
                yield e.name, e.path

    def lien(self, n: bytes) -> bytes:
        return os.readlink(n)

    def morceaux(self, n: bytes, debut: int = 0, fin: int | None = None):
        fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            taille = os.fstat(fd).st_size
            fin = taille if fin is None else min(fin, taille)
            while debut < fin:
                b = os.pread(fd, min(MORCEAU, fin - debut), debut)
                if not b:
                    raise Illisible('fichier plus court que sa taille')
                yield b
                debut += len(b)
        finally:
            os.close(fd)

    def xattrs(self, n: bytes) -> dict[str, bytes]:
        """ntfs-3g répond EIO, et non ERANGE, quand le tampon est trop petit : taille demandée d'abord, par la libc."""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        noms = [*os.listxattr(n, follow_symlinks=False), 'system.ntfs_acl']
        out = {}
        for k in dict.fromkeys(noms):
            taille = libc.lgetxattr(n, os.fsencode(k), None, 0)
            if taille < 0:
                if k == 'system.ntfs_acl':
                    continue
                raise Illisible(f'attribut {k} illisible')
            buf = ctypes.create_string_buffer(taille or 1)
            m = libc.lgetxattr(n, os.fsencode(k), buf, taille) if taille else 0
            if m != taille:
                raise Illisible(f'attribut {k} illisible')
            out[k] = buf.raw[:m]
        return out

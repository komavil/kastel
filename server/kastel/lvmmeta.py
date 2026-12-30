"""Lecture des métadonnées LVM2 d'un volume physique, en lecture seule, sans les outils LVM.

But : retrouver les volumes logiques d'un point de restauration dans ses images de disques, sans activer le groupe dans
l'appliance (ni device-mapper, ni conflit de noms entre deux points d'une même VM). Appelé dans le bac à sable (lecteurs.py).

Format (lvm2, « LVM2 001 ») : étiquette « LABELONE » dans l'un des 4 premiers secteurs ; en-tête du PV (UUID, zones
de données, zones de métadonnées) ; en-tête de zone de métadonnées (« \\x20LVM2 x[5A%r0N*> ») dont raw_locn[0]
désigne le texte de configuration courant (tampon circulaire)."""
from __future__ import annotations

import re
import struct

SECTOR = 512
BANDES_MAX = 1 << 22
MDA_MAGIC = b' LVM2 x[5A%r0N*>'


class LvmError(ValueError):
    pass


def read_pv(read) -> dict | None:
    """read(offset, length) -> bytes. Renvoie {uuid, text} ou None si ce n'est pas un PV LVM2."""
    for s in range(4):
        sec = read(s * SECTOR, SECTOR)
        if sec[:8] != b'LABELONE':
            continue
        offset_xl = struct.unpack_from('<I', sec, 20)[0]
        if sec[24:32] != b'LVM2 001':
            raise LvmError('étiquette LVM d\'un type inconnu')
        pvh = sec[offset_xl:]
        uuid = pvh[:32].decode('ascii', 'replace')
        pos = 40
        data_areas, meta_areas = [], []
        for target in (data_areas, meta_areas):
            while True:
                if pos + 16 > len(pvh):
                    pvh += read(s * SECTOR + offset_xl + len(pvh), SECTOR)
                off, size = struct.unpack_from('<QQ', pvh, pos)
                pos += 16
                if off == 0:
                    break
                target.append((off, size))
        for off, size in meta_areas:
            hdr = read(off, SECTOR)
            if hdr[4:20] != MDA_MAGIC:
                continue
            start, mda_size = struct.unpack_from('<QQ', hdr, 24)
            roff, rsize = struct.unpack_from('<QQ', hdr, 40)
            if not rsize:
                continue
            if roff + rsize <= mda_size:
                txt = read(off + roff, rsize)
            else:                                     # tampon circulaire : la fin repart après l'en-tête
                first = mda_size - roff
                txt = read(off + roff, first) + read(off + SECTOR, rsize - first)
            return {'uuid': uuid, 'text': txt.rstrip(b'\x00').decode('utf-8', 'replace')}
        raise LvmError('volume physique LVM sans métadonnées lisibles')
    return None


_TOKEN = re.compile(r'\s*(?:(#[^\n]*)|("(?:[^"\\]|\\.)*")|([A-Za-z0-9_.+-]+)|(\{|\}|\[|\]|=|,))')


def _tokens(text: str):
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == '':
                return
            raise LvmError(f'métadonnées LVM illisibles près de « {text[pos:pos + 20]} »')
        pos = m.end()
        if m.group(1):
            continue
        if m.group(2):
            yield ('str', m.group(2)[1:-1].encode().decode('unicode_escape'))
        elif m.group(3):
            yield ('word', m.group(3))
        elif m.group(4):
            yield ('sym', m.group(4))


def parse_config(text: str) -> dict:
    toks = list(_tokens(text))
    i = 0

    def value():
        nonlocal i
        t = toks[i]
        if t == ('sym', '['):
            i += 1
            out = []
            while toks[i] != ('sym', ']'):
                if toks[i] == ('sym', ','):
                    i += 1
                    continue
                out.append(value())
            i += 1
            return out
        i += 1
        if t[0] == 'str':
            return t[1]
        try:
            return int(t[1])
        except ValueError:
            return t[1]

    def section(end_sym):
        nonlocal i
        d = {}
        while i < len(toks) and toks[i] != ('sym', end_sym):
            k = toks[i][1]
            i += 1
            if toks[i] == ('sym', '{'):
                i += 1
                d[k] = section('}')
                i += 1
            elif toks[i] == ('sym', '='):
                i += 1
                d[k] = value()
            else:
                raise LvmError(f'métadonnées LVM : « {k} » sans valeur')
        return d
    return section(None)


def volume_group(text: str) -> tuple[str, dict]:
    cfg = parse_config(text)
    for k, v in cfg.items():
        if isinstance(v, dict) and 'physical_volumes' in v:
            return k, v
    raise LvmError('aucun groupe de volumes dans les métadonnées')


def tranches(vg: dict, zones: dict) -> tuple[dict[str, list[tuple]], list[str]]:
    """Volumes logiques : {nom LV: [(zone, position, longueur)] en octets, dans l'ordre}. zones : UUID du PV (sans tirets) →
    zone ; et raison de chaque volume logique refusé, qui n'empêche pas de lire les autres. Les volumes fins, caches, instantanés et
    RAID LVM ne sont pas pris en charge."""
    ext = int(vg['extent_size']) * SECTOR
    if not 0 < ext <= 1 << 42:
        raise LvmError('taille d\'extent LVM incohérente')
    pvs = {}
    for name, pv in vg['physical_volumes'].items():
        uid = pv['id'].replace('-', '')
        if uid in zones:
            pvs[name] = (zones[uid], int(pv['pe_start']) * SECTOR)
    out, refus = {}, []
    for nom, lv in (vg.get('logical_volumes') or {}).items():
        if 'VISIBLE' in lv.get('status', []):
            try:
                out[nom] = _plan(nom, lv, pvs, ext)
            except LvmError as e:
                refus.append(str(e))
    return out, refus


def _plan(lv_name: str, lv: dict, pvs: dict, ext: int) -> list[tuple]:
    segs = sorted((v for k, v in lv.items() if k.startswith('segment') and isinstance(v, dict)), key=lambda s: s['start_extent'])
    plan, suite = [], 0
    for s in segs:
        if s['type'] != 'striped':
            raise LvmError(f'volume logique {lv_name} : segment « {s["type"]} » non pris en charge')
        st = s['stripes']
        n, nb = int(s.get('stripe_count', 1)), int(s['extent_count'])
        if int(s['start_extent']) != suite or nb <= 0 or n <= 0 or nb % n:
            raise LvmError(f'volume logique {lv_name} : segments incohérents')
        suite += nb
        refs = []
        for j in range(n):
            pvn, pe = st[2 * j], int(st[2 * j + 1])
            if pvn not in pvs:
                raise LvmError(f'volume logique {lv_name} : volume physique {pvn} absent du point')
            zone, debut = pvs[pvn]
            refs.append((zone, debut + pe * ext))
        if n == 1:
            plan.append((*refs[0], nb * ext))
            continue
        pas = int(s['stripe_size']) * SECTOR
        if pas <= 0 or ext % pas or nb * ext // pas > BANDES_MAX:
            raise LvmError(f'volume logique {lv_name} : bandes incohérentes ou trop nombreuses')
        plan += [(refs[k % n][0], refs[k % n][1] + k // n * pas, pas) for k in range(nb * ext // pas)]
    return plan

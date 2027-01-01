# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copie sur bandes LTO : bandothèque iSCSI (kassette ou toute bibliothèque réelle) ou attachée en SAS / FC,
politique GFS par niveau de service, WORM quand la cartouche l'est, catalogue, restauration depuis bande, éjection
vers le coffre et retour.

Place dans la chaîne : VM → dépôt (points chiffrés) → copie hors site → bande. Le point copié est le dernier point du
dépôt du niveau ; si le niveau désigne une destination hors site, c'est le dernier point déjà copié hors site (la bande
suit la copie hors site, jamais l'inverse).

Matériel (commandes standard de Linux, jamais de pilote propre) :
- connexion iSCSI par open-iscsi (iscsiadm : découverte sendtargets, CHAP, ouverture de session), ou bibliothèque
  attachée localement (SAS, FC) ; périphériques trouvés par lsscsi (type « mediumx » = changeur SMC, « tape » =
  lecteur SSC) et, en iSCSI, retenus seulement s'ils viennent de la cible déclarée (colonne de transport) ;
- changeur : mtx (status, load, unload, transfer) ; lecteur : mt-st (status, rewind, asf, eod, eject, setblk) et le
  périphérique sans rembobinage /dev/nstN (écriture en enregistrements de taille fixe, marque de fichier posée à la
  fermeture par le pilote st) ; type de cartouche lu dans la mémoire de la cartouche (MAM, attribut 0408h « medium
  type » : 80h = WORM) par sg_read_attr de sg3_utils, sinon d'après le suffixe du code-barres (LV…LZ, LH = WORM).

Format sur la bande (inspiré des étiquettes de volume de Bacula / Bareos, mais en tar POSIX pax pour être relu
sans kastel : `mt-st -f /dev/nst0 asf N && tar -tvf /dev/nst0 -b <blocs>`) :
- fichier 0 : étiquette de la cartouche (tar d'un seul membre KASTEL-ETIQUETTE.json : format, code-barres,
  identifiant, date, WORM) ;
- fichier N ≥ 1 : un point de sauvegarde, tar de « kastel-copie.json » (métadonnées du point, liste des fichiers),
  puis des fichiers du dépôt tels quels (blocs déjà chiffrés, index, manifeste en dernier, sous
  « <identité du dépôt>/… » comme la copie hors site), puis « kastel-fin.json » (empreintes SHA-256) ; marque de
  fichier à la fin. Un point est complet sur une cartouche (jamais à cheval sur deux) : il se restaure seul.
Ajout seulement : la cartouche est relue jusqu'à la fin des données (mt eod), le numéro de fichier doit être celui du
catalogue, sinon l'écriture est refusée (cartouche touchée par un autre logiciel). Une cartouche qui n'a pas
l'étiquette kastel n'est jamais écrasée sans le geste explicite d'un administrateur ; une cartouche WORM jamais.

Catalogue : base de kastel (part avec la sauvegarde .kbak de l'appliance) ; une cartouche peut aussi être relue
(analyse) pour reconstruire son catalogue sur une appliance neuve.

Rien n'a tourné sur une vraie bandothèque (docs/compatibilite-testee.md) : changeur et lecteur simulés dans
tests/test_bandes.py ; la sortie des commandes est lue par des fonctions pures testées sur des sorties de référence."""
from __future__ import annotations

import contextlib
import datetime as _dt
import errno
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import subprocess
import tarfile
import tempfile
import threading
import time

from . import config, db, jobs, travaux

NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
HOTE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$')          # jamais « - » en tête (option)
IQN = re.compile(r'^(iqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]{0,200}(:[A-Za-z0-9._:-]{1,200})?|eui\.[0-9A-Fa-f]{16})$')
CHAP_USER = re.compile(r'^[A-Za-z0-9._@:-]{1,64}$')
CODE = re.compile(r'^[A-Z0-9]{1,16}$')                              # code-barres (VolumeTag) retenu
SG = re.compile(r'^/dev/sg\d{1,4}$')
NST = re.compile(r'^/dev/nst\d{1,4}$')
TRANSPORTS = ('iscsi', 'local')
COFFRES = ('manuel', 'apres-ecriture')
CLASSES = ('hebdo', 'mensuel', 'annuel')
IDENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')           # identifiants lus sur une bande (point, VM, dépôt)
NIVEAUX_CONNUS = ('bronze', 'silver', 'gold', 'platinum')
RANG = {c: i for i, c in enumerate(CLASSES)}
FORMAT = 'kastel-bande-1'
ETIQUETTE = 'KASTEL-ETIQUETTE.json'
TETE = 'kastel-copie.json'
FIN = 'kastel-fin.json'
MAX_TETE = 1 << 20                      # en-tête d'un fichier de bande (identifiants seulement)
TAILLES_BLOC = (64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20)
# capacités natives (sans compression) annoncées par le consortium LTO, en octets
CAPACITES = {'5': 1_500_000_000_000, '6': 2_500_000_000_000, '7': 6_000_000_000_000, 'M8': 9_000_000_000_000,
             '8': 12_000_000_000_000, '9': 18_000_000_000_000, '10': 30_000_000_000_000}
# suffixe du code-barres : génération (données, WORM) ; mêmes conventions que mhVTL / kassette
SUFFIXES = {'L5': ('5', False), 'LV': ('5', True), 'L6': ('6', False), 'LW': ('6', True), 'L7': ('7', False),
            'LX': ('7', True), 'M8': ('M8', False), 'L8': ('8', False), 'LY': ('8', True), 'L9': ('9', False),
            'LZ': ('9', True), 'LA': ('10', False), 'LH': ('10', True)}
MARGE = 0.95                       # une copie n'est commencée que si elle tient dans 95 % de la place restante
SURCOUT_TAR = 1536                 # en-tête pax et bourrage par fichier (estimation de la taille sur bande)
DELAI_CMD = 900                    # chargement / déchargement d'un robot : quelques minutes au plus

SCHEMA = """
CREATE TABLE IF NOT EXISTS tape_library(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, params TEXT NOT NULL DEFAULT '{}', probe TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tape_cartridge(
  barcode TEXT NOT NULL, library_id TEXT NOT NULL, location TEXT NOT NULL DEFAULT 'slot', slot INTEGER,
  drive INTEGER, state TEXT NOT NULL DEFAULT 'inconnue', worm INTEGER NOT NULL DEFAULT 0, generation TEXT,
  pool TEXT, label_uuid TEXT, labelled_at INTEGER, files INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  capacity INTEGER, expires INTEGER, vault TEXT, vaulted_at INTEGER, seen INTEGER, error TEXT,
  PRIMARY KEY(library_id, barcode));
CREATE TABLE IF NOT EXISTS tape_file(
  id TEXT PRIMARY KEY, library_id TEXT NOT NULL, barcode TEXT NOT NULL, file_no INTEGER NOT NULL,
  point_id TEXT NOT NULL, vm_uuid TEXT NOT NULL, vm_name TEXT NOT NULL, repository_id TEXT NOT NULL,
  repo_uuid TEXT NOT NULL, level TEXT, gfs TEXT NOT NULL, written INTEGER NOT NULL, keep_until INTEGER NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0, files INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, session_id TEXT,
  verified_at INTEGER, verify_ok INTEGER, verify_detail TEXT, catalogue BLOB, meta TEXT,
  UNIQUE(library_id, barcode, file_no));
CREATE INDEX IF NOT EXISTS tape_file_vm ON tape_file(vm_uuid, written);
"""
ETATS_CARTOUCHE = ('inconnue', 'vierge', 'en service', 'pleine', 'étrangère', 'nettoyage', 'erreur')
LIEUX = ('slot', 'drive', 'ie', 'vers-coffre', 'coffre', 'absente')


class BandeError(RuntimeError):
    pass


_init = {'fait': None}
_verrou = threading.Lock()


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


# ============================================================================================== lecture des commandes
def lire_lsscsi(texte_g: str, texte_t: str = '') -> list[dict]:
    """Sorties de « lsscsi -g » et « lsscsi -t -g » : un périphérique par ligne [H:C:T:L] type … /dev/xx /dev/sgN.
    Renvoie [{hctl, type, vendor, model, dev, sg, transport}] (transport : iqn…,t,0x1 en iSCSI). Fonction pure."""
    trans = {}
    for ligne in (texte_t or '').splitlines():
        m = re.match(r'^\[(\d+:\d+:\d+:\d+)\]\s+(\S+)\s+(\S+)', ligne)
        if m:
            trans[m.group(1)] = m.group(3)
    out = []
    for ligne in texte_g.splitlines():
        m = re.match(r'^\[(\d+:\d+:\d+:\d+)\]\s+(\S+)\s+(.*?)\s+(/dev/\S+|-)\s+(/dev/sg\d+)\s*$', ligne)
        if not m:
            continue
        milieu = m.group(3).split()
        out.append({'hctl': m.group(1), 'type': m.group(2), 'vendor': milieu[0] if milieu else '',
                    'model': ' '.join(milieu[1:-1]) if len(milieu) > 2 else (milieu[1] if len(milieu) > 1 else ''),
                    'dev': None if m.group(4) == '-' else m.group(4), 'sg': m.group(5),
                    'transport': trans.get(m.group(1), '')})
    return out


def _cle_hctl(h: str) -> tuple:
    return tuple(int(x) for x in h.split(':'))


def peripheriques(liste: list[dict], iqn: str | None = None) -> dict:
    """Changeur et lecteurs parmi la sortie de lsscsi ; en iSCSI seulement ceux de la cible iqn. Les lecteurs sont
    rangés dans l'ordre des adresses SCSI (élément de transfert 0 = premier lecteur). Fonction pure."""
    garde = [d for d in liste if not iqn or d['transport'].split(',')[0] == iqn]
    ch = sorted((d for d in garde if d['type'] == 'mediumx'), key=lambda d: _cle_hctl(d['hctl']))
    lec = sorted((d for d in garde if d['type'] == 'tape'), key=lambda d: _cle_hctl(d['hctl']))
    if not ch:
        raise BandeError('aucun changeur (medium changer) vu' + (f' sur la cible {iqn}' if iqn else ''))
    if len(ch) > 1:
        raise BandeError('plusieurs changeurs vus : une bibliothèque par cible iSCSI (ou préciser les périphériques)')
    if not lec:
        raise BandeError('aucun lecteur de bande vu' + (f' sur la cible {iqn}' if iqn else ''))
    drives = []
    for d in lec:
        if not d['dev'] or not re.fullmatch(r'/dev/st\d{1,4}', d['dev']):
            raise BandeError(f'lecteur {d["hctl"]} sans périphérique st')
        drives.append({'element': len(drives), 'nst': d['dev'].replace('/dev/st', '/dev/nst'), 'sg': d['sg'],
                       'model': f'{d["vendor"]} {d["model"]}'.strip(), 'hctl': d['hctl']})
    return {'changer': {'sg': ch[0]['sg'], 'model': f'{ch[0]["vendor"]} {ch[0]["model"]}'.strip(),
                        'hctl': ch[0]['hctl']}, 'drives': drives}


def lire_mtx(texte: str) -> dict:
    """Sortie de « mtx status » (lecteurs, cases, porte d'import/export). Fonction pure."""
    drives, slots = [], []
    for ligne in texte.splitlines():
        m = re.match(r'^\s*Data Transfer Element (\d+):(Full|Empty)(.*)$', ligne)
        if m:
            src = re.search(r'Storage Element (\d+) Loaded', m.group(3))
            tag = re.search(r'VolumeTag\s*=\s*(\S+)', m.group(3))
            drives.append({'element': int(m.group(1)), 'full': m.group(2) == 'Full',
                           'source_slot': int(src.group(1)) if src else None, 'barcode': tag.group(1) if tag else None})
            continue
        m = re.match(r'^\s*Storage Element (\d+)( IMPORT/EXPORT)?:(Full|Empty)(.*)$', ligne)
        if m:
            tag = re.search(r'VolumeTag\s*=\s*(\S+)', m.group(4))
            slots.append({'element': int(m.group(1)), 'ie': bool(m.group(2)), 'full': m.group(3) == 'Full',
                          'barcode': tag.group(1) if tag else None})
    if not drives and not slots:
        raise BandeError('sortie de mtx status illisible')
    return {'drives': drives, 'slots': slots}


def lire_mt(texte: str) -> dict:
    """Sortie de « mt -f /dev/nstN status » (mt-st) : numéro de fichier et de bloc, taille de bloc, densité, bits
    d'état (BOT, EOF, EOD, WR_PROT, ONLINE, DR_OPEN). Fonction pure."""
    def entier(motif):
        m = re.search(motif, texte)
        return int(m.group(1)) if m and m.group(1) != '-1' else None
    bits = set()
    m = re.search(r'General status bits on \([0-9a-fA-F]+\):\s*\n?\s*(.*)', texte)
    if m:
        bits = set(m.group(1).split())
    dens = re.search(r'Density code (0x[0-9a-fA-F]+)(?: \(([^)]*)\))?', texte)
    return {'file': entier(r'File number=(-?\d+)'), 'block': entier(r'block number=(-?\d+)'),
            'block_size': entier(r'Tape block size (\d+) bytes'), 'density': dens.group(1) if dens else None,
            'density_name': dens.group(2) if dens and dens.group(2) else None,
            'bot': 'BOT' in bits, 'eof': 'EOF' in bits, 'eod': 'EOD' in bits, 'wr_prot': 'WR_PROT' in bits,
            'online': 'ONLINE' in bits, 'door_open': 'DR_OPEN' in bits}


def lire_type_mam(texte: str) -> str | None:
    """Attribut 0408h (medium type) de « sg_read_attr -f 0x408 » : 0 données, 1 nettoyage, 0x80 WORM. Fonction
    pure ; None si l'attribut n'est pas lu (cartouche ou lecteur qui ne le remplit pas)."""
    m = re.search(r'[Mm]edium type[^:\n]*:\s*(0x[0-9a-fA-F]+|\d+)', texte)
    if not m:
        return None
    v = int(m.group(1), 0)
    return {0: 'data', 1: 'cleaning', 0x80: 'worm'}.get(v)


def type_code_barres(code: str | None) -> dict:
    """Génération et type d'après le code-barres LTO (6 caractères + 2 de type de support). Fonction pure."""
    if not code:
        return {'generation': None, 'worm': False, 'cleaning': False}
    if code.startswith('CLN'):
        return {'generation': None, 'worm': False, 'cleaning': True}
    g = SUFFIXES.get(code[-2:]) if len(code) == 8 else None
    return {'generation': g[0] if g else None, 'worm': bool(g and g[1]), 'cleaning': False}


# ============================================================================================== matériel
def _cmd(args: list[str], timeout: int = 120, ok=(0,)) -> str:
    """Commande système (liste, jamais de shell) ; sa sortie standard."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise BandeError(f'{args[0]} absent de l\'appliance') from None
    except subprocess.TimeoutExpired:
        raise BandeError(f'{args[0]} {args[1] if len(args) > 1 else ""} : délai dépassé ({timeout} s)') from None
    if p.returncode not in ok:
        raise BandeError(f'{" ".join(args[:4])} : {(p.stderr or p.stdout).strip()[-300:] or p.returncode}')
    return p.stdout


class Changeur:
    """Robot de la bibliothèque (SMC). Éléments : cases (numérotées comme mtx, porte d'import/export comprise) et
    lecteurs (éléments de transfert 0, 1…)."""

    def etat(self) -> dict: raise NotImplementedError
    def charger(self, case: int, lecteur: int) -> None: raise NotImplementedError
    def decharger(self, case: int, lecteur: int) -> None: raise NotImplementedError
    def deplacer(self, de: int, vers: int) -> None: raise NotImplementedError


class Lecteur:
    """Lecteur de bande (SSC), toujours ouvert sans rembobinage."""

    def etat(self) -> dict: raise NotImplementedError
    def rembobiner(self) -> None: raise NotImplementedError
    def aller(self, fichier: int) -> None: raise NotImplementedError
    def fin_donnees(self) -> int: raise NotImplementedError
    def ejecter(self) -> None: raise NotImplementedError
    def type_mam(self) -> str | None: return None
    def vierge(self) -> bool: raise NotImplementedError         # après une lecture en échec au fichier 0
    def ouvrir_ecriture(self): raise NotImplementedError       # objet .write(enregistrement) / .close()
    def ouvrir_lecture(self): raise NotImplementedError        # objet .read(n) → b'' à la marque de fichier


class ChangeurMtx(Changeur):
    def __init__(self, sg: str):
        if not SG.fullmatch(sg):
            raise BandeError('changeur : périphérique sg invalide')
        self.sg = sg

    def etat(self):
        return lire_mtx(_cmd(['mtx', '-f', self.sg, 'status'], DELAI_CMD))

    def charger(self, case, lecteur):
        _cmd(['mtx', '-f', self.sg, 'load', str(int(case)), str(int(lecteur))], DELAI_CMD)

    def decharger(self, case, lecteur):
        _cmd(['mtx', '-f', self.sg, 'unload', str(int(case)), str(int(lecteur))], DELAI_CMD)

    def deplacer(self, de, vers):
        _cmd(['mtx', '-f', self.sg, 'transfer', str(int(de)), str(int(vers))], DELAI_CMD)


class _EcritureSt:
    """Écriture en enregistrements de taille fixe sur /dev/nstN ; la fermeture pose la marque de fichier (pilote st).
    Fin de bande (avertissement de fin de support) : OSError ENOSPC."""

    def __init__(self, nst: str):
        self.fd = os.open(nst, os.O_WRONLY)

    def write(self, b: bytes) -> None:
        n = os.write(self.fd, b)
        if n != len(b):
            raise OSError(errno.ENOSPC, 'écriture partielle : fin de bande')

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class _LectureSt:
    def __init__(self, nst: str):
        self.fd = os.open(nst, os.O_RDONLY)

    def read(self, n: int) -> bytes:
        return os.read(self.fd, n)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class LecteurSt(Lecteur):
    def __init__(self, nst: str, sg: str | None, taille_bloc: int):
        if not NST.fullmatch(nst) or (sg and not SG.fullmatch(sg)):
            raise BandeError('lecteur : périphérique invalide')
        self.nst, self.sg, self.bs = nst, sg, taille_bloc

    def _mt(self, *a, timeout=DELAI_CMD):
        return _cmd(['mt-st', '-f', self.nst, *a], timeout)

    def etat(self):
        return lire_mt(self._mt('status', timeout=60))

    def rembobiner(self):
        self._mt('rewind')

    def aller(self, fichier):
        self._mt('asf', str(int(fichier)))

    def fin_donnees(self):
        self._mt('eod')
        e = self.etat()
        if e['file'] is None:
            raise BandeError('position après la fin des données illisible (mt status)')
        return e['file']

    def ejecter(self):
        self._mt('offline')

    def vierge(self):
        """Bande vierge : après la lecture en échec au début, le pilote st a noté la fin des données (BLANK CHECK)
        au fichier 0, bloc 0. Une erreur de taille de bloc ou de lecture (bande d'un autre logiciel) ne pose pas EOD."""
        e = self.etat()
        return e['file'] == 0 and (e['block'] or 0) == 0 and e['eod']

    def type_mam(self):
        if not self.sg:
            return None
        try:
            return lire_type_mam(_cmd(['sg_read_attr', '-f', '0x408', self.sg], 60))
        except BandeError:
            return None

    def ouvrir_ecriture(self):
        self._mt('setblk', str(self.bs), timeout=60)
        return _EcritureSt(self.nst)

    def ouvrir_lecture(self):
        self._mt('setblk', str(self.bs), timeout=60)
        return _LectureSt(self.nst)


# ---------------------------------------------------------------------------------------------- simulation
class CartoucheSimulee:
    def __init__(self, code: str, capacite: int, worm: bool = False, contenu: list[list[bytes]] | None = None):
        self.code, self.capacite, self.worm = code, capacite, worm
        self.fichiers: list[list[bytes]] = contenu or []        # un fichier = une liste d'enregistrements

    def taille(self) -> int:
        return sum(len(b) for f in self.fichiers for b in f)


class BibliothequeSimulee(Changeur):
    """Changeur et lecteurs en mémoire (tests et mode simulation) : cases, porte d'import/export, cartouches."""

    def __init__(self, cases: int = 10, ie: int = 2, lecteurs: int = 2):
        self.cases: dict[int, CartoucheSimulee | None] = {i: None for i in range(1, cases + ie + 1)}
        self.ie = set(range(cases + 1, cases + ie + 1))
        self.lec = [LecteurSimule(self, i) for i in range(lecteurs)]
        self.mouvements: list[tuple] = []

    def inserer(self, case: int, c: CartoucheSimulee):
        assert self.cases[case] is None
        self.cases[case] = c

    def retirer(self, case: int) -> CartoucheSimulee:
        c, self.cases[case] = self.cases[case], None
        return c

    def etat(self):
        return {'drives': [{'element': l.n, 'full': l.c is not None, 'source_slot': l.origine,
                            'barcode': l.c.code if l.c else None} for l in self.lec],
                'slots': [{'element': i, 'ie': i in self.ie, 'full': c is not None, 'barcode': c.code if c else None}
                          for i, c in sorted(self.cases.items())]}

    def charger(self, case, lecteur):
        l = self.lec[lecteur]
        if l.c is not None or self.cases.get(case) is None:
            raise BandeError(f'mtx load {case} {lecteur} : élément occupé ou vide')
        l.c, l.origine, l.pos, l.en_ecriture = self.cases[case], case, 0, False
        self.cases[case] = None
        self.mouvements.append(('load', case, lecteur))

    def decharger(self, case, lecteur):
        l = self.lec[lecteur]
        if l.c is None or self.cases.get(case) is not None:
            raise BandeError(f'mtx unload {case} {lecteur} : élément occupé ou vide')
        self.cases[case], l.c, l.origine = l.c, None, None
        self.mouvements.append(('unload', case, lecteur))

    def deplacer(self, de, vers):
        if self.cases.get(de) is None or self.cases.get(vers) is not None:
            raise BandeError(f'mtx transfer {de} {vers} : élément occupé ou vide')
        self.cases[vers], self.cases[de] = self.cases[de], None
        self.mouvements.append(('transfer', de, vers))


class _EcritureSim:
    def __init__(self, l: 'LecteurSimule'):
        self.l = l
        c = l.c
        if c.worm and l.pos < len(c.fichiers):
            raise OSError(errno.EIO, 'cartouche WORM : réécriture refusée par le lecteur')
        del c.fichiers[l.pos:]                    # écrire au milieu efface la suite (comme une vraie bande)
        c.fichiers.append([])
        self.f = c.fichiers[-1]

    def write(self, b: bytes):
        if self.l.c.taille() + len(b) > self.l.c.capacite:
            raise OSError(errno.ENOSPC, 'fin de bande')
        if self.l.casse_apres is not None:
            self.l.casse_apres -= 1
            if self.l.casse_apres < 0:
                raise OSError(errno.EIO, 'erreur d\'écriture simulée')
        self.f.append(bytes(b))

    def close(self):
        self.l.pos = len(self.l.c.fichiers)        # après la marque de fichier


class _LectureSim:
    def __init__(self, l: 'LecteurSimule'):
        self.l = l
        c = l.c
        if l.pos >= len(c.fichiers):
            raise OSError(errno.EIO, 'données absentes (bande vierge ou fin des données)')
        self.enr = list(c.fichiers[l.pos])
        self.i = 0

    def read(self, n: int) -> bytes:
        if self.i >= len(self.enr):
            return b''
        b = self.enr[self.i]
        self.i += 1
        if len(b) > n:
            raise OSError(errno.ENOMEM, 'enregistrement plus grand que la taille demandée')
        return b

    def close(self):
        self.l.pos += 1


class LecteurSimule(Lecteur):
    def __init__(self, bib: BibliothequeSimulee, n: int):
        self.bib, self.n = bib, n
        self.c: CartoucheSimulee | None = None
        self.origine = None
        self.pos = 0
        self.casse_apres: int | None = None

    def _c(self):
        if self.c is None:
            raise BandeError(f'lecteur {self.n} vide')
        return self.c

    def etat(self):
        c = self._c()
        return {'file': self.pos, 'block': 0, 'block_size': 0, 'bot': self.pos == 0, 'eod': self.pos >= len(c.fichiers),
                'eof': False, 'wr_prot': False, 'online': True, 'door_open': False, 'density': None,
                'density_name': None}

    def rembobiner(self):
        self._c()
        self.pos = 0

    def aller(self, fichier):
        c = self._c()
        if fichier > len(c.fichiers):
            raise BandeError(f'mt asf {fichier} : au-delà de la fin des données')
        self.pos = fichier

    def fin_donnees(self):
        self.pos = len(self._c().fichiers)
        return self.pos

    def ejecter(self):
        self._c()

    def vierge(self):
        return self.pos == 0 and not self._c().fichiers

    def type_mam(self):
        return 'worm' if self._c().worm else 'data'

    def ouvrir_ecriture(self):
        return _EcritureSim(self)

    def ouvrir_lecture(self):
        return _LectureSim(self)


_SIMULEES: dict[str, BibliothequeSimulee] = {}


# ============================================================================================== flux en enregistrements
class Enregistrements(io.RawIOBase):
    """Flux d'écriture découpé en enregistrements de taille fixe (le dernier complété par des zéros, que tar ignore).
    sortie : objet .write(enregistrement)."""

    def __init__(self, sortie, taille: int):
        self.s, self.n, self.buf, self.total = sortie, taille, bytearray(), 0

    def writable(self):
        return True

    def write(self, b) -> int:
        self.buf += b
        while len(self.buf) >= self.n:
            self.s.write(bytes(self.buf[:self.n]))
            travaux.avance()
            del self.buf[:self.n]
            self.total += self.n
        return len(b)

    def finir(self) -> int:
        if self.buf:
            self.s.write(bytes(self.buf) + b'\0' * (self.n - len(self.buf)))
            self.total += self.n
            self.buf.clear()
        return self.total


class LectureEnregistrements(io.RawIOBase):
    """Lecture d'un fichier de bande enregistrement par enregistrement ; b'' à la marque de fichier."""

    def __init__(self, entree, taille: int):
        self.e, self.n, self.buf, self.fin = entree, taille, b'', False

    def readable(self):
        return True

    def read(self, k: int = -1) -> bytes:
        while not self.fin and (k < 0 or len(self.buf) < k):
            b = self.e.read(self.n)
            if not b:
                self.fin = True
                break
            travaux.avance()
            self.buf += b
        if k < 0:
            k = len(self.buf)
        out, self.buf = self.buf[:k], self.buf[k:]
        return out

    def readinto(self, b) -> int:
        d = self.read(len(b))
        b[:len(d)] = d
        return len(d)


class _TarInfoBorne(tarfile.TarInfo):
    """Membres de tar lus sur une bande (donnée non fiable) : en-têtes pax et noms longs GNU bornés à 64 Kio (tarfile
    les chargerait en mémoire sans limite), fichiers épars refusés."""

    def _proc_member(self, tar):
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                         tarfile.GNUTYPE_LONGLINK) and self.size > 65536:
            raise tarfile.HeaderError('en-tête étendu trop grand')
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise tarfile.HeaderError('fichier épars refusé')
        return super()._proc_member(tar)


def _lire_tar(flux) -> tarfile.TarFile:
    return tarfile.open(fileobj=flux, mode='r|', tarinfo=_TarInfoBorne)


def _lire_json(t: tarfile.TarFile, m: tarfile.TarInfo, borne: int, quoi: str):
    if m.size > borne:
        raise BandeError(f'{quoi} trop grand sur la bande')
    donnees = t.extractfile(m).read(borne + 1)
    if len(donnees) > borne:
        raise BandeError(f'{quoi} trop grand sur la bande')
    try:
        return json.loads(donnees)
    except (ValueError, UnicodeDecodeError):
        raise BandeError(f'{quoi} illisible') from None


class _Empreinte:
    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def read(self, k=-1):
        b = self.f.read(k)
        self.h.update(b)
        self.n += len(b)
        return b


def _membre(tar: tarfile.TarFile, nom: str, donnees: bytes, quand: float) -> None:
    ti = tarfile.TarInfo(nom)
    ti.size, ti.mtime, ti.mode = len(donnees), int(quand), 0o600
    tar.addfile(ti, io.BytesIO(donnees))


def ecrire_etiquette(lect: Lecteur, code: str, worm: bool, taille: int, now: float | None = None) -> dict:
    """Étiquette kastel au début de la cartouche (fichier 0) ; tout ce qui suivait est perdu (jamais appelé sur une
    WORM déjà écrite : le lecteur le refuserait)."""
    now = now or time.time()
    lab = {'format': FORMAT, 'barcode': code, 'label_uuid': os.urandom(16).hex(), 'created': int(now), 'worm': worm,
           'block_size': taille}
    lect.rembobiner()
    w = lect.ouvrir_ecriture()
    try:
        e = Enregistrements(w, taille)
        with tarfile.open(fileobj=e, mode='w|', format=tarfile.PAX_FORMAT) as t:
            _membre(t, ETIQUETTE, json.dumps(lab, sort_keys=True).encode(), now)
        e.finir()
    finally:
        w.close()
    return lab


def lire_etiquette(lect: Lecteur, taille: int) -> dict | None:
    """Étiquette kastel du fichier 0. None : bande vierge. BandeError « étrangère » : autre contenu."""
    # vierge seulement si le lecteur le dit (fin des données au fichier 0) : une bande d'un autre logiciel lue avec
    # une autre taille de bloc renvoie la même erreur de lecture qu'une bande vierge, et serait effacée
    lect.rembobiner()
    try:
        r = lect.ouvrir_lecture()
    except OSError as e:
        return _vierge_ou_etrangere(lect, e)
    try:
        flux = LectureEnregistrements(r, taille)
        try:
            debut = flux.read(1)
        except OSError as e:
            return _vierge_ou_etrangere(lect, e)
        if not debut:
            raise BandeError('cartouche étrangère (fichier 0 vide)')
        flux.buf = debut + flux.buf
        try:
            with _lire_tar(flux) as t:
                m = next(iter(t), None)
                if m is None or m.name != ETIQUETTE or not m.isfile():
                    raise BandeError('cartouche étrangère (pas d\'étiquette kastel au début)')
                lab = _lire_json(t, m, 65536, 'étiquette')
        except (tarfile.TarError, OSError, BandeError) as e:
            raise BandeError(f'cartouche étrangère (contenu illisible pour kastel : {str(e)[:80]})') from None
        if not isinstance(lab, dict):
            raise BandeError('cartouche étrangère (étiquette illisible)')
        if lab.get('format') != FORMAT:
            raise BandeError('cartouche étrangère (format d\'étiquette inconnu)')
        return lab
    finally:
        r.close()


def _vierge_ou_etrangere(lect: Lecteur, e: OSError) -> None:
    try:
        vierge = lect.vierge()
    except (BandeError, OSError):
        vierge = False
    if vierge:
        return None
    raise BandeError(f'cartouche étrangère ou illisible (lecture du début : {e.strerror or e})')


def ecrire_point(lect: Lecteur, taille: int, meta: dict, base: str, prefixe: str, rels: list[str], ctx=None) -> dict:
    """Un point en un fichier de bande (lecteur déjà positionné à la fin des données). Renvoie catalogue et octets.
    OSError ENOSPC : fin de bande (l'appelant reprend sur une autre cartouche)."""
    now = time.time()
    w = lect.ouvrir_ecriture()
    cat, total = [], 0
    try:
        e = Enregistrements(w, taille)
        with tarfile.open(fileobj=e, mode='w|', format=tarfile.PAX_FORMAT) as t:
            _membre(t, TETE, json.dumps(meta, sort_keys=True).encode(), now)
            for i, rel in enumerate(rels):
                if ctx is not None:
                    ctx.check()
                    ctx.progress(i / max(1, len(rels)))
                chemin = os.path.join(base, rel)
                fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, 'rb') as f:
                    n = os.fstat(f.fileno()).st_size
                    ti = tarfile.TarInfo(f'{prefixe}/{rel}')
                    ti.size, ti.mtime, ti.mode = n, int(now), 0o600
                    h = _Empreinte(f)
                    t.addfile(ti, h)
                    if h.n != n:
                        raise BandeError(f'{rel} : taille changée pendant l\'écriture')
                cat.append([rel, n, h.h.hexdigest()])
                total += n
            _membre(t, FIN, json.dumps({'files': {r: s for r, _n, s in cat}, 'bytes': total}).encode(), now)
        sur_bande = e.finir()
    finally:
        w.close()
    return {'catalogue': cat, 'bytes': total, 'tape_bytes': sur_bande}


def lire_point(lect: Lecteur, taille: int, rappel, attendus: dict[str, tuple[int, str]] | None = None,
               ctx=None) -> dict:
    """Relit un fichier de bande (lecteur positionné) : rappel(rel, flux, taille) pour chaque fichier du dépôt ;
    empreintes contrôlées contre attendus (catalogue) ou contre kastel-fin.json. Renvoie méta et écarts."""
    r = lect.ouvrir_lecture()
    meta, fin, vus, ecarts = None, None, {}, []
    try:
        flux = LectureEnregistrements(r, taille)
        try:
            with _lire_tar(flux) as t:
                for m in t:
                    if ctx is not None:
                        ctx.check()
                    if not m.isfile():
                        raise BandeError(f'membre inattendu sur la bande : {m.name[:80]}')
                    if m.name == TETE and meta is None:
                        meta = _lire_json(t, m, MAX_TETE, 'en-tête de copie')
                        if not isinstance(meta, dict) or not isinstance(meta.get('prefix'), str) or \
                                not isinstance(meta.get('point'), dict):
                            raise BandeError('en-tête de copie illisible')
                        continue
                    if m.name == FIN:
                        if meta is None:
                            raise BandeError('fichier de bande sans en-tête kastel')
                        # empreintes : borne proportionnelle au nombre de fichiers lus
                        fin = _lire_json(t, m, 200 * len(vus) + (1 << 20), 'liste des empreintes')
                        if not isinstance(fin, dict) or not isinstance(fin.get('files'), dict):
                            raise BandeError('liste des empreintes illisible')
                        continue
                    if meta is None:
                        raise BandeError('fichier de bande sans en-tête kastel')
                    pre = meta['prefix'] + '/'
                    if not m.name.startswith(pre):
                        raise BandeError(f'chemin hors de la copie : {m.name[:80]}')
                    rel = m.name[len(pre):]
                    h = _Empreinte(t.extractfile(m))
                    if attendus is not None and (rel not in attendus or (attendus[rel][0] is not None and
                                                                         m.size != attendus[rel][0])):
                        raise BandeError(f'fichier absent du catalogue ou de taille différente : {rel[:80]}')
                    rappel(rel, h, m.size)
                    while h.read(1 << 20):
                        pass
                    vus[rel] = (h.n, h.h.hexdigest())
                    if ctx is not None and meta.get('count'):
                        ctx.progress(len(vus) / max(1, int(meta['count'])))
        except tarfile.TarError as e:
            raise BandeError(f'fichier de bande illisible : {e}') from None
    finally:
        r.close()
    if meta is None:
        raise BandeError('fichier de bande sans en-tête kastel')
    ref = attendus or {k: (None, v) for k, v in ((fin or {}).get('files') or {}).items()}
    if not ref:
        ecarts.append({'rel': '-', 'error': 'empreintes absentes (fichier de bande tronqué)'})
    for rel, (n, sha) in ref.items():
        v = vus.get(rel)
        if not v:
            ecarts.append({'rel': rel, 'error': 'absent de la bande'})
        elif v[1] != sha or (n is not None and v[0] != n):
            ecarts.append({'rel': rel, 'error': 'empreinte différente'})
    return {'meta': meta, 'end': fin, 'files': len(vus), 'sizes': {k: v[0] for k, v in vus.items()},
            'errors': ecarts[:50], 'ok': not ecarts}


# ============================================================================================== bibliothèques
def _texte(v, nom: str, motif: re.Pattern, requis: bool = True) -> str:
    v = (v or '').strip() if isinstance(v, str) or v is None else str(v)
    if not v and not requis:
        return ''
    if not motif.fullmatch(v):
        raise BandeError(f'{nom} invalide')
    return v


def valider(d: dict, ancien: dict | None = None) -> tuple[dict, dict]:
    """(paramètres, secrets) d'une bibliothèque."""
    a = ancien or {}
    t = d.get('transport') or a.get('transport') or 'iscsi'
    if t not in TRANSPORTS:
        raise BandeError('transport : iscsi ou local')
    p: dict = {'transport': t}
    sec: dict = {}
    if t == 'iscsi':
        p['portal'] = _texte(d.get('portal'), 'adresse du portail iSCSI', HOTE)
        try:
            p['port'] = int(d.get('port') or 3260)
        except (TypeError, ValueError):
            raise BandeError('port : entier') from None
        if not 1 <= p['port'] <= 65535:
            raise BandeError('port : de 1 à 65535')
        p['target_iqn'] = _texte(d.get('target_iqn'), 'nom de la cible (IQN)', IQN)
        p['chap_user'] = _texte(d.get('chap_user'), 'compte CHAP', CHAP_USER, requis=False)
        # CHAP mutuel (conseillé) : la cible prouve aussi son identité, une cible usurpée sur le réseau est refusée
        p['chap_in_user'] = _texte(d.get('chap_in_user'), 'compte CHAP de la cible', CHAP_USER, requis=False)
        if p['chap_in_user'] and not p['chap_user']:
            raise BandeError('CHAP mutuel : compte CHAP de l\'appliance requis aussi')
        for cle in ('chap_secret', 'chap_in_secret'):
            if d.get(cle):
                s = d[cle]
                # RFC 3720 : secret CHAP de 12 à 16 octets au moins pour open-iscsi et la plupart des cibles
                if not 12 <= len(s) <= 128 or any(ord(c) < 33 or ord(c) > 126 for c in s):
                    raise BandeError('secret CHAP : 12 à 128 caractères imprimables, sans espace')
                sec[cle] = s
        if sec.get('chap_secret') and sec.get('chap_secret') == sec.get('chap_in_secret'):
            raise BandeError('CHAP mutuel : secrets différents dans les deux sens (RFC 3720)')
    else:
        p['changer'] = _texte(d.get('changer'), 'changeur (/dev/sgN)', SG)
        drives = d.get('drives') or []
        if not isinstance(drives, list) or not 1 <= len(drives) <= 16:
            raise BandeError('lecteurs : 1 à 16 couples /dev/nstN et /dev/sgN')
        p['drives'] = [{'nst': _texte(x.get('nst'), 'lecteur (/dev/nstN)', NST), 'sg': _texte(x.get('sg'),
                        'lecteur (/dev/sgN)', SG, requis=False) or None} for x in drives]
    try:
        bs = int(d.get('block_size') or a.get('block_size') or 256 << 10)
    except (TypeError, ValueError):
        raise BandeError('taille de bloc : entier') from None
    if bs not in TAILLES_BLOC:
        raise BandeError('taille de bloc : 64, 128, 256, 512 Kio ou 1 Mio')
    if a and bs != a.get('block_size') and a.get('_etiquetees'):
        raise BandeError('taille de bloc figée : des cartouches portent déjà l\'étiquette kastel')
    p['block_size'] = bs
    p['vault'] = d.get('vault') or a.get('vault') or 'manuel'
    if p['vault'] not in COFFRES:
        raise BandeError('coffre : manuel ou apres-ecriture')
    p['vault_name'] = _texte(d.get('vault_name') if d.get('vault_name') is not None else a.get('vault_name') or
                             'coffre', 'nom du coffre', NOM)
    p['verify_after_write'] = bool(d.get('verify_after_write', a.get('verify_after_write', False)))
    p['recycle'] = bool(d.get('recycle', a.get('recycle', True)))
    return p, sec


def _cle_secret_in(lid: str) -> str:
    return f'bande-{lid}-chap-in'


def _cle_secret(lid: str) -> str:
    return f'bande-{lid}-chap'


def public(b: dict) -> dict:
    init()
    p = json.loads(b['params'] or '{}')
    out = {k: b[k] for k in ('id', 'name', 'created', 'updated')}
    out['params'] = p
    out['secret_set'] = bool(db.read_secret(_cle_secret(b['id'])))
    out['probe'] = json.loads(b['probe'] or '{}')
    st = db.one("SELECT COUNT(*) n, SUM(CASE WHEN location IN ('slot','drive') THEN 1 ELSE 0 END) dedans, "
                "SUM(CASE WHEN location='coffre' THEN 1 ELSE 0 END) coffre, SUM(worm) worm, "
                "SUM(CASE WHEN state IN ('vierge','inconnue') AND location IN ('slot','drive') THEN 1 ELSE 0 END) "
                'libres, COALESCE(SUM(bytes), 0) octets, COALESCE(SUM(capacity), 0) cap FROM tape_cartridge '
                'WHERE library_id=?', (b['id'],))
    f = db.one("SELECT COUNT(*) n, MAX(written) der, SUM(CASE WHEN verify_ok=0 THEN 1 ELSE 0 END) ko FROM tape_file "
               "WHERE library_id=? AND state='écrite'", (b['id'],))
    out['cartridges'] = {'total': st['n'] or 0, 'inside': st['dedans'] or 0, 'vault': st['coffre'] or 0,
                         'worm': st['worm'] or 0, 'free': st['libres'] or 0, 'bytes': st['octets'],
                         'capacity': st['cap']}
    out['copies'] = {'total': f['n'] or 0, 'last': f['der'], 'verify_failed': f['ko'] or 0}
    return out


def bibliotheques() -> list[dict]:
    init()
    return [public(b) for b in db.q('SELECT * FROM tape_library ORDER BY name')]


def bibliotheque(lid: str) -> dict:
    init()
    b = db.one('SELECT * FROM tape_library WHERE id=?', (lid,))
    if not b:
        raise BandeError('bandothèque inconnue')
    return b


def creer(d: dict, actor: str) -> str:
    init()
    nom = _texte(d.get('name'), 'nom', NOM)
    if db.one('SELECT 1 FROM tape_library WHERE name=?', (nom,)):
        raise BandeError('une bandothèque de ce nom existe')
    p, sec = valider(d)
    if p['transport'] == 'iscsi' and p['chap_user'] and not sec.get('chap_secret'):
        raise BandeError('secret CHAP requis avec un compte CHAP')
    if p['transport'] == 'iscsi' and p['chap_in_user'] and not sec.get('chap_in_secret'):
        raise BandeError('secret CHAP de la cible requis avec un compte CHAP de la cible')
    _meme_materiel(p)
    lid = db.new_id('t')
    now = int(time.time())
    db.x('INSERT INTO tape_library(id, name, params, created, updated) VALUES(?,?,?,?,?)',
         (lid, nom, json.dumps(p, sort_keys=True), now, now))
    for k, v in sec.items():
        db.write_secret(_cle_secret(lid) if k == 'chap_secret' else _cle_secret_in(lid), v)
    db.audit(actor, '-', 'bande.creer', nom, {'transport': p['transport'], 'chap_mutuel': bool(p.get('chap_in_user'))})
    return lid


def _meme_materiel(p: dict, sauf: str | None = None) -> None:
    """Deux bandothèques kastel sur le même robot le piloteraient en même temps (verrou par bandothèque)."""
    for x in db.q('SELECT id, name, params FROM tape_library'):
        if x['id'] == sauf:
            continue
        q = json.loads(x['params'])
        if (p['transport'] == 'iscsi' and q.get('target_iqn') == p['target_iqn']) or \
                (p['transport'] == 'local' and q.get('changer') == p.get('changer')):
            raise BandeError(f'même matériel que la bandothèque {x["name"]}')


def modifier(lid: str, d: dict, actor: str) -> None:
    b = bibliotheque(lid)
    nom = _texte(d.get('name') or b['name'], 'nom', NOM)
    if nom != b['name'] and db.one('SELECT 1 FROM tape_library WHERE name=?', (nom,)):
        raise BandeError('une bandothèque de ce nom existe')
    ancien = json.loads(b['params'])
    ancien['_etiquetees'] = bool(db.one('SELECT 1 FROM tape_cartridge WHERE library_id=? AND label_uuid IS NOT NULL '
                                        'LIMIT 1', (lid,)))
    # champs absents : valeurs enregistrées (le secret CHAP n'y est jamais : il reste dans le magasin de secrets)
    p, sec = valider({**ancien, **d, 'transport': ancien['transport']}, ancien)
    ancien.pop('_etiquetees')
    _meme_materiel(p, sauf=lid)
    cles = ('portal', 'port', 'target_iqn', 'chap_user', 'chap_in_user') if p['transport'] == 'iscsi' else \
        ('changer', 'drives')
    change = [k for k in cles if p.get(k) != ancien.get(k)]
    if change and jobs.active_for(f'bande:{lid}'):
        raise BandeError('session en cours sur cette bandothèque')
    # le secret CHAP n'est jamais envoyé à une autre cible que celle pour laquelle il a été saisi
    if p['transport'] == 'iscsi' and change and not sec.get('chap_secret') and db.read_secret(_cle_secret(lid)):
        if p['chap_user']:
            raise BandeError(f'{", ".join(change)} modifié : ressaisir le secret CHAP')
        db.delete_secret(_cle_secret(lid))
    if p['transport'] == 'iscsi' and change and not sec.get('chap_in_secret') and db.read_secret(_cle_secret_in(lid)):
        if p['chap_in_user']:
            raise BandeError(f'{", ".join(change)} modifié : ressaisir le secret CHAP de la cible')
        db.delete_secret(_cle_secret_in(lid))
    if p['transport'] == 'iscsi' and p['chap_in_user'] and not (sec.get('chap_in_secret') or
                                                                db.read_secret(_cle_secret_in(lid))):
        raise BandeError('secret CHAP de la cible requis avec un compte CHAP de la cible')
    if p['transport'] == 'iscsi' and (change or sec):
        _fermer_session(ancien)              # ancienne session et ancien nœud (secret gardé par open-iscsi) retirés
    db.x('UPDATE tape_library SET name=?, params=?, updated=? WHERE id=?',
         (nom, json.dumps(p, sort_keys=True), int(time.time()), lid))
    for k, v in sec.items():
        db.write_secret(_cle_secret(lid) if k == 'chap_secret' else _cle_secret_in(lid), v)
    db.audit(actor, '-', 'bande.modifier', nom, {'changes': change, 'vault': p['vault']})


def supprimer(lid: str, actor: str) -> None:
    """Retire la bandothèque de kastel ; refusé tant qu'un niveau l'utilise ou qu'une copie y est cataloguée
    (le catalogue est le seul moyen de retrouver les points sur les cartouches)."""
    b = bibliotheque(lid)
    from . import reprise
    for n, v in reprise.niveaux().items():
        if v.get('tape_library_id') == lid:
            raise BandeError(f'bandothèque utilisée par le niveau {reprise.LIBELLES[n]}')
    if jobs.active_for(f'bande:{lid}'):
        raise BandeError('session en cours sur cette bandothèque')
    if db.one("SELECT 1 FROM tape_file WHERE library_id=? AND state='écrite' LIMIT 1", (lid,)):
        raise BandeError('des copies sont cataloguées sur ses cartouches : les laisser expirer d\'abord')
    p = json.loads(b['params'])
    if p.get('transport') == 'iscsi':
        _fermer_session(p)
    db.x('DELETE FROM tape_file WHERE library_id=?', (lid,))
    db.x('DELETE FROM tape_cartridge WHERE library_id=?', (lid,))
    db.x('DELETE FROM tape_library WHERE id=?', (lid,))
    db.delete_secret(_cle_secret(lid))
    db.delete_secret(_cle_secret_in(lid))
    db.delete_secret(_cle_secret(lid))
    _SIMULEES.pop(lid, None)
    db.audit(actor, '-', 'bande.supprimer', b['name'])


# ---------------------------------------------------------------------------------------------- connexion
def portail(p: dict) -> str:
    h = p['portal']
    return f'[{h}]:{p["port"]}' if ':' in h else f'{h}:{p["port"]}'     # adresse IPv6 entre crochets


def commandes_iscsi(p: dict, secret: str | None, secret_in: str | None = None) -> list[list[str]]:
    """Lignes iscsiadm pour ouvrir la session de la cible (découverte, CHAP, CHAP mutuel, connexion). Fonction pure.
    Le secret passe en argument d'iscsiadm (open-iscsi n'a pas d'autre entrée) : visible quelques millisecondes dans
    /proc pour les comptes locaux, d'où l'appliance sans autre compte interactif que la console (doc)."""
    port = portail(p)
    base = ['iscsiadm', '-m', 'node', '-T', p['target_iqn'], '-p', port]
    out = [['iscsiadm', '-m', 'discovery', '-t', 'sendtargets', '-p', port]]
    if p.get('chap_user'):
        out += [base + ['-o', 'update', '-n', 'node.session.auth.authmethod', '-v', 'CHAP'],
                base + ['-o', 'update', '-n', 'node.session.auth.username', '-v', p['chap_user']],
                base + ['-o', 'update', '-n', 'node.session.auth.password', '-v', secret or '']]
        if p.get('chap_in_user'):
            out += [base + ['-o', 'update', '-n', 'node.session.auth.username_in', '-v', p['chap_in_user']],
                    base + ['-o', 'update', '-n', 'node.session.auth.password_in', '-v', secret_in or '']]
    else:
        out += [base + ['-o', 'update', '-n', 'node.session.auth.authmethod', '-v', 'None']]
    out.append(base + ['--login'])
    return out


def _fermer_session(p: dict) -> None:
    """Déconnexion et suppression du nœud open-iscsi (il garde le secret CHAP en clair dans /var/lib/iscsi)."""
    if config.SIMULATION or not p.get('target_iqn'):
        return
    base = ['iscsiadm', '-m', 'node', '-T', p['target_iqn'], '-p', portail(p)]
    for c in (base + ['--logout'], base + ['-o', 'delete']):
        with contextlib.suppress(BandeError):
            _cmd(c, 60, ok=(0, 2, 21))                      # 21 : aucune session / aucun nœud


INITIATEUR = '/etc/iscsi/initiatorname.iscsi'
IQN_INITIATEUR = re.compile(r'^iqn\.2005-03\.org\.open-iscsi:[0-9a-f]{12}$')


def nom_initiateur() -> str:
    """Nom iSCSI de cette appliance (à autoriser dans la liste d'accès de la cible). Tiré au hasard une fois et gardé
    dans la base : l'image est la même pour toutes les appliances et /etc du système immuable vit en mémoire, le nom
    écrit par le paquet open-iscsi à la construction est donc retiré de l'image (appliance/configurer-systeme.sh)."""
    n = db.get_setting('bande_initiateur')
    if not n or not IQN_INITIATEUR.fullmatch(n):
        n = 'iqn.2005-03.org.open-iscsi:' + secrets.token_hex(6)
        db.set_setting('bande_initiateur', n)
    return n


def _poser_initiateur():
    """Écrit le nom de l'initiateur avant la première session ; iscsid relancé s'il en avait lu un autre."""
    n = nom_initiateur()
    ligne = f'InitiatorName={n}\n'
    try:
        with open(INITIATEUR) as f:
            if f.read() == ligne:
                return
    except OSError:
        pass
    os.makedirs(os.path.dirname(INITIATEUR), exist_ok=True)
    with open(INITIATEUR + '.tmp', 'w') as f:
        f.write(ligne)
    os.chmod(INITIATEUR + '.tmp', 0o644)
    os.replace(INITIATEUR + '.tmp', INITIATEUR)
    _cmd(['systemctl', 'restart', 'iscsid.service'], 60, ok=(0,))


def sessions_ouvertes(texte: str) -> list[tuple[str, str]]:
    """Sortie de « iscsiadm -m session » : [(portail adresse:port, IQN)]. Fonction pure."""
    out = []
    for ligne in texte.splitlines():
        m = re.match(r'^\S+:\s+\[\d+\]\s+(\S+?),\d+\s+(\S+)', ligne)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _adresses(hote: str) -> set[str]:
    import socket
    try:
        return {i[4][0] for i in socket.getaddrinfo(hote.strip('[]'), None)}
    except OSError:
        return {hote.strip('[]')}


def _session_ouverte(p: dict) -> bool:
    """Session vers CETTE cible et CE portail (une session vers l'ancien portail ne compte pas)."""
    try:
        sortie = _cmd(['iscsiadm', '-m', 'session'], 30, ok=(0, 21))     # 21 : aucune session
    except BandeError:
        return False
    adr = _adresses(p['portal'])
    for port, iqn in sessions_ouvertes(sortie):
        h, _, n = port.rpartition(':')
        if iqn == p['target_iqn'] and n == str(p['port']) and h.strip('[]') in adr:
            return True
    return False


def materiel(b: dict) -> tuple[Changeur, list[Lecteur], dict]:
    """Changeur et lecteurs de la bibliothèque (session iSCSI ouverte au besoin)."""
    p = json.loads(b['params'])
    if config.SIMULATION:
        sim = _SIMULEES.setdefault(b['id'], BibliothequeSimulee())
        return sim, list(sim.lec), {'changer': {'sg': '/dev/sg-sim', 'model': 'simulation'},
                                    'drives': [{'element': l.n, 'nst': f'/dev/nst-sim{l.n}'} for l in sim.lec]}
    if p['transport'] == 'iscsi':
        if not _session_ouverte(p):
            _poser_initiateur()
            for c in commandes_iscsi(p, db.read_secret(_cle_secret(b['id'])), db.read_secret(_cle_secret_in(b['id']))):
                _cmd(c, 60, ok=(0, 15) if c[-1] == '--login' else (0,))          # 15 : session déjà ouverte
            _cmd(['udevadm', 'settle', '--timeout=30'], 40, ok=(0, 1))
        per = peripheriques(lire_lsscsi(_cmd(['lsscsi', '-g'], 30), _cmd(['lsscsi', '-t', '-g'], 30)),
                            p['target_iqn'])
    else:
        # le changeur déclaré doit être un changeur SCSI (jamais le /dev/sg d'un disque)
        lst = lire_lsscsi(_cmd(['lsscsi', '-g'], 30))
        types = {d.get('sg'): d['type'] for d in lst}
        if types.get(p['changer']) != 'mediumx' or any(x.get('sg') and types.get(x['sg']) != 'tape'
                                                         for x in p['drives']):
            raise BandeError('périphériques déclarés : changeur (mediumx) et lecteurs (tape) attendus selon lsscsi')
        per = {'changer': {'sg': p['changer'], 'model': ''},
               'drives': [{'element': i, 'nst': x['nst'], 'sg': x.get('sg')} for i, x in enumerate(p['drives'])]}
    ch = ChangeurMtx(per['changer']['sg'])
    lec = [LecteurSt(x['nst'], x.get('sg'), p['block_size']) for x in per['drives']]
    return ch, lec, per


# ============================================================================================== inventaire
def cartouche(lid: str, code: str) -> dict | None:
    init()
    return db.one('SELECT * FROM tape_cartridge WHERE library_id=? AND barcode=?', (lid, code))


def cartouches(lid: str) -> list[dict]:
    init()
    return db.q('SELECT * FROM tape_cartridge WHERE library_id=? ORDER BY barcode', (lid,))


def inventorier(b: dict, ch: Changeur, now: float | None = None, log=None) -> dict:
    """État du robot relu (mtx status) et reporté au catalogue : place de chaque cartouche, nouvelles cartouches
    (type d'après le code-barres), cartouches sorties (porte vidée par l'opérateur : au coffre si elles y allaient,
    absentes sinon), cartouches revenues du coffre posées dans la porte : rangées dans une case libre."""
    now = int(now or time.time())
    init()
    lid = b['id']
    e = ch.etat()
    vues = {}
    codes = [x['barcode'] for x in e['slots'] + e['drives'] if x['full'] and x['barcode']]
    doubles = sorted({c for c in codes if codes.count(c) > 1})
    if doubles:
        # deux cartouches au même code-barres : clone possible, tout est gelé jusqu'au retrait du doublon
        for c in doubles:
            db.x("UPDATE tape_cartridge SET state='erreur', error='code-barres en double dans la bibliothèque' "
                 'WHERE library_id=? AND barcode=?', (lid, c))
        db.alert('error', 'bande', b['name'], f'code-barres en double : {", ".join(doubles)[:200]}')
        raise BandeError(f'code-barres en double dans la bibliothèque ({", ".join(doubles)[:100]}) : retirer le '
                         'doublon puis relancer l\'inventaire')
    for s in e['slots']:
        if s['full'] and s['barcode'] and CODE.fullmatch(s['barcode']):
            vues[s['barcode']] = ('ie' if s['ie'] else 'slot', s['element'], None)
    for d in e['drives']:
        if d['full'] and d['barcode'] and CODE.fullmatch(d['barcode']):
            vues[d['barcode']] = ('drive', d['source_slot'], d['element'])
    sans_code = sum(1 for s in e['slots'] if s['full'] and not s['barcode'])
    nouveaux = []
    for code, (lieu, case, lect) in vues.items():
        c = cartouche(lid, code)
        if not c:
            t = type_code_barres(code)
            etat = 'nettoyage' if t['cleaning'] else 'inconnue'
            db.x('INSERT INTO tape_cartridge(barcode, library_id, location, slot, drive, state, worm, generation, '
                 'capacity, seen) VALUES(?,?,?,?,?,?,?,?,?,?)',
                 (code, lid, lieu, case, lect, etat, int(t['worm']), t['generation'],
                  CAPACITES.get(t['generation'] or ''), now))
            nouveaux.append(code)
            continue
        if c['location'] == 'coffre' and lieu == 'ie' and log:
            log(f'{code} revenue du coffre (porte d\'import/export)')
        # dans la porte en partance pour le coffre : reste « vers-coffre » tant que l'opérateur ne l'a pas retirée
        nouveau = 'vers-coffre' if c['location'] == 'vers-coffre' and lieu == 'ie' else lieu
        coffre = c['vault'] if nouveau in ('vers-coffre', 'ie') else None
        db.x('UPDATE tape_cartridge SET location=?, slot=?, drive=?, seen=?, vault=? WHERE library_id=? AND barcode=?',
             (nouveau, case, lect, now, coffre, lid, code))
    p = json.loads(b['params'])
    for c in cartouches(lid):
        if c['barcode'] in vues:
            continue
        if c['location'] in ('coffre', 'absente'):
            continue
        lieu = 'coffre' if c['location'] == 'vers-coffre' else 'absente'
        db.x('UPDATE tape_cartridge SET location=?, slot=NULL, drive=NULL, vaulted_at=?, vault=? WHERE library_id=? '
             'AND barcode=?', (lieu, now if lieu == 'coffre' else c['vaulted_at'],
                                p.get('vault_name') if lieu == 'coffre' else c['vault'], lid, c['barcode']))
        if log:
            log(f'{c["barcode"]} sortie de la bibliothèque' + (' : au coffre' if lieu == 'coffre' else ''))
    # cartouches posées dans la porte (retour du coffre, nouvelles) : rangées dans une case libre
    ranges = 0
    for s in e['slots']:
        if not (s['ie'] and s['full'] and s['barcode']):
            continue
        c = cartouche(lid, s['barcode'])
        if not c or c['location'] == 'vers-coffre':
            continue
        libre = next((x['element'] for x in ch.etat()['slots'] if not x['ie'] and not x['full']), None)
        if libre is None:
            if log:
                log(f'{s["barcode"]} dans la porte : aucune case libre pour la ranger')
            break
        ch.deplacer(s['element'], libre)
        db.x("UPDATE tape_cartridge SET location='slot', slot=?, vault=NULL WHERE library_id=? AND barcode=?",
             (libre, lid, s['barcode']))
        ranges += 1
    st = ch.etat()
    db.x('UPDATE tape_library SET probe=? WHERE id=?', (json.dumps({
        'ok': True, 'at': now, 'drives': len(st['drives']), 'slots': sum(1 for s in st['slots'] if not s['ie']),
        'ie_slots': sum(1 for s in st['slots'] if s['ie']), 'without_barcode': sans_code}), lid))
    return {'seen': len(vues), 'new': nouveaux, 'stored': ranges, 'without_barcode': sans_code}


# ============================================================================================== GFS
def _periodes(ts: float) -> dict:
    d = _dt.datetime.fromtimestamp(ts)
    return {'annee': d.year, 'mois': (d.year, d.month), 'semaine': tuple(d.isocalendar()[:2])}


def classe_due(now: float, pol: dict, copies: list[dict]) -> tuple[str, int] | None:
    """Classe GFS à écrire maintenant (et date de fin de conservation) ou None. pol : weekly / monthly / yearly
    (nombre de semaines, mois, années gardés ; 0 = classe absente), weekday (0 lundi … 6 dimanche, heure locale).
    copies : [{gfs, written}] déjà sur bande pour la VM. Règles : au plus une copie par semaine, écrite le jour choisi
    (ou plus tard dans la semaine s'il a été manqué) ; la première de l'année est annuelle, la première du mois
    mensuelle, les autres hebdomadaires ; une classe supérieure vaut pour les inférieures. Fonction pure."""
    if not (pol.get('weekly') or pol.get('monthly') or pol.get('yearly')):
        return None
    ici = _periodes(now)
    d = _dt.datetime.fromtimestamp(now)
    if d.weekday() < int(pol.get('weekday') or 0):
        return None
    faites = [(_periodes(c['written']), c['gfs']) for c in copies]
    if any(p['semaine'] == ici['semaine'] for p, _g in faites):
        return None
    if pol.get('yearly') and not any(p['annee'] == ici['annee'] and g == 'annuel' for p, g in faites):
        return 'annuel', int(now + int(pol['yearly']) * 366 * 86400)
    if pol.get('monthly') and not any(p['mois'] == ici['mois'] and g in ('annuel', 'mensuel') for p, g in faites):
        return 'mensuel', int(now + int(pol['monthly']) * 31 * 86400)
    if pol.get('weekly'):
        return 'hebdo', int(now + int(pol['weekly']) * 7 * 86400)
    return None


def politique(v: dict) -> dict:
    return {'weekly': v.get('tape_weekly_keep', 0), 'monthly': v.get('tape_monthly_keep', 0),
            'yearly': v.get('tape_yearly_keep', 0), 'weekday': v.get('tape_weekday', 0),
            'worm': bool(v.get('tape_worm'))}


def choisir_cartouche(lst: list[dict], classe: str, worm: bool, taille: int, now: float) -> tuple[dict, str] | None:
    """Cartouche où écrire une copie de la classe : (cartouche, « ajout » | « etiqueter » | « recycler ») ou None.
    1) cartouche en service de la même classe, non pleine, où la copie tient ; 2) cartouche vierge ou inconnue
    (étiquetée au chargement) ; 3) cartouche non WORM dont toutes les copies sont échues (recyclée). WORM exigé :
    seulement des WORM ; sinon jamais une WORM (elle reste pour les niveaux qui l'exigent). Fonction pure."""
    dedans = [c for c in lst if c['location'] in ('slot', 'drive') and c['state'] not in ('nettoyage', 'étrangère',
                                                                                          'erreur')
              and bool(c['worm']) == bool(worm)]

    def tient(c):
        cap = c.get('capacity')
        return not cap or taille <= (cap - (c.get('bytes') or 0)) * MARGE

    for c in sorted(dedans, key=lambda c: -(c.get('bytes') or 0)):          # remplir d'abord la plus entamée
        if c['state'] == 'en service' and c.get('pool') == classe and tient(c):
            return c, 'ajout'
    for c in sorted(dedans, key=lambda c: c['barcode']):
        if c['state'] in ('vierge', 'inconnue') and tient({**c, 'bytes': 0}):
            return c, 'etiqueter'
    if not worm:
        for c in sorted(dedans, key=lambda c: c.get('expires') or 0):
            if c['state'] in ('en service', 'pleine') and c.get('expires') and c['expires'] < now and \
                    tient({**c, 'bytes': 0}):
                return c, 'recycler'
    return None


# ============================================================================================== points dus
def _point_a_copier(vm: dict, v: dict) -> dict | None:
    """Dernier point du dépôt du niveau ; si le niveau a une destination hors site, le dernier point déjà copié hors
    site (la bande suit la copie hors site)."""
    tid = v.get('offsite_target_id')
    if tid:
        return db.one("SELECT p.* FROM point p JOIN offsite_copy c ON c.point_id=p.id AND c.target_id=? AND "
                      "c.state='copiée' WHERE p.vm_uuid=? AND p.forgotten IS NULL ORDER BY p.created DESC LIMIT 1",
                      (tid, vm['uuid']))
    return db.one('SELECT * FROM point WHERE vm_uuid=? AND repository_id=? AND forgotten IS NULL ORDER BY created '
                  'DESC LIMIT 1', (vm['uuid'], vm['repository_id']))


def dues(now: float | None = None) -> dict[str, list[dict]]:
    """Copies sur bande dues, par bibliothèque : VM d'un niveau qui désigne une bibliothèque et une classe GFS due."""
    from . import horssite, reprise
    now = now or time.time()
    init()
    horssite.init()
    nivs = reprise.niveaux()
    fenetres = reprise.interdictions()
    out: dict[str, list[dict]] = {}
    for vm in db.q('SELECT v.uuid, v.name, s.recovery, s.repository_id FROM vm v JOIN sla s ON s.id=v.sla_id'):
        niv = json.loads(vm['recovery'] or '{}').get('level')
        if not niv:
            continue
        v = nivs[niv]
        lid = v.get('tape_library_id')
        if not lid or reprise.en_interdiction(niv, now, fenetres):
            continue
        copies = db.q("SELECT gfs, written FROM tape_file WHERE vm_uuid=? AND library_id=? AND state='écrite'",
                      (vm['uuid'], lid))
        due = classe_due(now, politique(v), copies)
        if not due:
            continue
        p = _point_a_copier(vm, v)
        if not p:
            continue
        out.setdefault(lid, []).append({'point_id': p['id'], 'level': niv, 'gfs': due[0], 'keep_until': due[1],
                                        'worm': bool(v.get('tape_worm'))})
    return out


# ============================================================================================== copie
def _fichiers(repo: dict, point: dict, lister=None) -> list[str]:
    from . import horssite
    f = (lister or horssite.fichiers_du_point)(repo, point)
    return ['kastel-repo.json'] + f['chunks'] + f['objects']


def _lecteur_libre(ch: Changeur, lec: list[Lecteur], code: str) -> tuple[int, bool]:
    """Lecteur qui porte déjà la cartouche, sinon un lecteur vide ; (numéro, déjà chargée)."""
    e = ch.etat()
    for d in e['drives']:
        if d['full'] and d['barcode'] == code:
            return d['element'], True
    for d in e['drives']:
        if not d['full'] and d['element'] < len(lec):
            return d['element'], False
    raise BandeError('aucun lecteur libre (cartouches restées chargées : inventaire, puis décharger)')


def charger(b: dict, ch: Changeur, lec: list[Lecteur], code: str, log) -> tuple[Lecteur, int]:
    """Cartouche chargée dans un lecteur ; (lecteur, case d'origine)."""
    c = cartouche(b['id'], code)
    if not c or c['location'] not in ('slot', 'drive'):
        lieu = (c or {}).get('location')
        raise BandeError(f'cartouche {code} ' + ('au coffre : la remettre dans la porte d\'import/export'
                                                 if lieu in ('coffre', 'vers-coffre') else 'absente de la bibliothèque'))
    n, deja = _lecteur_libre(ch, lec, code)
    case = c['slot']
    if not deja:
        log(f'chargement de {code} (case {case}) dans le lecteur {n}')
        ch.charger(case, n)
        db.x("UPDATE tape_cartridge SET location='drive', drive=? WHERE library_id=? AND barcode=?", (n, b['id'], code))
        # correspondance élément du robot ↔ /dev/nstN : le lecteur choisi doit maintenant être prêt
        try:
            pret = lec[n].etat().get('online')
        except (BandeError, OSError):
            pret = False
        if not pret:
            raise BandeError(f'lecteur {n} : pas prêt après le chargement de {code} (ordre des lecteurs à vérifier : '
                             'élément du robot et /dev/nstN ne correspondent pas)')
    return lec[n], case


def decharger(b: dict, ch: Changeur, lec: list[Lecteur], log) -> None:
    """Toutes les cartouches chargées remises dans leur case d'origine (ou une case libre)."""
    e = ch.etat()
    for d in e['drives']:
        if not d['full']:
            continue
        with contextlib.suppress(BandeError, OSError):
            lec[d['element']].ejecter()
        case = d['source_slot']
        libres = [s['element'] for s in ch.etat()['slots'] if not s['ie'] and not s['full']]
        if case is None or case not in libres:
            case = libres[0] if libres else None
        if case is None:
            log(f'lecteur {d["element"]} : aucune case libre pour décharger {d["barcode"]}')
            continue
        ch.decharger(case, d['element'])
        if d['barcode']:
            db.x("UPDATE tape_cartridge SET location='slot', slot=?, drive=NULL WHERE library_id=? AND barcode=?",
                 (case, b['id'], d['barcode']))


def preparer(b: dict, lect: Lecteur, c: dict, action: str, log, now: float) -> dict:
    """Étiquette contrôlée (ou posée) et lecteur à la fin des données ; renvoie la cartouche à jour. Tout refus
    écarte la cartouche des copies suivantes (état noté : étrangère, nettoyage, erreur) avec sa raison."""
    try:
        return _preparer(b, lect, c, action, log, now)
    except BandeError as e:
        cur = cartouche(b['id'], c['barcode']) or {}
        if cur.get('state') not in ('étrangère', 'nettoyage', 'erreur') and bool(cur.get('worm')) == bool(c['worm']):
            db.x("UPDATE tape_cartridge SET state='erreur', error=? WHERE library_id=? AND barcode=?",
                 (str(e)[:300], b['id'], c['barcode']))
        raise


def _preparer(b: dict, lect: Lecteur, c: dict, action: str, log, now: float) -> dict:
    p = json.loads(b['params'])
    bs = p['block_size']
    mam = lect.type_mam()
    worm = bool(c['worm']) or mam == 'worm'
    if mam == 'cleaning':
        db.x("UPDATE tape_cartridge SET state='nettoyage' WHERE library_id=? AND barcode=?", (b['id'], c['barcode']))
        raise BandeError(f'{c["barcode"]} : cartouche de nettoyage')
    if worm != bool(c['worm']):
        db.x('UPDATE tape_cartridge SET worm=? WHERE library_id=? AND barcode=?', (int(worm), b['id'], c['barcode']))
        raise BandeError(f'{c["barcode"]} : type relu dans la cartouche ({"WORM" if worm else "réinscriptible"}) '
                         'différent du code-barres ; cartouche écartée de cette copie')
    try:
        lab = lire_etiquette(lect, bs)
    except BandeError as e:
        db.x("UPDATE tape_cartridge SET state='étrangère', error=? WHERE library_id=? AND barcode=?",
             (str(e), b['id'], c['barcode']))
        raise
    if action == 'recycler':
        if worm:
            raise BandeError('recyclage d\'une cartouche WORM refusé')
        if not lab or lab.get('label_uuid') != c['label_uuid']:
            raise BandeError(f'{c["barcode"]} : étiquette différente du catalogue, recyclage refusé')
        log(f'{c["barcode"]} : copies échues, cartouche recyclée (nouvelle étiquette)')
        # copies échues effacées par la nouvelle étiquette : leurs lignes de catalogue disparaissent avec elles
        db.x('DELETE FROM tape_file WHERE library_id=? AND barcode=?', (b['id'], c['barcode']))
        lab = None
    if lab is None:
        if action == 'ajout' or (c['state'] not in ('vierge', 'inconnue') and action != 'recycler'):
            raise BandeError(f'{c["barcode"]} : étiquette kastel absente alors que le catalogue en attend une')
        if worm and c['state'] not in ('vierge', 'inconnue'):
            raise BandeError(f'{c["barcode"]} : WORM déjà utilisée, étiquette impossible')
        lab = ecrire_etiquette(lect, c['barcode'], worm, bs, now)
        db.x("UPDATE tape_cartridge SET state='en service', pool=NULL, label_uuid=?, labelled_at=?, files=1, "
             'bytes=0, expires=NULL, error=NULL WHERE library_id=? AND barcode=?',
             (lab['label_uuid'], int(now), b['id'], c['barcode']))
        log(f'{c["barcode"]} étiquetée ({"WORM" if worm else "réinscriptible"})')
    else:
        if lab.get('barcode') != c['barcode']:
            raise BandeError(f'{c["barcode"]} : l\'étiquette porte le code {lab.get("barcode")}')
        if c['label_uuid'] and lab['label_uuid'] != c['label_uuid']:
            raise BandeError(f'{c["barcode"]} : étiquette différente du catalogue (cartouche réétiquetée ailleurs ?)')
        if not c['label_uuid']:
            # étiquette kastel inconnue du catalogue (appliance restaurée ?) : analyse requise avant d'y écrire
            db.x("UPDATE tape_cartridge SET state='étrangère', error=? WHERE library_id=? AND barcode=?",
                 ('étiquette kastel absente du catalogue : analyser la cartouche', b['id'], c['barcode']))
            raise BandeError(f'{c["barcode"]} : étiquette kastel absente du catalogue, analyser la cartouche d\'abord')
    c = cartouche(b['id'], c['barcode'])
    fin = lect.fin_donnees()
    if fin != c['files']:
        db.x("UPDATE tape_cartridge SET state='erreur', error=? WHERE library_id=? AND barcode=?",
             (f'fin des données au fichier {fin}, catalogue {c["files"]}', b['id'], c['barcode']))
        raise BandeError(f'{c["barcode"]} : fin des données au fichier {fin}, catalogue {c["files"]} '
                         '(cartouche modifiée hors de kastel) : écriture refusée')
    return c


def copier_point(ctx, b: dict, ch: Changeur, lec: list[Lecteur], point: dict, e: dict, now: float | None = None,
                 lister=None) -> dict:
    """Écrit un point sur une cartouche de la classe ; fin de bande : cartouche notée pleine, copie reprise sur une
    autre (une fois)."""
    from . import engine, horssite, repos
    now = now or time.time()
    init()
    repo = repos.get(point['repository_id'])
    repos.mount(repo)
    base = engine.repo_path(repo)
    rels = _fichiers(repo, point, lister)
    for rel in rels:
        if not horssite.REL.fullmatch(rel):
            raise BandeError(f'fichier inattendu dans la liste du moteur : {rel[:80]}')
    taille = sum(os.path.getsize(os.path.join(base, r)) + SURCOUT_TAR for r in rels) + (4 << 20)
    prefixe = horssite.prefixe_depot(repo)
    p = json.loads(b['params'])
    bs = p['block_size']
    # en-tête en clair sur la bande (lisible au coffre) : identifiants seulement, jamais le manifeste du point
    # (configuration de la VM, réseaux : il est dans manifest.kpt, chiffré) ni la liste des fichiers (dans
    # kastel-fin.json et le catalogue : une liste de 800 000 blocs ferait un en-tête illisible)
    meta = {'format': FORMAT, 'point': {k: point[k] for k in ('id', 'vm_uuid', 'vm_name', 'created', 'kind', 'parent',
                                                             'consistency')},
            'repository': {'id': repo['id'], 'name': repo['name'], 'repo_uuid': repo.get('repo_uuid') or repo['id']},
            'prefix': prefixe, 'level': e.get('level'), 'gfs': e['gfs'], 'keep_until': int(e['keep_until']),
            'written': int(now), 'count': len(rels)}
    essais = ecartees = 0
    while True:
        lst = cartouches(b['id'])
        choix = choisir_cartouche(lst, e['gfs'], e.get('worm', False), taille, now)
        if not choix:
            raise BandeError(f'aucune cartouche {"WORM " if e.get("worm") else ""}disponible pour une copie '
                             f'{e["gfs"]} de {point["vm_name"]} ({taille >> 30} Gio) : en ajouter dans la '
                             'bibliothèque (porte d\'import/export)')
        c, action = choix
        lect, _case = charger(b, ch, lec, c['barcode'], ctx.log)
        try:
            c = preparer(b, lect, c, action, ctx.log, now)
        except BandeError as ex:
            ecartees += 1
            ctx.log(f'{c["barcode"]} écartée : {ex}')
            decharger(b, ch, lec, ctx.log)
            if ecartees >= 5:
                raise BandeError('cinq cartouches écartées de suite : voir l\'état des cartouches') from None
            continue
        n = c['files']
        fid = db.new_id('tf')
        meta['barcode'], meta['file_no'] = c['barcode'], n
        db.x("INSERT INTO tape_file(id, library_id, barcode, file_no, point_id, vm_uuid, vm_name, repository_id, "
             "repo_uuid, level, gfs, written, keep_until, state, session_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,"
             "'en cours',?)",
             (fid, b['id'], c['barcode'], n, point['id'], point['vm_uuid'], point['vm_name'], repo['id'],
              meta['repository']['repo_uuid'], e.get('level'), e['gfs'], int(now), int(e['keep_until']),
              getattr(ctx, 'id', None)))
        try:
            res = ecrire_point(lect, bs, meta, base, prefixe, rels, ctx)
        except OSError as ex:
            db.x("UPDATE tape_file SET state='invalide', verify_detail=? WHERE id=?", (str(ex)[:300], fid))
            # la marque de fichier a été posée à la fermeture : le fichier invalide occupe son numéro
            db.x('UPDATE tape_cartridge SET files=files+1, state=?, error=? WHERE library_id=? AND barcode=?',
                 ('pleine' if ex.errno == errno.ENOSPC else 'erreur', str(ex)[:300], b['id'], c['barcode']))
            if ex.errno == errno.ENOSPC and essais == 0:
                essais += 1
                ctx.log(f'{c["barcode"]} pleine pendant l\'écriture de {point["vm_name"]} : reprise sur une autre '
                        'cartouche')
                decharger(b, ch, lec, ctx.log)
                continue
            raise BandeError(f'{c["barcode"]} : écriture en échec ({ex})') from None
        except BaseException:
            db.x("UPDATE tape_file SET state='invalide', verify_detail='interrompue' WHERE id=?", (fid,))
            db.x('UPDATE tape_cartridge SET files=files+1 WHERE library_id=? AND barcode=?', (b['id'], c['barcode']))
            raise
        break
    cat = gzip.compress(json.dumps(res['catalogue']).encode())
    db.x("UPDATE tape_file SET state='écrite', bytes=?, files=?, catalogue=?, meta=? WHERE id=?",
         (res['bytes'], len(rels), cat, json.dumps(meta), fid))
    exp = max(int(e['keep_until']), c.get('expires') or 0)
    db.x("UPDATE tape_cartridge SET files=files+1, bytes=bytes+?, pool=COALESCE(pool, ?), expires=?, state='en service' "
         'WHERE library_id=? AND barcode=?', (res['tape_bytes'], e['gfs'], exp, b['id'], c['barcode']))
    out = {'file': fid, 'barcode': c['barcode'], 'file_no': n, 'bytes': res['bytes'], 'files': len(rels),
           'gfs': e['gfs'], 'keep_until': int(e['keep_until'])}
    if p.get('verify_after_write'):
        lect.aller(n)
        v = lire_point(lect, bs, lambda rel, f, size: None, {r: (s_, h) for r, s_, h in res['catalogue']}, ctx)
        _noter_verif(fid, v)
        if not v['ok']:
            raise BandeError(f'{c["barcode"]} fichier {n} : relecture en échec ({len(v["errors"])} écart(s))')
        out['verified'] = True
    return out


def _noter_verif(fid: str, v: dict) -> None:
    db.x('UPDATE tape_file SET verified_at=?, verify_ok=?, verify_detail=? WHERE id=?',
         (int(time.time()), int(v['ok']), json.dumps({'files': v['files'], 'errors': v['errors']}), fid))
    if not v['ok']:
        f = db.one('SELECT vm_name, barcode, file_no FROM tape_file WHERE id=?', (fid,))
        db.alert('error', 'bande', f['vm_name'], f'copie sur bande {f["barcode"]} (fichier {f["file_no"]}) : '
                 f'{len(v["errors"])} écart(s) à la relecture')


def vers_coffre(b: dict, ch: Changeur, lec: list[Lecteur], codes: list[str], log) -> list[str]:
    """Cartouches déplacées dans la porte d'import/export pour partir au coffre (l'opérateur les retire ; le prochain
    inventaire les note au coffre). Cartouches chargées : déchargées d'abord."""
    decharger(b, ch, lec, log)
    faites = []
    for code in codes:
        c = cartouche(b['id'], code)
        if not c or c['location'] != 'slot':
            log(f'{code} : pas dans une case de la bibliothèque')
            continue
        porte = next((s['element'] for s in ch.etat()['slots'] if s['ie'] and not s['full']), None)
        if porte is None:
            log('porte d\'import/export pleine : vider la porte puis relancer')
            break
        ch.deplacer(c['slot'], porte)
        db.x("UPDATE tape_cartridge SET location='vers-coffre', slot=?, vault=? WHERE library_id=? AND barcode=?",
             (porte, json.loads(b['params']).get('vault_name'), b['id'], code))
        faites.append(code)
        log(f'{code} dans la porte d\'import/export (case {porte}) : à emporter au coffre')
    return faites


def _ouvrir(b: dict):
    ch, lec, per = materiel(b)
    return ch, lec


@jobs.register('bande-copie')
def run_copie(ctx) -> dict:
    b = bibliotheque(ctx.params['library_id'])
    ch, lec = _ouvrir(b)
    res, ecrites = [], set()
    try:
        inventorier(b, ch, log=ctx.log)
        for e in ctx.params['points']:
            p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (e['point_id'],))
            if not p:
                ctx.log(f'point {e["point_id"]} retiré entre-temps : ignoré')
                continue
            deja = db.one("SELECT * FROM tape_file WHERE point_id=? AND library_id=? AND state='écrite'",
                          (p['id'], b['id']))
            if deja:
                # point déjà sur bande : sa conservation monte à la classe demandée (jamais ne descend)
                if RANG[e['gfs']] > RANG[deja['gfs']] or e['keep_until'] > deja['keep_until']:
                    db.x('UPDATE tape_file SET gfs=?, keep_until=? WHERE id=?',
                         (e['gfs'] if RANG[e['gfs']] > RANG[deja['gfs']] else deja['gfs'],
                          max(e['keep_until'], deja['keep_until']), deja['id']))
                    db.x('UPDATE tape_cartridge SET expires=MAX(COALESCE(expires,0), ?) WHERE library_id=? AND '
                         'barcode=?', (e['keep_until'], b['id'], deja['barcode']))
                ctx.log(f'{p["vm_name"]} : point déjà sur {deja["barcode"]} (fichier {deja["file_no"]}), classe '
                        f'{e["gfs"]} notée')
                res.append({'vm': p['vm_name'], 'barcode': deja['barcode'], 'already': True})
                continue
            r = copier_point(ctx, b, ch, lec, p, e)
            ctx.log(f'{p["vm_name"]} : {r["files"]} fichiers, {r["bytes"] / 2 ** 20:.0f} Mio sur {r["barcode"]} '
                    f'(fichier {r["file_no"]}, {r["gfs"]})')
            ecrites.add(r['barcode'])
            res.append({'vm': p['vm_name'], **r})
        if json.loads(b['params']).get('vault') == 'apres-ecriture' and ecrites:
            vers_coffre(b, ch, lec, sorted(ecrites), ctx.log)
    finally:
        with contextlib.suppress(Exception):
            decharger(b, ch, lec, ctx.log)
    db.audit(ctx.session['actor'], '-', 'bande.copie', b['name'], {'points': len(res)})
    return {'copies': res}


def lancer(lid: str, points: list[dict], actor: str) -> str:
    b = bibliotheque(lid)
    if jobs.active_for(f'bande:{lid}'):
        raise BandeError('session déjà en cours sur cette bandothèque')
    return jobs.submit('bande-copie', f'bande:{lid}', b['name'], actor, {'library_id': lid, 'points': points})


def copier_maintenant(lid: str, uuids: list[str] | None, gfs: str, actor: str) -> str:
    """Copie à la demande : dernier point de chaque VM (toutes celles dont le niveau désigne la bibliothèque si la
    liste est vide), dans la classe choisie, conservation du niveau."""
    from . import reprise
    init()
    if gfs not in CLASSES:
        raise BandeError('classe : hebdo, mensuel ou annuel')
    bibliotheque(lid)
    nivs = reprise.niveaux()
    now = time.time()
    pts = []
    for vm in db.q('SELECT v.uuid, s.recovery, s.repository_id FROM vm v JOIN sla s ON s.id=v.sla_id'):
        niv = json.loads(vm['recovery'] or '{}').get('level')
        if uuids is not None and vm['uuid'] not in uuids:
            continue
        v = nivs.get(niv) or {}
        if uuids is None and v.get('tape_library_id') != lid:
            continue
        p = _point_a_copier(vm, v) if niv else db.one(
            'SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL ORDER BY created DESC LIMIT 1', (vm['uuid'],))
        if not p:
            continue
        pol = politique(v)
        jours = {'hebdo': (pol['weekly'] or 4) * 7, 'mensuel': (pol['monthly'] or 12) * 31,
                 'annuel': (pol['yearly'] or 1) * 366}[gfs]
        pts.append({'point_id': p['id'], 'level': niv, 'gfs': gfs, 'keep_until': int(now + jours * 86400),
                    'worm': bool(v.get('tape_worm'))})
    if not pts:
        raise BandeError('aucun point à copier')
    db.audit(actor, '-', 'bande.copie.demande', lid, {'points': len(pts), 'gfs': gfs})
    return lancer(lid, pts, actor)


# ============================================================================================== restauration
@jobs.register('bande-restauration')
def run_restauration(ctx) -> dict:
    """Ramène un point d'une cartouche dans un dépôt local de même identité : fichiers absents écrits (empreinte
    contrôlée contre le catalogue), manifeste en dernier ; le point redevient restaurable (même s'il avait été retiré
    du dépôt par la rétention)."""
    from . import engine, repos
    f = db.one('SELECT * FROM tape_file WHERE id=?', (ctx.params['file_id'],))
    if not f or f['state'] != 'écrite':
        raise BandeError('copie sur bande inconnue ou incomplète')
    analysee = bool(json.loads(f['meta'] or '{}').get('scanned'))
    b = bibliotheque(f['library_id'])
    repo = repos.get(ctx.params['repository_id'])
    if (repo.get('repo_uuid') or repo['id']) != f['repo_uuid']:
        raise BandeError('dépôt local d\'une autre identité : rattacher le dépôt d\'origine ou son miroir')
    if jobs.active_for(f'depot:{repo["id"]}'):
        raise BandeError('nettoyage du dépôt en cours : relancer la restauration ensuite')
    repos.mount(repo)
    base = engine.repo_path(repo)
    from . import horssite
    attendus = {r: (n, h) for r, n, h in json.loads(gzip.decompress(f['catalogue']))}
    # seuls les fichiers de CE point (et les blocs, la description du dépôt) entrent dans le dépôt : une bande forgée
    # ne peut ni toucher un autre point ni remplacer un manifeste existant
    dossier = f'points/{f["vm_uuid"]}/{f["point_id"]}/'
    for rel in attendus:
        if not horssite.REL.fullmatch(rel) or not (rel == 'kastel-repo.json' or rel.startswith('chunks/') or
                                                    rel.startswith(dossier)):
            raise BandeError(f'catalogue : fichier hors du point restauré ({rel[:80]})')
    if dossier + 'manifest.kpt' not in attendus:
        raise BandeError('catalogue sans manifeste : restauration impossible')
    # même dépôt : la description du dépôt (clé maître enveloppée) sur la bande doit être celle du dépôt local
    loc = os.path.join(base, 'kastel-repo.json')
    if 'kastel-repo.json' not in attendus or not os.path.isfile(loc) or \
            _sha_fichier(loc) != attendus['kastel-repo.json'][1]:
        raise BandeError('description du dépôt différente de celle de la copie : dépôt d\'origine ou miroir exigé')
    manquants = {r: n for r, (n, _h) in attendus.items() if not os.path.exists(os.path.join(base, r))}
    if any(n is None for n in manquants.values()):
        raise BandeError('catalogue sans tailles : analyser de nouveau la cartouche')
    st = os.statvfs(base)
    if sum(manquants.values()) + (64 << 20) > st.f_bavail * st.f_frsize:
        raise BandeError('place insuffisante dans le dépôt pour les fichiers à ramener')
    mf = os.path.join(base, dossier + 'manifest.kpt')
    if os.path.exists(mf) and _sha_fichier(mf) != attendus[dossier + 'manifest.kpt'][1]:
        raise BandeError('un autre manifeste existe déjà pour ce point dans le dépôt : restauration refusée')
    p = json.loads(b['params'])
    ch, lec = _ouvrir(b)
    ecrits, manifeste = [], []
    os.makedirs(config.TRAVAIL, exist_ok=True)

    def poser(rel, flux, taille):
        if rel not in attendus or not horssite.REL.fullmatch(rel):
            raise BandeError(f'fichier inattendu sur la bande : {rel[:80]}')
        local = os.path.join(base, rel)
        if os.path.exists(local):
            return                                          # déjà là (manifeste identique contrôlé plus haut)
        os.makedirs(os.path.dirname(local), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(local), prefix='.tmp-')
        h = hashlib.sha256()
        try:
            with os.fdopen(fd, 'wb') as o:
                lu = 0
                while True:
                    blk = flux.read(4 << 20)
                    if not blk:
                        break
                    lu += len(blk)
                    if lu > attendus[rel][0]:
                        raise BandeError(f'{rel} : plus grand que dans le catalogue, restauration arrêtée')
                    h.update(blk)
                    o.write(blk)
                o.flush()
                os.fsync(o.fileno())
            if h.hexdigest() != attendus[rel][1]:
                raise BandeError(f'{rel} : empreinte différente, restauration arrêtée')
            if rel.endswith('/manifest.kpt'):
                manifeste.append((tmp, local))              # posé en dernier, après tous les blocs
                tmp = None
            else:
                os.replace(tmp, local)
                tmp = None
                ecrits.append(rel)
        finally:
            if tmp:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)

    try:
        inventorier(b, ch, log=ctx.log)
        lect, _case = charger(b, ch, lec, f['barcode'], ctx.log)
        lab = lire_etiquette(lect, p['block_size'])
        c = cartouche(b['id'], f['barcode'])
        if not lab or lab.get('label_uuid') != c['label_uuid']:
            raise BandeError(f'{f["barcode"]} : étiquette différente du catalogue')
        lect.aller(f['file_no'])
        v = lire_point(lect, p['block_size'], poser, attendus, ctx)
        if v['meta']['point'].get('id') != f['point_id']:
            raise BandeError('le fichier de bande porte un autre point que le catalogue')
        if not v['ok']:
            raise BandeError(f'{len(v["errors"])} fichier(s) absent(s) ou altéré(s) sur la bande')
        if analysee:
            # catalogue reconstruit depuis la bande (empreintes fournies par la bande elle-même) : chaque bloc est
            # déchiffré par le moteur avant que le point ne soit posé (un bloc forgé ne s'ouvre pas sans la clé)
            try:
                engine.run(repo, ['check', '--read-data'])
            except engine.EngineError as e:
                for rel in ecrits:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(os.path.join(base, rel))
                raise BandeError(f'contrôle du moteur en échec, fichiers ramenés retirés ({str(e)[:200]})') from None
        for tmp, local in manifeste:
            os.replace(tmp, local)
        manifeste.clear()
    finally:
        for tmp, _l in manifeste:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
        with contextlib.suppress(Exception):
            decharger(b, ch, lec, ctx.log)
    # le point vient du manifeste déchiffré par le moteur (authentifié par la clé du dépôt), jamais de l'en-tête en
    # clair de la bande
    try:
        mfst = engine.run(repo, ['point', 'show', '--vm', f['vm_uuid'], '--point', f['point_id']])['manifest']
    except (engine.EngineError, KeyError, TypeError) as e:
        os.unlink(mf)
        raise BandeError(f'manifeste ramené illisible par le moteur, retiré ({str(e)[:200]})') from None
    if isinstance(mfst, str):
        mfst = json.loads(mfst)
    if not isinstance(mfst, dict) or mfst.get('point') not in (None, f['point_id']):
        os.unlink(mf)
        raise BandeError('manifeste ramené d\'un autre point, retiré')
    if db.one('SELECT 1 FROM point WHERE id=?', (f['point_id'],)):
        db.x('UPDATE point SET forgotten=NULL, repository_id=? WHERE id=?', (repo['id'], f['point_id']))
    else:
        st = mfst.get('stats') or {}
        cree = mfst.get('created') if isinstance(mfst.get('created'), int) else f['written']
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, parent, consistency, bytes_read, '
             'bytes_stored, provisioned, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
             (f['point_id'], f['vm_uuid'], f['vm_name'], repo['id'], min(cree, f['written']),
              str(mfst.get('kind') or 'complet'), mfst.get('parent') if isinstance(mfst.get('parent'), str) else None,
              str(mfst.get('consistency') or 'inconnue'), int(st.get('bytes_read') or 0),
              int(st.get('bytes_stored') or 0), sum(int(d.get('capacity') or 0) for d in mfst.get('disks') or []
                                                   if isinstance(d, dict)),
              json.dumps(mfst)))
    db.audit(ctx.session['actor'], '-', 'bande.restauration', f['vm_name'],
             {'cartouche': f['barcode'], 'fichier': f['file_no'], 'depot': repo['name'], 'fichiers': len(ecrits)})
    return {'point': f['point_id'], 'files_written': len(ecrits), 'repository': repo['name']}


def _sha_fichier(chemin: str) -> str:
    h = hashlib.sha256()
    with open(chemin, 'rb') as x:
        for blk in iter(lambda: x.read(1 << 20), b''):
            h.update(blk)
    return h.hexdigest()


def restauration_en_cours(repository_id: str) -> bool:
    """Une restauration depuis bande écrit dans ce dépôt : le nettoyage (gc) du dépôt attend."""
    return bool(db.one("SELECT 1 FROM session WHERE kind='bande-restauration' AND state IN ('en attente','en cours') "
                       "AND json_extract(params, '$.repository_id')=?", (repository_id,)))


def restaurer(fid: str, repository_id: str, actor: str) -> str:
    init()
    f = db.one('SELECT * FROM tape_file WHERE id=?', (fid,))
    if not f or f['state'] != 'écrite':
        raise BandeError('copie sur bande inconnue ou incomplète')
    if not db.one('SELECT 1 FROM repository WHERE id=?', (repository_id,)):
        raise BandeError('dépôt de destination inconnu')
    c = cartouche(f['library_id'], f['barcode'])
    if c and c['location'] in ('coffre', 'vers-coffre'):
        raise BandeError(f'cartouche {f["barcode"]} au coffre ({c["vault"] or "coffre"}) : la remettre dans la porte '
                         'd\'import/export, puis lancer l\'inventaire')
    if jobs.active_for(f'bande:{f["library_id"]}'):
        raise BandeError('session en cours sur cette bandothèque')
    return jobs.submit('bande-restauration', f'bande:{f["library_id"]}', f['vm_name'], actor,
                       {'file_id': fid, 'repository_id': repository_id})


# ============================================================================================== vérification, analyse
@jobs.register('bande-verif')
def run_verif(ctx) -> dict:
    """Relit toutes les copies d'une cartouche et compare les empreintes au catalogue."""
    b = bibliotheque(ctx.params['library_id'])
    code = ctx.params['barcode']
    p = json.loads(b['params'])
    ch, lec = _ouvrir(b)
    res = []
    try:
        inventorier(b, ch, log=ctx.log)
        lect, _c = charger(b, ch, lec, code, ctx.log)
        for f in db.q("SELECT * FROM tape_file WHERE library_id=? AND barcode=? AND state='écrite' ORDER BY file_no",
                      (b['id'], code)):
            lect.aller(f['file_no'])
            att = {r: (n, h) for r, n, h in json.loads(gzip.decompress(f['catalogue']))}
            try:
                v = lire_point(lect, p['block_size'], lambda rel, fl, n: None, att, ctx)
            except BandeError as e:
                v = {'ok': False, 'files': 0, 'errors': [{'rel': '-', 'error': str(e)}]}
            _noter_verif(f['id'], v)
            ctx.log(f'fichier {f["file_no"]} ({f["vm_name"]}) : ' + ('conforme' if v['ok'] else
                                                                   f'{len(v["errors"])} écart(s)'))
            res.append({'file_no': f['file_no'], 'ok': v['ok']})
    finally:
        with contextlib.suppress(Exception):
            decharger(b, ch, lec, ctx.log)
    db.audit(ctx.session['actor'], '-', 'bande.verification', code, {'fichiers': len(res),
                                                                     'ok': all(r['ok'] for r in res)})
    return {'files': res}


@jobs.register('bande-analyse')
def run_analyse(ctx) -> dict:
    """Relit une cartouche kastel inconnue du catalogue (appliance restaurée ou neuve) et reconstruit son catalogue
    depuis l'étiquette, l'en-tête et les empreintes de chaque fichier."""
    b = bibliotheque(ctx.params['library_id'])
    code = ctx.params['barcode']
    p = json.loads(b['params'])
    ch, lec = _ouvrir(b)
    trouves = []
    try:
        inventorier(b, ch, log=ctx.log)
        lect, _c = charger(b, ch, lec, code, ctx.log)
        lab = lire_etiquette(lect, p['block_size'])
        if not lab:
            db.x("UPDATE tape_cartridge SET state='vierge' WHERE library_id=? AND barcode=?", (b['id'], code))
            return {'blank': True}
        if lab.get('barcode') != code or not isinstance(lab.get('label_uuid'), str):
            raise BandeError(f'étiquette du code {str(lab.get("barcode"))[:20]} sur la cartouche {code}')
        connue = cartouche(b['id'], code)
        if connue and connue['label_uuid'] and connue['label_uuid'] != lab['label_uuid']:
            # même code-barres, autre étiquette : cartouche substituée ou clonée, jamais adoptée
            db.x("UPDATE tape_cartridge SET state='erreur', error=? WHERE library_id=? AND barcode=?",
                 ('étiquette différente du catalogue (cartouche substituée ?)', b['id'], code))
            db.alert('error', 'bande', code, f'{code} : étiquette différente du catalogue, analyse refusée')
            raise BandeError(f'{code} : étiquette différente de celle du catalogue, analyse refusée')
        # WORM : vrai si le catalogue, la mémoire de la cartouche, le code-barres ou l'étiquette le disent ; jamais
        # abaissé par une étiquette lue sur la bande
        worm = bool((connue or {}).get('worm')) or lect.type_mam() == 'worm' or \
            bool(type_code_barres(code)['worm']) or lab.get('worm') is True
        fin = lect.fin_donnees()                 # nombre de fichiers sur la cartouche (étiquette comprise)
        n = 1
        derniere = 0
        while n < fin:
            ctx.check()
            try:
                lect.aller(n)
                v = lire_point(lect, p['block_size'], lambda rel, fl, s: None, None, ctx)
            except (BandeError, OSError) as e:
                ctx.log(f'fichier {n} illisible : {e}')
                n += 1
                continue
            m = v['meta']
            try:
                pt, dep = m['point'], m['repository']
                for x in (pt['id'], pt['vm_uuid'], dep['id'], dep['repo_uuid']):
                    if not isinstance(x, str) or not IDENT.fullmatch(x):
                        raise ValueError('identifiant')
                ecrit, garde = int(m['written']), int(m['keep_until'])
                if m.get('gfs') not in CLASSES:
                    raise ValueError('classe GFS')
                nom = str(pt.get('vm_name') or pt['vm_uuid'])[:200]
            except (KeyError, TypeError, ValueError) as e:
                ctx.log(f'fichier {n} : en-tête kastel invalide ({e})')
                n += 1
                continue
            tailles = v.get('sizes') or {}
            cat = [[r, tailles.get(r), h] for r, h in ((v.get('end') or {}).get('files') or {}).items()
                   if isinstance(r, str) and isinstance(h, str)]
            etat = 'écrite' if v['ok'] else 'invalide'
            if not db.one('SELECT 1 FROM tape_file WHERE library_id=? AND barcode=? AND file_no=?', (b['id'], code, n)):
                db.x('INSERT INTO tape_file(id, library_id, barcode, file_no, point_id, vm_uuid, vm_name, '
                     'repository_id, repo_uuid, level, gfs, written, keep_until, bytes, files, state, catalogue, meta) '
                     'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                     (db.new_id('tf'), b['id'], code, n, pt['id'], pt['vm_uuid'], nom, dep['id'], dep['repo_uuid'],
                      m.get('level') if m.get('level') in NIVEAUX_CONNUS else None, m['gfs'], ecrit, garde,
                      sum(x for x in tailles.values()), v['files'], etat, gzip.compress(json.dumps(cat).encode()),
                      # copie reconstruite depuis la bande : blocs contrôlés par le moteur avant toute restauration
                      json.dumps({'scanned': True, 'point': {'id': pt['id'], 'vm_uuid': pt['vm_uuid']}})))
            trouves.append({'file_no': n, 'vm': nom, 'ok': v['ok']})
            derniere = max(derniere, garde)
            n += 1
        n = max(n, fin)
        db.x("UPDATE tape_cartridge SET state='en service', label_uuid=?, labelled_at=?, files=?, worm=?, "
             'expires=MAX(COALESCE(expires,0), ?), error=NULL WHERE library_id=? AND barcode=?',
             (lab['label_uuid'], int(lab.get('created') or 0), n, int(worm), derniere, b['id'], code))
    finally:
        with contextlib.suppress(Exception):
            decharger(b, ch, lec, ctx.log)
    db.audit(ctx.session['actor'], '-', 'bande.analyse', code, {'fichiers': len(trouves)})
    return {'files': trouves}


@jobs.register('bande-inventaire')
def run_inventaire(ctx) -> dict:
    b = bibliotheque(ctx.params['library_id'])
    ch, _lec = _ouvrir(b)
    r = inventorier(b, ch, log=ctx.log)
    ctx.log(f'{r["seen"]} cartouche(s) vue(s), {len(r["new"])} nouvelle(s), {r["stored"]} rangée(s) depuis la porte')
    return r


@jobs.register('bande-coffre')
def run_coffre(ctx) -> dict:
    b = bibliotheque(ctx.params['library_id'])
    ch, lec = _ouvrir(b)
    inventorier(b, ch, log=ctx.log)
    faites = vers_coffre(b, ch, lec, ctx.params['barcodes'], ctx.log)
    db.audit(ctx.session['actor'], '-', 'bande.coffre', b['name'], {'cartouches': faites})
    return {'moved': faites}


@jobs.register('bande-etiquette')
def run_etiquette(ctx) -> dict:
    """Effacement et nouvelle étiquette d'une cartouche réinscriptible (étrangère, en erreur ou dont les copies sont
    toutes échues) : geste d'administrateur ré-authentifié."""
    b = bibliotheque(ctx.params['library_id'])
    code = ctx.params['barcode']
    ch, lec = _ouvrir(b)
    try:
        inventorier(b, ch, log=ctx.log)
        c = cartouche(b['id'], code)
        _effacable(c, time.time())
        lect, _c = charger(b, ch, lec, code, ctx.log)
        if lect.type_mam() == 'worm':
            raise BandeError(f'{code} : WORM, effacement impossible')
        lab = ecrire_etiquette(lect, code, False, json.loads(b['params'])['block_size'])
        db.x('DELETE FROM tape_file WHERE library_id=? AND barcode=?', (b['id'], code))
        db.x("UPDATE tape_cartridge SET state='en service', pool=NULL, label_uuid=?, labelled_at=?, files=1, bytes=0, "
             'expires=NULL, error=NULL WHERE library_id=? AND barcode=?',
             (lab['label_uuid'], lab['created'], b['id'], code))
    finally:
        with contextlib.suppress(Exception):
            decharger(b, ch, lec, ctx.log)
    db.audit(ctx.session['actor'], '-', 'bande.etiquette', code)
    return {'barcode': code}


def _effacable(c: dict | None, now: float) -> None:
    if not c:
        raise BandeError('cartouche inconnue')
    if c['worm']:
        raise BandeError('cartouche WORM : jamais effacée')
    vivantes = db.one("SELECT COUNT(*) n FROM tape_file WHERE library_id=? AND barcode=? AND state='écrite' AND "
                      'keep_until>?', (c['library_id'], c['barcode'], int(now)))['n']
    if vivantes:
        raise BandeError(f'{vivantes} copie(s) encore conservée(s) sur {c["barcode"]} : effacement refusé')


def lancer_action(lid: str, kind: str, actor: str, **params) -> str:
    b = bibliotheque(lid)
    if kind not in ('bande-inventaire', 'bande-verif', 'bande-analyse', 'bande-coffre', 'bande-etiquette'):
        raise BandeError('action inconnue')
    for code in ([params['barcode']] if 'barcode' in params else params.get('barcodes') or []):
        if not CODE.fullmatch(code or '') or not cartouche(lid, code):
            raise BandeError('cartouche inconnue')
    if kind == 'bande-etiquette':
        _effacable(cartouche(lid, params['barcode']), time.time())
    if kind == 'bande-coffre' and not params.get('barcodes'):
        raise BandeError('aucune cartouche choisie')
    if jobs.active_for(f'bande:{lid}'):
        raise BandeError('session déjà en cours sur cette bandothèque')
    return jobs.submit(kind, f'bande:{lid}', b['name'], actor, {'library_id': lid, **params})


# ============================================================================================== état pour la reprise
def copies_vm(uuid: str) -> list[dict]:
    init()
    return db.q('SELECT f.id, f.library_id, l.name AS library_name, f.barcode, f.file_no, f.point_id, f.gfs, '
                'f.written, f.keep_until, f.bytes, f.files, f.state, f.verified_at, f.verify_ok, c.location, c.worm, '
                'c.vault FROM tape_file f JOIN tape_library l ON l.id=f.library_id LEFT JOIN tape_cartridge c ON '
                'c.library_id=f.library_id AND c.barcode=f.barcode WHERE f.vm_uuid=? AND f.state IN '
                "('écrite','invalide') ORDER BY f.written DESC LIMIT 100", (uuid,))


def faits_vm(uuid: str, rc: dict, now: float) -> dict | None:
    """Ce que la conformité et le schéma savent des bandes d'une VM (None : le niveau ne prévoit pas de bande)."""
    lid = rc.get('tape_library_id')
    if not lid:
        return None
    init()
    b = db.one('SELECT id, name FROM tape_library WHERE id=?', (lid,))
    if not b:
        return None
    vivantes = [f for f in copies_vm(uuid) if f['library_id'] == lid and f['state'] == 'écrite' and
                f['keep_until'] > now]
    der = vivantes[0] if vivantes else None
    return {'library': {'id': b['id'], 'name': b['name']},
            'policy': {'weekly': rc.get('tape_weekly_keep', 0), 'monthly': rc.get('tape_monthly_keep', 0),
                       'yearly': rc.get('tape_yearly_keep', 0), 'weekday': rc.get('tape_weekday', 0),
                       'worm': bool(rc.get('tape_worm'))},
            'copies': len(vivantes), 'last_copy': der['written'] if der else None,
            'last_barcode': der['barcode'] if der else None, 'last_gfs': der['gfs'] if der else None,
            'by_class': {k: sum(1 for f in vivantes if f['gfs'] == k) for k in CLASSES},
            'worm': any(f['worm'] for f in vivantes), 'in_vault': any(f['location'] == 'coffre' for f in vivantes),
            'keep_until': max((f['keep_until'] for f in vivantes), default=None),
            'verify_failed': sum(1 for f in vivantes if f['verify_ok'] == 0)}


# ============================================================================================== planificateur
_dernier = {'t': 0.0, 'inv': 0.0}
TOUR_S = 600
INVENTAIRE_S = 3600


def tick(now: float | None = None) -> list[str]:
    """Toutes les 10 min : copies sur bande dues (une session par bibliothèque) ; toutes les heures : inventaire
    (cartouches retirées de la porte = parties au coffre, revenues = rangées)."""
    now = now or time.time()
    if now - _dernier['t'] < TOUR_S:
        return []
    _dernier['t'] = now
    init()
    out = []
    for lid, pts in dues(now).items():
        if not jobs.active_for(f'bande:{lid}'):
            out.append(lancer(lid, pts, 'planificateur'))
    if now - _dernier['inv'] >= INVENTAIRE_S:
        _dernier['inv'] = now
        for b in db.q('SELECT id FROM tape_library'):
            if not jobs.active_for(f'bande:{b["id"]}'):
                with contextlib.suppress(BandeError):
                    out.append(lancer_action(b['id'], 'bande-inventaire', 'planificateur'))
    return out

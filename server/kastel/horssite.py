# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copie hors site des points de sauvegarde : seconde destination (dépôt kastel distant — nœud kstore d'un autre
site —, stockage objet compatible S3, serveur SFTP), planifiée par niveau de service, immuable quand la destination
le permet, vérifiée, élaguée et rapatriable.

Principe : un point est une liste de fichiers du dépôt déjà chiffrés et adressés par leur contenu (format-depot.md) :
blocs `chunks/…`, index, blobs, manifeste. La copie les envoie tels quels (jamais déchiffrés, jamais recompressés),
manifeste en dernier, sous `<préfixe>/<id du dépôt source>/` : la destination est un miroir partiel du dépôt,
lisible avec la même phrase de passe (ou le fichier de clé exporté). Un bloc déjà envoyé n'est pas renvoyé
(déduplication entre points et entre VM) ; sa date de verrouillage est prolongée si une copie plus récente en a
besoin. La liste des fichiers d'un point vient du moteur (`kastel point files`).

Immuabilité :
- S3 : Object Lock (seau créé avec Object Lock, donc versionné) ; chaque objet est écrit avec
  x-amz-object-lock-mode (COMPLIANCE ou GOVERNANCE) et x-amz-object-lock-retain-until-date, Content-MD5 et
  x-amz-checksum-sha256 (le serveur refuse un objet altéré en route) ; prolongation par PutObjectRetention ;
  suppression d'une version seulement après sa date (DELETE ?versionId) ;
- dépôt kastel distant : immuable si le dépôt est une fonction « Coffre immuable » d'un nœud kstore ;
- SFTP : jamais immuable (dit tel quel dans la conformité).

Intégrité : empreinte SHA-256 de chaque fichier relevée à l'envoi (catalogue local) ; vérification planifiée qui
relit un échantillon (tous les index et manifestes de la copie, une part des blocs) et compare les empreintes ;
vérification complète sur demande. Un écart lève une alerte et la copie est notée « à refaire » (renvoi complet de
la VM à la copie suivante).

Rien n'est construit ni essayé sur une destination réelle dans cette version (docs/compatibilite-testee.md)."""
from __future__ import annotations

import base64
import contextlib
import datetime as _dt
import gzip
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Mapping
from typing import NamedTuple
from xml.etree import ElementTree

from ksocle.admin import lecture as _lecture

from . import config, db, jobs, travaux

TYPES = ('depot', 's3', 'sftp')
NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
HOTE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$')
SEAU = re.compile(r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$')
SEGMENT = r'(?!\.{1,2}(?:/|$))[A-Za-z0-9._-]{1,64}'
PREFIXE = re.compile(rf'^({SEGMENT}(/{SEGMENT}){{0,7}})?$')   # ni « . » ni « .. »
REGION = re.compile(r'^[a-z0-9-]{1,32}$')
PLAGE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$')
CLE_ACCES = re.compile(r'^[A-Za-z0-9+/=._-]{3,128}$')
UTILISATEUR = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$')   # jamais « - » en tête (option ssh)
LIGNE_CLE_HOTE = re.compile(r'^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|rsa-sha2-512|'
                            r'rsa-sha2-256|ssh-rsa) [A-Za-z0-9+/=]{40,1000}$')
REL = re.compile(r'^(kastel-repo\.json|chunks/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}|'
                 r'points/[A-Za-z0-9][A-Za-z0-9._-]{0,127}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}/'
                 r'(disk-\d{1,10}\.kidx|blob-[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.kblb|manifest\.kpt))$')
MARGE_S = 86400                 # verrou : un jour au-delà de la conservation (horloges, copie suivante en retard)
ECHANTILLON = (0.05, 50)        # vérification : 5 % des blocs, au moins 50
LOT_SFTP = 200
REPONSE_S3_MAX = 1 << 20        # octets d'une réponse S3 autre qu'un objet (erreur, configuration du verrou)

SCHEMA = """
CREATE TABLE IF NOT EXISTS offsite_target(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, params TEXT NOT NULL DEFAULT '{}',
  probe TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS offsite_copy(
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL, point_id TEXT NOT NULL, vm_uuid TEXT NOT NULL, vm_name TEXT NOT NULL,
  repository_id TEXT NOT NULL, level TEXT, state TEXT NOT NULL, started INTEGER NOT NULL, copied_at INTEGER,
  keep_until INTEGER, lock_until INTEGER, files INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  sent_bytes INTEGER NOT NULL DEFAULT 0, verified_at INTEGER, verify_ok INTEGER, verify_detail TEXT,
  session_id TEXT, error TEXT, catalogue BLOB, UNIQUE(target_id, point_id));
CREATE INDEX IF NOT EXISTS offsite_copy_vm ON offsite_copy(vm_uuid, copied_at);
CREATE TABLE IF NOT EXISTS offsite_object(
  target_id TEXT NOT NULL, rel TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, version TEXT,
  uploaded INTEGER NOT NULL, lock_until INTEGER, altered INTEGER NOT NULL DEFAULT 0, previous TEXT,
  PRIMARY KEY(target_id, rel));
"""
ETATS_COPIE = ('en cours', 'copiée', 'échec', 'à refaire', 'élaguée')


class HorsSiteError(RuntimeError):
    pass


_init = {'fait': None}
_verrou = threading.Lock()


def init():
    """Tables de la copie hors site (créées à la première utilisation, base de l'appliance déjà en place)."""
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        # bases créées avant ces colonnes
        for table, col in (('offsite_copy', 'catalogue BLOB'), ('offsite_object', 'altered INTEGER NOT NULL DEFAULT 0'),
                           ('offsite_object', 'previous TEXT')):
            if col.split()[0] not in {r['name'] for r in db.q(f'PRAGMA table_info({table})')}:
                db.x(f'ALTER TABLE {table} ADD COLUMN {col}')
        _init['fait'] = config.DB


# ============================================================================================== destinations
def _texte(v, nom: str, motif: re.Pattern, requis: bool = True) -> str:
    v = (v or '').strip() if isinstance(v, str) or v is None else str(v)
    if not v and not requis:
        return ''
    if not motif.fullmatch(v):
        raise HorsSiteError(f'{nom} invalide')
    return v


def valider(d: dict, ancien: dict | None = None) -> tuple[dict, dict]:
    """(paramètres publics, secrets) d'une destination. Les secrets absents gardent l'ancienne valeur."""
    kind = d.get('kind') or (ancien or {}).get('kind')
    if kind not in TYPES:
        raise HorsSiteError('type : depot, s3 ou sftp')
    p: dict = {}
    sec: dict = {}
    if kind == 'depot':
        rid = d.get('repository_id') or ''
        r = db.one('SELECT id FROM repository WHERE id=?', (rid,))
        if not r:
            raise HorsSiteError('dépôt de destination inconnu')
        p['repository_id'] = rid
    elif kind == 's3':
        url = (d.get('endpoint') or '').strip()
        u = urllib.parse.urlsplit(url)
        if u.scheme != 'https' or not u.hostname or u.path not in ('', '/') or u.query or u.username:
            raise HorsSiteError('point d\'accès S3 : https://hôte[:port] (TLS obligatoire)')
        p['endpoint'] = f'https://{u.netloc}'
        p['bucket'] = _texte(d.get('bucket'), 'seau', SEAU)
        p['region'] = _texte(d.get('region') or 'us-east-1', 'région', REGION)
        p['prefix'] = _texte(d.get('prefix') or 'kastel', 'préfixe', PREFIXE, requis=False)
        p['access_key'] = _texte(d.get('access_key'), 'clé d\'accès', CLE_ACCES)
        p['addressing'] = d.get('addressing') or 'path'
        if p['addressing'] not in ('path', 'virtual'):
            raise HorsSiteError('adressage : path ou virtual')
        p['lock_mode'] = d.get('lock_mode') or 'COMPLIANCE'
        if p['lock_mode'] not in ('COMPLIANCE', 'GOVERNANCE', 'aucun'):
            raise HorsSiteError('verrouillage : COMPLIANCE, GOVERNANCE ou aucun')
        ca = (d.get('ca_pem') or '').strip()
        if ca:
            if len(ca) > 20000 or '-----BEGIN CERTIFICATE-----' not in ca:
                raise HorsSiteError('autorité de certification : certificat PEM attendu')
            try:
                ssl.create_default_context(cadata=ca)
            except ssl.SSLError:
                raise HorsSiteError('autorité de certification illisible') from None
        p['ca_pem'] = ca
        if d.get('secret_key'):
            if not 8 <= len(d['secret_key']) <= 256 or any(ord(c) < 33 for c in d['secret_key']):
                raise HorsSiteError('clé secrète invalide')
            sec['secret_key'] = d['secret_key']
    else:
        p['host'] = _texte(d.get('host'), 'serveur SFTP', HOTE)
        port = d.get('port') or 22
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise HorsSiteError('port : entier') from None
        if not 1 <= port <= 65535:
            raise HorsSiteError('port : de 1 à 65535')
        p['port'] = port
        p['username'] = _texte(d.get('username'), 'utilisateur', UTILISATEUR)
        p['path'] = _texte(d.get('path') or '', 'dossier', PREFIXE, requis=False)
        p['auth'] = d.get('auth') or 'key'
        if p['auth'] not in ('key', 'password'):
            raise HorsSiteError('authentification : key ou password')
        cle = (d.get('host_key') or '').strip()
        if not LIGNE_CLE_HOTE.fullmatch(cle):
            raise HorsSiteError('clé d\'hôte : « type base64 » relevée puis confirmée (épinglage obligatoire)')
        p['host_key'] = cle
        if d.get('password'):
            if len(d['password']) > 256:
                raise HorsSiteError('mot de passe : 256 caractères au plus')
            sec['password'] = d['password']
    p['verify_every_days'] = _borne(d.get('verify_every_days', 7), 'vérification', 0, 90)
    p['sample_percent'] = _borne(d.get('sample_percent', 5), 'échantillon', 1, 100)
    # débit limité par plage horaire (lien inter-sites partagé) : 0 = sans limite ; plage vide = limite toute la journée
    anc = json.loads(ancien['params']) if ancien and ancien.get('params') else {}
    p['debit_mbps'] = _borne(d['debit_mbps'] if d.get('debit_mbps') is not None else anc.get('debit_mbps', 0),
                             'débit', 0, 100000)
    plage = (d['plage'] if d.get('plage') is not None else anc.get('plage', '')).strip()
    if plage and not PLAGE.fullmatch(plage):
        raise HorsSiteError('plage horaire : HH:MM-HH:MM (ex. 08:00-20:00 ; à cheval sur minuit admis)')
    if plage and plage[:5] == plage[6:]:
        raise HorsSiteError('plage horaire : début et fin identiques')
    if plage and not p['debit_mbps']:
        raise HorsSiteError('plage horaire sans débit limité')
    p['plage'] = plage
    return p, sec


def limite_octets(p: dict, maintenant: float | None = None) -> int:
    """Débit permis en octets/s à cet instant (0 : sans limite). La limite s'applique dans la plage horaire (heure
    locale de l'appliance), toute la journée si la plage est vide."""
    mbps = int(p.get('debit_mbps') or 0)
    if not mbps:
        return 0
    plage = p.get('plage') or ''
    if plage:
        t = time.localtime(maintenant if maintenant is not None else time.time())
        m = t.tm_hour * 60 + t.tm_min
        a = int(plage[:2]) * 60 + int(plage[3:5])
        b = int(plage[6:8]) * 60 + int(plage[9:11])
        dedans = a <= m < b if a < b else (m >= a or m < b)
        if not dedans:
            return 0
    return mbps * 125_000


class Debit:
    """Limiteur de débit d'une session de copie : après chaque bloc envoyé, attend ce qu'il faut pour ne pas dépasser
    la limite du moment (relue à chaque bloc : l'entrée et la sortie de la plage horaire jouent pendant la copie)."""

    def __init__(self, p: dict):
        self.p = p
        self.debut = _horloge()
        self.octets = 0

    def compter(self, n: int) -> None:
        travaux.avance()
        lim = limite_octets(self.p)
        if not lim:
            self.debut, self.octets = _horloge(), 0
            return
        self.octets += n
        attente = self.octets / lim - (_horloge() - self.debut)
        if attente > 0:
            _dormir(min(attente, 60))


_dormir = time.sleep
_horloge = time.monotonic


def _borne(v, nom: str, lo: int, hi: int) -> int:
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise HorsSiteError(f'{nom} : entier') from None
    if not lo <= v <= hi:
        raise HorsSiteError(f'{nom} : de {lo} à {hi}')
    return v


def _cle_secret(tid: str, k: str) -> str:
    return f'horssite-{tid}-{k}'


def public(t: dict) -> dict:
    p = json.loads(t['params'] or '{}')
    out = {k: t[k] for k in ('id', 'name', 'kind', 'created', 'updated')}
    out['params'] = {k: v for k, v in p.items() if k != 'ca_pem'}
    out['params']['ca_pem_set'] = bool(p.get('ca_pem'))
    out['secret_set'] = bool(db.read_secret(_cle_secret(t['id'], 'secret_key' if t['kind'] == 's3' else 'password')))
    out['probe'] = json.loads(t['probe'] or '{}')
    out['immutable'] = immuable(t)
    init()
    st = db.one("SELECT COUNT(*) n, COALESCE(SUM(bytes),0) b, MAX(copied_at) last FROM offsite_copy WHERE "
                "target_id=? AND state='copiée'", (t['id'],))
    out.update(copies=st['n'], bytes=st['b'], last_copy=st['last'])
    obj = db.one('SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM offsite_object WHERE target_id=?', (t['id'],))
    out.update(objects=obj['n'], stored=obj['s'])
    return out


def cibles() -> list[dict]:
    init()
    return [public(t) for t in db.q('SELECT * FROM offsite_target ORDER BY name')]


def cible(tid: str) -> dict:
    init()
    t = db.one('SELECT * FROM offsite_target WHERE id=?', (tid,))
    if not t:
        raise HorsSiteError('destination hors site inconnue')
    return t


def creer(d: dict, actor: str) -> str:
    init()
    nom = _texte(d.get('name'), 'nom', NOM)
    if db.one('SELECT 1 FROM offsite_target WHERE name=?', (nom,)):
        raise HorsSiteError('une destination de ce nom existe')
    p, sec = valider(d)
    if d.get('kind') == 's3' and not sec.get('secret_key'):
        raise HorsSiteError('clé secrète requise')
    if d.get('kind') == 'sftp' and p['auth'] == 'password' and not sec.get('password'):
        raise HorsSiteError('mot de passe requis')
    tid = db.new_id('o')
    now = int(time.time())
    db.x('INSERT INTO offsite_target(id, name, kind, params, created, updated) VALUES(?,?,?,?,?,?)',
         (tid, nom, d['kind'], json.dumps(p, sort_keys=True), now, now))
    for k, v in sec.items():
        db.write_secret(_cle_secret(tid, k), v)
    db.audit(actor, '-', 'horssite.creer', nom, {'type': d['kind']})
    return tid


def modifier(tid: str, d: dict, actor: str) -> None:
    t = cible(tid)
    nom = _texte(d.get('name') or t['name'], 'nom', NOM)
    if nom != t['name'] and db.one('SELECT 1 FROM offsite_target WHERE name=?', (nom,)):
        raise HorsSiteError('une destination de ce nom existe')
    d = {**d, 'kind': t['kind']}
    ancien = json.loads(t['params'])
    if t['kind'] == 's3' and 'ca_pem' not in d:
        d['ca_pem'] = ancien.get('ca_pem', '')
    p, sec = valider(d, t)
    copies = bool(db.one('SELECT 1 FROM offsite_object WHERE target_id=? LIMIT 1', (tid,)))
    if t['kind'] == 'sftp' and p['host_key'] != ancien.get('host_key'):
        db.audit(actor, '-', 'horssite.cle_hote', nom, {'avant': ancien.get('host_key', '')[:40]})
    if t['kind'] == 's3' and (p['endpoint'], p['bucket']) != (ancien.get('endpoint'), ancien.get('bucket')) and copies:
        raise HorsSiteError('point d\'accès ou seau : non modifiables quand des copies existent (nouvelle destination)')
    if copies and (p.get('prefix') or '', p.get('path') or '') != (ancien.get('prefix') or '', ancien.get('path') or ''):
        raise HorsSiteError('préfixe ou dossier : non modifiables quand des copies existent (nouvelle destination)')
    # le secret n'est jamais envoyé à un autre serveur que celui pour lequel il a été saisi : changer le point d'accès
    # l'efface et exige de le ressaisir
    cles = {'s3': ('endpoint', 'bucket', 'region', 'addressing', 'access_key'),
            'sftp': ('host', 'port', 'username', 'host_key', 'auth')}.get(t['kind'], ())
    change = [k for k in cles if p.get(k) != ancien.get(k)]
    secret = {'s3': 'secret_key', 'sftp': 'password'}.get(t['kind'])
    if change and secret and not sec.get(secret) and db.read_secret(_cle_secret(tid, secret)):
        if t['kind'] == 's3' or p.get('auth') == 'password':
            raise HorsSiteError(f'{", ".join(change)} modifié : ressaisir le secret de la destination')
        db.delete_secret(_cle_secret(tid, secret))
    if t['kind'] == 's3' and ancien.get('lock_mode') in ('COMPLIANCE', 'GOVERNANCE') and \
            p.get('lock_mode') != ancien.get('lock_mode'):
        db.alert('warning', 'horssite', nom, f'mode de verrou changé : {ancien.get("lock_mode")} → '
                 f'{p.get("lock_mode")} par {actor}')
    db.x('UPDATE offsite_target SET name=?, params=?, updated=? WHERE id=?',
         (nom, json.dumps(p, sort_keys=True), int(time.time()), tid))
    for k, v in sec.items():
        db.write_secret(_cle_secret(tid, k), v)
    db.audit(actor, '-', 'horssite.modifier', nom, {'type': t['kind'], 'changes': change,
                                                    'lock_mode': p.get('lock_mode')})


def supprimer(tid: str, actor: str) -> None:
    """Retire la destination de kastel (les fichiers déjà copiés restent sur la destination, verrouillés le cas
    échéant) ; refusé si un niveau l'utilise ou si une copie est en cours."""
    t = cible(tid)
    from . import reprise
    for n, v in reprise.niveaux().items():
        if v.get('offsite_target_id') == tid:
            raise HorsSiteError(f'destination utilisée par le niveau {reprise.LIBELLES[n]}')
    if jobs.active_for(f'horssite:{tid}'):
        raise HorsSiteError('copie en cours vers cette destination')
    if db.one("SELECT 1 FROM offsite_copy WHERE target_id=? AND state!='élaguée' LIMIT 1", (tid,)) or \
            db.one('SELECT 1 FROM offsite_object WHERE target_id=? LIMIT 1', (tid,)):
        # catalogues et identifiants de version : seul moyen pour kastel de retrouver les copies verrouillées
        raise HorsSiteError('des copies existent sur cette destination : la retirer des niveaux et laisser '
                            'l\'élagage les retirer à leur échéance')
    db.x('DELETE FROM offsite_object WHERE target_id=?', (tid,))
    db.x('DELETE FROM offsite_copy WHERE target_id=?', (tid,))
    db.x('DELETE FROM offsite_target WHERE id=?', (tid,))
    for k in ('secret_key', 'password'):
        db.delete_secret(_cle_secret(tid, k))
    with contextlib.suppress(FileNotFoundError):
        shutil.rmtree(_catalogues(tid))
    db.audit(actor, '-', 'horssite.supprimer', t['name'])


def verrou_demande(t: dict) -> bool:
    """Verrou à poser sur chaque objet : dès que le mode est choisi (S3) ou que le dépôt est un coffre, sans
    dépendre du dernier essai (un essai raté ne retire jamais le verrou des copies suivantes)."""
    p = json.loads(t['params'] or '{}')
    if t['kind'] == 's3':
        return p.get('lock_mode') in ('COMPLIANCE', 'GOVERNANCE')
    return immuable(t)


def immuable(t: dict) -> bool:
    """Destination réellement immuable : Object Lock relevé actif sur le seau (dernier essai) et mode choisi ;
    dépôt porté par un coffre immuable kstore. SFTP : jamais."""
    p = json.loads(t['params'] or '{}')
    if t['kind'] == 's3':
        return p.get('lock_mode') in ('COMPLIANCE', 'GOVERNANCE') and \
            bool(json.loads(t['probe'] or '{}').get('object_lock'))
    if t['kind'] == 'depot':
        from . import kstorenodes
        f = kstorenodes.fonction_du_depot(p.get('repository_id'))
        return bool(f and f.get('immutable_effective'))      # coffre entièrement basculé en lecture seule
    return False


# ============================================================================================== S3 (signature v4)
def _hmac(k: bytes, m: str) -> bytes:
    return hmac.new(k, m.encode(), hashlib.sha256).digest()


def _q(s: str, safe: str = '-_.~') -> str:
    return urllib.parse.quote(s, safe=safe)


def signer(method: str, host: str, path: str, query: dict, headers: dict, payload_sha256: str, access: str,
           secret: str, region: str, when: _dt.datetime, service: str = 's3') -> dict:
    """En-têtes signés AWS Signature Version 4 (en-tête Authorization). Fonction pure (vecteurs de la doc AWS).
    path : chemin déjà découpé, encodé ici segment par segment ; query : paramètres (valeur '' pour un drapeau)."""
    amz = when.strftime('%Y%m%dT%H%M%SZ')
    jour = amz[:8]
    h = {k.lower(): ' '.join(str(v).strip().split()) for k, v in headers.items()}
    h['host'] = host
    h['x-amz-date'] = amz
    h['x-amz-content-sha256'] = payload_sha256
    noms = sorted(h)
    canon_h = ''.join(f'{k}:{h[k]}\n' for k in noms)
    signes = ';'.join(noms)
    canon_q = '&'.join(f'{_q(k)}={_q(v)}' for k, v in sorted(query.items()))
    canon_uri = '/'.join(_q(seg) for seg in path.split('/')) or '/'
    req = '\n'.join((method, canon_uri, canon_q, canon_h, signes, payload_sha256))
    portee = f'{jour}/{region}/{service}/aws4_request'
    a_signer = '\n'.join(('AWS4-HMAC-SHA256', amz, portee, hashlib.sha256(req.encode()).hexdigest()))
    k = _hmac(_hmac(_hmac(_hmac(('AWS4' + secret).encode(), jour), region), service), 'aws4_request')
    sig = hmac.new(k, a_signer.encode(), hashlib.sha256).hexdigest()
    out = {k2: v for k2, v in h.items()}
    out['authorization'] = f'AWS4-HMAC-SHA256 Credential={access}/{portee}, SignedHeaders={signes}, Signature={sig}'
    return out


def _iso(ts: int) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _code_s3(texte: str) -> str:
    try:
        e = ElementTree.fromstring(texte)
        c = e.find('Code')
        m = e.find('Message')
        return ' '.join(x.text or '' for x in (c, m) if x is not None)[:300]
    except ElementTree.ParseError:
        return texte[:200]


class Reponse(NamedTuple):
    status_code: int
    headers: Mapping[str, str]
    text: str


class S3:
    """Client S3 minimal (PUT, GET, HEAD, DELETE de version, rétention, configuration Object Lock) sur httpx.
    Signature v4 à chaque requête ; TLS vérifié (autorité de la destination si fournie, sinon celles du système)."""

    def __init__(self, t: dict, client=None):
        self.t = t
        self.p = json.loads(t['params'])
        self.secret = db.read_secret(_cle_secret(t['id'], 'secret_key'))
        if not self.secret:
            raise HorsSiteError(f'{t["name"]} : clé secrète absente')
        u = urllib.parse.urlsplit(self.p['endpoint'])
        self.virtuel = self.p.get('addressing') == 'virtual'
        self.host = (f'{self.p["bucket"]}.' if self.virtuel else '') + u.netloc
        self.base = self.p['endpoint'] if not self.virtuel else f'https://{self.host}'
        if client is None:
            import httpx
            verify = ssl.create_default_context(cadata=self.p['ca_pem']) if self.p.get('ca_pem') else True
            client = httpx.Client(verify=verify, timeout=120, headers=_lecture.ENTETES)
        self.c = client

    def close(self):
        with contextlib.suppress(Exception):
            self.c.close()

    def _requete(self, method: str, url: str, headers: dict, content=None):
        """Réponse courte (hors objet) en mémoire : jamais décompressée (CVE-2026-142228), octets reçus bornés. HEAD
        n'a pas de corps : sa longueur annoncée est celle de l'objet, pas celle de la réponse."""
        with self.c.stream(method, url, content=content, headers=headers) as r:
            try:
                corps = b'' if method == 'HEAD' else _lecture.lire(r, REPONSE_S3_MAX)
            except _lecture.ReponseRefusee as e:
                raise HorsSiteError(f'S3 {method} : {r.status_code}, {e}') from None
            return Reponse(r.status_code, r.headers, corps.decode('utf-8', 'replace'))

    def _chemin(self, key: str) -> str:
        k = '/'.join(x for x in (self.p.get('prefix') or '', key) if x)
        return ('' if self.virtuel else f'/{self.p["bucket"]}') + ('/' + k if k else '/')

    def _url(self, method, key, query, headers, ph):
        query = query or {}
        path = self._chemin(key) if key or not self.virtuel else '/'
        if not key and not self.virtuel:
            path = f'/{self.p["bucket"]}'
        h = signer(method, self.host, path, query, headers or {}, ph, self.p['access_key'], self.secret,
                   self.p['region'], _dt.datetime.now(_dt.timezone.utc))
        url = self.base + urllib.parse.quote(path) + ('?' + '&'.join(
            f'{_q(k)}={_q(v)}' for k, v in sorted(query.items())) if query else '')
        h.pop('host', None)
        return url, h

    def req(self, method: str, key: str = '', query: dict | None = None, body: bytes = b'', headers: dict | None = None,
            ok=(200,)):
        query = query or {}
        path = self._chemin(key) if key or not self.virtuel else '/'
        if not key and not self.virtuel:
            path = f'/{self.p["bucket"]}'
        ph = hashlib.sha256(body).hexdigest()
        h = signer(method, self.host, path, query, headers or {}, ph, self.p['access_key'], self.secret,
                   self.p['region'], _dt.datetime.now(_dt.timezone.utc))
        url = self.base + urllib.parse.quote(path) + ('?' + '&'.join(
            f'{_q(k)}={_q(v)}' for k, v in sorted(query.items())) if query else '')
        h.pop('host', None)
        r = self._requete(method, url, h, body if body else None)
        if r.status_code not in ok:
            raise HorsSiteError(f'S3 {method} {key or self.p["bucket"]} : {r.status_code} {_code_s3(r.text)}')
        return r

    def put(self, rel: str, chemin: str, sha_hex: str, md5_b64: str, lock_until: int | None) -> str | None:
        """Envoi en flux (le fichier n'est jamais chargé entier en mémoire) ; charge utile signée par son SHA-256."""
        taille = os.path.getsize(chemin)
        h = {'content-md5': md5_b64, 'x-amz-checksum-sha256': base64.b64encode(bytes.fromhex(sha_hex)).decode(),
             'content-type': 'application/octet-stream'}
        if lock_until and self.p.get('lock_mode') in ('COMPLIANCE', 'GOVERNANCE'):
            h['x-amz-object-lock-mode'] = self.p['lock_mode']
            h['x-amz-object-lock-retain-until-date'] = _iso(lock_until)
        url, sh = self._url('PUT', rel, None, h, sha_hex)

        debit = Debit(self.p)

        def morceaux():
            with open(chemin, 'rb') as f:
                while b := f.read(1 << 20):
                    yield b
                    debit.compter(len(b))
        r = self._requete('PUT', url, {**sh, 'content-length': str(taille)}, morceaux())
        if r.status_code != 200:
            raise HorsSiteError(f'S3 PUT {rel} : {r.status_code} {_code_s3(r.text)}')
        return r.headers.get('x-amz-version-id')

    def prolonger(self, rel: str, version: str | None, lock_until: int):
        if self.p.get('lock_mode') not in ('COMPLIANCE', 'GOVERNANCE'):
            return
        body = ('<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>' + self.p['lock_mode'] +
                f'</Mode><RetainUntilDate>{_iso(lock_until)}</RetainUntilDate></Retention>').encode()
        q = {'retention': ''}
        if version:
            q['versionId'] = version
        self.req('PUT', rel, query=q, body=body,
                 headers={'content-md5': base64.b64encode(hashlib.md5(body).digest()).decode()})  # noqa: S324 - exigé par S3

    def get(self, rel: str, chemin: str, version: str | None = None, limite: int | None = None):
        """Lecture en flux vers chemin, arrêtée au-delà de limite octets (taille connue de l'objet) : une destination
        hostile ne peut pas épuiser la mémoire ni le disque de l'appliance."""
        q = {'versionId': version} if version else None
        url, h = self._url('GET', rel, q, {}, hashlib.sha256(b'').hexdigest())
        with self.c.stream('GET', url, headers=h) as r:
            try:
                if r.status_code != 200:
                    texte = _lecture.lire(r, REPONSE_S3_MAX).decode('utf-8', 'replace')
                    raise HorsSiteError(f'S3 GET {rel} : {r.status_code} {_code_s3(texte)}')
                if (r.headers.get('content-encoding') or 'identity').strip().lower() != 'identity':
                    raise _lecture.ReponseRefusee('réponse compressée refusée')
            except _lecture.ReponseRefusee as e:
                raise HorsSiteError(f'S3 GET {rel} : {r.status_code}, {e}') from None
            n = 0
            with open(chemin, 'wb') as f:
                for b in r.iter_bytes():        # sans Content-Encoding (contrôlé ci-dessus) : octets reçus tels quels
                    n += len(b)
                    if limite is not None and n > limite:
                        raise HorsSiteError(f'S3 GET {rel} : réponse plus grosse que l\'objet copié')
                    f.write(b)
                    travaux.avance()

    def tete(self, rel: str, version: str | None = None) -> dict | None:
        q = {'versionId': version} if version else None
        r = self.req('HEAD', rel, query=q, headers={'x-amz-checksum-mode': 'ENABLED'}, ok=(200, 404))
        if r.status_code == 404:
            return None
        c = r.headers.get('x-amz-checksum-sha256')
        return {'size': int(r.headers.get('content-length') or 0),
                'sha256': base64.b64decode(c).hex() if c else None}

    def supprimer(self, rel: str, version: str | None):
        self.req('DELETE', rel, query={'versionId': version} if version else None, ok=(200, 204, 404))

    def essai(self) -> dict:
        out = {'reachable': False, 'object_lock': False}
        self.req('HEAD', '', ok=(200,))
        out['reachable'] = True
        r = self.req('GET', '', query={'object-lock': ''}, ok=(200, 404, 400))
        if r.status_code == 200:
            try:
                e = ElementTree.fromstring(r.text)
                ns = {'s': 'http://s3.amazonaws.com/doc/2006-03-01/'}
                st = e.find('s:ObjectLockEnabled', ns)
                if st is None:
                    st = e.find('ObjectLockEnabled')
                out['object_lock'] = st is not None and (st.text or '').strip() == 'Enabled'
            except ElementTree.ParseError:
                pass
        return out


# ============================================================================================== SFTP (client OpenSSH)
def _etc(tid: str | None = None) -> str:
    d = os.path.join(config.ETC, 'horssite')
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, tid) if tid else d


def cle_publique() -> str:
    """Clé SSH de kastel pour les destinations SFTP (créée au premier appel) : à ajouter au authorized_keys du
    compte de destination."""
    k = os.path.join(_etc(), 'id_ed25519')
    if not os.path.exists(k):
        if config.SIMULATION:
            return 'ssh-ed25519 AAAA-simulation kastel-horssite'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'kastel-horssite', '-f', k], check=True,
                       capture_output=True, timeout=30)
    with open(k + '.pub') as f:
        return f.read().strip()


def releve_cle_hote(host: str, port: int = 22) -> list[dict]:
    """Clés d'hôte proposées par le serveur (ssh-keyscan) avec leur empreinte SHA256, à faire confirmer par
    l'administrateur avant de les épingler (jamais d'acceptation automatique)."""
    _texte(host, 'serveur SFTP', HOTE)
    port = _borne(port, 'port', 1, 65535)
    if config.SIMULATION:
        return []
    r = subprocess.run(['ssh-keyscan', '-T', '10', '-p', str(port), host], capture_output=True, text=True, timeout=30)
    out = []
    for l in r.stdout.splitlines():
        c = l.split()
        if len(c) == 3 and LIGNE_CLE_HOTE.fullmatch(f'{c[1]} {c[2]}'):
            fp = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(c[2])).digest()).decode().rstrip('=')
            out.append({'key': f'{c[1]} {c[2]}', 'type': c[1], 'fingerprint': fp})
    return out


def chemin_distant_sur(rel: str) -> bool:
    if re.fullmatch(r'kastel-essai-[0-9a-f]{8}', rel):
        return True
    parts = rel.split('/')
    if len(rel) > 400 or any(not re.fullmatch(SEGMENT, x) for x in parts):
        return False
    return any(REL.fullmatch('/'.join(parts[i:])) for i in range(1, min(len(parts), 9)))


class Sftp:
    def __init__(self, t: dict):
        self.t = t
        self.p = json.loads(t['params'])
        self.pw = db.read_secret(_cle_secret(t['id'], 'password')) if self.p['auth'] == 'password' else None
        kh = _etc(t['id']) + '.known_hosts'
        nom = self.p['host'] if self.p['port'] == 22 else f'[{self.p["host"]}]:{self.p["port"]}'
        with open(kh, 'w') as f:
            f.write(f'{nom} {self.p["host_key"]}\n')
        os.chmod(kh, 0o600)
        self.kh = kh
        self.racine = self.p.get('path') or '.'

    def close(self):
        pass

    def _ligne(self, rel: str) -> str:
        """Chemin distant entre guillemets : fichier d'essai, ou « préfixe du dépôt / fichier du dépôt » (REL) ;
        jamais « . », « .. », guillemet ni retour à la ligne."""
        if not chemin_distant_sur(rel):
            raise HorsSiteError('chemin refusé')
        r = f'{self.racine}/{rel}' if self.racine != '.' else rel
        return '"' + r + '"'

    def batch(self, cmds: list[str], timeout: int = 3600) -> str:
        from .appbackup import _dossier_run
        opts = ['-o', f'UserKnownHostsFile={self.kh}', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=20',
                '-o', 'ServerAliveInterval=15', '-o', 'LogLevel=ERROR', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-P', str(self.p['port'])]
        lim = limite_octets(self.p)
        if lim:
            opts += ['-l', str(lim * 8 // 1000)]        # sftp -l : Kbit/s (limite du moment, relue à chaque lot)
        env = dict(os.environ)
        askpass = pwf = None
        if self.p['auth'] == 'key':
            opts += ['-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-i', os.path.join(_etc(), 'id_ed25519')]
        else:
            run = _dossier_run()
            fd, askpass = tempfile.mkstemp(dir=run, prefix='.askpass-')
            fdp, pwf = tempfile.mkstemp(dir=run, prefix='.pw-')
            with os.fdopen(fdp, 'w') as f:
                f.write(self.pw or '')
            with os.fdopen(fd, 'w') as f:
                f.write(f'#!/bin/sh\nexec cat {pwf}\n')
            os.chmod(askpass, 0o700)
            env.update(SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE='force', DISPLAY=env.get('DISPLAY', ':0'))
            opts += ['-o', 'BatchMode=no', '-o', 'PubkeyAuthentication=no', '-o',
                     'PreferredAuthentications=password,keyboard-interactive', '-o', 'NumberOfPasswordPrompts=1']
        try:
            r = subprocess.run(['sftp'] + opts + ['-b', '-', f'{self.p["username"]}@{self.p["host"]}'],
                               input='\n'.join(cmds) + '\n', capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            raise HorsSiteError(f'SFTP {self.p["host"]} : pas de réponse') from None
        finally:
            for f in (askpass, pwf):
                if f:
                    with contextlib.suppress(OSError):
                        os.unlink(f)
        if r.returncode:
            raise HorsSiteError(f'SFTP {self.p["host"]} : ' + ((r.stderr or r.stdout).strip().splitlines()
                                                               or [f'code {r.returncode}'])[-1][:300])
        return r.stdout

    def _dossiers(self, rels: list[str]) -> list[str]:
        vus, out = set(), []
        for rel in rels:
            parts = rel.split('/')[:-1]
            acc = '' if self.racine == '.' else self.racine
            for part in parts:
                acc = f'{acc}/{part}' if acc else part
                if acc not in vus:
                    vus.add(acc)
                    out.append(f'-mkdir "{acc}"')
        if self.racine != '.':
            acc = ''
            pre = []
            for part in self.racine.split('/'):
                acc = f'{acc}/{part}' if acc else part
                pre.append(f'-mkdir "{acc}"')
            out = pre + out
        return out

    def put_lot(self, lot: list[tuple[str, str]]):
        """Envoie (rel, chemin local) en une session : fichier temporaire puis renommage (jamais un fichier partiel
        sous son nom définitif)."""
        cmds = self._dossiers([r for r, _ in lot])
        for rel, chemin in lot:
            tmp = self._ligne(rel)[:-1] + '.partiel"'
            cmds += [f'-rm {tmp}', f'put "{chemin}" {tmp}', f'-rm {self._ligne(rel)}', f'rename {tmp} {self._ligne(rel)}']
        self.batch(cmds)

    def put(self, rel, chemin, sha_hex, md5_b64, lock_until):
        self.put_lot([(rel, chemin)])
        return None

    def prolonger(self, rel, version, lock_until):
        return None

    def get(self, rel: str, chemin: str, version: str | None = None, limite: int | None = None):
        self.batch([f'get {self._ligne(rel)} "{chemin}"'])
        if limite is not None and os.path.getsize(chemin) > limite:
            raise HorsSiteError(f'{rel} : fichier plus gros que l\'objet copié')

    def tete(self, rel: str, version: str | None = None) -> dict | None:
        try:
            out = self.batch([f'ls -ln {self._ligne(rel)}'], timeout=120)
        except HorsSiteError:
            return None
        for l in out.splitlines():
            c = l.split()
            if len(c) >= 9 and c[0].startswith('-'):
                return {'size': int(c[4]), 'sha256': None}
        return None

    def supprimer(self, rel: str, version: str | None):
        self.batch([f'-rm {self._ligne(rel)}'])

    def essai(self) -> dict:
        nom = f'kastel-essai-{os.urandom(4).hex()}'
        with tempfile.NamedTemporaryFile(dir=config.TRAVAIL if os.path.isdir(config.TRAVAIL) else None) as f:
            f.write(b'kastel : essai d\'ecriture hors site\n')
            f.flush()
            self.batch(self._dossiers([nom]) + [f'put "{f.name}" {self._ligne(nom)}', f'rm {self._ligne(nom)}'],
                       timeout=120)
        return {'reachable': True, 'object_lock': False}


# ============================================================================================== dépôt kastel distant
class Depot:
    """Miroir dans un dépôt kastel monté (nœud kstore d'un autre site) : sous-dossier kastel-copie/, hors de la
    portée du nettoyage du dépôt (le moteur ne parcourt que chunks/ et points/)."""

    def __init__(self, t: dict):
        from . import engine, repos
        self.t = t
        self.p = json.loads(t['params'])
        r = repos.get(self.p['repository_id'])
        repos.mount(r)
        self.racine = os.path.join(engine.repo_path(r), 'kastel-copie')

    def close(self):
        pass

    def _abs(self, rel: str) -> str:
        """Chemin sous kastel-copie/, liens symboliques résolus (realpath) : un dépôt distant qui pose un lien ne
        fait jamais écrire ni lire l'appliance hors du dossier de copie."""
        if not chemin_distant_sur(rel) and not REL.fullmatch(rel):
            raise HorsSiteError('chemin refusé')
        racine = os.path.realpath(self.racine)
        p = os.path.normpath(os.path.join(racine, rel))
        if not p.startswith(racine + os.sep):
            raise HorsSiteError('chemin refusé')
        parent = os.path.realpath(os.path.dirname(p))
        if parent != racine and not parent.startswith(racine + os.sep):
            raise HorsSiteError('chemin refusé (lien symbolique)')
        if os.path.islink(p):
            raise HorsSiteError('chemin refusé (lien symbolique)')
        return p

    def put(self, rel, chemin, sha_hex, md5_b64, lock_until):
        dst = self._abs(rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix='.tmp-')
        try:
            debit = Debit(self.p)
            with os.fdopen(fd, 'wb') as o, open(chemin, 'rb') as s:
                while b := s.read(4 << 20):
                    o.write(b)
                    debit.compter(len(b))
                o.flush()
                os.fsync(o.fileno())
            os.replace(tmp, dst)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return None

    def prolonger(self, rel, version, lock_until):
        return None

    def get(self, rel, chemin, version=None, limite=None):
        src = self._abs(rel)
        if limite is not None and os.path.getsize(src) > limite:
            raise HorsSiteError(f'{rel} : fichier plus gros que l\'objet copié')
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as s, open(chemin, 'wb') as o:
            shutil.copyfileobj(s, o, 4 << 20)

    def tete(self, rel, version=None):
        try:
            return {'size': os.path.getsize(self._abs(rel)), 'sha256': None}
        except OSError:
            return None

    def supprimer(self, rel, version):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._abs(rel))

    def essai(self) -> dict:
        os.makedirs(self.racine, exist_ok=True)
        p = os.path.join(self.racine, f'.essai-{os.urandom(4).hex()}')
        with open(p, 'wb') as f:
            f.write(b'kastel\n')
        os.unlink(p)
        return {'reachable': True, 'object_lock': False}


def ouvrir(t: dict):
    return {'s3': S3, 'sftp': Sftp, 'depot': Depot}[t['kind']](t)


def essayer(tid: str, actor: str) -> dict:
    """Essai de la destination (joignable, écriture ; S3 : Object Lock actif sur le seau) ; résultat gardé (il fonde
    la mention « immuable » de la destination)."""
    t = cible(tid)
    d = ouvrir(t)
    t0 = time.time()
    try:
        res = d.essai()
        res['ok'] = True
    except (HorsSiteError, OSError) as e:
        res = {'ok': False, 'error': str(e)[:300]}
    finally:
        d.close()
    avant = json.loads(t['probe'] or '{}')
    if not res['ok']:
        # essai raté (panne, 503) : l'Object Lock relevé avant reste acquis ; seul un essai réussi qui lit
        # « Disabled » peut le retirer
        res['object_lock'] = bool(avant.get('object_lock'))
    elif t['kind'] == 's3' and avant.get('object_lock') and not res.get('object_lock'):
        db.alert('error', 'horssite', t['name'], 'Object Lock relevé inactif sur le seau : copies plus immuables')
    res.update(at=int(time.time()), ms=int((time.time() - t0) * 1000))
    db.x('UPDATE offsite_target SET probe=? WHERE id=?', (json.dumps(res), tid))
    db.audit(actor, '-', 'horssite.essai', t['name'], {'ok': res['ok']})
    return res


# ============================================================================================== catalogue
def _catalogues(tid: str) -> str:
    return os.path.join(config.VAR, 'horssite', tid)


def ecrire_catalogue(tid: str, cid: str, rels: list[str]) -> None:
    """Catalogue de la copie (liste des fichiers) gardé dans la base : il part avec la sauvegarde .kbak de
    l'application, une appliance restaurée retrouve ses copies hors site."""
    init()
    db.x('UPDATE offsite_copy SET catalogue=? WHERE id=?', (gzip.compress(json.dumps(rels).encode()), cid))


def lire_catalogue(tid: str, cid: str) -> list[str]:
    init()
    r = db.one('SELECT catalogue FROM offsite_copy WHERE id=? AND target_id=?', (cid, tid))
    if r and r['catalogue']:
        return json.loads(gzip.decompress(r['catalogue']))
    try:                       # catalogues des premières versions (fichier sous VAR)
        with gzip.open(os.path.join(_catalogues(tid), f'{cid}.json.gz'), 'rt') as f:
            return json.load(f)
    except FileNotFoundError:
        return []


def empreintes(chemin: str) -> tuple[str, str, int]:
    """(SHA-256 hexadécimal, MD5 base64 pour Content-MD5, taille) d'un fichier local."""
    h, m, n = hashlib.sha256(), hashlib.md5(), 0  # noqa: S324 - MD5 exigé par S3 (Content-MD5), pas de sécurité
    with open(chemin, 'rb') as f:
        while True:
            b = f.read(4 << 20)
            if not b:
                break
            h.update(b)
            m.update(b)
            n += len(b)
    return h.hexdigest(), base64.b64encode(m.digest()).decode(), n


def fichiers_du_point(repo: dict, point: dict) -> dict:
    """Liste du moteur (blocs, index, blobs, manifeste en dernier), contrôlée (aucun chemin hors du dépôt)."""
    from . import engine
    r = engine.run(repo, ['point', 'files', '--vm', point['vm_uuid'], '--point', point['id']])
    rels = list(r.get('chunks') or []) + list(r.get('objects') or [])
    if not rels or not rels[-1].endswith('/manifest.kpt'):
        raise HorsSiteError('liste des fichiers du point incomplète (manifeste absent)')
    for rel in rels:
        if not REL.fullmatch(rel):
            raise HorsSiteError(f'fichier inattendu dans la liste du moteur : {rel[:80]}')
    return {'chunks': list(r.get('chunks') or []), 'objects': list(r.get('objects') or [])}


def prefixe_depot(repo: dict) -> str:
    return re.sub(r'[^A-Za-z0-9._-]', '-', repo.get('repo_uuid') or repo['id'])


# ============================================================================================== copie
def copier_point(ctx, t: dict, dest, point: dict, niveau: str | None, keep_days: int, now: float | None = None,
                 lister=None) -> dict:
    """Copie un point vers la destination. lister : fonction (dépôt, point) → fichiers (tests)."""
    from . import engine, repos
    now = now or time.time()
    init()
    repo = repos.get(point['repository_id'])
    base = engine.repo_path(repo)
    pre = prefixe_depot(repo)
    f = (lister or fichiers_du_point)(repo, point)
    rels = ['kastel-repo.json'] + f['chunks'] + f['objects']
    keep_until = int(now + keep_days * 86400)
    verrou = keep_until + MARGE_S if verrou_demande(t) else None
    cid = (db.one('SELECT id FROM offsite_copy WHERE target_id=? AND point_id=?', (t['id'], point['id'])) or {}).get(
        'id') or db.new_id('c')
    db.x('INSERT INTO offsite_copy(id, target_id, point_id, vm_uuid, vm_name, repository_id, level, state, started, '
         'session_id) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(target_id, point_id) DO UPDATE SET state=excluded.state, '
         'started=excluded.started, session_id=excluded.session_id, error=NULL',
         (cid, t['id'], point['id'], point['vm_uuid'], point['vm_name'], point['repository_id'], niveau, 'en cours',
          int(now), getattr(ctx, 'id', None)))
    envoyes = octets = deja = 0
    lot: list[tuple[str, str, str, int, str]] = []

    def vider():
        nonlocal envoyes
        if not lot:
            return
        if isinstance(dest, Sftp):
            dest.put_lot([(r2, c) for r2, c, _s, _n, _m in lot])
            versions = [None] * len(lot)
        else:
            versions = [dest.put(r2, c, s, m, verrou) for r2, c, s, _n, m in lot]
        for (r2, _c, s, n, _m), v in zip(lot, versions):
            db.x('INSERT INTO offsite_object(target_id, rel, size, sha256, version, uploaded, lock_until) '
                 'VALUES(?,?,?,?,?,?,?) ON CONFLICT(target_id, rel) DO UPDATE SET size=excluded.size, '
                 'sha256=excluded.sha256, version=excluded.version, uploaded=excluded.uploaded, '
                 'lock_until=MAX(COALESCE(offsite_object.lock_until, 0), COALESCE(excluded.lock_until, 0)), '
                 'altered=0, previous=CASE WHEN offsite_object.version IS NOT NULL AND offsite_object.version IS NOT '
                 "excluded.version THEN json_insert(COALESCE(offsite_object.previous, '[]'), '$[#]', "
                 'offsite_object.version) ELSE offsite_object.previous END',
                 (t['id'], r2, n, s, v, int(time.time()), verrou))
            envoyes += n
        lot.clear()

    try:
        for i, rel in enumerate(rels):
            if ctx is not None:
                ctx.check()
                ctx.progress(i / max(1, len(rels)))
            cle = f'{pre}/{rel}'
            connu = db.one('SELECT * FROM offsite_object WHERE target_id=? AND rel=?', (t['id'], cle))
            local = os.path.join(base, rel)
            if connu and not connu['altered'] and (rel.startswith('chunks/') or rel == 'kastel-repo.json'):
                deja += 1
                octets += connu['size']
                if verrou and (connu['lock_until'] or 0) < verrou:
                    dest.prolonger(cle, connu['version'], verrou)
                    db.x('UPDATE offsite_object SET lock_until=? WHERE target_id=? AND rel=?', (verrou, t['id'], cle))
                continue
            if rel.endswith('/manifest.kpt'):
                vider()               # tous les blocs et index à destination avant le manifeste
            sha, md5, n = empreintes(local)
            octets += n
            lot.append((cle, local, sha, n, md5))
            if len(lot) >= (LOT_SFTP if isinstance(dest, Sftp) else 1):
                vider()
        vider()
    except Exception as e:
        db.x("UPDATE offsite_copy SET state='échec', error=? WHERE id=?", (str(e)[:500], cid))
        raise
    ecrire_catalogue(t['id'], cid, [f'{pre}/{r}' for r in rels])
    db.x("UPDATE offsite_copy SET state='copiée', copied_at=?, keep_until=?, lock_until=?, files=?, bytes=?, "
         "sent_bytes=?, error=NULL WHERE id=?", (int(time.time()), keep_until, verrou, len(rels), octets, envoyes, cid))
    return {'copy': cid, 'files': len(rels), 'already': deja, 'bytes': octets, 'sent': envoyes,
            'lock_until': verrou}


def dues(now: float | None = None) -> dict[str, list[dict]]:
    """Points à copier par destination : pour chaque VM d'un niveau qui prévoit une copie hors site (fréquence en
    jours, destination choisie), le dernier point si la dernière copie réussie est plus vieille que la fréquence.
    Hors fenêtre d'interdiction du niveau."""
    from . import reprise
    now = now or time.time()
    init()
    nivs = reprise.niveaux()
    out: dict[str, list[dict]] = {}
    fenetres = reprise.interdictions()
    for vm in db.q('SELECT v.uuid, v.name, s.recovery, s.repository_id FROM vm v JOIN sla s ON s.id=v.sla_id'):
        rc = json.loads(vm['recovery'] or '{}')
        niv = rc.get('level')
        if not niv:
            continue
        v = nivs[niv]
        tid = v.get('offsite_target_id')
        if not tid or not v['offsite_every_days']:
            continue
        if reprise.en_interdiction(niv, now, fenetres):
            continue
        der = db.one("SELECT MAX(copied_at) t FROM offsite_copy WHERE target_id=? AND vm_uuid=? AND state='copiée'",
                     (tid, vm['uuid']))['t']
        refaire = db.one("SELECT 1 FROM offsite_copy WHERE target_id=? AND vm_uuid=? AND state='à refaire'",
                         (tid, vm['uuid']))
        if der and now - der < v['offsite_every_days'] * 86400 - 600 and not refaire:
            continue
        p = db.one('SELECT * FROM point WHERE vm_uuid=? AND repository_id=? AND forgotten IS NULL '
                   'ORDER BY created DESC LIMIT 1', (vm['uuid'], vm['repository_id']))
        if not p or db.one("SELECT 1 FROM offsite_copy WHERE target_id=? AND point_id=? AND state='copiée'",
                           (tid, p['id'])):
            continue
        out.setdefault(tid, []).append({'point_id': p['id'], 'level': niv, 'keep_days': v['offsite_keep_days']})
    return out


@jobs.register('horssite')
def run_copie(ctx) -> dict:
    t = cible(ctx.params['target_id'])
    dest = ouvrir(t)
    res = []
    try:
        for e in ctx.params['points']:
            p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (e['point_id'],))
            if not p:
                ctx.log(f'point {e["point_id"]} retiré entre-temps : ignoré')
                continue
            r = copier_point(ctx, t, dest, p, e.get('level'), int(e.get('keep_days') or 30))
            ctx.log(f'{p["vm_name"]} : {r["files"]} fichiers, {r["sent"] / 2 ** 20:.0f} Mio envoyés '
                    f'({r["already"]} déjà présents)' + (f', verrouillés jusqu\'au {_iso(r["lock_until"])}'
                                                         if r['lock_until'] else ''))
            res.append({'vm': p['vm_name'], **r})
        el = elaguer(t, dest)
        if el['objects']:
            ctx.log(f'élagage : {el["copies"]} copies échues, {el["objects"]} fichiers retirés')
    finally:
        dest.close()
    db.audit(ctx.session['actor'], '-', 'horssite.copie', t['name'], {'points': len(res)})
    return {'copies': res}


def lancer(tid: str, points: list[dict], actor: str) -> str:
    t = cible(tid)
    if jobs.active_for(f'horssite:{tid}'):
        raise HorsSiteError('copie déjà en cours vers cette destination')
    return jobs.submit('horssite', f'horssite:{tid}', t['name'], actor, {'target_id': tid, 'points': points})


def copier_maintenant(tid: str, uuids: list[str] | None, actor: str) -> str:
    """Copie à la demande : dernier point de chaque VM désignée (toutes les VM dont le niveau désigne cette
    destination si la liste est vide)."""
    from . import reprise
    init()
    t = cible(tid)
    nivs = reprise.niveaux()
    pts = []
    for vm in db.q('SELECT v.uuid, s.recovery, s.repository_id FROM vm v JOIN sla s ON s.id=v.sla_id'):
        niv = json.loads(vm['recovery'] or '{}').get('level')
        if uuids is not None and vm['uuid'] not in uuids:
            continue
        if uuids is None and (not niv or nivs[niv].get('offsite_target_id') != tid):
            continue
        p = db.one('SELECT id FROM point WHERE vm_uuid=? AND repository_id=? AND forgotten IS NULL '
                   'ORDER BY created DESC LIMIT 1', (vm['uuid'], vm['repository_id']))
        if p:
            pts.append({'point_id': p['id'], 'level': niv,
                        'keep_days': nivs[niv]['offsite_keep_days'] if niv else 30})
    if not pts:
        raise HorsSiteError('aucun point à copier')
    db.audit(actor, '-', 'horssite.copie.demande', t['name'], {'points': len(pts)})
    return lancer(tid, pts, actor)


# ============================================================================================== élagage
def elaguer(t: dict, dest, now: float | None = None) -> dict:
    """Copies échues (date de conservation passée) retirées ; fichiers qui ne servent plus à aucune copie gardée
    supprimés de la destination, jamais avant la fin de leur verrou."""
    now = now or time.time()
    init()
    echues = db.q("SELECT id FROM offsite_copy WHERE target_id=? AND state='copiée' AND keep_until<?", (t['id'], now))
    for c in echues:
        db.x("UPDATE offsite_copy SET state='élaguée' WHERE id=?", (c['id'],))
    gardees = db.q("SELECT id FROM offsite_copy WHERE target_id=? AND state IN ('copiée','en cours','à refaire')",
                   (t['id'],))
    if db.one("SELECT 1 FROM offsite_copy WHERE target_id=? AND state='en cours'", (t['id'],)) and not gardees:
        return {'copies': len(echues), 'objects': 0}
    utiles: set[str] = set()
    for c in gardees:
        utiles.update(lire_catalogue(t['id'], c['id']))
    n = 0
    for o in db.q('SELECT rel, version, lock_until FROM offsite_object WHERE target_id=?', (t['id'],)):
        if o['rel'] in utiles or o['rel'].endswith('/kastel-repo.json') and utiles:
            continue
        if o['lock_until'] and o['lock_until'] > now:
            continue
        try:
            dest.supprimer(o['rel'], o['version'])
        except HorsSiteError as e:
            db.alert('warning', 'horssite', t['name'], f'élagage : {o["rel"][:80]} non supprimé ({e})')
            continue
        db.x('DELETE FROM offsite_object WHERE target_id=? AND rel=?', (t['id'], o['rel']))
        n += 1
    for c in echues:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(_catalogues(t['id']), f'{c["id"]}.json.gz'))
    return {'copies': len(echues), 'objects': n}


# ============================================================================================== vérification
def echantillon(rels: list[str], pourcent: int, complet: bool, rnd: random.Random | None = None) -> list[str]:
    """Tous les fichiers autres que les blocs (index, blobs, manifeste, description du dépôt) et une part des blocs
    (au moins 50) ; tout si complet. Fonction pure (graine fournie par les tests)."""
    if complet:
        return list(rels)
    autres = [r for r in rels if '/chunks/' not in r]
    blocs = [r for r in rels if '/chunks/' in r]
    n = min(len(blocs), max(ECHANTILLON[1], -(-len(blocs) * pourcent // 100)))
    return autres + (rnd or random.SystemRandom()).sample(blocs, n)


def verifier_copie(ctx, t: dict, dest, cid: str, complet: bool = False) -> dict:
    c = db.one('SELECT * FROM offsite_copy WHERE id=?', (cid,))
    p = json.loads(t['params'])
    rels = lire_catalogue(t['id'], cid)
    if not rels:
        raise HorsSiteError('catalogue de la copie absent')
    choix = echantillon(rels, p.get('sample_percent', 5), complet)
    ko = []
    os.makedirs(config.TRAVAIL, exist_ok=True)
    for i, rel in enumerate(choix):
        if ctx is not None:
            ctx.check()
            ctx.progress(i / max(1, len(choix)))
        o = db.one('SELECT * FROM offsite_object WHERE target_id=? AND rel=?', (t['id'], rel))
        if not o:
            ko.append({'rel': rel, 'error': 'absent du catalogue'})
            continue
        fd, tmp = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.verif-')
        os.close(fd)
        try:
            dest.get(rel, tmp, o['version'], limite=o['size'])
            sha, _m, n = empreintes(tmp)
            if sha != o['sha256'] or n != o['size']:
                ko.append({'rel': rel, 'error': 'empreinte différente'})
        except (HorsSiteError, OSError) as e:
            ko.append({'rel': rel, 'error': str(e)[:200]})
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    ok = not ko
    for e in ko:
        # fichier altéré ou perdu : marqué, renvoyé à la prochaine copie (S3 versionné : une nouvelle version) ; la
        # ligne et l'identifiant de l'ancienne version sont gardés (colonne previous au renvoi), jamais effacés
        db.x('UPDATE offsite_object SET altered=1 WHERE target_id=? AND rel=?', (t['id'], e['rel']))
    detail = {'checked': len(choix), 'total': len(rels), 'full': complet, 'errors': ko[:50]}
    db.x('UPDATE offsite_copy SET verified_at=?, verify_ok=?, verify_detail=?' + ('' if ok else ", state='à refaire'") +
         ' WHERE id=?', (int(time.time()), int(ok), json.dumps(detail), cid))
    if not ok:
        db.alert('error', 'horssite', c['vm_name'], f'copie hors site {t["name"]} : {len(ko)} fichier(s) altéré(s) ou '
                 'absent(s) ; renvoi à la prochaine copie')
    return {'copy': cid, 'ok': ok, **detail}


@jobs.register('horssite-verif')
def run_verif(ctx) -> dict:
    t = cible(ctx.params['target_id'])
    dest = ouvrir(t)
    res = []
    try:
        ids = ctx.params.get('copies') or [c['id'] for c in db.q(
            "SELECT id FROM offsite_copy WHERE target_id=? AND state='copiée' AND copied_at=(SELECT MAX(copied_at) "
            "FROM offsite_copy c2 WHERE c2.target_id=offsite_copy.target_id AND c2.vm_uuid=offsite_copy.vm_uuid "
            "AND c2.state='copiée')", (t['id'],))]
        for cid in ids:
            r = verifier_copie(ctx, t, dest, cid, bool(ctx.params.get('full')))
            ctx.log(f'copie {cid} : {r["checked"]}/{r["total"]} fichiers relus, ' + ('conforme' if r['ok'] else
                                                                                        f'{len(r["errors"])} écart(s)'))
            res.append(r)
    finally:
        dest.close()
    db.audit(ctx.session['actor'], '-', 'horssite.verification', t['name'],
             {'copies': len(res), 'ok': all(r['ok'] for r in res)})
    return {'verifications': res}


def lancer_verif(tid: str, actor: str, full: bool = False, copies: list[str] | None = None) -> str:
    t = cible(tid)
    if jobs.active_for(f'horssite:{tid}'):
        raise HorsSiteError('copie ou vérification déjà en cours vers cette destination')
    return jobs.submit('horssite-verif', f'horssite:{tid}', t['name'], actor,
                       {'target_id': tid, 'full': bool(full), 'copies': copies or []})


# ============================================================================================== rapatriement
@jobs.register('horssite-rapatrier')
def run_rapatrier(ctx) -> dict:
    """Ramène une copie dans un dépôt local de même identité (le dépôt d'origine réparé, ou un dépôt rattaché qui en
    est le miroir) : fichiers absents téléchargés et contrôlés (empreinte), manifeste en dernier ; le point est
    ensuite restaurable comme tout point du dépôt."""
    from . import engine, repos
    c = db.one('SELECT * FROM offsite_copy WHERE id=?', (ctx.params['copy_id'],))
    t = cible(c['target_id'])
    repo = repos.get(ctx.params['repository_id'])
    src = db.one('SELECT * FROM repository WHERE id=?', (c['repository_id'],)) or {}
    if (repo.get('repo_uuid') or repo['id']) != (src.get('repo_uuid') or src.get('id')):
        raise HorsSiteError('dépôt local d\'une autre identité : rattacher le miroir du dépôt d\'origine')
    repos.mount(repo)
    base = engine.repo_path(repo)
    rels = lire_catalogue(t['id'], c['id'])
    if not rels or not any(r.endswith('/manifest.kpt') for r in rels):
        raise HorsSiteError('catalogue de la copie absent ou incomplet : rapatriement impossible')
    pre = prefixe_depot(src or repo) + '/'
    dest = ouvrir(t)
    n = octets = 0
    try:
        for i, cle in enumerate(rels):
            ctx.check()
            ctx.progress(i / max(1, len(rels)))
            rel = cle[len(pre):] if cle.startswith(pre) else None
            if not rel or not REL.fullmatch(rel):
                raise HorsSiteError(f'catalogue : chemin inattendu {cle[:80]}')
            local = os.path.join(base, rel)
            if os.path.exists(local):
                continue
            o = db.one('SELECT * FROM offsite_object WHERE target_id=? AND rel=?', (t['id'], cle))
            if not o:
                raise HorsSiteError(f'{rel} : absent du catalogue')
            os.makedirs(os.path.dirname(local), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(local), prefix='.tmp-')
            os.close(fd)
            try:
                dest.get(cle, tmp, o['version'], limite=o['size'])
                sha, _m, size = empreintes(tmp)
                if sha != o['sha256']:
                    raise HorsSiteError(f'{rel} : empreinte différente, rapatriement arrêté')
                os.replace(tmp, local)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)
            n += 1
            octets += size
    finally:
        dest.close()
    db.x('UPDATE point SET repository_id=? WHERE id=? AND repository_id=?', (repo['id'], c['point_id'],
                                                                             c['repository_id']))
    db.audit(ctx.session['actor'], '-', 'horssite.rapatriement', c['vm_name'],
             {'copie': c['id'], 'depot': repo['name'], 'fichiers': n})
    return {'files': n, 'bytes': octets, 'repository': repo['name']}


def rapatrier(cid: str, repository_id: str, actor: str) -> str:
    init()
    c = db.one('SELECT * FROM offsite_copy WHERE id=?', (cid,))
    if not c or c['state'] not in ('copiée', 'à refaire'):
        raise HorsSiteError('copie inconnue ou incomplète')
    if jobs.active_for(f'horssite:{c["target_id"]}'):
        raise HorsSiteError('copie ou vérification en cours vers cette destination')
    return jobs.submit('horssite-rapatrier', f'horssite:{c["target_id"]}', c['vm_name'], actor,
                       {'copy_id': cid, 'repository_id': repository_id})


# ============================================================================================== état et planificateur
def copies_vm(uuid: str) -> list[dict]:
    init()
    return db.q('SELECT c.*, t.name AS target_name, t.kind AS target_kind FROM offsite_copy c JOIN offsite_target t '
                'ON t.id=c.target_id WHERE c.vm_uuid=? ORDER BY c.started DESC LIMIT 50', (uuid,))


def derniere_copie(uuid: str, tid: str | None) -> dict | None:
    if not tid:
        return None
    init()
    return db.one("SELECT * FROM offsite_copy WHERE vm_uuid=? AND target_id=? AND state='copiée' "
                  'ORDER BY copied_at DESC LIMIT 1', (uuid, tid))


_dernier = {'t': 0.0}
TOUR_S = 600


def tick(now: float | None = None) -> list[str]:
    """Toutes les 10 min : copies dues (une session par destination), vérifications dues."""
    now = now or time.time()
    if now - _dernier['t'] < TOUR_S:
        return []
    _dernier['t'] = now
    init()
    out = []
    for tid, pts in dues(now).items():
        if not jobs.active_for(f'horssite:{tid}'):
            out.append(lancer(tid, pts, 'planificateur'))
    for t in db.q('SELECT * FROM offsite_target'):
        j = json.loads(t['params']).get('verify_every_days', 7)
        if not j or jobs.active_for(f'horssite:{t["id"]}'):
            continue
        der = db.one("SELECT MAX(verified_at) v FROM offsite_copy WHERE target_id=? AND state IN ('copiée','à refaire')",
                     (t['id'],))['v']
        if db.one("SELECT 1 FROM offsite_copy WHERE target_id=? AND state='copiée'", (t['id'],)) and \
                now - (der or 0) >= j * 86400 - 600:
            out.append(lancer_verif(t['id'], 'planificateur'))
    return out


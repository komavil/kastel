# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal AD continu : chaque modification de l'annuaire relevée par le contrôle DirSync, gardée avec sa valeur
précédente, points horaires chaînés, retour d'un objet, d'attributs, d'une OU, d'une GPO ou d'un enregistrement DNS à
une heure précise par une écriture LDAP ordinaire.

Forme retenue (docs/idees-kastel-ad-2026-12-26.md §7) : pas de DC sur l'appliance. Un DC détiendrait tous les secrets
du domaine, et la réplication AD garde la valeur au plus grand numéro de version : un état ancien répliqué n'écrase
rien. kastel lit donc les changements comme un client de synchronisation et réécrit l'ancienne valeur comme une
nouvelle modification, répliquée normalement (aucun retour arrière USN possible).

Sources (Microsoft) :
- [MS-ADTS] 3.1.1.3.4.1.3 LDAP_SERVER_DIRSYNC_OID (1.2.840.113556.1.4.841) : base = racine d'une partition (NC),
  sous-arbre, cookie opaque, drapeaux LDAP_DIRSYNC_INCREMENTAL_VALUES (0x80000000 : seules les valeurs ajoutées ou
  retirées d'un attribut lié), réponse MoreResults + cookie ;
- « Polling for Changes Using the DirSync Control » : droit « Replicating Directory Changes »
  (DS-Replication-Get-Changes) sur la racine de la partition ; les tombstones sont rendus ; un attribut modifié
  plusieurs fois entre deux lectures n'apparaît qu'avec sa valeur finale ; cookie gardé avec les données, avec le nom
  du DC ; cookie refusé par un autre DC → synchronisation complète ; contrôles LDAP_SERVER_EXTENDED_DN_OID et
  LDAP_SERVER_SHOW_DELETED_OID à joindre ;
- « Restoring Deleted Objects » : réanimation en une seule modification LDAP avec LDAP_SERVER_SHOW_DELETED_OID
  (isDeleted retiré, distinguishedName remplacé), droit « Reanimate Tombstones », compte utilisateur désactivé après
  réanimation d'un tombstone.

Le compte du journal n'a que « Replicating Directory Changes » (pas « … All ») : les attributs secrets (mots de passe,
clés) ne sont jamais lus. Les écritures de restauration se font avec un compte saisi à la restauration, gardé en
mémoire le temps de la session et jamais enregistré.

Résolution : la fréquence de lecture (5 min par défaut, 1 min au plus court). L'heure exacte de la dernière
modification de chaque attribut est relue dans msDS-ReplAttributeMetaData (ftimeLastOriginatingChange) quand le
compte peut la lire.

Valeurs gardées chiffrées (AES-256-GCM, clé locale de l'appliance) ; points horaires chaînés par SHA-256 sur les
lignes chiffrées (une ligne modifiée ou retirée après coup se voit). Essais faits contre un serveur LDAP de test
local seulement (tests/ldap_essai.py) ; aucun essai sur un vrai AD (docs/compatibilite-testee.md)."""
from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import json
import logging
import re
import secrets
import ssl
import threading
import time
import uuid
from xml.etree import ElementTree

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config, db, jobs

SERVEUR = re.compile(r'^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$')
DNS = re.compile(r'^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}'
                 r'[A-Za-z0-9])?)+$')
DN = re.compile(r'^(?=.{3,500}$)[A-Za-z][A-Za-z0-9-]*=[^\x00-\x1f]+$')
COMPTE = re.compile(r'^[^\x00-\x1f"]{1,500}$')
EXT_DN = re.compile(r'^<GUID=([0-9a-fA-F-]{32,36})>(?:;<SID=([^>]{1,200})>)?;(.*)$', re.DOTALL)
GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
RANGE = re.compile(r'^(.+);range=([01])-\2$', re.IGNORECASE)
DIRSYNC_OID = '1.2.840.113556.1.4.841'
SHOW_DELETED_OID = '1.2.840.113556.1.4.417'
SD_FLAGS_OID = '1.2.840.113556.1.4.801'
MAX_OBJETS_META = 300          # objets dont l'heure exacte est relue par tour (msDS-ReplAttributeMetaData)
MAX_TOUR = 200000              # entrées lues au plus par tour (une synchronisation complète continue au tour suivant)
DEFAUT = {'enabled': True, 'servers': [], 'starttls': False, 'verify_tls': True, 'ca_pem': '', 'bind_user': '',
          'partitions': [], 'poll_minutes': 5, 'retention_days': 180, 'metadata': True, 'sensitive_groups': [],
          'security_stream': True}
BORNES = {'poll_minutes': (1, 60), 'retention_days': (7, 3650)}

# attributs jamais réécrits (système, construits, liens arrière, secrets, métadonnées de réplication)
NON_RESTAURABLES = {a.lower() for a in (
    'objectGUID', 'objectSid', 'sIDHistory', 'whenCreated', 'whenChanged', 'uSNCreated', 'uSNChanged',
    'uSNDSALastObjRemoved', 'instanceType', 'distinguishedName', 'name', 'cn', 'ou', 'dc', 'objectCategory',
    'objectClass', 'isDeleted', 'isRecycled', 'lastKnownParent', 'msDS-LastKnownRDN', 'replPropertyMetaData',
    'replUpToDateVector', 'repsFrom', 'repsTo', 'dSCorePropagationData', 'memberOf', 'lastLogon',
    'lastLogonTimestamp', 'lastLogoff', 'logonCount', 'badPwdCount', 'badPasswordTime', 'pwdLastSet', 'lockoutTime',
    'sAMAccountType', 'systemFlags', 'isCriticalSystemObject', 'unicodePwd', 'dBCSPwd', 'ntPwdHistory',
    'lmPwdHistory', 'supplementalCredentials', 'msDS-KeyVersionNumber', 'msDS-User-Account-Control-Computed',
    'tokenGroups', 'msDS-PrincipalName', 'canonicalName', 'createTimeStamp', 'modifyTimeStamp',
    'subSchemaSubEntry', 'structuralObjectClass', 'parentGUID', 'msDS-NCType', 'msDS-ReplAttributeMetaData',
    'msDS-ReplValueMetaData', 'msDS-RevealedUsers', 'objectVersion', 'msDS-ManagedPassword', 'msDS-LastSuccessfulInteractiveLogonTime',
    'msDS-LastFailedInteractiveLogonTime', 'msDS-FailedInteractiveLogonCount', 'msDS-parentdistname'
)}
# écrits seulement si l'opérateur les demande nommément (effet de sécurité direct)
SUR_DEMANDE = {'ntsecuritydescriptor', 'useraccountcontrol', 'primarygroupid',
               # persistance connue (shadow credentials, délégation, SPN, mappage de certificat, script de connexion)
               'msds-keycredentiallink', 'msds-allowedtoactonbehalfofotheridentity', 'msds-allowedtodelegateto',
               'serviceprincipalname', 'altsecurityidentities', 'admincount', 'scriptpath', 'gpcfilesyspath',
               'dsheuristics', 'msds-supportedencryptiontypes'}
# attributs confidentiels ou secrets : jamais gardés, jamais affichés, jamais réécrits (en plus des attributs du schéma
# marqués confidentiels, searchFlags 0x80, relus à chaque jour). Avec « Replicating Directory Changes » seul, DirSync
# ignore les ACL et rend les attributs confidentiels hors ensemble filtré des RODC.
CONFIDENTIELS = {'ms-mcs-admpwd', 'unixuserpassword', 'userpassword', 'mstpm-ownerinformation',
                 'mstpm-tpminformationforcomputer', 'msds-managedpassword', 'mspki-credentialroamingtokens',
                 'mspki-accountcredentials', 'mspki-dpapimasterkeys', 'mspki-roamingtimestamp', 'unicodepwd',
                 'dbcspwd', 'ntpwdhistory', 'lmpwdhistory', 'supplementalcredentials', 'currentvalue', 'priorvalue',
                 'initialauthincoming', 'initialauthoutgoing', 'trustauthincoming', 'trustauthoutgoing',
                 'msds-executescriptpassword'}
PREFIXES_CONFIDENTIELS = ('mslaps-', 'msfve-', 'ms-mcs-admpwd')
SEUIL_DELTA = 200              # attribut lié de plus de 200 valeurs : seules les valeurs ajoutées / retirées sont gardées
PLEIN_TOUS = 50                # … avec une ligne complète toutes les 50 lignes (reconstruction, rétention)
LIES = {'member', 'msds-allowedtodelegateto', 'managedby'}            # traités valeur par valeur
# groupes à privilèges (RID du domaine, SID intégrés), « Protected Accounts and Groups in AD DS »
RID_PRIVILEGIES = {'512': 'Domain Admins', '518': 'Schema Admins', '519': 'Enterprise Admins',
                   '520': 'Group Policy Creator Owners', '526': 'Key Admins', '527': 'Enterprise Key Admins'}
SID_INTEGRES = {'S-1-5-32-544': 'Administrators', 'S-1-5-32-548': 'Account Operators',
                'S-1-5-32-549': 'Server Operators', 'S-1-5-32-550': 'Print Operators',
                'S-1-5-32-551': 'Backup Operators'}
UAC_SENSIBLES = {0x80000: 'délégation sans contrainte (TRUSTED_FOR_DELEGATION)',
                 0x1000000: 'délégation avec transition de protocole (TRUSTED_TO_AUTH_FOR_DELEGATION)',
                 0x400000: 'pré-authentification Kerberos désactivée (DONT_REQ_PREAUTH)',
                 0x20: 'mot de passe non requis (PASSWD_NOTREQD)',
                 0x2000: 'compte de contrôleur de domaine (SERVER_TRUST_ACCOUNT)',
                 0x4000000: 'compte de RODC (PARTIAL_SECRETS_ACCOUNT)',
                 0x10000: 'mot de passe sans expiration (DONT_EXPIRE_PASSWORD)'}

SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_forest(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, config TEXT NOT NULL, created INTEGER NOT NULL,
  updated INTEGER NOT NULL, baseline INTEGER, last_sync INTEGER, last_ok INTEGER, last_error TEXT, dc_host TEXT,
  changes INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS ad_cursor(
  forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE, partition TEXT NOT NULL, stream TEXT NOT NULL,
  cookie BLOB, dc_host TEXT, updated INTEGER, complete INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(forest_id, partition, stream));
CREATE TABLE IF NOT EXISTS ad_object(
  forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE, guid TEXT NOT NULL, partition TEXT,
  dn TEXT, sid TEXT, classes TEXT, deleted INTEGER NOT NULL DEFAULT 0, deleted_at INTEGER, first_seen INTEGER,
  last_change INTEGER, PRIMARY KEY(forest_id, guid));
CREATE INDEX IF NOT EXISTS ad_object_dn ON ad_object(forest_id, dn);
CREATE TABLE IF NOT EXISTS ad_state(
  forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE, guid TEXT NOT NULL, attr TEXT NOT NULL,
  blob BLOB NOT NULL, PRIMARY KEY(forest_id, guid, attr));
CREATE TABLE IF NOT EXISTS ad_change(
  id INTEGER PRIMARY KEY AUTOINCREMENT, forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE,
  guid TEXT NOT NULL, attr TEXT NOT NULL, at INTEGER NOT NULL, seen INTEGER NOT NULL, orig_dsa TEXT,
  initial INTEGER NOT NULL DEFAULT 0, full INTEGER NOT NULL DEFAULT 1, blob BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS ad_change_obj ON ad_change(forest_id, guid, attr, at);
CREATE INDEX IF NOT EXISTS ad_change_at ON ad_change(forest_id, at);
CREATE TABLE IF NOT EXISTS ad_mark(
  forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE, at INTEGER NOT NULL, first_id INTEGER NOT NULL,
  last_id INTEGER NOT NULL, n INTEGER NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(forest_id, at));
CREATE TABLE IF NOT EXISTS ad_sensitive(
  id INTEGER PRIMARY KEY AUTOINCREMENT, forest_id TEXT NOT NULL REFERENCES ad_forest(id) ON DELETE CASCADE,
  at INTEGER NOT NULL, guid TEXT NOT NULL, dn TEXT, rule TEXT NOT NULL, level TEXT NOT NULL, detail TEXT NOT NULL,
  orig_dsa TEXT, who TEXT, acked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ad_sensitive_at ON ad_sensitive(forest_id, at);
"""

_init = {'fait': None}
_verrou = threading.Lock()
_en_cours: set[str] = set()
log = logging.getLogger('kastel.ad')
_IDENTIFIANTS: dict[str, tuple[str, str, float]] = {}   # session de restauration → (compte, mot de passe, heure)
VIE_IDENTIFIANTS = 15 * 60                                 # au-delà, oubliés (session annulée ou jamais lancée)


def garder_identifiants(d: dict, sid: str, user: str, password: str) -> None:
    """Compte saisi pour une session : en mémoire seulement, oublié après VIE_IDENTIFIANTS."""
    oublier_identifiants(d)
    d[sid] = (user, password, time.time())


def oublier_identifiants(d: dict, now: float | None = None) -> None:
    now = now or time.time()
    for k in [k for k, v in d.items() if now - v[2] > VIE_IDENTIFIANTS]:
        d.pop(k, None)


def reprendre_identifiants(d: dict, sid: str) -> tuple[str, str] | None:
    """Compte de la session, retiré de la mémoire (attente courte : la session peut démarrer juste avant qu'il soit
    posé)."""
    for _ in range(6):
        v = d.pop(sid, None)
        if v:
            return (v[0], v[1]) if time.time() - v[2] <= VIE_IDENTIFIANTS else None
        time.sleep(0.5)
    return None


class JournalError(RuntimeError):
    pass


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


# ============================================================================================== chiffrement
def _chiffrer(aad: str, obj) -> bytes:
    n = secrets.token_bytes(12)
    return n + AESGCM(db._key()).encrypt(n, json.dumps(obj, separators=(',', ':')).encode(), aad.encode())


def _dechiffrer(aad: str, b) -> object:
    b = bytes(b)
    return json.loads(AESGCM(db._key()).decrypt(b[:12], b[12:], aad.encode()))


def _aad(fid: str, guid: str, attr: str) -> str:
    """Données associées d'une valeur de l'état courant (ad_state)."""
    return f's|{fid}|{guid}|{attr.lower()}'


def _aad_c(fid: str, guid: str, attr: str, at: int, seen: int) -> str:
    """Données associées d'une ligne du journal (ad_change) : table, objet, attribut, heures ; une ligne ne peut pas
    être recopiée dans l'état courant ni sur une autre heure sans échec du déchiffrement."""
    return f'c|{fid}|{guid}|{attr.lower()}|{int(at)}|{int(seen)}'


def b64(v: bytes) -> str:
    return base64.b64encode(v).decode()


def unb64(v: str) -> bytes:
    return base64.b64decode(v.encode())


# ============================================================================================== configuration
def valider(d: dict, ancien: dict | None = None) -> dict:
    c = {**DEFAUT, **(ancien or {})}
    if 'servers' in d and d['servers'] is not None:
        sv = []
        for u in d['servers'] or []:
            u = str(u).strip().rstrip('/')
            if not SERVEUR.fullmatch(u):
                raise JournalError(f'serveur invalide : {u[:80]} (ldaps://dc01.exemple.lan:636)')
            sv.append(u)
        if not 1 <= len(sv) <= 10:
            raise JournalError('de 1 à 10 contrôleurs de domaine')
        c['servers'] = sv
    for k in ('starttls', 'verify_tls', 'metadata', 'enabled', 'security_stream'):
        if k in d and d[k] is not None:
            c[k] = bool(d[k])
    if any(u.startswith('ldap://') for u in c['servers']) and not c['starttls']:
        raise JournalError('LDAP sans chiffrement refusé : ldaps:// ou StartTLS')
    if not c['verify_tls']:
        # liaison simple : sans vérification du certificat, le mot de passe part à qui se fait passer pour le DC
        raise JournalError('vérification du certificat obligatoire : fournir le certificat de l\'autorité (PEM)')
    if 'ca_pem' in d and d['ca_pem'] is not None:
        v = str(d['ca_pem']).strip()
        if v and ('-----BEGIN CERTIFICATE-----' not in v or len(v) > 20000):
            raise JournalError('certificat de l\'autorité : PEM attendu (20 000 caractères au plus)')
        c['ca_pem'] = v
    if 'bind_user' in d and d['bind_user'] is not None:
        v = str(d['bind_user']).strip()
        if not COMPTE.fullmatch(v):
            raise JournalError('compte du journal : UPN ou DN (500 caractères)')
        c['bind_user'] = v
    if 'partitions' in d and d['partitions'] is not None:
        ps = [str(p).strip() for p in d['partitions'] or [] if str(p).strip()]
        if len(ps) > 20 or any(not DN.fullmatch(p) for p in ps):
            raise JournalError('partitions : DN de racine de partition (20 au plus), vide = découverte automatique')
        c['partitions'] = ps
    if 'sensitive_groups' in d and d['sensitive_groups'] is not None:
        gs = [str(p).strip() for p in d['sensitive_groups'] or [] if str(p).strip()]
        if len(gs) > 50 or any(not DN.fullmatch(g) for g in gs):
            raise JournalError('groupes sensibles : DN (50 au plus)')
        c['sensitive_groups'] = gs
    for k, (lo, hi) in BORNES.items():
        if k in d and d[k] is not None:
            try:
                n = int(d[k])
            except (TypeError, ValueError):
                raise JournalError(f'{k} : entier attendu') from None
            if not lo <= n <= hi:
                raise JournalError(f'{k} : de {lo} à {hi}')
            c[k] = n
    return c


def secret_key(fid: str) -> str:
    return f'ad-journal-{fid}'


def lire(fid: str) -> dict:
    init()
    r = db.one('SELECT * FROM ad_forest WHERE id=?', (fid,))
    if not r:
        raise JournalError('forêt inconnue')
    return r


def public(r: dict) -> dict:
    c = json.loads(r['config'])
    return {**{k: r[k] for k in ('id', 'name', 'created', 'updated', 'baseline', 'last_sync', 'last_ok', 'last_error',
                                 'dc_host', 'changes')},
            'config': {k: v for k, v in c.items()}, 'password_set': bool(db.read_secret(secret_key(r['id']))),
            'running': r['id'] in _en_cours}


def lister() -> list[dict]:
    init()
    return [public(r) for r in db.q('SELECT * FROM ad_forest ORDER BY name')]


def creer(d: dict, actor: str) -> str:
    init()
    nom = str(d.get('name') or '').strip().lower().rstrip('.')
    if not DNS.fullmatch(nom):
        raise JournalError('nom de la forêt : nom DNS du domaine racine (exemple.lan)')
    if db.one('SELECT 1 FROM ad_forest WHERE name=?', (nom,)):
        raise JournalError('cette forêt est déjà déclarée')
    c = valider(d)
    if not c['servers'] or not c['bind_user']:
        raise JournalError('contrôleur de domaine et compte du journal obligatoires')
    pw = d.get('password')
    if not pw or len(str(pw)) > 500:
        raise JournalError('mot de passe du compte du journal obligatoire (500 caractères au plus)')
    fid = db.new_id('f')
    now = int(time.time())
    db.x('INSERT INTO ad_forest(id, name, config, created, updated) VALUES(?,?,?,?,?)',
         (fid, nom, json.dumps(c), now, now))
    db.write_secret(secret_key(fid), str(pw))
    db.audit(actor, '-', 'ad.foret.creer', nom, {'serveurs': len(c['servers'])})
    return fid


CONNEXION = ('servers', 'starttls', 'verify_tls', 'ca_pem', 'bind_user')


def modifier(fid: str, d: dict, actor: str) -> None:
    r = lire(fid)
    ancien = json.loads(r['config'])
    c = valider(d, ancien)
    change = [k for k in CONNEXION if c.get(k) != ancien.get(k)]
    if change and not d.get('password'):
        # le mot de passe enregistré n'est jamais envoyé à un serveur ou sous un compte qu'il n'a pas connu
        raise JournalError('serveurs, chiffrement ou compte modifiés : ressaisir le mot de passe du compte du journal')
    if d.get('password'):
        if len(str(d['password'])) > 500:
            raise JournalError('mot de passe : 500 caractères au plus')
        db.write_secret(secret_key(fid), str(d['password']))
    db.x('UPDATE ad_forest SET config=?, updated=? WHERE id=?', (json.dumps(c), int(time.time()), fid))
    db.audit(actor, '-', 'ad.foret.modifier', r['name'],
             {'champs': sorted(k for k in c if c.get(k) != ancien.get(k) and k != 'ca_pem'),
              'serveurs_avant': ancien.get('servers'), 'serveurs': c['servers'],
              'mot_de_passe': bool(d.get('password'))})


def supprimer(fid: str, confirm: str, actor: str) -> None:
    r = lire(fid)
    if confirm != r['name']:
        raise JournalError('confirmation : recopier le nom de la forêt')
    if fid in _en_cours:
        raise JournalError('lecture du journal en cours : réessayer dans une minute')
    for t in ('ad_sensitive', 'ad_mark', 'ad_change', 'ad_state', 'ad_object', 'ad_cursor'):
        db.x(f'DELETE FROM {t} WHERE forest_id=?', (fid,))
    db.x('DELETE FROM ad_forest WHERE id=?', (fid,))
    db.delete_secret(secret_key(fid))
    db.audit(actor, '-', 'ad.foret.supprimer', r['name'])


# ============================================================================================== connexion LDAP
def connexion(c: dict, user: str, pw: str, lecture_seule: bool = True):
    """Connexion LDAP chiffrée (LDAPS ou StartTLS) au premier DC qui répond."""
    from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, FIRST, Connection, Server, ServerPool, Tls
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=c['ca_pem'] or None) if c['verify_tls'] \
        else Tls(validate=ssl.CERT_NONE)
    pool = ServerPool([Server(u, use_ssl=u.startswith('ldaps://'), tls=tls, connect_timeout=10)
                       for u in c['servers']], FIRST, active=1, exhaust=60)
    try:
        return Connection(pool, user=user, password=pw, read_only=lecture_seule, receive_timeout=60,
                          auto_bind=AUTO_BIND_TLS_BEFORE_BIND if c['starttls'] else AUTO_BIND_NO_TLS,
                          raise_exceptions=False)
    except LDAPBindError:
        raise JournalError('compte refusé par l\'annuaire') from None
    except LDAPException as e:
        raise JournalError(f'annuaire injoignable : {e}') from None


def ouvrir(fid: str):
    r = lire(fid)
    c = json.loads(r['config'])
    pw = db.read_secret(secret_key(fid))
    if not pw:
        raise JournalError('mot de passe du compte du journal absent')
    return connexion(c, c['bind_user'], pw)


def racine(conn) -> dict:
    """rootDSE : partitions, nom du DC (dnsHostName), domaine, configuration, schéma."""
    conn.search('', '(objectClass=*)', 'BASE', attributes=['namingContexts', 'defaultNamingContext',
                                                           'configurationNamingContext', 'schemaNamingContext',
                                                           'rootDomainNamingContext', 'dnsHostName'])
    if not conn.response:
        raise JournalError('rootDSE illisible')
    a = conn.response[0].get('raw_attributes') or {}

    def un(k):
        v = a.get(k) or []
        return v[0].decode('utf-8', 'replace') if v else ''
    return {'naming_contexts': [v.decode('utf-8', 'replace') for v in a.get('namingContexts') or []],
            'default': un('defaultNamingContext'), 'configuration': un('configurationNamingContext'),
            'schema': un('schemaNamingContext'), 'root': un('rootDomainNamingContext'), 'dns_host': un('dnsHostName')}


def partitions(c: dict, rd: dict) -> list[str]:
    """Partitions suivies : celles de la configuration, sinon toutes celles du DC sauf le schéma (domaine, zones DNS
    intégrées DomainDnsZones / ForestDnsZones, configuration)."""
    if c.get('partitions'):
        return list(c['partitions'])
    return [p for p in rd['naming_contexts'] if p and p.lower() != (rd['schema'] or '').lower()]


def tester(fid: str) -> dict:
    t0 = time.time()
    conn = ouvrir(fid)
    try:
        if not conn.bound:
            raise JournalError('compte du journal refusé par l\'annuaire')
        rd = racine(conn)
    finally:
        conn.unbind()
    return {'ok': True, 'dc': rd['dns_host'], 'partitions': partitions(json.loads(lire(fid)['config']), rd),
            'ms': round((time.time() - t0) * 1000)}


# ============================================================================================== lecture DirSync
def lire_dn_etendu(dn: str) -> tuple[str | None, str | None, str]:
    """« <GUID=…>;<SID=…>;CN=… » → (guid, sid, dn) ; DN ordinaire → (None, None, dn)."""
    m = EXT_DN.match(dn or '')
    if not m:
        return None, None, dn or ''
    g = m.group(1).lower()
    if len(g) == 32:
        g = str(uuid.UUID(hex=g))
    return g, m.group(2), m.group(3)


def guid_brut(v: bytes) -> str | None:
    return str(uuid.UUID(bytes_le=v)) if isinstance(v, (bytes, bytearray)) and len(v) == 16 else None


def sid_texte(v: bytes) -> str | None:
    """objectSid binaire → S-1-5-21-…"""
    if not isinstance(v, (bytes, bytearray)) or len(v) < 8:
        return None
    rev, n = v[0], v[1]
    if len(v) < 8 + 4 * n:
        return None
    auto = int.from_bytes(v[2:8], 'big')
    subs = [int.from_bytes(v[8 + 4 * i:12 + 4 * i], 'little') for i in range(n)]
    return 'S-' + '-'.join([str(rev), str(auto)] + [str(s) for s in subs])


def ftime(v: str) -> int | None:
    """« 2026-12-28T10:15:03Z » → époque UTC."""
    try:
        return calendar.timegm(time.strptime(v.strip()[:19], '%Y-%m-%dT%H:%M:%S'))
    except (ValueError, AttributeError):
        return None


def lire_meta(valeurs: list[bytes]) -> dict[str, dict]:
    """msDS-ReplAttributeMetaData (XML DS_REPL_ATTR_META_DATA) → attribut → {time, dsa, version}."""
    out = {}
    for v in valeurs or []:
        try:
            x = ElementTree.fromstring(v.decode('utf-8', 'replace').replace('\x00', ''))
        except ElementTree.ParseError:
            continue
        d = {e.tag: (e.text or '') for e in x}
        nom = d.get('pszAttributeName', '').lower()
        if nom:
            out[nom] = {'time': ftime(d.get('ftimeLastOriginatingChange', '')),
                        'dsa': d.get('pszLastOriginatingDsaDN', '')[:300] or None,
                        'version': int(d['dwVersion']) if d.get('dwVersion', '').isdigit() else None}
    return out


def _cles_entree(raw: dict) -> dict[str, tuple[str, list[bytes]]]:
    """Attributs d'une entrée DirSync → nom normal → (mode, valeurs) : 'set' (valeurs finales), 'add' / 'del'
    (valeurs incrémentales « attr;range=1-1 » ajoutées, « attr;range=0-0 » retirées)."""
    out: dict[str, list] = {}
    for k, vals in (raw or {}).items():
        m = RANGE.match(k)
        if m:
            out.setdefault(m.group(1), []).append(('add' if m.group(2) == '1' else 'del', list(vals or [])))
        else:
            out.setdefault(k, []).append(('set', list(vals or [])))
    return out


def confidentiel(fid: str | None, attr: str) -> bool:
    """Attribut secret ou confidentiel (liste fixe, préfixes LAPS / BitLocker, attributs du schéma searchFlags 0x80
    relus par le journal)."""
    a = attr.lower()
    if a in CONFIDENTIELS or a.startswith(PREFIXES_CONFIDENTIELS):
        return True
    return bool(fid) and a in set(db.get_setting(f'ad-confidentiels:{fid}') or [])


def _lire_confidentiels(fid: str, conn, rd: dict, now: int) -> None:
    """Attributs marqués confidentiels dans le schéma (searchFlags bit 0x80), relus une fois par jour."""
    if now - (db.get_setting(f'ad-confidentiels-t:{fid}') or 0) < 86400 or not rd.get('schema'):
        return
    try:
        conn.search(rd['schema'], '(&(objectClass=attributeSchema)(searchFlags:1.2.840.113556.1.4.803:=128))',
                    'LEVEL', attributes=['lDAPDisplayName'], paged_size=1000)
        noms = sorted({str(v).lower() for e in conn.response or [] if e.get('type') == 'searchResEntry'
                       for v in (e.get('raw_attributes') or {}).get('lDAPDisplayName') or []
                       for v in [v.decode('utf-8', 'replace') if isinstance(v, bytes) else v]})
    except Exception:  # noqa: BLE001 - schéma illisible : liste fixe seulement
        return
    db.set_setting(f'ad-confidentiels:{fid}', noms[:5000])
    db.set_setting(f'ad-confidentiels-t:{fid}', now)


def _lire_durees(fid: str, conn, rd: dict, now: int) -> None:
    """Durées de vie des tombstones et des objets supprimés lues par LDAP (CN=Directory Service), une fois par
    jour : elles font foi devant la valeur déclarée par un DC (inventaire par les VMware Tools)."""
    if now - (db.get_setting(f'ad-durees-t:{fid}') or 0) < 86400 or not rd.get('configuration'):
        return
    try:
        conn.search(f'CN=Directory Service,CN=Windows NT,CN=Services,{rd["configuration"]}', '(objectClass=*)', 'BASE',
                    attributes=['tombstoneLifetime', 'msDS-DeletedObjectLifetime'])
        a = (conn.response or [{}])[0].get('raw_attributes') or {}
    except Exception:  # noqa: BLE001 - illisible : valeurs des DC, bornées
        return

    def ent(k):
        v = a.get(k) or []
        try:
            return int(v[0]) if v else None
        except (TypeError, ValueError):
            return None
    tsl = ent('tombstoneLifetime') or 60          # absent = 60 jours (valeur historique, doc Microsoft)
    dol = ent('msDS-DeletedObjectLifetime') or tsl
    db.set_setting(f'ad-durees:{lire(fid)["name"]}', {'tsl': tsl, 'dol': dol, 'at': now})
    db.set_setting(f'ad-durees-t:{fid}', now)


def durees_foret(foret: str) -> dict | None:
    """Durées lues par le journal pour cette forêt ({'tsl', 'dol'} en jours) ou None."""
    return db.get_setting(f'ad-durees:{foret}')


def decouper_dn(dn: str) -> tuple[str, str]:
    """DN → (RDN, parent), en respectant les virgules échappées (« CN=Doe\\, John,OU=… »)."""
    from ldap3.utils.dn import parse_dn
    try:
        parts = [f'{t}={v}' for t, v, _sep in parse_dn(dn, escape=False)]
    except Exception:  # noqa: BLE001 - DN illisible : refusé plus loin par l'annuaire
        rdn, _, sup = dn.partition(',')
        return rdn, sup
    return parts[0], ','.join(parts[1:])


def autoritaire_possible(foret: str, dn: str, supprime_le: int | None, now: float) -> dict:
    """Objet purgé : la restauration autoritaire n'a de sens qu'avec un point de DC utilisable pris avant la
    suppression et encore plus jeune que la durée de vie des tombstones (KB 216993) ; sinon l'objet est perdu."""
    from . import annuaire_dc
    annuaire_dc.init()
    du = durees_foret(foret) or {}
    tsl = du.get('tsl') or annuaire_dc.tsl_foret(foret)
    p = db.one('SELECT a.point_id, a.created, d.name FROM ad_point a JOIN ad_dc d ON d.vm_uuid=a.vm_uuid JOIN point p '
               'ON p.id=a.point_id WHERE a.usable=1 AND p.forgotten IS NULL AND d.rodc=0 AND (d.forest=? OR d.domain=?) '
               'AND a.created<? AND a.created>? ORDER BY a.created DESC LIMIT 1',
               (foret, foret, int(supprime_le or now), int(now - tsl * 86400)))
    if not p:
        return {'impossible': 'objet purgé de l\'annuaire et aucun point de DC utilisable pris avant la suppression '
                              'n\'est plus jeune que la durée de vie des tombstones : objet perdu, à recréer (nouveau '
                              'SID)', 'authoritative': None}
    return {'impossible': 'objet supprimé depuis plus longtemps que la durée de vie des objets supprimés : '
                          'restauration autoritaire (procédure guidée)',
            'authoritative': procedure_autoritaire(dn, False, foret, p)}


def _valeurs_etat(fid: str, guid: str, attr: str) -> list[str] | None:
    r = db.one('SELECT blob FROM ad_state WHERE forest_id=? AND guid=? AND attr=?', (fid, guid, attr.lower()))
    return _dechiffrer(_aad(fid, guid, attr), r['blob']) if r else None


def appliquer_entree(fid: str, partition: str, e: dict, vu: int, meta: dict[str, dict] | None, initial: bool,
                     borne: tuple[int, int]) -> list[dict]:
    """Une entrée DirSync → lignes du journal (ancienne et nouvelle valeur) et état courant. Renvoie les changements
    appliqués [{guid, attr, old, new, at}]."""
    guid, sid, dn = lire_dn_etendu(e.get('dn') or '')
    raw = e.get('raw_attributes') or {}
    guid = guid or guid_brut((raw.get('objectGUID') or [None])[0])
    if not guid:
        return []
    if not sid and raw.get('objectSid'):
        sid = sid_texte(raw['objectSid'][0])
    out = []
    lo, hi = borne
    obj = db.one('SELECT * FROM ad_object WHERE forest_id=? AND guid=?', (fid, guid))
    attrs = _cles_entree(raw)
    attrs.pop('objectGUID', None)
    nouveau_dn = dn if dn else None
    if nouveau_dn and (not obj or obj['dn'] != nouveau_dn):
        attrs['_dn'] = [('set', [nouveau_dn.encode()])]
    for attr, ops in attrs.items():
        a = attr.lower()
        if confidentiel(fid, a):
            continue                       # jamais gardé (ni chiffré) : secret ou attribut confidentiel
        old = _valeurs_etat(fid, guid, a)
        cur = list(old or [])
        for mode, vals in ops:
            bv = [b64(v if isinstance(v, (bytes, bytearray)) else str(v).encode()) for v in vals]
            if mode == 'set':
                cur = bv
            elif mode == 'add':
                cur = cur + [v for v in bv if v not in cur]
            else:
                cur = [v for v in cur if v not in bv]
        new = cur or None
        if new == old:
            continue
        m = (meta or {}).get(a) or {}
        at = m.get('time') or vu
        at = max(lo, min(hi, at))          # heure d'origine bornée à l'intervalle de lecture
        plein = True
        if a in LIES and not initial and max(len(old or []), len(new or [])) > SEUIL_DELTA:
            # gros groupe : seules les valeurs ajoutées / retirées, ligne complète toutes les PLEIN_TOUS lignes
            der = db.one('SELECT MAX(id) m FROM ad_change WHERE forest_id=? AND guid=? AND attr=? AND full=1',
                         (fid, guid, a)) or {}
            nb = (db.one('SELECT COUNT(*) n FROM ad_change WHERE forest_id=? AND guid=? AND attr=? AND id>?',
                         (fid, guid, a, der.get('m') or 0)) or {}).get('n') or 0
            plein = not der.get('m') or nb >= PLEIN_TOUS
        if plein:
            contenu = {'old': old, 'new': new}
        else:
            ens_old, ens_new = set(old or []), set(new or [])
            contenu = {'add': [v for v in new or [] if v not in ens_old], 'del': [v for v in old or [] if v not in ens_new]}
        blob = _chiffrer(_aad_c(fid, guid, a, at, vu), contenu)
        db.x('INSERT INTO ad_change(forest_id, guid, attr, at, seen, orig_dsa, initial, full, blob) '
             'VALUES(?,?,?,?,?,?,?,?,?)', (fid, guid, a, at, vu, m.get('dsa'), int(initial), int(plein), blob))
        if new is None:
            db.x('DELETE FROM ad_state WHERE forest_id=? AND guid=? AND attr=?', (fid, guid, a))
        else:
            db.x('INSERT INTO ad_state(forest_id, guid, attr, blob) VALUES(?,?,?,?) ON CONFLICT(forest_id, guid, attr) '
                 'DO UPDATE SET blob=excluded.blob', (fid, guid, a, _chiffrer(_aad(fid, guid, a), new)))
        out.append({'guid': guid, 'attr': a, 'old': old, 'new': new, 'at': at, 'dsa': m.get('dsa')})
    classes = _valeurs_etat(fid, guid, 'objectclass') or []
    sup = _valeurs_etat(fid, guid, 'isdeleted')
    deleted = bool(sup and unb64(sup[0]).upper() == b'TRUE')
    cls = ','.join(unb64(v).decode('utf-8', 'replace') for v in classes)[:500]
    if obj:
        db.x('UPDATE ad_object SET dn=COALESCE(?, dn), sid=COALESCE(?, sid), classes=?, deleted=?, '
             'deleted_at=CASE WHEN ?=1 AND deleted=0 THEN ? WHEN ?=0 THEN NULL ELSE deleted_at END, last_change=? '
             'WHERE forest_id=? AND guid=?',
             (nouveau_dn, sid, cls or obj['classes'], int(deleted), int(deleted), vu, int(deleted),
              vu if out else obj['last_change'], fid, guid))
    else:
        db.x('INSERT INTO ad_object(forest_id, guid, partition, dn, sid, classes, deleted, deleted_at, first_seen, '
             'last_change) VALUES(?,?,?,?,?,?,?,?,?,?)',
             (fid, guid, partition, nouveau_dn, sid, cls, int(deleted), vu if deleted else None, vu, vu))
    return out


def synchroniser(fid: str, conn=None, now: float | None = None) -> dict:
    """Un tour de lecture : chaque partition suivie, jusqu'à MoreResults = 0 ; changements journalisés, règles
    sensibles évaluées, point horaire posé si l'heure est passée. conn : connexion déjà ouverte (essais)."""
    from ldap3.core.exceptions import LDAPException
    from ldap3.protocol.microsoft import dir_sync_control, extended_dn_control, show_deleted_control
    init()
    r = lire(fid)
    c = json.loads(r['config'])
    vu = int(now or time.time())
    precedent = r['last_sync'] or vu
    propre = conn is None
    conn = conn or ouvrir(fid)
    stats = {'entries': 0, 'changes': 0, 'sensitive': 0, 'partitions': [], 'resync': []}
    try:
        if not conn.bound and not conn.bind():
            raise JournalError('compte du journal refusé par l\'annuaire')
        rd = racine(conn)
        _lire_confidentiels(fid, conn, rd, vu)
        _lire_durees(fid, conn, rd, vu)
        if r['dc_host'] and rd['dns_host'] and rd['dns_host'].lower() != r['dc_host'].lower():
            db.alert('warning', 'ad-journal', r['name'], f'journal AD : lu sur {rd["dns_host"]} au lieu de {r["dc_host"]}')
        for part in partitions(c, rd):
            flux = [('objets', ['*'])]
            if c.get('security_stream', True):
                flux.append(('securite', ['nTSecurityDescriptor']))
            for nom_flux, attrs in flux:
                cur = db.one('SELECT * FROM ad_cursor WHERE forest_id=? AND partition=? AND stream=?',
                             (fid, part, nom_flux))
                cookie = bytes(cur['cookie']) if cur and cur['cookie'] else None
                # « initial » (base, sans alerte) seulement avant la première base complète : une resynchronisation
                # ultérieure ne garde que les écarts avec l'état connu, comme des changements, règles comprises
                initial = r['baseline'] is None or cur is None      # partition jamais lue : sa base, sans alerte
                n_lus = 0
                plus = True
                resync = False
                while plus and n_lus < MAX_TOUR:
                    ctrls = [dir_sync_control(criticality=True, object_security=False, ancestors_first=True,
                                              public_data_only=False, incremental_values=True, max_length=2 ** 31 - 1,
                                              cookie=cookie),
                             extended_dn_control(criticality=False, hex_format=False),
                             show_deleted_control(criticality=False)]
                    if nom_flux == 'securite':
                        # propriétaire, groupe et DACL (pas la SACL, qui demande SeSecurityPrivilege)
                        from ldap3.protocol.microsoft import security_descriptor_control
                        ctrls += security_descriptor_control(criticality=False, sdflags=0x07)
                    try:
                        conn.search(part, '(objectClass=*)', 'SUBTREE', attributes=attrs, controls=ctrls)
                    except LDAPException as e:
                        raise JournalError(f'lecture DirSync de {part} : {e}') from None
                    res = conn.result or {}
                    if res.get('result') not in (0, None) or DIRSYNC_OID not in (res.get('controls') or {}):
                        if cookie is not None and not resync and res.get('result') in (2, 53, 1):
                            # cookie refusé (autre DC, autre version) : synchronisation complète (doc Microsoft)
                            if part not in stats['resync']:
                                stats['resync'].append(part)
                            db.x('DELETE FROM ad_cursor WHERE forest_id=? AND partition=? AND stream=?',
                                 (fid, part, nom_flux))
                            cookie, initial, resync = None, r['baseline'] is None, True
                            db.alert('error', 'ad-journal', r['name'],
                                     f'journal AD : cookie DirSync refusé sur {part} par {rd["dns_host"]}, '
                                     'synchronisation complète (les écarts avec l\'état connu sont journalisés)')
                            continue
                        raise JournalError(f'DirSync refusé sur {part} : {res.get("description")} '
                                           f'{(res.get("message") or "")[:200]}')
                    v = res['controls'][DIRSYNC_OID]['value']
                    plus = bool(v.get('more_results'))
                    cookie = v.get('cookie') or cookie
                    entrees = [e for e in conn.response or [] if e.get('type') == 'searchResEntry']
                    n_lus += len(entrees)
                    stats['entries'] += len(entrees)
                    meta = {}
                    if c.get('metadata', True) and not initial:
                        meta = _metadonnees(conn, entrees[:MAX_OBJETS_META])
                    for e in entrees:
                        _g, _s, d = lire_dn_etendu(e.get('dn') or '')
                        ch = appliquer_entree(fid, part, e, vu, meta.get(d), initial, (precedent, vu))
                        stats['changes'] += len(ch)
                        if not initial:
                            stats['sensitive'] += evaluer_sensibles(fid, c, ch)
                    db.x('INSERT INTO ad_cursor(forest_id, partition, stream, cookie, dc_host, updated, complete) '
                         'VALUES(?,?,?,?,?,?,?) ON CONFLICT(forest_id, partition, stream) DO UPDATE SET '
                         'cookie=excluded.cookie, dc_host=excluded.dc_host, updated=excluded.updated, '
                         'complete=excluded.complete', (fid, part, nom_flux, cookie, rd['dns_host'], vu, int(not plus)))
                stats['partitions'].append(part)
    finally:
        if propre:
            conn.unbind()
    if r['baseline'] is None and all(x['complete'] for x in db.q('SELECT complete FROM ad_cursor WHERE forest_id=?',
                                                                  (fid,))):
        db.x('UPDATE ad_forest SET baseline=? WHERE id=?', (vu, fid))
    db.x('UPDATE ad_forest SET last_sync=?, last_ok=?, last_error=NULL, dc_host=?, changes=changes+? WHERE id=?',
         (vu, vu, rd['dns_host'], stats['changes'], fid))
    marquer(fid, vu)
    purger(fid, vu)
    return stats


def _metadonnees(conn, entrees: list[dict]) -> dict[str, dict]:
    """Heure exacte et DC d'origine des attributs modifiés (msDS-ReplAttributeMetaData), par DN."""
    out = {}
    for e in entrees:
        _g, _s, dn = lire_dn_etendu(e.get('dn') or '')
        if not dn:
            continue
        try:
            conn.search(dn, '(objectClass=*)', 'BASE', attributes=['msDS-ReplAttributeMetaData'],
                        controls=[('1.2.840.113556.1.4.417', False, None)])
        except Exception:  # noqa: BLE001, S112 - heure exacte facultative : l'heure de lecture reste
            continue
        for x in conn.response or []:
            if x.get('type') == 'searchResEntry':
                out[dn] = lire_meta((x.get('raw_attributes') or {}).get('msDS-ReplAttributeMetaData') or [])
    return out


# ============================================================================================== règles sensibles
def _texte(vals: list[str] | None) -> list[str]:
    return [unb64(v).decode('utf-8', 'replace') for v in vals or []]


def _rid(sid: str | None) -> str | None:
    return sid.rsplit('-', 1)[-1] if sid and sid.count('-') >= 3 else None


def groupe_privilegie(obj: dict | None, extra: list[str]) -> str | None:
    if not obj:
        return None
    sid = obj.get('sid') or ''
    if sid in SID_INTEGRES:
        return SID_INTEGRES[sid]
    if sid.startswith('S-1-5-21-') and _rid(sid) in RID_PRIVILEGIES:
        return RID_PRIVILEGIES[_rid(sid)]
    dn = (obj.get('dn') or '').lower()
    if dn.startswith('cn=dnsadmins,'):
        return 'DnsAdmins'
    if any(dn == g.lower() for g in extra):
        return obj.get('dn')
    return None


def _uac(vals: list[str] | None) -> int:
    try:
        return int(_texte(vals)[0]) if vals else 0
    except ValueError:
        return 0


def regles(obj: dict, ch: dict, extra: list[str]) -> list[tuple[str, str, str]]:
    """Changement → [(règle, niveau, détail)] (fonction pure, testée)."""
    out = []
    dn = obj.get('dn') or ''
    dnl = dn.lower()
    a = ch['attr']
    classes = (obj.get('classes') or '').lower().split(',')
    if a == 'member':
        g = groupe_privilegie(obj, extra)
        if g:
            avant, apres = set(ch['old'] or []), set(ch['new'] or [])
            ajout = [x.split(';')[-1] for x in _texte(sorted(apres - avant))]
            retrait = [x.split(';')[-1] for x in _texte(sorted(avant - apres))]
            if ajout:
                out.append(('groupe-admin', 'error', f'{g} : ajout de ' + ', '.join(ajout[:5])))
            if retrait:
                out.append(('groupe-admin', 'warning', f'{g} : retrait de ' + ', '.join(retrait[:5])))
    if dnl.startswith('cn=adminsdholder,cn=system,'):
        out.append(('adminsdholder', 'error', f'AdminSDHolder modifié ({a})'))
    if a == 'ntsecuritydescriptor' and ('domaindns' in classes or 'organizationalunit' in classes):
        out.append(('delegation', 'warning', f'droits (délégation) modifiés sur {dn}'))
    if 'grouppolicycontainer' in classes and a in ('versionnumber', 'gpcfilesyspath', 'gpcmachineextensionnames',
                                                   'gpcuserextensionnames', 'flags', 'ntsecuritydescriptor'):
        out.append(('gpo', 'warning', f'GPO modifiée : {dn} ({a})'))
    if a == 'gplink':
        out.append(('gpo-liaison', 'warning', f'liaison de GPO modifiée sur {dn}'))
    if a == 'admincount' and _texte(ch['new'])[:1] == ['1'] and not ch['old']:
        out.append(('admincount', 'warning', f'adminCount = 1 sur {dn}'))
    if a == 'sidhistory':
        out.append(('sidhistory', 'error', f'sIDHistory modifié sur {dn}'))
    if a == 'useraccountcontrol':
        ajout = _uac(ch['new']) & ~_uac(ch['old'])
        for bit, lib in UAC_SENSIBLES.items():
            if ajout & bit:
                out.append(('uac', 'error' if bit == 0x80000 else 'warning', f'{lib} sur {dn}'))
    if a == 'primarygroupid' and _texte(ch['new'])[:1] and _texte(ch['new'])[0] in RID_PRIVILEGIES:
        out.append(('groupe-admin', 'error', f'groupe principal {RID_PRIVILEGIES[_texte(ch["new"])[0]]} sur {dn}'))
    if a == 'msds-keycredentiallink' and ch['new'] and len(ch['new']) > len(ch['old'] or []):
        out.append(('identifiants-cles', 'error', f'clé ajoutée à msDS-KeyCredentialLink (shadow credentials) sur {dn}'))
    if a == 'serviceprincipalname' and 'user' in classes and 'computer' not in classes and ch['new']:
        out.append(('spn', 'warning', f'SPN posé sur le compte utilisateur {dn} (Kerberoasting)'))
    if a == 'altsecurityidentities' and ch['new']:
        out.append(('mappage-certificat', 'warning', f'mappage de certificat (altSecurityIdentities) modifié sur {dn}'))
    if a == 'scriptpath' and ch['new']:
        out.append(('script-connexion', 'warning', f'script de connexion modifié sur {dn}'))
    if a == 'dsheuristics':
        out.append(('dsheuristics', 'error', f'dSHeuristics modifié (comportement de l\'annuaire) : {dn}'))
    if a in ('msds-allowedtodelegateto', 'msds-allowedtoactonbehalfofotheridentity'):
        out.append(('delegation-kerberos', 'warning', f'délégation Kerberos modifiée sur {dn} ({a})'))
    if 'trusteddomain' in classes and not ch['old'] and a == '_dn':
        out.append(('approbation', 'error', f'nouvelle approbation : {dn}'))
    if a == 'isdeleted' and ch['new'] and ('computer' in classes and 'ou=domain controllers,' in dnl):
        out.append(('dc-supprime', 'error', f'compte de contrôleur de domaine supprimé : {dn}'))
    return out


def evaluer_sensibles(fid: str, c: dict, changes: list[dict]) -> int:
    n = 0
    for ch in changes:
        obj = db.one('SELECT * FROM ad_object WHERE forest_id=? AND guid=?', (fid, ch['guid'])) or {}
        for regle, niveau, detail in regles(obj, ch, c.get('sensitive_groups') or []):
            db.x('INSERT INTO ad_sensitive(forest_id, at, guid, dn, rule, level, detail, orig_dsa) VALUES(?,?,?,?,?,?,?,?)',
                 (fid, ch['at'], ch['guid'], obj.get('dn'), regle, niveau, detail[:500], ch.get('dsa')))
            db.alert(niveau, 'ad-journal', obj.get('dn') or ch['guid'], detail[:300])
            n += 1
    return n


# ============================================================================================== points horaires
def _cle_chaine() -> bytes:
    """Clé HMAC des points horaires, dérivée de la clé locale de l'appliance : une empreinte ne peut pas être
    recalculée par qui n'a que la base."""
    return hashlib.sha256(b'kastel-ad-journal-chaine|' + db._key()).digest()


def _hash_lignes(fid: str, premier: int, dernier: int, prev: str) -> tuple[str, int]:
    h = hmac.new(_cle_chaine(), f'{fid}|{prev}|'.encode(), hashlib.sha256)
    n = 0
    for r in db.q('SELECT id, guid, attr, at, seen, orig_dsa, initial, blob FROM ad_change WHERE forest_id=? AND id>=? '
                  'AND id<=? ORDER BY id', (fid, premier, dernier)):
        h.update(f'{r["id"]}|{r["guid"]}|{r["attr"]}|{r["at"]}|{r["seen"]}|{r["orig_dsa"] or ""}|{r["initial"]}|'
                 .encode())
        h.update(bytes(r['blob']))
        n += 1
    return h.hexdigest(), n


def marquer(fid: str, now: float) -> dict | None:
    """Point horaire : à chaque heure pleine passée, empreinte des lignes depuis le point précédent chaînée à son
    empreinte."""
    heure = int(now) // 3600 * 3600
    der = db.one('SELECT * FROM ad_mark WHERE forest_id=? ORDER BY at DESC LIMIT 1', (fid,))
    if der and der['at'] >= heure:
        return None
    premier = (der['last_id'] + 1) if der else 1
    dernier = (db.one('SELECT MAX(id) m FROM ad_change WHERE forest_id=?', (fid,)) or {}).get('m') or 0
    prev = der['hash'] if der else '0' * 64
    h, n = _hash_lignes(fid, premier, dernier, prev)
    db.x('INSERT INTO ad_mark(forest_id, at, first_id, last_id, n, prev, hash) VALUES(?,?,?,?,?,?,?)',
         (fid, heure, premier, max(dernier, premier - 1), n, prev, h))
    # ancre hors de la base (journal du système) : un point retiré ou réécrit en base se voit en le comparant
    log.info('journal AD %s : point horaire %s, %d lignes, empreinte %s', fid, heure, n, h)
    return {'at': heure, 'n': n, 'hash': h}


def verifier_chaine(fid: str) -> dict:
    """Recalcule l'empreinte de chaque point horaire depuis la dernière purge."""
    depuis = db.get_setting(f'ad-purge:{fid}') or 0
    prev = None
    fin_prec = None
    n = 0
    for m in db.q('SELECT * FROM ad_mark WHERE forest_id=? ORDER BY at', (fid,)):
        if m['first_id'] <= depuis:
            prev, fin_prec = m['hash'], m['last_id']
            continue
        if prev is not None and m['prev'] != prev:
            return {'ok': False, 'marks': n, 'broken_at': m['at'], 'reason': 'chaînage rompu'}
        if m['first_id'] != (fin_prec if fin_prec is not None else depuis) + 1:
            return {'ok': False, 'marks': n, 'broken_at': m['at'], 'reason': 'lignes manquantes entre deux points'}
        fin_prec = m['last_id']
        h, k = _hash_lignes(fid, m['first_id'], m['last_id'], m['prev'])
        if h != m['hash'] or k != m['n']:
            return {'ok': False, 'marks': n, 'broken_at': m['at'], 'reason': 'lignes modifiées ou retirées'}
        prev = m['hash']
        n += 1
    apres = (db.one('SELECT COUNT(*) n FROM ad_change WHERE forest_id=? AND id>?', (fid, fin_prec or depuis)) or {})
    return {'ok': True, 'marks': n, 'last_hash': prev, 'unsealed': apres.get('n') or 0}


def integrite(fid: str, age_max: int = 600) -> dict:
    """Contrôle de la chaîne, gardé age_max secondes (le recalcul relit toute la rétention : jamais à chaque appel de
    l'API). Une chaîne rompue lève une alerte."""
    k = f'ad-integrite:{fid}'
    v = db.get_setting(k)
    if v and time.time() - v.get('checked', 0) < age_max:
        return v
    v = {**verifier_chaine(fid), 'checked': int(time.time())}
    db.set_setting(k, v)
    if not v['ok']:
        db.alert('error', 'ad-journal', lire(fid)['name'], f'journal AD : chaîne des points horaires rompue ({v["reason"]})')
    return v


def purger(fid: str, now: float) -> int:
    """Rétention : lignes plus vieilles que la rétention supprimées, sauf la dernière valeur de chaque attribut à la
    limite (l'état au début de la fenêtre reste reconstructible)."""
    c = json.loads(lire(fid)['config'])
    lim = int(now) - c['retention_days'] * 86400
    if now - (db.get_setting(f'ad-purge-t:{fid}') or 0) < 3600:
        return 0
    db.set_setting(f'ad-purge-t:{fid}', int(now))
    # la dernière ligne complète de chaque attribut avant la limite (et les deltas qui la suivent) reste
    n = db.x('DELETE FROM ad_change WHERE forest_id=? AND at<? AND id < (SELECT MAX(k.id) FROM ad_change k '
             'WHERE k.forest_id=ad_change.forest_id AND k.guid=ad_change.guid AND k.attr=ad_change.attr AND k.full=1 '
             'AND k.at<?)', (fid, lim, lim))
    if n:
        m = db.one('SELECT MAX(last_id) m FROM ad_mark WHERE forest_id=? AND at<?', (fid, lim)) or {}
        db.set_setting(f'ad-purge:{fid}', m.get('m') or 0)
        db.x('DELETE FROM ad_mark WHERE forest_id=? AND at<?', (fid, lim - 3600))
        db.x('DELETE FROM ad_sensitive WHERE forest_id=? AND at<?', (fid, lim))
    return n


# ============================================================================================== lecture du journal
def etat_a(fid: str, guid: str, at: int) -> dict[str, list[str]] | None:
    """Valeurs (base64) de chaque attribut de l'objet à l'heure at ; None si l'objet n'était pas connu."""
    out: dict[str, list[str] | None] = {}
    vu = False
    for r in db.q('SELECT attr, at, seen, blob FROM ad_change WHERE forest_id=? AND guid=? AND at<=? ORDER BY at, id',
                  (fid, guid, at)):
        vu = True
        out[r['attr']] = _rejouer(out.get(r['attr']), _dechiffrer(_aad_c(fid, guid, r['attr'], r['at'], r['seen']),
                                                                   r['blob']))
    if not vu:
        return None
    return {k: v for k, v in out.items() if v}


def _rejouer(cur: list[str] | None, d: dict) -> list[str] | None:
    """Ligne complète (old/new) ou delta (add/del) appliquée à la valeur précédente."""
    if 'new' in d:
        return d['new']
    v = [x for x in cur or [] if x not in set(d.get('del') or [])]
    v += [x for x in d.get('add') or [] if x not in set(v)]
    return v or None


def valeur_a(fid: str, guid: str, attr: str, at: int) -> list[str] | None:
    """Valeur d'un seul attribut à l'heure at (depuis la dernière ligne complète)."""
    base = db.one('SELECT MAX(id) m FROM ad_change WHERE forest_id=? AND guid=? AND attr=? AND full=1 AND at<=?',
                  (fid, guid, attr, int(at))) or {}
    cur = None
    for r in db.q('SELECT at, seen, blob FROM ad_change WHERE forest_id=? AND guid=? AND attr=? AND at<=? AND id>=? '
                  'ORDER BY at, id', (fid, guid, attr, int(at), base.get('m') or 0)):
        cur = _rejouer(cur, _dechiffrer(_aad_c(fid, guid, attr, r['at'], r['seen']), r['blob']))
    return cur


def etat_courant(fid: str, guid: str) -> dict[str, list[str]]:
    return {r['attr']: _dechiffrer(_aad(fid, guid, r['attr']), r['blob'])
            for r in db.q('SELECT attr, blob FROM ad_state WHERE forest_id=? AND guid=?', (fid, guid))}


BINAIRES = {'objectsid', 'objectguid', 'ntsecuritydescriptor', 'dnsrecord', 'thumbnailphoto', 'usercertificate',
            'msds-generationid', 'logonhours', 'msexchmailboxguid', 'msds-allowedtoactonbehalfofotheridentity',
            'sidhistory', 'jpegphoto', 'msds-keycredentiallink', 'cacertificate', 'msdfsr-options'}


def afficher(attr: str, vals: list[str] | None) -> list[str]:
    if confidentiel(None, attr):
        return ['(confidentiel, non affiché)'] if vals else []
    return _afficher(attr, vals)


def _afficher(attr: str, vals: list[str] | None) -> list[str]:
    """Valeurs lisibles pour l'interface (SID, GUID, binaire abrégé)."""
    out = []
    for v in vals or []:
        b = unb64(v)
        if attr == 'objectsid' or attr == 'sidhistory':
            out.append(sid_texte(b) or f'<{len(b)} octets>')
        elif attr == 'objectguid':
            out.append(guid_brut(b) or f'<{len(b)} octets>')
        elif attr in BINAIRES:
            out.append(f'<binaire, {len(b)} octets, SHA-256 {hashlib.sha256(b).hexdigest()[:12]}>')
        else:
            try:
                t = b.decode('utf-8')
                out.append(t if t.isprintable() else f'<binaire, {len(b)} octets>')
            except UnicodeDecodeError:
                out.append(f'<binaire, {len(b)} octets>')
    return out


def objets(fid: str, texte: str = '', limite: int = 100, supprimes: bool | None = None) -> list[dict]:
    init()
    limite = max(1, min(int(limite), 500))
    args: list = [fid]
    sql = 'SELECT * FROM ad_object WHERE forest_id=?'
    if texte:
        sql += " AND (dn LIKE ? ESCAPE '\\' OR guid=? OR sid=?)"
        t = texte.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        args += [f'%{t}%', texte.lower(), texte]
    if supprimes is not None:
        sql += ' AND deleted=?'
        args.append(int(supprimes))
    sql += ' ORDER BY last_change DESC LIMIT ?'
    args.append(limite)
    return [{k: r[k] for k in ('guid', 'dn', 'sid', 'classes', 'deleted', 'deleted_at', 'first_seen', 'last_change',
                               'partition')} for r in db.q(sql, tuple(args))]


def objet(fid: str, guid: str, at: int | None = None) -> dict:
    init()
    if not GUID.fullmatch(guid or ''):
        raise JournalError('GUID invalide')
    o = db.one('SELECT * FROM ad_object WHERE forest_id=? AND guid=?', (fid, guid))
    if not o:
        raise JournalError('objet inconnu du journal')
    e = etat_a(fid, guid, at) if at else etat_courant(fid, guid)
    return {'guid': guid, 'dn': o['dn'], 'sid': o['sid'], 'classes': o['classes'], 'deleted': bool(o['deleted']),
            'at': at, 'known': e is not None,
            'attributes': {k: afficher(k, v) for k, v in sorted((e or {}).items()) if k != '_dn'},
            'dn_at': _texte((e or {}).get('_dn'))[:1] or [o['dn']]}


def historique(fid: str, guid: str | None = None, debut: int | None = None, fin: int | None = None,
               limite: int = 500) -> list[dict]:
    init()
    sql = ('SELECT c.*, o.dn FROM ad_change c LEFT JOIN ad_object o ON o.forest_id=c.forest_id AND o.guid=c.guid '
           'WHERE c.forest_id=? AND c.initial=0')
    args: list = [fid]
    if guid:
        sql += ' AND c.guid=?'
        args.append(guid)
    if debut:
        sql += ' AND c.at>=?'
        args.append(int(debut))
    if fin:
        sql += ' AND c.at<=?'
        args.append(int(fin))
    sql += ' ORDER BY c.at DESC, c.id DESC LIMIT ?'
    args.append(max(1, min(int(limite), 2000)))
    out = []
    for r in db.q(sql, tuple(args)):
        d = _dechiffrer(_aad_c(fid, r['guid'], r['attr'], r['at'], r['seen']), r['blob'])
        delta = 'new' not in d
        out.append({'id': r['id'], 'guid': r['guid'], 'dn': r['dn'], 'attr': r['attr'], 'at': r['at'],
                    'seen': r['seen'], 'orig_dsa': r['orig_dsa'], 'delta': delta,
                    'old': afficher(r['attr'], d['del'] if delta else d['old']),
                    'new': afficher(r['attr'], d['add'] if delta else d['new'])})
    return out


def sensibles(fid: str, debut: int | None = None, fin: int | None = None, limite: int = 1000,
              decalage: int = 0) -> list[dict]:
    init()
    return db.q('SELECT * FROM ad_sensitive WHERE forest_id=? AND at>=? AND at<=? ORDER BY at DESC, id DESC '
                'LIMIT ? OFFSET ?', (fid, int(debut or 0), int(fin or 2 ** 40), max(1, min(int(limite), 1000)),
                                     max(0, int(decalage))))


def points_horaires(fid: str, limite: int = 24 * 14) -> list[dict]:
    init()
    return db.q('SELECT at, n, hash FROM ad_mark WHERE forest_id=? ORDER BY at DESC LIMIT ?', (fid, int(limite)))


def comparer(fid: str, t1: int, t2: int) -> dict:
    """Ce qui a changé entre t1 et t2 : objets créés, supprimés, attributs modifiés, et changements sensibles."""
    init()
    if t2 <= t1:
        raise JournalError('la seconde heure doit suivre la première')
    rows = db.q('SELECT guid, attr FROM ad_change WHERE forest_id=? AND initial=0 AND at>? AND at<=? GROUP BY guid, attr',
                (fid, int(t1), int(t2)))
    par_objet: dict[str, list[str]] = {}
    for r in rows:
        par_objet.setdefault(r['guid'], []).append(r['attr'])
    crees, supprimes, modifies = [], [], []
    for g, attrs in list(par_objet.items())[:5000]:
        o = db.one('SELECT dn, classes FROM ad_object WHERE forest_id=? AND guid=?', (fid, g)) or {}
        avant = etat_a(fid, g, t1)
        apres = etat_a(fid, g, t2) or {}
        item = {'guid': g, 'dn': o.get('dn'), 'classes': o.get('classes'), 'attributes': sorted(attrs)}
        if avant is None:
            crees.append(item)
        elif 'isdeleted' in apres and 'isdeleted' not in avant:
            supprimes.append(item)
        else:
            modifies.append(item)
    return {'from': t1, 'to': t2, 'created': crees, 'deleted': supprimes, 'modified': modifies,
            'sensitive': sensibles(fid, t1 + 1, t2)}


def point_propre(fid: str, debut: int, fin: int | None = None) -> dict:
    """Choix d'un point propre : premier changement sensible de la fenêtre suspecte, heure de retour conseillée (juste
    avant) et dernier point de DC utilisable pris avant lui (reprise de forêt)."""
    init()
    fin = fin or int(time.time())
    # premier changement sensible pris en SQL sur toute la fenêtre : une rafale d'alertes ultérieure ne le cache pas
    premier = db.one('SELECT * FROM ad_sensitive WHERE forest_id=? AND at>=? AND at<=? ORDER BY at, id LIMIT 1',
                     (fid, int(debut), int(fin)))
    premiere_erreur = db.one("SELECT * FROM ad_sensitive WHERE forest_id=? AND at>=? AND at<=? AND level='error' "
                             'ORDER BY at, id LIMIT 1', (fid, int(debut), int(fin)))
    total = (db.one('SELECT COUNT(*) n FROM ad_sensitive WHERE forest_id=? AND at>=? AND at<=?',
                    (fid, int(debut), int(fin))) or {}).get('n') or 0
    s = db.q('SELECT * FROM ad_sensitive WHERE forest_id=? AND at>=? AND at<=? ORDER BY at, id LIMIT 500',
             (fid, int(debut), int(fin)))
    out = {'from': debut, 'to': fin, 'sensitive': s, 'total': total, 'first': premier, 'first_error': premiere_erreur,
           'restore_before': None, 'dc_point': None}
    if premier:
        out['restore_before'] = premier['at'] - 1
        forest = lire(fid)['name']
        from . import annuaire_dc
        annuaire_dc.init()
        p = db.one("SELECT a.point_id, a.created, a.vm_uuid, d.name FROM ad_point a JOIN ad_dc d ON d.vm_uuid=a.vm_uuid "
                   "JOIN point p ON p.id=a.point_id WHERE a.usable=1 AND p.forgotten IS NULL AND a.created<? "
                   "AND (d.forest=? OR d.domain=?) ORDER BY a.created DESC LIMIT 1",
                   (premier['at'], forest, forest))
        out['dc_point'] = p
    return out


# ============================================================================================== restauration
def plan_restauration(fid: str, guid: str, at: int, attrs: list[str] | None = None, now: float | None = None) -> dict:
    """Écritures LDAP qui ramènent l'objet à son état de l'heure at (aperçu, rien n'est écrit)."""
    init()
    now = now or time.time()
    if not GUID.fullmatch(guid or ''):
        raise JournalError('GUID invalide')
    o = db.one('SELECT * FROM ad_object WHERE forest_id=? AND guid=?', (fid, guid))
    if not o:
        raise JournalError('objet inconnu du journal')
    r = lire(fid)
    if r['baseline'] and at < r['baseline']:
        raise JournalError('heure antérieure au début du journal')
    cible = etat_a(fid, guid, at)
    if not cible or 'isdeleted' in cible:
        raise JournalError('l\'objet n\'existait pas (ou était supprimé) à cette heure')
    cur = etat_courant(fid, guid)
    demandes = {a.lower() for a in attrs} if attrs else None
    ops: list[dict] = []
    avert: list[str] = []
    dn_cible = _texte(cible.get('_dn'))[:1]
    dn_cible = dn_cible[0] if dn_cible else o['dn']
    dn_cur = o['dn']
    rdn, sup = decouper_dn(dn_cible)
    if (o['deleted'] or dn_cible.lower() != (dn_cur or '').lower()) and sup:
        parent = db.one('SELECT deleted FROM ad_object WHERE forest_id=? AND lower(dn)=?', (fid, sup.lower()))
        if parent and parent['deleted']:
            return {'object': {'guid': guid, 'dn': dn_cur}, 'ops': [], 'warnings': [],
                    'impossible': f'le conteneur parent {sup} est supprimé : le restaurer d\'abord'}
    if o['deleted']:
        dl = duree_supprimes(r['name'])
        if o['deleted_at'] and now - o['deleted_at'] > dl * 86400:
            return {'object': {'guid': guid, 'dn': dn_cur}, 'ops': [], 'warnings': [],
                    **autoritaire_possible(r['name'], dn_cible, o['deleted_at'], now)}
        ops.append({'op': 'reanimate', 'dn': dn_cur, 'new_dn': dn_cible})
        perdus = [a for a in cible if a not in cur and not a.startswith('_') and a not in NON_RESTAURABLES]
        if perdus:
            avert.append('tombstone sans corbeille AD : attributs réécrits depuis le journal ; mot de passe à '
                         'redéfinir, compte utilisateur désactivé par l\'annuaire après la réanimation')
        dn_cur = dn_cible
    elif dn_cible.lower() != (dn_cur or '').lower():
        ops.append({'op': 'rename', 'dn': dn_cur, 'rdn': rdn, 'superior': sup})
        dn_cur = dn_cible
    changes: dict[str, list] = {}
    prive = groupe_privilegie(o, json.loads(r['config']).get('sensitive_groups') or [])
    for a in sorted(set(cible) | set(cur)):
        if a.startswith('_') or a in NON_RESTAURABLES or confidentiel(fid, a):
            continue
        if demandes is not None and a not in demandes:
            continue
        if a in SUR_DEMANDE and (demandes is None or a not in demandes):
            if cible.get(a) != cur.get(a):
                avert.append(f'{a} différent : non réécrit sans demande explicite (effet de sécurité)')
            continue
        old, new = cur.get(a), cible.get(a)
        if new == old:
            continue
        if a in LIES:
            plus = [v for v in new or [] if v not in (old or [])]
            moins = [v for v in old or [] if v not in (new or [])]
            if plus and a == 'member' and prive and (demandes is None or a not in demandes):
                avert.append(f'{prive} : {len(plus)} membre(s) à remettre, non réécrits sans demande explicite de '
                             '« member »')
                plus = []
            if plus:
                changes.setdefault(a, []).append(['add', plus])
            if moins:
                changes.setdefault(a, []).append(['delete', moins])
        elif new:
            changes[a] = [['replace', new]]
        else:
            changes[a] = [['delete', []]]
    if changes and ops and ops[0]['op'] == 'reanimate':
        # doc Microsoft : les attributs obligatoires effacés à la suppression sont remis dans la même opération
        ops[0]['changes'] = changes
    elif changes:
        ops.append({'op': 'modify', 'dn': dn_cur, 'changes': changes})
    # appartenance aux groupes (lien « member » des groupes, memberOf n'étant qu'un lien arrière)
    if demandes is None or 'memberof' in demandes:
        extra = json.loads(r['config']).get('sensitive_groups') or []
        for g in _groupes_de(fid, guid, at):
            gp = groupe_privilegie(db.one('SELECT * FROM ad_object WHERE forest_id=? AND guid=?', (fid, g['guid'])), extra)
            if gp and g['action'] == 'add' and (demandes is None or 'memberof' not in demandes):
                avert.append(f'groupe à privilèges {g["dn"]} : ajout non fait sans demande explicite de « memberOf »')
                continue
            ops.append({'op': 'group', 'dn': g['dn'], 'group_guid': g['guid'], 'action': g['action'],
                        'member': f'<GUID={guid}>'})
            if gp:
                avert.append(f'groupe à privilèges concerné : {g["dn"]}')
    return {'object': {'guid': guid, 'dn': o['dn'], 'sid': o['sid'], 'classes': o['classes']}, 'at': at, 'ops': ops,
            'warnings': avert, 'impossible': None if ops else 'rien à changer : l\'objet est déjà dans cet état'}


def duree_supprimes(foret: str) -> int:
    """Durée de vie des objets supprimés (jours) : lue par LDAP par le journal (fait foi) ; sinon la plus grande valeur
    déclarée par les DC inventoriés (un DC ne peut pas faire refuser une réanimation en déclarant une durée courte :
    au pire l'annuaire refuse la réanimation d'un objet déjà purgé) ; 180 j si rien n'est connu."""
    du = durees_foret(foret)
    if du and du.get('dol'):
        return int(du['dol'])
    from . import annuaire_dc
    annuaire_dc.init()
    r = db.one('SELECT MAX(deleted_object_days) n FROM ad_dc WHERE forest=? AND deleted_object_days IS NOT NULL',
               (foret,))
    return (r or {}).get('n') or 180


def _guid_de_valeur(v: str) -> str | None:
    g, _s, _d = lire_dn_etendu(unb64(v).decode('utf-8', 'replace'))
    return g


def _groupes_de(fid: str, guid: str, at: int) -> list[dict]:
    """Groupes dont l'objet était membre à l'heure at et ne l'est plus (add), ou l'inverse (delete)."""
    out = []
    # seuls les groupes dont les membres ont changé après « at » peuvent différer ; deux valeurs déchiffrées par groupe
    groupes = [r['guid'] for r in db.q("SELECT DISTINCT guid FROM ad_change WHERE forest_id=? AND attr='member' "
                                       'AND at>? LIMIT 5000', (fid, int(at)))]
    for g in groupes:
        avant = valeur_a(fid, g, 'member', at)
        maintenant = _valeurs_etat(fid, g, 'member')
        a = guid in {_guid_de_valeur(v) for v in avant or []}
        m = guid in {_guid_de_valeur(v) for v in maintenant or []}
        if a != m:
            o = db.one('SELECT dn, deleted FROM ad_object WHERE forest_id=? AND guid=?', (fid, g)) or {}
            if o.get('deleted'):
                continue
            out.append({'guid': g, 'dn': o.get('dn'), 'action': 'add' if a else 'delete'})
    return out


def _valeur_ecrite(attr: str, v: str) -> bytes:
    """Valeur gardée (base64) → valeur à écrire ; un DN étendu « <GUID=…>;<SID=…>;dn » est écrit « <GUID=…> »
    (insensible à un renommage)."""
    b = unb64(v)
    if attr in LIES:
        g, _s, _d = lire_dn_etendu(b.decode('utf-8', 'replace'))
        if g:
            return f'<GUID={g}>'.encode()
    return b


def executer(conn, plan: dict, log=lambda m: None) -> dict:
    """Applique le plan avec une connexion en écriture ; relit chaque attribut écrit."""
    from ldap3 import MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE
    from ldap3.protocol.microsoft import show_deleted_control
    modes = {'add': MODIFY_ADD, 'delete': MODIFY_DELETE, 'replace': MODIFY_REPLACE}
    faits = []
    for op in plan['ops']:
        if op['op'] == 'reanimate':
            ch = {'isDeleted': [(MODIFY_DELETE, [])], 'distinguishedName': [(MODIFY_REPLACE, [op['new_dn']])]}
            for a, lst in (op.get('changes') or {}).items():
                ch[a] = [(modes[m], [_valeur_ecrite(a, v) for v in vals]) for m, vals in lst]
            ok = conn.modify(op['dn'], ch, controls=[show_deleted_control(criticality=True)])
        elif op['op'] == 'rename':
            ok = conn.modify_dn(op['dn'], op['rdn'], new_superior=op['superior'] or None)
        elif op['op'] == 'modify':
            ch = {a: [(modes[m], [_valeur_ecrite(a, v) for v in vals]) for m, vals in lst]
                  for a, lst in op['changes'].items()}
            ok = conn.modify(op['dn'], ch)
        elif op['op'] == 'group':
            ok = conn.modify(op['dn'], {'member': [(modes[op['action']], [op['member'].encode()])]})
            # déjà membre (20, la corbeille AD remet les liens) ou déjà retiré (16) : rien à faire
            if not ok and (conn.result or {}).get('result') in (16, 20):
                ok = True
        else:
            raise JournalError(f'opération inconnue : {op["op"]}')
        res = conn.result or {}
        if not ok:
            raise JournalError(f'{op["op"]} {op["dn"]} refusé par l\'annuaire : {res.get("description")} '
                               f'{(res.get("message") or "")[:200]}' + (f' (déjà fait : {len(faits)} opération(s))'
                                                                        if faits else ''))
        faits.append({'op': op['op'], 'dn': op['dn']})
        log(f'{op["op"]} {op["dn"]} : fait')
    verif = verifier_ecriture(conn, plan)
    return {'done': faits, 'verified': verif}


def verifier_ecriture(conn, plan: dict) -> dict:
    """Relecture des attributs non liés réécrits : valeur lue = valeur visée."""
    ko = []
    for op in plan['ops']:
        if op['op'] not in ('modify', 'reanimate') or not op.get('changes'):
            continue
        simples = {a: lst for a, lst in op['changes'].items() if a not in LIES}
        dn = op['new_dn'] if op['op'] == 'reanimate' else op['dn']
        if not simples:
            continue
        conn.search(dn, '(objectClass=*)', 'BASE', attributes=list(simples))
        lu = (conn.response or [{}])[0].get('raw_attributes') or {}
        lu = {k.lower(): v for k, v in lu.items()}
        for a, lst in simples.items():
            m, vals = lst[0]
            attendu = sorted(unb64(v) for v in vals) if m == 'replace' else []
            if sorted(lu.get(a) or []) != attendu:
                ko.append(a)
    return {'ok': not ko, 'mismatch': ko}


def procedure_autoritaire(dn: str, sous_arbre: bool, domaine: str | None = None, point: dict | None = None) -> list[dict]:
    """Restauration autoritaire guidée (objet au-delà de la durée de vie des objets supprimés). Documentation
    Microsoft « Performing Authoritative Restore of Active Directory Objects » : ntdsutil sur un DC restauré en mode
    de restauration des services d'annuaire (DSRM), puis fichier LDIF des liens arrière."""
    q = re.sub(r'[\x00-\x1f"]', '', dn)
    # ntdsutil en mode interactif : le DN est lu par ntdsutil, jamais par cmd.exe (un DN qui contient & | < > ^ %
    # ne peut pas devenir une commande)
    cible = f'restore subtree "{q}"' if sous_arbre else f'restore object "{q}"'
    return [
        {'step': 1, 'title': 'Choisir le point du DC', 'text': (
            f'Point {point["point_id"]} du DC {point["name"]} (pris avant la suppression, plus jeune que la durée de '
            'vie des tombstones).' if point else 'Dernier point utilisable d\'un DC inscriptible du domaine pris avant '
            'la suppression (page Contrôleurs de domaine), plus récent que la durée de vie des tombstones.')},
        {'step': 2, 'title': 'Arrêter le DC choisi', 'text': 'Arrêter le DC d\'origine (il sera remplacé par sa '
         'restauration ; les autres DC restent en service).'},
        {'step': 3, 'title': 'Restaurer cartes déconnectées', 'text': 'Restaurer le point « à la place », cartes réseau '
         'déconnectées au démarrage. La VM restaurée reçoit un nouveau VM-Generation ID (restauration non autoritaire '
         'de l\'AD).'},
        {'step': 4, 'title': 'Démarrer en mode DSRM', 'text': 'Console de la VM :', 'command':
         'bcdedit /set {default} safeboot dsrepair & shutdown /r /t 0'},
        {'step': 5, 'title': 'Marquer l\'objet autoritaire', 'text': 'Ouvrir une session avec le compte DSRM, lancer '
         'ntdsutil puis taper les lignes suivantes une par une à son invite (le DN est lu par ntdsutil, pas par '
         'l\'invite de commandes) :',
         'command': f'ntdsutil\nactivate instance ntds\nauthoritative restore\n{cible}\nquit\nquit'},
        {'step': 6, 'title': 'Redémarrer normalement', 'text': 'Retirer le mode DSRM, reconnecter les cartes réseau :',
         'command': 'bcdedit /deletevalue {default} safeboot & shutdown /r /t 0'},
        {'step': 7, 'title': 'Liens arrière', 'text': 'Après la réplication, importer le fichier LDIF créé par ntdsutil '
         '(appartenances aux groupes) :', 'command': 'ldifde -i -k -f ar_<date>_links_' + (domaine or '<domaine>') + '.ldf'},
        {'step': 8, 'title': 'Contrôler', 'text': 'kastel vérifie dans le journal que l\'objet revient avec le même '
         'objectGUID et le même objectSid.'},
    ]


@jobs.register('restauration AD')
def run_restauration(ctx: jobs.Ctx) -> dict:
    p = ctx.params
    cred = reprendre_identifiants(_IDENTIFIANTS, ctx.id)
    if not cred:
        raise JournalError('identifiants du compte d\'écriture perdus (service redémarré ou plus de 15 min d\'attente) '
                           ': relancer la restauration')
    # le journal peut avoir jusqu'à une période de retard sur l'annuaire : lecture juste avant d'écrire, puis
    # l'empreinte du plan est recomparée (un changement légitime récent n'est jamais écrasé sans aperçu)
    try:
        synchro_exclusive(p['forest_id'])
    except Exception as e:  # noqa: BLE001 - sans lecture fraîche, pas d'écriture
        raise JournalError(f'lecture du journal avant écriture impossible : {e}') from None
    plan = plan_restauration(p['forest_id'], p['guid'], int(p['at']), p.get('attributes'))
    if plan['impossible']:
        raise JournalError(plan['impossible'])
    if empreinte_plan(plan) != p['ops_sha']:
        raise JournalError('l\'objet a changé depuis l\'aperçu : refaire l\'aperçu')
    c = json.loads(lire(p['forest_id'])['config'])
    conn = connexion(c, cred[0], cred[1], lecture_seule=False)
    try:
        if not conn.bound:
            raise JournalError('compte d\'écriture refusé par l\'annuaire')
        res = executer(conn, plan, ctx.log)
    finally:
        conn.unbind()
        cred = None
    db.audit(ctx.session['actor'], '-', 'ad.restaurer', plan['object']['dn'] or p['guid'],
             {'heure': p['at'], 'operations': len(res['done']), 'verifie': res['verified']['ok']})
    if not res['verified']['ok']:
        db.alert('warning', 'ad-journal', plan['object']['dn'] or p['guid'],
                 'restauration AD : valeurs relues différentes pour ' + ', '.join(res['verified']['mismatch']))
    return {**res, 'object': plan['object'], 'at': p['at']}


def empreinte_plan(plan: dict) -> str:
    return hashlib.sha256(json.dumps(plan['ops'], sort_keys=True).encode()).hexdigest()


def soumettre_restauration(fid: str, guid: str, at: int, attrs: list[str] | None, empreinte: str, user: str,
                           password: str, actor: str) -> str:
    lire(fid)
    if not COMPTE.fullmatch(user or '') or not password or len(password) > 500:
        raise JournalError('compte d\'écriture : UPN ou DN et mot de passe')
    plan = plan_restauration(fid, guid, at, attrs)
    if plan['impossible']:
        raise JournalError(plan['impossible'])
    if empreinte != empreinte_plan(plan):
        raise JournalError('l\'objet a changé depuis l\'aperçu : refaire l\'aperçu')
    if jobs.active_for(f'adr:{fid}:{guid}'):
        raise JournalError('restauration de cet objet déjà en cours')
    sid = jobs.submit('restauration AD', f'adr:{fid}:{guid}', (plan['object']['dn'] or guid)[:200], actor,
                      {'forest_id': fid, 'guid': guid, 'at': int(at), 'attributes': attrs, 'ops_sha': empreinte})
    garder_identifiants(_IDENTIFIANTS, sid, user, password)
    return sid


# ============================================================================================== auteur d'un changement
AD_AUTEUR = r"""$ErrorActionPreference = 'Stop'
$p = ConvertFrom-Json @'
{params}
'@
$ids = @(5136, 5137, 5139, 5141, 4728, 4729, 4732, 4733, 4756, 4757, 4738, 4742)
$debut = [DateTime]::SpecifyKind([DateTime]::new(1970,1,1).AddSeconds($p.from), 'Utc').ToLocalTime()
$fin = [DateTime]::SpecifyKind([DateTime]::new(1970,1,1).AddSeconds($p.to), 'Utc').ToLocalTime()
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $ids; StartTime = $debut; EndTime = $fin } -MaxEvents 5000 -ErrorAction SilentlyContinue)
$out = @()
foreach ($e in $ev) {
  $x = [xml]$e.ToXml(); $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
  $txt = ($d.Values -join ' ')
  if ($txt -like ('*' + $p.guid + '*') -or ($p.dn -and $txt -like ('*' + $p.dn + '*'))) {
    $out += [ordered]@{ id = $e.Id; time = [int][double]::Parse((Get-Date $e.TimeCreated.ToUniversalTime() -UFormat %s)); user = ($d['SubjectDomainName'] + '\' + $d['SubjectUserName']) }
  }
  if ($out.Count -ge 20) { break }
}
[Console]::Out.Write((@{ events = $out } | ConvertTo-Json -Compress -Depth 3))
"""
COMPTE_EV = re.compile(r'^[A-Za-z0-9 ._$@-]{0,64}\\[A-Za-z0-9 ._$@-]{1,104}$')


def lire_auteurs(texte: str) -> list[dict]:
    from .annuaire_dc import _json
    d = _json(texte)
    out = []
    for e in (d.get('events') or [])[:20]:
        u = str(e.get('user') or '')
        if not COMPTE_EV.fullmatch(u):
            continue
        try:
            out.append({'id': int(e['id']), 'time': int(e['time']), 'user': u})
        except (KeyError, TypeError, ValueError):
            continue
    return out


@jobs.register('auteur AD')
def run_auteur(ctx: jobs.Ctx) -> dict:
    """Changement sensible : compte qui l'a fait, lu dans le journal Sécurité du DC d'origine (événements 5136,
    4728…, stratégie « Audit Directory Service Changes » requise) par les VMware Tools."""
    from . import annuaire_dc, coherence, comptes_invites, vsphere
    from .sqllogs import script
    init()
    s = db.one('SELECT * FROM ad_sensitive WHERE id=?', (int(ctx.params['id']),))
    if not s:
        raise JournalError('changement inconnu')
    m = re.match(r'^CN=NTDS Settings,CN=([^,]{1,64}),', s['orig_dsa'] or '', re.IGNORECASE)
    if not m:
        raise JournalError('DC d\'origine inconnu (heure exacte non relue)')
    annuaire_dc.init()
    dc = db.one('SELECT d.vm_uuid, v.vcenter_id FROM ad_dc d JOIN vm v ON v.uuid=d.vm_uuid WHERE lower(d.name)=?',
                (m.group(1).lower(),))
    if not dc:
        raise JournalError(f'DC d\'origine {m.group(1)} absent de l\'inventaire kastel')
    c = vsphere.open_vc(dc['vcenter_id'])
    try:
        vm = c.vm_by_uuid(dc['vm_uuid'])
        auth = coherence.guest_auth(c, vm, None, True, 'ad', dc['vm_uuid'])
        if auth is None:
            raise JournalError(comptes_invites.absence(dc['vm_uuid'], True, 'ad'))
        body = script(AD_AUTEUR, {'guid': s['guid'], 'dn': (s['dn'] or '')[:300].replace("'", ''),
                                  'from': s['at'] - 300, 'to': s['at'] + 300})
        r = coherence.run_guest_script(c, vm, auth, True, body, 300, 'auteur AD', limite=1 << 20)
    finally:
        c.close()
    ev = lire_auteurs(r['output'])
    qui = sorted({e['user'] for e in ev})
    db.x('UPDATE ad_sensitive SET who=? WHERE id=?', (', '.join(qui)[:300] or 'aucun événement d\'audit trouvé', s['id']))
    return {'events': ev}


def soumettre_auteur(fid: str, sid: int, actor: str) -> str:
    init()
    s = db.one('SELECT * FROM ad_sensitive WHERE id=? AND forest_id=?', (int(sid), fid))
    if not s:
        raise JournalError('changement inconnu')
    return jobs.submit('auteur AD', f'adwho:{sid}', (s['dn'] or s['guid'])[:200], actor, {'id': int(sid)})


# ============================================================================================== planificateur
def synchro_exclusive(fid: str, attente: float = 300) -> dict:
    """Un tour de lecture hors du planificateur (jamais deux lectures de la même forêt en même temps)."""
    t0 = time.time()
    while True:
        with _verrou:
            if fid not in _en_cours:
                _en_cours.add(fid)
                break
        if time.time() - t0 > attente:
            raise JournalError('lecture du journal déjà en cours depuis trop longtemps')
        time.sleep(1)
    try:
        return synchroniser(fid)
    finally:
        with _verrou:
            _en_cours.discard(fid)


def _tour(fid: str) -> None:
    try:
        synchroniser(fid)
    except Exception as e:  # noqa: BLE001 - annuaire injoignable : alerte, nouvel essai au tour suivant
        db.x('UPDATE ad_forest SET last_sync=?, last_error=? WHERE id=?', (int(time.time()), str(e)[:500], fid))
        r = db.one('SELECT name, last_ok FROM ad_forest WHERE id=?', (fid,)) or {}
        if not r.get('last_ok') or time.time() - r['last_ok'] > 3600:
            db.alert('error', 'ad-journal', r.get('name') or fid, f'journal AD interrompu : {e}')
    finally:
        with _verrou:
            _en_cours.discard(fid)


def tick(now: float | None = None) -> list[str]:
    """Chaque minute : lecture des forêts dues, chacune dans son fil (les sessions de sauvegarde ne sont pas
    occupées par le journal)."""
    init()
    now = now or time.time()
    oublier_identifiants(_IDENTIFIANTS, now)
    lances = []
    for r in db.q('SELECT * FROM ad_forest'):
        c = json.loads(r['config'])
        if not c.get('enabled', True):
            continue
        if r['last_sync'] and now - r['last_sync'] < c['poll_minutes'] * 60 - 20:
            continue
        with _verrou:
            if r['id'] in _en_cours:
                continue
            _en_cours.add(r['id'])
        threading.Thread(target=_tour, args=(r['id'],), daemon=True, name=f'kastel-ad-{r["id"]}').start()
        lances.append(r['id'])
    return lances


def lancer_maintenant(fid: str, actor: str) -> None:
    lire(fid)
    with _verrou:
        if fid in _en_cours:
            raise JournalError('lecture déjà en cours')
        _en_cours.add(fid)
    db.audit(actor, '-', 'ad.journal.lire', fid)
    threading.Thread(target=_tour, args=(fid,), daemon=True, name=f'kastel-ad-{fid}').start()

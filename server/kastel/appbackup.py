"""Sauvegarde de l'application : fichier .kbak qui contient **tout l'état** de l'appliance kastel (norme commune des
applis, format binaire .kbak v1). Ce n'est pas le fichier de configuration kastel-config : la configuration décrit
une installation (réglages choisis, déclaratif) ; la sauvegarde remet l'appliance exactement dans son état.

Contenu (sous data/ dans l'archive) :
  data/kastel.db           copie de la base par l'API de sauvegarde SQLite (cohérente à chaud) : réglages, comptes,
                           jetons, OIDC/AD, vCenter, dépôts, nœuds kstore et leurs fonctions, SLA et affectations, VM,
                           module Reprise (niveaux et fenêtres d'interdiction dans les réglages, objectifs de reprise
                           des SLA, PCA et exceptions par VM, plans de reprise, dossiers relevés),
                           catalogue des points, index des fichiers, partages, sessions et leur journal, alertes,
                           journal d'audit chaîné ; la table des secrets y est vidée (secrets chiffrés avec la clé
                           locale de l'appliance)
  data/secrets.json        secrets en clair (mots de passe vCenter et des partages, phrases des dépôts, jetons d'API
                           et secrets CHAP des nœuds kstore, TOTP, secret OIDC, compte de liaison AD, clé des
                           sessions…), rechiffrés à la restauration avec la clé
                           locale de l'appliance qui restaure
  data/etc/…               certificat HTTPS et sa clé, carte de test, clé SSH et known_hosts de la destination SFTP
  data/repo-keys/<id>.json clés brutes des dépôts montés (« kastel repo export-key »)
  data/system.json         nom d'hôte, fuseau, NTP, réseau de management (repris seulement sur option)
Exclu : les données des dépôts (blocs, index et manifestes des points : leur propre protection), les montages et
fichiers de travail.

Format .kbak v1 (octets, dans l'ordre) :
  1. b"KBAK1\\n" ;
  2. en-tête JSON sur une ligne terminée par \\n : format, app, version, created, host, sha256 (archive tar.zst en
     clair), kdf (scrypt, log_n 18, r 8, p 1 depuis ksocle 0.5.0 ;
     log_n 15 encore lu, sel de 16 octets en base64), cipher (AES-256-GCM, nonce de 12 octets
     en base64) ;
  3. l'archive tar + zstd chiffrée AES-256-GCM (étiquette de 16 octets en fin), clé = scrypt(phrase de passe UTF-8,
     sel, N = 2^18 (2^15 avant ksocle 0.5.0, encore lu), r = 8, p = 1, 32 octets), données associées = les octets exacts de la ligne d'en-tête sans \\n ;
  4. dans le tar : manifest.json en premier ({"app","version","created","host","files":[{"path","size","sha256"}]})
     puis les éléments sous data/, dans l'ordre du manifeste.
Le chiffrement est fait au fil de l'eau (API Cipher de cryptography) : même résultat qu'AES-GCM en un bloc, sans
limite de taille en mémoire.

Destinations des sauvegardes planifiées : SMB 2/3 et NFS 4 (montés par l'appliance, root), SFTP (client OpenSSH,
mot de passe par SSH_ASKPASS ou clé de l'appliance), dépôt kastel (dossier kastel-appbackup/ à la racine du dépôt,
lisible depuis l'assistant d'une appliance neuve par l'export NFS du dépôt). Quotidienne à 02:00 par défaut,
rétention 14 fichiers. Tests unitaires : KASTEL_SIMULATION=1 remplace les montages et SFTP par des dossiers locaux.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time


from ksocle import kbak as _kbak
from ksocle.destinations import CONFIGURATION
from ksocle.erreurs import ErreurSauvegarde as _ErreurKbak

from . import __version__, adresses, administration, config, db, jobs, travaux

APP = 'kastel'
MAGIC = b'KBAK1\n'
EXTENSION = '.kbak'
LOG_N, R, P = _kbak.SCRYPT['log_n'], _kbak.SCRYPT['r'], _kbak.SCRYPT['p']   # écriture (ksocle 0.5.0 : N = 2^18)
PHRASE_MIN = 12
RETENTION_DEFAUT = 14
HEURE_DEFAUT = '02:00'
GARDER_AVANT = 5                      # sauvegardes automatiques faites avant une restauration, gardées sur place
GARDER_MANUEL = 3                     # sauvegardes manuelles gardées sur place pour le téléchargement
SOUS_DOSSIER_DEPOT = 'kastel-appbackup'
BLOC = 1 << 20
MAX_ENTETE = 64 * 1024
TYPES = ('smb', 'nfs', 'sftp', 'repo')
PORTS = {'smb': 445, 'nfs': 2049, 'sftp': 22}
SECRET_PHRASE = 'appbackup-passphrase'
SECRET_DEST = 'appbackup-dest-password'
EXCLUS_SECRETS = {'enroll-code', 'session.key'}     # propres à l'appliance qui restaure
SOCLE = 'socle:'                      # secrets de l'administration (<données>/secrets) dans secrets.json : socle:<nom>

_SECRET_SOCLE = re.compile(r'[a-z][a-z0-9-]{1,40}(?:\.[a-z]{1,8})?')
NOM_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.kbak$')
HOTE_RE = re.compile(r'^[A-Za-z0-9.:-]{1,253}$')
PARTAGE_RE = re.compile(r'^[A-Za-z0-9 $._-]{1,80}$')
EXPORT_RE = re.compile(r'^/[A-Za-z0-9._/-]{0,250}$')
CHEMIN_RE = re.compile(r'^[A-Za-z0-9 ._/-]{0,250}$')
USER_RE = re.compile(r'^[A-Za-z0-9 ._@\\-]{0,128}$')
HEURE_RE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d$')

_verrou_pause = threading.Lock()
_pause = threading.Event()            # restauration en cours : planificateur et sessions suspendus


class AppBackupError(RuntimeError):
    """Message français (les messages du serveur sont traduits par l'interface)."""


# ============================================================================================== chemins
def dossier(*p: str) -> str:
    d = os.path.join(config.VAR, 'appbackup', *p)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def etc_appbackup() -> str:
    return os.path.join(config.ETC, 'appbackup')


def en_pause() -> bool:
    return _pause.is_set()


# ============================================================================================== noms, versions
def maintenant() -> _dt.datetime:
    return _dt.datetime.now().astimezone()


def nom_hote() -> str:
    return socket.gethostname().split('.')[0] or 'appliance'


def nom_fichier(hote: str, created: str, version: str = __version__) -> str:
    """kastel-<nom d'hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak (heure locale de l'appliance)."""
    h = re.sub(r'[^A-Za-z0-9.-]+', '-', hote or 'appliance').strip('-.') or 'appliance'
    d = _dt.datetime.fromisoformat(created)
    return f'{APP}-{h}-{d.strftime("%Y%m%d-%H%M%S")}-v{version}{EXTENSION}'


def nom_valide(nom: str) -> str:
    if not isinstance(nom, str) or not NOM_RE.fullmatch(nom) or '..' in nom:
        raise AppBackupError('nom de fichier de sauvegarde invalide')
    return nom


def version_tuple(v: str) -> tuple:
    return _kbak.version_tuple(v)


def verifier_phrase(phrase: str | None) -> str:
    if not isinstance(phrase, str) or len(phrase) < PHRASE_MIN:
        raise AppBackupError(f'phrase de passe : {PHRASE_MIN} caractères minimum')
    return phrase


def deriver_cle(phrase: str, sel: bytes, log_n: int = LOG_N, r: int = R, p: int = P) -> bytes:
    return _kbak.deriver_cle(phrase, sel, log_n, r, p)


def sha256_fichier(chemin: str) -> str:
    return _kbak.sha256_fichier(chemin)


# ============================================================================================== format .kbak (ksocle)
# Écriture, lecture et contrôles du format viennent de ksocle.kbak (bibliothèque commune figée dans kastel/_vendor) ;
# kastel garde ses messages (traduits par l'interface) et sa racine de travail racine/data/….
_MESSAGES = {
    'magic': "ce fichier n'est pas une sauvegarde .kbak",
    'entete': 'en-tête de sauvegarde illisible',
    'phrase': 'phrase de passe incorrecte, ou fichier altéré',
    'tronque': 'fichier de sauvegarde incomplet (tronqué)',
}


@contextlib.contextmanager
def _format():
    """Erreurs de ksocle.kbak rendues en AppBackupError avec les messages de kastel."""
    try:
        yield
    except _ErreurKbak as e:
        if e.code in _MESSAGES:
            raise AppBackupError(_MESSAGES[e.code]) from None
        if e.code == 'integrite':
            raise AppBackupError(f"contrôle d'intégrité en échec : {e.params.get('detail', '')}") from None
        raise AppBackupError(e.message('fr').rstrip('.')) from None


def ecrire(sortie: str, racine: str, phrase: str, hote: str | None = None, version: str = __version__,
           created: str | None = None, app: str = APP) -> dict:
    """Archive racine/data/… dans le fichier chiffré sortie (écrit sous un nom temporaire puis renommé). Rend
    l'en-tête complété du nom et de la taille du fichier."""
    verifier_phrase(phrase)
    hote = hote or nom_hote()
    created = created or maintenant().isoformat(timespec='seconds')
    base = os.path.join(racine, 'data')
    elements = _kbak._elements(base) if os.path.isdir(base) else []
    manifest = {'app': app, 'version': version, 'created': created, 'host': hote,
                'files': [{'path': 'data/' + e['chemin'], 'size': e['taille'], 'sha256': e['sha256']}
                          for e in elements]}
    os.makedirs(os.path.dirname(os.path.abspath(sortie)), exist_ok=True)
    tmp, archive = sortie + '.partiel', sortie + '.tar.zst.partiel'
    try:
        with _format():
            _kbak.ecrire_archive(archive, manifest, [('data/' + e['chemin'], os.path.join(base, e['chemin']))
                                                     for e in elements])
            with open(tmp, 'wb') as out:
                os.fchmod(out.fileno(), 0o600)
                entete = _kbak.chiffrer(archive, out, manifest, phrase)
                out.flush()
                os.fsync(out.fileno())
        os.replace(tmp, sortie)
    finally:
        for f in (archive, tmp):
            if os.path.exists(f):
                os.unlink(f)
    return dict(entete, file=os.path.basename(sortie), size=os.path.getsize(sortie), items=len(elements))


def lire_entete(chemin: str) -> tuple[dict, bytes, int]:
    """En-tête lisible sans phrase de passe : (dict, octets exacts de la ligne, position du chiffré)."""
    with _format(), open(chemin, 'rb') as f:
        e, ligne = _kbak.lire_entete_flux(f)
        return e, ligne, f.tell()


def controler_entete(e: dict, app: str = APP, installee: str = __version__) -> None:
    if e['app'] != app:
        raise AppBackupError(f'cette sauvegarde vient de {e["app"]}, pas de {app}')
    try:                        # numéro et génération des numéros (ksocle.version)
        _kbak.verifier_compatibilite(e, app, installee)
    except _ErreurKbak:
        raise AppBackupError(f'sauvegarde de la version {e["version"]}, plus récente que la version installée '
                               f'{installee} : mettre l\'appliance à jour d\'abord') from None
    k = e['kdf']
    if not all(type(k.get(x)) is int for x in ('log_n', 'r', 'p')) or \
            (k['log_n'], k['r'], k['p']) not in _kbak.SCRYPT_ADMIS:
        raise AppBackupError('paramètres scrypt hors norme (N = 2^18 ou 2^15, r = 8, p = 1)')


def ouvrir(chemin: str, phrase: str, dest: str, app: str = APP, installee: str = __version__) -> tuple[dict, dict]:
    """Contrôle et extrait le fichier dans dest/data (dest vide) : magique, appli, version, déchiffrement (phrase
    fausse ou fichier altéré : refus), empreinte de l'archive, manifeste en tête et identique à l'en-tête, taille et
    sha256 de chaque élément, aucun élément hors manifeste. Rend (en-tête, manifeste)."""
    e, _, _ = lire_entete(chemin)
    controler_entete(e, app, installee)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    with _format():
        e, manifest = _kbak.ouvrir(chemin, phrase or '', os.path.join(dest, 'data'))
    return e, manifest


# ============================================================================================== collecte de l'état
def _copier_sqlite(source: str, cible: str) -> None:
    src = sqlite3.connect(f'file:{source}?mode=ro', uri=True, timeout=30)
    dst = sqlite3.connect(cible)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _copier(src: str, dst: str) -> bool:
    if not os.path.isfile(src):
        return False
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)
    return True


def secrets_socle() -> dict[str, str]:
    """Secrets de l'administration (OIDC, liaison AD, e-mail) gardés en fichiers par le socle commun."""
    d = os.path.join(os.path.dirname(os.path.abspath(config.DB)), 'secrets')
    return {n: administration.secret(n) for n in (sorted(os.listdir(d)) if os.path.isdir(d) else [])
            if n not in EXCLUS_SECRETS and _SECRET_SOCLE.fullmatch(n) and administration.secret(n)}


def _remettre_secrets(sec: dict) -> None:
    """Secrets de la sauvegarde : ceux de kastel rechiffrés avec la clé locale, ceux de l'administration en fichiers. Une
    sauvegarde d'une version d'avant n'en a pas : la reprise les tire de ses anciens secrets."""
    acces = administration.service().acces
    for n in secrets_socle():
        acces.effacer_secret(n)
    with db._wlock:
        db.x('DELETE FROM secret')
        for k, v in sec.items():
            if k.startswith(SOCLE):
                if _SECRET_SOCLE.fullmatch(k[len(SOCLE):]) and k[len(SOCLE):] not in EXCLUS_SECRETS:
                    acces.ecrire_secret(k[len(SOCLE):], v)
            elif k not in EXCLUS_SECRETS:
                db.write_secret(k, v)


def collecter(racine: str, session_id: str | None = None, log=None) -> dict:
    """Prépare racine/data/… (tout l'état). La session qui fait la sauvegarde est marquée réussie dans la copie :
    restaurée, elle porte le nom du fichier produit."""
    log = log or (lambda m: None)
    d = os.path.join(racine, 'data')
    os.makedirs(os.path.join(d, 'etc'), mode=0o700, exist_ok=True)
    base = os.path.join(d, 'kastel.db')
    _copier_sqlite(config.DB, base)
    c = sqlite3.connect(base)
    try:
        c.execute('PRAGMA secure_delete=ON')
        c.execute('DELETE FROM secret')
        if session_id:
            c.execute("UPDATE session SET state='réussie', progress=1, ended=?, error=NULL WHERE id=?",
                      (int(time.time()), session_id))
        c.commit()
        c.execute('PRAGMA journal_mode=DELETE')
    finally:
        c.close()
    sec, illisibles = {}, []
    for r in db.q('SELECT k FROM secret ORDER BY k'):
        if r['k'] in EXCLUS_SECRETS:
            continue
        try:
            sec[r['k']] = db.read_secret(r['k'])
        except Exception:  # noqa: BLE001 - secret illisible avec la clé locale : signalé, la sauvegarde continue
            illisibles.append(r['k'])
    for n, v in secrets_socle().items():
        sec[SOCLE + n] = v
    if illisibles:
        log('secrets illisibles avec la clé locale, non sauvegardés : ' + ', '.join(illisibles))
    with open(os.path.join(d, 'secrets.json'), 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(sec, f, ensure_ascii=False, sort_keys=True)
    fichiers = []
    for src, nom in ((config.TLS_CERT, 'tls.crt'), (config.TLS_KEY, 'tls.key'),
                     (os.path.join(config.ETC, 'lab-iface'), 'lab-iface')):
        if _copier(src, os.path.join(d, 'etc', nom)):
            fichiers.append(nom)
    ea = etc_appbackup()
    if os.path.isdir(ea):
        for n in sorted(os.listdir(ea)):
            if _copier(os.path.join(ea, n), os.path.join(d, 'etc', 'appbackup', n)):
                fichiers.append('appbackup/' + n)
    cles = []
    if not config.SIMULATION:
        from . import engine, repos
        for rp in db.q('SELECT * FROM repository ORDER BY name'):
            if not repos.mounted(engine.repo_path(rp)):
                log(f'dépôt {rp["name"]} non monté : clé brute non exportée (phrase de passe sauvegardée)')
                continue
            out = os.path.join(d, 'repo-keys', rp['id'] + '.json')
            os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
            try:
                engine.run(rp, ['repo', 'export-key', '--out', out], timeout=300)
                cles.append(rp['name'])
            except Exception as er:  # noqa: BLE001 - la phrase de passe reste sauvegardée dans secrets.json
                log(f'clé brute du dépôt {rp["name"]} non exportée : {er}')
                if os.path.exists(out):
                    os.unlink(out)
    from . import configfile, systeme
    sysinfo = {'hostname': nom_hote(), 'version': __version__,
               'config_network': configfile.current_network(),
               'network': systeme.reseau_courant()}
    with open(os.path.join(d, 'system.json'), 'w', encoding='utf-8') as f:
        json.dump(sysinfo, f, ensure_ascii=False, sort_keys=True, indent=1)
    return {'secrets': len(sec), 'files': fichiers, 'repo_keys': cles}


def resume_base(chemin: str) -> dict:
    """Comptes de la base (aperçu avant restauration)."""
    c = sqlite3.connect(f'file:{chemin}?mode=ro', uri=True)
    c.row_factory = sqlite3.Row
    out = {}
    try:
        neuve = bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='socle_comptes'").fetchone())
        for k, sql in (('local_users', f'SELECT COUNT(*) FROM {"socle_comptes" if neuve else "local_user"}'),
                       ('tokens', f'SELECT COUNT(*) FROM {"socle_jetons" if neuve else "api_token"}'),
                       ('vcenters', 'SELECT COUNT(*) FROM vcenter'),
                       ('repositories', 'SELECT COUNT(*) FROM repository'),
                       ('slas', 'SELECT COUNT(*) FROM sla'),
                       ('assignments', 'SELECT COUNT(*) FROM sla_assignment'),
                       ('vms', 'SELECT COUNT(*) FROM vm'),
                       ('shares', 'SELECT COUNT(*) FROM share'),
                       ('kstore_nodes', 'SELECT COUNT(*) FROM kstore_node'),
                       ('recovery_plans', 'SELECT COUNT(*) FROM reprise_plan'),
                       ('points', 'SELECT COUNT(*) FROM point WHERE forgotten IS NULL'),
                       ('file_entries', 'SELECT COUNT(*) FROM file_entry'),
                       ('sessions', 'SELECT COUNT(*) FROM session'),
                       ('alerts', 'SELECT COUNT(*) FROM alert'),
                       ('audit', f'SELECT COUNT(*) FROM {"socle_audit" if neuve else "audit"}')):
            try:
                out[k] = c.execute(sql).fetchone()[0]
            except sqlite3.Error:
                out[k] = None
        out['repository_names'] = [r[0] for r in c.execute('SELECT name FROM repository ORDER BY name')]
        out['vcenter_hosts'] = [r[0] for r in c.execute('SELECT host FROM vcenter ORDER BY host')]
        out['admins'] = [r[0] for r in c.execute("SELECT utilisateur FROM socle_comptes WHERE role='admin' ORDER BY 1" if neuve
                                                 else "SELECT username FROM local_user WHERE role='admin' AND disabled=0 ORDER BY 1")]
        for k in ('oidc', 'ad'):
            r = c.execute('SELECT valeur FROM socle_reglages WHERE cle=?' if neuve else 'SELECT v FROM setting WHERE k=?',
                          (k,)).fetchone()
            out[k] = bool(r and json.loads(r[0]).get('actif' if neuve else 'enabled'))
        r = c.execute('SELECT MAX(created) FROM point').fetchone()
        out['last_point'] = r[0] if r else None
    finally:
        c.close()
    return out


def creer(sortie_dir: str, phrase: str, session_id: str | None = None, log=None) -> dict:
    """Collecte et écrit un .kbak dans sortie_dir ; rend l'en-tête complété (file, size, items, collected)."""
    log = log or (lambda m: None)
    created = maintenant().isoformat(timespec='seconds')
    nom = nom_fichier(nom_hote(), created)
    t = tempfile.mkdtemp(dir=dossier(), prefix='.collecte-')
    try:
        info = collecter(t, session_id, log)
        r = ecrire(os.path.join(sortie_dir, nom), t, phrase, created=created)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    r['collected'] = info
    return r


# ============================================================================================== réglages
def reglages() -> dict:
    s = db.get_setting('appbackup', None) or {}
    return {'enabled': bool(s.get('enabled')), 'time': s.get('time') or HEURE_DEFAUT,
            'retention': int(s.get('retention') or RETENTION_DEFAUT), 'destination': s.get('destination')}


def etat() -> dict:
    return db.get_setting('appbackup-etat', None) or {}


def _etat_maj(**kw) -> dict:
    e = etat()
    e.update(kw)
    db.set_setting('appbackup-etat', e)
    return e


def valider_destination(d: dict | None) -> dict:
    if not isinstance(d, dict) or d.get('type') not in TYPES:
        raise AppBackupError('destination : smb, nfs, sftp ou repo')
    t = d['type']
    path = (d.get('path') or '').strip().strip('/')
    if not CHEMIN_RE.fullmatch(path) or '..' in path.split('/'):
        raise AppBackupError('dossier de la destination invalide')
    out = {'type': t, 'path': path}
    if t == 'repo':
        rid = d.get('repository_id') or ''
        if not db.one('SELECT 1 FROM repository WHERE id=?', (rid,)):
            raise AppBackupError('dépôt inconnu')
        out['repository_id'] = rid
        return out
    server = (d.get('server') or '').strip()
    if not HOTE_RE.fullmatch(server):
        raise AppBackupError('serveur de la destination invalide')
    out['server'] = server
    if t == 'smb':
        share = (d.get('share') or '').strip().strip('/\\')
        if not PARTAGE_RE.fullmatch(share):
            raise AppBackupError('nom du partage SMB invalide')
        v = str(d.get('version') or '3.0')
        if v not in ('2.0', '2.1', '3.0', '3.1.1'):
            raise AppBackupError('version SMB : 2.0, 2.1, 3.0 ou 3.1.1')
        user, dom = (d.get('username') or '').strip(), (d.get('domain') or '').strip()
        if not USER_RE.fullmatch(user) or not USER_RE.fullmatch(dom):
            raise AppBackupError('compte SMB invalide')
        out.update(share=share, version=v, username=user, domain=dom)
    elif t == 'nfs':
        export = (d.get('export') or '').strip()
        if not EXPORT_RE.fullmatch(export) or '..' in export.split('/'):
            raise AppBackupError('export NFS invalide')
        out['export'] = export
    else:
        user = (d.get('username') or '').strip()
        if not re.fullmatch(r'^[a-z_][A-Za-z0-9._-]{0,63}$', user):
            raise AppBackupError('compte SFTP invalide')
        try:
            port = int(d.get('port') or 22)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            raise AppBackupError('port SFTP invalide')
        auth_ = d.get('auth') or 'password'
        if auth_ not in ('password', 'key'):
            raise AppBackupError('authentification SFTP : password ou key')
        out.update(username=user, port=port, auth=auth_)
    return out


MDP_A_RESSAISIR = 'serveur ou compte de la destination modifié : ressaisir le mot de passe'


def _mot_de_passe_requis(d: dict | None) -> bool:
    return bool(d) and (d['type'] == 'smb' or d['type'] == 'sftp' and d['auth'] == 'password')


def _secret_d_une_autre(d: dict | None) -> bool:
    """Un mot de passe est enregistré, pour un autre serveur ou un autre compte que ceux de `d` : jamais envoyé."""
    c = reglages()['destination']
    return bool(d) and bool(db.read_secret(SECRET_DEST)) and (
        not c or any(d.get(k) != c.get(k) for k in ('type', 'server', 'port', 'username', 'domain')))


def poser_reglages(b: dict, acteur: str) -> dict:
    cur = reglages()
    enabled = cur['enabled'] if b.get('enabled') is None else bool(b['enabled'])
    heure = b.get('time') or cur['time']
    if not HEURE_RE.fullmatch(heure):
        raise AppBackupError('heure : HH:MM (24 h)')
    try:
        ret = int(b.get('retention') or cur['retention'])
    except (TypeError, ValueError):
        ret = 0
    if not 1 <= ret <= 365:
        raise AppBackupError('rétention : 1 à 365 fichiers')
    dest = valider_destination(b['destination']) if b.get('destination') else cur['destination']
    if not b.get('destination_password') and _secret_d_une_autre(dest):
        if _mot_de_passe_requis(dest):
            raise AppBackupError(MDP_A_RESSAISIR)
        db.delete_secret(SECRET_DEST)
    if b.get('passphrase'):
        db.write_secret(SECRET_PHRASE, verifier_phrase(b['passphrase']))
    if b.get('destination_password') is not None:
        if not adresses.une_ligne(b['destination_password']):
            raise AppBackupError('mot de passe de la destination : une seule ligne, sans caractère de contrôle')
        if b['destination_password']:
            db.write_secret(SECRET_DEST, b['destination_password'])
        else:
            db.delete_secret(SECRET_DEST)
    if enabled:
        if not dest:
            raise AppBackupError('sauvegarde planifiée : choisir une destination')
        if not db.read_secret(SECRET_PHRASE):
            raise AppBackupError('sauvegarde planifiée : phrase de passe à définir')
    s = {'enabled': enabled, 'time': heure, 'retention': ret, 'destination': dest}
    db.set_setting('appbackup', s)
    if enabled and (not cur['enabled'] or heure != cur['time']):
        # planification activée ou heure changée : le créneau du jour déjà passé n'est pas rattrapé tout de suite
        now = time.time()
        slot = _creneau(heure, now)
        if slot <= now and etat().get('last_slot', 0) < slot:
            _etat_maj(last_slot=int(slot))
    db.audit(acteur, '-', 'appbackup.reglages', (dest or {}).get('type', '-'),
             {'enabled': enabled, 'time': heure, 'retention': ret,
              'destination': {k: v for k, v in (dest or {}).items()}})
    return public()


def prochaine(now: float | None = None) -> int | None:
    s = reglages()
    if not s['enabled']:
        return None
    now = now or time.time()
    slot = _creneau(s['time'], now)
    if slot <= now and etat().get('last_slot', 0) >= slot:
        slot = _creneau(s['time'], now + 86400)
    return int(slot)


def _creneau(heure: str, now: float) -> float:
    hh, mm = map(int, heure.split(':'))
    lt = time.localtime(now)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))


def public() -> dict:
    s = reglages()
    return {**s, 'passphrase_set': bool(db.read_secret(SECRET_PHRASE)),
            'destination_password_set': bool(db.read_secret(SECRET_DEST)),
            'state': etat(), 'next': prochaine(), 'local': fichiers_locaux(),
            'ssh_public_key': cle_publique(), 'ports': PORTS}


def resume_tableau() -> dict:
    """Tuile du tableau de bord (lecture seule) : planification, dernière réussite, dernier échec."""
    s, e = reglages(), etat()
    return {'enabled': s['enabled'], 'time': s['time'], 'destination': (s['destination'] or {}).get('type'),
            'last_ok': e.get('last_ok'), 'last_file': e.get('last_file'), 'last_size': e.get('last_size'),
            'last_error': e.get('last_error'), 'last_error_at': e.get('last_error_at'), 'next': prochaine()}


# ============================================================================================== fichiers locaux
def fichiers_locaux() -> list[dict]:
    out = []
    for sous, origine in (('manuel', 'manual'), ('avant-restauration', 'pre-restore')):
        d = dossier(sous)
        for n in sorted(os.listdir(d), reverse=True):
            if NOM_RE.fullmatch(n):
                st = os.stat(os.path.join(d, n))
                out.append({'name': n, 'size': st.st_size, 'mtime': int(st.st_mtime), 'origin': origine})
    return out


def chemin_local(nom: str) -> str:
    nom_valide(nom)
    for sous in ('manuel', 'avant-restauration', 'depot'):
        p = os.path.join(dossier(sous), nom)
        if os.path.isfile(p):
            return p
    raise AppBackupError('fichier de sauvegarde inconnu')


def _elaguer(d: str, garder: int) -> list[str]:
    noms = sorted((n for n in os.listdir(d) if NOM_RE.fullmatch(n)),
                  key=lambda n: os.stat(os.path.join(d, n)).st_mtime, reverse=True)
    for n in noms[garder:]:
        os.unlink(os.path.join(d, n))
    return noms[garder:]


def supprimer_local(nom: str, acteur: str) -> None:
    p = chemin_local(nom)
    os.unlink(p)
    db.audit(acteur, '-', 'appbackup.supprimer', nom)


# ============================================================================================== destinations
def cle_publique() -> str | None:
    try:
        with open(os.path.join(etc_appbackup(), 'id_ed25519.pub')) as f:
            return f.read().strip()
    except OSError:
        return None


def generer_cle(acteur: str) -> str:
    d = etc_appbackup()
    os.makedirs(d, mode=0o700, exist_ok=True)
    k = os.path.join(d, 'id_ed25519')
    for p in (k, k + '.pub'):
        if os.path.exists(p):
            os.unlink(p)
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'kastel-appbackup@{nom_hote()}', '-f', k],
                   check=True, capture_output=True, timeout=30)
    db.audit(acteur, '-', 'appbackup.cle_ssh', 'id_ed25519')
    return cle_publique()


def _run(cmd: list[str], timeout: int = 120, env: dict | None = None, inp: str | None = None) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, input=inp)
    except subprocess.TimeoutExpired:
        raise AppBackupError(f'destination injoignable ou refusée : pas de réponse en {timeout} s') from None
    if r.returncode:
        raise AppBackupError('destination injoignable ou refusée : ' +
                               ((r.stderr or r.stdout).strip().splitlines() or [f'code {r.returncode}'])[-1][:300])
    return r.stdout


def _libelle(d: dict) -> str:
    t = d['type']
    sous = ('/' + d['path']) if d.get('path') else ''
    if t == 'smb':
        return f'\\\\{d["server"]}\\{d["share"]}' + sous.replace('/', '\\')
    if t == 'nfs':
        return f'{d["server"]}:{d["export"]}{sous}'
    if t == 'sftp':
        return f'sftp://{d["username"]}@{d["server"]}:{d["port"]}/{d.get("path") or ""}'
    r = db.one('SELECT name FROM repository WHERE id=?', (d.get('repository_id'),))
    return f'{r["name"] if r else d.get("repository_id")}/{SOUS_DOSSIER_DEPOT}{sous}'


class Destination:
    """Accès à une destination : envoyer, lister, récupérer, supprimer des fichiers .kbak."""

    motif = NOM_RE

    def __init__(self, d: dict, password: str | None = None):
        self.d = d
        self.pw = password if password is not None else (db.read_secret(SECRET_DEST) or '')
        if not adresses.une_ligne(self.pw):       # recopié dans le fichier d'identifiants du montage
            raise AppBackupError('mot de passe de la destination : une seule ligne, sans caractère de contrôle')
        self.libelle = _libelle(d)

    def nom_valide(self, nom: str) -> None:
        if not isinstance(nom, str) or not self.motif.fullmatch(nom) or '..' in nom:
            raise AppBackupError('nom de fichier de sauvegarde invalide')

    # ------------------------------------------------------------------ montage (SMB, NFS, dépôt)
    @contextlib.contextmanager
    def dossier(self, ecriture: bool = True):
        d = self.d
        if d['type'] == 'repo':
            from . import repos
            racine = repos.mount(repos.get(d['repository_id']))
            p = os.path.join(racine, SOUS_DOSSIER_DEPOT, *([d['path']] if d.get('path') else []))
            os.makedirs(p, mode=0o700, exist_ok=True)
            yield p
            return
        if config.SIMULATION:
            p = os.path.join(config.VAR, 'simulation-destinations', d['type'], d['server'],
                             (d.get('share') or d.get('export') or '').strip('/'), d.get('path') or '')
            os.makedirs(p, exist_ok=True)
            yield p
            return
        m = tempfile.mkdtemp(dir=dossier(), prefix='.montage-')
        monte = False
        try:
            if d['type'] == 'smb':
                fd, cred = tempfile.mkstemp(dir=dossier(), prefix='.cred-')
                with os.fdopen(fd, 'w') as f:
                    f.write(f'username={d["username"]}\npassword={self.pw}\n' +
                            (f'domain={d["domain"]}\n' if d.get('domain') else ''))
                try:
                    _run(['mount', '-t', 'cifs', '-o', ','.join(['rw' if ecriture else 'ro', f'vers={d["version"]}',
                                                                  f'credentials={cred}', 'noperm', 'nobrl',
                                                                  'file_mode=0600', 'dir_mode=0700']),
                          f'//{d["server"]}/{d["share"]}', m], timeout=90)
                finally:
                    os.unlink(cred)
            else:
                err = None
                for v in ('4.2', '4.1', '4'):
                    try:
                        _run(['mount', '-t', 'nfs', '-o', f'{"rw" if ecriture else "ro"},vers={v},soft,timeo=150,'
                              'retrans=3', f'{d["server"]}:{d["export"]}', m], timeout=90)
                        err = None
                        break
                    except AppBackupError as e:
                        err = e
                        if 'pas de réponse' in str(e):   # serveur muet : inutile d'essayer les autres versions
                            break
                if err:
                    raise err
            monte = True
            p = os.path.join(m, *(d['path'].split('/') if d.get('path') else []))
            if ecriture:
                os.makedirs(p, exist_ok=True)
            yield p
        finally:
            if monte:
                subprocess.run(['umount', m], capture_output=True, timeout=120)
                if os.path.ismount(m):
                    subprocess.run(['umount', '-l', m], capture_output=True, timeout=60)
            with contextlib.suppress(OSError):
                os.rmdir(m)

    # ------------------------------------------------------------------ SFTP (client OpenSSH)
    def _sftp(self, commandes: list[str], timeout: int = 600) -> str:
        d = self.d
        ea = etc_appbackup()
        os.makedirs(ea, mode=0o700, exist_ok=True)
        kh = os.path.join(ea, 'known_hosts')
        opts = ['-o', f'UserKnownHostsFile={kh}', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=20',
                '-o', 'ServerAliveInterval=15', '-o', 'LogLevel=ERROR', '-P', str(d['port'])]
        env = dict(os.environ)
        askpass = None
        if d['auth'] == 'key':
            k = os.path.join(ea, 'id_ed25519')
            if not os.path.exists(k):
                raise AppBackupError('clé SSH de l\'appliance absente : la générer d\'abord')
            opts += ['-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-i', k]
        else:
            # mot de passe par SSH_ASKPASS (jamais sur la ligne de commande) ; BatchMode=no placé avant -b, qui
            # ajoute lui-même BatchMode=yes (ssh garde la première valeur lue)
            run = _dossier_run()                 # /run (RAM, 0700) : le disque de données est monté noexec
            fd, askpass = tempfile.mkstemp(dir=run, prefix='.askpass-')
            fdp, pwf = tempfile.mkstemp(dir=run, prefix='.pw-')
            with os.fdopen(fdp, 'w') as f:
                f.write(self.pw)
            with os.fdopen(fd, 'w') as f:
                f.write(f'#!/bin/sh\nexec cat {pwf}\n')
            os.chmod(askpass, 0o700)
            env.update(SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE='force', DISPLAY=env.get('DISPLAY', ':0'))
            opts += ['-o', 'BatchMode=no', '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,'
                     'keyboard-interactive', '-o', 'NumberOfPasswordPrompts=1']
        try:
            return _run(['sftp'] + opts + ['-b', '-', f'{d["username"]}@{d["server"]}'], timeout=timeout, env=env,
                        inp='\n'.join(commandes) + '\n')
        finally:
            if askpass:
                os.unlink(askpass)
                os.unlink(pwf)

    def _q(self, nom: str = '') -> str:
        p = '/'.join(x for x in ((self.d.get('path') or ''), nom) if x)
        return '"' + (p or '.') + '"'

    def _mkdir_sftp(self) -> list[str]:
        out, acc = [], ''
        for part in (self.d.get('path') or '').split('/'):
            if part:
                acc = f'{acc}/{part}' if acc else part
                out.append(f'-mkdir "{acc}"')
        return out

    # ------------------------------------------------------------------ opérations
    def envoyer(self, local: str, nom: str) -> None:
        self.nom_valide(nom)
        if self.d['type'] == 'sftp' and not config.SIMULATION:
            part = f'.{nom}.partiel'
            self._sftp(self._mkdir_sftp() + [f'-rm {self._q(part)}', f'put "{local}" {self._q(part)}',
                                            f'rename {self._q(part)} {self._q(nom)}'], timeout=3600)
            return
        with self.dossier() as p:
            tmp = os.path.join(p, f'.{nom}.partiel')
            with open(local, 'rb') as s, open(tmp, 'wb') as o:
                shutil.copyfileobj(s, o, BLOC)
                o.flush()
                os.fsync(o.fileno())
            os.replace(tmp, os.path.join(p, nom))

    def lister(self) -> list[dict]:
        if self.d['type'] == 'sftp' and not config.SIMULATION:
            out = self._sftp(self._mkdir_sftp() + [f'ls -ln {self._q()}'], timeout=120)
            res = []
            for l in out.splitlines():
                c = l.split()
                if len(c) >= 9 and c[0].startswith('-') and self.motif.fullmatch(c[-1].split('/')[-1]):
                    res.append({'name': c[-1].split('/')[-1], 'size': int(c[4]), 'mtime': None})
            return sorted(res, key=lambda x: x['name'], reverse=True)
        with self.dossier(ecriture=False) as p:
            if not os.path.isdir(p):
                return []
            res = []
            for n in os.listdir(p):
                if self.motif.fullmatch(n):
                    st = os.stat(os.path.join(p, n))
                    res.append({'name': n, 'size': st.st_size, 'mtime': int(st.st_mtime)})
            return sorted(res, key=lambda x: x['name'], reverse=True)

    def recuperer(self, nom: str, local: str) -> None:
        self.nom_valide(nom)
        if self.d['type'] == 'sftp' and not config.SIMULATION:
            self._sftp([f'get {self._q(nom)} "{local}"'], timeout=3600)
            return
        with self.dossier(ecriture=False) as p:
            src = os.path.join(p, nom)
            if not os.path.isfile(src):
                raise AppBackupError('fichier de sauvegarde inconnu')
            shutil.copyfile(src, local)

    def supprimer(self, noms: list[str]) -> None:
        if not noms:
            return
        for n in noms:
            self.nom_valide(n)
        if self.d['type'] == 'sftp' and not config.SIMULATION:
            self._sftp([f'rm {self._q(n)}' for n in noms])
            return
        with self.dossier() as p:
            for n in noms:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(p, n))

    def elaguer(self, garder: int) -> list[str]:
        """Rétention : garde les `garder` fichiers kastel les plus récents (ordre du nom : date de création)."""
        prefixe = f'{APP}-{re.sub(r"[^A-Za-z0-9.-]+", "-", nom_hote())}-'      # fichiers de cette appliance
        noms = [f['name'] for f in self.lister() if f['name'].startswith(prefixe)]
        noms.sort(key=_cle_tri, reverse=True)
        trop = noms[garder:]
        self.supprimer(trop)
        return trop

    def tester(self) -> dict:
        t0 = time.time()
        essai = f'essai-ecriture-{secrets.token_hex(4)}.kbak'
        with tempfile.NamedTemporaryFile(dir=dossier(), prefix='.essai-') as f:
            f.write(b'kastel : essai d\'ecriture de la destination\n')
            f.flush()
            self.envoyer(f.name, essai)
        noms = [x['name'] for x in self.lister()]
        if essai not in noms:
            raise AppBackupError('destination : fichier d\'essai écrit mais absent de la liste')
        self.supprimer([essai])
        out = {'ok': True, 'ms': int((time.time() - t0) * 1000), 'files': len([n for n in noms if n != essai]),
               'destination': self.libelle}
        if self.d['type'] == 'sftp':
            out['host_key'] = empreinte_hote(self.d)
        return out


class DestinationConfigurations(Destination):
    """Copies de la configuration signée de l'appliance, à côté des sauvegardes de kastel (ksocle.admin.ctl, config-destination)."""
    motif = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,200}' + re.escape(CONFIGURATION) + '$')

    def envoyer(self, local, nom: str) -> None:
        super().envoyer(str(local), nom)

    def recuperer(self, nom: str, local) -> None:
        super().recuperer(nom, str(local))

    def lister(self) -> list[dict]:
        return [{'nom': x['name'], 'taille': x['size'], 'ts': x['mtime']} for x in super().lister()]

    def supprimer(self, nom: str) -> None:
        super().supprimer([nom])


def _cle_tri(nom: str) -> str:
    m = re.search(r'-(\d{8}-\d{6})-v', nom)
    return m.group(1) if m else nom


def empreinte_hote(d: dict) -> str | None:
    kh = os.path.join(etc_appbackup(), 'known_hosts')
    if not os.path.exists(kh) or config.SIMULATION:
        return None
    nom = d['server'] if int(d.get('port') or 22) == 22 else f'[{d["server"]}]:{d["port"]}'
    r = subprocess.run(['ssh-keygen', '-l', '-F', nom, '-f', kh], capture_output=True, text=True, timeout=10)
    m = re.search(r'(SHA256:\S+)', r.stdout)
    return m.group(1) if m else None


def destination_courante(d: dict | None = None, password: str | None = None) -> Destination:
    if d is None:
        d = reglages()['destination']
        if not d:
            raise AppBackupError('aucune destination réglée')
    else:
        d = valider_destination(d)
        if password is None and _secret_d_une_autre(d):
            if _mot_de_passe_requis(d):
                raise AppBackupError(MDP_A_RESSAISIR)
            password = ''
    return Destination(d, password)


# ============================================================================================== sessions
@jobs.register('sauvegarde-appli')
def run_session(ctx: jobs.Ctx) -> dict:
    prm = ctx.params
    phrase = prm.get('_phrase') or db.read_secret(SECRET_PHRASE)
    if prm.get('_phrase'):
        db.x('UPDATE session SET params=? WHERE id=?', (json.dumps({k: v for k, v in prm.items() if k != '_phrase'}),
                                                       ctx.id))
    if not phrase:
        raise AppBackupError('phrase de passe de la sauvegarde de l\'application non définie')
    vers_dest = bool(prm.get('destination'))
    s = reglages()
    t0 = time.time()
    try:
        ctx.log('collecte de l\'état : base (API de sauvegarde SQLite), secrets, certificats, clés')
        ctx.progress(0.05)
        sortie = dossier('manuel') if not vers_dest else dossier('envoi')
        r = creer(sortie, phrase, ctx.id, ctx.log)
        ctx.log(f'fichier {r["file"]} : {r["size"]} octets, {r["items"]} éléments, {r["collected"]["secrets"]} '
                'secrets')
        ctx.progress(0.6)
        local = os.path.join(sortie, r['file'])
        res = {'file': r['file'], 'size': r['size'], 'sha256': r['sha256'], 'items': r['items']}
        if vers_dest:
            dest = destination_courante()
            try:
                ctx.log(f'envoi vers {dest.libelle}')
                dest.envoyer(local, r['file'])
                ctx.progress(0.9)
                retires = dest.elaguer(s['retention'])
                if retires:
                    ctx.log(f'rétention ({s["retention"]} fichiers) : {len(retires)} ancien(s) fichier(s) supprimé(s)')
            finally:
                os.unlink(local)
            res['destination'] = dest.libelle
        else:
            _elaguer(sortie, GARDER_MANUEL)
            res['download'] = r['file']
        _etat_maj(last_ok=int(time.time()), last_file=r['file'], last_size=r['size'],
                  last_destination=res.get('destination'), last_error=None, last_duration=round(time.time() - t0, 1))
        db.x("UPDATE alert SET acked=1 WHERE kind='appbackup' AND acked=0")
        db.audit(ctx.session['actor'], '-', 'appbackup.creer', r['file'],
                 {'destination': res.get('destination'), 'taille': r['size'], 'sha256': r['sha256']})
        return res
    except Exception as e:
        _etat_maj(last_error=str(e)[:500], last_error_at=int(time.time()))
        db.audit(ctx.session['actor'], '-', 'appbackup.creer', '-', {'erreur': str(e)[:300]}, result='échec')
        db.alert('error', 'appbackup', 'kastel', f'sauvegarde de l\'application en échec : {e}')
        raise


def submit(acteur: str, vers_destination: bool, phrase: str | None = None) -> str:
    if jobs.active_for('appbackup'):
        raise AppBackupError('une sauvegarde de l\'application est déjà en cours')
    if phrase:
        verifier_phrase(phrase)
    elif not db.read_secret(SECRET_PHRASE):
        raise AppBackupError('phrase de passe de la sauvegarde de l\'application non définie')
    if vers_destination and not reglages()['destination']:
        raise AppBackupError('aucune destination réglée')
    p = {'destination': vers_destination}
    if phrase:
        p['_phrase'] = phrase
    return jobs.submit('sauvegarde-appli', 'appbackup', 'kastel', acteur, p)


def tick(now: float | None = None) -> str | None:
    """Appelé par le planificateur : lance la sauvegarde quotidienne à l'heure réglée (rattrapée le jour même si
    l'appliance était arrêtée à l'heure dite)."""
    s = reglages()
    if not s['enabled'] or not s['destination'] or en_pause():
        return None
    now = now or time.time()
    slot = _creneau(s['time'], now)
    if now < slot and travaux.temps_de_pause(_creneau(s['time'], now - 86400) - 120, now):
        slot = _creneau(s['time'], now - 86400)          # créneau d'hier passé pendant une bascule : rattrapé
    if now < slot or etat().get('last_slot', 0) >= slot or jobs.active_for('appbackup'):
        return None
    _etat_maj(last_slot=int(slot))
    try:
        return submit('planificateur', True)
    except AppBackupError as e:
        db.alert('error', 'appbackup', 'kastel', f'sauvegarde de l\'application non lancée : {e}')
        return None


# ============================================================================================== restauration
def _depose(tok: str, p: str, nom: str | None) -> dict:
    try:
        e, _, _ = lire_entete(p)
    except AppBackupError:
        os.unlink(p)
        raise
    _nettoyer_depot()
    return {'token': tok, 'name': nom, 'header': e, 'size': os.path.getsize(p)}


def deposer_depuis(dest: Destination, nom: str) -> dict:
    tok = secrets.token_hex(12)
    p = os.path.join(dossier('depot'), tok + EXTENSION)
    try:
        dest.recuperer(nom, p)
    except BaseException:
        if os.path.exists(p):
            os.unlink(p)
        raise
    return _depose(tok, p, nom)


def _nettoyer_depot(age: int = 86400) -> None:
    d = dossier('depot')
    for n in os.listdir(d):
        p = os.path.join(d, n)
        with contextlib.suppress(OSError):
            if time.time() - os.stat(p).st_mtime > age:
                os.unlink(p)


def fichier_source(token: str | None = None, nom: str | None = None) -> str:
    if token:
        if not re.fullmatch(r'[0-9a-f]{24}', token or ''):
            raise AppBackupError('jeton de fichier invalide')
        p = os.path.join(dossier('depot'), token + EXTENSION)
        if not os.path.isfile(p):
            raise AppBackupError('fichier déposé expiré : le déposer à nouveau')
        return p
    if nom:
        return chemin_local(nom)
    raise AppBackupError('fichier de sauvegarde à choisir')


def _dossier_run() -> str:
    """Dossier en RAM, exécutable, réservé à root (script SSH_ASKPASS) ; dossier de travail en simulation."""
    d = '/run/kastel/appbackup'
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        return d
    except OSError:
        return dossier()


def _controler_extrait(data: str) -> dict:
    """Contrôles avant toute écriture : base SQLite saine avec les tables de kastel, secrets en dictionnaire de
    textes. Une sauvegarde forgée ou abîmée est refusée sans rien toucher."""
    base = os.path.join(data, 'kastel.db')
    try:
        c = sqlite3.connect(f'file:{base}?mode=ro', uri=True)
        try:
            if c.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise AppBackupError('sauvegarde invalide : base abîmée')
            tables = {r[0] for r in c.execute('SELECT name FROM sqlite_master WHERE type = ?', ('table',))}
        finally:
            c.close()
    except sqlite3.Error as e:
        raise AppBackupError(f'sauvegarde invalide : base illisible ({e})')
    manque = {'setting', 'secret'} - tables
    if not {'local_user', 'audit'} <= tables:              # administration sur le socle commun
        manque |= {'socle_comptes', 'socle_audit', 'socle_reglages'} - tables
    if manque:
        raise AppBackupError('sauvegarde invalide : tables absentes (' + ', '.join(sorted(manque)) + ')')
    try:
        with open(os.path.join(data, 'secrets.json'), encoding='utf-8') as f:
            sec = json.load(f)
    except (OSError, ValueError) as e:
        raise AppBackupError(f'sauvegarde invalide : secrets illisibles ({e})')
    if not isinstance(sec, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in sec.items()):
        raise AppBackupError('sauvegarde invalide : secrets mal formés')
    return sec


def apercu(chemin: str, phrase: str) -> dict:
    t = tempfile.mkdtemp(dir=dossier(), prefix='.apercu-')
    try:
        e, m = ouvrir(chemin, phrase, t)
        sec = _controler_extrait(os.path.join(t, 'data'))
        try:
            res = resume_base(os.path.join(t, 'data', 'kastel.db'))
        except sqlite3.Error as ex:
            raise AppBackupError(f'sauvegarde invalide : base illisible ({ex})')
        res['secrets'] = len(sec)
        try:
            with open(os.path.join(t, 'data', 'system.json'), encoding='utf-8') as f:
                sy = json.load(f)
        except (OSError, ValueError):
            sy = {}
        res['system'] = {'hostname': sy.get('hostname'), 'network': sy.get('network'),
                         'config_network': sy.get('config_network')}
        res['etc'] = sorted(x['path'][len('data/etc/'):] for x in m['files'] if x['path'].startswith('data/etc/'))
        res['repo_keys'] = len([x for x in m['files'] if x['path'].startswith('data/repo-keys/')])
        return {'header': e, 'items': len(m['files']), 'summary': res,
                'current': {'hostname': nom_hote(), 'version': __version__}}
    finally:
        shutil.rmtree(t, ignore_errors=True)


def sauvegarde_avant(phrase: str, log=None) -> dict | None:
    """Sauvegarde automatique de l'état courant avant une restauration (gardée sur place, GARDER_AVANT fichiers)."""
    d = dossier('avant-restauration')
    r = creer(d, phrase, None, log)
    _elaguer(d, GARDER_AVANT)
    return {'file': r['file'], 'size': r['size']}


def _remplacer_base(sauvegarde: str) -> None:
    with db._wlock:
        src = sqlite3.connect(f'file:{sauvegarde}?mode=ro', uri=True)
        dst = sqlite3.connect(config.DB, timeout=60)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()


def _redemarrer(reboot: bool) -> None:
    if config.SIMULATION:
        return
    if config.CONTENEUR:
        # pas de systemd : le processus s'arrête, Docker le relance (restart: unless-stopped)
        import threading
        threading.Timer(3, os._exit, (75,)).start()
        return
    from . import socle_kastel
    cmd = socle_kastel.commande_redemarrage() if reboot else ['systemctl', 'restart', 'kastel.service']
    subprocess.run(['systemd-run', '--on-active=3', f'--unit=kastel-appbackup-{secrets.token_hex(3)}'] + cmd,
                   capture_output=True, timeout=30)


def restaurer(chemin: str, phrase: str, acteur: str, ip: str = '-', identite: bool = False,
              phrase_avant: str | None = None) -> dict:
    """Annoncée comme un travail (une bascule attend sa fin), refusée pendant une bascule."""
    t = travaux.ouvrir('restauration_appli')
    try:
        r = _restaurer(chemin, phrase, acteur, ip, identite, phrase_avant)
    except BaseException:
        t.fermer()
        raise
    if config.SIMULATION:
        t.fermer()                        # sinon annoncée jusqu'au redémarrage, qui suit de quelques secondes et efface l'annonce
    return r


def _identite_sauvegardee(data: str) -> dict:
    """Nom et réseau de management de la machine sauvegardée, au format de socle_kastel.identite_ecrire."""
    try:
        with open(os.path.join(data, 'system.json'), encoding='utf-8') as f:
            d = json.load(f)
        n = (d.get('config_network') or {}).get('management') or {}
    except (OSError, ValueError, AttributeError):
        return {}
    out = {'hostname': d['hostname'].split('.')[0].lower()} if d.get('hostname') else {}
    if n:
        out |= {'adresse': n.get('address') or '', 'passerelle': n.get('gateway') or '', 'dns': n.get('dns') or [], 'domaine': n.get('domain') or ''}
    return out


def _restaurer(chemin: str, phrase: str, acteur: str, ip: str, identite: bool, phrase_avant: str | None) -> dict:
    """Restaure tout l'état : contrôles, sauvegarde automatique de l'état courant, base remplacée (API de sauvegarde
    SQLite), secrets rechiffrés avec la clé locale, fichiers de /etc/kastel, puis redémarrage du service (ou de
    l'appliance si l'identité réseau de l'ancienne appliance est reprise)."""
    with _verrou_pause:
        if _pause.is_set():
            raise travaux.Occupe([travaux.TRAVAUX['restauration_appli'][0]], 'attendre la fin')
        _pause.set()                      # rien ne démarre plus, PUIS travaux relus : la relance du service les couperait
    t = None
    try:
        travaux.libre('la restauration relance le service, attendre la fin', sauf='restauration_appli')
        t = tempfile.mkdtemp(dir=dossier(), prefix='.restauration-')
        e, m = ouvrir(chemin, phrase, t)
        data = os.path.join(t, 'data')
        if not os.path.isfile(os.path.join(data, 'kastel.db')) or not os.path.isfile(os.path.join(data,
                                                                                                   'secrets.json')):
            raise AppBackupError('sauvegarde incomplète : base ou secrets absents')
        sec = _controler_extrait(data)
        reseau = _identite_sauvegardee(data) if identite else {}
        avant = sauvegarde_avant(phrase_avant or db.read_secret(SECRET_PHRASE) or phrase)
        adm = administration.service()
        generation = adm.acces.generation()
        garde = {k: db.get_setting(k, None) for k in ('retours',)}
        _remplacer_base(os.path.join(data, 'kastel.db'))
        db.init()
        _remettre_secrets(sec)
        # accès de la sauvegarde, restaurée sur ordre de l'administrateur : ce sont maintenant ceux que la machine garde.
        # En échec, ceux d'avant la restauration sont remis au redémarrage : l'accès n'est jamais perdu.
        refus = adm.apres_restauration(generation)
        if refus:
            db.alert('error', 'systeme', 'acces-restauration', 'Comptes de la sauvegarde non repris, ceux d\'avant la '
                     f'restauration sont gardés : {refus}')
        # retours de compatibilité : la décision en vigueur sur cette appliance prime sur celle de la sauvegarde (un
        # retrait donné depuis ne revient jamais) ; file vidée, réinscrite à l'audit (l'audit vient de la sauvegarde)
        from . import retours
        retours.apres_restauration(garde['retours'], acteur, ip)
        # sessions en cours ou en attente au moment de la sauvegarde (celle qui l'a faite est marquée réussie)
        db.x("UPDATE session SET state='annulée', ended=?, error=? WHERE state IN ('en attente','en cours')",
             (int(time.time()), 'restauration de l\'application'))
        etc = os.path.join(data, 'etc')
        if os.path.isdir(os.path.join(etc, 'appbackup')):
            ea = etc_appbackup()
            os.makedirs(ea, mode=0o700, exist_ok=True)
            for n in os.listdir(os.path.join(etc, 'appbackup')):
                _copier(os.path.join(etc, 'appbackup', n), os.path.join(ea, n))
        if identite:
            for n, cible in (('tls.crt', config.TLS_CERT), ('tls.key', config.TLS_KEY)):
                _copier(os.path.join(etc, n), cible)
        if not os.path.exists(os.path.join(config.ETC, 'lab-iface')):
            _copier(os.path.join(etc, 'lab-iface'), os.path.join(config.ETC, 'lab-iface'))
        _etat_maj(restored={'ts': int(time.time()), 'file': os.path.basename(chemin), 'from_host': e['host'],
                            'from_version': e['version'], 'created': e['created'], 'pre_backup': avant['file'],
                            'identity': identite})
        db.audit(acteur, ip, 'appbackup.restaurer', e['host'],
                 {'cree': e['created'], 'version': e['version'], 'sha256': e['sha256'], 'avant': avant['file'],
                  'identite': identite})
    except BaseException:
        _pause.clear()
        raise
    finally:
        if t:
            shutil.rmtree(t, ignore_errors=True)
    from . import socle_kastel
    if identite and reseau:
        try:
            socle_kastel.identite_ecrire(reseau, acteur)
        except RuntimeError as err:
            db.alert('error', 'systeme', 'restauration', f'nom et réseau de la sauvegarde non repris : {str(err)[:300]}')
    socle_kastel.enregistrer(acteur, f'restauration de {os.path.basename(chemin)}')        # en échec : alerte, repris au changement suivant
    if config.SIMULATION:
        _pause.clear()
    else:                                 # suspendu jusqu'au redémarrage : rien ne part sur l'état d'avant
        _redemarrer(reboot=identite)
    return {'ok': True, 'restored': e, 'pre_backup': avant, 'restart': 'reboot' if identite else 'service',
            'items': len(m['files'])}


# ============================================================================================== API
from fastapi import APIRouter, Depends, Header, HTTPException, Request  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from . import auth  # noqa: E402

router = APIRouter(prefix='/api/v1/appbackup', tags=['sauvegarde de l\'application'])
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


@contextlib.contextmanager
def _http():
    try:
        yield
    except AppBackupError as e:
        raise HTTPException(400, str(e)) from None


class DestIn(BaseModel):
    type: str = Field(pattern=r'^(smb|nfs|sftp|repo)$')
    server: str = Field('', max_length=253)
    share: str = Field('', max_length=80)
    export: str = Field('', max_length=251)
    path: str = Field('', max_length=250)
    username: str = Field('', max_length=128)
    domain: str = Field('', max_length=128)
    version: str = Field('3.0', max_length=8)
    port: int = 22
    auth: str = Field('password', pattern=r'^(password|key)$')
    repository_id: str = Field('', max_length=40)


class ReglagesIn(BaseModel):
    """Un champ absent garde le réglage en place."""
    enabled: bool | None = None
    time: str | None = Field(None, max_length=5)
    retention: int | None = Field(None, ge=1, le=365)
    destination: DestIn | None = None
    destination_password: str | None = Field(None, max_length=500)
    passphrase: str | None = Field(None, max_length=500)
    totp: str | None = Field(None, max_length=200)


class TestIn(BaseModel):
    destination: DestIn | None = None
    destination_password: str | None = Field(None, max_length=500)


class RunIn(BaseModel):
    destination: bool = True
    passphrase: str | None = Field(None, max_length=500)
    totp: str | None = Field(None, max_length=200)


class FetchIn(TestIn):
    name: str = Field(max_length=220)


class SourceIn(BaseModel):
    token: str | None = Field(None, max_length=40)
    name: str | None = Field(None, max_length=220)
    passphrase: str = Field(max_length=500)


class RestoreIn(SourceIn):
    totp: str | None = Field(None, max_length=200)
    identity: bool = False


def _dest(b: TestIn) -> Destination:
    if b.destination is None:
        return destination_courante(None, b.destination_password or None)
    return destination_courante(b.destination.model_dump(), b.destination_password)


@router.get('')
def api_etat(_: auth.User = ADMIN):
    """Réglages (destination sans mot de passe), état des dernières sauvegardes, fichiers gardés sur place."""
    return public()


@router.put('/settings')
def api_reglages(b: ReglagesIn, u: auth.User = ADMIN):
    """Heure, activation et rétention plus longue : ouvertes aux jetons. Phrase de passe ou destination (le fichier contient tous
    les accès de l'appliance), sauvegarde coupée ou rétention réduite : session interactive et preuve d'identité."""
    cur = reglages()
    with _http():
        ailleurs = b.destination is not None and valider_destination(b.destination.model_dump()) != cur['destination']
    moins = (b.enabled is False and cur['enabled']) or (b.retention is not None and b.retention < cur['retention'])
    if ailleurs or moins or b.passphrase or b.destination_password is not None:
        auth.require_reauth(u, b.totp)
    with _http():
        d = b.model_dump(exclude={'totp'})
        if b.destination is not None:
            d['destination'] = b.destination.model_dump()
        return poser_reglages(d, u.name)


@router.post('/test')
def api_tester(b: TestIn, u: auth.User = ADMIN):
    """Essai de la destination : écriture, liste et suppression d'un petit fichier."""
    with _http():
        r = _dest(b).tester()
    db.audit(u.name, '-', 'appbackup.tester', r['destination'], {'ms': r['ms']})
    return r


@router.post('/destination/files')
def api_liste_destination(b: TestIn, _: auth.User = ADMIN):
    with _http():
        d = _dest(b)
        return {'destination': d.libelle, 'files': d.lister()}


@router.post('/run')
def api_lancer(b: RunIn, u: auth.User = ADMIN):
    """Avec la phrase déjà réglée : ouvert aux jetons. Avec une phrase donnée, l'appelant pourrait ouvrir le fichier : preuve d'identité."""
    if b.passphrase:
        auth.require_reauth(u, b.totp)
    with _http():
        return {'session': submit(u.name, b.destination, b.passphrase)}


@router.post('/ssh-key')
def api_cle(u: auth.User = ADMIN):
    return {'public_key': generer_cle(u.name)}


@router.get('/files/{name}')
def api_telecharger(name: str, u: auth.User = ADMIN):
    with _http():
        p = chemin_local(name)
    db.audit(u.name, '-', 'appbackup.telecharger', name)
    return travaux.Fichier(p, media_type='application/octet-stream', filename=name)


@router.delete('/files/{name}')
def api_supprimer(name: str, u: auth.User = ADMIN):
    with _http():
        supprimer_local(name, u.name)
    return {'ok': True}


@router.post('/upload')
async def api_deposer(request: Request, filename: str = '', _: auth.User = ADMIN):
    """Fichier .kbak téléversé (corps brut) : rend un jeton et l'en-tête lisible."""
    return await _deposer_requete(request, filename)


async def _deposer_requete(request: Request, filename: str) -> dict:
    tok = secrets.token_hex(12)
    p = os.path.join(dossier('depot'), tok + EXTENSION)
    n = 0
    travail = travaux.ouvrir('envoi')
    try:
        with open(p, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            async for m in request.stream():
                n += len(m)
                if n > 64 << 30:
                    f.close()
                    os.unlink(p)
                    raise HTTPException(413, 'fichier trop volumineux')
                f.write(m)
                travail.avance()
    finally:
        travail.fermer()
    with _http():
        return _depose(tok, p, os.path.basename(filename)[:220] or None)


@router.post('/fetch')
def api_recuperer(b: FetchIn, _: auth.User = ADMIN):
    """Copie un fichier de la destination sur l'appliance (avant aperçu et restauration)."""
    with _http(), travaux.en_cours('envoi'):
        return deposer_depuis(_dest(b), b.name)


@router.post('/restore/preview')
def api_apercu(b: SourceIn, _: auth.User = ADMIN):
    with _http(), travaux.en_cours('operation'):
        return apercu(fichier_source(b.token, b.name), b.passphrase)


@router.post('/restore/apply')
def api_restaurer(b: RestoreIn, request: Request, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp)
    with _http():
        return restaurer(fichier_source(b.token, b.name), b.passphrase, u.name, _ip(request), b.identity)


# ---------------------------------------------------------------------------------------------- assistant
# Appliance neuve (aucun administrateur) : restauration depuis l'assistant de premier démarrage. Le code de premier accès affiché
# sur la console ouvre une session de l'assistant (POST /api/v1/setup/start), passée dans X-Setup-Token.
setup_router = APIRouter(prefix='/api/v1/setup/appbackup', tags=['sauvegarde de l\'application'])


class SetupFetchIn(BaseModel):
    destination: DestIn
    destination_password: str | None = Field(None, max_length=500)
    name: str | None = Field(None, max_length=220)


class SetupRestoreIn(BaseModel):
    token: str = Field(max_length=40)
    passphrase: str = Field(max_length=500)
    identity: bool = False


def _jeton(x_setup_token: str = Header(default='')) -> str:
    a = administration.service().acces
    if not a.besoin_enrolement():
        raise HTTPException(409, 'Le compte administrateur existe déjà.')
    a._session_setup(x_setup_token)
    return x_setup_token


SETUP = Depends(_jeton)


# Suite de l'assistant, compte administrateur créé (double authentification comprise si elle est demandée) : même session.
def _cree(x_setup_token: str = Header(default='')) -> str:
    return administration.service().acces.setup_identite(x_setup_token).utilisateur


CREE = Depends(_cree)
assistant_router = APIRouter(prefix='/api/v1/setup', tags=['premier démarrage'])


class MachineIn(BaseModel):
    hostname: str = Field('', max_length=63)
    timezone: str = Field('', max_length=64)
    ntp: list[str] = Field(default_factory=list, max_length=8)


@assistant_router.get('/machine')
def assistant_machine(_: str = CREE):
    from . import systeme
    s = systeme.info()
    return {k: s.get(k) for k in ('hostname', 'timezone', 'ntp')}


@assistant_router.put('/machine')
def assistant_poser_machine(b: MachineIn, u: str = CREE):
    from . import systeme
    return systeme.poser_machine(b.hostname, b.timezone, b.ntp, u)


@assistant_router.put('/appbackup/settings')
def assistant_reglages(b: ReglagesIn, u: str = CREE):
    with _http():
        d = b.model_dump(exclude={'totp'})
        if b.destination is not None:
            d['destination'] = b.destination.model_dump()
        return poser_reglages(d, u)


@assistant_router.post('/appbackup/test')
def assistant_tester(b: TestIn, u: str = CREE):
    with _http():
        r = _dest(b).tester()
    db.audit(u, '-', 'appbackup.tester', r['destination'], {'ms': r['ms']})
    return r


@setup_router.post('/upload')
async def setup_deposer(request: Request, filename: str = '', _: str = SETUP):
    return await _deposer_requete(request, filename)


@setup_router.post('/files')
def setup_lister(b: SetupFetchIn, _: str = SETUP):
    with _http():
        d = Destination(valider_destination(b.destination.model_dump()), b.destination_password or '')
        return {'destination': d.libelle, 'files': d.lister()}


@setup_router.post('/fetch')
def setup_recuperer(b: SetupFetchIn, _: str = SETUP):
    with _http(), travaux.en_cours('envoi'):
        d = Destination(valider_destination(b.destination.model_dump()), b.destination_password or '')
        return deposer_depuis(d, b.name or '')


@setup_router.post('/preview')
def setup_apercu(b: SetupRestoreIn, _: str = SETUP):
    with _http(), travaux.en_cours('operation'):
        return apercu(fichier_source(b.token), b.passphrase)


@setup_router.post('/apply')
def setup_restaurer(b: SetupRestoreIn, request: Request, _: str = SETUP):
    with _http():
        return restaurer(fichier_source(b.token), b.passphrase, 'assistant', _ip(request), b.identity)

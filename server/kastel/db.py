"""Base locale du contrôleur kastel (SQLite, WAL) : réglages, secrets chiffrés, vCenter (et leurs dossiers de VM), clusters Proxmox VE, dépôts, nœuds kstore et leurs fonctions, SLA (et
leurs objectifs de reprise), points de restauration, sessions, index des fichiers (FTS5), alertes, module Reprise
(PCA et exceptions par VM, plans de reprise).

Comptes, jetons d'API, accès centralisé et journal d'audit sont dans la même base, tables socle_* (kastel/administration.py).
Les secrets (mots de passe vCenter, phrases de passe des dépôts) sont chiffrés en AES-256-GCM
avec la clé locale de l'appliance (config.SECRET_KEY, 0600, créée au premier démarrage)."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config, scelles

SCHEMA = """
CREATE TABLE IF NOT EXISTS setting(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secret(k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS vcenter(
  id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, username TEXT NOT NULL, thumbprint TEXT NOT NULL,
  instance_uuid TEXT, scope TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pve_cluster(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, host TEXT NOT NULL UNIQUE, port INTEGER NOT NULL DEFAULT 8006,
  token_id TEXT NOT NULL, fingerprint TEXT NOT NULL, ssh_user TEXT NOT NULL DEFAULT 'root',
  ssh_port INTEGER NOT NULL DEFAULT 22, work_dir TEXT NOT NULL DEFAULT '/var/tmp/kastel',
  test_bridge TEXT NOT NULL DEFAULT '', transfer_storage TEXT NOT NULL DEFAULT 'local', nodes TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS repository(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, server TEXT NOT NULL, export TEXT NOT NULL,
  options TEXT NOT NULL DEFAULT '', repo_uuid TEXT, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sla(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, frequency_hours INTEGER NOT NULL, retention_points INTEGER NOT NULL,
  retention_days INTEGER NOT NULL, repository_id TEXT NOT NULL REFERENCES repository(id), window_start TEXT,
  verify_every_days INTEGER NOT NULL DEFAULT 1, test_network TEXT, quiesce INTEGER NOT NULL DEFAULT 1,
  index_files INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL,
  guest_processing TEXT NOT NULL DEFAULT '{}', recovery TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS sla_assignment(
  id TEXT PRIMARY KEY, sla_id TEXT NOT NULL REFERENCES sla(id) ON DELETE CASCADE, vcenter_id TEXT NOT NULL,
  kind TEXT NOT NULL, ref TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(vcenter_id, kind, ref));
CREATE TABLE IF NOT EXISTS vm(
  uuid TEXT PRIMARY KEY, vcenter_id TEXT NOT NULL, moid TEXT NOT NULL, name TEXT NOT NULL, sla_id TEXT,
  sla_source TEXT, guest_os TEXT, power TEXT, tools TEXT, host TEXT, folder TEXT, seen INTEGER NOT NULL,
  last_attempt INTEGER, last_error TEXT);
CREATE TABLE IF NOT EXISTS vm_pool(
  vcenter_id TEXT NOT NULL, moid TEXT NOT NULL, path TEXT NOT NULL, parent TEXT, kind TEXT NOT NULL,
  seen INTEGER NOT NULL, PRIMARY KEY(vcenter_id, moid));
CREATE TABLE IF NOT EXISTS point(
  id TEXT PRIMARY KEY, vm_uuid TEXT NOT NULL, vm_name TEXT NOT NULL, repository_id TEXT NOT NULL, created INTEGER NOT NULL,
  kind TEXT NOT NULL, parent TEXT, sla_id TEXT, consistency TEXT NOT NULL, bytes_read INTEGER NOT NULL DEFAULT 0,
  bytes_stored INTEGER NOT NULL DEFAULT 0, provisioned INTEGER NOT NULL DEFAULT 0, session_id TEXT,
  verified TEXT NOT NULL DEFAULT 'non vérifié', verified_at INTEGER, verify_session TEXT, verify_detail TEXT,
  indexed INTEGER NOT NULL DEFAULT 0, files INTEGER NOT NULL DEFAULT 0, manifest TEXT NOT NULL, forgotten INTEGER);
CREATE INDEX IF NOT EXISTS point_vm ON point(vm_uuid, created);
CREATE TABLE IF NOT EXISTS share(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, protocol TEXT NOT NULL, server TEXT NOT NULL, path TEXT NOT NULL,
  version TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
  include TEXT NOT NULL DEFAULT '[]', exclude TEXT NOT NULL DEFAULT '[]', consistency TEXT NOT NULL DEFAULT 'auto',
  sla_id TEXT, options TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, last_attempt INTEGER, last_error TEXT);
CREATE TABLE IF NOT EXISTS session(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, target_name TEXT NOT NULL, actor TEXT NOT NULL,
  state TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0, created INTEGER NOT NULL, started INTEGER, ended INTEGER,
  params TEXT NOT NULL DEFAULT '{}', result TEXT NOT NULL DEFAULT '{}', error TEXT, log TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS session_created ON session(created);
CREATE TABLE IF NOT EXISTS alert(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL, kind TEXT NOT NULL,
  target TEXT NOT NULL, message TEXT NOT NULL, acked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS file_entry(
  id INTEGER PRIMARY KEY, point_id TEXT NOT NULL, vm_uuid TEXT NOT NULL, volume TEXT NOT NULL, path TEXT NOT NULL,
  name TEXT NOT NULL, size INTEGER NOT NULL, mtime INTEGER NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL,
  gid INTEGER NOT NULL, is_dir INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS file_point ON file_entry(point_id, volume, path);
CREATE VIRTUAL TABLE IF NOT EXISTS file_fts USING fts5(name, content='file_entry', content_rowid='id',
  tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS file_ai AFTER INSERT ON file_entry BEGIN
  INSERT INTO file_fts(rowid, name) VALUES (new.id, new.name); END;
CREATE TRIGGER IF NOT EXISTS file_ad AFTER DELETE ON file_entry BEGIN
  INSERT INTO file_fts(file_fts, rowid, name) VALUES('delete', old.id, old.name); END;
CREATE TABLE IF NOT EXISTS kstore_node(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, host TEXT NOT NULL UNIQUE, port INTEGER NOT NULL DEFAULT 443,
  fingerprint TEXT NOT NULL, peer_host TEXT NOT NULL DEFAULT '', peer_fingerprint TEXT NOT NULL DEFAULT '',
  data_host TEXT NOT NULL, kastel_address TEXT NOT NULL DEFAULT '', site TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
  ha TEXT NOT NULL DEFAULT '{}', immutable_os INTEGER NOT NULL DEFAULT 0, token_id TEXT NOT NULL DEFAULT '',
  token_role TEXT NOT NULL DEFAULT 'admin', token_expires INTEGER, state TEXT NOT NULL DEFAULT 'inconnu',
  checked INTEGER, last_error TEXT, gaps TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kstore_function(
  id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES kstore_node(id) ON DELETE CASCADE, function TEXT NOT NULL,
  name TEXT NOT NULL UNIQUE, protocol TEXT NOT NULL, support TEXT NOT NULL, size_gib INTEGER,
  params TEXT NOT NULL DEFAULT '{}', repository_id TEXT, state TEXT NOT NULL DEFAULT 'en préparation',
  error TEXT, gaps TEXT NOT NULL DEFAULT '[]', checked INTEGER, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kstore_usage(
  function_id TEXT NOT NULL, ts INTEGER NOT NULL, used INTEGER NOT NULL, size INTEGER NOT NULL,
  PRIMARY KEY(function_id, ts));
CREATE TABLE IF NOT EXISTS vm_folder(
  vcenter_id TEXT NOT NULL, moid TEXT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL, seen INTEGER NOT NULL,
  PRIMARY KEY(vcenter_id, moid));
CREATE TABLE IF NOT EXISTS reprise_vm(
  vm_uuid TEXT PRIMARY KEY, pca INTEGER, pca_target TEXT NOT NULL DEFAULT '{}', exception TEXT NOT NULL DEFAULT '{}',
  updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reprise_plan(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', steps TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '{}', test_every_days INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL,
  updated INTEGER NOT NULL, last_test INTEGER, last_test_session TEXT, last_test_ok INTEGER, last_rto_s INTEGER,
  last_run INTEGER, last_run_session TEXT);
"""

_local = threading.local()
_wlock = threading.RLock()


def conn() -> sqlite3.Connection:
    c = getattr(_local, 'c', None)
    if c is None or getattr(_local, 'path', None) != config.DB:
        os.makedirs(os.path.dirname(config.DB), exist_ok=True)
        c = sqlite3.connect(config.DB, timeout=30, isolation_level=None, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('PRAGMA busy_timeout=30000')
        _local.c, _local.path = c, config.DB
    return c


# colonnes ajoutées après la création d'une base (base d'une version antérieure) : table → (colonne, définition)
COLONNES = {'sla': [('guest_processing', "TEXT NOT NULL DEFAULT '{}'"), ('recovery', "TEXT NOT NULL DEFAULT '{}'")],
            'vm': [('pool', 'TEXT')],       # pool de ressources vCenter de la VM (affectation par pool)
            # cluster kstore haute disponibilité : un jeton par nœud (secret kstore-token-<id>-pair pour le second)
            'kstore_node': [('peer_token_id', "TEXT NOT NULL DEFAULT ''"),
                            ('peer_token_role', "TEXT NOT NULL DEFAULT 'admin'"), ('peer_token_expires', 'INTEGER')]}


def init():
    with _wlock:
        conn().executescript(SCHEMA)
        for table, cols in COLONNES.items():
            have = {r[1] for r in conn().execute(f'PRAGMA table_info({table})')}
            for col, decl in cols:
                if col not in have:
                    conn().execute(f'ALTER TABLE {table} ADD COLUMN {col} {decl}')
        _migrer_compte_partage()


def _migrer_compte_partage() -> None:
    """Une fois : les SLA antérieurs aux identifiants par VM gardent l'envoi de leur compte invité aux VM (écrit
    guest_shared: true s'ils ont un compte) ; un SLA créé ensuite ne partage son compte que si on le coche."""
    c = conn()
    if c.execute("SELECT 1 FROM setting WHERE k='migration-compte-partage'").fetchone():
        return
    for r in c.execute('SELECT id, guest_processing FROM sla').fetchall():
        try:
            d = json.loads(r[1] or '{}')
        except ValueError:
            continue
        if not isinstance(d, dict) or d.get('guest_shared') is not None:
            continue
        d['guest_shared'] = bool(d.get('guest_user_windows') or d.get('guest_user_linux'))
        c.execute('UPDATE sla SET guest_processing=? WHERE id=?', (json.dumps(d), r[0]))
    c.execute("INSERT INTO setting(k, v) VALUES('migration-compte-partage', 'true')")


def q(sql: str, args=()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql: str, args=()) -> dict | None:
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def x(sql: str, args=()) -> int:
    with _wlock:
        cur = conn().execute(sql, args)
        scelles.ecrit(sql, args)
        return cur.rowcount


def many(sql: str, rows) -> None:
    with _wlock:
        c = conn()
        c.execute('BEGIN')
        try:
            c.executemany(sql, rows)
            c.execute('COMMIT')
        except BaseException:
            c.execute('ROLLBACK')
            raise


def new_id(prefix: str = '') -> str:
    return prefix + secrets.token_hex(8)


# ---------------------------------------------------------------------------------------------- réglages
def get_setting(k: str, default=None):
    r = one('SELECT v FROM setting WHERE k=?', (k,))
    if not r:
        return default
    try:
        return json.loads(r['v'])
    except (ValueError, TypeError, RecursionError):
        return ecarter_reglage(k, default)


def ecarter_reglage(k: str, default=None):
    """Réglage illisible (disque abîmé, base modifiée machine éteinte) : retiré et signalé, il n'empêche jamais kastel de démarrer."""
    x('DELETE FROM setting WHERE k=?', (k,))
    alert('error', 'systeme', 'reglage-illisible', f'Réglage {k} illisible dans la base : ignoré, à refaire s\'il manque')
    return default


def set_setting(k: str, v) -> None:
    x('INSERT INTO setting(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, json.dumps(v)))


# ---------------------------------------------------------------------------------------------- secrets
def _key() -> bytes:
    p = config.SECRET_KEY
    if not os.path.exists(p):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(32))
    with open(p, 'rb') as f:
        k = f.read()
    if len(k) != 32:
        raise RuntimeError(f'clé locale {p} invalide')
    return k


def write_secret(k: str, v: str) -> None:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_key()).encrypt(nonce, v.encode(), k.encode())
    x('INSERT INTO secret(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, nonce + ct))


def read_secret(k: str) -> str | None:
    r = one('SELECT v FROM secret WHERE k=?', (k,))
    if not r:
        return None
    b = bytes(r['v'])
    return AESGCM(_key()).decrypt(b[:12], b[12:], k.encode()).decode()


def delete_secret(k: str) -> None:
    x('DELETE FROM secret WHERE k=?', (k,))


# ---------------------------------------------------------------------------------------------- audit chaîné
def audit(actor: str, ip: str, action: str, target: str = '', details: dict | None = None, result: str = 'ok'):
    """Inscrit une action dans le journal chaîné du socle commun (une modification après coup se voit)."""
    from . import administration, auth
    m = administration.methode_audit(actor, ip) or auth.methode(actor)
    administration.leger()[1].ecrire(actor, m, action, target, details or None, result, ip)


def audit_verify() -> dict:
    """`lines`, `last`, `broken_at` : noms d'avant, gardés pour les scripts qui lisent l'API."""
    from . import administration
    r = administration.leger()[1].verifier()
    return {**r, 'lines': r['entrees'], **({'last': r['derniere']} if r['ok'] else {'broken_at': r['rupture']})}


# ---------------------------------------------------------------------------------------------- alertes
def propre(texte) -> str:
    """Texte que SQLite accepte : un nom lu sur une bande ou un disque altérés peut contenir des octets qui ne sont pas de l'UTF-8."""
    return str(texte).encode('utf-8', 'replace').decode()


def alert(level: str, kind: str, target: str, message: str):
    """Alerte de kastel ; l'envoi par e-mail est fait par le socle commun (Administration.problemes), au plus une minute après."""
    target, message = propre(target), propre(message)
    if one('SELECT 1 FROM alert WHERE kind=? AND target=? AND message=? AND acked=0', (kind, target, message)):
        return
    x('INSERT INTO alert(ts, level, kind, target, message) VALUES(?,?,?,?,?)',
      (int(time.time()), level, kind, target, message))

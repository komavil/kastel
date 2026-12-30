# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde des journaux de transactions SQL Server par kastel et restauration d'une base à une heure précise.

Principe (documentation Microsoft : BACKUP, RESTORE, « Copy-Only Backups », « SQL Server VSS Writer backup guide »,
msdb.dbo.backupset) :
- toutes les N minutes (15 par défaut, réglage du SLA), pour chaque base utilisateur en ligne d'une VM Windows en mode
  de récupération FULL ou BULK_LOGGED : BACKUP LOG … WITH CHECKSUM (le journal est vidé par la sauvegarde elle-même,
  la chaîne reste continue ; plus de BACKUP LOG … TO DISK = 'NUL') ;
- base de la chaîne : sauvegarde complète native faite par kastel (BACKUP DATABASE … WITH COPY_ONLY, CHECKSUM), tous
  les N jours (7 par défaut) ; une base COPY_ONLY ne change ni la base différentielle ni la séquence des autres
  sauvegardes. Seule exception : base dont la chaîne des journaux n'a jamais démarré (sys.database_recovery_status.
  last_log_backup_lsn NULL, mode « pseudo-simple ») : la première base est une complète ordinaire, sans laquelle
  SQL Server refuse BACKUP LOG. Le point VSS de la VM ne sert pas de base : le restaurer « WITH NORECOVERY » demande un
  demandeur VSS de restauration (IVssBackupComponents::SetAdditionalRestores), que les VMware Tools ne fournissent pas ;
- chaque fichier est découpé dans l'invité en morceaux de 64 Mio (empreinte SHA-256 de chacun), rapatrié par les
  VMware Tools et déposé chiffré dans le dépôt du SLA (blobs du moteur, espace « sqlj-<uuid de la VM> », un dossier par
  chaîne) ; les fichiers de l'invité sont supprimés aussitôt ;
- un autre outil qui sauvegarde les journaux de la base (msdb.dbo.backupset : sauvegarde de type L, non COPY_ONLY,
  dont le nom ne commence pas par « kastel- ») : sauvegarde des journaux refusée pour cette base et alerte ; une
  chaîne rompue (journal manquant, BACKUP LOG vers NUL, changement de mode de récupération) : nouvelle base aussitôt ;
- restauration à une heure précise : dernière base terminée avant l'heure, journaux contigus (first_lsn d'un journal
  = last_lsn du précédent), dernier journal restauré « WITH STOPAT = heure locale du serveur SQL, RECOVERY » ; dans
  une nouvelle base (nom choisi, fichiers déplacés par MOVE) ou à la place de la base (REPLACE, après une dernière
  sauvegarde du journal pour ne rien perdre) ;
- rétention : chaînes plus anciennes que la rétention du SLA supprimées, en gardant toujours la chaîne qui couvre le
  début de la fenêtre.

Compte : identifiant invité de la VM avec l'usage « sql » (comptes_invites.py), sinon compte partagé du SLA ; il doit
être administrateur de la VM et membre du rôle sysadmin de l'instance (lecture du registre de l'instance,
xp_create_subdir, BACKUP, RESTORE).

Les fonctions de décision, de contrôle de la chaîne, de plan de restauration et de rétention sont pures et testées sans
VM ni SQL Server. Rien n'a été essayé sur un SQL Server réel dans cette version (docs/compatibilite-testee.md)."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time

from . import config, db, jobs

PART = 64 << 20                  # taille d'un morceau rapatrié (lecture bornée par guest_download)
ETRANGERS_JOURS = 30             # historique msdb relu pour trouver un autre outil
SORTIE_MAX = 16 << 20            # sortie JSON d'un script SQL rapatriée entière jusqu'à 16 Mio
BASE_PAUSE = 3600                # base en échec : nouvel essai une heure plus tard (pas une base tous les quarts d'heure)
NOM_BASE = 'kastel-base'
NOM_JOURNAL = 'kastel-journal'
INSTANCE = re.compile(r'^[A-Za-z0-9_$#]{1,16}$')
LSN = re.compile(r'^\d{1,30}$')
HEURE_SQL = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?$')
SHA = re.compile(r'^[0-9a-fA-F]{64}$')
DOSSIER = re.compile(r'^[A-Za-z]:\\[^"\'\r\n\x00`$]{0,240}\\kastel-[0-9a-f]{12}$')
FICHIER = re.compile(r'^[0-9a-f]{12}-\d{1,3}\.(bak|trn)\.\d{1,5}$')
NOUVEAU_NOM = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_ .-]{0,99}$')

SCHEMA = """
CREATE TABLE IF NOT EXISTS sql_chain(
  id TEXT PRIMARY KEY, vm_uuid TEXT NOT NULL, instance TEXT NOT NULL, database TEXT NOT NULL,
  repository_id TEXT NOT NULL, started INTEGER NOT NULL, ended INTEGER NOT NULL, state TEXT NOT NULL,
  created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sql_chain_db ON sql_chain(vm_uuid, instance, database, started);
CREATE TABLE IF NOT EXISTS sql_backup(
  id TEXT PRIMARY KEY, chain_id TEXT NOT NULL REFERENCES sql_chain(id) ON DELETE CASCADE, vm_uuid TEXT NOT NULL,
  instance TEXT NOT NULL, database TEXT NOT NULL, kind TEXT NOT NULL, copy_only INTEGER NOT NULL,
  first_lsn TEXT NOT NULL, last_lsn TEXT NOT NULL, database_backup_lsn TEXT, started INTEGER NOT NULL,
  finished INTEGER NOT NULL, tz_minutes INTEGER NOT NULL, bytes INTEGER NOT NULL, parts TEXT NOT NULL,
  repository_id TEXT NOT NULL, session_id TEXT, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sql_backup_db ON sql_backup(vm_uuid, instance, database, finished);
CREATE TABLE IF NOT EXISTS sql_state(
  vm_uuid TEXT NOT NULL, instance TEXT NOT NULL, database TEXT NOT NULL, recovery TEXT, decision TEXT,
  reason TEXT, last_run INTEGER, last_ok INTEGER, last_error TEXT, foreign_tool TEXT, base_failed INTEGER,
  PRIMARY KEY(vm_uuid, instance, database));
CREATE TABLE IF NOT EXISTS sql_vm(
  vm_uuid TEXT PRIMARY KEY, last_run INTEGER, last_ok INTEGER, last_error TEXT, server TEXT, retention_days INTEGER);
"""

_init = {'fait': None}
_verrou = threading.Lock()


class SqlError(RuntimeError):
    pass


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


def purger_travail() -> int:
    """Au démarrage : morceaux de sauvegarde SQL en clair laissés dans le dossier de travail par un arrêt brutal
    (fichiers .sql-* créés par mkstemp, supprimés normalement juste après usage)."""
    n = 0
    try:
        noms = os.listdir(config.TRAVAIL)
    except OSError:
        return 0
    for f in noms:
        if f.startswith('.sql-'):
            try:
                os.unlink(os.path.join(config.TRAVAIL, f))
                n += 1
            except OSError:
                continue
    return n


def espace(vm_uuid: str) -> str:
    """Espace du moteur (nom de « VM ») qui reçoit les journaux SQL d'une VM."""
    e = 'sqlj-' + re.sub(r'[^A-Za-z0-9._-]', '_', vm_uuid)
    return e[:128]


# ============================================================================================== validation
def _nom_base(v) -> str:
    if not isinstance(v, str) or not 1 <= len(v) <= 128 or any(ord(ch) < 32 for ch in v):
        raise SqlError('nom de base SQL invalide')
    return v


def _lsn(v) -> str:
    s = str(v if v is not None else '').strip()
    if not LSN.fullmatch(s):
        raise SqlError(f'LSN invalide : {s[:40]}')
    return s.lstrip('0') or '0'


def _lsn_ou_none(v) -> str | None:
    return None if v in (None, '') else _lsn(v)


def utc_de(local: str, tz_quarts) -> int:
    """Heure locale du serveur SQL (backupset.backup_finish_date) + backupset.time_zone (quarts d'heure, 127 =
    inconnu) → époque UTC."""
    if not isinstance(local, str) or not HEURE_SQL.fullmatch(local):
        raise SqlError('heure SQL invalide')
    t = _dt.datetime.fromisoformat(local[:19]).replace(tzinfo=_dt.UTC)
    q = int(tz_quarts)
    if not -64 <= q <= 64:
        raise SqlError('fuseau horaire SQL inconnu')
    return int(t.timestamp()) - q * 15 * 60


def local_de(utc: int, tz_minutes: int) -> str:
    """Époque UTC → heure locale du serveur SQL pour RESTORE … STOPAT (AAAA-MM-JJTHH:MM:SS)."""
    return _dt.datetime.fromtimestamp(int(utc) + int(tz_minutes) * 60, _dt.UTC).strftime('%Y-%m-%dT%H:%M:%S')


def lire_inventaire(texte: str) -> dict:
    """Sortie JSON du script d'inventaire (non fiable : vient de l'invité) → {server, instances:[{instance, tz_minutes,
    version, databases:[…], foreign:[…], error}]}."""
    d = _json(texte)
    inst = d.get('instances') or []
    if isinstance(inst, dict):
        inst = [inst]
    out = {'server': str(d.get('server') or '')[:64], 'instances': []}
    for i in (inst if isinstance(inst, list) else [])[:16]:
        if not isinstance(i, dict):
            continue
        name = str(i.get('instance') or '')
        if not INSTANCE.fullmatch(name):
            continue
        try:
            tz = int(i.get('tz_minutes') or 0)
        except (TypeError, ValueError):
            tz = 0
        e = {'instance': name, 'error': (str(i['error'])[:500] if i.get('error') else None),
             'tz_minutes': tz, 'version': str(i.get('version') or '')[:40],
             'databases': [], 'foreign': []}
        if not -1080 <= e['tz_minutes'] <= 1080:
            e['tz_minutes'] = 0
        dbs = i.get('databases') or []
        for x in (dbs if isinstance(dbs, list) else [dbs])[:1000]:
            try:
                e['databases'].append({'name': _nom_base(x.get('name')), 'recovery': str(x.get('recovery') or '')[:20],
                                       'state': str(x.get('state') or '')[:30], 'read_only': bool(x.get('read_only')),
                                       'last_log_backup_lsn': _lsn_ou_none(x.get('last_log_backup_lsn')),
                                       'preferred': x.get('preferred') in (None, 1, True, '1')})
            except (SqlError, AttributeError, TypeError, ValueError):
                continue
        fs = i.get('foreign') or []
        for x in (fs if isinstance(fs, list) else [fs])[:500]:
            try:
                e['foreign'].append({'database': _nom_base(x.get('database')), 'type': str(x.get('type') or '')[:1],
                                     'name': str(x.get('name') or '')[:128], 'user': str(x.get('user') or '')[:128],
                                     'finished': str(x.get('finished') or '')[:23],
                                     'last_lsn': _lsn_ou_none(x.get('last_lsn'))})
            except (SqlError, AttributeError, TypeError, ValueError):
                continue
        out['instances'].append(e)
    return out


# ============================================================================================== décision (pure)
def chaine_courante(vm_uuid: str, instance: str, database: str) -> dict | None:
    init()
    return db.one("SELECT * FROM sql_chain WHERE vm_uuid=? AND instance=? AND database=? AND state='active' "
                  'ORDER BY started DESC LIMIT 1', (vm_uuid, instance, database))


def dernieres(chain_id: str) -> tuple[dict | None, dict | None]:
    """(base, dernier élément) d'une chaîne."""
    b = db.one("SELECT * FROM sql_backup WHERE chain_id=? AND kind='base' ORDER BY finished LIMIT 1", (chain_id,))
    d = db.one('SELECT * FROM sql_backup WHERE chain_id=? ORDER BY finished DESC, created DESC LIMIT 1', (chain_id,))
    return b, d


def decider(base: dict, chaine: dict | None, derniere: dict | None, base_debut: dict | None, gp: dict,
            now: float) -> tuple[str, str]:
    """(décision, raison) pour une base de l'inventaire : 'base', 'journal' ou 'aucune'.
    base : ligne de l'inventaire ; chaine / derniere / base_debut : catalogue kastel (None si rien)."""
    if base['recovery'] not in ('FULL', 'BULK_LOGGED'):
        return 'aucune', f'mode de récupération {base["recovery"] or "inconnu"} : aucun journal à sauvegarder'
    if base['state'] != 'ONLINE':
        return 'aucune', f'base {base["state"] or "hors ligne"}'
    if base['read_only']:
        return 'aucune', 'base en lecture seule'
    if not base['preferred']:
        return 'aucune', 'groupe de disponibilité : cette réplique n\'est pas la réplique de sauvegarde préférée'
    if base.get('foreign'):
        return 'aucune', 'journaux sauvegardés par un autre outil : ' + base['foreign']
    if base['last_log_backup_lsn'] is None:
        return 'base', 'chaîne des journaux jamais démarrée (aucune sauvegarde complète) : base complète ordinaire'
    if not chaine or not derniere or not base_debut:
        return 'base', 'première base de la chaîne kastel'
    if derniere['kind'] == 'journal' and derniere['last_lsn'] != base['last_log_backup_lsn']:
        return 'base', 'chaîne rompue (journal sauvegardé ailleurs, vers NUL ou mode de récupération changé)'
    if now - base_debut['finished'] >= gp['sql_base_every_days'] * 86400:
        return 'base', f'base de plus de {gp["sql_base_every_days"]} j'
    return 'journal', 'journal'


def etrangers(inv: dict) -> dict[tuple[str, str], str]:
    """(instance, base) → description de l'autre outil qui sauvegarde les journaux (type L non COPY_ONLY, nom hors
    « kastel- »). Les complètes et différentielles des autres outils ne gênent pas la chaîne : ignorées."""
    out = {}
    for i in inv['instances']:
        for f in i['foreign']:
            if f['type'] != 'L' or f['name'].startswith('kastel-'):
                continue
            k = (i['instance'], f['database'])
            if k not in out:
                out[k] = (f'{f["name"] or "sans nom"} ({f["user"] or "compte inconnu"}, {f["finished"][:16]})')
    return out


def continuite(base: dict | None, derniere: dict | None, nouveau: dict) -> str | None:
    """Contrôle d'un nouveau journal par rapport à la chaîne : None s'il la continue, sinon la raison."""
    if nouveau['kind'] != 'journal':
        return None
    if not base or not derniere:
        return 'journal sans base dans la chaîne'
    if derniere['kind'] == 'base':
        if not (int(nouveau['first_lsn']) <= int(base['last_lsn']) < int(nouveau['last_lsn'])):
            return 'le premier journal ne couvre pas la fin de la base'
        return None
    if nouveau['first_lsn'] != derniere['last_lsn']:
        return f'trou dans la chaîne (LSN {derniere["last_lsn"]} attendu, {nouveau["first_lsn"]} reçu)'
    return None


def plan_restauration(sauvegardes: list[dict], at: int) -> dict:
    """Sauvegardes d'une base (catalogue) → {base, logs, stopat_utc, tz_minutes} pour revenir à l'heure at (UTC).
    Base = la plus récente terminée avant at dont les journaux contigus atteignent at."""
    bases = sorted((s for s in sauvegardes if s['kind'] == 'base' and s['finished'] <= at),
                   key=lambda s: s['finished'], reverse=True)
    if not bases:
        raise SqlError('aucune base complète kastel avant cette heure')
    fin = 0
    for b in bases:
        if at == b['finished']:
            return {'base': b, 'logs': [], 'stopat_utc': None, 'tz_minutes': b['tz_minutes']}
        logs = sorted((s for s in sauvegardes if s['kind'] == 'journal' and s['chain_id'] == b['chain_id']
                       and int(s['last_lsn']) > int(b['last_lsn'])), key=lambda s: int(s['first_lsn']))
        chaine, prec = [], None
        for lg in logs:
            if (prec is None and int(lg['first_lsn']) > int(b['last_lsn'])) or \
                    (prec is not None and lg['first_lsn'] != prec['last_lsn']):
                break
            chaine.append(lg)
            prec = lg
            if lg['finished'] >= at:
                return {'base': b, 'logs': chaine, 'stopat_utc': at, 'tz_minutes': lg['tz_minutes']}
        fin = max(fin, chaine[-1]['finished'] if chaine else b['finished'])
    raise SqlError('heure non couverte par les journaux : dernière heure restaurable avant elle '
                   + time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(fin)))


def fenetres(sauvegardes: list[dict]) -> list[dict]:
    """Intervalles restaurables d'une base : [{from, to, chain_id}] (une chaîne = de la fin de sa base au dernier
    journal contigu)."""
    out = []
    par_chaine: dict[str, list[dict]] = {}
    for s in sauvegardes:
        par_chaine.setdefault(s['chain_id'], []).append(s)
    for cid, lst in par_chaine.items():
        b = next((s for s in lst if s['kind'] == 'base'), None)
        if not b:
            continue
        fin, prec = b['finished'], None
        for lg in sorted((s for s in lst if s['kind'] == 'journal' and int(s['last_lsn']) > int(b['last_lsn'])),
                         key=lambda s: int(s['first_lsn'])):
            if (prec is None and int(lg['first_lsn']) > int(b['last_lsn'])) or \
                    (prec is not None and lg['first_lsn'] != prec['last_lsn']):
                break
            fin, prec = lg['finished'], lg
        out.append({'from': b['finished'], 'to': fin, 'chain_id': cid})
    return sorted(out, key=lambda w: w['from'])


def chaines_a_supprimer(chaines: list[dict], now: float, retention_jours: int) -> list[str]:
    """Chaînes (id, started, ended) au-delà de la rétention, sauf la plus récente qui commence avant la limite (elle
    couvre le début de la fenêtre) et la chaîne active."""
    limite = now - retention_jours * 86400
    triees = sorted(chaines, key=lambda c: c['started'])
    couvre = [c for c in triees if c['started'] <= limite]
    garde = couvre[-1]['id'] if couvre else None
    return [c['id'] for c in triees if c['ended'] < limite and c['id'] != garde and c.get('state') != 'active']


# ============================================================================================== scripts invités
_TETE = r"""$ErrorActionPreference = 'Stop'
$p = ConvertFrom-Json @'
{params}
'@
function Q($cn, $sql, $prm) {
  $c = $cn.CreateCommand(); $c.CommandText = $sql; $c.CommandTimeout = 0
  if ($prm) { foreach ($n in $prm.Keys) { [void]$c.Parameters.AddWithValue($n, $prm[$n]) } }
  $t = New-Object System.Data.DataTable; $r = $c.ExecuteReader(); $t.Load($r); $r.Close(); return ,$t
}
function X($cn, $sql, $prm) {
  $c = $cn.CreateCommand(); $c.CommandText = $sql; $c.CommandTimeout = 0
  if ($prm) { foreach ($n in $prm.Keys) { [void]$c.Parameters.AddWithValue($n, $prm[$n]) } }
  [void]$c.ExecuteNonQuery()
}
function Cn($inst) {
  $srv = if ($inst -eq 'MSSQLSERVER') { 'lpc:.' } else { 'lpc:.\' + $inst }
  $cn = New-Object System.Data.SqlClient.SqlConnection("Server=$srv;Integrated Security=SSPI;Connect Timeout=20;Application Name=kastel")
  $cn.Open(); return $cn
}
function Err($e) { $m = $e.Exception.InnerException.Message; if (-not $m) { $m = $e.Exception.Message }; return $m }
function BackupDir($cn) {
  $t = Q $cn "DECLARE @d nvarchar(4000); EXEC master.dbo.xp_instance_regread N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'BackupDirectory', @d OUTPUT; SELECT @d" $null
  return ([string]$t.Rows[0][0]).TrimEnd('\')
}
function Del($d) {
  if (-not (Test-Path -LiteralPath $d)) { return }
  $it = Get-Item -LiteralPath $d -Force
  if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { [System.IO.Directory]::Delete($d, $false); return }
  foreach ($c in @(Get-ChildItem -LiteralPath $d -Force)) {
    if ($c.PSIsContainer -and -not ($c.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { Del $c.FullName }
    elseif ($c.PSIsContainer) { [System.IO.Directory]::Delete($c.FullName, $false) }
    else { [System.IO.File]::Delete($c.FullName) }
  }
  [System.IO.Directory]::Delete($d, $false)
}
function SvcName($inst) { if ($inst -eq 'MSSQLSERVER') { return 'NT SERVICE\MSSQLSERVER' }; return 'NT SERVICE\MSSQL$' + $inst }
function LocalDir($b) {
  if ($b -notmatch '^[A-Za-z]:\\[^"''`$\r\n]{0,200}$') { throw ('dossier de sauvegarde de l''instance refusé (lecteur local, sans apostrophe, guillemet, accent grave ni dollar) : ' + $b) }
  $drv = New-Object System.IO.DriveInfo($b.Substring(0, 1))
  if ($drv.DriveType -ne [System.IO.DriveType]::Fixed) { throw ('dossier de sauvegarde sur un lecteur ' + $drv.DriveType + ' : lecteur local fixe attendu') }
  return $drv
}
function WorkDir($cn, $inst, $tag) {
  $b = BackupDir $cn
  [void](LocalDir $b)
  $d = $b + '\kastel-' + $tag
  if (Test-Path -LiteralPath $d) { throw 'dossier de travail déjà présent' }
  X $cn "EXEC master.dbo.xp_create_subdir @d" @{ '@d' = $d }
  $it = Get-Item -LiteralPath $d -Force
  if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'dossier de travail : point de réanalyse refusé' }
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  $h = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  foreach ($id in @((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')), (New-Object System.Security.Principal.NTAccount((SvcName $inst))))) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $h, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
  }
  $it.SetAccessControl($acl)
  return $d
}
"""

# Inventaire : instances locales (registre), bases utilisateur, état de la chaîne des journaux
# (sys.database_recovery_status.last_log_backup_lsn), réplique préférée d'un groupe de disponibilité, et sauvegardes
# des journaux faites par un autre outil dans msdb.dbo.backupset (type L non COPY_ONLY, nom hors « kastel- ») sur la
# période donnée : la plus récente par base (sortie bornée).
SQL_INVENTAIRE = _TETE + r"""
$res = @()
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
$names = @()
if ($k) { $names = @($k.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) }
foreach ($n in $names) {
  $i = [ordered]@{ instance = $n; databases = @(); foreign = @(); tz_minutes = 0; version = $null; error = $null }
  try {
    $cn = Cn $n
    $t = Q $cn "SELECT DATEPART(TZOFFSET, SYSDATETIMEOFFSET()) AS tz, CONVERT(nvarchar(40), SERVERPROPERTY('ProductVersion')) AS v" $null
    $i.tz_minutes = [int]$t.Rows[0].tz; $i.version = [string]$t.Rows[0].v
    $pref = "1"
    try { [void](Q $cn "SELECT sys.fn_hadr_backup_is_preferred_replica(N'master')" $null); $pref = "sys.fn_hadr_backup_is_preferred_replica(d.name)" } catch { }
    $dbs = Q $cn ("SELECT d.name, d.recovery_model_desc AS recovery, d.state_desc AS state, d.is_read_only, CONVERT(varchar(40), rs.last_log_backup_lsn) AS lsn, " + $pref + " AS preferred FROM sys.databases d JOIN sys.database_recovery_status rs ON rs.database_id = d.database_id WHERE d.database_id > 4") $null
    foreach ($d in $dbs.Rows) {
      $lsn = if ($d.lsn -is [System.DBNull]) { $null } else { [string]$d.lsn }
      $i.databases += [ordered]@{ name = [string]$d.name; recovery = [string]$d.recovery; state = [string]$d.state; read_only = [bool]$d.is_read_only; last_log_backup_lsn = $lsn; preferred = [int]$d.preferred }
    }
    $f = Q $cn "SELECT TOP (1000) database_name, type, ISNULL(name, N'') AS name, ISNULL(user_name, N'') AS uname, CONVERT(varchar(23), backup_finish_date, 126) AS fin, CONVERT(varchar(40), last_lsn) AS lsn FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY database_name ORDER BY backup_finish_date DESC) AS rn FROM msdb.dbo.backupset WHERE backup_finish_date > DATEADD(day, -@j, GETDATE()) AND is_copy_only = 0 AND type = 'L' AND (name IS NULL OR name NOT LIKE N'kastel-%')) x WHERE rn = 1 ORDER BY database_name" @{ '@j' = [int]$p.days }
    foreach ($x in $f.Rows) { $i.foreign += [ordered]@{ database = [string]$x.database_name; type = [string]$x.type; name = [string]$x.name; user = [string]$x.uname; finished = [string]$x.fin; last_lsn = [string]$x.lsn } }
    $cn.Close()
  } catch { $i.error = Err $_ }
  $res += $i
}
ConvertTo-Json -Depth 6 -Compress @{ server = $env:COMPUTERNAME; instances = @($res) }
"""

# Sauvegardes demandées : BACKUP DATABASE (COPY_ONLY sauf chaîne jamais démarrée) ou BACKUP LOG (tail : WITH
# NORECOVERY après RESTRICTED_USER, avant un remplacement), avec CHECKSUM et compression si l'édition la permet, dans
# un sous-dossier du dossier de sauvegarde de l'instance contrôlé avant tout BACKUP (lecteur local fixe, pas de point
# de réanalyse) et protégé (SYSTEM, Administrateurs, service SQL, sans héritage) ; espace libre contrôlé ; nom, base,
# chemin et options passés en paramètres (jamais concaténés) ; ligne de msdb.dbo.backupset relue par le chemin du
# fichier ; fichier découpé en morceaux avec leur empreinte SHA-256.
SQL_SAUVEGARDE = _TETE + r"""
$res = @()
foreach ($g in @($p.instances)) {
  $gi = [ordered]@{ instance = $g.instance; dir = $null; backups = @(); error = $null }
  try {
    $cn = Cn $g.instance
    $gi.dir = WorkDir $cn $g.instance $p.tag
    $drv = New-Object System.IO.DriveInfo($gi.dir.Substring(0, 1))
    $logs = @{}
    foreach ($r in (Q $cn "DBCC SQLPERF(LOGSPACE)" $null).Rows) { $logs[[string]$r[0]] = [double]$r[1] * [double]$r[2] / 100 * 1MB }
    $n = 0
    foreach ($b in @($g.items)) {
      $n += 1
      $ext = if ($b.kind -eq 'base') { 'bak' } else { 'trn' }
      $f = $gi.dir + '\' + $p.tag + '-' + $n + '.' + $ext
      $e = [ordered]@{ database = $b.database; kind = $b.kind; copy_only = [bool]$b.copy_only; file = $f; parts = @(); bytes = 0; row = $null; error = $null }
      try {
        $nom = if ($b.kind -eq 'base') { 'kastel-base' } else { 'kastel-journal' }
        if ($b.kind -eq 'base') {
          $t = Q $cn "SELECT CAST(ISNULL(SUM(CAST(size AS bigint)), 0) * 8192 AS bigint) AS b FROM sys.master_files WHERE database_id = DB_ID(@db) AND type = 0" @{ '@db' = [string]$b.database }
          $est = [double]$t.Rows[0].b
        } else { $est = [double]$logs[[string]$b.database] }
        if ($drv.AvailableFreeSpace -lt 2 * $est + 512MB) { throw ('espace libre insuffisant sur ' + $drv.Name + ' : ' + [math]::Round($drv.AvailableFreeSpace / 1GB, 1) + ' Gio, il faut environ ' + [math]::Round((2 * $est + 512MB) / 1GB, 1) + ' Gio (sauvegarde puis morceaux)') }
        $cmd = if ($b.kind -ne 'base' -and $b.tail) { 'BACKUP LOG @db TO DISK = @f WITH NORECOVERY, CHECKSUM, INIT, FORMAT, NAME = @n' } elseif ($b.kind -ne 'base') { 'BACKUP LOG @db TO DISK = @f WITH CHECKSUM, INIT, FORMAT, NAME = @n' } elseif ($b.copy_only) { 'BACKUP DATABASE @db TO DISK = @f WITH COPY_ONLY, CHECKSUM, INIT, FORMAT, NAME = @n' } else { 'BACKUP DATABASE @db TO DISK = @f WITH CHECKSUM, INIT, FORMAT, NAME = @n' }
        $prm = @{ '@db' = [string]$b.database; '@f' = $f; '@n' = $nom }
        if ($b.tail) { X $cn "DECLARE @s nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(@db) + N' SET RESTRICTED_USER WITH ROLLBACK IMMEDIATE'; EXEC (@s)" @{ '@db' = [string]$b.database } }
        try {
          try { X $cn ($cmd + ', COMPRESSION') $prm } catch { if ((Err $_) -match 'COMPRESSION|compress') { X $cn $cmd $prm } else { throw } }
        } catch {
          if ($b.tail) { try { X $cn "DECLARE @s nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(@db) + N' SET MULTI_USER'; EXEC (@s)" @{ '@db' = [string]$b.database } } catch { } }
          throw
        }
        $r = Q $cn "SELECT TOP 1 s.type, s.is_copy_only, CONVERT(varchar(40), s.first_lsn) AS f, CONVERT(varchar(40), s.last_lsn) AS l, CONVERT(varchar(40), s.database_backup_lsn) AS d, CONVERT(varchar(23), s.backup_start_date, 126) AS st, CONVERT(varchar(23), s.backup_finish_date, 126) AS fi, s.time_zone AS tz FROM msdb.dbo.backupset s JOIN msdb.dbo.backupmediafamily m ON m.media_set_id = s.media_set_id WHERE s.database_name = @db AND m.physical_device_name = @f ORDER BY s.backup_set_id DESC" @{ '@db' = [string]$b.database; '@f' = $f }
        if ($r.Rows.Count) { $x = $r.Rows[0]; $e.row = [ordered]@{ type = [string]$x.type; copy_only = [bool]$x.is_copy_only; first_lsn = [string]$x.f; last_lsn = [string]$x.l; database_backup_lsn = [string]$x.d; started = [string]$x.st; finished = [string]$x.fi; tz = [int]$x.tz } }
        $fs = [System.IO.File]::OpenRead($f)
        try {
          $e.bytes = $fs.Length
          $buf = New-Object byte[] ([int]$p.part); $k = 0
          while ($true) {
            $lu = 0
            while ($lu -lt $buf.Length) { $m = $fs.Read($buf, $lu, $buf.Length - $lu); if ($m -le 0) { break }; $lu += $m }
            if ($lu -le 0) { break }
            $k += 1; $pf = $f + '.' + $k
            $o = [System.IO.File]::Create($pf); $o.Write($buf, 0, $lu); $o.Close()
            $h = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.IO.File]::ReadAllBytes($pf))).Replace('-', '').ToLower()
            $e.parts += [ordered]@{ n = $k; file = $pf; size = $lu; sha256 = $h }
            if ($lu -lt $buf.Length) { break }
          }
        } finally { $fs.Close() }
        Remove-Item -LiteralPath $f -Force
      } catch { $e.error = Err $_ }
      $gi.backups += $e
    }
    $cn.Close()
  } catch { $gi.error = Err $_ }
  $res += $gi
}
ConvertTo-Json -Depth 7 -Compress @{ instances = @($res) }
"""

# Nettoyage : dossier de travail de la session (recalculé depuis le tag, même si la sortie de la sauvegarde était
# illisible) et dossiers kastel-<tag> oubliés depuis plus de 24 h (arrêt brutal) ; points de réanalyse jamais suivis.
SQL_NETTOYAGE = _TETE + r"""
$o = [ordered]@{ ok = $true; removed = 0; errors = @() }
foreach ($inst in @($p.instances)) {
  try {
    $cn = Cn $inst
    $b = BackupDir $cn
    $cn.Close()
    [void](LocalDir $b)
    $d = $b + '\kastel-' + $p.tag
    if (Test-Path -LiteralPath $d) { Del $d; $o.removed += 1 }
    foreach ($x in @(Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue)) {
      if ($x.Name -cmatch '^kastel-[0-9a-f]{12}$' -and $x.LastWriteTime -lt (Get-Date).AddHours(-24)) { Del $x.FullName; $o.removed += 1 }
    }
  } catch { $o.ok = $false; $o.errors += ($inst + ' : ' + (Err $_)) }
}
ConvertTo-Json -Compress $o
"""

# Préparation d'une restauration : dossier de travail (dossier de sauvegarde de l'instance), dossiers par défaut des
# données et des journaux, existence de la base visée.
SQL_PREPARATION = _TETE + r"""
$o = [ordered]@{ dir = $null; data = $null; log = $null; exists = $false; error = $null }
try {
  $cn = Cn $p.instance
  $o.dir = WorkDir $cn $p.instance $p.tag
  $t = Q $cn "SELECT CONVERT(nvarchar(4000), SERVERPROPERTY('InstanceDefaultDataPath')) AS d, CONVERT(nvarchar(4000), SERVERPROPERTY('InstanceDefaultLogPath')) AS l, CASE WHEN DB_ID(@db) IS NULL THEN 0 ELSE 1 END AS e" @{ '@db' = [string]$p.database }
  $o.data = ([string]$t.Rows[0].d).TrimEnd('\'); $o.log = ([string]$t.Rows[0].l).TrimEnd('\'); $o.exists = [bool]$t.Rows[0].e
  $cn.Close()
} catch { $o.error = Err $_ }
ConvertTo-Json -Compress $o
"""

# Restauration : morceaux contrôlés (SHA-256) et réunis, base restaurée WITH NORECOVERY (nouvelle base : absence
# revérifiée juste avant, fichiers déplacés par MOVE ; à la place : REPLACE d'une base laissée en restauration par le
# dernier journal WITH NORECOVERY), journaux WITH NORECOVERY, dernier journal WITH STOPAT (heure locale du serveur SQL)
# et RECOVERY. Tout est passé en paramètres. Échec : nouvelle base supprimée seulement si ce script l'a créée ; base
# remplacée rouverte (RESTORE … WITH RECOVERY) si aucun RESTORE n'a commencé.
SQL_RESTAURATION = _TETE + r"""
$o = [ordered]@{ ok = $false; steps = @(); error = $null; dropped = $false; reopened = $false }
$cn = $null; $cree = $false
try {
  $cn = Cn $p.instance
  $files = @()
  foreach ($s in @($p.steps)) {
    $f = $p.dir + '\' + $s.file
    $out = [System.IO.File]::Create($f)
    try {
      foreach ($pt in @($s.parts)) {
        $pf = $p.dir + '\' + $pt.file
        $b = [System.IO.File]::ReadAllBytes($pf)
        $h = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLower()
        if ($h -ne $pt.sha256) { throw "empreinte du morceau $($pt.file) inattendue" }
        $out.Write($b, 0, $b.Length); Remove-Item -LiteralPath $pf -Force
      }
    } finally { $out.Close() }
    $files += $f
  }
  $db = [string]$p.target
  if ($p.replace) {
    $t = Q $cn "SELECT state_desc FROM sys.databases WHERE name = @db" @{ '@db' = $db }
    if (-not $t.Rows.Count -or [string]$t.Rows[0].state_desc -ne 'RESTORING') { throw 'remplacement : la base doit être en restauration après le dernier journal' }
  } else {
    $t = Q $cn "SELECT CASE WHEN DB_ID(@db) IS NULL THEN 0 ELSE 1 END AS e" @{ '@db' = $db }
    if ([int]$t.Rows[0].e) { throw "la base $db existe déjà : rien n'est restauré" }
  }
  $n = $p.steps.Count
  for ($k = 0; $k -lt $n; $k++) {
    $s = $p.steps[$k]; $f = $files[$k]; $last = ($k -eq $n - 1)
    $prm = @{ '@db' = $db; '@f' = $f }
    if ($s.kind -eq 'base') {
      $w = @('CHECKSUM')
      if ($p.replace) { $w += 'REPLACE' } else {
        $fl = Q $cn "RESTORE FILELISTONLY FROM DISK = @f" @{ '@f' = $f }
        $j = 0
        foreach ($r in $fl.Rows) {
          $t = [string]$r.Type
          if ($t -ne 'D' -and $t -ne 'L') { throw "fichier $($r.LogicalName) de type $t (FILESTREAM, catalogue) : non pris en charge" }
          $ext = [System.IO.Path]::GetExtension([string]$r.PhysicalName); if (-not $ext) { $ext = if ($t -eq 'L') { '.ldf' } else { '.mdf' } }
          $dst = if ($t -eq 'L') { $p.log } else { $p.data }
          $prm["@l$j"] = [string]$r.LogicalName; $prm["@p$j"] = $dst + '\' + $p.target_file + '_' + $j + $ext
          $w += "MOVE @l$j TO @p$j"; $j += 1
        }
      }
      $w += $(if ($last -and -not $p.stopat) { 'RECOVERY' } else { 'NORECOVERY' })
      $cree = $true
      X $cn ('RESTORE DATABASE @db FROM DISK = @f WITH ' + ($w -join ', ')) $prm
    } elseif ($last -and $p.stopat) {
      $prm['@t'] = [string]$p.stopat
      X $cn 'RESTORE LOG @db FROM DISK = @f WITH CHECKSUM, STOPAT = @t, RECOVERY' $prm
    } else {
      X $cn 'RESTORE LOG @db FROM DISK = @f WITH CHECKSUM, NORECOVERY' $prm
    }
    $o.steps += [ordered]@{ kind = $s.kind; file = $s.file; ok = $true }
  }
  X $cn "DECLARE @s nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(@db) + N' SET MULTI_USER'; EXEC (@s)" @{ '@db' = $db }
  $o.ok = $true
} catch {
  $o.error = Err $_
  if ($cn -and $cree -and -not $p.replace) {
    # base créée par ce script : en restauration, ou en ligne si une étape a déjà réussi (jamais une base en ligne
    # apparue entre le contrôle et le RESTORE)
    $k = if ($o.steps.Count) { 1 } else { 0 }
    try { $t = Q $cn "IF EXISTS (SELECT 1 FROM sys.databases WHERE name = @db AND (state_desc <> N'ONLINE' OR @k = 1)) BEGIN DECLARE @s nvarchar(max) = N'DROP DATABASE ' + QUOTENAME(@db); EXEC (@s); SELECT 1 AS d END ELSE SELECT 0 AS d" @{ '@db' = [string]$p.target; '@k' = $k }; $o.dropped = [bool][int]$t.Rows[0].d } catch { }
  }
  if ($cn -and $p.replace -and -not $cree) {
    # échec avant le premier RESTORE : la base d'origine est rouverte (le dernier journal l'avait laissée en restauration)
    try { X $cn 'RESTORE DATABASE @db WITH RECOVERY' @{ '@db' = [string]$p.target }; X $cn "DECLARE @s nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(@db) + N' SET MULTI_USER'; EXEC (@s)" @{ '@db' = [string]$p.target }; $o.reopened = $true } catch { }
  }
} finally {
  if ($cn) { $cn.Close() }
  try { Del $p.dir } catch { }
}
ConvertTo-Json -Depth 5 -Compress $o
"""

# Remise en ligne d'une base laissée en restauration par le dernier journal (remplacement abandonné avant tout
# RESTORE) : aucune donnée perdue, le journal de fin contient tout.
SQL_ROUVRIR = _TETE + r"""
$o = [ordered]@{ ok = $false; error = $null }
try {
  $cn = Cn $p.instance
  X $cn 'RESTORE DATABASE @db WITH RECOVERY' @{ '@db' = [string]$p.database }
  X $cn "DECLARE @s nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(@db) + N' SET MULTI_USER'; EXEC (@s)" @{ '@db' = [string]$p.database }
  $cn.Close(); $o.ok = $true
} catch { $o.error = Err $_ }
ConvertTo-Json -Compress $o
"""


def script(modele: str, params: dict) -> str:
    """Script PowerShell avec ses paramètres en JSON dans un ici-document entre apostrophes (aucune interpolation ;
    JSON sur une ligne, ASCII : la fin « '@ » en début de ligne ne peut pas y apparaître)."""
    js = json.dumps(params, ensure_ascii=True, separators=(',', ':'))
    if '\n' in js or '\r' in js:
        raise SqlError('paramètres invalides')
    return modele.replace('{params}', js, 1)


def _json(texte: str) -> dict:
    m = re.search(r'\{.*\}', texte or '', re.DOTALL)
    if not m:
        raise SqlError('sortie du script illisible : ' + (texte or '').strip()[:300])
    try:
        d = json.loads(m.group(0))
    except ValueError as e:
        raise SqlError(f'sortie du script illisible ({len(texte)} caractères) : {e}') from None
    if not isinstance(d, dict):
        raise SqlError('sortie du script illisible')
    return d


def lire_sauvegardes(texte: str, attendu: dict[str, list[dict]], tag: str,
                     tz_instance: dict[str, int] | None = None) -> list[dict]:
    """Sortie du script de sauvegarde → résultats contrôlés : seules les bases demandées, fichiers dans le dossier de
    travail, morceaux nommés comme prévu, empreintes et LSN au bon format."""
    d = _json(texte)
    out = []
    gis = d.get('instances') or []
    for gi in (gis if isinstance(gis, list) else [])[:16]:
        if not isinstance(gi, dict):
            continue
        inst = str(gi.get('instance') or '')
        if inst not in attendu:
            continue
        rep = gi.get('dir')
        if rep is not None and (not isinstance(rep, str) or not DOSSIER.fullmatch(rep) or not rep.endswith('kastel-' + tag)):
            raise SqlError(f'{inst} : dossier de travail inattendu')
        demandes = {(x['database'], x['kind']) for x in attendu[inst]}
        bks = gi.get('backups') or []
        for b in (bks if isinstance(bks, list) else [bks])[:1000]:
            if not isinstance(b, dict):
                continue
            e = {'instance': inst, 'dir': rep, 'database': str(b.get('database') or ''), 'kind': b.get('kind'),
                 'error': str(b['error'])[:500] if b.get('error') else None, 'parts': [], 'row': None, 'bytes': 0}
            if (e['database'], e['kind']) not in demandes:
                continue
            if gi.get('error') and not e['error']:
                e['error'] = str(gi['error'])[:500]
            if not e['error']:
                try:
                    r = b.get('row') or {}
                    tz = int(r.get('tz', 127))
                    if tz == 127:                 # fuseau inconnu de msdb : celui relevé à l'inventaire
                        tz = (tz_instance or {}).get(inst, 0) // 15
                    e['row'] = {'type': str(r.get('type')), 'copy_only': bool(r.get('copy_only')),
                                'first_lsn': _lsn(r.get('first_lsn')), 'last_lsn': _lsn(r.get('last_lsn')),
                                'database_backup_lsn': _lsn_ou_none(r.get('database_backup_lsn')),
                                'started': utc_de(str(r.get('started')), tz),
                                'finished': utc_de(str(r.get('finished')), tz), 'tz_minutes': tz * 15}
                    if e['row']['type'] != ('D' if e['kind'] == 'base' else 'L'):
                        raise SqlError('type de sauvegarde inattendu')
                    ps = b.get('parts') or []
                    for k, pt in enumerate(ps if isinstance(ps, list) else [ps]):
                        f = str(pt.get('file') or '')
                        nom = f.rsplit('\\', 1)[-1]
                        if f != f'{rep}\\{nom}' or not FICHIER.fullmatch(nom) or int(pt.get('n')) != k + 1 \
                                or not SHA.fullmatch(str(pt.get('sha256') or '')) or not 0 < int(pt.get('size')) <= PART:
                            raise SqlError('morceau de sauvegarde inattendu')
                        e['parts'].append({'n': k + 1, 'file': f, 'name': nom, 'size': int(pt['size']),
                                           'sha256': str(pt['sha256']).lower()})
                    if not e['parts']:
                        raise SqlError('fichier de sauvegarde vide')
                    e['bytes'] = sum(p['size'] for p in e['parts'])
                except (SqlError, AttributeError, TypeError, ValueError) as ex:
                    e['error'] = f'résultat invalide : {ex}'
            out.append(e)
    return out


# ============================================================================================== réglages et état
def reglages(vm_uuid: str) -> tuple[dict | None, dict | None]:
    """(VM, SLA) si la sauvegarde des journaux SQL est active pour la VM, sinon (VM, None)."""
    from . import coherence
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    if not row or not row['sla_id']:
        return row, None
    s = db.one('SELECT * FROM sla WHERE id=?', (row['sla_id'],))
    if not s or not s['enabled'] or not coherence.options(s)['sql_logs']:
        return row, None
    return row, s


def etat(vm_uuid: str, now: float | None = None) -> dict:
    """État SQL d'une VM pour l'API : bases, décision et raison, RPO SQL (âge du dernier journal), fenêtres
    restaurables, chaînes."""
    from . import coherence
    init()
    now = now or time.time()
    row, s = reglages(vm_uuid)
    gp = coherence.options(s) if s else coherence.options(db.one('SELECT * FROM sla WHERE id=?',
                                                                  ((row or {}).get('sla_id'),)))
    v = db.one('SELECT * FROM sql_vm WHERE vm_uuid=?', (vm_uuid,)) or {}
    bases = []
    for st in db.q('SELECT * FROM sql_state WHERE vm_uuid=? ORDER BY instance, database', (vm_uuid,)):
        bk = db.q('SELECT * FROM sql_backup WHERE vm_uuid=? AND instance=? AND database=? ORDER BY finished',
                  (vm_uuid, st['instance'], st['database']))
        der = bk[-1] if bk else None
        dj = next((b for b in reversed(bk) if b['kind'] == 'journal'), None)
        bases.append({**{k: st[k] for k in ('instance', 'database', 'recovery', 'decision', 'reason', 'last_run',
                                              'last_ok', 'last_error', 'foreign_tool')},
                      'last_backup': der['finished'] if der else None,
                      'rpo_s': int(now - der['finished']) if der else None,
                      'last_log': dj['finished'] if dj else None,
                      'windows': fenetres(bk), 'bytes': sum(b['bytes'] for b in bk),
                      'backups': len(bk)})
    return {'vm_uuid': vm_uuid, 'enabled': bool(s), 'minutes': gp['sql_log_minutes'],
            'retention_days': gp['sql_log_retention_days'], 'base_every_days': gp['sql_base_every_days'],
            'last_run': v.get('last_run'), 'last_ok': v.get('last_ok'), 'last_error': v.get('last_error'),
            'server': v.get('server'), 'databases': bases}


def due(vm_uuid: str, gp: dict, now: float) -> bool:
    v = db.one('SELECT last_run, last_error FROM sql_vm WHERE vm_uuid=?', (vm_uuid,))
    if not v or not v['last_run']:
        return True
    return now - v['last_run'] >= gp['sql_log_minutes'] * 60 - 30


def occupee(vm_uuid: str) -> str | None:
    """Raison pour laquelle les journaux SQL d'une VM ne peuvent pas être touchés maintenant : sauvegarde de la VM,
    session de journaux, restauration SQL dont elle est la source ou la cible."""
    if jobs.active_for(vm_uuid):
        return 'sauvegarde de la VM en cours'
    if jobs.active_for('sql:' + vm_uuid):
        return 'sauvegarde des journaux SQL en cours'
    for r in db.q("SELECT target, params FROM session WHERE kind='restauration SQL' AND state IN "
                  "('en attente','en cours')"):
        try:
            prm = json.loads(r['params'] or '{}')
        except ValueError:
            prm = {}
        if r['target'] == 'sqlr:' + vm_uuid or vm_uuid in (prm.get('vm_uuid'), prm.get('target_vm_uuid')):
            return 'restauration SQL en cours'
    return None


def tick(now: float | None = None) -> list[str]:
    """Sessions de sauvegarde des journaux dues (appelé chaque minute par le planificateur). Une VM en cours de
    sauvegarde ou de restauration attend le tour suivant."""
    from . import coherence
    init()
    now = now or time.time()
    out = []
    for row in db.q('SELECT v.uuid, v.name, v.sla_id FROM vm v JOIN sla s ON s.id = v.sla_id WHERE s.enabled = 1'):
        s = db.one('SELECT * FROM sla WHERE id=?', (row['sla_id'],))
        gp = coherence.options(s)
        if not gp['sql_logs'] or row['uuid'].startswith(('pve-', 'hv-')):
            continue
        if occupee(row['uuid']):
            continue
        if due(row['uuid'], gp, now):
            out.append(jobs.submit('journaux SQL', 'sql:' + row['uuid'], row['name'], 'planificateur', {}))
    retention_orphelines(now)
    return out


def retention_orphelines(now: float) -> list[str]:
    """Une fois par heure : rétention des chaînes des VM dont le SLA ne sauvegarde plus les journaux (ou VM sortie de
    l'inventaire) avec la dernière conservation connue ; sans elle, ces chaînes resteraient dans le dépôt."""
    from . import coherence
    if now - (db.get_setting('sql-retention-orphelines') or 0) < 3600:
        return []
    db.set_setting('sql-retention-orphelines', int(now))
    sup = []
    for r in db.q('SELECT DISTINCT vm_uuid FROM sql_chain'):
        u = r['vm_uuid']
        if occupee(u):
            continue
        _row, sla = reglages(u)
        if sla:
            continue                              # VM suivie : rétention faite par sa session
        v = db.one('SELECT retention_days FROM sql_vm WHERE vm_uuid=?', (u,)) or {}
        jours = v.get('retention_days') or coherence.DEFAULT['sql_log_retention_days']
        try:
            sup += appliquer_retention(u, {'sql_log_retention_days': jours}, None, now)
        except Exception:  # noqa: BLE001, S112 - dépôt indisponible : nouvel essai à l'heure suivante
            continue
    return sup


def submit_now(vm_uuid: str, actor: str) -> str:
    init()
    row, s = reglages(vm_uuid)
    if not row:
        raise SqlError('VM inconnue')
    if not s:
        raise SqlError('sauvegarde des journaux SQL désactivée dans le SLA de la VM')
    a = jobs.active_for('sql:' + vm_uuid)
    if a:
        return a['id']
    o = occupee(vm_uuid)
    if o:
        raise SqlError(o)
    return jobs.submit('journaux SQL', 'sql:' + vm_uuid, row['name'], actor, {})


# ============================================================================================== session de sauvegarde
def _guest(c, vm, auth, body: str, timeout: int, label: str) -> dict:
    from . import coherence
    r = coherence.run_guest_script(c, vm, auth, True, body, timeout, label, limite=SORTIE_MAX)
    if r['timeout']:
        raise SqlError(f'{label} : délai de {timeout} s dépassé')
    return r


def _etat_base(vm_uuid, inst, base, **kw):
    cols = ', '.join(kw)
    db.x(f'INSERT INTO sql_state(vm_uuid, instance, database, {cols}) VALUES(?,?,?{",?" * len(kw)}) '
         f'ON CONFLICT(vm_uuid, instance, database) DO UPDATE SET '
         + ', '.join(f'{k}=excluded.{k}' for k in kw), (vm_uuid, inst, base, *kw.values()))


def _deposer(ctx, c, vm, auth, repo: dict, vm_uuid: str, chain_id: str, bid: str, e: dict) -> None:
    """Morceaux rapatriés par les VMware Tools (empreinte contrôlée) puis déposés chiffrés dans le dépôt."""
    from . import engine
    os.makedirs(config.TRAVAIL, exist_ok=True)
    for pt in e['parts']:
        data = c.guest_download(vm, auth, pt['file'])
        if len(data) != pt['size'] or hashlib.sha256(data).hexdigest() != pt['sha256']:
            raise SqlError(f'{pt["name"]} : taille ou empreinte différente de celle de l\'invité')
        fd, tmp = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.sql-')
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            engine.run(repo, ['put-blob', '--vm', espace(vm_uuid), '--point', chain_id, '--name',
                              f'{bid}-{pt["n"]}', '--in', tmp])
        finally:
            os.unlink(tmp)
        del data
        ctx.check()


def _nouvelle_chaine(vm_uuid, inst, base, repo_id, debut) -> str:
    cid = 'c' + db.new_id()
    db.x("UPDATE sql_chain SET state='close' WHERE vm_uuid=? AND instance=? AND database=? AND state='active'",
         (vm_uuid, inst, base))
    db.x("INSERT INTO sql_chain(id, vm_uuid, instance, database, repository_id, started, ended, state, created) "
         "VALUES(?,?,?,?,?,?,?,'active',?)", (cid, vm_uuid, inst, base, repo_id, debut, debut, int(time.time())))
    return cid


def sauvegarder(ctx, c, vm, auth, vm_uuid: str, sla: dict, gp: dict, seulement: tuple[str, str] | None = None) -> dict:
    """Inventaire, décision par base, sauvegardes, dépôt, catalogue, contrôle de la chaîne. seulement : (instance,
    base) à traiter seule."""
    from . import repos
    init()
    now = time.time()
    inv = lire_inventaire(_guest(c, vm, auth, script(SQL_INVENTAIRE, {'days': ETRANGERS_JOURS}), 300,
                                 'inventaire SQL')['output'])
    db.x('INSERT INTO sql_vm(vm_uuid, server) VALUES(?,?) ON CONFLICT(vm_uuid) DO UPDATE SET server=excluded.server',
         (vm_uuid, inv['server']))
    autres = etrangers(inv)
    plan: dict[str, list[dict]] = {}
    res = {'instances': [], 'done': 0, 'skipped': 0, 'errors': []}
    for i in inv['instances']:
        if i['error']:
            res['errors'].append(f'{i["instance"]} : {i["error"]}')
            ctx.log(f'SQL {i["instance"]} : {i["error"]}')
            continue
        for b in i['databases']:
            if seulement and (i['instance'], b['name']) != seulement:
                continue
            b = {**b, 'foreign': autres.get((i['instance'], b['name']))}
            ch = chaine_courante(vm_uuid, i['instance'], b['name'])
            base0, der = dernieres(ch['id']) if ch else (None, None)
            dec, raison = decider(b, ch, der, base0, gp, now)
            _etat_base(vm_uuid, i['instance'], b['name'], recovery=b['recovery'], decision=dec, reason=raison,
                       foreign_tool=b['foreign'], last_run=int(now))
            if dec == 'aucune':
                res['skipped'] += 1
                if b['foreign']:
                    ctx.log(f'SQL {i["instance"]}/{b["name"]} : {raison} : refusé')
                    db.alert('warning', 'sql', vm.name, f'{i["instance"]}/{b["name"]} : {raison} ; sauvegarde des '
                             'journaux par kastel refusée pour cette base')
                continue
            if dec == 'base':
                st = db.one('SELECT base_failed FROM sql_state WHERE vm_uuid=? AND instance=? AND database=?',
                            (vm_uuid, i['instance'], b['name'])) or {}
                if st.get('base_failed') and now - st['base_failed'] < BASE_PAUSE:
                    res['skipped'] += 1
                    ctx.log(f'SQL {i["instance"]}/{b["name"]} : base en échec il y a moins d\'une heure : '
                            'nouvel essai plus tard')
                    continue
            if raison.startswith('chaîne rompue'):
                db.alert('warning', 'sql', vm.name, f'{i["instance"]}/{b["name"]} : {raison} ; nouvelle base')
            plan.setdefault(i['instance'], []).append({'database': b['name'], 'kind': dec,
                                                       'copy_only': b['last_log_backup_lsn'] is not None,
                                                       'raison': raison})
    if not plan:
        return res
    tag = secrets.token_hex(6)
    repo = repos.get(sla['repository_id'])
    repos.mount(repo)
    params = {'tag': tag, 'part': PART, 'instances': [
        {'instance': k, 'items': [{x: it[x] for x in ('database', 'kind', 'copy_only')} for it in v]}
        for k, v in plan.items()]}
    nb = sum(len(v) for v in plan.values())
    ctx.log(f'SQL : {nb} sauvegarde(s) : ' + ', '.join(f'{k}/{it["database"]} ({it["kind"]})'
                                                      for k, v in plan.items() for it in v))
    try:
        try:
            sortie = _guest(c, vm, auth, script(SQL_SAUVEGARDE, params), 6 * 3600, 'sauvegarde SQL')['output']
            resultats = lire_sauvegardes(sortie, plan, tag,
                                         {i['instance']: i['tz_minutes'] for i in inv['instances']})
        except SqlError as ex:
            # sortie illisible ou dossier refusé : chaque sauvegarde demandée est en échec (une base attendra une
            # heure), le dossier de travail est nettoyé ci-dessous
            resultats = [{'instance': k, 'database': it['database'], 'kind': it['kind'], 'error': str(ex)[:500]}
                         for k, v in plan.items() for it in v]
        vus = {(e['instance'], e['database']) for e in resultats}
        for k, v in plan.items():
            for it in v:
                if (k, it['database']) not in vus:
                    resultats.append({'instance': k, 'database': it['database'], 'kind': it['kind'],
                                      'error': 'absente de la sortie du script'})
        for e in resultats:
            cle = f'{e["instance"]}/{e["database"]}'
            err = e['error'] or _cataloguer(ctx, c, vm, auth, vm_uuid, repo, e)
            if err:
                res['errors'].append(f'{cle} : {err}')
                ctx.log(f'SQL {cle} : {err}')
                _etat_base(vm_uuid, e['instance'], e['database'], last_error=err[:500],
                           **({'base_failed': int(now)} if e['kind'] == 'base' else {}))
                continue
            _etat_base(vm_uuid, e['instance'], e['database'], last_ok=e['row']['finished'], last_error=None,
                       base_failed=None)
            res['done'] += 1
            res.setdefault('ok', []).append((e['instance'], e['database']))
    finally:
        # dossier de travail recalculé par le script depuis le tag : nettoyé même si la sortie était illisible
        try:
            r = _json(_guest(c, vm, auth, script(SQL_NETTOYAGE, {'tag': tag, 'instances': sorted(plan)}), 300,
                             'nettoyage SQL')['output'])
            if not r.get('ok'):
                ctx.log('nettoyage du dossier de travail SQL : ' + '; '.join(map(str, r.get('errors') or []))[:500])
                db.alert('warning', 'sql', vm.name, 'fichiers de sauvegarde SQL laissés dans la VM (nettoyage refusé)')
        except Exception as ex:  # noqa: BLE001 - signalé : des fichiers de sauvegarde restent dans l'invité
            ctx.log(f'nettoyage du dossier de travail SQL impossible : {ex}')
            db.alert('warning', 'sql', vm.name, f'fichiers de sauvegarde SQL laissés dans la VM : {ex}')
    return res


def _cataloguer(ctx, c, vm, auth, vm_uuid: str, repo: dict, e: dict) -> str | None:
    """Sauvegarde contrôlée par lire_sauvegardes → chaîne vérifiée, morceaux déposés, catalogue ; la raison si elle
    est inutilisable."""
    cle = f'{e["instance"]}/{e["database"]}'
    r = e['row']
    ch = chaine_courante(vm_uuid, e['instance'], e['database'])
    base0, der = dernieres(ch['id']) if ch else (None, None)
    if e['kind'] != 'base' and not ch:
        return 'journal sans chaîne kastel active : nouvelle base au prochain tour'
    rompu = continuite(base0, der, {'kind': e['kind'], **r})
    if rompu:
        # journal sauvegardé mais inutilisable : la chaîne repart d'une base au prochain tour
        db.alert('warning', 'sql', vm.name, f'{cle} : {rompu}')
        if ch:
            db.x("UPDATE sql_chain SET state='rompue' WHERE id=?", (ch['id'],))
        return f'{rompu} : nouvelle base au prochain tour'
    cid = _nouvelle_chaine(vm_uuid, e['instance'], e['database'], repo['id'], r['finished']) \
        if e['kind'] == 'base' else ch['id']
    bid = 'b' + db.new_id()
    _deposer(ctx, c, vm, auth, repo if e['kind'] == 'base' else repos_de(ch), vm_uuid, cid, bid, e)
    db.x('INSERT INTO sql_backup(id, chain_id, vm_uuid, instance, database, kind, copy_only, first_lsn, '
         'last_lsn, database_backup_lsn, started, finished, tz_minutes, bytes, parts, repository_id, '
         'session_id, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
         (bid, cid, vm_uuid, e['instance'], e['database'], e['kind'], int(r['copy_only']), r['first_lsn'],
          r['last_lsn'], r['database_backup_lsn'], r['started'], r['finished'], r['tz_minutes'], e['bytes'],
          json.dumps([{k: p[k] for k in ('n', 'name', 'size', 'sha256')} for p in e['parts']]),
          repo['id'] if e['kind'] == 'base' else ch['repository_id'], ctx.id, int(time.time())))
    db.x('UPDATE sql_chain SET ended=? WHERE id=?', (r['finished'], cid))
    ctx.log(f'SQL {cle} : {"base" if e["kind"] == "base" else "journal"} {e["bytes"] >> 10} Kio, '
            f'LSN {r["first_lsn"]} → {r["last_lsn"]}')
    return None


def repos_de(chaine: dict) -> dict:
    """Dépôt d'une chaîne (un journal rejoint toujours le dépôt de sa base)."""
    from . import repos
    repo = repos.get(chaine['repository_id'])
    repos.mount(repo)
    return repo


def appliquer_retention(vm_uuid: str, gp: dict, ctx=None, now: float | None = None) -> list[str]:
    from . import engine, repos
    init()
    now = now or time.time()
    sup = []
    paires = db.q('SELECT DISTINCT instance, database FROM sql_chain WHERE vm_uuid=?', (vm_uuid,))
    for p in paires:
        ch = db.q('SELECT * FROM sql_chain WHERE vm_uuid=? AND instance=? AND database=?',
                  (vm_uuid, p['instance'], p['database']))
        for cid in chaines_a_supprimer(ch, now, gp['sql_log_retention_days']):
            c = next(x for x in ch if x['id'] == cid)
            try:
                repo = repos.get(c['repository_id'])
                repos.mount(repo)
                engine.run(repo, ['forget', '--vm', espace(vm_uuid), '--point', cid])
            except Exception as ex:  # noqa: BLE001 - dossier déjà absent : le catalogue suit
                if 'inexistant' not in str(ex):
                    if ctx:
                        ctx.log(f'chaîne SQL {cid} non supprimée du dépôt : {ex}')
                    continue
            db.x('DELETE FROM sql_backup WHERE chain_id=?', (cid,))
            db.x('DELETE FROM sql_chain WHERE id=?', (cid,))
            sup.append(cid)
    if sup and ctx:
        ctx.log(f'rétention SQL : {len(sup)} chaîne(s) supprimée(s)')
    return sup


def _ouvrir(vm_uuid: str, sla: dict | None):
    """Connexion vCenter, VM allumée avec VMware Tools, compte invité de l'usage sql."""
    from . import coherence, comptes_invites, vsphere
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    if not row:
        raise SqlError('VM inconnue de kastel (inventaire)')
    c = vsphere.open_vc(row['vcenter_id'])
    try:
        vm = c.vm_by_uuid(vm_uuid)
        if not coherence.is_windows(vm):
            raise SqlError('VM non Windows : SQL Server pris en charge sous Windows seulement')
        if vm.runtime.powerState != 'poweredOn' or vm.guest.toolsRunningStatus != 'guestToolsRunning':
            raise SqlError('VM éteinte ou VMware Tools arrêtés')
        auth = coherence.guest_auth(c, vm, sla, True, 'sql', vm_uuid)
        if auth is None:
            raise SqlError(comptes_invites.absence(vm_uuid, True, 'sql'))
    except BaseException:
        c.close()
        raise
    return row, c, vm, auth


@jobs.register('journaux SQL')
def run_session(ctx: jobs.Ctx) -> dict:
    from . import coherence
    init()
    vm_uuid = ctx.session['target'].split(':', 1)[1]
    now = int(time.time())
    db.x('INSERT INTO sql_vm(vm_uuid, last_run) VALUES(?,?) ON CONFLICT(vm_uuid) DO UPDATE SET last_run=excluded.last_run',
         (vm_uuid, now))
    row, s = reglages(vm_uuid)
    if not s:
        raise SqlError('sauvegarde des journaux SQL désactivée dans le SLA de la VM')
    gp = coherence.options(s)
    db.x('UPDATE sql_vm SET retention_days=? WHERE vm_uuid=?', (gp['sql_log_retention_days'], vm_uuid))
    try:
        row, c, vm, auth = _ouvrir(vm_uuid, s)
        try:
            res = sauvegarder(ctx, c, vm, auth, vm_uuid, s, gp)
        finally:
            c.close()
        res['retention'] = appliquer_retention(vm_uuid, gp, ctx)
    except Exception as e:
        db.x('UPDATE sql_vm SET last_error=? WHERE vm_uuid=?', (str(e)[:500], vm_uuid))
        prev = db.one('SELECT last_ok FROM sql_vm WHERE vm_uuid=?', (vm_uuid,)) or {}
        if not prev.get('last_ok') or now - prev['last_ok'] > 2 * gp['sql_log_minutes'] * 60:
            db.alert('warning', 'sql', (row or {}).get('name') or vm_uuid, f'journaux SQL non sauvegardés : {e}')
        raise
    db.x('UPDATE sql_vm SET last_error=? WHERE vm_uuid=?', ('; '.join(res['errors'])[:500] or None, vm_uuid))
    if not res['errors']:
        db.x('UPDATE sql_vm SET last_ok=? WHERE vm_uuid=?', (now, vm_uuid))
    return res


# ============================================================================================== restauration
def sauvegardes_de(vm_uuid: str, instance: str, database: str) -> list[dict]:
    init()
    return db.q('SELECT * FROM sql_backup WHERE vm_uuid=? AND instance=? AND database=? ORDER BY finished',
                (vm_uuid, instance, database))


def valider_restauration(d: dict) -> dict:
    """Demande de restauration (API) : source, heure, cible (même VM par défaut), nouveau nom ou remplacement."""
    init()
    vm_uuid = str(d.get('vm_uuid') or '')
    inst, base = str(d.get('instance') or ''), d.get('database')
    if not INSTANCE.fullmatch(inst):
        raise SqlError('instance SQL invalide')
    _nom_base(base)
    try:
        at = int(d.get('at'))
    except (TypeError, ValueError):
        raise SqlError('heure : époque UTC en secondes') from None
    bk = sauvegardes_de(vm_uuid, inst, base)
    if not bk:
        raise SqlError('aucune sauvegarde kastel de cette base')
    plan = plan_restauration(bk, at)
    cible = str(d.get('target_vm_uuid') or vm_uuid)
    tinst = str(d.get('target_instance') or inst)
    if not INSTANCE.fullmatch(tinst):
        raise SqlError('instance cible invalide')
    if not db.one('SELECT 1 FROM vm WHERE uuid=?', (cible,)):
        raise SqlError('VM cible inconnue')
    replace = bool(d.get('replace'))
    if replace:
        if cible != vm_uuid or tinst != inst:
            raise SqlError('remplacement : seulement la base d\'origine, sur sa VM et son instance')
        nom = base
        if d.get('confirm') != base:
            raise SqlError('remplacement : recopier le nom exact de la base pour confirmer')
    else:
        nom = (d.get('new_name') or '').strip()
        if not NOUVEAU_NOM.fullmatch(nom):
            raise SqlError('nouveau nom : lettres, chiffres, espace, _ . - (100 caractères)')
        if nom == base and cible == vm_uuid and tinst == inst:
            raise SqlError('nouveau nom identique à la base d\'origine : choisir « remplacer »')
    return {'vm_uuid': vm_uuid, 'instance': inst, 'database': base, 'at': at, 'target_vm_uuid': cible,
            'target_instance': tinst, 'target': nom, 'replace': replace,
            'plan': {'base': plan['base']['id'], 'logs': [x['id'] for x in plan['logs']],
                     'stopat': local_de(plan['stopat_utc'], plan['tz_minutes']) if plan['stopat_utc'] else None}}


def submit_restauration(d: dict, actor: str) -> str:
    v = valider_restauration(d)
    row = db.one('SELECT name FROM vm WHERE uuid=?', (v['target_vm_uuid'],))
    # source d'abord puis cible (ordre fixe : un ensemble Python a un ordre qui change d'un lancement à l'autre)
    for u in dict.fromkeys((v['vm_uuid'], v['target_vm_uuid'])):
        o = occupee(u)
        if o:
            raise SqlError(f'{o} sur la VM {"source" if u == v["vm_uuid"] else "cible"} : réessayer ensuite')
    db.audit(actor, '-', 'sql.restaurer', f'{v["instance"]}/{v["database"]}',
             {k: v[k] for k in ('at', 'target_vm_uuid', 'target_instance', 'target', 'replace')})
    return jobs.submit('restauration SQL', 'sqlr:' + v['target_vm_uuid'], row['name'], actor, v)


def _nom_fichier(nom: str) -> str:
    """Préfixe des fichiers d'une nouvelle base (MOVE) : caractères sûrs seulement."""
    return re.sub(r'[^A-Za-z0-9_.-]', '_', nom)[:60] or 'base'


def _journal_de_fin(ctx, c, vm, auth, p: dict) -> None:
    """Remplacement : dernier journal BACKUP LOG … WITH NORECOVERY (la base passe en restauration, plus aucune
    transaction ne se perd), rapatrié et catalogué dans la chaîne avant tout RESTORE ; sinon la base est rouverte et le
    remplacement abandonné."""
    ch = chaine_courante(p['vm_uuid'], p['instance'], p['database'])
    if not ch:
        raise SqlError('remplacement : aucune chaîne kastel active pour cette base (le dernier journal ne pourrait pas '
                       'être gardé) ; restaurer dans une nouvelle base, ou sauvegarder les journaux d\'abord')
    tag = secrets.token_hex(6)
    plan = {p['instance']: [{'database': p['database'], 'kind': 'journal', 'copy_only': False, 'tail': True}]}
    ctx.log('dernier journal (WITH NORECOVERY) avant remplacement…')
    try:
        sortie = _guest(c, vm, auth, script(SQL_SAUVEGARDE, {'tag': tag, 'part': PART, 'instances': [
            {'instance': p['instance'], 'items': plan[p['instance']]}]}), 6 * 3600, 'dernier journal SQL')['output']
        e = next((x for x in lire_sauvegardes(sortie, plan, tag) if x['database'] == p['database']), None)
        err = 'absent de la sortie du script' if e is None else (e['error'] or
                                                                   _cataloguer(ctx, c, vm, auth, p['vm_uuid'],
                                                                               repos_de(ch), e))
        if err:
            raise SqlError(f'dernier journal : {err}')
    except Exception:
        try:
            r = _json(_guest(c, vm, auth, script(SQL_ROUVRIR, {'instance': p['instance'],
                                                               'database': p['database']}), 600,
                             'réouverture SQL')['output'])
            ctx.log('base rouverte, remplacement abandonné' if r.get('ok') else
                    f'réouverture : {r.get("error")} (la base est peut-être restée en ligne)')
        except Exception as ex:  # noqa: BLE001 - signalé à l'opérateur
            ctx.log(f'réouverture impossible : {ex} ; RESTORE DATABASE … WITH RECOVERY à faire')
        raise
    finally:
        try:
            _guest(c, vm, auth, script(SQL_NETTOYAGE, {'tag': tag, 'instances': [p['instance']]}), 300, 'nettoyage SQL')
        except Exception as ex:  # noqa: BLE001
            ctx.log(f'nettoyage du dossier de travail SQL impossible : {ex}')


def _restaurer(ctx, p: dict, s_t: dict | None) -> dict:
    from . import engine, repos
    _row, c, vm, auth = _ouvrir(p["target_vm_uuid"], s_t)
    try:
        ids = [p['plan']['base']] + p['plan']['logs']
        rows = {b['id']: b for b in sauvegardes_de(p['vm_uuid'], p['instance'], p['database'])}
        if any(i not in rows for i in ids):
            raise SqlError('sauvegarde du plan supprimée entre-temps (rétention) : relancer la restauration')
        tag = secrets.token_hex(6)
        try:
            prep = _json(_guest(c, vm, auth, script(SQL_PREPARATION, {'instance': p['target_instance'], 'tag': tag,
                                                                       'database': p['target']}), 300,
                                'préparation SQL')['output'])
            if prep.get('error'):
                raise SqlError(f'préparation : {prep["error"]}')
            rep = prep.get('dir')
            if not isinstance(rep, str) or not DOSSIER.fullmatch(rep) or not rep.endswith('kastel-' + tag):
                raise SqlError('dossier de travail inattendu')
            if prep.get('exists') and not p['replace']:
                raise SqlError(f'la base {p["target"]} existe déjà sur l\'instance cible')
            if p['replace'] and not prep.get('exists'):
                raise SqlError(f'la base {p["target"]} n\'existe plus sur l\'instance : restaurer dans une nouvelle base')
            for k in ('data', 'log'):
                if not isinstance(prep.get(k), str) or not re.fullmatch(r'^[A-Za-z]:\\[^"\'\r\n\x00`$]{0,240}$', prep[k]):
                    raise SqlError('dossiers de données de l\'instance illisibles')
            steps = []
            for n, i in enumerate(ids):
                b = rows[i]
                repo = repos.get(b['repository_id'])
                repos.mount(repo)
                parts = []
                for pt in json.loads(b['parts']):
                    os.makedirs(config.TRAVAIL, exist_ok=True)
                    fd, tmp = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.sql-')
                    os.close(fd)
                    try:
                        engine.run(repo, ['get-blob', '--vm', espace(p['vm_uuid']), '--point', b['chain_id'],
                                          '--name', f'{b["id"]}-{pt["n"]}', '--out', tmp])
                        with open(tmp, 'rb') as f:
                            data = f.read()
                    finally:
                        os.unlink(tmp)
                    if hashlib.sha256(data).hexdigest() != pt['sha256']:
                        raise SqlError(f'morceau {pt["name"]} altéré dans le dépôt')
                    nom = f'{tag}-{n + 1}.{"bak" if b["kind"] == "base" else "trn"}.{pt["n"]}'
                    c.guest_upload(vm, auth, f'{rep}\\{nom}', data)
                    parts.append({'file': nom, 'sha256': pt['sha256']})
                    del data
                    ctx.check()
                steps.append({'kind': b['kind'], 'file': f'{tag}-{n + 1}.{"bak" if b["kind"] == "base" else "trn"}',
                              'parts': parts})
                ctx.progress((n + 1) / (len(ids) + 1) * 0.8)
            if p['replace']:
                _journal_de_fin(ctx, c, vm, auth, p)
            ctx.log(f'restauration de {p["instance"]}/{p["database"]} dans {p["target_instance"]}/{p["target"]} '
                    f'({len(ids) - 1} journal(aux)' + (f', arrêt à {p["plan"]["stopat"]} heure du serveur SQL)'
                                                      if p['plan']['stopat'] else ')'))
            r = _json(_guest(c, vm, auth, script(SQL_RESTAURATION, {
                'instance': p['target_instance'], 'dir': rep, 'steps': steps, 'target': p['target'],
                'target_file': _nom_fichier(p['target']), 'replace': p['replace'], 'stopat': p['plan']['stopat'],
                'data': prep['data'], 'log': prep['log']}), 6 * 3600, 'restauration SQL')['output'])
        finally:
            try:
                _guest(c, vm, auth, script(SQL_NETTOYAGE, {'tag': tag, 'instances': [p['target_instance']]}), 300,
                       'nettoyage SQL')
            except Exception as ex:  # noqa: BLE001
                ctx.log(f'nettoyage du dossier de travail SQL impossible : {ex}')
    finally:
        c.close()
    if not r.get('ok'):
        msg = str(r.get('error') or 'échec')[:500]
        if r.get('dropped'):
            msg += ' (base partielle supprimée)'
        elif r.get('reopened'):
            msg += ' (base d\'origine rouverte, rien n\'a été remplacé)'
        elif p['replace']:
            msg += ' (la base reste en restauration : relancer la restauration ; le dernier journal est dans kastel)'
        raise SqlError(f'restauration SQL : {msg}')
    return r


@jobs.register('restauration SQL')
def run_restauration(ctx: jobs.Ctx) -> dict:
    init()
    p = ctx.params
    src = db.one('SELECT * FROM vm WHERE uuid=?', (p['vm_uuid'],))
    tgt = db.one('SELECT * FROM vm WHERE uuid=?', (p['target_vm_uuid'],))
    if not src or not tgt:
        raise SqlError('VM inconnue')
    s_t = db.one('SELECT * FROM sla WHERE id=?', (tgt['sla_id'],)) if tgt['sla_id'] else None
    try:
        r = _restaurer(ctx, p, s_t)
    except Exception as e:
        db.audit(ctx.session['actor'], '-', 'sql.restauration.echec', f'{p["target_instance"]}/{p["target"]}',
                 {'source': f'{p["instance"]}/{p["database"]}', 'vm_source': src['name'], 'vm_cible': tgt['name'],
                  'replace': p['replace'], 'erreur': str(e)[:300]})
        raise
    db.audit(ctx.session['actor'], '-', 'sql.restauree', f'{p["target_instance"]}/{p["target"]}',
             {'source': f'{p["instance"]}/{p["database"]}', 'vm_source': src['name'], 'vm_cible': tgt['name'],
              'at': p['at'], 'replace': p['replace']})
    return {'ok': True, 'database': p['target'], 'instance': p['target_instance'], 'stopat': p['plan']['stopat'],
            'steps': len(r.get('steps') or [])}

"""Cohérence applicative des sauvegardes de VM vSphere (traitement invité, « application-aware »).

Réglages par SLA (colonne sla.guest_processing, JSON) :
- cohérence applicative exigée (échec de la session si elle n'est pas obtenue), préférée (repli signalé par une
  alerte) ou désactivée (snapshot sans quiescence, cohérence brute) ;
- type de sauvegarde VSS demandé à VMware Tools (VirtualMachineWindowsQuiesceSpec.vssBackupType) : copie
  (VSS_BT_COPY, historique des applications inchangé) ou complète (VSS_BT_FULL, l'application enregistre la
  sauvegarde : base pour la troncature des journaux) ; délai de quiescence (GuestQuiesceSpec.timeout, 5 à 240 min) ;
- troncature des journaux de transactions SQL Server après une sauvegarde réussie (VSS complète exigée) ;
- scripts pré et post (Windows : PowerShell, Linux : sh) déposés et lancés par l'API invité de VMware Tools
  (GuestOperationsManager, aucun accès réseau à la VM), avec délai et code retour, échec ou alerte selon le réglage ;
- comptes invités (Windows, Linux) pour les scripts, la lecture de l'état des writers VSS et la troncature.

Après chaque snapshot, le niveau réel est relu et enregistré dans le point : « applicative » (writers VSS présents
dans le manifeste VSS du snapshot, ou script pré réussi avant une quiescence), « système de fichiers » (quiescence
sans writer : manifeste réduit au document des composants, ou gel des systèmes de fichiers Linux), « brute »
(sans quiescence) ou « arrêt » (VM éteinte). Le manifeste vss-manifest*.zip est celui que VMware Tools dépose dans le
dossier des snapshots (propriété backupManifest de l'arbre des snapshots) : s'il ne contient que le document des
composants (backupComponents), la quiescence est restée au niveau du système de fichiers ; s'il contient aussi les
manifestes des writers, elle est applicative (guide de programmation VDDK, « Windows Backup Implementations »).

Les fonctions d'analyse (manifeste, sortie de vssadmin, niveau, options) sont pures et testées sans vCenter."""
from __future__ import annotations

import io
import json
import re
import secrets
import time
import zipfile
from xml.etree import ElementTree

MODES = ('required', 'preferred', 'disabled')
VSS_TYPES = {'copy': 5, 'full': 1}          # VSS_BACKUP_TYPE : VSS_BT_FULL = 1, VSS_BT_COPY = 5
FAILURE = ('fail', 'alert')
SCRIPT_MAX = 64 * 1024
USER = re.compile(r'^[A-Za-z0-9._@\\-]{1,104}$')
DEFAULT = {'app_consistency': 'preferred', 'vss_type': 'copy', 'truncate_sql': False, 'quiesce_timeout_min': 15,
           'pre_script_windows': '', 'post_script_windows': '', 'pre_script_linux': '', 'post_script_linux': '',
           'script_timeout_s': 300, 'script_failure': 'fail', 'guest_user_windows': '', 'guest_user_linux': '',
           'guest_shared': None, 'sql_logs': False, 'sql_log_minutes': 15, 'sql_log_retention_days': 14,
           'sql_base_every_days': 7}
# guest_shared : compte invité du SLA envoyé aux VM sans identifiant propre (comptes_invites.py) ; absent = non (les
# SLA antérieurs qui avaient un compte reçoivent true une fois, db._migrer_compte_partage). sql_logs : sauvegarde des journaux SQL Server par kastel
# (sqllogs.py), toutes les sql_log_minutes, base complète native tous les sql_base_every_days, conservée
# sql_log_retention_days ; incompatible avec la troncature (BACKUP LOG … TO DISK = 'NUL' casse la chaîne).
SQL_BORNES = {'sql_log_minutes': (5, 60), 'sql_log_retention_days': (1, 365), 'sql_base_every_days': (1, 31)}
NIVEAUX = ('arrêt', 'applicative', 'système de fichiers', 'brute')
# VMware Tools 10.1.0 (toolsVersion = majeur × 1024 + mineur × 32 + correctif) : CreateSnapshotEx_Task
TOOLS_EX = 10 * 1024 + 1 * 32
# writers VSS de Windows (noms et identifiants publiés par Microsoft, « In-Box VSS Writers »), pour nommer ceux d'un
# manifeste sans métadonnées ; les writers des applications (SQL Server, Exchange…) sont nommés par leur manifeste
WRITERS = {
    'b2014c9e-8711-4c5c-a5a9-3cf384484757': 'NTDS',
    'be000cbe-11fe-4426-9c58-531aa6355fc4': 'ASR Writer',
    '4969d978-be47-48b0-b100-f328f07ac1e0': 'BITS Writer',
    '6f5b15b5-da24-4d88-b737-63063e3a1f86': 'Certificate Authority',
    '542da469-d3e1-473c-9f4f-7847f01fc64f': 'COM+ REGDB Writer',
    'be9ac81e-3619-421f-920f-4c6fea9e93ad': 'Dhcp Jet Writer',
    '12ce4370-5bb7-4c58-a76a-e5d5097e3674': 'FSRM Writer',
    '2a40fd15-dfca-4aa8-a654-1f8c654603f6': 'IIS Config Writer',
    '59b1f0cf-90ef-465f-9609-6ca8b2938366': 'IIS Metabase Writer',
    'cd3f2362-8bef-46c7-9181-d62844cdc0b2': 'MSSearch Service Writer',
    '0bada1de-01a9-4625-8278-69e735f39dd2': 'Performance Counters Writer',
    'afbab4a2-367d-4d15-a586-71dbb18f8485': 'Registry Writer',
    '4dc3bdd4-ab48-4d07-adb0-3bee2926fd7f': 'Shadow Copy Optimization Writer',
    'e8132975-6f93-4464-a53e-1050253ae220': 'System Writer',
    'd61d61c8-d73a-4eee-8cdd-f6f9786b7124': 'Task Scheduler Writer',
    '75dfb225-e2e4-4d39-9ac9-ffaff65ddf06': 'VSS Metadata Store Writer',
    '8d5194e1-e455-434a-b2e5-51296cce67df': 'WIDWriter',
    'a6ad56c2-b509-4e6c-bb19-49d8f43532f0': 'WMI Writer',
}
# writers d'applications reconnus à leur nom (manifeste ou vssadmin)
APP_WRITERS = ((re.compile(r'sql ?server ?writer|sqlwriter', re.I), 'SQL Server'), (re.compile(r'^NTDS$'), 'AD (NTDS)'),
               (re.compile(r'exchange', re.I), 'Exchange'))


def application_of(writer_name: str) -> str | None:
    for rx, app in APP_WRITERS:
        if rx.search(writer_name or ''):
            return app
    return None


TOOLS_OK = ('guestToolsCurrent', 'guestToolsSupportedNew', 'guestToolsUnmanaged')
TOOLS_OLD = ('guestToolsNeedUpgrade', 'guestToolsSupportedOld')


class CoherenceError(ValueError):
    pass


# ------------------------------------------------------------------------------------------------ options (SLA)
def options(sla: dict | None) -> dict:
    """Options effectives d'un SLA (ligne de la table sla) : JSON guest_processing complété par les défauts ; un SLA
    antérieur (sans la colonne) suit son ancienne case « quiesce »."""
    raw = (sla or {}).get('guest_processing') or '{}'
    d = json.loads(raw) if isinstance(raw, str) else dict(raw)
    out = {**DEFAULT, **{k: v for k, v in d.items() if k in DEFAULT}}
    if 'app_consistency' not in d and sla is not None and not sla.get('quiesce', 1):
        out['app_consistency'] = 'disabled'
    out['guest_shared'] = bool(out['guest_shared'])      # absent : non partagé (SLA antérieurs migrés, db.py)
    return out


def validate(d: dict, old: dict | None = None) -> dict:
    """Valide les réglages de traitement invité (clés plates de l'API ou du fichier de configuration)."""
    o = {**DEFAULT, **(old or {})}
    for k in DEFAULT:
        if k in d and d[k] is not None:
            o[k] = d[k]
    if d.get('app_consistency') is None and d.get('quiesce') is not None:
        # ancienne case « quiesce » (API 0.3, fichier de configuration) : décochée = désactivée
        if not d['quiesce']:
            o['app_consistency'] = 'disabled'
        elif o['app_consistency'] == 'disabled':
            o['app_consistency'] = 'preferred'
    if o['app_consistency'] not in MODES:
        raise CoherenceError('cohérence applicative : required, preferred ou disabled')
    if o['vss_type'] not in VSS_TYPES:
        raise CoherenceError('type VSS : copy ou full')
    if o['script_failure'] not in FAILURE:
        raise CoherenceError('échec d\'un script : fail ou alert')
    for k, lo, hi in (('quiesce_timeout_min', 5, 240), ('script_timeout_s', 10, 3600),
                      *((k, lo, hi) for k, (lo, hi) in SQL_BORNES.items())):
        try:
            o[k] = int(o[k])
        except (TypeError, ValueError):
            raise CoherenceError(f'{k} : entier attendu') from None
        if not lo <= o[k] <= hi:
            raise CoherenceError(f'{k} : entre {lo} et {hi}')
    o['truncate_sql'] = bool(o['truncate_sql'])
    o['sql_logs'] = bool(o['sql_logs'])
    if o['guest_shared'] is not None:
        o['guest_shared'] = bool(o['guest_shared'])
    if o['truncate_sql'] and o['sql_logs']:
        raise CoherenceError('troncature des journaux SQL et sauvegarde des journaux par kastel : l\'une ou l\'autre '
                             '(la troncature casse la chaîne des journaux)')
    if o['truncate_sql'] and (o['vss_type'] != 'full' or o['app_consistency'] == 'disabled'):
        raise CoherenceError('troncature des journaux SQL : sauvegarde VSS complète (full) et cohérence applicative '
                             'requises')
    for k in ('pre_script_windows', 'post_script_windows', 'pre_script_linux', 'post_script_linux'):
        s = o[k] or ''
        if not isinstance(s, str) or len(s.encode()) > SCRIPT_MAX or '\x00' in s:
            raise CoherenceError(f'{k} : texte de 64 Kio au plus')
        o[k] = s.replace('\r\n', '\n')
    for k in ('guest_user_windows', 'guest_user_linux'):
        u = (o[k] or '').strip()
        if u and not USER.fullmatch(u):
            raise CoherenceError(f'{k} : compte invité invalide')
        o[k] = u
    return o


def secret_key(sla_id: str, os_kind: str) -> str:
    """Nom de l'entrée chiffrée (db.write_secret) du mot de passe du compte invité d'un SLA."""
    return f'sla-{sla_id}-invite-{os_kind}'


# ------------------------------------------------------------------------------------------------ analyse pure
def _local(tag: str) -> str:
    return tag.rsplit('}', 1)[-1]


def _xml(data: bytes):
    """Document XML de VSS : UTF-16 LE sans marque d'ordre (fichiers du manifeste de VMware Tools), UTF-16 avec
    marque, ou UTF-8."""
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        text = data.decode('utf-16')
    elif data[:2] == b'<\x00':
        text = data.decode('utf-16-le')
    elif data[:2] == b'\x00<':
        text = data.decode('utf-16-be')
    else:
        text = data.decode('utf-8-sig')
    text = re.sub(r'^\s*<\?xml[^>]*\?>', '', text.lstrip('\ufeff'))
    return ElementTree.fromstring(text)


def _wid(v: str | None) -> str:
    return (v or '').strip().strip('{}').lower()


def parse_manifest(data: bytes) -> dict:
    """Manifeste VSS d'un snapshot quiescé (vss-manifest*.zip de VMware Tools) → type de sauvegarde, writers et
    composants. Contenu réel (VMware Tools 12, Windows Server 2025) : backup.xml (BACKUP_COMPONENTS : backupType,
    un WRITER_COMPONENTS par writer avec writerId, instanceName et ses COMPONENT logicalPath/componentName,
    backupStamp après une sauvegarde complète de SQL Server) et un writerN.xml par writer (WRITER_METADATA, nom et
    identifiant dans l'élément IDENTIFICATION : writerId, instanceName, friendlyName, usage, dataSource), le tout
    en UTF-16 LE sans marque d'ordre.
    writers : [{id, name, instance, usage, data_source, components, succeeded, stamped}] ; app : True si des
    manifestes de writers sont présents (quiescence applicative), False si seul le document des composants l'est
    (système de fichiers)."""
    out = {'backup_type': None, 'writers': [], 'files': [], 'app': False, 'bcd': False}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        out['files'] = names
        meta: dict[str, dict] = {}
        bcd = None
        for n in names:
            if not n.lower().endswith('.xml'):
                continue
            try:
                root = _xml(z.read(n))
            except (ElementTree.ParseError, UnicodeDecodeError):
                continue
            tag = _local(root.tag).upper()
            if tag == 'BACKUP_COMPONENTS':
                bcd = root
            elif tag == 'WRITER_METADATA':
                ident = next((e for e in root.iter() if _local(e.tag).upper() == 'IDENTIFICATION'), None)
                src = ident if ident is not None else root
                wid = _wid(src.get('writerId'))
                if not wid:
                    continue
                meta[wid] = {'name': src.get('friendlyName') or WRITERS.get(wid) or wid,
                             'instance': src.get('instanceName') or None, 'usage': src.get('usage') or None,
                             'data_source': src.get('dataSource') or None}
    seen = set()
    if bcd is not None:
        out['bcd'] = True
        bt = bcd.get('backupType') or bcd.get('BackupType')
        out['backup_type'] = bt.lower() if bt else None
        for wc in bcd.iter():
            if _local(wc.tag).upper() != 'WRITER_COMPONENTS':
                continue
            wid = _wid(wc.get('writerId'))
            if not wid:
                continue
            comps, ok, stamped = [], True, False
            for c in wc.iter():
                if _local(c.tag).upper() == 'COMPONENT':
                    lp = c.get('logicalPath')
                    comps.append((lp + '\\' if lp else '') + (c.get('componentName') or ''))
                    if (c.get('backupSucceeded') or 'yes').lower() not in ('yes', 'true', '1'):
                        ok = False
                    stamped = stamped or bool(c.get('backupStamp'))
            m = meta.get(wid, {})
            out['writers'].append({'id': wid, 'name': m.get('name') or WRITERS.get(wid) or wid,
                                   'instance': m.get('instance') or wc.get('instanceName') or None,
                                   'usage': m.get('usage'), 'data_source': m.get('data_source'),
                                   'components': comps[:200], 'succeeded': ok, 'stamped': stamped})
            seen.add(wid)
    for wid, m in meta.items():
        if wid not in seen:
            out['writers'].append({'id': wid, **m, 'components': [], 'succeeded': True, 'stamped': False})
    out['app'] = bool(meta)
    out['writers'].sort(key=lambda w: w['name'].lower())
    return out


def sql_databases(writers: list[dict]) -> list[str]:
    """Bases SQL Server du snapshot (composants du writer SQL : « serveur\\instance\\base »)."""
    out = []
    for w in writers:
        if application_of(w.get('name', '')) == 'SQL Server':
            out += [c.replace('\\', '/') for c in w.get('components') or []]
    return out


_GUID = re.compile(r'\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?')
_PAS_ERREUR = ('no error', 'aucune erreur', 'kein fehler', 'ningún error', 'nessun errore')


def parse_vssadmin(text: str) -> list[dict]:
    """Sortie de « vssadmin list writers » (toute langue) → [{name, id, state_code, state, last_error, failed}].
    Un bloc par writer : nom entre apostrophes, identifiant du writer (1er GUID), état « [n] … », dernière erreur.
    En échec : état VSS_WS_FAILED_AT_* (7 à 15) ou dernière erreur autre que « aucune erreur »."""
    out = []
    cur = None
    for raw in text.replace('\r', '').split('\n'):
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^[^:']*:\s*'(.+)'\s*$", line)
        if m and not _GUID.search(line):
            cur = {'name': m.group(1), 'id': None, 'state_code': None, 'state': None, 'last_error': None}
            out.append(cur)
            continue
        if cur is None:
            continue
        g = _GUID.search(line)
        if g and cur['id'] is None:
            cur['id'] = g.group(1).lower()
            continue
        m = re.search(r'\[(\d+)\]\s*(.*)$', line)
        if m and cur['state_code'] is None:
            cur['state_code'], cur['state'] = int(m.group(1)), m.group(2).strip()
            continue
        if cur['state_code'] is not None and cur['last_error'] is None and ':' in line:
            cur['last_error'] = line.split(':', 1)[1].strip()
    for w in out:
        err = (w['last_error'] or '').lower()
        w['failed'] = (w['state_code'] is not None and 7 <= w['state_code'] <= 15) or \
            bool(err and not any(p in err for p in _PAS_ERREUR))
    return out


def level(powered_on: bool, quiesced: bool, windows: bool, manifest: dict | None, pre_script_ok: bool) -> tuple[str, str]:
    """(niveau, méthode) réellement obtenus. Méthodes : vss (writers dans le manifeste), scripts (Linux : script pré
    réussi avant la quiescence), vss-fs (quiescence VSS sans writer), fsfreeze (gel des systèmes de fichiers Linux),
    aucune. Sous Windows, seul le manifeste VSS prouve le niveau applicatif : un script pré réussi n'y suffit pas
    (essai réel avec disk.EnableUUID à FALSE : manifeste réduit à backup.xml, script pré réussi)."""
    if not powered_on:
        return 'arrêt', 'aucune'
    if not quiesced:
        return 'brute', 'aucune'
    if windows and manifest and manifest.get('app'):
        return 'applicative', 'vss'
    if pre_script_ok and not windows:
        return 'applicative', 'scripts'
    return 'système de fichiers', 'vss-fs' if windows else 'fsfreeze'


def tools_check(status2: str | None, running: str | None, version: int | None, windows: bool) -> dict:
    """Contrôle préalable de VMware Tools : {ok, level, message, ex} (ex : CreateSnapshotEx_Task utilisable)."""
    ex = bool(version and int(version) >= TOOLS_EX) or status2 == 'guestToolsUnmanaged'
    if running != 'guestToolsRunning':
        return {'id': 'tools', 'ok': False, 'level': 'error', 'ex': False,
                'message': 'VMware Tools ne fonctionne pas dans la VM : quiescence impossible'}
    if status2 in TOOLS_OK:
        return {'id': 'tools', 'ok': True, 'level': 'info', 'ex': ex,
                'message': 'VMware Tools à jour' if status2 != 'guestToolsUnmanaged' else
                'VMware Tools géré par le système invité (open-vm-tools)'}
    if status2 in TOOLS_OLD:
        return {'id': 'tools', 'ok': False, 'level': 'warning', 'ex': ex,
                'message': 'VMware Tools à mettre à jour (version plus ancienne que celle de l\'hôte)'}
    return {'id': 'tools', 'ok': False, 'level': 'warning', 'ex': ex and windows,
            'message': f'VMware Tools : état {status2 or "inconnu"} (trop ancien, non pris en charge ou absent)'}


def enable_uuid(extra: dict) -> bool:
    return str(extra.get('disk.EnableUUID', '')).strip().lower() == 'true'


def is_windows(vm) -> bool:
    fam = getattr(vm.guest, 'guestFamily', None)
    if fam:
        return fam == 'windowsGuest'
    return str(getattr(vm.config, 'guestId', '') or '').lower().startswith('win')


def systeme_coherent(vm, windows: bool) -> bool:
    """Le système demandé correspond au guestId fixé dans vCenter (guestFamily vient des VMware Tools, donc de
    l'invité) : sinon aucun compte n'est envoyé."""
    gid = str(getattr(getattr(vm, 'config', None), 'guestId', '') or '').lower()
    if gid.startswith('win'):
        return windows
    if 'linux' in gid or gid.startswith(('rhel', 'centos', 'debian', 'ubuntu', 'sles', 'oracle', 'rocky', 'alma',
                                         'fedora', 'photon', 'asianux', 'amazonlinux', 'coreos', 'opensuse')):
        return not windows
    return True                     # guestId inconnu ou générique : rien à comparer


def quiesce_spec(gp: dict, windows: bool):
    """Réglages de quiescence de CreateSnapshotEx_Task. Windows : type VSS (copie / complète), contexte ctx_backup
    (writers des applications) quand la cohérence applicative est exigée, ctx_auto sinon (VMware Tools retombe sur
    ctx_file_share_backup, système de fichiers, si ctx_backup est indisponible : le niveau relu le dira)."""
    from pyVmomi import vim
    if not windows:
        return vim.vm.GuestQuiesceSpec(timeout=gp['quiesce_timeout_min'])
    return vim.vm.WindowsQuiesceSpec(timeout=gp['quiesce_timeout_min'], vssBackupType=VSS_TYPES[gp['vss_type']],
                                     vssBootableSystemState=True, vssPartialFileSupport=False,
                                     vssBackupContext='ctx_backup' if gp['app_consistency'] == 'required'
                                     else 'ctx_auto')


def parse_sql_result(text: str) -> dict:
    """Sortie JSON du script de troncature → {instances, errors} (erreurs par instance et par base)."""
    m = re.search(r'\{.*\}', text or '', re.S)
    if not m:
        return {'instances': [], 'errors': [f'sortie illisible : {(text or "").strip()[:300]}']}
    try:
        d = json.loads(m.group(0))
    except ValueError:
        return {'instances': [], 'errors': [f'sortie illisible : {(text or "").strip()[:300]}']}
    inst = d.get('instances') or []
    if isinstance(inst, dict):
        inst = [inst]
    errors = []
    for i in inst:
        dbs = i.get('databases') or []
        i['databases'] = [dbs] if isinstance(dbs, dict) else dbs
        if i.get('error'):
            errors.append(f'{i.get("instance")} : {i["error"]}')
        for x in i['databases']:
            if x.get('error'):
                errors.append(f'{i.get("instance")}/{x.get("name")} : {x["error"]}')
    if not inst:
        errors.append('aucune instance SQL Server dans la VM')
    return {'instances': inst, 'errors': errors}


def summary(det: dict) -> str:
    """Résumé d'une ligne (journal de session, alertes)."""
    w = [x['name'] for x in det.get('writers') or []]
    parts = [f'cohérence {det["level"]}', f'méthode {det["method"]}']
    if det.get('vss_type') and det.get('quiesced') and det.get('windows'):
        parts.append(f'VSS {det.get("backup_type_seen") or det["vss_type"]}')
    if w:
        parts.append('writers : ' + ', '.join(w[:30]) + (' …' if len(w) > 30 else ''))
    return ' ; '.join(parts)


# ------------------------------------------------------------------------------------------------ scripts invités
WIN_WRAPPER = r"""$ErrorActionPreference = 'Stop'
$global:LASTEXITCODE = 0
$rc = 0
try {
  & '{script}' *> '{out}'
  if ($null -ne $LASTEXITCODE) { $rc = $LASTEXITCODE }
} catch {
  ($_ | Out-String) | Out-File -Append -Encoding utf8 '{out}'
  $rc = 1
}
exit $rc
"""

# Troncature des journaux SQL Server : pour chaque instance locale (registre), chaque base utilisateur en ligne en
# mode de récupération FULL ou BULK_LOGGED, BACKUP LOG … TO DISK = 'NUL' (le journal est vidé ; la chaîne des
# sauvegardes de journaux repart du point kastel). Journal avant / après (partie active : sys.dm_db_log_stats ; VLF
# occupés : sys.dm_db_log_space_usage) et
# dernière sauvegarde enregistrée par l'instance (msdb.dbo.backupset : la sauvegarde VSS complète de kastel) dans le
# résultat JSON. Requêtes paramétrées (nom de base passé par @db, QUOTENAME côté serveur).
SQL_TRUNCATE = r"""$ErrorActionPreference = 'Stop'
$res = @()
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
$names = @()
if ($k) { $names = @($k.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) }
function Q($cn, $sql, $p) {
  $c = $cn.CreateCommand(); $c.CommandText = $sql; $c.CommandTimeout = 600
  if ($p) { foreach ($n in $p.Keys) { [void]$c.Parameters.AddWithValue($n, $p[$n]) } }
  $t = New-Object System.Data.DataTable; $r = $c.ExecuteReader(); $t.Load($r); $r.Close(); return ,$t
}
function LogUsed($cn, $db) {
  # occupation du journal : partie active (sys.dm_db_log_stats, SQL Server 2016 SP2 et suivants : ce que la troncature
  # libère) et occupation des VLF (sys.dm_db_log_space_usage : ne baisse pas quand le journal tient dans un seul VLF)
  $o = @{ pct = $null; active_mb = $null }
  try {
    $t = Q $cn "DECLARE @s nvarchar(max) = N'USE ' + QUOTENAME(@db) + N'; SELECT used_log_space_in_percent FROM sys.dm_db_log_space_usage'; EXEC (@s)" @{ '@db' = $db }
    if ($t.Rows.Count) { $o.pct = [math]::Round([double]$t.Rows[0][0], 2) }
  } catch { }
  try {
    $t = Q $cn "SELECT active_log_size_mb FROM sys.dm_db_log_stats(DB_ID(@db))" @{ '@db' = $db }
    if ($t.Rows.Count) { $o.active_mb = [math]::Round([double]$t.Rows[0][0], 2) }
  } catch { }
  return $o
}
foreach ($n in $names) {
  $srv = if ($n -eq 'MSSQLSERVER') { 'lpc:.' } else { 'lpc:.\' + $n }
  $i = [ordered]@{ instance = $n; databases = @(); error = $null }
  try {
    $cn = New-Object System.Data.SqlClient.SqlConnection("Server=$srv;Integrated Security=SSPI;Connect Timeout=20;Application Name=kastel")
    $cn.Open()
    $dbs = Q $cn "SELECT name, recovery_model_desc FROM sys.databases WHERE database_id > 4 AND state_desc = 'ONLINE' AND is_read_only = 0" $null
    foreach ($d in $dbs.Rows) {
      $u = LogUsed $cn ([string]$d.name)
      $e = [ordered]@{ name = [string]$d.name; recovery = [string]$d.recovery_model_desc; truncated = $false; log_used_before = $u.pct; log_used_after = $null; log_active_mb_before = $u.active_mb; log_active_mb_after = $null; last_backup = $null; error = $null }
      $lb = Q $cn "SELECT TOP 1 CONVERT(varchar(19), backup_finish_date, 126) AS fin, type, is_snapshot, is_copy_only FROM msdb.dbo.backupset WHERE database_name = @db ORDER BY backup_finish_date DESC" @{ '@db' = [string]$d.name }
      if ($lb.Rows.Count) { $r = $lb.Rows[0]; $e.last_backup = [ordered]@{ finished = [string]$r.fin; type = [string]$r.type; is_snapshot = [bool]$r.is_snapshot; is_copy_only = [bool]$r.is_copy_only } }
      if ($e.recovery -ne 'SIMPLE') {
        try {
          [void](Q $cn "DECLARE @s nvarchar(max) = N'BACKUP LOG ' + QUOTENAME(@db) + N' TO DISK = N''NUL'''; EXEC (@s)" @{ '@db' = [string]$d.name })
          $e.truncated = $true
        } catch { $e.error = $_.Exception.InnerException.Message; if (-not $e.error) { $e.error = $_.Exception.Message } }
      }
      $i.databases += $e
    }
    foreach ($e in $i.databases) { $u = LogUsed $cn $e.name; $e.log_used_after = $u.pct; $e.log_active_mb_after = $u.active_mb }
    $cn.Close()
  } catch { $i.error = $_.Exception.Message }
  $res += $i
}
ConvertTo-Json -Depth 6 -Compress @{ instances = @($res) }
"""

# État des writers VSS (sortie de vssadmin enregistrée en UTF-8 : décodée de la page de code OEM par PowerShell)
VSS_WRITERS = r"""& vssadmin.exe list writers | Out-String"""


def _decode(b: bytes) -> str:
    if b[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return b.decode('utf-16', 'replace')
    return b.decode('utf-8-sig', 'replace')


def run_guest_script(c, vm, auth, windows: bool, body: str, timeout: int, label: str,
                     limite: int = 4000) -> dict:
    """Dépose un script dans l'invité par VMware Tools, le lance, attend sa fin (délai), rapatrie la sortie, nettoie.
    Renvoie {label, rc, seconds, output, timeout}. rc None : délai dépassé (processus arrêté). limite : caractères
    gardés (la fin) ; les scripts de kastel qui rendent du JSON demandent la sortie entière (bornée par le
    rapatriement des VMware Tools)."""
    tag = 'kastel-' + secrets.token_hex(4)
    t0 = time.time()
    if windows:
        base = 'C:\\Windows\\Temp\\' + tag
        script, out, wrap = base + '.ps1', base + '.out', base + '-w.ps1'
        c.guest_upload(vm, auth, script, body.replace('\n', '\r\n').encode('utf-8-sig'))
        c.guest_upload(vm, auth, wrap, WIN_WRAPPER.replace('{script}', script).replace('{out}', out)
                       .encode('utf-8-sig'))
        prog = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
        args = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {wrap}'
        files = (script, wrap, out)
    else:
        base = '/tmp/' + tag
        script, out = base + '.sh', base + '.out'
        c.guest_upload(vm, auth, script, body.encode())
        prog, args = '/bin/sh', f'-c "/bin/sh {script} > {out} 2>&1"'
        files = (script, out)
    rc, timed_out = None, False
    try:
        rc = c.guest_run(vm, auth, prog, args, timeout=timeout, kill_on_timeout=True)
    except TimeoutError:
        timed_out = True
    try:
        output = _decode(c.guest_download(vm, auth, out))
    except Exception:  # noqa: BLE001 - sortie absente (script arrêté avant d'écrire)
        output = ''
    for f in files:
        try:
            c.guest_delete(vm, auth, f)
        except Exception:  # noqa: BLE001 - fichier temporaire de l'invité, sans conséquence
            pass
    return {'label': label, 'rc': rc, 'timeout': timed_out, 'seconds': round(time.time() - t0, 1),
            'output': output[-limite:]}


def guest_auth(c, vm, sla: dict | None, windows: bool, usage: str = 'scripts', vm_uuid: str | None = None):
    """Authentification invitée pour un usage (scripts, vss, sql, reip), ou None : identifiant lié à la VM
    (comptes_invites.py), sinon compte du SLA s'il est partagé. vm_uuid : VM protégée dont l'identifiant sert (la VM
    d'origine pour une réplique ou une VM reprise) ; par défaut l'instanceUuid de vm."""
    from . import comptes_invites
    if vm_uuid is None:
        vm_uuid = getattr(getattr(vm, 'config', None), 'instanceUuid', None)
    if not systeme_coherent(vm, windows):
        return None
    r = comptes_invites.resoudre(vm_uuid, windows, usage, sla)
    if not r:
        return None
    return c.guest_auth(r['user'], r['password'])

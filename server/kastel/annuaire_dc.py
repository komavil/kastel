# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôleurs de domaine Active Directory : sauvegarde cohérente, contrôles avant sauvegarde, garde anti-retour USN.

Sources (Microsoft) :
- « How to detect and recover from a USN rollback » (KB 875495) : seule méthode prise en charge pour revenir en arrière
  sur un DC = une sauvegarde « AD-aware » (API VSS, writer NTDS) de la même installation ; une image ou un snapshot
  remis en place sans précaution provoque un retour arrière USN silencieux (événement 2095, valeur de registre
  « Dsa Not Writable » = 4 sous HKLM\\System\\CurrentControlSet\\Services\\NTDS\\Parameters, Netlogon en pause) ;
- « Virtualized Domain Controller Architecture » : depuis Windows Server 2012, sur un hyperviseur qui fournit le
  VM-Generation ID, un DC qui voit un identifiant différent de celui de sa base (msDS-GenerationId) réinitialise son
  invocationID et abandonne son pool RID (« safe restore ») ;
- KB 216993 « Useful shelf life of a system-state backup of Active Directory » : une sauvegarde plus vieille que la
  durée de vie des tombstones (tombstoneLifetime) est inutilisable.

Ce que fait kastel :
1. découverte : une VM dont le manifeste VSS du snapshot contient le writer NTDS est un DC ; l'inventaire du DC est lu
   par les VMware Tools avec l'identifiant invité de la VM portant l'usage « ad » (jamais le compte partagé du SLA) ;
2. avant chaque sauvegarde d'un DC connu : réplication entrante (repadmin /showrepl /csv), RODC, « Dsa Not
   Writable », événements 2095 récents, Netlogon, invocationID, plus haut USN, durée de vie des tombstones, corbeille
   AD ; le résultat est rangé avec le point ;
3. après la sauvegarde : le point est dit « utilisable pour l'AD » seulement si le writer NTDS a réussi pendant la
   quiescence (cohérence applicative) et si aucun contrôle bloquant n'a échoué ; sinon il reste une image de VM ;
4. âge des points : alerte quand le dernier point utilisable d'un domaine atteint la moitié de la durée de vie des
   tombstones, alerte critique à 7 jours de la fin ; au-delà, le point n'est plus proposé pour un DC ;
5. restauration d'un DC (garde) : refusée pour un point non utilisable, périmé, une VM en version matérielle < 9 (pas
   de VM-Generation ID), un système antérieur à Windows Server 2012, ou quand le DC d'origine est allumé et que la
   VM restaurée serait démarrée avec ses cartes connectées ; la VM restaurée par kastel est une nouvelle VM
   (descripteur OVF sans extraConfig recopié : nouveau VM-Generation ID) ;
6. après la restauration d'un DC démarré : contrôle par les VMware Tools que l'invocationID a changé, que « Dsa Not
   Writable » est absent et qu'aucun événement 2095 n'est apparu ; sinon alerte critique (DC à mettre hors réseau).

Les fonctions de lecture et de décision sont pures et testées sans DC. Rien n'a été essayé sur un vrai DC dans cette
version (docs/compatibilite-testee.md)."""
from __future__ import annotations

import csv
import io
import json
import re
import threading
import time

from . import config, db, jobs

NTDS_WRITER = 'b2014c9e-8711-4c5c-a5a9-3cf384484757'
DEMI_TSL = 0.5                 # alerte à la moitié de la durée de vie des tombstones
MARGE_CRITIQUE_J = 7           # alerte critique à 7 jours de la fin
REPL_MAX_H = 24                # dernier succès de réplication entrante plus vieux : contrôle en échec
GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
DNS = re.compile(r'^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}'
                 r'[A-Za-z0-9])?)*$')
NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}$')
HEX = re.compile(r'^[0-9a-fA-F]{0,64}$')
FSMO = ('PDCEmulator', 'RIDMaster', 'InfrastructureMaster', 'SchemaMaster', 'DomainNamingMaster')
# guestId vCenter des Windows Server 2012 et suivants (VM-Generation ID pris en charge par le système)
INVITES_2012 = re.compile(r'^(windows8Server64Guest|windows9Server64Guest|windows2019srv(Next)?_64Guest|'
                          r'windows2022srvNext_64Guest|windows2025srv(Next)?_64Guest|windows20\d\dsrv[A-Za-z]*_64Guest)$')

SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_dc(
  vm_uuid TEXT PRIMARY KEY, name TEXT, domain TEXT, forest TEXT, site TEXT, rodc INTEGER, gc INTEGER, fsmo TEXT,
  os TEXT, invocation_id TEXT, generation_id TEXT, highest_usn INTEGER, tombstone_days INTEGER,
  deleted_object_days INTEGER, recycle_bin INTEGER, dsa_not_writable INTEGER, events_2095 INTEGER,
  netlogon TEXT, replication TEXT, checks TEXT, last_check INTEGER, last_error TEXT, detected INTEGER);
CREATE TABLE IF NOT EXISTS ad_point(
  point_id TEXT PRIMARY KEY, vm_uuid TEXT NOT NULL, created INTEGER NOT NULL, usable INTEGER NOT NULL,
  reasons TEXT NOT NULL, invocation_id TEXT, highest_usn INTEGER, tombstone_days INTEGER, domain TEXT,
  checks TEXT NOT NULL DEFAULT '[]');
CREATE INDEX IF NOT EXISTS ad_point_vm ON ad_point(vm_uuid, created);
CREATE TABLE IF NOT EXISTS ad_restore_check(
  id TEXT PRIMARY KEY, point_id TEXT NOT NULL, vm_uuid TEXT NOT NULL, restored_moid TEXT, at INTEGER NOT NULL,
  ok INTEGER, detail TEXT NOT NULL);
"""

_init = {'fait': None}
_verrou = threading.Lock()


class AdError(RuntimeError):
    pass


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


# ============================================================================================== scripts invités
# Inventaire d'un DC (module ActiveDirectory présent sur tout DC). Sortie : un objet JSON sur une ligne.
AD_INVENTAIRE = r"""$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$r = [ordered]@{}
$dc = Get-ADDomainController -Server $env:COMPUTERNAME
$dom = Get-ADDomain -Server $env:COMPUTERNAME
$for = Get-ADForest -Server $env:COMPUTERNAME
$r.name = [string]$dc.Name; $r.domain = [string]$dc.Domain; $r.forest = [string]$dc.Forest; $r.site = [string]$dc.Site
$r.rodc = [bool]$dc.IsReadOnly; $r.gc = [bool]$dc.IsGlobalCatalog; $r.os = [string]$dc.OperatingSystem
$r.fsmo = @($dc.OperationMasterRoles | ForEach-Object { [string]$_ })
$r.invocation_id = [string]$dc.InvocationId
$r.domain_dn = [string]$dom.DistinguishedName; $r.parent_domain = [string]$dom.ParentDomain
$r.forest_root = [string]$for.RootDomain
$comp = Get-ADComputer -Identity $dc.ComputerObjectDN -Properties 'msDS-GenerationId' -Server $env:COMPUTERNAME
$g = $comp.'msDS-GenerationId'
$r.generation_id = if ($g) { ([BitConverter]::ToString([byte[]]$g)).Replace('-', '') } else { '' }
$root = Get-ADRootDSE -Server $env:COMPUTERNAME
$r.highest_usn = [long]$root.highestCommittedUSN
$ds = Get-ADObject -Identity ('CN=Directory Service,CN=Windows NT,CN=Services,' + $root.configurationNamingContext) -Properties tombstoneLifetime, 'msDS-DeletedObjectLifetime' -Server $env:COMPUTERNAME
$r.tombstone_days = if ($ds.tombstoneLifetime) { [int]$ds.tombstoneLifetime } else { 60 }
$r.deleted_object_days = if ($ds.'msDS-DeletedObjectLifetime') { [int]$ds.'msDS-DeletedObjectLifetime' } else { $r.tombstone_days }
$rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -Server $env:COMPUTERNAME
$r.recycle_bin = [bool]($rb -and $rb.EnabledScopes.Count -gt 0)
$p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
$r.dsa_not_writable = if ($p -and ($p.PSObject.Properties.Name -contains 'Dsa Not Writable')) { [int]$p.'Dsa Not Writable' } else { 0 }
$r.events_2095 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 2095; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue).Count
$r.netlogon = [string](Get-Service Netlogon).Status
$r.showrepl_csv = (& repadmin.exe /showrepl $env:COMPUTERNAME /csv | Out-String)
[Console]::Out.Write(($r | ConvertTo-Json -Compress -Depth 4))
"""

# Contrôle après la restauration d'un DC (VM restaurée et démarrée)
AD_APRES = r"""$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$r = [ordered]@{}
$dc = Get-ADDomainController -Server $env:COMPUTERNAME
$r.invocation_id = [string]$dc.InvocationId
$p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
$r.dsa_not_writable = if ($p -and ($p.PSObject.Properties.Name -contains 'Dsa Not Writable')) { [int]$p.'Dsa Not Writable' } else { 0 }
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$r.events_2095 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 2095; StartTime = $boot } -ErrorAction SilentlyContinue).Count
$r.netlogon = [string](Get-Service Netlogon).Status
$r.ntds = [string](Get-Service NTDS).Status
[Console]::Out.Write(($r | ConvertTo-Json -Compress -Depth 3))
"""


def _json(texte: str) -> dict:
    m = re.search(r'\{.*\}', texte or '', re.DOTALL)
    if not m:
        raise AdError('sortie du script illisible : ' + (texte or '').strip()[:300])
    try:
        d = json.loads(m.group(0))
    except ValueError as e:
        raise AdError(f'sortie du script illisible : {e}') from None
    if not isinstance(d, dict):
        raise AdError('sortie du script illisible')
    return d


def _ent(v, lo: int = 0, hi: int = 2 ** 63 - 1) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise AdError('entier attendu') from None
    if not lo <= n <= hi:
        raise AdError('entier hors bornes')
    return n


def _dns(v) -> str:
    s = str(v or '').strip().rstrip('.').lower()
    if s and not DNS.fullmatch(s):
        raise AdError(f'nom DNS invalide : {s[:80]}')
    return s


def lire_inventaire(texte: str) -> dict:
    """Sortie du script d'inventaire → dict validé (tout champ mal formé est refusé : un invité compromis ne doit pas
    pouvoir injecter de valeur arbitraire)."""
    d = _json(texte)
    name = str(d.get('name') or '')
    if not NOM.fullmatch(name):
        raise AdError('nom du DC invalide')
    inv = str(d.get('invocation_id') or '')
    if not GUID.fullmatch(inv):
        raise AdError('invocationID invalide')
    gen = str(d.get('generation_id') or '')
    if not HEX.fullmatch(gen):
        raise AdError('msDS-GenerationId invalide')
    fsmo = [str(x) for x in (d.get('fsmo') or [])]
    if any(x not in FSMO for x in fsmo):
        raise AdError('rôle FSMO inconnu')
    site = str(d.get('site') or '')
    if len(site) > 64 or any(ord(c) < 32 for c in site):
        raise AdError('site invalide')
    os_ = str(d.get('os') or '')[:80]
    out = {'name': name, 'domain': _dns(d.get('domain')), 'forest': _dns(d.get('forest')),
           'forest_root': _dns(d.get('forest_root') or d.get('forest')), 'parent_domain': _dns(d.get('parent_domain')),
           'domain_dn': str(d.get('domain_dn') or '')[:300], 'site': site,
           'rodc': bool(d.get('rodc')), 'gc': bool(d.get('gc')), 'os': ''.join(c for c in os_ if ord(c) >= 32),
           'fsmo': fsmo, 'invocation_id': inv.lower(), 'generation_id': gen.upper(),
           'highest_usn': _ent(d.get('highest_usn') or 0), 'tombstone_days': _ent(d.get('tombstone_days') or 60, 2, 100000),
           'deleted_object_days': _ent(d.get('deleted_object_days') or d.get('tombstone_days') or 60, 2, 100000),
           'recycle_bin': bool(d.get('recycle_bin')), 'dsa_not_writable': _ent(d.get('dsa_not_writable') or 0, 0, 255),
           'events_2095': _ent(d.get('events_2095') or 0, 0, 10 ** 6),
           'netlogon': str(d.get('netlogon') or '')[:20]}
    if not out['domain']:
        raise AdError('domaine du DC absent')
    out['replication'] = lire_showrepl(str(d.get('showrepl_csv') or ''))
    return out


def _horodatage(v: str) -> int | None:
    """Heure de repadmin (« 2026-12-28 10:15:03 », heure locale du DC) → époque, sans fuseau (comparaisons d'âge
    approximatives seulement) ; « 0 » ou vide → None."""
    v = (v or '').strip()
    if not v or v == '0' or v.startswith('(never)'):
        return None
    for f in ('%Y-%m-%d %H:%M:%S', '%m/%d/%Y %H:%M:%S', '%d/%m/%Y %H:%M:%S'):
        try:
            return int(time.mktime(time.strptime(v, f)))
        except ValueError:
            continue
    return None


def lire_showrepl(texte: str) -> list[dict]:
    """repadmin /showrepl /csv → liens de réplication entrante (partenaire, contexte, échecs, dernier succès)."""
    out = []
    lignes = [x for x in (texte or '').splitlines() if x.strip()]
    if not lignes:
        return out
    for row in csv.reader(io.StringIO('\n'.join(lignes[:2000]))):
        if not row or row[0] != 'showrepl_INFO' or len(row) < 10:
            continue
        try:
            echecs = int(row[7] or 0)
        except ValueError:
            echecs = 0
        out.append({'naming_context': row[3][:300], 'source': row[5][:100], 'failures': echecs,
                    'last_failure': _horodatage(row[8]), 'last_success': _horodatage(row[9]),
                    'status': (row[10] if len(row) > 10 else '')[:20]})
    return out


def controles(inv: dict, now: float) -> list[dict]:
    """Contrôles d'un DC avant sauvegarde : (id, ok True/False/None = information, bloquant, message)."""
    out = []

    def c(id_, ok, bloquant, msg):
        out.append({'id': id_, 'ok': ok, 'blocking': bloquant, 'message': msg})
    if inv.get('dsa_not_writable'):
        c('usn', False, True, f'« Dsa Not Writable » = {inv["dsa_not_writable"]} : DC mis en quarantaine (retour '
                              'arrière USN), point inutilisable pour l\'AD')
    elif inv.get('events_2095'):
        c('usn', False, True, f'{inv["events_2095"]} événement(s) 2095 (retour arrière USN) depuis 30 jours')
    else:
        c('usn', True, True, 'pas de retour arrière USN détecté (registre, événement 2095)')
    if (inv.get('netlogon') or '').lower() == 'paused':
        c('netlogon', False, True, 'Netlogon en pause (quarantaine du DC)')
    liens = inv.get('replication') or []
    ko = [x for x in liens if x['failures']]
    vieux = [x for x in liens if x['last_success'] and now - x['last_success'] > REPL_MAX_H * 3600]
    if not liens:
        c('replication', None, False, 'aucun partenaire de réplication entrante (DC seul dans son domaine ?)')
    elif ko:
        c('replication', False, False, f'{len(ko)} lien(s) de réplication en échec, dont '
          f'{ko[0]["source"]} / {ko[0]["naming_context"]} ({ko[0]["failures"]} échecs)')
    elif vieux:
        c('replication', False, False, f'{len(vieux)} lien(s) sans succès depuis plus de {REPL_MAX_H} h')
    else:
        c('replication', True, False, f'{len(liens)} lien(s) de réplication entrante sans échec')
    if inv.get('rodc'):
        c('rodc', None, False, 'contrôleur en lecture seule (RODC) : jamais choisi comme premier DC d\'une reprise de '
                               'forêt ni comme DC inscriptible')
    c('tombstone', None, False, f'durée de vie des tombstones : {inv.get("tombstone_days")} j ; corbeille AD '
      + ('activée' if inv.get('recycle_bin') else 'désactivée'))
    return out


def est_dc(det: dict | None) -> bool:
    """Writer NTDS présent dans le manifeste VSS du snapshot."""
    for w in (det or {}).get('writers') or []:
        if (w.get('id') or '').lower() == NTDS_WRITER:     # identifiant du writer seulement (pas son nom)
            return True
    return False


def ntds_reussi(det: dict | None) -> bool:
    for w in (det or {}).get('writers') or []:
        if (w.get('id') or '').lower() == NTDS_WRITER or (w.get('name') or '') == 'NTDS':
            return bool(w.get('succeeded')) and 'NTDS' not in ((det or {}).get('writers_failed') or [])
    return False


def evaluer_point(det: dict | None, inv: dict | None, checks: list[dict]) -> tuple[bool, list[str]]:
    """Point d'un DC utilisable pour l'AD : writer NTDS réussi, cohérence applicative, aucun contrôle bloquant en
    échec. Renvoie (utilisable, raisons du refus)."""
    r = []
    if not est_dc(det):
        r.append('writer NTDS absent du snapshot (pas de quiescence VSS du DC)')
    elif not ntds_reussi(det):
        r.append('writer NTDS en échec pendant le snapshot')
    if (det or {}).get('level') != 'applicative':
        r.append(f'cohérence {(det or {}).get("level") or "inconnue"} au lieu d\'applicative')
    for c in checks:
        if c['blocking'] and c['ok'] is False:
            r.append(c['message'])
    if inv is None:
        r.append('inventaire AD non lu avant le snapshot (identifiant invité avec l\'usage « ad » requis)')
    return (not r, r)


# ============================================================================================== sauvegarde
def connu(vm_uuid: str) -> dict | None:
    init()
    return db.one('SELECT * FROM ad_dc WHERE vm_uuid=?', (vm_uuid,))


def _enregistrer_inv(vm_uuid: str, inv: dict, checks: list[dict], now: int) -> None:
    db.x('INSERT INTO ad_dc(vm_uuid, name, domain, forest, site, rodc, gc, fsmo, os, invocation_id, generation_id, '
         'highest_usn, tombstone_days, deleted_object_days, recycle_bin, dsa_not_writable, events_2095, netlogon, '
         'replication, checks, last_check, last_error, detected) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?) '
         'ON CONFLICT(vm_uuid) DO UPDATE SET name=excluded.name, domain=excluded.domain, forest=excluded.forest, '
         'site=excluded.site, rodc=excluded.rodc, gc=excluded.gc, fsmo=excluded.fsmo, os=excluded.os, '
         'invocation_id=excluded.invocation_id, generation_id=excluded.generation_id, highest_usn=excluded.highest_usn, '
         'tombstone_days=excluded.tombstone_days, deleted_object_days=excluded.deleted_object_days, '
         'recycle_bin=excluded.recycle_bin, dsa_not_writable=excluded.dsa_not_writable, '
         'events_2095=excluded.events_2095, netlogon=excluded.netlogon, replication=excluded.replication, '
         'checks=excluded.checks, last_check=excluded.last_check, last_error=NULL',
         (vm_uuid, inv['name'], inv['domain'], inv['forest'], inv['site'], int(inv['rodc']), int(inv['gc']),
          json.dumps(inv['fsmo']), inv['os'], inv['invocation_id'], inv['generation_id'], inv['highest_usn'],
          inv['tombstone_days'], inv['deleted_object_days'], int(inv['recycle_bin']), inv['dsa_not_writable'],
          inv['events_2095'], inv['netlogon'], json.dumps(inv['replication']), json.dumps(checks), now, now))
    extra = {k: inv[k] for k in ('forest_root', 'parent_domain', 'domain_dn')}
    db.set_setting(f'ad-dc-extra:{vm_uuid}', extra)


def inventorier(c, vm, sla: dict | None, vm_uuid: str) -> tuple[dict, list[dict]]:
    """Lit l'inventaire AD d'une VM par les VMware Tools (identifiant « ad » lié à la VM) et l'enregistre."""
    from . import coherence, comptes_invites
    init()
    auth = coherence.guest_auth(c, vm, sla, True, 'ad', vm_uuid)
    if auth is None:
        raise AdError(comptes_invites.absence(vm_uuid, True, 'ad'))
    r = coherence.run_guest_script(c, vm, auth, True, AD_INVENTAIRE, 300, 'inventaire AD', limite=4 << 20)
    if r['timeout']:
        raise AdError('inventaire AD : délai de 300 s dépassé')
    if r['rc'] != 0:
        raise AdError(f'inventaire AD en échec (code {r["rc"]}) : {r["output"].strip()[-300:]}')
    inv = lire_inventaire(r['output'])
    now = int(time.time())
    checks = controles(inv, now)
    _enregistrer_inv(vm_uuid, inv, checks, now)
    return inv, checks


def avant_snapshot(ctx, c, vm, sla: dict, vm_uuid: str) -> dict | None:
    """Avant le snapshot d'un DC connu : inventaire et contrôles. Jamais bloquant pour l'image de la VM (le point
    sera seulement dit inutilisable pour l'AD) ; renvoie {inv, checks} ou {error}."""
    if not connu(vm_uuid):
        return None
    try:
        inv, checks = inventorier(c, vm, sla, vm_uuid)
    except Exception as e:  # noqa: BLE001 - le point reste une image de VM, la raison est enregistrée
        db.x('UPDATE ad_dc SET last_error=?, last_check=? WHERE vm_uuid=?', (str(e)[:500], int(time.time()), vm_uuid))
        ctx.log(f'contrôleur de domaine : inventaire AD impossible ({e})')
        return {'inv': None, 'checks': [], 'error': str(e)[:500]}
    for ch in checks:
        if ch['ok'] is False:
            ctx.log(f'contrôleur de domaine : {ch["message"]}')
            if ch['blocking']:
                db.alert('error', 'ad', vm.name, ch['message'])
    ctx.log(f'contrôleur de domaine {inv["name"]} ({inv["domain"]}) : '
            + ', '.join(f'{ch["id"]} {"ok" if ch["ok"] else ("info" if ch["ok"] is None else "échec")}' for ch in checks))
    return {'inv': inv, 'checks': checks}


def apres_point(pid: str, vm_uuid: str, created: int, det: dict, avant: dict | None, vm_name: str) -> dict | None:
    """Après l'enregistrement d'un point : DC découvert (writer NTDS) ou connu → ligne ad_point."""
    init()
    if not avant and not est_dc(det):
        return None
    if not avant:
        # première découverte : DC enregistré, inventaire au prochain point (ou bouton « Inventaire »)
        db.x('INSERT OR IGNORE INTO ad_dc(vm_uuid, name, detected) VALUES(?,?,?)', (vm_uuid, vm_name, created))
        db.alert('info', 'ad', vm_name, 'contrôleur de domaine découvert (writer NTDS) : lier un identifiant invité '
                                        'avec l\'usage « ad » pour les contrôles AD')
    inv = (avant or {}).get('inv')
    checks = (avant or {}).get('checks') or []
    ok, raisons = evaluer_point(det, inv, checks)
    if (avant or {}).get('error'):
        raisons.append('inventaire AD : ' + avant['error'])
    db.x('INSERT OR REPLACE INTO ad_point(point_id, vm_uuid, created, usable, reasons, invocation_id, highest_usn, '
         'tombstone_days, domain, checks) VALUES(?,?,?,?,?,?,?,?,?,?)',
         (pid, vm_uuid, created, int(ok), json.dumps(raisons), (inv or {}).get('invocation_id'),
          (inv or {}).get('highest_usn'), (inv or {}).get('tombstone_days'), (inv or {}).get('domain'),
          json.dumps(checks)))
    if not ok:
        db.alert('warning', 'ad', vm_name, f'point {pid} du DC non utilisable pour l\'AD : ' + '; '.join(raisons))
    return {'usable': ok, 'reasons': raisons}


# ============================================================================================== âge des points
def etat_points(now: float | None = None) -> list[dict]:
    """Par domaine : dernier point utilisable, âge, durée de vie des tombstones, état (ok, alerte, critique, périmé,
    aucun)."""
    init()
    now = now or time.time()
    out = []
    doms: dict[str, list[dict]] = {}
    for d in db.q('SELECT * FROM ad_dc WHERE domain IS NOT NULL'):
        doms.setdefault(d['domain'], []).append(d)
    for dom, dcs in sorted(doms.items()):
        tsl = min(tsl_effective(d['forest'], d['tombstone_days']) for d in dcs)
        pts = db.q('SELECT a.* FROM ad_point a JOIN point p ON p.id=a.point_id JOIN ad_dc d ON d.vm_uuid=a.vm_uuid '
                   'WHERE a.usable=1 AND p.forgotten IS NULL AND d.domain=? ORDER BY a.created DESC LIMIT 1', (dom,))
        der = pts[0] if pts else None
        out.append({'domain': dom, 'tombstone_days': tsl, 'last_usable': der['created'] if der else None,
                    'last_point': der['point_id'] if der else None,
                    'age_days': round((now - der['created']) / 86400, 1) if der else None,
                    'state': etat_age(der['created'] if der else None, tsl, now), 'dcs': len(dcs)})
    return out


TSL_MAX_DECLAREE = 180


def tsl_effective(foret: str | None, declaree: int | None) -> int:
    """Durée de vie des tombstones retenue : celle lue par LDAP par le journal AD (fait foi) ; sinon celle déclarée par
    le DC, plafonnée à 180 j (un DC compromis ne fait pas accepter des points très anciens)."""
    if foret:
        du = db.get_setting(f'ad-durees:{foret}')
        if du and du.get('tsl'):
            return int(du['tsl'])
    return min(int(declaree or 60), TSL_MAX_DECLAREE)


def tsl_foret(foret: str) -> int:
    r = db.one('SELECT MIN(tombstone_days) n FROM ad_dc WHERE forest=?', (foret,)) or {}
    return tsl_effective(foret, r.get('n'))


def etat_age(created: int | None, tsl_days: int, now: float) -> str:
    if not created:
        return 'aucun'
    age = (now - created) / 86400
    if age >= tsl_days:
        return 'périmé'
    if age >= tsl_days - MARGE_CRITIQUE_J:
        return 'critique'
    if age >= tsl_days * DEMI_TSL:
        return 'alerte'
    return 'ok'


_dernier = {'t': 0.0}


def tick(now: float | None = None) -> None:
    """Toutes les heures : alertes d'âge des points AD par domaine."""
    now = now or time.time()
    if now - _dernier['t'] < 3600:
        return
    _dernier['t'] = now
    for e in etat_points(now):
        if e['state'] == 'aucun':
            db.alert('warning', 'ad', e['domain'], 'aucun point de DC utilisable pour l\'AD dans ce domaine')
        elif e['state'] == 'périmé':
            db.alert('error', 'ad', e['domain'], f'dernier point de DC utilisable plus vieux que la durée de vie des '
                                                 f'tombstones ({e["tombstone_days"]} j) : inutilisable')
        elif e['state'] == 'critique':
            db.alert('error', 'ad', e['domain'], f'dernier point de DC utilisable à moins de {MARGE_CRITIQUE_J} j de la '
                                                 f'durée de vie des tombstones ({e["tombstone_days"]} j)')
        elif e['state'] == 'alerte':
            db.alert('warning', 'ad', e['domain'], f'dernier point de DC utilisable : {e["age_days"]} j (moitié de la '
                                                   f'durée de vie des tombstones dépassée)')


# ============================================================================================== restauration
def utilisable(point: dict, now: float | None = None) -> tuple[bool, list[str]]:
    """Le point d'un DC peut-il servir à restaurer ce DC ? (raisons du refus)."""
    init()
    now = now or time.time()
    a = db.one('SELECT * FROM ad_point WHERE point_id=?', (point['id'],))
    r = []
    if not a:
        r.append('point sans contrôle AD (pris avant que la VM soit reconnue comme DC)')
    else:
        if not a['usable']:
            r += json.loads(a['reasons'] or '[]') or ['point non utilisable pour l\'AD']
        d = connu(point['vm_uuid']) or {}
        tsl = tsl_effective(d.get('forest'), a['tombstone_days'] or d.get('tombstone_days'))
        if now - point['created'] >= tsl * 86400:
            r.append(f'point plus vieux que la durée de vie des tombstones ({tsl} j) : un DC restauré réintroduirait '
                     'des objets fantômes (lingering objects)')
    try:
        cfg = json.loads(point['manifest'])['vm']
    except (ValueError, KeyError, TypeError):
        cfg = {}
    hw = re.match(r'^vmx-(\d+)$', str(cfg.get('hw_version') or ''))
    if not hw or int(hw.group(1)) < 9:
        r.append(f'version matérielle {cfg.get("hw_version") or "inconnue"} : VM-Generation ID absent (vmx-09 au '
                 'moins)')
    if not INVITES_2012.fullmatch(str(cfg.get('guest_id') or '')):
        r.append(f'système invité {cfg.get("guest_id") or "inconnu"} : Windows Server 2012 ou suivant requis '
                 '(protection VM-Generation ID)')
    return (not r, r)


def garde_restauration(point: dict, power_on: bool, connect_nics: bool | None, source_allumee: bool,
                       source_presente: bool = False) -> None:
    """Refuse la restauration naïve d'un DC (exception AdError) ; ne fait rien pour une VM qui n'est pas un DC."""
    init()
    if not connu(point['vm_uuid']) and not db.one('SELECT 1 FROM ad_point WHERE point_id=?', (point['id'],)):
        return
    ok, r = utilisable(point)
    if not ok:
        raise AdError('restauration du contrôleur de domaine refusée : ' + '; '.join(r))
    if (source_allumee or source_presente) and connect_nics:
        # même éteint, l'original peut être rallumé : deux DSA de même objectGUID et même compte machine
        raise AdError('restauration du contrôleur de domaine refusée : le DC d\'origine existe encore ; la VM restaurée '
                      'garde ses cartes déconnectées (deux DC de même identité sur le réseau). Supprimer ou renommer '
                      'l\'original avant de connecter la copie')


def verdict_apres(avant_invocation: str | None, apres: dict) -> dict:
    """Contrôle après restauration : l'invocationID doit avoir changé (protection VM-Generation ID appliquée)."""
    inv = str(apres.get('invocation_id') or '').lower()
    r = []
    if not GUID.fullmatch(inv):
        r.append('invocationID illisible')
    elif avant_invocation and inv == avant_invocation.lower():
        r.append('invocationID inchangé : la protection VM-Generation ID n\'a pas joué (risque de retour arrière '
                 'USN) — mettre le DC hors réseau')
    if int(apres.get('dsa_not_writable') or 0):
        r.append('« Dsa Not Writable » présent : DC en quarantaine')
    if int(apres.get('events_2095') or 0):
        r.append('événement 2095 depuis le démarrage (retour arrière USN)')
    if str(apres.get('ntds') or '').lower() not in ('running', ''):
        r.append(f'service NTDS : {apres.get("ntds")}')
    return {'ok': not r, 'problems': r, 'invocation_before': avant_invocation, 'invocation_after': inv or None,
            'netlogon': apres.get('netlogon')}


@jobs.register('contrôle AD après restauration')
def run_controle(ctx: jobs.Ctx) -> dict:
    """VM restaurée d'un DC : attend VMware Tools puis contrôle l'anti-retour USN."""
    from pyVmomi import vim

    from . import coherence, comptes_invites, vsphere
    init()
    p = ctx.params
    point = db.one('SELECT * FROM point WHERE id=?', (p['point_id'],))
    if not point:
        raise AdError('point inconnu')
    a = db.one('SELECT * FROM ad_point WHERE point_id=?', (point['id'],)) or {}
    vmrow = db.one('SELECT * FROM vm WHERE uuid=?', (point['vm_uuid'],)) or {}
    c = vsphere.open_vc(vmrow.get('vcenter_id'))
    try:
        vm = c.by_moid(vim.VirtualMachine, p['moid'])
        t0 = time.time()
        while not (vm.guest.toolsRunningStatus == 'guestToolsRunning' and vm.guestHeartbeatStatus == 'green'):
            ctx.check()
            if time.time() - t0 > 20 * 60:
                raise AdError('VMware Tools ne répond pas 20 min après le démarrage du DC restauré')
            time.sleep(10)
        auth = coherence.guest_auth(c, vm, None, True, 'ad', point['vm_uuid'])
        if auth is None:
            raise AdError(comptes_invites.absence(point['vm_uuid'], True, 'ad') + ' : contrôle impossible')
        r = coherence.run_guest_script(c, vm, auth, True, AD_APRES, 300, 'contrôle AD', limite=65536)
        if r['rc'] != 0:
            raise AdError(f'contrôle AD en échec (code {r["rc"]}) : {r["output"].strip()[-300:]}')
        v = verdict_apres(a.get('invocation_id'), _json(r['output']))
    finally:
        c.close()
    db.x('INSERT INTO ad_restore_check(id, point_id, vm_uuid, restored_moid, at, ok, detail) VALUES(?,?,?,?,?,?,?)',
         (db.new_id('k'), point['id'], point['vm_uuid'], p['moid'], int(time.time()), int(v['ok']), json.dumps(v)))
    ctx.log('contrôle anti-retour USN : ' + ('réussi (invocationID renouvelé)' if v['ok'] else '; '.join(v['problems'])))
    if not v['ok']:
        db.alert('error', 'ad', point['vm_name'], 'DC restauré : ' + '; '.join(v['problems']))
    return v


def soumettre_controle(point_id: str, moid: str, actor: str) -> str:
    return jobs.submit('contrôle AD après restauration', f'adcheck:{moid}', moid, actor,
                       {'point_id': point_id, 'moid': moid})


@jobs.register('inventaire AD')
def run_inventaire(ctx: jobs.Ctx) -> dict:
    from . import vsphere
    vm_uuid = ctx.session['target'].split(':', 1)[1]
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    if not row:
        raise AdError('VM inconnue')
    sla = db.one('SELECT * FROM sla WHERE id=?', (row['sla_id'],)) if row['sla_id'] else None
    c = vsphere.open_vc(row['vcenter_id'])
    try:
        vm = c.vm_by_uuid(vm_uuid)
        inv, checks = inventorier(c, vm, sla, vm_uuid)
    except Exception as e:
        init()
        db.x('UPDATE ad_dc SET last_error=?, last_check=? WHERE vm_uuid=?', (str(e)[:500], int(time.time()), vm_uuid))
        raise
    finally:
        c.close()
    ctx.log(f'{inv["name"]} ({inv["domain"]}) : ' + '; '.join(ch['message'] for ch in checks))
    return {'dc': inv['name'], 'domain': inv['domain'], 'checks': checks}


def soumettre_inventaire(vm_uuid: str, actor: str) -> str:
    """Inventaire d'un DC connu (découvert par le writer NTDS d'un de ses points) ; la VM n'est inscrite comme DC qu'à
    la fin d'un inventaire réussi (une VM ordinaire ne peut pas être rendue « DC » et sa restauration bloquée)."""
    row = db.one('SELECT name FROM vm WHERE uuid=?', (vm_uuid,))
    if not row:
        raise AdError('VM inconnue')
    init()
    if vm_uuid.startswith(('pve-', 'hv-')):
        raise AdError('contrôleurs de domaine : VM vSphere seulement dans cette version')
    if not connu(vm_uuid) and not any(est_dc((json.loads(p['manifest']) or {}).get('consistency_detail'))
                                      for p in db.q('SELECT manifest FROM point WHERE vm_uuid=? AND forgotten IS NULL '
                                                    'ORDER BY created DESC LIMIT 5', (vm_uuid,))):
        raise AdError('VM non reconnue comme contrôleur de domaine (writer NTDS absent de ses derniers points)')
    return jobs.submit('inventaire AD', f'adinv:{vm_uuid}', row['name'], actor, {})


def retirer(vm_uuid: str, actor: str) -> None:
    """Retire une VM de la liste des DC (VM rétrogradée, erreur) : ses points redeviennent des images de VM
    ordinaires."""
    init()
    d = connu(vm_uuid)
    if not d:
        raise AdError('VM absente de la liste des contrôleurs de domaine')
    db.x('DELETE FROM ad_point WHERE vm_uuid=?', (vm_uuid,))
    db.x('DELETE FROM ad_dc WHERE vm_uuid=?', (vm_uuid,))
    db.audit(actor, '-', 'ad.dc.retirer', d.get('name') or vm_uuid, {'domaine': d.get('domain')})


def liste() -> list[dict]:
    init()
    out = []
    for d in db.q('SELECT d.*, v.name AS vm_name FROM ad_dc d LEFT JOIN vm v ON v.uuid=d.vm_uuid ORDER BY d.domain, d.name'):
        der = db.one('SELECT * FROM ad_point WHERE vm_uuid=? ORDER BY created DESC LIMIT 1', (d['vm_uuid'],))
        ok = db.one('SELECT * FROM ad_point WHERE vm_uuid=? AND usable=1 ORDER BY created DESC LIMIT 1', (d['vm_uuid'],))
        out.append({**{k: d[k] for k in ('vm_uuid', 'name', 'domain', 'forest', 'site', 'os', 'invocation_id',
                                         'highest_usn', 'tombstone_days', 'deleted_object_days', 'netlogon',
                                         'last_check', 'last_error', 'detected', 'dsa_not_writable', 'events_2095')},
                    'vm_name': d['vm_name'], 'rodc': bool(d['rodc']), 'gc': bool(d['gc']),
                    'recycle_bin': bool(d['recycle_bin']), 'fsmo': json.loads(d['fsmo'] or '[]'),
                    'checks': json.loads(d['checks'] or '[]'), 'replication': json.loads(d['replication'] or '[]'),
                    'last_point': der and {'id': der['point_id'], 'created': der['created'], 'usable': bool(der['usable']),
                                           'reasons': json.loads(der['reasons'])},
                    'last_usable': ok and {'id': ok['point_id'], 'created': ok['created']}})
    return out

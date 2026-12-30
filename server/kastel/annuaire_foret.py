# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reprise de forêt Active Directory guidée, testée chaque semaine en réseau isolé, RTO mesuré.

Suit « Active Directory Forest Recovery Guide » de Microsoft (Perform initial recovery, Procedures) :
1. un DC inscriptible par domaine, restauré depuis une sauvegarde AD-aware, d'abord le domaine racine puis les parents
   avant les enfants, sur un réseau isolé (carte sur un autre réseau pour une VM) ; restauration non autoritaire de
   l'AD par snapshot quand l'hyperviseur fournit le VM-Generation ID ;
2. restauration autoritaire de SYSVOL (DFSR : msDFSR-Options = 1 sur « SYSVOL Subscription », redémarrage de DFSR,
   événement 4602) ; « Repl Perform Initial Synchronizations » = 0 sur un DC qui tient un rôle FSMO ;
3. prise (seize) des rôles FSMO du domaine, et de la forêt sur le domaine racine ;
4. nettoyage des métadonnées des autres DC du domaine (ntdsutil « metadata cleanup », enregistrements DNS) ;
5. DNS : le DC racine pointe sur lui-même, les DC enfants sur le DC racine ;
6. pool RID relevé de 100 000 (rIDAvailablePool de CN=RID Manager$,CN=System) puis pool courant invalidé
   (invalidateRidPool sur le rootDSE) ;
7. mot de passe du compte du DC réinitialisé deux fois, krbtgt deux fois (historique de deux mots de passe) ;
8. catalogue global retiré si la forêt a plusieurs domaines (objets fantômes) ;
9. service de temps du PDC ; contrôles (services, partages SYSVOL et NETLOGON, rôles, attribution d'un RID).

Mode test (planifié, 7 jours par défaut) : les VM restaurées portent « -kastel-test- » dans leur nom, sur le groupe de
ports isolé (sans uplink, contrôlé), puis sont arrêtées et supprimées ; rien n'atteint le réseau de production. Mode
reprise : mêmes étapes, VM gardées sur le réseau isolé choisi ; leur raccordement à la production reste un geste de
l'administrateur après validation (guide Microsoft).

Rien n'a été essayé sur une vraie forêt dans cette version (docs/compatibilite-testee.md) ; les fonctions de choix, de
calcul et de lecture des sorties sont testées sans DC."""
from __future__ import annotations

import json
import re
import threading
import time

from . import config, db, jobs

RID_PLUS = 100000
ETAPES = ('demarrage', 'sysvol', 'fsmo', 'metadonnees', 'dns', 'rid_relever', 'rid_invalider', 'compte_dc', 'krbtgt',
          'catalogue', 'temps', 'controle')
LIBELLES = {'demarrage': 'Démarrage et protection VM-Generation ID', 'sysvol': 'SYSVOL autoritaire (DFSR)',
            'fsmo': 'Prise des rôles FSMO', 'metadonnees': 'Nettoyage des métadonnées des autres DC',
            'dns': 'DNS du DC restauré', 'rid_relever': 'Pool RID relevé de 100 000',
            'rid_invalider': 'Pool RID courant invalidé', 'compte_dc': 'Mot de passe du compte du DC (2 fois)',
            'krbtgt': 'Mot de passe de krbtgt (2 fois)', 'catalogue': 'Catalogue global',
            'temps': 'Service de temps', 'controle': 'Contrôles du DC repris'}
DELAIS = {'demarrage': 1200, 'sysvol': 900, 'fsmo': 1800, 'metadonnees': 1200, 'dns': 600, 'rid_relever': 300,
          'rid_invalider': 300, 'compte_dc': 600, 'krbtgt': 600, 'catalogue': 300, 'temps': 300, 'controle': 900}
NOM_DC = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
IPV4 = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
TOUR_S = 600

SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_forest_test(
  id TEXT PRIMARY KEY, forest_id TEXT NOT NULL, session_id TEXT, mode TEXT NOT NULL, started INTEGER NOT NULL,
  ended INTEGER, ok INTEGER, rto_s INTEGER, detail TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS ad_forest_test_f ON ad_forest_test(forest_id, started);
"""
DEFAUT = {'test_every_days': 7, 'network': '', 'datastore': '', 'ntp': ''}

_init = {'fait': None}
_verrou = threading.Lock()


class ForetError(RuntimeError):
    pass


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


# ============================================================================================== réglages
def reglages(fid: str) -> dict:
    from . import annuaire_journal
    r = annuaire_journal.lire(fid)
    return {**DEFAUT, **(json.loads(r['config']).get('recovery') or {})}


def valider_reglages(d: dict, ancien: dict) -> dict:
    c = {**DEFAUT, **ancien}
    if d.get('test_every_days') is not None:
        try:
            n = int(d['test_every_days'])
        except (TypeError, ValueError):
            raise ForetError('fréquence du test : entier (jours)') from None
        if not 0 <= n <= 365:
            raise ForetError('fréquence du test : de 0 (jamais) à 365 jours')
        c['test_every_days'] = n
    for k in ('network', 'datastore'):
        if d.get(k) is not None:
            v = str(d[k]).strip()
            if len(v) > 80 or any(ord(x) < 32 for x in v):
                raise ForetError(f'{k} : 80 caractères au plus')
            c[k] = v
    if d.get('ntp') is not None:
        v = str(d['ntp']).strip()
        if v and not re.fullmatch(r'^[A-Za-z0-9.:-]{1,253}( [A-Za-z0-9.:-]{1,253}){0,3}$', v):
            raise ForetError('serveurs de temps : noms ou adresses séparés par une espace (4 au plus)')
        c['ntp'] = v
    return c


def modifier_reglages(fid: str, d: dict, actor: str) -> dict:
    from . import annuaire_journal
    r = annuaire_journal.lire(fid)
    cfg = json.loads(r['config'])
    cfg['recovery'] = valider_reglages(d, cfg.get('recovery') or {})
    db.x('UPDATE ad_forest SET config=?, updated=? WHERE id=?', (json.dumps(cfg), int(time.time()), fid))
    db.audit(actor, '-', 'ad.foret.reprise.reglages', r['name'], cfg['recovery'])
    return cfg['recovery']


# ============================================================================================== plan
def profondeur(domaine: str, racine: str) -> tuple[int, int, str]:
    """Ordre de reprise : domaine racine d'abord, puis par nombre de niveaux (parent avant enfant)."""
    return (0 if domaine == racine else 1, domaine.count('.'), domaine)


def choisir(dcs: list[dict], points: dict[str, list[dict]], now: float) -> tuple[dict | None, dict | None, str | None]:
    """DC à restaurer pour un domaine : inscriptible (jamais un RODC), avec un point utilisable plus récent que la
    durée de vie des tombstones ; préférence : PDC, maître RID, catalogue global, point le plus récent.
    Renvoie (dc, point, raison d'un refus)."""
    cand = []
    for d in dcs:
        if d.get('rodc'):
            continue
        from . import annuaire_dc
        tsl = annuaire_dc.tsl_effective(d.get('forest'), d.get('tombstone_days')) * 86400
        ok = [p for p in points.get(d['vm_uuid'], []) if now - p['created'] < tsl]
        if not ok:
            continue
        p = max(ok, key=lambda x: x['created'])
        fsmo = d.get('fsmo') or []
        cand.append(((0 if 'PDCEmulator' in fsmo else 1, 0 if 'RIDMaster' in fsmo else 1, 0 if d.get('gc') else 1,
                      -p['created']), d, p))
    if not cand:
        if dcs and all(d.get('rodc') for d in dcs):
            return None, None, 'seulement des RODC : aucun DC inscriptible à restaurer'
        return None, None, 'aucun point utilisable plus récent que la durée de vie des tombstones'
    cand.sort(key=lambda x: x[0])
    return cand[0][1], cand[0][2], None


def plan(forest: str, now: float | None = None) -> dict:
    """Plan de reprise de la forêt : un DC par domaine, ordre, autres DC à nettoyer, étapes."""
    from . import annuaire_dc
    annuaire_dc.init()
    now = now or time.time()
    rows = db.q('SELECT d.*, v.name AS vm_name FROM ad_dc d LEFT JOIN vm v ON v.uuid=d.vm_uuid '
                'WHERE d.forest=? AND d.domain IS NOT NULL', (forest,))
    if not rows:
        return {'forest': forest, 'domains': [], 'errors': [('aucun DC inventorié dans cette forêt (inventaire AD '
                                                             'des VM de DC, identifiant invité « ad »)')]}
    for r in rows:
        r['fsmo'] = json.loads(r['fsmo'] or '[]')
        r['rodc'] = bool(r['rodc'])
        r['gc'] = bool(r['gc'])
    racine = next(((db.get_setting(f'ad-dc-extra:{r["vm_uuid"]}') or {}).get('forest_root') for r in rows
                   if (db.get_setting(f'ad-dc-extra:{r["vm_uuid"]}') or {}).get('forest_root')), forest)
    points: dict[str, list[dict]] = {}
    for p in db.q('SELECT a.point_id AS id, a.vm_uuid, a.created, a.invocation_id FROM ad_point a JOIN point p '
                  'ON p.id=a.point_id WHERE a.usable=1 AND p.forgotten IS NULL'):
        points.setdefault(p['vm_uuid'], []).append(p)
    doms: dict[str, list[dict]] = {}
    for r in rows:
        doms.setdefault(r['domain'], []).append(r)
    multi = len(doms) > 1
    out, err = [], []
    for dom in sorted(doms, key=lambda x: profondeur(x, racine)):
        dc, pt, raison = choisir(doms[dom], points, now)
        if raison:
            err.append(f'{dom} : {raison}')
            continue
        etapes = [e for e in ETAPES if e != 'catalogue' or (multi and dc['gc'])]
        out.append({'domain': dom, 'root': dom == racine, 'dc': {k: dc[k] for k in ('vm_uuid', 'name', 'vm_name', 'fsmo',
                                                                                     'gc', 'site')},
                    'point': {'id': pt['id'], 'created': pt['created'], 'invocation_id': pt['invocation_id']},
                    'others': sorted(d['name'] for d in doms[dom] if d['vm_uuid'] != dc['vm_uuid'] and d['name']),
                    'steps': [{'id': e, 'label': LIBELLES[e]} for e in etapes]})
    if out and not out[0]['root']:
        err.insert(0, f'domaine racine {racine} sans DC restaurable : la forêt ne peut pas être reprise')
    return {'forest': forest, 'root': racine, 'multi_domain': multi, 'domains': out, 'errors': err}


# ============================================================================================== scripts
_TETE = r"""$ErrorActionPreference = 'Stop'
$p = ConvertFrom-Json @'
{params}
'@
function Out($o) { [Console]::Out.Write(($o | ConvertTo-Json -Compress -Depth 5)) }
try {
Import-Module ActiveDirectory
"""
_PIED = r"""
} catch { Out ([ordered]@{ ok = $false; error = [string]$_.Exception.Message }) }
"""

SCRIPTS = {
    'demarrage': r"""
$t0 = Get-Date; $dc = $null
while (-not $dc) {
  try { $dc = Get-ADDomainController -Server $env:COMPUTERNAME } catch { if (((Get-Date) - $t0).TotalSeconds -gt 900) { throw 'annuaire indisponible après 15 min' }; Start-Sleep 15 }
}
$redem = $false
if ($p.fsmo) {
  $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
  $v = (Get-ItemProperty $k -ErrorAction SilentlyContinue).'Repl Perform Initial Synchronizations'
  if ($v -ne 0) { New-ItemProperty -Path $k -Name 'Repl Perform Initial Synchronizations' -PropertyType DWord -Value 0 -Force | Out-Null; Restart-Service NTDS -Force; $redem = $true }
}
$dc = Get-ADDomainController -Server $env:COMPUTERNAME
# isolement prouvé depuis l'invité : aucun DC de production ne doit répondre (LDAP 389, Kerberos 88, RPC 135)
$joints = @()
foreach ($h in @($p.prod)) {
  foreach ($port in 389, 88, 135) {
    $t = New-Object System.Net.Sockets.TcpClient
    try { if ($t.ConnectAsync($h, $port).Wait(2000) -and $t.Connected) { $joints += ($h + ':' + $port) } } catch { } finally { $t.Close() }
  }
}
Out ([ordered]@{ ok = ($joints.Count -eq 0); invocation_id = [string]$dc.InvocationId; ntds_restarted = $redem; name = [string]$dc.Name; reachable = $joints })
""",
    'sysvol': r"""
$dc = Get-ADDomainController -Server $env:COMPUTERNAME
$sub = 'CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings,' + $dc.ComputerObjectDN
try { Get-ADObject -Identity $sub -Server $env:COMPUTERNAME | Out-Null } catch { throw 'SYSVOL répliqué par FRS (pas de DFSR) : migrer SYSVOL en DFSR avant de pouvoir reprendre la forêt avec kastel' }
$t0 = Get-Date
Set-ADObject -Identity $sub -Replace @{ 'msDFSR-Options' = 1 } -Server $env:COMPUTERNAME
Restart-Service DFSR
$ok = $false
while (((Get-Date) - $t0).TotalSeconds -lt 600) {
  if (@(Get-WinEvent -FilterHashtable @{ LogName = 'DFS Replication'; Id = 4602; StartTime = $t0 } -ErrorAction SilentlyContinue).Count) { $ok = $true; break }
  Start-Sleep 10
}
$sh = @(Get-SmbShare -Name SYSVOL, NETLOGON -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
Out ([ordered]@{ ok = $ok; event_4602 = $ok; shares = $sh })
""",
    'fsmo': r"""
$roles = @('PDCEmulator', 'RIDMaster', 'InfrastructureMaster')
if ($p.root) { $roles += @('SchemaMaster', 'DomainNamingMaster') }
Move-ADDirectoryServerOperationMasterRole -Identity $env:COMPUTERNAME -OperationMasterRole $roles -Force -Confirm:$false -Server $env:COMPUTERNAME
$dc = Get-ADDomainController -Server $env:COMPUTERNAME
$tenus = @($dc.OperationMasterRoles | ForEach-Object { [string]$_ })
Out ([ordered]@{ ok = (@($roles | Where-Object { $tenus -notcontains $_ }).Count -eq 0); roles = $tenus; wanted = $roles })
""",
    'metadonnees': r"""
# autres DC de CE domaine seulement (lus dans l'annuaire restauré, pas dans l'inventaire de kastel), reconnus par leur
# nom DNS complet : un DC homonyme d'un autre domaine de la forêt n'est jamais touché
$moi = (Get-ADDomainController -Server $env:COMPUTERNAME).HostName
$res = @()
foreach ($d in @(Get-ADDomainController -Filter * -Server $env:COMPUTERNAME | Where-Object { $_.HostName -ne $moi })) {
  if ($d.ServerObjectDN) {
    & ntdsutil.exe 'popups off' 'metadata cleanup' ('remove selected server "' + $d.ServerObjectDN + '"') quit quit | Out-Null
    try { Remove-ADObject -Identity $d.ServerObjectDN -Recursive -Confirm:$false -Server $env:COMPUTERNAME } catch { }
  }
  if ($d.ComputerObjectDN) { try { Remove-ADObject -Identity $d.ComputerObjectDN -Recursive -Confirm:$false -Server $env:COMPUTERNAME } catch { } }
  & nltest.exe ('/dsderegdns:' + $d.HostName) | Out-Null
  $reste = @(Get-ADDomainController -Filter * -Server $env:COMPUTERNAME | Where-Object { $_.HostName -eq $d.HostName }).Count
  $res += [ordered]@{ name = [string]$d.HostName; removed = ($reste -eq 0) }
}
$autres = @(Get-ADDomainController -Filter * -Server $env:COMPUTERNAME | Where-Object { $_.HostName -ne $moi } | ForEach-Object { [string]$_.HostName })
Out ([ordered]@{ ok = (@($res | Where-Object { -not $_.removed }).Count -eq 0 -and $autres.Count -eq 0); servers = $res; remaining_dcs = $autres })
""",
    'dns': r"""
$moi = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1)
if (-not $moi) { throw 'aucune adresse IPv4' }
$dns = if ($p.root_ip) { @($p.root_ip) } else { @($moi[0].IPAddress) }
Set-DnsClientServerAddress -InterfaceIndex $moi[0].InterfaceIndex -ServerAddresses $dns
$dom = Get-ADDomain -Server $env:COMPUTERNAME
$fqdn = (Get-ADDomainController -Server $env:COMPUTERNAME).HostName.ToLower()
$suffixe = '.' + $dom.DNSRoot.ToLower()
$retires = 0
foreach ($z in @($dom.DNSRoot, ('_msdcs.' + (Get-ADForest -Server $env:COMPUTERNAME).RootDomain))) {
  foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z -RRType NS -ErrorAction SilentlyContinue)) {
    $h = ([string]$r.RecordData.NameServer).TrimEnd('.').ToLower()
    # serveur de noms d'un autre DC de CE domaine (hôte directement sous le domaine, nom complet), jamais soi-même
    if ($h -ne $fqdn -and $h.EndsWith($suffixe) -and -not $h.Substring(0, $h.Length - $suffixe.Length).Contains('.')) {
      Remove-DnsServerResourceRecord -ZoneName $z -InputObject $r -Force; $retires++
    }
  }
}
Out ([ordered]@{ ok = $true; address = [string]$moi[0].IPAddress; dns = $dns; ns_removed = $retires })
""",
    'rid_relever': r"""
$dom = Get-ADDomain -Server $env:COMPUTERNAME
$rm = 'CN=RID Manager$,CN=System,' + $dom.DistinguishedName
$v = [long](Get-ADObject -Identity $rm -Properties rIDAvailablePool -Server $env:COMPUTERNAME).rIDAvailablePool
Set-ADObject -Identity $rm -Replace @{ rIDAvailablePool = ($v + [long]$p.plus) } -Server $env:COMPUTERNAME
$w = [long](Get-ADObject -Identity $rm -Properties rIDAvailablePool -Server $env:COMPUTERNAME).rIDAvailablePool
Out ([ordered]@{ ok = $true; before = [string]$v; after = [string]$w })
""",
    'rid_invalider': r"""
$DomainSid = (Get-ADDomain -Server $env:COMPUTERNAME).DomainSID
# rootDSE du DC local (jamais un DC trouvé par le localisateur)
$RootDSE = New-Object System.DirectoryServices.DirectoryEntry('LDAP://localhost/RootDSE')
$RootDSE.UsePropertyCache = $false
$RootDSE.Put('invalidateRidPool', $DomainSid.Value)
$RootDSE.SetInfo()
Out ([ordered]@{ ok = $true; domain_sid = $DomainSid.Value })
""",
    'compte_dc': r"""
$a = (Get-ADComputer $env:COMPUTERNAME -Properties pwdLastSet -Server $env:COMPUTERNAME).pwdLastSet
Reset-ComputerMachinePassword -Server $env:COMPUTERNAME
Start-Sleep 5
Reset-ComputerMachinePassword -Server $env:COMPUTERNAME
$b = (Get-ADComputer $env:COMPUTERNAME -Properties pwdLastSet -Server $env:COMPUTERNAME).pwdLastSet
Out ([ordered]@{ ok = ($b -gt $a); before = [string]$a; after = [string]$b })
""",
    'krbtgt': r"""
function Mdp { $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); return ([Convert]::ToBase64String($b) + 'aA1!') }
$u = Get-ADUser krbtgt -Properties pwdLastSet, 'msDS-KeyVersionNumber' -Server $env:COMPUTERNAME
$kv = [int]$u.'msDS-KeyVersionNumber'
foreach ($i in 1..2) {
  Set-ADAccountPassword -Identity $u -Reset -NewPassword (ConvertTo-SecureString (Mdp) -AsPlainText -Force) -Server $env:COMPUTERNAME
  Start-Sleep 5
}
$w = [int](Get-ADUser krbtgt -Properties 'msDS-KeyVersionNumber' -Server $env:COMPUTERNAME).'msDS-KeyVersionNumber'
Out ([ordered]@{ ok = ($w -ge $kv + 2); kvno_before = $kv; kvno_after = $w })
""",
    'catalogue': r"""
$n = (Get-ADDomainController -Server $env:COMPUTERNAME).NTDSSettingsObjectDN
$o = [int](Get-ADObject -Identity $n -Properties options -Server $env:COMPUTERNAME).options
if ($o -band 1) { Set-ADObject -Identity $n -Replace @{ options = ($o -band -bnot 1) } -Server $env:COMPUTERNAME }
$w = [int](Get-ADObject -Identity $n -Properties options -Server $env:COMPUTERNAME).options
Out ([ordered]@{ ok = -not ($w -band 1); options_before = $o; options_after = $w })
""",
    'temps': r"""
# guide Microsoft : source externe sur le PDC de la racine seulement ; les DC des autres domaines suivent la hiérarchie
if ($p.root -and $p.ntp) { & w32tm.exe /config ('/manualpeerlist:' + $p.ntp) /syncfromflags:manual /reliable:yes /update | Out-Null }
elseif ($p.root) { & w32tm.exe /config /reliable:yes /update | Out-Null }
else { & w32tm.exe /config /syncfromflags:domhier /reliable:no /update | Out-Null }
$rc = $LASTEXITCODE
Restart-Service w32time
Out ([ordered]@{ ok = ($rc -eq 0); exit_code = $rc; source = (& w32tm.exe /query /source | Out-String).Trim() })
""",
    'controle': r"""
$sv = [ordered]@{}
foreach ($s in 'NTDS', 'Netlogon', 'DNS', 'DFSR', 'Kdc') { $sv[$s] = [string](Get-Service $s -ErrorAction SilentlyContinue).Status }
$sh = @(Get-SmbShare -Name SYSVOL, NETLOGON -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$dom = Get-ADDomain -Server $env:COMPUTERNAME
$moi = (Get-ADDomainController -Server $env:COMPUTERNAME).HostName
$rid = $null; $sid = $null
if ($p.test) {
  $nom = 'kastel-rid-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
  foreach ($i in 1..3) {
    try { New-ADUser -Name $nom -SamAccountName $nom -Enabled $false -Path $dom.UsersContainer -Server $env:COMPUTERNAME; break } catch { Start-Sleep 10 }
  }
  $u = Get-ADUser $nom -Server $env:COMPUTERNAME
  $sid = [string]$u.SID; $rid = [long]($sid.Split('-')[-1])
  Remove-ADUser $u -Confirm:$false -Server $env:COMPUTERNAME
}
$ok = ($sv.NTDS -eq 'Running' -and $sv.Netlogon -eq 'Running' -and $sv.DFSR -eq 'Running' -and $sh.Count -eq 2 -and $dom.RIDMaster -eq $moi -and $dom.PDCEmulator -eq $moi)
Out ([ordered]@{ ok = $ok; services = $sv; shares = $sh; rid_master = [string]$dom.RIDMaster; pdc = [string]$dom.PDCEmulator; me = [string]$moi; new_rid = $rid })
""",
}


def script(etape: str, params: dict) -> str:
    from .sqllogs import script as injecter
    return injecter(_TETE + SCRIPTS[etape] + _PIED, params)


def lire_sortie(texte: str) -> dict:
    from .annuaire_dc import _json
    d = _json(texte)
    return {k: v for k, v in d.items() if isinstance(k, str) and len(k) <= 40}


def rid_bas(v: int) -> int:
    return v & 0xFFFFFFFF


def rid_haut(v: int) -> int:
    return v >> 32


def verifier_rid(avant: str, apres: str, plus: int = RID_PLUS) -> dict:
    """rIDAvailablePool : la partie basse (prochain pool) doit avoir monté de « plus » sans dépasser la partie haute
    (nombre total de RID du domaine)."""
    try:
        a, b = int(avant), int(apres)
    except (TypeError, ValueError):
        return {'ok': False, 'error': 'valeur illisible'}
    ok = b - a == plus and rid_haut(a) == rid_haut(b) and rid_bas(b) < rid_haut(b)
    return {'ok': ok, 'low_before': rid_bas(a), 'low_after': rid_bas(b), 'high': rid_haut(b)}


def evaluer(etape: str, sortie: dict, contexte: dict) -> dict:
    """Résultat d'une étape (sortie du script, validée par kastel et non crue sur parole)."""
    ok = bool(sortie.get('ok'))
    detail = dict(sortie)
    if etape == 'demarrage' and sortie.get('reachable'):
        ok = False
        detail['error'] = 'réseau non isolé : DC de production joignables depuis la copie (' + \
            ', '.join(str(x) for x in sortie['reachable'][:5]) + ')'
    if etape == 'demarrage' and ok:
        inv = str(sortie.get('invocation_id') or '').lower()
        if contexte.get('invocation_id') and inv == contexte['invocation_id'].lower():
            ok = False
            detail['error'] = 'invocationID inchangé : la protection VM-Generation ID n\'a pas joué'
    if etape == 'rid_relever' and ok:
        v = verifier_rid(sortie.get('before'), sortie.get('after'))
        ok = v['ok']
        detail.update(v)
    if etape == 'controle' and ok and contexte.get('test'):
        nr = sortie.get('new_rid')
        bas = contexte.get('rid_low_after')
        if nr is None or (bas and int(nr) < bas):
            ok = False
            detail['error'] = 'RID attribué sous le pool relevé (ou aucun RID attribué)'
    return {'ok': ok, 'detail': detail}


# ============================================================================================== session
def _attendre_tools(ctx, vm, limite: int = 20 * 60) -> None:
    t0 = time.time()
    while not (vm.guest.toolsRunningStatus == 'guestToolsRunning' and vm.guestHeartbeatStatus == 'green'):
        ctx.check()
        if time.time() - t0 > limite:
            raise ForetError('VMware Tools ne répond pas après 20 min')
        time.sleep(10)


def _garde(vm, mode: str, reseau: str, ref: str | None = None) -> None:
    """Jamais d'étape de reprise hors d'une VM restaurée par cette session, sur le réseau isolé. ref : identifiant
    du réseau isolé (clé du groupe de ports distribué ou MoRef du réseau standard), comparé à la place du nom."""
    from pyVmomi import vim
    if mode == 'test' and '-kastel-test-' not in vm.name:
        raise ForetError(f'étape refusée : {vm.name} n\'est pas une VM de test kastel')
    if 'Restaurée par kastel' not in (vm.config.annotation or ''):
        raise ForetError(f'étape refusée : {vm.name} n\'a pas été restaurée par kastel')
    for d in vm.config.hardware.device:
        if isinstance(d, vim.vm.device.VirtualEthernetCard):
            b = d.backing
            port = getattr(b, 'port', None)
            if port is not None:                                  # groupe de ports distribué
                cle = port.portgroupKey
                pg = next((n for n in vm.network if isinstance(n, vim.dvs.DistributedVirtualPortgroup)
                           and n.key == cle), None)
                nom = pg.name if pg else None
            elif getattr(b, 'opaqueNetworkId', None) is not None:  # segment NSX : jamais
                raise ForetError(f'étape refusée : carte de {vm.name} sur un segment NSX')
            else:
                net = getattr(b, 'network', None)
                cle = getattr(net, '_moId', None)
                nom = getattr(b, 'deviceName', None)
            if (ref is not None and cle != ref) or nom != reseau:
                raise ForetError(f'étape refusée : carte de {vm.name} hors du réseau isolé {reseau}')


def _executer(ctx: jobs.Ctx, mode: str) -> dict:
    from pyVmomi import vim

    from . import annuaire_journal, coherence, comptes_invites, hotadd, restore, verify, vsphere
    init()
    fid = ctx.params['forest_id']
    f = annuaire_journal.lire(fid)
    rg = reglages(fid)
    pl = plan(f['name'])
    if pl['errors']:
        raise ForetError('plan de reprise incomplet : ' + '; '.join(pl['errors']))
    tid = db.new_id('t')
    debut = time.time()
    db.x('INSERT INTO ad_forest_test(id, forest_id, session_id, mode, started) VALUES(?,?,?,?,?)',
         (tid, fid, ctx.id, mode, int(debut)))
    premier = db.one('SELECT * FROM vm WHERE uuid=?', (pl['domains'][0]['dc']['vm_uuid'],))
    if not premier:
        raise ForetError('VM du DC racine absente de l\'inventaire')
    crees: list[dict] = []
    res: list[dict] = []
    ok = False
    try:
        c = vsphere.open_vc(premier['vcenter_id'])
        try:
            app = hotadd.self_vm(c)
            host = app.runtime.host
            cartes = [d for d in app.config.hardware.device if isinstance(d, vim.vm.device.VirtualEthernetCard)]
            reseau = ctx.params.get('network') or rg['network'] or \
                (getattr(cartes[1].backing, 'deviceName', '') if len(cartes) > 1 else '')
            if not reseau:
                raise ForetError('aucun réseau isolé : seconde carte de l\'appliance ou réseau des réglages')
            pg = verify.verifier_isolement(c, host, reseau, strict=True)
            ref = pg.key if isinstance(pg, vim.dvs.DistributedVirtualPortgroup) else getattr(pg, '_moId', None)
            host_name = host.name
            ds = rg['datastore'] or max(host.datastore, key=lambda d: d.summary.freeSpace).name
        finally:
            c.close()
        ctx.log(f'reprise de forêt ({mode}) de {f["name"]} : {len(pl["domains"])} domaine(s), réseau isolé {reseau}, '
                f'hôte {host_name}')
        racine_ip = None
        prod = sorted({f'{d["name"]}.{d["domain"]}'.lower() for d in db.q(
            'SELECT name, domain FROM ad_dc WHERE (forest=? OR domain=?) AND name IS NOT NULL AND domain IS NOT NULL',
            (f['name'], f['name']))})
        cred = annuaire_journal.reprendre_identifiants(_IDENTIFIANTS, ctx.id) if mode == 'reprise' else None
        if mode == 'reprise' and not cred:
            raise ForetError('compte d\'administration de la reprise perdu (service redémarré) : relancer la reprise')
        for i, e in enumerate(pl['domains']):
            ctx.check()
            point = db.one('SELECT * FROM point WHERE id=?', (e['point']['id'],))
            suffixe = f'-kastel-test-{point["id"]}' if mode == 'test' else f'-kastel-reprise-{point["id"]}'
            nom = point['vm_name'][:80 - len(suffixe)] + suffixe
            t0 = time.time()
            try:
                cr = restore.restore_vm(ctx, point, nom, host_name, ds, reseau, power_on=True, guest_control=False)
            except BaseException:
                _orpheline(premier['vcenter_id'], nom, crees)        # VM créée avant l'échec : détruite en test
                raise
            crees.append({**cr, 'vm_uuid': e['dc']['vm_uuid']})
            ligne = {'domain': e['domain'], 'dc': e['dc']['name'], 'vm': nom, 'point': point['id'],
                     'restore_s': round(time.time() - t0, 1), 'steps': []}
            res.append(ligne)
            c = vsphere.open_vc(premier['vcenter_id'])
            try:
                vm = c.by_moid(vim.VirtualMachine, cr['moid'])
                _attendre_tools(ctx, vm)
                _garde(vm, mode, reseau, ref)
                if cred:            # reprise réelle : compte saisi au lancement, gardé en mémoire
                    auth = c.guest_auth(cred[0], cred[1])
                else:               # test : identifiant « ad-reprise » lié au DC, servi aux seules copies isolées
                    auth = coherence.guest_auth(c, vm, None, True, 'ad-reprise', e['dc']['vm_uuid'])
                if auth is None:
                    raise ForetError(comptes_invites.absence(e['dc']['vm_uuid'], True, 'ad-reprise'))
                contexte = {'invocation_id': e['point']['invocation_id'], 'test': mode == 'test'}
                for st in e['steps']:
                    ctx.check()
                    prm = {'root': e['root'], 'others': e['others'], 'plus': RID_PLUS, 'test': mode == 'test',
                           'fsmo': True, 'ntp': rg['ntp'], 'prod': prod,
                           'root_ip': None if e['root'] else racine_ip}
                    t1 = time.time()
                    _garde(vm, mode, reseau, ref)
                    r = coherence.run_guest_script(c, vm, auth, True, script(st['id'], prm), DELAIS[st['id']],
                                                   st['label'], limite=1 << 20)
                    if r['timeout']:
                        v = {'ok': False, 'detail': {'error': f'délai de {DELAIS[st["id"]]} s dépassé'}}
                    else:
                        try:
                            v = evaluer(st['id'], lire_sortie(r['output']), contexte)
                        except Exception as ex:  # noqa: BLE001 - sortie illisible : étape en échec, dite
                            v = {'ok': False, 'detail': {'error': str(ex)[:300]}}
                    if st['id'] == 'rid_relever' and v['ok']:
                        contexte['rid_low_after'] = v['detail'].get('low_after')
                    if st['id'] == 'dns' and e['root'] and v['ok']:
                        a = str(v['detail'].get('address') or '')
                        racine_ip = a if IPV4.fullmatch(a) else None
                    ligne['steps'].append({'id': st['id'], 'label': st['label'], 'ok': v['ok'],
                                           'seconds': round(time.time() - t1, 1), 'detail': v['detail']})
                    ctx.log(f'{e["domain"]} / {st["label"]} : ' + ('réussie' if v['ok'] else
                                                                  f'échec ({v["detail"].get("error", "")})'))
                    if not v['ok'] and st['id'] in ('demarrage', 'sysvol', 'fsmo'):
                        break               # étape fondatrice : les suivantes n'ont pas de sens
            finally:
                c.close()
            ctx.progress((i + 1) / len(pl['domains']) * 0.95)
        ok = all(s['ok'] for ligne in res for s in ligne['steps']) and \
            all(len(ligne['steps']) == len(e['steps']) for ligne, e in zip(res, pl['domains'], strict=True))
        return {'ok': ok, 'rto_s': int(time.time() - debut), 'domains': res, 'network': reseau}
    except BaseException as ex:
        res.append({'error': str(ex)[:500]})
        raise
    finally:
        rto = int(time.time() - debut)
        db.x('UPDATE ad_forest_test SET ended=?, ok=?, rto_s=?, detail=? WHERE id=?',
             (int(time.time()), int(ok), rto if ok else None, json.dumps({'domains': res}), tid))
        db.audit(ctx.session['actor'], '-', f'ad.foret.{mode}', f['name'], {'ok': ok, 'rto_s': rto})
        if not ok:
            db.alert('error', 'ad-foret', f['name'], f'reprise de forêt ({mode}) : échec, voir la session {ctx.id}')
        cred = None
        if mode == 'test':
            for cr in crees:
                verify._destroy({'vcenter_id': premier['vcenter_id']}, cr['moid'], ctx)
        elif crees:
            db.alert('warning', 'ad-foret', f['name'], 'reprise de forêt : DC repris gardés sur le réseau isolé ('
                     + ', '.join(cr['name'] for cr in crees) + ') ; à remettre à 1 « Repl Perform Initial '
                     'Synchronizations », ajouter un catalogue global, mots de passe des approbations et gMSA après '
                     'validation (guide Microsoft)')


def _orpheline(vcenter_id: str, nom: str, crees: list[dict]) -> None:
    """VM de la reprise créée puis restée sans suivi (échec pendant la restauration) : ajoutée à la liste pour être
    détruite (test) ou signalée (reprise)."""
    from pyVmomi import vim

    from . import vsphere
    try:
        c = vsphere.open_vc(vcenter_id)
    except Exception:  # noqa: BLE001 - vCenter injoignable : rien à ajouter
        return
    try:
        for v in c.view(vim.VirtualMachine):
            if v.name == nom and 'Restaurée par kastel' in (getattr(v.config, 'annotation', '') or ''):
                crees.append({'moid': v._moId, 'name': nom})
    except Exception as e:  # noqa: BLE001 - inventaire illisible : la VM reste à signaler à la main
        db.alert('warning', 'ad-foret', nom, f'reprise de forêt : VM {nom} peut-être créée, à vérifier ({e})')
    finally:
        c.close()


@jobs.register('reprise AD (test)')
def run_test(ctx: jobs.Ctx) -> dict:
    return _executer(ctx, 'test')


@jobs.register('reprise AD')
def run_reprise(ctx: jobs.Ctx) -> dict:
    return _executer(ctx, 'reprise')


_IDENTIFIANTS: dict[str, tuple[str, str, float]] = {}   # session de reprise réelle → compte saisi, en mémoire


def lancer(fid: str, mode: str, actor: str, network: str | None = None, user: str | None = None,
           password: str | None = None) -> str:
    from . import annuaire_journal
    init()
    f = annuaire_journal.lire(fid)
    if jobs.active_for(f'adforet:{fid}'):
        raise ForetError('test ou reprise de cette forêt déjà en cours')
    pl = plan(f['name'])
    if pl['errors']:
        raise ForetError('plan de reprise incomplet : ' + '; '.join(pl['errors']))
    if network is not None and (len(network) > 80 or any(ord(x) < 32 for x in network)):
        raise ForetError('réseau invalide')
    if mode == 'reprise' and (not user or not password or len(user) > 200 or len(password) > 500
                              or any(ord(x) < 32 for x in user)):
        raise ForetError('reprise réelle : compte d\'administration de l\'entreprise (DOMAINE\\compte) et mot de passe')
    sid = jobs.submit('reprise AD (test)' if mode == 'test' else 'reprise AD', f'adforet:{fid}', f['name'], actor,
                      {'forest_id': fid, 'network': network})
    if mode == 'reprise':
        annuaire_journal.garder_identifiants(_IDENTIFIANTS, sid, user, password)
    return sid


def essais(fid: str, limite: int = 20) -> list[dict]:
    init()
    out = []
    for r in db.q('SELECT * FROM ad_forest_test WHERE forest_id=? ORDER BY started DESC LIMIT ?', (fid, int(limite))):
        out.append({**{k: r[k] for k in ('id', 'session_id', 'mode', 'started', 'ended', 'rto_s')},
                    'ok': None if r['ok'] is None else bool(r['ok']), 'detail': json.loads(r['detail'] or '{}')})
    return out


_dernier = {'t': 0.0}


def tick(now: float | None = None) -> list[str]:
    """Toutes les 10 min : tests de reprise de forêt dus (fenêtres d'interdiction du module Reprise respectées)."""
    from . import annuaire_journal, reprise
    init()
    annuaire_journal.init()
    now = now or time.time()
    with _verrou:
        if now - _dernier['t'] < TOUR_S:
            return []
        _dernier['t'] = now
    out = []
    for f in db.q('SELECT * FROM ad_forest'):
        rg = {**DEFAUT, **(json.loads(f['config']).get('recovery') or {})}
        if not rg['test_every_days'] or jobs.active_for(f'adforet:{f["id"]}') or reprise.en_interdiction(None, now):
            continue
        der = db.one('SELECT started FROM ad_forest_test WHERE forest_id=? AND mode=\'test\' ORDER BY started DESC '
                     'LIMIT 1', (f['id'],))
        if der and now - der['started'] < rg['test_every_days'] * 86400 - 600:
            continue
        pl = plan(f['name'], now)
        if pl['errors']:
            db.alert('warning', 'ad-foret', f['name'], 'test de reprise de forêt impossible : ' + '; '.join(pl['errors']))
            continue
        out.append(lancer(f['id'], 'test', 'planificateur'))
    return out

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Changement d'adresse IP dans l'invité à la reprise (plan de reprise, bascule du PCA), et retour arrière.

Règles d'adressage par réseau (réglage `reip_regles`) : « 10.1.20.0/24 → 10.2.20.0/24, passerelle 10.2.20.254, DNS
10.2.0.10 » ; une adresse de l'invité dans le réseau source garde sa partie hôte dans le réseau cible
(10.1.20.15 → 10.2.20.15). Le réseau de la carte au site de reprise (groupe de ports) peut restreindre une règle.
Une adresse fixée pour une VM dans un plan de reprise passe avant les règles.

Deux méthodes :
- opérations invitées (VMware Tools, identifiant invité de la VM, usage reip, sinon compte partagé de son SLA ;
  Windows et Linux) : VM allumée, un script
  enregistre la configuration réseau d'origine dans l'invité (C:\\ProgramData\\kastel\\reip\\, /var/lib/kastel-reip/)
  puis applique la nouvelle ; le retour arrière relit cet enregistrement. Linux : adresses remplacées dans les fichiers
  de configuration statiques (netplan, ifupdown, ifcfg, NetworkManager, systemd-networkd), puis configuration
  rechargée par l'outil en place ; une carte en DHCP n'est pas touchée (dit dans le résultat). Windows : adresse,
  passerelle et DNS de la carte de même adresse MAC (cmdlets NetTCPIP) ;
- personnalisation vSphere (CustomizeVM_Task, VM éteinte, avant son premier démarrage), Linux seulement :
  CustomizationLinuxPrep garde le nom d'hôte et règle l'adresse de chaque carte par adresse MAC. Refusée pour Windows :
  elle passe par Sysprep, qui change l'identité de la machine (SID), ce qu'une reprise ne doit jamais faire.

Rien n'est essayé sur une VM réelle dans cette version (docs/compatibilite-testee.md)."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from . import db, jobs

NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
RESEAU = re.compile(r'^[A-Za-z0-9 ._()/:-]{1,80}$')
MAC = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
ETAPE = re.compile(r'^\d{8}T\d{6}-[0-9a-f]{6}$')
METHODES = ('invite', 'personnalisation')


class ReipError(ValueError):
    pass


# ============================================================================================== règles
def valider_regles(lst) -> list[dict]:
    if not isinstance(lst, list) or len(lst) > 200:
        raise ReipError('règles d\'adressage : liste de 200 au plus')
    out = []
    for r in lst:
        nom = (r.get('name') or '').strip()
        if not NOM.fullmatch(nom):
            raise ReipError('règle : nom de 1 à 63 caractères (lettres, chiffres, espace, . _ - ( ))')
        try:
            src = ipaddress.ip_network(str(r.get('source')), strict=True)
            dst = ipaddress.ip_network(str(r.get('target')), strict=True)
        except (TypeError, ValueError):
            raise ReipError(f'règle {nom} : réseaux source et cible en notation CIDR (10.1.20.0/24)') from None
        if src.version != 4 or dst.version != 4:
            raise ReipError(f'règle {nom} : IPv4 seulement')
        if src.prefixlen != dst.prefixlen:
            raise ReipError(f'règle {nom} : réseaux source et cible de même taille (partie hôte conservée)')
        if src == dst:
            raise ReipError(f'règle {nom} : réseau cible identique au réseau source')
        gw = r.get('gateway') or None
        if gw:
            try:
                gw = ipaddress.ip_address(gw)
            except ValueError:
                raise ReipError(f'règle {nom} : passerelle invalide') from None
            if gw not in dst or gw in (dst.network_address, dst.broadcast_address):
                raise ReipError(f'règle {nom} : passerelle hors du réseau cible')
        dns = []
        for x in (r.get('dns') or [])[:4]:
            try:
                dns.append(str(ipaddress.IPv4Address(x)))
            except ValueError:
                raise ReipError(f'règle {nom} : DNS {x} invalide') from None
        reseau = (r.get('network') or '').strip()
        if reseau and not RESEAU.fullmatch(reseau):
            raise ReipError(f'règle {nom} : réseau de reprise invalide')
        out.append({'name': nom, 'source': str(src), 'target': str(dst), 'gateway': str(gw) if gw else None,
                    'dns': dns, 'network': reseau or None})
    for i, a in enumerate(out):
        for b in out[i + 1:]:
            if a['network'] == b['network'] and ipaddress.ip_network(a['source']).overlaps(
                    ipaddress.ip_network(b['source'])):
                raise ReipError(f'règles {a["name"]} et {b["name"]} : réseaux source qui se chevauchent')
    return out


def regles() -> list[dict]:
    return db.get_setting('reip_regles', []) or []


def poser_regles(lst, actor: str) -> list[dict]:
    v = valider_regles(lst)
    db.set_setting('reip_regles', v)
    db.audit(actor, '-', 'reprise.reip.regles', 'kastel', {'regles': len(v)})
    return v


def traduire(adresses: list[dict], lst: list[dict], reseau: str | None = None, fixe: dict | None = None) -> list[dict]:
    """Changements à appliquer : adresses = [{mac, ip, prefix}] relevées dans l'invité ; fixe : adresse imposée par le
    plan (première carte qui a une adresse IPv4). Fonction pure. Une adresse hors de toute règle est laissée."""
    out = []
    premiere = True
    for a in adresses:
        mac = (a.get('mac') or '').lower()
        try:
            ip = ipaddress.IPv4Address(a.get('ip'))
        except ValueError:
            continue
        if ip.is_link_local or ip.is_loopback:
            continue
        prefix = int(a.get('prefix') or 0)
        if fixe and premiere:
            premiere = False
            out.append({'mac': mac, 'old': {'ip': str(ip), 'prefix': prefix},
                        'new': {'ip': fixe['address'], 'prefix': int(fixe['prefix']), 'gateway': fixe.get('gateway'),
                                'dns': list(fixe.get('dns') or [])}, 'rule': 'adresse du plan'})
            continue
        premiere = False
        for r in lst:
            if r.get('network') and reseau and r['network'] != reseau:
                continue
            src, dst = ipaddress.ip_network(r['source']), ipaddress.ip_network(r['target'])
            if ip in src:
                new = ipaddress.IPv4Address(int(dst.network_address) + (int(ip) - int(src.network_address)))
                out.append({'mac': mac, 'old': {'ip': str(ip), 'prefix': prefix or src.prefixlen},
                            'new': {'ip': str(new), 'prefix': dst.prefixlen, 'gateway': r['gateway'],
                                    'dns': list(r['dns'])}, 'rule': r['name']})
                break
    return out


def adresses_vsphere(vm) -> list[dict]:
    """Adresses IPv4 relevées par les VMware Tools (guest.net), par carte (adresse MAC)."""
    out = []
    for n in getattr(vm.guest, 'net', None) or []:
        cfg = getattr(n, 'ipConfig', None)
        for a in (cfg.ipAddress if cfg else None) or []:
            if ':' not in a.ipAddress:
                out.append({'mac': (n.macAddress or '').lower(), 'ip': a.ipAddress, 'prefix': a.prefixLength,
                            'network': n.network})
    return out


def etape() -> str:
    import secrets
    return time.strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(3)


# ============================================================================================== scripts invités
SED_SUR = re.compile(r'^[0-9./]{7,18}$')


def _sed_ip(old: str, new: str) -> str:
    """Une ligne de script sed (fichier lu par sed -f, jamais évalué par le shell) ; valeurs déjà validées par
    ipaddress, contrôlées encore ici : chiffres, points et barre oblique seulement."""
    if not (SED_SUR.fullmatch(old) and SED_SUR.fullmatch(new)):
        raise ReipError('adresse invalide pour le script')
    o = old.replace('.', '\\.').replace('/', '\\/')
    new = new.replace('/', '\\/')
    return 's/\\(^\\|[^0-9.]\\)%s\\([^0-9.]\\|$\\)/\\1%s\\2/g' % (o, new)


def script_linux(changes: list[dict], stamp: str) -> str:
    """Script POSIX : sauvegarde des fichiers de configuration réseau, remplacement des adresses (adresse, passerelle,
    DNS par paires), rechargement par l'outil en place. Sortie : JSON sur la dernière ligne."""
    if not ETAPE.fullmatch(stamp):
        raise ReipError('étape invalide')
    seds = []
    for c in changes:
        if c['old'].get('prefix') and int(c['old']['prefix']) != int(c['new']['prefix']):
            seds.append(_sed_ip(f'{c["old"]["ip"]}/{int(c["old"]["prefix"])}',
                                f'{c["new"]["ip"]}/{int(c["new"]["prefix"])}'))
        seds.append(_sed_ip(c['old']['ip'], c['new']['ip']))
    gws = sorted({c['new']['gateway'] for c in changes if c['new'].get('gateway')})
    dns = []
    for c in changes:
        for d in c['new'].get('dns') or []:
            if d not in dns:
                dns.append(d)
    for v in [*gws, *dns]:
        if not SED_SUR.fullmatch(v):
            raise ReipError('adresse invalide pour le script')
    return LINUX.replace('@STAMP@', stamp).replace('@SED@', '\n'.join(seds)) \
        .replace('@GW@', gws[0] if gws else '').replace('@DNS@', ' '.join(dns))


LINUX = r'''#!/bin/sh
# kastel : changement d'adresse à la reprise (enregistrement : /var/lib/kastel-reip/@STAMP@)
set -u
# R : racine des fichiers (vide dans l'invité ; renseignée seulement par les tests unitaires, sans rechargement)
R=${KASTEL_REIP_RACINE:-}
ST=$R/var/lib/kastel-reip/@STAMP@
mkdir -p "$ST/fichiers" && chmod 700 "$R/var/lib/kastel-reip" "$ST"
NL='
'
IP4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
: > "$ST/liste"
# glob direct (jamais de découpage sur les espaces) ; liens symboliques et noms avec retour à la ligne refusés
for f in "$R"/etc/netplan/*.yaml "$R"/etc/network/interfaces "$R"/etc/network/interfaces.d/* \
         "$R"/etc/sysconfig/network-scripts/ifcfg-* "$R"/etc/NetworkManager/system-connections/* \
         "$R"/etc/systemd/network/*.network "$R"/etc/resolv.conf; do
  case "$f" in *"$NL"*) continue ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  mkdir -p "$ST/fichiers$(dirname -- "$f")" && cp -p -- "$f" "$ST/fichiers$f" && printf '%s\n' "$f" >> "$ST/liste"
done
# script sed dans un fichier (sed -f) : aucune valeur n'est évaluée par le shell
cat > "$ST/script.sed" <<'KASTEL_SED'
@SED@
KASTEL_SED
OLDGW=${KASTEL_REIP_PASSERELLE:-$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')}
printf '%s\n' "$OLDGW" | grep -Eq "$IP4" || OLDGW=""
NEWGW='@GW@'
if [ -n "$NEWGW" ] && [ -n "$OLDGW" ] && [ "$NEWGW" != "$OLDGW" ]; then
  O=$(printf '%s' "$OLDGW" | sed 's/\./\\./g')
  printf 's/\\(^\\|[^0-9.]\\)%s\\([^0-9.]\\|$\\)/\\1%s\\2/g\n' "$O" "$NEWGW" >> "$ST/script.sed"
fi
i=1
for d in @DNS@; do
  od=$(grep -E '^nameserver[[:space:]]+[0-9.]+' "$R/etc/resolv.conf" 2>/dev/null | awk '{print $2}' | grep -v '^127\.' | sed -n "${i}p")
  printf '%s\n' "$od" | grep -Eq "$IP4" || od=""
  if [ -n "$od" ] && [ "$od" != "$d" ]; then
    O=$(printf '%s' "$od" | sed 's/\./\\./g')
    printf 's/\\(^\\|[^0-9.]\\)%s\\([^0-9.]\\|$\\)/\\1%s\\2/g\n' "$O" "$d" >> "$ST/script.sed"
  fi
  i=$((i + 1))
done
N=0
while IFS= read -r f; do
  avant=$(cksum < "$f")
  sed -i -f "$ST/script.sed" -- "$f"
  if [ "$(cksum < "$f")" != "$avant" ]; then N=$((N + 1)); printf '%s\n' "$f" >> "$ST/modifies"; fi
done < "$ST/liste"
OUTIL=aucun
if [ "$N" -gt 0 ] && [ -z "$R" ]; then
  if command -v netplan >/dev/null 2>&1 && ls /etc/netplan/*.yaml >/dev/null 2>&1; then OUTIL=netplan; netplan apply
  elif command -v nmcli >/dev/null 2>&1 && systemctl is-active -q NetworkManager 2>/dev/null; then
    OUTIL=networkmanager; nmcli connection reload
    for c in $(nmcli -t -f UUID,DEVICE connection show --active | awk -F: '$2!="" && $2!="lo"{print $1}'); do nmcli connection up uuid "$c" >/dev/null; done
  elif systemctl is-active -q systemd-networkd 2>/dev/null; then OUTIL=systemd-networkd; networkctl reload
  elif [ -f /etc/network/interfaces ]; then OUTIL=ifupdown; systemctl restart networking 2>/dev/null || { ifdown -a; ifup -a; }
  fi
fi
echo "{\"stamp\":\"@STAMP@\",\"files_changed\":$N,\"tool\":\"$OUTIL\",\"old_gateway\":\"$OLDGW\"}"
'''

LINUX_RETOUR = r'''#!/bin/sh
# kastel : retour à la configuration réseau enregistrée (/var/lib/kastel-reip/@STAMP@)
set -u
R=${KASTEL_REIP_RACINE:-}
ST=$R/var/lib/kastel-reip/@STAMP@
[ -f "$ST/liste" ] || { echo '{"error":"enregistrement absent"}'; exit 3; }
N=0
while IFS= read -r f; do
  case "$f" in /*) ;; *) continue ;; esac
  [ -f "$ST/fichiers$f" ] && [ ! -L "$ST/fichiers$f" ] || continue
  [ -L "$f" ] && continue
  cmp -s -- "$ST/fichiers$f" "$f" && continue
  cp -p -- "$ST/fichiers$f" "$f" && N=$((N + 1))
done < "$ST/liste"
OUTIL=aucun
if [ "$N" -gt 0 ] && [ -z "$R" ]; then
  if command -v netplan >/dev/null 2>&1 && ls /etc/netplan/*.yaml >/dev/null 2>&1; then OUTIL=netplan; netplan apply
  elif command -v nmcli >/dev/null 2>&1 && systemctl is-active -q NetworkManager 2>/dev/null; then
    OUTIL=networkmanager; nmcli connection reload
    for c in $(nmcli -t -f UUID,DEVICE connection show --active | awk -F: '$2!="" && $2!="lo"{print $1}'); do nmcli connection up uuid "$c" >/dev/null; done
  elif systemctl is-active -q systemd-networkd 2>/dev/null; then OUTIL=systemd-networkd; networkctl reload
  elif [ -f /etc/network/interfaces ]; then OUTIL=ifupdown; systemctl restart networking 2>/dev/null || { ifdown -a; ifup -a; }
  fi
fi
echo "{\"stamp\":\"@STAMP@\",\"files_restored\":$N,\"tool\":\"$OUTIL\"}"
'''


def script_linux_retour(stamp: str) -> str:
    if not ETAPE.fullmatch(stamp):
        raise ReipError('étape invalide')
    return LINUX_RETOUR.replace('@STAMP@', stamp)


WINDOWS = r'''$ErrorActionPreference = 'Stop'
# kastel : changement d'adresse à la reprise (enregistrement : C:\ProgramData\kastel\reip\@STAMP@.json)
$base = 'C:\ProgramData\kastel\reip'
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\kastel', $base | Out-Null
# droits explicites : SYSTEM et Administrateurs seulement, héritage coupé, propriétaire Administrateurs (un
# utilisateur local ne peut ni créer le dossier avant kastel ni remplacer un enregistrement)
& icacls.exe $base /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
& icacls.exe $base /setowner '*S-1-5-32-544' /T /Q | Out-Null
$changes = ConvertFrom-Json @'
@JSON@
'@
$save = @()
foreach ($c in @($changes)) {
  $mac = ($c.mac -replace ':', '-').ToUpper()
  $a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress -eq $mac }
  if (-not $a) { continue }
  $ipif = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4
  $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | ForEach-Object { @{ ip = $_.IPAddress; prefix = $_.PrefixLength } })
  $gw = (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
  $dns = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
  $save += @{ mac = $c.mac; dhcp = ($ipif.Dhcp -eq 'Enabled'); ipv4 = $ips; gateway = $gw; dns = $dns }
}
ConvertTo-Json -InputObject @($save) -Depth 5 | Set-Content -Encoding UTF8 "$base\@STAMP@.json"
$res = @()
foreach ($c in @($changes)) {
  $mac = ($c.mac -replace ':', '-').ToUpper()
  $a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress -eq $mac }
  if (-not $a) { $res += @{ mac = $c.mac; done = $false; reason = 'carte absente' }; continue }
  $old = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $c.old.ip -and $_.PrefixOrigin -eq 'Manual' }
  if (-not $old) { $res += @{ mac = $c.mac; done = $false; reason = 'adresse non fixe (DHCP) ou absente' }; continue }
  Remove-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $c.old.ip -Confirm:$false
  if ($c.new.gateway) {
    Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $c.new.ip -PrefixLength $c.new.prefix -DefaultGateway $c.new.gateway | Out-Null
  } else {
    New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $c.new.ip -PrefixLength $c.new.prefix | Out-Null
  }
  if (@($c.new.dns).Count) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($c.new.dns) }
  $res += @{ mac = $c.mac; done = $true; ip = $c.new.ip }
}
ConvertTo-Json -Compress -Depth 5 @{ stamp = '@STAMP@'; adapters = @($res) }
'''

WINDOWS_RETOUR = r'''$ErrorActionPreference = 'Stop'
# kastel : retour à la configuration réseau enregistrée (C:\ProgramData\kastel\reip\@STAMP@.json)
$f = 'C:\ProgramData\kastel\reip\@STAMP@.json'
if (-not (Test-Path -LiteralPath $f)) { ConvertTo-Json -Compress @{ error = 'enregistrement absent' }; exit 3 }
# enregistrement accepté seulement s'il appartient à SYSTEM ou aux Administrateurs et si aucun autre compte ne peut
# l'écrire ; valeurs relues validées (adresses IPv4, MAC, préfixe) avant d'être appliquées
$sur = @('S-1-5-18', 'S-1-5-32-544')
foreach ($o in @((Get-Item -LiteralPath $f), (Get-Item -LiteralPath (Split-Path $f)))) {
  $acl = Get-Acl -LiteralPath $o.FullName
  $own = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
  if ($sur -notcontains $own) { ConvertTo-Json -Compress @{ error = "propriétaire inattendu $own" }; exit 4 }
  foreach ($r in $acl.Access) {
    $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($r.AccessControlType -eq 'Allow' -and $sur -notcontains $sid -and ($r.FileSystemRights -band 0x116)) {
      ConvertTo-Json -Compress @{ error = "écriture permise à $sid" }; exit 4
    }
  }
}
function Test-Ip4($v) { $v -is [string] -and $v -match '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$' }
$res = @()
foreach ($c in @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json)) {
  if (-not ($c.mac -match '^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$')) { ConvertTo-Json -Compress @{ error = 'MAC invalide' }; exit 4 }
  if ($c.gateway -and -not (Test-Ip4 $c.gateway)) { ConvertTo-Json -Compress @{ error = 'passerelle invalide' }; exit 4 }
  foreach ($d in @($c.dns)) { if (-not (Test-Ip4 $d)) { ConvertTo-Json -Compress @{ error = 'DNS invalide' }; exit 4 } }
  foreach ($ip in @($c.ipv4)) { if (-not (Test-Ip4 $ip.ip) -or [int]$ip.prefix -lt 1 -or [int]$ip.prefix -gt 32) { ConvertTo-Json -Compress @{ error = 'adresse invalide' }; exit 4 } }
  $mac = ($c.mac -replace ':', '-').ToUpper()
  $a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress -eq $mac }
  if (-not $a) { $res += @{ mac = $c.mac; done = $false }; continue }
  Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | Remove-NetIPAddress -Confirm:$false
  Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
  if ($c.dhcp) { Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Enabled; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses }
  else {
    $first = $true
    foreach ($ip in @($c.ipv4)) {
      if ($first -and $c.gateway) { New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip.ip -PrefixLength $ip.prefix -DefaultGateway $c.gateway | Out-Null }
      else { New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip.ip -PrefixLength $ip.prefix | Out-Null }
      $first = $false
    }
    if (@($c.dns).Count) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($c.dns) }
  }
  $res += @{ mac = $c.mac; done = $true }
}
ConvertTo-Json -Compress -Depth 5 @{ stamp = '@STAMP@'; adapters = @($res) }
'''


def _json_ps(changes: list[dict]) -> str:
    """JSON des changements pour une chaîne ici-document PowerShell (@' … '@) : valeurs déjà validées (adresses IP,
    MAC) ; une fin de chaîne « '@ » en début de ligne est impossible dans un JSON sur une ligne."""
    for c in changes:
        if not MAC.fullmatch(c['mac']):
            raise ReipError(f'adresse MAC invalide : {c["mac"]}')
        for v in (c['old']['ip'], c['new']['ip'], c['new'].get('gateway'), *(c['new'].get('dns') or [])):
            if v is not None:
                ipaddress.IPv4Address(v)
    return json.dumps([{k: c[k] for k in ('mac', 'old', 'new')} for c in changes], separators=(',', ':'))


def script_windows(changes: list[dict], stamp: str) -> str:
    if not ETAPE.fullmatch(stamp):
        raise ReipError('étape invalide')
    return WINDOWS.replace('@STAMP@', stamp).replace('@JSON@', _json_ps(changes))


def script_windows_retour(stamp: str) -> str:
    if not ETAPE.fullmatch(stamp):
        raise ReipError('étape invalide')
    return WINDOWS_RETOUR.replace('@STAMP@', stamp)


def _valider_changements(changes: list[dict]):
    for c in changes:
        if not MAC.fullmatch(c.get('mac') or ''):
            raise ReipError('adresse MAC invalide')
        for v in (c['old']['ip'], c['new']['ip'], c['new'].get('gateway'), *(c['new'].get('dns') or [])):
            if v is not None:
                try:
                    ipaddress.IPv4Address(v)
                except ValueError:
                    raise ReipError(f'adresse invalide : {v}') from None
        if not 1 <= int(c['new']['prefix']) <= 32:
            raise ReipError('préfixe invalide')


# ============================================================================================== exécution
def _derniere_ligne_json(sortie: str) -> dict:
    for l in reversed((sortie or '').strip().splitlines()):
        l = l.strip()
        if l.startswith('{'):
            try:
                return json.loads(l)
            except ValueError:
                break
    return {}


def appliquer_invite(c, vm, auth, windows: bool, changes: list[dict], log, timeout: int = 300) -> dict:
    """Applique les changements par les VMware Tools ; renvoie {stamp, ok, détail}. Le stamp permet le retour."""
    from . import coherence
    _valider_changements(changes)
    if not changes:
        return {'stamp': None, 'ok': True, 'changes': [], 'detail': 'aucune adresse concernée par les règles'}
    stamp = etape()
    body = script_windows(changes, stamp) if windows else script_linux(changes, stamp)
    r = coherence.run_guest_script(c, vm, auth, windows, body, timeout, 'changement d\'adresse')
    res = _derniere_ligne_json(r['output'])
    ok = r['rc'] == 0 and bool(res)
    for ch in changes:
        log(f'{ch["old"]["ip"]} → {ch["new"]["ip"]}/{ch["new"]["prefix"]} ({ch["rule"]})')
    if not ok:
        log(f'changement d\'adresse en échec (code {r["rc"]}) : {r["output"][-300:]}')
    elif not windows and not res.get('files_changed'):
        log('aucun fichier de configuration statique modifié (carte en DHCP ?) : adresse inchangée')
    return {'stamp': stamp, 'ok': ok, 'changes': changes, 'detail': res, 'rc': r['rc'],
            'method': 'invite', 'windows': windows, 'at': int(time.time())}


def annuler_invite(c, vm, auth, windows: bool, stamp: str, log, timeout: int = 300) -> dict:
    """Retour à la configuration enregistrée par appliquer_invite (même VM, ou la source après réplication inverse :
    l'enregistrement a été recopié avec le disque)."""
    from . import coherence
    body = script_windows_retour(stamp) if windows else script_linux_retour(stamp)
    r = coherence.run_guest_script(c, vm, auth, windows, body, timeout, 'retour de l\'adresse')
    res = _derniere_ligne_json(r['output'])
    ok = r['rc'] == 0 and 'error' not in res
    log('adresse d\'origine rétablie' if ok else f'retour de l\'adresse en échec : {r["output"][-300:]}')
    return {'stamp': stamp, 'ok': ok, 'detail': res}


def specification_linux(changes: list[dict], nom_hote: str, domaine: str = 'local'):
    """Spécification de personnalisation vSphere (Linux) : nom d'hôte conservé, adresse fixe de chaque carte
    désignée par MAC, DNS. Pour CustomizeVM_Task sur la VM éteinte (avant son premier démarrage)."""
    from pyVmomi import vim
    _valider_changements(changes)
    if not re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9-]{0,62}$', nom_hote or ''):
        raise ReipError('nom d\'hôte invalide pour la personnalisation')
    maps, dns = [], []
    for ch in changes:
        n = ch['new']
        masque = str(ipaddress.IPv4Network(f'0.0.0.0/{int(n["prefix"])}').netmask)
        ip = vim.vm.customization.IPSettings(ip=vim.vm.customization.FixedIp(ipAddress=n['ip']), subnetMask=masque,
                                             gateway=[n['gateway']] if n.get('gateway') else [])
        maps.append(vim.vm.customization.AdapterMapping(macAddress=ch['mac'], adapter=ip))
        for d in n.get('dns') or []:
            if d not in dns:
                dns.append(d)
    ident = vim.vm.customization.LinuxPrep(hostName=vim.vm.customization.FixedName(name=nom_hote), domain=domaine,
                                           hwClockUTC=True)
    return vim.vm.customization.Specification(identity=ident, nicSettingMap=maps,
                                              globalIPSettings=vim.vm.customization.GlobalIPSettings(
                                                  dnsServerList=dns))


def methode_valide(methode: str, windows: bool) -> str:
    if methode not in METHODES:
        raise ReipError('méthode : invite ou personnalisation')
    if methode == 'personnalisation' and windows:
        raise ReipError('personnalisation refusée pour Windows (Sysprep change l\'identité de la machine) : '
                        'opérations invitées')
    return methode


# ============================================================================================== journal et reprise
SCHEMA = """
CREATE TABLE IF NOT EXISTS reip_journal(
  id TEXT PRIMARY KEY, vm_uuid TEXT NOT NULL, vm_name TEXT NOT NULL, vcenter_id TEXT, moid TEXT NOT NULL,
  origin TEXT NOT NULL, method TEXT NOT NULL, windows INTEGER NOT NULL, stamp TEXT, changes TEXT NOT NULL,
  state TEXT NOT NULL, at INTEGER NOT NULL, undone_at INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS reip_vm ON reip_journal(vm_uuid, at);
"""
_init = {'fait': None}


def init() -> None:
    from . import config
    if _init['fait'] != config.DB:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


def journal(vm_uuid: str | None = None, n: int = 50) -> list[dict]:
    init()
    if vm_uuid:
        rows = db.q('SELECT * FROM reip_journal WHERE vm_uuid=? ORDER BY at DESC LIMIT ?', (vm_uuid, n))
    else:
        rows = db.q('SELECT * FROM reip_journal ORDER BY at DESC LIMIT ?', (n,))
    for r in rows:
        r['changes'] = json.loads(r['changes'])
        r['detail'] = json.loads(r['detail'] or '{}')
    return rows


def _attendre_tools(vm, delai: int, cancel=None) -> bool:
    t0 = time.time()
    while time.time() - t0 < delai:
        if getattr(vm.guest, 'toolsRunningStatus', None) == 'guestToolsRunning' and adresses_vsphere(vm):
            return True
        if cancel is not None and cancel.wait(5):
            return False
        if cancel is None:
            time.sleep(5)
    return False


def adresses_absentes(changes: list[dict], vues: list[dict]) -> list[str]:
    """Nouvelles adresses que les VMware Tools ne montrent pas encore sur leur carte : la sortie du script vient de
    l'invité (qui peut mentir) ; seul ce relevé par vCenter confirme le changement."""
    par_mac = {(v['mac'], v['ip']) for v in vues}
    return [c['new']['ip'] for c in changes if (c['mac'].lower(), c['new']['ip']) not in par_mac]


def _confirmer(vm, changes: list[dict], delai: int, cancel=None) -> list[str]:
    t0 = time.time()
    while True:
        manque = adresses_absentes(changes, adresses_vsphere(vm))
        if not manque or time.time() - t0 >= delai:
            return manque
        if cancel is not None and cancel.wait(5):
            return manque
        if cancel is None:
            time.sleep(5)


def apres_reprise(ctx, vm_uuid: str, moid: str, origin: str, fixe: dict | None = None,
                  reseau: str | None = None, attente_s: int = 600, vcenter_id: str | None = None) -> dict:
    """Changement d'adresse d'une VM reprise (restaurée par un plan, ou réplique basculée) : VMware Tools attendus,
    adresses relevées, règles appliquées par opérations invitées avec le compte invité du SLA de la VM d'origine.
    Journalisé (reip_journal) pour le retour arrière. Ne lève pas : le résultat dit ce qui a été fait. vcenter_id :
    vCenter de la VM reprise moid (réplique PCA dans un second vCenter), par défaut celui de la VM d'origine."""
    from . import coherence, vsphere
    init()
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,)) or {}
    lst = regles()
    if not lst and not fixe:
        return {'state': 'sans objet', 'detail': 'aucune règle d\'adressage ni adresse fixée'}
    vc_id = vcenter_id or row.get('vcenter_id')
    c = vsphere.open_vc(vc_id)
    jid = db.new_id()
    try:
        vm = c.by_moid(vsphere.vim.VirtualMachine, moid)
        windows = coherence.is_windows(vm)
        sla = db.one('SELECT * FROM sla WHERE id=?', (row.get('sla_id'),)) if row.get('sla_id') else None
        # identifiant invité de la VM d'origine (usage reip), sinon compte partagé de son SLA
        auth = coherence.guest_auth(c, vm, sla, windows, 'reip', vm_uuid)
        etat, detail, changes, stamp = 'échec', {}, [], None
        if not auth:
            from . import comptes_invites
            detail = {'error': comptes_invites.absence(vm_uuid, windows, 'reip') + ' : adresse non changée'}
        elif not _attendre_tools(vm, attente_s, getattr(ctx, 'cancel', None)):
            detail = {'error': 'VMware Tools absents ou sans adresse après le démarrage : adresse non changée'}
        else:
            changes = traduire(adresses_vsphere(vm), lst, reseau, fixe)
            r = appliquer_invite(c, vm, auth, windows, changes, ctx.log)
            stamp, detail = r['stamp'], r.get('detail') or {}
            etat = 'appliqué' if r['ok'] and changes else ('sans objet' if r['ok'] else 'échec')
            if etat == 'appliqué':
                manque = _confirmer(vm, changes, min(attente_s, 120), getattr(ctx, 'cancel', None))
                detail = {**detail, 'confirmed': not manque, 'not_seen': manque}
                if manque:
                    ctx.log('changement d\'adresse : ' + ', '.join(manque) + ' non vue(s) par les VMware Tools')
                    db.alert('warning', 'reprise', row.get('name') or moid, 'changement d\'adresse non confirmé par '
                             f'vCenter ({", ".join(manque)}) ; vérifier la VM')
        db.x('INSERT INTO reip_journal(id, vm_uuid, vm_name, vcenter_id, moid, origin, method, windows, stamp, changes, '
             'state, at, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (jid, vm_uuid, row.get('name') or vm.name, vc_id, moid, origin, 'invite', int(windows),
              stamp, json.dumps(changes), etat, int(time.time()), json.dumps(detail, default=str)))
        if etat == 'échec':
            ctx.log(f'changement d\'adresse : {detail.get("error") or "échec"}')
            db.alert('warning', 'reprise', row.get('name') or moid, f'changement d\'adresse en échec ({origin})')
        return {'id': jid, 'state': etat, 'changes': changes, 'detail': detail}
    except Exception as ex:  # noqa: BLE001 - la reprise est faite ; l'adresse reste à corriger (alerte)
        db.alert('warning', 'reprise', row.get('name') or moid, f'changement d\'adresse impossible : {ex}')
        return {'id': None, 'state': 'échec', 'detail': {'error': str(ex)}}
    finally:
        c.close()


def annuler(jid: str, actor: str, moid: str | None = None, attente_s: int = 0, vcenter_id: str | None = None) -> dict:
    """Retour à l'adresse d'origine d'un changement journalisé (même VM, ou moid d'une autre VM qui porte le même
    disque : VM source après réplication inverse ; vcenter_id : vCenter de cette autre VM s'il diffère)."""
    from . import coherence, vsphere
    init()
    j = db.one('SELECT * FROM reip_journal WHERE id=?', (jid,))
    if not j:
        raise ReipError('changement d\'adresse inconnu')
    if j['state'] != 'appliqué' or not j['stamp']:
        raise ReipError('rien à annuler : changement non appliqué ou déjà annulé')
    row = db.one('SELECT * FROM vm WHERE uuid=?', (j['vm_uuid'],)) or {}
    sla = db.one('SELECT * FROM sla WHERE id=?', (row.get('sla_id'),)) if row.get('sla_id') else None
    c = vsphere.open_vc(vcenter_id if moid and vcenter_id else j['vcenter_id'])
    try:
        vm = c.by_moid(vsphere.vim.VirtualMachine, moid or j['moid'])
        if attente_s and not _attendre_tools(vm, attente_s):
            raise ReipError('VMware Tools absents après le démarrage : adresse d\'origine non rétablie')
        auth = coherence.guest_auth(c, vm, sla, bool(j['windows']), 'reip', j['vm_uuid'])
        if not auth:
            from . import comptes_invites
            raise ReipError(comptes_invites.absence(j['vm_uuid'], bool(j['windows']), 'reip'))
        logs: list[str] = []
        r = annuler_invite(c, vm, auth, bool(j['windows']), j['stamp'], logs.append)
    finally:
        c.close()
    if r['ok']:
        db.x("UPDATE reip_journal SET state='annulé', undone_at=? WHERE id=?", (int(time.time()), jid))
    db.audit(actor, '-', 'reprise.reip.annuler', j['vm_name'], {'ok': r['ok'], 'stamp': j['stamp']})
    return {'ok': r['ok'], 'log': logs, 'detail': r['detail']}


@jobs.register('reip-retour')
def run_retour(ctx) -> dict:
    r = annuler(ctx.params['journal_id'], ctx.session['actor'], ctx.params.get('moid'))
    for l in r['log']:
        ctx.log(l)
    if not r['ok']:
        raise ReipError('retour de l\'adresse en échec')
    return r


def lancer_retour(jid: str, actor: str) -> str:
    """Retour de l'adresse en session (les opérations invitées peuvent durer plusieurs minutes)."""
    init()
    j = db.one('SELECT * FROM reip_journal WHERE id=?', (jid,))
    if not j:
        raise ReipError('changement d\'adresse inconnu')
    if j['state'] != 'appliqué':
        raise ReipError('rien à annuler : changement non appliqué ou déjà annulé')
    return jobs.submit('reip-retour', f'reip:{j["vm_uuid"]}', j['vm_name'], actor, {'journal_id': jid})

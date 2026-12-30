"""Restauration de fichiers depuis un point monté (mounts.py), sans restaurer la VM.

- Téléchargement : archive zip (modes et dates conservés) ou tar.gz (propriétaires numériques, modes, dates,
  attributs étendus dont les ACL POSIX et NTFS) ; lien à durée limitée. Le dernier élément de l'archive est la liste
  de son contenu (LISTE) : absente, l'archive est incomplète.
- Vers la VM d'origine ou une autre VM, par VMware Tools (opérations invitées : envoi de fichier puis exécution),
  sans flux réseau vers la VM : Linux, archive tar extraite par un script sh (propriétaires, modes, ACL et
  attributs étendus conservés) ; Windows, archive zip extraite par PowerShell, ACL NTFS remises à l'identique
  (descripteur de sécurité binaire, attribut system.ntfs_acl de ntfs-3g lu dans le bac à sable, appliqué par
  SetSecurityDescriptorBinaryForm), dates conservées.
- Modes : « garder » (le fichier restauré reçoit un suffixe daté à côté de l'actuel), « écraser », « ignorer si
  identique » (même taille et même contenu).

Les identifiants de l'invité ne sont jamais écrits en base : ils restent en mémoire le temps de la session."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import logging
import queue
import re
import secrets
import stat
import struct
import tarfile
import threading
import time
import weakref
import zipfile

from fastapi.responses import StreamingResponse
from pyVmomi import vim

from . import bacasable, db, jobs, mounts, vsphere

log = logging.getLogger('kastel.fichiers')
_creds: dict[str, tuple[str, str]] = {}
_links: dict[str, dict] = {}
LINK_TTL = 15 * 60
MODES = ('garder', 'ecraser', 'ignorer')


# ---------------------------------------------------------------------------------------------- correspondances
def guest_roots(s: dict) -> dict[str, str]:
    """Volume → chemin dans l'invité : Linux par /etc/fstab du volume racine (UUID, LABEL, /dev/mapper), Windows :
    le volume qui porte Windows\\System32 est C:\\ ."""
    out: dict[str, str] = {}
    vols = [v for v in s['volumes'] if v['lisible']]
    par_nom = {}
    for v in vols:
        if v['uuid']:
            par_nom[v['uuid'].lower()] = v['id']
        if v['label']:
            par_nom['LABEL=' + v['label']] = v['id']
        if v['name'].startswith('LVM '):
            vg, lv = v['name'][4:].split('/', 1)
            par_nom[f'/dev/mapper/{vg.replace("-", "--")}-{lv.replace("-", "--")}'] = v['id']
            par_nom[f'/dev/{vg}/{lv}'] = v['id']
    for v in vols:
        if v.get('windows'):
            out[v['id']] = 'C:\\'
        if v.get('fstab') is None:
            continue
        out[v['id']] = '/'
        for l in v['fstab'].splitlines():
            f = l.split()
            if len(f) < 2 or f[0].startswith('#') or not f[1].startswith('/'):
                continue
            key = f[0][5:].strip('"').lower() if f[0].startswith('UUID=') else f[0].replace('"', '')
            if key in par_nom:
                out.setdefault(par_nom[key], f[1])
                if par_nom[key] != v['id'] or f[1] == '/':
                    out[par_nom[key]] = f[1]
    return out


def list_dir(mid: str, vol: str, rel: str) -> dict:
    s = mounts.get(mid)
    v = mounts.volume(s, vol)
    with _bac_a_sable():
        lu = bacasable.lister(s['disques'], v['n'], mounts.relatif(rel))
    if lu is None:
        raise mounts.MountError('dossier introuvable')
    entries = [{'name': n, 'dir': stat.S_ISDIR(mode), 'link': stat.S_ISLNK(mode), 'size': size, 'mtime': mtime,
                'mode': stat.filemode(mode), 'uid': uid, 'gid': gid} for n, mode, size, mtime, uid, gid in lu]
    entries.sort(key=lambda e: (not e['dir'], e['name'].lower()))
    return {'volume': vol, 'path': '/' + rel.strip('/'), 'entries': entries,
            'guest_root': guest_roots(s).get(v['id'])}


def preview(mid: str, vol: str, rel: str, limit: int = 256 * 1024) -> dict:
    s = mounts.get(mid)
    v = mounts.volume(s, vol)
    with _bac_a_sable():
        lu = bacasable.apercu(s['disques'], v['n'], mounts.relatif(rel), limit)
    if lu is None:
        raise mounts.MountError('fichier introuvable')
    size, data = lu
    text = None
    if b'\x00' not in data[:8192]:
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            text = data.decode('latin-1')
    return {'size': size, 'text': text, 'truncated': size > limit}


# ---------------------------------------------------------------------------------------------- archives
LISTE = '.kastel-liste.json'       # dernier élément d'une archive téléchargée : absente, l'archive est incomplète


class Liste:
    """Contenu d'une archive, écrit en dernier : taille et SHA-256 de chaque fichier, éléments que le volume n'a pas permis de lire."""

    def __init__(self):
        self.fichiers, self.bilan = [], bacasable.Bilan()

    def texte(self) -> bytes:
        return json.dumps({'complete': self.bilan.total == 0, 'files': self.fichiers, 'unreadable_count': self.bilan.total,
                           'unreadable': [{'path': c, 'reason': r} for c, r in self.bilan.exemples]}, indent=1).encode()

    def joindre(self, t: tarfile.TarFile) -> None:
        ti, b = tarfile.TarInfo(LISTE), self.texte()
        ti.size, ti.mtime = len(b), int(time.time())
        t.addfile(ti, io.BytesIO(b))

    def info(self) -> dict:
        return {'files': len(self.fichiers), 'illisibles': self.bilan.total}


class _Compte:
    """Contenu d'un fichier, compté et haché pendant sa lecture."""

    def __init__(self, f):
        self.f, self.n, self.h = f, 0, hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        b = self.f.read(n)
        self.n += len(b)
        self.h.update(b)
        return b


def _elements(s: dict, vol: str, paths: list[str], liens: bool, liste: Liste):
    """(TarInfo, mode complet, attributs étendus, contenu ou None) ; chaque fichier est ajouté à la liste une fois lu en entier."""
    v = mounts.volume(s, vol)
    with _bac_a_sable():
        for ti, mode, x, c in bacasable.archiver(s['disques'], v['n'], [mounts.relatif(p) for p in paths], liens, liste.bilan):
            c = _Compte(c) if c else None
            taille = ti.size
            yield ti, mode, x, c
            if c:
                if c.n != taille:
                    raise mounts.MountError('fichier lu en partie')
                liste.fichiers.append({'path': ti.name, 'size': c.n, 'sha256': c.h.hexdigest()})


@contextlib.contextmanager
def _bac_a_sable():
    try:
        yield
    except bacasable.BacASableError as e:
        raise mounts.MountError(str(e)) from None


def build_zip(s: dict, vol: str, paths: list[str], out, joindre: bool = False) -> dict:
    """`joindre` : la liste du contenu en dernier élément (téléchargement ; une archive envoyée dans une VM y est extraite telle quelle)."""
    acls, liste = {}, Liste()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        for ti, mode, x, c in _elements(s, vol, paths, False, liste):
            nom = ti.name = bacasable.lisible(ti.name)
            date = min(max(ti.mtime, 315619200), 4354732800)                 # zip : de 1980 à 2107
            zi = zipfile.ZipInfo(nom + ('/' if ti.isdir() else ''), time.localtime(date)[:6])
            zi.external_attr = (mode & 0xFFFF) << 16
            zi.create_system = 3
            if a := x.get('system.ntfs_acl'):
                acls[nom] = base64.b64encode(a).decode()
            if ti.isdir():
                z.writestr(zi, b'')
            elif c:
                zi.compress_type = zipfile.ZIP_DEFLATED
                with z.open(zi, 'w', force_zip64=True) as w:
                    while b := c.read(1 << 20):
                        w.write(b)
            elif ti.issym():
                z.writestr(zi, ti.linkname.encode('utf-8', 'surrogateescape'))
        if acls:
            z.writestr('.kastel-acl.json', json.dumps(acls))
        if joindre:
            z.writestr(LISTE, liste.texte())
    return liste.info() | {'acls': len(acls)}


_ACL_TAGS = {0x01: 'user', 0x02: 'user', 0x04: 'group', 0x08: 'group', 0x10: 'mask', 0x20: 'other'}


def posix_acl_text(raw: bytes) -> str:
    """xattr system.posix_acl_* (format binaire du noyau, version 2) → texte court d'ACL à identifiants numériques,
    forme lue par GNU tar --acls (en-têtes PAX SCHILY.acl.access / SCHILY.acl.default)."""
    if len(raw) < 4 or struct.unpack_from('<I', raw, 0)[0] != 2:
        raise ValueError('ACL POSIX : version inconnue')
    out = []
    for o in range(4, len(raw) - 7, 8):
        tag, perm, ident = struct.unpack_from('<HHI', raw, o)
        name = _ACL_TAGS.get(tag)
        if not name:
            raise ValueError(f'ACL POSIX : étiquette {tag:#x} inconnue')
        q = str(ident) if tag in (0x02, 0x08) else ''
        rwx = ('r' if perm & 4 else '-') + ('w' if perm & 2 else '-') + ('x' if perm & 1 else '-')
        out.append(f'{name}:{q}:{rwx}')
    return ','.join(out)


def _pax(x: dict[str, bytes]) -> dict[str, str]:
    """Attributs étendus en en-têtes PAX lus par GNU tar. Une valeur est faite d'octets : « surrogateescape » les rend à l'identique
    (tarfile les écrit en UTF-8)."""
    out = {}
    for k, v in x.items():
        if k in ('system.posix_acl_access', 'system.posix_acl_default'):
            out['SCHILY.acl.' + k[17:]] = posix_acl_text(v)
        else:
            out['SCHILY.xattr.' + k] = v.decode('utf-8', 'surrogateescape')
    return out


def build_tar(s: dict, vol: str, paths: list[str], out, joindre: bool = False) -> dict:
    liste = Liste()
    with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT) as t:
        for ti, _, x, c in _elements(s, vol, paths, True, liste):
            try:
                ti.pax_headers = _pax(x)
            except ValueError as e:
                raise mounts.MountError(f'{bacasable.lisible(ti.name)} : {e}') from None
            t.addfile(ti, c)
        if joindre:
            liste.joindre(t)
    return liste.info()


def create_link(mid: str, vol: str, paths: list[str], fmt: str, actor: str) -> str:
    if fmt not in ('zip', 'tar'):
        raise ValueError('format zip ou tar')
    s = mounts.get(mid)
    for p in paths:
        mounts.relatif(p)
    mounts.volume(s, vol)
    tok = secrets.token_urlsafe(24)
    now = time.time()
    for k, v in list(_links.items()):
        if v['exp'] < now:
            _links.pop(k, None)
    _links[tok] = {'mid': mid, 'vol': vol, 'paths': paths, 'fmt': fmt, 'exp': now + LINK_TTL, 'actor': actor}
    db.audit(actor, '-', 'fichiers.telecharger', s['vm_name'],
             {'point': s['point_id'], 'volume': vol, 'chemins': paths[:50], 'format': fmt})
    return tok


def link(tok: str) -> dict:
    v = _links.get(tok)
    if not v or v['exp'] < time.time():
        raise mounts.MountError('lien expiré')
    return v


class _Parti(OSError):
    """Le client a abandonné le téléchargement."""


class _Tuyau:
    """Sortie d'une archive, lue au fur et à mesure par le client ; le fil qui l'écrit s'arrête dès que plus personne ne la lit."""

    def __init__(self):
        self.q: queue.Queue = queue.Queue(maxsize=16)
        self.parti = threading.Event()

    def _mettre(self, x) -> None:
        while not self.parti.is_set():
            with contextlib.suppress(queue.Full):
                self.q.put(x, timeout=0.5)
                return
        raise _Parti()

    def lire(self):
        """Octets suivants, ou (erreur ou None,) à la fin."""
        while not self.parti.is_set():
            with contextlib.suppress(queue.Empty):
                return self.q.get(timeout=0.5)
        return (None,)

    def write(self, b) -> int:
        self._mettre(bytes(b))
        return len(b)

    def flush(self) -> None:
        pass

    def tell(self):
        raise OSError


class Archive(StreamingResponse):
    """Archive d'un lien, envoyée au fur et à mesure. Fin de la réponse, départ du client compris : l'écriture s'arrête et `fini` est
    appelé (Starlette ne ferme pas le générateur d'une réponse abandonnée)."""

    def __init__(self, s: dict, l: dict, fini=lambda: None, avance=lambda: None, **k):
        self.tuyau, self.fini = _Tuyau(), fini
        super().__init__(flux(s, l, self.tuyau, avance), **k)
        weakref.finalize(self, fini)                         # réponse jamais commencée

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.tuyau.parti.set()
            self.fini()


def flux(s: dict, l: dict, t: _Tuyau, avance=lambda: None):
    """Octets de l'archive d'un lien de téléchargement. Une erreur en route coupe la connexion sans fin normale (le navigateur annonce un
    échec, jamais un téléchargement terminé), et laisse une alerte et une entrée au journal d'audit."""

    def produire():
        fin = RuntimeError('fin non atteinte')
        try:
            info = (build_zip if l['fmt'] == 'zip' else build_tar)(s, l['vol'], l['paths'], t, joindre=True)
            if info['illisibles']:
                _signaler(s, l, f'archive sans {info["illisibles"]} élément(s) illisible(s), nommés dans {LISTE}')
            fin = None
        except _Parti:
            return
        except Exception as e:  # noqa: BLE001 - rendue au client et signalée, quelle qu'elle soit
            log.warning('téléchargement interrompu', exc_info=True)
            fin = e
            _signaler(s, l, f'archive incomplète, téléchargement interrompu : {e}')
        finally:                                             # alerte impossible à écrire comprise : le client a toujours une fin
            with contextlib.suppress(_Parti):
                t._mettre((fin,))
    threading.Thread(target=produire, daemon=True, name='kastel-archive').start()
    try:
        while isinstance(b := t.lire(), bytes):
            avance()
            yield b
        if b[0]:
            raise RuntimeError(f'archive incomplète : {b[0]}')
    finally:
        t.parti.set()


def _signaler(s: dict, l: dict, raison: str) -> None:
    db.alert('warning', 'telechargement', s['vm_name'], f'point {s["point_id"]} : {raison}')
    db.audit(l['actor'], '-', 'fichiers.telecharger', s['vm_name'],
             {'point': s['point_id'], 'volume': l['vol'], 'chemins': l['paths'][:50], 'erreur': raison}, 'échec')


# ---------------------------------------------------------------------------------------------- vers une VM
LINUX_SCRIPT = r'''#!/bin/sh
# Restauration kastel : $1 archive, $2 mode (garder|ecraser|ignorer), $3 suffixe, $4 destination
set -u
A="$1"; MODE="$2"; SUF="$3"; DEST="$4"
T="$(mktemp -d /tmp/kastel-r.XXXXXX)"
tar -xpzf "$A" -C "$T" --numeric-owner --xattrs --xattrs-include='*' --acls 2>/dev/null || tar -xpzf "$A" -C "$T" --numeric-owner || exit 3
cd "$T" || exit 4
n=0; k=0; e=0
find . -mindepth 1 | sort | while IFS= read -r f; do
  d="$DEST/${f#./}"
  if [ -d "$f" ] && [ ! -L "$f" ]; then
    # dossier créé seul avec propriétaire et droits de l'original (« cp -a » d'un dossier vers un dossier existant
    # y recopierait toute l'arborescence)
    if [ ! -d "$d" ]; then
      mkdir -p "$d" || exit 5
      chown "$(stat -c %u:%g "$f")" "$d" 2>/dev/null; chmod "$(stat -c %a "$f")" "$d" 2>/dev/null
    fi
    continue
  fi
  if [ -e "$d" ] || [ -L "$d" ]; then
    case "$MODE" in
      ignorer) if cmp -s "$f" "$d"; then continue; fi; d="$d$SUF" ;;
      garder) d="$d$SUF" ;;
    esac
  fi
  mkdir -p "$(dirname "$d")"
  cp -a "$f" "$d" || exit 5
done
r=$?
cd / && rm -rf "$T" "$A"
exit $r
'''

WIN_SCRIPT = r'''param([string]$A, [string]$Mode, [string]$Suf, [string]$Dest)
$ErrorActionPreference = 'Stop'
trap { ($_ | Out-String) | Set-Content -LiteralPath ($A + '.err') -Encoding UTF8; exit 1 }
# la destination arrive sans barre finale (un « \" » final serait lu comme un guillemet échappé)
$Dest = $Dest.TrimEnd('\') + '\'
# dossier de travail sans nom court 8.3 ($env:TEMP peut valoir C:\Users\ADMINI~1\… : les chemins relatifs
# calculés depuis FullName seraient faux)
$T = Join-Path $env:SystemRoot ('Temp\kastel-r-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $T -Force | Out-Null
$T = (Get-Item -LiteralPath $T).FullName
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($A, $T)
$aclFile = Join-Path $T '.kastel-acl.json'
$acls = @{}
if (Test-Path $aclFile) { (Get-Content $aclFile -Raw | ConvertFrom-Json).psobject.Properties | ForEach-Object { $acls[$_.Name] = $_.Value }; Remove-Item $aclFile }
$zip = [System.IO.Compression.ZipFile]::OpenRead($A)
$dates = @{}; foreach ($e in $zip.Entries) { $dates[$e.FullName.TrimEnd('/')] = $e.LastWriteTime.DateTime }; $zip.Dispose()
$items = Get-ChildItem -LiteralPath $T -Recurse -Force | Sort-Object FullName
foreach ($i in $items) {
  $rel = $i.FullName.Substring($T.Length + 1)
  $relz = $rel -replace '\\', '/'
  $d = Join-Path $Dest $rel
  if ($i.PSIsContainer) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
  else {
    if (Test-Path -LiteralPath $d) {
      if ($Mode -eq 'ignorer' -and ((Get-FileHash -LiteralPath $d).Hash -eq (Get-FileHash -LiteralPath $i.FullName).Hash)) { continue }
      if ($Mode -ne 'ecraser') { $d = $d + $Suf }
    }
    $parent = Split-Path -Parent $d
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Copy-Item -LiteralPath $i.FullName -Destination $d -Force
  }
  if ($acls.ContainsKey($relz)) {
    $acl = Get-Acl -LiteralPath $d
    $acl.SetSecurityDescriptorBinaryForm([Convert]::FromBase64String($acls[$relz]))
    Set-Acl -LiteralPath $d -AclObject $acl
  }
  if ($dates.ContainsKey($relz)) { (Get-Item -LiteralPath $d -Force).LastWriteTime = $dates[$relz] }
}
Remove-Item -LiteralPath $T -Recurse -Force
Remove-Item -LiteralPath $A -Force
'''


def submit_to_vm(mid: str, vol: str, paths: list[str], target_uuid: str | None, dest: str | None, mode: str,
                 user: str, password: str, actor: str) -> str:
    if mode not in MODES:
        raise ValueError('mode : garder, ecraser ou ignorer')
    s = mounts.get(mid)
    for p in paths:
        mounts.relatif(p)
    # clé de l'index (résultat de recherche) ou numéro de volume : numéro de volume de la session
    vol = next(v['id'] for v in s['volumes'] if vol in (v['id'], v['key']))
    target_uuid = target_uuid or s['vm_uuid']
    vm = db.one('SELECT * FROM vm WHERE uuid=?', (target_uuid,))
    if not vm:
        raise ValueError('VM cible inconnue')
    if target_uuid.startswith('pve-') and not vm['moid'].startswith('qemu/'):
        raise ValueError('cible Proxmox VE : une VM QEMU (fichiers d\'un conteneur : depuis un point de conteneur)')
    if target_uuid.startswith('pve-'):
        user, password = '', ''          # agent QEMU par l'API : aucun compte de l'invité
    if not dest:
        dest = guest_roots(s).get(vol)
        if not dest:
            raise ValueError('emplacement d\'origine inconnu pour ce volume : indiquer le dossier de destination')
    if not re.fullmatch(r'^(/[^\x00]*|[A-Za-z]:\\[^\x00]*)$', dest):
        raise ValueError('destination : chemin absolu Linux (/…) ou Windows (C:\\…)')
    if not (user and password) and not target_uuid.startswith('pve-') \
            and not (target_uuid.startswith('hv-') and dest.startswith('/')):
        # VMware Tools, ou VM Windows sous Hyper-V (PowerShell Direct) : compte de l'invité requis
        raise ValueError('compte de l\'invité requis (VMware Tools)' if not target_uuid.startswith('hv-')
                         else 'identifiants de l\'invité requis')
    sid = jobs.submit('fichiers', f'fichiers:{target_uuid}', vm['name'], actor,
                      {'mount': mid, 'volume': vol, 'paths': paths, 'target': target_uuid, 'dest': dest,
                       'mode': mode, 'point_id': s['point_id'], 'source_vm': s['vm_name'], 'user': user})
    _creds[sid] = (user, password)
    return sid


@jobs.register('fichiers')
def run_file_restore(ctx: jobs.Ctx) -> dict:
    p = ctx.params
    user, pw = _creds.pop(ctx.id, (None, None))
    if p['target'].startswith('pve-'):
        # VM Proxmox VE : agent QEMU par l'API (aucun compte de l'invité)
        from . import proxmox
        r = proxmox.file_restore_vm(ctx, mounts.get(p['mount']), p['volume'], p['paths'], p['target'], p['dest'],
                                    p['mode'])
        db.audit(ctx.session['actor'], '-', 'fichiers.restaurer', r['vm'],
                 {'point': p['point_id'], 'source': p['source_vm'], 'volume': p['volume'], 'chemins': p['paths'][:50],
                  'destination': p['dest'], 'mode': p['mode']})
        return r
    s = mounts.get(p['mount'])
    vmrow = db.one('SELECT * FROM vm WHERE uuid=?', (p['target'],))
    if p['target'].startswith('hv-'):
        from . import hyperv
        info = hyperv.file_restore(ctx, s, vmrow, user, pw)
        db.audit(ctx.session['actor'], '-', 'fichiers.restaurer', vmrow['name'],
                 {'point': p['point_id'], 'source': p['source_vm'], 'volume': p['volume'],
                  'chemins': p['paths'][:50], 'destination': p['dest'], 'mode': p['mode'], 'canal': 'hyperv'})
        return {'files': info['files'], 'dest': p['dest'], 'mode': p['mode'], 'vm': vmrow['name']}
    if not pw:
        raise RuntimeError('identifiants de l\'invité absents (session relancée après un redémarrage : la refaire)')
    c = vsphere.open_vc(vmrow['vcenter_id'])
    try:
        vm = c.vm_by_uuid(p['target'])
        if vm.guest.toolsRunningStatus != 'guestToolsRunning':
            raise RuntimeError(f'VMware Tools ne tourne pas dans {vm.name}')
        auth = c.guest_auth(user, pw)
        windows = (vm.guest.guestFamily == 'windowsGuest') or p['dest'][1:3] == ':\\'
        suf = time.strftime('.kastel-%Y%m%d-%H%M%S')
        buf = io.BytesIO()
        if windows:
            info = build_zip(s, p['volume'], p['paths'], buf)
            tmp = f'C:\\Windows\\Temp\\kastel-{ctx.id}'
            c.guest_upload(vm, auth, tmp + '.zip', buf.getvalue())
            c.guest_upload(vm, auth, tmp + '.ps1', WIN_SCRIPT.encode('utf-8-sig'))
            ctx.log(f'{info["files"]} fichiers ({len(buf.getvalue()) >> 10} Kio, {info["acls"]} ACL NTFS) envoyés '
                    f'dans {vm.name} par VMware Tools')
            prog = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
            args = (f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{tmp}.ps1" -A "{tmp}.zip" '
                    f'-Mode {p["mode"]} -Suf "{suf}" -Dest "{p["dest"].rstrip(chr(92))}"')
            rc = c.guest_run(vm, auth, prog, args)
            if rc != 0:
                try:
                    err = c.guest_download(vm, auth, tmp + '.zip.err').decode('utf-8-sig', 'replace').strip()
                    ctx.log(f'erreur dans l\'invité : {err[:1500]}')
                except Exception:  # noqa: BLE001 - pas de fichier d'erreur : le code retour suffit
                    pass
            try:
                c.guest_run(vm, auth, prog, f'-NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue '
                            f'\'{tmp}.ps1\',\'{tmp}.zip\',\'{tmp}.zip.err\'"', timeout=60)
            except vsphere.VsphereError:
                pass
        else:
            info = build_tar(s, p['volume'], p['paths'], buf)
            tmp = f'/tmp/kastel-{ctx.id}'
            c.guest_upload(vm, auth, tmp + '.tar.gz', buf.getvalue())
            c.guest_upload(vm, auth, tmp + '.sh', LINUX_SCRIPT.encode())
            ctx.log(f'{info["files"]} fichiers ({len(buf.getvalue()) >> 10} Kio) envoyés dans {vm.name} par '
                    'VMware Tools')
            rc = c.guest_run(vm, auth, '/bin/sh', f'{tmp}.sh {tmp}.tar.gz {p["mode"]} {suf} {p["dest"]}')
            try:
                c.guest_run(vm, auth, '/bin/rm', f'-f {tmp}.sh {tmp}.tar.gz', timeout=60)
            except vsphere.VsphereError:
                pass
        if rc != 0:
            raise RuntimeError(f'extraction dans l\'invité en échec (code {rc})')
        ctx.log(f'fichiers restaurés dans {vm.name} sous {p["dest"]} (mode {p["mode"]})')
    except vim.fault.InvalidGuestLogin:
        raise RuntimeError('identifiants de l\'invité refusés') from None
    finally:
        c.close()
    db.audit(ctx.session['actor'], '-', 'fichiers.restaurer', vmrow['name'],
             {'point': p['point_id'], 'source': p['source_vm'], 'volume': p['volume'], 'chemins': p['paths'][:50],
              'destination': p['dest'], 'mode': p['mode']})
    return {'files': info['files'], 'dest': p['dest'], 'mode': p['mode'], 'vm': vmrow['name']}

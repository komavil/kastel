# SPDX-License-Identifier: AGPL-3.0-or-later
"""Comptes invités par VM (opérations invitées de VMware Tools) : un identifiant par VM, ou par groupe explicite de VM,
au lieu du compte unique d'un SLA.

Pourquoi : le compte invité d'un SLA est partagé par toutes les VM du SLA et envoyé à chacune (scripts, writers VSS,
journaux SQL, changement d'adresse à la reprise). Les VMware Tools de l'invité reçoivent le mot de passe en clair
pour ouvrir la session : un invité compromis le lit et peut le rejouer sur toutes les autres VM du SLA.

Règles :
- un identifiant (nom, système Windows ou Linux, compte, mot de passe, usages permis) est lié explicitement à une ou
  plusieurs VM (au plus un identifiant par VM et par système) ; il n'est jamais hérité d'un dossier ou d'un SLA ;
- usages : scripts (pré et post), vss (état des writers VSS), sql (journaux SQL Server : troncature, sauvegarde des
  journaux, restauration à une heure précise), reip (changement d'adresse à la reprise), ad (contrôleur de domaine,
  lecture seule : inventaire et contrôles AD avant sauvegarde, contrôle anti-retour USN après restauration, auteur
  d'un changement dans le journal Sécurité ; compte sans groupe d'administration), ad-reprise (étapes du test de
  reprise de forêt, seulement sur les copies de DC restaurées par kastel en réseau isolé ; compte d'administration de
  l'entreprise) ; ces deux usages ne sont jamais fournis par le compte partagé du SLA ; un identifiant n'est envoyé
  à une VM que pour un usage qu'il permet, et seulement quand l'opération en a besoin ;
- une VM liée à un identifiant n'utilise jamais le compte du SLA, même pour un usage que son identifiant ne permet
  pas (l'opération est alors sautée et dite dans le journal de la session) ;
- le compte du SLA reste utilisable pour les VM sans identifiant tant que le SLA le partage (réglage guest_shared,
  activé d'office sur un SLA qui a déjà un compte, pour ne pas casser une installation existante ; signalé en gras
  dans l'interface comme déconseillé) ;
- mot de passe chiffré en AES-256-GCM avec la clé locale de l'appliance (db.write_secret), jamais renvoyé par l'API
  ni écrit dans le journal d'audit ;
- bouton « Tester » : AuthManager.ValidateCredentialsInGuest de vSphere (le compte est vérifié par les VMware Tools de
  la VM, sans rien lancer dans l'invité).

Les VM Proxmox VE (agent QEMU, sans compte) et Hyper-V (PowerShell Direct : compte saisi à la restauration de
fichiers) ne passent pas par ces identifiants."""
from __future__ import annotations

import json
import re
import threading
import time

from . import config, db

USAGES = ('scripts', 'vss', 'sql', 'reip', 'ad', 'ad-reprise')
SYSTEMES = ('windows', 'linux')
NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
USER = re.compile(r'^[A-Za-z0-9._@\\-]{1,104}$')
UUID = re.compile(r'^[A-Za-z0-9:_.+-]{1,200}$')
PW_MAX = 500
VM_MAX = 500                    # VM d'un même identifiant (groupe explicite)

SCHEMA = """
CREATE TABLE IF NOT EXISTS guest_credential(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, os_kind TEXT NOT NULL, username TEXT NOT NULL,
  usages TEXT NOT NULL DEFAULT '[]', description TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL,
  updated INTEGER NOT NULL, last_test INTEGER, last_test_ok INTEGER, last_test_detail TEXT);
CREATE TABLE IF NOT EXISTS guest_credential_vm(
  vm_uuid TEXT NOT NULL, os_kind TEXT NOT NULL,
  credential_id TEXT NOT NULL REFERENCES guest_credential(id) ON DELETE CASCADE, created INTEGER NOT NULL,
  PRIMARY KEY(vm_uuid, os_kind));
CREATE INDEX IF NOT EXISTS guest_credential_vm_cred ON guest_credential_vm(credential_id);
"""

_init = {'fait': None}
_verrou = threading.Lock()


class CompteError(ValueError):
    pass


def init() -> None:
    if _init['fait'] == config.DB:
        return
    with _verrou:
        db.conn().executescript(SCHEMA)
        _init['fait'] = config.DB


def secret_key(cid: str) -> str:
    return f'invite-vm-{cid}'


def systeme_de(guest_os: str | None) -> str | None:
    """Système d'une VM d'après son guestId vCenter (win… = Windows), None s'il est inconnu."""
    g = (guest_os or '').lower()
    if not g:
        return None
    return 'windows' if g.startswith('win') else 'linux'


# ============================================================================================== validation
def valider(d: dict, ancien: dict | None = None) -> dict:
    o = {**(ancien or {}), **{k: v for k, v in d.items() if v is not None}}
    nom = (o.get('name') or '').strip()
    if not NOM.fullmatch(nom):
        raise CompteError('nom : lettres, chiffres, espace, . _ - ( ) (63 caractères)')
    if o.get('os_kind') not in SYSTEMES:
        raise CompteError('système : windows ou linux')
    if ancien and o['os_kind'] != ancien['os_kind'] and lies(ancien['id']):
        raise CompteError('système : délier d\'abord les VM pour changer de système')
    user = (o.get('username') or '').strip()
    if not USER.fullmatch(user):
        raise CompteError('compte : lettres, chiffres et . _ @ \\ - (104 caractères)')
    us = o.get('usages')
    if isinstance(us, str):
        us = json.loads(us or '[]')
    if not isinstance(us, list) or not us or any(u not in USAGES for u in us):
        raise CompteError('usages : au moins un parmi scripts, vss, sql, reip')
    desc = (o.get('description') or '').strip()
    if len(desc) > 200 or any(ord(ch) < 32 for ch in desc):
        raise CompteError('description : 200 caractères au plus, sans caractère de contrôle')
    return {'name': nom, 'os_kind': o['os_kind'], 'username': user, 'usages': sorted(set(us)), 'description': desc}


def _pw(pw) -> str | None:
    if pw is None:
        return None
    if not isinstance(pw, str) or len(pw) > PW_MAX or '\x00' in pw:
        raise CompteError(f'mot de passe : {PW_MAX} caractères au plus')
    return pw


# ============================================================================================== lecture
def lies(cid: str) -> list[str]:
    init()
    return [r['vm_uuid'] for r in db.q('SELECT vm_uuid FROM guest_credential_vm WHERE credential_id=? ORDER BY vm_uuid',
                                       (cid,))]


def public(r: dict) -> dict:
    """Ligne pour l'API : jamais le mot de passe, seulement s'il est renseigné ; VM liées (nom et uuid)."""
    vms = []
    for u in lies(r['id']):
        v = db.one('SELECT uuid, name, guest_os FROM vm WHERE uuid=?', (u,))
        vms.append({'uuid': u, 'name': v['name'] if v else None, 'known': bool(v)})
    return {'id': r['id'], 'name': r['name'], 'os_kind': r['os_kind'], 'username': r['username'],
            'usages': json.loads(r['usages'] or '[]'), 'description': r['description'],
            'password_set': bool(db.read_secret(secret_key(r['id']))), 'created': r['created'],
            'updated': r['updated'], 'vms': vms, 'shared': len(vms) > 1,
            'last_test': r['last_test'], 'last_test_ok': None if r['last_test_ok'] is None else bool(r['last_test_ok']),
            'last_test_detail': r['last_test_detail']}


def lister() -> list[dict]:
    init()
    return [public(r) for r in db.q('SELECT * FROM guest_credential ORDER BY name')]


def lire(cid: str) -> dict:
    init()
    r = db.one('SELECT * FROM guest_credential WHERE id=?', (cid,))
    if not r:
        raise CompteError('identifiant invité inconnu')
    return r


def de_la_vm(vm_uuid: str) -> dict:
    """Identifiants liés à une VM (par système) et état du compte partagé de son SLA, pour l'API et le plugin."""
    from . import coherence
    init()
    out = {'vm_uuid': vm_uuid, 'windows': None, 'linux': None}
    for r in db.q('SELECT c.* FROM guest_credential_vm b JOIN guest_credential c ON c.id=b.credential_id '
                  'WHERE b.vm_uuid=?', (vm_uuid,)):
        p = public(r)
        out[r['os_kind']] = {k: p[k] for k in ('id', 'name', 'username', 'usages', 'password_set', 'shared',
                                               'last_test', 'last_test_ok', 'last_test_detail')} | \
            {'vm_count': len(p['vms'])}
    row = db.one('SELECT sla_id, guest_os FROM vm WHERE uuid=?', (vm_uuid,)) or {}
    s = db.one('SELECT * FROM sla WHERE id=?', (row.get('sla_id'),)) if row.get('sla_id') else None
    o = coherence.options(s) if s else {}
    out['system'] = systeme_de(row.get('guest_os'))
    out['sla_shared'] = {k: bool(s and o.get('guest_shared') and o.get(f'guest_user_{k}')) for k in SYSTEMES}
    return out


# ============================================================================================== écriture
def creer(d: dict, actor: str) -> str:
    init()
    v = valider(d)
    pw = _pw(d.get('password'))
    if not pw:
        raise CompteError('mot de passe requis')
    if db.one('SELECT 1 FROM guest_credential WHERE name=?', (v['name'],)):
        raise CompteError('un identifiant de ce nom existe')
    cid = db.new_id('g')
    now = int(time.time())
    db.x('INSERT INTO guest_credential(id, name, os_kind, username, usages, description, created, updated) '
         'VALUES(?,?,?,?,?,?,?,?)', (cid, v['name'], v['os_kind'], v['username'], json.dumps(v['usages']),
                                     v['description'], now, now))
    db.write_secret(secret_key(cid), pw)
    db.audit(actor, '-', 'invite.creer', v['name'], {k: v[k] for k in ('os_kind', 'username', 'usages')})
    vms = d.get('vm_uuids')
    if vms:
        lier(cid, vms, actor)
    return cid


def modifier(cid: str, d: dict, actor: str) -> None:
    """Mot de passe : valeur = remplacé, absent ou None = inchangé (jamais effacé : supprimer l'identifiant)."""
    r = lire(cid)
    old = {**r, 'usages': json.loads(r['usages'] or '[]')}
    v = valider(d, old)
    if v['name'] != r['name'] and db.one('SELECT 1 FROM guest_credential WHERE name=?', (v['name'],)):
        raise CompteError('un identifiant de ce nom existe')
    pw = _pw(d.get('password'))
    if (v['os_kind'], v['username']) != (r['os_kind'], r['username']) and not pw:
        raise CompteError('compte ou système modifié : ressaisir le mot de passe de l\'identifiant')
    db.x('UPDATE guest_credential SET name=?, os_kind=?, username=?, usages=?, description=?, updated=? WHERE id=?',
         (v['name'], v['os_kind'], v['username'], json.dumps(v['usages']), v['description'], int(time.time()), cid))
    ch = {k: v[k] for k in ('name', 'username', 'usages', 'description') if v[k] != old.get(k)}
    if pw:
        db.write_secret(secret_key(cid), pw)
        ch['mot de passe'] = 'remplacé'
        # un nouveau mot de passe rend caduc le dernier test
        db.x('UPDATE guest_credential SET last_test=NULL, last_test_ok=NULL, last_test_detail=NULL WHERE id=?', (cid,))
    db.audit(actor, '-', 'invite.modifier', v['name'], ch)
    if d.get('vm_uuids') is not None:
        remplacer_vms(cid, d['vm_uuids'], actor)


def supprimer(cid: str, actor: str) -> None:
    r = lire(cid)
    n = len(lies(cid))
    db.x('DELETE FROM guest_credential_vm WHERE credential_id=?', (cid,))
    db.x('DELETE FROM guest_credential WHERE id=?', (cid,))
    db.delete_secret(secret_key(cid))
    db.audit(actor, '-', 'invite.supprimer', r['name'], {'vms': n})


def _vm_valide(u: str, kind: str) -> dict:
    if not isinstance(u, str) or not UUID.fullmatch(u):
        raise CompteError('VM : identifiant invalide')
    v = db.one('SELECT uuid, name, guest_os FROM vm WHERE uuid=?', (u,))
    if not v:
        raise CompteError(f'VM {u} inconnue de l\'inventaire')
    if u.startswith(('pve-', 'hv-')):
        raise CompteError(f'{v["name"]} : VM Proxmox VE ou Hyper-V, sans opération invitée par compte')
    s = systeme_de(v['guest_os'])
    if s and s != kind:
        raise CompteError(f'{v["name"]} : système {s}, identifiant {kind}')
    return v


def lier(cid: str, vm_uuids: list[str], actor: str) -> None:
    """Lie l'identifiant aux VM données (remplace l'identifiant du même système déjà lié à chacune)."""
    r = lire(cid)
    if not isinstance(vm_uuids, list) or len(vm_uuids) > VM_MAX:
        raise CompteError(f'VM : liste de {VM_MAX} au plus')
    vms = [_vm_valide(u, r['os_kind']) for u in dict.fromkeys(vm_uuids)]
    if len(set(lies(cid)) | {v['uuid'] for v in vms}) > VM_MAX:
        raise CompteError(f'un identifiant sert {VM_MAX} VM au plus')
    now = int(time.time())
    for v in vms:
        db.x('INSERT INTO guest_credential_vm(vm_uuid, os_kind, credential_id, created) VALUES(?,?,?,?) '
             'ON CONFLICT(vm_uuid, os_kind) DO UPDATE SET credential_id=excluded.credential_id, created=excluded.created',
             (v['uuid'], r['os_kind'], cid, now))
    if vms:
        db.audit(actor, '-', 'invite.lier', r['name'], {'vms': [v['name'] for v in vms]})


def delier(vm_uuid: str, os_kind: str, actor: str) -> None:
    init()
    if os_kind not in SYSTEMES:
        raise CompteError('système : windows ou linux')
    b = db.one('SELECT b.credential_id, c.name FROM guest_credential_vm b JOIN guest_credential c ON '
               'c.id=b.credential_id WHERE b.vm_uuid=? AND b.os_kind=?', (vm_uuid, os_kind))
    if not b:
        raise CompteError('aucun identifiant lié à cette VM pour ce système')
    db.x('DELETE FROM guest_credential_vm WHERE vm_uuid=? AND os_kind=?', (vm_uuid, os_kind))
    v = db.one('SELECT name FROM vm WHERE uuid=?', (vm_uuid,))
    db.audit(actor, '-', 'invite.delier', b['name'], {'vm': v['name'] if v else vm_uuid})


def remplacer_vms(cid: str, vm_uuids: list[str], actor: str) -> None:
    """Liste exacte des VM de l'identifiant : les absentes sont déliées, les nouvelles liées."""
    r = lire(cid)
    garder = set(vm_uuids or [])
    for u in lies(cid):
        if u not in garder:
            delier(u, r['os_kind'], actor)
    lier(cid, [u for u in vm_uuids or [] if u not in set(lies(cid))], actor)


# ============================================================================================== résolution
def resoudre(vm_uuid: str | None, windows: bool, usage: str, sla: dict | None) -> dict | None:
    """Compte à envoyer à la VM pour un usage : {user, password, source ('vm' ou 'sla'), id, name} ou None.
    VM liée à un identifiant : cet identifiant seul, si l'usage est permis (jamais de repli sur le SLA). VM sans
    identifiant : compte du SLA s'il est partagé (guest_shared) et renseigné. Une VM liée pour un autre système
    n'obtient rien."""
    from . import coherence
    if usage not in USAGES:
        raise CompteError(f'usage inconnu : {usage}')
    init()
    kind = 'windows' if windows else 'linux'
    if vm_uuid:
        r = db.one('SELECT c.* FROM guest_credential_vm b JOIN guest_credential c ON c.id=b.credential_id '
                   'WHERE b.vm_uuid=? AND b.os_kind=?', (vm_uuid, kind))
        if r:
            if usage not in json.loads(r['usages'] or '[]'):
                return None
            pw = db.read_secret(secret_key(r['id']))
            if not pw:
                return None
            return {'user': r['username'], 'password': pw, 'source': 'vm', 'id': r['id'], 'name': r['name']}
        # VM liée pour l'autre système : jamais le compte du SLA (un invité qui change de système déclaré ne doit pas
        # obtenir le compte partagé)
        if db.one('SELECT 1 FROM guest_credential_vm WHERE vm_uuid=?', (vm_uuid,)):
            return None
    if not sla or usage in ('ad', 'ad-reprise'):   # comptes de l'annuaire : identifiant lié à la VM seulement
        return None
    o = coherence.options(sla)
    user = o.get(f'guest_user_{kind}')
    if not o.get('guest_shared') or not user:
        return None
    pw = db.read_secret(coherence.secret_key(sla['id'], kind))
    if not pw:
        return None
    return {'user': user, 'password': pw, 'source': 'sla', 'id': sla['id'], 'name': sla.get('name') or sla['id']}


def absence(vm_uuid: str | None, windows: bool, usage: str) -> str:
    """Raison lisible de l'absence de compte (journal de session, alerte)."""
    init()
    kind = 'windows' if windows else 'linux'
    lib = 'Windows' if windows else 'Linux'
    r = db.one('SELECT c.name, c.usages FROM guest_credential_vm b JOIN guest_credential c ON c.id=b.credential_id '
               'WHERE b.vm_uuid=? AND b.os_kind=?', (vm_uuid, kind)) if vm_uuid else None
    if r:
        return f'identifiant invité « {r["name"]} » sans l\'usage {usage}'
    return f'aucun identifiant invité {lib} lié à la VM (ni compte partagé du SLA)'


# ============================================================================================== test
def tester(cid: str, vm_uuid: str, actor: str) -> dict:
    """Vérifie le compte dans une VM liée par les VMware Tools (AuthManager.ValidateCredentialsInGuest)."""
    from . import vsphere
    r = lire(cid)
    if vm_uuid not in lies(cid):
        raise CompteError('VM non liée à cet identifiant : test refusé (le compte n\'est envoyé qu\'à ses VM)')
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    pw = db.read_secret(secret_key(cid))
    if not row or not pw:
        raise CompteError('VM inconnue ou mot de passe absent')
    ok, detail = False, ''
    c = vsphere.open_vc(row['vcenter_id'])
    try:
        vm = c.vm_by_uuid(vm_uuid)
        if vm.runtime.powerState != 'poweredOn' or vm.guest.toolsRunningStatus != 'guestToolsRunning':
            detail = 'VM éteinte ou VMware Tools arrêtés : test impossible'
        else:
            try:
                c.validate_guest_credentials(vm, c.guest_auth(r['username'], pw))
                ok, detail = True, 'compte accepté par la VM'
            except vsphere.vim.fault.InvalidGuestLogin:
                detail = 'compte refusé par la VM'
            except vsphere.vim.fault.GuestPermissionDenied:
                detail = 'compte accepté mais droits insuffisants dans la VM'
            except (vsphere.vmodl.MethodFault, vsphere.VsphereError) as e:
                detail = f'test impossible : {getattr(e, "msg", None) or e}'
    finally:
        c.close()
    db.x('UPDATE guest_credential SET last_test=?, last_test_ok=?, last_test_detail=? WHERE id=?',
         (int(time.time()), int(ok), f'{row["name"]} : {detail}'[:300], cid))
    db.audit(actor, '-', 'invite.tester', r['name'], {'vm': row['name'], 'ok': ok}, result='ok' if ok else 'échec')
    return {'ok': ok, 'detail': detail, 'vm': row['name']}

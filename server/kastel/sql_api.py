# SPDX-License-Identifier: AGPL-3.0-or-later
"""API des identifiants invités par VM (comptes_invites.py) et des journaux SQL Server (sqllogs.py).

Droits : la liste des identifiants (comptes, VM liées) est réservée à l'opérateur ; leur création, modification,
suppression et leur liaison aux VM à l'administrateur ; le test d'un identifiant à l'opérateur. Les mots de passe ne
sont jamais renvoyés (seulement « password_set »). Restauration SQL : opérateur pour une nouvelle base ;
administrateur avec ré-authentification (session interactive, jamais un jeton d'API) pour remplacer une base."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import auth, comptes_invites, db, sqllogs

router = APIRouter(prefix='/api/v1', tags=['comptes invités', 'SQL Server'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _bad(e: Exception):
    raise HTTPException(400, str(e))


# ============================================================================================== identifiants invités
class CredentialIn(BaseModel):
    name: str | None = Field(None, max_length=63)
    os_kind: str | None = Field(None, max_length=7)
    username: str | None = Field(None, max_length=104)
    password: str | None = Field(None, max_length=500)       # absent = inchangé
    usages: list[str] | None = Field(None, max_length=6)
    description: str | None = Field(None, max_length=200)
    vm_uuids: list[str] | None = Field(None, max_length=500)  # liste exacte des VM liées (None = inchangée)


class TestIn(BaseModel):
    vm_uuid: str = Field(max_length=200)


class BindIn(BaseModel):
    os_kind: str = Field(max_length=7)
    credential_id: str | None = Field(None, max_length=40)   # None = délier


@router.get('/guest-credentials')
def credentials(_: auth.User = OPERATOR):
    return comptes_invites.lister()


@router.get('/guest-credentials/usages')
def usages(_: auth.User = READER):
    return {'usages': list(comptes_invites.USAGES), 'systems': list(comptes_invites.SYSTEMES)}


@router.post('/guest-credentials')
def credential_create(b: CredentialIn, u: auth.User = ADMIN):
    try:
        return {'id': comptes_invites.creer(b.model_dump(), u.name)}
    except comptes_invites.CompteError as e:
        _bad(e)


@router.put('/guest-credentials/{cid}')
def credential_update(cid: str, b: CredentialIn, u: auth.User = ADMIN):
    try:
        comptes_invites.modifier(cid, b.model_dump(), u.name)
    except comptes_invites.CompteError as e:
        _bad(e)
    return {'ok': True}


@router.delete('/guest-credentials/{cid}')
def credential_delete(cid: str, u: auth.User = ADMIN):
    try:
        comptes_invites.supprimer(cid, u.name)
    except comptes_invites.CompteError as e:
        _bad(e)
    return {'ok': True}


@router.post('/guest-credentials/{cid}/test')
def credential_test(cid: str, b: TestIn, u: auth.User = OPERATOR):
    try:
        return comptes_invites.tester(cid, b.vm_uuid, u.name)
    except comptes_invites.CompteError as e:
        _bad(e)


@router.get('/vms/{vm_uuid}/guest-credentials')
def vm_credentials(vm_uuid: str, _: auth.User = OPERATOR):
    if not db.one('SELECT 1 FROM vm WHERE uuid=?', (vm_uuid,)):
        raise HTTPException(404, 'VM inconnue')
    return comptes_invites.de_la_vm(vm_uuid)


@router.put('/vms/{vm_uuid}/guest-credentials')
def vm_bind(vm_uuid: str, b: BindIn, u: auth.User = ADMIN):
    try:
        if b.credential_id:
            r = comptes_invites.lire(b.credential_id)
            if r['os_kind'] != b.os_kind:
                raise comptes_invites.CompteError('système de l\'identifiant différent')
            comptes_invites.lier(b.credential_id, [vm_uuid], u.name)
        else:
            comptes_invites.delier(vm_uuid, b.os_kind, u.name)
    except comptes_invites.CompteError as e:
        _bad(e)
    return comptes_invites.de_la_vm(vm_uuid)


# ============================================================================================== journaux SQL
class RestoreIn(BaseModel):
    vm_uuid: str = Field(max_length=200)
    instance: str = Field(max_length=16)
    database: str = Field(max_length=128)
    at: int
    target_vm_uuid: str | None = Field(None, max_length=200)
    target_instance: str | None = Field(None, max_length=16)
    new_name: str | None = Field(None, max_length=100)
    replace: bool = False
    confirm: str | None = Field(None, max_length=128)
    totp: str | None = Field(None, max_length=200)


@router.get('/sql/vms')
def sql_vms(_: auth.User = READER):
    """VM dont le SLA sauvegarde les journaux SQL, avec leur état."""
    from . import coherence
    out = []
    for v in db.q('SELECT v.uuid, v.name, v.sla_id, s.name AS sla_name FROM vm v JOIN sla s ON s.id = v.sla_id '
                  'ORDER BY v.name'):
        s = db.one('SELECT * FROM sla WHERE id=?', (v['sla_id'],))
        if not coherence.options(s)['sql_logs'] or v['uuid'].startswith(('pve-', 'hv-')):
            continue
        e = sqllogs.etat(v['uuid'])
        out.append({'uuid': v['uuid'], 'name': v['name'], 'sla': v['sla_name'], **{k: e[k] for k in (
            'minutes', 'retention_days', 'last_run', 'last_ok', 'last_error', 'server')},
            'databases': len(e['databases']),
            'rpo_s': max((d['rpo_s'] for d in e['databases'] if d['rpo_s'] is not None), default=None),
            'blocked': sum(1 for d in e['databases'] if d['foreign_tool'])})
    return out


@router.get('/sql/vms/{vm_uuid}')
def sql_vm(vm_uuid: str, _: auth.User = READER):
    if not db.one('SELECT 1 FROM vm WHERE uuid=?', (vm_uuid,)):
        raise HTTPException(404, 'VM inconnue')
    return sqllogs.etat(vm_uuid)


@router.post('/sql/vms/{vm_uuid}/run')
def sql_run(vm_uuid: str, u: auth.User = OPERATOR):
    try:
        sid = sqllogs.submit_now(vm_uuid, u.name)
    except sqllogs.SqlError as e:
        _bad(e)
    db.audit(u.name, '-', 'sql.journaux', vm_uuid, {'session': sid})
    return {'session': sid}


@router.post('/sql/restore/plan')
def sql_plan(b: RestoreIn, _: auth.User = OPERATOR):
    """Aperçu de la restauration (base, journaux, heure d'arrêt) sans rien lancer."""
    try:
        v = sqllogs.valider_restauration({**b.model_dump(), 'confirm': b.database if b.replace else None})
    except sqllogs.SqlError as e:
        _bad(e)
    rows = {x['id']: x for x in sqllogs.sauvegardes_de(v['vm_uuid'], v['instance'], v['database'])}
    base = rows[v['plan']['base']]
    return {'base_finished': base['finished'], 'logs': len(v['plan']['logs']), 'stopat_local': v['plan']['stopat'],
            'bytes': sum(rows[i]['bytes'] for i in [v['plan']['base'], *v['plan']['logs']]),
            'target': v['target'], 'replace': v['replace']}


@router.post('/sql/restore')
def sql_restore(b: RestoreIn, u: auth.User = OPERATOR):
    if b.replace:
        if not u.can('admin'):
            raise HTTPException(403, 'remplacer une base : administrateur requis')
        auth.require_reauth(u, b.totp, jetons=False)
    elif b.target_vm_uuid and b.target_vm_uuid != b.vm_uuid and not u.can('admin'):
        # copie des données d'une VM dans une autre (et contenu venu d'un invité vers une autre instance)
        raise HTTPException(403, 'restaurer dans une autre VM : administrateur requis')
    try:
        return {'session': sqllogs.submit_restauration(b.model_dump(), u.name)}
    except sqllogs.SqlError as e:
        _bad(e)

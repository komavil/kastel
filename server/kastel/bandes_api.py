# SPDX-License-Identifier: AGPL-3.0-or-later
"""API de la copie sur bandes (bandes.py) : bandothèques, cartouches, copies cataloguées, actions (inventaire,
copie à la demande, vérification, analyse, éjection vers le coffre, nouvelle étiquette), restauration depuis bande.
Les erreurs BandeError deviennent des 400 ; tout ce qui touche la cible, le secret CHAP, l'effacement d'une cartouche
ou l'écriture dans un dépôt exige l'administrateur ré-authentifié (jamais un jeton d'API)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import auth, bandes, db

router = APIRouter(prefix='/api/v1/tapes', tags=['bandes'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


def _bad(e: Exception):
    raise HTTPException(400, str(e))


class DriveIn(BaseModel):
    nst: str = Field(max_length=20)
    sg: str | None = Field(None, max_length=20)


class LibraryIn(BaseModel):
    name: str | None = Field(None, max_length=63)
    transport: str | None = Field(None, max_length=8)
    portal: str | None = Field(None, max_length=253)
    port: int | None = Field(None, ge=1, le=65535)
    target_iqn: str | None = Field(None, max_length=223)
    chap_user: str | None = Field(None, max_length=64)
    chap_secret: str | None = Field(None, max_length=128)
    chap_in_user: str | None = Field(None, max_length=64)
    chap_in_secret: str | None = Field(None, max_length=128)
    changer: str | None = Field(None, max_length=20)
    drives: list[DriveIn] | None = Field(None, max_length=16)
    block_size: int | None = None
    vault: str | None = Field(None, max_length=16)
    vault_name: str | None = Field(None, max_length=63)
    verify_after_write: bool | None = None
    recycle: bool | None = None
    totp: str | None = Field(None, max_length=200)


class ReauthIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


class CopyIn(BaseModel):
    vm_uuids: list[str] | None = Field(None, max_length=5000)
    gfs: str = Field('hebdo', max_length=8)


class CodesIn(BaseModel):
    barcodes: list[str] = Field(max_length=200)


class LabelIn(BaseModel):
    confirm: str = Field(max_length=16)
    totp: str | None = Field(None, max_length=200)


class RestoreIn(BaseModel):
    repository_id: str = Field(max_length=40)
    totp: str | None = Field(None, max_length=200)


@router.get('/libraries')
def libraries(_: auth.User = OPERATOR):
    return bandes.bibliotheques()


@router.get('/initiator')
def initiator(_: auth.User = OPERATOR):
    """Nom iSCSI de l'appliance, à autoriser dans la liste d'accès de la cible."""
    return {'iqn': bandes.nom_initiateur()}


@router.post('/libraries')
def library_create(b: LibraryIn, request: Request, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp, jetons=False)
    d = b.model_dump(exclude_none=True, exclude={'totp'})
    try:
        lid = bandes.creer(d, u.name)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.creer.api', d.get('name', ''))
    return {'id': lid}


@router.put('/libraries/{lid}')
def library_put(lid: str, b: LibraryIn, request: Request, u: auth.User = ADMIN):
    """Portail, cible, compte CHAP ou périphériques : session interactive ré-authentifiée."""
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        bandes.modifier(lid, b.model_dump(exclude_none=True, exclude={'totp'}), u.name)
        db.audit(u.name, _ip(request), 'bande.modifier.api', lid)
        return bandes.public(bandes.bibliotheque(lid))
    except bandes.BandeError as e:
        _bad(e)


@router.delete('/libraries/{lid}')
def library_delete(lid: str, request: Request, b: ReauthIn | None = None, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp if b else None, jetons=False)
    try:
        bandes.supprimer(lid, u.name)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.supprimer.api', lid)
    return {'ok': True}


@router.get('/libraries/{lid}/cartridges')
def cartridges(lid: str, _: auth.User = READER):
    try:
        bandes.bibliotheque(lid)
    except bandes.BandeError as e:
        raise HTTPException(404, str(e)) from None
    out = []
    for c in bandes.cartouches(lid):
        n = db.one("SELECT COUNT(*) n FROM tape_file WHERE library_id=? AND barcode=? AND state='écrite'",
                   (lid, c['barcode']))['n']
        out.append({k: c[k] for k in ('barcode', 'location', 'slot', 'drive', 'state', 'worm', 'generation', 'pool',
                                      'files', 'bytes', 'capacity', 'expires', 'vault', 'vaulted_at', 'seen',
                                      'error', 'labelled_at')} | {'copies': n, 'worm': bool(c['worm'])})
    return out


@router.get('/libraries/{lid}/files')
def files(lid: str, barcode: str | None = None, _: auth.User = READER):
    bandes.init()
    sql = ('SELECT id, barcode, file_no, point_id, vm_uuid, vm_name, gfs, level, written, keep_until, bytes, files, '
           'state, verified_at, verify_ok FROM tape_file WHERE library_id=?')
    args: tuple = (lid,)
    if barcode:
        sql += ' AND barcode=?'
        args += (barcode,)
    return db.q(sql + ' ORDER BY written DESC LIMIT 500', args)


@router.post('/libraries/{lid}/inventory')
def inventory(lid: str, request: Request, u: auth.User = OPERATOR):
    try:
        sid = bandes.lancer_action(lid, 'bande-inventaire', u.name)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.inventaire.demande', lid, {'session': sid})
    return {'session': sid}


@router.post('/libraries/{lid}/copy')
def copy(lid: str, b: CopyIn, u: auth.User = OPERATOR):
    """Copie à la demande ; mensuelle ou annuelle (longue conservation, cartouches non recyclables) : administrateur."""
    if b.gfs in ('mensuel', 'annuel') and u.role != 'admin':
        raise HTTPException(403, 'copie mensuelle ou annuelle : administrateur')
    try:
        return {'session': bandes.copier_maintenant(lid, b.vm_uuids, b.gfs, u.name)}
    except bandes.BandeError as e:
        _bad(e)


@router.post('/libraries/{lid}/cartridges/{code}/verify')
def verify(lid: str, code: str, u: auth.User = OPERATOR):
    try:
        return {'session': bandes.lancer_action(lid, 'bande-verif', u.name, barcode=code)}
    except bandes.BandeError as e:
        _bad(e)


@router.post('/libraries/{lid}/cartridges/{code}/scan')
def scan(lid: str, code: str, request: Request, b: ReauthIn | None = None, u: auth.User = ADMIN):
    """Analyse : catalogue d'une cartouche kastel reconstruit depuis la bande (appliance neuve ou restaurée). Le
    contenu de la bande n'est pas fiable : administrateur ré-authentifié ; les copies trouvées sont contrôlées par le
    moteur avant toute restauration."""
    auth.require_reauth(u, b.totp if b else None, jetons=False)
    try:
        sid = bandes.lancer_action(lid, 'bande-analyse', u.name, barcode=code)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.analyse.demande', code, {'session': sid})
    return {'session': sid}


@router.post('/libraries/{lid}/vault')
def vault(lid: str, b: CodesIn, request: Request, u: auth.User = OPERATOR):
    """Cartouches déplacées dans la porte d'import/export pour partir au coffre."""
    try:
        sid = bandes.lancer_action(lid, 'bande-coffre', u.name, barcodes=b.barcodes)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.coffre.demande', lid, {'cartouches': b.barcodes[:50]})
    return {'session': sid}


@router.post('/libraries/{lid}/cartridges/{code}/label')
def label(lid: str, code: str, b: LabelIn, request: Request, u: auth.User = ADMIN):
    """Efface et réétiquette une cartouche réinscriptible sans copie conservée : code-barres retapé, ré-authentification."""
    if b.confirm != code:
        raise HTTPException(400, 'confirmation : retaper le code-barres exact de la cartouche')
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        sid = bandes.lancer_action(lid, 'bande-etiquette', u.name, barcode=code)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.etiquette.demande', code, {'session': sid})
    return {'session': sid}


@router.get('/copies')
def vm_copies(vm: str, _: auth.User = READER):
    return bandes.copies_vm(vm)


@router.post('/copies/{fid}/restore')
def restore(fid: str, b: RestoreIn, request: Request, u: auth.User = ADMIN):
    """Point ramené de la bande dans un dépôt local de même identité, puis restaurable comme tout point."""
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        sid = bandes.restaurer(fid, b.repository_id, u.name)
    except bandes.BandeError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'bande.restauration.demande', fid, {'session': sid})
    return {'session': sid}

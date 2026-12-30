# SPDX-License-Identifier: AGPL-3.0-or-later
"""API des nœuds kstore (0.6.2) : ajout (adresse, jeton d'API, empreinte épinglée), fonctions (aperçu, création,
rétablissement, retrait guidé), contrôle de conformité, mise à jour roulante. Les erreurs KstoreError deviennent des
400 ; l'empreinte et le jeton propre du second nœud d'un cluster haute disponibilité à donner, un 409."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import auth, travaux
from . import kstorenodes as ks

router = APIRouter(prefix='/api/v1/kstore', tags=['kstore'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


def _err(e: ks.KstoreError):
    if isinstance(e, ks.PairAConfirmer):
        return JSONResponse({'detail': str(e), 'peer_host': e.peer_host, 'peer_fingerprint': e.peer_fingerprint,
                             'peer_token_required': True}, status_code=409)
    raise HTTPException(400, str(e))


class ProbeIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(443, ge=1, le=65535)


class NodeIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(443, ge=1, le=65535)
    token: str = Field(max_length=200)
    fingerprint: str = Field(max_length=95)
    peer_fingerprint: str | None = Field(None, max_length=95)
    peer_token: str | None = Field(None, max_length=200)      # cluster HA : jeton créé sur le second nœud
    name: str | None = Field(None, max_length=63)
    site: str | None = Field(None, max_length=8)
    kastel_address: str | None = Field(None, max_length=45)
    totp: str | None = Field(None, max_length=200)        # ré-authentification : un jeton kstore Administrateur confié


class NodeEdit(BaseModel):
    site: str | None = Field(None, max_length=8)
    kastel_address: str | None = Field(None, max_length=45)
    token: str | None = Field(None, max_length=200)
    peer_token: str | None = Field(None, max_length=200)
    fingerprint: str | None = Field(None, max_length=95)          # ré-épinglage après renouvellement du certificat
    peer_fingerprint: str | None = Field(None, max_length=95)
    totp: str | None = Field(None, max_length=200)


class FunctionIn(BaseModel):
    function: str = Field(max_length=16)
    protocol: str | None = Field(None, max_length=8)
    support: str | None = Field(None, max_length=40)
    size_gib: int | None = Field(None, ge=1, le=1_000_000)
    name: str | None = Field(None, max_length=31)
    retention_days: int | None = Field(None, ge=1, le=1000)
    clients: list[str] = Field(default_factory=list, max_length=64)
    initiators: list[str] = Field(default_factory=list, max_length=64)
    iqn: str | None = Field(None, max_length=223)
    alert_pct: int | None = Field(None, ge=50, le=99)
    passphrase: str | None = Field(None, max_length=1000)
    smb_principals: list[str] = Field(default_factory=list, max_length=16)
    quota_mode: str | None = Field(None, max_length=8)
    reserve_gib: int | None = Field(None, ge=1, le=1_000_000)
    totp: str | None = Field(None, max_length=200)


class ReauthIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


@router.post('/probe')
def probe(b: ProbeIn, _: auth.User = ADMIN):
    if not ks.HOTE.fullmatch(b.host):
        raise HTTPException(400, 'adresse invalide')
    try:
        return {'fingerprint': ks.probe(b.host, b.port)}
    except OSError as e:
        raise HTTPException(400, f'{b.host}:{b.port} injoignable : {e}')


@router.get('/nodes')
def nodes(_: auth.User = READER):
    return {'nodes': ks.liste(), 'functions': {k: v['label'] for k, v in ks.FONCTIONS.items()},
            'recommended': ks.depot_conseille()}


@router.post('/nodes')
def node_add(b: NodeIn, request: Request, u: auth.User = ADMIN):
    """Ajout : le jeton kstore confié est Administrateur, donc session interactive ré-authentifiée (jamais un jeton
    d'API kastel)."""
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        return ks.ajouter(b.model_dump(exclude={'totp'}), u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.get('/nodes/{nid}')
def node_get(nid: str, _: auth.User = READER):
    try:
        return ks.public(ks.get(nid))
    except ks.KstoreError as e:
        return _err(e)


@router.put('/nodes/{nid}')
def node_edit(nid: str, b: NodeEdit, request: Request, u: auth.User = ADMIN):
    """Site et adresse de kastel : sans ré-authentification ; remplacer un jeton ou ré-épingler un certificat : session
    interactive ré-authentifiée."""
    if b.token or b.peer_token or b.fingerprint or b.peer_fingerprint:
        auth.require_reauth(u, b.totp, jetons=False)
    try:
        return ks.modifier(nid, b.model_dump(exclude_none=True, exclude={'totp'}), u.name, _ip(request))
    except (ks.KstoreError, ValueError) as e:
        raise HTTPException(400, str(e))


@router.delete('/nodes/{nid}')
def node_delete(nid: str, request: Request, b: ReauthIn | None = None, u: auth.User = ADMIN):
    auth.require_reauth(u, (b or ReauthIn()).totp)
    try:
        return ks.supprimer(nid, u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.post('/nodes/{nid}/check')
def node_check(nid: str, _: auth.User = OPERATOR):
    try:
        return ks.controler(nid)
    except ks.KstoreError as e:
        return _err(e)


@router.get('/nodes/{nid}/proposal')
def node_proposal(nid: str, _: auth.User = ADMIN):
    try:
        return ks.proposer(nid)
    except ks.KstoreError as e:
        return _err(e)


@router.post('/nodes/{nid}/functions/preview')
def function_preview(nid: str, b: FunctionIn, _: auth.User = ADMIN):
    try:
        return ks.apercu(nid, b.model_dump(exclude={'totp'}))
    except ks.KstoreError as e:
        return _err(e)


@router.post('/nodes/{nid}/functions')
def function_add(nid: str, b: FunctionIn, request: Request, u: auth.User = ADMIN, _op=travaux.OPERATION):
    """Ouvre un partage ou une cible du kstore à des clients : session interactive et preuve d'identité."""
    auth.require_reauth(u, b.totp)
    try:
        return ks.creer_fonction(nid, b.model_dump(exclude={'totp'}), u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.post('/functions/{fid}/repair')
def function_repair(fid: str, request: Request, u: auth.User = ADMIN, _op=travaux.OPERATION):
    try:
        return ks.rejouer(fid, u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.post('/functions/{fid}/remove')
def function_remove(fid: str, b: ReauthIn, request: Request, u: auth.User = ADMIN, _op=travaux.OPERATION):
    """Retrait (changement de fonction guidé) : ré-authentification ; refusé tant que le dépôt a des points, qu'un SLA
    l'utilise ou que la rétention d'un coffre immuable court."""
    auth.require_reauth(u, b.totp)
    try:
        return ks.retirer_fonction_api(fid, u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.post('/functions/{fid}/secret')
@router.post('/functions/{fid}/chap')
def function_secret(fid: str, b: ReauthIn, request: Request, u: auth.User = ADMIN):
    """Secret d'accès à saisir côté hyperviseur : CHAP de la cible iSCSI ou mot de passe SMB du compte de service ;
    ré-authentification en session interactive (jamais un jeton d'API kastel), audité."""
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        return ks.secret_acces(fid, u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)


@router.get('/nodes/{nid}/update')
def node_update(nid: str, _: auth.User = READER):
    try:
        return ks.mise_a_jour(nid)
    except ks.KstoreError as e:
        return _err(e)


@router.post('/nodes/{nid}/update/dry-run')
def node_update_dry_run(nid: str, request: Request, u: auth.User = ADMIN):
    try:
        return ks.essai_maj(nid, u.name, _ip(request))
    except ks.KstoreError as e:
        return _err(e)

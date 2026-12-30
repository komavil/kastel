"""API de la source Proxmox VE (0.4.0) : clusters (jeton API, empreinte du certificat épinglée), nœuds (clé d'hôte
SSH confirmée puis épinglée), inventaire, affectation des SLA (invité, étiquette, pool), cibles de restauration,
restauration de fichiers d'un point de conteneur. Les erreurs PveError (RuntimeError) deviennent des 400."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import auth, db, proxmox, sla

router = APIRouter(prefix='/api/v1/proxmox', tags=['proxmox'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


class ClusterIn(BaseModel):
    name: str | None = Field(None, max_length=64)
    host: str | None = Field(None, max_length=253)
    port: int | None = Field(None, ge=1, le=65535)
    token_id: str | None = Field(None, max_length=200)
    token_secret: str | None = Field(None, max_length=64)
    fingerprint: str | None = Field(None, max_length=95)
    ssh_user: str | None = Field(None, max_length=32)
    ssh_port: int | None = Field(None, ge=1, le=65535)
    work_dir: str | None = Field(None, max_length=200)
    test_bridge: str | None = Field(None, max_length=16)
    transfer_storage: str | None = Field(None, max_length=100)
    totp: str | None = Field(None, max_length=200)


@router.get('/probe')
def probe(host: str, port: int = 8006, _: auth.User = ADMIN):
    if not proxmox.HOTE.fullmatch(host or '') or not 1 <= port <= 65535:
        raise HTTPException(400, 'adresse invalide')
    try:
        return {'fingerprint': proxmox.fetch_fingerprint(host, port)}
    except OSError as e:
        raise HTTPException(400, f'{host}:{port} injoignable : {e}')


@router.get('/ssh-key')
def ssh_key(_: auth.User = READER):
    """Clé publique SSH de l'appliance, à ajouter à /root/.ssh/authorized_keys des nœuds (avec from=)."""
    return {'public_key': proxmox.ssh_public_key()}


@router.get('/clusters')
def clusters(_: auth.User = READER):
    return proxmox.liste()


@router.post('/clusters')
def cluster_add(b: ClusterIn, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp)
    r = proxmox.creer(b.model_dump(exclude={'totp'}), u.name)
    proxmox.refresh_nodes(r['id'])
    return proxmox.public(proxmox.get(r['id']))


@router.get('/clusters/{cid}')
def cluster_get(cid: str, _: auth.User = READER):
    return proxmox.public(proxmox.get(cid))


@router.put('/clusters/{cid}')
def cluster_update(cid: str, b: ClusterIn, u: auth.User = ADMIN):
    """Adresse, empreinte et compte SSH décident de la machine à laquelle kastel confie les VM : preuve d'identité."""
    auth.require_reauth(u, b.totp)
    return proxmox.modifier(cid, b.model_dump(exclude_none=True, exclude={'totp'}), u.name)


@router.delete('/clusters/{cid}')
def cluster_delete(cid: str, u: auth.User = ADMIN):
    proxmox.supprimer(cid, u.name)
    return {'ok': True}


@router.post('/clusters/{cid}/nodes/refresh')
def nodes_refresh(cid: str, _: auth.User = ADMIN):
    return proxmox.refresh_nodes(cid)


class NodeIn(BaseModel):
    ip: str = Field(max_length=64)
    host_fp: str | None = Field(None, max_length=60)
    totp: str | None = Field(None, max_length=200)


@router.post('/clusters/{cid}/nodes/{node}/probe')
def node_probe(cid: str, node: str, b: NodeIn, _: auth.User = ADMIN):
    if not proxmox.NOEUD.fullmatch(node):
        raise HTTPException(400, 'nœud invalide')
    return proxmox.node_probe(cid, node, b.ip)


@router.post('/clusters/{cid}/nodes/{node}/trust')
def node_trust(cid: str, node: str, b: NodeIn, u: auth.User = ADMIN):
    if not proxmox.NOEUD.fullmatch(node) or not proxmox.HOTE.fullmatch(b.ip):
        raise HTTPException(400, 'nœud ou adresse invalide')
    if not b.host_fp or not re.fullmatch(r'^SHA256:[A-Za-z0-9+/]{43}$', b.host_fp):
        raise HTTPException(400, 'empreinte SHA256 de la clé d\'hôte attendue (lire la clé d\'abord)')
    auth.require_reauth(u, b.totp)
    return proxmox.node_trust(cid, node, b.ip, b.host_fp, u.name)


@router.post('/clusters/{cid}/sync')
def cluster_sync(cid: str, _: auth.User = OPERATOR):
    return proxmox.sync(cid)


@router.get('/clusters/{cid}/objects')
def cluster_objects(cid: str, _: auth.User = READER):
    """Pools, étiquettes et invités (affectation des SLA)."""
    return proxmox.pools_and_tags(cid)


@router.get('/clusters/{cid}/targets')
def cluster_targets(cid: str, node: str | None = None, _: auth.User = READER):
    """Nœuds en ligne, stockages (images / rootdir) et ponts réseau (restauration)."""
    if node and not proxmox.NOEUD.fullmatch(node):
        raise HTTPException(400, 'nœud invalide')
    return proxmox.targets(cid, node)


class PveAssignIn(BaseModel):
    sla_id: str | None
    kind: str = Field(pattern=r'^pve-(guest|tag|pool)$')
    ref: str = Field(min_length=1, max_length=200)
    label: str = Field('', max_length=200)


@router.post('/clusters/{cid}/assignments')
def cluster_assign(cid: str, b: PveAssignIn, u: auth.User = OPERATOR):
    """SLA affecté à un invité (vmid), une étiquette ou un pool Proxmox VE ; sla_id null : affectation retirée."""
    proxmox.get(cid)
    if b.kind == 'pve-guest' and not re.fullmatch(r'^\d{1,9}$', b.ref):
        raise HTTPException(400, 'invité : numéro (vmid) attendu')
    if b.kind != 'pve-guest' and not re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}$', b.ref):
        raise HTTPException(400, 'étiquette ou pool invalide')
    sla.assign(b.sla_id, cid, b.kind, b.ref if b.kind != 'pve-tag' else b.ref.lower(), b.label or b.ref, u.name)
    return {'ok': True, 'sync': proxmox.sync(cid)}


@router.get('/clusters/{cid}/assignments')
def cluster_assignments(cid: str, _: auth.User = READER):
    return db.q('SELECT a.*, s.name AS sla_name FROM sla_assignment a JOIN sla s ON s.id = a.sla_id '
                'WHERE a.vcenter_id=? ORDER BY a.kind, a.label', (cid,))


class CtFilesIn(BaseModel):
    paths: list[str] = Field(default_factory=list, max_length=1000)   # vide : tout le conteneur
    target: str | None = Field(None, max_length=100)                   # conteneur cible (uuid) ; vide : d'origine
    destination: str = Field('/', max_length=1000)
    mode: str = 'garder'
    totp: str | None = None


@router.post('/points/{pid}/files')
def ct_files(pid: str, b: CtFilesIn, request: Request, u: auth.User = OPERATOR):
    """Fichiers d'un point de conteneur restaurés dans un conteneur en marche (pct push + extraction)."""
    if not b.paths or b.mode == 'ecraser':
        # jetons admis : restauration lancée par un outil, comme pour un partage ; ne donne ni secret ni accès
        auth.require_reauth(u, b.totp, jetons=True)
    sid = proxmox.submit_ct_files(pid, b.paths, b.target, b.destination, b.mode, u.name)
    db.audit(u.name, _ip(request), 'fichiers.restaurer.demande', pid, {'session': sid, 'chemins': b.paths[:50]})
    return {'session': sid}

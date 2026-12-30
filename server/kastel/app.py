"""API REST (/api/v1, documentée en OpenAPI sur /api/docs) et interface web de kastel."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import socket
import subprocess
import threading
import time

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ksocle import sceau
from ksocle.admin.messages import Refus, langue_requete
from ksocle.appliance import page
from ksocle.coupure import MiddlewareCoupure

from . import (__version__, administration, auth, backup, config, db, engine, fileindex, filerestore, jobs, kstorenodes, mounts,
               partages, repos, restore, retention, sante, scelles, scheduler, sla, socle_kastel,
               travaux, verify, vsphere)

log = logging.getLogger('kastel')
STATIC = os.path.join(os.path.dirname(__file__), 'static')
# Routes de kastel. L'appli servie est `app` (fin du fichier) : ces routes et l'administration commune.
api = FastAPI(title='kastel', version=__version__, docs_url=None, redoc_url=None, openapi_url=None)

# Cache navigateur : Cache-Control no-cache sur /static/*, l'interface du plugin et la page d'entrée (ksocle.cache).
# Sans lui, StaticFiles n'envoie qu'ETag / Last-Modified et un navigateur gardait après une mise à jour l'ancien
# pages/ports.js de la 0.4.0 (« rows is undefined » sur la page Ports) ; revalidation à chaque chargement, 304 rapides.
from ksocle.cache import installer_cache  # noqa: E402  (ksocle figé dans kastel/_vendor, placé par kastel/__init__)
installer_cache(api, prefixes=('/static/', '/plugin/ui/'), pages=('/',))

READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def ip_of(r: Request) -> str:
    return r.client.host if r.client else '?'


def _message(request: Request, e: Exception) -> str:
    return travaux.en_anglais(str(e)) if langue_requete(request.headers, 'fr') == 'en' else str(e)


@api.exception_handler(travaux.EnPause)
async def en_pause(request: Request, e: travaux.EnPause):
    return JSONResponse({'detail': _message(request, e)}, status_code=503, headers={'Retry-After': '120'})


@api.exception_handler(travaux.Occupe)
async def refuse(request: Request, e: travaux.Occupe):
    """Arrêt refusé, avec la raison (travaux en cours tous nommés) ; a_confirmer : l'écran propose une seconde confirmation."""
    return JSONResponse({'detail': _message(request, e), 'a_confirmer': e.a_confirmer}, status_code=409)


@api.exception_handler(RuntimeError)
async def runtime_error(_: Request, e: RuntimeError):
    return JSONResponse({'detail': str(e)}, status_code=400)


@api.exception_handler(ValueError)
async def value_error(_: Request, e: ValueError):
    return JSONResponse({'detail': str(e)}, status_code=400)


@api.exception_handler(Refus)
async def refus(request: Request, e: Refus):
    return JSONResponse(e.corps(langue_requete(request.headers, 'fr')), status_code=e.code)


@api.exception_handler(RequestValidationError)
async def validation_error(_: Request, e: RequestValidationError):
    # jamais la valeur reçue en écho (input) : un mot de passe refusé (trop long, mauvais type) ne doit pas revenir
    # dans la réponse ni dans un journal de mandataire
    return JSONResponse({'detail': [{k: v for k, v in x.items() if k in ('loc', 'msg', 'type')} for x in e.errors()]},
                        status_code=422)


@api.middleware('http')
async def headers(request: Request, call_next):
    r = await call_next(request)
    # système immuable : toute modification réussie déclenche l'enregistrement d'une version signée de la
    # configuration (regroupé, comparé à la dernière version : rien d'écrit si l'export n'a pas changé)
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and r.status_code < 400 \
            and request.url.path.startswith(('/api/v1/', '/plugin/api/')) \
            and not request.url.path.startswith(('/api/v1/auth/', '/api/v1/login', '/api/v1/logout')):
        socle_kastel.signaler_changement()
    r.headers.setdefault('X-Content-Type-Options', 'nosniff')
    r.headers.setdefault('Referrer-Policy', 'same-origin')
    if not request.url.path.startswith('/plugin'):
        r.headers.setdefault('X-Frame-Options', 'DENY')
        r.headers.setdefault('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; "
                                                        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
                                                        "base-uri 'none'")
    if request.url.path.startswith(('/api/', '/plugin/api/')):
        r.headers.setdefault('Cache-Control', 'no-store')      # réponses de l'API jamais gardées par le navigateur
    r.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    return r


def startup():
    travaux.demarrer()                  # restes d'un arrêt brutal
    adm = administration.service()       # accès comparés à la copie du disque système, avant toute connexion
    from . import sqllogs
    sqllogs.purger_travail()
    from . import hyperv
    hyperv.init()
    if os.environ.get('KASTEL_NO_WORKERS') == '1':
        return
    mounts.nettoyer_restes()            # avant la première requête : un point ouvert tout de suite serait pris pour un reste
    adm.demarrer_journaux()
    socle_kastel.demarrer()
    # dépôts et vCenter joints en tâche de fond : un dépôt NFS ou un vCenter injoignable (montage jusqu'à 2 × 120 s)
    # ne doit pas bloquer l'interface ; les sessions démarrent une fois ce préalable fait
    t = threading.Thread(target=_demarrage_fond, name='kastel-demarrage', daemon=True)
    t.start()
    sante.demarrage.append(t)
    t = threading.Thread(target=mounts.reaper, name='kastel-montages', daemon=True)
    t.start()
    sante.fils.append(t)


def _demarrage_fond():
    try:
        repos.mount_all()
    except Exception as e:  # noqa: BLE001 - un dépôt fautif n'empêche pas les sessions de démarrer
        db.alert('error', 'systeme', 'demarrage', f'dépôts non montés au démarrage : {str(e)[:400]}')
    for vc in db.q('SELECT * FROM vcenter'):
        try:
            c = vsphere.Conn(vc)
            try:
                from . import hotadd
                hotadd.cleanup_leftovers(c)
                verify.cleanup_orphans(c)
                from . import pca
                pca.nettoyer_restes(c)
            finally:
                c.close()
        except Exception as e:  # noqa: BLE001 - vCenter injoignable au démarrage : nettoyage au prochain essai
            db.alert('warning', 'vcenter', vc['host'], f'nettoyage au démarrage impossible : {e}')
    from . import proxmox
    for cl in db.q('SELECT * FROM pve_cluster'):
        try:     # invités de test laissés par une session interrompue
            proxmox.cleanup_orphans(cl['id'])
        except Exception as e:  # noqa: BLE001 - Proxmox VE injoignable au démarrage : nettoyage au prochain essai
            db.alert('warning', 'proxmox', cl['host'], f'nettoyage au démarrage impossible : {e}')
    jobs.start()
    scheduler.start()


@api.get('/health')
def health():
    """Public : état du service (kastel/sante.py), 503 si la base ou une tâche de fond ne répond plus."""
    d = sante.defauts()
    r = {'status': 'ko' if d else 'ok', 'ok': not d, 'version': __version__, **({'defauts': d} if d else {})}
    return JSONResponse(r, status_code=503 if d else 200)


# ============================================================================================== compte de l'appelant
@api.get('/api/v1/me')
def me(u: auth.User = READER):
    """Compte de l'appelant : champs du socle commun, et ceux que l'API rendait déjà (sub, name, source, totp…)."""
    a = administration.service().acces
    m = a.moi(u.ident)
    return {**m, **u.as_dict(), 'role_libelle': auth.LIBELLES[u.role], 'oidc': bool(a.methodes()['oidc']),
            'totp': m.get('totp') if u.source == 'local' else False}


# ============================================================================================== tableau de bord
def _vm_summary(v: dict, slas: dict) -> dict:
    r = scheduler.rpo(v['uuid'])
    s = slas.get(v['sla_id'])
    pts = db.one('SELECT COUNT(*) n, COALESCE(SUM(bytes_stored),0) st FROM point WHERE vm_uuid=? AND '
                 'forgotten IS NULL', (v['uuid'],))
    act = jobs.active_for(v['uuid'])
    state = 'non protégée'
    if s:
        lim = s['frequency_hours'] * 3600 * 2
        if v['last_error']:
            state = 'échec'
        elif r['rpo_s'] is None:
            state = 'en attente'
        elif r['rpo_s'] - travaux.temps_de_pause(r['last_created'], time.time()) > lim:
            state = 'RPO dépassé'
        else:
            state = 'protégée'
    return {**v, 'sla_name': s['name'] if s else None, 'frequency_hours': s['frequency_hours'] if s else None,
            **r, 'points': pts['n'], 'stored': pts['st'], 'state': state,
            'active_session': act['id'] if act else None, 'active_kind': act['kind'] if act else None}


@api.get('/api/v1/dashboard')
def dashboard(_: auth.User = READER):
    slas = {s['id']: s for s in db.q('SELECT * FROM sla')}
    vms = [_vm_summary(v, slas) for v in db.q('SELECT * FROM vm WHERE sla_id IS NOT NULL ORDER BY name')]
    now = time.time()
    day = db.q('SELECT state, COUNT(*) n FROM session WHERE created > ? GROUP BY state', (now - 86400,))
    return {
        'version': __version__,
        'vms_total': db.one('SELECT COUNT(*) n FROM vm')['n'],
        'vms_protected': len(vms),
        'states': {k: sum(1 for v in vms if v['state'] == k) for k in
                   ('protégée', 'en attente', 'RPO dépassé', 'échec')},
        'verified': sum(1 for v in vms if v['proven_point']),
        'worst_rpo_s': max((v['rpo_s'] for v in vms if v['rpo_s'] is not None), default=None),
        'worst_proven_rpo_s': max((v['proven_rpo_s'] for v in vms if v['proven_rpo_s'] is not None),
                                  default=None),
        'points': db.one('SELECT COUNT(*) n FROM point WHERE forgotten IS NULL')['n'],
        'bytes_read': db.one('SELECT COALESCE(SUM(bytes_read),0) n FROM point WHERE forgotten IS NULL')['n'],
        'bytes_stored': db.one('SELECT COALESCE(SUM(bytes_stored),0) n FROM point WHERE forgotten IS NULL')['n'],
        'provisioned': db.one('SELECT COALESCE(SUM(provisioned),0) n FROM point WHERE forgotten IS NULL')['n'],
        'sessions_24h': {r['state']: r['n'] for r in day},
        'running': db.q("SELECT id, kind, target_name, progress, started FROM session WHERE state='en cours'"),
        'alerts': db.q('SELECT * FROM alert WHERE acked=0 ORDER BY ts DESC LIMIT 20'),
        'repositories': repos.all_repos(),
        'vms': vms,
        'vcenters': [{k: v[k] for k in ('id', 'host')} for v in db.q('SELECT * FROM vcenter')],
        'slas': len(slas),
        'appbackup': appbackup.resume_tableau(),
    }


@api.get('/api/v1/schema')
def schema(_: auth.User = READER):
    """Valeurs réelles pour le schéma vivant de l'interface (appliance, vCenter, dépôts, réseau de test)."""
    lab = config.LAB_IFACE
    addrs = subprocess.run(['ip', '-4', '-o', 'addr', 'show', 'scope', 'global'], capture_output=True,
                           text=True).stdout
    mgmt = re.findall(r'^\d+: (\S+)\s+inet (\S+)', addrs, re.M)
    last = db.one('SELECT * FROM session WHERE kind=\'sauvegarde\' ORDER BY created DESC LIMIT 1')
    lastt = db.one('SELECT * FROM session WHERE kind=\'test\' ORDER BY created DESC LIMIT 1')
    return {'appliance': {'hostname': socket.gethostname(), 'version': __version__,
                          'addresses': [{'iface': i, 'address': a} for i, a in mgmt if i != lab],
                          'lab_iface': lab},
            'vcenters': [{'host': v['host'], 'scope': json.loads(v['scope'] or '[]')}
                         for v in db.q('SELECT * FROM vcenter')],
            'repositories': [{'name': r['name'], 'server': r['server'], 'export': r['export'],
                              'mounted': r['mounted'], 'free': r['free'], 'total': r['total'],
                              'points': r['points'], 'kstore': kstorenodes.fonction_du_depot(r['id'])}
                             for r in repos.all_repos()],
            'kstore_nodes': kstorenodes.resume_schema(),
            'slas': db.q('SELECT name, frequency_hours, retention_points, test_network FROM sla'),
            'protected': db.one('SELECT COUNT(*) n FROM vm WHERE sla_id IS NOT NULL')['n'],
            'last_backup': last and {k: last[k] for k in ('target_name', 'state', 'created', 'ended')},
            'last_test': lastt and {k: lastt[k] for k in ('target_name', 'state', 'created', 'ended')}}


# ============================================================================================== VM et points
@api.get('/api/v1/vms')
def vms(protected: bool | None = None, q: str = '', _: auth.User = READER):
    slas = {s['id']: s for s in db.q('SELECT * FROM sla')}
    rows = db.q('SELECT * FROM vm ORDER BY name')
    if protected is not None:
        rows = [r for r in rows if bool(r['sla_id']) == protected]
    if q:
        rows = [r for r in rows if q.lower() in r['name'].lower()]
    return [_vm_summary(r, slas) for r in rows[:2000]]


def _vm(uuid: str) -> dict:
    v = db.one('SELECT * FROM vm WHERE uuid=?', (uuid,))
    if not v:
        raise HTTPException(404, 'VM inconnue')
    return v


@api.get('/api/v1/vms/by-moid/{moid}')
def vm_by_moid(moid: str, _: auth.User = READER):
    v = db.one('SELECT * FROM vm WHERE moid=?', (moid,))
    if not v:
        raise HTTPException(404, 'VM inconnue de kastel (hors périmètre ou inventaire à actualiser)')
    return vm_detail(v['uuid'])


def vm_detail(uuid: str) -> dict:
    v = _vm(uuid)
    slas = {s['id']: s for s in db.q('SELECT * FROM sla')}
    out = _vm_summary(v, slas)
    out['points_list'] = [_point_public(p) for p in db.q('SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL '
                                                         'ORDER BY created DESC', (uuid,))]
    out['sessions'] = db.q('SELECT id, kind, state, created, started, ended, progress, error, actor FROM session '
                           "WHERE target IN (?, ?) OR (kind='fichiers' AND target=?) ORDER BY created DESC LIMIT 50",
                           (uuid, f'test:{uuid}', f'fichiers:{uuid}'))
    return out


@api.get('/api/v1/vms/{uuid}')
def vm_get(uuid: str, _: auth.User = READER):
    return vm_detail(uuid)


@api.post('/api/v1/vms/{uuid}/backup')
def vm_backup(uuid: str, request: Request, u: auth.User = OPERATOR):
    v = _vm(uuid)
    if not v['sla_id']:
        raise HTTPException(400, 'VM sans SLA : affecter un SLA d\'abord')
    sid = backup.submit_backup(uuid, u.name, 'manuel')
    db.audit(u.name, ip_of(request), 'vm.sauvegarder', v['name'], {'session': sid})
    return {'session': sid}


def _point_public(p: dict) -> dict:
    m = json.loads(p['manifest'])
    return {k: p[k] for k in ('id', 'vm_uuid', 'vm_name', 'repository_id', 'created', 'kind', 'parent',
                              'consistency', 'bytes_read', 'bytes_stored', 'provisioned', 'verified', 'verified_at',
                              'indexed', 'files', 'session_id')} | {
        'verify_detail': json.loads(p['verify_detail']) if p['verify_detail'] else None,
        'disks': m.get('disks', []), 'vm': {k: (m.get('vm') or {}).get(k) for k in (
            'name', 'guest_id', 'guest_full_name', 'num_cpu', 'memory_mb', 'firmware', 'host', 'datastore', 'nics')},
        'sla': m.get('sla'), 'type': m.get('type', 'vm'), 'share': m.get('share'), 'stats': m.get('stats'),
        'warnings': m.get('warnings'), 'consistency_detail': m.get('consistency_detail')}


@api.get('/api/v1/points')
def points(vm: str | None = None, limit: int = 500, _: auth.User = READER):
    if vm:
        rows = db.q('SELECT * FROM point WHERE vm_uuid=? AND forgotten IS NULL ORDER BY created DESC LIMIT ?',
                    (vm, limit))
    else:
        rows = db.q('SELECT * FROM point WHERE forgotten IS NULL ORDER BY created DESC LIMIT ?', (limit,))
    return [_point_public(p) for p in rows]


def _point(pid: str) -> dict:
    p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (pid,))
    if not p:
        raise HTTPException(404, 'point inconnu')
    return p


def _pas_partage(p: dict) -> None:
    if p['vm_uuid'].startswith('share-'):
        raise HTTPException(400, 'point d\'un partage de fichiers : restauration par /api/v1/shares/points/{id}/…')


@api.get('/api/v1/points/{pid}')
def point_get(pid: str, _: auth.User = READER):
    return _point_public(_point(pid))


class RestoreIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    host: str | None = None
    datastore: str | None = None
    network: str | None = None
    power_on: bool = False
    keep_mac: bool = False
    connect_nics: bool | None = None   # None : déconnectées si la VM d'origine existe encore


@api.post('/api/v1/points/{pid}/restore')
def point_restore(pid: str, b: RestoreIn, request: Request, u: auth.User = OPERATOR):
    p = _point(pid)
    _pas_partage(p)
    sid = restore.submit(pid, b.name, u.name, b.host, b.datastore, b.network, b.power_on, b.keep_mac,
                         b.connect_nics)
    db.audit(u.name, ip_of(request), 'vm.restaurer.demande', p['vm_name'], {'point': pid, 'vers': b.name,
                                                                           'session': sid})
    return {'session': sid}


class TestIn(BaseModel):
    network: str | None = None


@api.post('/api/v1/points/{pid}/test')
def point_test(pid: str, request: Request, b: TestIn | None = None, u: auth.User = OPERATOR):
    p = _point(pid)
    if p['vm_uuid'].startswith('share-'):
        sid = partages.submit_verify(pid, u.name)
    else:
        sid = verify.submit(pid, u.name, b.network if b else None)
    db.audit(u.name, ip_of(request), 'point.tester.demande', p['vm_name'], {'point': pid, 'session': sid})
    return {'session': sid}


class ReauthIn(BaseModel):
    totp: str | None = None


@api.post('/api/v1/points/{pid}/delete')
def point_delete(pid: str, b: ReauthIn, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp)
    retention.forget_point(pid, u.name)
    return {'ok': True}


# ============================================================================================== fichiers
@api.post('/api/v1/points/{pid}/mount')
def point_mount(pid: str, u: auth.User = OPERATOR):
    p = _point(pid)
    _pas_partage(p)
    if json.loads(p['manifest']).get('type') == 'pve-ct':
        raise HTTPException(400, 'point de conteneur : fichiers par /api/v1/shares/points/{id}/ls (sans montage)')
    try:
        s = mounts.open_point(pid, u.name)
    except mounts.MountError as e:
        raise HTTPException(400, str(e))
    return mounts.public(s)


@api.get('/api/v1/mounts')
def mounts_list(_: auth.User = OPERATOR):
    return mounts.list_sessions()


@api.get('/api/v1/mounts/{mid}')
def mount_get(mid: str, _: auth.User = OPERATOR):
    try:
        s = mounts.get(mid)
        out = mounts.public(s)
        out['guest_roots'] = filerestore.guest_roots(s)
        return out
    except mounts.MountError as e:
        raise HTTPException(404, str(e))


@api.delete('/api/v1/mounts/{mid}')
def mount_close(mid: str, _: auth.User = OPERATOR):
    mounts.close(mid)
    return {'ok': True}


@api.get('/api/v1/mounts/{mid}/ls')
def mount_ls(mid: str, vol: str, path: str = '/', _: auth.User = OPERATOR):
    try:
        return filerestore.list_dir(mid, vol, path)
    except mounts.MountError as e:
        raise HTTPException(404, str(e))


@api.get('/api/v1/mounts/{mid}/preview')
def mount_preview(mid: str, vol: str, path: str, _: auth.User = OPERATOR):
    try:
        return filerestore.preview(mid, vol, path)
    except mounts.MountError as e:
        raise HTTPException(404, str(e))


class DownloadIn(BaseModel):
    volume: str
    paths: list[str] = Field(min_length=1, max_length=1000)
    format: str = 'zip'


@api.post('/api/v1/mounts/{mid}/download')
def mount_download(mid: str, b: DownloadIn, u: auth.User = OPERATOR):
    tok = filerestore.create_link(mid, b.volume, b.paths, b.format, u.name)
    return {'url': f'/dl/{tok}', 'expires_in': filerestore.LINK_TTL}


@api.get('/dl/{tok}')
def download(tok: str):
    try:
        l = filerestore.link(tok)
        s = mounts.get(l['mid'])
    except mounts.MountError as e:
        raise HTTPException(404, str(e))
    base = re.sub(r'[^A-Za-z0-9._-]', '_', f'{s["vm_name"]}-{s["point_id"]}')
    ext = 'zip' if l['fmt'] == 'zip' else 'tar.gz'
    travail = travaux.ouvrir('telechargement')       # annoncé : une bascule attend la fin, tant que des octets partent
    return filerestore.Archive(s, l, travail.fermer, travail.avance, media_type='application/zip' if ext == 'zip' else 'application/gzip',
                               headers={'Content-Disposition': f'attachment; filename="{base}.{ext}"'})


class FileRestoreIn(BaseModel):
    volume: str
    paths: list[str] = Field(min_length=1, max_length=1000)
    target_vm: str | None = None
    destination: str | None = None
    mode: str = 'garder'
    # requis, sauf VM Linux sous Hyper-V (copie par le service invité) et VM Proxmox VE (agent QEMU)
    guest_user: str = Field('', max_length=200)
    guest_password: str = Field('', max_length=500)


@api.post('/api/v1/mounts/{mid}/restore')
def mount_restore(mid: str, b: FileRestoreIn, request: Request, u: auth.User = OPERATOR):
    sid = filerestore.submit_to_vm(mid, b.volume, b.paths, b.target_vm, b.destination, b.mode, b.guest_user,
                                   b.guest_password, u.name)
    db.audit(u.name, ip_of(request), 'fichiers.restaurer.demande', mid, {'session': sid, 'chemins': b.paths[:50]})
    return {'session': sid}


@api.get('/api/v1/search')
def search(q: str, vm: str | None = None, mtime_from: int | None = None, mtime_to: int | None = None,
           size_min: int | None = None, size_max: int | None = None, point_from: int | None = None,
           point_to: int | None = None, kind: str | None = None, limit: int = Query(200, le=1000),
           _: auth.User = READER):
    return fileindex.search(q, vm, mtime_from, mtime_to, size_min, size_max, point_from, point_to, kind, limit)


@api.post('/api/v1/points/{pid}/reindex')
def point_reindex(pid: str, u: auth.User = OPERATOR):
    p = _point(pid)
    files_point = p['vm_uuid'].startswith('share-') or json.loads(p['manifest']).get('type') == 'pve-ct'
    with travaux.en_cours('index'):
        n = partages.indexer(pid) if files_point else fileindex.index_point(pid)
    db.audit(u.name, '-', 'point.indexer', pid, {'entrees': n})
    return {'files': n}


# ============================================================================================== partages de fichiers
class ShareIn(BaseModel):
    name: str | None = Field(None, max_length=64)
    protocol: str | None = None
    server: str | None = Field(None, max_length=253)
    path: str | None = Field(None, max_length=1000)
    version: str | None = None
    username: str | None = Field(None, max_length=104)
    domain: str | None = Field(None, max_length=255)
    password: str | None = Field(None, max_length=500)
    include: list[str] | None = Field(None, max_length=100)
    exclude: list[str] | None = Field(None, max_length=100)
    consistency: str | None = None
    sla_id: str | None = None
    options: str | None = Field(None, max_length=300)


def _share_err(fn, *a):
    try:
        return fn(*a)
    except partages.ShareError as e:
        raise HTTPException(400, str(e))


@api.get('/api/v1/shares')
def shares_list(_: auth.User = READER):
    return partages.liste()


@api.post('/api/v1/shares')
def share_add(b: ShareIn, u: auth.User = ADMIN):
    return _share_err(partages.creer, b.model_dump(), u.name)


@api.get('/api/v1/shares/{sid}')
def share_get(sid: str, _: auth.User = READER):
    return _share_err(lambda: partages.public(partages.get(sid)))


@api.put('/api/v1/shares/{sid}')
def share_update(sid: str, b: ShareIn, u: auth.User = ADMIN):
    return _share_err(partages.modifier, sid, b.model_dump(), u.name)


@api.delete('/api/v1/shares/{sid}')
def share_delete(sid: str, u: auth.User = ADMIN):
    _share_err(partages.supprimer, sid, u.name)
    return {'ok': True}


@api.post('/api/v1/shares/{sid}/test')
def share_test(sid: str, u: auth.User = OPERATOR):
    try:
        out = partages.tester(sid)
    except (partages.ShareError, OSError, subprocess.SubprocessError) as e:
        out = {'ok': False, 'error': str(e)}
    db.audit(u.name, '-', 'share.test', sid, {'ok': out['ok']}, result='ok' if out['ok'] else 'échec')
    return out


@api.post('/api/v1/shares/{sid}/backup')
def share_backup(sid: str, request: Request, u: auth.User = OPERATOR):
    r = _share_err(partages.get, sid)
    s = _share_err(partages.submit_backup, sid, u.name, 'manuel')
    db.audit(u.name, ip_of(request), 'share.backup', r['name'], {'session': s})
    return {'session': s}


@api.get('/api/v1/shares/points/{pid}/ls')
def share_ls(pid: str, path: str = '', _: auth.User = OPERATOR):
    try:
        return partages.parcourir(pid, path)
    except (partages.ShareError, engine.EngineError) as e:
        raise HTTPException(400, str(e))


class ShareRestoreIn(BaseModel):
    paths: list[str] = Field(default_factory=list, max_length=1000)   # vide : partage complet
    target: str = 'origine'                                            # origine | autre
    share_id: str | None = None
    destination: str = Field('', max_length=1000)
    overwrite: bool = False
    totp: str | None = None


@api.post('/api/v1/shares/points/{pid}/restore')
def share_restore(pid: str, b: ShareRestoreIn, request: Request, u: auth.User = OPERATOR):
    if not b.paths or b.overwrite:
        # partage complet ou écrasement. Jetons admis : restauration lancée par un outil (comme depuis la première version) ;
        # ne donne ni secret ni accès, et les points ne sont pas touchés
        auth.require_reauth(u, b.totp, jetons=True)
    s = _share_err(partages.submit_restore, pid, b.paths, b.target, b.share_id, b.destination, b.overwrite, u.name)
    db.audit(u.name, ip_of(request), 'share.restore.demande', pid,
             {'paths': b.paths[:20], 'target': b.target, 'share': b.share_id, 'overwrite': b.overwrite, 'session': s})
    return {'session': s}


class ShareDownloadIn(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=1000)


@api.post('/api/v1/shares/points/{pid}/download')
def share_download(pid: str, b: ShareDownloadIn, u: auth.User = OPERATOR):
    tok = _share_err(partages.creer_lien, pid, b.paths, u.name)
    return {'url': f'/dl/partage/{tok}', 'expires_in': partages.LIEN_TTL}


@api.get('/dl/partage/{tok}')
def share_dl(tok: str):
    import shutil
    with travaux.en_cours('telechargement'):             # préparation : le moteur extrait les fichiers
        try:
            f, nom, mime, tmp = partages.preparer(tok)
        except (partages.ShareError, engine.EngineError) as e:
            raise HTTPException(404, str(e))
        return travaux.Fichier(f, media_type=mime, filename=nom, apres=lambda: shutil.rmtree(tmp, ignore_errors=True))


# ============================================================================================== sessions, alertes
@api.get('/api/v1/sessions')
def sessions(kind: str | None = None, state: str | None = None, limit: int = Query(200, le=2000),
             _: auth.User = READER):
    where, args = [], []
    if kind:
        where.append('kind=?')
        args.append(kind)
    if state:
        where.append('state=?')
        args.append(state)
    w = ('WHERE ' + ' AND '.join(where)) if where else ''
    return db.q(f'SELECT id, kind, target, target_name, actor, state, progress, created, started, ended, error, '
                f'result FROM session {w} ORDER BY created DESC LIMIT ?', args + [limit])


@api.get('/api/v1/sessions/{sid}')
def session_get(sid: str, _: auth.User = READER):
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    if not s:
        raise HTTPException(404, 'session inconnue')
    s['params'] = {k: v for k, v in json.loads(s['params']).items() if k != 'guest_password'}
    s['result'] = json.loads(s['result'] or '{}')
    return s


@api.post('/api/v1/sessions/{sid}/cancel')
def session_cancel(sid: str, request: Request, u: auth.User = OPERATOR):
    ok = jobs.cancel(sid)
    db.audit(u.name, ip_of(request), 'session.annuler', sid, result='ok' if ok else 'sans effet')
    return {'ok': ok}


def _alertes(tout: bool) -> list[dict]:
    return db.q('SELECT * FROM alert ' + ('' if tout else 'WHERE acked=0 ') + 'ORDER BY ts DESC LIMIT 500')


@api.get('/api/v1/alerts')
def alerts(all: bool = False, u: auth.User = READER):
    """Jeton d'API : alertes de kastel. Session : réglages et problèmes de la page Alertes e-mail (administrateur)."""
    if u.source == 'token':
        return _alertes(all)
    if not u.can('admin'):
        raise HTTPException(403, f'droit insuffisant (requis : {auth.LIBELLES["admin"]})')
    return administration.service().alertes.publique()


@api.get('/api/v1/alerts/list')
def alerts_list(all: bool = False, _: auth.User = READER):
    return {'alerts': _alertes(all), 'min_level': administration.niveau_minimal()}


@api.get('/api/v1/alerts/email')
def alerts_email(_: auth.User = ADMIN):
    return administration.alertes_en()


class NiveauIn(BaseModel):
    min_level: str = Field(pattern=r'^(info|warning|error)$')


@api.put('/api/v1/alerts/level')
def alerts_level(b: NiveauIn, u: auth.User = ADMIN):
    """Niveau à partir duquel une alerte de kastel part par e-mail."""
    db.set_setting('alerts_min_level', b.min_level)
    db.audit(u.name, u.ip, 'alertes.niveau', b.min_level)
    return b


@api.post('/api/v1/alerts/{aid}/ack')
def alert_ack(aid: int, u: auth.User = OPERATOR):
    db.x('UPDATE alert SET acked=1 WHERE id=?', (aid,))
    db.audit(u.name, '-', 'alerte.acquitter', str(aid))
    return {'ok': True}


@api.get('/api/v1/audit')
def audit_list(u: auth.User = READER, limit: int = Query(500, le=5000), limite: int = Query(200, ge=1, le=1000), filtre: str = '',
               q: str = Query('', max_length=100), avant_id: int | None = None):
    """Jeton d'API : liste au format d'avant (`limit`). Session : page Audit (filtre, recherche, pages)."""
    if u.source == 'token':
        return administration.audit_en(limit)
    return administration.service().audit.lister(filtre, limite, avant_id, q)


@api.get('/api/v1/audit/verify')
def audit_verify(_: auth.User = READER):
    return db.audit_verify()


# ============================================================================================== SLA
class SlaIn(BaseModel):
    name: str
    frequency_hours: int = 24
    retention_points: int = 14
    retention_days: int = 0
    repository_id: str
    window_start: str | None = None
    verify_every_days: int = 1
    test_network: str | None = None
    quiesce: bool | None = None          # ancienne case (0.3) : False = cohérence applicative désactivée
    index_files: bool = True
    enabled: bool = True
    # traitement invité (coherence.py) ; None = inchangé
    app_consistency: str | None = None
    vss_type: str | None = None
    truncate_sql: bool | None = None
    quiesce_timeout_min: int | None = None
    pre_script_windows: str | None = Field(None, max_length=65536)
    post_script_windows: str | None = Field(None, max_length=65536)
    pre_script_linux: str | None = Field(None, max_length=65536)
    post_script_linux: str | None = Field(None, max_length=65536)
    script_timeout_s: int | None = None
    script_failure: str | None = None
    guest_user_windows: str | None = Field(None, max_length=104)
    guest_user_linux: str | None = Field(None, max_length=104)
    guest_password_windows: str | None = Field(None, max_length=500)   # '' = effacer
    guest_password_linux: str | None = Field(None, max_length=500)
    guest_shared: bool | None = None     # compte du SLA envoyé aux VM sans identifiant invité propre
    sql_logs: bool | None = None
    sql_log_minutes: int | None = Field(None, ge=5, le=60)
    sql_log_retention_days: int | None = Field(None, ge=1, le=365)
    sql_base_every_days: int | None = Field(None, ge=1, le=31)


@api.get('/api/v1/slas')
def slas(_: auth.User = READER):
    out = []
    for s in db.q('SELECT * FROM sla ORDER BY name'):
        s = sla.public(s)
        s['assignments'] = db.q('SELECT * FROM sla_assignment WHERE sla_id=?', (s['id'],))
        s['vms'] = db.one('SELECT COUNT(*) n FROM vm WHERE sla_id=?', (s['id'],))['n']
        out.append(s)
    return out


@api.post('/api/v1/slas')
def sla_create(b: SlaIn, u: auth.User = ADMIN):
    return {'id': sla.create(b.model_dump(), u.name)}


@api.put('/api/v1/slas/{sid}')
def sla_update(sid: str, b: SlaIn, u: auth.User = ADMIN):
    sla.update(sid, b.model_dump(), u.name)
    return {'ok': True}


@api.delete('/api/v1/slas/{sid}')
def sla_delete(sid: str, u: auth.User = ADMIN):
    sla.delete(sid, u.name)
    return {'ok': True}


class AssignIn(BaseModel):
    sla_id: str | None
    vcenter_id: str
    kind: str
    ref: str
    label: str = ''


@api.post('/api/v1/assignments')
def assign(b: AssignIn, u: auth.User = OPERATOR):
    if not db.one('SELECT 1 FROM vcenter WHERE id=?', (b.vcenter_id,)):
        raise HTTPException(404, 'vCenter inconnu')
    sla.assign(b.sla_id, b.vcenter_id, b.kind, b.ref, b.label or b.ref, u.name)
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (b.vcenter_id,))
    r = sla.sync(vc)
    from . import reprise
    reprise.appliquer_exceptions(u.name)        # exceptions de niveau (module Reprise) gardées après l'inventaire
    return {'ok': True, 'sync': r}


@api.get('/api/v1/assignments')
def assignments(_: auth.User = READER):
    return db.q('SELECT a.*, s.name AS sla_name FROM sla_assignment a JOIN sla s ON s.id = a.sla_id ORDER BY label')


# ============================================================================================== vCenter
class VcIn(BaseModel):
    host: str = Field(pattern=r'^[A-Za-z0-9.:-]{1,253}$')
    username: str = Field(max_length=200)
    password: str = Field(max_length=500)
    thumbprint: str = Field(pattern=r'^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$')
    scope: list[str] = Field(default_factory=list, max_length=100)
    totp: str | None = Field(None, max_length=200)


@api.get('/api/v1/vcenters/probe')
def vc_probe(host: str, _: auth.User = ADMIN):
    if not re.fullmatch(r'^[A-Za-z0-9.:-]{1,253}$', host):
        raise HTTPException(400, 'adresse invalide')
    try:
        fp, pem = vsphere.fetch_thumbprint(host)
    except OSError as e:
        raise HTTPException(400, f'{host} injoignable : {e}')
    return {'thumbprint': fp, 'pem': pem}


@api.get('/api/v1/vcenters')
def vcenters(_: auth.User = READER):
    out = []
    for v in db.q('SELECT * FROM vcenter ORDER BY host'):
        v['scope'] = json.loads(v['scope'] or '[]')
        v['vms'] = db.one('SELECT COUNT(*) n FROM vm WHERE vcenter_id=?', (v['id'],))['n']
        out.append(v)
    return out


@api.post('/api/v1/vcenters')
def vc_add(b: VcIn, u: auth.User = ADMIN):
    """Le vCenter ajouté ouvre une session à ses utilisateurs par le plugin : session interactive et preuve d'identité."""
    auth.require_reauth(u, b.totp)
    if db.one('SELECT 1 FROM vcenter WHERE host=?', (b.host,)):
        raise HTTPException(409, 'vCenter déjà enregistré')
    vid = db.new_id('v')
    tp = b.thumbprint.upper()
    db.write_secret(f'vcenter-{vid}', b.password)
    vc = {'id': vid, 'host': b.host, 'username': b.username, 'thumbprint': tp, 'scope': json.dumps(b.scope)}
    try:
        c = vsphere.Conn(vc)
        try:
            iu = c.content.about.instanceUuid
            dcs = {dc.name for dc in c.view(vsphere.vim.Datacenter)}
        finally:
            c.close()
    except vsphere.VsphereError as e:
        db.delete_secret(f'vcenter-{vid}')
        raise HTTPException(400, str(e))
    unknown = set(b.scope) - dcs
    if unknown:
        db.delete_secret(f'vcenter-{vid}')
        raise HTTPException(400, f'centre(s) de données inconnu(s) : {", ".join(sorted(unknown))}')
    db.x('INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, scope, created) VALUES(?,?,?,?,?,?,?)',
         (vid, b.host, b.username, tp, iu, json.dumps(b.scope), int(time.time())))
    db.audit(u.name, '-', 'vcenter.ajouter', b.host, {'compte': b.username, 'perimetre': b.scope})
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vid,))
    return {'id': vid, 'sync': sla.sync(vc)}


class VcScopeIn(BaseModel):
    scope: list[str] = Field(default_factory=list, max_length=100)


@api.put('/api/v1/vcenters/{vid}/scope')
def vc_scope(vid: str, b: VcScopeIn, u: auth.User = ADMIN):
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vid,))
    if not vc:
        raise HTTPException(404, 'vCenter inconnu')
    db.x('UPDATE vcenter SET scope=? WHERE id=?', (json.dumps(b.scope), vid))
    db.audit(u.name, '-', 'vcenter.perimetre', vc['host'], {'perimetre': b.scope})
    return {'sync': sla.sync(db.one('SELECT * FROM vcenter WHERE id=?', (vid,)))}


@api.delete('/api/v1/vcenters/{vid}')
def vc_delete(vid: str, u: auth.User = ADMIN):
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vid,))
    if not vc:
        raise HTTPException(404, 'vCenter inconnu')
    db.x('DELETE FROM sla_assignment WHERE vcenter_id=?', (vid,))
    db.x('DELETE FROM vm WHERE vcenter_id=?', (vid,))
    db.x('DELETE FROM vcenter WHERE id=?', (vid,))
    db.delete_secret(f'vcenter-{vid}')
    db.audit(u.name, '-', 'vcenter.retirer', vc['host'])
    return {'ok': True}


@api.post('/api/v1/vcenters/{vid}/sync')
def vc_sync(vid: str, _: auth.User = OPERATOR):
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vid,))
    if not vc:
        raise HTTPException(404, 'vCenter inconnu')
    return sla.sync(vc)


def _with_vc(vid: str, fn):
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vid,))
    if not vc:
        raise HTTPException(404, 'vCenter inconnu')
    c = vsphere.Conn(vc)
    try:
        return fn(c, vc)
    finally:
        c.close()


@api.get('/api/v1/vcenters/{vid}/folders')
def vc_folders(vid: str, _: auth.User = READER):
    def f(c, vc):
        scope = set(json.loads(vc['scope'] or '[]'))
        return [x for x in c.folders() if not scope or x['path'].split('/')[0] in scope]
    return _with_vc(vid, f)


@api.get('/api/v1/vcenters/{vid}/pools')
def vc_pools(vid: str, _: auth.User = READER):
    """Pools de ressources et vApp (affectation d'un niveau par pool ; le pool racine vaut pour le cluster)."""
    def f(c, vc):
        scope = set(json.loads(vc['scope'] or '[]'))
        return [x for x in c.resource_pools() if not scope or x['path'].split('/')[0] in scope]
    return _with_vc(vid, f)


@api.get('/api/v1/vcenters/{vid}/tags')
def vc_tags(vid: str, _: auth.User = READER):
    return _with_vc(vid, lambda c, vc: c.tags())


@api.get('/api/v1/vcenters/{vid}/hosts')
def vc_hosts(vid: str, _: auth.User = READER):
    def f(c, vc):
        scope = set(json.loads(vc['scope'] or '[]'))
        out = []
        for dc in c.view(vsphere.vim.Datacenter):
            if scope and dc.name not in scope:
                continue
            for h in c.view(vsphere.vim.HostSystem, dc.hostFolder):
                if h.runtime.connectionState != 'connected':
                    continue
                out.append({'name': h.name, 'datacenter': dc.name,
                            'datastores': [{'name': d.name, 'free': d.summary.freeSpace,
                                            'capacity': d.summary.capacity} for d in h.datastore
                                           if d.summary.accessible],
                            'networks': sorted({n.name for n in h.network})})
        return out
    return _with_vc(vid, f)


# ============================================================================================== dépôts
class RepoIn(BaseModel):
    name: str
    server: str
    export: str
    passphrase: str | None = None
    options: str = ''


@api.get('/api/v1/repositories')
def repositories(_: auth.User = READER):
    # dépôt créé par une fonction de nœud kstore (0.6.2) : nœud et fonction
    return [dict(r, kstore=kstorenodes.fonction_du_depot(r['id'])) for r in repos.all_repos()]


@api.post('/api/v1/repositories')
def repo_add(b: RepoIn, u: auth.User = ADMIN, _op=travaux.OPERATION):
    try:
        return repos.create(b.name, b.server, b.export, b.passphrase, b.options, u.name)
    except (repos.RepoError, engine.EngineError) as e:
        raise HTTPException(400, str(e))


@api.post('/api/v1/repositories/{rid}/check')
def repo_check(rid: str, read_data: bool = False, u: auth.User = OPERATOR):
    r = repos.get(rid)
    args = ['check'] + (['--read-data'] if read_data else [])
    with travaux.en_cours('controle'):
        repos.mount(r)
        try:
            out = engine.run(r, args)
            ok = True
        except engine.EngineError as e:
            out, ok = {'error': str(e)}, False
    db.audit(u.name, '-', 'depot.verifier', r['name'], {'lecture': read_data}, result='ok' if ok else 'incohérent')
    return {'ok': ok, 'result': out}


@api.post('/api/v1/repositories/{rid}/key')
def repo_key(rid: str, b: ReauthIn, u: auth.User = ADMIN):
    """Clé brute du dépôt (outil de restauration autonome) ; ré-authentification exigée, audité."""
    auth.require_reauth(u, b.totp)
    r = repos.get(rid)
    from .backup import _tmpfile
    out = _tmpfile('')
    try:
        os.unlink(out)
        engine.run(r, ['repo', 'export-key', '--out', out])
        key = open(out).read()
    finally:
        if os.path.exists(out):
            os.unlink(out)
    db.audit(u.name, '-', 'depot.exporter_cle', r['name'])
    return Response(key, media_type='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename="kastel-{r["name"]}.key"'})


# ============================================================================================== lectures d'avant
# Comptes, jetons, accès et réglages se changent dans l'administration commune (/api/v1/access, /api/v1/logs…). Ces lectures
# gardent leur adresse et leur format pour les scripts qui appellent l'API avec un jeton.
@api.get('/api/v1/users')
def users(_: auth.User = ADMIN):
    return administration.comptes_en()


@api.get('/api/v1/tokens')
def tokens(_: auth.User = ADMIN):
    return administration.jetons_en()


@api.get('/api/v1/settings')
def settings(_: auth.User = ADMIN):
    return {'oidc': administration.oidc_en(), 'oidc_secret_set': bool(administration.secret('oidc-client-secret')),
            'syslog': administration.syslog_en(), 'tag_sync': db.get_setting('tag_sync', True)}


@api.get('/api/v1/logs/syslog')
def logs_syslog(u: auth.User = ADMIN):
    if u.source != 'token':
        return administration.service().journaux.publique()
    return administration.syslog_en() or {'host': '', 'port': 514, 'protocol': 'udp'}


# ============================================================================================== réglages
class TagSyncIn(BaseModel):
    enabled: bool


@api.put('/api/v1/settings/tag-sync')
def settings_tags(b: TagSyncIn, u: auth.User = ADMIN):
    db.set_setting('tag_sync', b.enabled)
    db.audit(u.name, '-', 'reglages.etiquettes', str(b.enabled))
    return {'ok': True}


# ============================================================================================== système
@api.get('/api/v1/system')
def system(_: auth.User = READER):
    from . import about, systeme
    return {**systeme.info(), 'engine': about.engine_version()}


# ============================================================================================== système (suite)
class HostIn(BaseModel):
    hostname: str | None = Field(None, max_length=63)
    timezone: str | None = Field(None, max_length=64)
    ntp: list[str] | None = None
    totp: str | None = Field(None, max_length=200)


class NetworkIn(BaseModel):
    mode: str = 'dhcp'
    address: str | None = Field(None, max_length=43)
    gateway: str | None = Field(None, max_length=39)
    dns: list[str] = Field(default_factory=list)
    domain: str | None = Field(None, max_length=200)
    totp: str | None = Field(None, max_length=200)


class TlsIn(BaseModel):
    certificate: str = Field(max_length=100000)
    key: str = Field(max_length=20000)
    totp: str | None = Field(None, max_length=200)


class PreuveIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


class PowerIn(BaseModel):
    action: str
    totp: str | None = None
    forcer: bool = False                 # seconde confirmation : les travaux en cours sont interrompus


@api.put('/api/v1/system/host')
def system_host(b: HostIn, u: auth.User = ADMIN):
    """Le serveur de temps décide de l'heure, donc des expirations et des rétentions : preuve d'identité."""
    from . import systeme
    auth.require_reauth(u, b.totp)
    return systeme.poser_machine(b.hostname, b.timezone, b.ntp, u.name)


@api.put('/api/v1/system/network')
def system_network(b: NetworkIn, u: auth.User = ADMIN):
    from . import systeme
    auth.require_reauth(u, b.totp)
    return systeme.poser_reseau(b.model_dump(exclude={'totp'}), u.name)


@api.get('/api/v1/system/tls')
def system_tls(_: auth.User = READER):
    from . import systeme
    return systeme.certificat()


@api.put('/api/v1/system/tls')
def system_tls_set(b: TlsIn, u: auth.User = ADMIN):
    from . import systeme
    auth.require_reauth(u, b.totp)
    return systeme.importer_certificat(b.certificate, b.key, u.name)


@api.post('/api/v1/system/tls/selfsigned')
def system_tls_selfsigned(b: PreuveIn | None = None, u: auth.User = ADMIN):
    from . import systeme
    auth.require_reauth(u, b.totp if b else None)
    return systeme.regenerer_certificat(u.name)


@api.post('/api/v1/system/power')
def system_power(b: PowerIn, u: auth.User = ADMIN):
    from . import systeme
    if b.action in ('reboot', 'poweroff') and not travaux.en_pause():      # dit avant d'user la preuve, revérifié après
        travaux.libre(travaux.A_CONFIRMER, confirmable=True, forcer=b.forcer)
    auth.require_reauth(u, b.totp)
    return systeme.alimentation(b.action, u.name, b.forcer)


# ============================================================================================== mises à jour
@api.get('/api/v1/updates')
def updates(_: auth.User = READER):
    from . import about
    imm = socle_kastel.actif()
    return {'version': __version__, 'engine': about.engine_version(), 
            'sources': ['docker'] if config.CONTENEUR else ['image'], 'immutable': imm,
            'container': config.CONTENEUR, 'command': config.COMMANDE_MAJ_CONTENEUR if config.CONTENEUR else None,
            'releases': about.SOURCE_DEFAUT + '/releases'}


@api.post('/api/v1/updates/check')
def updates_check(_: auth.User = READER):
    """Dernière version publiée (releases GitHub publiques) ; l'appliance sans accès Internet le dit, sans erreur."""
    import json as _json
    import urllib.request
    from . import about
    m = re.match(r'^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/?$', about.SOURCE_DEFAUT)
    try:
        req = urllib.request.Request(f'https://api.github.com/repos/{m.group(1)}/releases/latest',
                                     headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'kastel'})
        with urllib.request.urlopen(req, timeout=6) as r:
            tag = str(_json.load(r).get('tag_name') or '').lstrip('v')
    except (OSError, ValueError) as e:
        return {'latest': None, 'error': f'releases injoignables : {e}'}
    cle = lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r'[.-]', v)[:3]]  # noqa: E731
    return {'latest': tag, 'newer': bool(tag) and cle(tag) > cle(__version__), 'current': __version__}


# ============================================================================================== modules
# (routeurs des modules : fichier de configuration, plugin du vSphere Client)
# routeurs-modules
from . import configfile  # noqa: E402
api.include_router(configfile.router)
from . import appbackup  # noqa: E402
api.include_router(appbackup.router)
api.include_router(appbackup.setup_router)
api.include_router(appbackup.assistant_router)
from . import hyperv_api  # noqa: E402 - routes Hyper-V (agents d'hôte)
api.include_router(hyperv_api.router)
from . import plugin  # noqa: E402
api.include_router(plugin.router)
from . import about  # noqa: E402
api.include_router(about.router)
from . import proxmox_api  # noqa: E402
api.include_router(proxmox_api.router)
from . import kstore_api  # noqa: E402  (nœuds kstore, 0.6.2)
api.include_router(kstore_api.router)
from . import reprise_api  # noqa: E402  (module Reprise, 0.6.2)
api.include_router(reprise_api.router)
from . import sql_api  # noqa: E402  (identifiants invités par VM, journaux SQL Server)
api.include_router(sql_api.router)
from . import retours_api  # noqa: E402  (retours de compatibilité anonymes, avec consentement)
api.include_router(retours_api.router)
# sessions de la copie hors site, de la réplique PCA et du retour d'adresse : enregistrées au démarrage
from . import horssite, pca, reip  # noqa: E402,F401
from . import bandes_api  # noqa: E402  (copie sur bandes LTO : bandothèques, cartouches, restauration)
api.include_router(bandes_api.router)
from . import infra_sauvegarde  # noqa: E402  (Infrastructure de sauvegarde : schéma généré, 0.6.2)
api.include_router(infra_sauvegarde.router)
from . import annuaire_api  # noqa: E402  (Active Directory : DC, journal continu, reprise de forêt)
api.include_router(annuaire_api.router)


# ============================================================================================== interface
if os.path.isdir(STATIC):
    @api.get('/static/ports-view.js')
    def ports_view():
        """Composant Ports commun : fichier de ksocle (bibliothèque commune figée dans kastel/_vendor)."""
        import ksocle
        return FileResponse(os.path.join(ksocle.chemin_web(), 'ports-view.js'), media_type='text/javascript')

    # interface de l'administration commune (copie figée kastel/_vendor), servie telle quelle. Liste fermée : aucun autre
    # fichier de web/socle/ n'est exposé.
    _SOCLE_WEB = {**{f'{n}.js': 'text/javascript' for n in ('prefs', 'langue', 'noyau', 'i18n', 'aide', 'setup', 'socle', 'voies', 'coquille')},
                  **{f'{n}.css': 'text/css' for n in ('socle', 'aide', 'setup', 'coquille')}}

    @api.get('/static/socle/{nom}')
    def socle_web(nom: str):
        """Fichier web/socle/ de ksocle (liste fermée)."""
        if nom not in _SOCLE_WEB:
            raise HTTPException(404, 'introuvable')
        import ksocle
        return FileResponse(os.path.join(ksocle.chemin_web(), 'socle', nom), media_type=_SOCLE_WEB[nom])

    @api.get('/static/charte.css')
    def charte():
        import ksocle
        return FileResponse(os.path.join(ksocle.chemin_web(), 'charte', 'charte.css'), media_type='text/css')

    api.mount('/static', StaticFiles(directory=STATIC), name='static')


@api.get('/', response_class=HTMLResponse)
def index():
    p = os.path.join(STATIC, 'index.html')
    if not os.path.exists(p):
        raise HTTPException(404, 'interface absente')
    return FileResponse(p, headers={'Cache-Control': 'no-cache'})


# ============================================================================================== appli servie
# Canaux des machines : le plugin (session de l'utilisateur du vSphere Client dans ses en-têtes) et les agents Hyper-V (jeton de
# l'agent) s'authentifient dans leurs routes. Ni l'identité, ni l'en-tête des écritures, ni les en-têtes de cadre de
# l'administration commune ne les concernent.
MACHINES = ('/plugin/', '/api/v1/hyperv/agent/')


def toutes_les_routes(routeur) -> list[APIRoute]:
    """Routes de kastel, routeurs inclus (tous sans préfixe d'inclusion) : FastAPI ne les met plus à plat depuis 0.137."""
    out = []
    for r in routeur.routes:
        if isinstance(r, APIRoute):
            out.append(r)
        elif hasattr(r, 'original_router'):
            out += toutes_les_routes(r.original_router)
    return out


class Service:
    """Appli ASGI servie : routes de kastel et administration commune (kastel/administration.py), assemblées à la première
    requête pour la base en cours. De l'extérieur vers l'intérieur : coupure automatique, accès scellés (rien ne passe avant
    leur vérification, un accès changé est scellé avant la réponse), puis les routes."""

    def __init__(self):
        self._verrou, self._pour, self._pile, self._interne = threading.Lock(), None, None, None

    @property
    def interne(self) -> FastAPI:
        self._preparer()
        return self._interne

    @property
    def routes(self) -> list:
        return self.interne.routes

    @property
    def dependency_overrides(self) -> dict:
        return api.dependency_overrides

    def openapi(self) -> dict:
        return self.interne.openapi()

    def _preparer(self):
        adm = administration.service()
        with self._verrou:
            if self._pour is adm:
                return self._pile
            adm.routes_kastel = toutes_les_routes(api.router)
            interne = FastAPI(title='kastel', version=__version__, docs_url='/api/docs', redoc_url=None,
                              openapi_url='/api/openapi.json')
            interne.router.routes.extend(api.router.routes)
            interne.exception_handlers.update(api.exception_handlers)
            interne.user_middleware[:] = api.user_middleware
            interne.dependency_overrides = api.dependency_overrides
            adm.installer(interne)
            adm.moteur = page.installer(interne, adm, 'kastel')          # page « Système immuable » : relais vers le moteur root

            async def routes(scope, receive, send):
                await (api if (scope.get('path') or '').startswith(MACHINES) else interne)(scope, receive, send)
            pile = sceau.Intercepteur(routes, garde=lambda: scelles.garde, libres=('/', '/static/'))
            self._interne = interne
            self._pile = MiddlewareCoupure(pile, coupure=adm.coupure.moteur, garder=adm.coupure.garder)
            self._pour = adm
            return self._pile

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            return await self._vie(receive, send)
        await (await asyncio.to_thread(self._preparer))(scope, receive, send)

    async def _vie(self, receive, send):
        taches = []
        while True:
            m = await receive()
            if m['type'] == 'lifespan.startup':
                try:
                    await asyncio.to_thread(startup)
                    await asyncio.to_thread(self._preparer)
                except Exception as e:
                    log.exception('démarrage du service')
                    await send({'type': 'lifespan.startup.failed', 'message': f'{type(e).__name__}: {e}'})
                    raise
                if os.environ.get('KASTEL_NO_WORKERS') != '1':
                    adm = administration.service()
                    taches = [asyncio.create_task(sante.relancee(b.boucle)) for b in (adm.alertes, adm.securite, adm.coupure)]
                    sante.taches[:] = taches
                await send({'type': 'lifespan.startup.complete'})
            elif m['type'] == 'lifespan.shutdown':
                for t in taches:
                    t.cancel()
                await asyncio.gather(*taches, return_exceptions=True)
                # réglages changés juste avant l'arrêt : signés maintenant. Avant les
                # montages : lents, ils peuvent user les 60 s que systemd laisse à l'arrêt
                await asyncio.to_thread(socle_kastel.enregistrer_avant_arret)
                await asyncio.to_thread(mounts.fermer_tout)
                return await send({'type': 'lifespan.shutdown.complete'})


app = Service()

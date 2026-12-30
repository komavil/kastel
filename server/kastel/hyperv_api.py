"""Routes Hyper-V : canal des agents d'hôte (/api/v1/hyperv/agent/*, jeton d'agent) et administration
(/api/v1/hyperv/*, comptes de l'interface)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import auth, db, hyperv

router = APIRouter()
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '?'


def _agent(request: Request) -> dict:
    try:
        return hyperv.authenticate(request.headers.get('authorization'), _ip(request))
    except hyperv.HvError as e:
        raise HTTPException(401, str(e))


AGENT = Depends(_agent)


# ============================================================================================== canal des agents
class EnrollIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    host: str = Field(min_length=1, max_length=63)
    version: str = Field('', max_length=32)


@router.post('/api/v1/hyperv/agent/enroll')
def agent_enroll(b: EnrollIn, request: Request):
    try:
        return hyperv.enrol(b.token, b.host, b.version, _ip(request))
    except hyperv.HvError as e:
        db.audit('agent', _ip(request), 'hyperv.agent.enroler', b.host, {'erreur': str(e)}, result='refusé')
        raise HTTPException(403, str(e))


class HelloIn(BaseModel):
    host: str = Field('', max_length=63)
    version: str = Field('', max_length=32)


@router.post('/api/v1/hyperv/agent/hello')
def agent_hello(b: HelloIn, a: dict = AGENT):
    hyperv.hello(a, b.host, b.version)
    from . import __version__
    return {'appliance': f'kastel {__version__}', 'agent': a['id']}


@router.get('/api/v1/hyperv/agent/poll')
def agent_poll(wait: float = 20, slots: int = 1, running: str | None = None, a: dict = AGENT):
    run = None if running is None else {x for x in running.split(',') if x}
    cmd = hyperv.BUS.poll(a['id'], wait if slots > 0 else 0, run)
    if not cmd:
        return Response(status_code=204)
    return cmd


@router.post('/api/v1/hyperv/agent/result/{cid}')
async def agent_result(cid: str, request: Request, a: dict = AGENT):
    body = await request.json()
    return {'accepted': hyperv.BUS.result(a['id'], cid, body)}


@router.post('/api/v1/hyperv/agent/inventory')
async def agent_inventory(request: Request, a: dict = AGENT):
    inv = await request.json()
    try:
        return await run_in_threadpool(hyperv.store_inventory, a, inv)
    except hyperv.HvError as e:
        raise HTTPException(400, str(e))


@router.post('/api/v1/hyperv/agent/stream/{cid}')
async def agent_stream(cid: str, request: Request, a: dict = AGENT):
    """Blocs lus par l'agent (flux kframes, corps en morceaux) → entrée standard du moteur."""
    try:
        s = hyperv.stream_take(cid, a['id'], 'backup')
    except hyperv.HvError as e:
        raise HTTPException(404, str(e))
    n = 0
    try:
        async for chunk in request.stream():
            if chunk:
                await run_in_threadpool(hyperv.stream_write_blocking, s, chunk)
                n += len(chunk)
    except (BrokenPipeError, OSError) as e:
        raise HTTPException(409, f'le moteur a arrêté la lecture : {e}')
    finally:
        hyperv.stream_finish(cid)
    return {'received': n}


@router.get('/api/v1/hyperv/agent/disk/{cid}/{key}')
def agent_disk(cid: str, key: int, a: dict = AGENT):
    try:
        gen = hyperv.restore_stream(cid, a['id'], key)
    except hyperv.HvError as e:
        raise HTTPException(404, str(e))
    return StreamingResponse(gen, media_type='application/x-kastel-frames')


@router.get('/api/v1/hyperv/agent/file/{cid}')
def agent_file(cid: str, a: dict = AGENT):
    try:
        data = hyperv.file_data(cid, a['id'])
    except hyperv.HvError as e:
        raise HTTPException(404, str(e))
    return Response(data, media_type='application/octet-stream')


# ============================================================================================== administration
def _err(fn, *a, **k):
    try:
        return fn(*a, **k)
    except hyperv.HvError as e:
        raise HTTPException(400, str(e))


@router.get('/api/v1/hyperv/agents')
def agents(_: auth.User = READER):
    return {'agents': hyperv.agents(), 'binary': bool(hyperv.agent_binary())}


class EnrolementIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


@router.post('/api/v1/hyperv/enrolments')
def enrolment(request: Request, b: EnrolementIn | None = None, u: auth.User = ADMIN):
    """Le code rendu ouvre un accès à un nouvel agent : session interactive et preuve d'identité."""
    auth.require_reauth(u, b.totp if b else None)
    e = hyperv.create_enrolment(u.name)
    url = f'https://{request.url.netloc}'
    fp = hyperv.fingerprint()
    db.audit(u.name, _ip(request), 'hyperv.enrolement.creer', e['id'], {'expire': e['expires']})
    return {**e, 'appliance': url, 'fingerprint': fp, 'command': hyperv.install_command(url, fp, e['token']),
            'download': '/api/v1/hyperv/agent.exe', 'binary': bool(hyperv.agent_binary())}


@router.get('/api/v1/hyperv/agent.exe')
def agent_exe(_: auth.User = ADMIN):
    p = hyperv.agent_binary()
    if not p:
        raise HTTPException(404, 'agent Hyper-V absent de l\'appliance (paquet construit sans l\'agent Windows)')
    return FileResponse(p, media_type='application/vnd.microsoft.portable-executable',
                        filename='kastel-hv-agent.exe')


class ReauthIn(BaseModel):
    totp: str | None = None


@router.post('/api/v1/hyperv/agents/{aid}/delete')
def agent_delete(aid: str, b: ReauthIn, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp)
    _err(hyperv.delete_agent, aid, u.name)
    return {'ok': True}


@router.post('/api/v1/hyperv/agents/{aid}/refresh')
def agent_refresh(aid: str, u: auth.User = OPERATOR):
    a = _err(hyperv.get_agent, aid)
    inv = _err(hyperv.BUS.call, aid, 'inventory', {}, timeout=120)
    r = _err(hyperv.store_inventory, a, inv)
    db.audit(u.name, '-', 'hyperv.inventaire', a['host'], r)
    return r


class SwitchIn(BaseModel):
    switch: str | None = Field(None, max_length=100)


@router.put('/api/v1/hyperv/agents/{aid}/test-switch')
def agent_test_switch(aid: str, b: SwitchIn, u: auth.User = ADMIN):
    _err(hyperv.set_test_switch, aid, b.switch, u.name)
    return {'ok': True}


@router.get('/api/v1/hyperv/assignments')
def assignments(_: auth.User = READER):
    return db.q("SELECT a.*, s.name AS sla_name FROM sla_assignment a JOIN sla s ON s.id = a.sla_id "
                "WHERE a.kind LIKE 'hv-%' ORDER BY a.label")


class AssignIn(BaseModel):
    sla_id: str | None
    kind: str = Field(pattern=r'^hv-(vm|host|cluster)$')
    ref: str = Field(min_length=1, max_length=63)
    label: str = Field('', max_length=200)


@router.post('/api/v1/hyperv/assignments')
def assign(b: AssignIn, u: auth.User = OPERATOR):
    return _err(hyperv.assign, b.sla_id, b.kind, b.ref, b.label, u.name)


class RestoreIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    agent: str | None = Field(None, max_length=64)
    dest_dir: str | None = Field(None, max_length=250)
    switch: str | None = Field(None, max_length=100)
    power_on: bool = False
    keep_mac: bool = False
    connect_nics: bool | None = None
    cluster_ha: bool = False


@router.post('/api/v1/hyperv/points/{pid}/restore')
def point_restore(pid: str, b: RestoreIn, request: Request, u: auth.User = OPERATOR):
    sid = _err(hyperv.submit_restore, pid, b.name, u.name, b.agent, b.dest_dir or None, b.switch or None,
               b.power_on, b.keep_mac, b.connect_nics, b.cluster_ha)
    db.audit(u.name, _ip(request), 'vm.restaurer.demande', pid, {'point': pid, 'vers': b.name, 'session': sid,
                                                                 'source': 'hyperv'})
    return {'session': sid}


class TestIn(BaseModel):
    switch: str | None = Field(None, max_length=100)


@router.post('/api/v1/hyperv/points/{pid}/test')
def point_test(pid: str, request: Request, b: TestIn | None = None, u: auth.User = OPERATOR):
    sid = _err(hyperv.submit_test, pid, u.name, b.switch if b else None)
    db.audit(u.name, _ip(request), 'point.tester.demande', pid, {'point': pid, 'session': sid, 'source': 'hyperv'})
    return {'session': sid}

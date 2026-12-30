# SPDX-License-Identifier: AGPL-3.0-or-later
"""API du module Reprise (0.6.2) : niveaux de service, affectation d'un niveau (et estimation), état de reprise d'une
VM (conformité, règle 3-2-1-1-0, données du schéma), PCA et exception par VM, vue globale par dossier, fenêtres
d'interdiction, plans de reprise (test, reprise orchestrée). Les erreurs RepriseError deviennent des 400."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import auth, db
from . import reprise as rp

router = APIRouter(prefix='/api/v1/reprise', tags=['reprise'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


class LevelIn(BaseModel):
    frequency_hours: int | None = Field(None, ge=1, le=744)
    retention_days: int | None = Field(None, ge=1, le=3650)
    keep_monthly: int | None = Field(None, ge=0, le=120)
    keep_yearly: int | None = Field(None, ge=0, le=30)
    app_consistency: str | None = Field(None, max_length=10)
    vss_type: str | None = Field(None, max_length=5)
    truncate_sql: bool | None = None
    sql_logs: bool | None = None
    sql_log_minutes: int | None = Field(None, ge=5, le=60)
    sql_log_retention_days: int | None = Field(None, ge=1, le=365)
    offsite_every_days: int | None = Field(None, ge=0, le=31)
    offsite_immutable: bool | None = None
    rpo_hours: int | None = Field(None, ge=1, le=744)
    rto_hours: int | None = Field(None, ge=1, le=744)
    verify_every_days: int | None = Field(None, ge=0, le=365)
    plan_test_days: int | None = Field(None, ge=0, le=365)
    pca: bool | None = None
    pca_rpo_minutes: int | None = Field(None, ge=5, le=1440)
    pca_rto_minutes: int | None = Field(None, ge=5, le=1440)
    repository_id: str | None = Field(None, max_length=40)
    offsite_repository_id: str | None = Field(None, max_length=40)
    offsite_target_id: str | None = Field(None, max_length=40)
    offsite_keep_days: int | None = Field(None, ge=1, le=3650)
    tape_library_id: str | None = Field(None, max_length=40)
    tape_weekly_keep: int | None = Field(None, ge=0, le=520)
    tape_monthly_keep: int | None = Field(None, ge=0, le=240)
    tape_yearly_keep: int | None = Field(None, ge=0, le=30)
    tape_weekday: int | None = Field(None, ge=0, le=6)
    tape_worm: bool | None = None


class AssignIn(BaseModel):
    level: str | None = Field(None, max_length=10)
    vcenter_id: str = Field(max_length=40)
    kind: str = Field(max_length=10)
    ref: str = Field(max_length=200)
    label: str = Field('', max_length=200)
    pca: bool | None = None


class EstimateIn(BaseModel):
    level: str = Field(max_length=10)
    vm_uuids: list[str] = Field(default_factory=list, max_length=5000)
    vcenter_id: str | None = Field(None, max_length=40)
    kind: str | None = Field(None, max_length=10)
    ref: str | None = Field(None, max_length=200)


class TargetIn(BaseModel):
    vcenter_id: str | None = Field(None, max_length=40)
    host: str | None = Field(None, max_length=80)
    datastore: str | None = Field(None, max_length=80)
    network: str | None = Field(None, max_length=80)
    suffix: str | None = Field(None, max_length=20)


class ExceptionIn(BaseModel):
    level: str = Field(max_length=10)
    reason: str = Field(max_length=200)
    until: int


class VmIn(BaseModel):
    pca: bool | None = None
    pca_target: TargetIn | None = None
    exception: ExceptionIn | None = None
    clear_exception: bool = False


class WindowIn(BaseModel):
    name: str = Field(max_length=60)
    days: list[int] = Field(max_length=7)
    start: str = Field(max_length=5)
    end: str = Field(max_length=5)
    levels: list[str] = Field(default_factory=list, max_length=4)


class WindowsIn(BaseModel):
    windows: list[WindowIn] = Field(default_factory=list, max_length=50)


class IpIn(BaseModel):
    address: str = Field(max_length=45)
    prefix: int = Field(ge=0, le=128)
    gateway: str | None = Field(None, max_length=45)
    dns: list[str] = Field(default_factory=list, max_length=4)


class StepIn(BaseModel):
    vm_uuid: str = Field(max_length=80)
    order: int = Field(1, ge=1, le=99)
    delay_s: int = Field(0, ge=0, le=3600)
    depends_on: list[str] = Field(default_factory=list, max_length=200)
    ip: IpIn | None = None


class PlanIn(BaseModel):
    name: str = Field(max_length=63)
    description: str = Field('', max_length=500)
    steps: list[StepIn] = Field(max_length=200)
    target: TargetIn | None = None
    test_every_days: int = Field(0, ge=0, le=365)


class RunIn(BaseModel):
    confirm: str = Field(max_length=63)
    totp: str | None = Field(None, max_length=200)


def _bad(e: Exception):
    raise HTTPException(400, str(e))


# ---------------------------------------------------------------------------------------------- niveaux
@router.get('/levels')
def levels(_: auth.User = READER):
    out = []
    for n, v in rp.niveaux().items():
        s = rp.sla_du_niveau(n)
        out.append({'level': n, 'label': rp.LIBELLES[n], **v, 'defaults': rp.DEFAUTS[n],
                    'retention_points': rp.retention_points(v), 'sla_id': s['id'] if s else None,
                    'vms': db.one('SELECT COUNT(*) n FROM vm WHERE sla_id=?', (s['id'],))['n'] if s else 0})
    return out


@router.put('/levels/{level}')
def level_put(level: str, b: LevelIn, request: Request, u: auth.User = ADMIN):
    d = b.model_dump(exclude_unset=True)
    actuel = rp.niveaux().get(level) or {}
    if u.source == 'token' and any(k.startswith('tape_') and d[k] != actuel.get(k) for k in d):
        # bandothèque, WORM et durées GFS : jamais changés par un jeton d'API (copies hors ligne)
        raise HTTPException(403, 'copie sur bandes d\'un niveau : session interactive requise (jeton d\'API refusé)')
    try:
        v = rp.modifier_niveau(level, b.model_dump(exclude_unset=True), u.name)
    except rp.RepriseError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'reprise.niveau.api', level)
    return v


@router.post('/levels/{level}/reset')
def level_reset(level: str, u: auth.User = ADMIN):
    try:
        return rp.reinitialiser_niveau(level, u.name)
    except rp.RepriseError as e:
        _bad(e)


@router.post('/assign')
def assign(b: AssignIn, u: auth.User = OPERATOR):
    from . import sla
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (b.vcenter_id,))
    if not vc:
        raise HTTPException(404, 'vCenter inconnu')
    if b.level and not rp.sla_du_niveau(b.level) and not u.can('admin'):
        raise HTTPException(403, 'droit insuffisant (requis : administrateur) : premier usage du niveau')
    try:
        r = rp.affecter(b.level, b.vcenter_id, b.kind, b.ref, b.label or b.ref, u.name, b.pca)
    except rp.RepriseError as e:
        _bad(e)
    r['sync'] = sla.sync(vc)
    rp.appliquer_exceptions(u.name)
    return r


@router.post('/estimate')
def estimate(b: EstimateIn, _: auth.User = READER):
    """VM visées : liste d'uuid, ou objet (dossier : VM du dossier et de ses sous-dossiers ; règle sur le nom)."""
    from . import sla
    uuids = list(b.vm_uuids)
    if b.kind and b.ref and b.vcenter_id:
        vms = db.q('SELECT uuid, name, folder FROM vm WHERE vcenter_id=?', (b.vcenter_id,))
        if b.kind == 'name':
            uuids += [v['uuid'] for v in vms if sla.nom_correspond(b.ref, v['name'])]
        elif b.kind == 'vm':
            uuids += [v['uuid'] for v in db.q('SELECT uuid FROM vm WHERE vcenter_id=? AND moid=?',
                                               (b.vcenter_id, b.ref))]
        elif b.kind == 'pool':
            # VM dont le pool (ou un pool parent) est le pool visé (pools relevés à l'inventaire)
            par = {p['moid']: p['parent'] for p in db.q('SELECT moid, parent FROM vm_pool WHERE vcenter_id=?',
                                                         (b.vcenter_id,))}
            for v in db.q('SELECT uuid, pool FROM vm WHERE vcenter_id=?', (b.vcenter_id,)):
                p, n = v['pool'], 0
                while p and p != b.ref and n < 64:
                    p, n = par.get(p), n + 1
                if p == b.ref:
                    uuids.append(v['uuid'])
        elif b.kind == 'folder':
            f = db.one('SELECT path FROM vm_folder WHERE vcenter_id=? AND moid=?', (b.vcenter_id, b.ref))
            if f:
                for v in vms:
                    p = rp.chemin_dossier({**v, 'vcenter_id': b.vcenter_id})
                    if p == f['path'] or p.startswith(f['path'] + '/'):
                        uuids.append(v['uuid'])
    try:
        return rp.estimer(sorted(set(uuids)), b.level)
    except KeyError:
        raise HTTPException(400, 'niveau : bronze, silver, gold ou platinum') from None


# ---------------------------------------------------------------------------------------------- VM, dossiers
@router.get('/vms/{uuid}')
def vm_state(uuid: str, _: auth.User = READER):
    try:
        return rp.etat_vm(uuid)
    except rp.RepriseError as e:
        raise HTTPException(404, str(e))


@router.put('/vms/{uuid}')
def vm_put(uuid: str, b: VmIn, u: auth.User = OPERATOR):
    # exception de niveau (arrête copies sur bande et passes PCA du niveau) ou PCA retiré : administrateur
    if not u.can('admin') and ((b.exception is not None and 'exception' in b.model_fields_set) or
                               ('pca' in b.model_fields_set and b.pca is False)):
        raise HTTPException(403, 'exception de niveau ou retrait du PCA : administrateur')
    d = {}
    for k in b.model_fields_set & {'pca', 'pca_target', 'exception'}:
        x = getattr(b, k)
        d[k] = x.model_dump(exclude_none=True) if isinstance(x, BaseModel) else x
    if b.clear_exception:
        d['exception'] = None
    try:
        rp.modifier_vm(uuid, d, u.name)
        return rp.etat_vm(uuid)
    except rp.RepriseError as e:
        _bad(e)


@router.get('/folders')
def folders(_: auth.User = READER):
    return rp.vue_dossiers()


@router.get('/report')
def report(_: auth.User = READER):
    """Rapport PRA/PCA (audit) : chaque VM avec niveau, note, contrôles, 3-2-1-1-0, exception ; plans et derniers
    tests. L'interface le met en page pour l'impression (PDF)."""
    import time
    vms = []
    for v in db.q('SELECT uuid FROM vm ORDER BY name'):
        e = rp.etat_vm(v['uuid'])
        vms.append({k: e[k] for k in ('uuid', 'name', 'level', 'sla', 'rpo_hours', 'rto_hours', 'last_point',
                                      'proven_point', 'last_test', 'pca', 'exception', 'conformity', 'rule_32110',
                                      'folder', 'offsite')})
    return {'generated': int(time.time()), 'levels': levels(_), 'vms': vms,
            'plans': [rp.plan_public(p) for p in db.q('SELECT * FROM reprise_plan ORDER BY name')],
            'windows': rp.interdictions()}


# ---------------------------------------------------------------------------------------------- fenêtres
@router.get('/windows')
def windows(_: auth.User = READER):
    return {'windows': rp.interdictions()}


@router.put('/windows')
def windows_put(b: WindowsIn, u: auth.User = ADMIN):
    try:
        w = rp.valider_interdictions([x.model_dump() for x in b.windows])
    except rp.RepriseError as e:
        _bad(e)
    db.set_setting('reprise_interdictions', w)
    db.audit(u.name, '-', 'reprise.interdictions', '-', {'fenetres': w})
    return {'windows': w}


# ---------------------------------------------------------------------------------------------- plans
@router.get('/plans')
def plans(_: auth.User = READER):
    return [rp.plan_public(p) for p in db.q('SELECT * FROM reprise_plan ORDER BY name')]


@router.post('/plans')
def plan_create(b: PlanIn, u: auth.User = ADMIN):
    try:
        return {'id': rp.creer_plan(b.model_dump(exclude_none=True), u.name)}
    except rp.RepriseError as e:
        _bad(e)


@router.put('/plans/{pid}')
def plan_put(pid: str, b: PlanIn, u: auth.User = ADMIN):
    try:
        rp.modifier_plan(pid, b.model_dump(exclude_none=True), u.name)
    except rp.RepriseError as e:
        _bad(e)
    return {'ok': True}


@router.delete('/plans/{pid}')
def plan_delete(pid: str, u: auth.User = ADMIN):
    try:
        rp.supprimer_plan(pid, u.name)
    except rp.RepriseError as e:
        _bad(e)
    return {'ok': True}


@router.post('/plans/{pid}/test')
def plan_test(pid: str, u: auth.User = OPERATOR):
    """Test du plan : chaque VM restaurée sur le réseau isolé dans l'ordre du plan, puis détruite ; RTO mesuré."""
    try:
        return {'session': rp.lancer(pid, 'test', u.name)}
    except rp.RepriseError as e:
        _bad(e)


@router.post('/plans/{pid}/run')
def plan_run(pid: str, b: RunIn, request: Request, u: auth.User = ADMIN):
    """Reprise réelle : nom du plan retapé et ré-authentification (TOTP) exigés."""
    p = db.one('SELECT name FROM reprise_plan WHERE id=?', (pid,))
    if not p:
        raise HTTPException(404, 'plan inconnu')
    if b.confirm != p['name']:
        raise HTTPException(400, 'confirmation : retaper le nom exact du plan')
    auth.require_reauth(u, b.totp)       # bascule réelle de la production : jamais par un jeton d'API
    try:
        sid = rp.lancer(pid, 'reprise', u.name)
    except rp.RepriseError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'reprise.plan.lancer', p['name'], {'session': sid})
    return {'session': sid}


# ---------------------------------------------------------------------------------------------- copie hors site
class OffsiteIn(BaseModel):
    name: str = Field(max_length=63)
    kind: str | None = Field(None, max_length=6)
    repository_id: str | None = Field(None, max_length=40)
    endpoint: str | None = Field(None, max_length=300)
    bucket: str | None = Field(None, max_length=63)
    region: str | None = Field(None, max_length=32)
    prefix: str | None = Field(None, max_length=200)
    access_key: str | None = Field(None, max_length=128)
    secret_key: str | None = Field(None, max_length=256)
    addressing: str | None = Field(None, max_length=8)
    lock_mode: str | None = Field(None, max_length=10)
    ca_pem: str | None = Field(None, max_length=20000)
    host: str | None = Field(None, max_length=253)
    port: int | None = Field(None, ge=1, le=65535)
    username: str | None = Field(None, max_length=32)
    path: str | None = Field(None, max_length=200)
    auth: str | None = Field(None, max_length=8)
    password: str | None = Field(None, max_length=256)
    host_key: str | None = Field(None, max_length=1100)
    verify_every_days: int | None = Field(None, ge=0, le=90)
    sample_percent: int | None = Field(None, ge=1, le=100)
    debit_mbps: int | None = Field(None, ge=0, le=100000)      # débit limité (Mbit/s), 0 : sans limite
    plage: str | None = Field(None, max_length=11)              # plage horaire de la limite HH:MM-HH:MM
    totp: str | None = Field(None, max_length=200)


class ReauthIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


class HostKeyIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(22, ge=1, le=65535)


class CopyIn(BaseModel):
    vm_uuids: list[str] | None = Field(None, max_length=10000)


class VerifyIn(BaseModel):
    full: bool = False


class RepatriateIn(BaseModel):
    repository_id: str = Field(max_length=40)
    totp: str | None = Field(None, max_length=200)


def _hs():
    from . import horssite
    return horssite


@router.get('/offsite/targets')
def offsite_targets(_: auth.User = OPERATOR):
    return _hs().cibles()


@router.post('/offsite/targets')
def offsite_create(b: OffsiteIn, u: auth.User = ADMIN):
    """Les sauvegardes partiront vers cette destination : session interactive et preuve d'identité, comme sa modification."""
    hs = _hs()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        return {'id': hs.creer(b.model_dump(exclude_none=True, exclude={'totp'}), u.name)}
    except hs.HorsSiteError as e:
        _bad(e)


@router.put('/offsite/targets/{tid}')
def offsite_put(tid: str, b: OffsiteIn, u: auth.User = ADMIN):
    """Point d'accès, compte, mode de verrou, préfixe : session interactive ré-authentifiée (jamais un jeton)."""
    hs = _hs()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        hs.modifier(tid, b.model_dump(exclude_none=True, exclude={'totp'}), u.name)
        return hs.public(hs.cible(tid))
    except hs.HorsSiteError as e:
        _bad(e)


@router.delete('/offsite/targets/{tid}')
def offsite_delete(tid: str, b: ReauthIn | None = None, u: auth.User = ADMIN):
    hs = _hs()
    auth.require_reauth(u, b.totp if b else None, jetons=False)
    try:
        hs.supprimer(tid, u.name)
    except hs.HorsSiteError as e:
        _bad(e)
    return {'ok': True}


@router.post('/offsite/targets/{tid}/probe')
def offsite_probe(tid: str, u: auth.User = OPERATOR):
    """Essai : joignable, écriture, et (S3) Object Lock réellement actif sur le seau."""
    hs = _hs()
    try:
        return hs.essayer(tid, u.name)
    except hs.HorsSiteError as e:
        _bad(e)


@router.post('/offsite/targets/{tid}/copy')
def offsite_copy(tid: str, b: CopyIn, u: auth.User = OPERATOR):
    hs = _hs()
    try:
        return {'session': hs.copier_maintenant(tid, b.vm_uuids, u.name)}
    except hs.HorsSiteError as e:
        _bad(e)


@router.post('/offsite/targets/{tid}/verify')
def offsite_verify(tid: str, b: VerifyIn, u: auth.User = OPERATOR):
    hs = _hs()
    try:
        return {'session': hs.lancer_verif(tid, u.name, b.full)}
    except hs.HorsSiteError as e:
        _bad(e)


@router.get('/offsite/ssh-key')
def offsite_ssh_key(_: auth.User = ADMIN):
    """Clé publique de kastel à poser dans authorized_keys du compte SFTP de destination."""
    return {'public_key': _hs().cle_publique()}


@router.post('/offsite/host-keys')
def offsite_host_keys(b: HostKeyIn, _: auth.User = ADMIN):
    """Clés d'hôte proposées par le serveur SFTP, avec empreinte SHA256, à confirmer avant épinglage."""
    hs = _hs()
    try:
        return hs.releve_cle_hote(b.host, b.port)
    except hs.HorsSiteError as e:
        _bad(e)


@router.get('/offsite/copies')
def offsite_copies(vm: str, _: auth.User = READER):
    return _hs().copies_vm(vm)


@router.post('/offsite/copies/{cid}/repatriate')
def offsite_repatriate(cid: str, b: RepatriateIn, request: Request, u: auth.User = ADMIN):
    """Rapatriement d'une copie dans un dépôt local de même identité (ré-authentification exigée)."""
    hs = _hs()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        sid = hs.rapatrier(cid, b.repository_id, u.name)
    except hs.HorsSiteError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'horssite.rapatriement.demande', cid, {'session': sid})
    return {'session': sid}


# ---------------------------------------------------------------------------------------------- réplique PCA
class PcaIn(BaseModel):
    # site de reprise (correspondances A → B, second vCenter possible) ; sinon hôte et datastore donnés ici
    site_id: str | None = Field(None, max_length=40)
    vcenter_id: str | None = Field(None, max_length=40)
    host: str | None = Field(None, max_length=200)
    datastore: str | None = Field(None, max_length=200)
    network: str | None = Field(None, max_length=200)
    test_network: str | None = Field(None, max_length=200)
    suffix: str | None = Field(None, max_length=20)
    mode: str = Field('local', max_length=12)
    # réseau de test déclaré isolé par l'administrateur (segment NSX, vSwitch non vérifiable)
    test_network_isolated: bool = False


class SiteIn(BaseModel):
    name: str = Field(max_length=63)
    source_vcenter_id: str = Field(max_length=40)
    target_vcenter_id: str = Field(max_length=40)
    host: str = Field(max_length=80)
    datastore: str = Field(max_length=80)
    folder: str | None = Field(None, max_length=80)
    pool: str | None = Field(None, max_length=80)
    network: str | None = Field(None, max_length=80)
    test_network: str | None = Field(None, max_length=80)
    test_network_isolated: bool = False
    suffix: str | None = Field(None, max_length=20)
    maps: dict[str, dict[str, str]] = Field(default_factory=dict)
    totp: str | None = Field(None, max_length=200)


class PcaOpIn(BaseModel):
    confirm: str | None = Field(None, max_length=80)
    totp: str | None = Field(None, max_length=200)
    # basculer ou revenir sans verrou de démarrage vCenter (compte sans Global.Disable) : dérogation explicite
    without_lock: bool = False


class ProxyIn(BaseModel):
    vm_moid: str = Field(max_length=20)
    host: str = Field(max_length=253)
    port: int = Field(22, ge=1, le=65535)
    username: str = Field('root', max_length=32)
    host_key: str = Field(max_length=1100)
    agent_path: str | None = Field(None, max_length=220)
    vcenter_id: str | None = Field(None, max_length=40)      # vCenter du site B (vide : celui de la source)
    totp: str | None = Field(None, max_length=200)


# opérations qui touchent la production : administrateur, nom de la VM retapé et ré-authentification
PCA_CRITIQUES = ('cutover', 'rollback', 'confirm-return', 'confirm')


def _pca():
    from . import pca
    return pca


@router.get('/pca')
def pca_list(_: auth.User = READER):
    p = _pca()
    return [p.public(r) | {'vm_uuid': r['vm_uuid'], 'vm_name': r['vm_name'], 'target': r['target']}
            for r in p.repliques()]


@router.put('/pca/{uuid}')
def pca_put(uuid: str, b: PcaIn, u: auth.User = ADMIN):
    """Réplique d'une VM ; jamais par un jeton d'API (elle reçoit le contenu des disques de production), et vers un
    autre vCenter seulement par un site de reprise (créé avec ré-authentification)."""
    if u.source == 'token':
        raise HTTPException(403, 'réplique PCA : session interactive requise (jeton d\'API refusé)')
    p = _pca()
    d = b.model_dump(exclude_none=True)
    mode = d.pop('mode')
    isole = d.pop('test_network_isolated', False)
    site_id = d.pop('site_id', None)
    try:
        if site_id:
            p.site(site_id)
            r = p.demander(uuid, {'site_id': site_id}, mode, u.name)
            return p.public(r) | {'target': r['target']}
        vm = db.one('SELECT vcenter_id FROM vm WHERE uuid=?', (uuid,))
        if d.get('vcenter_id') and vm and d['vcenter_id'] != vm['vcenter_id']:
            raise rp.RepriseError('autre vCenter : passer par un site de reprise')
        cible = rp.valider_cible({k: v for k, v in d.items() if k != 'test_network'})
        if b.test_network:
            cible['test_network'] = rp.valider_cible({'network': b.test_network})['network']
        if isole:
            cible['test_network_isolated'] = True
        r = p.demander(uuid, cible, mode, u.name)
    except (p.PcaError, rp.RepriseError) as e:
        _bad(e)
    return p.public(r) | {'target': r['target']}


@router.delete('/pca/{uuid}')
def pca_delete(uuid: str, u: auth.User = ADMIN):
    if u.source == 'token':
        raise HTTPException(403, 'réplique PCA : session interactive requise (jeton d\'API refusé)')
    p = _pca()
    try:
        p.retirer(uuid, u.name)
    except p.PcaError as e:
        _bad(e)
    return {'ok': True}


@router.post('/pca/{uuid}/{op}')
def pca_op(uuid: str, op: str, b: PcaOpIn, request: Request, u: auth.User = OPERATOR):
    """sync, test, test-cancel : opérateur ; cutover, rollback, confirm-return, confirm : administrateur, nom de la
    VM retapé et ré-authentification."""
    p = _pca()
    if op not in p.OPERATIONS:
        raise HTTPException(404, 'opération inconnue')
    r = p.replique(uuid)
    if not r:
        raise HTTPException(404, 'aucune réplique pour cette VM')
    if op in PCA_CRITIQUES:
        if not u.can('admin'):
            raise HTTPException(403, 'droit insuffisant (requis : administrateur)')
        if b.confirm != r['vm_name']:
            raise HTTPException(400, 'confirmation : retaper le nom exact de la VM')
        auth.require_reauth(u, b.totp, jetons=False)
    elif b.without_lock:
        raise HTTPException(400, 'dérogation au verrou : basculement ou retour arrière seulement')
    try:
        sid = p.lancer(uuid, op, u.name, sans_verrou=b.without_lock)
    except p.PcaError as e:
        _bad(e)
    db.audit(u.name, _ip(request), f'pca.{op}.demande', r['vm_name'], {'session': sid})
    return {'session': sid}


@router.get('/pca-proxy')
def pca_proxy(vcenter_id: str | None = None, _: auth.User = OPERATOR):
    return _pca().mandataire(vcenter_id, meme_vcenter=not vcenter_id)


@router.get('/pca-proxies')
def pca_proxies(_: auth.User = OPERATOR):
    return _pca().mandataires()


@router.get('/pca-sites')
def pca_sites(_: auth.User = READER):
    return _pca().sites()


@router.post('/pca-sites')
def pca_site_create(b: SiteIn, request: Request, u: auth.User = ADMIN):
    """Site de reprise : où vont les répliques (second vCenter possible) et correspondances A → B."""
    p = _pca()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        r = p.poser_site(b.model_dump(exclude={'totp'}), u.name)
    except p.PcaError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'pca.site.api', r['name'])
    return r


@router.put('/pca-sites/{sid}')
def pca_site_put(sid: str, b: SiteIn, request: Request, u: auth.User = ADMIN):
    p = _pca()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        r = p.poser_site(b.model_dump(exclude={'totp'}), u.name, sid)
    except p.PcaError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'pca.site.api', r['name'])
    return r


@router.delete('/pca-sites/{sid}')
def pca_site_delete(sid: str, b: ReauthIn | None = None, u: auth.User = ADMIN):
    p = _pca()
    auth.require_reauth(u, b.totp if b else None, jetons=False)
    try:
        p.retirer_site(sid, u.name)
    except p.PcaError as e:
        _bad(e)
    return {'ok': True}


@router.put('/pca-proxy')
def pca_proxy_put(b: ProxyIn, request: Request, u: auth.User = ADMIN):
    """Le mandataire reçoit les disques de production : session interactive ré-authentifiée, adresse SSH vérifiée
    dans l'inventaire (elle doit appartenir à la VM vm_moid)."""
    p = _pca()
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        r = p.poser_mandataire(b.model_dump(exclude_none=True, exclude={'totp'}), u.name)
    except p.PcaError as e:
        _bad(e)
    db.audit(u.name, _ip(request), 'pca.mandataire.api', r.get('host', ''), {'vm': r.get('vm_moid')})
    return r


@router.get('/pca-proxy/ssh-key')
def pca_proxy_key(_: auth.User = ADMIN):
    return {'public_key': _pca().cle_publique()}


# ---------------------------------------------------------------------------------------------- adresses à la reprise
class ReipRuleIn(BaseModel):
    name: str = Field(max_length=63)
    source: str = Field(max_length=43)
    target: str = Field(max_length=43)
    gateway: str | None = Field(None, max_length=15)
    dns: list[str] = Field(default_factory=list, max_length=4)
    network: str | None = Field(None, max_length=80)


class ReipRulesIn(BaseModel):
    rules: list[ReipRuleIn] = Field(max_length=200)


class UndoIn(BaseModel):
    totp: str | None = Field(None, max_length=200)


@router.get('/reip/rules')
def reip_rules(_: auth.User = READER):
    from . import reip
    return reip.regles()


@router.put('/reip/rules')
def reip_rules_put(b: ReipRulesIn, u: auth.User = ADMIN):
    from . import reip
    try:
        return reip.poser_regles([r.model_dump() for r in b.rules], u.name)
    except reip.ReipError as e:
        _bad(e)


@router.get('/reip/journal')
def reip_journal(vm: str | None = None, _: auth.User = READER):
    from . import reip
    return reip.journal(vm)


@router.post('/reip/journal/{jid}/undo')
def reip_undo(jid: str, b: UndoIn, u: auth.User = ADMIN):
    """Retour à l'adresse d'origine d'une VM reprise (enregistrement fait dans l'invité au changement)."""
    from . import reip
    auth.require_reauth(u, b.totp)
    try:
        return {'session': reip.lancer_retour(jid, u.name)}
    except reip.ReipError as e:
        _bad(e)

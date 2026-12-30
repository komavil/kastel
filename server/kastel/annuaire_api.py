# SPDX-License-Identifier: AGPL-3.0-or-later
"""API de la protection Active Directory (/api/v1/ad) : contrôleurs de domaine (annuaire_dc.py), journal AD continu
et restauration fine (annuaire_journal.py), reprise de forêt (annuaire_foret.py).

Droits : lecture de l'état (DC, âge des points, points horaires, essais de reprise) au lecteur ; contenu du journal
(objets, valeurs, historique, comparaison) à l'opérateur (données de l'annuaire) ; inventaire, lecture immédiate, test
de reprise et aperçu de restauration à l'opérateur ; déclaration d'une forêt, restauration (écriture dans l'AD) et
reprise de forêt à l'administrateur avec ré-authentification (session interactive, jamais un jeton d'API). Les mots
de passe (compte du journal, compte d'écriture) ne sont jamais renvoyés ; celui du compte d'écriture n'est jamais
enregistré."""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from . import annuaire_dc, annuaire_foret, annuaire_journal, auth, db

router = APIRouter(prefix='/api/v1/ad', tags=['Active Directory'])
READER = Depends(auth.need('reader'))
OPERATOR = Depends(auth.need('operator'))
ADMIN = Depends(auth.need('admin'))
ERREURS = (annuaire_dc.AdError, annuaire_journal.JournalError, annuaire_foret.ForetError)


def _bad(e: Exception):
    raise HTTPException(400, str(e))


_DEBIT: dict[str, list[float]] = {}


def _debit(u: auth.User, quoi: str, n: int = 20, fenetre: int = 60) -> None:
    """Lectures coûteuses (déchiffrement de l'historique) : n appels par fenêtre et par compte."""
    k = f'{u.name}|{quoi}'
    now = time.time()
    t = [x for x in _DEBIT.get(k, []) if now - x < fenetre]
    if len(t) >= n:
        raise HTTPException(429, 'trop de demandes : réessayer dans une minute')
    t.append(now)
    _DEBIT[k] = t


def _foret(fid: str) -> dict:
    try:
        return annuaire_journal.lire(fid)
    except annuaire_journal.JournalError:
        raise HTTPException(404, 'forêt inconnue') from None


# ============================================================================================== contrôleurs de domaine
@router.get('/dcs')
def dcs(_: auth.User = READER):
    return {'dcs': annuaire_dc.liste(), 'domains': annuaire_dc.etat_points()}


@router.post('/dcs/{vm_uuid}/inventory')
def dc_inventory(vm_uuid: str, u: auth.User = OPERATOR):
    try:
        sid = annuaire_dc.soumettre_inventaire(vm_uuid, u.name)
    except ERREURS as e:
        _bad(e)
    db.audit(u.name, '-', 'ad.dc.inventaire', vm_uuid, {'session': sid})
    return {'session': sid}


class RetraitIn(BaseModel):
    confirm: str = Field(max_length=200)
    totp: str | None = Field(None, max_length=200)


@router.delete('/dcs/{vm_uuid}')
def dc_retirer(vm_uuid: str, b: RetraitIn, u: auth.User = ADMIN):
    """Retirer une VM de la liste des DC (rétrogradée, erreur) : nom de la VM à recopier, ré-authentification."""
    d = annuaire_dc.connu(vm_uuid)
    if not d:
        raise HTTPException(404, 'VM absente de la liste des contrôleurs de domaine')
    auth.require_reauth(u, b.totp, jetons=False)
    if b.confirm != d['name']:
        raise HTTPException(400, 'confirmation : recopier le nom du DC')
    try:
        annuaire_dc.retirer(vm_uuid, u.name)
    except ERREURS as e:
        _bad(e)
    return {'ok': True}


@router.get('/dcs/{vm_uuid}/points')
def dc_points(vm_uuid: str, _: auth.User = READER):
    annuaire_dc.init()
    rows = db.q('SELECT a.*, p.verified FROM ad_point a JOIN point p ON p.id=a.point_id WHERE a.vm_uuid=? AND '
                'p.forgotten IS NULL ORDER BY a.created DESC LIMIT 200', (vm_uuid,))
    return [{'point_id': r['point_id'], 'created': r['created'], 'usable': bool(r['usable']),
             'reasons': json.loads(r['reasons']), 'verified': r['verified'],
             'state': annuaire_dc.etat_age(r['created'], annuaire_dc.tsl_effective(
                 (annuaire_dc.connu(vm_uuid) or {}).get('forest'), r['tombstone_days']), time.time())}
            for r in rows]


@router.get('/restore-checks')
def restore_checks(_: auth.User = READER):
    annuaire_dc.init()
    return [{**r, 'ok': bool(r['ok']), 'detail': json.loads(r['detail'])}
            for r in db.q('SELECT * FROM ad_restore_check ORDER BY at DESC LIMIT 100')]


# ============================================================================================== forêts (journal)
class ForetIn(BaseModel):
    name: str | None = Field(None, max_length=253)
    servers: list[str] | None = Field(None, max_length=10)
    starttls: bool | None = None
    verify_tls: bool | None = None
    ca_pem: str | None = Field(None, max_length=20000)
    bind_user: str | None = Field(None, max_length=500)
    password: str | None = Field(None, max_length=500)          # absent = inchangé
    partitions: list[str] | None = Field(None, max_length=20)
    poll_minutes: int | None = None
    retention_days: int | None = None
    metadata: bool | None = None
    security_stream: bool | None = None
    sensitive_groups: list[str] | None = Field(None, max_length=50)
    enabled: bool | None = None
    totp: str | None = Field(None, max_length=200)       # ré-authentification (TOTP, ou mot de passe sans TOTP)


class ConfirmIn(BaseModel):
    confirm: str = Field(max_length=253)
    totp: str | None = Field(None, max_length=200)


@router.get('/forests')
def forests(u: auth.User = READER):
    r = annuaire_journal.lister()
    if not u.can('operator'):
        for f in r:
            f['config'] = {k: v for k, v in f['config'].items() if k not in ('bind_user', 'ca_pem', 'sensitive_groups')}
    return r


@router.post('/forests')
def forest_create(b: ForetIn, u: auth.User = ADMIN):
    auth.require_reauth(u, b.totp, jetons=False)       # serveurs et compte : où part un mot de passe de l'annuaire
    try:
        fid = annuaire_journal.creer(b.model_dump(exclude={'totp'}), u.name)
    except ERREURS as e:
        _bad(e)
    return annuaire_journal.public(annuaire_journal.lire(fid))


@router.put('/forests/{fid}')
def forest_update(fid: str, b: ForetIn, u: auth.User = ADMIN):
    _foret(fid)
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        annuaire_journal.modifier(fid, b.model_dump(exclude={'name', 'totp'}), u.name)
    except ERREURS as e:
        _bad(e)
    return annuaire_journal.public(annuaire_journal.lire(fid))


@router.delete('/forests/{fid}')
def forest_delete(fid: str, b: ConfirmIn, u: auth.User = ADMIN):
    _foret(fid)
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        annuaire_journal.supprimer(fid, b.confirm, u.name)
    except ERREURS as e:
        _bad(e)
    return {'ok': True}


@router.post('/forests/{fid}/test')
def forest_test(fid: str, u: auth.User = ADMIN):
    _foret(fid)
    try:
        return annuaire_journal.tester(fid)
    except ERREURS as e:
        _bad(e)


@router.post('/forests/{fid}/sync')
def forest_sync(fid: str, u: auth.User = OPERATOR):
    _foret(fid)
    try:
        annuaire_journal.lancer_maintenant(fid, u.name)
    except ERREURS as e:
        _bad(e)
    return {'ok': True}


@router.get('/forests/{fid}/marks')
def forest_marks(fid: str, _: auth.User = READER):
    _foret(fid)
    return annuaire_journal.points_horaires(fid)


@router.get('/forests/{fid}/integrity')
def forest_integrity(fid: str, _: auth.User = READER):
    _foret(fid)
    return annuaire_journal.integrite(fid)


@router.get('/forests/{fid}/changes')
def forest_changes(fid: str, guid: str | None = Query(None, max_length=36), start: int | None = None,
                   end: int | None = None, limit: int = Query(500, ge=1, le=2000), _: auth.User = OPERATOR):
    _foret(fid)
    return annuaire_journal.historique(fid, guid, start, end, limit)


@router.get('/forests/{fid}/sensitive')
def forest_sensitive(fid: str, start: int | None = None, end: int | None = None,
                     limit: int = Query(1000, ge=1, le=1000), offset: int = Query(0, ge=0), u: auth.User = READER):
    _foret(fid)
    r = annuaire_journal.sensibles(fid, start, end, limit, offset)
    if not u.can('operator'):        # lecteur : règle, niveau, heure ; le contenu de l'annuaire reste à l'opérateur
        r = [{k: x[k] for k in ('id', 'forest_id', 'at', 'rule', 'level')} for x in r]
    return r


@router.post('/forests/{fid}/sensitive/{sid}/who')
def forest_who(fid: str, sid: int, u: auth.User = OPERATOR):
    _foret(fid)
    try:
        return {'session': annuaire_journal.soumettre_auteur(fid, sid, u.name)}
    except ERREURS as e:
        _bad(e)


@router.get('/forests/{fid}/objects')
def forest_objects(fid: str, q: str = Query('', max_length=200), deleted: bool | None = None,
                   limit: int = Query(100, ge=1, le=500), _: auth.User = OPERATOR):
    _foret(fid)
    return annuaire_journal.objets(fid, q, limit, deleted)


@router.get('/forests/{fid}/objects/{guid}')
def forest_object(fid: str, guid: str, at: int | None = None, _: auth.User = OPERATOR):
    _foret(fid)
    try:
        return annuaire_journal.objet(fid, guid, at)
    except ERREURS as e:
        _bad(e)


@router.get('/forests/{fid}/compare')
def forest_compare(fid: str, t1: int, t2: int, u: auth.User = OPERATOR):
    _foret(fid)
    _debit(u, 'compare', 10)
    try:
        return annuaire_journal.comparer(fid, t1, t2)
    except ERREURS as e:
        _bad(e)


@router.get('/forests/{fid}/clean-point')
def forest_clean_point(fid: str, start: int, end: int | None = None, _: auth.User = OPERATOR):
    _foret(fid)
    return annuaire_journal.point_propre(fid, start, end)


class PlanIn(BaseModel):
    guid: str = Field(max_length=36)
    at: int
    attributes: list[str] | None = Field(None, max_length=200)


class RestoreIn(PlanIn):
    digest: str = Field(max_length=64)
    user: str = Field(max_length=500)
    password: str = Field(max_length=500)
    totp: str | None = Field(None, max_length=200)


@router.post('/forests/{fid}/restore/plan')
def forest_restore_plan(fid: str, b: PlanIn, u: auth.User = OPERATOR):
    _foret(fid)
    _debit(u, 'plan')
    try:
        p = annuaire_journal.plan_restauration(fid, b.guid, b.at, b.attributes)
    except ERREURS as e:
        _bad(e)
    if p.get('ops'):
        p['digest'] = annuaire_journal.empreinte_plan(p)
    return p


@router.post('/forests/{fid}/restore')
def forest_restore(fid: str, b: RestoreIn, u: auth.User = ADMIN):
    _foret(fid)
    auth.require_reauth(u, b.totp, jetons=False)
    try:
        sid = annuaire_journal.soumettre_restauration(fid, b.guid, b.at, b.attributes, b.digest, b.user, b.password,
                                                      u.name)
    except ERREURS as e:
        _bad(e)
    db.audit(u.name, '-', 'ad.restaurer.demande', b.guid, {'heure': b.at, 'session': sid})
    return {'session': sid}


@router.get('/forests/{fid}/authoritative')
def forest_authoritative(fid: str, dn: str = Query(max_length=500), subtree: bool = False,
                         _: auth.User = OPERATOR):
    f = _foret(fid)
    if not annuaire_journal.DN.fullmatch(dn):
        raise HTTPException(400, 'DN invalide')
    return annuaire_journal.procedure_autoritaire(dn, subtree, f['name'])


# ============================================================================================== reprise de forêt
class RecoverySettingsIn(BaseModel):
    test_every_days: int | None = None
    network: str | None = Field(None, max_length=80)
    datastore: str | None = Field(None, max_length=80)
    ntp: str | None = Field(None, max_length=1100)
    totp: str | None = Field(None, max_length=200)


class RecoveryRunIn(ConfirmIn):
    network: str = Field(max_length=80)
    user: str = Field(max_length=200)            # compte d'administration de l'entreprise, jamais enregistré
    password: str = Field(max_length=500)


@router.get('/forests/{fid}/recovery')
def recovery(fid: str, _: auth.User = READER):
    f = _foret(fid)
    return {'plan': annuaire_foret.plan(f['name']), 'settings': annuaire_foret.reglages(fid),
            'tests': annuaire_foret.essais(fid)}


@router.put('/forests/{fid}/recovery')
def recovery_settings(fid: str, b: RecoverySettingsIn, u: auth.User = ADMIN):
    _foret(fid)
    auth.require_reauth(u, b.totp, jetons=False)       # réseau isolé : où démarrent des copies de DC
    try:
        return annuaire_foret.modifier_reglages(fid, b.model_dump(exclude={'totp'}), u.name)
    except ERREURS as e:
        _bad(e)


@router.post('/forests/{fid}/recovery/test')
def recovery_test(fid: str, u: auth.User = OPERATOR):
    _foret(fid)
    try:
        sid = annuaire_foret.lancer(fid, 'test', u.name)
    except ERREURS as e:
        _bad(e)
    db.audit(u.name, '-', 'ad.foret.test.demande', fid, {'session': sid})
    return {'session': sid}


@router.post('/forests/{fid}/recovery/run')
def recovery_run(fid: str, b: RecoveryRunIn, u: auth.User = ADMIN):
    f = _foret(fid)
    auth.require_reauth(u, b.totp, jetons=False)
    if b.confirm != f['name']:
        raise HTTPException(400, 'confirmation : recopier le nom de la forêt')
    try:
        sid = annuaire_foret.lancer(fid, 'reprise', u.name, b.network, b.user, b.password)
    except ERREURS as e:
        _bad(e)
    db.audit(u.name, '-', 'ad.foret.reprise.demande', f['name'], {'session': sid, 'reseau': b.network})
    return {'session': sid}

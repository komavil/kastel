# SPDX-License-Identifier: AGPL-3.0-or-later
"""API des retours de compatibilité (retours.py) : administrateur seulement (consentement, adresse, aperçu exact,
export, envoi immédiat, journal local)."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from . import auth, retours

router = APIRouter(prefix='/api/v1', tags=['retours de compatibilité'])
ADMIN = Depends(auth.need('admin'))


def _ip(r: Request) -> str:
    return r.client.host if r.client else '-'


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra='forbid')
    consent: Literal['accepted', 'refused'] | None = None
    url: str | None = Field(None, max_length=300)


@router.get('/feedback')
def feedback_get(_: auth.User = ADMIN):
    return retours.etat()


@router.put('/feedback')
def feedback_set(b: FeedbackIn, request: Request, u: auth.User = ADMIN):
    try:
        return retours.definir(b.consent, b.url, u.name, _ip(request), changer_url='url' in b.model_fields_set)
    except retours.RetoursError as e:
        raise HTTPException(400, str(e)) from None


@router.get('/feedback/preview')
def feedback_preview(_: auth.User = ADMIN):
    return retours.apercu()


@router.get('/feedback/export')
def feedback_export(_: auth.User = ADMIN):
    nom, texte = retours.export()
    return Response(texte.encode(), media_type='application/json',
                    headers={'Content-Disposition': f'attachment; filename="{nom}"', 'Cache-Control': 'no-store'})


@router.post('/feedback/send')
def feedback_send(request: Request, u: auth.User = ADMIN):
    """Envoi immédiat, en tâche de fond (un résultat par requête, pauses au hasard) : répond tout de suite."""
    e = retours.etat()
    if e['consent'] == 'accepted' and not e['url']:
        return {'status': 'no-url', 'http': None, 'error': None}
    statut = retours.tick_fond(force=True)
    if statut == 'started':
        from . import db
        db.audit(u.name, _ip(request), 'retours.envoyer', '-', {})
    return {'status': statut, 'http': None, 'error': None}


@router.get('/feedback/journal')
def feedback_journal(_: auth.User = ADMIN):
    return {'entries': retours.journal()}


@router.delete('/feedback/journal')
def feedback_journal_clear(request: Request, u: auth.User = ADMIN):
    retours.vider_journal(u.name, _ip(request))
    return {'ok': True}

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Santé réelle du service, lue par la route publique /health et par le contrôle de l'appliance après une mise à jour (kastel-ctl
socle-sain) : base lisible, fils et tâches de fond vivants. Route publique : des mots courts, jamais un message d'erreur."""
from __future__ import annotations

import asyncio
import logging

from . import db, jobs, scheduler

log = logging.getLogger('kastel.sante')
RELANCE = 60
fils: list = []                       # fils sans fin du service
taches: list = []                     # tâches asyncio sans fin
demarrage: list = []                  # fil du démarrage : tant qu'il vit, sessions et planificateur ne sont pas encore lancés


async def relancee(boucle) -> None:
    """Boucle de ksocle : une erreur ne l'arrête pas en silence, elle est relancée."""
    while True:
        try:
            await boucle()
            return
        except Exception as e:  # noqa: BLE001
            log.error('boucle %s interrompue (%s), relancée', getattr(boucle, '__qualname__', '?'), type(e).__name__)
            await asyncio.sleep(RELANCE)


def defauts() -> list[str]:
    out = []
    try:
        db.one('SELECT id FROM session LIMIT 1')
        db.one('SELECT k FROM setting LIMIT 1')
    except Exception as e:  # noqa: BLE001 - toute panne de lecture est la même réponse
        log.error('base illisible : %s', e)
        out.append('base')
    permanents = fils + jobs.fils + scheduler.fils
    attendus = not demarrage or demarrage[0].is_alive() or (jobs.fils and scheduler.fils)
    if not attendus or not all(f.is_alive() for f in permanents) or any(t.done() for t in taches):
        out.append('taches')
    return out

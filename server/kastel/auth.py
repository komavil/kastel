# SPDX-License-Identifier: AGPL-3.0-or-later
"""Identité d'une requête pour les routes de kastel. Comptes, sessions, OIDC, Active Directory et jetons d'API sont tenus par le
socle commun (ksocle.admin, kastel/administration.py), qui a déjà identifié l'appelant quand une route s'exécute ; ce module
donne aux routes l'utilisateur, le contrôle du rôle (RBAC, admin > operator > reader) et la preuve d'identité redemandée.

- admin    : tout (vCenter, dépôts, SLA, comptes, OIDC, plugin, configuration, suppression de points) ;
- operator : sauvegardes, restaurations de VM et de fichiers, tests de restaurabilité, affectation des SLA ;
- reader   : lecture seule (tableau de bord, points, sessions, recherche de fichiers, audit)."""
from __future__ import annotations

import contextvars
from dataclasses import dataclass, field

from fastapi import HTTPException, Request

from ksocle.admin.acces import NIVEAU as ROLES, Identite
from ksocle.admin.messages import Refus

LIBELLES = {'reader': 'Lecture', 'operator': 'Opérateur', 'admin': 'Administrateur'}
USER_RE = r'^[a-z][a-z0-9_-]{2,31}$'
MSG_INTERACTIVE = 'session interactive requise : action refusée aux jetons d\'API'
# (nom, façon de se connecter) de l'appelant de la requête en cours, pour le journal d'audit
_APPELANT: contextvars.ContextVar[tuple[str, str]] = contextvars.ContextVar('appelant', default=('', ''))


@dataclass
class User:
    sub: str
    name: str
    role: str
    source: str            # local | oidc | ad | token
    groups: list[str] = field(default_factory=list)
    ident: Identite | None = None
    cookies: dict = field(default_factory=dict)
    ip: str = '-'

    def can(self, role: str) -> bool:
        return ROLES.get(self.role, -1) >= ROLES[role]

    def as_dict(self):
        return {'sub': self.sub, 'name': self.name, 'role': self.role, 'role_label': LIBELLES.get(self.role),
                'source': self.source, 'groups': self.groups}


def utilisateur(ident: Identite, cookies: dict | None = None, ip: str = '-') -> User:
    if ident.methode == 'jeton':
        return User(f'token:{ident.jeton}', f'jeton {ident.utilisateur.removeprefix("jeton:")}', ident.role, 'token',
                    ident=ident, ip=ip)
    return User(f'{ident.methode}:{ident.utilisateur}', ident.utilisateur, ident.role, ident.methode, list(ident.groupes),
                ident, dict(cookies or {}), ip)


def methode(acteur: str) -> str:
    """Façon de se connecter de l'auteur d'une ligne d'audit, si c'est l'appelant de la requête en cours."""
    nom, m = _APPELANT.get()
    return m if nom == acteur else ''


def need(role: str):
    async def dep(request: Request) -> User:           # async : le contexte de l'audit suit la route
        ident = getattr(request.state, 'identite', None)
        if ident is None:
            raise HTTPException(401, 'non authentifié')
        u = utilisateur(ident, request.cookies, request.client.host if request.client else '-')
        if not u.can(role):
            raise HTTPException(403, f'droit insuffisant (requis : {LIBELLES[role]})')
        _APPELANT.set((u.name, ident.methode))
        return u
    dep.role = role
    return dep


def require_reauth(u: User, preuve: str | None, jetons: bool = False):
    """Opérations destructives : mot de passe ou code TOTP du compte (champ « totp » de l'API), ou nouvelle connexion chez le
    fournisseur OIDC. Refusé aux jetons d'API : seule une session interactive y accède. Échecs freinés et journalisés.

    jetons=True : exception, justifiée à chaque appel (et tenue par tests/test_jetons_gestes.py) : le geste ne sort aucun secret,
    n'ouvre aucun accès et ne détruit aucune sauvegarde ; un outil d'exploitation le lance légitimement."""
    from . import administration, db
    if u.source == 'token':
        if not jetons:
            db.audit(u.name, u.ip, 'reauth', u.name, {'source': 'jeton'}, result='refusé')
            raise HTTPException(401, MSG_INTERACTIVE)
        return
    if u.ident is None:
        raise Refus(403, 'auth.humain_requis')
    administration.service().acces.reauth(u.ident, preuve, u.cookies, u.ip)

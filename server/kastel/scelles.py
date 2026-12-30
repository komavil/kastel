# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés de kastel (ksocle.sceau, ksocle.admin.scelles, constat T-13). Sur l'appliance immuable, la copie qui fait foi
est sur le disque système ; un accès changé sur le disque de données machine éteinte est remis au démarrage et signalé.
Comptes, double authentification, jetons d'API, OIDC, Active Directory, enrôlement, alertes et syslog : genres du socle commun
(kastel/administration.py). Propre à kastel : ce qui donne un rôle ou reçoit une session sans compte, c'est-à-dire
l'identité des vCenter (plugin du vSphere Client), l'adresse du plugin, les agents Hyper-V et leurs enrôlements.
Ailleurs (Docker, tests) : rien.

La copie est tenue par le moteur root commun (KASTEL_SCEAU_SOCK, posé par l'unité du service).
"""
from __future__ import annotations

import contextlib
import os
import re

from ksocle import sceau

# dernière présence, inventaire et portée changent sans arrêt : seules les écritures de l'identité comptent
_ECRIT = re.compile(r'\bhv_enrolment\b|\b(?:INTO|FROM) hv_agent\b|\bhv_agent SET token_hash\b|\b(?:INTO|FROM|UPDATE) vcenter\b')
VCENTER = ('host', 'username', 'thumbprint', 'instance_uuid', 'scope', 'created')
AGENT = ('host', 'token_hash', 'created')
garde = None                             # ksocle.admin.scelles.GardeAdmin du service (kastel/administration.py)


def actif() -> bool:
    return bool(os.environ.get('KASTEL_SCEAU_SOCK'))


def _creation(nom: str, schema: str) -> str:
    return next(s.strip() for s in schema.split(';\n') if f' {nom}(' in s)


def tables() -> dict[str, sceau.Table]:
    from . import db, hyperv
    return {'vcenters': sceau.Table('vcenter', 'id', VCENTER, _creation('vcenter', db.SCHEMA)),
            'agents': sceau.Table('hv_agent', 'id', AGENT, _creation('hv_agent', hyperv.SCHEMA)),
            'enrolements': sceau.Table('hv_enrolment', 'id', ('token_hash', 'created', 'expires', 'actor', 'used'),
                                       _creation('hv_enrolment', hyperv.SCHEMA)),
            'plugin': sceau.Table('setting', 'k', ('v',), _creation('setting', db.SCHEMA), retenir=lambda k: k == 'plugin')}


@contextlib.contextmanager
def _transaction():
    from . import db
    with db._wlock:
        yield db.conn()


def genres() -> dict[str, tuple]:
    """`Appli.genres` : accès propres, scellés avec ceux du socle commun."""
    m = sceau.MagasinSQLite(_transaction, tables())

    def acces(g: str) -> tuple:
        def lire() -> dict:
            with _transaction() as c:
                return m.tables[g].lire(c)
        return lire, lambda valeurs: m.remettre(g, valeurs)
    return {g: acces(g) for g in m.tables}


def preparer() -> None:
    """Avant la première ouverture de la base par le service, sur l'appliance : base du disque de données assainie. Ailleurs : rien."""
    global garde
    from . import config, db
    garde = None
    if not actif():
        return
    from ksocle.admin import assainir_au_demarrage
    assainir_au_demarrage('kastel', config.DB)
    with db._wlock:
        sceau.assainir(db.conn(), [*tables().values()])


# ------------------------------------------------------------------------------------------- service
def ecrit(sql: str, args=()) -> None:
    """Appelé par la base de kastel après chaque écriture."""
    if garde is not None and (_ECRIT.search(sql) or ('setting' in sql and ('plugin' in args or "'plugin'" in sql))):
        garde.marquer()


def _ligne_conforme(genre: str, ligne: dict) -> bool:
    return garde is None or garde.conforme(genre, ligne['id'], {k: ligne[k] for k in tables()[genre].champs})


def vcenter_conforme(ligne: dict) -> bool:
    return _ligne_conforme('vcenters', ligne)


def agent_conforme(ligne: dict) -> bool:
    return _ligne_conforme('agents', ligne)

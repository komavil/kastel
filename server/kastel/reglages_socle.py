# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages de sauvegarde pour la configuration signée de l'appliance (appliance/kastel_socle/configuration.py). Lancé en root par
le moteur commun : `python3 -m kastel.reglages_socle lire|appliquer|occupe|deploiement` ; une ligne JSON sur la sortie, erreurs sur la sortie d'erreur.

Hors de ces réglages : nom, réseau et syslog (partie commune de la configuration), comptes et OIDC (accès scellés), secrets."""
from __future__ import annotations

import json
import os
import sys

from . import config, configfile, db, socle_kastel, travaux

HORS = ('format', 'version', 'meta', 'system', 'network', 'admin', 'users', 'oidc', 'secrets')


def lire() -> dict:
    """Mêmes réglages, même texte : sections vides absentes, ordre des listes fixé par l'export."""
    if not os.path.isfile(config.DB):
        raise RuntimeError('base de kastel absente')
    db.init()
    d = configfile.export_dict()
    return {k: v for k, v in d.items() if k not in HORS and v not in ([], {}, None)}


def appliquer(d: dict) -> dict:
    """Contrôlés et appliqués comme un fichier importé : ajoute et modifie, ne supprime rien."""
    if not isinstance(d, dict) or set(d) & set(HORS):
        raise ValueError('réglages de sauvegarde seulement')
    db.init()
    return configfile.apply(configfile.validate({'format': configfile.FORMAT, 'version': configfile.VERSION, **d}), None,
                            'configuration-signee', 'console')


def occupe() -> dict:
    """Travaux que seule la base connaît (kastel.travaux.sessions), en français et en anglais."""
    if not os.path.isfile(config.DB):
        return {'ici': [], 'bloques': []}
    db.init()
    return dict(zip(('ici', 'bloques'), ([[x, travaux.ANGLAIS[x]] for x in sorted(l)] for l in travaux.sessions())))


def deploiement(d: dict) -> dict:
    """Fichier de configuration du déploiement, avant le premier démarrage du service. Rend l'identité demandée, que le moteur pose.
    Une reprise après une coupure garde les comptes déjà créés."""
    db.init()
    socle_kastel._differee[:] = [{}]
    try:
        r = configfile.firstboot(d['texte'], d.get('phrase'), reprise=True)
        return {'applied': r.get('applied'), 'missing': r.get('missing'), 'identite': socle_kastel._differee[0]}
    finally:
        socle_kastel._differee.clear()


COMMANDES = {'lire': (lire, False), 'appliquer': (appliquer, True), 'occupe': (occupe, False), 'deploiement': (deploiement, True)}


def main(a: list[str]) -> int:
    if len(a) != 1 or a[0] not in COMMANDES:
        print('kastel.reglages_socle ' + '|'.join(COMMANDES), file=sys.stderr)
        return 2
    f, entree = COMMANDES[a[0]]
    try:
        r = f(json.loads(sys.stdin.read())) if entree else f()
    except Exception as e:  # noqa: BLE001 - raison courte, rendue au moteur
        print(configfile.errors_text(e) if hasattr(e, 'errors') else f'{type(e).__name__} : {e}', file=sys.stderr)
        return 1
    print(json.dumps(r, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

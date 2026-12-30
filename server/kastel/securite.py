# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que kastel fournit à la page Sécurité du socle commun (ksocle.admin.securite) : inventaire des composants compilés
(crates du moteur, bibliothèques du plugin : fichiers de verrouillage livrés avec le paquet)."""
from __future__ import annotations

import json
import os
import urllib.parse

ICI = os.path.dirname(os.path.abspath(__file__))
DEPOT = os.path.join(ICI, '..', '..')
# paquet installé (copiés par appliance/construire-etape.sh) puis dépôt
VERROUS = {'cargo': (os.path.join(ICI, 'sbom', 'Cargo.lock'), os.path.join(DEPOT, 'engine', 'Cargo.lock')),
           'npm': (os.path.join(ICI, 'sbom', 'package-lock.json'), os.path.join(DEPOT, 'plugin', 'package-lock.json'))}


def _lock(quoi: str) -> str | None:
    return next((p for p in VERROUS[quoi] if os.path.isfile(p)), None)


def sbom() -> dict:
    """CycloneDX des composants compilés dans kastel : crates du moteur, bibliothèques livrées dans le plugin."""
    import tomllib
    c = []
    p = _lock('cargo')
    if p:
        with open(p, 'rb') as f:
            for x in tomllib.load(f).get('package', []):
                if x.get('source'):              # sans « source » : le moteur lui-même
                    c.append({'purl': f"pkg:cargo/{x['name']}@{x['version']}"})
    p = _lock('npm')
    if p:
        with open(p, encoding='utf-8') as f:
            for k, x in json.load(f).get('packages', {}).items():
                if k and not x.get('dev') and x.get('version'):
                    nom = k.rsplit('node_modules/', 1)[-1]
                    c.append({'purl': f"pkg:npm/{urllib.parse.quote(nom)}@{x['version']}"})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': c}


def images(r: dict) -> dict:
    """Page Sécurité : chaque faille rattachée à son image. Paquets Debian de l'image de kastel (liste écrite à la
    construction) ou base dpkg du socle ; crates, npm et Python hors Debian : toujours kastel."""
    from ksocle import cve
    appli = {p['nom'] for p in cve.inventaire_image()}
    if not appli:
        return r                             # hors appliance à deux images
    socle = {p['nom'] for p in cve.inventaire_dpkg()}
    for c in (r.get('resultat') or {}).get('constats') or []:
        b = set(c.get('binaires') or [c.get('paquet')])
        c['images'] = ['appli'] if c.get('ecosysteme') != 'debian' else \
            [n for n, s in (('socle', socle), ('appli', appli)) if b & s] or ['socle']
    return r

#!/usr/bin/env python3
"""Génère la section « Ports » de kastel à partir de la source unique tools/docs/ports_data.py :
  docs/images/ports-<déploiement>-{fr,en}.svg   un schéma par façon de déployer
  docs/ports.md, docs/ports.en.md, docs/ports.html
  server/kastel/static/ports/ports-data.json    données de la page Administration › Ports (rendue par
                                                ports-view.js de ksocle) et de l'onglet Ports du plugin,
                                                servies par GET /api/v1/ports et /plugin/api/ports
Composant commun : ksocle.ports (bibliothèque commune figée dans server/kastel/_vendor), ports-view.js servi par l'appli
depuis ksocle.

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE / 'server'))
import kastel  # noqa: E402,F401  (place kastel/_vendor, donc ksocle, dans sys.path)
from ksocle.ports import schema as ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

UI_JSON = RACINE / 'server' / 'kastel' / 'static' / 'ports' / 'ports-data.json'

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_json=UI_JSON):
        print(p.relative_to(RACINE))

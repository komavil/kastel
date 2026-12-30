"""Page « Ports » (Administration › Ports, GET /api/v1/ports) et onglet Ports du plugin (/plugin/api/ports) : données
générées static/ports/ports-data.json, rendues par static/ports-view.js (composant commun).

Source unique : tools/docs/ports_data.py ; tools/docs/schema-ports.py régénère ce fichier, les schémas et
docs/ports*.md / docs/ports.html. Ne pas éditer le JSON à la main.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DONNEES = Path(__file__).resolve().parent / 'static' / 'ports' / 'ports-data.json'


@lru_cache(maxsize=1)
def public() -> dict:
    return json.loads(DONNEES.read_text(encoding='utf-8'))

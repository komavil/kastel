# SPDX-License-Identifier: AGPL-3.0-or-later
"""Essais communs de ksocle (commun/, copie figée) appliqués à kastel."""
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent / 'commun'))
sys.path.insert(1, str(RACINE / 'server' / 'kastel' / '_vendor'))

MACHINE = 'service simulé par le module principal des autres applis (main.socle) → server/tests/test_acces_scelles.py'
SANS_OBJET = {
    'test_repris_du_socle': 'règles udev et générateur des paquets de stockage → server/tests/test_deux_images.py',
    'test_script_de_construction': 'ntfs-3g refait et moteur Rust → server/tests/test_deux_images.py',
    'test_commandes_de_secours_sans_charger_l_appli': 'kastel ouvre sa propre base → server/tests/test_acces_admin.py',
}


def pytest_collection_modifyitems(items):
    for i in items:
        if i.path.parent.name != 'commun':
            continue
        raison = SANS_OBJET.get(i.originalname) or (MACHINE if {'machine'} & set(i.fixturenames) else None)
        if raison or i.originalname == 'test_hors_appliance_rien_ne_change':
            i.add_marker(pytest.mark.skip(reason=raison or MACHINE))

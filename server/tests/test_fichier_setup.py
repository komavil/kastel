# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page kastel-setup.html : fabriquée par ksocle depuis appliance/setup/setup.json. Sa lecture au premier démarrage est essayée par
ksocle."""
import subprocess
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]


def test_page_fabriquee_avec_les_livrables(tmp_path):
    p, f = RACINE / 'appliance', tmp_path / 'p.html'
    subprocess.run([sys.executable, '-I', str(RACINE / 'server/kastel/_vendor/ksocle/page_setup/generer.py'), str(p / 'setup/setup.json'), '--version', '0.0.1-alpha', '--sortie', str(f)],
                   check=True, capture_output=True)
    t = f.read_text()
    assert '"appli":"kastel"' in t and '"label":"KASTEL"' in t and "default-src 'none'" in t
    b = (p / 'build-appli.sh').read_text()
    assert b.index('generer.py') < b.index('sha256sum kastel-setup.html >> SHA256SUMS') < b.index('signer "$OUT/SHA256SUMS"')

"""ntfs-3g refait pour Debian 13 (appliance/refaire-ntfs-3g.sh) : ce qui se contrôle sans construire. La construction elle-même
demande le réseau (dépôts Debian)."""
import importlib.util
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).resolve().parents[2] / 'appliance'
SCRIPT = (APPLIANCE / 'refaire-ntfs-3g.sh').read_text(encoding='utf-8')
BUILD = (APPLIANCE / 'build-appli.sh').read_text(encoding='utf-8')
ATTENDUE = re.search(r"^ATTENDUE='([^']+)'", SCRIPT, re.M)[1]
REFAITE = re.search(r'^REFAITE="(.*)"$', SCRIPT, re.M)[1].replace('$ATTENDUE', ATTENDUE)


@pytest.mark.skipif(not shutil.which('dpkg'), reason='dpkg absent')
def test_la_correction_de_debian_13_reprend_la_main():
    """Une mise à jour de sécurité de trixie garde le numéro amont 2022.10.3 : elle doit passer devant."""
    amont, revision = ATTENDUE.rsplit('+deb13u', 1)
    for v in (f'{amont}+deb13u{int(revision) + 1}', '1:2026.11.30-2', '1:2026.12.17-1~deb13u1'):
        assert subprocess.run(['dpkg', '--compare-versions', v, 'gt', REFAITE]).returncode == 0, v
    assert subprocess.run(['dpkg', '--compare-versions', REFAITE, 'gt', ATTENDUE]).returncode == 0


def test_veille_debian_previent(tmp_path):
    f = Path(os.environ.get('SOCLE_IMMUABLE_SRC') or APPLIANCE.parents[1] / '.wt-socle-separe') / 'outils/veille-debian.py'
    if not f.exists():
        pytest.skip('outil du socle absent')
    s = importlib.util.spec_from_file_location('veille_ntfs', f)
    v = importlib.util.module_from_spec(s)
    s.loader.exec_module(v)
    t = tmp_path / 'paquets-kastel.txt'
    t.write_text(f'ntfs-3g ntfs-3g {REFAITE} {REFAITE}\n')

    def depot(x):
        return {'ntfs-3g': [{'nom': 'ntfs-3g', 'version': x, 'depot': 'trixie-security', 'source': 'ntfs-3g', 'version_source': x,
                             'construit_avec': [], 'explicite': False}]}
    assert v.comparer_depots(v.lire_sbom(t), depot(ATTENDUE)) == ([], [])
    suivante = '1:2022.10.3-5+deb13u4'
    assert v.comparer_depots(v.lire_sbom(t), depot(suivante))[0][0]['disponible'] == suivante


def test_sources_signees_et_environnement_jetable():
    assert '--format=null' in SCRIPT and 'allow-unauthenticated' not in SCRIPT and 'trusted=yes' not in SCRIPT
    assert 'allow-insecure' not in SCRIPT and re.search(r'^SOMME_DSC=[0-9a-f]{64}$', SCRIPT, re.M)
    sid = [x for x in SCRIPT.splitlines() if ' sid main' in x]
    assert len(sid) == 1 and sid[0].strip().startswith('"deb-src ')       # aucun paquet binaire de sid
    assert SCRIPT.index('sha256sum -c') < SCRIPT.index('dpkg-source -x') and 'nocheck' not in SCRIPT


def test_image_prend_le_paquet_refait():
    assert BUILD.index('refaire-ntfs-3g.sh" "$W/refaits"') < BUILD.index('apt-get install -y') < BUILD.index('paquet refait non installé')
    p = re.search(r'^PAQUETS="[^"]+"', BUILD, re.M)[0]                      # sinon (Debian a corrigé) : son paquet
    remplace = next(x.strip() for x in BUILD.splitlines() if x.strip().startswith('PAQUETS="${PAQUETS/'))
    r = subprocess.run(['bash', '-c', f'R=/x; cd() {{ :; }}; {p}; {remplace}; echo $PAQUETS'], capture_output=True, text=True)
    assert ' ntfs-3g ' in p and ' ntfs-3g ' not in r.stdout and ' /tmp/refaits/' in r.stdout and 'nfs-common' in r.stdout


def test_dossier_absent_refuse(tmp_path):
    r = subprocess.run([APPLIANCE / 'refaire-ntfs-3g.sh', tmp_path / 'absent'], capture_output=True, text=True)
    assert r.returncode == 2 and r.stdout == ''

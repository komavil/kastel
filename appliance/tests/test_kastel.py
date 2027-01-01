# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kastel : ce qui remplace les essais communs sans objet pour un service root (raisons : conftest.py)."""
import os
import re
import sqlite3
import subprocess
import sys

from test_appliance import D, APPLIANCE, RACINE, SYSTEMD, app_conf, env, unite  # noqa: F401


def test_unite_du_service():
    t = (SYSTEMD / 'kastel.service').read_text()
    s, u = unite('kastel.service')['Service'], unite('kastel.service')['Unit']
    assert 'User' not in s and s['ExecStart'].startswith('/usr/bin/python3 -P -s -m kastel.cli serve') and s['ExecStart'].endswith('--port 443')
    assert s['EnvironmentFile'] == '/run/kastel-env/kastel.env' and s['NoNewPrivileges'] == s['ProtectHome'] == s['PrivateTmp'] == 'yes'
    assert '-/usr/bin/vmware-rpctool' in s['InaccessiblePaths']
    for v in ('KASTEL_SCEAU_SOCK=/run/kastel-socle/socle.sock', 'KASTEL_CLE_SESSION=/run/kastel/session.key',
              'KASTEL_PAUSE=/run/kastel-socle/pause.json', 'KASTEL_APPLIANCE=1', 'PYTHONPATH=/usr/lib/kastel'):
        assert f'Environment={v}\n' in t, v
    assert {'kastel-premier.service', 'nftables.service'} <= set(u['Requires'].split())
    assert {'socle-config-arret.service', 'kastel-coupure.service', 'kastel-socle.service'} <= set(u['After'].split())
    assert u['OnFailure'] == 'kastel-echec.service'


def test_unites_fabriquees(tmp_path, capsys):
    """L'unité de kastel n'est jamais réécrite ; toutes les autres viennent de ksocle, la construction active celles rendues."""
    from ksocle.appliance import unites
    assert unites.ecrire(str(tmp_path)) == 0
    actives = set(capsys.readouterr().out.split())
    assert {'kastel.service', 'kastel-premier.service', 'kastel-socle.service', 'kastel-coupure.path', 'kastel-coupure.timer'} <= actives
    assert not (tmp_path / 'kastel.service').exists()
    assert all((tmp_path / x).is_file() for x in actives - {'kastel.service'})
    c = (APPLIANCE / 'configurer-systeme.sh').read_text()
    assert 'UNITES="$(kastel-ctl unites /etc/systemd/system)"\nsystemctl enable $UNITES nftables.service' in c


def test_restaurations_et_reprises_intouchables():
    assert D.intouchables == ('restauration_appli', 'restauration', 'reprise') and all(D.travaux[n].duree for n in D.intouchables)


def test_voies_sans_echange_a_chaud():
    c = app_conf()
    assert c['SOCLE_VOIES'] == 'soft-reboot kexec' and 'SOCLE_SERVICES' not in c and 'SOCLE_A_CHAUD' not in c


def test_pare_feu():
    t = (APPLIANCE / 'nftables.conf').read_text()
    assert t.count('policy drop;') == 2 and re.findall(r'^ *(?:tcp|udp) dport (.*) accept', t, re.M) == ['{ 443 }']


def test_boucles_de_surveillance():
    t = (RACINE / 'server/kastel/app.py').read_text()
    assert 'asyncio.create_task(sante.relancee(b.boucle)) for b in (adm.alertes, adm.securite, adm.coupure)' in t


def test_livrables_signes():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'signer "$OUT/kastel_$V.manifeste"' in b and 'signer "$OUT/SHA256SUMS"' in b and 'gpgv --keyring' in b
    assert 'secours' not in b and 'kastel-ops' not in b and '/opt/kastel' not in b


def test_construction_controle_les_copies():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'from ksocle.appliance import controle' in b and b.index('import controle') < b.index('construire-couche.sh" monter')


def test_reglages_effaces(tmp_path):
    """Réinitialisation des réglages : comptes et réglages vidés, audit et données gardés ; base absente = rien à faire, rien de créé."""
    d = tmp_path / 'data'
    d.mkdir()

    def lancer():
        return subprocess.run([sys.executable, '-B', '-m', 'kastel.cli', 'reglages-effacer', *D.tables_reglages], cwd=RACINE / 'server',
                              env={**{k: v for k, v in os.environ.items() if not k.startswith('KASTEL_')}, D.var_donnees: str(d)}, capture_output=True, text=True, timeout=60)
    r = lancer()
    assert r.returncode == 0 and list(d.iterdir()) == [], r.stderr
    c = sqlite3.connect(d / 'kastel.db')
    for t in ('socle_comptes', 'socle_audit', 'setting', 'point'):
        c.execute(f'CREATE TABLE {t} (x)')
        c.execute(f'INSERT INTO {t} VALUES (1)')
    c.commit()
    c.close()
    r = lancer()
    assert r.returncode == 0, r.stderr
    c = sqlite3.connect(d / 'kastel.db')
    n = {t: c.execute(f'SELECT count(*) FROM {t}').fetchone()[0] for t in ('socle_comptes', 'socle_audit', 'setting', 'point')}
    assert n == {'socle_comptes': 0, 'socle_audit': 1, 'setting': 0, 'point': 1}

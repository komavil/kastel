"""Accès administrateur (règle commune des appliances, 0.2.0) : propriétés OVF, compte de l'OVF avec ou sans double
authentification, code de premier accès, connexion, ré-authentification, bannière de la console, reset-admin."""
import importlib.util
import os
import re
import xml.etree.ElementTree as ET

import pytest

from compte import PW, audit, compte, enroler, entrer, ligne, navigateur
from kastel import cli, config

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


@pytest.fixture()
def env(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'VAR', str(tmp_path))
    return navigateur()


def console(capsys, *args):
    """Commande de la console ; rend le code de premier accès affiché."""
    assert cli.main(list(args)) == 0
    return re.search(r'[0-9A-F]{4}(?:-[0-9A-F]{4}){3}', capsys.readouterr().out)[0]


# ------------------------------------------------------------------------------------------------ OVF
def test_ovf_proprietes_communes_et_traduction():
    spec = importlib.util.spec_from_file_location('ovf', os.path.join(RACINE, 'appliance', 'ovf.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    txt = m.ovf('0.2.0', __file__, 10, 100, ('d2.vmdk', 10, 100))
    ns = {'o': 'http://schemas.dmtf.org/ovf/envelope/1'}
    o = '{http://schemas.dmtf.org/ovf/envelope/1}'
    racine = ET.fromstring(txt)
    assert racine.get('{http://www.w3.org/XML/1998/namespace}lang') == 'fr-FR'
    ps = racine.find('.//o:ProductSection', ns)
    ordre, cats = [], []
    for e in ps:
        if e.tag == o + 'Category':
            cats.append(e.text)
        elif e.tag == o + 'Property':
            ordre.append(e.get(o + 'key'))
    assert ordre == ['kastel.hostname', 'kastel.ntp', 'kastel.syslog', 'kastel.language', 'kastel.ip', 'kastel.gateway', 'kastel.dns',
                     'kastel.domain', 'kastel.admin_user', 'kastel.admin_password', 'kastel.admin_totp', 'kastel.root_password']
    assert cats == ['Système', 'Réseau', 'Compte administrateur']
    props = {p.get(o + 'key'): p for p in ps.iter(o + 'Property')}
    assert props['kastel.admin_totp'].get(o + 'type') == 'boolean'
    assert props['kastel.admin_totp'].get(o + 'value') == 'false'
    assert props['kastel.admin_user'].get(o + 'value') == 'kastel-admin'
    assert props['kastel.admin_password'].get(o + 'password') == 'true'
    assert 'MinLen' not in (props['kastel.admin_password'].get(o + 'qualifiers') or '')
    ids = {e.get(o + 'msgid') for e in ps.iter() if e.get(o + 'msgid')}
    en = racine.find('o:Strings', ns)
    assert en.get('{http://www.w3.org/XML/1998/namespace}lang') == 'en-US'
    assert ids == {m.get(o + 'msgid') for m in en}
    assert any(m.text == 'Enable two-factor authentication (TOTP)' for m in en)


# ------------------------------------------------------------------------------------------------ code de premier accès
def test_enrolement_sans_totp(env, capsys):
    c = console(capsys, 'enroll-code', '--new')
    assert enroler(env, c, 'adm.essai!').status_code in (400, 422)
    assert enroler(env, 'FFFF-FFFF-FFFF-FFFF').status_code == 401
    assert enroler(env, c).status_code == 200
    assert env.get('/api/v1/me').json()['totp'] is False
    assert enroler(env, c, 'x-y-z').status_code == 409


def test_enrolement_avec_totp(env, capsys):
    assert enroler(env, console(capsys, 'enroll-code', '--new'), totp=True).status_code == 200
    assert env.get('/api/v1/me').json()['totp'] is True


# ------------------------------------------------------------------------------------------------ secours
def test_reset_admin(env, capsys):
    compte('kastel-admin', PW, 'admin')
    assert entrer(env).status_code == 200
    assert env.get('/api/v1/me').status_code == 200
    nouveau = console(capsys, 'reset-admin')
    assert env.get('/api/v1/me').status_code == 401                 # sessions fermées
    assert entrer(env).status_code == 401
    assert env.get('/api/v1/auth/methods').json()['needs_enrollment'] is True
    assert ligne('kastel-admin') is None and audit('admin.reset')[0]['acteur'] == 'console'
    assert enroler(env, nouveau).status_code == 200


def test_reset_totp_et_compte_inconnu(env, capsys):
    compte('kastel-admin', PW, 'admin')
    assert cli.main(['reset-totp', 'kastel-admin']) == 0 and capsys.readouterr().out.startswith('otpauth://')
    with pytest.raises(SystemExit):
        cli.main(['reset-totp', 'inconnu'])


def test_console_avant_le_premier_demarrage(tmp_path, monkeypatch, capsys):
    """La base est créée par le service, sous son verrou : jamais par une commande de la console."""
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'absente.db'))
    assert cli.main(['enroll-code']) == 1 and not os.path.exists(config.DB) and 'démarré' in capsys.readouterr().err


def test_config_destination_base_abimee(tmp_path, monkeypatch, capsys):
    """65 : réglages illisibles ; 69 : jamais démarré."""
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'k.db'))
    assert cli.main(['config-destination', 'lister']) == 69
    (tmp_path / 'k.db').write_bytes(b'pas une base' * 900)
    capsys.readouterr()
    assert cli.main(['config-destination', 'lister']) == 65 and 'illisibles' in capsys.readouterr().err

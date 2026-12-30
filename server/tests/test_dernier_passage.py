# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglage abîmé au démarrage, reset-admin et son service, valeurs recopiées par root dans un fichier
de configuration, gestes qui ouvrent un accès."""

import pytest

from compte import PW, jeton, par_jeton
from kastel import adresses, appbackup as ab, bandes, configfile, db, hyperv, kstorenodes, partages, proxmox, systeme
from test_appbackup import PHRASE, env  # noqa: F401 — fixture
from test_jetons_gestes import SMB, etat, refuse, session, voleur  # noqa: F401 — fixtures


# ------------------------------------------------------------------------------------------------ réglage abîmé
ABIMES = ['{coupé', '', '[' * 5000, '"texte"', '[1]', '{"management": 3}', '{"management": {"address": ["x"], "dns": "y"}}',
          '{"hostname": {"a": 1}, "ntp": [1, null]}', '{"ntp": "x"}', '3']


# ------------------------------------------------------------------------------------------------ reset-admin
# ------------------------------------------------------------------------------------------------ valeurs recopiées par root
MAUVAISES = ['fe80::1%x\nDNS=192.0.2.66', 'fe80::1%eth0', '192.0.2.1\n', '192.0.2.1\nDNS=192.0.2.66', ' 192.0.2.1', '%', 3, None, b'\0\0\0\0']


@pytest.mark.parametrize('v', MAUVAISES)
def test_adresse_avec_zone_ou_retour_a_la_ligne(v):
    with pytest.raises(ValueError):
        adresses.ip(v)
    with pytest.raises(ValueError):
        adresses.interface(v + '/64' if isinstance(v, str) else v)


def test_reseau_et_ntp_controles():
    """Passerelle, DNS ou heure sur deux lignes : refusés avant d'être demandés au moteur root."""
    piege = 'fe80::1%x\nDNS=192.0.2.66'
    for k in ('gateway', 'dns'):
        v = {'mode': 'static', 'address': '192.0.2.20/24', k: [piege] if k == 'dns' else piege}
        with pytest.raises(ValueError):
            configfile.Management(**v)
        with pytest.raises(systeme.HTTPException) as e:
            systeme.poser_reseau(v, 'essai')
        assert e.value.status_code == 400
    for v in ({'hostname': 'kastel\nx'}, {'hostname': 'kastel\n'}, {'timezone': 'Europe/Paris\n'}, {'ntp': ['ntp.exemple.lab\n']}):
        with pytest.raises(ValueError):
            configfile.System(**v)
    for v in ('ntp.exemple.lab\n[Link]\nx', 'a b', piege):
        with pytest.raises(systeme.HTTPException) as e:
            systeme.poser_machine(None, None, [v], 'essai')
        assert e.value.status_code == 400
    with pytest.raises(kstorenodes.KstoreError):
        kstorenodes._ip_valide(piege)


def test_identifiants_de_montage(fresh_db):
    """Fichier « clé=valeur » de mount.cifs : un mot de passe sur deux lignes y ajouterait une directive."""
    v = {'name': 'donnees', 'protocol': 'smb', 'server': 'nas.exemple.lan', 'path': 'Donnees', 'username': 'svc'}
    for p in ('mdp\ndomain=intrus', 'mdp\r', 'mdp\0', 'mdp\u2028x'):
        with pytest.raises(partages.ShareError):
            partages.creer({**v, 'password': p}, 'essai')
        with pytest.raises(ab.AppBackupError):
            ab.poser_reglages({'destination': SMB, 'destination_password': p}, 'essai')
        with pytest.raises(ab.AppBackupError):
            ab.Destination(ab.valider_destination(SMB), p)
    with pytest.raises(partages.ShareError):
        partages.creer({**v, 'server': 'fe80::1%x\ny', 'password': 'mdp'}, 'essai')
    assert partages.creer({**v, 'password': 'mdp à accents é%=,'}, 'essai')['name'] == 'donnees'


def test_nom_iscsi_illisible_remplace(fresh_db):
    db.set_setting('bande_initiateur', 'iqn.2005-03.org.open-iscsi:0123456789ab\n')
    assert '\n' not in bandes.nom_initiateur()


# ------------------------------------------------------------------------------------------------ sauvegarde de l'application
def test_champ_absent_garde_le_reglage(etat):  # noqa: F811
    ab.poser_reglages({'enabled': True, 'time': '04:10', 'retention': 20, 'destination': SMB, 'destination_password': 'mdp-nas',
                       'passphrase': PHRASE}, 'essai')
    avant = ab.reglages()
    a = par_jeton(jeton('automate', 'admin'))
    assert a.put('/api/v1/appbackup/settings', json={}).status_code == 200 and ab.reglages() == avant
    assert a.put('/api/v1/appbackup/settings', json={'time': '05:00', 'retention': 30}).status_code == 200
    assert ab.reglages() == {**avant, 'time': '05:00', 'retention': 30} and db.read_secret(ab.SECRET_DEST) == 'mdp-nas'


def test_sauvegarde_coupee_ou_reduite(voleur):  # noqa: F811
    ab.poser_reglages({'enabled': True, 'retention': 20, 'destination': SMB, 'destination_password': 'mdp-nas', 'passphrase': PHRASE},
                      'essai')
    avant = ab.reglages()
    for corps in ({'enabled': False}, {'retention': 19}, {'enabled': False, 'retention': 30, 'totp': 'mauvais'}):
        refuse(voleur.put('/api/v1/appbackup/settings', json=corps))
    assert ab.reglages() == avant
    assert session().put('/api/v1/appbackup/settings', json={'enabled': False, 'retention': 3, 'totp': PW}).json()['retention'] == 3


# ------------------------------------------------------------------------------------------------ gestes qui ouvrent un accès
FP = ':'.join(['AB'] * 32)
OUVRANTS = [
    ('POST', '/api/v1/vcenters', {'host': 'vc.exemple.lab', 'username': 'x', 'password': 'x', 'thumbprint': FP}),
    ('PUT', '/api/v1/system/network', {'mode': 'dhcp', 'dns': ['192.0.2.66']}),
    ('PUT', '/api/v1/system/host', {'ntp': ['ntp.intrus.exemple']}),
    ('PUT', '/api/v1/system/tls', {'certificate': 'x', 'key': 'x'}),
    ('POST', '/api/v1/system/tls/selfsigned', {}),
    ('POST', '/api/v1/hyperv/enrolments', {}),
    ('POST', '/api/v1/proxmox/clusters', {'name': 'x', 'host': '192.0.2.1'}),
    ('PUT', '/api/v1/proxmox/clusters/p1', {'fingerprint': FP}),
    ('POST', '/api/v1/proxmox/clusters/p1/nodes/pve-01a/trust', {'ip': '192.0.2.66', 'host_fp': 'SHA256:' + 'A' * 43}),
    ('POST', '/api/v1/kstore/nodes/k1/functions', {'function': 'reprise', 'clients': ['192.0.2.66']}),
    ('POST', '/api/v1/reprise/offsite/targets', {'name': 'ailleurs', 'kind': 'depot', 'repository_id': 'r1'}),
]


@pytest.mark.parametrize('methode, url, corps', OUVRANTS)
def test_geste_ouvrant_refuse(voleur, methode, url, corps):  # noqa: F811
    refuse(voleur.request(methode, url, json=corps))
    refuse(voleur.request(methode, url, json={**corps, 'totp': 'mauvais'}))
    assert not db.q('SELECT 1 FROM hv_enrolment') and not db.q("SELECT 1 FROM vcenter WHERE host='vc.exemple.lab'")


def test_geste_ouvrant_avec_preuve(etat, monkeypatch):  # noqa: F811
    c = session()
    monkeypatch.setattr(hyperv, 'fingerprint', lambda: FP)
    r = c.post('/api/v1/hyperv/enrolments', json={'totp': PW})
    assert r.status_code == 200 and r.json()['token'] and len(db.q('SELECT 1 FROM hv_enrolment')) == 1
    recu = {}
    monkeypatch.setattr(proxmox, 'modifier', lambda cid, b, acteur: recu.update(b) or {})
    assert c.put('/api/v1/proxmox/clusters/p1', json={'work_dir': '/var/tmp/x', 'totp': PW}).status_code == 200
    assert recu == {'work_dir': '/var/tmp/x'}


def test_jeton_exploitation_cree_par_une_personne(etat):  # noqa: F811
    """ksocle : un jeton qui agit (operator, admin) demande une preuve et ne se crée jamais par un jeton."""
    a, c = par_jeton(jeton('automate', 'admin')), session()
    for role in ('operator', 'admin'):
        assert a.post('/api/v1/access/tokens', json={'name': 'x', 'role': role, 'days': 1}).status_code in (401, 403)
        assert c.post('/api/v1/access/tokens', json={'name': 'x', 'role': role, 'days': 1}).status_code == 401

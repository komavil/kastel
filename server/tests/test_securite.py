# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Sécurité : CVE des deux images (socle et kastel), droits, accord réseau, import hors ligne, alertes."""
import json
import os
import time

import pytest
from anyio.from_thread import start_blocking_portal

from compte import AUDIT, jeton, navigateur, par_jeton
from kastel import administration, db, securite
from test_socle import PW, client, socle  # noqa: F401 - faux socle et client connecté

BASE = {'openssl': {'CVE-2026-0001': {'description': 'faille <b>x</b>', 'releases': {'trixie': {
            'status': 'resolved', 'fixed_version': '3.5.9', 'urgency': 'high'}}}},
        'samba': {'CVE-2026-0002': {'description': 'faille samba', 'releases': {'trixie': {
            'status': 'open', 'urgency': 'high'}}}}}


@pytest.fixture()
def deux(client, monkeypatch):  # noqa: F811
    """Inventaire simulé : openssl dans le socle, smbclient dans l'image de kastel."""
    from ksocle import cve
    monkeypatch.setattr(cve, 'inventaire_dpkg', lambda *a: [cve.paquet('debian', 'libssl3t64', '3.5.1', 'openssl', '3.5.1', 'dpkg')])
    monkeypatch.setattr(cve, 'inventaire_image', lambda *a: [cve.paquet('debian', 'smbclient', '4.22.1', 'samba', '4.22.1', 'dpkg')])
    monkeypatch.setattr(cve, 'release_systeme', lambda *a: 'trixie')
    s = administration.service().securite
    monkeypatch.setattr(s.client, 'telecharger', lambda *a, **k: pytest.fail('accès réseau sans accord'))
    # une seule boucle pour toutes les requêtes, comme le service : sinon le contrôle lancé en tâche de fond est annulé
    # avec la boucle de la requête d'import
    with start_blocking_portal() as client.portal:
        yield s
    client.portal = None


def attendre(s):
    for _ in range(200):
        if not s.en_cours and not s._verrou.locked():
            return
        time.sleep(0.02)
    pytest.fail('contrôle non terminé')


def test_import_controle_et_image_de_chaque_faille(client, socle, deux):  # noqa: F811
    r = client.post('/api/v1/security/import?filename=debian.json', content=json.dumps(BASE).encode())
    assert r.status_code == 200, r.text
    attendre(deux)
    d = client.get('/api/v1/security').json()
    par = {c['id']: c for c in d['resultat']['constats']}
    assert par['CVE-2026-0001']['images'] == ['socle'] and par['CVE-2026-0002']['images'] == ['appli']
    assert d['resultat']['en_ligne'] is False
    # crates du moteur et bibliothèques du plugin inventoriées, sans base importée pour elles : dit
    assert d['resultat']['inventaire']['autres'] > 100
    assert any('OSV' in e['detail'] for e in d['resultat']['erreurs'])


def test_alerte_une_seule_fois(client, socle, deux):  # noqa: F811
    client.post('/api/v1/security/import?filename=debian.json', content=json.dumps(BASE).encode())
    attendre(deux)
    al = administration.service().alertes
    al.tour()
    a = [p['titre_fr'] for p in al.problemes()]
    assert sum('CVE-2026-0001' in x for x in a) == 1 and not any('{' in x for x in a)
    al.tour()
    assert [p['titre_fr'] for p in al.problemes()] == a


def test_accord_reseau_desactive_par_defaut_et_audite(client, socle, deux):  # noqa: F811
    assert client.get('/api/v1/security').json()['reglages']['actif'] is False
    assert client.put('/api/v1/security/settings', json={'debian_url': 'http://127.0.0.1/x'}).status_code == 422
    r = client.put('/api/v1/security/settings', json={'actif': True})
    assert r.status_code == 200 and r.json()['reglages']['consenti_par']
    assert db.one(f"SELECT target FROM {AUDIT} WHERE action='security.consent'")['target'] == 'on'


def test_droits(client, socle, deux):  # noqa: F811
    t = par_jeton(jeton('lecture', 'reader'))
    assert t.get('/api/v1/security').status_code == 403                # exploitant et administrateur
    assert par_jeton(jeton('exploitant', 'operator')).get('/api/v1/security').status_code == 200
    assert t.put('/api/v1/security/settings', json={'actif': True}).status_code == 403
    assert t.post('/api/v1/security/check').status_code == 403
    assert t.post('/api/v1/security/import', content=b'{}').status_code == 403
    assert t.delete('/api/v1/security/import/debian').status_code == 403
    assert navigateur().get('/api/v1/security').status_code == 401


def test_controle_manuel_limite(client, socle, deux, monkeypatch):  # noqa: F811
    monkeypatch.setattr(deux, '_controler', lambda *a: {})
    assert client.post('/api/v1/security/check').status_code == 202
    attendre(deux)
    assert client.post('/api/v1/security/check').status_code == 429


def test_import_illisible(client, socle, deux):  # noqa: F811
    r = client.post('/api/v1/security/import?filename=x', content=b'pas du json', headers={'Accept-Language': 'fr'})
    assert r.status_code == 422 and 'format non reconnu' in r.json()['detail']
    assert client.delete('/api/v1/security/import/autre').status_code == 404


def test_composants_compiles():
    p = [c['purl'] for c in securite.sbom()['components']]
    assert any(x.startswith('pkg:cargo/') for x in p) and any(x.startswith('pkg:npm/%40angular') or 'npm/@angular' in x for x in p)
    from ksocle import cve
    paquets, info = cve.lire_sbom(securite.sbom())
    assert len(paquets) > 100 and info['non_identifies'] == 0
    assert '@angular/core' in {x['nom'] for x in paquets}

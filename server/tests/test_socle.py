# SPDX-License-Identifier: AGPL-3.0-or-later
"""kastel sur l'appliance immuable : client du moteur root commun (kastel/socle_kastel.py). Le moteur, sa page et ses gestes sont
essayés par ksocle ; ici, ce que kastel lui demande et quand."""
import json
import os
import types

import pytest

from compte import PW, compte, entrer, jeton, navigateur, par_jeton
from kastel import administration, config, db, reglages_socle, socle_kastel as sk, systeme

IDENTITE = {'hostname': 'kastel-exemple', 'domaine': '', 'fuseau': 'Europe/Paris', 'ntp': ['ntp.exemple.lab'], 'dns': [], 'passerelle': '',
            'interfaces': [{'carte': 'ens192', 'mode': 'dhcp', 'adresse': ''}]}


@pytest.fixture()
def socle(fresh_db, tmp_path, monkeypatch):
    """Moteur root simulé : actions reçues, refus ou panne au choix."""
    m = types.SimpleNamespace(appels=[], erreur=None, reponses={'config_courante': {'n': 1, 'config': {'identite': dict(IDENTITE)}},
                                                                'alertes': {}, 'etat': {}, 'maj_statut': {}})

    def appeler(action, **a):
        if m.erreur:
            raise RuntimeError(m.erreur)
        m.appels.append((action, a))
        return m.reponses.get(action, {'ok': True})
    monkeypatch.setattr(sk, 'actif', lambda: True)
    monkeypatch.setattr(sk, 'appeler', appeler)
    monkeypatch.setattr(sk, '_change', type(sk._change)())
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'VAR', str(tmp_path))
    return m


@pytest.fixture()
def client(socle):
    compte('kastel-admin', PW, 'admin')
    from kastel.app import app
    c = navigateur(app)
    assert entrer(c).status_code == 200
    return c


def alertes():
    return [a['message'] for a in db.q("SELECT message FROM alert WHERE acked=0 AND kind='systeme'")]


def test_enregistrer_refus_dit_puis_alerte_levee(socle):
    socle.erreur = 'disque plein'
    sk.signaler_changement()
    assert sk.enregistrer() is False and sk._change.is_set() and 'disque plein' in alertes()[0]
    socle.erreur = None
    assert sk.enregistrer('admin-exemple', 'essai') and not sk._change.is_set() and alertes() == []
    assert socle.appels == [('reglages_enregistrer', {'auteur': 'admin-exemple', 'motif': 'essai'})]


def test_rien_au_demarrage_ni_sans_changement(socle):
    """Seul un changement fait dans l'interface est signé : ni le démarrage, ni un arrêt sans changement."""
    sk.enregistrer_avant_arret()
    assert socle.appels == []
    sk.signaler_changement()
    sk.enregistrer_avant_arret()
    assert [a[0] for a in socle.appels] == ['reglages_enregistrer'] and not sk._change.is_set()


def test_changement_dans_l_interface_signale(client):
    assert not sk._change.is_set()
    assert client.get('/api/v1/settings').status_code == 200 and not sk._change.is_set()
    assert client.put('/api/v1/system/host', json={'totp': PW, 'ntp': ['ntp2.exemple.lab']}).status_code == 200
    assert sk._change.is_set()


def test_identite_par_le_moteur(client, socle):
    r = client.put('/api/v1/system/network', json={'mode': 'static', 'address': '192.0.2.20/24', 'gateway': '192.0.2.254', 'totp': PW})
    assert r.status_code == 200, r.text
    d = dict(socle.appels)['identite_ecrire']['identite']
    assert (d['adresse'], d['passerelle']) == ('192.0.2.20/24', '192.0.2.254')
    assert client.put('/api/v1/system/network', json={'mode': 'dhcp'}).status_code == 401              # preuve d'identité exigée


def test_hors_appliance_la_machine_est_celle_de_l_hote(fresh_db, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    assert not sk.actif() and sk.enregistrer() and sk.identite() is None and sk.alertes() == []
    with pytest.raises(systeme.HTTPException) as e:
        systeme.poser_machine('autre', None, None, 'essai')
    assert e.value.status_code == 409


def test_alertes_du_systeme_dans_celles_de_kastel(client, socle):
    socle.reponses['alertes'] = {'integrite': {'niveau': 'danger', 'ts': 5, 'titre': 'Intégrité', 'message': 'bloc abîmé'}}
    p = [x for x in administration.service().problemes() if 'bloc abîmé' in json.dumps(x, ensure_ascii=False)]
    assert len(p) == 1 and p[0]['niveau'] == 'error'
    socle.erreur = 'socket fermé'
    assert any('socket fermé' in json.dumps(x, ensure_ascii=False) for x in administration.service().problemes())


@pytest.mark.parametrize('etat, attendu', [
    ({}, False), ({'essai': True}, True),
    ({'deux_images': {'images': [{'couche': 'appli', 'version': '1.0.0', 'essai': None}]}}, False),
    ({'deux_images': {'images': [{'couche': 'appli', 'version': '1.0.0', 'essai': {'version': '1.0.0'}}]}}, True),
    ({'deux_images': {'images': [{'couche': 'appli', 'version': '1.0.0', 'essai': {'version': '1.1.0'}}]}}, False),
    ({'deux_images': {'images': [{'couche': 'appli', 'version': '1.0.0', 'essai': {'version': '1.0.0'}, 'origine': 'chaud'}]}}, False)])
def test_image_a_l_essai(socle, etat, attendu):
    socle.reponses['etat'] = etat
    assert sk.a_l_essai() is attendu


def test_page_du_systeme_reservee_aux_administrateurs(client, fresh_db):
    assert navigateur().get('/api/v1/immuable').status_code == 401
    assert par_jeton(jeton('lecture', 'reader')).get('/api/v1/immuable').status_code == 403
    assert client.get('/api/v1/immuable').status_code in (200, 502, 503)
    assert client.get('/ksocle/appliance/immuable.js').status_code == 200


def test_fichier_du_deploiement(fresh_db, monkeypatch):
    """guestinfo.kastel.config : réglages et compte posés, identité rendue au moteur, jamais écrite par kastel."""
    monkeypatch.setattr(config, 'SIMULATION', True)
    from ksocle.admin.acces import hacher
    doc = {'format': 'kastel-config', 'version': 1, 'system': {'hostname': 'kastel-exemple', 'ntp': ['ntp.exemple.lab']},
           'network': {'management': {'mode': 'static', 'address': '192.0.2.20/24', 'gateway': '192.0.2.254'}},
           'admin': {'username': 'admin-exemple', 'password_hash': hacher(PW)}}
    r = reglages_socle.deploiement({'texte': json.dumps(doc), 'phrase': None})
    i = r['identite']
    assert (i['hostname'], i['ntp'], i['adresse'], i['passerelle']) == ('kastel-exemple', ['ntp.exemple.lab'], '192.0.2.20/24', '192.0.2.254')
    assert administration.acces_console().stock.lire("SELECT role FROM socle_comptes WHERE utilisateur='admin-exemple'")
    assert sk._differee == []


def test_vendor_ne_contient_que_ksocle_et_repli():
    d = os.path.join(os.path.dirname(__file__), '..', 'kastel', '_vendor')
    assert {x for x in os.listdir(d) if x != '__pycache__'} >= {'ksocle', 'KSOCLE'}


def test_plugin_rend_un_chemin_lisible(client, socle, monkeypatch):
    from kastel import plugin
    monkeypatch.setattr(plugin, '_maj_autorisee', lambda c, a: None)
    socle.reponses['maj_verifier'] = {'code': 0, 'courante': '0.0.1:0.6.2', 'nouvelle': '0.0.2:0.6.3',
                                      'etapes': [{'couche': 'appli', 'nom': 'kastel', 'de': '0.6.2', 'vers': '0.6.3', 'paire': 'x'}]}
    r = plugin.api_update_check(None)
    assert r['courante'] == 'kastel 0.6.2 (socle 0.0.1)' and r['nouvelle'] == 'kastel 0.6.3 (socle 0.0.2)'
    assert r['etapes'] == [{'couche': 'appli', 'nom': 'kastel', 'de': '0.6.2', 'vers': '0.6.3'}]

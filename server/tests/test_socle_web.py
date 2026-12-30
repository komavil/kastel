"""Interface commune de ksocle branchée dans kastel : coquille (barre du haut, menu, connexion, assistant), Accès &
sécurité, Setup, Sécurité, alertes, journaux, audit, menu d'aide. Fichiers servis tels quels depuis la copie figée (liste fermée), chargés par
index.html dans le bon ordre, sans collision de noms globaux avec l'interface de kastel. Contrôle au navigateur :
tools/captures-administration.py."""
import os
import re

import kastel  # noqa: F401  (pose la copie figée kastel/_vendor sur le chemin)
import ksocle  # noqa: E402
import pytest
from fastapi.testclient import TestClient

STATIC = os.path.join(os.path.dirname(__file__), '..', 'kastel', 'static')
NOMS = {**{f'{n}.js': 'text/javascript' for n in ('prefs', 'langue', 'noyau', 'i18n', 'aide', 'setup', 'socle', 'voies', 'coquille')},
        **{f'{n}.css': 'text/css' for n in ('socle', 'aide', 'setup', 'coquille')}}


@pytest.fixture()
def client(fresh_db):
    from kastel.app import app
    return TestClient(app, base_url='https://testserver')


def lire(*p):
    with open(os.path.join(STATIC, *p), encoding='utf-8') as f:
        return f.read()


def test_fichiers_socle_servis_depuis_la_copie_figee(client):
    assert ksocle.__version__ == '0.6.0'
    for nom, type_ in NOMS.items():
        r = client.get('/static/socle/' + nom)
        assert r.status_code == 200, nom
        assert r.headers['content-type'].startswith(type_)
        assert r.headers['cache-control'] == 'no-cache'
        with open(os.path.join(ksocle.chemin_web(), 'socle', nom), 'rb') as f:
            assert r.content == f.read(), nom


def test_fichiers_de_index_tous_servis(client):
    """Un fichier demandé par index.html mais absent de la liste fermée laisse un écran sans code (voies.js : onglet Mise à jour)."""
    for lien in re.findall(r'(?:src|href)="(/static/[^"]+)"', lire('index.html')):
        assert client.get(lien).status_code == 200, lien


@pytest.mark.parametrize('nom', ['jumeau.js', 'coupure.html', 'charte.css', '..%2F..%2Fkbak.py', 'inconnu.js'])
def test_liste_fermee(client, nom):
    assert client.get('/static/socle/' + nom).status_code == 404


def test_ordre_de_chargement_index():
    html = lire('index.html')
    ordre = ['/static/prefs-anciennes.js', '/static/socle/prefs.js', '/static/charte.css', '/static/socle/socle.css', '/static/socle/aide.css',
             '/static/socle/setup.css', '/static/socle/coquille.css', '/static/styles.css', '/static/kastel.css', '/static/socle/langue.js',
             '/static/socle/noyau.js', '/static/socle/i18n.js', '/static/socle/aide.js', '/static/socle/setup.js', '/static/socle/socle.js',
             '/static/socle/coquille.js', '/static/app.js', '/static/pages/admin.js', '/static/pages/assistant.js']
    pos = [html.index('"' + n + '"') for n in ordre]
    assert pos == sorted(pos)
    assert 'data-appli="kastel"' in html and '<body class="mode-plein">' in html


def _globaux(texte):
    return set(re.findall(r'^(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][\w$]*)', texte, re.M))


def test_aucune_collision_de_noms_globaux():
    """Les scripts de ksocle et de kastel partagent la portée globale : une déclaration const / let en double ferait
    échouer le chargement, une fonction en double en remplacerait une autre."""
    socle = set()
    for nom in NOMS:
        if nom.endswith('.js'):
            with open(os.path.join(ksocle.chemin_web(), 'socle', nom), encoding='utf-8') as f:
                socle |= _globaux(f.read())
    kastel = set()
    for racine, _, fichiers in os.walk(STATIC):
        for n in fichiers:
            if n.endswith('.js') and os.sep + 'plugin' not in racine and os.sep + 'vendor' not in racine:
                with open(os.path.join(racine, n), encoding='utf-8') as f:
                    kastel |= _globaux(f.read())
    assert {'$', 'esc', 'coquille', 'textes', 'ecranAccesSecurite'} <= socle and {'K', 'ecran', 'dessiner'} <= kastel
    assert not socle & kastel, socle & kastel


def test_styles_de_kastel_sous_sa_classe_racine():
    """Les styles de kastel ne débordent pas sur les écrans de ksocle : chaque règle commence par « .kastel »."""
    libres = ('.page > .kastel', '#k-fenetres', '.marque', 'html[data-appli="kastel"]', 'body.printing')
    for f in ('styles.css', 'kastel.css'):
        css = re.sub(r'/\*.*?\*/', '', lire(f), flags=re.S)
        css = re.sub(r'@(?:keyframes|page)[^{]*\{(?:[^{}]|\{[^{}]*\})*\}', '', css)
        for sel in re.findall(r'(?:^|(?<=[{}]))\s*([^{}@]+?)\s*(?=\{)', css):
            for s in re.split(r',(?![^(]*\))', sel):
                s = re.sub(r'^(:root\[data-theme="clair"\]|body\[data-section="\w+"\])\s+', '', s.strip())
                assert re.match(r'\.kastel(?![\w-])', s) or s.startswith(libres), (f, s)


def test_ancienne_interface_retiree():
    for f in (('theme-init.js',), ('pages', 'auth.js'), ('pages', 'securite.js')):
        assert not os.path.exists(os.path.join(STATIC, *f))
    js = lire('app.js') + ''.join(lire('pages', f) for f in os.listdir(os.path.join(STATIC, 'pages')))
    assert 'csrf' not in js.lower() and 'K.pages.access' not in js and 'K.pages.audit' not in js
    assert "'X-Requested-With': 'kastel'" in js


def test_assistant_machine_et_sauvegarde_reserves_a_la_session_du_compte(client, monkeypatch):
    """Étapes propres de l'assistant : sans session, avant le compte ou avant le code TOTP, rien n'est lu ni écrit."""
    from kastel import administration, config, db, systeme
    monkeypatch.setattr(config, 'SIMULATION', True)                     # jamais la machine qui fait les tests
    monkeypatch.setattr(systeme, '_run', lambda cmd: None)
    demandes = []
    monkeypatch.setattr(systeme.socle_kastel, 'identite_ecrire', lambda modif, auteur: demandes.append(modif) or True)
    from compte import PW, code, navigateur
    c = navigateur()
    corps = {'enabled': True, 'time': '02:00', 'retention': 7, 'passphrase': 'phrase-de-passe-1',
             'destination': {'type': 'nfs', 'server': '192.0.2.9', 'export': '/srv/sauvegardes', 'path': ''}}

    def essais(entetes):
        return [c.get('/api/v1/setup/machine', headers=entetes).status_code,
                c.put('/api/v1/setup/machine', json={'hostname': 'pris'}, headers=entetes).status_code,
                c.put('/api/v1/setup/appbackup/settings', json=corps, headers=entetes).status_code,
                c.post('/api/v1/setup/appbackup/test', json={}, headers=entetes).status_code]
    assert essais({}) == [400] * 4 and essais({'X-Setup-Token': 'inventee'}) == [400] * 4
    s = c.post('/api/v1/setup/start', json={'code': administration.acces().code_enrolement()}).json()['session']
    h = {'X-Setup-Token': s}
    assert essais(h) == [400] * 4                                       # code juste, compte pas encore créé
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'ops-admin', 'password': PW, 'totp': True}).json()
    assert essais(h) == [401] * 4                                       # double authentification demandée, code pas encore donné
    assert demandes == []
    assert c.post('/api/v1/setup/totp', json={'session': s, 'code': code(r['totp_secret'])}).status_code == 200
    assert c.put('/api/v1/setup/machine', json={'hostname': 'kastel-neuf', 'ntp': ['192.0.2.1']}, headers=h).status_code == 200
    assert c.get('/api/v1/setup/machine', headers=h).status_code == 200
    assert c.put('/api/v1/setup/appbackup/settings', json=corps, headers=h).status_code == 200
    assert demandes[0]['hostname'] == 'kastel-neuf'
    assert c.post('/api/v1/setup/finish', json={'session': s}).status_code == 200
    assert navigateur().get('/api/v1/setup/machine', headers=h).status_code == 400          # session de l'assistant finie


def test_ce_qui_est_pose_dans_la_page_porte_la_classe_racine():
    """Fenêtres et feuille d'impression sont posées dans <body>, hors de la coquille : sans « kastel », plus aucun style."""
    assert "id: 'k-fenetres', class: 'kastel'" in lire('app.js')
    assert "class: 'kastel print-sheet'" in lire('pages', 'reprise.js')
    css = lire('kastel.css')
    assert '.kastel.print-sheet {' in css and '.kastel .print-sheet' not in css

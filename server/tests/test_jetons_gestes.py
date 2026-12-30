# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gestes sensibles et jetons d'API : ce qu'un jeton administrateur volé, ou une session volée sans le mot de passe, ne peut pas
faire. Les attaques sont jouées en entier, jusqu'à l'essai de connexion du compte ajouté."""
import ast
import hashlib
import io
import json
import os
import sqlite3
import tarfile
import urllib.parse
from pathlib import Path

import pytest
import yaml

import kastel
from compte import PW, audit, compte, entrer, jeton, ligne, navigateur, par_jeton
from kastel import appbackup as ab, config, db, engine, jobs
from ksocle.admin.acces import hacher
from test_appbackup import PHRASE, _peupler, env  # noqa: F401 — fixture

PIRATE, VOLEUR = 'Pirate-exemple-12', 'phrase-du-voleur-1234'
SMB = {'type': 'smb', 'server': 'nas.exemple.lan', 'share': 'sauvegardes', 'username': 'svc', 'path': 'kastel'}

# Gestes admis à un jeton d'API, un par un. Ajouter une ligne ici est une décision de sécurité (docs/utilisation.md).
ADMIS = {('app.py', 'share_restore'), ('proxmox_api.py', 'ct_files')}


@pytest.fixture()
def etat(env):  # noqa: F811
    _peupler()
    return env


def session():
    c = navigateur()
    assert entrer(c).status_code == 200
    return c


@pytest.fixture(params=['jeton', 'session volée'])
def voleur(request, etat):
    """Jeton administrateur, ou session ouverte d'un administrateur dont le voleur n'a pas le mot de passe."""
    return par_jeton(jeton('automate', 'admin')) if request.param == 'jeton' else session()


def refuse(r):
    assert r.status_code == 401, (r.status_code, r.text[:300])


def pas_de_pirate():
    assert ligne('pirate') is None and entrer(navigateur(), PIRATE, 'pirate').status_code == 401


def sauvegarder(c, **corps):
    r = c.post('/api/v1/appbackup/run', json={'destination': False, **corps})
    if r.status_code != 200:
        return r
    sid = r.json()['session']
    jobs._run(db.one('SELECT * FROM session WHERE id=?', (sid,)))
    nom = json.loads(db.one('SELECT result FROM session WHERE id=?', (sid,))['result'])['download']
    return c.get(f'/api/v1/appbackup/files/{nom}')


# ------------------------------------------------------------------------------------------------ règle générale
def test_exceptions_une_par_une():
    """Aucun geste nouveau n'admet un jeton sans être ajouté à ADMIS."""
    vus = set()
    for f in Path(kastel.__file__).parent.glob('*.py'):
        for fn in ast.walk(ast.parse(f.read_text())):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for x in ast.walk(fn):
                    if isinstance(x, ast.Call) and getattr(x.func, 'attr', '') == 'require_reauth':
                        j = [k.value for k in x.keywords if k.arg == 'jetons'] + x.args[2:3]
                        if j and not (isinstance(j[0], ast.Constant) and j[0].value is False):
                            vus.add((f.name, fn.name))
    assert vus == ADMIS


@pytest.mark.parametrize('methode, url, corps', [
    ('POST', '/api/v1/config/apply', {'text': 'format: kastel-config\nversion: 1\n'}),
    ('POST', '/api/v1/appbackup/restore/apply', {'token': 'x' * 32, 'passphrase': VOLEUR}),
    ('POST', '/api/v1/repositories/r1/key', {}),
    ('POST', '/api/v1/points/20261220T000000Z/delete', {}),
    ('POST', '/api/v1/system/power', {'action': 'poweroff'}),
    ('POST', '/api/v1/hyperv/agents/hva-1/delete', {}),
    ('POST', '/api/v1/reprise/plans/pl1/run', {'confirm': 'ERP'}),
    ('POST', '/api/v1/reprise/reip/journal/j-1/undo', {}),
    ('DELETE', '/api/v1/kstore/nodes/k1', {'confirm': 'coffre'}),
    ('POST', '/api/v1/kstore/functions/f1/remove', {'confirm': 'coffre'}),
])
def test_geste_refuse(voleur, methode, url, corps):
    refuse(voleur.request(methode, url, json=corps))
    assert db.one('SELECT COUNT(*) AS n FROM point')['n'] == 3


def test_refus_inscrit_au_journal(etat):
    refuse(par_jeton(jeton('automate', 'admin')).post('/api/v1/repositories/r1/key', json={}))
    assert audit('reauth')[-1]['resultat'] == 'refusé'


def test_role_insuffisant(etat):
    for c in (par_jeton(jeton('lecture', 'reader')), par_jeton(jeton('exploitant', 'operator'))):
        for url, corps in (('config/apply', {'text': ''}), ('appbackup/run', {'destination': False}), ('repositories/r1/key', {}),
                           ('appbackup/restore/apply', {'token': 'x' * 32, 'passphrase': VOLEUR})):
            assert c.post('/api/v1/' + url, json=corps).status_code == 403, url
        assert c.put('/api/v1/appbackup/settings', json={}).status_code == 403


# ------------------------------------------------------------------------------------------------ créer un administrateur
def test_compte_ajoute_par_le_fichier_de_configuration(voleur):
    t = yaml.safe_dump({'format': 'kastel-config', 'version': 1,
                        'users': [{'username': 'pirate', 'role': 'admin', 'password_hash': hacher(PIRATE)}]})
    for corps in ({'text': t}, {'text': t, 'totp': 'mauvais'}):
        refuse(voleur.post('/api/v1/config/apply', json=corps))
    pas_de_pirate()


def test_fichier_de_configuration_avec_un_long_mot_de_passe(etat):
    """Preuve d'identité par mot de passe, plus long qu'un code TOTP."""
    t = yaml.safe_dump({'format': 'kastel-config', 'version': 1})
    assert session().post('/api/v1/config/apply', json={'text': t, 'totp': PW}).status_code == 200


def test_compte_ajoute_par_une_sauvegarde_modifiee(voleur, etat):
    """Chaîne complète : sauvegarder avec sa phrase, télécharger, ajouter un compte dans la base, restaurer."""
    refuse(sauvegarder(voleur, passphrase=VOLEUR))
    refuse(voleur.put('/api/v1/appbackup/settings', json={'passphrase': VOLEUR}))
    # même avec un fichier déjà ouvert par un autre moyen, la restauration est refusée
    f = ab.creer(str(etat / 'vole'), VOLEUR)
    p, d = etat / 'vole' / f['file'], etat / 'ouvert'
    d.mkdir()
    ab.ouvrir(str(p), VOLEUR, str(d))
    b = sqlite3.connect(d / 'data' / 'kastel.db')
    b.execute("INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree, origine) VALUES('pirate',?,'admin','off',1,'web')",
              (hacher(PIRATE),))
    b.commit()
    b.close()
    ab.ecrire(str(p), str(d), VOLEUR)
    up = voleur.post('/api/v1/appbackup/upload?filename=' + f['file'], content=p.read_bytes()).json()
    refuse(voleur.post('/api/v1/appbackup/restore/apply', json={'token': up['token'], 'passphrase': VOLEUR}))
    pas_de_pirate()


# ------------------------------------------------------------------------------------------------ sauvegarde de l'application
def test_destination_ou_phrase_changee_sans_preuve(voleur):
    ab.poser_reglages({'destination': SMB, 'destination_password': 'mdp-nas', 'passphrase': PHRASE}, 'essai')
    avant = ab.reglages()
    ailleurs = {'type': 'nfs', 'server': 'intrus.exemple', 'export': '/x'}
    for corps in ({'destination': ailleurs}, {'destination': {**SMB, 'path': 'autre'}}, {'passphrase': VOLEUR},
                  {'destination_password': 'autre'}, {'destination_password': ''}, {'destination': SMB, 'passphrase': VOLEUR},
                  {'enabled': True, 'destination': ailleurs, 'totp': 'mauvais'}):
        refuse(voleur.put('/api/v1/appbackup/settings', json=corps))
    assert ab.reglages() == avant and db.read_secret(ab.SECRET_PHRASE) == PHRASE and db.read_secret(ab.SECRET_DEST) == 'mdp-nas'


def test_ce_qui_reste_ouvert(voleur):
    """Sauvegarde avec la phrase déjà réglée, téléchargement, heure, activation et rétention plus longue : comme avant, sans preuve."""
    ab.poser_reglages({'destination': SMB, 'destination_password': 'mdp-nas', 'passphrase': PHRASE}, 'essai')
    r = sauvegarder(voleur)
    assert r.status_code == 200 and r.content[:6] == b'KBAK1\n'
    r = voleur.put('/api/v1/appbackup/settings', json={'enabled': True, 'time': '03:30', 'retention': 21, 'destination': SMB})
    assert r.status_code == 200 and (r.json()['time'], r.json()['retention']) == ('03:30', 21), r.text


def test_avec_preuve(etat, monkeypatch):
    c = session()
    monkeypatch.setattr(engine, 'run', lambda r, a: Path(a[-1]).write_text('cle-exemple'))
    r = c.put('/api/v1/appbackup/settings', json={'destination': SMB, 'destination_password': 'mdp-nas', 'passphrase': PHRASE, 'totp': PW})
    assert r.status_code == 200 and 'totp' not in json.dumps(ab.reglages()), r.text
    assert sauvegarder(c, passphrase=VOLEUR, totp=PW).content[:6] == b'KBAK1\n'
    assert c.post('/api/v1/repositories/r1/key', json={'totp': PW}).text == 'cle-exemple'



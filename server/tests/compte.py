# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils communs des tests : navigateur, enrôlement, connexion, comptes et jetons de l'administration commune."""
import time

from fastapi.testclient import TestClient

from kastel import administration
from ksocle.admin.acces import Acces, Identite, hacher, totp_a

PW = 'motdepasse-essai-12'


def navigateur(app=None, **k):
    """Client web : les écritures portent l'en-tête de l'interface."""
    if app is None:
        from kastel.app import app
    return TestClient(app, base_url='https://testserver', headers={'X-Requested-With': 'kastel'}, follow_redirects=False, **k)


def par_jeton(valeur, app=None):
    if app is None:
        from kastel.app import app
    return TestClient(app, base_url='https://testserver', headers={'Authorization': f'Bearer {valeur}'})


def entrer(c, mdp=PW, nom='kastel-admin', code=''):
    return c.post('/api/v1/auth/login', json={'username': nom, 'password': mdp, 'totp': code})


def code(secret, decalage=0):
    return totp_a(secret, int(time.time()) + decalage)


def enroler(c, code_enrolement, nom='kastel-admin', mdp=PW, totp=False):
    """Assistant de premier démarrage : la première réponse en échec, sinon celle de l'étape du compte (TOTP) ou de la fin."""
    r = c.post('/api/v1/setup/start', json={'code': code_enrolement})
    if r.status_code != 200:
        return r
    s = r.json()['session']
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': nom, 'password': mdp, 'totp': totp})
    if r.status_code != 200:
        return r
    if totp:
        secret = r.json()['totp_secret']
        assert c.post('/api/v1/setup/totp', json={'session': s, 'code': '000000'}).status_code == 401
        r = c.post('/api/v1/setup/totp', json={'session': s, 'code': code(secret)})
        assert r.status_code == 200, r.text
    r = c.post('/api/v1/setup/finish', json={'session': s})
    if totp:
        r.secret = secret
    return r


def compte(nom, mdp=PW, role='reader', secret=None):
    a = administration.acces()
    administration.poser_compte(a, nom, hacher(mdp), role, secret, 'on' if secret else 'off', 'web')


def ligne(nom):
    r = administration.acces().stock.lire('SELECT * FROM socle_comptes WHERE utilisateur=?', (nom,))
    return dict(r[0]) if r else None


def jeton(nom='essai', role='reader', jours=30, par='kastel-admin'):
    return administration.service().acces.creer_jeton(Identite(par, 'admin', 'local'), nom, role, jours)['valeur']


def par_valeur(valeur):
    """Identité d'un jeton d'API, ou None."""
    return administration.service().acces.identifier({'authorization': f'Bearer {valeur}'}, {})[0]


def audit(action):
    return [dict(r) for r in administration.leger()[0].lire('SELECT * FROM socle_audit WHERE action=? ORDER BY id', (action,))]


def simuler(monkeypatch, qui):
    """Appelant simulé, sans connexion. `qui` : dict relu à chaque requête (`role`, `source` local | oidc | ad | token)."""
    def identifier(self, entetes, cookies):
        src, nom = qui.get('source', 'local'), qui.get('nom', 'essai')
        role = qui.get('role') or qui.get('r') or qui.get('v')
        return (Identite(f'jeton:{nom}', role, 'jeton', jeton='t') if src == 'token' else Identite(nom, role, src)), None
    monkeypatch.setattr(Acces, 'identifier', identifier)


# journal d'audit du socle commun, avec les noms de colonnes de l'API de kastel
AUDIT = ('(SELECT id, ts, acteur AS actor, methode, adresse AS ip, action, objet AS target, detail AS details, '
         'resultat AS result, empreinte AS hash FROM socle_audit)')

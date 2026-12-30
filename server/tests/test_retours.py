# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retours de compatibilité : rien sans consentement, aucun identifiant ni nom ni adresse dans le corps envoyé,
aperçu = corps exact, file locale en cas d'échec, retrait qui vide la file, adresse validée, récepteur d'essai local
(http://127.0.0.1) qui reçoit vraiment l'envoi."""
import http.server
import json
import threading
import time

import pytest

from compte import AUDIT, navigateur, simuler
from kastel import db, retours

T0 = 1_800_000_000
JOUR = 29 * 3600                  # au-delà de la fenêtre tirée au hasard (20 à 28 h)


def _session(kind, target, state, ended, params=None, result=None, error=None):
    db.x('INSERT INTO session(id, kind, target, target_name, actor, state, created, ended, params, result, error) '
         'VALUES(?,?,?,?,?,?,?,?,?,?,?)', (db.new_id('s'), kind, target, 'nom-secret-vm', 'admin-secret', state,
                                           ended - 60, ended, json.dumps(params or {}), json.dumps(result or {}),
                                           error))


@pytest.fixture()
def base(fresh_db):
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1','vc.secret.example','u','t',1)")
    db.set_setting('retours-plateforme:v1', {'vcenter': '8.0.3', 'esxi': {
        'esx-secret-01.corp.example': {'version': '8.0.3', 'build': '24022510'}}})
    db.x("INSERT INTO pve_cluster(id, name, host, token_id, fingerprint, created) VALUES('p1','pve','198.51.100.7',"
         "'t','f',1)")
    db.set_setting('retours-plateforme:p1', {'pve': '8.3.2'})
    for uuid, vc, os_, host in (('u-win', 'v1', 'windows2019srvNext_64Guest', 'esx-secret-01.corp.example'),
                                ('u-deb', 'v1', 'debian12_64Guest', 'esx-secret-01.corp.example'),
                                ('pve-p1-101', 'p1', 'l26', 'noeud-secret')):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, guest_os, host, seen) VALUES(?,?,?,?,?,?,?)',
             (uuid, vc, 'vm-1', 'nom-secret-vm', os_, host, 1))
    yield db


def _accepter(now=T0):
    retours.definir(None, 'https://retours.example.org/kastel', 'admin', changer_url=True, now=now)
    return retours.definir('accepted', None, 'admin', now=now)


def test_desactive_par_defaut_rien_ne_part(base):
    assert retours.etat()['consent'] == 'pending'
    _session('sauvegarde', 'u-win', 'réussie', T0 + 10, result={'kind': 'full', 'consistency': 'application'})
    appels = []
    assert retours.tick(T0 + 10 * 86400) is None
    assert retours.envoyer(T0 + 10 * 86400, poster=lambda u, t: appels.append(t) or 200,
                           pause=None)['status'] == 'not-accepted'
    retours.definir('refused', None, 'admin', now=T0)
    assert retours.tick(T0 + 10 * 86400) is None and not appels


def test_contenu_anonyme_et_agrege(base):
    _accepter()
    _session('sauvegarde', 'u-win', 'réussie', T0 + 10, result={'kind': 'full', 'consistency': 'application'})
    _session('sauvegarde', 'u-win', 'réussie', T0 + 20, result={'kind': 'full', 'consistency': 'application'})
    _session('sauvegarde', 'u-deb', 'échec', T0 + 30,
             error="vCenter vc.secret.example injoignable : 192.0.2.10 nom-secret-vm C:\\secret")
    _session('pve-sauvegarde', 'pve-p1-101', 'réussie', T0 + 40, result={'kind': 'incremental'})
    _session('sauvegarde', 'u-win', 'réussie', T0 - 10)               # avant le consentement : jamais envoyé
    _session('nettoyage', 'depot:r1', 'réussie', T0 + 50)              # type non listé : jamais envoyé
    recus = []
    r = retours.envoyer(T0 + 86400, poster=lambda u, t: recus.append(t) or 200, pause=None)
    assert r['status'] == 'sent' and len(recus) == 3                      # un résultat par requête
    tout = '\n'.join(recus)
    for secret in ('secret', '192.0.2', 'admin', 'C:\\', 'esx-', 'noeud', 'injoignable', 'v1', 'u-win', 'p1',
                   '24022510'):
        assert secret not in tout, secret
    res = {}
    for t in recus:
        p = json.loads(t)
        assert set(p) == {'format', 'format_version', 'kastel', 'results'} and len(p['results']) == 1
        x = p['results'][0]
        assert 'platform_build' not in x and isinstance(x['count'], str)
        res[(x['platform'], x['guest_os'], x['function'], x['result'])] = x
    w = res[('vsphere', 'windows-server', 'backup-full', 'success')]
    assert w['count'] == '2-5' and w['guest_os_version'] == '2022' and w['platform_version'] == '8.0.3'
    assert w['manager_version'] == '8.0.3' and w['consistency'] == 'application'
    d = res[('vsphere', 'debian', 'backup', 'failure')]
    assert d['guest_os_version'] == '12' and d['error_code'] == 'unreachable' and d['count'] == '1'
    assert res[('proxmox-ve', 'linux', 'backup-incremental', 'success')]['platform_version'] == '8.3.2'
    assert sorted(retours.journal()[0]['text'].splitlines()) == sorted(recus) and retours.etat()['queued'] == 0


def test_apercu_identique_au_corps_envoye(base):
    _accepter()
    _session('test', 'test:u-deb', 'réussie', T0 + 10)
    _session('sauvegarde', 'u-win', 'réussie', T0 + 20, result={'kind': 'full'})
    a = retours.apercu(T0 + 100)
    recus = []
    retours.envoyer(T0 + 100, poster=lambda u, t: recus.append(t) or 204, pause=None)
    assert sorted(recus) == sorted(a['bodies']) == sorted(a['text'].splitlines())
    assert a['bytes'] == len(a['text'].encode()) and a['records'] == 2 == len(a['payload']['results'])
    nom, texte = retours.export(T0 + 100)
    assert nom.startswith('kastel-retours-') and all(json.loads(x)['format'] == 'kastel-retours'
                                                     for x in texte.splitlines())


def test_premier_envoi_24h_apres_acceptation_puis_quotidien(base):
    _accepter()
    _session('test', 'test:u-deb', 'réussie', T0 + 10)
    assert retours.tick(T0 + 3600) is None
    envoye = []
    retours._poster, ancien = (lambda u, t: envoye.append(t) or 200), retours._poster
    try:
        retours.definir(None, 'https://retours.example.org/kastel', 'admin', changer_url=True)
        e = retours.etat()
        assert T0 + 20 * 3600 <= e['next_send'] < T0 + 28 * 3600         # heure tirée au hasard
        assert retours.tick(T0 + 19 * 3600) is None
        assert retours.tick(T0 + JOUR)['status'] == 'sent'
        _session('test', 'test:u-deb', 'réussie', T0 + JOUR + 10)
        assert retours.tick(T0 + JOUR + 3600) is None
        assert retours.tick(T0 + 2 * JOUR)['status'] == 'sent' and len(envoye) == 2
    finally:
        retours._poster = ancien


def test_echec_garde_en_file_puis_retrait_vide(base):
    _accepter()
    retours.definir(None, 'https://retours.example.org/kastel', 'admin', changer_url=True)
    _session('test', 'test:u-deb', 'échec', T0 + 10, error='délai dépassé')

    def panne(u, t):
        raise OSError('réseau coupé')
    r = retours.envoyer(T0 + 86400, poster=panne, pause=None)
    assert r['status'] == 'failed' and r['error'] == 'network' and retours.etat()['queued'] == 1
    assert 'réseau coupé' not in json.dumps(retours.journal())               # classe fermée, jamais le texte brut
    assert time.time() + 1700 <= retours.etat()['next_send'] <= time.time() + 5500
    _session('test', 'test:u-deb', 'échec', T0 + 86400 + 10, error='délai dépassé')
    recus = []
    retours.envoyer(T0 + 86400 + 4000, poster=lambda u, t: recus.append(t) or 200, pause=None)
    lignes = json.loads(recus[0])['results']
    assert len(recus) == 1 and lignes[0]['count'] == '2-5' and lignes[0]['error_code'] == 'timeout'
    _session('test', 'test:u-deb', 'échec', T0 + 90500)
    retours.envoyer(T0 + 90501, poster=panne, pause=None)
    assert retours.etat()['queued'] == 1
    retours.definir('refused', None, 'admin')
    assert retours.etat()['queued'] == 0 and retours.apercu()['consent'] == 'refused'


def test_sans_adresse_les_resultats_attendent(base):
    assert retours.ADRESSE_DEFAUT == '' or retours.ADRESSE_DEFAUT.startswith('https://')
    retours.definir('accepted', None, 'admin', now=T0)
    _session('test', 'test:u-deb', 'réussie', T0 + 10)
    if not retours.ADRESSE_DEFAUT:
        assert retours.envoyer(T0 + 86400, pause=None)['status'] == 'no-url' and retours.etat()['queued'] == 1


@pytest.mark.parametrize('url', ['http://retours.example.org/x', 'ftp://example.org/', 'https://user:pw@example.org/',
                                 'https://example.org/#x', 'https://169.254.169.254/latest', 'https://exa mple.org/',
                                 'https://[ff02::1]/', 'https://0.0.0.0/', 'https://-bad-.example/', 'x' * 301,
                                 'https://example.org:99999/', 'https://2852039166/', 'https://0xa9fea9fe/',
                                 'https://0251.0376.0251.0376/', 'https://127.1/', 'https://0/',
                                 'https://[::ffff:127.0.0.1]/', 'https://r.example.org/k?token=SECRET'])
def test_adresses_refusees(base, url):
    with pytest.raises(retours.RetoursError):
        retours.verifier_adresse(url)


@pytest.mark.parametrize('url', ['https://retours.example.org/kastel', 'https://198.51.100.9:8443/r',
                                 'http://127.0.0.1:8080/r', 'http://localhost/r', 'http://[::1]:9/r'])
def test_adresses_acceptees(base, url):
    assert retours.verifier_adresse(url) == url


def test_codes_erreur_liste_fermee():
    assert retours.code_erreur('identifiants refusés par vc.example') == 'auth-refused'
    assert retours.code_erreur('quiescing failed: VSS writer') == 'quiesce-vss'
    assert retours.code_erreur('quelque chose de nouveau') == 'other'
    assert set(retours.CODES_PUBLICS) >= {'other', 'unreachable', 'timeout'}


def test_os_invites():
    assert retours.os_invite('windows2022srvNext_64Guest', 'vsphere') == ('windows-server', '2025')
    assert retours.os_invite('rhel9_64Guest', 'vsphere') == ('rhel', '9')
    assert retours.os_invite('unGuestInconnu', 'vsphere') == ('other', None)
    assert retours.os_invite('win11', 'proxmox-ve') == ('windows', '11/2022/2025')
    assert retours.os_invite('Hyper-V génération 2', 'hyper-v') == (None, None)


class _Recepteur(http.server.BaseHTTPRequestHandler):
    recu: list = []

    def do_POST(self):  # noqa: N802 - nom imposé par http.server
        n = int(self.headers.get('Content-Length') or 0)
        _Recepteur.recu.append((dict(self.headers), self.rfile.read(n)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def test_recepteur_local_recoit_le_corps_exact(base):
    srv = http.server.HTTPServer(('127.0.0.1', 0), _Recepteur)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _accepter()
        retours.definir(None, f'http://127.0.0.1:{srv.server_port}/kastel', 'admin', changer_url=True)
        _session('fichiers', 'fichiers:u-win', 'réussie', T0 + 10)
        a = retours.apercu(T0 + 50)
        assert retours.envoyer(T0 + 50, pause=None)['status'] == 'sent'
        en_tetes, corps = _Recepteur.recu[-1]
        assert corps.decode() + '\n' == a['text']
        assert {h.lower() for h in en_tetes} == {'host', 'user-agent', 'content-type', 'content-length', 'connection'}
        assert en_tetes.get('User-Agent') == 'kastel' and 'Cookie' not in en_tetes
        assert not any(h.lower().startswith('x-') for h in en_tetes)
    finally:
        srv.shutdown()


def test_redirection_refusee(base):
    class Redir(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.send_response(307)
            self.send_header('Location', 'http://127.0.0.1:1/ailleurs')
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), Redir)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _accepter()
        retours.definir(None, f'http://127.0.0.1:{srv.server_port}/', 'admin', changer_url=True)
        _session('test', 'test:u-deb', 'réussie', T0 + 10)
        r = retours.envoyer(T0 + 50, pause=None)
        assert r['status'] == 'failed' and r['http'] == 307 and r['error'] == 'http-307'
        assert retours.etat()['queued'] == 1
    finally:
        srv.shutdown()


@pytest.fixture()
def api(base, monkeypatch):

    role = {'r': 'admin'}
    simuler(monkeypatch, role)
    c = navigateur()
    c.role = role
    return c


def test_api_droits_et_parcours(api):
    assert api.get('/api/v1/feedback').json()['consent'] == 'pending'
    assert api.put('/api/v1/feedback', json={'url': 'http://example.org/'}).status_code == 400
    assert api.put('/api/v1/feedback', json={'consent': 'peut-etre'}).status_code == 422
    assert api.put('/api/v1/feedback', json={'consent': 'accepted', 'id': 'x'}).status_code == 422
    r = api.put('/api/v1/feedback', json={'consent': 'accepted', 'url': 'https://retours.example.org/k'}).json()
    assert r['consent'] == 'accepted' and r['custom_url'] and r['url'] == 'https://retours.example.org/k'
    r = api.put('/api/v1/feedback', json={'url': ''}).json()
    assert not r['custom_url'] and r['url'] == retours.ADRESSE_DEFAUT and r['consent'] == 'accepted'
    pv = api.get('/api/v1/feedback/preview').json()
    assert pv['payload']['format'] == 'kastel-retours'
    ex = api.get('/api/v1/feedback/export')
    assert ex.text == pv['text'] and 'attachment' in ex.headers['content-disposition']
    assert api.get('/api/v1/feedback/journal').json() == {'entries': []}
    assert api.delete('/api/v1/feedback/journal').json() == {'ok': True}
    assert api.post('/api/v1/feedback/send').json()['status'] in ('started', 'no-url')
    actions = [a['action'] for a in db.q(f'SELECT action FROM {AUDIT}')]
    assert 'retours.consentement' in actions and 'retours.adresse' in actions
    api.role['r'] = 'operator'
    for m, u in (('get', '/api/v1/feedback'), ('get', '/api/v1/feedback/preview'), ('post', '/api/v1/feedback/send'),
                 ('get', '/api/v1/feedback/journal'), ('delete', '/api/v1/feedback/journal')):
        assert getattr(api, m)(u).status_code == 403
    assert api.put('/api/v1/feedback', json={'consent': 'refused'}).status_code == 403


def test_fichier_de_configuration(base):
    from kastel import configfile
    o = configfile.Options.model_validate({'feedback': {'consent': 'accepted', 'url': 'https://r.example.org/k'}})
    assert o.feedback.url == 'https://r.example.org/k'
    with pytest.raises(ValueError):
        configfile.Options.model_validate({'feedback': {'consent': 'accepted', 'url': 'http://r.example.org/'}})
    with pytest.raises(ValueError):
        configfile.Options.model_validate({'feedback': {'consent': 'accepted', 'installation_id': 'x'}})
    retours.definir('accepted', 'https://r.example.org/k', 'admin', changer_url=True, now=time.time())
    assert configfile.Options.model_validate({}).feedback is None


def test_envoi_hors_du_tour_du_planificateur(base, monkeypatch):
    _accepter()
    _session('test', 'test:u-deb', 'réussie', T0 + 10)
    debut, fin = threading.Event(), threading.Event()

    def lent(u, t):
        debut.set()
        fin.wait(5)
        return 200
    monkeypatch.setattr(retours, '_poster', lent)
    t = time.time()
    assert retours.tick_fond(T0 + JOUR) == 'started'
    assert time.time() - t < 1 and debut.wait(5)          # le tour rend la main pendant l'envoi
    assert retours.tick_fond(T0 + JOUR) == 'busy'          # un seul envoi à la fois
    assert retours.envoyer(T0 + JOUR)['status'] == 'busy'  # « Envoyer maintenant » compris
    fin.set()
    for _ in range(50):
        if retours.journal():
            break
        time.sleep(0.1)
    assert len(retours.journal()) == 1 and retours.journal()[0]['status'] == 'sent'


def test_file_empoisonnee_jamais_envoyee(base):
    _accepter()
    e = db.get_setting('retours')
    bonne = {'platform': 'vsphere', 'platform_version': '8.0.3', 'manager_version': None, 'guest_os': 'debian',
             'guest_os_version': '12', 'function': 'restore-test', 'consistency': None, 'result': 'success',
             'error_code': None, 'count': 3}
    e['queue'] = [{**bonne, 'vm_name': 'srv-paie.mairie.example', 'ip': '10.1.2.3'},
                  {**bonne, 'platform_version': '9999.8888.7777'}, {**bonne, 'guest_os': 'srv-secret'},
                  {**bonne, 'count': 'x'}, {**bonne, 'count': 10 ** 18}, {**bonne, 'error_code': 'texte libre'},
                  'pas un dict']
    db.set_setting('retours', e)
    recus = []
    assert retours.envoyer(T0 + 10, poster=lambda u, t: recus.append(t) or 200, pause=None)['status'] == 'sent'
    assert len(recus) == 1 and 'srv-' not in recus[0] and '10.1.2.3' not in recus[0] and '9999' not in recus[0]
    assert json.loads(recus[0])['results'][0]['count'] == '2-5'    # la clé en trop est retirée, la ligne gardée


def test_version_filigrane_borne(base):
    db.set_setting('retours-plateforme:v1', {'vcenter': '9999.8888.7777.6666', 'esxi': {
        'esx-secret-01.corp.example': {'version': '8.0.3.9999 build-site-4711'}}})
    _accepter()
    _session('test', 'test:u-deb', 'réussie', T0 + 10)
    x = retours.apercu(T0 + 20)['payload']['results'][0]
    assert x['manager_version'] is None and x['platform_version'] is None


def test_retrait_pendant_envoi_arrete_tout(base):
    _accepter()
    for i, u in enumerate(('test:u-deb', 'test:u-win', 'fichiers:u-win')):
        _session('test' if u.startswith('test') else 'fichiers', u, 'réussie', T0 + 10 + i)
    recus = []

    def poster(u, t):
        recus.append(t)
        retours.definir('refused', None, 'admin')          # retrait pendant la première requête
        return 200
    r = retours.envoyer(T0 + 100, poster=poster, pause=None)
    e = retours.etat()
    assert r['status'] == 'stopped' and len(recus) == 1
    assert e['consent'] == 'refused' and e['queued'] == 0 and retours.tick(T0 + 10 * JOUR) is None


def test_changer_d_adresse_vide_la_file(base):
    _accepter()
    _session('test', 'test:u-deb', 'échec', T0 + 10, error='x')
    retours.envoyer(T0 + 20, poster=lambda u, t: 500, pause=None)
    assert retours.etat()['queued'] == 1
    retours.definir(None, 'https://autre.example.org/k', 'admin', changer_url=True)
    assert retours.etat()['queued'] == 0


def test_echeance_totale_recepteur_lent(base, monkeypatch):
    import socket as so
    srv = so.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)

    def lent():
        c, _ = srv.accept()
        c.recv(65536)
        try:
            for ch in b'HTTP/1.1 200 OK':
                c.send(bytes([ch]))
                time.sleep(0.5)
        except OSError:
            pass
        c.close()
    threading.Thread(target=lent, daemon=True).start()
    monkeypatch.setattr(retours, 'DELAI', 2)
    t = time.time()
    with pytest.raises(retours.PosteErreur) as x:
        retours._poster(f'http://127.0.0.1:{srv.getsockname()[1]}/', '{}')
    assert x.value.classe == 'timeout' and time.time() - t < 4
    srv.close()


def test_resolution_refuse_lien_local(base, monkeypatch):
    import socket as so
    monkeypatch.setattr(so, 'getaddrinfo', lambda *a, **k: [(so.AF_INET, so.SOCK_STREAM, 6, '',
                                                              ('169.254.169.254', 443))])
    with pytest.raises(retours.PosteErreur) as x:
        retours._poster('https://rebind.example.org/k', '{}')
    assert x.value.classe == 'address-refused'


def test_restauration_garde_le_consentement_courant(base):
    _accepter()
    avant_retrait = dict(db.get_setting('retours'))
    retours.definir('refused', None, 'admin')
    courant = db.get_setting('retours')
    db.set_setting('retours', {**avant_retrait, 'queue': [{'x': 1}]})    # la base de la sauvegarde revient
    retours.apres_restauration(courant, 'admin')
    e = retours.etat()
    assert e['consent'] == 'refused' and e['queued'] == 0
    assert db.q(f"SELECT 1 FROM {AUDIT} WHERE action='retours.consentement' AND details LIKE '%restauration%'")
    db.set_setting('retours', avant_retrait)
    retours.apres_restauration(None, 'admin')                        # rien de décidé sur cette appliance
    assert retours.etat()['consent'] == 'pending' and retours.etat()['queued'] == 0

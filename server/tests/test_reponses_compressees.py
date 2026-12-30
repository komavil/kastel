# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses compressées refusées avant toute décompression (CVE-2026-142228 : httpx décode gzip, brotli et zstd sans
borne ; moins d'un Kio reçu peut devenir des Gio en mémoire). Serveur local jetable, aucun accès au réseau."""
import gzip
import http.server
import json
import threading
import types

import httpx
import pytest

from kastel import horssite as hs, proxmox as px


class Serveur:
    """Serveur HTTP local jetable (127.0.0.1) : `reponses[chemin] = (code, en-têtes, corps)` ; corps envoyé tel quel."""

    def __init__(self):
        self.reponses, self.recues = {}, []
        moi = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _rep(self):
                n = int(self.headers.get('Content-Length') or 0)
                self.rfile.read(n)
                moi.recues.append((self.command, self.path, dict(self.headers)))
                code, entetes, corps = moi.reponses.get(self.path.split('?')[0], (404, {}, b''))
                self.send_response(code)
                for k, v in {'Content-Length': str(len(corps)), **entetes}.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != 'HEAD':
                    try:
                        self.wfile.write(corps)
                    except OSError:         # le client a fermé sans lire : c'est ce qu'on attend d'un refus
                        pass
            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _rep

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.http.handle_error = lambda *a: None        # connexion coupée par le client : attendu
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def bombe(self, chemin, code=200, **entetes):
        """32 Mio d'espaces compressés deux fois : moins d'un Kio sur le réseau."""
        corps = gzip.compress(gzip.compress(b' ' * (32 << 20)))
        self.reponses[chemin] = (code, {'Content-Encoding': 'gzip, gzip', **entetes}, corps)


@pytest.fixture
def serveur():
    s = Serveur()
    yield s
    s.http.shutdown()
    s.http.server_close()


@pytest.fixture(autouse=True)
def aucun_decodage(monkeypatch):
    """Aucun décodeur de httpx ne doit être appelé : la réponse est refusée avant."""
    appels = []
    for nom, cls in list(httpx._decoders.SUPPORTED_DECODERS.items()):
        if nom == 'identity':
            continue

        class Espion(cls):
            def decode(self, data):
                appels.append(len(data))
                return super().decode(data)
        monkeypatch.setitem(httpx._decoders.SUPPORTED_DECODERS, nom, Espion)
    yield
    assert appels == [], 'httpx a décompressé la réponse'


def _api(s):
    a = px.Api.__new__(px.Api)
    a.cl, a.base = {'host': 'pve.test'}, s.url
    a.c = httpx.Client(headers={'Accept-Encoding': 'identity'})
    return a


def _s3(s):
    c = hs.S3.__new__(hs.S3)
    c.p = {'bucket': 'seau', 'access_key': 'AK', 'region': 'us-east-1', 'prefix': ''}
    c.secret, c.virtuel, c.host, c.base = 'exemple', False, s.url.split('//')[1], s.url
    c.c = httpx.Client(headers={'Accept-Encoding': 'identity'})
    return c


@pytest.mark.parametrize('code', [200, 500])
def test_proxmox_compresse_refuse(serveur, code):
    serveur.bombe('/version', code)
    with pytest.raises(px.PveError, match='réponse compressée refusée'):
        _api(serveur).get('/version')


def test_proxmox_normal_erreur_et_borne(serveur, monkeypatch):
    serveur.reponses['/version'] = (200, {}, json.dumps({'data': {'version': '9.1'}}).encode())
    serveur.reponses['/refus'] = (403, {}, json.dumps({'message': 'Permission check failed'}).encode())
    assert _api(serveur).get('/version') == {'version': '9.1'}
    with pytest.raises(px.PveError, match='HTTP 403 .*Permission check failed'):
        _api(serveur).get('/refus')
    monkeypatch.setattr(px, 'REPONSE_MAX', 10)
    with pytest.raises(px.PveError, match='trop grande'):
        _api(serveur).get('/version')


def test_clients_reels_sans_compression(serveur, monkeypatch):
    """Les vrais constructeurs demandent « identity »."""
    monkeypatch.setattr(px.db, 'read_secret', lambda n: 'secret')
    a = px.Api({'id': '1', 'name': 'n', 'host': 'pve.test', 'port': 8006, 'fingerprint': 'AA' * 32, 'token_id': 'k@pve!t'})
    assert a.c.headers['accept-encoding'] == 'identity'
    a.close()
    monkeypatch.setattr(hs.db, 'read_secret', lambda n: 'secret')
    s = hs.S3({'id': '1', 'name': 'n', 'params': json.dumps({'endpoint': 'https://s3.test', 'bucket': 'b'})})
    assert s.c.headers['accept-encoding'] == 'identity'
    s.close()


@pytest.mark.parametrize('code', [200, 403])
def test_s3_compresse_refuse(serveur, tmp_path, code):
    serveur.bombe('/seau/objet', code)
    s = _s3(serveur)
    with pytest.raises(hs.HorsSiteError, match='compressée refusée'):
        s.req('GET', 'objet')
    with pytest.raises(hs.HorsSiteError, match='compressée refusée'):
        s.get('objet', str(tmp_path / 'o'))
    f = tmp_path / 'bloc'
    f.write_bytes(b'x')
    with pytest.raises(hs.HorsSiteError, match='compressée refusée'):
        s.put('objet', str(f), '00' * 32, 'AAAA', None)


def test_s3_normal(serveur, tmp_path):
    """HEAD d'un objet plus gros que la borne des réponses courtes : longueur de l'objet, pas de la réponse."""
    s = _s3(serveur)
    serveur.reponses['/seau/gros'] = (200, {'Content-Length': str(5 << 30)}, b'')
    assert s.tete('gros')['size'] == 5 << 30
    serveur.reponses['/seau/objet'] = (200, {}, b'z' * 3000000)
    s.get('objet', str(tmp_path / 'o'))
    assert (tmp_path / 'o').read_bytes() == b'z' * 3000000
    with pytest.raises(hs.HorsSiteError, match='plus grosse'):
        s.get('objet', str(tmp_path / 'o'), limite=1000)
    serveur.reponses['/seau/absent'] = (404, {}, b'<Error><Code>NoSuchKey</Code><Message>absent</Message></Error>')
    with pytest.raises(hs.HorsSiteError, match='404 NoSuchKey absent'):
        s.req('GET', 'absent')

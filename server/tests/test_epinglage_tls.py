"""Certificat épinglé contrôlé sur la connexion qui porte le secret : un faux serveur qui montre le bon certificat à la première
connexion, puis le sien, ne reçoit jamais le jeton."""
import datetime
import hashlib
import json
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kastel import plugin, tls, vsphere
from kastel import proxmox as px

VERSIONS = (b'<?xml version="1.0"?><namespaces version="1.0"><namespace><name>urn:vim25</name><version>8.0.3.0</version></namespace>'
            b'</namespaces>')          # lu sans authentification par pyVmomi avant la connexion épinglée


def _certificat(d, nom):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    t = datetime.datetime(2026, 1, 1)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(t).not_valid_after(t + datetime.timedelta(days=9000)).sign(k, hashes.SHA256()))
    f = d / f'{nom}.pem'
    f.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                  + c.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f)
    return ctx, vsphere.fmt_fp(hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest())


class Serveur:
    """Présente le bon certificat aux « bonnes » premières connexions, un autre ensuite ; garde ce qu'il reçoit en clair, à part
    quand il présentait l'autre (vole)."""

    def __init__(self, d, bonnes):
        (self.vrai, self.empreinte), (self.faux, self.autre) = _certificat(d, 'vrai'), _certificat(d, 'faux')
        self.bonnes, self.connexions, self.recu, self.vole = bonnes, 0, [], []
        self.s = socket.create_server(('127.0.0.1', 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._tourner, daemon=True).start()

    def _tourner(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.connexions += 1
            ctx = self.vrai if self.connexions <= self.bonnes else self.faux
            try:
                c.settimeout(5)
                with ctx.wrap_socket(c, server_side=True) as t:
                    b = t.recv(65536)
                    if b:
                        (self.recu if ctx is self.vrai else self.vole).append(b)
                        corps = VERSIONS if b'vimServiceVersions' in b else json.dumps({'data': {'version': '9.1'}}).encode()
                        t.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s' % (len(corps), corps))
            except OSError:
                pass


@pytest.fixture
def serveur(tmp_path):
    faits = []

    def creer(bonnes):
        faits.append(Serveur(tmp_path, bonnes))
        return faits[-1]
    yield creer
    for s in faits:
        s.s.close()


def _api(s, monkeypatch):
    monkeypatch.setattr(px.db, 'read_secret', lambda n: 'jeton-secret')
    return px.Api({'id': '1', 'name': 'n', 'host': '127.0.0.1', 'port': s.port, 'fingerprint': s.empreinte, 'token_id': 'k@pve!t'},
                  timeout=5)


@pytest.mark.parametrize('bonnes', [0, 1])
def test_faux_serveur_ne_recoit_jamais_le_jeton(serveur, monkeypatch, bonnes):
    """1 : vrai certificat à la première connexion, faux à la suivante (celle qui portait le jeton sans contrôle)."""
    s = serveur(bonnes)
    refus = []
    for _ in range(3):
        try:
            with _api(s, monkeypatch) as a:
                a.get('/version')
        except px.PveError as e:
            refus.append(str(e))
    assert s.vole == []
    assert refus and all(f'inattendu ({s.autre}, épinglé {s.empreinte})' in x for x in refus)


def test_reconnexion_controlee(serveur, monkeypatch):
    """Même client, connexion rouverte : le contrôle est refait."""
    s = serveur(1)
    with _api(s, monkeypatch) as a:
        assert a.get('/version') == {'version': '9.1'}
        assert b'jeton-secret' in s.recu[0]
        with pytest.raises(px.PveError, match='connexion refusée'):
            a.get('/version')
    assert s.vole == []


@pytest.mark.parametrize('bonnes', [0, 1, 2])
def test_vcenter_faux_serveur_ne_recoit_rien(serveur, monkeypatch, bonnes):
    """Compte de service : 1 = check_pinned voit le vrai certificat ; 2 = la liste des versions lue par pyVmomi aussi."""
    s = serveur(bonnes)
    vrai = vsphere.SmartConnect
    monkeypatch.setattr(vsphere, 'SmartConnect', lambda **k: vrai(port=s.port, **k))
    lire = vsphere.fetch_thumbprint
    monkeypatch.setattr(vsphere, 'fetch_thumbprint', lambda h: lire(h, s.port))
    monkeypatch.setattr(vsphere.db, 'one', lambda *a: None)
    monkeypatch.setattr(vsphere.db, 'read_secret', lambda n: 'jeton-secret')
    with pytest.raises(vsphere.VsphereError):
        vsphere.Conn({'id': '1', 'host': '127.0.0.1', 'username': 'u', 'thumbprint': s.empreinte})
    assert s.connexions > bonnes and s.vole == []


def test_plugin_ticket_jamais_envoye_au_faux_serveur(serveur, monkeypatch):
    s = serveur(0)
    vrai = plugin.SoapStubAdapter
    monkeypatch.setattr(plugin, 'SoapStubAdapter', lambda **k: vrai(**{**k, 'port': s.port}))
    with pytest.raises(OSError):
        plugin._open_clone({'host': '127.0.0.1', 'thumbprint': s.empreinte}, 'jeton-secret')
    assert s.connexions and s.vole == []


def test_empreinte_absente_ou_invalide_refusee():
    for e in ('', None, 'AA:BB'):
        with pytest.raises(ValueError):
            tls.contexte_epingle(e)

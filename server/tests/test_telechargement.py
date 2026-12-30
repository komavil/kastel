"""Archive de fichiers téléchargée : jamais prise pour complète si elle ne l'est pas, jamais écrite pour personne."""
import hashlib
import http.client
import io
import json
import socket
import tarfile
import threading
import time
import zipfile

import pytest
import uvicorn
from fastapi import FastAPI

from kastel import bacasable, filerestore, mounts

S = {'vm_name': 'vm', 'point_id': 'p', 'disques': [], 'volumes': [{'id': '0', 'n': 0, 'key': 'v', 'lisible': True}]}


class Contenu(io.BytesIO):
    pass


def element(nom, b, x=None):
    ti = tarfile.TarInfo(nom)
    ti.size, ti.mtime = len(b), 10**9
    return ti, 0o100644, x or {}, Contenu(b)


@pytest.fixture()
def journal(monkeypatch):
    j = {'alertes': [], 'audit': []}
    monkeypatch.setattr(filerestore.db, 'alert', lambda *a: j['alertes'].append(a))
    monkeypatch.setattr(filerestore.db, 'audit', lambda *a, **k: j['audit'].append(a))
    return j


def lien(fmt):
    return {'fmt': fmt, 'vol': '0', 'paths': ['d'], 'actor': 'essai'}


def source(monkeypatch, elements, fin=None, illisibles=()):
    def archiver(disques, n, chemins, liens, bilan):
        yield from elements() if callable(elements) else elements
        if fin:
            raise fin
        bilan.total, bilan.exemples = len(illisibles), list(illisibles)
    monkeypatch.setattr(bacasable, 'archiver', archiver)


@pytest.fixture()
def serveur():
    """Vrai serveur HTTP : c'est la fin de la connexion que voit le navigateur."""
    app, ouverts, finis = FastAPI(), [], []

    @app.get('/{fmt}')
    def dl(fmt: str):
        return filerestore.Archive(S, lien(fmt), lambda: finis.append(fmt))
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    s.listen()
    u = uvicorn.Server(uvicorn.Config(app, log_level='critical', lifespan='off'))
    t = threading.Thread(target=u.run, kwargs={'sockets': [s]}, daemon=True)
    t.start()

    def ouvrir(fmt):
        c = http.client.HTTPConnection('127.0.0.1', s.getsockname()[1], timeout=20)
        c.request('GET', f'/{fmt}')
        ouverts.append(c)
        r = c.getresponse()
        r.partir = c.sock.close if c.sock else r.close
        return r
    ouvrir.finis = finis
    yield ouvrir
    for c in ouverts:
        c.close()
    u.should_exit = True
    t.join(10)


def lire(fmt, b):
    if fmt == 'zip':
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            return z.namelist(), json.loads(z.read(z.namelist()[-1]))
    with tarfile.open(fileobj=io.BytesIO(b)) as t:
        return t.getnames(), json.loads(t.extractfile(t.getnames()[-1]).read())


@pytest.mark.parametrize('fmt', ['zip', 'tar'])
def test_archive_complete(serveur, journal, monkeypatch, fmt):
    source(monkeypatch, [element('d/a', b'a' * 100), element('d/b', b'')])
    noms, liste = lire(fmt, serveur(fmt).read())
    assert noms == ['d/a', 'd/b', filerestore.LISTE]
    assert liste == {'complete': True, 'unreadable_count': 0, 'unreadable': [], 'files': [
        {'path': n, 'size': len(b), 'sha256': hashlib.sha256(b).hexdigest()} for n, b in (('d/a', b'a' * 100), ('d/b', b''))]}
    assert journal == {'alertes': [], 'audit': []}


@pytest.mark.parametrize('fmt', ['zip', 'tar'])
def test_erreur_en_route_coupe_la_connexion(serveur, journal, monkeypatch, fmt):
    source(monkeypatch, [element('d/a', b'a' * 100)], bacasable.BacASableError('volume perdu'))
    r = serveur(fmt)
    with pytest.raises((http.client.IncompleteRead, ConnectionError)):
        r.read()
    (niveau, genre, cible, texte), = journal['alertes']
    assert (niveau, genre, cible) == ('warning', 'telechargement', 'vm') and 'volume perdu' in texte
    a, = journal['audit']
    assert a[0] == 'essai' and a[2] == 'fichiers.telecharger' and a[-1] == 'échec' and 'volume perdu' in a[4]['erreur']


def test_erreur_sans_alerte_possible(serveur, journal, monkeypatch):
    """Base des alertes en panne : la connexion est coupée quand même, le client n'attend pas pour toujours."""
    def panne(*a, **k):
        raise OSError('base indisponible')
    source(monkeypatch, [], fin=OSError('lecture'))
    monkeypatch.setattr(filerestore.db, 'alert', panne)
    t = filerestore._Tuyau()
    with pytest.raises(RuntimeError, match='archive incomplète'):
        list(filerestore.flux(S, lien('zip'), t))


@pytest.mark.parametrize('fmt', ['zip', 'tar'])
def test_elements_illisibles_nommes(serveur, journal, monkeypatch, fmt):
    source(monkeypatch, [element('d/a', b'a')], illisibles=[('d/x', 'bloc absent')])
    _, liste = lire(fmt, serveur(fmt).read())
    assert liste['complete'] is False and liste['unreadable'] == [{'path': 'd/x', 'reason': 'bloc absent'}]
    assert '1 élément(s) illisible(s)' in journal['alertes'][0][3]


@pytest.mark.parametrize('fmt', ['zip', 'tar'])
def test_client_parti_arrete_la_lecture(serveur, journal, monkeypatch, fmt):
    import random
    lus, ferme = [], threading.Event()
    gros = random.Random(1).randbytes(1 << 20)

    def elements():
        try:
            for i in range(100_000):
                lus.append(i)
                yield element(f'd/{i}', gros)
        finally:
            ferme.set()
    source(monkeypatch, elements)
    r = serveur(fmt)
    r.read(1 << 20)
    r.partir()
    r.close()
    for f in [x for x in threading.enumerate() if x.name == 'kastel-archive']:
        f.join(20)
        assert not f.is_alive()
    assert ferme.wait(5) and len(lus) < 1000 and serveur.finis == [fmt]
    assert journal == {'alertes': [], 'audit': []}


def test_attributs_a_l_octet_pres(monkeypatch):
    """Une valeur d'attribut est faite d'octets quelconques ; relue par tarfile comme par GNU tar."""
    import os
    import shutil
    import subprocess
    x = {'user.tout': bytes(range(256)), 'user.accents': 'été'.encode(), 'user.vide': b''}
    source(monkeypatch, [element('d', b'1', x)])
    out = io.BytesIO()
    filerestore.build_tar(S, '0', ['d'], out)
    with tarfile.open(fileobj=io.BytesIO(out.getvalue()), encoding='utf-8', errors='surrogateescape') as t:
        assert {k[13:]: v.encode('utf-8', 'surrogateescape') for k, v in t.next().pax_headers.items() if k.startswith('SCHILY.xattr.')} == x
    d = os.path.join(os.path.expanduser('~'), '.cache')
    if not shutil.which('tar') or not os.path.isdir(d):
        return
    import tempfile
    with tempfile.TemporaryDirectory(dir=d) as d:
        try:
            os.setxattr(d, 'user.essai', b'1')
        except OSError:
            return
        r = subprocess.run(['tar', '-xzf', '-', '--xattrs', '--xattrs-include=*', '-C', d], input=out.getvalue(), capture_output=True)
        assert r.returncode == 0, r.stderr
        assert {k: os.getxattr(f'{d}/d', k) for k in x if k != 'user.vide'} == {k: v for k, v in x.items() if k != 'user.vide'}


def test_envoi_dans_une_vm_sans_liste(monkeypatch):
    source(monkeypatch, lambda: [element('d', b'1')])
    for f in (filerestore.build_zip, filerestore.build_tar):
        out = io.BytesIO()
        f(S, '0', ['d'], out)
        assert filerestore.LISTE.encode() not in out.getvalue()

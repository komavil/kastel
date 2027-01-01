"""Bac à sable qui lit les disques des VM (kastel/bacasable.py) : ce qu'il voit, ce qu'il peut faire, ce qu'il a le droit de répondre.
Essais réels sous un compte ordinaire : « unshare -Ur --map-auto » tient lieu du root de l'appliance. Les systèmes de fichiers :
test_lecteurs.py."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import images as I
import pytest

from kastel import bacasable, fileindex

SOURCE = Path(bacasable.__file__).resolve()
reel = pytest.mark.skipif(not I.outils('unshare', 'newuidmap', 'mke2fs') or not os.access('/dev/fuse', os.W_OK),
                          reason='espaces de noms ou FUSE absents')


@pytest.fixture(scope='module')
def image(tmp_path_factory):
    return I.ext(tmp_path_factory.mktemp('sonde') / 'image', None, taille=8 << 20)


def _sonder(tmp_path, image, corps):
    """Remplace la lecture par `corps`, dans le même bac à sable et avec les mêmes droits."""
    f = tmp_path / 'sonde.py'
    f.write_text(f'''
import ctypes, encodings.idna, errno, importlib.util, json, os, socket, sys  # idna : lu avant que Python hors de /usr soit caché
s = importlib.util.spec_from_file_location('b', {str(SOURCE)!r}); b = importlib.util.module_from_spec(s); s.loader.exec_module(b)
def essai(f, *a):
    try: return f(*a) or 'permis'
    except OSError as e: return errno.errorcode[e.errno]
def sonde(fds):
    b._borner()
    os.write(1, json.dumps({corps}).encode()); return 0
b._servir = sonde
sys.exit(b._lancer({I.UID}, [int(sys.argv[1])]))
''')
    fd = os.open(image, os.O_RDONLY)
    try:
        r = subprocess.run([*I.RACINE, sys.executable, '-P', '-s', '-B', f, str(fd)], capture_output=True, text=True, timeout=60, pass_fds=[fd])
    finally:
        os.close(fd)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@reel
def test_rien_de_l_appliance_n_est_visible(tmp_path, image):
    secret = tmp_path / 'secret.key'
    secret.write_text('SECRET')
    secret.chmod(0o644)
    r = _sonder(tmp_path, image, f'''{{
        'racine': sorted(os.listdir('/')), 'dev': sorted(os.listdir('/dev')), 'proc': sorted(os.listdir('/proc')),
        'secret': [essai(open, p) for p in ({str(secret)!r}, '/ancien' + {str(secret)!r}, '/etc/passwd', '/var', '/srv', '/home', '/run')],
        'cartes': [n for _, n in socket.if_nameindex()], 'pid': os.getpid(),
        'reseau': essai(socket.create_connection, ('127.0.0.1', 1)),
        'ecrire': [essai(open, p, 'w') for p in ('/x', '/usr/x', '/mnt/x')],
        'disque': [essai(os.write, fds[0], b'x'), essai(os.ftruncate, fds[0], 0)],
        'fd': [n for n in range(3, 256) if n not in fds and essai(os.fstat, n) != 'EBADF'],
    }}''')
    assert r['racine'] == ['bin', 'dev', 'lib', 'lib64', 'mnt', 'proc', 'sbin', 'usr']
    assert r['dev'] == ['fuse', 'null', 'volume'] and r['proc'] == ['filesystems', 'mounts']
    assert r['secret'] == ['ENOENT'] * 7
    assert r['cartes'] == ['lo'] and r['reseau'] == 'ENETUNREACH' and r['pid'] == 1
    assert r['ecrire'] == ['EROFS'] * 3 and r['disque'] == ['EBADF', 'EINVAL']
    assert r['fd'] == []


@reel
def test_droits_reduits_au_montage(tmp_path, image):
    r = _sonder(tmp_path, image, '''{
        'uid': os.getresuid(), 'bornes': [c for c in range(41) if b._libc.prctl(23, c, 0, 0, 0) == 1],
        'nnp': b._libc.prctl(39, 0, 0, 0, 0), 'memoire': b.resource.getrlimit(b.resource.RLIMIT_AS)[0],
        'noeud': essai(os.mknod, '/dev/shm', 0o20666, os.makedev(1, 1)),
    }''')
    assert r['uid'] == [0, 0, 0] and r['bornes'] == sorted(bacasable.CAPACITES) == [6, 21]
    assert r['nnp'] == 1 and r['memoire'] == bacasable.MEMOIRE and r['noeud'] in ('EPERM', 'EROFS')


FIN = '{"fin": 0, "exemples": []}'


def _faux(tmp_path, texte):
    """Bac à sable hostile : ce que rendrait un lecteur détourné."""
    f = tmp_path / 'faux.sh'
    f.write_text(f'#!/bin/sh\n{texte}\n')
    f.chmod(0o755)
    return (str(f),)


@pytest.mark.parametrize('ligne', [
    '["../../etc/x", 33188, 1, 1, 0, 0]', '["/x", 33188, 1, 1, 0, 0]', '["a//b", 33188, 1, 1, 0, 0]', '["", 1, 1, 1, 0, 0]',
    '["a\\u0000", 1, 1, 1, 0, 0]', '["a", 1, 1, 1, 0]', '["a", 1, 1, 1, 0, 1e9]', '["a", true, 1, 1, 0, 0]',
    '["a", 1, 99999999999999999999, 1, 0, 0]', '{"a": 1}', '{"fin": -1, "exemples": []}', '{"fin": 0, "exemples": [["a", "b"]]}', '{"fin": 1, "exemples": [["a"]]}', '["\\udcff", 1, 1, 1, 0, 0]', 'x', '[[1], 1, 1, 1, 0, 0]'])
def test_ligne_hostile_refusee(tmp_path, ligne):
    with pytest.raises(bacasable.BacASableError, match='réponse invalide'):
        list(bacasable.parcourir(['/dev/null'], 0, bacasable.Bilan(), prefixe=_faux(tmp_path, f"printf '%s\\n' '{ligne}' '{FIN}'")))


@pytest.mark.parametrize('ligne', [
    '[1, 1, null, "ext4", "", "", 1]', '[0, 1, "vg/lv", "ext4", "", "", 1]', '[0, null, null, "ext4", "", "", 1]', '[0, 1, null, "../x", "", "", 1]',
    '[0, null, "vg/../lv", "ext4", "", "", 1]', '[0, 1, null, "ext4", "", "<b>", 1]', '[0, 1, null, "ext4", 3, "", 1]', '[0, 1, null, "ext4", "", "", -1]'])
def test_volume_hostile_refuse(tmp_path, ligne):
    with pytest.raises(bacasable.BacASableError, match='réponse invalide'):
        bacasable.examiner(['/dev/null'], prefixe=_faux(tmp_path, f"printf '%s\\n' '{ligne}' '{FIN}'"))


def _element(**k):
    e = {'rel': 'd/a', 'mode': 0o100644, 'taille': 0, 'date': 10**18, 'uid': 0, 'gid': 0, 'typ': '0', 'lien': '', 'majeur': 0, 'mineur': 0, 'x': {}}
    return json.dumps(list((e | k).values()))


@pytest.mark.parametrize('k', [
    {'rel': '../a'}, {'rel': 'e/a'}, {'rel': 'dd'}, {'typ': '1', 'lien': '/etc/shadow'}, {'typ': '7'}, {'taille': -1}, {'uid': -1}, {'date': 1e9},
    {'date': 2**61 * 10**9}, {'x': {'user.a=b': ''}}, {'x': {'user.a\n': ''}}, {'x': {'autre': ''}}, {'x': {'user.a': '!'}}, {'majeur': -1}])
def test_element_hostile_refuse(tmp_path, k):
    """Un élément d'archive ne sort jamais du dossier demandé ni ne vise un fichier non rendu."""
    with pytest.raises(bacasable.BacASableError, match='réponse invalide'):
        list(bacasable.archiver(['/dev/null'], 0, ['d'], True, bacasable.Bilan(), prefixe=_faux(tmp_path, f"printf '%s\\n' '{_element(**k)}' '{FIN}'")))


def test_contenu_plus_court_qu_annonce(tmp_path):
    g = bacasable.archiver(['/dev/null'], 0, ['d'], True, bacasable.Bilan(), prefixe=_faux(tmp_path, f"printf '%s\\nabc' '{_element(taille=10)}'"))
    *_, c = next(g)
    with pytest.raises(bacasable.BacASableError, match='arrêt inattendu'):
        c.read()


def test_ligne_sans_fin_refusee(tmp_path):
    with pytest.raises(bacasable.BacASableError, match='réponse invalide'):
        list(bacasable.parcourir(['/dev/null'], 0, bacasable.Bilan(), prefixe=_faux(tmp_path, 'exec cat /dev/zero')))


def test_arret_avant_la_fin_signale(tmp_path):
    g = bacasable.parcourir(['/dev/null'], 0, bacasable.Bilan(), prefixe=_faux(tmp_path, "echo '[\"a\", 33188, 1, 1, 0, 0]'; echo panne >&2; exit 1"))
    assert next(g)[0] == 'a'
    with pytest.raises(bacasable.BacASableError, match='panne'):
        next(g)


@pytest.mark.parametrize('bornes', [{'silence': 0.3}, {'duree': 0.3}])
def test_silence_et_duree_bornes(tmp_path, bornes):
    t = time.monotonic()
    with pytest.raises(bacasable.BacASableError, match='trop longue'):
        list(bacasable.parcourir(['/dev/null'], 0, bacasable.Bilan(), prefixe=_faux(tmp_path, "echo $$ > \"$0.pid\"; sleep 60"), **bornes))
    assert time.monotonic() - t < 10
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / 'faux.sh.pid').read_text()), 0)


def test_index_volume_refuse_les_autres_gardes(monkeypatch, tmp_path):
    """Un volume illisible n'est jamais indexé à moitié ; les autres le sont, et l'alerte le dit."""
    vols = [{'name': 'C', 'key': 'C', 'fstype': 'ntfs', 'lisible': True, 'n': 0},
            {'name': 'D', 'key': 'D', 'fstype': 'ext4', 'lisible': True, 'n': 1},
            {'name': 'E', 'key': 'E', 'fstype': 'btrfs', 'lisible': False, 'n': 2, 'error': 'non lu'}]
    base, alertes, ouvert, blob = [], [], {}, []

    def x(sql, a=()):
        if sql.startswith('DELETE') and 'volume=?' in sql:
            base[:] = [r for r in base if r[2] != a[1]]

    def lire(disques, n, bilan):
        assert disques == ['/d']
        if n == 1:
            yield 'bon.txt', 'bon.txt', 0o100644, 1, 1, 0, 0
            bilan.total, bilan.exemples = 1, [('trou', 'raison')]
            return
        for i in range(fileindex.BATCH + 1):
            yield f'f{i}', f'f{i}', 0o100644, 1, 1, 0, 0
        raise bacasable.BacASableError('panne')
    monkeypatch.setattr(fileindex.bacasable, 'parcourir', lire)
    monkeypatch.setattr(fileindex.db, 'one', lambda *a: {'vm_uuid': 'u', 'vm_name': 'vm', 'repository_id': 'r'})
    monkeypatch.setattr(fileindex.db, 'x', x)
    monkeypatch.setattr(fileindex.db, 'many', lambda sql, rows: base.extend(rows))
    monkeypatch.setattr(fileindex.db, 'alert', lambda *a: alertes.append(a))
    monkeypatch.setattr(fileindex.mounts, 'open_point', lambda *a, **k: ouvert.update(k) or {'id': 'm', 'volumes': vols, 'disques': ['/d']})
    monkeypatch.setattr(fileindex.mounts, 'close', lambda mid: ouvert.update(ferme=mid))
    monkeypatch.setattr(fileindex.repos, 'get', lambda r: {})
    monkeypatch.setattr('kastel.backup._tmpfile', lambda s: str(tmp_path / 'blob'))
    monkeypatch.setattr(fileindex.engine, 'run', lambda repo, a: blob.append((tmp_path / 'blob').read_bytes()))
    journal = []
    ctx = type('C', (), {'log': lambda self, t: journal.append(t), 'check': lambda self: None})()
    assert fileindex.index_point('p', ctx) == 1
    assert 'volume D (ext4) indexé ; 1 élément(s) illisible(s), dont trou (raison)' in journal and 'volume E (btrfs) non indexé : non lu' in journal
    assert ouvert == {'indexation': True, 'ferme': 'm'} and [r[3] for r in base] == ['/bon.txt']
    assert len(alertes) == 1 and 'volume C du point p non indexé : panne' in alertes[0][3]
    import gzip
    assert [json.loads(l)['p'] for l in gzip.decompress(blob[0]).decode().splitlines()] == ['/bon.txt']


def test_session_d_indexation_jamais_montree(monkeypatch):
    from kastel import mounts
    s = {'id': 'm', 'state': 'prêt', 'indexation': True, 'volumes': [], 'base': '/x', 'disques': [], 'travail': None, 'errors': []}
    monkeypatch.setattr(mounts, '_sessions', {'m': s})
    for f in ('lister', 'apercu'):
        monkeypatch.setattr(bacasable, f, lambda *a, **k: pytest.fail('lu deux fois'))
    mounts._add_volume(s, {'n': 0, 'type': 'ntfs', 'etiquette': '', 'uuid': '', 'taille': 1}, 'C', '2000')
    assert s['volumes'][0]['lisible'] and mounts.list_sessions() == []
    with pytest.raises(mounts.MountError):
        mounts.get('m')


def test_aucun_programme_de_l_appliance_ne_lit_un_disque_de_vm():
    """Ni montage, ni loop, ni device-mapper, ni sonde en root (mounts, filerestore, fileindex, hotadd)."""
    for m in ('mounts', 'filerestore', 'fileindex', 'hotadd'):
        t = (SOURCE.parent / f'{m}.py').read_text(encoding='utf-8')
        for x in ("'losetup'", "'blkid'", "'dmsetup'", "'mount', '-t'", "'lsblk'", "'partprobe'"):
            assert x not in t, (m, x)


def test_disque_rattache_annonce_avant_d_etre_vu(monkeypatch, tmp_path):
    """udev ne sonde pas (blkid, en root) un disque de VM : le nom posé est celui que lit la règle."""
    from kastel import config, hotadd
    monkeypatch.setattr(config, 'SIMULATION', False)
    monkeypatch.setattr(hotadd, 'INVITES', str(tmp_path / 'invites'))

    def ajouter(*a):
        assert os.listdir(tmp_path / 'invites') == ['naa.6000c29aabbccddeeff0011223344556']
        raise hotadd.HotAddError('vu')
    monkeypatch.setattr(hotadd, '_ajouter', ajouter)
    with pytest.raises(hotadd.HotAddError, match='vu'):
        hotadd.attach(None, None, {'uuid': '6000C29a-abbc-cdde-eff0-011223344556', 'label': 'x'}, print)
    regle = (SOURCE.parents[2] / 'appliance/udev/59-kastel-invites.rules').read_text(encoding='utf-8')
    assert 'TEST=="/run/kastel/invites/$attr{wwid}"' in regle
    assert '59-kastel-invites.rules' in (SOURCE.parents[2] / 'appliance/build-appli.sh').read_text(encoding='utf-8')

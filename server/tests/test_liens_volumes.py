"""Revue 0.6.0 N1-4 : un lien symbolique posé dans une VM sauvegardée ne mène jamais hors du volume (fichiers de l'appliance : clés,
base). Volume ext4 réel, lu dans le bac à sable."""
import io
import os
import tarfile
import zipfile

import images as I
import pytest

from kastel import bacasable, filerestore, mounts

pytestmark = pytest.mark.skipif(not I.outils('unshare', 'newuidmap', 'mke2fs'), reason='espaces de noms ou e2fsprogs absents')


@pytest.fixture()
def point(tmp_path, monkeypatch):
    secret = tmp_path / 'appliance' / 'secret.key'
    secret.parent.mkdir()
    secret.write_text('SECRET')
    vol = tmp_path / 'vol'
    (vol / 'd').mkdir(parents=True)
    (vol / 'd' / 'ok.txt').write_text('bonjour')
    os.symlink(str(secret), vol / 'f')                 # lien vers un fichier de l'appliance
    os.symlink(str(secret.parent), vol / 'lien')       # lien vers un dossier de l'appliance
    os.symlink(str(secret), vol / 'd' / 'f2')
    for f in ('lister', 'apercu', 'archiver'):
        monkeypatch.setattr(bacasable, f, lambda *a, _f=getattr(bacasable, f), **k: _f(*a, uid=I.UID, prefixe=I.RACINE, **k))
    image = I.ext(tmp_path / 'image', vol, taille=8 << 20)
    s = {'volumes': [{'id': '0', 'n': 0, 'key': 'v', 'lisible': True}], 'disques': [str(image)]}
    monkeypatch.setattr(mounts, 'get', lambda mid: s)
    return s


def test_previsualisation_ne_suit_aucun_lien(point):
    assert filerestore.preview('m', '0', 'd/ok.txt')['text'] == 'bonjour'
    for rel in ('f', 'lien/secret.key', 'd/f2'):
        with pytest.raises(mounts.MountError):
            filerestore.preview('m', '0', rel)


def test_chemin_hors_du_volume_refuse(point):
    for rel in ('../x', 'd/../../x', 'd/\0'):
        with pytest.raises(mounts.MountError):
            filerestore.list_dir('m', '0', rel)
    for rel in ('lien', 'f', 'absent', 'd/ok.txt'):
        with pytest.raises(mounts.MountError, match='dossier introuvable'):
            filerestore.list_dir('m', '0', rel)


def test_archives_sans_contenu_hors_du_volume(point):
    with pytest.raises(mounts.MountError):
        filerestore.build_zip(point, '0', ['lien/secret.key'], io.BytesIO())
    with pytest.raises(mounts.MountError):
        filerestore.build_tar(point, '0', ['lien/secret.key'], io.BytesIO())
    z = io.BytesIO()
    filerestore.build_zip(point, '0', ['d', 'f'], z)
    with zipfile.ZipFile(z) as zf:
        assert all(b'SECRET' not in zf.read(n) for n in zf.namelist())
    t = io.BytesIO()
    filerestore.build_tar(point, '0', ['d', 'f'], t)
    t.seek(0)
    with tarfile.open(fileobj=t) as tf:
        for m in tf.getmembers():
            if m.isfile():
                assert b'SECRET' not in tf.extractfile(m).read()

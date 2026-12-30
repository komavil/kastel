# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copie sur bandes (bandes.py) avec un changeur et des lecteurs simulés (aucune bandothèque réelle, aucun iSCSI) :
lecture des sorties de lsscsi, mtx, mt-st et sg_read_attr, lignes iscsiadm, validation des bandothèques, politique
GFS, choix de la cartouche, étiquette, copie d'un point en tar POSIX relisible sans kastel, ajout en fin de données,
WORM, fin de bande, cartouche étrangère ou modifiée hors de kastel, éjection vers le coffre et retour, restauration
d'un point retiré du dépôt, relecture qui détecte une altération, analyse d'une cartouche inconnue du catalogue,
recyclage, nettoyage du dépôt reporté pendant une restauration, conformité et règle 3-2-1-1-0, schéma de
l'infrastructure, API."""
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import tarfile
import time

import pytest

from compte import navigateur, simuler
from kastel import bandes as bd
from kastel import config, db, jobs
from kastel import reprise as rp

J = 86400
KIB = 1024
ESSAI_CHAP = 'e' * 16                  # valeur d'essai (jamais un vrai secret)
AUTRE_CHAP = 'f' * 16


# ============================================================================================== sorties de commandes
LSSCSI_G = """[0:0:0:0]    disk    VMware   Virtual disk     2.0   /dev/sda   /dev/sg0
[3:0:0:0]    mediumx IBM      03584L32         0100  /dev/sch0  /dev/sg3
[3:0:1:0]    tape    IBM      ULT3580-TD9      0100  /dev/st0   /dev/sg4
[3:0:2:0]    tape    IBM      ULT3580-TD9      0100  /dev/st1   /dev/sg5
[4:0:0:0]    mediumx HP       MSL G3 Series    0100  /dev/sch1  /dev/sg6
[4:0:1:0]    tape    HP       Ultrium 8-SCSI   0100  /dev/st2   /dev/sg7
"""
LSSCSI_T = """[0:0:0:0]    disk    sata:                           /dev/sda   /dev/sg0
[3:0:0:0]    mediumx iqn.2026-01.test.example:biblio-a,t,0x1  /dev/sch0  /dev/sg3
[3:0:1:0]    tape    iqn.2026-01.test.example:biblio-a,t,0x1  /dev/st0   /dev/sg4
[3:0:2:0]    tape    iqn.2026-01.test.example:biblio-a,t,0x1  /dev/st1   /dev/sg5
[4:0:0:0]    mediumx iqn.2026-01.test.example:biblio-b,t,0x1  /dev/sch1  /dev/sg6
[4:0:1:0]    tape    iqn.2026-01.test.example:biblio-b,t,0x1  /dev/st2   /dev/sg7
"""
MTX = """  Storage Changer /dev/sg3:2 Drives, 6 Slots ( 2 Import/Export )
Data Transfer Element 0:Full (Storage Element 1 Loaded):VolumeTag = E01001L9
Data Transfer Element 1:Empty
      Storage Element 1:Empty
      Storage Element 2:Full :VolumeTag=E01002LZ
      Storage Element 3:Full
      Storage Element 4:Empty
      Storage Element 5 IMPORT/EXPORT:Empty
      Storage Element 6 IMPORT/EXPORT:Full :VolumeTag=CLN001CU
"""
MT = """SCSI 2 tape drive:
File number=3, block number=0, partition=0.
Tape block size 0 bytes. Density code 0x60 (LTO-9).
Soft error count since last status=0
General status bits on (81010000):
 EOF ONLINE IM_REP_EN
"""


def test_lecture_des_commandes():
    lst = bd.lire_lsscsi(LSSCSI_G, LSSCSI_T)
    assert [d['type'] for d in lst] == ['disk', 'mediumx', 'tape', 'tape', 'mediumx', 'tape']
    assert lst[2]['vendor'] == 'IBM' and lst[2]['model'] == 'ULT3580-TD9' and lst[2]['dev'] == '/dev/st0'
    p = bd.peripheriques(lst, 'iqn.2026-01.test.example:biblio-a')
    assert p['changer']['sg'] == '/dev/sg3'
    assert [(d['element'], d['nst'], d['sg']) for d in p['drives']] == [(0, '/dev/nst0', '/dev/sg4'),
                                                                        (1, '/dev/nst1', '/dev/sg5')]
    assert bd.peripheriques(lst, 'iqn.2026-01.test.example:biblio-b')['drives'][0]['nst'] == '/dev/nst2'
    with pytest.raises(bd.BandeError, match='plusieurs changeurs'):
        bd.peripheriques(lst)
    with pytest.raises(bd.BandeError, match='aucun changeur'):
        bd.peripheriques(lst, 'iqn.2026-01.test.example:autre')
    m = bd.lire_mtx(MTX)
    assert m['drives'][0] == {'element': 0, 'full': True, 'source_slot': 1, 'barcode': 'E01001L9'}
    assert m['drives'][1]['full'] is False
    assert [(s['element'], s['full'], s['barcode'], s['ie']) for s in m['slots']] == [
        (1, False, None, False), (2, True, 'E01002LZ', False), (3, True, None, False), (4, False, None, False),
        (5, False, None, True), (6, True, 'CLN001CU', True)]
    with pytest.raises(bd.BandeError):
        bd.lire_mtx('mtx: cannot open SCSI device')
    e = bd.lire_mt(MT)
    assert (e['file'], e['block'], e['eof'], e['online'], e['wr_prot'], e['density_name']) == (3, 0, True, True,
                                                                                               False, 'LTO-9')
    assert bd.lire_type_mam('Medium type: 0x80') == 'worm' and bd.lire_type_mam('Medium type: 0') == 'data'
    assert bd.lire_type_mam('Medium type: 1') == 'cleaning' and bd.lire_type_mam('rien') is None
    assert bd.type_code_barres('E01002LZ') == {'generation': '9', 'worm': True, 'cleaning': False}
    assert bd.type_code_barres('A00001LA')['generation'] == '10' and bd.type_code_barres('CLN001CU')['cleaning']
    assert bd.type_code_barres('ABC')['generation'] is None


def test_lignes_iscsiadm():
    p = {'portal': 'biblio.example.test', 'port': 3260, 'target_iqn': 'iqn.2026-01.test.example:biblio-a',
         'chap_user': 'kastel'}
    c = bd.commandes_iscsi(p, ESSAI_CHAP)
    assert c[0] == ['iscsiadm', '-m', 'discovery', '-t', 'sendtargets', '-p', 'biblio.example.test:3260']
    assert ['-n', 'node.session.auth.authmethod', '-v', 'CHAP'] == c[1][-4:] and c[-1][-1] == '--login'
    assert all(isinstance(x, str) for ligne in c for x in ligne)           # liste d'arguments, jamais de shell
    assert bd.commandes_iscsi({**p, 'chap_user': ''}, None)[1][-1] == 'None'


def test_nom_de_l_initiateur_unique_et_garde(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(bd, 'INITIATEUR', str(tmp_path / 'iscsi' / 'initiatorname.iscsi'))
    relances = []
    monkeypatch.setattr(bd, '_cmd', lambda c, t, ok=(0,): relances.append(c) or '')
    n = bd.nom_initiateur()
    assert bd.IQN_INITIATEUR.match(n) and bd.nom_initiateur() == n
    bd._poser_initiateur()
    assert open(bd.INITIATEUR).read() == f'InitiatorName={n}\n' and relances == [['systemctl', 'restart',
                                                                                  'iscsid.service']]
    bd._poser_initiateur()
    assert len(relances) == 1                                       # déjà écrit : iscsid n'est pas relancé


# ============================================================================================== bandothèques
@pytest.fixture()
def base(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(config, 'TRAVAIL', str(tmp_path / 'travail'))
    bd._SIMULEES.clear()
    db.x("INSERT INTO repository(id, name, kind, server, export, repo_uuid, created) VALUES('r1', 'depot', 'nfs', "
         "'192.0.2.40', '/srv/depot', 'uuid-depot-1', 1)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', ?, 1)",
         (':'.join(['AA'] * 32),))
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, seen) VALUES('u0','v1','vm-1','sql-01','esx',"
         "'group-v1',1)")
    yield db


def _iscsi(**kw):
    return {'name': 'kassette-a', 'transport': 'iscsi', 'portal': 'biblio.example.test',
            'target_iqn': 'iqn.2026-01.test.example:biblio-a', **kw}


def test_validation_des_bandotheques(base):
    for bad, msg in (({'transport': 'fc'}, 'transport'), ({'portal': '-oProxy'}, 'portail'),
                     ({'target_iqn': 'cible'}, 'IQN'), ({'chap_user': 'k', 'chap_secret': 'court'}, 'CHAP'),
                     ({'block_size': 1000}, 'taille de bloc'), ({'vault': 'jamais'}, 'coffre')):
        with pytest.raises(bd.BandeError, match=msg):
            bd.creer(_iscsi(**bad), 'admin')
    with pytest.raises(bd.BandeError, match='secret CHAP requis'):
        bd.creer(_iscsi(chap_user='kastel'), 'admin')
    with pytest.raises(bd.BandeError, match='lecteur'):
        bd.creer({'name': 'sas', 'transport': 'local', 'changer': '/dev/sg3', 'drives': [{'nst': '/dev/st0'}]},
                 'admin')
    lid = bd.creer(_iscsi(chap_user='kastel', chap_secret=ESSAI_CHAP), 'admin')
    pub = bd.bibliotheques()[0]
    assert pub['secret_set'] and 'chap_secret' not in json.dumps(pub)
    # cible changée : le secret saisi pour l'ancienne cible n'est jamais réutilisé
    with pytest.raises(bd.BandeError, match='ressaisir le secret CHAP'):
        bd.modifier(lid, {'target_iqn': 'iqn.2026-01.test.example:biblio-b'}, 'admin')
    bd.modifier(lid, {'target_iqn': 'iqn.2026-01.test.example:biblio-b', 'chap_secret': AUTRE_CHAP}, 'admin')
    lid2 = bd.creer({'name': 'sas', 'transport': 'local', 'changer': '/dev/sg3',
                     'drives': [{'nst': '/dev/nst0', 'sg': '/dev/sg4'}]}, 'admin')
    assert bd.bibliotheque(lid2)


# ============================================================================================== GFS et choix
def _ts(*a):
    return dt.datetime(*a).timestamp()


def test_politique_gfs():
    pol = {'weekly': 4, 'monthly': 12, 'yearly': 7, 'weekday': 4}       # vendredi
    assert bd.classe_due(_ts(2027, 1, 7, 22), pol, []) is None             # jeudi : pas encore le jour
    c, fin = bd.classe_due(_ts(2027, 1, 8, 22), pol, [])
    assert c == 'annuel' and fin > _ts(2033, 12, 1)
    an = [{'gfs': 'annuel', 'written': _ts(2027, 1, 8, 22)}]
    assert bd.classe_due(_ts(2027, 1, 10, 9), pol, an) is None             # même semaine : déjà faite
    assert bd.classe_due(_ts(2027, 1, 15, 22), pol, an)[0] == 'hebdo'      # le mois a déjà sa copie (annuelle)
    hb = an + [{'gfs': 'hebdo', 'written': _ts(2027, 1, 15, 22)}]
    assert bd.classe_due(_ts(2027, 2, 5, 22), pol, hb)[0] == 'mensuel'
    assert bd.classe_due(_ts(2027, 2, 6, 9), pol, hb)[0] == 'mensuel'      # vendredi manqué : rattrapé le samedi
    assert bd.classe_due(_ts(2027, 2, 5, 22), {'weekly': 0, 'monthly': 0, 'yearly': 0}, []) is None
    seul = {'weekly': 0, 'monthly': 6, 'yearly': 0, 'weekday': 0}
    assert bd.classe_due(_ts(2027, 3, 1, 8), seul, [])[0] == 'mensuel'
    assert bd.classe_due(_ts(2027, 3, 8, 8), seul, [{'gfs': 'mensuel', 'written': _ts(2027, 3, 1, 8)}]) is None


def test_choix_de_la_cartouche():
    now = 1_900_000_000
    c = [{'barcode': 'A00001L9', 'location': 'slot', 'state': 'en service', 'worm': 0, 'pool': 'hebdo', 'bytes': 100,
          'capacity': 1000, 'expires': now + J},
         {'barcode': 'A00002L9', 'location': 'slot', 'state': 'vierge', 'worm': 0, 'pool': None, 'bytes': 0,
          'capacity': 1000},
         {'barcode': 'A00003L9', 'location': 'slot', 'state': 'pleine', 'worm': 0, 'pool': 'hebdo', 'bytes': 990,
          'capacity': 1000, 'expires': now - J},
         {'barcode': 'W00001LZ', 'location': 'slot', 'state': 'inconnue', 'worm': 1, 'pool': None, 'bytes': 0,
          'capacity': 1000},
         {'barcode': 'A00004L9', 'location': 'coffre', 'state': 'vierge', 'worm': 0, 'pool': None, 'bytes': 0,
          'capacity': 1000},
         {'barcode': 'CLN001CU', 'location': 'slot', 'state': 'nettoyage', 'worm': 0, 'bytes': 0}]
    assert bd.choisir_cartouche(c, 'hebdo', False, 500, now) == (c[0], 'ajout')
    assert bd.choisir_cartouche(c, 'mensuel', False, 500, now) == (c[1], 'etiqueter')
    assert bd.choisir_cartouche(c, 'hebdo', False, 900, now) == (c[1], 'etiqueter')   # ne tient plus dans la 1re
    assert bd.choisir_cartouche(c, 'hebdo', True, 500, now) == (c[3], 'etiqueter')    # WORM exigé : WORM seule
    sans_vierge = [x for x in c if x['barcode'] != 'A00002L9']
    assert bd.choisir_cartouche(sans_vierge, 'mensuel', False, 500, now) == (c[2], 'recycler')  # échue
    assert bd.choisir_cartouche(sans_vierge, 'mensuel', False, 5000, now) is None


# ============================================================================================== chaîne complète simulée
class Ctx:
    def __init__(self):
        self.logs = []
        self.id = 's-essai'
        self.session = {'actor': 'essai'}

    def check(self):
        pass

    def progress(self, x):
        pass

    def log(self, m):
        self.logs.append(m)


def _bloc(n):
    h = hashlib.sha256(str(n).encode()).hexdigest()
    return f'chunks/{h[:2]}/{h[2:4]}/{h}'


def _depot(monkeypatch, pts, taille=3000):
    racine = os.path.join(config.DEPOTS, 'r1')
    os.makedirs(racine, exist_ok=True)
    with open(os.path.join(racine, 'kastel-repo.json'), 'w') as f:
        f.write('{"format": 1}')
    listes = {}
    for i, (pid, blocs) in enumerate(pts.items()):
        rels = []
        for n in blocs:
            rels.append(_bloc(n))
            p = os.path.join(racine, _bloc(n))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb') as f:
                f.write(hashlib.sha256(str(n).encode()).digest() * (taille // 32))
        objs = [f'points/u0/{pid}/disk-2000.kidx', f'points/u0/{pid}/manifest.kpt']
        for o in objs:
            p = os.path.join(racine, o)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb') as f:
                f.write(f'{o}'.encode())
        listes[pid] = {'chunks': rels, 'objects': objs}
        db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) "
             "VALUES(?, 'u0', 'sql-01', 'r1', ?, 'complet', 'applicative', '{\"vm\": {}}')",
             (pid, int(time.time()) - 100 + i))
    from kastel import horssite
    monkeypatch.setattr(horssite, 'fichiers_du_point', lambda repo, point: listes[point['id']])
    return racine


def _biblio(base, cartouches, **kw):
    lid = bd.creer({'name': 'kassette-a', 'transport': 'iscsi', 'portal': 'biblio.example.test',
                    'target_iqn': 'iqn.2026-01.test.example:biblio-a', 'block_size': 64 * KIB, **kw}, 'admin')
    sim = bd.BibliothequeSimulee(cases=6, ie=2, lecteurs=2)
    for i, c in enumerate(cartouches, 1):
        sim.inserer(i, c)
    bd._SIMULEES[lid] = sim
    return lid, sim


def _copie(lid, pid, gfs='hebdo', worm=False, keep=30):
    s = jobs.run_inline('bande-copie', f'bande:{lid}', 'kassette-a', 'essai', {
        'library_id': lid, 'points': [{'point_id': pid, 'level': 'gold', 'gfs': gfs,
                                       'keep_until': int(time.time() + keep * J), 'worm': worm}]})
    return s


def _tar_du_fichier(cart, n):
    return tarfile.open(fileobj=io.BytesIO(b''.join(cart.fichiers[n])), mode='r:')


def test_copie_etiquette_ajout_et_tar_relisible(base, monkeypatch):
    racine = _depot(monkeypatch, {'p1': [1, 2, 3], 'p2': [3, 4]})
    a, w = bd.CartoucheSimulee('A00001L9', 50 << 20), bd.CartoucheSimulee('W00001LZ', 50 << 20, worm=True)
    lid, sim = _biblio(base, [a, w])
    s = _copie(lid, 'p1')
    assert s['state'] == 'réussie', s['error']
    c = bd.cartouche(lid, 'A00001L9')
    assert c['state'] == 'en service' and c['files'] == 2 and c['pool'] == 'hebdo' and c['label_uuid']
    assert bd.cartouche(lid, 'W00001LZ')['worm'] == 1 and not w.fichiers     # WORM gardée pour les niveaux WORM
    # fichier 0 : étiquette ; fichier 1 : le point, en tar POSIX lisible par n'importe quel outil
    lab = _tar_du_fichier(a, 0)
    assert lab.getnames() == [bd.ETIQUETTE]
    t = _tar_du_fichier(a, 1)
    noms = t.getnames()
    assert noms[0] == bd.TETE and noms[-1] == bd.FIN and noms[-2].endswith('/manifest.kpt')
    assert noms[1] == 'uuid-depot-1/kastel-repo.json'
    blob = t.extractfile(f'uuid-depot-1/{_bloc(2)}').read()
    assert blob == open(os.path.join(racine, _bloc(2)), 'rb').read()
    assert all(len(r) == 64 * KIB for r in a.fichiers[1])                      # enregistrements de taille fixe
    f = base.one("SELECT * FROM tape_file WHERE point_id='p1'")
    assert (f['state'], f['file_no'], f['gfs']) == ('écrite', 1, 'hebdo')
    cat = json.loads(gzip.decompress(f['catalogue']))
    assert cat[1][0] == _bloc(1) and cat[1][2] == hashlib.sha256(open(os.path.join(racine, _bloc(1)), 'rb').read()) \
        .hexdigest()
    # deuxième point : ajouté à la suite (fichier 2) sur la même cartouche, après relecture de l'étiquette
    assert _copie(lid, 'p2')['state'] == 'réussie'
    assert bd.cartouche(lid, 'A00001L9')['files'] == 3 and len(a.fichiers) == 3
    # cartouches remises dans leur case à la fin
    assert all(l.c is None for l in sim.lec)
    # même point redemandé en mensuel : pas de nouvelle écriture, conservation montée
    s = _copie(lid, 'p2', 'mensuel', keep=400)
    assert s['state'] == 'réussie' and len(a.fichiers) == 3
    assert base.one("SELECT gfs FROM tape_file WHERE point_id='p2'")['gfs'] == 'mensuel'


def test_worm_et_fin_de_bande(base, monkeypatch):
    _depot(monkeypatch, {'p1': [1, 2, 3, 4, 5, 6]}, taille=40000)
    petite = bd.CartoucheSimulee('A00001L9', 200 * KIB)
    grande = bd.CartoucheSimulee('A00002L9', 50 << 20)
    w = bd.CartoucheSimulee('W00001LZ', 50 << 20, worm=True)
    lid, sim = _biblio(base, [petite, grande, w])
    # la petite cartouche a une capacité annoncée trop grande : fin de bande pendant l'écriture → reprise ailleurs
    base.x("UPDATE tape_cartridge SET capacity=? WHERE barcode='A00001L9'", (10 << 30,))
    bd.inventorier(bd.bibliotheque(lid), sim)
    base.x("UPDATE tape_cartridge SET capacity=? WHERE barcode='A00001L9'", (10 << 30,))
    s = _copie(lid, 'p1')
    assert s['state'] == 'réussie', s['error']
    assert bd.cartouche(lid, 'A00001L9')['state'] == 'pleine'
    assert base.one("SELECT state FROM tape_file WHERE barcode='A00001L9'")['state'] == 'invalide'
    assert base.one("SELECT barcode FROM tape_file WHERE state='écrite'")['barcode'] == 'A00002L9'
    # WORM exigé : copie sur la WORM ; le lecteur refuse toute réécriture d'une WORM déjà écrite
    s = jobs.run_inline('bande-copie', f'bande:{lid}', 'kassette-a', 'essai', {
        'library_id': lid, 'points': [{'point_id': 'p1', 'level': 'gold', 'gfs': 'annuel',
                                       'keep_until': int(time.time() + 400 * J), 'worm': True}]})
    assert s['state'] == 'réussie'                                    # point déjà sur bande : classe montée
    base.x("DELETE FROM tape_file WHERE point_id='p1' AND state='écrite'")
    s = jobs.run_inline('bande-copie', f'bande:{lid}', 'kassette-a', 'essai', {
        'library_id': lid, 'points': [{'point_id': 'p1', 'level': 'gold', 'gfs': 'annuel',
                                       'keep_until': int(time.time() + 400 * J), 'worm': True}]})
    assert s['state'] == 'réussie', s['error']
    assert base.one("SELECT barcode FROM tape_file WHERE state='écrite'")['barcode'] == 'W00001LZ'
    sim.charger(3, 0)
    sim.lec[0].pos = 0
    with pytest.raises(OSError, match='WORM'):
        sim.lec[0].ouvrir_ecriture()
    sim.decharger(3, 0)


def test_cartouches_etrangere_et_modifiee_ecartees(base, monkeypatch):
    _depot(monkeypatch, {'p1': [1, 2], 'p2': [3]})
    etrangere = bd.CartoucheSimulee('A00001L9', 50 << 20, contenu=[[b'BACULA VOLUME LABEL' + b'\0' * 1000]])
    # autre logiciel en blocs de 1 Mio (lecture en 64 Kio : ENOMEM, comme une erreur de bande vierge) et bande qui
    # commence par une marque de fichier : jamais prises pour des vierges
    grands_blocs = bd.CartoucheSimulee('A00003L9', 50 << 20, contenu=[[b'V' * (1 << 20)]])
    marque = bd.CartoucheSimulee('A00004L9', 50 << 20, contenu=[[], [b'x' * 1024]])
    bonne = bd.CartoucheSimulee('A00002L9', 50 << 20)
    lid, sim = _biblio(base, [etrangere, grands_blocs, marque, bonne])
    s = _copie(lid, 'p1')
    assert s['state'] == 'réussie', s['error']
    assert bd.cartouche(lid, 'A00001L9')['state'] == 'étrangère'
    lect = bd.LecteurSimule(sim, 1)
    for cart in (grands_blocs, marque):
        lect.c = cart
        with pytest.raises(bd.BandeError, match='étrangère'):
            bd.lire_etiquette(lect, 64 * KIB)
    lect.c = bd.CartoucheSimulee('A00005L9', 1 << 20)
    assert bd.lire_etiquette(lect, 64 * KIB) is None                    # vraie vierge : le lecteur le dit
    lect.c = None
    assert etrangere.fichiers == [[b'BACULA VOLUME LABEL' + b'\0' * 1000]]       # jamais écrasées
    assert grands_blocs.fichiers == [[b'V' * (1 << 20)]] and marque.fichiers == [[], [b'x' * 1024]]
    assert bd.cartouche(lid, 'A00002L9')['files'] == 2
    # cartouche touchée hors de kastel (un fichier de plus) : écriture refusée, cartouche écartée
    bonne.fichiers.append([b'\0' * 1024])
    s = _copie(lid, 'p2')
    assert s['state'] == 'échec' and 'aucune cartouche' in s['error']
    assert bd.cartouche(lid, 'A00002L9')['state'] == 'erreur'
    assert 'fin des données au fichier 3, catalogue 2' in bd.cartouche(lid, 'A00002L9')['error']


class FauxMoteur:
    """Moteur : « point show » rend le manifeste déchiffré, « check --read-data » réussit ou échoue."""

    def __init__(self):
        self.appels, self.check_ok = [], True

    def __call__(self, repo, args, **kw):
        from kastel import engine
        self.appels.append(args[:2])
        if args[:2] == ['point', 'show']:
            return {'manifest': {'format': 'kastel-point', 'point': args[args.index('--point') + 1], 'created': 1000,
                                 'kind': 'complet', 'parent': None, 'consistency': 'applicative', 'vm': {},
                                 'disks': [{'capacity': 4096}], 'stats': {'bytes_read': 10, 'bytes_stored': 5}}}
        if args[0] == 'check':
            if not self.check_ok:
                raise engine.EngineError('bloc indéchiffrable')
            return {'ok': True}
        raise AssertionError(args)


def test_coffre_restauration_relecture_et_analyse(base, monkeypatch):
    from kastel import engine
    moteur = FauxMoteur()
    monkeypatch.setattr(engine, 'run', moteur)
    racine = _depot(monkeypatch, {'p1': [1, 2, 3]})
    a = bd.CartoucheSimulee('A00001L9', 50 << 20)
    lid, sim = _biblio(base, [a], vault='apres-ecriture', vault_name='Coffre de la banque')
    assert _copie(lid, 'p1')['state'] == 'réussie'
    c = bd.cartouche(lid, 'A00001L9')
    assert c['location'] == 'vers-coffre' and sim.cases[7] is a                   # dans la porte (case 7)
    fid = base.one("SELECT id FROM tape_file WHERE point_id='p1'")['id']
    # l'opérateur retire la cartouche de la porte : notée au coffre à l'inventaire suivant
    sim.retirer(7)
    jobs.run_inline('bande-inventaire', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid})
    c = bd.cartouche(lid, 'A00001L9')
    assert c['location'] == 'coffre' and c['vault'] == 'Coffre de la banque' and c['vaulted_at']
    with pytest.raises(bd.BandeError, match='au coffre'):
        bd.restaurer(fid, 'r1', 'admin')
    # retour du coffre : posée dans la porte, rangée dans une case libre à l'inventaire
    sim.inserer(8, a)
    jobs.run_inline('bande-inventaire', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid})
    c = bd.cartouche(lid, 'A00001L9')
    assert c['location'] == 'slot' and sim.cases[c['slot']] is a and not c['vault']
    # le point a été retiré du dépôt par la rétention (fichiers et ligne « oubliée ») : ramené depuis la bande
    contenu = {r: open(os.path.join(racine, r), 'rb').read() for r in (_bloc(2), 'points/u0/p1/manifest.kpt')}
    for r in (_bloc(2), 'points/u0/p1/manifest.kpt', 'points/u0/p1/disk-2000.kidx'):
        os.unlink(os.path.join(racine, r))
    base.x("UPDATE point SET forgotten=1 WHERE id='p1'")
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': fid,
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'réussie', s['error']
    assert json.loads(s['result'])['files_written'] == 2                           # bloc + index (manifeste à part)
    for r, v in contenu.items():
        assert open(os.path.join(racine, r), 'rb').read() == v
    assert base.one("SELECT forgotten FROM point WHERE id='p1'")['forgotten'] is None
    assert ['check', '--read-data'] not in moteur.appels               # copie écrite par kastel : catalogue sûr
    # point absent de la base : recréé depuis le manifeste déchiffré par le moteur, jamais depuis la bande
    base.x("DELETE FROM point WHERE id='p1'")
    os.unlink(os.path.join(racine, 'points/u0/p1/manifest.kpt'))
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': fid,
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'réussie', s['error']
    pt = base.one("SELECT * FROM point WHERE id='p1'")
    assert (pt['vm_uuid'], pt['kind'], pt['provisioned']) == ('u0', 'complet', 4096)
    assert json.loads(pt['manifest'])['consistency'] == 'applicative'
    # un autre manifeste existe déjà pour ce point : jamais remplacé
    with open(os.path.join(racine, 'points/u0/p1/manifest.kpt'), 'wb') as x:
        x.write(b'autre manifeste')
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': fid,
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'échec' and 'autre manifeste' in s['error']
    with open(os.path.join(racine, 'points/u0/p1/manifest.kpt'), 'wb') as x:
        x.write(contenu['points/u0/p1/manifest.kpt'])
    # dépôt d'une autre identité : refus
    base.x("INSERT INTO repository(id, name, kind, server, export, repo_uuid, created) VALUES('r2', 'autre', 'nfs', "
           "'192.0.2.41', '/srv/autre', 'uuid-autre', 2)")
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': fid,
                                                                                  'repository_id': 'r2'})
    assert s['state'] == 'échec' and 'autre identité' in s['error']
    # relecture : conforme, puis un enregistrement altéré sur la bande est détecté
    s = jobs.run_inline('bande-verif', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid,
                                                                               'barcode': 'A00001L9'})
    assert s['state'] == 'réussie' and base.one('SELECT verify_ok FROM tape_file WHERE id=?', (fid,))['verify_ok'] == 1
    bloc2 = open(os.path.join(racine, _bloc(2)), 'rb').read() if os.path.exists(os.path.join(racine, _bloc(2))) \
        else contenu[_bloc(2)]
    rec = bytearray(a.fichiers[1][0])
    ici = rec.find(bloc2[:64]) + 100                                  # un octet au milieu des données du bloc 2
    rec[ici] ^= 0xFF
    a.fichiers[1][0] = bytes(rec)
    jobs.run_inline('bande-verif', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid, 'barcode': 'A00001L9'})
    assert base.one('SELECT verify_ok FROM tape_file WHERE id=?', (fid,))['verify_ok'] == 0
    assert base.one("SELECT 1 FROM alert WHERE kind='bande'")
    os.unlink(os.path.join(racine, _bloc(2)))
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': fid,
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'échec' and 'empreinte' in s['error'] and not os.path.exists(os.path.join(racine, _bloc(2)))
    rec[ici] ^= 0xFF
    a.fichiers[1][0] = bytes(rec)
    # appliance neuve : catalogue perdu, la cartouche est relue et son catalogue reconstruit
    base.x('DELETE FROM tape_file')
    base.x("UPDATE tape_cartridge SET label_uuid=NULL, state='inconnue', files=0")
    s = jobs.run_inline('bande-analyse', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid,
                                                                                 'barcode': 'A00001L9'})
    assert s['state'] == 'réussie', s['error']
    f = base.one("SELECT * FROM tape_file WHERE point_id='p1'")
    assert f['state'] == 'écrite' and f['file_no'] == 1 and f['vm_name'] == 'sql-01'
    assert json.loads(f['meta'])['scanned'] is True
    assert all(n is not None for _r, n, _h in json.loads(gzip.decompress(f['catalogue'])))   # tailles relevées
    assert bd.cartouche(lid, 'A00001L9')['files'] == 2 and bd.cartouche(lid, 'A00001L9')['label_uuid']
    # copie reconstruite depuis la bande : blocs déchiffrés par le moteur avant que le point ne soit posé
    moteur.check_ok = False
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': f['id'],
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'échec' and 'contrôle du moteur' in s['error']
    assert not os.path.exists(os.path.join(racine, _bloc(2)))           # fichiers ramenés retirés
    moteur.check_ok = True
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': f['id'],
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'réussie', s['error']
    assert os.path.exists(os.path.join(racine, _bloc(2)))
    # cartouche substituée (même code-barres, autre étiquette) : analyse refusée, jamais adoptée
    lab = json.loads(_tar_du_fichier(a, 0).extractfile(bd.ETIQUETTE).read())
    clone = bd.CartoucheSimulee('A00001L9', 50 << 20)
    lect = bd.LecteurSimule(sim, 0)
    lect.c = clone
    bd.ecrire_etiquette(lect, 'A00001L9', False, 64 * KIB)
    sim.cases[c['slot']] = clone
    s = jobs.run_inline('bande-analyse', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid,
                                                                                 'barcode': 'A00001L9'})
    assert s['state'] == 'échec' and 'étiquette différente' in s['error']
    assert bd.cartouche(lid, 'A00001L9')['label_uuid'] == lab['label_uuid']


def test_recyclage_et_effacement(base, monkeypatch):
    _depot(monkeypatch, {'p1': [1], 'p2': [2]})
    a = bd.CartoucheSimulee('A00001L9', 50 << 20)
    w = bd.CartoucheSimulee('W00001LZ', 50 << 20, worm=True)
    lid, sim = _biblio(base, [a, w])
    assert _copie(lid, 'p1', 'mensuel', keep=1)['state'] == 'réussie'
    with pytest.raises(bd.BandeError, match='encore conservée'):
        bd.lancer_action(lid, 'bande-etiquette', 'admin', barcode='A00001L9')
    with pytest.raises(bd.BandeError, match='WORM'):
        bd.lancer_action(lid, 'bande-etiquette', 'admin', barcode='W00001LZ')
    # copies échues : la cartouche est recyclée pour une autre classe (nouvelle étiquette)
    base.x('UPDATE tape_file SET keep_until=1')
    base.x("UPDATE tape_cartridge SET expires=1, state='pleine' WHERE barcode='A00001L9'")
    ancien = bd.cartouche(lid, 'A00001L9')['label_uuid']
    s = _copie(lid, 'p2', 'hebdo')
    assert s['state'] == 'réussie', s['error']
    c = bd.cartouche(lid, 'A00001L9')
    assert c['label_uuid'] != ancien and c['files'] == 2 and c['pool'] == 'hebdo'
    assert base.one("SELECT 1 FROM tape_file WHERE point_id='p1'") is None        # effacée avec l'ancienne étiquette
    assert not w.fichiers                                                         # la WORM n'a pas servi


def test_nettoyage_reporte_pendant_une_restauration(base):
    from kastel import retention
    bd.init()
    jobs.submit('bande-restauration', 'bande:t1', 'sql-01', 'admin', {'file_id': 'f', 'repository_id': 'r1'})
    assert bd.restauration_en_cours('r1') and not bd.restauration_en_cours('r9')
    s = jobs.run_inline('nettoyage', 'depot:r1', 'depot', 'planificateur', {'repository_id': 'r1'})
    assert s['state'] == 'réussie' and 'reporte' in json.loads(s['result'])
    assert retention.run_gc


# ============================================================================================== reprise et schéma
def _faits(**kw):
    now = 1_900_000_000
    f = {'uuid': 'u0', 'name': 'sql-01', 'level': 'gold', 'now': now,
         'sla': {'verify_every_days': 7}, 'rpo_hours': 1, 'rto_hours': 0, 'tolerance_h': 0,
         'last_point': now - 600, 'proven_point': now - 600, 'last_test': {'at': now - J, 'ok': True},
         'repository': {'server': 'nas-a'}, 'repository_immutable': False, 'repository_site': None,
         'offsite': {'every_days': 0}, 'plans': [], 'pca': {'requested': False},
         'tape': {'library': {'id': 't1', 'name': 'kassette-a'}, 'policy': {'weekly': 4, 'monthly': 12,
                                                                            'yearly': 0, 'worm': False},
                  'copies': 1, 'last_copy': now - 2 * J, 'worm': False, 'in_vault': True, 'verify_failed': 0}}
    f.update(kw)
    return f


def test_conformite_et_regle_32110_avec_bandes():
    f = _faits()
    ch = {c['key']: c for c in rp.conformite(f)['checks']}
    assert ch['bande']['state'] == 'ok'
    r = {x['key']: x['ok'] for x in rp.regle_32110(f)}
    # bande au coffre : 3 copies, 2 supports, hors site, hors ligne
    assert r == {'3': True, '2': True, '1': True, '1i': True, '0': True}
    f = _faits(tape={**_faits()['tape'], 'in_vault': False})
    r = {x['key']: x['ok'] for x in rp.regle_32110(f)}
    assert r['2'] and not r['1'] and not r['1i']                    # bande dans la bibliothèque, réinscriptible
    f = _faits(tape={**_faits()['tape'], 'last_copy': None, 'copies': 0})
    assert {c['key']: c for c in rp.conformite(f)['checks']}['bande']['state'] == 'ko'
    f = _faits(tape={**_faits()['tape'], 'last_copy': f['now'] - 10 * J})
    assert {c['key']: c for c in rp.conformite(f)['checks']}['bande']['detail'] == 'copie en retard'
    f = _faits(tape={**_faits()['tape'], 'policy': {**_faits()['tape']['policy'], 'worm': True}})
    assert {c['key']: c for c in rp.conformite(f)['checks']}['bande']['state'] == 'warn'
    assert 'bande' not in {c['key'] for c in rp.conformite(_faits(tape=None))['checks']}


def test_niveau_avec_bandotheque_et_points_dus(base, monkeypatch):
    _depot(monkeypatch, {'p1': [1]})
    lid, _sim = _biblio(base, [bd.CartoucheSimulee('A00001L9', 50 << 20)])
    with pytest.raises(rp.RepriseError, match='bandothèque inconnue'):
        rp.modifier_niveau('silver', {**rp.niveaux()['silver'], 'tape_library_id': 'zz'}, 'admin')
    v = rp.modifier_niveau('silver', {**rp.niveaux()['silver'], 'tape_library_id': lid, 'tape_weekday': 0}, 'admin')
    assert v['tape_library_id'] == lid and v['tape_weekly_keep'] == 4
    assert rp.reinitialiser_niveau('silver', 'admin')['tape_library_id'] == lid    # référence gardée
    sid = rp.assurer_sla('silver', 'admin')
    rc = json.loads(base.one('SELECT recovery FROM sla WHERE id=?', (sid,))['recovery'])
    assert rc['tape_library_id'] == lid and rc['tape_monthly_keep'] == 12
    base.x("UPDATE vm SET sla_id=? WHERE uuid='u0'", (sid,))
    vendredi = _ts(2027, 3, 5, 22)                                  # remis aux valeurs livrées : le vendredi
    assert bd.dues(_ts(2027, 3, 4, 22)) == {}
    d = bd.dues(vendredi)
    assert d[lid][0]['point_id'] == 'p1' and d[lid][0]['gfs'] == 'mensuel'
    with pytest.raises(bd.BandeError, match='utilisée par le niveau Silver'):
        bd.supprimer(lid, 'admin')
    f = rp.faits_vm(base.one("SELECT * FROM vm WHERE uuid='u0'"))
    assert f['tape']['library']['name'] == 'kassette-a' and f['tape']['copies'] == 0
    # schéma de l'infrastructure : la bandothèque déclarée, avec son état réel
    from kastel import infra_sauvegarde as inf
    m = inf.modele(depots=[])
    n = next(x for x in m['nodes'] if x['kind'] == 'tape')
    assert n['id'] == f'bande-{lid}' and n['state'] == 'warn'                    # utilisée, jamais copiée
    assert 'pas encore' not in json.dumps(inf.public('fr', depots=[]))


def test_schema_sans_bandotheque(base):
    from kastel import infra_sauvegarde as inf
    n = next(x for x in inf.modele(depots=[])['nodes'] if x['kind'] == 'tape')
    assert n['state'] == 'off' and n['sub'][1]['fr'] == 'aucune bandothèque déclarée'


def test_api_bandes(base, monkeypatch):

    from kastel import auth
    role = {'r': 'operator'}
    simuler(monkeypatch, role)
    vus = []
    monkeypatch.setattr(auth, 'require_reauth', lambda u, t, jetons=True: vus.append(jetons))
    c = navigateur()
    assert c.post('/api/v1/tapes/libraries', json=_iscsi()).status_code == 403      # opérateur : non
    role['r'] = 'admin'
    r = c.post('/api/v1/tapes/libraries', json=_iscsi())
    assert r.status_code == 200 and vus == [False]                                 # ré-authentifié, jamais un jeton
    lid = r.json()['id']
    assert c.post('/api/v1/tapes/libraries', json=_iscsi(target_iqn='x')).status_code == 400
    bd._SIMULEES[lid] = sim = bd.BibliothequeSimulee()
    sim.inserer(1, bd.CartoucheSimulee('A00001L9', 1 << 20))
    jobs.run_inline('bande-inventaire', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid})
    lst = c.get(f'/api/v1/tapes/libraries/{lid}/cartridges').json()
    assert lst[0]['barcode'] == 'A00001L9' and lst[0]['generation'] == '9'
    r = c.post(f'/api/v1/tapes/libraries/{lid}/cartridges/A00001L9/label', json={'confirm': 'A00001L8'})
    assert r.status_code == 400 and 'retaper' in r.json()['detail']
    assert c.post(f'/api/v1/tapes/libraries/{lid}/vault', json={'barcodes': ['ZZZ']}).status_code == 400
    assert c.post(f'/api/v1/tapes/libraries/{lid}/copy', json={'gfs': 'jamais'}).status_code == 400
    assert c.get('/api/v1/tapes/copies', params={'vm': 'u0'}).json() == []
    role['r'] = 'operator'
    assert c.post(f'/api/v1/tapes/libraries/{lid}/copy', json={'gfs': 'annuel'}).status_code == 403
    assert c.post(f'/api/v1/tapes/libraries/{lid}/cartridges/A00001L9/scan', json={}).status_code == 403
    role['r'] = 'admin'
    vus.clear()
    assert c.post(f'/api/v1/tapes/libraries/{lid}/cartridges/A00001L9/scan', json={'totp': 'x' * 40}).status_code == 200
    assert vus == [False]


def test_bande_forgee_bornee(base):
    """En-têtes pax et noms longs géants, liste d'empreintes géante, catalogue hors du point : refusés sans charger
    la bande en mémoire."""
    def fichier(membres, fmt=tarfile.PAX_FORMAT, pax=None):
        sortie = io.BytesIO()
        with tarfile.open(fileobj=sortie, mode='w', format=fmt, pax_headers=pax or {}) as t:
            for nom, d in membres:
                ti = tarfile.TarInfo(nom)
                ti.size = len(d)
                t.addfile(ti, io.BytesIO(d))
        b = sortie.getvalue()
        b += b'\0' * (-len(b) % (64 * KIB))
        return [b[i:i + 64 * KIB] for i in range(0, len(b), 64 * KIB)]

    sim = bd.BibliothequeSimulee()
    lect = sim.lec[0]
    tete = json.dumps({'format': bd.FORMAT, 'prefix': 'u', 'point': {'id': 'p1'}}).encode()
    for contenu, motif in (
            (fichier([(bd.TETE, tete)], pax={'comment': 'x' * 200_000}), 'illisible'),
            (fichier([(bd.TETE, tete), ('u/' + 'n' * 100_000, b'x')], fmt=tarfile.GNU_FORMAT), 'illisible'),
            (fichier([(bd.TETE, b'{' + b' ' * (2 << 20) + b'}')]), 'trop grand'),
            (fichier([(bd.TETE, tete), (bd.FIN, json.dumps({'files': {}, 'pad': 'x' * (3 << 20)}).encode())]),
             'trop grand')):
        lect.c = bd.CartoucheSimulee('A00001L9', 1 << 30, contenu=[contenu])
        lect.pos = 0
        with pytest.raises(bd.BandeError, match=motif):
            bd.lire_point(lect, 64 * KIB, lambda r, f, n: None)


def test_restauration_refuse_un_catalogue_hors_du_point(base, monkeypatch):
    racine = _depot(monkeypatch, {'p1': [1], 'p2': [2]})
    lid, _sim = _biblio(base, [bd.CartoucheSimulee('A00001L9', 50 << 20)])
    assert _copie(lid, 'p1')['state'] == 'réussie'
    f = base.one("SELECT * FROM tape_file WHERE point_id='p1'")
    cat = json.loads(gzip.decompress(f['catalogue']))
    cat.append(['points/u0/p2/manifest.kpt', 4, 'a' * 64])                # manifeste d'un autre point
    base.x('UPDATE tape_file SET catalogue=? WHERE id=?', (gzip.compress(json.dumps(cat).encode()), f['id']))
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': f['id'],
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'échec' and 'hors du point' in s['error']
    # description du dépôt local différente de celle de la copie : refus
    base.x('UPDATE tape_file SET catalogue=? WHERE id=?', (f['catalogue'], f['id']))
    with open(os.path.join(racine, 'kastel-repo.json'), 'w') as x:
        x.write('{"format": 2}')
    s = jobs.run_inline('bande-restauration', f'bande:{lid}', 'sql-01', 'essai', {'file_id': f['id'],
                                                                                  'repository_id': 'r1'})
    assert s['state'] == 'échec' and 'description du dépôt' in s['error']


def test_analyse_ne_retire_jamais_le_worm(base, monkeypatch):
    _depot(monkeypatch, {'p1': [1]})
    w = bd.CartoucheSimulee('W00001LZ', 50 << 20, worm=True)
    lid, sim = _biblio(base, [w])
    s = jobs.run_inline('bande-copie', f'bande:{lid}', 'kassette-a', 'essai', {
        'library_id': lid, 'points': [{'point_id': 'p1', 'level': 'gold', 'gfs': 'annuel',
                                       'keep_until': int(time.time() + 400 * J), 'worm': True}]})
    assert s['state'] == 'réussie', s['error']
    # étiquette réécrite hors de kastel avec « worm: false » ; catalogue perdu
    lab = json.loads(_tar_du_fichier(w, 0).extractfile(bd.ETIQUETTE).read())
    w.worm = False
    lect = bd.LecteurSimule(sim, 0)
    lect.c = w
    fichiers = w.fichiers[1:]
    bd.ecrire_etiquette(lect, 'W00001LZ', False, 64 * KIB)
    w.fichiers += fichiers
    base.x('DELETE FROM tape_file')
    base.x("UPDATE tape_cartridge SET label_uuid=NULL, worm=0, state='inconnue'")
    s = jobs.run_inline('bande-analyse', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid,
                                                                                 'barcode': 'W00001LZ'})
    assert s['state'] == 'réussie', s['error']
    assert bd.cartouche(lid, 'W00001LZ')['worm'] == 1 and lab['worm'] is True        # code-barres LZ : WORM


def test_iscsi_chap_mutuel_sessions_et_portail_ipv6():
    p = {'portal': '2001:db8::5', 'port': 3260, 'target_iqn': 'iqn.2026-01.test.example:biblio-a',
         'chap_user': 'kastel', 'chap_in_user': 'cible'}
    c = bd.commandes_iscsi(p, ESSAI_CHAP, AUTRE_CHAP)
    assert c[0][-1] == '[2001:db8::5]:3260'
    assert ['-n', 'node.session.auth.username_in', '-v', 'cible'] == c[4][-4:]
    assert c[5][-1] == AUTRE_CHAP and c[-1][-1] == '--login'
    sortie = ('tcp: [1] 192.0.2.5:3260,1 iqn.2026-01.test.example:biblio-a (non-flash)\n'
              'tcp: [2] [2001:db8::5]:3260,1 iqn.2026-01.test.example:biblio-b (non-flash)\n')
    assert bd.sessions_ouvertes(sortie) == [('192.0.2.5:3260', 'iqn.2026-01.test.example:biblio-a'),
                                            ('[2001:db8::5]:3260', 'iqn.2026-01.test.example:biblio-b')]


def test_chap_mutuel_materiel_unique_et_bloc_fige(base):
    with pytest.raises(bd.BandeError, match='secrets différents'):
        bd.creer(_iscsi(chap_user='kastel', chap_secret=ESSAI_CHAP, chap_in_user='cible', chap_in_secret=ESSAI_CHAP),
                 'admin')
    with pytest.raises(bd.BandeError, match='secret CHAP de la cible requis'):
        bd.creer(_iscsi(chap_user='kastel', chap_secret=ESSAI_CHAP, chap_in_user='cible'), 'admin')
    lid = bd.creer(_iscsi(chap_user='kastel', chap_secret=ESSAI_CHAP, chap_in_user='cible',
                          chap_in_secret=AUTRE_CHAP), 'admin')
    with pytest.raises(bd.BandeError, match='même matériel'):
        bd.creer(_iscsi(name='doublon'), 'admin')
    bd.modifier(lid, {'block_size': 128 * KIB}, 'admin')                  # aucune cartouche étiquetée : permis
    base.x("INSERT INTO tape_cartridge(barcode, library_id, location, state, label_uuid, seen) "
           "VALUES('A00001L9', ?, 'slot', 'en service', 'x', 1)", (lid,))
    with pytest.raises(bd.BandeError, match='figée'):
        bd.modifier(lid, {'block_size': 256 * KIB}, 'admin')


def test_code_barres_en_double_gele_la_bibliotheque(base):
    lid, sim = _biblio(base, [bd.CartoucheSimulee('A00001L9', 1 << 20), bd.CartoucheSimulee('A00002L9', 1 << 20)])
    jobs.run_inline('bande-inventaire', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid})
    sim.inserer(7, bd.CartoucheSimulee('A00001L9', 1 << 20))             # clone posé dans la porte
    s = jobs.run_inline('bande-inventaire', f'bande:{lid}', 'kassette-a', 'essai', {'library_id': lid})
    assert s['state'] == 'échec' and 'double' in s['error']
    assert bd.cartouche(lid, 'A00001L9')['state'] == 'erreur' and base.one("SELECT 1 FROM alert WHERE kind='bande'")

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réplique PCA (pca.py) sur une plateforme simulée (disques en mémoire, suivi des blocs par génération) : amorçage
depuis un point puis passes incrémentales, test sur réseau isolé et retour à l'instantané, basculement (passe finale,
source verrouillée, suivi de la réplique remis à zéro), réplication inverse (première passe complète), retour
arrière et confirmation du retour, invariant « jamais deux VM allumées », refus d'un disque agrandi, mandataire
(validation, ligne SSH), copie figée de repli identique à la source de kigrate. Aucun vCenter."""
import hashlib
import os
import threading
import uuid as _uuid

import pytest

from kastel import pca

M = 1 << 20
CAP = 8 * M


class Cote:
    def __init__(self, nom):
        self.nom = nom
        self.disque = bytearray(CAP)
        self.on = False
        self.bloque = False
        self.suivi = str(_uuid.uuid4())
        self.gen = 0
        self.ecrits = []          # (génération, début, longueur) : écritures de l'invité suivies par le CBT
        self.snaps = []
        self.reseau = 'prod'

    def invite_ecrit(self, off, data):
        assert self.on, f'{self.nom} éteinte : l\'invité n\'écrit pas'
        self.disque[off:off + len(data)] = data
        self.gen += 1
        self.ecrits.append((self.gen, off, len(data)))

    def cid(self):
        return f'{self.suivi}/{self.gen}'


class Fausse(pca.Plateforme):
    def __init__(self):
        self.c = {'source': Cote('source'), 'replique': Cote('replique')}
        self.copies = []

    def allumee(self, cote): return self.c[cote].on
    def eteindre(self, cote, log): self.c[cote].on = False

    def allumer(self, cote):
        assert not self.c[cote].bloque, 'démarrage d\'une VM verrouillée'
        self.c[cote].on = True

    def bloquer(self, cote, motif):
        self.c[cote].bloque = True
        return True

    def autoriser(self, cote):
        self.c[cote].bloque = False
        return True

    def cliche(self, cote, nom):
        s = {'cote': cote, 'nom': nom, 'data': bytes(self.c[cote].disque), 'cid': self.c[cote].cid()}
        self.c[cote].snaps.append(s)
        return s

    def supprimer_cliche(self, cote, snap): self.c[cote].snaps.remove(snap)
    def revenir_cliche(self, cote, snap): self.c[cote].disque[:] = snap['data']

    def disques(self, cote, snap=None):
        return [{'key': 2000, 'label': 'Disque 1', 'capacity': CAP,
                 'change_id': snap['cid'] if snap else self.c[cote].cid()}]

    def zones(self, cote, snap, key, cap, cid):
        c = self.c[cote]
        if cid == '*':
            return [[o, M] for o in range(0, cap, M) if any(snap['data'][o:o + M])]
        g = int(cid.split('/')[1])
        fin = int(snap['cid'].split('/')[1])
        return sorted([o, n] for gen, o, n in c.ecrits if g < gen <= fin)

    def copier(self, lecteur, snap, d, ecrivain, w, ext, zeros, ctx):
        src, dst = snap['data'], self.c[ecrivain].disque
        h = hashlib.sha256()
        for o, n in ext:
            dst[o:o + n] = src[o:o + n]
            h.update(src[o:o + n])
        for o, n in zeros:
            dst[o:o + n] = bytes(n)
        self.copies.append((lecteur, ecrivain, sum(n for _, n in ext), len(zeros)))
        return {'sha_src': h.hexdigest(), 'sha_dst': h.hexdigest(), 'bytes': sum(n for _, n in ext)}

    def reinitialiser_cbt(self, cote, log):
        c = self.c[cote]
        assert not c.on
        c.suivi, c.gen, c.ecrits = str(_uuid.uuid4()), 0, []

    def reseau_test(self, cote, reseau):
        avant, self.c[cote].reseau = self.c[cote].reseau, reseau
        return [{'key': 4000, 'network': avant}]

    def reseau_retablir(self, cote, s): self.c[cote].reseau = s[0]['network']
    def cartes(self, cote, connecter): pass
    def moid(self, cote): return 'vm-1' if cote == 'source' else 'vm-2'


class Ctx:
    session = {'actor': 'essai'}

    def __init__(self):
        self.cancel = threading.Event()
        self.logs = []

    def check(self): pass
    def progress(self, x): pass
    def log(self, m): self.logs.append(m)


def _amorcer(plat):
    point = (bytes(plat.c['source'].disque), plat.c['source'].cid())     # point de sauvegarde pris maintenant

    def f(ctx, r):
        # restauration du point : le contenu de la source au moment du point, son changeId
        plat.c['replique'].disque[:] = point[0]
        r.update(replica_moid='vm-2', replica_name='sql-01-pca',
                 disks=[{'src': 2000, 'rep': 2000, 'capacity': CAP, 'fwd': point[1], 'rev': None}])
    return f


def _egaux(plat):
    return plat.c['source'].disque == plat.c['replique'].disque


def test_cycle_complet_de_la_replique():
    plat, ctx = Fausse(), Ctx()
    s, rp = plat.c['source'], plat.c['replique']
    s.on = True
    s.invite_ecrit(0, os.urandom(M))
    r = {'vm_uuid': 'u0', 'state': 'inventoriee', 'disks': [], 'target': {'test_network': 'isole'}, 'test': {},
         'mode': 'local'}
    amorce = _amorcer(plat)
    s.invite_ecrit(3 * M, os.urandom(1000))                   # écrit après le point : la passe le rattrape
    out = pca.executer(ctx, r, plat, 'sync', amorcer=amorce)
    assert r['state'] == 'synchro' and rp.bloque and _egaux(plat)
    assert out['bytes'] == 1000 and out['full_disks'] == 0    # incrémentale depuis le point, aucune copie complète
    s.invite_ecrit(5 * M, b'x' * 4096)
    out = pca.executer(ctx, r, plat, 'sync')
    assert out['bytes'] == 4096 and _egaux(plat)
    # test : réplique démarrée sur le réseau isolé, puis retour exact à l'état d'avant le test
    avant = bytes(rp.disque)
    pca.executer(ctx, r, plat, 'test')
    assert r['state'] == 'test' and rp.on and rp.reseau == 'isole' and s.on
    rp.invite_ecrit(0, b'test' * 100)
    with pytest.raises(Exception):
        pca.executer(ctx, r, plat, 'sync')                    # pas de passe pendant un test
    pca.executer(ctx, r, plat, 'test-cancel')
    assert r['state'] == 'synchro' and not rp.on and rp.reseau == 'prod' and bytes(rp.disque) == avant
    assert rp.bloque and not rp.snaps
    # basculement : passe finale après l'arrêt de la source, source verrouillée, réplique démarrée
    s.invite_ecrit(6 * M, b'derniere' * 10)
    appel = []
    pca.executer(ctx, r, plat, 'cutover', reip_apres=lambda c, r_: appel.append('reip') or {'state': 'appliqué'})
    assert r['state'] == 'basculee' and not s.on and s.bloque and rp.on and not rp.bloque and _egaux(plat)
    assert appel == ['reip']
    # réplication inverse : première passe complète (suivi neuf), la suivante incrémentale
    rp.invite_ecrit(2 * M, os.urandom(M))
    plat.copies.clear()
    out = pca.executer(ctx, r, plat, 'sync')
    assert out['sens'] == 'inverse' and out['full_disks'] == 1 and _egaux(plat)
    assert plat.copies[0][3] > 0                              # reste du disque de la source mis à zéro
    rp.invite_ecrit(7 * M, b'r' * 512)
    out = pca.executer(ctx, r, plat, 'sync')
    assert out['bytes'] == 512 and out['full_disks'] == 0 and _egaux(plat)
    # retour arrière : réplique arrêtée et verrouillée, passe finale inverse, les deux éteintes
    rp.invite_ecrit(1 * M, b'fin' * 10)
    pca.executer(ctx, r, plat, 'rollback')
    assert r['state'] == 'retour' and not rp.on and not s.on and rp.bloque and _egaux(plat)
    annule = []
    pca.executer(ctx, r, plat, 'confirm-return', reip_annuler=lambda c, r_: annule.append(1) or {'ok': True})
    assert r['state'] == 'synchro' and s.on and not s.bloque and rp.bloque and annule == [1]
    assert all(m['fwd'] is None for m in r['disks'])
    out = pca.executer(ctx, r, plat, 'sync')                  # suivi de la source remis à zéro : passe complète
    assert out['full_disks'] == 1 and _egaux(plat)


def test_jamais_deux_vm_allumees_et_disque_agrandi():
    plat, ctx = Fausse(), Ctx()
    plat.c['source'].on = True
    r = {'vm_uuid': 'u0', 'state': 'inventoriee', 'disks': [], 'target': {}, 'test': {}, 'mode': 'local'}
    pca.executer(ctx, r, plat, 'sync', amorcer=_amorcer(plat))
    plat.c['replique'].on = True                              # démarrée à la main malgré tout
    with pytest.raises(pca.PcaError, match='allumée'):
        pca.executer(ctx, r, plat, 'sync')
    with pytest.raises(pca.PcaError, match='allumée'):
        pca.executer(ctx, r, plat, 'cutover')
    plat.c['replique'].on = False
    with pytest.raises(pca.PcaError, match='réseau de test'):
        pca.executer(ctx, r, plat, 'test')                    # aucun réseau isolé défini
    r['disks'][0]['capacity'] = CAP
    plat.disques = lambda cote, snap=None: [{'key': 2000, 'capacity': CAP + M if cote == 'source' else CAP,
                                             'change_id': None}]
    with pytest.raises(pca.PcaError, match='tailles différentes'):
        pca.executer(ctx, r, plat, 'sync')
    with pytest.raises(ValueError):
        pca.executer(ctx, r, plat, 'rollback')                # pas dans l'état synchro (repli.cycle)


def test_passe_en_echec_garde_les_changeid():
    plat, ctx = Fausse(), Ctx()
    plat.c['source'].on = True
    r = {'vm_uuid': 'u0', 'state': 'inventoriee', 'disks': [], 'target': {}, 'test': {}, 'mode': 'local'}
    pca.executer(ctx, r, plat, 'sync', amorcer=_amorcer(plat))
    cid = r['disks'][0]['fwd']
    plat.c['source'].invite_ecrit(0, b'a' * 10)

    def casse(*a):
        raise OSError('disque injoignable')
    plat.copier = casse
    with pytest.raises(OSError):
        pca.executer(ctx, r, plat, 'sync')
    assert r['disks'][0]['fwd'] == cid and r['last_sync_ok'] == 0 and 'injoignable' in r['last_error']
    assert not plat.c['source'].snaps                         # instantané supprimé même en échec


def test_mandataire_valide_et_ligne_ssh(fresh_db, tmp_path, monkeypatch):
    from kastel import config
    monkeypatch.setattr(config, 'ETC', str(tmp_path))
    monkeypatch.setattr(pca, 'adresses_vm', lambda moid, vc=None: {'10.2.0.5'})
    with pytest.raises(pca.PcaError, match='épinglage'):
        pca.poser_mandataire({'vm_moid': 'vm-12', 'host': '10.2.0.5'}, 'admin')
    with pytest.raises(pca.PcaError, match='chemin'):
        pca.poser_mandataire({'vm_moid': 'vm-12', 'host': '10.2.0.5', 'host_key': 'ssh-ed25519 ' + 'A' * 68,
                              'agent_path': '/tmp/../etc/agent.py'}, 'admin')
    m = pca.poser_mandataire({'vm_moid': 'vm-12', 'host': '10.2.0.5', 'username': 'repli',
                              'host_key': 'ssh-ed25519 ' + 'A' * 68}, 'admin')
    cmd = pca.commande_agent(m, 'write', '/dev/disk/by-id/wwn-0x6000c29a1b2c3d4e5f60718293a4b5c6')
    assert 'StrictHostKeyChecking=yes' in cmd and cmd[-1].startswith('sudo -n /usr/bin/python3 -I ')
    assert cmd[-3:-1] == ['--', '10.2.0.5']                  # « -- » avant l'hôte : jamais pris pour une option
    assert cmd[-1].endswith(' write /dev/disk/by-id/wwn-0x6000c29a1b2c3d4e5f60718293a4b5c6')
    kh = [f for f in os.listdir(os.path.join(tmp_path, 'pca')) if f.startswith('known_hosts-')]
    assert len(kh) == 1                                       # un fichier par mandataire (clé épinglée à lui seul)
    assert open(os.path.join(tmp_path, 'pca', kh[0])).read().startswith('10.2.0.5 ssh-ed25519 ')
    with pytest.raises(pca.PcaError):
        pca.commande_agent(m, 'write', '/dev/sda')
    with pytest.raises(pca.PcaError):
        pca.commande_agent(m, 'rm', '/dev/disk/by-id/wwn-0x6000c29a1b2c3d4e')


def test_demande_de_replique(fresh_db):
    db = fresh_db
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', ?, 1)",
         (':'.join(['AA'] * 32),))
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, seen) VALUES('u0', 'v1', 'vm-1', 'sql-01', 1)")
    with pytest.raises(pca.PcaError, match='hôte et datastore'):
        pca.demander('u0', {'host': 'esx-b-01'}, 'local', 'admin')
    with pytest.raises(pca.PcaError, match='vCenter du site B inconnu'):
        pca.demander('u0', {'host': 'esx-b-01', 'datastore': 'ds-b', 'vcenter_id': 'v2'}, 'local', 'admin')
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v2', '198.51.100.10', 'svc', ?, 2)",
         (':'.join(['BB'] * 32),))
    with pytest.raises(pca.PcaError, match='autre vCenter : mode mandataire'):
        pca.demander('u0', {'host': 'esx-b-01', 'datastore': 'ds-b', 'vcenter_id': 'v2'}, 'local', 'admin')
    with pytest.raises(pca.PcaError, match='pour le vCenter du site B'):
        pca.demander('u0', {'host': 'esx-b-01', 'datastore': 'ds-b', 'vcenter_id': 'v2'}, 'mandataire', 'admin')
    with pytest.raises(pca.PcaError, match='mandataire'):
        pca.demander('u0', {'host': 'esx-b-01', 'datastore': 'ds-b'}, 'mandataire', 'admin')
    r = pca.demander('u0', {'host': 'esx-b-01', 'datastore': 'ds-b'}, 'local', 'admin')
    assert r['state'] == 'inventoriee' and pca.public(r)['up_to_date'] is False
    with pytest.raises(pca.PcaError, match='impossible'):
        pca.lancer('u0', 'cutover', 'admin')
    pca.retirer('u0', 'admin')
    assert pca.replique('u0') is None


def test_copie_figee_de_repli_identique_a_kigrate():
    ici = os.path.dirname(pca.__file__)
    src = os.path.join(ici, '..', '..', '..', 'kigrate', 'server', 'kigrate', 'repli')
    dst = os.path.join(ici, '_vendor', 'repli')
    lignes = open(os.path.join(ici, '_vendor', 'REPLI')).read().splitlines()
    fichiers = sorted(f for f in os.listdir(dst) if f.endswith('.py'))
    h = hashlib.sha256(b''.join(open(os.path.join(dst, f), 'rb').read() for f in fichiers)).hexdigest()
    assert lignes[2] == f'sha256 {h}'                         # copie non retouchée depuis le script
    if not os.path.isdir(src):
        pytest.skip('dépôt kigrate absent à côté de kastel')
    avance = [l.split()[3] for l in lignes if l.startswith('en avance :')]      # corrigé ici, pas encore repris par kigrate
    for f in (x for x in fichiers if x not in avance):
        assert open(os.path.join(src, f), 'rb').read() == open(os.path.join(dst, f), 'rb').read(), f

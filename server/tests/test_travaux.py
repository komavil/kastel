# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux annoncés au moteur root de l'appliance et leurs preuves d'avancement (kastel/travaux.py), file des sessions gardée pendant
une pause, retards, arrêts demandés dans kastel, santé. Les mises en service elles-mêmes sont essayées par ksocle."""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import types
from pathlib import Path

import pytest

from kastel import (__version__, administration, app as appli, appbackup, config, db, engine, jobs, mounts, pca, reprise, sante,
                    scheduler, socle_kastel as sk, systeme, travaux as tv)

RACINE = Path(__file__).resolve().parents[2]
H = 3600


class Ici:
    def __init__(self, d):
        self.t, self.d, self.fichier = 1_000_000.0, d / 'travaux', d / 'pause'

    def passe(self, s):
        """s secondes passent : l'horloge avance, les annonces vieillissent."""
        self.t += s
        for p in self.d.iterdir() if self.d.is_dir() else ():
            x = p.stat().st_mtime - s
            os.utime(p, (x, x))

    def poser(self, duree=900):
        """Pause posée par le moteur root."""
        self.fichier.write_text(json.dumps({'debut': self.t, 'fin': self.t + duree, 'motif': 'kexec'}))

    def lever(self):
        self.fichier.unlink()


@pytest.fixture
def ici(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'donnees'))
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(tv, 'PAS_PREUVE', 0)
    os.makedirs(config.VAR)
    x = Ici(Path(config.VAR))
    monkeypatch.setenv('KASTEL_PAUSE', str(x.fichier))
    monkeypatch.setattr(tv, 'horloge', lambda: x.t)
    monkeypatch.setattr(tv, '_dossier', None)
    monkeypatch.setattr(jobs, '_running', set())
    monkeypatch.setattr(jobs, '_a_clore', {})
    monkeypatch.setattr(appbackup, '_pause', threading.Event())
    tv.demarrer()
    return x


@pytest.fixture
def genre(monkeypatch):
    """Sessions dont le travail est la fonction donnée."""
    def poser(f, *noms):
        for n in noms or ('sauvegarde',):
            monkeypatch.setitem(jobs.KINDS, n, f)
    return poser


def annonces(ici) -> list[str]:
    return sorted(p.name.split('-')[0] for p in ici.d.iterdir()) if ici.d.is_dir() else []


def occupe():
    """(vivants, tenus pour bloqués)"""
    ici = tv.vivants()
    return ici, sorted(({tv.TRAVAUX[a[0]][0] for a in tv._annonces()} | tv.sessions()[1]) - set(ici))


def etat_session(sid) -> str:
    return db.one('SELECT state FROM session WHERE id=?', (sid,))['state']


def test_declaration():
    assert set(tv.NOMS.values()) <= set(tv.TRAVAUX) and set(jobs.EPHEMERES) <= set(jobs.KINDS) and set(tv.NOMS) <= set(jobs.KINDS)
    durees = [d for _, _, d in tv.TRAVAUX.values()]
    assert tv.TRAVAUX['sauvegarde'][2] > 6 * H and max(durees) < 24 * H          # plus que la plus longue étape muette ; toujours bornée


def test_aucun_redemarrage_direct(ici, monkeypatch):
    """« systemctl reboot » deviendrait un kexec ou un soft-reboot préparé : seul le redémarrage complet du socle est permis."""
    for p in (RACINE / 'server' / 'kastel').glob('*.py'):
        if p.name != 'socle_kastel.py':
            assert not re.search(r"systemctl'?,? '?reboot|'/?s?bin/reboot|\['reboot'", p.read_text()), p.name
    monkeypatch.setattr(sk, 'actif', lambda: True)
    assert sk.commande_redemarrage() == ['/usr/sbin/socle', 'redemarrer-complet']
    monkeypatch.setattr(sk, 'actif', lambda: False)
    assert sk.commande_redemarrage() == ['systemctl', 'reboot']


def test_file_gardee_puis_reprise(ici, genre):
    faits = []
    genre(lambda ctx: faits.append(ctx.id))
    ici.poser()
    sid = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'planificateur')           # acceptée : gardée dans la base, jamais abandonnée
    assert jobs._pick() is None and etat_session(sid) == 'en attente' and annonces(ici) == [] and occupe() == ([], [])
    ici.passe(901)                                                 # jamais levée : elle expire
    jobs._run(*jobs._pick())
    assert faits == [sid] and etat_session(sid) == 'réussie'


def test_ordre_refuse_pendant_la_pause(ici, genre):
    genre(lambda ctx: None, *jobs.EPHEMERES)
    ici.poser()
    for f in (lambda: tv.ouvrir('envoi'), lambda: jobs.submit('fichiers', 'vm-1', 'vm-1', 'essai')):
        with pytest.raises(tv.EnPause):
            f()
    assert annonces(ici) == [] and db.q('SELECT id FROM session') == []


def test_pause_jamais_comptee_en_retard(ici, monkeypatch):
    t = time.time()
    Path(tv.fichier_pauses()).write_text(json.dumps([[t - 90 * H, None]]))
    assert tv.temps_de_pause(t - 100 * H, t - 80 * H) == tv.PAUSE_MAX            # jamais refermée : bornée
    Path(tv.fichier_pauses()).write_text('[]')
    ici.poser()
    tv.noter_pause()
    assert tv.pauses()[-1][1] is None
    ici.lever()
    tv.noter_pause()
    assert all(b is not None for _, b in tv.pauses())
    Path(tv.fichier_pauses()).write_text(json.dumps([[t - 2 * H, t - 1.5 * H]]))
    assert tv.temps_de_pause(t - 3 * H, t) == pytest.approx(0.5 * H, abs=2)
    f = {'now': t, 'sla': {'verify_every_days': 0}, 'rpo_hours': 1, 'last_point': t - 1.4 * H, 'proven_point': None, 'level': None}
    etat = lambda **k: next(c['state'] for c in reprise.conformite({**f, **k})['checks'] if c['key'] == 'rpo')  # noqa: E731
    assert etat() == 'warn' and etat(pause_s=0.5 * H) == 'ok'


def test_file_en_pause_tant_que_l_image_est_a_l_essai(ici, genre, monkeypatch):
    genre(lambda ctx: None)
    essai, fils = [True], []
    monkeypatch.setattr(tv.threading, 'Thread', lambda target, **k: types.SimpleNamespace(start=lambda: fils.append(target)))
    vrai = tv.time
    monkeypatch.setattr(tv, 'time', types.SimpleNamespace(time=vrai.time, monotonic=vrai.monotonic, sleep=lambda s: (ici.passe(s), essai.__setitem__(0, ici.t < 1_000_060))))
    jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'planificateur')
    tv.attendre_validation(lambda: essai[0])
    assert jobs._pick() is None and len(fils) == 1
    fils[0]()
    assert 1_000_060 <= ici.t <= 1_000_070 and not tv.en_pause()
    tv.time.sleep = ici.passe
    tv.attendre_validation(lambda: True)
    fin = ici.t + tv.ESSAI_MAX
    fils[-1]()                                                     # jamais validée : la file repart
    assert fin <= ici.t <= fin + 10 and not tv.en_pause() and tv.ESSAI_MAX > 900


def test_configuration_signee_dans_l_arret(ici, monkeypatch):
    faits = []
    monkeypatch.setattr(mounts, 'fermer_tout', lambda: faits.append('montages'))
    monkeypatch.setattr(sk, 'enregistrer_avant_arret', lambda: faits.append('configuration'))
    assert cycle_de_vie(monkeypatch, 'shutdown') == ['lifespan.shutdown.complete']
    assert faits == ['configuration', 'montages']                  # montages lents : la configuration est déjà signée


def test_arret_jamais_retenu_par_un_moteur_muet(ici, monkeypatch):
    libere = threading.Event()
    monkeypatch.setattr(sk, 'actif', lambda: True)
    monkeypatch.setattr(sk, 'ENREGISTRER_MAX', 0.05)
    monkeypatch.setattr(sk, 'enregistrer', lambda *a: libere.wait(30))
    sk.signaler_changement()
    t = time.monotonic()
    sk.enregistrer_avant_arret()
    assert time.monotonic() - t < 5
    libere.set()
    sk._change.clear()


def test_sauvegarde_de_plusieurs_jours_jamais_dite_bloquee(ici, genre):
    vus = []

    def longue(ctx):
        for i in range(1, 60):                                    # 10 jours : 1 % toutes les 4 h
            ici.passe(4 * H)
            ctx.progress(i / 100)
            vus.append(occupe())
        ici.passe(8 * H + 1)                                      # plus rien : moteur mort
        ctx.progress(0.59)                                        # même valeur répétée : pas une preuve
        vus.append(occupe())
    genre(longue)
    sid = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai')
    jobs._run(*jobs._pick())
    assert set(map(str, vus[:-1])) == {str((['sauvegarde en cours'], []))} and vus[-1] == ([], ['sauvegarde en cours'])
    assert etat_session(sid) == 'réussie' and annonces(ici) == []


def test_moteur_muet_surveille_par_ses_octets(ici):
    t = tv.ouvrir('retention')
    with tv.dans(t):
        p = subprocess.Popen(['sh', '-c', 'read x; echo a; read x'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            with tv.surveiller(p.pid, pas=0.01):
                fin = time.time() + 10
                while tv._octets(p.pid) is None and time.time() < fin:
                    pass
                ici.passe(8 * H + 1)
                p.stdin.write(b'\n')
                p.stdin.flush()
                p.stdout.readline()
                while occupe()[0] != ['rétention en cours'] and time.time() < fin:
                    pass
                assert occupe()[0] == ['rétention en cours']
        finally:
            p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()


def test_travail_annonce_avant_de_lire_la_pause(ici, genre, monkeypatch):
    """La pause posée entre les deux lectures : la session n'est pas lancée, son annonce est retirée."""
    genre(lambda ctx: None)
    sid = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai')
    ordre, reponses = [], iter([False, True])
    monkeypatch.setattr(tv, 'en_pause', lambda: (ordre.append(annonces(ici)), next(reponses))[1])
    assert jobs._pick() is None and ordre == [[], ['sauvegarde']] and annonces(ici) == [] and etat_session(sid) == 'en attente'


def test_demande_qui_ne_vit_qu_en_memoire(ici, genre):
    """Restauration de fichiers : compte et montage sont perdus par un redémarrage. En file, elle retient la bascule."""
    genre(lambda ctx: None, 'fichiers')
    jobs.submit('fichiers', 'vm-1', 'vm-1', 'essai')
    assert occupe() == ([tv.EPHEMERE[0]], [])
    db.x('UPDATE session SET created=?', (int(time.time()) - tv.EPHEMERE_MAX - 5,))
    assert occupe() == ([], [])


def test_travail_accepte_annonce_jusqu_a_sa_fin(ici, genre):
    """Commencé avant la pause : il va au bout, et reste annoncé tant qu'il tourne, session imbriquée comprise."""
    vus = []

    def plan(ctx):
        ici.poser()
        vus.append(annonces(ici))
        sid = jobs.submit('restauration', 'vm-2', 'vm-2', 'essai')
        db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
        jobs._run(db.one('SELECT * FROM session WHERE id=?', (sid,)))
        vus.append(annonces(ici))
    genre(plan, 'reprise')
    genre(lambda ctx: vus.append(annonces(ici)), 'restauration')
    sid = jobs.submit('reprise', 'plan-1', 'plan-1', 'essai')
    jobs._run(*jobs._pick())
    assert vus == [['reprise'], ['reprise', 'restauration'], ['reprise']] and annonces(ici) == [] and etat_session(sid) == 'réussie'


def test_annonce_retiree_meme_en_erreur(ici, genre, monkeypatch):
    def echec(ctx):
        raise RuntimeError('panne')
    genre(echec)
    sid = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai')
    x = db.x
    monkeypatch.setattr(db, 'x', lambda *a: 1 / 0)                 # erreur juste après l'annonce
    with pytest.raises(ZeroDivisionError):
        jobs._pick()
    assert annonces(ici) == [] and not jobs._running
    monkeypatch.setattr(db, 'x', x)
    jobs._run(*jobs._pick())
    assert etat_session(sid) == 'échec' and annonces(ici) == []
    monkeypatch.setattr(appbackup, '_restaurer', lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        appbackup.restaurer('x', 'y', 'essai')
    with pytest.raises(ZeroDivisionError), tv.en_cours('index'):
        1 / 0
    assert annonces(ici) == [] and tv.courant() is None


def test_session_sans_annonce_quand_meme_attendue(ici):
    """Disque plein : le fichier n'a pas pu être posé, la session en cours dans la base suffit."""
    db.x("INSERT INTO session(id, kind, target, target_name, actor, state, created, started) VALUES('s1','bande-copie','b','b','e','en cours',1,?)",
         (int(time.time()),))
    assert occupe() == (['travail sur bande en cours'], [])
    db.x('UPDATE session SET started=NULL, created=?', (int(time.time()),))      # début pas encore noté : la demande fait foi
    assert occupe() == (['travail sur bande en cours'], [])
    db.x('UPDATE session SET started=1')
    assert occupe() == ([], ['travail sur bande en cours'])


def test_restes_effaces_au_demarrage(ici, tmp_path):
    tv.ouvrir('sauvegarde')
    tv.demarrer()
    assert annonces(ici) == []
    dehors = tmp_path / 'dehors'
    dehors.mkdir()
    (dehors / 'garde').touch()
    os.symlink(dehors, ici.d)                                      # lien : retiré, jamais suivi
    tv.demarrer()
    assert (dehors / 'garde').exists() and not ici.d.exists()


def test_fil_des_sessions_survit_a_une_erreur(ici, monkeypatch):
    tours = []

    def pick():
        tours.append(1)
        if len(tours) == 1:
            raise OSError('base verrouillée')
        jobs._stop.set()
    monkeypatch.setattr(jobs, '_pick', pick)
    monkeypatch.setattr(jobs, '_stop', types.SimpleNamespace(**{k: getattr(e, k) for e in [threading.Event()] for k in ('set', 'is_set')},
                                                             wait=lambda s: None))
    jobs._worker()
    assert len(tours) == 2


def test_planificateur_en_pause_ne_lance_rien(ici, monkeypatch):
    appels = []
    monkeypatch.setattr(appbackup, 'tick', lambda now: appels.append(now) or 1 / 0)
    ici.poser()
    scheduler.tick()
    assert appels == []
    ici.lever()
    with pytest.raises(ZeroDivisionError):
        scheduler.tick()


def test_sauvegarde_de_kastel_due_pendant_la_pause_rattrapee(ici, monkeypatch):
    lt = time.localtime()
    minuit = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    now = minuit + 600                                             # créneau de 23:58, pause de 23:57 à 00:08
    hier = appbackup._creneau('23:58', minuit - 60)
    lances = []
    monkeypatch.setattr(appbackup, 'reglages', lambda: {'enabled': True, 'destination': {'type': 'nfs'}, 'time': '23:58'})
    monkeypatch.setattr(appbackup, 'lancer', lambda *a, **k: lances.append(a) or 's1', raising=False)
    monkeypatch.setattr(jobs, 'submit', lambda *a, **k: lances.append(a) or 's1')
    monkeypatch.setattr(db, 'read_secret', lambda k: 'phrase-exemple-longue')
    appbackup._etat_maj(last_slot=hier - 86400)
    appbackup.tick(now)
    assert lances == []                                            # sans pause : règle d'avant, le créneau du jour seulement
    Path(tv.fichier_pauses()).write_text(json.dumps([[hier - 60, now - 120]]))
    appbackup.tick(now)
    assert len(lances) == 1 and appbackup.etat()['last_slot'] == hier
    appbackup.tick(now + 60)
    assert len(lances) == 1


@pytest.mark.parametrize('action', ['reboot', 'poweroff'])
def test_bouton_redemarrer_eteindre(ici, monkeypatch, action):
    lances = []
    monkeypatch.setattr(systeme, '_run', lambda c: lances.append(c))
    with tv.en_cours('sauvegarde'), pytest.raises(tv.Occupe) as e:
        systeme.alimentation(action, 'essai')
    assert e.value.a_confirmer and 'sauvegarde en cours' in str(e.value) and not tv.en_pause()
    ici.poser()
    for forcer in (False, True):
        with pytest.raises(tv.EnPause):
            systeme.alimentation(action, 'essai', forcer)
    assert lances == [] and tv.en_pause()
    ici.lever()
    assert systeme.alimentation(action, 'essai')['ok'] and len(lances) == 1
    with tv.en_cours('sauvegarde'):
        assert systeme.alimentation(action, 'essai', True)['ok'] and len(lances) == 2


def test_certificat_relance_le_service_sans_couper(ici, monkeypatch):
    from fastapi import HTTPException
    with tv.en_cours('sauvegarde'), pytest.raises(tv.Occupe):
        systeme.importer_certificat('x', 'y', 'essai')
    assert not tv.en_pause()
    with pytest.raises(HTTPException) as e:                        # certificat illisible : pause levée
        systeme.importer_certificat('x', 'y', 'essai')
    assert e.value.status_code == 400 and not tv.en_pause()


def test_restauration_de_kastel_annoncee_jusqu_au_redemarrage(ici, monkeypatch):
    monkeypatch.setattr(appbackup, '_restaurer', lambda *a: {'ok': True})
    monkeypatch.setattr(config, 'SIMULATION', False)
    appbackup.restaurer('x', 'y', 'essai')
    assert annonces(ici) == ['restauration_appli']
    tv.demarrer()
    assert annonces(ici) == []


def test_montage_annonce_puis_ferme(ici, monkeypatch):
    s = {'id': 'm1', 'state': 'prêt', 'indexation': False, 'mounts': [], 'dm': [], 'loops': [], 'base': str(ici.d / 'x'), 'seen': 0, 'travail': tv.ouvrir('navigation')}
    monkeypatch.setattr(mounts, '_sessions', {'m1': s})
    ici.passe(tv.TRAVAUX['navigation'][2] + 1)
    assert occupe() == ([], [tv.TRAVAUX['navigation'][0]])        # plus personne devant : ne retient plus
    mounts.get('m1')
    assert occupe()[0] == [tv.TRAVAUX['navigation'][0]]
    mounts.fermer_tout()
    assert annonces(ici) == [] and mounts._sessions == {}


def test_restes_de_montages_d_un_arret_brutal(ici, monkeypatch, tmp_path):
    """Point resté monté (FUSE) : démonté ; dossiers d'anciennes sessions effacés, eux seuls."""
    base = tmp_path / 'montages'
    (base / 'm0123456789abcdef').mkdir(parents=True)
    (base / 'a-garder').mkdir()
    monkeypatch.setattr(config, 'MONTAGES', str(base))
    cmds, vrai = [], open
    monkeypatch.setattr(mounts, 'open', lambda p, **k: io.StringIO(f'x {base}/m0123456789abcdef/disques fuse ro 0 0\ny /srv nfs ro 0 0\n')
                        if p == '/proc/mounts' else vrai(p, **k), raising=False)
    monkeypatch.setattr(mounts, '_run', lambda c, check=True: cmds.append(c) or '')
    mounts.nettoyer_restes()
    assert cmds == [['umount', '-l', f'{base}/m0123456789abcdef/disques']]
    assert sorted(os.listdir(base)) == ['a-garder']


def refuse(ici, f, *a):
    """Pendant la pause : refusé d'emblée."""
    ici.poser()
    with pytest.raises(tv.EnPause):
        f(*a)
    ici.lever()


def test_copie_locale_pca_avance_et_s_arrete(ici, tmp_path, monkeypatch):
    """Copie entre deux disques de l'appliance : données et zones de zéros donnent leurs preuves, et l'annulation est lue."""
    flux = pca.flux
    a, b = tmp_path / 'a', tmp_path / 'b'
    a.write_bytes(os.urandom(2 * flux.CHUNK))
    for p in (a, b):
        with open(p, 'ab') as f:
            f.truncate(6 << 30)
    p = object.__new__(pca.PlateformeVsphere)
    p._rattacher = lambda cote, d, ecriture, log: (None, None, {'device': str(b if ecriture else a)})
    from kastel import hotadd
    monkeypatch.setattr(hotadd, 'detach', lambda *a, **k: None)
    vus, zero = [], flux.zero_range
    lire = os.pread

    def lent(*a):
        ici.passe(5 * H)
        vus.append(occupe())
        return lire(*a)

    def zeros(*a):
        ici.passe(5 * H)
        vus.append(occupe())
    monkeypatch.setattr(flux.os, 'pread', lent)
    monkeypatch.setattr(flux, 'zero_range', zeros)
    ctx = types.SimpleNamespace(cancel=threading.Event(), log=lambda m: None)
    lancer = lambda: p.copier('source', None, {}, 'replique', {}, [[0, 2 * flux.CHUNK]], [[1 << 30, 4 << 30]], ctx)  # noqa: E731
    with tv.en_cours('pca'):
        lancer()
    assert len(vus) == 6 and all(x == (['réplication PCA en cours'], []) for x in vus) and zero
    monkeypatch.setattr(flux, 'zero_range', lambda *a: ctx.cancel.set())             # annulée dans les zéros
    with pytest.raises(flux.FluxError):
        lancer()
    w, n = io.BytesIO(), []
    flux.encode(None, [], w, zero_extents=[[0, 3 << 30]], cancel=lambda: n.append('c'), progress=lambda *a: n.append('p'))
    assert n == ['c', 'p'] * 3


def test_controle_de_depot_annonce(ici, monkeypatch):
    from kastel import repos
    vus, u = [], types.SimpleNamespace(name='essai')
    monkeypatch.setattr(repos, 'get', lambda r: {'id': r, 'name': 'd'})
    monkeypatch.setattr(repos, 'mount', lambda r: vus.append(occupe()[0]))
    monkeypatch.setattr(engine, 'run', lambda *a, **k: vus.append(occupe()[0]) or {})
    assert appli.repo_check('r1', True, u)['ok'] and vus == [['contrôle d\'un dépôt en cours']] * 2
    monkeypatch.setattr(engine, 'run', lambda *a, **k: (_ for _ in ()).throw(engine.EngineError('incohérent')))
    assert appli.repo_check('r1', True, u)['ok'] is False and annonces(ici) == []
    refuse(ici, appli.repo_check, 'r1', True, u)


def test_telechargement_d_un_partage_annonce(ici, monkeypatch, tmp_path):
    from kastel import partages
    d = tmp_path / 'prepare'
    vus = []

    def preparer(tok):
        vus.append(annonces(ici))
        d.mkdir()
        (d / 'f').write_bytes(b'abc')
        return str(d / 'f'), 'f', 'application/octet-stream', str(d)
    monkeypatch.setattr(partages, 'preparer', preparer)
    r = appli.share_dl('x')
    assert vus == [['telechargement']] and annonces(ici) == ['telechargement']

    async def envoyer(m):
        vus.append(annonces(ici))
        if len(vus) > 3:
            raise OSError('client parti')
    with contextlib.suppress(OSError):
        asyncio.run(r({'type': 'http', 'asgi': {'spec_version': '2.4'}, 'method': 'GET', 'headers': []}, None, envoyer))
    fin = time.time() + 10
    while annonces(ici) and time.time() < fin:
        time.sleep(0.01)
    assert annonces(ici) == [] and not d.exists() and all(x == ['telechargement'] for x in vus)
    monkeypatch.setattr(partages, 'preparer', lambda t: (_ for _ in ()).throw(partages.ShareError('lien expiré')))
    with pytest.raises(Exception, match='lien expiré'):
        appli.share_dl('x')
    assert annonces(ici) == []
    refuse(ici, appli.share_dl, 'x')


def test_routes_longues_annoncees():
    """Celles qui écrivent en plusieurs étapes : annoncées par la même dépendance."""
    from kastel import configfile, kstore_api
    import inspect
    for f in (appli.repo_add, configfile.api_apply, kstore_api.function_add, kstore_api.function_repair, kstore_api.function_remove):
        assert list(inspect.signature(f).parameters.values())[-1].default is tv.OPERATION, f.__name__


def test_operation_annoncee_puis_fermee(ici):
    g = tv.operation()
    next(g)
    assert occupe()[0] == [tv.TRAVAUX['operation'][0]]
    with pytest.raises(ZeroDivisionError):
        g.throw(ZeroDivisionError())
    assert annonces(ici) == []
    refuse(ici, lambda: next(tv.operation()))


def test_sondes_du_chart():
    t = (RACINE / 'deploiement' / 'helm' / 'kastel' / 'templates' / 'deployment.yaml').read_text()
    sonde = lambda n: re.search(rf'{n}:\n\s+(\w+):', t)[1]  # noqa: E731
    assert (sonde('startupProbe'), sonde('livenessProbe'), sonde('readinessProbe')) == ('tcpSocket', 'tcpSocket', 'httpGet')


def test_annonce_ratee_reessayee(ici, monkeypatch):
    ouvrir = os.open
    monkeypatch.setattr(tv.os, 'open', lambda *a, **k: (_ for _ in ()).throw(OSError(28, 'plein')))
    t = tv.ouvrir('bande')
    assert annonces(ici) == []
    monkeypatch.setattr(tv.os, 'open', ouvrir)
    t.avance()
    assert occupe()[0] == ['travail sur bande en cours']
    t.fermer()
    t.avance()                                                     # fil de surveillance en retard : jamais recréée
    assert annonces(ici) == []


def test_fin_de_session_reessayee(ici, genre, monkeypatch):
    """Base verrouillée à la fin : une réussite reste une réussite, et la session ne reste pas « en cours »."""
    x, verrou = db.x, [False]

    def ecrire(*a):
        if verrou[0]:
            raise sqlite3.OperationalError('database is locked')
        return x(*a)
    monkeypatch.setattr(db, 'x', ecrire)

    def reussit(ctx):
        verrou[0] = True
        return {'octets': 3}

    def echoue(ctx):
        verrou[0] = True
        raise ValueError('panne')
    genre(reussit)
    genre(echoue, 'test')
    a, b = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai'), jobs.submit('test', 'vm-2', 'vm-2', 'essai')
    for _ in range(2):
        jobs._run(*jobs._pick())
        verrou[0] = False
    assert annonces(ici) == [] and not jobs._running
    jobs.rattraper()
    assert etat_session(a) == 'réussie' and etat_session(b) == 'échec' and jobs._a_clore == {}
    s = db.one('SELECT * FROM session WHERE id=?', (a,))
    assert json.loads(s['result']) == {'octets': 3} and s['progress'] == 1 and s['ended']


def test_nom_illisible_ne_bloque_pas_les_autres_fins(ici, genre, monkeypatch):
    """Nom de fichier d'une bande altérée (octets hors UTF-8) : session finie en échec, journal et alerte écrits, les autres aussi."""
    nom = b'\xff\xfe'.decode('utf-8', 'surrogateescape')

    def verif(ctx):
        ctx.log(f'lu : {nom}')
        raise RuntimeError(f'membre inattendu sur la bande : {nom}')
    genre(verif, 'bande-verif')
    a = jobs.submit('bande-verif', 'bande:1', 'b', 'essai')
    jobs._run(*jobs._pick())
    s = db.one('SELECT * FROM session WHERE id=?', (a,))
    assert s['state'] == 'échec' and 'membre inattendu' in s['error'] and 'lu : ??' in s['log']
    assert db.one("SELECT 1 FROM alert WHERE kind='bande-verif'") and jobs._a_clore == {}
    genre(lambda ctx: None)
    b = jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai')
    jobs._a_clore['fautive'] = ('échec', 1, nom, None, 'échec')     # fin impossible à écrire, en tête
    jobs._run(*jobs._pick())
    assert etat_session(b) == 'réussie' and list(jobs._a_clore) == ['fautive']


def test_plan_de_reprise_ecrit_la_fin_attendue(ici, monkeypatch):
    db.x("INSERT INTO session(id, kind, target, target_name, actor, state, created) VALUES('s1','test','a','a','e','en cours',1)")
    jobs._a_clore['s1'] = ('réussie', 5, None, '{}', 'réussie')
    ctx = types.SimpleNamespace(cancel=threading.Event(), avance=lambda: None)
    assert reprise._sous_session(ctx, 's1')['state'] == 'réussie'


def test_restauration_de_kastel_ne_coupe_rien(ici, monkeypatch):
    """Elle relance le service : refusée pendant un travail, avec la liste ; la file repart après le refus."""
    ouverts = []
    monkeypatch.setattr(appbackup, 'ouvrir', lambda *a: ouverts.append(1) or 1 / 0)
    monkeypatch.setattr(appbackup, 'dossier', lambda *a: str(ici.d.parent))
    with tv.en_cours('sauvegarde'), tv.en_cours('bande'):
        with pytest.raises(tv.Occupe) as e:
            appbackup.restaurer('x', 'y', 'essai')
    assert 'sauvegarde en cours, travail sur bande en cours' in str(e.value) and not ouverts and not appbackup.en_pause()
    with pytest.raises(ZeroDivisionError):
        appbackup.restaurer('x', 'y', 'essai')                     # libre : elle commence
    assert ouverts and not appbackup.en_pause()
    appbackup._pause.set()                                         # une autre restauration tourne : sa pause n'est pas levée
    with pytest.raises(tv.Occupe):
        appbackup.restaurer('x', 'y', 'essai')
    assert appbackup.en_pause()


def test_restauration_de_kastel_vue_par_la_file(ici, genre, monkeypatch):
    """Pause posée entre l'annonce et la relecture : la session n'est pas lancée."""
    genre(lambda ctx: None)
    jobs.submit('sauvegarde', 'vm-1', 'vm-1', 'essai')
    reponses = iter([False, True])
    monkeypatch.setattr(appbackup, 'en_pause', lambda: next(reponses))
    assert jobs._pick() is None and annonces(ici) == []


def test_sante(ici, monkeypatch):
    mort = threading.Thread(target=int)
    mort.start()
    mort.join()
    vivant = types.SimpleNamespace(is_alive=lambda: True)
    for o, k in ((sante, 'fils'), (sante, 'taches'), (sante, 'demarrage'), (jobs, 'fils'), (scheduler, 'fils')):
        monkeypatch.setattr(o, k, [])
    assert sante.defauts() == [] and json.loads(appli.health().body) == {'status': 'ok', 'ok': True, 'version': __version__}
    sante.demarrage.append(vivant)
    assert sante.defauts() == []                                   # démarrage en cours
    sante.demarrage[:] = [mort]
    assert sante.defauts() == ['taches']                           # démarrage mort avant d'avoir lancé les sessions
    jobs.fils.append(vivant)
    scheduler.fils.append(vivant)
    assert sante.defauts() == []
    jobs.fils.append(mort)
    r = appli.health()
    assert r.status_code == 503 and json.loads(r.body)['defauts'] == ['taches']
    jobs.fils.pop()
    monkeypatch.setattr(db, 'one', lambda *a: 1 / 0)
    assert sante.defauts() == ['base']


def test_boucle_relancee(monkeypatch):
    n = []

    async def boucle():
        n.append(1)
        if len(n) == 1:
            raise ValueError('contenu mal fait')
    monkeypatch.setattr(sante, 'RELANCE', 0)
    asyncio.run(sante.relancee(boucle))
    assert len(n) == 2


def cycle_de_vie(monkeypatch, *messages):
    """Événements de démarrage et d'arrêt du service, tels qu'uvicorn les envoie."""
    file, envoyes = [{'type': f'lifespan.{m}'} for m in messages], []

    async def recevoir():
        return file.pop(0)

    async def envoyer(m):
        envoyes.append(m['type'])
    asyncio.run(appli.Service()._vie(recevoir, envoyer))
    return envoyes

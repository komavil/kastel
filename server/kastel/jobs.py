"""Sessions (sauvegarde, restauration, test, restauration de fichiers, nettoyage) : file d'attente persistante,
exécutée par un petit groupe de fils ; journal horodaté, progression, annulation. Une seule session active par
objet (VM). Chaque session qui tourne est annoncée avec ses preuves d'avancement (travaux.py) : une mise à jour ou un redémarrage
attend sa fin ; pendant la bascule, rien ne démarre et la file est gardée."""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import traceback

from . import db, travaux

log = logging.getLogger('kastel.sessions')
KINDS = {}            # nom → fonction(session, ctx)
_cancel: dict[str, threading.Event] = {}
_lock = threading.Lock()
_running: set[str] = set()
_a_clore: dict[str, tuple] = {}       # fins de session pas encore écrites
_stop = threading.Event()
WORKERS = 2
# sessions dont le compte saisi ou le montage ne vit qu'en mémoire : perdues par un redémarrage du service, elles retiennent une
# bascule dès la file d'attente et sont refusées pendant la pause ; les autres restent dans la file et partent après
EPHEMERES = ('fichiers', 'restauration AD', 'reprise AD')
fils: list[threading.Thread] = []


class Ctx:
    def __init__(self, s: dict, travail: travaux.Travail | None = None):
        self.id = s['id']
        self.session = s
        self.params = json.loads(s['params'] or '{}')
        self.cancel = _cancel.setdefault(s['id'], threading.Event())
        self._last, self._p = 0.0, None
        self.travail = travail

    def avance(self):
        """Preuve d'avancement : octets copiés, étape franchie. Jamais dans une boucle qui ne fait qu'attendre."""
        if self.travail:
            self.travail.avance()

    def log(self, msg: str):
        self.avance()
        line = time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + db.propre(msg) + '\n'
        db.x("UPDATE session SET log = log || ? WHERE id=?", (line, self.id))

    def progress(self, p: float):
        if p != self._p:                 # même valeur répétée : rien n'a avancé
            self._p = p
            self.avance()
        now = time.time()
        if now - self._last >= 1 or p >= 1:
            self._last = now
            db.x('UPDATE session SET progress=? WHERE id=?', (round(max(0.0, min(1.0, p)), 4), self.id))

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()
        self.avance()


class Cancelled(Exception):
    pass


def register(kind: str):
    def deco(fn):
        KINDS[kind] = fn
        return fn
    return deco


def submit(kind: str, target: str, target_name: str, actor: str, params: dict | None = None) -> str:
    if kind not in KINDS:
        raise ValueError(f'type de session inconnu : {kind}')
    if kind in EPHEMERES and travaux.en_pause():
        raise travaux.EnPause()
    sid = db.new_id('s')
    db.x('INSERT INTO session(id, kind, target, target_name, actor, state, created, params) VALUES(?,?,?,?,?,?,?,?)',
         (sid, kind, target, target_name, actor, 'en attente', int(time.time()), json.dumps(params or {})))
    if kind in EPHEMERES and travaux.en_pause():          # écrite avant de lire la pause : le moteur la voit, ou elle est refusée
        db.x('DELETE FROM session WHERE id=?', (sid,))
        raise travaux.EnPause()
    return sid


def active_for(target: str) -> dict | None:
    return db.one("SELECT * FROM session WHERE target=? AND state IN ('en attente','en cours') ORDER BY created "
                  "LIMIT 1", (target,))


def cancel(sid: str) -> bool:
    s = db.one('SELECT state FROM session WHERE id=?', (sid,))
    if not s:
        return False
    if s['state'] == 'en attente':
        db.x("UPDATE session SET state='annulée', ended=? WHERE id=?", (int(time.time()), sid))
        return True
    if s['state'] == 'en cours':
        _cancel.setdefault(sid, threading.Event()).set()
        return True
    return False


def _annonce(s: dict, parent: travaux.Travail | None = None) -> travaux.Travail:
    return travaux.Travail(travaux.NOMS.get(s['kind'], 'session'), s['id'], parent)


def _pick() -> tuple[dict, travaux.Travail] | None:
    from . import appbackup
    if appbackup.en_pause():             # restauration de l'application en cours : rien ne démarre
        return None
    if travaux.en_pause():               # bascule en cours : la file est gardée
        return None
    with _lock:
        busy = {db.one('SELECT target FROM session WHERE id=?', (i,))['target'] for i in _running}
        for s in db.q("SELECT * FROM session WHERE state='en attente' ORDER BY created"):
            if s['target'] in busy:
                continue
            t = _annonce(s)              # annoncée avant de relire les pauses : le moteur voit l'annonce, ou elle attend
            if travaux.en_pause() or appbackup.en_pause():
                t.fermer()
                return None
            try:
                db.x("UPDATE session SET state='en cours', started=? WHERE id=? AND state='en attente'",
                     (int(time.time()), s['id']))
            except BaseException:
                t.fermer()
                raise
            _running.add(s['id'])
            return s, t
    return None


def _run(s: dict, travail: travaux.Travail | None = None):
    # sans annonce fournie : session lancée par une autre dans ce même fil (plan de reprise), qui avance donc avec elle
    travail = travail or _annonce(s, travaux.courant())
    with travaux.dans(travail):
        _executer(s, travail)


def _clore(sid: str, etat: str, erreur: str | None = None, resultat: str | None = None) -> None:
    """Fin d'une session. Base verrouillée ou disque plein : gardée et réessayée, la session ne reste pas « en cours » et une réussite
    ne devient pas un échec."""
    _a_clore[sid] = (etat, int(time.time()), None if erreur is None else db.propre(erreur), resultat, etat)
    rattraper()


def rattraper() -> None:
    """Fins de session que la base n'a pas encore prises (fils des sessions, planificateur, plan de reprise qui attend)."""
    for sid, v in list(_a_clore.items()):
        try:
            db.x("UPDATE session SET state=?, ended=?, error=COALESCE(?, error), result=COALESCE(?, result), "
                 "progress=CASE WHEN ?='réussie' THEN 1 ELSE progress END WHERE id=?", (*v, sid))
        except Exception as e:  # noqa: BLE001 - nouvel essai au prochain tour
            log.error('fin de la session %s non écrite, réessayée : %s', sid, e)
            if isinstance(e, sqlite3.OperationalError) and 'locked' in str(e):
                return                   # base verrouillée : chaque essai attendrait 30 s pour rien
            continue                     # une fin impossible à écrire ne retient jamais les autres
        _a_clore.pop(sid, None)


def _dire(ctx: Ctx, msg: str) -> None:
    try:
        ctx.log(msg)
    except Exception:  # noqa: BLE001 - le journal de la session n'empêche pas de la terminer
        log.exception('journal de la session %s', ctx.id)


def _executer(s: dict, travail: travaux.Travail):
    ctx = Ctx(s, travail)
    try:
        result = KINDS[s['kind']](ctx) or {}
        _clore(s['id'], 'réussie', None, json.dumps(result, default=str))
    except Cancelled:
        _dire(ctx, 'session annulée')
        _clore(s['id'], 'annulée')
    except Exception as e:  # noqa: BLE001 - toute erreur termine la session en échec, avec son message
        _dire(ctx, f'ERREUR : {e}')
        _clore(s['id'], 'échec', str(e))
        try:
            db.alert('error', s['kind'], s['target_name'], f'{s["kind"]} en échec : {e}')
        except Exception:  # noqa: BLE001 - l'état « échec » est écrit ou sera réessayé
            log.exception('alerte de la session %s', s['id'])
        if not isinstance(e, RuntimeError):
            _dire(ctx, traceback.format_exc()[-2000:])
    finally:
        with _lock:
            _running.discard(s['id'])
        _cancel.pop(s['id'], None)


def _worker():
    while not _stop.is_set():
        try:
            rattraper()
            choix = _pick()
            if choix:
                _run(*choix)
                continue
        except Exception:  # noqa: BLE001 - un fil de sessions ne s'arrête jamais en silence
            log.exception('file des sessions')
        _stop.wait(2)


def start():
    # sessions interrompues par un redémarrage du service
    db.x("UPDATE session SET state='échec', error='service redémarré pendant la session', ended=? "
         "WHERE state='en cours'", (int(time.time()),))
    for _ in range(WORKERS):
        t = threading.Thread(target=_worker, daemon=True, name='kastel-session')
        t.start()
        fils.append(t)


def stop():
    _stop.set()


def run_inline(kind: str, target: str, name: str, actor: str, params: dict | None = None) -> dict:
    """Exécution synchrone (tests, outils) : même chemin que la file."""
    sid = submit(kind, target, name, actor, params)
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    db.x("UPDATE session SET state='en cours', started=? WHERE id=?", (int(time.time()), sid))
    _run(s)
    return db.one('SELECT * FROM session WHERE id=?', (sid,))

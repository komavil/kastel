# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux en cours, annoncés au système immuable : un fichier vide par travail dans <données>/travaux, nommé
<nom>-<numéro>[-<session>] et daté de sa dernière preuve d'avancement (octets copiés, étape franchie). La mise en service d'une
mise à jour et le redémarrage « nettoyage » attendent leur fin (ksocle.appliance.voie) : aucun des deux ne coupe un travail vivant,
même s'il dure des jours. Ces fichiers n'autorisent et n'interdisent rien d'autre ; dossier vidé au démarrage du service.

Dans l'autre sens, une pause posée par le moteur root (ksocle.appliance.travaux) précède chaque bascule et dure tant que l'image démarrée
est à l'essai : les sessions en attente restent dans la file et partent après, le planificateur ne lance rien. Elle expire seule. Hors
appliance : sans effet."""
from __future__ import annotations

import contextlib
import itertools
import json
import logging
import os
import re
import shutil
import threading
import time

from fastapi import Depends
from fastapi.responses import FileResponse
from ksocle.appliance import travaux as socle

from . import config

log = logging.getLogger('kastel.travaux')
MESSAGE = 'mise en service d\'une mise à jour ou redémarrage en cours : réessayer dans quelques minutes'
PAUSE_MAX = 3600                      # secondes ; plus long que la bascule et son retour arrière réunis
PAS_PREUVE = 10                       # une preuve d'avancement écrite toutes les 10 s au plus
# type de session (jobs.py) → nom du travail ; type absent d'ici : « session »
NOMS = {'sauvegarde': 'sauvegarde', 'hv-sauvegarde': 'sauvegarde', 'pve-sauvegarde': 'sauvegarde', 'partage': 'sauvegarde',
        'journaux SQL': 'sauvegarde', 'restauration': 'restauration', 'hv-restauration': 'restauration',
        'pve-restauration': 'restauration', 'partage-restauration': 'restauration', 'restauration SQL': 'restauration',
        'fichiers': 'restauration', 'pve-fichiers': 'restauration', 'restauration AD': 'restauration',
        'horssite-rapatrier': 'restauration', 'bande-restauration': 'restauration',
        'test': 'test', 'hv-test': 'test', 'pve-test': 'test', 'partage-verification': 'test', 'reprise-test': 'test',
        'reprise AD (test)': 'test', 'reprise': 'reprise', 'reprise AD': 'reprise', 'reip-retour': 'reprise',
        'bande-copie': 'bande', 'bande-verif': 'bande', 'bande-analyse': 'bande', 'bande-inventaire': 'bande',
        'bande-coffre': 'bande', 'bande-etiquette': 'bande', 'horssite': 'hors_site', 'horssite-verif': 'hors_site',
        'nettoyage': 'retention', 'pca': 'pca', 'sauvegarde-appli': 'sauvegarde_appli'}
# travail → (français, anglais, secondes sans preuve d'avancement au-delà desquelles il est tenu pour bloqué). 8 h : plus que la plus
# longue étape muette (script SQL Server dans une VM, 6 h ; tâche Proxmox VE, 2 h ; script invité, 30 min ; bande, 15 min).
# Mêmes valeurs dans la déclaration de l'appliance (appliance/kastel_socle), qui ne charge pas ce code.
H = 3600
TRAVAUX = {'sauvegarde': ('sauvegarde en cours', 'backup in progress', 8 * H),
           'restauration': ('restauration en cours', 'restore in progress', 8 * H),
           'test': ('test de restauration ou de reprise en cours', 'restore or recovery test in progress', 8 * H),
           'reprise': ('reprise d\'activité en cours', 'recovery in progress', 8 * H),
           'bande': ('travail sur bande en cours', 'tape job in progress', 8 * H),
           'hors_site': ('copie hors site en cours', 'off-site copy in progress', 8 * H),
           'retention': ('rétention en cours', 'retention in progress', 8 * H),
           'pca': ('réplication PCA en cours', 'replication in progress', 8 * H),
           'sauvegarde_appli': ('sauvegarde de kastel en cours', 'backup of kastel in progress', 8 * H),
           'session': ('session en cours', 'running session', 8 * H),
           'index': ('indexation de fichiers en cours', 'file indexing in progress', 8 * H),
           'telechargement': ('téléchargement de fichiers en cours', 'file download in progress', H),
           'navigation': ('point de sauvegarde ouvert pour en parcourir les fichiers', 'recovery point open for file browsing', H // 2),
           'restauration_appli': ('restauration de kastel en cours', 'restore of kastel in progress', 2 * H),
           'envoi': ('envoi d\'un fichier en cours', 'file upload in progress', H),
           'controle': ('contrôle d\'un dépôt en cours', 'repository check in progress', 8 * H),
           'operation': ('réglage ou création en cours', 'setting or creation in progress', H)}
EPHEMERE = ('restauration demandée, en attente dans la file', 'requested restore waiting in the queue')
EPHEMERE_MAX = 24 * H                    # demande restée en file depuis plus longtemps : n'est plus attendue
ANGLAIS = {**{fr: en for fr, en, _ in TRAVAUX.values()}, **dict([EPHEMERE]),
           MESSAGE: 'an update is being put into service or a restart is in progress: try again in a few minutes',
           ' : attendre la fin': ': wait for it to finish',
           ' : la restauration relance le service, attendre la fin': ': the restore restarts the service, wait for it to finish'}
_dossier: str | None = None
_numeros = itertools.count(1)
_ici = threading.local()              # travail du fil en cours


class EnPause(RuntimeError):
    """Refus clair (HTTP 503) pendant une bascule."""

    def __init__(self):
        super().__init__(MESSAGE)


class Occupe(RuntimeError):
    """Des travaux vivants interdisent l'arrêt demandé (HTTP 409)."""

    def __init__(self, ici: list[str], suite: str):
        super().__init__(f'{", ".join(ici)} : {suite}')


def en_anglais(t: str) -> str:
    for fr in sorted(ANGLAIS, key=len, reverse=True):
        t = t.replace(fr, ANGLAIS[fr])
    return t


def horloge() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)      # ne saute pas avec l'heure, continue pendant un soft-reboot


def dossier() -> str:
    return os.path.join(config.VAR, 'travaux')


def demarrer() -> None:
    """À appeler une fois au démarrage du service, avant tout travail : les restes d'un arrêt brutal sont effacés."""
    global _dossier
    _dossier = d = dossier()
    if os.path.islink(d) or os.path.isfile(d):
        os.unlink(d)
    shutil.rmtree(d, ignore_errors=True)
    socle.surveiller('kastel')
    noter_pause()


# ============================================================================================== pause
en_pause = socle.en_pause


def _debut() -> float:
    """Début de la pause en cours (horloge) : maintenant s'il est illisible."""
    p = os.environ.get('KASTEL_PAUSE') or os.devnull
    debuts = []
    for f in (p, os.path.join(os.path.dirname(p), 'essai.json')):
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError), open(f, encoding='utf-8') as x:
            d = json.loads(x.read(4096))
            if horloge() < float(d['fin']):
                debuts.append(float(d['debut']))
    return min(debuts, default=horloge())


def fichier_pauses() -> str:
    return os.path.join(config.VAR, 'pauses.json')


def pauses() -> list[list]:
    """Pauses passées [début, fin] (heure de la machine, fin None : en cours ou jamais fermée), les plus récentes."""
    try:
        with open(fichier_pauses(), encoding='utf-8') as f:
            l = json.loads(f.read(65536))
        return [[float(a), None if b is None else float(b)] for a, b in l]
    except (OSError, ValueError, TypeError):
        return []


def noter_pause() -> None:
    """Pauses gardées sur le disque de données : leur durée n'est pas comptée comme un retard de sauvegarde. Relevé au démarrage et
    par le planificateur, puisque la pause est posée par un autre processus."""
    l, t, p = pauses(), time.time(), en_pause()
    ouverte = bool(l) and l[-1][1] is None
    if bool(p) == ouverte:
        return
    if p:
        l.append([t - max(0.0, horloge() - _debut()), None])
    else:
        l[-1][1] = max(l[-1][0], min(t, l[-1][0] + PAUSE_MAX))
    try:
        with open(fichier_pauses() + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(l[-20:], f)
        os.replace(fichier_pauses() + '.tmp', fichier_pauses())
    except OSError as e:                                 # ne décide de rien : au pire une alerte de RPO en trop
        log.warning('pause non notée : %s', e)


def temps_de_pause(debut: float, fin: float) -> float:
    """Secondes de pause entre deux instants : ce temps n'est pas compté comme un retard (RPO)."""
    return sum(max(0.0, min(fin, a + PAUSE_MAX if b is None else b) - max(debut, a)) for a, b in pauses())


# ============================================================================================== arrêts demandés dans kastel
def sessions() -> tuple[set, set]:
    """(en cours, bloquées) : travaux de la base que leur fichier n'annonce pas (disque plein), et demandes en file dont le compte ou
    le montage ne vit qu'en mémoire."""
    from . import db, jobs
    ici, bloques, t = set(), set(), time.time()
    vues = {x[2] for x in _annonces()}
    for s in db.q("SELECT id, kind, started, created FROM session WHERE state='en cours'"):
        if s['id'] not in vues:
            fr, _, duree = TRAVAUX[NOMS.get(s['kind'], 'session')]
            (ici if t - (s['started'] or s['created'] or 0) < duree else bloques).add(fr)
    for s in db.q("SELECT kind, created FROM session WHERE state='en attente'"):
        if s['kind'] in jobs.EPHEMERES and t - s['created'] < EPHEMERE_MAX:
            ici.add(EPHEMERE[0])
    return ici, bloques


def _annonces() -> list[tuple[str, float, str]]:
    """(nom, dernière preuve d'avancement, session) de chaque fichier annoncé, 1000 au plus."""
    out = []
    try:
        with os.scandir(dossier()) as d:
            for e in itertools.islice(d, 1000):
                nom, _, reste = e.name.partition('-')
                p = reste.split('-')
                if nom in TRAVAUX:
                    with contextlib.suppress(FileNotFoundError):                # travail fini entre-temps
                        out.append((nom, e.stat(follow_symlinks=False).st_mtime, p[1] if len(p) > 1 else ''))
    except FileNotFoundError:
        pass
    return out


def vivants() -> list[str]:
    """Travaux qu'un arrêt couperait. Au-delà de sa durée sans avancer, un travail est tenu pour bloqué et ne compte plus."""
    t = time.time()
    ici = {TRAVAUX[nom][0] for nom, preuve, _ in _annonces() if t - preuve <= TRAVAUX[nom][2]}
    ici |= sessions()[0]
    return [x for x in (*(v[0] for v in TRAVAUX.values()), EPHEMERE[0]) if x in ici]


def libre(suite: str = 'attendre la fin', sauf: str = '') -> None:
    """Lève Occupe si un travail est en cours."""
    ici = [x for x in vivants() if x != (TRAVAUX[sauf][0] if sauf else None)]
    if ici:
        raise Occupe(ici, suite)


# ============================================================================================== travaux
class Travail:
    """Un travail annoncé. `avance()` : preuve d'avancement ; à n'appeler que si quelque chose a vraiment avancé."""

    def __init__(self, nom: str, ident: str = '', parent: Travail | None = None):
        if not re.fullmatch(r'[a-z_]{1,30}', nom) or not re.fullmatch(r'[a-z0-9]{0,40}', ident):
            raise ValueError(f'{nom} {ident}')
        self.parent, self._vu, self.fichier = parent, time.monotonic(), None
        self._pose, self._verrou = False, threading.Lock()
        if _dossier is None:
            return
        self.fichier = os.path.join(_dossier, f'{nom}-{next(_numeros)}' + (f'-{ident}' if ident else ''))
        self._dater()

    def _dater(self) -> None:
        """Annonce datée ; posée d'abord si elle ne l'est pas encore (disque plein au début : réessayée à chaque preuve)."""
        with self._verrou:                      # jamais recréée après fermer(), appelé d'un autre fil
            if not self.fichier:
                return
            try:                                # jamais bloquant : disque plein = travail fait, non annoncé
                if not self._pose:
                    os.makedirs(os.path.dirname(self.fichier), mode=0o700, exist_ok=True)
                    os.close(os.open(self.fichier, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
                    self._pose = True
                os.utime(self.fichier)
            except OSError as e:
                if not self._pose:
                    log.warning('travail %s non annoncé : %s', os.path.basename(self.fichier), e)

    def avance(self) -> None:
        if time.monotonic() - self._vu >= PAS_PREUVE:
            self._vu = time.monotonic()
            self._dater()
        if self.parent:
            self.parent.avance()

    def fermer(self) -> None:
        with self._verrou:
            if self.fichier:
                with contextlib.suppress(OSError):
                    os.unlink(self.fichier)
            self.fichier = None


def ouvrir(nom: str, ident: str = '') -> Travail:
    """Annonce un travail, à fermer par `.fermer()`. Annoncé AVANT de lire la pause : le moteur pose la pause avant de lire
    les annonces, l'un des deux voit donc toujours l'autre."""
    if en_pause():                       # demande refusée d'emblée : elle ne prolonge pas l'attente du moteur
        raise EnPause()
    t = Travail(nom, ident, courant())
    if en_pause():
        t.fermer()
        raise EnPause()
    return t


def courant() -> Travail | None:
    return getattr(_ici, 'travail', None)


def avance() -> None:
    """Preuve d'avancement du travail que ce fil exécute (sans effet hors d'un travail)."""
    t = courant()
    if t:
        t.avance()


@contextlib.contextmanager
def dans(t: Travail | None):
    """Ce fil exécute le travail t, fermé à la sortie."""
    avant = courant()
    _ici.travail = t
    try:
        yield t
    finally:
        _ici.travail = avant
        if t:
            t.fermer()


def en_cours(nom: str):
    return dans(ouvrir(nom))


def operation():
    """Dépendance d'une route longue qui écrit (dépôt créé, fonction posée sur un kstore, fichier de configuration appliqué…) :
    annoncée du début à la fin, erreurs comprises, refusée pendant une bascule."""
    t = ouvrir('operation')
    try:
        yield
    finally:
        t.fermer()


OPERATION = Depends(operation)        # dernier paramètre de la route : après le contrôle d'accès


class Fichier(FileResponse):
    """Fichier envoyé au navigateur, annoncé jusqu'au dernier octet ; `apres` : ménage, même si le client est parti."""

    def __init__(self, *a, apres=None, **k):
        super().__init__(*a, **k)
        # prend la suite d'une préparation déjà annoncée ou commence ici : jamais refusé au milieu
        self._travail, self._apres = Travail('telechargement') if courant() else ouvrir('telechargement'), apres

    async def __call__(self, scope, receive, send):
        async def envoyer(m):
            await send(m)
            self._travail.avance()
        try:
            await super().__call__(scope, receive, envoyer)
        finally:
            threading.Thread(target=self._finir, daemon=True, name='kastel-telechargement').start()

    def _finir(self):
        try:
            if self._apres:
                self._apres()
        finally:
            self._travail.fermer()


def _octets(pid: int) -> str | None:
    """Octets lus et écrits par un processus depuis son départ."""
    try:
        with open(f'/proc/{pid}/io', encoding='ascii') as f:
            return ' '.join(l.split()[1] for l in f if l.startswith(('rchar', 'wchar')))
    except (OSError, IndexError):
        return None


@contextlib.contextmanager
def surveiller(pid: int, pas: float = 30):
    """Processus du moteur attendu par ce fil : chaque octet qu'il lit ou écrit prouve que le travail avance."""
    t = courant()
    if t is None:
        yield
        return
    fin = threading.Event()

    def suivre():
        vu = None
        while not fin.wait(pas):
            n = _octets(pid)
            if n is not None and n != vu:
                vu = n
                t.avance()
    threading.Thread(target=suivre, daemon=True, name=f'kastel-avancement-{pid}').start()
    try:
        yield
    finally:
        fin.set()

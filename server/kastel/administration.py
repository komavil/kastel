# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kastel sur le socle commun (ksocle.admin) : comptes locaux et double authentification, jetons d'API,
OIDC et Active Directory, sessions, journal d'audit, alertes par e-mail, syslog, page Sécurité, coupure automatique, assistants.

Le socle est la seule source : ses tables (socle_*) sont dans la base de kastel, ses secrets dans <données>/secrets. Ce module :
- `ancienne()` lit l'administration des versions jusqu'à 0.6.2 (tables local_user, api_token, audit, setting, secret) : reprise
  une seule fois, l'ancien stockage n'est jamais modifié ;
- `convertir()` traduit une copie scellée d'avant (kastel/scelles.py) ;
- `*_en()` rendent comptes, jetons, OIDC, AD et syslog au format d'avant : fichier de configuration et routes d'API lues par des
  scripts (GET /api/v1/users, /tokens, /settings, /audit) ne changent pas ;
- `Administration` branche le socle sur kastel (alertes, page Sécurité, coupure).

`service()` : administration du processus du service. `leger()` : base et journal seulement, pour
kastel-ctl et pour écrire l'audit sans ouvrir l'administration.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import threading
import time
from pathlib import Path

from ksocle.admin import Appli, Socle, reprise
from ksocle.admin.acces import Acces
from ksocle.admin.audit import Audit
from ksocle.admin.stockage import SCHEMA, Stockage
from ksocle.assistant import Assistant

from . import __version__, config, scelles

log = logging.getLogger('kastel.administration')
PAGES = ('access', 'setup', 'security', 'alerts', 'logs', 'audit', 'about', 'ports')
ADMIN_DEFAUT = 'kastel-admin'
# canaux des machines qui restent ouverts pendant une coupure : agents Hyper-V, contrôle de santé du démarrage
GARDER = ('/api/v1/hyperv/agent/', '/health')
# ---------------------------------------------------------------------------------------------- valeurs par défaut
OIDC_DEFAUT = {'enabled': False, 'issuer': '', 'client_id': 'kastel', 'groups_claim': 'groups',
               'username_claim': 'preferred_username', 'scopes': 'openid profile email',
               'roles': {'admin': ['kastel-admin'], 'operator': ['kastel-operateur'], 'reader': ['kastel-lecture']},
               'public_url': ''}
AD_DEFAUT = {'enabled': False, 'servers': [], 'starttls': False, 'verify_tls': True, 'ca_pem': '', 'base_dn': '',
             'bind_dn': '', 'user_attr': 'sAMAccountName',
             'roles': {'admin': ['dl-kastel-fc'], 'operator': ['dl-kastel-rw'], 'reader': ['dl-kastel-ro']}}
ALERTES_DEFAUT = {'enabled': False, 'provider': 'relay', 'host': '', 'port': 587, 'security': 'starttls', 'username': '',
                  'sender': '', 'recipients': [], 'min_level': 'warning'}


def methode_audit(acteur: str, ip: str) -> str:
    if acteur.startswith('jeton '):
        return 'jeton'
    if ip == 'console' or acteur == 'console':
        return 'console'
    return 'systeme' if ip in ('local', '') else ''


# ---------------------------------------------------------------------------------------------- appli
def nom_machine() -> str:
    return socket.gethostname().split('.')[0].lower() or 'kastel'


def appli() -> Appli:
    d = Path(os.path.dirname(os.path.abspath(config.DB)))
    ap = Appli.depuis_env('kastel', __version__, base=Path(config.DB))
    ap.donnees, ap.pages, ap.depot_maj = d, PAGES, ''
    ap.hote = ap.hote or nom_machine()
    ap.appliance = not config.CONTENEUR
    ap.etapes_installation = ('machine', 'sauvegarde')
    ap.jeton_vu_pas = 3600
    ap.genres = scelles.genres()
    ap.confirmer_acces = True
    ap.reglages_scelles = ('alertes', 'syslog')
    # le 443 sert aussi les agents Hyper-V : pas de règle réseau, l'appli elle-même ferme l'administration
    ap.coupure_garder = tuple(dict.fromkeys((*GARDER, *ap.coupure_garder)))
    if ap.sbom == '':
        from . import securite
        ap.sbom = securite.sbom
    return ap


TITRES = {'alerte': ('{niveau_fr} — {objet} : {message}', '{niveau_en} — {objet}: {message}')}
NIVEAUX = {'info': (0, 'warn', 'Information', 'Information'), 'warning': (1, 'warn', 'Avertissement', 'Warning'),
           'error': (2, 'error', 'Erreur', 'Error')}


_SECRET = re.compile(r'(?:^|_)(?:mot_de_passe|password|reauth|totp|secret|passphrase|phrase|jeton|token|cle_privee)(?:$|_)', re.I)


def sans_secret(detail):
    """Détail d'une entrée d'audit : la valeur d'un champ secret n'y entre jamais (journal, syslog, paquet de support)."""
    if isinstance(detail, dict):
        return {k: '***' if _SECRET.search(str(k)) and isinstance(v, str) and v else sans_secret(v) for k, v in detail.items()}
    return [sans_secret(x) for x in detail] if isinstance(detail, (list, tuple)) else detail


class Administration(Socle):
    """Socle commun branché sur kastel."""

    def __init__(self):
        from . import db
        self.chemin = config.DB
        super().__init__(appli(), dict(TITRES))
        self.stock._ecr.execute('PRAGMA busy_timeout=30000')         # l'indexation écrit longtemps dans la même base
        scelles.garde = self.garde
        ecrire = self.audit.ecrire
        self.audit.ecrire = lambda acteur, methode, action, objet='', detail=None, *a, **k: ecrire(
            acteur, methode, action, objet, sans_secret(detail), *a, **k)
        self.alertes.nom = nom_machine() if nom_machine().startswith('kastel') else f'kastel.{nom_machine()}'
        self.alertes.verifier, self.alertes.rapport_texte = self.problemes, self.rapport
        tour = self.alertes.tour
        self.alertes.tour = lambda: tour() if self.verifiee() else None
        from . import ports, securite, socle_kastel, systeme
        self.journaux.paquet_supplement = systeme.paquet_support
        publique = self.securite.publique
        self.securite.publique = lambda *a, **k: securite.images(publique(*a, **k))
        self.ports = ports.public
        self.publiques |= {f'/api/v1/setup/appbackup/{x}' for x in ('upload', 'files', 'fetch', 'preview', 'apply', 'settings', 'test')} | {
            '/api/v1/setup/machine',
            '/api/docs', '/api/openapi.json', '/api/v1/hyperv/agent/enroll'}
        # routes de kastel qu'un jeton d'API appelait déjà ; celles qui sortent un secret demandent une preuve d'identité
        self.jetons_permis += [(None, '/api/v1/appbackup', False), (None, '/api/v1/config', False),
                               (None, '/api/v1/updates', False)]
        # gestes passés dans l'administration commune : un jeton d'API reçoit la raison (403 auth.humain_requis)
        self.humains += [(('POST', 'PUT', 'PATCH', 'DELETE'), p, False) for p in (
            '/api/v1/users', '/api/v1/tokens', '/api/v1/settings/oidc', '/api/v1/settings/syslog', '/api/v1/alerts/email',
            '/api/v1/alerts/level')]
        self.routes_kastel = []            # posées par kastel/app.py : le rôle exact est contrôlé par chaque route
        self.etapes_assistant(Assistant.communes(
            'reseau', 'heure', 'acces', 'oidc', 'sauvegarde', 'alertes', 'syslog', 'maj',
            routes={'reseau': '#/system', 'heure': '#/system', 'acces': '#/access', 'oidc': '#/access?onglet=oidc',
                    'sauvegarde': '#/appbackup', 'alertes': '#/alerts', 'syslog': '#/logs', 'maj': '#/updates'},
            verifier={'reseau': lambda: bool((socle_kastel.identite() or {}).get('interfaces', [{}])[0].get('adresse')),
                      'heure': lambda: bool((socle_kastel.identite() or {}).get('ntp')),
                      'oidc': lambda: bool(self.acces.methodes()['oidc']),
                      'sauvegarde': _sauvegarde_reglee,
                      'alertes': lambda: bool(self.alertes.cfg().get('actif')),
                      'syslog': lambda: bool(self.journaux.cfg().get('enabled')),
                      'maj': lambda: bool(db.get_setting('maj_verifiee', None))}))
        if self.garde is None:
            self._apres_controle()
        else:
            suite = self.garde.apres

            def apres():
                suite()
                self._apres_controle()
            self.garde.apres = apres
            if self.garde.etat == 'prete':
                self._apres_controle()
                self.garde.valider(abandonner=False)

    # ------------------------------------------------------------------------------------------ rôles
    def role_requis(self, methode: str, chemin: str) -> str:
        if any(methode in r.methods and r.path_regex.match(chemin) for r in self.routes_kastel):
            return 'reader'
        return super().role_requis(methode, chemin)

    # ------------------------------------------------------------------------------------------ branchements
    def verifiee(self) -> bool:
        """Accès et destinations (alertes, syslog) comparés à la copie du disque système ; sinon rien ne part."""
        return self.garde is None or self.garde.etat != 'attente'

    def demarrer_journaux(self) -> None:
        self.journaux.demarrer()
        if not self.verifiee():
            self.journaux.syslog.configurer({**self.journaux.cfg(), 'enabled': False, 'host': ''})

    def _apres_controle(self) -> None:
        """Accès vérifiés : syslog vers le serveur scellé."""
        if self.journaux.tampon is not None:
            self.journaux.syslog.configurer(self.journaux.cfg())

    def problemes(self) -> list[dict]:
        """Alertes de kastel non acquittées (sauvegardes, dépôts, vCenter, agents…), au niveau minimal choisi et au-dessus, et celles du
        système immuable (acquittées sur sa page)."""
        from . import db, socle_kastel
        acquittes = [r['cle'].split('-', 1)[1] for r in self.stock.lire(
            "SELECT cle FROM socle_problemes WHERE code='alerte' AND acquitte IS NOT NULL")]
        for i in acquittes:
            if i.isdigit():
                db.x('UPDATE alert SET acked=1 WHERE id=? AND acked=0', (int(i),))
        mini = NIVEAUX.get(niveau_minimal(), NIVEAUX['warning'])[0]
        out = []
        for a in db.q('SELECT * FROM alert WHERE acked=0 ORDER BY id DESC LIMIT 500'):
            n = NIVEAUX.get(a['level'], NIVEAUX['warning'])
            if n[0] >= mini:
                out.append(self._probleme(a, n))
        for a in socle_kastel.alertes():
            n = NIVEAUX.get({'danger': 'error'}.get(a.get('niveau'), a.get('niveau')), NIVEAUX['warning'])
            if n[0] >= mini:
                out.append(self._probleme({'id': f'socle-{a["code"]}-{a.get("ts")}', 'kind': 'système immuable', 'target': '',
                                           'message': f'{a.get("titre", "")} : {a.get("message", "")}', 'ts': a.get('ts')}, n))
        return out

    @staticmethod
    def _probleme(a: dict, n: tuple) -> dict:
        def ligne(v: str, lim: int) -> str:
            return ' '.join(str(v).split())[:lim]
        return {'cle': f'alerte-{a["id"]}', 'niveau': n[1], 'code': 'alerte',
                'params': {'niveau_fr': n[2], 'niveau_en': n[3], 'objet': ligne(f'{a["kind"]} {a["target"]}', 200),
                           'message': ligne(a['message'], 600), 'ts': a['ts']}}

    def rapport(self, langue: str) -> tuple[str, str]:
        from . import db
        en = langue == 'en'
        depuis = int(time.time()) - 86400

        def n(sql: str, *a) -> int:
            return db.one(sql, a)['n']
        etats = db.q('SELECT state, COUNT(*) AS n FROM session WHERE started>=? GROUP BY state ORDER BY state', (depuis,))
        pbs = self.alertes.problemes()
        lignes = [f'kastel {__version__} - {nom_machine()}',
                  f'{"Protected VMs" if en else "VM protégées"} : {n("SELECT COUNT(*) AS n FROM vm WHERE sla_id IS NOT NULL")}',
                  f'{"Restore points" if en else "Points de restauration"} : {n("SELECT COUNT(*) AS n FROM point")}',
                  ('Sessions of the last 24 hours: ' if en else 'Sessions des dernières 24 heures : ') +
                  (', '.join(f'{x["state"]} {x["n"]}' for x in etats) or '0'),
                  f'{"Current problems" if en else "Problèmes en cours"} : {len(pbs)}',
                  *(f'- {p["titre_en" if en else "titre_fr"]}' for p in pbs[:50])]
        return f'{"Report" if en else "Rapport"} {time.strftime("%Y-%m-%d")}', '\n'.join(lignes) + '\n'

    def apres_restauration(self, generation: int) -> str | None:
        """Sauvegarde .kbak remise dans la base en service (kastel/appbackup.py) : tables du socle créées, sessions
        fermées, accès scellés. Rend l'erreur du scellement, ou None."""
        with self.stock.verrou:
            self.stock._ecr.executescript(SCHEMA)
        if self.acces.generation() < generation:        # aucune session d'avant la restauration ne redevient valable
            self.stock.poser('session_gen', generation)
        self.acces.fermer_sessions()
        with self.acces._verrou:
            self.acces._setup.clear()                   # session d'enrôlement de l'assistant comprise
        if self.acces.besoin_enrolement():
            self.acces.code_enrolement()
        else:
            self.acces.effacer_secret('enroll-code')
        self.journaux.syslog.configurer(self.journaux.cfg())
        try:
            if self.garde is not None:
                self.garde.adopter()
            return None
        except Exception as e:  # noqa: BLE001 - ceux d'avant sont remis au prochain contrôle : l'accès n'est jamais perdu
            return str(e)

    def fermer(self) -> None:
        self.stock.fermer()
        scelles.garde = None


def _sauvegarde_reglee() -> bool:
    from . import db
    c = db.get_setting('appbackup', None) or {}
    return bool(c.get('enabled'))


def niveau_minimal() -> str:
    """Niveau à partir duquel une alerte de kastel part par e-mail (réglage d'avant repris)."""
    from . import db
    v = db.get_setting('alerts_min_level', None) or (db.get_setting('alerts_email', None) or {}).get('min_level')
    return v if v in NIVEAUX else 'warning'


# ---------------------------------------------------------------------------------------------- une par processus
_service: Administration | None = None
_verrou = threading.RLock()
_leger: tuple[str, Stockage, Audit] | None = None
_verrou_leger = threading.Lock()


def service() -> Administration:
    """Administration de ce processus pour la base en cours, ouverte au premier usage."""
    global _service
    a = _service
    if a is not None and a.chemin == config.DB:
        return a
    with _verrou:
        if _service is None or _service.chemin != config.DB:
            fermer()
            scelles.preparer()
            from . import db, hyperv
            db.init()
            with db._wlock:
                db.conn().executescript(hyperv.SCHEMA)
            _service = Administration()
        return _service


def fermer() -> None:
    global _service
    with _verrou:
        a, _service = _service, None
        if a is not None:
            a.fermer()
        else:
            scelles.garde = None


def leger() -> tuple[Stockage, Audit]:
    """Base du socle et journal d'audit, sans ouvrir l'administration (kastel-ctl, écriture de l'audit avant le service). Ne
    prend jamais le verrou de `service()` : le moteur du sceau écrit l'audit pendant l'ouverture."""
    global _leger
    a = _service
    if a is not None and a.chemin == config.DB:
        return a.stock, a.audit
    with _verrou_leger:
        if _leger is None or _leger[0] != config.DB:
            if _leger is not None:
                _leger[1].fermer()
            stock = Stockage(Path(config.DB))
            stock._ecr.execute('PRAGMA busy_timeout=30000')
            _leger = (config.DB, stock, Audit(stock))
        return _leger[1], _leger[2]


def acces_console() -> Acces:
    """kastel-ctl : accès lus et changés directement dans la base, sans garde ; sur l'appliance, le moteur root les scelle ensuite."""
    stock, audit = leger()
    return Acces(appli(), stock, audit)


# ---------------------------------------------------------------------------------------------- formats d'avant
def _iso(v) -> int | None:
    return int(v) if v is not None else None


def comptes_en() -> list[dict]:
    return [{'username': r['utilisateur'], 'role': r['role'], 'created': _iso(r['cree']), 'last_login': _iso(r['derniere']),
             'disabled': int(r['hash'] == 'desactive'), 'totp': r['totp_etat'] != 'off'}
            for r in leger()[0].lire('SELECT * FROM socle_comptes ORDER BY utilisateur')]


def jetons_en() -> list[dict]:
    return [{'id': r['id'], 'name': r['nom'], 'role': r['role'], 'created': _iso(r['cree']), 'expires': _iso(r['expire']),
             'actor': r['cree_par'], 'last_used': _iso(r['dernier'])}
            for r in leger()[0].lire('SELECT * FROM socle_jetons ORDER BY cree DESC')]


def _roles(c: dict) -> dict:
    return {'admin': c['groupes_admin'], 'operator': c['groupes_operateur'], 'reader': c['groupes_lecture']}


def oidc_en() -> dict:
    c = leger()[0].reglage('oidc', None)
    if not c:
        return json.loads(json.dumps(OIDC_DEFAUT))
    c = {**reprise.oidc({}, 'kastel'), **c}
    return {'enabled': c['actif'], 'issuer': c['emetteur'], 'client_id': c['client_id'], 'groups_claim': c['claim_groupes'],
            'username_claim': c['claim_utilisateur'], 'scopes': c['portees'], 'roles': _roles(c),
            'public_url': c['url_publique']}


def syslog_en() -> dict | None:
    c = leger()[0].reglage('syslog', None)
    if not c or not c.get('enabled') or not c.get('host'):
        return None
    return {**{k: c[k] for k in ('host', 'port', 'protocol')},
            **({'ca_pem': c['ca_pem']} if c['protocol'] == 'tls' and c.get('ca_pem') else {})}


def alertes_en() -> dict:
    """Réglages des alertes par e-mail au format d'avant (lecture des scripts à jeton) : jamais le mot de passe."""
    c = {**reprise.alertes({}), 'port': 587, **(leger()[0].reglage('alertes', None) or {})}
    return {'enabled': c['actif'], 'provider': 'relay' if c['fournisseur'] == 'relais' else c['fournisseur'], 'host': c['serveur'],
            'port': c['port'], 'security': 'none' if c['securite'] == 'aucune' else c['securite'], 'username': c['utilisateur'],
            'sender': c['expediteur'], 'recipients': c['destinataires'], 'min_level': niveau_minimal(),
            'password_set': bool(secret('smtp-password'))}


def secret(nom: str) -> str:
    f = Path(os.path.dirname(os.path.abspath(config.DB))) / 'secrets' / nom
    return f.read_text().strip() if f.is_file() and not f.is_symlink() else ''


def audit_en(limite: int) -> list[dict]:
    return [{'id': r['id'], 'ts': int(r['ts']), 'actor': r['acteur'], 'ip': r['adresse'], 'action': r['action'],
             'target': r['objet'], 'details': r['detail'] or '{}', 'result': r['resultat'], 'prev': r['prec'],
             'hash': r['empreinte']}
            for r in leger()[0].lire('SELECT * FROM socle_audit ORDER BY id DESC LIMIT ?', (limite,))]


# ---------------------------------------------------------------------------------------------- comptes posés hors de l'interface
def acces() -> Acces:
    """Accès du processus : ceux du service quand il est ouvert (scellés à chaque écriture), sinon ceux de la console."""
    a = _service
    return a.acces if a is not None and a.chemin == config.DB else acces_console()


def poser_compte(a: Acces, u: str, empreinte: str, role: str, totp_secret: str | None, totp_etat: str, origine: str) -> None:
    """Compte des propriétés OVF ou du fichier de configuration, avec une empreinte déjà calculée."""
    a.stock.ecrire('INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, origine) '
                   'VALUES (?,?,?,?,?,?,?) ON CONFLICT(utilisateur) DO UPDATE SET hash=excluded.hash, role=excluded.role, '
                   'totp_secret=excluded.totp_secret, totp_etat=excluded.totp_etat',
                   (u, empreinte, role, totp_secret, totp_etat, time.time(), origine))


def administrateurs(a: Acces) -> tuple[list[str], list[str]]:
    """(administrateurs locaux enrôlés, administrateurs qui attendent leur QR code à la première connexion)."""
    lignes = a.stock.lire("SELECT utilisateur, totp_etat FROM socle_comptes WHERE role='admin' AND hash!='desactive' "
                          'ORDER BY utilisateur')
    return ([r['utilisateur'] for r in lignes if r['totp_etat'] != 'pending'],
            [r['utilisateur'] for r in lignes if r['totp_etat'] == 'pending'])


def syslog_change() -> None:
    """Réglage syslog écrit hors de la page Journaux et traces (fichier de configuration)."""
    a = _service
    if a is not None and a.chemin == config.DB:
        a.journaux.syslog.configurer(a.journaux.cfg())

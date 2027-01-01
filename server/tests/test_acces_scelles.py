# SPDX-License-Identifier: AGPL-3.0-or-later
"""T-13 : accès de kastel gardés sur le disque système (kastel/scelles.py). Vrai socle, vraie API, vraies actions du moteur root commun ;
« éteinte » = écriture directe du disque de données, sans passer par kastel."""
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import sqlite3

import pytest

from ksocle.admin import reprise
from ksocle.admin import scelles as admin_scelles
from ksocle.admin.acces import hacher, totp_nouveau

from compte import code as code_totp, compte, enroler as _enroler, entrer as _entrer, jeton, ligne, navigateur, par_valeur
from kastel import administration, app as appli, appbackup, cli, config, db, hyperv, plugin, scelles, vsphere

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
MDP, INTRUS = 'motdepasse-exemple-12', 'motdepasse-intrus-34'
OIDC = reprise.oidc({'enabled': True, 'issuer': 'https://sso.exemple.lab/realms/lab',
                     'roles': {'admin': ['dl-exemple-fc'], 'operator': [], 'reader': []}}, 'kastel')


class Machine:
    def __init__(self, tmp, mp):
        self.tmp, self.mp, self.panne, self.leves = tmp, mp, False, []
        self.var, self.conf = tmp / 'donnees', tmp / 'socle' / 'conf'
        self.var.mkdir()
        self.conf.mkdir(parents=True)
        (tmp / 'run').mkdir()
        spec = importlib.util.spec_from_file_location('socle_scelles', f'{RACINE}/appliance/socle-immuable/bin/socle.py')
        s = self.socle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(s)
        vrai = os.path.ismount
        mp.setattr(s.os.path, 'ismount', lambda p: p == str(self.conf) or vrai(p))
        for k, v in {'CONF': str(self.conf), 'RUN': str(tmp / 'socle'), 'DONNEES_UUID': str(self.conf / 'donnees.uuid'),
                     'LIB': str(tmp / 'lib')}.items():
            mp.setattr(s, k, v)
        mp.setattr(s, 'journal', lambda *a, **k: None)
        mp.setattr(s, '_remonter', self._remonter)
        for k, v in {'VAR': str(self.var), 'ETC': str(self.var / 'cles'), 'DB': str(self.var / 'kastel.db'),
                     'SECRET_KEY': str(self.var / 'cles' / 'secret.key')}.items():
            mp.setattr(config, k, v)
        mp.setenv('KASTEL_SCEAU_SOCK', 'moteur')
        mp.setenv('KASTEL_CLE_SESSION', str(tmp / 'run' / 'session.key'))
        mp.setattr(admin_scelles, 'appeler', self._moteur)
        mp.setattr(scelles, 'garde', None)

    def _moteur(self, chemin, action, delai=60, **a):
        """Le moteur root commun, sans son socket (essayé par ksocle)."""
        assert chemin == 'moteur'
        return scelles.sceau.operation_moteur(self.socle, lambda code, niveau, fr, en: self.leves.append((code, niveau)), action, **a)

    def _remonter(self, mode):
        if self.panne and mode == 'rw':
            raise self.socle.SocleErreur('mount : lecture seule')

    def fermer(self):
        administration.fermer()
        if administration._leger is not None:
            administration._leger[1].fermer()
            administration._leger = None
        c = getattr(db._local, 'c', None)
        if c is not None:
            c.close()
        db._local.c = None

    def demarrer(self):
        """Démarrage de la machine, puis le service."""
        self.fermer()
        cle = self.tmp / 'run' / 'session.key'
        if cle.exists():
            cle.unlink()                 # /run est en RAM
        appli.startup()
        return navigateur()

    def alertes(self):
        l = [(c, n) for c, n in self.leves if n != 'ok']
        self.leves.clear()
        return l

    def console(self, reinitialise):
        """Fin d'un geste de la console : le moteur root relit les accès par `acces-lire`, puis les scelle."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert cli.main(['acces-lire']) == 0
        scelles.sceau.geste_console(self.socle, out.getvalue().strip().split('\n')[-1].encode(), reinitialise)

    def eteinte(self, *sqls):
        self.fermer()
        c = sqlite3.connect(config.DB)
        for s in sqls:
            c.executescript(s) if isinstance(s, str) else c.execute(*s)
        c.commit()
        c.close()

    def chiffre(self, k, v):
        """Secret chiffré par qui a lu la clé du disque de données."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return b'0' * 12 + AESGCM(db._key()).encrypt(b'0' * 12, v.encode(), k.encode())


def entrer(c, mdp=MDP, nom='admin-exemple', code=''):
    return _entrer(c, mdp, nom, code)


def enroler(c, code, nom='admin-exemple'):
    return _enroler(c, code, nom, MDP)


def code_affiche():
    """Code de premier accès de la bannière de la console."""
    return administration.secret('enroll-code')


@pytest.fixture
def m(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch)
    yield m
    m.fermer()


@pytest.fixture
def enrolee(m):
    c = m.demarrer()
    assert enroler(c, code_affiche()).status_code == 200
    m.secret = totp_nouveau()
    compte('second-exemple', MDP, 'operator', m.secret)
    m.jeton = jeton('supervision', 'reader')
    st = administration.service().stock
    st.poser('oidc', OIDC)
    st.poser('alertes', ALERTES)
    st.poser('syslog', SYSLOG)
    db.set_setting('plugin', {'manifest_url': 'https://kastel.exemple.lab/plugin/plugin.json'})
    db.x("INSERT INTO vcenter VALUES('vc-1','vcenter.exemple.lab','svc@exemple','AA:BB','guid-1','[]',1)")
    db.x("INSERT INTO hv_agent(id, host, token_hash, created) VALUES('hva-1','hv-exemple',?,1)", (hyperv._hash(JETON_HV),))
    scelles.garde.valider()
    m.alertes()
    return m


JETON_HV = 'hva-1.secret-agent'
ALERTES = reprise.alertes({'enabled': True, 'provider': 'relay', 'host': 'smtp.exemple.lab', 'port': 25, 'security': 'none',
                           'sender': 'kastel@exemple.lab', 'recipients': ['exploitation@exemple.lab']})
SYSLOG = reprise.syslog({'enabled': True, 'host': 'syslog.exemple.lab', 'port': 514, 'protocol': 'tcp'})
H_INTRUS = hashlib.sha256(b'secretintrus').hexdigest()
COMPTE = 'INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree, origine) VALUES'
JETON = 'INSERT INTO socle_jetons(id, nom, role, empreinte, cree, cree_par, expire) VALUES'
def _regle(cle, **k):
    d = {'oidc': OIDC, 'alertes': ALERTES, 'syslog': SYSLOG}[cle]
    return ('UPDATE socle_reglages SET valeur=? WHERE cle=?', (json.dumps({**d, **k}), cle))


ATTAQUES = {
    'mot de passe': ('UPDATE socle_comptes SET hash=?', (hacher(INTRUS),)),
    'compte ajoute': (COMPTE + "('intrus', ?, 'admin', 'off', 1, 'web')", (hacher(INTRUS),)),
    'role eleve': "UPDATE socle_comptes SET role='admin'",
    'compte efface': 'DELETE FROM socle_comptes',
    'compte desactive': "UPDATE socle_comptes SET hash='desactive'",
    'compte prepare': "UPDATE socle_comptes SET totp_etat='pending', totp_secret=NULL",
    'double authentification coupee': "UPDATE socle_comptes SET totp_etat='off', totp_secret=NULL",
    'jeton ajoute': (JETON + "('intrus','x','admin',?,1,'x',99999999999)", (H_INTRUS,)),
    'jeton eleve': "UPDATE socle_jetons SET role='admin'",
    'oidc': _regle('oidc', emetteur='https://intrus.exemple'),
    'active directory': "INSERT INTO socle_reglages(cle, valeur) VALUES('ad', '{\"actif\": true}')",
    'alertes detournees': _regle('alertes', serveur='smtp.intrus.exemple', destinataires=['intrus@intrus.exemple']),
    'syslog detourne': _regle('syslog', host='intrus.exemple'),
    'vcenter ajoute': "INSERT INTO vcenter VALUES('vc-x','intrus.exemple','x','CC:DD','guid-x','[]',1)",
    'vcenter detourne': "UPDATE vcenter SET host='intrus.exemple', thumbprint='CC:DD'",
    'adresse du plugin': "UPDATE setting SET v='{\"manifest_url\": \"https://intrus.exemple/plugin/plugin.json\"}' WHERE k='plugin'",
    'agent hyper-v': ("UPDATE hv_agent SET token_hash=?", (hyperv._hash('hva-1.intrus'),)),
    'enrolement hyper-v ajoute': ("INSERT INTO hv_enrolment VALUES('hve-x',?,1,99999999999,'x',NULL)", (H_INTRUS,)),
    'declencheur': "CREATE TRIGGER t AFTER INSERT ON socle_audit BEGIN UPDATE socle_comptes SET role='admin'; END;"
                   "UPDATE socle_jetons SET role='admin'",
    'table refaite': "DROP TABLE socle_comptes; CREATE TABLE socle_comptes(utilisateur, hash, role, totp_secret, totp_etat, cree, "
                     "derniere, origine); INSERT INTO socle_comptes VALUES('intrus','x','admin',NULL,'off',1,1,'web')",
    'comptes et jetons effaces': 'DELETE FROM socle_comptes; DELETE FROM socle_jetons',
}


@pytest.mark.parametrize('nom', ATTAQUES)
def test_attaque_machine_eteinte(enrolee, nom):
    m = enrolee
    avant = scelles.garde.magasin.lire()
    m.eteinte(ATTAQUES[nom])
    c = m.demarrer()
    assert scelles.garde.magasin.lire() == avant
    assert m.alertes() == [('acces-modifies', 'danger')]
    assert entrer(c, INTRUS).status_code == 401 and entrer(c, INTRUS, 'intrus').status_code == 401
    assert c.get('/api/v1/auth/methods').json()['needs_enrollment'] is False
    assert par_valeur('kt_intrus_secretintrus') is None and par_valeur(m.jeton).role == 'reader'
    st = administration.service().stock
    assert [st.reglage(k) for k in ('oidc', 'ad', 'alertes', 'syslog')] == [OIDC, None, ALERTES, SYSLOG]
    assert hyperv.authenticate('Bearer ' + JETON_HV, '192.0.2.9')['id'] == 'hva-1'
    with pytest.raises(hyperv.HvError):
        hyperv.authenticate('Bearer hva-1.intrus', '192.0.2.9')
    assert plugin._vcenter('guid-1')['host'] == 'vcenter.exemple.lab' and plugin.kastel_url() == 'https://kastel.exemple.lab/'
    with pytest.raises(plugin.PluginError):
        plugin._vcenter('guid-x')
    assert entrer(c).status_code == 200
    db.x("INSERT INTO file_entry(point_id, vm_uuid, volume, path, name, size, mtime, mode, uid, gid, is_dir) "
         "VALUES('p','v','C','/a','rapport.txt',1,1,1,1,1,0)")                # déclencheurs légitimes recréés
    assert db.q("SELECT rowid FROM file_fts WHERE file_fts MATCH 'rapport'")


def test_totp_remplace_ou_efface(enrolee):
    m = enrolee
    for sql in (("UPDATE socle_comptes SET totp_secret=? WHERE utilisateur='second-exemple'", (totp_nouveau(),)),
                "UPDATE socle_comptes SET totp_secret=NULL, totp_etat='off'"):
        m.eteinte(sql)
        c = m.demarrer()
        assert ligne('second-exemple')['totp_secret'] == m.secret and m.alertes()[0][0] == 'acces-modifies'
        assert entrer(c, nom='second-exemple').json()['etape'] == 'totp' and c.get('/api/v1/me').status_code == 401
        administration.service().acces._codes_vus = {}
        assert entrer(c, nom='second-exemple', code=code_totp(m.secret)).status_code == 200


def test_session_fabriquee_avec_la_cle_du_disque(enrolee):
    """Clé des sessions en RAM : ni une clé posée dans la base, ni un fichier posé dans les secrets du socle ne servent."""
    m = enrolee
    m.eteinte(("INSERT OR REPLACE INTO secret VALUES('session.key', ?)", (m.chiffre('session.key', 'cle-de-l-intrus'),)))
    (m.var / 'secrets').mkdir(exist_ok=True)
    for f in ('session.key', 'cle-session'):
        (m.var / 'secrets' / f).write_text('cle-de-l-intrus')
    c = m.demarrer()
    a = administration.service().acces
    entrer(c)
    nom = a.appli.cookie
    vrai = c.cookies[nom]
    charge = a._lire_jeton(vrai)
    assert charge['u'] == 'admin-exemple' and c.get('/api/v1/users').status_code == 200
    raw = base64.urlsafe_b64encode(json.dumps(charge, separators=(',', ':')).encode()).decode().rstrip('=')
    for cle in (b'cle-de-l-intrus', hashlib.sha256(b'cle-de-l-intrus').digest()):
        x = navigateur()
        x.cookies.set(nom, raw + '.' + hmac.new(cle, raw.encode(), hashlib.sha256).hexdigest())
        assert x.get('/api/v1/users').status_code == 401


def test_ancienne_base_remise(enrolee):
    m = enrolee
    ancienne = sqlite3.connect(m.tmp / 'ancienne.db')
    db.conn().backup(ancienne)
    c = m.demarrer()
    assert entrer(c).status_code == 200
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': 'nouveau-exemple-56', 'confirmation': 'nouveau-exemple-56'})
    assert r.status_code == 200, r.text
    m.fermer()
    c = sqlite3.connect(config.DB)
    ancienne.backup(c)
    c.close()
    ancienne.close()
    c = m.demarrer()
    assert entrer(c).status_code == 401 and entrer(c, 'nouveau-exemple-56').status_code == 200


def test_ecriture_en_marche_refusee(enrolee):
    m = enrolee
    c = m.demarrer()
    a = sqlite3.connect(config.DB)
    a.execute('UPDATE socle_comptes SET hash=?', (hacher(INTRUS),))
    a.execute("UPDATE socle_jetons SET role='admin'")
    a.commit()
    a.close()
    r = entrer(c, INTRUS)
    assert r.status_code == 403 and r.json()['key'] == 'auth.acces_modifie'
    assert par_valeur(m.jeton) is None
    assert ('acces-refuse', 'danger') in m.alertes()


# ------------------------------------------------------------------------------------------- jamais enfermer dehors
def test_vcenter_change_en_marche_aucune_session_envoyee(enrolee):
    m = enrolee
    m.demarrer()
    c = sqlite3.connect(config.DB)
    c.execute("UPDATE vcenter SET host='intrus.exemple', thumbprint='CC:DD'")
    c.commit()
    c.close()
    with pytest.raises(plugin.PluginError, match='modifié hors de kastel'):
        plugin._vcenter('guid-1')
    with pytest.raises(vsphere.VsphereError, match='modifié hors de kastel'):
        vsphere.open_vc('vc-1')
    with pytest.raises(vsphere.VsphereError, match='modifié hors de kastel'):      # tâches planifiées (K-2)
        vsphere.Conn(db.one('SELECT * FROM vcenter'))


def test_point_d_un_autre_vcenter_refuse_au_plugin(enrolee):
    """ATK-1 : les droits de la session valent sur son vCenter seulement."""
    import types
    enrolee.demarrer()
    db.x("INSERT INTO vcenter VALUES('vc-2','autre.exemple.lab','svc@exemple','EE:FF','guid-2','[]',1)")
    for u, vc in (('u-1', 'vc-1'), ('u-2', 'vc-2'), ('hv-3', 'hva-1')):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, seen) VALUES(?,?,?,?,1)', (u, vc, 'vm-1', u))
    oubliee = '42000000-0000-4000-8000-000000000001'
    for u in ('u-1', 'u-2', 'hv-3', oubliee, 'share-0a1b'):
        cols = {r['name']: r for r in db.q('PRAGMA table_info(point)')}
        v = {k: (0 if 'INT' in r['type'] else '') for k, r in cols.items() if r['notnull'] and r['dflt_value'] is None}
        v.update(id=f'p-{u}', vm_uuid=u, vm_name=u)
        db.x(f'INSERT INTO point({",".join(v)}) VALUES({",".join("?" * len(v))})', tuple(v.values()))
    s = types.SimpleNamespace(vc=plugin._vcenter('guid-1'))
    assert plugin._vm_point(s, 'p-u-1')[1]['uuid'] == 'u-1'
    for p in ('p-u-2', 'p-hv-3', f'p-{oubliee}', 'p-share-0a1b'):
        with pytest.raises(plugin.PluginError):
            plugin._vm_point(s, p)
    db.x("DELETE FROM vcenter WHERE id='vc-2'")
    assert plugin._vm_point(s, f'p-{oubliee}')[1] is None            # un seul vCenter : VM supprimée depuis, restaurable
    with pytest.raises(plugin.PluginError):                         # partage de fichiers : jamais du ressort de vSphere
        plugin._vm_point(s, 'p-share-0a1b')


def test_recherche_du_plugin_limitee_a_son_vcenter(enrolee, monkeypatch):
    """CR-4 : l'index de fichiers couvre tous les hyperviseurs."""
    import types
    enrolee.demarrer()
    vus = []
    monkeypatch.setattr(db, 'q', lambda sql, a=(): vus.append((sql, list(a))) or [])
    s = types.SimpleNamespace(vc={'id': 'vc-1'}, entity=lambda urn: ('VirtualMachine', 'vm-inconnue', None))
    plugin.api_search('rapport*', None, s)
    assert 'vcenter_id = ?' in vus[0][0] and 'vc-1' in vus[0][1]
    with pytest.raises(plugin.PluginError):
        plugin.api_search('rapport*', 'urn', s)


def test_vie_normale(enrolee):
    m = enrolee
    c = m.demarrer()
    assert m.alertes() == [] and entrer(c).status_code == 200
    r = c.post('/api/v1/access/tokens', json={'name': 'neuf', 'role': 'reader', 'days': 5})
    assert r.status_code == 200 and not scelles.garde.marque
    c = m.demarrer()
    assert m.alertes() == [] and entrer(c).status_code == 200 and par_valeur(r.json()['valeur']).role == 'reader'


@pytest.mark.parametrize('cas', ['disque système neuf', 'retour arrière', 'disque de données remplacé'])
def test_acces_du_disque_de_donnees_adoptes(enrolee, cas):
    m = enrolee
    if cas == 'disque système neuf':
        os.unlink(m.conf / 'sceaux' / 'acces')
    elif cas == 'retour arrière':
        (m.tmp / 'lib').mkdir()
        (m.tmp / 'lib' / 'app.conf').write_text('SOCLE_APP=kastel\n')
        assert m.socle.sceaux_suspendre() is True
    else:
        m.mp.setattr(m.socle, 'etat_initramfs', lambda: {'donnees': '/dev/x'})
        (m.conf / 'donnees.uuid').write_text('11111111-2222-3333-4444-555555555555\n')
        m.socle.lier_donnees(forcer=True)
    m.eteinte(("UPDATE socle_comptes SET hash=? WHERE utilisateur='admin-exemple'", (hacher('change-avant-78'),)))
    c = m.demarrer()
    assert m.alertes() == [('acces-adoptes', 'warning')] and entrer(c, 'change-avant-78').status_code == 200
    m.demarrer()
    assert m.alertes() == []


def test_app_conf_declare_le_sceau():
    with open(f'{RACINE}/appliance/socle/app.conf') as f:
        assert 'SOCLE_SCEAUX="acces"\n' in f.readlines()


@pytest.mark.parametrize('panne', [False, True], ids=['normal', 'disque système en lecture seule'])
def test_restauration_kbak(enrolee, monkeypatch, panne):
    m = enrolee
    monkeypatch.setattr(config, 'SIMULATION', True)
    m.demarrer()
    d = m.tmp / 'sauvegarde'
    d.mkdir()
    f = appbackup.creer(str(d), 'phrase-exemple-123')
    c = m.demarrer()
    entrer(c)
    assert c.post('/api/v1/me/password', json={'current': MDP, 'password': 'nouveau-exemple-56', 'confirmation': 'nouveau-exemple-56'}).status_code == 200
    m.panne = panne
    appbackup.restaurer(f['path'] if 'path' in f else str(d / f['file']), 'phrase-exemple-123', 'admin-exemple')
    m.panne = False
    c = m.demarrer()
    assert entrer(c, 'nouveau-exemple-56' if panne else MDP).status_code == 200
    assert bool([a for a in m.alertes() if a[0] == 'acces-modifies']) is panne


def test_sceau_en_panne_le_changement_echoue_proprement(m):
    c = m.demarrer()
    m.panne = True
    r = enroler(c, code_affiche())
    assert r.status_code == 503 and r.json()['key'] == 'sceau.abandon' and 'set-cookie' not in r.headers
    assert not administration.leger()[0].lire('SELECT * FROM socle_comptes')
    m.panne = False
    c = m.demarrer()
    assert enroler(c, code_affiche()).status_code == 200


def test_socle_illisible_au_demarrage(enrolee, monkeypatch):
    m = enrolee
    m.eteinte(('UPDATE socle_comptes SET hash=?', (hacher(INTRUS),)))
    m.socle.sceaux_possibles_vrai, m.socle.sceaux_possibles = m.socle.sceaux_possibles, lambda: 1 / 0
    c = m.demarrer()
    assert entrer(c, INTRUS).status_code == 503 and c.get('/').status_code == 200
    # destinations non vérifiées : ni journal, ni e-mail ne part
    a = administration.service()
    a.demarrer_journaux()
    monkeypatch.setattr(a.alertes, 'envoyer', lambda *x: pytest.fail('e-mail envoyé'))
    db.alert('error', 'depot', 'nas', 'dépôt plein')
    a.alertes.tour()
    assert a.garde.etat == 'attente' and not a.journaux.syslog.cfg['enabled']
    m.socle.sceaux_possibles = m.socle.sceaux_possibles_vrai
    monkeypatch.setattr(scelles.sceau, 'REESSAI_S', 0)
    assert entrer(c, INTRUS).status_code == 401 and entrer(c).status_code == 200
    assert a.verifiee() and a.journaux.syslog.cfg['host'] == 'syslog.exemple.lab'
    a.journaux.syslog.configurer({'enabled': False})


@pytest.mark.parametrize('panne', [False, True], ids=['normal', 'disque système en lecture seule'])
def test_reset_admin_console_service_en_marche(enrolee, panne):
    m = enrolee
    c = m.demarrer()
    entrer(c)
    m.panne = panne
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(['reset-admin']) == 0                                            # autre processus
    code = re.search(r'[0-9A-F]{4}(?:-[0-9A-F]{4}){3}', out.getvalue())[0]
    m.console(True)
    m.panne = False
    assert c.get('/api/v1/users').status_code == 401 and entrer(c).status_code == 401
    assert enroler(c, code, 'admin-neuf').status_code == 200
    assert par_valeur(m.jeton) and ligne('second-exemple')
    assert entrer(m.demarrer(), nom='admin-neuf').status_code == 200 and m.alertes() == []
    c = m.demarrer()                                                                    # comptes créés ensuite : toujours scellés
    assert entrer(c, nom='admin-neuf').status_code == 200
    assert c.post('/api/v1/access/local', json={'username': 'suivant-exemple', 'password': MDP, 'role': 'admin',
                                                'reauth_password': MDP}).status_code == 200
    assert administration.appli().confiance is False and scelles.garde.en_attente == []
    assert entrer(m.demarrer(), nom='suivant-exemple').status_code == 200 and m.alertes() == []


def test_conteneur_rien_ne_change(tmp_path, monkeypatch, capsys):
    m = Machine(tmp_path, monkeypatch)
    monkeypatch.delenv('KASTEL_SCEAU_SOCK')
    c = m.demarrer()
    assert scelles.garde is None and enroler(c, code_affiche()).status_code == 200
    assert entrer(c).status_code == 200 and not (m.conf / 'sceaux').exists()
    assert cli.main(['reset-admin']) == 0 and re.search(r'[0-9A-F]{4}(-[0-9A-F]{4}){3}', capsys.readouterr().out)
    m.fermer()

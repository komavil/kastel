"""Administration commune des applis locales (docs/socle-administration-applis.md, kastel 0.2.0) : Active Directory
(LDAPS), alertes par e-mail, Système (machine, réseau, certificat, alimentation), Mises à jour, Journaux, Mon compte,
ordre des menus. Aucune commande système réelle (config.SIMULATION) ni annuaire réel (Acces.ad_authentifier simulé)."""
import os
import re
import tarfile
import io
import zipfile

import pytest

from ksocle.admin.acces import Acces, Identite
from ksocle.admin.alertes import Alertes
from ksocle.admin.messages import Refus

from compte import compte, PW, audit, code, entrer, jeton, ligne, navigateur, par_jeton
from kastel import administration, config, db, systeme

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


def contenu(b: bytes) -> dict:
    """Fichiers d'un paquet de support (zip ou tar.gz)."""
    if b[:2] == b'PK':
        z = zipfile.ZipFile(io.BytesIO(b))
        return {n: z.read(n) for n in z.namelist()}
    t = tarfile.open(fileobj=io.BytesIO(b))
    return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


@pytest.fixture()
def env(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'VAR', str(tmp_path))
    compte('kastel-admin', PW, 'admin')
    c = navigateur()
    assert entrer(c).status_code == 200
    return c


AD = {'actif': True, 'serveurs': ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan'], 'base_dn': 'DC=exemple,DC=lan',
      'compte_liaison': 'svc-kastel@exemple.lan', 'mot_de_passe': 'liaison-essai', 'groupes_admin': ['dl-kastel-fc'],
      'groupes_operateur': ['dl-kastel-rw'], 'groupes_lecture': ['dl-kastel-ro'], 'reauth_password': PW}


# ------------------------------------------------------------------------------------------------ Active Directory
def test_ad_reglage_valide_et_secret_jamais_relu(env):
    ad = '/api/v1/access/ad'
    assert env.put(ad, json={k: v for k, v in AD.items() if k != 'reauth_password'}).status_code == 401
    assert env.put(ad, json={**AD, 'serveurs': ['http://dc01']}).status_code == 422
    assert env.put(ad, json={**AD, 'ca_pem': 'pas un certificat'}).status_code == 422
    assert env.put(ad, json={**AD, 'mot_de_passe': ''}).json()['key'] == 'acces.ad_mdp'
    r = env.put(ad, json=AD)
    assert r.status_code == 200, r.text
    a = env.get('/api/v1/access')
    assert 'liaison-essai' not in a.text and 'dc02.exemple.lan' in a.text
    assert env.get('/api/v1/auth/methods').json()['ad'] is True


def test_ad_connexion_groupes_roles_et_reauth(env, monkeypatch):
    env.put('/api/v1/access/ad', json=AD)

    def faux(self, c, utilisateur, mdp):
        if mdp != 'mdp-ad-juste':
            raise Refus(401, 'auth.refus')
        return utilisateur.lower(), {'jdupont': ['Domain Users', 'dl-kastel-fc'], 'lecteur': ['dl-kastel-ro'],
                                     'invite': ['Domain Users']}[utilisateur.lower()]
    monkeypatch.setattr(Acces, 'ad_authentifier', faux)
    c = navigateur()
    assert entrer(c, 'faux', 'jdupont').status_code == 401
    assert entrer(c, 'mdp-ad-juste', 'invite').status_code == 403
    r = entrer(c, 'mdp-ad-juste', 'JDupont')
    assert r.status_code == 200, r.text
    me = c.get('/api/v1/me').json()
    assert (me['name'], me['role'], me['source'], me['totp']) == ('jdupont', 'admin', 'ad', False)
    lec = navigateur()
    assert entrer(lec, 'mdp-ad-juste', 'lecteur').status_code == 200
    assert lec.get('/api/v1/me').json()['role'] == 'reader'
    assert lec.get('/api/v1/access').status_code == 403  # lecture seule : pas d'administration
    # opération destructive : mot de passe AD à la place du code
    assert c.post('/api/v1/points/inconnu/delete', json={'totp': 'faux'}).status_code == 401
    assert c.post('/api/v1/points/inconnu/delete', json={'totp': 'mdp-ad-juste'}).status_code != 401
    # le compte local reste prioritaire (secours) même AD actif
    assert entrer(navigateur()).status_code == 200
    # AD désactivé : la session AD tombe
    assert env.put('/api/v1/access/ad', json={'actif': False, 'reauth_password': PW}).status_code == 200
    assert c.get('/api/v1/me').status_code in (401, 403)
    assert [x for x in audit('auth.login') if x['methode'] == 'ad'] and audit('access.ad')


def test_ad_test_sans_reglage(env):
    assert env.post('/api/v1/access/ad/test', json={'reauth_password': PW}).status_code == 422


# ------------------------------------------------------------------------------------------------ alertes e-mail
@pytest.fixture()
def courriels(monkeypatch):
    envoyes = []
    monkeypatch.setattr(Alertes, 'envoyer', lambda self, sujet, texte, c=None: envoyes.append((sujet, texte)))
    return envoyes


def test_alertes_email_reglage_essai_et_envoi(env, courriels):
    assert env.put('/api/v1/alerts', json={'actif': True, 'serveur': 'smtp.exemple.lan'}).status_code == 422
    assert env.put('/api/v1/alerts', json={'destinataires': ['pas-une-adresse']}).status_code == 422
    r = env.put('/api/v1/alerts', json={'actif': True, 'fournisseur': 'relais', 'serveur': 'smtp.exemple.lan', 'port': 25,
                                        'securite': 'aucune', 'expediteur': 'kastel@exemple.lan', 'mot_de_passe': 'smtp-secret',
                                        'destinataires': ['exploitation@exemple.lan'], 'reauth_password': PW})
    assert r.status_code == 200, r.text
    assert 'smtp-secret' not in env.get('/api/v1/alerts').text
    al = administration.service().alertes
    db.alert('info', 'sauvegarde', 'vm-a', 'information sans envoi')
    al.tour()
    assert courriels == []                                    # sous le niveau minimal (avertissement)
    db.alert('error', 'sauvegarde', 'vm-a', 'échec de la sauvegarde')
    al.tour()
    assert len(courriels) == 1 and 'vm-a' in courriels[0][0] + courriels[0][1]
    db.alert('error', 'sauvegarde', 'vm-a', 'échec de la sauvegarde')   # alerte déjà ouverte : pas de second e-mail
    al.tour()
    assert len(courriels) == 1
    assert env.put('/api/v1/alerts/level', json={'min_level': 'info'}).status_code == 200
    al.tour()
    assert len(courriels) == 2 and 'information sans envoi' in ''.join(courriels[1][:2])


def test_alerte_acquittee_des_deux_cotes(env, courriels):
    db.alert('error', 'sauvegarde', 'vm-a', 'échec de la sauvegarde')
    db.alert('error', 'depot', 'nas', 'dépôt plein')
    al = administration.service().alertes
    al.tour()
    a, b = [x['id'] for x in db.q('SELECT id FROM alert ORDER BY id')]
    assert env.post(f'/api/v1/alerts/{a}/ack').status_code == 200                         # page Alertes de kastel
    al.tour()
    assert [p['cle'] for p in al.problemes()] == [f'alerte-{b}']
    al.acquitter(f'alerte-{b}', Identite('kastel-admin', 'admin', 'local'))                                     # bandeau commun
    al.tour()
    assert not db.q('SELECT 1 FROM alert WHERE acked=0')


def test_liste_des_alertes_lue_par_un_jeton(env):
    db.alert('error', 'depot', 'nas', 'dépôt plein')
    r = par_jeton(jeton('supervision')).get('/api/v1/alerts').json()
    assert isinstance(r, list) and r[0]['message'] == 'dépôt plein' and r == env.get('/api/v1/alerts/list').json()['alerts']


# ------------------------------------------------------------------------------------------------ système
def test_systeme_machine_reseau_certificat(env, tmp_path, monkeypatch):
    demandes = []
    monkeypatch.setattr(systeme.socle_kastel, 'identite_ecrire', lambda modif, auteur: demandes.append(modif) or True)
    s = env.get('/api/v1/system').json()
    assert {'hostname', 'os', 'version', 'network', 'certificate', 'ntp'} <= set(s)
    assert env.put('/api/v1/system/host', json={'totp': PW, 'hostname': 'Pas_Valide'}).status_code == 400
    assert env.put('/api/v1/system/host', json={'totp': PW, 'ntp': ['ntp ; rm']}).status_code == 400
    r = env.put('/api/v1/system/host', json={'totp': PW, 'hostname': 'kastel-02', 'timezone': 'Europe/Paris',
                                             'ntp': ['192.0.2.123', 'pool.ntp.org']})
    assert r.status_code == 200, r.text
    assert demandes[-1]['ntp'] == ['192.0.2.123', 'pool.ntp.org'] and demandes[-1]['hostname'] == 'kastel-02'
    assert env.put('/api/v1/system/network', json={'totp': PW, 'mode': 'static', 'address': '192.0.2.20'}).status_code == 400
    assert env.put('/api/v1/system/network', json={'totp': PW, 'mode': 'static', 'address': '192.0.2.20/24',
                                                   'gateway': '192.0.2.254', 'dns': ['192.0.2.1']}).status_code == 200
    assert (demandes[-1]['adresse'], demandes[-1]['passerelle'], demandes[-1]['dns']) == ('192.0.2.20/24', '192.0.2.254', ['192.0.2.1'])
    # certificat : régénération puis import d'une paire valide ; clé qui ne correspond pas refusée
    monkeypatch.setattr(config, 'TLS_CERT', str(tmp_path / 'tls.crt'))
    monkeypatch.setattr(config, 'TLS_KEY', str(tmp_path / 'tls.key'))
    c = env.post('/api/v1/system/tls/selfsigned', json={'totp': PW}).json()['certificate']
    assert c['self_signed'] is True and re.fullmatch(r'([0-9A-F]{2}:){31}[0-9A-F]{2}', c['sha256'])
    crt, key = open(config.TLS_CERT).read(), open(config.TLS_KEY).read()
    assert env.put('/api/v1/system/tls', json={'totp': PW, 'certificate': crt, 'key': key}).status_code == 200
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    autre = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    assert env.put('/api/v1/system/tls', json={'totp': PW, 'certificate': crt, 'key': autre}).status_code == 400
    assert env.get('/api/v1/system/tls').json()['sha256'] == c['sha256']


def test_alimentation_reauth_et_sessions(env):
    assert env.post('/api/v1/system/power', json={'action': 'reboot', 'totp': 'faux'}).status_code == 401
    assert env.post('/api/v1/system/power', json={'action': 'formater', 'totp': PW}).status_code == 400
    assert env.post('/api/v1/system/power', json={'action': 'reboot', 'totp': PW}).json() == {'ok': True, 'action': 'reboot'}


# ------------------------------------------------------------------------------------------------ journaux, MAJ
def test_journaux_syslog_et_paquet_support(env):
    r = env.put('/api/v1/logs/syslog', json={'enabled': True, 'host': '192.0.2.5', 'port': 514, 'protocol': 'udp',
                                             'reauth_password': PW})
    assert r.status_code == 200, r.text
    assert administration.syslog_en() == {'host': '192.0.2.5', 'port': 514, 'protocol': 'udp'}
    assert par_jeton(jeton('supervision', 'admin')).get('/api/v1/logs/syslog').json() == \
        {'host': '192.0.2.5', 'port': 514, 'protocol': 'udp'}
    env.put('/api/v1/alerts', json={'mot_de_passe': 'smtp-secret-paquet', 'reauth_password': PW})
    r = env.get('/api/v1/logs/bundle')
    assert r.status_code == 200, r.text
    noms = contenu(r.content)
    assert {'version.txt', 'reglages.json', 'audit-verification.json'} <= {n.rsplit('/', 1)[-1] for n in noms}
    tout = b''.join(noms.values())
    for x in (b'smtp-secret-paquet', PW.encode(), b'scrypt', ligne('kastel-admin')['hash'].encode()):
        assert x not in tout, [(n, v[max(0, v.find(x) - 120):v.find(x) + 40]) for n, v in noms.items() if x in v]


def test_mises_a_jour(env):
    u = env.get('/api/v1/updates').json()
    assert u['version'] and u['releases'].endswith('/releases')


# ------------------------------------------------------------------------------------------------ mon compte
def test_mon_compte_mot_de_passe_et_totp(env):
    n = 'nouveau-mdp-1234'
    url = '/api/v1/me/password'
    assert env.post(url, json={'current': 'faux', 'password': n, 'confirmation': n}).status_code in (400, 401)
    assert env.post(url, json={'current': PW, 'password': 'court', 'confirmation': 'court'}).status_code == 422
    assert env.post(url, json={'current': PW, 'password': n, 'confirmation': n}).status_code == 200
    s = env.post('/api/v1/me/totp/start', json={'password': n}).json()
    assert s['qr_svg'].startswith('<svg')
    assert env.post('/api/v1/me/totp/enable', json={'code': '000000'}).status_code in (400, 401, 422)
    assert env.post('/api/v1/me/totp/enable', json={'code': code(s['totp_secret'])}).status_code == 200
    assert env.get('/api/v1/me').json()['totp'] is True
    c = navigateur()
    assert entrer(c, n).json()['etape'] == 'totp' and c.get('/api/v1/me').status_code == 401
    assert env.post('/api/v1/me/totp/disable', json={'code': code(s['totp_secret'], 30)}).status_code == 200
    assert entrer(c, n).status_code == 200 and c.get('/api/v1/me').status_code == 200


# ------------------------------------------------------------------------------------------------ menus
def test_ordre_des_menus_administration():
    js = open(os.path.join(RACINE, 'server', 'kastel', 'static', 'app.js'), encoding='utf-8').read()
    bloc = js[js.index('K.SECTIONS = ['):js.index('];\nK.section')]
    adm = re.findall(r"key: '([a-z]+)'[^\n]*group: 'Administration'[^\n]*avant: '([a-z]+)'", bloc)
    # pages de kastel, chacune posée avant une entrée de ksocle ; le reste de l'administration vient de ksocle
    assert adm == [('plugin', 'setup'), ('settings', 'setup'), ('system', 'security'), ('updates', 'security'),
                   ('config', 'alerts'), ('appbackup', 'alerts')]
    assert not re.search(r"key: '(access|setup|security|alerts|logs|audit|about)'", bloc)
    icones = dict(re.findall(r"key: '([a-z]+)'[^\n]*icon: '([a-z-]+)'[^\n]*group: 'Administration'", bloc))
    assert icones == {'plugin': 'puzzle', 'settings': 'settings', 'system': 'server-cog', 'updates': 'circle-arrow-up',
                      'config': 'archive', 'appbackup': 'hard-drive-download'}
    svg = open(os.path.join(RACINE, 'server', 'kastel', 'static', 'icons.svg'), encoding='utf-8').read()
    for i in set(icones.values()) | {'mail', 'send'}:
        assert f'id="i-{i}"' in svg, i

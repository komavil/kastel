# SPDX-License-Identifier: AGPL-3.0-or-later
"""Identifiants invités par VM (correction du constat O5 de la revue de la partie 2) : un identifiant par VM ou par
groupe explicite, jamais hérité, jamais envoyé à une VM qui n'en a pas besoin, mot de passe chiffré et jamais renvoyé
par l'API ; repli sur le compte partagé du SLA seulement pour une VM sans identifiant et si le SLA le partage.
Aucun vCenter : connexion factice des tests de cohérence."""
import json

import pytest

from compte import AUDIT, navigateur, simuler
from kastel import coherence, comptes_invites as ci, db
from tests.test_coherence import Conn, Ctx, vm as fausse_vm

MDP = 'Mdp-invite-tres-secret-42'


@pytest.fixture()
def base(fresh_db):
    for uuid, nom, os_ in (('u-win1', 'sql-01', 'windows2022srvNext_64Guest'), ('u-win2', 'app-01', 'windows2019srv_64Guest'),
                           ('u-lin1', 'web-01', 'rhel9_64Guest'), ('pve-c1-101', 'pve-101', 'win11'),
                           ('u-inconnu', 'vide-01', None)):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, guest_os, seen) VALUES(?,?,?,?,?,?)',
             (uuid, 'v1', 'vm-' + nom, nom, os_, 1))
    ci.init()
    yield db


def _sla(shared=None, **gp):
    s = {'id': 'l-essai', 'name': 'Essai', 'quiesce': 1,
         'guest_processing': json.dumps(coherence.validate({**gp, 'guest_shared': shared}))}
    for kind in ('windows', 'linux'):
        if gp.get(f'guest_user_{kind}'):
            db.write_secret(coherence.secret_key(s['id'], kind), 'mdp-du-sla')
    return s


def test_creation_validation_et_secret(base):
    with pytest.raises(ci.CompteError, match='mot de passe requis'):
        ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc', 'usages': ['sql']}, 'essai')
    for bad in ({'os_kind': 'mac'}, {'username': 'a b'}, {'usages': []}, {'usages': ['tout']}, {'name': ''},
                {'description': 'x\ny'}):
        with pytest.raises(ci.CompteError):
            ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc', 'usages': ['sql'], 'password': MDP,
                      **bad}, 'essai')
    cid = ci.creer({'name': 'sql-01 local', 'os_kind': 'windows', 'username': r'SQL-01\kastel', 'usages': ['sql', 'vss'],
                    'password': MDP, 'vm_uuids': ['u-win1']}, 'essai')
    r = db.one('SELECT v FROM secret WHERE k=?', (ci.secret_key(cid),))
    assert MDP.encode() not in bytes(r['v'])                         # chiffré (AES-256-GCM, clé locale)
    assert db.read_secret(ci.secret_key(cid)) == MDP
    pub = ci.lister()
    assert MDP not in json.dumps(pub) and pub[0]['password_set'] and pub[0]['vms'][0]['name'] == 'sql-01'
    assert MDP not in json.dumps(db.q(f'SELECT * FROM {AUDIT}'))       # jamais dans le journal d'audit
    with pytest.raises(ci.CompteError, match='existe'):
        ci.creer({'name': 'sql-01 local', 'os_kind': 'linux', 'username': 'root', 'usages': ['reip'], 'password': 'x'},
                 'essai')


def test_liaison_explicite_et_controles(base):
    cid = ci.creer({'name': 'win', 'os_kind': 'windows', 'username': 'svc', 'usages': ['scripts'], 'password': MDP},
                   'essai')
    with pytest.raises(ci.CompteError, match='inconnue'):
        ci.lier(cid, ['u-absente'], 'essai')
    with pytest.raises(ci.CompteError, match='système linux'):
        ci.lier(cid, ['u-lin1'], 'essai')
    with pytest.raises(ci.CompteError, match='Proxmox'):
        ci.lier(cid, ['pve-c1-101'], 'essai')
    ci.lier(cid, ['u-win1', 'u-win2', 'u-inconnu'], 'essai')       # groupe explicite (système inconnu accepté)
    assert ci.public(ci.lire(cid))['shared'] is True
    autre = ci.creer({'name': 'win2', 'os_kind': 'windows', 'username': 'svc2', 'usages': ['scripts'],
                      'password': 'autre'}, 'essai')
    ci.lier(autre, ['u-win2'], 'essai')                              # un seul identifiant Windows par VM
    assert ci.lies(cid) == ['u-inconnu', 'u-win1'] and ci.lies(autre) == ['u-win2']
    ci.remplacer_vms(cid, ['u-win1'], 'essai')
    assert ci.lies(cid) == ['u-win1']
    with pytest.raises(ci.CompteError, match='délier'):
        ci.modifier(cid, {'os_kind': 'linux'}, 'essai')
    ci.delier('u-win1', 'windows', 'essai')
    assert ci.lies(cid) == []
    ci.supprimer(autre, 'essai')
    assert db.read_secret(ci.secret_key(autre)) is None and ci.lies(autre) == []


def test_resolution_par_vm_sans_repli_ni_partage(base):
    """O5 : l'identifiant d'une VM n'est jamais envoyé à une autre VM ; une VM liée n'utilise jamais le compte du
    SLA ; le compte du SLA n'est envoyé qu'aux VM sans identifiant, et seulement s'il est partagé."""
    s = _sla(shared=True, guest_user_windows='Administrateur', guest_user_linux='root')
    cid = ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc-sql', 'usages': ['sql'], 'password': MDP,
                    'vm_uuids': ['u-win1']}, 'essai')
    r = ci.resoudre('u-win1', True, 'sql', s)
    assert (r['user'], r['password'], r['source']) == ('svc-sql', MDP, 'vm')
    assert ci.resoudre('u-win1', True, 'scripts', s) is None           # usage non permis : aucun repli
    assert 'sans l\'usage scripts' in ci.absence('u-win1', True, 'scripts')
    r = ci.resoudre('u-win2', True, 'sql', s)                          # VM sans identifiant : compte du SLA
    assert r['source'] == 'sla' and r['password'] == 'mdp-du-sla'      # (case « partager » cochée)
    assert ci.resoudre('u-win2', True, 'sql', _sla(shared=False, guest_user_windows='Administrateur')) is None
    assert ci.resoudre('u-win2', True, 'sql', _sla(guest_user_windows='Administrateur')) is None   # non coché
    # VM liée pour Windows qui se déclare Linux (guestFamily remonté par l'invité) : ni identifiant ni compte du SLA
    assert ci.resoudre('u-win1', False, 'scripts', s) is None
    assert ci.resoudre('u-lin1', False, 'scripts', s)['source'] == 'sla'
    with pytest.raises(ci.CompteError):
        ci.resoudre('u-win1', True, 'inconnu', s)
    assert ci.de_la_vm('u-win1')['windows']['name'] == 'sql' and ci.de_la_vm('u-win1')['linux'] is None


class ConnCompte(Conn):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.auths = []

    def guest_auth(self, user, pw):
        self.auths.append(user)
        return (user, pw)


def test_session_n_envoie_le_compte_que_si_besoin(base):
    from kastel import backup
    cid = ci.creer({'name': 'web', 'os_kind': 'linux', 'username': 'kastel', 'usages': ['scripts'], 'password': MDP,
                    'vm_uuids': ['u-lin1']}, 'essai')
    # Linux sans script : aucune opération invitée, aucun compte envoyé
    c = ConnCompte()
    s = _sla()
    backup._snapshot_coherent(Ctx(), c, fausse_vm(windows=False), s, coherence.options(s), 'kastel-p1', 'u-lin1')
    assert c.auths == []
    # avec scripts : l'identifiant de la VM, pas le compte du SLA
    c = ConnCompte()
    s = _sla(guest_user_linux='root', pre_script_linux='sync', post_script_linux='true')
    det, = [backup._snapshot_coherent(Ctx(), c, fausse_vm(windows=False), s, coherence.options(s), 'kastel-p1',
                                      'u-lin1')[0]]
    assert set(c.auths) == {'kastel'} and det['level'] == 'applicative'
    # identifiant sans l'usage scripts : scripts en échec, jamais de repli sur root
    ci.modifier(cid, {'usages': ['reip']}, 'essai')
    c = ConnCompte()
    with pytest.raises(RuntimeError, match='sans l\'usage scripts'):
        backup._snapshot_coherent(Ctx(), c, fausse_vm(windows=False), s, coherence.options(s), 'kastel-p1', 'u-lin1')
    assert 'root' not in c.auths


def test_tester_refuse_une_vm_non_liee(base):
    cid = ci.creer({'name': 'win', 'os_kind': 'windows', 'username': 'svc', 'usages': ['vss'], 'password': MDP,
                    'vm_uuids': ['u-win1']}, 'essai')
    with pytest.raises(ci.CompteError, match='non liée'):
        ci.tester(cid, 'u-win2', 'essai')


@pytest.fixture()
def api(base, monkeypatch):

    role = {'r': 'admin'}
    simuler(monkeypatch, role)
    c = navigateur()
    c.role = role
    return c


def test_api_jamais_de_mot_de_passe_et_droits(api):
    r = api.post('/api/v1/guest-credentials', json={'name': 'sql', 'os_kind': 'windows', 'username': 'svc',
                                                     'usages': ['sql'], 'password': MDP, 'vm_uuids': ['u-win1']})
    assert r.status_code == 200
    cid = r.json()['id']
    for u in ('/api/v1/guest-credentials', '/api/v1/vms/u-win1/guest-credentials'):
        t = api.get(u).text
        assert MDP not in t and '"password_set":true' in t.replace(' ', '')
    assert api.put(f'/api/v1/guest-credentials/{cid}', json={'username': 'svc2'}).status_code == 400      # mot de passe à ressaisir
    assert api.put(f'/api/v1/guest-credentials/{cid}', json={'username': 'svc2', 'password': 'mdp-exemple-2'}).status_code == 200
    assert db.read_secret(ci.secret_key(cid)) == 'mdp-exemple-2'
    r = api.put('/api/v1/vms/u-win2/guest-credentials', json={'os_kind': 'windows', 'credential_id': cid})
    assert r.status_code == 200 and r.json()['windows']['vm_count'] == 2
    assert api.put('/api/v1/vms/u-win2/guest-credentials', json={'os_kind': 'linux', 'credential_id': cid}
                   ).status_code == 400
    api.role['r'] = 'operator'
    assert api.get('/api/v1/guest-credentials').status_code == 200
    assert api.post('/api/v1/guest-credentials', json={'name': 'x', 'os_kind': 'linux', 'username': 'root',
                                                        'usages': ['reip'], 'password': 'x'}).status_code == 403
    assert api.delete(f'/api/v1/guest-credentials/{cid}').status_code == 403
    api.role['r'] = 'reader'
    assert api.get('/api/v1/guest-credentials').status_code == 403   # comptes et VM liées : opérateur
    assert api.get('/api/v1/vms/u-win1/guest-credentials').status_code == 403


def test_fichier_de_configuration(base):
    from kastel import configfile as cf
    cid = ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc', 'usages': ['sql', 'vss'], 'password': MDP,
                    'vm_uuids': ['u-win1', 'u-win2']}, 'essai')
    d = cf.export_dict('phrase-de-passe-essai')
    assert d['guest_credentials'] == [{'name': 'sql', 'os': 'windows', 'username': 'svc', 'usages': ['sql', 'vss'],
                                       'vms': ['app-01', 'sql-01'], 'vm_refs': ['u-win2', 'u-win1']}]
    assert MDP not in json.dumps({k: v for k, v in d.items() if k != 'secrets'})
    ci.supprimer(cid, 'essai')
    cfg = cf.load(cf.dump_yaml(d))
    cf.apply(cfg, 'phrase-de-passe-essai', 'essai')
    g = ci.lister()[0]
    assert g['name'] == 'sql' and {v['name'] for v in g['vms']} == {'sql-01', 'app-01'}
    assert db.read_secret(ci.secret_key(g['id'])) == MDP
    # VM recréée sous le même nom (autre instanceUuid) : l'identifiant ne la suit pas
    db.x("UPDATE vm SET uuid='u-win1-recree' WHERE uuid='u-win1'")
    ci.supprimer(g['id'], 'essai')
    with pytest.raises(cf.ConfigError, match='recréée ou homonyme'):
        cf.apply(cf.load(cf.dump_yaml(d)), 'phrase-de-passe-essai', 'essai')
    d['guest_credentials'][0]['vms'] = ['absente-01']
    d['guest_credentials'][0]['vm_refs'] = []
    with pytest.raises(cf.ConfigError, match='inconnue'):
        cf.apply(cf.load(cf.dump_yaml(d)), 'phrase-de-passe-essai', 'essai')
    with pytest.raises(Exception, match='deux identifiants'):
        cf.load(cf.dump_yaml({**d, 'guest_credentials': [
            {'name': 'a', 'os': 'linux', 'username': 'r', 'usages': ['reip'], 'vms': ['web-01']},
            {'name': 'b', 'os': 'linux', 'username': 'r', 'usages': ['reip'], 'vms': ['web-01']}]}))


def test_plugin_vcenter_clic_droit_sur_la_vm(base):
    """Plugin du vSphere Client : identifiant de la VM lu (opérateur, sans mot de passe), lié ou délié
    (administrateur kastel et Kastel.Admin sur la VM)."""
    from kastel import plugin
    from tests.test_plugin_reprise import G, Ent, FakeCtx
    db.x("UPDATE vm SET vcenter_id='v1'")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, created) VALUES('v1', '192.0.2.10', "
         "'svc', 'AA', ?, 1)", (G,))
    cid = ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc', 'usages': ['sql'], 'password': MDP},
                   'essai')
    objets = {'vm-sql-01': Ent('sql-01')}
    u = f'urn:vmomi:VirtualMachine:vm-sql-01:{G}'
    d = plugin.api_guest_credential(u, FakeCtx('operator', objets=objets))
    assert d['windows'] is None and 'choices' not in d
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_guest_credential_bind(plugin.GuestCredIn(urn=u, os_kind='windows', credential_id=cid),
                                         FakeCtx('operator', objets=objets))
    assert e.value.status == 403
    with pytest.raises(plugin.PluginError):
        plugin.api_guest_credential_bind(plugin.GuestCredIn(urn=u, os_kind='windows', credential_id=cid),
                                         FakeCtx('admin', refus=('Kastel.Admin',), objets=objets))
    d = plugin.api_guest_credential_bind(plugin.GuestCredIn(urn=u, os_kind='windows', credential_id=cid),
                                         FakeCtx('admin', objets=objets))
    assert d['windows']['name'] == 'sql' and MDP not in json.dumps(d)
    d = plugin.api_guest_credential(u, FakeCtx('admin', objets=objets))
    assert d['choices'][0]['name'] == 'sql' and MDP not in json.dumps(d)
    assert plugin.api_sql(u, FakeCtx('reader', objets=objets))['enabled'] is False


def test_plugin_identifiant_d_un_autre_vcenter_refuse(base):
    """Un administrateur du vCenter A ne voit ni ne lie (puis Teste sur sa VM) un identifiant qui sert une VM du
    vCenter B : son mot de passe partirait vers une VM qu'il contrôle."""
    from kastel import plugin
    from tests.test_plugin_reprise import G, Ent, FakeCtx
    for v, host, g in (('v1', '192.0.2.10', G), ('v2', '192.0.2.11', 'b72153a8-d653-4bbd-8caf-8c42d75610fd')):
        db.x("INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, created) VALUES(?,?,'svc','AA',?,1)",
             (v, host, g))
    db.x("UPDATE vm SET vcenter_id='v1'")
    db.x("UPDATE vm SET vcenter_id='v2' WHERE uuid='u-win2'")
    cid = ci.creer({'name': 'b', 'os_kind': 'windows', 'username': 'svc', 'usages': ['sql'], 'password': MDP,
                    'vm_uuids': ['u-win2']}, 'essai')
    objets = {'vm-sql-01': Ent('sql-01')}
    u = f'urn:vmomi:VirtualMachine:vm-sql-01:{G}'
    assert plugin.api_guest_credential(u, FakeCtx('admin', objets=objets))['choices'] == []
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_guest_credential_bind(plugin.GuestCredIn(urn=u, os_kind='windows', credential_id=cid),
                                         FakeCtx('admin', objets=objets))
    assert e.value.status == 403 and ci.lies(cid) == ['u-win2']

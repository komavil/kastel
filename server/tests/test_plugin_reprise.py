# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plugin du vSphere Client, partie « Reprise » : choix direct du niveau Platinum / Gold / Silver / Bronze (manifeste,
valeurs, affectation, droits), onglet kastel de la VM (frise), vue globale par dossier, situation des tâches, bouton
« Ouvrir kastel », mise à jour de l'appliance (droits, confirmation, source officielle seule), schéma de
l'infrastructure. Sans vCenter : contexte de l'utilisateur simulé (rôle kastel, privilèges sur les objets)."""
import json
import socket
import time

import pytest

from compte import AUDIT
from kastel import plugin, reprise as rp, sla

H = 3600
G = 'a72153a8-d653-4bbd-8caf-8c42d75610fd'


class Ent:
    def __init__(self, name, child_type=None):
        self.name = name
        self.childType = child_type


class FakeCtx(plugin.Ctx):
    """Contexte du plugin sans vCenter : objets et privilèges déclarés par le test."""

    def __init__(self, role='operator', refus=(), objets=None):
        super().__init__(si=type('SI', (), {'content': type('C', (), {'rootFolder': Ent('racine')})()})(),
                         username='VSPHERE.LOCAL\\alice', vc={'id': 'v1', 'instance_uuid': G, 'host': '192.0.2.10',
                                                               'scope': '[]'}, role=role, ip='192.0.2.99')
        self.refus = set(refus)
        self.objets = objets or {}
        self.demandes = []

    def entity(self, urn):
        typ, moid, _ = plugin.parse_urn(urn)
        if moid not in self.objets:
            raise plugin.PluginError(404, 'objet introuvable')
        return typ, moid, self.objets[moid]

    def require(self, entity, privs):
        self.demandes.append((entity.name, tuple(privs)))
        manque = [p for p in privs if p in self.refus]
        if manque:
            raise plugin.PluginError(403, f'privilèges vCenter manquants sur {entity.name} : {", ".join(manque)}')


def urn(t, m):
    return f'urn:vmomi:{t}:{m}:{G}'


@pytest.fixture()
def base(fresh_db, monkeypatch):
    db = fresh_db
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot', 'nfs', '192.0.2.40', "
         "'/srv/depot', 1)")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r2', 'coffre', 'nfs', "
         "'198.51.100.40', '/srv/coffre', 2)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, created) VALUES('v1', '192.0.2.10', "
         "'svc', 'AA', ?, 1)", (G,))
    for moid, path in (('group-v1', 'DC1/Prod'), ('group-v2', 'DC1/Prod/SQL'), ('group-v3', 'DC1/Recette')):
        db.x('INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES(?,?,?,?,?)',
             ('v1', moid, path, 'folder', 1))
    for i, (nom, dossier) in enumerate((('sql-01', 'group-v2'), ('app-01', 'group-v1'), ('rec-01', 'group-v3'))):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, folder, seen) VALUES(?,?,?,?,?,?)',
             (f'u{i}', 'v1', f'vm-{i}', nom, dossier, 1))
    monkeypatch.setattr(sla, 'sync', lambda vc, log=None: {'vms': 3, 'protected': 1, 'tags_changed': 0})
    rp.modifier_niveau('gold', {'repository_id': 'r1', 'offsite_repository_id': 'r2'}, 'test')
    yield db


OBJETS = {'vm-0': Ent('sql-01'), 'vm-1': Ent('app-01'), 'vm-2': Ent('rec-01'),
          'datacenter-1': Ent('DC1'), 'group-v1': Ent('Prod', ['VirtualMachine']),
          'group-h1': Ent('hôtes', ['ComputeResource']), 'domain-c1': Ent('cluster-a')}


# ============================================================================================== manifeste
def test_menu_niveaux_dans_le_manifeste():
    m = plugin.manifest()
    acts = m['objects']['VirtualMachine']['menu']['actions']
    niveaux = [a for a in acts if a.get('id', '').startswith('kastel.vm.level.')]
    assert [a['id'].rsplit('.', 1)[1] for a in niveaux] == ['platinum', 'gold', 'silver', 'bronze']
    assert acts[:4] == niveaux and acts[4] == {'type': 'separator'}       # choix direct en tête du menu kastel
    for a in niveaux:
        n = a['id'].rsplit('.', 1)[1]
        assert a['trigger']['uri'] == f'ui/index.html#/action/niveau/{n}' and a['trigger']['type'] == 'modal'
        defs = m['definitions']['i18n']['definitions'][a['labelKey']]
        assert n.capitalize() in defs['fr-FR'] and n.capitalize() in defs['en-US']
    assert set(plugin.NIVEAUX_MENU) == set(rp.NIVEAUX)                    # mêmes niveaux que le module Reprise
    # aucun niveau sur les conteneurs dans le menu (dossiers et centre de données : vue globale)
    for t in ('Datacenter', 'ClusterComputeResource'):
        assert not any('level' in a.get('id', '') for a in m['objects'][t]['menu']['actions'])


def test_valeurs_des_niveaux(base):
    lv = plugin.api_levels(FakeCtx('reader'))
    assert [x['id'] for x in lv] == ['platinum', 'gold', 'silver', 'bronze']
    d = {x['id']: x for x in lv}
    assert d['platinum']['pca'] is True and d['platinum']['rpo_hours'] == 1
    assert d['gold']['repository'] == 'depot' and d['gold']['offsite_repository'] == 'coffre'
    assert (d['silver']['frequency_hours'], d['silver']['rpo_hours'], d['silver']['rto_hours']) == (6, 6, 4)
    assert (d['bronze']['frequency_hours'], d['bronze']['retention_days']) == (24, 14)


# ============================================================================================== affectation
def test_niveau_sur_une_vm(base):
    c = FakeCtx('operator', objets=OBJETS)
    r = plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='platinum'), c)
    assert r['ok'] and r['level'] == 'platinum'
    assert ('sql-01', (plugin.PRIV_OPERATE,)) in c.demandes          # droit vérifié sur la VM visée
    a = base.one("SELECT a.*, s.recovery FROM sla_assignment a JOIN sla s ON s.id=a.sla_id WHERE a.ref='vm-0'")
    assert a['kind'] == 'vm' and json.loads(a['recovery'])['level'] == 'platinum'
    assert plugin.niveau_de(c, 'VirtualMachine', 'vm-0') == 'platinum'
    au = base.q(f"SELECT * FROM {AUDIT} WHERE action='reprise.affecter' AND actor=?", ('vsphere:VSPHERE.LOCAL\\alice',))
    assert any(json.loads(x['details']).get('origine') == 'plugin' for x in au)
    # Gold sans PCA pour cette VM, puis retrait du niveau
    plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='gold', pca=False), c)
    assert rp.ligne_vm('u0')['pca'] is False
    plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level=None), c)
    assert not base.one("SELECT 1 FROM sla_assignment WHERE ref='vm-0'")


def test_niveau_sur_dossier_et_centre_de_donnees(base):
    c = FakeCtx('operator', objets=OBJETS)
    plugin.api_level(plugin.LevelIn(urn=urn('Folder', 'group-v1'), level='silver'), c)
    plugin.api_level(plugin.LevelIn(urn=urn('Datacenter', 'datacenter-1'), level='bronze'), c)
    kinds = {a['ref']: a['kind'] for a in base.q('SELECT * FROM sla_assignment')}
    assert kinds == {'group-v1': 'folder', 'datacenter-1': 'folder'}
    with pytest.raises(plugin.PluginError) as e:              # PCA : VM par VM
        plugin.api_level(plugin.LevelIn(urn=urn('Folder', 'group-v1'), level='gold', pca=True), c)
    assert e.value.status == 400
    for m, t in (('group-h1', 'Folder'), ('domain-c1', 'ClusterComputeResource')):
        with pytest.raises(plugin.PluginError) as e:
            plugin.api_level(plugin.LevelIn(urn=urn(t, m), level='gold'), c)
        assert e.value.status == 400


def test_niveau_droits(base):
    # rôle kastel lecture : refusé avant tout ; opérateur sans Kastel.Operate sur la VM : refusé, rien d'écrit
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='gold'), FakeCtx('reader', objets=OBJETS))
    assert e.value.status == 403
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='gold'),
                         FakeCtx('operator', refus={plugin.PRIV_OPERATE}, objets=OBJETS))
    assert e.value.status == 403
    assert not base.one('SELECT 1 FROM sla_assignment')
    # objet d'un autre vCenter ou identifiant mal formé
    with pytest.raises(plugin.PluginError):
        plugin.api_level(plugin.LevelIn(urn='urn:vmomi:VirtualMachine:vm-0:pas-un-guid', level='gold'),
                         FakeCtx('operator', objets=OBJETS))


def test_niveau_valeur_refusee():
    with pytest.raises(Exception):
        plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='diamond')


def test_niveau_sans_depot(fresh_db, monkeypatch):
    fresh_db.x("INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, created) VALUES('v1', 'h', 's', "
               "'AA', ?, 1)", (G,))
    monkeypatch.setattr(sla, 'sync', lambda vc, log=None: {})
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=urn('VirtualMachine', 'vm-0'), level='gold'), FakeCtx(objets=OBJETS))
    assert e.value.status == 400 and 'dépôt' in e.value.detail


# ============================================================================================== onglet de la VM
def test_historique_vm(base):
    c = FakeCtx('reader', objets=OBJETS)
    rp.modifier_niveau('silver', {'repository_id': 'r1', 'offsite_repository_id': 'r2'}, 'test')
    sid = rp.assurer_sla('silver', 'test')
    base.x("UPDATE vm SET sla_id=?, sla_source='VM' WHERE uuid='u0'", (sid,))
    now = time.time()
    for k, (repo, ver) in enumerate((('r1', 'vérifié'), ('r1', 'non vérifié'), ('r2', 'non vérifié'))):
        base.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, verified, manifest) '
               "VALUES(?, 'u0', 'sql-01', ?, ?, 'incrémental', 'applicative', ?, '{}')",
               (f'p{k}', repo, int(now - (3 - k) * H), ver))
    r = plugin.api_history(urn('VirtualMachine', 'vm-0'), 14, -60, c)
    assert r['known'] and r['level'] == 'silver' and r['rpo_hours'] == 6 and len(r['frise']['days']) == 14
    assert r['frise']['days'][-1]['state'] == 'ok' and r['frise']['days'][-1]['points'] >= 2
    assert {p['id'] for p in r['points']} == {'p0', 'p1', 'p2'}
    assert [p['offsite'] for p in r['points']] == [False, False, True]
    assert 0 <= r['conformity']['score'] <= 100 and len(r['rule_32110']) == 5
    assert plugin.api_history(urn('VirtualMachine', 'vm-2'), None, None, c)['level'] is None
    with pytest.raises(plugin.PluginError):
        plugin.api_history(urn('Datacenter', 'datacenter-1'), None, None, c)
    with pytest.raises(plugin.PluginError):
        plugin.api_history(urn('VirtualMachine', 'vm-0'), 365, None, c)          # 90 jours au plus


# ============================================================================================== vue globale par dossier
def test_vue_globale(base, monkeypatch):
    sid = rp.assurer_sla('gold', 'test')
    base.x('UPDATE vm SET sla_id=? WHERE uuid IN (\'u0\', \'u1\')', (sid,))
    vus = {'datacenter-1': ['vm-0', 'vm-1', 'vm-2'], 'domain-c1': ['vm-0']}
    monkeypatch.setattr(plugin, '_vms_under', lambda c, ent: vus[next(k for k, v in OBJETS.items() if v is ent)])
    c = FakeCtx('reader', objets=OBJETS)
    r = plugin.api_overview(urn('Datacenter', 'datacenter-1'), None, 7, 0, c)
    assert r['total']['vms'] == 3 and r['total']['levels']['gold'] == 2 and r['total']['levels']['none'] == 1
    assert {f['path'] for f in r['folders']} == {'DC1', 'DC1/Prod', 'DC1/Prod/SQL', 'DC1/Recette'}
    assert r['frise']['vms'] == 3 and len(r['frise']['days']) == 7
    assert 'vms' not in r['frise']['days'][0] or isinstance(r['frise']['days'][0].get('vms', 0), int)
    # dossier choisi : totaux et frise de ses VM seulement (sous-dossiers compris)
    r = plugin.api_overview(urn('Datacenter', 'datacenter-1'), 'DC1/Prod', 7, 0, c)
    assert r['total']['vms'] == 2 and r['frise']['vms'] == 2
    # « DC1/Pro » n'est pas un préfixe de dossier valide
    with pytest.raises(plugin.PluginError):
        plugin.api_overview(urn('Datacenter', 'datacenter-1'), 'DC1/Pro', 7, 0, c)
    # seulement les VM que l'utilisateur voit sous l'objet (cluster : une VM)
    r = plugin.api_overview(urn('ClusterComputeResource', 'domain-c1'), None, 7, 0, c)
    assert r['total']['vms'] == 1
    with pytest.raises(plugin.PluginError):
        plugin.api_overview(urn('VirtualMachine', 'vm-0'), None, 7, 0, c)


# ============================================================================================== page du plugin
def test_situation_des_taches(base):
    now = time.time()
    for i, (st, age) in enumerate((('en cours', 60), ('en attente', 30), ('échec', H), ('échec', 3 * 86400),
                                   ('réussie', 2 * H))):
        base.x('INSERT INTO session(id, kind, target, target_name, actor, state, created, started) '
               'VALUES(?,?,?,?,?,?,?,?)', (f's{i}', 'sauvegarde', f'u{i}', f'vm-{i}', 'planificateur', st,
                                           int(now - age), int(now - age)))
    r = plugin.api_jobs(FakeCtx('reader'))
    assert [s['id'] for s in r['running']] == ['s0'] and [s['id'] for s in r['queued']] == ['s1']
    assert [s['id'] for s in r['failed']] == ['s2']                    # échecs des dernières 24 h seulement
    assert r['counts_24h'] == {'en cours': 1, 'en attente': 1, 'échec': 1, 'réussie': 1}


def test_ouvrir_kastel(base):
    assert plugin.kastel_url() is None
    base.set_setting('plugin', {'manifest_url': 'https://kastel.example.org/plugin/plugin.json'})
    assert plugin.kastel_url() == 'https://kastel.example.org/'
    base.set_setting('plugin', {'manifest_url': 'https://[fd00::1]:8443/plugin/plugin.json'})
    assert plugin.kastel_url() == 'https://[fd00::1]:8443/'
    for mauvais in ('javascript:alert(1)//plugin/plugin.json', 'http://x/plugin/plugin.json',
                    'https://x/autre/plugin.json', 'https://x/plugin/plugin.json?a=b'):
        base.set_setting('plugin', {'manifest_url': mauvais})
        assert plugin.kastel_url() is None


def test_infrastructure_du_plugin(base, monkeypatch):
    from kastel import repos
    monkeypatch.setattr(repos, 'all_repos', lambda: [])
    r = plugin.api_infrastructure('en', FakeCtx('reader'))
    assert r['lang'] == 'en' and '<svg' in r['svg']
    with pytest.raises(plugin.PluginError):
        plugin.api_infrastructure('de', FakeCtx('reader'))


# ============================================================================================== mise à jour
@pytest.fixture()
def socle(base, monkeypatch):
    from kastel import socle_kastel
    appels = []
    base.set_setting('plugin', {'update_allowed': True})
    monkeypatch.setattr(socle_kastel, 'actif', lambda: True)

    def appeler(action, **a):
        if action == 'maj_lancer':
            appels.append(a)
            return {'unit': 'kastel-maj'}
        return {'debut': 1, 'par': 'x', 'etat': 'inactive'}
    monkeypatch.setattr(socle_kastel, 'appeler', appeler)
    return appels


def test_maj_etat(base, socle):
    r = plugin.api_update_state(FakeCtx('reader'))
    assert r['immutable'] and not r['can_update'] and r['hostname'] == socket.gethostname()
    assert plugin.api_update_state(FakeCtx('admin'))['can_update']


def test_maj_droits_et_confirmation(base, socle):
    b = plugin.UpdateIn(confirm=socket.gethostname(), secret='mdp-exemple')
    for role in ('reader', 'operator'):
        with pytest.raises(plugin.PluginError) as e:
            plugin.api_update(b, FakeCtx(role))
        assert e.value.status == 403
    with pytest.raises(plugin.PluginError) as e:          # rôle admin mais Kastel.Admin refusé sur la racine
        plugin.api_update(b, FakeCtx('admin', refus={plugin.PRIV_ADMIN}))
    assert e.value.status == 403
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_update(plugin.UpdateIn(confirm='autre-machine', secret='x'), FakeCtx('admin'))
    assert e.value.status == 400
    assert socle == []
    c = FakeCtx('admin')
    assert plugin.api_update(b, c)['unit']
    a, = socle
    assert a['confirmation'] == {'machine': socket.gethostname(), 'utilisateur': 'vsphere:VSPHERE.LOCAL\\alice', 'secret': 'mdp-exemple'}
    assert 'source' not in a                               # source officielle seulement, jamais une autre
    assert ('racine', (plugin.PRIV_ADMIN,)) in c.demandes


def test_maj_refusee_pendant_des_sessions(base, socle, monkeypatch):
    base.x("INSERT INTO session(id, kind, target, target_name, actor, state, created) "
           "VALUES('s1', 'sauvegarde', 'u0', 'sql-01', 'x', 'en cours', ?)", (int(time.time()),))
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_update(plugin.UpdateIn(confirm=socket.gethostname(), secret='mdp-exemple'), FakeCtx('admin'))
    assert e.value.status == 409 and socle == []


def test_maj_hors_systeme_immuable(base, monkeypatch):
    from kastel import socle_kastel
    monkeypatch.setattr(socle_kastel, 'actif', lambda: False)
    base.set_setting('plugin', {'update_allowed': True})
    r = plugin.api_update_state(FakeCtx('admin'))
    assert not r['immutable'] and not r['can_update'] and r['last'] is None
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_update(plugin.UpdateIn(confirm=socket.gethostname(), secret='mdp-exemple'), FakeCtx('admin'))
    assert e.value.status == 409


def test_maj_desactivee_par_defaut(base, socle):
    """Sans l'accord donné dans kastel (réglage « update_allowed »), un administrateur vSphere ne peut ni vérifier
    ni lancer une mise à jour ; chaque refus est audité."""
    base.set_setting('plugin', {})
    r = plugin.api_update_state(FakeCtx('admin'))
    assert r['update_allowed'] is False and not r['can_update']
    for f, arg in ((plugin.api_update, (plugin.UpdateIn(confirm=socket.gethostname(), secret='mdp-exemple'),)),
                   (plugin.api_update_check, ())):
        with pytest.raises(plugin.PluginError) as e:
            f(*arg, FakeCtx('admin'))
        assert e.value.status == 403 and 'désactivée' in e.value.detail
    assert socle == []
    assert base.q(f"SELECT action FROM {AUDIT} WHERE result='refusé'") == [{'action': 'socle.maj'},
                                                                       {'action': 'socle.maj.verifier'}]


def test_maj_permise_exige_reauthentification(base, monkeypatch):
    from kastel import auth
    vus = []
    monkeypatch.setattr(auth, 'require_reauth', lambda u, totp, jetons=True: vus.append((u.name, totp, jetons)))
    u = type('U', (), {'name': 'admin', 'source': 'local'})()
    assert plugin.plugin_update_allowed(plugin.UpdateAllowedIn(allowed=True, totp='123456'), u) == \
        {'update_allowed': True}
    assert vus == [('admin', '123456', False)]                 # jamais un jeton d'API
    assert plugin.maj_permise()
    plugin.plugin_update_allowed(plugin.UpdateAllowedIn(allowed=False, totp='654321'), u)
    assert not plugin.maj_permise()


def test_baisse_de_niveau_confirmee_par_un_admin(base):
    """Abaisser le niveau raccourcit la rétention (points oubliés à la sauvegarde suivante) : Kastel.Admin et
    confirmation explicite exigés, alerte levée ; monter ou retirer le niveau n'exige rien de plus."""
    u = urn('Folder', 'group-v1')
    plugin.api_level(plugin.LevelIn(urn=u, level='platinum'), FakeCtx('operator', objets=OBJETS))
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=u, level='bronze', confirm_lower=True), FakeCtx('operator', objets=OBJETS))
    assert e.value.status == 403
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=u, level='bronze'), FakeCtx('admin', objets=OBJETS))
    assert e.value.status == 409 and e.value.detail.startswith('baisse de niveau')
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_level(plugin.LevelIn(urn=u, level='bronze', confirm_lower=True),
                         FakeCtx('admin', refus={plugin.PRIV_ADMIN}, objets=OBJETS))
    assert e.value.status == 403
    plugin.api_level(plugin.LevelIn(urn=u, level='bronze', confirm_lower=True), FakeCtx('admin', objets=OBJETS))
    assert base.one("SELECT 1 FROM alert WHERE kind='reprise' AND message LIKE '%Platinum → Bronze%'")
    plugin.api_level(plugin.LevelIn(urn=u, level='gold'), FakeCtx('operator', objets=OBJETS))
    plugin.api_level(plugin.LevelIn(urn=u, level=None), FakeCtx('operator', objets=OBJETS))
    # une seule ligne d'audit par changement, avec l'adresse du contexte et l'origine
    lignes = base.q(f"SELECT ip, details FROM {AUDIT} WHERE action='reprise.affecter'")
    assert len(lignes) == 4 and all(r['ip'] == '192.0.2.99' and '"origine": "plugin"' in r['details'] for r in lignes)


def test_vue_globale_cache_et_calculs_limites(base, monkeypatch):
    plugin._overview_cache.clear()
    n = []
    monkeypatch.setattr(plugin, '_overview', lambda *a: n.append(1) or {'ok': len(n)})
    u = urn('Datacenter', 'datacenter-1')
    assert plugin.api_overview(u, c=FakeCtx('reader', objets=OBJETS)) == {'ok': 1}
    assert plugin.api_overview(u, c=FakeCtx('reader', objets=OBJETS)) == {'ok': 1}     # gardé 60 s
    assert n == [1]
    plugin._overview_cache.clear()
    pris = [plugin._overview_calculs.acquire(blocking=False) for _ in range(2)]
    try:
        with pytest.raises(plugin.PluginError) as e:
            plugin.api_overview(u, c=FakeCtx('reader', objets=OBJETS))
        assert e.value.status == 429
    finally:
        for p in pris:
            if p:
                plugin._overview_calculs.release()


def test_historique_exige_kastel_view_sur_la_vm(base):
    with pytest.raises(plugin.PluginError) as e:
        plugin.api_history(urn('VirtualMachine', 'vm-0'), c=FakeCtx('reader', refus={plugin.PRIV_VIEW}, objets=OBJETS))
    assert e.value.status == 403

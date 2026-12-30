from compte import AUDIT, navigateur, simuler
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal AD continu contre un serveur LDAP de test local (tests/ldap_essai.py) : DirSync (cookie, pages, valeurs
incrémentales, tombstones, cookie refusé), heure exacte, état à une heure précise, points horaires chaînés, règles
sensibles, point propre, plan et exécution de la restauration (attributs, appartenances, réanimation avec le même
SID), rétention. Aucun vrai AD."""
import calendar
import json

import pytest

from tests import ldap_essai as le

BASE = 'DC=exemple,DC=lan'
SID_DOM = 'S-1-5-21-1111111111-2222222222-3333333333'


@pytest.fixture()
def ann(fresh_db):
    from kastel import annuaire_journal as j
    a = le.Annuaire(BASE)
    a.t = 1_800_000_000 - 100                 # horloge du serveur de test (heure d'origine des changements)
    a.horloge = lambda: a.t
    srv, port = le.demarrer(a, {'CN=kastel-journal,CN=Users,' + BASE: 'lecture', 'adm-ecriture@exemple.lan': 'ecriture'})
    a.port = port
    j.init()
    fid = j.creer({'name': 'exemple.lan', 'servers': ['ldaps://dc01.exemple.lan'],
                   'bind_user': 'CN=kastel-journal,CN=Users,' + BASE, 'password': 'lecture',
                   'partitions': [BASE]}, 'essai')
    a.fid = fid
    a.ou = a.ajouter(f'OU=Ventes,{BASE}', ['top', 'organizationalUnit'], {'description': ['ventes']})
    a.alice = a.ajouter(f'CN=Alice,OU=Ventes,{BASE}', ['top', 'person', 'organizationalPerson', 'user'],
                        {'sAMAccountName': ['alice'], 'description': ['comptable'], 'title': ['Comptable'],
                         'userAccountControl': ['512']}, sid=SID_DOM + '-1105')
    a.admins = a.ajouter(f'CN=Domain Admins,CN=Users,{BASE}', ['top', 'group'],
                         {'member': [f'CN=Administrator,CN=Users,{BASE}'.encode()]}, sid=SID_DOM + '-512')
    a.ventes = a.ajouter(f'CN=G-Ventes,OU=Ventes,{BASE}', ['top', 'group'],
                         {'member': [f'CN=Alice,OU=Ventes,{BASE}'.encode()]}, sid=SID_DOM + '-1200')
    a.adm = a.ajouter(f'CN=Administrator,CN=Users,{BASE}', ['top', 'user'], {'sAMAccountName': ['Administrator']},
                      sid=SID_DOM + '-500')
    yield a
    srv.shutdown()
    srv.server_close()


def _c(a):
    return le.connexion(a.port, 'CN=kastel-journal,CN=Users,' + BASE, 'lecture')


def _sync(a, now):
    from kastel import annuaire_journal as j
    c = _c(a)
    try:
        return j.synchroniser(a.fid, conn=c, now=now)
    finally:
        c.unbind()
        a.t = now + 50                        # changements suivants : après cette lecture


def test_premiere_lecture_puis_changements_incrementaux(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    s = _sync(ann, t0)
    assert s['entries'] == 5 and s['changes'] > 0 and s['sensitive'] == 0       # base : jamais d'alerte
    f = j.lire(ann.fid)
    assert f['baseline'] == t0 and f['dc_host'] == 'dc01.exemple.lan'
    o = j.objet(ann.fid, ann.alice)
    assert o['sid'] == SID_DOM + '-1105' and o['attributes']['description'] == ['comptable']
    ann.modifier(ann.alice, 'description', ['directrice'])
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}', f'CN=Alice,OU=Ventes,{BASE}'])
    s = _sync(ann, t0 + 300)
    assert s['changes'] >= 2
    h = j.historique(ann.fid, ann.alice)
    assert h[0]['attr'] == 'description' and h[0]['old'] == ['comptable'] and h[0]['new'] == ['directrice']
    # valeur incrémentale (attr;range=1-1) : le groupe garde ses deux membres, l'ajout est vu comme tel
    m = j.etat_courant(ann.fid, ann.admins)['member']
    assert len(m) == 2
    sens = j.sensibles(ann.fid)
    assert [x['rule'] for x in sens] == ['groupe-admin'] and 'Alice' in sens[0]['detail']
    assert sens[0]['orig_dsa'].startswith('CN=NTDS Settings,CN=DC01,')
    assert db.one("SELECT COUNT(*) n FROM alert WHERE kind='ad-journal'")['n'] == 1


def test_valeurs_chiffrees_et_jamais_en_clair(ann):
    from kastel import db
    _sync(ann, 1_800_000_000)
    brut = b''.join(bytes(r['blob']) for r in db.q('SELECT blob FROM ad_change'))
    assert b'comptable' not in brut and b'Y29tcHRhYmxl' not in brut


def test_etat_a_une_heure_precise_et_plan_de_restauration(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.modifier(ann.alice, 'description', ['modifiée par erreur'])
    ann.modifier(ann.alice, 'title', [])
    ann.modifier(ann.alice, 'userAccountControl', ['514'])
    _sync(ann, t0 + 600)
    e = j.objet(ann.fid, ann.alice, t0 + 1)
    assert e['attributes']['description'] == ['comptable'] and e['attributes']['title'] == ['Comptable']
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    mod = next(o for o in p['ops'] if o['op'] == 'modify')
    assert set(mod['changes']) == {'description', 'title'}                   # userAccountControl : sur demande
    assert any('useraccountcontrol' in w for w in p['warnings'])
    p2 = j.plan_restauration(ann.fid, ann.alice, t0 + 1, ['userAccountControl'])
    assert list(next(o for o in p2['ops'] if o['op'] == 'modify')['changes']) == ['useraccountcontrol']
    with pytest.raises(j.JournalError):
        j.plan_restauration(ann.fid, ann.alice, t0 - 10)                      # avant le début du journal


def test_restauration_ecrit_comme_une_nouvelle_modification(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.modifier(ann.alice, 'description', ['erreur'])
    ann.modifier(ann.ventes, 'member', [])                                   # Alice retirée de son groupe
    _sync(ann, t0 + 300)
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    assert any(o['op'] == 'group' and o['action'] == 'add' and o['dn'].startswith('CN=G-Ventes') for o in p['ops'])
    w = le.connexion(ann.port, 'adm-ecriture@exemple.lan', 'ecriture')
    r = j.executer(w, p)
    w.unbind()
    assert r['verified']['ok']
    assert ann.objets[ann.alice]['attrs']['description'] == [b'comptable']
    assert ann.objets[ann.ventes]['attrs']['member'] == [f'CN=Alice,OU=Ventes,{BASE}'.encode()]
    # la restauration est une modification ordinaire : le journal la voit au tour suivant
    _sync(ann, t0 + 600)
    assert j.historique(ann.fid, ann.alice)[0]['new'] == ['comptable']
    assert j.plan_restauration(ann.fid, ann.alice, t0 + 1)['impossible']     # déjà dans cet état


def test_reanimation_d_un_tombstone_garde_le_sid(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.supprimer(ann.alice)
    _sync(ann, t0 + 300)
    o = j.objets(ann.fid, 'Alice', supprimes=True)
    assert o and o[0]['guid'] == ann.alice and o[0]['deleted']
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1, now=t0 + 400)
    r0 = p['ops'][0]
    assert (r0['op'], r0['dn'], r0['new_dn']) == ('reanimate', ann.objets[ann.alice]['dn'], f'CN=Alice,OU=Ventes,{BASE}')
    assert set(r0['changes']) == {'description', 'title'}                    # même opération (doc Microsoft)
    assert len(p['ops']) == 2 and p['ops'][1]['op'] == 'group'
    assert any('mot de passe' in w for w in p['warnings'])
    w = le.connexion(ann.port, 'adm-ecriture@exemple.lan', 'ecriture')
    r = j.executer(w, p)
    w.unbind()
    o = ann.objets[ann.alice]
    assert o['dn'] == f'CN=Alice,OU=Ventes,{BASE}' and 'isDeleted' not in o['attrs']
    assert o['attrs']['description'] == [b'comptable'] and o['sid'] == SID_DOM + '-1105'
    assert ('modify', p['ops'][0]['dn'], [j.SHOW_DELETED_OID]) in ann.ecritures   # contrôle Show Deleted
    assert r['verified']['ok']
    _sync(ann, t0 + 600)
    assert j.objet(ann.fid, ann.alice)['sid'] == SID_DOM + '-1105' and not j.objet(ann.fid, ann.alice)['deleted']


def test_tombstone_trop_vieux_procedure_autoritaire(ann):
    from kastel import annuaire_dc as d
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.supprimer(ann.alice)
    _sync(ann, t0 + 300)
    now = t0 + 300 + 181 * 86400
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1, now=now)
    assert 'objet perdu' in p['impossible'] and not p['authoritative']    # aucun point de DC : rien à proposer
    d.init()
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest, rodc) VALUES('u-dc1','dc01','exemple.lan','exemple.lan',0)")
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) VALUES"
         "('p1','u-dc1','dc01','r',?,'complet','applicative','{}')", (t0 + 100,))
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p1','u-dc1',?,1,'[]')", (t0 + 100,))
    db.set_setting('ad-durees:exemple.lan', {'tsl': 365, 'dol': 180})
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1, now=now)
    assert p['impossible'] and 'autoritaire' in p['impossible'] and not p['ops']
    cmd = '\n'.join(s.get('command', '') for s in p['authoritative'])
    assert 'authoritative restore' in cmd and 'restore object "CN=Alice,OU=Ventes,' in cmd and 'safeboot dsrepair' in cmd
    assert 'p1' in p['authoritative'][0]['text']


def test_procedure_autoritaire_jamais_interpretee_par_cmd():
    from kastel import annuaire_journal as j
    st = j.procedure_autoritaire('CN=R&D calc.exe & whoami,OU=x,DC=a,DC=lan', False)
    c = next(s['command'] for s in st if 'ntdsutil' in s.get('command', ''))
    assert c.startswith('ntdsutil\n') and '"activate instance ntds"' not in c     # mode interactif, une ligne par commande


def test_renommage_et_deplacement(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.renommer(ann.alice, f'CN=Alice B,CN=Users,{BASE}')
    _sync(ann, t0 + 300)
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    assert p['ops'][0] == {'op': 'rename', 'dn': f'CN=Alice B,CN=Users,{BASE}', 'rdn': 'CN=Alice',
                           'superior': f'OU=Ventes,{BASE}'}
    w = le.connexion(ann.port, 'adm-ecriture@exemple.lan', 'ecriture')
    j.executer(w, p)
    w.unbind()
    assert ann.objets[ann.alice]['dn'] == f'CN=Alice,OU=Ventes,{BASE}'


def test_pages_dirsync_et_cookie_refuse(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    ann.page = 2
    s = _sync(ann, 1_800_000_000)
    assert s['entries'] == 5 and j.lire(ann.fid)['baseline']
    ann.page = 1000
    ann.refuser_cookie = True
    ann.modifier(ann.alice, 'description', ['x'])
    s = _sync(ann, 1_800_000_300)
    assert s['resync'] == [BASE]                                             # synchronisation complète
    assert db.one('SELECT cookie FROM ad_cursor WHERE stream=?', ('objets',))['cookie'] is not None


def test_points_horaires_chaines_et_falsification_vue(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000 // 3600 * 3600
    _sync(ann, t0 + 10)
    ann.modifier(ann.alice, 'description', ['a'])
    _sync(ann, t0 + 3600 + 10)
    ann.modifier(ann.alice, 'description', ['b'])
    _sync(ann, t0 + 7200 + 10)
    assert len(j.points_horaires(ann.fid)) == 3
    assert j.verifier_chaine(ann.fid)['ok']
    r = db.one('SELECT id, blob FROM ad_change ORDER BY id DESC LIMIT 1')
    ann_new = j._chiffrer(f'{ann.fid}|{ann.alice}|description', {'old': None, 'new': ['ZmF1eA==']})
    db.x('UPDATE ad_change SET blob=? WHERE id=?', (ann_new, r['id']))
    v = j.verifier_chaine(ann.fid)
    # la dernière ligne appartient au prochain point : on falsifie une ligne déjà scellée
    if v['ok']:
        r2 = db.one('SELECT m.first_id FROM ad_mark m WHERE n>0 ORDER BY at DESC LIMIT 1')
        db.x('DELETE FROM ad_change WHERE id=?', (r2['first_id'],))
        v = j.verifier_chaine(ann.fid)
    assert not v['ok']


def test_regles_sensibles_pures():
    from kastel import annuaire_journal as j
    b = j.b64
    adm = {'dn': 'CN=Domain Admins,CN=Users,' + BASE, 'sid': SID_DOM + '-512', 'classes': 'top,group'}
    ch = {'attr': 'member', 'old': [b(b'CN=A')], 'new': [b(b'CN=A'), b(b'<GUID=x>;CN=Pirate,CN=Users')]}
    assert j.regles(adm, ch, [])[0][:2] == ('groupe-admin', 'error')
    autre = {'dn': 'CN=G,' + BASE, 'sid': SID_DOM + '-1300', 'classes': 'group'}
    assert j.regles(autre, ch, []) == []
    assert j.regles(autre, ch, ['cn=g,' + BASE.lower()])                     # groupe sensible ajouté
    u = {'dn': 'CN=svc,' + BASE, 'classes': 'user'}
    r = j.regles(u, {'attr': 'useraccountcontrol', 'old': [b(b'512')], 'new': [b(str(512 | 0x80000).encode())]}, [])
    assert r[0][0] == 'uac' and 'TRUSTED_FOR_DELEGATION' in r[0][2]
    sd = {'dn': 'CN=AdminSDHolder,CN=System,' + BASE, 'classes': 'container'}
    assert j.regles(sd, {'attr': 'ntsecuritydescriptor', 'old': None, 'new': [b(b'x')]}, [])[0][0] == 'adminsdholder'
    gpo = {'dn': 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,' + BASE,
           'classes': 'top,container,grouppolicycontainer'}
    assert j.regles(gpo, {'attr': 'versionnumber', 'old': [b(b'1')], 'new': [b(b'2')]}, [])[0][0] == 'gpo'
    assert j.regles({'dn': 'CN=x'}, {'attr': 'sidhistory', 'old': None, 'new': [b(b's')]}, [])[0][0] == 'sidhistory'


def test_point_propre_et_comparaison(ann):
    from kastel import annuaire_dc as d
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    _sync(ann, t0)
    d.init()
    db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) VALUES"
         "('p1','u-dc1','dc01','r',?,'complet','applicative','{}')", (t0 - 3600,))
    db.x("INSERT INTO ad_dc(vm_uuid, name, domain, forest) VALUES('u-dc1','dc01','exemple.lan','exemple.lan')")
    db.x("INSERT INTO ad_point(point_id, vm_uuid, created, usable, reasons) VALUES('p1','u-dc1',?,1,'[]')", (t0 - 3600,))
    ann.modifier(ann.alice, 'description', ['banal'])
    _sync(ann, t0 + 300)
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}', f'CN=Alice,OU=Ventes,{BASE}'])
    _sync(ann, t0 + 600)
    pp = j.point_propre(ann.fid, t0, t0 + 700)
    assert pp['first']['rule'] == 'groupe-admin' and pp['restore_before'] == pp['first']['at'] - 1
    assert pp['dc_point']['point_id'] == 'p1'
    cmp = j.comparer(ann.fid, t0, t0 + 700)
    assert {x['guid'] for x in cmp['modified']} == {ann.alice, ann.admins} and len(cmp['sensitive']) == 1


def test_retention_garde_l_etat_au_debut_de_la_fenetre(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.modifier(ann.alice, 'description', ['v2'])
    _sync(ann, t0 + 86400)
    ann.modifier(ann.alice, 'description', ['v3'])
    _sync(ann, t0 + 2 * 86400)
    j.modifier(ann.fid, {'retention_days': 7}, 'essai')
    db.set_setting(f'ad-purge-t:{ann.fid}', 0)
    n = j.purger(ann.fid, t0 + 2 * 86400 + 8 * 86400)
    assert n >= 1
    lim = t0 + 2 * 86400 + 8 * 86400 - 7 * 86400
    assert j.etat_a(ann.fid, ann.alice, lim)['description'] == [j.b64(b'v3')]
    assert j.verifier_chaine(ann.fid)['ok']


def test_configuration_refuse_ldap_en_clair_et_valeurs_hors_bornes(fresh_db):
    from kastel import annuaire_journal as j
    with pytest.raises(j.JournalError, match='sans chiffrement'):
        j.valider({'servers': ['ldap://dc01.exemple.lan']})
    assert j.valider({'servers': ['ldap://dc01.exemple.lan'], 'starttls': True})['starttls']
    for k, v in (('poll_minutes', 0), ('retention_days', 5), ('partitions', ['pas un dn'])):
        with pytest.raises(j.JournalError):
            j.valider({k: v})
    with pytest.raises(j.JournalError):
        j.creer({'name': 'exemple.lan', 'servers': ['ldaps://dc01'], 'bind_user': 'x'}, 'essai')   # sans mot de passe


def test_lecture_dn_etendu_et_metadonnees():
    from kastel import annuaire_journal as j
    g = '6f2b1d44-1a2b-4c3d-8e9f-001122334455'
    assert j.lire_dn_etendu(f'<GUID={g}>;<SID=S-1-5-21-1-2-3-500>;CN=x,DC=y') == (g, 'S-1-5-21-1-2-3-500', 'CN=x,DC=y')
    assert j.lire_dn_etendu('<GUID=6f2b1d441a2b4c3d8e9f001122334455>;CN=x')[0] == g
    assert j.lire_dn_etendu('CN=x') == (None, None, 'CN=x')
    assert j.sid_texte(le.sid_binaire('S-1-5-21-10-20-30-1105')) == 'S-1-5-21-10-20-30-1105'
    m = j.lire_meta([(b'<DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><dwVersion>3'
                     b'</dwVersion><ftimeLastOriginatingChange>2027-01-15T08:00:00Z</ftimeLastOriginatingChange>'
                     b'<pszLastOriginatingDsaDN>CN=NTDS Settings,CN=DC02,CN=Servers</pszLastOriginatingDsaDN>'
                     b'</DS_REPL_ATTR_META_DATA>'), b'<pas du xml'])
    assert m['description']['version'] == 3 and m['description']['time'] == calendar.timegm((2027, 1, 15, 8, 0, 0))
    assert m['description']['dsa'].startswith('CN=NTDS Settings,CN=DC02')


def test_session_de_restauration_identifiants_en_memoire(ann, monkeypatch):
    from kastel import annuaire_journal as j
    from kastel import db, jobs
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.modifier(ann.alice, 'description', ['erreur'])
    _sync(ann, t0 + 300)
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    monkeypatch.setattr(j, 'connexion', lambda c, u, pw, lecture_seule=True: le.connexion(ann.port, u, pw))
    with pytest.raises(j.JournalError, match='aperçu'):
        j.soumettre_restauration(ann.fid, ann.alice, t0 + 1, None, 'x' * 64, 'adm-ecriture@exemple.lan', 'e', 'essai')
    sid = j.soumettre_restauration(ann.fid, ann.alice, t0 + 1, None, j.empreinte_plan(p), 'adm-ecriture@exemple.lan',
                                   'ecriture', 'essai')
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    assert 'ecriture' not in s['params']                                     # jamais enregistré
    db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
    jobs._run(s)
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    assert s['state'] == 'réussie', s['error']
    assert json.loads(s['result'])['verified']['ok'] and sid not in j._IDENTIFIANTS
    assert ann.objets[ann.alice]['attrs']['description'] == [b'comptable']
    # relancée après un redémarrage : identifiants perdus, échec dit clairement
    sid2 = jobs.submit('restauration AD', 'adr:x', 'x', 'essai', {'forest_id': ann.fid, 'guid': ann.alice,
                                                                   'at': t0 + 1, 'ops_sha': ''})
    s2 = db.one('SELECT * FROM session WHERE id=?', (sid2,))
    jobs._run(s2)
    assert 'perdus' in db.one('SELECT error FROM session WHERE id=?', (sid2,))['error']


@pytest.fixture()
def api(ann, monkeypatch):

    from kastel import auth
    qui = {'role': 'reader', 'source': 'local'}
    reauth = []
    simuler(monkeypatch, qui)

    def ra(u, t, jetons=True):
        reauth.append((t, jetons))
        if u.source == 'token' and not jetons:
            from fastapi import HTTPException
            raise HTTPException(401, 'session interactive requise')
    monkeypatch.setattr(auth, 'require_reauth', ra)
    c = navigateur()
    c.qui, c.reauth = qui, reauth
    return c


def test_api_roles_mot_de_passe_jamais_rendu_et_reauthentification(api, ann):
    from kastel import db
    fid = ann.fid
    _sync(ann, 1_800_000_000)
    r = api.get('/api/v1/ad/forests')
    assert r.status_code == 200 and 'lecture' not in r.text and r.json()[0]['password_set']
    assert api.get(f'/api/v1/ad/forests/{fid}/objects?q=Alice').status_code == 403       # contenu : opérateur
    assert api.get(f'/api/v1/ad/forests/{fid}/changes').status_code == 403
    assert api.post(f'/api/v1/ad/forests/{fid}/restore/plan', json={'guid': ann.alice, 'at': 1}).status_code == 403
    api.qui['role'] = 'operator'
    assert api.get(f'/api/v1/ad/forests/{fid}/objects?q=Alice').json()[0]['guid'] == ann.alice
    assert api.put(f'/api/v1/ad/forests/{fid}', json={'poll_minutes': 10}).status_code == 403
    ann.modifier(ann.alice, 'description', ['erreur'])
    _sync(ann, 1_800_000_300)
    p = api.post(f'/api/v1/ad/forests/{fid}/restore/plan', json={'guid': ann.alice, 'at': 1_800_000_001}).json()
    assert p['digest'] and p['ops']
    corps = {'guid': ann.alice, 'at': 1_800_000_001, 'digest': p['digest'], 'user': 'adm-ecriture@exemple.lan',
             'password': 'ecriture', 'totp': '123456'}
    assert api.post(f'/api/v1/ad/forests/{fid}/restore', json=corps).status_code == 403            # admin seul
    api.qui['role'] = 'admin'
    r = api.post(f'/api/v1/ad/forests/{fid}/restore', json=corps)
    assert r.status_code == 200 and api.reauth[-1] == ('123456', False)
    s = db.one('SELECT params FROM session WHERE id=?', (r.json()['session'],))
    assert 'ecriture' not in s['params']
    assert 'ecriture' not in json.dumps([dict(x) for x in db.q(f'SELECT * FROM {AUDIT}')])
    api.qui['source'] = 'token'
    assert api.post(f'/api/v1/ad/forests/{fid}/restore', json=corps).status_code == 401
    assert api.request('DELETE', f'/api/v1/ad/forests/{fid}', json={'confirm': 'exemple.lan'}).status_code == 401
    assert api.post(f'/api/v1/ad/forests/{fid}/recovery/run', json={'confirm': 'exemple.lan', 'network': 'pg',
                                                                     'user': 'EXEMPLE\\adm', 'password': 'x'}
                    ).status_code == 401
    api.qui['source'] = 'local'
    assert api.request('DELETE', f'/api/v1/ad/forests/{fid}', json={'confirm': 'autre'}).status_code == 400
    assert api.get(f'/api/v1/ad/forests/{fid}/authoritative?dn=pas%20un%20dn').status_code == 400
    a = api.get(f'/api/v1/ad/forests/{fid}/authoritative', params={'dn': f'CN=Alice,OU=Ventes,{BASE}'}).json()
    assert any('restore object' in (s.get('command') or '') for s in a)


# ---------------------------------------------------------------------------------------------- revue de sécurité
def test_resynchronisation_forcee_garde_les_ecarts_et_alerte(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.refuser_cookie = True                       # cookie refusé (autre DC) : synchronisation complète
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}', f'CN=Alice,OU=Ventes,{BASE}'])
    _sync(ann, t0 + 300)
    assert [x['rule'] for x in j.sensibles(ann.fid)] == ['groupe-admin']
    assert j.historique(ann.fid, ann.admins) and j.point_propre(ann.fid, t0, t0 + 400)['first']
    assert db.one("SELECT COUNT(*) n FROM alert WHERE kind='ad-journal' AND message LIKE '%cookie DirSync refusé%'")['n']


def test_point_propre_pas_cache_par_une_rafale(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    _sync(ann, t0)
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}', f'CN=Alice,OU=Ventes,{BASE}'])
    _sync(ann, t0 + 300)
    for i in range(1100):
        db.x("INSERT INTO ad_sensitive(forest_id, at, guid, rule, level, detail) VALUES(?,?,?,?,?,?)",
             (ann.fid, t0 + 400 + i, ann.ou, 'gpo-liaison', 'warning', 'bruit'))
    pp = j.point_propre(ann.fid, t0, t0 + 5000)
    assert pp['first']['rule'] == 'groupe-admin' and pp['total'] == 1101 and pp['restore_before'] < t0 + 400


def test_regles_de_persistance():
    from kastel import annuaire_journal as j
    b = j.b64
    u = {'dn': 'CN=svc,' + BASE, 'classes': 'top,person,user'}
    for attr, regle in (('primarygroupid', 'groupe-admin'), ('msds-keycredentiallink', 'identifiants-cles'),
                        ('serviceprincipalname', 'spn'), ('altsecurityidentities', 'mappage-certificat'),
                        ('scriptpath', 'script-connexion'), ('dsheuristics', 'dsheuristics')):
        v = b(b'512') if attr == 'primarygroupid' else b(b'x')
        assert j.regles(u, {'attr': attr, 'old': None, 'new': [v]}, [])[0][0] == regle, attr
    r = j.regles(u, {'attr': 'useraccountcontrol', 'old': [b(b'4096')], 'new': [b(str(4096 | 0x2000).encode())]}, [])
    assert r and 'SERVER_TRUST_ACCOUNT' in r[0][2]


def test_attributs_confidentiels_jamais_gardes(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    ann.modifier(ann.alice, 'msLAPS-Password', ['secret-laps'])
    ann.modifier(ann.alice, 'unixUserPassword', ['secret-unix'])
    _sync(ann, 1_800_000_000)
    attrs = {r['attr'] for r in db.q('SELECT attr FROM ad_change WHERE guid=?', (ann.alice,))}
    assert 'mslaps-password' not in attrs and 'unixuserpassword' not in attrs and 'description' in attrs
    db.set_setting(f'ad-confidentiels:{ann.fid}', ['description'])          # attribut du schéma marqué 0x80
    assert j.confidentiel(ann.fid, 'description') and j.afficher('ms-Mcs-AdmPwd', ['eA==']) == [
        '(confidentiel, non affiché)']


def test_gros_groupe_garde_des_deltas_et_se_reconstruit(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000
    membres = [f'CN=U{i},OU=Ventes,{BASE}' for i in range(300)]
    for m in membres:
        ann.ajouter(m, ['top', 'user'])
    ann.modifier(ann.ventes, 'member', membres)
    _sync(ann, t0)
    ann.modifier(ann.ventes, 'member', membres[1:])
    _sync(ann, t0 + 300)
    r = db.one("SELECT full, length(blob) n FROM ad_change WHERE guid=? AND attr='member' ORDER BY id DESC LIMIT 1",
               (ann.ventes,))
    assert r['full'] == 0 and r['n'] < 2000                                   # un retrait, pas 600 valeurs
    assert len(j.valeur_a(ann.fid, ann.ventes, 'member', t0 + 1)) == 300
    assert len(j.etat_a(ann.fid, ann.ventes, t0 + 400)['member']) == 299
    h = j.historique(ann.fid, ann.ventes)[0]
    assert h['delta'] and len(h['old']) == 1 and not h['new']


def test_restauration_n_implante_pas_de_persistance(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    ann.modifier(ann.alice, 'msDS-KeyCredentialLink', ['cle-de-l-attaquant'])
    _sync(ann, t0)
    ann.modifier(ann.alice, 'msDS-KeyCredentialLink', [])                  # nettoyé par l'équipe
    ann.modifier(ann.alice, 'description', ['autre'])
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}'])   # rien à voir
    _sync(ann, t0 + 300)
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    mod = next(o for o in p['ops'] if o['op'] == 'modify')
    assert 'msds-keycredentiallink' not in mod['changes'] and any('keycredentiallink' in w for w in p['warnings'])


def test_groupe_a_privileges_seulement_sur_demande(ann):
    from kastel import annuaire_journal as j
    t0 = 1_800_000_000
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}', f'CN=Alice,OU=Ventes,{BASE}'])
    _sync(ann, t0)
    ann.modifier(ann.admins, 'member', [f'CN=Administrator,CN=Users,{BASE}'])
    _sync(ann, t0 + 300)
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1)
    assert not any(o['op'] == 'group' for o in p['ops']) and any('Domain Admins' in w for w in p['warnings'])
    p = j.plan_restauration(ann.fid, ann.alice, t0 + 1, ['memberOf'])
    assert any(o['op'] == 'group' and o['action'] == 'add' for o in p['ops'])


def test_serveurs_modifies_exigent_le_mot_de_passe(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    with pytest.raises(j.JournalError, match='ressaisir'):
        j.modifier(ann.fid, {'servers': ['ldaps://attaquant.exemple.net']}, 'essai')
    with pytest.raises(j.JournalError, match='vérification du certificat'):
        j.modifier(ann.fid, {'verify_tls': False, 'password': 'x'}, 'essai')
    j.modifier(ann.fid, {'servers': ['ldaps://dc02.exemple.lan'], 'password': 'lecture'}, 'essai')
    a = json.loads(db.one(f"SELECT details FROM {AUDIT} WHERE action='ad.foret.modifier' ORDER BY id DESC")['details'])
    assert a['serveurs_avant'] == ['ldaps://dc01.exemple.lan'] and a['serveurs'] == ['ldaps://dc02.exemple.lan']
    j.modifier(ann.fid, {'poll_minutes': 10}, 'essai')                       # le reste : sans mot de passe


def test_chaine_couvre_toutes_les_colonnes(ann):
    from kastel import annuaire_journal as j
    from kastel import db
    t0 = 1_800_000_000 // 3600 * 3600
    _sync(ann, t0 + 10)
    ann.modifier(ann.alice, 'description', ['a'])
    _sync(ann, t0 + 3610)
    _sync(ann, t0 + 7210)
    assert j.verifier_chaine(ann.fid)['ok']
    r = db.one('SELECT MAX(id) m FROM ad_change WHERE initial=0')['m']
    db.x('UPDATE ad_change SET initial=1 WHERE id=?', (r,))                  # cacher une ligne
    assert not j.verifier_chaine(ann.fid)['ok']
    db.x('UPDATE ad_change SET initial=0 WHERE id=?', (r,))
    db.x('DELETE FROM ad_mark WHERE at=(SELECT MIN(at) FROM ad_mark)')       # premier point retiré
    assert not j.verifier_chaine(ann.fid)['ok']


def test_renommage_avec_virgule_echappee(ann):
    from kastel import annuaire_journal as j
    assert j.decouper_dn(r'CN=Doe\, John,OU=Ventes,DC=exemple,DC=lan') == (r'CN=Doe\, John', 'OU=Ventes,DC=exemple,DC=lan')


def test_identifiants_oublies_apres_15_minutes():
    from kastel import annuaire_journal as j
    d = {}
    j.garder_identifiants(d, 's1', 'u', 'p')
    d['s1'] = ('u', 'p', d['s1'][2] - 16 * 60)
    j.oublier_identifiants(d)
    assert d == {}

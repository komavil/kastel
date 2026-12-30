# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journaux SQL Server sauvegardés par kastel (toutes les 15 min) et restauration d'une base à une heure précise :
décision par base, autre outil détecté, chaîne LSN contrôlée, plan de restauration (base + journaux + STOPAT),
rétention, sorties de l'invité contrôlées, session complète avec une VM et un SQL Server simulés (aucun SQL Server
réel : rien n'a été essayé sur une VM, docs/compatibilite-testee.md)."""
import hashlib
import json
import re
import time
import types

import pytest

from compte import AUDIT, navigateur, simuler
from kastel import backup, coherence, comptes_invites as ci, db, engine, jobs, repos, sqllogs as sq  # noqa: F401 (sessions)

GP = {**coherence.DEFAULT, 'sql_logs': True}
J = 86400


def bk(i, kind, first, last, fin, chain='c1', tz=60):
    return {'id': f'b{i}', 'kind': kind, 'first_lsn': str(first), 'last_lsn': str(last), 'finished': fin,
            'chain_id': chain, 'tz_minutes': tz, 'bytes': 10}


# ============================================================================================== fonctions pures
def test_heures_sql():
    t = sq.utc_de('2026-12-28T10:15:00.123', 4)                       # serveur à UTC+1
    assert time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) == '2026-12-28T09:15:00'
    assert sq.local_de(t, 60) == '2026-12-28T10:15:00'
    with pytest.raises(sq.SqlError):
        sq.utc_de('2026-12-28 10:15', 0)
    with pytest.raises(sq.SqlError):
        sq.utc_de('2026-12-28T10:15:00', 127)


def _base(**kw):
    return {'name': 'ventes', 'recovery': 'FULL', 'state': 'ONLINE', 'read_only': False, 'preferred': True,
            'last_log_backup_lsn': '500', 'foreign': None, **kw}


def test_decision_par_base():
    now = 100 * J
    b0 = {'finished': now - J, 'kind': 'base', 'last_lsn': '400'}
    dj = {'kind': 'journal', 'last_lsn': '500', 'finished': now - 900}
    ch = {'id': 'c1'}
    assert sq.decider(_base(recovery='SIMPLE'), ch, dj, b0, GP, now)[0] == 'aucune'
    assert sq.decider(_base(state='RESTORING'), ch, dj, b0, GP, now)[0] == 'aucune'
    assert sq.decider(_base(preferred=False), ch, dj, b0, GP, now)[0] == 'aucune'
    d, r = sq.decider(_base(foreign='plan de maintenance'), ch, dj, b0, GP, now)
    assert d == 'aucune' and 'autre outil' in r
    d, r = sq.decider(_base(last_log_backup_lsn=None), ch, dj, b0, GP, now)
    assert d == 'base' and 'jamais démarrée' in r
    assert sq.decider(_base(), None, None, None, GP, now)[0] == 'base'
    d, r = sq.decider(_base(last_log_backup_lsn='777'), ch, dj, b0, GP, now)
    assert d == 'base' and r.startswith('chaîne rompue')
    assert sq.decider(_base(), ch, dj, {**b0, 'finished': now - 8 * J}, GP, now)[0] == 'base'
    assert sq.decider(_base(), ch, dj, b0, GP, now) == ('journal', 'journal')


def test_autre_outil_detecte():
    inv = {'instances': [{'instance': 'MSSQLSERVER', 'foreign': [
        {'database': 'ventes', 'type': 'D', 'name': 'Veeam', 'user': 'svc', 'finished': '2026-12-28T01:00', 'last_lsn': '1'},
        {'database': 'ventes', 'type': 'L', 'name': 'kastel-journal', 'user': 'x', 'finished': '', 'last_lsn': '1'},
        {'database': 'rh', 'type': 'L', 'name': '', 'user': 'NT SERVICE\\SQLSERVERAGENT',
         'finished': '2026-12-28T02:00:00', 'last_lsn': '9'}]}]}
    e = sq.etrangers(inv)
    assert list(e) == [('MSSQLSERVER', 'rh')] and 'sans nom' in e[('MSSQLSERVER', 'rh')]


def test_continuite_de_la_chaine():
    base = {'kind': 'base', 'last_lsn': '1000'}
    assert sq.continuite(base, base, {'kind': 'journal', 'first_lsn': '900', 'last_lsn': '1200'}) is None
    assert 'ne couvre pas' in sq.continuite(base, base, {'kind': 'journal', 'first_lsn': '1100', 'last_lsn': '1200'})
    j = {'kind': 'journal', 'last_lsn': '1200'}
    assert sq.continuite(base, j, {'kind': 'journal', 'first_lsn': '1200', 'last_lsn': '1300'}) is None
    assert 'trou' in sq.continuite(base, j, {'kind': 'journal', 'first_lsn': '1250', 'last_lsn': '1300'})
    assert sq.continuite(None, None, {'kind': 'base'}) is None


def test_plan_de_restauration():
    t0 = 1_000_000
    s = [bk(1, 'base', 100, 1000, t0), bk(2, 'journal', 900, 1200, t0 + 900), bk(3, 'journal', 1200, 1300, t0 + 1800),
         bk(4, 'journal', 1300, 1400, t0 + 2700)]
    p = sq.plan_restauration(s, t0 + 1000)
    assert p['base']['id'] == 'b1' and [x['id'] for x in p['logs']] == ['b2', 'b3'] and p['stopat_utc'] == t0 + 1000
    assert sq.plan_restauration(s, t0)['logs'] == []                    # heure de fin de la base : base seule
    with pytest.raises(sq.SqlError, match='aucune base'):
        sq.plan_restauration(s, t0 - 1)
    with pytest.raises(sq.SqlError, match='non couverte'):
        sq.plan_restauration(s, t0 + 3000)
    # trou dans la chaîne : restauration possible jusqu'au trou seulement
    trou = [x for x in s if x['id'] != 'b3']
    assert sq.plan_restauration(trou, t0 + 800)['logs'][0]['id'] == 'b2'
    with pytest.raises(sq.SqlError, match='non couverte'):
        sq.plan_restauration(trou, t0 + 2000)
    # deux chaînes : la base la plus récente avant l'heure
    s2 = s + [bk(5, 'base', 1350, 1500, t0 + 3000, 'c2'), bk(6, 'journal', 1450, 1600, t0 + 3900, 'c2')]
    p = sq.plan_restauration(s2, t0 + 3500)
    assert p['base']['id'] == 'b5' and [x['id'] for x in p['logs']] == ['b6']
    assert sq.plan_restauration(s2, t0 + 2000)['base']['id'] == 'b1'
    f = sq.fenetres(s2)
    assert f == [{'from': t0, 'to': t0 + 2700, 'chain_id': 'c1'}, {'from': t0 + 3000, 'to': t0 + 3900, 'chain_id': 'c2'}]


def test_retention_garde_la_chaine_du_debut_de_fenetre():
    now = 100 * J
    ch = [{'id': 'a', 'started': now - 40 * J, 'ended': now - 33 * J, 'state': 'close'},
          {'id': 'b', 'started': now - 33 * J, 'ended': now - 26 * J, 'state': 'close'},
          {'id': 'c', 'started': now - 26 * J, 'ended': now - 19 * J, 'state': 'close'},
          {'id': 'd', 'started': now - 19 * J, 'ended': now, 'state': 'active'}]
    assert sq.chaines_a_supprimer(ch, now, 30) == ['a']                  # b couvre le début de la fenêtre (30 j)
    assert sq.chaines_a_supprimer(ch, now, 20) == ['a', 'b']


def test_parametres_du_script_jamais_interpretes():
    s = sq.script(sq.SQL_INVENTAIRE, {'name': "x'@\nRemove-Item C:\\ -Recurse #"})
    bloc = s.split("@'\n", 1)[1].split("\n'@", 1)[0]
    assert '\n' not in bloc and json.loads(bloc)['name'].startswith("x'@\n")


def test_sorties_de_l_invite_controlees():
    tag = 'a1b2c3d4e5f6'
    rep = 'C:\\SQL\\Backup\\kastel-' + tag
    att = {'MSSQLSERVER': [{'database': 'ventes', 'kind': 'journal'}]}

    def sortie(**kw):
        b = {'database': 'ventes', 'kind': 'journal', 'row': {'type': 'L', 'first_lsn': '1', 'last_lsn': '2',
                                                               'started': '2026-12-28T10:00:00', 'finished': '2026-12-28T10:00:01',
                                                               'tz': 4},
             'parts': [{'n': 1, 'file': rep + '\\' + tag + '-1.trn.1', 'size': 10, 'sha256': 'a' * 64}]}
        b.update(kw)
        return json.dumps({'instances': [{'instance': 'MSSQLSERVER', 'dir': kw.pop('dir', rep), 'backups': [b]}]})
    ok = sq.lire_sauvegardes(sortie(), att, tag)
    assert ok[0]['error'] is None and ok[0]['bytes'] == 10 and ok[0]['row']['tz_minutes'] == 60
    assert sq.lire_sauvegardes(sortie(database='autre'), att, tag) == []            # base non demandée : ignorée
    bad = sq.lire_sauvegardes(sortie(parts=[{'n': 1, 'file': 'C:\\Windows\\System32\\config\\SAM', 'size': 10,
                                              'sha256': 'a' * 64}]), att, tag)
    assert 'invalide' in bad[0]['error']
    bad = sq.lire_sauvegardes(sortie(row={'type': 'D', 'first_lsn': '1', 'last_lsn': '2', 'started': '2026-12-28T10:00:00',
                                          'finished': '2026-12-28T10:00:01', 'tz': 4}), att, tag)
    assert 'type' in bad[0]['error']
    with pytest.raises(sq.SqlError, match='dossier'):
        sq.lire_sauvegardes(json.dumps({'instances': [{'instance': 'MSSQLSERVER', 'dir': 'C:\\Windows',
                                                       'backups': []}]}), att, tag)


def test_troncature_et_journaux_exclusifs():
    with pytest.raises(coherence.CoherenceError, match='l\'une ou l\'autre'):
        coherence.validate({'vss_type': 'full', 'truncate_sql': True, 'sql_logs': True})
    o = coherence.validate({'sql_logs': True, 'sql_log_minutes': 5})
    assert o['sql_logs'] and o['sql_log_minutes'] == 5
    with pytest.raises(coherence.CoherenceError):
        coherence.validate({'sql_log_minutes': 2})


# ============================================================================================== session simulée
class SqlFactice:
    """VM Windows avec une instance SQL Server simulée : LSN croissants, historique msdb, fichiers de l'invité."""

    def __init__(self, foreign=None, morceau=64, sortie=None, echec_fin=False):
        self.fs, self.lsn, self.scripts, self.foreign = {}, 1000, [], foreign or []
        self.morceau, self.sortie, self.echec_fin, self.etat = morceau, sortie, echec_fin, 'ONLINE'
        self.last_log_backup_lsn, self.recovery = '900', 'FULL'
        self.heure = time.time()

    def guest_auth(self, user, pw):
        return (user, pw)

    def guest_upload(self, vm, auth, path, data, overwrite=True):
        self.fs[path] = data

    def guest_download(self, vm, auth, path):
        return self.fs[path]

    def guest_delete(self, vm, auth, path):
        self.fs.pop(path, None)

    def _loc(self, t):
        return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t + 3600))

    def guest_run(self, vm, auth, prog, args, timeout, kill_on_timeout):
        base = re.search(r'(C:\\Windows\\Temp\\kastel-[0-9a-f]{8})', args).group(1)
        body = self.fs[base + '.ps1'].decode('utf-8-sig').replace('\r\n', '\n')
        p = json.loads(body.split("@'\n", 1)[1].split("\n'@", 1)[0])
        self.scripts.append((body, p))
        if 'sys.database_recovery_status' in body:
            out = {'server': 'SQL-01', 'instances': [{'instance': 'MSSQLSERVER', 'tz_minutes': 60, 'version': '16.0',
                                                      'databases': [
                                                          {'name': 'ventes', 'recovery': self.recovery, 'state': 'ONLINE',
                                                           'read_only': False, 'preferred': 1,
                                                           'last_log_backup_lsn': self.last_log_backup_lsn},
                                                          {'name': 'simple', 'recovery': 'SIMPLE', 'state': 'ONLINE',
                                                           'read_only': False, 'preferred': 1, 'last_log_backup_lsn': None}],
                                                      'foreign': self.foreign}]}
        elif 'BACKUP LOG @db' in body:
            out = {'instances': []}
            for g in p['instances']:
                rep = 'C:\\SQL\\Backup\\kastel-' + p['tag']
                gi = {'instance': g['instance'], 'dir': rep, 'backups': []}
                for n, it in enumerate(g['items'], 1):
                    if it.get('tail'):
                        if self.echec_fin:
                            gi['backups'].append({'database': it['database'], 'kind': 'journal', 'parts': [],
                                                  'row': None, 'error': 'BACKUP LOG refusé'})
                            continue
                        self.etat = 'RESTORING'
                    self.heure += 60
                    data = (f'{it["database"]}-{it["kind"]}-{self.lsn}'.encode()) * 50
                    f = f'{rep}\\{p["tag"]}-{n}.{"bak" if it["kind"] == "base" else "trn"}'
                    first = self.lsn - 50 if it['kind'] == 'base' else int(self.last_log_backup_lsn)
                    last = self.lsn
                    self.lsn += 100
                    if it['kind'] == 'journal' or not it['copy_only']:
                        self.last_log_backup_lsn = str(last)
                    parts = []
                    m = self.morceau
                    for k in range(0, len(data), m):
                        pf = f'{f}.{k // m + 1}'
                        self.fs[pf] = data[k:k + m]
                        parts.append({'n': k // m + 1, 'file': pf, 'size': len(data[k:k + m]),
                                      'sha256': hashlib.sha256(data[k:k + m]).hexdigest()})
                    gi['backups'].append({'database': it['database'], 'kind': it['kind'], 'parts': parts,
                                          'row': {'type': 'D' if it['kind'] == 'base' else 'L',
                                                  'copy_only': it['copy_only'] and it['kind'] == 'base',
                                                  'first_lsn': str(first), 'last_lsn': str(last),
                                                  'database_backup_lsn': '0', 'started': self._loc(self.heure - 5),
                                                  'finished': self._loc(self.heure), 'tz': 4}})
                out['instances'].append(gi)
            if self.sortie is not None:
                self.fs[base + '.out'] = self.sortie.encode()
                return 0
        elif 'InstanceDefaultDataPath' in body:
            out = {'dir': 'C:\\SQL\\Backup\\kastel-' + p['tag'], 'data': 'D:\\Data', 'log': 'L:\\Log',
                   'exists': p['database'] == 'ventes'}
        elif 'FILELISTONLY' in body:
            assert not p['replace'] or self.etat == 'RESTORING'
            for s in p['steps']:
                for pt in s['parts']:
                    d = self.fs.pop(p['dir'] + '\\' + pt['file'])
                    assert hashlib.sha256(d).hexdigest() == pt['sha256']
            out = {'ok': True, 'steps': [{'kind': s['kind'], 'file': s['file'], 'ok': True} for s in p['steps']]}
        elif 'WITH RECOVERY' in body:                    # réouverture après un remplacement abandonné
            self.etat = 'ONLINE'
            out = {'ok': True}
        else:                                            # nettoyage : dossier recalculé depuis le tag
            assert 'kastel-[0-9a-f]{12}' in body
            d = 'C:\\SQL\\Backup\\kastel-' + p['tag']
            for k in [k for k in self.fs if k.startswith(d + '\\')]:
                del self.fs[k]
            self.nettoyages = getattr(self, 'nettoyages', []) + [p['tag']]
            out = {'ok': True}
        self.fs[base + '.out'] = json.dumps(out).encode()
        return 0

    def close(self):
        pass


class Ctx:
    id = 's-essai'
    session = {'actor': 'essai'}

    def __init__(self, params=None):
        self.lines, self.params = [], params or {}

    def log(self, m):
        self.lines.append(m)

    def check(self):
        pass

    def progress(self, p):
        pass


@pytest.fixture()
def base(fresh_db, monkeypatch):
    blobs = {}

    def faux_moteur(repo, args, **kw):
        a = dict(zip(args[1::2], args[2::2]))
        if args[0] == 'put-blob':
            blobs[(a['--vm'], a['--point'], a['--name'])] = open(a['--in'], 'rb').read()
        elif args[0] == 'get-blob':
            open(a['--out'], 'wb').write(blobs[(a['--vm'], a['--point'], a['--name'])])
        elif args[0] == 'forget':
            for k in [k for k in blobs if k[:2] == (a['--vm'], a['--point'])]:
                del blobs[k]
        return {}
    monkeypatch.setattr(engine, 'run', faux_moteur)
    monkeypatch.setattr(repos, 'get', lambda rid: {'id': rid, 'name': 'depot'})
    monkeypatch.setattr(repos, 'mount', lambda r: None)
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1','depot','nfs','192.0.2.40','/d',1)")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created, "
         "guest_processing) VALUES('l1', 'Gold', 1, 10, 0, 'r1', 1, ?)", (json.dumps(coherence.validate(
             {'sql_logs': True, 'guest_shared': False})),))
    for u, n in (('u-sql', 'sql-01'), ('u-autre', 'app-01')):
        db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, guest_os, seen) VALUES(?,'v1',?,?,'l1',"
             "'windows2022srvNext_64Guest',1)", (u, 'vm-' + n, n))
    ci.creer({'name': 'sql', 'os_kind': 'windows', 'username': 'svc-sql', 'usages': ['sql'], 'password': 'x',
              'vm_uuids': ['u-sql']}, 'essai')
    sq.init()
    yield types.SimpleNamespace(blobs=blobs)


def _tour(c, now=None):
    s = db.one("SELECT * FROM sla WHERE id='l1'")
    return sq.sauvegarder(Ctx(), c, types.SimpleNamespace(name='sql-01'), ('svc-sql', 'x'), 'u-sql', s,
                          coherence.options(s))


def test_session_base_puis_journaux_puis_restauration(base):
    c = SqlFactice()
    r = _tour(c)
    assert r['done'] == 1 and r['skipped'] == 1 and not r['errors']   # « simple » : mode SIMPLE, rien à faire
    b = db.q('SELECT * FROM sql_backup')
    assert len(b) == 1 and b[0]['kind'] == 'base' and b[0]['copy_only'] == 1
    assert not any(k.startswith('C:\\SQL') for k in c.fs)              # fichiers de l'invité supprimés
    assert all(k[0] == 'sqlj-u-sql' for k in base.blobs)
    inv = c.scripts[0][1]
    assert inv == {'days': sq.ETRANGERS_JOURS}
    _tour(c)
    _tour(c)
    b = db.q('SELECT * FROM sql_backup ORDER BY finished')
    assert [x['kind'] for x in b] == ['base', 'journal', 'journal'] and len({x['chain_id'] for x in b}) == 1
    e = sq.etat('u-sql')
    v = next(d for d in e['databases'] if d['database'] == 'ventes')
    assert v['decision'] == 'journal' and v['rpo_s'] is not None and len(v['windows']) == 1
    # restauration dans une nouvelle base à une heure entre les deux journaux
    at = (b[1]['finished'] + b[2]['finished']) // 2
    with pytest.raises(sq.SqlError, match='nouveau nom'):
        sq.valider_restauration({'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': at,
                                 'new_name': 'ventes'})
    with pytest.raises(sq.SqlError, match='recopier'):
        sq.valider_restauration({'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': at,
                                 'replace': True, 'confirm': 'Ventes'})
    v = sq.valider_restauration({'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': at,
                                 'new_name': 'ventes_hier'})
    assert v['plan']['logs'] == [b[1]['id'], b[2]['id']] and v['plan']['stopat'] == sq.local_de(at, 60)
    res = _restaurer(c, v)
    assert res['ok'] and res['database'] == 'ventes_hier'
    body, p = next(x for x in c.scripts if 'FILELISTONLY' in x[0])
    assert 'STOPAT = @t' in body and p['stopat'] == v['plan']['stopat'] and p['target'] == 'ventes_hier'
    assert [s['kind'] for s in p['steps']] == ['base', 'journal', 'journal'] and not p['replace']
    assert not any(k.startswith('C:\\SQL') for k in c.fs)


def _restaurer(c, v):
    import kastel.sqllogs as mod
    mod_ouvrir = mod._ouvrir
    mod._ouvrir = lambda u, s: ({}, c, types.SimpleNamespace(name='sql-01'), ('svc-sql', 'x'))
    try:
        return sq.run_restauration(Ctx(v))
    finally:
        mod._ouvrir = mod_ouvrir


def test_remplacement_dernier_journal_norecovery_catalogue_avant(base):
    """Remplacer : dernier journal WITH NORECOVERY (base en restauration, rien ne se perd), catalogué dans la chaîne
    avant le RESTORE ; s'il échoue, la base est rouverte et rien n'est remplacé."""
    c = SqlFactice()
    _tour(c)
    _tour(c)
    b = db.q('SELECT * FROM sql_backup ORDER BY finished')
    q = {'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': b[-1]['finished'],
         'replace': True, 'confirm': 'ventes'}
    res = _restaurer(c, sq.valider_restauration(q))
    assert res['ok']
    corps = [x[0] for x in c.scripts]
    i_fin = next(i for i, x in enumerate(c.scripts) if any(it.get('tail') for g in x[1].get('instances', [])
                                                          if isinstance(g, dict) for it in g.get('items', [])))
    i_rest = next(i for i, x in enumerate(corps) if 'FILELISTONLY' in x)
    assert i_fin < i_rest and 'WITH NORECOVERY, CHECKSUM' in corps[i_fin]
    b2 = db.q('SELECT * FROM sql_backup ORDER BY finished')
    assert len(b2) == len(b) + 1 and b2[-1]['kind'] == 'journal' and b2[-1]['chain_id'] == b[-1]['chain_id']
    assert any(a['action'] == 'sql.restauree' for a in db.q(f'SELECT action FROM {AUDIT}'))
    # dernier journal refusé : réouverture, pas de RESTORE, échec audité
    c2 = SqlFactice(echec_fin=True)
    c2.lsn, c2.last_log_backup_lsn = c.lsn, c.last_log_backup_lsn
    with pytest.raises(sq.SqlError, match='dernier journal'):
        _restaurer(c2, sq.valider_restauration(q))
    assert not any('FILELISTONLY' in x[0] for x in c2.scripts) and any('WITH RECOVERY' in x[0] and 'FILELISTONLY'
                                                                        not in x[0] for x in c2.scripts)
    assert any(a['action'] == 'sql.restauration.echec' for a in db.q(f'SELECT action FROM {AUDIT}'))


def test_grosse_sortie_et_sortie_illisible(base):
    """Sortie de plus de 4 000 caractères lue entière ; sortie illisible : dossier de travail nettoyé quand même
    (recalculé depuis le tag), base suivante repoussée d'une heure."""
    c = SqlFactice(morceau=4)                                         # des centaines de morceaux
    r = _tour(c)
    assert r['done'] == 1 and json.loads(db.one('SELECT parts FROM sql_backup')['parts'])[-1]['n'] > 100
    db.x('DELETE FROM sql_backup')
    db.x('DELETE FROM sql_chain')
    c = SqlFactice(sortie='{"instances": [{"instance": "MSSQLSERVER", "backups": [{"tronq')
    r = _tour(c)
    assert r['done'] == 0 and 'illisible' in r['errors'][0]
    assert db.one("SELECT base_failed FROM sql_state WHERE database='ventes'")['base_failed']
    assert not any(k.startswith('C:\\SQL') for k in c.fs) and c.nettoyages
    n = len(c.scripts)
    r = _tour(c)                                                      # base en échec il y a moins d'une heure
    assert not any('BACKUP DATABASE @db' in x[0] and x[1].get('instances') for x in c.scripts[n:]
                   if 'kastel-[0-9a-f]{12}' not in x[0] and 'sys.database_recovery_status' not in x[0])


def test_chaine_rompue_et_autre_outil(base):
    c = SqlFactice()
    _tour(c)
    _tour(c)
    c.last_log_backup_lsn = '99999'                                   # BACKUP LOG fait ailleurs (ou vers NUL)
    _tour(c)
    st = db.one("SELECT * FROM sql_state WHERE database='ventes'")
    assert st['decision'] == 'base' and st['reason'].startswith('chaîne rompue')
    assert db.one("SELECT COUNT(*) n FROM sql_chain WHERE state='active'")['n'] == 1
    assert any('chaîne rompue' in a['message'] for a in db.q('SELECT message FROM alert'))
    c.foreign = [{'database': 'ventes', 'type': 'L', 'name': 'Plan de maintenance', 'user': 'agent',
                  'finished': '2026-12-28T03:00:00', 'last_lsn': '5'}]
    n = len(db.q('SELECT * FROM sql_backup'))
    r = _tour(c)
    assert r['done'] == 0 and len(db.q('SELECT * FROM sql_backup')) == n
    st = db.one("SELECT * FROM sql_state WHERE database='ventes'")
    assert st['decision'] == 'aucune' and 'Plan de maintenance' in st['foreign_tool']
    assert any('refusée' in a['message'] for a in db.q('SELECT message FROM alert'))


def test_compte_de_l_usage_sql_seulement(base, monkeypatch):
    """La VM sans identifiant (SLA non partagé) n'a aucun compte : la session échoue sans rien envoyer."""
    from kastel import vsphere

    class VC:
        def vm_by_uuid(self, u):
            return types.SimpleNamespace(name='app-01', runtime=types.SimpleNamespace(powerState='poweredOn'),
                                         guest=types.SimpleNamespace(guestFamily='windowsGuest',
                                                                     toolsRunningStatus='guestToolsRunning'),
                                         config=types.SimpleNamespace(instanceUuid=u))

        def guest_auth(self, u, p):
            raise AssertionError('aucun compte ne doit partir')

        def close(self):
            pass
    monkeypatch.setattr(vsphere, 'open_vc', lambda vc_id=None: VC())
    with pytest.raises(sq.SqlError, match='aucun identifiant invité Windows'):
        sq._ouvrir('u-autre', db.one("SELECT * FROM sla WHERE id='l1'"))


def test_planificateur(base, monkeypatch):
    sids = sq.tick(1000.0)
    assert len(sids) == 2 and all(jobs.active_for('sql:' + u) for u in ('u-sql', 'u-autre'))
    assert sq.tick(1001.0) == []                                       # déjà en attente
    db.x("UPDATE session SET state='réussie'")
    db.x("INSERT INTO sql_vm(vm_uuid, last_run) VALUES('u-sql', 1000)")
    jobs.submit('sauvegarde', 'u-autre', 'app-01', 'essai', {})        # VM en cours de sauvegarde : attend
    assert sq.tick(1300.0) == []
    db.x("UPDATE session SET state='réussie'")
    assert len(sq.tick(1000.0 + 15 * 60)) == 2


def test_api_sql(base, monkeypatch):

    role = {'r': 'operator'}
    simuler(monkeypatch, role)
    api = navigateur()
    c = SqlFactice()
    _tour(c)
    _tour(c)
    b = db.q('SELECT * FROM sql_backup ORDER BY finished')
    lst = api.get('/api/v1/sql/vms').json()
    assert {x['name'] for x in lst} == {'sql-01', 'app-01'}
    d = api.get('/api/v1/sql/vms/u-sql').json()
    assert d['enabled'] and d['minutes'] == 15
    q = {'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': b[-1]['finished'],
         'new_name': 'ventes_copie'}
    p = api.post('/api/v1/sql/restore/plan', json=q).json()
    assert p['logs'] == 1 and p['target'] == 'ventes_copie'
    r = api.post('/api/v1/sql/restore', json={**q, 'replace': True, 'confirm': 'ventes'})
    assert r.status_code == 403                                        # remplacer : administrateur
    assert api.post('/api/v1/sql/restore', json=q).json()['session']
    role['r'] = 'reader'
    assert api.post('/api/v1/sql/vms/u-sql/run').status_code == 403


def test_verrous_et_droits_de_restauration(base, monkeypatch):
    """Une restauration bloque les journaux et la rétention de sa source et de sa cible ; restaurer dans une autre VM
    demande l'administrateur ; une erreur 422 ne renvoie jamais la valeur reçue."""

    c = SqlFactice()
    _tour(c)
    b = db.q('SELECT * FROM sql_backup ORDER BY finished')
    q = {'vm_uuid': 'u-sql', 'instance': 'MSSQLSERVER', 'database': 'ventes', 'at': b[-1]['finished'],
         'new_name': 'copie', 'target_vm_uuid': 'u-autre'}
    sid = sq.submit_restauration(q, 'essai')
    assert sq.occupee('u-sql') and sq.occupee('u-autre')            # source et cible
    assert sq.tick(10 ** 10) == []
    with pytest.raises(sq.SqlError, match='restauration SQL en cours'):
        sq.submit_now('u-sql', 'essai')
    with pytest.raises(sq.SqlError, match='source'):
        sq.submit_restauration({**q, 'new_name': 'copie2'}, 'essai')
    db.x("UPDATE session SET state='réussie' WHERE id=?", (sid,))
    role = {'r': 'operator'}
    simuler(monkeypatch, role)
    api = navigateur()
    assert api.post('/api/v1/sql/restore', json=q).status_code == 403
    assert api.post('/api/v1/sql/restore', json={**q, 'target_vm_uuid': None}).status_code == 200
    r = api.post('/api/v1/guest-credentials', json={'name': 'x', 'os_kind': 'windows', 'username': 'u',
                                                    'usages': ['sql'], 'password': 'S' * 5000})
    assert r.status_code in (403, 422) and 'SSSS' not in r.text
    role['r'] = 'admin'
    r = api.post('/api/v1/guest-credentials', json={'name': 'x', 'os_kind': 'windows', 'username': 'u',
                                                    'usages': ['sql'], 'password': 'S' * 5000})
    assert r.status_code == 422 and 'SSSS' not in r.text


def test_purge_du_dossier_de_travail(tmp_path, monkeypatch):
    from kastel import config
    monkeypatch.setattr(config, 'TRAVAIL', str(tmp_path))
    (tmp_path / '.sql-abc').write_bytes(b'morceau en clair')
    (tmp_path / 'autre').write_bytes(b'x')
    assert sq.purger_travail() == 1 and sorted(p.name for p in tmp_path.iterdir()) == ['autre']

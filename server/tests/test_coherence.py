"""Cohérence applicative des sauvegardes de VM (coherence.py, backup._snapshot_coherent).

Données réelles (tests/data) : manifestes VSS déposés par VMware Tools 12 dans le dossier des snapshots d'une VM
Windows Server 2025 avec SQL Server 2025 Express (snapshot quiescé VSS copie, puis VSS complète après création d'une
base en mode de récupération FULL), nom d'hôte remplacé par WIN-ESSAI, manifeste du System Writer (3 Mo) retiré ;
sortie de « vssadmin list writers » de la même VM (Windows en français)."""
import io
import json
import os
import types
import zipfile

import pytest

from kastel import coherence

DATA = os.path.join(os.path.dirname(__file__), 'data')


def lire(nom: str, mode: str = 'rb'):
    with open(os.path.join(DATA, nom), mode) as f:
        return f.read()


COPIE = lire('vss-manifest-copie.zip')
COMPLETE = lire('vss-manifest-complete.zip')
VSSADMIN = lire('vssadmin-fr.txt', 'r')
SQL_ID = 'a65faa63-5ea8-4ebc-9dbd-a0c4db26912a'


# ------------------------------------------------------------------------------------------- manifeste VSS
def test_manifeste_copie_reel():
    m = coherence.parse_manifest(COPIE)
    assert m['bcd'] and m['app']
    assert m['backup_type'] == 'copy'
    assert 'backup.xml' in m['files']
    noms = [w['name'] for w in m['writers']]
    # aucun writer au nom vide, aucun GUID affiché à la place d'un nom
    assert all(noms) and not any(coherence._GUID.fullmatch(n) for n in noms)
    assert noms == sorted(noms, key=str.lower)
    assert {'ASR Writer', 'COM+ REGDB Writer', 'Performance Counters Writer', 'Registry Writer', 'SqlServerWriter',
            'Shadow Copy Optimization Writer', 'System Writer', 'Task Scheduler Writer', 'VSS Metadata Store Writer',
            'WMI Writer'} == set(noms)
    sql = next(w for w in m['writers'] if w['id'] == SQL_ID)
    assert sql['instance'] == 'Microsoft SQL Server 2025:SQLWriter'
    assert sql['data_source'] == 'TRANSACTION_DB' and sql['usage'] == 'USER_DATA'
    assert sql['components'] == ['WIN-ESSAI\\SQLEXPRESS\\master', 'WIN-ESSAI\\SQLEXPRESS\\model',
                                 'WIN-ESSAI\\SQLEXPRESS\\msdb']
    assert not sql['stamped']           # copie : SQL Server n'enregistre pas la sauvegarde
    # System Writer : manifeste retiré du jeu d'essai, nommé par la table des writers de Windows
    assert next(w for w in m['writers'] if w['id'] == 'e8132975-6f93-4464-a53e-1050253ae220')['name'] == 'System Writer'
    # writer sans composant sélectionné (présent seulement par son manifeste)
    assert next(w for w in m['writers'] if w['name'] == 'Shadow Copy Optimization Writer')['components'] == []


def test_manifeste_complet_reel():
    m = coherence.parse_manifest(COMPLETE)
    assert m['backup_type'] == 'full' and m['app']
    sql = next(w for w in m['writers'] if w['id'] == SQL_ID)
    assert sql['stamped']               # complète : backupStamp posé par SQL Server sur chaque base
    assert coherence.sql_databases(m['writers']) == ['WIN-ESSAI/SQLEXPRESS/master', 'WIN-ESSAI/SQLEXPRESS/model',
                                                     'WIN-ESSAI/SQLEXPRESS/msdb', 'WIN-ESSAI/SQLEXPRESS/kastel_essai']
    assert sorted({a for a in (coherence.application_of(w['name']) for w in m['writers']) if a}) == ['SQL Server']


def _zip(files: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


def test_manifeste_systeme_de_fichiers():
    """Quiescence sans writer : seul le document des composants (niveau « système de fichiers »)."""
    with zipfile.ZipFile(io.BytesIO(COPIE)) as z:
        bcd = z.read('backup.xml')
    m = coherence.parse_manifest(_zip({'backup.xml': bcd}))
    assert m['bcd'] and not m['app']
    assert coherence.level(True, True, True, m, False) == ('système de fichiers', 'vss-fs')


def test_manifeste_encodages_et_echec():
    """UTF-16 avec marque d'ordre et UTF-8 acceptés ; composant backupSucceeded="no" → writer en échec."""
    bcd = ('<BACKUP_COMPONENTS xmlns="x-schema:#VssComponentMetadata" backupType="full">'
           '<WRITER_COMPONENTS writerId="{A65FAA63-5EA8-4EBC-9DBD-A0C4DB26912A}">'
           '<COMPONENT logicalPath="H\\I" componentName="db" backupSucceeded="no"/></WRITER_COMPONENTS>'
           '</BACKUP_COMPONENTS>')
    wm = ('<?xml version="1.0"?><WRITER_METADATA xmlns="x-schema:#VssWriterMetadataInfo"><IDENTIFICATION '
          'writerId="A65FAA63-5EA8-4EBC-9DBD-A0C4DB26912A" friendlyName="SqlServerWriter"/></WRITER_METADATA>')
    m = coherence.parse_manifest(_zip({'backup.xml': '\ufeff'.encode('utf-16-le') + bcd.encode('utf-16-le'),
                                       'writer1.xml': wm.encode('utf-8'), 'notes.txt': b'x', 'casse.xml': b'<a'}))
    assert m['backup_type'] == 'full'
    assert m['writers'] == [{'id': SQL_ID, 'name': 'SqlServerWriter', 'instance': None, 'usage': None,
                             'data_source': None, 'components': ['H\\I\\db'], 'succeeded': False, 'stamped': False}]


def test_manifeste_writer_sans_identifiant_ignore():
    """Un manifeste de writer sans writerId ne produit plus de writer au nom vide."""
    wm = '<WRITER_METADATA xmlns="x-schema:#VssWriterMetadataInfo"><IDENTIFICATION friendlyName=""/></WRITER_METADATA>'
    m = coherence.parse_manifest(_zip({'writer1.xml': wm.encode('utf-16-le')}))
    assert m['writers'] == [] and not m['app']


# ------------------------------------------------------------------------------------------- vssadmin
def test_vssadmin_reel_fr():
    ws = coherence.parse_vssadmin(VSSADMIN)
    assert len(ws) == 10
    assert not any(w['failed'] for w in ws)
    sql = next(w for w in ws if w['name'] == 'SqlServerWriter')
    assert sql == {'name': 'SqlServerWriter', 'id': SQL_ID, 'state_code': 1, 'state': 'Stable',
                   'last_error': 'Aucune erreur', 'failed': False}


def test_vssadmin_writer_en_echec():
    """Même sortie réelle, état du writer SQL passé en échec (VSS_WS_FAILED_AT_FREEZE, code 9 de vssadmin)."""
    bloc = VSSADMIN.split("Nom du rédacteur : 'SqlServerWriter'")[1].split('\n\n')[0]
    faux = bloc.replace('[1] Stable', '[9] Échec').replace('Aucune erreur', 'Erreur non renouvelable')
    ws = coherence.parse_vssadmin(VSSADMIN.replace(bloc, faux))
    bad = [w['name'] for w in ws if w['failed']]
    assert bad == ['SqlServerWriter']
    # dernière erreur seule (état stable) : en échec aussi
    ws = coherence.parse_vssadmin(VSSADMIN.replace(bloc, bloc.replace('Aucune erreur', 'Erreur temporaire')))
    assert [w['name'] for w in ws if w['failed']] == ['SqlServerWriter']


def test_vssadmin_anglais():
    txt = ("Writer name: 'SqlServerWriter'\n   Writer Id: {a65faa63-5ea8-4ebc-9dbd-a0c4db26912a}\n"
           "   Writer Instance Id: {c529d86e-4891-4c86-9449-54d8380c7a8e}\n   State: [1] Stable\n   Last error: No error\n")
    assert coherence.parse_vssadmin(txt)[0]['failed'] is False


# ------------------------------------------------------------------------------------------- niveau, options
@pytest.mark.parametrize('on, q, win, app, pre, attendu', [
    (False, False, True, True, False, ('arrêt', 'aucune')),
    (True, False, True, True, True, ('brute', 'aucune')),
    (True, True, True, True, False, ('applicative', 'vss')),
    (True, True, True, False, False, ('système de fichiers', 'vss-fs')),
    (True, True, False, False, False, ('système de fichiers', 'fsfreeze')),
    (True, True, False, False, True, ('applicative', 'scripts')),
    # Windows sans writer (disk.EnableUUID à FALSE, essai réel) : le script pré réussi ne prouve rien
    (True, True, True, False, True, ('système de fichiers', 'vss-fs')),
])
def test_niveau(on, q, win, app, pre, attendu):
    assert coherence.level(on, q, win, {'app': app}, pre) == attendu


def test_options_et_ancienne_case():
    assert coherence.options(None) == {**coherence.DEFAULT, 'guest_shared': False}
    # compte du SLA : partagé seulement s'il est coché (les SLA antérieurs sont migrés une fois, db.py)
    assert coherence.options({'guest_processing': '{"guest_user_linux": "root"}'})['guest_shared'] is False
    assert coherence.options({'guest_processing': '{"guest_user_linux": "root", "guest_shared": true}'})[
        'guest_shared'] is True
    assert coherence.options({'guest_processing': '{"guest_user_linux": "root", "guest_shared": false}'})[
        'guest_shared'] is False
    assert coherence.options({'quiesce': 0, 'guest_processing': '{}'})['app_consistency'] == 'disabled'
    assert coherence.options({'quiesce': 0, 'guest_processing': '{"app_consistency": "required"}'})[
        'app_consistency'] == 'required'
    assert 'inconnu' not in coherence.options({'guest_processing': '{"inconnu": 1}'})


def test_validation():
    o = coherence.validate({'vss_type': 'full', 'truncate_sql': True, 'pre_script_windows': 'a\r\nb'})
    assert o['truncate_sql'] and o['pre_script_windows'] == 'a\nb'
    assert coherence.validate({'quiesce': False})['app_consistency'] == 'disabled'
    assert coherence.validate({'quiesce': True}, {'app_consistency': 'disabled'})['app_consistency'] == 'preferred'
    for bad in ({'app_consistency': 'souvent'}, {'vss_type': 'diff'}, {'script_failure': 'ignore'},
                {'quiesce_timeout_min': 4}, {'script_timeout_s': 3601}, {'quiesce_timeout_min': 'x'},
                {'truncate_sql': True}, {'truncate_sql': True, 'vss_type': 'full', 'app_consistency': 'disabled'},
                {'pre_script_linux': 'x' * (65 * 1024)}, {'post_script_linux': 'a\x00b'},
                {'guest_user_windows': 'a b'}, {'guest_user_linux': 'x' * 105}):
        with pytest.raises(coherence.CoherenceError):
            coherence.validate(bad)
    assert coherence.validate({'guest_user_windows': r'WIN\Administrateur'})['guest_user_windows'] == r'WIN\Administrateur'


def test_tools_et_enable_uuid():
    assert coherence.tools_check('guestToolsCurrent', 'guestToolsRunning', 12448, True)['ok']
    assert coherence.tools_check('guestToolsUnmanaged', 'guestToolsRunning', 0, False)['ex']
    t = coherence.tools_check('guestToolsCurrent', 'guestToolsNotRunning', 12448, True)
    assert not t['ok'] and t['level'] == 'error'
    assert coherence.tools_check('guestToolsNeedUpgrade', 'guestToolsRunning', 9000, True)['level'] == 'warning'
    assert coherence.enable_uuid({'disk.EnableUUID': 'TRUE'})
    assert not coherence.enable_uuid({'disk.EnableUUID': 'FALSE'}) and not coherence.enable_uuid({})


def test_quiesce_spec():
    gp = coherence.validate({'vss_type': 'full', 'app_consistency': 'required', 'quiesce_timeout_min': 20})
    s = coherence.quiesce_spec(gp, True)
    assert s.vssBackupType == 1 and s.vssBackupContext == 'ctx_backup' and s.timeout == 20
    s = coherence.quiesce_spec(coherence.validate({}), True)
    assert s.vssBackupType == 5 and s.vssBackupContext == 'ctx_auto'
    assert not hasattr(coherence.quiesce_spec(gp, False), 'vssBackupType')


def test_resultat_sql():
    out = '{"instances":{"instance":"SQLEXPRESS","databases":{"name":"b","recovery":"FULL","truncated":true,"error":null},"error":null}}'
    r = coherence.parse_sql_result('bruit\n' + out)
    assert r['errors'] == [] and r['instances'][0]['databases'][0]['truncated']
    r = coherence.parse_sql_result('{"instances":[{"instance":"I","databases":[{"name":"b","error":"refus"}],"error":null}]}')
    assert r['errors'] == ['I/b : refus']
    assert coherence.parse_sql_result('{"instances":[]}')['errors'] == ['aucune instance SQL Server dans la VM']
    assert coherence.parse_sql_result('rien')['errors'][0].startswith('sortie illisible')


def test_resume():
    m = coherence.parse_manifest(COMPLETE)
    det = {'level': 'applicative', 'method': 'vss', 'vss_type': 'full', 'quiesced': True, 'windows': True,
           'backup_type_seen': m['backup_type'], 'writers': m['writers']}
    s = coherence.summary(det)
    assert s.startswith('cohérence applicative ; méthode vss ; VSS full ; writers : ASR Writer')
    assert 'SqlServerWriter' in s and ', ,' not in s


# ------------------------------------------------------------------------------------------- session (factice)
SQL_OUT = json.dumps({'instances': [{'instance': 'SQLEXPRESS', 'error': None, 'databases': [
    {'name': 'kastel_essai', 'recovery': 'FULL', 'truncated': True, 'log_used_before': 77.9, 'log_used_after': 77.9,
     'log_active_mb_before': 54.6, 'log_active_mb_after': 0.07,
     'last_backup': {'finished': '2026-12-26T17:00:00', 'type': 'D', 'is_snapshot': True, 'is_copy_only': False},
     'error': None},
    {'name': 'simple_db', 'recovery': 'SIMPLE', 'truncated': False, 'log_used_before': 5.0, 'log_used_after': 5.0,
     'last_backup': None, 'error': None}]}]})


class Ctx:
    def __init__(self):
        self.lines = []

    def log(self, m):
        self.lines.append(m)

    def check(self):
        pass


class Snap:
    _moId = 'snapshot-1'


class Conn:
    """vCenter factice : snapshot quiescé dont le manifeste est celui d'un vrai snapshot."""

    def __init__(self, manifest=COMPLETE, quiesced=True, refuse_quiesce=False, script_rc=0):
        self.manifest, self.quiesced, self.refuse, self.rc = manifest, quiesced, refuse_quiesce, script_rc
        self.calls, self.removed, self.files = [], [], {}

    def guest_auth(self, user, pw):
        return (user, pw)

    def snapshot(self, vm, name, quiesce):
        self.calls.append(('snapshot', quiesce))
        return Snap()

    def snapshot_ex(self, vm, name, spec):
        self.calls.append(('snapshot_ex', spec.vssBackupType if hasattr(spec, 'vssBackupType') else None))
        if self.refuse:
            from kastel import vsphere
            raise vsphere.VsphereError('quiescence refusée par VMware Tools')
        return Snap()

    def snapshot_tree(self, vm, snap):
        return types.SimpleNamespace(quiesced=self.quiesced, backupManifest='vm-vss_manifests7.zip'
                                     if self.manifest else None)

    def datastore_get(self, vm, path):
        self.calls.append(('get', path))
        return self.manifest

    def remove_snapshot(self, snap):
        self.removed.append(snap)

    # opérations invitées (scripts, vssadmin)
    def guest_upload(self, vm, auth, path, data):
        self.files[path] = data

    def guest_run(self, vm, auth, prog, args, timeout, kill_on_timeout):
        import re
        self.calls.append(('run', args))
        base = re.search(r'((?:C:\\Windows\\Temp\\|/tmp/)kastel-[0-9a-f]{8})', args).group(1)
        body = self.files.get(base + '.ps1') or self.files.get(base + '.sh') or b''
        vss = b'vssadmin' in body
        if b'BACKUP LOG' in body:
            self.files[base + '.out'] = SQL_OUT.encode()
            return 0
        self.files[base + '.out'] = VSSADMIN.encode('utf-16') if vss else b'ok'
        return 0 if vss else self.rc

    def guest_download(self, vm, auth, path):
        return self.files.get(path, b'')

    def guest_delete(self, vm, auth, path):
        self.files.pop(path, None)


def vm(windows=True, uuid='TRUE', on=True):
    extra = [types.SimpleNamespace(key='disk.EnableUUID', value=uuid)] if uuid else []
    return types.SimpleNamespace(
        name='vm-essai', runtime=types.SimpleNamespace(powerState='poweredOn' if on else 'poweredOff'),
        guest=types.SimpleNamespace(guestFamily='windowsGuest' if windows else 'linuxGuest',
                                    toolsVersionStatus2='guestToolsCurrent', toolsRunningStatus='guestToolsRunning',
                                    toolsVersion='12448'),
        config=types.SimpleNamespace(extraConfig=extra, guestId='windows2022srvNext_64Guest' if windows else 'rhel9_64Guest',
                                     files=types.SimpleNamespace(snapshotDirectory='[ds] vm-essai/')))


def sla(fresh_db, **gp):
    from kastel import db
    if any(gp.get(f'guest_user_{k}') for k in ('windows', 'linux')):
        gp.setdefault('guest_shared', True)          # compte du SLA envoyé aux VM (case cochée)
    s = {'id': 'l-essai', 'quiesce': 1, 'guest_processing': json.dumps(coherence.validate(gp))}
    for kind in ('windows', 'linux'):
        if gp.get(f'guest_user_{kind}'):
            db.write_secret(coherence.secret_key(s['id'], kind), 'secret')
    return s


def run(c, v, s):
    from kastel import backup
    ctx = Ctx()
    det, snap = backup._snapshot_coherent(ctx, c, v, s, coherence.options(s), 'kastel-p1')
    return det, ctx


def alertes(fresh_db):
    return [a['message'] for a in fresh_db.q('SELECT message FROM alert ORDER BY id')]


def test_session_windows_complete(fresh_db):
    c = Conn()
    s = sla(fresh_db, vss_type='full', app_consistency='required', guest_user_windows='Administrateur')
    det, ctx = run(c, vm(), s)
    assert det['level'] == 'applicative' and det['method'] == 'vss'
    assert det['backup_type_seen'] == 'full' and det['applications'] == ['SQL Server']
    assert 'WIN-ESSAI/SQLEXPRESS/kastel_essai' in det['sql_databases']
    assert ('snapshot_ex', 1) in c.calls and ('get', '[ds] vm-essai/vm-vss_manifests7.zip') in c.calls
    assert {x['id']: x['ok'] for x in det['checks']} == {'tools': True, 'enable_uuid': True, 'writers': True}
    assert det['writers_failed'] == [] and not alertes(fresh_db)
    assert not c.files                  # fichiers temporaires de l'invité supprimés


def test_session_enable_uuid_absent_alerte(fresh_db):
    det, _ = run(Conn(manifest=COPIE), vm(uuid='FALSE'), sla(fresh_db))
    assert det['level'] == 'applicative'
    assert any('disk.EnableUUID' in a for a in alertes(fresh_db))


def test_session_enable_uuid_exigee(fresh_db):
    with pytest.raises(RuntimeError, match='exigée : disk.EnableUUID'):
        run(Conn(), vm(uuid=None), sla(fresh_db, app_consistency='required'))


def test_session_repli_preferee(fresh_db):
    """Quiescence refusée en mode préféré : snapshot sans quiescence, niveau brute, alertes."""
    c = Conn(refuse_quiesce=True)
    det, ctx = run(c, vm(), sla(fresh_db))
    assert det['level'] == 'brute' and ('snapshot', False) in c.calls
    a = alertes(fresh_db)
    assert any('quiescence VMware Tools impossible' in x for x in a)
    assert any("cohérence brute au lieu d'applicative" in x for x in a)


def test_session_exigee_niveau_fs(fresh_db):
    """Mode exigé, manifeste réduit au document des composants : échec, snapshot supprimé."""
    with zipfile.ZipFile(io.BytesIO(COPIE)) as z:
        fs = _zip({'backup.xml': z.read('backup.xml')})
    c = Conn(manifest=fs)
    with pytest.raises(RuntimeError, match='système de fichiers au lieu d'):
        run(c, vm(), sla(fresh_db, app_consistency='required'))
    assert c.removed


def test_session_linux_scripts(fresh_db):
    c = Conn(manifest=None)
    s = sla(fresh_db, guest_user_linux='root', pre_script_linux='sync', post_script_linux='true')
    det, ctx = run(c, vm(windows=False, uuid=None), s)
    assert det['level'] == 'applicative' and det['method'] == 'scripts'
    assert [x['label'] for x in det['scripts']] == ['script pré', 'script post']
    assert all(x['rc'] == 0 for x in det['scripts'])


def test_session_script_echec_alerte(fresh_db):
    c = Conn(manifest=None, script_rc=3)
    s = sla(fresh_db, guest_user_linux='root', pre_script_linux='exit 3', script_failure='alert')
    det, _ = run(c, vm(windows=False, uuid=None), s)
    assert det['scripts'][0]['rc'] == 3 and det['level'] == 'système de fichiers'
    assert any('script pré : code retour 3' in a for a in alertes(fresh_db))


def test_session_script_echec_bloquant(fresh_db):
    c = Conn(manifest=None, script_rc=3)
    s = sla(fresh_db, guest_user_linux='root', pre_script_linux='exit 3')
    with pytest.raises(RuntimeError, match='script pré : code retour 3'):
        run(c, vm(windows=False, uuid=None), s)
    assert not any(x[0].startswith('snapshot') for x in c.calls)


def test_session_vm_eteinte(fresh_db):
    det, _ = run(Conn(), vm(on=False), sla(fresh_db, app_consistency='required'))
    assert det['level'] == 'arrêt' and not alertes(fresh_db)


def _truncate(fresh_db, det, **gp):
    from kastel import backup
    c = Conn()
    s = sla(fresh_db, **gp)
    ctx, manifest = Ctx(), {}
    backup._truncate_sql(ctx, c, vm(), s, coherence.options(s), det, 'p1', manifest, 'vm-uuid')
    return det['sql_truncation'], manifest, ctx


def test_troncature_sql_vss_complete(fresh_db):
    det = {'windows': True, 'level': 'applicative', 'applications': ['SQL Server'], 'backup_type_seen': 'full'}
    t, manifest, ctx = _truncate(fresh_db, det, vss_type='full', truncate_sql=True, guest_user_windows='Administrateur')
    assert t['done'] and t['errors'] == [] and manifest['consistency_detail'] is det
    dbs = {d['name']: d for d in t['instances'][0]['databases']}
    assert dbs['kastel_essai']['truncated'] and not dbs['simple_db']['truncated']
    # mesure réelle (SQL Server 2025 Express) : journal dans un seul VLF de 64 Mo, occupation des VLF inchangée, partie
    # active vidée
    assert any('SQLEXPRESS/kastel_essai (FULL) : journal tronqué, journal actif 54.6 Mo → 0.07 Mo, journal utilisé '
               '77.9 % → 77.9 %' in x for x in ctx.lines)
    assert not alertes(fresh_db)


def test_troncature_sql_refusee_en_copie(fresh_db):
    """VSS copie faite (manifeste) : aucune troncature, alerte (l'application n'a pas enregistré la sauvegarde)."""
    det = {'windows': True, 'level': 'applicative', 'applications': ['SQL Server'], 'backup_type_seen': 'copy'}
    t, _, _ = _truncate(fresh_db, det, vss_type='full', truncate_sql=True, guest_user_windows='Administrateur')
    assert not t['done'] and 'VSS copy' in t['skipped']
    assert any('journaux non tronqués' in a for a in alertes(fresh_db))


def test_troncature_sql_sans_writer_ni_compte(fresh_db):
    det = {'windows': True, 'level': 'système de fichiers', 'applications': [], 'backup_type_seen': 'full'}
    t, _, _ = _truncate(fresh_db, det, vss_type='full', truncate_sql=True)
    assert 'writer SQL Server absent' in t['skipped']
    det = {'windows': True, 'level': 'applicative', 'applications': ['SQL Server'], 'backup_type_seen': 'full'}
    t, _, _ = _truncate(fresh_db, det, vss_type='full', truncate_sql=True)
    assert 'aucun identifiant invité Windows lié à la VM' in t['skipped']


def test_troncature_exige_vss_complete():
    with pytest.raises(coherence.CoherenceError, match='VSS complète'):
        coherence.validate({'truncate_sql': True, 'vss_type': 'copy'})


def test_session_windows_enable_uuid_false_script_pre(fresh_db):
    """Essai réel du 2026-12-26 : disk.EnableUUID à FALSE, script pré réussi, manifeste réduit à backup.xml →
    système de fichiers (et non « applicative, scripts »), alerte."""
    with zipfile.ZipFile(io.BytesIO(COPIE)) as z:
        fs = _zip({'backup.xml': z.read('backup.xml')})
    c = Conn(manifest=fs)
    s = sla(fresh_db, guest_user_windows='Administrateur', pre_script_windows='exit 0')
    det, _ = run(c, vm(uuid='FALSE'), s)
    assert (det['level'], det['method']) == ('système de fichiers', 'vss-fs')
    a = alertes(fresh_db)
    assert any('disk.EnableUUID' in x for x in a) and any("système de fichiers au lieu d'applicative" in x for x in a)


def test_migration_du_compte_partage(fresh_db):
    """Les SLA antérieurs aux identifiants par VM gardent l'envoi de leur compte (écrit une fois) ; un SLA créé ensuite
    ne le partage que si la case est cochée."""
    from kastel import db
    db.x("DELETE FROM setting WHERE k='migration-compte-partage'")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1','depot','nfs','192.0.2.40','/d',1)")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created, guest_processing) "
         "VALUES('ancien', 'ancien', 24, 7, 0, 'r1', 1, '{\"guest_user_windows\": \"svc\"}')")
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created, guest_processing) "
         "VALUES('vide', 'vide', 24, 7, 0, 'r1', 1, '{}')")
    db.init()
    assert coherence.options(db.one("SELECT * FROM sla WHERE id='ancien'"))['guest_shared'] is True
    assert coherence.options(db.one("SELECT * FROM sla WHERE id='vide'"))['guest_shared'] is False
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created, guest_processing) "
         "VALUES('neuf', 'neuf', 24, 7, 0, 'r1', 1, '{\"guest_user_windows\": \"svc\"}')")
    db.init()                                          # déjà migré : un SLA neuf n'est pas partagé d'office
    assert coherence.options(db.one("SELECT * FROM sla WHERE id='neuf'"))['guest_shared'] is False


def test_systeme_declare_par_l_invite_ignore():
    """guestFamily vient des VMware Tools (l'invité) : un système qui contredit le guestId de vCenter ne reçoit rien."""
    lin = types.SimpleNamespace(config=types.SimpleNamespace(guestId='rhel9_64Guest'))
    win = types.SimpleNamespace(config=types.SimpleNamespace(guestId='windows2022srvNext_64Guest'))
    assert coherence.systeme_coherent(lin, False) and not coherence.systeme_coherent(lin, True)
    assert coherence.systeme_coherent(win, True) and not coherence.systeme_coherent(win, False)
    assert coherence.systeme_coherent(types.SimpleNamespace(config=types.SimpleNamespace(guestId='otherGuest64')), True)

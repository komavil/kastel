"""Sauvegarde de l'application (.kbak v1, norme commune des applis) : format octet pour octet, aller-retour de tout
l'état (base, secrets rechiffrés sur une « appliance neuve », fichiers de /etc/kastel), API d'administration,
assistant de premier démarrage, planification et rétention. Aucune commande système réelle (config.SIMULATION) :
les destinations SMB / NFS / SFTP sont des dossiers locaux."""
import base64
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import tarfile
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ksocle.admin import reprise
from ksocle.admin.acces import verifier_mdp

from compte import AUDIT, PW, compte, enroler, entrer, jeton, ligne, navigateur
from kastel import appbackup as ab
from kastel import administration, config, configfile, db, jobs, socle_kastel

PHRASE = 'phrase-sauvegarde-essai'
TABLES = ['setting', 'socle_comptes', 'socle_jetons', 'socle_reglages', 'vcenter', 'repository', 'sla', 'sla_assignment', 'vm', 'point',
          'share', 'session', 'alert', 'file_entry', 'socle_audit', 'kstore_node', 'kstore_function', 'kstore_usage',
          'vm_folder', 'reprise_vm', 'reprise_plan']


@pytest.fixture()
def env(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(config, 'ETC', str(tmp_path / 'etc'))
    monkeypatch.setattr(config, 'TRAVAIL', str(tmp_path / 'travail'))
    monkeypatch.setattr(config, 'DEPOTS', str(tmp_path / 'depots'))
    monkeypatch.setattr(config, 'TLS_CERT', str(tmp_path / 'etc' / 'tls.crt'))
    monkeypatch.setattr(config, 'TLS_KEY', str(tmp_path / 'etc' / 'tls.key'))
    os.makedirs(config.ETC, exist_ok=True)
    ab._pause.clear()
    return tmp_path


def _peupler():
    """État représentatif : comptes, jetons, OIDC, AD, vCenter, dépôt, SLA, affectation, VM, points, index des fichiers,
    partage, sessions, alertes, audit, réglages, secrets, certificat, clé SFTP."""
    compte('kastel-admin', PW, 'admin')
    compte('ops', 'motdepasse-ops-123', 'operator', 'JBSWY3DPEHPK3PXP')
    jeton('ci', 'operator')
    a = administration.acces()
    a.stock.poser('oidc', reprise.oidc({'enabled': True, 'issuer': 'https://idp.exemple.lan/realms/exemple',
                                        'client_id': 'kastel'}, 'kastel'))
    a.ecrire_secret('oidc-client-secret', 'secret-oidc-exemple')
    a.stock.poser('ad', reprise.ad({'enabled': False, 'servers': ['ldaps://dc01.exemple.lan']}))
    a.ecrire_secret('ad-liaison', 'liaison-exemple')
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, scope, created) VALUES('v1', 'vc.exemple.lan', "
         "'svc@exemple.lan', 'AA:BB', '[\"dc1\"]', 1)")
    db.write_secret('vcenter-v1', 'motdepasse-vcenter')
    db.x("INSERT INTO repository(id, name, kind, server, export, repo_uuid, created) VALUES('r1', 'depot', 'nfs', "
         "'nas.exemple.lan', '/srv/depot', 'uuid-1', 1)")
    db.write_secret('repo-r1', 'phrase-depot-exemple-1')
    db.x("INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, created) "
         "VALUES('s1', 'or', 24, 14, 0, 'r1', 1)")
    db.x("INSERT INTO sla_assignment(id, sla_id, vcenter_id, kind, ref, label, created) VALUES('a1', 's1', 'v1', "
         "'folder', 'group-v1', 'kastel-test', 1)")
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, sla_source, seen) VALUES('vm-1', 'v1', 'vm-10', "
         "'rocky', 's1', 'folder', 1)")
    for i in range(3):
        db.x("INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, sla_id, consistency, manifest, "
             "verified) VALUES(?, 'vm-1', 'rocky', 'r1', ?, 'full', 's1', 'app', '{}', 'vérifié')",
             (f'2026122{i}T000000Z', 1700000000 + i))
    db.many('INSERT INTO file_entry(point_id, vm_uuid, volume, path, name, size, mtime, mode, uid, gid, is_dir) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            [('20261220T000000Z', 'vm-1', 'sda1', f'/srv/rapport-{i}.txt', f'rapport-annuel-{i}.txt', 10, 1, 0o644,
              0, 0, 0) for i in range(50)])
    db.x("INSERT INTO share(id, name, protocol, server, path, version, username, created) VALUES('p1', 'compta', "
         "'smb', 'fs.exemple.lan', 'Donnees', '3.0', 'svc', 1)")
    db.write_secret('share-p1', 'motdepasse-partage')
    # nœud kstore (0.6.2) : nœud, fonction liée au dépôt, relevé d'occupation, jeton d'API et secret CHAP
    db.x("INSERT INTO kstore_node(id, name, host, port, fingerprint, data_host, kastel_address, site, version, "
         "token_id, token_role, state, created) VALUES('k1', 'kstore-01a', '192.0.2.50', 443, 'AB:CD', '192.0.2.50', "
         "'192.0.2.10', '01a', '1.9.7', 'a1b2c3d4e5f6', 'admin', 'conforme', 1)")
    db.x("INSERT INTO kstore_function(id, node_id, function, name, protocol, support, params, repository_id, state, "
         "created) VALUES('f1', 'k1', 'depot', 'kastel-depot-01a-01', 'nfs', 'zpool:tank', '{}', 'r1', 'active', 1)")
    db.x("INSERT INTO kstore_usage(function_id, ts, used, size) VALUES('f1', 1700000000, 10, 100)")
    db.write_secret('kstore-token-k1', 'ks_a1b2c3d4e5f6_jeton-kstore-exemple-0123456789')
    # module Reprise (0.6.2) : objectifs d'un SLA, niveaux, fenêtres, PCA et exception d'une VM, plan, dossier relevé
    db.x('''UPDATE sla SET recovery='{"level": "gold", "rto_hours": 1}' WHERE id='s1' ''')
    db.set_setting('reprise_niveaux', {'gold': {'rto_hours': 2, 'repository_id': 'r1'}})
    db.set_setting('reprise_interdictions', [{'name': 'Paie', 'days': [4], 'start': '22:00', 'end': '02:00',
                                              'levels': []}])
    db.x('''INSERT INTO reprise_vm(vm_uuid, pca, pca_target, exception, updated) VALUES('vm-1', 1, '{"host": "esx-b"}',
         '{"level": "silver", "reason": "migration", "until": 1900000000}', 1)''')
    db.x('''INSERT INTO reprise_plan(id, name, steps, target, test_every_days, created, updated, last_rto_s)
         VALUES('pl1', 'ERP', '[{"vm_uuid": "vm-1", "order": 1, "delay_s": 0, "depends_on": [], "ip": null}]', '{}', 7,
         1, 1, 600)''')
    db.x("INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES('v1', 'group-v1', 'dc1/kastel-test', "
         "'folder', 1)")
    db.x("INSERT INTO session(id, kind, target, target_name, actor, state, created, log) VALUES('s-old', 'backup', "
         "'vm-1', 'rocky', 'planificateur', 'réussie', 1, 'journal')")
    db.alert('warning', 'rpo', 'rocky', 'RPO dépassé : essai')
    db.audit('kastel-admin', '127.0.0.1', 'essai', 'x', {'k': 1})
    with open(config.TLS_CERT, 'w') as f:
        f.write('CERTIFICAT-ANCIEN')
    with open(config.TLS_KEY, 'w') as f:
        f.write('CLE-ANCIENNE')
    os.makedirs(ab.etc_appbackup(), exist_ok=True)
    with open(os.path.join(ab.etc_appbackup(), 'known_hosts'), 'w') as f:
        f.write('sftp.exemple.lan ssh-ed25519 AAAA\n')


def _vidage(chemin: str | None = None, sauf_audit_apres: int | None = None) -> dict:
    c = sqlite3.connect(chemin or config.DB)
    out = {}
    for t in TABLES:
        rows = c.execute(f'SELECT * FROM {t} ORDER BY 1').fetchall()
        if t == 'setting':
            rows = [r for r in rows if r[0] not in ('appbackup-etat',)]
        if t == 'socle_reglages':
            rows = [r for r in rows if r[0] in ('oidc', 'ad', 'alertes', 'syslog', 'securite')]
        if t == 'socle_audit' and sauf_audit_apres is not None:
            rows = [r for r in rows if r[0] <= sauf_audit_apres]
        out[t] = rows
    c.close()
    return out


def _secrets() -> dict:
    return {**{r['k']: db.read_secret(r['k']) for r in db.q('SELECT k FROM secret')},
            **{f'socle:{n}': administration.secret(n) for n in ('oidc-client-secret', 'ad-liaison')}}


def _nouvelle_appliance(tmp_path, monkeypatch, nom='neuve'):
    """Base vide et clé locale différente : comme une OVA neuve."""
    (tmp_path / nom).mkdir()
    monkeypatch.setattr(config, 'DB', str(tmp_path / nom / 'kastel.db'))
    monkeypatch.setattr(config, 'SECRET_KEY', str(tmp_path / f'{nom}.key'))
    db.init()


# ============================================================================================== format
def test_format_kbak_octet_pour_octet(env):
    r = env / 'src'
    os.makedirs(r / 'data' / 'sous')
    (r / 'data' / 'a.json').write_bytes(b'{"a":1}')
    (r / 'data' / 'sous' / 'b.bin').write_bytes(os.urandom(3 << 20))      # plusieurs blocs de 1 Mio
    out = env / 'x.kbak'
    h = ab.ecrire(str(out), str(r), PHRASE, hote='poste01', created='2026-12-26T10:00:00+01:00')
    raw = out.read_bytes()
    assert raw[:6] == b'KBAK1\n'
    ligne, reste = raw[6:].split(b'\n', 1)
    e = json.loads(ligne)
    assert list(e) == ['format', 'generation', 'app', 'version', 'created', 'host', 'sha256', 'kdf', 'cipher']
    assert e['format'] == 1 and e['app'] == 'kastel' and e['host'] == 'poste01'
    assert e['kdf'] == {'name': 'scrypt', 'log_n': 18, 'r': 8, 'p': 1, 'salt': e['kdf']['salt']}   # ksocle 0.5.0
    assert len(base64.b64decode(e['kdf']['salt'])) == 16 and len(base64.b64decode(e['cipher']['nonce'])) == 12
    assert e['cipher']['name'] == 'AES-256-GCM' and h['sha256'] == e['sha256']
    # déchiffrement indépendant en un bloc (AES-GCM standard, AAD = ligne exacte) : même résultat que le flux
    cle = hashlib.scrypt(PHRASE.encode(), salt=base64.b64decode(e['kdf']['salt']), n=2 ** 18, r=8, p=1,
                         maxmem=320 << 20, dklen=32)
    clair = AESGCM(cle).decrypt(base64.b64decode(e['cipher']['nonce']), reste, ligne)
    assert hashlib.sha256(clair).hexdigest() == e['sha256']
    tar = subprocess.run(['zstd', '-d', '-c'], input=clair, capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        noms = t.getnames()
        man = json.loads(t.extractfile('manifest.json').read())
    assert noms == ['manifest.json', 'data/a.json', 'data/sous/b.bin']
    assert [f['path'] for f in man['files']] == noms[1:]
    assert {k: man[k] for k in ('app', 'version', 'created', 'host')} == {k: e[k] for k in ('app', 'version',
                                                                                            'created', 'host')}
    # lecture par le module
    e2, m2 = ab.ouvrir(str(out), PHRASE, str(env / 'ext'))
    assert e2 == e and (env / 'ext' / 'data' / 'sous' / 'b.bin').read_bytes() == (r / 'data' / 'sous' / 'b.bin').read_bytes()
    assert ab.nom_fichier('poste01', '2026-12-26T10:00:00+01:00', '0.4.0') == 'kastel-poste01-20261226-100000-v0.4.0.kbak'


def test_kbak_ancien_scrypt_2_15_encore_lu(env, monkeypatch):
    """ksocle 0.5.0 écrit en N = 2^18 ; un .kbak d'avant (N = 2^15) se relit toujours, un autre jeu est refusé."""
    r = env / 'src'
    os.makedirs(r / 'data')
    (r / 'data' / 'a.json').write_bytes(b'{"x":1}')
    out = env / 'ancien.kbak'
    with monkeypatch.context() as m:
        m.setitem(ab._kbak.SCRYPT, 'log_n', 15)
        ab.ecrire(str(out), str(r), PHRASE)
    e, _, _ = ab.lire_entete(str(out))
    assert e['kdf']['log_n'] == 15
    ab.ouvrir(str(out), PHRASE, str(env / 'ext'))
    assert (env / 'ext' / 'data' / 'a.json').read_bytes() == b'{"x":1}'
    for jeu in ({'log_n': 16}, {'log_n': 18, 'r': 7}, {'log_n': '18'}):
        k = dict(e['kdf'], **jeu)
        with pytest.raises(ab.AppBackupError, match='hors norme'):
            ab.controler_entete(dict(e, kdf=k))


def test_kbak_refus(env):
    r = env / 'src'
    os.makedirs(r / 'data')
    (r / 'data' / 'a.json').write_bytes(b'{}')
    out = env / 'x.kbak'
    ab.ecrire(str(out), str(r), PHRASE)
    raw = out.read_bytes()
    with pytest.raises(ab.AppBackupError, match='phrase de passe incorrecte'):
        ab.ouvrir(str(out), 'une-autre-phrase-longue', str(env / 'e1'))
    with pytest.raises(ab.AppBackupError, match='12 caractères'):
        ab.ecrire(str(env / 'y.kbak'), str(r), 'court')
    # en-tête modifié (hôte) : AAD différente, refus
    alt = env / 'alt.kbak'
    alt.write_bytes(raw.replace(b'"host":"', b'"host":"X', 1))
    with pytest.raises(ab.AppBackupError, match='phrase de passe incorrecte, ou fichier altéré'):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e2'))
    # chiffré altéré, tronqué, pas un .kbak
    b = bytearray(raw)
    b[-30] ^= 1
    alt.write_bytes(bytes(b))
    with pytest.raises(ab.AppBackupError, match='altéré'):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e3'))
    alt.write_bytes(raw[:-40])
    with pytest.raises(ab.AppBackupError):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e4'))
    alt.write_bytes(b'PK\x03\x04' + raw)
    with pytest.raises(ab.AppBackupError, match='pas une sauvegarde'):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e5'))
    # autre appli, version plus récente
    ab.ecrire(str(alt), str(r), PHRASE, app='kstore')
    with pytest.raises(ab.AppBackupError, match='vient de kstore'):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e6'))
    ab.ecrire(str(alt), str(r), PHRASE, version='99.0.0')
    with pytest.raises(ab.AppBackupError, match='plus récente'):
        ab.ouvrir(str(alt), PHRASE, str(env / 'e7'))


def test_kbak_element_hors_manifeste_refuse(env):
    """Archive bien chiffrée mais dont le tar contient un élément non déclaré : refus."""
    m = {'app': 'kastel', 'version': '0.1.0', 'created': '2026-12-26T10:00:00+01:00', 'host': 'h', 'files': []}
    tb = io.BytesIO()
    with tarfile.open(fileobj=tb, mode='w') as t:
        for nom, data in (('manifest.json', json.dumps(m).encode()), ('data/../../evil', b'x')):
            ti = tarfile.TarInfo(nom)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    zst = subprocess.run(['zstd', '-c'], input=tb.getvalue(), capture_output=True, check=True).stdout
    sel, nonce = os.urandom(16), os.urandom(12)
    e = {'format': 1, 'app': 'kastel', 'version': '0.1.0', 'created': m['created'], 'host': 'h',
         'sha256': hashlib.sha256(zst).hexdigest(),
         'kdf': {'name': 'scrypt', 'log_n': 18, 'r': 8, 'p': 1, 'salt': base64.b64encode(sel).decode()},
         'cipher': {'name': 'AES-256-GCM', 'nonce': base64.b64encode(nonce).decode()}}
    ligne = json.dumps(e, separators=(',', ':')).encode()
    ct = AESGCM(ab.deriver_cle(PHRASE, sel)).encrypt(nonce, zst, ligne)
    p = env / 'evil.kbak'
    p.write_bytes(b'KBAK1\n' + ligne + b'\n' + ct)
    with pytest.raises(ab.AppBackupError, match='élément non autorisé'):
        ab.ouvrir(str(p), PHRASE, str(env / 'e'))
    assert not os.path.exists(env / 'evil')


# ============================================================================================== aller-retour
def test_aller_retour_etat_identique_sur_appliance_neuve(env, monkeypatch):
    demandes = []
    monkeypatch.setattr(socle_kastel, 'identite_ecrire', lambda *a: demandes.append(a) or True)
    _peupler()
    avant, sec_avant = _vidage(), _secrets()
    dern_audit = db.one(f'SELECT MAX(id) n FROM {AUDIT}')['n']
    r = ab.creer(str(env / 'sorties'), PHRASE)
    fichier = env / 'sorties' / r['file']
    assert r['file'].startswith('kastel-') and r['file'].endswith('.kbak') and r['collected']['secrets'] >= 6
    # la base copiée ne contient aucun secret (ni chiffré, ni en clair)
    t = env / 'x'
    ab.ouvrir(str(fichier), PHRASE, str(t))
    assert sqlite3.connect(t / 'data' / 'kastel.db').execute('SELECT COUNT(*) FROM secret').fetchone()[0] == 0
    assert b'motdepasse-vcenter' not in (t / 'data' / 'kastel.db').read_bytes()
    # appliance neuve : autre base, autre clé locale, autre identité
    _nouvelle_appliance(env, monkeypatch)
    for p, v in ((config.TLS_CERT, 'CERTIFICAT-NEUF'), (config.TLS_KEY, 'CLE-NEUVE')):
        with open(p, 'w') as f:
            f.write(v)
    import shutil
    shutil.rmtree(ab.etc_appbackup())
    administration.acces().code_enrolement()
    res = ab.restaurer(str(fichier), PHRASE, 'assistant', '-', identite=False)
    assert res['ok'] and res['restart'] == 'service' and res['pre_backup']['file'].endswith('.kbak')
    apres = _vidage(sauf_audit_apres=dern_audit)
    # identité de l'appliance qui restaure gardée (réseau, nom d'hôte), tout le reste identique
    assert demandes == []
    for t_ in TABLES:
        if t_ == 'setting':
            assert dict(avant['setting']) == dict(apres['setting'])
        else:
            assert apres[t_] == avant[t_], t_
    assert _secrets() == sec_avant              # rechiffrés avec la nouvelle clé locale
    assert administration.secret('enroll-code') == ''
    assert db.audit_verify()['ok']
    assert db.q(f'SELECT action FROM {AUDIT} ORDER BY id DESC LIMIT 1')[0]['action'] == 'appbackup.restaurer'
    assert db.q("SELECT COUNT(*) n FROM file_fts WHERE file_fts MATCH 'rapport'")[0]['n'] == 50
    assert open(config.TLS_CERT).read() == 'CERTIFICAT-NEUF'
    assert os.path.exists(os.path.join(ab.etc_appbackup(), 'known_hosts'))
    assert verifier_mdp(PW, ligne('kastel-admin')['hash'])
    # la sauvegarde automatique d'avant restauration contient l'état de l'appliance neuve
    av = os.path.join(ab.dossier('avant-restauration'), res['pre_backup']['file'])
    assert ab.apercu(av, PHRASE)['summary']['local_users'] == 0


def test_restauration_avec_identite(env, monkeypatch):
    _peupler()
    demandes = []
    monkeypatch.setattr(configfile, 'current_network', lambda: {'management': {'mode': 'static', 'address': '192.0.2.10/24'}})
    monkeypatch.setattr(ab, 'nom_hote', lambda: 'kastel-ancienne')
    monkeypatch.setattr(socle_kastel, 'identite_ecrire', lambda modif, auteur: demandes.append(modif) or True)
    r = ab.creer(str(env / 'sorties'), PHRASE)
    _nouvelle_appliance(env, monkeypatch)
    res = ab.restaurer(str(env / 'sorties' / r['file']), PHRASE, 'assistant', identite=True)
    assert res['restart'] == 'reboot'
    assert (demandes[0]['adresse'], demandes[0]['hostname']) == ('192.0.2.10/24', 'kastel-ancienne')
    assert open(config.TLS_CERT).read() == 'CERTIFICAT-ANCIEN'


def test_session_en_cours_marquee_et_restauration_refusee_pendant_une_session(env, monkeypatch):
    from kastel import travaux
    _peupler()
    db.x("INSERT INTO session(id, kind, target, target_name, actor, state, created) VALUES('s-run', 'backup', 'vm-1', "
         "'rocky', 'x', 'en cours', ?)", (int(time.time()),))
    sid = jobs.submit('sauvegarde-appli', 'appbackup', 'kastel', 'kastel-admin', {'destination': False, '_phrase': PHRASE})
    row = db.one('SELECT * FROM session WHERE id=?', (sid,))
    db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
    jobs._run(row)
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    assert s['state'] == 'réussie', s['log']
    assert '_phrase' not in s['params']
    nom = json.loads(s['result'])['download']
    p = ab.chemin_local(nom)
    with pytest.raises(travaux.Occupe, match='session'):
        ab.restaurer(p, PHRASE, 'x')
    db.x("UPDATE session SET state='échec' WHERE id='s-run'")
    ab.restaurer(p, PHRASE, 'x')
    restaurees = {r['id']: r['state'] for r in db.q('SELECT id, state FROM session')}
    assert restaurees[sid] == 'réussie'          # la session qui a fait la sauvegarde
    assert restaurees['s-run'] == 'annulée'      # en cours au moment de la sauvegarde


# ============================================================================================== destinations
def test_destinations_retention_et_planification(env):
    _peupler()
    for d in ({'type': 'smb', 'server': 'nas.exemple.lan', 'share': 'sauvegardes', 'username': 'svc', 'path': 'kastel'},
              {'type': 'nfs', 'server': 'nas.exemple.lan', 'export': '/srv/sauvegardes'},
              {'type': 'sftp', 'server': 'sftp.exemple.lan', 'username': 'svc', 'port': 2222, 'path': 'a/b'},
              {'type': 'repo', 'repository_id': 'r1'}):
        dest = ab.destination_courante(d, 'mdp')
        assert dest.tester()['ok'], d
    with pytest.raises(ab.AppBackupError):
        ab.valider_destination({'type': 'smb', 'server': 'nas;rm', 'share': 'x'})
    with pytest.raises(ab.AppBackupError):
        ab.valider_destination({'type': 'nfs', 'server': 'nas', 'export': '/a/../etc'})
    with pytest.raises(ab.AppBackupError, match='phrase'):
        ab.poser_reglages({'enabled': True, 'destination': {'type': 'nfs', 'server': 'nas', 'export': '/x'}}, 'a')
    ab.poser_reglages({'enabled': True, 'time': '02:00', 'retention': 3, 'passphrase': PHRASE,
                       'destination': {'type': 'nfs', 'server': 'nas', 'export': '/x'}}, 'a')
    assert ab.tick(time.time()) is None           # activation : le créneau du jour déjà passé n'est pas rattrapé
    dest = ab.destination_courante()
    for i in range(5):                            # anciens fichiers de cette appliance + un d'une autre appliance
        with open(env / 'f', 'wb') as f:
            f.write(b'x')
        dest.envoyer(str(env / 'f'), f'kastel-{ab.nom_hote()}-2026010{i}-000000-v0.1.0.kbak')
    dest.envoyer(str(env / 'f'), 'kastel-autre-20250101-000000-v0.1.0.kbak')
    # planificateur : avant 02:00 rien, après 02:00 une seule session par jour
    demain = time.localtime(time.time() + 86400)  # jour suivant l'activation (date fixe : test faux le jour même)
    jour = time.mktime((demain.tm_year, demain.tm_mon, demain.tm_mday, 1, 0, 0, 0, 0, -1))
    assert ab.tick(jour) is None
    sid = ab.tick(jour + 3600 + 60)
    assert sid and ab.tick(jour + 3600 + 120) is None
    row = db.one('SELECT * FROM session WHERE id=?', (sid,))
    db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
    jobs._run(row)
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    assert s['state'] == 'réussie', s['log']
    noms = [f['name'] for f in dest.lister()]
    assert len([n for n in noms if n.startswith(f'kastel-{ab.nom_hote()}-')]) == 3
    assert 'kastel-autre-20250101-000000-v0.1.0.kbak' in noms
    assert json.loads(s['result'])['file'] in noms
    e = ab.etat()
    assert e['last_ok'] and not e['last_error'] and e['last_file'] == json.loads(s['result'])['file']
    assert ab.tick(jour + 86400 + 3600 + 60)      # lendemain
    # échec : alerte et état
    db.set_setting('appbackup', dict(ab.reglages(), destination={'type': 'repo', 'repository_id': 'r-disparu',
                                                                  'path': ''}))
    sid = jobs.submit('sauvegarde-appli', 'appbackup', 'kastel', 'planificateur', {'destination': True})
    row = db.one('SELECT * FROM session WHERE id=?', (sid,))
    jobs._run(row)
    assert db.one('SELECT state FROM session WHERE id=?', (sid,))['state'] == 'échec'
    assert ab.etat()['last_error'] and db.q("SELECT 1 FROM alert WHERE kind='appbackup' AND acked=0")


# ============================================================================================== API
def _client(env):
    _peupler()
    c = navigateur()
    assert entrer(c).status_code == 200
    return c


def test_api_administration(env, monkeypatch):
    c = _client(env)
    dest = {'type': 'smb', 'server': 'nas.exemple.lan', 'share': 'sauvegardes', 'username': 'svc', 'path': 'kastel'}
    r = c.put('/api/v1/appbackup/settings', json={'enabled': True, 'destination': dest, 'destination_password': 'mdp-nas',
                                                  'passphrase': PHRASE, 'totp': PW})
    assert r.status_code == 200, r.text
    g = c.get('/api/v1/appbackup').json()
    assert g['enabled'] and g['time'] == '02:00' and g['retention'] == 14 and g['passphrase_set']
    assert g['destination_password_set'] and 'mdp-nas' not in json.dumps(g) and PHRASE not in json.dumps(g)
    assert c.post('/api/v1/appbackup/test', json={}).json()['ok']
    assert c.get('/api/v1/dashboard').json()['appbackup']['enabled'] is True
    # sauvegarde manuelle (téléchargement)
    sid = c.post('/api/v1/appbackup/run', json={'destination': False}).json()['session']
    row = db.one('SELECT * FROM session WHERE id=?', (sid,))
    jobs._run(row)
    nom = json.loads(db.one('SELECT result FROM session WHERE id=?', (sid,))['result'])['download']
    d = c.get(f'/api/v1/appbackup/files/{nom}')
    assert d.status_code == 200 and d.content[:6] == b'KBAK1\n'
    assert c.get('/api/v1/appbackup/files/..%2F..%2Fetc%2Fpasswd').status_code in (400, 404)
    # téléversement, aperçu, restauration (ré-authentification : mot de passe du compte sans TOTP)
    up = c.post('/api/v1/appbackup/upload?filename=' + nom, content=d.content,
                headers={'Content-Type': 'application/octet-stream'}).json()
    assert up['header']['app'] == 'kastel' and up['name'] == nom
    pv = c.post('/api/v1/appbackup/restore/preview', json={'token': up['token'], 'passphrase': PHRASE}).json()
    assert pv['summary']['points'] == 3 and pv['summary']['repository_names'] == ['depot']
    assert pv['summary']['recovery_plans'] == 1
    assert c.post('/api/v1/appbackup/restore/preview', json={'token': up['token'], 'passphrase': 'mauvaise-phrase-x'}
                  ).status_code == 400
    assert c.post('/api/v1/appbackup/restore/apply', json={'token': up['token'], 'passphrase': PHRASE}).status_code == 401
    r = c.post('/api/v1/appbackup/restore/apply', json={'token': up['token'], 'passphrase': PHRASE, 'totp': PW})
    assert r.status_code == 200, r.text
    # sessions d'avant la restauration fermées : les comptes ont pu changer
    assert c.get('/api/v1/appbackup').status_code == 401 and entrer(c).status_code == 200
    # fichier de la destination
    lst = c.post('/api/v1/appbackup/destination/files', json={}).json()
    assert lst['destination'] == '\\\\nas.exemple.lan\\sauvegardes\\kastel'
    # opérateur : refusé
    compte('lecteur', 'motdepasse-lect-1')
    c2 = navigateur()
    assert entrer(c2, 'motdepasse-lect-1', 'lecteur').status_code == 200
    assert c2.get('/api/v1/appbackup').status_code == 403


def test_assistant_restauration_appliance_neuve(env, monkeypatch):
    _peupler()
    ab.poser_reglages({'passphrase': PHRASE}, 'a')
    dest = {'type': 'nfs', 'server': 'nas.exemple.lan', 'export': '/srv/depot', 'path': 'kastel-appbackup'}
    r = ab.creer(str(env / 's'), PHRASE)
    ab.Destination(ab.valider_destination(dest)).envoyer(str(env / 's' / r['file']), r['file'])
    _nouvelle_appliance(env, monkeypatch)
    c = navigateur()
    code = administration.service().acces.code_enrolement()
    assert c.post('/api/v1/setup/start', json={'code': 'FAUX-FAUX'}).status_code == 401
    assert c.post('/api/v1/setup/appbackup/files', json={'destination': dest}).status_code == 400     # sans session de l'assistant
    tok = c.post('/api/v1/setup/start', json={'code': code.lower()}).json()['session']
    h = {'X-Setup-Token': tok}
    fs = c.post('/api/v1/setup/appbackup/files', json={'destination': dest}, headers=h).json()
    assert [f['name'] for f in fs['files']] == [r['file']]
    up = c.post('/api/v1/setup/appbackup/fetch', json={'destination': dest, 'name': r['file']}, headers=h).json()
    pv = c.post('/api/v1/setup/appbackup/preview', json={'token': up['token'], 'passphrase': PHRASE}, headers=h).json()
    assert pv['summary']['admins'] == ['kastel-admin'] and pv['summary']['vcenter_hosts'] == ['vc.exemple.lan']
    ok = c.post('/api/v1/setup/appbackup/apply', json={'token': up['token'], 'passphrase': PHRASE}, headers=h)
    assert ok.status_code == 200, ok.text
    # appliance remise : plus d'assistant, comptes de la sauvegarde, points et dépôt présents
    assert c.get('/api/v1/auth/methods').json()['needs_enrollment'] is False
    assert enroler(c, code, 'intrus').status_code == 409
    assert entrer(c).status_code == 200
    assert db.read_secret('repo-r1') == 'phrase-depot-exemple-1'
    assert len(db.q('SELECT * FROM point')) == 3


def test_interop_reference_commune(tmp_path):
    """Interopérabilité avec la référence commune (kbmc/kbmc/appbackup.py, copiée dans kbak_reference.py) dans les deux
    sens : un .kbak écrit par la référence est lu par kastel, un .kbak écrit par kastel est lu par la référence."""
    import kbak_reference as ref
    src = tmp_path / 'src'
    os.makedirs(src / 'data' / 'etc')
    (src / 'data' / 'kastel.db').write_bytes(os.urandom(70000))
    (src / 'data' / 'etc' / 'secrets.json').write_text('{"a": "é"}', encoding='utf-8')
    # référence → kastel
    dref = tmp_path / 'ref'
    os.makedirs(dref / 'etc')
    (dref / 'kastel.db').write_bytes((src / 'data' / 'kastel.db').read_bytes())
    (dref / 'etc' / 'secrets.json').write_bytes((src / 'data' / 'etc' / 'secrets.json').read_bytes())
    f1 = tmp_path / 'depuis-reference.kbak'
    ref.creer(str(f1), appli='kastel', version='0.4.0', hote='appliance-ref', phrase=PHRASE, dossier=str(dref))
    e, m = ab.ouvrir(str(f1), PHRASE, str(tmp_path / 'o1'), installee='0.4.0')
    assert e['app'] == 'kastel' and e['host'] == 'appliance-ref'
    assert sorted(f['path'] for f in m['files']) == ['data/etc/secrets.json', 'data/kastel.db']
    assert (tmp_path / 'o1' / 'data' / 'kastel.db').read_bytes() == (src / 'data' / 'kastel.db').read_bytes()
    # kastel → référence
    f2 = tmp_path / 'depuis-kastel.kbak'
    ab.ecrire(str(f2), str(src), PHRASE, hote='appliance-kastel', version='0.4.0')
    e2, m2 = ref.ouvrir(str(f2), PHRASE, str(tmp_path / 'o2'))
    assert e2['app'] == 'kastel' and e2['host'] == 'appliance-kastel'
    ref.verifier_compatibilite(e2, 'kastel', '0.4.0')
    assert sorted(x['chemin'] for x in m2['elements']) == ['etc/secrets.json', 'kastel.db']
    assert (tmp_path / 'o2' / 'kastel.db').read_bytes() == (src / 'data' / 'kastel.db').read_bytes()
    assert (tmp_path / 'o2' / 'etc' / 'secrets.json').read_text(encoding='utf-8') == '{"a": "é"}'
    # phrase fausse refusée des deux côtés
    with pytest.raises(ab.AppBackupError):
        ab.ouvrir(str(f1), PHRASE + 'x', str(tmp_path / 'o3'), installee='0.4.0')
    with pytest.raises(ref.ErreurSauvegarde):
        ref.ouvrir(str(f2), PHRASE + 'x', str(tmp_path / 'o4'))


def test_destination_sans_reponse(monkeypatch):
    """Serveur injoignable (montage NFS ou SMB qui ne rend pas la main) : erreur 400 lisible, jamais une erreur 500."""
    def lent(*a, **k):
        raise subprocess.TimeoutExpired(a[0], k.get('timeout'))
    monkeypatch.setattr(ab.subprocess, 'run', lent)
    with pytest.raises(ab.AppBackupError) as e:
        ab._run(['mount', '-t', 'nfs', 'nas.exemple.lan:/kbak', '/mnt/x'], timeout=90)
    assert 'pas de réponse en 90 s' in str(e.value)


def test_nfs_muet_une_seule_tentative(env, monkeypatch):
    """Serveur NFS qui ne répond pas : arrêt au premier délai dépassé (avant : 4.2 puis 4.1 puis 4, 3 × 90 s)."""
    essais = []

    def lent(cmd, **k):
        essais.append(cmd)
        raise subprocess.TimeoutExpired(cmd, k.get('timeout'))
    monkeypatch.setattr(ab.config, 'SIMULATION', False)
    monkeypatch.setattr(ab.subprocess, 'run', lent)
    d = ab.Destination(ab.valider_destination({'type': 'nfs', 'server': 'nas.exemple.lan', 'export': '/kbak'}))
    with pytest.raises(ab.AppBackupError, match='pas de réponse'):
        with d.dossier():
            pass
    assert len([c for c in essais if c[:3] == ['mount', '-t', 'nfs']]) == 1


def test_extrait_controle_avant_toute_ecriture(env):
    """Revue 0.6.0 N3-3 : secrets mal formés ou base abîmée → refus avant de toucher à la base et aux secrets."""
    _peupler()
    r = ab.creer(str(env / 'sorties'), PHRASE)
    t = env / 'x'
    ab.ouvrir(str(env / 'sorties' / r['file']), PHRASE, str(t))
    assert isinstance(ab._controler_extrait(str(t / 'data')), dict)
    (t / 'data' / 'secrets.json').write_text('[]')
    with pytest.raises(ab.AppBackupError, match='secrets mal formés'):
        ab._controler_extrait(str(t / 'data'))
    (t / 'data' / 'secrets.json').write_text('{}')
    (t / 'data' / 'kastel.db').write_bytes(b'pas une base')
    with pytest.raises(ab.AppBackupError, match='base'):
        ab._controler_extrait(str(t / 'data'))

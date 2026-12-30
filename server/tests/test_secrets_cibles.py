# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un secret enregistré ne part que vers la cible pour laquelle il a été saisi : adresse, port, type ou compte modifié sans
ressaisir le mot de passe → refus, rien n'est changé. Sinon un jeton d'API administrateur l'enverrait à son propre serveur.
Et rien de ce qui sort de kastel sans phrase de passe ne porte d'empreinte de mot de passe ni de secret."""
import json
import re

import pytest

from compte import PW, compte, entrer, jeton, navigateur, par_jeton
from kastel import administration, appbackup, bandes, comptes_invites, config, configfile, db, horssite, partages, proxmox, sla
from kastel import reglages_socle, systeme

JETON_PVE = '01234567-89ab-cdef-0123-456789abcdef'


@pytest.fixture()
def base(fresh_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', True)
    monkeypatch.setattr(config, 'VAR', str(tmp_path))
    monkeypatch.setattr(config, 'ETC', str(tmp_path / 'etc'))
    return fresh_db


@pytest.mark.parametrize('change', [{'server': '192.0.2.66'}, {'username': 'intrus'}, {'domain': 'INTRUS'}])
def test_partage_smb(base, change):
    b = {'name': 'compta', 'protocol': 'smb', 'server': 'fs.exemple.lan', 'path': 'Donnees', 'username': 'svc', 'domain': '',
         'options': '', 'password': 'mdp-partage'}
    s = partages.creer(b, 'essai')['id']
    with pytest.raises(partages.ShareError, match='ressaisir'):
        partages.modifier(s, {**b, **change, 'password': None}, 'essai')
    assert partages.get(s)['server'] == 'fs.exemple.lan' and db.read_secret(partages._cle(s)) == 'mdp-partage'
    partages.modifier(s, {**b, 'path': 'Autre', 'password': None}, 'essai')              # même serveur, même compte
    partages.modifier(s, {**b, **change, 'password': 'nouveau'}, 'essai')
    assert db.read_secret(partages._cle(s)) == 'nouveau'


@pytest.mark.parametrize('change', [{'host': 'intrus.exemple'}, {'port': 443}, {'token_id': 'autre@pve!exemple'}])
def test_cluster_proxmox(base, change):
    db.x("INSERT INTO pve_cluster(id, name, host, port, token_id, fingerprint, ssh_user, ssh_port, work_dir, test_bridge, "
         "transfer_storage, nodes, created) VALUES('p1','lab','pve.exemple.lan',8006,'kastel@pve!kastel',?,'root',22,"
         "'/var/tmp/kastel','','local','{}',1)", (':'.join(['AA'] * 32),))
    db.write_secret('pve-token-p1', JETON_PVE)
    with pytest.raises(proxmox.PveError, match='ressaisir'):
        proxmox.modifier('p1', change, 'essai')
    assert proxmox.get('p1')['host'] == 'pve.exemple.lan'
    proxmox.modifier('p1', {'name': 'lab-2'}, 'essai')
    proxmox.modifier('p1', {**change, 'token_secret': JETON_PVE}, 'essai')


def test_identifiant_invite_et_compte_du_sla(base):
    comptes_invites.init()
    g = comptes_invites.creer({'name': 'win', 'os_kind': 'windows', 'username': 'svc', 'usages': ['vss'],
                               'password': 'mdp-invite'}, 'essai')
    with pytest.raises(comptes_invites.CompteError, match='ressaisir'):
        comptes_invites.modifier(g, {'username': 'administrateur'}, 'essai')
    comptes_invites.modifier(g, {'username': 'administrateur', 'password': 'autre'}, 'essai')
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1','d','nfs','nas','/x',1)")
    s = {'name': 'Or', 'frequency_hours': 24, 'retention_points': 7, 'retention_days': 0, 'repository_id': 'r1',
         'guest_user_linux': 'root', 'guest_password_linux': 'mdp-linux'}
    i = sla.create(s, 'essai')
    with pytest.raises(sla.SlaError, match='ressaisir'):
        sla.update(i, {'guest_user_linux': 'intrus'}, 'essai')
    sla.update(i, {'retention_points': 8}, 'essai')
    from kastel import coherence
    assert db.read_secret(coherence.secret_key(i, 'linux')) == 'mdp-linux'


SMB = {'type': 'smb', 'server': 'nas.exemple.lan', 'share': 'sauvegardes', 'username': 'svc', 'path': 'kastel'}


@pytest.mark.parametrize('change', [
    {'server': 'intrus.exemple'}, {'username': 'autre'},
    {'type': 'sftp', 'server': 'intrus.exemple', 'username': 'svc', 'port': 22, 'auth': 'password'}])
def test_destination_de_sauvegarde_par_un_jeton(base, change, monkeypatch):
    """Essai, liste et copie : routes ouvertes aux jetons administrateur ; enregistrement : réservé à une personne."""
    compte('kastel-admin', role='admin')
    appbackup.poser_reglages({'destination': SMB, 'destination_password': 'mdp-nas'}, 'essai')
    vus = []
    vrai = appbackup.Destination.__init__

    def espion(self, d, password=None):
        vrai(self, d, password)
        vus.append((d['server'], self.pw))
    monkeypatch.setattr(appbackup.Destination, '__init__', espion)
    c = par_jeton(jeton('ci', 'admin'))
    d = {**SMB, **change}
    for url, corps in (('test', {}), ('destination/files', {}), ('fetch', {'name': 'kastel-x-20260101-000000-v0.1.0.kbak'})):
        r = c.post(f'/api/v1/appbackup/{url}', json={'destination': d, **corps})
        assert r.status_code in (400, 403), (url, r.text)
    # enregistrement : jamais par un jeton ; une personne qui prouve son identité doit aussi ressaisir le mot de passe
    assert c.put('/api/v1/appbackup/settings', json={'destination': d}).status_code == 401
    p = navigateur()
    assert entrer(p).status_code == 200
    r = p.put('/api/v1/appbackup/settings', json={'destination': d, 'totp': PW})
    assert r.status_code == 400 and 'ressaisir' in r.text, r.text
    assert vus == [] and appbackup.reglages()['destination']['server'] == 'nas.exemple.lan'
    assert appbackup.destination_courante({**SMB, 'path': 'autre'}).pw == 'mdp-nas'      # même serveur, même compte
    appbackup.poser_reglages({'destination': {'type': 'nfs', 'server': 'intrus.exemple', 'export': '/x'}}, 'essai')
    assert db.read_secret(appbackup.SECRET_DEST) is None                                # sans mot de passe : oublié


def test_vcenter_du_fichier_de_configuration(base):
    db.x("INSERT INTO vcenter VALUES('v1','vc.exemple.lan','svc@exemple',?,'guid-1','[]',1)", (':'.join(['AA'] * 32),))
    db.write_secret('vcenter-v1', 'mdp-vc')
    d = {'format': 'kastel-config', 'version': 1,
         'vcenters': [{'host': 'vc.exemple.lan', 'username': 'autre@exemple', 'thumbprint': ':'.join(['AA'] * 32)}]}
    with pytest.raises(configfile.ConfigError, match='compte modifié'):
        configfile.apply(configfile.validate(d), None, 'essai')
    assert db.one('SELECT username FROM vcenter')['username'] == 'svc@exemple'


def test_bandes_et_hors_site_gardent_leur_refus():
    """Déjà refusés avant (essais complets : test_bandes, test_infra_sauvegarde) : le contrôle est toujours là."""
    import inspect
    assert 'ressaisir le secret CHAP' in inspect.getsource(bandes.modifier)
    assert 'ressaisir le secret de la destination' in inspect.getsource(horssite.modifier)


# ------------------------------------------------------------------------------------------- rien ne sort
def test_aucune_empreinte_ni_secret_sans_phrase(base, monkeypatch):
    compte('kastel-admin', role='admin', secret='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
    compte('lecteur')
    db.write_secret('vcenter-v1', 'mdp-vcenter-exemple')
    j = jeton('ci', 'admin')
    c = par_jeton(j)
    a = administration.service()
    a.acces.ecrire_secret('oidc-client-secret', 'secret-oidc-exemple')
    a.journaux.paquet_supplement = lambda: {**systeme.paquet_support()}
    import gzip
    sorties = {
        'export': c.get('/api/v1/config/export').text,
        'export sans phrase': c.post('/api/v1/config/export', json={'format': 'json'}).text,
        'version de la configuration': json.dumps(reglages_socle.lire(), ensure_ascii=False),
        'paquet de support': gzip.decompress(a.journaux.paquet('x')).decode('utf-8', 'replace'),
        'comptes': c.get('/api/v1/users').text, 'jetons': c.get('/api/v1/tokens').text,
        'réglages': c.get('/api/v1/settings').text, 'audit': c.get('/api/v1/audit').text}
    assert 'lecteur' in sorties['export'] and 'lecteur' in sorties['comptes']
    interdits = ('JBSWY3DPEHPK3PXP', 'mdp-vcenter-exemple', 'secret-oidc-exemple', PW, j.rsplit('_', 1)[1])
    for nom, texte in sorties.items():
        assert not re.search(r'scrypt\$|\b[0-9a-f]{32}\$', texte), nom
        assert not [x for x in interdits if x in texte], nom
    # avec phrase : empreintes dans la section chiffrée seulement
    d = configfile.export_dict('phrase-exemple-123')
    assert 'scrypt$' not in json.dumps(d)
    s = configfile.decrypt_secrets(configfile.EncryptedSecrets(**d['secrets']), 'phrase-exemple-123')
    assert set(s.password_hashes) == {'kastel-admin', 'lecteur'} and set(s.totp) == {'kastel-admin'}


def test_export_sans_secrets_reapplique_garde_les_mots_de_passe(base):
    compte('kastel-admin', role='admin')
    compte('lecteur')
    d = configfile.export_dict()
    avant = administration.leger()[0].lire('SELECT * FROM socle_comptes ORDER BY utilisateur')
    assert configfile.preview(configfile.validate(d)) == []
    d['users'].append({'username': 'inconnu', 'role': 'admin'})
    r = configfile.apply(configfile.validate(d), None, 'essai')
    assert [dict(x) for x in administration.leger()[0].lire('SELECT * FROM socle_comptes ORDER BY utilisateur')] == \
        [dict(x) for x in avant]
    assert any('inconnu non créé' in x for x in r['applied'])

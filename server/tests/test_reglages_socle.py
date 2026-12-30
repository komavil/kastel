# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages de kastel dans la configuration signée commune (appliance/kastel_socle, kastel/reglages_socle.py)."""
import json
import os
import subprocess
import sys

import pytest

ICI = os.path.dirname(__file__)
APPLIANCE = os.path.join(ICI, '..', '..', 'appliance')
sys.path.insert(0, APPLIANCE)

import kastel_socle  # noqa: E402,F401 - déclaration lue avant le moteur
from ksocle.appliance import cycle, declaration, moteur as m  # noqa: E402
from kastel_socle import configuration as c  # noqa: E402 - après le moteur, comme sur l'appliance

from kastel import config, configfile as cf, db, reglages_socle as rs, travaux  # noqa: E402

EXEMPLE = os.path.join(ICI, '..', '..', 'docs', 'exemples', 'kastel-config-exemple.yaml')
VC = {'host': 'vcenter.exemple.lan', 'username': 'lecteur', 'thumbprint': ':'.join(['AB'] * 32), 'scope': []}
D1, D2 = ({'name': n, 'server': 'nas.exemple.lan', 'export': f'/{n}', 'options': ''} for n in ('depot-a', 'depot-b'))


def sla(nom, depot='depot-a', **k):
    return {'name': nom, 'repository': depot, 'frequency_hours': 24, **k}


@pytest.fixture
def base(fresh_db, monkeypatch):
    """Dépôts déjà enregistrés : en créer un demande un vrai montage."""
    monkeypatch.setattr(config, 'SIMULATION', True)
    for d in (D1, D2):
        db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES(?,?,'nfs',?,?,?,1)",
             (d['name'], d['name'], d['server'], d['export'], d['options']))
    return fresh_db


def test_declaration():
    d = declaration()
    assert (d.nom, d.uid, d.unite_propre, d.port_https, d.sante, d.module_ctl) == ('kastel', 0, True, 443, '/health', 'kastel.cli')
    assert {n: (t.fr, t.en, t.duree) for n, t in d.travaux.items()} == travaux.TRAVAUX


def test_sections_toutes_classees():
    """Section ajoutée au fichier de configuration : à ranger ici, sinon elle ne serait pas signée."""
    assert set(c.SECTIONS) | {'system', 'network', 'admin', 'users', 'oidc'} == set(cf.SECTIONS)
    assert set(rs.HORS) >= {'system', 'network', 'admin', 'users', 'oidc', 'secrets', 'meta'}


def test_lire_appliquer_lire_a_l_identique(base):
    doc = cf.parse_text(open(EXEMPLE, encoding='utf-8').read())
    db.x('DELETE FROM repository')
    for r in doc['repositories']:
        db.x("INSERT INTO repository(id, name, kind, server, export, options, created) VALUES(?,?,'nfs',?,?,?,1)",
             (r['name'], r['name'], r['server'], r['export'], r.get('options', '')))
    # affectations, reprise, nœuds kstore : résolus dans un vCenter ou un kstore réel, absents ici
    doc = {k: v for k, v in doc.items() if k not in ('assignments', 'recovery', 'kstore_nodes')}
    cf.apply(cf.validate(doc), 'phrase-de-passe-exemple', 'essai')
    d = rs.lire()
    assert d['slas'] and not set(d) & set(rs.HORS) and 'motdepasse' not in json.dumps(d) and 'scrypt$' not in json.dumps(d)
    assert rs.appliquer(d)['applied'] == [] and rs.lire() == d
    d2 = json.loads(json.dumps(d))
    d2['slas'][0]['frequency_hours'] = 48
    rs.appliquer(d2)
    assert rs.lire() == d2


def test_commande_a_part(base, tmp_path):
    """Le vrai processus que lance le moteur root : base lue, aucun texte autour du JSON, erreur courte."""
    e = {**os.environ, 'KASTEL_VAR': str(tmp_path), 'KASTEL_ETC': str(tmp_path / 'cles'), 'KASTEL_SIMULATION': '1',
         'PYTHONPATH': os.path.abspath(os.path.join(ICI, '..'))}

    def lancer(cmd, entree='', **plus):
        return subprocess.run([sys.executable, '-m', 'kastel.reglages_socle', cmd], input=entree, env={**e, **plus},
                              capture_output=True, text=True, timeout=60)
    p = lancer('lire')
    assert p.returncode == 0 and json.loads(p.stdout)['options'] == {'tag_sync': True}, p.stderr
    p = lancer('appliquer', json.dumps({'users': []}))
    assert p.returncode == 1 and 'seulement' in p.stderr and not p.stdout
    p = lancer('lire', KASTEL_VAR=str(tmp_path / 'vide'))
    assert p.returncode == 1 and 'base de kastel absente' in p.stderr       # jamais un faux « aucun réglage »
    assert not (tmp_path / 'vide').exists()


# ============================================================================================== retour à une ancienne version
def test_acces_retire_reste_retire():
    anc = {'vcenters': [VC], 'repositories': [D1, D2], 'proxmox': [{'name': 'pve'}], 'plugin': {'enabled': True, 'vcenter': VC['host']},
           'guest_credentials': [{'name': 'invite'}], 'kstore_nodes': [{'name': 'n1'}],
           'slas': [sla('Or', frequency_hours=6), sla('Perdu', 'depot-b'), sla('Hors site', recovery={'offsite_repository': 'depot-b'}),
                    sla('Bande', recovery={'tape_library': 'retiree'}), sla('Argent')],
           'assignments': [{'sla': 'Or', 'vcenter': VC['host'], 'kind': 'vm', 'target': 'vm1'}],
           'proxmox_assignments': [{'sla': 'Or', 'cluster': 'pve', 'kind': 'guest', 'target': '100'}],
           'recovery': {'levels': {'gold': {'repository': 'depot-b'}, 'silver': {'rpo_hours': 4}},
                        'plans': [{'name': 'P', 'target': {'vcenter': VC['host']}, 'steps': []}]},
           'options': {'tag_sync': False, 'feedback': {'consent': 'accepted', 'url': None}}}
    cour = {'repositories': [D1], 'slas': [sla('Or'), sla('Neuf')],
            'options': {'tag_sync': True, 'feedback': {'consent': 'refused', 'url': None}}}
    r = c.revenir_reglages(cour, anc)
    assert not set(r) & {'vcenters', 'proxmox', 'plugin', 'guest_credentials', 'kstore_nodes', 'assignments', 'proxmox_assignments'}
    assert r['repositories'] == [D1]
    # le SLA commun reprend sa valeur, celui créé depuis reste, celui supprimé depuis revient ; pas ceux d'un dépôt ou d'une bandothèque retirés
    assert [(x['name'], x['frequency_hours']) for x in r['slas']] == [('Or', 6), ('Neuf', 24), ('Argent', 24)]
    assert r['recovery'] == {'levels': {'silver': {'rpo_hours': 4}}}
    assert r['options'] == {'tag_sync': False, 'feedback': {'consent': 'refused', 'url': None}}


def test_retour_applique_donne_exactement_la_version_signee(base):
    """Sans quoi le socle signalerait un écart sans fin après chaque retour."""
    rs.appliquer({'repositories': [D1, D2], 'slas': [sla('Or', frequency_hours=6), sla('Argent')]})
    anc = rs.lire()
    db.x("DELETE FROM sla WHERE name='Argent'")
    rs.appliquer({'slas': [sla('Or', 'depot-b', frequency_hours=24), sla('Neuf')]})
    voulu = c.revenir_reglages(rs.lire(), anc)
    rs.appliquer(voulu)
    assert c.revenir_reglages(rs.lire(), voulu) == rs.lire()
    tri = lambda d: {**d, 'slas': sorted(d['slas'], key=lambda x: x['name'])}  # noqa: E731
    assert tri(rs.lire()) == tri(voulu)
    assert {x['name']: x['frequency_hours'] for x in rs.lire()['slas']} == {'Or': 6, 'Argent': 24, 'Neuf': 24}


# ============================================================================================== format et enregistrement
class Socle:
    """Contrôle de l'identité seul : le reste du socle est essayé chez lui."""
    IdentiteErreur = ValueError

    def identite_valider(self, i):
        return i


@pytest.fixture
def signe(base, monkeypatch):
    monkeypatch.setattr(m, 'socle', lambda: Socle())
    monkeypatch.setattr(c, 'lancer', lambda cmd, entree=None, delai=0: rs.lire() if cmd == 'lire' else rs.appliquer(entree))
    return m.FORMAT


def test_format(signe):
    d = signe.valider({'kastel': {'slas': [sla('Or')], 'assignments': []}})
    assert signe.lire(signe.texte(d).encode()) == d and list(d['kastel']) == ['slas']
    for k in ({'users': []}, {'slas': {}}, {'recovery': []}, []):
        if k:
            with pytest.raises(ValueError):
                signe.valider({'kastel': k})
    with pytest.raises(ValueError, match='4 Mio'):
        signe.valider({'kastel': {'slas': [{'x': 'a' * c.TAILLE_MAX}]}})


def test_changement_de_l_interface_signe(signe, monkeypatch):
    """Seule la section de kastel est reprise du service : nom, réseau et langue restent ceux de la version signée."""
    cour = signe.valider({'langue': 'en', 'syslog': '192.0.2.5'})
    vus = []
    monkeypatch.setattr(cycle, 'courante', lambda: cour)
    monkeypatch.setattr(cycle, '_enregistrer', lambda d, motif, auteur: vus.append((d, motif, auteur)) or {'n': 2})
    rs.appliquer({'repositories': [D1], 'slas': [sla('Or')]})
    assert c.op('reglages_enregistrer', {'auteur': 'alice', 'kastel': {'slas': []}, 'langue': 'fr'}, None) == {'n': 2}
    d, _, auteur = vus[0]
    assert auteur == 'alice' and d['langue'] == 'en' and d['syslog'] == '192.0.2.5' and d['kastel']['slas'][0]['name'] == 'Or'
    assert c.op('config_ecrire', {}, None) is None

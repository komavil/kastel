# SPDX-License-Identifier: AGPL-3.0-or-later
"""Infrastructure de sauvegarde : modèle tiré de la configuration réelle (hyperviseurs, appliance, dépôts principaux
et hors site, bandes, site B du PCA), états, schéma SVG (composant commun de ksocle), détail traduit, contraste des
couleurs d'état, API de l'interface."""
import re
import time
import xml.dom.minidom

import pytest

from compte import navigateur, simuler
from kastel import infra_sauvegarde as ix, reprise as rp

H = 3600
NOW = time.time()


def _depots(points_b=0, free_a=1 << 40, mounted_b=True):
    return [{'id': 'r1', 'name': 'depot-a', 'server': '192.0.2.40', 'export': '/srv/d', 'mounted': True,
             'total': 4 << 40, 'free': free_a, 'points': 12},
            {'id': 'r2', 'name': 'coffre-b', 'server': '198.51.100.40', 'export': '/srv/c', 'mounted': mounted_b,
             'total': 8 << 40, 'free': 7 << 40, 'points': points_b}]


@pytest.fixture()
def base(fresh_db):
    db = fresh_db
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot-a', 'nfs', '192.0.2.40', "
         "'/srv/d', 1)")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r2', 'coffre-b', 'nfs', "
         "'198.51.100.40', '/srv/c', 2)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', 'vcenter.example.org', 'svc', "
         "'AA', 1)")
    rp.modifier_niveau('gold', {'repository_id': 'r1', 'offsite_repository_id': 'r2'}, 'test')
    sid = rp.assurer_sla('gold', 'test')
    for i, err in enumerate((None, None, 'snapshot refusé')):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, seen, last_error) VALUES(?,?,?,?,?,?,?)',
             (f'u{i}', 'v1', f'vm-{i}', f'vm-{i}', sid, 1, err))
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) '
             "VALUES(?, ?, ?, 'r1', ?, 'incrémental', 'applicative', '{}')", (f'p{i}', f'u{i}', f'vm-{i}', int(NOW - H)))
    yield db


def _n(m, nid):
    return next(n for n in m['nodes'] if n['id'] == nid)


def test_modele_colonnes_et_roles(base):
    m = ix.modele(NOW, _depots())
    ids = {n['id']: n['col'] for n in m['nodes']}
    assert ids['vc-v1'] == 0 and ids['appliance'] == 1 and ids['depot-r1'] == 2 and ids['depot-r2'] == 3
    assert ids['bandes'] == 3 and ids['pca'] == 3
    # le dépôt hors site du niveau Gold est sur la rangée de son dépôt principal, relié par la copie hors site
    assert _n(m, 'depot-r2')['row'] == _n(m, 'depot-r1')['row']
    liens = {(li['from'], li['to']): li for li in m['links']}
    assert ('depot-r1', 'depot-r2') in liens and ('vc-v1', 'appliance') in liens
    assert ('appliance', 'depot-r1') in liens and ('appliance', 'bandes') in liens and ('appliance', 'pca') in liens
    assert _n(m, 'appliance')['rows'] >= max(n['row'] + n['rows'] for n in m['nodes'] if n['id'] != 'appliance')
    assert [z['label']['fr'] for z in m['zones']] == ['Production', 'Site principal', 'Hors site']


def test_etats(base):
    m = ix.modele(NOW, _depots())
    assert _n(m, 'vc-v1')['state'] == 'ko'                       # une VM protégée en échec
    assert _n(m, 'depot-r1')['state'] == 'ok'
    assert _n(m, 'depot-r2')['state'] == 'off'                   # hors site déclaré, aucune copie encore
    assert _n(m, 'bandes')['state'] == 'off'                     # pas encore pris en charge : jamais annoncé actif
    assert _n(m, 'pca')['state'] == 'ko'                         # Gold : PCA demandé, aucune cible
    assert {li['state'] for li in m['links'] if li['to'] == 'depot-r2'} == {'off'}
    base.x("UPDATE vm SET last_error=NULL")
    m = ix.modele(NOW, _depots(points_b=3, free_a=100 << 30, mounted_b=False))
    assert _n(m, 'vc-v1')['state'] == 'ok'
    assert _n(m, 'depot-r1')['state'] == 'warn'                  # moins de 10 % libres
    assert _n(m, 'depot-r2')['state'] == 'ko'                    # non monté


def test_sans_rien(fresh_db):
    m = ix.modele(NOW, [])
    ids = {n['id'] for n in m['nodes']}
    assert {'aucun-hyperviseur', 'aucun-depot', 'appliance', 'bandes', 'pca'} <= ids
    assert _n(m, 'aucun-depot')['state'] == 'ko'
    ix.SchemaInfra(m, 'fr').svg()                               # la mise en page passe sans lever


@pytest.mark.parametrize('lang', ['fr', 'en'])
def test_svg_et_detail(base, lang):
    r = ix.public(lang, NOW, _depots())
    xml.dom.minidom.parseString(r['svg'])                       # SVG bien formé
    ids = re.findall(r'data-boite="([^"]+)"', r['svg'])
    assert set(ids) == {n['id'] for n in r['nodes']} and len(ids) == len(set(ids))
    assert 'tabindex="0"' in r['svg'] and 'role="button"' in r['svg']   # accessible au clavier
    for e in ('ok', 'ko', 'off'):
        assert f'ki-n-{e}' in r['svg']
    assert r['states'] == ix.LIB_ETAT[lang]
    d = {n['id']: n for n in r['nodes']}
    assert all(isinstance(x['k'], str) for n in r['nodes'] for x in n['detail'])
    assert {x['type'] for n in r['nodes'] for x in n['detail']} <= {'int', 'text', 'bytes', 'date'}
    assert d['depot-r1']['state_label'] == ix.LIB_ETAT[lang]['ok']
    if lang == 'en':
        assert 'Off-site' in r['svg'].replace('OFF-SITE', 'Off-site') and 'Hors site' not in r['svg']
    assert '.ki-ok' in r['css'] and '.psv .ps-svg' in r['css']
    # aucun texte de style tiers dans ce qui est affiché
    assert not re.search(r'NSX|Clarity|façon|style ', r['svg'])


def test_langue_refusee(base):
    with pytest.raises(ValueError):
        ix.public('de', NOW, _depots())


def test_octets():
    assert ix.octets(0, 'fr') == '0 o' and ix.octets(1536, 'en') == '1.5 KB'
    assert ix.octets(3 << 40, 'fr') == '3,0 To' and ix.octets(None, 'en') == '—'


def _lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in c]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]


def _contraste(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + .05) / (lb + .05)


def test_contraste_des_etats():
    from kastel._vendor.ksocle.ports import schema as ps
    for e, c in ix.ETAT_CLAIR.items():
        for fond in (ps.CLAIR['bx'], ps.CLAIR['bg'], ps.CLAIR['zone']):
            assert _contraste(c, fond) >= 3, (e, c, fond)
    for e, c in ix.ETAT_SOMBRE.items():
        for fond in (ps.SOMBRE['bx'], ps.SOMBRE['bg'], ps.SOMBRE['zone']):
            assert _contraste(c, fond) >= 3, (e, c, fond)


def test_api_lecteur(base, monkeypatch):
    from kastel import repos
    monkeypatch.setattr(repos, 'all_repos', lambda: _depots())
    simuler(monkeypatch, {'role': 'reader', 'nom': 'lecteur'})
    c = navigateur()
    r = c.get('/api/v1/infrastructure?lang=en')
    assert r.status_code == 200 and r.json()['lang'] == 'en' and '<svg' in r.json()['svg']
    assert c.get('/api/v1/infrastructure?lang=xx').status_code == 400


def test_caracteres_de_controle_retires(base):
    """Un nom de dépôt avec caractères de contrôle ou d'inversion du texte : SVG toujours du XML valide, rien
    d'injecté, détail nettoyé."""
    import xml.etree.ElementTree as ET
    d = _depots()
    d[0]['name'] = 'nas\x01\x0b<script>"\u202e'
    r = ix.public('fr', NOW, d)
    ET.fromstring(r['svg'])
    assert '<script>' not in r['svg'] and '\x01' not in r['svg'] and '\u202e' not in r['svg']
    n = next(n for n in r['nodes'] if n['id'] == f"depot-{d[0]['id']}")
    assert n['label'] == 'nas<script>"'

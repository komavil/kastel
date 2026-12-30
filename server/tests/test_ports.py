"""Page « Ports » (section Ports v2 commune) : données servies = données générées depuis tools/docs/ports_data.py,
ports entrants égaux au pare-feu de l'appliance, aucune commande de pare-feu, et état du plugin lisible quand
vCenter est sans identifiants (la page Réglages ne doit pas échouer)."""
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pytest

from compte import navigateur, simuler

RACINE = Path(__file__).resolve().parents[2]
DOCS = RACINE / 'tools' / 'docs'


def _module(nom, chemin):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


sys.path.insert(0, str(DOCS))
from ksocle.ports import schema as PS  # noqa: E402  (ksocle figé dans kastel/_vendor)
D = _module('ports_data', DOCS / 'ports_data.py').DONNEES
APPLIANCE = D['flows'][0]['dst']


@pytest.fixture()
def client(fresh_db, monkeypatch):

    simuler(monkeypatch, {'role': 'admin'})
    yield navigateur()


def test_ports_api_egale_donnees_generees(client):
    d = client.get('/api/v1/ports').json()
    assert d == json.loads(json.dumps(PS.module_ui(D), ensure_ascii=False)), \
        'ports-data.json périmé : relancer python3 tools/docs/schema-ports.py'
    for lg in ('fr', 'en'):
        assert [s['id'] for s in d[lg]['schemas']] == ['meme-reseau', 'reseau-sauvegarde', 'pare-feu', 'reseau-test',
                                                       'autonome']
    ids = {f['id'] for f in D['flows']}
    assert {'ui', 'vcenter', 'esxi', 'nfs', 'test', 'dns', 'ntp'} <= ids


def test_ports_entrants_egaux_au_pare_feu():
    """Les ports TCP entrants déclarés sont ceux qu'ouvre appliance/nftables.conf, plus le 22 de l'accès système, que le socle
    seul ouvre pour une durée : jamais dans les règles livrées, jamais présenté comme requis."""
    nft = (RACINE / 'appliance' / 'nftables.conf').read_text(encoding='utf-8')
    ouverts = {int(p) for p in re.search(r'tcp dport \{([^}]*)\}', nft).group(1).replace(' ', '').split(',')}
    declares = {int(f['port']) for f in D['flows'] if f['dst'] == APPLIANCE and f['proto'] == 'TCP'}
    assert 22 not in ouverts and declares == ouverts | {22}
    assert [f['id'] for f in D['flows'] if f['dst'] == APPLIANCE and f['port'] == '22' and not f['required']] == ['acces-ssh']


def test_pas_de_commandes_de_pare_feu():
    """Plus de règles à copier (nftables, ufw…) dans la page Ports, son API, le plugin ni la doc des ports."""
    motif = re.compile(r'\b(nft |nftables|ufw |firewall-cmd|iptables|netsh|New-NetFirewallRule)', re.I)
    for p in ('server/kastel/static/pages/ports.js', 'server/kastel/static/ports/ports-data.json',
              'server/kastel/ports.py', 'plugin/src/app/vues/global.component.ts', 'docs/ports.md', 'docs/ports.en.md',
              'docs/ports.html', 'README.md'):
        assert not motif.search((RACINE / p).read_text(encoding='utf-8')), p


def test_plugin_etat_sans_mot_de_passe(client, fresh_db):
    fresh_db.x('INSERT INTO vcenter(id,host,username,thumbprint,created) VALUES(?,?,?,?,?)',
                     ('vc1', 'vcenter.demo', 'svc', 'AA', int(time.time())))
    r = client.get('/api/v1/plugin?vcenter_id=vc1')
    assert r.status_code == 200
    j = r.json()
    assert j['registered'] is None and j['vcenter'] == 'vcenter.demo'
    assert j['error'] == 'mot de passe du vCenter vcenter.demo absent'


def test_fichiers_d_interface_revalides_par_le_navigateur(client):
    """0.5.1 : un navigateur gardait en cache heuristique pages/ports.js de la 0.4.0 (lit d.flux, absent des données
    v2) → « rows is undefined ». /static/*, le composant Ports et la page d'entrée portent Cache-Control: no-cache,
    la revalidation par ETag rend un 304 ; l'API n'est pas touchée."""
    r = client.get('/static/pages/ports.js')
    assert r.status_code == 200 and r.headers['cache-control'] == 'no-cache' and r.headers.get('etag')
    r304 = client.get('/static/pages/ports.js', headers={'If-None-Match': r.headers['etag']})
    assert r304.status_code == 304 and r304.headers['cache-control'] == 'no-cache'
    assert client.get('/static/ports-view.js').headers['cache-control'] == 'no-cache'
    assert client.get('/').headers['cache-control'] == 'no-cache'
    assert client.get('/api/v1/ports').headers['cache-control'] == 'no-store'      # API : jamais gardée (revue 0.6.0 N3-9)


def test_page_ports_lit_les_donnees_v2():
    js = (RACINE / 'server' / 'kastel' / 'static' / 'pages' / 'ports.js').read_text(encoding='utf-8')
    assert 'PortsView.render' in js and 'd.flux' not in js

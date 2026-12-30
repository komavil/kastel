"""Image Docker (KASTEL_CONTENEUR=1) : pas de hot-add (l'UUID lu serait celui de l'hôte Docker), mise à jour par
l'image et non par fichier .kastel, redémarrage après restauration par la sortie du processus (Docker le relance),
Dockerfile et docker-compose livrés cohérents (non root, HEALTHCHECK, labels OCI, ksocle-maj désactivé par défaut)."""
import os
import re

import pytest

from kastel import app as kapp
from kastel import appbackup, config, hotadd

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


@pytest.fixture
def conteneur(monkeypatch):
    monkeypatch.setattr(config, 'CONTENEUR', True)
    monkeypatch.delenv('KASTEL_SELF_UUID', raising=False)


def test_hotadd_refuse_en_conteneur(conteneur):
    with pytest.raises(hotadd.HotAddError, match='Docker'):
        hotadd._dmi_uuids()


def test_mise_a_jour_par_image(conteneur, monkeypatch):
    monkeypatch.setattr(kapp.socle_kastel, 'actif', lambda: False)
    r = kapp.updates(None)
    assert r['container'] is True and r['sources'] == ['docker']
    assert r['command'] == 'docker compose pull && docker compose up -d'


def test_hors_conteneur_inchange(monkeypatch):
    monkeypatch.setattr(config, 'CONTENEUR', False)
    monkeypatch.setattr(kapp.socle_kastel, 'actif', lambda: False)
    r = kapp.updates(None)
    assert r['container'] is False and r['sources'] == ['image'] and r['command'] is None


def test_redemarrage_par_sortie(conteneur, monkeypatch):
    monkeypatch.setattr(config, 'SIMULATION', False)
    vus = []

    class Minuterie:
        def __init__(self, delai, f, args):
            vus.append((delai, f, args))

        def start(self):
            vus.append('lance')
    import threading
    monkeypatch.setattr(threading, 'Timer', Minuterie)
    monkeypatch.setattr(appbackup.subprocess, 'run', lambda *a, **k: pytest.fail('systemd-run appelé'))
    appbackup._redemarrer(False)
    assert vus == [(3, os._exit, (75,)), 'lance']


def _lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def test_dockerfile():
    d = _lire('Dockerfile')
    assert re.search(r'^USER 1000:1000$', d, re.M) and 'HEALTHCHECK' in d and 'KASTEL_CONTENEUR=1' in d
    for lab in ('title', 'version', 'licenses', 'source', 'description'):
        assert f'org.opencontainers.image.{lab}' in d, lab
    assert 'AGPL-3.0-or-later' in d


def test_compose():
    import yaml
    c = yaml.safe_load(_lire('deploiement', 'docker-compose.yml'))
    s = c['services']
    assert 'profiles' not in s['kastel'] and s['kastel']['read_only'] is True
    assert s['kastel']['cap_drop'] == ['ALL'] and 'no-new-privileges:true' in s['kastel']['security_opt']
    for n in ('ksocle-maj', 'ksocle-maj-proxy', 'ksocle-maj-init'):
        assert s[n]['profiles'] == ['maj'], n                         # désactivé par défaut
    assert not any('docker.sock' in v for v in s['kastel'].get('volumes', []))
    assert any('docker.sock' in v for v in s['ksocle-maj-proxy']['volumes'])       # proxy seul détenteur du socket
    assert s['ksocle-maj-proxy']['command'] == ['python', '-m', 'ksocle_maj', 'proxy']
    assert '@sha256:' in s['ksocle-maj-init']['image']                             # images figées (revue 0.1.0)
    assert 'ksocle-maj-jeton:/run/ksocle-maj:ro' in s['kastel']['volumes']
    assert s['ksocle-maj']['environment']['KSOCLE_MAJ_SERVICES'] == 'kastel'
    assert c['networks']['maj']['internal'] is True and c['networks']['maj-docker']['internal'] is True


def test_jamais_appliance_en_conteneur(monkeypatch):
    """Dans l'image, /proc/cmdline est celui de l'hôte Docker : un hôte « boot=socle » ne fait pas de kastel une
    appliance immuable (pages et routes du socle restent inactives)."""
    from kastel import socle_kastel
    monkeypatch.delenv('KASTEL_SOCLE_ACTIF', raising=False)
    monkeypatch.setenv('KASTEL_CONTENEUR', '1')
    assert socle_kastel.actif() is False


def test_chart_helm():
    """Chart pilote : même image que le compose, un seul pod (SQLite, Recreate), non root, racine en lecture seule,
    sondes HTTPS, pas de jeton d'API Kubernetes monté, volume gardé par helm uninstall."""
    import yaml
    v = yaml.safe_load(_lire('deploiement', 'helm', 'kastel', 'values.yaml'))
    assert v['image']['repository'] == 'ghcr.io/komavil/kastel'
    d = _lire('deploiement', 'helm', 'kastel', 'templates', 'deployment.yaml')
    for attendu in ('replicas: 1', 'type: Recreate', 'runAsNonRoot: true', 'readOnlyRootFilesystem: true',
                    'allowPrivilegeEscalation: false', 'drop: [ALL]', 'automountServiceAccountToken: false',
                    'scheme: HTTPS'):
        assert attendu in d, attendu
    assert 'helm.sh/resource-policy: keep' in _lire('deploiement', 'helm', 'kastel', 'templates', 'pvc.yaml')

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Essais communs de ksocle (commun/, copie figée) appliqués à kastel."""
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent / 'commun'))
sys.path.insert(1, str(RACINE / 'server' / 'kastel' / '_vendor'))

VOIES = 'pas de voie « services » (montages, périphériques) → test_voies_sans_echange_a_chaud'
MACHINE = 'service simulé par le module principal des autres applis (main.socle) → server/tests/test_acces_scelles.py'
SANS_OBJET = {
    'test_unites_systemd': 'service root, avec montages et périphériques → test_unite_du_service',
    'test_uid_fixe_identique_partout': 'service root ; comptes des paquets Debian → server/tests/test_deux_images.py',
    'test_pare_feu_redirections': '443 servi en direct → test_pare_feu',
    'test_repris_du_socle': 'règles udev et générateur des paquets de stockage → server/tests/test_deux_images.py',
    'test_script_de_construction': 'ntfs-3g refait et moteur Rust → server/tests/test_deux_images.py',
    'test_coupure_surveillee_par_l_appli': 'boucles lancées par ksocle.admin → test_boucles_de_surveillance',
    'test_taches_de_fond_du_service': 'boucles lancées par ksocle.admin → test_boucles_de_surveillance',
    'test_s1_03_service_sans_memoire_wx_ni_canal_vmware': 'service root qui lance le moteur → test_unite_du_service',
    'test_s2_05_livrables_signes': 'service root → test_livrables_signes',
    'test_s1_06_compte_du_service_aussi_enferme_que_le_service': 'service root : aucun compte à enfermer',
    'test_unites_fabriquees_a_la_construction': 'unité du service propre à kastel → test_unites_fabriquees',
    'test_commandes_de_secours_sans_charger_l_appli': 'kastel ouvre sa propre base → server/tests/test_acces_admin.py',
    'test_reglages_effaces_donnees_et_audit_gardes': 'base propre à kastel (kastel.db) → test_reglages_effaces',
    'test_services_toutes_les_unites_qui_executent_l_appli': VOIES,
    'test_declaration_comprise_par_le_socle': VOIES,
    'test_dossiers_a_chaud_sont_ceux_de_la_construction': VOIES,
    'test_bascule_reussie': VOIES,
    'test_bascule_ratee_ancienne_version_reprise': VOIES,
    'test_bascule_refusee_pendant_un_travail': VOIES,
    'test_appli_deja_malade_pas_de_voie_services': VOIES,
}


def pytest_collection_modifyitems(items):
    for i in items:
        if i.path.parent.name != 'commun':
            continue
        raison = SANS_OBJET.get(i.originalname) or (MACHINE if {'machine'} & set(i.fixturenames) else None)
        if raison or i.originalname == 'test_hors_appliance_rien_ne_change':
            i.add_marker(pytest.mark.skip(reason=raison or MACHINE))


@pytest.fixture(autouse=True)
def _declaration_relue():
    """Les modules de kastel_socle prennent le moteur à leur import : relus avec lui à chaque essai."""
    for x in [x for x in sys.modules if x.startswith('kastel_socle.')]:
        del sys.modules[x]
        paquet, nom = sys.modules['kastel_socle'], x.rsplit('.', 1)[1]
        if hasattr(paquet, nom):
            delattr(paquet, nom)
    yield

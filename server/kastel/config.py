# SPDX-License-Identifier: AGPL-3.0-or-later
"""Chemins et réglages de l'appliance (surchargeables par variables d'environnement pour les tests)."""
import os

# KASTEL_DONNEES : dossier de kastel sur le disque de données de l'appliance, posé par le moteur root. Les clés de chiffrement des dépôts
# sont avec la base, jamais dans /etc/kastel, que « réinitialiser les réglages » vide
_DONNEES = os.environ.get('KASTEL_DONNEES', '')
VAR = os.environ.get('KASTEL_VAR') or _DONNEES or '/var/lib/kastel'
ETC = os.environ.get('KASTEL_ETC') or (os.path.join(_DONNEES, 'cles') if _DONNEES else '/etc/kastel')
DB = os.environ.get('KASTEL_DB', os.path.join(VAR, 'kastel.db'))
SECRET_KEY = os.environ.get('KASTEL_SECRET_KEY', os.path.join(ETC, 'secret.key'))
TLS_CERT = os.environ.get('KASTEL_TLS_CERT', os.path.join(ETC, 'tls.crt'))
TLS_KEY = os.environ.get('KASTEL_TLS_KEY', os.path.join(ETC, 'tls.key'))
# Montages : dépôts NFS (/srv/kastel/depots/<id>), points montés pour la restauration de fichiers
DEPOTS = os.environ.get('KASTEL_DEPOTS', '/srv/kastel/depots')
MONTAGES = os.environ.get('KASTEL_MONTAGES', '/srv/kastel/montages')
TRAVAIL = os.environ.get('KASTEL_TRAVAIL', os.path.join(VAR, 'travail'))
ENGINE = os.environ.get('KASTEL_ENGINE', '/usr/bin/kastel')
# Carte réseau de l'appliance branchée sur le groupe de ports isolé des tests de restaurabilité
def _lab_iface() -> str:
    try:
        with open(os.path.join(ETC, 'lab-iface')) as f:
            return f.read().strip() or 'ens224'
    except OSError:
        return 'ens224'


LAB_IFACE = os.environ.get('KASTEL_LAB_IFACE') or _lab_iface()
# Agent Hyper-V (Windows) servi aux hôtes pour l'installation : construit avec l'appliance (construire-etape.sh)
HV_AGENT = os.environ.get('KASTEL_HV_AGENT', os.path.join(os.path.dirname(__file__), 'agent', 'kastel-hv-agent.exe'))
SIMULATION = os.environ.get('KASTEL_SIMULATION') == '1'      # tests unitaires : aucune commande système réelle
# Image Docker (KASTEL_CONTENEUR=1, posé par le Dockerfile) : pas de systemd, pas de hot-add, mise à jour par l'image
CONTENEUR = os.environ.get('KASTEL_CONTENEUR') == '1'
COMMANDE_MAJ_CONTENEUR = 'docker compose pull && docker compose up -d'

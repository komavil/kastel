# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kastel : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console, coupure sur faille) est commun : ksocle.appliance, jamais recopié ici.

Le service tourne en root (montages, device-mapper, nbd, bandes) : son unité est celle de kastel. Le moteur commun reste un
processus à part ; il ne charge pas le code de kastel, il lance `python3 -m kastel.reglages_socle`.

  configuration.py  réglages de sauvegarde dans la configuration signée

Les imports restent dans les fonctions : ce module est lu avant que le moteur commun existe."""
from ksocle.appliance import Travail, declarer

H = 3600
# secondes sans preuve d'avancement au-delà desquelles un travail est tenu pour bloqué. 8 h : plus que la plus longue étape muette
# (script SQL Server dans une VM, 6 h ; tâche Proxmox VE, 2 h ; script invité, 30 min ; commande de bande, 15 min)
TRAVAUX = {
    'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 8 * H),
    'restauration': Travail('restauration en cours', 'restore in progress', 8 * H),
    'test': Travail('test de restauration ou de reprise en cours', 'restore or recovery test in progress', 8 * H),
    'reprise': Travail('reprise d\'activité en cours', 'recovery in progress', 8 * H),
    'bande': Travail('travail sur bande en cours', 'tape job in progress', 8 * H),
    'hors_site': Travail('copie hors site en cours', 'off-site copy in progress', 8 * H),
    'retention': Travail('rétention en cours', 'retention in progress', 8 * H),
    'pca': Travail('réplication PCA en cours', 'replication in progress', 8 * H),
    'sauvegarde_appli': Travail('sauvegarde de kastel en cours', 'backup of kastel in progress', 8 * H),
    'session': Travail('session en cours', 'running session', 8 * H),
    'index': Travail('indexation de fichiers en cours', 'file indexing in progress', 8 * H),
    'telechargement': Travail('téléchargement de fichiers en cours', 'file download in progress', H),
    'navigation': Travail('point de sauvegarde ouvert pour en parcourir les fichiers', 'recovery point open for file browsing', H // 2),
    'restauration_appli': Travail('restauration de kastel en cours', 'restore of kastel in progress', 2 * H),
    'envoi': Travail('envoi d\'un fichier en cours', 'file upload in progress', H),
    'controle': Travail('contrôle d\'un dépôt en cours', 'repository check in progress', 8 * H),
    'operation': Travail('réglage ou création en cours', 'setting or creation in progress', H),
}


def _format():
    from .configuration import Configuration
    return Configuration('kastel')


def _op(action, a, confirmer):
    from . import configuration
    return configuration.op(action, a, confirmer)


def _env(adresse, langue, secret):
    from .configuration import chemins
    return chemins()


def _hook(nom):
    def appel(*a):
        from . import configuration
        return getattr(configuration, nom)(*a)
    return appel


declarer(
    nom='kastel', uid=0, unite_propre=True, depot='komavil/kastel', paquet='kastel', entree='app', module_ctl='kastel.cli',
    # 443 en direct : kastel sert aussi 443 aux hôtes Hyper-V et au vSphere Client
    port_https=443, sante='/health', coupure_garder=('/api/v1/hyperv/agent/',),
    travaux=TRAVAUX, intouchables=('restauration_appli', 'restauration', 'reprise'), env=_env, format=_format, actions=('reglages_enregistrer', 'identite_ecrire'), op=_op,
    occupe=_hook('occupe'), premier=_hook('premier'), deploiement=_hook('deploiement'),
    tables_reglages=('kastel.db:setting',))

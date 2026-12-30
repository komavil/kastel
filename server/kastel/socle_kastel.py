# SPDX-License-Identifier: AGPL-3.0-or-later
"""kastel sur l'appliance immuable : client du moteur root commun (ksocle.appliance, déclaration appliance/kastel_socle). La page
« Système immuable », la configuration signée, les mises en service, le premier démarrage et la console sont ceux de ksocle.

Ce module ne fait que trois choses : dire si le moteur est là, lui faire signer les réglages après un changement fait par une personne
(jamais au démarrage ni à heure fixe) et avant l'arrêt du service, lui faire changer le nom, le réseau et l'heure de la machine.
Hors appliance (Docker, développement) : rien."""
from __future__ import annotations

import os
import threading
import time

from fastapi import HTTPException

from ksocle.appliance.page import Moteur

REGROUPEMENT = 5.0                       # secondes : requêtes d'une même action
ENREGISTRER_MAX = 15.0                   # un arrêt n'attend jamais plus
_change = threading.Event()
_verrou = threading.Lock()
_differee: list[dict] = []               # identité demandée par le fichier du déploiement, posée par le moteur qui l'applique


def moteur() -> Moteur:
    return Moteur(os.environ.get('KASTEL_SOCLE_SOCK', ''))


def actif() -> bool:
    return moteur().actif()


def appeler(action: str, **args):
    """Action du moteur root ; RuntimeError avec sa raison s'il refuse."""
    try:
        return moteur().appeler(action, **args)
    except HTTPException as e:
        raise RuntimeError(str(e.detail)) from None


# ============================================================================================== configuration signée
def signaler_changement() -> None:
    _change.set()


def enregistrer(auteur: str = 'kastel', motif: str = 'changement dans l\'interface') -> bool:
    """Réglages en service signés en nouvelle version (rien d'écrit s'ils n'ont pas changé). Faux : pas enregistrés, repris au
    prochain changement et à l'arrêt ; une alerte le dit."""
    if not actif():
        return True
    from . import db
    with _verrou:
        _change.clear()
        try:
            appeler('reglages_enregistrer', auteur=auteur, motif=motif)
        except RuntimeError as e:
            _change.set()
            db.alert('error', 'systeme', 'configuration', f'réglages non enregistrés dans la configuration signée : {str(e)[:500]}')
            return False
    db.x("UPDATE alert SET acked=1 WHERE kind='systeme' AND target='configuration' AND acked=0")
    return True


def enregistrer_avant_arret() -> None:
    """Changement pas encore signé : signé maintenant, sans retenir l'arrêt plus de ENREGISTRER_MAX."""
    if not _change.is_set() or not actif():
        return
    t = threading.Thread(target=enregistrer, args=('kastel', 'arrêt du service'), daemon=True, name='kastel-config-arret')
    t.start()
    t.join(ENREGISTRER_MAX)


def _boucle() -> None:
    while True:
        _change.wait()
        time.sleep(REGROUPEMENT)
        try:
            ok = enregistrer()
        except Exception as e:  # noqa: BLE001 - ce fil ne meurt pas en silence
            print(f'configuration non enregistrée : {type(e).__name__} : {e}', flush=True)
            ok = False
        if not ok:
            time.sleep(60)


def a_l_essai() -> bool:
    """Image démarrée (socle ou kastel) pas encore validée par le contrôle de santé."""
    try:
        e = appeler('etat') or {}
    except RuntimeError:                                 # moteur muet : la file part
        return False
    appli = next((i for i in (e.get('deux_images') or {}).get('images') or [] if i.get('couche') == 'appli'), {})
    essai = appli.get('essai') or {}
    return bool(e.get('essai')) or (bool(essai) and essai.get('version') == appli.get('version') and appli.get('origine') != 'chaud')


def demarrer() -> None:
    if not actif():
        return
    from . import sante, travaux
    t = threading.Thread(target=_boucle, daemon=True, name='kastel-socle-config')
    t.start()
    sante.fils.append(t)
    travaux.attendre_validation(a_l_essai)


# ============================================================================================== nom, réseau et heure de la machine
def identite() -> dict | None:
    """Identité de la configuration signée ; None hors appliance ou moteur muet."""
    if not actif():
        return None
    try:
        return ((appeler('config_courante') or {}).get('config') or {}).get('identite')
    except RuntimeError:
        return None


def identite_ecrire(modif: dict, auteur: str) -> bool:
    """`modif` : hostname, domaine, fuseau, ntp, dns, passerelle, adresse (« » : DHCP) de la carte de management. Signée puis appliquée par
    le moteur. Faux hors appliance : c'est l'hôte qui règle sa machine."""
    if _differee:
        _differee[0].update(modif)
        return True
    if not actif():
        return False
    appeler('identite_ecrire', identite=modif, auteur=auteur)
    return True


def alertes() -> list[dict]:
    """Alertes du système immuable, pour la page Alertes et l'e-mail."""
    if not actif():
        return []
    try:
        d = appeler('alertes') or {}
    except RuntimeError as e:
        return [{'code': 'moteur', 'niveau': 'danger', 'ts': 0, 'titre': 'Moteur du système immuable muet',
                 'titre_en': 'Immutable system engine not answering', 'message': str(e)[:300]}]
    return [{'code': c, **a} for c, a in d.items()]


def commande_redemarrage() -> list[str]:
    """Redémarrage de la machine. Sur l'appliance, toujours le redémarrage complet du socle : « systemctl reboot » y devient un kexec ou un
    soft-reboot si une mise en service a été préparée."""
    return ['/usr/sbin/socle', 'redemarrer-complet'] if actif() else ['systemctl', 'reboot']

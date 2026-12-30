"""kastel : sauvegarde et restauration de machines virtuelles vSphere (contrôleur, API, interface)."""
import os

_v = os.path.join(os.path.dirname(__file__), 'VERSION')
__version__ = open(_v).read().strip() if os.path.exists(_v) else '0.0.1-alpha'

_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_vendor')
if _VENDOR not in __import__('sys').path:
    # ksocle figé (bibliothèque commune, _vendor/KSOCLE), en fin de chemin : un fichier de _vendor ne masque jamais
    # un module de la bibliothèque standard (revue kstore 1.9.0, N2-3) ; _vendor ne contient que ksocle et repli
    # (bibliothèque commune de réplication copiée de kigrate, _vendor/REPLI)
    __import__('sys').path.append(_VENDOR)

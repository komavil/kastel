# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresses et valeurs saisies que root recopie dans un fichier de configuration (systemd-networkd, timesyncd, identifiants de
montage). `ipaddress` accepte n'importe quel texte après « % » (zone d'une adresse IPv6), retour à la ligne compris : une
passerelle « fe80::1%x\\nDNS=… » ajouterait une directive. Aucune zone n'a de sens ici, elle est refusée partout."""
from __future__ import annotations

import ipaddress


def ip(v) -> str:
    """Adresse IP sous sa forme normale, sans zone ; ValueError sinon."""
    if not isinstance(v, str) or '%' in v:
        raise ValueError('adresse IP attendue')
    return str(ipaddress.ip_address(v))


def interface(v) -> ipaddress.IPv4Interface | ipaddress.IPv6Interface:
    """Adresse avec préfixe, sans zone ; ValueError sinon."""
    if not isinstance(v, str) or '%' in v:
        raise ValueError('adresse avec préfixe attendue (ex. 192.0.2.30/24)')
    return ipaddress.ip_interface(v)


def une_ligne(v) -> bool:
    """Vrai si la valeur tient sur une ligne : ni retour à la ligne, ni autre caractère de contrôle (fichier « clé=valeur »)."""
    return isinstance(v, str) and not any(ord(c) < 32 or ord(c) == 127 or c in '\x85\u2028\u2029' for c in v)

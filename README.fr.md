<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kastel-logo-sombre.svg">
    <img alt="kastel" src="docs/logo/kastel-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Sauvegarde et reprise de machines virtuelles** : VMware vSphere, Proxmox VE et Hyper-V. Chaque point peut être démarré sur un réseau
isolé pour prouver qu'il fonctionne. Version alpha. *[English](README.md)*

![Virtual machine](docs/screenshots/vm-detail-dark-fr.png)

## Télécharger

[Dernière version](https://github.com/komavil/kastel/releases)

| Système | Fichier |
|---|---|
| VMware vSphere | `kastel-<version>.ova` |
| Proxmox VE, Hyper-V, KVM, serveur physique | `kastel-<version>-amd64.iso` |
| Serveur physique, depuis une clé USB | `kastel-<version>-usb-amd64.img.xz` |
| Docker | [docker-compose.yml](deploiement/docker-compose.yml) |

Après l'installation, ouvrir `https://<adresse>/`. Sauvegarder des VM vSphere et parcourir les fichiers demandent l'appliance, pas Docker.

## Fonctions

- **Sauvegarde** : incrémentale, dédupliquée, chiffrée
- **Restauration** : machine virtuelle, fichiers, recherche de fichiers
- **Tests de restauration** sur un réseau isolé
- **Niveaux de service** par dossier, étiquette ou machine virtuelle
- **Partages de fichiers** : NFS et SMB
- **Copies hors site** : S3, SFTP, bandes LTO
- **Plans de reprise** avec durée mesurée
- **SQL Server** : journaux, retour à un instant
- **Active Directory** : objets, forêt
- **Plugin du vSphere Client**
- **Connexion** : comptes locaux avec double authentification, OpenID Connect, Active Directory
- **Thème** : clair ou sombre
- **Langues** : français, anglais

SQL Server, Active Directory, plans de reprise et bandes n'ont pas encore été essayés sur du matériel réel.

Garder la phrase secrète du dépôt : sans elle, les sauvegardes sont illisibles.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Journal des versions](CHANGELOG.md)

Construit sur [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code. Version 0.0.1-alpha : essayer ses restaurations avant la production.

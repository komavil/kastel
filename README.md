<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kastel-logo-sombre.svg">
    <img alt="kastel" src="docs/logo/kastel-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Backup and recovery for virtual machines**: VMware vSphere, Proxmox VE and Hyper-V. Every restore point can be started on an isolated
network to prove it works. Alpha version. *[Français](README.fr.md)*

![Dashboard](docs/screenshots/dashboard-dark-en.png)

## Download

[Latest release](https://github.com/komavil/kastel/releases)

| System | File |
|---|---|
| VMware vSphere | `kastel-<version>.ova` |
| Proxmox VE, Hyper-V, KVM, physical server | `kastel-<version>-amd64.iso` |
| Physical server, from a USB drive | `kastel-<version>-usb-amd64.img.xz` |
| Docker | [docker-compose.yml](deploiement/docker-compose.yml) |

After installation, open `https://<address>/`. Backing up vSphere virtual machines and browsing files need the appliance, not Docker.

## Features

- **Backup**: incremental, deduplicated, encrypted
- **Restore**: virtual machine, files, file search
- **Restore tests** on an isolated network
- **Service levels** by folder, tag or virtual machine
- **File shares**: NFS and SMB
- **Off-site copies**: S3, SFTP, LTO tape
- **Recovery plans** with measured recovery time
- **SQL Server**: logs, point-in-time restore
- **Active Directory**: objects, forest
- **vSphere Client plugin**
- **Sign-in**: local accounts with two-factor codes, OpenID Connect, Active Directory
- **Theme**: light or dark
- **Languages**: English, French

SQL Server, Active Directory, recovery plans and tape have not been tried on real equipment yet.

| | |
|---|---|
| ![Virtual machine](docs/screenshots/vm-detail-dark-en.png) | ![File search](docs/screenshots/file-search-dark-en.png) |

Keep the repository passphrase safe: without it, backups cannot be read.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

Built on [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Version 0.0.1-alpha: test your restores before production.

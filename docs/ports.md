# kastel — Ports et flux réseau

L'appliance n'écoute que sur 443/TCP (interface, API, plugin) ; SSH (22/TCP) est fermé d'usine et ne s'ouvre qu'avec l'accès système. Tous les autres flux sont ouverts par l'appliance, sauf ceux des agents Hyper-V, qui viennent à elle sur 443/TCP.

### Tout sur le réseau de management

Le plus simple : seul le pare-feu de l'appliance s'applique.

![Tout sur le réseau de management](images/ports-meme-reseau-fr.svg)

### Dépôt sur un réseau de sauvegarde

Le routeur ne laisse passer que 2049/TCP depuis kastel. Autres flux : premier schéma.

![Dépôt sur un réseau de sauvegarde](images/ports-reseau-sauvegarde-fr.svg)

### Pare-feu entre production et sauvegarde

Pare-feu entre les deux zones : ouvrir ces flux, plus les optionnels utilisés (tableau).

![Pare-feu entre production et sauvegarde](images/ports-pare-feu-fr.svg)

### Réseau de test isolé

La carte 2 de kastel rejoint le groupe de ports sans uplink le temps du test.

![Réseau de test isolé](images/ports-reseau-test-fr.svg)

### Reprise sans l'appliance

L'outil autonome lit le dépôt en NFS, en lecture seule (export OVF, disque, montage).

![Reprise sans l'appliance](images/ports-autonome-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Navigateur des administrateurs → Appliance kastel | 443 | TCP |
| Poste de l'administrateur → Appliance kastel _(optionnel)_ — accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| vCenter (vsphere-ui) → Appliance kastel _(optionnel)_ — plugin du vSphere Client (manifeste, paquet) | 443 | TCP |
| Navigateur (vSphere Client) → Appliance kastel _(optionnel)_ — vues du plugin | 443 | TCP |
| Agent kastel-hv-agent (hôtes Hyper-V) → Appliance kastel _(optionnel)_ — longue interrogation HTTPS, certificat épinglé ; l'agent n'écoute sur aucun port | 443 | TCP |
| Supervision → Appliance kastel _(optionnel)_ | — | ICMP |
| Appliance kastel → vCenter | 443 | TCP |
| Appliance kastel → Hôtes ESXi — NFC (restauration), fichiers de l'invité | 443 | TCP |
| Appliance kastel → Nœuds Proxmox VE _(optionnel)_ — API REST (jeton API, certificat épinglé) | 8006 | TCP |
| Appliance kastel → Nœuds Proxmox VE _(optionnel)_ — données des sauvegardes et restaurations (clé de l'appliance, clé d'hôte épinglée) | 22 | TCP |
| Appliance kastel → Dépôt NFS (kstore) — NFS 4 seulement : ni rpcbind (111) ni mountd | 2049 | TCP |
| Appliance kastel → Nœuds kstore _(optionnel)_ — paramétrage et conformité (jeton d'API, certificat épinglé, les deux nœuds en HA) | 443 | TCP |
| Appliance kastel → NAS / serveurs de fichiers _(optionnel)_ — partages SMB, cliché VSS par FSRVP | 445 | TCP |
| Appliance kastel → NAS / serveurs de fichiers _(optionnel)_ — partages NFS | 2049 | TCP |
| Appliance kastel → NAS / serveurs de fichiers _(optionnel)_ — NFS 3 seulement ; mountd annoncé par le NAS (souvent 20048 ou 635) | 111 + mountd | TCP+UDP |
| Appliance kastel (carte de test) → VM de test restaurée — groupe de ports isolé, sans uplink | — | ICMP |
| Appliance kastel → Fournisseur OIDC _(optionnel)_ — port de l'URL de l'émetteur ; le navigateur le joint aussi | 443 | TCP |
| Appliance kastel → Contrôleurs de domaine (AD) _(optionnel)_ — LDAPS, ou StartTLS sur 389 ; connexion AD et journal AD continu (DirSync) | 636 (389) | TCP |
| Appliance kastel → Destination de la sauvegarde de l'application _(optionnel)_ — sauvegarde de l'application (.kbak) vers un partage SMB 2/3 | 445 | TCP |
| Appliance kastel → Destination de la sauvegarde de l'application _(optionnel)_ — sauvegarde de l'application vers un export NFS 4 (ou le dépôt kastel) | 2049 | TCP |
| Appliance kastel → Destination de la sauvegarde de l'application _(optionnel)_ — sauvegarde de l'application vers un serveur SFTP (port réglable) | 22 | TCP |
| Appliance kastel → Serveur syslog _(optionnel)_ — par défaut ; audit et journal système (sessions de maintenance) | 514 | UDP |
| Appliance kastel → Serveur syslog _(optionnel)_ — au choix, au lieu d'UDP | 514 | TCP |
| Appliance kastel → Stockage objet S3 (copie hors site) _(optionnel)_ — HTTPS obligatoire, Object Lock ; port réglable | 443 | TCP |
| Appliance kastel → Serveur SFTP (copie hors site) _(optionnel)_ — clé d'hôte confirmée puis épinglée ; port réglable | 22 | TCP |
| Appliance kastel → Mandataire du site B (réplique PCA) _(optionnel)_ — SSH, clé d'hôte épinglée ; un mandataire par vCenter ; le second vCenter passe par 443 | 22 | TCP |
| Appliance kastel → Bandothèque iSCSI (copie sur bandes LTO) _(optionnel)_ — open-iscsi, CHAP conseillé ; port réglable ; rien en local (SAS, FC) | 3260 | TCP |
| Appliance kastel → Bases de failles (Debian, OSV) _(optionnel)_ — security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier | 443 | TCP |
| Appliance kastel → Serveur SMTP _(optionnel)_ | 587 (465, 25) | TCP |
| Appliance kastel → api.github.com, github.com _(optionnel)_ — mises à jour par image et attestation (sinon : fichiers envoyés) | 443 | TCP |
| Appliance kastel → Serveur de réception des retours de compatibilité _(optionnel)_ — retours anonymes, 1 fois par jour, seulement après accord (adresse réglable) | 443 | TCP |
| Appliance kastel → Serveurs NTP | 123 | UDP |
| Appliance kastel → Serveurs DNS | 53 | TCP+UDP |
| Appliance kastel → Serveur DHCP _(optionnel)_ — seulement si déployée sans adresse fixe | 67 → 68 | UDP |
| Poste de reprise (outil autonome) → Dépôt NFS (kstore) _(optionnel)_ — lecture du dépôt sans l'appliance | 2049 | TCP |

**À savoir**

- Le pare-feu de l'appliance refuse toute autre connexion entrante (443/TCP, ICMP et réponses DHCP seulement ; 22/TCP pendant un accès système).
- Blocs et manifestes du dépôt sont chiffrés par kastel (XChaCha20-Poly1305), même sur un transport NFS en clair.
- Ports NFS, SMB, syslog, SMTP, SFTP, S3 et iSCSI réglables dans l'interface (options de montage, serveurs).
- Hyper-V : l'agent de l'hôte joint les VM par le VMBus (PowerShell Direct, Copy-VMFile), sans port réseau vers les VM ; chaque agent a son propre jeton.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._

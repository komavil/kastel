# kastel — Ports and network flows

The appliance only listens on 443/TCP (interface, API, plugin); SSH (22/TCP) is closed by default and only opens with system access. Every other flow is opened by the appliance, except those of the Hyper-V agents, which come to it on 443/TCP.

### Everything on the management network

The simplest layout: only the appliance firewall applies.

![Everything on the management network](images/ports-meme-reseau-en.svg)

### Repository on a backup network

The router only lets 2049/TCP through from kastel. Other flows: first diagram.

![Repository on a backup network](images/ports-reseau-sauvegarde-en.svg)

### Firewall between production and backup

Firewall between both zones: open these flows, plus the optional ones in use (table).

![Firewall between production and backup](images/ports-pare-feu-en.svg)

### Isolated test network

kastel NIC 2 joins the port group without uplink for the duration of the test.

![Isolated test network](images/ports-reseau-test-en.svg)

### Recovery without the appliance

The standalone tool reads the repository over NFS, read-only (OVF export, disk, mount).

![Recovery without the appliance](images/ports-autonome-en.svg)

_TCP ━━ · UDP ╍╍ · Other (serial, Bluetooth, local…) ┈┈ — the arrow starts from who opens the connection ; dashed badge: optional._

## Flows

| Source → Destination | Port | Protocol |
|---|---|---|
| Administrators' browser → kastel appliance | 443 | TCP |
| Administrator's computer → kastel appliance _(optional)_ — system access, closed by default, opened for a set time | 22 | TCP |
| vCenter (vsphere-ui) → kastel appliance _(optional)_ — vSphere Client plugin (manifest, bundle) | 443 | TCP |
| Browser (vSphere Client) → kastel appliance _(optional)_ — plugin views | 443 | TCP |
| kastel-hv-agent (Hyper-V hosts) → kastel appliance _(optional)_ — HTTPS long polling, pinned certificate; the agent listens on no port | 443 | TCP |
| Monitoring → kastel appliance _(optional)_ | — | ICMP |
| kastel appliance → vCenter | 443 | TCP |
| kastel appliance → ESXi hosts — NFC (restore), guest files | 443 | TCP |
| kastel appliance → Proxmox VE nodes _(optional)_ — REST API (API token, pinned certificate) | 8006 | TCP |
| kastel appliance → Proxmox VE nodes _(optional)_ — backup and restore data (appliance key, pinned host key) | 22 | TCP |
| kastel appliance → NFS repository (kstore) — NFS 4 only: no rpcbind (111), no mountd | 2049 | TCP |
| kastel appliance → kstore nodes _(optional)_ — setup and compliance (API token, pinned certificate, both nodes in HA) | 443 | TCP |
| kastel appliance → NAS / file servers _(optional)_ — SMB shares, VSS shadow copy through FSRVP | 445 | TCP |
| kastel appliance → NAS / file servers _(optional)_ — NFS shares | 2049 | TCP |
| kastel appliance → NAS / file servers _(optional)_ — NFS 3 only; mountd announced by the NAS (often 20048 or 635) | 111 + mountd | TCP+UDP |
| kastel appliance (test NIC) → Restored test VM — isolated port group, no uplink | — | ICMP |
| kastel appliance → OIDC provider _(optional)_ — issuer URL port; the browser reaches it too | 443 | TCP |
| kastel appliance → Domain controllers (AD) _(optional)_ — LDAPS, or StartTLS on 389; AD sign-in and continuous AD journal (DirSync) | 636 (389) | TCP |
| kastel appliance → Application backup destination _(optional)_ — application backup (.kbak) to an SMB 2/3 share | 445 | TCP |
| kastel appliance → Application backup destination _(optional)_ — application backup to an NFS 4 export (or the kastel repository) | 2049 | TCP |
| kastel appliance → Application backup destination _(optional)_ — application backup to an SFTP server (port can be set) | 22 | TCP |
| kastel appliance → Syslog server _(optional)_ — default; audit and system journal (maintenance sessions) | 514 | UDP |
| kastel appliance → Syslog server _(optional)_ — selectable, instead of UDP | 514 | TCP |
| kastel appliance → S3 object storage (off-site copy) _(optional)_ — HTTPS required, Object Lock; port can be set | 443 | TCP |
| kastel appliance → SFTP server (off-site copy) _(optional)_ — host key confirmed then pinned; port can be set | 22 | TCP |
| kastel appliance → Site B proxy (BCP replica) _(optional)_ — SSH, pinned host key; one proxy per vCenter; the second vCenter uses 443 | 22 | TCP |
| kastel appliance → iSCSI tape library (LTO tape copy) _(optional)_ — open-iscsi, CHAP advised; port can be set; nothing for SAS / FC | 3260 | TCP |
| kastel appliance → Vulnerability databases (Debian, OSV) _(optional)_ — security-tracker.debian.org, api.osv.dev; once allowed, none with file import | 443 | TCP |
| kastel appliance → SMTP server _(optional)_ | 587 (465, 25) | TCP |
| kastel appliance → api.github.com, github.com _(optional)_ — image updates and attestation (otherwise: uploaded files) | 443 | TCP |
| kastel appliance → Compatibility feedback receiver _(optional)_ — anonymous feedback, once a day, only after consent (address can be set) | 443 | TCP |
| kastel appliance → NTP servers | 123 | UDP |
| kastel appliance → DNS servers | 53 | TCP+UDP |
| kastel appliance → DHCP server _(optional)_ — only when deployed without a static address | 67 → 68 | UDP |
| Recovery workstation (standalone tool) → NFS repository (kstore) _(optional)_ — repository read without the appliance | 2049 | TCP |

**Good to know**

- The appliance firewall refuses any other inbound connection (443/TCP, ICMP and DHCP replies only; 22/TCP during system access).
- Repository chunks and manifests are encrypted by kastel (XChaCha20-Poly1305), even over cleartext NFS.
- NFS, SMB, syslog, SMTP, SFTP, S3 and iSCSI ports can be set in the interface (mount options, servers).
- Hyper-V: the host agent reaches the VMs through the VMBus (PowerShell Direct, Copy-VMFile), with no network port to the VMs; each agent has its own token.

_Logos: Simple Icons (CC0). Names and logos shown are trademarks of their respective owners, used to identify the products._

_Generated by tools/docs/schema-ports.py from tools/docs/ports_data.py._

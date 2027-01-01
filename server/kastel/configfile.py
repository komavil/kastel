"""Fichier de configuration de kastel (format « kastel-config », version 1).

Un seul document (YAML, ou JSON qui en est un sous-ensemble) décrit une appliance kastel entière : système (nom
d'hôte, fuseau, NTP, syslog), réseau de management (DHCP ou IP fixe) et carte de test, compte administrateur local
et autres comptes locaux (hash scrypt), OIDC, vCenter (hôte, compte, empreinte, périmètre), dépôts NFS, SLA et
leurs affectations (dossier, centre de données, étiquette ou VM, désignés par chemin ou par nom), clusters Proxmox
VE (API, empreinte, nœuds et clés d'hôte SSH épinglées) et leurs affectations (invité, étiquette, pool), nœuds
kstore et leurs fonctions (0.6.2), module Reprise (0.6.2 : objectifs de reprise des SLA, valeurs des niveaux Bronze /
Silver / Gold / Platinum, fenêtres d'interdiction, PCA et exceptions par VM, plans de reprise), plugin du vSphere
Client et options.

Secrets (TOTP des comptes locaux, secret du client OIDC, mots de passe des vCenter, phrases de passe des dépôts,
jetons d'API des nœuds kstore) :
jamais en clair dans le fichier. Ils sont soit absents, soit chiffrés ensemble dans la section « secrets »
(AES-256-GCM, clé dérivée de la phrase de passe par scrypt N=2^15 r=8 p=1, sel 16 octets, nonce 12 octets, données
associées « kastel-config-file-1 »), même construction que le fichier kstore-config.

Application : système → réseau → comptes → OIDC → vCenter → dépôts → SLA → affectations → Proxmox VE → nœuds kstore →
reprise → plugin → options. Le fichier ajoute et modifie ; il ne supprime jamais de vCenter, de cluster Proxmox VE, de
dépôt, de nœud kstore, de SLA, de plan de reprise ni de point. Une VM de la section « recovery » encore absente de
l'inventaire est passée (signalé dans le journal d'application) : réappliquer le fichier après l'inventaire. Un nœud
kstore du fichier est enregistré dans kastel tel que décrit, sans modifier le kstore (le contrôle de conformité
compare ensuite le nœud au fichier). Le schéma JSON publié
(docs/kastel-config.schema.json) est généré depuis ce module par tools/docs/gen-config-schema.py.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ksocle.admin import reprise as reprise_socle

from . import __version__, adresses, administration, auth, coherence, config, db, socle_kastel, travaux

FORMAT = 'kastel-config'
VERSION = 1
AAD = b'kastel-config-file-1'
KDF = 'scrypt-n15-r8-p1'
CIPHER = 'AES-256-GCM'

HOSTNAME = r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
DOMAIN = r'^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$'
TZ = r'^[A-Za-z]+(?:/[A-Za-z0-9_+-]+){0,2}$'
NTP = r'^[a-z0-9]([a-z0-9.:-]{0,250})$'
USER = r'^[a-z][a-z0-9_-]{2,31}$'
SCRYPT_HASH = r'^scrypt\$15\$8\$1\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$'
B64 = r'^[A-Za-z0-9+/]+={0,2}$'
HOST = r'^[A-Za-z0-9.:-]{1,253}$'
THUMB = r'^([0-9A-F]{2}:){31}[0-9A-F]{2}$'
HTTPS_URL = r'^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~%/-]*)?$'
PUBLIC_URL = r'^https://[A-Za-z0-9.:\[\]-]+$'
GROUPE_OIDC = r'^[A-Za-z0-9 _./-]{1,128}$'
CLAIM = r'^[A-Za-z0-9._-]{1,64}$'
REPO_NAME = r'^[a-z0-9][a-z0-9-]{0,62}$'
NFS_EXPORT = r'^/[A-Za-z0-9._/-]{0,250}$'
NFS_OPTIONS = r'^[a-z0-9=,._-]{0,200}$'
SLA_NAME = r'^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$'
NET_NAME = r'^[A-Za-z0-9 _.()-]{1,80}$'
DC_NAME = r'^[^/\x00-\x1f]{1,80}$'
TARGET = r'^[^\x00-\x1f]{1,400}$'
TOTP = r'^[A-Z2-7]{16,64}$'
PVE_NAME = r'^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'
PVE_TOKEN = r'^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z][A-Za-z0-9._-]{1,63}$'
PVE_NODE = r'^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$'

KS_NAME = r'^[a-z][a-z0-9-]{0,30}$'
KS_TOKEN = r'^ks_[0-9a-f]{6,32}_[A-Za-z0-9_-]{20,100}$'

SECTIONS = ('system', 'network', 'admin', 'users', 'oidc', 'vcenters', 'repositories', 'slas', 'assignments',
            'guest_credentials', 'proxmox', 'proxmox_assignments', 'kstore_nodes', 'recovery', 'plugin', 'options')
NIVEAU = Literal['bronze', 'silver', 'gold', 'platinum']


class M(BaseModel):
    model_config = ConfigDict(extra='forbid')


def _ip(v: str) -> str:
    try:
        return adresses.ip(v)
    except ValueError:
        raise ValueError('adresse IP attendue') from None


def _ipv4_iface(v: str) -> str:
    try:
        i = adresses.interface(v)
    except ValueError:
        raise ValueError('adresse IPv4 avec préfixe attendue (ex. 192.0.2.30/24)') from None
    if i.version != 4 or '/' not in v:
        raise ValueError('adresse IPv4 avec préfixe attendue (ex. 192.0.2.30/24)')
    return i.with_prefixlen


# --------------------------------------------------------------------------------------------- système, réseau
class Syslog(M):
    host: str = Field(pattern=HOST)
    port: int = Field(default=514, ge=1, le=65535)
    protocol: Literal['udp', 'tcp', 'tls'] = 'udp'
    ca_pem: str | None = Field(default=None, max_length=65536)      # autorité du collecteur (tls)


class System(M):
    hostname: str | None = Field(default=None, pattern=HOSTNAME)
    timezone: str | None = Field(default=None, pattern=TZ)
    ntp: list[str] = Field(default_factory=list, max_length=8)
    syslog: Syslog | None = None

    @field_validator('ntp')
    @classmethod
    def _n(cls, v):
        for s in v:
            if not re.fullmatch(NTP, s):
                raise ValueError(f'serveur NTP {s} invalide')
        return v


class Management(M):
    """Carte 1 de l'appliance (management : vCenter, ESXi, dépôts, interface web)."""
    mode: Literal['dhcp', 'static'] = 'dhcp'
    address: str | None = None          # IPv4/préfixe, mode static
    gateway: str | None = None
    dns: list[str] = Field(default_factory=list, max_length=4)
    domain: str | None = Field(default=None, pattern=DOMAIN, max_length=200)

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return _ipv4_iface(v) if v else v

    @field_validator('gateway')
    @classmethod
    def _g(cls, v):
        return _ip(v) if v else v

    @field_validator('dns')
    @classmethod
    def _d(cls, v):
        return [_ip(x) for x in v]

    @model_validator(mode='after')
    def _c(self):
        if self.mode == 'static' and not self.address:
            raise ValueError('mode static : address requise')
        if self.mode == 'dhcp' and (self.address or self.gateway):
            raise ValueError('mode dhcp : ni address ni gateway')
        return self


class TestNic(M):
    """Carte 2 de l'appliance, branchée sur le groupe de ports isolé des tests de restaurabilité (jamais d'adresse
    fixe : kastel y prend, le temps d'un test, l'adresse de la passerelle d'origine de la VM testée)."""
    enabled: bool = True


class Network(M):
    management: Management | None = None
    test: TestNic = Field(default_factory=TestNic)


# --------------------------------------------------------------------------------------------- comptes, annuaire
class Admin(M):
    """Premier compte administrateur local (TOTP : secrets.totp.<username> ; sinon enrôlé à la première connexion
    par son identifiant et son mot de passe, QR code). password_hash absent : pris dans secrets.password_hashes, sinon le
    mot de passe déjà en place est gardé."""
    username: str = Field(default='kastel-admin', pattern=USER)
    password_hash: str | None = Field(default=None, pattern=SCRYPT_HASH)


class LocalUser(M):
    username: str = Field(pattern=USER)
    role: Literal['admin', 'operator', 'reader']
    password_hash: str | None = Field(default=None, pattern=SCRYPT_HASH)   # absent : comme pour admin
    disabled: bool = False


class OidcRoles(M):
    admin: list[str] = Field(default_factory=list, max_length=32)
    operator: list[str] = Field(default_factory=list, max_length=32)
    reader: list[str] = Field(default_factory=list, max_length=32)

    @field_validator('admin', 'operator', 'reader')
    @classmethod
    def _g(cls, v):
        for g in v:
            if not re.fullmatch(GROUPE_OIDC, g):
                raise ValueError(f'groupe {g} invalide')
        return v


class Oidc(M):
    enabled: bool = False
    issuer: str = Field(default='', pattern=r'^(?:' + HTTPS_URL[1:-1] + r')?$')
    client_id: str = Field(default='kastel', pattern=r'^[A-Za-z0-9._-]{1,64}$')
    groups_claim: str = Field(default='groups', pattern=CLAIM)
    username_claim: str = Field(default='preferred_username', pattern=CLAIM)
    scopes: str = Field(default='openid profile email', pattern=r'^[a-z0-9_ :.-]{1,200}$')
    roles: OidcRoles = Field(default_factory=OidcRoles)
    public_url: str = Field(default='', pattern=r'^(?:' + PUBLIC_URL[1:-1] + r')?$')

    @field_validator('issuer')
    @classmethod
    def _i(cls, v):
        return v.rstrip('/')

    @model_validator(mode='after')
    def _e(self):
        if self.enabled and not self.issuer:
            raise ValueError('OIDC activé : issuer requis')
        return self


# --------------------------------------------------------------------------------------------- vCenter, dépôts, SLA
class Vcenter(M):
    """Mot de passe : secrets.vcenter_passwords.<host>."""
    host: str = Field(pattern=HOST)
    username: str = Field(min_length=1, max_length=200)
    thumbprint: str = Field(pattern=r'^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$')
    scope: list[str] = Field(default_factory=list, max_length=100)

    @field_validator('thumbprint')
    @classmethod
    def _t(cls, v):
        return v.upper()

    @field_validator('scope')
    @classmethod
    def _s(cls, v):
        for d in v:
            if not re.fullmatch(DC_NAME, d):
                raise ValueError(f'centre de données {d!r} invalide')
        return v


class Repository(M):
    """Dépôt NFS (kstore ou autre serveur NFS). Phrase de passe : secrets.repository_passphrases.<name> ; absente,
    kastel en génère une à la création (à exporter aussitôt : sans elle, le dépôt est illisible)."""
    name: str = Field(pattern=REPO_NAME)
    server: str = Field(pattern=r'^[A-Za-z0-9.:-]{1,253}$')
    export: str = Field(pattern=NFS_EXPORT)
    options: str = Field(default='', pattern=NFS_OPTIONS)


class GuestProcessing(M):
    """Traitement invité (cohérence applicative) d'un SLA. Mots de passe des comptes invités :
    secrets.guest_passwords.« <SLA>/windows » et « <SLA>/linux »."""
    app_consistency: Literal['required', 'preferred', 'disabled'] = 'preferred'
    vss_type: Literal['copy', 'full'] = 'copy'
    truncate_sql: bool = False
    quiesce_timeout_min: int = Field(default=15, ge=5, le=240)
    pre_script_windows: str = Field(default='', max_length=65536)
    post_script_windows: str = Field(default='', max_length=65536)
    pre_script_linux: str = Field(default='', max_length=65536)
    post_script_linux: str = Field(default='', max_length=65536)
    script_timeout_s: int = Field(default=300, ge=10, le=3600)
    script_failure: Literal['fail', 'alert'] = 'fail'
    guest_user_windows: str = Field(default='', pattern=r'^([A-Za-z0-9._@\\-]{1,104})?$')
    guest_user_linux: str = Field(default='', pattern=r'^([A-Za-z0-9._@\\-]{1,104})?$')
    # compte du SLA envoyé aux VM sans identifiant propre (guest_credentials) ; absent = oui s'il est renseigné
    guest_shared: bool | None = None
    # sauvegarde des journaux SQL Server par kastel (restauration à une heure précise)
    sql_logs: bool = False
    sql_log_minutes: int = Field(default=15, ge=5, le=60)
    sql_log_retention_days: int = Field(default=14, ge=1, le=365)
    sql_base_every_days: int = Field(default=7, ge=1, le=31)

    @model_validator(mode='after')
    def _sql(self):
        if self.truncate_sql and (self.vss_type != 'full' or self.app_consistency == 'disabled'):
            raise ValueError('truncate_sql : vss_type full et cohérence applicative requis')
        if self.truncate_sql and self.sql_logs:
            raise ValueError('truncate_sql et sql_logs : l\'un ou l\'autre (la troncature casse la chaîne des journaux)')
        return self


class GuestCredential(M):
    """Identifiant invité propre à une ou plusieurs VM (comptes_invites.py), lié par le nom des VM dans l'inventaire.
    Mot de passe : secrets.guest_credential_passwords.<name>."""
    name: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
    os: Literal['windows', 'linux']
    username: str = Field(pattern=r'^[A-Za-z0-9._@\\-]{1,104}$')
    usages: list[Literal['scripts', 'vss', 'sql', 'reip', 'ad', 'ad-reprise']] = Field(min_length=1, max_length=6)
    description: str = Field(default='', max_length=200)
    vms: list[str] = Field(default_factory=list, max_length=500)
    # instanceUuid vCenter des VM (même ordre que vms, écrit par l'export) : une VM recréée ou renommée sous le même
    # nom ne reçoit pas l'identifiant
    vm_refs: list[str] = Field(default_factory=list, max_length=500)

    @model_validator(mode='after')
    def _refs(self):
        if self.vm_refs and len(self.vm_refs) != len(self.vms):
            raise ValueError('vm_refs : une référence par VM de vms, dans le même ordre')
        if any(not 1 <= len(r) <= 64 or any(ord(ch) < 32 for ch in r) for r in self.vm_refs):
            raise ValueError('vm_refs : identifiant de VM invalide')
        return self

    @field_validator('vms')
    @classmethod
    def _vms(cls, v):
        for n in v:
            if not 1 <= len(n) <= 200 or any(ord(ch) < 32 for ch in n):
                raise ValueError(f'nom de VM invalide : {n[:40]}')
        return v


# destination de copie hors site (horssite.py) : désignée par son nom, créée dans l'interface ou par l'API (elle porte
# des secrets : jamais dans le fichier de configuration)
OFFSITE_NAME = r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$'


def _cible_hors_site_id(nom: str | None, ou: str) -> str | None:
    if not nom:
        return None
    from . import horssite
    horssite.init()
    t = db.one('SELECT id FROM offsite_target WHERE name=?', (nom,))
    if not t:
        raise ConfigError(f'{ou} : destination hors site {nom} inconnue (la créer d\'abord dans kastel)')
    return t['id']


def _bibliotheque_id(nom: str | None, ou: str) -> str | None:
    """Bandothèque désignée par son nom (elle se déclare dans l'interface : portail, cible, secret CHAP)."""
    if not nom:
        return None
    from . import bandes
    bandes.init()
    t = db.one('SELECT id FROM tape_library WHERE name=?', (nom,))
    if not t:
        raise ConfigError(f'{ou} : bandothèque {nom} inconnue (la déclarer d\'abord dans kastel)')
    return t['id']


def _bibliotheque_nom(lid: str | None) -> str | None:
    if not lid:
        return None
    from . import bandes
    bandes.init()
    t = db.one('SELECT name FROM tape_library WHERE id=?', (lid,))
    return t['name'] if t else None


def _cible_hors_site_nom(tid: str | None) -> str | None:
    if not tid:
        return None
    from . import horssite
    horssite.init()
    t = db.one('SELECT name FROM offsite_target WHERE id=?', (tid,))
    return t['name'] if t else None


class SlaRecovery(M):
    """Objectifs de reprise d'un SLA (module Reprise, 0.6.2). level : SLA qui porte un niveau de service (créé par
    kastel). rpo_hours / rto_hours 0 : RPO = fréquence, RTO non visé. offsite_repository : dépôt hors site."""
    level: Literal['', 'bronze', 'silver', 'gold', 'platinum'] = ''
    keep_monthly: int = Field(default=0, ge=0, le=120)
    keep_yearly: int = Field(default=0, ge=0, le=30)
    rpo_hours: int = Field(default=0, ge=0, le=744)
    rto_hours: int = Field(default=0, ge=0, le=744)
    offsite_repository: str | None = Field(default=None, pattern=REPO_NAME)
    offsite_every_days: int = Field(default=0, ge=0, le=31)
    offsite_keep_days: int = Field(default=30, ge=1, le=3650)
    offsite_target: str | None = Field(default=None, pattern=OFFSITE_NAME)
    offsite_immutable: bool = False
    plan_test_days: int = Field(default=0, ge=0, le=365)
    tape_library: str | None = Field(default=None, pattern=OFFSITE_NAME)
    tape_weekly_keep: int = Field(default=0, ge=0, le=520)
    tape_monthly_keep: int = Field(default=0, ge=0, le=240)
    tape_yearly_keep: int = Field(default=0, ge=0, le=30)
    tape_weekday: int = Field(default=0, ge=0, le=6)
    tape_worm: bool = False
    pca: bool = False
    pca_rpo_minutes: int = Field(default=15, ge=5, le=1440)
    pca_rto_minutes: int = Field(default=15, ge=5, le=1440)


class Sla(M):
    name: str = Field(pattern=SLA_NAME)
    repository: str = Field(pattern=REPO_NAME)
    frequency_hours: int = Field(default=24, ge=1, le=24 * 31)
    retention_points: int = Field(default=14, ge=1, le=10000)
    retention_days: int = Field(default=0, ge=0, le=3650)
    window_start: str | None = Field(default=None, pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    verify_every_days: int = Field(default=1, ge=0, le=365)
    test_network: str | None = Field(default=None, pattern=NET_NAME)
    quiesce: bool = True                   # ancienne case (0.3) : false = guest_processing.app_consistency disabled
    index_files: bool = True
    enabled: bool = True
    guest_processing: GuestProcessing | None = None
    recovery: SlaRecovery | None = None


class Assignment(M):
    """Affectation d'un SLA. target : chemin « centre/dossier/sous-dossier » (folder), nom du centre de données
    (datacenter), « catégorie/étiquette » (tag), nom de la VM (vm), règle sur le nom des VM, jokers * et ? (name,
    0.6.2) ou chemin « centre/cluster/pool/sous-pool » d'un pool de ressources ou d'une vApp (pool ; « centre/cluster »
    : pool racine du cluster). ref : identifiant vCenter (moid ou id d'étiquette), utilisé si target ne se résout
    pas ; écrit par l'export."""
    sla: str = Field(pattern=SLA_NAME)
    vcenter: str = Field(pattern=HOST)
    kind: Literal['folder', 'datacenter', 'tag', 'vm', 'name', 'pool']
    target: str = Field(pattern=TARGET)
    ref: str | None = Field(default=None, pattern=r'^[A-Za-z0-9:_.-]{1,200}$')


class ProxmoxNode(M):
    """Nœud d'un cluster Proxmox VE : adresse SSH et clé d'hôte ed25519 épinglée (ligne known_hosts)."""
    name: str = Field(pattern=PVE_NODE)
    ip: str = Field(pattern=HOST)
    host_key: str | None = Field(default=None, pattern=r'^[A-Za-z0-9.:\[\]-]{1,253} ssh-ed25519 [A-Za-z0-9+/]{68}$')


class Proxmox(M):
    """Cluster (ou nœud seul) Proxmox VE. Secret du jeton API : secrets.proxmox_tokens.<name>."""
    name: str = Field(pattern=PVE_NAME)
    host: str = Field(pattern=HOST)
    port: int = Field(default=8006, ge=1, le=65535)
    token_id: str = Field(pattern=PVE_TOKEN)
    fingerprint: str = Field(pattern=r'^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$')
    ssh_user: str = Field(default='root', pattern=r'^[a-z_][a-z0-9_-]{0,31}$')
    ssh_port: int = Field(default=22, ge=1, le=65535)
    work_dir: str = Field(default='/var/tmp/kastel', pattern=r'^/[A-Za-z0-9._/-]{1,200}$')
    test_bridge: str = Field(default='', pattern=r'^([A-Za-z][A-Za-z0-9._-]{0,15})?$')
    transfer_storage: str = Field(default='local', pattern=r'^[A-Za-z][A-Za-z0-9._-]{0,99}$')
    nodes: list[ProxmoxNode] = Field(default_factory=list, max_length=64)

    @field_validator('fingerprint')
    @classmethod
    def _f(cls, v):
        return v.upper()


class ProxmoxAssignment(M):
    """Affectation d'un SLA dans un cluster Proxmox VE : invité (target = vmid), étiquette ou pool."""
    sla: str = Field(pattern=SLA_NAME)
    cluster: str = Field(pattern=PVE_NAME)
    kind: Literal['guest', 'tag', 'pool']
    target: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}$')


class KstoreFunction(M):
    """Fonction d'un nœud kstore (docs/utilisation.md, « Nœuds kstore »). repository : dépôt kastel de la fonction
    (dépôt de sauvegarde, coffre immuable, copie hors site), décrit dans « repositories »."""
    function: Literal['depot', 'immuable', 'horssite', 'reprise', 'tampon']
    name: str = Field(pattern=KS_NAME)
    protocol: Literal['nfs', 'iscsi', 'smb'] = 'nfs'
    support: str = Field(pattern=r'^(zpool|vg):[a-z][a-z0-9-]{0,30}$')
    size_gib: int | None = Field(default=None, ge=1, le=1_000_000)
    thin: bool | None = None
    retention_days: int | None = Field(default=None, ge=1, le=1000)
    clients: list[str] = Field(default_factory=list, max_length=64)
    initiators: list[str] = Field(default_factory=list, max_length=64)
    iqn: str | None = Field(default=None, pattern=r'^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$')
    alert_pct: int = Field(default=85, ge=50, le=99)
    repository: str | None = Field(default=None, pattern=REPO_NAME)
    # partage SMB : groupes (locaux ou DOMAINE\\groupe) en contrôle total, en plus du compte de service
    smb_principals: list[str] = Field(default_factory=list, max_length=16)
    quota_mode: Literal['refquota', 'quota'] | None = None    # dataset ZFS : quota avec ou sans les snapshots
    reserve_gib: int | None = Field(default=None, ge=1, le=1_000_000)  # dataset ZFS : place garantie

    @field_validator('clients')
    @classmethod
    def _cl(cls, v):
        for c in v:
            try:
                net = ipaddress.ip_network(c, strict=False)
            except ValueError:
                raise ValueError(f'client {c} : adresse ou réseau CIDR attendu') from None
            if net.prefixlen < (24 if net.version == 4 else 64):      # même règle que l'API (rw, no_root_squash)
                raise ValueError(f'client {c} : réseau trop large (/24 en IPv4, /64 en IPv6 au plus)')
        return v

    @model_validator(mode='after')
    def _f(self):
        if self.clients and (self.function != 'reprise' or self.protocol != 'nfs'):
            raise ValueError(f'fonction {self.name} : clients seulement pour une cible de reprise NFS')
        if self.protocol == 'iscsi' and (self.function != 'reprise' or not self.iqn or not self.initiators):
            raise ValueError(f'fonction {self.name} : iSCSI seulement pour une cible de reprise, avec iqn et '
                             'initiators')
        if self.protocol == 'smb' and self.function not in ('reprise', 'tampon'):
            raise ValueError(f'fonction {self.name} : SMB seulement pour une cible de reprise ou une zone tampon')
        if self.smb_principals and self.protocol != 'smb':
            raise ValueError(f'fonction {self.name} : smb_principals seulement pour un partage SMB')
        if self.protocol == 'smb' and self.function == 'reprise' and not self.smb_principals:
            raise ValueError(f'fonction {self.name} : cible de reprise SMB sans groupe des hôtes Hyper-V')
        for x in self.smb_principals:
            if not re.fullmatch(r'^(?:[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\)?[A-Za-z0-9_][A-Za-z0-9 _.-]{0,63}$', x):
                raise ValueError(f'fonction {self.name} : groupe SMB {x} invalide')
        if (self.quota_mode == 'quota' or self.reserve_gib) and \
                (self.protocol == 'iscsi' or not self.support.startswith('zpool:')):
            raise ValueError(f'fonction {self.name} : quota_mode quota et reserve_gib : dataset ZFS seulement')
        if self.function == 'immuable' and not self.retention_days:
            raise ValueError(f'coffre immuable {self.name} : retention_days requis')
        if self.function in ('depot', 'immuable', 'horssite') and not self.repository:
            raise ValueError(f'fonction {self.name} : repository requis (dépôt kastel de la fonction)')
        return self


class KstoreNode(M):
    """Nœud kstore piloté par kastel. Jeton d'API : secrets.kstore_tokens.<name> (rôle Administrateur, ou Lecture
    pour un coffre immuable : token_role reader)."""
    name: str = Field(pattern=r'^[a-z0-9][a-z0-9.-]{0,62}$')
    host: str = Field(pattern=HOST)
    port: int = Field(default=443, ge=1, le=65535)
    fingerprint: str = Field(pattern=THUMB)
    peer_host: str | None = Field(default=None, pattern=HOST)
    peer_fingerprint: str | None = Field(default=None, pattern=THUMB)
    data_host: str | None = Field(default=None, pattern=HOST)     # adresse des données (VIP) ; vide : host
    kastel_address: str
    site: str = Field(pattern=r'^[a-z0-9]{1,8}$')
    token_role: Literal['admin', 'reader'] = 'admin'
    # second nœud : son propre jeton (secrets.kstore_peer_tokens.<name>) et son rôle
    peer_token_role: Literal['admin', 'reader'] | None = None
    functions: list[KstoreFunction] = Field(default_factory=list, max_length=64)

    @field_validator('kastel_address')
    @classmethod
    def _k(cls, v):
        return _ip(v)

    @model_validator(mode='after')
    def _n(self):
        fs = [f.function for f in self.functions]
        if 'immuable' in fs and len(fs) > 1:
            raise ValueError(f'nœud {self.name} : un coffre immuable est la seule fonction de son nœud')
        if 'immuable' in fs and (self.token_role != 'reader' or (self.peer_host and
                                                                  self.peer_token_role != 'reader')):
            raise ValueError(f'nœud {self.name} : coffre immuable avec un jeton Administrateur (token_role reader '
                             'attendu)')
        if bool(self.peer_host) != bool(self.peer_fingerprint):
            raise ValueError(f'nœud {self.name} : peer_host et peer_fingerprint vont ensemble')
        if self.peer_token_role and not self.peer_host:
            raise ValueError(f'nœud {self.name} : peer_token_role sans second nœud')
        if not self.data_host:
            self.data_host = self.host
        return self


class Plugin(M):
    """Plugin du vSphere Client servi par l'appliance : enregistré dans vCenter (enabled: true) ou retiré."""
    enabled: bool = False
    vcenter: str | None = Field(default=None, pattern=HOST)
    public_url: str | None = Field(default=None, pattern=PUBLIC_URL)

    @model_validator(mode='after')
    def _v(self):
        if self.enabled and not self.vcenter:
            raise ValueError('plugin : vcenter requis pour l\'enregistrement')
        return self


class Feedback(M):
    """Retours de compatibilité anonymes (retours.py) : consentement donné par l'administrateur dans le fichier
    (accepted) ou refus (refused) ; absent = demandé à la première ouverture de l'interface. url vide = adresse
    par défaut du projet."""
    consent: Literal['accepted', 'refused']
    url: str | None = Field(None, max_length=300)

    @field_validator('url')
    @classmethod
    def _url(cls, v):
        if v:
            from . import retours
            try:
                return retours.verifier_adresse(v)
            except retours.RetoursError as e:
                raise ValueError(str(e)) from None
        return None


class Options(M):
    tag_sync: bool = True       # étiquette vCenter « kastel-sla » tenue à jour sur chaque VM protégée
    feedback: Feedback | None = None


# --------------------------------------------------------------------------------------------- secrets
class EncryptedSecrets(M):
    kdf: Literal['scrypt-n15-r8-p1'] = KDF
    cipher: Literal['AES-256-GCM'] = CIPHER
    salt: str = Field(pattern=B64, min_length=24, max_length=24)
    nonce: str = Field(pattern=B64, min_length=16, max_length=16)
    ct: str = Field(pattern=B64, min_length=24, max_length=2_000_000)


class Secrets(M):
    """Contenu déchiffré de la section « secrets » (jamais écrit en clair dans un fichier)."""
    totp: dict[str, str] = Field(default_factory=dict)                     # compte local → secret TOTP (base32)
    password_hashes: dict[str, str] = Field(default_factory=dict)          # compte local → empreinte du mot de passe
    oidc_client_secret: str | None = Field(default=None, min_length=1, max_length=500)
    vcenter_passwords: dict[str, str] = Field(default_factory=dict)        # hôte vCenter → mot de passe
    repository_passphrases: dict[str, str] = Field(default_factory=dict)   # nom du dépôt → phrase de passe
    guest_passwords: dict[str, str] = Field(default_factory=dict)          # « SLA/windows|linux » → mot de passe
    guest_credential_passwords: dict[str, str] = Field(default_factory=dict)  # identifiant invité → mot de passe
    proxmox_tokens: dict[str, str] = Field(default_factory=dict)           # cluster Proxmox VE → secret du jeton
    kstore_tokens: dict[str, str] = Field(default_factory=dict)            # nœud kstore → jeton d'API (ks_…)
    # cluster kstore haute disponibilité : jeton du second nœud (un jeton par nœud, la base des jetons de kstore
    # n'est pas répliquée entre les nœuds)
    kstore_peer_tokens: dict[str, str] = Field(default_factory=dict)

    @field_validator('kstore_tokens', 'kstore_peer_tokens')
    @classmethod
    def _ks(cls, v):
        for k, s in v.items():
            if not re.fullmatch(r'^[a-z0-9][a-z0-9.-]{0,62}$', k) or not re.fullmatch(KS_TOKEN, s):
                raise ValueError(f'jeton du nœud kstore {k} invalide')
        return v

    @field_validator('password_hashes')
    @classmethod
    def _h(cls, v):
        for k, s in v.items():
            if not re.fullmatch(USER, k) or not re.fullmatch(SCRYPT_HASH, s):
                raise ValueError(f'empreinte du mot de passe de {k} invalide')
        return v

    @field_validator('totp')
    @classmethod
    def _t(cls, v):
        for k, s in v.items():
            if not re.fullmatch(USER, k) or not re.fullmatch(TOTP, s):
                raise ValueError(f'TOTP de {k} invalide')
        return v

    @field_validator('vcenter_passwords')
    @classmethod
    def _v(cls, v):
        for k, s in v.items():
            if not re.fullmatch(HOST, k) or not 1 <= len(s) <= 500:
                raise ValueError(f'mot de passe du vCenter {k} invalide')
        return v

    @field_validator('proxmox_tokens')
    @classmethod
    def _p(cls, v):
        for k, s in v.items():
            if not re.fullmatch(PVE_NAME, k) or not re.fullmatch(r'^[0-9a-fA-F-]{36}$', s):
                raise ValueError(f'secret du jeton Proxmox VE de {k} invalide')
        return v

    @field_validator('repository_passphrases')
    @classmethod
    def _r(cls, v):
        for k, s in v.items():
            if not re.fullmatch(REPO_NAME, k) or not 12 <= len(s) <= 1000:
                raise ValueError(f'phrase de passe du dépôt {k} : 12 caractères minimum')
        return v

    @field_validator('guest_credential_passwords')
    @classmethod
    def _gc(cls, v):
        for k, s in v.items():
            if not re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$', k) or not 1 <= len(s) <= 500:
                raise ValueError(f'mot de passe de l\'identifiant invité {k} invalide')
        return v

    @field_validator('guest_passwords')
    @classmethod
    def _g(cls, v):
        for k, s in v.items():
            name, _, kind = k.rpartition('/')
            if not re.fullmatch(SLA_NAME, name) or kind not in ('windows', 'linux') or not 1 <= len(s) <= 500:
                raise ValueError(f'mot de passe invité {k} invalide (clé « SLA/windows » ou « SLA/linux »)')
        return v


# --------------------------------------------------------------------------------------------- module Reprise (0.6.2)
class RecoveryLevel(M):
    """Valeurs d'un niveau de service (absentes : valeurs livrées). repository / offsite_repository : dépôts."""
    frequency_hours: int | None = Field(default=None, ge=1, le=744)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    keep_monthly: int | None = Field(default=None, ge=0, le=120)
    keep_yearly: int | None = Field(default=None, ge=0, le=30)
    app_consistency: Literal['required', 'preferred', 'disabled'] | None = None
    vss_type: Literal['copy', 'full'] | None = None
    truncate_sql: bool | None = None
    sql_logs: bool | None = None
    sql_log_minutes: int | None = Field(default=None, ge=5, le=60)
    sql_log_retention_days: int | None = Field(default=None, ge=1, le=365)
    offsite_every_days: int | None = Field(default=None, ge=0, le=31)
    offsite_keep_days: int | None = Field(default=None, ge=1, le=3650)
    offsite_target: str | None = Field(default=None, pattern=OFFSITE_NAME)
    offsite_immutable: bool | None = None
    rpo_hours: int | None = Field(default=None, ge=1, le=744)
    rto_hours: int | None = Field(default=None, ge=1, le=744)
    verify_every_days: int | None = Field(default=None, ge=0, le=365)
    plan_test_days: int | None = Field(default=None, ge=0, le=365)
    pca: bool | None = None
    pca_rpo_minutes: int | None = Field(default=None, ge=5, le=1440)
    pca_rto_minutes: int | None = Field(default=None, ge=5, le=1440)
    tape_library: str | None = Field(default=None, pattern=OFFSITE_NAME)
    tape_weekly_keep: int | None = Field(default=None, ge=0, le=520)
    tape_monthly_keep: int | None = Field(default=None, ge=0, le=240)
    tape_yearly_keep: int | None = Field(default=None, ge=0, le=30)
    tape_weekday: int | None = Field(default=None, ge=0, le=6)
    tape_worm: bool | None = None
    repository: str | None = Field(default=None, pattern=REPO_NAME)
    offsite_repository: str | None = Field(default=None, pattern=REPO_NAME)


class RecoveryWindow(M):
    """Fenêtre d'interdiction : aucune sauvegarde ni test n'y démarre. days : 0 (lundi) à 6 (dimanche) ; levels vide :
    tous les niveaux."""
    name: str = Field(min_length=1, max_length=60, pattern=r'^[^\x00-\x1f]+$')
    days: list[int] = Field(min_length=1, max_length=7)
    start: str = Field(pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    end: str = Field(pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    levels: list[NIVEAU] = Field(default_factory=list, max_length=4)


class RecoveryTarget(M):
    """Cible du PCA (site B) ou d'un plan de reprise. suffix : ajouté au nom des VM reprises (défaut « -pra »)."""
    vcenter: str | None = Field(default=None, pattern=HOST)
    host: str | None = Field(default=None, pattern=r'^[A-Za-z0-9 ._()/:-]{1,80}$')
    datastore: str | None = Field(default=None, pattern=r'^[A-Za-z0-9 ._()/:-]{1,80}$')
    network: str | None = Field(default=None, pattern=r'^[A-Za-z0-9 ._()/:-]{1,80}$')
    suffix: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._()-]{0,20}$')


class RecoveryException(M):
    """Exception datée : la VM suit un niveau inférieur jusqu'à until (date ISO 8601)."""
    level: NIVEAU
    reason: str = Field(min_length=3, max_length=200, pattern=r'^[^\x00-\x1f]+$')
    until: str = Field(max_length=40)


class RecoveryVm(M):
    """VM désignée par son nom (et son vCenter si le nom ne suffit pas) : PCA et exception."""
    vm: str = Field(min_length=1, max_length=80)
    vcenter: str | None = Field(default=None, pattern=HOST)
    pca: bool | None = None
    pca_target: RecoveryTarget | None = None
    exception: RecoveryException | None = None


class RecoveryIp(M):
    address: str
    prefix: int = Field(ge=0, le=128)
    gateway: str | None = None
    dns: list[str] = Field(default_factory=list, max_length=4)

    @field_validator('address', 'gateway')
    @classmethod
    def _a(cls, v):
        return _ip(v) if v else v

    @field_validator('dns')
    @classmethod
    def _d(cls, v):
        return [_ip(x) for x in v]


class RecoveryStep(M):
    vm: str = Field(min_length=1, max_length=80)
    order: int = Field(default=1, ge=1, le=99)
    delay_s: int = Field(default=0, ge=0, le=3600)
    depends_on: list[str] = Field(default_factory=list, max_length=200)
    ip: RecoveryIp | None = None


class RecoveryPlan(M):
    """Plan de reprise : groupes (order), délais, dépendances (VM d'un groupe précédent), changement d'adresse."""
    name: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,62}$')
    description: str = Field(default='', max_length=500)
    steps: list[RecoveryStep] = Field(min_length=1, max_length=200)
    target: RecoveryTarget | None = None
    test_every_days: int = Field(default=0, ge=0, le=365)

    @model_validator(mode='after')
    def _p(self):
        ordre = {}
        for s in self.steps:
            if s.vm in ordre:
                raise ValueError(f'plan {self.name} : VM {s.vm} en double')
            ordre[s.vm] = s.order
        for s in self.steps:
            for d in s.depends_on:
                if d not in ordre or ordre[d] >= s.order:
                    raise ValueError(f'plan {self.name} : {s.vm} dépend de {d}, absente ou démarrée après elle')
        return self


class Recovery(M):
    levels: dict[NIVEAU, RecoveryLevel] = Field(default_factory=dict)
    blackout_windows: list[RecoveryWindow] | None = Field(default=None, max_length=50)
    vms: list[RecoveryVm] = Field(default_factory=list, max_length=10000)
    plans: list[RecoveryPlan] = Field(default_factory=list, max_length=500)
    alert_without_level: bool | None = None


class Meta(M):
    created: str | None = Field(default=None, max_length=40)
    source_host: str | None = Field(default=None, max_length=253)
    kastel_version: str | None = Field(default=None, max_length=40)
    generator: str | None = Field(default=None, max_length=80)
    comment: str | None = Field(default=None, max_length=500)


class KastelConfig(M):
    """Document complet du fichier de configuration."""
    format: Literal['kastel-config']
    version: Literal[1]
    meta: Meta | None = None
    system: System | None = None
    network: Network | None = None
    admin: Admin | None = None
    users: list[LocalUser] = Field(default_factory=list, max_length=200)
    oidc: Oidc | None = None
    vcenters: list[Vcenter] = Field(default_factory=list, max_length=32)
    repositories: list[Repository] = Field(default_factory=list, max_length=64)
    slas: list[Sla] = Field(default_factory=list, max_length=500)
    assignments: list[Assignment] = Field(default_factory=list, max_length=10000)
    guest_credentials: list[GuestCredential] = Field(default_factory=list, max_length=2000)
    proxmox: list[Proxmox] = Field(default_factory=list, max_length=32)
    proxmox_assignments: list[ProxmoxAssignment] = Field(default_factory=list, max_length=10000)
    kstore_nodes: list[KstoreNode] = Field(default_factory=list, max_length=64)
    recovery: Recovery | None = None
    plugin: Plugin | None = None
    options: Options = Field(default_factory=Options)
    secrets: EncryptedSecrets | None = None

    @model_validator(mode='after')
    def _c(self):
        def uniques(items, key, what):
            vus = set()
            for i in items:
                k = getattr(i, key)
                if k in vus:
                    raise ValueError(f'{what} {k} en double')
                vus.add(k)
            return vus
        noms = uniques(self.users, 'username', 'compte')
        if self.admin and self.admin.username in noms:
            raise ValueError(f'compte {self.admin.username} à la fois dans admin et users')
        vcs = uniques(self.vcenters, 'host', 'vCenter')
        depots = uniques(self.repositories, 'name', 'dépôt')
        slas = uniques(self.slas, 'name', 'SLA')
        known_repos = depots | set(_existing('SELECT name FROM repository'))
        for s in self.slas:
            if s.repository not in known_repos:
                raise ValueError(f'SLA {s.name} : dépôt {s.repository} inconnu')
            off = s.recovery.offsite_repository if s.recovery else None
            if off and off not in known_repos:
                raise ValueError(f'SLA {s.name} : dépôt hors site {off} inconnu')
        if self.recovery:
            for n, lv in self.recovery.levels.items():
                for r in (lv.repository, lv.offsite_repository):
                    if r and r not in known_repos:
                        raise ValueError(f'niveau {n} : dépôt {r} inconnu')
            uniques(self.recovery.plans, 'name', 'plan de reprise')
        known_slas = slas | set(_existing('SELECT name FROM sla'))
        known_vcs = vcs | set(_existing('SELECT host FROM vcenter'))
        vus = set()
        for a in self.assignments:
            if a.sla not in known_slas:
                raise ValueError(f'affectation de {a.target} : SLA {a.sla} inconnu')
            if a.vcenter not in known_vcs:
                raise ValueError(f'affectation de {a.target} : vCenter {a.vcenter} inconnu')
            k = (a.vcenter, a.kind, a.target)
            if k in vus:
                raise ValueError(f'affectation de {a.target} en double')
            vus.add(k)
        if self.plugin and self.plugin.enabled and self.plugin.vcenter not in known_vcs:
            raise ValueError(f'plugin : vCenter {self.plugin.vcenter} inconnu')
        pves = uniques(self.proxmox, 'name', 'cluster Proxmox VE')
        known_pves = pves | set(_existing('SELECT name FROM pve_cluster'))
        vus = set()
        for a in self.proxmox_assignments:
            if a.sla not in known_slas:
                raise ValueError(f'affectation Proxmox VE de {a.target} : SLA {a.sla} inconnu')
            if a.cluster not in known_pves:
                raise ValueError(f'affectation de {a.target} : cluster Proxmox VE {a.cluster} inconnu')
            if a.kind == 'guest' and not a.target.isdigit():
                raise ValueError(f'affectation Proxmox VE : invité {a.target} (numéro vmid attendu)')
            k = (a.cluster, a.kind, a.target)
            if k in vus:
                raise ValueError(f'affectation Proxmox VE de {a.target} en double')
            vus.add(k)
        uniques(self.guest_credentials, 'name', 'identifiant invité')
        vus = set()
        for g in self.guest_credentials:
            for n in g.vms:
                if (n, g.os) in vus:
                    raise ValueError(f'VM {n} : deux identifiants invités {g.os}')
                vus.add((n, g.os))
        uniques(self.kstore_nodes, 'name', 'nœud kstore')
        uniques(self.kstore_nodes, 'host', 'adresse de nœud kstore')
        uniques([f for n in self.kstore_nodes for f in n.functions], 'name', 'fonction kstore')
        for n in self.kstore_nodes:
            for f in n.functions:
                if f.repository and f.repository not in known_repos:
                    raise ValueError(f'fonction kstore {f.name} : dépôt {f.repository} inconnu')
        return self

    def complete(self, secrets: Secrets | None = None) -> list[str]:
        """Questions de l'assistant de premier démarrage encore sans réponse (vide : aucune question)."""
        manque = []
        if not self.admin or not (self.admin.password_hash or (secrets and secrets.password_hashes.get(self.admin.username))):
            manque.append('admin')
        elif not (secrets and secrets.totp.get(self.admin.username)):
            manque.append('admin_totp')
        return manque


_VALIDATION_DB = {'on': True}


def _existing(sql: str) -> list[str]:
    """Objets déjà en base (un SLA du fichier peut viser un dépôt existant) ; ignoré hors appliance."""
    if not _VALIDATION_DB['on'] or not os.path.exists(config.DB):
        return []
    try:
        return [next(iter(r.values())) for r in db.q(sql)]
    except Exception:  # noqa: BLE001 - base absente ou non initialisée : validation du fichier seul
        return []


# --------------------------------------------------------------------------------------------- lecture / écriture
class ConfigError(ValueError):
    pass


def _sans_double(paires):
    d = {}
    for k, v in paires:
        if k in d:
            raise ConfigError(f'clé en double : {k}')
        d[k] = v
    return d


def _yaml_loader():
    """SafeLoader qui refuse les clés en double (PyYAML garderait sinon la dernière sans rien dire)."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        loader.flatten_mapping(node)
        vus = set()
        for k, _v in node.value:
            cle = loader.construct_object(k, deep=deep)
            if cle in vus:
                raise ConfigError(f'clé en double : {cle} (ligne {k.start_mark.line + 1})')
            vus.add(cle)
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return Loader


def parse_text(text: str) -> dict:
    """YAML (ou JSON) → dictionnaire. Refuse les étiquettes YAML, les clés en double, plus de 4 Mio. Accepte aussi le
    texte encodé en base64 (propriété guestinfo.kastel.config posée par un outil qui ne passe pas les retours à la
    ligne)."""
    if len(text) > 4 << 20:
        raise ConfigError('fichier trop gros (4 Mio au plus)')
    t = text.lstrip('\ufeff').strip()
    if t and re.fullmatch(r'[A-Za-z0-9+/=\s]+', t) and 'format' not in t:
        try:
            t = base64.b64decode(t, validate=False).decode()
        except (ValueError, UnicodeDecodeError):
            raise ConfigError('fichier illisible (ni YAML, ni JSON, ni base64)') from None
    try:
        if t.lstrip().startswith('{'):
            d = json.loads(t, object_pairs_hook=_sans_double)
        else:
            import yaml
            d = yaml.load(t, Loader=_yaml_loader())   # noqa: S506 - SafeLoader dérivé
    except ConfigError as e:
        raise ConfigError(f'fichier illisible : {e}') from None
    except Exception as e:  # noqa: BLE001 - toute erreur de syntaxe est rendue telle quelle
        raise ConfigError(f'fichier illisible : {e}') from None
    if not isinstance(d, dict):
        raise ConfigError('document YAML/JSON (dictionnaire) attendu')
    return d


def errors_text(e) -> str:
    return '; '.join(f"{'.'.join(str(x) for x in er['loc'])} : {er['msg'].removeprefix('Value error, ')}"
                     for er in e.errors()[:12])


def load(text: str) -> KastelConfig:
    return validate(parse_text(text))


def validate(d: dict) -> KastelConfig:
    from pydantic import ValidationError
    if d.get('format') != FORMAT:
        raise ConfigError('fichier de configuration kastel non reconnu (format: kastel-config attendu)')
    if d.get('version') != VERSION:
        raise ConfigError(f'version {d.get("version")} du format non prise en charge (1 attendu)')
    try:
        return KastelConfig.model_validate(d)
    except ValidationError as e:
        raise ConfigError(errors_text(e)) from None


def to_dict(cfg: KastelConfig) -> dict:
    d = cfg.model_dump(mode='json', exclude_none=True)
    for k in ('users', 'vcenters', 'repositories', 'slas', 'assignments', 'proxmox', 'proxmox_assignments',
              'kstore_nodes', 'guest_credentials'):
        if not d.get(k):
            d.pop(k, None)
    return d


def dump_yaml(cfg: KastelConfig | dict) -> str:
    import yaml
    d = to_dict(cfg) if isinstance(cfg, KastelConfig) else cfg
    entete = ('# Fichier de configuration kastel (format kastel-config, version 1).\n'
              '# Schéma : docs/kastel-config.schema.json\n'
              '# Aucun secret en clair : section « secrets » chiffrée par phrase de passe (ou absente).\n')
    return entete + yaml.safe_dump(d, sort_keys=False, allow_unicode=True, default_flow_style=False, width=120)


# --------------------------------------------------------------------------------------------- chiffrement
def _key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def encrypt_secrets(sec: Secrets, passphrase: str, salt: bytes | None = None,
                    nonce: bytes | None = None) -> EncryptedSecrets:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(passphrase) < 12:
        raise ConfigError('phrase de passe : 12 caractères minimum')
    salt = salt or os.urandom(16)
    nonce = nonce or os.urandom(12)
    raw = json.dumps(sec.model_dump(mode='json', exclude_none=True), separators=(',', ':')).encode()
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, raw, AAD)
    return EncryptedSecrets(salt=base64.b64encode(salt).decode(), nonce=base64.b64encode(nonce).decode(),
                            ct=base64.b64encode(ct).decode())


def decrypt_secrets(enc: EncryptedSecrets | None, passphrase: str | None) -> Secrets:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from pydantic import ValidationError
    if enc is None:
        return Secrets()
    if not passphrase:
        raise ConfigError('ce fichier contient des secrets chiffrés : phrase de passe requise')
    try:
        raw = AESGCM(_key(passphrase, base64.b64decode(enc.salt))).decrypt(base64.b64decode(enc.nonce),
                                                                          base64.b64decode(enc.ct), AAD)
    except Exception:  # noqa: BLE001 - mauvaise phrase et altération donnent la même erreur
        raise ConfigError('phrase de passe incorrecte ou secrets altérés') from None
    try:
        return Secrets.model_validate(json.loads(raw))
    except (ValidationError, ValueError) as e:
        raise ConfigError(f'secrets : {e}') from None


# --------------------------------------------------------------------------------------------- état courant → fichier
def current_system() -> dict:
    """Nom, heure (appliance : configuration signée ; ailleurs l'hôte règle sa machine) et syslog."""
    i = socle_kastel.identite()
    s = {'hostname': i['hostname'], 'timezone': i['fuseau'], 'ntp': i['ntp']} if i else \
        {'hostname': socket.gethostname().split('.')[0].lower(), 'ntp': []}
    sl = administration.syslog_en()
    if sl:
        s['syslog'] = sl
    return s


def current_network() -> dict | None:
    """Carte de management ; None hors appliance."""
    i = socle_kastel.identite()
    if not i:
        return None
    c = i['interfaces'][0]
    m = {'mode': 'static', 'address': c['adresse'], **({'gateway': i['passerelle']} if i['passerelle'] else {})} \
        if c['mode'] == 'statique' else {'mode': 'dhcp'}
    return {'management': {**m, 'dns': i['dns'], **({'domain': i['domaine']} if i['domaine'] else {})},
            'test': {'enabled': os.path.isfile(os.path.join(config.ETC, 'lab-iface'))}}


def _assignment_targets(vc: dict, rows: list[dict]) -> dict[str, tuple[str, str]]:
    """id d'affectation → (kind, target) lisibles, résolus dans vCenter ; repli sur le libellé enregistré."""
    out = {r['id']: (r['kind'], r['label']) for r in rows}
    if not rows or config.SIMULATION:
        return out
    from . import vsphere
    try:
        c = vsphere.Conn(vc)
    except Exception:  # noqa: BLE001 - vCenter injoignable : libellés enregistrés et identifiants (ref)
        return out
    try:
        folders = {f['moid']: f for f in c.folders()}
        tags = {t['id']: t for t in c.tags()} if any(r['kind'] == 'tag' for r in rows) else {}
        vms = {v['moid']: v['name'] for v in c.inventory()} if any(r['kind'] == 'vm' for r in rows) else {}
        pools = {p['moid']: p['path'] for p in c.resource_pools()} if any(r['kind'] == 'pool' for r in rows) else {}
        for r in rows:
            if r['kind'] == 'folder' and r['ref'] in folders:
                f = folders[r['ref']]
                out[r['id']] = ('datacenter' if f['kind'] == 'datacenter' else 'folder', f['path'])
            elif r['kind'] == 'tag' and r['ref'] in tags:
                out[r['id']] = ('tag', f'{tags[r["ref"]]["category"]}/{tags[r["ref"]]["name"]}')
            elif r['kind'] == 'vm' and r['ref'] in vms:
                out[r['id']] = ('vm', vms[r['ref']])
            elif r['kind'] == 'pool' and r['ref'] in pools:
                out[r['id']] = ('pool', pools[r['ref']])
    finally:
        c.close()
    return out


def export_dict(passphrase: str | None = None, comment: str | None = None, empreintes: bool = False) -> dict:
    """État courant de l'appliance → document kastel-config (secrets et empreintes des mots de passe omis, ou chiffrés si phrase
    fournie). `empreintes` : empreintes en clair, pour comparer un fichier à l'état courant (jamais rendu à personne)."""
    d: dict = {'format': FORMAT, 'version': VERSION,
               'meta': {'created': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'source_host': socket.gethostname(),
                        'kastel_version': __version__, 'generator': 'kastel export'}}
    if comment:
        d['meta']['comment'] = comment[:500]
    d['system'] = current_system()
    net = current_network()
    if net:
        d['network'] = net
    # un compte sans mot de passe utilisable (désactivé) n'a rien à rejouer : absent du fichier
    users = [{'username': r['utilisateur'], 'role': r['role'], 'pw_hash': r['hash'], 'totp': r['totp_secret']}
             for r in administration.leger()[0].lire("SELECT * FROM socle_comptes WHERE hash!='desactive' "
                                                     'ORDER BY cree, utilisateur')]
    first_admin = next((u for u in users if u['role'] == 'admin'), None)
    if first_admin:
        d['admin'] = {'username': first_admin['username'], **({'password_hash': first_admin['pw_hash']} if empreintes else {})}
    others = [{'username': u['username'], 'role': u['role'], 'disabled': False,
               **({'password_hash': u['pw_hash']} if empreintes else {})} for u in users if u is not first_admin]
    if others:
        d['users'] = others
    o = administration.oidc_en()
    d['oidc'] = {k: o.get(k) for k in ('enabled', 'issuer', 'client_id', 'groups_claim', 'username_claim',
                                       'scopes', 'roles', 'public_url')}
    d['oidc']['roles'] = {k: list((o.get('roles') or {}).get(k, [])) for k in ('admin', 'operator', 'reader')}
    vcs = db.q('SELECT * FROM vcenter ORDER BY host')
    if vcs:
        d['vcenters'] = [{'host': v['host'], 'username': v['username'], 'thumbprint': v['thumbprint'],
                          'scope': json.loads(v['scope'] or '[]')} for v in vcs]
    rps = db.q('SELECT * FROM repository ORDER BY name')
    if rps:
        d['repositories'] = [{'name': r['name'], 'server': r['server'], 'export': r['export'],
                              'options': r['options'] or ''} for r in rps]
    rname = {r['id']: r['name'] for r in rps}
    slas = db.q('SELECT * FROM sla ORDER BY name')
    if slas:
        d['slas'] = []
        for s in slas:
            e = {'name': s['name'], 'repository': rname.get(s['repository_id'], '?'),
                 'frequency_hours': s['frequency_hours'], 'retention_points': s['retention_points'],
                 'retention_days': s['retention_days'], 'verify_every_days': s['verify_every_days'],
                 'quiesce': bool(s['quiesce']), 'index_files': bool(s['index_files']), 'enabled': bool(s['enabled'])}
            if s['window_start']:
                e['window_start'] = s['window_start']
            if s['test_network']:
                e['test_network'] = s['test_network']
            gp = coherence.options(s)
            if gp != coherence.options({**s, 'guest_processing': '{}', 'quiesce': 1}):
                e['guest_processing'] = gp
            rc = json.loads(s.get('recovery') or '{}')
            if rc:
                off = rc.pop('offsite_repository_id', None)
                cible = _cible_hors_site_nom(rc.pop('offsite_target_id', None))
                bib = _bibliotheque_nom(rc.pop('tape_library_id', None))
                e['recovery'] = SlaRecovery(**rc, **({'offsite_repository': rname[off]} if off in rname else {}),
                                            **({'offsite_target': cible} if cible else {}),
                                            **({'tape_library': bib} if bib else {})) \
                    .model_dump(mode='json', exclude_none=True)
            d['slas'].append(e)
    sname = {s['id']: s['name'] for s in slas}
    assigns = []
    for v in vcs:
        rows = db.q('SELECT * FROM sla_assignment WHERE vcenter_id=? ORDER BY kind, label', (v['id'],))
        tg = _assignment_targets(v, rows)
        for r in rows:
            kind, target = tg[r['id']]
            assigns.append({'sla': sname.get(r['sla_id'], '?'), 'vcenter': v['host'], 'kind': kind,
                            'target': target, 'ref': r['ref']})
    if assigns:
        d['assignments'] = assigns
    pves = db.q('SELECT * FROM pve_cluster ORDER BY name')
    if pves:
        d['proxmox'] = []
        for c in pves:
            e = {k: c[k] for k in ('name', 'host', 'port', 'token_id', 'fingerprint', 'ssh_user', 'ssh_port',
                                   'work_dir', 'test_bridge', 'transfer_storage')}
            e['nodes'] = [{'name': n, 'ip': v['ip'], **({'host_key': v['host_key']} if v.get('host_key') else {})}
                          for n, v in sorted(json.loads(c['nodes'] or '{}').items()) if v.get('ip')]
            d['proxmox'].append(e)
        pa = []
        for c in pves:
            for r in db.q('SELECT * FROM sla_assignment WHERE vcenter_id=? ORDER BY kind, ref', (c['id'],)):
                pa.append({'sla': sname.get(r['sla_id'], '?'), 'cluster': c['name'], 'kind': r['kind'][4:],
                           'target': r['ref']})
        if pa:
            d['proxmox_assignments'] = pa
    from . import kstorenodes
    ks_nodes, ks_tokens, ks_peer_tokens = kstorenodes.exporter()
    if ks_nodes:       # forme normalisée du modèle (valeurs par défaut écrites) : comparable au fichier appliqué
        d['kstore_nodes'] = [KstoreNode(**e).model_dump(mode='json', exclude_none=True) for e in ks_nodes]
    rec = export_recovery(rname)
    if rec:
        d['recovery'] = rec
    p = db.get_setting('plugin', None)
    if p:
        d['plugin'] = {k: v for k, v in p.items() if k in ('enabled', 'vcenter', 'public_url') and v is not None}
    d['options'] = {'tag_sync': bool(db.get_setting('tag_sync', True))}
    from . import retours
    fb = retours.etat()
    if fb['consent'] in ('accepted', 'refused'):
        d['options']['feedback'] = {'consent': fb['consent'], 'url': fb['url'] if fb['custom_url'] else None}
    from . import comptes_invites
    comptes_invites.init()
    gcs = db.q('SELECT * FROM guest_credential ORDER BY name')
    if gcs:
        d['guest_credentials'] = []
        for g in gcs:
            lv = db.q('SELECT v.name, v.uuid FROM guest_credential_vm b JOIN vm v ON v.uuid=b.vm_uuid '
                      'WHERE b.credential_id=? ORDER BY v.name, v.uuid', (g['id'],))
            e = {'name': g['name'], 'os': g['os_kind'], 'username': g['username'],
                 'usages': json.loads(g['usages'] or '[]'), 'vms': [r['name'] for r in lv],
                 'vm_refs': [r['uuid'] for r in lv]}
            if g['description']:
                e['description'] = g['description']
            d['guest_credentials'].append(e)
    if passphrase:
        sec = Secrets(
            totp={u['username']: t for u in users if (t := u['totp'])},
            password_hashes={u['username']: u['pw_hash'] for u in users},
            oidc_client_secret=administration.secret('oidc-client-secret') or None,
            vcenter_passwords={v['host']: pw for v in vcs if (pw := db.read_secret(f'vcenter-{v["id"]}'))},
            repository_passphrases={r['name']: pw for r in rps if (pw := db.read_secret(f'repo-{r["id"]}'))},
            guest_passwords={f'{x["name"]}/{k}': pw for x in slas for k in ('windows', 'linux')
                             if (pw := db.read_secret(coherence.secret_key(x['id'], k)))},
            guest_credential_passwords={g['name']: pw for g in gcs
                                        if (pw := db.read_secret(comptes_invites.secret_key(g['id'])))},
            proxmox_tokens={c['name']: t for c in pves if (t := db.read_secret(f'pve-token-{c["id"]}'))},
            kstore_tokens=ks_tokens, kstore_peer_tokens=ks_peer_tokens)
        d['secrets'] = encrypt_secrets(sec, passphrase).model_dump(mode='json')
    validate(d)
    return d


# --------------------------------------------------------------------------------------------- différences
_KEYS = {'users': 'username', 'vcenters': 'host', 'repositories': 'name', 'slas': 'name', 'proxmox': 'name',
         'kstore_nodes': 'name', 'guest_credentials': 'name'}


def _keyed(d: dict) -> dict:
    """Listes d'objets nommés → dictionnaires (différences lisibles par nom, pas par position)."""
    out = {k: v for k, v in d.items() if k not in ('meta', 'secrets', 'format', 'version')}
    for k, key in _KEYS.items():
        if k in out:
            out[k] = {i[key]: {x: y for x, y in i.items() if x != key} for i in out[k]}
    if isinstance(out.get('recovery'), dict):
        r = dict(out['recovery'])
        if 'plans' in r:
            r['plans'] = {p['name']: {x: y for x, y in p.items() if x != 'name'} for p in r['plans']}
        if 'vms' in r:
            r['vms'] = {f'{v.get("vcenter") or ""} {v["vm"]}'.strip(): {x: y for x, y in v.items()
                                                                       if x not in ('vm', 'vcenter')}
                        for v in r['vms']}
        out['recovery'] = r
    if 'assignments' in out:
        out['assignments'] = {f'{a["vcenter"]} {a["kind"]} {a["target"]}': a['sla'] for a in out['assignments']}
    if 'proxmox_assignments' in out:
        out['proxmox_assignments'] = {f'{a["cluster"]} {a["kind"]} {a["target"]}': a['sla']
                                      for a in out['proxmox_assignments']}
    return out


def diff(avant, apres, chemin: str = '') -> list[dict]:
    out = []
    if isinstance(avant, dict) and isinstance(apres, dict):
        for k in list(avant) + [k for k in apres if k not in avant]:
            p = f'{chemin}.{k}' if chemin else str(k)
            if k not in apres:
                out.append({'path': p, 'before': avant[k], 'after': None})
            elif k not in avant:
                out.append({'path': p, 'before': None, 'after': apres[k]})
            else:
                out += diff(avant[k], apres[k], p)
    elif avant != apres:
        out.append({'path': chemin, 'before': avant, 'after': apres})
    return out


def preview(cfg: KastelConfig, current: dict | None = None) -> list[dict]:
    """Ce que l'application changerait : seules les sections présentes dans le fichier sont comparées, et un objet
    absent du fichier n'est jamais supprimé (il n'apparaît donc pas comme retiré)."""
    cur = _keyed(current if current is not None else export_dict(empreintes=True))
    new = _keyed(to_dict(cfg))
    # fichier sans empreinte : le mot de passe en place est gardé, ce n'est pas un changement
    for a, b in ((cur.get('admin'), new.get('admin')), *((v, (new.get('users') or {}).get(k)) for k, v in (cur.get('users') or {}).items())):
        if a and b and not b.get('password_hash'):
            a.pop('password_hash', None)
            b.pop('password_hash', None)
    out = []
    for sec in SECTIONS:
        if sec not in new:
            continue
        a, b = cur.get(sec), new[sec]
        if isinstance(a, dict) and isinstance(b, dict) and sec in (*_KEYS, 'assignments'):
            a = {k: v for k, v in a.items() if k in b}
        out += diff(a, b, sec) if a is not None else [{'path': sec, 'before': None, 'after': b}]
    for d in out:
        if d['path'].endswith('password_hash'):
            d['before'] = '(hash)' if d['before'] else None
            d['after'] = '(hash)' if d['after'] else None
    return out


# --------------------------------------------------------------------------------------------- application
def apply_syslog(s: System) -> None:
    a = administration.acces()
    a.stock.poser('syslog', {**reprise_socle.syslog(a.stock.reglage('syslog', None) or {}),
                             **(s.syslog.model_dump(exclude_none=True) if s.syslog else {}), 'enabled': bool(s.syslog)})
    administration.syslog_change()


def apply_identity(s: System | None, n: Network | None, actor: str, log: list) -> None:
    """Nom, heure et réseau de management, en un seul changement signé par le moteur de l'appliance. En dernier : l'adresse et le fuseau
    relancent le service."""
    modif = {}
    if s:
        modif = {'ntp': s.ntp, **({'hostname': s.hostname} if s.hostname else {}), **({'fuseau': s.timezone} if s.timezone else {})}
    if n and n.management:
        m = n.management
        modif |= {'adresse': m.address or '', 'passerelle': m.gateway or '', 'dns': m.dns, 'domaine': m.domain or ''}
    if not modif:
        return
    if not socle_kastel.identite_ecrire(modif, actor):
        log.append('nom, heure et réseau : réglés par l\'hôte, ignorés')
        return
    if 'hostname' in modif:
        log.append(f'nom d\'hôte : {modif["hostname"]}')
    if 'fuseau' in modif:
        log.append(f'fuseau : {modif["fuseau"]}')
    if 'ntp' in modif:
        log.append('NTP : ' + (', '.join(modif['ntp']) or 'aucun'))
    if 'adresse' in modif:
        log.append('réseau de management : ' + (modif['adresse'] or 'DHCP'))
    db.audit(actor, '-', 'config.identite', modif.get('hostname') or '-', modif)


def _upsert_user(username: str, role: str, pw_hash: str | None, disabled: bool, totp: str | None, actor: str, log: list) -> None:
    """Compte du fichier : `totp` (section chiffrée), sinon la double authentification déjà réglée sur cette machine, sinon
    enrôlement par QR code à la première connexion. Désactivé : aucun mot de passe utilisable, et plus administrateur."""
    a = administration.acces()
    r = a.stock.lire('SELECT * FROM socle_comptes WHERE utilisateur=?', (username,))
    avant = dict(r[0]) if r else {}
    if not pw_hash and not disabled:                 # fichier exporté sans secrets : mot de passe en place gardé
        pw_hash = avant.get('hash')
        if not pw_hash or pw_hash == 'desactive':
            log.append(f'compte {username} non créé : aucun mot de passe dans le fichier')
            return
    if disabled:
        etat, voulu = 'off', ('desactive', 'reader', None, 'off')
    else:
        secret = totp or avant.get('totp_secret')
        connu = bool(avant) and avant['hash'] != 'desactive'
        etat = 'on' if totp else avant['totp_etat'] if connu else 'pending'
        voulu = (pw_hash, role, secret if etat == 'on' else None, etat)
    if avant and tuple(avant[k] for k in ('hash', 'role', 'totp_secret', 'totp_etat')) == voulu:
        return
    administration.poser_compte(a, username, *voulu, 'fichier')
    log.append(f'compte {username} modifié' if avant else f'compte {username} créé ({role})')
    if etat == 'pending' and avant.get('totp_etat') != 'pending':
        log.append(f'compte {username} : double authentification à enrôler à la première connexion (QR code)')
    db.audit(actor, '-', 'config.compte', username, {'role': voulu[1], 'desactive': disabled, 'cree': not avant,
                                                     'totp': voulu[3]})


def apply_accounts(cfg: KastelConfig, sec: Secrets, actor: str, log: list) -> None:
    if cfg.admin:
        _upsert_user(cfg.admin.username, 'admin', cfg.admin.password_hash or sec.password_hashes.get(cfg.admin.username),
                     False, sec.totp.get(cfg.admin.username), actor, log)
    for u in cfg.users:
        _upsert_user(u.username, u.role, u.password_hash or sec.password_hashes.get(u.username), u.disabled,
                     sec.totp.get(u.username), actor, log)


def apply_oidc(o: Oidc, sec: Secrets, actor: str, log: list) -> None:
    a = administration.acces()
    avant = {k: v for k, v in (a.stock.reglage('oidc', None) or {}).items() if k in ('fournisseur', 'nom')}
    a.stock.poser('oidc', {**reprise_socle.oidc(o.model_dump(mode='json'), 'kastel'), **avant})
    if sec.oidc_client_secret:
        a.ecrire_secret('oidc-client-secret', sec.oidc_client_secret)
    db.audit(actor, '-', 'config.oidc', o.issuer or '-', {'actif': o.enabled})
    log.append('OIDC ' + ('activé' if o.enabled else 'désactivé'))


def apply_vcenter(v: Vcenter, sec: Secrets, actor: str, log: list) -> None:
    from . import vsphere
    row = db.one('SELECT * FROM vcenter WHERE host=?', (v.host,))
    pw = sec.vcenter_passwords.get(v.host)
    if row:
        if v.username != row['username'] and not pw:
            raise ConfigError(f'vCenter {v.host} : compte modifié, mot de passe absent des secrets')
        if not pw and (v.thumbprint, v.scope) == (row['thumbprint'], json.loads(row['scope'] or '[]')):
            return                               # rien ne change : ni écriture, ni ligne d'audit
        if pw:
            db.write_secret(f'vcenter-{row["id"]}', pw)
        db.x('UPDATE vcenter SET username=?, thumbprint=?, scope=? WHERE id=?',
             (v.username, v.thumbprint, json.dumps(v.scope), row['id']))
        db.audit(actor, '-', 'config.vcenter', v.host, {'compte': v.username, 'perimetre': v.scope})
        log.append(f'vCenter {v.host} mis à jour')
        return
    if not pw:
        raise ConfigError(f'vCenter {v.host} : mot de passe absent des secrets')
    vid = db.new_id('v')
    db.write_secret(f'vcenter-{vid}', pw)
    vc = {'id': vid, 'host': v.host, 'username': v.username, 'thumbprint': v.thumbprint,
          'scope': json.dumps(v.scope)}
    iu = None
    if not config.SIMULATION:
        try:
            c = vsphere.Conn(vc)
            try:
                iu = c.content.about.instanceUuid
                dcs = {dc.name for dc in c.view(vsphere.vim.Datacenter)}
            finally:
                c.close()
        except Exception as e:
            db.delete_secret(f'vcenter-{vid}')
            raise ConfigError(f'vCenter {v.host} : {e}') from None
        unknown = set(v.scope) - dcs
        if unknown:
            db.delete_secret(f'vcenter-{vid}')
            raise ConfigError(f'vCenter {v.host} : centre(s) de données inconnu(s) : {", ".join(sorted(unknown))}')
    db.x('INSERT INTO vcenter(id, host, username, thumbprint, instance_uuid, scope, created) VALUES(?,?,?,?,?,?,?)',
         (vid, v.host, v.username, v.thumbprint, iu, json.dumps(v.scope), int(time.time())))
    db.audit(actor, '-', 'config.vcenter', v.host, {'compte': v.username, 'perimetre': v.scope, 'cree': True})
    log.append(f'vCenter {v.host} ajouté')


def apply_repository(r: Repository, sec: Secrets, actor: str, log: list) -> None:
    from . import repos
    row = db.one('SELECT * FROM repository WHERE name=?', (r.name,))
    if row:
        if (row['server'], row['export']) != (r.server, r.export):
            raise ConfigError(f'dépôt {r.name} : serveur ou export différent de l\'existant (renommer le dépôt)')
        if row['options'] != r.options:
            db.x('UPDATE repository SET options=? WHERE id=?', (r.options, row['id']))
            db.audit(actor, '-', 'config.depot', r.name, {'options': r.options})
            log.append(f'dépôt {r.name} : options {r.options or "par défaut"}')
        return
    res = repos.create(r.name, r.server, r.export, sec.repository_passphrases.get(r.name), r.options, actor)
    log.append(f'dépôt {r.name} ' + ('créé' if res.get('passphrase') is None else
                                      'créé (phrase de passe générée : exporter la configuration avec une phrase de '
                                      'passe pour la conserver)'))


def apply_sla(s: Sla, actor: str, log: list, sec: Secrets | None = None) -> None:
    """SLA du fichier → base. guest_processing absent : traitement invité inchangé (SLA existant) ou par défaut,
    sauf quiesce: false (cohérence applicative désactivée, comme en 0.3)."""
    from . import sla
    rep = db.one('SELECT id FROM repository WHERE name=?', (s.repository,))
    if not rep:
        raise ConfigError(f'SLA {s.name} : dépôt {s.repository} inconnu')
    d = s.model_dump(exclude={'guest_processing', 'recovery'})
    d.pop('repository')
    d['repository_id'] = rep['id']
    if s.recovery is not None:
        rc = s.recovery.model_dump()
        off = rc.pop('offsite_repository')
        if off:
            o = db.one('SELECT id FROM repository WHERE name=?', (off,))
            if not o:
                raise ConfigError(f'SLA {s.name} : dépôt hors site {off} inconnu')
            rc['offsite_repository_id'] = o['id']
        rc['offsite_target_id'] = _cible_hors_site_id(rc.pop('offsite_target', None), f'SLA {s.name}')
        rc['tape_library_id'] = _bibliotheque_id(rc.pop('tape_library', None), f'SLA {s.name}')
        from . import reprise
        rc = reprise.valider_recovery(rc, s.frequency_hours, rep['id'])
    if s.guest_processing is not None:
        gp = s.guest_processing.model_dump()
        d.pop('quiesce')
    else:
        gp = {}
    pw = {k: v for k in ('windows', 'linux') if (v := (sec.guest_passwords if sec else {}).get(f'{s.name}/{k}'))}
    row = db.one('SELECT * FROM sla WHERE name=?', (s.name,))
    if s.recovery is not None:
        d['recovery'] = rc
    if row:
        cmp = {k: row[k] for k in d if k != 'recovery'}
        cmp.update({k: bool(row[k]) for k in ('quiesce', 'index_files', 'enabled') if k in d})
        if 'recovery' in d:
            cmp['recovery'] = json.loads(row.get('recovery') or '{}')
        old_gp = coherence.options(row)
        same_gp = all(old_gp.get(k) == v for k, v in gp.items())
        same_pw = all(db.read_secret(coherence.secret_key(row['id'], k)) == v for k, v in pw.items())
        if cmp != d or not same_gp or not same_pw:
            sla.update(row['id'], {**d, **gp, **{f'guest_password_{k}': v for k, v in pw.items()}}, actor)
            log.append(f'SLA {s.name} modifié')
    else:
        sla.create({**d, **gp, **{f'guest_password_{k}': v for k, v in pw.items()}}, actor)
        log.append(f'SLA {s.name} créé')


def apply_guest_credential(g: GuestCredential, sec: Secrets | None, actor: str, log: list) -> None:
    """Identifiant invité du fichier → base ; VM désignées par leur nom (une VM inconnue ou en double dans
    l'inventaire arrête l'application : jamais de compte envoyé à une VM devinée)."""
    from . import comptes_invites
    comptes_invites.init()
    uuids = []
    for k, n in enumerate(g.vms):
        if g.vm_refs:
            ref = g.vm_refs[k]
            if db.one('SELECT 1 FROM vm WHERE uuid=?', (ref,)):
                uuids.append(ref)
                continue
            if db.q('SELECT 1 FROM vm WHERE name=?', (n,)):
                raise ConfigError(f'identifiant invité {g.name} : la VM {n} de l\'inventaire n\'est plus celle du '
                                  'fichier (recréée ou homonyme) : retirer vm_refs pour lier par le nom')
            raise ConfigError(f'identifiant invité {g.name} : VM {n} inconnue de l\'inventaire')
        r = db.q('SELECT uuid FROM vm WHERE name=?', (n,))
        if len(r) != 1:
            raise ConfigError(f'identifiant invité {g.name} : VM {n} ' + ('inconnue de l\'inventaire' if not r
                                                                          else 'en double dans l\'inventaire'))
        uuids.append(r[0]['uuid'])
    pw = (sec.guest_credential_passwords if sec else {}).get(g.name)
    d = {'name': g.name, 'os_kind': g.os, 'username': g.username, 'usages': list(g.usages),
         'description': g.description, 'password': pw, 'vm_uuids': uuids}
    row = db.one('SELECT * FROM guest_credential WHERE name=?', (g.name,))
    try:
        if row:
            same = (row['os_kind'], row['username'], sorted(json.loads(row['usages'] or '[]')), row['description'],
                    sorted(comptes_invites.lies(row['id']))) == (g.os, g.username, sorted(set(g.usages)), g.description,
                                                                 sorted(set(uuids)))
            if not same or (pw and db.read_secret(comptes_invites.secret_key(row['id'])) != pw):
                comptes_invites.modifier(row['id'], d, actor)
                log.append(f'identifiant invité {g.name} modifié')
        else:
            if not pw:
                raise ConfigError(f'identifiant invité {g.name} : mot de passe absent des secrets '
                                  '(secrets.guest_credential_passwords)')
            comptes_invites.creer(d, actor)
            log.append(f'identifiant invité {g.name} créé')
    except comptes_invites.CompteError as e:
        raise ConfigError(f'identifiant invité {g.name} : {e}') from None


def resolve_target(a: Assignment, folders: list[dict], tags: list[dict], vms: list[dict],
                   pools: list[dict] | None = None) -> tuple[str, str]:
    """(kind de la table sla_assignment, ref) d'une affectation : chemin de dossier, centre de données,
    « catégorie/étiquette », nom de VM ou chemin de pool. Fonction pure (testée sans vCenter)."""
    if a.kind == 'pool':
        want = a.target.strip('/')
        p = [x for x in pools or [] if x['path'] == want]
        if len(p) == 1:
            return 'pool', p[0]['moid']
        if len(p) > 1:
            raise ConfigError(f'pool {a.target} ambigu')
    elif a.kind in ('folder', 'datacenter'):
        want = a.target.strip('/')
        f = [x for x in folders if x['path'] == want and (x['kind'] == 'datacenter') == (a.kind == 'datacenter')]
        if len(f) == 1:
            return 'folder', f[0]['moid']
    elif a.kind == 'tag':
        cat, _, name = a.target.rpartition('/')
        t = [x for x in tags if x['name'] == name and (not cat or x['category'] == cat)]
        if len(t) == 1:
            return 'tag', t[0]['id']
        if len(t) > 1:
            raise ConfigError(f'étiquette {a.target} ambiguë : préciser « catégorie/étiquette »')
    else:
        v = [x for x in vms if x['name'] == a.target]
        if len(v) == 1:
            return 'vm', v[0]['moid']
        if len(v) > 1:
            raise ConfigError(f'plusieurs VM nommées {a.target}')
    if a.ref:
        return ('folder' if a.kind == 'datacenter' else a.kind), a.ref
    raise ConfigError(f'{a.kind} {a.target} introuvable dans le vCenter {a.vcenter}')


def apply_assignments(items: list[Assignment], actor: str, log: list) -> None:
    from . import sla
    by_vc: dict[str, list[Assignment]] = {}
    for a in items:
        by_vc.setdefault(a.vcenter, []).append(a)
    for host, lst in by_vc.items():
        vc = db.one('SELECT * FROM vcenter WHERE host=?', (host,))
        if config.SIMULATION:
            folders, tags, vms, pools = [], [], [], []
            c = None
        else:
            from . import vsphere
            c = vsphere.Conn(vc)
        try:
            if c:
                folders = c.folders()
                tags = c.tags() if any(a.kind == 'tag' for a in lst) else []
                vms = c.inventory() if any(a.kind == 'vm' for a in lst) else []
                pools = c.resource_pools() if any(a.kind == 'pool' for a in lst) else []
            for a in lst:
                kind, ref = resolve_target(a, folders, tags, vms, pools)
                s = db.one('SELECT id FROM sla WHERE name=?', (a.sla,))
                cur = db.one('SELECT sla_id FROM sla_assignment WHERE vcenter_id=? AND kind=? AND ref=?',
                             (vc['id'], kind, ref))
                if cur and cur['sla_id'] == s['id']:
                    continue
                sla.assign(s['id'], vc['id'], kind, ref, a.target, actor)
                log.append(f'SLA {a.sla} affecté à {a.kind} {a.target}')
        finally:
            if c:
                c.close()
        if not config.SIMULATION:
            sla.sync(vc)


def apply_proxmox(p: Proxmox, sec: Secrets, actor: str, log: list) -> None:
    """Cluster Proxmox VE : créé (secret du jeton requis) ou mis à jour ; nœuds et clés d'hôte SSH repris du fichier
    (clé déjà épinglée sur l'appliance d'origine : pas de nouvelle confirmation)."""
    from . import proxmox
    row = db.one('SELECT * FROM pve_cluster WHERE name=?', (p.name,))
    d = p.model_dump()
    nodes = {n['name']: {'ip': n['ip'], 'host_key': n.get('host_key'), 'host_fp': None} for n in d.pop('nodes')}
    tok = sec.proxmox_tokens.get(p.name)
    if row:
        cur = {k: row[k] for k in d}
        if cur != d or tok:
            proxmox.modifier(row['id'], {**d, 'token_secret': tok}, actor)
            log.append(f'cluster Proxmox VE {p.name} modifié')
        cid = row['id']
    else:
        if not tok:
            raise ConfigError(f'cluster Proxmox VE {p.name} : secret du jeton absent (secrets.proxmox_tokens)')
        if config.SIMULATION:
            cid = db.new_id('p')
            db.write_secret(f'pve-token-{cid}', tok)
            db.x('INSERT INTO pve_cluster(id, name, host, port, token_id, fingerprint, ssh_user, ssh_port, work_dir, '
                 'test_bridge, transfer_storage, nodes, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 (cid, p.name, p.host, p.port, p.token_id, p.fingerprint, p.ssh_user, p.ssh_port, p.work_dir,
                  p.test_bridge, p.transfer_storage, '{}', int(time.time())))
        else:
            cid = proxmox.creer({**d, 'token_secret': tok}, actor)['id']
        log.append(f'cluster Proxmox VE {p.name} ajouté')
    if nodes:
        old = json.loads(db.one('SELECT nodes FROM pve_cluster WHERE id=?', (cid,))['nodes'] or '{}')
        for n, v in nodes.items():
            if v['host_key']:
                blob = base64.b64decode(v['host_key'].split()[2])
                v['host_fp'] = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
            else:
                v.update({k: old.get(n, {}).get(k) for k in ('host_key', 'host_fp')})
        merged = {**old, **nodes}
        if merged != old:
            db.x('UPDATE pve_cluster SET nodes=? WHERE id=?', (json.dumps(merged), cid))
            proxmox._write_known_hosts(cid, merged)
            db.audit(actor, '-', 'config.proxmox.noeuds', p.name, {n: v['ip'] for n, v in nodes.items()})
            log.append(f'cluster Proxmox VE {p.name} : {len(nodes)} nœud(s)')


def apply_proxmox_assignments(items: list[ProxmoxAssignment], actor: str, log: list) -> None:
    from . import proxmox, sla
    touched = set()
    for a in items:
        c = db.one('SELECT id FROM pve_cluster WHERE name=?', (a.cluster,))
        s = db.one('SELECT id FROM sla WHERE name=?', (a.sla,))
        kind, ref = f'pve-{a.kind}', a.target.lower() if a.kind == 'tag' else a.target
        cur = db.one('SELECT sla_id FROM sla_assignment WHERE vcenter_id=? AND kind=? AND ref=?', (c['id'], kind, ref))
        if cur and cur['sla_id'] == s['id']:
            continue
        sla.assign(s['id'], c['id'], kind, ref, a.target, actor)
        touched.add(c['id'])
        log.append(f'SLA {a.sla} affecté à {a.kind} {a.target} ({a.cluster})')
    if not config.SIMULATION:
        for cid in touched:
            proxmox.sync(cid)


def apply_kstore_node(n: KstoreNode, sec: Secrets, actor: str, log: list) -> None:
    """Nœud kstore et ses fonctions enregistrés dans kastel (le kstore n'est pas modifié)."""
    from . import kstorenodes
    d = n.model_dump(mode='json', exclude_none=True)
    row = db.one('SELECT * FROM kstore_node WHERE name=?', (n.name,))
    tok = sec.kstore_tokens.get(n.name)
    tok_pair = sec.kstore_peer_tokens.get(n.name)
    if row and _kstore_inchange(row, d) and (not tok or tok == db.read_secret(f'kstore-token-{row["id"]}')) and \
            (not tok_pair or tok_pair == db.read_secret(f'kstore-token-{row["id"]}-pair')):
        return
    try:
        kstorenodes.importer(d, tok, actor, log, tok_pair)
    except kstorenodes.KstoreError as e:
        raise ConfigError(str(e)) from None


def _kstore_inchange(row: dict, d: dict) -> bool:
    from . import kstorenodes
    def net(x):
        if isinstance(x, dict):
            return {k: net(v) for k, v in x.items() if v not in (None, [], '')}
        if isinstance(x, list):
            return [net(v) for v in x]
        return x
    actuel = next((e for e in kstorenodes.exporter()[0] if e['name'] == row['name']), None)
    return actuel is not None and json.dumps(net(KstoreNode(**actuel).model_dump(mode='json')), sort_keys=True) == \
        json.dumps(net(d), sort_keys=True)


# --------------------------------------------------------------------------------------------- module Reprise
def _iso(ts: int) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(ts))


def _cible_export(t: dict) -> dict:
    out = {k: t[k] for k in ('host', 'datastore', 'network', 'suffix') if t.get(k) is not None}
    if t.get('vcenter_id'):
        vc = db.one('SELECT host FROM vcenter WHERE id=?', (t['vcenter_id'],))
        if vc:
            out['vcenter'] = vc['host']
    return out


def export_recovery(rname: dict) -> dict:
    """Section « recovery » : valeurs modifiées des niveaux, fenêtres, PCA et exceptions par VM, plans."""
    from . import reprise
    out: dict = {}
    enr = db.get_setting('reprise_niveaux', {}) or {}
    lv = {}
    for n in reprise.NIVEAUX:
        e = {k: v for k, v in (enr.get(n) or {}).items()
             if k not in ('repository_id', 'offsite_repository_id', 'offsite_target_id', 'tape_library_id')}
        for k, nom in (('repository_id', 'repository'), ('offsite_repository_id', 'offsite_repository')):
            if (enr.get(n) or {}).get(k) in rname:
                e[nom] = rname[enr[n][k]]
        cible = _cible_hors_site_nom((enr.get(n) or {}).get('offsite_target_id'))
        if cible:
            e['offsite_target'] = cible
        bib = _bibliotheque_nom((enr.get(n) or {}).get('tape_library_id'))
        if bib:
            e['tape_library'] = bib
        if e:
            lv[n] = RecoveryLevel(**e).model_dump(mode='json', exclude_none=True)
    if lv:
        out['levels'] = lv
    w = reprise.interdictions()
    if w:
        out['blackout_windows'] = w
    vcs = {v['id']: v['host'] for v in db.q('SELECT id, host FROM vcenter')}
    vms = []
    for r in db.q('SELECT r.*, v.name, v.vcenter_id FROM reprise_vm r JOIN vm v ON v.uuid = r.vm_uuid ORDER BY v.name'):
        e = {'vm': r['name']}
        if r['vcenter_id'] in vcs:
            e['vcenter'] = vcs[r['vcenter_id']]
        if r['pca'] is not None:
            e['pca'] = bool(r['pca'])
        t = json.loads(r['pca_target'] or '{}')
        if t:
            e['pca_target'] = _cible_export(t)
        x = json.loads(r['exception'] or '{}')
        if x:
            e['exception'] = {'level': x['level'], 'reason': x['reason'], 'until': _iso(x['until'])}
        if len(e) > 2 or (len(e) == 2 and 'vcenter' not in e):
            vms.append(e)
    if vms:
        out['vms'] = vms
    noms = {v['uuid']: v['name'] for v in db.q('SELECT uuid, name FROM vm')}
    plans = []
    for p in db.q('SELECT * FROM reprise_plan ORDER BY name'):
        steps = []
        for st in json.loads(p['steps']):
            e = {'vm': noms.get(st['vm_uuid'], st['vm_uuid']), 'order': st['order'], 'delay_s': st['delay_s'],
                 'depends_on': [noms.get(d, d) for d in st['depends_on']]}
            if st.get('ip'):
                e['ip'] = {k: v for k, v in st['ip'].items() if v not in (None, [])}
            steps.append(e)
        e = {'name': p['name'], 'description': p['description'], 'steps': steps,
             'test_every_days': p['test_every_days']}
        t = _cible_export(json.loads(p['target'] or '{}'))
        if t:
            e['target'] = t
        plans.append(RecoveryPlan(**e).model_dump(mode='json', exclude_none=True))
    if plans:
        out['plans'] = plans
    if not db.get_setting('reprise_alerte_sans_niveau', True):
        out['alert_without_level'] = False
    return out


def _vm_par_nom(nom: str, vcenter: str | None) -> dict | None:
    rows = db.q('SELECT v.uuid, v.name FROM vm v LEFT JOIN vcenter c ON c.id = v.vcenter_id WHERE v.name=?' +
                (' AND c.host=?' if vcenter else ''), (nom, vcenter) if vcenter else (nom,))
    if len(rows) > 1:
        raise ConfigError(f'plusieurs VM nommées {nom} : préciser le vCenter')
    return rows[0] if rows else None


def _cible_import(t: RecoveryTarget | None) -> dict:
    if not t:
        return {}
    d = t.model_dump(exclude_none=True)
    if d.get('vcenter'):
        vc = db.one('SELECT id FROM vcenter WHERE host=?', (d.pop('vcenter'),))
        if not vc:
            raise ConfigError(f'cible : vCenter {t.vcenter} inconnu')
        d['vcenter_id'] = vc['id']
    return d


def apply_recovery(r: Recovery, actor: str, log: list) -> None:
    from datetime import datetime

    from . import reprise
    try:
        for n, lv in r.levels.items():
            d = lv.model_dump(exclude_none=True)
            for nom, k in (('repository', 'repository_id'), ('offsite_repository', 'offsite_repository_id')):
                if nom in d:
                    d[k] = db.one('SELECT id FROM repository WHERE name=?', (d.pop(nom),))['id']
            if 'offsite_target' in d:
                d['offsite_target_id'] = _cible_hors_site_id(d.pop('offsite_target'), f'niveau {n}')
            if 'tape_library' in d:
                d['tape_library_id'] = _bibliotheque_id(d.pop('tape_library'), f'niveau {n}')
            cur = reprise.niveaux()[n]
            if any(cur.get(k) != v for k, v in d.items()):
                reprise.modifier_niveau(n, {**cur, **d}, actor)
                log.append(f'niveau {reprise.LIBELLES[n]} modifié')
        if r.blackout_windows is not None:
            w = reprise.valider_interdictions([x.model_dump() for x in r.blackout_windows])
            if w != reprise.interdictions():
                db.set_setting('reprise_interdictions', w)
                log.append(f'fenêtres d\'interdiction : {len(w)}')
        if r.alert_without_level is not None:
            db.set_setting('reprise_alerte_sans_niveau', r.alert_without_level)
        for v in r.vms:
            vm = _vm_par_nom(v.vm, v.vcenter)
            if not vm:
                log.append(f'reprise : VM {v.vm} absente de l\'inventaire, passée')
                continue
            d: dict = {}
            if v.pca is not None:
                d['pca'] = v.pca
            if v.pca_target is not None:
                d['pca_target'] = _cible_import(v.pca_target)
            if v.exception is not None:
                try:
                    fin = int(datetime.fromisoformat(v.exception.until).timestamp())
                except ValueError:
                    raise ConfigError(f'reprise : VM {v.vm} : date de fin {v.exception.until} invalide') from None
                if fin <= time.time():
                    log.append(f'reprise : exception de {v.vm} échue, passée')
                else:
                    cur = reprise.ligne_vm(vm['uuid'])['exception']
                    if (cur.get('level'), cur.get('reason'), cur.get('until')) != \
                            (v.exception.level, v.exception.reason, fin):
                        d['exception'] = {'level': v.exception.level, 'reason': v.exception.reason, 'until': fin}
            cur = reprise.ligne_vm(vm['uuid'])
            if any(cur.get(k) != x for k, x in d.items()):
                reprise.modifier_vm(vm['uuid'], d, actor)
                log.append(f'reprise : VM {v.vm} modifiée')
        for p in r.plans:
            uuids = {}
            manque = []
            for st in p.steps:
                vm = _vm_par_nom(st.vm, (p.target.vcenter if p.target else None))
                if vm:
                    uuids[st.vm] = vm['uuid']
                else:
                    manque.append(st.vm)
            if manque:
                log.append(f'plan {p.name} : VM absentes de l\'inventaire ({", ".join(manque)}), passé')
                continue
            d = {'name': p.name, 'description': p.description, 'test_every_days': p.test_every_days,
                 'target': _cible_import(p.target),
                 'steps': [{'vm_uuid': uuids[st.vm], 'order': st.order, 'delay_s': st.delay_s,
                            'depends_on': [uuids[x] for x in st.depends_on],
                            'ip': st.ip.model_dump() if st.ip else None} for st in p.steps]}
            row = db.one('SELECT * FROM reprise_plan WHERE name=?', (p.name,))
            if row:
                v = reprise.valider_plan(d)
                if (json.loads(row['steps']), json.loads(row['target'] or '{}'), row['description'],
                        row['test_every_days']) != (v['steps'], v['target'], v['description'], v['test_every_days']):
                    reprise.modifier_plan(row['id'], d, actor)
                    log.append(f'plan {p.name} modifié')
            else:
                reprise.creer_plan(d, actor)
                log.append(f'plan {p.name} créé')
    except reprise.RepriseError as e:
        raise ConfigError(f'reprise : {e}') from None


def apply_plugin(p: Plugin, actor: str, log: list) -> None:
    """État voulu du plugin du vSphere Client ; l'enregistrement dans vCenter est fait par le module plugin."""
    old = db.get_setting('plugin', None) or {}
    want = p.model_dump(mode='json')
    db.set_setting('plugin', {**old, **want})
    db.audit(actor, '-', 'config.plugin', p.vcenter or '-', want)
    if config.SIMULATION or bool(old.get('registered')) == p.enabled:
        return
    from . import plugin
    if p.enabled:
        vc = db.one('SELECT * FROM vcenter WHERE host=?', (p.vcenter,))
        plugin.register(vc['id'], p.public_url, actor)
        log.append(f'plugin enregistré dans {p.vcenter}')
    else:
        plugin.unregister(actor)
        log.append('plugin retiré de vCenter')


def apply(cfg: KastelConfig, passphrase: str | None, actor: str, ip: str = '-') -> dict:
    """Applique un fichier validé dans l'ordre syslog → comptes → OIDC → vCenter → dépôts → SLA →
    affectations → Proxmox VE (clusters puis affectations) → nœuds kstore → reprise → plugin → options → nom, heure, réseau. Arrêt à la
    première erreur (les étapes déjà faites restent faites, et figurent dans le journal d'audit et dans la
    réponse)."""
    sec = decrypt_secrets(cfg.secrets, passphrase)
    log: list[str] = []
    db.audit(actor, ip, 'config.appliquer.debut', (cfg.meta.source_host if cfg.meta else None) or '-',
             {'sections': [s for s in SECTIONS if getattr(cfg, s, None)]})
    try:
        if cfg.system:
            apply_syslog(cfg.system)
        apply_accounts(cfg, sec, actor, log)
        if cfg.oidc:
            apply_oidc(cfg.oidc, sec, actor, log)
        for v in cfg.vcenters:
            apply_vcenter(v, sec, actor, log)
        for r in cfg.repositories:
            apply_repository(r, sec, actor, log)
        for s in cfg.slas:
            apply_sla(s, actor, log, sec)
        if cfg.assignments:
            apply_assignments(cfg.assignments, actor, log)
        for g in cfg.guest_credentials:
            apply_guest_credential(g, sec, actor, log)
        for p in cfg.proxmox:
            apply_proxmox(p, sec, actor, log)
        if cfg.proxmox_assignments:
            apply_proxmox_assignments(cfg.proxmox_assignments, actor, log)
        for n in cfg.kstore_nodes:
            apply_kstore_node(n, sec, actor, log)
        if cfg.recovery:
            apply_recovery(cfg.recovery, actor, log)
        if cfg.plugin:
            apply_plugin(cfg.plugin, actor, log)
        if bool(db.get_setting('tag_sync', True)) != cfg.options.tag_sync:
            db.set_setting('tag_sync', cfg.options.tag_sync)
            log.append('synchronisation des étiquettes ' + ('activée' if cfg.options.tag_sync else 'désactivée'))
        fb = cfg.options.feedback
        if fb:
            from . import retours
            avant = retours.etat()
            if avant['consent'] != fb.consent or (avant['url'] if avant['custom_url'] else None) != fb.url:
                retours.definir(fb.consent, fb.url, actor, ip, changer_url=True)
                log.append('retours de compatibilité ' + ('acceptés' if fb.consent == 'accepted' else 'refusés'))
        apply_identity(cfg.system, cfg.network, actor, log)
    except Exception as e:
        db.audit(actor, ip, 'config.appliquer', '-', {'fait': log, 'erreur': str(e)}, result='échec')
        raise ConfigError(f'{e} (déjà appliqué : {"; ".join(log) or "rien"})') from None
    db.audit(actor, ip, 'config.appliquer', '-', {'fait': log})
    return {'applied': log}


def firstboot(text: str, passphrase: str | None, reprise: bool = False) -> dict:
    """Premier démarrage (kastel.reglages_socle deploiement) : fichier complet (admin + TOTP dans les secrets) → tout est appliqué, le code
    de premier accès est supprimé, aucune question. `reprise` : application précédente interrompue ; les comptes déjà créés sont
    gardés tels quels (mot de passe changé, double authentification enrôlée depuis). Fichier incomplet : appliqué aussi, l'assistant reste ouvert."""
    cfg = load(text)
    sec = decrypt_secrets(cfg.secrets, passphrase)
    if reprise:
        la = {x['utilisateur'] for x in administration.leger()[0].lire('SELECT utilisateur FROM socle_comptes')}
        cfg = cfg.model_copy(update={'users': [u for u in cfg.users if u.username not in la],
                                     'admin': None if cfg.admin and cfg.admin.username in la else cfg.admin})
    r = apply(cfg, passphrase, 'premier-demarrage', 'console')
    manque = cfg.complete(sec)
    a = administration.acces()
    if not a.besoin_enrolement():
        a.effacer_secret('enroll-code')
    if not manque and administration.administrateurs(a)[0]:
        db.audit('premier-demarrage', 'console', 'enrolement', cfg.admin.username, {'par': 'fichier'})
    r['missing'] = manque
    return r


# --------------------------------------------------------------------------------------------- schéma JSON
FORMATS = {
    'Management': {'address': 'kastel-ipv4-iface', 'gateway': 'kastel-ip', 'dns': 'kastel-ip'},
}
ITEMS = {
    'System': {'ntp': NTP},
    'Vcenter': {'scope': DC_NAME},
    'OidcRoles': {k: GROUPE_OIDC for k in ('admin', 'operator', 'reader')},
}


def _branche(s: dict) -> list[dict]:
    if 'anyOf' in s:
        return [b for x in s['anyOf'] if x.get('type') != 'null' for b in _branche(x)]
    if s.get('type') == 'array':
        return _branche(s['items']) if 'items' in s else []
    return [s] if s.get('type') == 'string' else []


def json_schema() -> dict:
    _VALIDATION_DB['on'] = False
    try:
        s = KastelConfig.model_json_schema()
    finally:
        _VALIDATION_DB['on'] = True
    defs = s.get('$defs', {})
    for table, motif_ou_format in ((FORMATS, 'format'), (ITEMS, 'pattern')):
        for nom, champs in table.items():
            for champ, val in champs.items():
                prop = defs.get(nom, {}).get('properties', {}).get(champ)
                assert prop is not None, f'{nom}.{champ} absent du schéma'
                for b in _branche(prop):
                    b[motif_ou_format] = val
    s['$schema'] = 'https://json-schema.org/draft/2020-12/schema'
    s['$id'] = 'https://github.com/komavil/kastel/blob/main/docs/kastel-config.schema.json'
    s['title'] = 'kastel-config'
    s['description'] = ('Fichier de configuration kastel (version 1). Règles de champ : motifs et « format » '
                        'kastel-* ; règles de cohérence (doublons, références entre sections) : '
                        'server/kastel/configfile.py.')
    return s


# --------------------------------------------------------------------------------------------- API
router = APIRouter(prefix='/api/v1/config', tags=['configuration'])
ADMIN = Depends(auth.need('admin'))


class ExportIn(BaseModel):
    passphrase: str | None = Field(default=None, min_length=12, max_length=500)
    comment: str | None = Field(default=None, max_length=500)
    format: Literal['yaml', 'json'] = 'yaml'
    totp: str | None = Field(default=None, max_length=200)


class FileIn(BaseModel):
    text: str = Field(min_length=1, max_length=4 << 20)
    passphrase: str | None = Field(default=None, max_length=500)


class ApplyIn(FileIn):
    totp: str | None = Field(default=None, max_length=200)


def _http(e: Exception):
    raise HTTPException(400, str(e))


@router.get('/export')
def api_export(format: Literal['yaml', 'json'] = 'yaml', u: auth.User = ADMIN):
    """Export sans secrets (GET). Pour inclure les secrets chiffrés : POST /api/v1/config/export avec une phrase."""
    from fastapi.responses import Response
    d = export_dict()
    db.audit(u.name, '-', 'config.exporter', '-', {'secrets': False})
    return _file_response(d, format, Response)


@router.post('/export')
def api_export_secrets(b: ExportIn, u: auth.User = ADMIN):
    from fastapi.responses import Response
    if b.passphrase:          # secrets dans le fichier (jetons kstore Administrateur compris) : session ré-authentifiée
        auth.require_reauth(u, b.totp, jetons=False)
    try:
        d = export_dict(b.passphrase, b.comment)
    except ConfigError as e:
        _http(e)
    db.audit(u.name, '-', 'config.exporter', '-', {'secrets': bool(b.passphrase)})
    return _file_response(d, b.format, Response)


def _file_response(d: dict, fmt: str, Response):
    name = f'kastel-config-{socket.gethostname()}-{time.strftime("%Y%m%d-%H%M")}'
    if fmt == 'json':
        return Response(json.dumps(d, ensure_ascii=False, indent=2) + '\n', media_type='application/json',
                        headers={'Content-Disposition': f'attachment; filename="{name}.json"'})
    return Response(dump_yaml(d), media_type='application/yaml',
                    headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'})


@router.post('/diff')
def api_diff(b: FileIn, _: auth.User = ADMIN):
    try:
        cfg = load(b.text)
        sec = decrypt_secrets(cfg.secrets, b.passphrase) if b.passphrase or cfg.secrets else Secrets()
    except ConfigError as e:
        _http(e)
    return {'changes': preview(cfg), 'secrets': {'totp': sorted(sec.totp), 'oidc': bool(sec.oidc_client_secret),
                                                 'vcenters': sorted(sec.vcenter_passwords),
                                                 'repositories': sorted(sec.repository_passphrases)}}


@router.post('/apply')
def api_apply(b: ApplyIn, request: Request, u: auth.User = ADMIN, _op=travaux.OPERATION):
    auth.require_reauth(u, b.totp)       # le fichier crée des comptes et règle les connexions : jamais un jeton d'API
    try:
        cfg = load(b.text)
        return apply(cfg, b.passphrase, u.name, request.client.host if request.client else '-')
    except ConfigError as e:
        _http(e)


@router.get('/schema')
def api_schema(_: auth.User = ADMIN):
    return json_schema()

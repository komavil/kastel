# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retours de compatibilité anonymes, avec consentement (désactivés tant que l'administrateur n'a pas accepté).

But : savoir quelles combinaisons plateforme / OS invité / fonction marchent ou échouent chez les utilisateurs, pour
corriger plus vite. Format public et versionné : docs/retours-compatibilite.md (spécification).

Ce qui part, uniquement : version de kastel, plateforme (vSphere, Proxmox VE, Hyper-V, partage NFS / SMB, copie hors
site) et sa version (ESXi + build, Windows Server + build, Proxmox VE), version de vCenter, famille et version de
l'OS invité tirées d'une table fermée, fonction, cohérence obtenue, réussi / échec, code d'erreur pris dans une liste
fermée, nombre arrondi par tranches. Jamais : noms de VM, d'hôtes, de partages ou de dépôts, adresses IP, comptes,
chemins, contenu, nom de domaine, texte libre d'erreur, date précise, et **aucun identifiant d'installation**.
Pour que les envois ne se relient pas entre eux (revue 2026-12-28) : un résultat par requête, ordre tiré au hasard,
pause au hasard entre deux requêtes, heure d'envoi tirée au hasard chaque jour, nombres par tranches, aucun build ;
il reste que la combinaison des versions d'un site peut être rare (dit dans la fenêtre d'accord).

Fonctionnement : un envoi au plus une fois par jour (planificateur, fil à lui), résultats agrégés des sessions
terminées depuis le précédent ; le premier entre 20 et 28 h après l'acceptation (le temps de regarder l'aperçu).
Échec ou adresse absente → les résultats restent en file locale (bornée, revalidée champ par champ) et repartent
plus tard. Retrait → file vidée, plus rien ne part, même un envoi en cours s'arrête à la requête suivante. Aperçu
exact (les corps qui partiront, un par ligne), export d'un fichier pour un ticket, journal local des envois (contenu
compris). Réglages dans la base (setting « retours »), section options.feedback du fichier de configuration."""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.parse

from . import __version__, db

FORMAT = 'kastel-retours'
FORMAT_VERSION = 1
# Adresse de réception du projet : posée à la publication (vide tant qu'elle n'est pas fixée ; l'administrateur peut
# toujours mettre la sienne). Vide et aucune adresse personnalisée → rien ne part, les résultats attendent en file.
ADRESSE_DEFAUT = ''
PERIODE = 24 * 3600            # fenêtre de l'aperçu avant l'accord
ENVOI_MIN, ENVOI_ALEA = 20 * 3600, 8 * 3600      # prochain envoi : 20 h + [0, 8 h[ tiré au hasard
REESSAI_MIN, REESSAI_ALEA = 1800, 3600            # après un échec : 30 min + [0, 60 min[
PAUSE = (5, 120)               # secondes tirées au hasard entre deux requêtes
MAX_LIGNES = 500               # lignes agrégées par envoi (et dans la file)
MAX_COMPTE = 10 ** 6
MAX_JOURNAL = 60
DELAI = 15                     # secondes au total par requête (résolution, connexion, TLS, envoi, réponse)
CLE = 'retours'
CLE_JOURNAL = 'retours-journal'
CONSENTEMENTS = ('pending', 'accepted', 'refused')

# --------------------------------------------------------------------------------------------- tables fermées
# type de session → fonction publique (les autres types ne sont jamais envoyés)
FONCTIONS = {
    'sauvegarde': 'backup', 'hv-sauvegarde': 'backup', 'pve-sauvegarde': 'backup',
    'restauration': 'restore-vm', 'hv-restauration': 'restore-vm', 'pve-restauration': 'restore-vm',
    'fichiers': 'restore-files', 'pve-fichiers': 'restore-files',
    'test': 'restore-test', 'hv-test': 'restore-test', 'pve-test': 'restore-test',
    'partage': 'share-backup', 'partage-restauration': 'share-restore', 'partage-verification': 'share-verify',
    'journaux SQL': 'sql-log-backup', 'restauration SQL': 'sql-restore',
    'horssite': 'offsite-copy', 'horssite-verif': 'offsite-verify', 'horssite-rapatrier': 'offsite-retrieve',
    'pca': 'replica', 'reprise': 'recovery-plan', 'reprise-test': 'recovery-plan-test',
}
COHERENCES = {'application': 'application', 'applicative': 'application', 'système de fichiers': 'filesystem',
              'systeme-fichiers': 'filesystem', 'filesystem': 'filesystem', 'fichiers': 'filesystem',
              'crash': 'crash', 'brute': 'crash'}
# message d'erreur (jamais envoyé) → code ; l'ordre compte, le premier motif qui correspond l'emporte
CODES = [
    ('service-restarted', r'service redémarré'),
    ('auth-refused', r'identifiants? refusés?|authentifi|unauthori[sz]ed|\b401\b|\b403\b|accès refusé|permission'),
    ('tls', r'certificat|\bssl\b|\btls\b|empreinte|thumbprint'),
    ('timeout', r'délai|timed? ?out|expir'),
    ('unreachable', r'injoignable|unreachable|connection refused|connexion refusée|no route|name or service'),
    ('quiesce-vss', r'\bvss\b|quiesc|suspension'),
    ('snapshot', r'snapshot|instantané|point de contrôle|checkpoint'),
    ('changed-blocks', r'\bcbt\b|changed block|changetracking|\brct\b|dirty bitmap'),
    ('space', r'no space|enospc|espace (disque )?insuffisant|plein\b|quota'),
    ('guest-tools', r'vmware tools|agent qemu|services d.intégration|guest agent|powershell direct'),
    ('repository', r'dépôt|repository'),
    ('not-found', r'introuvable|not found|absente?\b|inexistant'),
    ('guest-credentials', r'compte de l.invité|identifiants de l.invité'),
    ('disk-format', r'vmdk|vhdx|qcow2|format du disque'),
]
CODES_PUBLICS = [c for c, _ in CODES] + ['other']
PLATEFORMES = ('vsphere', 'proxmox-ve', 'hyper-v', 'nfs-share', 'smb-share', 'offsite', 'unknown')
FAMILLES = ('windows-server', 'windows', 'debian', 'ubuntu', 'rhel', 'rocky', 'almalinux', 'centos', 'sles',
            'oracle-linux', 'freebsd', 'fedora', 'opensuse', 'archlinux', 'alpine', 'gentoo', 'nixos', 'solaris',
            'linux', 'other')
FONCTIONS_PUBLIQUES = tuple(sorted(set(FONCTIONS.values()) | {'backup-full', 'backup-incremental'}))
TRANCHES = ((1, '1'), (5, '2-5'), (20, '6-20'), (None, '21+'))
# valeurs admises de chaque champ (la file locale est revalidée avec les mêmes règles avant tout envoi)
_V_PLATEFORME = re.compile(r'^(\d{1,2}(\.\d{1,2}){0,2}|20\d\d( R2)?|kastel|s3|sftp)$')
_V_GESTION = re.compile(r'^\d{1,2}(\.\d{1,2}){0,2}$')
_V_OS = re.compile(r'^(\d{1,2}|20\d\d)(/(\d{1,2}|20\d\d)){0,2}$')
_CODES = [(c, re.compile(m, re.I)) for c, m in CODES]

# guestId vSphere (énumération VMware) → (famille, version)
_VSPHERE_OS = [
    (r'^windows2022srvnext', ('windows-server', '2025')), (r'^windows2019srvnext', ('windows-server', '2022')),
    (r'^windows2019srv', ('windows-server', '2019')), (r'^windows9server', ('windows-server', '2016')),
    (r'^windows8server', ('windows-server', '2012')), (r'^windows7server', ('windows-server', '2008')),
    (r'^windows11', ('windows', '11')), (r'^windows9(_64)?guest', ('windows', '10')),
    (r'^debian(\d{1,2})', ('debian', None)), (r'^ubuntu', ('ubuntu', None)), (r'^rhel(\d{1,2})', ('rhel', None)),
    (r'^rockylinux', ('rocky', None)), (r'^almalinux', ('almalinux', None)), (r'^centos(\d{1,2})', ('centos', None)),
    (r'^sles(\d{1,2})', ('sles', None)), (r'^oraclelinux(\d{1,2})', ('oracle-linux', None)),
    (r'^freebsd(\d{1,2})', ('freebsd', None)), (r'^other\d?x?linux|^genericlinux', ('linux', None)),
]
_VSPHERE_OS = [(re.compile(m), v) for m, v in _VSPHERE_OS]
# ostype Proxmox VE (QEMU et LXC) → (famille, version) ; QEMU ne distingue pas Windows client et serveur
_PVE_OS = {'win11': ('windows', '11/2022/2025'), 'win10': ('windows', '10/2016/2019'), 'win8': ('windows', '8/2012'),
           'win7': ('windows', '7/2008'), 'l26': ('linux', None), 'l24': ('linux', None),
           'debian': ('debian', None), 'ubuntu': ('ubuntu', None), 'centos': ('centos', None),
           'fedora': ('fedora', None), 'opensuse': ('opensuse', None), 'archlinux': ('archlinux', None),
           'alpine': ('alpine', None), 'gentoo': ('gentoo', None), 'nixos': ('nixos', None),
           'solaris': ('solaris', None)}
_VERSION = re.compile(r'\s*(\d{1,2}(?:\.\d{1,2}){0,2})(?![\d.])')
_BUILD = re.compile(r'^\d{1,10}$')
_ALEA = secrets.SystemRandom()
_verrou = threading.RLock()      # toute lecture-modification-écriture du réglage « retours »
_en_cours = threading.Lock()     # un seul envoi à la fois (planificateur et « Envoyer maintenant »)


class RetoursError(ValueError):
    pass


# --------------------------------------------------------------------------------------------- réglages
def _etat() -> dict:
    e = db.get_setting(CLE, None) or {}
    if e.get('consent') not in CONSENTEMENTS:
        e['consent'] = 'pending'
    return e


def _poser(e: dict) -> None:
    db.set_setting(CLE, e)


def adresse(e: dict | None = None) -> str:
    e = e if e is not None else _etat()
    return e.get('url') or ADRESSE_DEFAUT


def verifier_adresse(url: str) -> str:
    """https:// seulement (http:// accepté pour 127.0.0.1, localhost et [::1] : récepteur d'essai local) ; ni
    identifiant ni mot de passe dans l'adresse, ni fragment, ni caractère de contrôle ; jamais une adresse
    lien-local, multicast ou non spécifiée (métadonnées de nuage)."""
    url = (url or '').strip()
    if len(url) > 300 or re.search(r'[\x00-\x20\x7f]', url):
        raise RetoursError('adresse de réception invalide (300 caractères au plus, sans espace)')
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        raise RetoursError('adresse de réception invalide') from None
    hote = (p.hostname or '').lower()
    if p.scheme not in ('https', 'http') or not hote:
        raise RetoursError('adresse de réception invalide : https://hôte/chemin attendu')
    if p.username or p.password or '@' in p.netloc:
        raise RetoursError('adresse de réception : pas d\'identifiant dans l\'adresse')
    if p.fragment:
        raise RetoursError('adresse de réception : pas de fragment (#…)')
    if p.query:
        raise RetoursError('adresse de réception : pas de paramètres (?…) ; un jeton n\'a rien à faire dans '
                           'l\'adresse')
    local = hote in ('127.0.0.1', 'localhost', '::1')
    if p.scheme == 'http' and not local:
        raise RetoursError('adresse de réception : https:// obligatoire (http:// seulement pour 127.0.0.1)')
    try:
        ip = ipaddress.ip_address(hote)
    except ValueError:
        if not re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*', hote):
            raise RetoursError('adresse de réception : nom d\'hôte invalide') from None
        # formes numériques que la résolution prendrait pour une adresse (2852039166, 0xa9fea9fe, 127.1, 0251.0376…)
        if re.fullmatch(r'\d+|0x[0-9a-f]+', hote.rsplit('.', 1)[-1]):
            raise RetoursError('adresse de réception : nom d\'hôte numérique refusé (écrire l\'adresse IP en entier)')
    else:
        if _ip_refusee(ip):
            raise RetoursError('adresse de réception : adresse IP refusée (lien-local, multicast, réservée)')
    if port is not None and not 0 < port < 65536:
        raise RetoursError('adresse de réception : port invalide')
    return url


def _ip_refusee(ip) -> bool:
    if getattr(ip, 'ipv4_mapped', None) is not None:
        return True                   # ::ffff:a.b.c.d : écrire l'adresse IPv4 elle-même
    return not ip.is_loopback and (ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _prochain_envoi(now: float) -> int:
    return int(now + ENVOI_MIN + _ALEA.random() * ENVOI_ALEA)


def etat(now: float | None = None) -> dict:
    now = now or time.time()
    e = _etat()
    url = adresse(e)
    accepte = e['consent'] == 'accepted'
    nxt = None
    if accepte:
        nxt = int(_prochain(e))
    return {'consent': e['consent'], 'decided_at': e.get('decided_at'), 'url': url, 'custom_url': bool(e.get('url')),
            'default_url': ADRESSE_DEFAUT, 'sending': accepte and bool(url), 'last_attempt': e.get('last_attempt'),
            'last_success': e.get('last_success'), 'next_send': nxt, 'queued': sum(1 for _ in e.get('queue') or []),
            'journal': len(db.get_setting(CLE_JOURNAL, []) or [])}


def _prochain(e: dict) -> float:
    return e.get('next_at') or (e.get('decided_at') or time.time()) + ENVOI_MIN


def definir(consent: str | None, url: str | None, acteur: str, ip: str = '-', changer_url: bool = False,
            now: float | None = None) -> dict:
    """Consentement (accepted / refused) et adresse de réception (url vide ou None avec changer_url = adresse par
    défaut). Accepter ne fait rien partir tout de suite : seules les sessions terminées après l'acceptation comptent,
    premier envoi entre 20 et 28 h plus tard. Refuser (retrait) vide la file : plus rien ne part, et un envoi en cours
    s'arrête avant sa requête suivante. Changer d'adresse vide aussi la file (ce qui attendait pour l'ancienne adresse
    ne part pas vers la nouvelle)."""
    with _verrou:
        return _definir(consent, url, acteur, ip, changer_url, now)


def _definir(consent, url, acteur, ip, changer_url, now) -> dict:
    now = int(now or time.time())
    e = _etat()
    if changer_url:
        nouvelle = verifier_adresse(url) if (url or '').strip() else None
        if nouvelle != e.get('url'):
            e['url'] = nouvelle
            e['queue'] = []
            db.audit(acteur, ip, 'retours.adresse', '-', {'adresse': nouvelle or 'par défaut'})
    if consent is not None:
        if consent not in ('accepted', 'refused'):
            raise RetoursError('consentement : accepted ou refused')
        if consent != e['consent']:
            e['consent'] = consent
            e['decided_at'] = now
            if consent == 'accepted':
                e['cursor'] = now
                e['next_at'] = _prochain_envoi(now)
                e.pop('last_attempt', None)
            else:
                e['queue'] = []
                e.pop('cursor', None)
                e.pop('next_at', None)
            db.audit(acteur, ip, 'retours.consentement', '-', {'consentement': consent})
    _poser(e)
    return etat(now)


# --------------------------------------------------------------------------------------------- collecte
def _version(s) -> str | None:
    """Version courte (au plus 3 composantes de 1 ou 2 chiffres, en tête du texte) : une version fantaisiste
    renvoyée par une plateforme (9999.8888…) ne part pas."""
    m = _VERSION.match(str(s or ''))
    return m.group(1) if m else None


def _build(s) -> str | None:
    s = str(s or '').strip()
    return s if _BUILD.fullmatch(s) else None


def os_invite(guest_os: str | None, plateforme: str) -> tuple[str | None, str | None]:
    g = (guest_os or '').strip().lower()
    if not g or plateforme == 'hyper-v':
        return None, None             # Hyper-V : l'agent ne relève pas l'OS invité
    if plateforme == 'proxmox-ve':
        return _PVE_OS.get(g, ('other', None))
    for m, (fam, ver) in _VSPHERE_OS:
        r = m.match(g)
        if r:
            return fam, ver if ver else (r.group(1) if r.groups() else None)
    return 'other', None


def code_erreur(message: str | None) -> str:
    for c, m in _CODES:
        if m.search(message or ''):
            return c
    return 'other'


def _plateforme_vm(vm: dict | None, cache: dict) -> dict:
    if not vm:
        return {'platform': 'unknown'}
    vid = vm['vcenter_id']
    if vid not in cache:
        if db.one('SELECT 1 FROM vcenter WHERE id=?', (vid,)):
            cache[vid] = ('vsphere', db.get_setting(f'retours-plateforme:{vid}', {}) or {})
        elif db.one('SELECT 1 FROM pve_cluster WHERE id=?', (vid,)):
            cache[vid] = ('proxmox-ve', db.get_setting(f'retours-plateforme:{vid}', {}) or {})
        else:
            inv = {}
            try:
                r = db.one('SELECT inventory FROM hv_agent WHERE id=?', (vid,))
                inv = json.loads(r['inventory'] or '{}') if r else None
            except Exception:  # noqa: BLE001 - table absente (Hyper-V jamais utilisé) : plateforme inconnue
                inv = None
            cache[vid] = ('hyper-v', inv) if inv is not None else ('unknown', {})
    typ, info = cache[vid]
    out = {'platform': typ}
    if typ == 'vsphere':
        h = (info.get('esxi') or {}).get(vm.get('host') or '') or {}
        out.update(platform_version=_version(h.get('version')), manager_version=_version(info.get('vcenter')))
    elif typ == 'proxmox-ve':
        out['platform_version'] = _version(info.get('pve'))
    elif typ == 'hyper-v':
        m = re.search(r'Windows Server (\d{4})( R2)?', str(info.get('os') or ''))
        out['platform_version'] = (m.group(1) + (' R2' if m.group(2) else '')) if m else None
    if typ != 'unknown':
        out['guest_os'], out['guest_os_version'] = os_invite(vm.get('guest_os'), typ)
    return out


def _vm_de(s: dict, params: dict) -> dict | None:
    pid = params.get('point_id') or params.get('point')
    if isinstance(pid, str) and pid:
        p = db.one('SELECT vm_uuid FROM point WHERE id=?', (pid,))
        if p:
            return db.one('SELECT * FROM vm WHERE uuid=?', (p['vm_uuid'],))
    for k in ('vm_uuid', 'target_vm_uuid', 'target'):
        if isinstance(params.get(k), str):
            v = db.one('SELECT * FROM vm WHERE uuid=?', (params[k],))
            if v:
                return v
    t = s['target']
    for pre in ('test:', 'fichiers:', 'sql:', 'sqlr:', 'pca:'):
        if t.startswith(pre):
            t = t[len(pre):]
            break
    return db.one('SELECT * FROM vm WHERE uuid=?', (t,))


def _ligne(s: dict, cache: dict) -> dict | None:
    fn = FONCTIONS.get(s['kind'])
    if not fn or s['state'] not in ('réussie', 'échec'):
        return None
    try:
        params = json.loads(s.get('params') or '{}')
        res = json.loads(s.get('result') or '{}')
    except ValueError:
        params, res = {}, {}
    params = params if isinstance(params, dict) else {}
    res = res if isinstance(res, dict) else {}
    ligne = {'platform': 'unknown', 'platform_version': None, 'manager_version': None,
             'guest_os': None, 'guest_os_version': None, 'function': fn, 'consistency': None}
    if fn.startswith('share-'):
        sid = s['target'] if fn == 'share-backup' else s['target'].split(':', 1)[-1]
        if fn == 'share-verify':
            p = db.one('SELECT vm_uuid FROM point WHERE id=?', (params.get('point') or '',))
            sid = p['vm_uuid'] if p else ''
        if fn == 'share-restore':
            p = db.one('SELECT vm_uuid FROM point WHERE id=?', (params.get('point_id') or params.get('point') or '',))
            sid = p['vm_uuid'] if p else sid
        sh = db.one('SELECT protocol, version FROM share WHERE id=?', (sid,))
        if sh and sh['protocol'] in ('nfs', 'smb'):
            ligne.update(platform=f'{sh["protocol"]}-share', platform_version=_version(sh['version']))
    elif fn.startswith('offsite-'):
        tid = params.get('target_id') or s['target'].split(':', 1)[-1]
        try:
            t = db.one('SELECT kind FROM offsite_target WHERE id=?', (tid,))
        except Exception:  # noqa: BLE001 - table absente : copie hors site jamais utilisée
            t = None
        ligne['platform'] = 'offsite'
        if t and t['kind'] in ('kastel', 's3', 'sftp'):
            ligne['platform_version'] = t['kind']
    elif not fn.startswith('recovery-plan'):
        ligne.update(_plateforme_vm(_vm_de(s, params), cache))
    if fn == 'backup':
        k = str(res.get('kind') or '')
        ligne['function'] = 'backup-full' if k in ('full', 'complet', 'complète') else (
            'backup-incremental' if k in ('incremental', 'incrémental', 'incrémentale') else 'backup')
        ligne['consistency'] = COHERENCES.get(str(res.get('consistency') or '').lower())
    ok = s['state'] == 'réussie'
    ligne['result'] = 'success' if ok else 'failure'
    ligne['error_code'] = None if ok else code_erreur(s.get('error'))
    return ligne


CHAMPS = ('platform', 'platform_version', 'manager_version', 'guest_os', 'guest_os_version', 'function',
          'consistency', 'result', 'error_code')


def _valide(lg) -> dict | None:
    """Ligne du format 1 contrôlée champ par champ (lignes fraîches comme file locale, qui peut venir d'une base
    restaurée ou modifiée) : toute clé inconnue est écartée, toute valeur hors table ou hors forme écarte la ligne."""
    if not isinstance(lg, dict):
        return None
    v = {k: lg.get(k) for k in CHAMPS}
    n = lg.get('count', 1)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_COMPTE:
        return None

    def forme(x, rx):
        return x is None or (isinstance(x, str) and rx.fullmatch(x) is not None)
    ok = (v['platform'] in PLATEFORMES and forme(v['platform_version'], _V_PLATEFORME)
          and forme(v['manager_version'], _V_GESTION) and (v['guest_os'] is None or v['guest_os'] in FAMILLES)
          and forme(v['guest_os_version'], _V_OS) and v['function'] in FONCTIONS_PUBLIQUES
          and v['consistency'] in (None, 'application', 'filesystem', 'crash') and v['result'] in ('success', 'failure')
          and ((v['result'] == 'success' and v['error_code'] is None)
               or (v['result'] == 'failure' and v['error_code'] in CODES_PUBLICS)))
    return {**v, 'count': n} if ok else None


def _cle(lg: dict) -> tuple:
    return tuple((k, lg.get(k)) for k in CHAMPS)


def _fusion(*listes) -> list[dict]:
    tot: dict[tuple, int] = {}
    for liste in listes:
        for brut in liste or []:
            lg = _valide(brut)
            if lg:
                k = _cle(lg)
                tot[k] = min(MAX_COMPTE, tot.get(k, 0) + lg['count'])
    lignes = [dict(k, count=n) for k, n in tot.items()]
    lignes.sort(key=lambda d: json.dumps(d, sort_keys=True, default=str))
    return lignes[:MAX_LIGNES]


def collecter(depuis: float, jusqua: float) -> list[dict]:
    """Lignes agrégées des sessions terminées dans ]depuis, jusqua]."""
    cache: dict = {}
    lignes = []
    for s in db.q("SELECT kind, target, state, params, result, error FROM session WHERE ended>? AND ended<=? "
                  "AND state IN ('réussie','échec') ORDER BY ended", (int(depuis), int(jusqua))):
        lg = _ligne(s, cache)
        if lg:
            lignes.append(lg)
    return _fusion(lignes)


def tranche(n: int) -> str:
    for borne, nom in TRANCHES:
        if borne is None or n <= borne:
            return nom
    return TRANCHES[-1][1]


def corps(ligne: dict) -> str:
    """Corps exact d'une requête : un seul résultat, nombre par tranche, JSON compact d'une ligne (clés triées)."""
    pub = {k: ligne.get(k) for k in CHAMPS}
    pub['count'] = tranche(ligne['count'])
    return json.dumps({'format': FORMAT, 'format_version': FORMAT_VERSION, 'kastel': __version__, 'results': [pub]},
                      ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _a_envoyer(e: dict, now: float) -> list[dict]:
    if e['consent'] != 'accepted':
        return []
    return _fusion(e.get('queue') or [], collecter(e.get('cursor') or now, now))


def apercu(now: float | None = None) -> dict:
    """Prochain envoi tel qu'il partirait à cet instant : un corps par requête, un par ligne de « text » (l'ordre
    d'envoi est tiré au hasard). Consentement non donné : ce qui partirait si on acceptait maintenant (sessions des
    dernières 24 h), pour décider en connaissance de cause ; rien n'est envoyé."""
    now = now or time.time()
    e = _etat()
    lignes = _a_envoyer(e, now) if e['consent'] == 'accepted' else collecter(now - PERIODE, now)
    corps_ = [corps(lg) for lg in lignes]
    texte = ''.join(c + '\n' for c in corps_)
    resultats = [json.loads(c)['results'][0] for c in corps_]
    return {'text': texte, 'bodies': corps_, 'bytes': len(texte.encode()), 'records': len(lignes),
            'url': adresse(e), 'consent': e['consent'],
            'payload': {'format': FORMAT, 'format_version': FORMAT_VERSION, 'kastel': __version__,
                        'results': resultats}}


def export(now: float | None = None) -> tuple[str, str]:
    a = apercu(now)
    return time.strftime('kastel-retours-%Y%m%d.jsonl', time.localtime(now or time.time())), a['text']


# --------------------------------------------------------------------------------------------- envoi
class PosteErreur(Exception):
    """Échec d'une requête, réduit à une classe fermée (jamais le texte brut : il servirait d'oracle de ports)."""

    def __init__(self, classe: str, http: int | None = None):
        super().__init__(classe)
        self.classe, self.http = classe, http


def _resoudre(hote: str, port: int, local_seul: bool, fin: float) -> tuple:
    """Adresse contrôlée au moment de l'envoi (le nom peut viser autre chose qu'à la saisie) : lien-local,
    multicast, non spécifiée, réservée et IPv4 mappée refusées ; http:// seulement vers la boucle locale."""
    try:
        infos = socket.getaddrinfo(hote, port, type=socket.SOCK_STREAM)
    except OSError:
        raise PosteErreur('dns') from None
    if time.monotonic() > fin:
        raise PosteErreur('timeout')
    for fam, _t, _p, _c, sa in infos:
        ip = ipaddress.ip_address(sa[0].split('%')[0])
        if _ip_refusee(ip) or (local_seul and not ip.is_loopback):
            continue
        return fam, sa
    raise PosteErreur('address-refused')


def _poster_direct(url: str, texte: str, fin: float) -> int:
    p = urllib.parse.urlsplit(url)
    https = p.scheme == 'https'
    port = p.port or (443 if https else 80)
    fam, sa = _resoudre(p.hostname, port, not https, fin)

    def reste() -> float:
        r = fin - time.monotonic()
        if r <= 0:
            raise PosteErreur('timeout')
        return r
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.settimeout(reste())
        try:
            s.connect(sa)
        except ConnectionRefusedError:
            raise PosteErreur('refused') from None
        if https:
            try:
                s = ssl.create_default_context().wrap_socket(s, server_hostname=p.hostname)
            except (ssl.SSLError, ssl.CertificateError):
                raise PosteErreur('tls') from None
        hote = f'[{p.hostname}]' if ':' in p.hostname else p.hostname
        if p.port:
            hote += f':{p.port}'
        b = texte.encode()
        tete = (f'POST {p.path or "/"} HTTP/1.1\r\nHost: {hote}\r\nUser-Agent: kastel\r\n'
                f'Content-Type: application/json; charset=utf-8\r\nContent-Length: {len(b)}\r\n'
                'Connection: close\r\n\r\n').encode()
        s.settimeout(reste())
        s.sendall(tete + b)
        lu = b''
        while b'\r\n' not in lu:           # seule la ligne d'état compte ; échéance totale vérifiée à chaque lecture
            s.settimeout(reste())
            m = s.recv(256)
            if not m:
                break
            lu += m
            if len(lu) > 1024:
                break
        r = re.match(rb'HTTP/1\.[01] (\d{3}) ', lu)
        if not r:
            raise PosteErreur('protocol')
        return int(r.group(1))
    except socket.timeout:
        raise PosteErreur('timeout') from None
    except PosteErreur:
        raise
    except (ssl.SSLError, ssl.CertificateError):
        raise PosteErreur('tls') from None
    except OSError:
        raise PosteErreur('network') from None
    finally:
        s.close()


def _poster(url: str, texte: str) -> int:
    """Une requête POST, sans proxy ni redirection (3xx = échec), en-têtes Host, User-Agent: kastel, Content-Type,
    Content-Length, Connection: close ; DELAI secondes au total, résolution comprise (fil à part pour elle)."""
    fin = time.monotonic() + DELAI
    out: dict = {}

    def f():
        try:
            out['code'] = _poster_direct(url, texte, fin)
        except PosteErreur as e:
            out['err'] = e
        except Exception:  # noqa: BLE001 - toute autre erreur : classe « network »
            out['err'] = PosteErreur('network')
    t = threading.Thread(target=f, daemon=True, name='kastel-retours-requete')
    t.start()
    t.join(DELAI + 1)
    if 'err' in out:
        raise out['err']
    if 'code' not in out:
        raise PosteErreur('timeout')
    return out['code']


def _journal(entree: dict) -> None:
    j = db.get_setting(CLE_JOURNAL, []) or []
    j.insert(0, entree)
    db.set_setting(CLE_JOURNAL, j[:MAX_JOURNAL])


def journal() -> list[dict]:
    return db.get_setting(CLE_JOURNAL, []) or []


def vider_journal(acteur: str, ip: str = '-') -> None:
    db.set_setting(CLE_JOURNAL, [])
    db.audit(acteur, ip, 'retours.journal.vider', '-', {})


def _toujours(e: dict, jeton, url: str) -> bool:
    return e['consent'] == 'accepted' and e.get('decided_at') == jeton and adresse(e) == url


def envoyer(now: float | None = None, poster=None, pause=PAUSE) -> dict:
    """Un envoi : file + sessions terminées depuis le précédent, un résultat par requête, ordre tiré au hasard, pause
    au hasard entre deux requêtes. Avant chaque requête le consentement et l'adresse sont relus : un retrait ou un
    changement d'adresse arrête l'envoi. Ligne reçue → retirée de la file ; échec → le reste attend (réessai
    30 à 90 min plus tard). Un seul envoi à la fois ; rien ne part sans consentement."""
    if not _en_cours.acquire(blocking=False):
        return {'status': 'busy', 'http': None, 'error': None}
    try:
        return _envoyer(int(now or time.time()), poster or _poster, pause)
    finally:
        _en_cours.release()


def _envoyer(now: int, poster, pause) -> dict:
    with _verrou:
        e = _etat()
        if e['consent'] != 'accepted':
            return {'status': 'not-accepted', 'http': None, 'error': None}
        lignes = _a_envoyer(e, now)
        url = adresse(e)
        jeton = e.get('decided_at')
        e.update(cursor=now, last_attempt=now, next_at=_prochain_envoi(now), queue=lignes)
        _poser(e)                 # les lignes sont dans la file tant qu'elles ne sont pas reçues
    if not lignes:
        return {'status': 'nothing', 'http': None, 'error': None}
    if not url:
        return {'status': 'no-url', 'http': None, 'error': 'no-url'}
    ordre = list(lignes)
    _ALEA.shuffle(ordre)
    envoyes, code, err, arret = [], None, None, False
    for i, lg in enumerate(ordre):
        if i and pause:
            time.sleep(pause[0] + _ALEA.random() * (pause[1] - pause[0]))
        with _verrou:
            if not _toujours(_etat(), jeton, url):
                arret = True
                break
        texte = corps(lg)
        try:
            verifier_adresse(url)
            code = poster(url, texte)
            if not 200 <= code < 300:
                err = f'http-{code}'
        except PosteErreur as x:
            code, err = x.http, x.classe
        except RetoursError:
            err = 'address-refused'
        except OSError:
            err = 'network'
        if err:
            break
        envoyes.append(texte)
        with _verrou:
            e = _etat()
            if not _toujours(e, jeton, url):
                arret = True
                break
            k = _cle(lg)
            e['queue'] = [q for q in e.get('queue') or [] if _valide(q) is None or _cle(_valide(q)) != k]
            _poser(e)
    with _verrou:
        e = _etat()
        if _toujours(e, jeton, url):
            if err:
                e['next_at'] = int(time.time() + REESSAI_MIN + _ALEA.random() * REESSAI_ALEA)
            elif not arret:
                e['last_success'] = now
            _poser(e)
    statut = ('stopped' if arret else 'sent') if not err else ('partial' if envoyes else 'failed')
    entree = {'ts': now, 'status': statut, 'http': code, 'url': url, 'records': len(envoyes),
              'bytes': sum(len(t.encode()) + 1 for t in envoyes), 'text': ''.join(t + '\n' for t in envoyes)}
    if err:
        entree['error'] = err
    _journal(entree)
    return {'status': statut, 'http': code, 'error': err}


def tick_fond(now: float | None = None, force: bool = False) -> str:
    """Planificateur (et « Envoyer maintenant », force=True) : l'envoi part dans un fil à lui, jamais dans le tour qui
    lance les sauvegardes ni dans une requête HTTP ; un seul envoi à la fois."""
    e = _etat()
    if e['consent'] != 'accepted':
        return 'not-accepted'
    if _en_cours.locked():
        return 'busy'
    if not force and (now or time.time()) < _prochain(e):
        return 'not-due'

    def f():
        try:
            envoyer(now if not force else None)
        except Exception as x:  # noqa: BLE001 - un envoi raté ne doit rien arrêter ; il repart plus tard
            db.alert('warning', 'retours', 'kastel', f'retours de compatibilité : {type(x).__name__}')
    threading.Thread(target=f, daemon=True, name='kastel-retours').start()
    return 'started'


def tick(now: float | None = None) -> dict | None:
    """Envoi dû (même fil) : utilisé par les tests ; le planificateur passe par tick_fond."""
    now = now or time.time()
    e = _etat()
    if e['consent'] != 'accepted' or now < _prochain(e):
        return None
    return envoyer(now, pause=None)


def apres_restauration(avant: dict | None, acteur: str, ip: str = '-') -> None:
    """Restauration d'une sauvegarde .kbak : la base revient de la sauvegarde, mais le consentement aux retours reste
    celui de cette appliance juste avant (ou « à demander » s'il n'y en avait pas) ; file vidée, curseur à
    maintenant, décision réinscrite au journal d'audit."""
    with _verrou:
        now = int(time.time())
        e = dict(avant or {})
        if e.get('consent') not in ('accepted', 'refused'):
            if e.get('url'):
                _poser({'consent': 'pending', 'url': e['url']})
            else:
                db.x("DELETE FROM setting WHERE k=?", (CLE,))    # rien de décidé ici : demandé à la prochaine ouverture
            return
        e['queue'] = []
        if e['consent'] == 'accepted':
            e['cursor'] = now
            e['next_at'] = _prochain_envoi(now)
        _poser(e)
        db.audit(acteur, ip, 'retours.consentement', '-', {'consentement': e['consent'],
                                                            'motif': 'restauration de l\'application'})


# --------------------------------------------------------------------------------------------- versions des plateformes
def noter_vsphere(vc_id: str, conn) -> None:
    """Versions vCenter et ESXi (par hôte) relevées à l'inventaire, gardées localement ; seule la version (et le
    build) part, jamais le nom de l'hôte."""
    from pyVmomi import vim
    info = {'vcenter': _version(conn.content.about.version), 'esxi': {}}
    for h in conn.view(vim.HostSystem):
        try:
            p = h.config.product
            info['esxi'][h.name] = {'version': _version(p.version)}
        except Exception:  # noqa: BLE001 - hôte déconnecté : version inconnue
            continue
    db.set_setting(f'retours-plateforme:{vc_id}', info)


def noter_proxmox(cid: str, version: dict | None) -> None:
    db.set_setting(f'retours-plateforme:{cid}', {'pve': _version((version or {}).get('version'))})

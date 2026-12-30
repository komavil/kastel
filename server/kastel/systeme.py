"""Page « Système » et « Journaux » (règle commune d'administration des applis locales) : état de la machine, nom
d'hôte / fuseau / NTP, réseau de management, certificat HTTPS (import, régénération), alimentation,
fichiers de kastel pour le paquet de support. Le service tourne en root sur l'appliance ; KASTEL_SIMULATION=1 (tests)
n'exécute aucune commande système.

Nom, heure et réseau appartiennent à la configuration signée de l'appliance : ils sont lus et changés par le moteur root commun
(kastel/socle_kastel.py). Ailleurs (Docker), l'hôte règle sa machine."""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import re
import socket
import subprocess
import time

from fastapi import HTTPException

from . import __version__, adresses, config, db, socle_kastel, travaux

HOSTNAME = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
TZ = re.compile(r'^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$|^UTC$')
NTP = re.compile(r'^[A-Za-z0-9.:-]{1,253}$')


def _sortie(cmd: list[str]) -> str:
    if config.SIMULATION:
        return ''
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def _lire(p: str) -> str:
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return ''


def certificat() -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    try:
        cert = x509.load_pem_x509_certificate(open(config.TLS_CERT, 'rb').read())
    except (OSError, ValueError):
        return {}
    h = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        noms = [str(v) for v in san.get_values_for_type(x509.DNSName)] + \
            [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        noms = []
    return {'subject': cert.subject.rfc4514_string(), 'issuer': cert.issuer.rfc4514_string(),
            'not_before': int(cert.not_valid_before_utc.timestamp()), 'not_after': int(cert.not_valid_after_utc.timestamp()),
            'self_signed': cert.subject == cert.issuer, 'names': noms,
            'sha256': ':'.join(h[i:i + 2] for i in range(0, 64, 2))}


def reseau_courant() -> dict:
    out = {'address': None, 'gateway': None, 'dns': [], 'domain': None}
    m = re.search(r'inet (\d+\.\d+\.\d+\.\d+/\d+)', _sortie(['ip', '-4', '-o', 'addr', 'show', 'scope', 'global']))
    if m:
        out['address'] = m.group(1)
    m = re.search(r'default via (\S+)', _sortie(['ip', '-4', 'route', 'show', 'default']))
    if m:
        out['gateway'] = m.group(1)
    rc = _lire('/run/systemd/resolve/resolv.conf')
    out['dns'] = re.findall(r'^nameserver\s+(\S+)', rc, re.M)
    m = re.search(r'^search\s+(\S+)', rc, re.M)
    out['domain'] = m.group(1) if m else None
    return out


def info() -> dict:
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', _lire('/etc/os-release'), re.M))
    td = dict(l.split('=', 1) for l in _sortie(['timedatectl', 'show']).splitlines() if '=' in l)
    mem = dict(re.findall(r'^(\w+):\s+(\d+) kB', _lire('/proc/meminfo'), re.M))
    try:
        up = float(_lire('/proc/uptime').split()[0])
    except (IndexError, ValueError):
        up = None
    from . import configfile
    ident = socle_kastel.identite()
    cn = (configfile.current_network() or {}).get('management') if ident else None
    return {
        'version': __version__, 'hostname': socket.gethostname(), 'os': osr.get('PRETTY_NAME') or '—',
        'uptime_s': int(up) if up else None, 'load': os.getloadavg() if hasattr(os, 'getloadavg') else None,
        'mem_total': int(mem.get('MemTotal', 0)) * 1024, 'mem_available': int(mem.get('MemAvailable', 0)) * 1024,
        'time': int(time.time()), 'timezone': td.get('Timezone') or _lire('/etc/timezone').strip() or None,
        'ntp_synchronized': td.get('NTPSynchronized') == 'yes' if td else None,
        'ntp': (ident or {}).get('ntp', []), 'network': reseau_courant(), 'network_config': cn,
        'certificate': certificat(), 'appliance': socle_kastel.actif(),
    }


def _run(cmd: list[str]) -> None:
    if config.SIMULATION:
        return
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise HTTPException(500, f'{" ".join(cmd)} : {r.stderr.strip() or r.returncode}')


def _identite(modif: dict, acteur: str, action: str, objet: str) -> None:
    try:
        fait = socle_kastel.identite_ecrire(modif, acteur)
    except RuntimeError as e:
        raise HTTPException(409, str(e)) from None
    if not fait:
        raise HTTPException(409, 'nom, heure et réseau : réglés par l\'hôte de cette machine')
    db.audit(acteur, '-', action, objet, modif)


def poser_machine(hostname: str | None, timezone: str | None, ntp: list[str] | None, acteur: str) -> dict:
    modif, fait = {}, []
    if hostname:
        modif['hostname'] = hostname.strip().lower()
        if not HOSTNAME.fullmatch(modif['hostname']):
            raise HTTPException(400, 'nom d\'hôte : minuscules, chiffres et « - », 63 caractères au plus')
        fait.append(f'nom d\'hôte : {modif["hostname"]}')
    if timezone:
        if not TZ.fullmatch(timezone) or not os.path.exists(f'/usr/share/zoneinfo/{timezone}'):
            raise HTTPException(400, f'fuseau horaire inconnu : {timezone}')
        modif['fuseau'] = timezone
        fait.append(f'fuseau : {timezone}')
    if ntp is not None:
        modif['ntp'] = [n.strip() for n in ntp if n.strip()][:8]
        for n in modif['ntp']:
            if not NTP.fullmatch(n):
                raise HTTPException(400, f'serveur NTP invalide : {n}')
        fait.append('NTP : ' + (', '.join(modif['ntp']) or 'serveurs du DHCP'))
    if modif:
        _identite(modif, acteur, 'system.host', modif.get('hostname') or '-')
    return {'ok': True, 'changes': fait}


def poser_reseau(b: dict, acteur: str) -> dict:
    mode = b.get('mode', 'dhcp')
    if mode not in ('dhcp', 'static'):
        raise HTTPException(400, 'mode : dhcp ou static')
    m = {'mode': mode, 'dns': [], 'domain': None, 'address': None, 'gateway': None}
    try:
        if mode == 'static':
            m['address'] = adresses.interface(b.get('address') or '').with_prefixlen
            if '/' not in (b.get('address') or ''):
                raise ValueError('préfixe manquant (ex. 192.0.2.20/24)')
            if b.get('gateway'):
                m['gateway'] = adresses.ip(b['gateway'])
        m['dns'] = [adresses.ip(x) for x in (b.get('dns') or []) if x][:4]
    except ValueError as e:
        raise HTTPException(400, f'adresse invalide : {e}')
    if b.get('domain'):
        if not re.fullmatch(r'^[a-z0-9.-]{1,200}$', b['domain'].lower()):
            raise HTTPException(400, 'domaine invalide')
        m['domain'] = b['domain'].lower()
    _identite({'adresse': m['address'] or '', 'passerelle': m['gateway'] or '', 'dns': m['dns'], 'domaine': m['domain'] or ''},
              acteur, 'system.network', m['address'] or 'dhcp')
    return {'ok': True, 'network': m}


@contextlib.contextmanager
def _relance_du_service():
    """Le nouveau certificat relance le service : jamais pendant un travail vivant, ni pendant une bascule. La file est suspendue
    jusqu'à la relance (finie avec elle)."""
    travaux.suspendre('le certificat relance le service, attendre la fin')
    try:
        yield
        _run(['systemd-run', '--on-active=2', '--unit=kastel-relance', 'systemctl', 'restart', 'kastel.service'])
    except BaseException:
        travaux.reprendre()
        raise
    if config.SIMULATION:
        travaux.reprendre()


@_relance_du_service()
def importer_certificat(cert_pem: str, key_pem: str, acteur: str) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    try:
        certs = x509.load_pem_x509_certificates(cert_pem.encode())
        cle = serialization.load_pem_private_key(key_pem.encode(), password=None)
    except ValueError as e:
        raise HTTPException(400, f'certificat ou clé illisible (PEM attendu, clé sans phrase de passe) : {e}')
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    if pub(certs[0].public_key()) != pub(cle.public_key()):
        raise HTTPException(400, 'la clé privée ne correspond pas au certificat')
    if certs[0].not_valid_after_utc < datetime.datetime.now(datetime.timezone.utc):
        raise HTTPException(400, 'certificat expiré')
    fd = os.open(config.TLS_KEY + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(config.TLS_CERT + '.tmp', 'wb') as f:
        f.write(b''.join(c.public_bytes(serialization.Encoding.PEM) for c in certs))
    os.replace(config.TLS_KEY + '.tmp', config.TLS_KEY)
    os.replace(config.TLS_CERT + '.tmp', config.TLS_CERT)
    c = certificat()
    db.audit(acteur, '-', 'system.tls', c.get('subject', '-'), {'sha256': c.get('sha256'), 'importe': True})
    return {'ok': True, 'certificate': c}


@_relance_du_service()
def regenerer_certificat(acteur: str) -> dict:
    from . import cli
    adr = reseau_courant()['address']
    adresse = adr.split('/')[0] if adr else '127.0.0.1'
    h = socket.gethostname()
    cli.certificat(adresse, [x for x in dict.fromkeys([h, socket.getfqdn()]) if x and x != 'localhost'])
    c = certificat()
    db.audit(acteur, '-', 'system.tls', c.get('subject', '-'), {'sha256': c.get('sha256'), 'autosigne': True})
    return {'ok': True, 'certificate': c}


def alimentation(action: str, acteur: str, forcer: bool = False) -> dict:
    """Redémarrer ou éteindre. Travail en cours : refusé, sauf seconde confirmation (`forcer`) ; jamais pendant une mise en service,
    l'écriture d'une image ou la restauration de kastel."""
    if action not in ('reboot', 'poweroff'):
        raise HTTPException(400, 'action : reboot ou poweroff')
    travaux.suspendre(travaux.A_CONFIRMER, confirmable=True, forcer=forcer)
    cmd = socle_kastel.commande_redemarrage() if action == 'reboot' else ['systemctl', 'poweroff']
    try:
        try:
            db.audit(acteur, '-', 'system.power', action, {'travaux_interrompus': travaux.vivants()} if forcer else None)
        except Exception as e:  # noqa: BLE001 - base pleine ou verrouillée : redémarrer est parfois le seul remède
            print(f'journal d\'audit non écrit (system.power {action}, {acteur}) : {e}', flush=True)
        socle_kastel.enregistrer_avant_arret()
        _run(['systemd-run', '--on-active=3', '--unit=kastel-alimentation', *cmd])
    except BaseException:
        travaux.reprendre()
        raise
    if config.SIMULATION:
        travaux.reprendre()
    return {'ok': True, 'action': action}


# ---------------------------------------------------------------------------------------------- journaux
def paquet_support() -> dict[str, str]:
    """Fichiers propres à kastel du paquet de support (page Journaux et traces) : journaux des unités (7 jours),
    réglages sans secret, état réseau et disques. Aucun secret (mots de passe, clés, jetons)."""
    secretes = ('secret', 'password', 'mdp', 'token', 'key')
    reglages = {r['k']: r['v'] for r in db.q('SELECT k, v FROM setting') if not any(s in r['k'].lower() for s in secretes)}
    return {'reglages.json': json.dumps(reglages, ensure_ascii=False, indent=1),
            'certificat.json': json.dumps(certificat(), ensure_ascii=False, indent=1),
            **{f'journal-{u}.txt': _sortie(['journalctl', '-u', f'{u}.service', '--since', '-7d', '--no-pager', '-o',
                                            'short-iso']) for u in ('kastel', 'kastel-socle')},
            'reseau.txt': _sortie(['ip', 'addr']) + _sortie(['ip', 'route']) + _lire('/run/systemd/resolve/resolv.conf'),
            'disques.txt': _sortie(['df', '-h']) + _sortie(['lsblk']),
            'heure.txt': _sortie(['timedatectl'])}

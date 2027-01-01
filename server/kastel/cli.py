# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes de kastel : `serve`, certificat (Docker), audit, et celles du socle commun (ksocle.admin.ctl : enroll-code, reset-admin,
version, et ce que le moteur root de l'appliance lui demande). Sur l'appliance, `kastel-ctl` est celui de ksocle.appliance, qui
lance ce module puis scelle les accès changés."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import os
import sqlite3
import sys

from ksocle.admin.acces import totp_nouveau
from ksocle.admin.ctl import SANS_DESTINATION, attendu, reglages_illisibles
from ksocle.admin.ctl import main as commune

from . import __version__, administration, config, db


def certificat(adresse: str, noms: list[str]) -> str:
    """Certificat autosigné (RSA 3072, 5 ans), SAN = adresse et noms ; renvoie l'empreinte SHA-256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    cle = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    san = []
    for n in dict.fromkeys([adresse, *noms]):
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            san.append(x509.DNSName(n))
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, adresse),
                     x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'kastel')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=5 * 365))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(cle, hashes.SHA256()))
    os.makedirs(os.path.dirname(config.TLS_CERT), exist_ok=True)
    fd = os.open(config.TLS_KEY + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(config.TLS_CERT + '.tmp', 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    os.replace(config.TLS_KEY + '.tmp', config.TLS_KEY)
    os.replace(config.TLS_CERT + '.tmp', config.TLS_CERT)
    h = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def servir(hote: str, port: int) -> None:
    import uvicorn
    if not os.path.exists(config.TLS_CERT):
        sys.exit(f'{config.TLS_CERT} absent : kastel-ctl tls <adresse>')
    uvicorn.run('kastel.app:app', host=hote, port=port, ssl_certfile=config.TLS_CERT, ssl_keyfile=config.TLS_KEY,
                proxy_headers=False, server_header=False, log_level='info', timeout_keep_alive=30,
                timeout_graceful_shutdown=20)          # au-delà, les connexions ouvertes sont coupées : l'arrêt ferme les montages


def reset_totp(utilisateur: str) -> str | None:
    """Nouveau secret TOTP d'un compte local : adresse otpauth:// à enregistrer. None : compte inconnu ou désactivé."""
    a = administration.acces_console()
    if not a.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=? AND hash!='desactive'", (utilisateur,)):
        return None
    secret = totp_nouveau()
    a.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (secret, utilisateur))
    db.audit('console', 'console', 'compte.totp', utilisateur)
    return a.otpauth(secret, utilisateur)


def _destination():
    """Destination de la sauvegarde de kastel, pour les copies de la configuration signée ; None : aucune réglée."""
    from . import appbackup
    d = appbackup.reglages()['destination']
    return appbackup.DestinationConfigurations(d) if d else None


COMMUNES = ('enroll-code', 'reset-admin', 'acces-lire', 'coupure', 'coupure-suite', 'config-destination', 'reglages-effacer')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] and argv[0] in COMMUNES:
        os.environ.pop('INVOCATION_ID', None)          # l'échec d'une commande n'est pas une erreur de démarrage
        # remise à zéro des réglages : une base absente n'a rien à effacer, une base illisible non plus (jamais migrée ici)
        sans_base = argv[0] in ('coupure', 'reglages-effacer')
        if not sans_base:
            try:
                os.stat(config.DB)
                db.init()
            except (FileNotFoundError, NotADirectoryError):
                # jamais créée ici : c'est au service de le faire
                print('kastel n\'a pas encore démarré / kastel has not started yet', file=sys.stderr)
                return attendu(SANS_DESTINATION) if argv[0] == 'config-destination' else 1
            except (OSError, sqlite3.Error, ValueError) as e:
                if argv[0] == 'config-destination':
                    return reglages_illisibles(e)
                raise
        return commune(administration.appli(), argv, _destination)
    p = argparse.ArgumentParser(prog='kastel-ctl', description=f'kastel {__version__}',
                                epilog='autres commandes : ' + ', '.join(COMMUNES[:2]))
    s = p.add_subparsers(dest='cmd', required=True)
    x = s.add_parser('serve')
    x.add_argument('--host', default='0.0.0.0')
    x.add_argument('--port', type=int, default=443)
    x = s.add_parser('tls')
    x.add_argument('adresse')
    x.add_argument('noms', nargs='*')
    if not scelles_ici():
        x = s.add_parser('reset-totp', help='nouveau secret TOTP pour un compte local')
        x.add_argument('username')
    s.add_parser('audit-verify', help='vérifie la chaîne de hachage du journal d\'audit')
    s.add_parser('version')
    a = p.parse_args(argv)
    if a.cmd == 'serve':
        servir(a.host, a.port)
    elif a.cmd == 'tls':
        print('empreinte SHA-256 :', certificat(a.adresse, a.noms))
    elif a.cmd == 'reset-totp':
        db.init()
        r = reset_totp(a.username)
        if r is None:
            sys.exit('compte inconnu')
        print(r)
    elif a.cmd == 'audit-verify':
        db.init()
        print(db.audit_verify())
    elif a.cmd == 'version':
        print(__version__)
    return 0


def scelles_ici() -> bool:
    """Appliance : un accès changé dans la base sans passer par le service serait remis au démarrage suivant."""
    return os.path.isfile('/usr/lib/kastel-socle/kastel_socle/__init__.py')


if __name__ == '__main__':
    sys.exit(main())

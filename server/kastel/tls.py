"""TLS vers un serveur à certificat épinglé : l'empreinte est comparée à CHAQUE poignée de main, avant tout envoi. Contrôler le
certificat sur une première connexion puis en ouvrir une autre ne prouve rien sur la seconde : c'est elle qui porte le jeton."""
from __future__ import annotations

import hashlib
import ssl

POIGNEE = 30             # secondes : poignée de main TLS


class EmpreinteDifferente(ssl.SSLCertVerificationError):
    """Certificat présenté différent de l'empreinte épinglée (rien n'a été envoyé)."""

    def __init__(self, vue: str):
        super().__init__(f'certificat inattendu ({vue})')
        self.vue = vue


def _hexa(e: str) -> str:
    return e.replace(':', '').upper()


class _Epingle(ssl.SSLSocket):
    def do_handshake(self, block=False):
        delai = self.gettimeout()
        self.settimeout(min(delai or POIGNEE, POIGNEE))
        super().do_handshake(block)
        vue = hashlib.sha256(self.getpeercert(binary_form=True) or b'').hexdigest().upper()
        if vue != self.context.empreinte:
            raise EmpreinteDifferente(':'.join(vue[i:i + 2] for i in range(0, 64, 2)))
        self.settimeout(delai)


def contexte_epingle(empreinte: str) -> ssl.SSLContext:
    """empreinte : SHA-256 en hexadécimal, avec ou sans deux-points. Client synchrone seulement (sslsocket_class)."""
    e = _hexa(empreinte or '')
    if len(e) != 64:
        raise ValueError('empreinte SHA-256 attendue')
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE              # remplacé par la comparaison d'empreinte
    ctx.sslsocket_class = _Epingle
    ctx.empreinte = e
    return ctx


def empreinte_vue(e: BaseException | None) -> str | None:
    """Empreinte présentée, si l'erreur (ou sa cause : httpx enveloppe celles de la connexion) vient de l'épinglage."""
    while e is not None:
        if isinstance(e, EmpreinteDifferente):
            return e.vue
        e = e.__cause__ or e.__context__
    return None

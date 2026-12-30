# SPDX-License-Identifier: AGPL-3.0-or-later
"""Petit serveur LDAP de test (127.0.0.1, sans TLS) qui imite ce dont kastel a besoin chez Active Directory :
liaison simple, rootDSE, recherche avec le contrôle DirSync (1.2.840.113556.1.4.841 : cookie, MoreResults, valeurs
incrémentales « attr;range=1-1 » / « attr;range=0-0 » des attributs liés), DN étendus « <GUID=…>;<SID=…>;dn »,
tombstones, msDS-ReplAttributeMetaData, modification, réanimation (isDeleted retiré + distinguishedName remplacé,
contrôle Show Deleted), renommage.

Ce n'est PAS un AD : il sert à essayer le protocole et la logique du journal sans DC. Codage BER écrit à la main
(sous-ensemble de la RFC 4511)."""
from __future__ import annotations

import socket
import socketserver
import threading
import time
import uuid

DIRSYNC = '1.2.840.113556.1.4.841'
SHOW_DELETED = '1.2.840.113556.1.4.417'
IV = 0x80000000


# ---------------------------------------------------------------------------------------------- BER
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def ber_int(n: int, tag: int = 0x02) -> bytes:
    if n == 0:
        return tlv(tag, b'\x00')
    b = n.to_bytes((n.bit_length() + 8) // 8, 'big', signed=True)
    return tlv(tag, b)


def octet(b: bytes | str) -> bytes:
    return tlv(0x04, b.encode() if isinstance(b, str) else b)


def seq(*parts: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b''.join(parts))


def lire_tlv(data: bytes, i: int = 0) -> tuple[int, bytes, int]:
    tag = data[i]
    n = data[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[j:j + k], 'big')
        j += k
    return tag, data[j:j + n], j + n


def enfants(content: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(content):
        t, c, i = lire_tlv(content, i)
        out.append((t, c))
    return out


def entier(c: bytes) -> int:
    return int.from_bytes(c, 'big', signed=True) if c else 0


# ---------------------------------------------------------------------------------------------- annuaire
def sid_binaire(sid: str) -> bytes:
    p = sid.split('-')
    subs = [int(x) for x in p[3:]]
    return bytes([int(p[1]), len(subs)]) + int(p[2]).to_bytes(6, 'big') + b''.join(s.to_bytes(4, 'little') for s in subs)


class Annuaire:
    """Objets en mémoire ; chaque écriture prend un USN ; l'historique des valeurs liées sert aux valeurs
    incrémentales."""

    def __init__(self, base: str = 'DC=exemple,DC=lan'):
        self.base = base
        self.usn = 100
        self.objets: dict[str, dict] = {}
        self.valeurs: list[tuple[int, str, str, bytes, bool]] = []   # (usn, guid, attr, valeur, ajout ?)
        self.verrou = threading.Lock()
        self.page = 1000
        self.ecritures: list[tuple] = []
        self.refuser_cookie = False
        self.horloge = time.time

    def ajouter(self, dn: str, classes: list[str], attrs: dict[str, list] | None = None, sid: str | None = None,
                guid: str | None = None) -> str:
        with self.verrou:
            g = guid or str(uuid.uuid4())
            self.usn += 1
            a = {'objectClass': [c.encode() for c in classes]}
            for k, v in (attrs or {}).items():
                a[k] = [x if isinstance(x, bytes) else str(x).encode() for x in v]
            if sid:
                a['objectSid'] = [sid_binaire(sid)]
            a['objectGUID'] = [uuid.UUID(g).bytes_le]
            self.objets[g] = {'dn': dn, 'sid': sid, 'attrs': a, 'usn': {k.lower(): self.usn for k in a},
                              'time': {k.lower(): int(self.horloge()) for k in a}, 'dn_usn': self.usn}
            for k, vs in a.items():
                if k.lower() == 'member':
                    for v in vs:
                        self.valeurs.append((self.usn, g, 'member', v, True))
            return g

    def par_dn(self, dn: str) -> tuple[str, dict] | None:
        d = dn.lower()
        if d.startswith('<guid='):
            g = d[6:d.index('>')]
            o = self.objets.get(g)
            return (g, o) if o else None
        for g, o in self.objets.items():
            if o['dn'].lower() == d:
                return g, o
        return None

    def ecrire(self, g: str, attr: str, vals: list[bytes] | None) -> None:
        o = self.objets[g]
        self.usn += 1
        anciens = {k.lower(): k for k in o['attrs']}
        k = anciens.get(attr.lower(), attr)
        avant = o['attrs'].get(k, [])
        if attr.lower() == 'member':
            for v in vals or []:
                if v not in avant:
                    self.valeurs.append((self.usn, g, 'member', self.valeur_etendue(v), True))
            for v in avant:
                if v not in (vals or []):
                    self.valeurs.append((self.usn, g, 'member', self.valeur_etendue(v), False))
        if vals:
            o['attrs'][k] = list(vals)
        else:
            o['attrs'].pop(k, None)
        o['usn'][attr.lower()] = self.usn
        o['time'][attr.lower()] = int(self.horloge())

    def supprimer(self, g: str) -> None:
        """Tombstone sans corbeille : attributs réduits, isDeleted, déplacé dans Deleted Objects."""
        with self.verrou:
            o = self.objets[g]
            # liens avant retirés des groupes (comme AD : l'objet supprimé n'est plus membre de rien)
            for g2, o2 in self.objets.items():
                vals = o2['attrs'].get('member') or []
                if o['dn'].encode() in vals:
                    self.ecrire(g2, 'member', [v for v in vals if v != o['dn'].encode()] or None)
            garder = {'objectclass', 'objectguid', 'objectsid', 'samaccountname', 'name'}
            for k in list(o['attrs']):
                if k.lower() not in garder:
                    self.ecrire(g, k, None)
            self.ecrire(g, 'isDeleted', [b'TRUE'])
            self.ecrire(g, 'lastKnownParent', [o['dn'].split(',', 1)[1].encode()])
            rdn = o['dn'].split(',', 1)[0]
            o['dn'] = f'{rdn}\\0ADEL:{g},CN=Deleted Objects,{self.base}'
            o['dn_usn'] = self.usn

    def renommer(self, g: str, dn: str) -> None:
        with self.verrou:
            self.usn += 1
            self.objets[g]['dn'] = dn
            self.objets[g]['dn_usn'] = self.usn

    def modifier(self, g: str, attr: str, vals: list) -> None:
        with self.verrou:
            self.ecrire(g, attr, [v if isinstance(v, bytes) else str(v).encode() for v in vals] if vals else None)

    def dn_etendu(self, g: str) -> str:
        o = self.objets[g]
        return f'<GUID={g}>' + (f';<SID={o["sid"]}>' if o['sid'] else '') + ';' + o['dn']

    def valeur_etendue(self, v: bytes) -> bytes:
        r = self.par_dn(v.decode())
        return self.dn_etendu(r[0]).encode() if r else v


# ---------------------------------------------------------------------------------------------- protocole
def resultat(tag: int, code: int = 0, msg: str = '') -> bytes:
    return seq(ber_int(code, 0x0a), octet(''), octet(msg), tag=tag)


def message(mid: int, op: bytes, controles: bytes | None = None) -> bytes:
    return seq(ber_int(mid), op, *([tlv(0xa0, controles)] if controles else []))


def entree(dn: str, attrs: dict[str, list[bytes]]) -> bytes:
    pa = b''.join(seq(octet(k), seq(*[octet(v) for v in vs], tag=0x31)) for k, vs in attrs.items())
    return seq(octet(dn), seq(pa), tag=0x64)


class Gestionnaire(socketserver.BaseRequestHandler):
    def handle(self):
        ann: Annuaire = self.server.annuaire
        tampon = b''
        while True:
            try:
                d = self.request.recv(65536)
            except OSError:
                return
            if not d:
                return
            tampon += d
            while len(tampon) >= 2:
                try:
                    _t, _c, fin = lire_tlv(tampon)
                except IndexError:
                    break
                if fin > len(tampon):
                    break
                msg = tampon[:fin]
                tampon = tampon[fin:]
                parts = enfants(lire_tlv(msg)[1])
                mid = entier(parts[0][1])
                op_tag, op = parts[1]
                ctrls = {}
                for t, cc in parts[2:]:
                    if t == 0xa0:
                        for _t2, cs in enfants(cc):
                            e = enfants(cs)
                            oid = e[0][1].decode()
                            val = next((x[1] for x in e[1:] if x[0] == 0x04), b'')
                            ctrls[oid] = val
                if op_tag == 0x42:            # unbind
                    return
                rep = self.traiter(ann, mid, op_tag, op, ctrls)
                if rep:
                    self.request.sendall(rep)

    def traiter(self, ann: Annuaire, mid: int, tag: int, op: bytes, ctrls: dict) -> bytes:
        e = enfants(op)
        if tag == 0x60:                       # bind
            nom = e[1][1].decode()
            pw = e[2][1].decode() if len(e) > 2 else ''
            ok = self.server.comptes.get(nom) == pw
            return message(mid, resultat(0x61, 0 if ok else 49, '' if ok else 'invalidCredentials'))
        if tag == 0x63:
            return self.chercher(ann, mid, e, ctrls)
        if tag == 0x66:
            return self.modifier(ann, mid, e, ctrls)
        if tag == 0x6c:                       # modify DN
            with ann.verrou:
                r = ann.par_dn(e[0][1].decode())
                if not r:
                    return message(mid, resultat(0x6d, 32, 'noSuchObject'))
                nouveau = e[1][1].decode() + ',' + (e[3][1].decode() if len(e) > 3 else r[1]['dn'].split(',', 1)[1])
            ann.renommer(r[0], nouveau)
            ann.ecritures.append(('rename', r[0], nouveau))
            return message(mid, resultat(0x6d))
        return message(mid, resultat(0x65, 53, 'unwillingToPerform'))

    def chercher(self, ann: Annuaire, mid: int, e: list, ctrls: dict) -> bytes:
        base = e[0][1].decode()
        scope = entier(e[1][1])
        attrs = [x[1].decode() for x in enfants(e[7][1])] if len(e) > 7 else []
        out = b''
        if base == '' and scope == 0:
            nc = [ann.base, f'DC=DomainDnsZones,{ann.base}', f'CN=Configuration,{ann.base}',
                  f'CN=Schema,CN=Configuration,{ann.base}']
            out += message(mid, entree('', {'namingContexts': [n.encode() for n in nc],
                                            'defaultNamingContext': [ann.base.encode()],
                                            'configurationNamingContext': [nc[2].encode()],
                                            'schemaNamingContext': [nc[3].encode()],
                                            'rootDomainNamingContext': [ann.base.encode()],
                                            'dnsHostName': [b'dc01.exemple.lan']}))
            return out + message(mid, resultat(0x65))
        if DIRSYNC in ctrls:
            return self.dirsync(ann, mid, base, attrs, ctrls)
        if scope == 0:
            with ann.verrou:
                r = ann.par_dn(base)
                if not r:
                    return message(mid, resultat(0x65, 32, 'noSuchObject'))
                _g, o = r
                a = {}
                if 'msDS-ReplAttributeMetaData' in attrs:
                    a['msDS-ReplAttributeMetaData'] = [self.meta(k, o) for k in o['usn']]
                for k, v in o['attrs'].items():
                    if k.lower() in [x.lower() for x in attrs] or '*' in attrs:
                        a[k] = [ann.valeur_etendue(x) if k.lower() == 'member' else x for x in v]
                out += message(mid, entree(o['dn'], a))
            return out + message(mid, resultat(0x65))
        return message(mid, resultat(0x65))

    @staticmethod
    def meta(attr: str, o: dict) -> bytes:
        t = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(o['time'][attr]))
        return (f'<DS_REPL_ATTR_META_DATA><pszAttributeName>{attr}</pszAttributeName><dwVersion>1</dwVersion>'
                f'<ftimeLastOriginatingChange>{t}</ftimeLastOriginatingChange><usnOriginatingChange>{o["usn"][attr]}'
                f'</usnOriginatingChange><pszLastOriginatingDsaDN>CN=NTDS Settings,CN=DC01,CN=Servers,'
                f'CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=exemple,DC=lan</pszLastOriginatingDsaDN>'
                f'</DS_REPL_ATTR_META_DATA>').encode()

    def dirsync(self, ann: Annuaire, mid: int, base: str, attrs: list[str], ctrls: dict) -> bytes:
        v = enfants(lire_tlv(ctrls[DIRSYNC])[1])
        flags = entier(v[0][1]) & 0xFFFFFFFF
        cookie = v[2][1]
        if cookie and ann.refuser_cookie:
            return message(mid, resultat(0x65, 53, '0000203D: LdapErr: DSID-0C090C3E, comment: Error processing '
                                                   'control, data 0'))
        depuis = int(cookie.decode()) if cookie else 0
        incr = bool(flags & IV)
        tous = '*' in attrs
        voulus = {a.lower() for a in attrs}
        out = b''
        with ann.verrou:
            if not base.lower().endswith(ann.base.lower()):
                return message(mid, resultat(0x65, 32, 'noSuchObject'))
            cands = []
            for g, o in ann.objets.items():
                if base.lower() != ann.base.lower() and not o['dn'].lower().endswith(base.lower()):
                    continue
                if base.lower() == ann.base.lower() and o['dn'].lower().endswith('dc=domaindnszones,' + ann.base.lower()):
                    continue
                ch = [k for k, u in o['usn'].items() if u > depuis and (tous or k in voulus)]
                if ch or (o['dn_usn'] > depuis and depuis):
                    cands.append((max([o['usn'][k] for k in ch] + [o['dn_usn']]), g, o, ch))
            cands.sort(key=lambda x: x[0])
            page = cands[:ann.page]
            plus = len(cands) > ann.page
            haut = page[-1][0] if plus else ann.usn
            for _u, g, o, ch in page:
                a: dict[str, list[bytes]] = {}
                noms = {k.lower(): k for k in o['attrs']}
                for k in ch:
                    nom = noms.get(k, k)
                    if k == 'member' and incr and depuis:
                        cur = {ann.valeur_etendue(v) for v in o['attrs'].get(nom, [])}
                        aj = list(dict.fromkeys(ann.valeur_etendue(x[3]) for x in ann.valeurs if x[1] == g
                                                and x[0] > depuis and x[4] and ann.valeur_etendue(x[3]) in cur))
                        rt = list(dict.fromkeys(x[3] for x in ann.valeurs if x[1] == g and x[0] > depuis
                                                and not x[4] and x[3] not in cur))
                        if aj:
                            a[f'{nom};range=1-1'] = aj
                        if rt:
                            a[f'{nom};range=0-0'] = rt
                        continue
                    vals = o['attrs'].get(nom, [])
                    a[nom] = [ann.valeur_etendue(x) for x in vals] if k == 'member' else list(vals)
                a.setdefault('objectGUID', o['attrs']['objectGUID'])
                out += message(mid, entree(ann.dn_etendu(g), a))
        rep = seq(ber_int(1 if plus else 0), ber_int(0), octet(str(haut).encode()))
        ctl = seq(octet(DIRSYNC), octet(rep))
        return out + message(mid, resultat(0x65), ctl)

    def modifier(self, ann: Annuaire, mid: int, e: list, ctrls: dict) -> bytes:
        dn = e[0][1].decode()
        with ann.verrou:
            r = ann.par_dn(dn)
            if not r:
                return message(mid, resultat(0x67, 32, 'noSuchObject'))
            g, o = r
            supprime = any(k.lower() == 'isdeleted' for k in o['attrs'])
            if supprime and SHOW_DELETED not in ctrls:
                return message(mid, resultat(0x67, 32, 'noSuchObject'))
            for _t, mod in enfants(e[1][1]):
                m = enfants(mod)
                op = entier(m[0][1])
                pa = enfants(m[1][1])
                attr = pa[0][1].decode()
                vals = [x[1] for x in enfants(pa[1][1])] if len(pa) > 1 else []
                if attr.lower() == 'distinguishedname':
                    o['dn'] = vals[0].decode()
                    ann.usn += 1
                    o['dn_usn'] = ann.usn
                    continue
                if attr.lower() == 'member':
                    vals = [self.dn_simple(ann, v) for v in vals]
                cur = list(o['attrs'].get(next((k for k in o['attrs'] if k.lower() == attr.lower()), attr), []))
                if op == 0:
                    nv = cur + [v for v in vals if v not in cur]
                elif op == 1:
                    nv = [v for v in cur if v not in vals] if vals else []
                else:
                    nv = vals
                ann.ecrire(g, attr, nv or None)
            ann.ecritures.append(('modify', dn, sorted(ctrls)))
        return message(mid, resultat(0x67))

    @staticmethod
    def dn_simple(ann: Annuaire, v: bytes) -> bytes:
        r = ann.par_dn(v.decode())
        return r[1]['dn'].encode() if r else v


class Serveur(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def demarrer(annuaire: Annuaire, comptes: dict[str, str]) -> tuple[Serveur, int]:
    s = Serveur(('127.0.0.1', 0), Gestionnaire)
    s.annuaire = annuaire
    s.comptes = comptes
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, s.server_address[1]


def connexion(port: int, user: str, pw: str):
    from ldap3 import Connection, Server
    return Connection(Server(f'ldap://127.0.0.1:{port}', connect_timeout=5), user=user, password=pw,
                      auto_bind=True, raise_exceptions=False, receive_timeout=10)


def libre() -> bool:
    try:
        socket.socket().close()
        return True
    except OSError:
        return False

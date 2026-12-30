# SPDX-License-Identifier: AGPL-3.0-or-later
"""Configuration signée de kastel : l'identité, le syslog et la langue communs, plus les réglages de sauvegarde (section `kastel`),
sans aucun secret ni compte.

La section `kastel` est l'export de l'appli (format kastel-config, docs/kastel-config.schema.json) sans ce qui est déjà dans la
partie commune (nom, réseau) ni les accès à l'interface (comptes, OIDC), scellés à part. Le moteur root n'importe pas le code de
kastel : il lance `python3 -m kastel.reglages_socle`, qui lit la base et contrôle les valeurs avec les mêmes règles qu'un fichier
importé."""
from __future__ import annotations

import json
import os
import subprocess

from ksocle.appliance import cycle
from ksocle.appliance import moteur as m
from ksocle.appliance.formats import FormatJson

TAILLE_MAX = 4 << 20
DELAI_LIRE, DELAI_APPLIQUER = 25, 600
# sections de kastel ; ACCES : machines et comptes auxquels kastel se connecte
ACCES = ('vcenters', 'repositories', 'guest_credentials', 'proxmox', 'kstore_nodes', 'plugin')
SECTIONS = (*ACCES, 'slas', 'assignments', 'proxmox_assignments', 'recovery', 'options')


# ============================================================================================== code de kastel, à part
def chemins() -> dict:
    """Données et certificat, donnés au service et aux commandes ; kastel en déduit les siens (kastel/config.py)."""
    return {'KASTEL_DONNEES': m.DONNEES_APP, 'KASTEL_TLS_CERT': os.path.join(m.TLS, 'cert.pem'),
            'KASTEL_TLS_KEY': os.path.join(m.TLS, 'key.pem')}


def cles() -> str:
    return os.path.join(m.DONNEES_APP, 'cles')


def lancer(commande: str, entree: dict | None = None, delai: int = DELAI_LIRE) -> dict:
    """kastel.reglages_socle : réponse JSON sur la dernière ligne ; RuntimeError sinon, jamais une réponse partielle."""
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
           'PYTHONPATH': f'{m.APP_DIR}:{m.APP_DIR}/site-packages', **chemins()}
    try:
        p = subprocess.run(['/usr/bin/python3', '-P', '-s', '-m', 'kastel.reglages_socle', commande],
                           input=json.dumps(entree, ensure_ascii=False) if entree is not None else '',
                           capture_output=True, text=True, timeout=delai, env=env)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'réglages de kastel : pas de réponse en {delai} s') from None
    if p.returncode:
        raise RuntimeError('réglages de kastel : ' + ((p.stderr or '').strip()[-400:] or f'code {p.returncode}'))
    try:
        d = json.loads(p.stdout.strip().rsplit('\n', 1)[-1])
    except ValueError:
        raise RuntimeError('réglages de kastel : réponse illisible') from None
    if not isinstance(d, dict):
        raise RuntimeError('réglages de kastel : objet attendu')
    return d


# ============================================================================================== retour à une ancienne version
def _noms(d: dict, section: str, cle: str = 'name') -> set:
    return {x[cle] for x in d.get(section) or []}


def _fusion(cour: list, anc: list, cle) -> list:
    """Objets en service, valeurs de l'ancienne version pour les mêmes, objets disparus depuis rajoutés à la fin. Rien n'est
    supprimé : appliquer un réglage n'efface jamais un objet de kastel."""
    vieux = {cle(x): x for x in anc}
    return [vieux.pop(cle(x), x) for x in cour] + list(vieux.values())


def revenir_reglages(cour: dict, anc: dict) -> dict:
    """Objectifs (SLA), affectations, reprise et options de l'ancienne version. Jamais un accès : vCenter, dépôt, cluster, nœud,
    identifiant invité et plugin restent ceux en service, et tout objet qui en demande un disparu garde sa valeur actuelle."""
    out = {k: cour[k] for k in ACCES if k in cour}
    depots, vcs = _noms(cour, 'repositories'), _noms(cour, 'vcenters', 'host')
    clusters = _noms(cour, 'proxmox')
    # cibles hors site et bandothèques : connues ici par les seuls réglages qui les nomment
    porteurs = [x.get('recovery') or {} for x in cour.get('slas') or []] + list(((cour.get('recovery') or {}).get('levels') or {}).values())
    hors_site, bandes = ({x[k] for x in porteurs if x.get(k)} for k in ('offsite_target', 'tape_library'))

    def permis(x: dict) -> bool:
        cibles = [x, *(x[k] for k in ('target', 'pca_target') if isinstance(x.get(k), dict))]     # cible d'une affectation : un texte
        return all(y.get('vcenter') in (None, *vcs) for y in cibles) and \
            all(y.get(k) in (None, *connus) for y in (x, x.get('recovery') or {})
                for k, connus in (('repository', depots), ('offsite_repository', depots), ('offsite_target', hors_site),
                                  ('tape_library', bandes)))

    def liste(d, k):
        return [x for x in d.get(k) or [] if permis(x)]
    out['slas'] = _fusion(cour.get('slas') or [], liste(anc, 'slas'), lambda x: x['name'])
    slas = _noms(out, 'slas')
    out['assignments'] = _fusion(cour.get('assignments') or [], [x for x in liste(anc, 'assignments') if x['sla'] in slas],
                                 lambda x: (x['vcenter'], x['kind'], x.get('ref') or x['target']))
    out['proxmox_assignments'] = _fusion(
        cour.get('proxmox_assignments') or [],
        [x for x in anc.get('proxmox_assignments') or [] if x['cluster'] in clusters and x['sla'] in slas],
        lambda x: (x['cluster'], x['kind'], x['target']))
    rc, ra = cour.get('recovery') or {}, anc.get('recovery') or {}
    rec = {**rc, **{k: ra[k] for k in ('blackout_windows', 'alert_without_level') if k in ra},
           'levels': {**(rc.get('levels') or {}), **{n: {**(rc.get('levels') or {}).get(n, {}), **v}
                                                    for n, v in (ra.get('levels') or {}).items() if permis(v)}},
           'plans': _fusion(rc.get('plans') or [], liste(ra, 'plans'), lambda x: x['name']),
           'vms': _fusion(rc.get('vms') or [], liste(ra, 'vms'), lambda x: (x.get('vcenter'), x['vm']))}
    out['recovery'] = {k: v for k, v in rec.items() if v not in ({}, [])}
    # l'accord donné ou refusé pour les retours de compatibilité est celui d'aujourd'hui
    out['options'] = {**(cour.get('options') or {}),
                      **{k: v for k, v in (anc.get('options') or {}).items() if k != 'feedback'}}
    return {k: v for k, v in out.items() if v not in ([], {})}


# ============================================================================================== format
class Configuration(FormatJson):
    def valider(self, d) -> dict:
        """Forme seulement : les valeurs sont contrôlées par kastel avant d'être signées (`modifier`) ou appliquées."""
        d = d if isinstance(d, dict) else {}
        k = d.get('kastel') or {}
        if not isinstance(k, dict) or set(k) - set(SECTIONS):
            raise ValueError('kastel : sections inconnues')
        for s, v in k.items():
            if not isinstance(v, dict if s in ('plugin', 'recovery', 'options') else list):
                raise ValueError(f'kastel.{s} : forme inattendue')
        if len(json.dumps(k, ensure_ascii=False).encode()) > TAILLE_MAX:
            raise ValueError('kastel : 4 Mio au plus')
        return {**super().valider(d), 'kastel': {s: v for s, v in k.items() if v not in ([], {})}}

    def reels(self, signee: dict | None) -> dict:
        return self.valider({**super().reels(signee), 'kastel': lancer('lire')})

    def revenir(self, courante: dict, ancienne: dict) -> dict:
        return {**super().revenir(courante, ancienne), 'kastel': revenir_reglages(courante['kastel'], ancienne['kastel'])}

    def appliquer(self, d: dict) -> dict:
        """Partie commune, puis réglages de kastel s'ils sont différents de ceux en service."""
        rep = super().appliquer(d)
        if d['kastel'] and lancer('lire') != d['kastel']:
            rep['kastel'] = lancer('appliquer', d['kastel'], DELAI_APPLIQUER).get('applied')
        return rep


# ============================================================================================== actions du service
IDENTITE = ('hostname', 'domaine', 'fuseau', 'ntp', 'dns', 'passerelle')


def identite(ident: dict, modif: dict) -> dict:
    """Identité avec les valeurs de `modif` ; `adresse` : carte de management (la première), « » pour le DHCP. Les autres cartes
    restent telles quelles."""
    if not isinstance(modif, dict) or not modif or set(modif) - {*IDENTITE, 'adresse'}:
        raise ValueError('identité : ' + ', '.join((*IDENTITE, 'adresse')) + ' seulement')
    out = {**ident, **{k: modif[k] for k in IDENTITE if k in modif}}
    if 'adresse' in modif:
        a = str(modif['adresse'] or '')
        out['interfaces'] = [{**ident['interfaces'][0], 'mode': 'statique' if a else 'dhcp', 'adresse': a}, *ident['interfaces'][1:]]
        if not a:
            out['passerelle'] = ''
    return out


def op(action: str, a: dict, confirmer):
    """Demandes du service, qui a déjà vérifié la personne (rôle, nouvelle preuve d'identité). Le service tourne en root : le mot de
    passe de l'appliance n'y ajouterait rien.

    `reglages_enregistrer` : réglages changés dans l'interface, déjà en service, signés tels quels.
    `identite_ecrire` : nom, réseau et heure, signés puis appliqués. L'adresse et le fuseau relancent le service : refusé tant qu'un
    travail tourne (« réglage en cours » : la demande elle-même)."""
    if action == 'identite_ecrire':
        cour = cycle.courante()
        ident = identite(cour['identite'], a.get('identite'))
        d = m.FORMAT.avec_identite(cour, ident)
        if any(d['identite'][k] != cour['identite'][k] for k in ('interfaces', 'fuseau', 'hostname')):
            from ksocle.appliance import voie
            reglage = m.D.travaux['operation'].fr
            ici = [x for x in voie.occupe()[0] if x != reglage]
            if ici:
                raise m.Refus(f'{", ".join(ici)} : ce réglage relance le service, attendre la fin')
        return cycle.changer(d, m._motif(a.get('motif'), 'nom, réseau ou heure changés dans l\'interface'), a.get('auteur'))
    if action != 'reglages_enregistrer':
        return None
    d = m.FORMAT.valider({**cycle.courante(), 'kastel': lancer('lire')})
    return cycle._enregistrer(d, m._motif(a.get('motif'), 'changement dans l\'interface'), a.get('auteur'))


# ============================================================================================== déclaration
def occupe(complet: bool):
    """Sessions que leur fichier n'annonce pas et demandes qui ne vivent qu'en mémoire (kastel.travaux.sessions). Base illisible :
    aucune session ne tourne, et une version qui répare doit passer."""
    if m._etat_service(m.SERVICE) in ('inactive', 'failed', 'masked'):
        return [], []
    try:
        d = lancer('occupe')
    except RuntimeError as e:
        m.journal(f'sessions de kastel illisibles : {str(e)[:200]}', 'user.warning')
        return [], []
    return [tuple(x) for x in d['ici']], [tuple(x) for x in d['bloques']]


CARTE_TEST = os.path.join(m.RESEAU_DIR, '20-kastel-test.network')


def premier(config: dict, etat: dict) -> None:
    """Carte 2 : tests de restauration en réseau isolé. Aucune adresse au démarrage, kastel en pose le temps d'un test ; sauf si un
    administrateur lui a donné un réseau. Son nom est gardé pour le service."""
    os.makedirs(cles(), mode=0o700, exist_ok=True)
    cartes, reglees = m.cartes(), {x['carte'] for x in m.FORMAT.identite(config)['interfaces']}
    test = next((c for c in cartes[1:] if c not in reglees), None)
    if test is None:
        if os.path.lexists(CARTE_TEST):
            os.unlink(CARTE_TEST)
        return
    m.ecrire_sur(CARTE_TEST, f'[Match]\nName={test}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n'
                 'LinkLocalAddressing=ipv6\nIPv6AcceptRA=no\nKeepConfiguration=static\n', 0o644)
    m.ecrire_sur(os.path.join(cles(), 'lab-iface'), test, 0o600)
    m._run(['networkctl', 'reload'], 30)


def _guestinfo(cle: str) -> str:
    try:
        return m._run(['vmware-rpctool', f'info-get guestinfo.kastel.{cle}'], 20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def deploiement(props: dict, adresse: str | None) -> None:
    """Fichier de configuration kastel donné au déploiement (guestinfo.kastel.config, phrase de passe dans guestinfo.kastel.passphrase) :
    appliqué avant le premier démarrage du service, comptes scellés, nom et réseau signés."""
    texte = _guestinfo('config').strip()
    if not texte:
        return
    r = lancer('deploiement', {'texte': texte, 'phrase': _guestinfo('passphrase').strip() or None}, DELAI_APPLIQUER)
    if not m.sceller_acces_console(False):
        raise RuntimeError('comptes du fichier de configuration non scellés')
    if r.get('identite'):
        cour = cycle.courante()
        cycle.changer(m.FORMAT.avec_identite(cour, identite(cour['identite'], r['identite'])), 'fichier de configuration du déploiement',
                      'premier-demarrage')
    d = m.FORMAT.valider({**cycle.courante(), 'kastel': lancer('lire')})
    cycle._enregistrer(d, 'fichier de configuration du déploiement', 'premier-demarrage')

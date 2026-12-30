#!/usr/bin/env python3
"""Captures des nœuds kstore (Infrastructure › Dépôts › Nœuds kstore) sans appliance ni kstore : liste des nœuds (un
nœud seul, un cluster haute disponibilité avec un jeton par nœud, un coffre immuable en Lecture), détail d'un nœud
(capacité, prévision de remplissage, écarts), assistant d'ajout avec l'étape du second nœud d'un cluster (empreinte et
jeton propre), assistant de fonction (cible de reprise SMB pour Hyper-V avec groupes autorisés, quota et réservation),
aperçu avec avertissements ; plus le formulaire d'une destination hors site (débit limité par plage horaire). En thème
clair et sombre, français et anglais.

Reprend la base simulée de tools/captures-continuite.py (même vCenter, mêmes VM, mêmes destinations hors site). Les
kstore sont SIMULÉS en mémoire (FakeKstore de server/tests/test_kstore.py, aiguillé par adresse) : kastel.kstorenodes
.TRANSPORT et kastel.kstorenodes.probe sont remplacés, aucun appel réseau. Données d'exemple seulement (adresses de
documentation RFC 5737, noms example.test, domaine EXEMPLE).

Usage : python3 tools/captures-kstore.py   (Python de l'environnement de test : Playwright et pytest installés)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-noeuds-kstore)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import importlib.util
import json
import os
import re
import socket
import sys
import time

os.environ.setdefault('KASTEL_CAPTURES', os.path.expanduser('~/captures/kastel-noeuds-kstore'))
ICI = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('captures_continuite', os.path.join(ICI, 'captures-continuite.py'))
cont = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cont)   # base jetable, environnement simulé (KASTEL_SIMULATION=1), données de la continuité
base = cont.base

from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import auth, db, jobs, repos, retours  # noqa: E402
from kastel import kstorenodes as ks  # noqa: E402

sys.path.insert(0, os.path.join(ICI, '..', 'server', 'tests'))
_t = importlib.util.spec_from_file_location('test_kstore_faux', os.path.join(ICI, '..', 'server', 'tests', 'test_kstore.py'))
tk = importlib.util.module_from_spec(_t)
_t.loader.exec_module(tk)        # FakeKstore : kstore simulé (routes de l'API utilisées par kastel)

OUT = base.OUT
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
H, J, GIB = 3600, 86400, 1 << 30
KASTEL_IP = '192.0.2.10'
DISQUES = ['/dev/disk/by-id/ata-DISQUE-A', '/dev/disk/by-id/ata-DISQUE-B']


def fp(c: str) -> str:
    return ':'.join([c] * 32)


class Faux(tk.FakeKstore):
    """kstore simulé avec son propre nom d'hôte, sa taille de pool et un compte « kastel » à jeton."""

    def __init__(self, host, hostname, empreinte, pool_tio=20):
        super().__init__(host=host, fp=empreinte)
        self.hostname, self.pool = hostname, pool_tio << 40
        self.desired['zpools'] = [{'name': 'tank', 'layout': 'mirror', 'disks': DISQUES}]

    def __call__(self, host, port, pins, method, path, token, body, timeout):
        st, out = super().__call__(host, port, pins, method, path, token, body, timeout)
        if st == 200 and method == 'GET' and path == '/api/host':
            out = dict(out, hostname=self.hostname)
        if st == 200 and method == 'GET' and path == '/api/observe':
            used = sum(v['used'] for v in out['volumes'].values())
            out['zpools'] = {'tank': {'free': self.pool - used, 'size': self.pool}}
        return st, out


def executer(sid: str) -> None:
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    db.x("UPDATE session SET state='en cours' WHERE id=?", (sid,))
    jobs._run(s)
    s = db.one('SELECT state, log FROM session WHERE id=?', (sid,))
    if s['state'] != 'réussie':
        raise SystemExit('paramétrage simulé en échec : ' + s['log'][-800:])


def fonction(nid: str, b: dict) -> str:
    r = ks.creer_fonction(nid, b, 'demo')
    executer(r['session'])
    return r['id']


def usage(fid: str, now: float, taille_gib: int, depart: float, pente_j: float, jours: int = 30) -> None:
    """Historique d'occupation (une mesure par jour, la dernière à l'instant) : la prévision de remplissage en découle."""
    db.x('DELETE FROM kstore_usage WHERE function_id=?', (fid,))
    now = time.time()
    for k in range(jours, -1, -1):
        used = int((depart + pente_j * (jours - k)) * GIB)
        db.x('INSERT OR REPLACE INTO kstore_usage(function_id, ts, used, size) VALUES(?,?,?,?)',
             (fid, int(now - k * J), used, taille_gib * GIB))


def remplir_kstore(now: float) -> dict:
    """Trois nœuds dans kastel (seul, cluster HA, coffre immuable) et un cluster pas encore ajouté (assistant)."""
    seul = Faux('192.0.2.50', 'kstore-01a', fp('A1'), 40)
    ha_a = Faux('198.51.100.20', 'kstore-02a', fp('B2'))
    ha_b = Faux('198.51.100.21', 'kstore-02b', fp('C3'))
    coffre = Faux('203.0.113.30', 'kstore-03a', fp('D4'), 60)
    neuf_a = Faux('203.0.113.40', 'kstore-04a', fp('E5'))
    neuf_b = Faux('203.0.113.41', 'kstore-04b', fp('F6'))
    for a, b, cl, vip in ((ha_a, ha_b, 'cl-02', '198.51.100.25/24'), (neuf_a, neuf_b, 'cl-04', '203.0.113.45/24')):
        a.ha = {'enabled': True, 'cluster': cl, 'node': a.hostname, 'peer': b.hostname, 'role': 'active', 'vip': vip,
                'mgmt_ip': a.host, 'peer_mgmt': b.host}
        b.ha = dict(a.ha, node=b.hostname, peer=a.hostname, role='passive', mgmt_ip=b.host, peer_mgmt=a.host)
        b.desired = a.desired                       # données répliquées : même état désiré
    ha_a.desired['smb_globals'] = {'workgroup': 'EXEMPLE', 'min_protocol': 'SMB3'}
    reseau = tk.Reseau(seul, ha_a, ha_b, coffre, neuf_a, neuf_b)
    ks.TRANSPORT = reseau                           # aucun kstore réel joint
    empreintes = {k.host: k.fp for k in reseau.nodes.values()}
    ks.probe = lambda host, port=443: empreintes[host] if host in empreintes else (_ for _ in ()).throw(OSError('injoignable'))
    ks.adresse_locale = lambda vers: KASTEL_IP
    ks._dormir = lambda s: None
    socket.getfqdn = lambda *a: 'kastel-01.example.test'

    def faux_depot(name, server, export, passphrase, options, actor):
        rid = db.new_id('r')
        db.x('INSERT INTO repository(id, name, kind, server, export, options, created) VALUES(?,?,?,?,?,?,?)',
             (rid, name, 'nfs', server, export, options, int(time.time())))
        return {'id': rid, 'info': {}, 'passphrase': None}
    repos.create = faux_depot

    # 1. nœud seul : dépôt (quota snapshots compris, réservation), zone tampon SMB ; un écart créé « à la main »
    n1 = ks.ajouter({'host': seul.host, 'token': seul.jeton('admin'), 'fingerprint': seul.fp}, 'demo')
    f1 = fonction(n1['id'], {'function': 'depot', 'size_gib': 16000, 'quota_mode': 'quota', 'reserve_gib': 4000,
                             'passphrase': 'phrase-depot-exemple-longue'})
    f2 = fonction(n1['id'], {'function': 'tampon', 'protocol': 'smb', 'size_gib': 2000,
                             'smb_principals': ['EXEMPLE\\operateurs-sauvegarde']})
    seul.used = {'kastel-depot-01a-01': 11_900 * GIB, 'kastel-tampon-01a-01': 380 * GIB}
    seul.desired['nfs_exports'] = []               # export retiré à la main sur le kstore : écart signalé
    ks.controler(n1['id'])
    usage(f1, now, 16000, 9400, 85)
    usage(f2, now, 2000, 300, 2.5)

    # 2. cluster haute disponibilité : un jeton par nœud ; reprise SMB Hyper-V et reprise iSCSI
    n2 = ks.ajouter({'host': ha_a.host, 'token': ha_a.jeton('admin'), 'fingerprint': ha_a.fp,
                     'peer_fingerprint': ha_b.fp, 'peer_token': ha_b.jeton('admin')}, 'demo')
    f3 = fonction(n2['id'], {'function': 'reprise', 'protocol': 'smb', 'size_gib': 6000,
                             'smb_principals': ['EXEMPLE\\hotes-hyperv']})
    f4 = fonction(n2['id'], {'function': 'reprise', 'protocol': 'iscsi', 'size_gib': 4000,
                             'initiators': ['iqn.1998-01.com.vmware:esx-a-01', 'iqn.1998-01.com.vmware:esx-a-02']})
    ha_a.used = {'kastel-reprise-02a-01': 1_450 * GIB, 'kastel-reprise-02a-02': 900 * GIB}
    ks.controler(n2['id'])
    usage(f3, now, 6000, 5000, 20)                 # bientôt plein : remplissage estimé à moins de 30 jours
    usage(f4, now, 4000, 880, 0.6)
    db.x('UPDATE kstore_node SET peer_token_expires=? WHERE id=?', (int(now + 19 * J), n2['id']))   # jeton bientôt expiré

    # 3. coffre immuable : jeton Lecture après paramétrage
    n3 = ks.ajouter({'host': coffre.host, 'token': coffre.jeton('admin'), 'fingerprint': coffre.fp}, 'demo')
    f5 = fonction(n3['id'], {'function': 'immuable', 'retention_days': 45, 'size_gib': 30000,
                             'passphrase': 'phrase-coffre-exemple-longue'})
    coffre.used = {'kastel-immuable-03a-01': 8_200 * GIB}
    ks.controler(n3['id'])
    usage(f5, now, 30000, 6100, 70)
    for nid in (n1['id'], n2['id'], n3['id']):
        db.x('UPDATE kstore_node SET checked=? WHERE id=?', (int(time.time()), nid))
    return {'seul': n1['id'], 'ha': n2['id'], 'coffre': n3['id'], 'jeton_neuf': neuf_a.jeton('admin'),
            'jeton_neuf_b': neuf_b.jeton('admin'), 'neuf': neuf_a.host}


def bouton_modal(page):
    page.locator('.modal-back').last.locator('.modal-foot .btn-primary:visible').first.click()
    page.wait_for_timeout(1100)


def ajout_second_noeud(ids):
    def run(page):
        page.get_by_role('button', name=re.compile('Ajouter un nœud kstore|Add a kstore node')).first.click()
        page.wait_for_timeout(500)
        m = page.locator('.modal').last
        m.locator('input').first.fill(ids['neuf'])
        m.locator('.search-hero .btn').first.click()
        page.wait_for_timeout(800)
        m.locator('input[type=password]').first.fill(ids['jeton_neuf'])
        bouton_modal(page)
        m.locator('.kst-step input[type=checkbox]').check()
        m.locator('.kst-step input[type=password]').fill(ids['jeton_neuf_b'])
        m.locator('.kst-step').evaluate('e => e.scrollIntoView({block: "start"})')
        page.wait_for_timeout(300)
    return run


def assistant_smb(page, apercu=False):
    page.locator('.btn-primary', has_text=re.compile('fonction|function')).first.click()
    page.wait_for_timeout(1200)
    m = page.locator('.modal').last
    m.locator('.choice').nth(3).click()            # cible de reprise
    bouton_modal(page)
    m.locator('.choice').nth(2).click()            # SMB 3
    page.wait_for_timeout(300)
    m.locator('input[type=number]').first.fill('800')
    m.locator('textarea:visible').first.fill('EXEMPLE\\hotes-hyperv\nEXEMPLE\\admins-hyperv')
    m.locator('details.adv summary').first.click()
    page.wait_for_timeout(200)
    m.locator('details.adv select').first.select_option('quota')
    m.locator('details.adv input[type=number]').first.fill('200')
    if apercu:
        bouton_modal(page)
        page.wait_for_selector('.kst-preview')
        page.wait_for_timeout(300)
    else:
        m.locator('details.adv').scroll_into_view_if_needed()
        page.wait_for_timeout(300)


def haut(page):
    """Panneau de détail entier : fenêtre assez haute pour que rien ne défile dans le panneau."""
    h = page.evaluate("() => { const b = document.querySelector('.detail-body'); return b ? b.scrollHeight : 0; }")
    page.set_viewport_size({'width': 1440, 'height': max(900, h + 420)})
    page.wait_for_timeout(600)


def detail_capacite(page):
    page.locator('.kst-fns').first.scroll_into_view_if_needed()
    page.wait_for_timeout(300)


def destination_hors_site(page):
    cont.ligne(page, 'objet-site-c')
    page.get_by_role('button', name='Modifier').or_(page.get_by_role('button', name='Edit')).first.click()
    page.wait_for_timeout(900)
    page.locator('.modal .field', has_text='Mbit/s').first.evaluate('e => e.scrollIntoView({block: "center"})')
    page.wait_for_timeout(300)


def pages(ids):
    sel = lambda k: 'kstore?sel=k%3A' + ids[k]   # noqa: E731
    # (nom, route, action, page pleine hauteur)
    return [
        ('noeuds-liste', 'kstore', None, True),
        ('noeud-seul', sel('seul'), haut, False),
        ('noeud-seul-capacite', sel('seul'), detail_capacite, False),
        ('noeud-cluster-ha', sel('ha'), haut, False),
        ('noeud-coffre-immuable', sel('coffre'), haut, False),
        ('ajout-second-noeud', 'kstore', ajout_second_noeud(ids), False),
        ('fonction-reprise-smb', sel('seul'), assistant_smb, False),
        ('fonction-apercu', sel('seul'), lambda p: assistant_smb(p, True), False),
        ('hors-site-liste', 'horssite', lambda p: cont.ligne(p, 'objet-site-c'), True),
        ('hors-site-debit', 'horssite', destination_hors_site, False),
    ]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    now = time.time()
    base.remplir(now)
    cont.remplir_continuite(now)
    ids = remplir_kstore(now)
    # destination S3 : débit limité aux heures ouvrées (lien inter-sites partagé)
    r = db.one("SELECT id, params FROM offsite_target WHERE name='objet-site-c'")
    db.x('UPDATE offsite_target SET params=? WHERE id=?', (json.dumps(dict(json.loads(r['params']), debit_mbps=200, plage='08:00-20:00')), r['id']))
    retours.definir('refused', None, 'demo')   # fenêtre d'accord des retours de compatibilité : déjà répondue
    from kastel import vsphere
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = base.serveur()
    vsphere.Conn = cont.Vcenter
    # compte local : les fenêtres montrent le champ de ré-authentification ; le code n'est pas vérifié (simulation)
    auth.require_reauth = lambda u, totp, jetons=True: None
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for lang in ('fr', 'en'):
            for theme in ('dark', 'light'):
                ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme, locale='fr-FR' if lang == 'fr' else 'en-GB')
                ctx.add_init_script(f"try {{ localStorage.setItem('kastel.lang', '{lang}'); localStorage.removeItem('kastel.theme'); }} catch (e) {{}}")
                base.connecter(ctx, url)
                page = ctx.new_page()
                page.set_default_timeout(8000)
                cur = {'name': ''}
                page.on('response', lambda r: print('HTTP', r.status, r.request.method, r.url) if r.status >= 400 and os.environ.get('KASTEL_DEBUG') else None)
                # 409 attendu à l'ajout d'un cluster (empreinte et jeton du second nœud demandés) : pas une erreur
                page.on('console', lambda m, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], m.text))
                        if m.type == 'error' and not (c['name'] == 'ajout-second-noeud' and 'status of 409' in m.text) else None)
                page.on('pageerror', lambda e, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], str(e))))
                for name, route, action, full in pages(ids):
                    if SEULES and name not in SEULES:
                        continue
                    cur['name'] = name
                    page.goto(url + '/#/' + route)
                    page.wait_for_load_state('networkidle')
                    page.wait_for_timeout(1200)
                    if action:
                        try:
                            action(page)
                        except Exception as ex:  # capture quand même, l'erreur est comptée
                            errors.append((lang, theme, name, 'action : ' + str(ex).splitlines()[0]))
                    page.evaluate("() => document.querySelectorAll('#toasts .toast').forEach((t) => t.remove())")   # notifications passagères
                    if full:
                        page.evaluate('window.scrollTo(0, 0)')
                        page.wait_for_timeout(200)
                    page.screenshot(path=os.path.join(OUT, f'{name}-{theme}-{lang}.png'), full_page=full)
                    page.set_viewport_size({'width': 1440, 'height': 900})
                    for _ in range(3):
                        page.keyboard.press('Escape')
                ctx.close()
        b.close()
    srv.should_exit = True
    for e in errors:
        print('ERREUR console', *e, sep=' | ')
    print(f'{len(errors)} erreur(s) ; captures dans {OUT}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())

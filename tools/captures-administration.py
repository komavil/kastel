#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parcours et captures de l'interface de kastel dans la coquille commune ksocle (écrans de kastel et écrans communs), dans un
navigateur sans affichage et sans aucune machine kastel : service lancé sur 127.0.0.1, dossier temporaire, données fictives de
captures-reprise.py.

Contrôle à chaque écran : aucune erreur JavaScript, aucune réponse 404 ou 5xx, aucun débordement horizontal, aucun texte
manquant, textes de 12 px au moins ; puis l'assistant de premier démarrage de bout en bout et le bouton OIDC sous le
formulaire ; preuve d'identité (refusée puis admise) pour la phrase de la sauvegarde et l'envoi d'un .kastel.

Usage : ~/.local/kastel-tools/venv/bin/python tools/captures-administration.py [sortie]
        KASTEL_ECRANS=dashboard,vms … : ces écrans seulement
Sortie par défaut : ~/captures/kastel/admin-ksocle. Code de sortie 1 si un contrôle échoue. Chaque image est à relire à l'œil."""
import glob
import importlib.util
import os
import sys
import time

ICI = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/captures/kastel/admin-ksocle')
os.environ['KASTEL_CAPTURES'] = OUT
_spec = importlib.util.spec_from_file_location('captures_reprise', os.path.join(ICI, 'captures-reprise.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)               # fixe l'environnement simulé (base jetable) et importe kastel

from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import administration, appbackup, db, retours  # noqa: E402

ECRANS = ['dashboard', 'architecture', 'infrastructure', 'sessions', 'problemes', 'vms', 'shares', 'points', 'reprise', 'slas',
          'niveaux', 'plans', 'horssite', 'pca', 'adresses', 'sql', 'ad', 'files', 'explore', 'vcenters', 'proxmox',
          'hyperv', 'comptes-invites', 'repositories', 'kstore', 'bandes', 'plugin', 'settings', 'system', 'updates',
          'config', 'appbackup', 'ports', 'problemes?all=1', 'settings?t=retours', 'access', 'setup', 'security', 'alerts',
          'logs', 'audit', 'about']
SEULS = [e for e in os.environ.get('KASTEL_ECRANS', '').split(',') if e]
MANQUES = ('cnx.', 'wiz.', 'undefined', 'NaN', '{0}', 'k.g.', 'k.vms', 'k.dash', 'k.sauv', 'k.mach', 'adm.', '[object')
echecs = []

CONTROLES = """() => {
  const r = {deborde: document.documentElement.scrollWidth - innerWidth, petits: [], francais: []};
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const e = w.currentNode.parentElement, x = w.currentNode.textContent.trim();
    if (!x || !e.checkVisibility() || e.closest('svg, script, style')) continue;
    if (parseFloat(getComputedStyle(e).fontSize) < 12) r.petits.push(x.slice(0, 40)); }
  return r; }"""


def verifie(cond, msg):
    if not cond:
        echecs.append(msg)
        print('ÉCHEC', msg, flush=True)


class Nav:
    def __init__(self, b, url, langue, theme, large=1440, connecte=True):
        self.n, self.url = f'{langue}-{theme}' + ('-telephone' if large < 600 else ''), url
        self.ctx = b.new_context(viewport={'width': large, 'height': 900}, locale='fr-FR' if langue == 'fr' else 'en-GB',
                                 timezone_id='Europe/Paris', reduced_motion='reduce', color_scheme='dark' if theme == 'sombre' else 'light')
        self.p = self.ctx.new_page()
        self.p.on('pageerror', lambda e: verifie(False, f'{self.n} {self.p.url} : JavaScript : {e}'))
        self.p.on('response', lambda r: verifie(r.status < 500 and r.status != 404, f'{self.n} : {r.status} {r.url}'))

    def image(self, nom, entiere=True):
        r = self.p.evaluate(CONTROLES)
        verifie(r['deborde'] <= 1, f'{self.n} {nom} : débordement de {r["deborde"]} px')
        verifie(not r['petits'], f'{self.n} {nom} : texte < 12 px : {r["petits"][:4]}')
        t = self.p.inner_text('body')
        for x in MANQUES:
            verifie(x not in t, f'{self.n} {nom} : « {x} » affiché : {t[max(0, t.find(x) - 40):t.find(x) + 40]!r}')
        self.p.screenshot(path=os.path.join(OUT, f'{nom}-{self.n}.png'), full_page=entiere)

    def connexion(self):
        self.p.goto(self.url + '/')
        self.p.wait_for_selector('.auth-card form')
        self.image('connexion')
        self.p.locator('.auth-card input[autocomplete="username"]').fill(base.COMPTE)
        self.p.locator('.auth-card input[type="password"]').fill(base.MDP)
        self.p.locator('.auth-card button[type="submit"]').first.click()
        self.p.wait_for_selector('#main .page h1')

    def ecrans(self):
        self.p.reload()
        for e in SEULS or ECRANS:
            self.p.goto(f'{self.url}/#/{e}')
            self.p.wait_for_selector('#main .page h1')
            verifie(self.p.evaluate('location.hash').startswith('#/' + e.split('?')[0]), f'{self.n} {e} : écran absent')
            self.p.wait_for_selector('#main .chargement, #main .loading', state='detached')
            self.p.wait_for_load_state('networkidle')
            verifie(not self.p.locator('#main .erreur-carte').count(), f'{self.n} {e} : erreur affichée')
            t = self.p.inner_text('#main')
            verifie('Erreur : ' not in t and 'Error: ' not in t, f'{self.n} {e} : message d\'erreur')
            self.image(e.replace('/', '-').replace('?', '-').replace('=', '-'))
        self.p.goto(self.url + '/#/access')
        self.p.wait_for_selector('#main [role="tab"]')
        for o in range(1, self.p.locator('#main [role="tab"]').count()):
            self.p.locator('#main [role="tab"]').nth(o).click()
            self.image(f'access-onglet-{o + 1}')
        if self.p.viewport_size['width'] < 600:
            self.p.click('#nav-toggle')
            self.p.screenshot(path=os.path.join(OUT, f'menu-{self.n}.png'))
            self.p.locator('#nav-scrim').click(position={'x': 380, 'y': 500})
        self.p.locator('.ks-aide-btn').click()
        self.p.screenshot(path=os.path.join(OUT, f'menu-aide-{self.n}.png'))

    def fenetre(self):
        """Fenêtre d'ajout de kastel (hors de la page) : styles et taille."""
        self.p.goto(self.url + '/#/vcenters')
        self.p.wait_for_selector('#main .page h1')
        self.p.locator('#main .ph-actions .btn-primary').first.click()
        self.p.wait_for_selector('#k-fenetres .modal')
        self.p.evaluate('Promise.all(document.getAnimations().map(a => a.finished))')
        self.image('fenetre-vcenter', entiere=False)


def preuves(nav):
    """Preuve d'identité demandée pour la phrase de la sauvegarde et l'envoi d'un .kastel."""
    p = nav.p

    def prouver(nom, url, mdp, statut):
        p.wait_for_selector('#k-fenetres .modal input[type="password"]')
        p.evaluate('Promise.all(document.getAnimations().map(a => a.finished))')
        nav.image(nom, entiere=False)
        p.fill('#k-fenetres .modal input[type="password"]', mdp)
        with p.expect_response(lambda r: url in r.url) as r:
            p.locator('#k-fenetres .modal .btn-primary').last.click()
        verifie(r.value.status == statut, f'{nav.n} {nom} : réponse {r.value.status}, {statut} attendu')
        p.wait_for_selector('#k-fenetres .modal', state='detached')

    appbackup.poser_reglages({'destination': {'type': 'nfs', 'server': 'nas.example.org', 'export': '/srv/sauvegardes'}}, 'demo')
    p.goto(nav.url + '/#/appbackup')
    p.wait_for_selector('#main form input[type="time"]')
    for mdp, statut in (('mauvais', 401), (base.MDP, 200)):
        for i in range(2):
            p.locator('#main form input[autocomplete="new-password"]:visible').nth(-1 - i).fill('phrase-de-demonstration')
        p.locator('#main form button[type="submit"]').first.click()
        prouver('preuve-phrase', '/appbackup/settings', mdp, statut)
    # gestes qui ouvrent un accès : heure de l'appliance, hôte Hyper-V, puis vCenter (fenêtre ouverte depuis une autre)
    p.goto(nav.url + '/#/system')
    p.wait_for_selector('#main form input[maxlength="64"]')
    p.locator('#main form:has(input[maxlength="64"]) button[type="submit"]').click()
    prouver('preuve-machine', '/system/host', base.MDP, 200)
    p.goto(nav.url + '/#/hyperv')
    p.locator('#main .page-head .btn-primary, #main .btn-primary').first.click()
    p.wait_for_selector('#k-fenetres .modal input[type="password"]')
    p.evaluate('Promise.all(document.getAnimations().map(a => a.finished))')
    nav.image('preuve-agent', entiere=False)
    p.locator('#k-fenetres .modal .btn-ghost').last.click()                # annulé : aucun jeton d'enrôlement créé
    p.wait_for_selector('#k-fenetres .modal', state='detached')
    verifie(not db.q('SELECT 1 FROM hv_enrolment'), f'{nav.n} preuve-agent : jeton créé après annulation')
    p.route('**/api/v1/vcenters/probe*', lambda r: r.fulfill(json={'thumbprint': ':'.join(['AB'] * 32), 'pem': ''}))
    p.goto(nav.url + '/#/vcenters')
    p.locator('#main .btn-primary').first.click()
    p.wait_for_selector('#k-fenetres .modal .search-hero input')
    p.locator('#k-fenetres .search-hero input').fill('vcenter-b.example.org')
    p.locator('#k-fenetres .search-hero .btn').click()
    p.wait_for_selector('#k-fenetres .fp')
    p.locator('#k-fenetres .modal .btn-primary').last.click()
    p.wait_for_function("document.querySelectorAll('#k-fenetres .modal').length === 2")
    p.evaluate('Promise.all(document.getAnimations().map(a => a.finished))')
    nav.image('preuve-vcenter', entiere=False)
    p.locator('#k-fenetres .modal').last.locator('.btn-ghost').click()     # annulé : le formulaire reste ouvert, rien n'est ajouté
    p.wait_for_function("document.querySelectorAll('#k-fenetres .modal').length === 1")
    verifie(not db.q("SELECT 1 FROM vcenter WHERE host='vcenter-b.example.org'"), f'{nav.n} preuve-vcenter : ajouté après annulation')


def assistant(nav):
    p = nav.p
    p.goto(nav.url + '/')
    p.wait_for_selector('#w-code')
    nav.image('assistant-1-code')
    p.fill('#w-code', administration.acces().code_enrolement())
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('#w-u')
    nav.image('assistant-2-compte')
    p.click('#w-restau')
    p.wait_for_selector('#w-propre .k-etape')
    nav.image('assistant-restaurer')
    p.locator('#w-propre .btn-ghost').last.click()
    p.wait_for_selector('#w-u')
    p.fill('#w-u', 'ops-admin')
    p.fill('#w-p', base.MDP)
    p.fill('#w-p2', base.MDP)
    p.set_checked('#w-totp', False)
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('.k-etape input')
    nav.image('assistant-3-machine')
    p.locator('.k-etape input').first.fill('kastel-demo')
    p.locator('.k-etape .btn-primary').click()
    p.wait_for_selector('.k-etape input[type="time"]')
    nav.image('assistant-4-sauvegarde')
    p.locator('.k-etape .btn-ghost').last.click()
    p.wait_for_selector('.k-etape', state='detached')
    nav.image('assistant-5-acces')
    p.locator('.wiz-main .btn-ghost').last.click()
    p.wait_for_load_state('networkidle')
    nav.image('assistant-6-fin')
    p.locator('.wiz-main .btn-primary').last.click()
    p.wait_for_selector('#main .page')
    verifie((db.get_setting('config_system', None) or {}).get('hostname') == 'kastel-demo', 'assistant : nom d\'hôte non enregistré')
    verifie(administration.acces().admins_locaux() == ['ops-admin'], 'assistant : compte non créé')


def main():
    os.makedirs(OUT, exist_ok=True)
    base.remplir(time.time())
    srv, url = base.serveur()
    exe = (glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell')) or [None])[0]
    with sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=exe, args=['--no-sandbox'])
        for langue, theme, large in (('fr', 'sombre', 1440), ('en', 'clair', 1440), ('fr', 'clair', 390), ('en', 'sombre', 390)):
            nav = Nav(b, url, langue, theme, large)
            nav.connexion()
            if not SEULS and (langue, theme) == ('fr', 'sombre'):
                nav.p.wait_for_selector('#k-fenetres .modal')          # accord demandé à la première ouverture
                nav.image('retours-accord', entiere=False)
            retours.definir('refused', None, 'demo')
            nav.ecrans()
            if not SEULS:
                nav.fenetre()
                preuves(nav)
            nav.ctx.close()
        if not SEULS:
            a = administration.acces()
            a.poser_oidc({'actif': True, 'fournisseur': 'keycloak', 'emetteur': 'https://sso.example.org/realms/exemple', 'client_id': 'kastel',
                          'secret': 'secret-de-demonstration', 'groupes_admin': ['kastel-admin'], 'url_publique': 'https://kastel.example.org'})
            nav = Nav(b, url, 'fr', 'sombre')
            nav.p.goto(url + '/')
            nav.p.wait_for_selector('.auth-card form')
            nav.image('connexion-oidc')
            nav.ctx.close()
            a.reset_admin()                            # appliance sans administrateur : l'assistant s'ouvre
            for langue, theme, large in (('fr', 'sombre', 1440), ('en', 'clair', 390)):
                nav = Nav(b, url, langue, theme, large)
                assistant(nav)
                nav.ctx.close()
                a.reset_admin()
        srv.should_exit = True
        b.close()
    print(f'{len(glob.glob(OUT + "/*.png"))} captures dans {OUT} ; {len(echecs)} écart(s)')
    return 1 if echecs else 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)

#!/usr/bin/env python3
"""Captures des retours de compatibilité (télémétrie anonyme, sur consentement) sans appliance : fenêtre d'accord à
la première ouverture, onglet Administration › Réglages › Retours de compatibilité (accepté avec adresse
personnalisée, refusé, en attente), aperçu exact du prochain envoi (tableau et texte brut), journal local des envois
et contenu d'un envoi, en thème clair et sombre, français et anglais.

Serveur kastel lancé en local sur la base simulée de tools/captures-reprise.py, API réelle des retours
(server/kastel/retours.py) dont l'état est posé avant chaque capture (consentement, adresse, file, journal). Aucun
envoi n'est déclenché. Données d'exemple seulement (adresse retours.example.org, versions publiques, aucun nom ni adresse IP).

Usage : python3 tools/captures-retours.py   (Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-retours-compat)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import importlib.util
import json
import os
import socket
import sys
import time

os.environ.setdefault('KASTEL_CAPTURES', os.path.expanduser('~/captures/kastel-retours-compat'))
_spec = importlib.util.spec_from_file_location('captures_reprise', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                                 'captures-reprise.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)   # fixe l'environnement simulé (base jetable) et importe kastel

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'i18n'))
import ecran  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import db, retours  # noqa: E402

OUT = base.OUT
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
H, J = 3600, 86400
URL_PERSO = 'https://retours.example.org/kastel'


def ligne(platform, pver, mgr, guest, gver, fn, cons, ok, code, n):
    """Résultat agrégé de la file locale (nombre exact ; la tranche est calculée par le serveur à l'envoi)."""
    return {'platform': platform, 'platform_version': pver, 'manager_version': mgr, 'guest_os': guest,
            'guest_os_version': gver, 'function': fn, 'consistency': cons, 'result': 'success' if ok else 'failure',
            'error_code': code, 'count': n}


RESULTATS = [
    ligne('vsphere', '8.0.3', '8.0.3', 'windows-server', '2022', 'backup-incremental', 'application', True, None, 42),
    ligne('vsphere', '8.0.3', '8.0.3', 'debian', '12', 'backup-full', 'filesystem', True, None, 6),
    ligne('vsphere', '8.0.3', '8.0.3', 'windows-server', '2022', 'restore-files', None, True, None, 3),
    ligne('proxmox-ve', '8.3', None, 'rocky', '9', 'restore-test', None, False, 'guest-tools', 1),
    ligne('hyper-v', '2022', None, 'windows-server', '2025', 'backup-incremental', 'application', False, 'quiesce-vss', 2),
    ligne('smb-share', '3.1.1', None, None, None, 'share-backup', None, True, None, 14),
    ligne('vsphere', '8.0.3', '8.0.3', 'windows-server', '2022', 'sql-log-backup', None, True, None, 96),
]


def corps(res):
    """Corps d'un envoi passé du journal : un corps compact par requête et par ligne (retours.corps du serveur)."""
    return ''.join(retours.corps(lg) + '\n' for lg in res)


def poser_etat(now, cas):
    """État de l'API réelle (server/kastel/retours.py) pour une capture : consentement, adresse, file locale, journal.
    Accepté : curseur à maintenant, l'aperçu montre exactement la file (corps calculé par le serveur)."""
    e = {'consent': 'pending', 'queue': []}
    if cas == 'accepte':
        e.update(consent='accepted', decided_at=int(now - 9 * J), url=URL_PERSO, cursor=int(now), queue=RESULTATS,
                 last_attempt=int(now - 5 * H), last_success=int(now - 5 * H))
    elif cas == 'refuse':
        e.update(consent='refused', decided_at=int(now - 2 * J))
    db.set_setting(retours.CLE, e)
    db.set_setting(retours.CLE_JOURNAL, journal(now) if cas == 'accepte' else [])


def journal(now):
    t1, t2, t3 = corps(RESULTATS[:3]), corps(RESULTATS[3:4]), corps(RESULTATS[:2] + RESULTATS[5:6])
    return [{'ts': int(now - 5 * H), 'status': 'sent', 'http': 204, 'url': URL_PERSO, 'bytes': len(t1.encode()), 'records': 3, 'text': t1},
            {'ts': int(now - J - 6 * H), 'status': 'partial', 'http': 503, 'error': 'http-503', 'url': URL_PERSO,
             'bytes': len(t2.encode()), 'records': 1, 'text': t2},
            {'ts': int(now - 2 * J - 2 * H), 'status': 'failed', 'http': None, 'error': 'dns', 'url': URL_PERSO, 'bytes': 0, 'records': 0, 'text': ''},
            {'ts': int(now - 3 * J - 5 * H), 'status': 'sent', 'http': 204, 'url': URL_PERSO, 'bytes': len(t3.encode()), 'records': 3, 'text': t3}]


def fermer_accord(page):
    if page.locator('.modal.fb-ask').count():
        page.keyboard.press('Escape')
        page.wait_for_timeout(300)


def apercu(onglet_fr, onglet_en):
    def run(page):
        fermer_accord(page)
        b = page.get_by_role('button', name='Voir ce qui sera envoyé')
        (b if b.count() else page.get_by_role('button', name='See what will be sent')).first.click()
        page.wait_for_selector('.modal .fb-meta')
        t = page.locator('.modal .panes-bar .chip', has_text=onglet_fr)
        (t if t.count() else page.locator('.modal .panes-bar .chip', has_text=onglet_en)).first.click()
        page.wait_for_timeout(400)
    return run


def vers_journal(page):
    fermer_accord(page)
    c = page.locator('.card', has=page.locator('.card-title', has_text='Journal local des envois'))
    if not c.count():
        c = page.locator('.card', has=page.locator('.card-title', has_text='Local report log'))
    c.first.scroll_into_view_if_needed()
    page.evaluate('window.scrollBy(0, 200)')
    page.wait_for_timeout(300)


def contenu_envoi(page):
    vers_journal(page)
    page.locator('.card .tbl tbody tr').nth(0).get_by_role('button').first.click()
    page.wait_for_selector('.modal .fb-meta')
    page.wait_for_timeout(400)


def accord(page):
    page.wait_for_selector('.modal.fb-ask', timeout=8000)
    page.wait_for_timeout(500)


# (nom, cas de l'API, route, action, page pleine hauteur)
PAGES = [
    ('accord-premiere-ouverture', 'attente', 'dashboard', accord, False),
    ('reglages-accepte', 'accepte', 'settings?t=retours', fermer_accord, True),
    ('reglages-refuse', 'refuse', 'settings?t=retours', None, True),
    ('reglages-en-attente', 'attente', 'settings?t=retours', fermer_accord, False),
    ('apercu-tableau', 'accepte', 'settings?t=retours', apercu('Lecture en tableau', 'Table view'), False),
    ('apercu-texte-exact', 'accepte', 'settings?t=retours', apercu('Texte exact envoyé', 'Exact text sent'), False),
    ('journal-des-envois', 'accepte', 'settings?t=retours', vers_journal, False),
    ('journal-contenu-envoi', 'accepte', 'settings?t=retours', contenu_envoi, False),
]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    now = time.time()
    base.remplir(now)
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = base.serveur()
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for lang in ('fr', 'en'):
            for theme in ('dark', 'light'):
                for name, cas, route, action, full in PAGES:
                    if SEULES and name not in SEULES:
                        continue
                    # un contexte par capture : la fenêtre d'accord n'est demandée qu'une fois par ouverture de l'interface
                    ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme, timezone_id='Europe/Paris',
                                        locale='fr-FR' if lang == 'fr' else 'en-GB')
                    ctx.add_init_script(f"try {{ localStorage.setItem('kastel.lang', '{lang}'); localStorage.removeItem('kastel.theme'); }} catch (e) {{}}")
                    base.connecter(ctx, url)
                    page = ctx.new_page()
                    page.set_default_timeout(8000)
                    page.on('console', lambda m, n=name, lg=lang, t=theme: errors.append((lg, t, n, m.text)) if m.type == 'error' else None)
                    page.on('pageerror', lambda e, n=name, lg=lang, t=theme: errors.append((lg, t, n, str(e))))
                    poser_etat(now, cas)
                    page.goto(url + '/#/' + route)
                    page.wait_for_load_state('networkidle')
                    page.wait_for_timeout(900)
                    if action:
                        try:
                            action(page)
                        except Exception as ex:  # capture quand même, l'erreur est comptée
                            errors.append((lang, theme, name, 'action : ' + str(ex).splitlines()[0]))
                    if full:
                        page.evaluate('window.scrollTo(0, 0)')
                        page.wait_for_timeout(200)
                    errors += [(lang, theme, name, d) for d in ecran.defauts(page, lang, ('"format":"kastel-retours"',))]
                    page.screenshot(path=os.path.join(OUT, f'{name}-{theme}-{lang}.png'), full_page=full)
                    ctx.close()
        b.close()
    srv.should_exit = True
    for e in errors:
        print('ERREUR console', *e, sep=' | ')
    print(f'{len(errors)} erreur(s) ; captures dans {OUT}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())

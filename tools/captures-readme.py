#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures du README (docs/screenshots/*.png, à la racine du dossier) sans appliance : tableau de bord, architecture, VM,
SLA, recherche de fichiers, navigation d'un point, journal d'une session, ports, système immuable (état, intégrité) et
À propos, dans le thème et la langue de chaque image.

Serveur kastel lancé en local sur la base simulée de tools/captures-reprise.py, complétée ici (sessions, alertes, index
de fichiers) ; le point ouvert et l'état du système immuable (celui de tools/captures-immuable.py) sont répondus à la
place du serveur. Données d'exemple seulement : noms en example.org, adresses de documentation (RFC 5737).

Usage : ~/.local/kastel-tools/venv/bin/python tools/captures-readme.py
  KASTEL_CAPTURES   dossier de sortie (défaut : docs/screenshots)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si un contrôle échoue (console, valeur vide, étiquette coupée, texte non traduit). Chaque image est à
relire à l'œil avant publication."""
import importlib.util
import json
import os
import sys
import time

ICI = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('KASTEL_CAPTURES', os.path.join(os.path.dirname(ICI), 'docs', 'screenshots'))
sys.path.insert(0, os.path.join(ICI, 'i18n'))


def charger(nom):
    s = importlib.util.spec_from_file_location(nom.replace('-', '_'), os.path.join(ICI, nom + '.py'))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


argv, sys.argv = sys.argv, sys.argv[:1]
imm = charger('captures-immuable')           # fixe l'environnement simulé (base jetable) et importe kastel
sys.argv = argv
base = imm.base

import ecran  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import db, repos, retours  # noqa: E402

OUT = os.environ['KASTEL_CAPTURES']
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
MIO, GIO, H = 1 << 20, 1 << 30, 3600
ECHEC = 'cohérence applicative exigée : snapshot avec quiescence refusé (timed out)'
FICHIERS = [('/srv/share/accounting', 'invoice-2026-10.pdf', 214_000), ('/srv/share/accounting', 'invoice-2026-11.pdf', 231_000),
            ('/srv/share/accounting', 'invoice-2026-12.pdf', 198_000), ('/srv/share/accounting/templates', 'invoice-template.odt', 48_000)]
MONTAGE = {'id': 'demo', 'point_id': 'p3-0', 'vm_uuid': 'u3', 'vm_name': 'web-01', 'state': 'ouvert', 'errors': [],
           'created': int(time.time()) - 240, 'guest_roots': {'1': '/boot/efi', '2': '/', '3': '/var'},
           'volumes': [{'id': i, 'key': n, 'name': n, 'fstype': f, 'label': '', 'size': t, 'disk_key': 2000, 'browsable': True, 'error': None}
                       for i, n, f, t in (('1', 'sda1', 'vfat', 512 * MIO), ('2', 'LVM vg0/root', 'ext4', 20 * GIO),
                                          ('3', 'LVM vg0/var', 'ext4', 40 * GIO))]}


def remplir(now: float) -> None:
    base.remplir(now)

    def session(i, genre, cible, nom, etat, age, duree, resultat=None, erreur=None, journal=(), avance=1.0):
        t = int(now - age)
        fin = None if etat == 'en cours' else t + duree
        lignes = '\n'.join(time.strftime('%Y-%m-%d %H:%M:%S ', time.localtime(t + s)) + x for s, x in journal)
        db.x('INSERT INTO session(id, kind, target, target_name, actor, state, progress, created, started, ended, params, result, '
             'error, log) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (f's{i}', genre, cible, nom, 'planificateur', etat, avance, t, t, fin, '{}', json.dumps(resultat or {}), erreur, lignes))
    session(1, 'sauvegarde', 'u3', 'web-01', 'réussie', 1080, 96, {'point_id': 'p3-0'}, None, [
        (0, 'VM web-01 (vm-103) sur esx-a-01.example.org, SLA Silver, dépôt depot-site-a'),
        (9, 'snapshot kastel-web-01 créé : cohérence système de fichiers ; méthode fsfreeze'),
        (14, 'Hard disk 1 : 80 Gio, 612 Mio modifiés depuis le point p3-1'),
        (71, 'Hard disk 1 : lus 612 Mio, nouveaux blocs 187, repris 425, nuls 0, stockés 143 Mio en 57 s'),
        (74, 'point p3-0 enregistré dans le dépôt (incrémental)'), (80, 'snapshot supprimé'),
        (81, 'index des fichiers du point…'), (88, 'volume LVM vg0/root (ext4) indexé'),
        (95, '48213 entrées indexées')])
    session(2, 'sauvegarde', 'u0', 'sql-erp-01', 'réussie', 1500, 210)
    session(3, 'test', 'u8', 'dc-01', 'réussie', 2 * H, 540)
    session(4, 'sauvegarde', 'u12', 'rec-web-01', 'échec', 3 * H, 12, None, ECHEC)
    session(5, 'sauvegarde', 'u6', 'app-erp-01', 'en cours', 60, 0, avance=0.62)
    for niveau, genre, cible, message in (('error', 'sauvegarde', 'rec-web-01', 'sauvegarde en échec : ' + ECHEC),
                                          ('warning', 'rpo', 'web-03', 'RPO dépassé : dernier point il y a 8 h (SLA Silver : 6 h)')):
        db.x('INSERT INTO alert(ts, level, kind, target, message) VALUES(?,?,?,?,?)', (int(now - 900), niveau, genre, cible, message))
    for k in range(3):
        for dossier, nom, taille in FICHIERS:
            db.x('INSERT INTO file_entry(point_id, vm_uuid, volume, path, name, size, mtime, mode, uid, gid, is_dir) VALUES(?,?,?,?,?,?,?,?,?,?,0)',
                 (f'p3-{k}', 'u3', 'LVM vg0/root', f'{dossier}/{nom}', nom, taille, int(now - 9 * 86400), 0o100640, 1000, 1000))
        db.x('UPDATE point SET indexed=1, files=48213 WHERE id=?', (f'p3-{k}',))
    # capacité des dépôts (aucun n'est monté sur cette machine)
    repos.mounted = lambda chemin: True
    repos.usage = lambda r: {'total': 8 << 40, 'free': 5 << 40} if r['id'] == 'r1' else {'total': 12 << 40, 'free': 9 << 40}


def dossier_etc() -> dict:
    noms = [('apt', 1), ('default', 1), ('nginx', 1), ('ssh', 1), ('systemd', 1), ('fstab', 0), ('hostname', 0), ('hosts', 0), ('resolv.conf', 0)]
    return {'volume': '2', 'path': '/etc', 'guest_root': '/', 'entries': [
        {'name': n, 'dir': bool(d), 'link': False, 'size': 4096 if d else 220 + 37 * i, 'mtime': int(time.time()) - 86400 * (3 + i),
         'mode': 'drwxr-xr-x' if d else '-rw-r--r--', 'uid': 0, 'gid': 0} for i, (n, d) in enumerate(noms)]}


def cocher(page):
    page.locator('.tbl tbody input[type=checkbox]').nth(2).check()
    page.wait_for_timeout(300)


def journal(page):
    page.locator('#main tr, #main .orow').filter(has_text='web-01').first.get_by_role('button').first.click()
    page.wait_for_selector('.modal')
    page.wait_for_timeout(700)


# (nom de l'image, route, action, page entière) ; thème et langue dans le nom : <écran>-<dark|light>-<fr|en>
PAGES = [
    ('dashboard-dark-en', 'dashboard', None, False), ('architecture-light-en', 'architecture', None, True),
    ('vm-detail-light-fr', 'vms', lambda p: base.ligne(p, 'web-01'), False),
    ('vm-detail-light-en', 'vms', lambda p: base.ligne(p, 'web-01'), False),
    ('sla-dark-en', 'slas', lambda p: base.ligne(p, 'Gold'), False),
    ('file-search-light-en', 'files?q=invoice*', None, False),
    ('point-browsing-dark-fr', 'explore?mid=demo&vol=2&path=/etc', cocher, False),
    ('session-log-light-en', 'sessions', journal, False), ('ports-dark-en', 'ports', None, True),
    ('immutable-dark-en', 'immuable', None, True), ('immutable-integrity-light-fr', 'immuable?t=integrite', None, True),
    ('about-light-fr', 'about', None, False),
]
# noms donnés par l'utilisateur, nom de la bibliothèque ; mention légale en anglais (« Logos »)
SAISIES = ('invoice', 'ksocle-immuable-app', 'Names and logos shown are trademarks')


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    remplir(time.time())
    retours.definir('refused', None, 'demo')        # sinon la fenêtre d'accord couvre la première page
    srv, url = base.serveur()
    ecarts = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for nom, route, action, entiere in PAGES:
            if SEULES and nom not in SEULES:
                continue
            theme, langue = nom.rsplit('-', 2)[1:]
            ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme, timezone_id='Europe/Paris',
                                locale='fr-FR' if langue == 'fr' else 'en-GB')
            ctx.add_init_script(f"try {{ localStorage.setItem('kastel.lang', '{langue}'); localStorage.removeItem('kastel.theme'); }} catch (e) {{}}")
            base.connecter(ctx, url)
            page = ctx.new_page()
            page.set_default_timeout(8000)
            page.on('console', lambda m, n=nom: ecarts.append((n, m.text)) if m.type == 'error' else None)
            page.on('pageerror', lambda e, n=nom: ecarts.append((n, str(e))))
            page.route('**/api/v1/mounts/demo', imm.repond(MONTAGE))
            page.route('**/api/v1/mounts/demo/ls?*', imm.repond(dossier_etc()))
            if route.startswith('immuable'):
                maj = dict(ctx.request.get(url + '/api/v1/updates').json(), immutable=True)
                imm.repondre(page, imm.socle(), langue)
                page.route('**/api/v1/updates', imm.repond(maj))
            page.goto(url + '/#/' + route)
            page.wait_for_load_state('networkidle')
            page.wait_for_timeout(1200)
            if action:
                action(page)
            ecarts += [(nom, d) for d in ecran.defauts(page, langue, SAISIES)]
            page.evaluate('window.scrollTo(0, 0)')
            page.screenshot(path=os.path.join(OUT, nom + '.png'), full_page=entiere)
            ctx.close()
        b.close()
    srv.should_exit = True
    for e in ecarts:
        print('ÉCART', *e, sep=' | ')
    print(f'{len(ecarts)} écart(s) ; captures dans {OUT}')
    return 1 if ecarts else 0


if __name__ == '__main__':
    sys.exit(main())

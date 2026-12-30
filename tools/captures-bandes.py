#!/usr/bin/env python3
"""Captures de la copie sur bandes LTO et des sites de reprise du PCA sans appliance : bandothèques (liste, formulaire,
cartouches, catalogue d'une cartouche, nouvelle étiquette), infrastructure de sauvegarde avec ses bandothèques,
éditeur de niveau avec la copie sur bande, schéma de reprise d'une VM et ses copies sur bande (restauration depuis la
bande), sites de reprise du PCA (correspondances, second vCenter, mandataires par vCenter), en thème clair et sombre,
français et anglais. Reprend la base simulée de tools/captures-continuite.py (même vCenter, mêmes VM, mêmes
répliques) et y ajoute deux bandothèques, leurs cartouches, des copies cataloguées, un second vCenter, un site de
reprise et son mandataire.

Aucun vCenter, aucune bibliothèque de bandes, aucune commande système réelle : KASTEL_SIMULATION=1, aucun
planificateur, inventaire des vCenter simulé en mémoire. Données d'exemple seulement (adresses de documentation
RFC 5737, noms example.test / example.org).

Usage : python3 tools/captures-bandes.py   (Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-reprise-bandes)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import importlib.util
import json
import os
import secrets
import socket
import sys
import time

os.environ.setdefault('KASTEL_CAPTURES', os.path.expanduser('~/captures/kastel-reprise-bandes'))
_spec = importlib.util.spec_from_file_location('captures_continuite', os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'captures-continuite.py'))
cont = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cont)   # base jetable, environnement simulé, données de la continuité
base = cont.base

from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import bandes, db, pca, reprise as rp, retours  # noqa: E402

OUT = base.OUT
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
H, J = 3600, 86400
TO = 1 << 40


def remplir_bandes(now: float) -> dict:
    """Deux bandothèques (iSCSI et locale), leurs cartouches et des copies cataloguées ; niveaux avec copie sur bande."""
    bandes.init()
    lid = bandes.creer({'name': 'vtl-site-a', 'transport': 'iscsi', 'portal': 'vtl.example.test', 'port': 3260,
                        'target_iqn': 'iqn.2026-01.test.example:vtl-site-a', 'chap_user': 'kastel-01',
                        'chap_secret': secrets.token_urlsafe(18), 'chap_in_user': 'vtl-site-a',
                        'chap_in_secret': secrets.token_urlsafe(18), 'block_size': 262144, 'vault': 'manuel',
                        'vault_name': 'coffre-site-b', 'verify_after_write': True, 'recycle': True}, 'demo')
    loc = bandes.creer({'name': 'robot-salle-2', 'transport': 'local', 'changer': '/dev/sg3',
                        'drives': [{'nst': '/dev/nst0', 'sg': '/dev/sg4'}, {'nst': '/dev/nst1', 'sg': '/dev/sg5'}],
                        'block_size': 524288, 'vault': 'apres-ecriture', 'vault_name': 'coffre-externe'}, 'demo')
    for x, (dr, sl, ie) in ((lid, (2, 24, 4)), (loc, (2, 10, 2))):
        db.x('UPDATE tape_library SET probe=? WHERE id=?', (json.dumps({'ok': True, 'at': int(now - 40 * 60), 'drives': dr,
                                                                       'slots': sl, 'ie_slots': ie, 'without_barcode': 0}), x))
    cap8, cap9 = bandes.CAPACITES['8'], bandes.CAPACITES['9']
    # (code, lieu, case, lecteur, état, classe, octets, échéance en jours, coffre)
    cartes = [('KA0001L8', 'slot', 1, None, 'en service', 'hebdo', int(cap8 * .62), 26, None),
              ('KA0002L8', 'slot', 2, None, 'pleine', 'hebdo', int(cap8 * .97), 12, None),
              ('KA0003L8', 'drive', 3, 0, 'en service', 'mensuel', int(cap8 * .31), 330, None),
              ('KA0004LY', 'slot', 4, None, 'en service', 'annuel', int(cap8 * .18), 2540, None),
              ('KA0005LY', 'coffre', None, None, 'pleine', 'annuel', int(cap8 * .99), 2210, 'coffre-site-b'),
              ('KA0006L8', 'coffre', None, None, 'pleine', 'mensuel', int(cap8 * .96), 300, 'coffre-site-b'),
              ('KA0007L8', 'vers-coffre', 25, None, 'en service', 'mensuel', int(cap8 * .44), 360, 'coffre-site-b'),
              ('KA0008L8', 'slot', 5, None, 'vierge', None, 0, None, None),
              ('KA0009L8', 'slot', 6, None, 'vierge', None, 0, None, None),
              ('KA0010L9', 'slot', 7, None, 'inconnue', None, 0, None, None),
              ('KA0011LZ', 'slot', 8, None, 'vierge', None, 0, None, None),
              ('CLN001L1', 'slot', 24, None, 'nettoyage', None, 0, None, None)]
    for code, lieu, case, lect, etat, classe, octets, ech, coffre in cartes:
        t = bandes.type_code_barres(code)
        cap = cap9 if t['generation'] == '9' else cap8 if t['generation'] else None
        db.x('INSERT INTO tape_cartridge(barcode, library_id, location, slot, drive, state, worm, generation, pool, '
             'labelled_at, files, bytes, capacity, expires, vault, vaulted_at, seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (code, lid, lieu, case, lect, etat, int(t['worm']), t['generation'], classe,
              int(now - 90 * J) if etat in ('en service', 'pleine') else None, 0, octets, cap,
              int(now + ech * J) if ech else None, coffre, int(now - 20 * J) if lieu == 'coffre' else None, int(now - 40 * 60)))
    for code, case, etat, err in (('KB0001L7', 1, 'en service', None), ('KB0002L7', 2, 'étrangère', 'cartouche étrangère (pas d\'étiquette kastel au début)'),
                                  ('KB0003L7', 3, 'vierge', None)):
        db.x('INSERT INTO tape_cartridge(barcode, library_id, location, slot, state, generation, capacity, bytes, error, seen) '
             'VALUES(?,?,?,?,?,?,?,?,?,?)', (code, loc, 'slot', case, etat, '7', bandes.CAPACITES['7'],
                                            (1 << 40) if etat == 'en service' else 0, err, int(now - 3 * H)))
    # copies cataloguées : sql-erp-01 (u0), sql-erp-02 (u1), dc-01 (u8)
    k, rang = 0, {}   # rang : numéro de fichier sur chaque cartouche (1, 2, 3…)
    for u, nom in (('u0', 'sql-erp-01'), ('u1', 'sql-erp-02'), ('u8', 'dc-01')):
        for j, (code, gfs, age_j, garde_j, verif) in enumerate((
                ('KA0001L8', 'hebdo', 2, 26, 1), ('KA0001L8', 'hebdo', 9, 19, 1), ('KA0002L8', 'hebdo', 16, 12, None),
                ('KA0003L8', 'mensuel', 30, 335, 1), ('KA0006L8', 'mensuel', 61, 304, 1), ('KA0004LY', 'annuel', 180, 2375, 1),
                ('KA0005LY', 'annuel', 545, 2010, 1))):
            rang[code] = rang.get(code, 0) + 1
            db.x('INSERT INTO tape_file(id, library_id, barcode, file_no, point_id, vm_uuid, vm_name, repository_id, repo_uuid, '
                 'level, gfs, written, keep_until, bytes, files, state, verified_at, verify_ok) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 (f'tf{k}', lid, code, rang[code], f'p{u[1:]}-{j}', u, nom, 'r1', 'uuid-depot-site-a', 'gold', gfs,
                  int(now - age_j * J - 3 * H), int(now + garde_j * J), (46 << 30) if gfs == 'annuel' else (42 << 30), 1840,
                  'écrite', int(now - (age_j - 1) * J) if verif else None, verif))
            k += 1
    for code in ('KA0001L8', 'KA0002L8', 'KA0003L8', 'KA0004LY', 'KA0005LY', 'KA0006L8', 'KA0007L8'):
        n = db.one('SELECT COUNT(*) n FROM tape_file WHERE library_id=? AND barcode=?', (lid, code))['n']
        db.x('UPDATE tape_cartridge SET files=? WHERE library_id=? AND barcode=?', (n or 2, lid, code))
    # niveaux : la copie sur bande s'ajoute aux valeurs déjà posées (dépôt, destination hors site)
    for n, pol in (('silver', {'tape_weekly_keep': 4, 'tape_monthly_keep': 12, 'tape_yearly_keep': 0}),
                   ('gold', {'tape_weekly_keep': 4, 'tape_monthly_keep': 12, 'tape_yearly_keep': 7}),
                   ('platinum', {'tape_weekly_keep': 4, 'tape_monthly_keep': 12, 'tape_yearly_keep': 10, 'tape_worm': True})):
        rp.modifier_niveau(n, {**rp.niveaux()[n], 'tape_library_id': lid, 'tape_weekday': 4, **pol}, 'demo')
    return {'lib': lid, 'local': loc}


def remplir_sites(now: float) -> None:
    """Second vCenter (site B), un site de reprise avec ses correspondances, son mandataire et une réplique."""
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v2', 'vcenter-b.example.test', "
         "'svc-kastel', ?, 3)", (':'.join(['CD'] * 32),))
    for moid, path, kind in (('group-d9', 'DC2', 'datacenter'), ('group-v90', 'DC2/Reprise', 'folder'),
                             ('group-v91', 'DC2/Reprise/SQL', 'folder'), ('group-v92', 'DC2/Reprise/Annuaire', 'folder')):
        db.x('INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES(?,?,?,?,?)', ('v2', moid, path, kind, 1))
    pca.poser_mandataire({'vm_moid': 'vm-4100', 'host': '198.51.100.70', 'port': 22, 'username': 'kastel-repli',
                          'host_key': cont.CLE_B, 'vcenter_id': 'v2'}, 'demo')
    s = pca.poser_site({'name': 'site-b-reprise', 'source_vcenter_id': 'v1', 'target_vcenter_id': 'v2',
                        'host': 'esx-b-01.example.org', 'datastore': 'ds-site-b', 'folder': 'DC2/Reprise',
                        'network': 'prod-site-b', 'test_network': 'pca-test-isole', 'test_network_isolated': True,
                        'suffix': '-pca', 'maps': {
                            'networks': {'prod-sql': 'prod-site-b', 'prod-web': 'dmz-site-b', 'admin': 'admin-site-b'},
                            'datastores': {'ds-site-a': 'ds-site-b', 'ds-site-a-ssd': 'ds-site-b-ssd'},
                            'folders': {'DC1/Production/SQL': 'DC2/Reprise/SQL', 'DC1/Infrastructure': 'DC2/Reprise/Annuaire'},
                            'pools': {}}}, 'demo')
    pca.poser_site({'name': 'salle-2-meme-vcenter', 'source_vcenter_id': 'v1', 'target_vcenter_id': 'v1',
                    'host': 'esx-b-02.example.org', 'datastore': 'ds-site-b-ssd', 'network': 'prod-site-b',
                    'suffix': '-s2', 'maps': {'networks': {'prod-sql': 'prod-site-b'}}}, 'demo')
    pca.demander('u2', {'site_id': s['id']}, 'mandataire', 'demo')
    db.x("UPDATE pca_replica SET state='synchro', last_sync=?, last_sync_ok=1, replica_name='sql-paie-01-pca', "
         "replica_moid='vm-4120', disks=?, last_bytes=?, replica_locked=1 WHERE vm_uuid='u2'",
         (int(now - 7 * 60), json.dumps([{}, {}]), 220 << 20))
    rp.modifier_vm('u2', {'pca': True}, 'demo')


def large(page):
    # le schéma déborde d'une fenêtre de 1440 px : capture dans une fenêtre assez large pour le montrer entier
    page.set_viewport_size({'width': 2100, 'height': 900})
    page.wait_for_timeout(800)


def ligne(page, texte):
    page.locator('.orow', has_text=texte).first.click()
    page.wait_for_timeout(800)


def bouton(nom_fr, nom_en, n=0):
    def run(page):
        b = page.get_by_role('button', name=nom_fr)
        (b if b.count() else page.get_by_role('button', name=nom_en)).nth(n).click()
        page.wait_for_timeout(1000)
    return run


def formulaire(page):
    ligne(page, 'vtl-site-a')
    bouton('Modifier', 'Edit')(page)
    page.locator('.modal details.adv summary').first.click()
    page.wait_for_timeout(300)


def cartouches(page):
    for code in ('KA0008L8', 'KA0009L8'):
        page.get_by_label(f'Choisir {code}').or_(page.get_by_label(f'Choose {code}')).first.check()
    page.wait_for_timeout(300)


def catalogue(page):
    page.get_by_role('button', name='Copies sur KA0001L8').or_(page.get_by_role('button', name='Copies on KA0001L8')).first.click()
    page.wait_for_timeout(900)


def etiquette(page):
    page.get_by_role('button', name='Nouvelle étiquette pour KA0009L8').or_(page.get_by_role('button', name='New label for KA0009L8')).first.click()
    page.wait_for_timeout(500)
    page.locator('.modal input.mono').fill('KA0009L8')


def niveau(page):
    page.locator('.level-card', has_text='Gold').get_by_role('button').first.click()
    page.wait_for_timeout(900)
    lbl = page.locator('.modal .label-upper', has_text='Copie sur bandes LTO').or_(page.locator('.modal .label-upper', has_text='Copy to LTO tapes')).first
    lbl.evaluate('e => e.scrollIntoView({block: "start"})')
    page.wait_for_timeout(300)


def vm_panneau(page):
    ligne(page, 'sql-erp-01')
    page.wait_for_selector('.reprise-lists')
    page.wait_for_timeout(1200)
    page.locator('.detail-section', has_text='Copies sur bande').or_(page.locator('.detail-section', has_text='Copies on tape')).last.locator('h4').evaluate('e => e.scrollIntoView({block: "center"})')
    page.wait_for_timeout(300)


def vm_schema(page):
    ligne(page, 'sql-erp-01')
    page.wait_for_selector('.reprise-lists')
    bouton('Schéma de reprise', 'Recovery diagram')(page)
    page.wait_for_selector('.modal .reprise-schema svg')
    page.wait_for_timeout(400)


def vm_restaurer(page):
    vm_panneau(page)
    page.get_by_role('button', name='Restaurer depuis la bande…').or_(page.get_by_role('button', name='Restore from tape…')).first.click()
    page.wait_for_timeout(700)


def site(page):
    page.locator('tr', has_text='site-b-reprise').get_by_role('button', name='Modifier').or_(
        page.locator('tr', has_text='site-b-reprise').get_by_role('button', name='Edit')).first.click()
    page.wait_for_timeout(1500)
    page.locator('.modal .panes-bar .chip').nth(1).click()
    page.wait_for_timeout(300)


def site_general(page):
    page.locator('tr', has_text='site-b-reprise').get_by_role('button', name='Modifier').or_(
        page.locator('tr', has_text='site-b-reprise').get_by_role('button', name='Edit')).first.click()
    page.wait_for_timeout(1500)


def cible_site(page):
    ligne(page, 'web-01')
    bouton('Définir la cible…', 'Set the target…')(page)
    page.wait_for_timeout(1500)


# (nom, route, action, page pleine hauteur)
PAGES = [
    ('infrastructure-bandes', 'infrastructure', large, True),
    ('bandotheques', 'bandes?sel=b%3A{lib}', None, True),
    ('bandotheque-formulaire', 'bandes', formulaire, False),
    ('cartouches', 'bandes?lib={lib}', cartouches, True),
    ('cartouche-catalogue', 'bandes?lib={lib}', catalogue, False),
    ('cartouche-etiquette', 'bandes?lib={lib}', etiquette, False),
    ('niveau-bandes', 'niveaux', niveau, False),
    ('vm-schema-bandes', 'vms', vm_schema, False),
    ('vm-copies-bande', 'vms', vm_panneau, False),
    ('vm-restaurer-bande', 'vms', vm_restaurer, False),
    ('pca-sites', 'pca', None, True),
    ('pca-site-correspondances', 'pca', site, False),
    ('pca-site-general', 'pca', site_general, False),
    ('pca-cible-site', 'pca', cible_site, False),
]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    now = time.time()
    base.remplir(now)
    cont.remplir_continuite(now)
    ids = remplir_bandes(now)
    remplir_sites(now)
    retours.definir('refused', None, 'demo')   # fenêtre d'accord des retours de compatibilité : déjà répondue
    from kastel import vsphere
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = base.serveur()
    vsphere.Conn = cont.Vcenter
    bandes.nom_initiateur = lambda: 'iqn.2005-03.org.open-iscsi:0a1b2c3d4e5f'   # nom d'exemple fixe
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
                page.on('console', lambda m, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], m.text)) if m.type == 'error' else None)
                page.on('pageerror', lambda e, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], str(e))))
                for name, route, action, full in PAGES:
                    if SEULES and name not in SEULES:
                        continue
                    cur['name'] = name
                    page.goto(url + '/#/' + route.format(**ids))
                    page.wait_for_load_state('networkidle')
                    page.wait_for_timeout(1200)
                    if action:
                        try:
                            action(page)
                        except Exception as ex:  # capture quand même, l'erreur est comptée
                            errors.append((lang, theme, name, 'action : ' + str(ex).splitlines()[0]))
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

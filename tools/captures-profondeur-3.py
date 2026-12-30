#!/usr/bin/env python3
"""Captures des identifiants invités par VM et des journaux SQL Server (0.6.4) sans appliance : page Comptes invités
(liste, modification d'un groupe explicite, test), panneau d'une VM (identifiant invité, compte partagé du SLA, bloc
SQL Server), restauration SQL à une heure précise (aperçu, remplacement), onglet Reprise › Journaux SQL, formulaire
du SLA (onglets Cohérence et SQL, Comptes invités) et niveaux de service, en thème clair et sombre, français et
anglais. Reprend la base simulée de tools/captures-reprise.py (même vCenter, mêmes VM) et y ajoute des identifiants,
des bases SQL, des chaînes de journaux et leurs sauvegardes.

Aucun vCenter, aucune VM, aucune instance SQL, aucune commande réelle : KASTEL_SIMULATION=1, aucun planificateur ;
aucun test de compte ni aucune restauration n'est lancé (seul l'aperçu, calculé sur le catalogue simulé).
Données d'exemple seulement (noms example.org, mots de passe d'exemple).

Usage : python3 tools/captures-profondeur-3.py   (Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-profondeur-3)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import importlib.util
import json
import os
import socket
import sys
import time

os.environ.setdefault('KASTEL_CAPTURES', os.path.expanduser('~/captures/kastel-profondeur-3'))
_spec = importlib.util.spec_from_file_location('captures_reprise', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                                 'captures-reprise.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)   # fixe l'environnement simulé (base jetable) et importe kastel

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'i18n'))
import ecran  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import comptes_invites as ci, db, retours, sqllogs  # noqa: E402

OUT = base.OUT
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
SAISIES = ('recovery model SIMPLE',)      # texte de SQL Server, en anglais dans les deux langues
H, J, M = 3600, 86400, 60


def remplir_invites(now: float) -> None:
    ci.init()
    tous = ['scripts', 'vss', 'sql', 'reip']
    g1 = ci.creer({'name': 'sql-erp-01', 'os_kind': 'windows', 'username': '.\\svc-kastel', 'password': 'exemple-mdp-01',
                   'usages': tous, 'description': 'MSSQLSERVER, sysadmin', 'vm_uuids': ['u0']}, 'demo')
    g2 = ci.creer({'name': 'sql-erp-02', 'os_kind': 'windows', 'username': '.\\svc-kastel', 'password': 'exemple-mdp-02',
                   'usages': tous, 'vm_uuids': ['u1']}, 'demo')
    ci.creer({'name': 'web-nginx', 'os_kind': 'linux', 'username': 'kastel', 'password': 'exemple-mdp-03',
              'usages': ['scripts', 'reip'], 'description': 'web-01, web-02, web-03 (nginx)', 'vm_uuids': ['u3', 'u4', 'u5']}, 'demo')
    g4 = ci.creer({'name': 'dc-01', 'os_kind': 'windows', 'username': 'DC-01\\kastel-vss', 'password': 'exemple-mdp-04',
                   'usages': ['scripts', 'vss'], 'vm_uuids': ['u8']}, 'demo')
    for cid, ok, det, at in ((g1, 1, 'sql-erp-01 : compte accepté par la VM', now - 3 * H),
                             (g2, 0, 'sql-erp-02 : compte refusé par la VM', now - 26 * H),
                             (g4, 1, 'dc-01 : compte accepté par la VM', now - 2 * J)):
        db.x('UPDATE guest_credential SET last_test=?, last_test_ok=?, last_test_detail=? WHERE id=?', (int(at), ok, det, cid))
    # compte partagé du SLA Silver (app-erp-01, app-erp-02… sans identifiant propre)
    s = db.one("SELECT * FROM sla WHERE name='Silver'")
    gp = json.loads(s['guest_processing'] or '{}')
    gp.update(guest_user_linux='kastel', guest_shared=True)
    db.x('UPDATE sla SET guest_processing=? WHERE id=?', (json.dumps(gp), s['id']))


def remplir_sql(now: float) -> None:
    sqllogs.init()
    lsn = [10_000_000_000]

    def suite(n=7_000_000):
        a = lsn[0]
        lsn[0] += n
        return str(a), str(lsn[0])

    def chaine(vm, inst, base_, debut, fin, pas=15 * M, taille=(9 << 20)):
        cid = 'c' + db.new_id()
        db.x("INSERT INTO sql_chain(id, vm_uuid, instance, database, repository_id, started, ended, state, created) "
             "VALUES(?,?,?,?,?,?,?,?,?)", (cid, vm, inst, base_, 'r1', int(debut), int(fin), 'active' if fin > now - H else 'close', int(debut)))
        a, b = suite(40_000_000)
        db.x('INSERT INTO sql_backup(id, chain_id, vm_uuid, instance, database, kind, copy_only, first_lsn, last_lsn, '
             'database_backup_lsn, started, finished, tz_minutes, bytes, parts, repository_id, created) '
             'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             ('b' + db.new_id(), cid, vm, inst, base_, 'base', 0, a, b, a, int(debut - 600), int(debut), 60, 14 << 30, '[]', 'r1', int(debut)))
        t = debut + pas
        while t <= fin:
            a, b = suite()
            db.x('INSERT INTO sql_backup(id, chain_id, vm_uuid, instance, database, kind, copy_only, first_lsn, last_lsn, '
                 'database_backup_lsn, started, finished, tz_minutes, bytes, parts, repository_id, created) '
                 'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 ('b' + db.new_id(), cid, vm, inst, base_, 'journal', 0, a, b, None, int(t - 20), int(t), 60, taille, '[]', 'r1', int(t)))
            t += pas

    fin = now - 4 * M
    # sql-erp-01 : deux chaînes de la base ERP (base complète hebdomadaire), PAIE en journaux, ARCHIVES d'un autre outil
    chaine('u0', 'MSSQLSERVER', 'ERP', now - 9 * J, now - 2 * J - 2 * H)
    chaine('u0', 'MSSQLSERVER', 'ERP', now - 2 * J, fin)
    chaine('u0', 'MSSQLSERVER', 'PAIE', now - 3 * J, fin, taille=2 << 20)
    etats = [('u0', 'MSSQLSERVER', 'ERP', 'FULL', 'journal', 'journal', None),
             ('u0', 'MSSQLSERVER', 'PAIE', 'FULL', 'journal', 'journal', None),
             ('u0', 'MSSQLSERVER', 'ARCHIVES', 'FULL', 'aucune', 'journaux sauvegardés par un autre outil : MAINT-ARCHIVES (SQL Server Agent)',
              'MAINT-ARCHIVES (SQL Server Agent)'),
             ('u0', 'MSSQLSERVER', 'OUTILS', 'SIMPLE', 'aucune', 'mode de récupération SIMPLE : aucun journal à sauvegarder', None),
             ('u1', 'MSSQLSERVER', 'ERP', 'FULL', 'base', 'première base de la chaîne kastel', None)]
    for vm, inst, b, rec, dec, raison, autre in etats:
        db.x('INSERT INTO sql_state(vm_uuid, instance, database, recovery, decision, reason, last_run, last_ok, foreign_tool) '
             'VALUES(?,?,?,?,?,?,?,?,?)', (vm, inst, b, rec, dec, raison, int(fin), 1, autre))
    db.x('INSERT INTO sql_vm(vm_uuid, last_run, last_ok, last_error, server) VALUES(?,?,?,?,?)', ('u0', int(fin), 1, None, 'SQL-ERP-01'))
    db.x('INSERT INTO sql_vm(vm_uuid, last_run, last_ok, last_error, server) VALUES(?,?,?,?,?)',
         ('u1', int(now - 47 * M), 0, 'VM éteinte ou VMware Tools arrêtés', 'SQL-ERP-02'))


def bouton(nom_fr, nom_en, n=0, dans='body'):
    def run(page):
        zone = page.locator(dans)
        b = zone.get_by_role('button', name=nom_fr, exact=True)
        (b if b.count() else zone.get_by_role('button', name=nom_en, exact=True)).nth(n).click()
        page.wait_for_timeout(900)
    return run


def onglet(page, fr, en):
    t = page.locator('.modal .panes-bar .chip', has_text=fr)
    (t if t.count() else page.locator('.modal .panes-bar .chip', has_text=en)).first.click()
    page.wait_for_timeout(300)


def section(page, fr, en):
    s = page.locator('.detail-body .detail-section', has=page.locator('h4', has_text=fr))
    if not s.count():
        s = page.locator('.detail-body .detail-section', has=page.locator('h4', has_text=en))
    s.first.scroll_into_view_if_needed()
    page.evaluate('window.scrollBy(0, -70)')
    page.wait_for_timeout(300)


def vm(page, nom):
    base.ligne(page, nom)
    page.wait_for_selector('.gc-vm-sys', timeout=8000)
    page.wait_for_timeout(700)


def edition_groupe(page):
    page.locator('tr', has_text='web-nginx').get_by_role('button').nth(1).click()
    page.wait_for_selector('.modal .gc-pick')
    page.wait_for_timeout(600)
    page.locator('.modal .modal-body').evaluate('e => e.scrollBy(0, 400)')
    page.wait_for_timeout(200)


def test_compte(page):
    page.locator('tr', has_text='sql-erp-01').get_by_role('button').first.click()
    page.wait_for_selector('.modal .gc-tests')
    page.wait_for_timeout(300)


def vm_identifiant(page):
    vm(page, 'sql-erp-01')
    section(page, 'Identifiant invité', 'Guest credential')


def vm_sql(page):
    vm(page, 'sql-erp-01')
    page.wait_for_selector('.sql-db')
    section(page, 'SQL Server', 'SQL Server')
    page.locator('.sql-db', has_text='ARCHIVES').first.scroll_into_view_if_needed()
    page.wait_for_timeout(300)


def vm_partage(page):
    vm(page, 'app-erp-01')
    section(page, 'Identifiant invité', 'Guest credential')


def restaurer(page, remplacer=False):
    vm(page, 'sql-erp-01')
    page.wait_for_selector('.sql-db')
    page.locator('.sql-db', has_text='ERP').first.get_by_role('button').first.click()
    page.wait_for_selector('.modal .sql-wins-box')
    page.wait_for_timeout(400)
    if remplacer:
        page.locator('.modal .choice').nth(1).click()
        page.wait_for_timeout(300)
    bouton('Aperçu', 'Preview', dans='.modal')(page)
    page.wait_for_selector('.modal .sql-plan .summary')
    if remplacer:
        page.locator('.modal').get_by_role('textbox').last.scroll_into_view_if_needed()
        page.locator('.modal .modal-body').evaluate('e => e.scrollBy(0, 600)')
    page.wait_for_timeout(300)


def sla(page, nom, fr, en):
    base.ligne(page, nom)
    bouton('Modifier', 'Edit', dans='.detail-foot')(page)
    page.wait_for_selector('.modal .panes-bar')
    onglet(page, fr, en)


def sla_sql(page):
    sla(page, 'Gold', 'Cohérence et SQL', 'Consistency and SQL')
    page.locator('.modal .modal-body').evaluate('e => e.scrollBy(0, 220)')
    page.wait_for_timeout(200)


def niveau_gold(page):
    page.locator('.level-card', has_text='Gold').get_by_role('button').first.click()
    page.wait_for_selector('.modal')
    page.wait_for_timeout(500)
    page.locator('.modal .modal-body').evaluate('e => e.scrollBy(0, 120)')
    page.wait_for_timeout(200)


# (nom, route, action, page pleine hauteur)
PAGES = [
    ('comptes-invites', 'comptes-invites', None, True),
    ('comptes-invites-groupe', 'comptes-invites', edition_groupe, False),
    ('comptes-invites-tester', 'comptes-invites', test_compte, False),
    ('vm-identifiant-invite', 'vms', vm_identifiant, False),
    ('vm-compte-partage-sla', 'vms', vm_partage, False),
    ('vm-sql', 'vms', vm_sql, False),
    ('sql-restaurer-nouvelle-base', 'vms', lambda p: restaurer(p), False),
    ('sql-restaurer-remplacer', 'vms', lambda p: restaurer(p, True), False),
    ('reprise-journaux-sql', 'sql', lambda p: base.ligne(p, 'sql-erp-01'), True),
    ('sla-coherence-sql', 'slas', sla_sql, False),
    ('sla-comptes-invites', 'slas', lambda p: sla(p, 'Silver', 'Comptes invités', 'Guest accounts'), False),
    ('niveaux-sql', 'niveaux', None, True),
    ('niveau-gold-sql', 'niveaux', niveau_gold, False),
]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    now = time.time()
    base.remplir(now)
    remplir_invites(now)
    remplir_sql(now)
    retours.definir('refused', None, 'demo')        # sinon la fenêtre d'accord couvre la première page
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = base.serveur()
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for lang in ('fr', 'en'):
            for theme in ('dark', 'light'):
                ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme, timezone_id='Europe/Paris',
                                    locale='fr-FR' if lang == 'fr' else 'en-GB')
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
                    errors += [(lang, theme, name, d) for d in ecran.defauts(page, lang, SAISIES)]
                    page.screenshot(path=os.path.join(OUT, f'{name}-{theme}-{lang}.png'), full_page=full)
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

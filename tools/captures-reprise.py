#!/usr/bin/env python3
"""Captures du module Reprise (0.6.2) sans appliance : serveur kastel lancé en local sur une base jetable remplie de
données simulées (un vCenter, deux dépôts, une vingtaine de VM réparties dans des dossiers, des points, des niveaux,
une exception, une fenêtre d'interdiction, deux plans), puis Playwright (Chromium) : vue par dossier, niveaux, plans,
attribution d'un niveau, schéma de reprise d'une VM, rapport PRA/PCA, en thème clair et sombre, français et anglais.
Aucun vCenter, aucune VM, aucune commande système réelle (KASTEL_SIMULATION=1, aucun planificateur).

Usage : python3 tools/captures-reprise.py   (avec le Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-reprise)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

TRAVAIL = tempfile.mkdtemp(prefix='kastel-captures-reprise-', dir=os.environ.get('KASTEL_TEST_DIR', '/var/tmp'))
os.environ.update(KASTEL_VAR=os.path.join(TRAVAIL, 'var'), KASTEL_ETC=os.path.join(TRAVAIL, 'etc'),
                  KASTEL_SIMULATION='1', KASTEL_NO_WORKERS='1')
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'server'))

import uvicorn  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import retours, auth, config, db, reprise as rp  # noqa: E402

OUT = os.path.expanduser(os.environ.get('KASTEL_CAPTURES', '~/captures/kastel-reprise'))
H, J = 3600, 86400


def remplir(now: float) -> None:
    """Données simulées : adresses de documentation (RFC 5737), noms d'exemple."""
    os.makedirs(os.path.dirname(config.DB), exist_ok=True)
    db.init()
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot-site-a', 'nfs', "
         "'192.0.2.40', '/srv/depot', 1)")
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r2', 'coffre-site-b', 'nfs', "
         "'198.51.100.40', '/srv/coffre', 2)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', 'vcenter.example.org', "
         "'svc-kastel', ?, 1)", (':'.join(['AB'] * 32),))
    dossiers = {'group-d1': ('DC1', 'datacenter'), 'group-v1': ('DC1/Production', 'folder'),
                'group-v2': ('DC1/Production/SQL', 'folder'), 'group-v3': ('DC1/Production/Web', 'folder'),
                'group-v4': ('DC1/Infrastructure', 'folder'), 'group-v5': ('DC1/Recette', 'folder')}
    for moid, (path, kind) in dossiers.items():
        db.x('INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES(?,?,?,?,?)', ('v1', moid, path, kind, 1))
    vms = [('sql-erp-01', 'group-v2'), ('sql-erp-02', 'group-v2'), ('sql-paie-01', 'group-v2'),
           ('web-01', 'group-v3'), ('web-02', 'group-v3'), ('web-03', 'group-v3'), ('app-erp-01', 'group-v1'),
           ('app-erp-02', 'group-v1'), ('dc-01', 'group-v4'), ('dc-02', 'group-v4'), ('dns-01', 'group-v4'),
           ('pki-01', 'group-v4'), ('rec-web-01', 'group-v5'), ('rec-sql-01', 'group-v5'), ('rec-app-01', 'group-v5')]
    for i, (nom, d) in enumerate(vms):
        db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, host, folder, power, guest_os, seen) '
             'VALUES(?,?,?,?,?,?,?,?,?)',
             (f'u{i}', 'v1', f'vm-{100 + i}', nom, 'esx-a-0%d.example.org' % (1 + i % 3), d, 'poweredOn',
              'Windows Server 2025' if 'sql' in nom or 'dc' in nom else 'Debian 13', 1))
    for n in ('bronze', 'silver', 'gold'):
        rp.modifier_niveau(n, {'repository_id': 'r1', 'offsite_repository_id': 'r2'}, 'demo')
    niveaux = {'sql-erp-01': 'gold', 'sql-erp-02': 'gold', 'sql-paie-01': 'gold', 'app-erp-01': 'silver',
               'app-erp-02': 'silver', 'web-01': 'silver', 'web-02': 'silver', 'web-03': 'silver', 'dc-01': 'gold',
               'dc-02': 'gold', 'dns-01': 'silver', 'pki-01': 'bronze', 'rec-web-01': 'bronze', 'rec-sql-01': 'bronze'}
    for i, (nom, _) in enumerate(vms):
        niv = niveaux.get(nom)
        if not niv:
            continue
        sid = rp.assurer_sla(niv, 'demo')
        db.x("UPDATE vm SET sla_id=?, sla_source=? WHERE uuid=?", (sid, 'dossier DC1/Production' if 'erp' in nom else
                                                                    'VM', f'u{i}'))
        freq = rp.niveaux()[niv]['frequency_hours']
        for k in range(12):
            t = now - (k * freq + 0.3) * H - (8 * H if nom == 'web-03' else 0)
            ver = 'vérifié' if k == 2 and nom not in ('pki-01', 'rec-sql-01') else 'non vérifié'
            db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, bytes_read, '
                 'bytes_stored, provisioned, verified, verified_at, verify_detail, manifest) '
                 'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 (f'p{i}-{k}', f'u{i}', nom, 'r1', int(t), 'complet' if k == 11 else 'incrémental', 'applicative',
                  3 << 30, (40 << 30) if k == 11 else (600 << 20), 80 << 30, ver,
                  int(now - 2 * H) if ver == 'vérifié' else None,
                  json.dumps({'total_s': 540}) if ver == 'vérifié' else None, '{}'))
        if niv != 'bronze' and nom not in ('web-02', 'dns-01'):
            db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, bytes_read, '
                 'bytes_stored, provisioned, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                 (f'o{i}', f'u{i}', nom, 'r2', int(now - 10 * H), 'incrémental', 'applicative', 1 << 30, 500 << 20,
                  80 << 30, '{}'))
    rp.modifier_vm('u0', {'pca_target': {'host': 'esx-b-01.example.org', 'datastore': 'ds-site-b'}}, 'demo')
    rp.modifier_vm('u5', {'exception': {'level': 'bronze', 'reason': 'migration de la baie de stockage',
                                        'until': int(now + 20 * J)}}, 'demo', now)
    db.set_setting('reprise_interdictions', rp.valider_interdictions([
        {'name': 'paie', 'days': [0, 1, 2, 3, 4], 'start': '22:00', 'end': '02:00', 'levels': ['silver', 'bronze']}]))
    pid = rp.creer_plan({'name': 'ERP', 'description': 'Application ERP : bases, serveurs applicatifs puis web',
                         'test_every_days': 7, 'target': {'host': 'esx-b-01.example.org', 'network': 'pra-isole'},
                         'steps': [{'vm_uuid': 'u0', 'order': 1}, {'vm_uuid': 'u1', 'order': 1},
                                   {'vm_uuid': 'u6', 'order': 2, 'delay_s': 60, 'depends_on': ['u0', 'u1']},
                                   {'vm_uuid': 'u7', 'order': 2, 'delay_s': 60, 'depends_on': ['u0']},
                                   {'vm_uuid': 'u3', 'order': 3, 'depends_on': ['u6'],
                                    'ip': {'address': '203.0.113.21', 'prefix': 24, 'gateway': '203.0.113.254',
                                           'dns': ['203.0.113.10']}}]}, 'demo')
    db.x('UPDATE reprise_plan SET last_test=?, last_test_ok=1, last_rto_s=2460 WHERE id=?', (int(now - 3 * J), pid))
    rp.creer_plan({'name': 'Annuaire', 'description': 'Contrôleurs de domaine et DNS',
                   'steps': [{'vm_uuid': 'u8', 'order': 1}, {'vm_uuid': 'u10', 'order': 2, 'depends_on': ['u8']}]},
                  'demo')
    rp.appliquer_exceptions('demo', now)


class FauxVcenter:
    """vCenter simulé pour les listes de la fenêtre « Attribuer un niveau » : dossiers relevés en base, aucune
    connexion."""
    content = SimpleNamespace(extensionManager=SimpleNamespace(FindExtension=lambda cle: None))   # plugin non enregistré

    def __init__(self, vc):
        self.vc = vc

    def folders(self):
        return [{'moid': f['moid'], 'path': f['path'], 'kind': f['kind']}
                for f in db.q('SELECT * FROM vm_folder WHERE vcenter_id=? ORDER BY path', (self.vc['id'],))]

    def tags(self):
        return [{'id': 'urn:tag:1', 'name': 'critique', 'category': 'reprise'}]

    def close(self):
        pass


COMPTE, MDP = 'demo-admin', 'Demonstration-locale-1'


def compte() -> None:
    """Compte local de démonstration (base jetable)."""
    from ksocle.admin.acces import hacher
    from kastel import administration
    administration.poser_compte(administration.acces(), COMPTE, hacher(MDP), 'admin', None, 'off', 'web')


def connecter(ctx, url: str) -> None:
    """Session du compte de démonstration dans un contexte du navigateur."""
    r = ctx.request.post(url + '/api/v1/auth/login', data={'username': COMPTE, 'password': MDP}, headers={'X-Requested-With': 'kastel'})
    assert r.ok, r.text()


def serveur() -> tuple[uvicorn.Server, str]:
    from kastel import app as appmod, vsphere
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    vsphere.Conn = FauxVcenter
    adresse = subprocess.CompletedProcess([], 0, '2: ens192    inet 192.0.2.20/24 brd 192.0.2.255 scope global ens192\n', '')
    appmod.subprocess = SimpleNamespace(**{**vars(subprocess), 'run': lambda cmd, **k: adresse if cmd[0] == 'ip' else subprocess.run(cmd, **k)})   # adresse d'exemple
    compte()
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(appmod.app, host='127.0.0.1', port=port, log_level='warning'))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.05)
    return srv, f'http://127.0.0.1:{port}'


def ligne(page, texte):
    page.locator('.orow', has_text=texte).first.click()
    page.wait_for_timeout(900)


def bouton(nom_fr, nom_en):
    def run(page):
        b = page.get_by_role('button', name=nom_fr)
        (b if b.count() else page.get_by_role('button', name=nom_en)).first.click()
        page.wait_for_timeout(1200)
    return run


def attribuer(page):
    bouton('Attribuer un niveau…', 'Assign a level…')(page)
    page.locator('.modal .choice').nth(2).click()          # Gold : avertissement sur la troncature SQL
    page.locator('.modal .pick label', has_text='DC1/Production/SQL').first.click()
    page.wait_for_selector('.modal .estimate .summary')
    page.wait_for_timeout(400)


def vm_panneau(page):
    ligne(page, 'sql-erp-01')
    page.wait_for_selector('.reprise-lists')
    page.locator('.detail-body .reprise-lists').first.scroll_into_view_if_needed()
    page.wait_for_timeout(600)


def vm_schema(page):
    vm_panneau(page)
    bouton('Schéma de reprise', 'Recovery diagram')(page)
    page.wait_for_selector('.modal-schema .reprise-schema')


# (nom, route, action, page pleine hauteur)
PAGES = [
    ('vue-dossiers', 'reprise', None, True),
    ('dossier-production', 'reprise', lambda p: ligne(p, 'DC1/Production/SQL'), False),
    ('attribuer-niveau', 'reprise', attribuer, False),
    ('niveaux', 'niveaux', None, True),
    ('plans', 'plans', lambda p: ligne(p, 'ERP'), True),
    ('vm-reprise', 'vms', vm_panneau, False),
    ('schema-vm', 'vms', vm_schema, False),
    ('schema-vm-exception', 'vms',
     lambda p: (ligne(p, 'web-03'), bouton('Schéma de reprise', 'Recovery diagram')(p)), False),
    ('rapport', 'reprise', bouton('Rapport PRA / PCA', 'DR / BC report'), True),
]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    remplir(time.time())
    retours.definir('refused', None, 'demo')        # sinon la fenêtre d'accord couvre la première page
    srv, url = serveur()
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for lang in ('fr', 'en'):
            for theme in ('dark', 'light'):
                ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme,
                                    locale='fr-FR' if lang == 'fr' else 'en-GB')
                ctx.add_init_script(f"try {{ localStorage.setItem('kastel.lang', '{lang}'); "
                                    "localStorage.removeItem('kastel.theme'); } catch (e) {}")
                connecter(ctx, url)
                page = ctx.new_page()
                cur = {'name': ''}
                page.on('console', lambda m, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], m.text))
                        if m.type == 'error' else None)
                page.on('pageerror', lambda e, c=cur, lg=lang, t=theme: errors.append((lg, t, c['name'], str(e))))
                for name, route, action, full in PAGES:
                    cur['name'] = name
                    page.goto(url + '/#/' + route)
                    page.wait_for_load_state('networkidle')
                    page.wait_for_timeout(900)
                    if action:
                        action(page)
                    if name == 'rapport':   # feuille imprimable : rendu d'impression, page entière
                        page.emulate_media(media='print')
                    page.screenshot(path=os.path.join(OUT, f'reprise-{name}-{theme}-{lang}.png'), full_page=full)
                    page.emulate_media(media='screen')
                    page.keyboard.press('Escape')
                    page.evaluate("() => { const s = document.querySelector('.print-sheet'); if (s) s.remove(); "
                                  "document.body.classList.remove('printing'); }")
                ctx.close()
        b.close()
    srv.should_exit = True
    for e in errors:
        print('ERREUR console', *e, sep=' | ')
    print(f'{len(errors)} erreur(s) ; captures dans {OUT}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Captures des pages de continuité du module Reprise (0.6.3) sans appliance : copie hors site (destinations, relevé
de la clé d'hôte SFTP, copies d'une VM, rapatriement), réplique PCA (répliques, cible, bascule), adresses à la reprise
(règles, journal, retour), destination d'un niveau et affectation par pool, en thème clair et sombre, français et
anglais. Reprend la base simulée de tools/captures-reprise.py (même vCenter, mêmes VM) et y ajoute destinations,
copies, répliques, mandataire, règles et journal d'adresses.

Aucun vCenter, aucune VM, aucun seau, aucun serveur SFTP, aucune commande système réelle : KASTEL_SIMULATION=1, aucun
planificateur, inventaire du vCenter simulé en mémoire, relevé des clés d'hôte remplacé par deux clés d'exemple.
Données d'exemple seulement (adresses de documentation RFC 5737, noms example.org).

Usage : python3 tools/captures-continuite.py   (Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : ~/captures/kastel-profondeur-2)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      noms de captures séparés par des virgules (défaut : toutes)
Code de sortie 1 si une page a produit une erreur de console ou une exception JavaScript."""
import importlib.util
import json
import os
import socket
import sys
import time
from types import SimpleNamespace as NS

os.environ.setdefault('KASTEL_CAPTURES', os.path.expanduser('~/captures/kastel-profondeur-2'))
_spec = importlib.util.spec_from_file_location('captures_reprise', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                                 'captures-reprise.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)   # fixe l'environnement simulé (base jetable) et importe kastel

from playwright.sync_api import sync_playwright  # noqa: E402

from kastel import db, horssite, pca, reip, reprise as rp, retours  # noqa: E402

OUT = base.OUT
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))   # captures à refaire seulement (noms de PAGES)
H, J = 3600, 86400
CLE_A = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGv1d9cWm0bS3k6uA8Ztq4rJxH2pVYc0eLnQ7fM5wTsB'
CLE_B = ('ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNq3x8Hc2vY0pR7kT5mWs1LdQe9Zf4uJ6'
         'aBn0cXyGt2PvE8rS1oKwM3hD7jF5lN9qUeT4iY6zA0bC2dE4fG6hI8=')


def remplir_continuite(now: float) -> None:
    # destinations hors site : S3 avec Object Lock relevé, SFTP (jamais immuable), dépôt kastel distant
    s3 = horssite.creer({'name': 'objet-site-c', 'kind': 's3', 'endpoint': 'https://s3.example.org', 'bucket': 'kastel-copies',
                         'region': 'eu-west-3', 'prefix': 'kastel', 'access_key': 'EXEMPLEACCES01', 'secret_key': 'exemple-secret-0001',
                         'lock_mode': 'COMPLIANCE'}, 'demo')
    sftp = horssite.creer({'name': 'sftp-archives', 'kind': 'sftp', 'host': 'sftp.example.org', 'port': 22, 'username': 'kastel',
                           'path': 'copies', 'auth': 'key', 'host_key': CLE_A}, 'demo')
    dep = horssite.creer({'name': 'coffre-distant', 'kind': 'depot', 'repository_id': 'r2'}, 'demo')
    db.x('UPDATE offsite_target SET probe=? WHERE id=?', (json.dumps({'ok': True, 'reachable': True, 'object_lock': True,
                                                                       'at': int(now - 2 * H), 'ms': 412}), s3))
    db.x('UPDATE offsite_target SET probe=? WHERE id=?', (json.dumps({'ok': False, 'reachable': False, 'object_lock': False,
                                                                       'error': 'connexion refusée par sftp.example.org:22',
                                                                       'at': int(now - 5 * H), 'ms': 10020}), sftp))
    for n in ('gold', 'platinum'):
        rp.modifier_niveau(n, {'repository_id': 'r1', 'offsite_target_id': s3, 'offsite_keep_days': 90}, 'demo')
    rp.modifier_niveau('silver', {'repository_id': 'r1', 'offsite_target_id': dep, 'offsite_keep_days': 30}, 'demo')
    # copies de sql-erp-01 (u0) et de quelques VM
    k = 0
    for i, nom in ((0, 'sql-erp-01'), (1, 'sql-erp-02'), (8, 'dc-01')):
        for j in range(6):
            etat = 'à refaire' if (i, j) == (0, 2) else 'échec' if (i, j) == (1, 0) else 'copiée'
            t0 = int(now - (j * 24 + 3) * H)
            db.x('INSERT INTO offsite_copy(id, target_id, point_id, vm_uuid, vm_name, repository_id, level, state, started, '
                 'copied_at, keep_until, lock_until, files, bytes, sent_bytes, verified_at, verify_ok, error) '
                 'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 (f'c{k}', s3, f'p{i}-{j}', f'u{i}', nom, 'r1', 'gold', etat, t0, t0 + 1200 if etat != 'échec' else None,
                  t0 + 90 * J, t0 + 91 * J, 1840, (41 << 30) if j == 5 else (620 << 20), 600 << 20,
                  int(now - (j * 24 + 1) * H) if j < 3 else None, None if j >= 3 else (0 if etat == 'à refaire' else 1),
                  'délai dépassé vers s3.example.org' if etat == 'échec' else None))
            k += 1
        db.x('INSERT INTO offsite_object(target_id, rel, size, sha256, uploaded) VALUES(?,?,?,?,?)',
             (s3, f'r1/points/u{i}/m.kpt', 46 << 30, 'a' * 64, int(now)))
    # répliques PCA : synchronisée, en test, basculée, en échec ; mandataire du site B
    pca.poser_mandataire({'vm_moid': 'vm-900', 'host': '198.51.100.60', 'port': 22, 'username': 'kastel-repli', 'host_key': CLE_A}, 'demo')
    cibles = {'u0': ('synchro', now - 6 * 60, 1, None), 'u1': ('test', now - 9 * 60, 1, None),
              'u8': ('basculee', now - 4 * 60, 1, None), 'u9': ('synchro', now - 3 * H, 0, 'instantané refusé : espace insuffisant sur ds-site-b')}
    for u, (st, last, ok, err) in cibles.items():
        nom = db.one('SELECT name FROM vm WHERE uuid=?', (u,))['name']
        pca.demander(u, {'host': 'esx-b-01.example.org', 'datastore': 'ds-site-b', 'network': 'prod-site-b',
                         'test_network': 'pca-test-isole', 'suffix': '-pca'}, 'mandataire' if u == 'u8' else 'local', 'demo')
        db.x('UPDATE pca_replica SET state=?, last_sync=?, last_sync_ok=?, last_error=?, replica_name=?, replica_moid=?, '
             'disks=?, last_bytes=?, source_locked=?, replica_locked=? WHERE vm_uuid=?',
             (st, int(last), ok, err, nom + '-pca', 'vm-7' + u[1:], json.dumps([{}, {}]), 380 << 20, 1 if st == 'basculee' else 0,
              0 if st in ('basculee', 'test') else 1, u))
        rp.modifier_vm(u, {'pca': True}, 'demo')
    rp.modifier_vm('u3', {'pca': True}, 'demo')        # PCA demandé, sans cible
    # adresses à la reprise
    reip.poser_regles([
        {'name': 'serveurs', 'source': '192.0.2.0/24', 'target': '198.51.100.0/24', 'gateway': '198.51.100.254', 'dns': ['198.51.100.10', '198.51.100.11']},
        {'name': 'web', 'source': '203.0.113.0/25', 'target': '203.0.113.128/25', 'gateway': '203.0.113.254', 'dns': ['198.51.100.10'], 'network': 'prod-site-b'}], 'demo')
    reip.init()
    for jid, u, nom, origin, st, at, win, old, new in (
            ('j1', 'u8', 'dc-01', 'pca', 'appliqué', now - 4 * 60, 1, '192.0.2.11', '198.51.100.11'),
            ('j2', 'u0', 'sql-erp-01', 'reprise', 'annulé', now - 3 * J, 1, '192.0.2.21', '198.51.100.21'),
            ('j3', 'u3', 'web-01', 'reprise', 'échec', now - 3 * J, 0, '203.0.113.31', '203.0.113.159')):
        db.x('INSERT INTO reip_journal(id, vm_uuid, vm_name, vcenter_id, moid, origin, method, windows, stamp, changes, state, at, '
             'undone_at, detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (jid, u, nom, 'v1', 'vm-1', origin, 'invite', win, '20261228T101500-a1b2c3',
              json.dumps([{'mac': '00:50:56:00:00:0' + jid[1], 'old': {'ip': old, 'prefix': 24},
                           'new': {'ip': new, 'prefix': 24, 'gateway': '198.51.100.254', 'dns': ['198.51.100.10']}, 'rule': 'serveurs'}]),
              st, int(at), int(now - 2 * J) if st == 'annulé' else None,
              json.dumps({'confirmed': False, 'not_seen': [new]}) if jid == 'j1' else '{}'))


class Vcenter(base.FauxVcenter):
    """Inventaire simulé : pools de ressources et hôtes du site B (datastores, réseaux), sans connexion."""
    def resource_pools(self):
        return [{'moid': 'resgroup-8', 'name': 'Cluster-A', 'path': 'DC1/Cluster-A', 'parent': None, 'kind': 'cluster'},
                {'moid': 'resgroup-21', 'name': 'Production', 'path': 'DC1/Cluster-A/Production', 'parent': 'resgroup-8', 'kind': 'pool'},
                {'moid': 'resgroup-22', 'name': 'Bases', 'path': 'DC1/Cluster-A/Production/Bases', 'parent': 'resgroup-21', 'kind': 'pool'},
                {'moid': 'resgroup-v30', 'name': 'ERP', 'path': 'DC1/Cluster-A/Production/ERP', 'parent': 'resgroup-21', 'kind': 'vapp'},
                {'moid': 'resgroup-9', 'name': 'Cluster-B', 'path': 'DC1/Cluster-B', 'parent': None, 'kind': 'cluster'}]

    def view(self, typ, root=None):
        nom = getattr(typ, '__name__', str(typ))
        if 'Datacenter' in nom:
            return [NS(name='DC1', hostFolder='hf')]
        ds = lambda n, free, cap: NS(name=n, summary=NS(freeSpace=free, capacity=cap, accessible=True))  # noqa: E731
        return [NS(name=f'esx-b-0{i}.example.org', runtime=NS(connectionState='connected'),
                   datastore=[ds('ds-site-b', 3 << 40, 8 << 40), ds('ds-site-b-ssd', 900 << 30, 2 << 40)],
                   network=[NS(name='prod-site-b'), NS(name='pca-test-isole'), NS(name='pra-isole')]) for i in (1, 2)]


def ligne(page, texte):
    page.locator('.orow', has_text=texte).first.click()
    page.wait_for_timeout(800)


def champ(page, fr, en):
    c = page.locator('.modal').get_by_label(fr, exact=True)
    return (c if c.count() else page.locator('.modal').get_by_label(en, exact=True)).first


def bouton(nom_fr, nom_en, n=0):
    def run(page):
        b = page.get_by_role('button', name=nom_fr)
        (b if b.count() else page.get_by_role('button', name=nom_en)).nth(n).click()
        page.wait_for_timeout(1000)
    return run


def sftp_cle(page):
    bouton('Nouvelle destination…', 'New destination…')(page)
    page.locator('.modal .choice').nth(2).click()
    page.wait_for_timeout(300)
    champ(page, 'Serveur', 'Server').fill('sftp.example.org')
    champ(page, 'Compte', 'Account').fill('kastel')
    bouton('Relever les clés d\'hôte', 'Read the host keys')(page)
    page.wait_for_selector('.modal .kc-pick')
    page.locator('.modal .kc-hostkeys .check').first.scroll_into_view_if_needed()


def copies_vm(page):
    bouton('Copies d\'une VM…', 'Copies of a VM…')(page)
    page.locator('.modal select').first.select_option(label='sql-erp-01')
    page.wait_for_timeout(900)


def rapatrier(page):
    copies_vm(page)
    bouton('Rapatrier…', 'Bring back…')(page)


def basculer(page):
    ligne(page, 'sql-erp-01')
    bouton('Basculer…', 'Fail over…')(page)
    page.locator('.modal .kc-derog input').check()


def cible(page):
    ligne(page, 'web-01')
    bouton('Définir la cible…', 'Set the target…')(page)


def regles(page):
    bouton('Modifier les règles…', 'Edit the rules…')(page)


def revenir(page):
    bouton('Revenir à l\'adresse d\'origine…', 'Back to the original address…')(page)


def niveau(page):
    page.locator('.level-card', has_text='Gold').get_by_role('button').first.click()
    page.wait_for_timeout(900)
    page.locator('.modal .field').filter(has_text='Destination de la copie').or_(page.locator('.modal .field').filter(has_text='Copy destination')).first.scroll_into_view_if_needed()
    page.locator('.modal .modal-body').evaluate('e => e.scrollBy(0, 240)')
    page.wait_for_timeout(200)


def pool(page):
    bouton('Attribuer un niveau…', 'Assign a level…')(page)
    page.locator('.modal .choices').nth(1).locator('.choice').nth(1).click()
    page.wait_for_timeout(700)
    page.locator('.modal .pick label', has_text='DC1/Cluster-A/Production/Bases').first.click()
    page.wait_for_selector('.modal .estimate .summary')
    page.wait_for_timeout(400)


def vm_panneau(page):
    ligne(page, 'sql-erp-01')
    page.wait_for_selector('.reprise-lists')
    page.wait_for_timeout(900)
    page.locator('.detail-body .detail-section', has_text='Copies').first.scroll_into_view_if_needed()
    page.wait_for_timeout(300)


# (nom, route, action, page pleine hauteur)
PAGES = [
    ('hors-site', 'horssite?sel=t%3A', lambda p: ligne(p, 'objet-site-c'), True),
    ('hors-site-sftp-cle-hote', 'horssite', sftp_cle, False),
    ('hors-site-copies-vm', 'horssite', copies_vm, False),
    ('hors-site-rapatrier', 'horssite', rapatrier, False),
    ('pca', 'pca', lambda p: ligne(p, 'sql-erp-01'), True),
    ('pca-basculee', 'pca', lambda p: ligne(p, 'dc-01'), True),
    ('pca-basculer', 'pca', basculer, False),
    ('pca-cible', 'pca', cible, False),
    ('adresses', 'adresses', None, True),
    ('adresses-regles', 'adresses', regles, False),
    ('adresses-revenir', 'adresses', revenir, False),
    ('niveau-hors-site', 'niveaux', niveau, False),
    ('attribuer-pool', 'reprise', pool, False),
    ('vm-reprise', 'vms', vm_panneau, False),
]


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    now = time.time()
    base.remplir(now)
    remplir_continuite(now)
    retours.definir('refused', None, 'demo')        # sinon la fenêtre d'accord couvre la première page
    from kastel import vsphere
    horssite.releve_cle_hote = lambda host, port=22: [
        {'key': CLE_A, 'type': 'ssh-ed25519', 'fingerprint': 'SHA256:q3Vb8m1kT0xWc5sY2dH7nR4pL9eA6uJ0fZ1gK8oI3wE'},
        {'key': CLE_B, 'type': 'ecdsa-sha2-nistp256', 'fingerprint': 'SHA256:Xk2Lp9Qw4Er7Ty1Ui8Op3As6Df5Gh0Jk2Zx9Cv4Bn7M'}]
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = base.serveur()
    vsphere.Conn = Vcenter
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
                    page.goto(url + '/#/' + route.split('?')[0])
                    page.wait_for_load_state('networkidle')
                    page.wait_for_timeout(900)
                    if action:
                        try:
                            action(page)
                        except Exception as ex:  # capture quand même, l'erreur est comptée
                            errors.append((lang, theme, name, 'action : ' + str(ex).splitlines()[0]))
                    if full:   # page entière : depuis le haut (sinon la barre fixe est reprise au milieu de l'image)
                        page.evaluate('window.scrollTo(0, 0)')
                        page.wait_for_timeout(200)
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

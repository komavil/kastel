#!/usr/bin/env python3
"""Captures et contrôles au navigateur de la page Administration › Système immuable, sans appliance : état de liaison
du disque de données (lié par l'UUID et le jeton, lié par l'UUID seul, pas encore lié, refusé au démarrage, plusieurs
disques candidats) et alertes de la configuration signée (clé de signature absente, disque de données absent ou
refusé, dernier enregistrement en échec), onglet Maintenance (mot de passe temporaire) ; thème clair et sombre,
français et anglais.

Serveur kastel lancé en local (127.0.0.1) sur la base simulée de tools/captures-reprise.py. Le navigateur reçoit, à la
place de GET /api/v1/socle, des états inventés qui ont la forme exacte de la réponse de l'API (« socle etat » du socle
commun + champs ajoutés par server/kastel/socle_api.py) : noms génériques, aucune machine réelle. Le texte d'erreur
de l'état « enregistrement en échec » contient du balisage : le contrôle vérifie qu'il est affiché comme du texte.

Usage : python3 tools/captures-immuable.py [port]   (Python de l'environnement de test, Playwright installé)
  KASTEL_CAPTURES   dossier de sortie (défaut : docs/screenshots/systeme-immuable)
  KASTEL_TEST_DIR   dossier de travail de la base jetable (défaut : /var/tmp)
  KASTEL_PAGES      états à capturer, séparés par des virgules (défaut : tous)
Code de sortie 1 si un contrôle échoue, ou sur une erreur de console ou une exception JavaScript. Chaque image est à
relire à l'œil avant publication."""
import importlib.util
import json
import os
import socket
import sys
import threading
import time

ICI = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('KASTEL_CAPTURES', os.path.join(os.path.dirname(ICI), 'docs', 'screenshots', 'systeme-immuable'))
_spec = importlib.util.spec_from_file_location('captures_reprise', os.path.join(ICI, 'captures-reprise.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)   # fixe l'environnement simulé (base jetable) et importe kastel

import uvicorn  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'i18n'))
import ecran  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

OUT = base.OUT
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 0
SEULES = set(filter(None, os.environ.get('KASTEL_PAGES', '').split(',')))
T = int(time.time())
UUID = '5f0c3a9e-7b12-4d6e-9a41-2c8e6d1f0b37'
echecs, erreurs_js = [], []


def verifie(cond, msg):
    print('OK    ' if cond else 'ÉCHEC ', msg, flush=True)
    if not cond:
        echecs.append(msg)


# ================================================================================================ états simulés
def socle(donnees=None, config=None, enregistrement=None, maintenance=None):
    """GET /api/v1/socle d'une appliance immuable saine (forme de « socle etat » + champs ajoutés par kastel)."""
    d = {'partition': '/dev/sdb1', 'montee': True, 'fsck': 0, 'lie': UUID, 'jeton': True, 'refuse': None,
         'candidats': 1, 'taille': 500 * 2**30, 'libre': 312 * 2**30}
    d.update(donnees or {})
    c = {'n': 42, 'chemin': '/run/socle/conf/gen/42.yaml', 'refusees': [], 'retour_arriere': False,
         'derniere_ecrite': 42, 'cle_absente': False, 'indisponible': False, 'echec_enregistrement': None}
    c.update(config or {})
    return {
        'actif': True, 'media': 'disque', 'secours': False, 'version': '0.0.1', 'image': 'socle', 'maj': None,
        'roothash': '9d2c4be07a1f6c35e8d04b7a92f1c6e3d5a8b0c47e19f2d36a5c8e0b1d4f7a29', 'disque': 'sda',
        'verification_demarrage_s': 9,
        'conf': {'partition': '/dev/sda4', 'montee': True, 'taille': 480 * 2**20, 'libre': 455 * 2**20},
        'donnees': d,
        'entrees': [{'fichier': 'socle_0.0.1.efi', 'version': '0.0.1', 'etat': 'saine', 'essais_restants': 0,
                     'demarree': True, 'secours': False}],
        'emplacements': [{'partition': '/dev/sda2', 'nom': 'socle_0.0.1', 'version': '0.0.1', 'taille': 2**30,
                          'en_service': True, 'vide': False},
                         {'partition': '/dev/sda4', 'nom': '_empty', 'version': None, 'taille': 2**30,
                          'en_service': False, 'vide': True}],
        'deux_images': {
            'images': [
                {'couche': 'socle', 'nom': 'socle', 'version': '0.0.1', 'noyau': '6.12.122+deb13-amd64', 'essai': None,
                 'autre_version': None},
                {'couche': 'appli', 'nom': 'kastel', 'version': '0.6.2', 'ksocle': '0.5.3', 'verification_s': 2,
                 'roothash': '4b7e19c2d05a8f36e1c94d7b20a6f58e3c71b9d4085ea2f617c3d98b06e4a5f1', 'essai': None,
                 'autre_version': '0.6.1', 'refus': None, 'refus_demarrage': None, 'socle_min': '0.0.1',
                 'socle_max': '0.0.999', 'noyaux': [],
                 'emplacements': [{'partition': '/dev/sda6', 'version': '0.6.2', 'vide': False, 'en_service': True,
                                   'taille': 700 * 2**20},
                                  {'partition': '/dev/sda8', 'version': '0.6.1', 'vide': False, 'en_service': False,
                                   'taille': 700 * 2**20}]}],
            'socle_seul': False, 'paire': '0.0.1:0.6.2', 'support': 'courante', 'en_attente': [],
            'compatibilite': {'ok': True, 'detail': 'conforme'}},
        'entree_demarree': 'socle_0.0.1.efi', 'essai': False,
        'integrite': {'ts': T - 1500, 'ok': True, 'duree_s': 24, 'planifie': True, 'controles': [
            {'controle': 'image en service', 'ok': True, 'detail': 'conforme à son arbre dm-verity'},
            {'controle': 'montage des données', 'ok': True, 'detail': 'options rw,nosuid,nodev,noexec,relatime'},
            {'controle': 'exécutables sur les données', 'ok': True, 'detail': 'aucun'}]},
        'maintenance': maintenance or {'ouvert': False, 'dernier': None},
        'reglages': {'integrite': {'actif': True, 'intervalle_min': 60, 'redemarrage_auto': False},
                     'nettoyage': {'actif': True, 'jour': 'Sun', 'heure': '03:30'},
                     'maintenance': {'duree_max_min': 240}},
        'ram': {'taille': 2 * 2**30, 'utilise': 73 * 2**20},
        'config': c,
        'enregistrement': enregistrement or {'ts': T - 900, 'erreur': None, 'n': c['n']},
    }


# texte d'erreur rendu par le socle (une ligne, déjà réduite) ; BALISE : même état avec du balisage dans le texte, qui
# doit rester du texte à l'écran (contrôlé, sans capture)
ERREUR = 'partition de configuration non inscriptible : [Errno 28] No space left on device'
BALISE = 'export refusé <b onclick="alert(1)">gras</b><img src=x onerror="alert(2)">'
ECHEC = {'ts': T - 300, 'depuis': T - 2 * 3600, 'echecs': 9, 'erreur': ERREUR, 'derniere_version': 42}
SANS_DISQUE = {'partition': None, 'montee': False, 'fsck': None, 'taille': None, 'libre': None}
SANS_VERSION = {'n': None, 'chemin': None, 'refusees': [42, 41, 40]}
# (nom, état, route, textes attendus (fr, en), textes interdits (fr, en))
MODIFIEE = ('modifiée(s) hors de l\'interface', 'modified outside the interface')
ETATS = [
    ('lie-jeton', socle(), 'immuable',
     [('lié par l\'UUID et le jeton de liaison', 'bound by the UUID and the binding token'), ('UUID ' + UUID,) * 2],
     [MODIFIEE, ('refusé au démarrage', 'rejected at boot')]),
    ('lie-uuid-seul', socle(donnees={'jeton': False}), 'immuable',
     [('lié par l\'UUID seul', 'bound by the UUID only'),
      ('Le jeton de liaison est posé au prochain démarrage', 'The binding token is written at the next boot')], [MODIFIEE]),
    ('pas-lie', socle(donnees={'lie': None, 'jeton': False}), 'immuable',
     [('pas encore lié', 'not bound yet')], [MODIFIEE, ('UUID ' + UUID,) * 2]),
    ('disque-refuse', socle(donnees=dict(SANS_DISQUE, refuse='/dev/sdc1', candidats=0),
                            config=dict(SANS_VERSION, indisponible=True), enregistrement={'ts': 0, 'erreur': None, 'n': None}),
     'immuable',
     [('refusé au démarrage', 'rejected at boot'),
      ('Disque de données refusé au démarrage : /dev/sdc1', 'Data disk rejected at boot: /dev/sdc1'),
      ('la configuration signée ne peut pas être vérifiée', 'the signed configuration cannot be verified'),
      ('socle lier-donnees --forcer',) * 2], [MODIFIEE]),
    ('plusieurs-candidats', socle(donnees=dict(SANS_DISQUE, jeton=False, candidats=2),
                                  config=dict(SANS_VERSION, indisponible=True),
                                  enregistrement={'ts': 0, 'erreur': None, 'n': None}), 'immuable',
     [('plusieurs disques candidats', 'several candidate disks'),
      ('Plusieurs disques de données candidats à ce démarrage (2).', 'Several candidate data disks at this boot (2).')],
     [MODIFIEE]),
    ('cle-absente', socle(config=dict(SANS_VERSION, cle_absente=True, derniere_ecrite=None),
                          enregistrement={'ts': 0, 'erreur': None, 'n': None}), 'immuable',
     [('Clé de signature de la configuration absente du disque de données',
       'Configuration signing key missing from the data disk'),
      ('absente du disque de données', 'missing from the data disk'),
      ('3 version(s) enregistrée(s) ne peuvent plus être vérifiées', '3 saved version(s) can no longer be verified')],
     [MODIFIEE]),
    ('indisponible', socle(donnees=dict(SANS_DISQUE, candidats=0), config=dict(SANS_VERSION, indisponible=True),
                           enregistrement={'ts': 0, 'erreur': None, 'n': None}), 'immuable',
     [('Disque de données absent ou refusé : la configuration signée ne peut pas être vérifiée.',
       'Data disk missing or rejected: the signed configuration cannot be verified.'),
      ('3 version(s) présente(s), aucune appliquée', '3 version(s) present, none applied')], [MODIFIEE]),
    ('enregistrement-echec', socle(config={'echec_enregistrement': ECHEC},
                                   enregistrement={'ts': T - 2 * 3600 - 300, 'erreur': ERREUR, 'n': 42}), 'immuable',
     [('Le dernier enregistrement de la configuration a échoué : ' + ERREUR,
       'The last save of the configuration failed: configuration partition not writable: [Errno 28]'),
      ('9 essai(s)', '9 attempt(s)'), ('en échec depuis le', 'failing since')], [MODIFIEE]),
    ('texte-brut', socle(config={'echec_enregistrement': dict(ECHEC, erreur=BALISE)}), 'immuable',
     [('Le dernier enregistrement de la configuration a échoué : ' + BALISE,
       'The last save of the configuration failed: ' + BALISE)], []),
    ('signature-fausse', socle(config={'refusees': [43]}), 'immuable', [MODIFIEE], []),
    ('maintenance', socle(), 'immuable?t=maintenance',
     [('mot de passe temporaire, affiché une seule fois, valable jusqu\'à la fermeture',
       'temporary password, shown only once, valid until maintenance is closed')],
     [('usage unique', 'one-time')]),
]


def serveur():
    """Serveur de démonstration de tools/captures-reprise.py, sur le port demandé s'il est donné."""
    if not PORT:
        return base.serveur()
    from kastel import app as appmod, vsphere
    vsphere.Conn = base.FauxVcenter
    base.compte()
    srv = uvicorn.Server(uvicorn.Config(appmod.app, host='127.0.0.1', port=PORT, log_level='warning'))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.05)
    return srv, f'http://127.0.0.1:{PORT}'


def repond(d):
    """Réponse JSON donnée à la place du serveur (Playwright appelle le gestionnaire avec la route et la requête)."""
    corps = json.dumps(d)
    return lambda route, _requete=None: route.fulfill(status=200, content_type='application/json', body=corps)


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    base.remplir(time.time())
    socket.gethostname = lambda: 'kastel-01'   # nom d'exemple, jamais celui de la machine qui fait les captures
    srv, url = serveur()
    with sync_playwright() as p:
        # réponse réelle de GET /api/v1/updates, avec la marque « système immuable » en plus
        lecteur = p.request.new_context()
        r = lecteur.post(url + '/api/v1/auth/login', data={'username': base.COMPTE, 'password': base.MDP}, headers={'X-Requested-With': 'kastel'})
        assert r.ok, r.text()
        maj = dict(lecteur.get(url + '/api/v1/updates').json(), immutable=True)
        b = p.chromium.launch()
        for li, lang in enumerate(('fr', 'en')):
            for theme in ('dark', 'light'):
                for nom, etat, route, attendus, interdits in ETATS:
                    if SEULES and nom not in SEULES:
                        continue
                    s = f'{nom} {theme} {lang}'
                    ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=theme,
                                        timezone_id='Europe/Paris', locale='fr-FR' if lang == 'fr' else 'en-GB')
                    ctx.add_init_script(f"try {{ localStorage.setItem('kastel.lang', '{lang}'); "
                                        "localStorage.removeItem('kastel.theme'); } catch (e) {}")
                    base.connecter(ctx, url)
                    page = ctx.new_page()
                    page.set_default_timeout(8000)
                    page.on('console', lambda m, s=s: erreurs_js.append((s, m.text)) if m.type == 'error' else None)
                    page.on('pageerror', lambda e, s=s: erreurs_js.append((s, str(e))))
                    page.on('dialog', lambda dlg, s=s: (erreurs_js.append((s, 'dialogue : ' + dlg.message)), dlg.dismiss()))
                    # état du socle répondu à la place du serveur ; menu : entrée « Système immuable » visible
                    page.route('**/api/v1/socle', repond(etat))
                    page.route('**/api/v1/updates', repond(maj))
                    page.goto(url + '/#/' + route)
                    page.wait_for_load_state('networkidle')
                    page.wait_for_selector('#main .imm-zone [role=tabpanel] .card')
                    page.wait_for_timeout(600)
                    if page.locator('.modal.fb-ask').count():
                        page.keyboard.press('Escape')
                        page.wait_for_timeout(300)
                    txt = page.locator('#main').inner_text()
                    for a in attendus:
                        verifie(a[li] in txt, f'{s} : « {a[li][:70]} » affiché')
                    for a in interdits:
                        verifie(a[li] not in txt, f'{s} : « {a[li][:70]} » absent')
                    if nom == 'texte-brut':
                        verifie(page.locator('#main b[onclick], #main img[onerror]').count() == 0,
                                f'{s} : le texte d\'erreur du socle n\'est pas interprété comme du HTML')
                    # le jeton de liaison et son empreinte ne sont jamais dans la page (seule l'empreinte racine l'est)
                    verifie('jeton=' not in txt and 'donnees.jeton' not in txt, f'{s} : aucun jeton affiché')
                    if nom == 'texte-brut':
                        ctx.close()
                        continue
                    for d in ecran.defauts(page, lang):
                        verifie(False, f'{s} : {d}')
                    page.evaluate('window.scrollTo(0, 0)')
                    page.screenshot(path=os.path.join(OUT, f'immuable-{nom}-{theme}-{lang}.png'), full_page=True)
                    ctx.close()
        b.close()
    srv.should_exit = True
    for e in erreurs_js:
        print('ERREUR console', *e, sep=' | ')
    print(f'{len(echecs)} contrôle(s) en échec, {len(erreurs_js)} erreur(s) JavaScript ; captures dans {OUT}')
    return 1 if echecs or erreurs_js else 0


if __name__ == '__main__':
    sys.exit(main())

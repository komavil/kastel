# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rien de l'appli ne dépend d'un fichier absent de ses deux images : chaque commande lancée, chaque module Python importé
et chaque unité exigée vient du socle (donnees/socle-0.0.1.txt : contenu relevé dans l'image du socle), de l'appli, ou
d'un paquet ou d'une roue nommés par build-appli.sh. Une commande nouvelle fait échouer ce test tant que son origine n'est
pas dite dans les tables ci-dessous."""
import ast
import re
import subprocess
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
DONNEES = Path(__file__).resolve().parent / 'donnees' / 'socle-0.0.1.txt'
BUILD = (RACINE / 'appliance/build-appli.sh').read_text()
CODE = ['server/kastel']
UNITES = 'appliance/systemd'
UNITES_PAQUETS: set[str] = {'open-vm-tools.service'}
PROPRES = {'kastel-ctl', 'kastel', 'socle'}           # posés par l'image de kastel et par la pose du socle
COMMANDES = {'iscsiadm': 'open-iscsi', 'lsscsi': 'lsscsi', 'mtx': 'mtx', 'mt-st': 'mt-st', 'sg_read_attr': 'sg3-utils', 'ntfs-3g': 'ntfs-3g',
             'rpcclient': 'smbclient', 'sftp': 'openssh-client', 'ssh-keygen': 'openssh-client',
             'ssh-keyscan': 'openssh-client'}          # commande -> paquet de l'image de kastel
MODULES_PROPRES = {'kastel', 'ksocle', 'repli'}
MODULES = {'httpx': 'python3-httpx', 'jwt': 'python3-jwt', 'ldap3': 'python3-ldap3', 'pyVmomi': 'python3-pyvmomi',
           'pyVim': 'python3-pyvmomi', 'vmware': 'python3-pyvmomi'}
TOLERES: set[str] = set()

SOCLE = {n: set(v.split()) for n, _, v in (l.partition(': ') for l in DONNEES.read_text().splitlines() if l[:1] != '#')}
PAQUETS = set(re.search(r'^PAQUETS="([^"]+)"', BUILD.replace('\\\n', ' '), re.M).group(1).split())
FICHIERS = [p for d in CODE for p in ([RACINE / d] if (RACINE / d).is_file() else sorted((RACINE / d).rglob('*.py')))
            if '_vendor' not in p.parts and '__pycache__' not in p.parts]
LANCEURS = re.compile(r'(^|_)(run|sh|popen|call|check_call|check_output|executer|lancer|cmd|commande)$', re.I)


def _commandes():
    """(fichier, commande) : premier mot des listes passées à un lanceur (run, Popen…) et arguments de shutil.which."""
    for p in FICHIERS:
        for n in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
            if not isinstance(n, ast.Call) or not n.args:
                continue
            nom = getattr(n.func, 'attr', None) or getattr(n.func, 'id', '')
            a = n.args[0]
            while isinstance(a, ast.BinOp):
                a = a.left
            if nom == 'which' and isinstance(a, ast.Constant):
                yield p, a.value
            elif LANCEURS.search(nom) and isinstance(a, ast.List) and a.elts and isinstance(a.elts[0], ast.Constant) \
                    and isinstance(a.elts[0].value, str):
                yield p, a.elts[0].value


def test_paquets_absents_du_socle():
    assert not PAQUETS & {'openssh-server', 'chrony', 'ifupdown', 'dhcpcd', 'dkms'}
    assert not PAQUETS & SOCLE['paquets'] - TOLERES


def test_commandes_lancees():
    vues, manque = set(), []
    for p, c in _commandes():
        nom = c.rsplit('/', 1)[-1]
        vues.add(nom)
        if nom in SOCLE['commandes'] or nom in PROPRES:
            continue
        if COMMANDES.get(nom) in PAQUETS:
            continue
        manque.append(f'{p.relative_to(RACINE)} : {c}')
    assert not manque, manque
    assert vues & SOCLE['commandes'], 'aucune commande reconnue : le relevé ne marche plus'
    assert not {c for c in COMMANDES if c in SOCLE['commandes']}, 'commande maintenant dans le socle : table à revoir'


def test_modules_python():
    manque = set()
    for p in FICHIERS:
        for n in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
            noms = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                [n.module] if isinstance(n, ast.ImportFrom) and not n.level and n.module else []
            for m in {x.split('.')[0] for x in noms}:
                if m in sys.stdlib_module_names or m in SOCLE['modules'] or m in MODULES_PROPRES:
                    continue
                o = MODULES.get(m)
                if o and (o in PAQUETS or (o.startswith('roue:') and re.search(rf'^{o[5:]}-[0-9]', BUILD, re.M))):
                    continue
                manque.add(f'{p.relative_to(RACINE)} : {m}')
    assert not manque, sorted(manque)


def test_unites_systemd(tmp_path):
    livrees = {p.name for p in (RACINE / UNITES).iterdir()}
    livrees = {n for n in livrees if n in BUILD}           # les autres unités servent à l'ancienne appliance
    # les autres unités sont fabriquées à la construction par « kastel-ctl unites » (ksocle.appliance)
    r = subprocess.run([sys.executable, '-B', '-P', '-s', '-m', 'ksocle.appliance', 'kastel_socle', 'unites', str(tmp_path)], text=True,
                       env={'PYTHONPATH': f"{RACINE / 'appliance'}:{RACINE / 'server/kastel/_vendor'}", 'PATH': '/usr/bin'}, capture_output=True)
    assert r.returncode == 0, r.stderr
    fabriquees = {p.name for p in tmp_path.iterdir()}
    assert 'kastel-socle.service' in fabriquees
    livrees |= fabriquees
    for p in (p for d in (RACINE / UNITES, tmp_path) for p in sorted(d.glob('*.service'))):
        t = p.read_text()
        for l in re.findall(r'^(?:Requires|Wants|BindsTo|PartOf|OnFailure)=(.+)$', t, re.M):
            for u in l.split():
                if '%' not in u:
                    assert u in SOCLE['unites'] or u in livrees or u in UNITES_PAQUETS, f'{p.name} : {u}'
        for l in re.findall(r'^Exec\w+=[-+!@:]*(\S+)', t, re.M):
            nom = l.rsplit('/', 1)[-1]
            assert nom in SOCLE['commandes'] or nom in PROPRES or COMMANDES.get(nom) in PAQUETS, f'{p.name} : {l}'

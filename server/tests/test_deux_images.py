# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance à deux images (socle et kastel) : construction de l'image de kastel. Rien n'est construit : syntaxe, refus avant tout travail, contenu des scripts."""
import importlib.util
import os
import re
import subprocess
import xml.etree.ElementTree as ET

import pytest

RACINE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
APPLIANCE = os.path.join(RACINE, 'appliance')
UUID = '0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41'


def lire(*p):
    with open(os.path.join(APPLIANCE, *p), encoding='utf-8') as f:
        return f.read()


def test_scripts_valides_et_refus_avant_tout_travail(tmp_path):
    for s in ('build-appli.sh', 'construire-etape.sh'):
        assert subprocess.run(['bash', '-n', os.path.join(APPLIANCE, s)]).returncode == 0
    for s in ('configurer-systeme.sh', 'kastel-ctl'):
        assert subprocess.run(['sh', '-n', os.path.join(APPLIANCE, s)]).returncode == 0
    b = os.path.join(APPLIANCE, 'build-appli.sh')
    for args, mot in (([], 'usage'), (['image', '0.6'], 'x.y.z'), (['image', '0.6.2', '--inconnue'], 'option inconnue')):
        r = subprocess.run(['bash', b, *args], capture_output=True, text=True, cwd=tmp_path)
        assert r.returncode == 2 and mot in r.stderr, r.stderr
    assert not os.path.exists(os.path.join(APPLIANCE, 'build-immuable.sh'))


def test_construction_de_l_image():
    t = lire('build-appli.sh')
    assert t.index('systemd-sysusers') < t.index('apt-get install -y')               # numéros fixes avant les paquets
    assert "--passphrase ''" not in t and '--passphrase-fd 3' in t and 'COURANTE=$PAIRE' in t
    assert '--label KASTEL' in t and '--repris "$ICI/socle/repris"' in t and '--cle-socle' in t
    assert 'compiler-modules' not in t and 'finir' in t                              # aucun module noyau
    assert 'git archive' in t.replace('git -C "$1" archive', 'git archive')          # seulement le contenu du commit
    assert t.index('runuser -u "$SUDO_USER" -- env HOME') > 0         # cargo et npm jamais en root
    for f in ('openssh-server',):
        assert f not in re.sub(r'^\s*#.*$', '', t, flags=re.M).replace('|openssh-server|', '')


def test_code_python_compile_dans_l_image():
    """Image en lecture seule : sans cela, tout le code est recompilé à chaque démarrage. Validé par empreinte, pas par date."""
    c = os.path.join(APPLIANCE, 'socle-immuable', 'construction', 'compiler_python.sh')
    assert '--invalidation-mode checked-hash' in open(c, encoding='utf-8').read() and os.access(c, os.X_OK)
    t = lire('build-appli.sh')
    fin = t.index('construire-couche.sh" finir')
    assert '__pycache__' not in t[fin:] and t.index('"$R/usr/lib/kastel/kastel"') < fin    # code en place avant, rien d'effacé après


def test_reglages_de_l_image():
    t = lire('configurer-systeme.sh')
    setuid = re.search(r'for f in (.*?); do\n  chmod u-s', t).group(1).split()
    assert set(setuid) == {'/usr/sbin/mount.nfs', '/usr/sbin/mount.cifs', '/usr/bin/ntfs-3g'}
    assert 'ssh-agent' not in t and 'ssh-keysign' not in t and 'update-alternatives --set mt ' in t      # fichiers du socle inchangés
    for i in ('demarrage', 'accueil', 'nom', 'couleur'):
        assert os.path.getsize(os.path.join(APPLIANCE, 'ecran', f'{i}.png')) > 0
    assert '"$ICI/ecran/$i.png"' in lire('build-appli.sh')
    assert re.search(r'systemctl mask .*rpcbind\.service rpcbind\.socket', t) and 'rm -f /etc/iscsi/initiatorname.iscsi' in t
    assert 'sudoers' not in t
    assert 'LLMNR=no' in lire('build-appli.sh')
    m = re.search(r"printf '(.*?)' > /etc/modules-load", t).group(1).split('\\n')
    assert [x for x in m if x] == ['loop', 'fuse', 'dm_mod']


def test_fichiers_repris_declares():
    lignes = [l for l in lire('socle', 'repris').splitlines() if l and l[0] != '#']
    assert [l for l in lignes if l[0] == '/'] == ['/etc/issue', '/etc/nftables.conf']
    ajouts = [l[1:] for l in lignes if l[0] == '+']
    gen = [a for a in ajouts if '/system-generators/' in a]
    assert gen == ['/usr/lib/systemd/system-generators/rpc-pipefs-generator']
    reste = [a for a in ajouts if a not in gen]
    assert len(reste) == 6 and all(re.match(r'/(usr/lib/udev/rules\.d|etc/pam\.d)/', a) for a in reste)
    assert not any('sudoers' in a for a in ajouts)


def test_comptes_a_identifiants_fixes():
    t = lire('sysusers.d', '00-kastel.conf')
    assert 'kastel-ops' not in t and re.search(r'^g _ssh \d+$', t, re.M)
    assert re.search(r'^u statd \d+:65534 ', t, re.M) and re.search(r'^u _rpc \d+:65534 ', t, re.M)


def test_ovf_du_systeme_immuable():
    spec = importlib.util.spec_from_file_location('ovf_kastel', os.path.join(APPLIANCE, 'ovf.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    x = m.ovf('0.6.2', '/x/d1.vmdk', 10, 8 << 30, ('/x/d2.vmdk', 5, 20 << 30))
    ET.fromstring(x)
    assert 'kastel.ssh_key' not in x and 'd2.vmdk' in x and str(20 << 30) in x
    # appel fait par socle-immuable/construction/construire.sh
    r = subprocess.run(['python3', '-I', os.path.join(APPLIANCE, 'ovf.py'), '--version', '1.0.0', '--systeme', 'a', '--sortie', 'x'],
                       capture_output=True, text=True)
    assert r.returncode == 2 and '--donnees' in r.stderr
    assert '--systeme' in lire('socle-immuable', 'construction', 'construire.sh')


def test_disques_de_l_appliance_reconnus():
    """Un disque système ou de données d'une appliance (deux images) n'est jamais une cible d'écriture (hot-add)."""
    from kastel import hotadd
    assert hotadd.etiquette_interdite({'KASTEL-ESP', 'socle_0.0.1'}) and hotadd.etiquette_interdite({'KASTEL-DATA'})
    assert hotadd.etiquette_interdite({'KSTORE-CONF'}) and not hotadd.etiquette_interdite({'DONNEES'})


def test_signature_avec_phrase_de_passe(tmp_path):
    """--phrase-fd : la phrase passe par un tube ; bonne phrase = signature valable, mauvaise ou absente = échec. Clé
    jetable, créée ici : le bloc de signature exécuté est celui du script de construction."""
    import os
    import shutil
    import subprocess
    if not all(map(shutil.which, ('gpg', 'gpgv', 'bash'))):
        pytest.skip('gpg absent')
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), *'../../appliance/build-appli.sh'.split('/'))
    with open(script, encoding='utf-8') as f:
        t = f.read()
    assert '--phrase-fd) PHRASE_FD="$2"; shift 2 ;;' in t and "--passphrase ''" not in t and '--passphrase ""' not in t
    debut = t.index('PHRASE=""\n')
    fin = t.index('\n}\n', t.index('\nsigner() {')) + 3
    h = tmp_path / 'gpg'
    h.mkdir(mode=0o700)
    phrase = 'phrase jetable « essai » 12'
    cle, manifeste = tmp_path / 'cle.gpg', tmp_path / 'manifeste'
    manifeste.write_text('essai\n')
    env = {**os.environ, 'GNUPGHOME': str(h), 'SIGN': str(h), 'SUDO_USER': 'essai', 'CLE': str(cle)}
    subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0', '--quick-gen-key',
                    'ESSAI (jetable) <essai@exemple.lab>', 'ed25519', 'sign', '1d'], input=phrase.encode(), env=env, check=True,
                   capture_output=True)
    cle.write_bytes(subprocess.run(['gpg', '--export'], env=env, check=True, capture_output=True).stdout)
    # runuser demande root : remplacé par une exécution directe de la même commande
    bash = 'set -euo pipefail\nrunuser() { shift 3; "$@"; }\nPHRASE_FD=0\n' + t[debut:fin] + '\nsigner "$1" "$1.sig"\n'

    def signer(entree):
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)      # aucune phrase en mémoire
        (tmp_path / 'manifeste.sig').unlink(missing_ok=True)
        return subprocess.run(['bash', '-c', bash, 'x', str(manifeste)], input=entree.encode(), env=env, capture_output=True,
                              text=False, timeout=60)
    try:
        r = signer(phrase + '\n')
        assert r.returncode == 0 and (tmp_path / 'manifeste.sig').stat().st_size > 0, r.stderr.decode()
        assert phrase.encode() not in r.stdout + r.stderr
        assert signer('mauvaise phrase\n').returncode != 0 and not (tmp_path / 'manifeste.sig').exists()
        assert signer('').returncode == 2
    finally:
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)

"""Secrets et comptes affichés en nœud texte brut (revue 0.6.2 des nœuds kstore, constat A8, étendu à toute
l'interface) : une chaîne passée en enfant de K.h ou en valeur de K.summary part dans la traduction K.t, qui la garde
dans son cache après la fermeture de la fenêtre. Un secret (secret TOTP, URI otpauth, jeton d'API, jeton
d'enrôlement) ou le compte qui va avec un secret (CHAP, identifiant invité, vCenter, partage SMB, SFTP) est donc
toujours passé par document.createTextNode, jamais en chaîne."""
import os
import re

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(R, 'server', 'kastel', 'static')
TN = 'document.createTextNode('


def _lire(*p):
    return open(os.path.join(STATIC, *p), encoding='utf-8').read()


def test_k_t_garde_les_chaines_dans_son_cache():
    # le défaut corrigé : toute chaîne enfant de K.h passe par K.t, qui la met en cache ; un nœud texte n'y passe pas
    app = _lire('app.js')
    assert 'CACHE.set(s, r)' in app
    assert "el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c)))" in app


def test_bandotheque_comptes_chap():
    js = _lire('pages', 'bandes.js')
    assert "h('span', {}, " + TN + "p.chap_user), ' · '" in js
    assert "h('span', {}, " + TN + "p.chap_in_user), ' '" in js
    assert "h('span', {}, p.chap_user" not in js and "h('span', {}, p.chap_in_user" not in js
    # les secrets CHAP restent en écriture seule (jamais relus)
    assert "chap_secret: K.input({ type: 'password'" in js and "chap_in_secret: K.input({ type: 'password'" in js


def test_comptes_invites():
    js = _lire('pages', 'invites.js')
    assert js.count("h('code', {}, " + TN + "c.username))") == 2   # liste et bloc du panneau de la VM
    assert "h('code', {}, c.username)" not in js
    # liste de choix du panneau de la VM : libellé de l'option en nœud texte
    assert "ok.map((c) => [c.id, " + TN + "c.name + ' · ' + c.username" in js


def test_jeton_d_enrolement_hyperv():
    js = _lire('pages', 'hyperv.js')
    assert "h('code', { class: 'mono-sm' }, " + TN + "r.token))" in js
    # la commande d'installation contient le jeton
    assert "const copyBox = (txt) => h('div', { class: 'btn-row' }, h('code', { class: 'mono wrap' }, " + TN + "txt))" in js


def test_compte_vcenter():
    js = _lire('pages', 'infra.js')
    assert js.count('sub: ' + TN + 'v.username)') == 2
    assert "K.summary([['Compte', " + TN + "v.username)]" in js


def test_compte_partage_smb():
    js = _lire('pages', 'shares.js')
    assert "['Compte', " + TN + "(s.domain ? s.domain + '\\\\' : '') + s.username)]" in js


def test_compte_sftp_sauvegarde_de_l_appliance():
    js = _lire('pages', 'appbackup.js')
    assert "['Destination', s.destination ? " + TN + "destLabel(s.destination, repos)) : '—']" in js


def test_compte_sftp_hors_site_et_ssh_site_b():
    js = _lire('pages', 'reprise-continuite.js')
    assert "sub: " + TN + "K.t(TYPE[t.kind][0]) + ' · ' + ou(t, repos))," in js
    assert "h('span', { class: 'mono wrap' }, " + TN + "ou(t, repos)))" in js
    assert "h('span', { class: 'mono-sm' }, " + TN + "m.username + '@' + m.host" in js


def test_aucun_secret_en_chaine_dans_l_interface():
    # balayage : aucun .secret / .token / .uri / .username passé directement en enfant d'un élément
    motif = re.compile(r"h\('\w+', \{[^{}]*\}, (?:\w+\.)+(?:secret|token|uri|username|chap_user|chap_in_user)\b")
    fichiers = ['app.js'] + [os.path.join('pages', f) for f in sorted(os.listdir(os.path.join(STATIC, 'pages')))
                             if f.endswith('.js')]
    fautes = [f + ' : ' + m.group(0) for f in fichiers for m in motif.finditer(_lire(f))]
    assert not fautes, fautes


def test_comptes_jetons_et_totp_laisses_a_ksocle():
    """Comptes, jetons d'API et secrets TOTP ne sont plus affichés que par les écrans de ksocle (textes hors de K.t)."""
    js = ''.join(_lire(f) for f in ['app.js'] + [os.path.join('pages', f) for f in os.listdir(os.path.join(STATIC, 'pages'))])
    for x in ('totp_secret', 'qr_svg', '/api/v1/access', '/api/v1/setup/account', '/api/v1/setup/totp', '/api/v1/account'):
        assert x not in js, x

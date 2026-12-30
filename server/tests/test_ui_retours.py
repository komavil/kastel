"""Interface des retours de compatibilité (télémétrie anonyme, sur consentement) : fenêtre d'accord à la première
ouverture (administrateur seulement, refuser et accepter du même poids, rien de pré-coché, « Plus tard » ne décide
rien), onglet Réglages › Retours de compatibilité, aperçu exact (texte brut jamais traduit), journal local, export,
textes traduits en anglais."""
import json
import os
import re

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(R, 'server', 'kastel', 'static')
TEXTES = ['Retours de compatibilité', 'Voir ce qui sera envoyé', 'Exporter', 'Envoyer maintenant',
          'Journal local des envois', 'Effacer le journal', 'Confidentialité', 'Serveur de réception', 'pas encore définie',
          'Plus tard', 'Je refuse', 'J\'accepte', 'Ne rien envoyer', 'Envoyer les retours de compatibilité', 'Texte exact envoyé',
          'Lecture en tableau', 'Quoi', 'Jamais', 'Où', 'Quand', 'Combien de temps', 'Retrait', 'Code d\'erreur',
          'aucun identifiant d\'installation', 'Nombre (tranche)', 'Qui voit quoi', 'Un envoi est déjà en cours.',
          'Rien n\'est envoyé tant que vous n\'avez pas accepté. Votre choix reste modifiable à tout moment dans '
          'Administration › Réglages › Retours de compatibilité.', '{n} octets', '{n} ligne(s) de résultats', 'Général']


def _lire(*p):
    return open(os.path.join(STATIC, *p), encoding='utf-8').read()


def _en():
    return json.loads(_lire('i18n', 'en.json'))['exact']


def test_textes_presents_et_traduits():
    js = _lire('pages', 'retours.js') + _lire('pages', 'admin.js')
    en = _en()
    for t in TEXTES:
        assert t.replace("'", "\\'") in js or t in js, t
        assert t in en and en[t] and en[t] != '', t


def test_fenetre_accord_admin_une_fois_et_poids_egal():
    app = _lire('app.js')
    # administrateur seulement, une fois par ouverture de l'interface, jamais sur la connexion / l'assistant
    assert "if (!K._fbAsked && K.can('admin') && K.fbFirstOpen) { K._fbAsked = true; K.fbFirstOpen(); }" in app
    js = _lire('pages', 'retours.js')
    assert "s.consent === 'pending'" in js
    # refuser et accepter : même classe (même poids visuel), « Plus tard » sans action (ne décide rien)
    assert "{ label: 'Je refuse', kind: 'btn-fb'" in js and "{ label: 'J\\'accepte', kind: 'btn-fb'" in js
    assert "{ label: 'Plus tard', kind: 'btn-link', left: true }" in js
    assert "decide('refused')" in js and "decide('accepted')" in js
    # aucun bouton favorisé à l'ouverture, focus gardé dans la fenêtre, Échap
    assert 'trap: true, noFocus: true' in js
    assert "if (e.key === 'Tab' && opts.trap)" in app and "e.key === 'Escape' && !opts.sticky" in app
    # Échap ne ferme que la fenêtre du dessus (aperçu ouvert depuis la fenêtre d'accord)
    assert 'if (all[all.length - 1] !== back) return;' in app


def test_rien_pre_coche_tant_que_non_decide():
    js = _lire('pages', 'retours.js')
    assert "s.consent === 'pending' ? null : s.consent" in js


def test_texte_exact_jamais_traduit():
    js = _lire('pages', 'retours.js')
    # corps affiché par textContent (aucun passage par le dictionnaire), codes en nœuds texte bruts
    assert "pre.append(h('span', { class: 'fb-line' }, brut(l)))" in js
    assert 'const brut = (v) => document.createTextNode(' in js
    assert 'navigator.clipboard.writeText(d.text' in js


def test_routes_appelees():
    js = _lire('pages', 'retours.js')
    assert "const API = '/api/v1/feedback';" in js
    for suffixe in ("API + '/preview'", "API + '/export'", "API + '/send'", "API + '/journal'"):
        assert suffixe in js, suffixe
    assert 'K.put(API, { consent' in js and 'K.put(API, { url:' in js and "K.del(API + '/journal')" in js


def test_page_chargee_et_onglet_reglages():
    idx = _lire('index.html')
    assert idx.index('/static/pages/retours.js') < idx.index('/static/pages/admin.js')
    adm = _lire('pages', 'admin.js')
    assert "['retours', 'Retours de compatibilité', 'send']" in adm
    assert "K.setQuery({ t: k === 'general' ? null : k })" in adm
    assert re.search(r"role: 'tab'.*'aria-selected'", adm, re.S)


def test_effacement_confirme():
    js = _lire('pages', 'retours.js')
    assert "K.modal('Effacer le journal des envois'" in js and "kind: 'btn-danger-fill'" in js


RGPD = ['Le serveur de réception voit l\'adresse IP de l\'appliance pendant l\'envoi ; le récepteur du projet ne la garde pas, '
        'ne garde que les compteurs, 13 mois au plus.',
        'Responsable et contact : indiqués avec l\'adresse par défaut du projet (pas encore fixée).',
        'Les règles de conservation dépendent de ce serveur.',
        'Rien ne partira tant qu\'aucune adresse n\'est saisie.',
        'La combinaison de vos versions peut être rare : aucun identifiant n\'est envoyé, chaque résultat part à part et dans '
        'un ordre au hasard, mais un serveur pourrait parfois deviner que deux résultats viennent du même site.']


def test_rgpd_dans_accord_et_confidentialite():
    js = _lire('pages', 'retours.js')
    en = _en()
    for t in RGPD:
        assert t.replace("'", "\\'") in js, t
        assert en.get(t), t
    # même liste dans la fenêtre d'accord et dans le bloc « Qui voit quoi »
    assert js.count('rgpd(s).map(') == 2
    # plus aucune promesse que deux envois ne peuvent pas être reliés
    assert 'reliés entre eux' not in js and not any('reliés entre eux' in k for k in en)


def test_un_resultat_par_requete_et_envoi_en_fond():
    js = _lire('pages', 'retours.js')
    assert "split('\\n')" in js and 'K.fbParse' in js
    assert 'pause au hasard de 5 à 120 secondes' in js
    assert "started:" in js and "busy:" in js and 'setTimeout(' in js
    for st in ('sent:', 'partial:', 'stopped:'):
        assert st in js, st
    for c in ("dns:", "tls:", "refused:", "timeout:", "network:", "protocol:", "'address-refused':", 'http-'):
        assert c in js, c
    assert 'platform_build' not in js

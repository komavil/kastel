"""Affichage : aucune valeur vide écrite à l'écran, et contrôle des traductions qui juge le texte obtenu."""
import re
import subprocess
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
STATIC = RACINE / 'server' / 'kastel' / 'static'
sys.path.insert(0, str(RACINE / 'tools' / 'i18n'))

from traduction import Dictionnaire  # noqa: E402


def _arguments(src, i):
    """Arguments de l'appel ouvert juste avant `i`, réduits à leur texte de premier niveau (ni chaînes, ni appels)."""
    pile, args, cur, q = [], [], '', None
    while i < len(src):
        c = src[i]
        if q:
            if c == '\\':
                i += 1
            elif q == '`' and src.startswith('${', i):
                pile.append('`')
                q, i = None, i + 1
            elif c == q:
                q = None
        elif c in '\'"`':
            q = c
        elif src.startswith('//', i):
            i = src.index('\n', i)
        elif c in '([{':
            pile.append(c)
        elif c in ')]}':
            if not pile:
                return [*args, cur]
            if pile.pop() == '`':
                q = '`'
        elif c == ',' and not pile:
            args.append(cur)
            cur = ''
        elif not pile:
            cur += c
        i += 1
    return args


def ajouts_vides(src):
    """append() du navigateur écrit « null », « undefined » ou « false » : une partie facultative passe par K.add."""
    return [src.count('\n', 0, m.start()) + 1 for m in re.finditer(r'\.(?:append|prepend|replaceChildren|replaceWith|before|after)\(', src)
            if any(re.search(r'\b(null|undefined|false)\b|&&', a) or re.match(r'\s*\.\.\.(?!.*\.(map|childNodes))\w', a, re.S)
                   for a in _arguments(src, m.end()))]


def test_controle_des_ajouts():
    assert ajouts_vides("K.clear(b).append(h('p', {}, x ? 1 : null), ok ? K.dsection('a, b', K.x(d)) : null);") == [1]
    assert ajouts_vides('b.append(it, can("admin") && h("p"));') == [1]
    assert ajouts_vides("svg.append(...flow(5, 'a', null));") == [1]            # liste rendue par une fonction, avec un élément absent
    assert not ajouts_vides("b.append(x, ...((l[n] || []).map((v) => h('option', {}, v))));")
    assert not ajouts_vides("b.append(h('p', {}, x ? a : null), `${x ? 1 : null}`, y ? 'null' : '');\nK.add(b, x ? a : null);")


def test_aucune_valeur_vide_affichee():
    fautes = [f'{f.relative_to(STATIC)}:{n}' for f in sorted([STATIC / 'app.js', *(STATIC / 'pages').glob('*.js')])
              for n in ajouts_vides(f.read_text(encoding='utf-8'))]
    assert not fautes, f'append() avec une valeur qui peut être vide, utiliser K.add : {fautes}'


def test_motif_general_ne_suffit_pas():
    d = Dictionnaire({'Disque lié': 'Bound disk', 'libre': 'free'}, [[r'([\s\S]*?) : ([\s\S]*?)', '{1}: {2}']])
    assert d.defaut('Disque lié : libre') == ''
    assert d.defaut('Disque lié : sda1') == ''
    assert d.defaut('Disque lié : un disque libre').startswith('traduit à moitié')
    assert d.defaut('Un disque') == 'non traduit'


def test_textes_traduits():
    r = subprocess.run([sys.executable, str(RACINE / 'tools' / 'i18n-check.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-3000:]


def test_description_saisie_jamais_traduite():
    """K.h traduit toute chaîne : une description écrite par l'utilisateur passe par createTextNode, sinon l'écran anglais en
    change des mots, et la zone de saisie les enregistrerait."""
    fautes = []
    for f in sorted((STATIC / 'pages').glob('*.js')):
        src = re.sub(r'createTextNode\([^()]*\)', 'brut', f.read_text(encoding='utf-8'))
        fautes += [f'{f.name}: {m}' for m in re.findall(r'(?:\}, |sub: |\? )\w+\.description\b(?! \?)', src)]
    assert not fautes, fautes


def test_entete_du_panneau_de_detail_non_ecrase():
    """Dans la colonne de hauteur bornée du panneau, « min-height: 0 » laisse l'en-tête rétrécir : titre coupé, étiquette
    posée sur le contenu. « auto » annule la hauteur fixe de ksocle sans permettre de descendre sous le contenu."""
    regles = re.findall(r'\.kastel \.detail-head \{([^}]*)\}', (STATIC / 'kastel.css').read_text(encoding='utf-8'))
    assert regles and all(not re.search(r'min-height:\s*0', r) for r in regles) and any('min-height: auto' in r for r in regles)


def test_etiquette_des_listes_non_coupee():
    """« aucun journal » (RPO SQL) dépassait la colonne de largeur fixe : la colonne prend au moins la largeur de l'étiquette."""
    css = (STATIC / 'styles.css').read_text(encoding='utf-8')
    colonnes = re.findall(r'repeat\(var\(--cols, 3\), ([^)]*\))', css)
    assert colonnes and set(colonnes) == {'minmax(auto, 1fr)'}, colonnes
    assert re.search(r'\.kastel \.orow \{[^}]*grid-template-columns: subgrid', css)      # mêmes colonnes sur toutes les lignes
    assert '.kastel .o-col .v:has(.pill), .kastel .o-col .v.court { width: auto; }' in css
    assert "K.t(v).length <= 12 ? ' court'" in (STATIC / 'app.js').read_text(encoding='utf-8')
    assert not re.search(r'\.o-col \{[^}]*overflow: hidden', css)


def test_resume_de_coherence_traduit():
    """« snapshot … créé : » suivi du résumé de coherence.summary : le contrôle ne voyait que le début, la suite restait en français."""
    import json

    from kastel import coherence
    d = json.loads((STATIC / 'i18n' / 'en.json').read_text(encoding='utf-8'))
    dico = Dictionnaire(d['exact'], d['patterns'])
    for niveau, methode in (('arrêt', 'aucune'), ('brute', 'aucune'), ('applicative', 'vss'), ('applicative', 'scripts'),
                            ('système de fichiers', 'vss-fs'), ('système de fichiers', 'fsfreeze')):
        for plus in ({}, {'quiesced': True, 'windows': True, 'vss_type': 'copy'}):
            for w in ([], [{'name': 'SqlServerWriter'}, {'name': 'System Writer'}]):
                t = 'snapshot kastel-1 créé : ' + coherence.summary({'level': niveau, 'method': methode, 'writers': w, **plus})
                assert dico.defaut(t) == '', dico.defaut(t)

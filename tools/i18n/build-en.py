#!/usr/bin/env python3
"""Construit server/kastel/static/i18n/en.json, le dictionnaire français → anglais de l'interface :
- tools/i18n/en.tsv : textes de l'interface (une ligne : français, tabulation, anglais) → entrées exactes ;
- tools/i18n/en-server.tsv : messages du serveur (erreurs, journaux de session, alertes, états), gabarits où {} note
  une valeur variable ; l'anglais reprend les valeurs dans l'ordre ({}) ou par rang ({1}, {2}…). Sans {} → entrée
  exacte ; avec {} → motif (expression régulière à groupes, les groupes sont traduits à leur tour par l'interface) ;
- appliance/socle-immuable/bin/socle_messages.py : messages du socle immuable (raisons de refus, contrôles), déjà
  traduits avec le socle ; un texte présent dans les deux fichiers ci-dessus garde leur traduction.
- ksocle.admin.messages : messages de la page Sécurité, traduits de même avec ksocle.
Le contrôle de couverture est tools/i18n-check.py."""
import importlib.util
import json
import os
import re
import sys

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(R, 'tools', 'i18n', 'en.tsv')
SERVEUR = os.path.join(R, 'tools', 'i18n', 'en-server.tsv')
SOCLE = os.path.join(R, 'appliance', 'socle-immuable', 'bin', 'socle_messages.py')
OUT = os.path.join(R, 'server', 'kastel', 'static', 'i18n', 'en.json')
KSOCLE = os.path.join(R, 'server', 'kastel', '_vendor')
SPECIAUX = set('\\^$.|?*+()[]{}/')


def lire(chemin):
    for n, line in enumerate(open(chemin, encoding='utf-8'), 1):
        line = line.rstrip('\n')
        if not line:
            continue
        fr, sep, en = line.partition('\t')
        if not sep:
            sys.exit(f'{chemin}:{n} : tabulation absente')
        yield n, fr.strip(), (en if en.startswith(' ') else en.strip())


def messages_socle():
    """Catalogue du socle : « {} » ou « {n} » numérotés à partir de 0 → à partir de 1 (interface)."""
    spec = importlib.util.spec_from_file_location('socle_messages', SOCLE)
    m = importlib.util.module_from_spec(spec)
    avant, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(m)
    finally:
        sys.dont_write_bytecode = avant
    for fr, en in m.CATALOGUE:
        yield fr, re.sub(r'\{(\d+)\}', lambda x: '{%d}' % (int(x.group(1)) + 1), en)


def messages_ksocle():
    """Messages de la page Sécurité écrits par ksocle (ksocle.admin.messages, valeurs nommées « {n} »)."""
    avant, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.path.insert(0, KSOCLE)
    try:
        from ksocle.admin.messages import MESSAGES
        from ksocle.admin.securite import TITRES
    finally:
        sys.path.remove(KSOCLE)
        sys.dont_write_bytecode = avant
    for cle, (fr, en) in {**MESSAGES, **TITRES}.items():
        if cle.startswith(('securite.', 'champ.')) or cle == 'alertes.serveur':
            noms = re.findall(r'\{(\w+)\}', fr)
            yield re.sub(r'\{\w+\}', '{}', fr), re.sub(r'\{(\w+)\}', lambda m: '{%d}' % (noms.index(m[1]) + 1), en)


def motif(fr: str) -> str:
    """Gabarit « texte {} texte » → expression régulière JavaScript et Python (groupes non gourmands)."""
    parts = [''.join('\\' + c if c in SPECIAUX else c for c in part) for part in fr.split('{}')]
    g = '([\\s\\S]*?)'   # valeur variable : éventuellement vide, sur plusieurs lignes (trace d'exception vSphere)
    src = g.join(parts)
    # valeur finale vide : le texte affiché est rogné (« test en échec : » sans rien après)
    if fr.endswith(' {}') and len(parts) > 1:
        src = g.join(parts[:-2] + [parts[-2][:-1] + '(?: ' + g + ')?' + parts[-1]]) if parts[-2].endswith(' ') else src
    return src


def sortie(en: str) -> str:
    k = iter(range(1, 100))
    return re.sub(r'\{\}', lambda _: '{%d}' % next(k), en)


def construire():
    exact, patterns, conflits = {}, [], []
    for chemin in (TSV, SERVEUR):
        for n, fr, en in lire(chemin):
            if '{}' in fr:
                if fr.count('{}') < len(set(re.findall(r'\{(\d+)\}', sortie(en)))):
                    sys.exit(f'{chemin}:{n} : plus de valeurs en anglais qu\'en français')
                patterns.append((fr, [motif(fr), sortie(en)]))
            else:
                if fr in exact and exact[fr] != en:
                    conflits.append(f'{os.path.basename(chemin)}:{n} « {fr} » : « {exact[fr]} » / « {en} »')
                exact.setdefault(fr, en)
    connus = {fr for fr, _ in patterns}
    for fr, en in [*messages_socle(), *messages_ksocle()]:
        if '{}' not in fr:
            exact.setdefault(fr, en)
        elif fr not in connus and fr.replace('{}', '').strip(' :'):
            patterns.append((fr, [motif(fr), sortie(en)]))
    # ligne de journal de session horodatée : « AAAA-MM-JJ HH:MM:SS message »
    patterns.append(('', [r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.+)', '{1} {2}']))
    # les gabarits les plus précis d'abord (plus de texte fixe), pour qu'un gabarit générique ne les masque pas
    patterns.sort(key=lambda p: -len(p[0].replace('{}', '')))
    return exact, [p for _, p in patterns], conflits


if __name__ == '__main__':
    exact, patterns, conflits = construire()
    for c in conflits:
        print('traductions différentes :', c, file=sys.stderr)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as f:
        json.dump({'exact': exact, 'patterns': patterns}, f, ensure_ascii=False, indent=0, sort_keys=True)
        f.write('\n')
    print(f'{os.path.relpath(OUT, R)} : {len(exact)} textes, {len(patterns)} motifs')
    sys.exit(1 if conflits else 0)

#!/usr/bin/env python3
"""Liste les textes français de l'interface du plugin vCenter (pipe « | t » et appels i18n.t / this.i18n.t) absents de i18n-en.ts, et les
textes du serveur (erreurs, alertes) affichés sans le filtre « | serveur ».
Code de sortie 1 s'il en manque (contrôle avant construction)."""
import json
import pathlib
import re
import sys

RAC = pathlib.Path(__file__).resolve().parent.parent / 'plugin' / 'src' / 'app'
textes = set()
for f in RAC.rglob('*.ts'):
    s = f.read_text()
    for m in re.finditer(r"'((?:[^'\\]|\\\\'|\\.)*)'\s*\|\s*t\b", s):
        textes.add(m.group(1))
    for m in re.finditer(r"i18n\.t\(\s*'((?:[^'\\]|\\\\'|\\.)*)'", s):
        textes.add(m.group(1))
    for m in re.finditer(r"\(([^()]*\?[^()]*)\)\s*\|\s*t\b", s):
        textes.update(re.findall(r"'((?:[^'\\]|\\\\'|\\.)*)'", m.group(1)))
    for m in re.finditer(r"(?<![\w.])t\(\s*'((?:[^'\\]|\\.)*)'", s):
        textes.add(m.group(1))
    for m in re.finditer(r"\(\s*'((?:[^'\\]|\\\\'|\\.)*)'\s*:\s*'((?:[^'\\]|\\\\'|\\.)*)'\s*\)\s*\|\s*t", s):
        textes.update(m.groups())
# libellés passés par tableaux puis traduits (map(p => this.i18n.t(p)), L[t], T[a][0], bouton())
for f in RAC.rglob('*.ts'):
    s = f.read_text()
    for bloc in re.findall(r"(?:\.map\(\w+ => this\.i18n\.t\(\w+\)\)|const [LT]: any = \{|as any\)\[this\.action\])", s):
        pass
    for m in re.finditer(r"\[((?:\s*'(?:[^'\\]|\\\\'|\\.)*',?\s*)+)\]\.map\(\w+ => this\.i18n\.t\(\w+\)\)", s):
        textes.update(x.replace("\\'", "'") for x in re.findall(r"'((?:[^'\\]|\\\\'|\\.)*)'", m.group(1)))
    for m in re.finditer(r"const [LTP]: any = \{(.*?)\};", s, re.S):
        textes.update(re.findall(r":\s*\[?'((?:[^'\\]|\\\\'|\\.)*)'", m.group(1)))
    for m in re.finditer(r"\(\{([^}]*)\} as any\)\[this\.action\]", s):
        textes.update(re.findall(r":\s*'((?:[^'\\]|\\\\'|\\.)*)'", m.group(1)))
    for m in re.finditer(r"const p = this\.cluster\s*\?\s*\[(.*?)\]\s*:\s*\[(.*?)\];", s, re.S):
        for g in m.groups():
            textes.update(re.findall(r"'((?:[^'\\]|\\\\'|\\.)*)'", g))
# textes construits par le serveur (erreurs, alertes) : « | t » ne connaît que i18n-en.ts, il faut « | serveur »
SERVEUR = re.compile(r"\{\{[^}]*\}\}|\[title\]=\"[^\"]*\"")
bruts = [f'{f.relative_to(RAC)} : {m.group(0)}' for f in sorted(RAC.rglob('*.ts')) for m in SERVEUR.finditer(f.read_text())
         for c in re.findall(r"(?<!')\b(?:\w+(?:\[\w+\])?\.(?:error|erreur|last_error|message|detail|reason|log)|message)\b(?!\s*(?:\?|\|\s*serveur|'))",
                             re.sub(r"'(?:[^'\\]|\\.)*'", "''", m.group(0)))
         if 'i18n.serveur(' not in m.group(0) and not c.startswith('exception.')]
textes = {re.sub(r"\\+'", "'", t) for t in textes if t.strip()}
en = (RAC / 'services' / 'i18n-en.ts').read_text()
connus = {json.loads('"' + m.group(1) + '"') for m in re.finditer(r'^\s*"((?:[^"\\]|\\.)*)"\s*:', en, re.M)}
manque = sorted(textes - connus)
if '--liste' in sys.argv:
    print('\n'.join(sorted(textes)))
else:
    print('\n'.join(manque + [f'texte du serveur non traduit : {b}' for b in bruts]))
    print(f'{len(textes)} textes, {len(manque)} sans traduction anglaise ; {len(bruts)} texte(s) du serveur affiché(s) tel(s) quel(s)', file=sys.stderr)
sys.exit(1 if manque or bruts else 0)

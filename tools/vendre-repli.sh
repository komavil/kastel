#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copie figée de la bibliothèque commune de réplication « repli » (source de vérité : kigrate/server/kigrate/repli)
# dans server/kastel/_vendor/repli, avec son empreinte et le commit de kigrate d'où elle vient (_vendor/REPLI).
# Ne jamais corriger la copie : corriger dans kigrate, committer, relancer ce script, committer dans kastel.
# Usage : tools/vendre-repli.sh [chemin du dépôt kigrate] (défaut : ../kigrate)
set -eu
ICI=$(cd "$(dirname "$0")/.." && pwd)
KIGRATE=${1:-$ICI/../kigrate}
SRC=$KIGRATE/server/kigrate/repli
DST=$ICI/server/kastel/_vendor/repli
[ -f "$SRC/__init__.py" ] || { echo "bibliothèque repli absente : $SRC" >&2; exit 2; }
if [ -n "$(git -C "$KIGRATE" status --porcelain -- server/kigrate/repli)" ]; then
  echo "repli modifiée sans commit dans kigrate : committer d'abord" >&2; exit 2
fi
rm -rf "$DST"
mkdir -p "$DST"
for f in "$SRC"/*.py; do cp "$f" "$DST/"; done
V=$(sed -n "s/^VERSION = '\(.*\)'/\1/p" "$SRC/__init__.py")
C=$(git -C "$KIGRATE" log -1 --format=%H -- server/kigrate/repli)
S=$(cd "$DST" && cat $(ls *.py | sort) | sha256sum | cut -d' ' -f1)
cat > "$ICI/server/kastel/_vendor/REPLI" <<FIN
repli $V
kigrate $C
sha256 $S
Copie figée de la bibliothèque commune de réplication (source : kigrate/server/kigrate/repli), faite par
tools/vendre-repli.sh. Ne pas modifier ici : corriger dans kigrate, puis relancer le script.
FIN
echo "repli $V copiée ($S)"

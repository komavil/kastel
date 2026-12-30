#!/usr/bin/env bash
# Étape de construction sans privilège, appelée par appliance/build-appli.sh et par le flux GitHub : moteur Rust « kastel »
# (engine/), agent Hyper-V, plugin du vSphere Client et paquet du contrôleur, dans <dossier>/stage.
#
# Usage : appliance/construire-etape.sh <version> <dossier>
# Paquets hôtes : cargo, Node.js (plugin), cargo-xwin + LLVM (agent Hyper-V, voir agent-hyperv/build-windows.sh ;
# KASTEL_SANS_AGENT_HV=1 ou KASTEL_SANS_PLUGIN=1 pour s'en passer dans un essai)
set -euo pipefail
umask 022
export PATH="$PATH:/usr/sbin:/sbin:$HOME/.cargo/bin"
V="${1:?version attendue (ex. 0.0.1-alpha)}"
W="${2:?dossier de sortie attendu}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
RACINE="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$W/stage"
mkdir -p "$W/stage"

echo "== moteur (Rust)"
# chemins de la machine de construction retirés du binaire (emplacements des messages de panique)
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$RACINE=/kastel" \
  bash -c 'cd "$1/engine" && cargo build --release -j"$(nproc)" >/dev/null' _ "$RACINE"
install -m 755 "$RACINE/engine/target/release/kastel" "$W/stage/kastel-bin"

if [ "${KASTEL_SANS_AGENT_HV:-0}" != 1 ]; then
  echo "== agent Hyper-V (Rust, Windows x64 par cargo-xwin)"
  "$RACINE/agent-hyperv/build-windows.sh" >/dev/null
  [ -f "$RACINE/server/kastel/agent/kastel-hv-agent.exe" ] || { echo "agent Hyper-V non construit" >&2; exit 1; }
fi

if [ "${KASTEL_SANS_PLUGIN:-0}" != 1 ] && [ -d "$RACINE/plugin" ] && [ -f "$RACINE/plugin/package.json" ]; then
  echo "== plugin du vSphere Client (Angular / Clarity)"
  ( cd "$RACINE/plugin" && { [ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null; } \
      && python3 "$RACINE/tools/plugin-i18n.py" >/dev/null && node node_modules/@angular/cli/bin/ng.js build >/dev/null )
  [ -f "$RACINE/server/kastel/static/plugin/index.html" ] || { echo "plugin non construit" >&2; exit 1; }
fi

echo "== paquet du contrôleur"
cp -r "$RACINE/server/kastel" "$W/stage/kastel"
find "$W/stage" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$W/stage"
echo "$V" > "$W/stage/kastel/VERSION"
install -m 644 "$RACINE/LICENSE" "$W/stage/kastel/LICENSE"   # servi en /LICENSE (AGPL)
# composants compilés (crates du moteur, bibliothèques du plugin) : inventaire de la page Sécurité (kastel/securite.py)
mkdir -p "$W/stage/kastel/sbom"
install -m 644 "$RACINE/engine/Cargo.lock" "$RACINE/plugin/package-lock.json" "$W/stage/kastel/sbom/"
echo "étape prête : $W/stage"

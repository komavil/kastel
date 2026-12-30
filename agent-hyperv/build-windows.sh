#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Construit l'agent Hyper-V pour Windows x64 (compilation croisée MSVC depuis Linux par cargo-xwin : SDK Windows
# téléchargé par xwin, clang-cl / lld-link de LLVM) et le pose dans server/kastel/agent/kastel-hv-agent.exe, d'où
# l'appliance le sert (Infrastructure › Hyperviseurs › Hyper-V › Ajouter un hôte).
# Prérequis : rustup target add x86_64-pc-windows-msvc ; cargo install cargo-xwin ; LLVM (clang-cl, lld-link,
# llvm-lib) dans le PATH ; KASTEL_LLVM_ROOT = racine d'un LLVM extrait hors du système (facultatif).
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
if [ -n "${KASTEL_LLVM_ROOT:-}" ]; then
  export PATH="$KASTEL_LLVM_ROOT/usr/lib/llvm-19/bin:$KASTEL_LLVM_ROOT/usr/bin:$PATH"
  export LD_LIBRARY_PATH="$KASTEL_LLVM_ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
cd "$ICI"
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$RACINE=/kastel" \
  cargo xwin build --release --target x86_64-pc-windows-msvc -j"$(nproc)"
mkdir -p "$RACINE/server/kastel/agent"
install -m 644 target/x86_64-pc-windows-msvc/release/kastel-hv-agent.exe "$RACINE/server/kastel/agent/kastel-hv-agent.exe"
echo "$RACINE/server/kastel/agent/kastel-hv-agent.exe"

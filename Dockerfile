# SPDX-License-Identifier: AGPL-3.0-or-later
# kastel — image Docker du contrôleur (API + interface HTTPS, moteur de données Rust, plugin du vSphere Client).
# Non root, données dans /data (volume), code dans l'image. Ce qui marche en conteneur et ce qui exige l'appliance
# (hot-add vSphere, montage des points, réseau de test isolé) : README.md, « Docker and Kubernetes ».
# Construction (GitHub Actions au tag, .github/workflows/image.yml) :
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=<x.y.z> -t kastel .

# ---------------------------------------------------------------- moteur de données (Rust)
# images de base épinglées par empreinte (tag@sha256) ; Dependabot (.github/dependabot.yml) propose les mises à jour
FROM rust:1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS moteur
WORKDIR /src/engine
COPY engine/ /src/engine/
RUN RUSTFLAGS="--remap-path-prefix=/src=/kastel --remap-path-prefix=/usr/local/cargo=/cargo" \
    cargo build --release --locked && install -m 755 target/release/kastel /kastel-engine

# ---------------------------------------------------------------- agent Hyper-V (Windows x64, servi aux hôtes Hyper-V)
# Compilation croisée MSVC par cargo-xwin (comme agent-hyperv/build-windows.sh) ; l'exe ne dépend pas de
# l'architecture de l'image : étape construite une fois, sur la plateforme de construction.
FROM --platform=$BUILDPLATFORM rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS agent
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends clang lld llvm \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-msvc && cargo install --locked cargo-xwin@0.25.0
WORKDIR /src/agent-hyperv
COPY agent-hyperv/ /src/agent-hyperv/
RUN RUSTFLAGS="--remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/src=/kastel" \
    cargo xwin build --release --locked --target x86_64-pc-windows-msvc \
 && install -m 644 target/x86_64-pc-windows-msvc/release/kastel-hv-agent.exe /kastel-hv-agent.exe

# ---------------------------------------------------------------- plugin du vSphere Client (Angular)
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS plugin
WORKDIR /src/plugin
COPY plugin/package.json plugin/package-lock.json /src/plugin/
RUN npm ci --no-audit --no-fund
COPY plugin/ /src/plugin/
RUN mkdir -p /src/server/kastel/static && node node_modules/@angular/cli/bin/ng.js build \
 && test -f /src/server/kastel/static/plugin/index.html

# ---------------------------------------------------------------- image finale
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG VERSION
LABEL org.opencontainers.image.title="kastel" \
      org.opencontainers.image.description="Backup and recovery for virtual machines, controller and web interface" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/komavil/kastel" \
      org.opencontainers.image.vendor="Gregory Roche"
# Paquets Debian : mêmes dépendances Python que l'appliance (suivies par le Debian Security Tracker) ; ssh pour les
# nœuds Proxmox, smbclient / sshpass / libnfs14 / zstd pour la sauvegarde de l'application (.kbak), sans montage.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-fastapi python3-uvicorn python3-pyvmomi python3-cryptography python3-httpx python3-jwt \
      python3-qrcode python3-pydantic python3-yaml python3-ldap3 \
      ca-certificates openssh-client iputils-ping smbclient sshpass libnfs14 zstd tzdata \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/opt/kastel TZ=Europe/Paris \
    KASTEL_CONTENEUR=1 KASTEL_ETC=/data/etc KASTEL_VAR=/data/var KASTEL_DEPOTS=/data/depots \
    KASTEL_MONTAGES=/data/montages KASTEL_ENGINE=/usr/bin/kastel HOME=/data/var
COPY server/kastel/ /opt/kastel/kastel/
COPY --from=plugin /src/server/kastel/static/plugin/ /opt/kastel/kastel/static/plugin/
COPY --from=moteur /kastel-engine /usr/bin/kastel
COPY --from=agent /kastel-hv-agent.exe /opt/kastel/kastel/agent/kastel-hv-agent.exe
COPY LICENSE /opt/kastel/kastel/LICENSE
COPY conteneur/entrypoint.sh /usr/local/bin/kastel-entrypoint
RUN test -n "${VERSION}" && echo "${VERSION}" > /opt/kastel/kastel/VERSION \
 && find /opt/kastel -name __pycache__ -prune -exec rm -rf {} + \
 && printf '#!/bin/sh\nexec python3 -P -s -m kastel.cli "$@"\n' > /usr/local/bin/kastel-ctl \
 && chmod 755 /usr/local/bin/kastel-ctl /usr/local/bin/kastel-entrypoint \
 && groupadd -g 1000 kastel && useradd -u 1000 -g 1000 -M -d /data/var -s /usr/sbin/nologin kastel \
 && mkdir -p /data && chown 1000:1000 /data
USER 1000:1000

# 8443 = interface, API et plugin du vSphere Client (HTTPS, certificat de l'appli dans /data/etc)
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD ["python3", "-c", "import ssl,urllib.request; urllib.request.urlopen('https://127.0.0.1:8443/health', context=ssl._create_unverified_context(), timeout=4)"]
ENTRYPOINT ["/usr/local/bin/kastel-entrypoint"]

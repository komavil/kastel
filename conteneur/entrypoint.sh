#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Démarrage de kastel dans l'image Docker : dossiers de données, certificat HTTPS de l'appli au premier démarrage
# (autosigné, SAN = KASTEL_ADRESSE et KASTEL_NOMS ; remplaçable par un certificat propre dans /data/etc/tls.crt et
# tls.key), puis le service sur 8443. Console : docker compose exec kastel kastel-ctl enroll-code | reset-admin.
set -eu
umask 077
mkdir -p "$KASTEL_ETC" "$KASTEL_VAR" "$KASTEL_DEPOTS" "$KASTEL_MONTAGES"
# certificat fourni (KASTEL_TLS_CERT / KASTEL_TLS_KEY, ex. secret Kubernetes en lecture seule) : jamais régénéré
if [ ! -s "${KASTEL_TLS_CERT:-$KASTEL_ETC/tls.crt}" ] || [ ! -s "${KASTEL_TLS_KEY:-$KASTEL_ETC/tls.key}" ]; then
  : "${KASTEL_ADRESSE:?KASTEL_ADRESSE (adresse IP ou nom DNS de kastel vu par les navigateurs et vCenter) requise}"
  # shellcheck disable=SC2086
  python3 -P -s -m kastel.cli tls "$KASTEL_ADRESSE" ${KASTEL_NOMS:-}
fi
if [ "$#" -gt 0 ]; then
  exec python3 -P -s -m kastel.cli "$@"
fi
exec python3 -P -s -m kastel.cli serve --host 0.0.0.0 --port 8443

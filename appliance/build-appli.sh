#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kastel « système immuable » à deux images : ce script construit l'image de l'APPLI (ksocle figé, contrôleur, moteur
# Rust, agent Hyper-V, plugin du vSphere Client, paquets Debian de kastel, unités), superposée au démarrage à l'image du
# SOCLE, commune à toutes les appliances et construite à part
# (appliance/socle-immuable/construction/build-socle.sh). Documentation : docs/systeme-immuable.md ;
# appliance/socle-immuable/README.md, « Deux images ».
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       image de l'appli construite sur le socle publié de DIR → dist/appli-<v>/ : kastel_<v>_<uuid>.appli.raw,
#       .appli-verity.raw, kastel_<v>.manifeste(.sig), couche.env, paquets-kastel-<v>.txt
#       --socle-precedent  socle d'avant : l'image accepte les deux (mise à jour de l'appli avant celle du socle)
#       --sans-signature   manifeste signé plus tard (flux GitHub : travail séparé, environnement protégé)
#       --etape DIR        étape déjà construite (contrôleur, moteur, plugin, agent ; flux GitHub) au lieu de la refaire ici ;
#                          son fichier COMMIT doit être le commit de l'arbre de travail
#       --cles-essai DIR   essai (flux GitHub sans secret) : kastel.gpg et socle.gpg de DIR, clés publiques jetables, remplacent
#                          celles du dépôt ; livrables nommés kastel-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kastel-<v>.ova                    VM EFI : disque système 8 Gio + disque de données 20 Gio (à la demande)
#         kastel-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         kastel-<v>-usb-amd64.img.xz       appliance complète sur clé USB
#         kastel-<v>-usb-arm64.img.xz       socle arm64 : ce seul livrable (Raspberry Pi), avec --formats usb
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kastel.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Hôte : cargo, Node.js et cargo-xwin + LLVM du compte appelant (étape) ; paquets squashfs-tools zstd fdisk dosfstools
# e2fsprogs xorriso mtools qemu-utils xz-utils gnupg curl kmod
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kastel-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
MODE="${1:-}"
case "$MODE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 0.6.2)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" ESSAI="" ETAPE="" FORMATS=iso,ova,usb
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --etape) ETAPE="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kastel.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# les accès sont gardés dans le socle (sceau « acces », 0.0.2) : sur un socle d'avant, l'interface resterait fermée
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | head -1 | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
# architecture : celle du socle (amd64, ou arm64 pour Raspberry Pi : image USB seule)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ;; arm64) SUFFIXE="-arm64" ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/kastel-publication.gpg (clé de publication à exporter, voir docs/systeme-immuable.md)" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument ; revue de sécurité S2-01)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$MODE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kastel_$V.manifeste" "kastel_$V.manifeste.sig" kastel.paires kastel.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kastel.paires" || { echo "kastel.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 20 --usb-go 16
  mv "$OUT/kastel-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  python3 -I "$ICI/../server/kastel/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kastel-setup.html"
  (cd "$OUT" && sha256sum kastel-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/kastel-"*; do mv "$f" "$OUT/kastel-essai-${f##*/kastel-}"; done
    sed -i 's/  kastel-/  kastel-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  # livrables signés aussi : l'OVA porte les clés publiques des mises à jour, son origine se vérifie (S2-05)
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mksquashfs zstd gpg gpgv modinfo; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
[ ! -e "$RACINE/server/kastel/VERSION" ] || { echo "server/kastel/VERSION présent dans les sources : à retirer" >&2; exit 2; }
[ "$(grep -oP "else '\K[^']+" "$RACINE/server/kastel/__init__.py")" = "$V" ] \
  || { echo "server/kastel/__init__.py : version différente de $V" >&2; exit 2; }
# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/server/kastel/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/server/kastel/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (server/kastel/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KASTEL_BUILD_DIR:-/var/tmp/kastel-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé (À propos, AGPL § 13) ; arbre de travail propre
# exigé, code extrait par git archive (jamais un fichier modifié ou non suivi ; revue de sécurité S2-04)
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- server engine plugin agent-hyperv appliance tools LICENSE)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700, ni lien ni dossier créé d'avance par un autre compte (/var/tmp est partagé ; revue de
# sécurité S2-03)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
install -d "$C"

if [ -n "$ETAPE" ]; then
  echo "== étape fournie : $ETAPE"
  [ "$(cat "$ETAPE/COMMIT" 2>/dev/null)" = "$COMMIT" ] || { echo "$ETAPE : étape d'un autre commit que $COMMIT" >&2; exit 1; }
  E="$W/stage"; cp -r --no-preserve=all "$ETAPE" "$E"
else
  # étape construite sous le compte appelant (cargo, npm : jamais en root), dans un dossier neuf à lui, à partir du seul
  # contenu du commit (git archive : ni fichier modifié, ni fichier ignoré par git)
  echo "== étape (moteur Rust, agent Hyper-V, plugin, contrôleur) sous $SUDO_USER"
  P="$(runuser -u "$SUDO_USER" -- mktemp -d /var/tmp/kastel-etape.XXXXXX)"
  [ -d "$P" ] && [ ! -L "$P" ] && [ "$(stat -c %u "$P")" = "$SUDO_UID" ] || { echo "dossier de l'étape invalide" >&2; exit 1; }
  runuser -u "$SUDO_USER" -- bash -c 'mkdir "$2/src" && git -C "$1" archive --format=tar HEAD | tar -x -C "$2/src"' _ "$RACINE" "$P"
  H="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  NODEBIN="$(ls -d "$H"/.nvm/versions/node/*/bin 2>/dev/null | sort -V | tail -1 || true)"   # node par nvm (plugin)
  LLVM="${KASTEL_LLVM_ROOT:-}"; [ -n "$LLVM" ] || [ ! -d "$H/.local/opt/sysroot-tools" ] || LLVM="$H/.local/opt/sysroot-tools"
  runuser -u "$SUDO_USER" -- env HOME="$H" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    ${LLVM:+KASTEL_LLVM_ROOT="$LLVM"} \
    PATH="$H/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$H/.cargo/bin${NODEBIN:+:$NODEBIN}" \
    bash "$P/src/appliance/construire-etape.sh" "$V" "$P/etape"
  E="$W/stage"; cp -r --no-preserve=all "$P/etape/stage" "$E"
  rm -rf --one-file-system "$P"
fi
# rien d'autre que des fichiers et des dossiers (l'étape vient d'un compte sans privilège)
[ -z "$(find "$E" ! -type f ! -type d -print -quit)" ] || { echo "étape : lien ou fichier spécial refusé" >&2; exit 1; }
for f in kastel-bin kastel/VERSION kastel/LICENSE kastel/agent/kastel-hv-agent.exe kastel/static/plugin/index.html; do
  [ -s "$E/$f" ] || { echo "étape incomplète : $f absent" >&2; exit 1; }
done
# moteur de l'architecture du socle (champ « machine » de l'en-tête ELF) : une étape de l'autre machine ne démarrerait pas
case "$ARCH:$(od -An -tx1 -j18 -N1 "$E/kastel-bin" | tr -d ' ')" in amd64:3e|arm64:b7) ;;
  *) echo "moteur compilé pour une autre architecture que $ARCH" >&2; exit 1 ;; esac
echo "$COMMIT" > "$E/kastel/COMMIT"
find "$E" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$E"

echo "== paquets Debian de kastel, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# comptes à numéros fixes posés avant les paquets : leurs scripts d'installation les reprennent
install -m 0644 "$ICI/sysusers.d/00-kastel.conf" "$R/usr/lib/sysusers.d/00-kastel.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/00-kastel.conf
# seulement ce que le socle n'a pas (il fournit déjà fastapi, uvicorn, cryptography, PyYAML, qrcode, sqlite, nftables,
# e2fsprogs, dmsetup, fuse3, curl, open-vm-tools…) : hyperviseurs et annuaire (pyvmomi, httpx, jwt, ldap3, ssh) ; points
# et dépôts (ntfs-3g, nfs-common, cifs-utils, smbclient) ; bandes (open-iscsi, mtx, mt-st, sg3-utils, lsscsi) ;
# lsof : occupation d'un montage. Aucun module noyau : fuse, st, sg, ch, iscsi_tcp… viennent du socle
# ntfs-3g : refait à partir des sources de sid tant que Debian 13 garde des failles ouvertes (refaire-ntfs-3g.sh)
PAQUETS="python3-pyvmomi python3-httpx python3-jwt python3-ldap3 ntfs-3g nfs-common cifs-utils smbclient \
openssh-client open-iscsi mtx mt-st sg3-utils lsscsi lsof"
mkdir -p "$W/refaits"
NTFS="$("$ICI/refaire-ntfs-3g.sh" "$W/refaits")"      # vide : Debian 13 a publié une autre version, prise telle quelle
if [ -n "$NTFS" ]; then
  mkdir "$R/tmp/refaits" && cp "$W/refaits/"*.deb "$R/tmp/refaits/"
  PAQUETS="${PAQUETS/ ntfs-3g / } $(cd "$R" && printf '/%s ' tmp/refaits/*.deb)"
fi
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 apt-get install -y --no-install-recommends $PAQUETS
rm -rf "$R/tmp/refaits"
if [ -n "$NTFS" ]; then
  chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' ntfs-3g | grep -Eq '^ii .*\+socle1$' || { echo "ntfs-3g : paquet refait non installé" >&2; exit 1; }
fi

echo "== kastel dans l'image"
install -d -m 0755 "$R/usr/lib/kastel" "$R/usr/lib/kastel-socle"
cp -a "$E/kastel" "$R/usr/lib/kastel/kastel"
git -C "$RACINE" archive --format=tar HEAD appliance/kastel_socle | tar -x -C "$R/usr/lib/kastel-socle" --strip-components=1
install -m 0755 "$E/kastel-bin" "$R/usr/bin/kastel"
install -m 0755 "$ICI/kastel-ctl" "$R/usr/sbin/kastel-ctl"
install -m 0644 "$ICI/systemd/kastel.service" "$R/etc/systemd/system/kastel.service"      # les autres : kastel-ctl unites
install -m 0644 "$ICI/nftables.conf" "$R/etc/nftables.conf"
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/kastel.conf"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
install -m 0644 "$ICI/udev/59-kastel-invites.rules" "$R/usr/lib/udev/rules.d/59-kastel-invites.rules"
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" > "$W/app.conf"
install -m 0644 "$W/app.conf" "$R/usr/lib/socle-immuable/app.conf"
# failles connues examinées une par une (page Sécurité, KASTEL_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kastel/vex.cdx.json"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh "$V"
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|python3-pip|python3-dev|docker\.io|docker-ce|containerd|podman)(-[0-9.]+)?(-x86-64-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/kastel-ctl /usr/bin/kastel /usr/lib/kastel/kastel/cli.py \
         /usr/lib/kastel/kastel/_vendor/ksocle/appliance/moteur.py /usr/lib/kastel-socle/kastel_socle/__init__.py /usr/lib/socle-immuable/socle.py /usr/sbin/rsyslogd \
         /usr/sbin/nft /usr/bin/openssl /usr/bin/ssh /usr/bin/ssh-keygen /usr/bin/ssh-keyscan /usr/sbin/mount.nfs \
         /usr/sbin/mount.cifs /usr/bin/smbclient /usr/sbin/iscsiadm /usr/sbin/mtx /usr/bin/mt-st /usr/bin/sg_raw \
         /usr/bin/lsscsi /usr/bin/ntfs-3g /usr/bin/lsof /usr/bin/fusermount3; do
  chroot "$R" test -e "$f" || { echo "image : $f absent" >&2; exit 1; }
done
# aucun exécutable setuid ajouté au socle ; aucun module noyau
SUID="$(find "$C/haut" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
# code de l'appli importable avec les paquets de l'image, moteur lançable
chroot "$R" /bin/sh -c 'd=$(mktemp -d) && cd / && KASTEL_VAR=$d KASTEL_ETC=$d KASTEL_NO_WORKERS=1 PYTHONPATH=/usr/lib/kastel python3 -P -s -B -c "import kastel, kastel.app, kastel.cli, kastel.reglages_socle; assert kastel.__version__ == \"'"$V"'\", kastel.__version__" && rm -rf "$d"' \
  || { echo "image : kastel $V non importable" >&2; exit 1; }
chroot "$R" env -i PYTHONPATH=/usr/lib/kastel-socle:/usr/lib/kastel/kastel/_vendor python3 -B -P -s -c 'import kastel_socle, ksocle; from ksocle.appliance import moteur; import kastel_socle.configuration; assert ksocle.integrite()["ok"], ksocle.integrite()' \
  || { echo "image : kastel_socle non importable" >&2; exit 1; }
chroot "$R" /usr/bin/kastel --version >/dev/null || { echo "image : moteur kastel non lançable" >&2; exit 1; }
[ ! -e "$R/etc/iscsi/initiatorname.iscsi" ] || { echo "nom d'initiateur iSCSI dans l'image" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
chroot "$R" systemctl is-enabled kastel.service kastel-premier.service kastel-socle.service kastel-socle-config.service kastel-coupure.service kastel-coupure.path kastel-coupure.timer nftables.service socle-sain.service socle-integrite.timer >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer open-iscsi.service iscsid.service rpcbind.socket rpcbind.service; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }

echo "== image, empreinte, manifeste"
# aucun module noyau : l'image accepte les socles suivants de la même série x.y, tant que leur niveau de compatibilité
# (SYSEXT_LEVEL) et les fichiers repris ne changent pas. Un nouveau socle se publie donc sans reconstruire kastel : la
# paire est essayée au banc, puis ajoutée à la liste signée.
SVER="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1)"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kastel --socle-max "${SVER%.*}.999" --label KASTEL --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kastel_$V.manifeste" "$OUT/kastel_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"

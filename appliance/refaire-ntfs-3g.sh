#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ntfs-3g refait pour Debian 13 à partir des sources Debian de sid (1:2026.11.30-2), qui corrigent des failles que la version de
# Debian 13 (1:2022.10.3-5+deb13u3) garde ouvertes : CVE-2026-138546, 156899, 156904, 156906 et 156908.
#
#   refaire-ntfs-3g.sh <dossier de sortie>   → chemins des paquets refaits sur la sortie, un par ligne (libntfs-3g92, ntfs-3g) ;
#                                              rien si Debian 13 a publié une autre version
#
# Sources prises par « apt-get source » dans l'archive datée de Debian (snapshot.debian.org) : signature de l'archive vérifiée par
# apt, puis empreinte du .dsc comparée à celle qui a été relue. Seules les SOURCES viennent de sid ; compilation et bibliothèques
# viennent de Debian 13, dans un environnement jetable (mmdebstrap) qui ne reste pas. Aucune ligne de code n'est changée.
# ntfs-3g n'a pas de suite d'essais : essai d'aller-retour sur une image NTFS (création, écriture, lecture, contrôle).
# Version « 1:2022.10.3-5+deb13u3+really2026.11.30.2+socle1 » (usage Debian « +really ») : toute mise à jour de sécurité de
# Debian 13 (deb13u4…) passe devant, la veille Debian la signale, et ce script ne refait alors plus rien.
# Reproductible : même chemin de construction, dates figées, compilation dans un environnement neuf.
set -euo pipefail
umask 022
[ $# = 1 ] && [ -d "$1" ] || { echo "usage : refaire-ntfs-3g.sh <dossier>" >&2; exit 2; }
OUT="$(cd "$1" && pwd)"
ATTENDUE='1:2022.10.3-5+deb13u3'                 # version de Debian 13 que ce paquet remplace
SOURCE='1:2026.11.30-2'                          # sources de sid
SOMME_DSC=f211c62e1d14f5c3799da9e0f9fc37d54a17d30f37ca10b36eb7e37798f96c76
INSTANTANE=20261206T000000Z
REFAITE="$ATTENDUE+really2026.11.30.2+socle1"
MODE=unshare; [ "$(id -u)" != 0 ] || MODE=root
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
cat > "$T/construire" <<'DEDANS'
#!/bin/sh
# dans l'environnement jetable, en root ; la compilation et l'essai se font sous un compte sans droits
set -eu
export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive
cd /tmp/refaire
DISPO="$(apt-cache policy ntfs-3g | sed -n 's/^ *Candidate: //p')"
if [ "$DISPO" != "$1" ]; then
  echo "ntfs-3g : Debian 13 publie $DISPO, ce paquet remplace $1 : paquet Debian gardé" >&2
  : > autre-version
  exit 0
fi
apt-get install -y --no-install-recommends fakeroot passwd >&2
apt-get build-dep -y --no-install-recommends "ntfs-3g=$2" >&2
useradd -r -m -d /construction -s /bin/sh constructeur
cd /construction
cat > travail <<'TRAVAIL'
set -eu
cd /construction
apt-get source --download-only --only-source "ntfs-3g=$2" >&2
echo "$3  ntfs-3g_2026.11.30-2.dsc" | sha256sum -c - >&2
dpkg-source -x ntfs-3g_2026.11.30-2.dsc src >&2
cd src
{ printf 'ntfs-3g (%s) trixie; urgency=high\n\n  * Sources de %s compilées pour Debian 13 : CVE-2026-138546, CVE-2026-156899,\n    CVE-2026-156904, CVE-2026-156906, CVE-2026-156908.\n\n -- socle-immuable <socle-immuable@users.noreply.github.com>  Tue, 29 Dec 2026 00:00:00 +0000\n\n' "$4" "$2"
  cat debian/changelog; } > ../journal && cp ../journal debian/changelog
DEB_BUILD_OPTIONS="parallel=$(nproc)" dpkg-buildpackage -us -uc -b >&2
# essai : les programmes et la bibliothèque des paquets, pas ceux de l'arbre de construction
mkdir ../essai && cd ../essai
for p in ../libntfs-3g92_*.deb ../ntfs-3g_*.deb; do dpkg-deb -x "$p" .; done
L="$(dirname "$(find . -name 'libntfs-3g.so.92*' -type f | head -1)")"
e() { p="$1"; shift; LD_LIBRARY_PATH="$PWD/$L" "$PWD/$p" "$@"; }
truncate -s 32M image
e usr/sbin/mkntfs -F -q -s 512 -p 0 -H 255 -S 63 -L essai image >&2
head -c 3000000 /dev/urandom > donnees
e usr/sbin/ntfscp -f image donnees copie.bin >&2
e usr/bin/ntfscat -f image copie.bin | cmp - donnees
e usr/bin/ntfsls -f image | grep -qx copie.bin
e usr/bin/ntfs-3g.probe --readonly image
e usr/bin/ntfsfix -n image >&2
[ -z "$(find . -type f -perm /6000)" ]
echo "ntfs-3g : essai d'aller-retour réussi" >&2
TRAVAIL
chown -R constructeur /construction
runuser -u constructeur -- env HOME=/construction sh travail "$1" "$2" "$3" "$4"
cp /construction/libntfs-3g92_*.deb /tmp/refaire/lib.deb
cp /construction/ntfs-3g_*.deb /tmp/refaire/outil.deb
DEDANS
chmod 0755 "$T/construire"
D=http://deb.debian.org/debian S=http://security.debian.org/debian-security
# archive datée : son index a dépassé sa date de validité par nature ; signature et empreintes restent vérifiées
mmdebstrap --mode="$MODE" --variant=buildd --format=null \
  --customize-hook='mkdir -p "$1/tmp/refaire"' \
  --customize-hook="upload '$T/construire' /tmp/refaire/construire" \
  --customize-hook="chroot \"\$1\" sh /tmp/refaire/construire '$ATTENDUE' '$SOURCE' '$SOMME_DSC' '$REFAITE'" \
  --customize-hook='touch "$1/tmp/refaire/lib.deb" "$1/tmp/refaire/outil.deb"' \
  --customize-hook="download /tmp/refaire/lib.deb '$T/lib.deb'" \
  --customize-hook="download /tmp/refaire/outil.deb '$T/outil.deb'" \
  trixie /dev/null \
  "deb $D trixie main" "deb $D trixie-updates main" "deb $S trixie-security main" \
  "deb-src [check-valid-until=no] http://snapshot.debian.org/archive/debian/$INSTANTANE sid main" >&2
[ -s "$T/lib.deb" ] && [ -s "$T/outil.deb" ] || exit 0
A="$(dpkg-deb -f "$T/outil.deb" Architecture)"
for x in lib:libntfs-3g92 outil:ntfs-3g; do
  f="$T/${x%%:*}.deb" n="${x#*:}"
  [ "$(dpkg-deb -W --showformat='${Package} ${Version}' "$f")" = "$n $REFAITE" ] || { echo "$n : paquet refait inattendu" >&2; exit 1; }
  install -m 0644 "$f" "$OUT/${n}_${REFAITE#*:}_$A.deb"
  echo "$OUT/${n}_${REFAITE#*:}_$A.deb"
done

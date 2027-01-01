#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kastel, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, NTP, réseau et /etc/hosts viennent de la configuration signée, appliquée à
# chaque démarrage. Comptes : sysusers.d/00-kastel.conf.
set -e
V="$1"
chown -R root:root /usr/lib/kastel /usr/lib/kastel-socle /usr/bin/kastel /usr/sbin/kastel-ctl /etc/nftables.conf /etc/systemd/system/kastel*
chmod -R u=rwX,go=rX /usr/lib/kastel /usr/lib/kastel-socle
chmod 755 /usr/bin/kastel /usr/sbin/kastel-ctl
chmod 644 /etc/nftables.conf /etc/systemd/system/kastel*
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; dépôts et points montés sous /srv/kastel
mkdir -p /etc/kastel /var/lib/kastel /srv/kastel/depots /srv/kastel/montages
chmod 700 /etc/kastel /var/lib/kastel
# coupure automatique de l'administration : état effectif, hors des données (SOCLE_PERSISTE)
install -d -o root -g root -m 0700 /var/lib/kastel-coupure
# unités communes (moteur root, configuration, premier démarrage, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kastel-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kastel*
chmod 644 /etc/systemd/system/kastel*
# aucun service à l'écoute hors 443 : client NFS 4 seulement (ni rpcbind ni statd)
systemctl mask rpcbind.service rpcbind.socket rpc-statd.service rpc-statd-notify.service nfs-blkmap.service
# kastel monte en root : aucun exécutable setuid ajouté (NoNewPrivileges les rendrait de toute façon sans effet)
for f in /usr/sbin/mount.nfs /usr/sbin/mount.cifs /usr/bin/ntfs-3g; do
  chmod u-s,g-s "$f"
done
# la commande mt reste celle du socle : kastel appelle mt-st par son nom
update-alternatives --set mt "$(update-alternatives --list mt | grep gnu)"
# première carte : management ; la seconde (réseau de test isolé) reste sans adresse, pilotée par kastel ; ces deux
# fichiers passent avant le DHCP par défaut du socle (90-socle-defaut) et sont réécrits au premier démarrage par adresse MAC
echo kastel > /etc/hostname
printf '[Match]\nName=ens192\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/10-kastel.network
printf '[Match]\nName=ens224\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n' > /etc/systemd/network/20-kastel-test.network
# sans numéro de version : un fichier de /etc changé ici écarterait la mise en service à chaud à chaque version
printf '\nkastel \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nAdministration : https://\\4/\n\n' > /etc/issue.d/kastel.issue
# loop pour les points, fuse pour le moteur, device-mapper pour les volumes : modules du noyau du socle
printf 'loop\nfuse\ndm_mod\n' > /etc/modules-load.d/kastel.conf
# bandes LTO (bandes.py) : nom d'initiateur iSCSI propre à chaque appliance, tiré par kastel au premier usage et
# gardé dans sa base ; celui que le paquet open-iscsi a écrit à la construction serait le même partout
rm -f /etc/iscsi/initiatorname.iscsi
# ni connexion iSCSI automatique au démarrage ni iscsid démarré sans nom d'initiateur (il échouerait) : kastel pose
# le nom puis iscsid démarre à la première commande iscsiadm (socket local iscsid.socket)
systemctl disable open-iscsi.service iscsid.service 2>/dev/null || true
systemctl enable iscsid.socket

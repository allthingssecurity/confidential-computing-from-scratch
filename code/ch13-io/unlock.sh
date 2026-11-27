#!/bin/sh
# Open an encrypted disk whose key only an attested VM can get.
# Usage: sudo ./unlock.sh BROKER-URL [IMAGE]
#   First run: makes IMAGE (a 256 MiB file standing in for a disk),
#   formats it with LUKS2 using the broker's key, and mounts it.
#   Later runs: asks the broker again and mounts it.
set -e
BROKER=${1:?usage: unlock.sh BROKER-URL [IMAGE]}
IMG=${2:-secret.img}
KEY=/dev/shm/disk.key           # tmpfs: RAM only, so encrypted RAM
CLIENT="$(dirname "$0")/../ch11-secret/client.py"
trap 'rm -f "$KEY"' EXIT
bookpy -W ignore "$CLIENT" "$BROKER" "$KEY"
if [ ! -f "$IMG" ]; then
  truncate -s 256M "$IMG"
  cryptsetup luksFormat -q --type luks2 --key-file "$KEY" "$IMG"
  cryptsetup open --key-file "$KEY" "$IMG" secretdisk
  mkfs.ext4 -q /dev/mapper/secretdisk
else
  cryptsetup open --key-file "$KEY" "$IMG" secretdisk
fi
mkdir -p /mnt/secret
mount /dev/mapper/secretdisk /mnt/secret
echo "mounted /mnt/secret"

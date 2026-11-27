#!/bin/sh
# Unmount and close the encrypted disk.  Usage: sudo ./lock.sh
set -e
umount /mnt/secret
cryptsetup close secretdisk
echo "closed"

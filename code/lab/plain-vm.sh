#!/bin/sh
# Create an ordinary VM on the same AMD hardware, for comparison.
# Usage: ./plain-vm.sh NAME [MACHINE]
set -e
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: plain-vm.sh NAME [MACHINE]}
gcloud compute instances create "$NAME" --project="$PROJECT" --zone="$ZONE" \
  --machine-type="${2:-n2d-standard-2}" --min-cpu-platform="AMD Milan" \
  --image-family="$IMAGE_FAMILY" --image-project="$IMAGE_PROJECT" \
  --boot-disk-size=10GB --shielded-secure-boot --shielded-vtpm

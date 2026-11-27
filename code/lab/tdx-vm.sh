#!/bin/sh
# Create an Intel TDX confidential VM.  Usage: ./tdx-vm.sh NAME [MACHINE]
set -e
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: tdx-vm.sh NAME [MACHINE]}
gcloud compute instances create "$NAME" --project="$PROJECT" --zone="$ZONE" \
  --machine-type="${2:-c3-standard-4}" \
  --confidential-compute-type=TDX --maintenance-policy=TERMINATE \
  --image-family="$IMAGE_FAMILY" --image-project="$IMAGE_PROJECT" \
  --boot-disk-size=10GB --shielded-secure-boot --shielded-vtpm

#!/bin/sh
# Create an AMD SEV-SNP confidential VM.  Usage: ./snp-vm.sh NAME [MACHINE]
set -e
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: snp-vm.sh NAME [MACHINE]}
gcloud compute instances create "$NAME" --project="$PROJECT" --zone="$ZONE" \
  --machine-type="${2:-n2d-standard-2}" --min-cpu-platform="AMD Milan" \
  --confidential-compute-type=SEV_SNP --maintenance-policy=TERMINATE \
  --image-family="$IMAGE_FAMILY" --image-project="$IMAGE_PROJECT" \
  --boot-disk-size=10GB --shielded-secure-boot --shielded-vtpm

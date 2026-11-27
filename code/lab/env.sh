# Settings shared by the lab scripts. Change ZONE if your region is far away;
# it must offer AMD Milan (n2d) and Intel Sapphire Rapids (c3) machines.
: "${PROJECT:=$(gcloud config get-value project 2>/dev/null)}"
: "${ZONE:=us-central1-a}"
IMAGE_FAMILY=ubuntu-2404-lts-amd64
IMAGE_PROJECT=ubuntu-os-cloud

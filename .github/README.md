# Confidential Computing from Scratch: the code

This is the code for the book **[Confidential Computing from Scratch](https://leanpub.com/confidentialcomputingfromscratch)**:
how AMD SEV-SNP and Intel TDX keep a virtual machine's memory and secrets from the cloud that runs it, how a remote
party checks what a VM booted before trusting it with a key, and where the guarantees stop.

Every program here ran on real Google Cloud confidential VMs, and `results/raw/` holds the outputs the book quotes.

## What's where

| Folder | Chapter | What it does |
|---|---|---|
| `code/lab/` | 3 | create, set up, use and delete the lab VMs (SEV-SNP, TDX and plain) with `gcloud` |
| `code/ch03-hello/` | 3 | ask a VM for its first signed report |
| `code/ch04-memory/` | 4 | the C-bit, SEV_STATUS, accepting memory, what encryption costs |
| `code/ch06-measure/` | 6 | probe what was measured, check Google's launch endorsement |
| `code/ch07-dataplane/` | 7 | CPU, memory, disk and network costs against a plain VM |
| `code/ch08-tdx/` | 8 | parse and verify an Intel TDX quote |
| `code/ch09-verify/` | 9 | verify an AMD SEV-SNP report from scratch, and a fake host |
| `code/ch10-request/` | 10 | ask the AMD Secure Processor for a report through the kernel |
| `code/ch11-secret/` | 11 | a small key broker that releases a secret only to a VM it trusts, and attacks on it |
| `code/ch12-gaps/` | 12 | replay the event log against the TDX RTMRs |
| `code/ch13-io/` | 13 | an encrypted disk unlocked with a released key, and what the host sees |
| `results/raw/` | all | the real outputs quoted in the book |
| `results/data/` | all | saved reports, quotes and certificates |

## Before you start

- **Your laptop (macOS or Linux):** a terminal, git, and Google's `gcloud` CLI (`brew install --cask gcloud-cli` on
  macOS, Google's apt repository on Ubuntu/Debian, or Cloud Shell). Python 3, jq and openssl for the few examples
  that read saved reports on the laptop. No Rust and no compiler.
- **Google Cloud:** an account with billing, a project of your own, the Compute Engine API switched on, and quota
  for N2D and C3 vCPUs. Confidential VMs are not in the free tier (the whole lab is about $0.67 an hour), so set a
  budget alert and delete VMs when you stop.
- **The VMs:** build tools, iperf3, fio, cryptsetup, tpm2-tools and a Python venv with `cryptography` 50.0.2, all
  installed by `code/lab/setup-vm.sh`.

The book's "Before you start" section covers each step, and chapter 3 builds the lab.

## Running the lab

You need a Google Cloud account with billing and `gcloud` (Cloud Shell works). Chapter 3 walks through it; in short:

    cd code/lab
    ./snp-vm.sh snp1 && ./tdx-vm.sh tdx1 && ./plain-vm.sh plain1
    ./wait.sh snp1 && ./setup-vm.sh snp1
    ./copy-to.sh snp1 ../ch03-hello && ./on.sh snp1 'cd ch03-hello && sudo ./hello-report.sh "hello"'
    ./down.sh snp1 tdx1 plain1        # delete the VMs when you're done

A confidential VM costs about 10% more than the same plain VM. Delete the VMs when you stop for the day.

## Notes

- In `results/raw/`, the lab's external IP addresses, the Google Cloud project ID and one instance ID have been
  masked (`34.60.x.x`, `my-project`, `1234567890123456789`). Everything else is as it came off the VMs.
- The certificates in `code/ch09-verify/certs/` and `results/data/` are AMD's and Google's public certificates.
- This is teaching code. The key broker in chapter 11 shows the checks a real one needs; it is not a product.

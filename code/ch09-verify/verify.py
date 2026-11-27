#!/usr/bin/env python3
"""Verify an SEV-SNP attestation report from scratch.

Usage: verify.py REPORT.bin [CERT-DIR]

CERT-DIR holds vcek.der, ask.der and ark.der as handed out by the host
(chapter 10).  Without it, the certificates come from AMD's key server.

1. Get AMD's root (ARK) and signing (ASK) certificates, and the
   certificate for the exact chip and firmware versions in the report
   (VCEK), from AMD's key server.  Cached in ./certs/.
2. Check the chain ARK -> ASK -> VCEK.
3. Check the VCEK's signature over the report.
4. Print what the report says.
"""
import hashlib, os, sys, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import \
    encode_dss_signature
import snpreport

KDS = "https://kdsintf.amd.com/vcek/v1/Milan"
# SHA-256 of the Milan ARK's public key.  A root you download is only
# worth something if you already know what it should be.
ARK_KEY_SHA256 = ("9f056bee44377e29308cb5ffa895bdfb"
                  "62d18881fa6bed8d6f075b0204089cb9")
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")

def fetch(url, name):
    path = os.path.join(CACHE, name)
    if not os.path.exists(path):
        os.makedirs(CACHE, exist_ok=True)
        with urllib.request.urlopen(url, timeout=20) as r:
            open(path, "wb").write(r.read())
    return open(path, "rb").read()

def amd_certs(report):
    chain = x509.load_pem_x509_certificates(
        fetch(f"{KDS}/cert_chain", "milan-cert-chain.pem"))
    ask, ark = chain                       # AMD sends the ASK first
    t = report["reported_tcb"]
    chip = report["chip_id"].hex()
    url = (f"{KDS}/{chip}?blSPL={t['bootloader']:02d}"
           f"&teeSPL={t['tee']:02d}&snpSPL={t['snp']:02d}"
           f"&ucodeSPL={t['microcode']:02d}")
    vcek = x509.load_der_x509_certificate(fetch(
        url, f"vcek-{chip[:16]}-{t['snp']}-{t['microcode']}.der"))
    return ark, ask, vcek

def host_certs(folder):
    load = lambda n: x509.load_der_x509_certificate(
        open(os.path.join(folder, n), "rb").read())
    return load("ark.der"), load("ask.der"), load("vcek.der")

def check_ark_pinned(ark):
    key = ark.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(key).hexdigest() != ARK_KEY_SHA256:
        raise ValueError("this is not AMD's Milan root key")

def check_rsa_pss(issuer, cert):
    """AMD signs its certificates with RSA-PSS, SHA-384, 48-byte salt."""
    issuer.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes,
        padding.PSS(padding.MGF1(hashes.SHA384()), 48), hashes.SHA384())

def check_report(vcek, report):
    """The chip signs with ECDSA on curve P-384 over SHA-384."""
    sig = encode_dss_signature(report["sig_r"], report["sig_s"])
    vcek.public_key().verify(sig, report["signed_bytes"],
                             ec.ECDSA(hashes.SHA384()))

def vcek_matches(vcek, report):
    """The VCEK carries the versions it was made for; they must agree."""
    oid = lambda n: x509.ObjectIdentifier(f"1.3.6.1.4.1.3704.1.{n}")
    ext = lambda n: vcek.extensions.get_extension_for_oid(oid(n)).value
    t = report["reported_tcb"]
    want = {"3.1": t["bootloader"], "3.2": t["tee"], "3.3": t["snp"],
            "3.8": t["microcode"]}
    for n, v in want.items():
        # each value is DER: INTEGER tag, length, then the number
        if ext(n).value[-1] != v:
            raise ValueError(f"VCEK version {n} does not match the report")
    if ext("4").value != report["chip_id"]:
        raise ValueError("VCEK was made for a different chip")

def main():
    data = open(sys.argv[1], "rb").read()
    report = snpreport.parse(data)
    if len(sys.argv) > 2:
        ark, ask, vcek = host_certs(sys.argv[2])
    else:
        ark, ask, vcek = amd_certs(report)
    check_ark_pinned(ark)
    check_rsa_pss(ark, ark)
    print("ARK  AMD's root key, signed by itself ok")
    check_rsa_pss(ark, ask)
    print("ASK  signed by the ARK                ok")
    check_rsa_pss(ask, vcek)
    print("VCEK signed by the ASK                ok")
    vcek_matches(vcek, report)
    print("VCEK made for this chip and versions  ok")
    check_report(vcek, report)
    print("report signed by the VCEK             ok")
    print()
    print("measurement ", report["measurement"].hex())
    print("report_data ", report["report_data"].rstrip(b" \0"))
    print("policy      ", hex(report["policy"]),
          ", ".join(snpreport.policy_flags(report["policy"])))
    print("vmpl        ", report["vmpl"])
    print("tcb         ", report["reported_tcb"])
    print("chip_id     ", report["chip_id"].hex()[:32] + "...")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("REJECTED:", type(e).__name__, e)
        sys.exit(1)

#!/usr/bin/env python3
"""Check a launch measurement against Google's signed endorsement.

Usage: endorsement.py REPORT.bin [VCPUS]     (AMD SEV-SNP report)
       endorsement.py QUOTE.bin              (Intel TDX quote)

Downloads Google's endorsement for the measurement in the report, checks
that Google's root key signed it, and prints the fingerprints Google
expects: per vCPU count on AMD, per memory size on Intel.
"""
import sys, urllib.request
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

BUCKET = "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm"
ROOT = "https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt"

def varint(buf, i):
    v = shift = 0
    while True:
        b = buf[i]; i += 1
        v |= (b & 0x7F) << shift; shift += 7
        if b < 0x80: return v, i

def protobuf(buf):
    """Yield (field number, value) from protobuf bytes; enough for this."""
    i = 0
    while i < len(buf):
        key, i = varint(buf, i)
        if key & 7 == 0:                       # an integer
            v, i = varint(buf, i)
        elif key & 7 == 2:                     # bytes, or a nested message
            n, i = varint(buf, i)
            v, i = buf[i:i + n], i + n
        else:
            raise ValueError(f"wire type {key & 7} not needed here")
        yield key >> 3, v

def fetch(url):
    with urllib.request.urlopen(url, timeout=20) as r:
        return r.read()

def pss_verify(cert, signature, data):
    cert.public_key().verify(signature, data, padding.PSS(
        padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH),
        hashes.SHA256())

report = open(sys.argv[1], "rb").read()
if len(report) == 1184:                        # AMD: MEASUREMENT at 0x90
    kind, measurement = "sevsnp", report[0x90:0x90 + 48].hex()
else:                                          # Intel: MRTD in the TD report
    kind, measurement = "tdx", report[48 + 136:48 + 136 + 48].hex()
print("report measurement:", measurement[:32] + "...")

outer = dict(protobuf(fetch(f"{BUCKET}/{kind}/{measurement}.binarypb")))
golden, signature = outer[1], outer[2]
fields = dict(protobuf(golden))
root = x509.load_der_x509_certificate(fetch(ROOT))
signer = x509.load_der_x509_certificate(fields[4])

pss_verify(root, signer.signature, signer.tbs_certificate_bytes)
name = signer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
print("signer certificate:", name, "(signed by Google's root)")
pss_verify(signer, signature, golden)
print("endorsement:        signed by that certificate")
print("firmware SHA-384:  ", fields[5].hex()[:32] + "...")

if kind == "tdx":
    for num, v in protobuf(fields[8]):         # the TDX part
        if num == 2:                           # one entry per memory size
            m = dict(protobuf(v))
            mark = "<- this quote" if m[3].hex() == measurement else ""
            size = f"{m[1]} GiB" if m.get(1) else "any size"
            print(f"  {size:>8}  {m[3].hex()[:32]}...  {mark}")
    sys.exit(0)

expected = {}
for num, v in protobuf(fields[7]):             # the SEV-SNP part
    if num == 2:                               # map: vCPU count -> fingerprint
        entry = dict(protobuf(v))
        expected[entry[1]] = entry[2].hex()
for vcpus in sorted(expected):
    mark = "<- this report" if expected[vcpus] == measurement else ""
    print(f"  {vcpus:3} vCPUs  {expected[vcpus][:32]}...  {mark}")
if len(sys.argv) > 2:
    ok = expected.get(int(sys.argv[2])) == measurement
    print(f"matches {sys.argv[2]} vCPUs:", "yes" if ok else "NO")
    sys.exit(0 if ok else 1)

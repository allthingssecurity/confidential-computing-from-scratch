#!/usr/bin/env python3
"""Read and verify an Intel TDX quote (version 4) from scratch.

Usage: tdxquote.py QUOTE.bin

Checks three signatures and one hash:
  1. Intel's root CA -> platform CA -> PCK certificate (this CPU)
  2. the PCK key signed the quoting enclave's report
  3. that report vouches for the attestation key (a SHA-256 hash)
  4. the attestation key signed the quote (header + TD report)
"""
import hashlib, struct, sys, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import \
    encode_dss_signature

ROOT_URL = ("https://certificates.trustedservices.intel.com/"
            "Intel_SGX_Provisioning_Certification_RootCA.cer")

def ecdsa_ok(pub, sig64, data):
    r, s = (int.from_bytes(sig64[i:i + 32], "big") for i in (0, 32))
    pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))

def raw_p256(xy):
    return ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), b"\x04" + xy)

def main():
    q = open(sys.argv[1], "rb").read()
    version, key_type, tee_type = struct.unpack_from("<HHI", q, 0)
    print(f"quote version {version}, key type {key_type}, tee {tee_type:#x}")

    # The TD report body: 584 bytes after the 48-byte header.
    body = q[48:48 + 584]
    names = [("tee_tcb_svn", 16), ("mr_seam", 48), ("mr_signer_seam", 48),
             ("seam_attributes", 8), ("td_attributes", 8), ("xfam", 8),
             ("mr_td", 48), ("mr_config_id", 48), ("mr_owner", 48),
             ("mr_owner_config", 48), ("rtmr0", 48), ("rtmr1", 48),
             ("rtmr2", 48), ("rtmr3", 48), ("report_data", 64)]
    td, off = {}, 0
    for name, n in names:
        td[name], off = body[off:off + n], off + n

    # The signature section.
    (sig_len,) = struct.unpack_from("<I", q, 632)
    sig = q[636:636 + sig_len]
    quote_sig, attest_key = sig[0:64], sig[64:128]
    cert_type, cert_size = struct.unpack_from("<HI", sig, 128)
    assert cert_type == 6, "expected QE report certification data"
    qe = sig[134:134 + cert_size]
    qe_report, qe_sig = qe[0:384], qe[384:448]
    (auth_len,) = struct.unpack_from("<H", qe, 448)
    qe_auth = qe[450:450 + auth_len]
    inner_type, inner_size = struct.unpack_from("<HI", qe, 450 + auth_len)
    assert inner_type == 5, "expected a PEM certificate chain"
    pem = qe[456 + auth_len:456 + auth_len + inner_size]
    pck, platform_ca, root = x509.load_pem_x509_certificates(pem)

    # 1. The certificate chain, ending at a root we got from Intel directly.
    with urllib.request.urlopen(ROOT_URL, timeout=20) as r:
        intel_root = x509.load_der_x509_certificate(r.read())
    spki = lambda c: c.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert spki(root) == spki(intel_root), "root is not Intel's"
    for issuer, cert in ((root, root), (root, platform_ca), (platform_ca, pck)):
        issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                   ec.ECDSA(cert.signature_hash_algorithm))
    print("Intel root -> platform CA -> PCK         ok")
    # 2. The PCK key (this CPU) signed the quoting enclave's report.
    ecdsa_ok(pck.public_key(), qe_sig, qe_report)
    print("PCK signed the quoting enclave report    ok")
    # 3. The enclave's report data holds a hash of the attestation key.
    want = hashlib.sha256(attest_key + qe_auth).digest()
    assert qe_report[320:352] == want, "attestation key not vouched for"
    print("enclave vouches for the attestation key  ok")
    # 4. The attestation key signed header + TD report.
    ecdsa_ok(raw_p256(attest_key), quote_sig, q[:632])
    print("attestation key signed the quote         ok")
    print()
    debug = td["td_attributes"][0] & 1
    print("td_attributes", td["td_attributes"].hex(), "(DEBUG on)" if debug
          else "(debug off)")
    for name in ("mr_td", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
        print(f"{name:13} {td[name].hex()[:48]}...")
    print("report_data  ", td["report_data"].rstrip(b" \0"))

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("REJECTED:", type(e).__name__, e)
        sys.exit(1)

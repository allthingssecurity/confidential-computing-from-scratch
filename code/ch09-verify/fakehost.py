#!/usr/bin/env python3
"""Play a host that lies: make our own ARK, ASK and VCEK, and sign a report
that no confidential VM ever produced.  Shows why verify.py pins the ARK.

Usage: fakehost.py REAL-REPORT.bin OUT-DIR
Writes OUT-DIR/report.bin and OUT-DIR/ark.der, ask.der, vcek.der.
"""
import datetime, os, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import \
    decode_dss_signature
from cryptography.x509.oid import NameOID
import snpreport, verify

def der_int(n):
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return bytes([2, len(b)]) + b

def make_cert(subject, issuer, public_key, issuer_key, extensions=()):
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name(subject))
         .issuer_name(name(issuer)).public_key(public_key)
         .serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(1)))
    for oid, value in extensions:
        b = b.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.4.1.3704.1." + oid), value), False)
    # The same signature scheme AMD uses, so check_rsa_pss accepts it.
    return b.sign(issuer_key, hashes.SHA384(), rsa_padding=padding.PSS(
        padding.MGF1(hashes.SHA384()), 48))

def main():
    real = bytearray(open(sys.argv[1], "rb").read())
    out = sys.argv[2]
    r = snpreport.parse(bytes(real))
    ark_key = rsa.generate_private_key(65537, 4096)
    ask_key = rsa.generate_private_key(65537, 4096)
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    t = r["reported_tcb"]
    ark = make_cert("ARK-Milan", "ARK-Milan", ark_key.public_key(), ark_key)
    ask = make_cert("SEV-Milan", "ARK-Milan", ask_key.public_key(), ark_key)
    vcek = make_cert("SEV-VCEK", "SEV-Milan", vcek_key.public_key(), ask_key,
                     [("3.1", der_int(t["bootloader"])),
                      ("3.2", der_int(t["tee"])), ("3.3", der_int(t["snp"])),
                      ("3.8", der_int(t["microcode"])), ("4", r["chip_id"])])
    # Keep the good measurement, write our own report_data, sign it.
    real[0x50:0x90] = b"made by the host, no VM involved".ljust(64, b"\0")
    der = vcek_key.sign(bytes(real[:snpreport.SIGNED]),
                        ec.ECDSA(hashes.SHA384()))
    sig_r, sig_s = decode_dss_signature(der)
    real[0x2A0:0x2A0 + 72] = sig_r.to_bytes(72, "little")
    real[0x2E8:0x2E8 + 72] = sig_s.to_bytes(72, "little")
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "report.bin"), "wb").write(real)
    for n, c in (("ark", ark), ("ask", ask), ("vcek", vcek)):
        open(os.path.join(out, n + ".der"), "wb").write(
            c.public_bytes(serialization.Encoding.DER))
    # Every check in verify.py except the pin.
    fake = snpreport.parse(bytes(real))
    verify.check_rsa_pss(ark, ark)
    verify.check_rsa_pss(ark, ask)
    verify.check_rsa_pss(ask, vcek)
    verify.vcek_matches(vcek, fake)
    verify.check_report(vcek, fake)
    print("without the pin, every signature checks out")

if __name__ == "__main__":
    main()

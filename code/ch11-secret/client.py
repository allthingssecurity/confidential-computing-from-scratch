#!/usr/bin/env python3
"""Ask the broker for the secret, proving what this VM is.

Usage: sudo client.py BROKER-URL [OUT-FILE]

Makes a key pair that never leaves this VM's (encrypted) memory, gets a
report whose report_data is SHA-512(nonce || public key), and sends it.
"""
import base64, hashlib, json, os, struct, sys, urllib.request, uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

TSM = "/sys/kernel/config/tsm/report"
CERT_GUIDS = {"63da758d-e664-4564-adc5-f4b93be8accd": "vcek",
              "4ab7b379-bbac-4fe4-a02f-05aef327c782": "ask",
              "c0b406a4-a803-4952-9743-3fb6014cd0ae": "ark"}

def post(url, obj):
    req = urllib.request.Request(url, json.dumps(obj).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"broker said {e.code}: {json.load(e)['error']}")
    except urllib.error.URLError as e:
        sys.exit(f"can't reach the broker: {e.reason}")

def get_report(report_data):
    """configfs-tsm, as in chapter 3: write 64 bytes, read the report."""
    path = os.path.join(TSM, f"client-{os.getpid()}")
    try:
        os.mkdir(path)
    except OSError as e:
        sys.exit(f"this VM can't make attestation reports: {e.strerror}")
    try:
        open(os.path.join(path, "inblob"), "wb").write(report_data)
        report = open(os.path.join(path, "outblob"), "rb").read()
        aux = open(os.path.join(path, "auxblob"), "rb").read()
    finally:
        os.rmdir(path)
    certs = {}                                 # the table from chapter 10
    for i in range(0, len(aux), 24):
        guid = str(uuid.UUID(bytes=aux[i:i + 16]))
        off, n = struct.unpack("<II", aux[i + 16:i + 24])
        if n == 0:
            break
        if guid in CERT_GUIDS:
            certs[CERT_GUIDS[guid]] = base64.b64encode(aux[off:off + n]).decode()
    return report, certs

def main():
    broker = sys.argv[1].rstrip("/")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    key_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    nonce = post(broker + "/nonce", {})["nonce"]
    report_data = hashlib.sha512(bytes.fromhex(nonce) + key_der).digest()
    report, certs = get_report(report_data)
    answer = post(broker + "/secret", {
        "nonce": nonce, "public_key": base64.b64encode(key_der).decode(),
        "report": base64.b64encode(report).decode(), "certs": certs})
    secret = key.decrypt(base64.b64decode(answer["wrapped"]), padding.OAEP(
        padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
    if len(sys.argv) > 2:
        with open(sys.argv[2], "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(secret)
        print(f"got the secret: {len(secret)} bytes, saved to {sys.argv[2]}")
    else:
        print("got the secret:", secret.decode(errors="replace"))

if __name__ == "__main__":
    main()

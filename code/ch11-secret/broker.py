#!/usr/bin/env python3
"""A key broker: hands a secret only to a VM that proves what it is.

Usage: broker.py POLICY.json SECRET-FILE [PORT]

POST /nonce   -> {"nonce": hex}           a fresh number, valid 60 s
POST /secret  <- {"nonce", "public_key", "report", "certs"}
              -> {"wrapped": base64}      the secret, encrypted to that key
              or 403 {"error": why}
"""
import base64, hashlib, json, os, secrets, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ch09-verify"))
import snpreport, verify

POLICY = json.load(open(sys.argv[1]))
SECRET = open(sys.argv[2], "rb").read()
NONCES = {}                                  # nonce -> time handed out

class Refused(Exception):
    pass

def check(report_bytes, certs, nonce, public_key_der):
    # 1. Freshness: a nonce we issued, recently, never used before.
    issued = NONCES.pop(nonce, None)
    if issued is None or time.time() - issued > 60:
        raise Refused("unknown, used or expired nonce")
    # 2. Genuine hardware: AMD's chain and the chip's signature.
    report = snpreport.parse(report_bytes)
    load = lambda k: x509.load_der_x509_certificate(base64.b64decode(certs[k]))
    ark, ask, vcek = load("ark"), load("ask"), load("vcek")
    try:
        verify.check_ark_pinned(ark)
        verify.check_rsa_pss(ark, ark)
        verify.check_rsa_pss(ark, ask)
        verify.check_rsa_pss(ask, vcek)
        verify.vcek_matches(vcek, report)
        verify.check_report(vcek, report)
    except Exception as e:
        raise Refused(f"not signed by a genuine AMD chip ({e!r})")
    # 3. Bound to this request: report_data = SHA-512(nonce || key).
    want = hashlib.sha512(bytes.fromhex(nonce) + public_key_der).digest()
    if report["report_data"] != want:
        raise Refused("report_data does not match this nonce and key")
    # 4. Our policy: the right firmware, no debugging, recent firmware.
    if report["measurement"].hex() not in POLICY["measurements"]:
        raise Refused("measurement not on the allow list")
    if report["policy"] >> 19 & 1:
        raise Refused("VM allows debugging")
    if report["vmpl"] != POLICY["vmpl"]:
        raise Refused("report from the wrong privilege level")
    for part, least in POLICY["min_tcb"].items():
        if report["reported_tcb"][part] < least:
            raise Refused(f"firmware too old: {part}")

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/nonce":
            nonce = secrets.token_hex(32)
            NONCES[nonce] = time.time()
            return self.reply(200, {"nonce": nonce})
        if self.path != "/secret":
            return self.reply(404, {"error": "no such path"})
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        try:
            key_der = base64.b64decode(req["public_key"])
            check(base64.b64decode(req["report"]), req["certs"],
                  req["nonce"], key_der)
        except (Refused, KeyError, ValueError) as e:
            print("refused:", e, flush=True)
            return self.reply(403, {"error": str(e)})
        key = serialization.load_der_public_key(key_der)
        wrapped = key.encrypt(SECRET, padding.OAEP(
            padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
        print("released the secret to", self.client_address[0], flush=True)
        self.reply(200, {"wrapped": base64.b64encode(wrapped).decode()})

    def log_message(self, *args):
        pass                                     # we print our own lines

port = int(sys.argv[3]) if len(sys.argv) > 3 else 8000
print(f"broker listening on port {port}", flush=True)
ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

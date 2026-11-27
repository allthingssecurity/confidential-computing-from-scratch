#!/usr/bin/env python3
"""Four ways to cheat the broker, after one genuine request, run from a
real confidential VM.

Usage: sudo attacks.py BROKER-URL
"""
import base64, hashlib, json, sys, urllib.request
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from client import get_report

broker = sys.argv[1].rstrip("/")

def post(path, obj):
    req = urllib.request.Request(broker + path, json.dumps(obj).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return 200, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)

def new_key():
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return k.public_key().public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)

def genuine_request():
    key = new_key()
    nonce = post("/nonce", {})[1]["nonce"]
    report, certs = get_report(hashlib.sha512(bytes.fromhex(nonce) + key).digest())
    return {"nonce": nonce, "public_key": base64.b64encode(key).decode(),
            "report": base64.b64encode(report).decode(), "certs": certs}

def show(name, result):
    code, body = result
    print(f"{name:34} {code}  {body.get('error', 'secret released')}")

req = genuine_request()
show("1. genuine request", post("/secret", req))
show("2. replay the same request", post("/secret", req))

req = genuine_request()                 # a good report, but our own key
req["public_key"] = base64.b64encode(new_key()).decode()
show("3. swap in an attacker's key", post("/secret", req))

req = genuine_request()                 # edit the measurement field
raw = bytearray(base64.b64decode(req["report"]))
raw[0x90] ^= 1
req["report"] = base64.b64encode(bytes(raw)).decode()
show("4. edit the measurement", post("/secret", req))

req = genuine_request()                 # ask for a nonce, then wait 61 s?
req["nonce"] = "00" * 32               # quicker: a nonce we never got
show("5. invent a nonce", post("/secret", req))

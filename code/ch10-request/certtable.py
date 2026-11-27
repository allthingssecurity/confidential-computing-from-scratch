#!/usr/bin/env python3
"""Split the certificate table the host hands out with a report.

Usage: certtable.py AUXBLOB [OUT-DIR]

The table is a list of (GUID, offset, length) entries of 24 bytes each,
ended by an all-zero entry, followed by the certificates themselves.
"""
import os, struct, sys, uuid

KNOWN = {
    "63da758d-e664-4564-adc5-f4b93be8accd": "vcek.der",  # AMD
    "4ab7b379-bbac-4fe4-a02f-05aef327c782": "ask.der",   # AMD
    "c0b406a4-a803-4952-9743-3fb6014cd0ae": "ark.der",   # AMD
    "9f4116cd-c503-4f5a-8f6f-fb68882f4ce2": "google-endorsement.binarypb",
}

blob = open(sys.argv[1], "rb").read()
out = sys.argv[2] if len(sys.argv) > 2 else "."
os.makedirs(out, exist_ok=True)
for i in range(0, len(blob), 24):
    guid = str(uuid.UUID(bytes=blob[i:i + 16]))
    offset, length = struct.unpack("<II", blob[i + 16:i + 24])
    if length == 0:
        break                                   # the terminating entry
    name = KNOWN.get(guid, guid + ".bin")
    open(os.path.join(out, name), "wb").write(blob[offset:offset + length])
    print(f"{guid}  {length:5} bytes  -> {name}")

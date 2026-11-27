#!/usr/bin/env python3
"""Replay a TDX VM's boot event log and recompute RTMR0 to RTMR3.

Usage: sudo replay.py [LOG] [--list]
LOG defaults to the firmware's log, /sys/firmware/acpi/tables/data/CCEL.

The log uses the TCG "crypto agile" format, like a TPM's.  Each event
names a register and carries a SHA-384 digest; the register's new value
is SHA-384(old value || digest).  Index 1 means RTMR0, 2 RTMR1, and so on.
"""
import hashlib, struct, sys

SIZES = {0x4: 20, 0xB: 32, 0xC: 48, 0xD: 64}    # TPM algorithm id -> bytes
SHA384 = 0xC
NAMES = {0x3: "EV_NO_ACTION", 0x4: "EV_SEPARATOR", 0x6: "EV_EVENT_TAG",
         0x7: "EV_S_CRTM_CONTENTS", 0xA: "EV_PLATFORM_CONFIG_FLAGS",
         0xD: "EV_IPL", 0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
         0x80000002: "EV_EFI_VARIABLE_BOOT",
         0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
         0x80000007: "EV_EFI_ACTION", 0x80000008: "EV_EFI_PLATFORM_FIRMWARE_BLOB",
         0x80000009: "EV_EFI_HANDOFF_TABLES", 0x8000000B: "EV_EFI_HANDOFF_TABLES2",
         0x8000000A: "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
         0x800000E0: "EV_EFI_VARIABLE_AUTHORITY"}

def events(log):
    # The first event is in the old SHA-1 format and only describes the log.
    _, _, _, size = struct.unpack_from("<II20sI", log, 0)
    i = 32 + size
    while i + 12 <= len(log):
        index, etype, count = struct.unpack_from("<III", log, i)
        if etype in (0, 0xFFFFFFFF) or count == 0:
            break                                 # the unused rest is blank
        i += 12
        digests = {}
        for _ in range(count):
            (alg,) = struct.unpack_from("<H", log, i)
            digests[alg] = log[i + 2:i + 2 + SIZES[alg]]
            i += 2 + SIZES[alg]
        (size,) = struct.unpack_from("<I", log, i)
        data = log[i + 4:i + 4 + size]
        i += 4 + size
        yield index, etype, digests, data

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    path = args[0] if args else "/sys/firmware/acpi/tables/data/CCEL"
    rtmr = [bytes(48)] * 4
    n = 0
    for index, etype, digests, data in events(open(path, "rb").read()):
        if etype == 0x3 or not 1 <= index <= 4:
            continue                              # not extended into an RTMR
        d = digests[SHA384]
        rtmr[index - 1] = hashlib.sha384(rtmr[index - 1] + d).digest()
        n += 1
        if "--list" in sys.argv:
            text = data.decode("utf-16-le" if data[1:2] == b"\0"
                               else "latin-1", "replace")
            text = "".join(c if c.isprintable() else "." for c in text)
            print(f"RTMR{index - 1}  {NAMES.get(etype, hex(etype)):24.24} "
                  f"{text[:100]}")
    print(f"{n} events replayed")
    for k, v in enumerate(rtmr):
        print(f"rtmr{k}  {v.hex()[:48]}...")

if __name__ == "__main__":
    main()

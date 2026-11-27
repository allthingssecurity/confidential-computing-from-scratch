"""Read an AMD SEV-SNP attestation report (1184 bytes) into a dict.

Offsets are from AMD's SEV-SNP firmware ABI specification, table
"ATTESTATION_REPORT Structure".  All numbers are little-endian.
"""
import struct

SIZE = 0x4A0          # 1184 bytes
SIGNED = 0x2A0        # the signature covers bytes 0 .. 0x29F

# name, offset, length, kind ("u32", "u64", "tcb" or "bytes")
LAYOUT = [
    ("version",        0x000,  4, "u32"),
    ("guest_svn",      0x004,  4, "u32"),
    ("policy",         0x008,  8, "u64"),
    ("family_id",      0x010, 16, "bytes"),
    ("image_id",       0x020, 16, "bytes"),
    ("vmpl",           0x030,  4, "u32"),
    ("signature_algo", 0x034,  4, "u32"),
    ("current_tcb",    0x038,  8, "tcb"),
    ("platform_info",  0x040,  8, "u64"),
    ("signing_flags",  0x048,  4, "u32"),
    ("report_data",    0x050, 64, "bytes"),
    ("measurement",    0x090, 48, "bytes"),
    ("host_data",      0x0C0, 32, "bytes"),
    ("id_key_digest",  0x0E0, 48, "bytes"),
    ("author_key_digest", 0x110, 48, "bytes"),
    ("report_id",      0x140, 32, "bytes"),
    ("report_id_ma",   0x160, 32, "bytes"),
    ("reported_tcb",   0x180,  8, "tcb"),
    ("chip_id",        0x1A0, 64, "bytes"),
    ("committed_tcb",  0x1E0,  8, "tcb"),
    ("launch_tcb",     0x1F0,  8, "tcb"),
]

def tcb(raw):
    """Milan/Genoa layout: one security version number per component."""
    return {"bootloader": raw[0], "tee": raw[1], "snp": raw[6],
            "microcode": raw[7]}

def parse(data):
    if len(data) != SIZE:
        raise ValueError(f"expected {SIZE} bytes, got {len(data)}")
    r = {}
    for name, off, n, kind in LAYOUT:
        raw = data[off:off + n]
        if kind == "u32":
            r[name] = struct.unpack("<I", raw)[0]
        elif kind == "u64":
            r[name] = struct.unpack("<Q", raw)[0]
        elif kind == "tcb":
            r[name] = tcb(raw)
        else:
            r[name] = raw
    # The signature: r and s, 72 bytes each, little-endian.
    r["sig_r"] = int.from_bytes(data[0x2A0:0x2A0 + 72], "little")
    r["sig_s"] = int.from_bytes(data[0x2E8:0x2E8 + 72], "little")
    r["signed_bytes"] = data[:SIGNED]
    return r

POLICY_BITS = {16: "SMT allowed", 17: "reserved, always 1",
               18: "migration agent allowed", 19: "DEBUG allowed",
               20: "single socket only"}

def policy_flags(policy):
    return [name for bit, name in POLICY_BITS.items() if policy >> bit & 1]

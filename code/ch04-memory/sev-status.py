#!/usr/bin/env python3
# Read the SEV_STATUS register (MSR 0xC0010131) that the Linux kernel
# trusts.  Unlike CPUID, the hypervisor can't change what it returns.
# Needs root and the msr module:  sudo modprobe msr; sudo ./sev-status.py
import os, struct

BITS = ["SEV", "SEV-ES", "SEV-SNP", "vTOM", "ReflectVC", "RestrictedInjection",
        "AlternateInjection", "DebugSwap", "PreventHostIBS", "BTBIsolation",
        "VmplSSS", "SecureTSC", "VmgexitParameter", None, "IbsVirtualization",
        None, "VmsaRegProt", "SmtProtection"]

fd = os.open("/dev/cpu/0/msr", os.O_RDONLY)
value = struct.unpack("<Q", os.pread(fd, 8, 0xC0010131))[0]
print(f"SEV_STATUS = {value:#x}")
for i, name in enumerate(BITS):
    if name and value >> i & 1:
        print(f"  bit {i:2}  {name}")

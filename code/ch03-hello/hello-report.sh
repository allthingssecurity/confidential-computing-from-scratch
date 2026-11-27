#!/bin/sh
# Ask the CPU for a signed attestation report, using only the shell.
# Works on AMD SEV-SNP and Intel TDX guests (Linux 6.7 or newer).
# Usage: sudo ./hello-report.sh "some text" [out-file]
set -e
TEXT=${1:-hello}
OUT=${2:-report.bin}
R=/sys/kernel/config/tsm/report/hello-$$
mkdir "$R"                      # the kernel creates the files inside
# Our 64 bytes go into the report, signed with the rest.
printf '%-64s' "$TEXT" | head -c 64 > "$R/inblob"
echo "provider:   $(cat "$R/provider")"
cat "$R/outblob" > "$OUT"       # reading outblob asks the hardware
echo "generation: $(cat "$R/generation")"
echo "wrote $OUT, $(wc -c < "$OUT") bytes"
rmdir "$R"

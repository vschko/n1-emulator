#!/bin/sh
# Copyright (c) 2026 Vladislav Shevchenko

# Legacy patched Wi-Fi boot profile. Use n1ctl.py boot --unpatched
# for normal image verification.
#
# Usage: tools/run-boot64.sh [logfile]
# N1_GCALL and N1_GDATA are inherited from the caller.
# N1_QEMU_APPEND supplies extra arguments split at whitespace.
set -eu
CDPATH= cd "$(dirname "$0")/.."
QEMU=${N1_QEMU_BIN:-./build/qemu-system-aarch64}
LOG=${1:-}
if [ -z "$LOG" ]; then
    tmp=${TMPDIR:-$(python3 -c 'import tempfile; print(tempfile.gettempdir())')}
    LOG="$tmp/n1-boot64.log"
fi
mkdir -p "$(dirname "$LOG")"

# Split the option list without expanding filenames or evaluating shell code.
set -f
set -- ${N1_QEMU_APPEND:-}
echo "boot64 run pid=$$ log=$LOG"
echo "watch: grep -E 'UMAC-STAGE|INITDONE' '$LOG'"

N1_HEAL=1 N1_NOMIRROR=1 N1_RKOS_BIOS=artifacts/rkos.flat \
N1_WIFI_DOORBELL="0x1@40000" \
N1_WIFI_POKE="0x4b320690:0x1" \
N1_SYNC_VAL=0 \
N1_CONNECT=1 \
N1_PATCH="0x102a60:7047c046,0x4f9750:84f42cff,0x4f9764:84f422ff,0x4f9792:84f40bff,0x4f97c0:84f4f4fe,0x17aa18:00bf" \
exec "$QEMU" -M n1-wifi -accel tcg,thread=single -m 32M \
    -bios artifacts/aciw-segments.json -display none -serial none \
    -no-reboot -d unimp -D "$LOG" "$@"

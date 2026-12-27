#!/bin/sh
# Copyright (c) 2026 Vladislav Shevchenko

# Boot the standalone N1 machine with a flat firmware image.
# FW defaults to artifacts/rkos.flat, LOGDIR to artifacts/boot.
# TIMEOUT is the number of seconds before SIGKILL (0 means unlimited).
set -eu
CDPATH= cd "$(dirname "$0")"

FW=${FW:-artifacts/rkos.flat}
TIMEOUT=${TIMEOUT:-20}
LOGDIR=${LOGDIR:-artifacts/boot}
QEMU=${N1_QEMU_BIN:-./build/qemu-system-aarch64}
case "$TIMEOUT" in
    .|*[!0-9.]*|*.*.*) echo "TIMEOUT must be a nonnegative number of seconds" >&2; exit 2 ;;
esac
if [ ! -f "$FW" ]; then
    echo "flat image $FW missing. See README.md for image preparation." >&2
    exit 1
fi
mkdir -p "$LOGDIR"
LOG="$LOGDIR/$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
echo "== n1 boot: fw=$FW timeout=${TIMEOUT}s log=$LOG"
set -- "$QEMU" -M n1 -cpu n1 -accel tcg,thread=single -m 128M \
    -bios "$FW" -display none -monitor none -serial none -no-reboot \
    -d unimp,guest_errors -D "$LOG"

if [ "$TIMEOUT" = "0" ]; then
    "$@"
else
    "$@" &
    qpid=$!
    (
        sleep "$TIMEOUT" &
        timer=$!
        trap 'kill "$timer" 2>/dev/null || :; exit 0' TERM
        wait "$timer" || :
        kill -KILL "$qpid" 2>/dev/null || :
    ) &
    watchdog=$!
    trap 'kill "$qpid" 2>/dev/null || :' HUP INT TERM
    result=0
    wait "$qpid" || result=$?
    kill "$watchdog" 2>/dev/null || :
    wait "$watchdog" || :
    trap - HUP INT TERM
    case "$result" in
        0|137) ;;
        *) exit "$result" ;;
    esac
fi

echo "== last progress:"
grep 'n1: progress' "$LOG" | tail -n 5
echo "== full log: $LOG"

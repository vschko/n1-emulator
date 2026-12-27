#!/bin/sh
# Copyright (c) 2026 Vladislav Shevchenko

# Boot both N1 CPUs with the native MMU. Optional environment variables:
# SECS, DOOR (doorbells "0xV[@ms],..."), TICK (AIC line), LOG, MONITOR_SOCK.
set -eu
CDPATH= cd "$(dirname "$0")"

SECS=${SECS:-120}
TICK=${TICK:-6}
QEMU=${N1_QEMU_BIN:-./build/qemu-system-aarch64}
case "$SECS" in
    .|*[!0-9.]*|*.*.*) echo "SECS must be a nonnegative number of seconds" >&2; exit 2 ;;
esac
if [ -z "${LOG:-}" ]; then
    tmp=${TMPDIR:-$(python3 -c 'import tempfile; print(tempfile.gettempdir())')}
    LOG="$tmp/n1-run-$(date +%H%M%S)-$$.log"
fi
mkdir -p "$(dirname "$LOG")"

set --
if [ -n "${MONITOR_SOCK:-}" ]; then
    set -- -monitor "unix:$MONITOR_SOCK,server=on,wait=off"
fi
if [ -n "${DOOR:-}" ]; then
    export N1_WIFI_DOORBELL="$DOOR"
fi

N1_NOMIRROR=1 N1_RKOS_BIOS=artifacts/rkos.flat N1_DUO_TICK_IRQ="$TICK" \
    "$QEMU" -M n1-wifi -accel tcg,thread=single -m 32M \
    -bios artifacts/aciw-segments.json -display none -serial none -no-reboot \
    "$@" -d unimp -D "$LOG" >/dev/null &
qpid=$!
echo "pid=$qpid log=$LOG"

# Cancel the watchdog if QEMU exits first.
(
    sleep "$SECS" &
    timer=$!
    trap 'kill "$timer" 2>/dev/null || :; exit 0' TERM
    wait "$timer" || :
    kill "$qpid" 2>/dev/null || :
) &
watchdog=$!
trap 'kill "$qpid" 2>/dev/null || :' HUP INT TERM
result=0
wait "$qpid" || result=$?
kill "$watchdog" 2>/dev/null || :
wait "$watchdog" || :
trap - HUP INT TERM
case "$result" in
    0|143) ;;
    *) exit "$result" ;;
esac

echo "--- N1EXC: $(grep -c N1EXC "$LOG")  heals: $(grep -c N1HEAL "$LOG")  n1-log: $(grep -c n1-log "$LOG")"
echo "--- ccpu pcs:"
awk '/ccpu pc=/ {print $4}' "$LOG" | sort | uniq -c | sort -rn | head -n 4
echo "--- x0 tail:"
awk '/ccpu pc=/ {print $5}' "$LOG" | uniq -c | tail -n 4

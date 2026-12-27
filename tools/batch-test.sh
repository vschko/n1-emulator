#!/bin/sh
# Copyright (c) 2026 Vladislav Shevchenko

# Legacy patched Wi-Fi batch driver. Each run starts QEMU, sends one
# frame and/or triggers the Psim TX chain, then aggregates the logs.
#
# Usage:
#   tools/batch-test.sh [-n COUNT] [-d OUTDIR] [-m MODE] [-s SEED] [-c N] [-M]
#     MODE  rx     - inject frames RX-side (default)
#           tx     - fire the Psim TX chain
#           both   - RX inject + TX chain
#     -s SEED   frame seeds are SEED+i (reproducible batch; default:
#               random per iteration)
#     -c N      flip exactly N body bytes in each generated frame
#               (controlled mutation, n1-frame-gen --mutate)
#     -M        MLME-friendly frames (probe-req/beacon/auth/deauth/
#               action with valid headers+IEs, n1-frame-gen
#               --mlme-friendly)
#   Frames come from tools/n1-frame-gen.py, or from a file of hex
#   frames (one per line, iteration i takes line i) via N1_FRAMES_FILE.
#
set -u
CDPATH= cd "$(dirname "$0")/.." || exit 1
QEMU=${N1_QEMU_BIN:-./build/qemu-system-aarch64}
COUNT=5; OUT=; MODE=rx; SEED=0; MUTATE=0; MLME=0
while getopts "n:d:m:s:c:M" o; do
  case $o in
    n) COUNT=$OPTARG ;;
    d) OUT=$OPTARG ;;
    m) MODE=$OPTARG ;;
    s) SEED=$OPTARG ;;
    c) MUTATE=$OPTARG ;;
    M) MLME=1 ;;
    *) echo "usage: $0 [-n count] [-d dir] [-m rx|tx|both] [-s seed] [-c mutate] [-M]"; exit 1 ;;
  esac
done
for value in "$COUNT" "$SEED" "$MUTATE"; do
    case "$value" in
        ''|*[!0-9]*) echo "Count, seed and mutation count must be integers" >&2; exit 1 ;;
    esac
done
if [ "$COUNT" -eq 0 ]; then
    echo "Count must be positive" >&2
    exit 1
fi
case "$MODE" in
    rx|tx|both) ;;
    *) echo "Unsupported batch mode $MODE" >&2; exit 1 ;;
esac
if [ -z "$OUT" ]; then
    tmp=${TMPDIR:-$(python3 -c 'import tempfile; print(tempfile.gettempdir())')}
    OUT="$tmp/n1-batch"
fi
mkdir -p "$OUT" || exit 1

i=0
while [ "$i" -lt "$COUNT" ]; do
  i=$((i + 1))
  TS=$(date +%H%M%S)
  DIR="$OUT/run-$TS-$i"
  LOG="$DIR/log.txt"; ERR="$DIR/err.txt"
  mkdir -p "$DIR" || exit 1

  # frame of the iteration: N1_FRAMES_FILE line i, else the generator
  FRAME=""
  S=file
  if [ -n "${N1_FRAMES_FILE:-}" ] && [ -r "$N1_FRAMES_FILE" ]; then
    FRAME=$(sed -n "${i}p" "$N1_FRAMES_FILE" | tr -d ' \r')
  fi
  if [ -z "$FRAME" ]; then
    if [ "$SEED" -gt 0 ]; then
      S=$((SEED + i))
    else
      S=$(python3 -c 'import random; print(random.getrandbits(30))') || exit 1
    fi
    if [ "$MODE" = rx ] || [ "$MODE" = both ]; then
      TYPES="mgmt,data,ctl"
    else
      TYPES="qos-data"
    fi
    set -- --seed "$S" --count 1 --types "$TYPES"
    [ "$MLME" = 1 ] && set -- "$@" --mlme-friendly
    [ "$MUTATE" -gt 0 ] && set -- "$@" --mutate "$MUTATE"
    FRAME=$(python3 tools/n1-frame-gen.py "$@") || exit 1
  fi
  [ -z "$FRAME" ] && FRAME="4000ffffffffffffaabbccddeeffffffffffffff0000"
  echo "$FRAME" > "$DIR/frame.hex"

  GC=""; GD=""; GP=""
  if [ "$MODE" = tx ] || [ "$MODE" = both ]; then
    # Legacy Psim SetTestMode and StartTxSim use staging buffers in
    # __BONJOU and __PSIMBU. This profile requires the existing patches.
    GD="0x440010:2070430000014400,0x437020:0000000000000000000000000000000035000000050001000000,0x440018:a070430040014400,0x4370a0:000000000000000000000000000000008000040005000100"
    GC="0x565f5c:0x440010:0x440000,0x5665c8:0x440018:0x440002"
    GP="0x14c9e0:04e0,0x567d08:00204770,0x118cc4:7047,0x124614:00204770,0x564832:00bf00bf,0x564838:01e0,0x102bd8:7047"
  fi
  RX=""
  if [ "$MODE" = rx ] || [ "$MODE" = both ]; then
    RX="$FRAME"
  fi

  (
    export N1_HEAL=1 N1_NOMIRROR=1 N1_RKOS_BIOS=artifacts/rkos.flat
    export N1_WIFI_DOORBELL="0x1@40000" N1_WIFI_POKE="0x4b320690:0x1" N1_SYNC_VAL=0
    export N1_CONNECT=1
    export N1_PATCH="0x102a60:7047c046,0x4f9750:84f42cff,0x4f9764:84f422ff,0x4f9792:84f40bff,0x4f97c0:84f4f4fe,0x17aa18:00bf"
    [ -n "$GP" ] && export N1_PATCH="$N1_PATCH,0x565fdc:00bf00bf,0x5660c8:00bf00bf"
    [ -n "$RX" ] && export N1_RX_INJECT="$RX"
    [ -n "$GC" ] && export N1_GCALL="$GC"
    [ -n "$GD" ] && export N1_GDATA="$GD"
    [ -n "$GP" ] && export N1_GPATCH="$GP"
    [ -n "$GC" ] && export N1_COR_FIXUP=1
    exec "$QEMU" -M n1-wifi -accel tcg,thread=single -m 32M \
        -bios artifacts/aciw-segments.json -display none -serial none \
        -no-reboot -d unimp -D "$LOG"
  ) > "$ERR" 2>&1 &
  PID=$!

  # Watch for the reaction window, stopping early if QEMU exits.
  trap 'kill "$PID" 2>/dev/null || :; exit 1' HUP INT TERM
  left=45
  while [ "$left" -gt 0 ] && kill -0 "$PID" 2>/dev/null; do
    sleep 1
    left=$((left - 1))
  done
  if kill "$PID" 2>/dev/null; then
    sleep 1
    kill -KILL "$PID" 2>/dev/null || :
  fi
  wait "$PID" 2>/dev/null || :
  trap - HUP INT TERM
  if [ ! -s "$LOG" ]; then
    echo "QEMU did not write a log. See $ERR." >&2
    exit 1
  fi

  {
    echo "frame: $FRAME  mode: $MODE  seed-gen: $S"
    grep -cE "INITDONE" "$LOG" 2>/dev/null | sed 's/^/initdone-hits: /'
    grep -oE "stage=0x[0-9a-f]+" "$LOG" 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/^/stages: /'; echo
    grep -cE "RX-INJECT" "$LOG" 2>/dev/null | sed 's/^/rx-inject: /'
    grep -E "RX-REACT" "$LOG" 2>/dev/null | tail -n 5
    grep -ciE "txcap" "$LOG" 2>/dev/null | sed 's/^/txcap-lines: /'
    grep -E "CRASHDUMP|CRASH PARK" "$LOG" 2>/dev/null | head -n 2
    grep -cE "GCALL" "$LOG" 2>/dev/null | sed 's/^/gcalls: /'
  } > "$DIR/summary.txt" 2>/dev/null

  python3 tools/log-analyze.py --no-aggregate --summary "$DIR/summary.txt" \
      "$LOG" > "$DIR/analysis.json" || exit 1

  echo "== run $i: $(tr '\n' ' ' < "$DIR/summary.txt")"
done

# batch aggregate over every run of this outdir
python3 tools/log-analyze.py --max-events 100 \
    --out-aggregate "$OUT/aggregate.json" "$OUT"/run-*/log.txt \
    > "$OUT/all.jsonl" || exit 1
echo "batch done: $OUT (aggregate: $OUT/aggregate.json)"

#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Streaming log analyzer for N1 Wi-Fi emulator test runs.

Parses N1 emulator run logs (the `-d unimp -D log` output of
qemu-system-aarch64 -M n1-wifi) and extracts, per run:

  * UMAC-STAGE sequence (boot progress, stage 0x64 = full boot)
  * INITDONE hits (INITDONE-PRIMARY / -SECONDARY)
  * RX injection: armed frames, RX-INJECT #N events, frame hex dumps
  * RX reactions: every RX-REACT variant (ctx counters, ridx advance,
    WQE status changes, delivery queue, shadow cell) + state# snapshots
  * GCALL: fired calls (va/r0-r3), outcome dumps (status bytes at
    0x440000 etc.), psim engine staging buffers
  * TXCAP: ring summaries + captured TX cells (hex dumps from the
    0x43c3c000 hook)
  * CRASHDUMP / CRASH PARK (short), N1EXC exceptions
  * final MMIO counters (from the last `progress ... (mmio r=N w=N)`)

Output:
  * one JSON object per log file on stdout (JSON Lines)
  * a final aggregate line {"aggregate": true, ...} over all inputs:
    duplicate run signatures, unique reaction kinds, crashes by type

Logs can be huge (hundreds of MB): parsing is strictly streaming
(open + line iteration, constant memory for counters; event lists are
capped via --max-events).

Usage:
  log-analyze.py [--pretty] [--no-aggregate] [--max-events N] \\
                  [--out-aggregate FILE] [--summary FILE] PATH...

  PATH may be log files, directories (recursed for *.log / log.txt),
  or shell globs (expanded by the caller).
"""

import argparse
import glob
import hashlib
import json
import os
import re
import sys

# ------------------------------------------------------------------
# regexes for every log marker we care about (compiled once)
# ------------------------------------------------------------------

HEX = r"0x[0-9a-f]+"
UMAC_STAGE_RE = re.compile(
    r"UMAC-STAGE obj=(%s) stage=(%s) sync\((nrt/rt/dmrs)\)=([0-9/]+) "
    r"modmask=(%s)" % (HEX, HEX, HEX))
STAGE_T_RE = re.compile(r"stage=(%s).*t=(\d+)ms pc=(%s)" % (HEX, HEX))
INITDONE_RE = re.compile(
    r"INITDONE-(PRIMARY|SECONDARY port\d+)\b.*t=(\d+)ms")
RX_ARMED_RE = re.compile(
    r"RX-INJECT armed: (\d+) frame\(s\) gate\|=(%s) freq=(\d+) "
    r"phyif=(%s)" % (HEX, HEX))
RX_FRAME_RE = re.compile(
    r"RX-INJECT frame\[(\d+)/(\d+)\] len (\d+): ((?:[0-9a-f]{2} ?)+)")
RX_INJECT_RE = re.compile(
    r"RX-INJECT #(\d+) len=(\d+) cell@(%s)\+(\d+)\*(%s) wqe#(\d+) "
    r"blk=(%s)" % (HEX, HEX, HEX))
RX_DONE_RE = re.compile(r"RX-INJECT done \((\d+) frame\(s\)\)")
RX_STAGE_UP_RE = re.compile(r"RX-INJECT stage (%s) up" % HEX)
RX_GENERIC_RE = re.compile(r"RX-INJECT (\w[\w -]*?)(?::| |$)")
# RX-REACT variants (n1-rx.c rx_watch)
RXR_STATE_RE = re.compile(
    r"RX-REACT state#(\d+) gate=(%s) ridx=(\d+) widx=(\d+) "
    r"ctx \+2c=(\d+) \+4c=(\d+) \+118=(\d+) wqe\.status=(0x[0-9a-f]{2}) "
    r"wqe\.cur=(\d+) wqe\.st=(0x[0-9a-f]{2}) shadow=([0-9a-f]{8}) q=(\d+)"
    % HEX)
RXR_CTX_RE = re.compile(
    r"RX-REACT ctx counters \+0x2c (\d+)->(\d+) \(\+(\d+)\) "
    r"\+0x4c (\d+)->(\d+) \(\+(\d+)\) \+0x118 (\d+)->(\d+) \(\+(\d+)\)")
RXR_RIDX_RE = re.compile(r"RX-REACT ridx (\d+)->(\d+)")
RXR_WQE_RE = re.compile(
    r"RX-REACT WQE#(\d+) status (0x[0-9a-f]{2})->(0x[0-9a-f]{2}) "
    r"flags (0x[0-9a-f]{2})->(0x[0-9a-f]{2}) state "
    r"(0x[0-9a-f]{2})->(0x[0-9a-f]{2}) cursor (\d+)(.*)")
RXR_QUEUE_RE = re.compile(r"RX-REACT delivery queue count (\d+)->(\d+)")
RXR_SHADOW_RE = re.compile(r"RX-REACT shadow cell #(\d+) filled @(%s)" % HEX)
RXR_OTHER_RE = re.compile(r"RX-REACT (\w[\w ]*)")
# GCALL
GCALL_FIRE_RE = re.compile(
    r"GCALL #(\d+) (%s)\(r0=(%s) r1=(%s) r2=(%s) r3=(%s)\)"
    % tuple([HEX] * 5))
GCALL_CTX_RE = re.compile(r"GCALL #(\d+) pc=(%s) lr=(%s) sp=(%s)"
                          % (HEX, HEX, HEX))
GCALL_DUMP_RE = re.compile(
    r"GCALL #(\d+) dump \[(%s)\]: ((?:[0-9a-f]{2} ?)+)" % HEX)
GCALL_STAGING_RE = re.compile(r"GCALL #(\d+) staging eng(\d+): (.+)")
GCALL_POKES_RE = re.compile(r"GCALL pokes: (.+)")
# TXCAP (hook @0x43c3c000)
TXCAP_RING_RE = re.compile(r"TXCAP ring (\d+) head=(\d+) tail=(\d+) "
                           r"\((\d+) new cells\)")
TXCAP_CELL_RE = re.compile(
    r"TXCAP cell ring=(\d+) tag=(%s) buf=(%s) len=(%s) token=(%s): (.*)"
    % (HEX, HEX, HEX, HEX))
# crashes
CRASH_PARK_RE = re.compile(r"CRASH PARK status=(\d+) step=(%s) flags=(%s)"
                           % (HEX, HEX))
CRASHDUMP_RE = re.compile(r"CRASHDUMP pc=(%s) sp=(%s)(.*) lr=(%s)" %
                          (HEX, HEX, HEX))
# v1.0-dh.2: forced-call failures end in a guest v7m fault (N1V7M line)
# and often a fatal Lockup exit (fault inside HardFault handler) — both
# both count as a firmware halt.
N1V7M_FAULT_RE = re.compile(
    r"N1V7M: fault pc=(%s) lr=(%s) xpsr=(%s) exc=(\d+) v7m\.exc=(\d+)"
    % (HEX, HEX, HEX))
LOCKUP_RE = re.compile(r"qemu: fatal: Lockup: (.*)")
# v1.0-do.1: N1_COR_FIXUP recovers stale-pop faults — the recovery line
# names the fault pc it resumed; such faults are benign evidence.
N1COR_RECOVER_RE = re.compile(
    r"N1COR: stale-pop recovered \(#\d+\): fault pc=(%s)" % HEX)
N1EXC_RE = re.compile(r"^N1EXC: idx=(\d+) el=(\d+) pc=(%s)" % HEX)
# mmio counters ride on progress lines
PROGRESS_MMIO_RE = re.compile(r"progress pc=(?:%s).*\(mmio r=(\d+) w=(\d+)\)"
                              % HEX)
MMIO_LINE_RE = re.compile(r"^(?:n1-wifi: )?MMIO (read|write)\s+addr")


def _capped(lst, item, cap):
    """Append item to lst unless the list already holds `cap` entries."""
    if len(lst) < cap:
        lst.append(item)


def _sig(line, max_len=160):
    """Normalize a reaction/crash line into a dedup signature:
    mask hex numbers and counters, keep the semantic skeleton."""
    s = re.sub(r"0x[0-9a-fA-F]+", "0xH", line)
    s = re.sub(r"\b\d+\b", "N", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


class RunResult(dict):
    """Per-log extraction result (a dict, so json.dumps just works)."""


def analyze_log(path, max_events=200):
    """Stream one log file and return a RunResult dict."""
    r = RunResult()
    r["file"] = path
    r["error"] = None

    stages = []            # ordered [{stage, t_ms}]
    stage_seen = set()
    initdone = {"hits": 0, "kinds": [], "t_ms": []}
    rx = {"armed": 0, "frames": [], "injected": 0, "inject_events": [],
          "events": 0, "stage_up": None, "done": None, "frames_done": None,
          "notes": []}
    reacts = []            # first N raw react dicts
    react_kinds = {}       # kind -> count
    react_lines = 0
    gcall = {"count": 0, "calls": [], "contexts": [], "dumps": 0,
             "dump0_status": [], "staging": 0, "pokes": None}
    txcap = {"ring_lines": 0, "rings": {}, "cells": [], "cell_total": 0}
    crashes = []           # [{kind, ...}]
    recovered_faults = []  # pcs resumed by N1_COR_FIXUP (benign)
    crashdump_pcs = []
    n1exc = []
    mmio = {"r": None, "w": None, "read_lines": 0, "write_lines": 0}

    size = 0
    lines = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                lines += 1
                # --- stages ---------------------------------------
                m = UMAC_STAGE_RE.search(line)
                if m:
                    st = m.group(2)
                    if st not in stage_seen:
                        stage_seen.add(st)
                        mt = STAGE_T_RE.search(line)
                        _capped(stages,
                                {"stage": st,
                                 "t_ms": int(mt.group(2)) if mt else None,
                                 "pc": mt.group(3) if mt else None},
                                max_events)
                    continue
                # --- initdone -------------------------------------
                if "INITDONE" in line:
                    m = INITDONE_RE.search(line)
                    if m:
                        initdone["hits"] += 1
                        kind = ("primary" if m.group(1) == "PRIMARY"
                                else "secondary")
                        if kind not in initdone["kinds"]:
                            initdone["kinds"].append(kind)
                        _capped(initdone["t_ms"], int(m.group(2)), 4)
                    continue
                # --- rx inject ------------------------------------
                if "RX-INJECT" in line:
                    rx["events"] += 1
                    m = RX_INJECT_RE.search(line)
                    if m:
                        rx["injected"] += 1
                        _capped(rx["inject_events"],
                                {"n": int(m.group(1)), "len": int(m.group(2)),
                                 "cell": m.group(3), "wqe": int(m.group(6))},
                                max_events)
                        continue
                    m = RX_ARMED_RE.search(line)
                    if m:
                        rx["armed"] = int(m.group(1))
                        continue
                    m = RX_FRAME_RE.search(line)
                    if m:
                        _capped(rx["frames"],
                                {"idx": int(m.group(1)), "of": int(m.group(2)),
                                 "len": int(m.group(3)),
                                 "hex": m.group(4).replace(" ", "")},
                                max_events)
                        continue
                    m = RX_DONE_RE.search(line)
                    if m:
                        rx["frames_done"] = int(m.group(1))
                        continue
                    m = RX_STAGE_UP_RE.search(line)
                    if m:
                        rx["stage_up"] = m.group(1)
                        continue
                    m = RX_GENERIC_RE.search(line)
                    if m:
                        _capped(rx["notes"],
                                _sig(line), max_events)
                    continue
                # --- rx react -------------------------------------
                if "RX-REACT" in line:
                    react_lines += 1
                    kind, ev = _parse_react(line)
                    react_kinds[kind] = react_kinds.get(kind, 0) + 1
                    if len(reacts) < max_events:
                        reacts.append(ev)
                    continue
                # --- gcall ----------------------------------------
                if "GCALL" in line:
                    m = GCALL_FIRE_RE.search(line)
                    if m:
                        idx = int(m.group(1))
                        if idx + 1 > gcall["count"]:
                            gcall["count"] = idx + 1
                        _capped(gcall["calls"],
                                {"n": idx, "va": m.group(2),
                                 "r0": m.group(3), "r1": m.group(4),
                                 "r2": m.group(5), "r3": m.group(6)},
                                max_events)
                        continue
                    m = GCALL_CTX_RE.search(line)
                    if m:
                        _capped(gcall["contexts"],
                                {"n": int(m.group(1)), "pc": m.group(2),
                                 "lr": m.group(3), "sp": m.group(4)},
                                max_events)
                        continue
                    m = GCALL_DUMP_RE.search(line)
                    if m:
                        gcall["dumps"] += 1
                        data = m.group(3).replace(" ", "")
                        # status bytes live at the start of 0x440000 dump
                        if m.group(2) in ("0x440000", "0x440010"):
                            _capped(gcall["dump0_status"], data[:8],
                                    max_events)
                        continue
                    m = GCALL_STAGING_RE.search(line)
                    if m:
                        gcall["staging"] += 1
                        continue
                    m = GCALL_POKES_RE.search(line)
                    if m:
                        gcall["pokes"] = m.group(1)
                    continue
                # --- txcap ----------------------------------------
                if "TXCAP" in line:
                    m = TXCAP_RING_RE.search(line)
                    if m:
                        txcap["ring_lines"] += 1
                        ring = m.group(1)
                        txcap["rings"][ring] = {
                            "head": int(m.group(2)),
                            "tail": int(m.group(3)),
                            "new": int(m.group(4))}
                        continue
                    m = TXCAP_CELL_RE.search(line)
                    if m:
                        txcap["cell_total"] += 1
                        _capped(txcap["cells"],
                                {"ring": int(m.group(1)), "tag": m.group(2),
                                 "buf": m.group(3), "len": m.group(4),
                                 "token": m.group(5),
                                 "hex": m.group(6).strip().replace(" ", "")},
                                max_events)
                    continue
                # --- crashes --------------------------------------
                if "CRASH PARK" in line:
                    m = CRASH_PARK_RE.search(line)
                    _capped(crashes,
                            {"kind": "crash-park",
                             "status": int(m.group(1)) if m else None,
                             "step": m.group(2) if m else None},
                            8)
                    continue
                if "CRASHDUMP" in line:
                    m = CRASHDUMP_RE.search(line)
                    pc = m.group(1) if m else "?"
                    if pc not in crashdump_pcs:
                        _capped(crashdump_pcs, pc, 4)
                    _capped(crashes, {"kind": "crashdump", "pc": pc}, 8)
                    continue
                if line.startswith("N1V7M: fault"):
                    m = N1V7M_FAULT_RE.search(line)
                    pc = m.group(1) if m else "?"
                    _capped(crashes,
                            {"kind": "v7m-fault",
                             "pc": pc,
                             "lr": m.group(2) if m else None,
                             "exc": int(m.group(4)) if m else None,
                             "v7m_exc": int(m.group(5)) if m else None},
                            8)
                    continue
                m = N1COR_RECOVER_RE.search(line)
                if m:
                    # a later recovery names the fault pc it resumed;
                    # downgrade matching v7m-faults to benign evidence
                    rcp = m.group(1)
                    for c in crashes:
                        if (c.get("kind") == "v7m-fault"
                                and c.get("pc") == rcp
                                and not c.get("recovered")):
                            c["recovered"] = True
                    _capped(recovered_faults, rcp, 8)
                    continue
                if "fatal: Lockup" in line:
                    m = LOCKUP_RE.search(line)
                    _capped(crashes,
                            {"kind": "lockup-fatal",
                             "why": m.group(1)[:80] if m else None},
                            4)
                    continue
                # --- n1exc ----------------------------------------
                if line.startswith("N1EXC:"):
                    m = N1EXC_RE.search(line)
                    _capped(n1exc,
                            {"idx": int(m.group(1)) if m else None,
                             "el": int(m.group(2)) if m else None,
                             "pc": m.group(3) if m else line[:80]},
                            8)
                    continue
                # --- mmio -----------------------------------------
                if "progress pc=" in line:
                    m = PROGRESS_MMIO_RE.search(line)
                    if m:
                        mmio["r"] = int(m.group(1))
                        mmio["w"] = int(m.group(2))
                elif "MMIO read" in line:
                    mmio["read_lines"] += 1
                elif "MMIO write" in line:
                    mmio["write_lines"] += 1
    except OSError as exc:
        r["error"] = str(exc)

    size = os.path.getsize(path) if os.path.exists(path) else 0
    r["bytes"] = size
    r["lines"] = lines
    r["stages"] = [s["stage"] for s in stages]
    r["stage_seq"] = stages
    r["initdone"] = initdone
    r["boot_ok"] = "0x64" in stage_seen
    r["rx"] = rx
    r["reacts"] = reacts
    r["react_lines"] = react_lines
    r["react_kinds"] = react_kinds
    r["reacted"] = react_lines > 0
    r["gcall"] = gcall
    r["txcap"] = txcap
    r["crashes"] = crashes
    r["recovered_fault_pcs"] = recovered_faults
    r["crash"] = any(not c.get("recovered") for c in crashes)
    r["crashdump_pcs"] = crashdump_pcs
    r["n1exc"] = n1exc
    r["n1exc_count"] = len(n1exc)
    r["mmio"] = mmio
    r["react_sig"] = hashlib.sha1(
        json.dumps(sorted(react_kinds.items())).encode()).hexdigest()[:12]
    r["run_sig"] = run_signature(r)
    return r


def _parse_react(line):
    """Classify one RX-REACT line -> (kind, event dict)."""
    m = RXR_STATE_RE.search(line)
    if m:
        return "state", {"kind": "state", "n": int(m.group(1)),
                         "gate": m.group(2),
                         "wqe_status": m.group(8), "wqe_state": m.group(10),
                         "shadow": m.group(11), "q": int(m.group(12))}
    m = RXR_CTX_RE.search(line)
    if m:
        return "ctx-counters", {
            "kind": "ctx-counters",
            "d_2c": int(m.group(3)), "d_4c": int(m.group(6)),
            "d_118": int(m.group(9))}
    m = RXR_RIDX_RE.search(line)
    if m:
        return "ridx-advance", {"kind": "ridx-advance",
                                "from": int(m.group(1)),
                                "to": int(m.group(2))}
    m = RXR_WQE_RE.search(line)
    if m:
        return "wqe-status", {"kind": "wqe-status", "wqe": int(m.group(1)),
                              "status": "%s->%s" % (m.group(2), m.group(3)),
                              "note": m.group(8).strip() or None}
    m = RXR_QUEUE_RE.search(line)
    if m:
        return "delivery-queue", {"kind": "delivery-queue",
                                  "from": int(m.group(1)),
                                  "to": int(m.group(2))}
    m = RXR_SHADOW_RE.search(line)
    if m:
        return "shadow-cell", {"kind": "shadow-cell", "slot": int(m.group(1)),
                               "at": m.group(2)}
    m = RXR_OTHER_RE.search(line)
    if m:
        return m.group(1).strip(), {"kind": m.group(1).strip(),
                                    "sig": _sig(line)}
    return "unknown", {"kind": "unknown", "sig": _sig(line)}


def run_signature(r):
    """Stable per-run outcome signature (for duplicate detection)."""
    key = {
        "stages": r["stages"],
        "initdone": r["initdone"]["hits"] > 0,
        "react_kinds": sorted(r["react_kinds"]),
        "rx_injected": r["rx"]["injected"],
        "gcall": r["gcall"]["count"],
        "txcap": r["txcap"]["cell_total"],
        "crash_kinds": sorted({c["kind"] for c in r["crashes"]}),
        "crash_pcs": r["crashdump_pcs"],
        "n1exc_pcs": sorted({e.get("pc") for e in r["n1exc"]}),
    }
    return hashlib.sha1(
        json.dumps(key, sort_keys=True).encode()).hexdigest()[:12]


# ------------------------------------------------------------------
# aggregation
# ------------------------------------------------------------------

def aggregate(results):
    """Batch aggregate over per-run results."""
    agg = {
        "runs": len(results),
        "boot_ok": sum(1 for r in results if r.get("boot_ok")),
        "initdone_runs": sum(1 for r in results
                             if r.get("initdone", {}).get("hits")),
        "reacted_runs": sum(1 for r in results if r.get("reacted")),
        "crashed_runs": sum(1 for r in results if r.get("crash")),
        "n1exc_runs": sum(1 for r in results if r.get("n1exc")),
        "crashes_by_type": {},
        "crash_pcs": {},
        "n1exc_pcs": {},
        "stage_seqs": {},
        "react_kinds": {},
        "unique_react_sigs": 0,
        "rx_injected_total": sum(r["rx"]["injected"] for r in results
                                 if "rx" in r),
        "gcall_total": sum(r["gcall"]["count"] for r in results
                           if "gcall" in r),
        "txcap_cells_total": sum(r["txcap"]["cell_total"] for r in results
                                 if "txcap" in r),
        "duplicates": 0,
        "duplicate_groups": [],
        "unique_runs": 0,
        "files": [],
    }
    sig_groups = {}
    react_sig_set = set()
    for r in results:
        for c in r.get("crashes", []):
            k = c["kind"]
            agg["crashes_by_type"][k] = agg["crashes_by_type"].get(k, 0) + 1
        for pc in r.get("crashdump_pcs", []):
            agg["crash_pcs"][pc] = agg["crash_pcs"].get(pc, 0) + 1
        for e in r.get("n1exc", []):
            pc = e.get("pc")
            if pc:
                agg["n1exc_pcs"][pc] = agg["n1exc_pcs"].get(pc, 0) + 1
        seq = ",".join(r.get("stages", []))
        if seq:
            agg["stage_seqs"][seq] = agg["stage_seqs"].get(seq, 0) + 1
        for kind, cnt in r.get("react_kinds", {}).items():
            agg["react_kinds"][kind] = agg["react_kinds"].get(kind, 0) + cnt
        if r.get("reacted"):
            react_sig_set.add(r.get("react_sig"))
        sig = r.get("run_sig")
        if sig:
            sig_groups.setdefault(sig, []).append(
                os.path.basename(r.get("file", "?")))
    for sig, files in sig_groups.items():
        if len(files) > 1:
            agg["duplicates"] += len(files) - 1
            agg["duplicate_groups"].append({"sig": sig, "count": len(files),
                                            "files": files[:10]})
    agg["unique_runs"] = len(sig_groups)
    agg["unique_react_sigs"] = len(react_sig_set)
    return agg


def human_summary(r):
    """Compact human-readable summary of one run (for summary.txt)."""
    parts = [
        "file: %s" % os.path.basename(r.get("file", "?")),
        "stages: %s" % (" ".join(r["stages"]) or "-"),
        "boot64: %s" % ("yes" if r.get("boot_ok") else "NO"),
        "initdone: %d (%s)" % (r["initdone"]["hits"],
                               ",".join(r["initdone"]["kinds"]) or "-"),
        "rx: armed=%d injected=%d frames=%d" % (
            r["rx"]["armed"], r["rx"]["injected"], len(r["rx"]["frames"])),
        "reacts: %d %s" % (r["react_lines"],
                           json.dumps(r["react_kinds"], sort_keys=True)
                           if r["react_kinds"] else ""),
        "gcall: %d dumps=%d" % (r["gcall"]["count"], r["gcall"]["dumps"]),
        "txcap: rings=%d cells=%d" % (len(r["txcap"]["rings"]),
                                      r["txcap"]["cell_total"]),
        "crash: %s" % (json.dumps(r["crashes"][:3]) if r["crashes"] else "no"),
        "n1exc: %d" % len(r["n1exc"]),
        "mmio: r=%s w=%s" % (r["mmio"]["r"], r["mmio"]["w"]),
        "run_sig: %s" % r["run_sig"],
    ]
    if r.get("error"):
        parts.insert(1, "error: %s" % r["error"])
    return "\n".join(parts)


# ------------------------------------------------------------------
# cli
# ------------------------------------------------------------------

def expand_paths(args):
    """Expand argv entries: files, directories, (pre-expanded) globs."""
    out = []
    for a in args:
        if os.path.isdir(a):
            for root, dirs, files in os.walk(a):
                dirs.sort()
                for fn in sorted(files):
                    if fn.endswith(".log") or fn == "log.txt":
                        out.append(os.path.join(root, fn))
        elif os.path.exists(a):
            out.append(a)
        else:
            hit = glob.glob(a)
            out.extend(sorted(hit) if hit else [a])  # keep missing -> error
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="log files / dirs / globs")
    ap.add_argument("--pretty", action="store_true",
                    help="pretty-print per-run JSON (still one doc per run)")
    ap.add_argument("--no-aggregate", action="store_true",
                    help="do not emit the final aggregate object")
    ap.add_argument("--max-events", type=int, default=200,
                    help="cap on stored events per kind (memory bound)")
    ap.add_argument("--out-aggregate", metavar="FILE",
                    help="also write aggregate JSON to FILE")
    ap.add_argument("--summary", metavar="FILE",
                    help="write human summary of the last parsed log to FILE")
    args = ap.parse_args(argv)

    files = expand_paths(args.paths)
    results = []
    for path in files:
        if not os.path.exists(path):
            r = RunResult()
            r.update({"file": path, "error": "missing"})
            results.append(r)
            print(json.dumps(r, sort_keys=True))
            continue
        r = analyze_log(path, max_events=args.max_events)
        results.append(r)
        if args.pretty:
            print(json.dumps(r, indent=2, sort_keys=True))
        else:
            print(json.dumps(r, sort_keys=True))
        if args.summary and path == files[-1]:
            with open(args.summary, "a", encoding="utf-8") as fh:
                fh.write("--- analysis (log-analyze %s)\n" % r["run_sig"])
                fh.write(human_summary(r) + "\n")

    if not args.no_aggregate:
        agg = aggregate(results)
        agg["aggregate"] = True
        line = json.dumps(agg, sort_keys=True)
        print(line)
        if args.out_aggregate:
            with open(args.out_aggregate, "w", encoding="utf-8") as fh:
                fh.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

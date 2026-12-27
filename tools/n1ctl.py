#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""n1ctl — control CLI for the Apple N1 Wi-Fi emulator.

One tool to drive the emulator for frame work: boot the full firmware
stack, inject 802.11 frames (RX side), read back the firmware reaction
log and any output frames (TX side, captured by the 0x43c3c000 hook).

Commands:
  n1ctl pair [--pings N | --continuous] [--out-dir DIR]
                            Run two N1 guests, station and SoftAP, on one local medium.
  n1ctl lab [--pings N | --continuous] [--guest-echo] [--out-dir DIR]
                            Run unpatched UMAC with an isolated open AP.
                            Save qemu.log, ap.jsonl, radio.pcap, summary.json.
                            Success needs association and a verified ping.
  n1ctl boot/send/selftest --unpatched  Verify original code, IPC, ACIPC and IRQ RX.
  n1ctl send <frame(s)>     Boot + connect, inject frame(s), print the
                            reaction summary and OUTPUT FRAMES (TXCAP
                            cells, human-decoded).
        <frame(s)>          hex string, a generator preset name
                            (beacon, probe-req, auth, qos-data, rts, ...)
                            or several, comma-separated
        --full              also print the filtered reaction log lines
        --log FILE          write the full QEMU log to FILE
        --wait SEC          seconds to watch after inject (default 15;
                            auto-extended to cover --at/--burst spans)
        --at MS,MS          per-frame injection times (ms) from the
                            injection anchor, e.g. --at 1000,1050 sends
                            'auth then ACK 50ms later'.  Uniform gaps
                            are exact; non-uniform gaps approximate with
                            the smallest gap
        --burst N           send the frame list N times back-to-back
        --interval MS       gap between frames (C-side N1_RX_INTERVAL)
        --gcall SPEC        also fire firmware calls (N1_GCALL passthrough)
        --gdata SPEC        N1_GDATA passthrough (call structures)
  n1ctl frames <log>        Extract output frames (TXCAP cells) from a log.
  n1ctl monitor <log>       Live-follow a log (tail -f style: dump what
                            exists, then poll new lines) with human
                            decode of events on the fly: TXCAP cell ->
                            802.11 header, UMAC-STAGE/INITDONE -> stage,
                            WORKER-*/TX-RESP -> event, assert/crash/
                            Lockup/udf -> ALARM.  Works on closed logs
                            too (dump mode: --once).
        --raw               raw lines instead of the decode
        --once              dump decode and exit (closed-log mode)
  n1ctl decode <hex>        Standalone 802.11 header decode of a hex
                            frame (same decoder as monitor/send), e.g.
                            n1ctl decode b00000112233445566778899aabbccddeeff0011
  n1ctl log <log> [--grep]  Re-run the analyzer on an existing log.
  n1ctl boot                Just verify the stack boots (stage 0x64 +
                            InitDone) and exit 0/1.
  n1ctl selftest [--jobs N] Inject every VALID standard 802.11 frame
                            preset; the emulator must consume each and
                            stay alive.  Exit 0 only if all pass.

Examples:
  n1ctl boot --unpatched
  n1ctl send probe-req --unpatched --burst 5 --interval 200
  n1ctl send auth                       # inject + reaction + OUTPUT FRAMES
  n1ctl send auth --at 1000,1050        # auth, then ACK 50 ms later
  n1ctl send probe-req --burst 5 --interval 200
  n1ctl monitor build/n1ctl-send.log     # watch a live run (Ctrl-C stops)
  n1ctl monitor build/n1ctl-send.log --once   # closed log: decode dump
  n1ctl decode beacon                   # decode a generator preset

Environment: N1_UNPATCHED=1 selects the same profile as --unpatched.
N1_QEMU_BIN overrides the local build. N1_LOG_DIR selects the log directory.
"""

import argparse
import json
import math
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from threading import Event
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import n1_wcl
from n1_paths import ROOT as PROJECT_ROOT, log_file, socket_directory

ROOT = str(PROJECT_ROOT)
QEMU = os.path.abspath(os.environ.get("N1_QEMU_BIN") or
                       os.path.join(ROOT, "build", "qemu-system-aarch64"))
GEN = os.path.join(ROOT, "tools", "n1-frame-gen.py")
ANALYZE = os.path.join(ROOT, "tools", "log-analyze.py")

# v1.0-dj.1: the four service-or-die checks are satisfied by redirecting
# their `bl IsReady 0x17e658` to `bl SVC_MarkReady 0x17e5ac` — the
# firmware's own registration machinery runs natively (ready=1, real
# handlers attached), replacing the old movs r0,#0 lies.
BOOT_PATCHES = ("0x102a60:7047c046,0x4f9750:84f42cff,"
                "0x4f9764:84f422ff,0x4f9792:84f40bff,"
                "0x4f97c0:84f4f4fe,0x17aa18:00bf")

SELFTEST_PRESETS = [
    # v1 suite
    "beacon", "probe-req", "probe-resp", "auth", "assoc-req",
    "deauth", "action", "qos-data", "qos-null", "eapol-m4",
    "amsdu-2", "rts", "cts", "ack", "blockack-req",
    # v2: management
    "assoc-resp", "reassoc-req", "reassoc-resp", "disassoc",
    "beacon-fullies", "probe-req-wildcard", "atim", "auth-open-fail",
    "sae-commit", "sae-confirm",
    "action-addba-req", "action-addba-resp", "action-delba",
    "action-tpc-report", "action-chan-switch", "action-sa-query",
    "mgmt-4addr",
    # v2: control
    "ps-poll", "cf-end", "cf-end-ack", "blockack-req-basic",
    "blockack-req-mtid", "blockack-basic", "blockack-compressed",
    # v2: data
    "null-data", "qos-data-4addr", "eapol-m1", "eapol-m2", "eapol-m3",
    "amsdu-3", "llc-data", "qos-null-noack",
    # v2: protected
    "ccmp-mgmt",
]

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def resolve_frames(spec):
    """spec item -> hex frame (generator preset or raw hex)."""
    out = []
    for item in [x for x in spec.split(",") if x.strip()]:
        if HEX_RE.match(item) and len(item) % 2 == 0 and len(item) >= 8:
            out.append(item.lower())
        else:
            r = subprocess.run([sys.executable, GEN, item],
                               capture_output=True, text=True)
            frame = r.stdout.strip().splitlines()[0].strip() if r.stdout.strip() else ""
            if not frame or not HEX_RE.match(frame):
                raise SystemExit(f"n1ctl: cannot resolve frame spec {item!r}"
                                 f" (generator said: {r.stderr.strip()[:120]})")
            out.append(frame.lower())
    return out


UNPATCHED_ENV = {
    "N1_UNPATCHED": "1", "N1_IPC_PEER": "1", "N1_GDMA": "1",
    "N1_MSWP": "1", "N1_OS_TICK": "1", "N1_UIC": "1",
    "N1_RKOS_BIOS": "artifacts/rkos.flat",
    "N1_HOST_ATTACH": "1", "N1_RX_NATIVE": "1", "N1_ROM_QUEUES": "1",
    "N1_LMAC": "1", "N1_HOST_SERVICES": "1",
    "N1_TX_RESP": "0", "N1_RX_FREQ": "2437",
}


def boot_environment(unpatched):
    if unpatched:
        # In particular, never inherit a previous run's patches, forced
        # register writes, synthetic connect, or injected frames.
        env = {k: v for k, v in os.environ.items() if not k.startswith("N1_")}
        env.update(UNPATCHED_ENV)
        for key in ("N1_RX_FREQ", "N1_RX_INTERVAL", "N1_RX_DELAY", "N1_RX_PHYIF",
                    "N1_LOG_RAW", "N1_HOST_SERVICES", "N1_HOST_DATA",
                    "N1_STA", "N1_LMAC", "N1_WFL_HZ", "N1_SYM_CACHE"):
            if key in os.environ:
                env[key] = os.environ[key]
        if os.environ.get("N1_GUEST_ECHO") == "1":
            env["N1_GUEST_ECHO"] = "1"
        return env
    env = dict(os.environ)
    # v1.0-ds: N1_NO_SIGNAL_PATCH=1 drops ONLY the harness's own
    # 0x102a60 entry from the boot patch set (OS_Signal's tail-call
    # back to the firmware's wake machinery) — experiment M2.  The
    # default BOOT_PATCHES string is unchanged.
    patches = BOOT_PATCHES
    if os.environ.get("N1_NO_SIGNAL_PATCH"):
        patches = ",".join(p for p in BOOT_PATCHES.split(",")
                           if not p.startswith("0x102a60:"))
    # r10 (R2): with the honest IPC peer the 0x102a60 patch must be
    # OFF — it cuts OS_Signal's tail-call to the kernel wake machinery
    # (b.w 0x17b288), which is exactly what runs the woken IPC task
    # (IPCS_DoRx); with the patch the ready batch never dispatches
    # (rm stalls at 0, stage 0x1c forever; live r10).  N1_SIGNAL_PATCH=1
    # puts it back for A/B.
    if (os.environ.get("N1_IPC_PEER") and
            not os.environ.get("N1_SIGNAL_PATCH")):
        patches = ",".join(p for p in patches.split(",")
                           if not p.startswith("0x102a60:"))
        sys.stderr.write("n1ctl: honest peer drops the 0x102a60 patch"
                         " (R2: it cuts the kernel wake tail-call)\n")
    if os.environ.get("N1_NO_WFI_PATCH"):
        # v1.0-dt (R3.3): drop the 0x17aa18 wfi-nop as well — with real
        # interrupts arriving the wait-for-interrupt may be honest.
        patches = ",".join(p for p in patches.split(",")
                           if not p.startswith("0x17aa18:"))
    env.update({
        "N1_HEAL": "1", "N1_NOMIRROR": "1",
        "N1_RKOS_BIOS": "artifacts/rkos.flat",
        # r9 (T0): the historical "0x1@40000" never waited 40 s — the
        # ns delay overflowed 32 bits and landed at ~1345 ms.  1345
        # reproduces the old landing time (40000e6 mod 2^32 =
        # 1345294336 ns); the 64-bit fix in hw/arm/n1.c keeps delays
        # honest from now on.
        "N1_WIFI_DOORBELL": "0x1@1345",
        "N1_WIFI_POKE": "0x4b320690:0x1",
        "N1_SYNC_VAL": "0",
        "N1_CONNECT": "1",
        "N1_PATCH": patches,
    })
    return env


def follow_station(proc, ap, log_path, duration):
    """End a live run at a reply boundary and drain the final RX completion."""
    start = time.monotonic()
    deadline = start + duration if duration else math.inf
    last = start
    count = 0
    print(f"n1ctl: running until Ctrl+C or timeout, log {log_path}",
          file=sys.stderr, flush=True)
    with open(log_path, "rb") as log:
        while proc.poll() is None:
            try:
                now = time.monotonic()
                if ap.poll() is not None:
                    raise SystemExit("n1ctl: AP stopped during continuous RX/TX")
                for line in log:
                    if b"n1-sta: ICMP echo verified" in line:
                        count += 1
                        last = now
                        if count == 1 or count % 10 == 0:
                            print(f"n1ctl: verified ICMP replies = {count}",
                                  file=sys.stderr, flush=True)
                        if now >= deadline:
                            # The AP catches SIGINT and flushes its trace. Stop
                            # new beacons and give CR0 time to retire before
                            # the next host tick, which is 500 ms away.
                            ap.send_signal(signal.SIGINT)
                            ap.wait(timeout=1)
                            time.sleep(0.15)
                            return proc.poll()
                if now - last > (10 if count else 30) or now > deadline + 2:
                    raise SystemExit(f"n1ctl: no ICMP progress, see {log_path}")
                time.sleep(0.05)
            except KeyboardInterrupt:
                if not count or deadline <= time.monotonic():
                    return proc.poll()
                deadline = time.monotonic()
    return proc.returncode


def run_emulator(rx_frames, gcall=None, gdata=None, log_path=None,
                 wait_s=15.0, extra_env=None, early_done=None,
                 unpatched=False, air_socket=None, live_ap=None, stop=None):
    """Boot + inject; returns (returncode_or_None, log_path, duration).

    early_done(log_path) -> bool, polled once per second: when it
    returns True the run ends early with rc=None (QEMU still alive,
    same semantics as the fixed-window timeout path).  A QEMU exit
    before the window always ends the run with its returncode."""
    if ((wait_s is None and live_ap is None and stop is None) or
            (wait_s is not None and (not math.isfinite(wait_s) or wait_s <= 0))):
        raise SystemExit("n1ctl: --wait must be positive and finite")
    if unpatched and (gcall or gdata):
        raise SystemExit("n1ctl: --gcall and --gdata conflict with --unpatched")
    if unpatched and rx_frames and (len(rx_frames) > 16 or
                                    any(len(f) > 1928 * 2 for f in rx_frames)):
        raise SystemExit("n1ctl: native RX accepts 1..16 frames up to 1928 bytes each")
    env = boot_environment(unpatched)
    if extra_env and extra_env.get("N1_SOFTAP"):
        env.pop("N1_STA", None)
        env.pop("N1_GUEST_ECHO", None)
    if rx_frames:
        env["N1_RX_INJECT"] = ",".join(rx_frames)
    if gcall:
        env["N1_GCALL"] = gcall
    if gdata:
        env["N1_GDATA"] = gdata
    if extra_env:
        env.update(extra_env)

    log_path = os.path.abspath(log_path or log_file("n1ctl.log"))
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    Path(log_path).write_text("")
    with open(log_path + ".err", "w") as ef:
        cmd = [QEMU, "-M", "n1-wifi", "-accel", "tcg,thread=single",
               "-m", "32M", "-bios", "artifacts/aciw-segments.json",
               "-display", "none", "-serial", "none", "-no-reboot",
               "-d", "unimp", "-D", log_path]
        # v1.0-dk: additive passthrough for extra QEMU arguments
        # (e.g. N1_QEMU_APPEND="-icount shift=4,align=off,sleep=off",
        # combined with N1_CLOCK=virtual for deterministic harness
        # pacing). Unset -> identical command line as before.
        if unpatched:
            cmd += ["-nic", "none"]
        if air_socket:
            cmd += ["-chardev", f"socket,id=n1-air,path={air_socket},server=on,wait=off"]
        extra = env.get("N1_QEMU_APPEND")
        if extra:
            cmd += shlex.split(extra)
        # r9 (T1 tool): N1_PCLOG / N1_PCLOG_MASK -> the n1pclog plugin.
        # N1_PCLOG=0xADDR[:0xADDR...]  per-instruction PC watches
        # N1_PCLOG_MASK=0xADDR/LEN[:0xADDR/LEN...]  data watches (rw)
        # N1_PCLOG_LIMIT caps trace lines (default 20000).  Trace goes
        # to <log_path>.pclog next to the run log.  Unset -> the plugin
        # is not loaded at all (zero cost, no behaviour change).
        pclog = os.environ.get("N1_PCLOG")
        pclog_mask = os.environ.get("N1_PCLOG_MASK")
        if pclog or pclog_mask:
            suffix = "dylib" if sys.platform == "darwin" else "so"
            plug = Path(QEMU).parent / "contrib" / "plugins" / f"libn1pclog.{suffix}"
            pclog_file = log_path + ".pclog"
            pargs = [f"-plugin", f"file={plug}"]
            if pclog:
                pargs[1] += f",arg=pc={pclog.strip().replace(',', ':')}"
            if pclog_mask:
                # pairs ADDR/LEN (LEN defaults 4), ':'-joined; a group
                # may carry a mode suffix ":w"/":rw"
                items = []
                for m in pclog_mask.split(';'):
                    m = m.strip().replace(',', '/')
                    if not m:
                        continue
                    if '/' not in m:
                        m += '/4'
                    items.append(m)
                pargs[1] += ",arg=mem=" + ":".join(items)
            pargs[1] += f",arg=file={pclog_file}"
            lim = os.environ.get("N1_PCLOG_LIMIT")
            if lim:
                pargs[1] += f",arg=limit={lim}"
            cmd += pargs
        proc = subprocess.Popen(cmd, cwd=ROOT, env=env,
                                start_new_session=live_ap is not None or stop is not None,
                                stdout=ef, stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        rc = None
        try:
            if stop is not None:
                while proc.poll() is None and not stop.wait(0.1):
                    pass
                rc = proc.poll()
            elif live_ap is not None:
                rc = follow_station(proc, live_ap, log_path, wait_s)
            elif early_done is None:
                try:
                    proc.wait(timeout=wait_s)
                    rc = proc.returncode
                except subprocess.TimeoutExpired:
                    pass          # window over: QEMU alive, rc stays None
            else:
                while True:
                    try:
                        proc.wait(timeout=1.0)
                        rc = proc.returncode
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    if time.monotonic() - t0 >= wait_s:
                        break          # window over: rc stays None (alive)
                    if early_done(log_path):
                        break          # success observed: stop early (alive)
                if rc is None and proc.poll() is not None:
                    rc = proc.returncode   # exited right after early_done
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        return rc, log_path, time.monotonic() - t0


LINE_KEEP = re.compile(
    r"UMAC-STAGE|INITDONE|RX-INJECT|RX-REACT|GCALL|TXCAP|CRASH|N1EXC")


def summarize(log_path):
    """Parse a QEMU log -> dict with the facts n1ctl users need."""
    pending_slot = None
    offload_tx = None
    st = {
        "sap_up": False, "sap_link": False, "sap_lost": False, "beacon_templates": 0,
        "sap_arp": 0, "sap_echo": 0, "host_events": [],
        "station_up": False, "station_associated": False, "station_disconnected": False,
        "verified_echoes": [], "mlme_forwarded": 0,
        "mlme_auth": 0, "mlme_assoc": 0, "wftp_tx": 0, "wfrp_rx": 0,
        "ethernet_rx": 0, "rx_drops": 0, "tx_drops": 0,
        "unpatched": False, "image_reset": False, "image_boot64": False,
        "aciw_load": False, "rkos_load": False,
        "guest_ipv4": False, "guest_offload_enabled": False,
        "guest_offload_rx": 0, "guest_rx_link": None,
        "guest_tx_ring": None, "guest_txcap": False,
        "image_mismatch": False, "ipc_connect": False, "ipc_ready": False,
        "host_attached": False, "host_services": False,
        "faults": 0, "forced": False, "consumed_count": 0,
        "native_count": 0, "air_tx": 0, "cr1_count": 0,
        "boot64": False, "initdone": False, "injected": 0,
        "consumed": False, "pipeline_counter": False,
        "wqe_status": None, "crash_park": False, "tx_frames": [],
        "stages": [], "react_lines": [], "inject_lines": [],
    }
    with open(log_path, "r", errors="replace") as f:
        for line in f:
            if "n1-image:" in line:
                if re.search(r"aciw load [1-9]\d* segments [1-9]\d* bytes matched", line):
                    st["aciw_load"] = True
                if re.search(r"rkos\.flat [1-9]\d* bytes matched", line):
                    st["rkos_load"] = True
                if "mismatch" in line or "verification failed" in line:
                    st["image_mismatch"] = True
                m = re.search(r"n1-image: (reset|boot64) aciw=[1-9]\d* segments "
                              r"[1-9]\d* bytes rkos\.text=[1-9]\d* bytes matched", line)
                if m:
                    st["image_" + m.group(1)] = True
            elif "N1_UNPATCHED active" in line:
                st["unpatched"] = True
            elif "IPC-PEER connect mask complete" in line:
                st["ipc_connect"] = "(cm=0xdf exp=0xdf)" in line.lower()
            elif "IPC-PEER ready mask complete" in line:
                st["ipc_ready"] = "(rm=0xdf exp=0xdf)" in line.lower()
            elif "n1-host: attached state=2 " in line:
                st["host_attached"] = True
            elif "n1-host: services ready" in line:
                st["host_services"] = True
            elif "n1-sap: interface UP acknowledged" in line:
                st["sap_up"] = True
            elif "n1-sap: client associated " in line:
                st["sap_link"] = True
            elif "n1-sap: client disconnected " in line:
                st["sap_lost"] = True
            elif "n1-lmac: beacon MO size=" in line:
                st["beacon_templates"] += 1
            elif "n1-sap: ARP reply submitted" in line:
                st["sap_arp"] += 1
            elif "n1-sap: ICMP reply submitted" in line:
                st["sap_echo"] += 1
            elif line.startswith("n1-host: event code="):
                st["host_events"].append(line.split("code=", 1)[1].split()[0])
            elif "n1-sta: interface UP acknowledged" in line:
                st["station_up"] = True
            elif "n1-sta: firmware accepted IPv4 address" in line:
                st["guest_ipv4"] = True
            elif "n1-sta: firmware accepted offload request" in line:
                st["guest_offload_enabled"] = True
            elif re.match(r"^n1-sta: associated(?:\s|$)", line):
                st["station_associated"] = True
            elif re.match(r"^n1-sta: RX cmd=0x80000003\b", line):
                st["station_disconnected"] = True
            elif "n1-sta: ICMP echo verified" in line:
                m = re.match(r"^n1-sta: ICMP echo verified id=(\d+) seq=(\d+)\b", line)
                if m:
                    st["verified_echoes"].append((int(m[1]), int(m[2])))
            elif "site=0x11c8fb(" in line:
                st["mlme_forwarded"] += 1
            elif "site=0x52afed(" in line:
                if " a1=0xb0 " in line:
                    st["mlme_auth"] += 1
                elif " a1=0x10 " in line or " a1=0x30 " in line:
                    st["mlme_assoc"] += 1
            elif "n1-data: WFTP TX" in line:
                st["wftp_tx"] += 1
            elif "n1-data: WFRP RX TR12" in line:
                st["wfrp_rx"] += 1
            elif "n1-host: ethernet RX" in line:
                st["ethernet_rx"] += 1
            elif "n1-air: WFRP offload CR0" in line:
                st["guest_offload_rx"] += 1
                m = re.search(r"link=(\d+) Ethernet bytes=\d+", line)
                if m:
                    st["guest_rx_link"] = int(m[1])
            elif "n1-air: UMAC Ethernet TX " in line:
                m = re.search(r"ring=(\d+) token=(\d+) bytes=(\d+) mpdu=\d+"
                              r" ethertype=0800\b", line)
                if (m and st["guest_rx_link"] is not None and
                        int(m[1]) == st["guest_rx_link"] + 1):
                    offload_tx = tuple(map(int, m.groups()))
            elif "n1-air: disconnected " in line:
                m = re.search(r"discard rx=(\d+) tx=(\d+) partial=(\d+)", line)
                if m:
                    st["rx_drops"] += int(m[1]) + bool(int(m[3]))
                    st["tx_drops"] += int(m[2])
            elif "n1-air: RX drop " in line:
                st["rx_drops"] += 1
            elif ("n1-air: TX drop " in line or "n1-air: TX RAM read failed" in line
                  or "n1-air: TX completion FIFO full" in line
                  or ("n1-data: WFTP completion" in line and "sent=0" in line)):
                st["tx_drops"] += 1
            elif "n1-air: TX sent " in line:
                st["air_tx"] += 1
            elif "n1-air: TX CR1 count=" in line:
                m = re.search(r"count=(\d+)", line)
                if m:
                    st["cr1_count"] += int(m.group(1))
            elif "N1V7M: fault" in line or "Lockup" in line:
                st["faults"] += 1
            elif ("TX-RESP forced" in line or "RX-INJECT trig" in line or
                  "RX-INJECT armed WQE" in line or "TX-FORCE trig" in line or
                  "N1COR:" in line or "FORCECALL fired" in line):
                st["forced"] = True
            elif "UMAC-STAGE" in line:
                m = re.search(r"stage=0x([0-9a-f]+)", line)
                if m and (not st["stages"] or st["stages"][-1] != m.group(1)):
                    st["stages"].append(m.group(1))
                if m and m.group(1) == "64":
                    st["boot64"] = True
            elif "INITDONE-PRIMARY" in line or "INITDONE-SECONDARY" in line:
                st["initdone"] = True
            elif "RX-INJECT #" in line:
                st["injected"] += 1
                st["inject_lines"].append(line.strip())
                m = re.search(r"widx=(\d+)->(\d+)", line)
                pending_slot = m.groups() if m else None
            elif "RX-INJECT consumed by natural poll" in line and "NATIVE path" in line:
                st["native_count"] += 1
            elif "RX-REACT" in line:
                st["react_lines"].append(line.strip())
                m = re.search(r"RX-REACT ridx (\d+)->(\d+)", line)
                if m and m.groups() == pending_slot and m[1] != m[2]:
                    st["consumed_count"] += 1
                    pending_slot = None
                if "ridx 0->" in line or "consumer advanced" in line:
                    st["consumed"] = True
                if "counters +0x2c" in line and "(+0)" not in line.split("+0x2c")[1][:12]:
                    st["pipeline_counter"] = True
                m = re.search(r"WQE#\d+ status (?:0x[0-9a-f]+->)?0x([0-9a-f]+)", line)
                if m:
                    st["wqe_status"] = m.group(1)
            elif "TXCAP cell" in line:
                if offload_tx is not None:
                    m = re.search(r"TXCAP cell ring=(\d+) .* len=(0x\w+) token=(0x\w+):", line)
                    if m and (int(m[1]), int(m[3], 16), int(m[2], 16)) == offload_tx:
                        st["guest_tx_ring"] = int(m[1])
                        st["guest_txcap"] = True
                        offload_tx = None
                m = re.search(r"TXCAP cell ring=\S+ tag=\S+ buf=\S+ len=0x(\w+)"
                              r" token=\S+:(.*)", line)
                if m:
                    st["tx_frames"].append({
                        "len": int(m.group(1), 16),
                        "words": m.group(2).split(),
                    })
            elif "CRASH PARK" in line:
                st["crash_park"] = True
    return st


def strict_metrics(st, alive, expected=0):
    result = {k: st[k] for k in (
        "unpatched", "boot64", "initdone", "image_reset", "image_boot64",
        "image_mismatch", "ipc_connect", "ipc_ready", "host_attached",
        "host_services", "faults", "crash_park", "forced", "injected",
        "consumed_count", "native_count", "air_tx", "cr1_count",
        "mlme_forwarded", "mlme_auth", "mlme_assoc", "wftp_tx", "wfrp_rx",
        "ethernet_rx", "rx_drops", "tx_drops", "guest_offload_rx",
        "guest_ipv4", "guest_offload_enabled", "guest_rx_link",
        "guest_tx_ring", "guest_txcap",
        "aciw_load", "rkos_load")}
    result["alive"] = alive
    result["handshake"] = st["ipc_connect"] and st["ipc_ready"]
    result["image_verified"] = (st["aciw_load"] and st["rkos_load"]
                                and st["image_reset"] and st["image_boot64"]
                                and not st["image_mismatch"])
    result["ok"] = bool(alive and st["unpatched"] and st["boot64"]
                        and result["handshake"] and result["image_verified"]
                        and st["host_attached"] and not st["initdone"]
                        and not st["crash_park"] and not st["faults"]
                        and not st["forced"] and
                        (expected is None or
                         expected == st["injected"] == st["consumed_count"]
                         == st["native_count"]))
    return result


# ---- 802.11 human decoder (cli-v3) ------------------------------------
#
# Header-level decode shared by `decode`, `monitor` and the send
# OUTPUT FRAMES section.  Deliberately conservative: it never raises
# on short/malformed input, it just reports fewer fields.

FC_TYPE_NAMES = {0: "MGMT", 1: "CTRL", 2: "DATA", 3: "EXT"}

FC_MGMT_SUBTYPES = {
    0: "AssocReq", 1: "AssocResp", 2: "ReassocReq", 3: "ReassocResp",
    4: "ProbeReq", 5: "ProbeResp", 6: "TimingAdv", 7: "Reserved",
    8: "Beacon", 9: "ATIM", 10: "Disassoc", 11: "Auth", 12: "Deauth",
    13: "Action", 14: "ActionNoAck", 15: "Reserved",
}

FC_CTRL_SUBTYPES = {
    8: "BlockAckReq", 9: "BlockAck", 10: "PS-Poll", 11: "RTS",
    12: "CTS", 13: "ACK", 14: "CF-End", 15: "CF-End+ACK",
}

FC_DATA_SUBTYPES = {
    0: "Data", 1: "Data+CFAck", 2: "Data+CFPoll", 3: "Data+CFAck+CFPoll",
    4: "Null", 5: "Null+CFAck", 6: "CFPoll", 7: "CFAck+CFPoll",
    8: "QoS-Data", 9: "QoS-Data+CFAck", 10: "QoS-Data+CFPoll",
    11: "QoS-Data+CFAck+CFPoll", 12: "QoS-Null", 13: "Reserved",
    14: "QoS-CFPoll", 15: "QoS-CFAck+CFPoll",
}

UMAC_STAGE_NAMES = {
    "1e": "workers parked (pre-up)",
    "30": "bring-up",
    "64": "UP (RX gate open)",
}

# Preserve fault messages verbatim when decoding firmware logs.
ALARM_RE = re.compile(
    r"Lockup|[Aa]ssert|ASSERT|CRASH|N1EXC|udf #|BusFault|HardFault"
    r"|Hardlock|PANIC|[Pp]anic|abort", re.IGNORECASE)

# everything the monitor considers an "event" worth showing (superset
# of LINE_KEEP; unknown CAPS-DASHED tokens like HOSTCMD-* are caught
# by the generic event fallback in decode_event_line).
MONITOR_KEEP = re.compile(
    r"UMAC-STAGE|INITDONE|RX-INJECT|RX-REACT|GCALL|GDATA|TXCAP|CRASH"
    r"|N1EXC|WORKER-|HOSTCMD-|TX-RESP")


def fmt_mac(b):
    return ":".join(f"{x:02x}" for x in b)


def decode_wifi(data):
    """bytes -> one-line 802.11 header decode (never raises)."""
    if not isinstance(data, (bytes, bytearray)):
        return "802.11 <not binary>"
    if len(data) < 2:
        return f"802.11 <too short: {len(data)} byte(s)>"
    fc = int.from_bytes(data[0:2], "little")
    ver, ftype, sub = fc & 3, (fc >> 2) & 3, (fc >> 4) & 0xf
    flags = fc >> 8
    tods, fromds = flags & 0x01, flags & 0x02
    tname = FC_TYPE_NAMES.get(ftype, f"type{ftype}")
    sub_t = {0: FC_MGMT_SUBTYPES, 1: FC_CTRL_SUBTYPES,
             2: FC_DATA_SUBTYPES}.get(ftype, {})
    sname = sub_t.get(sub, f"subtype-{sub}")
    out = [f"802.11 {tname}/{sname}"]
    if ver:
        out.append(f"ver={ver}")
    if len(data) >= 4:
        out.append(f"dur=0x{int.from_bytes(data[2:4], 'little'):04x}")

    def mac(off, label):
        if len(data) >= off + 6:
            out.append(f"{label}={fmt_mac(data[off:off + 6])}")

    body_off = None
    if ftype in (0, 2):            # mgmt / data: addr1-3 (+addr4), seq
        mac(4, "a1")
        mac(10, "a2")
        mac(16, "a3")
        hlen = 24
        if tods and fromds:
            mac(24, "a4")
            hlen = 30
        if len(data) >= 24:
            sc = int.from_bytes(data[22:24], "little")
            out.append(f"seq={(sc >> 4) & 0xfff} frag={sc & 0xf}")
        if ftype == 2 and (sub & 0x8) and len(data) >= hlen + 2:
            out.append(f"qos=0x{int.from_bytes(data[hlen:hlen + 2], 'little'):04x}")
            hlen += 2
        body_off = hlen
    elif ftype == 1:               # ctrl: RA (always), TA (most)
        mac(4, "a1")
        if sub not in (12, 13):    # CTS/ACK carry RA only
            mac(10, "a2")

    fl = []
    if tods:
        fl.append("toDS")
    if fromds:
        fl.append("fromDS")
    if flags & 0x04:
        fl.append("morefrag")
    if flags & 0x08:
        fl.append("retry")
    if flags & 0x40:
        fl.append("protected")
    if fl:
        out.append("[" + ",".join(fl) + "]")
    out.append(f"len={len(data)}")

    # tiny fixed-field hints that make a run easy to tell apart
    if body_off is not None and ftype == 0:
        if sub == 11 and len(data) >= body_off + 6:      # Auth
            alg = int.from_bytes(data[body_off:body_off + 2], "little")
            txn = int.from_bytes(data[body_off + 2:body_off + 4], "little")
            st = int.from_bytes(data[body_off + 4:body_off + 6], "little")
            out.append(f"(auth alg={alg} txn={txn} status={st})")
        elif sub in (10, 12) and len(data) >= body_off + 2:
            reason = int.from_bytes(data[body_off:body_off + 2], "little")
            out.append(f"(reason={reason})")
        elif sub == 8 and len(data) >= body_off + 12:     # Beacon
            bi = int.from_bytes(data[body_off + 8:body_off + 10], "little")
            out.append(f"(bcn_int={bi})")
    return " ".join(out)


def decode_wifi_hex(hexstr):
    """hex string (even length) -> decode line, or an error note."""
    h = hexstr.strip().replace(" ", "").lower()
    if not HEX_RE.match(h) or len(h) % 2:
        return f"<not a hex frame: {hexstr[:40]!r}>"
    return decode_wifi(bytes.fromhex(h))


def tx_frame_bytes(fr):
    """summarize() tx_frames entry -> frame bytes (little-endian words,
    truncated to the cell len; the capture itself stops at 64 bytes)."""
    data = b"".join(int(w, 16).to_bytes(4, "little") for w in fr["words"])
    return data[:fr["len"]]


def _rx_dump_line(total_len, hexbytes):
    """RX-INJECT frame dump line: decode the (possibly 16B-capped) hex."""
    data = bytes.fromhex("".join(hexbytes.split()))
    cap = "" if len(data) >= total_len else \
        f" (dump capped at {len(data)}B of {total_len})"
    return f"RX frame len={total_len}B: {decode_wifi(data)}{cap}"


def decode_event_line(raw):
    """One log line -> human decode, or None if not an event line.

    Never raises: any surprise falls back to the raw (stripped) line
    so live monitoring cannot die mid-run."""
    line = raw.rstrip("\n")
    body = line.split("n1-wifi: ", 1)[-1] if "n1-wifi: " in line else line
    try:
        if ALARM_RE.search(body):
            return "ALARM  " + line
        m = re.search(r"TXCAP cell ring=(\S+) tag=(\S+) buf=(\S+)"
                      r" len=0x(\w+) token=(\S+):(.*)", body)
        if m:
            ln = int(m.group(4), 16)
            words = m.group(6).split()
            data = b"".join(int(w, 16).to_bytes(4, "little")
                            for w in words)[:ln]
            cap = " (cap 64B truncated)" if ln > 64 else ""
            return (f"TX[{m.group(1)}] {decode_wifi(data)}"
                    f" tag={m.group(2)} token={m.group(5)}{cap}")
        m = re.search(r"TXCAP ring (\d+) head=(\d+) tail=(\d+)"
                      r" \((\d+) new cells?\)", body)
        if m:
            return (f"TX ring {m.group(1)}: +{m.group(4)} cell(s)"
                    f" head={m.group(2)} tail={m.group(3)}")
        m = re.match(r"TXCAP CR(\d+) consumer publish", body)
        if m:
            return f"TX credit ring CR{m.group(1)}: consumer publish"
        m = re.search(r"TX-RESP forced generic-send", body)
        if m:
            hx = re.search(r"frame: ((?:[0-9a-fA-F]{2} )+)", body)
            where = re.search(r"from pc (0x\w+)", body)
            return ("TX forced generic-send"
                    + (f" from pc {where.group(1)}" if where else "")
                    + (f": {decode_wifi(bytes.fromhex(''.join(hx.group(1).split())))}"
                       " (16B dump)" if hx else ""))
        m = re.search(r"TX-RESP armed for frame #(\d+)", body)
        if m:
            return f"TX-RESP armed for frame #{m.group(1)}"
        if "TX-RESP armed:" in body:
            return "TX-RESP armed: auth requests get firmware TX answer"
        m = re.search(r"RX-INJECT armed: (\d+) frame\(s\).*"
                      r"delay=(\d+)ms interval=(\d+)ms", body)
        if m:
            return (f"RX armed: {m.group(1)} frame(s), first"
                    f" +{m.group(2)}ms, interval {m.group(3)}ms")
        # armed dump: "frame[0/2] len 34: xx xx ..." (16B cap)
        m = re.search(r"RX-INJECT frame\[\d+/\d+\] len (\d+):"
                      r" ((?:[0-9a-fA-F]{2} )+)", body)
        if m:
            return _rx_dump_line(int(m.group(1)), m.group(2))
        # fire dump: "frame[34] xx xx ..." (16B cap)
        m = re.match(r"RX-INJECT frame\[(\d+)\] ((?:[0-9a-fA-F]{2} )+)", body)
        if m:
            return _rx_dump_line(int(m.group(1)), m.group(2))
        m = re.match(r"RX-INJECT #(\d+) len=(\d+)", body)
        if m:
            return f"RX injected frame #{m.group(1)} (len={m.group(2)})"
        if "RX-INJECT stage 0x64 up" in body:
            m2 = re.search(r"in (\d+)ms", body)
            return ("RX gate: stage 0x64 up"
                    + (f", first frame in {m2.group(1)}ms" if m2 else ""))
        m = re.search(r"RX-REACT ridx (\d+)->(\d+)", body)
        if m:
            return (f"RX consumer: ridx {m.group(1)}->{m.group(2)}"
                    " (cell consumed)")
        m = re.search(r"UMAC-STAGE obj=\S+ stage=0x(\w+)", body)
        if m:
            nm = UMAC_STAGE_NAMES.get(m.group(1).lstrip("0") or "0")
            t = re.search(r"t=(\d+)ms", body)
            return ("UMAC stage=0x" + m.group(1)
                    + (f" ({nm})" if nm else "")
                    + (f" t={t.group(1)}ms" if t else ""))
        if "INITDONE-PRIMARY" in body:
            m = re.search(r"exp=(0x\w+) cm=(0x\w+) rm=(0x\w+)", body)
            return ("INIT done (primary group ready)"
                    + (f": exp={m.group(1)} cm={m.group(2)} rm={m.group(3)}"
                       if m else ""))
        m = re.search(r"WORKER-WAKE .*woken=(\d+).*bitmap=(0x\w+)"
                      r" ready=(\d+) ntcb=(\d+)", body)
        if m:
            return (f"WORKER wake: woken={m.group(1)}"
                    f" bitmap={m.group(2)} ready={m.group(3)}"
                    f" ntcb={m.group(4)}")
        m = re.search(r"WORKER-PUBLISH cell\[(\d+)\] tcb=(0x\w+)", body)
        if m:
            return f"WORKER publish: TCB {m.group(2)} -> cell[{m.group(1)}]"
        if "WORKER-CELLS" in body:
            cells = re.search(r"cells:(.*)", body)
            nz = sum(1 for c in cells.group(1).split()
                     if c not in ("0", "00000000")) if cells else -1
            pend = re.search(r"pend=(0x\w+)", body)
            return (f"WORKER cells heartbeat:"
                    f" pend={pend.group(1) if pend else '?'}"
                    f" non-zero={nz}/19")
        # generic event: leading CAPS token (HOSTCMD-*, future hooks)
        m = re.match(r"([A-Z][A-Z0-9]*(?:-[A-Za-z0-9]+)+)\s*:?(.*)", body)
        if m:
            return f"{m.group(1)} {m.group(2).strip()}".rstrip()
        return body
    except Exception:
        return line


def plan_schedule(args, frames):
    """Turn --at/--burst/--interval into C-side env + a schedule span.

    The RX injection engine (hw/arm/n1-rx.c) supports exactly two
    timing knobs: N1_RX_DELAY (ms from stage-0x64-up, the "injection
    anchor", to frame 0) and N1_RX_INTERVAL (uniform ms gap between
    consecutive frames).  We build on those:

      * --burst N expands the frame list N times (exact);
      * --at t0,t1,... with uniform gaps maps 1:1 onto DELAY/INTERVAL
        (exact);
      * --at with non-uniform gaps is a python-side approximation:
        INTERVAL = min(gap) so no frame is sent LATER than requested
        (earlier is possible).  Exact arbitrary schedules need a
        per-frame timer in the device model.

    Returns (env_dict, span_ms, notes)."""
    notes = []
    env = {}
    if args.at and (args.burst or 0) > 1:
        raise SystemExit("n1ctl: --at and --burst are mutually exclusive"
                         " (--at already carries per-frame times)")
    if args.burst:
        if args.burst < 1:
            raise SystemExit("n1ctl: --burst must be >= 1")
        frames[:] = frames * args.burst
    if args.interval is not None:
        if args.interval < 0:
            raise SystemExit("n1ctl: --interval must be >= 0")
        env["N1_RX_INTERVAL"] = str(args.interval)
    span = 0
    if args.at:
        try:
            times = [int(t) for t in args.at.split(",") if t.strip()]
        except ValueError:
            raise SystemExit(f"n1ctl: --at wants comma-separated integer"
                             f" ms values, got {args.at!r}")
        if not times or len(times) != len(frames):
            raise SystemExit(f"n1ctl: --at has {len(times)} time(s) for"
                             f" {len(frames)} frame(s) — must match")
        if any(t < 0 for t in times) or any(b < a for a, b in
                                            zip(times, times[1:])):
            raise SystemExit("n1ctl: --at times must be non-negative and"
                             " non-decreasing")
        env["N1_RX_DELAY"] = str(times[0])
        gaps = [b - a for a, b in zip(times, times[1:])]
        span = times[-1]
        if gaps:
            if len(set(gaps)) == 1:
                env.setdefault("N1_RX_INTERVAL", str(gaps[0]))
            else:
                mingap = min(gaps)
                env.setdefault("N1_RX_INTERVAL", str(mingap))
                notes.append(
                    f"--at gaps are non-uniform {gaps}: approximated with"
                    f" a single interval of {mingap} ms (frames may fire"
                    " EARLIER than requested, never later; exact schedule"
                    " needs a per-frame timer)")
        notes.append(
            "--at times are counted from the injection anchor (stage"
            " 0x64 up + N1_RX_DELAY, reached a few seconds into the"
            " run): pre-anchor injection is impossible without a C hook")
    elif args.burst and args.burst > 1:
        interval = args.interval if args.interval is not None else 1000
        span = (args.burst - 1) * interval
    return env, span, notes


def cmd_send(args):
    frames = resolve_frames(args.frames)
    sched_env, span_ms, notes = plan_schedule(args, frames)
    for n in notes:
        print(f"n1ctl: {n}", file=sys.stderr)
    if not frames:
        raise SystemExit("n1ctl: at least one frame required")
    log = args.log or log_file("n1ctl-send.log")
    # make sure the window covers the schedule itself + reaction time
    wait_s = max(args.wait, span_ms / 1000.0 + 8.0) if span_ms else args.wait
    rc, log, dur = run_emulator(frames, gcall=args.gcall, gdata=args.gdata,
                                log_path=log, wait_s=wait_s,
                                extra_env=sched_env or None,
                                unpatched=args.unpatched)
    st = summarize(log)
    out = {
        "frames_in": frames,
        "boot64": st["boot64"], "stages": st["stages"],
        "initdone": st["initdone"],
        "injected": st["injected"],
        "consumed": st["consumed"],
        "pipeline_counter": st["pipeline_counter"],
        "wqe_status": st["wqe_status"],
        "output_frames": st["tx_frames"],
        "emulator_alive_at_window_end": rc is None,
        "duration_s": round(dur, 1),
        "log": log,
    }
    if args.unpatched:
        out.update(strict_metrics(st, rc is None, len(frames)))
    print(json.dumps(out, indent=2))
    if st["tx_frames"]:
        print("--- OUTPUT FRAMES (TX) ---")
        for i, fr in enumerate(st["tx_frames"]):
            data = tx_frame_bytes(fr)
            cap = (" (capture truncated at 64B)"
                   if fr["len"] > 64 else "")
            print(f"[{i}] len={fr['len']}{cap}  hex={data.hex()}")
            print(f"    {decode_wifi(data)}")
    if args.full:
        print("--- filtered log ---")
        with open(log, errors="replace") as f:
            for line in f:
                if LINE_KEEP.search(line):
                    print(line.rstrip())
    if args.unpatched:
        return 0 if out["ok"] else 1
    # Preserve the original legacy pass condition.
    ok = (out["boot64"] and out["injected"] >= len(frames)
          and (out["consumed"] or out["pipeline_counter"]))
    return 0 if ok else 1


def cmd_frames(args):
    st = summarize(args.log)
    for fr in st["tx_frames"]:
        data = b"".join(int(w, 16).to_bytes(4, "little") for w in fr["words"])
        print(f"len={fr['len']:4d}  hex={data.hex()}")
    return 0


def cmd_log(args):
    r = subprocess.run([sys.executable, ANALYZE, args.log],
                       capture_output=True, text=True)
    print(r.stdout if r.stdout else r.stderr)
    return r.returncode


def cmd_monitor(args):
    """Live-follow a QEMU log with on-the-fly event decoding.

    Dumps the decode of the whole existing file first (so a closed
    log "just works"), then tails new lines like tail -f until
    Ctrl-C or --once.  ALARM lines (assert/crash/Lockup/udf/...) are
    always highlighted; note that N1EXC/N1SKIP (aux-CPU boot-abort)
    and CRASH PARK windows are part of NORMAL runs in this emulator
    (the TX-RESP hook fires from a park window), so alarms do not
    fail the exit code unless --alarm-exit is given."""
    path = args.log
    alarms = 0

    if not os.path.exists(path):
        if args.once:
            raise SystemExit(f"n1ctl: no such log: {path}")
        print(f"n1ctl: waiting for {path} ...", file=sys.stderr)
        while not os.path.exists(path):
            time.sleep(0.25)

    def emit(raw):
        nonlocal alarms
        if args.raw:
            print(raw.rstrip("\n"), flush=True)
        else:
            print(decode_event_line(raw), flush=True)
        if ALARM_RE.search(raw):
            alarms += 1

    with open(path, "r", errors="replace") as f:
        for raw in f:                       # dump what is already there
            if MONITOR_KEEP.search(raw) or ALARM_RE.search(raw):
                emit(raw)
        if args.once:
            return 1 if (alarms and args.alarm_exit) else 0
        if not args.quiet:
            print(f"n1ctl: following {path} (Ctrl-C to stop,"
                  " add --once for dump-only)", file=sys.stderr)
        while True:                         # tail -f: poll for new lines
            where = f.tell()
            raw = f.readline()
            if raw.endswith("\n") or raw == "":
                pass
            else:
                # partial line: a writer is mid-append; back off
                f.seek(where)
                time.sleep(args.poll)
                continue
            if raw:
                if MONITOR_KEEP.search(raw) or ALARM_RE.search(raw):
                    emit(raw)
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                size = -1
            if size < 0 or size < where:
                # truncated/rotated: reopen from the start
                f.close()
                f = open(path, "r", errors="replace")
            time.sleep(args.poll)


def cmd_decode(args):
    """Standalone 802.11 decode of hex bytes (same decoder as monitor)."""
    for spec in [x for x in args.hex.split(",") if x.strip()]:
        frames = resolve_frames(spec)     # accepts raw hex and presets
        for fr in frames:
            print(f"{fr}  {decode_wifi_hex(fr)}")
    return 0


def echo_record(mpdu, reply, reverse=False):
    """Extract the endpoints and identity of a validated AP trace event."""
    from n1_ap import checksum

    if len(mpdu) < 24 or mpdu[0] not in (0x08, 0x88):
        return None
    if mpdu[1] & 3 != (2 if reply != reverse else 1):
        return None
    pos = 26 if mpdu[0] == 0x88 else 24
    if mpdu[pos:pos + 8] != bytes.fromhex("aaaa030000000800"):
        return None
    ip = mpdu[pos + 8:]
    if len(ip) < 28 or ip[0] != 0x45 or ip[9] != 1:
        return None
    size = int.from_bytes(ip[2:4], "big")
    if (not 28 <= size <= len(ip) or ip[20:22] != (b"\0\0" if reply else b"\x08\0")
            or checksum(ip[:20]) or checksum(ip[20:size])):
        return None
    src, dst = ip[12:16], ip[16:20]
    if reply:
        src, dst = dst, src
    return (src, dst, int.from_bytes(ip[24:26], "big"),
            int.from_bytes(ip[26:28], "big"), ip[28:size])


def medium_summary(path):
    """Only count AP responses that were written to the Unix socket."""
    result = dict(ap_connected=False, beacons=0, ap_rx=0, ap_authenticated=False,
                  ap_associated=False, ap_arp_reply=False, ap_echo_request=False,
                  ap_echo_reply=False, echo_id=None, echo_seq=None,
                  echo_requests=0, echo_replies=0, echoed=[],
                  guest_echo_request=False, guest_echo_reply=False)
    authenticated = set()
    associated = set()
    pending = {}
    guest = {}
    with open(path) as trace:
        for line in trace:
            rec = json.loads(line)
            event = rec["event"]
            if event == "connected":
                result["ap_connected"] = True
                continue
            sta = rec["sta"]
            if rec["direction"] == "rx":
                result["ap_rx"] += 1
                if event == "deauth":
                    authenticated.discard(sta)
                if event in ("disassoc", "deauth", "auth-response"):
                    associated.discard(sta)
                    pending.pop(sta, None)
                    guest.pop(sta, None)
                if event == "icmp-echo-reply" and sta in associated:
                    request = echo_record(bytes.fromhex(rec["hex"]), False)
                    if request is not None:
                        pending[sta] = request
                        result["ap_echo_request"] = True
                        result["echo_requests"] += 1
                elif event == "guest-echo-verified" and sta in guest:
                    reply = echo_record(bytes.fromhex(rec["hex"]), True, reverse=True)
                    result["guest_echo_reply"] = guest.pop(sta) == reply
            elif rec["direction"] == "tx":
                if event == "beacon":
                    result["beacons"] += 1
                elif event == "auth-response":
                    authenticated.add(sta)
                    result["ap_authenticated"] = True
                elif event in ("assoc-response", "reassoc-response") and sta in authenticated:
                    associated.add(sta)
                    result["ap_associated"] = True
                elif event == "arp-reply" and sta in associated:
                    result["ap_arp_reply"] = True
                elif event == "guest-echo-request" and sta in associated:
                    request = echo_record(bytes.fromhex(rec["hex"]), False, reverse=True)
                    if request is not None:
                        guest[sta] = request
                        result["guest_echo_request"] = True
                elif event == "icmp-echo-reply" and sta in pending:
                    reply = echo_record(bytes.fromhex(rec["hex"]), True)
                    if pending.pop(sta) == reply:
                        result.update(ap_echo_reply=True, echo_id=reply[2],
                                      echo_seq=reply[3])
                        result["echo_replies"] += 1
                        result["echoed"].append((reply[2], reply[3]))
    return result


def verify_echoes(out, st, echoed, pings):
    echoed = set(echoed)
    verified = echoed.intersection(st["verified_echoes"])
    out["verified_echoes"] = [dict(id=identity, seq=sequence)
                               for identity, sequence in sorted(verified)]
    # A retry counts once. Require the entire requested sequence under
    # one echo identifier, and never infer host receipt from AP TX.
    identifiers = {identity for identity, _ in verified}
    out["pings_requested"] = pings
    out["continuous"] = pings is None
    if pings is None:
        # Host verification increments only on receiving a matched reply.
        # Sequence numbers restart at one on each 16-bit rollover.
        answers = st["verified_echoes"]
        out["pings_verified"] = sum(pair in echoed for pair in answers)
        out["ping_verified"] = bool(answers and echoed == verified and all(
            pair in echoed and pair[1] == (i % 65535) + 1
            for i, pair in enumerate(answers)))
    else:
        out["pings_verified"] = max(
            (sum((identity, seq) in verified for seq in range(1, pings + 1))
             for identity in identifiers), default=0)
        out["ping_verified"] = out["pings_verified"] == pings


def lab_summary(st, alive, ap_status, trace, pings=3, guest_echo=False):
    out = strict_metrics(st, alive, expected=None)
    out.update(medium_summary(trace), ap_status=ap_status,
               station_up=st["station_up"],
               station_associated=st["station_associated"],
               station_disconnected=st["station_disconnected"])
    out["strict_boot_ok"] = out.pop("ok")
    verify_echoes(out, st, out.pop("echoed"), pings)
    out["guest_echo_requested"] = guest_echo
    out["guest_echo_verified"] = bool(out["guest_ipv4"] and out["guest_offload_enabled"]
                                       and out["guest_offload_rx"] and out["guest_txcap"]
                                       and out["guest_echo_reply"])
    checks = [
        ("verified boot", out["unpatched"] and out["image_verified"] and out["boot64"]),
        ("IPC handshake and host attach", out["handshake"] and out["host_attached"]),
        ("live QEMU, no guest fault or park", alive and not out["faults"]
         and not out["crash_park"]),
        ("native operation without shortcuts", not out["forced"] and not out["initdone"]),
        ("host services and interface UP", out["host_services"] and out["station_up"]),
        ("AP connection", out["ap_connected"] and ap_status == 0),
        ("native RX", out["native_count"] > 0 and
         out["injected"] == out["consumed_count"] == out["native_count"]),
        ("no RX/TX drops", not out["rx_drops"] and not out["tx_drops"]),
        ("station TX", out["air_tx"] > 0 and out["ap_rx"] > 0),
        ("open authentication", out["ap_authenticated"]),
        ("association on AP", out["ap_associated"]),
        ("association on station", out["station_associated"]),
        ("station stayed connected", not out["station_disconnected"]),
        ("WFTP and WFRP data transfers", out["wftp_tx"] > 0 and
         out["wfrp_rx"] > 0 and out["ethernet_rx"] > 0),
        ("matching ICMP request and reply on AP", out["ap_echo_reply"]),
        ("full ICMP sequence verified by virtual host", out["ping_verified"]),
    ]
    if guest_echo:
        checks.append(("AP-initiated ICMP verified via UMAC",
                       out["guest_echo_verified"]))
    out["missing"] = [label for label, passed in checks if not passed]
    out["ok"] = out["strict_boot_ok"] and not out["missing"]
    return out


def pair_summary(ap, sta, ap_alive, sta_alive, relay_status, trace, pings,
                 reconnect=0, down=False):
    import n1_medium

    air = n1_medium.summary(trace)
    out = dict(medium=air, medium_status=relay_status)
    sessions = air["sessions"]
    expected = 1 + reconnect
    teardowns = reconnect + int(down)
    echoed = air.pop("echoed")
    verify_echoes(out, sta, echoed, pings)
    if reconnect:
        # Each association has its own echo ID and a fresh sequence starting
        # at one. Compare host receipts with the corresponding air session.
        answers = sta["verified_echoes"]
        total = expected * pings
        verified = 0
        for i, session in enumerate(sessions[:expected]):
            part = answers[i * pings:(i + 1) * pings]
            observed = set(session["echoed"])
            verified += sum(item == (part[0][0], seq) and item in observed
                            for seq, item in enumerate(part, 1))
        out.update(pings_requested=total, pings_verified=verified,
                   ping_verified=verified == len(answers) == total)
    checks = {
        "medium": air["connected"] and relay_status == 0,
        "beacon template and transmission": ap["beacon_templates"] and air["beacons"] >= 2,
        "association sessions": len(sessions) == expected and all(
            session["probe_request"] and session["probe_response"] and
            session["authenticated"] and session["associated"] and session["aid"] and
            (session["ssid"], session["bssid"]) == (air["ssid"], air["bssid"])
            for session in sessions),
        "ordered disconnects": air["disconnected"] == bool(teardowns) and
            air["associated"] == (not down) and all(
                (s["disconnect"], s["disconnect_src"], s["reason"]) == ("deauth", "sta", 3)
                if i < teardowns else s["disconnect"] is None
                for i, s in enumerate(sessions)),
        "SoftAP client link": ap["sap_up"] and ap["sap_link"] and
            ap["sap_lost"] == bool(teardowns) and
            ap["host_events"].count("0x8000000a") == teardowns,
        "station link": sta["station_up"] and sta["station_associated"]
                        and not sta["station_disconnected"] and
                        sta["host_events"].count("0x80000000") == expected and
                        sta["host_events"].count("0x80000004") == teardowns,
        "ARP through AP host": ap["sap_arp"] >= expected and
            all(s["arp_request"] and s["arp_reply"] for s in sessions),
        "ICMP through both hosts": out["ping_verified"] and
                                   ap["sap_echo"] >= out["pings_verified"],
    }
    for role, st, alive in (("ap", ap, ap_alive), ("sta", sta, sta_alive)):
        node = out[role] = strict_metrics(st, alive, expected=None)
        node["host_events"] = st["host_events"]
        checks[role + " boot and ACIPC"] = node["ok"] and st["host_services"]
        checks[role + " native management RX/TX"] = (
            st["injected"] == st["consumed_count"] == st["native_count"] >= 3 and
            st["cr1_count"] >= 3 and st["mlme_forwarded"] >= 3)
        checks[role + " Ethernet RX/TX"] = (
            min(st["wftp_tx"], st["wfrp_rx"], st["ethernet_rx"]) > out["pings_verified"])
        checks[role + " no transport drops"] = not st["rx_drops"] and not st["tx_drops"]
    for key in ("sap_up", "sap_link", "sap_lost", "sap_arp", "sap_echo", "beacon_templates"):
        out["ap"][key] = ap[key]
    for key in ("station_up", "station_associated", "station_disconnected"):
        out["sta"][key] = sta[key]
    out["missing"] = [key for key, passed in checks.items() if not passed]
    out["ok"] = not out["missing"]
    return out


def require_radio_inputs():
    if not os.path.isfile(QEMU) or not os.access(QEMU, os.X_OK):
        raise SystemExit("n1ctl: build qemu-system-aarch64 or set N1_QEMU_BIN to an executable")
    required = ("aciw-segments.json", "aciw-segments.bin", "rkos.flat")
    missing = [name for name in required if not (PROJECT_ROOT / "artifacts" / name).is_file()]
    if missing:
        raise SystemExit("n1ctl: missing firmware in artifacts/ (" + ", ".join(missing)
                         + "). See Prepare the firmware in README.md.")


def cmd_pair(args):
    if args.wait is not None and (not math.isfinite(args.wait) or args.wait < 2):
        raise SystemExit("n1ctl: pair --wait must be at least 2 seconds")
    if args.pings is not None and not 1 <= args.pings <= 256:
        raise SystemExit("n1ctl: pair --pings must be in 1..256")
    pings = None if args.continuous else (args.pings or 3)
    sta_env, ap_env = n1_wcl.environment(args)
    require_radio_inputs()
    duration = n1_wcl.budget(args)
    outdir = Path(args.out_dir or os.path.join(ROOT, "build", f"n1-pair-{os.getpid()}")).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    trace, pcap = outdir / "medium.jsonl", outdir / "radio.pcap"
    ap_log, sta_log = outdir / "ap.log", outdir / "sta.log"
    env = {"N1_HOST_SERVICES": "1", "N1_HOST_DATA": "1", "N1_LMAC": "1",
           "N1_WFL_HZ": os.environ.get("N1_WFL_HZ", "1000000")}
    stop = Event()
    start = time.monotonic()
    with socket_directory() as tmp, \
            ThreadPoolExecutor(max_workers=1) as pool, trace.open("w") as stream, \
            (outdir / "medium.err").open("w") as errors:
        a, s = os.path.join(tmp, "ap"), os.path.join(tmp, "sta")
        cmd = [sys.executable, "-B", os.path.join(ROOT, "tools", "n1_medium.py"),
               "--ap", a, "--sta", s, "--pcap", str(pcap), "--wait", "20",
               "--drain-ms", "150" if args.continuous else "800"]
        # End forwarding before stopping the guests. Retain both sockets
        # during the drain so a timer-driven TX cannot hit a closed peer.
        if not args.continuous:
            cmd += ["--duration", str(duration - 0.35)]
        with subprocess.Popen(cmd, cwd=ROOT, stdout=stream, stderr=errors,
                              start_new_session=True) as relay:
            try:
                # The AP is the first guest. Wait for its own WCL completion
                # before letting the station issue a directed probe.
                ap_log.write_bytes(b"")
                task = pool.submit(run_emulator, None, unpatched=True, air_socket=a,
                                   extra_env=dict(env, N1_SOFTAP="1", **ap_env), wait_s=None,
                                   stop=stop, log_path=str(ap_log))
                with ap_log.open("rb") as f:
                    while not task.done() and time.monotonic() - start < 12:
                        if any(b"n1-sap: interface UP acknowledged" in line for line in f):
                            break
                        time.sleep(0.1)
                if task.done():
                    task.result()
                    raise SystemExit(f"n1ctl: SoftAP exited at startup, see {ap_log}.err")
                rc, _, _ = run_emulator(
                    None, unpatched=True, air_socket=s, wait_s=duration,
                    extra_env=dict(env, N1_STA="1", N1_STA_ECHOES=str(pings or 0),
                                   N1_GUEST_ECHO="0", **sta_env),
                    log_path=str(sta_log), live_ap=relay if args.continuous else None)
            finally:
                stop.set()
                if relay.poll() is None:
                    relay.terminate()
                    try:
                        relay.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        relay.kill()
                        relay.wait()
            ap_rc, _, _ = task.result()
    result = pair_summary(summarize(ap_log), summarize(sta_log), ap_rc is None,
                          rc is None, relay.returncode, trace, pings, args.reconnect, args.down)
    n1_wcl.audit(result, args, sta_log, trace, echo_record, ap_log)
    result.update(duration_s=round(time.monotonic() - start, 1), ap_log=str(ap_log),
                  sta_log=str(sta_log), trace=str(trace), pcap=str(pcap) if pcap.exists() else None)
    report = json.dumps(result, indent=2)
    (outdir / "summary.json").write_text(report + "\n")
    print(report)
    return 0 if result["ok"] else 1


def cmd_lab(args):
    if args.wait is not None and (not math.isfinite(args.wait) or args.wait < 2):
        raise SystemExit("n1ctl: lab --wait must be at least 2 seconds")
    if args.pings is not None and not 1 <= args.pings <= 256:
        raise SystemExit("n1ctl: lab --pings must be in 1..256")
    if args.continuous and args.guest_echo:
        raise SystemExit("n1ctl: --guest-echo requires a finite host ping sequence")
    if not args.continuous:
        args.pings = args.pings or 3
    sta_env, _ = n1_wcl.environment(args)
    require_radio_inputs()
    wait_s = n1_wcl.budget(args)
    outdir = Path(args.out_dir or os.path.join(
        ROOT, "build", f"n1-lab-{os.getpid()}")).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    trace = outdir / "ap.jsonl"
    pcap = outdir / "radio.pcap"
    log = str(outdir / "qemu.log")
    # Keep the socket short even on macOS, independent of the log path.
    with socket_directory() as tmp, \
            trace.open("w") as out, (outdir / "ap.err").open("w") as err:
        sock = os.path.join(tmp, "radio")
        cmd = [sys.executable, "-B", os.path.join(ROOT, "tools", "n1_ap.py"),
               "--socket", sock, "--trace-hex", "--pcap", str(pcap),
               "--wait", "10"]
        if not args.continuous:
            # Stop beacons first. A periodic TCP probe may still require an
            # ACK, so leave the AP connected through guest shutdown.
            if args.offloads:
                cmd += ["--duration", str(wait_s + 0.5), "--drain-ms", "850"]
            else:
                cmd += ["--duration", str(wait_s - 0.5), "--drain-ms", "250"]
        env = {"N1_HOST_SERVICES": "1", "N1_HOST_DATA": "1",
               "N1_STA_ECHOES": str(args.pings or 0), "N1_STA": "1", "N1_LMAC": "1",
               "N1_WFL_HZ": os.environ.get("N1_WFL_HZ", "1000000")}
        env.update(sta_env)
        if args.guest_echo:
            env["N1_GUEST_ECHO"] = "1"
        for enabled, option in (
                (args.guest_echo or args.offloads & n1_wcl.FEATURES["icmp"], "--guest-echo-after"),
                (args.offloads & n1_wcl.FEATURES["arp"], "--guest-arp-after"),
                (args.offloads & n1_wcl.FEATURES["bonjour"], "--mdns-after"),
                (args.wowlan, "--wake-after")):
            if enabled:
                cmd += [option, str(args.pings)]
        with subprocess.Popen(cmd, cwd=ROOT, stdout=out, stderr=err,
                              start_new_session=args.continuous) as ap:
            try:
                rc, log, dur = run_emulator(
                    None, log_path=log, wait_s=wait_s, unpatched=True,
                    air_socket=sock, extra_env=env,
                    live_ap=ap if args.continuous else None)
            finally:
                try:
                    ap.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    ap.terminate()
                    try:
                        ap.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        ap.kill()
                        ap.wait()
    result = lab_summary(summarize(log), rc is None, ap.returncode, trace,
                         args.pings + int(args.wowlan) if args.pings else None, args.guest_echo)
    n1_wcl.audit(result, args, log, trace, echo_record)
    result.update(duration_s=round(dur, 1), log=log, ap_trace=str(trace),
                  pcap=str(pcap) if pcap.exists() else None)
    report = json.dumps(result, indent=2)
    (outdir / "summary.json").write_text(report + "\n")
    print(report)
    return 0 if result["ok"] else 1


def cmd_boot(args):
    boot_log = log_file("n1ctl-boot.log")
    version = args.unpatched and os.getenv("N1_HOST_VERSION") == "1"
    rc, log, dur = run_emulator(None, log_path=boot_log, wait_s=args.wait,
                                unpatched=args.unpatched,
                                extra_env={"N1_HOST_VERSION": "1"} if version else None)
    st = summarize(log)
    if args.unpatched:
        out = strict_metrics(st, rc is None)
        if version:
            with open(log, errors="replace") as f:
                out["version_reply"] = any(
                    "n1-host: response class=0 id=0 seq=1 token=1 len=168 status=0" in line
                    for line in f)
            out["ok"] = out["ok"] and out["version_reply"]
        out.update(stages=st["stages"], log=log, duration_s=round(dur, 1))
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1
    ok = st["boot64"] and st["initdone"]
    print(json.dumps({"boot64": st["boot64"], "initdone": st["initdone"],
                      "stages": st["stages"], "ok": ok,
                      "duration_s": round(dur, 1)}, indent=2))
    return 0 if ok else 1


def selftest_one(preset, retries=1, unpatched=False):
    """Run one preset; retry timing flakes (the firmware consumer can lag
    under heavy host load, e.g. parallel QEMU builds). retries=0 disables."""
    frames = resolve_frames(preset)
    tag = preset.replace("/", "_")
    # Separate simultaneous test runs by process ID.
    log = log_file(f"n1ctl-selftest-{os.getpid()}-{tag}.log")
    # v1.0-dk: N1_SELFTEST_WAIT stretches the per-preset wall window for
    # runs under heavy host load (the harness paces on QEMU_CLOCK_REALTIME,
    # so a starved host stretches boot+consume beyond the default window).
    # Default 22.0s — the historical behavior — when unset.
    wait_s = float(os.environ.get("N1_SELFTEST_WAIT", "22.0"))

    def _consumed(logp):
        """Early-exit poll: the full pass condition minus 'alive'."""
        try:
            st = summarize(logp)
        except Exception:
            return False
        if unpatched:
            return strict_metrics(st, True, 1)["ok"]
        return bool(st["boot64"] and st["injected"] >= 1
                    and (st["consumed"] or st["pipeline_counter"]))

    res = None
    for attempt in range(retries + 1):
        rc, log, dur = run_emulator(frames, log_path=log, wait_s=wait_s,
                                    early_done=_consumed, unpatched=unpatched)
        st = summarize(log)
        res = {
            "preset": preset, "len": len(frames[0]) // 2,
            "boot64": st["boot64"], "initdone": st["initdone"],
            "injected": st["injected"],
            "consumed": st["consumed"] or st["pipeline_counter"],
            "wqe_status": st["wqe_status"],
            "alive": rc is None,          # window ended with QEMU still running
            "log": log, "retries_used": attempt,
            "duration_s": round(dur, 1),  # v1.0-dk: window actually used
        }
        res["pass"] = bool(res["boot64"] and res["injected"] >= 1
                           and res["consumed"] and res["alive"])
        if unpatched:
            res.update(strict_metrics(st, rc is None, 1))
            res["pass"] = res["ok"]
        if res["pass"]:
            break
    return res


def cmd_selftest(args):
    presets = SELFTEST_PRESETS
    if args.only:
        presets = [p for p in presets if p in args.only.split(",")]
    if not presets or args.jobs < 1 or args.retries < 0:
        raise SystemExit("n1ctl: check --only, --jobs and --retries")
    results = []
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        for res in ex.map(lambda p: selftest_one(p, args.retries, args.unpatched),
                          presets):
            results.append(res)
            mark = "PASS" if res["pass"] else "FAIL"
            note = f" (pass on retry {res['retries_used']})" \
                   if res["pass"] and res["retries_used"] else ""
            if args.unpatched:
                note += (f" handshake={int(res['handshake'])} host={int(res['host_attached'])}"
                         f" image={int(res['image_verified'])} native={res['native_count']}"
                         f" faults={res['faults']} park={int(res['crash_park'])}")
            print(f"[{mark}] {res['preset']:<12} len={res['len']:3d} "
                  f"boot64={int(res['boot64'])} initdone={int(res['initdone'])} "
                  f"inj={res['injected']} consumed={int(res['consumed'])} "
                  f"wqe={res['wqe_status']} alive={int(res['alive'])}"
                  f"{note}", flush=True)
    npass = sum(1 for r in results if r["pass"])
    print(f"selftest: {npass}/{len(results)} passed "
          f"({'/'.join(r['preset'] for r in results if not r['pass']) or 'all ok'})")
    summary = log_file(f"n1ctl-selftest-summary-{os.getpid()}.json")
    with open(summary, "w") as f:
        json.dump(results, f, indent=2)
    return 0 if npass == len(results) else 1


def parser():
    ap = argparse.ArgumentParser(prog="n1ctl", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    strict = argparse.ArgumentParser(add_help=False)
    strict.add_argument("--unpatched", action="store_true",
                        default=os.environ.get("N1_UNPATCHED") == "1",
                        help="boot original code, use real IPC handshake and ACIPC host")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("send", parents=[strict], help="inject frame(s), print reaction")
    p.add_argument("frames", help="hex or preset name(s), comma-separated")
    p.add_argument("--full", action="store_true", help="print filtered log")
    p.add_argument("--log", default=None)
    p.add_argument("--wait", type=float, default=15.0)
    p.add_argument("--gcall", default=None)
    p.add_argument("--gdata", default=None)
    p.add_argument("--at", default=None, metavar="MS,MS",
                   help="per-frame injection times (ms) from the"
                        " injection anchor (stage-0x64-up + N1_RX_DELAY;"
                        " the anchor is reached a few seconds into the"
                        " run).  Uniform gaps are exact; non-uniform"
                        " gaps fall back to the smallest gap (frames"
                        " never later than requested — exact arbitrary"
                        " schedules need a per-frame timer)")
    p.add_argument("--burst", type=int, default=None, metavar="N",
                   help="send the frame list N times back-to-back")
    p.add_argument("--interval", type=int, default=None, metavar="MS",
                   help="gap between consecutive frames"
                        " (C-side N1_RX_INTERVAL; default 1000)")
    p.set_defaults(fn=cmd_send)

    p = sub.add_parser("frames", help="extract output frames from a log")
    p.add_argument("log")
    p.set_defaults(fn=cmd_frames)

    p = sub.add_parser("monitor",
                       help="live-follow a log with human event decode")
    p.add_argument("log")
    p.add_argument("--raw", action="store_true",
                   help="print raw log lines instead of the decode")
    p.add_argument("--once", action="store_true",
                   help="dump the decode of what exists and exit"
                        " (closed-log mode)")
    p.add_argument("--poll", type=float, default=0.25,
                   help="follow poll interval, seconds (default 0.25)")
    p.add_argument("--alarm-exit", action="store_true",
                   help="exit 1 if any ALARM line was seen")
    p.add_argument("--quiet", "-q", action="store_true",
                   help="no 'following...' status notes")
    p.set_defaults(fn=cmd_monitor)

    p = sub.add_parser("decode",
                       help="standalone 802.11 decode of hex bytes")
    p.add_argument("hex", help="hex frame(s), comma-separated"
                               " (preset names also accepted)")
    p.set_defaults(fn=cmd_decode)

    p = sub.add_parser("log", help="run the analyzer on a log")
    p.add_argument("log")
    p.set_defaults(fn=cmd_log)

    radio = argparse.ArgumentParser(add_help=False)
    radio.add_argument("--out-dir", help="directory for QEMU logs, trace, PCAP and JSON")
    radio.add_argument("--wait", type=float,
                   help="observation time in seconds (unlimited in continuous mode)")
    traffic = radio.add_mutually_exclusive_group()
    traffic.add_argument("--pings", type=int,
                         help="number of verified ICMP exchanges, 1..256 (default 3)")
    traffic.add_argument("--continuous", action="store_true",
                         help="keep pinging until Ctrl+C or --wait seconds")

    p = sub.add_parser("pair", parents=[radio], help="two unpatched N1 guests on a shared medium")
    p.set_defaults(fn=cmd_pair)
    pair = p
    p = sub.add_parser("lab", parents=[radio], help="unpatched UMAC with ACIPC host and Python AP")
    p.add_argument("--guest-echo", action="store_true",
                   default=os.environ.get("N1_GUEST_ECHO") == "1",
                   help="also require a separate AP-initiated echo via UMAC")
    p.set_defaults(fn=cmd_lab)
    n1_wcl.options(pair, p)

    p = sub.add_parser("boot", parents=[strict], help="verify boot only")
    p.add_argument("--wait", type=float, default=20.0)
    p.set_defaults(fn=cmd_boot)

    p = sub.add_parser("selftest", parents=[strict], help="valid 802.11 frames stability suite")
    p.add_argument("--jobs", type=int, default=2)
    p.add_argument("--retries", type=int, default=1,
                   help="per-preset retries for timing flakes (default 1)")
    p.add_argument("--only", default=None, help="subset of presets")
    p.set_defaults(fn=cmd_selftest)

    return ap


def main():
    ap = parser()
    args = ap.parse_args()
    try:
        sys.exit(args.fn(args))
    except (OSError, ValueError) as exc:
        ap.exit(1, f"n1ctl: {exc}\n")


if __name__ == "__main__":
    main()

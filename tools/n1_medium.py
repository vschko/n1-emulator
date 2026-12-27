#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Relay complete MPDUs between two local N1 QEMU Unix stream servers.

Each port carries a big-endian length and an FCS-free MPDU. Neither side
is emulated by the relay. Only successfully forwarded records are logged.
"""

import argparse
import errno
import ipaddress
import json
import math
import os
import select
import signal
import socket
import struct
import sys
import time
from contextlib import ExitStack


MAX_MPDU = 8192
LENGTH = struct.Struct("!I")
BROADCAST = "ff:ff:ff:ff:ff:ff"
PEER = {"sta": "ap", "ap": "sta"}


class Direction:
    """Hold at most one record until the receiving socket accepts all of it."""

    def __init__(self, name, source, target):
        self.name = name
        self.source = source
        self.target = target
        self.buf = bytearray()
        self.size = 0
        self.sent = 0

    def read(self):
        remaining = (self.size or LENGTH.size) - len(self.buf)
        try:
            part = self.source.recv(remaining)
        except BlockingIOError:
            return True
        if not part:
            if self.buf:
                raise ValueError(f"{self.name}: incomplete MPDU at EOF")
            return False
        self.buf.extend(part)
        if len(self.buf) == LENGTH.size:
            length, = LENGTH.unpack(self.buf)
            if not 1 <= length <= MAX_MPDU:
                raise ValueError(f"{self.name}: invalid MPDU length {length}")
            self.size = LENGTH.size + length
        return True

    def write(self, trace):
        try:
            count = self.target.send(memoryview(self.buf)[self.sent:])
        except BlockingIOError:
            return
        if not count:
            raise ConnectionError(f"{self.name}: peer closed while forwarding")
        self.sent += count
        if self.sent == self.size:
            trace(self.name, bytes(self.buf[LENGTH.size:]))
            self.buf.clear()
            self.sent = self.size = 0


def relay(sta, ap, trace, duration=0, stopping=lambda: False):
    """Serve two full-duplex directions with independent backpressure."""
    sta.setblocking(False)
    ap.setblocking(False)
    paths = (Direction("sta", sta, ap), Direction("ap", ap, sta))
    deadline = time.monotonic() + duration if duration else math.inf
    drain = None
    while True:
        now = time.monotonic()
        if drain is None and (now >= deadline or stopping()):
            drain = now + 1
        if drain is not None:
            if not any(p.buf for p in paths):
                return
            if now >= drain:
                raise TimeoutError("unfinished MPDU on shutdown")

        readers, writers = {}, {}
        for path in paths:
            if path.size and len(path.buf) == path.size:
                writers[path.target] = path
            elif drain is None or path.buf:
                readers[path.source] = path
        # Periodically check for SIGINT/SIGTERM even with two quiet guests.
        timeout = min(0.1, (drain or deadline) - now)
        ready, writable, _ = select.select(readers, writers, [], timeout)
        for sock in writable:
            writers[sock].write(trace)
        for sock in ready:
            if not readers[sock].read() and drain is None:
                drain = time.monotonic() + 1


def connect(stack, sta, ap, wait, stopping):
    """Try both listeners independently, with one total startup deadline."""
    deadline = time.monotonic() + wait
    opened = {}
    while not stopping():
        for name, path in (("ap", ap), ("sta", sta)):
            if name in opened:
                continue
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(max(0.001, deadline - time.monotonic()))
                sock.connect(path)
            except OSError as exc:
                sock.close()
                if exc.errno not in (errno.ENOENT, errno.ECONNREFUSED) or time.monotonic() >= deadline:
                    raise
            else:
                opened[name] = stack.enter_context(sock)
        if len(opened) == 2:
            return opened
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))
    return None


def valid_checksum(data):
    if len(data) & 1:
        data += b"\0"
    return sum(word for word, in struct.iter_unpack("!H", data)) % 65535 == 0


def decode(frame):
    """Describe the open infrastructure subset without affecting forwarding."""
    info = {"event": "unknown"}
    if len(frame) < 2:
        return info
    kind, flags = frame[:2]
    info["fc"] = f"{flags:02x}{kind:02x}"
    if len(frame) >= 10:
        info["ra"] = frame[4:10].hex(":")
    if len(frame) < 24 or kind & 0x03 or flags & 0x44 or frame[22] & 15:
        return info
    ra = info["ra"]
    ta = frame[10:16].hex(":")
    addr3 = frame[16:22].hex(":")
    ds = flags & 3
    info.update(ta=ta, addr3=addr3, bssid=(addr3, ra, ta, None)[ds], ds=ds)
    body = frame[24:]
    if kind in (0x88, 0xc8):
        if len(body) < 2 or body[0] & 0x80:
            return info
        info["qos_tid"] = body[0] & 15
        body = body[2:]
    if flags & 0x80 and (kind in (0x88, 0xc8) or not kind & 0x0f):
        if len(body) < 4:
            return info
        info["htc"] = body[:4].hex()
        body = body[4:]
    if ds == 0 and not kind & 0x0f:
        if kind == 0xb0 and len(body) >= 6:
            alg, tx, status = struct.unpack_from("<HHH", body)
            info.update(algorithm=alg, status=status,
                        event={1: "auth-request", 2: "auth-response"}.get(tx, "auth"))
        elif kind in (0x10, 0x30) and len(body) >= 6:
            _, status, aid = struct.unpack_from("<HHH", body)
            info.update(event="assoc-response" if kind == 0x10 else "reassoc-response",
                        status=status, aid=aid & 0x3fff)
        elif kind in (0xa0, 0xc0) and len(body) >= 2:
            info.update(event="disassoc" if kind == 0xa0 else "deauth",
                        reason=int.from_bytes(body[:2], "little"))
        else:
            known = {0: ("assoc-request", 4), 0x20: ("reassoc-request", 10),
                     0x40: ("probe-request", 0), 0x50: ("probe-response", 12),
                     0x80: ("beacon", 12)}
            event, pos = known.get(kind, ("management", 0))
            if len(body) < pos:
                return info
            info["event"] = event
            while pos + 2 <= len(body):
                tag, length = body[pos:pos + 2]
                pos += 2
                if pos + length > len(body):
                    break
                if tag == 0 and length <= 32:
                    info["ssid"] = body[pos:pos + length].decode(errors="replace")
                if tag == 3 and length == 1:
                    info["channel"] = body[pos]
                elif tag == 61 and length == 22:
                    info.setdefault("channel", body[pos])
                pos += length
        return info
    if kind in (0x48, 0xc8) and not body:
        info["event"] = "null-data"
    if ds not in (1, 2) or kind not in (0x08, 0x88):
        return info
    info["event"] = "data"
    if len(body) < 8 or body[:6] != b"\xaa\xaa\x03\0\0\0":
        return info
    pkt = body[8:]
    if body[6:8] == b"\x08\x06" and len(pkt) >= 28:
        if pkt[:6] == b"\0\1\x08\0\6\4" and pkt[6:8] in (b"\0\1", b"\0\2"):
            info.update(event="arp-request" if pkt[7] == 1 else "arp-reply",
                        src_ip=str(ipaddress.IPv4Address(pkt[14:18])),
                        dst_ip=str(ipaddress.IPv4Address(pkt[24:28])),
                        sender=pkt[8:14].hex(":"), target=pkt[18:24].hex(":"))
    elif body[6:8] == b"\x08\x00" and len(pkt) >= 28 and pkt[0] == 0x45:
        length = int.from_bytes(pkt[2:4], "big")
        icmp = pkt[20:length]
        if (28 <= length <= len(pkt) and pkt[9] == 1 and pkt[8] and
                not int.from_bytes(pkt[6:8], "big") & 0xbfff and
                icmp[:2] in (b"\x08\0", b"\0\0") and
                valid_checksum(pkt[:20]) and valid_checksum(icmp)):
            identity, seq = struct.unpack_from("!HH", icmp, 4)
            info.update(event="icmp-echo-request" if icmp[0] else "icmp-echo-reply",
                        src_ip=str(ipaddress.IPv4Address(pkt[12:16])),
                        dst_ip=str(ipaddress.IPv4Address(pkt[16:20])),
                        id=identity, seq=seq, payload=icmp[8:].hex())
    return info


def summary(path):
    """Verify exchange order using the recorded port and raw MPDU bytes.

    Association here is an observed successful response. Each firmware's
    local link state must be checked separately in its own QEMU log.
    """
    out = dict(connected=False, sta_tx=0, ap_tx=0, beacons=0,
               probe_request=False, probe_response=False,
               auth_request=False, auth_response=False, authenticated=False,
               assoc_request=False, assoc_response=False, associated=False,
               aid=None, disconnected=False, arp_request=False, arp_reply=False,
               echo_requests=0, echo_replies=0, echoed=[], sessions=[])
    probe = probed_bss = None
    sta = ap = None
    arp = pending = None
    session = None
    ordered = True

    def finish_session(disconnect=None, reason=None, origin=None):
        nonlocal session
        if session is not None:
            session.update(disconnect=disconnect, reason=reason,
                           disconnect_src=origin)
            out["sessions"].append(session)
            session = None

    with open(path) as trace:
        for line in trace:
            record = json.loads(line)
            if record.get("event") == "connected" and "src" not in record:
                out["connected"] = True
                continue
            src = record["src"]
            frame = bytes.fromhex(record["hex"])
            if (src not in PEER or record["dst"] != PEER[src] or
                    len(frame) != record["length"]):
                raise ValueError("invalid medium record")
            out[src + "_tx"] += 1
            info = decode(frame)
            if "ta" not in info:
                continue
            event = info["event"]
            ra, ta, bssid = info["ra"], info["ta"], info["bssid"]
            if ta == ra or frame[10] & 1 or frame[10:16] == bytes(6):
                continue
            if src == "ap" and event == "beacon" and bssid == ta and ra == BROADCAST:
                out["beacons"] += 1
            elif src == "sta" and event == "probe-request":
                if "ssid" in info and (ra == bssid or BROADCAST in (ra, bssid)):
                    probe = ta, ra, bssid, info["ssid"]
                    out["probe_request"] = True
            elif src == "ap" and event == "probe-response" and probe:
                if (ra == probe[0] and ta == bssid and
                        probe[1] in (ta, BROADCAST) and probe[2] in (ta, BROADCAST)
                        and info.get("ssid") and probe[3] in ("", info["ssid"])):
                    probed_bss = ra, ta, info["ssid"]
                    out["probe_response"] = True
            elif (src == "sta" and event == "auth-request" and ra == bssid and
                  not frame[4] & 1 and not info["algorithm"] and not info["status"]):
                if session is not None:
                    # A second authentication without a corresponding teardown
                    # cannot be counted as a complete disconnect/reconnect.
                    ordered = False
                    finish_session()
                sta, ap = ta, ra
                arp = pending = None
                if probed_bss and probed_bss[:2] != (sta, ap):
                    out["probe_response"] = False
                out.update(sta_mac=sta, bssid=ap, auth_request=True,
                           auth_response=False, authenticated=False,
                           assoc_request=False, assoc_response=False,
                           associated=False, aid=None, arp_request=False,
                           arp_reply=False)
            elif bssid != ap or (ta, ra) != ((sta, ap) if src == "sta" else (ap, sta)):
                continue
            elif src == "ap" and event == "auth-response" and out["auth_request"]:
                out["auth_response"] = True
                out["authenticated"] = info["algorithm"] == info["status"] == 0
            elif src == "sta" and event == "assoc-request" and out["authenticated"]:
                if info.get("ssid") and (not probed_bss or
                        probed_bss == (sta, ap, info["ssid"])):
                    out.update(assoc_request=True, ssid=info["ssid"])
            elif (src == "ap" and event == "assoc-response" and out["authenticated"]
                  and out["assoc_request"]):
                out["assoc_response"] = True
                out["associated"] = info["status"] == 0 and 1 <= info["aid"] <= 2007
                out["aid"] = info["aid"] if out["associated"] else None
                if out["associated"] and session is None:
                    session = {key: out[key] for key in (
                        "sta_mac", "bssid", "ssid", "aid", "probe_request",
                        "probe_response", "authenticated", "associated")}
                    session.update(arp_request=False, arp_reply=False,
                                   echo_requests=0, echo_replies=0, echoed=[])
            elif event in ("deauth", "disassoc"):
                if session is None or pending is not None:
                    ordered = False
                finish_session(event, info["reason"], src)
                out.update(disconnected=True, associated=False, assoc_request=False,
                           aid=None, probe_request=False, probe_response=False)
                if event == "deauth":
                    out.update(authenticated=False, auth_request=False)
                arp = pending = None
                probe = probed_bss = None
            elif (not out["associated"] or session is None or
                  info["ds"] != (1 if src == "sta" else 2)):
                continue
            elif (src == "sta" and event == "arp-request" and info["sender"] == sta
                  and info["addr3"] in (BROADCAST, ap)):
                arp = info["dst_ip"], info["src_ip"]
                out["arp_request"] = session["arp_request"] = True
                session["arp_reply"] = False
            elif info["addr3"] != ap:
                continue
            elif src == "ap" and event == "arp-reply":
                if (info["sender"] == ap and info["target"] == sta and
                        arp == (info["src_ip"], info["dst_ip"])):
                    out["arp_reply"] = session["arp_reply"] = True
            elif src == "sta" and event == "icmp-echo-request":
                if (not session["arp_reply"] or
                        (info["dst_ip"], info["src_ip"]) != arp):
                    continue
                pending = (info["dst_ip"], info["src_ip"], info["id"],
                           info["seq"], info["payload"])
                out["echo_requests"] += 1
                session["echo_requests"] += 1
            elif src == "ap" and event == "icmp-echo-reply":
                if pending == (info["src_ip"], info["dst_ip"], info["id"],
                               info["seq"], info["payload"]):
                    pending = None
                    out["echo_replies"] += 1
                    out["echoed"].append((info["id"], info["seq"]))
                    session["echo_replies"] += 1
                    session["echoed"].append((info["id"], info["seq"]))
    finish_session()
    sessions = out["sessions"]
    out["rejoined"] = bool(
        ordered and len(sessions) > 1 and out["associated"] and
        sessions[-1]["disconnect"] is None and
        all(s["disconnect"] == "deauth" and s["reason"] == 3
            and s["disconnect_src"] == "sta" for s in sessions[:-1]) and
        all(s["probe_request"] and s["probe_response"] and s["arp_reply"]
            and s["echoed"] and (s["sta_mac"], s["bssid"], s["ssid"]) ==
            (sta, ap, out["ssid"]) for s in sessions))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sta", required=True, help="station QEMU Unix socket")
    parser.add_argument("--ap", required=True, help="SoftAP QEMU Unix socket")
    parser.add_argument("--wait", type=float, default=15, help="startup timeout in seconds")
    parser.add_argument("--duration", type=float, default=0, help="seconds after connection, 0 until EOF or interrupt")
    parser.add_argument("--drain-ms", type=int, default=0,
                        help="leave sockets open while guests consume the last delivered MPDUs")
    parser.add_argument("--pcap", help="write LINKTYPE_IEEE802_11 capture")
    args = parser.parse_args()
    if not all(math.isfinite(t) and t >= 0 for t in (args.wait, args.duration)):
        parser.error("wait and duration must be finite and nonnegative")
    if not 0 <= args.drain_ms <= 1000:
        parser.error("drain time must be in 0..1000 ms")
    if os.path.realpath(args.sta) == os.path.realpath(args.ap):
        parser.error("STA and AP require distinct Unix sockets")

    stop = False

    def shutdown(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    try:
        with ExitStack() as stack:
            sockets = connect(stack, args.sta, args.ap, args.wait, lambda: stop)
            if not sockets:
                return 0
            pcap = stack.enter_context(open(args.pcap, "wb")) if args.pcap else None
            if pcap:
                pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, MAX_MPDU, 105))
                pcap.flush()

            def trace(source, frame):
                us = time.time_ns() // 1000
                if pcap:
                    pcap.write(struct.pack("<IIII", *divmod(us, 1000000),
                                           len(frame), len(frame)) + frame)
                    pcap.flush()
                event = decode(frame)
                event.pop("payload", None)
                event.update(src=source, dst=PEER[source], time_us=us,
                             length=len(frame), hex=frame.hex())
                print(json.dumps(event), flush=True)

            print(json.dumps({"event": "connected", "sta": args.sta, "ap": args.ap}), flush=True)
            relay(sockets["sta"], sockets["ap"], trace, args.duration, lambda: stop)
            # EOF flushes each QEMU chardev queue. Hold the connection
            # briefly after the last complete write so the receiver can
            # consume a queued beacon before that flush.
            if args.drain_ms:
                time.sleep(args.drain_ms / 1000)
    except (OSError, ValueError) as exc:
        print(f"n1_medium: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

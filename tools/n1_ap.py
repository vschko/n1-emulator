#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Isolated open 802.11 access point for the N1 emulator.

Connect to a QEMU Unix stream server. Each record in either direction
contains a big-endian uint32 length, then one MPDU without radiotap or FCS.
No device, IP socket, DNS, DHCP, or packet forwarding is involved. Give the
guest a static address such as 192.0.2.2/24 to ping the AP at 192.0.2.1.

Example:
    python3 tools/n1_ap.py --socket build/radio.sock --pcap build/radio.pcap
"""

import argparse
import errno
import ipaddress
import json
import math
import os
import select
import socket
import struct
import sys
import time
from collections import deque
from contextlib import nullcontext
from typing import Optional, Tuple

BSSID = bytes.fromhex("001122334455")
BROADCAST = b"\xff" * 6
MAX_MPDU = 8192
MAX_PENDING = 16
MAX_AID = 2007
CAPABILITY = 0x0001  # ESS, no privacy bit
RATES = b"\x01\x04\x82\x84\x8b\x96"
SNAP = b"\xaa\xaa\x03\x00\x00\x00"
ARP = SNAP + b"\x08\x06"
IPV4 = SNAP + b"\x08\x00"
HEADER = struct.Struct("<HH6s6s6sH")
ARP_PACKET = struct.Struct("!HHBBH6s4s6s4s")
IP_PACKET = struct.Struct("!BBHHHBBH4s4s")
LENGTH = struct.Struct("!I")
Result = Tuple[str, Optional[bytes]]


def checksum(data: bytes) -> int:
    """Internet checksum over the bytes in transmission order."""
    if len(data) % 2:
        data = data + b"\0"  # never pad the caller's bytearray in place
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def read_ssid(elements: bytes) -> Optional[bytes]:
    """Return the SSID, including a wildcard, only from a complete IE list."""
    ssid = None
    pos = 0
    while pos < len(elements):
        if len(elements) - pos < 2:
            return None
        tag, size = elements[pos:pos + 2]
        pos += 2
        if pos + size > len(elements):
            return None
        if tag == 0:
            if ssid is not None or size > 32:
                return None
            ssid = elements[pos:pos + size]
        pos += size
    return ssid


def unicast(mac: bytes) -> bool:
    return len(mac) == 6 and not mac[0] & 1 and mac != bytes(6)


class AccessPoint:
    """Open BSS with per-station authentication and association state.

    No shared medium, MAC ACK timing, protected frames, fragmentation,
    aggregation or power-save buffering. Data terminates on the AP itself.
    """

    def __init__(self, ssid=b"n1-test", bssid=BSSID, ip="192.0.2.1",
                 channel=6, beacon_tu=100, guest_echo_after=0, guest_arp_after=0,
                 mdns_after=0, wake_after=0):
        if not 1 <= len(ssid) <= 32:
            raise ValueError("SSID must be 1..32 bytes")
        if not unicast(bssid):
            raise ValueError("BSSID must be a unicast MAC")
        if not 1 <= channel <= 13 or not 1 <= beacon_tu <= 65535:
            raise ValueError("channel must be 1..13 and beacon TU 1..65535")
        self.ssid = ssid
        self.mac = bssid
        self.ip = ipaddress.IPv4Address(ip).packed
        self.beacon_tu = beacon_tu
        self.channel = channel
        self.stations = {}  # 0 = authenticated, positive = assigned AID
        self.sequence = 0
        self.started = time.monotonic_ns()
        self.guest_echo_after = guest_echo_after
        self.guest_due = math.inf
        self.guest_peer = None
        self.guest_probe = None
        self.guest_arp_after = guest_arp_after
        self.arp_due = math.inf
        self.arp_peer = None
        self.arp_pending = False
        self.wake_after = wake_after
        self.wake_due = math.inf
        self.wake_peer = None
        self.mdns_after = mdns_after
        self.mdns_due = math.inf
        self.mdns_peer = None

    def header(self, fc, dest):
        seq = self.sequence
        self.sequence = (seq + 1) & 0xfff
        return HEADER.pack(fc, 0, dest, self.mac, self.mac, seq << 4)

    def advertise(self, dest=BROADCAST):
        probe = dest != BROADCAST
        tsf = (time.monotonic_ns() - self.started) // 1000
        fixed = struct.pack("<QHH", tsf, self.beacon_tu, CAPABILITY)
        ies = (bytes([0, len(self.ssid)]) + self.ssid + RATES
               + bytes([3, 1, self.channel]))
        if not probe:
            ies += b"\x05\x04\x00\x01\x00\x00"  # TIM, DTIM period 1
        return self.header(0x50 if probe else 0x80, dest) + fixed + ies

    def receive(self, frame: bytes) -> Result:
        if not HEADER.size <= len(frame) <= MAX_MPDU:
            return "ignore-size", None
        fc, _, dest, sta, addr3, seq = HEADER.unpack_from(frame)
        # Ignore nonzero version, fragments, protected and +HTC frames.
        if fc & 0xc403 or seq & 0xf:
            return "ignore-flags", None
        if sta == self.mac or not unicast(sta):
            return "ignore-source", None
        body = frame[HEADER.size:]
        kind = fc & 0x03ff  # type, subtype, protocol and DS bits
        if kind == 0x40:
            if (dest in (BROADCAST, self.mac)
                    and addr3 in (BROADCAST, self.mac)
                    and read_ssid(body) in (b"", self.ssid)):
                return "probe-response", self.advertise(sta)
            return "ignore-probe", None
        if dest != self.mac:
            return "ignore-destination", None
        if kind == 0x148:  # ToDS Null data, no body or IP response
            if not self.stations.get(sta):
                return "ignore-unassociated", None
            if body or addr3 != self.mac:
                return "ignore-null", None
            return "null-data", None
        if kind in (0x108, 0x188):  # ToDS Data / QoS Data
            if not self.stations.get(sta):
                return "ignore-unassociated", None
            if kind == 0x188:
                if len(body) < 2 or body[0] & 0x80:  # A-MSDU
                    return "ignore-qos", None
                body = body[2:]
            if addr3 in (self.mac, BROADCAST) and body.startswith(ARP):
                return self.arp(sta, body[len(ARP):])
            if body.startswith(IPV4) and body[len(IPV4)+9:len(IPV4)+10] == b"\x11":
                from n1_mdns import parse_response
                result = parse_response(body[len(IPV4):])
                return result or "ignore-mdns", None
            if addr3 == self.mac and body.startswith(IPV4):
                pkt = body[len(IPV4):]
                if len(pkt) >= 20 and pkt[9] == 6:
                    from n1_tcpka import tcpka_reply
                    ack = tcpka_reply(pkt)
                    if ack:
                        return "tcp-keepalive-ack", self.header(0x208, sta) + IPV4 + ack
                    return "ignore-tcp", None
                return self.echo(sta, pkt)
            return "ignore-data", None
        if addr3 != self.mac:
            return "ignore-bssid", None
        if kind == 0xb0 and len(body) >= 6:
            algo, transaction, status = struct.unpack_from("<HHH", body)
            if transaction != 1 or status:
                return "ignore-auth", None
            if algo != 0:
                status = 13  # unsupported algorithm
            elif sta not in self.stations and len(self.stations) >= MAX_AID:
                status = 17
            else:
                self.stations[sta] = 0
            return ("auth-reject" if status else "auth-response",
                    self.header(0xb0, sta) + struct.pack("<HHH", algo, 2, status))
        if kind in (0x00, 0x20):
            offset = 4 if kind == 0 else 10
            ssid = read_ssid(body[offset:])
            aid = 0
            if sta not in self.stations:
                status = 9  # not authenticated
            elif ssid != self.ssid:
                status = 1
            else:
                status = 0
                aid = self.stations[sta]
                if not aid:
                    used = set(self.stations.values())
                    aid = next(i for i in range(1, MAX_AID + 1) if i not in used)
                    self.stations[sta] = aid
            fixed = struct.pack("<HHH", CAPABILITY, status, 0xc000 | aid)
            name = "assoc" if kind == 0 else "reassoc"
            return (name + ("-reject" if status else "-response"),
                    self.header(kind + 0x10, sta) + fixed + RATES)
        if kind == 0xa0 and len(body) >= 2 and sta in self.stations:
            self.stations[sta] = 0
            return "disassoc", None
        if kind == 0xc0 and len(body) >= 2:
            self.stations.pop(sta, None)
            return "deauth", None
        return "ignore-frame", None

    def arp(self, sta: bytes, pkt: bytes) -> Result:
        if len(pkt) < ARP_PACKET.size:
            return "ignore-arp", None
        h, p, hl, pl, op, mac, src, target, dst = ARP_PACKET.unpack_from(pkt)
        if (self.arp_pending and (h, p, hl, pl, op) == (1, 0x800, 6, 4, 2)
                and self.arp_peer == (sta, src) and mac == sta
                and target == self.mac and dst == self.ip):
            self.arp_pending = False
            return "guest-arp-verified", None
        if ((h, p, hl, pl, op) != (1, 0x800, 6, 4, 1)
                or mac != sta or dst != self.ip):
            return "ignore-arp", None
        reply = ARP_PACKET.pack(1, 0x800, 6, 4, 2, self.mac, self.ip, sta, src)
        return "arp-reply", self.header(0x208, sta) + ARP + reply

    def echo(self, sta: bytes, pkt: bytes) -> Result:
        if len(pkt) < IP_PACKET.size + 8:
            return "ignore-ip", None
        ver, tos, size, iid, flags, ttl, proto, _, src, dst = IP_PACKET.unpack_from(pkt)
        if (ver != 0x45 or not 28 <= size <= len(pkt) or flags & 0xbfff
                or not ttl or proto != 1 or dst != self.ip
                or checksum(pkt[:20])):
            return "ignore-ip", None
        msg = pkt[20:size]
        if checksum(msg):
            return "ignore-icmp", None
        if msg[:2] == b"\0\0" and self.guest_probe is not None:
            if (sta, src) == self.guest_peer and msg[4:] == self.guest_probe:
                self.guest_probe = None
                return "guest-echo-verified", None
            return "guest-echo-mismatch", None
        if msg[:2] != b"\x08\0":
            return "ignore-icmp", None
        if (self.wake_after and self.wake_peer is None and
                int.from_bytes(msg[6:8], "big") == self.wake_after):
            self.wake_peer = sta
            self.wake_due = time.monotonic() + 3.5
        if (self.mdns_after and self.mdns_peer is None and
                int.from_bytes(msg[6:8], "big") == self.mdns_after):
            self.mdns_peer = sta
            self.mdns_due = time.monotonic() + 3.2
        if (self.guest_arp_after and self.arp_peer is None and
                int.from_bytes(msg[6:8], "big") == self.guest_arp_after):
            self.arp_peer = (sta, src)
            self.arp_due = time.monotonic() + 2.5
        if (self.guest_echo_after and self.guest_peer is None and
                int.from_bytes(msg[6:8], "big") == self.guest_echo_after):
            self.guest_peer = (sta, src)
            self.guest_due = time.monotonic() + 2.1
        reply = bytearray(b"\0" * 4 + msg[4:])
        struct.pack_into("!H", reply, 2, checksum(reply))
        ip = bytearray(IP_PACKET.pack(0x45, tos, size, iid, flags, 64, 1, 0,
                                      self.ip, src))
        struct.pack_into("!H", ip, 10, checksum(ip))
        return "icmp-echo-reply", self.header(0x208, sta) + IPV4 + ip + reply

    def arp_request(self, now):
        if now < self.arp_due or self.arp_peer is None:
            return None
        self.arp_due = math.inf
        sta, addr = self.arp_peer
        if not self.stations.get(sta):
            return None
        self.arp_pending = True
        msg = ARP_PACKET.pack(1, 0x800, 6, 4, 1, self.mac, self.ip, bytes(6), addr)
        return self.header(0x208, BROADCAST) + ARP + msg

    def guest_request(self, now):
        """Issue one independent challenge to the guest's echo responder."""
        if now < self.guest_due or self.guest_peer is None:
            return None
        self.guest_due = math.inf
        sta, dst = self.guest_peer
        if not self.stations.get(sta):
            return None
        # Preserve the identifier, sequence and random payload for the reply.
        self.guest_probe = os.urandom(2) + b"\0\1" + os.urandom(32)
        msg = bytearray(b"\x08\0\0\0" + self.guest_probe)
        struct.pack_into("!H", msg, 2, checksum(msg))
        ip = bytearray(IP_PACKET.pack(0x45, 0, 20 + len(msg), 1, 0,
                                      64, 1, 0, self.ip, dst))
        struct.pack_into("!H", ip, 10, checksum(ip))
        return self.header(0x208, sta) + IPV4 + ip + msg


def connect(path, wait):
    """Wait for the QEMU Unix listener with one deadline for all retries."""
    deadline = time.monotonic() + wait
    while True:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            sock.connect(path)
            sock.setblocking(False)
            return sock
        except OSError as exc:
            sock.close()
            left = deadline - time.monotonic()
            if exc.errno not in (errno.ENOENT, errno.ECONNREFUSED) or left <= 0:
                raise
            time.sleep(min(0.05, left))


def serve(sock, ap, trace, beacons=True, duration=0, drain_ms=0):
    """Process a stream with bounded buffering and independent beacon timing."""
    sock.setblocking(False)
    pending = deque()
    interval = ap.beacon_tu * 0.001024
    start = time.monotonic()
    stop = start + duration if duration else math.inf
    next_beacon = start if beacons else math.inf
    buf = bytearray()
    size = None

    def enqueue(event, mpdu):
        wire = LENGTH.pack(len(mpdu)) + mpdu
        pending.append((memoryview(wire), event, mpdu))

    while True:
        now = time.monotonic()
        if now >= stop:
            return
        if now >= next_beacon:
            # Never accumulate beacons if the simulated radio is busy.
            if not pending and now < stop - drain_ms / 1000:
                enqueue("beacon", ap.advertise())
            next_beacon = now + interval
        wake = min(stop, next_beacon)
        if len(pending) < MAX_PENDING:
            if now >= ap.guest_due:
                request = ap.guest_request(now)
                if request is not None:
                    enqueue("guest-echo-request", request)
            if now >= ap.arp_due and len(pending) < MAX_PENDING:
                request = ap.arp_request(now)
                if request is not None:
                    enqueue("guest-arp-request", request)
            if now >= ap.wake_due and len(pending) < MAX_PENDING:
                from n1_power import wake_packet
                ap.wake_due = math.inf
                if ap.stations.get(ap.wake_peer):
                    enqueue("wake-udp", ap.header(0x208, ap.wake_peer) + IPV4 + wake_packet())
            if now >= ap.mdns_due and len(pending) < MAX_PENDING:
                from n1_mdns import MDNS_MAC, query
                ap.mdns_due = math.inf
                if ap.stations.get(ap.mdns_peer):
                    enqueue("mdns-query", ap.header(0x208, MDNS_MAC) + IPV4 + query())
            if len(pending) < MAX_PENDING:
                wake = min(wake, ap.guest_due, ap.arp_due, ap.mdns_due, ap.wake_due)
        timeout = None if math.isinf(wake) else max(0, wake - time.monotonic())
        readers = [sock] if len(pending) < MAX_PENDING else []
        rd, wr, _ = select.select(readers, [sock] if pending else [], [], timeout)
        if wr:
            data, event, mpdu = pending[0]
            sent = sock.send(data)
            if sent == 0:
                raise ConnectionError("socket closed while sending")
            if sent == len(data):
                pending.popleft()
                trace("tx", event, mpdu)
            else:
                pending[0] = (data[sent:], event, mpdu)
        if rd:
            chunk = sock.recv((size or LENGTH.size) - len(buf))
            if not chunk:
                if buf or size is not None:
                    raise ValueError("incomplete MPDU record at EOF")
                return
            buf.extend(chunk)
            if size is None and len(buf) == LENGTH.size:
                size, = LENGTH.unpack(buf)
                if not 1 <= size <= MAX_MPDU:
                    raise ValueError(f"invalid MPDU length {size}")
                buf.clear()
            elif size is not None and len(buf) == size:
                frame = bytes(buf)
                event, reply = ap.receive(frame)
                trace("rx", event, frame)
                if reply is not None:
                    enqueue(event, reply)
                buf.clear()
                size = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, help="QEMU Unix server path")
    parser.add_argument("--ssid", default="n1-test")
    parser.add_argument("--bssid", default=BSSID.hex(":"))
    parser.add_argument("--ip", default="192.0.2.1")
    parser.add_argument("--channel", type=int, default=6)
    parser.add_argument("--beacon-tu", type=int, default=100,
                        help="period in 1024 microsecond units (default 100)")
    parser.add_argument("--no-beacon", action="store_true",
                        help="disable periodic beacons, keep probe responses")
    parser.add_argument("--wait", type=float, default=10,
                        help="seconds to wait for server (default 10)")
    parser.add_argument("--duration", type=float, default=0,
                        help="seconds to serve after connection (default until EOF)")
    parser.add_argument("--drain-ms", type=int, default=0,
                        help="stop sending beacons this many ms before timed shutdown")
    parser.add_argument("--pcap", help="write 802.11 capture of both directions")
    parser.add_argument("--trace-hex", action="store_true",
                        help="include MPDU hex in stdout JSON lines")
    parser.add_argument("--guest-echo-after", type=int, default=0, metavar="N",
                        help="issue one independent echo request after host sequence N")
    parser.add_argument("--guest-arp-after", type=int, default=0, metavar="N",
                        help="broadcast a station address request after host ping N")
    parser.add_argument("--mdns-after", type=int, default=0, metavar="N",
                        help="query the SRV record after host ping N")
    parser.add_argument("--wake-after", type=int, default=0, metavar="N",
                        help="send one unicast UDP datagram after host ping N")
    args = parser.parse_args()
    if not all(math.isfinite(t) and t >= 0 for t in (args.wait, args.duration)):
        parser.error("wait and duration must be finite nonnegative values")
    if not all(0 <= n <= 256 for n in (args.guest_echo_after, args.guest_arp_after, args.mdns_after, args.wake_after)):
        parser.error("guest echo threshold must be in 0..256")
    if not 0 <= args.drain_ms <= args.duration * 1000:
        parser.error("beacon drain interval must be within the run duration")
    try:
        ap = AccessPoint(args.ssid.encode(), bytes.fromhex(args.bssid.replace(":", "")),
                         args.ip, args.channel, args.beacon_tu, args.guest_echo_after, args.guest_arp_after, args.mdns_after, args.wake_after)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        with connect(args.socket, args.wait) as sock, \
                (open(args.pcap, "wb") if args.pcap else nullcontext()) as pcap:
            if pcap:
                # Little-endian microsecond pcap, LINKTYPE_IEEE802_11.
                pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0,
                                       MAX_MPDU, 105))

            def trace(direction, event, mpdu):
                us = time.time_ns() // 1000
                if pcap:
                    pcap.write(struct.pack("<IIII", *divmod(us, 1000000),
                                           len(mpdu), len(mpdu)) + mpdu)
                    pcap.flush()
                sta = mpdu[10:16] if direction == "rx" else mpdu[4:10]
                fields = dict(time_us=us, direction=direction, event=event,
                              length=len(mpdu), sta=sta.hex(":"),
                              aid=ap.stations.get(sta))
                if args.trace_hex:
                    fields["hex"] = mpdu.hex()
                print(json.dumps(fields), flush=True)

            print(json.dumps(dict(event="connected", socket=args.socket,
                                  ssid=args.ssid, bssid=ap.mac.hex(":"),
                                  channel=ap.channel, ip=args.ip)), flush=True)
            serve(sock, ap, trace, not args.no_beacon, args.duration, args.drain_ms)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError) as exc:
        print(f"n1_ap: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

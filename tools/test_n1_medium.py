#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Isolated transport and capture checks for n1_medium. No QEMU required."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

import n1_medium
from n1_paths import socket_directory


STA = bytes.fromhex("020000000001")
AP = bytes.fromhex("001122334455")
BROADCAST = b"\xff" * 6
SSID = b"\x00\x07n1-test"
SNAP = bytes.fromhex("aaaa03000000")
PAYLOAD = bytes.fromhex("f4f32e9944c0033602eba76c58896e21e3b641385f4e37760904792338f2a755")


def frame(fc, src, body, ra=None, addr3=AP):
    return struct.pack("<HH6s6s6sH", fc, 0, ra or (AP if src == STA else STA),
                       src, addr3, 0) + body


def wire(mpdu):
    return struct.pack("!I", len(mpdu)) + mpdu


def read_exact(conn, n):
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return data


# Open-system handshake and one pair from a captured n1-test exchange.
BEACON = frame(0x80, AP, bytes(8) + b"\x64\0\1\0" + SSID + b"\3\1\6", BROADCAST)
UP = [
    frame(0x40, STA, SSID),
    frame(0xb0, STA, struct.pack("<HHH", 0, 1, 0)),
    frame(0, STA, b"\x21\0\x14\0" + SSID),
    frame(0x108, STA, SNAP + bytes.fromhex(
        "08060001080006040001020000000001c0000202000000000000c0000201"), addr3=BROADCAST),
    frame(0x108, STA, SNAP + bytes.fromhex(
        "08004500003c000100004001f6bcc0000202c00002010800bad8427d0001") + PAYLOAD),
]
DOWN = [
    frame(0x50, AP, bytes(8) + b"\x64\0\1\0" + SSID + b"\3\1\6"),
    frame(0xb0, AP, struct.pack("<HHH", 0, 2, 0)),
    frame(0x10, AP, struct.pack("<HHH", 1, 0, 0xc001) + b"\1\4\x82\x84\x8b\x96"),
    frame(0x208, AP, SNAP + bytes.fromhex(
        "08060001080006040002001122334455c0000201020000000001c0000202")),
    frame(0x208, AP, SNAP + bytes.fromhex(
        "08004500003c000100004001f6bcc0000201c00002020000c2d8427d0001") + PAYLOAD),
]
EXCHANGE = [(port, mpdu) for req, resp in zip(UP, DOWN)
            for port, mpdu in (("sta", req), ("ap", resp))]


class MediumTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.trace = self.root / "medium.jsonl"

    def inspect(self, events):
        with self.trace.open("w") as out:
            print(json.dumps({"event": "connected"}), file=out)
            for src, frame_bytes in events:
                # Do not trust a label in the log when verifying wire data.
                dest = "ap" if src == "sta" else "sta"
                rec = dict(src=src, dst=dest, event="assoc-response",
                           hex=frame_bytes.hex(), length=len(frame_bytes))
                print(json.dumps(rec), file=out)
        return n1_medium.summary(self.trace)

    def test_handshake(self):
        probe = frame(0x40, STA, bytes(2), BROADCAST, BROADCAST)
        for first in (UP[0], probe):
            observed = self.inspect([("sta", first)] + EXCHANGE[1:])
            for key in ("probe_request", "probe_response", "authenticated",
                        "associated", "arp_request", "arp_reply"):
                self.assertTrue(observed[key], key)
            self.assertEqual(observed["aid"], 1)
            self.assertEqual(observed["echoed"], [(17021, 1)])
        deauth = frame(0xc0, AP, b"\x03\0")
        ended = self.inspect(EXCHANGE + [("ap", deauth)])
        self.assertTrue(ended["disconnected"])
        self.assertFalse(ended["associated"] or ended["authenticated"])

    def test_order_and_status(self):
        failed = frame(0x10, AP, struct.pack("<HHH", 1, 17, 0))
        wrong_mac = DOWN[2].replace(STA, bytes.fromhex("020000000003"))
        for events in (EXCHANGE[3:], EXCHANGE[:3] + EXCHANGE[4:],
                       EXCHANGE[:5] + [("sta", DOWN[2])] + EXCHANGE[6:],
                       EXCHANGE[:5] + [("ap", wrong_mac)] + EXCHANGE[6:],
                       EXCHANGE[:5] + [("ap", failed)] + EXCHANGE[6:]):
            observed = self.inspect(events)
            self.assertFalse(observed["associated"])
            self.assertFalse(observed["echoed"])

    def test_identity(self):
        other = UP[2].replace(b"n1-test", b"n1-else")
        mismatch = EXCHANGE[:4] + [("sta", other)] + EXCHANGE[5:]
        self.assertFalse(self.inspect(mismatch)["associated"])
        unrelated = [(port, packet.replace(AP, bytes.fromhex("001122334466")))
                     for port, packet in EXCHANGE[:2]]
        self.assertFalse(self.inspect(unrelated + EXCHANGE[2:])["probe_response"])

    def test_echo_proof(self):
        self.assertEqual(self.inspect(EXCHANGE + [EXCHANGE[-1]])["echo_replies"], 1)
        changed = DOWN[4][:-4] + PAYLOAD[-2:] + PAYLOAD[-4:-2]
        # Swapping two words preserves the checksum but changes the challenge.
        self.assertEqual(n1_medium.decode(changed)["event"], "icmp-echo-reply")
        for reply in (changed, DOWN[4][:-1], DOWN[4][:-1] + b"\0",
                      DOWN[4].replace(b"\x08\x02", b"\x08\x01")):
            self.assertFalse(self.inspect(EXCHANGE[:-1] + [("ap", reply)])["echoed"])

    def test_rejoin(self):
        leaving = ("sta", frame(0xc0, STA, b"\x03\0"))
        two = EXCHANGE + [leaving] + EXCHANGE
        state = self.inspect(two)
        self.assertTrue(state["rejoined"] and state["associated"])
        self.assertEqual([s["disconnect"] for s in state["sessions"]], ["deauth", None])
        self.assertEqual([s["echoed"] for s in state["sessions"]],
                         [[(17021, 1)], [(17021, 1)]])
        other = [(p, m.replace(AP, bytes.fromhex("001122334466"))) for p, m in EXCHANGE]
        for frames in (EXCHANGE * 2, two + [leaving], EXCHANGE + [leaving] + other,
                       EXCHANGE + [leaving] + EXCHANGE[2:],
                       EXCHANGE[:-1] + [leaving] + EXCHANGE,
                       EXCHANGE + [("ap", frame(0xc0, AP, b"\x03\0"))] + EXCHANGE,
                       EXCHANGE + [leaving] + EXCHANGE[:6] + EXCHANGE[8:]):
            self.assertFalse(self.inspect(frames)["rejoined"])

    def test_qos_htc(self):
        ctrl = bytes.fromhex("000047900000")
        keepalive = frame(0x81c8, STA, ctrl)
        decoded = n1_medium.decode(keepalive)
        self.assertEqual(decoded["event"], "null-data")
        self.assertEqual((decoded["qos_tid"], decoded["htc"]), (0, "47900000"))
        self.assertEqual(n1_medium.decode(keepalive[:-1])["event"], "unknown")
        data = frame(0x8188, STA, ctrl + UP[4][24:])
        self.assertEqual(n1_medium.decode(data)["event"], "icmp-echo-request")

    def sockets(self):
        sockets = socket.socketpair() + socket.socketpair()
        for sock in sockets:
            self.stack.enter_context(sock)
            sock.settimeout(3)
        return sockets

    def test_framing_errors(self):
        for bad in (b"\0", struct.pack("!I", 8193), bytes(4), wire(b"abc")[:-1]):
            sta, sta_port, ap, ap_port = self.sockets()
            sta.sendall(bad)
            sta.shutdown(socket.SHUT_WR)
            with self.assertRaises(ValueError):
                n1_medium.relay(sta_port, ap_port, None, duration=0.5)
            self.assertFalse(select.select([ap], [], [], 0)[0])

    def test_full_duplex(self):
        sta, sta_port, ap, ap_port = self.sockets()
        ap_port.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        captured = []
        packets = [bytes([i]) * n1_medium.MAX_MPDU for i in range(96)]
        burst = b"".join(map(wire, packets))
        with ThreadPoolExecutor(max_workers=2) as pool:
            task = pool.submit(n1_medium.relay, sta_port, ap_port,
                               lambda src, data: captured.append((src, data)), 5)
            # One partial header, then many coalesced frames. Leave the AP
            # unread until its reverse transmission has passed through.
            sta.sendall(burst[:2])
            self.assertFalse(select.select([ap, sta], [], [], 0.05)[0])
            upload = pool.submit(sta.sendall, burst[2:])
            self.assertTrue(select.select([ap], [], [], 2)[0])
            ap.sendall(wire(BEACON))
            self.assertEqual(read_exact(sta, len(wire(BEACON))), wire(BEACON))
            self.assertEqual(read_exact(ap, len(burst)), burst)
            upload.result(timeout=3)
            sta.shutdown(socket.SHUT_WR)
            task.result(timeout=3)
        self.assertEqual([p for src, p in captured if src == "sta"], packets)
        self.assertEqual([p for src, p in captured if src == "ap"], [BEACON])

    def test_cli(self):
        cmd = [sys.executable, "-B", n1_medium.__file__, "--duration", "5"]
        sockets = Path(self.stack.enter_context(socket_directory()))
        servers = {}
        for role in ("sta", "ap"):
            path = str(sockets / role)
            server = self.stack.enter_context(socket.socket(socket.AF_UNIX))
            server.bind(path)
            server.listen(1)
            server.settimeout(3)
            servers[role] = server
            cmd += ["--" + role, path]
        pcap = self.root / "radio.pcap"
        cmd += ["--pcap", str(pcap)]
        frames = [("ap", BEACON)] + EXCHANGE
        with self.trace.open("w") as out, subprocess.Popen(
                cmd, stdout=out, stderr=subprocess.PIPE, text=True) as proc:
            endpoints = {}
            for role, server in servers.items():
                conn = self.stack.enter_context(server.accept()[0])
                conn.settimeout(3)
                endpoints[role] = conn
            # The medium itself does not emit beacons or MAC ACKs.
            self.assertFalse(select.select(list(endpoints.values()), [], [], 0.05)[0])
            for src, data in frames:
                dst = "ap" if src == "sta" else "sta"
                endpoints[src].sendall(wire(data))
                self.assertEqual(read_exact(endpoints[dst], len(data) + 4), wire(data))
            self.assertFalse(select.select(list(endpoints.values()), [], [], 0.05)[0])
            proc.terminate()
            _, err = proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 0, err)
        state = n1_medium.summary(self.trace)
        self.assertEqual(state["echoed"], [(17021, 1)])
        self.assertEqual((state["sta_tx"], state["ap_tx"], state["beacons"]), (5, 6, 1))
        records = [json.loads(row) for row in self.trace.read_text().splitlines()]
        self.assertEqual(records[0]["event"], "connected")
        self.assertEqual(len(records), len(frames) + 1)
        raw = pcap.read_bytes()
        self.assertEqual(struct.unpack_from("<I", raw, 20)[0], 105)
        offset = 24
        for (src, mpdu), record in zip(frames, records[1:]):
            secs, micros, size, original = struct.unpack_from("<IIII", raw, offset)
            offset += 16
            self.assertEqual(secs * 1_000_000 + micros, record["time_us"])
            self.assertEqual((size, original), (len(mpdu), len(mpdu)))
            self.assertEqual((record["src"], record["hex"]), (src, mpdu.hex()))
            self.assertEqual(raw[offset:offset + size], mpdu)
            offset += size
        self.assertEqual(offset, len(raw))


if __name__ == "__main__":
    unittest.main()

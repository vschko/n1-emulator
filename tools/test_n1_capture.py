#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Independent wire check for n1ctl lab captures, without importing the AP.

N1_TEST_CAPTURE=build/demo/radio.pcap N1_TEST_PINGS=3 N1_TEST_REVERSE=1 \
    python3 -B tools/test_n1_capture.py -v
"""

from collections import Counter
import os
from pathlib import Path
import struct
import unittest


AP = bytes.fromhex("001122334455")
STA = bytes.fromhex("020000000001")
IP = {AP: bytes([192, 0, 2, 1]), STA: bytes([192, 0, 2, 2])}
CAPTURE = os.getenv("N1_TEST_CAPTURE")


def valid_checksum(data):
    if len(data) & 1:
        data += bytes(1)
    return sum(word for word, in struct.iter_unpack("!H", data)) % 65535 == 0


@unittest.skipUnless(CAPTURE, "set N1_TEST_CAPTURE to a lab radio.pcap")
class LabCapture(unittest.TestCase):
    def frames(self):
        with Path(CAPTURE).open("rb") as f:
            # pcap, little-endian microseconds, LINKTYPE_IEEE802_11
            magic, major, minor, _, _, snap, link = struct.unpack("<IHHIIII", f.read(24))
            self.assertEqual((magic, major, minor, link), (0xa1b2c3d4, 2, 4, 105))
            while header := f.read(16):
                _, _, length, original = struct.unpack("<IIII", header)
                self.assertEqual(original, length)
                self.assertTrue(10 <= length <= snap <= 65535)
                frame = f.read(length)
                self.assertEqual(len(frame), length)
                yield frame

    def test_association_and_echo(self):
        count = int(os.getenv("N1_TEST_PINGS", "3"))
        reverse = os.getenv("N1_TEST_REVERSE") == "1"
        expect = [(0x40, STA), (0x50, AP), (0xb0, STA), (0xb0, AP),
                  (0x00, STA), (0x10, AP)]
        state = 0
        arp = []
        requests = Counter()
        replies = Counter()
        for frame in self.frames():
            fc = frame[0]
            if fc in (0x80, 0xd4):  # periodic beacons and MAC ACKs
                continue
            self.assertGreaterEqual(len(frame), 24)
            dst, src, third = frame[4:10], frame[10:16], frame[16:22]
            self.assertEqual({src, dst}, {AP, STA})
            if state < len(expect):
                self.assertEqual((fc, src), expect[state])
                self.assertEqual(third, AP)
                if fc in (0x40, 0x00):
                    self.assertIn(b"\x00\x07n1-test", frame[24:])
                if fc == 0xb0:
                    # Open System, sequence 1 or 2, status success.
                    self.assertEqual(struct.unpack_from("<HHH", frame, 24),
                                     (0, 1 if src == STA else 2, 0))
                if fc == 0x10:
                    status, aid = struct.unpack_from("<HH", frame, 26)
                    self.assertEqual((status, aid & 0x3fff), (0, 1))
                state += 1
                continue

            if fc == 0x48:  # station's periodic Null Data keepalive
                self.assertEqual((src, frame[1] & 3, third), (STA, 1, AP))
                self.assertEqual(frame[24:], b"")
                continue
            self.assertEqual(fc, 8)
            self.assertEqual(frame[1] & 3, 1 if src == STA else 2)
            self.assertEqual(frame[24:30], b"\xaa\xaa\x03\x00\x00\x00")
            body = frame[32:]
            if frame[30:32] == b"\x08\x06":
                op = 1 if src == STA else 2
                self.assertEqual(struct.unpack_from("!HHBBH", body),
                                 (1, 0x800, 6, 4, op))
                self.assertEqual(body[8:18], src + IP[src])
                self.assertEqual(body[24:28], IP[dst])
                self.assertEqual(third, b"\xff" * 6 if op == 1 else AP)
                arp.append(op)
                continue

            self.assertEqual(arp, [1, 2])
            self.assertEqual(third, AP)
            self.assertEqual(frame[30:32], b"\x08\x00")
            self.assertEqual((body[0], body[9]), (0x45, 1))
            self.assertEqual(struct.unpack_from("!H", body, 2)[0], len(body))
            self.assertEqual(body[12:20], IP[src] + IP[dst])
            self.assertTrue(valid_checksum(body[:20]), "IPv4 checksum")
            icmp = body[20:]
            self.assertEqual(len(icmp), 40)
            self.assertTrue(valid_checksum(icmp), "ICMP checksum")
            # Match the entire identity, sequence and 32 payload bytes.
            if icmp[:2] == b"\x08\x00":
                requests[src, icmp[4:]] += 1
            else:
                self.assertEqual(icmp[:2], b"\x00\x00")
                self.assertGreater(requests[dst, icmp[4:]], replies[dst, icmp[4:]])
                replies[dst, icmp[4:]] += 1

        self.assertEqual(state, len(expect))
        self.assertEqual(requests, replies)
        self.assertEqual(sum(replies.values()), count + int(reverse))
        self.assertEqual(sum(n for (mac, _), n in replies.items() if mac == AP),
                         int(reverse))
        host = [msg for mac, msg in replies if mac == STA]
        self.assertEqual(len({m[:2] for m in host}), 1)
        self.assertEqual([int.from_bytes(m[2:4], "big") for m in host],
                         list(range(1, count + 1)))


if __name__ == "__main__":
    unittest.main()

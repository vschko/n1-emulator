#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Verify the isolated AP's TCP peer with a captured 24B5099f probe."""

import struct
import unittest

from n1_ap import checksum
from n1_tcpka import tcpka_reply


# This 40-byte IPv4 packet was emitted by GenerateTcpKaFrame in the guest.
PROBE = bytes.fromhex("4500002800000000200616cdc0000202c0000201"
                      "a8703039001122330055667850100001ca140000")
PSEUDO = b"\0\x06\0\x14"


class KeepalivePeer(unittest.TestCase):
    def test_ack(self):
        ack = tcpka_reply(PROBE)
        self.assertIsNotNone(ack)
        self.assertEqual(len(ack), 40)
        self.assertEqual(ack[12:20], PROBE[16:20] + PROBE[12:16])
        self.assertEqual(checksum(ack[:20]), 0)
        self.assertEqual(checksum(ack[12:20] + PSEUDO + ack[20:]), 0)
        src, dst, seq, expected, flags = struct.unpack_from("!HHIIH", PROBE, 20)
        self.assertEqual(struct.unpack_from("!HHIIH", ack, 20),
                         (dst, src, expected, seq + 1, flags))

    def test_bad_lengths_and_checksums(self):
        for length in range(len(PROBE)):
            self.assertIsNone(tcpka_reply(PROBE[:length]))
        for pos in (10, 36):
            broken = bytearray(PROBE)
            broken[pos] ^= 1
            self.assertIsNone(tcpka_reply(bytes(broken)))

    def test_no_reply_for_other_streams(self):
        # Recalculate checksums to exercise field checks independently.
        for pos in (6, 15, 19, 21, 23, 27, 31, 32, 33):
            with self.subTest(offset=pos):
                other = bytearray(PROBE)
                other[pos] ^= 1
                other[10:12] = other[36:38] = b"\0\0"
                struct.pack_into("!H", other, 10, checksum(bytes(other[:20])))
                pseudo = other[12:20] + PSEUDO + other[20:]
                struct.pack_into("!H", other, 36, checksum(bytes(pseudo)))
                self.assertIsNone(tcpka_reply(bytes(other)))


if __name__ == "__main__":
    unittest.main()

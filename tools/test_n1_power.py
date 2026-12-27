#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Live RXC Wake-on-WLAN checks with an isolated, directed UDP datagram."""

import struct
import unittest

import n1_ap
import n1_power
import test_n1_host
from test_n1_support import FirmwareTest


class WakePacket(unittest.TestCase):
    def test_datagram(self):
        packet = n1_power.wake_packet()
        self.assertEqual(packet[:1], b"\x45")
        self.assertEqual(packet[9], 17)
        self.assertEqual(int.from_bytes(packet[2:4], "big"), len(packet))
        self.assertEqual(n1_ap.checksum(packet[:20]), 0)
        udp = packet[20:]
        self.assertEqual(struct.unpack_from("!HHH", udp), (9001, 9000, len(udp)))
        pseudo = packet[12:20] + struct.pack("!BBH", 0, 17, len(udp))
        self.assertEqual(n1_ap.checksum(pseudo + udp), 0)


class GuestWake(FirmwareTest):
    def run_sleep(self, send_udp):
        board = test_n1_host.HostTest()
        self.addCleanup(board.doCleanups)
        board.setUp()
        ap = n1_ap.AccessPoint(guest_echo_after=1, guest_arp_after=1)
        replies = set()

        def trace(sock, direction, event, frame):
            if direction == "rx" and event in ("guest-echo-verified", "guest-arp-verified"):
                replies.add(event)
                if send_udp and len(replies) == 2:
                    data = ap.header(0x208, frame[10:16]) + n1_ap.IPV4 + n1_power.wake_packet()
                    sock.sendall(n1_ap.LENGTH.pack(len(data)) + data)

        def done(log):
            if send_udp:
                return b"host ping after wake verified" in log
            return len(replies) == 2 and b"WFRP offload CR0" in log

        params = {"N1_STA": "1", "N1_STA_ECHOES": "1", "N1_WFL_HZ": "1000000",
                  "N1_WCL_POWER": "1"}
        log = board.with_ap(ap, done, params, trace)
        self.assertEqual(replies, {"guest-arp-verified", "guest-echo-verified"})
        self.assertTrue("n1-power: sleep wow=1 awake=0 filters=3 ok=1" in log)
        self.assertEqual(log.count("n1-air: WFRP offload CR0"), 2)
        return log

    def test_wake_and_resume(self):
        log = self.run_sleep(True)
        markers = [
            "n1-power: sleep wow=1",
            "n1-power: RXC UDP port=9000 IRQ=184",
            "n1-power: RXC IRQ acknowledged",
            "write addr=0x28154 size=4 req=0x1",
            "n1-power: wake wow=0 awake=1 filters=0 ok=1",
            "n1-power: host ping after wake verified",
        ]
        start = 0
        for marker in markers:
            position = log.find(marker, start)
            self.assertGreaterEqual(position, start, marker)
            start = position + len(marker)
        self.assertEqual(log.count("n1-power: RXC UDP"), 1)
        self.assertEqual(log.count("n1-sta: ICMP echo verified"), 2)

    def test_offloaded_packets_do_not_wake(self):
        log = self.run_sleep(False)
        for marker in ("n1-power: RXC UDP", "n1-power: wake",
                       "write addr=0x28154 size=4 req=0x1"):
            self.assertFalse(marker in log, marker)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""End-to-end WCL statistics and TCP keepalive tests with a local N1 guest.

N1_TEST_QEMU=build/qemu-system-aarch64 python3 -B tools/test_n1_stats.py -v
"""

import re
import unittest

import n1_ap
import n1_tcpka
import test_n1_host
from test_n1_support import FirmwareTest


class GuestReports(FirmwareTest):
    def setUp(self):
        self.board = test_n1_host.HostTest()
        self.addCleanup(self.board.doCleanups)
        self.board.setUp()
        self.frames = []

    def run_guest(self, setting, done):
        def trace(sock, direction, event, frame):
            self.frames.append((direction, event, frame))

        params = {"N1_STA": "1", "N1_STA_ECHOES": "1", "N1_WFL_HZ": "1000000",
                  setting: "1"}
        return self.board.with_ap(n1_ap.AccessPoint(), done, params, trace)

    def test_get_statistics(self):
        log = self.run_guest("N1_WCL_STATS", lambda data: b"n1-stats: MLME" in data)
        self.assertIn("command class=11 id=1", log)
        self.assertIn("response class=11 id=1 seq=0 token=4 len=1148 status=0", log)
        self.assertIn("n1-stats: BSS channel=6 bssid=00:11:22:33:44:55 "
                      "interval_tu=100", log)
        counters = re.search(r"n1-stats: MLME auth_rx=(\d+) assoc_response_rx=(\d+)", log)
        self.assertIsNotNone(counters)
        for key, value in zip(("auth-response", "assoc-response"), counters.groups()):
            emitted = sum(1 for d, event, _ in self.frames if d == "tx" and event == key)
            self.assertGreater(emitted, 0)
            self.assertEqual(int(value), emitted)

    def test_tcp_keepalive(self):
        marker = b"site=0x5a6739("
        log = self.run_guest("N1_TCPKA", lambda data: data.count(marker) >= 2)
        self.assertIn("firmware accepted offload request", log)
        self.assertGreaterEqual(log.count("UMAC Ethernet TX ring=3"), 2)
        self.assertGreaterEqual(log.count("WFRP offload CR0 link=2 Ethernet bytes=54"), 2)
        self.assertGreaterEqual(log.count(marker.decode()), 2)
        records = [(d, f[32:]) for d, event, f in self.frames
                   if event == "tcp-keepalive-ack"]
        self.assertGreaterEqual(len(records), 4)
        for i in (0, 2):
            self.assertEqual(records[i][0], "rx")
            self.assertEqual(records[i + 1], ("tx", n1_tcpka.tcpka_reply(records[i][1])))
        # The virtual host only submits the initial ARP and ICMP packets.
        self.assertEqual(log.count("n1-data: WFTP TX TR24"), 2)


if __name__ == "__main__":
    unittest.main()

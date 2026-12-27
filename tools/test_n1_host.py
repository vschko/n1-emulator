#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""ACIPC host integration against the original firmware and a Unix-only AP.

N1_TEST_QEMU=build/qemu-system-aarch64 python3 -B tools/test_n1_host.py -v
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import re
import threading
import time
import unittest
from unittest.mock import patch

import n1_ap
import n1ctl
from n1_paths import socket_directory
from test_n1_support import FirmwareTest, QEMU


HOST = {"N1_HOST_SERVICES": "1", "N1_HOST_DATA": "1", "N1_LMAC": "1"}


class HostTest(FirmwareTest):
    def setUp(self):
        # Empty the optional N1_* overrides for both QEMU and the harness.
        env = {k: v for k, v in os.environ.items() if not k.startswith("N1_")}
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = Path(stack.enter_context(socket_directory(prefix="acipc-")))
        stack.enter_context(patch.dict(os.environ, env, clear=True))
        stack.enter_context(patch.object(n1ctl, "QEMU", QEMU))
        self.log = tmp / "qemu.log"
        self.radio = str(tmp / "air")

    def board(self, done, options, radio=None):
        rc, _, _ = n1ctl.run_emulator(
            None, log_path=str(self.log), wait_s=40, unpatched=True,
            air_socket=radio, extra_env={**HOST, **options},
            early_done=lambda path: done(Path(path).read_bytes()))
        self.assertIsNone(rc, "emulator stopped before the test completed")
        text = self.log.read_text(errors="replace")
        for problem in ("N1V7M: fault", "CRASH PARK", "n1-host: data error"):
            self.assertFalse(problem in text, problem)
        for required in ("n1-image: boot64", "n1-host: attached state=2",
                         "n1-host: services ready"):
            self.assertTrue(required in text, required)
        return text

    def with_ap(self, ap, done, params, trace):
        with ThreadPoolExecutor(max_workers=1) as pool:
            run = pool.submit(self.board, done, params, self.radio)
            with n1_ap.connect(self.radio, 5) as sock:
                def report(direction, event, mpdu):
                    trace(sock, direction, event, mpdu)
                n1_ap.serve(sock, ap, report, duration=42)
            return run.result()

    def test_version_and_ring_bindings(self):
        result = "n1-host: response class=0 id=0 seq=1 token=1 len=168 status=0"
        log = self.board(lambda data: result.encode() in data,
                         {"N1_HOST_VERSION": "1"})
        self.assertIn(result, log)
        self.assertIn("n1-host: DMA ", log)
        self.assertIn("n1-host: ACK group=0", log)
        self.assertEqual(log.count("n1-host: CR0["), 12)
        # Observe bindings UMAC actually forwarded over IPC. All four
        # buffers must be distinct from the command and capture rings.
        matches = re.findall(r"n1-data: cpu([01]) (CR|TR) id=(\d+).*?"
                             r"ptr=(0x[\da-f]+) depth=16 width=16", log)
        self.assertEqual([(int(cpu), kind, int(ring))
                          for cpu, kind, ring, _ in matches],
                         [(0, "CR", 12), (0, "TR", 12),
                          (1, "CR", 76), (1, "TR", 24)])
        addresses = {int(a, 16) for *_, a in matches}
        self.assertEqual(len(addresses), 4)
        self.assertTrue(all(0x80012000 <= a < 0x80020000 for a in addresses))
        self.assertNotIn("WFTP TX", log)
        self.assertNotIn("WFRP RX", log)

    def test_close_reopen_data_rings(self):
        # One UMAC opens and closes both flows, wraps its admin ring and
        # opens them again. Verify WFRP and WFTP received CLOSE over IPC,
        # then transmit a real packet through both fresh bindings.
        log = self.with_ap(n1_ap.AccessPoint(),
                           lambda data: b"ICMP echo verified" in data,
                           {"N1_STA": "1", "N1_STA_ECHOES": "1",
                            "N1_HOST_REOPEN": "1"}, lambda *_: None)
        self.assertEqual(log.count("n1-host: attached state=2"), 1)
        self.assertFalse("n1-host: ADMIN error" in log)
        self.assertEqual(re.findall(r"n1-host: (..)_CLOSE id=(\d+)", log),
                         [("TR", "24"), ("CR", "76"),
                          ("TR", "12"), ("CR", "12")])
        self.assertEqual(re.findall(r"n1-data: cpu=(.) type=3 op=3 len=92", log),
                         ["1", "1", "0", "0"])
        self.assertEqual([int(i) for i in re.findall(
            r"n1-host: CR0\[(\d+)\] 00000401", log)], [i % 16 for i in range(20)])
        self.assertGreaterEqual(log.count("n1-host: MSI dispatch"), 20)
        for cpu, kind, ring in ((0, "TR", 12), (0, "CR", 12),
                                (1, "TR", 24), (1, "CR", 76)):
            self.assertEqual(log.count(f"n1-data: cpu{cpu} {kind} id={ring} "), 2)
        self.assertLess(log.index("n1-host: data rings reopened admin=20"),
                        log.index("n1-host: services ready"))
        self.assertEqual(log.count("n1-data: WFTP TX TR24"), 2)
        self.assertEqual(log.count("n1-data: WFRP RX TR12"), 2)
        self.assertIn("ICMP echo verified", log)

    def test_wrap_and_backpressure(self):
        # With only one ring per direction 17 echos force a wrap on TX.
        # Exceed RX capacity with one burst of normal ARP announcements.
        echoes, burst = 17, 33
        ap = n1_ap.AccessPoint()
        this_burst = False

        def trace(sock, direction, event, mpdu):
            nonlocal this_burst
            if direction == "tx" and event == "icmp-echo-reply" and not this_burst:
                this_burst = True
                body = n1_ap.ARP + n1_ap.ARP_PACKET.pack(
                    1, 0x800, 6, 4, 1, ap.mac, ap.ip, bytes(6), ap.ip)
                wire = bytearray()
                for _ in range(burst):
                    packet = ap.header(0x208, n1_ap.BROADCAST) + body
                    wire.extend(n1_ap.LENGTH.pack(len(packet)) + packet)
                sock.sendall(wire)

        def done(data):
            return (data.count(b"ICMP echo verified") >= echoes and
                    data.count(b"n1-host: ethernet RX") >= echoes + burst + 1)

        params = {"N1_STA": "1", "N1_STA_ECHOES": str(echoes)}
        log = self.with_ap(ap, done, params, trace)
        self.assertTrue(this_burst)
        for cpu in (0, 1):
            opened = log.index(f"state=8 peer=00:11:22:33:44:55 cpu={cpu}")
            self.assertLess(opened, log.index("n1-data: WFTP TX"))
        self.assertIn("n1-data: RX paused TR12", log)
        self.assertEqual(log.count("ICMP echo verified"), echoes)
        for tag, count in [("WFTP TX TR24", echoes + 1),
                           ("WFRP RX TR12", echoes + burst + 1),
                           ("ethernet RX", echoes + burst + 1)]:
            tokens = re.findall(rf"{tag} token=(\d+)", log)
            self.assertEqual(list(map(int, tokens)), [i % 16 for i in range(count)])
        self.assertNotIn("attempt=2", log)

    def check_offload(self, enabled):
        # The AP sends the same kind of challenge in both tests. Only
        # the host's IPv4/power-state requests to UMAC differ.
        ap = n1_ap.AccessPoint(guest_echo_after=1)
        params = {"N1_STA": "1", "N1_STA_ECHOES": "1"}
        if enabled:
            params["N1_GUEST_ECHO"] = "1"
        requested = threading.Event()
        verified = threading.Event()
        sent_at = 0

        def trace(sock, direction, event, mpdu):
            nonlocal sent_at
            if (direction, event) == ("tx", "guest-echo-request"):
                sent_at = time.monotonic()
                requested.set()
            if (direction, event) == ("rx", "guest-echo-verified"):
                verified.set()

        def done(data):
            if enabled:
                return verified.is_set()
            return (requested.is_set() and time.monotonic() - sent_at >= 1 and
                    data.count(b"n1-host: ethernet RX") >= 3)

        log = self.with_ap(ap, done, params, trace)
        self.assertTrue(requested.is_set())
        self.assertEqual(verified.is_set(), enabled)
        self.assertEqual(log.count("ICMP echo verified"), 1)
        self.assertEqual(log.count("WFTP TX TR24"), 2)
        self.assertEqual(log.count("n1-host: ethernet RX"), 2 if enabled else 3)
        for marker in ("firmware accepted IPv4 address",
                       "firmware accepted offload request",
                       "WFRP offload CR0 link=2",
                       "UMAC Ethernet TX ring=3",
                       "TXCAP cell ring=3 tag="):
            self.assertEqual(log.count(marker), int(enabled), marker)

    def test_ap_echo_without_offload(self):
        self.check_offload(False)

    def test_ap_echo_with_firmware_offload(self):
        self.check_offload(True)


if __name__ == "__main__":
    unittest.main()

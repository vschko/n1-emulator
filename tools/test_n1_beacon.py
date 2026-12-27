#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Observe a standalone N1 SoftAP with a receive-only AF_UNIX client.

N1_TEST_QEMU=build/qemu-system-aarch64 python3 -B tools/test_n1_beacon.py -v
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import statistics
import struct
import threading
import time
import unittest
from unittest.mock import patch

import n1ctl
from n1_paths import socket_directory
from test_n1_support import FirmwareTest, QEMU


BSSID = bytes.fromhex("001122334455")


class BeaconTest(FirmwareTest):
    def test_standalone_softap(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("N1_")}
        with socket_directory() as directory, \
                patch.dict(os.environ, env, clear=True), \
                patch.object(n1ctl, "QEMU", QEMU):
            frames, log = self.listen(Path(directory))

        self.assertNotRegex(log, r"N1V7M: fault|CRASH PARK|RX-INJECT #|TXCAP cell ring=")
        self.assertIn("n1-image: boot64", log)
        self.assertIn("n1-sap: interface UP acknowledged", log)
        self.assertIn("n1-lmac: beacon MO size=195 interval=100 TU", log)
        self.assertNotIn("n1-air: TX CR1", log)
        self.assertGreaterEqual(len(frames), 24)
        frame = frames[0]
        self.assertEqual(frame[:2], b"\x80\0")
        self.assertEqual(frame[4:22], b"\xff" * 6 + BSSID * 2)
        self.assertEqual(struct.unpack_from("<H", frame, 32)[0], 100)

        elements = {}
        pos = 36
        while pos < len(frame):
            tag, size = struct.unpack_from("BB", frame, pos)
            pos += 2
            self.assertLessEqual(pos + size, len(frame))
            elements[tag] = frame[pos:pos + size]
            pos += size
        self.assertEqual(elements[0], b"n1-test")
        self.assertEqual(elements[3], b"\x06")
        self.assertEqual(elements[5][:2], b"\0\x01")  # DTIM count, period

        # With DTIM period one, only Sequence Control and TSF change.
        self.assertEqual(len({f[:22] + f[32:] for f in frames}), 1)
        seq = [struct.unpack_from("<H", f, 22)[0] >> 4 for f in frames]
        self.assertEqual(seq, [(seq[0] + i) % 4096 for i in range(len(seq))])
        tsf = [struct.unpack_from("<Q", f, 24)[0] for f in frames]
        steps = [b - a for a, b in zip(tsf, tsf[1:])]
        self.assertGreater(min(steps), 0)
        self.assertAlmostEqual(statistics.median(steps), 100 * 1024, delta=5000)

    def listen(self, directory):
        path = str(directory / "radio")
        log = directory / "qemu.log"
        frames = []
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            board = pool.submit(
                n1ctl.run_emulator, None, unpatched=True, air_socket=path,
                log_path=str(log), wait_s=24, early_done=lambda _: stop.is_set(),
                extra_env={"N1_SOFTAP": "1", "N1_HOST_DATA": "1",
                           "N1_WFL_HZ": "1000000"})
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    deadline = time.monotonic() + 8
                    while True:
                        try:
                            sock.connect(path)
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            if board.done() or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.05)
                    sock.settimeout(20)
                    # No Python AP, no station, no frames injected.
                    with sock.makefile("rb") as stream:
                        while header := stream.read(4):
                            size, = struct.unpack("!I", header)
                            self.assertEqual(size, 195)
                            frame = stream.read(size)
                            self.assertEqual(len(frame), size)
                            frames.append(frame)
                            if len(frames) >= 24:
                                stop.set()
            finally:
                stop.set()
            self.assertIsNone(board.result()[0], "QEMU exited early")
        return frames, log.read_text(errors="replace")


if __name__ == "__main__":
    unittest.main()

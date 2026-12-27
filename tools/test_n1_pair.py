#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Exercise two N1 boards via the public pair command and audit their MPDUs.

N1_TEST_QEMU=build/qemu-system-aarch64 python3 -B tools/test_n1_pair.py -v
"""
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess
import sys
import tempfile
import unittest

import n1ctl
from n1_paths import ROOT
from test_n1_support import FirmwareTest, QEMU


PINGS = 4
AP = bytes.fromhex("001122334455")
STA = bytes.fromhex("020000000001")


def management_tx(log):
    """Recover the prefix recorded by TXCAP, including its descriptor length."""
    for raw_len, words in re.findall(
            r"TXCAP cell ring=\d+ .*? len=(0x[0-9a-f]+) token=\S+: ([0-9a-f ]+)", log):
        size = int(raw_len, 16)
        data = b"".join(struct.pack("<I", int(w, 16)) for w in words.split())[:size]
        if len(data) >= 28 and data[0] in (0x50, 0xb0, 0x10):
            # UMAC reserves a four-byte +HTC word for these three responses.
            yield size - 4, data[:24] + data[28:]


class PairTest(FirmwareTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        out = tempfile.TemporaryDirectory(prefix="n1-pair-")
        cls.addClassCleanup(out.cleanup)
        cls.path = Path(out.name).resolve()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("N1_") or k == "N1_SOCKET_DIR"}
        env["N1_QEMU_BIN"] = QEMU
        run = subprocess.run(
            [sys.executable, "-B", "tools/n1ctl.py", "pair", "--pings", str(PINGS),
             "--wait", "15", "--out-dir", str(cls.path)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        if run.returncode:
            raise AssertionError(f"pair failed: {run.stdout[-2500:]} {run.stderr[-1000:]}")
        cls.report = json.loads((cls.path / "summary.json").read_text())
        cls.trace = cls.path / "medium.jsonl"
        cls.records = [json.loads(line) for line in cls.trace.read_text().splitlines()]
        cls.frames = [bytes.fromhex(r["hex"]) for r in cls.records if "hex" in r]
        cls.ap = n1ctl.summarize(cls.path / "ap.log")
        cls.sta = n1ctl.summarize(cls.path / "sta.log")

    def test_both_hosts(self):
        self.assertTrue(self.report["ok"], self.report["missing"])
        self.assertEqual(self.report["pings_verified"], PINGS)
        self.assertEqual(self.report["ap"]["sap_echo"], PINGS)
        for role in ("ap", "sta"):
            node = self.report[role]
            self.assertTrue(node["image_verified"] and node["host_attached"])
            self.assertEqual((node["faults"], node["rx_drops"], node["tx_drops"]),
                             (0, 0, 0))
            self.assertEqual(node["native_count"], node["injected"])
            self.assertEqual(node["wftp_tx"], PINGS + 1)  # ARP and ICMP
            self.assertEqual(node["ethernet_rx"], PINGS + 1)
        # Verify the actual on-air IP direction, ICMP identities and nonce.
        packets = [m for m in self.frames if m[0] == 8 and m[30:32] == b"\x08\0"]
        self.assertEqual(len(packets), 2 * PINGS)
        for seq, (tx, rx) in enumerate(zip(packets[::2], packets[1::2]), 1):
            self.assertEqual((tx[1] & 3, rx[1] & 3), (1, 2))
            self.assertEqual((tx[4:16], rx[4:16]), (AP + STA, STA + AP))
            self.assertEqual(tx[44:52], bytes([192, 0, 2, 2, 192, 0, 2, 1]))
            self.assertEqual(rx[44:52], tx[48:52] + tx[44:48])
            self.assertEqual((tx[52:54], rx[52:54]), (b"\x08\0", bytes(2)))
            self.assertEqual(len(tx[60:]), 32)
            self.assertEqual(tx[56:], rx[56:])
            self.assertEqual(int.from_bytes(tx[58:60], "big"), seq)
            self.assertIn(struct.unpack_from("!HH", rx, 56), self.sta["verified_echoes"])

    def test_capture_and_beacons(self):
        with (self.path / "radio.pcap").open("rb") as capture:
            magic, major, minor, _, _, _, link = struct.unpack("<IHHIIII", capture.read(24))
            self.assertEqual((magic, major, minor, link), (0xa1b2c3d4, 2, 4, 105))
            for frame in self.frames:
                _, _, size, original = struct.unpack("<IIII", capture.read(16))
                self.assertEqual((size, original), (len(frame), len(frame)))
                self.assertEqual(capture.read(size), frame)
            self.assertEqual(capture.read(1), b"")
        beacons = [f for f in self.frames if f[0] == 0x80]
        self.assertGreaterEqual(len(beacons), 24)
        for frame in beacons:
            self.assertEqual(frame[4:22], b"\xff" * 6 + AP * 2)
            self.assertEqual(frame[32:34], b"\x64\0")
            self.assertIn(b"\0\x07n1-test", frame[36:])
        stamps = [struct.unpack_from("<Q", f, 24)[0] for f in beacons]
        steps = [b - a for a, b in zip(stamps, stamps[1:])]
        self.assertGreater(min(steps), 0)
        self.assertAlmostEqual(statistics.median(steps), 100 * 1024, delta=5000)

    def test_ap_management_and_link(self):
        responses = [m for m in self.frames if m[0] in (0x50, 0xb0, 0x10)
                     and m[10:16] == AP]
        self.assertEqual([f[0] for f in responses], [0x50, 0xb0, 0x10])
        self.assertEqual(struct.unpack_from("<HHH", responses[1], 24), (0, 2, 0))
        status, field = struct.unpack_from("<HH", responses[2], 26)
        aid = field & 0x3fff
        self.assertEqual(status, 0)
        self.assertTrue(1 <= aid <= 2007)
        self.assertEqual(aid, self.report["medium"]["aid"])
        log = (self.path / "ap.log").read_text(errors="replace")
        tx = list(management_tx(log))
        self.assertEqual(len(tx), 3)
        for frame, (size, prefix) in zip(responses, tx):
            self.assertEqual(frame[4:10], STA)
            self.assertEqual(len(frame), size)
            self.assertEqual(frame[:len(prefix)], prefix)
        # This build allocates the client link number as its AID.
        for cpu in (0, 1):
            pattern = (rf"n1-data: link={aid} state=(\d+) peer={STA.hex(':')} "
                       rf"cpu={cpu} netif=4")
            states = list(dict.fromkeys(map(int, re.findall(pattern, log))))
            self.assertEqual(states, [2, 4, 8])

    def test_reject_incomplete_evidence(self):
        def accepted(ap=self.ap, sta=self.sta, trace=self.trace):
            return n1ctl.pair_summary(ap, sta, True, True, 0, trace, PINGS)["ok"]

        self.assertTrue(accepted())
        for key, value in (("sap_link", False), ("sap_echo", PINGS - 1),
                           ("beacon_templates", 0), ("cr1_count", 0),
                           ("rx_drops", 1), ("tx_drops", 1)):
            with self.subTest(key=key):
                self.assertFalse(accepted(ap={**self.ap, key: value}))
        self.assertFalse(accepted(sta={**self.sta, "verified_echoes": []}))
        # Alter copies of the capture only. Keep the original event labels
        # so that trusting a label in place of parsing the MPDU would fail.
        trace = self.path / "negative.jsonl"
        for event, offset in (("auth-response", 28), ("assoc-response", 28),
                              ("icmp-echo-reply", 60)):
            with self.subTest(event=event):
                records = [dict(r) for r in self.records]
                rec = next(r for r in records if r["event"] == event)
                frame = bytearray.fromhex(rec["hex"])
                if event == "assoc-response":
                    frame[offset:offset + 2] = bytes(2)  # invalid AID
                else:
                    frame[offset] ^= 1  # failed authentication or stale ICMP checksum
                rec["hex"] = frame.hex()
                trace.write_text("".join(json.dumps(r) + "\n" for r in records))
                self.assertFalse(accepted(trace=trace))


if __name__ == "__main__":
    unittest.main()

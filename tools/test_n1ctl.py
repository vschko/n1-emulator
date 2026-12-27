#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Unit tests for strict N1 acceptance, using fixture logs only."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import n1ctl
from test_n1_ap import AP, STA, ANSWER, ECHO, uplink

BOOT = """n1-wifi: N1_UNPATCHED active
n1-image: aciw load 30 segments 2506394 bytes matched
n1-image: rkos.flat 1566939 bytes matched
n1-image: reset aciw=23 segments 1247838 bytes rkos.text=661272 bytes matched
n1-wifi: IPC-PEER connect mask complete (cm=0xdf exp=0xdf)
n1-wifi: IPC-PEER ready mask complete (rm=0xdf exp=0xdf)
n1-image: boot64 aciw=23 segments 1247838 bytes rkos.text=661272 bytes matched
n1-wifi: UMAC-STAGE obj=0x20030c60 stage=0x64
n1-host: attached state=2 htm_flags=0x22 MSI=3 producer=12 first_wqe=4
"""
FRAME = """n1-wifi: RX-INJECT #0 len=60 ridx=12 widx=12->0
n1-wifi: RX-REACT ctx counters +0x2c 12->13 (+1)
n1-wifi: RX-REACT ridx 12->0 (consumer advanced — cell consumed)
n1-wifi: RX-INJECT consumed by natural poll (ridx 0, ctx+0x4c 0) — NATIVE path
"""


class TestProfiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)

    def parse(self, lines):
        logfile = self.path / "qemu.log"
        logfile.write_text(lines)
        return n1ctl.summarize(logfile)

    def test_environment(self):
        stale = {"N1_PATCH": "old", "N1_COR_FIXUP": "1", "N1_CONNECT": "1",
                 "N1_RX_INJECT": "old", "N1_TX_RESP": "1", "N1_SIGNAL_RESTORE": "1",
                 "N1_GCALL": "old", "N1_RX_POKE": "old", "N1_QEMU_APPEND": "old"}
        with patch.dict(os.environ, stale, clear=True):
            profile = n1ctl.boot_environment(True)
            for key in stale.keys() - {"N1_TX_RESP"}:
                self.assertNotIn(key, profile)
            self.assertEqual(profile["N1_TX_RESP"], "0")
            self.assertEqual(profile["N1_UNPATCHED"], "1")
            self.assertEqual(profile["N1_HOST_ATTACH"], "1")
            self.assertEqual(profile["N1_HOST_SERVICES"], "1")
            self.assertEqual(profile["N1_LMAC"], "1")
            self.assertNotIn("N1_WIFI_DOORBELL", profile)
            self.assertIn("N1_PATCH", n1ctl.boot_environment(False))
        with self.assertRaises(SystemExit):
            n1ctl.run_emulator(None, unpatched=True, gcall="old")

    def test_boot(self):
        st = self.parse(BOOT)
        self.assertFalse(st["initdone"])
        self.assertTrue(n1ctl.strict_metrics(st, True)["ok"])
        self.assertFalse(n1ctl.strict_metrics(st, False)["ok"])
        for missing in BOOT.splitlines():
            with self.subTest(missing=missing):
                st = self.parse(BOOT.replace(missing, ""))
                self.assertFalse(n1ctl.strict_metrics(st, True)["ok"])
        for marker in ("cm=0xdf", "rm=0xdf"):
            st = self.parse(BOOT.replace(marker, marker[:3] + "0xff"))
            self.assertFalse(n1ctl.strict_metrics(st, True)["ok"])
        for problem in ("N1V7M: fault", "CRASH PARK", "TX-RESP forced",
                        "RX-INJECT armed WQE", "n1-image: mismatch", "N1COR:"):
            self.assertFalse(n1ctl.strict_metrics(self.parse(BOOT + problem), True)["ok"])

    def test_consumption(self):
        st = self.parse(BOOT + FRAME)
        self.assertTrue(n1ctl.strict_metrics(st, True, 1)["ok"])
        self.assertFalse(n1ctl.strict_metrics(st, True, 2)["ok"])
        st = self.parse(BOOT + FRAME.replace("RX-REACT ridx 12->0", "RX-REACT ridx 1->2"))
        self.assertTrue(st["pipeline_counter"])
        self.assertFalse(n1ctl.strict_metrics(st, True, 1)["ok"])

    def test_lab_requires_station_verification(self):
        sta = STA.hex(":")
        # Adapt the known-good seq=17 fixture and both ICMP checksums to seq=1.
        request = ECHO.replace(bytes.fromhex("5ffd42010011"), bytes.fromhex("600d42010001"))
        answer = ANSWER.replace(bytes.fromhex("67fd42010011"), bytes.fromhex("680d42010001"))
        reply = bytes.fromhex("08020000") + STA + AP + AP + b"\0\0" + answer
        trace = [
            dict(event="connected"),
            dict(direction="tx", event="auth-response", sta=sta),
            dict(direction="tx", event="assoc-response", sta=sta),
            dict(direction="rx", event="icmp-echo-reply", sta=sta,
                 hex=uplink(request).hex()),
            dict(direction="tx", event="icmp-echo-reply", sta=sta, hex=reply.hex()),
        ]
        p = self.path / "ap.jsonl"
        p.write_text("".join(json.dumps(e) + "\n" for e in trace))
        log = (BOOT + FRAME + "n1-host: services ready TR/CR=1,2,3\n"
               "n1-data: WFTP TX TR24\nn1-data: WFRP RX TR12\n"
               "n1-host: ethernet RX token=1\n"
               "n1-sta: interface UP acknowledged\n"
               "n1-air: TX sent len=139 fc=08\nn1-sta: associated\n")
        self.assertFalse(n1ctl.lab_summary(self.parse(log), True, 0, p, 1)["ok"])
        wrong = log + "n1-sta: ICMP echo verified id=16897 seq=18\n"
        self.assertFalse(n1ctl.lab_summary(self.parse(wrong), True, 0, p, 1)["ok"])
        good = log + "n1-sta: ICMP echo verified id=16897 seq=1\n"
        st = self.parse(good)
        result = n1ctl.lab_summary(st, True, 0, p, 1)
        live = n1ctl.lab_summary(st, True, 0, p, None)
        self.assertTrue(live["continuous"] and live["ok"])
        self.assertEqual(live["pings_verified"], 1)
        self.assertFalse(n1ctl.lab_summary(self.parse(wrong), True, 0, p, None)["ok"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["verified_echoes"], [dict(id=16897, seq=1)])
        self.assertEqual(result["pings_verified"], 1)
        self.assertFalse(n1ctl.lab_summary(st, True, 0, p, 2)["ok"])
        self.assertEqual(result["echo_requests"], 1)
        self.assertEqual(result["echo_replies"], 1)
        self.assertFalse(n1ctl.lab_summary(st, True, 1, p, 1)["ok"])
        lost = self.parse(good + "n1-sta: RX cmd=0x80000003 token=0 seq=0 iface=0\n")
        self.assertFalse(n1ctl.lab_summary(lost, True, 0, p, 1)["ok"])
        for dropped in ("n1-air: RX drop len=10", "n1-air: TX drop ring=3",
                        "n1-air: disconnected (discard rx=1 tx=0 partial=0)",
                        "n1-data: WFTP completion token=4 sent=0"):
            self.assertFalse(n1ctl.lab_summary(self.parse(good + dropped), True, 0, p, 1)["ok"])
        self.assertFalse(n1ctl.lab_summary(st, True, 0, p, 1, True)["ok"])
        # Reverse the addresses, keeping each IPv4 checksum intact.
        challenge = reply[:24] + ECHO[:20] + ECHO[24:28] + ECHO[20:24] + ECHO[28:]
        reverse = uplink(ANSWER[:20] + ANSWER[24:28] + ANSWER[20:24] + ANSWER[28:])
        trace += [dict(direction="tx", event="guest-echo-request", sta=sta,
                       hex=challenge.hex()),
                  dict(direction="rx", event="guest-echo-verified", sta=sta,
                       hex=reverse.hex())]
        p.write_text("".join(json.dumps(e) + "\n" for e in trace))
        self.assertFalse(n1ctl.lab_summary(st, True, 0, p, 1, True)["ok"])
        proof = ("n1-sta: firmware accepted IPv4 address\n"
                 "n1-sta: firmware accepted offload request\n"
                 "n1-air: WFRP offload CR0 link=2 Ethernet bytes=121\n"
                 "n1-air: UMAC Ethernet TX ring=3 token=13 bytes=121 mpdu=139 ethertype=0800\n"
                 "n1-wifi: TXCAP cell ring=3 tag=0x7900 buf=0x2003d9c0 len=0x79 token=0xd:\n")
        offloaded = self.parse(good + proof)
        self.assertTrue(n1ctl.lab_summary(offloaded, True, 0, p, 1, True)["ok"])
        for problem in [proof.replace("ring=3", "ring=4"), proof.replace("token=0xd", "token=0xc"),
                        *(proof.replace(line, "") for line in proof.splitlines())]:
            st_bad = self.parse(good + problem)
            self.assertFalse(n1ctl.lab_summary(st_bad, True, 0, p, 1, True)["ok"])
        # A valid-looking label cannot hide a bad ICMP checksum.
        trace[-1]["hex"] = (reverse[:54] + b"\0\0" + reverse[56:]).hex()
        p.write_text("".join(json.dumps(e) + "\n" for e in trace))
        self.assertFalse(n1ctl.lab_summary(offloaded, True, 0, p, 1, True)["ok"])
        del trace[-2:]
        trace[-1]["hex"] = (reply[:-1] + b"\0").hex()
        p.write_text("".join(json.dumps(e) + "\n" for e in trace))
        self.assertFalse(n1ctl.lab_summary(st, True, 0, p, 1)["ok"])


if __name__ == "__main__":
    unittest.main()

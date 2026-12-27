# Copyright (c) 2026 Vladislav Shevchenko

"""N1 packaging and CLI tests that run without firmware or QEMU."""

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import n1_wcl
import n1ctl
from n1_paths import ROOT, log_file, socket_directory


class ProfileTest(unittest.TestCase):
    def profile(self, *argv):
        args = n1ctl.parser().parse_args(argv)
        return n1_wcl.environment(args)

    def test_ap_identity_is_not_in_station_environment(self):
        sta, ap = self.profile("pair", "--channel", "48", "--ssid", "five",
                               "--bssid", "02:20:30:40:50:60", "--stats")
        self.assertEqual(sta, {"N1_WCL_SCAN": "1", "N1_WCL_5G": "1", "N1_WCL_STATS": "1"})
        self.assertEqual(ap["N1_AP_CHANNEL"], "48")
        self.assertEqual(ap["N1_AP_SSID"], "five")
        self.assertEqual(ap["N1_AP_BSSID"], "02:20:30:40:50:60")

    def test_scan_and_reconnect(self):
        sta, _ = self.profile("pair", "--pno", "wifi", "--country", "de",
                              "--reconnect", "1", "--down")
        self.assertEqual(sta["N1_WCL_COUNTRY"], "DE")
        self.assertEqual(sta["N1_STA_SSID"], "wifi")
        for key in ("PNO", "REJOIN", "DOWN"):
            self.assertEqual(sta["N1_WCL_" + key], "1")

    def test_offload_subsets(self):
        sta, ap = self.profile("pair", "--pings", "7", "--offloads", "arp,bonjour")
        self.assertEqual(sta["N1_OFFLOADS"], "9")
        self.assertEqual(ap["N1_AP_OFFLOADS"], "9")
        self.assertEqual(ap["N1_AP_CHALLENGE_AFTER"], "7")
        sta, _ = self.profile("lab", "--offloads", "--wowlan")
        self.assertEqual(sta["N1_OFFLOADS"], "15")
        self.assertEqual(sta["N1_WCL_POWER"], "1")

    def test_invalid_profiles_fail_before_boot(self):
        for argv in (("--ssid", "界" * 11), ("--match-ssid", ""),
                     ("--country", "USA"), ("--bssid", "ff:ff:ff:ff:ff:ff"),
                     ("--reconnect", "-1"), ("--continuous", "--stats"),
                     ("--offloads", "--down")):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                self.profile("pair", *argv)

    def test_socket_and_log_directories(self):
        with socket_directory() as tmp:
            with patch.dict(os.environ, {"N1_SOCKET_DIR": tmp, "N1_LOG_DIR": tmp}):
                self.assertEqual(Path(log_file("station.log")), Path(tmp) / "station.log")
                with socket_directory() as sockets:
                    self.assertEqual(Path(sockets).parent, Path(tmp))
                self.assertFalse(Path(sockets).exists())
            with patch.dict(os.environ, {"N1_SOCKET_DIR": str(Path(tmp) / "absent")}):
                with self.assertRaisesRegex(ValueError, "N1_SOCKET_DIR"), socket_directory():
                    self.fail("invalid socket directory accepted")


class FirmwareLayoutTest(unittest.TestCase):
    def test_segments_only_preserves_the_raw_payload(self):
        # Two synthetic segments separated by a large, unmapped gap.
        payload = bytearray(8 + 2 * 32 + 32)
        struct.pack_into("<II", payload, 0, 0x20008000, 0x100005)
        for i, address in enumerate((0x100000, 0x42000000)):
            struct.pack_into("<QIIII8s", payload, 8 + i * 32,
                             address, 4 * i, 4, 4, 0, b"fixture")
        struct.pack_into("<4sIII", payload, len(payload) - 32, b"fwsg", 1, 8, 2)
        header = bytearray(64)
        struct.pack_into("<8sII4sIII", header, 32, b"rkosftab", 1, 1,
                         b"aciw", 64, len(payload), 0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "sample.ftab").write_bytes(header + payload)
            subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "make-flat-fw.py"),
                            "sample.ftab", "--tag", "aciw", "--segments-only", "map.json"],
                           cwd=tmp, capture_output=True, check=True)
            result = json.loads((path / "map.json").read_text())
            self.assertEqual(result["reset_pc"], 0x100004)
            self.assertEqual(result["payload"], "map.bin")
            self.assertEqual((path / "map.bin").read_bytes(), payload)
            self.assertFalse((path / "aciw.flat").exists())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Unix MPDU integration tests for a locally built N1 QEMU.

Run from the project root with
    N1_TEST_QEMU=build/qemu-system-aarch64 python3 -B tools/test_n1_air.py -v

The RX test boots aciw. The separate TX test uses a *paused* qtest board,
so it verifies the transport and the completion peripherals only.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import unittest

from n1_ap import connect
from n1_paths import ROOT, socket_directory
from test_n1_ap import ECHO, PRESETS, recv_frame, uplink
from test_n1_support import FirmwareTest, QEMU


class AirTest(FirmwareTest):
    @contextmanager
    def board(self, paused):
        env = {k: v for k, v in os.environ.items() if not k.startswith("N1_")}
        env.update(N1_RKOS_BIOS="artifacts/rkos.flat", N1_UIC="1",
                   N1_GDMA="1", N1_HOST_ATTACH="1", N1_RX_NATIVE="1")
        with socket_directory() as tmp:
            self.path = Path(tmp)
            self.radio = str(self.path / "radio")
            self.qtest = str(self.path / "qtest")
            self.log = self.path / "qemu.log"
            cmd = [QEMU, "-M", "n1-wifi",
                   "-accel", "tcg,thread=single", "-m", "32M", "-bios",
                   "artifacts/aciw-segments.json", "-nic", "none", "-display",
                   "none", "-serial", "none", "-no-reboot", "-d", "unimp",
                   "-D", str(self.log), "-chardev",
                   f"socket,id=n1-air,path={self.radio},server=on,wait=off"]
            if paused:
                cmd += ["-S", "-qtest", f"unix:{self.qtest},server=on,wait=off",
                        "-qtest-log", os.devnull]
            else:
                env.update(N1_UNPATCHED="1", N1_IPC_PEER="1", N1_MSWP="1",
                           N1_OS_TICK="1", N1_ROM_QUEUES="1",
                           N1_LMAC="1", N1_HOST_SERVICES="1")
            with (self.path / "qemu.err").open("w+") as err, \
                    subprocess.Popen(cmd, env=env, cwd=ROOT,
                                     stdout=err, stderr=err) as qemu:
                try:
                    yield
                finally:
                    if qemu.poll() is not None:
                        err.seek(0)
                        self.fail(f"QEMU terminated early: {err.read()[-1000:]}")
                    qemu.terminate()
                    try:
                        qemu.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        qemu.kill()
                        qemu.wait()

    def test_native_beacon_rx(self):
        # A live guest with 12 native buffers and a depth-13 RX ring. A
        # multi-wrap run requires actual replenishment by the UMAC.
        with self.board(paused=False):
            subprocess.run([sys.executable, "-B", "tools/n1_ap.py", "--socket",
                            self.radio, "--duration", "12"], cwd=ROOT,
                           check=True, timeout=23, stdout=subprocess.DEVNULL)
            time.sleep(0.3)  # let the last in-flight RX complete
            log = self.log.read_text(errors="replace")
            self.assertIn("N1_UNPATCHED active", log)
            self.assertIn("stage=0x64", log)
            self.assertIn("n1-host: attached", log)
            self.assertIn("initial-handout=0", log)
            self.assertNotRegex(log, "N1V7M: fault|CRASH PARK|RX-INJECT armed WQE"
                                "|TX-RESP forced|N1COR:|RX-INJECT trig")
            frames = re.findall(r"RX-INJECT #\d+ len=60 .*? wqe#(\d+)", log)
            self.assertGreaterEqual(len(frames), 26)
            self.assertGreaterEqual(log.count("RX-REACT ridx 12->0"), 2)
            self.assertEqual(log.count("NATIVE path"), len(frames))
            self.assertEqual(log.count("RX-REACT ridx "), len(frames))
            self.assertGreaterEqual(log.count("n1-air: free-ring"), len(frames))
            print(f"\nUMAC consumed {len(frames)} beacons on "
                  f"{len(set(frames))} firmware-posted WQEs")

    def test_paused_tx_peripheral(self):
        # Device-only fixture. No station or firmware code is executing.
        with self.board(paused=True), connect(self.qtest, 4) as test, \
                connect(self.radio, 4) as radio:
            test.settimeout(2)
            radio.settimeout(2)
            with test.makefile("rwb", buffering=0) as stream:
                def request(command):
                    stream.write((command + "\n").encode())
                    result = stream.readline().decode().strip()
                    self.assertTrue(result.startswith("OK"), result)
                    return result[3:]

                def write(addr, data):
                    request(f"write {addr:#x} {len(data):#x} 0x{data.hex()}")

                def read(addr, size):
                    return bytes.fromhex(request(f"read {addr:#x} {size:#x}")[2:])

                def publish(slot, frame):
                    cell = bytearray(32)
                    struct.pack_into("<II", cell, 0, len(frame) << 8, 0x4343bf80)
                    cell[12] = 5  # TX descriptor identifier
                    cell[23] = 16  # valid
                    write(0x2003bf80, frame)
                    write(0x403cb0 + slot * 32, cell)
                    write(0x2003a66a, struct.pack("<H", slot + 1))
                    request(f"writew 0x43c3c222 {slot + 1}")

                # TR1 and CR1. Publish across a CR1 wrap, tracing full MPDUs
                # over AF_UNIX, including bytes beyond TXCAP's 64-byte log.
                write(0x2003a82c, struct.pack("<IIHH", 0x10111, 0x403cb0, 32, 9))
                write(0x2003a65c, struct.pack("<IIHH", 0x1010f, 0x403340, 32, 33))
                write(0x2003a814, struct.pack("<H", 32))
                write(0x2003a818, struct.pack("<H", 32))
                probe = PRESETS["probe-req"]()
                padded = probe[:24] + bytes(4) + probe[24:]
                ordered = b"\x40\x80" + padded[2:]
                frames = (uplink(ECHO), uplink(ECHO, qos=True))
                cases = [(f, f) for f in frames] + [(padded, probe), (ordered, ordered)]
                qos_null = b"\xc8\x01" + frames[1][2:26]
                htc_null = b"\xc8\x81" + qos_null[2:] + bytes.fromhex("47900000")
                cases.extend([(qos_null + bytes(4), qos_null), (htc_null, htc_null)])
                null = b"\x48" + uplink(b"")[1:]
                cases.append((null + bytes(4), null))
                for index, (descriptor, frame) in enumerate(cases):
                    publish(index, descriptor)
                    self.assertEqual(recv_frame(radio), frame)
                    deadline = time.monotonic() + 1
                    expected = struct.pack("<H", index)
                    while read(0x2003a814, 2) != expected:
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    cr1 = read(0x403340 + ((32 + index) % 33) * 32, 32)
                    self.assertEqual(cr1[2:6], struct.pack("<HH", 0x10f, 5))
                    self.assertEqual(cr1[9:11], b"\1\0")
                    seq = int.from_bytes(frame[22:24], "little") >> 4
                    self.assertEqual(cr1[12:16], struct.pack("<HH", 0, seq))
                    self.assertEqual(read(0x40000170, 4), b"\0\0\1\0")
                    # No backdoor advancement of either guest-owned cursor.
                    self.assertEqual(read(0x2003a818, 2), b"\x20\0")
                    self.assertEqual(read(0x2003a786, 2), b"\0\0")


if __name__ == "__main__":
    unittest.main()

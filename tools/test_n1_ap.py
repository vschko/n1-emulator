#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Local AP fixtures. These tests do not start QEMU or run N1 firmware."""

import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import unittest

import n1_ap
from n1_paths import socket_directory

TOOLS = Path(__file__).resolve().parent
PRESETS = runpy.run_path(str(TOOLS / "n1-frame-gen.py"))["PRESETS"]
AP = bytes.fromhex("001122334455")
STA = bytes.fromhex("aabbccddeeff")
OTHER = bytes.fromhex("020000000002")
BCAST = b"\xff" * 6
ARP_REQUEST = bytes.fromhex(
    "aaaa030000000806 0001080006040001 aabbccddeeff c0000202 000000000000 c0000201")
ARP_REPLY = bytes.fromhex(
    "aaaa030000000806 0001080006040002 001122334455 c0000201 aabbccddeeff c0000202")
# Complete IPv4 and ICMP checksums, an odd-sized payload longer than TXCAP's
# historical 64-byte log limit. Emitting a truncated reply will fail the test.
PAYLOAD = b"N1 echo" + bytes(range(72))
ECHO = bytes.fromhex("aaaa030000000800 4500006b123440004001a45ac0000202c0000201"
                     "08005ffd42010011") + PAYLOAD
ANSWER = bytes.fromhex("aaaa030000000800 4500006b123440004001a45ac0000201c0000202"
                       "000067fd42010011") + PAYLOAD


def uplink(body, dest=AP, sta=STA, qos=False):
    ctrl = b"\x88\x01" if qos else b"\x08\x01"
    return (ctrl + b"\x00\x00" + AP + sta + dest + b"\x30\x00"
            + (b"\x05\x00" if qos else b"") + body)


def wire(frame):
    return struct.pack("!I", len(frame)) + frame


def recv_frame(conn):
    def read(size):
        result = bytearray()
        while len(result) < size:
            chunk = conn.recv(size - len(result))
            if not chunk:
                raise EOFError
            result.extend(chunk)
        return bytes(result)

    size = struct.unpack("!I", read(4))[0]
    if not 0 < size <= 8192:
        raise ValueError(size)
    return read(size)


class AccessPointTest(unittest.TestCase):
    def setUp(self):
        self.ap = n1_ap.AccessPoint()

    def associate(self, mac=STA):
        auth = PRESETS["auth"]().replace(STA, mac)
        assoc = PRESETS["assoc-req"]().replace(STA, mac)
        event, frame = self.ap.receive(auth)
        self.assertEqual(event, "auth-response")
        self.assertEqual(frame[4:22], mac + AP + AP)
        self.assertEqual(frame[24:], bytes.fromhex("000002000000"))
        event, frame = self.ap.receive(assoc)
        self.assertEqual(event, "assoc-response")
        self.assertEqual(frame[4:22], mac + AP + AP)
        self.assertEqual(frame[24:28], b"\x01\x00\x00\x00")
        return struct.unpack_from("<H", frame, 28)[0]

    def test_discovery(self):
        beacon = self.ap.advertise()
        self.assertEqual(beacon[:2], b"\x80\x00")
        self.assertEqual(beacon[4:22], BCAST + AP + AP)
        self.assertEqual(beacon[32:36], bytes.fromhex("64000100"))
        self.assertIn(b"\x00\x07n1-test", beacon)
        self.assertIn(b"\x03\x01\x06", beacon)
        self.assertIn(bytes.fromhex("050400010000"), beacon)
        probe = PRESETS["probe-req"]()
        response = self.ap.receive(probe)[1]
        self.assertEqual(response[:2], b"\x50\x00")
        self.assertEqual(response[4:22], STA + AP + AP)
        self.assertEqual(response[22:24], b"\x10\x00")
        self.assertEqual(response[32:], beacon[32:-6])
        for ssid in (b"n1-test", b"other"):
            directed = probe[:25] + bytes([len(ssid)]) + ssid + probe[26:]
            self.assertEqual(bool(self.ap.receive(directed)[1]), ssid == b"n1-test")
        self.assertIsNone(self.ap.receive(probe[:-1])[1])

    def test_station_state(self):
        self.assertIsNone(self.ap.receive(uplink(ECHO))[1])
        event, refusal = self.ap.receive(PRESETS["assoc-req"]())
        self.assertEqual(event, "assoc-reject")
        self.assertEqual(refusal[26:28], b"\x09\0")
        self.assertEqual(self.associate(), 0xc001)
        self.assertEqual(self.associate(OTHER), 0xc002)
        event, reassoc = self.ap.receive(PRESETS["reassoc-req"]())
        self.assertEqual(event, "reassoc-response")
        self.assertEqual(reassoc[28:30], b"\x01\xc0")
        # These two generator presets are AP-to-station. Reverse RA and TA.
        self.ap.receive(PRESETS["disassoc"]().replace(STA + AP, AP + STA))
        self.assertEqual(self.ap.stations, {STA: 0, OTHER: 2})
        self.assertIsNone(self.ap.receive(uplink(ECHO))[1])
        self.assertIsNotNone(self.ap.receive(uplink(ECHO, sta=OTHER))[1])
        self.ap.receive(PRESETS["assoc-req"]())
        self.assertEqual(self.ap.stations[STA], 1)
        self.ap.receive(PRESETS["deauth"]().replace(STA + AP, AP + STA))
        self.assertEqual(self.ap.stations, {OTHER: 2})

    def test_filters(self):
        self.assertIsNone(self.ap.receive(PRESETS["auth"]()[:24])[1])
        self.assertIsNone(self.ap.receive(PRESETS["auth"]().replace(AP, OTHER))[1])
        self.assertEqual(self.ap.receive(PRESETS["sae-commit"]())[0], "auth-reject")
        self.assertEqual(self.ap.stations, {})
        self.ap.receive(PRESETS["auth"]())
        wrong = PRESETS["assoc-req"]().replace(b"n1-test", b"another")
        self.assertEqual(self.ap.receive(wrong)[0], "assoc-reject")
        self.assertEqual(self.ap.stations, {STA: 0})
        self.assertIsNone(self.ap.receive(uplink(ARP_REQUEST, BCAST))[1])

    def test_arp(self):
        self.associate()
        event, answer = self.ap.receive(uplink(ARP_REQUEST, BCAST))
        self.assertEqual(event, "arp-reply")
        self.assertEqual(answer[:2], b"\x08\x02")
        self.assertEqual(answer[4:22], STA + AP + AP)
        self.assertEqual(answer[24:], ARP_REPLY)
        for invalid in (ARP_REQUEST[:-1], ARP_REQUEST.replace(STA, OTHER),
                        ARP_REQUEST[:-1] + b"\x0a"):
            self.assertIsNone(self.ap.receive(uplink(invalid, BCAST))[1])

    def test_null_data_keepalive(self):
        frame = b"\x48" + uplink(b"")[1:]
        self.assertEqual(self.ap.receive(frame)[0], "ignore-unassociated")
        self.associate()
        self.assertEqual(self.ap.receive(frame), ("null-data", None))
        self.assertEqual(self.ap.receive(frame + bytes(4))[0], "ignore-null")

    def test_icmp(self):
        self.associate()
        for qos in (False, True):
            event, answer = self.ap.receive(uplink(ECHO + b"padding", qos=qos))
            self.assertEqual(event, "icmp-echo-reply")
            self.assertEqual(answer[:2], b"\x08\x02")
            self.assertEqual(answer[4:22], STA + AP + AP)
            self.assertEqual(answer[24:], ANSWER)
        for bad in (ECHO[:-1], ECHO[:-1] + b"\0",
                    ECHO.replace(b"\xa4\x5a", b"\0\0"), ANSWER):
            self.assertIsNone(self.ap.receive(uplink(bad))[1])
        self.assertIsNone(self.ap.receive(uplink(ECHO, dest=OTHER))[1])
        downlink = b"\x08\x02" + uplink(ECHO)[2:]
        self.assertIsNone(self.ap.receive(downlink)[1])

    def test_guest_echo_requires_fresh_reply(self):
        self.ap = n1_ap.AccessPoint(guest_echo_after=17)
        self.associate()
        self.assertEqual(self.ap.receive(uplink(ECHO))[0], "icmp-echo-reply")
        due = self.ap.guest_due
        self.assertIsNone(self.ap.guest_request(due - 0.1))
        challenge = self.ap.guest_request(due)
        self.assertIsNone(self.ap.guest_request(due + 2))
        self.assertEqual(challenge[4:22], STA + AP + AP)
        self.assertEqual(challenge[24:32], n1_ap.IPV4)
        self.assertEqual(challenge[44:52], bytes.fromhex("c0000201c0000202"))
        self.assertEqual(challenge[52:54], b"\x08\0")
        self.assertEqual(len(challenge), 92)
        self.assertEqual(n1_ap.checksum(challenge[32:52]), 0)
        self.assertEqual(n1_ap.checksum(challenge[52:]), 0)

        def response(probe):
            msg = bytearray(bytes(4) + probe)
            struct.pack_into("!H", msg, 2, n1_ap.checksum(msg))
            # Swapping IPv4 addresses leaves the checksum unchanged.
            return uplink(challenge[24:44] + challenge[48:52]
                          + challenge[44:48] + msg)

        probe = challenge[56:]
        for pos in (0, 3, 19):
            wrong = bytearray(probe)
            wrong[pos] ^= 1
            self.assertEqual(self.ap.receive(response(wrong))[0], "guest-echo-mismatch")
        valid = response(probe)
        damaged = valid[:-1] + bytes([valid[-1] ^ 1])
        self.assertEqual(self.ap.receive(damaged)[0], "ignore-icmp")
        self.assertEqual(self.ap.receive(valid), ("guest-echo-verified", None))
        self.assertEqual(self.ap.receive(valid), ("ignore-icmp", None))


class StreamTest(unittest.TestCase):
    def test_bad_record(self):
        for bad in (b"\0", struct.pack("!I", 8193), bytes(4), wire(b"abc")[:-1]):
            server, client = socket.socketpair()
            with server, client:
                server.sendall(bad)
                server.shutdown(socket.SHUT_WR)
                with self.assertRaises(ValueError):
                    n1_ap.serve(client, n1_ap.AccessPoint(), None, False, 0.5)

    def test_cli(self):
        with socket_directory() as tmp, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            addr = str(Path(tmp) / "radio")
            pcap = Path(tmp) / "radio.pcap"
            server.bind(addr)
            server.listen(1)
            server.settimeout(3)
            cmd = [sys.executable, "-B", str(TOOLS / "n1_ap.py"), "--socket",
                   addr, "--beacon-tu", "50", "--pcap", str(pcap),
                   "--duration", "5", "--trace-hex"]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) as child:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(3)
                    self.assertEqual(recv_frame(conn)[0], 0x80)
                    # Split one header, then coalesce the remaining requests.
                    requests = (PRESETS["probe-req"](), PRESETS["auth"](),
                                PRESETS["assoc-req"](), uplink(ARP_REQUEST, BCAST),
                                uplink(ECHO, qos=True))
                    stream = b"".join(map(wire, requests))
                    conn.sendall(stream[:2])
                    self.assertEqual(recv_frame(conn)[0], 0x80)
                    conn.sendall(stream[2:])
                    replies = []
                    while len(replies) < len(requests):
                        response = recv_frame(conn)
                        if response[0] != 0x80:
                            replies.append(response)
                    self.assertEqual([r[0] for r in replies], [80, 176, 16, 8, 8])
                    self.assertEqual(replies[-2][24:], ARP_REPLY)
                    self.assertEqual(replies[-1][24:], ANSWER)
                out, err = child.communicate(timeout=3)
                self.assertEqual(child.returncode, 0, err)
            events = [json.loads(line) for line in out.splitlines()]
            self.assertEqual(events[0]["event"], "connected")
            self.assertEqual([e["event"] for e in events
                              if e.get("direction") == "tx" and e["event"] != "beacon"],
                             ["probe-response", "auth-response", "assoc-response",
                              "arp-reply", "icmp-echo-reply"])
            data = pcap.read_bytes()
            self.assertEqual(struct.unpack_from("<I", data, 20)[0], 105)
            pos = 24
            for e in events[1:]:
                size, original = struct.unpack_from("<II", data, pos + 8)
                self.assertEqual(size, original)
                pos += 16
                self.assertEqual(data[pos:pos + size].hex(), e["hex"])
                pos += size
            self.assertEqual(pos, len(data))


if __name__ == "__main__":
    unittest.main()

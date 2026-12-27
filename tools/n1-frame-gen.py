#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""802.11 frame generator for the N1 emulator injection harness.

Emits hex frames for receive-path testing: management (beacon/probe/assoc/auth/deauth/
action), data (QoS/A-MSDU/EAPOL), control (RTS/CTS/ACK/BlockAck), with
plausible radiotap-free MAC headers and mutable IE blobs.  The output is
consumed by the emulator's host-slot injector once the WFL channel is up.

Usage:
  n1-frame-gen.py [--seed N] [--count N] [--types mgmt,data,ctl] [--hex]
                  [--vary] [--mlme-friendly] [--mutate N] frame-spec...

Frame spec: one of the named presets below or raw hex (prefixed 0x /
plain hex string), optionally mutated.

--mlme-friendly: draw from a curated pool of frames that maximally
  provoke MLME processing in the N1 firmware — probe-req / beacon with
  fully valid SSID/rates/DS IEs, auth requests (open + SAE), assoc /
  reassoc requests, deauth / disassoc (unicast + broadcast), and
  action frames (ADDBA, spectrum mgmt, SA query, vendor).  Header
  fields are always valid; only body parameters (seq, reason, SSID,
  category) vary per draw.

--mutate N: after building a frame, flip exactly N random bytes in
  the body (after the 802.11 MAC header — header length is derived
  from the frame control, so the frame stays routable while the
  payload is mangled).  Controlled mutation for triage:
  a run that fails with --mutate N pinpoints the payload, not the
  header.  Can combine with --vary.

Determinism: one seed = one exact set of frames (same argv + seed
always prints identical output; every random draw comes from a single
random.Random(seed) in a fixed order; mgmt/data sequence numbers are
drawn from a seed-derived counter that increments per emitted frame).

Standard layout (v1.0-dm): every preset emits a standard-conformant
802.11 MPDU header — FC version bits = 0 with type in bits 2-3,
Duration/ID present at offset 2, seq/frag at offset 22 (mgmt/data
only, frag always 0), QoS Control exactly 2 bytes, 4-address headers
30 bytes, BAR/BA control frames 20 bytes (RA+TA, no addr3), FCS
omitted (added by the injector lane).

Presets:
  beacon, probe-req, probe-resp, auth, assoc-req, deauth, action,
  qos-data, qos-null, eapol-m4, amsdu-2, rts, cts, ack, blockack-req
  (v2 valid-frame suite) assoc-resp, reassoc-req, reassoc-resp,
  disassoc, beacon-fullies, probe-req-wildcard, atim, auth-open-fail,
  sae-commit, sae-confirm, action-addba-req, action-addba-resp,
  action-delba, action-tpc-report, action-chan-switch, action-sa-query,
  mgmt-4addr, ps-poll, cf-end, cf-end-ack, blockack-req-basic,
  blockack-req-mtid, blockack-basic, blockack-compressed, null-data,
  qos-data-4addr, eapol-m1, eapol-m2, eapol-m3, amsdu-3, llc-data,
  qos-null-noack, ccmp-mgmt
"""

import argparse
import os
import random
import struct
import sys

BROADCAST = b"\xff" * 6
AP_MAC = b"\x00\x11\x22\x33\x44\x55"
STA_MAC = b"\xaa\xbb\xcc\xdd\xee\xff"


def fc(frame_type: int, subtype: int, flags: int = 0, to_ds: int = 0,
       from_ds: int = 0) -> bytes:
    """Frame Control, 2 bytes LE, standard bit layout (v1.0-dm fix):
    byte0 = version(=0, bits 0-1) | type(bits 2-3) | subtype(bits 4-7);
    byte1 = toDS(8) | fromDS(9) | moreFrag(10) | retry(11) | pwrMgt(12)
            | moreData(13) | protected(14) | order(15)  [via flags]."""
    v = ((subtype & 0xf) << 4) | ((frame_type & 0x3) << 2) \
        | (to_ds << 8) | (from_ds << 9) | flags
    return struct.pack("<H", v)


def seq(seqno: int, frag: int = 0) -> bytes:
    return struct.pack("<H", (seqno << 4) | frag)


_SEQ = [0x1]          # seed-derived sequence-number counter (v1.0-dm)


def next_seq() -> bytes:
    """Next Sequence Control from the counter (12-bit, wraps; frag=0)."""
    v = _SEQ[0] & 0xfff
    _SEQ[0] = (_SEQ[0] + 1) & 0xfff
    return seq(v, 0)


def addr3_hdr(fctrl: bytes, addr1: bytes, addr2: bytes, addr3: bytes,
              seqctrl: bytes = None, dur: int = 0) -> bytes:
    """Standard 3-address header, 24 bytes: FC + Duration/ID + A1..A3 + Seq."""
    if seqctrl is None:
        seqctrl = next_seq()
    return fctrl + struct.pack("<H", dur) + addr1 + addr2 + addr3 + seqctrl


def qoshdr(tid: int = 0, flags: int = 0) -> bytes:
    """QoS Control, exactly 2 bytes: TID/policy byte + TXOP byte."""
    return bytes([tid | (flags & 0xf0), 0])


def addr4_hdr(fctrl: bytes, addr1: bytes, addr2: bytes, addr3: bytes,
              addr4: bytes, seqctrl: bytes = None, dur: int = 0) -> bytes:
    """4-address (WDS) header, 30 bytes: FC + Duration/ID + A1..A3 + Seq + A4."""
    if seqctrl is None:
        seqctrl = next_seq()
    return (fctrl + struct.pack("<H", dur) + addr1 + addr2 + addr3
            + seqctrl + addr4)


def ie(eid: int, payload: bytes) -> bytes:
    return bytes([eid, len(payload)]) + payload


PRESETS = {
    "beacon": lambda: (
        addr3_hdr(fc(0, 8), BROADCAST, AP_MAC, AP_MAC)
        + b"\x00\x00\x00\x00\x00\x00\x00\x00"      # timestamp
        + struct.pack("<H", 100)                     # beacon interval
        + struct.pack("<H", 0x0431)                  # capability
        + ie(0, b"n1-test")                          # SSID
        + ie(1, b"\x82\x84\x8b\x96")                 # rates
        + ie(3, b"\x06")                             # DS param
        + ie(221, b"\x00\x11\x22 test-vs")
    ),
    "probe-req": lambda: (
        addr3_hdr(fc(0, 4), BROADCAST, STA_MAC, BROADCAST)
        + ie(0, b"") + ie(1, b"\x82\x84\x8b\x96")
    ),
    "probe-resp": lambda: (
        addr3_hdr(fc(0, 5), BROADCAST, AP_MAC, AP_MAC)
        + b"\x00" * 8 + struct.pack("<H", 100) + struct.pack("<H", 0x0431)
        + ie(0, b"n1-test") + ie(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
    ),
    "auth": lambda: (
        addr3_hdr(fc(0, 11), AP_MAC, STA_MAC, AP_MAC)
        + struct.pack("<HHH", 0, 1, 0)               # alg, seq, status
    ),
    "assoc-req": lambda: (
        addr3_hdr(fc(0, 0), AP_MAC, STA_MAC, AP_MAC)
        + struct.pack("<H", 0x0431)                  # capability
        + struct.pack("<H", 30)                      # listen interval
        + ie(0, b"n1-test") + ie(1, b"\x82\x84\x8b\x96")
    ),
    "deauth": lambda: (
        addr3_hdr(fc(0, 12), STA_MAC, AP_MAC, AP_MAC)
        + struct.pack("<H", 7)                       # reason: class3
    ),
    "action": lambda: (
        addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, AP_MAC)
        + bytes([127, 0])                            # vendor category
        + b"\x00\x11\x22payload"
    ),
    "qos-data": lambda: (
        addr3_hdr(fc(2, 8, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x123))
        + qoshdr(tid=5) + b"\xaa" * 32
    ),
    "qos-null": lambda: (
        addr3_hdr(fc(2, 12, to_ds=1), AP_MAC, STA_MAC, AP_MAC)
        + qoshdr(tid=0)
    ),
    "eapol-m4": lambda: (
        addr3_hdr(fc(2, 8, to_ds=1), AP_MAC, STA_MAC, AP_MAC)
        + qoshdr(tid=7)
        + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"        # LLC/SNAP EAPOL
        + b"\x02\x03\x00\x5f"                        # EAPOL key, v3
        + b"\x00" * 0x5f
    ),
    "amsdu-2": lambda: (
        addr3_hdr(fc(2, 8, to_ds=1, from_ds=0), AP_MAC, STA_MAC, AP_MAC,
                  seq(0x321))
        + qoshdr(tid=3, flags=0x80)                  # A-MSDU present
        + AP_MAC + AP_MAC + struct.pack(">H", 16) + b"\x11" * 16
        + STA_MAC + STA_MAC + struct.pack(">H", 8) + b"\x22" * 8
    ),
    # v1.0-dm: control frames carry Duration/ID right after the FC
    # (standard layout); BAR/BA have exactly RA+TA (20-byte header).
    "rts": lambda: fc(1, 11) + struct.pack("<H", 500) + AP_MAC + STA_MAC,
    "cts": lambda: fc(1, 12) + struct.pack("<H", 500) + AP_MAC,
    "ack": lambda: fc(1, 13) + struct.pack("<H", 0) + STA_MAC,
    "blockack-req": lambda: (
        fc(1, 8) + struct.pack("<H", 500) + AP_MAC + STA_MAC
        + struct.pack("<H", 0x1005)                  # BAR control: compressed, tid 1
        + struct.pack("<H", 0x0000)                  # start seq
    ),

    # ---- v2: valid-frame selftest suite (every frame standard-conformant,
    # ---- deterministic, FCS omitted like all presets above).

    "assoc-resp": lambda: (
        addr3_hdr(fc(0, 1), STA_MAC, AP_MAC, AP_MAC, seq(0x0b))
        + struct.pack("<H", 0x0431)                  # capability
        + struct.pack("<H", 0)                       # status: success
        + struct.pack("<H", 0xC001)                  # AID 1 (bits 14-15 set)
        + ie(1, b"\x82\x84\x8b\x96")                 # rates
        + ie(50, b"\x0c\x12\x18\x24")                # ext rates
        + ie(48, b"\x01\x00\x00\x0f\xac\x04" + b"\x00" * 26)  # RSN
    ),
    "reassoc-req": lambda: (
        addr3_hdr(fc(0, 2), AP_MAC, STA_MAC, AP_MAC, seq(0x0c))
        + struct.pack("<H", 0x0431)                  # capability
        + struct.pack("<H", 30)                      # listen interval
        + AP_MAC                                     # current AP
        + ie(0, b"n1-test") + ie(1, b"\x82\x84\x8b\x96")
    ),
    "reassoc-resp": lambda: (
        addr3_hdr(fc(0, 3), STA_MAC, AP_MAC, AP_MAC, seq(0x0d))
        + struct.pack("<H", 0x0431) + struct.pack("<H", 0)
        + struct.pack("<H", 0xC002)                  # AID 2
        + ie(1, b"\x82\x84\x8b\x96") + ie(50, b"\x0c\x12\x18\x24")
    ),
    "disassoc": lambda: (
        addr3_hdr(fc(0, 10), STA_MAC, AP_MAC, AP_MAC, seq(0x0e))
        + struct.pack("<H", 3)                       # reason: STA leaving
    ),
    "beacon-fullies": lambda: (
        addr3_hdr(fc(0, 8), BROADCAST, AP_MAC, AP_MAC)
        + b"\x00" * 8                                # timestamp
        + struct.pack("<H", 100) + struct.pack("<H", 0x0431)
        + ie(0, b"n1-test")                          # SSID
        + ie(1, b"\x82\x84\x8b\x96")                 # rates
        + ie(3, b"\x06")                             # DS param
        + ie(5, b"\x01\x02\x00\x00")                 # TIM (dtim 1/2)
        + ie(45, _HT_CAP)                            # HT capabilities
        + ie(61, _HT_OP)                             # HT operation
        + ie(191, _VHT_CAP)                          # VHT capabilities
        + ie(192, _VHT_OP)                           # VHT operation
        + ie(221, _WMM_IE)                           # WMM params
    ),
    "probe-req-wildcard": lambda: (
        addr3_hdr(fc(0, 4), BROADCAST, STA_MAC, BROADCAST, seq(0x21))
        + ie(0, b"")                                 # wildcard SSID
        + ie(1, b"\x82\x84\x8b\x96")
        + ie(50, b"\x0c\x12\x18\x24")
        + ie(127, b"\x10\x2a\x00\x00")               # extended capabilities
        + ie(221, b"\x00\x50\xf2\x04\x10\x4a\x00\x10"
                  b"\x3a\x00\x01\x00")               # WSC: version, req type
    ),
    "atim": lambda: (
        addr3_hdr(fc(0, 9), STA_MAC, STA_MAC, AP_MAC, seq(0x31))
        # announcement traffic indication: no body (IBSS unicast)
    ),
    "auth-open-fail": lambda: (
        addr3_hdr(fc(0, 11), STA_MAC, AP_MAC, AP_MAC, seq(0x41))
        + struct.pack("<HHH", 0, 2, 1)               # open, seq 2, status 1
    ),
    "sae-commit": lambda: (
        addr3_hdr(fc(0, 11), AP_MAC, STA_MAC, AP_MAC, seq(0x42))
        + struct.pack("<HHH", 3, 1, 0)               # SAE, seq 1, success
        + struct.pack("<H", 19)                      # group: P-256
        + _SAE_SCALAR                               # finite-field scalar
        + _P256_GX + _P256_GY                       # commit element (on-curve)
    ),
    "sae-confirm": lambda: (
        addr3_hdr(fc(0, 11), AP_MAC, STA_MAC, AP_MAC, seq(0x43))
        + struct.pack("<HHH", 3, 2, 0)               # SAE, seq 2, success
        + struct.pack("<H", 1)                       # send-confirm counter
        + b"\x5a" * 32                               # confirm token
    ),
    "action-addba-req": lambda: (
        addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, AP_MAC, seq(0x51))
        + bytes([3, 0, 1])                           # BA cat, ADDBA req, token
        + struct.pack("<HHH", 0x1002, 64, 0x0040)    # params/timeout/SSN
    ),
    "action-addba-resp": lambda: (
        addr3_hdr(fc(0, 13), STA_MAC, AP_MAC, AP_MAC, seq(0x52))
        + bytes([3, 1, 1])                           # BA cat, ADDBA resp, token
        + struct.pack("<HHH", 0, 64, 0x1002)         # status/timeout/params
    ),
    "action-delba": lambda: (
        addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, AP_MAC, seq(0x53))
        + bytes([3, 2])                              # BA cat, DELBA
        + struct.pack("<HH", 0x0800, 36)             # initiator, tid 0
    ),
    "action-tpc-report": lambda: (
        addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, AP_MAC, seq(0x54))
        + bytes([1, 3])                              # spectrum, TPC report
        + ie(35, bytes([20, 5]))                     # tx power, link margin
    ),
    "action-chan-switch": lambda: (
        addr3_hdr(fc(0, 13), BROADCAST, AP_MAC, BROADCAST, seq(0x55))
        + bytes([1, 4])                              # spectrum, CSA
        + ie(37, bytes([1, 11, 3]))                  # mode, new ch 11, count
    ),
    "action-sa-query": lambda: (
        addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, AP_MAC, seq(0x56))
        + bytes([8, 0]) + struct.pack("<H", 0x1234)  # SA query req, id
    ),
    "mgmt-4addr": lambda: (
        # WDS deauth: 4-address management (accepted only if the RX parser
        # takes the FromDS+ToDS management path)
        addr4_hdr(fc(0, 12, to_ds=1, from_ds=1),
                  AP_MAC, STA_MAC, AP_MAC, STA_MAC, seq(0x57))
        + struct.pack("<H", 7)
    ),
    "ps-poll": lambda: (
        # already standard: FC + AID(B14-15 set) + BSSID + TA, 16 bytes
        fc(1, 10) + struct.pack("<H", 0xC003)        # AID 3 (bits 14-15 set)
        + AP_MAC + STA_MAC                           # BSSID, TA
    ),
    "cf-end": lambda: (
        fc(1, 14) + struct.pack("<H", 0)
        + BROADCAST + AP_MAC                         # RA, BSSID
    ),
    "cf-end-ack": lambda: (
        fc(1, 15) + struct.pack("<H", 0)
        + BROADCAST + AP_MAC
    ),
    "blockack-req-basic": lambda: (
        fc(1, 8) + struct.pack("<H", 500) + AP_MAC + STA_MAC
        + struct.pack("<H", 0x0001)                  # basic BAR, tid 0, immediate
        + struct.pack("<H", 0x0080)
    ),
    "blockack-req-mtid": lambda: (
        # multi-TID BAR: BA type B13 set; per-TID fields are ONE u16
        # each (B0-11 = seq<<4, B12-15 = tid), no separate SSN field
        fc(1, 8) + struct.pack("<H", 500) + AP_MAC + STA_MAC
        + struct.pack("<H", 0x2001)                  # multi-TID BAR, immediate
        + struct.pack("<H", 0x0050)                  # per-TID: tid 0, seq 5
        + struct.pack("<H", 0x0062)                  # per-TID: tid 2, seq 6
    ),
    "blockack-basic": lambda: (
        fc(1, 9) + struct.pack("<H", 500) + STA_MAC + AP_MAC
        + struct.pack("<H", 0x0001)                  # BA control: basic
        + struct.pack("<H", 0x0080)                  # starting seq 8
        + b"\x00\x01" * 64                           # 128-byte bitmap
    ),
    "blockack-compressed": lambda: (
        fc(1, 9) + struct.pack("<H", 500) + STA_MAC + AP_MAC
        + struct.pack("<H", 0x1005)                  # compressed, tid 1
        + struct.pack("<H", 0x0090)
        + b"\xff\xff\xff\xff\xff\xff\xff\xff"        # 64-bit bitmap
    ),
    "null-data": lambda: (
        addr3_hdr(fc(2, 4, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x61))
    ),
    "qos-data-4addr": lambda: (
        addr4_hdr(fc(2, 8, to_ds=1, from_ds=1),
                  AP_MAC, STA_MAC, AP_MAC, STA_MAC, seq(0x62))
        + qoshdr(tid=2) + b"\x33" * 24
    ),
    "eapol-m1": lambda: _eapol_key(0x008A, 1, bytes(range(1, 33))),
    "eapol-m2": lambda: _eapol_key(0x010A, 2, bytes(range(33, 65))),
    "eapol-m3": lambda: _eapol_key(0x13CA, 3, bytes(range(1, 33))),
    "amsdu-3": lambda: (
        addr3_hdr(fc(2, 8, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x63))
        + qoshdr(tid=4, flags=0x80)                  # A-MSDU present
        + AP_MAC + AP_MAC + struct.pack(">H", 12) + b"\x11" * 12
        + STA_MAC + STA_MAC + struct.pack(">H", 12) + b"\x22" * 12
        + AP_MAC + STA_MAC + struct.pack(">H", 12) + b"\x33" * 12
    ),
    "llc-data": lambda: (
        addr3_hdr(fc(2, 0, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x64))
        + b"\xaa\xaa\x03\x00\x00\x00\x08\x00"        # LLC/SNAP: IPv4
        + b"\x45\x00\x00\x28\x00\x00\x00\x00"
        + b"\x40\x11\x00\x00\xc0\xa8\x01\x02\xc0\xa8\x01\x01"
        + b"\x00" * 8                                # UDP hdr stub
    ),
    "qos-null-noack": lambda: (
        addr3_hdr(fc(2, 12, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x65))
        + qoshdr(tid=6, flags=0x20)                  # ack policy: no ack
    ),
    "ccmp-mgmt": lambda: (
        # protected management (action): valid CCMP header (PN + extIV +
        # key id 0), opaque 16-byte encrypted body, 8-byte MIC.  Must be
        # parsed and dropped gracefully, never crash the firmware.
        addr3_hdr(fc(0, 13, flags=0x4000), AP_MAC, STA_MAC, AP_MAC, seq(0x71))
        + b"\x00\x01\x80\x02\x03\x04\x05\x00"        # CCMP header (PN0-5)
        + bytes((i * 37 + 11) & 0xff for i in range(16))
        + bytes((i * 91 + 7) & 0xff for i in range(8))   # MIC
    ),

}


# ---- IE blobs shared by the v2 presets (all deterministic) ---------



_HT_CAP = (                                          # IE 45, 26 bytes
    struct.pack("<H", 0x002c)                        # info: 40MHz+SGI20
    + b"\x17"                                        # A-MPDU params
    + b"\xff" + b"\x00" * 15                         # MCS set: rx mcs 0-7
    + struct.pack("<H", 0)                           # extended caps
    + b"\x00" * 4                                    # tx beamforming
    + b"\x00"                                        # antenna sel
)
_HT_OP = (                                           # IE 61, 22 bytes
    b"\x06" + struct.pack("<H", 0x0001) + b"\x00" * 19
)
_VHT_CAP = (                                         # IE 191, 12 bytes
    struct.pack("<I", 0x33)                          # max MPDU 11454+LDPC
    + b"\x02\xff\x00\x00"                            # rx MCS map
    + b"\x02\xff\x00\x00"                            # tx MCS map
)
_VHT_OP = b"\x00\x06\x00\x00\x00"                    # IE 192, 5 bytes
_WMM_IE = (                                          # IE 221, 24 bytes
    b"\x00\x50\xf2\x02\x01\x01\x00\x00"              # OUI/type/sub/ver
    + b"\x03\x00\x00\x00" + b"\x27\x00\x00\x00"      # AC_BE, AC_BK
    + b"\x42\x00\x00\x00" + b"\x62\x00\x00\x00"      # AC_VI, AC_VO
)

# SAE group 19 (P-256): the commit element below is the curve generator
# point (a real on-curve point); the scalar is a fixed value < order.
_P256_GX = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f2"
                         "77037d812deb33a0f4a13945d898c296")
_P256_GY = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e16"
                         "2bce33576b315ececbb6406837bf51f5")
_SAE_SCALAR = bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                            "101112131415161718191a1b1c1d1e1f")


def _eapol_key(key_info: int, replay: int, nonce: bytes) -> bytes:
    """RSN 4-way-handshake EAPOL-Key frame (descriptor 2, no key data)."""
    body = (b"\x02"                                  # descriptor type: RSN
            + struct.pack(">H", key_info)            # key information
            + struct.pack(">H", 16)                  # key length
            + struct.pack(">Q", replay)              # replay counter
            + nonce                                  # 32-byte nonce
            + b"\x00" * 16                           # key IV
            + b"\x00" * 8                            # key RSC
            + b"\x00" * 16                           # key MIC
            + b"\x00" * 8                            # key ID
            + struct.pack(">H", 0))                  # key data length
    return (addr3_hdr(fc(2, 8, to_ds=1), AP_MAC, STA_MAC, AP_MAC, seq(0x45))
            + qoshdr(tid=7)
            + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"    # LLC/SNAP EAPOL
            + b"\x02\x03" + struct.pack(">H", len(body)) + body)


def mutate(buf: bytes, rnd: random.Random, intensity: int = 4) -> bytes:
    out = bytearray(buf)
    for _ in range(intensity):
        if not out:
            break
        op = rnd.randrange(3)
        pos = rnd.randrange(len(out))
        if op == 0:                                   # bit flip
            out[pos] ^= 1 << rnd.randrange(8)
        elif op == 1:                                 # byte replace
            out[pos] = rnd.randrange(256)
        else:                                         # length trim/extend
            if len(out) > 8 and rnd.random() < 0.5:
                del out[pos:]
            else:
                out[pos:pos] = bytes(rnd.randrange(256)
                                     for _ in range(rnd.randrange(1, 9)))
    return bytes(out)


def mac_header_len(buf: bytes) -> int:
    """802.11 MAC header length derived from the frame control."""
    if len(buf) < 2:
        return len(buf)
    fctrl = struct.unpack("<H", buf[:2])[0]
    ftype = (fctrl >> 2) & 0x3
    subtype = (fctrl >> 4) & 0xf
    tods, fromds = (fctrl >> 8) & 1, (fctrl >> 9) & 1
    order = (fctrl >> 15) & 0x1
    if ftype == 0x1:                                  # control
        if subtype == 0xb:                            # RTS
            n = 16
        elif subtype in (0xc, 0xd):                   # CTS / ACK
            n = 10
        elif subtype == 0x8:                          # BAR / BA
            n = 20
        else:
            n = 16
        return min(len(buf), n)
    n = 24
    if tods and fromds:                               # + addr4 (WDS)
        n += 6
    if ftype == 0x2 and subtype & 0x8:                # QoS data: + QoS ctrl
        n += 2
    if order:                                         # + HT control
        n += 4
    return min(len(buf), n)


def mutate(buf: bytes, rnd: random.Random, n: int) -> bytes:
    """Flip exactly n random body bytes (after the MAC header).

    Positions are distinct; values are replaced (not just xored) so a
    hit is always visible in the hex dump.  If the body is shorter
    than n, every body byte is changed once.
    """
    out = bytearray(buf)
    start = mac_header_len(buf)
    body = len(out) - start
    if body <= 0 or n <= 0:
        return bytes(out)
    n = min(n, body)
    for pos in rnd.sample(range(start, len(out)), n):
        out[pos] = rnd.randrange(256)
    return bytes(out)


# ---- MLME-friendly pool -------------------------------------------
# Every builder keeps a fully valid MAC header + IEs so the firmware
# actually routes the frame into MLME; the varied parts are seq
# numbers, reason codes, SSIDs, auth params, action categories.

SSIDS = [b"n1-test", b"Apple WiFi", b"test", b"", b"A" * 32, b"ok"]
RATES = [b"\x82\x84\x8b\x96", b"\x82\x84\x8b\x96\x0c\x12\x18\x24"]


def _mlme_probe_req(rnd: random.Random) -> bytes:
    return (addr3_hdr(fc(0, 4), BROADCAST, STA_MAC, BROADCAST, seq(rnd.randrange(4096)))
            + ie(0, rnd.choice(SSIDS)) + ie(1, rnd.choice(RATES))
            + ie(3, bytes([rnd.choice((1, 6, 11))])))


def _mlme_beacon(rnd: random.Random) -> bytes:
    return (addr3_hdr(fc(0, 8), BROADCAST, AP_MAC, AP_MAC)
            + bytes(rnd.randrange(256) for _ in range(8))  # timestamp
            + struct.pack("<H", rnd.choice((100, 20, 65535)))
            + struct.pack("<H", 0x0431)
            + ie(0, rnd.choice(SSIDS))
            + ie(1, rnd.choice(RATES))
            + ie(3, bytes([rnd.choice((1, 6, 11))]))
            + ie(5, b"\x00\x01\x00\x00" + bytes(rnd.randrange(256) for _ in range(2)))
            + ie(221, b"\x00\x11\x22 test-vs"))


def _mlme_auth(rnd: random.Random) -> bytes:
    alg = rnd.choice((0, 1, 2, 3))                     # open/shared/SAE
    return (addr3_hdr(fc(0, 11), AP_MAC, STA_MAC, AP_MAC, seq(rnd.randrange(4096)))
            + struct.pack("<HHH", alg, rnd.choice((1, 2, 3)),
                          rnd.choice((0, 1, 9, 15, 65535))))


def _mlme_assoc(rnd: random.Random) -> bytes:
    sub = rnd.choice((0, 0, 2))                        # assoc / reassoc
    extra = struct.pack("<H", 0) if sub == 2 else b""
    return (addr3_hdr(fc(0, sub), AP_MAC, STA_MAC, AP_MAC, seq(rnd.randrange(4096)))
            + struct.pack("<H", 0x0431) + struct.pack("<H", 30) + extra
            + ie(0, rnd.choice(SSIDS)) + ie(1, rnd.choice(RATES))
            + ie(48, b"\x01\x00\x00\x0f\xac\x04" + bytes(rnd.randrange(256) for _ in range(26)))
            + ie(50, b"\x00\x01\x02\x03\x04\x05"))


def _mlme_deauth(rnd: random.Random) -> bytes:
    reason = rnd.choice((1, 2, 4, 5, 6, 7, 8, 15, 30, 34, 65535))
    dst = rnd.choice((STA_MAC, BROADCAST))             # uncast + broadcast
    sub = rnd.choice((12, 12, 10))                     # deauth / disassoc
    return (addr3_hdr(fc(0, sub), dst, AP_MAC, AP_MAC, seq(rnd.randrange(4096)))
            + struct.pack("<H", reason))


def _mlme_action(rnd: random.Random) -> bytes:
    cat = rnd.choice((1, 3, 4, 8, 10, 127, 244))
    if cat == 3:                                      # Block Ack: ADDBA req
        body = bytes([0, rnd.randrange(256)]) + struct.pack("<HHH", 0x1005, 0, 64)
    elif cat == 1:                                    # spectrum mgmt
        body = bytes([rnd.randrange(4), 0, 0, 0])
    elif cat == 8:                                    # SA query
        body = struct.pack("<H", rnd.randrange(65536))
    elif cat == 4:                                    # public
        body = bytes([rnd.randrange(16)]) + b"\x00\x11\x22"
    else:                                             # vendor (incl. 244)
        body = b"\x00\x11\x22" + bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 9)))
    return (addr3_hdr(fc(0, 13), AP_MAC, STA_MAC, BROADCAST, seq(rnd.randrange(4096)))
            + bytes([cat]) + body)


MLME_POOL = [
    _mlme_probe_req, _mlme_probe_req, _mlme_beacon, _mlme_beacon,
    _mlme_auth, _mlme_auth, _mlme_assoc, _mlme_deauth, _mlme_deauth,
    _mlme_action, _mlme_action,
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=1,
                    help="one seed = one exact frame set (default 1)")
    ap.add_argument("--count", type=int, default=1)
    ap.add_argument("--types", default="mgmt,data,ctl",
                    help="preset families to draw from")
    ap.add_argument("--vary", action="store_true",
                    help="draw varied preset frames")
    ap.add_argument("--mlme-friendly", action="store_true",
                    help="curated MLME-provoking pool (valid headers + "
                         "IEs, varied body params)")
    ap.add_argument("--mutate", type=int, default=0, metavar="N",
                    help="flip exactly N random body bytes (after the "
                         "MAC header) of every emitted frame")
    ap.add_argument("--mutate-bytes", type=int, default=4)
    ap.add_argument("--raw", action="store_true",
                    help="arguments are raw hex frames, not presets")
    ap.add_argument("frames", nargs="*", help="preset names or hex strings")
    args = ap.parse_args()

    # single PRNG, fixed draw order -> seed stability; the sequence
    # counter for mgmt/data headers also derives from the seed (v1.0-dm)
    rnd = random.Random(args.seed)
    _SEQ[0] = args.seed & 0xfff
    fam = {"mgmt": [p for p in ("beacon", "probe-req", "probe-resp", "auth",
                                "assoc-req", "deauth", "action",
                                "assoc-resp", "reassoc-req", "reassoc-resp",
                                "disassoc", "beacon-fullies",
                                "probe-req-wildcard", "atim",
                                "auth-open-fail", "sae-commit",
                                "sae-confirm", "action-addba-req",
                                "action-addba-resp", "action-delba",
                                "action-tpc-report", "action-chan-switch",
                                "action-sa-query", "mgmt-4addr",
                                "ccmp-mgmt")],
           "data": ["qos-data", "qos-null", "eapol-m4", "amsdu-2",
                    "null-data", "qos-data-4addr", "eapol-m1", "eapol-m2",
                    "eapol-m3", "amsdu-3", "llc-data", "qos-null-noack"],
           "ctl": ["rts", "cts", "ack", "blockack-req", "ps-poll",
                   "cf-end", "cf-end-ack", "blockack-req-basic",
                   "blockack-req-mtid", "blockack-basic",
                   "blockack-compressed"]}
    pool = []
    for t in args.types.split(","):
        pool.extend(fam.get(t.strip(), []))

    def finish(buf: bytes) -> bytes:
        """common tail of the pipeline: vary -> mutate (deterministic)."""
        if args.vary:
            buf = mutate(buf, rnd, args.mutate_bytes)
        if args.mutate:
            buf = mutate(buf, rnd, args.mutate)
        return buf

    out = []
    if args.frames:
        for spec in args.frames:
            if args.raw or spec.lower().startswith("0x") or not PRESETS.get(spec):
                hexstr = spec[2:] if spec.lower().startswith("0x") else spec
                try:
                    buf = bytes.fromhex(hexstr)
                except ValueError:
                    print(f"bad hex frame: {spec}", file=sys.stderr)
                    return 2
                for _ in range(args.count):
                    out.append(finish(buf))
            else:
                # rebuild per emission so --count varies the seq number
                for _ in range(args.count):
                    out.append(finish(PRESETS[spec]()))
    elif args.mlme_friendly:
        for _ in range(args.count):
            out.append(finish(rnd.choice(MLME_POOL)(rnd)))
    else:
        if not pool:
            print("no presets selected", file=sys.stderr)
            return 2
        for _ in range(args.count):
            out.append(finish(PRESETS[rnd.choice(pool)]()))

    for buf in out:
        print(buf.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())

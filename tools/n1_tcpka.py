# Copyright (c) 2026 Vladislav Shevchenko

"""Fixed IPv4 TCP peer for the N1 virtual AP keepalive test."""

import struct
from typing import Optional


STA = bytes((192, 0, 2, 2))
AP = bytes((192, 0, 2, 1))
STA_PORT = 43120
AP_PORT = 12345
STA_NEXT = 0x112234
AP_NEXT = 0x556678


def _checksum(packet):
    # All supported headers are even sized and have no options or data.
    total = sum(w for w, in struct.iter_unpack("!H", packet))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def tcpka_reply(pkt: bytes) -> Optional[bytes]:
    """Accept the UMAC keepalive for the lab fixture and return one IPv4 ACK."""
    if (len(pkt) < 40 or pkt[0] != 0x45 or pkt[2:4] != b"\x00\x28"
            or int.from_bytes(pkt[6:8], "big") & 0xbfff or not pkt[8]
            or pkt[9] != 6 or pkt[12:20] != STA + AP or _checksum(pkt[:20])):
        return None
    tcp = pkt[20:40]
    src, dst, seq, ack, flags = struct.unpack_from("!HHIIH", tcp)
    pseudo = b"\0\x06\0\x14"
    if ((src, dst, seq, ack, flags) !=
            (STA_PORT, AP_PORT, STA_NEXT - 1, AP_NEXT, 0x5010)
            or _checksum(STA + AP + pseudo + tcp)):
        return None
    reply = bytearray(struct.pack("!HHIIHHHH", AP_PORT, STA_PORT, AP_NEXT,
                                  STA_NEXT, 0x5010, 256, 0, 0))
    struct.pack_into("!H", reply, 16, _checksum(AP + STA + pseudo + reply))
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0,
                               AP, STA))
    struct.pack_into("!H", ip, 10, _checksum(ip))
    return bytes(ip + reply)

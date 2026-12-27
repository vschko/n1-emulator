# Copyright (c) 2026 Vladislav Shevchenko

"""One unicast UDP datagram for the isolated N1 WoW test."""

import struct


def wake_packet() -> bytes:
    """Build an ordinary IPv4/UDP message for the virtual station."""
    from n1_ap import checksum

    src = bytes((192, 0, 2, 1))
    dst = bytes((192, 0, 2, 2))
    payload = b"n1-test wake"
    size = 8 + len(payload)
    pseudo = src + dst + struct.pack("!BBH", 0, 17, size)
    udp = bytearray(struct.pack("!HHHH", 9001, 9000, size, 0) + payload)
    struct.pack_into("!H", udp, 6, checksum(pseudo + udp) or 0xffff)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + size, 1, 0,
                               64, 17, 0, src, dst))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return bytes(ip + udp)

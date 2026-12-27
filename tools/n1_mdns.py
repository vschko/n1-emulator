# Copyright (c) 2026 Vladislav Shevchenko

"""DNS-SD probe and strict uncompressed response decoder for the isolated AP."""

import struct

MDNS_MAC = bytes.fromhex("01005e0000fb")
GROUP = bytes([224, 0, 0, 251])
AP = bytes([192, 0, 2, 1])
STA = bytes([192, 0, 2, 2])
HOST = b"\x02n1\x05local\x00"
SERVICE = b"\x02N1\x03_n1\x04_udp\x05local\x00"


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def query():
    """Query the SRV record published in the offload table."""
    dns = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + SERVICE + struct.pack("!HH", 33, 1)
    udp = bytearray(struct.pack("!4H", 5353, 5353, len(dns) + 8, 0) + dns)
    pseudo = AP + GROUP + struct.pack("!HH", 17, len(udp))
    struct.pack_into("!H", udp, 6, checksum(pseudo + udp) or 65535)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20,
                               0, 0, 255, 17, 0, AP, GROUP))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return bytes(ip + udp)


def parse_response(pkt):
    if (len(pkt) < 40 or pkt[0] != 0x45 or pkt[8:10] != b"\xff\x11" or
            pkt[12:16] != STA or pkt[16:20] not in (GROUP, AP) or
            int.from_bytes(pkt[6:8], "big") & 0xbfff or checksum(pkt[:20])):
        return None
    size = int.from_bytes(pkt[2:4], "big")
    sport, dport, n, check = struct.unpack_from("!HHHH", pkt, 20)
    if (size > len(pkt) or size < 40 or (sport, dport, n) != (5353, 5353, size - 20)
            or (check and checksum(pkt[12:20] + struct.pack("!HH", 17, n) + pkt[20:size]))):
        return None
    dns = pkt[28:size]
    _, flags, questions, answers, ns, additional = struct.unpack_from("!6H", dns)
    if flags & 0x800f != 0x8000 or questions or ns:
        return None
    srv = struct.pack("!HHH", 0, 0, 12345) + HOST
    ipv6 = bytes.fromhex("20010db8000000000000000000000002")
    if (answers, additional) == (1, 0):
        expected = [(SERVICE, 33, srv)]
        label = "mdns-announce"
    elif (answers, additional) == (2, 2):
        expected = [(SERVICE, 16, b"\0"), (SERVICE, 33, srv),
                    (HOST, 28, ipv6), (HOST, 1, STA)]
        label = "mdns-answer"
    else:
        return None
    pos = 12
    for owner, kind, value in expected:
        if dns[pos:pos + len(owner)] != owner:
            return None
        pos += len(owner)
        if pos + 10 > len(dns):
            return None
        t, cls, ttl, length = struct.unpack_from("!HHIH", dns, pos)
        pos += 10
        if (t != kind or cls & 0x7fff != 1 or not ttl or
                length != len(value) or dns[pos:pos + length] != value):
            return None
        pos += length
    return label if pos == len(dns) else None

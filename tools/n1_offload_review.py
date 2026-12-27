# Copyright (c) 2026 Vladislav Shevchenko

"""Correlate a virtual AP's actual packets, RX completions and guest TXCAPs."""

import argparse
import json
import re
import struct
from collections import Counter

from n1_mdns import AP, GROUP, MDNS_MAC, STA, parse_response, query
from n1_power import wake_packet
from n1_tcpka import tcpka_reply

FEATURES = {"arp": 1, "icmp": 2, "tcpka": 4, "bonjour": 8}
STA_MAC = bytes.fromhex("020000000001")
SNAP = bytes.fromhex("aaaa03000000")


def feature_mask(value):
    if value == "all":
        return sum(FEATURES.values())
    names = set(value.lower().split(","))
    if not names <= FEATURES.keys():
        raise argparse.ArgumentTypeError("expected all or a list of arp,icmp,tcpka,bonjour")
    return sum(FEATURES[n] for n in names)


def packets(trace):
    """Re-parse MPDUs. Do not rely on event names assigned by the peer."""
    with open(trace) as stream:
        for line in stream:
            record = json.loads(line)
            raw = bytes.fromhex(record.get("hex", ""))
            if len(raw) < 32 or raw[0] not in (8, 0x88) or raw[1] & 0x40:
                continue
            pos = 26 if raw[0] == 0x88 else 24
            if raw[pos:pos + 6] != SNAP:
                continue
            ap = record.get("src") == "ap" or record.get("direction") == "tx"
            if raw[1] & 3 != (2 if ap else 1):
                continue
            bssid = raw[10:16] if ap else raw[4:10]
            if (not ap and raw[10:16] != STA_MAC) or (ap and raw[16:22] != bssid):
                continue
            dst = raw[4:10] if ap else raw[16:22]
            yield ap, bssid, dst, raw[pos + 6:pos + 8], raw[pos + 8:], raw


def air_evidence(trace, echo_record):
    seen = Counter()
    pending = {}
    prefixes = Counter()
    for ap, bss, dst, proto, pkt, raw in packets(trace):
        # Reconstruct the bytes logged at TXCAP before MPDU encapsulation.
        prefix = (dst + STA_MAC + proto + pkt)[:64]
        if proto == b"\x08\x06":
            arp = b"\0\1\x08\0\6\4\0"
            if (ap and dst == b"\xff" * 6 and
                    pkt[:28] == arp + b"\1" + bss + AP + bytes(6) + STA):
                pending["arp"] = bss
            if (not ap and dst == bss == pending.get("arp") and
                    pkt[:28] == arp + b"\2" + STA_MAC + STA + bss + AP):
                prefixes[prefix[:42]] += 1
                seen["arp"] += 1
                del pending["arp"]
        if proto != b"\x08\x00" or len(pkt) < 20:
            continue
        if pkt[9] == 1:
            item = echo_record(raw, not ap, reverse=True)
            if item and item[:2] == (AP, STA) and item[-1]:
                if ap and dst == STA_MAC:
                    pending["icmp"] = bss, item
                elif not ap and dst == bss and pending.get("icmp") == (bss, item):
                    prefixes[prefix] += 1
                    seen["icmp"] += 1
                    del pending["icmp"]
        elif pkt[9] == 6:
            if not ap and dst == bss:
                ack = tcpka_reply(pkt)
                if ack:
                    pending["tcpka"] = bss, ack, prefix[:54]
            elif (ap and dst == STA_MAC and "tcpka" in pending
                  and pending["tcpka"][:2] == (bss, pkt[:40])):
                prefixes[pending["tcpka"][2]] += 1
                seen["tcpka"] += 1
                del pending["tcpka"]
        elif pkt[9] == 17:
            if ap and dst == MDNS_MAC and pkt[:len(query())] == query():
                pending["bonjour"] = bss
            elif ap and dst == STA_MAC and pkt[:40] == wake_packet():
                seen["wake"] += 1
            elif not ap and dst == (MDNS_MAC if pkt[16:20] == GROUP else bss):
                result = parse_response(pkt)
                if result == "mdns-announce":
                    seen["announcement"] += 1
                if result == "mdns-answer" and pending.get("bonjour") == bss:
                    prefixes[prefix] += 1
                    seen["bonjour"] += 1
                    del pending["bonjour"]
    return seen, prefixes


def device_evidence(log, prefixes):
    """A UMAC transmission must have a matching TX capture, not a WFTP submission."""
    rx, tx = Counter(), Counter()
    accepted = 0
    pending = None
    transitions = ["sleep wow=1 awake=0 filters=3 ok=1", "RXC UDP port=9000 IRQ=184",
                   "RXC IRQ acknowledged", "wake wow=0 awake=1 filters=0 ok=1",
                   "host ping after wake verified"]
    step = 0
    with open(log, errors="replace") as stream:
        for line in stream:
            if line.startswith("n1-air: WFRP offload CR0"):
                m = re.search(r"link=(\d+) Ethernet bytes=(\d+)", line)
                if m:
                    rx[int(m[1]) + 1, int(m[2])] += 1
            elif line.startswith("n1-air: UMAC Ethernet TX "):
                m = re.search(r"ring=(\d+) token=(\d+) bytes=(\d+) mpdu=\d+ ethertype=(\w+)", line)
                pending = (int(m[1]), int(m[2]), int(m[3]), m[4]) if m else None
            elif pending and line.startswith("n1-wifi: TXCAP cell "):
                m = re.search(r"ring=(\d+) .* len=(0x\w+) token=(0x\w+):", line)
                if m and pending[:3] == (int(m[1]), int(m[3], 16), int(m[2], 16)):
                    words = line[m.end():].split()
                    prefix = b"".join(struct.pack("<I", int(w, 16)) for w in words)
                    prefix = prefix[:min(pending[2], 64)]
                    if prefixes[prefix] > 0:
                        prefixes[prefix] -= 1
                        tx[pending[0], pending[2], pending[3]] += 1
                pending = None
            elif "site=0x5a6739(" in line and " a0=0x0 a1=0x0 a2=0x1 " in line:
                accepted += 1
            elif step < len(transitions) and line.startswith("n1-power: " + transitions[step]):
                step += 1
    return rx, tx, accepted, step == len(transitions)


def review(log, trace, mask, wow, echo_record):
    air, prefixes = air_evidence(trace, echo_record)
    rx, tx, accepted, resumed = device_evidence(log, prefixes)
    results = {}
    for name, inbound, outbound in (("arp", 42, 42), ("icmp", 74, 74),
                                     ("tcpka", 54, 54), ("bonjour", 77, 189)):
        if not mask & FEATURES[name]:
            continue
        eth = "0806" if name == "arp" else "0800"
        matches = [(ring, count, tx[ring, outbound, eth]) for (ring, size), count in rx.items()
                   if (size == inbound or (name == "arp" and size == 60))
                   and tx[ring, outbound, eth]]
        ring, received, captured = max(matches, default=(None, 0, 0))
        result = results[name] = dict(air_exchanges=air[name], cr0=received,
                                      txcap=captured, ring=ring)
        ok = min(received, captured, air[name]) > 0
        if name == "tcpka":
            result["acks_accepted"] = accepted
            ok = ok and accepted > 0
        if name == "bonjour":
            result["announcements"] = air["announcement"]
            result["records"] = ["TXT", "SRV", "AAAA", "A"] if air[name] else []
        result["ok"] = ok
    if wow:
        results["wowlan"] = dict(ok=bool(air["wake"] and resumed),
                                wake_packets=air["wake"], resumed=resumed)
    return results

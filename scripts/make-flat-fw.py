#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""
make-flat-fw.py - extract an Apple N1 firmware component into a flat image.

Parses the iPhone 18 firmware FTAB container (header 'rkosftab'), selects a
component by tag (e.g. 'rkos', 'aciw') and follows its FWSG footer table
(segment descriptors: destination VA, file offset/size, memory size) to emit
a flat image where offset 0 corresponds to the lowest segment VA.
"""

import argparse
import struct
import sys
from pathlib import Path

FTAB_DIR_OFF = 0x30
FTAB_ENTRY_SIZE = 16
FWSG_FOOTER_SIZE = 32
FWSG_DESC_SIZE = 32


def parse_ftab(data: bytes):
    magic = data[0x20:0x28]
    if magic != b"rkosftab":
        raise ValueError(f"not an rkos FTAB container: magic {magic!r}")
    (count,) = struct.unpack_from("<I", data, 0x28)
    (version,) = struct.unpack_from("<I", data, 0x2C)
    entries = []
    for i in range(count):
        off = FTAB_DIR_OFF + i * FTAB_ENTRY_SIZE
        tag = data[off:off + 4].decode("ascii", errors="replace")
        payload_off, payload_len, unk = struct.unpack_from("<III", data, off + 4)
        entries.append({
            "tag": tag,
            "offset": payload_off,
            "length": payload_len,
            "unk": unk,
        })
    return version, entries


def parse_fwsg(payload: bytes):
    footer = payload[-FWSG_FOOTER_SIZE:]
    if footer[0:4] != b"fwsg":
        raise ValueError(f"payload has no FWSG footer: {footer[0:4]!r}")
    (version, table_off, ndesc) = struct.unpack_from("<III", footer, 4)
    descs = []
    for i in range(ndesc):
        off = table_off + i * FWSG_DESC_SIZE
        (va,) = struct.unpack_from("<Q", payload, off)
        file_off, file_sz, mem_sz, flags = struct.unpack_from("<IIII", payload, off + 8)
        name = payload[off + 0x18:off + 0x20].decode("ascii", errors="replace")
        descs.append({
            "va": va,
            "file_off": file_off,
            "file_sz": file_sz,
            "mem_sz": mem_sz,
            "flags": flags,
            "name": name.rstrip("\x00"),
        })
    return version, descs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("ftab", type=Path, help="path to the .ftab container")
    ap.add_argument("--tag", default="rkos", help="component tag to extract")
    ap.add_argument("--attach", action="append", default=[],
                    metavar="TAG:VA",
                    help="also place TAG payload at hex VA (e.g. _osl:1174000)")
    ap.add_argument("--out", type=Path, default=None,
                    help="output flat image (default: <tag>.flat)")
    ap.add_argument("--list", action="store_true",
                    help="list container entries and FWSG descriptors")
    segments = ap.add_mutually_exclusive_group()
    segments.add_argument("--segments", type=Path, default=None,
                    help="write per-segment JSON + raw payload (.bin) for the "
                         "machine's segment loader in addition to the flat image")
    segments.add_argument("--segments-only", type=Path, metavar="JSON",
                          help="write just the JSON and payload, without flattening sparse segments")
    args = ap.parse_args()
    if args.segments_only:
        if args.attach or args.out:
            ap.error("--segments-only excludes --attach and --out")
        args.segments = args.segments_only

    data = args.ftab.read_bytes()
    version, entries = parse_ftab(data)
    print(f"FTAB: version={version} entries={len(entries)}")

    for e in entries:
        if args.list:
            print(f"  {e['tag']:<8} off=0x{e['offset']:08x} len=0x{e['length']:08x}")

    selected = [e for e in entries if e["tag"] == args.tag]
    if not selected:
        tags = ", ".join(sorted({e["tag"] for e in entries}))
        sys.exit(f"tag {args.tag!r} not found; available: {tags}")

    entry = selected[0]
    payload = data[entry["offset"]:entry["offset"] + entry["length"]]
    fwsg_version, descs = parse_fwsg(payload)
    print(f"FWSG[{args.tag}]: version={fwsg_version} descriptors={len(descs)}")

    base = min(d["va"] for d in descs)
    end = max(d["va"] + d["mem_sz"] for d in descs)
    image = None if args.segments_only else bytearray(end - base)
    for d in descs:
        if d["file_off"] + d["file_sz"] > len(payload) and d["file_sz"]:
            ap.error("segment extends past the firmware payload")
        if image is not None:
            chunk = payload[d["file_off"]:d["file_off"] + d["file_sz"]]
            image[d["va"] - base:d["va"] - base + len(chunk)] = chunk
        print(f"  {d['name']:<8} va=0x{d['va']:08x} file=0x{d['file_sz']:06x} "
              f"mem=0x{d['mem_sz']:06x} flags=0x{d['flags']:x} "
              f"({'code' if d['flags'] & 4 else 'data'})")

    for spec in args.attach:
        tag, _, vaspec = spec.partition(":")
        va = int(vaspec, 16)
        matches = [e for e in entries if e["tag"] == tag]
        if not matches:
            sys.exit(f"--attach tag {tag!r} not found in FTAB")
        blob = data[matches[0]["offset"]:matches[0]["offset"] + matches[0]["length"]]
        need = va - base + len(blob)
        if need > len(image):
            image.extend(b"\x00" * (need - len(image)))
        image[va - base:va - base + len(blob)] = blob
        print(f"  {tag:<8} attached at va=0x{va:08x} len=0x{len(blob):x}")

    if args.segments:
        import json
        payload_path = args.segments.with_suffix(".bin")
        payload_path.write_bytes(payload)
        segs = [{"name": d["name"], "va": d["va"], "mem_size": d["mem_sz"],
                 "file_off": d["file_off"], "file_size": d["file_sz"]}
                for d in descs]
        args.segments.write_text(json.dumps(
            {"tag": args.tag, "payload": payload_path.name,
             "reset_pc": int.from_bytes(payload[4:8], "little") & ~1,
             "reset_sp": int.from_bytes(payload[0:4], "little"),
             "segments": segs}, indent=1))
        print(f"wrote {args.segments} + {payload_path} ({len(payload)} bytes, "
              f"{len(segs)} segments, reset_pc=0x"
              f"{int.from_bytes(payload[4:8], 'little') & ~1:x})")

    if args.segments_only:
        return

    out = args.out or Path(f"{args.tag}.flat")
    out.write_bytes(image)
    print(f"wrote {out} ({len(image)} bytes, base va 0x{base:x})")

    if args.tag.startswith(("rko",)):
        first, = struct.unpack_from("<I", image, 0)
        print(f"first word 0x{first:08x} "
              f"(branch to 0x{base + ((first & 0xffffff) << 2):x})")


if __name__ == "__main__":
    main()

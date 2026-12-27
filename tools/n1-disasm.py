#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""n1-disasm — Thumb-2 disassembler for the UMAC image.

Set N1_SEGJSON to override artifacts/aciw-segments.json. Maps a VA to its
payload offset and disassembles the range with arm-none-eabi-objdump, printing
real VAs.  Works across all low-window segments (__TEXT .. __CA_COD),
__DATA (0x20000000) and PRAM (0x42000000).

Usage:
  tools/n1-disasm.py 0x4f9600 0x280            # range disasm
  tools/n1-disasm.py --xref 0x50073a           # BL/call-site scan (whole image)
  tools/n1-disasm.py --str 0x20009180 0x80     # hex dump
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SEGJSON = Path(os.getenv("N1_SEGJSON") or ROOT / "artifacts" / "aciw-segments.json")
OBJDUMP = "arm-none-eabi-objdump"


def load_map():
    js = json.loads(SEGJSON.read_text(encoding="utf-8"))
    payload = (SEGJSON.parent / js["payload"]).read_bytes()
    segs = []
    for s in js["segments"]:
        segs.append((s["va"], s["va"] + s["mem_size"], s["file_off"],
                     s["file_size"], s["name"]))
    return payload, segs


def va2off(segs, va, size=0):
    """Return payload offset for VA, or None if unmapped/file-less."""
    for lo, hi, fo, fs, name in segs:
        if lo <= va < hi:
            d = va - lo
            if d < fs:
                return fo + d
            return None  # mem-only (bss-like)
    return None


def read(payload, segs, va, size):
    out = bytearray()
    i = 0
    while i < size:
        off = va2off(segs, va + i)
        if off is None:
            out.append(0)  # hole -> zero, keeps addresses aligned
        else:
            out.append(payload[off])
        i += 1
    return bytes(out)


def disasm(payload, segs, va, size):
    data = read(payload, segs, va, size)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(data)
        path = f.name
    try:
        r = subprocess.run(
            [OBJDUMP, "-b", "binary", "-m", "arm", "-M", "force-thumb",
             "--adjust-vma", hex(va), "-D", path],
            capture_output=True, text=True, check=True)
        lines = r.stdout.splitlines()
        keep = []
        for ln in lines:
            if ":" in ln and "\t" in ln:
                keep.append(ln)
        return "\n".join(keep)
    finally:
        os.unlink(path)


def scan_bl(payload, segs, target, code_lo=0x100000, code_hi=0x5baffc):
    """Scan executable low-window bytes for BL/BLX-immediates to target."""
    hits = []
    for lo, hi, fo, fs, name in segs:
        if lo < code_lo or lo >= code_hi:
            continue
        blob = payload[fo:fo + fs]
        i = 0
        while i + 4 <= len(blob):
            hw1 = struct.unpack_from("<H", blob, i)[0]
            if (hw1 & 0xF800) == 0xF000:  # BL/BLX prefix
                hw2 = struct.unpack_from("<H", blob, i + 2)[0]
                if (hw2 & 0xD000) in (0xD000, 0xC000):  # BL or BLX imm
                    is_blx = (hw2 & 0xD000) == 0xC000
                    S = (hw1 >> 10) & 1
                    imm10 = hw1 & 0x3FF
                    J1 = (hw2 >> 13) & 1
                    J2 = (hw2 >> 11) & 1
                    imm11 = hw2 & 0x7FF
                    I1 = (~(J1 ^ S)) & 1
                    I2 = (~(J2 ^ S)) & 1
                    imm = ((S << 24) | (I1 << 23) | (I2 << 22) |
                           (imm10 << 12) | (imm11 << 1))
                    if S:
                        imm -= 1 << 25
                    pc = lo + i + 4
                    dst = pc + imm
                    if dst == target or (is_blx and dst | 1 == target):
                        hits.append((lo + i, "blx" if is_blx else "bl"))
            i += 2
    return hits


def scan_words(payload, segs, target, code_lo=0x100000, code_hi=0x5c0000):
    """Scan code window for 32-bit literal-pool words == target."""
    hits = []
    for lo, hi, fo, fs, name in segs:
        if lo < code_lo or lo >= code_hi:
            continue
        blob = payload[fo:fo + fs]
        for i in range(0, len(blob) - 3, 2):
            w = struct.unpack_from("<I", blob, i)[0]
            if w == target:
                hits.append(lo + i)
    return hits


def scan_pcrel(payload, segs, target, code_lo=0x100000, code_hi=0x5c0000):
    """Find `ldr rN,[pc,#imm]; ... add rN,pc` pairs whose sum == target."""
    hits = []
    for lo, hi, fo, fs, name in segs:
        if lo < code_lo or lo >= code_hi:
            continue
        blob = payload[fo:fo + fs]
        for i in range(0, len(blob) - 4, 2):
            hw = struct.unpack_from("<H", blob, i)[0]
            if (hw & 0xF800) == 0x4800:  # ldr rN,[pc,#imm8*4]
                rt = (hw >> 8) & 7
                imm = (hw & 0xFF) * 4
                litaddr = ((lo + i + 4) & ~3) + imm
                off = va2off(segs, litaddr)
                if off is None:
                    continue
                lit = struct.unpack_from("<I", payload, off)[0]
                # find add rt,pc within next 8 halfwords
                for j in range(i + 2, min(i + 18, len(blob) - 2), 2):
                    hw2 = struct.unpack_from("<H", blob, j)[0]
                    if hw2 == (0x4478 | rt):  # add rt,pc
                        va = (lit + lo + j + 4) & 0xFFFFFFFF
                        if va == target:
                            hits.append((lo + i, "ldr-site"))
                        break
                    # another write to rt first -> pair broken
                    if ((hw2 & 0xFF00) == 0x2000 and ((hw2 >> 8) & 7) == rt):
                        break
                    if ((hw2 & 0xFF00) == 0x2100 and ((hw2 >> 8) & 7) == rt):
                        break
                    if ((hw2 & 0xFF00) == 0x4600 and ((hw2 >> 8) & 7) == rt
                            and (hw2 & 7) != rt):
                        break
    return hits


def main():
    args = sys.argv[1:]
    if not args or (args[0] == "--xref" and len(args) < 2) or (
            args[0] == "--str" and len(args) < 3):
        sys.exit(__doc__)
    payload, segs = load_map()
    if args and args[0] == "--xref":
        tgt = int(args[1], 16)
        print(f"== BL sites -> {tgt:#x} ==")
        for a, k in scan_bl(payload, segs, tgt):
            print(f"  {a:#x} {k}")
        print(f"== literal-pool words == {tgt:#x} (code window) ==")
        for a in scan_words(payload, segs, tgt):
            print(f"  {a:#x}")
        print(f"== pcrel pairs -> {tgt:#x} (ldr+add pc) ==")
        for a, k in scan_pcrel(payload, segs, tgt):
            print(f"  {a:#x} {k}")
        return
    if args and args[0] == "--str":
        va, size = int(args[1], 16), int(args[2], 0)
        data = read(payload, segs, va, size)
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hexs = " ".join(f"{b:02x}" for b in chunk)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            print(f"{va + i:08x}  {hexs:<48} {asc}")
        return
    va = int(args[0], 16)
    size = int(args[1], 0) if len(args) > 1 else 0x100
    print(disasm(payload, segs, va, size))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"n1-disasm: {exc}")

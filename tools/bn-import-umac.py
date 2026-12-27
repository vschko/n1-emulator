#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Build a Binary Ninja database of the Thumb-2 UMAC __TEXT segment.

Run tools/bn-import-umac.py [hex-va ...] with the Binary Ninja Python
bindings installed or on PYTHONPATH. The output is aciw_live_text.bndb
in the system temporary directory. VAs refer to the 24B5099f image.
"""
from pathlib import Path
import sys
import tempfile

try:
    from binaryninja import BinaryView, Platform
except ImportError as exc:
    sys.exit(f"Binary Ninja Python bindings required. Check PYTHONPATH ({exc}).")

BASE = 0x100000
SIZE = 0x862c0
PAYLOAD = Path(__file__).resolve().parents[1] / "artifacts" / "aciw-segments.bin"
OUT = Path(tempfile.gettempdir()) / "aciw_live_text.bndb"


def build():
    with PAYLOAD.open("rb") as src:
        data = src.read(SIZE)
    if len(data) != SIZE:
        sys.exit(f"Incomplete UMAC __TEXT image in {PAYLOAD}")
    bv = BinaryView.new(data)
    if bv is None:
        sys.exit("Binary Ninja could not open the UMAC image")
    bv.platform = Platform["linux-thumb2"]
    return bv


def ensure(bv, va):
    if not BASE <= va < BASE + SIZE:
        return None
    addr = va - BASE
    fns = bv.get_functions_containing(addr)
    if not fns:
        bv.add_function(addr)
        bv.update_analysis_and_wait()
        fns = bv.get_functions_containing(addr)
    return fns[0] if fns else None


def main():
    vas = [int(arg, 16) for arg in sys.argv[1:]]
    with build() as bv:
        for va in [0x17bfcc, 0x17c446, 0x17c490, *vas]:
            ensure(bv, va)
        bv.update_analysis_and_wait()
        if not bv.create_database(str(OUT)):
            sys.exit(f"Binary Ninja could not create {OUT}")
        print("saved", OUT)
        for va in vas:
            func = ensure(bv, va)
            print(f"=== {va:#x}: func", hex(func.start + BASE) if func else None)
            if func:
                count = 0
                for text, addr in func.instructions:
                    if addr >= va - BASE:
                        print(hex(addr + BASE), text)
                        count += 1
                        if count >= 12:
                            break


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"bn-import-umac: {exc}")

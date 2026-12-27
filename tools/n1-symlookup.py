#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Look up UMAC assertions in the _wfa and _wma dictionaries.

The default firmware is iPhone18,4 27.2b3. Set N1_FTAB to use a local
FTAB and N1_SYM_CACHE to override the QEMU symbol cache in artifacts/.
The closest preceding assertion is a hint. A large gap between sites
can put the address in a different function.

Usage:
  tools/n1-symlookup.py 0x11b5a0 0x17a8e8 ...     # lookup VAs
  tools/n1-symlookup.py --scan hw/arm/n1.c ...     # audit source files
"""
import bisect
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import sys
import tempfile

ARTIFACTS = Path(__file__).resolve().parents[1] / "artifacts"
FTAB = Path(os.getenv("N1_FTAB") or ARTIFACTS / "iPhone18,4_27.2b3_24B5099f.ftab")
_CACHE = Path(os.getenv("N1_SYM_CACHE") or ARTIFACTS / "n1-symlookup-cache.json")
CODE_LO, CODE_HI = 0x100000, 0x5a2000   # UMAC code window (__TEXT..__DSB_CO)


def load_syms():
    """Read decimal address keys compatible with the QEMU symbol reader."""
    # Keep cache-only checkouts usable, but always honor the supplied image.
    if not os.getenv("N1_FTAB") and not FTAB.exists() and _CACHE.is_file():
        return json.loads(_CACHE.read_text(encoding="utf-8"))
    data = FTAB.read_bytes()
    if data[0x20:0x28] != b"rkosftab":
        sys.exit(f"{FTAB} has no rkosftab directory")
    n = struct.unpack_from("<I", data, 0x28)[0]
    ent = {}
    for i in range(n):
        tag, off, ln, x = struct.unpack_from("<4sIII", data, 48 + 16 * i)
        ent[tag.decode()] = (off, ln)
    sym = {}
    for t in ("_wfa", "_wma"):
        if t not in ent:
            sys.exit(f"{FTAB} is missing the {t} dictionary")
        off, ln = ent[t]
        pl = plistlib.loads(data[off:off + ln])
        for k, v in pl["UMAC"].items():
            a = int(k, 16) if isinstance(k, str) else int(k)
            sym.setdefault(str(a), [v.get("function", "?"),
                                    f"{v.get('file', '?')}:{v.get('line', '?')}"])
    # The emulator may be reading this file while we update it.
    if _CACHE.resolve() == FTAB.resolve():
        sys.exit("N1_SYM_CACHE must differ from N1_FTAB")
    _CACHE.parent.mkdir(parents=True, exist_ok=True)
    # n1_faultframe_lookup() consumes one complete entry per line.
    tmp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=_CACHE.parent, delete=False)
    try:
        with tmp:
            tmp.write("{\n")
            tmp.write(",\n".join(
                f"{json.dumps(addr)}: {json.dumps(entry)}"
                for addr, entry in sym.items()))
            tmp.write("\n}\n")
        os.replace(tmp.name, _CACHE)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return sym


def lookup(sym, addrs, va):
    i = bisect.bisect_right(addrs, va) - 1
    if i < 0:
        return None
    return sym[str(addrs[i])], addrs[i]


def main():
    args = sys.argv[1:]
    scan = False
    if args and args[0] == "--scan":
        scan = True
        args = args[1:]
    sym = load_syms()
    addrs = sorted(int(a) for a in sym)
    if not scan:
        for a in args:
            va = int(a, 16)
            r = lookup(sym, addrs, va)
            if r:
                (fn, fl), aa = r
                trust = "ok" if va - aa <= 0x100 else "GAP"
                print(f"{va:#x}  {fn:<46} {fl:<34} "
                      f"(assert {aa:#x} +{va - aa:#x} {trust})")
            else:
                print(f"{va:#x}  -- nothing below (outside code?) --")
        return
    hexre = re.compile(r"0x1[0-9a-fA-F]{5}\b|0x[2-5][0-9a-fA-F]{5}\b")
    seen = {}
    for path in args:
        base = os.path.basename(path)
        for m in hexre.finditer(Path(path).read_text(encoding="utf-8")):
            va = int(m.group(0), 16)
            if CODE_LO <= va <= CODE_HI:
                seen.setdefault(va, set()).add(base)
    for va in sorted(seen):
        r = lookup(sym, addrs, va)
        if r:
            (fn, fl), aa = r
            trust = "ok" if va - aa <= 0x100 else "GAP(no asserts)"
            print(f"{va:#x}  {fn:<46} {fl:<30} +{va - aa:#x} {trust} "
                  f"[{','.join(sorted(seen[va]))}]")
        else:
            print(f"{va:#x}  -- no dict entry below -- "
                  f"[{','.join(sorted(seen[va]))}]")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error,
            plistlib.InvalidFileException) as exc:
        sys.exit(f"n1-symlookup: {exc}")

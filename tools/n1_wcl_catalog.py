#!/usr/bin/env python3
# Copyright (c) 2026 Vladislav Shevchenko

"""Index WCL dispatch in iPhone18,4 build 24B5099f and write UTF-8 TSV.

The observed set records commands exercised on the reference build.
All other labels come from static dispatch analysis.
"""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
SHA256 = "129e68a37d9043520cf39b407c95e36fb7a45c5d959d3a763548671c37190354"

# Class -> name, entry table, number of entries, observed dispatch site.
TABLES = {
    0x00: ("SYS", 0x20009e5c, 69, 0x576044),
    0x02: ("CM", 0x20009bb4, 29, 0x5745f8),
    0x03: ("Supp", 0x20009e54, 2, 0x514b96),
    0x05: ("AWDL", 0x20009b00, 5, 0x534020),
    0x06: ("Test", 0x20007464, 49, 0x11e5b4),
    0x09: ("NAN", 0x20009da0, 25, 0x53af8c),
    0x0a: ("ToF", 0x20009f70, 2, 0x586798),
    0x0b: ("Statistics", 0x20009e40, 5, 0x164e40),
    0x0f: ("Debug", 0x20009c28, 49, 0x5b1f86),
    0x18: ("LLX", 0x20009d0c, 5, 0x15f730),
}

# Inline dispatch has no pointer table. Use its switch site for the reference.
SWITCHES = {
    0x01: ("Scan", 0x5110b0, 19, {2, 9, 10}),
    0x08: ("KeepAlive", 0x4f6bf6, 1, set()),
    0x10: ("DFS proxy", 0x5366b8, 2, set()),
    0x13: ("SoftAP", 0x571d90, 7, set()),
    0x19: ("SRGD", 0x164b84, 4, set()),
}

OBSERVED = {
    (0, 0): ("GET_VERSION", "N1_HOST_VERSION"),
    (0, 1): ("SYS_CONFIGURE", "lab, pair STA/AP"),
    (0, 2): ("SYS_UP", "lab, pair STA/AP"),
    (0, 3): ("SYS_DOWN", "pair --down"),
    (0, 6): ("SYS_HOST_POWER", "lab --guest-echo"),
    (0, 9): ("SYS_SET_COUNTRY", "pair --country DE"),
    (0, 10): ("SYS_GET_COUNTRY", "pair --country DE"),
    (1, 0): ("SCAN_START", "pair --scan, pair --pno"),
    (1, 1): ("SCAN_CANCEL", "pair --pno"),
    (1, 5): ("SCAN_PROFILE", "pair --pno"),
    (1, 7): ("SCAN_ENABLE", "pair --scan"),
    (1, 8): ("SCAN_DISABLE", "pair --scan --down"),
    (2, 0): ("CM_CONNECT", "lab, pair STA"),
    (2, 1): ("CM_DISCONNECT", "pair --reconnect, pair --down"),
    (2, 2): ("CM_IP_ADDRESS", "lab --guest-echo"),
    (11, 1): ("GET_STATISTICS", "pair --stats"),
}

NAMES = {
    (0, 0x1b): "SysCmdSetBASessionPolicy",
    (0, 0x3e): "Regd_CmdSetRegDomainState",
    (1, 3): "Return success",
    (1, 0xf): "Scan request variant",
    (1, 0x10): "Scan request variant",
    (1, 0x11): "Cancel request 0xfe",
    (2, 4): "CmOnSetTrafficFilterCmd",
    (2, 0x13): "CmOnSendAfCmd",
    (3, 0): "Supp_cmdSetMasterKey",
    (6, 0): "TestCmd_SetTestMode",
    (6, 1): "TestCmd_StartRxSimulation",
    (6, 4): "TestCmd_StartTxSimulation",
    (6, 9): "TestCmd_SequenceConfig",
    (6, 0x12): "TestCmd_SetRegDomain",
    (6, 0x1f): "TestCmd_ConfigTxRx",
    (6, 0x20): "TestCmd_StartTx",
    (8, 0): "KeepAlive_HandleConfigCmd",
    (9, 0): "NanOnPublishCmd",
    (9, 2): "NanOnSubscribeCmd",
    (9, 4): "NanOnFollowupSendCmd",
    **{(9, op): "NanPeersDbHandleCommand" for op in [8, 9, 13, 14]},
    (10, 1): "Tof_cmdStopTof",
    (11, 3): "StatisticsMgr_ClearStatisticsCmd",
    (15, 0xd): "CoreDebugCmd_GenCmd",
    (15, 0x26): "CoreDebugCmd_Set6gPowerMode",
}

# These IDs are routed to an interface-specific handler before SYS lookup.
INTERFACE_IDS = {1, 2, 3, 12, 13}


def catalog():
    base = ROOT / "artifacts"
    desc = json.loads((base / "aciw-segments.json").read_text(encoding="utf-8"))
    image = (base / desc["payload"]).read_bytes()
    if hashlib.sha256(image).hexdigest() != SHA256:
        raise ValueError("WCL map applies to 24B5099f aciw only")

    def read32(va):
        for seg in desc["segments"]:
            offset = va - seg["va"]
            if 0 <= offset <= seg["file_size"] - 4:
                return struct.unpack_from("<I", image, seg["file_off"] + offset)[0]
        raise ValueError(f"unmapped WCL slot {va:#x}")

    for cls in sorted(set(TABLES) | set(SWITCHES)):
        if cls in TABLES:
            group, table, count, site = TABLES[cls]
            holes = set()
        else:
            group, site, count, holes = SWITCHES[cls]
            table = None
        for op in range(count):
            key = cls, op
            slot = table + op * 4 if table else None
            ptr = read32(slot) if slot else None
            if ptr and not ptr & 1:
                raise ValueError(f"unexpected non-Thumb pointer at {slot:#x}")
            route = "Table" if table else "Switch"
            name = NAMES.get(key, "Unknown")
            status = "Static"
            if cls == 0 and op in INTERFACE_IDS:
                route = "Interface"
            elif op in holes or (table and not ptr):
                status = "Empty"
                name = "-"
            scenario = ""
            if key in OBSERVED:
                if status == "Empty":
                    raise ValueError(f"observed command has no dispatch entry: {key}")
                name, scenario = OBSERVED[key]
                status = "Observed"
            yield (f"0x{cls:02x}", group, f"0x{op:02x}", f"0x{(cls << 16) | op:08x}",
                   name, status, scenario, route, f"0x{site:06x}",
                   f"0x{slot:08x}" if slot else "-", f"0x{ptr & ~1:06x}" if ptr else "-")


if __name__ == "__main__":
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(["Class", "Group", "ID", "WCL code", "Operation", "Status",
                     "Scenario", "Route", "Dispatch site", "Table slot", "Table target"])
    writer.writerows(catalog())

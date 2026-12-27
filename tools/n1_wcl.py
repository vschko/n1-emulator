# Copyright (c) 2026 Vladislav Shevchenko

"""CLI profile and independent evidence for host commands on the N1 pair."""

import re

from n1_offload_review import FEATURES, feature_mask, review

CHANNELS = [*range(1, 14), 36, 40, 44, 48]


def options(pair, lab):
    for p in (pair, lab):
        p.add_argument("--stats", action="store_true", help="read BSS and MLME counters after ping")
        p.add_argument("--country", metavar="CC", help="set and read back a WCL country code")
        p.add_argument("--reopen-rings", action="store_true", help="close and reopen ACIPC data rings")
        p.add_argument("--offloads", nargs="?", type=feature_mask, const=15, default=0,
                       metavar="LIST", help="all (default when selected) or arp,icmp,tcpka,bonjour")
        p.add_argument("--scan", action="store_true", help="survey channels 1–13 over WCL before association")
        p.add_argument("--scan-5g", action="store_true", help="also survey 36,40,44,48")
        target = p.add_mutually_exclusive_group()
        target.add_argument("--match-ssid", help="require this SSID from the scan results")
        target.add_argument("--pno", metavar="SSID", help="wait for preferred network notification")
    lab.add_argument("--wowlan", action="store_true",
                     help="enter WoW, exercise offloads, send UDP wake and verify another ping")
    pair.add_argument("--channel", type=int, choices=CHANNELS, help="AP channel (implies survey)")
    pair.add_argument("--bssid", help="AP MAC (implies survey)")
    pair.add_argument("--ssid", help="AP SSID (implies survey)")
    pair.add_argument("--reconnect", type=int, default=0, metavar="N",
                      help="disconnect and rejoin N times, ping after each join")
    pair.add_argument("--down", action="store_true", help="disconnect then stop the STA interface")
    pair.add_argument("--auto-reconnect", action="store_true",
                      help="scan again on an MLME link-loss event")
    lab.set_defaults(channel=None, ssid=None, bssid=None, reconnect=0, down=False, auto_reconnect=False)
    pair.set_defaults(wowlan=False, guest_echo=False)


def environment(args):
    """Never copy the AP identity to the station. It learns it via CR4 or PNO."""
    if not 0 <= args.reconnect <= 64:
        raise SystemExit("n1ctl: --reconnect must be in 0..64")
    if args.country is not None:
        args.country = args.country.upper()
        if not re.fullmatch("[A-Z]{2}", args.country):
            raise SystemExit("n1ctl: use two ASCII letters for --country")
    for name in (args.ssid, args.match_ssid, args.pno):
        if name is not None and not 1 <= len(name.encode()) <= 32:
            raise SystemExit("n1ctl: SSID must have 1..32 UTF-8 bytes")
    if args.bssid is not None:
        args.bssid = args.bssid.lower()
        if (not re.fullmatch("[0-9a-f][02468ace](:[0-9a-f]{2}){5}", args.bssid)
                or args.bssid in ("00:00:00:00:00:00", "02:00:00:00:00:01")):
            raise SystemExit("n1ctl: invalid AP unicast MAC")
    if args.wowlan or (args.guest_echo and args.offloads):
        args.offloads |= FEATURES["icmp"] | FEATURES["arp"]
    if args.continuous and (args.stats or args.offloads or args.reconnect or args.down):
        raise SystemExit("n1ctl: post-ping commands require a finite ping sequence")
    if args.reconnect and args.offloads:
        raise SystemExit("n1ctl: AP offload probes require a single association")
    if args.down and args.offloads:
        raise SystemExit("n1ctl: offload checks require a live interface at the end of the run")
    args.scan_5g |= (args.channel or 0) > 13
    args.scan = any((args.scan, args.scan_5g, args.ssid, args.bssid, args.channel,
                     args.match_ssid, args.pno, args.auto_reconnect, args.reconnect))
    sta, ap = {}, {}
    for key, value in (
            ("N1_WCL_STATS", args.stats), ("N1_WCL_SCAN", args.scan),
            ("N1_WCL_5G", args.scan_5g), ("N1_WCL_PNO", bool(args.pno)),
            ("N1_STA_SSID", args.pno or args.match_ssid), ("N1_WCL_COUNTRY", args.country),
            ("N1_WCL_POWER", args.wowlan), ("N1_OFFLOADS", args.offloads),
            ("N1_WCL_AUTO", args.auto_reconnect), ("N1_WCL_REJOIN", args.reconnect),
            ("N1_WCL_DOWN", args.down)):
        if value:
            sta[key] = "1" if value is True else str(value)
    for key, value in (("N1_AP_SSID", args.ssid), ("N1_AP_BSSID", args.bssid),
                       ("N1_AP_CHANNEL", args.channel)):
        if value:
            ap[key] = str(value)
    if args.offloads:
        ap["N1_AP_OFFLOADS"] = str(args.offloads)
        ap["N1_AP_CHALLENGE_AFTER"] = str(args.pings or 3)
    if args.reopen_rings:
        ap["N1_HOST_REOPEN"] = sta["N1_HOST_REOPEN"] = "1"
    return sta, ap


def budget(args):
    if args.continuous:
        return args.wait
    seconds = 12 + (args.pings or 3) * 0.5
    seconds += 2 * bool(args.country) + args.stats + args.reopen_rings * 2
    if args.scan:
        seconds += 12 + 5 * args.scan_5g + 5 * bool(args.pno)
    default = 30 if args.cmd == "lab" else 20
    extra = 6 if args.offloads else 3 if args.guest_echo else 0
    return max(args.wait or default, seconds * (1 + args.reconnect) + 3 * args.down
               + extra + 2 * args.wowlan)


def details(log):
    data = dict(scans=[], candidates=[], pno=[], connects=[], statistics=[], mlme=[],
                disconnected=0, pno_stopped=0, down=False, country=None, failures=[],
                msi=0, reopened=False)
    with open(log, errors="replace") as stream:
        for line in stream:
            if not line.startswith(("n1-wcl:", "n1-pno:", "n1-stats:", "n1-host: MSI",
                                    "n1-host: data rings", "n1-ap-offload:")):
                continue
            entry = dict(re.findall(r"(\w+)=([^\s]+)", line))
            for key in entry:
                if key not in ("ssid_hex", "bssid", "country"):
                    entry[key] = int(entry[key], 0)
            if "scan CR4 " in line:
                entry["ssid"] = bytes.fromhex(entry.pop("ssid_hex", "")).decode(errors="replace")
                data["candidates"].append(entry)
            elif "scan complete " in line:
                data["scans"].append(entry)
            elif "n1-pno: match " in line:
                data["pno"].append(entry)
            elif "n1-pno: scan stopped" in line:
                data["pno_stopped"] += 1
            elif "n1-wcl: connect " in line:
                data["connects"].append(entry)
            elif "n1-wcl: country=" in line:
                data["country"] = entry["country"]
            elif "n1-wcl: disconnect completed" in line:
                data["disconnected"] += 1
            elif "interface DOWN acknowledged" in line:
                data["down"] = True
            elif "n1-stats: BSS " in line:
                data["statistics"].append(entry)
            elif "n1-stats: MLME " in line:
                data["mlme"].append(entry)
            elif "n1-host: MSI dispatch" in line:
                data["msi"] = entry["count"]
            elif "n1-host: data rings reopened" in line:
                data["reopened"] = True
            elif "failed" in line:
                data["failures"].append(line.strip())
    return data


def audit(out, args, log, trace, echo_record, ap_log=None):
    d = out["wcl"] = details(log)
    checks = {"WCL command completion": not d["failures"]}
    sessions = args.reconnect + 1
    if args.country:
        checks["country readback"] = d["country"] == args.country
    if args.reopen_rings:
        checks["data transport reopened"] = d["reopened"] and (
            not ap_log or details(ap_log)["reopened"])
    if args.down or args.reconnect:
        checks["WCL disconnect"] = d["disconnected"] == args.reconnect + int(args.down)
        checks["WCL interface state"] = d["down"] == args.down
    if args.stats:
        checks["BSS and MLME statistics"] = (
            len(d["connects"]) == len(d["statistics"]) == len(d["mlme"]) == sessions and
            all(s["channel"] == c["channel"] and s["bssid"] == c["bssid"] and
                s["interval_tu"] and m["auth_rx"] and m["assoc_response_rx"]
                for c, s, m in zip(d["connects"], d["statistics"], d["mlme"])))
    if args.scan:
        bssid, channel = args.bssid or "00:11:22:33:44:55", args.channel or 6
        name = args.ssid or "n1-test"
        def selected(c):
            return (c["bssid"], c["channel"]) == (bssid, channel)
        checks["selected BSS"] = len(d["connects"]) == sessions and all(map(selected, d["connects"]))
        if args.pno:
            checks["PNO match and cancellation"] = (
                args.pno == name and len(d["pno"]) == d["pno_stopped"] == sessions
                and all(map(selected, d["pno"])))
        else:
            full = (1 << (17 if args.scan_5g else 13)) - 1
            ids = {c["id"] for c in d["candidates"] if selected(c) and c["ssid"] == name}
            checks["survey and CR4 match"] = sum(
                s["channels"] == full and s["id"] in ids and s["networks"] > 0
                for s in d["scans"]) >= sessions
    if args.offloads:
        results = out["offloads"] = review(log, trace, args.offloads, args.wowlan, echo_record)
        host = out.get("sta", out)
        checks["offload commands"] = host["guest_ipv4"] and host["guest_offload_enabled"]
        checks.update((name + " offload", r["ok"]) for name, r in results.items())
    out["missing"].extend(label for label, passed in checks.items() if not passed)
    out["ok"] &= not out["missing"]

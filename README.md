# Apple N1 Wi-Fi emulator

Run two copies of Apple N1 firmware in QEMU, one as a station and the other
as a SoftAP. You can follow the exchange from the first beacon through
association, ARP and ICMP in a single Wireshark capture.

Each `n1-wifi` machine runs the AArch64 control processor image (`rkos`) and
the Wi-Fi upper MAC image (`aciw`) under TCG. A virtual host talks to the
firmware over ACIPC. A local relay carries 802.11 frames between the two
instances over Unix sockets. The host computer's Wi-Fi interface stays out
of the experiment.

## Build

This tree is based on QEMU 11.0.3. The tested host is macOS on Apple
Silicon. You need a C toolchain, Git, Python 3.9 or newer, Ninja, pkg-config,
GLib and zlib. The first configure step may download QEMU build dependencies.
See the [QEMU build notes](docs/devel/build-environment.rst) for host packages.

Run from the repository root.

```sh
mkdir -p build
(cd build && ../configure --target-list=aarch64-softmmu \
    -Dwerror=false -Ddocs=disabled -Dslirp=disabled -Dpvg=disabled)
ninja -C build qemu-system-aarch64
build/qemu-system-aarch64 -machine help | grep n1
```

## Prepare the firmware

Apple firmware is excluded from this repository. The emulator targets
**iPhone18,4 · 27.2 beta 3 · 24B5099f**. Addresses and structures depend
on this build. Set the shell variable `FTAB` to your local Centauri FTAB
file. Skip extraction if you already have the three files listed below.

```sh
mkdir -p artifacts
python3 scripts/make-flat-fw.py "$FTAB" --tag aciw \
    --segments-only artifacts/aciw-segments.json
python3 scripts/make-flat-fw.py "$FTAB" --tag rkos \
    --attach _osl:1174000 --out artifacts/rkos.flat
```

The first command writes `aciw-segments.json` and `aciw-segments.bin`
without expanding the gaps between UMAC segments. The second places
the control processor image and its attached payload in `rkos.flat`.

## Run a pair

```sh
python3 -B tools/n1ctl.py pair --pings 3 --out-dir build/pair
tcpdump -nn -r build/pair/radio.pcap
```

The station joins the open network `n1-test` on channel 6. Its virtual
host at `192.0.2.2` resolves `192.0.2.1` by ARP and checks the identifier,
sequence number and payload of each echo reply. The virtual AP host
answers these pings. A successful run exits with code 0 and reports
`"ok": true` and `"pings_verified": 3`.

| Output in `build/pair/` | What to inspect |
| --- | --- |
| `summary.json` | Boot checks, host events, verified traffic and any failed checks in `missing` |
| `radio.pcap` | Raw 802.11 frames without radiotap or FCS |
| `medium.jsonl` | Direction, timestamp and bytes of each forwarded frame |
| `sta.log`, `ap.log` | Guest events, ACIPC rings and DMA activity |

Each run overwrites the files in its output directory. For continuous
traffic replace `--pings 3` with `--continuous`. Stop with Ctrl+C or add
`--wait 60` to limit the run. The logs grow quickly.

## Scan and reconnect

```sh
python3 -B tools/n1ctl.py pair --channel 11 --ssid lab --scan \
    --pings 2 --stats --reconnect 1 --down --out-dir build/rejoin
python3 -B tools/n1ctl.py pair --country DE --channel 13 --ssid lab \
    --pno lab --stats --out-dir build/pno
```

The first command sets the SSID and channel on the AP. The station reads
beacons from firmware capture ring CR4 and selects an open network.
It pings twice, disconnects, scans again, repeats the two pings and stops
the station interface. In `summary.json`, check `medium.sessions` for the two
associations and `wcl` for the channel masks, selected BSS and MLME counters.

The second command sets and reads back the station's country code and
uses preferred network offload (PNO). The firmware matches the SSID.
The host cancels the periodic scan before connecting.

## Check firmware offloads

```sh
python3 -B tools/n1ctl.py pair --offloads --pings 1 --out-dir build/offloads
python3 -B tools/n1ctl.py lab --offloads --wowlan --pings 1 --out-dir build/wake
```

After the initial host ping, the station driver programs its IP addresses
and offload rules. The report correlates packets on the medium with RX
completions on CR0 and the transmit descriptors produced by UMAC. Select
a subset with `--offloads arp,icmp`. Offload probes need a finite ping
sequence and one active association.

| Option | What the test verifies |
| --- | --- |
| `arp` | The station answers a broadcast request with the correct IP and MAC |
| `icmp` | The station returns the AP's echo payload and identifier |
| `tcpka` | UMAC sends a keepalive and accepts the peer's ACK for a preconfigured connection |
| `bonjour` | An mDNS SRV query gets TXT, SRV, AAAA and A records in the answer |

The `lab` command runs one N1 against a Python AP. With `--wowlan`, the
firmware enters receive-side sleep mode. A directed UDP packet triggers a
wake interrupt, and the host checks another ping after resuming. This
covers RXC wake signaling. PCIe power transitions are outside the model.

## Scope and source map

Both `pair` and `lab` boot without byte patches to the supplied images.
The machine provides a synthetic mask ROM and models the data engines
and radio timing. Use `--unpatched` with the older `boot`, `send` and
`selftest` commands to select the same boot profile.

The reference setup supports one station on an open network. Scanning
covers channels 1–13 with fixed RSSI. The experimental `--scan-5g` profile
adds channels 36, 40, 44 and 48. A 5 GHz association can drop after
initial traffic. RF propagation, DFS, encrypted data traffic and a macOS
network interface are outside the tested setup.

- [Machine](hw/arm/n1.c), [virtual host](hw/arm/n1-host.c) and [data path](hw/arm/n1-datapath.c)
- [Station driver](hw/arm/n1-sta.c), [SoftAP host](hw/arm/n1-softap.c) and [WCL commands](hw/arm/n1-wcl.c)
- [Radio relay](tools/n1_medium.py), [Python AP](tools/n1_ap.py) and [offload checks](tools/n1_offload_review.py)
- [WCL dispatch catalog](docs/n1-wcl.tsv) · 16 commands observed at runtime, 221 static entries and 36 empty slots

## Tests

The Python suite runs without firmware and skips the live cases by default.

```sh
python3 -B -m unittest discover -s tools -p 'test_n1*.py' -v
```

For the full suite, build QEMU and prepare the firmware first. The capture
test expects this specific three-ping lab run with one reverse echo.

```sh
python3 -B tools/n1ctl.py lab --pings 3 --guest-echo --out-dir build/lab
N1_TEST_QEMU=build/qemu-system-aarch64 N1_TEST_CAPTURE=build/lab/radio.pcap \
    N1_TEST_PINGS=3 N1_TEST_REVERSE=1 \
    python3 -B -m unittest discover -s tools -p 'test_n1*.py' -v
```

Use `N1_QEMU_BIN` to select a different build, `N1_LOG_DIR` for standalone
command logs and `N1_SOCKET_DIR` for a short, writable socket directory.
The generated ROM is included. Rebuilding it with `tools/rom/build.sh`
requires the Arm bare-metal GCC and binutils toolchain.

## Copyright and license

**Copyright © 2026 Vladislav Shevchenko** for the original N1 emulator
code, tools, tests and N1-specific modifications to QEMU.

This QEMU fork as a whole is distributed under the
[GNU General Public License, version 2](COPYING). Individual files retain
their own license terms and copyright notices. See [LICENSE](LICENSE)
and the [upstream QEMU README](README.rst) for details.

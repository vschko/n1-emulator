#!/bin/sh
# Copyright (c) 2026 Vladislav Shevchenko

# build.sh — compile the synthesised UMAC mask ROM image.
#
# Produces build/umac-rom.bin (0x2000 bytes: thunk page at 0x600000,
# implementations at 0x601000) plus the
# generated C array build/n1-rom-synth.c. Pass --install to update QEMU.
set -eu
CDPATH= cd "$(dirname "$0")"

if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --install ]; }; then
    echo 'Usage: tools/rom/build.sh [--install]' >&2
    exit 2
fi

python3 gen.py  # honours N1_ROM_STATS_BUILD

arm-none-eabi-gcc ${N1_ROM_STATS_BUILD:+-DROM_STATS_BUILD} -mcpu=cortex-m3 -mthumb -Os -ffreestanding \
    -fno-builtin -fno-stack-protector -fdata-sections -ffunction-sections \
    -Wl,-T,build/rom.ld,-Map,build/rom.map,--build-id=none \
    -Ibuild -nostdlib -o build/umac-rom.elf \
    build/entries.S umac_rom.c build/entries.c

python3 build_image.py
if [ "${1:-}" = --install ]; then
    cp build/n1-rom-synth.c ../../hw/arm/n1-rom-synth.c
fi

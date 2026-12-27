/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * umac_rom.ld — synthesised UMAC mask-ROM window layout.
 *
 * The 60 firmware-visible entry points live at their frozen VMA
 * (0x600000..0x600e68). The guest calls this library through fixed
 * entry points. Each entry is a 4-byte B.W thunk (the smallest inter-
 * entry gap in the real ABI map is 4 bytes); implementations and
 * helpers live in the free tail of the 8 KiB ROM window at 0x601000.
 */

ROM_BASE = 0x600000;
IMPL_BASE = 0x601000;

SECTIONS
{
    /* per-entry thunk sections, placed by gen.py's generated .ld
     * include (entries.inc) — see below */
    . = ROM_BASE;
    INCLUDE entries.inc

    /* implementation zone */
    . = IMPL_BASE;
    .impl : { *(.impl*) }
    .text : { *(.text*) }

    /* Keep the image clear of the runtime config word at 0x601fe0. */
    ASSERT(. <= 0x601fe0, "ROM code overlaps runtime config")

    /* The MPU makes the ROM window read-only for the guest. Put
     * synthetic ROM queue links in radio RAM after the 118-page MSWP
     * backing store (0x4b000000..0x4b1d8000).
     * No bytes of this NOLOAD section are emitted into the image. */
    .wql 0x4b1ff000 (NOLOAD) : { *(.wql*) }
    ASSERT(SIZEOF(.wql) <= 0x1000, "ROM link table exceeds reserved RAM")

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.attributes) *(.comment) }
}

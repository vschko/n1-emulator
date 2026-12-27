/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * n1-gdma — the GDMA engine model (v1.0-dz, round 8).
 *
 * Replaces the v1.0-dy timer-guessing engine.  Everything here is
 * driven by the firmware's own publication protocol, verified against
 * the iPhone 27.2b3 image:
 *
 *   - The channel "register file" is MMIO, not RAM:
 *       channel 0 ctrl block = 0x43c00000, channel 1 = 0x43c04000
 *       (channel table data_2000c998: entry+0 = ctrl pointer; live).
 *   - Publication ("door", GDMA_SendChannelLists 0x14065c): the driver
 *     stores the door getter's pair into ctrl+0x00 (translated address
 *     of the list's FIRST descriptor cell, plain 20-bit windowing:
 *     raw = 0x20000000 | (door & 0xfffff)) and ctrl+0x04 (high byte).
 *     The engine acts on the ctrl+0x04 write — no timers.
 *   - Descriptor cell (16 bytes), pinned from live ring-0 cells and
 *     the MSWP/doorbell entry constructors:
 *       +0x00..03  dst lo32 (0x434-form for transport copies)
 *       +0x04      dst hi byte
 *       +0x05..08  src 32-bit
 *       +0x09      param byte (entry eC low byte)
 *       +0x0a..0c  length 24-bit
 *       +0x0d..0e  03 00 fixed
 *       +0x0f      attr (0x40) / terminator 0xc0 / empty 0xff
 *     The list TERMINATOR cell (state 0xc0) carries the cookie
 *     {ring<<24 | total_cells<<16 | first_len} in its first word —
 *     live: ring-0 list = 3 descriptors + terminator 0x00040002.
 *   - Completion (GDMA_GetAllCompletionsFromHw 0x140ae0 drains it):
 *       ctrl+0x08 = cookie (engine -> driver, one per ctrl+0x08 read),
 *       ctrl+0x1c bits 6..11 = completion FIFO fill (mask 0xfc0),
 *       ctrl+0x24 BIT 7 = interrupt request (verified
 *       against the disassembly: ProcessInterrupt 0x140888 does
 *       `lsls r6, r6, #24; bmi` — bit 31 here is an ERROR marker and
 *       would send the driver into its udf path).  The driver
 *     writes cell+0xE and advances rec+0x14 itself. Ring 6 (statistics)
 *     and higher also use the FIFO. Legacy boots retain their original
 *     direct completion paths for compatibility.
 *   - Interrupts: both channels have lines. IRQ 0x62 = exception
 *     0x72 (handler sub_140864 -> ProcessInterrupt(0), registered at
 *     kernel table 0x2001d67c) and IRQ 0x63 = exception 0x73 (handler
 *     sub_140930 -> ProcessInterrupt(1), table 0x2001d680); enable
 *     word 0x4000010C bits 18/19.
 *     The driver's ProcessInterrupt read-writeback of ctrl+0x24 with
 *     bit31 set is the acknowledge (write-1-clears on the model side).
 *   - Copies: performed only when the source decodes to a known-RAM
 *     window (MSWP promote src 0x43b00000+page*0x4000 -> backing
 *     data_20047760+page*0x4000).  Sources of 0 (the transport sends
 *     whose bytes the CPU already wrote into the peer-visible rings)
 *     and unknown windows are skipped — completing the list is what
 *     the firmware needs; a garbage copy would corrupt the rings.
 *     Destination in 0x43c3c000..+0x20000 = the doorbell window: the
 *     write is passed through (the TXCAP doorbell device logs it).
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "hw/core/cpu.h"
#include "exec/cpu-common.h"
#include "exec/memattrs.h"
#include "system/address-spaces.h"
#include "hw/intc/armv7m_nvic.h"
#include "hw/arm/n1-host.h"
#include "hw/misc/n1-gdma.h"

#define GDMA_CH0_BASE   0x43c00000u
#define GDMA_CH1_BASE   0x43c04000u
#define GDMA_CH_SIZE    0x4000u
#define GDMA_MAX_CH     2u

/* ctrl block offsets (the fields the driver actually touches) */
#define C_DOOR_ADDR     0x00u
#define C_DOOR_VAL      0x04u
#define C_COOKIE        0x08u          /* engine -> driver, pop on read */
#define C_STATUS        0x1cu          /* bits 6..11: ring r completions */
#define C_IRQREQ        0x24u          /* bit7 = interrupt request
                                        * (ProcessInterrupt: lsls r6,#24;
                                        * bmi -> bit 7, live-verified by
                                        * the 0x1408f4 udf with bit31) */
#define C_IRQ_BIT       0x00000080u

/* completion generation: bumped on every push; the +0x24 read
 * snapshots it, and the driver's write-back ack clears the request
 * only if no new completion landed in between. */
static unsigned gd_gen_snapshot[GDMA_MAX_CH];
#define C_INIT10        0x10u
#define C_INIT28        0x28u

#define GDMA_MAX_RINGS  20u            /* data_200929c4 = 0x14, live */
#define RING_TABLE_PTR  0x200929a8u    /* -> 0x2000c718, live */
#define DEPTH_OFCell    16u

/* completion cookie FIFO per channel */
#define GDMA_CK_FIFO    16u

typedef struct {
    uint32_t reg[GDMA_CH_SIZE / 4];
    /* engine-side completion state */
    uint32_t ck[GDMA_CK_FIFO];
    uint8_t  ck_ring[GDMA_CK_FIFO];
    unsigned ck_head, ck_tail;         /* FIFO of pending cookies */
    uint32_t status;                   /* mirror of bits 6+r pending */
    bool     irq_pending;
    unsigned published, completed, copies;
} N1GdmaChan;

static struct {
    MemoryRegion mmio[GDMA_MAX_CH];
    N1GdmaChan ch[GDMA_MAX_CH];
    void *nvic;
    CPUState *cs;
    unsigned pubs, irq72, irq73, skipped, badring, transports;
    bool log_on;
    bool fifo_all;
    /* deferred completion: the synchronous publish inside the
     * ctrl+0x04 store let exception 0x72/0x73 fire mid-way through
     * GDMA_SendChannelLists, and the firmware's scheduler gate
     * (0x118d2e) tripped on the resulting wake context — the BH runs
     * the completion after the current guest block finishes.
     * Each entry SNAPSHOTS the door pair (r10): GDMA_SendChannelLists
     * 0x14065c stores the door pair PER LIST (walk sent(+0x12)..write
     * (+0x10) to the first 0xc0 terminator, door getter gets the list's
     * FIRST cell, then re-queues the ring while sent != write) — so two
     * door stores can land in one guest block, and the per-channel
     * ctrl+0x00 register holds only the LAST one.  Reading it at BH run
     * time completed one list twice and never completed the other
     * (the cookie/terminator mismatch -> udf 0x140B9A, r9 run5/run7).
     * The BH must process the door VALUE captured at the store. */
    QEMUBH *bh;
    unsigned bh_chan[64], bh_head, bh_tail;
    uint32_t bh_door[64];
} gd;

/* ---- helpers ------------------------------------------------------- */

static inline uint32_t rd32(uint32_t addr)
{
    uint8_t b[4];
    cpu_physical_memory_read(addr, b, 4);
    return b[0] | (b[1] << 8) | (b[2] << 16) | ((uint32_t)b[3] << 24);
}

static inline uint16_t rd16(uint32_t addr)
{
    uint8_t b[2];
    cpu_physical_memory_read(addr, b, 2);
    return b[0] | (b[1] << 8);
}

static inline void wr32(uint32_t addr, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8),
                     (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    cpu_physical_memory_write(addr, b, 4);
}

/* plain 20-bit windowing (the door getter's translation, live-verified:
 * 0x20085f80 <-> 0x43485f80) */
static inline uint32_t win_to_ram(uint32_t a)
{
    return 0x20000000u | (a & 0xfffffu);
}

/* ---- descriptor direction (r9, T1 — settled) ------------------------
 * IPC_GdmaTransfer 0x1238B0 packs each triple {X, Y, len} as
 * entry+0 = translate(Y) (the door getter's 0x434 form), entry+8 = X,
 * entry+0x10 = len; GDMA_WriteXfersList 0x14045C repacks entry+0 -> the
 * cell words D+0..3 (+D+4 hi) and entry+8 -> D+5..8.  So in the CELL
 * A = D+0..4 is the translated (local-alias) address and B = D+5..8 is
 * the raw address.  For CORE_INFRA_RECEIVER_SendReadIndexToSender
 * 0x101B3C (dictionary name) the triple is {rc+4, ctrl+4, 4}: A = OUR
 * ridx cell, B = rc+4 = the SENDER's mirror cell.  The echo therefore
 * copies A -> B: the consumer publishes its read cursor into the
 * sender's record.  The r8 direction (B -> A) made the engine copy the
 * (empty) peer record over our live ridx — the double InitDone(1)
 * traced in r9-t1-run2/run3 (udf 0x1019DC).  MSWP {A = page tag,
 * B = 0x43b00000} under this reading = "page into the working window";
 * its data placement was never verified in r8 (only the completion).
 * A window-form (0x434xxxxx) SOURCE resolves through the plain 20-bit
 * window: the transport descriptors name LOCAL cells in transport form
 * (the door value 0x43485f80 = local cell 8, live-verified in r8). */
static inline uint32_t src_resolve(uint32_t a)
{
    return (a >= 0x43400000u && a < 0x43500000u) ? win_to_ram(a) : a;
}

/* source windows the engine may copy from (known RAM backings) */
static bool src_plausible(uint32_t a)
{
    return (a >= 0x100000u && a < 0x700000u) ||        /* image/alias */
           (a >= 0x20000000u && a < 0x20100000u) ||    /* DATA RAM */
           (a >= 0x42000000u && a < 0x42100000u) ||    /* PRAM */
           (a >= 0x42600000u && a < 0x42e00000u) ||    /* ring pools */
           (a >= 0x43400000u && a < 0x43500000u) ||    /* transport alias */
           (a >= 0x43b00000u && a < 0x43c00000u) ||    /* MSWP window */
           (a >= 0x4b000000u && a < 0x4b400000u);      /* MSWP page pool
                                                         (radio RAM, base
                                                         named by the WF
                                                         module cell
                                                         0x4B320688) */
}

/* destination normalisation; returns false when the copy must be
 * skipped (unknown window).  Doorbell-window destinations are passed
 * through unchanged (the TXCAP doorbell device owns that window). */
static bool dst_resolve(uint32_t a, uint32_t *out, bool *door)
{
    *door = false;
    if (a >= 0x43400000u && a < 0x43500000u) {
        *out = win_to_ram(a);
        return true;
    }
    if (a >= 0x43c3c000u && a < 0x43c5c000u) {
        *out = a;
        *door = true;                  /* door-register publish */
        return true;
    }
    if ((a >= 0x20000000u && a < 0x20100000u) ||
        (a >= 0x42000000u && a < 0x42100000u) ||
        (a >= 0x42600000u && a < 0x42e00000u) ||
        (a >= 0x43b00000u && a < 0x43c00000u) ||
        (a >= 0x4b000000u && a < 0x4b400000u) ||
        (a >= 0x100000u && a < 0x700000u)) {
        *out = a;
        return true;
    }
    return false;
}

/* Peer-owned WFL SRAM and IPC windows. Check the complete transfer,
 * including its last byte, before accepting an additional DMA range. */
static bool lmac_window(uint32_t addr, uint32_t length)
{
    uint32_t base = addr & ~0x00800000u; /* 5 GHz has the same layout */

    return (base >= 0x44210000 && base < 0x44220000 &&
            length <= 0x44220000 - base) ||
           (base >= 0x44080000 && base < 0x440b0000 &&
            length <= 0x440b0000 - base);
}

static bool lmac_destination(uint32_t addr, uint32_t length, uint32_t *phys)
{
    uint32_t base = addr & ~0x00800000u;

    if (lmac_window(addr, length) ||
        ((base == 0x44100170 || base == 0x44100174) && length == 4)) {
        *phys = addr;
        return true;
    }
    return false;
}

/* ---- the engine ---------------------------------------------------- */

static void gdma_complete_list(unsigned ch, uint32_t first_cell,
                               uint32_t term_cell, uint32_t cookie);

/* Process one published list.  door = ctrl+0x00 (translated first
 * cell) as captured at the ctrl+0x04 store — NOT re-read from the
 * register at run time (two door stores per guest block: the register
 * holds only the last pair; see the bh comment). */
static void gdma_publish(unsigned ch, uint32_t door)
{
    N1GdmaChan *c = &gd.ch[ch];
    uint32_t cell, start;
    unsigned i;
    uint32_t maxr;

    gd.pubs++;
    c->published++;
    if (!(door >= 0x43400000u && door < 0x43500000u)) {
        /* door not in the transport window: nothing to fetch */
        return;
    }
    cell = start = win_to_ram(door);
    maxr = rd32(0x200929c4u);
    if (maxr == 0 || maxr > 32) {
        return;                        /* GDMA_Init not run yet */
    }

    for (i = 0; i < 256u; i++) {
        uint8_t c16[16];
        uint8_t state;

        cpu_physical_memory_read(cell, c16, 16);
        state = c16[0x0f];
        if (state == 0xc0u) {
            /* terminator: first word = the cookie */
            uint32_t cookie = rd32(cell);
            gdma_complete_list(ch, start, cell, cookie);
            return;
        }
        if (state == 0xffu) {
            /* walked into a free cell — the list is not contiguous;
             * stop (should not happen at publication time) */
            if (gd.log_on) {
                qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u publish: free"
                              " cell at %08x after %u descriptors\n",
                              ch, cell, i);
            }
            return;
        }
        /* descriptor cell (r9 direction, settled): A = src = +0..3
         * (+hi at 4), B = dst = +5..8, len = +0xa..0xc.  A in the
         * transport form (0x434xxxxx) names a LOCAL cell — resolve it
         * through the plain 20-bit window. */
        {
            uint32_t src = rd32(cell);
            uint32_t dst = c16[5] | ((uint32_t)c16[6] << 8) |
                           ((uint32_t)c16[7] << 16) |
                           ((uint32_t)c16[8] << 24);
            uint32_t len = c16[0x0a] | ((uint32_t)c16[0x0b] << 8) |
                           ((uint32_t)c16[0x0c] << 16);
            uint32_t dphys;
            bool doorw;

            if (len > 0x40000u) {
                if (gd.log_on) {
                    qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                  " len %u clamped\n", ch, cell, len);
                }
                len = 0x40000u;
            }
            /* The firmware also uses high byte 1 for its MSWP page pool
             * (the platform-provided host window in n1.c). That window
             * has its own RAM backing. Keep it separate from ACIPC. */
            bool pool_read = c16[4] == 1 && c16[9] == 0 &&
                             src >= 0x4b000000 && src <= 0x4b200000 - len &&
                             dst >= 0x43b00000 && dst <= 0x43c00000 - len;
            bool pool_write = c16[9] == 1 && c16[4] == 0 &&
                              dst >= 0x4b000000 && dst <= 0x4b200000 - len &&
                              src >= 0x43b00000 && src <= 0x43c00000 - len;

            /* sub_1480e4 and sub_1481bc encode host IOVAs with a PCIe
             * bias of 1 in the high byte. Do not truncate the address. */
            if (len && (c16[4] || c16[9]) && !pool_read && !pool_write) {
                bool to_host = c16[9] != 0;
                uint64_t iova = to_host ? dst : src;
                uint32_t local = to_host ? src : dst;
                uint8_t hi = to_host ? c16[9] : c16[4];

                iova |= (uint64_t)(hi - 1) << 32;
                if (!(c16[4] && c16[9]) &&
                    n1_host_dma(iova, local, len, to_host)) {
                    c->copies++;
                } else {
                    gd.skipped++;
                    if (gd.log_on) {
                        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                      " unmapped %02x:%08x -> %02x:%08x"
                                      " len=%u\n", ch, cell, c16[4], src,
                                      c16[9], dst, len);
                    }
                }
                cell += 16;
                continue;
            }
            src = src_resolve(src);
            if (len != 0 && dst == 0) {
                /* B = 0: "no local destination — the transport takes
                 * it to the peer".  In the flat model both sides share
                 * the memory and the bytes are already in place at the
                 * outbox buffer A; the peer model picks the message up
                 * by polling its ring (cell widx/ridx).  Do NOT count
                 * these as skipped: the cell accounting (cookie count
                 * vs the ring record's count) covers every descriptor. */
                gd.transports++;
                if (gd.log_on) {
                    qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                  " transport send %08x (%u bytes) to peer"
                                  " attr=%02x\n", ch, cell, src, len,
                                  c16[0x0f]);
                }
            } else if (len != 0 &&
                       (src_plausible(src) ||
                        (getenv("N1_LMAC") && lmac_window(src, len))) &&
                       (dst_resolve(dst, &dphys, &doorw) ||
                        (getenv("N1_LMAC") &&
                         lmac_destination(dst, len, &dphys)))) {
                if (len <= 0x4000u) {
                    uint8_t buf[0x4000];

                    cpu_physical_memory_read(src, buf, len);
                    cpu_physical_memory_write(dphys, buf, len);
                    c->copies++;
                    if (gd.log_on) {
                        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                      " copy %08x -> %08x (%u bytes)"
                                      " attr=%02x param=%02x%s\n",
                                      ch, cell, src, dphys, len,
                                      c16[0x0f], c16[9],
                                      doorw ? " [doorbell]" : "");
                    }
                } else {
                    /* big transfer: chunked so no giant stack buffer */
                    uint32_t off;

                    for (off = 0; off < len; off += 0x1000u) {
                        uint8_t chunk[0x1000];
                        uint32_t n = len - off > 0x1000u ?
                                     0x1000u : len - off;

                        cpu_physical_memory_read(src + off, chunk, n);
                        cpu_physical_memory_write(dphys + off, chunk, n);
                    }
                    c->copies++;
                    if (gd.log_on) {
                        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                      " bigcopy %08x -> %08x (%u bytes)\n",
                                      ch, cell, src, dphys, len);
                    }
                }
            } else if (len != 0) {
                gd.skipped++;
                if (gd.log_on) {
                    qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u desc@%08x"
                                  " copy skipped (src=%08x dst=%08x"
                                  " len=%u)\n", ch, cell, src, dst, len);
                }
            }
        }
        cell += 16u;
    }
    if (gd.log_on) {
        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u publish: no terminator"
                      " after 256 cells (door %08x)\n", ch, door);
    }
}

static void gdma_complete_list(unsigned ch, uint32_t first_cell,
                               uint32_t term_cell, uint32_t cookie)
{
    N1GdmaChan *c = &gd.ch[ch];
    unsigned ring = cookie >> 24;
    unsigned count = (cookie >> 16) & 0xffu;
    uint32_t maxr = rd32(0x200929c4u);

    if (ring >= maxr || count == 0) {
        gd.badring++;
        if (gd.log_on) {
            qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u bad cookie %08x"
                          " (ring %u count %u)\n", ch, cookie, ring, count);
        }
        return;
    }
    c->completed++;

    /* r9 (0x140B9A probe): the firmware's GetAllCompletionsFromHw
     * 0x140AE0 checks the pushed cookie against the cell at
     * base + (scan + byte2 - 1)*16 — log OUR accounting next to the
     * driver's ring record (+0x14 scan index) so a drift shows. */
    if (gd.log_on) {
        uint32_t rec = rd32(RING_TABLE_PTR) + 0x20u * ring;

        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u done: term@%08x"
                      " cookie=%08x (ring=%u cells=%u cnt=%u)"
                      " rec+14=%08x first=%08x\n", ch, term_cell, cookie,
                      ring, (cookie >> 16) & 0xffu, cookie & 0xffffu,
                      rd32(rec + 0x14u), first_cell);
    }

    if (gd.fifo_all || ring < 6) {
        /* interrupt-path rings: cookie FIFO + status bit + IRQ.
         * The driver writes cell+0xE and rec+0x14 itself. */
        unsigned nxt = (c->ck_tail + 1u) % GDMA_CK_FIFO;

        if (nxt != c->ck_head) {
            c->ck[c->ck_tail] = cookie;
            c->ck_ring[c->ck_tail] = ring;
            c->ck_tail = nxt;
        } else if (gd.log_on) {
            qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u cookie FIFO full,"
                          " cookie %08x dropped\n", ch, cookie);
        }
        if (!gd.fifo_all) {
            c->status |= 1u << (6 + ring);
        }
        /* Every new hardware completion asserts the level. A previous
         * event may still be acknowledged by the running ISR. The NVIC
         * coalesces duplicate requests and latches a request while active. */
        if (!c->irq_pending || gd.fifo_all) {
            c->irq_pending = true;
            if (gd.nvic) {
                unsigned exc = (ch == 0) ? 0x72u : 0x73u;

                armv7m_nvic_set_pending(gd.nvic, exc, false);
                if (ch == 0) {
                    gd.irq72++;
                } else {
                    gd.irq73++;
                }
                if (gd.log_on) {
                    qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u completion"
                                  " ring %u cookie %08x -> exception"
                                  " %#x\n", ch, ring, cookie, exc);
                }
            }
        }
    } else {
        /* no-interrupt rings: complete straight into the ring record
         * (GetCompletedListCookie consumes via scan != consumer). */
        uint32_t rec = rd32(RING_TABLE_PTR) + 0x20u * ring;
        uint32_t base = rd32(rec);
        uint16_t scan = rd16(rec + 0x14u);
        uint8_t cntb = (uint8_t)count;

        if (base >= 0x20000000u && base < 0x50000000u) {
            uint8_t st;

            cpu_physical_memory_read(base + (uint32_t)scan * 16u + 0x0fu,
                                     &st, 1);
            if (st == 0xffu) {
                scan = 0;
            }
            /* count byte on the FIRST cell of the list */
            cpu_physical_memory_write(base + (uint32_t)scan * 16u + 0x0eu,
                                      &cntb, 1);
            scan = (uint16_t)(scan + count);
            cpu_physical_memory_read(base + (uint32_t)scan * 16u + 0x0fu,
                                     &st, 1);
            if (st == 0xffu) {
                scan = 0;
            }
            wr32(rec + 0x14u, (rd32(rec + 0x14u) & 0xffff0000u) | scan);
        }
        if (gd.log_on) {
            qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u completion ring %u"
                          " cookie %08x (direct cells)\n", ch, ring, cookie);
        }
    }
    (void)first_cell;
    (void)term_cell;
}

/* ---- MMIO device --------------------------------------------------- */

static uint64_t gdma_mmio_read(void *opaque, hwaddr off, unsigned size)
{
    unsigned ch = (uintptr_t)opaque;
    N1GdmaChan *c = &gd.ch[ch];

    if (size != 4) {
        /* driver only does word accesses; be permissive anyway */
    }
    switch (off) {
    case C_COOKIE:
    {
        /* pop one completion cookie; keep the status bit while more
         * cookies for the same ring are queued */
        uint32_t ck = 0;

        if (c->ck_head != c->ck_tail) {
            unsigned i, ring;
            bool more;

            ck = c->ck[c->ck_head];
            ring = c->ck_ring[c->ck_head];
            c->ck_head = (c->ck_head + 1u) % GDMA_CK_FIFO;
            more = false;
            for (i = c->ck_head; i != c->ck_tail;
                 i = (i + 1u) % GDMA_CK_FIFO) {
                if (c->ck_ring[i] == ring) {
                    more = true;
                    break;
                }
            }
            if (!gd.fifo_all && !more) {
                c->status &= ~(1u << (6 + ring));
            }
        }
        return ck;
    }
    case C_STATUS:
        if (gd.fifo_all) {
            return ((c->ck_tail + GDMA_CK_FIFO - c->ck_head) %
                    GDMA_CK_FIFO) << 6;
        }
        return c->status;
    case C_IRQREQ:
        gd_gen_snapshot[ch] = c->completed;    /* snapshot for the ack */
        return c->irq_pending ? C_IRQ_BIT : 0u;
    default:
        if (off < GDMA_CH_SIZE && (off & 3u) == 0) {
            return c->reg[off / 4];
        }
        return 0;
    }
}

/* the deferred publish: runs after the current guest block finishes,
 * so the completion exception fires at a clean instruction boundary
 * instead of inside the driver's door store */
static void gdma_bh(void *opaque)
{
    while (gd.bh_head != gd.bh_tail) {
        unsigned ch = gd.bh_chan[gd.bh_head];
        uint32_t door = gd.bh_door[gd.bh_head];

        gd.bh_head = (gd.bh_head + 1u) % 64u;
        gdma_publish(ch, door);
    }
    /* Consumers can return credits as soon as the last store in a
     * published list is visible. Never call back during a CPU store. */
    n1_ipc_peer_dma_done();
}

static void gdma_mmio_write(void *opaque, hwaddr off, uint64_t v,
                            unsigned size)
{
    unsigned ch = (uintptr_t)opaque;
    N1GdmaChan *c = &gd.ch[ch];

    if (off >= GDMA_CH_SIZE || (off & 3u) != 0) {
        return;
    }
    c->reg[off / 4] = (uint32_t)v;
    switch (off) {
    case C_DOOR_VAL:
        /* the door pair is complete: the list is published — deferred
         * to the BH so the completion exception does not fire inside
         * the driver's door store (the scheduler-gate trip, live).
         * The SNAPSHOT of ctrl+0x00 goes with the entry: the BH must
         * complete exactly the list this store announced. */
        if (gd.bh) {
            unsigned nxt = (gd.bh_tail + 1u) % 64u;

            if (nxt != gd.bh_head) {
                gd.bh_chan[gd.bh_tail] = ch;
                gd.bh_door[gd.bh_tail] = c->reg[C_DOOR_ADDR / 4];
                gd.bh_tail = nxt;
            } else if (gd.log_on) {
                qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u BH queue full,"
                              " publish %08x dropped\n", ch,
                              c->reg[C_DOOR_ADDR / 4]);
            }
            qemu_bh_schedule(gd.bh);
        } else {
            gdma_publish(ch, c->reg[C_DOOR_ADDR / 4]);
        }
        break;
    case C_IRQREQ:
        /* the driver's read-writeback of the read value (request bit
         * set) = acknowledge; keep the request if a new completion
         * landed between the read and this write-back */
        if ((v & C_IRQ_BIT) && c->completed == gd_gen_snapshot[ch]) {
            c->irq_pending = false;
        }
        break;
    default:
        break;
    }
}

static const MemoryRegionOps gdma_ops = {
    .read = gdma_mmio_read,
    .write = gdma_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = false, },
    .impl = { .min_access_size = 4, .max_access_size = 4, },
};

/* ---- the host-event delivery (R8.3) -------------------------------- */

/*
 * Deliver ONE host event slot through the engine's own completion
 * path, exactly as a real ring-2 (channel 1) list completion would:
 *   1. the destination = the ACIPC event-array slot at the source-0
 *      record's "DMA-delivered" cursor (+6): T = *(0x2001d2d8),
 *      record 0 = T, base = *(T), dst = base + (u16 at T+6) * 0x28;
 *      the CURSORS ARE NOT TOUCHED — sub_175eec advances +6 itself
 *      from the completion cookie (writing +6 here would double-
 *      advance and trip the firmware's 0x532662 order check);
 *   2. the 0x28-byte slot is copied from `src` (the host-side slot
 *      image in guest RAM; the message = the last 0xc bytes at
 *      +0x18, type 0 = ATTACH = {00 00 00 00});
 *   3. the ring-2 descriptor cells are written (one descriptor +
 *      the 0xc0 terminator carrying the cookie — the driver's
 *      GetAllCompletionsFromHw validates the terminator word against
 *      the cookie and GetCompletedListCookie validates count/ring);
 *   4. the completion = the cookie {2<<24 | 2<<16 | 1} (2 cells,
 *      ONE delivered event slot) into the channel-1 ctrl block:
 *      the FIFO at +0x08, the status bit (6+2) at +0x1c, the request
 *      bit 7 at +0x24, and exception 0x73 — the firmware's own
 *      GetAllCompletionsFromHw(1) -> GDMA_Task(1) -> ring-2 done CB
 *      sub_147cb2 -> sub_176070(0) chain does everything else.
 */
void n1_gdma_ring2_deliver(uint32_t src)
{
    uint8_t b4[4], b2[2];
    uint32_t T = 0, rec0, base = 0, cursor6 = 0, dst;
    uint32_t ringtab, rec2, base2 = 0;
    uint16_t scan;
    uint32_t cookie = (2u << 24) | (2u << 16) | 1u;
    uint8_t cell0[16], cell1[16];

    cpu_physical_memory_read(0x2001d2d8u, b4, 4);
    T = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
    if (!(T >= 0x20000000u && T < 0x28000000u)) {
        qemu_log_mask(LOG_UNIMP, "n1-gdma: ring2 deliver: ACIPC ctx"
                      " table not ready (T=0x%08x)\n", T);
        return;
    }
    rec0 = T;                              /* source 0 record */
    cpu_physical_memory_read(rec0, b4, 4);
    base = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
    cpu_physical_memory_read(rec0 + 6u, b2, 2);
    cursor6 = b2[0] | (b2[1] << 8);
    if (!(base >= 0x20000000u && base < 0x28000000u)) {
        qemu_log_mask(LOG_UNIMP, "n1-gdma: ring2 deliver: source-0"
                      " slot array not ready (base=0x%08x)\n", base);
        return;
    }
    dst = base + cursor6 * 0x28u;

    /* the ring-2 descriptor cells */
    cpu_physical_memory_read(0x200929a8u, b4, 4);
    ringtab = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
    if (!(ringtab >= 0x20000000u && ringtab < 0x28000000u)) {
        return;
    }
    rec2 = ringtab + 0x20u * 2u;
    cpu_physical_memory_read(rec2, b4, 4);
    base2 = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
    if (!(base2 >= 0x20000000u && base2 < 0x28000000u)) {
        qemu_log_mask(LOG_UNIMP, "n1-gdma: ring2 deliver: descriptor"
                      " ring not configured (base2=0x%08x)\n", base2);
        return;
    }
    cpu_physical_memory_read(rec2 + 0x14u, b2, 2);
    scan = b2[0] | (b2[1] << 8);
    cpu_physical_memory_read(base2 + (uint32_t)scan * 16u + 0xfu,
                             cell1, 1);
    if (cell1[0] == 0xffu) {
        scan = 0;
    }

    /* descriptor cell: dst = base + cursor*0x28, src, len 0x28 */
    memset(cell0, 0, sizeof(cell0));
    cell0[0] = (uint8_t)dst;
    cell0[1] = (uint8_t)(dst >> 8);
    cell0[2] = (uint8_t)(dst >> 16);
    cell0[3] = (uint8_t)(dst >> 24);
    cell0[5] = (uint8_t)src;
    cell0[6] = (uint8_t)(src >> 8);
    cell0[7] = (uint8_t)(src >> 16);
    cell0[8] = (uint8_t)(src >> 24);
    cell0[0x0a] = 0x28;
    cell0[0x0d] = 0x03;
    cell0[0x0e] = 0x00;
    cell0[0x0f] = 0x40;
    memset(cell1, 0, sizeof(cell1));
    cell1[0] = (uint8_t)cookie;
    cell1[1] = (uint8_t)(cookie >> 8);
    cell1[2] = (uint8_t)(cookie >> 16);
    cell1[3] = (uint8_t)(cookie >> 24);
    cell1[0x0f] = 0xc0;
    cpu_physical_memory_write(base2 + (uint32_t)scan * 16u, cell0, 16);
    cpu_physical_memory_write(base2 + ((uint32_t)scan + 1u) * 16u,
                              cell1, 16);

    /* the copy itself: the slot image -> the event array */
    {
        uint8_t slot[0x28];

        cpu_physical_memory_read(src, slot, 0x28);
        cpu_physical_memory_write(dst, slot, 0x28);
        gd.ch[1].copies++;
    }

    /* the completion through the standard channel-1 path */
    gdma_complete_list(1, base2 + (uint32_t)scan * 16u,
                       base2 + ((uint32_t)scan + 1u) * 16u, cookie);
    qemu_log_mask(LOG_UNIMP, "n1-gdma: ring2 deliver: slot 0x%08x ->"
                  " event[%u] @0x%08x, cookie %08x, exception 0x73\n",
                  src, cursor6, dst, cookie);
}

/* ---- init / stats -------------------------------------------------- */

void n1_gdma_init(void *nvic)
{
    unsigned ch;

    memset(&gd, 0, sizeof(gd));
    gd.nvic = nvic;
    gd.cs = qemu_get_cpu(0);
    gd.log_on = getenv("N1_GDMA_LOG") != NULL;
    gd.fifo_all = g_strcmp0(getenv("N1_UNPATCHED"), "1") == 0;
    gd.bh = qemu_bh_new(gdma_bh, NULL);
    for (ch = 0; ch < GDMA_MAX_CH; ch++) {
        char name[16];

        snprintf(name, sizeof(name), "n1-gdma-ch%u", ch);
        memory_region_init_io(&gd.mmio[ch], NULL, &gdma_ops,
                              (void *)(uintptr_t)ch, name, GDMA_CH_SIZE);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            ch ? GDMA_CH1_BASE
                                               : GDMA_CH0_BASE,
                                            &gd.mmio[ch], 1);
    }
    qemu_log_mask(LOG_UNIMP, "n1-gdma: engine model armed (ctrl blocks"
                  " %08x/%08x, publication = ctrl+4 door store;"
                  " exceptions 0x72/0x73)\n", GDMA_CH0_BASE, GDMA_CH1_BASE);
}

void n1_gdma_dump(void)
{
    unsigned ch;

    for (ch = 0; ch < GDMA_MAX_CH; ch++) {
        N1GdmaChan *c = &gd.ch[ch];

        qemu_log_mask(LOG_UNIMP, "n1-gdma: ch%u published=%u completed=%u"
                      " copies=%u status=%08x irq=%u fifo=%u/%u\n",
                      ch, c->published, c->completed, c->copies, c->status,
                      c->irq_pending ? 1 : 0, c->ck_head, c->ck_tail);
    }
    qemu_log_mask(LOG_UNIMP, "n1-gdma: totals pubs=%u done=%u copies=%u"
                  " skipped=%u badring=%u exc72=%u exc73=%u"
                  " transports=%u\n",
                  gd.pubs, gd.ch[0].completed + gd.ch[1].completed,
                  gd.ch[0].copies + gd.ch[1].copies, gd.skipped,
                  gd.badring, gd.irq72, gd.irq73, gd.transports);
}

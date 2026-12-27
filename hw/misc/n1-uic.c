/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * n1-uic — UMAC interrupt-controller block 0x40000100..0x40000217
 * (N1_UIC=1; default OFF = the block stays unassigned).
 *
 * The installer sub_1109f8
 * takes the IRQ NUMBER and adds 0x10 itself, so the kernel slot =
 * exception = irq + 16; the kernel handler-table index = slot - 0xe =
 * irq + 2.
 *
 * Layout modelled:
 *   +0x104/108/10c/110/114/118/11c  enable words (plain load/store —
 *       the guest does the OR-set/AND-clear itself).  Route table by
 *       IRQ NUMBER: word k has IRQ base (0x20, 0x30, 0x50, 0x70,
 *       0x90, 0xb0, 0xd0), bit b = IRQ base+b; the exception number
 *       is base+b+16.
 *   +0x120 + 4*slot                 per-IRQ priority, store-only
 *       (the firmware writes the NVIC priority bytes itself at
 *       num-irq 272 — measured DIPR[50] = 0x80; no mirror here).
 *   +0x170 + 4*ch (ch 0..1)         event status latch: read = latch,
 *       write = OR-set (the peer raises bits; ch0 bit17 = RX
 *       completion event)
 *   +0x178 + 4*ch (ch 0..1)         event echo-clear, write-1-to-clear
 *       (the ISR's ack; de-asserts the machine line -> clears the
 *       QEMU pending bit via ICPR, bank = irq>>5)
 *
 * Wire: when the ch0 latch holds bit17 and the enable word +0x104
 * holds bit2 (IRQ 34), pend NVIC EXCEPTION 50 (= IRQ 34 + 16; the
 * QEMU API takes the exception/vector number).  The firmware's own
 * ISR sub_110934 -> ipc_event_regs_poll takes it through the kernel
 * vector table (0x180c88 = 0x178a59) and its own handler-table
 * registration (index 0x24) — the harness does NOT touch vectors or
 * handler tables (round-3 registration removed after the R4
 * off-by-16 correction).
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "exec/cpu-common.h"
#include "hw/core/cpu.h"
#include "exec/memattrs.h"
#include "system/address-spaces.h"
#include "hw/intc/armv7m_nvic.h"
#include "n1-irq.h"

/* Size stops BELOW 0x40000218: the catch-all MMIO serves the OS-tick
 * global counter at 0x40000218/0x21c/0x220 (n1.c n1_wifi_soc_read) and
 * the block must not steal those reads — boot hangs without it. */
#define N1_UIC_BASE   0x40000100u
#define N1_UIC_SIZE   0x118u
#define N1_UIC_NCH    4u

#define UIC_EN_OFF    0x04u          /* +0x104 first enable word  */
#define UIC_PRIO_OFF  0x20u          /* +0x120 priority bank      */
#define UIC_EV_OFF    0x70u          /* +0x170 event latch        */
#define UIC_ACK_OFF   0x78u          /* +0x178 echo-clear         */

/* RX-completion lane: latch ch0 bit17 + enable word0 bit2 = IRQ 34
 * (route: word +0x104 base IRQ 0x20, bit 2).  Exception number =
 * IRQ + 16 = 50; QEMU's armv7m_nvic_set_pending takes the
 * EXCEPTION number. */
#define UIC_RX_BIT      (1u << 17)
#define UIC_RX_EN_BIT   (1u << 2)
#define UIC_RX_IRQ      34u
#define UIC_RX_EXC      (UIC_RX_IRQ + 16u)

/* The UMAC CPU (for the ICPR de-assert write through its address
 * space — the NVIC/S CS region lives there). */
static CPUState *uic_cs;

/* Write a 32-bit value into the UMAC CPU's own address space (the
 * NVIC/S CS region lives there, not in plain system memory — the
 * n1.c worker-wake ICSR path uses cpu_get_address_space(cs, 0)). */
static void n1_uic_cpu_wr(uint64_t addr, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8),
                     (uint8_t)(v >> 16), (uint8_t)(v >> 24) };

    if (uic_cs) {
        address_space_write(cpu_get_address_space(uic_cs, 0), addr,
                            MEMTXATTRS_UNSPECIFIED, b, 4);
    } else {
        cpu_physical_memory_write(addr, b, 4);
    }
}

static struct {
    void *nvic;
    CPUState *cs;              /* UMAC CPU: mirror MMIO via its AS */
    MemoryRegion mmio;
    uint32_t en[7];
    uint32_t prio[(N1_UIC_SIZE - UIC_PRIO_OFF) / 4];
    uint32_t latch[N1_UIC_NCH];
    unsigned pends, writes;
} uic;

static void n1_uic_rearm(void)
{
    /* R7.3 generalisation: the WHOLE ch0 event group is served by
     * IRQ 34 (exception 50) - the ISR reads the latch and dispatches
     * per bit (bit17 = RX, bit16 = TX completion, others = wake 0/9).
     * Pend whenever any latched bit is set while the line is
     * enabled (the firmware's own ISER bit). */
    if (uic.latch[0] && (uic.en[0] & UIC_RX_EN_BIT) && uic.nvic) {
        uic.pends++;
        if (uic.pends <= 8 || (uic.pends % 50) == 0) {
            qemu_log_mask(LOG_UNIMP, "n1-uic: RX event -> NVIC pend"
                          " exception 50 (IRQ 34; #%u, latch0=0x%x"
                          " en=0x%x)\n", uic.pends, uic.latch[0],
                          uic.en[0]);
            armv7m_nvic_probe_exc(uic.nvic, UIC_RX_EXC, "before pend");
        }
        armv7m_nvic_set_pending(uic.nvic, UIC_RX_EXC, false);
        if (uic.pends <= 8 || (uic.pends % 50) == 0) {
            /* the true NVIC state (the SCS ISER reads above are not
             * reliable: the security-view aliasing returns garbage —
             * live-verified r10); this probe reads the NVIC's own
             * vectors + the CPU mask registers */
            armv7m_nvic_probe_exc(uic.nvic, UIC_RX_EXC, "after pend");
        }
    }
}

static uint64_t n1_uic_read(void *opaque, hwaddr off, unsigned size)
{
    if (off >= UIC_EN_OFF && off < UIC_EN_OFF + sizeof(uic.en)) {
        return uic.en[(off - UIC_EN_OFF) / 4];
    }
    if (off == UIC_EV_OFF || off == UIC_EV_OFF + 4) {
        return uic.latch[(off - UIC_EV_OFF) / 4];
    }
    if (off == UIC_ACK_OFF || off == UIC_ACK_OFF + 4) {
        return 0;                      /* ack regs read as zero */
    }
    if (off >= UIC_PRIO_OFF && off < sizeof(uic.prio) * 4 + UIC_PRIO_OFF) {
        return uic.prio[(off - UIC_PRIO_OFF) / 4];
    }
    if (off < UIC_PRIO_OFF) {
        return 0;                      /* bank header/ID words: zero */
    }
    return 0;
}

static void n1_uic_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    uic.writes++;
    if (uic.writes <= 24) {
        qemu_log_mask(LOG_UNIMP, "n1-uic: write +0x%03llx = 0x%llx\n",
                      (unsigned long long)off, (unsigned long long)v);
    }
    if (off >= UIC_EN_OFF && off < UIC_EN_OFF + sizeof(uic.en)) {
        uic.en[(off - UIC_EN_OFF) / 4] = (uint32_t)v;
        n1_uic_rearm();
        return;
    }
    /* The status/ack register pairs are INTERLEAVED per channel:
     * 0x170=st ch0, 0x174=st ch1, 0x178=ack ch0, 0x17c=ack ch1.
     * Switch on the EXACT offset — any bank-style range check
     * double-books the ack regs into the latch (that bug made every
     * poll's echo-clear re-OR the latch -> an exception-34 storm). */
    switch (off) {
    case UIC_EV_OFF + 0:                       /* +0x170 status ch0 */
    case UIC_EV_OFF + 4:                       /* +0x174 status ch1 */
    {
        unsigned ch = (unsigned)(off - UIC_EV_OFF) / 4;

        uic.latch[ch] |= (uint32_t)v;
        n1_uic_rearm();
        return;
    }
    case UIC_ACK_OFF + 0:                      /* +0x178 ack ch0 */
    case UIC_ACK_OFF + 4:                      /* +0x17c ack ch1 */
    {
        unsigned ch = (unsigned)(off - UIC_ACK_OFF) / 4;
        uint32_t oldv = uic.latch[ch];

        /* r10 (R2): every ack is visible — the ICPR write below clears
         * the NVIC pending of exception 50, so an ack racing the peer's
         * kick erases the just-pended interrupt. */
        qemu_log_mask(LOG_UNIMP, "n1-uic: ack ch%u +0x%03llx = %08x"
                      " (latch %08x -> %08x)%s\n", ch,
                      (unsigned long long)off, (uint32_t)v, oldv,
                      oldv & ~(uint32_t)v,
                      (ch == 0 && (oldv & UIC_RX_BIT) &&
                       !((oldv & ~(uint32_t)v) & UIC_RX_BIT)) ?
                          " -> ICPR exc50" : "");
        uic.latch[ch] &= ~(uint32_t)v;
        /* Model the level de-assert: the ISR's echo-clear drops the
         * machine line, i.e. clears the QEMU pending bit (ICPR
         * 0xE000E280, bank = IRQ>>5 = 1, bit = IRQ&31 = 2) — without
         * this the soft pend would never go away and the ISR would
         * re-take forever. */
        if (ch == 0 && (oldv & UIC_RX_BIT) && !(uic.latch[0] & UIC_RX_BIT)) {
            n1_uic_cpu_wr(0xE000E280u + 4u * (UIC_RX_IRQ >> 5),
                          1u << (UIC_RX_IRQ & 31u));
        }
        return;
    }
    default:
        break;
    }
    if (off >= UIC_PRIO_OFF) {
        unsigned idx = (off - UIC_PRIO_OFF) / 4;

        if (idx < sizeof(uic.prio) / sizeof(uic.prio[0])) {
            uic.prio[idx] = (uint32_t)v;
        }
        /* v1.0-dt: priority bytes are written by the firmware itself
         * (measured: NVIC DIPR[50] = 0x80 with no harness help). */
        return;
    }
}

static const MemoryRegionOps n1_uic_ops = {
    .read = n1_uic_read,
    .write = n1_uic_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

/* Called from n1_wifi_init under N1_UIC=1; nvic = the UMAC's NVIC. */
void n1_uic_init(void *nvic)
{
    memset(&uic, 0, sizeof(uic));
    uic.nvic = nvic;
    uic.cs = uic_cs = qemu_get_cpu(0);
    memory_region_init_io(&uic.mmio, NULL, &n1_uic_ops, NULL,
                          "n1-uic", N1_UIC_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        N1_UIC_BASE, &uic.mmio, 1);
    qemu_log_mask(LOG_UNIMP, "n1-uic: UMAC interrupt-controller block"
                  " 0x40000100 enabled (RX lane: latch0 bit17 + en0"
                  " bit2 -> exception 50 = IRQ 34 + 16)\n");
}

/*
 * Apple N1 Wi-Fi research machine — TX force recon + completion grants
 * (v1.0-cg, tx-grant-v2 branch).
 *
 * Two independent, env-gated facilities:
 *
 * 1. N1_TXSCAN=1 — live state recon for the TX path.  After the UMAC
 *    reaches stage 0x64 the transport-ring / completion-ring / mempool
 *    context tables are dumped (a few samples) so a forced TX can be
 *    armed against known-good ring state.  Purely passive.
 *
 * 2. N1_TX_GRANT=1 — TX completion grants (M2).  The passive TXCAP hook
 *    in n1.c only OBSERVES publishes into the doorbell window; nothing
 *    ever completes a TX, so after ~depth frames the TR ring goes full
 *    and ctm_send_core_buf queues everything on the waiting list.
 *    This module watches the TR producer tails (RAM, 0x2003a668+2r);
 *    when a 0x20-cell frame ring gains a cell whose completion has not
 *    been granted, it synthesizes the CR1 completion cell (layout from
 *    Binary-Ninja decoding of ctm_process_tx_completion's cell reader
 *    sub_11ca0c: +0x02 u16 door-word = TRring+0x10e, +0x04 u32 frame
 *    buf, +0x09 u8 count, +0x0c u32 token-word), bumps the CR1 producer
 *    (0x2003a814) and force-runs the TX-completion consumer
 *    ctm_process_tx_completion @0x11c9dc from the supervisor F1 idle
 *    window (same PC-rewrite mechanism as the RX injector; the RX
 *    trigger at 0x11bb88 in n1-rx.c is NOT touched — that one is the
 *    CR0/RX consumer and is load-bearing for RX injection).
 *
 * Live map (v1.0-cc BN session, +0xfb0 shift vs the old fwlog build):
 *   TR entry table    0x2003a820 + 0x0c*ring   71 rings
 *                       +0 u32 flags (low16 = dbIdx = 0x110+ring,
 *                                     bit16 = open, bit17 = 0x10-cell)
 *                       +4 u32 cell base, +0xa u16 depth (mgmt ring 1 = 9)
 *   TR tails          0x2003a668 + 2*ring      (producer)
 *   TR head1          0x2003a6f6 + 2*ring      (0x10-cell credit head)
 *   TR head2          0x2003a784 + 2*ring      (0x20-cell, TX-consumed)
 *   CR entry table    0x2003a650 + 0x0c*cr     (CR0 = RX, CR1 = TX)
 *   CR producer       0x2003a812 + 2*cr
 *   CR consumer       0x2003a816 + 2*cr
 *   mempool ctx       0x2003ad00 + 0x30*ring   (+8 bit0 busy, +0x14 len,
 *                                               +0x18 u16 ring,
 *                                               +0x20/+0x24 wqe linkage)
 *   waiting queue     0x20044560 + 4*(ring-1)
 *
 * Copyright (c) 2026 Vladislav Shevchenko and contributors
 * Licensed under the GNU GPL, version 2 or later.
 */

#include "qemu/osdep.h"
#include <string.h>
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "hw/core/boards.h"
#include "system/address-spaces.h"
#include "target/arm/cpu.h"
#include "hw/arm/n1.h"
#include "n1-air.h"

/* ---- firmware addresses (live image, BN + literal-pool verified) -- */
#define TXA_CTX_CELL   0x2001d540u   /* *(u32) -> UMAC ctx */
#define TXA_TR_ENT     0x2003a820u   /* + 0x0c*ring */
#define TXA_TR_TAIL    0x2003a668u   /* + 2*ring */
#define TXA_TR_HEAD1   0x2003a6f6u   /* + 2*ring */
#define TXA_TR_HEAD2   0x2003a784u   /* + 2*ring */
#define TXA_CR_ENT     0x2003a650u   /* + 0x0c*cr */
#define TXA_CR_PROD    0x2003a812u   /* + 2*cr */
#define TXA_CR_CONS    0x2003a816u   /* + 2*cr */
#define TXA_CTX        0x2003ad00u   /* + 0x30*ring */
#define TXA_WAITQ      0x20044560u   /* + 4*(ring-1) */

#define TX_CONSUMER    0x11c9dcu     /* ctm_process_tx_completion (thumb) */
/*
 * v1.0-cg.2 private execution window: the natural F1 stack
 * (0x2000cf00..0x2000d100) is too shallow for the forced TX chain
 * (send_item+mempool+token+send_core ≈ 0x130 bytes) — the overflow
 * smashes neighbouring firmware structures and the send epilogue
 * pops a foreign value as PC (prefetch abort pc=0x2000d048, the
 * class of every forced-TX crash this session).  Forced calls now
 * run on a private scratch stack inside idle __RXCLSF RAM and
 * return into a planted `b .` stub — a clean thread-mode window
 * both for ctm_send_item and the ctm_process_tx_completion force.
 */
/*
 * v1.0-cg.4: the scratch area lives in the __PSIMBU tail
 * (0x432000..0x432ff0), beyond the three psim staging engines
 * (0x430000+eng*0x5fe, end 0x4311fa).  The first cut used the
 * __RXCLSF window — idle on TX-only runs but LIVE classifier RAM
 * whenever an RX frame is injected (the natural consumer asserted
 * at 0x11b87e with the stack planted there).
 */
#define TX_STUB_VA     0x432e00u   /* planted `b .' idle stub */
#define TX_STACK_VA    0x432c00u   /* scratch stack top (grows down) */

/*
 * v1.0-cg.3 shared forced-call facility: scratch-stack call with a
 * clean supervisor resume.  The forced callee runs entirely on the
 * private stack and returns into the planted `b .' stub; the next
 * progress tick sees pc==stub and restores the supervisor F1 window
 * (pc 0x118ecd = the F1 epilogue, lr 0x118ebb, saved sp) so the
 * natural idle loop continues as if nothing happened.  The F1
 * stack itself is never touched below sp — the deep RX-consumer /
 * TX-send chains previously overflowed 0x2000cf00..0x2000d018 into
 * neighbouring firmware structures and left pc-poppable residue
 * (the pc=0x2000d048 prefetch-abort class: every forced-TX crash
 * and the delayed assert-park after consumed RX frames).
 */
#define TX_F1_EPIL 0x118ecdu       /* pop {r4,r5,r7,pc} of the F1 fn */
#define TX_F1_CALL 0x118ebbu       /* bl 0x14145c return (window lr) */
#define TX_F1_LO       0x14145cu   /* supervisor idle window (n1-rx.c) */
#define TX_F1_HI       0x141466u
#define TX_F1_LR       0x118ebbu   /* window signature lr */

static struct {
    bool armed;                    /* stub planted */
    bool live;                     /* a scratch call is in flight */
    uint32_t sp, lr, pc;           /* resume context (pc=0 -> F1) */
    uint32_t primask[2];           /* saved PRIMASK (M_REG_S) */
    uint64_t t_live;               /* v1.0-dr: when the call was armed */
    /*
     * v1.0-dr: the interrupted function's own frame ABOVE sp at arm
     * time.  While a forced chain parks inside, the event loop runs
     * at the same window depth and clobbers these slots (the RX lane
     * poisons sub_118e90's saved-lr slot [0x2000d028] with a
     * wait-node pointer); a resume then pops the poison again.
     * Snapshot at arm (clean state guaranteed — the CPU is stopped
     * at the window), restore before every resume.
     */
    uint32_t win_base;
    int win_n;
    uint32_t win[64];
} tx_sc;

void n1_tx_prelude(void);          /* called from n1_tx_tick first */
static bool n1_tx_scratch_call_at(ARMCPU *cpu, uint32_t va, uint32_t pc);
static void tx_window_snap(ARMCPU *cpu, uint32_t hi);
static void tx_window_restore(void);

/* Plant the stub lazily (idempotent).  The stub is `wfe; b .' — a
 * sleeping self-loop: a spinning `b .' TB self-chains and never
 * observes cpu_exit (a forced call's return then strands the vCPU at
 * the stub forever), while wfe parks the vCPU so the stub-resume can
 * wake it with halted=0 + qemu_cpu_kick (the proven park-window
 * recipe). */
static void tx_stub_plant(void)
{
    static const uint8_t stub[4] = { 0x20, 0xbf,   /* wfe */
                                     0xfe, 0xe7 }; /* b . */

    if (!tx_sc.armed) {
        cpu_physical_memory_write(TX_STUB_VA, stub, sizeof(stub));
        tx_sc.armed = true;
    }
}

/*
 * v1.0-cq: arg-carrying variants + busy flag — same mechanics as
 * the plain scratch call, callers in other translation units.
 */
bool n1_tx_scratch_call_va(ARMCPU *cpu, uint32_t va, uint32_t r0, uint32_t r1)
{
    cpu->env.regs[0] = r0;
    cpu->env.regs[1] = r1;
    return n1_tx_scratch_call(cpu, va);
}

bool n1_tx_scratch_busy(void)
{
    return tx_sc.live;
}

/*
 * Launch a forced call on the scratch stack from the F1 window.
 * cpu->env.regs[0..3] must already hold the arguments.  Returns
 * false when the CPU is not in the window.
 */
bool n1_tx_scratch_call(ARMCPU *cpu, uint32_t va)
{
    uint32_t pc = cpu->env.regs[15];

    if (!(pc >= TX_F1_LO && pc <= TX_F1_HI &&
          cpu->env.v7m.exception == 0 &&
          cpu->env.regs[14] == TX_F1_LR &&
          cpu->env.regs[13] >= 0x2000cf00u &&
          cpu->env.regs[13] <= 0x2000d100u)) {
        return false;
    }
    if (tx_sc.live) {
        return false;              /* v1.0-dr: never overwrite a
                                    * saved resume context */
    }
    tx_stub_plant();
    tx_sc.live = true;
    tx_sc.t_live = qemu_clock_get_ms(n1_harness_clock());
    tx_sc.pc = 0;                  /* F1-window resume */
    tx_sc.sp = cpu->env.regs[13];
    tx_sc.lr = cpu->env.regs[14];
    tx_sc.primask[0] = cpu->env.v7m.primask[0];
    tx_window_snap(cpu, 0x2000d100u);
    /*
     * Mask interrupts for the duration: the forced chain runs on a
     * foreign stack — if the 1-ms tick preempted it mid-flight the
     * scheduler would capture the scratch sp into the task's TCB and
     * pull the task onto our stack permanently (observed: the MLME
     * timeout path later unwinding through the scratch and popping
     * garbage as PC).  The chain is micro-seconds; unmasked again at
     * the stub-resume below.
     */
    cpu->env.v7m.primask[0] = 1;
    cpu->env.regs[13] = TX_STACK_VA;
    cpu->env.regs[14] = TX_STUB_VA | 1u;
    cpu->env.regs[15] = va;
    cpu_exit(CPU(cpu));
    return true;
}

/*
 * Scratch call from an arbitrary context (crash park, delay spin):
 * resume returns to the exact interruption point.
 */
static bool n1_tx_scratch_call_at(ARMCPU *cpu, uint32_t va, uint32_t pc)
{
    if (tx_sc.live) {
        return false;              /* v1.0-dr: never overwrite a
                                    * saved resume context */
    }
    tx_stub_plant();
    tx_sc.live = true;
    tx_sc.t_live = qemu_clock_get_ms(n1_harness_clock());
    tx_sc.pc = pc;
    tx_sc.sp = cpu->env.regs[13];
    tx_sc.lr = cpu->env.regs[14];
    tx_sc.primask[0] = cpu->env.v7m.primask[0];
    tx_window_snap(cpu, tx_sc.sp + 0x100u);
    cpu->env.v7m.primask[0] = 1;
    cpu->env.regs[13] = TX_STACK_VA;
    cpu->env.regs[14] = TX_STUB_VA | 1u;
    cpu->env.regs[15] = va;
    cpu_exit(CPU(cpu));
    CPU(cpu)->halted = 0;
    qemu_cpu_kick(CPU(cpu));
    return true;
}

/* v1.0-cq: arg-carrying park-context variant. */
bool n1_tx_scratch_call_at_va(ARMCPU *cpu, uint32_t va, uint32_t pc,
                              uint32_t r0, uint32_t r1)
{
    cpu->env.regs[0] = r0;
    cpu->env.regs[1] = r1;
    return n1_tx_scratch_call_at(cpu, va, pc);
}

/*
 * v1.0-dr: public no-arg park/spin-context variant (RX lane trigger
 * windows: post-consume delay spin 0x101630, crash park 0x118d2e,
 * idle loop).  Resumes at the exact interruption point.
 */
bool n1_tx_scratch_call_at_pc(ARMCPU *cpu, uint32_t va, uint32_t pc)
{
    return n1_tx_scratch_call_at(cpu, va, pc);
}

/*
 * v1.0-dr: snapshot the interrupted function's live frame above sp
 * (see the tx_sc comment) at scratch-arm time.
 */
static void tx_window_snap(ARMCPU *cpu, uint32_t hi)
{
    uint32_t base = cpu->env.regs[13];
    int words;

    if (base < 0x20000000u || base >= hi || hi - base > sizeof(tx_sc.win)) {
        tx_sc.win_n = 0;
        return;
    }
    words = (hi - base) / 4;
    cpu_physical_memory_read(base, tx_sc.win, words * 4);
    tx_sc.win_base = base;
    tx_sc.win_n = words;
}

static void tx_window_restore(void)
{
    if (tx_sc.win_n) {
        cpu_physical_memory_write(tx_sc.win_base, tx_sc.win,
                                  tx_sc.win_n * 4);
    }
}

/*
 * v1.0-dr: fault-time resume of an in-flight scratch call, called
 * from the n1 stale-pop absorber (hw/arm/n1.c) BEFORE the V7M fault
 * is delivered.  When a forced chain parks inside, the RTOS hands
 * the current task's stack to the event loop; when the chain's wait
 * completes the async resume can pop a poisoned saved-lr slot
 * (pc = even/0 -> INVSTATE HardFault, the lr=0x11967f class).  The
 * chain's real work is complete (or its park is moot by then), so
 * the honest continuation is the exact resume the scratch call
 * saved: same context n1_tx_prelude would restore.
 */
bool n1_tx_scratch_fault_resume(ARMCPU *cpu)
{
    if (!tx_sc.live) {
        return false;
    }
    tx_sc.live = false;
    tx_window_restore();
    cpu->env.v7m.primask[0] = tx_sc.primask[0];
    cpu->env.regs[13] = tx_sc.sp;
    if (tx_sc.pc) {
        /* park/spin-context call: resume exactly where it was */
        cpu->env.regs[15] = tx_sc.pc;
        cpu->env.regs[14] = tx_sc.lr;
    } else {
        /* F1-window call: resume at the F1 epilogue.  v1.0-dr:
         * regs[15] must be EVEN for M-profile (the T bit lives in
         * env->thumb; an odd regs[15] trips QEMU's misaligned-PC
         * assert in thumb_tr_translate_insn and SIGABRTs). */
        cpu->env.regs[14] = TX_F1_CALL;
        cpu->env.regs[15] = TX_F1_EPIL & ~1u;
    }
    cpu->env.thumb = 1;
    cpu_exit(CPU(cpu));
    CPU(cpu)->halted = 0;
    qemu_cpu_kick(CPU(cpu));
    return true;
}

/*
 * v1.0-cq: abandon an in-flight scratch call whose callee parked (or
 * derailed) instead of returning to the stub: unmask interrupts again
 * and leave the CPU wherever it is.  The saved resume context is
 * dropped — the caller decides what to do with the parked CPU (e.g.
 * fire the next call from the park window).
 */
void n1_tx_scratch_abandon(ARMCPU *cpu)
{
    if (tx_sc.live) {
        tx_sc.live = false;
        cpu->env.v7m.primask[0] = tx_sc.primask[0];
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-SCRATCH abandoned at"
                      " pc 0x%x\n", cpu->env.regs[15]);
    }
}

/*
 * Stub-window prelude: resume the supervisor after a scratch call
 * returned.  Runs on every progress tick regardless of the TX env
 * gates (RX-only runs use this too).
 */
void n1_tx_prelude(void)
{
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

    if (!cpu || !tx_sc.live ||
        (cpu->env.regs[15] != TX_STUB_VA &&
         cpu->env.regs[15] != TX_STUB_VA + 2)) {
        return;
    }
    tx_sc.live = false;
    tx_window_restore();
    cpu->env.v7m.primask[0] = tx_sc.primask[0];
    cpu->env.regs[13] = tx_sc.sp;
    if (tx_sc.pc) {
        /* park-context call: resume exactly where it was taken */
        cpu->env.regs[15] = tx_sc.pc;
        cpu->env.regs[14] = tx_sc.lr;
    } else {
        /* F1-window call: resume at the F1 epilogue (the proven
         * skip-rest return, lr = the window's bl return).  v1.0-dr:
         * even pc — the T bit lives in env->thumb. */
        cpu->env.regs[14] = TX_F1_CALL;
        cpu->env.regs[15] = TX_F1_EPIL & ~1u;
    }
    cpu_exit(CPU(cpu));
    CPU(cpu)->halted = 0;
    qemu_cpu_kick(CPU(cpu));
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-SCRATCH resume"
                  " (stub -> %#x, sp=%#x)\n", cpu->env.regs[15],
                  tx_sc.sp);
}
#define TX_F1_LO       0x14145cu     /* supervisor idle window (n1-rx.c) */
#define TX_F1_HI       0x141466u
#define TX_F1_LR       0x118ebbu
#define TX_F1_RET      0x118ecdu
#define TX_IDLE_LO     0x17aa1eu     /* wfi idle loop fallback */
#define TX_IDLE_HI     0x17aa34u

/* ---- small helpers ---------------------------------------------- */
static uint32_t tx_rd32(uint32_t va)
{
    uint32_t v = 0;

    cpu_physical_memory_read(va, &v, 4);
    return v;
}

static uint16_t tx_rd16(uint32_t va)
{
    uint16_t v = 0;

    cpu_physical_memory_read(va, &v, 2);
    return v;
}

static uint8_t tx_rd8(uint32_t va)
{
    uint8_t v = 0;

    cpu_physical_memory_read(va, &v, 1);
    return v;
}

static void tx_wr32(uint32_t va, uint32_t v)
{
    cpu_physical_memory_write(va, &v, 4);
}

static void tx_wr16(uint32_t va, uint16_t v)
{
    cpu_physical_memory_write(va, &v, 2);
}

/* ---- facility state ---------------------------------------------- */
enum {
    TXS_OFF = 0,     /* no env -> inert */
    TXS_PARSE,
    TXS_WAITSTAGE,   /* wait for UMAC stage 0x64 */
    TXS_SCAN,        /* TXSCAN: periodic table dump */
    TXS_GRANT,       /* TX_GRANT: watch tails, grant completions */
};

static struct {
    int state;
    int scan_n;                    /* dumps left */
    uint64_t t_stage, t_last;
    /* grant bookkeeping */
    uint16_t granted_tail[71];     /* tail value already granted, 0xffff=n/a */
    bool seen[71];                 /* ring observed */
    uint32_t grants;               /* cells granted total */
    uint32_t forced;               /* consumer force-runs */
    int delay_ms;
    int force_n;                   /* N1_TX_FORCE frame count */
    int sent;                      /* frames forced so far */
    int force_interval_ms;
    uint64_t t_send;
    uint64_t t_pending;            /* CR1 cell pending since (0=none) */
    uint32_t emu;                  /* emulated completions */
} tx = {
    .state = TXS_PARSE,
};

/* ---- stage helper ------------------------------------------------ */
static uint8_t tx_umac_stage(void)
{
    uint32_t ctx = tx_rd32(TXA_CTX_CELL);

    if (ctx >= 0x20000000u && ctx < 0x20080000u) {
        return tx_rd8(ctx + 0x6f);
    }
    return 0xff;
}

/* ---- TXSCAN: dump live ring tables -------------------------------- */
static void tx_scan_dump(void)
{
    static const int rings[] = { 0, 1, 2, 3, 4, 0x23, 0x24 };
    int i;

    qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN ---- TR/CR/ctx tables"
                  " ----\n");
    {   /* one-shot: runtime bytes at the tick veneers (file vs runtime) */
        static bool veneer_dumped;
        if (!veneer_dumped) {
            uint8_t b[16];
            cpu_physical_memory_read(0x102c8e, b, 16);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN veneers@0x102c8e"
                          " (runtime):");
            for (int k = 0; k < 16; k++) {
                qemu_log_mask(LOG_UNIMP, " %02x", b[k]);
            }
            qemu_log_mask(LOG_UNIMP, "\n");
            veneer_dumped = true;
        }
    }
    for (i = 0; i < (int)(sizeof(rings) / sizeof(rings[0])); i++) {
        int r = rings[i];
        uint32_t ent = TXA_TR_ENT + 0x0cu * (uint32_t)r;
        uint32_t flags = tx_rd32(ent);
        uint32_t base = tx_rd32(ent + 4);
        uint16_t depth = tx_rd16(ent + 0xa);
        uint16_t tail = tx_rd16(TXA_TR_TAIL + 2 * r);
        uint16_t h1 = tx_rd16(TXA_TR_HEAD1 + 2 * r);
        uint16_t h2 = tx_rd16(TXA_TR_HEAD2 + 2 * r);
        uint32_t ctxa = TXA_CTX + 0x30u * (uint32_t)r;
        uint32_t c8 = tx_rd32(ctxa + 8);
        uint32_t q = (r >= 1) ? tx_rd32(TXA_WAITQ + 4u * (uint32_t)(r - 1))
                              : 0;

        qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN TR[%d] flags=%#x"
                      " dbIdx=%#x base=%#x depth=%u mode=%u tail=%u"
                      " head1=%u head2=%u | ctx[%#x] buf=%#x size=%#x"
                      " fl=%#x tok=%04x len=%u ring=%u wqe=%08x%08x"
                      " | waitq=%#x\n",
                      r, flags, flags & 0xffff, base, depth,
                      tx_rd16(ent + 8) & 0xff, tail, h1, h2,
                      ctxa, tx_rd32(ctxa), tx_rd32(ctxa + 4), c8,
                      tx_rd16(ctxa + 0x10), tx_rd32(ctxa + 0x14),
                      tx_rd16(ctxa + 0x18), tx_rd32(ctxa + 0x24),
                      tx_rd32(ctxa + 0x20), q);
    }
    {
        int cr;

        for (cr = 0; cr < 2; cr++) {
            uint32_t ent = TXA_CR_ENT + 0x0cu * (uint32_t)cr;
            uint32_t gate = tx_rd32(ent);
            uint32_t base = tx_rd32(ent + 4);
            uint16_t depth = tx_rd16(ent + 0xa);

            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN CR%d gate=%#x"
                          " base=%#x depth=%u prod=%u cons=%u\n",
                          cr, gate, base, depth,
                          tx_rd16(TXA_CR_PROD + 2 * cr),
                          tx_rd16(TXA_CR_CONS + 2 * cr));
        }
        /* completion handler table (sub_11ca0c blx ip; ip = *0x2003a640) */
        {
            uint32_t tbl = tx_rd32(0x2003a640u);

            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN handler-tbl ptr"
                          " *(0x2003a640)=%#x", tbl);
            if (tbl) {
                qemu_log_mask(LOG_UNIMP, " [0]=%#x [1]=%#x",
                              tx_rd32(tbl), tx_rd32(tbl + 4));
            }
            qemu_log_mask(LOG_UNIMP, "\n");
        }
        /* transport anchor chain: **(0x2001d534) */
        {
            uint32_t ptr = tx_rd32(0x2001d534u);

            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN anchor *(0x2001d534)"
                          "=%#x", ptr);
            if (ptr >= 0x20000000u && ptr < 0x20100000u) {
                qemu_log_mask(LOG_UNIMP, " *(ptr)=%#x", tx_rd32(ptr));
            }
            qemu_log_mask(LOG_UNIMP, "\n");
        }
    }
    /* first CR1 cells, if any */
    {
        uint32_t base = tx_rd32(TXA_CR_ENT + 0x0c + 4);
        uint16_t prod = tx_rd16(TXA_CR_PROD + 2);
        uint16_t cons = tx_rd16(TXA_CR_CONS + 2);
        int k;

        if (base && prod != cons) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN CR1 pending cells"
                          " (prod=%u cons=%u):\n", prod, cons);
            for (k = 0; k < 4; k++) {
                uint8_t cell[0x20];

                cpu_physical_memory_read(base + (uint32_t)cons * 0x20u,
                                         cell, 0x20);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN CR1 cell[%u]:"
                              " %02x%02x%02x%02x %02x%02x%02x%02x"
                              " %02x%02x%02x%02x %02x%02x%02x%02x\n",
                              cons,
                              cell[3], cell[2], cell[1], cell[0],
                              cell[7], cell[6], cell[5], cell[4],
                              cell[11], cell[10], cell[9], cell[8],
                              cell[15], cell[14], cell[13], cell[12]);
                cons = (cons + 1) % 33u;
                if (cons == prod) {
                    break;
                }
            }
        }
    }
}

/* Hardware completion path for actual TR frames sent over n1-air. The
 * firmware owns the CR1 consumer, TR heads, and descriptor free lists.
 * sub_11ca0c reads +2 (0x10e + ring), +4 (identifier), +9 (count),
 * +12 (status in low byte, last sequence number in upper half).
 * A success here means handoff to the virtual medium, not a PHY ACK. */
typedef struct N1TxDone {
    uint8_t cell[32];
} N1TxDone;

static struct {
    QEMUBH *bh;
    N1TxDone pending[1024];
    unsigned head, count;
} completions;

static void tx_air_flush(void *opaque)
{
    const uint32_t cr1 = TXA_CR_ENT + 0x0c;
    uint32_t base = tx_rd32(cr1 + 4);
    uint16_t depth = tx_rd16(cr1 + 10);
    uint16_t prod = tx_rd16(TXA_CR_PROD + 2);
    uint16_t cons = tx_rd16(TXA_CR_CONS + 2);
    unsigned published = 0;

    if ((tx_rd32(cr1) & 0x30000) != 0x10000 ||
        base < 0x400000 || base > 0x42c000 - depth * 32u ||
        !depth || prod >= depth || cons >= depth) {
        return;
    }
    while (completions.count && (prod + 1) % depth != cons) {
        N1TxDone *done = &completions.pending[completions.head];

        cpu_physical_memory_write(base + prod * 32u, done->cell, 32);
        completions.head = (completions.head + 1) %
                           ARRAY_SIZE(completions.pending);
        completions.count--;
        prod = (prod + 1) % depth;
        published++;
    }
    if (published) {
        tx_wr16(TXA_CR_PROD + 2, prod);
        tx_wr32(0x40000170, 1u << 16);
        qemu_log_mask(LOG_UNIMP, "n1-air: TX CR1 count=%u prod=%u cons=%u"
                      " pending=%u UIC bit16\n", published, prod, cons,
                      completions.count);
    }
}

void n1_air_tx_complete(int ring, uint16_t token, uint16_t seq, bool sent)
{
    unsigned depth = ARRAY_SIZE(completions.pending);
    unsigned tail = (completions.head + completions.count) % depth;
    uint8_t *cell = completions.pending[tail].cell;

    if (completions.count == depth) {
        qemu_log_mask(LOG_UNIMP, "n1-air: TX completion FIFO full\n");
        return;
    }
    memset(cell, 0, 32);
    stw_le_p(cell + 2, ring + 0x10e);
    stw_le_p(cell + 4, token);
    stw_le_p(cell + 9, 1);
    cell[12] = sent ? 0 : 1;
    stw_le_p(cell + 14, seq);
    completions.count++;
    /* Do not interrupt the guest from inside its own MMIO publication. */
    if (!completions.bh) {
        completions.bh = qemu_bh_new(tx_air_flush, NULL);
    }
    qemu_bh_schedule(completions.bh);
}

/* ---- M2: grant synthesis ----------------------------------------- */

/*
 * Synthesize one CR1 completion cell for TR ring r, frame buffer buf,
 * token word tokw, and bump the CR1 producer.  Cell layout (BN,
 * sub_11ca0c): +0x02 u16 door word = TRring + 0x10e; +0x04 u32 frame
 * buffer; +0x09 u8 count (=1); +0x0c u32 token word (low byte type).
 */
static bool tx_grant_one(int r, uint32_t buf, uint32_t tokw)
{
    uint32_t ent = TXA_CR_ENT + 0x0c + 0;      /* CR1 entry */
    uint32_t gate = tx_rd32(ent);
    uint32_t base = tx_rd32(ent + 4);
    uint16_t depth = tx_rd16(ent + 0xa);
    uint16_t prod = tx_rd16(TXA_CR_PROD + 2);
    uint16_t cons = tx_rd16(TXA_CR_CONS + 2);
    uint8_t cell[0x20];

    if (!base || !depth) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT defer: CR1 not"
                      " ready (base=%#x depth=%u)\n", base, depth);
        return false;
    }
    if (gate & (1u << 17) || !(gate & (1u << 16))) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT defer: CR1 gate"
                      " %#x (need bit16=1 bit17=0)\n", gate);
        return false;
    }
    if ((uint16_t)(prod + 1) == cons) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT defer: CR1 full"
                      " (prod=%u cons=%u)\n", prod, cons);
        return false;
    }
    memset(cell, 0, sizeof(cell));
    *(uint16_t *)(cell + 0x02) = (uint16_t)(r + 0x10e);
    *(uint32_t *)(cell + 0x04) = buf;
    cell[0x09] = 1;
    *(uint32_t *)(cell + 0x0c) = tokw;
    cpu_physical_memory_write(base + (uint32_t)prod * 0x20u, cell,
                              sizeof(cell));
    tx_wr16(TXA_CR_PROD + 2, (uint16_t)((prod + 1) % depth));
    tx.grants++;
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT cell ring=%d buf=%#x"
                  " tokw=%#x @CR1[%u] prod %u->%u\n",
                  r, buf, tokw, prod, prod, (prod + 1) % depth);
    return true;
}

/*
 * Watch the TR tails of the 0x20-cell frame rings; when the producer
 * advances past what we have granted, read the new cells (they were
 * fully written by ctm_send_core_buf before the tail RMW) and grant a
 * completion for each.
 */
static void tx_grant_watch(void)
{
    int r;

    for (r = 0; r < 71; r++) {
        uint32_t ent = TXA_TR_ENT + 0x0cu * (uint32_t)r;
        uint32_t flags = tx_rd32(ent);
        uint32_t base = tx_rd32(ent + 4);
        uint16_t depth = tx_rd16(ent + 0xa);
        uint16_t tail = tx_rd16(TXA_TR_TAIL + 2 * r);
        uint16_t upto;

        /* open (bit16) frame rings only — bit17 marks 0x10-cell credit
         * rings that carry tokens, not frames */
        if (!base || !depth || (flags & (1u << 17))) {
            continue;
        }
        if (!tx.seen[r]) {
            tx.seen[r] = true;
            tx.granted_tail[r] = tail;
            continue;
        }
        upto = tx.granted_tail[r];
        while (upto != tail) {
            uint8_t cell[0x20];
            uint32_t buf, tokw;

            cpu_physical_memory_read(base + (uint32_t)upto * 0x20u,
                                     cell, 0x20);
            if (!(*(uint32_t *)(cell + 0x14) & (1u << 28))) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT skip"
                              " invalid cell ring=%d idx=%u\n", r, upto);
            } else {
                buf = *(uint32_t *)(cell + 4);
                tokw = *(uint16_t *)(cell + 0xc);
                if (!tx_grant_one(r, buf, tokw)) {
                    return;         /* CR1 not ready: retry next tick */
                }
            }
            upto = (upto + 1) % depth;
            tx.granted_tail[r] = upto;
        }
    }
}

/* Force-run ctm_process_tx_completion from the safe windows. */
static bool tx_force_consumer(void)
{
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;
    uint32_t pc;

    if (!cpu) {
        return false;
    }
    pc = cpu->env.regs[15];
    if (pc >= TX_F1_LO && pc <= TX_F1_HI &&
        cpu->env.v7m.exception == 0 &&
        cpu->env.regs[14] == TX_F1_LR &&
        cpu->env.regs[13] >= 0x2000cf00u &&
        cpu->env.regs[13] <= 0x2000d100u) {
        if (n1_tx_scratch_call(cpu, TX_CONSUMER)) {
            tx.forced++;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT trig F1 window"
                          " pc %#x -> 0x11c9dc (scratch call + resume)\n",
                          pc);
            return true;
        }
        return false;
    }
    /* post-panic park window (same recipe as n1-rx.c): keep granting
     * even after an orderly shutdown park */
    if (pc == 0x118d2eu) {
        n1_tx_scratch_call_at(cpu, TX_CONSUMER, pc);
        tx.forced++;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT trig park window"
                      " pc 0x118d2e -> 0x11c9dc (scratch call + park"
                      " resume)\n");
        return true;
    }
    return false;
}

/* ---- M1-forced TX (self-contained, park-returning) ---------------- */

#define TX_SEND_ITEM   0x11cca4u   /* ctm_send_item (thumb) */
#define TX_PARK        0x118d2eu   /* orderly shutdown park (wfi loop) */
#define TX_FRAME_VA    0x432000u   /* __PSIMBU tail, past eng2 */
#define TX_ITEM_VA     0x432040u

static const uint8_t tx_frame_probe[22] = {
    0x40, 0x00,                                   /* FC: probe request */
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,           /* DA broadcast */
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,           /* SA */
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,           /* BSSID */
    0x00, 0x00,                                   /* seq */
};

/* Re-plant the frame + item (firmware RAM can be re-used between
 * calls; same re-apply rule as N1_GDATA). */
static void tx_plant_frame(void)
{
    uint8_t item[0x30];
    uint8_t frame[24];

    memset(frame, 0, sizeof(frame));
    memcpy(frame, tx_frame_probe, sizeof(tx_frame_probe));
    memset(item, 0, sizeof(item));
    *(uint32_t *)(item + 0x00) = 0x20038580u;  /* WQE linkage (nonzero
                                                * for the send assert) */
    item[0x0c] = 0x01;                         /* rate-type TLV: legacy */
    item[0x0d] = 0x01;                         /* rate index */
    item[0x22] = 0x01;                         /* ring = 1 (mgmt) */
    cpu_physical_memory_write(TX_FRAME_VA, frame, sizeof(frame));
    cpu_physical_memory_write(TX_ITEM_VA, item, sizeof(item));
}

/*
 * Force ctm_send_item(frame, len, item) from the supervisor F1 idle
 * window or the orderly park.  LR returns into the park loop — the
 * natural F1-epilogue return path derails on the injected call chain.
 * Returning to the park loop allows the next frame to run.
 */
static bool tx_force_send(void)
{
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;
    uint32_t pc;
    static bool poked;

    if (!cpu) {
        return false;
    }
    pc = cpu->env.regs[15];
    if (pc >= TX_F1_LO && pc <= TX_F1_HI &&
        cpu->env.v7m.exception == 0 &&
        cpu->env.regs[14] == TX_F1_LR &&
        cpu->env.regs[13] >= 0x2000cf00u &&
        cpu->env.regs[13] <= 0x2000d100u) {
        if (!poked) {
            uint8_t one = 1;

            poked = true;
            cpu_physical_memory_write(0x2001dd48, &one, 1);
            cpu_physical_memory_write(0x20044b80, &one, 1);
        }
        tx_plant_frame();
        cpu->env.regs[0] = TX_FRAME_VA;
        cpu->env.regs[1] = 24;
        cpu->env.regs[2] = TX_ITEM_VA;
        if (n1_tx_scratch_call(cpu, TX_SEND_ITEM)) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-FORCE trig F1 window"
                          " pc %#x -> 0x11cca4 (scratch call + resume)\n",
                          pc);
            return true;
        }
        return false;
    }
    if (pc == TX_PARK) {
        /* post-panic park: the send runs on the scratch stack and the
         * stub-resume returns straight back into the park loop */
        tx_plant_frame();
        cpu->env.regs[0] = TX_FRAME_VA;
        cpu->env.regs[1] = 24;
        cpu->env.regs[2] = TX_ITEM_VA;
        n1_tx_scratch_call_at(cpu, TX_SEND_ITEM, pc);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-FORCE trig park window"
                      " -> 0x11cca4 (scratch call + park resume)\n");
        return true;
    }
    return false;
}

/*
 * Emulated completion (fallback when no safe firmware window exists):
 * perform sub_11ca0c's memory effects directly — advance head2[ring]
 * by count, bump the CR1 consumer cursor and publish the CR1 consumer
 * doorbell (the same u32 RMW the firmware consumer issues, so TXCAP
 * logs 'TXCAP CR1 consumer publish').  The real consumer force-run is
 * always preferred; this keeps the TX pipeline self-consistent when
 * the firmware context is crashed (forced-call aftermath).
 */
static void tx_grant_emulate(int r, int count)
{
    uint32_t ent = TXA_TR_ENT + 0x0cu * (uint32_t)r;
    uint16_t depth = tx_rd16(ent + 0xa);
    uint16_t h2 = tx_rd16(TXA_TR_HEAD2 + 2 * r);
    uint32_t crent = TXA_CR_ENT + 0x0c;
    uint16_t crdepth = tx_rd16(crent + 0xa);
    uint16_t cons = tx_rd16(TXA_CR_CONS + 2);
    uint32_t flags = tx_rd32(crent);
    uint32_t off = 0x1fffcu & (flags << 1);
    uint32_t w = 0;
    uint16_t nh = (uint16_t)((h2 + count) % depth);
    uint16_t nc = (uint16_t)((cons + 1) % crdepth);

    tx_wr16(TXA_TR_HEAD2 + 2 * r, nh);
    tx_wr16(TXA_CR_CONS + 2, nc);
    cpu_physical_memory_read(0x43c3c000u + off, &w, 4);
    if (flags & 1u) {
        w = (w & 0x0000ffffu) | ((uint32_t)nc << 16);
    } else {
        w = (w & 0xffff0000u) | nc;
    }
    cpu_physical_memory_write(0x43c3c000u + off, &w, 4);
    tx.emu++;
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT emu ring=%d head2"
                  " %u->%u CR1 cons %u->%u (+doorbell publish)\n",
                  r, h2, nh, cons, nc);
}

/* ---- main tick ---------------------------------------------------- */
void n1_tx_tick(void *opaque)
{
    uint64_t now = qemu_clock_get_ms(n1_harness_clock());

    if (completions.count) {
        tx_air_flush(NULL); /* CR1 may have been full at publication */
    }
    n1_tx_prelude();               /* stub-resume runs even when inert */
    if (tx.state == TXS_OFF) {
        return;
    }
    if (tx.state == TXS_PARSE) {
        const char *scan = getenv("N1_TXSCAN");
        const char *grant = getenv("N1_TX_GRANT");
        const char *force = getenv("N1_TX_FORCE");
        const char *d = getenv("N1_TX_DELAY");
        const char *iv = getenv("N1_TX_INTERVAL");
        bool any = false;

        tx.delay_ms = 1000;
        if (d) {
            tx.delay_ms = atoi(d);
        }
        tx.force_interval_ms = 1200;
        if (iv) {
            tx.force_interval_ms = atoi(iv);
        }
        if (force) {
            tx.force_n = atoi(force);
            if (tx.force_n < 0) {
                tx.force_n = 0;
            }
        }
        if (tx.force_n > 0) {
            static const uint8_t stub[2] = { 0xfe, 0xe7 };  /* b . */

            cpu_physical_memory_write(TX_STUB_VA, stub, sizeof(stub));
            tx.state = TXS_WAITSTAGE;
            tx.scan_n = 1;
            any = true;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-FORCE armed (%d"
                          " frame(s), interval %dms, scratch-stack +"
                          " stub-window recipe)\n",
                          tx.force_n, tx.force_interval_ms);
        }
        if (grant && strtoul(grant, NULL, 0)) {
            tx.state = TXS_WAITSTAGE;
            tx.scan_n = 2;          /* one dump before granting begins */
            any = true;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT armed"
                          " (CR1 completion synthesis + 0x11c9dc"
                          " force-run)\n");
        }
        if (scan && strtoul(scan, NULL, 0)) {
            tx.state = TXS_WAITSTAGE;
            tx.scan_n = 5;
            any = true;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXSCAN armed (5 dumps,"
                          " 3s apart)\n");
        }
        if (!any) {
            tx.state = TXS_OFF;
        }
        return;
    }
    if (tx.state == TXS_WAITSTAGE) {
        if (tx_umac_stage() == 0x64) {
            tx.t_stage = now;
            tx.state = TXS_SCAN;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TX stage 0x64 up\n");
        }
        return;
    }
    if (tx.state == TXS_SCAN) {
        if (tx.scan_n > 0 && now - tx.t_last >= 3000 &&
            now - tx.t_stage >= (uint64_t)tx.delay_ms) {
            tx.t_last = now;
            tx.scan_n--;
            tx_scan_dump();
            if (tx.scan_n == 0 && !getenv("N1_TX_GRANT") &&
                tx.force_n == 0) {
                tx.state = TXS_OFF;
            }
        }
        if ((getenv("N1_TX_GRANT") || tx.force_n > 0) &&
            now - tx.t_stage >= (uint64_t)tx.delay_ms + 1000) {
            tx.state = TXS_GRANT;
        }
        return;
    }
    if (tx.state == TXS_GRANT) {
        uint16_t prod, cons;

        tx_grant_watch();
        prod = tx_rd16(TXA_CR_PROD + 2);
        cons = tx_rd16(TXA_CR_CONS + 2);
        if (prod != cons) {
            if (!tx.t_pending) {
                tx.t_pending = now ? now : 1;
            }
            if (tx.t_pending && now - tx.t_pending > 700 &&
                getenv("N1_TX_GRANT_EMU")) {
                /* no safe firmware window materialised for the
                 * force-run — complete the cell's memory effects
                 * ourselves */
                uint32_t base = tx_rd32(TXA_CR_ENT + 0x0c + 4);
                uint8_t cell[0x20];
                uint16_t door;
                int r, cnt;

                cpu_physical_memory_read(base + (uint32_t)cons * 0x20u,
                                         cell, 0x20);
                door = *(uint16_t *)(cell + 2);
                r = (int)door - 0x10e;
                cnt = cell[9];
                if (r >= 0 && r <= 70 && cnt >= 1 && cnt <= 8) {
                    tx_grant_emulate(r, cnt);
                    tx.t_pending = 0;
                }
            }
            /*
             * N1_TX_GRANT_FORCE=0 (implied when N1_TX_GRANT_EMU is
             * set): the firmware consumer force-run is the real thing
             * (proven processing synthesized cells, fwlog site
             * 0x11ca95) but its post-processing asserts when forced
             * from handler-mode park contexts (empty-veneer lockup);
             * with EMU active complete purely on the QEMU side.
             */
            {
                static int force_mode = -1;

                if (force_mode < 0) {
                    const char *fm = getenv("N1_TX_GRANT_FORCE");

                    force_mode = fm ? atoi(fm) :
                                 (getenv("N1_TX_GRANT_EMU") ? 0 : 1);
                }
                if (force_mode) {
                    tx_force_consumer();
                }
            }
        } else {
            /*
             * forced-send pacing: only when the consumer is quiesced
             * (CR1 drained) AND every watched ring is fully granted,
             * so the mempool ctx is never busy and a ring-full never
             * occurs
             */
            if (tx.force_n > 0 && tx.sent < tx.force_n &&
                now - tx.t_send >= (uint64_t)tx.force_interval_ms) {
                int r;
                bool quiesced = true;

                for (r = 0; r < 71 && quiesced; r++) {
                    if (tx.seen[r] && tx.granted_tail[r] !=
                        tx_rd16(TXA_TR_TAIL + 2 * r)) {
                        quiesced = false;
                    }
                }
                if (quiesced && tx_force_send()) {
                    tx.sent++;
                    tx.t_send = now;
                }
            }
        }
        /*
         * Common ctx-free sweep (the firmware completion handler table
         * is NULL this boot, *(0x2003a640)=0, so nothing else clears
         * the mempool busy bit): every ring whose head2 has caught up
         * with its tail gets its ctx busy bit cleared so the next
         * mempool_new_buf does not assert.
         */
        {
            int r;

            for (r = 0; r < 71; r++) {
                uint32_t ctxa = TXA_CTX + 0x30u * (uint32_t)r;
                uint32_t fl = tx_rd32(ctxa + 8);
                uint16_t h2 = tx_rd16(TXA_TR_HEAD2 + 2 * r);
                uint16_t tail = tx_rd16(TXA_TR_TAIL + 2 * r);

                if ((fl & 1u) && h2 == tail) {
                    tx_wr32(ctxa + 8, fl & ~1u);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-GRANT"
                                  " ctx[%d]+8 %#x->%#x (busy clear,"
                                  " head2==tail=%u)\n",
                                  r, fl, fl & ~1u, h2);
                }
            }
        }
    }
}

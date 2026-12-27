/*
 * Apple N1 (Centauri, T2026) Wi-Fi firmware research machine.
 *
 * Boots the unmodified rkos (RTKit OS, AArch64) image extracted from the
 * iPhone 18 firmware FTAB container and traces every unknown SoC access.
 *
 * Copyright (c) 2026 Vladislav Shevchenko and contributors
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "exec/cputlb.h"
#include <string.h>
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "hw/arm/machines-qom.h"
#include "hw/core/boards.h"
#include "hw/core/irq.h"
#include "hw/core/loader.h"
#include "system/address-spaces.h"
#include "system/qtest.h"
#include "system/reset.h"
#include "system/tcg.h"
#include "target/arm/cpu.h"
#include "hw/arm/n1.h"
#include "hw/intc/armv7m_nvic.h"
#include "n1-host.h"
#include "n1-power.h"
#include "n1-air.h"
#include "n1-mbox.h"
#include "n1-sta.h"
#include "n1-datapath.h"
#include "n1-scan.h"
#include "n1-lmac.h"
#include "../misc/n1-gdma.h"
#include "../misc/n1-irq.h"
#include "../misc/n1-mswp.h"

#define TYPE_N1_MACHINE MACHINE_TYPE_NAME("n1")
OBJECT_DECLARE_SIMPLE_TYPE(N1MachineState, N1_MACHINE)

/*
 * rkos image map (FWSG descriptors, iPhone18,4 27.2b3):
 *   __TEXT   0x1000000 .. (entry 0x1000000, first insn B 0x1000294)
 *   __DATA   0x10a4000 ..
 *   __BT_CRA / __WIFI_C crashlog areas past 0x1160000.
 * Everything below 0x1000000 and above RAM is SoC MMIO space as seen by
 * the CCPU: subsystem windows (0x40000000..0x4c000000), timers, PMU, IPC.
 */
#define N1_RAM_BASE           0x1000000
#define N1_RAM_SIZE_DEFAULT   (128 * MiB)

/*
 * Catch-all spans the whole low 32 GiB of the CCPU physical space so that
 * probes of unmapped SoC MMIO are logged and read as zero instead of
 * faulting.  RAM (priority 0) and future named devices (priority >= 0)
 * always win over this region (priority -1000).
 */
#define N1_CATCHALL_BASE      0
#define N1_CATCHALL_SIZE      UINT64_C(0x800000000)
#define N1_CATCHALL_PRIORITY  -1000

/* State-ack blocks probed during early CCPU bring-up (see n1-state-ack.c). */
static const hwaddr n1_state_ack_bases[] = {
    0x49400000,
    0x4cc00000,
    0x49000000,
    0x4c800000,
    0x4c860000,
};

/* Progress tracer period (real-time ms). */
#define N1_PROGRESS_PERIOD_MS 500

/*
 * v1.0-dk: N1_CLOCK selects the time base for every harness timer and
 * clock read in hw/arm/n1*.c (progress heartbeat, doorbell poker, duo
 * OS tick, RX/TX injectors, golden/flag watches, worker wake).
 * Default (unset or "realtime") keeps the historical realtime base
 * bit-for-bit.  N1_CLOCK=virtual moves them all to
 * QEMU_CLOCK_VIRTUAL: without -icount virtual ~= realtime while the VM
 * runs, but combined with `-icount shift=N,align=off,sleep=off` virtual
 * time advances 2^N ns per guest instruction, so the whole harness
 * pacing (doorbells, OS ticks, inject delays) becomes a deterministic
 * function of guest progress instead of host wall time — immune to
 * host-load scheduling.  The guest-visible tick counter (n1_tick_read)
 * already runs on QEMU_CLOCK_VIRTUAL and is not affected by this
 * switch.  Additive knob: foreign environments that never set N1_CLOCK
 * see zero behavior change.
 */
QEMUClockType n1_harness_clock(void)
{
    static int mode = -1;

    if (mode < 0) {
        const char *e = getenv("N1_CLOCK");

        mode = (e && strcmp(e, "virtual") == 0) ?
               QEMU_CLOCK_VIRTUAL : QEMU_CLOCK_REALTIME;
    }
    return (QEMUClockType)mode;
}

/*
 * v1.0-dr: last-known-clean supervisor F1-window frame.  The F1
 * window (pc 0x14145c..0x141466, lr 0x118ebb) is the supervisor's
 * idle state: the F1 publisher (2 stores + bx lr) runs with sp
 * pointing straight at sub_118e90's saved {r4,r5,r7,lr}.  Sampled
 * on every progress tick whenever the signature matches, so the
 * stale-pop absorber can always restore the supervisor's idle
 * context when the cooperative stack window has been poisoned by
 * an interleaved park (the continuation IS the stack).
 */
static uint32_t n1_f1win_base;
static int n1_f1win_words;
static uint32_t n1_f1win[128];

static int rs_state;   /* v1.0-dt/dw: OS_Signal restore stage (shared) */

void n1_f1_window_sample(ARMCPU *cpu)
{
    CPUARMState *env = &cpu->env;
    uint32_t sp = env->regs[13];

    if (env->v7m.exception != 0 ||
        !(xpsr_read(env) & XPSR_T) ||
        env->regs[15] < 0x14145cu || env->regs[15] > 0x141466u ||
        env->regs[14] != 0x118ebbu ||
        sp < 0x2000cf00u || sp >= 0x2000d100u) {
        return;
    }
    n1_f1win_words = 0;
    if (0x2000d100u > sp) {
        uint32_t bytes = 0x2000d100u - sp;
        int words = bytes / 4;

        if (words > (int)(sizeof(n1_f1win) / sizeof(n1_f1win[0]))) {
            words = sizeof(n1_f1win) / sizeof(n1_f1win[0]);
        }
        cpu_physical_memory_read(sp, n1_f1win, words * 4);
        n1_f1win_words = words;
        n1_f1win_base = sp;
    }
}

/*
 * v1.0-dr: stale-pop absorber for the forced-call lanes, called from
 * arm_v7m_cpu_do_interrupt (target/arm/tcg/m_helper.c) BEFORE the
 * fault is logged or delivered.
 *
 * Mechanism (reproven dynamically this session): the UMAC is a
 * single-stack cooperative coroutine system.  A harness force-called
 * chain that parks inside (semaphore/psim/kernel-lock) hands the
 * current task's stack to the event loop; when the chain's wait
 * completes the async resume pops a poisoned saved-lr slot
 * (pc = even address or 0 -> T=0 -> INVSTATE UsageFault -> HardFault,
 * the pc=0x2000d048 / pc=0x0, lr=0x11967f class).  The chain's real
 * work (classify/parse/book/respond) is complete by then; the only
 * broken step is the forced call's return.  Absorb = restore the
 * snapshotted window frame (per-call from n1_tx_scratch_call, or
 * the last idle F1 window) and resume the saved context
 * (n1_tx_scratch_fault_resume), or the F1-window epilogue resume.
 * The firmware is not touched.
 *
 * Knob: N1_COR_FIXUP=1 enables (OPT-IN, default OFF — this is a
 * last-resort workaround for the residual park/resume hazard, NOT
 * the primary fix; the primary fix is the scratch-stack forced call,
 * N1_RX_SCRATCH, default on).  The "N1COR:" log prefix is the marker
 * tools/log-analyze.py already treats as benign evidence.
 */
bool n1_v7m_cor_resume(ARMCPU *cpu)
{
    CPUARMState *env = &cpu->env;
    static int absorbed;
    static int mode = -1;

    if (mode < 0) {
        const char *v = getenv("N1_COR_FIXUP");

        mode = (v && strtoul(v, NULL, 0)) ? 1 : 0;
    }
    if (!mode || absorbed >= 64) {
        return false;
    }
    if (env->v7m.exception != 0) {
        return false;              /* handler mode: not a stale-pop */
    }
    if (xpsr_read(env) & XPSR_T) {
        return false;              /* T=1: a real fault, not a bad pop */
    }
    if (!(env->regs[14] >= 0x100000u && env->regs[14] < 0x5c0000u)) {
        return false;              /* lr must be inside fw code */
    }
    {
        uint64_t fpc = env->regs[15], flr = env->regs[14],
                 fsp = env->regs[13];

        if (n1_tx_scratch_busy() &&
            n1_tx_scratch_fault_resume(cpu)) {
            absorbed++;
            qemu_log_mask(LOG_UNIMP,
                          "N1COR: stale-pop absorbed (#%d): fault"
                          " pc=0x%llx lr=0x%llx sp=0x%llx -> scratch"
                          " resume\n", absorbed, fpc, flr, fsp);
            return true;
        }
        /* No scratch call in flight: the poisoned frame belongs to
         * an event-loop continuation running at the supervisor
         * window depth.  Restore the last idle F1 window and resume
         * sub_118e90's epilogue: the supervisor returns to its
         * caller from the clean idle context (the skipped
         * continuation's work is the async MLME notify — stub-land
         * in this emulator). */
        if (fpc >= 0x2000cf00u && fpc < 0x2000d100u &&
            fsp >= 0x2000cf00u && fsp < 0x2000d100u) {
            absorbed++;
            if (n1_f1win_words) {
                cpu_physical_memory_write(n1_f1win_base, n1_f1win,
                                          n1_f1win_words * 4);
            }
            env->regs[13] = n1_f1win_words ? n1_f1win_base :
                            (uint32_t)fsp;
            /* even pc: the T bit lives in env->thumb (v1.0-dr) */
            env->regs[15] = 0x118eccu;
            env->regs[14] = 0x118ebbu;
            env->thumb = 1;
            qemu_log_mask(LOG_UNIMP,
                          "N1COR: stale-pop absorbed (#%d): fault"
                          " pc=0x%llx lr=0x%llx sp=0x%llx -> F1"
                          " window restore\n", absorbed, fpc, flr,
                          fsp);
            return true;
        }
    }
    return false;
}

struct N1MachineState {
    MachineState parent_obj;

    ARMCPU *cpu;
    DeviceState *aic;
    MemoryRegion soc_mmio;
    QEMUTimer *progress_timer;
    QEMUTimer *flag_timer;
    QEMUTimer *test_irq_timer;
    QEMUTimer *poke_timer;
    uint64_t poke_count;
    bool injected;
    bool inject_done;
    bool host_irq_latched;
    int32_t test_irq;
    uint64_t mmio_read_count;
    uint64_t mmio_write_count;
};

static bool n1_should_log_access(uint64_t count)
{
    /* Keep early discovery complete, then rate-limit tight polling loops. */
    return count <= 1024 || (count & (count - 1)) == 0;
}

static uint64_t n1_soc_mmio_read(void *opaque, hwaddr offset, unsigned size)
{
    N1MachineState *s = opaque;
    hwaddr address = N1_CATCHALL_BASE + offset;
    uint64_t value = 0;

    s->mmio_read_count++;
    if (n1_should_log_access(s->mmio_read_count)) {
        qemu_log_mask(LOG_UNIMP,
                      "n1: MMIO read  addr=0x%" HWADDR_PRIx
                      " size=%u -> 0x%" PRIx64 " pc=0x%" PRIx64
                      " count=%" PRIu64 "\n",
                      address, size, value,
                      s->cpu ? s->cpu->env.pc : 0, s->mmio_read_count);
    }
    return value;
}

static void n1_soc_mmio_write(void *opaque, hwaddr offset, uint64_t value,
                              unsigned size)
{
    N1MachineState *s = opaque;
    hwaddr address = N1_CATCHALL_BASE + offset;

    s->mmio_write_count++;
    if (n1_should_log_access(s->mmio_write_count)) {
        qemu_log_mask(LOG_UNIMP,
                      "n1: MMIO write addr=0x%" HWADDR_PRIx
                      " size=%u value=0x%" PRIx64 " pc=0x%" PRIx64
                      " count=%" PRIu64 "\n",
                      address, size, value,
                      s->cpu ? s->cpu->env.pc : 0, s->mmio_write_count);
    }
}

static const MemoryRegionOps n1_soc_mmio_ops = {
    .read = n1_soc_mmio_read,
    .write = n1_soc_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 8,
        .unaligned = true,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 8,
        .unaligned = true,
    },
};

/*
 * Research dump: N1_DUMP="addr:count,...": every progress tick, log
 * count words from each address (guest RAM introspection without gdb).
 */
static void n1_progress_dump(void)
{
    const char *spec = getenv("N1_DUMP");
    char *copy, *tok;

    if (!spec) {
        return;
    }
    copy = g_strdup(spec);
    for (tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
        uint64_t addr = 0, count = 0;
        int i;

        if (sscanf(tok, "%" SCNx64 ":%" SCNu64, &addr, &count) != 2 ||
            count == 0 || count > 32) {
            continue;
        }
        for (i = 0; i < count; i++) {
            uint32_t v = 0;
            cpu_physical_memory_read(addr + i * 4, &v, 4);
            qemu_log_mask(LOG_UNIMP, "n1: dump 0x%" PRIx64 "[%d] = 0x%x\n",
                          addr, i, v);
        }
    }
    g_free(copy);
}

static void n1_progress_tick(void *opaque)
{
    N1MachineState *s = opaque;

    if (s->cpu) {
        qemu_log_mask(LOG_UNIMP, "n1: progress pc=0x%" PRIx64
                      " daif=0x%" PRIx64 " (mmio r=%" PRIu64 " w=%" PRIu64 ")\n",
                      s->cpu->env.pc, s->cpu->env.daif,
                      s->mmio_read_count, s->mmio_write_count);
    }
    n1_progress_dump();
    {
        static bool once;
        if (!once && s->cpu) {
            once = true;
            qemu_log_mask(LOG_UNIMP, "n1: solo ttbr0=0x%llx l1[0]=0x%llx"
                          " tcr=0x%llx sctlr=0x%llx\n",
                          (unsigned long long)s->cpu->env.cp15.ttbr0_el[1],
                          ({ uint64_t d = 0;
                             cpu_physical_memory_read(
                                 s->cpu->env.cp15.ttbr0_el[1] & ~0xfffULL,
                                 &d, 8);
                             d; }),
                          (unsigned long long)s->cpu->env.cp15.tcr_el[1],
                          (unsigned long long)s->cpu->env.cp15.sctlr_el[1]);
        }
    }
    timer_mod(s->progress_timer,
              qemu_clock_get_ns(n1_harness_clock()) +
              N1_PROGRESS_PERIOD_MS * 1000000);
}

static void n1_test_irq_tick(void *opaque)
{
    N1MachineState *s = opaque;
    int i;

    if (s->test_irq == -2) {
        /* Burst mode: latch pending on every line, then let it run. */
        info_report("n1: PULSE all 512 irq lines");
        for (i = 0; i < 512; i++) {
            qemu_set_irq(qdev_get_gpio_in(s->aic, i), 1);
        }
        return;
    }

    info_report("n1: PULSE irq %d", s->test_irq);
    qemu_log_mask(LOG_UNIMP, "n1: test irq %d pulse\n", s->test_irq);
    /* Debug: drive the CPU IRQ line directly (bypasses the AIC). */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(s->cpu), ARM_CPU_IRQ), 1);
    qemu_set_irq(qdev_get_gpio_in(s->aic, s->test_irq), 1);
    qemu_set_irq(qdev_get_gpio_in(s->aic, s->test_irq), 0);
    timer_mod(s->test_irq_timer,
              qemu_clock_get_ns(n1_harness_clock()) + 50000000);
}

static void n1_poke_event_tick(void *opaque)
{
    N1MachineState *s = opaque;

    /*
     * Research poke at 1 kHz: keep the thread-pool runnable flag
     * ([0x10c2810] object + 0x78) set so the idle path re-schedules
     * instead of sleeping, simulating the producer side until the real
     * event source is modelled.
     */
    uint32_t one = 1;

    cpu_physical_memory_write(0x10dfe28, &one, 4);
    if (getenv("N1_HOST") && s->cpu &&
        s->cpu->env.pc >= 0x1053790 && s->cpu->env.pc <= 0x1053798) {
        /*
         * v0.4c host-peer emulation: keep the event pump armed (the
         * wait-block branch installed below turns every idle wait into
         * a dispatcher sel15 iteration), re-post the work flag, and
         * latch the chosen IRQ line in the AIC so its real handler
         * runs through the firmware's own dispatch path.
         */
        static bool patched;

        if (!patched) {
            /*
             * Patch the dead wait block (0x1053790, never returns once
             * patched) with: x17 = old sp; sp = 0x1162000 (top of the
             * writable __DATA zero-fill tail); b 0x1056f70.  Deep
             * event-handler chains then run on a large mapped stack.
             */
            static const uint32_t code[] = {0x910003f1, 0xb204001f, 0xf22022df, 0x14000df5};
            cpu_physical_memory_write(0x1053790, code, sizeof(code));
            patched = true;
            qemu_log_mask(LOG_UNIMP, "n1: host-peer armed (wait -> sp+sel15)\n");
        }

        /*
         * Map the default stack/heap pool region (0x8000600+, static
         * template at 0x1093a48) into the firmware's L2 table: L2[64]
         * and L2[65] are zero, so pool VAs at 128MB are unmapped and
         * the stack allocator underflows (SP=0 crash).  Add 2MB RW
         * block descriptors (V|AF|AP[1], AttrIndx 0) matching the
         * firmware's own leaf convention (0x1000483-style).
         */
        {
            uint64_t l2_base = 0x10cb000;
            uint64_t e64 = 0;
            uint64_t e65 = 0;

            cpu_physical_memory_read(l2_base + 64 * 8, &e64, 8);
            cpu_physical_memory_read(l2_base + 65 * 8, &e65, 8);
            if (!(e64 & 1)) {
                e64 = 0x8000000ULL | 0x441;   /* V|AF|AP[1] RW block */
                cpu_physical_memory_write(l2_base + 64 * 8, &e64, 8);
                qemu_log_mask(LOG_UNIMP, "n1: mapped 0x8000000 RW (L2[64])\n");
            }
            if (!(e65 & 1)) {
                e65 = 0x8020000ULL | 0x441;
                cpu_physical_memory_write(l2_base + 65 * 8, &e65, 8);
                qemu_log_mask(LOG_UNIMP, "n1: mapped 0x8020000 RW (L2[65])\n");
            }
        }

        /*
         * Unblock the handler's context switch: the PCIe-thread stack
         * page (first push faults at ~0x10cbbe0) is not committed RW
         * by the firmware (the thread is created during the host
         * handshake).  Walk the firmware's own translation tables from
         * TTBR0_EL1 (4K or 16K granule per TCR.TG0) and set AP[1]
         * (RW at EL1) on every valid leaf PTE covering 0x10c0000 up.
         */
        {
            uint64_t ttbr = s->cpu->env.cp15.ttbr0_el[1];
            uint32_t tcr = (uint32_t)s->cpu->env.cp15.tcr_el[1];
            int tg = (tcr >> 14) & 3;      /* 0=4K, 1=64K, 2=16K */
            int s3 = (tg == 2) ? 14 : 12;  /* leaf shift */
            uint64_t tab;
            uint64_t d;
            uint64_t va;

            qemu_log_mask(LOG_UNIMP, "n1: pte walk ttbr=0x%llx tcr=0x%x tg=%d\n",
                          (unsigned long long)ttbr, tcr, tg);
            for (va = 0x10c0000; va < 0x1100000; va += (1u << s3)) {
                /*
                 * TCR.T0SZ=33 with 4K granule: TTBR0 points directly at
                 * an L2 table (entry idx 8/9 cover the 16-20MB firmware
                 * segments).  Walk L2 -> L3 only.
                 */
                cpu_physical_memory_read(ttbr + 8 * ((va >> 21) & 0x1ff), &d, 8);
                if (!(d & 1) || !(d & 2)) continue;         /* need table */
                tab = d & 0xfffffffff000ULL;
                cpu_physical_memory_read(tab + 8 * ((va >> s3) & 0x1ff), &d, 8);
                if (!(d & 1) || (d & 2) != 2) continue;     /* leaf */
                if (!(d & 0x40)) {
                    d |= 0x40;                              /* AP[1] */
                    cpu_physical_memory_write(tab + 8 * ((va >> s3) & 0x1ff), &d, 8);
                    qemu_log_mask(LOG_UNIMP, "n1: pte va=0x%llx -> RW\n",
                                  (unsigned long long)va);
                }
            }
        }

        {
            uint64_t pool = 0x10dfdb0;
            uint64_t one = 1;
            uint32_t pending;

            cpu_physical_memory_write(pool + 0x78, &one, 8);

            /* Watch for pool-slot corruption; report the first hit. */
            {
                static bool reported;
                uint64_t slot = 0;
                cpu_physical_memory_read(0x10c2810, &slot, 8);
                if (!reported && slot != 0x10dfdb0) {
                    reported = true;
                    qemu_log_mask(LOG_UNIMP, "n1: POOL CORRUPTED val=0x%llx "
                                  "pc=0x%" PRIx64 "\n",
                                  (unsigned long long)slot, s->cpu->env.pc);
                }
            }

            /* Latch IRQ 26 once: its handler clears pending via W1C. */
            cpu_physical_memory_read(0x4a600a80 + 0, &pending, 4);
            if (!s->host_irq_latched) {
                qemu_set_irq(qdev_get_gpio_in(s->aic, 26), 1);
                s->host_irq_latched = true;
                qemu_log_mask(LOG_UNIMP, "n1: host-peer latched irq 26\n");
            }
        }
    }

    if (getenv("N1_RKOS_INJECT") && s->cpu && !s->inject_done) {
        /*
         * v0.4b one-shot event injection.  Build a valid scheduler
         * queue (pool 0x10dfdb0: +0x48 bitmap, +0x50 descriptor array
         * lazily allocated -> point at mapped scratch in __BT_CRA,
         * +0x78 work-present flag) and patch the idle wait block at
         * 0x1053790 (called via blraaz, keep the slot pointer intact)
         * with "b 0x1056f70" so the next wait runs the firmware's own
         * pool sequence: load pool, check +0x78, dispatcher sel15,
         * which dequeues the descriptor and calls fn @+0x28.
         * When the bitmap clears (descriptor consumed), restore the
         * original "dsb sy" so idle returns to pristine WFI.
         */
        uint64_t pool = 0x10dfdb0;
        uint32_t bitmap = 0;

        cpu_physical_memory_read(pool + 0x48, &bitmap, 4);
        if (!s->injected &&
            s->cpu->env.pc >= 0x1053790 && s->cpu->env.pc <= 0x1053798) {
            static const uint64_t desc[] = {
                0x2222222201111111ULL,   /* +0x00 */
                0, 0, 0, 0,              /* +0x08..+0x20 */
                0x000000000108aa4cULL,   /* +0x28 fn (mov w0,#1; ret) */
                0x0000000000001234ULL,   /* +0x30 arg */
                0, 0, 0,                 /* +0x38.. */
            };
            uint64_t array = 0x10d6000;   /* inside firmware identity map */
            uint64_t one = 1;
            uint32_t branch = 0x14000df8;   /* b 0x1056f70 */

            cpu_physical_memory_write(array, desc, sizeof(desc));
            cpu_physical_memory_write(pool + 0x50, &array, 8);
            cpu_physical_memory_write(pool + 0x48, &(uint32_t){1}, 4);
            cpu_physical_memory_write(pool + 0x78, &one, 8);
            cpu_physical_memory_write(0x1053790, &branch, 4);
            s->injected = true;
            qemu_log_mask(LOG_UNIMP, "n1: injected event desc @0x%llx + sel15\n",
                          (unsigned long long)array);
        } else if (s->injected && bitmap == 0) {
            /* Consumed: restore the pristine wait block and stand down. */
            uint32_t dsb = 0xd5033f9f;
            uint64_t zero = 0;

            cpu_physical_memory_write(0x1053790, &dsb, 4);
            cpu_physical_memory_write(pool + 0x78, &zero, 8);
            s->inject_done = true;
            qemu_log_mask(LOG_UNIMP, "n1: event consumed, wait block restored,"
                          " pc=0x%" PRIx64 "\n", s->cpu->env.pc);
        }
    }
    if (++s->poke_count > 2000) {
        qemu_log_mask(LOG_UNIMP, "n1: poke event done (pc=0x%" PRIx64 ")\n",
                      s->cpu ? s->cpu->env.pc : 0);
        return;
    }
    timer_mod(s->poke_timer, qemu_clock_get_ns(n1_harness_clock()) + 10000);
}

static void n1_cpu_reset_hook(void *opaque)
{
    ARMCPU *cpu = opaque;

    /*
     * State the mask ROM leaves behind before entering rkos:
     *  - SCR_EL3.RW (bit 10): lower ELs are AArch64, otherwise rkos's
     *    EL3->EL1 ERET (SPSR 0x3c5) is an illegal exception return;
     *  - SCR_EL3.APK (bit 16): allow EL1 PAC-key registers (APIAKEY*)
     *    writes, rkos re-keys itself at 0x1053de8;
     *  - SCR_EL3.API (bit 17): without it every PAC instruction at EL1
     *    architecturally traps to EL3.
     */
    cpu->env.cp15.scr_el3 = (1 << 10) | (1 << 16) | (1 << 17);
}

static void n1_init(MachineState *machine)
{
    N1MachineState *s = N1_MACHINE(machine);
    MemoryRegion *system_memory = get_system_memory();
    Object *cpuobj;
    ssize_t firmware_size;
    int i;

    if (!tcg_enabled() && !qtest_enabled()) {
        error_report("n1 currently requires TCG acceleration");
        exit(EXIT_FAILURE);
    }

    if (!machine->firmware) {
        error_report("n1 requires a flat firmware image via -bios "
                     "(see scripts/make-flat-fw.py)");
        exit(EXIT_FAILURE);
    }

    memory_region_add_subregion(system_memory, N1_RAM_BASE, machine->ram);

    memory_region_init_io(&s->soc_mmio, OBJECT(machine), &n1_soc_mmio_ops, s,
                          "n1.soc-mmio", N1_CATCHALL_SIZE);
    memory_region_add_subregion_overlap(system_memory, N1_CATCHALL_BASE,
                                        &s->soc_mmio, N1_CATCHALL_PRIORITY);

    for (i = 0; i < ARRAY_SIZE(n1_state_ack_bases); i++) {
        DeviceState *dev = qdev_new("n1-state-ack");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        memory_region_add_subregion_overlap(system_memory,
                                            n1_state_ack_bases[i],
                                            sysbus_mmio_get_region(
                                                SYS_BUS_DEVICE(dev), 0), 1);
    }

    {
        DeviceState *dev = qdev_new("n1-spmi");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x49208000,
                                            sysbus_mmio_get_region(
                                                SYS_BUS_DEVICE(dev), 0), 1);
    }

    s->aic = qdev_new("n1-aic");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(s->aic), &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x4a600000,
                                        sysbus_mmio_get_region(
                                            SYS_BUS_DEVICE(s->aic), 0), 1);

    /*
     * rkos carries a real EL3 entry path (0x1000298: CurrentEL, ELR_EL3/
     * SPSR_EL3, ERET into its EL1 code); enter at EL3 so the firmware
     * owns its exception-level setup, with the ROM SCR_EL3 state
     * reproduced by the reset hook (RW + API).
     */
    cpuobj = object_new(machine->cpu_type);
    if (object_property_find(cpuobj, "has_el3")) {
        object_property_set_bool(cpuobj, "has_el3", true, &error_fatal);
    }
    if (object_property_find(cpuobj, "has_el2")) {
        object_property_set_bool(cpuobj, "has_el2", false, &error_fatal);
    }
    if (object_property_find(cpuobj, "rvbar")) {
        object_property_set_uint(cpuobj, "rvbar", N1_RAM_BASE, &error_fatal);
    }
    qdev_realize(DEVICE(cpuobj), NULL, &error_fatal);
    s->cpu = ARM_CPU(cpuobj);
    qemu_register_reset(n1_cpu_reset_hook, s->cpu);
    /*
     * rkos runs with PSTATE.I permanently masked and takes interrupts
     * on FIQ: the idle/wait paths only bracket short critical sections
     * with msr daifset,#1/daifclr,#1 (sub_1056f4c etc.), so the AIC
     * output belongs on the FIQ line.
     */
    sysbus_connect_irq(SYS_BUS_DEVICE(s->aic), 0,
                       qdev_get_gpio_in(DEVICE(cpuobj), ARM_CPU_FIQ));

    /*
     * Research poke: with N1_TEST_IRQ=<n> set, pulse IRQ line <n> through
     * the interrupt controller every second to explore wake paths.
     */
    {
        const char *env = getenv("N1_TEST_IRQ");
        if (env && !strcmp(env, "all")) {
            s->test_irq = -2;
        } else {
            s->test_irq = env ? atoi(env) : -1;
        }
        if (env) {
            info_report("n1: test irq poker enabled, irq=%d", s->test_irq);
        }
    }

    firmware_size = load_image_targphys(machine->firmware, N1_RAM_BASE,
                                        memory_region_size(machine->ram),
                                        &error_fatal);
    if (firmware_size < 4) {
        error_report("n1 firmware image is empty or truncated");
        exit(EXIT_FAILURE);
    }

    s->progress_timer = timer_new_ns(n1_harness_clock(), n1_progress_tick, s);
    timer_mod(s->progress_timer, qemu_clock_get_ns(n1_harness_clock()) +
              N1_PROGRESS_PERIOD_MS * 1000000);

    if (getenv("N1_POKE_EVENT")) {
        s->poke_timer = timer_new_ns(n1_harness_clock(),
                                     n1_poke_event_tick, s);
        timer_mod(s->poke_timer, qemu_clock_get_ns(n1_harness_clock()) +
                  10000);
    }

    if (s->test_irq != -1) {
        s->test_irq_timer = timer_new_ns(n1_harness_clock(),
                                         n1_test_irq_tick, s);
        timer_mod(s->test_irq_timer, qemu_clock_get_ns(n1_harness_clock()));
    }

    info_report("n1: loaded %zd-byte rkos image at 0x%x; reset PC=0x%x",
                firmware_size, N1_RAM_BASE, N1_RAM_BASE);
}

static void n1_machine_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    mc->desc = "Apple N1 (Centauri) Wi-Fi firmware research machine";
    mc->init = n1_init;
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("n1");
    mc->default_ram_size = N1_RAM_SIZE_DEFAULT;
    mc->default_ram_id = "n1.ram";
    mc->max_cpus = 1;
    mc->default_cpus = 1;
    mc->no_cdrom = true;
    mc->no_floppy = true;
    mc->no_parallel = true;
    mc->no_serial = true;
    mc->is_default = false;
}

static const TypeInfo n1_machine_typeinfo = {
    .name = TYPE_N1_MACHINE,
    .parent = TYPE_MACHINE,
    .instance_size = sizeof(N1MachineState),
    .class_init = n1_machine_class_init,
    .interfaces = aarch64_machine_interfaces,
};

static void n1_machine_register_types(void)
{
    type_register_static(&n1_machine_typeinfo);
}

type_init(n1_machine_register_types)


/* ===== n1-wifi machine (thumb2 UMAC) ===== */
#include "hw/core/qdev-properties.h"
#include "hw/arm/armv7m.h"
#include "hw/core/clock.h"
#include "hw/core/qdev-clock.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qjson.h"
#define TYPE_N1_WIFI_MACHINE MACHINE_TYPE_NAME("n1-wifi")
OBJECT_DECLARE_SIMPLE_TYPE(N1WifiMachineState, N1_WIFI_MACHINE)

#define N1_WIFI_RAM_SIZE   (32 * MiB)
#define N1_WIFI_TIMER_BASE 0x40000200

#define N1_WIFI_CATCHALL_BASE 0
#define N1_WIFI_CATCHALL_SIZE UINT64_C(0x500000000)

struct N1WifiMachineState {
    MachineState parent_obj;

    DeviceState *armv7m;
    DeviceState *logger;
    MemoryRegion data_ram;
    MemoryRegion gdma_src_ram;
    MemoryRegion pram_ram;
    MemoryRegion rkos_ram;
    MemoryRegion win_ram;
    MemoryRegion tbl_pool_ram;
    QEMUTimer *duo_tick_timer;
    int duo_tick_irq;
    MemoryRegion hostchan_mr;
    uint8_t hostchan_pending;      /* bitmask of channels with a posted msg */
    MemoryRegion txcap_mr;
    /*
     * v1.0-ca: private backing for the CTM TX doorbell region.  The txcap
     * IO region shadows the whole 0x43c3c000..+0x20000 window at priority
     * 2, so any cpu_physical_memory_*() back into that window from inside
     * a handler re-dispatches into the same IO region (reentrancy guard
     * blocks it; without the guard it would recurse forever).  Handlers
     * and the cell dump therefore read/write this private AddressSpace,
     * which contains only the backing RAM.
     */
    MemoryRegion txcap_ram;
    MemoryRegion txcap_as_container;
    AddressSpace txcap_as;
    bool txcap_seen[71];          /* per-ring capture cursor init'd */
    uint16_t txcap_upto[71];      /* next cell index to dump (passive) */
    MemoryRegion radio_ram;
    MemoryRegion radio_mmio;
    MemoryRegion ipc_sem_mr;
    MemoryRegion boot_sem_mr;
    MemoryRegion coex_mode;
    bool unpatched;
    bool verified_boot;
    GBytes *aciw_image;
    GBytes *rkos_image;
    MemoryRegion w1_mr;
    uint8_t w1_store[8];
    MemoryRegion w2_mr;
    uint8_t w2_store[8];
    uint32_t *brk_hook_addrs;
    int brk_hook_n;
    bool brk_hook_armed;
    bool scan_done;
    /* N1_SEQ timed writes: entries parsed at init, fired by ticker */
    struct {
        uint64_t at_ms;
        hwaddr addr;
        uint64_t val;
        unsigned size;
        bool done;
    } seq[32];
    int seq_count;
    int seq_idx;
    uint8_t wfl_watch_snap[2][32];
    bool wfl_watch_seen;
    bool sched_dumped;
    MemoryRegion l1lock;
    MemoryRegion l1lock2;
    MemoryRegion l1lock3;
    MemoryRegion pmu_ack_ram;
    MemoryRegion latch42_ram;
    MemoryRegion latch4a_ram;
    MemoryRegion tick_mr;
    MemoryRegion pool_win_ram;
    MemoryRegion alias434;
    MemoryRegion dbwin_mmio;
    MemoryRegion dbwin2_mmio;
    MemoryRegion dbwin3_mmio;
    MemoryRegion dbwin2_ram;
    MemoryRegion dbwin4_ram;
    MemoryRegion plat_mmio;
    MemoryRegion rpc_ram;
    MemoryRegion rpc_ack;
    MemoryRegion rpc_owners;
    MemoryRegion wfl2g_ram;
    MemoryRegion wfl5g_ram;
    MemoryRegion win_4421;
    MemoryRegion win_44a1;
    MemoryRegion win_4408;
    MemoryRegion win_4488;
    MemoryRegion win_4431;
    MemoryRegion win_4468;
    MemoryRegion alias_5821;
    MemoryRegion alias_58a1;
    MemoryRegion alias_5831;
    MemoryRegion alias_5868;
    MemoryRegion ram_49c0;

    MemoryRegion wfl_st[6];
    MemoryRegion ccpu_door;
    MemoryRegion dbell_ram;
    bool l1lock_armed;
    MemoryRegion umac_ram_alias;
    ARMCPU *rkos_cpu;
    QEMUTimer *ccpu_timer;
    QEMUTimer *duo_irq_timer;
    DeviceState *duo_aic;
    bool ccpu_fiq_held;
    uint64_t saved_ttbr;
    bool duo_event_armed;
    bool fault_dumped;
    bool vec_fixed;
    int l1_restores;
    uint64_t golden_l1;
    uint64_t golden_l2[512];
    int l2_diffs;
    QEMUTimer *golden_timer;
    uint64_t boot_l1[16];
    int ccpu_samples;
    hwaddr mb_phys;
    MemoryRegion seg_ram[16];
    int seg_ram_count;
    QEMUTimer *progress_timer;
    QEMUTimer *flag_timer;
    uint64_t timer_ticks;
    MemoryRegion wifi_mmio;
    GHashTable *sticky_regs;
    GHashTable *seen_addrs;
    QEMUTimer *doorbell_timer;
    hwaddr doorbell_addr;
    hwaddr poke_addr[32];
    uint32_t poke_val[32];
    int poke_count;
    uint32_t doorbell_seq[16];
    unsigned doorbell_delay_ms[16];
    int doorbell_count;
    int doorbell_idx;
    bool doorbell_clearing;
    bool doorbell_fired;
    bool ctx_poison;
    bool bank10_hit;
    bool nvic_dumped;
    hwaddr trace_win_base;
    uint64_t trace_win_size;
    uint8_t flag_watch_state;
    int post_doorbell_logs;
    uint64_t mmio_read_count;
    uint64_t mmio_write_count;
    ARMCPU *mcpu;
};

static bool n1_wifi_should_log(uint64_t count)
{
    return count <= 1024 || (count & (count - 1)) == 0;
}

static uint64_t n1_wifi_soc_read(void *opaque, hwaddr offset, unsigned size)
{
    N1WifiMachineState *s = opaque;
    hwaddr address = offset;
    uint64_t value = 0;
    gpointer stored;

    switch (address) {
    case 0xafe004:
    case 0x4afe4004:
        /*
         * Inter-CPU semaphore (the CCPU maps the shared doorbell SRAM
         * block at VA 0x4afe4000 -> PA 0xafe000, L2 row 87 block):
         * hardware self-clears once the peer acks.
         */
        value = 0;
        break;
    case 0x40000218:                    /* 24 MHz global counter */
    case 0x4000021c:
        if (s->unpatched) {
            /* Both halves and the WFL comparators use one virtual
             * timebase. A poll (including from a DMA peripheral)
             * must not itself change the beacon arrival timestamp. */
            uint64_t ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

            s->timer_ticks = muldiv64(ns, 24000000, NANOSECONDS_PER_SECOND);
        }
        if (address == 0x40000218) {
            value = s->timer_ticks & UINT32_MAX;
            if (!s->unpatched) {
                s->timer_ticks += 24000; /* legacy 1 ms per read */
            }
        } else {
            value = s->timer_ticks >> 32;
        }
        break;
    case 0x40000220:                    /* timer status: bit0 = running */
        value = 1;
        break;
    default:
        /*
         * Virtual context-info window: when N1_WIFI_CTX_POISON publishes
         * this address as the ACIPC context, every parser read lands
         * here — log it and return the address itself as a plausible
         * non-null field value.
         */
        if (address >= 0x43c20000 && address < 0x43c21000 && s->ctx_poison) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: CTX read off=0x%lx\n",
                          (unsigned long)(address - 0x43c20000));
            value = address;
            break;
        }
        if (s->trace_win_size && address >= s->trace_win_base &&
            address < s->trace_win_base + s->trace_win_size) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: WIN read off=0x%lx\n",
                          (unsigned long)(address - s->trace_win_base));
            value = address;
            break;
        }
        if (address == 0x42848010 && !s->bank10_hit) {
            ARMCPU *cpu = ARM_CPU(first_cpu);

            s->bank10_hit = true;
            if (cpu) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: bank10 read pc=0x%x"
                              " lr=0x%x\n", cpu->env.regs[15],
                              cpu->env.regs[14]);
            }
        }
        /*
         * Host/loader-provided channel object pointers: several blocks
         * (0x42808000, 0x42e08000, 0x45a08000, ...) expose a sink-object
         * pointer at +0x14 (methods at +0x24, enable flags at +0x6c).
         * Point them all at one zeroed scratch object beyond the __DATA
         * segment so every optional feature reads "disabled".
         */
        if ((address & 0xffff) == 0x8014 && address >= 0x42000000) {
            value = 0x200a0000;
            break;
        }
        /*
         * Config blocks (e.g. the clock/reset registers at 0x49004000)
         * are programmed with read-modify-write sequences; echo back the
         * last written value so preserved bits survive.
         */
        stored = g_hash_table_lookup(s->sticky_regs,
                                     GUINT_TO_POINTER((uint32_t)address));
        if (stored) {
            value = GPOINTER_TO_UINT(stored);
        }
        break;
    }

    s->mmio_read_count++;
    if (address >= 0x4b320000u && address < 0x4b321000u) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: CATCHALL read 0x%llx -> 0x%llx\n",
                      (unsigned long long)address,
                      (unsigned long long)value);
    }
    if (n1_wifi_should_log(s->mmio_read_count)) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: MMIO read  addr=0x%" HWADDR_PRIx
                      " size=%u -> 0x%" PRIx64 " count=%" PRIu64 "\n",
                      address, size, value, s->mmio_read_count);
    }
    return value;
}

static void n1_wifi_soc_write(void *opaque, hwaddr offset, uint64_t value,
                              unsigned size)
{
    N1WifiMachineState *s = opaque;

    /*
     * Inter-CPU doorbell block 0x4afe4000: +4 is the semaphore the
     * CCPU spins on (self-clear), +0/+8/+c are doorbells that raise
     * the peer CPU's FIQ — the WFI-parked CCPU waits for exactly this
     * from its co-processor.
     */
    if (offset == 0xafe004 || offset == 0x4afe4004) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: ccpu peer-semaphore wr"
                      " 0x%" PRIx64 "\n", value);
        /*
         * v1.0-z: the CCPU's boot peer-handshake (write-1, poll-0).
         * The peer is the UMAC: pulse its IRQ line so its doorbell
         * handler runs and the hello handshake proceeds.
         */
        if (first_cpu) {
            qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                          ARM_CPU_IRQ), 1);
            qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                          ARM_CPU_IRQ), 0);
        }
        return;
    }
    if ((offset & ~0xfff) == 0x4afe4000 && offset != 0x4afe4004 &&
        s->rkos_cpu) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: doorbell 0x%lx <- 0x%"
                      PRIx64 " (FIQ level-hold to CCPU)\n",
                      (unsigned long)offset, value);
        qemu_set_irq(qdev_get_gpio_in(DEVICE(s->rkos_cpu), ARM_CPU_FIQ),
                     1);
        s->ccpu_fiq_held = true;
        return;
    }

    g_hash_table_replace(s->sticky_regs,
                         GUINT_TO_POINTER((uint32_t)offset),
                         GUINT_TO_POINTER((uint32_t)value));

    s->mmio_write_count++;
    if (s->doorbell_fired && s->post_doorbell_logs < 400) {
        s->post_doorbell_logs++;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: DB-wr addr=0x%" HWADDR_PRIx
                      " size=%u value=0x%" PRIx64 "\n", offset, size, value);
    }
    if (n1_wifi_should_log(s->mmio_write_count) ||
        !g_hash_table_contains(s->seen_addrs,
                               GUINT_TO_POINTER((uint32_t)offset))) {
        g_hash_table_add(s->seen_addrs, GUINT_TO_POINTER((uint32_t)offset));
        qemu_log_mask(LOG_UNIMP, "n1-wifi: MMIO write addr=0x%" HWADDR_PRIx
                      " size=%u value=0x%" PRIx64 " count=%" PRIu64 "\n",
                      offset, size, value, s->mmio_write_count);
    }
}

/*
 * Hard L1[0] lock: once the golden entry is captured, an 8-byte
 * overlay region at 0x10cbff0 answers reads with the golden value
 * and drops firmware writes — closing the restore gap synchronously.
 */
static uint64_t n1_l1lock_val;
static uint64_t n1_l1lock_val2;     /* L1[1] cell at +8 */
static bool n1_nomirror;            /* v1.0-t: native-L1 mode */

static uint64_t n1_l1lock_read(void *opaque, hwaddr off, unsigned size)
{
    uint64_t v = (off < 8) ? n1_l1lock_val : n1_l1lock_val2;

    return v >> ((off & 7) * 8);
}

static void n1_l1lock_write(void *opaque, hwaddr off, uint64_t v,
                            unsigned size)
{
    /*
     * v1.0-t native-L1 mode: learn sane firmware updates (real table
     * pointers written by the table manager) and swallow stack junk,
     * like the v0.9z cell firewall.  In mirror mode the cells stay
     * pinned (all writes dropped).
     */
    if (n1_nomirror && size == 8 && (off & 7) == 0) {
        uint64_t *cell = (off < 8) ? &n1_l1lock_val : &n1_l1lock_val2;
        uint64_t base = v & 0xfffffffffffff000ULL;

        if ((v & 3) == 3 &&
            ((base >= 0x700000 && base < 0x2700000) ||
             (base >= 0x40000000 && base < 0x50000000))) {
            *cell = v;
        }
    }
}

/*
 * 64-bit OS tick the UMAC firmware keeps at 0x43c0c02c(hi)/0x43c0c030(lo).
 * Every firmware timeout (PMU power-gate ack 5001, crash-handler IRQ
 * drain 9999, soft timers period+2000) keys on it; the OS tick IRQ
 * that maintains it is not modeled, so serve a clock-driven counter.
 * v1.0-az: boot-timeouts are ms-denominated (ms granularity keeps the
 * full boot healthy), but the psim wait primitive (0x10162c:
 * while (tick_now - t0 < r0)) busy-waits in finer units — with ms the
 * injected psim calls never came back.  n1_tick_fast (set when the
 * first GCALL is armed) switches the same counter to microseconds;
 * boot is complete by then, so the boot timeouts are unaffected.
 */
static bool n1_tick_fast;

/*
 * v1.0-cs: boot-relative tick epoch (N1_TICK0=1).  The absolute
 * virtual clock reaches 0xa00f6xxx (µs) by the time honest boots run
 * their wait paths — that huge "now" flows into the firmware's time
 * structs (0x2001dd48+0x10/+0x18) and is consumed as code pointers /
 * stacked PCs at varying sites (IACCVIOL 0xa00f6xxx..0xa00f7xxx ->
 * MemManage -> RTK_exit panic-halt; v1.0-cr.1/cs FAULTFRAME
 * evidence).  Real hardware starts this counter at 0 on boot; epoch
 * it at the first guest read so every consumer sees boot-relative
 * time.  Default off keeps the bypassed-boot behavior unchanged.
 */
static uint64_t n1_tick_epoch;
static int n1_tick0_mode = -1;
static unsigned n1_wfl_hz;

static uint64_t n1_tick_now64(void);

static uint64_t n1_tick_now64(void)
{
    uint64_t t, now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (n1_tick0_mode < 0) {
        const char *te = getenv("N1_TICK0");
        const char *frequency = getenv("N1_WFL_HZ");

        n1_tick0_mode = (te && strtoul(te, NULL, 0)) ? 1 : 0;
        if (frequency) {
            n1_wfl_hz = CLAMP(strtoul(frequency, NULL, 0), 1000, 1000000);
        }
    }
    if (n1_tick0_mode && !n1_tick_epoch) {
        n1_tick_epoch = now;
    }
    if (n1_tick0_mode) {
        now -= n1_tick_epoch;
    }
    if (n1_wfl_hz) {
        t = muldiv64(now, n1_wfl_hz, NANOSECONDS_PER_SECOND);
    } else if (n1_tick_fast) {
        t = now / 1000;
    } else {
        t = now / 1000000;
    }
    return t;
}

/*
 * v1.0-dz (N1_OS_TICK=1): the WFL timer block at 0x43c0c000:
 *   +0x04/+0x08 control — the firmware sets bit16 (0x10000) to enable;
 *   +0x14 compare ch0 = the OS-tick channel (sub_11e404 arms the next
 *        deadline under primask), +0x18/+0x1c/+0x20 = ch1..3;
 *   +0x24 status W1C — write 1 clears the tick channel (the handler
 *        sub_11e3bc's ack), write 2 clears the HAL channel;
 *   The installer at 0x4f8832..0x4f887c sets IRQs 0x76, 0x77, 0x78
 *   (intc 0x40000110 bits 6,7,8). Each ISR acknowledges its own bit
 *   at +0x24. Channel 3 has no registered line in this image.
 * The counter 0x43c0c02c/30 stays the clock-driven producer.
 */
static struct {
    MemoryRegion mr;
    uint32_t ctrl[2];
    uint32_t cmp[4];
    uint32_t misc[16];             /* +0x10.. and other cells, sticky */
    uint32_t status;
    uint32_t armed;
    uint32_t signalled;
    unsigned fired;
    void *nvic;
    QEMUTimer *tmr;
} wfl_tick;

#define WFL_TICK_EXC    134u
#define WFL_TICK_ENBIT  0x00010000u

static void wfl_tick_check(void *opaque)
{
    uint64_t now = n1_tick_now64();
    int i;
    uint8_t b4[4];
    uint32_t en = 0;

    /* r10 (R2) diagnostic: first checks + every compare/state change */
    {
        static unsigned probe;
        static uint32_t last_cmp[4], last_st;

        if (probe++ < 12u) {
            qemu_log_mask(LOG_UNIMP, "n1-wfl: check #%u now=%llu"
                          " ctrl=%08x/%08x cmp=%08x,%08x,%08x,%08x"
                          " st=%x\n", probe,
                          (unsigned long long)now,
                          wfl_tick.ctrl[0], wfl_tick.ctrl[1],
                          wfl_tick.cmp[0], wfl_tick.cmp[1],
                          wfl_tick.cmp[2], wfl_tick.cmp[3],
                          wfl_tick.status);
        } else if (last_cmp[0] != wfl_tick.cmp[0] ||
                   last_cmp[1] != wfl_tick.cmp[1] ||
                   last_cmp[2] != wfl_tick.cmp[2] ||
                   last_cmp[3] != wfl_tick.cmp[3] ||
                   last_st != wfl_tick.status) {
            qemu_log_mask(LOG_UNIMP, "n1-wfl: change now=%llu"
                          " ctrl=%08x cmp=%08x,%08x,%08x,%08x st=%x"
                          " fired=%u\n", (unsigned long long)now,
                          wfl_tick.ctrl[0], wfl_tick.cmp[0],
                          wfl_tick.cmp[1], wfl_tick.cmp[2],
                          wfl_tick.cmp[3], wfl_tick.status,
                          wfl_tick.fired);
        }
        last_cmp[0] = wfl_tick.cmp[0]; last_cmp[1] = wfl_tick.cmp[1];
        last_cmp[2] = wfl_tick.cmp[2]; last_cmp[3] = wfl_tick.cmp[3];
        last_st = wfl_tick.status;
    }
    if ((wfl_tick.ctrl[0] & WFL_TICK_ENBIT) && wfl_tick.nvic) {
        cpu_physical_memory_read(0x40000110u, b4, 4);
        en = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
        for (i = 0; i < 4; i++) {
            uint32_t bit = 1u << i;

            /* The compare is a low-word deadline. sub_11e404 uses
             * signed 32-bit differences even at the wrap boundary. */
            if ((wfl_tick.armed & bit) &&
                (int32_t)((uint32_t)now - wfl_tick.cmp[i]) >= 0) {
                wfl_tick.armed &= ~bit;
                wfl_tick.status |= bit;
                wfl_tick.fired++;
            }
            if (i < 3 && (wfl_tick.status & ~wfl_tick.signalled & bit) &&
                (en & (bit << 6))) {
                wfl_tick.signalled |= bit;
                qemu_log_mask(LOG_UNIMP, "n1-wfl: ch%d compare=%08x"
                              " now=%08x exception=%u\n", i,
                              wfl_tick.cmp[i], (uint32_t)now,
                              WFL_TICK_EXC + i);
                armv7m_nvic_set_pending(wfl_tick.nvic, WFL_TICK_EXC + i,
                                        false);
            }
        }
    }
    timer_mod(wfl_tick.tmr, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
              500000);             /* re-check every 500 µs */
}

static uint64_t wfl_tick_read(void *opaque, hwaddr off, unsigned size)
{
    if (off == 0x24) {
        return wfl_tick.status;
    }
    if (off >= 0x14 && off < 0x24 && ((off - 0x14) & 3) == 0) {
        return wfl_tick.cmp[(off - 0x14) / 4];
    }
    if (off == 4 || off == 8) {
        return wfl_tick.ctrl[(off - 4) / 4];
    }
    if (off >= 0x10 && off + 4 <= 0x50 && ((off - 0x10) & 3) == 0) {
        return wfl_tick.misc[(off - 0x10) / 4];
    }
    return 0;
}

static void wfl_tick_write(void *opaque, hwaddr off, uint64_t v,
                           unsigned size)
{
    if (off == 0x24) {
        /* The same write cancels an unused timer (0x11e318, 0x102cda).
         * Do not re-issue the expired compare after the ISR returns. */
        wfl_tick.status &= ~(uint32_t)v;
        wfl_tick.signalled &= ~(uint32_t)v;
        wfl_tick.armed &= ~(uint32_t)v;
        return;
    }
    if (off >= 0x14 && off < 0x24 && ((off - 0x14) & 3) == 0) {
        unsigned i = (off - 0x14) / 4;

        wfl_tick.cmp[i] = (uint32_t)v;
        wfl_tick.armed |= 1u << i;
        return;
    }
    if (off == 4 || off == 8) {
        wfl_tick.ctrl[(off - 4) / 4] = (uint32_t)v;
        return;
    }
    if (off >= 0x10 && off + 4 <= 0x50 && ((off - 0x10) & 3) == 0) {
        wfl_tick.misc[(off - 0x10) / 4] = (uint32_t)v;
        return;
    }
}

static const MemoryRegionOps wfl_tick_ops = {
    .read = wfl_tick_read,
    .write = wfl_tick_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = false, },
    .impl = { .min_access_size = 4, .max_access_size = 4, },
};

static uint64_t n1_tick_read(void *opaque, hwaddr off, unsigned size)
{
    uint64_t t = n1_tick_now64();

    return off < 4 ? t >> 32 : t;
}

static void n1_tick_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    /* firmware attempts to reset the tick: ignored */
}

static const MemoryRegionOps n1_tick_ops = {
    .read = n1_tick_read,
    .write = n1_tick_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

/*
 * IPC instance-0 peer shared-DB window: A[0]+0x14 (0x42e08014) must
 * read as a pointer to the peer's shared DB.  The peer (CCPU) DB is
 * not modeled; serve a prefilled fake DB in the pool-window RAM with
 * non-zero queue remote-control fields (the IPC code traps on zero).
 */
#define N1_FAKE_DB   0x42610000ULL
#define N1_FAKE_SC   0x42620000ULL

/* v1.0-dz (R8.1): the fake peer-DB windows also serve the QUEUE-PAIR
 * cells that IPC_InitOutbox reads (struct+0xc/+0x10/+0x14/+0x18/+0x1c/
 * +0x20 and the per-case extras +0x24/+0x2c/+0x30/+0x34/+0x60).  With
 * the honest peer the boot reaches InitDone -> IPC_InitOutbox, and the
 * zeros there tripped the assert in
 * CORE_INFRA_IPC_update_queue_remote_control_address (0x10195c udf,
 * live).  The values = the port-state cells (0x2008bb44 + 0x18*p) —
 * the peer model advances the ridx there when it consumes — plus a
 * scratch state block for the +0x60 cell.  Writes land in a shadow
 * (the interface-init OR 6 into +8 must stick). */
static uint32_t dbwin_shadow[0x40 / 4];

static uint64_t n1_dbwin_read(void *opaque, hwaddr off, unsigned size)
{
    /* opaque carries the per-instance state-struct pointer served
     * at +0x14 */
    static const uint32_t ps[6] = {
        0x2008bb44u, 0x2008bb5cu, 0x2008bb74u,
        0x2008bb8cu, 0x2008bba4u, 0x2008bbbcu
    };

    if (off == 0x14) {
        return (uint64_t)(uintptr_t)opaque;
    }
    if (off < 0x40 && (off & 3u) == 0) {
        unsigned idx = off / 4;

        if (dbwin_shadow[idx]) {
            return dbwin_shadow[idx];
        }
        switch (off) {
        case 0x0c:
        case 0x24:
            return ps[0];
        case 0x10:
        case 0x2c:
            return ps[1];
        case 0x14:
            return ps[2];
        case 0x18:
        case 0x30:
            return ps[3];
        case 0x1c:
        case 0x34:
            return ps[4];
        case 0x20:
            return ps[5];
        default:
            return 0;
        }
    }
    return 0;
}

static void n1_dbwin_write(void *opaque, hwaddr off, uint64_t v,
                           unsigned size)
{
    if (off < 0x40 && (off & 3u) == 0 && size == 4) {
        dbwin_shadow[off / 4] = (uint32_t)v;
    }
}

static const MemoryRegionOps n1_dbwin_ops = {
    .read = n1_dbwin_read,
    .write = n1_dbwin_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

/*
 * Co-CPU RPC mailbox block at 0x42500000 (UMAC side): the transport
 * bring-up (sub_1046a4) writes request bits[1:0]=01 to +0 and spins
 * on +4 until bits[1:0] != 0 (peer ACK; bit31 must stay clear).  The
 * peer is the CCPU doorbell side (tag bits[3:0], ack bits[7:4] of a
 * shared word).  RAM backing for the descriptors/status cells plus a
 * synchronous ACK stub at +4.
 */
static uint64_t n1_rpc_ack_read(void *opaque, hwaddr off, unsigned size)
{
    return 1;   /* bits[1:0] = 01, bit31 clear */
}

static void n1_rpc_ack_write(void *opaque, hwaddr off, uint64_t v,
                             unsigned size)
{
}

static const MemoryRegionOps n1_rpc_ack_ops = {
    .read = n1_rpc_ack_read,
    .write = n1_rpc_ack_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

/*
 * The page allocation unit shares its configuration block with the
 * transport above. At 0x1046a4 the UMAC programs total page count at
 * +8 and eight pool sizes at +0xb0. The error ISR 0x104778 decodes
 * owner [11:8] and valid [0] from the per-page table. The periodic
 * monitor 0x11e0ea checks that page zero belongs to pool six.
 *
 * Model the initial partition, with the highest pool first. There is
 * no independent page migration engine in this machine yet.
 */
static uint64_t n1_rpc_owner_read(void *opaque, hwaddr off, unsigned size)
{
    const uint8_t *config = memory_region_get_ram_ptr(opaque);
    uint32_t page = off / 4;

    if (page >= ldl_le_p(config + 8)) {
        return 0;
    }
    for (int pool = 7; pool >= 0; pool--) {
        uint32_t count = ldl_le_p(config + 0xb0 + pool * 4);

        if (page < count) {
            return (pool << 8) | 1;
        }
        page -= count;
    }
    return 0;
}

static const MemoryRegionOps n1_rpc_owner_ops = {
    .read = n1_rpc_owner_read,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

/*
 * WFL2G/WFL5G co-CPU doorbell blocks (0x44100000/0x44900000, size
 * 0x28000; +0x110000 views 0x44210000/0x44a10000; UMAC talks via the
 * +0x300000 views 0x44400000/0x44c00000).  Register file: +0xa40-0xa5c
 * config, +0xa60 request, +0xa64 status.  Status bits: 0=armed,
 * 1=busy, 11=busy2, 17=no-message.  The CCPU send_doorbell writes a
 * request tag {0,4,0xf} into bits[3:0] and polls bits[7:4]==tag — the
 * emulator echoes the request nibble into the ack nibble; the UMAC
 * recv path drains until bit17 reads set — its view always reports
 * "empty" unless a message is pending.
 */
static uint32_t n1_wfl_status[2];

static uint64_t n1_wfl_status_read(bool umac_view, unsigned i)
{
    uint32_t v = n1_wfl_status[i];

    return umac_view ? (v | 0x20000) : v;
}

static void n1_wfl_status_write(unsigned i, uint64_t v)
{
    uint32_t tag = v & 0xf;

    {
        static int n;

        if (n++ < 40) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: WFL st%d write 0x%llx"
                          "\n", i, (unsigned long long)v);
        }
    }
    if (tag != 0 && ((v >> 4) & 0xf) != tag) {
        n1_wfl_status[i] = (v & ~0xf0U) | (tag << 4);
    } else {
        n1_wfl_status[i] = v;
    }
}

#define N1_WFL_OPS(UMAC, IDX)                                          \
    static uint64_t n1_wfl_st_##UMAC##_##IDX##_read(                    \
        void *opaque, hwaddr off, unsigned size)                       \
    {                                                                  \
        return n1_wfl_status_read(UMAC, IDX);                          \
    }                                                                  \
    static void n1_wfl_st_##UMAC##_##IDX##_write(                      \
        void *opaque, hwaddr off, uint64_t v, unsigned size)           \
    {                                                                  \
        if (!UMAC) {                                                   \
            n1_wfl_status_write(IDX, v);                               \
        }                                                              \
    }                                                                  \
    static const MemoryRegionOps n1_wfl_st_##UMAC##_##IDX##_ops = {    \
        .read = n1_wfl_st_##UMAC##_##IDX##_read,                       \
        .write = n1_wfl_st_##UMAC##_##IDX##_write,                     \
        .endianness = DEVICE_LITTLE_ENDIAN,                            \
        .valid = { .min_access_size = 1, .max_access_size = 4,         \
                   .unaligned = true, },                               \
        .impl = { .min_access_size = 1, .max_access_size = 4,          \
                  .unaligned = true, },                                \
    };

N1_WFL_OPS(0, 0)   /* CCPU view 0x44100a64 */
N1_WFL_OPS(0, 1)   /* CCPU view 0x44900a64 */
N1_WFL_OPS(1, 0)   /* UMAC view  0x44400a64 */
N1_WFL_OPS(1, 1)   /* UMAC view  0x44c00a64 */

/*
 * Generic peer-responder for the CCPU's RPC register bank
 * 0x4c800100-0x4c8001fc (alias view of the WFL doorbell page; the
 * register-RPC vtable 0x10dfee0 spins on these words).  Write
 * transform implements every observed protocol at once (bits do not
 * overlap): mirror tag bits[3:0] -> ack bits[7:4] and bits[27:24] ->
 * [23:20]; clear bit31, bit28, bit11 (set-and-poll-clear protocols).
 */
static uint32_t n1_rpc_bank[64];

static uint64_t n1_rpc_bank_read(void *opaque, hwaddr off, unsigned size)
{
    return n1_rpc_bank[(off - 0x100) >> 2];
}

static void n1_rpc_bank_write(void *opaque, hwaddr off, uint64_t v,
                              unsigned size)
{
    static int n;
    uint32_t w = v;

    /* ring the CCPU doorbell IRQ (vector 0x14): the pump/worker
     * threads sleep on queues woken only by this interrupt */
    {
        N1WifiMachineState *s = opaque;

        if (s->rkos_cpu) {
            CPUARMState *e = &s->rkos_cpu->env;

            cpu_interrupt(CPU(s->rkos_cpu), CPU_INTERRUPT_HARD);
            e->pstate &= ~(PSTATE_I | PSTATE_F);
        }
    }

    if (n++ < 40) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: rpc-bank w 0x%llx = 0x%llx"
                      "\n", (unsigned long long)off,
                      (unsigned long long)v);
    }
    w &= ~(0x80000000u | 0x10000000u | 0x800u);
    w |= (w & 0xfU) << 4;
    w |= (w & 0xf000000U) >> 4;
    n1_rpc_bank[(off - 0x100) >> 2] = w;
}

static const MemoryRegionOps n1_rpc_bank_ops = {
    .read = n1_rpc_bank_read,
    .write = n1_rpc_bank_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

/* UMAC copies the unprovisioned TBOM field at 0x1853ec into
 * 0x2000ca08 in sub_4f910c. Model the board identity as a read-only
 * device over this data slot. The backing file and the TBOM stay
 * unchanged. 0x880 selects a supported profile in 0x4fabbc. */
static uint64_t n1_plat_read(void *opaque, hwaddr off, unsigned size)
{
    return 0x880u >> (8 * off);
}

static void n1_plat_write(void *opaque, hwaddr off, uint64_t v,
                          unsigned size)
{
}

static const MemoryRegionOps n1_plat_ops = {
    .read = n1_plat_read,
    .write = n1_plat_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

static const MemoryRegionOps n1_l1lock_ops = {
    .read = n1_l1lock_read,
    .write = n1_l1lock_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true, },
};

static const MemoryRegionOps n1_wifi_soc_ops = {
    .read = n1_wifi_soc_read,
    .write = n1_wifi_soc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true, },
};

/*
 * v1.0-ct: UMAC OS-tick pulse (see N1_UTICK in the flag watch).
 * Re-arms itself; the 1/0 edge drives the core's IRQ input exactly
 * like the v1.0-z CCPU peer-handshake doorbell.
 */
static QEMUTimer *n1_ut_timer;

static void n1_umac_tick_pulse(void *opaque)
{
    static int ut_ms;

    if (first_cpu) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                      ARM_CPU_IRQ), 1);
        qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                      ARM_CPU_IRQ), 0);
    }
    if (!ut_ms) {
        const char *ue = getenv("N1_UTICK");

        ut_ms = (ue && atoi(ue) > 0) ? atoi(ue) : 1;
    }
    if (n1_ut_timer) {
        timer_mod(n1_ut_timer,
                  qemu_clock_get_ms(n1_harness_clock()) + ut_ms);
    }
}

/*
 * v1.0-cs: MemManage/HardFault entry stacked-frame dumper
 * (N1_FAULTFRAME=1).  The honest boot's terminus is the RTK_exit
 * panic-halt entered from a jump to a garbage pointer (v1.0-cr.1:
 * IACCVIOL, MMFAR=0xa00f7220).  gdbstub breakpoints are unusable on
 * this host, so catch the exception HERE: poll v7m.exception from
 * the 1 ms flag timer (and the 300 us worker fast tick when armed),
 * and on every transition into NMI(2)/HardFault(3)/MemManage(4)
 * dump the full CPU state, the fault-status registers, and look for the
 * EXCEPTION STACKED FRAME on both MSP and PSP — the frame is pushed
 * ABOVE the handler's own stack use and survives all the way into
 * the RTK_exit halt loop, so a late poll still finds it.  Frame
 * layout (Armv7-M basic frame): r0,r1,r2,r3,r12,lr,pc,xpsr — the
 * stacked PC is the faulting target (the garbage pointer itself for
 * IACCVIOL), the stacked LR names the CALLER, and r0-r3 often carry
 * the object whose vtable slot was uninitialized.  LRs are resolved
 * against the optional dictionary produced by tools/n1-symlookup.py.
 */
static void n1_faultframe_lookup(uint32_t va)
{
    static uint32_t *ff_addrs;
    static const char **ff_names;
    static int ff_n;

    if (!ff_addrs) {
        /* one-shot lazy load: flat {"<decimal va>": [fn, file:line]} */
        const char *cache = getenv("N1_SYM_CACHE");
        FILE *f = fopen(cache && *cache ? cache :
                        "artifacts/n1-symlookup-cache.json", "r");
        char buf[512];
        uint32_t *ta = g_malloc0(8192 * sizeof(uint32_t));
        const char **tn = g_malloc0(8192 * sizeof(char *));
        int n = 0;

        if (f) {
            while (fgets(buf, sizeof(buf), f) && n < 8192) {
                unsigned long long a;
                char n1[128], n2[160];

                if (sscanf(buf, " \"%llu\": [ \"%127[^\"]\", \"%159[^\"]\"",
                           &a, n1, n2) == 3 ||
                    sscanf(buf, "\"%llu\": [\"%127[^\"]\", \"%159[^\"]\"",
                           &a, n1, n2) == 3) {
                    char *both = g_strdup_printf("%s (%s)", n1, n2);

                    ta[n] = (uint32_t)a;
                    tn[n] = both;
                    n++;
                }
            }
            fclose(f);
        }
        /* insertion sort by address (4205 entries, one-time) */
        {
            int i, j;

            for (i = 1; i < n; i++) {
                uint32_t ka = ta[i];
                const char *kn = tn[i];

                for (j = i - 1; j >= 0 && ta[j] > ka; j--) {
                    ta[j + 1] = ta[j];
                    tn[j + 1] = tn[j];
                }
                ta[j + 1] = ka;
                tn[j + 1] = kn;
            }
        }
        ff_addrs = ta;
        ff_names = tn;
        ff_n = n;
    }
    /* nearest entry at/below va */
    {
        int lo = 0, hi = ff_n - 1, best = -1;

        while (lo <= hi) {
            int mid = (lo + hi) / 2;

            if (ff_addrs[mid] <= va) {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        if (best >= 0) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME 0x%x ~ %s"
                          " +0x%x\n", va, ff_names[best],
                          va - ff_addrs[best]);
        }
    }
}

static void n1_faultframe_dump_stack(const char *tag, ARMCPU *cpu,
                                     uint32_t sp, uint32_t mmfar)
{
    uint32_t base = sp - 0x60;
    uint32_t buf[0xb0 / 4];
    int i, hit = -1;

    if (base < 0x20000000 || base >= 0x20100000) {
        return;
    }
    cpu_physical_memory_read(base, buf, sizeof(buf));
    qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME %s raw"
                  " [0x%x..0x%x]:", tag, base,
                  base + (uint32_t)sizeof(buf) - 4);
    for (i = 0; i < ARRAY_SIZE(buf); i++) {
        qemu_log_mask(LOG_UNIMP, " %08x", buf[i]);
    }
    qemu_log_mask(LOG_UNIMP, "\n");
    /* locate the frame: stacked PC (thumb, odd) directly below an
     * xPSR with the T-bit (0x01000000) in the high byte; prefer a
     * PC equal to MMFAR(|1) when present (direct-call fault) */
    for (i = 0; i < ARRAY_SIZE(buf); i++) {
        if (buf[i] == mmfar || buf[i] == (mmfar | 1u) ||
            buf[i] == (mmfar & ~1u)) {
            hit = i;
            break;
        }
    }
    if (hit < 0) {
        for (i = 6; i < (int)ARRAY_SIZE(buf) - 1; i++) {
            if ((buf[i] & 1u) && (buf[i] >= 0x100000) &&
                (buf[i] < 0x5c0000 || buf[i] >= 0x60000000) &&
                ((buf[i + 1] >> 24) & 0x1f) == 0x01) {
                hit = i;
                break;
            }
        }
    }
    qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME %s sp=0x%x"
                  " scan[0x%x..0x%x]", tag, sp, base,
                  base + (uint32_t)sizeof(buf) - 4);
    if (hit >= 6 && hit + 1 < ARRAY_SIZE(buf)) {
        /* In an Armv7-M basic frame the stacked PC is word six. */
        uint32_t r0 = buf[hit - 6], r1 = buf[hit - 5];
        uint32_t r2 = buf[hit - 4], r3 = buf[hit - 3];
        uint32_t r12 = buf[hit - 2], lr = buf[hit - 1];
        uint32_t pc = buf[hit], xpsr = buf[hit + 1];
        uint32_t obj[8];
        int oi;

        qemu_log_mask(LOG_UNIMP, " FRAME@0x%x:"
                      " r0=0x%x r1=0x%x r2=0x%x r3=0x%x"
                      " r12=0x%x LR=0x%x PC=0x%x xPSR=0x%x\n",
                      base + hit * 4, r0, r1, r2, r3, r12, lr, pc,
                      xpsr);
        n1_faultframe_lookup(lr & ~1u);
        if (pc != mmfar) {
            n1_faultframe_lookup(pc & ~1u);
        }
        /* object dumps for pointer-looking args */
        for (oi = 0; oi < 4; oi++) {
            uint32_t v = oi == 0 ? r0 : oi == 1 ? r1 : oi == 2 ? r2 : r3;

            if (v >= 0x20000000 && v < 0x20100000) {
                cpu_physical_memory_read(v, obj, sizeof(obj));
                qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME r%d"
                              " obj @0x%x:", oi, v);
                {
                    int wi;

                    for (wi = 0; wi < 8; wi++) {
                        qemu_log_mask(LOG_UNIMP, " %08x", obj[wi]);
                    }
                }
                qemu_log_mask(LOG_UNIMP, "\n");
            }
        }
    } else {
        qemu_log_mask(LOG_UNIMP, " (no 0x%x match)\n", mmfar);
    }
}

static void n1_svc_registry_dump(const char *tag, uint32_t pc,
                                 uint32_t r0);

static void n1_faultframe_poll(ARMCPU *cpu)
{
    static int ff_mode = -1, ff_last = 0, ff_dumps;

    if (ff_mode < 0) {
        const char *fe = getenv("N1_FAULTFRAME");

        ff_mode = (fe && strtoul(fe, NULL, 0)) ? 1 : 0;
    }
    if (!ff_mode || !cpu || ff_dumps >= 4) {
        return;
    }
    {
        int exc = cpu->env.v7m.exception;

        if (exc != ff_last) {
            ff_last = exc;
            if (exc == 2 || exc == 3 || exc == 4) {
                int bank = cpu->env.v7m.secure;
                uint32_t cfsr = cpu->env.v7m.cfsr[bank];
                uint32_t hfsr = cpu->env.v7m.hfsr;
                uint32_t mmfar = cpu->env.v7m.mmfar[bank];
                uint32_t bfar = cpu->env.v7m.bfar;
                uint32_t sp_active = cpu->env.regs[13];
                uint32_t sp_other = cpu->env.v7m.other_sp;
                int ri;

                ff_dumps++;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME ==="
                              " exception=%d pc=0x%x lr=0x%x"
                              " primask=%u basepri=%u CFSR=0x%08x"
                              " HFSR=0x%08x MMFAR=0x%08x"
                              " BFAR=0x%08x regs:",
                              exc, cpu->env.regs[15], cpu->env.regs[14],
                              (unsigned)cpu->env.v7m.primask[bank],
                              (unsigned)cpu->env.v7m.basepri[bank],
                              cfsr, hfsr, mmfar, bfar);
                for (ri = 0; ri < 13; ri++) {
                    qemu_log_mask(LOG_UNIMP, " r%d=0x%x", ri,
                                  (unsigned)cpu->env.regs[ri]);
                }
                qemu_log_mask(LOG_UNIMP, " sp_active=0x%x"
                              " sp_other=0x%x\n",
                              (unsigned)sp_active,
                              (unsigned)sp_other);
                if (mmfar) {
                    n1_faultframe_dump_stack("SPa", cpu, sp_active,
                                             mmfar);
                    n1_faultframe_dump_stack("SPb", cpu, sp_other,
                                             mmfar);
                    /*
                     * v1.0-cs: the fault is the UDISP_Dispatch
                     * indirect call at 0x166c08-0x166c10 (r1 =
                     * [*[obj+4] + evt*4]; blx r1).  Dump the live
                     * dispatcher region (records + handler tables
                     * around 0x2001cc00-0x2001cd20, the same region
                     * that holds the 0x1e sync bytes) so the
                     * garbage-holding slot is visible directly.
                     */
                    {
                        uint32_t ub[0x140 / 4];
                        int ui;

                        cpu_physical_memory_read(0x2001cbe8, ub,
                                                 sizeof(ub));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME"
                                      " UDISP region 0x2001cbe8:");
                        for (ui = 0; ui < ARRAY_SIZE(ub); ui++) {
                            qemu_log_mask(LOG_UNIMP, " %08x", ub[ui]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                        {
                            uint32_t osr[24];
                            int oi2;

                            cpu_physical_memory_read(0x200840c0, osr,
                                                     sizeof(osr));
                            qemu_log_mask(LOG_UNIMP, "n1-wifi: FAULTFRAME"
                                          " OS-registry 0x200840c0:");
                            for (oi2 = 0; oi2 < 24; oi2++) {
                                qemu_log_mask(LOG_UNIMP, " %08x",
                                              osr[oi2]);
                            }
                            qemu_log_mask(LOG_UNIMP, "\n");
                        }
                        /* v1.0-dj: service registry state at fault */
                        if (getenv("N1_SVCDUMP")) {
                            n1_svc_registry_dump("fault", 0, 0);
                        }
                        /*
                         * and scan guest RAM for the garbage pattern
                         * (0xa00xxxxx, monotonic across faults —
                         * looks like a free-running counter read as
                         * a pointer): where do these cells live?
                         */
                        {
                            static uint32_t pat_hi;
                            uint8_t *scan = g_malloc(0x100000);
                            uint32_t chunk;
                            int nhit = 0;

                            if (!pat_hi) {
                                pat_hi = mmfar & 0xffff0000u;
                            }
                            for (chunk = 0x20000000;
                                 chunk < 0x20100000 && nhit < 24;
                                 chunk += 0x100000) {
                                uint32_t *w = (uint32_t *)scan;
                                int nw, wi;

                                cpu_physical_memory_read(chunk, scan,
                                                         0x100000);
                                nw = 0x100000 / 4;
                                for (wi = 0; wi < nw && nhit < 24;
                                     wi++) {
                                    if ((w[wi] & 0xfff00000u) ==
                                        (pat_hi & 0xfff00000u)) {
                                        qemu_log_mask(LOG_UNIMP,
                                                      "n1-wifi:"
                                                      " FAULTFRAME"
                                                      " pat 0x%08x"
                                                      " @0x%x\n",
                                                      w[wi],
                                                      chunk + wi * 4);
                                        nhit++;
                                    }
                                }
                            }
                            g_free(scan);
                        }
                    }
                }
            }
        }
    }
}

static void n1_umac_tick_pulse(void *opaque);

static void n1_wifi_flag_watch(void *opaque)
{
    N1WifiMachineState *s = opaque;
    ARMCPU *cpu = ARM_CPU(first_cpu);
    uint8_t b = 0;

    cpu_physical_memory_read(0x20015ed3, &b, 1);
    if (b != s->flag_watch_state) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: FLAG 0x20015ed3 %u->%u"
                      " (pc=0x%x lr=0x%x wr=%" PRIu64 ")\n",
                      s->flag_watch_state, b,
                      cpu ? cpu->env.regs[15] : 0,
                      cpu ? cpu->env.regs[14] : 0,
                      s->mmio_write_count);
        s->flag_watch_state = b;
    }
    if (cpu) {
        n1_faultframe_poll(cpu);
    }
    /*
     * v1.0-ct: UMAC OS-tick model (N1_UTICK=<ms>).  The firmware's
     * timer subsystem (wait-with-timeout nodes, the allocator at
     * 0x17b49c/0x17b62c) is serviced by the OS tick interrupt that
     * real hardware feeds from the always-on block — the same lane
     * the v1.0-z peer-handshake already uses: a pulse of the UMAC's
     * ARM_CPU_IRQ line runs its doorbell/tick handler.  Without it
     * the first wait-with-timeout in an honest boot dereferences an
     * unserviced timer slot (MMFAR=0x4 at 0x17b62c) and panics into
     * RTK_exit.  Default off.
     */
    {
        static int ut_mode = -1;

        if (ut_mode < 0) {
            const char *ue = getenv("N1_UTICK");

            ut_mode = (ue && atoi(ue) > 0) ? atoi(ue) : 0;
            if (ut_mode) {
                n1_ut_timer = timer_new_ms(n1_harness_clock(),
                                           n1_umac_tick_pulse, s);
                timer_mod(n1_ut_timer,
                          qemu_clock_get_ms(n1_harness_clock()) + 1);
                info_report("n1-wifi: N1_UTICK=%dms UMAC irq-line"
                            " pulse armed", ut_mode);
            }
        }
    }
    timer_mod(s->flag_timer, qemu_clock_get_ns(n1_harness_clock()) + 1000000);
}

static void n1_wifi_ccpu_sampler(void *opaque)
{
    N1WifiMachineState *s = opaque;

    if (s->rkos_cpu && s->ccpu_fiq_held && s->ccpu_samples >= 4) {
        /* Release the held FIQ a few samples after the doorbell. */
        qemu_set_irq(qdev_get_gpio_in(DEVICE(s->rkos_cpu), ARM_CPU_FIQ),
                     0);
        s->ccpu_fiq_held = false;
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: FIQ released\n");
    }
    /*
     * v0.9a: once the CCPU reaches its idle wait-block, arm the same
     * host-peer emulation the solo machine uses (N1_POKE_EVENT):
     * keep the thread-pool runnable, redirect the wait into the
     * sel15 dispatcher, commit the pool stacks, and post work — so
     * the rkos dispatcher starts running its WiFi-init tasks and
     * talks to the UMAC endpoints.
     */
    if (getenv("N1_DUO_EVENT") && s->rkos_cpu &&
        s->rkos_cpu->env.pc >= 0x1053790 && s->rkos_cpu->env.pc <= 0x1053798 &&
        !s->duo_event_armed) {
        /* Simple branch into the sel15 dispatcher, NO sp switch:
         * the sp-redirect variant corrupts the abort stack and turns
         * any later exception into a vector storm. */
        static const uint32_t code[] = {0x14000df8};   /* b 0x1056f70 */
        uint64_t pool = 0x10dfdb0;
        uint64_t l2_base = 0x10cb000;
        uint64_t one64 = 1;
        uint32_t one = 1;
        uint64_t e64 = 0, e65 = 0;

        s->duo_event_armed = true;
        {
            /*
             * rkos's logger (0x10397ac) loads its list head from
             * [0x10c2520]; the duo boot left it uninitialized (the
             * faulting FAR).  Point it at a mapped empty node inside
             * the firmware's own data.
             */
            uint64_t node = 0;
            uint64_t selfptr = 0x10c2528;

            cpu_physical_memory_write(0x10c2528, &node, 8);
            cpu_physical_memory_write(0x10c2520, &selfptr, 8);
        }
        cpu_physical_memory_write(0x10dfe28, &one, 4);
        cpu_physical_memory_write(0x1053790, code, sizeof(code));
        {
            /* Valid scheduler-queue descriptor (solo N1_RKOS_INJECT form):
             * header, fn @+0x28 (mov w0,#1; ret stub), arg @+0x30. */
            static const uint64_t desc[] = {
                0x2222222201111111ULL,
                0, 0, 0, 0,
                0x000000000108aa4cULL,
                0x0000000000001234ULL,
                0, 0, 0,
            };
            uint64_t array = 0x10d6000;   /* inside firmware identity map */

            cpu_physical_memory_write(array, desc, sizeof(desc));
            cpu_physical_memory_write(0x10dfdb0 + 0x50, &array, 8);
            cpu_physical_memory_write(0x10dfdb0 + 0x48, &(uint32_t){1},
                                      4);
        }
        {
            /* The CCPU sleeps inside the wfi at 0x1053798 and never
             * re-reaches the patched wait block: NOP the wfi so the
             * idle loop keeps spinning through 0x1053790. */
            const uint32_t nop = 0xd503201f;

            cpu_physical_memory_write(0x1053798, &nop, 4);
        }
        if (CPU(s->rkos_cpu)->halted) {
            cpu_resume(CPU(s->rkos_cpu));
        }
        /* No pc force: the idle loop itself polls pool+0x78 and runs
         * the dispatcher when the valid descriptor is queued.  Only
         * wake the core from its wfi so the poll resumes. */
        cpu_interrupt(CPU(s->rkos_cpu), CPU_INTERRUPT_HARD);
        qemu_cpu_kick(CPU(s->rkos_cpu));

        cpu_physical_memory_read(l2_base + 64 * 8, &e64, 8);
        cpu_physical_memory_read(l2_base + 65 * 8, &e65, 8);
        if (!(e64 & 1)) {
            e64 = 0x8000000ULL | 0x441;
            cpu_physical_memory_write(l2_base + 64 * 8, &e64, 8);
        }
        if (!(e65 & 1)) {
            e65 = 0x8020000ULL | 0x441;
            cpu_physical_memory_write(l2_base + 65 * 8, &e65, 8);
        }
        cpu_physical_memory_write(pool + 0x78, &one64, 8);
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: event armed (wait->sel15,"
                      " pool work posted)\n");
    }
    /*
     * Vector-page fixup: rkos rebuilds its boot L2 into a per-thread
     * L3 map at runtime; the EL1 vector page 0x100e000 is left out
     * and every exception aborts on the vector itself.  Copy the
     * attribute bits from a live leaf in the same L3 table and map
     * 0x100e000 -> 0x100e000.
     */
    if (s->rkos_cpu && s->duo_event_armed && !s->vec_fixed &&
        s->rkos_cpu->env.pc == 0x100e200) {
        uint64_t ttbr = s->rkos_cpu->env.cp15.ttbr0_el[1];
        uint64_t l2e = 0, leaf = 0, probe;
        uint64_t l1e = 0;

        /* T0SZ=33: TTBR0 is the L1 root; L1[va>>30] -> L2 table. */
        cpu_physical_memory_read((ttbr & ~0xfffULL) +
                                 8 * ((0x100e000 >> 30) & 0x1ff), &l1e, 8);
        if (false && (l1e & 3) == 0 && s->golden_l1) {
            cpu_physical_memory_write(0x10cbff0, &s->golden_l1, 8);
            tlb_flush(CPU(s->rkos_cpu));
            s->l1_restores++;
            if (s->l1_restores == 1 || (s->l1_restores % 100) == 0) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: golden L1[0]"
                              " restored x%d\n", s->l1_restores);
            }
        }
        if ((l1e & 3) == 3) {
            uint64_t l2base = l1e & 0xfffffffff000ULL;

            cpu_physical_memory_read(l2base + 8 * ((0x100e000 >> 21) & 0x1ff),
                                     &l2e, 8);
            if (!(l2e & 1)) {
                /* Install a flat 2MB block for the vector segment. */
                uint64_t blk = ((0x100e000 >> 21) << 21) | 0x441;

                cpu_physical_memory_write(l2base +
                                          8 * ((0x100e000 >> 21) & 0x1ff),
                                          &blk, 8);
                tlb_flush(CPU(s->rkos_cpu));
                s->vec_fixed = true;
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: vector L2 block"
                              " 0x%llx @0x%llx\n",
                              (unsigned long long)blk,
                              (unsigned long long)(l2base +
                              8 * ((0x100e000 >> 21) & 0x1ff)));
            } else {
                s->vec_fixed = true;
            }
        }
        if ((l2e & 3) == 3) {
            uint64_t l3 = l2e & 0xfffffffff000ULL;
            int i;

            cpu_physical_memory_read(l3 + 8 * 0xe, &probe, 8);
            if (!(probe & 1)) {
                for (i = 0; i < 512; i++) {
                    cpu_physical_memory_read(l3 + 8 * i, &probe, 8);
                    if ((probe & 3) == 3) {
                        leaf = probe;
                        break;
                    }
                }
                if (leaf) {
                    uint64_t v = 0x100e000ULL | (leaf & 0xfff);

                    cpu_physical_memory_write(l3 + 8 * 0xe, &v, 8);
                    s->vec_fixed = true;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: vector page"
                                  " mapped in L3 (flags from 0x%llx)"
                                  "\n", (unsigned long long)leaf);
                }
            } else {
                s->vec_fixed = true;
            }
        }
    }
    if (s->duo_event_armed) {
        uint64_t one64 = 1;

        cpu_physical_memory_write(0x10dfdb0 + 0x78, &one64, 8);
    }
    if (s->rkos_cpu) {
        static const struct {
            uint64_t pc;
            const char *what;
        } probes[] = {
            { 0x108f5c8, "WFL2G creator" },
            { 0x108f784, "WFL5G creator" },
            { 0x105945c, "WFL2G thread" },
            { 0x105f8a0, "pool3 alloc" },
            { 0x1055280, "vm map" },
            { 0x1056fb8, "PANIC" },
            { 0x105f924, "vm unmap FAIL" },
        };
        static int seen[7];
        int pi;

        for (pi = 0; pi < 7; pi++) {
            if (!seen[pi] && s->rkos_cpu->env.pc == probes[pi].pc) {
                seen[pi] = 1;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: PROBE %s hit"
                              " (x0=0x%llx x1=0x%llx)\n",
                              probes[pi].what,
                              (unsigned long long)
                              s->rkos_cpu->env.xregs[0],
                              (unsigned long long)
                              s->rkos_cpu->env.xregs[1]);
            }
        }
        /* live-pc census: log every distinct CCUP pc once (cap 80) */
        {
            static uint64_t pcs[80];
            static int npcs;
            uint64_t pc = s->rkos_cpu->env.pc;
            int i;
            bool known = false;

            for (i = 0; i < npcs; i++) {
                if (pcs[i] == pc) {
                    known = true;
                    break;
                }
            }
            if (!known && npcs < 80) {
                pcs[npcs++] = pc;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: CENSUS 0x%llx"
                              "\n", (unsigned long long)pc);
            }
        }
    }
    /*
     * v1.0-o scheduler kickstart (one-shot): rkos threads spawn
     * BLOCKED on channel events; with no external tick/doorbell IRQs
     * (AIC never enabled — its init entry never wrote), the runqueue
     * stays empty and svc-yield redispaches idle forever.  Make every
     * blocked thread runnable once: append each TCB (walked from the
     * blocked lists [0x10c2a60]/[0x10c2a70]) to its priority runqueue
     * (0x1126ad0+prio*0x10), set bitmap 0x1126ac0, count 0x1126ac8,
     * state byte +0x2a=0, need-resched [0x1159309]=1.
     */
    if (s->rkos_cpu) {
        static bool kicked;
        static int kick_wait;

        if (!kicked && ++kick_wait >= 20) {
            uint32_t hdr[4];

            cpu_physical_memory_read(0x1156808, hdr, 16);
            {
                uint64_t cells[4];
                uint32_t rq = 0, bm[2];

                cpu_physical_memory_read(0x10c2a60, &cells[0], 8);
                cpu_physical_memory_read(0x10c2a70, &cells[1], 8);
                cpu_physical_memory_read(0x10c2a80, &cells[2], 8);
                cpu_physical_memory_read(0x1159309, &cells[3], 1);
                cpu_physical_memory_read(0x1126ac8, &rq, 4);
                cpu_physical_memory_read(0x1126ac0, bm, 8);
                qemu_log_mask(LOG_UNIMP,
                              "n1-wifi: TCB hdr %x %x %x %x | bl0=%llx"
                              " bl1=%llx cur=%llx resched=%llx rqcnt=%x"
                              " bm=%x/%x\n", hdr[0], hdr[1], hdr[2],
                              hdr[3],
                              (unsigned long long)cells[0],
                              (unsigned long long)cells[1],
                              (unsigned long long)cells[2],
                              (unsigned long long)cells[3], rq,
                              bm[0], bm[1]);
            }
            int i;
            int woke = 0;

            /* TCB array: 0x1156808, stride 0x410, up to 64 */
            for (i = 0; i < 64; i++) {
                uint64_t tcb = 0x1156808 + 0x410ULL * i;
                uint32_t id = 0xffffffff;
                uint8_t prio = 0, st = 0;
                uint32_t cnt = 0;
                uint64_t qh[2];

                cpu_physical_memory_read(tcb, &id, 4);
                if (id == 0 || id == 0xffffffff) {
                    continue;
                }
                cpu_physical_memory_read(tcb + 0x28, &prio, 1);
                cpu_physical_memory_read(tcb + 0x2a, &st, 1);
                if (prio >= 64 || st == 0 || st == 3) {
                    continue;
                }
                st = 0;
                cpu_physical_memory_write(tcb + 0x2a, &st, 1);
                cpu_physical_memory_read(0x1126ad0 + 0x10 * prio, qh, 16);
                if (qh[0] != 0 && qh[1] != 0) {
                    uint64_t nn = tcb + 0x48;

                    cpu_physical_memory_write(qh[1], &nn, 8);
                    cpu_physical_memory_write(
                        0x1126ad0 + 0x10 * prio + 8, &nn, 8);
                }
                {
                    uint32_t bm = 0;

                    cpu_physical_memory_read(
                        0x1126ac0 + 4 * (prio / 32), &bm, 4);
                    bm |= 1u << (prio % 32);
                    cpu_physical_memory_write(
                        0x1126ac0 + 4 * (prio / 32), &bm, 4);
                }
                cpu_physical_memory_read(0x1126ac8, &cnt, 4);
                cnt++;
                cpu_physical_memory_write(0x1126ac8, &cnt, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: kick TCB%d id=%u"
                              " prio=%u\n", i, id, prio);
                woke++;
            }
            if (woke) {
                uint8_t one = 1;

                cpu_physical_memory_write(0x1159309, &one, 1);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: scheduler kickstart"
                              " — %d threads made runnable\n", woke);
            }
            kicked = true;
        }
    }
    /*
     * v1.0-r: the early stub vector (VBAR 0x1001000) parks
     * exceptions forever (mrs-save + b .).  Permissive harness:
     * skip the faulting instruction and continue.
     */
if (s->rkos_cpu && !s->fault_dumped &&
        (s->rkos_cpu->env.pc == 0x1042b9c ||
         s->rkos_cpu->env.pc == 0x100e3d0 ||
         s->rkos_cpu->env.pc == 0x100100c ||
         s->rkos_cpu->env.pc == 0x100e200 ||
         s->rkos_cpu->env.pc == 0x1001200 ||
         s->rkos_cpu->env.pc == 0x1055530 ||
         s->rkos_cpu->env.pc == 0x100e3d0 ||
         s->rkos_cpu->env.pc == 0x100100c ||
         s->rkos_cpu->env.pc == 0x1046588)) {
        int i;

        s->fault_dumped = true;
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: FAULT CTX dump:");
        for (i = 0; i <= 28; i++) {
            qemu_log_mask(LOG_UNIMP, " x%d=0x%llx", i,
                          (unsigned long long)s->rkos_cpu->env.xregs[i]);
            if ((i & 7) == 7) {
                qemu_log_mask(LOG_UNIMP, "\n");
            }
        }
        qemu_log_mask(LOG_UNIMP, " sp=0x%llx fp=0x%llx\n",
                      (unsigned long long)s->rkos_cpu->env.xregs[31],
                      (unsigned long long)s->rkos_cpu->env.xregs[29]);
        {
            /* Live translation walk for the vector page VA 0x100e200:
             * L2 row (va>>21)&0x1ff == 8, L3 leaf (va>>12)&0x1ff == 0xe. */
            uint64_t l1v = 0, l2v = 0, l3v = 0;

            cpu_physical_memory_read(0x10cbff0, &l1v, 8);
            if ((l1v & 3) == 3) {
                cpu_physical_memory_read((l1v & ~0xfffULL) + 8 * 8,
                                         &l2v, 8);
                if ((l2v & 3) == 3) {
                    cpu_physical_memory_read((l2v & ~0xfffULL) + 8 * 0xe,
                                             &l3v, 8);
                }
            }
            qemu_log_mask(LOG_UNIMP, "vecmap: L1[0]=0x%llx L2[8]=0x%llx"
                          " L3[e]=0x%llx\n", (unsigned long long)l1v,
                          (unsigned long long)l2v,
                          (unsigned long long)l3v);
            {
                /* endpoint table of the RPC resolver: ctx = x21,
                 * table = *(ctx+0x20), 0x20-byte entries
                 * {id@+0; ptr@+8/+0x10/+0x18} */
                uint64_t ctx = s->rkos_cpu->env.xregs[21];
                uint64_t tbl = 0;
                int ei;

                if (ctx > 0x1000 && ctx < 0x2100000) {
                    cpu_physical_memory_read(ctx + 0x20, &tbl, 8);
                }
                if (tbl > 0x1000 && tbl < 0x2100000) {
                    for (ei = 0; ei < 8; ei++) {
                        uint64_t e[4];

                        cpu_physical_memory_read(tbl + 0x20 * ei, e,
                                                 sizeof(e));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: ep[%d]"
                                      " id=0x%llx p8=0x%llx p10=0x%llx"
                                      " p18=0x%llx\n", ei,
                                      (unsigned long long)e[0],
                                      (unsigned long long)e[1],
                                      (unsigned long long)e[2],
                                      (unsigned long long)e[3]);
                    }
                } else {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: ep tbl"
                                  " unresolved (ctx=0x%llx tbl=0x%llx)"
                                  "\n", (unsigned long long)ctx,
                                  (unsigned long long)tbl);
                }
            }
            {
                /* Full walk state for the parked pc (0x1001200):
                 * cp regs + both L1 entries + key L2 rows + first
                 * leaves of each live L3. */
                static const int rows[] = { 4, 5, 8, 9, 10, 0x26,
                                            0x26f, 0x1fe, 0x1ff };
                CPUARMState *e = &s->rkos_cpu->env;
                int ri;

                qemu_log_mask(LOG_UNIMP,
                              "walkst: sctlr=0x%llx tcr=0x%llx"
                              " mair=0x%llx ttbr0=0x%llx el=%d\n",
                              (unsigned long long)e->cp15.sctlr_el[1],
                              (unsigned long long)e->cp15.tcr_el[1],
                              (unsigned long long)e->cp15.mair_el[1],
                              (unsigned long long)e->cp15.ttbr0_el[1],
                              (int)(e->pstate & 0xc) >> 2);
                cpu_physical_memory_read(0x10cbff8, &l1v, 8);
                qemu_log_mask(LOG_UNIMP, "walkst: L1[1]=0x%llx\n",
                              (unsigned long long)l1v);
                {
                    uint64_t cells[4];
                    static const uint64_t bases[2] = { 0x11636c8,
                                                       0x10e3940 };
                    int ci;

                    for (ci = 0; ci < 2; ci++) {
                        cpu_physical_memory_read(bases[ci], cells,
                                                 sizeof(cells));
                        qemu_log_mask(LOG_UNIMP, "walkst: alloc@0x%llx"
                                      " %llx %llx %llx %llx\n",
                                      (unsigned long long)bases[ci],
                                      (unsigned long long)cells[0],
                                      (unsigned long long)cells[1],
                                      (unsigned long long)cells[2],
                                      (unsigned long long)cells[3]);
                    }
                }
                {
                    uint64_t mr = 0;

                    uint64_t r8 = 0, l53 = 0;

                    cpu_physical_memory_read(0x10e4ff0, &mr, 8);
                    cpu_physical_memory_read(0x10e4040, &r8, 8);
                    if ((r8 & 3) == 3) {
                        cpu_physical_memory_read(
                            (r8 & 0xfffffffffffff000ULL) + 8 * 0x53,
                            &l53, 8);
                    }
                    qemu_log_mask(LOG_UNIMP, "walkst: MIRROR row1fe"
                                  "=0x%llx row8=0x%llx leaf53=0x%llx"
                                  "\n", (unsigned long long)mr,
                                  (unsigned long long)r8,
                                  (unsigned long long)l53);
                }
                for (ri = 0; ri < 6; ri++) {
                    int k = rows[ri];
                    uint64_t row = 0;

                    cpu_physical_memory_read(0x10cb000 + 8 * k, &row, 8);
                    qemu_log_mask(LOG_UNIMP, "walkst: L2[%x]=0x%llx",
                                  k, (unsigned long long)row);
                    if ((row & 3) == 3) {
                        uint64_t base = row & 0xfffffffff000ULL;
                        uint64_t leaf[4];
                        int li;

                        if (base >= 0x700000 && base < 0x2700000) {
                            cpu_physical_memory_read(base, leaf,
                                                     sizeof(leaf));
                            qemu_log_mask(LOG_UNIMP, " L3[0..3]=");
                            for (li = 0; li < 4; li++) {
                                qemu_log_mask(LOG_UNIMP, "%s0x%llx",
                                              li ? "," : "",
                                              (unsigned long long)leaf[li]);
                            }
                        }
                    }
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
            }
        }
        {
            /* TCB/object at x19 */
            uint64_t blk[16];
            int j;

            cpu_physical_memory_read(0x10c27b0, blk, sizeof(blk));
            qemu_log_mask(LOG_UNIMP, "tcb@0x10c27b0:");
            for (j = 0; j < 16; j++) {
                qemu_log_mask(LOG_UNIMP, " +%02x=0x%llx", j * 8,
                              (unsigned long long)blk[j]);
                if ((j & 7) == 7) {
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
            }
        }
        {
            uint64_t stk[40];

            cpu_physical_memory_read(
                s->rkos_cpu->env.xregs[31] & ~7ULL, stk, sizeof(stk));
            qemu_log_mask(LOG_UNIMP, "stack40:");
            for (i = 0; i < 40; i++) {
                qemu_log_mask(LOG_UNIMP, "%s0x%llx",
                              (i & 7) ? " " : "\n  ",
                              (unsigned long long)stk[i]);
            }
            qemu_log_mask(LOG_UNIMP, "\n");
        }
    }
if (s->rkos_cpu && s->ccpu_samples < 600) {
        s->ccpu_samples++;
        if (s->rkos_cpu->env.pc == 0x1001200 &&
            CPU(s->rkos_cpu)->halted) {
            cpu_resume(CPU(s->rkos_cpu));
            qemu_log_mask(LOG_UNIMP, "n1-wifi duo: cpu_resume CCPU"
                          " (halted=%d)\n", CPU(s->rkos_cpu)->halted);
        }
        if (getenv("N1_DUO_WAKE") &&
            s->rkos_cpu->env.pc == 0x1001200) {
            /* Kick the WFI-parked CCPU the way the interrupt
             * controller would: set CPU_INTERRUPT_HARD and reset the
             * PSTATE masks the firmware left closed. */
            cpu_interrupt(CPU(s->rkos_cpu), CPU_INTERRUPT_HARD);
        }
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: sample pc=0x%llx x0=0x%llx"
                      " x1=0x%llx x19=0x%llx x20=0x%llx x21=0x%llx"
                      " x22=0x%llx daif=0x%llx el=%d vbar_el3=0x%llx"
                      " vbar_el1=0x%llx esr_el1=0x%llx far_el1=0x%llx"
                      " ttbr0=0x%llx sctlr=0x%llx l2e=0x%llx elr=0x%llx"
                      " tcr=0x%llx l1e=0x%llx\n",
                      (unsigned long long)s->rkos_cpu->env.pc,
                      (unsigned long long)s->rkos_cpu->env.xregs[0],
                      (unsigned long long)s->rkos_cpu->env.xregs[1],
                      (unsigned long long)s->rkos_cpu->env.xregs[19],
                      (unsigned long long)s->rkos_cpu->env.xregs[20],
                      (unsigned long long)s->rkos_cpu->env.xregs[21],
                      (unsigned long long)s->rkos_cpu->env.xregs[22],
                      (unsigned long long)(s->rkos_cpu->env.pstate & 0x3c0),
                      (int)(s->rkos_cpu->env.pstate & 0xc) >> 2,
                      (unsigned long long)s->rkos_cpu->env.cp15.vbar_el[3],
                      (unsigned long long)s->rkos_cpu->env.cp15.vbar_el[1],
                      (unsigned long long)s->rkos_cpu->env.cp15.esr_el[1],
                      (unsigned long long)s->rkos_cpu->env.cp15.far_el[1],
                      (unsigned long long)s->rkos_cpu->env.cp15.ttbr0_el[1],
                      (unsigned long long)s->rkos_cpu->env.cp15.sctlr_el[1],
                      ({ uint64_t r0 = 0, d = 0;
                         cpu_physical_memory_read(
                             s->rkos_cpu->env.cp15.ttbr0_el[1], &r0, 8);
                         if ((r0 & 3) == 3) {
                             cpu_physical_memory_read(
                                 (r0 & ~0xfffULL) +
                                 8 * ((s->rkos_cpu->env.cp15.far_el[1] >>
                                       21) & 0x1ff), &d, 8);
                         }
                         d; }),
                      ({ uint64_t e = s->rkos_cpu->env.elr_el[1];
                         e; }),
                      (unsigned long long)s->rkos_cpu->env.cp15.tcr_el[1],
                      ({ uint64_t d = 0;
                         cpu_physical_memory_read(
                             s->rkos_cpu->env.cp15.ttbr0_el[1], &d, 8);
                         d; }));
        timer_mod(s->ccpu_timer,
                  qemu_clock_get_ns(n1_harness_clock()) + 100000000);
    }
}

extern uint64_t arm_n1_golden_ttbr;
extern bool arm_n1_golden_ttbr_armed;

void n1_l1lock_install(MachineState *machine, uint64_t golden,
                       N1WifiMachineState *s)
{
    /*
     * v1.0-i: the boot L2 @0x10cb000 and the L1 cells @0x10cbff0/ff8
     * sit inside the boot-stack page (SP ~0x10cb058 grows down over
     * row-8/9 cells; deep pushes clobber the L1).  Serve BOTH L1
     * cells from a 16-byte overlay, pointing L1[0] at a PRIVATE
     * mirror L2 at 0x10e4000 (filtered copy maintained by the 1 ms
     * guard) and L1[1] at the firmware's arena L2 @0x10cc000.  The
     * boot stack and the live tables never interfere again.
     */
    if (!s->l1lock_armed) {
        s->l1lock_armed = true;
        n1_l1lock_val = 0x10e4003;      /* mirror L2 @0x10e4000 */
        n1_l1lock_val2 = 0x10cc403;     /* arena L2 @0x10cc000 */
        memory_region_init_io(&s->l1lock, OBJECT(machine), &n1_l1lock_ops,
                              s, "n1-duo.l1lock", 16);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x10cbff0, &s->l1lock, 10);
        /* seed the mirror with a sane copy of the boot L2 */
        {
            uint64_t row;
            int i;

            for (i = 0; i < 512; i++) {
                cpu_physical_memory_read(0x10cb000 + 8 * i, &row, 8);
                cpu_physical_memory_write(0x10e4000 + 8 * i, &row, 8);
            }
            /* the code rows (8/9/10) may already be clobbered by the
             * boot stack in the source — seed the canonical boot
             * values when invalid */
            {
                static const struct {
                    int idx;
                    uint64_t v;
                } fix[] = {
                    { 8,  0x10c9403 },
                    { 9,  0x10ca403 },
                    { 10, 0x10cb403 },
                };
                int fi;

                for (fi = 0; fi < 3; fi++) {
                    uint64_t cur = 0;

                    cpu_physical_memory_read(0x10e4000 + 8 * fix[fi].idx,
                                             &cur, 8);
                    if (!(cur & 1)) {
                        cpu_physical_memory_write(
                            0x10e4000 + 8 * fix[fi].idx, &fix[fi].v, 8);
                    }
                }
            }
        }
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: L1 PINNED -> mirror"
                      " L2@0x10e4000 (0x%llx / 0x%llx)\n",
                      (unsigned long long)n1_l1lock_val,
                      (unsigned long long)n1_l1lock_val2);
    }
}

/*
 * v1.0-ae: UMAC preemption and wait handling:
 *  W1 — classifier cmd/status 0x42ecc024: the firmware sets bits
 *       24/25 when submitting a command and waits for them to clear
 *       (1000-tick timeout -> trap).  Reads return stored with bits
 *       24/25 forced clear, so every wait passes instantly.
 *  W2 — calibration equality 0x42f00ae0 vs 0x42f20000 (500K-tick
 *       timeout -> trap): a shared store makes both read identical.
 */
static uint64_t n1_w1_read(void *opaque, hwaddr off, unsigned size)
{
    N1WifiMachineState *s = opaque;
    uint64_t v = 0;
    int i;

    for (i = 0; i < size && off + i < 8; i++) {
        v |= (uint64_t)s->w1_store[off + i] << (8 * i);
    }
    /*
     * v1.0-ar: the region is based at 0x42ecc020, so the classifier
     * cmd/status register 0x42ecc024 is off 4 — the old check
     * (off == 0x24) could never fire, the submitted-command bits
     * 24/25 never read as clear and the 1000-tick wait trapped into
     * the shutdown(4) path.  Clear the absolute bits 24/25 whenever
     * the read window covers them (off 4, size 4).
     */
    if (off == 4 && size >= 4) {
        v &= ~0x03000000ULL;
    }
    return v;
}

static void n1_w1_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    N1WifiMachineState *s = opaque;
    int i;

    for (i = 0; i < size && off + i < 8; i++) {
        s->w1_store[off + i] = v >> (8 * i);
    }
}

static const MemoryRegionOps n1_w1_ops = {
    .read = n1_w1_read,
    .write = n1_w1_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

static uint64_t n1_w2_read(void *opaque, hwaddr off, unsigned size)
{
    N1WifiMachineState *s = opaque;
    uint64_t v = 0;
    int i;

    for (i = 0; i < size && off + i < 8; i++) {
        v |= (uint64_t)s->w2_store[off + i] << (8 * i);
    }
    return v;
}

static void n1_w2_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    N1WifiMachineState *s = opaque;
    int i;

    for (i = 0; i < size && off + i < 8; i++) {
        s->w2_store[off + i] = v >> (8 * i);
    }
}

static const MemoryRegionOps n1_w2_ops = {
    .read = n1_w2_read,
    .write = n1_w2_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

/*
 * v1.0-ab: inter-CPU doorbell SRAM (PA 0xafe000, the CCPU maps it at
 * VA 0x4afe4000 via L2 row 87).  +4 is the peer-semaphore: the CCPU
 * writes 1 and spins until the PEER's IRQ handler clears it — so a
 * write here must pulse the UMAC's IRQ (the honest doorbell wire).
 */
static uint64_t n1_ipcsem_read(void *opaque, hwaddr off, unsigned size)
{
    uint64_t v = 0;

    cpu_physical_memory_read(0xafe4000 + off, &v, size);
    return v;
}

static void n1_ipcsem_write(void *opaque, hwaddr off, uint64_t v,
                            unsigned size)
{
    cpu_physical_memory_write(0xafe4000 + off, &v, size);
    if (off == 4 && (v & 1)) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: peer-semaphore 1"
                      " -> UMAC IRQ pulse\n");
        if (first_cpu) {
            qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                          ARM_CPU_IRQ), 1);
            qemu_set_irq(qdev_get_gpio_in(DEVICE(first_cpu),
                                          ARM_CPU_IRQ), 0);
        }
    }
}

/*
 * Before the CCPU enables its MMU the address stored at rkos+0x98584
 * is a physical register.  The radio RAM shadows the catch-all handler
 * for that address. Model the peer consuming the startup request on
 * write, as in the original catch-all readback contract.
 */
static uint64_t n1_boot_sem_read(void *opaque, hwaddr off, unsigned size)
{
    return 0;
}

static void n1_boot_sem_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    qemu_log_mask(LOG_UNIMP, "n1-wifi: CCPU boot semaphore 0x4afe4004"
                  " request=0x%" PRIx64 " ack=0\n", v);
}

static const MemoryRegionOps n1_boot_sem_ops = {
    .read = n1_boot_sem_read,
    .write = n1_boot_sem_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static const MemoryRegionOps n1_ipcsem_ops = {
    .read = n1_ipcsem_read,
    .write = n1_ipcsem_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

/*
 * v1.0-z: radio MMIO during initialization.  The whole
 * radio PA span gets RAM readback semantics (the firmware does true
 * RMW everywhere and self-verifies writes); a small overlay serves
 * the verified magic cells:
 *   0x49434000 = 0xa050c030  chip/SoC ID gate (sub_101c6f4)
 *   0x494480a0 |= 0x80       ready bit -> scheduler entry (end of
 *                            the module bring-up cycling)
 *   0x49448008 & ~1          must stay clear (else abort 0x80000013)
 *   0x49ed0000 & ~0x1e       module bus SRE_BUSY clear
 */
static uint64_t n1_radio_read(void *opaque, hwaddr off, unsigned size)
{
    /*
     * v1.0-ca: this handler used to cpu_physical_memory_read() back
     * into 0x49434000+off -- which re-dispatched into the radio-magic
     * IO region itself (all three radio windows share the rcpu device
     * reentrancy guard) and was ALWAYS blocked, so reads returned 0
     * plus the fabricated chip-ID below.  The nested read is dead;
     * dropped it.  Observable behaviour unchanged.
     */
    uint64_t v = 0;

    if (off <= 4 && 0x49434000 + off < 0x49434004) {
        v = (0xa050c030u >> (8 * off)) & (0xffffffffu >> (8 * off));
        /* whole-word semantics are enough: firmware reads u32 */
        if (size == 4 && off == 0) {
            v = 0xa050c030u;
        }
    }
    if (0x494480a0 <= 0x49434000 + off &&
        0x49434000 + off < 0x494480a4 && size == 4) {
        v |= 0x80;                          /* ready */
    }
    if (0x49448008 <= 0x49434000 + off &&
        0x49434000 + off < 0x4944800c && size == 4) {
        v &= ~(uint64_t)1;                  /* keep clear */
    }
    if (0x49ed0000 <= 0x49434000 + off &&
        0x49434000 + off < 0x49ed0004 && size == 4) {
        v &= ~(uint64_t)0x1e;               /* SRE_BUSY clear */
    }
    return v;
}

static void n1_radio_write(void *opaque, hwaddr off, uint64_t v,
                           unsigned size)
{
    /*
     * v1.0-ca: chip-ID is RO and every other write used to "latch into
     * the RAM below" via a nested cpu_physical_memory_write() -- which
     * re-dispatched into this same IO region and was ALWAYS blocked by
     * the shared reentrancy guard: writes to the three radio windows
     * have been silently dropped all along.  Boot depends on that
     * (observed) behaviour, so keep dropping them, just without the
     * nested dispatch.
     */
}

static const MemoryRegionOps n1_radio_ops = {
    .read = n1_radio_read,
    .write = n1_radio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

/*
 * v1.0-cc: CTM TX capture, live-build map (BN-verified; the v1.0-y
 * addresses came from the stale fwlog build — the live firmware
 * shifts the whole TR/CR block +0xfb0).
 * TR entry table @0x2003a820 + 0x0c*ring
 * (71 rings 0..0x46): +0 flags (low16 doorbell idx — default
 * 0x110+ring, bit16 open, bit17 = 0x10-cell ring), +4 cell base,
 * +8 mode byte, +0xa u16 depth.  Producer tails (firmware RAM
 * shadow, fire-and-forget MMIO) 0x2003a668+2r; credit head
 * (0x10-cell rings) 0x2003a6f6+2r; TX-consumed head (0x20-cell
 * rings) 0x2003a784+2r.  0x20-cell: u32@+0 bits8..23 = MPDU length,
 * +4 = frame buffer (802.11 bytes at +0), +0xc u16 token, +0x14
 * bit28 valid (bits16..27 are the rate word, NOT length).
 * Publishes are u32 RMWs at 0x43c3c000 + 2*(dbIdx & ~1) — odd dbIdx
 * rides the high u16, so both halves are decoded; CR0/CR1 consumer
 * publishes land at dbIdx 0x10e/0x10f (offset 0x21c).  Capture is
 * PASSIVE: a per-ring cursor tracks already-dumped cells, guest
 * state is never modified (CR grant synthesis is separate).
 */
static void n1_txcap_dump_cells(N1WifiMachineState *s, int ring)
{
    uint32_t ent[3];
    uint32_t base, depth, cellsize;
    uint16_t head = 0, tail = 0, upto;
    int n, ci;

    if (ring < 0 || ring > 70) {
        return;
    }
    cpu_physical_memory_read(0x2003a820 + 0x0c * (size_t)ring, ent, 12);
    base = ent[1];
    depth = (ent[2] >> 16) & 0xffff;
    cellsize = (ent[0] & (1 << 17)) ? 0x10 : 0x20;
    if (!base || !depth) {
        return;
    }
    cpu_physical_memory_read(0x2003a668 + 2 * ring, &tail, 2);
    cpu_physical_memory_read((cellsize == 0x10) ? 0x2003a6f6 + 2 * ring
                                                : 0x2003a784 + 2 * ring,
                             &head, 2);
    if (!s->txcap_seen[ring]) {
        s->txcap_seen[ring] = true;
        s->txcap_upto[ring] = head;
    }
    upto = s->txcap_upto[ring];
    n = ((int)tail + 2 * (int)depth - (int)upto) % (int)depth;
    if (n == 0) {
        return;
    }
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TXCAP ring %d head=%u tail=%u"
                  " (%d new cells)\n", ring, head, tail, n);
    for (; n > 0; n--) {
        uint8_t cell[0x20];
        uint32_t buf, len;

        cpu_physical_memory_read(base + (size_t)upto * cellsize, cell,
                                 cellsize);
        upto = (upto + 1) % depth;
        if (cellsize != 0x20) {
            continue;           /* credit rings carry tokens, not frames */
        }
        if (!(*(uint32_t *)(cell + 0x14) & (1 << 28)) &&
            !(*(uint32_t *)(cell + 0xf) & 0x03800000)) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXCAP cell ring=%d"
                          " SKIPPED (valid clear): +0=%08x +4=%08x"
                          " +c=%04x +f=%08x +14=%08x\n",
                          ring, *(uint32_t *)cell,
                          *(uint32_t *)(cell + 4),
                          *(uint16_t *)(cell + 0xc),
                          *(uint32_t *)(cell + 0xf),
                          *(uint32_t *)(cell + 0x14));
            continue;           /* not valid */
        }
        /*
         * v1.0-ch: the LIVE publish (ctm_send_core_buf 0x11b6d2)
         * writes the rate/valid triplet at cell+0xf (bits 23-25 =
         * desc-flags bits 3-5, bit17 = desc-flags bit2) — the old
         * "+0x14 bit28" valid mark is never set by it.  A cell is
         * valid when either mark is present.
         */
        len = (*(uint32_t *)cell >> 8) & 0xffff;
        buf = *(uint32_t *)(cell + 4);
        /*
         * v1.0-ch: the publish stores the buffer address in the
         * 0x434xxxxx DMA-window form (firmware translation at
         * 0x11b672: window = 0x43400000 + (addr & 0xfffff), live
         * pair 0x2003bf80 -> 0x4343bf80).  QEMU's alias for that
         * window is based at the SRAM pool (offset 0x25ef0), so a
         * direct read lands in the wrong page — reverse-translate
         * to the RAM address the descriptor owns.
         */
        if (buf >= 0x43400000 && buf < 0x43500000) {
            buf = 0x20000000 + (buf & 0xfffff);
        }
        n1_air_tx(ring, buf, len, lduw_le_p(cell + 0x0c));
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TXCAP cell ring=%d"
                      " tag=0x%x buf=0x%x len=0x%x token=0x%x:",
                      ring, *(uint32_t *)cell, buf, len,
                      *(uint16_t *)(cell + 0xc));
        for (ci = 0; ci < (int)len && ci < 64; ci += 4) {
            uint32_t w = 0;

            cpu_physical_memory_read(buf + ci, &w, 4);
            qemu_log_mask(LOG_UNIMP, " %08x", w);
        }
        qemu_log_mask(LOG_UNIMP, "\n");
    }
    s->txcap_upto[ring] = upto;
    if (ring == 0 && cellsize == 0x10 && n1_air_enabled()) {
        n1_air_take_buffers();
    }
}

static uint64_t n1_txcap_read(void *opaque, hwaddr off, unsigned size)
{
    N1WifiMachineState *s = opaque;
    uint64_t v = 0;

    address_space_read(&s->txcap_as, off, MEMTXATTRS_UNSPECIFIED, &v, size);
    return v;
}

static void n1_txcap_poke(N1WifiMachineState *s, int dbidx)
{
    if (dbidx >= 0x110 && dbidx <= 0x156) {
        n1_txcap_dump_cells(s, dbidx - 0x110);
    } else if (dbidx == 0x10e || dbidx == 0x10f) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TXCAP CR%u consumer publish\n",
                      dbidx - 0x10e);
    }
}

static void n1_txcap_write(void *opaque, hwaddr off, uint64_t v,
                           unsigned size)
{
    N1WifiMachineState *s = opaque;

    address_space_write(&s->txcap_as, off, MEMTXATTRS_UNSPECIFIED, &v, size);
    /*
     * v1.0-cg (tx-grant): log the writer's guest PC on every publish-
     * shaped write — a forced TX investigation showed a ring-1 tail
     * publish that could not have come from the injected call's
     * program order; attributing each doorbell write to its guest
     * site settles which context publishes.
     */
    if ((off & 1) == 0 && (size == 2 || size == 4) &&
        ((off >> 1) >= 0x10e && (off >> 1) <= 0x156) &&
        getenv("N1_TX_DEBUG")) {
        CPUState *cs;

        CPU_FOREACH(cs) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXCAP wr off=%#llx"
                          " sz=%u v=%#llx cpu%d pc=%llx\n",
                          (unsigned long long)off, size,
                          (unsigned long long)v, cs->cpu_index,
                          (unsigned long long)((ARMCPU *)cs)->
                          env.regs[15]);
        }
    }
    if ((off & 1) == 0 && (size == 2 || size == 4)) {
        n1_txcap_poke(s, (int)(off >> 1));
        if (size == 4) {
            n1_txcap_poke(s, (int)(off >> 1) + 1);
        }
    }
}

static const MemoryRegionOps n1_txcap_ops = {
    .read = n1_txcap_read,
    .write = n1_txcap_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 2, .max_access_size = 4,
              .unaligned = true, },
};

/*
 * v1.0-x: host channel overlay on the UMAC's ACIPC window 0
 * (__SRAM+0x100..0x14f).  The status words at +0x110..0x148 use
 * bit17 (0x20000) as 'no message'; with nothing emulated the cells
 * read 0 = 'message available' forever and the case-0x16 drain
 * (0x17c0de) spins on a phantom empty message (~700M reads).
 * Reads return RAM|0x20000 unless the harness posted a message on
 * that channel; a firmware write of 0 to a status cell consumes the
 * posted message (drain finished).
 */
static uint64_t n1_hostchan_read(void *opaque, hwaddr off, unsigned size)
{
    N1WifiMachineState *s = opaque;
    uint64_t v = 0;

    cpu_physical_memory_read(0x40004000 + off, &v, size);
    if (off >= 0x10 && off < 0x50 && !(off & 7) && size == 4) {
        int ch = (off - 0x10) >> 3;

        if (!(s->hostchan_pending & (1 << ch))) {
            v |= 0x20000;              /* empty */
        } else {
            v &= ~(uint64_t)0x20000;   /* message present */
        }
    }
    return v;
}

static void n1_hostchan_write(void *opaque, hwaddr off, uint64_t v,
                              unsigned size)
{
    N1WifiMachineState *s = opaque;

    if (off >= 0x10 && off < 0x50 && !(off & 7) && size == 4 && v == 0) {
        int ch = (off - 0x10) >> 3;

        s->hostchan_pending &= ~(1 << ch);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: hostch[%d] message"
                      " consumed (drain done)\n", ch);
    }
    cpu_physical_memory_write(0x40004000 + off, &v, size);
}

static const MemoryRegionOps n1_hostchan_ops = {
    .read = n1_hostchan_read,
    .write = n1_hostchan_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4,
               .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4,
              .unaligned = true, },
};

/*
 * v1.0-u: rkos's scheduler/timeouts are driven by an EXTERNAL AIC
 * interrupt (no generic-timer MSR anywhere in the image); the real
 * chip gets it from Apple's always-on block.  Pulse the configured
 * line every 1 ms — edge-latched pending, the firmware W1C-clears it.
 */
static void n1_wifi_duo_tick(void *opaque)
{
    N1WifiMachineState *s = opaque;

    if (s->duo_tick_irq >= 0 && s->duo_aic && s->rkos_cpu) {
        qemu_set_irq(qdev_get_gpio_in(s->duo_aic, s->duo_tick_irq), 1);
        qemu_set_irq(qdev_get_gpio_in(s->duo_aic, s->duo_tick_irq), 0);
    }
    timer_mod(s->duo_tick_timer,
              qemu_clock_get_ns(n1_harness_clock()) + 1000000);
}

/* v1.0-cr: set by the Q0SYNTH producer after posting the queue[0]
 * message; the 100 ms worker tick consumes it in its safe window. */
static int n1_q0synth_wake_req;
static int n1_q0synth_msgs;
static int n1_q0synth_consumed;
static int n1_q0synth_trace;
static int n1_q0synth_nmi;
static int n1_q0synth_phase;

static int n1_umac_tcb_wake(uint32_t tcb, uint32_t cur);

static void n1_wifi_golden_watch(void *opaque)
{
    N1WifiMachineState *s = opaque;
    uint64_t v = 0;

    if (s->rkos_cpu && !s->golden_l1 &&
        s->rkos_cpu->env.pc >= 0x1000000 &&
        s->rkos_cpu->env.pc < 0x1060000) {
        cpu_physical_memory_read(0x10cbff0, &v, 8);
        if (v & 3) {
            s->golden_l1 = v;
            cpu_physical_memory_read(v & 0xfffffffff000ULL, s->golden_l2,
                                     sizeof(s->golden_l2));
#if 0 /* v0.9y: table war retired — the firmware owns its tables */
            {
                int k;
                uint64_t l2base = v & 0xfffffffff000ULL;
                uint64_t blkattr = 0x741;   /* V|blk|AF|SH|AP01|AttrIndx0 */
                uint64_t before[4];

                cpu_physical_memory_read(l2base + 8 * 0, &before[0], 8);
                cpu_physical_memory_read(l2base + 8 * 8, &before[1], 8);
                cpu_physical_memory_read(l2base + 8 * 0x26f, &before[2], 8);
                cpu_physical_memory_read(l2base + 8 * 0x80, &before[3], 8);
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: golden fix MAIR=0x"
                              "%llx (force attr0=0xff) row0=0x%llx row8=0x"
                              "%llx row26f=0x%llx row80=0x%llx\n",
                              (unsigned long long)
                              s->rkos_cpu->env.cp15.mair_el[1],
                              (unsigned long long)before[0],
                              (unsigned long long)before[1],
                              (unsigned long long)before[2],
                              (unsigned long long)before[3]);
                /*
                 * Force every MAIR attr to normal WB: the firmware
                 * marks code leaves AttrIndx=1 (MAIR[1]=0x04 Device
                 * in its table), and QEMU enforces Device-is-XN on
                 * fetches -> permission faults on live code pages.
                 */
                s->rkos_cpu->env.cp15.mair_el[1] = ~0ULL;

                for (k = 0; k < 512; k++) {
                    uint64_t e = s->golden_l2[k];

                    if (!(e & 1)) {
                        /*
                         * Identity RWX blocks for the whole low VA
                         * 0-64MB (kernel image, TCBs, thread stacks
                         * and the 0x800000-0xbfffff pool the threads
                         * grow into) plus the legacy 0x10000000 row.
                         */
                        if (k <= 0x1f || k == 0x80) {
                            e = ((uint64_t)k << 21) | blkattr;
                            s->golden_l2[k] = e;
                            cpu_physical_memory_write(l2base + 8 * k,
                                                      &e, 8);
                        }
                        continue;
                    }
                    if ((e & 3) == 3) {      /* table: cascade to L3 */
                        uint64_t l3base = e & 0xfffffffff000ULL;

                        if (l3base >= 0x700000 && l3base < 0x2700000) {
                            uint64_t l3[512];
                            int j;

                            cpu_physical_memory_read(l3base, l3,
                                                     sizeof(l3));
                            for (j = 0; j < 512; j++) {
                                if (l3[j] & 1) {
                                    uint64_t f =
                                        ((l3[j] & ~(1ULL << 7)) |
                                         (1ULL << 10) | (1ULL << 6)) &
                                        ~((uint64_t)3 << 53);

                                    if (f != l3[j]) {
                                        l3[j] = f;
                                        cpu_physical_memory_write(
                                            l3base + 8 * j, &f, 8);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    /* valid block row: loosen in place */
                    {
                        uint64_t f = ((e & ~(1ULL << 7)) |
                                      (1ULL << 10) | (1ULL << 6)) &
                                      ~((uint64_t)3 << 53);

                        if (f != e) {
                            s->golden_l2[k] = f;
                            cpu_physical_memory_write(l2base + 8 * k,
                                                      &f, 8);
                        }
                    }
                }
                tlb_flush(CPU(s->rkos_cpu));
            }
#endif
            /* no l1lock install: the firmware's own MMU flow runs
             * natively (see duo init) */
            n1_l1lock_install(NULL, v, s);
            qemu_log_mask(LOG_UNIMP, "n1-wifi duo: golden L1[0]=0x%llx"
                          " + full L2 snapshot (pc=0x%llx)\n",
                          (unsigned long long)v,
                          (unsigned long long)s->rkos_cpu->env.pc);
            /*
             * Map the firmware's device window at 0x4de00000 (seen in
             * the TCB at +8 and as the abort FAR base): a 2MB block
             * backed by our own RAM alias so window reads/writes land
             * in real memory instead of translation-faulting.
             */
#if 0 /* v0.9y: no window plant — the firmware maps its own windows */
            {
                uint64_t l2 = s->golden_l1 & 0xfffffffff000ULL;
                uint64_t blk = 0x4de00000ULL | 0x741;
                uint64_t cur = 0;
                int widx = (0x4de00000 >> 21) & 0x1ff;

                cpu_physical_memory_read(l2 + 8 * widx, &cur, 8);
                if (!(cur & 1)) {
                    cpu_physical_memory_write(l2 + 8 * widx, &blk, 8);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: window"
                                  " 0x4de00000 mapped in golden L2\n");
                }
                if (!(s->golden_l2[widx] & 1)) {
                    s->golden_l2[widx] = blk;
                }
            }
#endif
            timer_mod(s->golden_timer,
                      qemu_clock_get_ns(n1_harness_clock()) + 20000000);
            return;
        }
    }
    if (!s->golden_l1) {
        timer_mod(s->golden_timer,
                  qemu_clock_get_ns(n1_harness_clock()) + 1000000);
    } else {
        /*
         * v0.9z surgical junk guard (1 ms): the firmware runs its own
         * MMU flow, but its boot L1/L2 at 0x10cb000/0x10cbff0 sit in
         * a page its thread stacks later push over.  Real HW never
         * re-walks those cells (TLB covers them); re-walks here see
         * stack junk -> translation L1/L2 livelocks.  Only cells with
         * junk signatures are restored: invalidated rows, rows whose
         * base points at the L2 page itself, or rows with absurd
         * bases.  Legitimate relocations (per-thread L3s at the image
         * head 0x1000000-0x1400000) and attribute evolution are left
         * alone.  Inactive once the firmware moves TTBR0 elsewhere.
         */
        /*
         * v1.0-c: the device-window row.  rkos's own software walker
         * (sub_105b308) follows the "unmapped" marker 0x3fffffff002
         * (bit1 set!) and dies with an address-size fault when the
         * window mapping is not yet established; map the 0x4de00000
         * window (L2@0x10cc000 row 0x6f = cell 0x10cc378) to our
         * win_ram while the row is invalid/marker.  The firmware's
         * own mapping (a valid row) always wins.
         */
        /*
         * v1.0-j: the radio-driver object at 0x10c27b0 expects its
         * device-window base at +8, pre-seeded by a boot phase that
         * never completed; the lazy binder (sub_103b010) silently
         * no-ops on NULL and the msg-4 handler then writes the
         * channel-mask file through base 0.  Pin the window base
         * (0x4de00000, row 0x6f) and the bound flag.
         */
        {
            uint64_t wb = 0;

            cpu_physical_memory_read(0x10c27b8, &wb, 8);
            if (wb != 0x4de00000) {
                uint64_t v = 0x4de00000, len = 0x1000;
                uint8_t f = 1;

                cpu_physical_memory_write(0x10c27b8, &v, 8);
                cpu_physical_memory_write(0x10c27c0, &len, 8);
                cpu_physical_memory_write(0x10c27c8, &f, 1);
            }
        }
        /*
         * v1.0-i mirror: filtered copy of the boot L2 0x10cb000 ->
         * 0x10e4000 (sane rows propagate within 1 ms; stack junk in
         * the original never reaches the walker).  Sane = valid
         * descriptor with a plausible base.
         */
        /*
         * v1.0-cr: queue-registry watch (N1_Q0WATCH=1).  The scheduled
         * IPC receive 0x17de48 resolves its queue via the service
         * registry: qtbl = [0x2001dcb4], queue[idx] = [qtbl + idx*4].
         * Dump each queue object (dispatch ptr +0, schedule +0x10,
         * count +0x18, flag +0x1c bit0 = message posted) plus the
         * virtual-dequeue chain q->[0] -> *[0] -> **[0], and the
         * supervisor TASK[0] TCB resume-pc ([saved_sp+0x20]) with a
         * short return-address scan, on every change.
         */
        {
            static int q0w_on = -1;
            static uint64_t q0w_last;
            static uint32_t last_sig[10];
            static uint32_t last_sup[4];

            if (q0w_on < 0) {
                const char *qe = getenv("N1_Q0WATCH");

                q0w_on = qe && strtoul(qe, NULL, 0) ? 1 : 0;
            }
            {
                uint64_t now = qemu_clock_get_ms(n1_harness_clock());

                if (q0w_on && now - q0w_last >= 500) {
                uint32_t qtbl = 0, sig[10], sup[4];
                int qi, dirty = 0;

                q0w_last = now;
                memset(sig, 0, sizeof(sig));
                cpu_physical_memory_read(0x2001dcb4, &qtbl, 4);
                sig[9] = qtbl;
                if (qtbl >= 0x20000000 && qtbl < 0x20100000) {
                    for (qi = 0; qi < 3; qi++) {
                        uint32_t q = 0;

                        cpu_physical_memory_read(qtbl + 4 * qi, &q, 4);
                        if (q >= 0x20000000 && q < 0x20100000) {
                            cpu_physical_memory_read(q + 0x1c, &sig[qi * 3],
                                                     4);
                            cpu_physical_memory_read(q + 0x18,
                                                     &sig[qi * 3 + 1], 4);
                            cpu_physical_memory_read(q, &sig[qi * 3 + 2], 4);
                        }
                    }
                }
                /* supervisor TASK[0]: TCB tbl @0x200840d4 */
                {
                    uint32_t tbl = 0, n = 0, tcb = 0, sp = 0;

                    cpu_physical_memory_read(0x200840d4, &tbl, 4);
                    cpu_physical_memory_read(0x200840d8, &n, 4);
                    memset(sup, 0, sizeof(sup));
                    if (tbl >= 0x20000000 && tbl < 0x20100000 && n > 0) {
                        cpu_physical_memory_read(tbl, &tcb, 4);
                        if (tcb >= 0x20000000 && tcb < 0x20100000) {
                            cpu_physical_memory_read(tcb + 0x28, &sp, 4);
                            sup[0] = tcb;
                            sup[1] = sp;
                            if (sp >= 0x20000000 && sp < 0x20100000) {
                                cpu_physical_memory_read(sp + 0x1c,
                                                         &sup[2], 4);
                                cpu_physical_memory_read(sp + 0x20,
                                                         &sup[3], 4);
                            }
                        }
                    }
                }
                if (memcmp(sig, last_sig, sizeof(sig)) ||
                    memcmp(sup, last_sup, sizeof(sup))) {
                    uint32_t wmem[16];
                    const struct {
                        uint32_t va;
                        const char *nm;
                    } q0_regions[3] = {
                        { 0x20084248, "qtbl-static" },
                        { 0x2001d400, "d400" },
                        { 0x2001d420, "d420" },
                    };
                    int ri, wi;

                    memcpy(last_sig, sig, sizeof(sig));
                    memcpy(last_sup, sup, sizeof(sup));
                    dirty = 1;
                    for (ri = 0; ri < 3; ri++) {
                        cpu_physical_memory_read(q0_regions[ri].va, wmem,
                                                 sizeof(wmem));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0 mem"
                                      " %s @0x%x:",
                                      q0_regions[ri].nm,
                                      q0_regions[ri].va);
                        for (wi = 0; wi < 16; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x", wmem[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    /* supervisor TCB + stack */
                    if (sup[0] >= 0x20000000 && sup[0] < 0x20100000) {
                        cpu_physical_memory_read(sup[0], wmem, sizeof(wmem));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0 tcb:");
                        for (wi = 0; wi < 16; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x", wmem[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    if (sup[1] >= 0x20000000 && sup[1] < 0x20100000) {
                        int si;

                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0 stack"
                                      " @0x%x:", sup[1]);
                        for (si = 0; si < 24; si++) {
                            uint32_t v = 0;

                            cpu_physical_memory_read(sup[1] + 4 * si,
                                                     &v, 4);
                            qemu_log_mask(LOG_UNIMP, " %08x", v);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0 qtbl=0x%x\n",
                                  qtbl);
                    if (qtbl >= 0x20000000 && qtbl < 0x20100000) {
                        for (qi = 0; qi < 3; qi++) {
                            uint32_t q = 0, d[5] = { };

                            cpu_physical_memory_read(qtbl + 4 * qi, &q, 4);
                            if (!(q >= 0x20000000 && q < 0x20100000)) {
                                continue;
                            }
                            if (q >= 0x20000000) {
                                uint32_t ops = 0, l1 = 0, l2 = 0;

                                cpu_physical_memory_read(q, &ops, 4);
                                if (ops >= 0x20000000 &&
                                    ops < 0x20100000) {
                                    cpu_physical_memory_read(ops, &l1, 4);
                                    if (l1 >= 0x20000000 &&
                                        l1 < 0x20100000) {
                                        cpu_physical_memory_read(l1, &l2,
                                                                 4);
                                    }
                                }
                                cpu_physical_memory_read(q + 0x10, &d[0],
                                                         4);
                                cpu_physical_memory_read(q + 0x14, &d[1],
                                                         4);
                                cpu_physical_memory_read(q + 0x18, &d[2],
                                                         4);
                                cpu_physical_memory_read(q + 0x1c, &d[3],
                                                         4);
                                qemu_log_mask(LOG_UNIMP,
                                              "n1-wifi: Q0 q[%d]@0x%x"
                                              " ops=0x%x cb=0x%x"
                                              " sched=0x%x +14=0x%x"
                                              " cnt=0x%x flag=0x%x\n",
                                              qi, q, ops, l2, d[0], d[1],
                                              d[2], d[3]);
                                if (dirty && ops >= 0x20000000 &&
                                    ops < 0x20100000) {
                                    uint32_t w[6];
                                    int wi;

                                    cpu_physical_memory_read(ops, w,
                                                             sizeof(w));
                                    for (wi = 0; wi < 6; wi++) {
                                        qemu_log_mask(LOG_UNIMP,
                                                      "n1-wifi: Q0 ops[%d]"
                                                      "=0x%x\n", wi, w[wi]);
                                    }
                                }
                            }
                        }
                    }
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0 sup tcb=0x%x"
                                  " sp=0x%x lr=0x%x resume=0x%x\n",
                                  sup[0], sup[1], sup[2], sup[3]);
                }
                }
            }
        }
        /*
         * v1.0-cr: queue[0] first-message synthesis (N1_Q0SYNTH=1).
         * (wake-request flag defined at the worker-wake section)
         *
         *
         * Decode (this wave): the "rtk_ep_work" supervisor (TASK[0],
         * TCB 0x20037530, prio 25, wait-cell 0x2009c9f8) loops on the
         * scheduled IPC receive 0x17de48 against queue[0] @0x20037898
         * {ops +0 = 0x200378c0 -> vtable 0x1859e4 -> collect case
         * 0x17cae2 (evt 0xf) -> EP getter 0x17bfcc on ring objects
         * 0x2000db50/0x2000dc30 (vtable 0x18599c, ACIPC window-0
         * 0x40004000, channels 0x10-0x17), schedule 0x20037000,
         * flag +0x1c bit0}.  Nothing in the emulator ever posts: in
         * passing (bypassed) boots the flag stays 0 to INITDONE —
         * the producer is genuinely absent, the event vacuum.
         *
         * Producer entry (firmware's own): the class-A kick
         * dispatcher 0x121db0(0) drains the pending word
         * *(0x2008bb38); bit 0x20000 = event 5 (host attach,
         * handler 0x166c6c).  N1_Q0SYNTH arms the same proven
         * loop-call stub the v1.0-av connect synthesis uses (cave
         * 0x185410, idle 0x17aa10 dsb -> bl) and posts ONLY the
         * event-5 bit once the supervisor is observed parked on
         * queue[0] with an empty flag.  The dispatcher, the endpoint
         * machinery, the queue flag and the wake are then all the
         * firmware's own code — the emulator only plays the role of
         * the CCPU/host that raises the attach event.
         */
        {
            static int q0s_mode = -1;

            if (q0s_mode < 0) {
                const char *qe = getenv("N1_Q0SYNTH");

                q0s_mode = (qe && strtoul(qe, NULL, 0)) ? 1 : 0;
                /* =2 additionally arms the NMI doorbell — REFUTED:
                 * NMI entry reaches the RTK_exit assert 0x118ce4 and
                 * lockups (can't escalate HardFault over NMI). */
                n1_q0synth_nmi = q0s_mode && strtoul(qe, NULL, 0) >= 2;
            }
            if (q0s_mode) {
                uint32_t cellv = 0, flag = 0;
                uint8_t sup_st = 0xff;

                cpu_physical_memory_read(0x2009c9f8, &cellv, 4);
                cpu_physical_memory_read(0x200378b4, &flag, 4);
                if (cellv >= 0x20000000 && cellv < 0x20100000) {
                    cpu_physical_memory_read(cellv + 0x16, &sup_st, 1);
                }
                /*
                 * v1.0-cs DOORBELL role: with WORKER_WAKE=2 the
                 * firmware's own producers advance the boot and post
                 * queue[0] messages natively (observed: flag 0->1 at
                 * stage 0x30 with NO emulator post) — but the
                 * producer side never raises the doorbell that wakes
                 * the parked "rtk_ep_work" waiter (cell 0x2009c9f8),
                 * so the message waits forever.  Be exactly that
                 * doorbell: whenever a message waits (flag bit0) and
                 * the waiter is parked (state 3), request the wake;
                 * the 100 ms tick delivers it in its safe window via
                 * the exact make_ready + PENDSV protocol.  This runs
                 * per message (re-arms), like real hardware.
                 */
                if ((flag & 1) && sup_st == 3 && !n1_q0synth_wake_req) {
                    n1_q0synth_wake_req = 1;
                    n1_q0synth_msgs++;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH doorbell:"
                                  " message waiting (flag=0x%x), waiter"
                                  " TCB 0x%x parked -> wake req #%d\n",
                                  flag, cellv, n1_q0synth_msgs);
                }
                /* S1 evidence: the waiter consumed the message */
                if (n1_q0synth_msgs > n1_q0synth_consumed && !(flag & 1)) {
                    n1_q0synth_consumed = n1_q0synth_msgs;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH *** S1:"
                                  " queue[0] message CONSUMED natively"
                                  " (#%d, waiter cell=0x%x) ***\n",
                                  n1_q0synth_consumed, cellv);
                }
            }
        }
        /*
         * v1.0-w: scheduler introspection (N1_SCHED_DUMP=<seconds>).
         * Dumps the runqueue bitmap/queues and scans CCPU RAM for
         * thread objects (PAC-signed vtable 0x10afb28) with a 0x60-
         * byte field dump each — where is WFL2G blocked?
         */
        if (getenv("N1_SCHED_DUMP") && s->rkos_cpu && !s->sched_dumped) {
            uint64_t now = qemu_clock_get_ms(n1_harness_clock());

            if (now > strtoul(getenv("N1_SCHED_DUMP"), NULL, 0) * 1000ULL) {
                static const uint64_t thread_vt = 0x00000000010b0988ULL;
                uint64_t bm[2];
                hwaddr lo = 0x1000000, hi = 0x1200000;
                uint8_t *buf;
                int q;

                s->sched_dumped = true;
                cpu_physical_memory_read(0x1126ac0, bm, sizeof(bm));
                qemu_log_mask(LOG_UNIMP, "n1-wifi: SCHED bitmap=0x%llx"
                              " 0x%llx count@ac8:\n",
                              (unsigned long long)bm[0],
                              (unsigned long long)bm[1]);
                for (q = 0; q < 48; q++) {
                    uint64_t qh = 0;

                    cpu_physical_memory_read(0x1126ad0 + 8 * q, &qh, 8);
                    if (qh) {
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: SCHED q[%d]"
                                      " head=0x%llx\n", q,
                                      (unsigned long long)qh);
                    }
                }
                {
                    uint64_t reg[16];
                    int ti;

                    cpu_physical_memory_read(0x115ba8, reg, sizeof(reg));
                    for (ti = 0; ti < 16; ti++) {
                        if (reg[ti]) {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi: SCHED"
                                          " prio[%d]=0x%llx\n", ti,
                                          (unsigned long long)reg[ti]);
                        }
                    }
                }
                {
                    uint64_t th[20];
                    int ti;

                    cpu_physical_memory_read(0x115cca8, th, sizeof(th));
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: THREAD@115cca8:");
                    for (ti = 0; ti < 20; ti++) {
                        qemu_log_mask(LOG_UNIMP, " +%x=0x%llx", ti * 8,
                                      (unsigned long long)th[ti]);
                    }
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
                buf = g_malloc(hi - lo);
                cpu_physical_memory_read(lo, buf, hi - lo);
                {
                    uint64_t off;

                    for (off = 0; off + 8 <= hi - lo; off += 4) {
                        uint64_t v;

                        memcpy(&v, buf + off, 8);
                        if ((v & 0xffffffffULL) ==
                            (thread_vt & 0xffffffffULL) &&
                            (v >> 32) != 0) {
                            int fi;

                            qemu_log_mask(LOG_UNIMP, "n1-wifi: THREAD obj"
                                          " @0x%llx vt=0x%llx:",
                                          (unsigned long long)(lo + off),
                                          (unsigned long long)v);
                            for (fi = 8; fi < 0x70; fi += 8) {
                                uint64_t fv = 0;

                                if (off + fi + 8 <= hi - lo) {
                                    memcpy(&fv, buf + off + fi, 8);
                                }
                                qemu_log_mask(LOG_UNIMP, " +%x=0x%llx",
                                              fi, (unsigned long long)fv);
                            }
                            qemu_log_mask(LOG_UNIMP, "\n");
                        }
                    }
                }
                g_free(buf);
            }
        }
        /*
         * v1.0-ad: one-shot memory scan (N1_SCAN=<hexbytes>) at ~10s:
         * find every copy of a byte pattern in [0, 0x2700000).
         */
        if (getenv("N1_SCAN") && !s->scan_done) {
            uint64_t now_ms = qemu_clock_get_ms(n1_harness_clock());

            if (now_ms > 10000) {
                const char *hex = getenv("N1_SCAN");
                size_t hlen = strlen(hex);
                uint8_t pat[32];
                int plen = 0;
                uint8_t *buf;
                uint64_t base = 0, span = 0x2700000;

                s->scan_done = true;
                while (plen < 32 && hlen >= 2 * (plen + 1)) {
                    unsigned b;

                    if (sscanf(hex + 2 * plen, "%2x", &b) == 1) {
                        pat[plen++] = b;
                    } else {
                        break;
                    }
                }
                buf = g_malloc(span);
                cpu_physical_memory_read(base, buf, span);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: SCAN '%s' (%d bytes)"
                              " over [0,0x2700000):\n", hex, plen);
                {
                    uint64_t off;
                    int hits = 0;

                    for (off = 0; off + plen <= span; off += 4) {
                        if (memcmp(buf + off, pat, plen) == 0) {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi: SCAN hit"
                                          " PA 0x%llx\n",
                                          (unsigned long long)(base + off));
                            if (++hits > 20) {
                                break;
                            }
                        }
                    }
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: SCAN done"
                                  " (%d hits)\n", hits);
                }
                g_free(buf);
            }
        }
        {
            static uint64_t was;
            uint64_t now = 0;

            cpu_physical_memory_read(0x1098584, &now, 8);
            if (now != was) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: cell 0x1098584"
                              " 0x%llx -> 0x%llx (t=%llums)\n",
                              (unsigned long long)was,
                              (unsigned long long)now,
                              (unsigned long long)qemu_clock_get_ms(
                                                  n1_harness_clock()));
                was = now;
            }
        }
        /*
         * v1.0-ae: N1_FIQ="ms,ms,..." — pulse the CCPU FIQ at the
         * given times (module-ack delivery: window cells + bitmap +
         * this pulse).
         */
        {
            static int fiq_ms[32], fiq_n, fiq_i;

            if (!fiq_n && getenv("N1_FIQ")) {
                char *fs = g_strdup(getenv("N1_FIQ"));
                char *save, *tok;

                for (tok = strtok_r(fs, ",", &save);
                     tok && fiq_n < 32;
                     tok = strtok_r(NULL, ",", &save)) {
                    fiq_ms[fiq_n++] = atoi(tok);
                }
                g_free(fs);
            }
            if (fiq_i < fiq_n && s->rkos_cpu) {
                uint64_t now_ms = qemu_clock_get_ms(n1_harness_clock());

                if (now_ms >= (uint64_t)fiq_ms[fiq_i]) {
                    fiq_i++;
                    qemu_set_irq(qdev_get_gpio_in(
                                     DEVICE(s->rkos_cpu), ARM_CPU_FIQ), 1);
                    qemu_set_irq(qdev_get_gpio_in(
                                     DEVICE(s->rkos_cpu), ARM_CPU_FIQ), 0);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: FIQ pulse #%d"
                                  " @%llums\n", fiq_i,
                                  (unsigned long long)now_ms);
                }
            }
        }
        /*
         * v1.0-aa: N1_SEQ timed host writes ("ms:addr:val[:sz],...").
         */
        if (s->seq_count) {
            uint64_t now_ms = qemu_clock_get_ms(n1_harness_clock());
            int si;

            for (si = s->seq_idx; si < s->seq_count; si++) {
                if (s->seq[si].done || now_ms < s->seq[si].at_ms) {
                    continue;
                }
                cpu_physical_memory_write(s->seq[si].addr,
                                          &s->seq[si].val,
                                          s->seq[si].size);
                s->seq[si].done = true;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: SEQ[%d] @%llums"
                              " 0x%llx <- 0x%llx (sz %u)\n", si,
                              (unsigned long long)s->seq[si].at_ms,
                              (unsigned long long)s->seq[si].addr,
                              (unsigned long long)s->seq[si].val,
                              s->seq[si].size);
                if (si == s->seq_idx) {
                    s->seq_idx++;
                }
            }
        }
        /*
         * v1.0-v: WFL window watcher — the moment WFL2G/WFL5G publish
         * their descriptors (cells 0x44210000/0x44a10000, +0x14 holds
         * the struct ptr), log the first 32 bytes so the publisher's
         * layout is captured for the injector design.
         */
        {
            static const hwaddr wfl_bases[2] = { 0x44210000, 0x44a10000 };
            int wi;

            for (wi = 0; wi < 2; wi++) {
                uint8_t snap[32];

                cpu_physical_memory_read(wfl_bases[wi], snap, sizeof(snap));
                if (s->wfl_watch_seen &&
                    memcmp(snap, s->wfl_watch_snap[wi], sizeof(snap)) != 0) {
                    int bi;

                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: WFL[%d]"
                                  " window 0x%llx CHANGED:", wi,
                                  (unsigned long long)wfl_bases[wi]);
                    for (bi = 0; bi < 32; bi++) {
                        qemu_log_mask(LOG_UNIMP, "%s%02x",
                                      bi ? "" : " ", snap[bi]);
                    }
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
                memcpy(s->wfl_watch_snap[wi], snap, sizeof(snap));
            }
            s->wfl_watch_seen = true;
        }
        if (n1_nomirror) {
            /*
             * v1.0-t native enforcement: the C-start remapper (bl
             * 0x1054f1c loop) briefly invalidates the image/vector
             * rows of the live L2 @0x10cb000; an exception landing in
             * that window recurses on the vector itself (0x100e200).
             * Refill INVALID code-row cells with the boot canon — the
             * firmware's own valid rows always win.
             */
            static const uint64_t canon[3] =
                { 0x10c9403, 0x10ca403, 0x10cb403 };
            int ci;
            bool refilled = false;

            for (ci = 0; ci < 3; ci++) {
                uint64_t row = 0;

                cpu_physical_memory_read(0x10cb000 + 8 * (8 + ci), &row, 8);
                if (!(row & 1)) {
                    cpu_physical_memory_write(0x10cb000 + 8 * (8 + ci),
                                              &canon[ci], 8);
                    refilled = true;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: native row"
                                  " %d refilled 0x%llx (pc=0x%llx)\n",
                                  8 + ci, (unsigned long long)canon[ci],
                                  (unsigned long long)
                                  s->rkos_cpu->env.pc);
                }
            }
            if (refilled && s->rkos_cpu) {
                tlb_flush(CPU(s->rkos_cpu));
            }
        }
        if (!n1_nomirror) {
            int idx;

            for (idx = 0; idx < 512; idx++) {
                uint64_t orig = 0, cur = 0;

                cpu_physical_memory_read(0x10cb000 + 8 * idx, &orig, 8);
                cpu_physical_memory_read(0x10e4000 + 8 * idx, &cur, 8);
                if (orig == cur) {
                    continue;
                }
                if ((orig & 1) && idx >= 8 && idx <= 10) {
                    /* image window stays identity-block forever */
                } else if ((orig & 1) &&
                    ((((orig & 0xfffffffffffff000ULL) >= 0x700000 &&
                       (orig & 0xfffffffffffff000ULL) < 0x2700000)) ||
                     ((orig & 0xffffffff00000000ULL) == 0 &&
                      (orig & 0xfffffffffffff000ULL) >= 0x40000000 &&
                      (orig & 0xfffffffffffff000ULL) < 0x50000000))) {
                    bool ok = true;

                    /* table rows propagate only once their target
                     * L3 has live leaves (early boot the L3 pages
                     * are still zero — propagating the pointer
                     * reintroduces the vector-recursion fault) */
                    if ((orig & 3) == 3) {
                        uint64_t l3b = orig & 0xfffffffffffff000ULL;
                        uint64_t leaf0 = 0;

                        if (l3b >= 0x700000 && l3b < 0x2700000) {
                            cpu_physical_memory_read(l3b, &leaf0, 8);
                            if (!(leaf0 & 1)) {
                                ok = false;
                            }
                        }
                    }
                    if (ok) {
                        /* sane firmware update: propagate */
                        cpu_physical_memory_write(0x10e4000 + 8 * idx,
                                                  &orig, 8);
                    }
                }
                /* else: junk in the original — keep the mirror row;
                 * self-heal the code rows and the rkos trace window
                 * if the manager's table-init wiped them */
                if (!(cur & 1)) {
                    static const uint64_t canon[3] =
                        { 0x1000000ULL | 0x741, 0x1200000ULL | 0x741,
                          0x1400000ULL | 0x741 };

                    if (idx >= 8 && idx <= 10) {
                        cpu_physical_memory_write(0x10e4000 + 8 * idx,
                                                  &canon[idx - 8], 8);
                    } else if (idx == 0x1fe || idx == 0x1ff) {
                        uint64_t v = (idx == 0x1fe) ?
                            (0x43c00000ULL | 0x741) :
                            (0x43e00000ULL | 0x741);

                        cpu_physical_memory_write(0x10e4000 + 8 * idx,
                                                  &v, 8);
                    }
                }
                /*
                 * Heal the code-window L3 (target of mirror row 8):
                 * invalid leaves in the image VA window get identity
                 * 4K mappings — the boot builds leaves lazily via
                 * faults that the stub vector parks instead of
                 * servicing.
                 */
                if (idx == 8) {
                    uint64_t l3b = 0;
                    uint64_t rowv = 0;

                    cpu_physical_memory_read(0x10e4000 + 8 * 8,
                                             &rowv, 8);
                    l3b = rowv & 0xfffffffffffff000ULL;
                    if ((rowv & 3) == 3 && l3b >= 0x700000 &&
                        l3b < 0x2700000) {
                        int li;

                        for (li = 0; li < 0x200; li++) {
                            uint64_t leaf = 0;

                            cpu_physical_memory_read(l3b + 8 * li,
                                                     &leaf, 8);
                            if (!(leaf & 1)) {
                                uint64_t lv =
                                    (0x1000000ULL +
                                     ((uint64_t)li << 12)) | 0x743;

                                cpu_physical_memory_write(
                                    l3b + 8 * li, &lv, 8);
                            }
                        }
                    }
                }
            }
        }
        /*
         * Replace any "unmapped window" marker rows (0x3fffffff002,
         * bit1 set — followable by rkos's own software walker ->
         * address-size death) in the active window L2 @0x10cc000
         * with identity 2MB blocks (VA >= 0x40000000 region).  Covers
         * the ring-pool windows 0x42600000/0x42680000/0x42808000 the
         * UMAC ring setup would otherwise map.
         */
        {
            int idx;
            bool fixed2 = false;

            for (idx = 0; idx < 512; idx++) {
                uint64_t cur = 0;

                cpu_physical_memory_read(0x10cc000 + 8 * idx, &cur, 8);
                if (!(cur & 1)) {   /* marker OR plain-unmapped row */
                    uint64_t va = 0x400000000ULL + ((uint64_t)idx << 21);
                    uint64_t v = (va & 0xffffffffULL) | 0x741;

                    cpu_physical_memory_write(0x10cc000 + 8 * idx,
                                              &v, 8);
                    fixed2 = true;
                    if (s->l2_diffs < 20) {
                        s->l2_diffs++;
                        qemu_log_mask(LOG_UNIMP, "n1-wifi duo: marker"
                                      " row %x -> identity 0x%llx\n",
                                      idx, (unsigned long long)v);
                    }
                }
            }
            if (fixed2) {
                tlb_flush(CPU(s->rkos_cpu));
            }
        }
        /*
         * v1.0-d: mark IPC instance 0 (the CCPU peer) as init-done:
         * the UMAC's ipc_wait_cpus_for_init_done polls the mask at
         * *(0x2002fe70)+0x6c (bits 0-7 per instance), normally set by
         * the peer's notify.  Set bit 0 once the pointer resolves.
         */
        {
            /*
             * ipc_wait_cpus_for_init_done polls the per-direction
             * done-masks at S[0x6d]/S[0x6e] (S = *(0x2001D540) =
             * 0x20030C60 in THIS image; presence S[0x6c]); on
             * real HW the peer instances OR their bits via IPC.  Set
             * both bytes to 0xff once — both waits (0x1c/0xff masks)
             * then return instantly.
             */
            static bool done_masks_set;
            static int dbg_n;
            uint32_t sp = 0;

            /*
             * v1.0-p: the EL1 vector's SP-sanity trap branches to a
             * `b .` pad (0x100e3d0) when SP is outside
             * [0x10de410, *(0x10af958)]; the limit initializes late,
             * so early exceptions spin forever.  Keep it permissive.
             */
            {
                uint64_t lim = 0;

                cpu_physical_memory_read(0x10af958, &lim, 8);
                if (lim < 0x1200000) {
                    uint64_t v = 0x1200000;

                    cpu_physical_memory_write(0x10af958, &v, 8);
                }
            }
            {
                static int dn;
                uint64_t r8 = 0, l53 = 0, l96 = 0;

                cpu_physical_memory_read(0x10e4040, &r8, 8);
                if ((r8 & 3) == 3) {
                    cpu_physical_memory_read(
                        (r8 & 0xfffffffffffff000ULL) + 8 * 0x53,
                        &l53, 8);
                    cpu_physical_memory_read(
                        (r8 & 0xfffffffffffff000ULL) + 8 * 0x96,
                        &l96, 8);
                }
                if (dn++ < 8) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: L3DBG row8="
                                  "0x%llx leaf53=0x%llx leaf96=0x%llx"
                                  "\n", (unsigned long long)r8,
                                  (unsigned long long)l53,
                                  (unsigned long long)l96);
                }
            }
            cpu_physical_memory_read(0x2001d540, &sp, 4);
            if (dbg_n++ < 5) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: ipc S cell"
                              " *(0x2001d540)=0x%x\n", sp);
            }
            if (!done_masks_set &&
                sp >= 0x20000000 && sp < 0x20100000 &&
                !getenv("N1_IPC_PEER")) {
                /* v1.0-dz: with the honest IPC peer the masks belong
                 * to the firmware's own connect/ready handlers — the
                 * synthetic 0xff fill here would defeat the strict
                 * flood equality (cm == exp / rm == exp) forever. */
                /*
                 * Gate on the CCPU actually publishing its connect
                 * descriptors into the msg window (rkos channel
                 * creators 0x108f5c8/0x108f80c write the descriptor
                 * ptr at +0x14).  Setting the masks earlier let the
                 * UMAC's one-shot connect (0x4fa1dc) run BEFORE the
                 * peer was ready.
                 */
                uint32_t desc = 0;

                cpu_physical_memory_read(0x44210014, &desc, 4);
                if (desc == 0) {
                    /* The CCPU's channel creators block on the mapper
                     * service before publishing; don't starve the
                     * UMAC into the ipc_wait timeout trap — set the
                     * masks anyway (its connect rereads the window
                     * later phases via polling paths). */
                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: masks set"
                                  " without CCPU desc publish\n");
                }
                uint8_t f = 0xff;

                cpu_physical_memory_write(sp + 0x6d, &f, 1);
                cpu_physical_memory_write(sp + 0x6e, &f, 1);
                done_masks_set = true;
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: IPC init-done"
                              " masks set @0x%x+6d/6e\n", sp);
            }
        }
        if (false) {   /* v0.9z2: the "L2" is a context array — no guard */
            bool fixed = false;


            {
                uint64_t l2 = s->golden_l1 & 0xfffffffff000ULL;
                int idx;

                for (idx = 0; idx < 512; idx++) {
                    uint64_t cur = 0;
                    uint64_t want = s->golden_l2[idx];
                    uint64_t cb, wb;

                    if (!(want & 1) || idx == 8 || idx == 9) {
                        continue;   /* firewall owns the code rows */
                    }
                    cpu_physical_memory_read(l2 + 8 * idx, &cur, 8);
                    if (((cur ^ want) & 0xfffffffffffff003ULL) == 0) {
                        continue;   /* same base+type, attrs evolved */
                    }
                    cb = cur & 0xfffffffffffff000ULL;
                    wb = want & 0xfffffffffffff000ULL;
                    if (cb != wb && (cur & 1) &&
                        cb >= 0x1000000 && cb < 0x1400000 &&
                        (cb >> 12) != 0x10cb) {
                        continue;   /* legit relocation to image head */
                    }
                    {
                        uint64_t v2 = (want & 0xfffffffffffff003ULL) |
                                      (cur & 0xffc);

                        if (!(v2 & 1)) {
                            v2 = want | 0x440;
                        }
                        cpu_physical_memory_write(l2 + 8 * idx, &v2, 8);
                        fixed = true;
                        if (s->l2_diffs < 40) {
                            s->l2_diffs++;
                            qemu_log_mask(LOG_UNIMP, "n1-wifi duo: L2[%x]"
                                          " junk reverted (was 0x%llx"
                                          " pc=0x%llx)\n", idx,
                                          (unsigned long long)cur,
                                          (unsigned long long)
                                          s->rkos_cpu->env.pc);
                        }
                    }
                }
            }
            if (fixed) {
                tlb_flush(CPU(s->rkos_cpu));
            }
        }
        timer_mod(s->golden_timer,
                  qemu_clock_get_ns(n1_harness_clock()) + 1000000);
    }
}

/*
 * v1.0-bb: UMAC worker wake — honest scheduler-signal emulation
 * (N1_WORKER_WAKE=1, default OFF so foreign runs stay untouched).
 *
 * Why: the only thing keeping UMAC threads "running" is the blind
 * wait-patch 0x102a60:bx-lr (every park_channel wait returns
 * instantly).  Workers never actually sleep, so they never re-enter
 * their service loops (0x166aec/0x166b72) and services 0x01/0x20/
 * 0x21/0x22 never register — the stage-0x42 handler then needs the
 * four service-or-die patches (0x4f974e/62/90/be).  The real system
 * has an OS-tick IRQ that periodically wakes parked workers; it is
 * not modeled (the 0x43c0c02c tick is served by the catch-all MMIO),
 * so this harness-side timer plays that role: workers honestly block
 * in park_channel and are honestly woken ~every 100 ms.
 *
 * Scheduler map (every address re-verified in the live image with
 * Binary Ninja, thumb2, base 0x100000):
 *   ready bitmap word  @0x2009C854   (make_ready 0x17a8e8 literal)
 *   ready count        @0x2009C858
 *   queues             @0x2009C85C + prio*8, 32 prios, {+0 head,
 *                       +4 tail}; EMPTY queue = {head=0, tail=&slot}
 *   switch-pending     @0x2009C970 byte (schedule 0x17a924 does
 *                       strb 1,[0x2009C970]; ctx-switch 0x178a94
 *                       tests bit0, clears it, picks head of the
 *                       highest set bitmap prio = 31-clz(bitmap))
 *   current-thread cell @0x2001D388 (4 = "no thread" sentinel)
 *   channel cells      @0x20026360[0..18] u32 (park_channel 0x102a24
 *                       bounds-checks id < 0x13): 0 none, 1..3 latch
 *                       states, v>=4 && !(v&3) = parked TCB,
 *                       v&2 = timer node (NEVER touch those)
 *   TCB table          *(0x200840D4) = TCB*[], count *(0x200840D8)
 *   TCB (0x5c bytes): +0 next, +4 prev, +8 idx, +0xc wait-link,
 *                       +0x14 prio(u8), +0x16 state(u8, 3=blocked),
 *                       +0x28 saved SP
 *
 * Wake sequence = exact copy of the firmware's own wake path
 * (0x17b288 signal + make_ready 0x17a8e8 + state-clear 0x17ac18):
 *   [TCB+0x16]==3 gate (also de-dups a TCB woken twice per tick);
 *   cells pointing at the TCB -> 0; [TCB+0xc]=0; [TCB+0]=0;
 *   bitmap |= 1<<prio; queue tail-link append; ready++;
 *   [TCB+0x16]=0.  Then per tick with woken>0:
 *   [0x2009C970]=1 and ICSR(0xE000ED04)=0x10000000 (PENDSVSET) —
 *   exactly what schedule() does from handler mode (0x17a9c4).  The
 *   ICSR write MUST go through the CPU's own address space
 *   (cpu_get_address_space(cs,0)): the NVIC lives in the armv7m
 *   private container, the system AS only sees the catch-all (which
 *   is why the one-shot ISER dump at 0xe000e100 always reads 0).
 *
 * Atomicity / delivery, two mechanisms with firmware-exact
 * semantics:  (1) while the supervisor SPINS (stage waits, the
 * 0x64 F1 loop) the tick injects a guest-context call to the
 * firmware's own signal(cell) 0x17b288 from the v1.0-ax-proven F1
 * window — race-free, the guest performs the wake under its own
 * locks;  (2) HOST surgery (queue/bitmap writes + switch-pending
 * byte + ICSR pend through the CPU's own address space) runs ONLY
 * while the guest provably cannot execute scheduler code: vCPU
 * WFI-halted, or pc pinned in the scheduler idle spin
 * 0x17a9e6..0x17aa34 (the standard 0x17aa18:00bf patch NOPs the
 * idle wfi so the loop spins in thread context; it only reads
 * [*(0x2001D388)+0x16] and never touches the queues).  N1_WORKER_
 * KICK=1 re-enables the recipe's kickstart (wake EVERY blocked
 * TCB, including timer-parked ones — can leave stale timer nodes;
 * default off).  The tick runs on a private 100 ms QEMUTimer armed
 * from n1_wifi_progress (whose own cadence is 500 ms, too slow for
 * the boot's service loops).
 */
static void n1_umac_worker_wake(N1WifiMachineState *s);

/*
 * v1.0-dj: N1_SVCTRACE=1 — a ~300us private timer that one-shot
 * dumps the service registry (n1_svc_registry_dump) the first time
 * the UMAC pc enters the stage-0x42 user-endpoint handler zone
 * (0x4f9738..0x4f9830) or the WRKT worker loop (0x167148..0x167200).
 * The 500ms progress tick is far too slow for these windows.
 */
static QEMUTimer *n1_svct_timer;

static void n1_svctrace_tick(void *opaque)
{
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

    if (cpu) {
        static bool seen_check, seen_loop, seen_wrkt;
        uint32_t pc = cpu->env.regs[15];

        if (!seen_check && pc >= 0x4f9738 && pc <= 0x4f97f0) {
            seen_check = true;
            n1_svc_registry_dump("check-hit", pc, cpu->env.regs[0]);
        }
        if (!seen_loop && pc >= 0x4f97f2 && pc <= 0x4f9822) {
            seen_loop = true;
            n1_svc_registry_dump("sendloop-hit", pc, cpu->env.regs[0]);
        }
        if (!seen_wrkt && pc >= 0x167148 && pc <= 0x167200) {
            seen_wrkt = true;
            n1_svc_registry_dump("wrkt-hit", pc, cpu->env.regs[0]);
        }
        if (seen_check && seen_loop && seen_wrkt) {
            return; /* done — let the timer die */
        }
    }
    timer_mod(n1_svct_timer,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 300000);
}


static QEMUTimer *n1_ww_timer;
static int n1_ww_robin_on = 1;

static QEMUTimer *n1_ww_fast;
static int ww_door3;

/*
 * v1.0-cg.1: fast publish loop.  The F1 trampoline consumes the PEND
 * slot at the supervisor's spin rate; refilling it only on the slow
 * worker tick (20-100ms) starved the cooperative RTOS (each parked
 * thread got ~2 wake chances per second).  This private ~300us timer
 * publishes the next blocked-worker cell whenever the previous one
 * was consumed — wake throughput ~3k/s, all deliveries still execute
 * in guest context via the firmware's own make_ready.
 */
static void n1_umac_worker_fast_tick(void *opaque)
{
    uint32_t pend = 0;
    int i;

    cpu_physical_memory_read(0x200a1000, &pend, 4);
    /*
     * v1.0-di stuck-PEND watchdog: the trampoline consumes on
     * every F1 pass, but if the guest stops calling F1 (or a
     * publish races a skip), the slot could sit occupied and gate
     * both doors forever.  Anything still there after ~200 ms of
     * fast ticks is stale — clear it.
     */
    {
        static uint32_t pend_age_us;

        if (pend != 0) {
            pend_age_us += 300;
            if (pend_age_us > 200000) {
                uint32_t zero = 0;

                qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-PEND stale"
                              " 0x%x dropped after %u ms\n",
                              pend, pend_age_us / 1000);
                cpu_physical_memory_write(0x200a1000, &zero, 4);
                pend_age_us = 0;
            }
        } else {
            pend_age_us = 0;
        }
    }
    /*
     * v1.0-dq: handler-mode doorbell pend.  While a ring sits in
     * the PEND slot and the firmware is QUIESCENT (kernel lock
     * 0x2009c998 == 0 and scheduler-lock byte 0x2009c972 == 0 — an
     * NMI cannot be masked, so it must not preempt a firmware
     * critical section), pend the NMI: our vector handler runs
     * the honest trio in exception context and chains into the
     * firmware's generic NMI trampoline for the switch.  The pend
     * latches in the NVIC, so even a busy/PRIMASK-ed guest takes
     * it at the next legal boundary.
     */
    if (ww_door3 && pend != 0) {
        static uint32_t nmi_rings;
        uint32_t kern = 0, slock = 0;

        cpu_physical_memory_read(0x2009c998, &kern, 4);
        cpu_physical_memory_read(0x2009c972, &slock, 1);
        if (kern == 0 && slock == 0) {
            ARMCPU *fcpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

            if (fcpu && fcpu->env.nvic) {
                armv7m_nvic_set_pending(fcpu->env.nvic, ARMV7M_EXCP_NMI,
                                        fcpu->env.v7m.secure);
                nmi_rings++;
                if (nmi_rings <= 8 || (nmi_rings % 200) == 0) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-NMI ring #%u"
                                  " (pend=0x%x)\n", nmi_rings, pend);
                }
            }
            /* one pend per publish; the handler consumes PEND —
             * clear our intent until the next publish */
            pend = 0;
        }
    }
    if (pend == 0 && n1_ww_robin_on) {
        static int ww_cell_robin;

        for (i = 0; i < 19; i++) {
            int ci = (i + ww_cell_robin) % 19;
            uint32_t v = 0, tcb;
            uint8_t st = 0;

            cpu_physical_memory_read(0x20026360 + ci * 4, &v, 4);
            tcb = v & ~3u;
            if (!(v >= 4 && (v & 3) == 0) ||
                tcb < 0x20000000 || tcb >= 0x20100000) {
                continue;
            }
            cpu_physical_memory_read(tcb + 0x16, &st, 1);
            if (st != 3) {
                continue;           /* not parked */
            }
            cpu_physical_memory_write(0x200a1000, &(uint32_t){
                                      0x20026360 + ci * 4 }, 4);
            ww_cell_robin = (ci + 1) % 19;
            break;                  /* one cell in flight */
        }
    }
    /*
     * v1.0-cs: N1_CELLWATCH="va:mask" — high-cadence cell transition
     * watcher (fast tick, 300 us): logs the first write of a value
     * matching mask to the cell, with the live pc/lr/regs — the
     * writer names itself.  Used to find who drops the 0xa00f7xxx
     * garbage into the PsCtrl time struct at 0x2001dd58/60.
     */
    {
        static int cw_mode = -1;
        static uint32_t cw_va, cw_mask, cw_last;
        static int cw_hits;

        if (cw_mode < 0) {
            const char *ce = getenv("N1_CELLWATCH");

            cw_mode = 0;
            if (ce) {
                unsigned v1 = 0, v2 = 0xffffffff;

                if (sscanf(ce, "%x:%x", &v1, &v2) >= 1) {
                    cw_va = v1;
                    cw_mask = v2;
                    cw_mode = 1;
                }
            }
        }
        if (cw_mode && cw_hits < 24) {
            ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;
            uint32_t v = 0;

            cpu_physical_memory_read(cw_va, &v, 4);
            if (cpu && v != cw_last &&
                ((v & cw_mask) == (0xa00f0000u & cw_mask) || cw_hits == 0)) {
                int ri;

                cw_hits++;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: CELLWATCH 0x%x"
                              " %08x->%08x pc=0x%x lr=0x%x excp=%d"
                              " regs:",
                              cw_va, cw_last, v, cpu->env.regs[15],
                              cpu->env.regs[14],
                              cpu->env.v7m.exception);
                for (ri = 0; ri < 13; ri++) {
                    qemu_log_mask(LOG_UNIMP, " r%d=0x%x", ri,
                                  (unsigned)cpu->env.regs[ri]);
                }
                qemu_log_mask(LOG_UNIMP, "\n");
            }
            cw_last = v;
        }
    }
    timer_mod(n1_ww_fast, qemu_clock_get_us(n1_harness_clock()) + 300);
}

static void n1_umac_worker_tick(void *opaque)
{
    static int ww_tick_ms = -1;

    if (ww_tick_ms < 0) {
        const char *te = getenv("N1_WORKER_TICK_MS");

        ww_tick_ms = te ? strtoul(te, NULL, 0) : 100;
        if (ww_tick_ms <= 0) {
            ww_tick_ms = 100;
        }
    }
    n1_umac_worker_wake(opaque);
    timer_mod(n1_ww_timer,
              qemu_clock_get_ms(n1_harness_clock()) + ww_tick_ms);
}

/*
 * Wake one blocked TCB with the firmware's exact sequence.  Returns
 * the thread priority on success, -1 if the TCB was skipped (not
 * blocked / out of range / corrupt / current).
 */
static int n1_umac_tcb_wake(uint32_t tcb, uint32_t cur)
{
    uint8_t state = 0, prio = 0, ready = 0;
    uint32_t zero = 0, bitmap = 0, q, tail = 0, rc = 0, sp = 0;
    int i;

    if (tcb < 0x20000000 || tcb >= 0x20100000 || tcb == cur || tcb == 4) {
        return -1;
    }
    cpu_physical_memory_read(tcb + 0x16, &state, 1);
    if (state != 3) {
        return -1;      /* not blocked (running/ready) — dedup too */
    }
    cpu_physical_memory_read(tcb + 0x14, &prio, 1);
    cpu_physical_memory_read(tcb + 0x28, &sp, 4);
    if (prio >= 32 || sp == 0) {
        return -1;      /* corrupt or never-started TCB */
    }

    /* channel cells holding this TCB -> 0 (0x17b2d4 str 0,[r4]);
     * timer nodes (bit1) and latches (1..3) are left alone */
    for (i = 0; i < 19; i++) {
        uint32_t v = 0;

        cpu_physical_memory_read(0x20026360 + i * 4, &v, 4);
        if (v >= 4 && (v & 3) == 0 && v == tcb) {
            cpu_physical_memory_write(0x20026360 + i * 4, &zero, 4);
        }
    }
    /* wait-link clear (0x17b2dc str 0,[r6,#0xc]) */
    cpu_physical_memory_write(tcb + 0xc, &zero, 4);
    /* make_ready (0x17a8e8): next=0, bitmap bit, tail append */
    cpu_physical_memory_write(tcb + 0, &zero, 4);
    cpu_physical_memory_read(0x2009c854, &bitmap, 4);
    bitmap |= 1u << prio;
    cpu_physical_memory_write(0x2009c854, &bitmap, 4);
    q = 0x2009c85c + prio * 8;
    cpu_physical_memory_read(q + 4, &tail, 4);
    if (tail == 0) {
        tail = q;       /* never-initialized slot: tail := &slot */
    }
    cpu_physical_memory_write(q + 4, &tcb, 4);       /* tail := tcb */
    cpu_physical_memory_write(tcb + 4, &tail, 4);    /* prev := tail */
    cpu_physical_memory_write(tail, &tcb, 4);        /* tail->next/head */
    cpu_physical_memory_read(0x2009c858, &rc, 4);
    rc++;
    cpu_physical_memory_write(0x2009c858, &rc, 4);
    /* state := 0 (0x17ac1e) */
    cpu_physical_memory_write(tcb + 0x16, &ready, 1);
    return prio;
}

static void n1_umac_worker_wake(N1WifiMachineState *s)
{
    static int ww_mode = -1, ww_kick;
    static uint64_t ww_last_log;
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;
    uint32_t cur = 0, tbl = 0, n_tcb = 0, bitmap = 0, rc = 0;
    uint32_t pc;
    int woken = 0, i;

    if (ww_mode < 0) {
        const char *we = getenv("N1_WORKER_WAKE");
        const char *wk = getenv("N1_WORKER_KICK");

        /*
         * v1.0-cs: =2 -> SAFE mode.  The 300 us fast-robin publishes
         * worker cells from ARBITRARY F1-call contexts; a wake lands
         * mid-dispatch (UDISP loop) and the preempted dequeue leaves
         * a pointer-shaped event index -> table[evt] data-abort
         * (FAULTFRAME evidence: pc=0x166c0a, evt=0x20036950) ->
         * RTK_exit panic.  Mode 2 keeps ONLY the 100 ms surgery
         * (halted/idle-spin gated) — wakes strictly from the two
         * safe windows.
         */
        ww_mode = (we && strtoul(we, NULL, 0)) ?
            (strtoul(we, NULL, 0) >= 3 ? 3 :
             (strtoul(we, NULL, 0) >= 2 ? 2 : 1)) : 0;
        n1_ww_robin_on = (ww_mode == 1);
        ww_door3 = (ww_mode == 3);
        ww_kick = (wk && strtoul(wk, NULL, 0)) ? 1 : 0;
    }
    if (ww_mode <= 0) {
        /*
         * The early return
         * used to live INSIDE the one-shot init block, so every
         * direct call from the progress timer after the first one
         * fell through and ran the wake body with the mode off.
         */
        return;
    }
    /*
     * v1.0-dc: install the F1->signal trampoline in BOTH wake
     * modes (1 = fast-robin, 2 = safe).  The Q0SYNTH doorbell
     * publishes wake cells through its PEND slot and RELIES on the
     * trampoline (guest code) to run the firmware's own signal()
     * — in mode 2 it was never installed, so PEND never drained
     * (the observed wakes came from the 100 ms channel scan
     * instead) and the hold-until-drain window could never close.
     */
    if (ww_mode >= 1 && !n1_ww_timer) {
        /*
         * v1.0-di: HONEST PRODUCER trampoline (replaces the v1.0-bb
         * inline make_ready + PENDSV surgery).  Decode of the whole
         * RTOS descriptor 0x2009c970 (55 exact fold sites, +4
         * unaligned-add-pc per v1.0-dh) showed why the direct
         * signal() call of the first revision tripped the
         * schedule() assert: schedule() from THREAD mode requires
         * [desc+0x02] (scheduler-lock byte) set — only the
         * lock-acquire helper 0x17b1fc sets it (raises basepri,
         * sets the byte, RESTORES basepri, returns old byte).  The
         * firmware's own producers run exactly the trio below
         * (see e.g. 0x17e6b4..0x17e6fa):
         *   old = sched_lock_acquire()   0x17b1fc
         *   signal(cell)                 0x17b288   — takes the
         *                                KERNEL LOCK itself
         *                                ([desc+0x28] := basepri+1,
         *                                the observed 0x81 latch;
         *                                zeroed again on exit),
         *                                handles ALL cell kinds
         *                                (latch 1..3 / plain parked
         *                                TCB / timer-node v|2 —
         *                                detaching the wait nodes
         *                                and PUSHING them back to
         *                                the free-list desc+0x58/
         *                                +0x60 on the way), and
         *                                calls schedule() legally
         *                                under the lock;
         *   sched_lock_release(old)     0x17b220  — clears the
         *                                byte, pends schedule() if
         *                                [desc+0x03] bit0.
         * The v1.0-dh hypothesis (host pushes a node + toggles
         * +0x28 BEFORE signal) is retired by this decode: the
         * toggle IS signal's own kernel lock and the free-list
         * push lives INSIDE signal's timer-cancel path — a host
         * pre-write of 0x81 would make kernel-enter return busy
         * and leak basepri at 0x80 forever.
         *
         * Trampoline (hand-assembled thumb, r4/r5/r7/lr saved —
         * strictly AAPCS-clean, unlike the v1.0-bb one which
         * clobbered r7):
         *   consume PEND(0x200a1000); PRIMASK:=1 around the
         *   lock-acquire only (a window that provably never
         *   yields — PRIMASK must NOT be held across signal/
         *   release: they legitimately yield inside schedule()
         *   and the mask would leak into the switched-to task);
         *   then the honest trio via blx; then F1's original two
         *   stores.  Every field computed by hand and
         *   cross-checked; orr bytes copied from the image's own
         *   0x141460.
         * lits @0x185474: &PEND 0x200a1000 (writable RAM past
         * __DATA), 0x17b1fd, 0x17b289, 0x17b221, 0x43c080a4.
         * F1's entry 0x14145c becomes ldr r3,[pc,#0]; bx r3 with
         * the literal 0x185441 at 0x141460.  cpu_physical_memory_
         * write invalidates translated blocks on code pages, so
         * patching a live guest is safe.
         */
        {
            /* Generated instructions: every branch
             * target, literal-pool offset and alignment asserted
             * programmatically, then re-disassembled by Binary
             * Ninja.  v2 ADDRESS-WHITELIST gate (the v1 value
             * gate raced: signal re-reads [cell] after the gate
             * and the RTOS descriptor hdr word is volatile —
             * observed signal(0x2009c970) leak-through): only
             * 0x2009c9f8 (supervisor cell) and the worker table
             * 0x20026360..0x200263b0 pass; everything else in
             * the PEND slot is foreign firmware data.  Then:
             * mrs primask,r6 / cpsie -> consume PEND -> cpsid ->
             * acquire 0x17b1fd -> cpsie -> signal 0x17b288 ->
             * release 0x17b221 -> msr primask,r6 -> F1 tail.
             * Lok @+0x1e, Lring @+0x38, do_f1 @+0x58, pool @+0x68;
 * PEND is consumed ALWAYS (an illegal ring is dropped,
 * never parked — a parked one jams both doors);
 * the cell rides in callee-saved r7 (acquire clobbers
 * r2); legality gate: ring only from a state-0 caller
 * or when target TCB == current (self-ring — exit_wait
 * flips state 3->0 and skips schedule, dodging the
 * THIntr assert the 0x102a60 wait-patch park-loopers
 * would otherwise hit). */
            static const uint8_t tramp[0x8c] = {
                0xb0, 0xb5,
                0x05, 0x46,
                0x18, 0x4b,
                0x1a, 0x68,
                0x32, 0xb1,
                0x18, 0x4e,
                0xb2, 0x42,
                0x02, 0xd3,
                0x17, 0x4e,
                0xb2, 0x42,
                0x03, 0xd3,
                0x17, 0x4e,
                0xb2, 0x42,
                0x00, 0xd0,
                0x1c, 0xe0,
                0x17, 0x46,
                0x00, 0x21,
                0x19, 0x60,
                0x14, 0x4e,
                0x36, 0x68,
                0x39, 0x68,
                0x31, 0xf0,
                0x03, 0x01,
                0xb2, 0x7d,
                0x00, 0x2a,
                0x01, 0xd0,
                0xb1, 0x42,
                0x0f, 0xd1,
                0xef, 0xf3,
                0x10, 0x86,
                0x62, 0xb6,
                0x72, 0xb6,
                0x0e, 0x4b,
                0x98, 0x47,
                0x04, 0x46,
                0x62, 0xb6,
                0x38, 0x46,
                0x0d, 0x4b,
                0x98, 0x47,
                0x20, 0x46,
                0x0c, 0x4b,
                0x98, 0x47,
                0x86, 0xf3,
                0x10, 0x88,
                0x28, 0x46,
                0x0b, 0x49,
                0x08, 0x64,
                0x40, 0xf0,
                0x40, 0x60,
                0x08, 0x60,
                0xb0, 0xbd,
                0x00, 0xbf,
                0x00, 0x10,
                0x0a, 0x20,
                0x60, 0x63,
                0x02, 0x20,
                0xb0, 0x63,
                0x02, 0x20,
                0xf8, 0xc9,
                0x09, 0x20,
                0x88, 0xd3,
                0x01, 0x20,
                0xfd, 0xb1,
                0x17, 0x00,
                0x89, 0xb2,
                0x17, 0x00,
                0x21, 0xb2,
                0x17, 0x00,
                0xa4, 0x80,
                0xc0, 0x43,
            };
            static const uint8_t f1patch[8] = {
                0x00, 0x4b,             /* ldr r3,[pc,#0]    */
                0x18, 0x47,             /* bx r3             */
                0x41, 0x54, 0x18, 0x00  /* lit: 0x185441 (tramp|1) */
            };
            uint32_t zero = 0;

            /* v1.0-dq: handler-mode doorbell — the NMI vector
             * is overwritten with a synthesized handler at 0x1854e0:
             * push.w {r0-r3,r12,lr} (caller-saved regs the
             * trio may clobber + EXC_RETURN), consume PEND,
             * cell-address whitelist + in-handler value
             * re-validation, then a SCHEDULELESS wake under
             * the kernel lock only (enter 0x17b394 ->
             * cell:=0 / wait-link:=0 / make_ready 0x17a8e8
             * / state:=0 -> exit 0x179518 — no schedule
             * anywhere: an inline schedule from a raw NMI
             * frame switches without saving r4-r11,
             * Lockup at NMI priority; observed run 1).
             * Then pop and chain into
             * the firmware's own generic NMI trampoline
             * 0x16f838 (full context save + scheduler
             * 0x178a58 + exception return into the newly
             * ready task — the hardware doorbell semantics
             * v1.0-cr documented).  NMI is immune to
             * PRIMASK, so the ring also escapes the
             * 0x118d2c wfi-halt-with-PRIMASK=1 all-parked
             * state.  hret @+0x38, pool @+0x40. */
            static const uint8_t nmi_door[0xa4] = {
                0x2d, 0xe9,
                0x0f, 0x50,
                0x1c, 0x4b,
                0x1a, 0x68,
                0x8a, 0xb1,
                0x00, 0x21,
                0x19, 0x60,
                0x1b, 0x4e,
                0xb2, 0x42,
                0x02, 0xd3,
                0x1a, 0x4e,
                0xb2, 0x42,
                0x03, 0xd3,
                0x1a, 0x4e,
                0xb2, 0x42,
                0x00, 0xd0,
                0x25, 0xe0,
                0x17, 0x46,
                0x18, 0x4b,
                0x98, 0x47,
                0x00, 0x28,
                0x1d, 0xd1,
                0x3e, 0x68,
                0x04, 0x2e,
                0x16, 0xd3,
                0x36, 0xf0,
                0x03, 0x06,
                0x15, 0x49,
                0x8e, 0x42,
                0x11, 0xd3,
                0x14, 0x49,
                0x8e, 0x42,
                0x0e, 0xd2,
                0x39, 0x68,
                0x03, 0x24,
                0x21, 0x40,
                0x0a, 0xd1,
                0x00, 0x21,
                0x39, 0x60,
                0xf1, 0x60,
                0x31, 0x7d,
                0x1f, 0x29,
                0x04, 0xd8,
                0x30, 0x46,
                0x0e, 0x4b,
                0x98, 0x47,
                0x00, 0x21,
                0xb1, 0x75,
                0x0d, 0x48,
                0x0e, 0x4b,
                0x98, 0x47,
                0x02, 0xe0,
                0x00, 0x21,
                0x81, 0xf3,
                0x11, 0x88,
                0xbd, 0xe8,
                0x0f, 0x50,
                0x0b, 0x4b,
                0x18, 0x47,
                0x00, 0xbf,
                0x00, 0x10,
                0x0a, 0x20,
                0x60, 0x63,
                0x02, 0x20,
                0xb0, 0x63,
                0x02, 0x20,
                0xf8, 0xc9,
                0x09, 0x20,
                0x95, 0xb3,
                0x17, 0x00,
                0x00, 0x00,
                0x00, 0x20,
                0x00, 0x00,
                0x10, 0x20,
                0xe9, 0xa8,
                0x17, 0x00,
                0x98, 0xc9,
                0x09, 0x20,
                0x19, 0x95,
                0x17, 0x00,
                0x39, 0xf8,
                0x16, 0x00,
            };
            cpu_physical_memory_write(0x185440, tramp, sizeof(tramp));
            cpu_physical_memory_write(0x200a1000, &zero, 4);
            cpu_physical_memory_write(0x14145c, f1patch, sizeof(f1patch));
            /* v1.0-di: readback proof the live guest bytes match
             * the assembler output (whitelist-gate trampoline). */
            {
                uint8_t rb[16];
                int k;

                cpu_physical_memory_read(0x185440, rb, sizeof(rb));
                qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-TRAMP readback");
                for (k = 0; k < 16; k++) {
                    qemu_log_mask(LOG_UNIMP, " %02x", rb[k]);
                }
                qemu_log_mask(LOG_UNIMP, " (want b0 b5 05 46 13 4b"
                              " 1a 68 e2 b1 13 4e 96 42 02 d3)\n");
            }
            /* v1.0-dq: arm the handler door — patch the NMI
             * vector (vecbase+8) to the cave handler, mode 3
             * only (mode 2 keeps the pure v21 F1 door). */
            if (ww_mode == 3) {
                uint32_t vt = cpu ? cpu->env.v7m.vecbase[0] : 0;
                uint32_t nmi_vec = 0x1854e1;

                cpu_physical_memory_write(0x1854e0, nmi_door,
                                          sizeof(nmi_door));
                if (vt) {
                    cpu_physical_memory_write(vt + 8, &nmi_vec, 4);
                }
                qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-NMI-DOOR"
                              " armed: handler 0x1854e0, NMI vec"
                              " @0x%x -> 0x%x\n", vt + 8, nmi_vec);
                /*
                 * Bisect verdict (run m3b vs m3c): chaining into
                 * the firmware generic NMI trampoline 0x16f838
                 * PANICS in NMI context (its frame assumptions do
                 * not hold for our ring — observed pc=0x118ce4
                 * formatter, Lockup).  The plain ERET (bx lr) is
                 * the correct return: the handler wake runs clean
                 * and the interrupted context reschedules through
                 * the normal cooperative path.  Chain stays
                 * available for experiments via N1_EK_CHAIN=1.
                 */
                if (!getenv("N1_EK_CHAIN")) {
                    static const uint8_t bxlr[2] = { 0x70, 0x47 };
                    uint32_t stub = 0x1855a1;

                    cpu_physical_memory_write(0x1855a0, bxlr, 2);
                    /* the chain literal is the LAST pool word
                     * (0x16f839) at 0x1854e0+0xa4-4 */
                    cpu_physical_memory_write(0x1854e0 + 0xa4 - 4,
                                              &stub, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-NMI-DOOR"
                                  " plain ERET (chain off)\n");
                }
            }
        }
        n1_ww_timer = timer_new_ms(n1_harness_clock(),
                                   n1_umac_worker_tick, s);
        n1_ww_fast = timer_new_us(n1_harness_clock(),
                                  n1_umac_worker_fast_tick, s);
        timer_mod(n1_ww_fast, qemu_clock_get_us(n1_harness_clock()) + 1000);
        info_report("n1-wifi: N1_WORKER_WAKE armed (tick 100ms,"
                    " F1->signal tramp @0x185440, surgery=halt/idle"
                    " 0x17a9e6, kick=%d)", ww_kick);
    }
    if (!cpu) {
        return;
    }
    pc = cpu->env.regs[15];

    /*
     * (A2') v1.0-ct supervisor doorbell, UNGATED: the only guest
     * write is publishing the wait-cell address into the PEND RAM
     * slot — safe from any context.  The F1 trampoline (guest
     * code, hammered by the idle loop's event publishes) consumes
     * it and runs the firmware's own signal(cell): wait-link
     * clear, make_ready, switch decision — exact semantics in
     * guest context.  This replaces the host-side make_ready,
     * which left the waiter READY but never scheduled.
     */
    if (n1_q0synth_wake_req) {
        uint32_t v = 0, pend = 0;

        cpu_physical_memory_read(0x2009c9f8, &v, 4);
        cpu_physical_memory_read(0x200a1000, &pend, 4);
        if ((v >= 0x20000000 && v < 0x20100000) && pend == 0) {
            /*
             * v1.0-cu hypothesis (b) — the EP body.  The firmware
             * producer sets the queue flag but the ACIPC window-0
             * status cells still read EMPTY (bit17; the v1.0-x
             * overlay forces it while hostchan_pending is 0), so
             * the recv's collect case finds no message body and
             * re-parks without consuming.  Play the producer's
             * window side: mark every channel present (overlay
             * pending bits) with a minimal {len=4} status word in
             * the cells, exactly the format the v1.0-cr EP decode
             * described (status = len low bits, bit17 = empty).
             */
            if (!s->hostchan_pending) {
                int ch;

                for (ch = 0; ch < 8; ch++) {
                    uint32_t msg[2] = { 0x00000004, 0x00000000 };

                    cpu_physical_memory_write(0x40004110 + 8 * ch,
                                              msg, 8);
                }
                s->hostchan_pending = 0xff;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH EP body"
                              " posted: window-0 ch0-7 len=4,"
                              " hostchan_pending=0xff\n");
            }
            /*
             * v1.0-di DOOR POLICY (replaces the v1.0-cv alternation
             * — which also had a bug, alternating with the cell's
             * VALUE as if an address): with the 0x102a60 wait-patch
             * every worker park-loops with TCB.state==3, and
             * schedule() from a state-3 current trips the firmware
             * THIntr assert (0x17aa56 "THIntr:%x", udf#0 at
             * 0x118db2).  The LEGAL rings are (a) any ring when the
             * current task is state 0 and (b) a SELF-ring — signal
             * on the current task's own cell: exit_wait flips state
             * 3->0 and the resched compare runs against itself, so
             * schedule() is never reached.  So: prefer the CURRENT
             * task's own cell (the legalization pump — each tick
             * one park-looper gets a native state flip and runs its
             * service-loop slice); ring the supervisor cell only
             * when the current task is state 0.
             */
            {
                static int alt;
                uint32_t wcell = 0, wv = 0, cur = 0;
                uint8_t cst = 0xff;

                cpu_physical_memory_read(0x2001d388, &cur, 4);
                if (cur >= 0x20000000 && cur < 0x20100000) {
                    int ci;

                    cpu_physical_memory_read(cur + 0x16, &cst, 1);
                    for (ci = 0; ci < 19 && !wcell; ci++) {
                        cpu_physical_memory_read(0x20026360 + ci * 4,
                                                 &wv, 4);
                        if (wv == cur) {
                            wcell = 0x20026360 + ci * 4;
                        }
                    }
                }
                if (!wcell && cst == 0) {
                    wcell = 0x2009c9f8;   /* state-0 caller: any ring */
                    wv = v;
                }
                if (ww_mode == 3) {
                    /* v1.0-dq: handler-mode ring — no legality
                     * constraints, the supervisor cell directly. */
                    wcell = 0x2009c9f8;
                    wv = v;
                }
                alt = !alt;
                if (!wcell) {
                    /* blocked caller with no own cell: nothing legal
                     * to ring this tick — keep the request armed. */
                    n1_q0synth_trace = 10;
                    goto q0_hold;
                }
                /* v1.0-cw: the missing protocol write.  The parked
                 * wait-loop (0x17ff28) re-tests [0x2001d388]
                 * (current TCB) != its own snapshot — it proceeds
                 * only when ANOTHER task became current since it
                 * parked.  In the emulator our switch path
                 * (trampoline signal + PendSV) never executes the
                 * scheduler's current-TCB store (CELLWATCH: the
                 * cell reads 0 for the whole run), so the re-test
                 * can never pass.  Perform the scheduler's protocol
                 * write here: current := the task we are waking
                 * (and its index at 0x2009c9ac). */
                /*
                 * v1.0-cz POLARITY FIX: 0x179506 (the supervisor's
                 * wait, return addr 0x179507 in its parked frame) is
                 * the KERNEL-LOCK acquire: it proceeds only when
                 * [0x2001d388] == 0 (lock FREE).  The v1.0-cw write
                 * (current := TCB) was the wrong polarity — it held
                 * the lock forever.  The real scheduler clears the
                 * lock between slices; emulate the release here.
                 *
                 * v1.0-db TWO-TICK ORDERING: the cell is dual-role
                 * (v1.0-da) — the scheduler's idle entry (0x17a9e6)
                 * derefs it as a current-TCB pointer (reads +0x16),
                 * so the 0 must be TRANSIENT: tick A (this publish)
                 * clears it for the acquire window; the 1ms poll
                 * then
                 * rescues any invalid value (<4) with a valid TCB
                 * once the trampoline's signal has run.
                 */
                /*
                 * v1.0-dc: arm (not open) the window — it must be
                 * visible ONLY while the supervisor itself runs its
                 * acquire (task state 0), else the scheduler idle
                 * entry derefs the 0 and crashes (observed
                 * pc=0x17a9ea).  The poll below opens it for one
                 * tick at the first observation of the woken task
                 * actually running.
                 */
                /*
                 * v1.0-de TRUE TRY-LOCK CELL FOUND, CORRECTED in
                 * v1.0-dh/v1.0-di: the resolver 0x17afe0 locks
                 * desc(0x2009c970)+0x20 = **0x2009c990** (the
                 * v1.0-de value 0x2009c98c was computed with the
                 * pre-correction -4 fold).  Honest write: free the
                 * resolver spinlock if stuck (nonzero = a producer
                 * parked mid-critical-section); never touch
                 * 0x2001d388.
                 */
                {
                    uint32_t lockv = 0, zero = 0;

                    cpu_physical_memory_read(0x2009c990, &lockv, 4);
                    if (lockv != 0) {
                        cpu_physical_memory_write(0x2009c990,
                                                  &zero, 4);
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                      " resolver lock 0x2009c990"
                                      " freed (was 0x%x)\n",
                                      lockv);
                    }
                }
                cpu_physical_memory_write(0x200a1000, &wcell, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH doorbell"
                              " publish: cell 0x%x (sup TCB 0x%x,"
                              " cell[0] 0x%x)"
                              " -> F1 honest signal trio\n",
                              wcell, v, wv);
            }
            n1_q0synth_wake_req = 0;
            n1_q0synth_trace = 10;
        }
    q0_hold: ;
        /*
         * v1.0-dc: HOLD-UNTIL-DRAIN.  The claim window must stay
         * open exactly as long as the guest needs to observe it:
         * the PEND slot (0x200a1000) holds our published cell until
         * the F1 trampoline consumes it — trampoline signal ran =
         * guest executed = the acquire has had its chance.  Only
         * then is the window closed (rescuing invalid values with
         * a valid TCB; plausible values incl. the acquire's TCB|1
         * poke are never clobbered).
         */
        /* v1.0-de: the one-tick claim window on 0x2001d388 is
         * RETIRED (v1.0-dd erratum: that cell is current-TCB only).
         * The honest doorbell = free the true resolver spinlock
         * 0x2009c990 at publish (see above). */
    }

    /*
     * (1) Race-free delivery while the guest is spinning: the F1
     * event-publish helper 0x14145c (2 stores + bx lr, hammered by
     * every supervisor poll spin — stage 0x1e waits and the 0x64
     * F1 loop alike) is redirected to a trampoline in the __TEXT
     * padding cave at 0x185440 (same pattern as the v1.0-av
     * CONNECT kick stub at 0x185410).  The trampoline checks a
     * host-published pending-cell word; when set it calls the
     * firmware's own signal(cell) 0x17b288 (cell swap, [TCB+0xc]=0,
     * make_ready, state clear + yield decision, under its own
     * locks — EXACT firmware semantics, executed in guest context,
     * zero host/guest race) and then performs F1's original two
     * stores.  The tick's only guest-visible write is one aligned
     * u32 publish — no register rewrites, no host queue surgery.
     */
    {
        uint32_t pend = 0;

        /*
         * v1.0-di: publish only the CURRENT task's own cell (the
         * self-ring the legality gate accepts — see the Q0SYNTH
         * policy note above).  Publishing any other parked cell
         * from a state-3 park-loop context leaves a target the
         * trampoline must skip without consuming, jamming the
         * PEND slot (both doors gate on pend == 0) — a deadlock.
         */
        {
            uint32_t cur2 = 0;

            cpu_physical_memory_read(0x2001d388, &cur2, 4);
            cpu_physical_memory_read(0x200a1000, &pend, 4);
            if (pend == 0 && ww_mode == 3) {
                /* v1.0-dq: handler-mode ring — any parked cell is a
                 * legal target (the NMI handler runs the trio in
                 * exception context).  Robin through the table. */
                static int robin3;

                for (i = 0; i < 19; i++) {
                    int ci = (i + robin3) % 19;
                    uint32_t v = 0;

                    cpu_physical_memory_read(0x20026360 + ci * 4, &v, 4);
                    if (v >= 4 && (v & ~3u) >= 0x20000000 &&
                        (v & ~3u) < 0x20100000) {
                        uint32_t cell = 0x20026360 + ci * 4;

                        cpu_physical_memory_write(0x200a1000, &cell, 4);
                        robin3 = (ci + 1) % 19;
                        break;
                    }
                }
            } else if (pend == 0 && cur2 >= 0x20000000 &&
                       cur2 < 0x20100000) {
                for (i = 0; i < 19; i++) {
                    uint32_t v = 0;

                    cpu_physical_memory_read(0x20026360 + i * 4, &v, 4);
                    if (v == cur2) {
                        uint32_t cell = 0x20026360 + i * 4;

                        cpu_physical_memory_write(0x200a1000, &cell, 4);
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: WORKER-PUBLISH"
                                      " self cell[%d] tcb=0x%x\n", i, v);
                        break;
                    }
                }
            }
        }
        /* diagnostic heartbeat: cell values + pend consumption */
        {
            static uint64_t ww_last_cells;
            uint64_t now2 = qemu_clock_get_ms(n1_harness_clock());

            if (now2 - ww_last_cells >= 1000) {
                int cl;

                ww_last_cells = now2;
                cpu_physical_memory_read(0x200a1000, &pend, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: WORKER-CELLS"
                              " t=%llums pc=0x%x pend=0x%x cells:",
                              (unsigned long long)now2,
                              cpu->env.regs[15], pend);
                for (cl = 0; cl < 19; cl++) {
                    uint32_t v = 0;

                    cpu_physical_memory_read(0x20026360 + cl * 4, &v, 4);
                    qemu_log_mask(LOG_UNIMP, " %x", v);
                }
                qemu_log_mask(LOG_UNIMP, "\n");
                /*
                 * v1.0-di: RTOS descriptor heartbeat (once a
                 * second, same cadence as WORKER-CELLS).  Fields
                 * decoded this wave: +0x00 bytes = switch-pending /
                 * sched-lock / need-resched, +0x28 kernel lock
                 * (basepri+1 encoding: 0x81 = held at kernel prio
                 * 0x80), +0x58/+0x60 wait-node free-list head/count.
                 * Native protocol transitions visible in the log:
                 * kern toggling 0x81<->0 without host help, pool
                 * count churn from signal's timer-cancel path.
                 */
                {
                    uint32_t hdr = 0, kern = 0, flh = 0, flc = 0;

                    cpu_physical_memory_read(0x2009c970, &hdr, 4);
                    cpu_physical_memory_read(0x2009c998, &kern, 4);
                    cpu_physical_memory_read(0x2009c9c8, &flh, 4);
                    cpu_physical_memory_read(0x2009c9d0, &flc, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: EK-DESC"
                                  " t=%llums hdr=%08x kern=%08x"
                                  " freelist head=0x%x count=0x%x"
                                  " pc=0x%x excp=%d\n",
                                  (unsigned long long)now2,
                                  hdr, kern, flh, flc,
                                  cpu->env.regs[15],
                                  cpu->env.v7m.exception);
                }
            }
        }
    }

    /*
     * (2) Host surgery: ONLY while the guest cannot execute
     * scheduler code — WFI-halted, or pinned in the scheduler idle
     * spin 0x17a9e6..0x17aa34 (the standard 0x17aa18:00bf patch
     * keeps it spinning in thread context; the loop only reads
     * [*(0x2001D388)+0x16] and never touches the queues).  Doing
     * the surgery from a generic spin window is NOT safe: the poll
     * loop walks into its wait-with-timeout path (timer-node
     * allocs, 0x17b49c/0x17b62c) concurrently — observed
     * "uMemManager exception detected at 0x17B62C" shutdown.
     * Otherwise defer to the next tick.
     */
    if (!CPU(cpu)->halted && !(pc >= 0x17a9e6 && pc <= 0x17aa34)) {
        return;
    }
    /*
     * v1.0-di: in SAFE mode (2) the host surgery is RETIRED — the
     * honest F1 trampoline now delivers every wake through the
     * firmware's own signal() (sched-lock trio), and surgery-woken
     * TCBs (made ready WITHOUT exit_wait's interrupt-state bookkeeping)
     * make signal's schedule() tail trip the firmware "THIntr:%x"
     * assert when it switches to one of them (observed udf#0 at
     * 0x118db2 right after the first honest ring, r6 = a TCB).
     * Mode 1 keeps the old surgery (it has no honest door there).
     */
    if (ww_mode == 2) {
        return;
    }
    /* structural sanity: the TCB table must be live */
    cpu_physical_memory_read(0x200840d4, &tbl, 4);
    cpu_physical_memory_read(0x200840d8, &n_tcb, 4);
    if (!(tbl >= 0x20000000 && tbl < 0x20100000 &&
          n_tcb > 0 && n_tcb <= 512)) {
        return;
    }
    cpu_physical_memory_read(0x2001d388, &cur, 4);

    /*
     * (A) channel-cell scan: wake whatever the cells name.  Skipped
     * while the Q0SYNTH post window is open: the higher-priority
     * workers would be re-made-ready every tick and STRICT priority
     * scheduling starves the prio-25 "rtk_ep_work" supervisor (the
     * message consumer) forever.  Let the churn drain so the
     * scheduler falls through to 25.
     */
    /*
     * (A) channel-cell scan with per-cell exponential backoff
     * (v1.0-cs).  Waking a worker that immediately re-parks proves
     * nothing new and — under strict priority scheduling — starves
     * every lower-priority task forever (the prio-25 "rtk_ep_work"
     * supervisor never runs, its queue[0] flag stays set, the whole
     * event pipeline freezes at the back of the runqueue).  A cell
     * that re-parks after a wake is skipped for a doubling number
     * of ticks (1->64), so the ready set drains between wake waves
     * and the scheduler falls through to the consumers.  Real
     * events wake their targets through the firmware's own signal
     * path regardless.
     */
    {
        static uint32_t wb_hold[19];
        static uint8_t wb_backoff[19];

        for (i = 0; i < 19; i++) {
            uint32_t v = 0;

            if (wb_hold[i]) {
                wb_hold[i]--;
                continue;
            }
            cpu_physical_memory_read(0x20026360 + i * 4, &v, 4);
            if (v >= 4 && (v & 3) == 0 && n1_umac_tcb_wake(v, cur) >= 0) {
                woken++;
                /* it re-parked before the next tick: back off */
                if (wb_backoff[i] < 6) {
                    wb_backoff[i]++;
                }
                wb_hold[i] = 1u << wb_backoff[i];
            } else {
                /* cell empty or task stayed runnable: reset backoff */
                wb_backoff[i] = 0;
            }
        }
    }
    /*
     * (A2) v1.0-cr Q0SYNTH supervisor wake: after the emulator (in
     * its doorbell-ISR producer role) posts the ACIPC message and
     * sets the queue[0] flag, the parked "rtk_ep_work" supervisor
     * (wait cell 0x2009c9f8, outside the 19-cell worker table) is
     * woken through the same exact-firmware make_ready + PendSV
     * path as the workers.
     */

    if (n1_q0synth_trace > 0) {
        uint32_t tcb = 0, sp = 0, w[4] = { 0, 0, 0, 0 };
        uint8_t st = 0xff, pr = 0;

        cpu_physical_memory_read(0x2009c9f8, &tcb, 4);
        if (tcb >= 0x20000000 && tcb < 0x20100000) {
            cpu_physical_memory_read(tcb + 0x14, &pr, 1);
            cpu_physical_memory_read(tcb + 0x16, &st, 1);
            cpu_physical_memory_read(tcb + 0x28, &sp, 4);
            if (sp >= 0x20000000 && sp < 0x20100000) {
                cpu_physical_memory_read(sp + 0x1c, &w[0], 4);
                cpu_physical_memory_read(sp + 0x20, &w[1], 4);
                cpu_physical_memory_read(sp + 0x24, &w[2], 4);
                cpu_physical_memory_read(sp + 0x28, &w[3], 4);
            }
            qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH sup-trace"
                          " tcb=0x%x prio=%u state=%u sp=0x%x"
                          " [+1c..+28]=%08x %08x %08x %08x"
                          " pc=0x%x v7m.excp=%d halted=%d"
                          " irqs=0x%x\n",
                          tcb, pr, st, sp, w[0], w[1], w[2], w[3],
                          cpu->env.regs[15],
                          cpu->env.v7m.exception, CPU(cpu)->halted,
                          (unsigned)CPU(cpu)->interrupt_request);
            /*
             * v1.0-cu hypothesis (c): on RE-PARK map the FULL wait
             * chain — every wait cell holding this TCB (worker table
             * 0x20026360.., RTK endpoint zone 0x2009c8xx-0x2009ca10),
             * the TCB wait-link (+0xc), and the stacked frame's
             * park-site return addresses (scan [sp-0x10..sp+0x30]
             * for thumb code pointers).
             */
            /*
             * v1.0-cz: the waiter-object dump — the parked frame's
             * r4 (0x20037450) is the wait-loop's object; +4 is the
             * snapshot/epoch cell its re-test reads.  Dump the
             * whole object every trace tick so park/wake/re-park
             * deltas across a doorbell are visible.
             */
            {
                uint32_t wo[16];
                int wi;
                uint32_t wobj = 0x20037450;

                cpu_physical_memory_read(wobj, wo, sizeof(wo));
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH waitobj"
                              " @0x20037450 (st=%u):", st);
                for (wi = 0; wi < 16; wi++) {
                    qemu_log_mask(LOG_UNIMP, " %08x", wo[wi]);
                }
                qemu_log_mask(LOG_UNIMP, "\n");
                /*
                 * v1.0-df: the lock structs (static folds):
                 * 0x2009c96c (resolver 0x17afe0 + scheduler
                 * 0x17a700, lock cell +0x20 = 0x2009c98c) and
                 * 0x2001d4ce (0x17fda0 site, lock +0x14 =
                 * 0x2001d4e2); plus waiter2's second wait cell
                 * 0x2009ca04 and the RTK cell region.
                 */
                {
                    uint32_t lk[12];
                    static uint32_t lk_last[3];
                    uint32_t sig;

                    cpu_physical_memory_read(0x2009c96c, lk,
                                             sizeof(lk));
                    sig = lk[8] ^ lk[9] ^ lk[10] ^ lk[11];
                    if (sig != lk_last[0]) {
                        lk_last[0] = sig;
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                      " lockstruct 0x2009c96c:");
                        for (wi = 0; wi < 12; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x",
                                          lk[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    cpu_physical_memory_read(0x2001d4ce, lk,
                                             sizeof(lk));
                    sig = lk[4] ^ lk[5] ^ lk[6] ^ lk[7];
                    if (sig != lk_last[1]) {
                        lk_last[1] = sig;
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                      " lockstruct 0x2001d4ce:");
                        for (wi = 0; wi < 12; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x",
                                          lk[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    cpu_physical_memory_read(0x2009c9f0, lk,
                                             sizeof(lk));
                    sig = lk[0] ^ lk[4] ^ lk[5];
                    if (sig != lk_last[2]) {
                        lk_last[2] = sig;
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                      " rtkcells 0x2009c9f0:");
                        for (wi = 0; wi < 12; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x",
                                          lk[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                }
            }
            if (st == 3) {
                int ci;
                uint32_t link = 0;

                cpu_physical_memory_read(tcb + 0xc, &link, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH re-park"
                              " map: wait-link(+0xc)=0x%x cells:",
                              link);
                for (ci = 0; ci < 19; ci++) {
                    uint32_t v = 0;

                    cpu_physical_memory_read(0x20026360 + ci * 4,
                                             &v, 4);
                    if (v == tcb) {
                        qemu_log_mask(LOG_UNIMP, " W%d@0x%x",
                                      ci, 0x20026360 + ci * 4);
                    }
                }
                for (ci = 0; ci < 16; ci++) {
                    uint32_t v = 0;

                    cpu_physical_memory_read(0x2009c8c0 + ci * 4,
                                             &v, 4);
                    if (v == tcb) {
                        qemu_log_mask(LOG_UNIMP, " R@0x%x",
                                      0x2009c8c0 + ci * 4);
                    }
                }
                if (0x2009c9f8 != 0 && tcb ==
                    (cpu_physical_memory_read(0x2009c9f8, &sp, 4),
                     sp)) {
                    qemu_log_mask(LOG_UNIMP, " Q0@0x2009c9f8");
                }
                if (sp >= 0x20000000 && sp < 0x20100000) {
                    uint32_t fw[0x40];
                    int fi;

                    cpu_physical_memory_read(sp - 0x10, fw,
                                             sizeof(fw));
                    qemu_log_mask(LOG_UNIMP, " deep[sp-10..+ec]:");
                    for (fi = 0; fi < 0x40; fi++) {
                        qemu_log_mask(LOG_UNIMP, " %08x", fw[fi]);
                    }
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
                /* second-waiter identity (chained behind us) */
                {
                    uint32_t w2 = 0;

                    cpu_physical_memory_read(tcb + 0xc, &w2, 4);
                    if (w2 >= 0x20000000 && w2 < 0x20100000) {
                        uint32_t wv[8];
                        int wi;

                        cpu_physical_memory_read(w2, wv,
                                                 sizeof(wv));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                      " waiter2 TCB 0x%x:", w2);
                        for (wi = 0; wi < 8; wi++) {
                            qemu_log_mask(LOG_UNIMP, " %08x",
                                          wv[wi]);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                }
                qemu_log_mask(LOG_UNIMP, "\n");
                {
                    uint32_t wc[16];
                    int wi;

                    cpu_physical_memory_read(0x40004100, wc,
                                             sizeof(wc));
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH"
                                  " window0 [0x40004100..]:");
                    for (wi = 0; wi < 16; wi++) {
                        qemu_log_mask(LOG_UNIMP, " %08x", wc[wi]);
                    }
                    qemu_log_mask(LOG_UNIMP, " hostch_pending=0x%x"
                                  " qflag=0x%x\n",
                                  s->hostchan_pending,
                                  (cpu_physical_memory_read(
                                      0x200378b4, &wc[0], 4),
                                   wc[0]));
                }
            }
        }
        n1_q0synth_trace--;
    }
    /*
     * (A3) v1.0-cr: MemManage origin watch.  The honest boot's
     * terminus is the RTK_exit panic-halt with v7m.exception=4
     * (MemManage active).  Poll CFSR/MMFAR/HFSR through the CPU's
     * own address space and log the FIRST fault with a valid
     * MMFAR (faulting data address) together with the pc — the
     * single datum the follow-up needs to fix the panic.
     */
    {
        static int a3_mode = -1, a3_logged;

        if (a3_mode < 0) {
            const char *ae = getenv("N1_Q0SYNTH");

            a3_mode = (ae && strtoul(ae, NULL, 0)) ? 1 : 0;
        }
        if (a3_mode && !a3_logged) {
            MemTxAttrs attrs = {};
            uint32_t cfsr = 0, mmfar = 0, hfsr = 0;

            attrs.secure = cpu->env.v7m.secure;
            address_space_read(cpu_get_address_space(CPU(cpu), 0),
                               0xe000ed28, attrs, &cfsr, 4);
            address_space_read(cpu_get_address_space(CPU(cpu), 0),
                               0xe000ed34, attrs, &mmfar, 4);
            address_space_read(cpu_get_address_space(CPU(cpu), 0),
                               0xe000ed2c, attrs, &hfsr, 4);
            if ((cfsr & 0x80) || (hfsr & 0x40000000) ||
                cpu->env.v7m.exception == 4) {
                a3_logged = 1;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH FAULT-WATCH"
                              " CFSR=0x%08x MMFAR=0x%08x HFSR=0x%08x"
                              " pc=0x%x excp=%d primask=%u\n",
                              cfsr, mmfar, hfsr, cpu->env.regs[15],
                              cpu->env.v7m.exception,
                              cpu->env.v7m.primask[0]);
            }
        }
    }
    /* (B) kickstart (N1_WORKER_KICK=1): wake every blocked TCB in
     * the table — force-wakes timer-parked threads too, which can
     * leave stale timer nodes behind (the recipe's step B; channel
     * cells already cover the workers, so default off) */
    if (ww_kick) {
        for (i = 0; i < n_tcb; i++) {
            uint32_t tcb = 0;

            cpu_physical_memory_read(tbl + 4 * i, &tcb, 4);
            if (n1_umac_tcb_wake(tcb, cur) >= 0) {
                woken++;
            }
        }
    }

    if (woken > 0) {
        uint8_t one = 1;
        uint32_t icrs = 0x10000000;
        MemTxAttrs attrs = {};

        /* (C) switch-pending byte (schedule 0x17a9bc) */
        cpu_physical_memory_write(0x2009c970, &one, 1);
        /* (D) ICSR := PENDSVSET through the CPU's own AS (the NVIC
         * is in the armv7m container, invisible to the system AS) */
        attrs.secure = cpu->env.v7m.secure;
        address_space_write(cpu_get_address_space(CPU(cpu), 0),
                            0xe000ed04, attrs, &icrs, 4);
        /*
         * (E) v1.0-cr: the honest wake.  The UMAC firmware parks the
         * core in the wfi-halt helper 0x118d2c (wfi; b .-2) with
         * PRIMASK=1 once every task is blocked — PendSV can never
         * fire there, so the (C)+(D) protocol alone deadlocks: the
         * woken TCB sits READY in its runqueue forever (observed:
         * supervisor state=0 for 10+ ticks, never scheduled).  On
         * real hardware the ACIPC doorbell arrives as an FIQ (M-
         * profile NMI — not maskable by PRIMASK) whose vector
         * (0x16f839, generic trampoline) runs the firmware's own
         * scheduler 0x178a58 and exception-returns straight into
         * the newly ready task.  Pend the NMI through the NVIC —
         * exactly the doorbell semantics, firmware code does the
         * switch.  Only while the Q0SYNTH producer is armed.
         */
        if (n1_q0synth_nmi && cpu->env.nvic) {
            static int n1_nmi_logs;

            armv7m_nvic_set_pending(cpu->env.nvic, ARMV7M_EXCP_NMI,
                                    cpu->env.v7m.secure);
            if (n1_nmi_logs++ < 5) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH NMI pend"
                              " #%d (nvic=%p halted=%d"
                              " irqs=0x%x)\n", n1_nmi_logs,
                              cpu->env.nvic, CPU(cpu)->halted,
                              (unsigned)CPU(cpu)->interrupt_request);
            }
        } else if (n1_q0synth_nmi) {
            static int n1_nmi_null;

            if (n1_nmi_null++ < 3) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: Q0SYNTH NMI pend"
                              " SKIPPED: env->nvic == NULL!\n");
            }
        }
    }
    /*
     * (E2) doorbell re-fire: while any task sits READY and the core
     * is parked (wfi-halted, or pinned in a spin — both park with
     * PRIMASK=1 so the firmware can only be re-entered through an
     * NMI), keep the doorbell pending — a hardware interrupt
     * controller would do exactly this while work is outstanding.
     * Stable-PC heuristic: the same 0x100 window two ticks in a
     * row = pinned.
     */
    if (n1_q0synth_nmi && n1_q0synth_phase >= 1 && cpu->env.nvic) {
        static uint32_t e2_last_pc = 0xffffffff;
        static int e2_stable;
        uint32_t bm = 0, pcv = cpu->env.regs[15];

        cpu_physical_memory_read(0x2009c854, &bm, 4);
        if (pcv >> 8 == e2_last_pc >> 8) {
            e2_stable++;
        } else {
            e2_stable = 0;
            e2_last_pc = pcv;
        }
        if (bm && e2_stable >= 2) {
            armv7m_nvic_set_pending(cpu->env.nvic, ARMV7M_EXCP_NMI,
                                    cpu->env.v7m.secure);
        }
    }

    /* evidence log: woken count, bitmap, ready count */
    {
        uint64_t now = qemu_clock_get_ms(n1_harness_clock());

        if (woken || now - ww_last_log >= 2000) {
            ww_last_log = now;
            cpu_physical_memory_read(0x2009c854, &bitmap, 4);
            cpu_physical_memory_read(0x2009c858, &rc, 4);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: WORKER-WAKE t=%llums"
                          " pc=0x%x halt=%d woken=%d cur=0x%x"
                          " bitmap=0x%08x ready=%u ntcb=%u\n",
                          (unsigned long long)now, pc,
                          (int)CPU(cpu)->halted, woken, cur, bitmap,
                          rc, n_tcb);
        }
    }
}

/*
 * v1.0-dj: dump the RTK service registry.  Root cell
 * 0x2001dcb0 -> {u32 class-count, u32 **buckets}; bucket (0x28 B):
 * +0x00 provider obj, +0x08 entries base (stride 0x34),
 * +0x0c u16 id->slot index (id<14 -> id, id>=32 -> id-18),
 * +0x18 max id, +0x1c flags (bit0 = class active); entry:
 * +0x04 client handler, +0x08 client data, +0x14 msg queue,
 * +0x30 flags (bit0 = READY).  Also dumps the WRKT object
 * 0x200839a0 (DSLL8 mgr +0xc8, 12-byte header then 4-byte list records).
 */
static void n1_svc_registry_dump(const char *tag, uint32_t pc,
                                 uint32_t r0)
{
    static const uint32_t want_ids[] = { 1, 0x20, 0x21, 0x22 };
    uint32_t regroot = 0, cnt = 0, bktarr = 0;
    int c, i;

    cpu_physical_memory_read(0x2001dcb0, &regroot, 4);
    qemu_log_mask(LOG_UNIMP,
                  "n1-wifi: SVCDUMP %s pc=0x%x r0=0x%x regroot=0x%x\n",
                  tag, pc, r0, regroot);
    if (regroot < 0x20000000 || regroot >= 0x20080000) {
        return;
    }
    cpu_physical_memory_read(regroot, &cnt, 4);
    cpu_physical_memory_read(regroot + 4, &bktarr, 4);
    qemu_log_mask(LOG_UNIMP, "  classes=%u buckets@0x%x\n", cnt, bktarr);
    if (bktarr < 0x20000000 || bktarr >= 0x20080000 || cnt > 8) {
        goto wrkt;
    }
    for (c = 0; c < (int)cnt; c++) {
        uint32_t bkt = 0, ent = 0, prov = 0, flags = 0, maxid = 0;

        cpu_physical_memory_read(bktarr + c * 4, &bkt, 4);
        if (bkt < 0x20000000 || bkt >= 0x20080000) {
            continue;
        }
        cpu_physical_memory_read(bkt, &prov, 4);
        cpu_physical_memory_read(bkt + 8, &ent, 4);
        cpu_physical_memory_read(bkt + 0x1c, &flags, 4);
        cpu_physical_memory_read(bkt + 0x18, &maxid, 4);
        qemu_log_mask(LOG_UNIMP,
                      "  class %d: bkt=0x%x prov=0x%x entries=0x%x"
                      " maxid=%u flags=0x%08x\n",
                      c, bkt, prov, ent, maxid, flags);
        if (!ent || c > 1) {
            continue;
        }
        {
            uint8_t raw[0x30];
            int k, n = 0;
            char hexbuf[3 * 0x30 + 1];

            cpu_physical_memory_read(bkt, raw, 0x30);
            for (k = 0; k < 0x30; k++) {
                n += snprintf(hexbuf + n, sizeof(hexbuf) - n,
                              "%02x", raw[k]);
            }
            qemu_log_mask(LOG_UNIMP, "    bkt raw: %s\n", hexbuf);
        }
        for (i = 0; i < 4; i++) {
            uint32_t id = want_ids[i];
            uint32_t idx = id < 14 ? id : id - 18;
            uint32_t tabp = 0;
            uint16_t te = 0;
            uint32_t e, fl = 0, h4 = 0, d8 = 0, q14 = 0;

            cpu_physical_memory_read(bkt + 0xc, &tabp, 4);
            if (tabp < 0x20000000 || tabp >= 0x20080000) {
                continue;
            }
            cpu_physical_memory_read(tabp + idx * 2, &te, 2);
            if (!(te & 1)) {
                qemu_log_mask(LOG_UNIMP, "    id 0x%x: no slot\n", id);
                continue;
            }
            e = ent + (te >> 1) * 0x34;
            cpu_physical_memory_read(e + 0x30, &fl, 4);
            cpu_physical_memory_read(e + 4, &h4, 4);
            cpu_physical_memory_read(e + 8, &d8, 4);
            cpu_physical_memory_read(e + 0x14, &q14, 4);
            qemu_log_mask(LOG_UNIMP,
                          "    id 0x%x: entry=0x%x ready=%u"
                          " handler=0x%x data=0x%x queue=0x%x\n",
                          id, e, fl & 1, h4, d8, q14);
        }
    }
wrkt:
    {
        uint8_t alive = 0, heads[4], lists[16];
        uint16_t cnts[4];

        cpu_physical_memory_read(0x200839a0, &alive, 1);
        cpu_physical_memory_read(0x200839a0 + 0xd4, lists, sizeof(lists));
        for (i = 0; i < 4; i++) {
            heads[i] = lists[i * 4];
            cnts[i] = lduw_le_p(lists + i * 4 + 2);
        }
        qemu_log_mask(LOG_UNIMP,
                      "  WRKT alive=%u heads=%u/%u/%u/%u cnts=%u/%u/%u/%u"
                      "\n", alive, heads[0], heads[1], heads[2], heads[3],
                      cnts[0], cnts[1], cnts[2], cnts[3]);
    }
}

/* v1.0-dz: the timer-guessing v1.0-dy engine was removed — the GDMA
 * engine is now hw/misc/n1-gdma.c (MMIO ctrl blocks 0x43c00000/
 * 0x43c04000; publication = the driver's door store, no timers). */

/*
 * Seven neighbors announce InitDone and IpcInitDone via UMAC's published
 * RX ring pairs (records 12 + channel in **0x2001d570). The guest handles
 * IRQ 34 and updates both masks at *(0x2001d540) + 0x6d/0x6e.
 * Dedicated device models process the outbound queues and return credits.
 */
static QEMUTimer *peer_timer;
static void n1_ipc_peer_tick(void *opaque);

static void n1_ipc_peer_timer_arm(N1WifiMachineState *s)
{
    if (!peer_timer) {
        peer_timer = timer_new_ms(QEMU_CLOCK_REALTIME, n1_ipc_peer_tick, s);
        info_report("n1-wifi: IPC-PEER fast timer armed (50 ms)");
    }
    timer_mod(peer_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 50);
}

/* The host and the startup peer share the same RX queues and sequence
 * numbers. Only the peer owns the write cursor. Publish data before the
 * cursor and assert the UIC latch last (one kick per batch). */
static uint32_t n1_peer_word(uint32_t addr)
{
    uint32_t le;

    cpu_physical_memory_read(addr, &le, sizeof(le));
    return le32_to_cpu(le);
}

static const int n1_peer_channel[] = { 1, 0, 4, 5, 6, -1, 2, 3 };
static const uint32_t n1_peer_latch[] = {
    0x40, 0x100, 0x4, 0x10, 0x1000, 0x4000, 0x400
};

static uint32_t n1_peer_enqueue(uint32_t cells, unsigned cpu, uint8_t type,
                                uint32_t header, const uint8_t *payload,
                                size_t len)
{
    static uint8_t seqs[8];
    uint8_t message[8 + 256] = { type };
    uint32_t bytes = 8 + len;
    uint32_t cell, ctrl, base, wr, rd, size, off, first, next;
    int ch;

    if (len > 256 || (len & 3) || (!payload && len) ||
        cpu >= ARRAY_SIZE(n1_peer_channel) || n1_peer_channel[cpu] < 0 ||
        cells < 0x20000000 || cells > 0x20100000 - 24 * 0x24) {
        return 0;
    }
    ch = n1_peer_channel[cpu];
    cell = cells + (12 + ch) * 0x24;
    ctrl = n1_peer_word(cell);
    base = n1_peer_word(cell + 8);
    if (ctrl < 0x20000000 || ctrl > 0x20100000 - 16 ||
        base < 0x20000000 || base >= 0x20100000) {
        return 0;
    }
    size = n1_peer_word(ctrl + 8);
    wr = n1_peer_word(ctrl);
    rd = n1_peer_word(ctrl + 4);
    if (size < bytes || size > 0x20100000 - base ||
        (size & (size - 1)) || n1_peer_word(ctrl + 12) != size - 1 ||
        wr - rd > size - bytes) {
        return 0;
    }
    message[1] = seqs[cpu]++;
    /* Both MO and power-management RPCs use schedule 1. The reply
     * echoes the transaction header with its response bit set and
     * accounts for its words on the same lane. */
    unsigned flags = header ? 0x9000 : 0;
    stw_le_p(message + 2, len | flags);
    stl_le_p(message + 4, header);
    if (len) {
        memcpy(message + 8, payload, len);
    }
    off = wr & (size - 1);
    first = MIN(bytes, size - off);
    cpu_physical_memory_write(base + off, message, first);
    if (first < bytes) {
        cpu_physical_memory_write(base, message + first, bytes - first);
    }
    wr += bytes;
    next = cpu_to_le32(wr);
    cpu_physical_memory_write(ctrl, &next, sizeof(next));
    qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER cpu%u ch%d type=0x%02x"
                  " seq=%u slot=0x%08x widx->0x%x len=%zu hdr=%08x\n",
                  cpu, ch, type, message[1], base + off, wr, len, header);
    return n1_peer_latch[ch];
}

static bool n1_peer_kick(uint32_t bits)
{
    if (!bits) {
        return false;
    }
    uint32_t le = cpu_to_le32(bits);

    /* UIC event registers are write-one-to-set. */
    cpu_physical_memory_write(0x40000170, &le, sizeof(le));
    qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER kick latch |= 0x%x"
                  " (exception 50)\n", bits);
    return true;
}

/* IPC_ConvertToChannels (0x121d34, mapping table 0x18224c) assigns
 * consecutive event bits to packet and credit notifications. */
void n1_ipc_peer_credit(unsigned cpu)
{
    if (cpu < ARRAY_SIZE(n1_peer_channel) && n1_peer_channel[cpu] >= 0) {
        n1_peer_kick(n1_peer_latch[n1_peer_channel[cpu]] << 1);
    }
}

bool n1_ipc_peer_send_msg(unsigned cpu, uint8_t type, uint32_t header,
                          const uint8_t *payload, size_t len)
{
    uint32_t head = n1_peer_word(0x2001d570);

    if (head < 0x20000000 || head > 0x20100000 - 4) {
        return false;
    }
    return n1_peer_kick(n1_peer_enqueue(n1_peer_word(head), cpu, type,
                                        header, payload, len));
}

bool n1_ipc_peer_send(unsigned cpu, uint8_t type)
{
    static const uint8_t zero[4];
    return n1_ipc_peer_send_msg(cpu, type, 0, zero, sizeof(zero));
}

void n1_ipc_peer_dma_done(void)
{
    n1_datapath_poll();
    if (getenv("N1_LMAC")) {
        n1_lmac_poll();
        n1_scan_poll();
    }
}

static void n1_ipc_peer_tick(void *opaque)
{
    N1WifiMachineState *s = opaque;
    static int peer_state = -1;        /* -1 = uninit, 0 wait, 1 connect,
                                        * 2 ready, 3/4 wait, 5 active, 9 off */
    static uint32_t p_cells;
    uint32_t g = 0, stage = 0, exp = 0, cm = 0, rm = 0;
    static const int c2p[8] = { 1, 0, 4, 5, 6, 12, 2, 3 };
    uint8_t b4[4];
    int c;

    if (peer_state < 0) {
        peer_state = getenv("N1_IPC_PEER") ? 0 : 9;
        if (peer_state == 0) {
            info_report("n1-wifi: N1_IPC_PEER armed (honest peer;"
                        " N1_CONNECT ignored)\n");
        }
    }
    if (peer_state >= 9) {
        return;
    }
    n1_ipc_peer_timer_arm(s);       /* keep the 50 ms pace going */

    cpu_physical_memory_read(0x2001d540u, b4, 4);
    g = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
    if (!(g >= 0x20000000u && g < 0x28000000u)) {
        return;
    }
    cpu_physical_memory_read(g + 0x6cu, b4, 4);
    exp = b4[0];
    cm = b4[1];
    rm = b4[2];
    stage = b4[3];
    if (peer_state == 0) {
        static unsigned probe_logs;

        if (exp == 0) {
            /* the expected mask is written by main between the 0x3f
             * and 0x38 markers (the stage byte is NOT monotonic in
             * value — 0x19/0x1c/0x30 follow 0x38 in execution order),
             * so exp != 0 is the only honest readiness gate. */
            if ((probe_logs++ % 20u) == 0) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER probe:"
                              " g=0x%08x stage=0x%02x exp=0x%02x"
                              " (waiting)\n", g, stage, exp);
            }
            return;                    /* mask not published yet */
        }
        cpu_physical_memory_read(0x2001d570u, b4, 4);
        {
            uint32_t h = b4[0] | (b4[1] << 8) | (b4[2] << 16) |
                         (b4[3] << 24);

            if (!(h >= 0x20000000u && h < 0x28000000u)) {
                if ((probe_logs++ % 20u) == 0) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER probe:"
                                  " head=0x%08x invalid (waiting)\n", h);
                }
                return;
            }
            cpu_physical_memory_read(h, b4, 4);
            p_cells = b4[0] | (b4[1] << 8) | (b4[2] << 16) |
                      (b4[3] << 24);
        }
        if (!(p_cells >= 0x20000000u && p_cells < 0x28000000u)) {
            if ((probe_logs++ % 20u) == 0) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER probe:"
                              " cells=0x%08x invalid (waiting)\n",
                              p_cells);
            }
            return;
        }
        peer_state = 1;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER cells=0x%08x"
                      " exp=0x%02x stage=0x%02x — sending connect\n",
                      p_cells, exp, stage);
    }

    /* One interrupt per batch. Send CPUs 2, 3 and 4 first because
     * their connect bits release the stage 0x19 wait. */
    if (peer_state == 1 || peer_state == 2) {
        /* {cpu -> channel bit}; order: 2,3,4 first, then 0,1,6,7 */
        static const int batch[8] = { 2, 3, 4, 0, 1, 6, 7, -1 };
        /* per-cpu connect/ready types — LIVE table values (the runtime
         * tables are shifted by one vs the static image: cpu 0/1/4/6/7
         * [0]=0, [1]=InitDone, [2]=IpcInitDone -> 0x01/0x02; cpu 2/3
         * min 0xC0, [0]=InitDone -> 0xC0/0xC1) */
        static const uint8_t conn_type[8] = {
            0x01, 0x01, 0xc0, 0xc0, 0x01, 0, 0x01, 0x01
        };
        static const uint8_t rdy_type[8] = {
            0x02, 0x02, 0xc1, 0xc1, 0x02, 0, 0x02, 0x02
        };
        static uint8_t posted;
        uint8_t deferred = 0;
        uint8_t type;
        int bi;
        uint32_t kv = 0;

        for (bi = 0; bi < 8; bi++) {
            int peer = batch[bi];
            uint32_t latch;

            if (peer < 0) {
                break;
            }
            if (!((exp & ~posted) & (1u << peer))) {
                continue;
            }
            type = (peer_state == 1) ? conn_type[peer] : rdy_type[peer];
            latch = n1_peer_enqueue(p_cells, peer, type, 0,
                                    (const uint8_t[4]){ 0 }, 4);
            if (!latch) {
                deferred |= 1u << peer;
                continue;
            }
            posted |= 1u << peer;
            kv |= latch;
        }
        n1_peer_kick(kv);
        /* The mask is sometimes published before the ring pointers
         * and capacities. Never skip a failed enqueue or duplicate
         * an InitDone on a queue which already accepted this phase. */
        if (deferred) {
            timer_mod(peer_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 5);
            return;
        }
        posted = 0;
        peer_state = (peer_state == 1) ? 3 : 4;
        return;
    }

    /* state 3/4: wait for the firmware's own masks, then drain.  A
     * mask of 0xff means the firmware's parked-wait shortcut filled
     * it before our connects landed — proceed anyway (the messages
     * are still delivered; only the flood gate is lost). */
    if (peer_state == 3 && exp != 0 &&
        (cm == exp || (!s->unpatched && cm == 0xff))) {
        peer_state = 2;                /* all connects consumed: ready */
        qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER connect mask"
                      " complete (cm=0x%02x exp=0x%02x) — sending"
                      " ready\n", cm, exp);
        return;
    }
    if (peer_state == 4 && exp != 0 &&
        (rm == exp || (!s->unpatched && rm == 0xff))) {
        peer_state = 5;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER ready mask complete"
                      " (rm=0x%02x exp=0x%02x) — entering drain loop\n",
                      rm, exp);
        return;
    }
    n1_ipc_peer_dma_done();
    if (s->unpatched) {
        /* Credits belong to the device models. The old flat outbox
         * layout below is incompatible with the ring-pair protocol. */
        return;
    }
    if (peer_state >= 5) {
        /* continuous drain: consume the firmware's outbox rings
         * (cell +0 widx, +4 ridx, +8 ring; slots 12 bytes) */
        int drained = 0, ports = 0;

        for (c = 0; c < 8; c++) {
            uint32_t cell, ow = 0, orx = 0, oring = 0;
            unsigned n = 0;

            if (!(exp & (1u << c))) {
                continue;
            }
            if ((c == 4 || c == 6 || c == 7) && getenv("N1_LMAC")) {
                continue;
            }
            cell = p_cells + (uint32_t)c2p[c] * 0x24u;
            cpu_physical_memory_read(cell, b4, 4);
            ow = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            cpu_physical_memory_read(cell + 4u, b4, 4);
            orx = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            cpu_physical_memory_read(cell + 8u, b4, 4);
            oring = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            if (!(oring >= 0x20000000u && oring < 0x28000000u) ||
                ow == orx) {
                continue;
            }
            ports++;
            while (orx != ow && n < 64u) {
                uint8_t sl[12];
                static unsigned drain_logs;

                cpu_physical_memory_read(oring + orx, sl, 12);
                if (drain_logs < 24) {
                    drain_logs++;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER drain"
                                  " cpu%d port%d slot@0x%x"
                                  " %02x %02x %02x%02x %02x%02x%02x%02x\n",
                                  c, c2p[c], oring + orx, sl[0], sl[1],
                                  sl[2], sl[3], sl[4], sl[5], sl[6], sl[7]);
                }
                orx += 12u;
                n++;
            }
            if (n) {
                b4[0] = (uint8_t)orx;
                b4[1] = (uint8_t)(orx >> 8);
                b4[2] = (uint8_t)(orx >> 16);
                b4[3] = (uint8_t)(orx >> 24);
                cpu_physical_memory_write(cell + 4u, b4, 4);
                drained += (int)n;
            }
        }
        if (drained || ports) {
            /* observation: the queue chain and the open-request gate */
            uint32_t chain = 0, flag14 = 0, streg = 0, objp = 0, obj = 0;
            uint32_t cc = 0;

            cpu_physical_memory_read(0x2001d2f0u + 0x2cu, b4, 4);
            chain = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            cpu_physical_memory_read(0x2001d2f0u + 0x14u, b4, 4);
            flag14 = b4[0] | (b4[1] << 8) | (b4[2] << 16) |
                     (b4[3] << 24);
            cpu_physical_memory_read(0x4b39000cu, b4, 4);
            streg = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            cpu_physical_memory_read(0x2001d274u, b4, 4);
            objp = b4[0] | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24);
            if (objp >= 0x20000000u && objp < 0x28000000u) {
                cpu_physical_memory_read(objp + 0xccu, b4, 4);
                cc = b4[0] | (b4[1] << 8) | (b4[2] << 16) |
                     (b4[3] << 24);
                cpu_physical_memory_read(objp, b4, 4);
                obj = b4[0] | (b4[1] << 8) | (b4[2] << 16) |
                      (b4[3] << 24);
            }
            qemu_log_mask(LOG_UNIMP, "n1-wifi: IPC-PEER drain: ports=%d"
                          " slots=%d chain=0x%08x done-flag=%u"
                          " state-reg=%u obj=0x%08x +cc=%u\n",
                          ports, drained, chain, flag14, streg, obj, cc);
        }
    }
}

/* Check the guest's executable ranges against the input files at reset
 * and on reaching boot-complete. Use FWSG's executable bit, not a guessed
 * text window. The CCPU flat image in this build has one __TEXT segment.
 * Device RAM, loader parameters and the synthesized mask ROM are separate. */
static bool n1_image_matches(hwaddr addr, const uint8_t *image, size_t len)
{
    uint8_t chunk[4096];

    while (len) {
        size_t n = MIN(len, sizeof(chunk));

        if (address_space_read(&address_space_memory, addr,
                               MEMTXATTRS_UNSPECIFIED, chunk, n) != MEMTX_OK) {
            return false;
        }
        if (memcmp(image, chunk, n)) {
            for (size_t j = 0; j < n; j++) {
                if (image[j] != chunk[j]) {
                    qemu_log_mask(LOG_UNIMP,
                                  "n1-image: mismatch at 0x%" HWADDR_PRIx
                                  " expected=%02x got=%02x\n",
                                  addr + j, image[j], chunk[j]);
                    break;
                }
            }
            return false;
        }
        image += n;
        addr += n;
        len -= n;
    }
    return true;
}

static void n1_verify_code(N1WifiMachineState *s, const char *phase)
{
    size_t len, rlen;
    const uint8_t *fw = g_bytes_get_data(s->aciw_image, &len);
    const uint8_t *rk = g_bytes_get_data(s->rkos_image, &rlen);
    const uint8_t *footer;
    uint32_t table, n, segments = 0;
    size_t total = 0;
    const size_t rtext = 0xa1718;

    if (len < 32 || rlen < rtext || memcmp(fw + len - 32, "fwsg", 4)) {
        goto failed;
    }
    footer = fw + len - 32;
    table = ldl_le_p(footer + 8);
    n = ldl_le_p(footer + 12);
    if (table > len - 32 || n > (len - 32 - table) / 32) {
        goto failed;
    }
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *d = fw + table + i * 32;
        uint64_t va = ldq_le_p(d);
        uint32_t off = ldl_le_p(d + 8);
        uint32_t sz = ldl_le_p(d + 12);

        if (!(ldl_le_p(d + 20) & 4) || !sz) {
            continue;
        }
        if (off > len || sz > len - off || va < 0x100000 ||
            va >= 0x600000 || sz > 0x600000 - va ||
            !n1_image_matches(va, fw + off, sz)) {
            goto failed;
        }
        segments++;
        total += sz;
    }
    /* CCPU writes the SLID field in its own embedded boot metadata via
     * the byte loop at 0x10009b0. Validate that value explicitly, as
     * well as the bytes on both sides. At reset the entire file-backed
     * text segment must match including the unmodified SLID. */
    if (strcmp(phase, "reset") != 0 &&
        ldl_le_p(rk + 0x9855c) == 0x534c4944) {
        uint64_t slid = cpu_to_le64(0x10000);
        if (!n1_image_matches(0x1000000, rk, 0x98564) ||
            !n1_image_matches(0x1098564, (uint8_t *)&slid, sizeof(slid)) ||
            !n1_image_matches(0x109856c, rk + 0x9856c, rtext - 0x9856c)) {
            goto failed;
        }
        qemu_log_mask(LOG_UNIMP, "n1-image: guest SLID=0x10000 verified\n");
    } else if (!n1_image_matches(0x1000000, rk, rtext)) {
        goto failed;
    }
    if (!segments) {
        goto failed;
    }
    if (!strcmp(phase, "reset")) {
        if (!n1_image_matches(0x1000000, rk, rlen)) {
            goto failed;
        }
        qemu_log_mask(LOG_UNIMP, "n1-image: rkos.flat %zu bytes matched\n",
                      rlen);
    }
    qemu_log_mask(LOG_UNIMP, "n1-image: %s aciw=%u segments %zu bytes "
                  "rkos.text=%zu bytes matched\n", phase, segments, total, rtext);
    return;

failed:
    error_report("n1-image: %s code verification failed", phase);
    exit(EXIT_FAILURE);
}

static void n1_verify_reset(void *opaque)
{
    N1WifiMachineState *s = opaque;

    s->verified_boot = false;
    n1_verify_code(s, "reset");
}

static void n1_wifi_progress(void *opaque)
{
    N1WifiMachineState *s = opaque;
    ARMCPU *cpu = ARM_CPU(first_cpu);

    if (getenv("N1_SVCTRACE") && !n1_svct_timer) {
        n1_svct_timer = timer_new_ns(QEMU_CLOCK_REALTIME,
                                     n1_svctrace_tick, s);
        timer_mod(n1_svct_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 300000);
        info_report("n1-wifi: N1_SVCTRACE micro-timer armed");
    }

    /*
     * v1.0-cg: synthesised-ROM per-entry call counters.  The ROM's own
     * code increments them at 0x443f08+4*idx ONLY while the enable
     * cell at 0x443f00 is non-zero (N1_ROM_STATS=1 pokes it at init —
     * off by default so the synth ROM is side-effect-free where the
     * old stub page was).  Dumped every 5 s and once at park.
     */
    {
        static uint64_t rom_last;
        static uint32_t rom_prev[60];
        static bool rom_at_park, rom_on;
        uint64_t now = qemu_clock_get_ms(n1_harness_clock());
        bool parked_now = cpu && cpu->env.regs[15] == 0x118d2e;
        bool first = rom_last == 0;

        if (!rom_on) {
            const char *re = getenv("N1_ROM_STATS");

            rom_on = true;
            if (re && strtoul(re, NULL, 0)) {
                uint32_t one = 1;

                cpu_physical_memory_write(0x443f00, &one, 4);
                info_report("n1-wifi: ROM stats armed (0x443f00=1,"
                            " counters 0x443f08+)");
            }
        }
        /*
         * v1.0-cm: task-wait dump (N1_TASKDUMP=1): for every TCB in
         * the firmware's table report prio/state and the SAVED pc/lr
         * from its stacked exception frame ([saved_sp]..+0x1c,
         * AAPCS: r0,r1,r2,r3,r12,lr,pc,xpsr) — i.e. exactly where
         * each thread waits.
         */
        {
            static uint64_t td_last;
            static int td_on = -1;

            if (td_on < 0) {
                const char *te = getenv("N1_TASKDUMP");

                td_on = te && strtoul(te, NULL, 0) ? 1 : 0;
            }
            if (cpu && td_on && now - td_last >= 5000) {
                uint32_t tbl = 0, n = 0;

                td_last = now;
                cpu_physical_memory_read(0x200840d4, &tbl, 4);
                cpu_physical_memory_read(0x200840d8, &n, 4);
                if (tbl >= 0x20000000 && tbl < 0x20100000 && n <= 64) {
                    int ti;

                    for (ti = 0; ti < n; ti++) {
                        uint32_t tcb = 0, sp = 0;
                        uint32_t lr = 0, pc = 0;
                        uint8_t prio = 0, st = 0;

                        cpu_physical_memory_read(tbl + 4 * ti, &tcb, 4);
                        if (tcb < 0x20000000 || tcb >= 0x20100000) {
                            continue;
                        }
                        cpu_physical_memory_read(tcb + 0x14, &prio, 1);
                        cpu_physical_memory_read(tcb + 0x16, &st, 1);
                        cpu_physical_memory_read(tcb + 0x28, &sp, 4);
                        lr = pc = 0;
                        if (sp >= 0x20000000 && sp < 0x20100000) {
                            cpu_physical_memory_read(sp + 0x14, &lr, 4);
                            cpu_physical_memory_read(sp + 0x18, &pc, 4);
                        }
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: TASK[%d]"
                                      " tcb=0x%x prio=%u state=%u"
                                      " waitpc=0x%x waitlr=0x%x\n",
                                      ti, tcb, prio, st, pc, lr);
                    }
                }
            }
        }
        /* v1.0-cg: guest SysTick state (through the CPU's own AS —
         * the NVIC is invisible to the system AS).  The RTOS tick is
         * what should wake parked workers; if CSR never shows
         * ENABLE|TICKINT the tick never starts. */
        {
            static uint64_t st_last;
            uint32_t csr = 0, rvr = 0, cvr = 0;
            MemTxAttrs attrs = {};

            if (cpu && now - st_last >= 2000) {
                st_last = now;
                attrs.secure = cpu->env.v7m.secure;
                address_space_read(cpu_get_address_space(CPU(cpu), 0),
                                   0xe000e010, attrs, &csr, 4);
                address_space_read(cpu_get_address_space(CPU(cpu), 0),
                                   0xe000e014, attrs, &rvr, 4);
                address_space_read(cpu_get_address_space(CPU(cpu), 0),
                                   0xe000e018, attrs, &cvr, 4);
                if (cpu->env.regs[15] >= 0x102a24 &&
                    cpu->env.regs[15] < 0x102a64) {
                    static uint32_t last_park_lr;
                    if (cpu->env.regs[14] != last_park_lr) {
                        last_park_lr = cpu->env.regs[14];
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: PARK-CALLER"
                                      " lr=0x%x\n", last_park_lr);
                    }
                }
                qemu_log_mask(LOG_UNIMP, "n1-wifi: SYSTICK csr=0x%08x"
                              " rvr=0x%08x cvr=0x%08x pc=0x%x lr=0x%x\n",
                              csr, rvr, cvr, cpu->env.regs[15],
                              cpu->env.regs[14]);
        {
            /* r10 (R4): the MSWP pool cells MSWP_Init fills */
            uint32_t b[3] = { 0, 0, 0 };

            uint32_t hv = 0;

            cpu_physical_memory_read(0x4b320688u, &hv, 4);
            cpu_physical_memory_read(0x20047760u, b, 12);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: MSWPPOOL base=%08x"
                          " tag=%08x alive=%08x hostcell=%08x\n",
                          b[0], b[1], b[2], hv);
        }
            }
        }
        if (now - rom_last >= 5000 || (parked_now && !rom_at_park) ||
            first) {
            extern const char *const n1_rom_names[60];
            extern const unsigned n1_rom_vas[60];
            uint32_t en = 0, cur[60];
            int i, any = 0;

            rom_last = now;
            rom_at_park = parked_now;
            cpu_physical_memory_read(0x443f00, &en, 4);
            if (en) {
                cpu_physical_memory_read(0x443f08, cur, sizeof(cur));
            } else {
                memset(cur, 0, sizeof(cur));
            }
            for (i = 0; i < 60; i++) {
                if (cur[i]) {
                    any = 1;
                    break;
                }
            }
            if (any) {
                GString *gs = g_string_new("n1-wifi: ROM-STATS");

                for (i = 0; i < 60; i++) {
                    if (cur[i] && (first || cur[i] != rom_prev[i])) {
                        g_string_append_printf(gs, " 0x%06x:%s=%u(+%u)",
                                               n1_rom_vas[i], n1_rom_names[i],
                                               cur[i], cur[i] - rom_prev[i]);
                    }
                    rom_prev[i] = cur[i];
                }
                qemu_log_mask(LOG_UNIMP, "%s\n", gs->str);
                g_string_free(gs, true);
            }
        }
    }

    if (cpu && cpu->env.regs[15] == 0x118d2e) {
        static bool parked;
        uint32_t st = 0, sc = 0;

        if (!parked) {
            uint32_t s = 0;
            uint8_t step = 0, flags[4];

            parked = true;
            cpu_physical_memory_read(0x200382d0, &st, 4);
            cpu_physical_memory_read(0x2001d540, &s, 4);
            if (s >= 0x20000000 && s < 0x20100000) {
                cpu_physical_memory_read(s + 0x6f, &step, 1);
                cpu_physical_memory_read(s + 0x20, flags, 4);
                sc = flags[0] | (flags[1] << 8) | (flags[2] << 16) |
                     (flags[3] << 24);
            }
            {
                uint32_t idp = 0, idv = 0;

                cpu_physical_memory_read(0x2001d5b8, &idp, 4);
                if (idp > 0x1000 && idp < 0x2100000) {
                    cpu_physical_memory_read(idp, &idv, 4);
                }
                qemu_log_mask(LOG_UNIMP, " plat cell 0x2001d5b8->0x%x"
                              " id=0x%x", idp, idv);
            }
            {
                uint64_t rfe = 0, rff = 0;

                cpu_physical_memory_read(0x10e4ff0, &rfe, 8);
                cpu_physical_memory_read(0x10e5000 - 16, &rff, 8);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: mirror rows 1fe="
                              "0x%llx 1ff=0x%llx\n",
                              (unsigned long long)rfe,
                              (unsigned long long)rff);
            }
            qemu_log_mask(LOG_UNIMP, "n1-wifi: CRASH PARK status=%u"
                          " step=0x%x flags=0x%x\n", st, step, sc);
        }
    }
        if (cpu) {
            static uint64_t last_crash_ms;
            uint32_t pc = cpu->env.regs[15];

            /*
             * v1.0-au: guest-call injector (N1_GCALL).  Once the UMAC
             * supervisor idles (stage 0x64, pc pinned at the wfi loop
             * 0x17aa1a) a call is forced by rewriting r0..r3, LR (to
             * the idle-loop re-entry at 0x17aa1e|1) and PC.  Format:
             *   N1_GCALL="va:r0:r1[:r2[:r3]][,va:r0:r1...]"
             * one call per progress tick while the CPU stays parked in
             * the supervisor loop.  TCG single-thread keeps the state
             * write atomic with respect to the vCPU.
             */
            {
                static struct {
                    uint32_t va, r0, r1, r2, r3;
                } gcall[16];
                static int gcall_n = -1, gcall_i;
                static int idle_hits;

                if (gcall_n < 0) {
                    const char *gs = getenv("N1_GCALL");

                    gcall_n = 0;
                    while (gs && *gs && gcall_n < 16) {
                        unsigned long v[5] = { 0, 0, 0, 0, 0 };
                        int nf = 0;

                        nf = sscanf(gs, "%li:%li:%li:%li:%li",
                                    &v[0], &v[1], &v[2], &v[3], &v[4]);
                        if (nf >= 2) {
                            gcall[gcall_n].va = v[0];
                            gcall[gcall_n].r0 = v[1];
                            gcall[gcall_n].r1 = v[2];
                            gcall[gcall_n].r2 = v[3];
                            gcall[gcall_n].r3 = v[4];
                            gcall_n++;
                        }
                        gs = strchr(gs, ',');
                        gs = gs ? gs + 1 : NULL;
                    }
                    if (gcall_n) {
                        info_report("n1-wifi duo: N1_GCALL %d calls armed",
                                    gcall_n);
                    }
                }
                if (gcall_n > 0) {
                    uint32_t obj = 0;
                    uint8_t stage = 0;

                    cpu_physical_memory_read(0x2001d540, &obj, 4);
                    if (obj >= 0x20000000 && obj < 0x20080000) {
                        cpu_physical_memory_read(obj + 0x6f, &stage, 1);
                    }
                    /*
                     * v1.0-ax: call from the
                     * supervisor-idle F1 window only - pc 0x14145c,
                     * THREAD mode (IPSR==0 via v7m.exception), the
                     * F1 return site in LR and the supervisor's
                     * deep stack.  PendSV/SVC instances of the same
                     * code run on the MSP top (~0x2000d8b8) and any
                     * assert there locks the CPU up.  Before the
                     * first call poke the shutdown-manager state
                     * ([0x2001dd48]=1 -> panics become an orderly
                     * wfi park instead of a lockup) and the test-
                     * mode gate TMC[0] @0x20044b80.
                     */
                    if (pc >= 0x14145c &&
                        pc <= 0x141466 &&
                        cpu->env.v7m.exception == 0 &&
                        cpu->env.regs[14] == 0x118ebb &&
                        cpu->env.regs[13] >= 0x2000cf00 &&
                        cpu->env.regs[13] <= 0x2000d100) {
                        /* arming stays strict (stage 0x64); the result
                         * dump below runs on any sighting so a call
                         * that advances the boot stage still reports */
                        if (stage == 0x64 && gcall_i < gcall_n &&
                            ++idle_hits >= 3) {
                            uint32_t lr = 0x118ecd;   /* F1 epilogue */
                            static bool poked;

                            if (!poked) {
                                uint8_t one = 1;

                                cpu_physical_memory_write(0x2001dd48,
                                                          &one, 1);
                                cpu_physical_memory_write(0x20044b80,
                                                          &one, 1);
                                poked = true;
                                /* psim waits are us-denominated;
                                 * v1.0-cp: N1_GCALL_NOTICK=1 keeps the
                                 * ms tick (us-tick parks the supervisor
                                 * away from the F1 window — needed only
                                 * for psim-wait calls) */
                                if (!getenv("N1_GCALL_NOTICK")) {
                                    n1_tick_fast = true;
                                }
                                /*
                                 * v1.0-az: N1_GPATCH="va:hexbytes,..."
                                 * runtime code patches applied once at
                                 * the first armed call (not at reset, so
                                 * the boot sees pristine firmware).
                                 * cpu_physical_memory_write goes through
                                 * the notdirty handler which invalidates
                                 * translated TBs (SMC-safe).
                                 */
                                {
                                    const char *gp = getenv("N1_GPATCH");

                                    while (gp && *gp) {
                                        uint64_t va;
                                        uint8_t gb[64];
                                        int gn = 0;

                                        if (sscanf(gp, "%li:%2hhx",
                                                   (long *)&va,
                                                   &gb[0]) != 2) {
                                            break;
                                        }
                                        gp = strchr(gp, ':') + 1;
                                        while (*gp && gn < 64) {
                                            unsigned b;

                                            if (sscanf(gp, "%2x", &b)
                                                == 1 && gp[0] && gp[1]) {
                                                gb[gn++] = b;
                                                gp += 2;
                                            } else {
                                                break;
                                            }
                                        }
                                        cpu_physical_memory_write(va,
                                                                  gb, gn);
                                        qemu_log_mask(LOG_UNIMP,
                                                      "n1-wifi: GCALL"
                                                      " gpatch [%#x] %d"
                                                      " bytes\n",
                                                      (uint32_t)va, gn);
                                        gp = (*gp == ',') ? gp + 1
                                                          : NULL;
                                    }
                                }
                                qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                              " GCALL pokes: shutdown-"
                                              "mgr=1 TMC[0]=1 tick=us"
                                              "\n");
                            }
                            /*
                             * v1.0-ay: N1_GDATA="va:hexbytes,..."
                             * is re-applied before EVERY call - call
                             * structures living in firmware-owned RAM
                             * (e.g. __RXCLSF) are wiped between calls,
                             * so a one-shot write is useless.
                             */
                            {
                                const char *gd = getenv("N1_GDATA");

                                while (gd && *gd) {
                                    uint64_t va;
                                    uint8_t gb[96];
                                    int gn = 0;

                                    if (sscanf(gd, "%li:%2hhx",
                                               (long *)&va,
                                               &gb[0]) != 2) {
                                        break;
                                    }
                                    gd = strchr(gd, ':') + 1;
                                    while (*gd && gn < 96) {
                                        unsigned b;

                                        if (sscanf(gd, "%2x", &b)
                                            == 1 && gd[0] && gd[1]) {
                                            gb[gn++] = b;
                                            gd += 2;
                                        } else {
                                            break;
                                        }
                                    }
                                    cpu_physical_memory_write(va,
                                                              gb,
                                                              gn);
                                    gd = (*gd == ',') ? gd + 1
                                                      : NULL;
                                }
                            }
                            cpu->env.regs[0] = gcall[gcall_i].r0;
                            cpu->env.regs[1] = gcall[gcall_i].r1;
                            cpu->env.regs[2] = gcall[gcall_i].r2;
                            cpu->env.regs[3] = gcall[gcall_i].r3;
                            cpu->env.regs[14] = lr;
                            /* env.regs[15] must stay even: the T bit
                             * lives in PSTATE, not in PC */
                            cpu->env.regs[15] = gcall[gcall_i].va;
                            /*
                             * v1.0-az: force a TCG exit so the rewrite
                             * is actually observed.  With TB chaining
                             * the vCPU never re-reads env->regs[15]
                             * while it spins in the supervisor idle
                             * loop, so the injected call silently never
                             * happened (all earlier "call survived"
                             * evidence was bogus).  cpu_exit() breaks
                             * out of the current TB; cpu_exec then
                             * resumes at the rewritten PC.
                             */
                            cpu_exit(CPU(cpu));
                            qemu_log_mask(LOG_UNIMP, "n1-wifi: GCALL #%d"
                                          " 0x%x(r0=0x%x r1=0x%x r2=0x%x"
                                          " r3=0x%x)\n", gcall_i,
                                          gcall[gcall_i].va,
                                          gcall[gcall_i].r0,
                                          gcall[gcall_i].r1,
                                          gcall[gcall_i].r2,
                                          gcall[gcall_i].r3);
                            gcall_i++;
                            idle_hits = 0;
                        }
                        /*
                         * v1.0-az: psim TX observability.  Results of a
                         * guest call are dumped whenever the supervisor
                         * re-enters the idle window after a call was
                         * armed (one call per tick -> this shows the
                         * PREVIOUS call's outcome): the psim cmd cells
                         * (16 B @0x440000: status bytes + {cmd,resp}
                         * pointer cells), the psim response structs
                         * (@0x440100/+0x40, u16 result @+0xe) and the
                         * psim engine staging buffers __PSIMBU
                         * 0x430000+engineId*0x5fe (16 B each) — a real
                         * TX leaves a synthesized 802.11 frame there.
                         */
                        if (gcall_i > 0) {
                            static uint64_t last_gdump_ms;
                            uint64_t nowg =
                                qemu_clock_get_ms(n1_harness_clock());

                            if (nowg - last_gdump_ms >= 300) {
                                uint8_t db[32];
                                int di, si2, eng;
                                const uint32_t dump_st[5] =
                                    { 0x440000, 0x440100, 0x440140,
                                      0x20046374, 0 };
                                const int dump_sz[5] =
                                    { 0x20, 0x20, 0x20, 8 };


                                last_gdump_ms = nowg;
                                qemu_log_mask(LOG_UNIMP, "n1-wifi: GCALL #%d"
                                              " pc=0x%x lr=0x%x sp=0x%x"
                                              " stage=0x%x\n",
                                              gcall_i - 1, pc,
                                              cpu->env.regs[14],
                                              cpu->env.regs[13], stage);
                                for (di = 0; dump_st[di]; di++) {
                                    cpu_physical_memory_read(dump_st[di],
                                                             db,
                                                             dump_sz[di]);
                                    qemu_log_mask(LOG_UNIMP,
                                                  "n1-wifi: GCALL #%d dump"
                                                  " [%#x]:",
                                                  gcall_i - 1,
                                                  dump_st[di]);
                                    for (si2 = 0; si2 < dump_sz[di];
                                         si2++) {
                                        qemu_log_mask(LOG_UNIMP,
                                                      " %02x", db[si2]);
                                    }
                                    qemu_log_mask(LOG_UNIMP, "\n");
                                }
                                for (eng = 0; eng < 3; eng++) {
                                    cpu_physical_memory_read(
                                        0x430000 + eng * 0x5fe, db, 16);
                                    qemu_log_mask(LOG_UNIMP,
                                                  "n1-wifi: GCALL #%d"
                                                  " staging eng%d:",
                                                  gcall_i - 1, eng);
                                    for (si2 = 0; si2 < 16; si2++) {
                                        qemu_log_mask(LOG_UNIMP,
                                                      " %02x", db[si2]);
                                    }
                                    qemu_log_mask(LOG_UNIMP, "\n");
                                }
                            }
                        }
                    } else {
                        idle_hits = 0;
                    }
                }
            }

            /*
             * v1.0-aq: crash-path register dump — UMAC dies at stage
             * 0x1f through the scheduler crash handler 0x118d68 ->
             * shutdown(4) 0x118cc4 -> exit park 0x118d2e.  Capture
             * the live registers once per second at those sites.
             */
            if ((pc >= 0x118cc4 && pc <= 0x118d30) || pc == 0x17aa74 ||
                pc == 0x17aa8a || pc == 0x4fbf3c || pc == 0x4fbf36) {
                uint64_t now2 = qemu_clock_get_ms(n1_harness_clock());

                if (now2 - last_crash_ms >= 1000) {
                    int ri;

                    last_crash_ms = now2;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CRASHDUMP pc=0x%x"
                                  " sp=0x%x", pc, cpu->env.regs[13]);
                    for (ri = 0; ri <= 12; ri++) {
                        qemu_log_mask(LOG_UNIMP, " r%d=0x%llx", ri,
                                      (unsigned long long)
                                      cpu->env.regs[ri]);
                    }
                    qemu_log_mask(LOG_UNIMP, " lr=0x%llx stack:",
                                  (unsigned long long)cpu->env.regs[14]);
                    {
                        uint32_t stack[32];
                        int si;

                        cpu_physical_memory_read(cpu->env.regs[13],
                                                 stack, sizeof(stack));
                        for (si = 0; si < 32; si++) {
                            if (stack[si] >= 0x100000 &&
                                stack[si] < 0x5A0000) {
                                qemu_log_mask(LOG_UNIMP, " [%d]=0x%x",
                                              si * 4, stack[si]);
                            }
                        }
                    }
                    if (pc == 0x4fbf3c || pc == 0x4fbf36) {
                        /* module-window assert: dump the r8 array of
                         * interface objects {+0x14 -> +0x38 window} */
                        uint32_t arr = cpu->env.regs[8];
                        int ai;

                        qemu_log_mask(LOG_UNIMP, " IFARRAY@0x%x:",
                                      arr);
                        for (ai = 0; ai < 8 && arr; ai++) {
                            uint32_t obj = 0, sub = 0, win = 0;

                            cpu_physical_memory_read(arr + ai * 4,
                                                     &obj, 4);
                            if (obj > 0x20000000 && obj < 0x20100000) {
                                cpu_physical_memory_read(obj + 0x14,
                                                         &sub, 4);
                                if (sub > 0x20000000 &&
                                    sub < 0x20100000) {
                                    cpu_physical_memory_read(sub + 0x38,
                                                             &win, 4);
                                }
                            }
                            qemu_log_mask(LOG_UNIMP, " [%d]=0x%x"
                                          "(w=0x%x)", ai, obj, win);
                        }
                    }
                    qemu_log_mask(LOG_UNIMP, "\n");
                }
            }
        }
        if (cpu) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: progress pc=0x%x sp=0x%x"
                      " r0=0x%x r1=0x%x r2=0x%x r3=0x%x r4=0x%x r5=0x%x"
                      " r6=0x%x r7=0x%x r8=0x%x lr=0x%x"
                      " (mmio r=%" PRIu64 " w=%" PRIu64 ")\n",
                      cpu->env.regs[15], cpu->env.regs[13],
                      cpu->env.regs[0], cpu->env.regs[1],
                      cpu->env.regs[2], cpu->env.regs[3],
                      cpu->env.regs[4], cpu->env.regs[5],
                      cpu->env.regs[6], cpu->env.regs[7],
                      cpu->env.regs[8], cpu->env.regs[14],
                      s->mmio_read_count, s->mmio_write_count);
        if (s->rkos_cpu) {
            uint32_t mb = 0;

            /*
             * The mailbox VA 0x109a41c goes through rkos's MMU; walk
             * TTBR0 (T0SZ=33, 4K granule -> TTBR0 is the L2 table) to
             * find the physical mailbox.
             */
            {
                uint64_t ttbr = s->rkos_cpu->env.cp15.ttbr0_el[1];
                uint64_t d = 0;
                uint64_t pa = 0x109a41c;
                uint32_t tcr = (uint32_t)s->rkos_cpu->env.cp15.tcr_el[1];
                int tg = (tcr >> 14) & 3;
                int s2 = (tg == 2) ? 25 : 21;
                int s3 = (tg == 2) ? 14 : 12;

                uint64_t mbva = s->rkos_cpu->env.xregs[0];

                if (mbva > 0x1000 && mbva < 0x8000000) {
                    pa = mbva;
                }
                if (ttbr) {
                    cpu_physical_memory_read(ttbr + 8 * ((mbva >> s2) & 0x1ff), &d, 8);
                    if ((d & 3) == 3) {
                        uint64_t tab = d & 0xfffffffff000ULL;

                        cpu_physical_memory_read(tab + 8 * ((mbva >> s3) & 0x1ff), &d, 8);
                        if ((d & 3) == 1) {
                            pa = (d & 0xfffffffff000ULL) + (mbva & 0xfff);
                        }
                    }
                }
                s->mb_phys = pa;
                cpu_physical_memory_read(pa, &mb, 4);
            }
            qemu_log_mask(LOG_UNIMP, "n1-wifi duo: ccpu pc=0x%llx"
                          " halt=%d daif=%x x1=0x%llx x0=0x%llx"
                          " mb@0x%llx=0x%x\n",
                          (unsigned long long)s->rkos_cpu->env.pc,
                          (int)CPU(s->rkos_cpu)->halted,
                          (unsigned)(s->rkos_cpu->env.pstate & 0x3c0),
                          (unsigned long long)s->rkos_cpu->env.xregs[1],
                          (unsigned long long)s->rkos_cpu->env.xregs[0],
                          (unsigned long long)s->mb_phys, mb);
            /*
             * rkos's early boot writes 1 to the co-CPU mailbox at
             * 0x109a41c and spins until the peer clears it (bl 0x100098c
             * reports the peer present in duo).  Act as the ready UMAC:
             * once our own boot settled, release the mailbox.
             */
            /*
             * Catch the brief identity-valid window: rkos builds a
             * full L1 at boot and wipes L1[0] later.  Snapshot any
             * valid L1[0] seen while the CCPU is still in boot code —
             * that entry is the golden mapping the duo must keep.
             */
            if (!s->golden_l1 && s->rkos_cpu &&
                s->rkos_cpu->env.pc >= 0x1000000 &&
                s->rkos_cpu->env.pc < 0x1010000) {
                uint64_t v = 0;

                cpu_physical_memory_read(0x10cbff0, &v, 8);
                if ((v & 1) || (v & 2)) {
                    s->golden_l1 = v;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi duo: golden L1[0]"
                                  " captured: 0x%llx\n",
                                  (unsigned long long)v);
                }
            }
            /*
             * Capture the boot-time (valid, page-aligned) TTBR0 before
             * the context switcher overwrites it from the unfinished
             * per-CPU BSS table at data_11636e0.
             */
            if (!s->saved_ttbr &&
                (s->rkos_cpu->env.cp15.ttbr0_el[1] & 0xfff) == 0 &&
                s->rkos_cpu->env.cp15.ttbr0_el[1] >= 0x1000000 &&
                s->rkos_cpu->env.cp15.ttbr0_el[1] < 0x1200000) {
                s->saved_ttbr = s->rkos_cpu->env.cp15.ttbr0_el[1];
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: captured boot"
                              " ttbr0=0x%llx\n",
                              (unsigned long long)s->saved_ttbr);
            }
            if (!s->unpatched && mb != 0 && s->rkos_cpu &&
                s->rkos_cpu->env.pc >= 0x1053790 &&
                s->rkos_cpu->env.pc <= 0x1053798) {
                /*
                 * Release the co-CPU mailbox ONLY after rkos reached
                 * its idle block: an early release makes the boot take
                 * the multi-CPU path which builds an incomplete page
                 * table (no vector page) and abort-storms.
                 */
                uint32_t zero = 0;

                cpu_physical_memory_write(s->mb_phys, &zero, 4);
                if (s->saved_ttbr) {
                    cpu_physical_memory_write(0x11636e0, &s->saved_ttbr,
                                              8);
                }
                qemu_log_mask(LOG_UNIMP, "n1-wifi duo: umac-ready ->"
                              " ccpu mailbox released (ttbr0 := 0x%llx)"
                              "\n", (unsigned long long)s->saved_ttbr);
            }
        }
        if (s->flag_watch_state < 2) {
            uint8_t b = 0;

            cpu_physical_memory_read(0x20015ed3, &b, 1);
            if (b != s->flag_watch_state) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: FLAG 0x20015ed3 %u->%u"
                              " (pc=0x%x wr=%" PRIu64 ")\n",
                              s->flag_watch_state, b, cpu->env.regs[15],
                              s->mmio_write_count);
                s->flag_watch_state = b;
            }
        }
        /*
         * v1.0-am: periodic UMAC stage watcher — the stage byte lives
         * at *(0x2001d540)+0x6f (stage machine sub_103f64); 0x64 means
         * "boot complete supervisor".  Also watch the three 0x1e sync
         * bytes (MngNRT/MngRT/Dmrs) that the CCPU service loop clears.
         */
        {
            static uint64_t last_ms;
            static uint8_t last_stage = 0xff, last_s[3] = { 1, 1, 1 };
            uint64_t now_ms = qemu_clock_get_ms(n1_harness_clock());
            uint32_t obj = 0;
            uint8_t stage = 0xff, sb[3];
            const uint32_t sync_addr[3] = {
                0x2001cc9d, 0x2001cd01, 0x2001cc39
            };
            int i;
            /* v1.0-dj: N1_SVCDUMP>1 = poll cadence in ms (fast enough
             * to catch the 0x42-stage registry state) */
            unsigned svcdump_ms = 0;
            {
                const char *sv = getenv("N1_SVCDUMP");

                if (sv) {
                    svcdump_ms = strtoul(sv, NULL, 0);
                    if (svcdump_ms < 2) {
                        svcdump_ms = 0; /* "1": dump, default cadence */
                    }
                }
            }

            if (now_ms - last_ms >= (svcdump_ms ? svcdump_ms : 2000)) {
                last_ms = now_ms;
                cpu_physical_memory_read(0x2001d540, &obj, 4);
                if (obj >= 0x20000000 && obj < 0x20080000) {
                    cpu_physical_memory_read(obj + 0x6f, &stage, 1);
                }
                if (s->unpatched && stage == 0x64 && !s->verified_boot) {
                    n1_verify_code(s, "boot64");
                    s->verified_boot = true;
                }
                for (i = 0; i < 3; i++) {
                    cpu_physical_memory_read(sync_addr[i], &sb[i], 1);
                }
                if (stage != last_stage || sb[0] != last_s[0] ||
                    sb[1] != last_s[1] || sb[2] != last_s[2]) {
                    uint8_t modmask = 0;
                    uint32_t arr8 = 0;

                    cpu_physical_memory_read(obj + 0x6c, &modmask, 1);
                    cpu_physical_memory_read(0x2001d588, &arr8, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: UMAC-STAGE obj=0x%x"
                                  " stage=0x%02x sync(nrt/rt/dmrs)="
                                  "%u/%u/%u modmask=0x%02x arr8=0x%x"
                                  " (t=%llums pc=0x%x)\n",
                                  obj, stage, sb[0], sb[1], sb[2],
                                  modmask, arr8,
                                  (unsigned long long)now_ms,
                                  cpu->env.regs[15]);
                    {
                        int ai;

                        for (ai = 0; ai < 8 && arr8; ai++) {
                            uint32_t o8 = 0, sub = 0, win = 0;

                            cpu_physical_memory_read(arr8 + ai * 4,
                                                     &o8, 4);
                            if (o8 > 0x40000000 && o8 < 0x4c000000) {
                                cpu_physical_memory_read(o8 + 0x14,
                                                         &sub, 4);
                                if (sub > 0x40000000 &&
                                    sub < 0x4c000000) {
                                    cpu_physical_memory_read(sub + 0x38,
                                                             &win, 4);
                                }
                            }
                            qemu_log_mask(LOG_UNIMP, " if[%d]=0x%x"
                                          "(s=0x%x w=0x%x)", ai, o8,
                                          sub, win);
                        }
                        qemu_log_mask(LOG_UNIMP, "\n");
                    }
                    last_stage = stage;
                    memcpy(last_s, sb, 3);
                    if (getenv("N1_SVCDUMP")) {
                        n1_svc_registry_dump("stage", 0, stage);
                    }
                    /* v1.0-dt E0 (N1_UIC_DUMP=1): IRQ state.  R4
                     * correction: sub_1109f8 adds 0x10 itself, so the
                     * RX event line is IRQ 34 = exception 50; kernel
                     * handler-table index = exception - 0xe = 0x24
                     * (the firmware registers sub_110934 there
                     * itself).  Views: live VTOR, VT slot for
                     * exception 50 (vecbase + 50*4), handler-table
                     * entry [0x24], ISER banks 0/1, priority byte for
                     * exception 50 (0xE000E432), ICTR.  NVIC regs live
                     * in the CPU address space. */
                    /* v1.0-dv: one-shot proof at stage 0x64 — the
                     * boot's own ctm_send_core_buf posts left every
                     * class WQE armed (tracker ring 0x13) and the
                     * free-buffer ring producer/shadow cursors. */
                    /* v1.0-dw (R7.2): GDMA ring records + live
                     * descriptors at stage 0x1e (the MSWP promote
                     * queues there in a patchless boot). */
                    if (getenv("N1_UIC_DUMP") && stage >= 0x30) {
                        static int gdma_dumped;

                        if (!gdma_dumped) {
                            uint32_t maxr = 0;
                            uint8_t b4[4];
                            int ri;

                            gdma_dumped = 1;
                            cpu_physical_memory_read(0x200929c4u,
                                                     b4, 4);
                            maxr = b4[0] | (b4[1] << 8) |
                                   (b4[2] << 16) | (b4[3] << 24);
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " GDMA-PROOF max-rings=%u"
                                          "\n", maxr);
                            for (ri = 0; ri < 8; ri++) {
                                uint32_t rec = 0x200929a8u +
                                               0x20u * (uint32_t)ri;
                                uint8_t r20[0x20];
                                int bi;

                                cpu_physical_memory_read(rec, r20,
                                                         0x20);
                                if (!(r20[0] | r20[1] | r20[2] |
                                      r20[3])) {
                                    continue;
                                }
                                qemu_log_mask(LOG_UNIMP,
                                              "n1-wifi: GDMA-PROOF"
                                              " ring %d rec:", ri);
                                for (bi = 0; bi < 0x20; bi++) {
                                    qemu_log_mask(LOG_UNIMP,
                                                  " %02x", r20[bi]);
                                }
                                qemu_log_mask(LOG_UNIMP, "\n");
                                {
                                    uint16_t pr = (uint16_t)(r20[0x10] |
                                                        (r20[0x11] << 8));
                                    uint16_t hw = (uint16_t)(r20[0x12] |
                                                        (r20[0x13] << 8));
                                    int ci;

                                    for (ci = 0; ci < 4 && ci != (pr - hw); ci++) {
                                        uint32_t cell = (uint32_t)r20[0] |
                                                        ((uint32_t)r20[1] << 8) |
                                                        ((uint32_t)r20[2] << 16) |
                                                        ((uint32_t)r20[3] << 24);
                                        uint8_t c16[16];
                                        int bj;

                                        cell += (uint32_t)((hw + ci) % 13) * 16u;
                                        cpu_physical_memory_read(cell, c16, 16);
                                        qemu_log_mask(LOG_UNIMP,
                                                      "n1-wifi: GDMA-PROOF"
                                                      " ring %d cell %d:",
                                                      ri, (hw + ci) % 13);
                                        for (bj = 0; bj < 16; bj++) {
                                            qemu_log_mask(LOG_UNIMP,
                                                          " %02x", c16[bj]);
                                        }
                                        qemu_log_mask(LOG_UNIMP, "\n");
                                    }
                                }
                            }
                        }
                    }
                    if (getenv("N1_UIC_DUMP") && stage == 0x64) {
                        static int ring_proof;

                        if (!ring_proof) {
                            uint32_t arr = 0;

                            ring_proof = 1;
                            cpu_physical_memory_read(0x2001d544, &arr,
                                                     4);
                            if (arr >= 0x20000000u &&
                                arr < 0x20100000u) {
                                int ci;

                                for (ci = 0; ci < 12; ci++) {
                                    uint32_t w = arr +
                                                 (uint32_t)ci * 0x80u;
                                    uint8_t st[9];

                                    cpu_physical_memory_read(
                                        w + 0x54, st, sizeof(st));
                                    qemu_log_mask(LOG_UNIMP,
                                                  "n1-wifi: RING-PROOF"
                                                  " wqe[%02d] cur=%u"
                                                  " st=%02x %02x %02x"
                                                  " %02x %02x %02x"
                                                  " %02x %02x\n", ci,
                                                  st[8],
                                                  st[0], st[1], st[2],
                                                  st[3], st[4], st[5],
                                                  st[6], st[7]);
                                }
                            }
                            {
                                int ci;

                                for (ci = 0; ci < 16; ci++) {
                                    uint32_t fl = 0;
                                    uint16_t pr = 0, sh = 0;
                                    uint8_t b4[4], b2[2];

                                    cpu_physical_memory_read(
                                        0x2003a820u +
                                        0xcu * (uint32_t)ci, b4, 4);
                                    fl = b4[0] | (b4[1] << 8) |
                                         (b4[2] << 16) | (b4[3] << 24);
                                    if (!(fl & (1u << 17))) {
                                        continue;
                                    }
                                    cpu_physical_memory_read(
                                        0x2003a668u +
                                        2u * (uint32_t)ci, b2, 2);
                                    pr = b2[0] | (b2[1] << 8);
                                    cpu_physical_memory_read(
                                        0x2003a6f6u +
                                        2u * (uint32_t)ci, b2, 2);
                                    sh = b2[0] | (b2[1] << 8);
                                    qemu_log_mask(LOG_UNIMP,
                                                  "n1-wifi: RING-PROOF"
                                                  " freering %d"
                                                  " prod=%u"
                                                  " shadow=%u\n",
                                                  ci, pr, sh);
                                {
                        uint8_t rid[12];
                        int k2;

                        cpu_physical_memory_read(0x200385ccu, rid, 12);
                        qemu_log_mask(LOG_UNIMP,
                                      "n1-wifi: RING-PROOF wqe"
                                      " ring-id: %02x %02x %02x"
                                      " %02x %02x %02x %02x %02x"
                                      " %02x %02x %02x %02x\n",
                                      rid[0], rid[1], rid[2],
                                      rid[3], rid[4], rid[5],
                                      rid[6], rid[7], rid[8],
                                      rid[9], rid[10], rid[11]);
                        for (k2 = 0; k2 < 4; k2++) {
                            uint8_t tr[12];

                            cpu_physical_memory_read(
                                0x2003a820u + 0xcu * (uint32_t)k2,
                                tr, 12);
                            qemu_log_mask(LOG_UNIMP,
                                          "n1-wifi: RING-PROOF"
                                          " TR[%d] flags=%02x%02x%02x%02x"
                                          " cells=%02x%02x%02x%02x"
                                          " sz/dep=%02x%02x/%02x%02x\n",
                                          k2, tr[0], tr[1], tr[2],
                                          tr[3], tr[4], tr[5],
                                          tr[6], tr[7], tr[8],
                                          tr[9], tr[10], tr[11]);
                        }
                    }
                    }
                            }
                        }
                    }
                    if (getenv("N1_UIC_DUMP")) {
                        uint32_t t0 = 0, t14 = 0, t1c = 0;
                        uint32_t t20 = 0, en104 = 0, vbase = 0;
                        uint32_t v50 = 0, htab = 0, ictr = 0;
                        uint32_t iser0 = 0, iser1 = 0, dipr = 0;
                        uint8_t vb[4];

                        /* The veneers index through *(0x2001d2d8)
                         * (a pointer to the real API table), not
                         * through the descriptor cells themselves. */
                        cpu_physical_memory_read(0x2001d2d8 + 0x00,
                                                 &t0, 4);
                        if (t0 >= 0x20000000u && t0 < 0x20100000u) {
                            uint8_t tb[3 * 4];

                            cpu_physical_memory_read(t0 + 0x14, tb, 12);
                            t14 = tb[0] | (tb[1] << 8) | (tb[2] << 16) |
                                  (tb[3] << 24);
                            t1c = tb[4] | (tb[5] << 8) | (tb[6] << 16) |
                                  (tb[7] << 24);
                            t20 = tb[8] | (tb[9] << 8) | (tb[10] << 16) |
                                  (tb[11] << 24);
                        }
                        cpu_physical_memory_read(0x40000104, &en104, 4);
                        /* 0x2001dcbc holds the handler-table BASE
                         * pointer; entry [0x24] (exception 50, IRQ
                         * 34) is the RX ISR registered by the
                         * firmware. */
                        cpu_physical_memory_read(0x2001dcbc, &htab, 4);
                        if (htab >= 0x20000000u && htab < 0x20100000u) {
                            uint8_t he[4];
                            uint32_t hbase = htab;

                            cpu_physical_memory_read(hbase + 0x24 * 4,
                                                     he, 4);
                            htab = he[0] | (he[1] << 8) | (he[2] << 16) |
                                   (he[3] << 24);
                        }
                        if (cpu && CPU(cpu)->as) {
                            AddressSpace *as =
                                cpu_get_address_space(CPU(cpu), 0);

                            address_space_read(as, 0xE000E004,
                                               MEMTXATTRS_UNSPECIFIED,
                                               &ictr, 4);
                            address_space_read(as, 0xE000E100,
                                               MEMTXATTRS_UNSPECIFIED,
                                               &iser0, 4);
                            address_space_read(as, 0xE000E104,
                                               MEMTXATTRS_UNSPECIFIED,
                                               &iser1, 4);
                            address_space_read(as, 0xE000E432,
                                               MEMTXATTRS_UNSPECIFIED,
                                               &dipr, 1);
                        }
                        vbase = cpu ? cpu->env.v7m.vecbase[0] : 0;
                        vb[0] = (uint8_t)vbase;
                        vb[1] = (uint8_t)(vbase >> 8);
                        vb[2] = (uint8_t)(vbase >> 16);
                        vb[3] = (uint8_t)(vbase >> 24);
                        cpu_physical_memory_read(vbase + 50u * 4u, vb, 4);
                        v50 = vb[0] | (vb[1] << 8) | (vb[2] << 16) |
                              (vb[3] << 24);
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: UIC-DUMP"
                                      " stage=0x%02x apitab[0]=0x%08x"
                                      " [+0x14]=0x%08x [+0x1c]=0x%08x"
                                      " [+0x20]=0x%08x en104=0x%08x"
                                      " vecbase=0x%08x"
                                      " vt[exc50]=0x%08x"
                                      " htab[0x24]=0x%08x ictr=0x%08x"
                                      " iser0=0x%08x iser1=0x%08x"
                                      " dipr50=0x%02x\n",
                                      stage, t0, t14, t1c, t20, en104,
                                      vbase, v50, htab, ictr, iser0,
                                      iser1, (unsigned)dipr);
                    }
                }
                /*
                 * v1.0-an: keep the three 0x1e sync bytes set — with
                 * the CCPU parked in its idle block nothing services
                 * the rings that would normally set them, but nothing
                 * clears them either.  N1_SYNC_VAL (default 1) is
                 * written every 2 s while UMAC idles below 0x64.
                 */
                if (!s->unpatched && stage < 0x64) {
                    const char *sv = getenv("N1_SYNC_VAL");
                    uint8_t v = sv ? strtoul(sv, NULL, 0) : 1;
                    int k;

                    for (k = 0; k < 3; k++) {
                        cpu_physical_memory_write(sync_addr[k], &v, 1);
                    }
                }
                /*
                 * v1.0-ap: compensate the NOPed __REGDCO init call
                 * (stage-0x1e blocker): the handler copies 0x8000
                 * bytes from *(0x2001db38) to *(0x2001db34).  The
                 * pointers are runtime values; do the copy here
                 * once after the UMAC object exists.
                 */
                if (!s->unpatched && obj >= 0x20000000 && obj < 0x20080000) {
                    static bool regdb_copied;
                    uint32_t srcp = 0, dstp = 0;

                    /*
                     * v1.0-as: the WFL interface objects need their
                     * data-window VA (+0x38) set — the firmware nor-
                     * mally fills it from an RPC reply that never
                     * arrives with the wait short-circuited.  Window
                     * 0x10000000 maps through table 0x182204 to the
                     * module PA bases (0x44080000/0x44880000).
                     */
                    {
                        uint32_t w2g = 0, w5g = 0;

                        cpu_physical_memory_read(0x44218038, &w2g, 4);
                        cpu_physical_memory_read(0x44a18038, &w5g, 4);
                        if (w2g == 0) {
                            uint32_t win = 0x10000000;

                            cpu_physical_memory_write(0x44218038,
                                                      &win, 4);
                        }
                        if (w5g == 0) {
                            uint32_t win = 0x10000000;

                            cpu_physical_memory_write(0x44a18038,
                                                      &win, 4);
                        }
                    }
                    if (!regdb_copied) {
                        cpu_physical_memory_read(0x2001db38, &srcp, 4);
                        cpu_physical_memory_read(0x2001db34, &dstp, 4);
                        if (srcp > 0x100000 && srcp < 0x4c000000 &&
                            dstp > 0x100000 && dstp < 0x4c000000) {
                            uint8_t *tmp = g_malloc(0x8000);

                            cpu_physical_memory_read(srcp, tmp, 0x8000);
                            cpu_physical_memory_write(dstp, tmp, 0x8000);
                            g_free(tmp);
                            regdb_copied = true;
                            qemu_log_mask(LOG_UNIMP, "n1-wifi: REGDB copy"
                                          " 0x%x -> 0x%x (0x8000)\n",
                                          srcp, dstp);
                        }
                    }
                }
            }
        }
        if (!s->nvic_dumped) {
            /*
             * Channel-object table (publisher 0x141cc4):
             * entry(ch, sub) at 0x2005d25c + ch*8 + sub*4 holds the
             * channel object; dump the registered ones and their
             * {+0 buffer, +4 size, +0x20 index} fields.
             */
            int t;

            for (t = 0; t < 16; t++) {
                uint32_t cb = 0, trig = 0;

                cpu_physical_memory_read(0x20043e84 + t * 4, &cb, 4);
                cpu_physical_memory_read(0x20043ec4 + t * 4, &trig, 4);
                if (cb) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: TASK[%d] cb=0x%x"
                                  " trig=%u\n", t, cb, trig);
                }
            }
            int ch, sub;

            for (ch = 0; ch < 24; ch++) {
                for (sub = 0; sub < 2; sub++) {
                    uint32_t obj = 0;

                    cpu_physical_memory_read(0x2005d25c + ch * 8 + sub * 4,
                                             &obj, 4);
                    if (obj) {
                        uint32_t f[4] = { 0 };

                        cpu_physical_memory_read(obj, f, sizeof(f));
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: CH[%d][%d]"
                                      " obj=0x%x buf=0x%x sz=0x%x"
                                      " +8=0x%x +c=0x%x\n",
                                      ch, sub, obj, f[0], f[1], f[2], f[3]);
                    }
                }
            }
        }
        if (!s->nvic_dumped) {
            /*
             * One-shot: which NVIC lines did the firmware enable?
             * ISER0-7 at 0xE000E100..E11C are served by the nvic device
             * itself, so physical reads return the live enable state.
             */
            uint8_t iser[32];
            int i, shown = 0;

            cpu_physical_memory_read(0xe000e100, iser, sizeof(iser));
            s->nvic_dumped = true;
            for (i = 0; i < 240; i++) {
                if (iser[i / 8] & (1 << (i % 8))) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: NVIC irq %d"
                                  " enabled\n", i);
                    shown++;
                }
            }
            qemu_log_mask(LOG_UNIMP, "n1-wifi: NVIC enabled lines: %d\n",
                          shown);
        }
    }
    /*
     * v1.0-av: connect synthesis — host-channel up -> InitDone.
     * Enabled with N1_CONNECT=1 (default off, keeps foreign runs
     * untouched).  Superseded by N1_IPC_PEER=1 (the honest peer):
     * when that knob is set this synthetic shortcut stays off.
     * Once the UMAC supervisor reaches stage 0x64 the
     * host-side channel ports (port2 = ch6, port3 = ch7; expected
     * mask bits 6/7) are driven through the connect/ready handshake
     * the CCPU would normally run.  Firmware layout:
     *   S-struct g = *(0x2001d540) (0x20030c60 at runtime):
     *     +0x6c expected port mask, +0x6d connect mask, +0x6e ready
     *     mask; bit0..7 <-> port 1,0,4,5,6,12,2,3.
     *   port cells: head = *(0x2001d570), cells = *head (expected
     *     0x200130c8); cell N = cells + N*0x24 {+0x18 ptr -> ring
     *     base, +0x1c ptr -> portstate, +0x22 busy, +0x23 seq};
     *     portstate {+0 widx, +4 ridx, +8 size, +0xc mask}; the
     *     12-byte slot sits at base + (widx & mask), widx += 12.
     *   message: {u8 type, u8 seq, u16 len|flags = 4, u32, u32};
     *     connect = 01, ready = 02; fallback pair 03/04 (ch6/ch7).
     *   kick: *(0x2008bb38) |= 4 (port2, class A) / 0x10 (port3),
     *     then the kick dispatcher 0x121db0(0) — whose class-0
     *     pending word is exactly 0x2008bb38 (literal pool at
     *     0x121e30; dispatch mask 0xfffc covers both kick bits,
     *     the & 0x30000 path covers the 0x20000 event-5 bit).
     *     Kick delivery (N1_CONNECT_KICK, default "loop"): a
     *     guard stub written into the __TEXT padding cave at
     *     0x185410 —
     *       ldr r3,[pc,#0x14]; ldr r3,[r3]; cbz r3,+.12;
     *       movs r0,#0; b.w 0x121db0; ...; bx lr; .word 0x2008bb38
     *     — is called from the idle loop by replacing the (post-
     *     wfi-NOP dead) `dsb sy` at 0x17aa10 with `bl 0x185410`;
     *     every idle iteration then drains the pending word in
     *     exact thread context, zero side effects while pending
     *     is 0.  Fallbacks: "doorbell" (periodic pulse of the
     *     command word 0x42569108) and "pc" (GCALL-style rewrite
     *     of PC from the sampled idle window 0x17aa1e..0x17aa34).
     *   dead CCPU-side ports (exp & ~0xC0): their bits are OR-ed
     *     into +0x6d before the final ready and into +0x6e before
     *     the LAST ready inject; ports of exp with no ring
     *     (cell+0x1c == 0) get their bit cleared from +0x6c, and
     *     bits beyond exp left in +0x6d/+0x6e by the firmware's
     *     parked-wait shortcut (observed 0xff/0xff) are cleared
     *     the same way so the mask equality can complete.
     * InitDone detection (logged loudly): PRIMARY u8[g+0x6e] ==
     * u8[g+0x6c] && u8[g+0x6d] != 0; SECONDARY a port widx moved
     * and the new slot starts with 02 xx 04 00 (UMAC->host ready).
     * Optional N1_CONNECT_POST=1: after PRIMARY, *(0x2008bb38) |=
     * 0x20000 + kick = event 5 (host-attach, 0x166c6c).
     */
    {
        static int conn_mode = -1;
        static int cs_state, cs_kick_mode, cs_pair, cs_cur, cs_pckicks;
        static int cs_pairtry, cs_pulse, cs_done_pri, cs_done_sec;
        static int cs_post_pend, cs_post_done, cs_stub_armed;
        static uint64_t cs_ms;
        static uint32_t cs_g, cs_cells, cs_exp;
        static uint8_t cs_cm_last = 0xff, cs_rm_last = 0xff;
        static uint32_t cs_widx_seen[2], cs_ridx_snap[2];
        static bool cs_valid[2];

        if (conn_mode < 0) {
            const char *ce = getenv("N1_CONNECT");

            conn_mode = (ce && strtoul(ce, NULL, 0)) ? 1 : 0;
            if (getenv("N1_IPC_PEER")) {
                conn_mode = 0;         /* the honest peer owns the lane */
            }
            if (conn_mode) {
                const char *kp = getenv("N1_CONNECT_KICK");
                const char *pr = getenv("N1_CONNECT_PAIR");

                if (kp && (*kp == 'd' || *kp == 'D')) {
                    cs_kick_mode = 1;       /* doorbell */
                } else if (kp && (*kp == 'p' || *kp == 'P')) {
                    cs_kick_mode = 2;       /* pc rewrite */
                }
                if (pr) {
                    cs_pair = atoi(pr) & 1;
                }
                info_report("n1-wifi: N1_CONNECT armed (pair=%d,"
                            " kick=%s)", cs_pair,
                            cs_kick_mode == 0 ? "loop" :
                            cs_kick_mode == 1 ? "doorbell" : "pc");
            }
        }
        if (conn_mode) {
            static const int cs_port[2] = { 2, 3 };
            static const uint32_t cs_kickbit[2] = { 0x4, 0x10 };
            static const uint8_t cs_maskbit[2] = { 0x40, 0x80 };
            uint64_t now_ms = qemu_clock_get_ms(n1_harness_clock());
            uint32_t obj = 0, cm = 0, rm = 0, pend = 0;
            uint8_t stage = 0;

            cpu_physical_memory_read(0x2001d540, &obj, 4);
            if (obj >= 0x20000000 && obj < 0x20100000) {
                cpu_physical_memory_read(obj + 0x6c, &cs_exp, 1);
                cpu_physical_memory_read(obj + 0x6d, &cm, 1);
                cpu_physical_memory_read(obj + 0x6e, &rm, 1);
                cpu_physical_memory_read(obj + 0x6f, &stage, 1);
            }
            cpu_physical_memory_read(0x2008bb38, &pend, 4);
            if (cs_state >= 2 && cs_state <= 5 &&
                (cm != cs_cm_last || rm != cs_rm_last)) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH t=%llus"
                              " state=%d cm=0x%02x rm=0x%02x exp=0x%02x"
                              " pend=0x%x\n",
                              (unsigned long long)(now_ms / 1000),
                              cs_state, cm, rm, cs_exp, pend);
                cs_cm_last = cm;
                cs_rm_last = rm;
            }
            /*
             * Global detectors (states past the first inject):
             * SECONDARY — any producer movement in the host-port
             * rings (slot dump + 02 xx 04 00 check); PRIMARY —
             * the recipe's mask equality, watched from the ready
             * phase on.
             */
            if (cs_state >= 3 && cs_g) {
                int idx;

                for (idx = 0; idx < 2; idx++) {
                    uint32_t cell, pb = 0, ps = 0, base = 0;
                    uint32_t widx = 0, mask = 0;
                    uint8_t slot[12];

                    if (!cs_valid[idx]) {
                        continue;
                    }
                    cell = cs_cells + cs_port[idx] * 0x24;
                    cpu_physical_memory_read(cell + 0x18, &pb, 4);
                    cpu_physical_memory_read(pb, &base, 4);
                    cpu_physical_memory_read(cell + 0x1c, &ps, 4);
                    cpu_physical_memory_read(ps + 0, &widx, 4);
                    cpu_physical_memory_read(ps + 0xc, &mask, 4);
                    if (widx == cs_widx_seen[idx]) {
                        continue;
                    }
                    memset(slot, 0, sizeof(slot));
                    cpu_physical_memory_read(base +
                                             (cs_widx_seen[idx] & mask),
                                             slot, sizeof(slot));
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " port%d widx 0x%x -> 0x%x slot"
                                  " %02x %02x %02x %02x %02x %02x"
                                  " %02x %02x\n", cs_port[idx],
                                  cs_widx_seen[idx], widx,
                                  slot[0], slot[1], slot[2], slot[3],
                                  slot[4], slot[5], slot[6], slot[7]);
                    if (!cs_done_sec && slot[0] == 0x02 &&
                        slot[2] == 0x04) {
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " INITDONE-SECONDARY port%d"
                                      " slot=02 %02x 04 00 (UMAC->host"
                                      " ready) t=%llums\n",
                                      cs_port[idx], slot[1],
                                      (unsigned long long)now_ms);
                        cs_done_sec = 1;
                    }
                    cs_widx_seen[idx] = widx;
                }
                if (cs_state >= 5 && !cs_done_pri &&
                    cs_exp != 0 && rm == cs_exp && cm != 0) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: INITDONE-PRIMARY"
                                  " g=0x%x exp=0x%02x cm=0x%02x"
                                  " rm=0x%02x (u8@0x%x==u8@0x%x,"
                                  " u8@0x%x!=0) t=%llums\n",
                                  cs_g, cs_exp, cm, rm,
                                  cs_g + 0x6e, cs_g + 0x6c, cs_g + 0x6d,
                                  (unsigned long long)now_ms);
                    cs_done_pri = 1;
                }
            }
            switch (cs_state) {
            case 0:
                if (stage == 0x64) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " stage 0x64 reached — probing IPC\n");
                    cs_state = 1;
                }
                break;
            case 1:
            {
                uint32_t head = 0;

                if (!(obj >= 0x20000000 && obj < 0x20100000)) {
                    break;
                }
                cpu_physical_memory_read(0x2001d570, &head, 4);
                if (head >= 0x20000000 && head < 0x20100000) {
                    cpu_physical_memory_read(head, &cs_cells, 4);
                }
                if (!(cs_cells >= 0x20000000 && cs_cells < 0x20100000)) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " cells not ready (head=0x%x"
                                  " cells=0x%x)\n", head, cs_cells);
                    break;
                }
                cs_g = obj;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH g=0x%x"
                              " cells=0x%x exp=0x%02x cm=0x%02x"
                              " rm=0x%02x\n", cs_g, cs_cells, cs_exp,
                              cm, rm);
                {
                    static const int bit2port[8] = {
                        1, 0, 4, 5, 6, 12, 2, 3
                    };
                    int b, idx;
                    uint8_t newexp = cs_exp;

                    for (b = 0; b < 8; b++) {
                        uint32_t cell = cs_cells + bit2port[b] * 0x24;
                        uint32_t pb = 0, ps = 0, base = 0;
                        uint32_t f[4] = { 0, 0, 0, 0 };
                        uint8_t bs[2] = { 0, 0 };

                        cpu_physical_memory_read(cell + 0x18, &pb, 4);
                        if (pb >= 0x20000000 && pb < 0x28000000) {
                            cpu_physical_memory_read(pb, &base, 4);
                        }
                        cpu_physical_memory_read(cell + 0x1c, &ps, 4);
                        cpu_physical_memory_read(cell + 0x22, bs, 2);
                        if (ps >= 0x20000000 && ps < 0x28000000) {
                            cpu_physical_memory_read(ps, f, sizeof(f));
                        }
                        qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                      " bit%d port%-2d cell=0x%x ps=0x%x"
                                      " base=0x%x widx=0x%x ridx=0x%x"
                                      " size=0x%x busy=%u seq=%u\n",
                                      b, bit2port[b], cell, ps, base,
                                      f[0], f[1], f[2], bs[0], bs[1]);
                        /*
                         * Ring never created: legally drop the bit
                         * from the expected mask (runtime field).
                         */
                        if (!(cs_exp & (1u << b))) {
                            /*
                             * Bit beyond the expected mask but set
                             * in cm/rm (parked-wait shortcut left
                             * 0xff): if that port's ring is dead,
                             * clear it so equality can complete.
                             */
                            if (((cm | rm) & (1u << b)) &&
                                !(ps >= 0x20000000 &&
                                  ps < 0x28000000)) {
                                uint8_t nc = cm & ~(1u << b);
                                uint8_t nr = rm & ~(1u << b);

                                cpu_physical_memory_write(cs_g + 0x6d,
                                                          &nc, 1);
                                cpu_physical_memory_write(cs_g + 0x6e,
                                                          &nr, 1);
                                qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                              " CONNECT-SYNTH bit%d"
                                              " (dead ring) cleared"
                                              " from cm/rm: 0x%02x"
                                              "/0x%02x\n", b, nc, nr);
                                cm = nc;
                                rm = nr;
                            }
                            continue;
                        }
                        if (!(ps >= 0x20000000 && ps < 0x28000000 &&
                              base >= 0x20000000 && base < 0x28000000 &&
                              f[2] > 0 && f[2] <= 0x10000)) {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " CONNECT-SYNTH bit%d ring"
                                          " dead -> exp cleared\n", b);
                            newexp &= ~(1u << b);
                        }
                    }
                    if (newexp != cs_exp) {
                        cpu_physical_memory_write(cs_g + 0x6c,
                                                  &newexp, 1);
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " CONNECT-SYNTH exp 0x%02x ->"
                                      " 0x%02x\n", cs_exp, newexp);
                        cs_exp = newexp;
                    }
                    for (idx = 0; idx < 2; idx++) {
                        uint32_t cell = cs_cells + cs_port[idx] * 0x24;
                        uint32_t pb = 0, ps = 0, base = 0, f[4] = { 0 };

                        cpu_physical_memory_read(cell + 0x18, &pb, 4);
                        if (pb >= 0x20000000 && pb < 0x28000000) {
                            cpu_physical_memory_read(pb, &base, 4);
                        }
                        cpu_physical_memory_read(cell + 0x1c, &ps, 4);
                        if (ps >= 0x20000000 && ps < 0x28000000) {
                            cpu_physical_memory_read(ps, f, sizeof(f));
                        }
                        cs_valid[idx] = (ps >= 0x20000000 &&
                                         ps < 0x28000000 &&
                                         base >= 0x20000000 &&
                                         base < 0x28000000 &&
                                         f[2] > 0 && f[2] <= 0x10000);
                        if (!cs_valid[idx]) {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " CONNECT-SYNTH port%d ring"
                                          " invalid — skipped\n",
                                          cs_port[idx]);
                        }
                    }
                }
                if (!cs_valid[0] && !cs_valid[1]) {
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " no usable host port — giving up\n");
                    cs_state = 7;
                    break;
                }
                /*
                 * Arm the loop-call kick path: write the guard
                 * stub into the padding cave at 0x185410 (assem-
                 * bled + verified against the image) and replace
                 * the dead `dsb sy` at 0x17aa10 with bl 0x185410.
                 */
                if (!cs_stub_armed && cs_kick_mode == 0) {
                    static const uint8_t stub[28] = {
                        0x05, 0x4b,             /* ldr r3,[pc,#0x14] */
                        0x1b, 0x68,             /* ldr r3,[r3]      */
                        0x2b, 0xb1,             /* cbz r3, +10      */
                        0x00, 0x20,             /* movs r0,#0       */
                        0x9c, 0xf7, 0xca, 0xbc, /* b.w 0x121db0     */
                        0x00, 0xbf, 0x00, 0xbf, /* nop; nop         */
                        0x00, 0xbf,             /* nop              */
                        0x70, 0x47,             /* bx lr            */
                        0x00, 0xbf, 0x00, 0xbf, /* nop; nop         */
                        0x38, 0xbb, 0x08, 0x20  /* .word 0x2008bb38 */
                    };
                    static const uint8_t blstub[4] = {
                        0x0a, 0xf0, 0xfe, 0xfc  /* bl 0x185410 */
                    };

                    cpu_physical_memory_write(0x185410, stub,
                                              sizeof(stub));
                    cpu_physical_memory_write(0x17aa10, blstub,
                                              sizeof(blstub));
                    cs_stub_armed = true;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " kick stub armed: cave 0x185410"
                                  " (drain 0x2008bb38 -> 0x121db0),"
                                  " idle 0x17aa10 dsb -> bl cave\n");
                }
                cs_state = 2;
                cs_ms = now_ms;
                cs_pckicks = 0;
                break;
            }
            case 2:
            case 4:
            {
                uint8_t type = (cs_state == 2) ?
                    (cs_pair ? 0x03 : 0x01) : (cs_pair ? 0x04 : 0x02);
                int last = -1, idx;

                for (idx = 0; idx < 2; idx++) {
                    if (cs_valid[idx]) {
                        last = idx;
                    }
                }
                /*
                 * Dead-port compensation windows (recipe): the
                 * connect mask is completed before the final ready
                 * phase, the ready mask right before the LAST ready
                 * inject (both are idempotent ORs).
                 */
                if (cs_state == 4 && cs_exp & ~0xC0) {
                    uint8_t v = cm | (cs_exp & ~0xC0);

                    cpu_physical_memory_write(cs_g + 0x6d, &v, 1);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " cm |= 0x%02x (dead ports) ->"
                                  " 0x%02x\n", cs_exp & ~0xC0, v);
                }
                if (cs_state == 4 && cs_cur == last &&
                    cs_exp & ~0xC0) {
                    uint8_t v = rm | (cs_exp & ~0xC0);

                    cpu_physical_memory_write(cs_g + 0x6e, &v, 1);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " rm |= 0x%02x (dead ports) ->"
                                  " 0x%02x\n", cs_exp & ~0xC0, v);
                }
                for (idx = 0; idx < 2; idx++) {
                    uint32_t cell, pb = 0, ps = 0, base = 0;
                    uint32_t widx = 0, ridx = 0, size = 0, mask = 0;
                    uint32_t kv = 0, slot;
                    uint8_t seqb = 0, msg[12], back[12];

                    if (cs_state == 4 && idx != cs_cur) {
                        continue;
                    }
                    if (!cs_valid[idx]) {
                        continue;
                    }
                    cell = cs_cells + cs_port[idx] * 0x24;
                    cpu_physical_memory_read(cell + 0x18, &pb, 4);
                    cpu_physical_memory_read(pb, &base, 4);
                    cpu_physical_memory_read(cell + 0x1c, &ps, 4);
                    cpu_physical_memory_read(ps + 0, &widx, 4);
                    cpu_physical_memory_read(ps + 4, &ridx, 4);
                    cpu_physical_memory_read(ps + 8, &size, 4);
                    cpu_physical_memory_read(ps + 0xc, &mask, 4);
                    cpu_physical_memory_read(cell + 0x23, &seqb, 1);
                    memset(msg, 0, sizeof(msg));
                    msg[0] = type;
                    msg[1] = seqb;
                    msg[2] = 0x04;
                    slot = base + (widx & mask);
                    cpu_physical_memory_write(slot, msg, sizeof(msg));
                    widx += 12;
                    cpu_physical_memory_write(ps + 0, &widx, 4);
                    cpu_physical_memory_read(0x2008bb38, &kv, 4);
                    kv |= cs_kickbit[idx];
                    cpu_physical_memory_write(0x2008bb38, &kv, 4);
                    memset(back, 0, sizeof(back));
                    cpu_physical_memory_read(slot, back, sizeof(back));
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " port%d <- type=0x%02x seq=%u"
                                  " slot=0x%x widx 0x%x->0x%x"
                                  " ridx=0x%x kick|=0x%x"
                                  " back=%02x%02x%02x%02x"
                                  "\n", cs_port[idx], type, seqb, slot,
                                  widx - 12, widx, ridx, cs_kickbit[idx],
                                  back[0], back[1], back[2], back[3]);
                    cs_widx_seen[idx] = widx;
                    cs_ridx_snap[idx] = ridx;
                }
                if (cs_state == 2) {
                    cs_state = 3;
                } else {
                    cs_state = 5;
                }
                cs_ms = now_ms;
                cs_pckicks = 0;
                cs_pulse = 1;
                if (cs_kick_mode == 1) {
                    uint32_t one = 1;

                    cpu_physical_memory_write(0x42569108, &one, 4);
                }
                break;
            }
            case 3:
            case 5:
            {
                uint8_t need = 0;
                bool maskok, delivered = false, proceed;
                int idx;
                uint32_t kickbits = 0;

                for (idx = 0; idx < 2; idx++) {
                    uint32_t cell, ps = 0, ridx = 0;

                    if (!cs_valid[idx]) {
                        continue;
                    }
                    if (cs_state == 5 && idx != cs_cur) {
                        continue;
                    }
                    kickbits |= cs_kickbit[idx];
                    cell = cs_cells + cs_port[idx] * 0x24;
                    cpu_physical_memory_read(cell + 0x1c, &ps, 4);
                    cpu_physical_memory_read(ps + 4, &ridx, 4);
                    if (ridx != cs_ridx_snap[idx]) {
                        delivered = true;
                    }
                    if (cs_state == 3) {
                        need |= cs_maskbit[idx];
                    }
                }
                if (kickbits && (pend & kickbits) == 0) {
                    delivered = true;     /* pending word drained */
                }
                if (cs_state == 5) {
                    need = cs_maskbit[cs_cur];
                }
                maskok = need &&
                    (((cs_state == 3) ? cm : rm) & need) == need;
                proceed = (maskok && delivered) ||
                    (now_ms - cs_ms > 15000);
                if (proceed) {
                    if (!delivered) {
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " CONNECT-SYNTH %s NOT delivered"
                                      " (masks 0x%02x/0x%02x pend=0x%x)"
                                      " — proceeding\n",
                                      cs_state == 3 ? "connect" :
                                      "ready", cm, rm, pend);
                    } else {
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " CONNECT-SYNTH %s delivered"
                                      " (cm=0x%02x rm=0x%02x"
                                      " pend=0x%x)\n",
                                      cs_state == 3 ? "connect" :
                                      "ready", cm, rm, pend);
                    }
                    if (cs_state == 3) {
                        int first = -1;

                        for (idx = 0; idx < 2; idx++) {
                            if (cs_valid[idx] && first < 0) {
                                first = idx;
                            }
                        }
                        cs_cur = first;
                        cs_state = 4;
                    } else {
                        int next = -1;

                        for (idx = cs_cur + 1; idx < 2; idx++) {
                            if (cs_valid[idx]) {
                                next = idx;
                                break;
                            }
                        }
                        if (next >= 0) {
                            cs_cur = next;
                            cs_state = 4;
                        } else {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " CONNECT-SYNTH all injected"
                                          " — watching for InitDone\n");
                            cs_state = 6;
                        }
                    }
                    cs_ms = now_ms;
                    cs_pckicks = 0;
                    break;
                }
                if (cs_kick_mode == 1) {
                    /* periodic doorbell pulse (set/clear edges) */
                    uint32_t v = cs_pulse ? 0 : 1;

                    cpu_physical_memory_write(0x42569108, &v, 4);
                    cs_pulse = !cs_pulse;
                    if (now_ms - cs_ms > 5000) {
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " CONNECT-SYNTH doorbell not"
                                      " consumed in 5s (pend=0x%x)"
                                      " — switching to PC kick\n",
                                      pend);
                        cs_kick_mode = 2;
                        cs_ms = now_ms;
                        cs_pckicks = 0;
                    }
                    break;
                }
                if (cs_kick_mode == 2) {
                    /* PC kick: force 0x121db0(0) from the idle
                     * loop (GCALL pattern) */
                    if (cs_pckicks < 6 && cpu &&
                        cpu->env.regs[15] >= 0x17aa1e &&
                        cpu->env.regs[15] <= 0x17aa34) {
                        cpu->env.regs[0] = 0;
                        cpu->env.regs[4] = 0;
                        cpu->env.regs[14] = 0x17aa1e | 1;
                        cpu->env.regs[15] = 0x121db0;
                        cs_pckicks++;
                        qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                      " CONNECT-SYNTH kick #%d"
                                      " PC->0x121db0(0)\n", cs_pckicks);
                        if (cs_pckicks == 1) {
                            cs_ms = now_ms;
                        }
                    } else if (cs_pckicks >= 6 &&
                               now_ms - cs_ms > 5000 && !maskok) {
                        if (cs_pairtry < 1) {
                            cs_pairtry++;
                            cs_pair ^= 1;
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " CONNECT-SYNTH no dispatch"
                                          " — retrying with type pair"
                                          " %02x/%02x\n",
                                          cs_pair ? 3 : 1,
                                          cs_pair ? 4 : 2);
                            cs_state = 2;
                            cs_ms = now_ms;
                            cs_pckicks = 0;
                        } else {
                            qemu_log_mask(LOG_UNIMP, "n1-wifi:"
                                          " CONNECT-SYNTH FAILED —"
                                          " both type pairs"
                                          " undelivered (cm=0x%02x"
                                          " rm=0x%02x)\n", cm, rm);
                            cs_state = 7;
                        }
                    }
                }
                /*
                 * kick_mode 0 (loop stub) needs no per-tick work:
                 * the patched idle loop drains the pending word on
                 * its own every iteration.
                 */
                break;
            }
            case 6:
            {
                static uint64_t cs_last_rep;

                /* detectors run in the prologue; here: periodic
                 * mask report + optional event-5 host-attach */
                if (now_ms - cs_last_rep >= 2000) {
                    cs_last_rep = now_ms;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " watch cm=0x%02x rm=0x%02x"
                                  " exp=0x%02x pend=0x%x pri=%d"
                                  " sec=%d\n", cm, rm, cs_exp, pend,
                                  cs_done_pri, cs_done_sec);
                }
                if (cs_done_pri && !cs_post_done &&
                    getenv("N1_CONNECT_POST") &&
                    strtoul(getenv("N1_CONNECT_POST"), NULL, 0)) {
                    uint32_t kv = 0;

                    cpu_physical_memory_read(0x2008bb38, &kv, 4);
                    kv |= 0x20000;
                    cpu_physical_memory_write(0x2008bb38, &kv, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: CONNECT-SYNTH"
                                  " post-InitDone event5 pend"
                                  " |= 0x20000 -> 0x%x\n", kv);
                    cs_post_done = 1;
                    cs_post_pend = 2;
                }
                if (cs_post_pend > 0) {
                    uint32_t v = (cs_post_pend == 2) ? 1 : 0;

                    cpu_physical_memory_write(0x42569108, &v, 4);
                    cs_post_pend--;
                }
                break;
            }
            default:
                break;
            }
        }
    }
    timer_mod(s->progress_timer,
              qemu_clock_get_ns(n1_harness_clock()) + 500000000);
    n1_f1_window_sample(cpu); /* v1.0-dr: idle F1-window snapshot */
    /* v1.0-dz (N1_IPC_PEER=1): the honest IPC peer — connect/ready via
     * the port rings + the real interrupt line, then outbox draining. */
    n1_ipc_peer_tick(s);
    /* v1.0-dz (N1_GDMA=1): the engine itself is event-driven now
     * (hw/misc/n1-gdma.c); the progress tick only dumps its stats. */
    if (getenv("N1_GDMA")) {
        static int gd_dumps;

        if ((gd_dumps++ % 8) == 0) {
            n1_gdma_dump();
        }
    }
    /* v1.0-dt (N1_SIGNAL_RESTORE=1, R3.2): once the boot is complete
     * (UMAC stage 0x64 + the INITDONE gate: ready-exp reachable and
     * matched), put the ORIGINAL OS_Signal tail back at 0x102a60 —
     * the bytes are read from the image file (offset 0x2a60), never
     * hardcoded, and the boot itself keeps the patch all the way up
     * to this point.  From here on the firmware's own wake machinery
     * (b 0x17b288 -> make_ready -> schedule) is live. */
    if (getenv("N1_SIGNAL_RESTORE") && cpu) {
        static uint64_t rs_t64;
        uint64_t rs_now = qemu_clock_get_ms(n1_harness_clock());
        uint32_t rs_g = 0x20030c60;
        uint8_t rs_stage = 0;

        cpu_physical_memory_read(rs_g + 0x6f, &rs_stage, 1);
        if (rs_state == 0 && rs_stage >= 0x64) {
            rs_state = 1;
            rs_t64 = rs_now;
        } else if (rs_state == 1) {
            uint8_t cm = 0, rm = 0, exp = 0;

            cpu_physical_memory_read(rs_g + 0x6c, &cm, 1);
            cpu_physical_memory_read(rs_g + 0x6d, &rm, 1);
            cpu_physical_memory_read(rs_g + 0x6e, &exp, 1);
            if (exp != 0 && rm == exp && cm != 0 &&
                rs_now - rs_t64 > 500) {
                FILE *f = fopen("artifacts/aciw-segments.bin", "rb");
                uint8_t orig[4] = { 0, 0, 0, 0 };
                int got = 0;

                rs_state = 2;
                if (f) {
                    fseek(f, 0x2a60, SEEK_SET);
                    got = (int)fread(orig, 1, 4, f);
                    fclose(f);
                }
                if (got == 4) {
                    cpu_physical_memory_write(0x102a60, orig, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: SIGNAL-RESTORE"
                                  " t=%llums: 0x102a60 <- image bytes"
                                  " %02x %02x %02x %02x (OS_Signal tail"
                                  " live again)\n",
                                  (unsigned long long)rs_now,
                                  orig[0], orig[1], orig[2], orig[3]);
                } else {
                    rs_state = 1;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: SIGNAL-RESTORE"
                                  " FAILED to read image bytes\n");
                }
            }
        }
    }

    n1_host_poll();
    n1_sta_tick();
    n1_rx_try_inject(); /* v1.0-ba: RX frame injection (n1-rx.c) */
    n1_rx_forcecall_try(cpu);
    n1_umac_worker_wake(s); /* v1.0-bb: honest UMAC worker wake (N1_WORKER_WAKE=1) */
    n1_tx_tick(s); /* v1.0-cg: TX recon + CR1 grants (n1-tx.c) */
}

/*
 * v1.0-ac: rkos image patches applied AFTER the machine's final reset
 * (rom_reset restores ROM blobs, so init-time patches vanish).  Runs
 * on every reset — idempotent.
 */
static void n1_wifi_platform_reset(void *opaque)
{
    N1WifiMachineState *s = opaque;
    extern uint64_t arm_n1_brk_addr[16];
    extern uint32_t arm_n1_brk_orig[16];
    extern int arm_n1_brk_count;

    /*
     * v1.0-af: PT pool size 0x10 -> 0x40
     * pages (4KB-granule device maps exhaust the stock pool); the
     * firmware registers its own 9 arenas (keep 0x1159380/0x1159560
     * zero).
     *
     * v1.0-ag: boot variant cells restored to
     * the real-HW values captured in the flat tail (0x10dc3b8=1,
     * 0x10dc3c0=0x1f).  Decoded protocol: the anchor at 0x1000324
     * does ldp w0,w1,[0x100023c] (w0 write zero-extends x0!) then
     * x0 = mem32[0x1000240]<<32; with the pristine blob that is 0,
     * so the default branch is live and x22 = adrp 0x10a4000 = the
     * __DATA base — cell window x25 = x22-0xa4000 = identity, the
     * 0x10dc3xx cells read at nominal.  variant!=1/2/3 leaves x5
     * stale (0x1098564) so x14 = 1<<((t1sz-x5)&63) explodes (old
     * 0/0x20 pair: x14=2^60, TTBR0 = 0x8000000010cc000 -> the
     * 0x10005ec data abort).  variant=1/t1sz=0x1f gives x14=2,
     * TTBR0 = x16 = 0x10cbff0 (the native-L1 overlay cell), L2
     * x18 = 0x10cb000 rows 8/9, L3 x20 = 0x10c9000/0x10ca000 —
     * the geometry the overlay/mirror already expect.  The blob's
     * own dseg-record chain (head u32 @0x1000238 = 0x40, records
     * at 0x1000204+off, tag 'dseg' = 0x67657364, u32 next @+8,
     * 0 terminates) is empty in this image and ends cleanly.
     */
    if (!s->unpatched) {
        uint64_t pool_pages = 0x40;
        uint64_t variant = 1, t1sz = 0x1f;

        cpu_physical_memory_write(0x10c27a8, &pool_pages, 8);
        cpu_physical_memory_write(0x10dc3b8, &variant, 8);
        cpu_physical_memory_write(0x10dc3c0, &t1sz, 8);
    }
    /*
     * v1.0-ag: host-supplied fields the device
     * loader fills but the flat lacks.
     *  - per-core stack size u32 @0x1096cc: pristine bytes are code
     *    (0x36200208); sp = 0x10dc410 + size*(core+1).  0x4000/core
     *    lands sp inside the mapped image window (row 8).
     *  - boot L2 trace-window leaves: with the anchor at 0x10a4000 the
     *    second-tree zero-fills (0x1000728/0x1000780) hit VA
     *    0x3fc08000+0x3fdfe000 which walk L1[0]->L2@0x10cb000->row
     *    0x1fe (the dual-use cell = the overlay)->L3@0x10cb000; plant
     *    leaves 0x108..0x10a @0x10cb840.. pointing at the shared trace
     *    block (0x43c00000+0x8000, the v1.0-q recipe).  Rows 8/9 stay
     *    boot-written table ptrs, so also pre-plant identity 4K leaves
     *    for the whole code window L3s (0x10c9000/0x10ca000, VA
     *    0x1000000-0x103ffff) — the boot only installs leaves [0]/[1].
     */
    if (!s->unpatched) {
        uint32_t stack_size = 0x4000;
        uint64_t leaf;
        int i;

        /* 0x1096cc is in UMAC __TEXT, not CCPU boot data. */
        cpu_physical_memory_write(0x1096cc, &stack_size, 4);
        for (i = 0; i < 0x200; i++) {
            leaf = (0x1000000ULL + ((uint64_t)i << 12)) | 0x743;
            cpu_physical_memory_write(0x10c9000 + 8 * i, &leaf, 8);
            leaf = (0x1020000ULL + ((uint64_t)i << 12)) | 0x743;
            cpu_physical_memory_write(0x10ca000 + 8 * i, &leaf, 8);
        }
        for (i = 0; i < 3; i++) {
            leaf = (0x43c08000ULL + ((uint64_t)i << 12)) | 0x743;
            cpu_physical_memory_write(0x10cb840 + 8 * i, &leaf, 8);
        }
    }
    /*
     * v1.0-af (stage 0x28): publish the WFL2G/WFL5G
     * connect descriptors so the UMAC stage-0x28 init (sub_4f8618)
     * does not deref NULL (the BusFault park at 0x118d2e).
     */
    /*
     * v1.0-ah: the mapper's own PT-pool VA window is
     * 0x8000000+ (L2 rows 64/65); with the rows empty the mapper's
     * PTE store faults (level-2) killing main at 0x1055530.  Point
     * row 64 at the PT pool (0x10cc000, 0x40 pages).
     */
    if (!s->unpatched) {
        uint64_t l2r64 = 0x10cc003;      /* table @ PT-pool start */

        cpu_physical_memory_write(0x10cb200, &l2r64, 8);
    }
    /*
     * v1.0-ai: the device-VA mapper dereferences its
     * page tables at VA == PA (walk bias cell 0x1162b58 reads 0).  The
     * boot builds hiL2 = PT-pool page 0 (L1[1] = 0x10cc403) whose row i
     * = (0xe200000 + i*0x1000)|0x743 — one L3 table per 2MB of the
     * 1-2GB device space, all living in the shared table RAM
     * 0xe200000-0xe3fffff.  Two seeds make the arena map work:
     *  1. low-L2 row 0x71 (@0x10cb388) = identity 2MB block for that
     *     shared RAM (the walk's first touch of VA 0xe264000 — row
     *     100's L3 — otherwise data-aborts at pc=0x1055530, level 2);
     *  2. the hiL2 template itself, pre-installed at reset.  Without
     *     it the first map races the window manager's async template
     *     init: the mapper finds row 100 zero, stores 2MB blocks into
     *     rows 100-107, and the late template pass overwrites them
     *     with L3-table pointers — the mapped window vanishes and the
     *     first register read (0x108bcf0, VA 0x4c800138) aborts
     *     level-3.  With the template pre-seeded the mapper descends
     *     into the (zero) L3 tables and writes 4K leaves, which
     *     nothing later clobbers.
     */
    if (!s->unpatched) {
        uint64_t l2r71 = 0xe200741;      /* identity block 0xe200000+2M */
        int i;

        cpu_physical_memory_write(0x10cb388, &l2r71, 8);
        for (i = 1; i < 0x200; i++) {
            uint64_t row = (0xe200000ULL + ((uint64_t)i << 12)) | 0x743;

            cpu_physical_memory_write(0x10cc000 + 8 * i, &row, 8);
        }
    }
    {
        uint32_t d28_2g = 0x44219000, d2c_2g = 0x4421a000;
        uint32_t ptr_2g = 0x44218000;
        uint32_t d28_5g = 0x44a19000, d2c_5g = 0x44a1a000;
        uint32_t ptr_5g = 0x44a18000;

        cpu_physical_memory_write(0x44218028, &d28_2g, 4);
        cpu_physical_memory_write(0x4421802c, &d2c_2g, 4);
        cpu_physical_memory_write(0x44210014, &ptr_2g, 4);
        cpu_physical_memory_write(0x44a18028, &d28_5g, 4);
        cpu_physical_memory_write(0x44a1802c, &d2c_5g, 4);
        cpu_physical_memory_write(0x44a10014, &ptr_5g, 4);
        if (s->unpatched) {
            /* LMAC publishes its local data-window VA before connect.
             * The firmware translates it through its own window table.
             * Publishing from the 2 s stage observer races stage 0x23. */
            uint32_t data_va = cpu_to_le32(0x10000000);

            cpu_physical_memory_write(ptr_2g + 0x38, &data_va, 4);
            cpu_physical_memory_write(ptr_5g + 0x38, &data_va, 4);
        }
        /*
         * v1.0-dz (R8.1): the queue-pair cells of the WFL interface
         * struct.  With the honest IPC peer the boot now reaches
         * IPC_InitOutbox cases 6/7 (the cpu-6/7 connects), which read
         * struct+0xc/+0x10/+0x14/+0x18/+0x1c/+0x20 as the per-queue
         * remote-control addresses — zeros there trip the assert in
         * CORE_INFRA_IPC_update_queue_remote_control_address
         * (0x10195c udf, live).  Point them at the port-state cells
         * (0x2008bb44 + 0x18*p, {widx, ridx, size, mask}) — the peer
         * model advances the ridx there when it consumes, so the
         * send path's free-space view stays consistent.  +0x60 gets
         * a scratch state block (its value lands in data_2001d840).
         */
        {
            uint32_t scr = 0x4261d000u;
            /*
             * v1.0-dz (R8.1): the interface-struct queue cells.  With
             * the honest peer the boot reaches IPC_InitOutbox for
             * every consumed connect; each case reads the per-cpu
             * interface struct as {+0xc rc(q_a), +0x10 ring(q_a),
             * +0x14 rc(q_b), +0x18 rc(q_c), +0x1c ring(q_c), +0x20
             * rc(q_d)} (the cpu-2/3 cases: +0x10 rc, +0x14 ring,
             * +0x1c rc2).  The honest values: rc(q) = the peer's own
             * consumption-state block for the queue (a zeroed
             * {widx, ridx, size, mask} cell in the pool RAM — the
             * peer model advances the ridx when it consumes), and
             * ring(q) = the queue's existing ring from the CORE_INFRA
             * template (so sub_10197c re-writes the same ring, a
             * no-op).  The earlier portstate fills corrupted the
             * rings and the enable(12) double-assert, live.
             */
            uint32_t tmpl = 0x20012f18u;

#define N1_PEER_RC(q) (0x4261e000u + (uint32_t)(q) * 0x20u)
#define N1_PEER_RING(q) ({ uint32_t _r = 0, _a = (tmpl + (uint32_t)(q) * 0x24u + 8u); \
    uint8_t _b[4]; cpu_physical_memory_read(_a, _b, 4); \
    _r = _b[0] | (_b[1] << 8) | (_b[2] << 16) | ((uint32_t)_b[3] << 24); _r; })
            /* cpu 6 (WFL 2G struct) — queues: tx 2, rx 14, 21 */
            cpu_physical_memory_write(0x4421800c, (uint32_t[]){N1_PEER_RC(2)}, 4);
            cpu_physical_memory_write(0x44218010, (uint32_t[]){N1_PEER_RING(2)}, 4);
            cpu_physical_memory_write(0x44218014, (uint32_t[]){N1_PEER_RC(14)}, 4);
            cpu_physical_memory_write(0x44218018, (uint32_t[]){N1_PEER_RC(21)}, 4);
            cpu_physical_memory_write(0x4421801c, (uint32_t[]){N1_PEER_RING(21)}, 4);
            cpu_physical_memory_write(0x44218020, (uint32_t[]){N1_PEER_RC(22)}, 4);
            cpu_physical_memory_write(0x44218060, &scr, 4);
            /* cpu 7 (WFL 5G struct) — queues: tx 3, rx 15, 22 */
            cpu_physical_memory_write(0x44a1800c, (uint32_t[]){N1_PEER_RC(3)}, 4);
            cpu_physical_memory_write(0x44a18010, (uint32_t[]){N1_PEER_RING(3)}, 4);
            cpu_physical_memory_write(0x44a18014, (uint32_t[]){N1_PEER_RC(15)}, 4);
            cpu_physical_memory_write(0x44a18018, (uint32_t[]){N1_PEER_RC(22)}, 4);
            cpu_physical_memory_write(0x44a1801c, (uint32_t[]){N1_PEER_RING(22)}, 4);
            cpu_physical_memory_write(0x44a18020, (uint32_t[]){N1_PEER_RC(23)}, 4);
            cpu_physical_memory_write(0x44a18060, &scr, 4);
            /* cpu 0 fake-DB struct — queues: tx 1, rx 13, tx 8, rx 20 */
            cpu_physical_memory_write(0x42610000 + 0x0cu, (uint32_t[]){N1_PEER_RC(1)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x10u, (uint32_t[]){N1_PEER_RING(1)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x14u, (uint32_t[]){N1_PEER_RC(13)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x18u, (uint32_t[]){N1_PEER_RC(8)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x1cu, (uint32_t[]){N1_PEER_RING(8)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x20u, (uint32_t[]){N1_PEER_RC(20)}, 4);
            cpu_physical_memory_write(0x42610000 + 0x30u, &scr, 4);
            /* cpu 1 fake-DB struct — queues: tx 0, rx 12, tx 7, rx 19 */
            cpu_physical_memory_write(0x42630000 + 0x0cu, (uint32_t[]){N1_PEER_RC(0)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x10u, (uint32_t[]){N1_PEER_RING(0)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x14u, (uint32_t[]){N1_PEER_RC(12)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x18u, (uint32_t[]){N1_PEER_RC(7)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x1cu, (uint32_t[]){N1_PEER_RING(7)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x20u, (uint32_t[]){N1_PEER_RC(19)}, 4);
            cpu_physical_memory_write(0x42630000 + 0x34u, &scr, 4);
            /* cpu 4 fake-DB struct — queues: tx 6, rx 18, tx 11, rx 23 */
            cpu_physical_memory_write(0x42630040 + 0x0cu, (uint32_t[]){N1_PEER_RC(6)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x10u, (uint32_t[]){N1_PEER_RING(6)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x14u, (uint32_t[]){N1_PEER_RC(18)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x18u, (uint32_t[]){N1_PEER_RC(11)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x1cu, (uint32_t[]){N1_PEER_RING(11)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x20u, (uint32_t[]){N1_PEER_RC(23)}, 4);
            cpu_physical_memory_write(0x42630040 + 0x2cu, &scr, 4);
            /* cpu 2/3 interface structs — tx 4/5, rx 16/17 */
            cpu_physical_memory_write(0x46c80110, (uint32_t[]){N1_PEER_RC(4)}, 4);
            cpu_physical_memory_write(0x46c80114, (uint32_t[]){N1_PEER_RING(4)}, 4);
            cpu_physical_memory_write(0x46c8011c, (uint32_t[]){N1_PEER_RC(16)}, 4);
            cpu_physical_memory_write(0x46480110, (uint32_t[]){N1_PEER_RC(5)}, 4);
            cpu_physical_memory_write(0x46480114, (uint32_t[]){N1_PEER_RING(5)}, 4);
            cpu_physical_memory_write(0x4648011c, (uint32_t[]){N1_PEER_RC(17)}, 4);
#undef N1_PEER_RC
#undef N1_PEER_RING
        }
    }
    int i;

    /*
     * Boot peer-doorbell skip: the firmware rewrites the config cell
     * 0x1098584 at runtime, so patch the LOOP instead — the spin
     * prologue 'mov w1,#1; str w1,[x0]; ldr; cbnz' becomes
     * 'mov w1,#0' so the stored/read value is 0 and cbnz falls
     * through (0x10003f4-0x1000404).
     */
    if (!s->unpatched) {
        uint32_t mov0 = 0x52800001;      /* movz w1, #0 */

        cpu_physical_memory_write(0x10003f4, &mov0, 4);
    }

    /*
     * v1.0-ae: seed the device-VA arena-3 descriptors (consumed once
     * at MMU init; zero in the image => RTK_vm_map_device returns
     * NULL forever and the boot thread retries window mapping
     * endlessly — the census-observed mapper livelock).  Generous
     * 64MB arena at 0x4c000000 (observed dynamic radio-window VAs
     * 0x4c8..0x4f2); secondary = same base.
     */
    if (!s->unpatched) {
        uint64_t arena_base = 0x4c000000;
        uint64_t arena_size16k = 0x400;      /* 64MB in 16K units */
        uint64_t arena_secondary = 0x4c000000;

        cpu_physical_memory_write(0x1162b68, &arena_base, 8);
        cpu_physical_memory_write(0x1162b70, &arena_size16k, 8);
        cpu_physical_memory_write(0x1162b78, &arena_secondary, 8);
    }

    /* N1_BREAK breakpoints */
    arm_n1_brk_count = 0;
    {
        extern int arm_n1_brk_left[16];
        const char *loops = getenv("N1_BREAK_LOOP");
        int left = loops ? atoi(loops) : 1;
        int i2;

        for (i2 = 0; i2 < 16; i2++) {
            arm_n1_brk_left[i2] = left;
        }
    }
    for (i = 0; i < s->brk_hook_n && i < 16; i++) {
        uint32_t brkinsn = 0xd4200000u | ((0x700u + i) << 5);

        cpu_physical_memory_read(s->brk_hook_addrs[i],
                                 &arm_n1_brk_orig[i], 4);
        cpu_physical_memory_write(s->brk_hook_addrs[i], &brkinsn, 4);
        arm_n1_brk_addr[i] = s->brk_hook_addrs[i];
        arm_n1_brk_count++;
        info_report("n1-wifi duo: N1BREAK #%d @0x%x (reset-hook)",
                    i, (unsigned)s->brk_hook_addrs[i]);
    }

    /*
     * v1.0-ao: N1_PATCH="va:hexbytes[,va:hexbytes...]" — raw firmware
     * patches applied at reset (any loaded segment).  Hex bytes are
     * written verbatim; useful to NOP out waits without a rebuild.
     */
    {
        const char *pp = getenv("N1_PATCH");

        while (pp && *pp) {
            uint64_t va;
            uint8_t bytes[64];
            int nb = 0;

            if (sscanf(pp, "%li:%2hhx", (long *)&va, &bytes[0]) != 1 + 1) {
                break;
            }
            pp = strchr(pp, ':') + 1;
            while (*pp && nb < 64) {
                unsigned b;

                if (sscanf(pp, "%2x", &b) == 1 && pp[0] && pp[1]) {
                    bytes[nb++] = b;
                    pp += 2;
                } else {
                    break;
                }
            }
            cpu_physical_memory_write(va, bytes, nb);
            info_report("n1-wifi duo: N1_PATCH 0x%llx <- %d bytes",
                        (unsigned long long)va, nb);
            pp = (*pp == ',') ? pp + 1 : NULL;
        }
    }
    n1_datapath_reset();
    if (getenv("N1_LMAC")) {
        n1_lmac_reset();
        n1_scan_reset();
    }
}

/*
 * Host-side doorbell poker.  N1_WIFI_DOORBELL accepts a comma-separated
 * sequence "0xVALUE[@ms][,0xVALUE[@ms]...]"; each entry pulses its value
 * into the command word at 0x42569108 and clears it 100ms later.  This
 * drives the firmware's power-management dispatcher (0x141f9c).
 */
#define N1_WIFI_DOORBELL_DEFAULT 0x42569108

static void n1_wifi_doorbell_pulse(void *opaque)
{
    N1WifiMachineState *s = opaque;
    uint32_t v = s->doorbell_clearing ? 0 : s->doorbell_seq[s->doorbell_idx];
    int i;

    /* Host pokes land just before the doorbell set edge. */
    for (i = 0; i < s->poke_count && !s->doorbell_clearing; i++) {
        uint32_t pv = s->poke_val[i];

        cpu_physical_memory_write(s->poke_addr[i], &pv, 4);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: poke 0x%x <- 0x%x\n",
                      (uint32_t)s->poke_addr[i], pv);
    }
    cpu_physical_memory_write(s->doorbell_addr, &v, 4);
    s->doorbell_fired = true;
    qemu_log_mask(LOG_UNIMP, "n1-wifi: doorbell[%d] %s 0x%x"
                  " (wr=%" PRIu64 ")\n", s->doorbell_idx,
                  s->doorbell_clearing ? "clear" : "set", v,
                  s->mmio_write_count);
    if (!s->doorbell_clearing) {
        s->doorbell_clearing = true;
        timer_mod(s->doorbell_timer,
                  qemu_clock_get_ns(n1_harness_clock()) + 100000000);
    } else {
        s->doorbell_clearing = false;
        if (++s->doorbell_idx < s->doorbell_count) {
            /* r9 (T0): 64-bit math — unsigned*1000000 wrapped mod 2^32
             * (40000 ms landed at ~1.345 s, not 40 s).  Behaviour for
             * delays below ~43 s is unchanged. */
            timer_mod(s->doorbell_timer,
                      qemu_clock_get_ns(n1_harness_clock()) +
                      (uint64_t)s->doorbell_delay_ms[s->doorbell_idx] * 1000000);
        }
    }
}

static void n1_wifi_load_segments(N1WifiMachineState *s, MachineState *machine,
                                  Error **errp)
{
    const char *spec = machine->firmware;
    gsize json_len = 0, payload_len = 0;
    gchar *json_text = NULL;
    GError *gerr = NULL;
    Error *local_err = NULL;
    QObject *qobj;
    QDict *root;
    const char *payload_name;
    char *payload_path;
    g_autofree uint8_t *payload = NULL;
    QList *segments;
    QListEntry *ent;
    int n = 0;

    if (!spec) {
        error_setg(errp, "n1-wifi requires -bios aciw-segments.json");
        return;
    }
    if (!g_file_get_contents(spec, &json_text, &json_len, &gerr)) {
        error_setg(errp, "cannot read %s: %s", spec, gerr->message);
        return;
    }
    qobj = qobject_from_json(json_text, &local_err);
    if (local_err) {
        error_propagate(errp, local_err);
        return;
    }
    root = qobject_to(QDict, qobj);
    payload_name = qdict_get_str(root, "payload");
    payload_path = g_build_filename(g_path_get_dirname(spec), payload_name,
                                    NULL);
    if (!g_file_get_contents(payload_path, (gchar **)&payload,
                             &payload_len, &gerr)) {
        error_setg(errp, "cannot read %s: %s", payload_path, gerr->message);
        return;
    }

    segments = qdict_get_qlist(root, "segments");
    QLIST_FOREACH_ENTRY(segments, ent) {
        QDict *seg = qobject_to(QDict, qlist_entry_obj(ent));
        uint64_t va = qdict_get_int(seg, "va");
        uint64_t file_off = qdict_get_int(seg, "file_off");
        uint64_t file_size = qdict_get_int(seg, "file_size");
        uint64_t mem_size = qdict_get_int(seg, "mem_size");
        const char *name = qdict_get_str(seg, "name");

        if (file_off > payload_len || file_size > payload_len - file_off ||
            mem_size < file_size) {
            error_setg(errp, "invalid payload range for %s", name);
            g_free(payload_path);
            return;
        }

        /*
         * Back every segment outside the pre-mapped RAM windows (low
         * 32M @0x100000, __DATA 1M @0x20000000, PRAM @0x42000000) with
         * real RAM: the firmware treats mem-only sections (__RXCLSF,
         * __REGSRA, __REG_DB, ...) as SRAM and publishes host buffers
         * there; without backing, read-backs hit the catch-all and
         * lost their data.
         */
        if ((va < 0x100000 || va >= 0x2100000) &&
            (va < 0x20000000 || va >= 0x20100000) &&
            (va < 0x42000000 || va >= 0x420c0000) &&
            s->seg_ram_count < 16) {
            uint64_t sz = (mem_size + 0xfff) & ~0xfffULL;
            int i = s->seg_ram_count++;

            memory_region_init_ram(&s->seg_ram[i], NULL, "n1-wifi.seg",
                                   sz, &error_fatal);
            memory_region_add_subregion(get_system_memory(), va,
                                        &s->seg_ram[i]);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RAM backing for %s"
                          " @0x%" PRIx64 " (+0x%" PRIx64 ")\n", name, va,
                          sz);
        }
        if (file_size) {
            cpu_physical_memory_write(va, payload + file_off, file_size);
        }
        if (mem_size > file_size) {
            address_space_set(&address_space_memory, va + file_size, 0,
                              mem_size - file_size, MEMTXATTRS_UNSPECIFIED);
        }
        info_report("n1-wifi: segment %-8s va=0x%" PRIx64 " file=0x%" PRIx64
                    " mem=0x%" PRIx64, name, va, file_size, mem_size);
        n++;
    }
    info_report("n1-wifi: loaded %d segments from %s", n, spec);
    if (s->unpatched) {
        size_t loaded = 0;
        unsigned count = 0;

        QLIST_FOREACH_ENTRY(segments, ent) {
            QDict *seg = qobject_to(QDict, qlist_entry_obj(ent));
            uint64_t off = qdict_get_int(seg, "file_off");
            uint64_t len = qdict_get_int(seg, "file_size");
            uint64_t va = qdict_get_int(seg, "va");

            if (!len) {
                continue;
            }
            if (!n1_image_matches(va, payload + off, len)) {
                error_setg(errp, "UMAC load mismatch for %s",
                           qdict_get_str(seg, "name"));
                g_free(payload_path);
                return;
            }
            loaded += len;
            count++;
        }
        qemu_log_mask(LOG_UNIMP, "n1-image: aciw load %u segments %zu bytes matched\n",
                      count, loaded);
        s->aciw_image = g_bytes_new_take(g_steal_pointer(&payload), payload_len);
    }
    g_free(payload_path);
}

static void n1_wifi_init(MachineState *machine)
{
    N1WifiMachineState *s = N1_WIFI_MACHINE(machine);
    MemoryRegion *system_memory = get_system_memory();
    DeviceState *armv7m;
    Error *err = NULL;

    s->unpatched = g_strcmp0(getenv("N1_UNPATCHED"), "1") == 0;
    if (s->unpatched) {
        /* Do not let a stale debug environment silently change an image. */
        static const char *const incompatible[] = {
            "N1_PATCH", "N1_BREAK", "N1_GPATCH", "N1_GCALL", "N1_GDATA",
            "N1_CONNECT", "N1_DUO_EVENT", "N1_RKOS_INJECT", "N1_SEQ",
            "N1_SIGNAL_RESTORE", "N1_COR_FIXUP", "N1_WORKER_WAKE",
            "N1_Q0SYNTH", "N1_FORCECALL", "N1_TX_FORCE", "N1_TX_GRANT",
            "N1_RX_NOASSERT", "N1_RX_NOTICK", "N1_RX_FIXTRAMP",
            "N1_RX_NOPUB", "N1_RX_POKE", "N1_WIFI_POKE", "N1_HEAL",
            "N1_WIFI_DOORBELL_ADDR", "N1_WIFI_CTX_POISON",
        };
        for (size_t i = 0; i < ARRAY_SIZE(incompatible); i++) {
            if (getenv(incompatible[i])) {
                error_report("N1_UNPATCHED conflicts with %s", incompatible[i]);
                exit(EXIT_FAILURE);
            }
        }
        if (!getenv("N1_IPC_PEER") || !getenv("N1_RKOS_BIOS")) {
            error_report("N1_UNPATCHED requires N1_IPC_PEER and N1_RKOS_BIOS");
            exit(EXIT_FAILURE);
        }
    }
    if (!tcg_enabled() && !qtest_enabled()) {
        error_report("n1-wifi currently requires TCG acceleration");
        exit(EXIT_FAILURE);
    }

    s->sticky_regs = g_hash_table_new(g_direct_hash, g_direct_equal);
    s->seen_addrs = g_hash_table_new(g_direct_hash, g_direct_equal);

    if (getenv("N1_RKOS_BIOS")) {
        /* Duo: UMAC gets only its own 6M (segments end 0x5baffc);
         * the default 32M window would overlap the rkos image. */
        memory_region_init_alias(&s->umac_ram_alias, OBJECT(machine),
                                 "n1-wifi.umac-alias", machine->ram, 0,
                                 6 * MiB);
        memory_region_add_subregion(system_memory, 0x100000,
                                    &s->umac_ram_alias);
    } else {
        memory_region_add_subregion(system_memory, 0x100000, machine->ram);
    }

    /*
     * The FWSG image places __DATA at 0x20000000 and X__PRAM at
     * 0x42000000 — separate SRAM banks on the die, far outside the
     * low code window.  aciw's reset code loads its initial MSP from
     * a __DATA global, so these banks must be real RAM.
     */
    memory_region_init_ram(&s->data_ram, NULL, "n1-wifi.data",
                           1 * MiB, &error_fatal);
    memory_region_add_subregion(system_memory, 0x20000000, &s->data_ram);
    /* v1.0-dy (N1_GDMA=1): GDMA source pages for the MSWP promote
     * (0x43b00000 + page*0x4000 -> data_20047760 + page*0x4000).
     * Without this backing the src reads return 0 and the firmware's
     * own MSWP_PromoteDone validation rejects the copied page. */
    if (getenv("N1_GDMA")) {
        memory_region_init_ram(&s->gdma_src_ram, NULL,
                               "n1-wifi.gdma-src",
                               getenv("N1_MSWP") ? 0xc8000 : 0x40000,
                               &error_fatal);
        memory_region_add_subregion(system_memory, 0x43b00000,
                                    &s->gdma_src_ram);
    }
    memory_region_init_ram(&s->pram_ram, NULL, "n1-wifi.pram",
                           768 * KiB, &error_fatal);
    memory_region_add_subregion(system_memory, 0x42000000, &s->pram_ram);

    memory_region_init_io(&s->wifi_mmio, OBJECT(machine), &n1_wifi_soc_ops, s,
                          "n1-wifi.soc-mmio", N1_WIFI_CATCHALL_SIZE);
    memory_region_add_subregion_overlap(system_memory, N1_WIFI_CATCHALL_BASE,
                                        &s->wifi_mmio, -1000);

    /*
     * The armv7m CPU resets (and fetches its initial SP/PC) during
     * container realize, before the segments land.  Point init-svtor at
     * the image's vector table so reset picks up SP=[0x100000] (0 by
     * design — the firmware sets MSP itself) and PC=[0x100004].
     */

    /*
     * v1.0-cg (ext-kernel v2): the 0x600000 window is the UMAC's MASK
     * ROM — a fixed runtime library the firmware calls through 60
     * frozen entry points (0x600000..0x600e68, __ROM_DT veneer table
     * at 0x18fe00).  ROM code must be RAM-resident
     * for TCG, so the window is backed by the low RAM alias and
     * written at init:
     *
     *   N1_ROM_IMAGE=<path>  load a REAL dumped ROM image (from a
     *                        live device) over the whole 0x600000
     *                        ..0x602000 window — overrides everything
     *                        below when the file exists.
     *   default:             synthesised ROM (tools/rom/) — real
     *                        guest-executed thumb code: 4-byte B.W
     *                        thunks at the 60 frozen VMAs, DSLL8
     *                        list ops implemented for real (WRKT
     *                        worker dispatch), the four v1.0-e
     *                        specials preserved as C, honest ret-0
     *                        fallback for the rest.  Per-entry call
     *                        counters at 0x443f00 are dumped by the
     *                        progress timer ("ROM-STATS").
     *   N1_ROM_QUEUES=1:     the coreif work-queue family (0x6007d2,
     *                        0x600816, 0x60083e, 0x60086e, 0x600872)
     *                        works for real; the image default keeps the
     *                        ret-0 stub behaviour (switch cell 0x601fe0).
     *   N1_ROM_SYNTH=0:      old v1.0-e stub page (A/B fallback).
     */
    {
        const char *rom_img = getenv("N1_ROM_IMAGE");
        const char *synth_off = getenv("N1_ROM_SYNTH");
        bool done = false;

        if (rom_img && g_file_test(rom_img, G_FILE_TEST_EXISTS)) {
            gsize len = 0;
            gchar *bytes = NULL;

            if (g_file_get_contents(rom_img, &bytes, &len, NULL) &&
                len >= 0x1000 && len <= 0x2000) {
                cpu_physical_memory_write(0x600000, (uint8_t *)bytes, len);
                info_report("n1-wifi: ROM image %s (0x%lx bytes) @0x600000",
                            rom_img, (unsigned long)len);
                done = true;
            } else {
                info_report("n1-wifi: N1_ROM_IMAGE %s unreadable/odd size"
                            " — falling back to synth ROM", rom_img);
            }
            g_free(bytes);
        }
        if (!done && !(synth_off && !strtoul(synth_off, NULL, 0))) {
            extern const uint8_t n1_rom_synth[0x2000];

            cpu_physical_memory_write(0x600000, n1_rom_synth, 0x2000);
            info_report("n1-wifi: synthesised mask ROM @0x600000"
                        " (60 entries, DSLL8 real, stats @0x443f00 (RAM))");
            if (getenv("N1_ROM_QUEUES")) {
                static const uint8_t one[4] = { 1, 0, 0, 0 };

                cpu_physical_memory_write(0x601fe0, one, 4);
                info_report("n1-wifi: N1_ROM_QUEUES — coreif work-queue"
                            " functions enabled (switch @0x601fe0)");
            }
            done = true;
        }
        if (!done) {
            static const uint8_t stub[4] = { 0x00, 0x20, 0x70, 0x47 };
            uint8_t page[0x1000];
            int i;

            for (i = 0; i < 0x1000; i += 4) {
                memcpy(page + i, stub, 4);
            }
            cpu_physical_memory_write(0x600000, page, sizeof(page));
            /* timer/event service specials (BN-verified encodings):
             * 0x600444 must return non-zero (assert-checked at 7
             * sites); 0x60039c reports "no pending event" via
             * far-future deadline; 0x6003f8 reports type 1. */
            cpu_physical_memory_write(0x600444,
                                      (uint8_t[]){ 0x01, 0x20, 0x70, 0x47 },
                                      4);
            cpu_physical_memory_write(0x60039c,
                                      (uint8_t[]){ 0x4f, 0xf6, 0xff, 0x73,
                                                   0xc7, 0xf6, 0xff, 0x73,
                                                   0x13, 0x60, 0x00, 0x20,
                                                   0x70, 0x47 }, 14);
            cpu_physical_memory_write(0x6003f8,
                                      (uint8_t[]){ 0x01, 0x23, 0x13, 0x70,
                                                   0x00, 0x20, 0x70, 0x47 },
                                      8);
            /* 0x60057c queue ctor: store the caller's slot-state
             * array into queue+4 (the one field read back) */
            cpu_physical_memory_write(0x60057c,
                                      (uint8_t[]){ 0x42, 0x60, 0x00, 0x20,
                                                   0x70, 0x47 }, 6);
            info_report("n1-wifi: ext-service stub page @0x600000"
                        " (v1.0-e legacy, N1_ROM_SYNTH=0)");
        }
    }

    /*
     * v1.0-b: ipc_ep_send_be (0x121324) always succeeds.  The UMAC's
     * ctm_open_config_rings_testmode asserts on its return value while
     * the co-CPU consumer of the endpoint-1/queue-3 rings is not yet
     * modeled end-to-end; the message payload is still written into
     * the shared command structures, so the CCPU side can observe it.
     */
    if (!s->unpatched) {
        static const uint8_t ret0[] = { 0x00, 0x20, 0x70, 0x47 };
        uint8_t rb[4];

        cpu_physical_memory_write(0x121324, ret0, sizeof(ret0));
        cpu_physical_memory_read(0x121324, rb, 4);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: ipc_ep_send_be ret0 patch"
                      " rb=%02x%02x%02x%02x\n", rb[0], rb[1], rb[2],
                      rb[3]);
    }

    /* HW-logger capture (see n1-logger.c). */
    s->logger = qdev_new("n1-logger");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(s->logger), &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x43c08000,
                                        sysbus_mmio_get_region(
                                            SYS_BUS_DEVICE(s->logger), 0), 1);

    /*
     * PMU power-gate ACK cluster (0x49004060/68/b8/c0: firmware writes
     * 0x100 then polls bit 8) and the sideband latches at 0x4420xxxx/
     * 0x44a0xxxx: plain read-as-written RAM, so the polls succeed.
     * Without these the PMU gates time out -> udf #0 -> UMAC crash
     * handler parks the boot at n1-log=167.
     */
    memory_region_init_ram(&s->pmu_ack_ram, NULL, "n1-wifi.pmu-ack",
                           0x100, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x49004000,
                                        &s->pmu_ack_ram, 1);
    memory_region_init_ram(&s->latch42_ram, NULL, "n1-wifi.latch42",
                           0x100, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x44200000,
                                        &s->latch42_ram, 1);
    memory_region_init_ram(&s->latch4a_ram, NULL, "n1-wifi.latch4a",
                           0x100, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x44a00000,
                                        &s->latch4a_ram, 1);
    memory_region_init_io(&s->tick_mr, OBJECT(machine), &n1_tick_ops, s,
                          "n1-wifi.tick", 8);
    /* The WFL control block below includes the live counter. Keep its
     * +0x2c high / +0x30 low words above the sticky register overlay. */
    memory_region_add_subregion_overlap(system_memory, 0x43c0c02c,
                                        &s->tick_mr, 3);

    /*
     * v1.0-dz (N1_OS_TICK=1, R8.2b): the WFL timer block 0x43c0c000 —
     * compare registers, W1C status and the OS-tick interrupt
     * (exception 134).
     * Default OFF: without the knob the block stays on the catch-all.
     */
    if (getenv("N1_OS_TICK")) {
        memset(&wfl_tick, 0, sizeof(wfl_tick));
        memory_region_init_io(&wfl_tick.mr, OBJECT(machine),
                              &wfl_tick_ops, s, "n1-wifi.wfl-tick", 0x50);
        memory_region_add_subregion_overlap(system_memory, 0x43c0c000,
                                            &wfl_tick.mr, 2);
        wfl_tick.tmr = timer_new_ns(QEMU_CLOCK_VIRTUAL, wfl_tick_check,
                                    s);
        timer_mod(wfl_tick.tmr, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  500000);
        info_report("n1-wifi: WFL OS-tick block armed (0x43c0c000,"
                    " exception 134, 500 us poll)\n");
    }

    /* rkos ring-pool windows (0x42600000/0x42680000/0x42808000):
     * identity-mapped by the marker-row guard; back them with RAM. */
    memory_region_init_ram(&s->pool_win_ram, NULL, "n1-wifi.pool-win",
                           0x800000, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x42600000,
                                        &s->pool_win_ram, 1);

    /*
     * IPC transport alias window 0x43400000 (1MB): alias of the
     * UMAC SRAM pool based at *(0x2001cbc4)=0x20025ef0 — every
     * transport/GDMA address is computed into this window.
     */
    memory_region_init_alias(&s->alias434, OBJECT(machine),
                             "n1-wifi.alias434", &s->data_ram,
                             0x25ef0, 0x100000 - 0x25ef0);
    memory_region_add_subregion_overlap(system_memory, 0x43400000,
                                        &s->alias434, 1);

    /* IPC instance-0 peer-DB window (0x42e08000) + doorbells
     * (B[0]=0x42d00000).  Prefill the fake DB: six queue
     * remote-control fields (+0xc..+0x20) and +0x2c/0x30/0x34/0x60/
     * +0x64 all non-zero, pointing at a scratch page. */
    memory_region_init_io(&s->dbwin_mmio, OBJECT(machine), &n1_dbwin_ops,
                          (void *)(uintptr_t)N1_FAKE_DB,
                          "n1-wifi.dbwin", 0x1000);
    memory_region_add_subregion_overlap(system_memory, 0x42e08000,
                                        &s->dbwin_mmio, 1);
    /* sibling per-instance cells the publisher tail dereferences:
     * str [*(0x42808014)+0x38] and [*(0x45a08014)+0x30] */
    memory_region_init_io(&s->dbwin2_mmio, OBJECT(machine), &n1_dbwin_ops,
                          (void *)(uintptr_t)0x42630000ULL,
                          "n1-wifi.dbwin2", 0x1000);
    memory_region_add_subregion_overlap(system_memory, 0x42808000,
                                        &s->dbwin2_mmio, 1);
    memory_region_init_io(&s->dbwin3_mmio, OBJECT(machine), &n1_dbwin_ops,
                          (void *)(uintptr_t)0x42630040ULL,
                          "n1-wifi.dbwin3", 0x1000);
    memory_region_add_subregion_overlap(system_memory, 0x45a08000,
                                        &s->dbwin3_mmio, 1);
    /* interface windows A[2]/A[3] (0x46c80000/0x46480000): step 0x15
     * reads *(A[i]+0x14) as an interface struct and ORs 6 into +8;
     * kernel-written on real HW — RAM + prefilled pointers */
    memory_region_init_ram(&s->dbwin2_ram, NULL, "n1-wifi.dbwin2",
                           0x1000, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x46c80000,
                                        &s->dbwin2_ram, 1);
    memory_region_init_ram(&s->dbwin4_ram, NULL, "n1-wifi.dbwin4",
                           0x1000, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x46480000,
                                        &s->dbwin4_ram, 1);
    {
        uint32_t p2 = 0x46c80100, p3 = 0x46480100;

        cpu_physical_memory_write(0x46c80014, &p2, 4);
        cpu_physical_memory_write(0x46480014, &p3, 4);
        /*
         * v1.0-dz (R8.1): the CP2/CP3 interface structs' queue-pair
         * cells.  IPC_InitOutbox cases 2/3 (the cpu-2/3 connects, now
         * delivered by the honest peer) read struct+0x10/+0x14/+0x1c
         * as the remote-control addresses — zeros trip the assert in
         * CORE_INFRA_IPC_update_queue_remote_control_address (0x10195c
         * udf, live).  Point them at the port-state cells of ports
         * 4/5 (0x2008bb44 + 0x18*p) — the peer model advances the
         * ridx there when it consumes.
         */
        {
            uint32_t ps4 = 0x2008bba4u, ps5 = 0x2008bbbcu;

            cpu_physical_memory_write(0x46c80110, &ps4, 4);
            cpu_physical_memory_write(0x46c80114, &ps4, 4);
            cpu_physical_memory_write(0x46c8011c, &ps4, 4);
            cpu_physical_memory_write(0x46480110, &ps5, 4);
            cpu_physical_memory_write(0x46480114, &ps5, 4);
            cpu_physical_memory_write(0x4648011c, &ps5, 4);
        }
    }
    /* co-CPU RPC mailbox: RAM block + synchronous ACK stub at +4 */
    memory_region_init_ram(&s->rpc_ram, NULL, "n1-wifi.rpc",
                           0x4800, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x42500000,
                                        &s->rpc_ram, 1);
    memory_region_init_io(&s->rpc_ack, OBJECT(machine), &n1_rpc_ack_ops,
                          s, "n1-wifi.rpc-ack", 4);
    memory_region_add_subregion_overlap(system_memory, 0x42500004,
                                        &s->rpc_ack, 2);
    if (s->unpatched) {
        memory_region_init_io(&s->rpc_owners, OBJECT(machine),
                              &n1_rpc_owner_ops, &s->rpc_ram,
                              "n1-wifi.rpc-owners", 0x4000);
        memory_region_add_subregion_overlap(system_memory, 0x4250c000,
                                            &s->rpc_owners, 2);
    }
    memory_region_init_io(&s->ccpu_door, OBJECT(machine),
                          &n1_rpc_bank_ops, s, "n1-wifi.rpc-bank",
                          0x100);
    memory_region_add_subregion_overlap(system_memory, 0x4c800100,
                                        &s->ccpu_door, 2);
    /* WFL doorbell blocks + the four status-register views */
    {
        static const struct {
            hwaddr base, cell;
            bool umac;
            unsigned idx;
            const MemoryRegionOps *ops;
        } wfl[] = {
            { 0x44100000, 0x44100a64, false, 0,
              &n1_wfl_st_0_0_ops },
            { 0x44900000, 0x44900a64, false, 1,
              &n1_wfl_st_0_1_ops },
            { 0x44210000, 0x44210a64, false, 0,
              &n1_wfl_st_0_0_ops },
            { 0x44a10000, 0x44a10a64, false, 1,
              &n1_wfl_st_0_1_ops },
            { 0x44400000, 0x44400a64, true, 0,
              &n1_wfl_st_1_0_ops },
            { 0x44c00000, 0x44c00a64, true, 1,
              &n1_wfl_st_1_1_ops },
        };
        int i;

        memory_region_init_ram(&s->wfl2g_ram, NULL, "n1-wifi.wfl2g",
                               0x28000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44100000,
                                            &s->wfl2g_ram, 1);
        memory_region_init_ram(&s->wfl5g_ram, NULL, "n1-wifi.wfl5g",
                               0x28000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44900000,
                                            &s->wfl5g_ram, 1);
        /*
         * Window views the CCPU publishes its connect descriptors
         * into (rkos window table 0x10c6910): msg windows
         * 0x44210000/0x44a10000 (0x10000, descriptor ptr at +0x14)
         * and page-map windows 0x44080000/0x44880000 (0x30000).
         * The UMAC connect (0x4fa1dc cases 6/7) reads *(win+0x14)
         * and maps the described pages — unassigned views starved
         * it into the recv park.
         */
        memory_region_init_ram(&s->win_4421, NULL, "n1-wifi.win4421",
                               0x10000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44210000,
                                            &s->win_4421, 1);
        memory_region_init_ram(&s->win_44a1, NULL, "n1-wifi.win44a1",
                               0x10000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44a10000,
                                            &s->win_44a1, 1);
        memory_region_init_ram(&s->win_4408, NULL, "n1-wifi.win4408",
                               0x30000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44080000,
                                            &s->win_4408, 1);
        memory_region_init_ram(&s->win_4488, NULL, "n1-wifi.win4488",
                               0x30000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44880000,
                                            &s->win_4488, 1);
        /* CCPU publishes at PA 0x58210000 etc; UMAC reads the
         * umac_va = pa - 0x14000000 view — alias the same backing.
         * Also the {0x44310000,0x900}/{0x4468e000,0x2000} window
         * tuples and the 0x49c00000+0x180000 manifest region. */
        memory_region_init_ram(&s->win_4431, NULL, "n1-wifi.win4431",
                               0x900, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x44310000,
                                            &s->win_4431, 1);
        memory_region_init_ram(&s->win_4468, NULL, "n1-wifi.win4468",
                               0x2000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x4468e000,
                                            &s->win_4468, 1);
        memory_region_init_alias(&s->alias_5821, OBJECT(machine),
                                 "n1-wifi.a5821", &s->win_4421, 0,
                                 0x10000);
        memory_region_add_subregion_overlap(system_memory, 0x58210000,
                                            &s->alias_5821, 1);
        memory_region_init_alias(&s->alias_58a1, OBJECT(machine),
                                 "n1-wifi.a58a1", &s->win_44a1, 0,
                                 0x10000);
        memory_region_add_subregion_overlap(system_memory, 0x58a10000,
                                            &s->alias_58a1, 1);
        memory_region_init_alias(&s->alias_5831, OBJECT(machine),
                                 "n1-wifi.a5831", &s->win_4431, 0,
                                 0x900);
        memory_region_add_subregion_overlap(system_memory, 0x58310000,
                                            &s->alias_5831, 1);
        memory_region_init_alias(&s->alias_5868, OBJECT(machine),
                                 "n1-wifi.a5868", &s->win_4468, 0,
                                 0x2000);
        memory_region_add_subregion_overlap(system_memory, 0x5868e000,
                                            &s->alias_5868, 1);
        memory_region_init_ram(&s->ram_49c0, NULL, "n1-wifi.r49c0",
                               0x180000, &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x49c00000,
                                        &s->ram_49c0, 1);
        for (i = 0; i < 6; i++) {
            char name[32];

            /* X__RT_RA + 0xa64 belongs to the primary IPC ring in
             * both LMAC images. Only the doorbell windows echo tags. */
            if ((i == 2 || i == 3) && getenv("N1_LMAC")) {
                continue;
            }
            snprintf(name, sizeof(name), "n1-wifi.wfl-st%d", i);
            memory_region_init_io(&s->wfl_st[i], OBJECT(machine),
                                  wfl[i].ops, s, name, 4);
            memory_region_add_subregion_overlap(system_memory,
                                                wfl[i].cell,
                                                &s->wfl_st[i], 2);
        }
    }
    memory_region_init_ram(&s->dbell_ram, NULL, "n1-wifi.dbell",
                           0x1000, &error_fatal);
    memory_region_add_subregion_overlap(system_memory, 0x42d00000,
                                        &s->dbell_ram, 1);
    {
        int i;

        for (i = 0; i < 6; i++) {
            cpu_physical_memory_write(N1_FAKE_DB + 0xc + 4 * i,
                                      &(uint32_t){ 0 }, 4);
        }
        /* six non-zero queue remote-control addresses */
        for (i = 0; i < 6; i++) {
            uint32_t v = N1_FAKE_SC + 0x40 * i;

            cpu_physical_memory_write(N1_FAKE_DB + 0xc + 4 * i, &v, 4);
        }
        for (i = 0; i < 4; i++) {
            uint32_t v = N1_FAKE_SC + 0x200 + 0x40 * i;

            cpu_physical_memory_write(N1_FAKE_DB + 0x2c + 4 * i, &v, 4);
        }
        {
            uint32_t v = N1_FAKE_SC + 0x300;

            cpu_physical_memory_write(N1_FAKE_DB + 0x60, &v, 4);
            cpu_physical_memory_write(N1_FAKE_DB + 0x64, &v, 4);
        }
        /* remaining DB fields (version/TLV blob +0x28 and the
         * +0x20/+0x30 family): NULL here faults as NULL+0x38 under
         * the firmware's MPU null-page guard — point at scratch. */
        {
            static const int offs[] = { 0x20, 0x24, 0x28, 0x2c, 0x30,
                                        0x34 };
            int i;

            for (i = 0; i < 6; i++) {
                uint32_t v = N1_FAKE_SC + 0x400 + 0x40 * i;

                cpu_physical_memory_write(N1_FAKE_DB + offs[i], &v, 4);
            }
        }
        info_report("n1-wifi: fake peer DB @0x%llx (sc 0x%llx)",
                    (unsigned long long)N1_FAKE_DB,
                    (unsigned long long)N1_FAKE_SC);
    }

    armv7m = qdev_new(TYPE_ARMV7M);
    qdev_prop_set_string(armv7m, "cpu-type", machine->cpu_type);
    {
        /* v1.0-dt (R3.1): the firmware's kernel IRQ init (op 1,
         * sub_178e44) checks nirq = *(0x2000cbf8) = 0xE8 (232 lines)
         * against the NVIC capacity (ICTR<<5)+0x20.  QEMU's ICTR =
         * ((num_irq-16)/32)-1, so num_irq=240 -> capacity 0xE0 < 0xE8
         * and the WHOLE kernel IRQ init is skipped (no VTOR switch to
         * the kernel table 0x180c00, no priorities, no handler
         * table).  The real part reports ICTR=7 -> capacity 0x100
         * >= 0xE8; N1_NUMIRQ=272 reproduces that. */
        /* v1.0-dt: default 272 — the firmware's own kernel IRQ init
         * (op 1, sub_178e44) requires capacity (ICTR<<5)+0x20 >=
         * nirq = *(0x2000cbf8) = 0xE8 (232); QEMU's ICTR with 272
         * lines = 7 -> capacity 0x100 >= 0xE8 (with the old 240 the
         * capacity was 0xE0 < 0xE8 and the whole kernel IRQ init was
         * skipped).  Verified live at 272: VTOR switches to the
         * kernel table 0x180c00, slot 34 = 0x178a59, priorities
         * written (DIPR 18 = 0x80), boot reaches 0x64 + INITDONE,
         * selftest 48/48.  N1_NUMIRQ overrides for A/B. */
        unsigned nirq = 272;
        const char *ni = getenv("N1_NUMIRQ");

        if (ni && strtoul(ni, NULL, 0) >= 32) {
            nirq = (unsigned)strtoul(ni, NULL, 0);
        }
        qdev_prop_set_uint32(armv7m, "num-irq", nirq);
        info_report("n1-wifi: armv7m num-irq=%u%s", nirq,
                    ni ? " (N1_NUMIRQ)" : " (default, kernel ICTR>=7)");
    }
    qdev_prop_set_uint32(armv7m, "init-svtor", 0x100000);
    qdev_prop_set_uint32(armv7m, "init-nsvtor", 0x100000);
    qdev_prop_set_bit(armv7m, "enable-bitband", false);
    object_property_set_link(OBJECT(armv7m), "memory",
                             OBJECT(system_memory), &error_fatal);
    {
        Clock *cpuclk = clock_new(OBJECT(machine), "n1-wifi.cpuclk");
        Clock *refclk = clock_new(OBJECT(machine), "n1-wifi.refclk");

        clock_set_hz(cpuclk, 24 * 1000000);
        clock_set_hz(refclk, 32768);
        qdev_connect_clock_in(armv7m, "cpuclk", cpuclk);
        qdev_connect_clock_in(armv7m, "refclk", refclk);
    }
    sysbus_realize(SYS_BUS_DEVICE(armv7m), &error_fatal);
    s->armv7m = armv7m;
    /* The WFL register block is mapped before the first CPU exists.
     * Wire the UMAC NVIC only after its ARMv7M container is realized. */
    if (wfl_tick.tmr) {
        wfl_tick.nvic = ARM_CPU(first_cpu)->env.nvic;
    }
    /*
     * v1.0-ds (N1_UIC=1): the UMAC interrupt-controller block
     * 0x40000100 (enable words / priorities / event registers) plus
     * the pre-install of vector slot 0x22 (external IRQ 18) :=
     * sub_110934|1 at VTOR+0x88 = 0x100088 — the quick variant of
     * the kernel-ROM rom_irq_install. N1_ROM_IMAGE selects a ROM file.
     * Default OFF: without the knob the block stays
     * unassigned and the slot stays zero.
     */
    n1_air_init();
    if (getenv("N1_UIC") || getenv("N1_IPC_PEER") || n1_air_enabled()) {
        ARMCPU *ucpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

        /* r9: the honest peer kicks the latch 0x40000170 — without the
         * UIC block nothing pends exception 50 and the boot parks at
         * stage 0x19 (live-verified twice).  So the peer implies the
         * UIC, and says so. */
        if (!getenv("N1_UIC") && getenv("N1_IPC_PEER")) {
            info_report("n1-wifi: N1_IPC_PEER implies N1_UIC (the"
                        " latch kick needs the interrupt block)\n");
        }
        n1_uic_init(ucpu ? ucpu->env.nvic : NULL);
    }
    /*
     * v1.0-dz (N1_GDMA=1): the GDMA engine model — channel ctrl blocks
     * as MMIO (0x43c00000 / 0x43c04000), publication driven by the
     * driver's own door store (SendChannelLists -> ctrl+0x00/+0x04),
     * completions via ctrl+0x08/0x1c/0x24 and the firmware's own
     * exceptions 0x72 (channel 0) / 0x73 (channel 1).  See
     * hw/misc/n1-gdma.c; replaces the v1.0-dy timer engine.
     */
    if (getenv("N1_GDMA")) {
        ARMCPU *ucpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

        n1_gdma_init(ucpu ? ucpu->env.nvic : NULL);
    }
    /*
     * v1.0-dz (N1_IPC_PEER=1): arm the honest peer's 50 ms pace HERE —
     * the connect/ready must land before the firmware's mask waits run
     * their parked-wait shortcut (masks 0xff), and the first progress
     * tick (500 ms) is already too late.
     */
    if (getenv("N1_IPC_PEER")) {
        n1_ipc_peer_timer_arm(s);
    }
    n1_wifi_load_segments(s, machine, &err);
    if (err) {
        error_report_err(err);
        exit(EXIT_FAILURE);
    }


    /*
     * Install the board ID register only after loading __DATA. The
     * original data backing (0x66666666) and the TBOM placeholder in
     * __TEXT (0xffffffff) stay unchanged. The board must provide an
     * identity: CoexPlatformSpecificInit rejects both sentinel values.
     */
    memory_region_init_io(&s->plat_mmio, OBJECT(machine), &n1_plat_ops,
                          s, "n1-wifi.plat", 4);
    memory_region_add_subregion_overlap(system_memory, 0x2000ca08,
                                        &s->plat_mmio, 2);

    {
        const char *tw = getenv("N1_WIFI_TRACE_WIN");

        if (tw) {
            const char *colon = strchr(tw, ':');

            if (colon) {
                s->trace_win_base = strtoul(tw, NULL, 0);
                s->trace_win_size = strtoul(colon + 1, NULL, 0);
                info_report("n1-wifi: trace window 0x%lx +0x%lx",
                            (unsigned long)s->trace_win_base,
                            (unsigned long)s->trace_win_size);
            }
        }
    }
    if (getenv("N1_WIFI_CTX_POISON")) {
        /*
         * Dynamic RE: fill a scratch page with self-referential words
         * (offset i holds 0x200b0000+i) and publish its address as the
         * ACIPC context_info in every bank the firmware probes at boot.
         * Each parser read in the MMIO log then reveals which context
         * field is being consumed.
         */
        /* Main ACIPC bank at 0x42568000 (KB 11: doorbells +0x1004/30/50,
         * ipc_control +0x1028, context_info +0x10/0x14). */
        static const hwaddr banks[] = { 0x42568010 };
        uint32_t self = 0x43c20000;
        int i;

        s->ctx_poison = true;
        for (i = 0; i < ARRAY_SIZE(banks); i++) {
            cpu_physical_memory_write(banks[i], &self, 4);
            cpu_physical_memory_write(banks[i] + 4, &self, 4);
        }
        info_report("n1-wifi: context poison armed at 0x%x", self);
    }

    /*
     * The CPU fetched SP/PC from empty RAM when the armv7m container
     * realized it; reset again now that the segments (and the vector
     * table at 0x100000 via init-svtor) are in place.
     */
    cpu_reset(CPU(first_cpu));

    s->progress_timer = timer_new_ns(n1_harness_clock(), n1_wifi_progress, s);
    s->flag_timer = timer_new_ns(n1_harness_clock(), n1_wifi_flag_watch, s);
    timer_mod(s->flag_timer, qemu_clock_get_ns(n1_harness_clock()) + 1000000);
    s->ccpu_timer = timer_new_ns(n1_harness_clock(), n1_wifi_ccpu_sampler, s);

    /*
     * Duo mode: N1_RKOS_BIOS boots the CCPU (rkos, AArch64) alongside
     * the UMAC in one address space — the real chip runs both, and the
     * UMAC transport waits on CCPU endpoints (0x20-0x22).
     */
    if (getenv("N1_RKOS_BIOS")) {
        DeviceState *spmi, *aic;
        Object *rcpu;
        const char *rkos_path = getenv("N1_RKOS_BIOS");
        int64_t sz;

        /*
         * The UMAC low RAM (default 32M @0x100000) overlaps the rkos
         * image at 0x1000000, and the UMAC happily writes its own
         * scratch buffers there (seen at pc=0x61ddc0) — trampling the
         * rkos page tables (the abort storm).  Shrink the UMAC window
         * to just its segments (ends at 0x5baffc) and give rkos its
         * own region above 16MB.
         */
        memory_region_init_ram(&s->rkos_ram, NULL, "n1-duo.rkos",
                               32 * MiB, &error_fatal);
        memory_region_add_subregion(system_memory, 0x700000, &s->rkos_ram);
        /* Device window target (TCB +8): back 0x4de00000 with RAM. */
        memory_region_init_ram(&s->win_ram, NULL, "n1-duo.win",
                               2 * MiB, &error_fatal);
        memory_region_add_subregion(system_memory, 0x4de00000, &s->win_ram);

        {
            int i;

            for (i = 0; i < ARRAY_SIZE(n1_state_ack_bases); i++) {
                DeviceState *dev = qdev_new("n1-state-ack");

                sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
                memory_region_add_subregion_overlap(system_memory,
                                                    n1_state_ack_bases[i],
                                                    sysbus_mmio_get_region(
                                                        SYS_BUS_DEVICE(dev), 0),
                                                    1);
            }
        }

        spmi = qdev_new("n1-spmi");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(spmi), &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x49208000,
                                            sysbus_mmio_get_region(
                                                SYS_BUS_DEVICE(spmi), 0), 1);
        aic = qdev_new("n1-aic");
        s->duo_aic = aic;
        sysbus_realize_and_unref(SYS_BUS_DEVICE(aic), &error_fatal);
        memory_region_add_subregion_overlap(system_memory, 0x4a600000,
                                            sysbus_mmio_get_region(
                                                SYS_BUS_DEVICE(aic), 0), 1);

        rcpu = object_new("n1-arm-cpu");
        if (object_property_find(rcpu, "mp-affinity")) {
            /* rkos builds a per-CPU boot page table keyed on MPIDR;
             * the CCPU is the primary core (affinity 0) like solo. */
            object_property_set_int(rcpu, "mp-affinity", 0, &error_fatal);
        }
        if (object_property_find(rcpu, "has_el3")) {
            object_property_set_bool(rcpu, "has_el3", true, &error_fatal);
        }
        if (object_property_find(rcpu, "has_el2")) {
            object_property_set_bool(rcpu, "has_el2", false, &error_fatal);
        }
        if (object_property_find(rcpu, "rvbar")) {
            object_property_set_uint(rcpu, "rvbar", 0x1000000, &error_fatal);
        }
        qdev_realize(DEVICE(rcpu), NULL, &error_fatal);
        s->rkos_cpu = ARM_CPU(rcpu);
        qemu_register_reset(n1_cpu_reset_hook, s->rkos_cpu);
        sysbus_connect_irq(SYS_BUS_DEVICE(aic), 0,
                           qdev_get_gpio_in(DEVICE(rcpu), ARM_CPU_FIQ));

        /*
         * v1.0-ad: load into RAM directly (NOT load_image_targphys):
         * that helper creates a ROM blob whose rom_reset restores the
         * original bytes at every machine reset AND whose region DROPS
         * all writes — every harness image patch (BRK, cell writes)
         * silently vanished.  Writing the buffer into the existing
         * rkos_ram keeps the image writable.
         */
        {
            g_autofree char *rbuf = NULL;
            gsize rlen = 0;

            if (!g_file_get_contents(rkos_path, &rbuf, &rlen, NULL)) {
                error_setg(&error_fatal, "cannot read %s", rkos_path);
            }
            if (rlen > 32 * MiB) {
                rlen = 32 * MiB;
            }
            cpu_physical_memory_write(0x1000000, rbuf, rlen);
            if (s->unpatched) {
                s->rkos_image = g_bytes_new_take(g_steal_pointer(&rbuf), rlen);
            }
            sz = rlen;
        }
        if (!s->unpatched) {
            extern bool arm_n1_af_bypass;

            arm_n1_af_bypass = true;
        }
        /*
         * v1.0-q: arm the mirror-L2 architecture from t=0.  The boot
         * table at 0x10cb000 is built locklessly and its row-8 (the
         * image+vector window) churns valid/invalid — an exception
         * landing on an invalid moment recurses into the vector pad
         * spin (0x100e3d0) within the FIRST milliseconds, before any
         * guard can arm.  Seed a private mirror L2 at 0x10e4000
         * (identity rows 0-31, canonical code rows 8/9/10) and pin
         * the L1 cells to it before the CCPU starts.
         */
        n1_nomirror = s->unpatched || getenv("N1_NOMIRROR") != NULL;
        if (n1_nomirror && !s->unpatched) {
            /*
             * v1.0-t native L1: the firmware's own tables run natively
             * (the ptw.c L3-heal covers its lazily-built leaves).  The
             * 16-byte overlay only protects the two L1 cells from boot
             * stack pushes and LEARNS the firmware's own pointers.
             */
            uint64_t lo = 0, hi = 0;

            cpu_physical_memory_read(0x10cbff0, &lo, 8);
            cpu_physical_memory_read(0x10cbff8, &hi, 8);
            n1_l1lock_val = ((lo & 3) == 3) ? lo : 0x10cb403;
            n1_l1lock_val2 = ((hi & 3) == 3) ? hi : 0x10cc403;
            memory_region_init_io(&s->l1lock, OBJECT(rcpu),
                                  &n1_l1lock_ops, s, "n1-duo.l1lock", 16);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x10cbff0, &s->l1lock, 10);
            s->l1lock_armed = true;
        }
        if (n1_nomirror) {
            /*
             * v1.0-u: back the mapper's table pool (window L3s live at
             * PA 0xe26f000+) — without RAM the mapper's PTE stores
             * vanish into the void and its read-backs see zeros.
             */
            memory_region_init_ram(&s->tbl_pool_ram, NULL,
                                   "n1-duo.tpool", 14 * MiB, &error_fatal);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0xe000000,
                                                &s->tbl_pool_ram, 1);
            info_report("n1-wifi duo: initial L1 values"
                        " (0x%llx / 0x%llx) + tbl pool 0xe000000",
                        (unsigned long long)n1_l1lock_val,
                        (unsigned long long)n1_l1lock_val2);
        }
        if (!n1_nomirror) {
            uint64_t row;
            int i;

            for (i = 0; i < 32; i++) {
                row = ((uint64_t)i << 21) | 0x741;   /* identity RWX */
                cpu_physical_memory_write(0x10e4000 + 8 * i, &row, 8);
            }
            /*
             * rows 8/9/10 start as IDENTITY blocks too: the real L3
             * tables (0x10c9xxx+) only exist later; the 1 ms mirror
             * sync propagates the firmware's table rows once sane.
             */
            /*
             * rkos trace window: VA 0x3fc00000-0x3fffffff (rows
             * 0x1fe/0x1ff) maps +0x04000000 to the shared trace
             * block (0x43c00000+: logger device at 0x43c08000) —
             * the boot's first trace write parked the CPU at
             * 0x100100c without it.
             */
            row = 0x43c00000ULL | 0x741;
            cpu_physical_memory_write(0x10e4000 + 8 * 0x1fe, &row, 8);
            row = 0x43e00000ULL | 0x741;
            cpu_physical_memory_write(0x10e4000 + 8 * 0x1ff, &row, 8);
            n1_l1lock_val = 0x10e4003;
            n1_l1lock_val2 = 0x10cc403;   /* firmware arena L2 */
            memory_region_init_io(&s->l1lock, OBJECT(rcpu),
                                  &n1_l1lock_ops, s, "n1-duo.l1lock", 16);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x10cbff0, &s->l1lock, 10);
            s->l1lock_armed = true;
            info_report("n1-wifi duo: mirror L2 + arena view armed"
                        " at t=0");
        }
        /*
         * v1.0-ac: image patches (peer-skip + N1_BREAK) are applied in
         * a reset hook — load_image_targphys creates a ROM blob whose
         * rom_reset at the final machine reset RESTORES the original
         * bytes, wiping any init-time patches (root cause of the
         * vanishing BRK/zero writes).  Registering with a high
         * priority runs us after the rom restore.
         */
        {
            extern uint64_t arm_n1_brk_addr[16];
            extern uint32_t arm_n1_brk_orig[16];
            extern int arm_n1_brk_count;
            extern bool arm_n1_brk_enable;
            static uint32_t brk_addrs[16];
            static int brk_n;
            static bool armed;
            const char *brk = getenv("N1_BREAK");
            int i;

            arm_n1_brk_enable = !s->unpatched;
            if (brk) {
                char *bs = g_strdup(brk);
                char *save, *tok;

                for (tok = strtok_r(bs, ",", &save);
                     tok && brk_n < 16;
                     tok = strtok_r(NULL, ",", &save)) {
                    brk_addrs[brk_n++] = strtoul(tok, NULL, 0);
                }
                g_free(bs);
            }
            if (!armed) {
                armed = true;
                /* stash for the hook (it has no opaque yet) */
                for (i = 0; i < brk_n; i++) {
                    brk_addrs[i] = brk_addrs[i];
                }
                s->brk_hook_addrs = brk_addrs;
                s->brk_hook_n = brk_n;
                s->brk_hook_armed = true;
                qemu_register_reset(n1_wifi_platform_reset, s);
            }
        }
        info_report("n1-wifi duo: rkos loaded (%lld bytes), CCPU up",
                    (long long)sz);
        timer_mod(s->ccpu_timer, qemu_clock_get_ns(n1_harness_clock()) +
                  3000000000);
        if (!s->unpatched) {
            s->golden_timer = timer_new_ns(n1_harness_clock(),
                                           n1_wifi_golden_watch, s);
            timer_mod(s->golden_timer, qemu_clock_get_ns(n1_harness_clock()) +
                      50000000);
        }
        memory_region_init_io(&s->w1_mr, OBJECT(rcpu), &n1_w1_ops, s,
                              "n1-duo.w1", 8);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x42ecc020, &s->w1_mr, 2);
        memory_region_init_io(&s->w2_mr, OBJECT(rcpu), &n1_w2_ops, s,
                              "n1-duo.w2a", 4);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x42f00ae0, &s->w2_mr, 2);
        {
            MemoryRegion *w2b = g_new(MemoryRegion, 1);

            memory_region_init_io(w2b, OBJECT(rcpu), &n1_w2_ops, s,
                                  "n1-duo.w2b", 4);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x42f20000, w2b, 2);
        }
        memory_region_init_io(&s->ipc_sem_mr, OBJECT(rcpu),
                              &n1_ipcsem_ops, s, "n1-duo.ipcsem", 0x10);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0xafe4000, &s->ipc_sem_mr, 2);
        /*
         * v1.0-z: radio PA span [0x49000000, 0x4b400000) RAM readback
         * + magic-cell overlays (chip-ID / ready / module-bus).
         */
        memory_region_init_ram(&s->radio_ram, NULL, "n1-duo.radio",
                               0x2400000, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x49000000, &s->radio_ram,
                                            0);
        {
            /* r10 (R4): the WF boot ROM's planted cells — the MSWP
             * page-pool base.  The pool itself = radio RAM at
             * 0x4B000000..0x4B400000 (64 pages of 0x4000; page 0x2A
             * fits).  The cells live in the same radio span; the
             * later-added radio RAM shadows any earlier MMIO device
             * there (live r10: memory_region_find owner=n1-duo.radio),
             * so the honest model writes the RAM, like the boot ROM
             * would.  +0x690 ("module
             * alive") stays the poke-served cell. */
            uint32_t pool = 0x4b000000u;

            cpu_physical_memory_write(0x4b320688u, &pool, 4);
            cpu_physical_memory_write(0x4b32068cu, &pool, 4);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: MSWP pool base %08x"
                          " planted at 0x4b320688/68c (radio RAM)\n",
                          pool);
        }
        if (s->unpatched) {
            uint32_t alive = 1;

            memory_region_init_io(&s->boot_sem_mr, OBJECT(rcpu),
                                  &n1_boot_sem_ops, s, "n1-duo.boot-sem", 4);
            memory_region_add_subregion_overlap(system_memory, 0x4afe4004,
                                                &s->boot_sem_mr, 2);
            /* SoftGemini_EnDisOperationMode reads the coexistence mode
             * (0 = off, 2 = on). This is not the PMU global ack word.
             * Keep its independent zero-reset value in radio RAM. */
            memory_region_init_alias(&s->coex_mode, OBJECT(rcpu),
                                     "n1-duo.coex-mode", &s->radio_ram,
                                     0x424058, 4);
            memory_region_add_subregion_overlap(system_memory, 0x49424058,
                                                &s->coex_mode, 2);
            /* Platform radio memory, immediately after the MSWP pool cells. */
            cpu_physical_memory_write(0x4b320690, &alive, sizeof(alive));
            qemu_log_mask(LOG_UNIMP, "n1-wifi: N1_UNPATCHED active\n");
        }
        memory_region_init_io(&s->radio_mmio, OBJECT(rcpu),
                              &n1_radio_ops, s, "n1-duo.radio-magic",
                              0x118);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x49434000, &s->radio_mmio,
                                            2);
        {
            /* separate small overlays for the ready/module-bus cells */
            MemoryRegion *m1 = g_new(MemoryRegion, 1);
            MemoryRegion *m2 = g_new(MemoryRegion, 1);

            memory_region_init_io(m1, OBJECT(rcpu), &n1_radio_ops, s,
                                  "n1-duo.radio-rdy", 0x40);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x49448000, m1, 2);
            memory_region_init_io(m2, OBJECT(rcpu), &n1_radio_ops, s,
                                  "n1-duo.radio-sre", 0x18);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x49ed0000, m2, 2);
        }
        /*
         * v1.0-ca: the CTM TX doorbell window (0x43c3c000..+0x20000) is
         * served by the txcap IO region alone; its backing RAM lives in
         * a private AddressSpace (see the struct comment) so handler
         * passthrough never re-enters the IO region.
         */
        memory_region_init(&s->txcap_as_container, OBJECT(rcpu),
                           "n1-duo.txcap-container", 0x20000);
        memory_region_init_ram(&s->txcap_ram, OBJECT(rcpu), "n1-duo.txcap",
                               0x20000, &error_fatal);
        memory_region_add_subregion(&s->txcap_as_container, 0,
                                    &s->txcap_ram);
        address_space_init(&s->txcap_as, &s->txcap_as_container,
                           "n1-duo.txcap-as");
        memory_region_init_io(&s->txcap_mr, OBJECT(rcpu), &n1_txcap_ops,
                              s, "n1-duo.txcap-hk", 0x20000);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x43c3c000, &s->txcap_mr, 2);
        /*
         * Host channel overlay on the UMAC ACIPC window-0 status/
         * doorbell cells (__SRAM+0x100..0x14f).
         */
        memory_region_init_io(&s->hostchan_mr, OBJECT(rcpu),
                              &n1_hostchan_ops, s, "n1-duo.hostchan",
                              0x50);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0x40004100, &s->hostchan_mr,
                                            2);
        {
            const char *sq = getenv("N1_SEQ");

            if (sq) {
                char *ss = g_strdup(sq);
                char *save, *tok;

                for (tok = strtok_r(ss, ",", &save);
                     tok && s->seq_count < 32;
                     tok = strtok_r(NULL, ",", &save)) {
                    unsigned long long ms, addr, val;
                    unsigned sz = 4;
                    int nf = sscanf(tok, "%llu:%llx:%llx:%u",
                                    &ms, &addr, &val, &sz);

                    if (nf >= 3) {
                        s->seq[s->seq_count].at_ms = ms;
                        s->seq[s->seq_count].addr = addr;
                        s->seq[s->seq_count].val = val;
                        s->seq[s->seq_count].size = sz > 8 ? 8 : sz;
                        s->seq[s->seq_count].done = false;
                        s->seq_count++;
                    }
                }
                g_free(ss);
                info_report("n1-wifi duo: N1_SEQ %d timed writes armed",
                            s->seq_count);
            }
        }
        {
            const char *ti = getenv("N1_DUO_TICK_IRQ");

            s->duo_tick_irq = ti ? atoi(ti) : 6;
            if (s->duo_tick_irq >= 0) {
                s->duo_tick_timer = timer_new_ns(n1_harness_clock(),
                                                 n1_wifi_duo_tick, s);
                timer_mod(s->duo_tick_timer,
                          qemu_clock_get_ns(n1_harness_clock()) +
                          1000000);
                info_report("n1-wifi duo: 1ms tick on AIC line %d",
                            s->duo_tick_irq);
            }
        }

    }

    if (getenv("N1_WIFI_DOORBELL")) {
        char *db = g_strdup(getenv("N1_WIFI_DOORBELL"));
        char *save, *tok;
        const char *addr_env = getenv("N1_WIFI_DOORBELL_ADDR");

        s->doorbell_addr = addr_env ? strtoul(addr_env, NULL, 0) :
                                      N1_WIFI_DOORBELL_DEFAULT;

        for (tok = strtok_r(db, ",", &save); tok && s->doorbell_count < 16;
             tok = strtok_r(NULL, ",", &save)) {
            unsigned long value = strtoul(tok, NULL, 0);
            unsigned long delay_ms = s->doorbell_count ?
                                     1000 : 5000;
            char *at = strchr(tok, '@');

            if (at) {
                delay_ms = strtoul(at + 1, NULL, 0);
            }
            s->doorbell_seq[s->doorbell_count] = value;
            s->doorbell_delay_ms[s->doorbell_count] = delay_ms;
            s->doorbell_count++;
        }
        g_free(db);
        if (getenv("N1_WIFI_POKE")) {
            char *pk = g_strdup(getenv("N1_WIFI_POKE"));
            char *save2, *tok2;

            for (tok2 = strtok_r(pk, ",", &save2);
                 tok2 && s->poke_count < 32;
                 tok2 = strtok_r(NULL, ",", &save2)) {
                char *colon = strchr(tok2, ':');

                if (colon) {
                    *colon = 0;
                    s->poke_addr[s->poke_count] = strtoul(tok2, NULL, 0);
                    s->poke_val[s->poke_count] = strtoul(colon + 1, NULL, 0);
                    s->poke_count++;
                }
            }
            g_free(pk);
        }
        s->doorbell_timer = timer_new_ns(n1_harness_clock(),
                                         n1_wifi_doorbell_pulse, s);
        /* r9 (T0): 64-bit math, the same unsigned overflow as in the
         * pulse chain (see n1_wifi_doorbell_pulse) */
        timer_mod(s->doorbell_timer,
                  qemu_clock_get_ns(n1_harness_clock()) +
                  (uint64_t)s->doorbell_delay_ms[0] * 1000000);
        info_report("n1-wifi: doorbell poker armed: %d pulses", s->doorbell_count);
    }
    /*
     * v1.0-dp: second thumb CPU — wfrp (RX aux image, 27.2b3) in its
     * own address space + IPC windows, all in hw/arm/n1-wfrp.c.
     * Gated behind N1_WFRP: default off, machine behaviour unchanged.
     */
    if (getenv("N1_MSWP") && getenv("N1_GDMA")) {
        n1_mswp_init(ARM_CPU(first_cpu)->env.nvic);
    }
    if (s->unpatched || getenv("N1_RTK_MBOX")) {
        n1_mbox_init(ARM_CPU(first_cpu)->env.nvic);
    }
    n1_host_init(ARM_CPU(first_cpu)->env.nvic);
    n1_power_init(ARM_CPU(first_cpu)->env.nvic);
    n1_sta_init();
    if (s->unpatched) {
        qemu_register_reset(n1_verify_reset, s);
    }
    if (getenv("N1_WFRP")) {
        n1_wfrp_init(machine);
    }
    timer_mod(s->progress_timer, qemu_clock_get_ns(n1_harness_clock()) +
              500000000);
}

static void n1_wifi_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    mc->desc = "Apple N1 Wi-Fi (thumb2 UMAC) research machine";
    mc->init = n1_wifi_init;
    /*
     * The UMAC firmware programs 11 v7M-style (RASR) MPU regions; m33's
     * v8M RBAR/RLAR MPU denies everything, so use cortex-m7 with the
     * 16-region option (see cpu-v7m.c).
     */
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("cortex-m7");
    mc->default_ram_size = N1_WIFI_RAM_SIZE;
    mc->default_ram_id = "n1-wifi.ram";
    mc->max_cpus = 2;               /* UMAC + CCPU (duo mode) */
    mc->default_cpus = 1;
    mc->no_cdrom = true;
    mc->no_floppy = true;
    mc->no_parallel = true;
    mc->no_serial = true;
}

static const TypeInfo n1_wifi_typeinfo = {
    .name = TYPE_N1_WIFI_MACHINE,
    .parent = TYPE_MACHINE,
    .instance_size = sizeof(N1WifiMachineState),
    .class_init = n1_wifi_class_init,
    .interfaces = aarch64_machine_interfaces,
};

static void n1_wifi_register_types(void)
{
    type_register_static(&n1_wifi_typeinfo);
}

type_init(n1_wifi_register_types)

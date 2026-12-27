/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Apple N1 Wi-Fi — wfrp (RX aux-CPU) second thumb2 CPU.
 *
 * Behind N1_WFRP (default OFF: without the env the machine is
 * bit-for-bit main).  The wfrp RX image (27.2b3 FWSG, same ftab as the
 * UMAC payload) runs on its own armv7m container in a PRIVATE address
 * space: its __TEXT/__DATA use the same numeric VAs as the UMAC
 * (0x100000 / 0x10000000), so the two cores can never share the system
 * AS — on the die peers reach each other only through the 0x42xx
 * windows.
 *
 * Private address space:
 *   0x00100000  code RAM 2M   (loader VT @+0, full VT @+0x400, image)
 *   0x10000000  data RAM 4M   (image + BSS to 0x1000e8e5 + heap)
 *   0x42E00000  ACIPC scratch bank (16 regs +8..+0x44; peers poke RX
 *               here — IRQ wiring is step 2, logged as plain store)
 *   0x42E08000  X__RT_ME window (image prefix 0x1840; +0x14 self ptr)
 *   0x42700000  loader/rkos boot scratch (warm-boot arg 0x42700218)
 *   0x50000170  IPC event regs (read pending, +8 echo-clear), ch<2
 *   everything else: catch-all logging "WFRP:" lines (the fault map)
 *
 * Boot: init-svtor=0x100000 -> SP=0x10008c84, reset 0x1006a0; the
 * first boot function re-bases VTOR onto *(0x100005E4)=0x100401.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "hw/arm/armv7m.h"
#include "hw/arm/n1.h"
#include "hw/core/boards.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-clock.h"
#include "hw/core/clock.h"
#include "hw/core/irq.h"
#include "hw/core/loader.h"
#include "system/address-spaces.h"
#include "target/arm/cpu.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qjson.h"

#define WFRP_CATCHALL_SIZE   UINT64_C(0x100000000)
#define WFRP_CATCHALL_PRIO   (-1000)

#define WFRP_CODE_BASE       0x100000
#define WFRP_CODE_SIZE       (2 * MiB)
#define WFRP_DATA_BASE       0x10000000
#define WFRP_DATA_SIZE       (4 * MiB)
#define WFRP_SCRATCH_BASE    0x42e00000
#define WFRP_SCRATCH_SIZE    0x1000
#define WFRP_RTME_BASE       0x42e08000
#define WFRP_RTME_SIZE       0x2000
#define WFRP_WARM_BASE       0x42700000
#define WFRP_WARM_SIZE       0x1000
#define WFRP_EVENT_BASE      0x50000170
#define WFRP_EVENT_SIZE      0x20

struct N1WfrpState {
    DeviceState *armv7m;
    ARMCPU *cpu;
    MemoryRegion container;
    AddressSpace as;
    MemoryRegion code_ram;
    MemoryRegion data_ram;
    MemoryRegion rtme_ram;
    MemoryRegion warm_ram;
    MemoryRegion scratch_mr;
    uint8_t scratch[WFRP_SCRATCH_SIZE];
    MemoryRegion event_mr;
    MemoryRegion catchall;
    QEMUTimer *progress_timer;

    uint32_t pending[2];        /* IPC event pending bits (ch 0/1) */
    uint64_t timer_ticks;       /* global-counter model (0x40000218) */
    uint64_t mmio_read_count;
    uint64_t mmio_write_count;
    bool sticky;                /* N1_WFRP_STICKY: read-as-written */
    GHashTable *sticky_regs;

    /* progress */
    uint32_t last_pc;
    int stable_pc;
    bool idle_reported;
    bool lockup_reported;
    uint32_t milestones_hit;
};

static struct N1WfrpState wfrp;

/* Named boot landmarks (VA = 0x100000 + off). */
static const struct {
    uint32_t pc;
    const char *name;
    uint32_t bit;
} wfrp_milestones[] = {
    { 0x1006a0, "reset-entry",        1u << 0 },
    { 0x103398, "boot:VTOR-rebase",   1u << 1 },
    { 0x103420, "boot:warm/cold-fork", 1u << 2 },
    { 0x111450, "sub_11450 system-init", 1u << 3 },
    { 0x115c54, "sub_15c54 RTOS",     1u << 4 },
    { 0x108f4,  "sub_8f4 scheduler",  1u << 5 },
    { 0x102184, "CORE_INFRA_IPC_init", 1u << 6 },
    { 0x1034a8, "ipc0scratchISR",     1u << 7 },
    { 0x114bd4, "IpcMgr_ProcessInitCommand", 1u << 8 },
    { 0x114a64, "IPC_SendInitDone",   1u << 9 },
    { 0x10347c, "default-ISR park",   1u << 10 },
};

static bool wfrp_should_log(uint64_t count)
{
    return count <= 512 || (count & (count - 1)) == 0;
}

/* every WFRP line into the common -D log (-d unimp) */
#define wfrp_log(fmt, ...) \
    qemu_log_mask(LOG_UNIMP, "WFRP: " fmt, ## __VA_ARGS__)

/* ============ IPC event registers 0x50000170 (ch<2, bits 30/31) ==== */

static uint64_t wfrp_event_read(void *opaque, hwaddr offset, unsigned size)
{
    struct N1WfrpState *s = opaque;
    uint64_t v = 0;

    if (offset < 8 && (offset & 3) == 0) {
        v = s->pending[offset / 4];
    } else {
        wfrp_log("event read off=0x%llx -> 0 (pc=0x%x)\n",
                 (unsigned long long)offset,
                 s->cpu ? s->cpu->env.regs[15] : 0);
    }
    return v;
}

static void wfrp_event_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size)
{
    struct N1WfrpState *s = opaque;

    if (offset >= 8 && offset < 16 && (offset & 3) == 0) {
        unsigned ch = (offset - 8) / 4;

        /* echo-clear: HW clears the pending bit the CPU writes back */
        s->pending[ch] &= ~(uint32_t)value;
        wfrp_log("event ch%u echo 0x%llx -> pending 0x%x (pc=0x%x)\n",
                 ch, (unsigned long long)value, s->pending[ch],
                 s->cpu ? s->cpu->env.regs[15] : 0);
    } else {
        wfrp_log("event write off=0x%llx <- 0x%llx (pc=0x%x)\n",
                 (unsigned long long)offset, (unsigned long long)value,
                 s->cpu ? s->cpu->env.regs[15] : 0);
    }
}

static const MemoryRegionOps wfrp_event_ops = {
    .read = wfrp_event_read,
    .write = wfrp_event_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ============ ACIPC scratch bank 0x42E00000 ======================== */

static uint64_t wfrp_scratch_read(void *opaque, hwaddr offset, unsigned size)
{
    struct N1WfrpState *s = opaque;
    uint64_t v = 0;

    if (offset + size <= sizeof(s->scratch)) {
        memcpy(&v, s->scratch + offset, size);
    }
    return v;
}

static void wfrp_scratch_write(void *opaque, hwaddr offset, uint64_t value,
                               unsigned size)
{
    struct N1WfrpState *s = opaque;
    static uint64_t n;

    if (offset + size <= sizeof(s->scratch)) {
        memcpy(s->scratch + offset, &value, size);
    }
    n++;
    if (wfrp_should_log(n)) {
        wfrp_log("scratch wr +0x%llx <- 0x%llx (#%llu pc=0x%x)\n",
                 (unsigned long long)offset, (unsigned long long)value,
                 (unsigned long long)n,
                 s->cpu ? s->cpu->env.regs[15] : 0);
    }
    /* v1.0-dp step-2 hook point: peer poke -> event bit -> ipc0scratchISR */
}

static const MemoryRegionOps wfrp_scratch_ops = {
    .read = wfrp_scratch_read,
    .write = wfrp_scratch_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};

/* ============ catch-all: the discovery/fault map =================== */

static uint64_t wfrp_catchall_read(void *opaque, hwaddr offset, unsigned size)
{
    struct N1WfrpState *s = opaque;
    uint64_t value = 0;

    s->mmio_read_count++;
    switch (offset) {
    case 0x40000218:                    /* global counter lo (24MHz) */
        value = s->timer_ticks & 0xffffffff;
        s->timer_ticks += 24000000 / 1000;
        break;
    case 0x4000021c:                    /* global counter hi */
        value = (s->timer_ticks >> 32) & 0xffffffff;
        break;
    case 0x40000220:                    /* timer status: running */
        value = 1;
        break;
    default:
        if (s->sticky) {
            gpointer stored = g_hash_table_lookup(s->sticky_regs,
                                                  GUINT_TO_POINTER(offset));

            if (stored) {
                value = (uint64_t)(uintptr_t)stored;
                break;
            }
        }
        if (wfrp_should_log(s->mmio_read_count)) {
            wfrp_log("MMIO read  addr=0x%llx size=%u -> 0 pc=0x%x #%llu\n",
                     (unsigned long long)offset, size,
                     s->cpu ? s->cpu->env.regs[15] : 0,
                     (unsigned long long)s->mmio_read_count);
        }
        break;
    }
    return value;
}

static void wfrp_catchall_write(void *opaque, hwaddr offset, uint64_t value,
                                unsigned size)
{
    struct N1WfrpState *s = opaque;

    s->mmio_write_count++;
    if (s->sticky) {
        g_hash_table_replace(s->sticky_regs, GUINT_TO_POINTER(offset),
                             GUINT_TO_POINTER((uint32_t)value));
    }
    if (wfrp_should_log(s->mmio_write_count)) {
        wfrp_log("MMIO write addr=0x%llx size=%u <- 0x%llx pc=0x%x #%llu\n",
                 (unsigned long long)offset, size,
                 (unsigned long long)value,
                 s->cpu ? s->cpu->env.regs[15] : 0,
                 (unsigned long long)s->mmio_write_count);
    }
}

static const MemoryRegionOps wfrp_catchall_ops = {
    .read = wfrp_catchall_read,
    .write = wfrp_catchall_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
};

/* ============ progress sampler (idle / fault landmarks) ============ */

static void wfrp_progress(void *opaque)
{
    struct N1WfrpState *s = opaque;
    ARMCPU *cpu = s->cpu;
    uint32_t pc = cpu ? cpu->env.regs[15] : 0;
    int i;

    if (!cpu) {
        return;
    }

    for (i = 0; i < (int)ARRAY_SIZE(wfrp_milestones); i++) {
        if (pc == wfrp_milestones[i].pc &&
            !(s->milestones_hit & wfrp_milestones[i].bit)) {
            s->milestones_hit |= wfrp_milestones[i].bit;
            wfrp_log("MILESTONE %s (pc=0x%x lr=0x%x)\n",
                     wfrp_milestones[i].name, pc, cpu->env.regs[14]);
        }
    }

    if (pc == s->last_pc) {
        s->stable_pc++;
    } else {
        s->stable_pc = 0;
        s->last_pc = pc;
    }

    /*
     * Idle candidate: core halted (wfi park) or pinned on one PC for
     * several samples — the "first honest idle" v1.0-dp milestone
     * (analog of the UMAC v0.5 park).
     */
    if (!s->idle_reported && s->stable_pc >= 3) {
        s->idle_reported = true;
        wfrp_log("IDLE-CANDIDATE pc=0x%x lr=0x%x halted=%d"
                 " (stable %d samples)\n",
                 pc, cpu->env.regs[14], CPU(cpu)->halted, s->stable_pc);
    }

    /*
     * v7m lockup state is not exposed as an env field in this tree;
     * a real lockup fatals QEMU with its own message, so the sampler
     * only reports the idle candidate below.
     */
    wfrp_log("PROGRESS pc=0x%x lr=0x%x halted=%d stable=%d"
             " rd=%llu wr=%llu pend={0x%x,0x%x}\n",
             pc, cpu->env.regs[14], CPU(cpu)->halted, s->stable_pc,
             (unsigned long long)s->mmio_read_count,
             (unsigned long long)s->mmio_write_count,
             s->pending[0], s->pending[1]);

    timer_mod(s->progress_timer,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 500000000);
}

/* ============ segment loader (json spec, into the private AS) ====== */

static void wfrp_load_segments(struct N1WfrpState *s, const char *spec)
{
    gsize json_len = 0, payload_len = 0;
    gchar *json_text = NULL;
    GError *gerr = NULL;
    Error *local_err = NULL;
    QObject *qobj;
    QDict *root;
    const char *payload_name;
    char *payload_path;
    uint8_t *payload;
    QList *segments;
    QListEntry *ent;
    int n = 0;

    if (!g_file_get_contents(spec, &json_text, &json_len, &gerr)) {
        error_report("WFRP: cannot read %s: %s", spec, gerr->message);
        exit(EXIT_FAILURE);
    }
    qobj = qobject_from_json(json_text, &local_err);
    if (local_err) {
        error_report("WFRP: bad json %s", spec);
        exit(EXIT_FAILURE);
    }
    root = qobject_to(QDict, qobj);
    payload_name = qdict_get_str(root, "payload");
    payload_path = g_build_filename(g_path_get_dirname(spec), payload_name,
                                    NULL);
    if (!g_file_get_contents(payload_path, (gchar **)&payload,
                             &payload_len, &gerr)) {
        error_report("WFRP: cannot read %s: %s", payload_path,
                     gerr->message);
        exit(EXIT_FAILURE);
    }

    segments = qdict_get_qlist(root, "segments");
    QLIST_FOREACH_ENTRY(segments, ent) {
        QDict *seg = qobject_to(QDict, qlist_entry_obj(ent));
        uint64_t va = qdict_get_int(seg, "va");
        uint64_t file_off = qdict_get_int(seg, "file_off");
        uint64_t file_size = qdict_get_int(seg, "file_size");
        uint64_t mem_size = qdict_get_int(seg, "mem_size");
        const char *name = qdict_get_str(seg, "name");

        if (file_size) {
            address_space_write(&s->as, va, MEMTXATTRS_UNSPECIFIED,
                                payload + file_off, file_size);
        }
        if (mem_size > file_size) {
            address_space_set(&s->as, va + file_size, 0,
                              mem_size - file_size,
                              MEMTXATTRS_UNSPECIFIED);
        }
        info_report("WFRP: segment %-8s va=0x%" PRIx64 " file=0x%" PRIx64
                    " mem=0x%" PRIx64, name, va, file_size, mem_size);
        n++;
    }
    info_report("WFRP: loaded %d segments from %s", n, spec);
    g_free(payload_path);
}

/* ============ public entry (called from n1.c behind N1_WFRP) ======= */

bool n1_wfrp_enabled(void)
{
    return wfrp.cpu != NULL;
}

void n1_wfrp_init(MachineState *machine)
{
    struct N1WfrpState *s = &wfrp;
    const char *spec = getenv("N1_WFRP");
    DeviceState *armv7m;
    Object *owner;

    if (!spec) {
        return;
    }
    if (!g_file_test(spec, G_FILE_TEST_EXISTS)) {
        spec = "artifacts/wfrp-segments.json";
    }

    memset(s->scratch, 0, sizeof(s->scratch));
    s->sticky_regs = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (getenv("N1_WFRP_STICKY")) {
        s->sticky = true;
        info_report("WFRP: sticky read-as-written MMIO enabled");
    }

    /*
     * Private 4G address space: the wfrp image uses the UMAC's numeric
     * VAs, so it must never see (or be seen through) the system AS.
     */
    owner = OBJECT(machine);
    memory_region_init(&s->container, owner, "n1-wfrp.as",
                       WFRP_CATCHALL_SIZE);
    address_space_init(&s->as, &s->container, "n1-wfrp-as");

    memory_region_init_ram(&s->code_ram, owner, "n1-wfrp.code",
                           WFRP_CODE_SIZE, &error_fatal);
    memory_region_add_subregion(&s->container, WFRP_CODE_BASE, &s->code_ram);
    memory_region_init_ram(&s->data_ram, owner, "n1-wfrp.data",
                           WFRP_DATA_SIZE, &error_fatal);
    memory_region_add_subregion(&s->container, WFRP_DATA_BASE, &s->data_ram);
    memory_region_init_ram(&s->rtme_ram, owner, "n1-wfrp.rtme",
                           WFRP_RTME_SIZE, &error_fatal);
    memory_region_add_subregion(&s->container, WFRP_RTME_BASE, &s->rtme_ram);
    memory_region_init_ram(&s->warm_ram, owner, "n1-wfrp.warm",
                           WFRP_WARM_SIZE, &error_fatal);
    memory_region_add_subregion(&s->container, WFRP_WARM_BASE, &s->warm_ram);
    memory_region_init_io(&s->scratch_mr, owner, &wfrp_scratch_ops, s,
                          "n1-wfrp.scratch", WFRP_SCRATCH_SIZE);
    memory_region_add_subregion(&s->container, WFRP_SCRATCH_BASE,
                                &s->scratch_mr);
    memory_region_init_io(&s->event_mr, owner, &wfrp_event_ops, s,
                          "n1-wfrp.event", WFRP_EVENT_SIZE);
    memory_region_add_subregion(&s->container, WFRP_EVENT_BASE,
                                &s->event_mr);
    memory_region_init_io(&s->catchall, owner, &wfrp_catchall_ops, s,
                          "n1-wfrp.catchall", WFRP_CATCHALL_SIZE);
    memory_region_add_subregion_overlap(&s->container, 0, &s->catchall,
                                        WFRP_CATCHALL_PRIO);

    /* Second armv7m container: same CPU model as the UMAC. */
    armv7m = qdev_new(TYPE_ARMV7M);
    qdev_prop_set_string(armv7m, "cpu-type", machine->cpu_type);
    qdev_prop_set_uint32(armv7m, "num-irq", 240);
    qdev_prop_set_uint32(armv7m, "init-svtor", WFRP_CODE_BASE);
    qdev_prop_set_uint32(armv7m, "init-nsvtor", WFRP_CODE_BASE);
    qdev_prop_set_bit(armv7m, "enable-bitband", false);
    object_property_set_link(OBJECT(armv7m), "memory",
                             OBJECT(&s->container), &error_fatal);
    {
        Clock *cpuclk = clock_new(owner, "n1-wfrp.cpuclk");
        Clock *refclk = clock_new(owner, "n1-wfrp.refclk");

        clock_set_hz(cpuclk, 24 * 1000000);
        clock_set_hz(refclk, 32768);
        qdev_connect_clock_in(armv7m, "cpuclk", cpuclk);
        qdev_connect_clock_in(armv7m, "refclk", refclk);
    }
    sysbus_realize(SYS_BUS_DEVICE(armv7m), &error_fatal);
    s->armv7m = armv7m;
    s->cpu = ARMV7M(armv7m)->cpu;

    wfrp_load_segments(s, spec);

    /* the container reset fetched SP/PC before the image landed */
    cpu_reset(CPU(s->cpu));

    info_report("WFRP: cpu#2 up (cortex thumb2, private AS),"
                " VTOR loader copy @0x100000 -> *(0x100005E4)=0x100401");

    s->progress_timer = timer_new_ns(QEMU_CLOCK_REALTIME, wfrp_progress, s);
    timer_mod(s->progress_timer,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 500000000);
}

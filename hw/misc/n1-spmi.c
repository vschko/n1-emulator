/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Apple N1 SPMI controller (window at 0x49208000).
 *
 * Semantics recovered from rkos 27.2b3 driver cluster (v1.0-ak):
 *   - read method  = 0x104cc64  ldr w8,[base+reg]   (direct MMIO)
 *   - write method = 0x104cc54  str w2,[base+reg]
 *   - reg codes 4/5/6 translate via table 0x10965dc to 0x608/0x600,
 *     everything else reads register 0x620 (transaction result).
 *   - poll helper 0x104b170: spins read(reg) until bit0 == 1 (transaction
 *     complete), N retries with 50-unit sleeps; on timeout returns
 *     0x8000000f and the caller takes the error path which dumps the
 *     0x220 companion ring and stops ("SPMI:%d (%d,%#X,%u)" @0x104b424).
 *   - status +0x200: bit30 is the ERROR/fatal flag (retry loop 0x104b3b0
 *     branches to the dump block on it), bits[6:0] are the busy/phase
 *     state sampled by 0x104b224.  Idle = 0.
 *   - +0x600+idx*4 are bit-field registers (bit extractor 0x104cca8).
 *   - init 0x104b258: write(0x4, 1) then polls read(0x4) == 0.
 *
 * Model: transaction always completes instantly (+0x620 replies with
 * bit0 set + sane PMIC data), status stays idle, bit registers report
 * "done" so code-4/5/6 polls succeed.  Real PMIC registers are not
 * modelled yet.
 */

#include "qemu/osdep.h"
#include "hw/core/sysbus.h"
#include "qemu/log.h"
#include "qom/object.h"

#define TYPE_N1_SPMI "n1-spmi"
OBJECT_DECLARE_SIMPLE_TYPE(N1SpmiState, N1_SPMI)

#define N1_SPMI_SIZE       0x10000
#define N1_SPMI_REG_STATUS 0x200
#define N1_SPMI_REG_OBS    0x220
#define N1_SPMI_DONE       0x40000000u

struct N1SpmiState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    uint64_t read_count;
    uint32_t reads_since_txn;   /* 0x200 polls since last transaction write */
};

static uint64_t n1_spmi_read(void *opaque, hwaddr offset, unsigned size)
{
    N1SpmiState *s = opaque;
    uint64_t value = 0;

    switch (offset) {
    case N1_SPMI_REG_STATUS:
        /*
         * Transaction progress: the retry loop 0x104b3b0 spins while
         * this reads 0 (busy) and exits on bit30 (transaction
         * complete).  Report busy for the first couple of polls after
         * a transaction write, then complete.
         */
        if (s->reads_since_txn++ >= 2) {
            value = N1_SPMI_DONE;
        }
        break;
    case 0x220:                   /* companion dump value */
        value = 0;
        break;
    case 0x620:
        /*
         * Transaction result: bit0 = complete (poll 0x104b170 waits
         * for it), upper bits carry the PMIC reply data.
         */
        value = 0x0f;
        break;
    case 0x4:                     /* init handshake: 0 = ready */
        value = 0;
        break;
    default:
        if (offset >= 0x600 && offset < 0x640) {
            /* bit-field registers: report "complete" (bit0) */
            value = 1;
        }
        break;
    }

    s->read_count++;
    if (s->read_count <= 64 || (s->read_count & (s->read_count - 1)) == 0) {
        qemu_log_mask(LOG_UNIMP, "n1-spmi: read  addr=0x%llx size=%u "
                      "-> 0x%llx count=%llu\n", (unsigned long long)offset,
                      size, (unsigned long long)value,
                      (unsigned long long)s->read_count);
    }
    return value;
}

static void n1_spmi_write(void *opaque, hwaddr offset, uint64_t value,
                          unsigned size)
{
    N1SpmiState *s = opaque;

    if (offset == 0x620) {
        /* new transaction: status goes busy again for a few polls */
        s->reads_since_txn = 0;
    }

    qemu_log_mask(LOG_UNIMP, "n1-spmi: write addr=0x%llx size=%u "
                  "value=0x%llx\n", (unsigned long long)offset, size,
                  (unsigned long long)value);
}

static const MemoryRegionOps n1_spmi_ops = {
    .read = n1_spmi_read,
    .write = n1_spmi_write,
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

static void n1_spmi_realize(DeviceState *dev, Error **errp)
{
    N1SpmiState *s = N1_SPMI(dev);

    memory_region_init_io(&s->mmio, OBJECT(dev), &n1_spmi_ops, s,
                          "n1-spmi", N1_SPMI_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->mmio);
}

static void n1_spmi_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "Apple N1 SPMI controller (0x49208000)";
    dc->realize = n1_spmi_realize;
}

static const TypeInfo n1_spmi_typeinfo = {
    .name = TYPE_N1_SPMI,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(N1SpmiState),
    .class_init = n1_spmi_class_init,
};

static void n1_spmi_register_types(void)
{
    type_register_static(&n1_spmi_typeinfo);
}

type_init(n1_spmi_register_types)

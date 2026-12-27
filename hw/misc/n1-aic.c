/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Apple N1 CCPU interrupt controller (0x4a600000).
 *
 * Recovered from rkos 27.2b3 (sub_1042afc init, sub_10426b4 per-IRQ ops):
 *   +0x040    config (targeting/cluster bits, RMW by driver)
 *   +0x400    config (bit 10 set from tunable flag)
 *   +0x80c   |= 0x60000001 during init
 *   +0xa00+N*4 / +0xa80+N*4 : complementary banks written from a mask
 *              table: a00 <= w, a80 <= ~w (all-ones table observed =>
 *              a00 = 0xffffffff, a80 = 0).  Most likely a00 = masked,
 *              a80 = enabled.
 *   +0xa94    pending read + W1C clear observed (bits 5/6)
 *   +0x1000/0x1004 = 0xa thresholds, +0x1010/+0x1018 command lanes
 *
 * Model: raw register storage, pending latches per IRQ with a QEMU IRQ
 * line to the CPU raised while any enabled IRQ is pending.  Semantics
 * still uncertain; every non-storage access is logged.
 */

#include "qemu/osdep.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "qemu/log.h"
#include "qom/object.h"
#include "n1-irq.h"

#define TYPE_N1_AIC "n1-aic"
OBJECT_DECLARE_SIMPLE_TYPE(N1AicState, N1_AIC)

#define N1_AIC_SIZE     0x2000
#define N1_AIC_NUM_BANKS 16
#define N1_AIC_NUM_IRQS (N1_AIC_NUM_BANKS * 32)

struct N1AicState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    qemu_irq cpu_irq;

    uint32_t regs[N1_AIC_SIZE / 4];
    uint32_t pending[N1_AIC_NUM_BANKS];
    uint32_t enabled[N1_AIC_NUM_BANKS];
};

static bool n1_aic_verbose;

static void n1_aic_update(N1AicState *s)
{
    int bank;
    int fire = 0;

    for (bank = 0; bank < N1_AIC_NUM_BANKS; bank++) {
        if (s->pending[bank] & s->enabled[bank]) {
            fire = 1;
            break;
        }
    }
    if (n1_aic_verbose) {
        qemu_log_mask(LOG_UNIMP, "n1-aic: update fire=%d (first pending=0x%x "
                      "enabled=0x%x)\n", fire,
                      fire ? s->pending[bank] : 0,
                      fire ? s->enabled[bank] : 0);
    }
    if (fire) {
        qemu_irq_raise(s->cpu_irq);
    } else {
        qemu_irq_lower(s->cpu_irq);
    }
}

void n1_aic_set_irq(void *opaque, int irq, int level)
{
    N1AicState *s = opaque;
    int bank = irq / 32;
    int bit = 1u << (irq % 32);

    if (irq < 0 || irq >= N1_AIC_NUM_IRQS) {
        return;
    }
    if (level) {
        /* Edge-latched: only the W1C pending clears release it. */
        s->pending[bank] |= bit;
    }
    if (n1_aic_verbose) {
        qemu_log_mask(LOG_UNIMP, "n1-aic: irq %d -> %d (pending[%d]=0x%x "
                      "enabled=0x%x)\n", irq, level, bank,
                      s->pending[bank], s->enabled[bank]);
    }
    n1_aic_update(s);
}

static uint64_t n1_aic_read(void *opaque, hwaddr offset, unsigned size)
{
    N1AicState *s = opaque;
    uint64_t value;

    if (offset >= 0xa00 && offset < 0xa00 + N1_AIC_NUM_BANKS * 4) {
        /* Enable bank. */
        value = s->enabled[(offset - 0xa00) / 4];
    } else if (offset >= 0xa80 && offset < 0xa80 + N1_AIC_NUM_BANKS * 4) {
        /* Pending bank. */
        value = s->pending[(offset - 0xa80) / 4];
    } else {
        value = s->regs[offset / 4];
    }

    if (n1_aic_verbose) {
        qemu_log_mask(LOG_UNIMP, "n1-aic: read  addr=0x%llx size=%u"
                      " -> 0x%llx\n", (unsigned long long)offset, size,
                      (unsigned long long)value);
    }
    return value;
}

static void n1_aic_write(void *opaque, hwaddr offset, uint64_t value,
                         unsigned size)
{
    N1AicState *s = opaque;

    if (offset >= 0xa00 && offset < 0xa00 + N1_AIC_NUM_BANKS * 4) {
        int bank = (offset - 0xa00) / 4;
        s->enabled[bank] = value;
        s->regs[offset / 4] = value;
    } else if (offset >= 0xa80 && offset < 0xa80 + N1_AIC_NUM_BANKS * 4) {
        int bank = (offset - 0xa80) / 4;
        s->pending[bank] &= ~(uint32_t)value;   /* W1C pending clear */
    } else {
        s->regs[offset / 4] = value;
    }
    n1_aic_update(s);

    if (n1_aic_verbose) {
        qemu_log_mask(LOG_UNIMP, "n1-aic: write addr=0x%llx size=%u "
                      "value=0x%llx\n", (unsigned long long)offset, size,
                      (unsigned long long)value);
    }
}

static const MemoryRegionOps n1_aic_ops = {
    .read = n1_aic_read,
    .write = n1_aic_write,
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

static void n1_aic_realize(DeviceState *dev, Error **errp)
{
    N1AicState *s = N1_AIC(dev);

    n1_aic_verbose = getenv("N1_AIC_VERBOSE") != NULL;
    memory_region_init_io(&s->mmio, OBJECT(dev), &n1_aic_ops, s,
                          "n1-aic", N1_AIC_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->mmio);
    sysbus_init_irq(SYS_BUS_DEVICE(dev), &s->cpu_irq);
    qdev_init_gpio_in(dev, n1_aic_set_irq, N1_AIC_NUM_IRQS);
}

static void n1_aic_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "Apple N1 CCPU interrupt controller (0x4a600000)";
    dc->realize = n1_aic_realize;
}

static const TypeInfo n1_aic_typeinfo = {
    .name = TYPE_N1_AIC,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(N1AicState),
    .class_init = n1_aic_class_init,
};

static void n1_aic_register_types(void)
{
    type_register_static(&n1_aic_typeinfo);
}

type_init(n1_aic_register_types)

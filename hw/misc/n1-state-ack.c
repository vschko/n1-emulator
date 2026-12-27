/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Apple N1 SoC state-acknowledgement blocks (0x49000000/0x49400000/
 * 0x4c800000/0x4c860000/0x4cc00000).
 *
 * Reverse-engineered protocol (rkos 27.2b3, driver sub_10464fc + friends;
 * register tables @0x1094718/0x10974f8/0x1097678/0x1094f78):
 *
 *   - The waiter RMWs any register of the family {+0x100-0x160,
 *     +0x4000-0x40c0, +0x8000-0x8060, +0xc000, +0x18000-0x18010} as
 *     reg = (reg & ~0x3f0) | state_code, with codes 0x0 (off) and 0x4,
 *     then spins until (reg >> 4 & 0xf) == state_code: hardware acks a
 *     written request by reflecting bits [3:0] into bits [7:4].
 *   - For state 0 an extra wait checks bit 0x800 clear.
 *   - Other driver code writes full-power requests (e.g. 0xf, 0x420ff)
 *     to +0x108; unwritten status registers then read back the global
 *     acked state.
 *
 * Model: per-register echo of the last write (request bits mirrored into
 * the ack field), falling back to the +0x108 global state for registers
 * never written.  The +0x38000 bank is a plain config port (reads as
 * zero, writes logged).  Every access is logged until per-register
 * semantics are confirmed against hardware traces.
 */

#include "qemu/osdep.h"
#include "hw/core/sysbus.h"
#include "qemu/log.h"
#include "qom/object.h"

#define TYPE_N1_STATE_ACK "n1-state-ack"
OBJECT_DECLARE_SIMPLE_TYPE(N1StateAckState, N1_STATE_ACK)

#define N1_STATE_ACK_SIZE      0x40000
#define N1_STATE_ACK_REG_CTRL  0x108
#define N1_STATE_ACK_CFG_BANK  0x38000

struct N1StateAckState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    uint32_t global_state;
    GHashTable *regs;   /* offset -> last acked value */
};

static uint32_t n1_state_ack_encode(uint64_t value)
{
    return (value & ~0xf0u) | ((value & 0xfu) << 4);
}

static bool n1_state_ack_is_family(hwaddr offset)
{
    if (offset >= 0x38000) {
        return false;
    }
    return true;
}

static uint64_t n1_state_ack_read(void *opaque, hwaddr offset, unsigned size)
{
    N1StateAckState *s = opaque;
    gpointer stored;
    uint64_t value = 0;

    if (!n1_state_ack_is_family(offset)) {
        /* Config bank: reads not yet observed on hardware. */
    } else if (g_hash_table_lookup_extended(s->regs, (gpointer)offset,
                                            NULL, &stored)) {
        value = GPOINTER_TO_UINT(stored);
    } else {
        value = s->global_state;
    }

    qemu_log_mask(LOG_UNIMP, "n1-state-ack: read  addr=0x%llx size=%u "
                  "-> 0x%llx\n", (unsigned long long)offset, size,
                  (unsigned long long)value);
    return value;
}

static void n1_state_ack_write(void *opaque, hwaddr offset, uint64_t value,
                               unsigned size)
{
    N1StateAckState *s = opaque;

    if (!n1_state_ack_is_family(offset)) {
        qemu_log_mask(LOG_UNIMP, "n1-state-ack: cfg   addr=0x%llx size=%u "
                      "value=0x%llx\n", (unsigned long long)offset, size,
                      (unsigned long long)value);
        return;
    }

    uint32_t ack = n1_state_ack_encode(value);
    g_hash_table_replace(s->regs, (gpointer)offset, GUINT_TO_POINTER(ack));
    if (offset == N1_STATE_ACK_REG_CTRL) {
        s->global_state = ack;
    }
    qemu_log_mask(LOG_UNIMP, "n1-state-ack: write addr=0x%llx size=%u "
                  "req=0x%llx ack=0x%x\n", (unsigned long long)offset, size,
                  (unsigned long long)value, ack);
}

static const MemoryRegionOps n1_state_ack_ops = {
    .read = n1_state_ack_read,
    .write = n1_state_ack_write,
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

static void n1_state_ack_realize(DeviceState *dev, Error **errp)
{
    N1StateAckState *s = N1_STATE_ACK(dev);

    s->regs = g_hash_table_new(NULL, NULL);
    memory_region_init_io(&s->mmio, OBJECT(dev), &n1_state_ack_ops, s,
                          "n1-state-ack", N1_STATE_ACK_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->mmio);
}

static void n1_state_ack_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "Apple N1 state-ack block (PMU domain control)";
    dc->realize = n1_state_ack_realize;
}

static const TypeInfo n1_state_ack_typeinfo = {
    .name = TYPE_N1_STATE_ACK,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(N1StateAckState),
    .class_init = n1_state_ack_class_init,
};

static void n1_state_ack_register_types(void)
{
    type_register_static(&n1_state_ack_typeinfo);
}

type_init(n1_state_ack_register_types)

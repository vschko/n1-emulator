/*
 * Apple N1 UMAC RTKit management mailbox and CCPU peer.
 *
 * The aciw mailbox driver configures two ends of the same register bank
 * in sub_17c508. The local RX object uses status +0x110 / data +0x810
 * and exception 17 (already a vector number). TX has +0x114 / +0x820.
 * This is independent of the host ACIPC rings and the seven IPC peers.
 * The host never edits the service table. The firmware's management
 * worker (sub_17eeec) handles HELLO_ACK and the endpoint map replies.
 *
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "hw/intc/armv7m_nvic.h"
#include "system/address-spaces.h"
#include "system/memory.h"
#include "system/reset.h"
#include "n1-mbox.h"

enum {
    MB_MASK = 0x00,
    MB_UNMASK = 0x08,
    MB_IN_CTRL = 0x10,
    MB_OUT_CTRL = 0x14,
    MB_IN_DATA = 0x710,
    MB_OUT_DATA = 0x720,
    MB_IRQ_IN = 1 << 4,
    MB_FIFO_EMPTY = 1 << 17,
    MB_RX_VECTOR = 17,
    MGMT_HELLO = 1,
    MGMT_HELLO_ACK = 2,
    MGMT_EPMAP = 8,
};

typedef struct N1Mbox {
    MemoryRegion ctrl;
    MemoryRegion data;
    void *nvic;
    uint32_t in_ctrl;
    uint32_t out_ctrl;
    uint32_t mask;
    uint32_t in[4];
    uint32_t out[4];
    bool full;
    bool signalled;
} N1Mbox;

static void mbox_irq(N1Mbox *s)
{
    if (!s->full || !(s->in_ctrl & 1) || (s->mask & MB_IRQ_IN)) {
        s->signalled = false;
    } else if (!s->signalled) {
        s->signalled = true;
        armv7m_nvic_set_pending(s->nvic, MB_RX_VECTOR, false);
        qemu_log_mask(LOG_UNIMP, "n1-mbox: RX exception %u\n", MB_RX_VECTOR);
    }
}

static void mbox_reply(N1Mbox *s, uint32_t lo, uint32_t hi)
{
    if (s->full) {
        qemu_log_mask(LOG_UNIMP, "n1-mbox: inbound FIFO full\n");
        return;
    }
    s->in[0] = lo;
    s->in[1] = hi;
    s->in[2] = s->in[3] = 0; /* management endpoint */
    s->full = true;
    qemu_log_mask(LOG_UNIMP, "n1-mbox: CCPU -> UMAC %08x:%08x\n", hi, lo);
    mbox_irq(s);
}

static void mbox_submit(N1Mbox *s)
{
    uint32_t lo = s->out[0], hi = s->out[1], ep = s->out[2];

    qemu_log_mask(LOG_UNIMP, "n1-mbox: UMAC -> CCPU ep=%u %08x:%08x\n",
                  ep, hi, lo);
    if (ep != 0) {
        return;
    }
    switch ((hi >> 20) & 15) {
    case MGMT_HELLO:
        /* The peer speaks v12. Only accept a compatible version range. */
        if ((lo & 0xffff) <= 12 && (lo >> 16) >= 12) {
            mbox_reply(s, 0x000c000c, MGMT_HELLO_ACK << 20);
        }
        break;
    case MGMT_EPMAP: {
        unsigned page = hi & 0x3f;
        /* Management + system endpoint 1, then user services 32..34.
         * Advertise only services also listed by the firmware. */
        uint32_t offered = page == 0 ? 3 : page == 1 ? 7 : 0;
        mbox_reply(s, lo & offered, (MGMT_EPMAP << 20) | (hi & 0x8003f));
        break;
    }
    }
}

static uint64_t mbox_read(void *opaque, hwaddr off, unsigned size)
{
    N1Mbox *s = opaque;
    uint32_t v = 0;

    switch (off) {
    case MB_MASK:
        return s->mask;
    case MB_IN_CTRL:
        return s->in_ctrl | (s->full ? 0 : MB_FIFO_EMPTY);
    case MB_OUT_CTRL:
        return s->out_ctrl | MB_FIFO_EMPTY;
    case MB_IN_DATA ... MB_IN_DATA + 12:
        if (s->full) {
            v = s->in[(off - MB_IN_DATA) / 4];
            /* The four LDM words belong to one receive transaction. */
            if (off == MB_IN_DATA + 12) {
                s->full = false;
                mbox_irq(s);
                qemu_log_mask(LOG_UNIMP, "n1-mbox: UMAC consumed %08x:%08x\n",
                              s->in[1], s->in[0]);
            }
        }
        break;
    }
    return v;
}

static void mbox_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    N1Mbox *s = opaque;

    switch (off) {
    case MB_MASK:
        s->mask |= v;
        break;
    case MB_UNMASK:
        s->mask &= ~v;
        break;
    case MB_IN_CTRL:
        s->in_ctrl = v & 1;
        break;
    case MB_OUT_CTRL:
        s->out_ctrl = v & 1;
        break;
    case MB_OUT_DATA ... MB_OUT_DATA + 12:
        s->out[(off - MB_OUT_DATA) / 4] = v;
        if (off == MB_OUT_DATA + 12) {
            mbox_submit(s);
        }
        return;
    default:
        return;
    }
    mbox_irq(s);
}

static uint64_t mbox_data_read(void *opaque, hwaddr off, unsigned size)
{
    return mbox_read(opaque, off + MB_IN_DATA, size);
}

static void mbox_data_write(void *opaque, hwaddr off, uint64_t v, unsigned size)
{
    mbox_write(opaque, off + MB_IN_DATA, v, size);
}

static const MemoryRegionOps ctrl_ops = {
    .read = mbox_read, .write = mbox_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static const MemoryRegionOps data_ops = {
    .read = mbox_data_read, .write = mbox_data_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static void mbox_reset(void *opaque)
{
    N1Mbox *s = opaque;
    s->mask = UINT32_MAX;
    s->in_ctrl = s->out_ctrl = 0;
    s->full = s->signalled = false;
    memset(s->in, 0, sizeof(s->in));
    memset(s->out, 0, sizeof(s->out));
}

void n1_mbox_init(void *nvic)
{
    N1Mbox *s = g_new0(N1Mbox, 1);
    s->nvic = nvic;
    qemu_register_reset(mbox_reset, s);
    memory_region_init_io(&s->ctrl, NULL, &ctrl_ops, s, "n1-mbox.ctrl", 0x18);
    memory_region_init_io(&s->data, NULL, &data_ops, s, "n1-mbox.data", 0x20);
    memory_region_add_subregion_overlap(get_system_memory(), 0x40004100,
                                        &s->ctrl, 3);
    memory_region_add_subregion_overlap(get_system_memory(), 0x40004810,
                                        &s->data, 3);
}

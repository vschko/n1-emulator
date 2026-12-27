/*
 * N1 UMAC page remapper (MSWP), iPhone18,4 27.2b3.
 *
 * The DMA engine loads a 16 KiB page into the physical slot aperture.
 * The CPU cannot continue until the remapper has committed the subsequent
 * mapping command. The completion ISR, rather than the DMA completion
 * itself, drives MSWP's next state and wakes the original caller.
 *
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "hw/core/cpu.h"
#include "exec/cpu-common.h"
#include "hw/intc/armv7m_nvic.h"
#include "system/address-spaces.h"
#include "n1-mswp.h"

#define MSWP_REG_BASE       0x43c10000u
#define MSWP_VIRT_BASE      0x00400000u
#define MSWP_SLOT_BASE      0x43b00000u
#define MSWP_POOL_BASE      0x4b000000u
#define MSWP_PAGE_SIZE      0x4000u
#define MSWP_SLOT_COUNT     50u
#define MSWP_PAGE_COUNT     118u
#define MSWP_NO_PAGE        UINT8_MAX

/* sub_4f8b20 registers sub_1240f8 on external IRQ 149. */
#define MSWP_IRQ            149
#define MSWP_IRQ_ERR        150

enum {
    MSWP_CMD = 0x68,
    MSWP_SUBMIT = 0x6c,
    MSWP_RESULT0 = 0xb4,
    MSWP_RESULT1 = 0xb8,
    MSWP_DONE = 0xbc,
    MSWP_ENABLE = 0xc0,
    MSWP_ERROR = 0xc4,
    MSWP_ERROR_ENABLE = 0xc8,
    MSWP_VICTIM = 0xf4,
};

typedef struct N1Mswp {
    MemoryRegion mmio;
    MemoryRegion slots[MSWP_SLOT_COUNT];
    uint8_t pages[MSWP_SLOT_COUNT];
    unsigned next_slot;
    uint32_t command;
    uint32_t submitted;
    bool busy;
    uint32_t result;
    uint32_t done;
    uint32_t enable;
    uint32_t error;
    uint32_t error_enable;
    QEMUBH *bh;
    void *nvic;
} N1Mswp;

static void mswp_map(N1Mswp *s, unsigned slot, unsigned page)
{
    s->pages[slot] = page;
    memory_region_add_subregion_overlap(get_system_memory(),
                                        MSWP_VIRT_BASE + page * MSWP_PAGE_SIZE,
                                        &s->slots[slot], 1);
}

static void mswp_unmap(N1Mswp *s, unsigned slot)
{
    memory_region_del_subregion(get_system_memory(), &s->slots[slot]);
    s->pages[slot] = MSWP_NO_PAGE;
}

static void mswp_update_irq(N1Mswp *s)
{
    if (s->nvic && (s->done & s->enable)) {
        armv7m_nvic_set_pending(s->nvic, MSWP_IRQ + 16, false);
    }
    if (s->nvic && (s->error & s->error_enable)) {
        armv7m_nvic_set_pending(s->nvic, MSWP_IRQ_ERR + 16, false);
    }
}

/*
 * sub_1426d0 and sub_1426f4 encode invalidate and install respectively.
 * The caller uses one command at a time. Complete outside the MMIO store
 * so the new aliases are visible by the time the guest takes the IRQ.
 */
static void mswp_commit(void *opaque)
{
    N1Mswp *s = opaque;
    uint32_t cmd = s->submitted;
    unsigned page = extract32(cmd, 10, 10);
    unsigned slot = extract32(cmd, 1, 9);
    bool install = cmd & BIT(31);

    s->busy = false;
    if (!(cmd & 1) || page >= MSWP_PAGE_COUNT ||
        (install && slot >= MSWP_SLOT_COUNT)) {
        s->error |= 1;
        qemu_log_mask(LOG_GUEST_ERROR, "n1-mswp: invalid command %08x\n", cmd);
        mswp_update_irq(s);
        return;
    }
    memory_region_transaction_begin();
    for (unsigned i = 0; i < MSWP_SLOT_COUNT; i++) {
        if (s->pages[i] == page) {
            mswp_unmap(s, i);
        }
    }
    if (install) {
        if (s->pages[slot] != MSWP_NO_PAGE) {
            mswp_unmap(s, slot);
        }
        mswp_map(s, slot, page);
    }
    memory_region_transaction_commit();

    /* sub_1240f8 checks (result & 5) == 5, acknowledges DONE by W1C
     * and schedules MSWP worker 2. No direct writes to guest state. */
    s->result = 5;
    s->done |= 1;
    qemu_log_mask(LOG_UNIMP, "n1-mswp: %s page=%#x slot=%u cmd=%08x"
                  " done=%x enable=%x\n",
                  install ? "map" : "unmap", page, slot, cmd, s->done, s->enable);
    mswp_update_irq(s);
}

/*
 * sub_123fc4 takes the candidate slot from bits 10:18, checks bit 21
 * for occupancy and checks the page's own pin count before eviction.
 * Prefer unused slots, then rotate candidates. Replacement ordering
 * on silicon is unknown.
 */
static uint32_t mswp_victim(N1Mswp *s)
{
    unsigned slot = s->next_slot;
    for (unsigned i = 0; i < MSWP_SLOT_COUNT; i++) {
        if (s->pages[slot] == MSWP_NO_PAGE) {
            break;
        }
        slot = (slot + 1) % MSWP_SLOT_COUNT;
    }
    s->next_slot = (slot + 1) % MSWP_SLOT_COUNT;
    return slot << 10 | (s->pages[slot] == MSWP_NO_PAGE ? 0 :
                         BIT(21) | s->pages[slot]);
}

static uint64_t mswp_read(void *opaque, hwaddr offset, unsigned size)
{
    N1Mswp *s = opaque;
    switch (offset) {
    case MSWP_CMD:
        return s->command;
    case MSWP_SUBMIT:
        return s->busy;
    case MSWP_RESULT0:
        return s->result;
    case MSWP_DONE:
        return s->done;
    case MSWP_ENABLE:
        return s->enable;
    case MSWP_ERROR:
        return s->error;
    case MSWP_ERROR_ENABLE:
        return s->error_enable;
    case MSWP_VICTIM:
        return mswp_victim(s);
    default:
        return 0;
    }
}

static void mswp_write(void *opaque, hwaddr offset, uint64_t val, unsigned size)
{
    N1Mswp *s = opaque;
    switch (offset) {
    case MSWP_CMD:
        s->command = val;
        break;
    case MSWP_SUBMIT:
        if (val & 1) {
            if (s->busy) {
                s->error |= 1;
                mswp_update_irq(s);
                return;
            }
            s->submitted = s->command;
            s->busy = true;
            qemu_bh_schedule(s->bh);
        }
        break;
    case MSWP_DONE:
        s->done &= ~val;
        qemu_log_mask(LOG_UNIMP, "n1-mswp: ack=%x outstanding=%x\n",
                      (unsigned)val, s->done);
        break;
    case MSWP_ENABLE:
        s->enable = val;
        mswp_update_irq(s);
        break;
    case MSWP_ERROR:
        s->error &= ~val;
        break;
    case MSWP_ERROR_ENABLE:
        s->error_enable = val;
        mswp_update_irq(s);
        break;
    }
}

static const MemoryRegionOps mswp_ops = {
    .read = mswp_read,
    .write = mswp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

void n1_mswp_init(void *nvic)
{
    N1Mswp *s = g_new0(N1Mswp, 1);
    MemoryRegion *sysmem = get_system_memory();
    MemoryRegionSection aperture = memory_region_find(sysmem, MSWP_SLOT_BASE,
                                    MSWP_PAGE_SIZE * MSWP_SLOT_COUNT);
    uint8_t flags[MSWP_PAGE_COUNT];
    g_autofree uint8_t *buf = g_malloc(MSWP_PAGE_SIZE);
    unsigned slot = 0;

    if (!aperture.mr || !memory_region_is_ram(aperture.mr) ||
        int128_get64(aperture.size) != MSWP_PAGE_SIZE * MSWP_SLOT_COUNT) {
        error_report("n1-mswp: missing slot aperture RAM");
        exit(EXIT_FAILURE);
    }
    s->nvic = nvic;
    s->bh = qemu_bh_new(mswp_commit, s);
    for (unsigned i = 0; i < MSWP_SLOT_COUNT; i++) {
        s->pages[i] = MSWP_NO_PAGE;
        memory_region_init_alias(&s->slots[i], NULL, "n1-mswp.slot",
                                 aperture.mr, aperture.offset_within_region +
                                 i * MSWP_PAGE_SIZE, MSWP_PAGE_SIZE);
    }
    memory_region_unref(aperture.mr);

    /* The loader exposes all firmware segments at their linked addresses.
     * Initialize the backing store from those bytes before installing any
     * aliases. MSWP_Init (0x124410) enumerates boot-resident pages in order
     * from bit 3 of the page table at *0x2001d850 in this image. */
    cpu_physical_memory_read(0x2000ab10u, flags, sizeof(flags));
    for (unsigned i = 0; i < MSWP_PAGE_COUNT; i++) {
        unsigned offset = i * MSWP_PAGE_SIZE;
        cpu_physical_memory_read(MSWP_VIRT_BASE + offset, buf, MSWP_PAGE_SIZE);
        cpu_physical_memory_write(MSWP_POOL_BASE + offset, buf, MSWP_PAGE_SIZE);
        if (flags[i] & BIT(3)) {
            if (slot == MSWP_SLOT_COUNT) {
                error_report("n1-mswp: too many boot-resident pages");
                exit(EXIT_FAILURE);
            }
            cpu_physical_memory_write(MSWP_SLOT_BASE + slot * MSWP_PAGE_SIZE,
                                      buf, MSWP_PAGE_SIZE);
            mswp_map(s, slot++, i);
        }
    }
    s->next_slot = slot % MSWP_SLOT_COUNT;
    memory_region_init_io(&s->mmio, NULL, &mswp_ops, s,
                          "n1-mswp", 0x100);
    memory_region_add_subregion_overlap(sysmem, MSWP_REG_BASE, &s->mmio, 1);
    qemu_log_mask(LOG_UNIMP, "n1-mswp: %u/%u initial slots, IRQ %u\n",
                  slot, MSWP_SLOT_COUNT, MSWP_IRQ);
}

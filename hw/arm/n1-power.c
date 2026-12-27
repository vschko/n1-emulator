/*
 * Station WCL power settings, RXC wake interrupt and device diagnostics.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "exec/cpu-common.h"
#include "system/address-spaces.h"
#include "hw/intc/armv7m_nvic.h"
#include "n1-power.h"

enum {
    WOW_ACK = 0x42ec0384,
    WOW_ENABLE = 0x42ec038c,
    WOW_DISABLE = 0x42ec0394,
    WOW_MODE = 0x42ec0434,
    HOST_WAKE = 0x49428154,
    WOW_IRQ = 0xb8,
};

static struct {
    MemoryRegion enable, disable, ack;
    NVICState *nvic;
    bool enabled, pending, acknowledged;
} wow;

/* rxc_wow_interrupt_cfg (0x10dd78) acknowledges the old indication,
 * then enables or disables the WoW interrupt for the receive engine.
 * The guest ISR acknowledges the same latch at 0x10de56. */
static uint64_t wow_read(void *opaque, hwaddr off, unsigned size)
{
    if (opaque == &wow.ack) {
        return wow.pending;
    }
    return opaque == &wow.enable ? wow.enabled : !wow.enabled;
}

static void wow_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    if (!(val & 1)) {
        return;
    }
    if (opaque == &wow.ack) {
        if (wow.pending) {
            wow.pending = false;
            wow.acknowledged = true;
            qemu_log_mask(LOG_UNIMP, "n1-power: RXC IRQ acknowledged\n");
        }
    } else {
        wow.enabled = opaque == &wow.enable;
        wow.acknowledged = false;
    }
}

static const MemoryRegionOps wow_ops = {
    .read = wow_read,
    .write = wow_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static void map_register(MemoryRegion *mr, uint32_t reg, const char *name)
{
    memory_region_init_io(mr, NULL, &wow_ops, mr, name, 4);
    memory_region_add_subregion_overlap(get_system_memory(), reg, mr, 3);
}

void n1_power_init(void *nvic)
{
    if (!nvic || g_strcmp0(getenv("N1_WCL_POWER"), "1") != 0) {
        return;
    }
    wow.nvic = nvic;
    map_register(&wow.ack, WOW_ACK, "n1-wow.ack");
    map_register(&wow.enable, WOW_ENABLE, "n1-wow.enable");
    map_register(&wow.disable, WOW_DISABLE, "n1-wow.disable");
}

size_t n1_power_request(uint8_t *body, size_t cap, bool sleep)
{
    /* SysCmdSetHostPowerState (0x576148) reads +0x1a and passes the
     * TLVs starting at +0x1b to GSPS. UMAC appends TLV 0x161 itself. */
    const uint8_t request[] = {
        0, 0, sleep,          /* host power profile */
        0x17, 1, 1, 0, sleep, /* ARP offload */
        0x6a, 1, 1, 0, sleep, /* ICMP offload */
    };

    if (!body || cap < sizeof(request)) {
        return 0;
    }
    memcpy(body, request, sizeof(request));
    return sizeof(request);
}

static uint32_t read_register(uint32_t addr)
{
    uint32_t value;

    cpu_physical_memory_read(addr, &value, sizeof(value));
    return le32_to_cpu(value);
}

bool n1_power_check(bool sleep)
{
    /* rxc_wow_mode_cfg (0x5aa1ac) toggles the WoW bit. The caller
     * sets the opposite mode at 0x5aa082 / 0x5aa0b6. Check the actual
     * RXC state after the reply as well as the two configured rules. */
    unsigned mode = read_register(WOW_MODE) & 1;
    unsigned awake = read_register(0x42ec0000) & 1;
    unsigned filters = read_register(0x42ecc108) & 3;
    bool ok = mode == sleep && awake != sleep && filters == (sleep ? 3 : 0) &&
              wow.enabled == sleep && !wow.pending && !(read_register(HOST_WAKE) & 1);

    qemu_log_mask(LOG_UNIMP, "n1-power: %s wow=%u awake=%u filters=%u ok=%d\n",
                  sleep ? "sleep" : "wake", mode, awake, filters, ok);
    return ok;
}

bool n1_power_rx(const uint8_t *ip, size_t len)
{
    /* Model a directed UDP frame on the default host path of interface
     * zero. Offloaded traffic has already been diverted to CR0. Keep the
     * complete MPDU in the radio queue until the guest leaves WoW. */
    if (!wow.enabled || !ip || len < 28 || ip[0] != 0x45 || ip[9] != 17 ||
        lduw_be_p(ip + 2) > len || lduw_be_p(ip + 24) < 8 ||
        lduw_be_p(ip + 24) + 20 != lduw_be_p(ip + 2) ||
        (lduw_be_p(ip + 6) & 0xbfff) || !(read_register(WOW_MODE) & 1)) {
        return false;
    }
    if (!wow.pending && !wow.acknowledged &&
        (read_register(0x40000118) & (1u << 8))) {
        /* sub_4f8748 installs sub_10dde4 for IRQ 0xb8 at 0x4f8b62.
         * The board's default RXC status (+0x4cc) has no rule tag.
         * Only HostSleepMgr_SetHostWakeReason asserts HOST_WAKE. */
        wow.pending = true;
        qemu_log_mask(LOG_UNIMP, "n1-power: RXC UDP port=%u IRQ=%u\n",
                      lduw_be_p(ip + 22), WOW_IRQ);
        armv7m_nvic_set_pending(wow.nvic, WOW_IRQ + NVIC_INTERNAL_VECTORS,
                                false);
    }
    return true;
}

bool n1_power_wake_pending(void)
{
    return wow.acknowledged && (read_register(HOST_WAKE) & 1);
}

/*
 * Apple N1 virtual ACIPC host, for the iPhone18,4 27.2b3 image.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Host buffers are private: only GDMA and the data processors can access
 * the PCIe DMA aperture. The host writes its PCI configuration, context
 * pointer and doorbell values. All UMAC transitions, ring allocations and
 * completion bookkeeping belong to the guest.
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "exec/cpu-common.h"
#include "system/address-spaces.h"
#include "hw/intc/armv7m_nvic.h"
#include "n1-host.h"
#include "n1-datapath.h"

#define HOST_BASE           0x80000000u
#define HOST_SIZE           0x800000u
#define HOST_CR_HEAD        0x5000
#define HOST_TR_TAIL        0x6000
#define HOST_CR_TAIL        0x7000
#define HOST_TR_HEAD        0x8000
#define HOST_DEPTH          16u
#define HOST_SLOT           0x1000u
#define HOST_MSI            (HOST_BASE + 0x1000u)
#define HOST_STATUS         (HOST_BASE + 0x2000u)
#define HOST_CR             (HOST_BASE + 0x3000u)
#define HOST_TR             (HOST_BASE + 0x4000u)
#define HOST_ADMIN_DATA     (HOST_BASE + 0x9000u)
#define HOST_CR1            (HOST_BASE + 0xa000u)
#define HOST_TR1            (HOST_BASE + 0xb000u)
#define HOST_COMMAND        (HOST_BASE + 0x20000u)
#define HOST_REPLY          (HOST_BASE + 0x30000u)
/* Reserve 0xa000..0x11fff for UMAC CR/TR pairs 1 through 4. The
 * capture service (4) may post more buffers while WFRP is receiving. */
#define HOST_RX_CR          (HOST_CR1 + 4 * 0x2000u)
#define HOST_RX_TR          (HOST_RX_CR + HOST_SLOT)
#define HOST_TX_CR          (HOST_RX_TR + HOST_SLOT)
#define HOST_TX_TR          (HOST_TX_CR + HOST_SLOT)
#define HOST_TX_PAYLOAD     (HOST_BASE + 0x60000u)
#define HOST_RX_PAYLOAD     (HOST_BASE + 0x70000u)
#define HOST_DNS_RECORDS    (HOST_BASE + 0x80000u)
#define HOST_DNS_SIZE       0x4000u
#define HOST_SCRATCH        (HOST_BASE + 0x100000u)
#define HOST_CTX_REG        0x4b390010u
#define HOST_STATE_REG      0x4b39000cu
#define HOST_MSI_REG        0x4b210050u
#define HOST_DOORBELL       0x43c3c000u
#define HOST_INT_BASE       0x43c40000u
#define HOST_INT_WORDS      12
#define HOST_INT_STAT       0x90
#define HOST_INT_ACK        0x120
#define HOST_INT_SUM        0x150
#define HOST_CTRL           10u
#define HOST_EXCEPTION      (0x5e + NVIC_INTERNAL_VECTORS)

typedef struct N1Host {
    MemoryRegion mask, status, ack, summary;
    NVICState *nvic;
    uint8_t *memory;
    uint32_t disabled[HOST_INT_WORDS], latched[HOST_INT_WORDS];
    uint32_t summary_bits, msi_count, sent;
    unsigned phase, polls, admin_count, command_count;
    unsigned admin_completed;
    bool reopen;
    QEMUBH *msi_bh, *data_bh;
    unsigned posted[5];
    uint16_t command_token;
    bool services, data;
    uint8_t netif, peer[6];
    void (*ethernet_receiver)(const uint8_t *, size_t);
    void (*capture_receiver)(const uint8_t *, size_t);
    QEMUTimer *timer;
    void (*receiver)(const uint8_t *, size_t);
} N1Host;

static N1Host host;
static void host_msi(void *opaque);
static void host_data_event(void *opaque);

static uint32_t read_word(uint32_t addr)
{
    uint8_t b[4];
    cpu_physical_memory_read(addr, b, sizeof(b));
    return ldl_le_p(b);
}

static void write_word(uint32_t addr, uint32_t value)
{
    uint8_t b[4];
    stl_le_p(b, value);
    cpu_physical_memory_write(addr, b, sizeof(b));
}

uint8_t *n1_host_buffer(uint64_t iova, size_t len)
{
    if (!host.memory || iova < HOST_BASE || !len || len > HOST_SIZE ||
        iova - HOST_BASE > HOST_SIZE - len) {
        return NULL;
    }
    return host.memory + (iova - HOST_BASE);
}

/* sub_1480e4 / sub_1481bc add 1 to the high half for PCIe transfers.
 * Do not treat a PCIe offset as local memory, even if the low bits fit.
 */
bool n1_host_dma(uint64_t iova, uint32_t local, uint32_t len, bool to_host)
{
    uint8_t *p = n1_host_buffer(iova, len);

    if (!p) {
        return false;
    }
    /* Translate the DMA aliases used by sub_1480e4 and sub_1481bc.
     * Require both ends of the full transfer to be within the same
     * bank. In particular, never forward DMA to a device or code ROM. */
    if (local >= 0x43400000 && local <= 0x43500000 - len &&
        len <= 0x100000) {
        local = 0x20000000 + (local - 0x43400000);
    } else if (local >= 0x43800000 && local <= 0x4382bb00 - len &&
               len <= 0x2bb00) {
        local -= 0x43400000;
    } else if (!to_host && len <= HOST_DNS_SIZE && local >= 0x43840000 &&
               local <= 0x43840000 + HOST_DNS_SIZE - len) {
        /* rxc_fetch_host_data_callback (0x5a9020) fetches records into
         * __BONJOU. Only the device-bound direction uses this alias. */
        local = 0x00440000 + (local - 0x43840000);
    } else if (!(local >= 0x42000000 && local <= 0x420a4800 - len &&
                 len <= 0xa4800)) {
        return false;
    }
    if (to_host) {
        cpu_physical_memory_read(local, p, len);
        if (iova == HOST_MSI && len == 4) {
            host.msi_count++;
            qemu_bh_schedule(host.msi_bh);
            qemu_log_mask(LOG_UNIMP, "n1-host: MSI #%u data=%#x\n",
                          host.msi_count, ldl_le_p(p));
        }
    } else {
        cpu_physical_memory_write(local, p, len);
    }
    qemu_log_mask(LOG_UNIMP, "n1-host: DMA %08x %s host %08" PRIx64
                  " len=%u\n", local, to_host ? "->" : "<-", iova, len);
    return true;
}

/* sub_13fe88 unmasks a source after clearing stale status. The ISR at
 * 0x13ffa4 reads the group summary and acknowledges only the bits read.
 */
static void update_interrupt(void)
{
    uint32_t summary = 0;
    unsigned i;

    for (i = 0; i < HOST_INT_WORDS; i++) {
        if (host.latched[i] & ~host.disabled[i]) {
            summary |= 1u << i;
        }
    }
    if (summary && !host.summary_bits) {
        armv7m_nvic_set_pending(host.nvic, HOST_EXCEPTION, false);
    }
    host.summary_bits = summary;
}

static uint64_t door_read(void *opaque, hwaddr off, unsigned size)
{
    unsigned g = off / 4;

    if (opaque == &host.mask) {
        return host.disabled[g];
    }
    if (opaque == &host.status) {
        return host.latched[g] & ~host.disabled[g];
    }
    return opaque == &host.summary ? host.summary_bits : 0;
}

static void door_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    unsigned g = off / 4;

    if (opaque == &host.mask) {
        host.disabled[g] = val;
    } else if (opaque == &host.ack) {
        if (val & host.latched[g]) {
            qemu_log_mask(LOG_UNIMP, "n1-host: ACK group=%u bits=%08x\n",
                          g, (uint32_t)val & host.latched[g]);
        }
        host.latched[g] &= ~(uint32_t)val;
    } else {
        return;
    }
    update_interrupt();
}

static const MemoryRegionOps door_ops = {
    .read = door_read,
    .write = door_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static void map_bank(MemoryRegion *mr, const char *name, hwaddr off,
                     unsigned size)
{
    memory_region_init_io(mr, NULL, &door_ops, mr, name, size);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        HOST_INT_BASE + off, mr, 3);
}

static bool ring(unsigned source, uint16_t value)
{
    uint8_t bytes[2];
    unsigned g = source >> 5;
    uint32_t bit = 1u << (source & 31);

    if (g >= HOST_INT_WORDS ||
        ((host.disabled[g] | host.latched[g]) & bit)) {
        return false;
    }
    stw_le_p(bytes, value);
    cpu_physical_memory_write(HOST_DOORBELL + 2 * source, bytes, 2);
    host.latched[g] |= bit;
    update_interrupt();
    qemu_log_mask(LOG_UNIMP, "n1-host: door source=%u value=%u "
                  "exception=%u\n", source, value, HOST_EXCEPTION);
    return true;
}

void n1_host_init(void *nvic)
{
    uint8_t *ctx;

    QEMU_BUILD_BUG_ON(HOST_TX_TR + HOST_SLOT > HOST_COMMAND);
    QEMU_BUILD_BUG_ON(HOST_REPLY + 3 * HOST_DEPTH * HOST_SLOT > HOST_TX_PAYLOAD);
    QEMU_BUILD_BUG_ON(HOST_TX_PAYLOAD + HOST_DEPTH * HOST_SLOT > HOST_RX_PAYLOAD);
    QEMU_BUILD_BUG_ON(HOST_RX_PAYLOAD + HOST_DEPTH * HOST_SLOT > HOST_DNS_RECORDS);
    QEMU_BUILD_BUG_ON(HOST_DNS_RECORDS + HOST_DNS_SIZE > HOST_SCRATCH);
    if (!nvic || (!getenv("N1_HOST_ATTACH") && !getenv("N1_ATTACH_DEMO"))) {
        return;
    }
    host.nvic = nvic;
    host.msi_bh = qemu_bh_new(host_msi, NULL);
    host.data_bh = qemu_bh_new(host_data_event, NULL);
    /* The STA can open its netif 0 flow before scan. Its all-zero
     * destination is resolved from the firmware's active link MOs.
     * A SoftAP can set a specific netif and client before OPEN. */
    host.data = getenv("N1_HOST_DATA") != NULL;
    host.reopen = host.data && g_strcmp0(getenv("N1_HOST_REOPEN"), "1") == 0;
    host.memory = g_malloc0(HOST_SIZE);
    memset(host.disabled, 0xff, sizeof(host.disabled));
    map_bank(&host.mask, "n1-host-mask", 0, sizeof(host.disabled));
    map_bank(&host.status, "n1-host-status", HOST_INT_STAT, sizeof(host.latched));
    map_bank(&host.ack, "n1-host-ack", HOST_INT_ACK, sizeof(host.latched));
    map_bank(&host.summary, "n1-host-summary", HOST_INT_SUM, 4);

    /* PCI MSI capability, sampled by sub_147b64 before ACIPC opens. */
    write_word(HOST_MSI_REG + 4, HOST_MSI);
    write_word(HOST_MSI_REG + 8, 0);
    write_word(HOST_MSI_REG + 12, 0x40);
    write_word(HOST_MSI_REG, 0x06830005u);

    /* The guest reads 128 bytes from this IOVA on door 2 (0x17133e).
     * sub_176c4c consumes the administration rings, and htm_acipc_host_ctx_CB
     * consumes the index arrays, door mirror and scratch buffer. */
    ctx = host.memory;
    stw_le_p(ctx + 2, 1);
    stq_le_p(ctx + 8, HOST_STATUS);
    stq_le_p(ctx + 0x10, HOST_BASE + HOST_CR_HEAD);
    stq_le_p(ctx + 0x18, HOST_BASE + HOST_TR_TAIL);
    stq_le_p(ctx + 0x20, HOST_BASE + HOST_CR_TAIL);
    stq_le_p(ctx + 0x28, HOST_BASE + HOST_TR_HEAD);
    stq_le_p(ctx + 0x34, HOST_CR);
    stq_le_p(ctx + 0x3c, HOST_TR);
    stw_le_p(ctx + 0x44, 16);
    stw_le_p(ctx + 0x46, 16);
    stw_le_p(ctx + 0x48, 16);
    stw_le_p(ctx + 0x4a, 16);
    stq_le_p(ctx + 0x58, HOST_SCRATCH);
    stl_le_p(ctx + 0x60, HOST_SIZE - (HOST_SCRATCH - HOST_BASE));
    write_word(HOST_CTX_REG, HOST_BASE);
    write_word(HOST_CTX_REG + 4, 0);
    /* mem_mgr_host_scratch_buffer_params_init checks the context's
     * scratch range against the full aperture in the next registers.
     * Three clients request 3199, 781 and 130 KiB, plus alignment. */
    write_word(HOST_CTX_REG + 8, HOST_BASE);
    write_word(HOST_CTX_REG + 12, 0);
    write_word(HOST_CTX_REG + 16, HOST_SIZE);
    qemu_log_mask(LOG_UNIMP, "n1-host: ready, DMA aperture %#x +%#x\n",
                  HOST_BASE, HOST_SIZE);
}

bool n1_host_attached(void)
{
    return host.memory && host.phase == 4;
}

/* The host binds its one data flow before UMAC opens the rings.
 * The peer is a destination, not evidence of an established link. */
void n1_host_set_data_flow(uint8_t netif, const uint8_t *peer)
{
    assert(peer && !host.admin_count);
    host.netif = netif;
    memcpy(host.peer, peer, sizeof(host.peer));
}

/* Administrative channel zero uses 16-byte transfer descriptors,
 * consumed by sub_176d10; the pointed-to message is read by GDMA.
 * CR_OPEN must precede TR_OPEN for a bidirectional service. */
static unsigned prepare_open(uint8_t *msg, unsigned id, bool completion)
{
    uint32_t addr = (completion ? HOST_CR1 : HOST_TR1) + (id - 1) * 0x2000;
    uint32_t len = completion ? 0x2c : 0x34;

    if (id >= 12) {
        bool tx = id >= 24;
        /*
         * Data services are routed by htm_acipc_open_data_{cr,tr}_CB.
         * Their extended messages carry flow/interface metadata after
         * the fixed admin headers; UMAC forwards these over IPC type 3.
         */
        addr = tx ? (completion ? HOST_TX_CR : HOST_TX_TR) :
                    (completion ? HOST_RX_CR : HOST_RX_TR);
        if (completion) {
            stl_le_p(msg + 0x26, 10);
        } else {
            stw_le_p(msg + 0x24, tx ? 76 : 12);
            msg[0x35] = host.netif;
            memcpy(msg + 0x38, host.peer, sizeof(host.peer));
        }
        len += 10;
    }
    msg[0] = completion ? 2 : 1;
    stw_le_p(msg + 4, id);
    stw_le_p(msg + 6, completion && id >= 12 ? id + 64 : id);
    stq_le_p(msg + 8, addr);
    stw_le_p(msg + (completion ? 0x10 : 0x18), 16);
    stw_le_p(msg + (completion ? 0x14 : 0x1a), id);
    if (id >= 12) {
        stw_le_p(msg + (completion ? 0x14 : 0x1c), completion ? id + 64 : id);
        if (!completion) {
            stw_le_p(msg + 0x1a, id == 24 ? 76 : 12);
        }
    }
    return len;
}

static void admin_ring(unsigned id, bool completion, bool close)
{
    unsigned slot = host.admin_count % HOST_DEPTH;
    unsigned next = (slot + 1) % HOST_DEPTH;
    uint32_t msg_addr = HOST_ADMIN_DATA + slot * 128;
    uint8_t *msg = host.memory + (msg_addr - HOST_BASE);
    uint8_t *td = host.memory + (HOST_TR - HOST_BASE) + slot * 16;
    unsigned len;

    memset(msg, 0, 128);
    if (close) {
        /* UMAC 0x176fa2 / 0x1770d6: close uses a 16-bit ring ID at
         * offset 2. Data-ring closures reach 0x11a058, then IPC op 3. */
        msg[0] = completion ? 4 : 3;
        stw_le_p(msg + 2, id);
        len = 4;
    } else {
        len = prepare_open(msg, id, completion);
    }
    stl_le_p(td, len << 8);
    stq_le_p(td + 4, msg_addr);
    stl_le_p(td + 12, slot);
    if (!ring(0, next)) {
        return;
    }
    host.admin_count++;
    stw_le_p(host.memory + HOST_TR_HEAD, next);
    qemu_log_mask(LOG_UNIMP, "n1-host: %s_%s id=%u admin=%u\n",
                  completion ? "CR" : "TR", close ? "CLOSE" : "OPEN", id, slot);
}

static unsigned host_index(unsigned base, unsigned id)
{
    return lduw_le_p(host.memory + base + id * 2);
}

static bool post_td(unsigned id, uint32_t addr, unsigned len)
{
    uint8_t *p = host.memory;
    unsigned head = host.posted[id];
    unsigned next = (head + 1) % HOST_DEPTH;
    uint8_t *td = p + (HOST_TR1 - HOST_BASE) + (id - 1) * 0x2000 + head * 16;

    if (next == host_index(HOST_TR_TAIL, id)) {
        return false;
    }
    stl_le_p(td, len << 8);
    stq_le_p(td + 4, addr);
    stl_le_p(td + 12, head);
    if (!ring(id, next)) {
        return false;
    }
    stw_le_p(p + HOST_TR_HEAD + id * 2, next);
    host.posted[id] = next;
    return true;
}

static uint32_t host_rx_buffer(unsigned id, unsigned slot)
{
    return HOST_REPLY + ((id - 2) * HOST_DEPTH + slot) * HOST_SLOT;
}

bool n1_host_services_ready(void)
{
    return host.services;
}

void n1_host_set_receiver(void (*rx)(const uint8_t *, size_t))
{
    host.receiver = rx;
}

void n1_host_set_capture_receiver(void (*rx)(const uint8_t *, size_t))
{
    host.capture_receiver = rx;
}

bool n1_host_command(const uint8_t *data, size_t len)
{
    uint32_t addr = HOST_COMMAND + host.posted[1] * HOST_SLOT;

    /* Service 0 has one 0x800-byte receive WQE (htm_service_buf_to_io_CB).
     * A transfer completion only releases the TD; wait for the command
     * response on service 1 before submitting another request. */
    if (!host.services || host.command_token || !data ||
        len < 24 || len > 0x800 ||
        lduw_le_p(data + 16) != len || !lduw_le_p(data + 18)) {
        return false;
    }
    memcpy(host.memory + (addr - HOST_BASE), data, len);
    if (!post_td(1, addr, len)) {
        return false;
    }
    host.command_token = lduw_le_p(data + 18);
    host.command_count++;
    qemu_log_mask(LOG_UNIMP, "n1-host: command class=%u id=%u seq=%u "
                  "token=%u len=%zu\n", data[22], lduw_le_p(data + 20),
                  data[12], lduw_le_p(data + 18), len);
    return true;
}

/* Notifications from Utils_SendHostEvent (0x58d854) also arrive on CR2.
 * Bit 31 set by 0x58d76a distinguishes them from command replies.
 * Log the MAC if present in the fixed
 * part of a known event. Event 0 may contain multiple BSS candidates. */
static void log_event(unsigned id, const uint8_t *data, unsigned len)
{
    uint32_t code = ldl_le_p(data + 20);
    unsigned offset = 0;
    char field[32] = "";

    switch (code & 0x3fffffff) {
    case 0:
        offset = 0x3c;
        break;
    case 1:
    case 8:
        offset = 0x1a;
        break;
    case 3:
        offset = 0x19;
        break;
    case 9:
    case 0x33:
    case 0x4c:
        offset = 0x18;
        break;
    }
    if (offset && offset + 6 <= MIN(len, lduw_le_p(data + 16))) {
        const uint8_t *mac = data + offset;

        snprintf(field, sizeof(field), " mac=%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    qemu_log_mask(LOG_UNIMP, "n1-host: event code=%#x CR%u iface=%u seq=%u "
                  "token=%u len=%u status=%#x%s\n", code, id, data[13],
                  data[12], lduw_le_p(data + 18), len, lduw_le_p(data + 14),
                  field);
}

static void host_drain_completions(unsigned id)
{
    uint8_t *p = host.memory;
    unsigned head = host_index(HOST_CR_HEAD, id);
    unsigned tail = host_index(HOST_CR_TAIL, id);
    uint32_t offset = id ? HOST_CR1 + (id - 1) * 0x2000 : HOST_CR;

    if (head >= HOST_DEPTH || tail >= HOST_DEPTH) {
        return;
    }
    while (tail != head) {
        uint8_t *cd = p + (offset - HOST_BASE) + tail * 16;
        unsigned idx = lduw_le_p(cd + 4);
        unsigned len = lduw_le_p(cd + 6);

        qemu_log_mask(LOG_UNIMP, "n1-host: CR%u[%u] %08x %08x %08x %08x\n",
                      id, tail, ldl_le_p(cd), ldl_le_p(cd + 4),
                      ldl_le_p(cd + 8), ldl_le_p(cd + 12));
        tail = (tail + 1) % HOST_DEPTH;
        stw_le_p(p + HOST_CR_TAIL + id * 2, tail);
        if (!id) {
            unsigned expected = host.admin_completed % HOST_DEPTH;
            uint8_t *td = p + (HOST_TR - HOST_BASE) + expected * 16;

            if (host.admin_completed >= host.admin_count || idx != expected ||
                ldl_le_p(cd) != 0x401 || len != ldl_le_p(td) >> 8) {
                qemu_log_mask(LOG_UNIMP, "n1-host: ADMIN error slot=%u\n", idx);
                return;
            }
            host.admin_completed++;
        } else if (id >= 2 && idx < HOST_DEPTH && len >= 24 && len <= HOST_SLOT) {
            uint8_t *data = p + (host_rx_buffer(id, idx) - HOST_BASE);
            if (id == 4) {
                /* UMAC service 3 forwards captures with a 24-byte prefix
                 * (0x11a30c). Keep them separate from WCL replies. */
                qemu_log_mask(LOG_UNIMP, "n1-host: capture len=%u\n", len);
                if (host.capture_receiver) {
                    host.capture_receiver(data, len);
                }
                continue;
            }
            if (data[23] & 0x80) {
                log_event(id, data, len);
            } else {
                if (id == 2 && lduw_le_p(data + 18) == host.command_token) {
                    host.command_token = 0;
                }
                qemu_log_mask(LOG_UNIMP, "n1-host: response class=%u id=%u "
                              "seq=%u token=%u len=%u status=%#x\n",
                              data[22], lduw_le_p(data + 20), data[12],
                              lduw_le_p(data + 18), len, lduw_le_p(data + 14));
            }
            if (host.receiver) {
                host.receiver(data, len);
            }
        }
    }
}

/* WFTP and WFRP own these doors. Each data processor receives its
 * binding from UMAC via IPC type 3. Data doorbells never raise UMAC's
 * IRQ for command/service traffic. */
static void data_door(unsigned db, unsigned value)
{
    uint8_t le[2];

    stw_le_p(le, value);
    cpu_physical_memory_write(HOST_DOORBELL + 2 * db, le, sizeof(le));
    n1_datapath_door(db, value);
}

static bool data_post(unsigned id, const uint8_t *frame, unsigned len)
{
    unsigned head = host_index(HOST_TR_HEAD, id);
    unsigned next = (head + 1) % HOST_DEPTH;
    bool tx = id == 24;
    uint32_t base = tx ? HOST_TX_TR : HOST_RX_TR;
    uint32_t addr = (tx ? HOST_TX_PAYLOAD : HOST_RX_PAYLOAD) + head * HOST_SLOT;
    uint8_t *td;

    if (head >= HOST_DEPTH || host_index(HOST_TR_TAIL, id) >= HOST_DEPTH ||
        next == host_index(HOST_TR_TAIL, id)) {
        return false;
    }
    td = host.memory + (base - HOST_BASE) + head * 16;
    if (frame) {
        memcpy(host.memory + (addr - HOST_BASE), frame, len);
    }
    stl_le_p(td, len << 8);
    stq_le_p(td + 4, addr);
    stl_le_p(td + 12, head);
    stw_le_p(host.memory + HOST_TR_HEAD + id * 2, next);
    data_door(id, next);
    return true;
}

static void data_drain(unsigned id)
{
    bool tx = id == 76;
    unsigned head = host_index(HOST_CR_HEAD, id);
    unsigned tail = host_index(HOST_CR_TAIL, id);
    uint32_t base = tx ? HOST_TX_CR : HOST_RX_CR;
    unsigned tr = tx ? 24 : 12;

    if (head >= HOST_DEPTH || tail >= HOST_DEPTH) {
        return;
    }
    while (tail != head) {
        uint8_t *cd = host.memory + (base - HOST_BASE) + tail * 16;
        unsigned token = lduw_le_p(cd + 4);
        unsigned len = lduw_le_p(cd + 6);

        tail = (tail + 1) % HOST_DEPTH;
        stw_le_p(host.memory + HOST_CR_TAIL + 2 * id, tail);
        data_door(id + 64, tail);
        if (ldl_le_p(cd) != ((tr << 16) | 0x401) || token >= HOST_DEPTH ||
            len < 14 || len > 1514) {
            qemu_log_mask(LOG_UNIMP, "n1-host: data error CR%u token=%u\n",
                          id, token);
            continue;
        }
        if (!tx) {
            uint8_t *data = host.memory + (HOST_RX_PAYLOAD - HOST_BASE)
                            + token * HOST_SLOT;
            qemu_log_mask(LOG_UNIMP, "n1-host: ethernet RX token=%u bytes=%u "
                          "ethertype=%04x\n", token, len, lduw_be_p(data + 12));
            if (host.ethernet_receiver) {
                host.ethernet_receiver(data, len);
            }
        }
    }
}

/* Data processors are models. Their coherent CD publication notifies
 * the host after the write, independently of UMAC's real MSI DMA. */
void n1_host_data_notify(void)
{
    if (host.services && host.data) {
        qemu_bh_schedule(host.data_bh);
    }
}

static void host_data_event(void *opaque)
{
    data_drain(76);
    data_drain(12);
}

static void data_tick(void)
{
    n1_datapath_tx();
    /* Replenish only after draining the CDs. Leave one slot free so
     * equal head and tail always indicate an empty ring. */
    while (data_post(12, NULL, HOST_SLOT)) {
        /* One RX buffer per TD. */
    }
}

bool n1_host_data_ready(void)
{
    return host.data && host.services && n1_datapath_ready() &&
           host_index(HOST_TR_HEAD, 12) != host_index(HOST_TR_TAIL, 12);
}

bool n1_host_ethernet_tx(const uint8_t *frame, size_t len)
{
    if (!frame || len < 14 || len > 1514 || !n1_host_data_ready() ||
        !data_post(24, frame, len)) {
        return false;
    }
    qemu_log_mask(LOG_UNIMP, "n1-host: ethernet TX bytes=%zu ethertype=%04x\n",
                  len, lduw_be_p(frame + 12));
    return true;
}

/* The UMAC publishes CD and producer indices before issuing MSI.
 * Drain after the complete DMA list, never inside a device write.
 * Multiple writes before one bottom half may share a dispatch. */
static void host_msi(void *opaque)
{
    if (!host.timer) {
        return;
    }
    qemu_log_mask(LOG_UNIMP, "n1-host: MSI dispatch count=%u\n", host.msi_count);
    for (unsigned i = 0; i < ARRAY_SIZE(host.posted); i++) {
        host_drain_completions(i);
    }
}

static void host_tick(void *opaque)
{
    static const unsigned rings[] = {
        1, 1, 2, 2, 3, 3, 4, 4, 12, 12, 76, 24
    };
    static const unsigned cycle[] = { 24, 76, 12, 12, 12, 12, 76, 24 };
    unsigned count = host.data ? ARRAY_SIZE(rings) : 6;
    unsigned i;

    n1_datapath_poll();
    timer_mod(host.timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 10);
    if (host.admin_completed != host.admin_count) {
        return;
    }
    if (host.admin_count < count) {
        admin_ring(rings[host.admin_count], !(host.admin_count & 1), false);
        return;
    }
    if (host.reopen) {
        unsigned ix = host.admin_count - count;

        /* Test closure before posting data buffers. Retire each TR
         * before its CR and reopen each CR before the matching TR.
         * Avoid reuse of a slot until its own completion arrives. */
        if (ix < ARRAY_SIZE(cycle)) {
            bool close = ix < ARRAY_SIZE(cycle) / 2;

            admin_ring(cycle[ix], close ? (ix & 1) : !(ix & 1), close);
            return;
        }
        host.reopen = false;
        qemu_log_mask(LOG_UNIMP, "n1-host: data rings reopened admin=%u\n",
                      host.admin_completed);
    }
    /* Pre-post the response and indication buffers on TR2 and TR3.
     * A single outstanding descriptor per channel keeps doorbells and
     * indices in order and avoids reusing an unconsumed host buffer. */
    for (i = 2; i <= (host.data ? 4 : 3); i++) {
        if (host_index(HOST_CR_TAIL, i) == host.posted[i]) {
            post_td(i, host_rx_buffer(i, host.posted[i]), HOST_SLOT);
        }
    }
    if (!host.services && host.posted[2] && host.posted[3] &&
        (!host.data || host.posted[4])) {
        host.services = true;
        qemu_log_mask(LOG_UNIMP, "n1-host: services ready TR/CR=1,2,3\n");
    }
    if (host.services && host.data) {
        data_tick();
    }
    if (host.services && !host.command_count && getenv("N1_HOST_VERSION")) {
        uint8_t version[24] = { [12] = 1, [16] = 24, [18] = 1 };
        n1_host_command(version, sizeof(version));
    }
}

void n1_host_poll(void)
{
    uint32_t ctrl, state, stage, phy, flags;
    unsigned i;

    n1_datapath_poll();
    if (!host.memory || n1_host_attached()) {
        return;
    }
    ctrl = read_word(0x2001d540);
    if (ctrl < 0x20000000 || ctrl > 0x200fff90) {
        return;
    }
    stage = read_word(ctrl + 0x6c);
    if ((stage >> 24) != 0x64) {
        return;
    }
    phy = (read_word(0x20084ab4) >> 8) & 7;
    state = read_word(HOST_STATE_REG);
    flags = read_word(0x20039290);
    if (host.polls++ < 40) {
        qemu_log_mask(LOG_UNIMP, "n1-host: phase=%u phy=%x state=%u "
                      "flags=%x mask=%08x active=%08x pending=%08x "
                      "door=%08x MSI=%u\n", host.phase, phy, state, flags,
                      host.disabled[0], read_word(0x408998),
                      read_word(0x408988), host.latched[0], host.msi_count);
    }

    switch (host.phase) {
    case 0:
        /* The LMAC/scan cores publish AllSubBandsReady after IPC ready.
         * CPU 6,7,4 -> entity 0,1,2 (0x11ed04). Type 17 in all three
         * dispatch tables calls 0x122790 -> 0x112754 -> 0x170d64(2).
         * It is the firmware that allocates ACIPC slots and enables
         * control and power-management doorbells in response. */
        if ((stage & 0xff) != ((stage >> 16) & 0xff)) {
            return;
        }
        if (!getenv("N1_LMAC")) {
            /* Minimal boot-only profile without the two WFL and SCAN
             * peripherals. The full lab uses their band-setup replies. */
            static const unsigned cpus[] = { 6, 7, 4 };

            for (i = 0; i < ARRAY_SIZE(cpus); i++) {
                if (!((host.sent | phy) & (1u << i)) &&
                    n1_ipc_peer_send(cpus[i], 0x11)) {
                    host.sent |= 1u << i;
                }
            }
        }
        if (phy == 7) {
            host.phase = 1;
        }
        break;
    case 1:
        if (state == 0 && ring(HOST_CTRL, 1)) {
            host.phase = 2;
        }
        break;
    case 2:
        if (state == 1 && ring(HOST_CTRL, 2)) {
            host.phase = 3;
        }
        break;
    case 3:
        if (state == 2 && (flags & 0x22) == 0x22) {
            host.phase = 4;
            qemu_log_mask(LOG_UNIMP, "n1-host: attached state=2 "
                          "htm_flags=%#x MSI=%u producer=%u first_wqe=%u\n",
                          flags, host.msi_count, read_word(0x2003a668) & 0xffff,
                          read_word(0x20039294) & 0xff);
        }
        break;
    }
    if (n1_host_attached() &&
        (host.data || getenv("N1_HOST_SERVICES") || getenv("N1_HOST_VERSION"))) {
        host.timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, host_tick, NULL);
        host_tick(NULL);
    }
}

void n1_host_set_ethernet_receiver(void (*rx)(const uint8_t *, size_t))
{
    host.ethernet_receiver = rx;
}

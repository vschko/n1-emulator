/*
 * Apple N1 SCAN CPU4 IPC peer (UMAC channel 6).
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * UMAC discovers our local control/ring pairs via the pointer at
 * 0x45a08014. The buffers belong to the peer and GDMA writes new
 * messages before publishing the cursor. This model handles management
 * objects, band setup and power transitions. It supplies no scan results.
 */
#include "qemu/osdep.h"
#include "exec/cpu-common.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "n1-host.h"
#include "n1-scan.h"

#define SCAN_DESC 0x42630040u
#define SCAN_CPU 4
#define SCAN_MSG_SIZE 0x400

typedef struct ScanPort {
    uint32_t control;
    unsigned port;
    unsigned size;
} ScanPort;

static const ScanPort ports[] = {
    { 0x42632000u, 6, SCAN_MSG_SIZE },
    { 0x42632800u, 11, 0x100 },
};

static uint32_t get32(uint32_t addr)
{
    uint32_t v;

    cpu_physical_memory_read(addr, &v, 4);
    return le32_to_cpu(v);
}

static void put32(uint32_t addr, uint32_t value)
{
    uint32_t le = cpu_to_le32(value);

    cpu_physical_memory_write(addr, &le, 4);
}

void n1_scan_reset(void)
{
    for (unsigned i = 0; i < ARRAY_SIZE(ports); i++) {
        const ScanPort *q = &ports[i];
        uint32_t pair = SCAN_DESC + 12 + 12 * i;

        put32(q->control, 0);
        put32(q->control + 4, 0);
        put32(q->control + 8, q->size);
        put32(q->control + 12, q->size - 1);
        put32(pair, q->control);
        put32(pair + 4, q->control + 16);
    }
}

static bool scan_receive(const uint8_t *msg, unsigned len)
{
    uint32_t header = ldl_le_p(msg + 4);
    const uint8_t *data = msg + 8;
    unsigned schedule = msg[3] >> 4;

    qemu_log_mask(LOG_UNIMP, "n1-scan: type=%#x len=%u schedule=%u"
                  " header=%08x data=%08x\n", msg[0], len, schedule,
                  header, len >= 4 ? ldl_le_p(data) : 0);
    /* CPU4 is entity 2 at 0x11ed04. Publish AllSubBandsReady to
     * 0x122790 only after receiving UMAC's band setup on this lane. */
    if (msg[0] == 0xe && schedule == 0 && len == 32) {
        return n1_ipc_peer_send(SCAN_CPU, 0x11);
    }
    /* The SCAN lane participates in the same power transition as
     * both WFL cores. Its request has no band-specific payload. */
    if (msg[0] == 0x16 && schedule == 1 && !len &&
        ((header >> 10) & 0xff) == 2) {
        return n1_ipc_peer_send_msg(SCAN_CPU, 0x22, header, NULL, 0);
    }
    if (!msg[0] && schedule == 1 && len >= 4) {
        /* MOP_HandleResponseEvent compares the version at +0xa with
         * the current transaction. MO 0 is the interface descriptor,
         * MO 1 is the link descriptor including the link credit delta. */
        unsigned words = (header >> 10) & 0xff;
        uint8_t response[8] = { 0 };

        if (data[0] > 2 || (words != 3 && words != 4)) {
            return false;
        }
        memcpy(response, data, 4);
        return n1_ipc_peer_send_msg(SCAN_CPU, 0, header,
                                    response, words * 4 - 8);
    }
    return true;
}

void n1_scan_poll(void)
{
    uint32_t head = get32(0x2001d570);
    uint32_t table;

    if (head < 0x20000000 || head > 0x200ffffc) {
        return;
    }
    table = get32(head);
    if (table < 0x20000000 || table > 0x20100000 - 24 * 0x24) {
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(ports); i++) {
        const ScanPort *q = &ports[i];
        uint32_t ring = q->control + 16;
        uint32_t descriptor = table + q->port * 0x24;
        uint32_t sender = get32(descriptor);
        uint32_t wr = get32(q->control);
        uint32_t rd = get32(q->control + 4);
        uint32_t initial = rd;

        if (rd == wr || wr - rd > q->size ||
            sender < 0x20000000 || sender > 0x200ffff0 ||
            get32(descriptor + 4) != q->control ||
            get32(descriptor + 8) != ring || get32(sender + 8) != q->size) {
            continue;
        }
        while (wr - rd >= 8) {
            uint8_t data[SCAN_MSG_SIZE];
            unsigned offset = rd & (q->size - 1);
            unsigned first = MIN(q->size - offset, wr - rd);
            unsigned len, n;

            cpu_physical_memory_read(ring + offset, data, first);
            if (first < wr - rd) {
                cpu_physical_memory_read(ring, data + first, wr - rd - first);
            }
            len = lduw_le_p(data + 2) & 0xfff;
            n = 8 + ROUND_UP(len, 4);
            if (n > wr - rd || !scan_receive(data, len)) {
                break;
            }
            rd += n;
        }
        if (rd != initial) {
            put32(q->control + 4, rd);
            put32(sender + 4, rd);
            n1_ipc_peer_credit(SCAN_CPU);
        }
    }
}

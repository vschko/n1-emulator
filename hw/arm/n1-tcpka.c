/*
 * N1 lab TCP keepalive fixture for the local AP, 24B5099f.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "exec/cpu-common.h"
#include "n1-tcpka.h"

enum {
    KA_FILTER = 0x17f,
    KA_LENGTH = 0x47,
    KA_PORT = 43120,
    KA_PEER_PORT = 12345,
};

/* This single synthetic connection exists only on the virtual medium.
 * No sockets, host TCP state, or external addressing are involved. */
static const uint8_t local_ip[4] = { 192, 0, 2, 2 };
static const uint8_t peer_ip[4] = { 192, 0, 2, 1 };

size_t n1_tcpka_request(uint8_t *body, size_t cap, const uint8_t *local_mac,
                        const uint8_t *peer_mac)
{
    uint8_t *p;

    if (!body || cap < 7 + KA_LENGTH || !local_mac || !peer_mac) {
        return 0;
    }
    /* SysCmdSetHostPowerState → 0x1644d0 → TcpKaConnConfig (0x5a5f28).
     * Timers and ports are little endian, IP and MAC are octet strings. */
    memset(body, 0, 7 + KA_LENGTH);
    stw_le_p(body + 3, KA_FILTER);
    stw_le_p(body + 5, KA_LENGTH);
    p = body + 7;
    stl_le_p(p, 1500);
    stl_le_p(p + 4, 1000);
    stl_le_p(p + 8, 1000);
    stl_le_p(p + 12, 0x112234);
    stl_le_p(p + 16, 0x556678);
    stw_le_p(p + 20, 0x0800);
    stw_le_p(p + 22, KA_PORT);
    stw_le_p(p + 24, KA_PEER_PORT);
    memcpy(p + 0x1a, local_ip, 4);
    memcpy(p + 0x2a, peer_ip, 4);
    memcpy(p + 0x3a, local_mac, 6);
    memcpy(p + 0x40, peer_mac, 6);
    p[0x46] = 3;
    return 7 + KA_LENGTH;
}

bool n1_tcpka_rx(const uint8_t *ip, size_t len)
{
    uint32_t enabled;

    if (!ip || len < 40 || ip[0] != 0x45 || ip[9] != 6 ||
        lduw_be_p(ip + 2) != 40 || (lduw_be_p(ip + 6) & 0xbfff) ||
        memcmp(ip + 12, peer_ip, 4) || memcmp(ip + 16, local_ip, 4) ||
        lduw_be_p(ip + 20) != KA_PEER_PORT ||
        lduw_be_p(ip + 22) != KA_PORT || ip[32] != 0x50 || ip[33] != 0x10) {
        return false;
    }
    /* RXC enables TCP rule 0 after the two base classifiers (0x5a95a2,
     * 0x5a9652). UMAC itself checks the sequence and ACK numbers. */
    cpu_physical_memory_read(0x42ecc108, &enabled, sizeof(enabled));
    return (le32_to_cpu(enabled) & 4) != 0;
}

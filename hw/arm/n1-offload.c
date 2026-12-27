/*
 * WCL station host, IPv4 offload configuration for 24B5099f.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "n1-host.h"
#include "n1-tcpka.h"
#include "n1-offload.h"

/* The host publishes uncompressed DNS records to a private IOVA.
 * rxc_fetch_host_data_callback uses the length and address from the
 * 0x181 TLV for a GDMA fetch. Only firmware processes the resulting
 * __BONJOU contents, derives the A record and builds its replies. */
#define MDNS_IOVA 0x80080000u

static size_t mdns_records(void)
{
    static const uint8_t owner[] = "\002N1\003_n1\004_udp\005local";
    static const uint8_t hostname[] = "\002n1\005local";
    size_t records_len = sizeof(owner) + 16 + sizeof(hostname);
    size_t size = 6 + records_len;
    uint8_t *table = n1_host_buffer(MDNS_IOVA, size);
    uint8_t *rr;

    if (!table) {
        return 0;
    }
    /* bonjour_parse_resource_records (0x5a57fc) reads the count,
     * payload length and absolute 16-bit offsets in little endian.
     * DNS labels and RDATA follow in network order. */
    stw_le_p(table, 1);
    stw_le_p(table + 2, records_len);
    stw_le_p(table + 4, 6);
    memcpy(table + 6, owner, sizeof(owner));
    rr = table + 6 + sizeof(owner);
    stw_be_p(rr, 33);  /* SRV */
    stw_be_p(rr + 2, 1);
    stl_be_p(rr + 4, 120);
    stw_be_p(rr + 8, 6 + sizeof(hostname));
    stl_be_p(rr + 10, 0); /* priority and weight */
    stw_be_p(rr + 14, 12345);
    memcpy(rr + 16, hostname, sizeof(hostname));
    return size;
}

size_t n1_offload_power_request(uint8_t *body, size_t cap, unsigned features,
                                const uint8_t *local, const uint8_t *peer)
{
    /* SYS_HOST_POWER has three fixed bytes before its TLVs. */
    size_t used = 3;

    if (cap < 3 + 75 + 10 + 21) {
        return 0;
    }
    memset(body, 0, cap);
    if (features & N1_TCPKA) {
        used = n1_tcpka_request(body, cap, local, peer);
        if (!used) {
            return 0;
        }
    }
    if (features & N1_ARP) {
        stw_le_p(body + used, 0x117);
        stw_le_p(body + used + 2, 1);
        body[used + 4] = 1;
        used += 5;
    }
    if (features & N1_ECHO) {
        stw_le_p(body + used, 0x16a);
        stw_le_p(body + used + 2, 1);
        body[used + 4] = 1;
        used += 5;
    }
    if (features & N1_MDNS) {
        size_t len = mdns_records();

        if (!len) {
            return 0;
        }
        stw_le_p(body + used, 0x181);
        stw_le_p(body + used + 2, 17);
        stl_le_p(body + used + 5, 60000);
        stl_le_p(body + used + 9, len);
        stq_le_p(body + used + 13, MDNS_IOVA);
        used += 21;
    }
    qemu_log_mask(LOG_UNIMP, "n1-offload: request flags=%#x bytes=%zu\n",
                  features, used);
    return used;
}

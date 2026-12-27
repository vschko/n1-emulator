/*
 * N1 SoftAP host-side IPv4 endpoint, iPhone18,4 24B5099f.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "n1-host.h"
#include "n1-softap.h"
#include "n1-ap-offload.h"

static N1APHost ap = {
    .ip = { 192, 0, 2, 1 },
    .client_ip = { 192, 0, 2, 2 },
};

uint16_t n1_ap_checksum(const uint8_t *p, size_t len)
{
    uint32_t sum = 0;

    for (; len > 1; p += 2, len -= 2) {
        sum += lduw_be_p(p);
    }
    if (len) {
        sum += *p << 8;
    }
    while (sum >> 16) {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    return ~sum;
}

/* The SoftAP host serves the peer on its own ACIPC Ethernet interface.
 * No 802.11 packets or control events are created by this endpoint. */
static void ap_ethernet_receive(const uint8_t *frame, size_t len)
{
    static const uint8_t broadcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint8_t reply[1514] = { 0 };
    uint8_t *body = reply + 14;
    const uint8_t *in;
    const char *kind;
    size_t size;
    uint16_t proto;
    bool sent;

    if (len < 42 || len > sizeof(reply) || memcmp(frame + 6, ap.client, 6) ||
        !n1_host_ap_link(ap.mac, ap.client)) {
        return;
    }
    proto = lduw_be_p(frame + 12);
    in = frame + 14;
    if ((proto == 0x0806 && lduw_be_p(in + 6) == 2) ||
        (proto == 0x0800 && (in[9] != 1 || in[20] != 8))) {
        n1_ap_offload_receive(frame, len);
        return;
    }
    memcpy(reply, ap.client, 6);
    memcpy(reply + 6, ap.mac, 6);
    stw_be_p(reply + 12, proto);
    if (proto == 0x0806) {
        if ((memcmp(frame, broadcast, 6) && memcmp(frame, ap.mac, 6)) ||
            ldl_be_p(in) != 0x00010800 || ldl_be_p(in + 4) != 0x06040001 ||
            memcmp(in + 8, ap.client, 6) || memcmp(in + 14, ap.client_ip, 4) ||
            memcmp(in + 24, ap.ip, 4)) {
            return;
        }
        memcpy(body, in, 6);
        stw_be_p(body + 6, 2);
        memcpy(body + 8, ap.mac, 6);
        memcpy(body + 14, ap.ip, 4);
        memcpy(body + 18, in + 8, 10);
        kind = "ARP";
        size = 60;
    } else if (proto == 0x0800) {
        uint16_t ip_len = lduw_be_p(in + 2);

        if (memcmp(frame, ap.mac, 6) || in[0] != 0x45 || in[9] != 1 ||
            ip_len < 28 || ip_len > len - 14 || (lduw_be_p(in + 6) & 0xbfff) ||
            memcmp(in + 12, ap.client_ip, 4) || memcmp(in + 16, ap.ip, 4) ||
            n1_ap_checksum(in, 20) || lduw_be_p(in + 20) != 0x0800 ||
            n1_ap_checksum(in + 20, ip_len - 20)) {
            return;
        }
        memcpy(body, in, ip_len);
        body[8] = 64;
        memcpy(body + 12, ap.ip, 4);
        memcpy(body + 16, ap.client_ip, 4);
        stw_be_p(body + 10, 0);
        stw_be_p(body + 10, n1_ap_checksum(body, 20));
        body[20] = 0;
        stw_be_p(body + 22, 0);
        stw_be_p(body + 22, n1_ap_checksum(body + 20, ip_len - 20));
        kind = "ICMP";
        size = 14 + ip_len;
    } else {
        return;
    }
    sent = n1_host_ethernet_tx(reply, size);
    qemu_log_mask(LOG_UNIMP, "n1-sap: %s reply %s bytes=%zu\n", kind,
                  sent ? "submitted" : "failed", size);
    if (sent && proto == 0x0800) {
        n1_ap_offload_after_ping(lduw_be_p(in + 26));
    }
}

void n1_softap_init(const uint8_t *mac, const uint8_t *client)
{
    memcpy(ap.mac, mac, 6);
    memcpy(ap.client, client, 6);
    n1_ap_offload_init(&ap);
    n1_host_set_ethernet_receiver(ap_ethernet_receive);
}

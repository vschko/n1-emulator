/*
 * The AP's virtual ACIPC host exercises the associated station's
 * offloads. The only input and output are Ethernet frames.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "n1-ap-offload.h"
#include "n1-host.h"
#include "n1-offload.h"

static const uint8_t mdns_mac[6] = { 1, 0, 0x5e, 0, 0, 0xfb };
static const uint8_t mdns_ip[4] = { 224, 0, 0, 251 };
static const uint8_t service[] = "\002N1\003_n1\004_udp\005local";
static const uint8_t hostname[] = "\002n1\005local";

static struct {
    const N1APHost *ap;
    QEMUTimer *timer;
    int64_t start;
    unsigned requested, after, sent, verified;
    uint8_t echo[36]; /* identifier, sequence and 32-byte challenge */
} test;

static const struct {
    unsigned feature;
    const char *name;
    unsigned delay_ms;
} probes[] = {
    { N1_ECHO, "icmp", 1750 },
    { N1_ARP, "arp", 2500 },
    { N1_MDNS, "mdns", 3250 },
};

static unsigned option(const char *name, unsigned fallback, unsigned min,
                       unsigned max)
{
    const char *value = getenv(name);
    char *end;
    unsigned long n;

    if (!value) {
        return fallback;
    }
    n = strtoul(value, &end, 0);
    if (end == value || *end || n < min || n > max) {
        error_report("%s must be in %u..%u", name, min, max);
        exit(EXIT_FAILURE);
    }
    return n;
}

static uint16_t transport_sum(const uint8_t *ip, size_t len)
{
    uint8_t buf[12 + 1480];

    assert(len <= 1480);
    memcpy(buf, ip + 12, 8);
    buf[8] = 0;
    buf[9] = ip[9];
    stw_be_p(buf + 10, len);
    memcpy(buf + 12, ip + 20, len);
    return n1_ap_checksum(buf, 12 + len);
}

static void ethernet(uint8_t *frame, const uint8_t *dest, unsigned proto)
{
    memcpy(frame, dest, 6);
    memcpy(frame + 6, test.ap->mac, 6);
    stw_be_p(frame + 12, proto);
}

/* All builders start with a zeroed buffer. */
static void ipv4(uint8_t *frame, unsigned proto, unsigned size)
{
    uint8_t *ip = frame + 14;
    bool group = proto == 17;

    ethernet(frame, group ? mdns_mac : test.ap->client, 0x0800);
    ip[0] = 0x45;
    stw_be_p(ip + 2, 20 + size);
    ip[8] = group ? 255 : 64;
    ip[9] = proto;
    memcpy(ip + 12, test.ap->ip, 4);
    memcpy(ip + 16, group ? mdns_ip : test.ap->client_ip, 4);
    stw_be_p(ip + 10, n1_ap_checksum(ip, 20));
}

static size_t request(unsigned feature, uint8_t *frame)
{
    uint8_t *data = frame + 34;

    if (feature == N1_ARP) {
        uint8_t *arp = frame + 14;

        memset(frame, 0xff, 6);
        memcpy(frame + 6, test.ap->mac, 6);
        stw_be_p(frame + 12, 0x0806);
        stl_be_p(arp, 0x00010800);
        stl_be_p(arp + 4, 0x06040001);
        memcpy(arp + 8, test.ap->mac, 6);
        memcpy(arp + 14, test.ap->ip, 4);
        memcpy(arp + 24, test.ap->client_ip, 4);
        return 60;
    }
    if (feature == N1_ECHO) {
        ipv4(frame, 1, 40);
        data[0] = 8;
        memcpy(data + 4, test.echo, sizeof(test.echo));
        stw_be_p(data + 2, n1_ap_checksum(data, 40));
        return 74;
    }

    /* A DNS SRV question for N1._n1._udp.local. */
    unsigned n = 8 + 12 + sizeof(service) + 4;
    uint16_t sum;

    ipv4(frame, 17, n);
    stw_be_p(data, 5353);
    stw_be_p(data + 2, 5353);
    stw_be_p(data + 4, n);
    stw_be_p(data + 12, 1); /* QDCOUNT */
    memcpy(data + 20, service, sizeof(service));
    stw_be_p(data + n - 4, 33);
    stw_be_p(data + n - 2, 1);
    sum = transport_sum(frame + 14, n);
    stw_be_p(data + 6, sum ? sum : 0xffff);
    return 34 + n;
}

static void send_probes(void *opaque)
{
    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);

    for (unsigned i = 0; i < ARRAY_SIZE(probes); i++) {
        unsigned feature = probes[i].feature;
        int64_t due = test.start + probes[i].delay_ms;
        uint8_t frame[128] = { 0 };
        size_t len;

        if (!(test.requested & feature) || (test.sent & feature)) {
            continue;
        }
        if (now < due) {
            timer_mod(test.timer, due);
            return;
        }
        len = request(feature, frame);
        if (!n1_host_ap_link(test.ap->mac, test.ap->client) ||
            !n1_host_ethernet_tx(frame, len)) {
            qemu_log_mask(LOG_UNIMP, "n1-ap-offload: %s failed\n",
                          probes[i].name);
            return;
        }
        test.sent |= feature;
        qemu_log_mask(LOG_UNIMP, "n1-ap-offload: %s sent\n", probes[i].name);
    }
}

void n1_ap_offload_init(const N1APHost *ap)
{
    test.ap = ap;
    test.requested = option("N1_AP_OFFLOADS", 0, 0, 15);
    if (test.requested) {
        test.after = option("N1_AP_CHALLENGE_AFTER", 3, 1, 256);
        test.timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, send_probes, NULL);
    }
}

void n1_ap_offload_after_ping(uint16_t sequence)
{
    if (!test.requested || test.start || sequence != test.after) {
        return;
    }
    test.start = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);
    stw_be_p(test.echo, g_random_int_range(1, 65536));
    stw_be_p(test.echo + 2, 1);
    for (unsigned i = 4; i < sizeof(test.echo); i += 4) {
        stl_be_p(test.echo + i, g_random_int());
    }
    send_probes(NULL);
}

static bool dns_record(const uint8_t **pos, const uint8_t *end,
                       const uint8_t *name, size_t n, unsigned type,
                       const uint8_t *value, size_t size)
{
    const uint8_t *p = *pos;

    if ((size_t)(end - p) < n + 10 + size || memcmp(p, name, n)) {
        return false;
    }
    p += n;
    if (lduw_be_p(p) != type || (lduw_be_p(p + 2) & 0x7fff) != 1 ||
        !ldl_be_p(p + 4) || lduw_be_p(p + 8) != size ||
        memcmp(p + 10, value, size)) {
        return false;
    }
    *pos = p + 10 + size;
    return true;
}

/* Require the full answer and both additional addresses. Firmware
 * also announces a single SRV record when the offload is configured. */
static bool mdns_answer(const uint8_t *ip, size_t n)
{
    static const uint8_t txt[1];
    static const uint8_t srv[] = "\0\0\0\0\x30\x39\002n1\005local";
    static const uint8_t ipv6[16] = { 0x20, 1, 0xd, 0xb8, [15] = 2 };
    const uint8_t *udp = ip + 20;
    const uint8_t *dns = udp + 8;
    const uint8_t *pos = dns + 12;
    const uint8_t *end = udp + n;

    if (n < 20 || ip[8] != 255 || lduw_be_p(udp) != 5353 ||
        lduw_be_p(udp + 2) != 5353 || lduw_be_p(udp + 4) != n ||
        (lduw_be_p(udp + 6) && transport_sum(ip, n)) ||
        (lduw_be_p(dns + 2) & 0x800f) != 0x8000 ||
        ldl_be_p(dns + 4) != 2 || ldl_be_p(dns + 8) != 2) {
        return false;
    }
    return dns_record(&pos, end, service, sizeof(service), 16, txt, 1) &&
        dns_record(&pos, end, service, sizeof(service), 33, srv, sizeof(srv)) &&
        dns_record(&pos, end, hostname, sizeof(hostname), 28, ipv6, 16) &&
        dns_record(&pos, end, hostname, sizeof(hostname), 1,
                   test.ap->client_ip, 4) && pos == end;
}

static void tcp_ack(const uint8_t *ip, size_t n)
{
    const uint8_t *probe = ip + 20;
    uint8_t frame[54] = { 0 };
    uint8_t *tcp = frame + 34;

    /* The virtual connection is configured by n1_tcpka_request.
     * SND.NXT-1 is the station's probe, not a byte of new data. */
    if (n != 20 || transport_sum(ip, n) || lduw_be_p(probe) != 43120 ||
        lduw_be_p(probe + 2) != 12345 || ldl_be_p(probe + 4) != 0x112233 ||
        ldl_be_p(probe + 8) != 0x556678 || lduw_be_p(probe + 12) != 0x5010) {
        return;
    }
    ipv4(frame, 6, 20);
    stw_be_p(tcp, lduw_be_p(probe + 2));
    stw_be_p(tcp + 2, lduw_be_p(probe));
    stl_be_p(tcp + 4, ldl_be_p(probe + 8));
    stl_be_p(tcp + 8, ldl_be_p(probe + 4) + 1);
    stw_be_p(tcp + 12, 0x5010);
    stw_be_p(tcp + 14, 256);
    stw_be_p(tcp + 16, transport_sum(frame + 14, 20));
    if (n1_host_ethernet_tx(frame, sizeof(frame))) {
        qemu_log_mask(LOG_UNIMP,
                      "n1-ap-offload: tcpka verified and ACK submitted\n");
    }
}

void n1_ap_offload_receive(const uint8_t *frame, size_t len)
{
    const uint8_t *p = frame + 14;
    const N1APHost *ap = test.ap;
    unsigned pending = test.sent & ~test.verified;
    const char *name = NULL;
    unsigned n;

    /* Caller already checked the active client link, source MAC and
     * minimum Ethernet frame length of 42 bytes. */
    if (!test.start) {
        return;
    }
    if (lduw_be_p(frame + 12) == 0x0806) {
        if ((pending & N1_ARP) && !memcmp(frame, ap->mac, 6) &&
            ldl_be_p(p) == 0x00010800 && ldl_be_p(p + 4) == 0x06040002 &&
            !memcmp(p + 8, ap->client, 6) && !memcmp(p + 14, ap->client_ip, 4) &&
            !memcmp(p + 18, ap->mac, 6) && !memcmp(p + 24, ap->ip, 4)) {
            test.verified |= N1_ARP;
            name = "arp";
        }
    } else if (lduw_be_p(frame + 12) == 0x0800 && p[0] == 0x45 && p[8] &&
               !(lduw_be_p(p + 6) & 0xbfff) &&
               !memcmp(p + 12, ap->client_ip, 4) && !n1_ap_checksum(p, 20)) {
        n = lduw_be_p(p + 2);
        if (n < 28 || n > len - 14) {
            return;
        }
        n -= 20;
        bool local = !memcmp(frame, ap->mac, 6) && !memcmp(p + 16, ap->ip, 4);

        if (local && (test.requested & N1_TCPKA) && p[9] == 6) {
            tcp_ack(p, n);
        } else if (local && (pending & N1_ECHO) && p[9] == 1 && n == 40 &&
                   !lduw_be_p(p + 20) && !n1_ap_checksum(p + 20, n) &&
                   !memcmp(p + 24, test.echo, sizeof(test.echo))) {
            test.verified |= N1_ECHO;
            name = "icmp";
        } else if ((pending & N1_MDNS) && p[9] == 17 &&
                   (local || (!memcmp(frame, mdns_mac, 6) &&
                              !memcmp(p + 16, mdns_ip, 4))) &&
                   mdns_answer(p, n)) {
            test.verified |= N1_MDNS;
            name = "mdns";
        }
    }
    if (name) {
        qemu_log_mask(LOG_UNIMP, "n1-ap-offload: %s verified\n", name);
    }
}

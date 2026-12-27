/*
 * N1 station and SoftAP host driver, ACIPC service 0. Commands and responses
 * travel through host DMA buffers. No direct firmware state access.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "n1-host.h"
#include "n1-sta.h"
#include "n1-stats.h"
#include "n1-offload.h"
#include "n1-pno.h"
#include "n1-softap.h"
#include "n1-wcl.h"
#include "n1-power.h"

typedef enum StaStep {
    STA_OFF,
    STA_CFG,
    STA_UP,
    STA_COUNTRY_SET,
    STA_COUNTRY_GET,
    STA_PNO_PROFILE,
    STA_PNO_START,
    STA_PNO_REARM,
    STA_PNO_WAIT,
    STA_PNO_STOP,
    STA_PNO_END,
    STA_ENABLE_SCAN,
    STA_START_SCAN,
    STA_SCANNING,
    STA_STATS,
    STA_DISCONNECT,
    STA_WAIT_DOWN,
    STA_CONFIGURED,
    STA_CONNECT_REPLIED,
    STA_LINK,
    STA_WAIT_ARP,
    STA_ECHO,
    STA_WAIT_ECHO,
    STA_DONE,
    STA_CONFIGURE_IP,
    STA_ARM_OFFLOAD,
    STA_WAIT_GUEST,
    STA_WAKE,
    STA_STOP_SCAN,
    STA_DOWN,
    AP_UP,
    AP_LINK,
    STA_FAILED
} StaStep;

static const uint8_t sta_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const uint8_t ap_ip[4] = {192, 0, 2, 1};
static const uint8_t sta_ip[4] = {192, 0, 2, 2};

static struct {
    StaStep step;
    bool ap;
    unsigned offloads;
    bool disconnected;
    unsigned cycle, rejoins, scan_attempt;
    bool stop, auto_reconnect, scan, stats, power, resumed, connect_event;
    N1Wcl wcl;
    N1Survey survey;
    N1Bss bss;
    const char *target, *country;
    bool pno, pno_stopped;
    uint16_t echo_id;
    uint16_t echo_seq;
    uint16_t echo_count;
    uint8_t payload[32];
    uint8_t peer[6];
    int64_t deadline_ms;
    unsigned attempts;
} sta;

static void new_echo_sequence(void)
{
    sta.echo_id = g_random_int_range(1, 65536);
    sta.echo_seq = 1;
    for (unsigned i = 0; i < sizeof(sta.payload); i += 4) {
        stl_be_p(sta.payload + i, g_random_int());
    }
}

/* All IP traffic stays in the private host DMA aperture and the virtual
 * medium. There is no connection to the system's IP stack. */
static uint16_t net_sum(const uint8_t *p, size_t len)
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

static bool send_arp(void)
{
    uint8_t frame[60] = { 0 };
    uint8_t *arp = frame + 14;

    memset(frame, 0xff, 6);
    memcpy(frame + 6, sta_mac, 6);
    stw_be_p(frame + 12, 0x0806);
    stw_be_p(arp, 1);
    stw_be_p(arp + 2, 0x0800);
    arp[4] = 6;
    arp[5] = 4;
    stw_be_p(arp + 6, 1);
    memcpy(arp + 8, sta_mac, 6);
    memcpy(arp + 14, sta_ip, 4);
    memcpy(arp + 24, ap_ip, 4);
    return n1_host_ethernet_tx(frame, sizeof(frame));
}

static bool send_echo(void)
{
    uint8_t frame[14 + 20 + 8 + sizeof(sta.payload)] = { 0 };
    uint8_t *ip = frame + 14;
    uint8_t *icmp = ip + 20;

    memcpy(frame, sta.peer, 6);
    memcpy(frame + 6, sta_mac, 6);
    stw_be_p(frame + 12, 0x0800);
    ip[0] = 0x45;
    stw_be_p(ip + 2, sizeof(frame) - 14);
    stw_be_p(ip + 4, sta.echo_seq);
    ip[8] = 64;
    ip[9] = 1;
    memcpy(ip + 12, sta_ip, 4);
    memcpy(ip + 16, ap_ip, 4);
    stw_be_p(ip + 10, net_sum(ip, 20));
    icmp[0] = 8;
    stw_be_p(icmp + 4, sta.echo_id);
    stw_be_p(icmp + 6, sta.echo_seq);
    memcpy(icmp + 8, sta.payload, sizeof(sta.payload));
    stw_be_p(icmp + 2, net_sum(icmp, sizeof(frame) - 34));
    return n1_host_ethernet_tx(frame, sizeof(frame));
}

static void sta_ethernet_receive(const uint8_t *frame, size_t len)
{
    const uint8_t *p;

    if (len < 42 || memcmp(frame, sta_mac, 6) ||
        memcmp(frame + 6, sta.bss.mac, 6)) {
        return;
    }
    p = frame + 14;
    if (sta.step == STA_WAIT_ARP && lduw_be_p(frame + 12) == 0x0806 &&
        ldl_be_p(p) == 0x00010800 && ldl_be_p(p + 4) == 0x06040002 &&
        !memcmp(p + 8, frame + 6, 6) && !memcmp(p + 14, ap_ip, 4) &&
        !memcmp(p + 18, sta_mac, 6) && !memcmp(p + 24, sta_ip, 4)) {
        memcpy(sta.peer, p + 8, 6);
        sta.step = STA_ECHO;
        sta.attempts = 0;
        qemu_log_mask(LOG_UNIMP, "n1-sta: ARP resolved 192.0.2.1\n");
    } else if (sta.step == STA_WAIT_ECHO && lduw_be_p(frame + 12) == 0x0800 &&
               len >= 42 + sizeof(sta.payload) && p[0] == 0x45 && p[9] == 1 &&
               lduw_be_p(p + 2) == 28 + sizeof(sta.payload) &&
               !(lduw_be_p(p + 6) & 0xbfff) && !net_sum(p, 20) &&
               !memcmp(p + 12, ap_ip, 4) && !memcmp(p + 16, sta_ip, 4) &&
               !lduw_be_p(p + 20) && !net_sum(p + 20, 8 + sizeof(sta.payload)) &&
               lduw_be_p(p + 24) == sta.echo_id &&
               lduw_be_p(p + 26) == sta.echo_seq &&
               !memcmp(p + 28, sta.payload, sizeof(sta.payload))) {
        qemu_log_mask(LOG_UNIMP, "n1-sta: ICMP echo verified id=%u seq=%u\n",
                      sta.echo_id, sta.echo_seq);
        sta.attempts = 0;
        if (sta.resumed) {
            qemu_log_mask(LOG_UNIMP, "n1-power: host ping after wake verified\n");
            sta.step = STA_DONE;
        } else if (sta.echo_count && sta.echo_seq == sta.echo_count) {
            if (sta.stats) {
                sta.step = STA_STATS;
            } else if (sta.offloads && sta.cycle == sta.rejoins && !sta.stop) {
                sta.step = STA_CONFIGURE_IP;
            } else {
                sta.step = STA_DONE;
            }
        } else {
            if (!++sta.echo_seq) {
                new_echo_sequence();
            }
            sta.step = STA_ECHO;
        }
    }
}

static void sta_ping(void)
{
    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);

    if (!n1_host_data_ready()) {
        return;
    }
    if (sta.step == STA_WAIT_ARP || sta.step == STA_WAIT_ECHO) {
        if (now < sta.deadline_ms) {
            return;
        }
        if (sta.attempts >= 3) {
            qemu_log_mask(LOG_UNIMP, "n1-sta: %s timed out\n",
                          sta.step == STA_WAIT_ARP ? "ARP" : "ICMP");
            sta.step = STA_FAILED;
            return;
        }
        sta.step = sta.step == STA_WAIT_ARP ? STA_LINK : STA_ECHO;
    }
    if (sta.step == STA_LINK && send_arp()) {
        sta.step = STA_WAIT_ARP;
    } else if (sta.step == STA_ECHO && send_echo()) {
        sta.step = STA_WAIT_ECHO;
    } else {
        return;
    }
    sta.attempts++;
    sta.deadline_ms = now + 2000;
    qemu_log_mask(LOG_UNIMP, "n1-sta: %s submitted attempt=%u\n",
                  sta.step == STA_WAIT_ARP ? "ARP" : "ICMP", sta.attempts);
}

static void sta_capture(const uint8_t *packet, size_t len)
{
    if (sta.step == STA_START_SCAN || sta.step == STA_SCANNING) {
        n1_wcl_capture(&sta.survey, packet, len);
    }
}

static void sta_fail(const char *what)
{
    qemu_log_mask(LOG_UNIMP, "n1-wcl: failed %s step=%u cmd=%#x token=%u\n",
                  what, sta.step, sta.wcl.command, sta.wcl.token);
    sta.step = STA_FAILED;
}

static StaStep station_survey(void)
{
    return sta.pno ? STA_PNO_PROFILE : STA_START_SCAN;
}

static void station_reconnect(void)
{
    sta.cycle++;
    sta.attempts = 0;
    sta.disconnected = false;
    sta.connect_event = false;
    sta.scan_attempt = 0;
    memset(sta.peer, 0, sizeof(sta.peer));
    new_echo_sequence();
    if (sta.scan) {
        memset(&sta.bss, 0, sizeof(sta.bss));
    }
    sta.step = sta.scan ? station_survey() : STA_CONFIGURED;
}

static void sta_event(uint32_t code, uint16_t token, uint16_t status,
                      const uint8_t *packet, size_t len)
{
    if (sta.ap) {
        return;
    }
    switch (code) {
    case 0x80000030: /* per-channel completion */
        if (sta.step == STA_SCANNING && len >= 36) {
            int idx = n1_channel_index(packet[24]);

            if (idx < 0) {
                break;
            }
            sta.survey.seen_channels |= 1u << idx;
            qemu_log_mask(LOG_UNIMP, "n1-wcl: dwell id=%u channel=%u\n",
                          sta.survey.request, packet[24]);
        }
        break;
    case 0x8000001a:
        if (sta.step == STA_PNO_WAIT && !status &&
            n1_pno_result(&sta.bss, sta.target, packet, len)) {
            sta.step = STA_PNO_STOP;
        }
        break;
    case 0x80000005:
        if (token == sta.wcl.token && sta.wcl.command == SCAN_CANCEL &&
            (sta.step == STA_PNO_STOP || sta.step == STA_PNO_END)) {
            if (status || len != 33 || packet[24] != 1 || packet[32] != 2) {
                sta_fail("PNO cancel");
            } else {
                sta.pno_stopped = true;
            }
            break;
        }
        if (token == sta.wcl.token && sta.wcl.command == SCAN_START &&
            (sta.step == STA_SCANNING || sta.step == STA_START_SCAN)) {
            if (status || len < 33 || packet[32] != sta.survey.request) {
                sta_fail("scan completion");
            } else {
                sta.survey.complete = true;
                qemu_log_mask(LOG_UNIMP, "n1-wcl: scan complete id=%u"
                              " channels=%#x networks=%u\n", packet[32],
                              sta.survey.seen_channels, sta.survey.found);
            }
        }
        break;
    case 0x80000000:
        if (sta.wcl.command == CM_CONNECT && token == sta.wcl.token) {
            sta.connect_event = !status;
            if (status) {
                if (sta.scan && sta.scan_attempt < 3) {
                    sta.step = station_survey();
                } else {
                    sta_fail("connect event");
                }
            }
        }
        break;
    case 0x80000004: /* completion for a host-initiated disconnect */
        if (token == sta.wcl.token && sta.wcl.command == CM_DISCONNECT) {
            if (status) {
                sta_fail("disconnect event");
            } else {
                sta.disconnected = true;
            }
        }
        break;
    case 0x80000003: /* loss reported by MLME, e.g. missed beacons */
        if (sta.auto_reconnect && !sta.wcl.waiting &&
            sta.step != STA_DISCONNECT && sta.step != STA_WAIT_DOWN &&
            sta.step != STA_FAILED && sta.step != STA_OFF) {
            sta.disconnected = true;
            sta.deadline_ms = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 8000;
            sta.step = STA_WAIT_DOWN;
            qemu_log_mask(LOG_UNIMP, "n1-wcl: link loss, rescan pending\n");
        }
        break;
    }
}

static void sta_receive(const uint8_t *data, size_t len)
{
    if (len < WCL_HEADER || lduw_le_p(data + 16) != len ||
        data[13] != sta.wcl.iface) {
        return;
    }
    uint16_t token = lduw_le_p(data + 18);
    uint16_t status = lduw_le_p(data + 14);
    uint32_t cmd = ldl_le_p(data + 20);

    qemu_log_mask(LOG_UNIMP, "n1-%s: RX cmd=%#x token=%u seq=%u iface=%u"
                  " status=%#x length=%zu\n", sta.ap ? "sap" : "sta",
                  cmd, token, data[12], data[13], status, len);
    if (cmd & (1u << 31)) {
        sta_event(cmd, token, status, data, len);
        return;
    }
    if (!n1_wcl_reply(&sta.wcl, data, len)) {
        return;
    }
    if (status) {
        sta_fail("command status");
        return;
    }
    sta.deadline_ms = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 12000;
    switch (sta.step) {
    case STA_CFG:
        sta.step = STA_UP;
        break;
    case STA_UP:
        sta.step = sta.ap ? AP_UP : sta.country ? STA_COUNTRY_SET :
                   sta.scan ? STA_ENABLE_SCAN : STA_CONFIGURED;
        qemu_log_mask(LOG_UNIMP, "n1-%s: interface UP acknowledged\n",
                      sta.ap ? "sap" : "sta");
        break;
    case STA_COUNTRY_SET:
        sta.step = STA_COUNTRY_GET;
        break;
    case STA_COUNTRY_GET:
        if (len != 27 || memcmp(data + 24, sta.country, 3)) {
            sta_fail("country readback");
            break;
        }
        qemu_log_mask(LOG_UNIMP, "n1-wcl: country=%s verified\n", sta.country);
        sta.step = sta.scan ? STA_ENABLE_SCAN : STA_CONFIGURED;
        break;
    case STA_PNO_PROFILE:
        sta.step = STA_PNO_START;
        break;
    case STA_PNO_START:
        sta.step = STA_PNO_REARM;
        sta.scan_attempt++;
        break;
    case STA_PNO_REARM:
        sta.step = STA_PNO_WAIT;
        sta.deadline_ms += 48000;
        break;
    case STA_PNO_STOP:
        sta.step = STA_PNO_END;
        break;
    case STA_ENABLE_SCAN:
        sta.step = station_survey();
        break;
    case STA_START_SCAN:
        sta.deadline_ms += 18000;
        sta.step = STA_SCANNING;
        break;
    case STA_CONFIGURED:
        sta.step = STA_CONNECT_REPLIED;
        qemu_log_mask(LOG_UNIMP, "n1-sta: connect response status=0\n");
        break;
    case STA_DISCONNECT:
        sta.step = STA_WAIT_DOWN;
        break;
    case STA_STOP_SCAN:
        sta.step = STA_DOWN;
        break;
    case STA_DOWN:
        qemu_log_mask(LOG_UNIMP, "n1-wcl: interface DOWN acknowledged\n");
        sta.step = STA_OFF;
        break;
    case STA_STATS:
        if (n1_stats_response(data, len)) {
            sta.step = sta.offloads && sta.cycle == sta.rejoins && !sta.stop ?
                       STA_CONFIGURE_IP : STA_DONE;
        } else {
            sta_fail("statistics");
        }
        break;
    case STA_CONFIGURE_IP:
        sta.step = STA_ARM_OFFLOAD;
        qemu_log_mask(LOG_UNIMP, "n1-sta: firmware accepted IPv4 address\n");
        break;
    case STA_ARM_OFFLOAD:
        if (sta.power && !n1_power_check(true)) {
            sta_fail("sleep state");
            break;
        }
        sta.step = STA_WAIT_GUEST;
        sta.deadline_ms = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 5200;
        qemu_log_mask(LOG_UNIMP, "n1-sta: firmware accepted offload request\n");
        break;
    case STA_WAKE:
        if (!n1_power_check(false)) {
            sta_fail("wake state");
            break;
        }
        sta.resumed = true;
        sta.echo_seq++;
        sta.step = STA_ECHO;
        break;
    default:
        sta_fail("unexpected command");
    }
}

static void station_select(void)
{
    const N1Bss *bss = n1_wcl_select(&sta.survey, sta.target);

    if (!bss) {
        if (sta.scan_attempt < 3) {
            sta.step = station_survey();
        } else {
            sta_fail("no matching BSS");
        }
        return;
    }
    sta.bss = *bss;
    sta.step = STA_CONFIGURED;
}

void n1_sta_tick(void)
{
    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);
    N1Wcl *w = &sta.wcl;

    if (!sta.step || sta.step == STA_FAILED || !n1_host_services_ready()) {
        return;
    }
    if (w->waiting) {
        if (now > w->timeout_ms) {
            sta_fail("command timeout");
        }
        return;
    }
    switch (sta.step) {
    case AP_UP:
    case AP_LINK: {
        bool active = n1_host_ap_link(sta.bss.mac, sta_mac);

        if (active != (sta.step == AP_LINK)) {
            sta.step = active ? AP_LINK : AP_UP;
            qemu_log_mask(LOG_UNIMP, "n1-sap: client %s 02:00:00:00:00:01\n",
                          active ? "associated" : "disconnected");
        }
        break;
    }
    case STA_CFG:
        n1_wcl_send(w, SYS_CONFIGURE, sta.ap ? sta.bss.mac : sta_mac, 6);
        break;
    case STA_UP: {
        /* SAP_CMD_InterfaceStartStep1Complete (0x57228c) takes channel
         * and a BSS TLV. An infrastructure STA only sends the fixed part. */
        uint8_t body[5 + 4 + 0x31] = { 0 };
        uint8_t *params = body + 9;

        if (sta.ap) {
            body[0] = 3;
            body[1] = sta.bss.channel;
            body[2] = n1_channel_band(sta.bss.channel);
            stw_le_p(body + 5, 0xf708);
            stw_le_p(body + 7, 0x31);
            memcpy(params, sta.bss.ssid, sta.bss.ssid_len);
            params[0x20] = sta.bss.ssid_len;
            stw_le_p(params + 0x24, 100);
            params[0x27] = 1;
            params[0x28] = 1;
        }
        n1_wcl_send(w, SYS_UP, body, sta.ap ? sizeof(body) : 5);
        break;
    }
    case STA_COUNTRY_SET:
        n1_wcl_send(w, SYS_SET_COUNTRY, sta.country, 3);
        break;
    case STA_COUNTRY_GET:
        n1_wcl_send(w, SYS_GET_COUNTRY, NULL, 0);
        break;
    case STA_PNO_PROFILE:
    case STA_PNO_REARM:
        n1_pno_profile(w);
        break;
    case STA_PNO_START:
        sta.pno_stopped = false;
        n1_pno_start(w, sta.target);
        break;
    case STA_PNO_STOP:
        n1_pno_stop(w);
        break;
    case STA_PNO_END:
    case STA_PNO_WAIT:
        if (sta.step == STA_PNO_END && sta.pno_stopped) {
            qemu_log_mask(LOG_UNIMP, "n1-pno: scan stopped\n");
            sta.step = STA_CONFIGURED;
        } else if (now > sta.deadline_ms) {
            sta_fail("PNO timeout");
        }
        break;
    case STA_ENABLE_SCAN:
        n1_wcl_send(w, SCAN_ENABLE, NULL, 0);
        break;
    case STA_START_SCAN:
        if (n1_wcl_survey(w, &sta.survey)) {
            sta.scan_attempt++;
        }
        break;
    case STA_SCANNING:
        if (sta.survey.complete) {
            station_select();
        } else if (now > sta.deadline_ms) {
            sta_fail("scan timeout");
        }
        break;
    case STA_STATS: {
        uint8_t body[64];
        size_t len = n1_stats_request(body, sizeof(body));

        if (!len) {
            sta_fail("empty statistics request");
        } else {
            n1_wcl_send(w, GET_STATISTICS, body, len);
        }
        break;
    }
    case STA_DONE:
        if (sta.cycle < sta.rejoins || sta.stop) {
            sta.step = STA_DISCONNECT;
        } else if (sta.offloads && !sta.resumed) {
            sta.step = STA_CONFIGURE_IP;
        }
        break;
    case STA_DISCONNECT: {
        const uint8_t body[8] = { 3 }; /* leaving this BSS */
        n1_wcl_send(w, CM_DISCONNECT, body, sizeof(body));
        break;
    }
    case STA_WAIT_DOWN:
        if (sta.disconnected && !n1_host_station_link(sta_mac, sta.bss.mac)) {
            qemu_log_mask(LOG_UNIMP, "n1-wcl: disconnect completed\n");
            if (sta.stop && sta.cycle >= sta.rejoins) {
                sta.step = sta.scan ? STA_STOP_SCAN : STA_DOWN;
            } else {
                station_reconnect();
            }
        } else if (now > sta.deadline_ms) {
            sta_fail("disconnect timeout");
        }
        break;
    case STA_STOP_SCAN:
        n1_wcl_send(w, SCAN_DISABLE, NULL, 0);
        break;
    case STA_DOWN:
        n1_wcl_send(w, SYS_DOWN, NULL, 0);
        break;
    case STA_CONFIGURED:
        if (n1_wcl_connect(w, &sta.bss)) {
            const uint8_t *m = sta.bss.mac;
            qemu_log_mask(LOG_UNIMP, "n1-wcl: connect token=%u bssid="
                          "%02x:%02x:%02x:%02x:%02x:%02x channel=%u\n",
                          w->token, m[0], m[1], m[2], m[3], m[4], m[5],
                          sta.bss.channel);
        }
        break;
    case STA_CONNECT_REPLIED:
        /* An acknowledgement alone does not imply that the link is up. */
        if (sta.connect_event && n1_host_station_link(sta_mac, sta.bss.mac)) {
            const uint8_t *m = sta.bss.mac;
            qemu_log_mask(LOG_UNIMP, "n1-sta: associated with "
                          "%02x:%02x:%02x:%02x:%02x:%02x\n",
                          m[0], m[1], m[2], m[3], m[4], m[5]);
            sta.step = STA_LINK;
        } else if (now > sta.deadline_ms) {
            sta_fail("association timeout");
        }
        break;
    case STA_LINK:
    case STA_WAIT_ARP:
    case STA_ECHO:
    case STA_WAIT_ECHO:
        sta_ping();
        break;
    case STA_CONFIGURE_IP: {
        uint8_t addr[8 + 4 + 17] = { 0x0f, 1, 4, 0 };

        memcpy(addr + 4, sta_ip, sizeof(sta_ip));
        if (sta.offloads & N1_MDNS) {
            stw_le_p(addr + 8, 0x110);
            stw_le_p(addr + 10, 17);
            stl_be_p(addr + 12, 0x20010db8);
            addr[27] = 2; /* 2001:db8::2 */
        }
        n1_wcl_send(w, CM_IP_ADDRESS, addr, (sta.offloads & N1_MDNS) ?
                    sizeof(addr) : 8);
        break;
    }
    case STA_ARM_OFFLOAD:
    case STA_WAKE: {
        uint8_t buf[128];
        size_t len = sta.step == STA_WAKE ?
            n1_power_request(buf, sizeof(buf), false) :
            n1_offload_power_request(buf, sizeof(buf), sta.offloads,
                                     sta_mac, sta.peer);

        if (len) {
            buf[2] = sta.power && sta.step == STA_ARM_OFFLOAD;
            n1_wcl_send(w, SYS_HOST_POWER, buf, len);
        } else {
            sta_fail("power request");
        }
        break;
    }
    case STA_WAIT_GUEST:
        if (sta.power && n1_power_wake_pending()) {
            sta.step = STA_WAKE;
        } else if (sta.power && now >= sta.deadline_ms + 5000) {
            sta_fail("missing WoW notification");
        }
        break;
    default:
        break;
    }
}

static unsigned host_option(const char *name, unsigned fallback, unsigned max)
{
    const char *value = getenv(name);
    char *end;
    unsigned long n;

    if (!value) {
        return fallback;
    }
    n = strtoul(value, &end, 10);
    if (end == value || *end || n > max) {
        error_report("%s must be an integer in 0..%u", name, max);
        exit(EXIT_FAILURE);
    }
    return n;
}

static void setup_network(bool ap)
{
    static const uint8_t default_ap[6] = {0, 0x11, 0x22, 0x33, 0x44, 0x55};
    const char *addr = ap ? getenv("N1_AP_BSSID") : NULL;
    const char *ssid = ap ? getenv("N1_AP_SSID") : NULL;

    if (!ssid) {
        ssid = "n1-test";
    }
    if (!*ssid || strlen(ssid) > sizeof(sta.bss.ssid)) {
        error_report("N1_AP_SSID must contain 1..32 bytes");
        exit(EXIT_FAILURE);
    }
    sta.bss.ssid_len = strlen(ssid);
    memcpy(sta.bss.ssid, ssid, sta.bss.ssid_len);
    memcpy(sta.bss.mac, default_ap, 6);
    if (addr && (strlen(addr) != 17 ||
                 sscanf(addr, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx",
                        &sta.bss.mac[0], &sta.bss.mac[1], &sta.bss.mac[2],
                        &sta.bss.mac[3], &sta.bss.mac[4], &sta.bss.mac[5]) != 6 ||
                 (sta.bss.mac[0] & 1) || !memcmp(sta.bss.mac, sta_mac, 6) ||
                 !memcmp(sta.bss.mac, (uint8_t[6]){ 0 }, 6))) {
        error_report("Invalid N1_AP_BSSID");
        exit(EXIT_FAILURE);
    }
    sta.bss.channel = ap ? host_option("N1_AP_CHANNEL", 6, 48) : 6;
    if (n1_channel_index(sta.bss.channel) < 0) {
        error_report("N1_AP_CHANNEL must be 1..13, 36, 40, 44 or 48");
        exit(EXIT_FAILURE);
    }
}

void n1_sta_init(void)
{
    if (g_strcmp0(getenv("N1_SOFTAP"), "1") == 0) {
        if (getenv("N1_STA") || getenv("N1_GUEST_ECHO")) {
            error_report("N1_SOFTAP requires a separate instance from STA");
            exit(EXIT_FAILURE);
        }
        sta.ap = true;
        setup_network(true);
        sta.wcl.iface = 4;
        /* NTFFSM_HandleEvent treats value 2 at WCL +0xc as an
         * immediate response. Use 3 and 4 for asynchronous SAP setup. */
        sta.wcl.token = 2;
        sta.step = STA_CFG;
        n1_host_set_data_flow(sta.wcl.iface, sta_mac);
        n1_host_set_receiver(sta_receive);
        n1_softap_init(sta.bss.mac, sta_mac);
        qemu_log_mask(LOG_UNIMP, "n1-sap: netif=4 role=3 channel=%u\n",
                      sta.bss.channel);
    } else if (getenv("N1_STA")) {
        sta.echo_count = host_option("N1_STA_ECHOES", 3, 256);
        sta.rejoins = host_option("N1_WCL_REJOIN", 0, 64);
        sta.stop = getenv("N1_WCL_DOWN") != NULL;
        sta.auto_reconnect = getenv("N1_WCL_AUTO") != NULL;
        sta.pno = getenv("N1_WCL_PNO") != NULL;
        sta.country = getenv("N1_WCL_COUNTRY");
        if (sta.country && (strlen(sta.country) != 2 ||
                            !g_ascii_isupper(sta.country[0]) ||
                            !g_ascii_isupper(sta.country[1]))) {
            error_report("N1_WCL_COUNTRY needs two uppercase letters");
            exit(EXIT_FAILURE);
        }
        sta.scan = getenv("N1_WCL_SCAN") || sta.auto_reconnect || sta.pno;
        if (sta.scan || sta.stop || sta.country) {
            sta.wcl.token = 2; /* wait for both parts of the SYS_UP flow */
        }
        sta.stats = getenv("N1_WCL_STATS") != NULL;
        sta.power = getenv("N1_WCL_POWER") != NULL;
        sta.offloads = host_option("N1_OFFLOADS", 0, 15);
        if (g_strcmp0(getenv("N1_GUEST_ECHO"), "1") == 0 || sta.power) {
            sta.offloads |= N1_ARP | N1_ECHO;
        }
        if (getenv("N1_TCPKA")) {
            sta.offloads |= N1_TCPKA;
        }
        if (getenv("N1_BONJOUR")) {
            sta.offloads |= N1_MDNS;
        }
        if (sta.scan) {
            sta.target = getenv("N1_STA_SSID");
            if ((sta.pno && !sta.target) ||
                (sta.target && (!*sta.target || strlen(sta.target) > 32))) {
                error_report("N1_STA_SSID must be 1..32 bytes");
                exit(EXIT_FAILURE);
            }
            n1_host_set_capture_receiver(sta_capture);
        } else {
            setup_network(false); /* compatibility with direct-connect lab */
        }
        sta.step = STA_CFG;
        new_echo_sequence();
        n1_host_set_receiver(sta_receive);
        n1_host_set_ethernet_receiver(sta_ethernet_receive);
    }
}

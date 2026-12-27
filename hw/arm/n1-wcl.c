/*
 * Host side of N1's WCL protocol over ACIPC. The guest owns scanning
 * and MLME. The host only reads frames that the guest forwarded to CR4.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "n1-host.h"
#include "n1-wcl.h"

bool n1_wcl_send(N1Wcl *w, uint32_t command, const void *body, size_t len)
{
    uint8_t frame[2048] = { 0 };
    uint16_t token = w->token + 1;

    if (w->waiting || len > sizeof(frame) - WCL_HEADER || (len && !body)) {
        return false;
    }
    if (!token) {
        token = 1;
    }
    frame[12] = token;
    frame[13] = w->iface;
    stw_le_p(frame + 16, WCL_HEADER + len);
    stw_le_p(frame + 18, token);
    stl_le_p(frame + 20, command);
    if (len) {
        memcpy(frame + WCL_HEADER, body, len);
    }
    if (!n1_host_command(frame, WCL_HEADER + len)) {
        return false;
    }
    w->token = token;
    w->command = command;
    w->waiting = true;
    w->timeout_ms = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 8000;
    return true;
}

bool n1_wcl_reply(N1Wcl *w, const uint8_t *packet, size_t len)
{
    if (!w->waiting || len < WCL_HEADER || len != lduw_le_p(packet + 16) ||
        w->iface != packet[13] || w->token != lduw_le_p(packet + 18) ||
        (ldl_le_p(packet + 20) & ~0x40000000u) != w->command) {
        return false;
    }
    /* StatisticsMgr clears seq on the asynchronous response at 0x1658ec. */
    if (packet[12] != (uint8_t)w->token &&
        !(w->command == GET_STATISTICS && packet[12] == 0)) {
        return false;
    }
    w->waiting = false;
    return true;
}

size_t n1_wcl_channel_list(uint8_t tlv[WCL_CHANNEL_TLV_SIZE])
{
    /* 0x513150 consumes a count and four bytes per 20 MHz channel. */
    unsigned count = g_strcmp0(getenv("N1_WCL_5G"), "1") == 0 ?
                     N1_CHANNELS : N1_CHANNELS_2G;

    stw_le_p(tlv, 0x104);
    stw_le_p(tlv + 2, 1 + count * 4);
    tlv[4] = count;
    for (unsigned i = 0; i < count; i++) {
        unsigned channel = n1_channel_at(i);

        stl_le_p(tlv + 5 + 4 * i, channel | n1_channel_band(channel) << 8);
    }
    return 5 + count * 4;
}

bool n1_wcl_survey(N1Wcl *w, N1Survey *survey)
{
    /* 0x51293c reads the 20-byte fixed part. */
    uint8_t body[20 + WCL_CHANNEL_TLV_SIZE] = { 0 };
    uint8_t id = survey->request % 127 + 1;
    size_t len = 20 + n1_wcl_channel_list(body + 20);

    body[0] = id;
    body[3] = (uint8_t)-96; /* signed minimum RSSI */
    stw_le_p(body + 6, 130);
    stw_le_p(body + 8, 130);
    stw_le_p(body + 10, 130);
    if (!n1_wcl_send(w, SCAN_START, body, len)) {
        return false;
    }
    memset(survey, 0, sizeof(*survey));
    survey->request = id;
    qemu_log_mask(LOG_UNIMP, "n1-wcl: scan start id=%u token=%u channels=%u\n",
                  id, w->token, body[24]);
    return true;
}

bool n1_wcl_capture(N1Survey *survey, const uint8_t *packet, size_t len)
{
    /* Utils_SetHostRxInfo (0x592e14) prefixes a beacon/probe response
     * with 120 bytes of capture metadata, including the request ID. */
    const uint8_t *frame;
    N1Bss result = { 0 };
    unsigned freq, channel;
    size_t pos;
    bool have_ssid = false, have_ds = false, have_ht = false;

    if (!survey->request || survey->complete || len < 0x78 + 36 ||
        lduw_le_p(packet) != 0x1871 || lduw_le_p(packet + 16) != len ||
        lduw_le_p(packet + 18) != survey->request) {
        return false;
    }
    freq = lduw_le_p(packet + 0x2a);
    channel = (freq - (freq >= 5000 ? 5000 : 2407)) / 5;
    if (n1_channel_index(channel) < 0 || n1_channel_mhz(channel) != freq) {
        return false;
    }
    frame = packet + 0x78;
    len -= 0x78;
    if ((frame[0] != 0x80 && frame[0] != 0x50) || (frame[1] & 3) ||
        (frame[16] & 1) || !memcmp(frame + 16, (uint8_t[6]){ 0 }, 6) ||
        memcmp(frame + 10, frame + 16, 6) ||
        (lduw_le_p(frame + 34) & 3) != 1) {
        return false;
    }
    memcpy(result.mac, frame + 16, 6);
    result.rssi = (int8_t)packet[0x2e];
    result.channel = channel;
    result.privacy = !!(frame[34] & 0x10);
    pos = 36;
    while (pos < len) {
        if (len - pos < 2 || frame[pos + 1] > len - pos - 2) {
            return false;
        }
        unsigned tag = frame[pos++];
        unsigned n = frame[pos++];

        if (!tag) {
            if (have_ssid || n > sizeof(result.ssid)) {
                return false;
            }
            result.ssid_len = n;
            memcpy(result.ssid, frame + pos, n);
            have_ssid = true;
        } else if (tag == 3) {
            if (have_ds || n != 1 || frame[pos] != result.channel) {
                return false;
            }
            have_ds = true;
        } else if (tag == 61) { /* HT Operation includes the primary channel */
            if (have_ht || n != 22 || frame[pos] != result.channel) {
                return false;
            }
            have_ht = true;
        }
        pos += n;
    }
    if (!have_ssid || !result.ssid_len) {
        return false;
    }
    unsigned index = 0;
    while (index < survey->found &&
           memcmp(survey->bss[index].mac, result.mac, 6)) {
        index++;
    }
    if (index == WCL_MAX_BSS) {
        return false;
    }
    if (index == survey->found) {
        survey->found++;
    }
    result.samples = survey->bss[index].samples + 1;
    survey->bss[index] = result;
    if (result.samples == 1) {
        const uint8_t *m = result.mac;
        g_autoptr(GString) hex = g_string_new(NULL);

        for (unsigned i = 0; i < result.ssid_len; i++) {
            g_string_append_printf(hex, "%02x", result.ssid[i]);
        }
        qemu_log_mask(LOG_UNIMP, "n1-wcl: scan CR4 id=%u bssid="
                      "%02x:%02x:%02x:%02x:%02x:%02x channel=%u rssi=%d"
                      " privacy=%d ssid_hex=%s\n", survey->request,
                      m[0], m[1], m[2], m[3], m[4], m[5], result.channel,
                      result.rssi, result.privacy, hex->str);
    }
    return true;
}

const N1Bss *n1_wcl_select(const N1Survey *survey, const char *target)
{
    const N1Bss *best = NULL;
    size_t wanted = target ? strlen(target) : 0;

    if (!survey->complete) {
        return NULL;
    }
    for (unsigned i = 0; i < survey->found; i++) {
        const N1Bss *b = &survey->bss[i];

        if (b->privacy || (wanted && (wanted != b->ssid_len ||
                                      memcmp(b->ssid, target, wanted)))) {
            continue;
        }
        if (!best || b->rssi > best->rssi) {
            best = b;
        }
    }
    return best;
}

bool n1_wcl_connect(N1Wcl *w, const N1Bss *bss)
{
    /* CM_CONNECT (0x572810). One 12-byte BSS candidate and an SSID. */
    uint8_t body[0x9a - WCL_HEADER] = { 0 };

    if (n1_channel_index(bss->channel) < 0 || bss->privacy || !bss->ssid_len ||
        bss->ssid_len > sizeof(bss->ssid)) {
        return false;
    }
    body[0] = 1;
    memcpy(body + 1, bss->mac, 6);
    body[7] = bss->channel;
    body[8] = n1_channel_band(bss->channel);
    memcpy(body + 0x3d - WCL_HEADER, bss->ssid, bss->ssid_len);
    body[0x5d - WCL_HEADER] = bss->ssid_len;
    return n1_wcl_send(w, CM_CONNECT, body, sizeof(body));
}

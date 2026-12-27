/*
 * N1 WCL preferred network offload, aciw 24B5099f.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The host supplies a preferred SSID and channel set. Scan matching,
 * timing and the notification contents are owned by the guest.
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "n1-pno.h"

#define PNO_ID 2
#define PNO_PROFILE 0x10005
#define PNO_COMPLETE 0x8000001a

bool n1_pno_profile(N1Wcl *w)
{
    /* 0x5126ac consumes two groups of four motion profiles, each a
     * pair of little-endian periods in seconds and a flag byte. */
    uint8_t body[41] = { 0 };

    for (unsigned i = 0; i < 8; i++) {
        stw_le_p(body + 1 + i * 5, 10);
        stw_le_p(body + 3 + i * 5, 10);
    }
    return n1_wcl_send(w, PNO_PROFILE, body, sizeof(body));
}

bool n1_pno_start(N1Wcl *w, const char *ssid)
{
    /* 0x51242e selects periodic slot 2. The SSID filter at 0x515fe4
     * uses values from TLV 0x102, copied by 0x512c24. */
    uint8_t body[20 + 6 + 32 + WCL_CHANNEL_TLV_SIZE] = { 0 };
    size_t size = ssid ? strlen(ssid) : 0;
    size_t offset;

    if (size == 0 || size > 32) {
        return false;
    }
    body[0] = PNO_ID;
    body[1] = 1;
    body[2] = 1;
    body[3] = (uint8_t)-96;
    stw_le_p(body + 6, 130);
    stw_le_p(body + 8, 130);
    stw_le_p(body + 10, 130);
    stw_le_p(body + 20, 0x102);
    stw_le_p(body + 22, size + 2);
    body[25] = size;
    memcpy(body + 26, ssid, size);
    offset = 26 + size;
    offset += n1_wcl_channel_list(body + offset);
    return n1_wcl_send(w, SCAN_START, body, offset);
}

bool n1_pno_result(N1Bss *bss, const char *ssid, const uint8_t *packet,
                   size_t len)
{
    /* ScanController_SendPnoComplete (0x511660) encodes the matching
     * BSS records as TLV 0x129, one count byte and 52 bytes per BSS. */
    size_t size = ssid ? strlen(ssid) : 0;

    if (!size || size > 32 || len < 29 || lduw_le_p(packet) != 0x1851 ||
        packet[13] || lduw_le_p(packet + 14) || lduw_le_p(packet + 16) != len ||
        ldl_le_p(packet + 20) != PNO_COMPLETE ||
        lduw_le_p(packet + 24) != 0x129 || lduw_le_p(packet + 26) != len - 28 ||
        packet[28] > WCL_MAX_BSS || len != 29 + packet[28] * 52u) {
        return false;
    }
    for (unsigned i = 0; i < packet[28]; i++) {
        const uint8_t *rec = packet + 29 + 52 * i;

        if ((rec[0] & 1) || !memcmp(rec, (uint8_t[6]){ 0 }, 6) ||
            n1_channel_index(rec[6]) < 0 ||
            (rec[7] & 3) != n1_channel_band(rec[6]) ||
            rec[10] != size || memcmp(rec + 11, ssid, size)) {
            continue;
        }
        *bss = (N1Bss) {
            .channel = rec[6], .ssid_len = size, .rssi = (int8_t)rec[43],
            .samples = 1,
        };
        memcpy(bss->mac, rec, 6);
        memcpy(bss->ssid, rec + 11, size);
        qemu_log_mask(LOG_UNIMP, "n1-pno: match bssid=%02x:%02x:%02x:%02x:"
                      "%02x:%02x channel=%u rssi=%d\n", rec[0], rec[1], rec[2],
                      rec[3], rec[4], rec[5], rec[6], bss->rssi);
        return true;
    }
    return false;
}

bool n1_pno_stop(N1Wcl *w)
{
    const uint8_t id = PNO_ID;

    return n1_wcl_send(w, SCAN_CANCEL, &id, sizeof(id));
}

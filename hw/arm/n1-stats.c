/*
 * Read station statistics through ACIPC WCL (iPhone18,4 24B5099f).
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "n1-stats.h"
#include "n1-wcl.h"

enum {
    FILTER_LENGTH = 9,
    REQUEST_LENGTH = 8 + 1 + 4 + FILTER_LENGTH,
    STAT_BSS = 7,
    STAT_COUNTERS = 19,
    TLV_BSS = 0xf908,
    TLV_COUNTERS = 0xf915,
    BSS_LENGTH = 0x27c,
    COUNTERS_LENGTH = 0x1e0,
};

size_t n1_stats_request(uint8_t *body, size_t cap)
{
    if (!body || cap < REQUEST_LENGTH) {
        return 0;
    }
    /* StatisticsMgr_GetStatisticsCmd at 0x165744 consumes a 64-bit
     * bitmap and a record count, then the unaligned 0x16b selector.
     * Selector type 0 at +8 requests unfiltered records (0x165f38). */
    memset(body, 0, REQUEST_LENGTH);
    stq_le_p(body, (1ULL << STAT_BSS) | (1ULL << STAT_COUNTERS));
    body[8] = 2;
    stw_le_p(body + 9, 0x16b);
    stw_le_p(body + 11, FILTER_LENGTH);
    return REQUEST_LENGTH;
}

bool n1_stats_response(const uint8_t *frame, size_t len)
{
    const uint8_t *bss, *counters;

    if (!frame || len < WCL_HEADER || frame[13] ||
        ldl_le_p(frame + 20) != GET_STATISTICS ||
        lduw_le_p(frame + 14) || lduw_le_p(frame + 16) != len) {
        return false;
    }
    /* Records are returned in ascending bitmap order. The payload
     * lengths are the 0x181c60 table lengths minus 12 (0x10374e). */
    if (len != WCL_HEADER + 8 + BSS_LENGTH + COUNTERS_LENGTH ||
        lduw_le_p(frame + WCL_HEADER) != TLV_BSS ||
        lduw_le_p(frame + WCL_HEADER + 2) != BSS_LENGTH) {
        qemu_log_mask(LOG_UNIMP, "n1-stats: invalid BSS report len=%zu\n", len);
        return false;
    }
    bss = frame + WCL_HEADER + 4;
    if (lduw_le_p(bss + BSS_LENGTH) != TLV_COUNTERS ||
        lduw_le_p(bss + BSS_LENGTH + 2) != COUNTERS_LENGTH) {
        qemu_log_mask(LOG_UNIMP, "n1-stats: invalid counter report\n");
        return false;
    }
    counters = bss + BSS_LENGTH + 4;
    /* sub_5027e0 fills the station record only for an active BSS. */
    if (!bss[0x10] || !lduw_le_p(bss + 0x1a) || (bss[0x14] & 1) ||
        !(ldl_le_p(bss + 0x14) | lduw_le_p(bss + 0x18))) {
        qemu_log_mask(LOG_UNIMP, "n1-stats: missing active BSS\n");
        return false;
    }
    /* The UMAC collector omits the internal 12-byte record header.
     * E.g. Mlme_HandleFrame increments +0x2c, copied to payload +0x20.
     * 0x1653aa stores elapsed time / beacon interval, not a frame count. */
    qemu_log_mask(LOG_UNIMP, "n1-stats: BSS channel=%u "
                  "bssid=%02x:%02x:%02x:%02x:%02x:%02x interval_tu=%u "
                  "elapsed_intervals=%u\n", bss[0x10], bss[0x14], bss[0x15],
                  bss[0x16], bss[0x17], bss[0x18], bss[0x19],
                  lduw_le_p(bss + 0x1a), ldl_le_p(counters + 0x144));
    qemu_log_mask(LOG_UNIMP, "n1-stats: MLME auth_rx=%u assoc_response_rx=%u "
                  "reassoc_response_rx=%u disassoc_rx=%u deauth_rx=%u "
                  "beacon_timing_rejects=%u\n",
                  ldl_le_p(counters + 0x20), ldl_le_p(counters + 4),
                  ldl_le_p(counters + 0xc), ldl_le_p(counters + 0x1c),
                  ldl_le_p(counters + 0x24), ldl_le_p(counters + 0xc0));
    return true;
}

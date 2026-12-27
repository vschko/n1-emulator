/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_AIR_H
#define HW_ARM_N1_AIR_H

/* Optional local MPDU transport. All entry points run under the BQL. */
void n1_air_init(void);
bool n1_air_enabled(void);
void n1_air_tx(int ring, uint32_t buf, uint32_t len, uint16_t token);
/* WFTP data ring. A successful enqueue is completed by n1_host_data_done,
 * possibly synchronously. No callback occurs on an enqueue failure. */
bool n1_air_data_tx(const uint8_t *mpdu, size_t len, uint16_t token);
/* An LMAC beacon uses a resident UMAC template, with no host/TR token. */
bool n1_air_beacon_tx(const uint8_t *mpdu, size_t len);
void n1_air_take_buffers(void);
void n1_air_tx_complete(int ring, uint16_t token, uint16_t seq, bool sent);

/* Peek and consume in one critical section. Leave an MPDU queued on defer. */
typedef struct N1AirRxInfo {
    uint64_t ticks;  /* global 24 MHz time when the MPDU reached the radio */
    uint16_t mhz;
    int scan_link;
} N1AirRxInfo;

uint64_t n1_rx_global_ticks(void);
const uint8_t *n1_air_rx_peek(unsigned *len, N1AirRxInfo *info);
void n1_air_rx_pop(void);

#endif

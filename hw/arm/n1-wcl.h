/* Apple N1 ACIPC Wi-Fi command protocol, 24B5099f.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_N1_WCL_H
#define HW_ARM_N1_WCL_H

#include "n1-channel.h"

#define WCL_HEADER 24
#define WCL_MAX_BSS 32
#define WCL_CHANNEL_TLV_SIZE (5 + 4 * N1_CHANNELS)

enum {
    SYS_CONFIGURE = 1,
    SYS_UP = 2,
    SYS_DOWN = 3,
    SYS_HOST_POWER = 6,
    SYS_SET_COUNTRY = 9,
    SYS_GET_COUNTRY = 10,
    SCAN_CANCEL = 0x10001,
    SCAN_ENABLE = 0x10007,
    SCAN_DISABLE = 0x10008,
    SCAN_START = 0x10000,
    CM_CONNECT = 0x20000,
    CM_DISCONNECT = 0x20001,
    CM_IP_ADDRESS = 0x20002,
    GET_STATISTICS = 0xb0001,
};

typedef struct N1Bss {
    uint8_t mac[6], channel, ssid_len;
    int8_t rssi;
    uint8_t ssid[32];
    bool privacy;
    unsigned samples;
} N1Bss;

typedef struct N1Survey {
    N1Bss bss[WCL_MAX_BSS];
    unsigned found;
    uint32_t seen_channels;
    uint8_t request;
    bool complete;
} N1Survey;

typedef struct N1Wcl {
    uint8_t iface;
    uint16_t token;
    uint32_t command;
    int64_t timeout_ms;
    bool waiting;
} N1Wcl;

bool n1_wcl_send(N1Wcl *w, uint32_t command, const void *body, size_t len);
bool n1_wcl_reply(N1Wcl *w, const uint8_t *packet, size_t len);
size_t n1_wcl_channel_list(uint8_t tlv[WCL_CHANNEL_TLV_SIZE]);
bool n1_wcl_survey(N1Wcl *w, N1Survey *survey);
bool n1_wcl_capture(N1Survey *survey, const uint8_t *packet, size_t len);
const N1Bss *n1_wcl_select(const N1Survey *survey, const char *target);
bool n1_wcl_connect(N1Wcl *w, const N1Bss *bss);

#endif

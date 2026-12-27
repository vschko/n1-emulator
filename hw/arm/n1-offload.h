/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_OFFLOAD_H
#define HW_ARM_N1_OFFLOAD_H

enum {
    N1_ARP = 1,
    N1_ECHO = 2,
    N1_TCPKA = 4,
    N1_MDNS = 8,
};

size_t n1_offload_power_request(uint8_t *body, size_t cap, unsigned features,
                                const uint8_t *local, const uint8_t *peer);

#endif

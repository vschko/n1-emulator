/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_TCPKA_H
#define HW_ARM_N1_TCPKA_H

size_t n1_tcpka_request(uint8_t *body, size_t cap, const uint8_t *local_mac,
                        const uint8_t *peer_mac);
bool n1_tcpka_rx(const uint8_t *ip, size_t len);

#endif

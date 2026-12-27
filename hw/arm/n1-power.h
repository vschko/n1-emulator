/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_POWER_H
#define HW_ARM_N1_POWER_H

size_t n1_power_request(uint8_t *body, size_t cap, bool sleep);
bool n1_power_check(bool sleep);
void n1_power_init(void *nvic);
bool n1_power_rx(const uint8_t *ip, size_t len);
bool n1_power_wake_pending(void);

#endif

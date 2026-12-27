/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_STATS_H
#define HW_ARM_N1_STATS_H

size_t n1_stats_request(uint8_t *body, size_t cap);
bool n1_stats_response(const uint8_t *frame, size_t len);

#endif

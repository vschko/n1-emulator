/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_LMAC_H
#define HW_ARM_N1_LMAC_H

#include "n1-air.h"

void n1_lmac_reset(void);
void n1_lmac_poll(void);
bool n1_lmac_receive(const uint8_t *mpdu, size_t len, N1AirRxInfo *info);
void n1_lmac_beacon(const uint8_t *mpdu, size_t len, unsigned link,
                    uint64_t global);

#endif

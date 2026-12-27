/* Copyright (c) 2026 Vladislav Shevchenko */
/* N1 preferred network offload (PNO). SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_PNO_H
#define HW_ARM_N1_PNO_H

#include "n1-wcl.h"

bool n1_pno_profile(N1Wcl *w);
bool n1_pno_start(N1Wcl *w, const char *ssid);
bool n1_pno_result(N1Bss *bss, const char *ssid, const uint8_t *packet,
                   size_t len);
bool n1_pno_stop(N1Wcl *w);

#endif

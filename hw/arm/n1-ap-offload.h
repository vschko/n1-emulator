/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_AP_OFFLOAD_H
#define HW_ARM_N1_AP_OFFLOAD_H

/* Ethernet endpoint on the virtual AP's ACIPC host. */
typedef struct N1APHost {
    uint8_t mac[6], client[6];
    uint8_t ip[4], client_ip[4];
} N1APHost;

uint16_t n1_ap_checksum(const uint8_t *p, size_t len);
void n1_ap_offload_init(const N1APHost *ap);
void n1_ap_offload_after_ping(uint16_t sequence);
void n1_ap_offload_receive(const uint8_t *frame, size_t len);

#endif

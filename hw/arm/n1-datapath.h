/* Copyright (c) 2026 Vladislav Shevchenko */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_DATAPATH_H
#define HW_ARM_N1_DATAPATH_H

void n1_datapath_reset(void);
void n1_datapath_poll(void);
int n1_datapath_peer_link(const uint8_t *mac);
int n1_datapath_ap_group_link(void);
int n1_datapath_ap_wildcard_link(void);
bool n1_datapath_data_frame(const uint8_t *mpdu, size_t len);
bool n1_datapath_ready(void);
void n1_datapath_door(unsigned db, uint16_t index);
void n1_datapath_tx(void);
bool n1_datapath_encap(int link, const uint8_t *frame, size_t frame_len,
                       uint8_t *mpdu, size_t *len);
bool n1_datapath_rx(const uint8_t *mpdu, size_t len);
/* Read immediately after a rejected receive to distinguish backpressure. */
bool n1_datapath_rx_busy(void);
bool n1_datapath_offload(const uint8_t *mpdu, size_t len, uint8_t *frame,
                         size_t *frame_len);

#endif

/* Copyright (c) 2026 Vladislav Shevchenko */
/* Apple N1 virtual ACIPC host. SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_N1_HOST_H
#define HW_ARM_N1_HOST_H

void n1_ipc_peer_dma_done(void);
void n1_ipc_peer_credit(unsigned cpu);
bool n1_ipc_peer_send_msg(unsigned cpu, uint8_t type, uint32_t header,
                          const uint8_t *payload, size_t len);
bool n1_ipc_peer_send(unsigned cpu, uint8_t type);
void n1_host_init(void *nvic);
void n1_host_poll(void);
bool n1_host_attached(void);
bool n1_host_services_ready(void);
bool n1_host_command(const uint8_t *data, size_t len);
void n1_host_set_receiver(void (*rx)(const uint8_t *data, size_t len));
/* Raw service 3 (CR4) record including its 24-byte header. The buffer
 * belongs to the host and is only valid for the duration of the call. */
void n1_host_set_capture_receiver(void (*rx)(const uint8_t *data, size_t len));
bool n1_host_data_ready(void);
bool n1_host_station_link(const uint8_t *sta, const uint8_t *bssid);
bool n1_host_ap_link(const uint8_t *bssid, const uint8_t *client);
void n1_host_set_data_flow(uint8_t netif, const uint8_t *peer);
bool n1_host_ethernet_tx(const uint8_t *frame, size_t len);
void n1_host_set_ethernet_receiver(void (*rx)(const uint8_t *, size_t));
void n1_host_data_notify(void);
void n1_host_data_done(uint16_t token, bool sent);
uint8_t *n1_host_buffer(uint64_t iova, size_t len);
bool n1_host_dma(uint64_t iova, uint32_t local, uint32_t len, bool to_host);

#endif

/*
 * Apple N1 virtual medium, peer of tools/n1_ap.py.
 *
 * -chardev socket,id=n1-air,path=...,server=on,wait=off
 * Each record is a big-endian uint32 length and one FCS-free MPDU.
 * TX comes from UMAC TR descriptors, LMAC beacon templates or the WFTP
 * data path. RX completion and buffers live in n1-rx.c.
 *
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "chardev/char-fe.h"
#include "chardev/char-socket.h"
#include "qapi/error.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "system/address-spaces.h"
#include "system/memory.h"
#include "n1-air.h"
#include "n1-datapath.h"
#include "n1-host.h"
#include "n1-lmac.h"

#define AIR_MAX_MPDU 8192
#define AIR_DEPTH    16
#define AIR_HEADER   4
#define AIR_WFTP    (-1)
#define AIR_BEACON  (-2)

typedef struct AirRecord {
    uint8_t wire[AIR_HEADER + AIR_MAX_MPDU];
    N1AirRxInfo info;
    uint16_t token;
    int ring; /* TR index, AIR_WFTP or AIR_BEACON */
} AirRecord;

typedef struct AirLink {
    CharFrontend chr;
    bool connected;
    AirRecord rx[AIR_DEPTH], tx[AIR_DEPTH];
    unsigned rx_head, rx_count, rx_pos, rx_need;
    unsigned tx_head, tx_count, tx_pos;
    guint watch;
} AirLink;

static AirLink *air;

bool n1_air_enabled(void)
{
    return air != NULL;
}

static void air_tx_pop(AirLink *s, bool sent)
{
    AirRecord *r = &s->tx[s->tx_head];
    uint32_t len = ldl_be_p(r->wire);
    const uint8_t *mpdu = r->wire + AIR_HEADER;
    uint16_t seq = len >= 24 ? lduw_le_p(mpdu + 22) >> 4 : 0;

    s->tx_pos = 0;
    s->tx_head = (s->tx_head + 1) % AIR_DEPTH;
    s->tx_count--;
    if (r->ring == AIR_WFTP) {
        n1_host_data_done(r->token, sent);
    } else if (r->ring != AIR_BEACON) {
        n1_air_tx_complete(r->ring, r->token, seq, sent);
    }
}

static void air_event(void *opaque, QEMUChrEvent event)
{
    AirLink *s = opaque;

    if (event != CHR_EVENT_OPENED && event != CHR_EVENT_CLOSED) {
        return;
    }
    if (s->watch) {
        g_source_remove(s->watch);
        s->watch = 0;
    }
    /* A new connection must start on a record boundary, without stale
     * frames or partial writes from an earlier connection. */
    s->connected = event == CHR_EVENT_OPENED;
    qemu_log_mask(LOG_UNIMP, "n1-air: %s (discard rx=%u tx=%u partial=%u)\n",
                  s->connected ? "connected" : "disconnected",
                  s->rx_count, s->tx_count, s->rx_pos);
    s->rx_head = s->rx_count = s->rx_pos = 0;
    s->rx_need = AIR_HEADER;
    while (s->tx_count) {
        air_tx_pop(s, false);
    }
}

static int air_can_read(void *opaque)
{
    AirLink *s = opaque;

    /* Read one header or payload at a time, backpressure at capacity. */
    return s->rx_count < AIR_DEPTH ? s->rx_need - s->rx_pos : 0;
}

static void air_read(void *opaque, const uint8_t *buf, int size)
{
    AirLink *s = opaque;
    AirRecord *record = &s->rx[(s->rx_head + s->rx_count) % AIR_DEPTH];
    uint8_t *wire = record->wire;
    uint32_t len;

    if (size <= 0 || size > air_can_read(s)) {
        qemu_chr_fe_disconnect(&s->chr);
        return;
    }
    memcpy(wire + s->rx_pos, buf, size);
    s->rx_pos += size;
    if (s->rx_pos != s->rx_need) {
        return;
    }
    len = ldl_be_p(wire);
    if (s->rx_need == AIR_HEADER) {
        if (!len || len > AIR_MAX_MPDU) {
            qemu_log_mask(LOG_UNIMP, "n1-air: invalid length %u, closing\n",
                          len);
            qemu_chr_fe_disconnect(&s->chr);
            return;
        }
        s->rx_need += len;
        return;
    }
    s->rx_pos = 0;
    s->rx_need = AIR_HEADER;
    record->info = (N1AirRxInfo) {
        .ticks = n1_rx_global_ticks(), .scan_link = -1,
    };
    if (!n1_lmac_receive(wire + AIR_HEADER, len, &record->info)) {
        return; /* An off-channel frame never reached the receiver. */
    }

    /* WFRP owns a different queue from UMAC CR0. Do not block its host
     * data path on the availability of management WQEs or an older beacon. */
    if (n1_host_attached() && n1_datapath_data_frame(wire + AIR_HEADER, len) &&
        n1_datapath_rx(wire + AIR_HEADER, len)) {
        return;
    }

    /* Keep only the latest periodic advertisement for each BSSID. A
     * paused CPU or unfinished boot must not fill the queue with beacons. */
    if (len >= 36 && wire[AIR_HEADER] == 0x80) {
        for (unsigned i = 0; i < s->rx_count; i++) {
            AirRecord *queued = &s->rx[(s->rx_head + i) % AIR_DEPTH];
            uint8_t *old = queued->wire;

            if (ldl_be_p(old) >= 36 && old[AIR_HEADER] == 0x80 &&
                !memcmp(old + AIR_HEADER + 16, wire + AIR_HEADER + 16, 6)) {
                memcpy(old, wire, AIR_HEADER + len);
                queued->info = record->info;
                return;
            }
        }
    }
    s->rx_count++;
    qemu_log_mask(LOG_UNIMP, "n1-air: RX queued len=%u fc=%02x depth=%u\n",
                  len, wire[AIR_HEADER], s->rx_count);
}

const uint8_t *n1_air_rx_peek(unsigned *len, N1AirRxInfo *info)
{
    if (!air || !air->rx_count) {
        return NULL;
    }
    const uint8_t *wire = air->rx[air->rx_head].wire;

    *len = ldl_be_p(wire);
    *info = air->rx[air->rx_head].info;
    return wire + AIR_HEADER;
}

void n1_air_rx_pop(void)
{
    assert(air && air->rx_count);
    air->rx_head = (air->rx_head + 1) % AIR_DEPTH;
    air->rx_count--;
    qemu_chr_fe_accept_input(&air->chr);
}

static void air_flush(AirLink *s);

static gboolean air_writable(void *unused, GIOCondition cond, void *opaque)
{
    AirLink *s = opaque;

    s->watch = 0;
    if (cond & (G_IO_ERR | G_IO_HUP)) {
        qemu_chr_fe_disconnect(&s->chr);
    } else {
        air_flush(s);
    }
    return G_SOURCE_REMOVE;
}

static void air_flush(AirLink *s)
{
    while (s->connected && s->tx_count && !s->watch) {
        uint8_t *wire = s->tx[s->tx_head].wire;
        unsigned size = AIR_HEADER + ldl_be_p(wire);
        int sent = qemu_chr_fe_write(&s->chr, wire + s->tx_pos,
                                     size - s->tx_pos);

        if (!s->connected) {
            return; /* write may have triggered CHR_EVENT_CLOSED */
        }
        if (sent <= 0) {
            if (!sent || errno == EAGAIN) {
                s->watch = qemu_chr_fe_add_watch(&s->chr,
                                                 G_IO_OUT | G_IO_HUP | G_IO_ERR,
                                                 air_writable, s);
            }
            if (!s->watch) {
                qemu_chr_fe_disconnect(&s->chr);
            }
            return;
        }
        s->tx_pos += sent;
        if (s->tx_pos == size) {
            qemu_log_mask(LOG_UNIMP, "n1-air: TX sent len=%u fc=%02x\n",
                          size - AIR_HEADER, wire[AIR_HEADER]);
            air_tx_pop(s, true);
        }
    }
}

void n1_air_tx(int ring, uint32_t buf, uint32_t len, uint16_t token)
{
    const MemTxAttrs attrs = { .memory = true };
    AirRecord *r;
    uint8_t *mpdu;

    if (!air) {
        return;
    }
    if (!air->connected || !len || len > AIR_MAX_MPDU ||
        air->tx_count == AIR_DEPTH) {
        qemu_log_mask(LOG_UNIMP, "n1-air: TX drop ring=%d len=%u depth=%u\n",
                      ring, len, air->tx_count);
        n1_air_tx_complete(ring, token, 0, false);
        return;
    }
    /* Snapshot the entire guest RAM frame before the TX descriptor can
     * be reused. Never use the truncated, word-padded diagnostic dump. */
    r = &air->tx[(air->tx_head + air->tx_count) % AIR_DEPTH];
    mpdu = r->wire + AIR_HEADER;
    r->token = token;
    r->ring = ring;
    stl_be_p(r->wire, len);
    if (address_space_read(&address_space_memory, buf, attrs, mpdu, len)
            != MEMTX_OK) {
        qemu_log_mask(LOG_UNIMP, "n1-air: TX RAM read failed ring=%d\n", ring);
        n1_air_tx_complete(ring, token, 0, false);
        return;
    }
    /* UMAC sends an offloaded reply as a complete Ethernet MSDU via
     * FGPS_SubmitPacket (0x16dbc4) on TR 1 + link (0x11ccd0). For
     * the local BSS, the Ethernet destination is the active AP. Only
     * the 802.11 and LLC headers come from the data processor. */
    if (ring > 0 && ring < 35 && len >= 14 &&
        ((mpdu[0] & 1) || n1_datapath_peer_link(mpdu) == ring - 1)) {
        g_autofree uint8_t *frame = g_memdup2(mpdu, len);
        size_t size = AIR_MAX_MPDU;

        if (!n1_datapath_encap(ring - 1, frame, len, mpdu, &size)) {
            qemu_log_mask(LOG_UNIMP, "n1-air: TX drop ring=%d len=%u"
                          " (invalid Ethernet MSDU)\n", ring, len);
            n1_air_tx_complete(ring, token, 0, false);
            return;
        }
        qemu_log_mask(LOG_UNIMP, "n1-air: UMAC Ethernet TX ring=%d"
                      " token=%u bytes=%u mpdu=%zu ethertype=%04x\n",
                      ring, token, len, size, lduw_be_p(frame + 12));
        len = size;
        stl_be_p(r->wire, len);
    }
    /* aciw Builder_buildWlanHeader (0x15da92..0x15dab0) reserves 28
     * bytes for management. FGPS passes that layout to mempool_new_buf
     * (0x11d3f0) unchanged. Without +HTC the over-the-air header ends at
     * Sequence Control, so skip the reserved word. This conversion only
     * applies to UMAC TR records, never to WFTP or received MPDUs. */
    if (len >= 28 && !(lduw_le_p(mpdu) & 0x830f)) {
        memmove(mpdu + 24, mpdu + 28, len - 28);
        len -= 4;
        stl_be_p(r->wire, len);
        qemu_log_mask(LOG_UNIMP, "n1-air: management ring=%d"
                      " descriptor=%u mpdu=%u\n", ring, len + 4, len);
    } else if ((len == 28 && (lduw_le_p(mpdu) & 0xc7ff) == 0x0148) ||
               (len == 30 && (lduw_le_p(mpdu) & 0xc7ff) == 0x01c8)) {
        /* Both types of ToDS Null keepalive reserve an HT control
         * word. Keep QoS Control, and preserve real HT control when
         * the Order bit is set (0x81c8). Neither has an MSDU. */
        len -= 4;
        stl_be_p(r->wire, len);
        qemu_log_mask(LOG_UNIMP, "n1-air: null data ring=%d"
                      " descriptor=%u mpdu=%u\n", ring, len + 4, len);
    }
    air->tx_count++;
    qemu_log_mask(LOG_UNIMP, "n1-air: TX queued ring=%d len=%u depth=%u\n",
                  ring, len, air->tx_count);
    air_flush(air);
}

static bool air_peer_tx(int ring, const uint8_t *mpdu, size_t len, uint16_t token)
{
    AirRecord *r;

    if (!air || !air->connected || !mpdu || len < 24 ||
        len > AIR_MAX_MPDU || air->tx_count == AIR_DEPTH) {
        return false;
    }
    r = &air->tx[(air->tx_head + air->tx_count) % AIR_DEPTH];
    r->token = token;
    r->ring = ring;
    stl_be_p(r->wire, len);
    memcpy(r->wire + AIR_HEADER, mpdu, len);
    air->tx_count++;
    if (ring == AIR_WFTP) {
        qemu_log_mask(LOG_UNIMP, "n1-air: TX queued WFTP token=%u len=%zu"
                      " depth=%u\n", token, len, air->tx_count);
    } else {
        qemu_log_mask(LOG_UNIMP, "n1-air: TX queued LMAC beacon len=%zu"
                      " depth=%u\n", len, air->tx_count);
    }
    air_flush(air);
    return true;
}

bool n1_air_data_tx(const uint8_t *mpdu, size_t len, uint16_t token)
{
    return air_peer_tx(AIR_WFTP, mpdu, len, token);
}

bool n1_air_beacon_tx(const uint8_t *mpdu, size_t len)
{
    return air_peer_tx(AIR_BEACON, mpdu, len, 0);
}

void n1_air_init(void)
{
    Chardev *chr = qemu_chr_find("n1-air");
    static const char *const incompatible[] = {
        "N1_RX_INJECT", "N1_RX_WQEIDX", "N1_RX_POKE", "N1_RX_NOASSERT",
        "N1_RX_NOTICK", "N1_RX_FIXTRAMP", "N1_RX_NOPUB", "N1_RX_GATE_MASK",
        "N1_COR_FIXUP", "N1_FORCECALL", "N1_GCALL", "N1_GPATCH",
        "N1_TX_FORCE", "N1_TX_GRANT",
    };

    if (!chr) {
        return;
    }
    if (!object_dynamic_cast(OBJECT(chr), TYPE_CHARDEV_SOCKET) ||
        !SOCKET_CHARDEV(chr)->addr ||
        SOCKET_CHARDEV(chr)->addr->type != SOCKET_ADDRESS_TYPE_UNIX ||
        !SOCKET_CHARDEV(chr)->is_listen || SOCKET_CHARDEV(chr)->is_telnet ||
        SOCKET_CHARDEV(chr)->is_websock) {
        error_report("n1-air requires a local Unix stream socket server");
        exit(EXIT_FAILURE);
    }
    for (size_t i = 0; i < ARRAY_SIZE(incompatible); i++) {
        if (getenv(incompatible[i])) {
            error_report("n1-air conflicts with %s", incompatible[i]);
            exit(EXIT_FAILURE);
        }
    }
    air = g_new0(AirLink, 1);
    air->rx_need = AIR_HEADER;
    qemu_chr_fe_init(&air->chr, chr, &error_fatal);
    qemu_chr_fe_set_handlers(&air->chr, air_can_read, air_read, air_event,
                             NULL, air, NULL, true);
    qemu_log_mask(LOG_UNIMP, "n1-air: Unix MPDU transport ready\n");
}

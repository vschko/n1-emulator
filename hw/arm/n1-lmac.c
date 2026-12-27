/*
 * Apple N1 LMAC peer windows, iPhone18,4 27.2b3.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * w2lp/w5lp at 0x1135aa..0x11373c publish ring pairs in X__RT_RA.
 * The two cores use the same local window and subtract 0x14000000
 * or 0x13800000 (0x14cc7c). UMAC reads the resulting addresses in
 * 0x4fa23e..0x4fa298. Only consumer credits are returned to UMAC;
 * we never advance its own producer or dispatch queues.
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "exec/cpu-common.h"
#include "n1-lmac.h"
#include "n1-host.h"
#include "n1-air.h"
#include "n1-channel.h"

#define WINDOW_2G       0x44210000u
#define WINDOW_5G       0x44a10000u
#define LM_DESC         0x1f94u
#define LM_RING_SIZE    0x800u
#define LM_RING_MASK    (LM_RING_SIZE - 1)
#define IPC_HDR         8u

typedef struct LmacQueue {
    uint32_t status;
    uint32_t ring;
    unsigned cpu;
    unsigned port;
    uint8_t seq;
    bool band_acked;
    bool channel_acked;
} LmacQueue;

static LmacQueue queues[2][2];
static int scan_link[2] = { -1, -1 };
static unsigned bss_channel;

/* The two-peer medium carries MPDUs only. The firmware announces the
 * channel in DS Parameter Set (2.4 GHz) or HT Operation (both bands). */
static unsigned advertised_channel(const uint8_t *frame, size_t len)
{
    size_t pos = 36;
    unsigned channel = 0;

    while (pos + 2 <= len) {
        unsigned id = frame[pos++];
        unsigned size = frame[pos++];

        if (size > len - pos) {
            return 0;
        }
        if ((id == 3 && size == 1) || (id == 61 && size == 22)) {
            if (channel && channel != frame[pos]) {
                return 0;
            }
            channel = frame[pos];
        }
        pos += size;
    }
    return n1_channel_index(channel) < 0 ? 0 : channel;
}

/* The AP firmware owns the template. LMAC owns the target beacon
 * transmission time, sequence control, live TSF and TIM countdown.
 * Each AP has one local BSS, on either WFL radio. */
static struct {
    QEMUTimer *timer;
    uint8_t frame[512];
    uint16_t size;
    uint16_t seq;
    uint8_t tim;
    uint32_t interval_us;
    int64_t next_us;
} beacon;

static void beacon_tick(void *opaque)
{
    int64_t now = qemu_clock_get_us(QEMU_CLOCK_VIRTUAL);
    uint8_t *tim = beacon.frame + beacon.tim;

    /* The schedule stays phase-locked across delayed timer callbacks.
     * Skip missed slots rather than transmitting a burst of old beacons. */
    int64_t slots = 1 + MAX((int64_t)0, now - beacon.next_us) /
                         beacon.interval_us;
    beacon.next_us += slots * beacon.interval_us;
    timer_mod(beacon.timer, beacon.next_us);
    stw_le_p(beacon.frame + 22, beacon.seq++ << 4);
    stq_le_p(beacon.frame + 24, now + 384);
    if (!n1_air_beacon_tx(beacon.frame, beacon.size)) {
        qemu_log_mask(LOG_UNIMP, "n1-lmac: beacon not queued\n");
    }
    if (beacon.tim && tim[3]) {
        tim[2] = (tim[2] + tim[3] - slots % tim[3]) % tim[3];
    }
}

/* aciw BCNGEN_HandleEvent (0x555568..0x555642) writes object 5.
 * Builder_BeaconProbResp 0x55610a uses the normal 24-byte header for
 * broadcast beacons (no reserved +HTC word). 0x5554d6 stops the BSS. */
static void beacon_configure(const uint8_t *mo, size_t len)
{
    uint16_t n = lduw_le_p(mo + 0x22);
    const uint8_t *frame = mo + 0x29;
    uint16_t interval = lduw_le_p(mo + 0x14);
    uint8_t tim = mo[0x28];
    int64_t now;
    uint64_t first;

    if (beacon.timer) {
        timer_del(beacon.timer);
    }
    if (!mo[0x16] || !n) {
        beacon.size = 0;
        bss_channel = 0;
        qemu_log_mask(LOG_UNIMP, "n1-lmac: beacon disabled\n");
        return;
    }
    if (n < 36 || n > sizeof(beacon.frame) || n > len - 0x29 ||
        frame[0] != 0x80 || !interval || lduw_le_p(frame + 32) != interval) {
        qemu_log_mask(LOG_UNIMP, "n1-lmac: invalid beacon MO size=%u"
                      " interval=%u\n", n, interval);
        return;
    }
    memcpy(beacon.frame, frame, n);
    bss_channel = advertised_channel(frame, n);
    beacon.size = n;
    beacon.tim = tim >= 36 && tim + 6 <= n && frame[tim] == 5 &&
                 frame[tim + 1] >= 4 ? tim : 0;
    beacon.interval_us = interval * 1024u;
    now = qemu_clock_get_us(QEMU_CLOCK_VIRTUAL);
    first = ldq_le_p(mo + 8);
    beacon.next_us = now + beacon.interval_us -
                     ((uint64_t)now % beacon.interval_us + beacon.interval_us -
                      first % beacon.interval_us) % beacon.interval_us;
    if (!beacon.timer) {
        beacon.timer = timer_new_us(QEMU_CLOCK_VIRTUAL, beacon_tick, NULL);
    }
    timer_mod(beacon.timer, beacon.next_us);
    qemu_log_mask(LOG_UNIMP, "n1-lmac: beacon MO size=%u interval=%u TU"
                  " link=%u tim=%u tbtt=%" PRId64 "\n",
                  n, interval, mo[0x17], beacon.tim, beacon.next_us);
}

static void put_word(uint32_t address, uint32_t value)
{
    uint32_t le = cpu_to_le32(value);

    cpu_physical_memory_write(address, &le, 4);
}

static uint32_t get_word(uint32_t address)
{
    uint32_t le;

    cpu_physical_memory_read(address, &le, 4);
    return le32_to_cpu(le);
}

static void setup_queue(LmacQueue *q, unsigned cpu, unsigned port,
                        uint32_t status, uint32_t ring)
{
    /* *0x2001d570 points to the queue table after IPC_Init. The
     * firmware publishes the credit destination via the same table. */
    *q = (LmacQueue) {
        .cpu = cpu, .port = port, .status = status, .ring = ring
    };
    put_word(status, 0);
    put_word(status + 4, 0);
    put_word(status + 8, LM_RING_SIZE);
    put_word(status + 12, LM_RING_MASK);
}

void n1_lmac_reset(void)
{
    scan_link[0] = scan_link[1] = -1;
    bss_channel = 0;
    if (beacon.timer) {
        timer_del(beacon.timer);
        beacon.seq = 0;
        beacon.size = 0;
    }
    for (unsigned i = 0; i < 2; i++) {
        uint32_t window = i ? WINDOW_5G : WINDOW_2G;
        uint32_t desc = window + LM_DESC;

        /* Port 2/3 is UMAC -> LMAC. Port 9/10 has its own pair, and
         * ports 14/15 and 21/22 send read-index updates back to us. */
        setup_queue(&queues[i][0], 6 + i, 2 + i, window + 0x8d0,
                    window + 0x930);
        setup_queue(&queues[i][1], 6 + i, 9 + i, window + 0x900,
                    window + 0x1130);
        put_word(desc, 0x1b);  /* X__RT_RA data in both LMAC images */
        put_word(desc + 0xc, queues[i][0].status);
        put_word(desc + 0x10, queues[i][0].ring);
        put_word(desc + 0x14, window + 0x870);
        put_word(desc + 0x18, queues[i][1].status);
        put_word(desc + 0x1c, queues[i][1].ring);
        put_word(desc + 0x20, window + 0x8a0);
        put_word(desc + 0x28, desc + 0xb4);
        put_word(desc + 0x2c, desc + 0x6b8);
        put_word(desc + 0x38, 0x10028c58);
        /* w2lp 0x1135fc translates the local state at 0x10028d80
         * through 0x1050ac and the per-PHY table at 0x14cc84. The
         * scan MAC table is a separate 0x48-byte object in X__RT_RA
         * (0x113614..0x11369e). UMAC 0x102ec4 programs eight addresses
         * through +0x68, then 0x102fcc clears this table after scan. */
        put_word(desc + 0x60, (i ? 0x44880000u : 0x44080000u) + 0x28d80);
        put_word(desc + 0x64, window + 0x2d58);
        put_word(desc + 0x68, window + 0x2d10);
        put_word(window + 0x14, desc);
        qemu_log_mask(LOG_UNIMP, "n1-lmac: cpu%u interface=%08x ring=%08x\n",
                      i + 6, desc, queues[i][0].ring);
    }
}

/* No channel register changes were observed across dwells on this build.
 * Read the per-PHY scheduler slot used by 0x51576c..0x51580e and written by
 * ScanController_StartChannelScan (0x50fcf8/0x50fd08). The guest owns
 * this slot and clears it at 0x511a56. */
static unsigned scan_channel(unsigned phy)
{
    uint32_t ctrl, slot, channel;
    uint32_t window = phy ? WINDOW_5G : WINDOW_2G;

    if (scan_link[phy] < 0) {
        return 0;
    }
    ctrl = get_word(0x2001d98c);
    if (ctrl < 0x20000000 || ctrl > 0x20100000 - 0x2d44 - 0x68) {
        return 0;
    }
    slot = ctrl + 0x2d18 + phy * 0x68;
    if (extract32(get_word(slot), 8, 8) != 1) {
        return 0;
    }
    /* Only active scans publish a probe address list (0x5101c6).
     * Passive channels such as 12 and 13 have no HAL scan MAC table. */
    if (get_word(slot + 0x28) && get_word(window + 0x2d10) != 1) {
        return 0;
    }
    channel = get_word(slot + 8);
    return extract32(channel, 8, 2) == phy ? channel & 0xff : 0;
}

bool n1_lmac_receive(const uint8_t *mpdu, size_t len, N1AirRxInfo *info)
{
    if (len >= 36 && (mpdu[0] == 0x80 || mpdu[0] == 0x50)) {
        unsigned channel = advertised_channel(mpdu, len);
        unsigned phy = n1_channel_band(channel);
        unsigned dwell = scan_channel(phy);

        if (!dwell) {
            dwell = scan_channel(phy ^ 1);
        }
        if (dwell) {
            if (dwell != channel) {
                qemu_log_mask(LOG_UNIMP, "n1-lmac: off-channel dwell=%u"
                              " advertised=%u\n", dwell, channel);
                return false;
            }
            info->scan_link = scan_link[phy];
            qemu_log_mask(LOG_UNIMP, "n1-lmac: scan RX channel=%u link=%d"
                          " fc=%02x bytes=%zu\n", channel, info->scan_link,
                          mpdu[0], len);
        }
        if (channel && !beacon.size) {
            bss_channel = channel;
        }
    }
    if (bss_channel) {
        info->mhz = n1_channel_mhz(bss_channel);
    }
    return true;
}

static void queue_read(const LmacQueue *q, uint32_t cursor, void *buf,
                       unsigned len)
{
    unsigned off = cursor & LM_RING_MASK;
    unsigned count = MIN(len, LM_RING_SIZE - off);

    cpu_physical_memory_read(q->ring + off, buf, count);
    if (len != count) {
        cpu_physical_memory_read(q->ring, (uint8_t *)buf + count, len - count);
    }
}

/*
 * Reply only to services implemented by the LMAC. The response header
 * contains the request ID and a reply size in words, including the
 * eight byte IPC header (aciw 0x148916..0x14893c).
 */
static bool lmac_handle(LmacQueue *q, const uint8_t *msg, unsigned len)
{
    uint32_t header = ldl_le_p(msg + 4);
    const uint8_t *data = msg + IPC_HDR;

    switch (msg[0]) {
    case 0:
        if ((msg[3] >> 4) == 1 && len >= 4) {
            unsigned words = (header >> 10) & 0xff;
            uint8_t reply[8] = { 0 };

            /* MO class, index and 16-bit generation in word 0.
             * Link updates also collect the number of pending buffers
             * (aciw 0x1103c4). This peer has no outstanding buffers. */
            if (data[0] <= 2 && (words == 3 || words == 4)) {
                if (data[0] == 1 && len >= 24 &&
                    !ldl_le_p(data + 8) && !ldl_le_p(data + 12) &&
                    !lduw_le_p(data + 16) && data[18] == 0) {
                    unsigned state = lduw_le_p(data + 22);

                    scan_link[q->cpu - 6] =
                        (state == 2 || state == 8) ? data[20] : -1;
                }
                memcpy(reply, data, 4);
                return n1_ipc_peer_send_msg(q->cpu, 0, header, reply,
                                            words * 4 - IPC_HDR);
            }
            if (data[0] == 5 && len == 568 && words == 3 &&
                getenv("N1_SOFTAP")) {
                if (!n1_ipc_peer_send_msg(q->cpu, 0, header, data, 4)) {
                    return false;
                }
                beacon_configure(data + 8, len - 8);
                return true;
            }
            if (data[0] == 0xa && len == 28 && words == 4 && data[1] < 12) {
                uint8_t done[4] = { data[1] };

                /* w2lp 0x11ebe8 echoes the MO twice. 0x11ea92 then
                 * reports channel completion, consumed at 0x122938. */
                memcpy(reply, data, 4);
                memcpy(reply + 4, data, 4);
                if (!q->channel_acked &&
                    !n1_ipc_peer_send_msg(q->cpu, 0, header, reply, 8)) {
                    return false;
                }
                q->channel_acked = true;
                if (!n1_ipc_peer_send_msg(q->cpu, 0x12, 0, done, 4)) {
                    return false;
                }
                q->channel_acked = false;
            }
        }
        break;
    case 4:
        /* w2lp/w5lp 0x128498: 36-byte record, indexed by byte 40.
         * Byte 41 requests a completion containing the caller cookie. */
        if (len == 44 && data[40] < 44 && data[41]) {
            return n1_ipc_peer_send_msg(q->cpu, 8, 0, data, 4);
        }
        break;
    case 0xe:
        /* w2lp/w5lp 0x13ba3c: in the local PHY model, acknowledge
         * band configuration then publish AllSubBandsReady. */
        if (len == 32) {
            if (!q->band_acked &&
                !n1_ipc_peer_send_msg(q->cpu, 0x10, 0, NULL, 0)) {
                return false;
            }
            /* The receive ring can fill between the two posts. */
            q->band_acked = true;
            if (!n1_ipc_peer_send(q->cpu, 0x11)) {
                return false;
            }
            q->band_acked = false;
        }
        break;
    case 0x16:
        /* w2lp 0x121b08 and 0x11ebc6 complete a power transition
         * with type 0x22, the scheduling cookie and no payload. */
        if (len == 4 && (msg[3] >> 4) == 1 &&
            ((header >> 10) & 0xff) == 2) {
            return n1_ipc_peer_send_msg(q->cpu, 0x22, header, NULL, 0);
        }
        break;
    }
    return true;
}

/* A matching infrastructure beacon also produces a timing indication
 * from the radio (w2lp 0x13d270). UMAC 0x122644 consumes 32 bytes,
 * converts the captured 24 MHz global timestamp and sends event 27
 * to its own beacon monitor at 0x15b2f8. */
void n1_lmac_beacon(const uint8_t *mpdu, size_t len, unsigned link,
                    uint64_t global)
{
    uint8_t report[32] = { 0 };

    if (!getenv("N1_LMAC") || len < 36 || mpdu[0] != 0x80 ||
        (link != 2 && link != 3) || memcmp(mpdu + 10, mpdu + 16, 6)) {
        return;
    }
    report[24] = advertised_channel(mpdu, len);
    if (!report[24]) {
        return;
    }
    memcpy(report, mpdu + 24, 8); /* timestamp in beacon body */
    stq_le_p(report + 8, global);
    /* w2lp 0x145400 table at 0x10023df0, rate index zero: the
     * long preamble and a 24-byte header at 1 Mb/s put the TSF
     * field 384 us into the frame. aciw 0x15b5ba applies it. */
    stw_le_p(report + 16, 384);
    report[25] = link;
    /* The timing event must originate from the radio serving this BSS. */
    if (!n1_ipc_peer_send_msg(6 + n1_channel_band(report[24]), 9, 0,
                              report, sizeof(report))) {
        qemu_log_mask(LOG_UNIMP, "n1-lmac: beacon indication ring full\n");
    }
}

static void lmac_receive(LmacQueue *q, uint32_t entry, uint32_t rd,
                         uint32_t wr)
{
    uint8_t msg[LM_RING_SIZE];

    /* The sender reserves the complete record, publishes it with DMA
     * and finally sends its write index. Length occupies bits 16:27
     * of the first word (0x101c70); the fixed header is two words. */
    while (wr - rd >= IPC_HDR && wr - rd <= LM_RING_SIZE) {
        uint32_t size;
        unsigned len;

        queue_read(q, rd, msg, IPC_HDR);
        len = lduw_le_p(msg + 2) & 0xfff;
        size = IPC_HDR + ROUND_UP(len, 4);
        if (size > wr - rd) {
            break;
        }
        queue_read(q, rd + IPC_HDR, msg + IPC_HDR, len);
        qemu_log_mask(LOG_UNIMP, "n1-lmac: cpu%u q%u seq=%u type=%#x"
                      " len=%u flags=%x header=%08x data=%08x%s\n",
                      q->cpu, q->port, msg[1], msg[0], len, msg[3] >> 4,
                      ldl_le_p(msg + 4), len >= 4 ? ldl_le_p(msg + 8) : 0,
                      q->seq == msg[1] ? "" : " sequence gap");
        if (!lmac_handle(q, msg, len)) {
            break;
        }
        q->seq = msg[1] + 1;
        rd += size;
    }
    if (rd != get_word(q->status + 4)) {
        put_word(q->status + 4, rd);
        put_word(entry + 4, rd); /* peer's read cursor echoed to sender */
        n1_ipc_peer_credit(q->cpu);
    }
}

void n1_lmac_poll(void)
{
    uint32_t table = get_word(0x2001d570);

    if (table < 0x20000000 || table > 0x200ffffc) {
        return;
    }
    table = get_word(table);
    if (table < 0x20000000 || table > 0x20100000 - 24 * 0x24) {
        return;
    }
    for (unsigned i = 0; i < 2; i++) {
        for (unsigned j = 0; j < 2; j++) {
            LmacQueue *q = &queues[i][j];
            uint32_t rec = table + q->port * 0x24;
            uint32_t ctrl = get_word(rec);

            if (ctrl < 0x20000000 || ctrl > 0x200ffff0 ||
                get_word(rec + 4) != q->status ||
                get_word(rec + 8) != q->ring ||
                get_word(ctrl + 8) != LM_RING_SIZE) {
                continue;
            }
            lmac_receive(q, ctrl, get_word(q->status + 4), get_word(q->status));
        }
    }
}

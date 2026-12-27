/*
 * N1 Wi-Fi data processors, iPhone18,4 27.2b3.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * CPU0 (RX) and CPU1 (TX) have independent shared windows. UMAC
 * IPC_InitOutbox (0x4fa2a4, 0x4fa2e4) discovers the two mailboxes per
 * peer through the pointer in that window. UMAC publishes via GDMA;
 * the receiver returns credits and sends replies through the RX lane.
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "exec/cpu-common.h"
#include "n1-host.h"
#include "n1-tcpka.h"
#include "n1-power.h"
#include "n1-air.h"
#include "n1-datapath.h"

#define PRIMARY_SIZE 0x400u
#define PRIORITY_SIZE 0x100u
#define IPC_HEADER 8u

typedef struct DataQueue {
    unsigned cpu, port;
    uint32_t control, ring, size;
} DataQueue;

/* ACIPC type 3 context and OPEN messages. Keep distinct bindings per
 * processor. Only the ordinary 16-byte transfer/completion format and one
 * infrastructure flow per direction are modelled. */
typedef struct DataRing {
    uint8_t *base, *head, *tail;
    unsigned id, db, depth;
    uint16_t door;
} DataRing;

typedef struct DataLink {
    uint8_t peer[6], netif;
    uint16_t state;
} DataLink;

typedef struct DataEngine {
    uint64_t cr_head, cr_tail, tr_head, tr_tail;
    DataRing tr, cr;
    uint8_t mac[6], role, state;
    uint8_t destination[6], netif;
    DataLink links[34];
} DataEngine;

typedef struct DataTransfer {
    uint8_t *buffer;
    unsigned size, token;
} DataTransfer;

enum {
    WFRP = 0,
    WFTP = 1,
    N1_ROLE_STA = 0,
    N1_ROLE_AP = 3,
    ETH_MAX = 1514,
    ETH_MIN = 14,
    ACIPC_WIDTH = 16,
};

static struct {
    bool enabled;
    DataQueue queues[4];
    DataEngine engine[2];
    bool pending, rx_busy;
    uint16_t token, sequence;
    unsigned tx_len;
} dp;

static uint32_t get32(uint32_t a)
{
    uint32_t le;
    cpu_physical_memory_read(a, &le, sizeof(le));
    return le32_to_cpu(le);
}

static void put32(uint32_t a, uint32_t v)
{
    uint32_t le = cpu_to_le32(v);
    cpu_physical_memory_write(a, &le, sizeof(le));
}

void n1_datapath_reset(void)
{
    memset(&dp, 0, sizeof(dp));
    dp.enabled = (getenv("N1_HOST_ATTACH") || getenv("N1_ATTACH_DEMO")) &&
                 (getenv("N1_HOST_SERVICES") || getenv("N1_HOST_VERSION") ||
                  getenv("N1_HOST_DATA"));
    if (!dp.enabled) {
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(dp.queues); i++) {
        unsigned cpu = i & 1;
        unsigned port = (1 - cpu) + 7 * (i >> 1);
        uint32_t base = cpu ? 0x42630000 : 0x42610000;
        uint32_t desc = base + 0x0c + (i >> 1) * 12;
        DataQueue *q = &dp.queues[i];

        q->cpu = cpu;
        q->port = port;
        q->control = base + 0x1000 + (i >> 1) * 0x800;
        q->ring = q->control + 16;
        q->size = i < 2 ? PRIMARY_SIZE : PRIORITY_SIZE;
        put32(q->control, 0);
        put32(q->control + 4, 0);
        put32(q->control + 8, q->size);
        put32(q->control + 12, q->size - 1);
        put32(desc, q->control);
        put32(desc + 4, q->ring);
    }
}

static void copy_ipc(const DataQueue *q, uint32_t rd, uint8_t *buf,
                     unsigned count)
{
    unsigned off = rd & (q->size - 1);
    unsigned first = MIN(q->size - off, count);

    cpu_physical_memory_read(q->ring + off, buf, first);
    if (first < count) {
        cpu_physical_memory_read(q->ring, buf + first, count - first);
    }
}

/* The peer can only reach addresses inside the virtual PCIe aperture.
 * The guest sends the four arrays via IPC before either OPEN command. */
static uint8_t *map_index(uint64_t base, unsigned id)
{
    uint8_t *array = n1_host_buffer(base, (id + 1) * 2);

    return array ? array + id * 2 : NULL;
}

static void bind_ring(DataEngine *e, unsigned op, const uint8_t *r)
{
    unsigned id = lduw_le_p(r);
    unsigned depth = lduw_le_p(r + 16);
    bool tr = op == 1;
    DataRing *ring = tr ? &e->tr : &e->cr;
    DataRing binding = {
        .id = id,
        .db = lduw_le_p(r + 4),
        .depth = depth,
        .base = n1_host_buffer(ldq_le_p(r + 8), depth * ACIPC_WIDTH),
        .head = map_index(tr ? e->tr_head : e->cr_head, id),
        .tail = map_index(tr ? e->tr_tail : e->cr_tail, id),
    };

    memset(ring, 0, sizeof(*ring));
    if (!binding.base || !binding.head || !binding.tail ||
        depth < 2 || r[18] != ACIPC_WIDTH || binding.db >= 384 ||
        (tr && (!e->cr.base || lduw_le_p(r + 20) != e->cr.id))) {
        qemu_log_mask(LOG_UNIMP, "n1-data: unsupported ring id=%u\n", id);
        return;
    }
    *ring = binding;
    if (tr) {
        e->netif = r[24];
        memcpy(e->destination, r + 27, 6);
        qemu_log_mask(LOG_UNIMP, "n1-data: flow netif=%u "
                      "peer=%02x:%02x:%02x:%02x:%02x:%02x TR%u\n",
                      e->netif, r[27], r[28], r[29], r[30], r[31], r[32], id);
    }
}

/* WFTP link_mgr_update_link 0x108a64, WFRP linkdb_update_link
 * 0x10530c. WFRP has an extra 32-bit word before the unicast record.
 * Management traffic can use a new link before it is open for data. */
static void update_role(unsigned cpu, const uint8_t *body, unsigned len)
{
    DataEngine *e = &dp.engine[cpu];

    if (body[0] == 0 && len >= 0x22 && body[1] == e->netif) {
        memcpy(e->mac, body + 8, 6);
        e->role = body[0x20];
        e->state = body[0x21];
        qemu_log_mask(LOG_UNIMP, "n1-data: netif role=%u state=%u "
                      "mac=%02x:%02x:%02x:%02x:%02x:%02x cpu=%u\n", e->role,
                      e->state, e->mac[0], e->mac[1], e->mac[2],
                      e->mac[3], e->mac[4], e->mac[5], cpu);
    } else if (body[0] == 1 && len >= 0x1c && !ldl_le_p(body + 8)) {
        const uint8_t *p = body + (cpu == WFRP ? 16 : 12);
        unsigned id = p[8];
        DataLink *link;
        bool was_active;

        if (id >= ARRAY_SIZE(e->links)) {
            return;
        }
        link = &e->links[id];
        was_active = link->state == 2 || link->state == 4 || link->state == 8;
        memcpy(link->peer, p, 6);
        link->netif = p[6];
        link->state = lduw_le_p(p + 10);
        if (link->state != 1 || was_active) {
            qemu_log_mask(LOG_UNIMP, "n1-data: link=%u state=%u "
                          "peer=%02x:%02x:%02x:%02x:%02x:%02x cpu=%u "
                          "netif=%u\n", id, link->state, p[0], p[1], p[2],
                          p[3], p[4], p[5], cpu, link->netif);
        }
    }
}

static bool receive_ipc(unsigned cpu, uint8_t type, uint32_t header,
                        const uint8_t *body, unsigned len)
{
    if (len < 4) {
        return true;
    }
    qemu_log_mask(LOG_UNIMP, "n1-data: cpu=%u type=%u op=%u len=%u "
                  "header=%08x data=%08x\n", cpu, type, body[0], len, header,
                  ldl_le_p(body));
    /* wftp at 0x107116 / wfrp at 0x1043fc. A response reuses the
     * scheduling cookie and echoes the first word of the request. */
    if (type == 0 && header) {
        /* ScanController at 0x510fe8 waits for the TX engine to
         * acknowledge the no-ART settings object on scan completion. */
        if (cpu == WFTP && body[0] == 17 && len == 4 &&
            ((header >> 10) & 0xff) == 3) {
            return n1_ipc_peer_send_msg(cpu, 0, header, body, 4);
        }
        update_role(cpu, body, len);
        if (body[0] == 0 || body[0] == 1 || body[0] == 2) {
            unsigned bytes = (header >> 8) & 0x3fc;
            uint8_t reply[8] = { 0 };

            if (bytes == 12 || bytes == 16) {
                memcpy(reply, body, 4);
                return n1_ipc_peer_send_msg(cpu, 0, header, reply,
                                            bytes - IPC_HEADER);
            }
        }
    }
    if (type == 3 && len == 0x5c) {
        uint8_t ack[4] = { body[0] };
        DataEngine *e = &dp.engine[cpu];
        const uint8_t *r = body + 8;

        /* Finish any in-flight TX before replacing its completion queue. */
        if (cpu == WFTP && dp.pending && body[0] <= 3) {
            return false;
        }
        if (body[0] == 0) {
            memset(&e->tr, 0, sizeof(e->tr));
            memset(&e->cr, 0, sizeof(e->cr));
            e->cr_head = ldq_le_p(r);
            e->tr_tail = ldq_le_p(r + 8);
            e->cr_tail = ldq_le_p(r + 16);
            e->tr_head = ldq_le_p(r + 24);
            qemu_log_mask(LOG_UNIMP, "n1-data: cpu%u context %#" PRIx64
                          "/%#" PRIx64 "/%#" PRIx64 "/%#" PRIx64 "\n",
                          cpu, e->cr_head, e->tr_tail, e->cr_tail, e->tr_head);
        } else if (body[0] == 1 || body[0] == 2) {
            bind_ring(e, body[0], r);
            qemu_log_mask(LOG_UNIMP, "n1-data: cpu%u %s id=%u db=%u "
                          "ptr=%#" PRIx64 " depth=%u width=%u\n", cpu,
                          body[0] == 1 ? "TR" : "CR", lduw_le_p(r),
                          lduw_le_p(r + 4), ldq_le_p(r + 8), lduw_le_p(r + 16),
                          r[18]);
        } else if (body[0] == 3) {
            /* rings_mgr_close_ring 0x10c3bc. The associated TR cannot
             * remain active once its completion destination is closed. */
            unsigned id = lduw_le_p(r);

            if (r[2] == 1 && e->tr.id == id) {
                memset(&e->tr, 0, sizeof(e->tr));
            } else if (r[2] == 2 && e->cr.id == id) {
                memset(&e->tr, 0, sizeof(e->tr));
                memset(&e->cr, 0, sizeof(e->cr));
            }
        }
        return n1_ipc_peer_send_msg(cpu, 3, 0, ack, sizeof(ack));
    }
    return true;
}

void n1_datapath_poll(void)
{
    uint32_t table;

    if (!dp.enabled) {
        return;
    }
    table = get32(0x2001d570);
    if (table < 0x20000000 || table > 0x200ffffc) {
        return;
    }
    table = get32(table);
    if (table < 0x20000000 || table > 0x20100000 - 24 * 0x24) {
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(dp.queues); i++) {
        DataQueue *q = &dp.queues[i];
        uint32_t cell = table + q->port * 0x24;
        uint32_t publisher = get32(cell);
        uint32_t rd = get32(q->control + 4);
        uint32_t wr = get32(q->control);
        uint32_t before = rd;

        if (rd == wr || publisher < 0x20000000 || publisher > 0x200ffff0 ||
            get32(cell + 4) != q->control || get32(cell + 8) != q->ring ||
            get32(publisher + 8) != q->size) {
            continue;
        }
        while (wr - rd >= IPC_HEADER && wr - rd <= q->size) {
            uint8_t msg[PRIMARY_SIZE];
            unsigned len, size;

            copy_ipc(q, rd, msg, IPC_HEADER);
            len = lduw_le_p(msg + 2) & 0xfff;
            size = IPC_HEADER + ROUND_UP(len, 4);
            if (size > wr - rd) {
                break;
            }
            copy_ipc(q, rd + IPC_HEADER, msg + IPC_HEADER, len);
            if (!receive_ipc(q->cpu, msg[0], ldl_le_p(msg + 4),
                             msg + IPC_HEADER, len)) {
                break;
            }
            rd += size;
        }
        if (before != rd) {
            put32(q->control + 4, rd);
            put32(publisher + 4, rd);
            n1_ipc_peer_credit(q->cpu);
        }
    }
}

static bool link_active(const DataEngine *e, const DataLink *link)
{
    return link->netif == e->netif &&
           (link->state == 2 || link->state == 4 || link->state == 8);
}

static int lookup_link(const DataEngine *e, const uint8_t *peer)
{
    for (unsigned i = 0; i < ARRAY_SIZE(e->links); i++) {
        const DataLink *link = &e->links[i];

        if (link_active(e, link) && !memcmp(peer, link->peer, 6)) {
            return i;
        }
    }
    return -1;
}

static int find_link(const DataEngine *e, const uint8_t *peer)
{
    static const uint8_t empty[6];

    if (!peer || !memcmp(peer, empty, 6) || (peer[0] & 1)) {
        return -1;
    }
    return lookup_link(e, peer);
}

int n1_datapath_peer_link(const uint8_t *mac)
{
    return find_link(&dp.engine[WFRP], mac);
}

/* The two AP links published before authentication have broadcast and
 * all-zero peers. They can receive management traffic but neither one
 * authorizes Ethernet from a client. Discover their actual IDs via IPC. */
static int ap_management_link(const uint8_t *peer)
{
    const DataEngine *rx = &dp.engine[WFRP];

    if (rx->role != N1_ROLE_AP || rx->state != 2) {
        return -1;
    }
    return lookup_link(rx, peer);
}

int n1_datapath_ap_group_link(void)
{
    static const uint8_t group[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

    return ap_management_link(group);
}

int n1_datapath_ap_wildcard_link(void)
{
    static const uint8_t wildcard[6];

    return ap_management_link(wildcard);
}

bool n1_datapath_data_frame(const uint8_t *mpdu, size_t len)
{
    if (!mpdu || len < 24 || (mpdu[0] & 0x0f) != 8) {
        return false;
    }
    return (mpdu[1] & 3) == 1 || (mpdu[1] & 3) == 2;
}

/* UMAC 0x52a9ce sets state 4 after association. 0x50dde0 opens the
 * associated role's link (state 8); WFTP 0x109228 then enables its TRs. */
static bool link_open(unsigned role, const uint8_t *local, const uint8_t *peer)
{
    if (!local) {
        return false;
    }
    for (unsigned cpu = WFRP; cpu <= WFTP; cpu++) {
        const DataEngine *e = &dp.engine[cpu];
        int id = find_link(e, peer);

        if (id < 0 || e->links[id].state != 8 || e->role != role ||
            e->state != 2 || memcmp(local, e->mac, 6)) {
            return false;
        }
    }
    return true;
}

bool n1_host_station_link(const uint8_t *sta, const uint8_t *bssid)
{
    return link_open(N1_ROLE_STA, sta, bssid);
}

bool n1_host_ap_link(const uint8_t *bssid, const uint8_t *client)
{
    return link_open(N1_ROLE_AP, bssid, client);
}

/* The host opens one flow before the network scan. For an unbound
 * infrastructure STA, resolve the BSSID from the live link records
 * published by UMAC on both cores. Never keep a cached peer across a
 * disconnect or route through a wildcard, group or ambiguous link. */
static const uint8_t *flow_peer(void)
{
    const DataEngine *tx = &dp.engine[WFTP];
    static const uint8_t empty[6];
    const uint8_t *selected = NULL;

    for (unsigned cpu = WFRP; cpu <= WFTP; cpu++) {
        const DataEngine *e = &dp.engine[cpu];

        if (!e->tr.base || !e->cr.base || e->netif != tx->netif) {
            return NULL;
        }
    }
    if (tx->role != N1_ROLE_STA && tx->role != N1_ROLE_AP) {
        return NULL;
    }
    if (tx->role == N1_ROLE_AP || memcmp(tx->destination, empty, 6)) {
        return link_open(tx->role, tx->mac, tx->destination) ?
               tx->destination : NULL;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(tx->links); i++) {
        const DataLink *link = &tx->links[i];

        if (link->netif == tx->netif && link->state == 8 &&
            n1_host_station_link(tx->mac, link->peer)) {
            if (selected && memcmp(selected, link->peer, 6)) {
                return NULL;
            }
            selected = link->peer;
        }
    }
    return selected;
}

bool n1_datapath_ready(void)
{
    return flow_peer() != NULL;
}

/* These doorbells are handled by the two data cores, separately from
 * the UMAC door IRQ. A stale mailbox cannot advance an unmatched ring. */
void n1_datapath_door(unsigned db, uint16_t index)
{
    for (unsigned cpu = WFRP; cpu <= WFTP; cpu++) {
        DataEngine *e = &dp.engine[cpu];
        DataRing *r = db == e->tr.db ? &e->tr : &e->cr;

        if (r->base && db == r->db && index < r->depth) {
            r->door = index;
        }
    }
}

static bool get_transfer(DataEngine *e, DataTransfer *t)
{
    DataRing *tr = &e->tr, *cr = &e->cr;
    unsigned tail = lduw_le_p(tr->tail);
    unsigned head = lduw_le_p(cr->head);
    const uint8_t *td;

    if (tail >= tr->depth || head >= cr->depth || tail == tr->door ||
        lduw_le_p(tr->head) != tr->door || lduw_le_p(cr->tail) != cr->door ||
        (head + 1) % cr->depth == cr->door) {
        return false;
    }
    td = tr->base + tail * ACIPC_WIDTH;
    t->size = ldl_le_p(td) >> 8;
    t->token = ldl_le_p(td + 12);
    t->buffer = n1_host_buffer(ldq_le_p(td + 4), t->size);
    return t->buffer && t->token <= UINT16_MAX;
}

/* Reserve one CD before accepting the TD. Completion uses the common
 * 16-byte ACIPC form observed on UMAC services 1..4. Polling the coherent
 * CR producer is sufficient for the virtual host. */
static void complete(DataEngine *e, unsigned token, unsigned size, bool ok)
{
    DataRing *tr = &e->tr, *cr = &e->cr;
    unsigned tail = lduw_le_p(tr->tail);
    unsigned head = lduw_le_p(cr->head);
    uint8_t *cd;

    if (tail >= tr->depth || head >= cr->depth) {
        return;
    }
    cd = cr->base + head * ACIPC_WIDTH;
    stl_le_p(cd, (tr->id << 16) | (ok ? 0x401 : 1));
    stw_le_p(cd + 4, token);
    stw_le_p(cd + 6, size);
    stq_le_p(cd + 8, 0);
    stw_le_p(tr->tail, (tail + 1) % tr->depth);
    stw_le_p(cr->head, (head + 1) % cr->depth);
    n1_host_data_notify();
}

void n1_host_data_done(uint16_t token, bool sent)
{
    if (dp.pending && dp.token == token) {
        complete(&dp.engine[WFTP], token, dp.tx_len, sent);
        dp.pending = false;
        qemu_log_mask(LOG_UNIMP, "n1-data: WFTP completion token=%u sent=%d\n",
                      token, sent);
    }
}

static const uint8_t snap[] = { 0xaa, 0xaa, 3, 0, 0, 0 };

/* One best-effort, non-aggregated open 802.11 MSDU. Sequence numbers
 * belong to the transmitting processor. The socket transport omits FCS. */
bool n1_datapath_encap(int link, const uint8_t *frame, size_t frame_len,
                       uint8_t *mpdu, size_t *len)
{
    DataEngine *tx = &dp.engine[WFTP];
    bool ap = tx->role == N1_ROLE_AP;
    const uint8_t *peer = flow_peer();

    if (!frame || !mpdu || !len || frame_len < ETH_MIN || frame_len > ETH_MAX ||
        *len < frame_len + 18 || !peer || link != find_link(tx, peer) ||
        (ap && !(frame[0] & 1) && memcmp(frame, peer, 6)) ||
        memcmp(frame + 6, tx->mac, 6) || lduw_be_p(frame + 12) < 0x600) {
        return false;
    }
    /* ToDS: RA=BSSID, TA=STA, A3=DA. FromDS: RA=DA, TA=BSSID, A3=SA. */
    stw_le_p(mpdu, ap ? 0x0208 : 0x0108);
    stw_le_p(mpdu + 2, 0);
    memcpy(mpdu + 4, ap ? frame : peer, 6);
    memcpy(mpdu + 10, tx->mac, 6);
    memcpy(mpdu + 16, ap ? frame + 6 : frame, 6);
    stw_le_p(mpdu + 22, dp.sequence++ << 4);
    memcpy(mpdu + 24, snap, sizeof(snap));
    memcpy(mpdu + 30, frame + 12, frame_len - 12);
    *len = frame_len + 18;
    return true;
}

void n1_datapath_tx(void)
{
    DataEngine *tx = &dp.engine[WFTP];
    DataTransfer t;
    uint8_t mpdu[24 + sizeof(snap) + ETH_MAX - 12] = { 0 };
    size_t len = sizeof(mpdu);
    const uint8_t *peer = flow_peer();

    if (dp.pending || !peer || !get_transfer(tx, &t)) {
        return;
    }
    if (!n1_datapath_encap(find_link(tx, peer), t.buffer, t.size,
                           mpdu, &len)) {
        complete(tx, t.token, 0, false);
        return;
    }
    dp.pending = true;
    dp.token = t.token;
    dp.tx_len = t.size;
    qemu_log_mask(LOG_UNIMP, "n1-data: WFTP TX TR%u token=%u bytes=%zu "
                  "ethertype=%04x\n", tx->tr.id, t.token, len,
                  lduw_be_p(t.buffer + 12));
    /* The air backend can complete synchronously. */
    if (!n1_air_data_tx(mpdu, len, t.token)) {
        n1_host_data_done(t.token, false);
    }
}

/* Filter by the local BSS and station that the firmware admitted. In
 * ToDS the Ethernet DA can be broadcast while the receiver is the AP. */
static bool data_addresses(const uint8_t *mpdu)
{
    const DataEngine *rx = &dp.engine[WFRP];
    bool ap = rx->role == N1_ROLE_AP;
    const uint8_t *peer = flow_peer();

    return peer && (mpdu[1] & 3) == (ap ? 1 : 2) &&
           ((!ap && (mpdu[4] & 1)) || !memcmp(mpdu + 4, rx->mac, 6)) &&
           !memcmp(mpdu + 10, peer, 6);
}

/* AP and STA can negotiate QoS during association. A QoS Null frame
 * with Order set also carries the four-byte HT control field. */
static bool null_data(const uint8_t *mpdu, size_t len)
{
    if (!mpdu || len < 24 || (mpdu[22] & 15)) {
        return false;
    }
    switch (lduw_le_p(mpdu) & 0xc7ff) {
    case 0x0148:
        return len == 24;
    case 0x01c8:
        return len == 26;
    case 0x81c8:
        return len == 30;
    default:
        return false;
    }
}

static unsigned data_header(const uint8_t *mpdu, size_t len)
{
    unsigned fc, hdr;

    if (!mpdu || len < 32 || !data_addresses(mpdu)) {
        return 0;
    }
    fc = lduw_le_p(mpdu);
    hdr = (fc & 0x80) ? 26 : 24;
    if ((fc & 0xc47f) != 0x0008 || (mpdu[22] & 15) ||
        (hdr == 26 && (mpdu[24] & 0x80)) || len < hdr + 8 ||
        len > hdr + ETH_MAX - 6 ||
        memcmp(mpdu + hdr, snap, sizeof(snap)) ||
        lduw_be_p(mpdu + hdr + 6) < 0x600) {
        return 0;
    }
    return hdr;
}

/* rxc_fetch_host_data_callback 0x5a9d40 enables the IPv4/ICMP rule
 * pair at 0x42ecc108 for interface 0. Route matching MSDUs to UMAC's
 * native classifier only while those hardware bits are set. UMAC
 * 0x11b898 classifies the frame and 0x16e050 checks its configured
 * offload addresses. The processor model leaves the IP payload intact. */
static bool to_umac(const uint8_t *mpdu, size_t len, unsigned hdr)
{
    const uint8_t *ip = mpdu + hdr + 8;

    if (len >= hdr + 8 + 28 && lduw_be_p(ip - 2) == 0x0806 &&
        ldl_be_p(ip) == 0x00010800 && ldl_be_p(ip + 4) == 0x06040001) {
        /* Deliver requests while the interface has offload rules.
         * UMAC checks the ARP enable bitmap and target IPv4 itself. */
        return (get32(0x42ecc108) & 1) != 0;
    }
    if (len >= hdr + 8 + 40 && lduw_be_p(ip - 2) == 0x0800 &&
        ip[0] == 0x45 && ip[9] == 17 && lduw_be_p(ip + 2) >= 40 &&
        lduw_be_p(ip + 2) <= len - hdr - 8 && !(lduw_be_p(ip + 6) & 0xbfff) &&
        ldl_be_p(ip + 16) == 0xe00000fb && lduw_be_p(ip + 22) == 5353 &&
        lduw_be_p(ip + 24) >= 20 && lduw_be_p(ip + 24) == lduw_be_p(ip + 2) - 20) {
        return (get32(0x42ecc108) & 0x40) != 0;
    }
    if (lduw_be_p(ip - 2) == 0x0800 && n1_tcpka_rx(ip, len - hdr - 8)) {
        return true;
    }
    return len >= hdr + 8 + 28 && lduw_be_p(ip - 2) == 0x0800 &&
           ip[0] == 0x45 && ip[9] == 1 && lduw_be_p(ip + 2) >= 28 &&
           lduw_be_p(ip + 2) <= len - hdr - 8 &&
           !(lduw_be_p(ip + 6) & 0xbfff) && ip[20] == 8 && ip[21] == 0 &&
           (get32(0x42ecc108) & 3) == 3;
}

static void decap(const uint8_t *mpdu, size_t len, unsigned hdr, uint8_t *frame)
{
    bool to_ds = mpdu[1] & 1;

    memcpy(frame, mpdu + (to_ds ? 16 : 4), 6);
    memcpy(frame + 6, mpdu + (to_ds ? 10 : 16), 6);
    memcpy(frame + 12, mpdu + hdr + 6, len - hdr - 6);
}

bool n1_datapath_offload(const uint8_t *mpdu, size_t len, uint8_t *frame,
                         size_t *frame_len)
{
    unsigned hdr = data_header(mpdu, len);

    if (!hdr || !frame || !frame_len || *frame_len < len - hdr + 6 ||
        !to_umac(mpdu, len, hdr)) {
        return false;
    }
    decap(mpdu, len, hdr, frame);
    *frame_len = len - hdr + 6;
    return true;
}

bool n1_datapath_rx_busy(void)
{
    return dp.rx_busy;
}

bool n1_datapath_rx(const uint8_t *mpdu, size_t len)
{
    DataEngine *rx = &dp.engine[WFRP];
    DataTransfer t;
    unsigned hdr = data_header(mpdu, len);
    unsigned size;

    /* A station's Null Data keepalive has no MSDU and consumes no TR12
     * buffer. It still requires an active, matching AP/client link. */
    if (null_data(mpdu, len) && data_addresses(mpdu)) {
        dp.rx_busy = false;
        qemu_log_mask(LOG_UNIMP, "n1-data: WFRP RX null data\n");
        return true;
    }
    if (!hdr || to_umac(mpdu, len, hdr)) {
        dp.rx_busy = false;
        return false;
    }
    if (!rx->netif && rx->role == N1_ROLE_STA && !(mpdu[4] & 1) &&
        lduw_be_p(mpdu + hdr + 6) == 0x0800 &&
        n1_power_rx(mpdu + hdr + 8, len - hdr - 8)) {
        dp.rx_busy = true;
        return false;
    }
    if (!get_transfer(rx, &t)) {
        if (!dp.rx_busy) {
            qemu_log_mask(LOG_UNIMP, "n1-data: RX paused TR%u\n", rx->tr.id);
            dp.rx_busy = true;
        }
        return false;
    }
    dp.rx_busy = false;
    size = len - hdr + 6;
    if (size > t.size) {
        return false;
    }
    decap(mpdu, len, hdr, t.buffer);
    complete(rx, t.token, size, true);
    qemu_log_mask(LOG_UNIMP, "n1-data: WFRP RX TR%u token=%u bytes=%u "
                  "ethertype=%04x\n", rx->tr.id, t.token, size,
                  lduw_be_p(t.buffer + 12));
    return true;
}

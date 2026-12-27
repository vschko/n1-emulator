/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * umac_rom.c — synthesised UMAC mask-ROM runtime ("ext-kernel v2").
 *
 * The UMAC firmware calls 60 frozen entry points in 0x600000..0x600e68
 * through .data function pointers and direct BLs (the __ROM_DT veneer
 * table at 0x18fe00 is relocated by early boot).  This file implements
 * the synthesised ROM executed by the guest's own CPU:
 *
 *   - DSLL8 indexed doubly-linked lists (protocol
 *     decoded from the firmware's own WRKT worker-dispatch code,
 *     worker_thread.c).  Ops on a manager whose
 *     pool pointer is not yet initialised behave exactly like the old
 *     v1.0-e stub page (no-op / return 0) — firmware paths that run
 *     before DSLL8_Init see byte-identical stub behaviour.
 *   - Timer heaps for OS, HAL and MAC timeouts.
 *   - Everything else: honest fallback ("movs r0,#0; bx lr"), same
 *     behaviour as the pre-v2 stub page — until decoded.
 *
 * Entry thunks (4-byte B.W at the frozen VMAs) come from entries.S,
 * generated with the section table by gen.py.  All code lives at
 * 0x601000+; per-entry call counters live at 0x601f00.
 */
#include <stdint.h>
#include "entries.h"

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define NONE        0xFFu    /* empty handle / end-of-list sentinel */

/* stats build (N1_ROM_STATS_BUILD=1 via gcc -D): counters at
 * 0x443f08+4*idx, enabled by the host poking 1 into 0x443f00.
 * The default build is fully side-effect-free. */
#ifdef ROM_STATS_BUILD
#define ROM_STATS_EN  (*((volatile u32 *)0x443f00u))
#define ROM_STATS(i) \
    do { if (ROM_STATS_EN) { \
        (*((volatile u32 *)(0x443f08u + 4u * (i))))++; \
    } } while (0)
#else
#define ROM_STATS(i) do { } while (0)
#endif

/*
 * DSLL8 allocates separate storage for list links and item links. In
 * aciw 27.2b3, 0x4fec80 sets up a 0x10c-byte WRKT object with a manager
 * at +0xc8, four list records at +0xd4 and ten nodes at +0xe4. The
 * 0x14-byte WRKT payloads precede the manager and are not list nodes.
 * Independent allocations at 0x4fd420 and 0x4fd450 give the same
 * sizes for 3/11 and 6/129 lists/nodes. The fields inside the records
 * are private to this synthesized ROM.
 */
struct dsll8_list {
    u8 head, tail;
    u16 count;
};

struct dsll8_node {
    u8 list, next, prev, aux;
};

struct dsll8 {
    u8 nlists, nitems;
    u16 pad;
    struct dsll8_list *lists;
    struct dsll8_node *nodes;
};

_Static_assert(sizeof(struct dsll8_node) == 4, "DSLL8 node size");
_Static_assert(sizeof(struct dsll8_list) == 4, "DSLL8 list size");
#ifdef __arm__
_Static_assert(sizeof(struct dsll8) == 12, "DSLL8 manager size");
#endif

static void link_push_tail(struct dsll8 *m, u8 list, u8 item)
{
    struct dsll8_list *l = &m->lists[list];
    struct dsll8_node *n = &m->nodes[item];

    if (l->tail == NONE) {
        l->head = item;
    } else {
        m->nodes[l->tail].next = item;
    }
    n->prev = l->tail;
    n->next = NONE;
    n->list = list;
    l->tail = item;
    l->count++;
}

static void link_unlink(struct dsll8 *m, u8 item)
{
    struct dsll8_node *n = &m->nodes[item];
    struct dsll8_list *l = &m->lists[n->list];

    if (n->prev == NONE) {
        l->head = n->next;
    } else {
        m->nodes[n->prev].next = n->next;
    }
    if (n->next == NONE) {
        l->tail = n->prev;
    } else {
        m->nodes[n->next].prev = n->prev;
    }
    l->count--;
}

void impl_600662(struct dsll8 *m, u32 nlists, struct dsll8_list *lists,
                 u32 nitems, struct dsll8_node *nodes)
{
    ROM_STATS(EIDX_600662);
    if (!nlists || nlists > NONE || nitems > NONE) {
        return;
    }
    m->nlists = nlists;
    m->nitems = nitems;
    m->lists = lists;
    m->nodes = nodes;
    for (u32 i = 0; i < nlists; i++) {
        lists[i].head = NONE;
        lists[i].tail = NONE;
        lists[i].count = 0;
    }
    for (u32 i = 0; i < nitems; i++) {
        nodes[i].aux = 0;
        link_push_tail(m, 0, i);
    }
}

/* A zero-initialized manager has no lists and no items. Calls before
 * DSLL8_Init keep their legacy empty-manager return value of zero. */
u32 impl_60073a(struct dsll8 *m, u32 list)
{
    ROM_STATS(EIDX_60073a);
    return list < m->nlists ? m->lists[list].count : 0;
}

u32 impl_60074e(struct dsll8 *m, u32 list)
{
    ROM_STATS(EIDX_60074e);
    return list < m->nlists ? m->lists[list].head : 0;
}

u32 impl_600760(struct dsll8 *m, u32 list)
{
    ROM_STATS(EIDX_600760);
    return list < m->nlists ? m->lists[list].tail : 0;
}

u32 impl_600728(struct dsll8 *m, u32 item)
{
    ROM_STATS(EIDX_600728);
    return item < m->nitems ? m->nodes[item].list : 0;
}

u32 impl_600774(struct dsll8 *m, u32 item)
{
    ROM_STATS(EIDX_600774);
    return item < m->nitems ? m->nodes[item].next : 0;
}

u32 impl_600788(struct dsll8 *m, u32 item)
{
    ROM_STATS(EIDX_600788);
    return item < m->nitems ? m->nodes[item].prev : 0;
}

/* MngObj_WriteDone (0x14c8f8, 0x14c964) stores a blocking flag and
 * age in the fourth node byte. Converge (0x14cb2c) and watchdog read
 * it back after a list move. */
void impl_60079c(struct dsll8 *m, u32 item, u32 value)
{
    ROM_STATS(EIDX_60079c);
    if (item < m->nitems) {
        m->nodes[item].aux = value;
    }
}

void impl_6007a6(struct dsll8 *m, u32 item, u8 *value)
{
    ROM_STATS(EIDX_6007a6);
    *value = item < m->nitems ? m->nodes[item].aux : 0;
}

void impl_600722(struct dsll8 *m, u32 item, u32 list)
{
    ROM_STATS(EIDX_600722);
    if (item >= m->nitems || list >= m->nlists) {
        return;
    }
    link_unlink(m, item);
    link_push_tail(m, list, item);
}

void impl_60071c(struct dsll8 *m, u32 item, u32 list)
{
    impl_600722(m, item, list);
}

/*
 * Timer engine (TE) heap. Three clients share this ABI:
 *
 *  - OS clock (descriptor 0x2000def0, 66 IDs)
 *  - timeouts initialized at 0x14d218 (156 IDs)
 *  - HAL deadlines initialized at 0x4fd622 (161 IDs).
 *
 * sub_11e20c and sub_14cf3c test the byte at position[id] for zero
 * to determine inactivity. Aux bits 0:2 are the type (0x152424),
 * 3:4 the group (0x11e21c). The firmware compares times by signed
 * 32-bit subtraction. Keep a binary min-heap and use one-based
 * positions so zero always denotes a stopped timer.
 */
struct te_heap {
    u32 *time;
    u8 *position;
    u8 *ids;
    u8 *aux;
    u8 capacity;
    u8 count;
    u16 pad;
};

#ifdef __arm__
_Static_assert(sizeof(struct te_heap) == 20, "TE heap size");
#endif

void impl_60057c(struct te_heap *h, u32 n, u8 *position, u8 *ids,
                 u32 *time, u8 *aux)
{
    ROM_STATS(EIDX_60057c);
    h->capacity = n;
    h->count = 0;
    h->time = time;
    h->position = position;
    h->ids = ids;
    h->aux = aux;
    for (u32 i = 0; i < n; i++) {
        position[i] = 0;
        aux[i] = 0;
    }
}

static int te_before(struct te_heap *h, unsigned i, unsigned j)
{
    return (int32_t)(h->time[h->ids[i]] - h->time[h->ids[j]]) < 0;
}

static void te_swap(struct te_heap *h, unsigned i, unsigned j)
{
    u8 a = h->ids[i], b = h->ids[j];

    h->ids[i] = b;
    h->ids[j] = a;
    h->position[a] = j + 1;
    h->position[b] = i + 1;
}

static void te_fix(struct te_heap *h, unsigned i)
{
    while (i != 0) {
        unsigned p = (i - 1) / 2;

        if (!te_before(h, i, p)) {
            break;
        }
        te_swap(h, i, p);
        i = p;
    }
    while (2 * i + 1 < h->count) {
        unsigned child = 2 * i + 1;

        if (child + 1 < h->count && te_before(h, child + 1, child)) {
            child++;
        }
        if (!te_before(h, child, i)) {
            break;
        }
        te_swap(h, i, child);
        i = child;
    }
}

static void te_set(struct te_heap *h, u32 id, u32 deadline)
{
    if (id >= h->capacity) {
        return;
    }
    if (!h->position[id]) {
        if (h->count == h->capacity) {
            return;
        }
        h->ids[h->count] = id;
        h->position[id] = ++h->count;
    }
    h->time[id] = deadline;
    te_fix(h, h->position[id] - 1);
}

void impl_6002d0(struct te_heap *h, u32 id, u32 deadline)
{
    ROM_STATS(EIDX_6002d0);
    te_set(h, id, deadline);
}

void impl_600358(struct te_heap *h, u32 id, u32 deadline)
{
    ROM_STATS(EIDX_600358);
    if (id < h->capacity && h->position[id]) {
        te_set(h, id, deadline);
    }
}

void impl_600382(struct te_heap *h, u32 id, u32 deadline)
{
    ROM_STATS(EIDX_600382);
    te_set(h, id, deadline);
}

void impl_600314(struct te_heap *h, u32 id)
{
    unsigned i;

    ROM_STATS(EIDX_600314);
    if (id >= h->capacity || !h->position[id]) {
        return;
    }
    i = h->position[id] - 1;
    h->position[id] = 0;
    if (i != --h->count) {
        u8 last = h->ids[h->count];

        h->ids[i] = last;
        h->position[last] = i + 1;
        te_fix(h, i);
    }
}

void impl_600390(struct te_heap *h, u32 id)
{
    ROM_STATS(EIDX_600390);
    impl_600314(h, id);
}

u32 impl_60039c(struct te_heap *h, u32 id, u32 *out)
{
    ROM_STATS(EIDX_60039c);
    if (id >= h->capacity || !h->position[id]) {
        return 0;
    }
    *out = h->time[id];
    return 1;
}

static uint64_t te_expand(u32 deadline)
{
#ifdef __arm__
    volatile const u32 *clock = (volatile const u32 *)0x43c0c02cu;
    u32 hi, lo;

    do {
        hi = clock[0];
        lo = clock[1];
    } while (hi != clock[0]);
    uint64_t now = ((uint64_t)hi << 32) | lo;
#elif defined(TE_HOST_TEST)
    extern uint64_t te_test_clock;
    uint64_t now = te_test_clock;
#else
    uint64_t now = 0;
#endif
    return now + (int32_t)(deadline - (u32)now);
}

uint64_t impl_6003ba(u32 deadline)
{
    ROM_STATS(EIDX_6003ba);
    return te_expand(deadline);
}

u32 impl_6003ce(struct te_heap *h, u32 id, uint64_t *out)
{
    ROM_STATS(EIDX_6003ce);
    if (id >= h->capacity || !h->position[id]) {
        return 0;
    }
    *out = te_expand(h->time[id]);
    return 1;
}

void impl_6003f8(struct te_heap *h, u32 id, u8 *out)
{
    ROM_STATS(EIDX_6003f8);
    if (id < h->capacity) {
        *out = h->aux[id];
    }
}

void impl_60040a(struct te_heap *h, u32 id, u32 type)
{
    ROM_STATS(EIDX_60040a);
    if (id < h->capacity) {
        h->aux[id] = (h->aux[id] & ~7u) | (type & 7u);
    }
}

void impl_600426(struct te_heap *h, u32 id, u32 group)
{
    ROM_STATS(EIDX_600426);
    if (id < h->capacity) {
        h->aux[id] = (h->aux[id] & ~0x18u) | ((group & 3u) << 3);
    }
}

u32 impl_600444(struct te_heap *h, u8 *id)
{
    ROM_STATS(EIDX_600444);
    if (!h->count) {
        return 0;
    }
    *id = h->ids[0];
    return 1;
}

/* 0x14e706 requests the nearest non-local timer during idle. Group
 * zero is used by local MAC work, while the long-running HAL timer
 * installed at 0x4fd6c2 belongs to group one. */
u32 impl_6004b0(struct te_heap *h, u8 *id)
{
    unsigned best = h->count;

    ROM_STATS(EIDX_6004b0);
    for (unsigned i = 0; i < h->count; i++) {
        if ((h->aux[h->ids[i]] & 0x18) &&
            (best == h->count || te_before(h, i, best))) {
            best = i;
        }
    }
    if (best == h->count) {
        return 0;
    }
    *id = h->ids[best];
    return 1;
}

/* ------------------------------------------------------------------ */
/* coreif work-queue family: 0x600816 append, 0x600872 peek-head,     */
/* 0x6007d2 dequeue-head, 0x60086e count, 0x60083e splice.            */
/*                                                                    */
/* The UMAC call sites use a three-word list header.                */
/* {head, tail, cnt} lives in firmware memory: the queue objects      */
/* (coreif+8+q*0xc) and stack-local lists alike --                    */
/* coreif_flush_engine_queues zeroes two 0xc-byte locals and uses     */
/* them at once, and 0x60083e receives one BY VALUE in r1..r3.        */
/*                                                                    */
/* Links are kept OUT of the nodes: a WQE node carries its BUFFX      */
/* pointer at +0x48 and the debug state ring at +0x54, so no field    */
/* beyond the firmware's own is free.  A private table here maps      */
/* node -> {next, prev}.                                              */
/*                                                                    */
/* ABI: r0-r3/r12 clobbered, r4-r11 preserved (the flush function     */
/* holds the OS-mutex state in r8 across a whole sequence).           */
/* ------------------------------------------------------------------ */
#define WQL_SLOTS 256
/* Runtime switch in the ROM window: 0 (the image default) keeps the old
 * stub-page behaviour (append no-op, peek/count/dequeue return 0), 1
 * enables the real queues.  The emulator pokes it (N1_ROM_QUEUES=1). */
#ifdef WQ_HOST_TEST
extern u32 wq_flag_cell;                /* host-side unit test build */
#define WQ_ON  (wq_flag_cell)
#else
#define WQ_ON  (*(volatile u32 *)0x601fe0u)
#endif
struct wqlist { u32 head; u32 tail; u32 cnt; };
struct wqlink { u32 node; u32 next; u32 prev; };
#ifdef __arm__
#define WQL_SEC __attribute__((section(".wql")))   /* SRAM, see rom.ld */
#else
#define WQL_SEC                         /* host-side unit test build */
#endif
static struct wqlink wql[WQL_SLOTS] WQL_SEC;

static struct wqlink *wql_of(u32 node)
{
    unsigned i;

    for (i = 0; i < WQL_SLOTS; i++) {
        if (wql[i].node == node) {
            return &wql[i];
        }
    }
    return 0;
}

static struct wqlink *wql_new(u32 node)
{
    unsigned i;

    for (i = 0; i < WQL_SLOTS; i++) {
        if (wql[i].node == 0) {
            wql[i].node = node;
            wql[i].next = 0;
            wql[i].prev = 0;
            return &wql[i];
        }
    }
    return 0;
}

/* append at the TAIL (FIFO with the head-dequeue); the return value
 * is ignored by every caller */
void impl_600816(struct wqlist *q, u32 item)
{
    struct wqlink *l, *t;

    ROM_STATS(EIDX_600816);
    if (!WQ_ON || q == 0 || item == 0) {
        return;             /* never done by the firmware */
    }
    /* a slot already held by this node is stale (the firmware zeroed a
     * list header without draining it): reuse it rather than leak */
    l = wql_of(item);
    if (l == 0) {
        l = wql_new(item);
    }
    if (l == 0) {
        return;             /* private table exhausted: item dropped */
    }
    l->next = 0;
    l->prev = 0;
    t = q->tail ? wql_of(q->tail) : 0;
    if (t != 0) {
        t->next = item;
        l->prev = q->tail;
    }
    q->tail = item;
    if (q->head == 0) {
        q->head = item;
    }
    q->cnt++;
}

/* head node without removing it, 0 when empty */
u32 impl_600872(struct wqlist *q)
{
    ROM_STATS(EIDX_600872);
    return (WQ_ON && q) ? q->head : 0;
}

/* number of nodes, 0 when empty */
u32 impl_60086e(struct wqlist *q)
{
    ROM_STATS(EIDX_60086e);
    return (WQ_ON && q) ? q->cnt : 0;
}

/* remove the head: stores the node in *out and returns 1; 0 when
 * empty (leaving *out untouched) */
u32 impl_6007d2(struct wqlist *q, u32 *out)
{
    struct wqlink *l, *ln;
    u32 n, nx;

    ROM_STATS(EIDX_6007d2);
    if (!WQ_ON || q == 0 || q->head == 0) {
        return 0;
    }
    n = q->head;
    l = wql_of(n);
    nx = l ? l->next : 0;
    if (l != 0) {
        l->node = 0;
    }
    q->head = nx;
    if (nx == 0) {
        q->tail = 0;
    } else {
        ln = wql_of(nx);
        if (ln != 0) {
            ln->prev = 0;
        }
    }
    if (q->cnt != 0) {
        q->cnt--;
    }
    if (out != 0) {
        *out = n;
    }
    return 1;
}

/* splice a whole chain (given by value as {head, tail, cnt}) onto the
 * tail of dst, order-preserving; the caller abandons the source */
void impl_60083e(struct wqlist *dst, u32 src_head, u32 src_tail, u32 src_cnt)
{
    struct wqlink *dt, *sh;

    ROM_STATS(EIDX_60083e);
    if (!WQ_ON || dst == 0 || src_head == 0) {
        return;
    }
    sh = wql_of(src_head);
    dt = dst->tail ? wql_of(dst->tail) : 0;
    if (dt != 0) {
        dt->next = src_head;
        if (sh != 0) {
            sh->prev = dst->tail;
        }
    } else {
        dst->head = src_head;
        if (sh != 0) {
            sh->prev = 0;
        }
    }
    dst->tail = src_tail;
    dst->cnt += src_cnt;
}

/*
 * Queue with caller-supplied nodes. 0x4f908a loads the initializer via
 * 0x2001d708 for each of three 0x144-byte stream objects. The first
 * 12 bytes precede 11 nodes of 8 bytes, then 11 payloads of 0x14.
 * The stream handler reads head at +0 and payload at node+4. +8 in
 * the header is reserved for the sorted variant's ranking function
 * (0x4fe2ce), so keep the unused nodes chained through +4.
 */
struct stream_node {
    struct stream_node *next;
    void *entry;
};

struct stream_queue {
    struct stream_node *head, *available;
    int32_t (*rank)(void *);
};

#ifdef __arm__
_Static_assert(sizeof(struct stream_node) == 8, "stream node");
_Static_assert(sizeof(struct stream_queue) == 12, "stream queue");
#endif

void impl_600882(struct stream_queue *q, struct stream_node *nodes, u32 count)
{
    ROM_STATS(EIDX_600882);
    if (!WQ_ON || !q) {
        return;
    }
    q->head = 0;
    q->available = 0;
    while (nodes && count) {
        struct stream_node *n = &nodes[--count];

        n->entry = 0;
        n->next = q->available;
        q->available = n;
    }
}

/* 0x112f04 enqueues a pointer to the command just copied at +0x64. */
struct stream_node *impl_6008ec(struct stream_queue *q, void *entry)
{
    struct stream_node *n, **slot;

    ROM_STATS(EIDX_6008ec);
    if (!WQ_ON || !q || !q->available || !entry) {
        return 0;
    }
    n = q->available;
    q->available = n->next;
    for (slot = &q->head; *slot; slot = &(*slot)->next) {
    }
    n->entry = entry;
    n->next = 0;
    *slot = n;
    return n;
}

/* ScanController installs its rank function at queue+8 (0x4fe2ce).
 * 0x510970 compares the ranks and preempts a larger value. */
struct stream_node *impl_60092a(struct stream_queue *q, void *entry)
{
    struct stream_node *n, **slot;
    int32_t priority;

    ROM_STATS(EIDX_60092a);
    if (!WQ_ON || !q || !q->available || !q->rank || !entry) {
        return 0;
    }
    priority = q->rank(entry);
    for (slot = &q->head; *slot && q->rank((*slot)->entry) <= priority;
         slot = &(*slot)->next) {
    }
    n = q->available;
    q->available = n->next;
    n->entry = entry;
    n->next = *slot;
    *slot = n;
    return n;
}

/* 0x511ac0 and 0x510da8 reference a queued request by its address. */
struct stream_node *impl_6009ba(struct stream_queue *q, void *entry)
{
    ROM_STATS(EIDX_6009ba);
    if (WQ_ON && q && entry) {
        for (struct stream_node *n = q->head; n; n = n->next) {
            if (n->entry == entry) {
                return n;
            }
        }
    }
    return 0;
}

/* 0x112d48, 0x510b4a, 0x511aca remove a node, leaving the actual
 * command payload in caller-owned memory. */
void impl_600980(struct stream_queue *q, struct stream_node *node)
{
    ROM_STATS(EIDX_600980);
    if (!WQ_ON || !q || !node) {
        return;
    }
    for (struct stream_node **p = &q->head; *p; p = &(*p)->next) {
        if (*p == node) {
            *p = node->next;
            node->entry = 0;
            node->next = q->available;
            q->available = node;
            return;
        }
    }
}

/*
 * 0x4f68c4 passes the two-byte CoreIF route and a four-word descriptor
 * on its stack. The NAN instance loop at 0x538174 advances by 0x18 bytes.
 * NTFFSM_HandleEvent consumes interface +4, callback +8, completion tag
 * +12 and flow +16. The last word holds pending notification flags.
 */
struct ntffsm {
    u8 route[2];
    u8 pad[2];
    u32 config[4];
    u32 pending;
};

_Static_assert(sizeof(struct ntffsm) == 0x18, "NTFFSM context");

u32 impl_6009c6(struct ntffsm *ctx, const u8 *route, const u32 *config)
{
    ROM_STATS(EIDX_6009c6);
    ctx->route[0] = route[0];
    ctx->route[1] = route[1];
    ctx->pad[0] = ctx->pad[1] = 0;
    for (unsigned i = 0; i < 4; i++) {
        ctx->config[i] = config[i];
    }
    ctx->pending = 0;
    return 0;
}

/* The executable RAM counterpart at 0x14afba indexes its transition
 * table using the byte at +16, then updates it before calling the action.
 * The ROM getter at 0x60018c has one Thumb instruction and a return. */
u32 impl_60018c(const u8 *fsm)
{
    ROM_STATS(EIDX_60018c);
    return fsm[16];
}

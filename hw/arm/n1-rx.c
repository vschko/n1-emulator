/*
 * Apple N1 Wi-Fi research machine — RX frame injection (v1.0-ba).
 *
 * Puts arbitrary 802.11 frames into the UMAC RX completion ring so the
 * firmware runs them through ctm_rx_completion (0x11bb88, thumb) —
 * the classifier/MLME pipeline.  This is the receive half of the
 * test rig (the TX half is the txcap hook).
 *
 * UMAC address map for 24B5099f:
 *   gate (u32)            0x2003a650   bit16 must be set (else assert
 *                                        trap 0x1bba0), bit17 must be
 *                                        set (else assert trap) and
 *                                        ctx[0x74] must be 0 for the
 *                                        main path (bit17 set +
 *                                        ctx[0x74]!=0 -> clean skip).
 *                                        Low u16 = door selector; the
 *                                        natural value 0x10e makes the
 *                                        consumer update MMIO reg
 *                                        0x10e (0x43c3c000+0x21c) on
 *                                        exit.
 *   ring cell base ptr    0x2003a654   -> 0x4031a0 at runtime
 *   ring depth (u16)      0x2003a65a   -> 13
 *   window alias          0x2003a668   (+0x1aa widx, +0x1ae ridx)
 *   widx (u16)            0x2003a812   producer cursor
 *   ridx (u16)            0x2003a816   consumer cursor
 *   shadow cells          0x2003ab80   + idx*0x20 copies
 *   delivery queue        0x20044694   5 slots, count u32 @0x200446b0
 *                                        (filled >=4 -> trap: defer)
 *   ctx                   *(u32*)0x2001d540, counters +0x2c (frames
 *                                        accepted), +0x4c (cells
 *                                        processed, confirmed in the
 *                                        consumer disasm), +0x118
 *                                        (frames delivered)
 *   WQE array             *(u32*)0x2001d544 -> 0x20038580, stride
 *                                        0x80, <=23 entries; base
 *                                        index u8 @+0xd14 (0x20039294)
 *   WQE                   +0x02 self idx, +0x10 status (5 = FCS
 *                                        fail, 0xB = decrypt fail),
 *                                        +0x1d flags, +0x48 -> buffer
 *                                        block, +0x54 u8[8] state
 *                                        ring, +0x5c cursor.  The
 *                                        state at [(cursor-1)&7] must
 *                                        be 0x13 (RX-armed) or the
 *                                        consumer asserts (udf).
 *   buffer block (BUFFX)  *(u32*)(WQE+0x48): +0x02 u16 MPDU offset
 *                                        (0x60, asserted then
 *                                        rewritten), +0x04 low nibble
 *                                        must be 0xF (else udf),
 *                                        +0x11 SNR (<=2 -> forced 2),
 *                                        +0x12 u16 freq MHz (0 ->
 *                                        2412; 2407..7116 valid),
 *                                        +0x16/+0x17/+0x5b RSSI a/b/c,
 *                                        +0x53 phy-if (bits0-5 idx,
 *                                        bits6-7 phymode; 0x41 works),
 *                                        +0x60 = the MPDU itself.
 *   ring cell (0x20)      +0 u32 tag (tag>>17 must be > 0x86; write
 *                                        0xFFFF0000), +3 u8 class
 *                                        (0x25..0x2c special, else
 *                                        generic; use 0x00), +4 u8
 *                                        WQE index (must equal WQE
 *                                        +0x02 and lie in
 *                                        [base..base+11]), +6 u24
 *                                        length = 0x60 + frame len,
 *                                        +0xd u8 len-addend/mpdu-off
 *                                        bits (0), +0xf u8 flag (0),
 *                                        +0x1c u32 rate info (0).
 *   trigger               force PC=0x11bb88 (even; the T bit lives in
 *                                        PSTATE) from the supervisor
 *                                        F1 idle window — pc in
 *                                        [0x14145c..0x141466], thread
 *                                        mode (env.v7m.exception==0),
 *                                        lr==0x118ebb, sp in
 *                                        [0x2000cf00..0x2000d100];
 *                                        return address LR=0x118ecd
 *                                        (same recipe as the working
 *                                        N1_GCALL injector).  A
 *                                        natural consumer call (the
 *                                        firmware polls the gate) is
 *                                        preferred and detected first.
 *
 * env:
 *   N1_RX_INJECT="hexframe[,hexframe2...]"  frames to inject; unset =
 *                                           inert.  Empty string or
 *                                           "default" = built-in
 *                                           probe request
 *                                           4000 ffffffffffff
 *                                           aabbccddeeff fffffffffff
 *                                           f 0000.
 *   N1_RX_DELAY=ms     wait after stage 0x64 before the first frame
 *                      (default 1000)
 *   N1_RX_INTERVAL=ms  gap between frames (default 1000)
 *   N1_RX_GATE_MASK    gate OR-mask (default 0x0003100E = bit16|bit17|
 *                      door 0x10e)
 *   N1_RX_FREQ=MHz     band field (default 2412)
 *   N1_RX_PHYIF        block+0x53 (default 0x41)
 *   N1_RX_REARM=0|1    re-arm the WQE state (write 0x13 back into
 *                      state[(cursor-1)&7]) when no armed WQE is left
 *                      (default 1)
 *   N1_RX_SCRATCH=0|1  run every forced consumer chain on the private
 *                      scratch stack (v1.0-dr, default 1; the legacy
 *                      direct-PC rewrite on the shared supervisor
 *                      window is the stale-pop HardFault generator).
 *
 * The n1-wifi progress timer calls n1_rx_try_inject() via hw/arm/n1.h.
 *
 * Copyright (c) 2026 Vladislav Shevchenko and contributors
 * Licensed under the GNU GPL, version 2 or later.
 */

#include "qemu/osdep.h"
#include <string.h>
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "hw/core/boards.h"
#include "system/address-spaces.h"
#include "target/arm/cpu.h"
#include "hw/arm/n1.h"
#include "n1-air.h"
#include "n1-datapath.h"
#include "n1-host.h"
#include "n1-lmac.h"

/* ---- firmware addresses (live image, BN-verified) ---------------- */
#define RXA_CTX_CELL   0x2001d540u
#define RXA_GATE       0x2003a650u
#define RXA_RING_BASE  0x2003a654u
#define RXA_RING_SIZE  0x2003a65au
#define RXA_WINDOW     0x2003a668u
#define RXA_WIDX       0x2003a812u
#define RXA_RIDX       0x2003a816u
#define RXA_SHADOW     0x2003ab80u
#define RXA_QUEUE_CNT  0x200446b0u
#define RXA_WQEARR     0x2001d544u

#define RX_CONSUMER    0x11bb88u   /* thumb entry |1 = 0x11bb89 */
#define RX_F1_LO       0x14145cu   /* supervisor idle window */
#define RX_F1_HI       0x141466u
#define RX_F1_LR       0x118ebbu   /* window signature */
#define RX_F1_RET      0x118ecdu   /* clean re-entry after the call */
#define RX_IDLE_LO     0x17aa1eu   /* fallback: wfi idle loop */
#define RX_IDLE_HI     0x17aa34u

/*
 * v1.0-ch: auth-response TX follow-up (N1_TX_RESP=1).  The injected
 * auth is parsed and booked by the consumer, but the response frame
 * is generated by the AP MLME state machine (SAPCOD 0x550000+,
 * Builder_ApAuthResponseFrame/APMLME_SmSendAuthResp) which NEVER
 * runs in this emulator (no OS tick -> no context switches -> only
 * the F1 supervisor thread executes; verified by a 20 s trace with
 * a window over the whole SAPCOD segment: zero hits).  The harness
 * therefore plays the SME decision (auth seq-1 -> answer seq-2) and
 * lets the FIRMWARE'S OWN worker TX entry do the transmission:
 *   0x11cca4(frame, len, cell)  generic send (MLME task 0x11aa1e
 *                              calls it with (item-buffer, item.len,
 *                              item+8))
 *     -> 0x11d348 mempool_new_buf: desc @0x2003ad00+0x30*cell[34]
 *        (cap check, busy bit, len, rate 0x10f654, memcpy of the
 *        frame into desc->buf)
 *     -> 0x11cc78 ctm_try_waiting_list(ring)
 *     -> 0x11b5a0 ctm_send_core_buf(ring, buf): ring = 1 +
 *        cell[33] (TR[ring] @0x2003a820+0xc*r must have flags bit0
 *        set; mgmt ring 1 = cells 0x403cb0, depth 9, dbIdx 0x111),
 *        writes the 0x20 ring cell + RMW-publishes the producer
 *        tail doorbell 0x43c3c000+2*dbIdx — TXCAP v2 captures it.
 * Cell layout (work item +8 view): +8 payload ptr, +32 class (!=4
 * avoids the EAPOL unicast path), +33 ring-1, +34 desc idx, +35
 * rate-flags.  Scratch: 0x200a1100 frame / 0x200a1200 cell (writable
 * RAM past __DATA, same area the v1.0-bb trampoline used).
 */
#define TXA_SEND       0x11cca4u   /* generic send (thumb) */
#define TXA_FRAME      0x200a1100u
#define TXA_CELL       0x200a1200u
#define TXA_CELL_SZ    0x30

/*
 * MLME work-path cells (v1.0-cb/cg, disasm-verified on the live __TEXT;
 * thumb `add rN,pc` aligns to 4, so the literal targets are exact):
 *   ctx table r9 = 0x2003857e (literal@0x11aaa8 + pc 0x11a8f0),
 *             per-ifidx MLME ctx @ r9+ifidx*0x80 (= WQE(k)-2 when the
 *             WQE array *(u32*)0x2001d544 = 0x20038580 is used);
 *   0x1192a8(ifidx,type) get-buffer: [r9+ifidx*0x80 + 0x48] +
 *             (type==1 ? 0x18 : 0x20) (16-aligned else udf);
 *   work queues @0x20038580+ifidx*0x38+0xa80: {u8 widx, u8 ridx,
 *             u8 count, u8 mod, u32 items[]} — peek 0x119224 (no
 *             advance), pop 0x119198 (advances ridx mod, count--),
 *             enqueue 0x119120(item,ifidx);
 *   0x11a8d4  MLME task: loop ifidx 0..0xb:
 *             (1) bitmap u32 @r9+0xd10 = 0x2003928e: bit(ifidx) must
 *                 be set AND ifidx<=10 AND (1<<ifidx)&0x611 (={0,4,
 *                 9,10}), else next;
 *             (2) peek; if item: state = 0x11ad80(ifidx) (pure code:
 *                 {4,10}->1, 0->0, else 2);
 *             (3) gate bl 0x101600 == 1 iff *(u8*)0x2000a9e6 < 2
 *                 (else the pop path);
 *             (4) state in {1,2}: peek again; HWL-log + host-sleep
 *                 notify (item stays queued!);
 *             gate-fail/state-0 path 0x11a9f8: POP via 0x119198 ->
 *             0x11a9a0: htm_wqe_append 0x1190ec(state, ctx) appends
 *             ctx to the per-STATE list @r9+0xce8+state*4 (chain
 *             +0x50), then WQE event writer 0x119658(ifidx, 20/21).
 *   per-state lists @0x20039266+state*4 (state 0..2), ctx chain +0x50.
 */
#define MLA_QTABLE     0x2003857eu  /* MLME ctx table (r9, stride 0x80) */
#define MLA_PTABLE     0x20038580u  /* work-queue table (stride 0x38) */
#define MLA_GATEBYTE   0x2000a9e6u  /* 0x101600 returns 1 iff byte < 2 */
#define MLA_BITMAP     0x2003928eu  /* enabled-ifidx bitmap (r9+0xd10) */
#define MLA_QSTRIDE    0x80
#define MLA_PSTRIDE    0x38
#define MLA_STLIST     0x20039266u  /* per-state ctx lists (r9+0xce8) */
#define MLA_POOL       0x20038580u  /* WQE array view (allocator pool) */
#define MLA_POOLCNT    0x20088d0cu  /* allocator next-index counter */

#define RX_WQE_N       23
#define RX_WQE_STRIDE  0x80
#define RX_BASE_IDX_O  0xd14       /* u8 inside the WQE array */
#define RX_CELL_STRIDE 0x20
#define RX_MPDU_OFF    0x60
#define RX_LEGACY_MAX  512
#define RX_POST_SIZE   0x7e8 /* htm_prepare_realloc(…, 2024, …) */

/* consumer states */
enum {
    RXS_OFF = 0,     /* no env -> inert */
    RXS_PARSE,       /* first call: parse env */
    RXS_WAITSTAGE,   /* wait for UMAC stage 0x64 */
    RXS_WAITDELAY,   /* wait N1_RX_DELAY after 0x64 */
    RXS_PREP,        /* build cell + block + gate now */
    RXS_WAITNAT,     /* give the natural poll a chance */
    RXS_TRIG,        /* force PC into the consumer */
    RXS_REACT,       /* watch the firmware reaction */
};

typedef struct RxFrame {
    uint8_t bytes[RX_POST_SIZE - RX_MPDU_OFF];
    int len;
    bool ethernet; /* WFRP decapped MSDU for the firmware IP classifier */
    uint8_t link;
    N1AirRxInfo info;
} RxFrame;

static struct {
    int state;
    RxFrame frames[16];
    int nframes, frame_i;
    uint64_t t_stage, t_prep, t_done;
    uint32_t gate_mask, freq;
    uint8_t phyif;
    int rearm;
    uint8_t descfld;                             /* cell[0xe] low 3 */
    int delay_ms, interval_ms;
    /* snapshot for reaction detection */
    uint32_t ctx, c2c, c4c, c118;
    uint16_t ridx, widx_at_prep;
    uint32_t ctx4c_at_prep;
    int wqe_idx, slot_idx;
    uint32_t wqe;
    uint8_t wqe_status, wqe_flags, wqe_state;
    uint32_t qcnt;
    bool shadow_seen, react_logged;
    int wqe_forced;                               /* -1 = auto */
    struct {                                       /* N1_RX_POKE */
        uint32_t va;
        uint32_t val;
        uint8_t size;
    } pokes[16];
    int npokes;
    uint64_t last_mlmescan;
    int tx_resp;                                 /* N1_TX_RESP (dflt 1) */
    int tx_state;                                /* 0 off,1 arm,2 done */
    int tx_no_spin;                              /* N1_TX_SPIN opt-in */
    RxFrame txframe;                             /* response to send */
    bool force_done;                             /* v1.0-cp N1_FORCECALL */
    int scratch_mode;                            /* v1.0-dr resolved env */
    bool scratch_pend;                           /* scratch call in flight */
    uint64_t t_scratch;                          /* when it was armed */
    int native;                                  /* v1.0-ds N1_RX_NATIVE */
    int native_raised;                           /* event raised this frame */
    int bootstrapped;                            /* v1.0-dv initial post */
    bool air;                                    /* Unix MPDU stream */
    bool host;                                   /* ACIPC-backed RX */
    unsigned next_wqe;
    uint32_t posted[RX_WQE_N];
    uint16_t capacity[RX_WQE_N];
    QEMUTimer *air_timer;
} rx = {
    .state = RXS_PARSE,      /* first call parses N1_RX_INJECT */
    .ridx = 0xffff,
    .qcnt = 0xffffffff,
    .wqe_forced = -1,
    .tx_no_spin = 1,
};

/* ---- small helpers ---------------------------------------------- */
static uint32_t rx_rd32(uint32_t va)
{
    uint32_t v = 0;

    cpu_physical_memory_read(va, &v, 4);
    return v;
}

/* Same hardware timebase as TMR_GetGlobalTimeBaseTicks (0x11e508). */
uint64_t n1_rx_global_ticks(void)
{
    uint32_t hi = rx_rd32(0x4000021c) & 0x0fffffff;
    uint32_t lo = rx_rd32(0x40000218);
    uint32_t check = rx_rd32(0x4000021c) & 0x0fffffff;

    if (hi != check) {
        hi = check;
        lo = rx_rd32(0x40000218);
    }
    return (uint64_t)hi << 32 | lo;
}

static uint16_t rx_rd16(uint32_t va)
{
    uint16_t v = 0;

    cpu_physical_memory_read(va, &v, 2);
    return v;
}

static uint8_t rx_rd8(uint32_t va)
{
    uint8_t v = 0;

    cpu_physical_memory_read(va, &v, 1);
    return v;
}

static void rx_wr32(uint32_t va, uint32_t v)
{
    cpu_physical_memory_write(va, &v, 4);
}

static void rx_wr16(uint32_t va, uint16_t v)
{
    cpu_physical_memory_write(va, &v, 2);
}

static void rx_wr8(uint32_t va, uint8_t v)
{
    cpu_physical_memory_write(va, &v, 1);
}

static int rx_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Parse one comma-separated hex frame; returns consumed length. */
static const char *rx_parse_frame(const char *s, RxFrame *f)
{
    int n = 0, hi = -1;
    int limit = rx.host ? sizeof(f->bytes) : RX_LEGACY_MAX;

    while (*s && *s != ',') {
        int v = rx_hex_nibble(*s);

        if (v < 0) {
            s++;
            continue;
        }
        if (hi < 0) {
            hi = v;
        } else if (n < limit) {
            f->bytes[n++] = (hi << 4) | v;
            hi = -1;
        } else {
            hi = -1;
        }
        s++;
    }
    f->len = n;
    return s;
}

/* ---- WQE discovery ---------------------------------------------- */
/* Find an RX-armed WQE: self-idx consistent, state[(cursor-1)&7] ==
 * 0x13, index within [base .. base+11].  Returns the WQE index or
 * -1. */
static int rx_find_armed_wqe(uint32_t arr, uint8_t base, int *slot_out)
{
    int k, hit = -1, hits = 0;

    for (int i = 0; i < RX_WQE_N; i++) {
        k = (rx.next_wqe + i) % RX_WQE_N;
        uint32_t w = arr + (uint32_t)k * RX_WQE_STRIDE;
        uint8_t self = rx_rd8(w + 2);
        uint8_t cursor = rx_rd8(w + 0x5c);
        uint8_t st = rx_rd8(w + 0x54 + ((cursor - 1) & 7));

        if (self == (uint8_t)k && st == 0x13 &&
            (!rx.host || rx.posted[k]) &&
            k >= base && k <= base + 11) {
            hits++;
            if (hit < 0) {
                hit = k;
                if (slot_out) {
                    *slot_out = k - base;
                }
            }
        }
    }
    if (hits > 1) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN %d armed WQEs,"
                      " using #%d\n", hits, hit);
    }
    return hit;
}

/* One-shot diagnostic dump of the WQE array (throttled). */
static void rx_dump_wqes(uint32_t arr, uint8_t base)
{
    static uint64_t last;
    uint64_t now = qemu_clock_get_ms(n1_harness_clock());
    int k;

    if (now - last < 5000) {
        return;
    }
    last = now;
    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN WQE dump (arr=0x%x"
                  " base=%u):\n", arr, base);
    for (k = 0; k < RX_WQE_N; k++) {
        uint32_t w = arr + (uint32_t)k * RX_WQE_STRIDE;
        uint8_t self = rx_rd8(w + 2);
        uint8_t cursor = rx_rd8(w + 0x5c);
        uint8_t st[8];
        uint32_t blk = rx_rd32(w + 0x48);

        cpu_physical_memory_read(w + 0x54, st, 8);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN wqe[%02d] self=%3u"
                      " status=0x%02x flags=0x%02x cur=%u st=%02x %02x"
                      " %02x %02x %02x %02x %02x %02x blk=0x%x"
                      "%s\n", k, self, rx_rd8(w + 0x10),
                      rx_rd8(w + 0x1d), cursor,
                      st[0], st[1], st[2], st[3],
                      st[4], st[5], st[6], st[7], blk,
                      self == (uint8_t)k && k >= base &&
                      k <= base + 11 ? " *" : "");
    }
}

/* ---- v1.0-dv: the peer consumer side of the free-buffer rings ----
 * The UMAC posts handed-out buffers as 16-byte cells on the class
 * free rings (ctm_send_core_buf 16-byte branch): producer cursor
 * u16 at 0x2003a668+2*ring, PEER-consumed index ("shadow") u16 at
 * 0x2003a6f6+2*ring, cell {+0 flags|marker<<8, +4/+8 buffer addr
 * (window form), +0xC u16 class}.  Nothing in the UMAC ever
 * advances the shadow after boot - only the RX CPU (the peer) does.
 * While shadow == producer+1 the ring reads "full" and every
 * re-post fails with tracker state 0x12 (then 0x17 takeback) -
 * exactly the frame-2 stop.  The peer consumes [shadow, producer)
 * and writes shadow = producer; after that the UMAC's own re-post
 * succeeds and re-arms the WQE (state 0x13) for the next frame. */
/* v1.0-dv bootstrap: the boot's own ctm_send_core_buf posts never
 * run in the emulator (the COREIF enqueue lane is synthesized ROM
 * stubs), so the free rings start empty and the RX side has nothing
 * to consume.  The peer performs the dead producer's memory writes
 * ONCE for the initial hand-out of WQE 0: the 16-byte cell
 * {marker 0xE8<<8, buffer address in window form, class 0},
 * producer cursor bump, door publish, and the tracker write
 * (state 0x13 + cursor + timestamp) that the producer's
 * htm_debug_wqe_track(class, 0x13) would do.  Everything AFTER this
 * one-time hand-out is the firmware's own cycle: the consumer's
 * finish runs htm_prepare_realloc -> ctm_send_core_buf (real UMAC
 * code, executed natively) and re-arms the WQE for the next frame. */
static void rx_peer_bootstrap_post(void)
{
    uint32_t arr = rx_rd32(0x2001d544u);
    uint32_t w0 = arr + 0u * 0x80u;
    uint32_t elem = rx_rd32(w0 + 0x48u);
    uint32_t winbase = rx_rd32(0x2001d514u);
    uint32_t wa = (elem >= winbase) ?
                  (0x43400000u + ((elem - winbase) & 0xfffffu)) : elem;
    int r = -1;
    uint32_t base = 0, door = 0;
    uint16_t depth = 0, prod = 0;
    int ci;

    for (ci = 0; ci < 16; ci++) {
        uint32_t fl = rx_rd32(0x2003a820u + 0xcu * (uint32_t)ci);

        if (fl & (1u << 17)) {
            r = ci;
            base = rx_rd32(0x2003a824u + 0xcu * (uint32_t)ci);
            depth = rx_rd16(0x2003a82au + 0xcu * (uint32_t)ci);
            door = 0x43c3c000u + 2u * (uint32_t)(fl & 0xffffu);
            break;
        }
    }
    if (r < 0 || !depth || !base) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-PEER bootstrap: no"
                      " 16-byte free ring found\n");
        return;
    }
    prod = rx_rd16(0x2003a668u + 2u * (uint32_t)r);
    {
        uint8_t cell[16] = { 0 };

        cell[0] = 0x00;
        cell[1] = 0xE8;                 /* flags | marker<<8 */
        cell[4] = (uint8_t)wa;
        cell[5] = (uint8_t)(wa >> 8);
        cell[6] = (uint8_t)(wa >> 16);
        cell[7] = (uint8_t)(wa >> 24);
        cpu_physical_memory_write(base + (uint32_t)prod * 16u, cell,
                                  16);
    }
    prod = (uint16_t)((prod + 1u) % depth);
    rx_wr16(0x2003a668u + 2u * (uint32_t)r, prod);
    rx_wr16(door, prod);                /* flags bit0 clear -> LOW half */
    /* tracker write (what ctm_send_core_buf's
     * htm_debug_wqe_track(class, 0x13) does) */
    rx_wr8(w0 + 0x54, 0x13);
    rx_wr32(w0 + 0x60, rx_rd32(0x40000218u));
    rx_wr8(w0 + 0x5c, 1);
    /* iPhone-build outstanding table: sub_11a594 (the pre-step)
     * re-posts every entry of data_200392e0[class] with tracker
     * stage 0x17 right before the take — our bootstrap WQE has no
     * real outstanding bookkeeping, so return everything. */
    {
        uint8_t zeros[48] = { 0 };

        cpu_physical_memory_write(0x200392e0u, zeros, 48);
    }
    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-PEER bootstrap post:"
                  " ring %d prod->%u cell buf=0x%08x (win) class 0;"
                  " wqe0 state[0]=0x13 cursor->1\n", r, prod, wa);
}

/* Ring 0 contains the RX buffers published by the UMAC on ACIPC attach.
 * The RX peer owns the shadow cursor. A posted buffer is consumed once,
 * and can only be reused after a new post from the firmware. */
void n1_air_take_buffers(void)
{
    uint32_t ring;
    uint16_t depth, prod, cursor;

    if (!n1_host_attached()) {
        return;
    }
    ring = rx_rd32(0x2003a824);
    depth = rx_rd16(0x2003a82a);
    prod = rx_rd16(0x2003a668);
    cursor = rx_rd16(0x2003a6f6);
    if (ring < 0x400000 || ring > 0x42c000 - 16 * 64 ||
        rx_rd16(0x2003a828) != 16 || !depth || depth > 64 ||
        cursor >= depth || prod >= depth) {
        return;
    }
    while (cursor != prod) {
        uint32_t cell = ring + 16 * cursor;
        uint32_t addr = rx_rd32(cell + 4);
        uint16_t idx = rx_rd16(cell + 12);
        uint16_t cap = rx_rd16(cell + 1);

        if (idx >= RX_WQE_N || (addr >> 20) != 0x434 ||
            rx_rd32(cell + 8) || cap < RX_MPDU_OFF || cap > 0x800) {
            qemu_log_mask(LOG_UNIMP, "n1-air: invalid RX post idx=%u"
                          " addr=%#x capacity=%u\n", idx, addr, cap);
            break;
        }
        rx.posted[idx] = 0x20000000u | (addr & 0xfffff);
        rx.capacity[idx] = cap;
        cursor = (cursor + 1) % depth;
        rx_wr16(0x2003a6f6, cursor);
        qemu_log_mask(LOG_UNIMP, "n1-air: free-ring WQE#%u addr=%#x"
                      " capacity=%u shadow=%u\n", idx, addr, cap, cursor);
    }
}

static void rx_peer_consume_freerings(void)
{
    int r;

    for (r = 0; r < 16; r++) {
        uint32_t flags = rx_rd32(0x2003a820u + 0xcu * (uint32_t)r);
        uint32_t base = rx_rd32(0x2003a824u + 0xcu * (uint32_t)r);
        uint16_t depth = rx_rd16(0x2003a82au + 0xcu * (uint32_t)r);
        uint16_t prod = rx_rd16(0x2003a668u + 2u * (uint32_t)r);
        uint16_t shadow = rx_rd16(0x2003a6f6u + 2u * (uint32_t)r);
        int moved = 0;

        if (!(flags & (1u << 17)) || !depth || depth > 64 ||
            !base || base < 0x40000000u) {
            continue;
        }
        while (shadow != prod && moved < 40) {
            uint32_t cell = base + (uint32_t)shadow * 16u;
            uint32_t wa = rx_rd32(cell + 4u);
            uint16_t cls = rx_rd16(cell + 0xcu);
            uint16_t f0 = rx_rd16(cell);
            uint8_t marker = (uint8_t)(f0 >> 8);

            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-PEER free-ring %d"
                          " take idx=%u class=%u buf=0x%08x"
                          " marker=0x%02x\n", r, shadow, cls, wa,
                          marker);
            moved++;
            shadow = (uint16_t)((shadow + 1u) % depth);
        }
        if (moved) {
            rx_wr16(0x2003a6f6u + 2u * (uint32_t)r, shadow);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-PEER free-ring %d"
                          " shadow := %u (%d cell(s) taken)\n",
                          r, shadow, moved);
        }
    }
}

/* ---- reaction detectors ----------------------------------------- */
static void rx_mlme_scan(const char *tag);            /* fwd (v1.0-cb) */

static void rx_watch(void)
{
    uint32_t ctx = rx_rd32(RXA_CTX_CELL);

    if (ctx >= 0x20000000u && ctx < 0x20100000u) {
        uint32_t c2c = rx_rd32(ctx + 0x2c);
        uint32_t c4c = rx_rd32(ctx + 0x4c);
        uint32_t c118 = rx_rd32(ctx + 0x118);

        if (!rx.ctx) {
            rx.ctx = ctx;
            rx.c2c = c2c;
            rx.c4c = c4c;
            rx.c118 = c118;
        } else if (ctx == rx.ctx) {
            if (c2c != rx.c2c || c4c != rx.c4c || c118 != rx.c118) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT ctx"
                              " counters +0x2c %u->%u (+%u) +0x4c"
                              " %u->%u (+%u) +0x118 %u->%u (+%u)"
                              " — frame entered the RX pipeline\n",
                              rx.c2c, c2c, c2c - rx.c2c,
                              rx.c4c, c4c, c4c - rx.c4c,
                              rx.c118, c118, c118 - rx.c118);
                rx.c2c = c2c;
                rx.c4c = c4c;
                rx.c118 = c118;
                rx.react_logged = true;
            }
        } else {
            rx.ctx = ctx;   /* context moved, rebase */
            rx.c2c = c2c;
            rx.c4c = c4c;
            rx.c118 = c118;
        }
    }
    {
        uint16_t ridx = rx_rd16(RXA_RIDX);

        if (ridx != rx.ridx && rx.ridx != 0xffff) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT ridx %u->%u"
                          " (consumer advanced — cell consumed)\n",
                          rx.ridx, ridx);
        }
        rx.ridx = ridx;
    }
    if (rx.wqe) {
        uint8_t status = rx_rd8(rx.wqe + 0x10);
        uint8_t flags = rx_rd8(rx.wqe + 0x1d);
        uint8_t cursor = rx_rd8(rx.wqe + 0x5c);
        uint8_t st = rx_rd8(rx.wqe + 0x54 + ((cursor - 1) & 7));

        if (status != rx.wqe_status || flags != rx.wqe_flags ||
            st != rx.wqe_state) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT WQE#%d status"
                          " 0x%02x->0x%02x flags 0x%02x->0x%02x"
                          " state 0x%02x->0x%02x cursor %u%s\n",
                          rx.wqe_idx, rx.wqe_status, status,
                          rx.wqe_flags, flags, rx.wqe_state, st,
                          cursor,
                          status == 5 ? " (FCS fail)" :
                          status == 0xb ? " (decrypt fail)" : "");
            rx.wqe_status = status;
            rx.wqe_flags = flags;
            rx.wqe_state = st;
            rx.react_logged = true;
        }
    }
    {
        uint32_t q = rx_rd32(RXA_QUEUE_CNT);

        if (q != rx.qcnt && rx.qcnt != 0xffffffffu) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT delivery"
                          " queue count %u->%u\n", rx.qcnt, q);
        }
        rx.qcnt = q;
    }
    /* v1.0-ds (N1_RX_NATIVE): ISR-chain observability — the event
     * latch (0x40000170: raised by us, echo-cleared by the ISR's
     * ack) and the shadow 0x2008bb38[0] (gains bit17 inside
     * ipc_event_regs_poll).  log on change. */
    if (rx.native) {
        /* On this iPhone build 0x2008bb38 doubles as the N1_CONNECT kick word (bits 4 /
         * 0x10 written by the connect synthesis during boot). */
        static uint32_t last_l0 = 0xffffffffu, last_sh = 0xffffffffu;
        static uint32_t last_en = 0xffffffffu, last_vt = 0xffffffffu;
        static uint32_t last_rsn = 0xffffffffu, last_ch8 = 0xffffffffu;
        uint32_t l0 = rx_rd32(0x40000170u);
        uint32_t sh = rx_rd32(0x2008bb38u);    /* event shadow ch0 */
        uint32_t en = rx_rd32(0x40000104u);
        uint32_t vt = rx_rd32(0x180cc8u);      /* VT[exception 50] */
        uint32_t rsn = rx_rd32(0x2000ddf8u);   /* UDISP ctx+0xc */
        uint32_t ch8 = rx_rd32(0x20026380u);   /* OS channel cell 8 */

        if (l0 != last_l0 || sh != last_sh || en != last_en ||
            vt != last_vt || rsn != last_rsn || ch8 != last_ch8) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-NATIVE state"
                          " latch0 0x%x->0x%x shadow 0x%x->0x%x"
                          " en104 0x%x->0x%x vt[0x22] 0x%x->0x%x"
                          " udisp_rsn 0x%x->0x%x chan8 0x%x->0x%x"
                          " (shadow bit17 + rsn!=0 = ISR ran;"
                          " chan8 unchanged = OS_Signal wake swallowed"
                          " by the 0x102a60 patch)\n",
                          last_l0, l0, last_sh, sh, last_en, en,
                          last_vt, vt, last_rsn, rsn, last_ch8, ch8);
            last_l0 = l0;
            last_sh = sh;
            last_en = en;
            last_vt = vt;
            last_rsn = rsn;
            last_ch8 = ch8;
        }
    }
    if (rx.slot_idx >= 0 && !rx.shadow_seen) {
        uint32_t sh = RXA_SHADOW + (uint32_t)rx.slot_idx *
                      RX_CELL_STRIDE;

        if (rx_rd32(sh) == 0xffff0000u) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT shadow cell"
                          " #%d filled @0x%x — consumer copied our"
                          " ring cell\n", rx.slot_idx, sh);
            rx.shadow_seen = true;
            rx.react_logged = true;
        }
    }
    /* Stream mode never overwrites the firmware's tracker history or
     * synthesizes TX drain events from a polling loop. */
    if (rx.air || rx.host) {
        n1_air_take_buffers();
        return;
    }
    /* v1.0-du peer re-assert: while a native frame is in flight
     * (armed, event raised, not yet consumed) other firmware paths
     * (the frame-1 async continuation, MLME timeouts) keep writing
     * tracker stages into the WQE state ring, and the consumer's
     * take-time check (state[(cursor-1)&7] == 0x13, assert 0x11bca0)
     * reads whatever landed there last.  The peer therefore
     * re-asserts 0x13 across the ring every tick until the cell is
     * consumed.  The ring is debug history; only this check is
     * load-bearing. */
    if (rx.native && rx.state >= RXS_WAITNAT &&
        rx.state <= RXS_REACT && rx.wqe && !rx.react_logged) {
        uint8_t cursor = rx_rd8(rx.wqe + 0x5c);
        int k;

        for (k = -1; k <= 3; k++) {
            rx_wr8(rx.wqe + 0x54 + ((cursor + (uint8_t)k) & 7u), 0x13);
        }
    }
    /* v1.0-du peer TX drain (native mode): the firmware publishes
     * response/track cells (producer half of door word
     * 0x43c3c000+2*dbIdx); the peer consumes them by writing the
     * CONSUMER half := head, which completes the TX ->
     * buffer-in-progress lifecycle and lets the consumer's re-post
     * run (frames 2+ need it: the WQE returns to state 0x13 only
     * via that re-post).  Door word halves: the ring's flags bit0
     * selects which half the UMAC owns. */
    if (rx.native) {
        int r;

        for (r = 0; r < 8; r++) {
            uint32_t fl = rx_rd32(0x2003a820u + 0xcu * (uint32_t)r);
            uint16_t dbidx;
            uint32_t door, dw;
            uint16_t head, cons;

            if (!(fl & 1u)) {
                continue;              /* ring not active */
            }
            dbidx = (uint16_t)(fl & 0xffffu);
            door = 0x43c3c000u + 2u * dbidx;
            dw = rx_rd32(door);
            head = (fl & 2u) ? (uint16_t)(dw >> 16)
                             : (uint16_t)dw;
            cons = (fl & 2u) ? (uint16_t)dw : (uint16_t)(dw >> 16);
            if (cons != head) {
                uint32_t nw = (fl & 2u) ? (((uint32_t)head << 16) |
                                           cons)
                                        : (((uint32_t)cons << 16) |
                                           head);

                rx_wr32(door, nw);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-PEER tx-drain"
                              " ring %d db %u: consumer %u->%u\n",
                              r, dbidx, cons, head);
            }
        }
    }
    /* v1.0-dv: the peer consumes published free-buffer cells
     * (advances the shadow index) on every tick in native mode. */
    if (rx.native) {
        rx_peer_consume_freerings();
    }
    /* MLME work-path scan, throttled to 2s (plus the peri-tick
     * snapshots above) — shows where injected work queues land */
    {
        uint64_t now = qemu_clock_get_ms(n1_harness_clock());

        if (now - rx.last_mlmescan >= 2000) {
            rx.last_mlmescan = now;
            rx_mlme_scan("watch");
        }
    }
}

/* ---- MLME work-path scan (v1.0-cb) ------------------------------- */
/* Dump the per-ifidx MLME queues + the two dispatcher gates so the
 * fate of an injected frame's work item is visible in the log. */
static void rx_mlme_scan(const char *tag)
{
    uint8_t gatebyte = rx_rd8(MLA_GATEBYTE);
    uint32_t bitmap = rx_rd32(MLA_BITMAP);
    uint32_t base_q = rx_rd8(MLA_QTABLE + 0xd14);  /* delivery's range base */
    uint32_t base_p = rx_rd8(MLA_QTABLE + 0xd16);  /* WQE-array base cell */
    int i;

    qemu_log_mask(LOG_UNIMP, "n1-wifi: MLME-SCAN %s gate-byte@0x%x=%u"
                  " (<2 = gate passes) bitmap@0x%x=0x%08x"
                  " (need bit of target ifidx) base(dq)=%u base(wqe)=%u"
                  " pool-next=%u\n",
                  tag, MLA_GATEBYTE, gatebyte, MLA_BITMAP, bitmap,
                  base_q, base_p, rx_rd8(MLA_POOLCNT));
    /* per-state ctx lists: head ctx + chain +0x50 (htm_wqe_append) */
    for (i = 0; i < 3; i++) {
        uint32_t c = rx_rd32(MLA_STLIST + (uint32_t)i * 4);
        int n = 0;

        while (c >= 0x20000000u && c < 0x20100000u && n < 8) {
            if (!n) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: MLME-SCAN"
                              " state-list[%d]:", i);
            }
            qemu_log_mask(LOG_UNIMP, " ctx=0x%08x[if=%u,ty@6=%u]",
                          c, rx_rd8(c + 2), rx_rd16(c + 6));
            c = rx_rd32(c + 0x50);
            n++;
        }
        if (n) {
            qemu_log_mask(LOG_UNIMP, "\n");
        }
    }
    /* allocator pool: entries {+0 type, +2 self-idx, +0x48 payload} */
    for (i = 0; i < 22; i++) {
        uint32_t c = MLA_POOL + (uint32_t)i * MLA_QSTRIDE;
        uint8_t ty = rx_rd8(c), self = rx_rd8(c + 2);
        uint32_t pay = rx_rd32(c + 0x48);

        if (ty || self || pay) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: MLME-SCAN pool[%02d]"
                          " type=%3u self=%3u payload=0x%08x\n",
                          i, ty, self, pay);
        }
    }
    for (i = 0; i < 12; i++) {
        uint32_t p = MLA_PTABLE + (uint32_t)i * MLA_PSTRIDE;
        uint8_t widx = rx_rd8(p + 0xa80);
        uint8_t ridx = rx_rd8(p + 0xa81);

        if (widx != ridx) {
            /* items at +0xa84 + ridx*4 (peek 0x119258: ldr [r0,#4] with
             * r0 = queue_base + ridx*4); show the head item's fields */
            uint32_t item = rx_rd32(p + 0xa80 + 4 +
                                    (uint32_t)(ridx & 0x1f) * 4);

            qemu_log_mask(LOG_UNIMP, "n1-wifi: MLME-SCAN ifidx=%2d"
                          " PENDING widx=%u ridx=%u head=0x%08x"
                          " [2]=%u (queue-ifidx) type@6=%u"
                          " payload@8=0x%08x\n",
                          i, widx, ridx, item,
                          (item > 0x20000000u && item < 0x20100000u) ?
                          rx_rd8(item + 2) : 0xff,
                          (item > 0x20000000u && item < 0x20100000u) ?
                          rx_rd16(item + 6) : 0xffff,
                          (item > 0x20000000u && item < 0x20100000u) ?
                          rx_rd32(item + 8) : 0);
        }
    }
}

/* ---- TX ring/descriptor map (v1.0-ch) ----------------------------- */
/* One-shot dump of the live TR table (0x2003a820+0x0c*r: +0 flags,
 * +4 cell base, +8 mode, +0xa depth) and the per-ring TX descriptor
 * contexts (0x2003ad00+0x30*i: +0 buf, +4 capacity, +8 flags, +0xc
 * payload, +0x10 rate, +0x14 len, +0x18 ring idx) so a generic-send
 * (0x11cca4 frame:len:cell — cell[33]=ring-1, cell[34]=desc idx)
 * can pick a valid mgmt ring.  N1_TXMAP=1 gates it. */
static void rx_txmap_dump(void)
{
    static bool dumped;
    int i, n = 0;

    if (dumped || !getenv("N1_TXMAP")) {
        return;
    }
    dumped = true;
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TXMAP TR table @0x2003a820"
                  " (flags/cells/mode/depth):\n");
    for (i = 0; i <= 70; i++) {
        uint32_t flags = rx_rd32(0x2003a820 + 0x0c * (uint32_t)i);
        uint32_t cells = rx_rd32(0x2003a824 + 0x0c * (uint32_t)i);
        uint16_t depth = rx_rd16(0x2003a82a + 0x0c * (uint32_t)i);

        if (flags || cells) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXMAP TR[%2d]"
                          " flags=0x%08x cells=0x%08x depth=%u"
                          " (bit16=%u bit17=%u dbIdx=%u)\n",
                          i, flags, cells, depth,
                          (flags >> 16) & 1, (flags >> 17) & 1,
                          flags & 0xffff);
        }
    }
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TXMAP desc table @0x2003ad00"
                  " (buf/cap/busy/len):\n");
    for (i = 0; i < 67; i++) {
        uint32_t d = 0x2003ad00 + 0x30 * (uint32_t)i;
        uint32_t buf = rx_rd32(d), cap = rx_rd32(d + 4);
        uint32_t fl = rx_rd32(d + 8);
        uint32_t len = rx_rd32(d + 0x14);

        if (buf || cap) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: TXMAP desc[%2d]"
                          " buf=0x%08x cap=%5u flags=0x%x len=%u"
                          " +18=%04x +1c=%08x +20=%08x +24=%08x"
                          " +28=%08x +2c=%08x\n",
                          i, buf, cap, fl, len, rx_rd16(d + 0x18),
                          rx_rd32(d + 0x1c), rx_rd32(d + 0x20),
                          rx_rd32(d + 0x24), rx_rd32(d + 0x28),
                          rx_rd32(d + 0x2c));
            n++;
        }
    }
    qemu_log_mask(LOG_UNIMP, "n1-wifi: TXMAP %d desc(s) live\n", n);
}

/* ---- auth-response TX follow-up (v1.0-ch) ------------------------- */
/* Build the seq-2 response for a just-injected seq-n auth request:
 * swap addr1/addr2, addr3 := our MAC, transaction := 2, status 0. */
static int txresp_build(const RxFrame *req, RxFrame *resp)
{
    if (req->len < 26 || (req->bytes[0] & 0xfc) != 0xb0) {
        return 0;               /* not an auth frame */
    }
    memset(resp->bytes, 0, sizeof(resp->bytes));
    resp->bytes[0] = 0xb0;      /* fc: mgmt / auth */
    resp->bytes[1] = 0x00;
    /* dur 0 */
    memcpy(resp->bytes + 4, req->bytes + 10, 6);    /* addr1 := peer */
    memcpy(resp->bytes + 10, req->bytes + 4, 6);    /* addr2 := us */
    memcpy(resp->bytes + 16, req->bytes + 4, 6);    /* addr3 := us */
    /* seq 0 */
    memcpy(resp->bytes + 24, req->bytes + 24, 2);   /* algorithm */
    resp->bytes[26] = 0x02;                         /* transaction 2 */
    resp->bytes[27] = 0x00;
    resp->bytes[28] = 0x00;                         /* status SUCCESS */
    resp->bytes[29] = 0x00;
    resp->len = 30;
    return 30;
}

/* Publish frame+cell into the scratch area and fire the firmware
 * generic send from a safe window.  Returns true when the call was
 * forced (PC rewritten). */
/*
 * v1.0-ch addendum — fire windows, in order of preference:
 *   (1) pc 0x101630 (the 10-s watchdog delay spin, lr 0x118d03 —
 *       the state the supervisor enters right after the consumer
 *       returned): all state is in r0..r3 and the tail 0x101638 is
 *       a plain "bx lr", so a forced call returns cleanly; the CPU
 *       is RUNNING (spins), so cpu_exit reliably re-enters at the
 *       rewritten PC (a parked/wfi-halted vCPU ignores the rewrite
 *       — verified: the first park-window attempt never armed);
 *   (2) the F1 window (rx_force_consumer recipe);
 *   (3) the crash park 0x118d2e (works only if the park TB spins).
 */
#define TXA_DELAY_SPIN 0x101630u
#define TXA_DELAY_LR   0x118d03u
#define TXA_DELAY_RET  0x101638u
#define TXA_CAVE       0x185460u   /* __TEXT padding cave (zeros) */

static bool txresp_fire(ARMCPU *cpu, uint32_t pc)
{
    uint8_t cell[TXA_CELL_SZ];
    uint32_t frame = TXA_FRAME, cellva = TXA_CELL;
    uint32_t lr;

    if (pc == TXA_DELAY_SPIN &&
        cpu->env.regs[14] == TXA_DELAY_LR &&
        !rx.tx_no_spin) {
        /* N1_TX_SPIN=1 opt-in: fire from the 10-s watchdog delay
         * spin (fast, ~0.5 s after the consume) — but the
         * handler-mode TB entry skips the callee prologue push and
         * the epilogue pop then returns to a stale stack word
         * (lockup); the cave self-loop below only survives when the
         * chain happens not to fault.  Default path = park window
         * (thread mode, safe, ~12 s). */
        uint16_t selfloop = 0xe7fe;    /* thumb "b ." */

        cpu_physical_memory_write(TXA_CAVE, &selfloop, 2);
        lr = TXA_CAVE | 1;
    } else if (pc >= RX_F1_LO && pc <= RX_F1_HI &&
               cpu->env.v7m.exception == 0 &&
               cpu->env.regs[14] == RX_F1_LR &&
               cpu->env.regs[13] >= 0x2000cf00u &&
               cpu->env.regs[13] <= 0x2000d100u) {
        lr = RX_F1_RET;
    } else if (pc == 0x118d2eu) {
        lr = 0x118d2eu | 1;         /* return into the park loop */
    } else if (pc >= RX_IDLE_LO && pc <= RX_IDLE_HI) {
        lr = RX_IDLE_LO | 1;
    } else {
        return false;
    }
    /* frame bytes + generic-send cell into scratch */
    cpu_physical_memory_write(frame, rx.txframe.bytes, rx.txframe.len);
    memset(cell, 0, sizeof(cell));
    *(uint32_t *)(cell + 0) = 1;       /* token pair — ctm_send asserts
                                        * (cell[0] | cell[4]) != 0 */
    *(uint32_t *)(cell + 8) = frame;    /* payload ptr -> desc+0xc */
    cell[32] = 0;                       /* class 0 (not EAPOL path) */
    cell[33] = 0;                       /* ring = 1 + 0 (mgmt) */
    cell[34] = 1;                       /* desc idx 1 (cap 1520) */
    cell[35] = 0;                       /* rate flags */
    cpu_physical_memory_write(cellva, cell, sizeof(cell));

    cpu->env.regs[0] = frame;
    cpu->env.regs[1] = rx.txframe.len;
    cpu->env.regs[2] = cellva;
    cpu->env.regs[14] = lr;
    cpu->env.regs[15] = TXA_SEND;
    cpu_exit(CPU(cpu));
    if (pc == 0x118d2eu) {
        /* a wfi-parked vCPU ignores cpu_exit until woken: clear the
         * halt and kick the thread so cpu_exec re-enters at the
         * rewritten PC */
        CPU(cpu)->halted = 0;
        qemu_cpu_kick(CPU(cpu));
    }
    {
        char hex[3 * 16 + 1];
        int i;

        for (i = 0; i < rx.txframe.len && i < 16; i++) {
            snprintf(hex + i * 3, 4, "%02x ", rx.txframe.bytes[i]);
        }
        hex[i * 3] = 0;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-RESP forced generic-send"
                      " 0x11cca4(frame=0x%x len=%d cell=0x%x ring=1"
                      " desc=1) from pc 0x%x lr=0x%x frame: %s%s\n",
                      frame, rx.txframe.len, cellva, pc, lr, hex,
                      rx.txframe.len > 16 ? "..." : "");
    }
    return true;
}

/* ---- one frame prep --------------------------------------------- */
static bool rx_prep_frame(const RxFrame *f)
{
    /* Ethernet starts two bytes later to align its network header, as
     * in the UMAC-side conversion at 0x11c118..0x11c134. */
    unsigned addend = f->ethernet ? 2 : 0;
    unsigned data_off = RX_MPDU_OFF + addend;
    uint32_t arr = rx_rd32(RXA_WQEARR);
    uint32_t ring = rx_rd32(RXA_RING_BASE);
    uint16_t depth = rx_rd16(RXA_RING_SIZE);
    uint16_t widx = rx_rd16(RXA_WIDX);
    uint16_t ridx = rx_rd16(RXA_RIDX);
    uint32_t gate = rx_rd32(RXA_GATE);
    uint32_t ctx = rx_rd32(RXA_CTX_CELL);

    if (0 && rx.native && !rx.native_raised && !rx.bootstrapped) {
        /* v1.0-dv experiment (off): the bootstrap post + tracker
         * write gets the event delivered but the consumer's pre-step
         * sub_11a594 takeback (0x17) still overwrites the armed slot
         * right before the take — the outstanding-table base in this
         * build needs the exact sub_11a594 decompile first. */
        rx.bootstrapped = 1;
        rx_peer_bootstrap_post();
    }
    uint8_t base = 0;
    uint8_t cell[RX_CELL_STRIDE];
    uint32_t blk = 0;
    int slot = -1, k;

    if (!(arr >= 0x20000000u && arr < 0x20100000u)) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT defer: WQE array"
                      " not ready (0x%x)\n", arr);
        return false;
    }
    if (!(ring > 0x1000u && ring < 0x4c000000u) || depth == 0) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT defer: ring not"
                      " ready (base 0x%x depth %u)\n", ring, depth);
        return false;
    }
    if ((rx.air || rx.host) && (widx >= depth || ridx >= depth ||
                   (gate & 0x30000) != 0x30000 ||
                   ctx < 0x20000000u || ctx >= 0x200fff8cu ||
                   rx_rd8(ctx + 0x74) != 0)) {
        return false;
    }
    if (ridx != widx) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT defer: ring not"
                      " empty (ridx %u widx %u)\n", ridx, widx);
        return false;
    }
    if (rx.qcnt != 0xffffffffu && rx.qcnt >= 3) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT defer: delivery"
                      " queue count %u (trap at 4)\n", rx.qcnt);
        return false;
    }
    base = rx_rd8(arr + RX_BASE_IDX_O);
    k = -1;
    /*
     * N1_RX_WQEIDX=N (v1.0-cb): force the injector onto WQE#N — the
     * RX consumer stamps cell[4] (the WQE index) into the MLME work
     * chain, so this selects the MLME ifidx the frame's work lands on
     * (ifidx {4,9,10} pass the MLME task dispatcher: enabled bitmap
     * 0x611 + state 1/2).  The WQE is armed explicitly (the natural
     * producer only arms #0 in this emulator).
     */
    if (rx.wqe_forced >= 0) {
        int j = rx.wqe_forced;
        uint32_t w = arr + (uint32_t)j * RX_WQE_STRIDE;
        uint8_t self = rx_rd8(w + 2);
        uint8_t cursor = rx_rd8(w + 0x5c);
        uint32_t b = rx_rd32(w + 0x48);

        if (self == (uint8_t)j && j >= base && j <= base + 11 &&
            ((b > 0x20000000u && b < 0x20100000u) ||
             (b >= 0x40000000u && b < 0x4c000000u))) {
            uint8_t old = rx_rd8(w + 0x54 + ((cursor - 1) & 7));

            rx_wr8(w + 0x54 + ((cursor - 1) & 7), 0x13);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT forced"
                          " WQE#%d state[%u] := 0x13 (blk 0x%x,"
                          " was 0x%02x)\n", j, (cursor - 1) & 7, b, old);
            k = rx_find_armed_wqe(arr, base, &slot);
            if (k != j) {
                /* another armed WQE shadows ours: disarm it so the
                 * scan resolves to the forced index */
                int m = rx_find_armed_wqe(arr, base, NULL);

                if (m >= 0 && m != j) {
                    uint32_t wm = arr + (uint32_t)m * RX_WQE_STRIDE;
                    uint8_t cm = rx_rd8(wm + 0x5c);

                    rx_wr8(wm + 0x54 + ((cm - 1) & 7), 0x12);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT"
                                  " disarmed WQE#%d (was blocking"
                                  " forced #%d)\n", m, j);
                    k = rx_find_armed_wqe(arr, base, &slot);
                }
            }
        } else {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT forced"
                          " WQE#%d unusable (self=%u base=%u blk=0x%x)"
                          " — falling back to auto\n",
                          j, self, base, b);
        }
    }
    if (k < 0) {
        k = rx_find_armed_wqe(arr, base, &slot);
    }
    if (k < 0 && rx.rearm && rx.wqe && !rx.native) {
        /* Frames 2+ in native mode: NO synthetic re-arm — the UMAC's
         * own re-post (htm_prepare_realloc at the consumer's finish)
         * is the only writer that sets the WQE state back to 0x13;
         * the retry below waits for it (R4 peer lifecycle).  The
         * producer-is-dead fallback stays for the force-call lane. */
        uint8_t cursor = rx_rd8(rx.wqe + 0x5c);

        rx_wr8(rx.wqe + 0x54 + ((cursor - 1) & 7), 0x13);
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT re-armed WQE#%d"
                      " state[%u] := 0x13\n", rx.wqe_idx,
                      (cursor - 1) & 7);
        k = rx_find_armed_wqe(arr, base, &slot);
    }
    if (k < 0 && rx.rearm && (!rx.air || !rx.wqe)) {
        /* nothing was ever armed (the real RX producer is dead in
         * the emulator) — arm the first self-consistent WQE with a
         * plausible buffer block ourselves: the consumer only needs
         * state[(cursor-1)&7] == 0x13.  (v1.0-dv note: the strict
         * "no synthetic arm" variant was tried and stopped at the
         * pre-step takeback sub_11a594 — see PROGRESS.) */
        int j;

        for (j = 0; j < RX_WQE_N; j++) {
            uint32_t w = arr + (uint32_t)j * RX_WQE_STRIDE;
            uint8_t self = rx_rd8(w + 2);
            uint8_t cursor = rx_rd8(w + 0x5c);
            uint32_t b = rx_rd32(w + 0x48);

            if (self == (uint8_t)j && j >= base && j <= base + 11 &&
                ((b > 0x20000000u && b < 0x20100000u) ||
                 (b >= 0x40000000u && b < 0x4c000000u))) {
                uint8_t old = rx_rd8(w + 0x54 + ((cursor - 1) & 7));

                rx_wr8(w + 0x54 + ((cursor - 1) & 7), 0x13);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT armed"
                              " WQE#%d state[%u] := 0x13 (blk 0x%x,"
                              " was 0x%02x — producer never ran)\n",
                              j, (cursor - 1) & 7, b, old);
                break;
            }
        }
        k = rx_find_armed_wqe(arr, base, &slot);
    }
    /* v1.0-du: in native mode the peer WAITS for the UMAC's own
     * re-post (htm_prepare_realloc at the consumer's finish) — it is
     * the only writer that sets the WQE state back to 0x13; a
     * harness-side synthetic arm diverges from the real buffer
     * lifecycle (the frame-2 assert 0x11bca0).  The retry below
     * defers the frame until the re-post lands. */
    if (k < 0) {
        /* keep retrying — WQEs may be armed later (INITDONE, host
         * attach); dump the array for diagnosis, throttled */
        rx_dump_wqes(arr, base);
        return false;
    }
    rx.wqe = arr + (uint32_t)k * RX_WQE_STRIDE;
    rx.wqe_idx = k;
    rx.slot_idx = slot;
    rx.wqe_status = rx_rd8(rx.wqe + 0x10);
    rx.wqe_flags = rx_rd8(rx.wqe + 0x1d);
    {
        uint8_t cursor = rx_rd8(rx.wqe + 0x5c);

        rx.wqe_state = rx_rd8(rx.wqe + 0x54 + ((cursor - 1) & 7));
    }
    blk = rx_rd32(rx.wqe + 0x48);
    if (!(blk > 0x1000u && blk < 0x4c000000u)) {
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT defer: WQE#%d"
                      " buffer block invalid (0x%x)\n", k, blk);
        return false;
    }
    /*
     * The consumer fetches the buffer block as WQE[0x48] + 0x18
     * (type-1 view, lookup 0x1192a8: block = [wqe+0x48] + r2, r2 =
     * 0x18 for type 1) and requires the result 16-byte aligned
     * (lsls r4,#0x1c; beq — else udf).  Rebase WQE[0x48] so the
     * type-1 view keeps nibble alignment inside the same buffer.
     */
    {
        uint32_t view = blk & ~0xfu;

        /* The normal type-1 layout is already biased by -0x18. Subtracting
         * that offset again would move each subsequent frame backwards. */
        if (rx.air || rx.host) {
            if ((blk & 0xf) == 8) {
                view = blk + 0x18;
            } else if (!rx.rearm || rx.native_raised) {
                return false;
            }
            if (view < 0x20000000u + 0x18 ||
                view > 0x20100000u - data_off - f->len) {
                return false;
            }
            if (rx.host && (view != rx.posted[k] ||
                            data_off + f->len > rx.capacity[k])) {
                return false;
            }
        }
        uint32_t raw_new = view - 0x18;

        if (raw_new != blk) {
            rx_wr32(rx.wqe + 0x48, raw_new);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT wqe#%d"
                          " +0x48 0x%x -> 0x%x (type-1 view 0x%x"
                          " kept aligned)\n", k, blk, raw_new, view);
        }
        blk = view;
    }

    /* (1) MPDU payload */
    cpu_physical_memory_write(blk + data_off, f->bytes, f->len);

    /* (2) buffer-block header */
    rx_wr16(blk + 0x02, RX_MPDU_OFF);
    rx_wr32(blk + 0x04, rx_rd32(blk + 0x04) | 0x1f);
    /* The local virtual radio represents two nearby peers. Raw CR0
     * fixtures retain their historical low signal values. */
    int8_t rssi = rx.air ? -55 : -104;
    rx_wr8(blk + 0x11, rx.air ? 40 : 4);         /* SNR */
    rx_wr16(blk + 0x12, f->info.mhz ? f->info.mhz : rx.freq);
    rx_wr8(blk + 0x16, rssi);                    /* RSSI a */
    rx_wr8(blk + 0x17, rssi);                    /* RSSI b */
    rx_wr8(blk + 0x5b, rssi);                    /* RSSI c */
    uint8_t phyif = rx.phyif;
    int peer = -1;

    if (f->ethernet) {
        phyif = (phyif & 0xc0) | f->link;
    } else if (rx.air && f->len >= 24 && !(f->bytes[0] & 0x0f)) {
        peer = n1_datapath_peer_link(f->bytes + 10); /* transmitter */
        if (f->info.scan_link >= 0) {
            peer = f->info.scan_link;
        }
        if (peer < 0 && getenv("N1_SOFTAP")) {
            /* UMAC publishes both links when the BSS starts. A peer
             * without a unicast link uses the wildcard slot until
             * AP MLME allocates its own per-station link. */
            peer = (f->bytes[4] & 1) ? n1_datapath_ap_group_link() :
                   n1_datapath_ap_wildcard_link();
            qemu_log_mask(LOG_UNIMP, "n1-air: AP management RX link=%d"
                          " subtype=%02x\n", peer, f->bytes[0]);
        }
        if (peer >= 0 && peer < 0x2c) {
            phyif = (phyif & 0xc0) | peer;
        }
    }
    rx_wr8(blk + 0x53, phyif);                   /* link / PHY mode */

    /* (3) ring cell @ base + widx*0x20.
     * NOTE: the tag u32 spans cell+0..3 — its TOP byte (cell[3])
     * participates in the (tag>>17)>0x86 check, so the "class"
     * field of the reverse recipe actually lives at cell+0xC
     * (consumer: ldrb r0,[r10,#0xc]; subs #0x25; cmp #7 → the
     * 0x25..0x2c special classes; anything else = generic).  With
     * low bytes 0x00FF0000, tag>>17 == 0xFF for any cell[3] != 0;
     * use 0x01 (also generic). */
    memset(cell, 0, sizeof(cell));
    *(uint32_t *)cell = 0x01ff0000u;             /* tag (class byte 3) */
    cell[0xc] = 0x00;                            /* class: generic */
    cell[4] = (uint8_t)k;                        /* WQE index */
    *(uint16_t *)(cell + 6) = (uint16_t)(data_off + f->len);
    cell[8] = 0;                                 /* u24 len hi */
    /* descriptor bits 8..10 of the u16 @+0xd (cell[0xe] low 3 bits):
     * the classifier dispatches on it — {2,3} → the 802.11 header
     * path, {4,6,7} → the LLC/data path, {0,1,5} asserts. */
    cell[0xd] = addend << 4;
    cell[0xe] = f->ethernet ? 4 : rx.descfld;
    cell[0xf] = 0;                               /* flag */
    if (rx.host) {
        /* BUFFX+8 is in the WFL domain (sub_110ea8, sub_11e4ec).
         * CR0+0x10 is compared to the per-link global time base before
         * delivery to MLME (sub_11c7f4). Read it like TMR_GetGlobalTimeBaseTicks
         * (0x11e508), from the 24 MHz counter, not the WFL timer. */
        uint32_t lo = rx_rd32(0x43c0c030);
        uint32_t hi = rx_rd32(0x43c0c02c);

        rx_wr32(blk + 8, lo);
        rx_wr32(blk + 12, hi);
        stq_le_p(cell + 0x10, rx.air ? f->info.ticks : n1_rx_global_ticks());
    }
    *(uint32_t *)(cell + 0x1c) = 0;              /* rate info */
    cpu_physical_memory_write(ring + (uint32_t)widx * RX_CELL_STRIDE,
                              cell, sizeof(cell));

    /* (4) advance widx */
    rx_wr16(RXA_WIDX, (uint16_t)((widx + 1) % depth));

    /* (5) gate: enable + process + door; ctx[0x74] must be 0 */
    if (!rx.air && !rx.host && ctx >= 0x20000000u && ctx < 0x20100000u) {
        uint8_t v74 = rx_rd8(ctx + 0x74);

        if (v74 != 0) {
            rx_wr8(ctx + 0x74, 0);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT ctx+0x74"
                          " %u->0 (required for the main path)\n",
                          v74);
        }
    }
    if (rx.host) {
        rx.posted[k] = 0;
        rx.next_wqe = (k + 1) % RX_WQE_N;
        if (peer >= 0 && peer < 0x2c && f->len >= 36 &&
            f->bytes[0] == 0x80 && n1_datapath_ready()) {
            n1_lmac_beacon(f->bytes, f->len, peer, ldq_le_p(cell + 0x10));
        }
    } else if (!rx.air) {
        rx_wr32(RXA_GATE, gate | rx.gate_mask);
    }

    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT #%d len=%d"
                  " cell@0x%x+%u*0x20 wqe#%d blk=0x%x gate"
                  " 0x%x|=%x ridx=%u widx=%u->%u\n",
                  rx.frame_i, f->len, ring, widx, k, blk, gate,
                  rx.gate_mask, ridx, widx, (widx + 1) % depth);
    if (f->ethernet) {
        qemu_log_mask(LOG_UNIMP, "n1-air: WFRP offload CR0 link=%u"
                      " Ethernet bytes=%d WQE#%d\n", f->link, f->len, k);
    }
    {
        /* one-shot: verify the runtime __TEXT matches the file image
         * at the consumer entry and the known assert site */
        static bool dumped;

        if (!dumped) {
            uint8_t b[16];
            int i;

            dumped = true;
            cpu_physical_memory_read(0x11bb88, b, sizeof(b));
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN text@0x11bb88:");
            for (i = 0; i < 16; i++) {
                qemu_log_mask(LOG_UNIMP, " %02x", b[i]);
            }
            qemu_log_mask(LOG_UNIMP, "\n");
            cpu_physical_memory_read(0x11b860, b, sizeof(b));
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN text@0x11b860:");
            for (i = 0; i < 16; i++) {
                qemu_log_mask(LOG_UNIMP, " %02x", b[i]);
            }
            qemu_log_mask(LOG_UNIMP, "\n");
            cpu_physical_memory_read(0x102c98, b, sizeof(b));
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-SCAN text@0x102c98:");
            for (i = 0; i < 16; i++) {
                qemu_log_mask(LOG_UNIMP, " %02x", b[i]);
            }
            qemu_log_mask(LOG_UNIMP, "\n");
        }
        /*
         * N1_RX_NOASSERT=1: NOP the classifier's ror-index assert at
         * 0x11b87e (udf) — diagnostic mode to trace the frame past
         * the trap and map the remaining required producer fields.
         * N1_RX_NOTICK=1: NOP the OS-tick call at 0x11967a inside
         * the WQE state-machine writer (bl 0x102c98) — that
         * trampoline faults (branch to even stack address) only on
         * this injected path; the state write itself precedes the
         * call and survives.
         */
        {
            static bool noassert_done, notick_done;
            uint16_t nop = 0xbf00;   /* nop (thumb) */
            const char *na = getenv("N1_RX_NOASSERT");
            const char *nt = getenv("N1_RX_NOTICK");

            if (na && strtoul(na, NULL, 0) && !noassert_done) {
                noassert_done = true;
                cpu_physical_memory_write(0x11b87e, &nop, 2);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT diag:"
                              " 0x11b87e udf -> nop\n");
            }
            if (nt && strtoul(nt, NULL, 0) && !notick_done) {
                uint32_t nop2 = 0xbf00bf00u;

                notick_done = true;
                cpu_physical_memory_write(0x11967a, &nop2, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT diag:"
                              " 0x11967a tick bl -> nop-nop\n");
            }
            /*
             * N1_RX_FIXTRAMP=1: the OS-tick trampoline at 0x102c98
             * (called from the WQE state writer 0x119658 and its
             * over-index assert path) derails on this injected
             * path — it branches with the T bit cleared (even stack
             * target, INVSTATE).  Re-point it as a tail branch to
             * the plain thumb tick reader 0x101614
             * (ldr r0,=0x43c0c030; ldr r0,[r0]; bx lr), assembled
             * with BN: 01 f1 0a bb.
             */
            {
                static bool tramp_done;
                const char *ft = getenv("N1_RX_FIXTRAMP");

                if (ft && strtoul(ft, NULL, 0) && !tramp_done) {
                    uint32_t tail = 0xbb0af001u;

                    tramp_done = true;
                    cpu_physical_memory_write(0x102c98, &tail, 4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT diag:"
                                  " 0x102c98 tramp -> b 0x101614"
                                  " (thumb tick reader)\n");
                }
            }
            /*
             * N1_RX_NOPUB=1: replace the noreturn async publish at
             * 0x11c9a0 (bl 0x16fbb4, wakes the MLME worker thread)
             * with a branch to the consumer epilogue 0x11bbc0
             * (assembled with BN: 1b f1 e0 bd).  The publish running
             * on the supervisor's F1 stack (our forced-call context)
             * derails the thread scheduler and the epilogue pops a
             * garbage PC; with the early exit the frame is still
             * classified, parsed (0x11b5a0) and booked (slot table,
             * WQE state 0x1a, counters) and the consumer returns
             * cleanly.
             */
            {
                static bool nopub_done;
                const char *np = getenv("N1_RX_NOPUB");

                if (np && strtoul(np, NULL, 0) && !nopub_done) {
                    uint32_t exit_branch = 0xbde0f01bu;

                    nopub_done = true;
                    cpu_physical_memory_write(0x11c9a0, &exit_branch,
                                              4);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT diag:"
                                  " 0x11c9a0 publish bl -> b 0x11bbc0"
                                  " (clean exit)\n");
                }
            }
        }
    }
    {
        char hex[3 * 16 + 1];
        int i;

        for (i = 0; i < f->len && i < 16; i++) {
            snprintf(hex + i * 3, 4, "%02x ", f->bytes[i]);
        }
        hex[i * 3] = 0;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT frame[%d] %s%s"
                      "\n", f->len, hex,
                      f->len > 16 ? "..." : "");
    }
    rx.widx_at_prep = widx;
    rx.ctx4c_at_prep = (ctx >= 0x20000000u && ctx < 0x20100000u) ?
                       rx_rd32(ctx + 0x4c) : 0;
    /*
     * v1.0-ds (N1_RX_NATIVE=1): the peer's last step — raise the
     * channel-0 RX-completion event bit17 through the n1-uic device
     * (0x40000170).  The device pends exception 50 (IRQ 34) when the enable
     * word +0x104 bit2 is set; the firmware's ISR sub_110934 ->
     * ipc_event_regs_poll(0) chain runs natively from there.  Cell +
     * widx + gate were already written above.
     */
    if (rx.native) {
        ARMCPU *ucpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

        rx_wr32(0x40000170u, 1u << 17);
        rx.native_raised = 1;
        /* R3.3: measured — with N1_SIGNAL_RESTORE active the raise
         * happens with PRIMASK=0 (the restored wake path unmasks the
         * idle), so NO primask surgery is needed here.  In the
         * pre-restore configuration (round-2 M1) the raise ran with
         * PRIMASK=1 and the delivery needed a manual clear — that
         * hack is gone now. */
        if (ucpu) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-NATIVE raise:"
                          " primask=%u\n",
                          ucpu->env.v7m.primask[0]);
        }
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-NATIVE event raised:"
                      " *(0x40000170) |= 1<<17 (cell@0x%x+%u wqe#%d"
                      " gate 0x%x)\n", ring, widx, k,
                      rx_rd32(RXA_GATE));
    }
    return true;
}

/* ---- PC trigger ------------------------------------------------- */
static bool rx_force_consumer(void)
{
    ARMCPU *cpu = ARM_CPU(first_cpu);
    uint32_t pc, ctx;
    uint64_t now = qemu_clock_get_ms(n1_harness_clock());

    if (!cpu) {
        return false;
    }
    /* ctx[0x74] is a runtime 'process/skip' gate the firmware keeps
     * nonzero while the radio RX pipeline is idle — the consumer
     * skips cleanly when it is set.  Zero it at the last moment
     * (prep-time zeroing gets overwritten by the firmware). */
    ctx = rx_rd32(RXA_CTX_CELL);
    if (ctx >= 0x20000000u && ctx < 0x20100000u) {
        uint8_t v74 = rx_rd8(ctx + 0x74);

        if (v74 != 0) {
            rx_wr8(ctx + 0x74, 0);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT ctx+0x74"
                          " %u->0 at trig\n", v74);
        }
    }
    pc = cpu->env.regs[15];
    /*
     * v1.0-dr: scratch-stack forced calls are now the DEFAULT for
     * every RX trigger window.  The supervisor window
     * [0x2000cf00..0x2000d100] is the ONE shared coroutine stack of
     * the whole cooperative system: a forced chain that parks inside
     * (semaphore/psim/kernel-lock) hands the window to the event
     * loop, whose frames clobber the parked chain's saved-lr slot —
     * the lr=0x11967f stale-pop HardFault class (exec-trace +
     * gdbstub-watchpoint proven this session).  The scratch call
     * runs the chain on the private __PSIMBU stack, returns into a
     * planted stub and n1_tx_prelude / n1_tx_scratch_fault_resume
     * resume the interrupted context exactly.  N1_RX_SCRATCH=0
     * restores the legacy direct-PC rewrite (park window then gets
     * the plain wake fix below).
     */
    {
        static int scratch_resolved = -1;

        if (scratch_resolved < 0) {
            const char *sc = getenv("N1_RX_SCRATCH");

            scratch_resolved = !(sc && strtoul(sc, NULL, 0) == 0);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT scratch"
                          " forced-call mode %s (N1_RX_SCRATCH)\n",
                          scratch_resolved ? "ON (default)" : "OFF");
        }
        rx.scratch_mode = scratch_resolved;
        /* v1.0-dr: if a previous scratch chain wedged (parked with
         * its prelude never reached), abandon it so later frames can
         * still fire — the saved resume context is stale anyway. */
        if (rx.scratch_pend) {
            if (n1_tx_scratch_busy()) {
                if (now - rx.t_scratch > 3000) {
                    n1_tx_scratch_abandon(cpu);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT"
                                  " scratch call wedged >3s,"
                                  " abandoned\n");
                }
            } else {
                rx.scratch_pend = false;
            }
        }
    }
    if (pc >= RX_F1_LO && pc <= RX_F1_HI &&
        cpu->env.v7m.exception == 0 &&
        cpu->env.regs[14] == RX_F1_LR &&
        cpu->env.regs[13] >= 0x2000cf00u &&
        cpu->env.regs[13] <= 0x2000d100u) {
        static bool poked;

        /*
         * v1.0-ax trick: shutdown-manager [0x2001dd48]=1 turns
         * firmware panics into an orderly wfi park (0x118d2e)
         * instead of a CPU lockup — the emulator keeps running so
         * the RX-REACT detectors can sample the aftermath; TMC[0]
         * @0x20044b80 unblocks the test-mode path.
         */
        if (!poked) {
            uint8_t one = 1;

            poked = true;
            cpu_physical_memory_write(0x2001dd48, &one, 1);
            cpu_physical_memory_write(0x20044b80, &one, 1);
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT pokes:"
                          " shutdown-mgr=1 TMC[0]=1\n");
        }
        /*
         * N1_RX_POKE="va:val[:size],..." — generic host pokes applied
         * at trigger time (e.g. the MLME dispatcher gate byte
         * 0x2000a9e6, which must read <2 for the MLME task 0x11a8d4
         * to process queued work).
         */
        if (rx.npokes) {
            int i;

            for (i = 0; i < rx.npokes; i++) {
                uint32_t v = rx.pokes[i].val;

                cpu_physical_memory_write(rx.pokes[i].va, &v,
                                          rx.pokes[i].size);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT poke"
                              " 0x%x := 0x%x (%uB)\n", rx.pokes[i].va,
                              v, rx.pokes[i].size);
            }
        }
        /*
         * v1.0-cg.3 (tx-grant): N1_RX_SCRATCH (default on) runs the
         * consumer on the private scratch stack instead of the
         * supervisor F1 stack.  The consumer chain is ~0x150 bytes
         * deep; the F1 window floor (0x2000cf00) overflows into
         * neighbouring firmware structures and leaves pc-poppable
         * residue — the delayed assert-park class (~15-20s after a
         * consumed frame, prefetch abort pc=0x2000d048 when the MLME
         * timeout path unwinds through the region).  The scratch call
         * returns to the planted stub; n1_tx_prelude() resumes the
         * supervisor at the F1 epilogue with the saved sp/lr.
         */
        /*
         * v1.0-cg.5 (tx-grant): N1_RX_NORESP=1 patches the consumer's
         * two derail-prone tails — the noreturn async publish at
         * 0x11c9a0 (N1_RX_NOPUB recipe, clean epilogue exit) and the
         * booking's synchronous response-send bl 0x1196d4 at
         * 0x11c980.  EXPERIMENT FLAG (default off): suppressing both
         * does NOT stop the delayed assert-park — its root cause is
         * the async-dispatch/coroutine layer (fwlog sites 0x1835xxx,
         * a0 = origin pc) resuming state captured while the forced
         * consumer ran; the WQE-writer (0x119658) pop then reads
         * stale stack (pc=0x2000d048 / 0x0, lr=0x11967f, thread
         * mode).  Kept as a diagnostic tool.
         */
        {
            const char *nr = getenv("N1_RX_NORESP");

            if (nr && strtoul(nr, NULL, 0)) {
                static bool patches_done;

                if (!patches_done) {
                    uint32_t exit_branch = 0xbde0f01bu;
                    uint16_t nop = 0xbf00u;

                    patches_done = true;
                    cpu_physical_memory_write(0x11c9a0, &exit_branch, 4);
                    cpu_physical_memory_write(0x11c980, &nop, 2);
                    cpu_physical_memory_write(0x11c982, &nop, 2);
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-NORESP:"
                                  " 0x11c9a0 publish -> clean exit,"
                                  " 0x11c980 resp-send -> nop-nop"
                                  " (TX-RESP owns the response)\n");
                }
            }
        }
        {
            if (rx.scratch_mode) {
                if (n1_tx_scratch_call(cpu, RX_CONSUMER)) {
                    rx.scratch_pend = true;
                    rx.t_scratch = now;
                    qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig"
                                  " F1 window pc 0x%x -> consumer 0x%x"
                                  " (scratch call + resume)\n",
                                  pc, RX_CONSUMER);
                    return true;
                }
                return false;
            }
        }
        cpu->env.regs[14] = RX_F1_RET;
        /* keep PC even: the T bit lives in PSTATE, not in PC */
        cpu->env.regs[15] = RX_CONSUMER;
        /* force a TCG exit so the rewrite is observed: with TB
         * chaining the vCPU never re-reads env->regs[15] while it
         * spins in the supervisor idle loop (v1.0-az finding) */
        cpu_exit(CPU(cpu));
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig F1 window"
                      " pc 0x%x -> consumer 0x%x lr=0x%x\n",
                      pc, RX_CONSUMER, RX_F1_RET);
        return true;
    }
    if (now - rx.t_prep > 5000 && pc >= RX_IDLE_LO && pc <= RX_IDLE_HI &&
        cpu->env.v7m.exception == 0) {
        if (rx.scratch_mode) {
            if (n1_tx_scratch_call_at_pc(cpu, RX_CONSUMER,
                                         RX_IDLE_LO)) {
                rx.scratch_pend = true;
                rx.t_scratch = now;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig idle"
                              " window pc 0x%x -> consumer 0x%x"
                              " (scratch call + resume, F1 unseen"
                              " >5s)\n", pc, RX_CONSUMER);
                return true;
            }
            return false;
        }
        cpu->env.regs[14] = RX_IDLE_LO | 1;
        cpu->env.regs[15] = RX_CONSUMER;
        cpu_exit(CPU(cpu));
        /* v1.0-dr: a wfi-halted vCPU ignores cpu_exit — wake it */
        CPU(cpu)->halted = 0;
        qemu_cpu_kick(CPU(cpu));
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig idle window"
                      " pc 0x%x -> consumer 0x%x (F1 unseen >5s)\n",
                      pc, RX_CONSUMER);
        return true;
    }
    /*
     * v1.0-dr: post-consume watchdog delay spin (0x101630, lr
     * 0x118d03) — the state the supervisor sits in for ~10 s after
     * a consumed frame (before the orderly park).  Without this
     * window a sequence's next frames wait out the whole spin; with
     * the exact-resume scratch call they fire immediately and the
     * spin continues afterwards.  Scratch-only: the legacy direct
     * rewrite from this window derails (txresp note, v1.0-ch).
     */
    if (rx.scratch_mode && pc == TXA_DELAY_SPIN &&
        cpu->env.regs[14] == TXA_DELAY_LR &&
        cpu->env.v7m.exception == 0) {
        if (n1_tx_scratch_call_at_pc(cpu, RX_CONSUMER,
                                     TXA_DELAY_SPIN)) {
            rx.scratch_pend = true;
            rx.t_scratch = now;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig spin"
                          " window pc 0x101630 -> consumer 0x%x"
                          " (scratch call + resume)\n", RX_CONSUMER);
            return true;
        }
        return false;
    }
    /*
     * Post-panic park window: after the first frame the firmware's
     * post-parse bookkeeping panics into the orderly wfi park
     * 0x118d2e (shutdown-mgr=1 turns the lockup into this park) —
     * call the consumer straight from the parked loop so multi-
     * frame runs keep iterating (LR returns into the park).
     */
    if (pc == 0x118d2eu && cpu->env.v7m.exception == 0) {
        if (rx.scratch_mode) {
            if (n1_tx_scratch_call_at_pc(cpu, RX_CONSUMER, 0x118d2eu)) {
                rx.scratch_pend = true;
                rx.t_scratch = now;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig park"
                              " window pc 0x118d2e -> consumer 0x%x"
                              " (scratch call + resume)\n",
                              RX_CONSUMER);
                return true;
            }
            return false;
        }
        cpu->env.regs[14] = 0x118d2eu | 1;
        cpu->env.regs[15] = RX_CONSUMER;
        cpu_exit(CPU(cpu));
        /* v1.0-dr: a wfi-parked vCPU ignores cpu_exit until woken:
         * clear the halt and kick the thread (the txresp recipe) —
         * without this the rewritten PC is never observed and the
         * frames of a sequence after the first are never consumed
         * (the "injects 2, consumes 1" signature). */
        CPU(cpu)->halted = 0;
        qemu_cpu_kick(CPU(cpu));
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trig park window"
                      " pc 0x118d2e -> consumer 0x%x\n", RX_CONSUMER);
        return true;
    }
    return false;
}

/* ---- main tick --------------------------------------------------- */
/* v1.0-cp: N1_FORCECALL="va:r0:r1" — one-shot generic force-call
 * (delay-spin or crash-park windows).  Called from the forever-tick
 * in n1_wifi_progress so it still fires after the RX machinery goes
 * dormant (the delayed park comes ~15-20 s after consumption). */
void n1_rx_forcecall_try(ARMCPU *cpu)
{
    /*
     * v1.0-cp: N1_FORCECALL="va:r0:r1" — one-shot generic force-call
     * from the same fire windows txresp_fire uses (delay-spin, then
     * the crash park).  Debug aid: call one firmware function with
     * chosen arguments at a chosen moment.
     */
    if (!cpu || rx.force_done) {
        return;
    }
    {
        const char *fc = getenv("N1_FORCECALL");

        if (fc) {
            static uint32_t fva, fr0, fr1;
            static bool fparsed;
            uint32_t pc = cpu->env.regs[15];
            uint32_t lr = 0;

            if (!fparsed) {
                unsigned long v[3] = { 0, 0, 0 };

                if (sscanf(fc, "%li:%li:%li", &v[0], &v[1], &v[2]) >= 1) {
                    fva = v[0];
                    fr0 = v[1];
                    fr1 = v[2];
                }
                fparsed = true;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: FORCECALL armed"
                              " 0x%x(r0=0x%x, r1=0x%x)\n", fva, fr0, fr1);
            }
            if (pc == TXA_DELAY_SPIN &&
                cpu->env.regs[14] == TXA_DELAY_LR &&
                !rx.tx_no_spin) {
                uint16_t selfloop = 0xe7fe;

                cpu_physical_memory_write(TXA_CAVE, &selfloop, 2);
                lr = TXA_CAVE | 1;
            } else if (pc == 0x118d2e) {
                lr = 0x118d2e | 1;
            }
            if (lr) {
                cpu->env.regs[0] = fr0;
                cpu->env.regs[1] = fr1;
                cpu->env.regs[14] = lr;
                cpu->env.regs[15] = fva;
                cpu_exit(CPU(cpu));
                if (pc == 0x118d2e) {
                    CPU(cpu)->halted = 0;
                    qemu_cpu_kick(CPU(cpu));
                }
                rx.force_done = true;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: FORCECALL fired"
                              " 0x%x(r0=0x%x, r1=0x%x) from pc 0x%x\n",
                              fva, fr0, fr1, pc);
            }
        }
    }
}

static void rx_step(void)
{
    uint64_t now = qemu_clock_get_ms(n1_harness_clock());
    ARMCPU *cpu = first_cpu ? ARM_CPU(first_cpu) : NULL;

    if (rx.state == RXS_OFF) {
        /* v1.0-ch: the response TX survives the injector finishing
         * (the consumer's aftermath — watchdog park etc. — happens
         * after RXS_OFF) */
        if (rx.tx_state == 1 && cpu &&
            txresp_fire(cpu, cpu->env.regs[15])) {
            rx.tx_state = 2;
        }
        return;
    }
    if (rx.state == RXS_PARSE) {
        const char *e = getenv("N1_RX_INJECT");

        rx.air = n1_air_enabled();
        rx.host = getenv("N1_HOST_ATTACH") != NULL;
        if (!e && !rx.air) {
            rx.state = RXS_OFF;      /* inert without the env */
            return;
        }
        rx.state = RXS_WAITSTAGE;
        rx.gate_mask = rx.air || rx.host ? 0 : 0x0003100e;
        rx.freq = rx.air ? 2437 : 2412;
        rx.phyif = 0x41;
        rx.descfld = 2;
        /* Only the legacy boot path may bootstrap the first buffer in
         * stream mode. In unpatched mode wait for a firmware-owned WQE. */
        rx.rearm = !rx.host && g_strcmp0(getenv("N1_UNPATCHED"), "1") != 0;
        rx.delay_ms = 1000;
        rx.interval_ms = rx.air ? 0 : 1000;
        rx.ridx = 0xffff;
        rx.qcnt = 0xffffffff;
        rx.native = 0;
        rx.native_raised = 0;
        {
            const char *nv = getenv("N1_RX_NATIVE");

            if (rx.air || rx.host ||
                g_strcmp0(getenv("N1_UNPATCHED"), "1") == 0 ||
                (nv && strtoul(nv, NULL, 0))) {
                rx.native = 1;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT NATIVE mode"
                              " (event ch0 bit17, IRQ 34, no force-call)\n");
            }
        }
        {
            const char *v = getenv("N1_RX_GATE_MASK");

            if (v && !rx.host && !rx.air) {
                rx.gate_mask = strtoul(v, NULL, 0);
            }
            v = getenv("N1_RX_FREQ");
            if (v) {
                rx.freq = strtoul(v, NULL, 0);
            }
            v = getenv("N1_RX_PHYIF");
            if (v) {
                rx.phyif = strtoul(v, NULL, 0);
            }
            v = getenv("N1_RX_DESCFLD");
            if (v) {
                rx.descfld = strtoul(v, NULL, 0) & 7;
            }
            v = getenv("N1_RX_REARM");
            if (v && !strtoul(v, NULL, 0)) {
                rx.rearm = 0;
            }
            /* v1.0-du: in native mode the INITIAL post stays
             * synthetic (the peer's first buffer hand-out); frames 2+
             * wait for the UMAC's own re-post (the !rx.native gate on
             * the re-arm path below). */
            v = getenv("N1_RX_DELAY");
            if (v) {
                rx.delay_ms = atoi(v);
            }
            v = getenv("N1_RX_INTERVAL");
            if (v) {
                rx.interval_ms = atoi(v);
            }
            v = getenv("N1_RX_WQEIDX");
            if (v && !rx.host && !rx.air && rx.rearm) {
                rx.wqe_forced = atoi(v);
            }
            v = getenv("N1_RX_POKE");
            if (v) {
                const char *p = v;

                while (*p && rx.npokes < 16) {
                    char *end;
                    unsigned long va = strtoul(p, &end, 0);
                    unsigned long val = 0;
                    unsigned long sz = 1;

                    if (*end == ':' && end[1]) {
                        p = end + 1;
                        val = strtoul(p, &end, 0);
                        if (*end == ':' && end[1]) {
                            p = end + 1;
                            sz = strtoul(p, &end, 0);
                        }
                    }
                    if (sz != 1 && sz != 2 && sz != 4) {
                        sz = 1;
                    }
                    rx.pokes[rx.npokes].va = (uint32_t)va;
                    rx.pokes[rx.npokes].val = (uint32_t)val;
                    rx.pokes[rx.npokes].size = (uint8_t)sz;
                    rx.npokes++;
                    p = (*end == ',') ? end + 1 : end;
                    if (!*p) {
                        break;
                    }
                }
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT armed"
                              " %d generic poke(s)\n", rx.npokes);
            }
            v = getenv("N1_TX_RESP");
            /* v1.0-ch: default ON — auth requests get a firmware
             * generic-send response (the AP MLME that would answer
             * never runs in this emulator; the harness plays the
             * SME decision, the FIRMWARE does the transmission).
             * N1_TX_RESP=0 disables. */
            rx.tx_resp = !rx.air && !rx.host &&
                         g_strcmp0(getenv("N1_UNPATCHED"), "1") != 0 &&
                         !(v && strtoul(v, NULL, 0) == 0);
            {
                const char *sp = getenv("N1_TX_SPIN");

                if (sp && strtoul(sp, NULL, 0)) {
                    rx.tx_no_spin = 0;
                }
            }
            if (rx.tx_resp) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-RESP armed:"
                              " auth requests get a firmware"
                              " generic-send (0x11cca4) response"
                              " (spin window %s)\n",
                              rx.tx_no_spin ? "off" : "on");
            }
        }
        if (rx.air) {
            qemu_log_mask(LOG_UNIMP, "n1-air: RX native freq=%u delay=%dms"
                          " initial-handout=%d\n", rx.freq, rx.delay_ms,
                          rx.rearm);
            return;
        }
        if (!*e || !strcmp(e, "default")) {
            static const char probe_req_hex[] =
                "4000ffffffffffffaabbccddeeffffffffffffff0000";
            const char *p = probe_req_hex;

            p = rx_parse_frame(p, &rx.frames[0]);
            rx.nframes = 1;
        } else {
            while (*e && rx.nframes < 16) {
                const char *next = rx_parse_frame(e,
                                                  &rx.frames[rx.nframes]);

                if (rx.frames[rx.nframes].len >= 4) {
                    rx.nframes++;
                }
                if (!next || !*next) {
                    break;
                }
                e = (*next == ',') ? next + 1 : next;
            }
        }
        rx.frame_i = 0;
        qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT armed: %d frame(s)"
                      " gate|=%#x freq=%u phyif=%#x delay=%dms"
                      " interval=%dms\n",
                      rx.nframes, rx.gate_mask, rx.freq, rx.phyif,
                      rx.delay_ms, rx.interval_ms);
        {
            int i;

            for (i = 0; i < rx.nframes; i++) {
                char hex[3 * 12 + 1];
                int j;

                for (j = 0; j < rx.frames[i].len && j < 12; j++) {
                    snprintf(hex + j * 3, 4, "%02x ",
                             rx.frames[i].bytes[j]);
                }
                hex[j * 3] = 0;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT"
                              " frame[%d/%d] len %d: %s\n", i,
                              rx.nframes, rx.frames[i].len, hex);
            }
        }
        return;
    }

    /* reaction detectors run on every tick once armed */
    if (rx.state >= RXS_WAITDELAY) {
        rx_watch();
    }
    /* v1.0-ch: once the injected auth has been consumed, fire the
     * firmware generic send with our seq-2 response */
    if (rx.tx_state == 1 && cpu) {
        if (txresp_fire(cpu, cpu->env.regs[15])) {
            rx.tx_state = 2;
        }
    }
    /* crash park beacon (full analysis comes from CRASHDUMP in n1.c) */
    if (cpu && rx.state >= RXS_PREP && rx.state <= RXS_REACT &&
        cpu->env.regs[15] == 0x118d2e) {
        if (!rx.react_logged) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT crash park"
                          " 0x118d2e after injection — see"
                          " CRASHDUMP\n");
            rx.react_logged = true;
        }
    }

    switch (rx.state) {
    case RXS_WAITSTAGE:
    {
        uint32_t ctx = rx_rd32(RXA_CTX_CELL);
        uint8_t stage = 0xff;

        if (ctx >= 0x20000000u && ctx < 0x20100000u) {
            stage = rx_rd8(ctx + 0x6f);
        }
        if (stage == 0x64) {
            rx.t_stage = now;
            rx.state = RXS_WAITDELAY;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT stage 0x64"
                          " up, first frame in %dms\n", rx.delay_ms);
        }
        break;
    }
    case RXS_WAITDELAY:
        if (now - rx.t_stage >= (uint64_t)rx.delay_ms) {
            rx.state = RXS_PREP;
            rx_txmap_dump();
        }
        break;
    case RXS_PREP:
        if (rx.host && !n1_host_attached()) {
            break;
        }
        if (rx.air) {
            unsigned len;
            RxFrame *frame = &rx.frames[0];
            const uint8_t *mpdu = n1_air_rx_peek(&len, &frame->info);
            unsigned limit = rx.host ? sizeof(frame->bytes) : RX_LEGACY_MAX;

            if (!mpdu) {
                break;
            }
            /* The host's 2024-byte posted buffers leave 1928 bytes after
             * the 0x60 metadata. Keep the legacy limit for bootstrap. */
            if (len < 10 || len > limit) {
                qemu_log_mask(LOG_UNIMP, "n1-air: RX drop len=%u"
                              " (supported 10..%u)\n", len, limit);
                n1_air_rx_pop();
                break;
            }
            /* No hardware ACK/RTS/CTS engine. Sending those frames to
             * CR0 as management would violate MLME's header contract.
             * Explicit raw-injection tests remain a separate path. */
            bool data = rx.host && n1_datapath_data_frame(mpdu, len);
            if (len < 24 || ((mpdu[0] & 0x0f) && !data)) {
                qemu_log_mask(LOG_UNIMP, "n1-air: RX drop len=%u"
                              " unsupported frame fc=%02x%02x\n",
                              len, mpdu[0], mpdu[1]);
                n1_air_rx_pop();
                break;
            }
            frame->ethernet = false;
            if (data) {
                size_t size = sizeof(frame->bytes);
                int link = n1_datapath_peer_link(mpdu + 10);

                if (n1_datapath_rx(mpdu, len)) {
                    n1_air_rx_pop(); /* data processor regained host space */
                    break;
                }
                if (n1_datapath_rx_busy()) {
                    break; /* retry the original MPDU when TR12 has space */
                }
                if (link < 0 || link >= 0x2c ||
                    !n1_datapath_offload(mpdu, len, frame->bytes, &size)) {
                    qemu_log_mask(LOG_UNIMP, "n1-air: RX drop len=%u"
                                  " WFRP rejected link=%d\n", len, link);
                    n1_air_rx_pop();
                    break;
                }
                frame->ethernet = true;
                frame->link = link;
                frame->len = size;
            } else {
                frame->len = len;
                memcpy(frame->bytes, mpdu, len);
            }
        } else if (rx.frame_i >= rx.nframes) {
            rx.state = RXS_OFF;
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT done (%d"
                          " frame(s))\n", rx.frame_i);
            break;
        }
        if (rx_prep_frame(&rx.frames[rx.air ? 0 : rx.frame_i])) {
            if (rx.air) {
                n1_air_rx_pop();
            }
            rx.t_prep = now;
            rx.shadow_seen = false;
            rx.react_logged = false;
            rx.state = RXS_WAITNAT;
        }
        break;
    case RXS_WAITNAT:
    {
        /* did a natural consumer run pick the cell up already? */
        uint32_t ctx = rx_rd32(RXA_CTX_CELL);
        uint32_t c4c = (ctx >= 0x20000000u && ctx < 0x20100000u) ?
                       rx_rd32(ctx + 0x4c) : rx.ctx4c_at_prep;

        if (rx.ridx != rx.widx_at_prep || c4c != rx.ctx4c_at_prep) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT consumed by"
                          " natural poll (ridx %u, ctx+0x4c %u)%s\n",
                          rx.ridx, c4c,
                          rx.native ? " — NATIVE path" : "");
            rx.t_done = now;
            rx.state = RXS_REACT;
            break;
        }
        if (rx.native) {
            /* v1.0-ds: honest native mode — no force-call fallback.
             * The ISR/wake chain must deliver the frame; if it does
             * not within 8 s the frame is a give-up (measured). */
            if (now - rx.t_prep >= 8000) {
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-NATIVE frame #%d"
                              " NOT delivered within 8 s (event raised:"
                              " check vt[0x22], en@0x104 bit2, latch0,"
                              " OS_Signal patch) — giving up\n",
                              rx.frame_i);
                rx.t_done = now;
                rx.state = RXS_REACT;
            }
            break;
        }
        if (now - rx.t_prep >= 800) {
            rx.state = RXS_TRIG;
        }
        break;
    }
    case RXS_TRIG:
        if (rx_force_consumer()) {
            rx.t_done = now;
            rx.state = RXS_REACT;
            rx_mlme_scan("post-trig");
        } else if (now - rx.t_prep > 15000) {
            qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-INJECT trigger"
                          " window never matched — giving up on"
                          " frame #%d\n", rx.frame_i);
            rx.t_done = now;
            rx.state = RXS_REACT;
        }
        break;
    case RXS_REACT:
    {
        /* compact state line for the first ticks after the trigger */
        static int react_dumps;
        uint32_t ctx = rx_rd32(RXA_CTX_CELL);

        /* arm the response TX once the frame is confirmed consumed */
        if (rx.tx_resp && rx.tx_state == 0 &&
            (rx.react_logged || rx.ridx != rx.widx_at_prep)) {
            if (txresp_build(&rx.frames[rx.frame_i], &rx.txframe)) {
                rx.tx_state = 1;
                qemu_log_mask(LOG_UNIMP, "n1-wifi: TX-RESP armed for"
                              " frame #%d (consumed)\n", rx.frame_i);
            }
        }

        if (react_dumps < 4) {
            uint32_t sh = 0, gate = rx_rd32(RXA_GATE);

            react_dumps++;
            if (ctx >= 0x20000000u && ctx < 0x20100000u && rx.wqe) {
                uint8_t cursor = rx_rd8(rx.wqe + 0x5c);

                cpu_physical_memory_read(RXA_SHADOW +
                                         (uint32_t)rx.slot_idx *
                                         RX_CELL_STRIDE, &sh, 4);
                qemu_log_mask(LOG_UNIMP, "n1-wifi: RX-REACT state#%d"
                              " gate=0x%x ridx=%u widx=%u ctx"
                              " +2c=%u +4c=%u +118=%u wqe.status=0x%02x"
                              " wqe.cur=%u wqe.st=0x%02x shadow=%08x"
                              " q=%u\n",
                              react_dumps, gate, rx_rd16(RXA_RIDX),
                              rx_rd16(RXA_WIDX), rx_rd32(ctx + 0x2c),
                              rx_rd32(ctx + 0x4c), rx_rd32(ctx + 0x118),
                              rx_rd8(rx.wqe + 0x10), cursor,
                              rx_rd8(rx.wqe + 0x54 + ((cursor - 1) & 7)),
                              sh, rx_rd32(RXA_QUEUE_CNT));
            }
        }
        if (now - rx.t_done >= (uint64_t)rx.interval_ms) {
            rx.frame_i = rx.frame_i == INT_MAX ? 0 : rx.frame_i + 1;
            react_dumps = 0;
            rx.state = RXS_PREP;
        }
        break;
    }
    default:
        break;
    }
}

/* Once the normal boot delay has elapsed, stop pacing socket traffic at
 * the diagnostic progress timer's 500 ms cadence. Run on the same QEMU
 * clock and always wait for a free ring slot and an armed WQE. */
static void rx_air_poll(void *opaque)
{
    rx_step();
    timer_mod(rx.air_timer, qemu_clock_get_ms(n1_harness_clock()) + 20);
}

void n1_rx_try_inject(void)
{
    if (!rx.air_timer) {
        rx_step();
        if (rx.air && rx.state == RXS_PREP) {
            rx.air_timer = timer_new_ms(n1_harness_clock(), rx_air_poll, NULL);
            timer_mod(rx.air_timer, qemu_clock_get_ms(n1_harness_clock()) + 20);
        }
    }
}

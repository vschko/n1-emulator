/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * n1pclog — logging-only PC / data watch tracer for the N1 firmware
 * (round 9).  A diagnostic feature of the emulator: "dynamically check
 * things" without changing guest behaviour.  Nothing here writes guest
 * state; the plugin only prints.
 *
 * Usage (via -plugin, lists are ':'-separated — QEMU splits args on ','):
 *   -plugin libn1pclog.dylib,arg=pc=0x121E80:0x122145[,arg=pc=...]\
 *          ,arg=mem=0x2008B108:8:w[,arg=mem=...]\
 *          ,arg=file=build/trace.log[,arg=limit=20000]
 *
 *   pc=VA        exact watch on ONE instruction: on each execution print
 *                vcpu, seq counters, VA, r0..r3, lr, pc and the access
 *                counter.  Registered per instruction (not per TB), so
 *                mid-function branch targets are caught.
 *   mem=VA:LEN:M data watch on [VA, VA+LEN): M is r, w or rw.  On each
 *                matching access print vaddr, size, direction, value and
 *                the accessing instruction's VA.
 *   file=PATH    output file (default: stderr of the emulator process).
 *   limit=N      stop printing after N lines (counters keep running).
 *
 * Output lines:
 *   PCLOG HIT  seq=<n> insn=<insns> va=<addr> r0=.. r1=.. r2=.. r3=.. lr=.. pc=..
 *   PCLOG MEM  seq=<n> va=<addr> len=<s> <r|w> val=<v> by=<insn va>
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define MAX_WATCHES 64

typedef struct {
    uint64_t addr;
    uint32_t len;               /* pc watches: 0 */
    bool rd, wr;
} Watch;

static Watch pc_watches[MAX_WATCHES];
static int npc;
static Watch mem_watches[MAX_WATCHES];
static int nmem;

static FILE *out;
static unsigned long limit = 20000;
static unsigned long lines;
static GMutex lock;

static qemu_plugin_reg_descriptor h_r0, h_r1, h_r2, h_r3, h_lr, h_pc;
/* r10 (R2): the CPU mode/mask state on every hit — IPSR (inside xPSR)
 * tells thread vs exception context, PRIMASK/BASEPRI tell whether a
 * pended exception can preempt at all. */
static qemu_plugin_reg_descriptor h_xpsr, h_primask, h_basepri;
static bool regs_ready;
static uint64_t insns_total;    /* executed instructions (approx: TB granularity) */

static uint64_t reg64(qemu_plugin_reg_descriptor *h)
{
    uint64_t v = 0;
    GByteArray *ba = g_byte_array_new();

    if (h->name && qemu_plugin_read_register(h->handle, ba)) {
        int i;
        for (i = 0; i < (int)ba->len && i < 8; i++) {
            v |= (uint64_t)ba->data[i] << (8 * i);
        }
    }
    g_byte_array_free(ba, TRUE);
    return v;
}

static bool watch_hit(uint64_t va)
{
    int i;
    for (i = 0; i < npc; i++) {
        if (pc_watches[i].addr == va) {
            return true;
        }
    }
    return false;
}

/* exec callback of a watched instruction */
static void insn_exec(unsigned int vcpu_index, void *ud)
{
    uint64_t va = (uint64_t)(uintptr_t)ud;

    if (!regs_ready) {
        return;
    }
    g_mutex_lock(&lock);
    if (lines < limit) {
        lines++;
        fprintf(out, "PCLOG HIT vcpu=%u seq=%lu insn=%" PRIu64
                " va=%08" PRIx64 " r0=%08" PRIx64 " r1=%08" PRIx64
                " r2=%08" PRIx64 " r3=%08" PRIx64 " lr=%08" PRIx64
                " pc=%08" PRIx64 " xpsr=%08" PRIx64 " pm=%" PRIx64
                " bp=%" PRIx64 "\n",
                vcpu_index, lines, insns_total, va,
                reg64(&h_r0), reg64(&h_r1), reg64(&h_r2), reg64(&h_r3),
                reg64(&h_lr), reg64(&h_pc), reg64(&h_xpsr),
                reg64(&h_primask), reg64(&h_basepri));
        fflush(out);
    }
    g_mutex_unlock(&lock);
}

/* memory callback: userdata = accessing instruction VA */
static void mem_cb(unsigned int vcpu_index, qemu_plugin_meminfo_t info,
                   uint64_t vaddr, void *ud)
{
    uint64_t by = (uint64_t)(uintptr_t)ud;
    uint32_t size = 1u << qemu_plugin_mem_size_shift(info);
    bool store = qemu_plugin_mem_is_store(info);
    int i;
    uint64_t val = 0;

    for (i = 0; i < nmem; i++) {
        Watch *w = &mem_watches[i];
        if (vaddr < w->addr || vaddr + size > w->addr + w->len) {
            continue;
        }
        if (store ? !w->wr : !w->rd) {
            continue;
        }
        {
            GByteArray *ba = g_byte_array_new();
            if (qemu_plugin_read_memory_vaddr(vaddr, ba, size > 8 ? 8 : size)) {
                int k;
                for (k = 0; k < (int)ba->len && k < 8; k++) {
                    val |= (uint64_t)ba->data[k] << (8 * k);
                }
            }
            g_byte_array_free(ba, TRUE);
        }
        g_mutex_lock(&lock);
        if (lines < limit) {
            lines++;
            fprintf(out, "PCLOG MEM vcpu=%u seq=%lu va=%08" PRIx64
                    " len=%u %s val=%08" PRIx64 " by=%08" PRIx64 "\n",
                    vcpu_index, lines, vaddr, size, store ? "w" : "r",
                    val, by);
            fflush(out);
        }
        g_mutex_unlock(&lock);
        return;
    }
}

static void vcpu_tb_exec(unsigned int vcpu_index, void *ud)
{
    /* counter bump only; ud = insn count of the TB (registered value) */
    g_mutex_lock(&lock);
    insns_total += (uint64_t)(uintptr_t)ud;
    g_mutex_unlock(&lock);
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    size_t i;

    /* instruction-count bump for every TB execution (cheap) */
    qemu_plugin_register_vcpu_tb_exec_cb(tb, vcpu_tb_exec,
                                         QEMU_PLUGIN_CB_NO_REGS,
                                         (void *)(uintptr_t)n);
    for (i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t va = qemu_plugin_insn_vaddr(insn);

        if (npc && watch_hit(va)) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, insn_exec,
                                                   QEMU_PLUGIN_CB_R_REGS,
                                                   (void *)(uintptr_t)va);
        }
        if (nmem) {
            qemu_plugin_register_vcpu_mem_cb(insn, mem_cb,
                                             QEMU_PLUGIN_CB_NO_REGS,
                                             QEMU_PLUGIN_MEM_RW,
                                             (void *)(uintptr_t)va);
        }
    }
}

static void pick_regs(void)
{
    /* M-profile gdb names: r0..r15; aarch64 fallback: x0..x30 */
    static const char *cand_r0[] = { "r0", "x0", NULL };
    static const char *cand_r1[] = { "r1", "x1", NULL };
    static const char *cand_r2[] = { "r2", "x2", NULL };
    static const char *cand_r3[] = { "r3", "x3", NULL };
    static const char *cand_lr[] = { "r14", "lr", "x30", NULL };
    static const char *cand_pc[] = { "r15", "pc", NULL };
    static const char *cand_xpsr[] = { "xpsr", "cpsr", NULL };
    static const char *cand_pm[] = { "primask", NULL };
    static const char *cand_bp[] = { "basepri", NULL };
    const char **cands[9] = { cand_r0, cand_r1, cand_r2, cand_r3,
                              cand_lr, cand_pc, cand_xpsr, cand_pm,
                              cand_bp };
    qemu_plugin_reg_descriptor *dst[9] = { &h_r0, &h_r1, &h_r2, &h_r3,
                                           &h_lr, &h_pc, &h_xpsr,
                                           &h_primask, &h_basepri };
    GArray *regs = qemu_plugin_get_registers();
    unsigned int i;

    memset(&h_r0, 0, sizeof(h_r0)); memset(&h_r1, 0, sizeof(h_r1));
    memset(&h_r2, 0, sizeof(h_r2)); memset(&h_r3, 0, sizeof(h_r3));
    memset(&h_lr, 0, sizeof(h_lr)); memset(&h_pc, 0, sizeof(h_pc));
    memset(&h_xpsr, 0, sizeof(h_xpsr));
    memset(&h_primask, 0, sizeof(h_primask));
    memset(&h_basepri, 0, sizeof(h_basepri));
    for (i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor *d =
            &g_array_index(regs, qemu_plugin_reg_descriptor, i);
        unsigned int j;
        for (j = 0; j < 9; j++) {
            const char **c;
            for (c = cands[j]; *c; c++) {
                if (!strcmp(d->name, *c)) {
                    *dst[j] = *d;
                    break;
                }
            }
        }
    }
    regs_ready = true;
    fprintf(out, "PCLOG regs: r0=%s r1=%s r2=%s r3=%s lr=%s pc=%s"
            " xpsr=%s primask=%s basepri=%s\n",
            h_r0.name ? h_r0.name : "-", h_r1.name ? h_r1.name : "-",
            h_r2.name ? h_r2.name : "-", h_r3.name ? h_r3.name : "-",
            h_lr.name ? h_lr.name : "-", h_pc.name ? h_pc.name : "-",
            h_xpsr.name ? h_xpsr.name : "-",
            h_primask.name ? h_primask.name : "-",
            h_basepri.name ? h_basepri.name : "-");
    fflush(out);
}

static void vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    if (!regs_ready) {
        pick_regs();
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    int i;

    out = stderr;
    for (i = 0; i < argc; i++) {
        const char *eq = strchr(argv[i], '=');
        char key[32];
        const char *val = eq ? eq + 1 : argv[i];
        size_t klen = eq ? (size_t)(eq - argv[i]) : 0;

        if (klen >= sizeof(key)) {
            continue;
        }
        if (eq) {
            memcpy(key, argv[i], klen);
            key[klen] = 0;
        } else {
            key[0] = 0;
        }
        if (!strcmp(key, "pc")) {
            char *s = g_strdup(val), *tok;
            for (tok = strtok(s, ":"); tok && npc < MAX_WATCHES;
                 tok = strtok(NULL, ":")) {
                pc_watches[npc].addr = strtoull(tok, NULL, 0);
                pc_watches[npc].len = 0;
                npc++;
            }
            g_free(s);
        } else if (!strcmp(key, "mem")) {
            /* groups separated by ':': ADDR[/LEN[:MODE]]...  LEN
             * defaults to 4, MODE to "rw".  A token that starts with
             * 'r' or 'w' is a mode for the preceding pair. */
            char *s = g_strdup(val);
            char *save = NULL;
            char *tok = strtok_r(s, ":", &save);
            uint64_t pend_a = 0;
            bool have_pend = false;
            const char *pend_mode = "rw";

            while (tok && nmem < MAX_WATCHES) {
                if (tok[0] == 'r' || tok[0] == 'w') {
                    pend_mode = tok;
                } else {
                    if (have_pend) {
                        mem_watches[nmem].addr = pend_a;
                        mem_watches[nmem].len = 4;
                        mem_watches[nmem].rd = strchr(pend_mode, 'r') != NULL;
                        mem_watches[nmem].wr = strchr(pend_mode, 'w') != NULL;
                        nmem++;
                    }
                    char *slash = strchr(tok, '/');
                    if (slash) {
                        *slash = 0;
                        pend_a = strtoull(tok, NULL, 0);
                        mem_watches[nmem].len =
                            (uint32_t)strtoull(slash + 1, NULL, 0);
                        mem_watches[nmem].addr = pend_a;
                        mem_watches[nmem].rd = strchr(pend_mode, 'r') != NULL;
                        mem_watches[nmem].wr = strchr(pend_mode, 'w') != NULL;
                        nmem++;
                        have_pend = false;
                    } else {
                        pend_a = strtoull(tok, NULL, 0);
                        have_pend = true;
                    }
                    pend_mode = "rw";
                }
                tok = strtok_r(NULL, ":", &save);
            }
            if (have_pend && nmem < MAX_WATCHES) {
                mem_watches[nmem].addr = pend_a;
                mem_watches[nmem].len = 4;
                mem_watches[nmem].rd = strchr(pend_mode, 'r') != NULL;
                mem_watches[nmem].wr = strchr(pend_mode, 'w') != NULL;
                nmem++;
            }
            g_free(s);
        } else if (!strcmp(key, "file")) {
            out = fopen(val, "w");
            if (!out) {
                out = stderr;
            }
        } else if (!strcmp(key, "limit")) {
            limit = strtoul(val, NULL, 0);
        } else {
            fprintf(stderr, "PCLOG unknown option: %s\n", argv[i]);
        }
    }
    g_mutex_init(&lock);
    fprintf(out, "PCLOG init: pc_watches=%d mem_watches=%d limit=%lu\n",
            npc, nmem, limit);
    {
        int k;
        for (k = 0; k < npc; k++) {
            fprintf(out, "PCLOG pc[%d]=0x%08llx\n", k,
                    (unsigned long long)pc_watches[k].addr);
        }
        for (k = 0; k < nmem; k++) {
            fprintf(out, "PCLOG mem[%d]=0x%08llx len=%u %s%s\n", k,
                    (unsigned long long)mem_watches[k].addr,
                    mem_watches[k].len,
                    mem_watches[k].rd ? "r" : "",
                    mem_watches[k].wr ? "w" : "");
        }
        fflush(out);
    }
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    return 0;
}

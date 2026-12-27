/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * n1trace — lightweight windowed TB tracer for the N1 wifi firmware.
 *
 * Usage:
 *   -plugin libn1trace.dylib,arg=windows=LO:HI[+LO:HI...],arg=arm=VA[,follow=N]
 *
 * TBs whose start falls inside a window get an execution callback that
 * prints "N1T <vcpu> <pc>" — but only after the first execution of the
 * arm address (0x565f5c = psim SetTestMode handler by default), so the
 * boot itself produces no output.  follow=N additionally prints the
 * next N TBs of ANY address after arming (breadcrumbs out of the
 * windows).  Used to trace the psim TX-generator call path (GCALL
 * injector) without a gdbstub.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef struct {
    uint64_t lo, hi;
} Win;

static Win wins[16];
static int nwin;
static uint64_t arm_va = 0x565f5c;
static long follow = 64;
static bool armed;
static bool trace_all;
static bool dump_regs;

static bool in_win(uint64_t pc)
{
    int i;

    for (i = 0; i < nwin; i++) {
        if (pc >= wins[i].lo && pc < wins[i].hi) {
            return true;
        }
    }
    return false;
}

static void vcpu_tb_exec(unsigned int vcpu_index, void *ud)
{
    uint64_t pc = (uint64_t)(uintptr_t)ud;

    if (!armed) {
        if (arm_va == 0) {          /* arm=0: armed from first TB */
            armed = true;
        } else {
            /* tb vaddr may carry a small thumb-encoding skew */
            if (pc < arm_va || pc > arm_va + 4) {
                return;
            }
            armed = true;
            fprintf(stderr, "N1T vcpu=%u ARMED pc=%08llx\n", vcpu_index,
                    (unsigned long long)pc);
        }
    }
    if (trace_all && follow > 0) {
        follow--;
        fprintf(stderr, "N1T vcpu=%u f=%08llx\n", vcpu_index,
                (unsigned long long)pc);
        return;
    }
    if (in_win(pc)) {
        fprintf(stderr, "N1T vcpu=%u tb=%08llx", vcpu_index,
                (unsigned long long)pc);
        if (dump_regs) {
            static qemu_plugin_reg_descriptor rd[5];
            static bool rd_init;
            int i;

            if (!rd_init) {
                g_autoptr(GArray) reg_list = qemu_plugin_get_registers();
                const char *want[5] = { "r0", "r1", "r2", "r3", "r4" };
                int found = 0;

                for (i = 0; i < (int)reg_list->len && found < 5; i++) {
                    qemu_plugin_reg_descriptor *d = &g_array_index(
                        reg_list, qemu_plugin_reg_descriptor, i);
                    int j;

                    for (j = 0; j < 5; j++) {
                        if (!strcmp(d->name, want[j])) {
                            rd[j] = *d;
                            found++;
                            break;
                        }
                    }
                }
                rd_init = true;
            }
            for (i = 0; i < 5; i++) {
                uint64_t v = 0;

                if (rd[i].name) {
                    GByteArray *ba = g_byte_array_new();

                    if (qemu_plugin_read_register(rd[i].handle, ba)) {
                        int k;

                        for (k = 0; k < (int)ba->len && k < 8; k++) {
                            v |= (uint64_t)ba->data[k] << (8 * k);
                        }
                        fprintf(stderr, " %s=%llx", rd[i].name,
                                (unsigned long long)v);
                    }
                    g_byte_array_free(ba, TRUE);
                }
            }
        }
        fprintf(stderr, "\n");
    }
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    uint64_t pc = qemu_plugin_tb_vaddr(tb);

    if (in_win(pc) || (pc >= arm_va && pc <= arm_va + 4) || trace_all) {
        qemu_plugin_register_vcpu_tb_exec_cb(tb, vcpu_tb_exec,
                                             dump_regs ?
                                             QEMU_PLUGIN_CB_R_REGS :
                                             QEMU_PLUGIN_CB_NO_REGS,
                                             (void *)(uintptr_t)pc);
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    int i;

    for (i = 0; i < argc; i++) {
        char key[32], val[128];
        const char *eq = strchr(argv[i], '=');
        size_t klen = eq ? (size_t)(eq - argv[i]) : 0;
        size_t vlen = eq ? strlen(eq + 1) : 0;

        if (!eq || klen >= sizeof(key) || vlen >= sizeof(val)) {
            fprintf(stderr, "N1T bad option: %s\n", argv[i]);
            continue;
        }
        memcpy(key, argv[i], klen);
        key[klen] = 0;
        memcpy(val, eq + 1, vlen + 1);
        if (strcmp(key, "windows") == 0) {
            char *w = val, *plus;

            while (w && nwin < 16) {
                uint64_t lo, hi;

                plus = strchr(w, '+');
                if (plus) {
                    *plus = 0;
                }
                if (sscanf(w, "%li:%li", (long *)&lo, (long *)&hi) == 2
                    && hi > lo) {
                    wins[nwin].lo = lo;
                    wins[nwin].hi = hi;
                    nwin++;
                }
                w = plus ? plus + 1 : NULL;
            }
        } else if (strcmp(key, "arm") == 0) {
            arm_va = strtoull(val, NULL, 0);
        } else if (strcmp(key, "regs") == 0) {
            dump_regs = strtol(val, NULL, 0) != 0;
        } else if (strcmp(key, "follow") == 0) {
            follow = strtol(val, NULL, 0);
        } else {
            fprintf(stderr, "N1T unknown option: %s\n", argv[i]);
        }
    }
    if (!nwin) {
        /* default: the whole psim code segment */
        wins[0].lo = 0x564000;
        wins[0].hi = 0x56e000;
        nwin = 1;
    }
    trace_all = follow > 0;
    fprintf(stderr, "N1T init: arm=%08llx windows=%d follow=%ld\n",
            (unsigned long long)arm_va, nwin, follow);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    return 0;
}

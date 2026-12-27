/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Apple N1 Wi-Fi firmware logger capture (0x43c08000 window).
 *
 * From the knowledge base: UMAC log writers push up to three ULEB32
 * arguments into MMIO 0x43c08080..0x43c080a0 and then the encoded
 * callsite (LR - runtime base, low 24 bits) into 0x43c080a4; the first
 * argument word carries the timestamp (low 23 bits of word>>8, 3 MHz
 * domain) and the source id lives at base+0x38.  This device captures
 * the stream and prints one human-readable line per record.
 */

#include "qemu/osdep.h"
#include "hw/core/sysbus.h"
#include "qemu/log.h"
#include "qom/object.h"

#define TYPE_N1_LOGGER "n1-logger"
OBJECT_DECLARE_SIMPLE_TYPE(N1LoggerState, N1_LOGGER)

#define N1_LOGGER_SIZE     0x1000
#define N1_LOGGER_REG_SRC  0x38
#define N1_LOGGER_ARG_BASE 0x80
#define N1_LOGGER_ARG_LAST 0xa0
#define N1_LOGGER_CALLSITE 0xa4

struct N1LoggerState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;

    uint32_t src;
    uint32_t args[10];
    int arg_count;
    uint64_t records;

    /*
     * v1.0-aw: consecutive-duplicate collapse.  Firmware wait loops
     * (map-phase page services) re-post the identical logger record
     * for every retry -- up to millions of times per page -- and each
     * qemu_log line costs an fflush+write syscall (~45us), which made
     * the early boot spend 96% of host time in the logger.  A record
     * identical to the pending one is counted instead of printed; the
     * pending line goes out (with a "[xN]" suffix) as soon as the
     * stream moves on, plus a liveness line every 2^20 repeats so a
     * long flood stays visible in the log.  N1_LOG_RAW=1 restores the
     * one-line-per-record behaviour.
     */
    bool dedup;
    bool have_pending;
    uint64_t pending_repeats;
    uint32_t pend_src;
    uint32_t pend_args[10];
    int pend_arg_count;
};

static void n1_logger_print(N1LoggerState *s, uint32_t src,
                            const uint32_t *args, int arg_count,
                            uint64_t repeats)
{
    uint32_t w0 = args[0];
    uint64_t ts = (w0 >> 8) & 0x7fffff;
    uint32_t callsite = args[9];
    uint32_t site = callsite & 0x1ffffff;
    int i;

    qemu_log_mask(LOG_UNIMP, "n1-log: src=%u ts=%llu us=%llu"
                  " site=0x%x(raw 0x%x) a0=0x%x",
                  src, (unsigned long long)ts,
                  (unsigned long long)(ts / 3),
                  site | 1, callsite, args[0]);
    for (i = 1; i < 9 && i < arg_count; i++) {
        qemu_log_mask(LOG_UNIMP, " a%d=0x%x", i, args[i]);
    }
    if (repeats) {
        qemu_log_mask(LOG_UNIMP, " [x%llu]",
                      (unsigned long long)repeats);
    }
    qemu_log_mask(LOG_UNIMP, "\n");
}

static void n1_logger_flush_pending(N1LoggerState *s)
{
    if (!s->have_pending) {
        return;
    }
    n1_logger_print(s, s->pend_src, s->pend_args, s->pend_arg_count,
                    s->pending_repeats);
    s->have_pending = false;
    s->pending_repeats = 0;
}

static void n1_logger_emit(N1LoggerState *s)
{
    s->records++;
    s->arg_count = 0;

    if (s->dedup) {
        if (s->have_pending &&
            s->pend_arg_count == 10 &&
            s->src == s->pend_src) {
            int i, same = 1;

            for (i = 0; i < 10; i++) {
                if (s->args[i] != s->pend_args[i]) {
                    same = 0;
                    break;
                }
            }
            if (same) {
                s->pending_repeats++;
                if (s->pending_repeats &&
                    (s->pending_repeats & 0xfffff) == 0) {
                    /* liveness: full line every 2^20 repeats */
                    n1_logger_print(s, s->pend_src, s->pend_args,
                                    s->pend_arg_count,
                                    s->pending_repeats);
                }
                return;
            }
        }
        n1_logger_flush_pending(s);
        s->pend_src = s->src;
        memcpy(s->pend_args, s->args, sizeof(s->pend_args));
        s->pend_arg_count = 10;
        s->pending_repeats = 0;
        s->have_pending = true;
        return;
    }

    n1_logger_print(s, s->src, s->args, 10, 0);
}

static uint64_t n1_logger_read(void *opaque, hwaddr offset, unsigned size)
{
    N1LoggerState *s = opaque;

    return offset == N1_LOGGER_REG_SRC ? s->src : 0;
}

static void n1_logger_write(void *opaque, hwaddr offset, uint64_t value,
                            unsigned size)
{
    N1LoggerState *s = opaque;

    if (offset == N1_LOGGER_REG_SRC) {
        s->src = value;
        return;
    }
    if (offset >= N1_LOGGER_ARG_BASE && offset <= N1_LOGGER_CALLSITE) {
        int idx = (offset - N1_LOGGER_ARG_BASE) / 4;

        if (idx < 10) {
            s->args[idx] = value;
            if (idx + 1 > s->arg_count) {
                s->arg_count = idx + 1;
            }
        }
        if (offset == N1_LOGGER_CALLSITE) {
            n1_logger_emit(s);
        }
    }
}

static const MemoryRegionOps n1_logger_ops = {
    .read = n1_logger_read,
    .write = n1_logger_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true, },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true, },
};

static void n1_logger_realize(DeviceState *dev, Error **errp)
{
    N1LoggerState *s = N1_LOGGER(dev);

    /* v1.0-aw: collapse consecutive duplicate records by default. */
    s->dedup = getenv("N1_LOG_RAW") == NULL;
    memory_region_init_io(&s->mmio, OBJECT(dev), &n1_logger_ops, s,
                          "n1-logger", N1_LOGGER_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->mmio);
}

static void n1_logger_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "Apple N1 Wi-Fi firmware HW-logger capture (0x43c08000)";
    dc->realize = n1_logger_realize;
}

static const TypeInfo n1_logger_typeinfo = {
    .name = TYPE_N1_LOGGER,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(N1LoggerState),
    .class_init = n1_logger_class_init,
};

static void n1_logger_register_types(void)
{
    type_register_static(&n1_logger_typeinfo);
}

type_init(n1_logger_register_types)

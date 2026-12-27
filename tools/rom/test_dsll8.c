/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Host test for the indexed queues used by WRKT and timer dispatch.
 * Build after gen.py, e.g. cc -Ibuild test_dsll8.c -o build/test_dsll8
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define WQ_HOST_TEST 1
#include "umac_rom.c"

u32 wq_flag_cell;

static void exercise(unsigned nlists, unsigned nitems)
{
    struct dsll8 mgr = {0};
    struct dsll8_list lists[nlists + 1];
    struct dsll8_node nodes[nitems + 1];
    const struct dsll8_list guard_list = {13, 21, 34};
    const struct dsll8_node guard_node = {13, 21, 34, 55};

    lists[nlists] = guard_list;
    nodes[nitems] = guard_node;
    assert(impl_600728(&mgr, 0) == 0);
    assert(impl_60073a(&mgr, 1) == 0);
    impl_600722(&mgr, 0, 1);
    impl_600662(&mgr, nlists, lists, nitems, nodes);
    assert(impl_60073a(&mgr, 0) == nitems);
    assert(impl_60074e(&mgr, 0) == 0);
    assert(impl_600760(&mgr, 0) == nitems - 1);
    for (unsigned i = 0; i < nitems; i++) {
        assert(impl_600728(&mgr, i) == 0);
        assert(impl_600774(&mgr, i) == (i + 1 == nitems ? NONE : i + 1));
        assert(impl_600788(&mgr, i) == (i ? i - 1 : NONE));
    }

    /* Move a middle element to the tail of its own list, as at
     * 0x14d200 with the timer manager and handle 0x7d. */
    unsigned middle = nitems == 156 ? 0x7d : nitems / 2;
    u8 aux = 0xff;
    impl_6007a6(&mgr, middle, &aux);
    assert(aux == 0);
    impl_60079c(&mgr, middle, 0xc1);
    impl_600722(&mgr, middle, 0);
    assert(impl_60073a(&mgr, 0) == nitems);
    assert(impl_600760(&mgr, 0) == middle);
    assert(impl_600774(&mgr, middle) == NONE);
    assert(impl_600774(&mgr, middle - 1) == middle + 1);
    assert(impl_600788(&mgr, middle + 1) == middle - 1);

    for (unsigned i = 0; i < nitems; i++) {
        impl_60071c(&mgr, i, nlists - 1);
        assert(impl_600728(&mgr, i) == nlists - 1);
        assert(impl_60073a(&mgr, nlists - 1) == i + 1);
    }
    assert(impl_60074e(&mgr, 0) == NONE);
    assert(impl_600760(&mgr, 0) == NONE);
    assert(impl_60073a(&mgr, 0) == 0);
    assert(impl_60074e(&mgr, nlists - 1) == 0);
    assert(impl_600760(&mgr, nlists - 1) == nitems - 1);
    impl_6007a6(&mgr, middle, &aux);
    assert(aux == 0xc1);
    impl_60079c(&mgr, nitems, 0xff);
    impl_600722(&mgr, nitems, 0);
    impl_600722(&mgr, middle, nlists);
    assert(impl_60073a(&mgr, nlists - 1) == nitems);
    assert(memcmp(&guard_node, &nodes[nitems], sizeof(guard_node)) == 0);
    assert(memcmp(&guard_list, &lists[nlists], sizeof(guard_list)) == 0);
}

int main(void)
{
    const u8 route[] = {4, 1};
    const u32 desc[] = {0, 0x15656d, 0x3b, 0x2006dc44};
    struct ntffsm fsm;
    u8 state[20] = {0};

    memset(&fsm, 0xa5, sizeof(fsm));
    impl_6009c6(&fsm, route, desc);
    assert(!memcmp(fsm.route, route, sizeof(route)));
    assert(!memcmp(fsm.config, desc, sizeof(desc)));
    assert(!fsm.pending);
    for (unsigned i = 0; i <= 8; i++) {
        state[16] = i;
        assert(impl_60018c(state) == i);
    }
    exercise(4, 10);
    exercise(3, 11);
    exercise(6, 129);
    exercise(4, 156);
    puts("DSLL8 OK");
    return 0;
}

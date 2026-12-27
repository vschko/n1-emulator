/*
 * Copyright (c) 2026 Vladislav Shevchenko
 *
 * Host test for the OS, MAC and HAL timer heaps.
 * After gen.py, run cc -Ibuild test_te.c -o build/test_te
 */
#include <assert.h>
#include <stdio.h>

#define WQ_HOST_TEST 1
#define TE_HOST_TEST 1
#include "umac_rom.c"

u32 wq_flag_cell;
uint64_t te_test_clock;

static void exercise(unsigned capacity)
{
    struct te_heap q;
    u32 times[161], deadline;
    u8 positions[161], ids[161], aux[161], root, flags;
    uint64_t expanded;

    impl_60057c(&q, capacity, positions, ids, times, aux);
    assert(!impl_600444(&q, &root));
    assert(!impl_6004b0(&q, &root));
    impl_600358(&q, 1, 10);
    assert(!impl_60039c(&q, 1, &deadline));

    /* A local timer can precede all non-local wakeups. */
    impl_60040a(&q, 2, 5);
    impl_600426(&q, 2, 1);
    impl_6003f8(&q, 2, &flags);
    assert(flags == 13);
    impl_6002d0(&q, 2, 44);
    impl_600382(&q, 1, 33);
    assert(impl_600444(&q, &root) && root == 1);
    assert(impl_6004b0(&q, &root) && root == 2);
    impl_600358(&q, 2, 11);
    assert(impl_600444(&q, &root) && root == 2);
    impl_600390(&q, 2);
    assert(!impl_6004b0(&q, &root));
    impl_600314(&q, 1);
    assert(q.count == 0);

    /* The hardware comparator is 32-bit, while the MAC requests
     * expanded times on either side of a counter rollover. */
    te_test_clock = UINT64_C(0x1fffffff0);
    impl_600382(&q, 0, 4);
    impl_600382(&q, 1, UINT32_MAX);
    assert(impl_600444(&q, &root) && root == 1);
    assert(impl_6003ce(&q, 0, &expanded) && expanded == te_test_clock + 20);
    te_test_clock += 24;
    assert(impl_6003ce(&q, 1, &expanded) && expanded == te_test_clock - 9);
    impl_600314(&q, 0);
    impl_600314(&q, 1);

    for (unsigned i = 0; i < capacity; i++) {
        impl_6002d0(&q, i, capacity - i);
    }
    assert(q.count == capacity);
    for (unsigned i = 0; i < capacity; i++) {
        assert(impl_600444(&q, &root) && root == capacity - i - 1);
        assert(impl_60039c(&q, root, &deadline) && deadline == i + 1);
        impl_600314(&q, root);
        assert(!positions[root]);
    }
    assert(!impl_600444(&q, &root));
}

int main(void)
{
    exercise(66);
    exercise(156);
    exercise(161);
    puts("TE heaps OK");
    return 0;
}

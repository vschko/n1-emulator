/* Copyright (c) 2026 Vladislav Shevchenko */
/* Host-side unit test of the coreif work-queue family (same source as the ROM build). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define WQ_HOST_TEST 1
#include "umac_rom.c"
u32 wq_flag_cell = 1;

static unsigned char nodes[16][0x80];
#define N(i) ((u32)(unsigned long)&nodes[i][0])
static struct wqlist *mk(struct wqlist *q) { memset(q, 0, sizeof(*q)); return q; }

static void test_stream_queue(void)
{
    struct stream_queue q = { 0 };
    struct stream_node nodes[11];
    struct stream_node *p[11];
    int entries[12];

    impl_600882(&q, nodes, 11);
    for (unsigned round = 0; round < 64; round++) {
        for (unsigned i = 0; i < 11; i++) {
            p[i] = impl_6008ec(&q, &entries[i]);
            assert(p[i] && p[i]->entry == &entries[i]);
        }
        assert(!impl_6008ec(&q, &entries[11]));
        impl_600980(&q, p[4]);
        assert(!p[4]->entry);
        impl_600980(&q, p[4]);
        for (unsigned i = 0; i < 11; i++) {
            if (i != 4) {
                assert(q.head == p[i] && q.head->entry == &entries[i]);
                impl_600980(&q, q.head);
            }
        }
        assert(!q.head);
    }
}

int main(void)
{
    struct wqlist q, a;
    u32 out;
    int i;

    /* switch off: exactly the old stub page */
    wq_flag_cell = 0;
    mk(&q); impl_600816(&q, N(1));
    assert(impl_600872(&q) == 0 && impl_60086e(&q) == 0 && impl_6007d2(&q, &out) == 0);
    impl_60083e(&q, N(2), N(2), 1);
    assert(q.head == 0 && q.cnt == 0);
    wq_flag_cell = 1;

    /* empty and null behaviour */
    mk(&q);
    assert(impl_600872(&q) == 0 && impl_60086e(&q) == 0 && impl_6007d2(&q, &out) == 0);
    assert(impl_600872(0) == 0 && impl_60086e(0) == 0 && impl_6007d2(0, &out) == 0);

    /* FIFO: append 3, peek == first, dequeue in order */
    mk(&q);
    impl_600816(&q, N(1)); impl_600816(&q, N(2)); impl_600816(&q, N(3));
    assert(impl_60086e(&q) == 3 && impl_600872(&q) == N(1));
    assert(impl_6007d2(&q, &out) == 1 && out == N(1));
    assert(impl_600872(&q) == N(2) && impl_60086e(&q) == 2);
    assert(impl_6007d2(&q, &out) == 1 && out == N(2));
    assert(impl_6007d2(&q, &out) == 1 && out == N(3));
    assert(impl_6007d2(&q, &out) == 0 && q.head == 0 && q.tail == 0 && q.cnt == 0);

    /* re-append after dequeue works; a node left over from a header that
     * was zeroed without draining is re-linked, not lost */
    mk(&q);
    impl_600816(&q, N(1)); impl_6007d2(&q, &out); impl_600816(&q, N(1));
    assert(impl_60086e(&q) == 1 && impl_600872(&q) == N(1));
    mk(&q);
    impl_600816(&q, N(1));
    assert(impl_60086e(&q) == 1 && impl_600872(&q) == N(1));
    impl_6007d2(&q, &out);

    /* flush pattern: drain q into a stack-local list, then splice back order-preserving */
    mk(&q); impl_600816(&q, N(4)); impl_600816(&q, N(5)); impl_600816(&q, N(6));
    mk(&a);
    while (impl_6007d2(&q, &out)) impl_600816(&a, out);
    assert(impl_60086e(&q) == 0 && impl_60086e(&a) == 3 && a.head == N(4) && a.tail == N(6));
    impl_60083e(&q, a.head, a.tail, a.cnt);
    assert(impl_60086e(&q) == 3 && impl_600872(&q) == N(4));
    assert(impl_6007d2(&q, &out) && out == N(4));
    assert(impl_6007d2(&q, &out) && out == N(5));
    assert(impl_6007d2(&q, &out) && out == N(6));

    /* splice onto a non-empty dst; an empty src is a no-op */
    mk(&q); impl_600816(&q, N(1));
    mk(&a); impl_600816(&a, N(2)); impl_600816(&a, N(3));
    impl_60083e(&q, a.head, a.tail, a.cnt);
    assert(impl_60086e(&q) == 3 && q.tail == N(3));
    impl_60083e(&q, 0, 0, 0);
    assert(impl_60086e(&q) == 3);
    assert(impl_6007d2(&q, &out) && out == N(1));
    assert(impl_6007d2(&q, &out) && out == N(2));
    assert(impl_6007d2(&q, &out) && out == N(3));

    /* A full link table refuses one extra item and recycles freed slots. */
    mk(&q);
    for (i = 0; i < WQL_SLOTS; i++) {
        impl_600816(&q, i + 1);
    }
    assert(impl_60086e(&q) == WQL_SLOTS);
    impl_600816(&q, WQL_SLOTS + 1);
    assert(impl_60086e(&q) == WQL_SLOTS);
    assert(impl_6007d2(&q, &out) == 1);
    impl_600816(&q, WQL_SLOTS + 1);
    assert(impl_60086e(&q) == WQL_SLOTS);
    test_stream_queue();
    puts("work-queue family: all assertions passed");
    return 0;
}

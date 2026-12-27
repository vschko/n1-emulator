/* Copyright (c) 2026 Vladislav Shevchenko */
/* n1-gdma — GDMA engine model (v1.0-dz).  See hw/misc/n1-gdma.c. */
#ifndef HW_MISC_N1_GDMA_H
#define HW_MISC_N1_GDMA_H

/* Wire the engine: ctrl-block MMIO at 0x43c00000/0x43c04000,
 * publication = the driver's door store into ctrl+0x00/+0x04,
 * completions via ctrl+0x08/+0x1c/+0x24 and exceptions 0x72/0x73. */
void n1_gdma_init(void *nvic);

/* One-line state dump (call from the periodic progress tick). */
void n1_gdma_dump(void);

/* R8.3: deliver one 0x28-byte host event slot (image at `src` in
 * guest RAM, message at +0x18) into the source-0 event array at the
 * DMA-delivered cursor and complete the ring-2 list the engine's
 * own way (cookie {2<<24|2<<16|1}, exception 0x73).  Cursors are
 * NOT touched — the firmware advances them itself. */
void n1_gdma_ring2_deliver(uint32_t src);

#endif

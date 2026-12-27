/* N1 interrupt controllers.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_MISC_N1_IRQ_H
#define HW_MISC_N1_IRQ_H

void n1_aic_set_irq(void *opaque, int irq, int level);
void n1_uic_init(void *nvic);

#endif

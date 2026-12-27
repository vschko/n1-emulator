/* N1 machine and harness interfaces.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_N1_H
#define HW_ARM_N1_H

#include "qemu/timer.h"
#include "qemu/typedefs.h"
#include "target/arm/cpu-qom.h"

struct N1WifiMachineState;

QEMUClockType n1_harness_clock(void);
void n1_f1_window_sample(ARMCPU *cpu);
bool n1_v7m_cor_resume(ARMCPU *cpu);
void n1_l1lock_install(MachineState *machine, uint64_t golden,
                       struct N1WifiMachineState *s);

bool n1_wfrp_enabled(void);
void n1_wfrp_init(MachineState *machine);

void n1_rx_try_inject(void);
void n1_rx_forcecall_try(ARMCPU *cpu);
void n1_tx_tick(void *opaque);
bool n1_tx_scratch_call(ARMCPU *cpu, uint32_t va);
bool n1_tx_scratch_call_va(ARMCPU *cpu, uint32_t va, uint32_t r0, uint32_t r1);
bool n1_tx_scratch_call_at_pc(ARMCPU *cpu, uint32_t va, uint32_t pc);
bool n1_tx_scratch_call_at_va(ARMCPU *cpu, uint32_t va, uint32_t pc,
                              uint32_t r0, uint32_t r1);
bool n1_tx_scratch_busy(void);
bool n1_tx_scratch_fault_resume(ARMCPU *cpu);
void n1_tx_scratch_abandon(ARMCPU *cpu);

#endif

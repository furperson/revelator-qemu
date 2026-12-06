/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RISCV_REVELATOR_H
#define RISCV_REVELATOR_H

#include "cpu.h"
#include "exec/vaddr.h"
#include "exec/mmu-access-type.h"
#include "revelator-model.h"

bool riscv_revelator_realize(RISCVCPU *cpu, Error **errp);
void riscv_revelator_unrealize(CPURISCVState *env);
void riscv_revelator_reset(CPURISCVState *env);
void riscv_revelator_satp_changed(CPURISCVState *env);
uint64_t riscv_revelator_csr_read(CPURISCVState *env, int csr);
void riscv_revelator_csr_write(CPURISCVState *env, int csr, uint64_t value);

/* This is immutable for the lifetime of a realized hart, not a binding test. */
static inline bool riscv_revelator_enabled(CPURISCVState *env)
{
    return env->revelator != NULL;
}

RevelatorAccess riscv_revelator_begin(CPURISCVState *env, vaddr va,
                                     MMUAccessType type, bool refill);
void riscv_revelator_resolve(CPURISCVState *env, RevelatorAccess access,
                            vaddr va, bool ok, hwaddr data_pa, bool has_pte,
                            hwaddr pte_pa, unsigned leaf_shift,
                            bool can_compare_data);
void riscv_revelator_flush(CPURISCVState *env);

#endif

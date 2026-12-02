/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RISCV_REVELATOR_H
#define RISCV_REVELATOR_H

#include "cpu.h"
#include "exec/vaddr.h"
#include "exec/mmu-access-type.h"
/* This extension uses the custom supervisor CSR window 0x5c0-0x5c8. */
#define CSR_REVELATOR_HASH 0x5c8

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

uint64_t riscv_revelator_begin(CPURISCVState *env, vaddr va,
                               MMUAccessType type, bool refill);
void riscv_revelator_resolve(CPURISCVState *env, uint64_t id, bool ok,
                             hwaddr data_pa, bool has_pte, hwaddr pte_pa,
                             unsigned leaf_shift);
void riscv_revelator_flush(CPURISCVState *env);

#endif

/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RISCV_REVELATOR_MODEL_H
#define RISCV_REVELATOR_MODEL_H

enum {
    REVELATOR_PAGE_SHIFT = 12,
    REVELATOR_LINE_SIZE = 64,
    REVELATOR_DATA_TIERS = 3,
    REVELATOR_PTE = REVELATOR_DATA_TIERS,
    REVELATOR_REQUESTS = REVELATOR_PTE + 1,
    REVELATOR_WALKERS = 8,
    REVELATOR_TLB_MAX_ENTRIES = 1024,
};

typedef enum RevelatorHash {
    REVELATOR_HASH_CITYHASH = 0,
    REVELATOR_HASH_MIX13 = 1,
    REVELATOR_HASH_MULTIPLY_SHIFT = 2,
} RevelatorHash;

typedef struct RevelatorConfig {
    RevelatorHash hash;
    uint32_t l1_entries;
    uint32_t l2_entries;
    uint32_t degree;
    uint32_t threshold;
    uint32_t window;
    uint32_t bandwidth;
} RevelatorConfig;


#define REVELATOR_RAM_BASE UINT64_C(0x80000000)
#define REVELATOR_RAM_SIZE UINT64_C(0x80000000)
#define REVELATOR_INVALID_PA UINT64_MAX


typedef struct RevelatorCounts {
    uint64_t tier[REVELATOR_DATA_TIERS];
    uint64_t fallback;
} RevelatorCounts;

typedef struct RevelatorStats {
    uint64_t l2_misses;
    uint64_t refills;
    uint64_t issued_walks;
    uint64_t matched_walks;
    uint64_t canceled;
    uint64_t invalidated;
    uint64_t overflow;
    unsigned open;
} RevelatorStats;

typedef struct RevelatorAccess {
    uint64_t id;
    unsigned level;  /* zero is a model L2 miss */
    unsigned data_mask;
} RevelatorAccess;

typedef struct RevelatorModel RevelatorModel;

typedef bool (*RevelatorLineAllowed)(void *opaque, uint64_t line, bool pte);

typedef void (*RevelatorRequestEvent)(void *opaque, uint64_t id,
                                      unsigned request, uint64_t pa,
                                      const char *action, bool exact,
                                      bool line_match);

uint64_t revelator_hash24(RevelatorHash algorithm, uint64_t x,
                          uint64_t mm_id, uint64_t secret, uint64_t seed);
uint64_t revelator_vpn(uint64_t va);
uint64_t revelator_data_pa(RevelatorHash algorithm, uint64_t va,
                           uint64_t mm_id, uint64_t secret, unsigned tier);
uint64_t revelator_pte_pa(RevelatorHash algorithm, uint64_t va,
                          uint64_t mm_id, uint64_t secret);
unsigned revelator_tier_mask(const RevelatorConfig *cfg,
                             const RevelatorCounts *counts);

RevelatorModel *revelator_model_new(const RevelatorConfig *cfg,
                                    RevelatorRequestEvent event, void *opaque);
void revelator_model_set_counts(RevelatorModel *model,
                                const RevelatorCounts *counts, bool rebind);
RevelatorAccess revelator_model_begin(RevelatorModel *model, uint64_t va,
                                      bool refill);
void revelator_model_issue(RevelatorModel *model, RevelatorAccess access,
                           uint64_t mm_id, uint64_t secret,
                           RevelatorLineAllowed allowed, void *opaque);
void revelator_model_arrive(RevelatorModel *model, uint64_t id);
void revelator_model_resolve(RevelatorModel *model, uint64_t id, bool ok,
                             uint64_t data_pa, uint64_t pte_pa);
void revelator_model_flush(RevelatorModel *model);
void revelator_model_reset(RevelatorModel *model);
const RevelatorStats *revelator_model_stats(const RevelatorModel *model);
bool revelator_model_tag(const RevelatorModel *model, uint64_t pa,
                          bool *confirmed);

#endif

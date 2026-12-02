/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/host-utils.h"
#include "qemu/int128.h"
#include "revelator-model.h"

/*
 * The fixed-length hash below is adapted from Google CityHash by Geoff Pike
 * and Jyrki Alakuijala, revision 8af9b8c2b889d80c22d6bc26ba0df1afb79a30db.
 *
 * Copyright (c) 2011 Google, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#define CITY_K1 UINT64_C(0xb492b66fbe98f273)
#define CITY_K2 UINT64_C(0x9ae16a3b2f90404f)
#define CITY_KMUL UINT64_C(0x9ddfea08eb382d69)

static uint64_t rotate_right(uint64_t a, unsigned shift)
{
    return (a >> shift) | (a << (64 - shift));
}

static uint64_t hash_len16(uint64_t u, uint64_t v, uint64_t mul)
{
    uint64_t a = (u ^ v) * mul;
    uint64_t b;

    a ^= a >> 47;
    b = (v ^ a) * mul;
    b ^= b >> 47;
    return b * mul;
}

/* Fetch64 of each logical LE64 word gives the same value on either host. */
static uint64_t hash_seed0(uint64_t x, uint64_t mm_id, uint64_t secret)
{
    const uint64_t mul = CITY_K2 + 2 * 24;
    uint64_t a = x * CITY_K1;
    uint64_t c = secret * mul;
    uint64_t d = mm_id * CITY_K2;

    return hash_len16(rotate_right(a + mm_id, 43) + rotate_right(c, 30) + d,
                      a + rotate_right(mm_id + CITY_K2, 18) + c, mul) - CITY_K2;
}

static uint64_t mix13(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    return x;
}

static uint64_t compact_hash(RevelatorHash algorithm, uint64_t x,
                             uint64_t salt, uint64_t seed)
{
    uint64_t z = x + salt + seed * UINT64_C(0x9e3779b97f4a7c15);

    if (algorithm == REVELATOR_HASH_MIX13) {
        return mix13(z);
    }
    return (z * UINT64_C(0x61c8864680b583eb)) >> 45;
}

uint64_t revelator_hash24(RevelatorHash algorithm, uint64_t x,
                          uint64_t mm_id, uint64_t secret, uint64_t seed)
{
    if (algorithm == REVELATOR_HASH_CITYHASH) {
        return hash_len16(hash_seed0(x, mm_id, secret), seed, CITY_KMUL);
    }
    return compact_hash(algorithm, x, mix13(mm_id) ^ secret, seed);
}


uint64_t revelator_vpn(uint64_t va)
{
    return (va & ((UINT64_C(1) << 48) - 1)) >> REVELATOR_PAGE_SHIFT;
}

static uint64_t candidate_page(uint64_t hash)
{
    const uint64_t pages = REVELATOR_RAM_SIZE >> REVELATOR_PAGE_SHIFT;

    return REVELATOR_RAM_BASE + (hash % pages << REVELATOR_PAGE_SHIFT);
}

static uint64_t data_offset(uint64_t va)
{
    return va & ((1 << REVELATOR_PAGE_SHIFT) - 1);
}

uint64_t revelator_data_pa(RevelatorHash algorithm, uint64_t va,
                           uint64_t mm_id, uint64_t secret, unsigned tier)
{
    uint64_t hash = revelator_hash24(algorithm, revelator_vpn(va), mm_id,
                                     secret, tier);

    return candidate_page(hash) | data_offset(va);
}

uint64_t revelator_pte_pa(RevelatorHash algorithm, uint64_t va,
                          uint64_t mm_id, uint64_t secret)
{
    uint64_t vpn = revelator_vpn(va);
    uint64_t hash = revelator_hash24(algorithm, vpn >> 9, mm_id, secret, 1);

    return candidate_page(hash) | ((vpn & 511) << 3);
}


static Int128 scaled_count(uint64_t count, unsigned scale)
{
    uint64_t low, high;

    mulu64(&low, &high, count, scale);
    return int128_make128(low, high);
}

unsigned revelator_tier_mask(const RevelatorConfig *cfg,
                             const RevelatorCounts *counts)
{
    unsigned mask = 0;
    unsigned bandwidth = cfg->bandwidth;
    Int128 minimum;

    if (cfg->degree) {
        return (1u << MIN(cfg->degree, bandwidth)) - 1;
    }
    if (!bandwidth) {
        return 0;
    }
    if (!(counts->tier[0] | counts->tier[1] | counts->tier[2] |
          counts->fallback)) {
        return 1; /* One data candidate before the first allocation sample. */
    }

    /* Keep threshold comparisons exact even for four full-width counters. */
    minimum = scaled_count(counts->fallback, cfg->threshold);
    for (unsigned i = 0; i < REVELATOR_DATA_TIERS; i++) {
        minimum = int128_add(minimum,
                             scaled_count(counts->tier[i], cfg->threshold));
    }
    for (unsigned i = 0; i < REVELATOR_DATA_TIERS && bandwidth; i++) {
        if (int128_ge(scaled_count(counts->tier[i], 100), minimum)) {
            mask |= 1u << i;
            bandwidth--;
        }
    }
    return mask;
}

typedef enum RevelatorRequestState {
    REQUEST_EMPTY,
    REQUEST_ISSUED,
    REQUEST_ARRIVED,
    REQUEST_VERIFIED, /* Resolved correctly, still waiting for arrival. */
} RevelatorRequestState;

typedef struct RevelatorRequest {
    uint64_t pa;
    RevelatorRequestState state;
} RevelatorRequest;

typedef struct RevelatorWalk {
    uint64_t id;
    uint64_t va;
    bool resolved;
    RevelatorRequest requests[REVELATOR_REQUESTS];
} RevelatorWalk;

typedef struct RevelatorLine {
    uint64_t line;
    uint32_t owners; /* One bit per live walker/request pair. */
    bool confirmed;
} RevelatorLine;

enum { REVELATOR_L2_TAGS = 64 };

G_STATIC_ASSERT(REVELATOR_WALKERS * REVELATOR_REQUESTS <= 32);

struct RevelatorModel {
    RevelatorConfig cfg;
    RevelatorStats stats;
    RevelatorCounts counts;
    uint32_t window_left;
    unsigned data_mask;
    uint64_t next_id;
    RevelatorRequestEvent event;
    void *opaque;
    RevelatorWalk walks[REVELATOR_WALKERS];
    RevelatorLine tags[REVELATOR_L2_TAGS];
    uint64_t entries[];
};

RevelatorModel *revelator_model_new(const RevelatorConfig *cfg,
                                    RevelatorRequestEvent event, void *opaque)
{
    size_t entries = cfg->l1_entries + cfg->l2_entries;
    RevelatorModel *model = g_malloc0(sizeof(*model) +
                                      entries * sizeof(model->entries[0]));

    model->cfg = *cfg;
    model->event = event;
    model->opaque = opaque;
    model->data_mask = revelator_tier_mask(cfg, &model->counts);
    return model;
}

void revelator_model_set_counts(RevelatorModel *model,
                                const RevelatorCounts *counts, bool rebind)
{
    model->counts = *counts;
    if (rebind) {
        model->window_left = 0;
    }
}

/* The direct-mapped DTLBs track verified 4 KiB subpages, not permissions. */
static uint64_t *tlb_entry(RevelatorModel *model, unsigned level, uint64_t vpn)
{
    unsigned count = level == 1 ? model->cfg.l1_entries : model->cfg.l2_entries;
    unsigned offset = level == 1 ? 0 : model->cfg.l1_entries;

    return count ? &model->entries[offset + vpn % count] : NULL;
}

RevelatorAccess revelator_model_begin(RevelatorModel *model, uint64_t va,
                                      bool refill)
{
    uint64_t vpn = revelator_vpn(va);
    uint64_t *l1 = tlb_entry(model, 1, vpn);
    uint64_t *l2;
    RevelatorAccess access = { 0 };

    model->stats.refills += refill;
    if (l1 && *l1 == vpn + 1) {
        access.level = 1;
        return access;
    }
    l2 = tlb_entry(model, 2, vpn);
    if (l2 && *l2 == vpn + 1) {
        if (l1) {
            *l1 = vpn + 1;
        }
        access.level = 2;
        return access;
    }

    model->stats.l2_misses++;
    if (!model->cfg.degree && model->cfg.bandwidth) {
        if (!model->window_left) {
            model->data_mask = revelator_tier_mask(&model->cfg, &model->counts);
            model->window_left = model->cfg.window;
        }
        model->window_left--;
    }
    access.data_mask = model->data_mask;

    for (unsigned i = 0; i < REVELATOR_WALKERS; i++) {
        RevelatorWalk *walk = &model->walks[i];

        if (!walk->id) {
            if (++model->next_id == 0) {
                model->next_id++;
            }
            *walk = (RevelatorWalk){ .id = model->next_id, .va = va };
            access.id = walk->id;
            model->stats.open++;
            return access;
        }
    }

    model->stats.overflow++;
    return access;
}

static RevelatorWalk *find_walk(RevelatorModel *model, uint64_t id)
{
    if (id) {
        for (unsigned i = 0; i < REVELATOR_WALKERS; i++) {
            if (model->walks[i].id == id) {
                return &model->walks[i];
            }
        }
    }
    return NULL;
}

static void request_event(RevelatorModel *model, RevelatorWalk *walk,
                          unsigned slot, const char *action, bool exact,
                          bool line_match)
{
    if (model->event) {
        model->event(model->opaque, walk->id, slot, walk->requests[slot].pa,
                     action, exact, line_match);
    }
}

static uint64_t line_addr(uint64_t pa)
{
    return pa & ~(uint64_t)(REVELATOR_LINE_SIZE - 1);
}

static bool issue(RevelatorModel *model, RevelatorWalk *walk, unsigned slot,
                  uint64_t pa, RevelatorLineAllowed allowed, void *opaque)
{
    if (!allowed(opaque, line_addr(pa), slot == REVELATOR_PTE)) {
        return false;
    }
    walk->requests[slot] = (RevelatorRequest){ pa, REQUEST_ISSUED };
    request_event(model, walk, slot, "issue", false, false);
    return true;
}

void revelator_model_issue(RevelatorModel *model, RevelatorAccess access,
                           uint64_t mm_id, uint64_t secret,
                           RevelatorLineAllowed allowed, void *opaque)
{
    RevelatorWalk *walk = find_walk(model, access.id);
    bool issued;

    if (!walk) {
        return;
    }
    /* The PTE rule is independent of data degree, confidence and bandwidth. */
    if (model->cfg.hash == REVELATOR_HASH_CITYHASH) {
        issued = issue(model, walk, REVELATOR_PTE,
                       revelator_pte_pa(REVELATOR_HASH_CITYHASH, walk->va,
                                        mm_id, secret), allowed, opaque);
    } else {
        uint64_t vpn = revelator_vpn(walk->va);
        uint64_t salt = mix13(mm_id) ^ secret;
        uint64_t hash = compact_hash(model->cfg.hash, vpn >> 9, salt, 1);

        issued = issue(model, walk, REVELATOR_PTE,
                       candidate_page(hash) | ((vpn & 511) << 3),
                       allowed, opaque);
    }
    if (access.data_mask) {
        uint64_t vpn = revelator_vpn(walk->va);
        uint64_t offset = data_offset(walk->va);
        bool cityhash = model->cfg.hash == REVELATOR_HASH_CITYHASH;
        uint64_t base = cityhash ? hash_seed0(vpn, mm_id, secret) :
                                   mix13(mm_id) ^ secret;

        for (unsigned i = 0; i < REVELATOR_DATA_TIERS; i++) {
            if (access.data_mask & (1u << i)) {
                uint64_t hash = cityhash ? hash_len16(base, i + 1, CITY_KMUL) :
                    compact_hash(model->cfg.hash, vpn, base, i + 1);

                issued |= issue(model, walk, i, candidate_page(hash) | offset,
                                allowed, opaque);
            }
        }
    }
    model->stats.issued_walks += issued;
}

static unsigned tag_index(uint64_t line)
{
    uint64_t number = line / REVELATOR_LINE_SIZE;

    /* Fold in the frame number so equal offsets in different frames spread. */
    return (number ^ (line >> REVELATOR_PAGE_SHIFT)) % REVELATOR_L2_TAGS;
}

static uint32_t owner_bit(RevelatorModel *model, RevelatorWalk *walk,
                          unsigned slot)
{
    return UINT32_C(1) << ((walk - model->walks) * REVELATOR_REQUESTS + slot);
}

static bool release_tag(RevelatorModel *model, RevelatorWalk *walk,
                        unsigned slot, bool confirm)
{
    uint64_t line = line_addr(walk->requests[slot].pa);
    RevelatorLine *tag = &model->tags[tag_index(line)];
    uint32_t owner = owner_bit(model, walk, slot);

    if (tag->line == line && (tag->owners & owner)) {
        tag->confirmed |= confirm;
        tag->owners &= ~owner;
        return !tag->owners && !tag->confirmed;
    }
    return false;
}

static void confirm_existing_tag(RevelatorModel *model, uint64_t pa)
{
    if (pa != REVELATOR_INVALID_PA) {
        uint64_t line = line_addr(pa);
        RevelatorLine *tag = &model->tags[tag_index(line)];

        if (tag->line == line && tag->owners) {
            tag->confirmed = true;
        }
    }
}

static void finish_walk(RevelatorModel *model, RevelatorWalk *walk)
{
    walk->id = 0;
    model->stats.open--;
}

void revelator_model_arrive(RevelatorModel *model, uint64_t id)
{
    RevelatorWalk *walk = find_walk(model, id);

    if (!walk) {
        return; /* A canceled or stale arrival cannot install anything. */
    }
    for (unsigned i = 0; i < REVELATOR_REQUESTS; i++) {
        RevelatorRequest *req = &walk->requests[i];
        bool confirmed = req->state == REQUEST_VERIFIED;
        uint64_t line;
        RevelatorLine *tag;

        if (req->state != REQUEST_ISSUED && !confirmed) {
            continue;
        }
        line = line_addr(req->pa);
        tag = &model->tags[tag_index(line)];
        if (tag->line != line) {
            *tag = (RevelatorLine){ .line = line };
        }
        if (confirmed) {
            tag->confirmed = true;
            req->state = REQUEST_EMPTY;
        } else {
            tag->owners |= owner_bit(model, walk, i);
            req->state = REQUEST_ARRIVED;
        }
        request_event(model, walk, i, confirmed ? "arrive_confirmed" :
                                                  "arrive_speculative",
                      false, false);
    }
    if (walk->resolved) {
        finish_walk(model, walk);
    }
}

void revelator_model_resolve(RevelatorModel *model, uint64_t id, bool ok,
                             uint64_t data_pa, uint64_t pte_pa)
{
    RevelatorWalk *walk = find_walk(model, id);
    bool waiting = false;
    bool matched = false;

    if (!walk || walk->resolved) {
        return;
    }
    if (ok) {
        uint64_t vpn = revelator_vpn(walk->va);

        for (unsigned level = 1; level <= 2; level++) {
            uint64_t *entry = tlb_entry(model, level, vpn);

            if (entry) {
                *entry = vpn + 1;
            }
        }
        confirm_existing_tag(model, data_pa);
        confirm_existing_tag(model, pte_pa);
    }

    for (unsigned i = 0; i < REVELATOR_REQUESTS; i++) {
        RevelatorRequest *req = &walk->requests[i];
        uint64_t actual = i == REVELATOR_PTE ? pte_pa : data_pa;
        bool exact, match;
        const char *action;

        if (req->state == REQUEST_EMPTY) {
            continue;
        }
        exact = ok && req->pa == actual;
        match = ok && actual != REVELATOR_INVALID_PA &&
                line_addr(req->pa) == line_addr(actual);
        matched |= match;
        if (req->state == REQUEST_ISSUED) {
            if (match) {
                req->state = REQUEST_VERIFIED;
                waiting = true;
                request_event(model, walk, i, "verify", exact, true);
                continue;
            }
            model->stats.canceled++;
            action = "cancel";
        } else if (release_tag(model, walk, i, match)) {
            model->stats.invalidated++;
            action = "invalidate";
        } else {
            action = match ? "verify" : "discard";
        }
        request_event(model, walk, i, action, exact, match);
        req->state = REQUEST_EMPTY;
    }
    model->stats.matched_walks += matched;
    walk->resolved = true;
    if (!waiting) {
        finish_walk(model, walk);
    }
}

void revelator_model_flush(RevelatorModel *model)
{
    for (unsigned w = 0; model->stats.open && w < REVELATOR_WALKERS; w++) {
        RevelatorWalk *walk = &model->walks[w];

        if (!walk->id) {
            continue;
        }
        for (unsigned i = 0; i < REVELATOR_REQUESTS; i++) {
            RevelatorRequest *req = &walk->requests[i];

            if (req->state == REQUEST_ISSUED || req->state == REQUEST_VERIFIED) {
                model->stats.canceled++;
                request_event(model, walk, i, "cancel", false, false);
            } else if (req->state == REQUEST_ARRIVED) {
                if (release_tag(model, walk, i, false)) {
                    model->stats.invalidated++;
                    request_event(model, walk, i, "invalidate", false, false);
                } else {
                    request_event(model, walk, i, "discard", false, false);
                }
            }
        }
        finish_walk(model, walk);
    }
    memset(model->tags, 0, sizeof(model->tags));
    memset(model->entries, 0, sizeof(model->entries[0]) *
           (model->cfg.l1_entries + model->cfg.l2_entries));
}

void revelator_model_reset(RevelatorModel *model)
{
    revelator_model_flush(model);
    model->counts = (RevelatorCounts){ 0 };
    model->stats = (RevelatorStats){ 0 };
    model->window_left = 0;
    /* Keep next_id monotonic across reset to reject delayed responses. */
}

const RevelatorStats *revelator_model_stats(const RevelatorModel *model)
{
    return &model->stats;
}

bool revelator_model_tag(const RevelatorModel *model, uint64_t pa,
                          bool *confirmed)
{
    uint64_t line = line_addr(pa);
    const RevelatorLine *tag = &model->tags[tag_index(line)];

    if (tag->line == line && (tag->owners || tag->confirmed)) {
        *confirmed = tag->confirmed;
        return true;
    }
    return false;
}

/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "../../target/riscv/tcg/revelator-model.h"

static const uint64_t va = UINT64_C(0x10000000000);

static void test_hash(void)
{
    /* Reference: Abseil CityHash64WithSeed over three encoded LE64 words. */
    static const struct {
        uint64_t x, id, secret;
        uint64_t hash[3];
    } vectors[] = {
        { 0, 0, 0, { UINT64_C(0x06b61520a4800162),
                     UINT64_C(0xd8b976a7c6e21e04),
                     UINT64_C(0xb0c4450ca4e4f842) } },
        { 0x10000000, 1, 2, { UINT64_C(0x5b4ef3d9f6cb63fd),
                              UINT64_C(0x9b7d1453c8d0711a),
                              UINT64_C(0x32615fd6de46db91) } },
        { 0x80000, 1, 2, { UINT64_C(0xe258a957ab5c7ffb),
                           UINT64_C(0x0d16d7949ea22ad2),
                           UINT64_C(0xcbd601717a3ed867) } },
        { UINT64_C(0xfffffffff), UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210), { UINT64_C(0xa0888cfc71c78784),
                                          UINT64_C(0xdff18462edf3afff),
                                          UINT64_C(0x69f81059d3c96787) } },
        { 0x7ffffff, UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210), { UINT64_C(0x6672ceec955ab347),
                                          UINT64_C(0x308558bf2437f9bf),
                                          UINT64_C(0x26aae7943f162d18) } },
    };

    for (unsigned i = 0; i < ARRAY_SIZE(vectors); i++) {
        for (unsigned j = 0; j < ARRAY_SIZE(vectors[i].hash); j++) {
            g_assert_cmphex(revelator_hash24(REVELATOR_HASH_CITYHASH,
                                             vectors[i].x, vectors[i].id,
                                             vectors[i].secret, j + 1),
                            ==, vectors[i].hash[j]);
        }
    }
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_CITYHASH, va, 1, 2, 1),
                    ==, 0xb63fd000);
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_CITYHASH, va + 4095, 1,
                                      2, 2), ==, 0x8711afff);
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_CITYHASH, va + 4095, 1,
                                      2, 3), ==, 0xedb91fff);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_CITYHASH, va, 1, 2),
                    ==, 0xc7ffb000);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_CITYHASH, va + 511 * 4096,
                                     1, 2), ==, 0xc7ffbff8);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_CITYHASH, va + 512 * 4096,
                                     1, 2) >> 12, !=, 0xc7ffb);
    g_assert_cmphex(revelator_vpn(UINT64_MAX), ==, UINT64_C(0xfffffffff));
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_CITYHASH, UINT64_MAX,
                                      vectors[3].id, vectors[3].secret, 1),
                    ==, 0xf8784fff);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_CITYHASH, UINT64_MAX,
                                     vectors[3].id, vectors[3].secret),
                    ==, 0xab347ff8);

    static const struct {
        RevelatorHash algorithm;
        uint64_t x, id, secret;
        uint64_t hash[3];
    } compact[] = {
        { REVELATOR_HASH_MIX13, 0, 0, 0,
          { UINT64_C(0xe220a8397b1dcdaf),
            UINT64_C(0x6e789e6aa1b965f4),
            UINT64_C(0x6c45d188009454f) } },
        { REVELATOR_HASH_MIX13, UINT64_C(0x10000000), 1, 2,
          { UINT64_C(0xb4f30eefaf3d8476),
            UINT64_C(0x740d9a7556b162d5),
            UINT64_C(0xfd210a2b08c45481) } },
        { REVELATOR_HASH_MULTIPLY_SHIFT, 0, 0, 0,
          { UINT64_C(0x105de), UINT64_C(0x20bbd), UINT64_C(0x3119b) } },
        { REVELATOR_HASH_MULTIPLY_SHIFT, UINT64_C(0x10000000), 1, 2,
          { UINT64_C(0x1c2b5), UINT64_C(0x2c894), UINT64_C(0x3ce72) } },
    };

    for (unsigned i = 0; i < ARRAY_SIZE(compact); i++) {
        for (unsigned j = 0; j < ARRAY_SIZE(compact[i].hash); j++) {
            g_assert_cmphex(revelator_hash24(compact[i].algorithm,
                                             compact[i].x, compact[i].id,
                                             compact[i].secret, j + 1),
                            ==, compact[i].hash[j]);
        }
    }
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_MIX13, va, 1, 2, 1),
                    ==, 0xd8476000);
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_MIX13, va + 4095, 1,
                                      2, 2), ==, 0x962d5fff);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_MIX13, va, 1, 2),
                    ==, 0x8c28a000);
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_MULTIPLY_SHIFT, va, 1, 2,
                                      1), ==, 0x9c2b5000);
    g_assert_cmphex(revelator_data_pa(REVELATOR_HASH_MULTIPLY_SHIFT,
                                      va + 4095, 1, 2, 3), ==, 0xbce72fff);
    g_assert_cmphex(revelator_pte_pa(REVELATOR_HASH_MULTIPLY_SHIFT, va, 1, 2),
                    ==, 0x813fb000);
}

static RevelatorConfig test_config(uint32_t bandwidth)
{
    return (RevelatorConfig){
        .threshold = 20, .window = 2, .bandwidth = bandwidth,
    };
}

static void test_filter(void)
{
    RevelatorConfig cfg = test_config(3);
    RevelatorCounts counts = { 0 };
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    RevelatorAccess access;

    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 1);
    counts = (RevelatorCounts){ .tier = { 10, 25, 20 }, .fallback = 45 };
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b110);
    cfg.bandwidth = 1;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b010);
    cfg.bandwidth = 0;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0);
    cfg.bandwidth = 3;
    cfg.degree = 3;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b111);
    cfg.degree = 0;
    cfg.threshold = 26;
    counts = (RevelatorCounts){ .tier = { UINT64_MAX, UINT64_MAX, UINT64_MAX },
                                .fallback = UINT64_MAX };
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0);
    cfg.threshold = 25;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b111);

    counts = (RevelatorCounts){ .tier = { 0, 25, 0 }, .fallback = 75 };
    revelator_model_set_counts(model, &counts, true);
    access = revelator_model_begin(model, va, false);
    g_assert_cmpuint(access.data_mask, ==, 0b010);
    counts = (RevelatorCounts){ .tier = { 0, 0, 100 } };
    revelator_model_set_counts(model, &counts, false);
    access = revelator_model_begin(model, va + 4096, false);
    g_assert_cmpuint(access.data_mask, ==, 0b010);
    access = revelator_model_begin(model, va + 8192, false);
    g_assert_cmpuint(access.data_mask, ==, 0b100);
    revelator_model_flush(model);
    g_assert_cmpuint(revelator_model_stats(model)->open, ==, 0);
}

static bool all_lines(void *opaque, uint64_t line, bool pte)
{
    g_assert_cmphex(line % REVELATOR_LINE_SIZE, ==, 0);
    g_assert_cmphex(line, >=, REVELATOR_RAM_BASE);
    g_assert_cmphex(line, <, REVELATOR_RAM_BASE + REVELATOR_RAM_SIZE);
    return true;
}

static bool pte_only(void *opaque, uint64_t line, bool pte)
{
    return pte;
}

typedef struct TestEvents {
    unsigned issue[REVELATOR_REQUESTS];
    uint64_t pa[REVELATOR_REQUESTS];
    unsigned exact;
    unsigned line_matches;
} TestEvents;

static void request_event(void *opaque, uint64_t id, unsigned req, uint64_t pa,
                          const char *action, bool exact, bool line_match)
{
    TestEvents *events = opaque;

    g_assert_cmpuint(id, !=, 0);
    g_assert_cmpuint(req, <, REVELATOR_REQUESTS);
    if (g_str_equal(action, "issue")) {
        events->issue[req]++;
        events->pa[req] = pa;
    }
    events->exact += exact;
    events->line_matches += line_match;
}

static void test_bandwidth(void)
{
    RevelatorCounts counts = { .tier = { 10, 25, 20 }, .fallback = 45 };

    for (uint32_t bandwidth = 0; bandwidth <= 3; bandwidth++) {
        RevelatorConfig cfg = test_config(bandwidth);
        TestEvents events = { 0 };
        g_autofree RevelatorModel *model =
            revelator_model_new(&cfg, request_event, &events);
        RevelatorAccess access;

        revelator_model_set_counts(model, &counts, true);
        access = revelator_model_begin(model, va, false);
        revelator_model_issue(model, access, 1, 2, all_lines, NULL);
        g_assert_cmpuint(events.issue[0], ==, 0);
        g_assert_cmpuint(events.issue[1], ==, bandwidth >= 1);
        g_assert_cmpuint(events.issue[2], ==, bandwidth >= 2);
        g_assert_cmpuint(events.issue[REVELATOR_PTE], ==, 1);
        g_assert_cmphex(events.pa[REVELATOR_PTE], ==, 0xc7ffb000);
    }
}

static void test_tlb(void)
{
    RevelatorConfig cfg = test_config(0);
    RevelatorAccess access;

    cfg.l1_entries = 1;
    cfg.l2_entries = 2;
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    const RevelatorStats *stats = revelator_model_stats(model);

    access = revelator_model_begin(model, va, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access.id, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va + 4, true);
    g_assert_cmpuint(access.level, ==, 1);
    g_assert_cmpuint(access.id, ==, 0);
    access = revelator_model_begin(model, va + 4096, false);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access.id, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va, false);
    g_assert_cmpuint(access.level, ==, 2);
    access = revelator_model_begin(model, va + 8192, false);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access.id, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va, false);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access.id, false, 0, 0);
    access = revelator_model_begin(model, va, false);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_flush(model);
    access = revelator_model_begin(model, va + 4096, false);
    g_assert_cmpuint(access.level, ==, 0);
    g_assert_cmpuint(stats->l2_misses, ==, 6);
    g_assert_cmpuint(stats->refills, ==, 2);
}

static void test_order(gconstpointer data)
{
    bool arrival_first = GPOINTER_TO_INT(data);
    RevelatorConfig cfg = test_config(1);
    TestEvents events = { 0 };
    g_autofree RevelatorModel *model =
        revelator_model_new(&cfg, request_event, &events);
    const RevelatorStats *stats = revelator_model_stats(model);
    uint64_t data_pa = 0xb63fd000;
    uint64_t pte_pa = 0xc7ffb000;
    RevelatorAccess access = revelator_model_begin(model, va, false);
    bool confirmed;

    revelator_model_issue(model, access, 1, 2, all_lines, NULL);
    if (arrival_first) {
        revelator_model_arrive(model, access.id);
        g_assert_true(revelator_model_tag(model, data_pa, &confirmed));
        g_assert_false(confirmed);
        g_assert_true(revelator_model_tag(model, pte_pa, &confirmed));
        g_assert_false(confirmed);
    }
    /* Different byte in the same (correct) data line, wrong PTE line. */
    revelator_model_resolve(model, access.id, true, data_pa + 4, pte_pa + 64);
    g_assert_cmpuint(events.exact, ==, 0);
    g_assert_cmpuint(events.line_matches, ==, 1);
    g_assert_cmpuint(stats->issued_walks, ==, 1);
    g_assert_cmpuint(stats->matched_walks, ==, 1);
    g_assert_cmpuint(stats->canceled, ==, !arrival_first);
    g_assert_cmpuint(stats->invalidated, ==, arrival_first);
    g_assert_false(revelator_model_tag(model, pte_pa, &confirmed));
    if (!arrival_first) {
        g_assert_false(revelator_model_tag(model, data_pa, &confirmed));
        g_assert_cmpuint(stats->open, ==, 1);
        revelator_model_arrive(model, access.id);
    }
    g_assert_true(revelator_model_tag(model, data_pa, &confirmed));
    g_assert_true(confirmed);
    g_assert_cmpuint(stats->open, ==, 0);
    g_assert_false(revelator_model_tag(model, pte_pa, &confirmed));
}

static void test_shared_tag(void)
{
    RevelatorConfig cfg = test_config(0);
    TestEvents events = { 0 };
    g_autofree RevelatorModel *model =
        revelator_model_new(&cfg, request_event, &events);
    const RevelatorStats *stats = revelator_model_stats(model);
    RevelatorAccess first = revelator_model_begin(model, va, false);
    RevelatorAccess second = revelator_model_begin(model, va + 4096, false);
    RevelatorAccess third = revelator_model_begin(model, va + 8192, false);
    uint64_t line = 0xc7ffb000;
    bool confirmed;

    revelator_model_issue(model, first, 1, 2, pte_only, NULL);
    revelator_model_issue(model, second, 1, 2, pte_only, NULL);
    revelator_model_arrive(model, first.id);
    revelator_model_arrive(model, second.id);
    revelator_model_resolve(model, first.id, false, 0, 0);
    g_assert_cmpuint(stats->invalidated, ==, 0);
    g_assert_true(revelator_model_tag(model, line, &confirmed));
    g_assert_false(confirmed);

    /* The third demand uses the existing line without having issued it. */
    revelator_model_resolve(model, third.id, true, REVELATOR_INVALID_PA,
                            line + 16);
    revelator_model_resolve(model, second.id, false, 0, 0);
    g_assert_cmpuint(stats->invalidated, ==, 0);
    g_assert_true(revelator_model_tag(model, line, &confirmed));
    g_assert_true(confirmed);
    g_assert_cmpuint(stats->open, ==, 0);

    revelator_model_flush(model);
    g_assert_false(revelator_model_tag(model, line, &confirmed));
    first = revelator_model_begin(model, va, false);
    revelator_model_issue(model, first, 1, 2, pte_only, NULL);
    revelator_model_arrive(model, first.id);
    revelator_model_resolve(model, first.id, true, REVELATOR_INVALID_PA, line);
    g_assert_cmpuint(events.exact, ==, 1);
    g_assert_cmpuint(events.line_matches, ==, 1);
}

static void test_overflow_and_stale(void)
{
    RevelatorConfig cfg = test_config(0);
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    const RevelatorStats *stats = revelator_model_stats(model);
    RevelatorAccess access[REVELATOR_WALKERS];
    RevelatorAccess extra;
    bool confirmed;

    for (unsigned i = 0; i < ARRAY_SIZE(access); i++) {
        access[i] = revelator_model_begin(model, va + i * 4096, false);
        g_assert_cmpuint(access[i].id, !=, 0);
        revelator_model_issue(model, access[i], 1, 2, all_lines, NULL);
    }
    extra = revelator_model_begin(model, va, true);
    g_assert_cmpuint(extra.id, ==, 0);
    g_assert_cmpuint(extra.level, ==, 0);
    g_assert_cmpuint(stats->overflow, ==, 1);
    g_assert_cmpuint(stats->open, ==, REVELATOR_WALKERS);
    revelator_model_flush(model);
    g_assert_cmpuint(stats->open, ==, 0);
    g_assert_cmpuint(stats->canceled, ==, REVELATOR_WALKERS);
    revelator_model_reset(model);
    extra = revelator_model_begin(model, va, false);
    g_assert_cmpuint(extra.id, >, access[REVELATOR_WALKERS - 1].id);
    revelator_model_issue(model, extra, 1, 2, all_lines, NULL);
    revelator_model_arrive(model, access[0].id);
    revelator_model_resolve(model, access[0].id, false, 0, 0);
    g_assert_false(revelator_model_tag(model, 0xc7ffb000, &confirmed));
    g_assert_cmpuint(stats->open, ==, 1);
    revelator_model_resolve(model, extra.id, false, 0, 0);
    revelator_model_arrive(model, extra.id);
    g_assert_false(revelator_model_tag(model, 0xc7ffb000, &confirmed));
    g_assert_cmpuint(stats->open, ==, 0);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/revelator/hash", test_hash);
    g_test_add_func("/revelator/filter", test_filter);
    g_test_add_func("/revelator/bandwidth", test_bandwidth);
    g_test_add_func("/revelator/tlb", test_tlb);
    g_test_add_data_func("/revelator/resolve-first", GINT_TO_POINTER(0),
                         test_order);
    g_test_add_data_func("/revelator/arrival-first", GINT_TO_POINTER(1),
                         test_order);
    g_test_add_func("/revelator/shared-tag", test_shared_tag);
    g_test_add_func("/revelator/overflow-and-stale", test_overflow_and_stale);
    return g_test_run();
}

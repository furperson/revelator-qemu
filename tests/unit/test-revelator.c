/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "../../target/riscv/tcg/revelator-model.h"

static const uint64_t va = UINT64_C(0x10000000000);

static void test_hash(void)
{
    /* Golden hash values from REVELATOR_ABI_V1.md (Abseil 20260817.0). */
    static const struct {
        uint64_t key, id, secret;
        uint64_t hashes[6];
    } vectors[] = {
        { 0, 0, 0,
          { UINT64_C(0x06b61520a4800162), UINT64_C(0xd8b976a7c6e21e04),
            UINT64_C(0xb0c4450ca4e4f842), UINT64_C(0xf9053285511ef33b),
            UINT64_C(0x023a6bd761b22d88), UINT64_C(0x1af115367a14b0da) } },
        { 0x10000000, 1, 2,
          { UINT64_C(0x5b4ef3d9f6cb63fd), UINT64_C(0x9b7d1453c8d0711a),
            UINT64_C(0x32615fd6de46db91), UINT64_C(0x43d30c7c5d60d28e),
            UINT64_C(0x5b45eda87bbd3d5b), UINT64_C(0x3d3329acd7b2912f) } },
        { 0x80000, 1, 2,
          { UINT64_C(0xe258a957ab5c7ffb), UINT64_C(0x0d16d7949ea22ad2),
            UINT64_C(0xcbd601717a3ed867), UINT64_C(0x95758c2670dd129d),
            UINT64_C(0x741f68dc9f110b4b), UINT64_C(0x6e28e0536a77bf45) } },
        { 0x80001, 1, 2,
          { UINT64_C(0x0e9a22ffb3225002), UINT64_C(0x52d748d6fcab125f),
            UINT64_C(0x29bbc853a00f32b8), UINT64_C(0x9afbeccc76768380),
            UINT64_C(0x6c8e748804bdcd82), UINT64_C(0x9943c720762f9dff) } },
        { UINT64_C(0xfffffffff), UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210),
          { UINT64_C(0xa0888cfc71c78784), UINT64_C(0xdff18462edf3afff),
            UINT64_C(0x69f81059d3c96787), UINT64_C(0x3263c4f20b134173),
            UINT64_C(0x9e43dd8a6ec4c74d), UINT64_C(0x9c517ef4010221e2) } },
        { 0x7ffffff, UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210),
          { UINT64_C(0x6672ceec955ab347), UINT64_C(0x308558bf2437f9bf),
            UINT64_C(0x26aae7943f162d18), UINT64_C(0xbb7198a8ce893077),
            UINT64_C(0xa8c78813ffa9ebff), UINT64_C(0xf465cc8554d17cf9) } },
    };
    /* Sv48 address vectors from REVELATOR_ABI_V1.md. */
    static const struct {
        uint64_t va, id, secret, vpn;
        uint64_t data[3], pte;
    } addresses[] = {
        { UINT64_C(0x0000010000000000), 1, 2, 0x10000000,
          { 0xb63fd000, 0x8711a000, 0xedb91000 }, 0xc7ffb000 },
        { UINT64_C(0x0000010000000fff), 1, 2, 0x10000000,
          { 0xb63fdfff, 0x8711afff, 0xedb91fff }, 0xc7ffb000 },
        { UINT64_C(0x00000100001fffff), 1, 2, 0x100001ff,
          { 0xa0345fff, 0xfe011fff, 0xcfcadfff }, 0xc7ffbff8 },
        { UINT64_C(0x0000010000200000), 1, 2, 0x10000200,
          { 0xc7ef7000, 0xb2b89000, 0x86071000 }, 0xa5002000 },
        { UINT64_C(0xffff800000000000), UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210), UINT64_C(0x800000000),
          { 0xd3b20000, 0xf5d5b000, 0xf348e000 }, 0x809ba000 },
        { UINT64_C(0xffffffffffffffff), UINT64_C(0x123456789abcdef0),
          UINT64_C(0xfedcba9876543210), UINT64_C(0xfffffffff),
          { 0xf8784fff, 0xbaffffff, 0x96787fff }, 0xab347ff8 },
    };

    for (unsigned i = 0; i < ARRAY_SIZE(vectors); i++) {
        for (unsigned j = 0; j < ARRAY_SIZE(vectors[i].hashes); j++) {
            g_assert_cmphex(revelator_hash24(vectors[i].key, vectors[i].id,
                                            vectors[i].secret, j + 1),
                            ==, vectors[i].hashes[j]);
        }
    }

    for (unsigned i = 0; i < ARRAY_SIZE(addresses); i++) {
        uint64_t addr = addresses[i].va;
        uint64_t id = addresses[i].id;
        uint64_t secret = addresses[i].secret;

        g_assert_cmphex(revelator_vpn(addr), ==, addresses[i].vpn);
        for (unsigned j = 0; j < ARRAY_SIZE(addresses[i].data); j++) {
            g_assert_cmphex(revelator_data_pa(addr, id, secret, j + 1),
                            ==, addresses[i].data[j]);
        }
        g_assert_cmphex(revelator_pte_pa(addr, id, secret), ==, addresses[i].pte);
    }
}

static RevelatorConfig test_config(uint32_t bandwidth)
{
    return (RevelatorConfig){
        .threshold = 20, .window = 2, .bandwidth = bandwidth,
        .issue_data = true, .issue_pte = true,
    };
}

static void test_filter(void)
{
    RevelatorConfig cfg = test_config(3);
    RevelatorCounts counts = { 0 };
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    RevelatorAccess access;

    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b111);
    counts.fallback = 1;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0b111);
    counts.fallback = 2;
    g_assert_cmpuint(revelator_tier_mask(&cfg, &counts), ==, 0);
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
    revelator_model_set_counts(model, &counts);
    access = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(access.data_mask, ==, 0b010);
    counts = (RevelatorCounts){ .tier = { 0, 0, 100 } };
    revelator_model_set_counts(model, &counts);
    access = revelator_model_begin(model, va + 4096, false, true);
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

        revelator_model_set_counts(model, &counts);
        access = revelator_model_begin(model, va, false, true);
        revelator_model_issue(model, access, 1, 2, all_lines, NULL);
        g_assert_cmpuint(events.issue[0], ==, 0);
        g_assert_cmpuint(events.issue[1], ==, bandwidth >= 1);
        g_assert_cmpuint(events.issue[2], ==, bandwidth >= 2);
        g_assert_cmpuint(events.issue[REVELATOR_PTE], ==, 1);
        g_assert_cmphex(events.pa[REVELATOR_PTE], ==, 0xc7ffb000);
    }
}

static void test_request_modes(void)
{
    const uint64_t data = 0xb63fd000, pte = 0xc7ffb000;

    for (unsigned mode = 0; mode < 4; mode++) {
        RevelatorConfig cfg = test_config(3);
        TestEvents events = { 0 };
        RevelatorAccess first, second;
        bool confirmed;

        cfg.issue_data = (mode & 1) != 0;
        cfg.issue_pte = (mode & 2) != 0;
        cfg.l2_entries = 8;
        cfg.degree = 1;
        g_autofree RevelatorModel *model =
            revelator_model_new(&cfg, request_event, &events);
        const RevelatorStats *stats = revelator_model_stats(model);

        first = revelator_model_begin(model, va, true, true);
        g_assert_cmpuint(first.level, ==, 0);
        g_assert_cmpuint(first.id != 0, ==, mode != 0);
        revelator_model_issue(model, first, 1, 2, all_lines, NULL);
        revelator_model_resolve(model, first, va, true, data, pte);
        revelator_model_arrive(model, first.id);
        g_assert_cmpuint(events.issue[0], ==, cfg.issue_data);
        g_assert_cmpuint(events.issue[1], ==, 0);
        g_assert_cmpuint(events.issue[2], ==, 0);
        g_assert_cmpuint(events.issue[REVELATOR_PTE], ==, cfg.issue_pte);
        g_assert_cmpuint(events.exact, ==, cfg.issue_data + cfg.issue_pte);
        g_assert_cmpuint(revelator_model_tag(model, data, &confirmed),
                         ==, cfg.issue_data);
        g_assert_cmpuint(revelator_model_tag(model, pte, &confirmed),
                         ==, cfg.issue_pte);
        g_assert_cmpuint(stats->open, ==, 0);
        g_assert_cmpuint(stats->issued_walks, ==, mode != 0);

        second = revelator_model_begin(model, va, false, true);
        g_assert_cmpuint(second.level, ==, 2);
        g_assert_cmpuint(second.id, ==, 0);
        g_assert_cmpuint(stats->l2_misses, ==, 1);
        g_assert_cmpuint(stats->refills, ==, 1);
    }
}

static void test_unsupported_profile(void)
{
    RevelatorConfig cfg = test_config(3);
    TestEvents events = { 0 };

    cfg.l2_entries = 8;
    g_autofree RevelatorModel *model =
        revelator_model_new(&cfg, request_event, &events);
    RevelatorAccess access = revelator_model_begin(model, va, true, false);

    g_assert_cmpuint(access.level, ==, 0);
    g_assert_cmpuint(access.id, ==, 0);
    revelator_model_issue(model, access, 1, 2, all_lines, NULL);
    revelator_model_resolve(model, access, va, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    for (unsigned slot = 0; slot < ARRAY_SIZE(events.issue); slot++) {
        g_assert_cmpuint(events.issue[slot], ==, 0);
    }
    access = revelator_model_begin(model, va, false, false);
    g_assert_cmpuint(access.level, ==, 2);
    g_assert_cmpuint(revelator_model_stats(model)->open, ==, 0);
}

static void test_tlb(void)
{
    RevelatorConfig cfg = test_config(0);
    RevelatorAccess access;

    cfg.l1_entries = 1;
    cfg.l2_entries = 2;
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    const RevelatorStats *stats = revelator_model_stats(model);

    access = revelator_model_begin(model, va, true, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access, va, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va + 4, true, true);
    g_assert_cmpuint(access.level, ==, 1);
    g_assert_cmpuint(access.id, ==, 0);
    access = revelator_model_begin(model, va + 4096, false, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access, va + 4096, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(access.level, ==, 2);
    access = revelator_model_begin(model, va + 8192, false, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access, va + 8192, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    access = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_resolve(model, access, va, false, 0, 0);
    access = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(access.level, ==, 0);
    revelator_model_flush(model);
    access = revelator_model_begin(model, va + 4096, false, true);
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
    RevelatorAccess access = revelator_model_begin(model, va, false, true);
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
    revelator_model_resolve(model, access, va, true, data_pa + 4, pte_pa + 64);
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
    RevelatorAccess first = revelator_model_begin(model, va, false, true);
    RevelatorAccess second = revelator_model_begin(model, va + 4096, false, true);
    RevelatorAccess third = revelator_model_begin(model, va + 8192, false, true);
    uint64_t line = 0xc7ffb000;
    bool confirmed;

    revelator_model_issue(model, first, 1, 2, pte_only, NULL);
    revelator_model_issue(model, second, 1, 2, pte_only, NULL);
    revelator_model_arrive(model, first.id);
    revelator_model_arrive(model, second.id);
    revelator_model_resolve(model, first, va, false, 0, 0);
    g_assert_cmpuint(stats->invalidated, ==, 0);
    g_assert_true(revelator_model_tag(model, line, &confirmed));
    g_assert_false(confirmed);

    /* The third demand uses the existing line without having issued it. */
    revelator_model_resolve(model, third, va + 8192, true, REVELATOR_INVALID_PA,
                            line + 16);
    revelator_model_resolve(model, second, va + 4096, false, 0, 0);
    g_assert_cmpuint(stats->invalidated, ==, 0);
    g_assert_true(revelator_model_tag(model, line, &confirmed));
    g_assert_true(confirmed);
    g_assert_cmpuint(stats->open, ==, 0);

    revelator_model_flush(model);
    g_assert_false(revelator_model_tag(model, line, &confirmed));
    first = revelator_model_begin(model, va, false, true);
    revelator_model_issue(model, first, 1, 2, pte_only, NULL);
    revelator_model_arrive(model, first.id);
    revelator_model_resolve(model, first, va, true, REVELATOR_INVALID_PA, line);
    g_assert_cmpuint(events.exact, ==, 1);
    g_assert_cmpuint(events.line_matches, ==, 1);
}

static void test_overflow_and_stale(void)
{
    RevelatorConfig cfg = test_config(0);

    cfg.l1_entries = 1;
    cfg.l2_entries = 2;
    g_autofree RevelatorModel *model = revelator_model_new(&cfg, NULL, NULL);
    const RevelatorStats *stats = revelator_model_stats(model);
    RevelatorAccess access[REVELATOR_WALKERS];
    RevelatorAccess extra;
    bool confirmed;

    for (unsigned i = 0; i < ARRAY_SIZE(access); i++) {
        access[i] = revelator_model_begin(model, va + i * 4096, false, true);
        g_assert_cmpuint(access[i].id, !=, 0);
        revelator_model_issue(model, access[i], 1, 2, all_lines, NULL);
    }
    extra = revelator_model_begin(model, va, true, true);
    g_assert_cmpuint(extra.id, ==, 0);
    g_assert_cmpuint(extra.level, ==, 0);
    g_assert_cmpuint(stats->overflow, ==, 1);
    g_assert_cmpuint(stats->open, ==, REVELATOR_WALKERS);
    revelator_model_resolve(model, extra, va, false, 0, 0);
    extra = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(extra.level, ==, 0);
    g_assert_cmpuint(extra.id, ==, 0);
    revelator_model_resolve(model, extra, va, true, REVELATOR_INVALID_PA,
                            REVELATOR_INVALID_PA);
    extra = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(extra.level, ==, 1);
    g_assert_cmpuint(stats->open, ==, REVELATOR_WALKERS);
    revelator_model_flush(model);
    g_assert_cmpuint(stats->open, ==, 0);
    g_assert_cmpuint(stats->canceled, ==, REVELATOR_WALKERS);
    revelator_model_reset(model);
    extra = revelator_model_begin(model, va, false, true);
    g_assert_cmpuint(extra.id, >, access[REVELATOR_WALKERS - 1].id);
    revelator_model_issue(model, extra, 1, 2, all_lines, NULL);
    revelator_model_arrive(model, access[0].id);
    revelator_model_resolve(model, access[0], va, false, 0, 0);
    g_assert_false(revelator_model_tag(model, 0xc7ffb000, &confirmed));
    g_assert_cmpuint(stats->open, ==, 1);
    revelator_model_resolve(model, extra, va, false, 0, 0);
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
    g_test_add_func("/revelator/request-modes", test_request_modes);
    g_test_add_func("/revelator/unsupported-profile", test_unsupported_profile);
    g_test_add_func("/revelator/tlb", test_tlb);
    g_test_add_data_func("/revelator/resolve-first", GINT_TO_POINTER(0),
                         test_order);
    g_test_add_data_func("/revelator/arrival-first", GINT_TO_POINTER(1),
                         test_order);
    g_test_add_func("/revelator/shared-tag", test_shared_tag);
    g_test_add_func("/revelator/overflow-and-stale", test_overflow_and_stale);
    return g_test_run();
}

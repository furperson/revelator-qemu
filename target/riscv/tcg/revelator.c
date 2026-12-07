/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "hw/core/boards.h"
#include "hw/riscv/xiangshan_kmh.h"
#include "migration/blocker.h"
#include "qapi/error.h"
#include "qom/object.h"
#include "system/address-spaces.h"
#include "system/memory.h"
#include "system/tcg.h"
#include "qemu/bitops.h"
#include "revelator.h"
#include "csr.h"
#include "trace.h"

typedef struct RevelatorIdentity {
    uint64_t mm_id;
    uint64_t secret;
    uint64_t satp;
} RevelatorIdentity;


typedef struct RISCVRevelator {
    RevelatorModel *model;
    Error *migration_blocker;
    MemoryRegion *ram;
    RevelatorIdentity staged;
    RevelatorIdentity active;
    RevelatorCounts staged_counts;
    uint64_t generation;
    bool bound;
    bool arrive_first;
} RISCVRevelator;


static void log_request(void *opaque, uint64_t id, unsigned request,
                        uint64_t pa, const char *action, bool exact,
                        bool line_match)
{
    CPURISCVState *env = opaque;
    RISCVRevelator *r = env->revelator;

    trace_riscv_revelator_request(env->mhartid, r->generation, r->active.mm_id,
                                  id, request, pa,
                                  pa & ~(uint64_t)(REVELATOR_LINE_SIZE - 1),
                                  action, exact, line_match);
}

static void log_stats(CPURISCVState *env, RISCVRevelator *r)
{
    const RevelatorStats *stats = revelator_model_stats(r->model);

    trace_riscv_revelator_stats(env->mhartid, stats->l2_misses, stats->refills,
                                stats->issued_walks, stats->matched_walks,
                                stats->canceled, stats->invalidated,
                                stats->overflow, stats->open);
}

bool riscv_revelator_realize(RISCVCPU *cpu, Error **errp)
{
    CPURISCVState *env = &cpu->env;
    RISCVRevelator *r;
    Object *machine = qdev_get_machine();
    MachineState *ms;
    RevelatorConfig cfg = {
        .l1_entries = cpu->revelator_l1_entries,
        .l2_entries = cpu->revelator_l2_entries,
        .degree = cpu->revelator_degree,
        .threshold = cpu->revelator_threshold,
        .window = cpu->revelator_window,
        .bandwidth = cpu->revelator_bandwidth,
        .issue_data = cpu->revelator_issue_data,
        .issue_pte = cpu->revelator_issue_pte,
    };

    if (!tcg_enabled() ||
        !object_dynamic_cast(OBJECT(cpu), TYPE_RISCV_CPU_XIANGSHAN_KMH) ||
        !object_dynamic_cast(machine, TYPE_XIANGSHAN_KMH_MACHINE) ||
        riscv_cpu_mxl(env) != MXL_RV64 || !cpu->cfg.mmu ||
        cpu->cfg.max_satp_mode != VM_1_10_SV48 ||
        riscv_has_ext(env, RVH) || riscv_has_ext(env, RVV) ||
        cpu->cfg.ext_zve32x || cpu->cfg.ext_matrix) {
        error_setg(errp, "Revelator requires scalar Kunminghu RV64 TCG "
                   "with H off and Sv48");
        return false;
    }
    ms = MACHINE(machine);
    if (ms->ram_size != REVELATOR_RAM_SIZE || !ms->ram ||
        memory_region_size(ms->ram) != REVELATOR_RAM_SIZE ||
        !memory_region_is_ram(ms->ram) || memory_region_is_rom(ms->ram) ||
        memory_region_is_ram_device(ms->ram) ||
        memory_region_has_guest_memfd(ms->ram) ||
        memory_region_has_ram_discard_manager(ms->ram)) {
        error_setg(errp, "Revelator requires a single 2 GiB ordinary RAM bank");
        return false;
    }
    if (cfg.l1_entries > REVELATOR_TLB_MAX_ENTRIES ||
        cfg.l2_entries > REVELATOR_TLB_MAX_ENTRIES ||
        cfg.degree > REVELATOR_DATA_TIERS ||
        cfg.bandwidth > REVELATOR_DATA_TIERS || cfg.threshold > 100 ||
        !cfg.window) {
        error_setg(errp, "Invalid Revelator cache, degree, threshold, "
                   "window or bandwidth setting");
        return false;
    }
    r = g_new0(RISCVRevelator, 1);
    error_setg(&r->migration_blocker,
               "The Revelator model does not support migration or snapshots");
    if (migrate_add_blocker(&r->migration_blocker, errp)) {
        g_free(r);
        return false;
    }
    r->ram = ms->ram;
    r->arrive_first = cpu->revelator_arrive_first;
    r->model = revelator_model_new(&cfg, log_request, env);
    env->revelator = r;
    trace_riscv_revelator_config(env->mhartid, cfg.l1_entries,
                                 cfg.l2_entries, cfg.degree, cfg.threshold,
                                 cfg.window, cfg.bandwidth, r->arrive_first,
                                 cfg.issue_data, cfg.issue_pte);

    return true;
}

void riscv_revelator_unrealize(CPURISCVState *env)
{
    RISCVRevelator *r = env->revelator;

    if (r) {
        migrate_del_blocker(&r->migration_blocker);
        g_free(r->model);
        g_free(r);
        env->revelator = NULL;
    }
}

void riscv_revelator_flush(CPURISCVState *env)
{
    RISCVRevelator *r = env->revelator;

    if (r && r->bound) {
        revelator_model_flush(r->model);
        trace_riscv_revelator_flush(env->mhartid, r->generation,
                                    r->active.mm_id);
        log_stats(env, r);
        r->generation++;
    }
}

static void disable(CPURISCVState *env, RISCVRevelator *r)
{
    if (r->bound) {
        riscv_revelator_flush(env);
        r->bound = false;
        r->active = (RevelatorIdentity){ 0 };
    }
}

void riscv_revelator_reset(CPURISCVState *env)
{
    RISCVRevelator *r = env->revelator;

    if (r) {
        revelator_model_reset(r->model);
        if (r->bound) {
            trace_riscv_revelator_flush(env->mhartid, r->generation,
                                        r->active.mm_id);
        }
        r->bound = false;
        r->active = (RevelatorIdentity){ 0 };
        r->generation++;
        r->staged = (RevelatorIdentity){ 0 };
        r->staged_counts = (RevelatorCounts){ 0 };
    }
}

void riscv_revelator_satp_changed(CPURISCVState *env)
{
    RISCVRevelator *r = env->revelator;

    if (r) {
        disable(env, r);
    }
}

static bool is_board_ram(RISCVRevelator *r, hwaddr start, uint64_t size)
{
    MemoryRegionSection section;
    bool allowed;

    if (start < REVELATOR_RAM_BASE ||
        start - REVELATOR_RAM_BASE > REVELATOR_RAM_SIZE - size) {
        return false;
    }
    section = memory_region_find(get_system_memory(), start, size);
    allowed = section.mr == r->ram && !section.readonly &&
              !section.nonvolatile &&
              section.offset_within_address_space == start &&
              section.offset_within_region == start - REVELATOR_RAM_BASE &&
              int128_eq(section.size, int128_make64(size));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    return allowed;
}

static bool valid_satp(CPURISCVState *env, uint64_t satp)
{
    return !env->virt_enabled && riscv_cpu_sxl(env) == MXL_RV64 &&
           get_field(satp, SATP64_MODE) == VM_1_10_SV48 && env->satp == satp;
}

uint64_t riscv_revelator_csr_read(CPURISCVState *env, int csr)
{
    RISCVRevelator *r = env->revelator;
    const RevelatorIdentity *s = &r->staged;

    switch (csr) {
    case CSR_REVELATOR_CTL:
        return REVELATOR_ABI_VERSION;
    case CSR_REVELATOR_ID:
        return s->mm_id;
    case CSR_REVELATOR_SATP:
        return s->satp;
    case CSR_REVELATOR_TIER1 ... CSR_REVELATOR_TIER3:
        return r->staged_counts.tier[csr - CSR_REVELATOR_TIER1];
    case CSR_REVELATOR_FALLBACK:
        return r->staged_counts.fallback;
    default:
        return 0; /* The staged secret is never readable. */
    }
}

static void command(CPURISCVState *env, RISCVRevelator *r, uint64_t value)
{
    const RevelatorIdentity *s = &r->staged;
    const RevelatorCounts *counts = &r->staged_counts;
    uint64_t root_pa;

    switch (value) {
    case REVELATOR_CMD_DISABLE:
        disable(env, r);
        break;
    case REVELATOR_CMD_BIND:
        disable(env, r);
        root_pa = get_field(s->satp, SATP64_PPN) << REVELATOR_PAGE_SHIFT;
        if (!s->mm_id || !valid_satp(env, s->satp) ||
            root_pa < REVELATOR_RAM_BASE ||
            root_pa >= REVELATOR_RAM_BASE + REVELATOR_RAM_SIZE ||
            !is_board_ram(r, REVELATOR_RAM_BASE, REVELATOR_RAM_SIZE)) {
            break;
        }
        r->active = *s;
        r->bound = true;
        r->generation++;
        revelator_model_set_counts(r->model, counts);
        trace_riscv_revelator_bind(env->mhartid, r->generation, s->satp,
                                   s->mm_id, counts->tier[0],
                                   counts->tier[1], counts->tier[2],
                                   counts->fallback);
        break;
    case REVELATOR_CMD_UPDATE:
        if (r->bound && valid_satp(env, s->satp) &&
            s->satp == r->active.satp && s->mm_id == r->active.mm_id) {
            revelator_model_set_counts(r->model, counts);
            trace_riscv_revelator_update(env->mhartid, r->generation, s->mm_id,
                                         counts->tier[0], counts->tier[1],
                                         counts->tier[2], counts->fallback);
        }
        break;
    }
}

void riscv_revelator_csr_write(CPURISCVState *env, int csr, uint64_t value)
{
    RISCVRevelator *r = env->revelator;
    RevelatorIdentity *s = &r->staged;

    switch (csr) {
    case CSR_REVELATOR_CTL:
        command(env, r, value);
        break;
    case CSR_REVELATOR_ID:
        s->mm_id = value;
        break;
    case CSR_REVELATOR_SECRET:
        s->secret = value;
        break;
    case CSR_REVELATOR_SATP:
        s->satp = value;
        break;
    case CSR_REVELATOR_TIER1 ... CSR_REVELATOR_TIER3:
        r->staged_counts.tier[csr - CSR_REVELATOR_TIER1] = value;
        break;
    case CSR_REVELATOR_FALLBACK:
        r->staged_counts.fallback = value;
        break;
    }
}

static bool ordinary_line(void *opaque, uint64_t line, bool pte)
{
    CPURISCVState *env = opaque;
    RISCVRevelator *r = env->revelator;
    hwaddr last = line + REVELATOR_LINE_SIZE - 1;
    pmp_priv_t allowed;

    /*
     * Require one PMP policy for the whole line, including memory type.
     * The architectural checker matches endpoints, so a shorter, higher
     * priority PMP range entirely inside this line must be rejected here.
     */
    for (unsigned i = 0; i < riscv_cpu_cfg(env)->pmp_regions; i++) {
        uint8_t cfg = env->pmp_state.pmp[i].cfg_reg;
        const pmp_addr_t *range = &env->pmp_state.addr[i];

        if (!(cfg & PMP_AMATCH) || range->sa > last || range->ea < line) {
            continue;
        }
        if (range->sa > line || range->ea < last || (cfg & PMP_MTMATCH)) {
            return false;
        }
        break;
    }

    return pmp_hart_has_privs(env, line, REVELATOR_LINE_SIZE, PMP_READ,
                              &allowed, pte ? PRV_S : PRV_U) &&
           is_board_ram(r, line, REVELATOR_LINE_SIZE);
}

static bool requests_supported(const CPURISCVState *env)
{
    /*
     * PBMTE permits an NC or I/O leaf, which is not known before translation.
     * Keep observing demand but issue no candidates in this profile.
     */
    return !(env->menvcfg & MENVCFG_PBMTE);
}

RevelatorAccess riscv_revelator_begin(CPURISCVState *env, vaddr va,
                                     MMUAccessType type, bool refill)
{
    RISCVRevelator *r = env->revelator;
    RevelatorAccess access;

    if (!r || !r->bound || env->priv != PRV_U || env->xl != MXL_RV64 ||
        (type != MMU_DATA_LOAD && type != MMU_DATA_STORE)) {
        return (RevelatorAccess){ .level = REVELATOR_UNOBSERVED };
    }
    if (!valid_satp(env, r->active.satp)) {
        disable(env, r);
        return (RevelatorAccess){ .level = REVELATOR_UNOBSERVED };
    }
    if ((uint64_t)sextract64(va, 0, 48) != va) {
        return (RevelatorAccess){ .level = REVELATOR_UNOBSERVED };
    }

    access = revelator_model_begin(r->model, va, refill,
                                   requests_supported(env));
    trace_riscv_revelator_access(env->mhartid, r->generation, r->active.mm_id,
                                 revelator_vpn(va), access.level,
                                 !access.level, refill, access.id);
    if (access.id) {
        revelator_model_issue(r->model, access, r->active.mm_id,
                              r->active.secret, ordinary_line, env);
        if (r->arrive_first) {
            revelator_model_arrive(r->model, access.id);
        }
    }
    return access;
}

void riscv_revelator_resolve(CPURISCVState *env, RevelatorAccess access,
                            vaddr va, bool ok, hwaddr data_pa, bool has_pte,
                            hwaddr pte_pa, unsigned leaf_shift,
                            bool can_compare_data)
{
    RISCVRevelator *r = env->revelator;
    bool comparable = requests_supported(env) &&
                      leaf_shift == REVELATOR_PAGE_SHIFT;

    if (access.level == REVELATOR_UNOBSERVED) {
        return;
    }
    has_pte = has_pte && leaf_shift == REVELATOR_PAGE_SHIFT;
    trace_riscv_revelator_resolve(env->mhartid, r->generation, r->active.mm_id,
                                revelator_vpn(va), access.id, ok, data_pa,
                                pte_pa, leaf_shift, has_pte);
    if (access.level) {
        return;
    }
    revelator_model_resolve(r->model, access, va, ok,
                            comparable && can_compare_data ?
                            data_pa : REVELATOR_INVALID_PA,
                            comparable && has_pte ?
                            pte_pa : REVELATOR_INVALID_PA);
    if (access.id && !r->arrive_first) {
        revelator_model_arrive(r->model, access.id);
    }
    log_stats(env, r);
}

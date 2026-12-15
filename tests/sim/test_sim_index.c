/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_index.c — Wave 4C standalone harness for the sim_index
 * workload (A_SIM_W_INDEX).
 *
 * HARNESS DESIGN (documented, per the machine-protection caps):
 *  - NO CLUSTER. None of the four invariants needs raft: variant is pure
 *    CPU; vector/fts/branch ride the storage engine's standalone mode,
 *    whose durable path (a_db_commit) is exactly what raft mode swaps
 *    the WAL for. The crash-recovery cycles (torn drive caches, WAL
 *    replay, checkpoint+reopen) are driven INSIDE the workload against
 *    its own db. The frozen kernel wiring (a_sim_work_node -> node db)
 *    does not exist at 76ae6ca, so this test IS the kernel stand-in for
 *    a_sim_work_rng/a_sim_work_now (the 4A/4B harness pattern), and
 *    attach receives an opaque token in place of an ASim — the workload
 *    never dereferences it in driver mode, which keeps the run viable
 *    under the 2 GB virtual-memory cap (a_sim_new's unchecked callocs).
 *
 *  Battery (per seed):
 *    - the workload is stepped at its cadence until every engine's
 *      budget is consumed; the four fuzz loops inside it are: variant
 *      5k type-flipping docs, vector 1k put/del/gc cycles, fts 2k-doc
 *      corpus differentials under churn, branch depth-8 soak.
 *    - a_sim_work_check runs after every internal crash/reopen settle
 *      and every 200 steps mid-soak, and at the final gate.
 *    - determinism: the first seed is re-run end to end; the report
 *      strings must be byte-identical.
 *
 *  Seeds via argv (default 1 2 3). Exit 0 on pass; last line
 *  "test_sim_index: N/N passed".
 */

#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) names it first */
#include "sim_ext.h"
#include "env.h"
#include "db.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- non-frozen driver contract with src/sim/sim_index.c ---- */

typedef struct ASimw4IndexBind {
    AEnv*       env;
    const char* dir;
    ADbCfg      cfg;
    u32         scale;
} ASimw4IndexBind;

typedef struct AW4IndexStats {
    u64 steps;
    u64 var_docs, var_shreds, var_fails;
    u64 vec_ops, vec_dels, vec_gcs, vec_checks, vec_rebuilds, vec_fails;
    u64 fts_ops, fts_dels, fts_queries, fts_reopens, fts_fails;
    u64 br_ops, br_diffs, br_merges, br_gcs, br_drops, br_sweeps, br_fails;
    u64 crashes, clean_reopens;
    u64 drain_flushes;
    u64 ident_fails, bmw_mism, gcroot_fails, walk_fails, sweep_fails,
        diff_fails, merge_fails, recall_checks;
    f32 recall_avg, recall_min;
    u64 fails;
    char fail[168];
} AW4IndexStats;

extern int  a_simw4_index_bind(ASimWork*, const ASimw4IndexBind*);
extern int  a_simw4_index_stats(const ASimWork*, AW4IndexStats*);
extern int  a_simw4_index_soaked(const ASimWork*);
extern void a_simw4_index_failmsg(const ASimWork*, char*, u32);

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* ---------------- kernel stand-in (sim_ext.h contract) ----------------
 * The real a_sim_work_rng/now are orchestrator-owned (sim.c). Until the
 * wiring lands, this test provides them: one live workload at a time,
 * rng seeded from cfg.rng_seed (deterministic per (seed, kind)), now
 * mirrored from the step clock. a_sim_work_node has no cluster to serve
 * in this harness and always reports "down" — the workload's driver
 * mode never asks. */

static struct {
    ASimWork* w;
    ARng      rng;
    u64       now;
    int       live;
} K;

ANode* a_sim_work_node(ASimWork* w, u32 id){
    (void)w; (void)id;
    return NULL;
}
ARng* a_sim_work_rng(ASimWork* w){
    if (!K.live || w != K.w) return NULL;
    return &K.rng;
}
u64 a_sim_work_now(ASimWork* w){
    if (!K.live || w != K.w) return 0;
    return K.now;
}

/* ---------------- per-seed run ---------------- */

typedef struct WRep { char str[224]; } WRep;

static int run_seed(u64 seed, u32 scale, WRep* rep){
    AEnv* env = a_env_sim_new(seed, 0x4C1Dull);
    CHECK(env != NULL, "seed %llu: sim env", (unsigned long long)seed);
    if (!env) return 1;
    memset(&env->sim_lat, 0, sizeof env->sim_lat);   /* zero-latency disk */

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = A_SIM_W_INDEX;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x1DDE5ull;
    wc.ix_ops = 8;

    /* opaque attach token: the workload never dereferences the ASim in
     * driver mode (keeps the 2 GB VA cap safe — no a_sim_new) */
    static unsigned char sham_token[64];
    ASimWork* w = a_sim_work_attach((ASim*)sham_token, &wc);
    CHECK(w != NULL, "seed %llu: attach", (unsigned long long)seed);
    if (!w){ a_env_free(env); return 1; }

    ASimw4IndexBind b;
    memset(&b, 0, sizeof b);
    b.env = env;
    b.dir = "/w4cdb";
    /* pool sized above the per-window working set: keeps eviction-driven
     * pending pressure low between checkpoints (see the bug-(3) guard in
     * sim_index.c — the drain handles the rest) */
    b.cfg.pool_pages = 8192;
    b.cfg.retain_versions = 64;
    b.cfg.ckpt_wal_bytes = 1ull << 30;
    b.cfg.raft_mode = 0;
    b.scale = scale;
    CHECK(a_simw4_index_bind(w, &b) == A_OK,
          "seed %llu: bind", (unsigned long long)seed);

    /* kernel stand-in binding */
    K.w = w;
    K.rng = a_rng_seed(wc.rng_seed, 0x51A57ull);
    K.now = 0;
    K.live = 1;

    u64 t = 0;
    u64 prev_cycles = 0;
    u64 checks = 0;
    char msg[224];
    int step_bad = 0;
    u32 soak_steps = 0;
    for (u32 step = 0; step < 20000; step++){
        t += wc.cadence_us;
        K.now = t;
        int rc = a_sim_work_step(w, t);
        if (rc != A_OK && !step_bad){
            step_bad = 1;
            char fm[168];
            a_simw4_index_failmsg(w, fm, sizeof fm);
            CHECK(0, "seed %llu step %u rc=%d: %s",
                  (unsigned long long)seed, step, rc, fm);
        }
        AW4IndexStats s;
        a_simw4_index_stats(w, &s);
        u64 cycles = s.crashes + s.clean_reopens;
        if (cycles > prev_cycles){
            /* crash/reopen settle: full invariant battery */
            prev_cycles = cycles;
            msg[0] = 0;
            if (a_sim_work_check(w, msg, sizeof msg) != 0){
                CHECK(0, "seed %llu settle check %llu: %s",
                      (unsigned long long)seed,
                      (unsigned long long)cycles, msg);
                break;
            }
            checks++;
        } else if ((step % 200) == 199){
            msg[0] = 0;
            if (a_sim_work_check(w, msg, sizeof msg) != 0){
                CHECK(0, "seed %llu mid-soak check @%u: %s",
                      (unsigned long long)seed, step, msg);
                break;
            }
            checks++;
        }
        if (a_simw4_index_soaked(w)){ soak_steps = step + 1; break; }
    }
    CHECK(soak_steps > 0, "seed %llu: workload soaked",
          (unsigned long long)seed);
    if (!step_bad){
        msg[0] = 0;
        CHECK(a_sim_work_check(w, msg, sizeof msg) == 0,
              "seed %llu FINAL: %s", (unsigned long long)seed, msg);
        checks++;
    }

    a_sim_work_report(w, rep->str, sizeof rep->str);
    AW4IndexStats s;
    a_simw4_index_stats(w, &s);
    printf("seed %llu scale=%u steps=%u checks=%llu %s\n",
           (unsigned long long)seed, scale, soak_steps,
           (unsigned long long)checks, rep->str);
    printf("  var: docs=%llu shreds=%llu fails=%llu | "
           "vec: ops=%llu dels=%llu gcs=%llu rebuilds=%llu fails=%llu "
           "rec=%.3f/%.3f ident_fail=%llu | "
           "fts: ops=%llu dels=%llu queries=%llu reopens=%llu fails=%llu "
           "bmw_mism=%llu\n",
           (unsigned long long)s.var_docs, (unsigned long long)s.var_shreds,
           (unsigned long long)s.var_fails,
           (unsigned long long)s.vec_ops, (unsigned long long)s.vec_dels,
           (unsigned long long)s.vec_gcs, (unsigned long long)s.vec_rebuilds,
           (unsigned long long)s.vec_fails,
           (double)s.recall_avg, (double)s.recall_min,
           (unsigned long long)s.ident_fails,
           (unsigned long long)s.fts_ops, (unsigned long long)s.fts_dels,
           (unsigned long long)s.fts_queries, (unsigned long long)s.fts_reopens,
           (unsigned long long)s.fts_fails, (unsigned long long)s.bmw_mism);
    printf("  br: ops=%llu diffs=%llu merges=%llu gcs=%llu drops=%llu "
           "sweeps=%llu fails=%llu | "
           "cycles: crash=%llu clean=%llu drain_flushes=%llu | "
           "hard-fail counters: walk=%llu sweep=%llu diff=%llu merge=%llu "
           "gcroot=%llu\n",
           (unsigned long long)s.br_ops, (unsigned long long)s.br_diffs,
           (unsigned long long)s.br_merges, (unsigned long long)s.br_gcs,
           (unsigned long long)s.br_drops, (unsigned long long)s.br_sweeps,
           (unsigned long long)s.br_fails,
           (unsigned long long)s.crashes, (unsigned long long)s.clean_reopens,
           (unsigned long long)s.drain_flushes,
           (unsigned long long)s.walk_fails, (unsigned long long)s.sweep_fails,
           (unsigned long long)s.diff_fails, (unsigned long long)s.merge_fails,
           (unsigned long long)s.gcroot_fails);
    fflush(stdout);

    a_sim_work_detach(w);
    K.live = 0;
    K.w = NULL;
    a_env_free(env);
    return step_bad ? 1 : 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);   /* long run: survive crashes */
    u64 seeds[16];
    u32 nseeds = 0;
    for (int i = 1; i < argc && nseeds < 16; i++)
        seeds[nseeds++] = strtoull(argv[i], NULL, 0);
    if (!nseeds){ seeds[0] = 1; seeds[1] = 2; seeds[2] = 3; nseeds = 3; }
    u32 scale = getenv("W4C_SCALE") ? (u32)atoi(getenv("W4C_SCALE")) : 100;

    WRep reps[16];
    memset(reps, 0, sizeof reps);
    for (u32 s = 0; s < nseeds; s++)
        if (run_seed(seeds[s], scale, &reps[s]))
            printf("seed %llu aborted with failures\n",
                   (unsigned long long)seeds[s]);

    /* determinism: same seed twice -> byte-identical report */
    if (!getenv("W4C_NOREPEAT")){
        WRep again;
        if (run_seed(seeds[0], scale, &again) == 0){
            CHECK(strcmp(again.str, reps[0].str) == 0,
                  "determinism: report strings differ:\n  '%s'\n  '%s'",
                  again.str, reps[0].str);
            if (strcmp(again.str, reps[0].str) == 0)
                printf("determinism rerun (seed %llu) verified\n",
                       (unsigned long long)seeds[0]);
        }
    }

    printf("test_sim_index: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

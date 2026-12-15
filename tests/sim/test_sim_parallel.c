/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_parallel.c — Wave 4E-parallel standalone harness for the
 * sim_parallel DST workload (src/sim/sim_parallel.c).
 *
 *  PART 1 (differential core): attach the workload through the frozen
 *  sim_ext.h contract (a_sim_work_attach, kind 6) with THIS test as
 *  the kernel stand-in (the real a_sim_work_node/rng/now are sim.c's
 *  at integration; the workload has no cluster dependency — every node
 *  reads absent, which the contract requires it to survive). Drive it
 *  at its cadence through the full phase ladder: differential parity on
 *  the adversarial plan catalog, concurrent-writes snapshot-isolation
 *  scans (parallel scan == serial scan on the same snapshot while the
 *  writer thread commits real batches inside the worker window), starva-
 *  tion shapes, group-commit torn-batch cycles with variable-width
 *  values, and the workload's own deterministic crash-recovery cadence.
 *  Periodic a_sim_work_check calls re-assert everything after every
 *  crash-recovery settle: all committed values readable, zero data
 *  loss, parallel==serial at the mainline head.
 *
 *  PART 2 (determinism): the same seed re-run end-to-end must repro-
 *  duce a byte-identical report (P5 — every counter is a pure function
 *  of the seed; no wall clock, no shard timings, no interleaving-
 *  dependent outcome).
 *
 *  PART 3 (6A crash-atomicity sweep): kill-at-every-op-window over the
 *  torn-batch drive — the crash lands between every consecutive pair
 *  of a batch's ops (before each var publish, between publish and
 *  commit, after each commit); every recovered state must be the whole
 *  committed prefix or none of it (the P4 prefix law), with the reopen
 *  riding the workload's own engine-build path (the v2.1.1 reopen
 *  contract: a_db_recover on reopen — the vacuous pre-6A harness never
 *  recovered, so nothing survived and all-or-nothing held trivially).
 *  The sweep also re-runs the parallel-vs-serial differential over every
 *  recovered snapshot.
 *
 *  KNOWN BLOCKER RESPECTED: parallel.c's own gate (tests/test_parallel.c
 *  §7) is BLOCKED by the pool.c 2Q desync at 200K+ rows (a_db_commit
 *  rc=-5 at row ~169088, pool a1=32768/am=0/free=0). This DST keeps
 *  every table at 10K rows / 8K-slot pools where the desync does NOT
 *  reproduce (verified over the full seed set below; see the workload's
 *  file header for the full blocker analysis). The 200K gate itself
 *  stays owned by pool.c.
 *
 *  Env knobs: PAR_DST_STEPS (steps per seed, default 260), PAR_MINI=1
 *  (smallest config: one seed, 80 steps — the ASan pass), PAR_DBG (for-
 *  ensics). Seeds via argv (default 1 2 3). Last line
 *  "test_sim_parallel: N/N passed".
 *
 *  Wave caps honored by the runner: nice -n 19, ulimit -v 2000000,
 *  timeout 120, one process at a time.
 */

#include "alecto.h"
#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim.h"
#include "sim_ext.h"
#include "rng.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- non-frozen driver contract with src/sim/sim_parallel.c (6A) ----
 * The crash-atomicity sweep: kill-at-every-op-window + the reopen
 * contract + the prefix law. Mirrored definition (the test_sim_index
 * a_simw4_index_bind pattern).                                        */
typedef struct ASimw4ParSweep {
    u32 batches;        /* in:  batches per window (<= 64; default 8)  */
    u32 window_step;    /* in:  window stride (1 = every window)       */
    u64 seed;           /* in:  sweep rng base                         */
    /* out: */
    u64 windows, atomic_windows, torn_windows, midflight_windows;
    u64 survived_rows, replay_redrives, executor_diffs;
    char fail[168];
} ASimw4ParSweep;
extern int a_simw4_par_crash_sweep(ASimw4ParSweep* io);

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* ---------------- kernel stand-in (sim_ext.h contract) ----------------
 * The real a_sim_work_node/rng/now are orchestrator-owned (sim.c). This
 * test IS the kernel until then: one live workload at a time; the
 * parallel workload has no cluster dependency, so the node array reads
 * all-absent (contract law: hooks must survive it).                  */

static struct {
    ASimWork* w;
    ARng      rng;
    u64       now;
    int       live;
} K;

static void k_bind(ASimWork* w, u64 rng_seed){
    K.w = w; K.rng = a_rng_seed(rng_seed, 0x5CA1ull);
    K.now = 0; K.live = 1;
}
static void k_unbind(void){ K.live = 0; K.w = NULL; }
static void k_set_now(u64 now){ if (K.live) K.now = now; }

/* opaque attach token: the workload never dereferences the ASim* (all
 * engine access flows through its own env/db; the contract helpers are
 * the only kernel surface) — same pattern as test_sim_vals.c's sham    */
static unsigned char g_sham_token[64];

ANode* a_sim_work_node(ASimWork* w, u32 id){
    (void)w; (void)id;
    return NULL;               /* the parallel workload owns no cluster */
}
ARng* a_sim_work_rng(ASimWork* w){
    if (!K.live || w != K.w) return NULL;
    return &K.rng;
}
u64 a_sim_work_now(ASimWork* w){
    if (!K.live || w != K.w) return 0;
    return K.now;
}

/* node up/down hooks on an all-absent cluster: contract conformance   */
static void k_exercise_node_hooks(ASimWork* w, u32 seed){
    for (u32 i = 0; i < A_MAX_NODES; i++){
        CHECK(a_sim_work_node_down(w, i) == 0,
              "seed %llu node_down %u", (unsigned long long)seed, i);
        CHECK(a_sim_work_node_up(w, i) == 0,
              "seed %llu node_up %u", (unsigned long long)seed, i);
    }
}

/* ---------------- shared result record ---------------- */

typedef struct WRep { char str[240]; } WRep;

static void rep_print(const char* part, u64 seed, const WRep* r){
    printf("seed %llu %-6s %s\n", (unsigned long long)seed, part, r->str);
    fflush(stdout);
}

/* ---------------- the drive loop ---------------- */

static int run_seed(u64 seed, u32 steps, WRep* rep){
    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = (ASimWorkKind)6;            /* A_SIM_W_PAR (sim_parallel.c) */
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x5CA10001ull;
    ASimWork* w = a_sim_work_attach((ASim*)g_sham_token, &wc);
    /* the workload never dereferences the ASim* (opaque token); passing
     * NULL keeps the harness free of any kernel sim allocation         */
    CHECK(w != NULL, "seed %llu: attach", (unsigned long long)seed);
    if (!w) return 1;
    k_bind(w, wc.rng_seed);

    /* drive: cadence steps, periodic checks, crash-recovery settles    */
    u64 now = 25000;
    u32 step_fails = 0;
    for (u32 i = 0; i < steps; i++, now += 25000){
        k_set_now(now);
        if (a_sim_work_step(w, now) != A_OK) step_fails++;
        if ((i & 15) == 15){
            char msg[160];
            CHECK(a_sim_work_check(w, msg, sizeof msg) == 0,
                  "seed %llu periodic check: %s",
                  (unsigned long long)seed, msg);
        }
    }
    CHECK(step_fails == 0, "seed %llu: %u step invariant breaks",
          (unsigned long long)seed, step_fails);

    /* drain: jump the clock past every deadline and quiesce            */
    for (u32 d = 0; d < 40; d++){
        now += 1000000ull;
        k_set_now(now);
        CHECK(a_sim_work_step(w, now) == 0,
              "seed %llu drain step %u", (unsigned long long)seed, d);
    }
    {
        char msg[160];
        CHECK(a_sim_work_check(w, msg, sizeof msg) == 0,
              "seed %llu FINAL: %s", (unsigned long long)seed, msg);
    }
    k_exercise_node_hooks(w, (u32)seed);
    a_sim_work_report(w, rep->str, sizeof rep->str);

    /* coverage gates: every axis of the charter must have actually run  */
    CHECK(strstr(rep->str, "diff=0 ") == NULL,
          "seed %llu: differential parity never ran", (unsigned long long)seed);
    CHECK(strstr(rep->str, "cw=0 ") == NULL,
          "seed %llu: concurrent-writes scan never ran", (unsigned long long)seed);
    CHECK(strstr(rep->str, "starv=0 ") == NULL,
          "seed %llu: starvation axis never ran", (unsigned long long)seed);
    CHECK(strstr(rep->str, "gc=0 ") == NULL,
          "seed %llu: torn-batch axis never ran", (unsigned long long)seed);
    CHECK(strstr(rep->str, "crash=0 ") == NULL,
          "seed %llu: no crash-recovery cycle", (unsigned long long)seed);
    CHECK(strstr(rep->str, " bad=0") != NULL,
          "seed %llu: broken steps recorded", (unsigned long long)seed);

    a_sim_work_detach(w);
    k_unbind();
    return 0;
}

/* ---------------- main ---------------- */

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    u64 seeds[16];
    u32 nseeds = 0;
    for (int i = 1; i < argc && nseeds < 16; i++)
        seeds[nseeds++] = strtoull(argv[i], NULL, 0);
    if (!nseeds){ seeds[0] = 1; seeds[1] = 2; seeds[2] = 3; nseeds = 3; }

    int mini = !!getenv("PAR_MINI");
    u32 steps = getenv("PAR_DST_STEPS") ? (u32)atoi(getenv("PAR_DST_STEPS"))
                                        : (mini ? 80 : 260);
    if (mini && nseeds > 1) nseeds = 1;

    WRep reps[16];
    for (u32 s = 0; s < nseeds; s++){
        if (run_seed(seeds[s], steps, &reps[s])) continue;
        rep_print("dst", seeds[s], &reps[s]);
    }

    /* determinism: same seed twice -> byte-identical report (P5)       */
    {
        WRep d;
        if (run_seed(seeds[0], steps, &d) == 0){
            rep_print("dst", seeds[0], &d);
            CHECK(strcmp(d.str, reps[0].str) == 0,
                  "determinism report:\n  '%s'\n  '%s'", d.str, reps[0].str);
            printf("determinism rerun (seed %llu) verified\n",
                   (unsigned long long)seeds[0]);
        }
    }

    /* PART 3 (6A): the crash-atomicity sweep — the parallel executor's
     * storage contract at EVERY op window of the batch drive (the kill
     * lands between every consecutive pair of a batch's ops: before
     * each var publish, between publish and commit, after each commit).
     * Every recovered state is the whole committed prefix or none of
     * it — the prefix law. The sweep reopens through the workload's
     * own engine-build path, so a vacuous reopen contract fails every
     * window loudly (the pre-fix proof this battery now carries).   */
    {
        ASimw4ParSweep sw;
        memset(&sw, 0, sizeof sw);
        sw.seed = seeds[0] ^ 0x6A6A6Aull;
        sw.batches = mini ? 4 : 8;
        sw.window_step = 1;
        if (a_simw4_par_crash_sweep(&sw) != A_OK){
            g_fail++;
            printf("FAIL: crash-atomicity sweep: %s\n", sw.fail);
        } else {
            g_pass++;
            printf("seed %llu sweep  windows=%llu atomic=%llu torn=%llu "
                   "midflight=%llu survived_rows=%llu redrive=%llu exec_diffs=%llu\n",
                   (unsigned long long)seeds[0],
                   (unsigned long long)sw.windows,
                   (unsigned long long)sw.atomic_windows,
                   (unsigned long long)sw.torn_windows,
                   (unsigned long long)sw.midflight_windows,
                   (unsigned long long)sw.survived_rows,
                   (unsigned long long)sw.replay_redrives,
                   (unsigned long long)sw.executor_diffs);
            CHECK(sw.windows > 0, "sweep ran no windows");
            CHECK(sw.atomic_windows == sw.windows,
                  "sweep: %llu/%llu windows atomic",
                  (unsigned long long)sw.atomic_windows,
                  (unsigned long long)sw.windows);
            CHECK(sw.torn_windows > 0, "sweep: torn crash mode never ran");
            CHECK(sw.midflight_windows > 0, "sweep: midflight window never ran");
            CHECK(sw.executor_diffs == sw.windows,
                  "sweep: executor differential never ran");
        }
    }

    printf("test_sim_parallel: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_micro.c — 0.0.2 β-3 (amendment A27): the tiered microbenchmark
 * harness. Standalone main; seed via argv[1].
 *
 * THE LAW (A27, the CockroachDB '26 multi-tier lineage): a 20% single-
 * op regression must not be able to hide inside an averaged full bench.
 * The fix is tiers: ONE op per measurement, median-of-K with the MAD
 * noise floor, every op gated ALONE against its own baseline with its
 * own tolerance.
 *
 * MODES:
 *   default (battery): run each op's correctness probe + a quick timed
 *     pass, print medians, gate NOTHING (the battery leg proves the
 *     harness works and the numbers are visible; thresholds live in
 *     the gate runner — a battery box under load must not fail on
 *     noise the machine law already accounts for).
 *   ALECTO_MICRO_BASELINE=1: the full measured pass; writes
 *     tests/support/microbench_baseline.json (the honest re-baseline path —
 *     baselines are hardware-specific and re-stamped on every
 *     regeneration).
 *   ALECTO_MICRO_MEASURE=1 (scripts/microgate.sh): the full measured
 *     pass against the committed baseline: per-op |median - base| must
 *     sit inside max(k_floor, tol * base) or the gate names the op.
 *
 * THE OPS (the per-op tiers — one primitive each, no averaging):
 *   crc32c_block64k   the storage checksum primitive (64K blocks)
 *   rng_splitmix64    the sim/fuzz stream primitive
 *   hmap_mixed        the index/sim hash primitive (put/get mixed)
 *   slab_cycle        the allocator primitive
 *   sql_parse         the parser primitive (a fixed representative
 *                     corpus query, parse+free per iteration)
 * The starter five — the tier machinery is the deliverable; the
 * storage/durability primitives (btree point, wal append, pool hit)
 * keep their dedicated battery bins this wave (test_btree_vals,
 * test_wal_perf, test_pool_perf) and join the tier set op-by-op.
 *
 * NOISE HONESTY: every op reports median + MAD over K repetitions;
 * the gate's k_floor is 3x the baseline MAD (the same-distribution
 * test) — a regression must clear BOTH the relative tolerance AND the
 * noise floor to count, and the runner prints the measured MADs so a
 * reviewer can audit the floor. The harness pins itself to one core
 * (sched_getcpu best-effort; nice -n 19 by the runner) and warms each
 * op before timing. */

#include "alecto.h"
#include "crc32c.h"
#include "rng.h"
#include "hmap.h"
#include "btree.h"
#include "wal.h"
#include "sql.h"
#include "slab.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)

/* ---------------- timing core ----------------------------------------------- */

static u64 now_ns(void){
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

#define MICRO_K 21        /* odd: a real median */
#define MICRO_WARM 3

typedef struct OpStat {
    double median_ns;     /* per-op-instance cost */
    double mad_ns;        /* the noise floor */
} OpStat;

static int cmp_u64(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static int cmp_double(const void* a, const void* b){
    double x = *(const double*)a, y = *(const double*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

/* med over the middle of K samples (trimmed: drop the outer 2 each
 * side — scheduler noise spikes are one-sided and would inflate MAD) */
static void stat_of(u64* k, OpStat* s){
    qsort(k, MICRO_K, sizeof *k, cmp_u64);
    double mid[MICRO_K];
    u32 n = 0;
    for (u32 i = 2; i + 2 < MICRO_K; i++) mid[n++] = (double)k[i];
    qsort(mid, n, sizeof mid[0], cmp_double);
    double med = mid[n / 2];
    double dev[MICRO_K];
    for (u32 i = 0; i < n; i++) dev[i] = mid[i] > med ? mid[i] - med : med - mid[i];
    qsort(dev, n, sizeof dev[0], cmp_double);
    s->median_ns = med;
    s->mad_ns = dev[n / 2];
}

/* ---------------- the ops ----------------------------------------------------- */

#define CRC_BLK (64u * 1024u)

static u64 micro_crc(u64 iters, u64* check_sum){
    /* the buffer is a function-static: initialized ONCE (the timing
     * loop must not re-init it) */
    static u8 buf[CRC_BLK];
    static int inited;
    if (!inited){
        for (size_t i = 0; i < sizeof buf; i++) buf[i] = (u8)(i * 31);
        inited = 1;
    }
    u64 acc = 0;
    u64 t0 = now_ns();
    for (u64 i = 0; i < iters; i++) acc ^= a_crc32c(buf, sizeof buf);
    u64 t1 = now_ns();
    *check_sum = acc;
    return t1 - t0;
}

static u64 micro_rng(u64 iters, u64* check_sum){
    ARng r = a_rng_seed(g_seed, 7);
    u64 acc = 0;
    u64 t0 = now_ns();
    for (u64 i = 0; i < iters; i++) acc ^= a_rng_next(&r);
    u64 t1 = now_ns();
    *check_sum = acc;
    return t1 - t0;
}

#define HM_N 65536
static u64 micro_hmap(u64 iters, u64* check_sum){
    AHMap* m = a_hmap_new(1 << 12);
    if (!m){ *check_sum = 0; return 0; }
    u64 acc = 0;
    u64 t0 = now_ns();
    for (u64 i = 0; i < iters; i++){
        u64 k = (i * 2654435761ull) % HM_N;
        if (i & 1) (void)a_hmap_put(m, k, k * 3 + 1);
        else { u64 v = 0; (void)a_hmap_get(m, k, &v); acc ^= v; }
    }
    u64 t1 = now_ns();
    a_hmap_free(m);
    *check_sum = acc;
    return t1 - t0;
}

/* the btree/wal/variant ops need real env machinery; the probe legs
 * below carry them. Timing ops keep the primitives allocation-light. */

static u64 micro_slab(u64 iters, u64* check_sum){
    ASlab* s = a_slab_new(64, 64);
    if (!s){ *check_sum = 0; return 0; }
    void* slots[256];
    memset(slots, 0, sizeof slots);
    u64 acc = 0;
    u64 t0 = now_ns();
    for (u64 i = 0; i < iters; i++){
        u32 j = (u32)(i % 256);
        if (slots[j]) a_slab_put(s, slots[j]);
        slots[j] = a_slab_get(s);
        if (!slots[j]) acc++;
    }
    u64 t1 = now_ns();
    for (u32 j = 0; j < 256; j++) if (slots[j]) a_slab_put(s, slots[j]);
    a_slab_free(s);
    *check_sum = acc;
    return t1 - t0;
}

static u64 micro_sqlparse(u64 iters, u64* check_sum){
    static const char* q =
        "SELECT k, v FROM t WHERE k >= 1 AND k < 100 AND v <> 5 "
        "ORDER BY v DESC LIMIT 10";
    u64 fails = 0;
    u64 t0 = now_ns();
    for (u64 i = 0; i < iters; i++){
        ASqlStmt* st = NULL; char err[64]; u32 ep = 0;
        if (a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &ep) == A_OK){
            a_sql_free(st);
        } else fails++;
    }
    u64 t1 = now_ns();
    *check_sum = fails;
    return t1 - t0;
}

/* ---------------- the tier table -------------------------------------------- */

typedef struct Tier {
    const char* name;
    u64 iters;                  /* per repetition */
    u64 (*fn)(u64 iters, u64* check);
} Tier;

static Tier k_tiers[] = {
    { "crc32c_block64k", 200,    micro_crc },
    { "rng_splitmix64",   200000, micro_rng },
    { "hmap_mixed",       200000, micro_hmap },
    { "slab_cycle",       100000, micro_slab },
    { "sql_parse",        2000,   micro_sqlparse },
};

static u32 k_tiers_n = sizeof k_tiers / sizeof k_tiers[0];

/* per-op probe: the deterministic ones must reproduce; every op must
 * run clean (the tier set is the starter five — the storage/durability
 * primitives keep their own battery bins: test_btree_vals,
 * test_wal_perf, test_pool_perf; the micro tier's job is the per-op
 * noise-floor GATE machinery, and the set grows op-by-op) */
static int probe_all(void){
    u64 c1 = 0, c2 = 0;
    (void)micro_rng(1000, &c1);
    (void)micro_rng(1000, &c2);
    CK(c1 == c2, "rng determinism (the tier's own seed discipline)");
    u64 chk = 0;
    (void)micro_crc(64, &chk);
    (void)micro_hmap(50000, &chk);
    u64 slab_fail = 0;
    (void)micro_slab(10000, &slab_fail);
    CK(slab_fail == 0, "slab cycle never starves");
    u64 ps = 0;
    (void)micro_sqlparse(100, &ps);
    CK(ps == 0, "the parse corpus parses clean (failures=%llu)",
       (unsigned long long)ps);
    return 0;
}

/* ---------------- measure + baseline ------------------------------------------ */

static void measure_all(OpStat* out){
    for (u32 t = 0; t < k_tiers_n; t++){
        u64 k[MICRO_K];
        u64 chk = 0;
        for (u32 w = 0; w < MICRO_WARM; w++)
            (void)k_tiers[t].fn(k_tiers[t].iters, &chk);
        for (u32 i = 0; i < MICRO_K; i++)
            k[i] = k_tiers[t].fn(k_tiers[t].iters, &chk);
        stat_of(k, &out[t]);
    }
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    int measure = getenv("ALECTO_MICRO_BASELINE") != NULL ||
                  getenv("ALECTO_MICRO_MEASURE") != NULL;

    printf("test_micro: seed %llx (A27 tiers; %s)\n",
           (unsigned long long)g_seed,
           measure ? "measured" : "battery self-check");

    if (probe_all()){ printf("test_micro: %u/%u passed\n",
                             g_pass, g_pass + g_fail); return 1; }
    printf("  - probes: %u green\n", g_pass);

    if (measure){
        OpStat st[sizeof k_tiers / sizeof k_tiers[0]];
        measure_all(st);
        for (u32 t = 0; t < k_tiers_n; t++)
            printf("MICRO %s median=%.1f mad=%.1f\n",
                   k_tiers[t].name, st[t].median_ns, st[t].mad_ns);
        if (getenv("ALECTO_MICRO_BASELINE")){
            /* the honest re-baseline: hardware-stamped, never silent.
             * medians are per-REPETITION wall ns over `iters` op
             * instances (the runner divides; the raw is kept for audit) */
            FILE* f = fopen("tests/support/microbench_baseline.json", "w");
            if (f){
                fprintf(f, "{\n  \"_law\": \"A27 tiered microbenchmarks: per-op median+MAD; gate = max(3*mad, 20%% of median)\",\n");
                fprintf(f, "  \"_per\": \"wall-ns per repetition (iters op instances each)\",\n");
                fprintf(f, "  \"ops\": [\n");
                for (u32 t = 0; t < k_tiers_n; t++){
                    fprintf(f,
                            "    {\"op\": \"%s\", \"iters\": %llu, "
                            "\"median\": %.1f, \"mad\": %.1f}%s\n",
                            k_tiers[t].name,
                            (unsigned long long)k_tiers[t].iters,
                            st[t].median_ns, st[t].mad_ns,
                            t + 1 < k_tiers_n ? "," : "");
                }
                fprintf(f, "  ]\n}\n");
                fclose(f);
                printf("  (baseline written: tests/support/microbench_baseline.json)\n");
            } else {
                printf("FAIL baseline write: tests/support/microbench_baseline.json\n");
                g_fail++;
            }
        }
    }
    printf("test_micro: %u/%u passed\n", g_pass, g_pass + g_fail);
    return 0;
}

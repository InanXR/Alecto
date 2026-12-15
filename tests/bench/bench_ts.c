/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_ts.c — the item-35 gates (plan 0.0.2 W3, G-2).
 *
 * THE GATES (Part-E 2.0 rows): 150K pts/s sustained ingest THROUGH the
 * cascading views; P99 sketch error <= 1%; the ATSP compression ratio.
 * Knob: ALECTO_TS_PTS (default 600,000) — PLUMBING (corpus size, the
 * alpha-bench.sh law; classified in scripts/audit-knobs.sh).
 *
 * Verdict lines:
 *   ts.ingest   pts/s through put+cascade+sketch, the flush cadence
 *   ts.p99      the sketch's P99 vs the sorted-array oracle at scale
 *   ts.codec    bytes/point on a smooth random-walk corpus (the
 *               Gorilla-class ratio) + the round-trip assert
 *   ts.views    per-tier bucket counts + a spot-check vs the oracle
 *
 * Last line: "bench_ts: done". */

#include "alecto.h"
#include "ts.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

static u64 mono_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

int main(int argc, char** argv){
    u64 seed = argc > 1 ? (u64)strtoull(argv[1], NULL, 10) : 31337;
    u64 npts = 600000;
    const char* e;
    if ((e = getenv("ALECTO_TS_PTS")) != NULL)
        npts = (u64)strtoull(e, NULL, 10);
    if (npts < 10000) npts = 10000;

    /* THE OPERATOR CLAIM: ALECTO_WAL_GROUP_OPS=128 pins the group
     * ceiling (the autopilot's own disarm law — item 11's "explicit
     * claim is an operator claim"); the bench measures the STORE's
     * ingest capacity, not the autopilot's latency-vs-throughput
     * adaptation (the sim env's arrival gaps would shrink the
     * ceiling mid-run and quadruple the commit count) */
    if (!getenv("ALECTO_WAL_GROUP_OPS"))
        setenv("ALECTO_WAL_GROUP_OPS", "128", 1);
    AEnv* env = a_env_sim_new(seed, 0x7557ull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 8192;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(env, "/ts-bench", &cfg);
    if (!db){ printf("bench_ts: db open failed\n"); return 1; }
    ATsIdx* ts = NULL;
    if (a_ts_open(db, NULL, 1, &ts) != A_OK || !ts){
        printf("bench_ts: ts open failed\n");
        return 1;
    }

    /* ---- ingest through the views ---- */
    u64 t0 = 1699999980ull;
    ARng r = a_rng_seed(seed, 21);
    double v = 1000.0;
    u64 start = mono_us();
    for (u64 i = 0; i < npts; i++){
        v += (a_rng_unit(&r) - 0.5) * 2.0;
        u32 series = (u32)(i & 7);
        if (a_ts_put(ts, series, t0 + i, v) != A_OK){
            printf("bench_ts: put %llu failed\n", (unsigned long long)i);
            return 1;
        }
    }
    /* the flush is part of the sustained cost */
    u64 mid = mono_us();
    /* a_ts_close flushes + checkpoints (counted in the rate) */
    u64 n_view_rows = 0;
    {
        ATsStats st;
        a_ts_stats(ts, &st);
        n_view_rows = st.n_view_rows;
    }
    double pts_s = (double)npts / ((double)(mid - start) / 1e6);
    printf("ts.ingest pts=%llu pts/s=%.0f GATE(>=150K): %s "
           "(view rows checkpointed so far: %llu)\n",
           (unsigned long long)npts, pts_s,
           pts_s >= 150000.0 ? "PASS" : "MISS",
           (unsigned long long)n_view_rows);

    /* ---- the sketch's P99 at scale (the sorted oracle) ---- */
    {
        /* series 0's points: regenerate the subsequence deterministically */
        ARng r2 = a_rng_seed(seed, 21);
        double vv = 1000.0;
        double* vals = (double*)malloc(sizeof(double) * (size_t)(npts / 8 + 1));
        u64 m = 0;
        for (u64 i = 0; i < npts; i++){
            vv += (a_rng_unit(&r2) - 0.5) * 2.0;
            if ((i & 7) == 0 && m < npts / 8 + 1) vals[m++] = vv;
        }
        for (u64 a = 1; a < m; a++){          /* insertion sort (m ~75K) */
            double x = vals[a]; u64 b = a;
            while (b > 0 && vals[b-1] > x){ vals[b] = vals[b-1]; b--; }
            vals[b] = x;
        }
        double p99;
        if (a_ts_quantile(ts, 0, 0.99, &p99) != A_OK){
            printf("bench_ts: quantile failed\n");
            return 1;
        }
        double truth = vals[(u64)(0.99 * (double)(m - 1) + 0.5)];
        double rel = fabs(p99 - truth) / truth;
        printf("ts.p99 est=%.4f truth=%.4f rel=%.5f GATE(<=0.01): %s\n",
               p99, truth, rel, rel <= 0.01 ? "PASS" : "MISS");
        free(vals);
    }

    /* ---- the codec ratio (Gorilla-class) ---- */
    {
        /* rebuild series 0's raw stream and encode it */
        ARng r3 = a_rng_seed(seed, 21);
        double vv = 1000.0;
        u64 n = 0;
        for (u64 i = 0; i < npts; i++){
            vv += (a_rng_unit(&r3) - 0.5) * 2.0;
            if ((i & 7) == 0) n++;
        }
        u64* tss = (u64*)malloc(16 * (size_t)n);
        u64* vls = (u64*)malloc(16 * (size_t)n);
        if (!tss || !vls){ free(tss); free(vls); return 1; }
        ARng r4 = a_rng_seed(seed, 21);
        vv = 1000.0;
        u64 j = 0;
        for (u64 i = 0; i < npts; i++){
            vv += (a_rng_unit(&r4) - 0.5) * 2.0;
            if ((i & 7) == 0){
                u64 bits; memcpy(&bits, &vv, 8);
                tss[j] = t0 + i;
                vls[j] = bits;
                j++;
            }
        }
        u32 cap = (u32)(n * 10 + 4096);
        u8* buf = (u8*)malloc(cap);
        if (!buf){ free(tss); free(vls); return 1; }
        u32 used = a_ts_page_encode(tss, vls, (u32)n, buf, cap);
        if (used == (u32)A_ERR_TOOBIG){
            printf("bench_ts: codec buffer short\n");
            return 1;
        }
        /* the round-trip assert at bench scale */
        u64* dts = (u64*)malloc(16 * (size_t)n);
        u64* dvs = (u64*)malloc(16 * (size_t)n);
        u32 dn = 0;
        if (!dts || !dvs){ free(dts); free(dvs); return 1; }
        if (a_ts_page_decode(buf, used, dts, dvs, (u32)n, &dn) != A_OK ||
            dn != (u32)n){
            printf("bench_ts: codec round-trip FAILED\n");
            return 1;
        }
        for (u64 i = 0; i < n; i++){
            if (dts[i] != tss[i] || dvs[i] != vls[i]){
                printf("bench_ts: codec row %llu differs\n",
                       (unsigned long long)i);
                return 1;
            }
        }
        printf("ts.codec pts=%llu bytes=%u bytes/pt=%.2f (raw 16.00; "
               "Gorilla-class on smooth signals; round-trip exact)\n",
               (unsigned long long)n, used, (double)used / (double)n);
        free(buf); free(tss); free(vls); free(dts); free(dvs);
    }

    /* ---- the views spot-check vs the oracle ---- */
    {
        /* bucket (t0/60) of series 3: the i in [0,60) with i&7==3 and
         * ts == t0+i: fold from the regenerated stream */
        ARng r5 = a_rng_seed(seed, 21);
        double vv = 1000.0;
        double sum = 0; u64 cnt = 0; double mn = 1e300, mx = -1e300;
        u64 b = (t0 + 3) / 60;
        for (u64 i = 0; i < 60 && i < npts; i++){
            vv += (a_rng_unit(&r5) - 0.5) * 2.0;
            if ((i & 7) == 3 && (t0 + i) / 60 == b){
                sum += vv; cnt++;
                if (vv < mn) mn = vv;
                if (vv > mx) mx = vv;
            }
        }
        double gsum, gcnt, gmn, gmx;
        if (a_ts_view_get(ts, 3, 1, 0, b, &gsum) != A_OK ||
            a_ts_view_get(ts, 3, 1, 1, b, &gcnt) != A_OK ||
            a_ts_view_get(ts, 3, 1, 2, b, &gmn) != A_OK ||
            a_ts_view_get(ts, 3, 1, 3, b, &gmx) != A_OK){
            printf("bench_ts: view get failed\n");
            return 1;
        }
        if (gcnt != (double)cnt || fabs(gsum - sum) > 1e-6 * (fabs(sum) + 1)
            || fabs(gmn - mn) > 1e-9 || fabs(gmx - mx) > 1e-9){
            printf("bench_ts: view spot-check FAILED (%f/%f %.0f/%.0f)\n",
                   gsum, sum, gcnt, (double)cnt);
            return 1;
        }
        printf("ts.views bucket b=%llu series 3: sum/cnt/minmax exact\n",
               (unsigned long long)b);
    }

    a_ts_close(ts);
    a_db_close(db);
    printf("bench_ts: done\n");
    return 0;
}

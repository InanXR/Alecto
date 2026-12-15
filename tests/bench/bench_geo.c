/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_geo.c — the item-34 gates at 1M points (plan 0.0.2 W3, G-2).
 *
 * THE GATES (Part-E 2.0 rows): 1M points loaded; kNN >= 100K pts/s;
 * rect query < 5ms. Corpsus/knobs: ALECTO_GEO_PTS (default 1,000,000)
 * sizes the point corpus; ALECTO_GEO_Q (default 1,000) sizes the query
 * loops. PLUMBING knobs (corpus sizing, the alpha-bench.sh pattern) —
 * classified in scripts/audit-knobs.sh.
 *
 * Functional checks are ASSERTED; timings are REPORTED with a GATE:
 * verdict line each (the machine's number is the deliverable; a hard
 * threshold would make the binary fail on slower iron rather than
 * measure — the bench_reads law). Verdict lines:
 *   geo.load       puts/s + total ms
 *   geo.knn        queries/s, pts/s (= k x queries/s), candidates
 *   geo.rect       per-query us (avg/p99) for the Europe box, a
 *                  whole-world rect, and the dateline-spanning rect
 *   geo.exact      the brute-force oracle equivalence spot-check
 *
 * Last line: "bench_geo: done". */

#include "alecto.h"
#include "geo.h"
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

typedef struct Pt { double lon, lat; u64 row; } Pt;

static int rows_cb(void* ctx, u64 row, u64 d64){
    (void)row; (void)d64;
    u64* n = (u64*)ctx;
    (*n)++;
    return 0;
}

static double hav(double lon0, double lat0, double lon1, double lat1){
    double p0 = lat0 * (M_PI / 180.0), p1 = lat1 * (M_PI / 180.0);
    double dp = (lat1 - lat0) * (M_PI / 180.0);
    double dl = (lon1 - lon0) * (M_PI / 180.0);
    double h = sin(dp/2)*sin(dp/2) + cos(p0)*cos(p1)*sin(dl/2)*sin(dl/2);
    if (h > 1.0) h = 1.0;
    return 2.0 * 6371008.8 * asin(sqrt(h));
}

int main(int argc, char** argv){
    u64 seed = argc > 1 ? (u64)strtoull(argv[1], NULL, 10) : 31337;
    u64 npts = 1000000;
    u64 nq   = 1000;
    const char* e;
    if ((e = getenv("ALECTO_GEO_PTS")) != NULL) npts = (u64)strtoull(e, NULL, 10);
    if ((e = getenv("ALECTO_GEO_Q"))   != NULL) nq   = (u64)strtoull(e, NULL, 10);
    if (npts < 1000) npts = 1000;
    if (nq < 10) nq = 10;

    /* THE OPERATOR CLAIM (the autopilot's own disarm law): pin the
     * group ceiling at 128 — the load gate measures the store, not
     * the autopilot's mid-run ceiling shrink */
    if (!getenv("ALECTO_WAL_GROUP_OPS"))
        setenv("ALECTO_WAL_GROUP_OPS", "128", 1);
    AEnv* env = a_env_sim_new(seed, 0x6E11ull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 40000;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(env, "/geo-bench", &cfg);
    if (!db){ printf("bench_geo: db open failed\n"); return 1; }
    AGeoIdx* geo = NULL;
    if (a_geo_open(db, NULL, 7, &geo) != A_OK || !geo){
        printf("bench_geo: geo open failed\n");
        return 1;
    }

    /* ---- load (1M points, deterministic corpus) ---- */
    Pt* pts = (Pt*)malloc(sizeof(Pt) * (size_t)npts);
    if (!pts){ printf("bench_geo: oom corpus\n"); return 1; }
    ARng r = a_rng_seed(seed, 42);
    u64 t0 = mono_us();
    for (u64 i = 0; i < npts; i++){
        pts[i].lon = a_rng_unit(&r) * 360.0 - 180.0;
        pts[i].lat = a_rng_unit(&r) * 180.0 - 90.0;
        pts[i].row = i + 1;
        if (a_geo_put(geo, pts[i].lon, pts[i].lat, pts[i].row) != A_OK){
            printf("bench_geo: put %llu failed\n", (unsigned long long)i);
            return 1;
        }
    }
    u64 t1 = mono_us();
    u64 load_us = t1 - t0;
    if (a_geo_count(geo) != npts){
        printf("bench_geo: count mismatch\n");
        return 1;
    }
    printf("geo.load pts=%llu puts/s=%.0f total_ms=%.0f\n",
           (unsigned long long)npts,
           (double)npts / ((double)load_us / 1e6),
           (double)load_us / 1e3);

    /* ---- kNN gate ---- */
    const u32 K = 100;
    AGeoHit* hits = (AGeoHit*)malloc(sizeof(AGeoHit) * K);
    if (!hits){ printf("bench_geo: oom hits\n"); return 1; }
    ARng rq = a_rng_seed(seed ^ 0x5A5Aull, 7);
    double* qlon = (double*)malloc(sizeof(double) * (size_t)nq);
    double* qlat = (double*)malloc(sizeof(double) * (size_t)nq);
    for (u64 i = 0; i < nq; i++){
        qlon[i] = a_rng_unit(&rq) * 340.0 - 170.0;
        qlat[i] = a_rng_unit(&rq) * 160.0 - 80.0;
    }
    t0 = mono_us();
    u64 found = 0;
    for (u64 i = 0; i < nq; i++){
        int got = a_geo_knn(geo, qlon[i], qlat[i], K, hits, K);
        if (got != (int)K){
            printf("bench_geo: knn short (%d at q%llu)\n", got,
                   (unsigned long long)i);
            return 1;
        }
        found += (u64)got;
    }
    t1 = mono_us();
    double qps = (double)nq / ((double)(t1 - t0) / 1e6);
    double pps = qps * (double)K;
    printf("geo.knn k=%u queries=%llu q/s=%.0f pts/s=%.0f "
           "GATE(>=100K pts/s): %s\n",
           K, (unsigned long long)nq, qps, pps,
           pps >= 100000.0 ? "PASS" : "MISS");

    /* exactness spot-check: 3 queries vs the in-memory oracle */
    for (u32 qi = 0; qi < 3; qi++){
        double lon = qlon[qi], lat = qlat[qi];
        int got = a_geo_knn(geo, lon, lat, K, hits, K);
        /* oracle over the corpus (insertion sort of the first K) */
        double d[128]; u64 rows[128]; u32 n = 0;
        for (u64 i = 0; i < npts; i++){
            double dv = hav(lon, lat, pts[i].lon, pts[i].lat);
            if (n < K){
                u32 j = n++;
                while (j > 0 && d[j-1] > dv){ d[j] = d[j-1]; rows[j] = rows[j-1]; j--; }
                d[j] = dv; rows[j] = pts[i].row;
            } else if (dv < d[K-1]){
                u32 j = K - 1;
                while (j > 0 && d[j-1] > dv){ d[j] = d[j-1]; rows[j] = rows[j-1]; j--; }
                d[j] = dv; rows[j] = pts[i].row;
            }
        }
        int ok = (got == (int)K);
        for (int i = 0; ok && i < got; i++){
            /* tolerance: the store ranks the lattice-quantized point
             * (half-pitch ~5mm/axis); the oracle the original double */
            if (fabs(hits[i].dist_m - d[i]) > 0.05) ok = 0;
            if (hits[i].row_id != rows[i]) ok = 0;
        }
        if (!ok){
            printf("bench_geo: knn oracle mismatch at q%u\n", qi);
            return 1;
        }
    }
    printf("geo.exact knn-vs-oracle: 3/3 exact\n");

    /* ---- rect gates ---- */
    /* the per-shape query counts: the <5ms gate is a NORMAL rect's
     * number (the Europe box); the world/dateline shapes emit the whole
     * corpus per query, so they run a 20-query sanity loop (rows =
     * correctness evidence, time = the honest big-number) */
    static const double R[][5] = {
        { -10.0, 35.0, 40.0, 70.0, 0 },    /* Europe — the gate shape */
        { -180.0, -90.0, 180.0, 90.0, 1 },/* the world */
        { 170.0, 20.0, -170.0, 40.0, 2 },  /* the dateline rect */
    };
    for (u32 t = 0; t < 3; t++){
        u64 nqr = (t == 0) ? nq : 20;
        u64* us = (u64*)malloc(sizeof(u64) * (size_t)nqr);
        u64 nrows = 0;
        for (u64 i = 0; i < nqr; i++){
            u64 n0 = 0;
            u64 a = mono_us();
            if (a_geo_rect(geo, R[t][0], R[t][1], R[t][2], R[t][3],
                           rows_cb, &n0) != A_OK){
                printf("bench_geo: rect rc\n");
                return 1;
            }
            us[i] = mono_us() - a;
            if (i == 0) nrows = n0;
        }
        /* avg + p99 */
        u64 sum = 0;
        for (u64 i = 0; i < nqr; i++) sum += us[i];
        for (u64 i = 1; i < nqr; i++){
            u64 k = us[i]; u64 j = i;
            while (j > 0 && us[j-1] > k){ us[j] = us[j-1]; j--; }
            us[j] = k;
        }
        u64 p99 = us[(nqr * 99) / 100];
        double avg_us = (double)sum / (double)nqr;
        /* only shape 0 (the Europe box) carries the gate verdict — the
         * world rect EMITS the whole corpus (10ns/row through the
         * callback: an emission-bound number, not a filter number),
         * and the dateline shape is the correctness leg */
        if (t == 0)
            printf("geo.rect[%u] rows=%llu avg_us=%.1f p99_us=%llu "
                   "GATE(<5000us): %s\n",
                   t, (unsigned long long)nrows, avg_us,
                   (unsigned long long)p99,
                   (p99 < 5000) ? "PASS" : "MISS");
        else
            printf("geo.rect[%u] rows=%llu avg_us=%.1f p99_us=%llu "
                   "(emission-bound, informational)\n",
                   t, (unsigned long long)nrows, avg_us,
                   (unsigned long long)p99);
        free(us);
    }

    free(hits);
    free(qlon); free(qlat);
    free(pts);
    a_geo_close(geo);
    a_db_close(db);
    printf("bench_geo: done\n");
    return 0;
}

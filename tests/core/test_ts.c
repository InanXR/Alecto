/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_ts.c — the item-35 + A21 battery (plan 0.0.2 W3, agent G-2).
 *
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. the ATSP page codec: round-trips on five corpora (constant,
 *      random walk, 1Hz grid, irregular ts, zeros), the frozen-format
 *      law (foreign magic/version refuse loudly)
 *   2. ingest + the cascade vs the brute-force oracle: sum/count/
 *      min/max per bucket at 1m/1h/1d, across series
 *   3. THE A21 GATE: late data — out-of-order inserts, samples for
 *      closed buckets — converge to the full-recompute oracle
 *   4. the sketch: P50/P99/P999 vs the sorted-array oracle
 *   5. gapfill/locf: carried observations, the has=0 pre-first run
 *   6. retention/tick: expired raws swept, views outliving raws
 *   7. recovery: close + reopen, the watershed law (counts + views)
 *   8. the plan-node registry: P_SCAN_TS through a_exec_run, kid
 *      composition, EXPLAIN/ANALYZE shapes, loud errors
 *
 * Last line printed is "test_ts: N/N passed"; exit 0 iff all passed. */

#include "alecto.h"
#include "ts.h"
#include "plan.h"
#include "exec.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

extern int a_plan_explain_analyze(ADb*, const APlan*, u64, char*, u32);

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

#define CHECK(cond, ...) do{ \
    g_pass++; \
    if (!(cond)){ \
        g_fail++; \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#define SEC(name) do{ printf("ok  %s\n", name); return 0; } while (0)

static ADb* g_db;
static ATsIdx* g_ts;

/* f64 -> bits (the codec corpora) */
static u64 f2u_dummy(double d){ u64 u; memcpy(&u, &d, 8); return u; }

static void harness_open(void){
    AEnv* env = a_env_sim_new(g_seed, 0x7557ull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    g_db = a_db_open(env, "/ts-test", &cfg);
}

/* ---------------- 1. the page codec ---------------- */

static int t_codec(void){
    ARng r = a_rng_seed(g_seed, 11);
    for (u32 corpus = 0; corpus < 5; corpus++){
        u64 ts[600], vals[600];
        u32 n = 600;
        double v = 100.0;
        for (u32 i = 0; i < n; i++){
            switch (corpus){
            case 0: ts[i] = 1000 + i; vals[i] = 5; break;
            case 1: ts[i] = 1000 + i;
                    v += (a_rng_unit(&r) - 0.5) * 0.3;
                    vals[i] = f2u_dummy(v); break;
            case 2: ts[i] = 1700000000ull + i; vals[i] = i % 7; break;
            case 3: ts[i] = (i == 0) ? 50 : ts[i-1] + (a_rng_below32(&r, 30) + 1);
                    vals[i] = corpus; break;
            default: ts[i] = 1000 + i; vals[i] = (i % 3) ? 0 : (u64)i; break;
            }
        }
        u8 buf[16384];
        u32 used = a_ts_page_encode(ts, vals, n, buf, sizeof buf);
        CHECK(used != (u32)A_ERR_TOOBIG, "corpus %u encode", corpus);
        if (used == (u32)A_ERR_TOOBIG) continue;
        u64 dts[600]; u64 dvals[600]; u32 dn = 0;
        int rc = a_ts_page_decode(buf, used, dts, dvals, 600, &dn);
        CHECK(rc == A_OK && dn == n, "corpus %u decode rc=%d n=%u/%u",
              corpus, rc, dn, n);
        u32 bad = 0;
        for (u32 i = 0; i < n && rc == A_OK; i++){
            if (dts[i] != ts[i] || dvals[i] != vals[i]){
                if (!bad)
                    CHECK(0, "corpus %u row %u: ts %llu/%llu v %llu/%llu",
                          corpus, i,
                          (unsigned long long)dts[i],
                          (unsigned long long)ts[i],
                          (unsigned long long)dvals[i],
                          (unsigned long long)vals[i]);
                bad++;
            }
        }
        CHECK(bad == 0, "corpus %u: %u bad rows", corpus, bad);
    }
    /* the frozen-format law: foreign magic refuses LOUDLY */
    {
        u8 bad[64];
        memset(bad, 0xEE, sizeof bad);
        u64 ts[4], vals[4];
        u32 dn;
        CHECK(a_ts_page_decode(bad, sizeof bad, ts, vals, 4, &dn)
              == A_ERR_CORRUPT, "foreign magic loud");
        u8 good[64];
        u64 gts[2] = { 1, 2 }, gvals[2] = { 0, 0 };
        u32 used = a_ts_page_encode(gts, gvals, 2, good, sizeof good);
        CHECK(used != (u32)A_ERR_TOOBIG && used >= 6, "tiny encode");
        good[4] = 99;                   /* version byte */
        CHECK(a_ts_page_decode(good, used, ts, vals, 4, &dn)
              == A_ERR_CORRUPT, "foreign version loud");
    }
    SEC("ATSP codec: 5 corpora round-trip + format law");
}

/* ---------------- 2+3. the cascade vs oracle (+ late data) ---- */

typedef struct Pt { u32 series; u64 ts; double v; } Pt;

static int t_cascade(void){
    harness_open();
    CHECK(g_db != NULL, "db open");
    CHECK(a_ts_open(g_db, NULL, 3, &g_ts) == A_OK, "ts open");
    CHECK(g_ts != NULL, "handle");

    ARng r = a_rng_seed(g_seed, 12);
    static Pt pts[5000];
    u32 n = 5000;
    u64 base = 1700000000ull;
    /* UNIQUE timestamps (shuffled): (series, ts) is the row key —
     * duplicates would overwrite (the overwrite law) and the oracle
     * would double-count */
    u64 pool[15000];
    for (u32 i = 0; i < 3 * n; i++) pool[i] = base + (u64)i;
    for (u32 i = 3 * n - 1; i > 0; i--){
        u32 j = a_rng_below32(&r, i + 1);
        u64 t = pool[i]; pool[i] = pool[j]; pool[j] = t;
    }
    for (u32 i = 0; i < n; i++){
        pts[i].series = a_rng_below32(&r, 3);
        pts[i].ts = pool[i];
        pts[i].v = (double)a_rng_unit(&r) * 100.0;
    }
    /* THE A21 SPICE: 10% of the points arrive LATE (out of order) —
     * feed 90%, then a late tail pointing BACKWARD in time */
    for (u32 i = 0; i < n * 9 / 10; i++)
        CHECK(a_ts_put(g_ts, pts[i].series, pts[i].ts, pts[i].v) == A_OK,
              "put %u", i);
    for (u32 i = n * 9 / 10; i < n; i++)
        CHECK(a_ts_put(g_ts, pts[i].series, pts[i].ts, pts[i].v) == A_OK,
              "late put %u", i);

    CHECK(a_ts_count(g_ts) == n, "count %llu want %u",
          (unsigned long long)a_ts_count(g_ts), n);

    /* the brute-force oracle per tier */
    for (u32 tier = 1; tier < A_TS_LEVELS; tier++){
        u32 secs = A_TS_TIER_SECS[tier];
        /* fold the oracle: bucket -> (sum, count, min, max) per series */
        for (u32 s = 0; s < 3; s++){
            /* walk this series' points in ts order, folding per bucket:
             * the point set is unordered, so collect+sort */
            u64 keys[5000]; double vs[5000];
            u32 m = 0;
            for (u32 i = 0; i < n; i++){
                if (pts[i].series != s) continue;
                keys[m] = pts[i].ts; vs[m] = pts[i].v; m++;
            }
            for (u32 a = 1; a < m; a++){       /* sort by ts */
                u64 k = keys[a]; double v = vs[a]; u32 b = a;
                while (b > 0 && keys[b-1] > k){ keys[b]=keys[b-1]; vs[b]=vs[b-1]; b--; }
                keys[b] = k; vs[b] = v;
            }
            /* fold consecutive same-bucket runs and compare each */
            u32 i = 0;
            while (i < m){
                u64 b = keys[i] / secs;
                double sum = 0, mn = vs[i], mx = vs[i];
                u64 cnt = 0;
                while (i < m && keys[i] / secs == b){
                    sum += vs[i];
                    if (vs[i] < mn) mn = vs[i];
                    if (vs[i] > mx) mx = vs[i];
                    cnt++;
                    i++;
                }
                double gsum, gcnt, gmn, gmx;
                CHECK(a_ts_view_get(g_ts, s, tier, 0, b, &gsum) == A_OK,
                      "t%u s%u b%llu sum row", tier, s,
                      (unsigned long long)b);
                CHECK(a_ts_view_get(g_ts, s, tier, 1, b, &gcnt) == A_OK,
                      "t%u s%u b%llu cnt row", tier, s,
                      (unsigned long long)b);
                CHECK(a_ts_view_get(g_ts, s, tier, 2, b, &gmn) == A_OK,
                      "t%u s%u b%llu mn row", tier, s,
                      (unsigned long long)b);
                CHECK(a_ts_view_get(g_ts, s, tier, 3, b, &gmx) == A_OK,
                      "t%u s%u b%llu mx row", tier, s,
                      (unsigned long long)b);
                CHECK(fabs(gsum - sum) < 1e-6 * (fabs(sum) + 1.0),
                      "t%u s%u b%llu sum %.6f vs %.6f", tier, s,
                      (unsigned long long)b, gsum, sum);
                CHECK(gcnt == (double)cnt,
                      "t%u s%u b%llu cnt %.0f vs %llu", tier, s,
                      (unsigned long long)b, gcnt,
                      (unsigned long long)cnt);
                CHECK(fabs(gmn - mn) < 1e-9 && fabs(gmx - mx) < 1e-9,
                      "t%u s%u b%llu minmax", tier, s,
                      (unsigned long long)b);
            }
        }
    }
    SEC("cascade vs oracle: 3 tiers x 3 series, late data converged");
}

/* ---------------- 4. the sketch ---------------- */

static int t_sketch(void){
    ARng r = a_rng_seed(g_seed, 13);
    u32 n = 20000;
    double* v = (double*)malloc(sizeof(double) * n);
    CHECK(v != NULL, "oom");
    /* a lognormal-ish positive corpus (the sketch's home turf) */
    for (u32 i = 0; i < n; i++)
        v[i] = exp(a_rng_unit(&r) * 6.0) * 10.0;
    for (u32 i = 1; i < n; i++){              /* sort for the oracle */
        double x = v[i]; u32 j = i;
        while (j > 0 && v[j-1] > x){ v[j] = v[j-1]; j--; }
        v[j] = x;
    }
    harness_open();
    CHECK(a_ts_open(g_db, NULL, 4, &g_ts) == A_OK, "ts open");
    for (u32 i = 0; i < n; i++){
        u64 ts = (u64)i;
        /* interleave series 0 (the corpus) and series 1 (noise) */
        CHECK(a_ts_put(g_ts, 0, ts, v[i]) == A_OK, "put %u", i);
        if (i % 3 == 0)
            CHECK(a_ts_put(g_ts, 1, ts, 1.0) == A_OK, "noise put");
    }
    static const double QS[] = { 0.5, 0.99, 0.999 };
    for (u32 qi = 0; qi < 3; qi++){
        double q = QS[qi];
        double est;
        CHECK(a_ts_quantile(g_ts, 0, q, &est) == A_OK, "quantile q=%f", q);
        u64 rank = (u64)(q * (double)(n - 1) + 0.5);
        double truth = v[rank];
        double rel = fabs(est - truth) / truth;
        CHECK(rel <= 0.01, "q=%.3f est=%.4f truth=%.4f rel=%.5f",
              q, est, truth, rel);
    }
    /* P99 is THE GATE: re-check it explicitly */
    double p99;
    CHECK(a_ts_quantile(g_ts, 0, 0.99, &p99) == A_OK, "p99");
    CHECK(fabs(p99 - v[(u64)(0.99 * (n - 1) + 0.5)]) /
          v[(u64)(0.99 * (n - 1) + 0.5)] <= 0.01,
          "THE P99 GATE <= 1%%");
    /* edge quantiles + missing series */
    double out;
    CHECK(a_ts_quantile(g_ts, 200, 0.5, &out) == A_ERR_NOTFOUND,
          "empty series NOTFOUND");
    CHECK(a_ts_quantile(g_ts, 0, 1.5, &out) == A_ERR_RANGE, "q>1 loud");
    free(v);
    SEC("DDSketch: P50/P99/P999 vs sorted oracle, P99 <= 1%");
}

/* ---------------- 5. gapfill/locf ---------------- */

typedef struct GapRow { u64 b; int has; double v; } GapRow;
static GapRow g_gap[256];
static u32 g_ngap;
static int gap_cb(void* ctx, u64 b, int has, double sum, double cnt,
                   double mn, double mx){
    (void)ctx; (void)sum; (void)cnt; (void)mn;
    if (g_ngap < 256){
        g_gap[g_ngap].b = b;
        g_gap[g_ngap].has = has;
        g_gap[g_ngap].v = mx;
        g_ngap++;
    }
    return 0;
}

static int t_gapfill(void){
    /* series 2 in the sketch's store: two live 1m buckets with a hole
     * between them. NOTE the minute arithmetic: t0 must be
     * minute-ALIGNED or the buckets split where the remainder falls */
    u64 t0 = 1699999980ull;               /* 28333333 x 60: aligned */
    CHECK(a_ts_put(g_ts, 2, t0, 10.0) == A_OK, "gp put 1");
    CHECK(a_ts_put(g_ts, 2, t0 + 30, 20.0) == A_OK, "gp put 2");
    CHECK(a_ts_put(g_ts, 2, t0 + 400, 30.0) == A_OK, "gp put 3");
    u64 b0 = a_ts_time_bucket(t0, 1);
    u64 b2 = a_ts_time_bucket(t0 + 400, 1);
    g_ngap = 0;
    CHECK(a_ts_gapfill(g_ts, 2, 1, b0 - 2, b2 + 1, gap_cb, NULL) == A_OK,
          "gapfill rc");
    CHECK(g_ngap == (b2 + 1) - (b0 - 2) + 1, "gap rows %u want %llu",
          g_ngap, (unsigned long long)((b2 + 1) - (b0 - 2) + 1));
    /* locf semantics: before the first observation has=0; after each
     * observation the value carries */
    CHECK(g_gap[0].has == 0 && g_gap[1].has == 0, "pre-first has=0");
    CHECK(g_gap[2].has == 1 && g_gap[2].v == 20.0,
          "first bucket has the max (20.0) got %.1f", g_gap[2].v);
    u32 holes = 0;
    for (u32 i = 3; i + 2 < g_ngap; i++){
        if (!g_gap[i].has) holes++;
        CHECK(g_gap[i].v == 20.0, "locf carries 20.0 at row %u", i);
    }
    CHECK(holes == 5, "five hole buckets between the live ones (%u)",
          holes);
    CHECK(g_gap[g_ngap - 2].has == 1 && g_gap[g_ngap - 2].v == 30.0,
          "the last live bucket's value");
    CHECK(g_gap[g_ngap - 1].has == 0 && g_gap[g_ngap - 1].v == 30.0,
          "locf carries past the last observation");
    SEC("gapfill/locf: carried observations, pre-first has=0");
}

/* ---------------- 6. retention / tick ---------------- */

static int t_retention(void){
    harness_open();
    CHECK(a_ts_open(g_db, NULL, 5, &g_ts) == A_OK, "ts open");
    /* 1 hour of 1s samples, all in series 0 */
    u64 t0 = 1699999980ull;              /* minute-aligned */
    for (u64 i = 0; i < 3600; i++)
        CHECK(a_ts_put(g_ts, 0, t0 + i, (double)(i % 60)) == A_OK,
              "put %llu", (unsigned long long)i);
    CHECK(a_ts_count(g_ts) == 3600, "count 3600");
    /* raw retention 1800s (half the window); 1m view keeps everything */
    u64 ret[A_TS_LEVELS] = { 1800, 0, 0, 0 };
    CHECK(a_ts_retention(g_ts, ret) == A_OK, "retention set");
    u64 now = t0 + 3600;
    u64 swept = a_ts_tick(g_ts, now);
    CHECK(swept == 1800, "swept %llu want 1800",
          (unsigned long long)swept);
    CHECK(a_ts_count(g_ts) == 1800, "post-sweep count %llu",
          (unsigned long long)a_ts_count(g_ts));
    /* the views SURVIVE the raw sweep (they outlive their input) */
    double sum;
    u64 first_bucket = t0 / 60;
    CHECK(a_ts_view_get(g_ts, 0, 1, 0, first_bucket, &sum) == A_OK,
          "swept bucket's view row lives");
    /* bucket values 0..59 -> sum 1770, count 60 */
    CHECK(fabs(sum - 1770.0) < 1e-9, "swept view sum %.1f", sum);
    SEC("retention/tick: raws swept, views outlive");
}

/* ---------------- 7. recovery ---------------- */

typedef struct SnapRow { u64 b; double sum, cnt, mn, mx; } SnapRow;
static SnapRow g_snap[2048];
static SnapRow g_snapA[2048];
static u32 g_nsnap, g_nsnap_after;
static int snap_cb(void* ctx, u64 b, double sum, double cnt,
                   double mn, double mx){
    (void)ctx;
    if (g_nsnap < 2048){
        g_snap[g_nsnap].b = b;
        g_snap[g_nsnap].sum = sum;
        g_snap[g_nsnap].cnt = cnt;
        g_snap[g_nsnap].mn = mn;
        g_snap[g_nsnap].mx = mx;
        g_nsnap++;
    }
    return 0;
}
static int snap_after_cb(void* ctx, u64 b, double sum, double cnt,
                         double mn, double mx){
    (void)ctx;
    if (g_nsnap_after < 2048){
        g_snapA[g_nsnap_after].b = b;
        g_snapA[g_nsnap_after].sum = sum;
        g_snapA[g_nsnap_after].cnt = cnt;
        g_snapA[g_nsnap_after].mn = mn;
        g_snapA[g_nsnap_after].mx = mx;
        g_nsnap_after++;
    }
    return 0;
}

static int t_recovery(void){
    harness_open();
    CHECK(a_ts_open(g_db, NULL, 6, &g_ts) == A_OK, "ts open");
    ARng r = a_rng_seed(g_seed, 14);
    u64 t0 = 1699999980ull;              /* minute-aligned */
    for (u32 i = 0; i < 2000; i++){
        u64 ts = t0 + (u64)i * 50;    /* unique: no overwrite ambiguity */
        double v = a_rng_unit(&r) * 50.0;
        CHECK(a_ts_put(g_ts, a_rng_below32(&r, 4), ts, v) == A_OK,
              "put %u", i);
    }
    /* snapshot series 0's 1m view BEFORE close */
    g_nsnap = 0;
    CHECK(a_ts_view_scan(g_ts, 0, 1, snap_cb, NULL) == A_OK, "snap scan");
    CHECK(g_nsnap > 0, "snapshot rows %u", g_nsnap);
    /* close + reopen: the watershed law (no TTL: everything recomputes
     * from raws) — counts and per-bucket views must be identical */
    a_ts_close(g_ts);
    g_ts = NULL;
    CHECK(a_ts_open(g_db, NULL, 6, &g_ts) == A_OK, "reopen");
    CHECK(a_ts_count(g_ts) == 2000, "recovered count %llu",
          (unsigned long long)a_ts_count(g_ts));
    g_nsnap_after = 0;
    CHECK(a_ts_view_scan(g_ts, 0, 1, snap_after_cb, NULL) == A_OK,
          "after scan");
    CHECK(g_nsnap_after == g_nsnap, "view row count %u vs %u",
          g_nsnap_after, g_nsnap);
    for (u32 i = 0; i < g_nsnap && i < g_nsnap_after; i++){
        CHECK(g_snapA[i].b == g_snap[i].b, "row %u bucket", i);
        CHECK(fabs(g_snapA[i].sum - g_snap[i].sum) <
              1e-6 * (fabs(g_snap[i].sum) + 1.0), "row %u sum", i);
        CHECK(g_snapA[i].cnt == g_snap[i].cnt, "row %u cnt", i);
        CHECK(fabs(g_snapA[i].mn - g_snap[i].mn) < 1e-9 &&
              fabs(g_snapA[i].mx - g_snap[i].mx) < 1e-9,
              "row %u minmax", i);
    }
    SEC("recovery: reopen, watershed recompute, views identical");
}

/* ---------------- 8. the registry ---------------- */

typedef struct ExecSink { u64 k[2048], v[2048]; u32 n; } ExecSink;
static int exec_sink(void* ctx, const AExecOut* batch){
    ExecSink* s = (ExecSink*)ctx;
    for (u32 i = 0; i < batch->n && s->n < 2048; i++){
        s->k[s->n] = batch->rows[i].key;
        s->v[s->n] = batch->rows[i].val;
        s->n++;
    }
    return 0;
}

static int t_registry(void){
    const APlanNodeOps* ops = a_plan_node_ops(P_SCAN_TS);
    CHECK(ops != NULL, "P_SCAN_TS registered");
    CHECK(ops->name && strcmp(ops->name, "P_SCAN_TS") == 0,
          "ops name '%s'", ops->name ? ops->name : "(null)");

    /* a kid: seeded P_SCAN_BTREE over a hand-picked band */
    extern u64 a_sql_band(u64);
    u64 band = a_sql_band(21);
    for (u64 k = 1; k <= 4; k++){
        AWalOp o;
        memset(&o, 0, sizeof o);
        o.op = AWAL_PUT;
        o.k = band | k;
        o.v = k;
        u64 tx;
        CHECK(a_db_commit(g_db, 1, &o, &tx) == A_OK, "seed %llu",
              (unsigned long long)k);
    }
    APlan* kid = (APlan*)calloc(1, sizeof(APlan));
    kid->kind = P_SCAN_BTREE;
    kid->table_id = 21;
    kid->lo = band | 1;
    kid->hi = band | 4;

    APlan* ts = (APlan*)calloc(1, sizeof(APlan));
    ts->kind = P_SCAN_TS;
    ts->table_id = 6;          /* the recovery section's store */
    ts->lo = 0;                /* series 0 */
    ts->hi = 1;                /* tier 1 (1m) */
    ts->kids[0] = kid;

    ExecSink s;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, ts, 0, exec_sink, &s) == A_OK, "exec run");
    CHECK(s.n >= 4, "rows %u (>= views + 4 kid)", s.n);
    u32 kid_rows = 0;
    for (u32 i = 0; i < s.n; i++)
        if (s.k[i] >= 1 && s.k[i] <= 4 && s.v[i] == s.k[i]) kid_rows++;
    CHECK(kid_rows == 4, "kid rows %u", kid_rows);

    char eb[512];
    CHECK(a_plan_explain(ts, eb, sizeof eb) == A_OK, "explain");
    CHECK(strncmp(eb, "P_SCAN_TS(table=6, series=0, tier=1)\n",
                  sizeof "P_SCAN_TS(table=6, series=0, tier=1)\n" - 1) == 0,
          "explain '%.40s'", eb);
    char ab[512];
    CHECK(a_plan_explain_analyze(g_db, ts, 0, ab, sizeof ab) == A_OK,
          "analyze");
    CHECK(strncmp(ab, "P_SCAN_TS(table=6, series=0, tier=1) [rows=",
                  sizeof "P_SCAN_TS(table=6, series=0, tier=1) [rows=" - 1)
          == 0, "analyze head '%.40s'", ab);

    APlan* bad = (APlan*)calloc(1, sizeof(APlan));
    bad->kind = P_SCAN_TS;
    bad->table_id = 99;
    bad->lo = 0;
    bad->hi = 1;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, bad, 0, exec_sink, &s) == A_ERR_NOTFOUND,
          "unopened store loud");
    free(bad);
    a_plan_free(ts);
    SEC("registry: P_SCAN_TS executes, composes, explains, ANALYZEs");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = (u64)strtoull(argv[1], NULL, 10);
    printf("test_ts seed=%llu\n", (unsigned long long)g_seed);

    t_codec();
    t_cascade();
    t_sketch();
    t_gapfill();
    t_retention();
    t_recovery();
    t_registry();

    printf("test_ts: %u/%u passed\n", g_pass, g_pass - g_fail);
    return g_fail ? 1 : 0;
}

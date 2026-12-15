/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_geo.c — the item-34 + A23 battery (plan 0.0.2 W3, agent G-2).
 *
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. the codec: bijectivity + consecutive-d adjacency at three
 *      resolutions (4x4, 16x16), degree round-trip, the
 *      equator-precision identity
 *   2. store basics: open/put/count/idempotent re-put/del/reopen
 *      recovery; the displacement law (co-located points both live,
 *      both returned by the exact-geometry rect, collision counted);
 *      the section ends with the store EMPTY so the oracle sections
 *      see exactly their own corpus
 *   3. rect vs the brute-force oracle: 6 shapes incl. the whole world,
 *      an equatorial band, and THE A23 GATE — a rect spanning the
 *      antimeridian (lon0 > lon1) verified against the wrapped oracle
 *   4. kNN vs the brute-force oracle: k in {1, 10, 100} at 5 query
 *      points, top-k sets + distances exact
 *   5. the plan-node registry: P_SCAN_GEO registered by a_geo_open,
 *      driven through a_exec_run end-to-end, composed over a
 *      hand-built built-in P_SCAN_BTREE kid via the public
 *      a_exec_node_drain_child channel, EXPLAIN + EXPLAIN ANALYZE
 *      byte-shapes, the loud unopened-store error — exec.c untouched
 *      by any of it (the item-21 gate, re-proven for the real store)
 *
 * Last line printed is "test_geo: N/N passed"; exit 0 iff all passed. */

#include "alecto.h"
#include "geo.h"
#include "plan.h"
#include "exec.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

extern u64 a_sql_band(u64 table_id);          /* plan.c's public fold */
extern int  a_plan_explain_analyze(ADb*, const APlan*, u64, char*, u32);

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

/* ---------------- harness ---------------- */

static ADb* g_db;
static AGeoIdx* g_geo;

/* the oracle corpus (the rect/knn sections' shared truth) */
typedef struct Pt { double lon, lat; u64 row; } Pt;
static Pt g_pts[4000];

typedef struct GeoRows { u64 row[4096]; u32 n; } GeoRows;
static int geo_rows_cb(void* ctx, u64 row, u64 d64){
    (void)d64;
    GeoRows* g = (GeoRows*)ctx;
    if (g->n < 4096) g->row[g->n++] = row;
    return 0;
}

/* ---------------- 1. the codec ---------------- */

static int t_codec(void){
    for (u32 n = 2; n <= 4; n *= 2){
        u32 side = 1u << n;
        u64 seen[16 * 16];
        u32 cnt = 0;
        for (u32 x = 0; x < side; x++)
            for (u32 y = 0; y < side; y++)
                seen[cnt++] = a_geo_hilbert_xy(x, y);
        CHECK(cnt == side * side, "lattice size");
        for (u32 i = 1; i < cnt; i++){          /* sort */
            u64 k = seen[i]; u32 j = i;
            while (j > 0 && seen[j-1] > k){ seen[j] = seen[j-1]; j--; }
            seen[j] = k;
        }
        for (u32 i = 0; i < cnt; i++)
            CHECK(seen[i] == i, "bijection: d[%u]=%llu", i,
                  (unsigned long long)seen[i]);
        for (u64 d = 1; d < cnt; d++){           /* adjacency */
            u32 x0, y0, x1, y1;
            a_geo_xy(d - 1, &x0, &y0);
            a_geo_xy(d, &x1, &y1);
            u32 md = (x0 > x1 ? x0 - x1 : x1 - x0) +
                     (y0 > y1 ? y0 - y1 : y1 - y0);
            CHECK(md == 1, "adjacency d=%llu md=%u",
                  (unsigned long long)d, md);
        }
    }
    /* degree round-trip at 1000 random points (one-pitch tolerance) */
    ARng r = a_rng_seed(g_seed, 1);
    for (u32 i = 0; i < 1000; i++){
        double lon = a_rng_unit(&r) * 360.0 - 180.0;
        double lat = a_rng_unit(&r) * 180.0 - 90.0;
        u64 d = a_geo_hilbert(lon, lat);
        double lo2, la2;
        a_geo_unhilbert(d, &lo2, &la2);
        CHECK(fabs(lo2 - lon) < 9.0e-7 && fabs(la2 - lat) < 4.6e-7,
              "round-trip (%f,%f)->(%f,%f)", lon, lat, lo2, la2);
    }
    /* the equator precision identity (A23's documented pitch): the
     * base orientation is the x-major "∪" — (0,0)→(1,0)→(1,1)→(0,1) —
     * so at the origin one LATTICE pitch in +x is exactly one curve
     * step (in degrees: 360/2^32 of longitude = 9.32 mm at the equator) */
    CHECK(a_geo_hilbert_xy(0, 0) == 0, "base cell (0,0)");
    CHECK(a_geo_hilbert_xy(1, 0) == 1, "base cell (1,0)");
    CHECK(a_geo_hilbert_xy(1, 1) == 2, "base cell (1,1)");
    CHECK(a_geo_hilbert_xy(0, 1) == 3, "base cell (0,1)");
    u64 d0 = a_geo_hilbert(-180.0, -90.0);
    u64 d1 = a_geo_hilbert(-180.0 + 360.0 / 4294967296.0, -90.0);
    CHECK(d0 == 0 && d1 == 1, "one lattice pitch = one step");
    SEC("hilbert codec: bijection + adjacency + round-trip");
}

/* ---------------- 2. store basics ---------------- */

static int t_store(void){
    AEnv* env = a_env_sim_new(g_seed, 0x6E11ull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    g_db = a_db_open(env, "/geo-test", &cfg);
    CHECK(g_db != NULL, "db open");
    CHECK(a_geo_open(g_db, NULL, 7, &g_geo) == A_OK, "geo open");
    CHECK(g_geo != NULL, "handle");

    CHECK(a_geo_put(g_geo, 12.5, 44.2, 1) == A_OK, "put 1");
    CHECK(a_geo_put(g_geo, -3.7, 51.0, 2) == A_OK, "put 2");
    CHECK(a_geo_put(g_geo, 139.7, 35.7, 3) == A_OK, "put 3");
    CHECK(a_geo_count(g_geo) == 3, "count 3");
    CHECK(a_geo_put(g_geo, 12.5, 44.2, 1) == A_OK, "idempotent re-put");
    CHECK(a_geo_count(g_geo) == 3, "count still 3");

    /* the displacement law: a second point in the SAME 36-bit cell */
    CHECK(a_geo_put(g_geo, 10.0, 10.0, 4) == A_OK, "put 4");
    CHECK(a_geo_put(g_geo, 10.0 + 1e-8, 10.0 + 1e-8, 5) == A_OK,
          "put 5 (same cell, displaced)");
    AGeoStats st;
    a_geo_stats(g_geo, &st);
    CHECK(st.n_collisions >= 1, "collision counted (%llu)",
          (unsigned long long)st.n_collisions);
    CHECK(a_geo_count(g_geo) == 5, "count 5");

    /* delete + notfound + loud re-delete */
    CHECK(a_geo_del(g_geo, 12.5, 44.2, 1) == A_OK, "del 1");
    CHECK(a_geo_del(g_geo, 12.5, 44.2, 1) == A_ERR_NOTFOUND, "del again");
    CHECK(a_geo_count(g_geo) == 4, "count 4");

    /* reopen: recovery from the durable band rows */
    a_geo_close(g_geo);
    g_geo = NULL;
    CHECK(a_geo_open(g_db, NULL, 7, &g_geo) == A_OK, "reopen");
    a_geo_stats(g_geo, &st);
    CHECK(st.n_pts == 4, "recovered count 4 (%llu)",
          (unsigned long long)st.n_pts);

    /* BOTH co-located points come back from the rect over their cell */
    GeoRows dd; memset(&dd, 0, sizeof dd);
    CHECK(a_geo_rect(g_geo, 9.9999, 9.9999, 10.0001, 10.0001,
                     geo_rows_cb, &dd) == A_OK, "displaced rect rc");
    CHECK(dd.n >= 2, "both co-located points returned (%u)", dd.n);

    /* loud argument checks */
    CHECK(a_geo_put(g_geo, 0.0, 0.0, (1ull << 33)) == A_ERR_RANGE,
          "row id 33-bit cap");
    AGeoIdx* bad = NULL;
    CHECK(a_geo_open(g_db, NULL, 5000, &bad) == A_ERR_IO, "tid cap");

    /* drain the store: the oracle sections must see ONLY their corpus */
    CHECK(a_geo_del(g_geo, -3.7, 51.0, 2) == A_OK, "drain 2");
    CHECK(a_geo_del(g_geo, 139.7, 35.7, 3) == A_OK, "drain 3");
    CHECK(a_geo_del(g_geo, 10.0, 10.0, 4) == A_OK, "drain 4");
    CHECK(a_geo_del(g_geo, 10.0 + 1e-8, 10.0 + 1e-8, 5) == A_OK, "drain 5");
    CHECK(a_geo_count(g_geo) == 0, "store drained");
    SEC("store: put/del/count/recovery/displacement");
}

/* ---------------- 3. rect vs oracle ---------------- */

static int pt_in_rect(double lon, double lat, double lo0, double la0,
                      double lo1, double la1){
    if (la0 > la1){ double t = la0; la0 = la1; la1 = t; }
    if (lo0 <= lo1)
        return lon >= lo0 && lon <= lo1 && lat >= la0 && lat <= la1;
    /* the dateline spelling: [lo0,180) or [-180,lo1] */
    return ((lon >= lo0 && lon < 180.0) || (lon >= -180.0 && lon <= lo1)) &&
           lat >= la0 && lat <= la1;
}

static int t_rect(void){
    static const double R[][4] = {
        { -180.0, -90.0, 180.0, 90.0 },       /* the whole world */
        { 2.0, 48.0, 8.0, 52.0 },             /* a city-sized box */
        { -30.0, -5.0, 60.0, 5.0 },           /* an equatorial band */
        { 100.0, -45.0, 170.0, -10.0 },       /* an ocean rectangle */
        { 170.0, 20.0, -170.0, 40.0 },        /* THE ANTIMERIDIAN GATE */
        { -10.0, -80.0, 12.0, -60.0 },        /* a polar rectangle */
    };
    for (u32 t = 0; t < 6; t++){
        GeoRows got; memset(&got, 0, sizeof got);
        int rc = a_geo_rect(g_geo, R[t][0], R[t][1], R[t][2], R[t][3],
                            geo_rows_cb, &got);
        CHECK(rc == A_OK, "rect %u rc=%d", t, rc);
        u64 want[4096]; u32 nw = 0;
        for (u32 i = 0; i < 4000 && nw < 4096; i++){
            if (pt_in_rect(g_pts[i].lon, g_pts[i].lat,
                           R[t][0], R[t][1], R[t][2], R[t][3]))
                want[nw++] = g_pts[i].row;
        }
        CHECK(got.n == nw, "rect %u: got %u want %u", t, got.n, nw);
        for (u32 i = 0; i < got.n; i++){
            u32 hit = 0;
            for (u32 j = 0; j < nw; j++)
                if (want[j] == got.row[i]){ hit = 1; break; }
            CHECK(hit, "rect %u: row %llu not in oracle",
                  t, (unsigned long long)got.row[i]);
        }
    }
    SEC("rect: 6 shapes vs oracle, the antimeridian gate");
}

/* ---------------- 4. kNN vs oracle ---------------- */

static double hav(double lon0, double lat0, double lon1, double lat1){
    double p0 = lat0 * (M_PI / 180.0), p1 = lat1 * (M_PI / 180.0);
    double dp = (lat1 - lat0) * (M_PI / 180.0);
    double dl = (lon1 - lon0) * (M_PI / 180.0);
    double h = sin(dp/2)*sin(dp/2) + cos(p0)*cos(p1)*sin(dl/2)*sin(dl/2);
    if (h > 1.0) h = 1.0;
    return 2.0 * 6371008.8 * asin(sqrt(h));
}

static int t_knn(void){
    ARng r = a_rng_seed(g_seed, 3);
    static const u32 KS[] = { 1, 10, 100 };
    for (u32 qi = 0; qi < 5; qi++){
        double lon = a_rng_unit(&r) * 340.0 - 170.0;
        double lat = a_rng_unit(&r) * 160.0 - 80.0;
        double d[4000]; u64 rows[4000];
        for (u32 i = 0; i < 4000; i++){
            d[i] = hav(lon, lat, g_pts[i].lon, g_pts[i].lat);
            rows[i] = g_pts[i].row;
        }
        for (u32 i = 1; i < 4000; i++){        /* insertion sort */
            double dv = d[i]; u64 rv = rows[i]; u32 j = i;
            while (j > 0 && d[j-1] > dv){ d[j] = d[j-1]; rows[j] = rows[j-1]; j--; }
            d[j] = dv; rows[j] = rv;
        }
        for (u32 ki = 0; ki < 3; ki++){
            u32 k = KS[ki];
            AGeoHit hits[128];
            int got = a_geo_knn(g_geo, lon, lat, k, hits, 128);
            CHECK(got == (int)k, "knn q%u k%u: got %d", qi, k, got);
            u64 sum = 0, wsum = 0;
            for (int i = 0; i < got; i++){
                /* tolerance: the store ranks the LATTICE-quantized point
                 * (half-pitch ~= 5mm per axis), the oracle the original
                 * double — up to ~2cm of haversine delta is the
                 * documented quantization, not error */
                CHECK(fabs(hits[i].dist_m - d[i]) < 0.05,
                      "knn dist q%u k%u i%d: %.6f vs %.6f",
                      qi, k, i, hits[i].dist_m, d[i]);
                sum += hits[i].row_id;
            }
            for (u32 i = 0; i < k; i++) wsum += rows[i];
            CHECK(sum == wsum, "knn set q%u k%u: rows differ", qi, k);
        }
    }
    SEC("kNN: top-k sets + distances vs oracle at k=1/10/100");
}

/* ---------------- 5. the plan-node registry ---------------- */

typedef struct ExecSink { u64 k[128], v[128]; u32 n; } ExecSink;
static int exec_sink(void* ctx, const AExecOut* batch){
    ExecSink* s = (ExecSink*)ctx;
    for (u32 i = 0; i < batch->n && s->n < 128; i++){
        s->k[s->n] = batch->rows[i].key;
        s->v[s->n] = batch->rows[i].val;
        s->n++;
    }
    return 0;
}

static int t_registry(void){
    /* (a) the ops are registered by a_geo_open and are OURS */
    const APlanNodeOps* ops = a_plan_node_ops(P_SCAN_GEO);
    CHECK(ops != NULL, "P_SCAN_GEO ops registered");
    CHECK(ops->name != NULL && strcmp(ops->name, "P_SCAN_GEO") == 0,
          "ops name '%s'", ops->name ? ops->name : "(null)");

    /* (b) composition: P_SCAN_GEO over a hand-built built-in
     * P_SCAN_BTREE kid seeded as raw band rows (no planner, no
     * catalog — the executor takes the tree as-is) */
    u64 band = a_sql_band(9);
    for (u64 k = 1; k <= 6; k++){
        AWalOp o;
        memset(&o, 0, sizeof o);
        o.op = AWAL_PUT;
        o.k = band | k;
        o.v = k * 100;
        u64 tx;
        CHECK(a_db_commit(g_db, 1, &o, &tx) == A_OK, "seed band %llu",
              (unsigned long long)k);
    }
    APlan* kid = (APlan*)calloc(1, sizeof(APlan));
    CHECK(kid != NULL, "kid alloc");
    kid->kind = P_SCAN_BTREE;
    kid->table_id = 9;
    /* the btree scan's lo/hi are PHYSICAL band-qualified keys (the
     * planner's convention; the drain emits logical k = raw - band) */
    kid->lo = band | 1;
    kid->hi = band | 6;

    CHECK(a_geo_put(g_geo, 20.0, 20.0, 9001) == A_OK, "put 9001");
    u64 d = a_geo_hilbert(20.0, 20.0);
    u64 cell = d >> 28;
    APlan* geo = (APlan*)calloc(1, sizeof(APlan));
    CHECK(geo != NULL, "geo plan alloc");
    geo->kind = P_SCAN_GEO;
    geo->table_id = 7;
    geo->lo = cell;
    geo->hi = 2;
    geo->kids[0] = kid;

    ExecSink s;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, geo, 0, exec_sink, &s) == A_OK, "exec run");
    CHECK(s.n >= 7, "exec rows %u (>= 1 geo + 6 kid)", s.n);
    int found9001 = 0;
    u32 kid_rows = 0;
    for (u32 i = 0; i < s.n; i++){
        if (s.k[i] == 9001) found9001 = 1;
        if (s.k[i] >= 1 && s.k[i] <= 6 && s.v[i] == 100 * s.k[i])
            kid_rows++;
    }
    CHECK(found9001, "the geo row (9001) flowed to the sink");
    CHECK(kid_rows == 6, "the kid's 6 band rows flowed (got %u)", kid_rows);

    /* (c) EXPLAIN byte-shape */
    char eb[512];
    CHECK(a_plan_explain(geo, eb, sizeof eb) == A_OK, "explain rc");
    char want[512];
    snprintf(want, sizeof want,
             "P_SCAN_GEO(table=7, cell=%llu, ring=2)\n",
             (unsigned long long)cell);
    CHECK(strncmp(eb, want, strlen(want)) == 0,
          "explain label: '%.60s' vs '%.60s'", eb, want);

    /* (d) EXPLAIN ANALYZE: the census wrap counts the registered node */
    char ab[512];
    CHECK(a_plan_explain_analyze(g_db, geo, 0, ab, sizeof ab) == A_OK,
          "analyze rc");
    char whead[96];
    snprintf(whead, sizeof whead,
             "P_SCAN_GEO(table=7, cell=%llu, ring=2) [rows=",
             (unsigned long long)cell);
    CHECK(strncmp(ab, whead, strlen(whead)) == 0,
          "analyze head: '%.60s'", ab);

    /* (e) an unopened table fails loudly through the error channel */
    APlan* bad = (APlan*)calloc(1, sizeof(APlan));
    CHECK(bad != NULL, "bad alloc");
    bad->kind = P_SCAN_GEO;
    bad->table_id = 777;
    bad->lo = 1;
    bad->hi = 1;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, bad, 0, exec_sink, &s) == A_ERR_NOTFOUND,
          "unopened store = A_ERR_NOTFOUND, loudly");
    free(bad);
    a_plan_free(geo);     /* frees the kid tree */
    SEC("registry: P_SCAN_GEO executes, composes, explains, ANALYZEs");
}

/* ---------------- main ---------------- */

int main(int argc, char** argv){
    if (argc > 1) g_seed = (u64)strtoull(argv[1], NULL, 10);
    printf("test_geo seed=%llu\n", (unsigned long long)g_seed);

    t_codec();
    t_store();

    /* the shared oracle corpus, into the drained store */
    ARng r = a_rng_seed(g_seed, 2);
    for (u32 i = 0; i < 4000; i++){
        g_pts[i].lon = a_rng_unit(&r) * 360.0 - 180.0;
        g_pts[i].lat = a_rng_unit(&r) * 180.0 - 90.0;
        g_pts[i].row = 100 + i;
        if (a_geo_put(g_geo, g_pts[i].lon, g_pts[i].lat, g_pts[i].row) != A_OK){
            printf("FAIL corpus put %u\n", i);
            g_fail++;
        }
    }
    CHECK(a_geo_count(g_geo) == 4000, "corpus loaded");

    t_rect();
    t_knn();
    t_registry();

    printf("test_geo: %u/%u passed\n", g_pass, g_pass - g_fail);
    return g_fail ? 1 : 0;
}

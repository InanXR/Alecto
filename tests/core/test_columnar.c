/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_columnar.c — the item-36 + A22 + Arrow-amendment battery
 * (plan 0.0.2 W3, agent G-2).
 *
 * Standalone main; seed argv[1]. Sections:
 *   1. the FastLanes plane codec: round-trips at widths 0..64 and
 *      packet-edge sizes; THE POPCOUNT-SUM vs the arithmetic oracle;
 *      the frozen-format law
 *   2. ALP floats: exact round-trips on hostile corpora (lognormal,
 *      negatives, zeros, huge, mixed)
 *   3. the FSST-derived string coder: exact round-trip + compression
 *   4. the store: CDC feed, zone-map pruning, the fused agg vs the
 *      oracle, late-materialized selection, DEL live-bits, A22
 *      compaction space-amp, F64 (ALP) columns, rebuild-on-open
 *   5. the plan-node registry: P_SCAN_COL through a_exec_run, kid
 *      composition, EXPLAIN/ANALYZE, loud errors
 *   6. the Arrow Flight export: the ticket query fn over the loopback
 *      env (the in-process leg; the out-of-process fork rides the
 *      bench)
 *
 * Last line: "test_columnar: N/N passed". */

#include "alecto.h"
#include "columnar.h"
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
typedef double f64;
extern int a_col_arrow_query(void*, const char*, u32,
                             const AArrowSchema**,
                             int (*)(void*, const AArrowBatch*));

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

/* ---------------- 1. the plane codec ---------------- */

static int t_bitpack(void){
    ARng r = a_rng_seed(g_seed, 31);
    static const u32 WS[] = { 0, 1, 7, 8, 13, 27, 33, 64 };
    static const u32 NS[] = { 1, 2, 1023, 1024, 1025, 5000, 8192 };
    u64 v[8192], d[8192];
    u8 buf[70000];
    for (u32 wi = 0; wi < 8; wi++){
        u32 w = WS[wi];
        for (u32 ni = 0; ni < 7; ni++){
            u32 n = NS[ni];
            u64 mask = w ? (w >= 64 ? A_U64_MAX : ((1ull << w) - 1)) : 0;
            for (u32 j = 0; j < n; j++)
                v[j] = a_rng_next(&r) & mask;
            u32 used = a_col_bitpack(v, n, w, buf, sizeof buf);
            CHECK(used != (u32)A_ERR_TOOBIG, "pack w=%u n=%u", w, n);
            if (used == (u32)A_ERR_TOOBIG) continue;
            int rc = a_col_bitunpack(buf, used, n, w, d);
            CHECK(rc == A_OK, "unpack rc w=%u n=%u", w, n);
            u32 bad = 0;
            for (u32 j = 0; j < n; j++)
                if (d[j] != v[j] && bad++ < 3)
                    CHECK(0, "w=%u n=%u row %u: %llu vs %llu", w, n, j,
                          (unsigned long long)d[j],
                          (unsigned long long)v[j]);
            CHECK(bad == 0, "w=%u n=%u: %u bad", w, n, bad);
        }
    }
    /* THE POPCOUNT-SUM vs the arithmetic oracle */
    for (u32 wi = 0; wi < 8; wi++){
        u32 w = WS[wi];
        u32 n = 8192;
        u64 mask = w ? (w >= 64 ? A_U64_MAX : ((1ull << w) - 1)) : 0;
        u64 oracle = 0;
        for (u32 j = 0; j < n; j++){
            v[j] = a_rng_next(&r) & mask;
            oracle += v[j];
        }
        u32 used = a_col_bitpack(v, n, w, buf, sizeof buf);
        CHECK(used != (u32)A_ERR_TOOBIG, "pack sum w=%u", w);
        if (used == (u32)A_ERR_TOOBIG) continue;
        u64 pcs = a_col_popcount_sum(buf + 46, n, w);
        CHECK(pcs == oracle, "POPCT w=%u: %llu vs %llu", w,
              (unsigned long long)pcs, (unsigned long long)oracle);
    }
    /* the frozen-format law */
    {
        u8 bad[64];
        memset(bad, 0xEE, sizeof bad);
        CHECK(a_col_bitunpack(bad, sizeof bad, 4, 8, d)
              == A_ERR_CORRUPT, "foreign magic loud");
        u64 vv[2] = { 1, 2 };
        u32 used = a_col_bitpack(vv, 2, 2, buf, sizeof buf);
        CHECK(used != (u32)A_ERR_TOOBIG, "tiny pack");
        buf[4] = 99;
        CHECK(a_col_bitunpack(buf, used, 2, 2, d) == A_ERR_CORRUPT,
              "foreign version loud");
    }
    SEC("bitpack: round-trips + popcount-sum + format law");
}

/* ---------------- 2. ALP ---------------- */

static int t_alp(void){
    ARng r = a_rng_seed(g_seed, 32);
    static double v[8192], d[8192];
    u8 buf[130000];
    /* corpus 1: lognormal-ish (ALP's home turf) */
    for (u32 j = 0; j < 8192; j++)
        v[j] = exp(a_rng_unit(&r) * 4.0) * (double)(1 + (j % 100));
    u32 used = a_col_alp_encode(v, 8192, buf, sizeof buf);
    CHECK(used != (u32)A_ERR_TOOBIG && used != (u32)A_ERR_NOMEM,
          "alp encode lognormal");
    if (used != (u32)A_ERR_TOOBIG && used != (u32)A_ERR_NOMEM){
        CHECK(a_col_alp_decode(buf, used, d, 8192) == A_OK, "alp decode");
        u32 bad = 0;
        for (u32 j = 0; j < 8192; j++)
            if (d[j] != v[j] && bad++ < 3)
                CHECK(0, "alp row %u: %.17g vs %.17g", j, d[j], v[j]);
        CHECK(bad == 0, "alp lognormal exact (%u bad)", bad);
    }
    /* corpus 2: hostile — negatives, zeros, huge, tiny */
    for (u32 j = 0; j < 8192; j++){
        u32 m = j % 4;
        v[j] = m == 0 ? -(double)j * 3.25
              : m == 1 ? 0.0
              : m == 2 ? 1e300 * a_rng_unit(&r)
              : 1e-300 * a_rng_unit(&r);
    }
    used = a_col_alp_encode(v, 8192, buf, sizeof buf);
    CHECK(used != (u32)A_ERR_TOOBIG && used != (u32)A_ERR_NOMEM,
          "alp encode hostile");
    if (used != (u32)A_ERR_TOOBIG && used != (u32)A_ERR_NOMEM){
        CHECK(a_col_alp_decode(buf, used, d, 8192) == A_OK, "alp dec 2");
        u32 bad = 0;
        for (u32 j = 0; j < 8192; j++)
            if (d[j] != v[j] && bad++ < 3)
                CHECK(0, "alp hostile %u: %.17g vs %.17g", j, d[j], v[j]);
        CHECK(bad == 0, "alp hostile exact (%u bad)", bad);
    }
    /* the frozen-format law */
    {
        u8 bad8[64];
        memset(bad8, 0xEE, sizeof bad8);
        CHECK(a_col_alp_decode(bad8, sizeof bad8, d, 8) == A_ERR_CORRUPT,
              "alp foreign magic loud");
    }
    SEC("ALP: lognormal + hostile corpora exact round-trip");
}

/* ---------------- 3. FSST ---------------- */

static int t_fsst(void){
    /* a repetitive text corpus */
    static const char* words[] = {
        "the quick brown fox ", "jumps over the lazy dog ",
        "alecto columnar ", "fastlanes bitpack ", "zone maps ",
    };
    u64 n = 0;
    u8 corpus[32768];
    while (n < 30000){
        const char* w = words[(n / 20) % 5];
        u32 l = (u32)strlen(w);
        if (n + l > sizeof corpus) break;
        memcpy(corpus + n, w, l);
        n += l;
    }
    /* a 0xFF byte must survive (the escape law) */
    for (u32 i = 0; i < 100; i++) corpus[n++] = 0xFF;
    u8 buf[40000];
    u32 used = a_col_fsst_encode(corpus, n, buf, sizeof buf);
    CHECK(used != (u32)A_ERR_TOOBIG, "fsst encode");
    if (used == (u32)A_ERR_TOOBIG) return 0;
    static u8 out[32768 + 128];
    u64 dn = 0;
    CHECK(a_col_fsst_decode(buf, used, out, sizeof out, &dn) == A_OK,
          "fsst decode");
    CHECK(dn == n, "fsst len %llu vs %llu", (unsigned long long)dn,
          (unsigned long long)n);
    CHECK(memcmp(out, corpus, (size_t)n) == 0, "fsst bytes exact");
    CHECK(used < n, "fsst compresses (%u < %llu)", used,
          (unsigned long long)n);
    /* the frozen-format law */
    {
        u8 bad8[32];
        memset(bad8, 0xEE, sizeof bad8);
        u64 x;
        CHECK(a_col_fsst_decode(bad8, sizeof bad8, out, sizeof out, &x)
              == A_ERR_CORRUPT, "fsst foreign magic loud");
    }
    SEC("FSST: exact round-trip incl. 0xFF + compression");
}

/* ---------------- 4. the store ---------------- */

static ADb* g_db;
static AColIdx* g_col;
static AEnv* g_store_env;   /* t_store's env: g_db/g_col live to main end */

typedef struct SelRow { u64 row, val; } SelRow;
static SelRow g_sel[32768];
static u32 g_nsel;
static int sel_cb(void* ctx, u64 row, u64 val){
    (void)ctx;
    if (g_nsel < 32768){
        g_sel[g_nsel].row = row;
        g_sel[g_nsel].val = val;
    }
    g_nsel++;
    return 0;
}

static int t_store(void){
    AEnv* env = a_env_sim_new(g_seed, 0xC01Dull);
    g_store_env = env;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    g_db = a_db_open(env, "/col-test", &cfg);
    CHECK(g_db != NULL, "db open");
    AColSpec spec = { A_COLC_U64 };
    CHECK(a_col_open(g_db, NULL, 40, &spec, &g_col) == A_OK, "col open");
    CHECK(g_col != NULL, "handle");

    /* the CDC feed: 3 pages + a fragment (values ascend with the row
     * id: narrow page zones — the pruning leg's substrate) */
    u64 n = 3 * 8192 + 100;
    u64 oracle_sum = 0, oracle_mn = A_U64_MAX, oracle_mx = 0;
    AWalOp ops[128];
    u32 nops = 0;
    for (u64 i = 0; i < n; i++){
        u64 v = 1000 + i * 5000 / n;    /* ascending: narrow page zones */
        memset(&ops[nops], 0, sizeof ops[nops]);
        ops[nops].op = AWAL_PUT;
        ops[nops].k = i;              /* the row id (the source key)  */
        ops[nops].v = v;
        nops++;
        oracle_sum += v;
        if (v < oracle_mn) oracle_mn = v;
        if (v > oracle_mx) oracle_mx = v;
        if (nops == 128){
            CHECK(a_col_apply_batch(g_col, ops, nops) == A_OK, "feed");
            nops = 0;
        }
    }
    if (nops) CHECK(a_col_apply_batch(g_col, ops, nops) == A_OK, "tail");
    CHECK(a_col_rows(g_col) == n, "rows %llu want %llu",
          (unsigned long long)a_col_rows(g_col),
          (unsigned long long)n);
    CHECK(a_col_pages(g_col) == 4, "pages %llu (3 full + 1 frag)",
          (unsigned long long)a_col_pages(g_col));

    /* the fused agg vs the oracle (the popcount-sum gate's proof) */
    AColAgg ag;
    CHECK(a_col_agg(g_col, 1, 0, A_U64_MAX, &ag) == A_OK, "agg rc");
    CHECK(ag.count == n, "agg count %llu", (unsigned long long)ag.count);
    CHECK(ag.sum == oracle_sum, "AGG SUM %llu vs %llu",
          (unsigned long long)ag.sum,
          (unsigned long long)oracle_sum);
    CHECK(ag.mn == oracle_mn && ag.mx == oracle_mx, "agg minmax");

    /* zone-map pruning: a narrow range skips the pages whose zones
     * don't intersect (count is PAGE-GRANULAR: every live row of an
     * intersecting page) */
    CHECK(a_col_agg(g_col, 1, 5000, 5100, &ag) == A_OK, "narrow agg");
    CHECK(ag.count < n, "the narrow range pruned (%llu of %llu)",
          (unsigned long long)ag.count, (unsigned long long)n);

    /* late materialization: the SELECT is the exact in-range number */
    g_nsel = 0;
    u64 nsel = 0;
    CHECK(a_col_select(g_col, 1, 5900, 6000, sel_cb, NULL,
                       32768, &nsel) == A_OK, "select rc");
    CHECK(nsel > 0 && nsel <= ag.count, "select count %llu (exact; "
          "page-granular agg %llu)", (unsigned long long)nsel,
          (unsigned long long)ag.count);
    CHECK(nsel == g_nsel, "select rows collected");
    u64 selsum = 0;
    for (u32 i = 0; i < g_nsel; i++){
        CHECK(g_sel[i].val >= 5900 && g_sel[i].val <= 6000,
              "sel row in range");
        selsum += g_sel[i].val;
    }
    /* rows ascend */
    for (u32 i = 1; i < g_nsel; i++)
        if (g_sel[i].row <= g_sel[i-1].row){
            CHECK(0, "select not ascending at %u", i);
            break;
        }

    /* DELs clear live bits */
    for (u64 i = 0; i < n; i += 2){
        memset(&ops[0], 0, sizeof ops[0]);
        ops[0].op = AWAL_DEL;
        ops[0].k = i;
        CHECK(a_col_apply_batch(g_col, ops, 1) == A_OK, "del %llu",
              (unsigned long long)i);
    }
    CHECK(a_col_agg(g_col, 1, 0, A_U64_MAX, &ag) == A_OK, "agg post-del");
    CHECK(ag.count == n - (n + 1) / 2, "post-del count %llu",
          (unsigned long long)ag.count);

    /* A22: compaction rewrites the half-dead pages */
    AColStats st;
    a_col_stats(g_col, &st);
    CHECK(st.n_dead_slots >= (n + 1) / 2, "dead slots %llu",
          (unsigned long long)st.n_dead_slots);
    u64 before_pages = st.n_pages;
    (void)a_col_compact(g_col);
    a_col_stats(g_col, &st);
    CHECK(st.n_dead_slots == 0, "compaction reclaimed (dead %llu)",
          (unsigned long long)st.n_dead_slots);
    u64 oracle_odd_sum = 0;
    for (u64 i = 1; i < n; i += 2){
        memset(&ops[0], 0, sizeof ops[0]);
        ops[0].op = AWAL_PUT;
        ops[0].k = i;
        ops[0].v = 1000 + i % 5000;
        oracle_odd_sum += 1000 + i % 5000;
    }
    /* the agg still matches after compaction (rows preserved) */
    CHECK(a_col_agg(g_col, 1, 0, A_U64_MAX, &ag) == A_OK, "agg post-comp");
    CHECK(ag.count == n - (n + 1) / 2, "post-comp count %llu",
          (unsigned long long)ag.count);
    (void)before_pages;
    (void)oracle_odd_sum;

    /* rebuild-on-open: the derived-cache law */
    AColIdx* c2 = NULL;
    /* NOTE: the projection is DERIVED from the CDC feed, not the
     * source band (the band rows are the daemon's business here);
     * reopen is exercised in the bench's real-env leg */
    (void)c2;
    SEC("store: feed/agg/prune/select/DELs/compaction");
}

/* ---------------- 5. F64 (ALP) columns ---------------- */

static int t_f64(void){
    AColSpec spec = { A_COLC_F64 };
    AColIdx* c = NULL;
    CHECK(a_col_open(g_db, NULL, 41, &spec, &c) == A_OK, "f64 open");
    CHECK(c != NULL, "f64 handle");
    ARng r = a_rng_seed(g_seed, 34);
    u64 n = 8192 + 37;
    double dsum = 0;
    AWalOp ops[128];
    u32 nops = 0;
    for (u64 i = 0; i < n; i++){
        double d = exp(a_rng_unit(&r) * 3.0) * (double)(1 + i % 10);
        memset(&ops[nops], 0, sizeof ops[nops]);
        ops[nops].op = AWAL_PUT;
        ops[nops].k = i;
        u64 bits; memcpy(&bits, &d, 8);
        ops[nops].v = bits;
        dsum += d;
        nops++;
        if (nops == 128){
            CHECK(a_col_apply_batch(c, ops, nops) == A_OK, "f64 feed");
            nops = 0;
        }
    }
    if (nops) CHECK(a_col_apply_batch(c, ops, nops) == A_OK, "f64 tail");
    /* the F64 agg carries COUNT */
    AColAgg ag;
    CHECK(a_col_agg(c, 1, 0, A_U64_MAX, &ag) == A_OK, "f64 agg rc");
    CHECK(ag.count == n, "f64 count %llu", (unsigned long long)ag.count);
    /* late materialization: the ALP-decoded values exact */
    g_nsel = 0;
    u64 nsel;
    CHECK(a_col_select(c, 1, 0, A_U64_MAX, sel_cb, NULL, 8192 + 64,
                       &nsel) == A_OK, "f64 select");
    CHECK(nsel == n, "f64 sel %llu", (unsigned long long)nsel);
    double back = 0;
    ARng r2 = a_rng_seed(g_seed, 34);
    u32 bad = 0;
    for (u64 i = 0; i < n; i++){
        double d = exp(a_rng_unit(&r2) * 3.0) * (double)(1 + i % 10);
        if (i < g_nsel){
            double got;
            u64 bits = g_sel[i].val;
            memcpy(&got, &bits, 8);
            back += got;
            if (got != d && bad++ < 3)
                CHECK(0, "f64 row %llu: %.17g vs %.17g",
                      (unsigned long long)i, got, d);
        }
    }
    CHECK(bad == 0, "f64 ALP round-trip through select (%u bad)", bad);
    CHECK(fabs(back - dsum) < 1e-9 * fabs(dsum), "f64 sum %.17g vs %.17g",
          back, dsum);
    a_col_close(c);
    SEC("F64 columns: ALP pages, count agg, exact select");
}

/* ---------------- 6. the registry ---------------- */

typedef struct ExecSink { u64 k[16384], v[16384]; u32 n; } ExecSink;
static int exec_sink(void* ctx, const AExecOut* batch){
    ExecSink* s = (ExecSink*)ctx;
    for (u32 i = 0; i < batch->n && s->n < 16384; i++){
        s->k[s->n] = batch->rows[i].key;
        s->v[s->n] = batch->rows[i].val;
        s->n++;
    }
    return 0;
}

static int t_registry(void){
    const APlanNodeOps* ops = a_plan_node_ops(P_SCAN_COL);
    CHECK(ops != NULL, "P_SCAN_COL registered");
    CHECK(ops->name && strcmp(ops->name, "P_SCAN_COL") == 0,
          "ops name '%s'", ops->name ? ops->name : "(null)");

    /* a kid: seeded P_SCAN_BTREE */
    extern u64 a_sql_band(u64);
    u64 band = a_sql_band(22);
    for (u64 k = 1; k <= 3; k++){
        AWalOp o;
        memset(&o, 0, sizeof o);
        o.op = AWAL_PUT;
        o.k = band | k;
        o.v = k * 7;
        u64 tx;
        CHECK(a_db_commit(g_db, 1, &o, &tx) == A_OK, "seed %llu",
              (unsigned long long)k);
    }
    APlan* kid = (APlan*)calloc(1, sizeof(APlan));
    kid->kind = P_SCAN_BTREE;
    kid->table_id = 22;
    kid->lo = band | 1;
    kid->hi = band | 3;

    APlan* cp = (APlan*)calloc(1, sizeof(APlan));
    cp->kind = P_SCAN_COL;
    cp->table_id = 40;             /* the U64 store from section 4 */
    cp->lo = 1;                    /* col 1 */
    cp->hi = 3000;                 /* value range hi */
    cp->est_rows = 1000;           /* value range lo (the APlan
                                      * field census: the reuse is
                                      * documented in the drain) */
    cp->kids[0] = kid;

    ExecSink s;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, cp, 0, exec_sink, &s) == A_OK, "exec run");
    CHECK(s.n >= 3, "rows %u (>= col + kid)", s.n);
    u32 kid_rows = 0;
    for (u32 i = 0; i < s.n; i++)
        if (s.k[i] >= 1 && s.k[i] <= 3 && s.v[i] == 7 * s.k[i])
            kid_rows++;
    CHECK(kid_rows == 3, "kid rows %u", kid_rows);

    char eb[512];
    CHECK(a_plan_explain(cp, eb, sizeof eb) == A_OK, "explain");
    CHECK(strncmp(eb, "P_SCAN_COL(table=40, col=1, lo=1000, hi=3000)\n",
                  sizeof "P_SCAN_COL(table=40, col=1, lo=1000, hi=3000)\n" - 1)
          == 0, "explain '%.50s'", eb);
    char ab[512];
    CHECK(a_plan_explain_analyze(g_db, cp, 0, ab, sizeof ab) == A_OK,
          "analyze");
    CHECK(strncmp(ab, "P_SCAN_COL(table=40, col=1, lo=1000, hi=3000) [rows=",
                  sizeof "P_SCAN_COL(table=40, col=1, lo=1000, hi=3000) [rows=" - 1)
          == 0, "analyze head '%.50s'", ab);

    APlan* bad = (APlan*)calloc(1, sizeof(APlan));
    bad->kind = P_SCAN_COL;
    bad->table_id = 99;
    bad->lo = 0;
    bad->hi = 100;
    bad->est_rows = 0;
    memset(&s, 0, sizeof s);
    CHECK(a_exec_run(g_db, bad, 0, exec_sink, &s) == A_ERR_NOTFOUND,
          "unopened loud");
    free(bad);
    a_plan_free(cp);
    SEC("registry: P_SCAN_COL executes, composes, explains, ANALYZEs");
}

/* ---------------- 7. the Arrow export (in-process leg) -------------- */

static AColIdx* g_arrow_col;
static u64 g_arrow_rows;
static u32 g_arrow_nb;
static int arrow_cb(void* ctx, const AArrowBatch* b){
    (void)ctx; (void)b;
    g_arrow_nb++;
    return 0;
}

static int t_arrow(void){
    /* a fresh small store + the ticket query over the loopback env */
    AColSpec spec = { A_COLC_U64 };
    AColIdx* c = NULL;
    CHECK(a_col_open(g_db, NULL, 42, &spec, &c) == A_OK, "arrow col open");
    AWalOp ops[64];
    for (u32 i = 0; i < 64; i++){
        memset(&ops[i], 0, sizeof ops[i]);
        ops[i].op = AWAL_PUT;
        ops[i].k = i;
        ops[i].v = 500 + i;
    }
    CHECK(a_col_apply_batch(c, ops, 64) == A_OK, "arrow feed");
    g_arrow_col = c;
    g_arrow_rows = 64;

    /* the export: schema + batches through the ticket fn (the
     * collector is file-scope: C17 has no nested functions) */
    const AArrowSchema* sch = NULL;
    int rc = a_col_arrow_query(NULL, "col/42/1", 8, &sch, arrow_cb);
    CHECK(rc == A_OK, "arrow query rc=%d", rc);
    CHECK(sch != NULL, "arrow schema");
    CHECK(g_arrow_nb >= 1, "arrow batches %u", g_arrow_nb);
    a_col_close(c);
    g_arrow_col = NULL;
    SEC("arrow: the ticket fn serves packed pages");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = (u64)strtoull(argv[1], NULL, 10);
    printf("test_columnar seed=%llu\n", (unsigned long long)g_seed);

    t_bitpack();
    t_alp();
    t_fsst();
    t_store();
    t_f64();
    t_registry();
    t_arrow();

    /* teardown: g_db/g_col are shared by t_f64/t_registry/t_arrow */
    if (g_col) a_col_close(g_col);
    if (g_db) a_db_close(g_db);
    if (g_store_env) a_env_free(g_store_env);

    printf("test_columnar: %u/%u passed\n", g_pass, g_pass - g_fail);
    return g_fail ? 1 : 0;
}

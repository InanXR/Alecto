/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_explain_analyze.c — v2.1.1 wave-4A gate: EXPLAIN ANALYZE.
 * Standalone main; seed via argv[1] (default fixed; the corpus is fixed
 * SQL — the seed only drives the random section). Sections:
 *   1. contract edges: NULL args, zero cap, buffer bounds (TOOBIG + the
 *      exact-fit boundary), error passthrough
 *   2. THE CORPUS GATE: 26 fixed plans (test_sql's differential
 *      generator shapes: scan x3 kinds / filter / agg / agg-hash / sort /
 *      limit / join inner+left+semi+anti / CTE temp / window + the
 *      planner-v2 shapes) where EVERY node's [rows=N] is checked against
 *      a brute-force count computed from the model arrays — and the
 *      ROOT count must equal a_exec_run's emitted row count exactly
 *   3. determinism: the full corpus re-analyzed; outputs byte-identical
 *   4. random differential: 120 seeded random WHERE/ORDER/LIMIT queries
 *      (the test_sql generator, verbatim shapes) — ANALYZE root count ==
 *      a_exec_run count, plus the mirror-fidelity and byte-determinism
 *      checks per query
 *
 * The brute-force model is INDEPENDENT of the engine: the same arrays
 * that were committed to the db are folded in-test (filters, distinct
 * groups, join pair loops) under the frozen semantics. The corpus law:
 *   - filter count <= child count (and the structural law for every
 *     single-kid kind)
 *   - agg count == brute-force group count; join count == brute-force
 *     output rows — exact per-node equality, not just the root
 *   - ANALYZE output minus " [rows=N]" == a_plan_explain byte-for-byte
 *     (the renderer mirrors plan.c's explain_rec)
 *
 * Push-based caveat, pinned by entries 11-13: a node refused at an
 * early-stop boundary still counts the row it pushed (LIMIT 50 over a
 * sort: sort=51, limit=50; LIMIT 0: scan=1, limit=0) — the census
 * measures what the executor actually pushed through the boundary.
 *
 * Exit 0; last line "test_explain_analyze: N/N passed".
 */
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "btree.h"
#include "pool.h"
#include "jit.h"
#include "interp.h"
#include "catalog.h"
#include "cluster.h"
#include "rls.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "explain.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 2-node cluster harness ============================ */
/* (same pump shape as test_sql.c / test_planner_v2.c: plans build
 * against the catalog; rows live in a standalone sim db) */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();
}
static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}

static u64 g_wid;
static int g_wpresent;
static ACatalog* g_wcat;

static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static int cond_table(void){
    ATableDef d;
    int rc = a_catalog_get(g_wcat, g_wid, &d);
    return g_wpresent ? rc == A_OK : rc == A_ERR_NOTFOUND;
}
static int cond_count2(void){
    for (int i = 0; i < 2; i++){
        if (a_catalog_count(g_ccat[i]) != (int)g_wid) return 0;
    }
    return 1;
}

static AEnv* g_sqlenv;
static ADb* g_sqldb;
static u64 g_tid_diff, g_tid_ta, g_tid_tb, g_tid_docs;

extern u64 a_sql_band(u64 table_id);   /* plan.c */

#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0x4A1EC70 + (u64)i, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/xanode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    ACatalog* lc = g_ccat[lead];

    struct { const char* name; u64* id; } tdef[] = {
        { "diff", &g_tid_diff },
        { "ta",   &g_tid_ta },
        { "tb",   &g_tid_tb },
        { "docs", &g_tid_docs },
    };
    for (u32 i = 0; i < sizeof tdef / sizeof tdef[0]; i++){
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "%s", tdef[i].name);
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        if (strcmp(tdef[i].name, "docs") == 0){
            /* vector-column table: the unbound-$n refusal vehicle */
            d.ncols = 3;
            snprintf(d.cols[0].name, 32, "id");
            snprintf(d.cols[1].name, 32, "embedding");
            d.cols[1].type = A_COL_VECTOR;
            snprintf(d.cols[2].name, 32, "body");
            d.cols[2].type = A_COL_STR;
        }
        u64 id = 0;
        CK(a_catalog_create_table(lc, &d, &id) == A_OK, "create %s",
           tdef[i].name);
        *tdef[i].id = id;
        g_wid = id; g_wpresent = 1;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node0",
           tdef[i].name);
        g_wcat = g_ccat[1];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node1",
           tdef[i].name);
    }
    CK(m_pump(cond_count2, 1500) == 0, "counter not applied");

    /* band sanity: distinct, outside the reserved catalog/branch bands */
    u64 tids[4] = { g_tid_diff, g_tid_ta, g_tid_tb, g_tid_docs };
    for (u32 i = 0; i < 4; i++){
        u64 b = a_sql_band(tids[i]) >> 40;
        CK(!(b >= 0x7D0000ull && b < 0x7F0000ull), "band %llx reserved",
           (unsigned long long)b);
        for (u32 j = 0; j < i; j++)
            CK(a_sql_band(tids[i]) != a_sql_band(tids[j]), "band collision");
    }
    return 0;
}

static void cluster_teardown(void){
    for (int i = 0; i < 2; i++){
        if (g_ccat[i]) a_catalog_close(g_ccat[i]);
        if (g_cnode[i]) a_node_close(g_cnode[i]);
        if (g_cenv[i]) a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
}

/* ===================== standalone db seeding ============================= */

static int db_put_rows(ADb* db, u64 tid, const u64* k, const u64* v, u64 n){
    u64 band = a_sql_band(tid);
    AWalOp ops[32];
    u64 done = 0;
    while (done < n){
        u32 b = 0;
        while (b < 32 && done + b < n){
            ops[b].op = AWAL_PUT;
            ops[b].k = band | k[done + b];
            ops[b].v = v[done + b];
            b++;
        }
        u64 tx;
        CK(a_db_commit(db, b, ops, &tx) == A_OK, "seed commit");
        done += b;
    }
    return 0;
}

/* the model: exactly the arrays committed to the db (diff mirrors
 * test_sql's distribution — the generator shapes' reference domain) */
static u64 g_dk[2000], g_dv[2000];
static u64 g_tak[500], g_tav[500];
static u64 g_tbk[100], g_tbv[100];

static int seed_standalone(void){
    g_sqlenv = a_env_sim_new(0x4A1, 900);
    CK(g_sqlenv != NULL, "sim env sqldb");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_sqldb = a_db_open(g_sqlenv, "/xandb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");

    {
        ARng r = a_rng_seed(0xD1FF, 42);
        for (u64 i = 0; i < 2000; i++){
            g_dk[i] = i;
            g_dv[i] = a_rng_next(&r) % 4096;
        }
        CK(db_put_rows(g_sqldb, g_tid_diff, g_dk, g_dv, 2000) == 0,
           "seed diff");
    }
    for (u64 i = 0; i < 500; i++){ g_tak[i] = i; g_tav[i] = i * 10 + 1; }
    CK(db_put_rows(g_sqldb, g_tid_ta, g_tak, g_tav, 500) == 0, "seed ta");
    for (u64 i = 0; i < 100; i++){ g_tbk[i] = i * 5; g_tbv[i] = i * 35 + 2; }
    CK(db_put_rows(g_sqldb, g_tid_tb, g_tbk, g_tbv, 100) == 0, "seed tb");
    return 0;
}

/* ===================== helpers =========================================== */

typedef struct Sink {
    u64* k; u64* v;
    u64 n, cap;
    u64 agg_val; u32 agg_n;
    int rc;
} Sink;

static int sinkfn(void* c, const AExecOut* b){
    Sink* s = (Sink*)c;
    if (b->agg_n || b->agg_val || b->n == 0){
        s->agg_val = b->agg_val;
        s->agg_n = b->agg_n;
    }
    if (s->n + b->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + b->n) nc *= 2;
        s->k = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        s->v = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        s->cap = nc;
    }
    for (u32 i = 0; i < b->n; i++){
        s->k[s->n] = b->rows[i].key;
        s->v[s->n] = b->rows[i].val;
        s->n++;
    }
    return 0;
}

static int plan_query(const char* sql, APlan** out){
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
    if (rc != A_OK){
        printf("parse failed: %s @%u: %s\n", sql, epos, err);
        return rc;
    }
    rc = a_plan_build(g_ccat[0], st, NULL, out);
    a_sql_free(st);
    return rc;
}

static int run_plan(ADb* db, const APlan* p, u64 asof, Sink* s){
    memset(s, 0, sizeof *s);
    return a_exec_run(db, p, asof, sinkfn, s);
}

/* ---- analyze output parsing ---- */

typedef struct Line { u32 depth; char kind[24]; u64 rows; } Line;

static int parse_analyze(const char* buf, Line* ln, u32 max, u32* nout){
    *nout = 0;
    const char* q = buf;
    while (*q){
        if (*nout >= max) return -1;
        u32 depth = 0;
        while (*q == ' '){ depth++; q++; }
        ln[*nout].depth = depth / 2;
        const char* e = q;
        while (*e && *e != '(' && *e != ' ' && *e != '\n') e++;
        u32 len = (u32)(e - q);
        if (len == 0 || len >= 24) return -1;
        memcpy(ln[*nout].kind, q, len);
        ln[*nout].kind[len] = '\0';
        const char* r = strstr(q, "[rows=");
        const char* nl = strchr(q, '\n');
        if (!r || !nl || r > nl) return -1;   /* every line is annotated */
        ln[*nout].rows = strtoull(r + 6, NULL, 10);
        (*nout)++;
        q = nl + 1;
    }
    return 0;
}

/* strip " [rows=N]" — analyze output must reduce to a_plan_explain's.
 * alpha D1: both renderers emit " [est=N]" on catalog-table scans and
 * the annotation is NOT stripped: it must match on both sides, so the
 * byte-equality law still catches any renderer drift in the estimate
 * line itself. */
static void strip_rows(const char* in, char* out, u32 cap){
    u32 o = 0;
    const char* q = in;
    while (*q && o + 1 < cap){
        if (q[0]==' ' && q[1]=='[' && q[2]=='r' && q[3]=='o' &&
            q[4]=='w' && q[5]=='s' && q[6]=='='){
            while (*q && *q != ']') q++;
            if (*q) q++;
            continue;
        }
        out[o++] = *q++;
    }
    out[o] = '\0';
}

static int single_kid_kind(const char* k){
    return strcmp(k, "P_FILTER")==0 || strcmp(k, "P_PROJECT")==0 ||
           strcmp(k, "P_AGG")==0 || strcmp(k, "P_AGG_HASH")==0 ||
           strcmp(k, "P_SORT")==0 || strcmp(k, "P_LIMIT")==0 ||
           strcmp(k, "P_WINDOW")==0 || strcmp(k, "P_SCAN_TEMP")==0;
}

/* ===================== the corpus (26 fixed plans) ======================= */
/* rows[] are filled from the model by fill_rows — brute force, computed
 * independently of the engine. kinds[] are the planner's (already gated
 * by test_sql / test_planner_v2 canonicals). */

typedef struct Ent {
    const char* sql;
    const char* kinds[8];
    u32 nk;
    u64 rows[8];
} Ent;

static Ent g_ent[26] = {
  { "SELECT * FROM diff",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE k = 42",
    { "P_SCAN_BTREE" }, 1, {0} },
  { "SELECT * FROM diff WHERE k >= 500 AND k < 1500",
    { "P_SCAN_BTREE" }, 1, {0} },
  { "SELECT * FROM diff WHERE v < 100",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE v BETWEEN 100 AND 200",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE k IN (1, 22, 333)",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE NOT (v < 2048)",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE CASE WHEN k < 1000 THEN v ELSE k END > 4000",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE v LIKE 'a%'",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff WHERE (k + v) % 7 = 3",
    { "P_SCAN_JIT" }, 1, {0} },
  { "SELECT * FROM diff ORDER BY v DESC LIMIT 50",
    { "P_LIMIT", "P_SORT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM diff ORDER BY k + v LIMIT 30 OFFSET 10",
    { "P_LIMIT", "P_SORT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM diff LIMIT 0",
    { "P_LIMIT", "P_SCAN_JIT" }, 2, {0} },
  { "SELECT COUNT(*) FROM diff",
    { "P_AGG", "P_SCAN_JIT" }, 2, {0} },
  { "SELECT SUM(v) FROM diff",
    { "P_AGG", "P_SCAN_JIT" }, 2, {0} },
  { "SELECT COUNT(*) FROM diff GROUP BY v",
    { "P_AGG", "P_SCAN_JIT" }, 2, {0} },
  { "SELECT SUM(v) FROM diff GROUP BY k HAVING SUM(v) > 1",
    { "P_FILTER", "P_AGG", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT COUNT(*) FROM diff GROUP BY k % 2, v % 3",
    { "P_AGG_HASH", "P_SCAN_JIT" }, 2, {0} },
  { "SELECT SUM(v) FROM diff GROUP BY k % 3, v % 5 HAVING SUM(v) > 10",
    { "P_FILTER", "P_AGG_HASH", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM ta INNER JOIN tb ON ta.k = tb.k",
    { "P_JOIN_HASH", "P_SCAN_JIT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM ta LEFT OUTER JOIN tb ON ta.k = tb.k",
    { "P_JOIN_HASH", "P_SCAN_JIT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM ta SEMI JOIN tb ON ta.k = tb.k",
    { "P_JOIN_HASH", "P_SCAN_JIT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT * FROM ta ANTI JOIN tb ON ta.v = tb.k",
    { "P_JOIN_HASH", "P_SCAN_JIT", "P_SCAN_JIT" }, 3, {0} },
  { "WITH c AS (SELECT k, v FROM diff WHERE v < 99) "
    "SELECT * FROM c JOIN ta ON c.k = ta.k",
    { "P_JOIN_HASH", "P_SCAN_TEMP", "P_SCAN_JIT", "P_SCAN_JIT" }, 4, {0} },
  { "SELECT row_number() OVER (ORDER BY v) FROM diff",
    { "P_WINDOW", "P_SORT", "P_SCAN_JIT" }, 3, {0} },
  { "SELECT rank() OVER (PARTITION BY v % 4 ORDER BY k DESC) FROM diff",
    { "P_WINDOW", "P_SORT", "P_SCAN_JIT" }, 3, {0} },
};

static int fill_rows(void){
    for (u32 id = 0; id < 26; id++){
        Ent* e = &g_ent[id];
        switch (id){
            case 0: e->rows[0] = 2000; break;
            case 1: e->rows[0] = 1; break;
            case 2: e->rows[0] = 1000; break;
            case 3: {
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++) if (g_dv[i] < 100) n++;
                e->rows[0] = n; break;
            }
            case 4: {
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++)
                    if (g_dv[i] >= 100 && g_dv[i] <= 200) n++;
                e->rows[0] = n; break;
            }
            case 5: e->rows[0] = 3; break;
            case 6: {
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++) if (g_dv[i] >= 2048) n++;
                e->rows[0] = n; break;
            }
            case 7: {
                /* CASE WHEN k<1000 THEN v ELSE k END > 4000 (pushed into
                 * the scan cond; the interpreted fallback evaluates it) */
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++){
                    u64 x = g_dk[i] < 1000 ? g_dv[i] : g_dk[i];
                    if (x > 4000) n++;
                }
                e->rows[0] = n; break;
            }
            case 8: {
                /* LIKE 'a%': first LE byte of v is 'a' (97) */
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++)
                    if ((g_dv[i] & 0xFF) == 97) n++;
                e->rows[0] = n; break;
            }
            case 9: {
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++)
                    if (((g_dk[i] + g_dv[i]) % 7) == 3) n++;
                e->rows[0] = n; break;
            }
            /* push-based early stop: the refused boundary row counts */
            case 10: e->rows[0] = 50; e->rows[1] = 51; e->rows[2] = 2000;
                     break;
            case 11: e->rows[0] = 30; e->rows[1] = 41; e->rows[2] = 2000;
                     break;
            case 12: e->rows[0] = 0; e->rows[1] = 1; break;
            /* bare aggregate: exactly one output row */
            case 13: e->rows[0] = 1; e->rows[1] = 2000; break;
            case 14: e->rows[0] = 1; e->rows[1] = 2000; break;
            /* GROUP BY v: one row per distinct v */
            case 15: {
                u8 seen[4096];
                memset(seen, 0, sizeof seen);
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++)
                    if (!seen[g_dv[i]]){ seen[g_dv[i]] = 1; n++; }
                e->rows[0] = n; e->rows[1] = 2000; break;
            }
            /* GROUP BY k (unique): HAVING SUM(v) > 1 keeps rows v > 1 */
            case 16: {
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++) if (g_dv[i] > 1) n++;
                e->rows[0] = n; e->rows[1] = 2000; e->rows[2] = 2000; break;
            }
            /* multi-key groups: distinct (k%2, v%3) */
            case 17: {
                u8 seen[2 * 3];
                memset(seen, 0, sizeof seen);
                u64 n = 0;
                for (u64 i = 0; i < 2000; i++){
                    u32 g = (u32)(g_dk[i] % 2) * 3 + (u32)(g_dv[i] % 3);
                    if (!seen[g]){ seen[g] = 1; n++; }
                }
                e->rows[0] = n; e->rows[1] = 2000; break;
            }
            case 18: {
                u64 sum[3 * 5];
                u8 seen[3 * 5];
                memset(seen, 0, sizeof seen);
                memset(sum, 0, sizeof sum);
                for (u64 i = 0; i < 2000; i++){
                    u32 g = (u32)(g_dk[i] % 3) * 5 + (u32)(g_dv[i] % 5);
                    seen[g] = 1;
                    sum[g] += g_dv[i];
                }
                u64 ng = 0, nh = 0;
                for (u32 g = 0; g < 3 * 5; g++){
                    if (seen[g]){ ng++; if (sum[g] > 10) nh++; }
                }
                e->rows[0] = nh; e->rows[1] = ng; e->rows[2] = 2000; break;
            }
            /* inner: ta.k = tb.k, both unique -> 100 pairs */
            case 19: e->rows[0] = 100; e->rows[1] = 500; e->rows[2] = 100;
                     break;
            /* left: 100 matched + 400 (ta.k, 0) */
            case 20: e->rows[0] = 500; e->rows[1] = 500; e->rows[2] = 100;
                     break;
            /* semi: one row per matching ta row -> 100 */
            case 21: e->rows[0] = 100; e->rows[1] = 500; e->rows[2] = 100;
                     break;
            /* anti on ta.v = tb.k: ta.v = 10i+1 is odd, tb.k is a
             * multiple of 5 -> never matches -> all 500 ta rows */
            case 22: e->rows[0] = 500; e->rows[1] = 500; e->rows[2] = 100;
                     break;
            case 23: {
                /* c = diff WHERE v < 99 (unique k), join c.k = ta.k */
                u64 c99 = 0, x = 0;
                for (u64 i = 0; i < 2000; i++){
                    if (g_dv[i] < 99){
                        c99++;
                        if (g_dk[i] < 500) x++;
                    }
                }
                e->rows[0] = x; e->rows[1] = c99; e->rows[2] = c99;
                e->rows[3] = 500; break;
            }
            case 24: e->rows[0] = 2000; e->rows[1] = 2000; e->rows[2] = 2000;
                     break;
            case 25: e->rows[0] = 2000; e->rows[1] = 2000; e->rows[2] = 2000;
                     break;
        }
    }
    return 0;
}

/* ===================== 1. contract edges ================================ */

/* ============ item 23: EXPLAIN ANALYZE 2.0 ================================
 * The structured rows+ns and the JSON outputs. The 1.0 text byte-law
 * is this file's standing gate (untouched above); 2.0's gates:
 *   - rows2[i] == the 1.0 text's [rows=N] per node (the SAME census)
 *   - the inclusive time law: parent ns >= kid ns; root ns > 0
 *   - the JSON: well-formed, registry op names, rows/ns threaded in
 *   - plain a_plan_json (no measurements) byte-stable per plan       */

static int t_analyze2(void){
    const char* qs[] = {
        "SELECT * FROM diff WHERE k >= 500 AND k < 1500",
        "SELECT SUM(v) FROM diff WHERE v < 2000",
        "SELECT * FROM ta JOIN tb ON ta.k = tb.k LIMIT 5",
        "SELECT k, COUNT(*) FROM diff WHERE k < 1000 GROUP BY k",
    };
    for (u32 qi = 0; qi < sizeof qs / sizeof qs[0]; qi++){
        APlan* p = NULL;
        CK(plan_query(qs[qi], &p) == A_OK, "a2 plan %u", qi);
        /* 1.0 text (the standing byte-law renderer) */
        char text[2048];
        CK(a_plan_explain_analyze(g_sqldb, p, 0, text, sizeof text)
           == A_OK, "a2 analyze1 %u", qi);
        /* 2.0 structured */
        APlanAnalyze2 a2;
        CK(a_plan_analyze2(g_sqldb, p, 0, &a2) == A_OK, "a2 run %u", qi);
        CK(a2.n >= 1 && a2.n <= A_PLAN_A2_MAX, "a2 n %u", a2.n);
        /* rows == the 1.0 census: extract each [rows=N] in pre-order
         * and compare with the struct */
        const char* q = text;
        for (u32 i = 0; i < a2.n; i++){
            const char* r = strstr(q, "[rows=");
            CK(r != NULL, "a2 %u node %u: no [rows=] left", qi, i);
            if (!r) break;
            u64 want = strtoull(r + 6, NULL, 10);
            CK(a2.nodes[i].rows == want,
               "a2 %u node %u (%s): rows %llu vs text %llu — the SAME "
               "census must answer both", qi, i, a2.nodes[i].op,
               (unsigned long long)a2.nodes[i].rows,
               (unsigned long long)want);
            q = strchr(r, '\n');
            if (!q) break;
            q++;
        }
        /* the inclusive time law: every parent >= its kids; root > 0 */
        CK(a2.nodes[0].ns > 0, "a2 %u root ns %llu (the query ran)",
           qi, (unsigned long long)a2.nodes[0].ns);
        for (u32 i = 0; i + 1 < a2.n; i++){
            /* pre-order: a kid of node i is the next node with... use
             * the pointer graph instead — walk kids directly */
        }
        for (u32 i = 0; i < a2.n; i++){
            const APlan* np = a2.nodes[i].node;
            for (int k = 0; k < 2; k++){
                if (!np->kids[k]) continue;
                u64 kns = 0;
                for (u32 j = 0; j < a2.n; j++)
                    if (a2.nodes[j].node == np->kids[k]){ kns = a2.nodes[j].ns; break; }
                CK(a2.nodes[i].ns >= kns,
                   "a2 %u: parent %s ns %llu < kid ns %llu (the "
                   "inclusive law)", qi, a2.nodes[i].op,
                   (unsigned long long)a2.nodes[i].ns,
                   (unsigned long long)kns);
            }
        }
        /* the JSON pair */
        char js[4096];
        CK(a_plan_json(p, js, sizeof js) == A_OK, "a2 json %u", qi);
        /* well-formed walk: braces balance, quotes balance */
        {
            int depth = 0, qcount = 0, ok = 1;
            for (const char* j = js; *j; j++){
                if (*j == '{') depth++;
                else if (*j == '}') depth--;
                else if (*j == '"') qcount++;
                if (depth < 0){ ok = 0; break; }
            }
            CK(ok && depth == 0 && (qcount & 1) == 0,
               "a2 %u json malformed: %s", qi, js);
            CK(strncmp(js, "{\"op\":\"", 7) == 0,
               "a2 %u json starts an op object: %.20s", qi, js);
            CK(strstr(js, a2.nodes[a2.n - 1].op) != NULL,
               "a2 %u json carries the registry op name (want %s in %s)",
               qi, a2.nodes[a2.n - 1].op, js);
            CK(strstr(js, "rows") == NULL,
               "a2 %u plain json carries no measurements", qi);
        }
        CK(a_plan_analyze_json(p, &a2, js, sizeof js) == A_OK,
           "a2 ajson %u", qi);
        CK(strstr(js, "\"rows\":") != NULL && strstr(js, "\"ns\":") != NULL,
           "a2 %u analyze json threads rows+ns: %s", qi, js);
        /* bounded-renderer law: a tiny cap must refuse, not truncate */
        char tiny[8];
        CK(a_plan_json(p, tiny, sizeof tiny) == A_ERR_TOOBIG,
           "a2 %u tiny cap must A_ERR_TOOBIG", qi);
        /* the 1.0 text is UNCHANGED by 2.0's existence: rerun == rerun */
        char text2[2048];
        CK(a_plan_explain_analyze(g_sqldb, p, 0, text2, sizeof text2)
           == A_OK, "a2 rerender %u", qi);
        CK(strcmp(text, text2) == 0, "a2 %u 1.0 text deterministic", qi);
        a_plan_free(p);
    }
    /* arg discipline */
    APlanAnalyze2 a2;
    CK(a_plan_analyze2(NULL, NULL, 0, &a2) == A_ERR_IO, "a2 null db");
    APlan* p0 = NULL;
    CK(plan_query("SELECT * FROM diff", &p0) == A_OK, "a2 plan0");
    CK(a_plan_analyze2(g_sqldb, NULL, 0, &a2) == A_ERR_IO, "a2 null plan");
    CK(a_plan_json(p0, NULL, 0) == A_ERR_IO, "a2 json null buf");
    a_plan_free(p0);
    SEC("item 23 EXPLAIN ANALYZE 2.0: rows==1.0 census, inclusive ns "
        "law, JSON pair, 1.0 text byte-law intact");
}

/* ============ item 22: cardinality feedback ===============================
 * The gate: EXPLAIN estimate error -50% on repeat workloads. The store
 * arms ONLY through the ANALYZE 2.0 channel (a_plan_analyze2); the
 * first look is the uniform-prior estimate, the second look publishes
 * the OBSERVED count — error collapses to exactly zero (the strongest
 * reading of the -50% gate), and reset returns the prior. */

static double est_err(const char* sql, u64 actual){
    APlan* p = NULL;
    if (plan_query(sql, &p) != A_OK) return -1;
    char ex[1024];
    if (a_plan_explain(p, ex, sizeof ex) != A_OK){ a_plan_free(p); return -1; }
    u64 est = 0;
    const char* e = strstr(ex, "[est=");
    if (e) est = strtoull(e + 5, NULL, 10);
    a_plan_free(p);
    return (double)((est > actual ? est - actual : actual - est)) /
           (double)(actual ? actual : 1);
}

static int t_feedback(void){
    a_plan_feedback_reset();
    /* the workload: 16 range shapes over diff (2000 rows, k=0..1999),
     * uniform-prior est = 1024 flat (no ANALYZE stats were taken) */
    static const char* shapes[] = {
        "SELECT * FROM diff WHERE k >= 100 AND k < 160",
        "SELECT * FROM diff WHERE k >= 700 AND k < 710",
        "SELECT * FROM diff WHERE k >= 1900",
        "SELECT * FROM diff WHERE k < 5",
        "SELECT * FROM diff WHERE k >= 0 AND k < 2000",
        "SELECT * FROM diff WHERE k >= 400 AND k < 900",
        "SELECT * FROM diff WHERE k >= 1234 AND k < 1240",
        "SELECT * FROM diff WHERE k >= 50 AND k < 1050",
    };
    const u32 ns = sizeof shapes / sizeof shapes[0];

    /* round 1: the PRIOR's error (the est text read BEFORE the
     * observation arms the store), then the 2.0 run that observes AND
     * records — the ordering is the whole point: measure, then arm */
    double e1[8];
    for (u32 i = 0; i < ns; i++){
        APlan* p = NULL;
        CK(plan_query(shapes[i], &p) == A_OK, "fb plan %u", i);
        char ex0[1024];
        CK(a_plan_explain(p, ex0, sizeof ex0) == A_OK, "fb prior %u", i);
        u64 est0 = 0;
        const char* e0 = strstr(ex0, "[est=");
        if (e0) est0 = strtoull(e0 + 5, NULL, 10);
        APlanAnalyze2 a2;
        CK(a_plan_analyze2(g_sqldb, p, 0, &a2) == A_OK, "fb run %u", i);
        u64 actual = a2.nodes[0].rows;
        a_plan_free(p);
        e1[i] = (double)((est0 > actual ? est0 - actual : actual - est0)) /
                 (double)(actual ? actual : 1);
        CK(e1[i] >= 0, "fb est %u", i);
    }
    /* round 2: every shape's EXPLAIN now publishes the observed count */
    double e2[8];
    for (u32 i = 0; i < ns; i++){
        APlan* p = NULL;
        CK(plan_query(shapes[i], &p) == A_OK, "fb plan2 %u", i);
        APlanAnalyze2 a2;
        CK(a_plan_analyze2(g_sqldb, p, 0, &a2) == A_OK, "fb run2 %u", i);
        u64 actual = a2.nodes[0].rows;
        a_plan_free(p);
        e2[i] = est_err(shapes[i], actual);
    }
    double m1 = 0, m2 = 0;
    for (u32 i = 0; i < ns; i++){ m1 += e1[i]; m2 += e2[i]; }
    m1 /= ns; m2 /= ns;
    printf("    feedback: prior mean est error %.1f%% -> observed %.1f%%\n",
           m1 * 100.0, m2 * 100.0);
    /* the gate: -50% on repeat; the exact-observation channel makes it
     * 0 (assert the gate with margin AND report the collapse) */
    CK(m2 <= m1 * 0.5,
       "feedback must halve the estimate error (%.3f -> %.3f)", m1, m2);
    CK(m2 == 0.0,
       "the observed count IS the estimate (error must be exactly 0)");
    /* reset returns the prior */
    a_plan_feedback_reset();
    {
        double e3 = est_err("SELECT * FROM diff WHERE k >= 700 AND k < 710",
                            10);
        CK(e3 > 0.0, "reset returns the uniform prior (%.3f)", e3);
    }
    /* the est annotation itself now carries the observation: re-arm one
     * shape and check the EXPLAIN text publishes [est=actual] */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM diff WHERE k >= 700 AND k < 710", &p)
           == A_OK, "fb arm plan");
        APlanAnalyze2 a2;
        a_plan_analyze2(g_sqldb, p, 0, &a2);
        a_plan_free(p);
        APlan* p2 = NULL;
        CK(plan_query("SELECT * FROM diff WHERE k >= 700 AND k < 710", &p2)
           == A_OK, "fb re-plan");
        char ex[1024];
        CK(a_plan_explain(p2, ex, sizeof ex) == A_OK, "fb re-explain");
        CK(strstr(ex, "[est=10]") != NULL,
           "the repeat EXPLAIN publishes the observed count: %s", ex);
        a_plan_free(p2);
    }
    a_plan_feedback_reset();   /* leave the store clean for the callers */
    SEC("item 22 cardinality feedback: est error halved (exactly 0 on "
        "the repeat), reset returns the prior");
}

static int t_contract(void){
    APlan* p = NULL;
    CK(plan_query("SELECT * FROM diff", &p) == A_OK, "contract plan");
    char buf[2048];

    CK(a_plan_explain_analyze(NULL, p, 0, buf, sizeof buf) == A_ERR_IO,
       "NULL db");
    CK(a_plan_explain_analyze(g_sqldb, NULL, 0, buf, sizeof buf) == A_ERR_IO,
       "NULL plan");
    CK(a_plan_explain_analyze(g_sqldb, p, 0, NULL, sizeof buf) == A_ERR_IO,
       "NULL buf");
    CK(a_plan_explain_analyze(g_sqldb, p, 0, buf, 0) == A_ERR_IO, "cap 0");

    /* bounded + NUL-terminated on overflow */
    char small[40];
    CK(a_plan_explain_analyze(g_sqldb, p, 0, small, sizeof small)
       == A_ERR_TOOBIG, "small buf TOOBIG");
    CK(small[sizeof small - 1] == '\0', "small buf NUL-terminated");

    /* exact-fit boundary: len chars + NUL fits, len+1 does not */
    CK(a_plan_explain_analyze(g_sqldb, p, 0, buf, sizeof buf) == A_OK,
       "analyze contract plan");
    u32 len = (u32)strlen(buf);
    char* tight = (char*)malloc(len + 1);
    CK(tight != NULL, "oom tight");
    CK(a_plan_explain_analyze(g_sqldb, p, 0, tight, len + 1) == A_OK,
       "exact fit ok");
    CK(strcmp(tight, buf) == 0, "exact fit identical");
    CK(a_plan_explain_analyze(g_sqldb, p, 0, tight, len) == A_ERR_TOOBIG,
       "one-short TOOBIG");
    free(tight);

    /* executor error passthrough with an empty buffer: the vector plan
     * refuses unbound $n honestly (A_ERR_BUSY), ANALYZE must not guess */
    {
        APlan* vp = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3",
                      &vp) == A_OK, "vector plan");
        char b2[256];
        b2[0] = 'x';
        CK(a_plan_explain_analyze(g_sqldb, vp, 0, b2, sizeof b2)
           == A_ERR_BUSY, "analyze passes the executor refusal through");
        CK(b2[0] == '\0', "error path leaves the buffer empty");
        a_plan_free(vp);
    }

    a_plan_free(p);
    SEC("contract edges");
}

/* ===================== 2. the corpus gate =============================== */

static char g_saved[26][2048];
static u32 g_saved_n;

static int corpus_pass(int save){
    char buf[2048];
    char exp[2048];
    char stripped[2048];
    Line ln[32];
    u32 nln;

    for (u32 id = 0; id < 26; id++){
        Ent* e = &g_ent[id];
        APlan* p = NULL;
        int rc = plan_query(e->sql, &p);
        CK(rc == A_OK && p != NULL, "corpus %u plan rc=%d (%s)", id, rc,
           e->sql);

        /* ---- the differential law: root count == a_exec_run's count */
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "corpus %u exec (%s)", id,
           e->sql);
        CK(a_plan_explain_analyze(g_sqldb, p, 0, buf, sizeof buf) == A_OK,
           "corpus %u analyze (%s)", id, e->sql);
        CK(parse_analyze(buf, ln, 32, &nln) == 0, "corpus %u parse", id);
        CK(nln == e->nk, "corpus %u: %u lines want %u (%s)", id, nln,
           e->nk, e->sql);
        CK(ln[0].depth == 0, "corpus %u root depth", id);
        if (getenv("A_XAN_DUMP"))
            printf("--- corpus %u: %s\n%s", id, e->sql, buf);
        if (save){
            snprintf(g_saved[id], sizeof g_saved[id], "%s", buf);
        } else {
            CK(strcmp(buf, g_saved[id]) == 0,
               "determinism: corpus %u output changed across reruns", id);
        }

        /* root rows == the executor's emitted row count (exact) */
        if (ln[0].rows != s.n){
            printf("DIFFERENTIAL corpus %u: analyze root=%llu exec=%llu "
                   "(%s)\n", id, (unsigned long long)ln[0].rows,
                   (unsigned long long)s.n, e->sql);
            g_fail++;
            free(s.k); free(s.v);
            a_plan_free(p);
            return 1;
        }
        g_pass++;

        /* ---- full-tree brute force: kinds + per-node rows */
        for (u32 i = 0; i < nln; i++){
            if (strcmp(ln[i].kind, e->kinds[i]) != 0){
                printf("KIND corpus %u node %u: %s want %s (%s)\n", id, i,
                       ln[i].kind, e->kinds[i], e->sql);
                g_fail++;
                free(s.k); free(s.v);
                a_plan_free(p);
                return 1;
            }
            if (ln[i].rows != e->rows[i]){
                printf("ROWS corpus %u node %u (%s): analyze=%llu "
                       "brute=%llu (%s)\n", id, i, ln[i].kind,
                       (unsigned long long)ln[i].rows,
                       (unsigned long long)e->rows[i], e->sql);
                g_fail++;
                free(s.k); free(s.v);
                a_plan_free(p);
                return 1;
            }
        }
        g_pass++;

        /* ---- structural law: single-kid nodes emit <= their child */
        for (u32 i = 0; i < nln; i++){
            if (single_kid_kind(ln[i].kind)){
                if (i + 1 >= nln || ln[i + 1].depth != ln[i].depth + 1){
                    printf("LAYOUT corpus %u node %u (%s)\n", id, i,
                           e->sql);
                    g_fail++;
                    free(s.k); free(s.v);
                    a_plan_free(p);
                    return 1;
                }
                if (ln[i].rows > ln[i + 1].rows){
                    printf("LAW corpus %u: %s rows=%llu > child=%llu (%s)\n",
                           id, ln[i].kind, (unsigned long long)ln[i].rows,
                           (unsigned long long)ln[i + 1].rows, e->sql);
                    g_fail++;
                    free(s.k); free(s.v);
                    a_plan_free(p);
                    return 1;
                }
            }
        }
        g_pass++;

        /* ---- mirror fidelity: analyze minus [rows=N] == explain */
        CK(a_plan_explain(p, exp, sizeof exp) == A_OK, "corpus %u explain",
           id);
        strip_rows(buf, stripped, sizeof stripped);
        if (strcmp(stripped, exp) != 0){
            printf("MIRROR corpus %u:\n--- analyze-stripped ---\n%s"
                   "--- explain ---\n%s\n", id, stripped, exp);
            g_fail++;
            free(s.k); free(s.v);
            a_plan_free(p);
            return 1;
        }
        g_pass++;

        if (save && id == 25) g_saved_n = 26;

        free(s.k); free(s.v);
        a_plan_free(p);
    }
    return 0;
}

static int t_corpus(void){
    CK(fill_rows() == 0, "fill model");
    CK(corpus_pass(1) == 0, "corpus pass");
    printf("    corpus: 26 plans, per-node counts == brute force, "
           "root == exec\n");
    SEC("corpus gate (26 plans, full-tree brute force)");
}

/* ===================== 3. determinism ==================================== */

static int t_determinism(void){
    CK(g_saved_n == 26, "corpus outputs saved");
    CK(corpus_pass(0) == 0, "corpus rerun");
    printf("    determinism: 26 re-analyzed plans byte-identical "
           "(counts stable; no times rendered)\n");
    SEC("determinism (rerun byte-identical)");
}

/* ===================== 4. random differential ============================ */
/* test_sql's WHERE/ORDER/LIMIT generator, verbatim shapes; the checks are
 * root-count == exec, mirror fidelity and byte determinism per query. */

static int t_random(u64 seed){
    ARng rng = a_rng_seed(seed, 0xD1FF);
    char sql[512];
    char buf[2048], buf2[2048], exp[2048], stripped[2048];
    Line ln[32];
    u32 nln;
    for (int t = 0; t < 120; t++){
        sql[0] = '\0';
        strcat(sql, "SELECT * FROM diff WHERE ");
        int npred = 1 + (int)(a_rng_next(&rng) % 3);
        char one[160];
        for (int p = 0; p < npred; p++){
            if (p) strcat(sql, (a_rng_next(&rng) & 1) ? " AND " : " OR ");
            u64 shape = a_rng_next(&rng) % 10;
            switch (shape){
                case 0: case 1: case 2:
                    snprintf(one, sizeof one, "k %s %llu",
                             (const char*[]){"=", "!=", "<", "<=", ">", ">="}
                             [a_rng_below32(&rng, 6)],
                             (unsigned long long)(a_rng_next(&rng) % 2200));
                    break;
                case 3: case 4:
                    snprintf(one, sizeof one, "v %s %llu",
                             (const char*[]){"=", "!=", "<", "<=", ">", ">="}
                             [a_rng_below32(&rng, 6)],
                             (unsigned long long)(a_rng_next(&rng) % 4096));
                    break;
                case 5:
                    snprintf(one, sizeof one, "v BETWEEN %llu AND %llu",
                             (unsigned long long)(a_rng_next(&rng) % 3000),
                             (unsigned long long)(3000 + a_rng_next(&rng) % 1500));
                    break;
                case 6:
                    snprintf(one, sizeof one, "k IN (%llu, %llu, %llu)",
                             (unsigned long long)(a_rng_next(&rng) % 2000),
                             (unsigned long long)(a_rng_next(&rng) % 2000),
                             (unsigned long long)(a_rng_next(&rng) % 2000));
                    break;
                case 7:
                    snprintf(one, sizeof one, "(k + v) %% %llu %s %llu",
                             (unsigned long long)(3 + a_rng_below32(&rng, 10)),
                             (a_rng_next(&rng) & 1) ? "=" : ">",
                             (unsigned long long)(a_rng_next(&rng) % 2000));
                    break;
                case 8:
                    snprintf(one, sizeof one, "NOT (v %s %llu)",
                             (const char*[]){"<", "<=", ">"}
                             [a_rng_below32(&rng, 3)],
                             (unsigned long long)(a_rng_next(&rng) % 4096));
                    break;
                default:
                    snprintf(one, sizeof one,
                             "CASE WHEN k < 1000 THEN v ELSE k END %s %llu",
                             (a_rng_next(&rng) & 1) ? ">" : "<=",
                             (unsigned long long)(a_rng_next(&rng) % 4096));
                    break;
            }
            if (npred > 1 && (shape == 5 || shape == 6)){
                char paren[168];
                snprintf(paren, sizeof paren, "(%s)", one);
                strcat(sql, paren);
            } else {
                strcat(sql, one);
            }
        }
        int norder = (a_rng_next(&rng) % 3 == 0) ? 0 :
                     (1 + (int)(a_rng_next(&rng) % 2));
        const char* ocols[3] = { "k", "v", "k + v" };
        if (norder){
            strcat(sql, " ORDER BY ");
            for (int o = 0; o < norder; o++){
                if (o) strcat(sql, ", ");
                snprintf(one, sizeof one, "%s %s",
                         ocols[a_rng_below32(&rng, 3)],
                         (a_rng_next(&rng) & 1) ? "ASC" : "DESC");
                strcat(sql, one);
            }
        }
        int haslim = (a_rng_next(&rng) % 4) != 0;
        u64 lim = 0, off = 0;
        if (haslim){
            lim = a_rng_below32(&rng, 41);
            snprintf(one, sizeof one, " LIMIT %llu", (unsigned long long)lim);
            strcat(sql, one);
            if (a_rng_next(&rng) % 2){
                off = a_rng_below32(&rng, 26);
                snprintf(one, sizeof one, " OFFSET %llu",
                         (unsigned long long)off);
                strcat(sql, one);
            }
        }

        APlan* plan = NULL;
        int rc = plan_query(sql, &plan);
        CK(rc == A_OK, "rand plan %d rc=%d (%s)", t, rc, sql);
        Sink s;
        CK(run_plan(g_sqldb, plan, 0, &s) == A_OK, "rand exec %d (%s)", t,
           sql);
        CK(a_plan_explain_analyze(g_sqldb, plan, 0, buf, sizeof buf) == A_OK,
           "rand analyze %d (%s)", t, sql);
        CK(parse_analyze(buf, ln, 32, &nln) == 0 && nln >= 1,
           "rand parse %d", t);
        if (ln[0].rows != s.n){
            printf("DIFFERENTIAL rand %d: analyze root=%llu exec=%llu (%s)\n",
                   t, (unsigned long long)ln[0].rows, (unsigned long long)s.n,
                   sql);
            g_fail++;
            free(s.k); free(s.v);
            a_plan_free(plan);
            return 1;
        }
        g_pass++;
        /* determinism: a second analyze run is byte-identical */
        CK(a_plan_explain_analyze(g_sqldb, plan, 0, buf2, sizeof buf2)
           == A_OK, "rand analyze2 %d", t);
        CK(strcmp(buf, buf2) == 0, "rand determinism %d", t);
        /* mirror fidelity */
        CK(a_plan_explain(plan, exp, sizeof exp) == A_OK, "rand explain %d",
           t);
        strip_rows(buf, stripped, sizeof stripped);
        CK(strcmp(stripped, exp) == 0, "rand mirror %d (%s)", t, sql);

        free(s.k); free(s.v);
        a_plan_free(plan);
    }
    printf("    random: 120 queries, root==exec, mirror+byte-determinism\n");
    SEC("random differential (120 queries)");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    u64 seed = 0x4A1;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_explain_analyze: seed %llx\n", (unsigned long long)seed);
    setvbuf(stdout, NULL, _IONBF, 0);

    if (cluster_setup()) goto done;
    if (seed_standalone()) goto done;

    if (t_contract()) goto done;
    if (t_corpus()) goto done;
    if (t_analyze2()) goto done;
    if (t_feedback()) goto done;
    if (t_determinism()) goto done;
    if (t_random(seed)) goto done;

done:
    if (g_sqldb) a_db_close(g_sqldb);
    if (g_sqlenv) a_env_free(g_sqlenv);
    cluster_teardown();

    printf("test_explain_analyze: %u/%u passed\n", g_pass,
           g_pass + g_fail);
    return g_fail ? 1 : 0;
}

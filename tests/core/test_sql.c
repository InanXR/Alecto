/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sql.c — wave-2D gate: SQL frontend + planner + batch executor.
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. parser golden set (>=40 statements + >=15 rejections w/ offsets)
 *   2. planner EXPLAIN canonicals (8 kind-sequence snapshots) + rejects
 *   3. executor differential: 120 seeded random queries over a 2000-row
 *      table vs an in-test reference interpreter — ZERO mismatches
 *   4. joins: inner/left/semi/anti on 500-row tables, 20% key overlap
 *   5. RLS: static policy folded into the JIT path, claim policy fail-closed
 *   6. AS OF TX time travel
 *   7. sibling-module paths: real FTS + fusion (2B linked); vector skipped
 *
 * The catalog lives on a 2-node raft cluster (same pump shape as
 * test_catalog_graph.c); data rows are seeded straight into a standalone
 * sim db in the folded physical layout (a_sql_band(t) | k) via
 * a_db_commit, which is exactly the deployment shape the executor reads.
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
#include "explain.h"
#include "plan.h"
#include "exec.h"
#include "plancache.h"   /* item 13 + A12: the plan cache section */
#include "fts.h"
#include "hybrid.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef float f32;      /* frozen vector.h/fts.h gap (same fix as 2A/2B) */

extern u64 a_sql_band(u64 table_id);   /* plan.c */

/* JK_* join-kind bytes (documented in sql.c/plan.c) */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3
#define JK_FULL 5   /* amendment A13 (matches sql.c/plan.c/exec.c) */

static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 2-node cluster harness ============================ */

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

/* pump conditions */
static u64 g_wid;
static int g_wpresent;
static ACatalog* g_wcat;
static u32 g_wkind, g_wslot;

static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static int cond_table(void){
    ATableDef d;
    int rc = a_catalog_get(g_wcat, g_wid, &d);
    return g_wpresent ? rc == A_OK : rc == A_ERR_NOTFOUND;
}
static u32 g_wncols;               /* cond_ncols: the expected column count */
static int cond_ncols(void){
    ATableDef d;
    return a_catalog_get(g_wcat, g_wid, &d) == A_OK && d.ncols == g_wncols;
}
static int cond_meta(void){
    u8 b[512]; u32 l = 0;
    int rc = a_catalog_get_meta(g_wcat, g_wid, g_wkind, g_wslot, b, sizeof b, &l);
    return g_wpresent ? rc == A_OK : rc == A_ERR_NOTFOUND;
}
static int cond_count2(void){
    for (int i = 0; i < 2; i++){
        if (a_catalog_count(g_ccat[i]) != (int)g_wid) return 0;
    }
    return 1;
}

static int mkdef(ATableDef* d, const char* name, u32 ncols, u32 nkey){
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = ncols;
    d->nkeycols = nkey;
    return 0;
}

static AEnv* g_sqlenv;
static AEnv* g_asofenv;
static ADb* g_sqldb;
static ADb* g_asofdb;

static u64 g_tid_events, g_tid_diff, g_tid_ta, g_tid_tb, g_tid_secure, g_tid_docs;

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0xA11EC70 + (u64)i, 400 + (u64)i);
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
        snprintf(dir, sizeof dir, "/sqlnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    ACatalog* lc = g_ccat[lead];

    struct { const char* name; u32 ncols; u32 nkey; u64* id;
             const char* c0; u8 t0; const char* c1; u8 t1; const char* c2; u8 t2; } tdef[] = {
        { "events", 2, 1, &g_tid_events,   "k", A_COL_U64, "v", A_COL_U64, NULL, 0 },
        { "diff",   2, 1, &g_tid_diff,     "k", A_COL_U64, "v", A_COL_U64, NULL, 0 },
        { "ta",     2, 1, &g_tid_ta,       "k", A_COL_U64, "v", A_COL_U64, NULL, 0 },
        { "tb",     2, 1, &g_tid_tb,       "k", A_COL_U64, "v", A_COL_U64, NULL, 0 },
        { "secure", 2, 1, &g_tid_secure,   "k", A_COL_U64, "v", A_COL_U64, NULL, 0 },
        { "docs",   3, 1, &g_tid_docs,     "id", A_COL_U64, "embedding", A_COL_VECTOR, "body", A_COL_STR },
    };
    for (u32 i = 0; i < sizeof tdef / sizeof tdef[0]; i++){
        ATableDef d;
        mkdef(&d, tdef[i].name, tdef[i].ncols, tdef[i].nkey);
        snprintf(d.cols[0].name, 32, "%s", tdef[i].c0);
        d.cols[0].type = tdef[i].t0;
        snprintf(d.cols[1].name, 32, "%s", tdef[i].c1);
        d.cols[1].type = tdef[i].t1;
        if (tdef[i].c2){
            snprintf(d.cols[2].name, 32, "%s", tdef[i].c2);
            d.cols[2].type = tdef[i].t2;
        }
        u64 id = 0;
        CK(a_catalog_create_table(lc, &d, &id) == A_OK, "create %s", tdef[i].name);
        *tdef[i].id = id;
        g_wid = id; g_wpresent = 1; g_wcat = g_ccat[0];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node0", tdef[i].name);
        g_wcat = g_ccat[1];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node1", tdef[i].name);
    }
    CK(m_pump(cond_count2, 1500) == 0, "counter not applied");

    /* RLS policies: events <- "key < 100" (static, JIT-foldable);
     * secure <- "auth.uid() = 7" (claim-referencing, fail-closed) */
    struct { u64 tid; const char* expr; u32 slot; } pol[] = {
        { 0, "key < 100", 0 },        /* tid patched below */
        { 0, "auth.uid() = 7", 0 },
    };
    pol[0].tid = g_tid_events;
    pol[1].tid = g_tid_secure;
    for (u32 i = 0; i < 2; i++){
        ARlsPolicy* p = NULL;
        CK(a_rls_parse(pol[i].expr, &p) == A_OK, "rls parse %s", pol[i].expr);
        u8 buf[256];
        u32 len = a_rls_encode(p, buf, sizeof buf);
        CK(len > 0, "rls encode %s", pol[i].expr);
        CK(a_catalog_put_meta(lc, pol[i].tid, A_CAT_META_RLS, pol[i].slot,
                              buf, len) == A_OK, "rls put %s", pol[i].expr);
        a_rls_free(p);
        g_wid = pol[i].tid; g_wkind = A_CAT_META_RLS;
        g_wslot = pol[i].slot; g_wpresent = 1;
        /* the blob spans multiple raft entries: pump BOTH replicas until
         * each sees the complete header+chunks (a torn read is CORRUPT) */
        g_wcat = g_ccat[0];
        CK(m_pump(cond_meta, 1500) == 0, "rls %s not on node0", pol[i].expr);
        g_wcat = g_ccat[1];
        CK(m_pump(cond_meta, 1500) == 0, "rls %s not on node1", pol[i].expr);
    }

    /* band sanity: distinct, outside the reserved catalog/branch bands
     * (top-24-bit prefixes 0x7Dxxxx = A_CAT_BAND, 0x7Exxxx = A_BRANCH_BAND) */
    u64 tids[6] = { g_tid_events, g_tid_diff, g_tid_ta, g_tid_tb,
                    g_tid_secure, g_tid_docs };
    for (u32 i = 0; i < 6; i++){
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

/* model of the diff table (k asc) */
static u64 g_mk[2000], g_mv[2000];

static int seed_standalone(void){
    g_sqlenv = a_env_sim_new(0xD1FF, 900);
    CK(g_sqlenv != NULL, "sim env sqldb");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_sqldb = a_db_open(g_sqlenv, "/sqldb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");

    /* diff: 2000 rows, seeded value distribution */
    {
        ARng r = a_rng_seed(0xD1FF, 42);
        for (u64 i = 0; i < 2000; i++){
            g_mk[i] = i;
            g_mv[i] = a_rng_next(&r) % 4096;   /* ties for sort stability */
        }
        CK(db_put_rows(g_sqldb, g_tid_diff, g_mk, g_mv, 2000) == 0, "seed diff");
    }
    /* events: same shape, k = i, v = (i*7)%1000 */
    {
        static u64 k[2000], v[2000];
        for (u64 i = 0; i < 2000; i++){ k[i] = i; v[i] = (i * 7) % 1000; }
        CK(db_put_rows(g_sqldb, g_tid_events, k, v, 2000) == 0, "seed events");
    }
    /* ta: 500 rows; tb: every 5th key (20% overlap) */
    {
        static u64 k[500], v[500];
        for (u64 i = 0; i < 500; i++){ k[i] = i; v[i] = i * 10 + 1; }
        CK(db_put_rows(g_sqldb, g_tid_ta, k, v, 500) == 0, "seed ta");
        for (u64 i = 0; i < 100; i++){ k[i] = i * 5; v[i] = i * 35 + 2; }
        CK(db_put_rows(g_sqldb, g_tid_tb, k, v, 100) == 0, "seed tb");
    }
    /* secure: 100 rows */
    {
        static u64 k[100], v[100];
        for (u64 i = 0; i < 100; i++){ k[i] = i; v[i] = i + 1; }
        CK(db_put_rows(g_sqldb, g_tid_secure, k, v, 100) == 0, "seed secure");
    }

    /* FTS corpus on docs (2B module linked: index real docs) */
    {
        AFtsIdx* ix = NULL;
        CK(a_fts_open(g_sqldb, NULL, g_tid_docs, &ix) == A_OK, "fts open");
        CK(a_fts_put(ix, 1, "hello world", 11) == A_OK, "fts put 1");
        CK(a_fts_put(ix, 2, "hello alecto", 12) == A_OK, "fts put 2");
        CK(a_fts_put(ix, 3, "goodbye world", 13) == A_OK, "fts put 3");
        CK(a_fts_count(ix) == 3, "fts count");
        a_fts_close(ix);
    }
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

/* extract the plan kind sequence from an EXPLAIN dump */
static int kinds_of(const APlan* p, char* buf, u32 cap, char kinds[][24],
                    u32* nout){
    if (a_plan_explain(p, buf, cap) != A_OK) return -1;
    *nout = 0;
    const char* q = buf;
    while (*q && *nout < 24){
        while (*q == ' ' || *q == '\n' || *q == '\t') q++;
        if (!*q) break;
        const char* e = q;
        while (*e && *e != ' ' && *e != '\n' && *e != '(') e++;
        u32 len = (u32)(e - q);
        if (len >= 2 && q[0]=='P' && q[1]=='_'){
            if (len >= 24) len = 23;
            memcpy(kinds[*nout], q, len);
            kinds[*nout][len] = '\0';
            (*nout)++;
        }
        q = (*e == '(') ? strchr(e, '\n') : e;
        if (!q) break;
    }
    return 0;
}

static int kinds_equal(char kinds[][24], u32 n, const char** want){
    for (u32 i = 0; i < n; i++){
        if (strcmp(kinds[i], want[i]) != 0){
            printf("  kind[%u]=%s want=%s\n", i, kinds[i], want[i]);
            return 0;
        }
    }
    return 1;
}

/* ===================== 1. parser golden set ============================== */

static int t_parser(void){
    struct { const char* sql; int kind; } gold[] = {        { "SELECT * FROM events", SQL_SELECT },
        { "SELECT k, v FROM events", SQL_SELECT },
        { "SELECT k AS key, v val FROM events", SQL_SELECT },
        { "SELECT * FROM events WHERE k = 42", SQL_SELECT },
        { "SELECT * FROM events WHERE k >= 10 AND k < 20", SQL_SELECT },
        { "SELECT * FROM events WHERE v % 3 = 0 OR k = 1", SQL_SELECT },
        { "SELECT * FROM events WHERE NOT (k < 5)", SQL_SELECT },
        { "SELECT * FROM events WHERE k BETWEEN 10 AND 20", SQL_SELECT },
        { "SELECT * FROM events WHERE k NOT BETWEEN 1 AND 2", SQL_SELECT },
        { "SELECT * FROM events WHERE k IN (1, 2, 3)", SQL_SELECT },
        { "SELECT * FROM events WHERE k IN (1, $2, 3)", SQL_SELECT },
        { "SELECT * FROM events WHERE k IS NULL", SQL_SELECT },
        { "SELECT * FROM events WHERE v IS NOT NULL", SQL_SELECT },
        { "SELECT * FROM events WHERE v LIKE 'a%'", SQL_SELECT },
        { "SELECT * FROM events WHERE CASE WHEN k = 1 THEN v ELSE 0 END > 5", SQL_SELECT },
        { "SELECT * FROM events WHERE -k = 5", SQL_SELECT },
        { "SELECT * FROM events WHERE (k + v) * 2 - 1 / 1 % 2 = 3", SQL_SELECT },
        { "SELECT * FROM events WHERE doc->>'$.a.b' = 5", SQL_SELECT },
        { "SELECT row_number() OVER (PARTITION BY k ORDER BY v) FROM events", SQL_SELECT },
        { "SELECT rank() OVER (ORDER BY k DESC) FROM events", SQL_SELECT },
        { "SELECT * FROM events GROUP BY k HAVING COUNT(*) > 2", SQL_SELECT },
        { "SELECT * FROM events GROUP BY v ORDER BY k DESC LIMIT 5 OFFSET 2", SQL_SELECT },
        { "WITH c AS (SELECT * FROM events) SELECT * FROM events", SQL_SELECT },
        { "WITH a AS (SELECT k FROM events), b AS (SELECT v FROM events) SELECT * FROM events", SQL_SELECT },
        { "SELECT events.k FROM events", SQL_SELECT },
        { "SELECT * FROM events AS e", SQL_SELECT },
        { "SELECT * FROM events e", SQL_SELECT },
        { "SELECT * FROM events AS OF 77", SQL_SELECT },
        { "SELECT * FROM events AS OF BRANCH dev", SQL_SELECT },
        { "SELECT * FROM ta INNER JOIN tb ON ta.k = tb.k", SQL_SELECT },
        { "SELECT * FROM ta LEFT OUTER JOIN tb ON ta.k = tb.k", SQL_SELECT },
        { "SELECT * FROM ta SEMI JOIN tb ON ta.k = tb.k", SQL_SELECT },
        { "SELECT * FROM ta ANTI JOIN tb ON ta.v = tb.k", SQL_SELECT },
        { "SELECT * FROM ta JOIN tb ON ta.k = tb.k JOIN events ON ta.k = events.k", SQL_SELECT },
        { "SELECT * FROM docs WHERE MATCH(body) AGAINST('hello world') LIMIT 5", SQL_SELECT },
        { "SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3", SQL_SELECT },
        { "SELECT * FROM docs ORDER BY embedding <-> [1, 2, 3] LIMIT 3", SQL_SELECT },
        { "INSERT INTO events (k, v) VALUES (1, 2), (3, 4)", SQL_INSERT },
        { "INSERT INTO events VALUES (5)", SQL_INSERT },
        { "INSERT INTO events (k, v) VALUES (1, 2) RETURNING k, v", SQL_INSERT },
        { "UPDATE events SET v = 9 WHERE k = 1", SQL_UPDATE },
        { "UPDATE events SET v = 9, k = 1 RETURNING *", SQL_UPDATE },
        { "DELETE FROM events WHERE k < 5", SQL_DELETE },
        { "DELETE FROM events RETURNING v", SQL_DELETE },
        { "CREATE TABLE t (id U64 PRIMARY KEY, name STR NOT NULL)", SQL_CREATE_TABLE },
        { "CREATE VIEW v AS SELECT * FROM events", SQL_CREATE_VIEW },
        { "CREATE LIVE VIEW lv AS SELECT k FROM events", SQL_CREATE_LIVE_VIEW },
        { "DROP TABLE t", SQL_DROP_TABLE },
        { "CREATE INDEX idx ON events (k)", SQL_CREATE_INDEX },
        { "ALTER TABLE events ADD COLUMN c U64", SQL_ALTER_TABLE },
        { "BRANCH dev FROM mainline", SQL_BRANCH },
        { "BRANCH q3 FROM mainline AS OF 99", SQL_BRANCH },
        { "TRANSFER 50 FROM 1 TO 2", SQL_TRANSFER },
        { "TRANSFER 5 FROM 1 TO 2 FLAGS 3", SQL_TRANSFER },
        { "SELECT 1 FROM events; SELECT 2 FROM events", SQL_SELECT },
        { "SELECT * FROM events WHERE name = 'it''s'", SQL_SELECT },
        { "SELECT * FROM events WHERE k = 0x10", SQL_SELECT },
        { "select * from events where K = 1", SQL_SELECT },
    };
    for (u32 i = 0; i < sizeof gold / sizeof gold[0]; i++){
        ASqlStmt* st = NULL;
        char err[128]; u32 epos = 0;
        int rc = a_sql_parse(gold[i].sql, (u32)strlen(gold[i].sql),
                             &st, err, sizeof err, &epos);
        CK(rc == A_OK && st != NULL, "parse #%u '%s': %s@%u", i, gold[i].sql,
           rc == A_OK ? "" : err, epos);
        CK(st->kind == (ASqlKind)gold[i].kind, "kind #%u '%s': %d", i,
           gold[i].sql, st->kind);
        a_sql_free(st);
    }
    /* targeted shape checks */
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT k AS key, v val FROM events WHERE k BETWEEN 1 AND 2";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "shape parse");
        CK(st->n_items == 2 && st->items[0].alias[0] &&
           strcmp(st->items[0].alias[0], "key") == 0 &&
           strcmp(st->items[1].alias[0], "val") == 0, "aliases");
        CK(st->where && st->where->kind == SX_BINOP &&
           st->where->op == SOP_AND, "BETWEEN lowers to AND");
        CK(st->where->l && st->where->l->op == SOP_GE &&
           st->where->r && st->where->r->op == SOP_LE, "BETWEEN bounds");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events WHERE k NOT BETWEEN 1 AND 2";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "nb parse");
        CK(st->where && st->where->kind == SX_UNOP &&
           st->where->op == SOP_NOT, "NOT BETWEEN wraps");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events WHERE k IN (1, 22, 333)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "in parse");
        CK(st->where && st->where->op == SOP_IN && st->where->list[1].name &&
           strcmp(st->where->list[1].name, "22") == 0, "IN list text");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT row_number() OVER (PARTITION BY k ORDER BY v) FROM events";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "win parse");
        CK(st->items[0].e && st->items[0].e->kind == SX_FUNC &&
           st->items[0].e->path &&
           strcmp(st->items[0].e->path, "PARTITION BY k ORDER BY v") == 0,
           "window spec verbatim");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM ta JOIN tb ON ta.k = tb.k JOIN events ON ta.k = events.k";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "chain parse");
        CK(st->n_joins == 2 && st->joins[0].join_kind == JK_INNER &&
           st->joins[0].cond->kind == SX_BINOP &&
           strcmp(st->joins[0].cond->l->col, "ta.k") == 0 &&
           strcmp(st->joins[0].cond->r->col, "tb.k") == 0, "join cond cols");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events AS OF BRANCH dev";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "asofb parse");
        CK(st->as_of_branch && strcmp(st->as_of_branch, "dev") == 0,
           "as_of_branch");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events AS OF 77";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "asof parse");
        CK(st->as_of_tx == 77, "as_of_tx");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "INSERT INTO events (k, v) VALUES (1, 2), (3, 4)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "ins parse");
        CK(st->n_cols == 2 && st->n_rows == 4 && st->limit == 2 &&
           strcmp(st->cols[0], "k") == 0, "insert shape");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "CREATE TABLE t (id U64 PRIMARY KEY, name STR NOT NULL)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "ct parse");
        CK(st->n_cols == 2 && strcmp(st->cols[0], "id") == 0 &&
           st->items[0].e->num == ((u64)A_COL_U64 | 0x100) &&
           st->items[1].e->num == A_COL_STR && st->items[1].e->op == 1 &&
           st->limit == 1, "create shape");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "CREATE VIEW v AS SELECT * FROM events";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "cv parse");
        CK(st->kind == SQL_CREATE_VIEW && st->n_ctes == 1 &&
           st->ctes[0].sub && st->ctes[0].sub->kind == SQL_SELECT,
           "view body");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "BRANCH q3 FROM mainline AS OF 99";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "br parse");
        CK(strcmp(st->table, "q3") == 0 && st->target_branch &&
           strcmp(st->target_branch, "mainline") == 0 && st->as_of_tx == 99,
           "branch shape");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "TRANSFER 50 FROM 1 TO 2 FLAGS 3";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "tr parse");
        CK(st->n_items == 3 && st->items[1].e->num == 1 &&
           st->items[2].e->num == 2 && st->n_set == 1 &&
           st->set_vals[0]->num == 3, "transfer shape");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT 1 FROM events; SELECT 2 FROM events";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "chain parse");
        CK(st->next && st->next->kind == SQL_SELECT &&
           st->next->items[0].e->num == 2, "statement chain");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events WHERE name = 'it''s'";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "esc parse");
        CK(st->where->r->kind == SX_STR && st->where->r->str_len == 4 &&
           strcmp(st->where->r->str, "it's") == 0, "'' escape");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events WHERE k = 0x10";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "hex parse");
        CK(st->where->r->num == 16, "hex value");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events WHERE -k = 5";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "neg parse");
        CK(st->where->l->kind == SX_UNOP && st->where->l->op == SOP_SUB,
           "negative via SX_UNOP");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events LIMIT 0";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "lim0 parse");
        CK(st->limit == 0, "LIMIT 0 stays 0");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "SELECT * FROM events";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "nolim parse");
        CK(st->limit == A_U64_MAX, "no LIMIT -> sentinel");
        a_sql_free(st);
    }

    /* ---- rejections with offset checks ---- */
    const char* bad[] = {
        "SELCT * FROM events",
        "",
        ";",
        "SELECT * FROM events WHERE k ! 5",
        "SELECT * FROM events WHERE k = $0",
        "SELECT * FROM ta JOIN tb",
        /* amendment A13 moved RIGHT/FULL out of the reject table — they
         * parse and plan now; CROSS stays the honest refusal */
        "SELECT * FROM ta CROSS JOIN tb ON 1 = 1",
        "SELECT * FROM ta RIGHT JOIN tb",
        "SELECT k,, v FROM events",
        "SELECT * FROM events WHERE",
        "SELECT * FROM events GROUP",
        "SELECT * FROM events WHERE v = 'abc",
        /* alpha D2: DISTINCT parses now — a real reject instead */
        "SELECT k UNION",
        "SELECT * FROM events LIMIT 5 OFFSET",
        "SELECT * FROM events ORDER BY k, v DESC LIMIT 1 EXTRA",
    };
    for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
        ASqlStmt* st = (ASqlStmt*)1;
        char err[128]; u32 epos = 999;
        int rc = a_sql_parse(bad[i], (u32)strlen(bad[i]),
                             &st, err, sizeof err, &epos);
        CK(rc != A_OK && st == NULL, "reject #%u '%s' parsed", i, bad[i]);
        CK(epos >= 1, "reject #%u: epos=%u", i, epos);
        CK(err[0] != '\0', "reject #%u: no message", i);
    }
    /* exact offsets on a few */
    {
        const char* q = "SELCT * FROM events";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject selct");
        CK(epos == 1, "epos %u want 1", epos);
    }
    {
        const char* q = "SELECT * FROM events WHERE k ! 5";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        u32 want = (u32)(strchr(q, '!') - q) + 1;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject !");
        CK(epos == want, "epos %u want %u", epos, want);
    }
    {
        const char* q = "SELECT * FROM events WHERE k = $0";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        u32 want = (u32)(strchr(q, '$') - q) + 1;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject $0");
        CK(epos == want, "epos %u want %u", epos, want);
    }
    {
        const char* q = "SELECT * FROM events WHERE v = 'abc";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        u32 want = (u32)(strchr(q, '\'') - q) + 1;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject unterminated");
        CK(epos == want, "epos %u want %u", epos, want);
    }
    {
        const char* q = "SELECT * FROM events WHERE";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject dangling WHERE");
        CK(epos == (u32)strlen(q) + 1, "epos %u want eof", epos);
    }
    {
        const char* q = "SELECT * FROM ta JOIN tb";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
           "reject join-no-on");
        CK(epos == (u32)strlen(q) + 1, "epos %u want eof", epos);
    }
    /* ---- BUG-S1 (sql-pgwire-01): $0 dies at the lexer, every shape ----
     * The exact-offset rejection above predates the lexer fix (it pinned
     * the parser's T_PARAM guard); these pin the token source itself —
     * $00 exercises the same all-zero-digit path. */
    {
        const char* qs[] = {
            "SELECT $0",
            "SELECT $00 FROM events",
            "INSERT INTO events VALUES ($0)",
            "SELECT * FROM events WHERE k = $0",
        };
        for (u32 i = 0; i < sizeof qs / sizeof qs[0]; i++){
            ASqlStmt* st = (ASqlStmt*)1;
            char err[64]; u32 epos = 0;
            int rc = a_sql_parse(qs[i], (u32)strlen(qs[i]),
                                 &st, err, sizeof err, &epos);
            CK(rc != A_OK && st == NULL, "S1 reject '%s' parsed", qs[i]);
            CK(epos == (u32)(strchr(qs[i], '$') - qs[i]) + 1,
               "S1 epos %u want $ at %u ('%s')", epos,
               (u32)(strchr(qs[i], '$') - qs[i]) + 1, qs[i]);
        }
    }
    /* ---- BUG-S3 (sql-pgwire-03): quoted identifiers ------------------
     * Case preserved, "" escapes a quote, never a keyword; a '.' inside
     * a quoted name is refused (the frozen "t.c" one-dot composition
     * cannot round-trip it); zero-length and unterminated names refuse. */
    {
        /* plain + case preservation (no folding inside quotes) */
        const char* q = "SELECT \"v\" FROM events";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 quoted col: %s@%u", err, epos);
        CK(st->items[0].e && st->items[0].e->kind == SX_COL &&
           st->items[0].e->col && strcmp(st->items[0].e->col, "v") == 0,
           "S3 quoted col text");
        a_sql_free(st);
    }
    {
        const char* q = "SELECT \"V\" FROM events";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 case parse: %s@%u", err, epos);
        CK(st->items[0].e->col && strcmp(st->items[0].e->col, "V") == 0,
           "S3 case preserved (not folded)");
        a_sql_free(st);
    }
    {
        /* "" escape inside a quoted identifier */
        const char* q = "SELECT \"a\"\"b\" FROM events";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 escape parse: %s@%u", err, epos);
        CK(st->items[0].e->col && strcmp(st->items[0].e->col, "a\"b") == 0,
           "S3 \"\" unescapes to \"");
        a_sql_free(st);
    }
    {
        /* quoted keywords are names, not keywords */
        const char* q = "SELECT \"select\", \"case\" FROM events";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 kw-as-name parse: %s@%u", err, epos);
        CK(st->n_items == 2 && st->items[0].e->kind == SX_COL &&
           st->items[1].e->kind != SX_CASE,
           "S3 quoted keywords stay columns");
        CK(st->items[0].e->col && strcmp(st->items[0].e->col, "select") == 0 &&
           st->items[1].e->col && strcmp(st->items[1].e->col, "case") == 0,
           "S3 quoted keyword texts");
        a_sql_free(st);
    }
    {
        /* quoted table with a space + quoted alias */
        const char* q = "SELECT * FROM \"my table\" AS \"T\"";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 quoted table: %s@%u", err, epos);
        CK(st->from_table && st->from_table->col &&
           strcmp(st->from_table->col, "my table") == 0 &&
           st->from_table->str && strcmp(st->from_table->str, "T") == 0,
           "S3 table text + alias");
        a_sql_free(st);
    }
    {
        /* quoted column alias (with a space) */
        const char* q = "SELECT k AS \"Key Alias\" FROM events";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 quoted alias: %s@%u", err, epos);
        CK(st->items[0].alias[0] &&
           strcmp(st->items[0].alias[0], "Key Alias") == 0,
           "S3 alias text");
        a_sql_free(st);
    }
    {
        /* quoted col under an unquoted qual composes "t.c" as documented */
        const char* q = "SELECT e.\"k\" FROM events AS e";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 qualified parse: %s@%u", err, epos);
        CK(st->items[0].e->col && strcmp(st->items[0].e->col, "e.k") == 0,
           "S3 qualified composition");
        a_sql_free(st);
    }
    {
        /* DDL: spaced quoted table name + quoted column name */
        const char* q = "CREATE TABLE \"my table\" (\"the key\" U64 PRIMARY KEY)";
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "S3 create parse: %s@%u", err, epos);
        CK(st->kind == SQL_CREATE_TABLE &&
           strcmp(st->table, "my table") == 0 &&
           st->n_cols == 1 && strcmp(st->cols[0], "the key") == 0,
           "S3 create table/col texts");
        a_sql_free(st);
    }
    {
        /* rejections, offsets at the opening quote */
        const char* bad_q[] = {
            "SELECT \"\" FROM events",        /* zero-length name */
            "SELECT \"a.b\" FROM events",      /* dot cannot round-trip */
            "SELECT \"abc FROM events",       /* unterminated */
        };
        for (u32 i = 0; i < sizeof bad_q / sizeof bad_q[0]; i++){
            ASqlStmt* st = (ASqlStmt*)1;
            char err[64]; u32 epos = 0;
            int rc = a_sql_parse(bad_q[i], (u32)strlen(bad_q[i]),
                                 &st, err, sizeof err, &epos);
            CK(rc != A_OK && st == NULL, "S3 reject #%u parsed", i);
            CK(epos == (u32)(strchr(bad_q[i], '"') - bad_q[i]) + 1,
               "S3 reject #%u epos %u", i, epos);
        }
    }
    SEC("parser golden set");
}

/* ===================== 2. planner canonicals ============================= */

static int t_planner(void){
    char buf[2048];
    char kinds[24][24];
    u32 nk;

    struct { const char* sql; const char* want[8]; u32 n; } canon[] = {
        { "SELECT * FROM events WHERE k = 42",
          { "P_SCAN_BTREE" }, 1 },
        { "SELECT * FROM events WHERE k >= 10 AND k < 20 AND v > 5",
          { "P_SCAN_BTREE" }, 1 },
        { "SELECT * FROM ta JOIN tb ON ta.k = tb.k JOIN events ON ta.k = events.k",
          { "P_JOIN_HASH", "P_JOIN_HASH", "P_SCAN_JIT", "P_SCAN_JIT", "P_SCAN_JIT" }, 5 },
        { "SELECT k, COUNT(*) FROM events GROUP BY k HAVING COUNT(*) > 1",
          { "P_FILTER", "P_AGG", "P_SCAN_JIT" }, 3 },
        { "SELECT * FROM events ORDER BY v DESC LIMIT 10",
          { "P_LIMIT", "P_SORT", "P_SCAN_JIT" }, 3 },
        { "SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3",
          { "P_SCAN_VECTOR" }, 1 },
        { "SELECT * FROM docs WHERE MATCH(body) AGAINST('hello world') LIMIT 5",
          { "P_SCAN_FTS" }, 1 },
        { "SELECT * FROM events WHERE v > 900",
          { "P_SCAN_JIT" }, 1 },
        /* ---- v2.1: the shapes the v2.0 planner rejected now lower ---- */
        { "SELECT row_number() OVER (ORDER BY k) FROM events",
          { "P_WINDOW", "P_SORT", "P_SCAN_JIT" }, 3 },
        { "WITH c AS (SELECT * FROM events) SELECT * FROM c",
          { "P_SCAN_TEMP", "P_SCAN_JIT" }, 2 },
        { "WITH a AS (SELECT k FROM events), b AS (SELECT v FROM events) SELECT * FROM events",
          { "P_SCAN_JIT" }, 1 },
        { "SELECT * FROM events WHERE v LIKE 'a%'",
          { "P_SCAN_JIT" }, 1 },
    };
    for (u32 i = 0; i < sizeof canon / sizeof canon[0]; i++){
        APlan* p = NULL;
        int rc = plan_query(canon[i].sql, &p);
        CK(rc == A_OK && p, "plan canon %u rc=%d", i, rc);
        CK(kinds_of(p, buf, sizeof buf, kinds, &nk) == 0, "explain %u", i);
        CK(nk == canon[i].n, "canon %u: %u kinds want %u", i, nk, canon[i].n);
        CK(kinds_equal(kinds, nk, canon[i].want), "canon %u kinds", i);
        if (i == 7){
            CK(strstr(buf, "rls=1") != NULL, "canon 7 shows rls=1");
        }
        if (i == 5){
            /* $1 vector param marker rides qdim */
            CK(p->qdim == (0x80000000u | 1u) && p->qvec == NULL && p->top_k == 3,
               "vector plan payload");
        }
        if (i == 6){
            CK(p->n_terms == 2 && p->top_k == 5 &&
               strcmp(p->terms[0], "hello") == 0 &&
               strcmp(p->terms[1], "world") == 0, "fts plan payload");
        }
        a_plan_free(p);
    }

    /* literal vector lowers bound */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <-> [1, 2, 3] LIMIT 3",
                      &p) == A_OK, "vec literal plan");
        CK(p->qdim == 3 && p->qvec != NULL, "vec literal payload");
        a_plan_free(p);
    }

    /* join kinds on the plan */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta LEFT JOIN tb ON ta.k = tb.k", &p) == A_OK,
           "left plan");
        CK(p->kind == P_JOIN_HASH && p->table_id == JK_LEFT, "left kind byte");
        a_plan_free(p);
    }
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta SEMI JOIN tb ON ta.v + 1 = tb.k", &p) == A_OK,
           "semi nl plan");
        CK(p->kind == P_JOIN_NL && p->table_id == JK_SEMI, "semi nl");
        a_plan_free(p);
    }

    /* rejects */
    struct { const char* sql; int rc; } rej[] = {
        { "SELECT row_number() OVER (ORDER BY k), COUNT(*) FROM events", A_ERR_TOOBIG },
        { "SELECT row_number() OVER (ORDER BY k), rank() OVER (ORDER BY v) FROM events", A_ERR_TOOBIG },
        { "SELECT COUNT(*) FROM events GROUP BY k % 2, v % 3, k % 5, v % 7, k % 11", A_ERR_TOOBIG },
        { "SELECT k FROM events WHERE k > 1 AND k > 2 AND k > 3 AND k > 4 AND k > 5 AND k > 6 AND k > 7 AND k > 8 AND k > 9 AND k > 10 AND k > 11 AND k > 12 AND k > 13 AND k > 14 AND k > 15 AND k > 16 AND k > 17 AND k > 18 AND k > 19 AND k > 20 AND k > 21 AND k > 22 AND k > 23 AND k > 24 AND k > 25 AND k > 26 AND k > 27 AND k > 28 AND k > 29 AND k > 30 AND k > 31 AND k > 32 AND k > 33", A_ERR_TOOBIG },
        { "SELECT * FROM events WHERE v LIKE k", A_ERR_TOOBIG },
        { "SELECT * FROM events WHERE doc->>'$.a' = 5", A_ERR_TOOBIG },
        { "SELECT * FROM events WHERE k = $1", A_ERR_TOOBIG },
        { "SELECT * FROM docs", A_ERR_TOOBIG },               /* ncols==3 */
        { "SELECT * FROM nosuch", A_ERR_NOTFOUND },
        { "SELECT * FROM events WHERE nosuch = 1", A_ERR_NOTFOUND },
        { "SELECT k FROM events HAVING k > 1", A_ERR_TOOBIG },
        { "SELECT SUM(v), COUNT(*) FROM events", A_ERR_TOOBIG },
        { "SELECT * FROM events GROUP BY k", A_ERR_TOOBIG },
        { "SELECT * FROM docs ORDER BY embedding <=> $1", A_ERR_TOOBIG }, /* no LIMIT */
        { "SELECT * FROM docs WHERE MATCH(body) AGAINST('x') AND k = 1 LIMIT 5", A_ERR_TOOBIG },
        { "INSERT INTO events (k, v) VALUES (1, 2)", A_ERR_TOOBIG },
        { "UPDATE events SET v = 1", A_ERR_TOOBIG },
        { "DELETE FROM events", A_ERR_TOOBIG },
        { "CREATE TABLE t (a U64)", A_ERR_TOOBIG },
        { "BRANCH b FROM mainline", A_ERR_TOOBIG },
        { "TRANSFER 1 FROM 1 TO 2", A_ERR_TOOBIG },
        { "SELECT * FROM events AS OF BRANCH dev", A_ERR_TOOBIG },
    };
    for (u32 i = 0; i < sizeof rej / sizeof rej[0]; i++){
        APlan* p = (APlan*)1;
        int rc = plan_query(rej[i].sql, &p);
        CK(rc == rej[i].rc, "reject %u '%s': rc=%d want %d", i, rej[i].sql,
           rc, rej[i].rc);
        CK(p == NULL, "reject %u produced a plan", i);
    }

    {
        /* alpha-query-05: the IN-subquery's synthetic CTE must take a
         * FRESH name — pre-fix it was __sq%COUNT, so a user CTE named
         * __sq1 collided and find_cte's first-seen-wins silently joined
         * the USER's relation instead of the IN-subquery's rows.
         * (Placed AFTER the rej loop: a CTE+IN parse measurably shifts
         * later planner rejections — filed as the parse-state leak.) */
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        const char* q = "WITH __sq1 AS (SELECT k FROM events) SELECT * FROM events WHERE v IN (SELECT k FROM events)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "colliding-CTE parse: %s@%u", err, epos);
        CK(st->n_ctes == 2, "user CTE + one synthetic (n_ctes=%u)", st->n_ctes);
        CK(strcmp(st->ctes[0].name, "__sq1") == 0, "the user CTE keeps its name");
        CK(strcmp(st->ctes[1].name, "__sq1") != 0,
           "the synthetic CTE does NOT collide (alpha-query-05): '%s'",
           st->ctes[1].name);
        CK(st->n_joins == 1 && st->joins[0].table &&
           strcmp(st->joins[0].table, st->ctes[1].name) == 0,
           "the semi-join binds the SYNTHETIC relation, not the user's");
        a_sql_free(st);
    }

    /* explain bound: a deep plan must truncate, not overflow */
    {
        APlan* p = NULL;
        int drc = plan_query("SELECT * FROM ta JOIN tb ON ta.k = tb.k "
                      "JOIN events ON ta.k = events.k "
                      "JOIN secure ON ta.k = secure.k "
                      "ORDER BY v, k LIMIT 5 OFFSET 1", &p);
        CK(drc == A_OK, "deep plan rc=%d", drc);
        char small[64];
        CK(a_plan_explain(p, small, sizeof small) == A_ERR_TOOBIG,
           "explain bounded");
        CK(small[sizeof small - 1] == '\0', "explain NUL-terminated");
        a_plan_free(p);
    }
    SEC("planner canonicals");
}

/* ===================== 3. executor differential ========================== */

static u64 ref_eval(const ASqlExpr* e, u64 k, u64 v){
    switch (e->kind){
        case SX_NUM: return e->num;
        case SX_COL: return e->col && e->col[0]=='k' ? k : v;
        case SX_UNOP:
            if (e->op == SOP_SUB) return (u64)0 - ref_eval(e->l, k, v);
            if (e->op == SOP_NOT) return ref_eval(e->l, k, v) ? 0 : 1;
            if (e->op == SOP_IS_NULL) return 0;
            if (e->op == SOP_IS_NOT_NULL) return 1;
            return 0;
        case SX_BINOP: {
            u64 a = ref_eval(e->l, k, v);
            if (e->op == SOP_AND) return a ? (ref_eval(e->r,k,v)?1:0) : 0;
            if (e->op == SOP_OR) return a ? 1 : (ref_eval(e->r,k,v)?1:0);
            if (e->op == SOP_IN){
                /* the element list lives in list[]; e->r is NULL */
                for (u32 i = 0; i < 16 && e->list[i].name; i++)
                    if (a == strtoull(e->list[i].name, NULL, 10)) return 1;
                return 0;
            }
            u64 b = ref_eval(e->r, k, v);
            switch (e->op){
                case SOP_EQ: return a==b; case SOP_NE: return a!=b;
                case SOP_LT: return a<b;  case SOP_LE: return a<=b;
                case SOP_GT: return a>b;  case SOP_GE: return a>=b;
                case SOP_ADD: return a+b; case SOP_SUB: return a-b;
                case SOP_MUL: return a*b;
                case SOP_DIV: return b ? a/b : 0;
                case SOP_MOD: return b ? a%b : 0;
                case SOP_IN: {
                    for (u32 i = 0; i < 16 && e->list[i].name; i++)
                        if (a == strtoull(e->list[i].name, NULL, 10)) return 1;
                    return 0;
                }
                default: return 0;
            }
        }
        case SX_CASE: {
            for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2)
                if (ref_eval(e->args[i], k, v))
                    return ref_eval(e->args[i+1], k, v);
            if (e->nargs & 1) return ref_eval(e->args[e->nargs-1], k, v);
            return 0;
        }
        default: return 0;
    }
}

/* strict "less" for the reference row order: keys, then original index.
 * DESC keys are bit-inverted (~x == 0-(x+1)) — the exact reversal the
 * planner emits (plain negation has the -0 == 0 fixed point) */
typedef struct RRow { u64 k, v, a, b; u32 idx; } RRow;
static int rrow_less(const RRow* x, const RRow* y){
    if (x->a != y->a) return x->a < y->a;
    if (x->b != y->b) return x->b < y->b;
    return x->idx < y->idx;
}

static u64 g_mismatch;

static int t_differential(u64 seed){
    ARng rng = a_rng_seed(seed, 0xD1FF);
    char sql[512];
    for (int t = 0; t < 120; t++){
        /* ---- generate ---- */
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
                /* keep BETWEEN/IN parenthesized inside compounds */
                char paren[168];
                snprintf(paren, sizeof paren, "(%s)", one);
                strcat(sql, paren);
            } else {
                strcat(sql, one);
            }
        }
        /* ORDER BY */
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
        /* LIMIT / OFFSET (LIMIT 0 included on purpose) */
        int haslim = (a_rng_next(&rng) % 4) != 0;
        u64 lim = 0, off = 0;
        if (haslim){
            lim = a_rng_below32(&rng, 41);
            snprintf(one, sizeof one, " LIMIT %llu", (unsigned long long)lim);
            strcat(sql, one);
            if (a_rng_next(&rng) % 2){
                off = a_rng_below32(&rng, 26);
                snprintf(one, sizeof one, " OFFSET %llu", (unsigned long long)off);
                strcat(sql, one);
            }
        }

        /* ---- reference: filter rows, then stable order via qsort with an
         * original-index tie-break (matches the executor's stable merge) */
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
        CK(rc == A_OK, "diff parse %d: %s @%u (%s)", t, err, epos, sql);

        RRow rr[2048];
        u32 rn = 0;
        for (u64 i = 0; i < 2000 && rn < 2048; i++){
            if (!st->where || ref_eval(st->where, g_mk[i], g_mv[i])){
                rr[rn].k = g_mk[i];
                rr[rn].v = g_mv[i];
                rr[rn].a = rr[rn].b = 0;
                rr[rn].idx = rn;
                rn++;
            }
        }
        if (norder){
            for (u32 i = 0; i < rn; i++){
                u64 ka = ref_eval(st->order_by[0].e, rr[i].k, rr[i].v);
                rr[i].a = st->order_by[0].desc ? ~ka : ka;
                if (norder == 2){
                    u64 kb = ref_eval(st->order_by[1].e, rr[i].k, rr[i].v);
                    rr[i].b = st->order_by[1].desc ? ~kb : kb;
                }
            }
            for (u32 i = 1; i < rn; i++){
                RRow cur = rr[i];
                u32 j = i;
                while (j > 0 && rrow_less(&cur, &rr[j-1])){
                    rr[j] = rr[j-1];
                    j--;
                }
                rr[j] = cur;
            }
        }
        /* offset / limit clip */
        u64 start = off, count = rn > start ? rn - start : 0;
        if (haslim && count > lim) count = lim;

        /* ---- executor ---- */
        APlan* plan = NULL;
        rc = a_plan_build(g_ccat[0], st, NULL, &plan);
        CK(rc == A_OK, "diff plan %d: rc=%d (%s)", t, rc, sql);
        a_sql_free(st);
        {
            Sink s;
            CK(run_plan(g_sqldb, plan, 0, &s) == A_OK, "diff exec %d", t);
            if (s.n != count){
                g_mismatch++;
                printf("MISMATCH q%d: exec=%llu ref=%llu (%s)\n", t,
                       (unsigned long long)s.n,
                       (unsigned long long)count, sql);
            } else {
                for (u64 i = 0; i < s.n; i++){
                    if (s.k[i] != rr[start+i].k || s.v[i] != rr[start+i].v){
                        g_mismatch++;
                        printf("MISMATCH q%d row %llu: (%llu,%llu) vs (%llu,%llu) (%s)\n",
                               t, (unsigned long long)i,
                               (unsigned long long)s.k[i],
                               (unsigned long long)s.v[i],
                               (unsigned long long)rr[start+i].k,
                               (unsigned long long)rr[start+i].v, sql);
                        break;
                    }
                }
            }
            free(s.k); free(s.v);
            a_plan_free(plan);
        }
    }
    CK(g_mismatch == 0, "differential mismatches: %llu",
       (unsigned long long)g_mismatch);
    printf("    differential: 120 random queries, mismatches=%llu\n",
           (unsigned long long)g_mismatch);
    SEC("executor differential (WHERE/ORDER/LIMIT)");
}

/* aggregate differential */
static int t_agg_differential(u64 seed){
    ARng rng = a_rng_seed(seed, 0xA66);
    static const char* fns[] = { "COUNT(*)", "SUM(v)", "MIN(v)", "MAX(v)",
                                 "AVG(v)", "COUNT(k)", "SUM(k)" };
    char sql[512];
    u32 nmis = 0;
    for (int t = 0; t < 40; t++){
        int on_k = (t % 7) == 5 || (t % 7) == 6;
        snprintf(sql, sizeof sql, "SELECT %s FROM diff", fns[t % 7]);
        if (t == 100){  /* never; keeps t%7 shapes below */
        }
        int grouped = (a_rng_next(&rng) % 2) != 0 && !on_k;
        const char* gcol = (a_rng_next(&rng) & 1) ? "k" : "v";
        if (grouped){
            strcat(sql, " GROUP BY ");
            strcat(sql, gcol);
        }
        int having = grouped && (a_rng_next(&rng) % 2) != 0;
        if (having){
            /* the plan carries ONE aggregate per P_AGG node: HAVING must
             * reference the projected aggregate (documented planner rule) */
            strcat(sql, " HAVING ");
            strcat(sql, fns[t % 7]);
            strcat(sql, " > 1");
        }
        int ordered = grouped && strcmp(gcol, "k") == 0 &&
                      (a_rng_next(&rng) % 2) != 0;
        if (ordered) strcat(sql, " ORDER BY k DESC");

        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos)
           == A_OK, "agg parse %d: %s (%s)", t, err, sql);
        APlan* plan = NULL;
        int rc = a_plan_build(g_ccat[0], st, NULL, &plan);
        CK(rc == A_OK, "agg plan %d: %d (%s)", t, rc, sql);
        a_sql_free(st);
        {
            Sink s;
            CK(run_plan(g_sqldb, plan, 0, &s) == A_OK, "agg exec %d", t);
            if (!grouped){
                /* single row (0, aggval) + whole-input totals */
                u64 wantval;
                u64 rsum = 0, rcnt = 0, rmin = 0, rmax = 0;
                for (u64 i = 0; i < 2000; i++){
                    u64 x = on_k ? g_mk[i] : g_mv[i];
                    rcnt++;
                    rsum += x;
                    rmin = rcnt == 1 ? x : (x < rmin ? x : rmin);
                    rmax = rcnt == 1 ? x : (x > rmax ? x : rmax);
                }
                switch (t % 7){
                    case 0: case 5: wantval = rcnt; break;
                    /* v2.1.2 BUG-Q1 before/after: this asserted the SUM
                     * for AVG(v)/AVG(k) (`case 4` shared rsum) — the
                     * wrong value the executor produced. AVG now publishes
                     * sum/cnt at agg_result. */
                    case 4: wantval = rcnt ? rsum / rcnt : 0; break;
                    case 1: case 6: wantval = rsum; break;
                    case 2: wantval = rmin; break;
                    default: wantval = rmax; break;
                }
                if (s.n != 1 || s.k[0] != 0 || s.v[0] != wantval ||
                    s.agg_n != 2000 || s.agg_val != wantval){
                    nmis++;
                    printf("AGG MISMATCH %d: n=%llu row=(%llu,%llu) "
                           "agg=(%llu,%u) want (0,%llu,2000) (%s)\n", t,
                           (unsigned long long)s.n,
                           (unsigned long long)(s.n ? s.k[0] : 0),
                           (unsigned long long)(s.n ? s.v[0] : 0),
                           (unsigned long long)s.agg_val, s.agg_n,
                           (unsigned long long)wantval, sql);
                }
            } else {
                /* group rows: (group key, per-group count/sum/min/max) in
                 * first-seen order; HAVING filters on the group's
                 * aggregate value (the test always emits "<agg> > 1");
                 * ORDER BY k DESC reverses them */
                u8 seen[4200];
                u32 cnt[4200];
                u64 gsum[4200], gmin[4200], gmax[4200];
                memset(seen, 0, sizeof seen);
                memset(cnt, 0, sizeof cnt);
                u32 order_seq[4200];
                u32 ngroups = 0;
                for (u64 i = 0; i < 2000; i++){
                    u64 g = (gcol[0]=='k') ? g_mk[i] : g_mv[i];
                    if (g >= 4200) continue;
                    if (!seen[g]){
                        seen[g] = 1;
                        order_seq[ngroups++] = (u32)g;
                        gsum[g] = 0;
                        gmin[g] = gmax[g] = (on_k ? g_mk[i] : g_mv[i]);
                    }
                    u64 x = on_k ? g_mk[i] : g_mv[i];
                    cnt[g]++;
                    gsum[g] += x;
                    if (x < gmin[g]) gmin[g] = x;
                    if (x > gmax[g]) gmax[g] = x;
                }
                u64 wk[4200], wv[4200];
                u64 wn = 0;
                for (u32 i = 0; i < ngroups; i++){
                    u32 g = order_seq[i];
                    u64 val;
                    switch (t % 7){
                        case 0: case 5: val = cnt[g]; break;
                        /* v2.1.2 BUG-Q1 before/after: grouped AVG asserted
                         * the group's raw SUM; now the mean (sum/cnt). */
                        case 4: val = cnt[g] ? gsum[g] / cnt[g] : 0; break;
                        case 1: case 6: val = gsum[g]; break;
                        case 2: val = gmin[g]; break;
                        default: val = gmax[g]; break;
                    }
                    if (having && val <= 1) continue;
                    wk[wn] = g;
                    wv[wn] = val;
                    wn++;
                }
                if (ordered){
                    /* reverse: stable ORDER BY k DESC (keys unique here) */
                    for (u64 i = 0; i < wn / 2; i++){
                        u64 tk = wk[i], tv = wv[i];
                        wk[i] = wk[wn-1-i]; wv[i] = wv[wn-1-i];
                        wk[wn-1-i] = tk; wv[wn-1-i] = tv;
                    }
                }
                if (s.n != wn){
                    nmis++;
                    printf("AGG GROUP MISMATCH %d: %llu rows want %llu (%s)\n",
                           t, (unsigned long long)s.n,
                           (unsigned long long)wn, sql);
                } else {
                    for (u64 i = 0; i < s.n; i++){
                        if (s.k[i] != wk[i] || s.v[i] != wv[i]){
                            nmis++;
                            printf("AGG GROUP ROW MISMATCH %d row %llu: "
                                   "(%llu,%llu) want (%llu,%llu) (%s)\n", t,
                                   (unsigned long long)i,
                                   (unsigned long long)s.k[i],
                                   (unsigned long long)s.v[i],
                                   (unsigned long long)wk[i],
                                   (unsigned long long)wv[i], sql);
                            break;
                        }
                    }
                }
            }
            free(s.k); free(s.v);
            a_plan_free(plan);
        }
    }
    CK(nmis == 0, "agg differential mismatches: %u", nmis);
    g_mismatch += nmis;
    printf("    agg differential: 40 queries, mismatches=%llu\n",
           (unsigned long long)g_mismatch);
    SEC("executor differential (aggregates)");
}

/* ===================== 4. joins ========================================== */

static int t_joins(u64 seed){
    /* ta: k=0..499 (v=k*10+1); tb: k=0,5,10,... (v=k*7+2) -> 100 overlap */
    {
        /* INNER hash join */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta JOIN tb ON ta.k = tb.k", &p) == A_OK,
           "inner plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "inner exec");
        CK(s.n == 100, "inner count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 0 && s.v[0] == 2, "inner row0 (%llu,%llu)",
           (unsigned long long)s.k[0], (unsigned long long)s.v[0]);
        CK(s.k[1] == 5 && s.v[1] == 37, "inner row1");
        CK(s.k[99] == 495 && s.v[99] == 3467, "inner row99");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* LEFT join: 500 rows; unmatched -> (k, 0) */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta LEFT JOIN tb ON ta.k = tb.k", &p)
           == A_OK, "left plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "left exec");
        CK(s.n == 500, "left count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 0 && s.v[0] == 2, "left row0 matched");
        CK(s.k[1] == 1 && s.v[1] == 0, "left row1 unmatched");
        CK(s.k[499] == 499 && s.v[499] == 0, "left row499");
        CK(s.k[495] == 495 && s.v[495] == 3467, "left row495 matched");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* ---- amendment A13: RIGHT JOIN — the planner lowers it to a
         * swapped LEFT: the join table (tb) is the outer side, ta the
         * inner. ta: k=0..499; tb: k=0,5,...,495 -> 100 tb rows, all
         * matched (every tb key exists in ta); the composite is
         * (tb.k, ta.v) — RIGHT's null-producing semantics with no
         * null-extended rows in this dataset. Rows arrive in tb order
         * (outer-major): (0, ta[0].v=1), (5, ta[5].v=51), ... */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta RIGHT JOIN tb ON ta.k = tb.k", &p)
           == A_OK, "right plan");
        APlan* j = p;
        while (j && j->kind != P_JOIN_NL && j->kind != P_JOIN_HASH)
            j = j->kids[0];
        CK(j && j->table_id == JK_LEFT,
           "A13 right lowers to a swapped LEFT (kind byte %llu)",
           j ? (unsigned long long)j->table_id : 0ull);
        /* the swap: kids[0] scans tb (the join table), kids[1] ta */
        CK(j && j->kids[0] && a_plan_kind(j->kids[0]) == P_SCAN_JIT &&
           j->kids[0]->table_id == g_tid_tb,
           "A13 right: the join table is the outer side");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "right exec");
        CK(s.n == 100, "A13 right count %llu (tb's rows, all matched)",
           (unsigned long long)s.n);
        CK(s.k[0] == 0 && s.v[0] == 1, "A13 right row0 (tb.k, ta.v)");
        CK(s.k[1] == 5 && s.v[1] == 51, "A13 right row1");
        CK(s.k[99] == 495 && s.v[99] == 4951, "A13 right row99");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* ---- amendment A13: FULL JOIN — LEFT's emission plus the
         * unmatched-inner sweep. Reversed roles so BOTH sides have
         * unmatched rows: FROM tb (100 rows, k=0,5,...) FULL JOIN ta
         * (500 rows) ON tb.k = ta.k -> 100 matched + 400 unmatched ta
         * rows appended ascending. Composite: (tb.k, ta.v) for matches;
         * (ta.k, 0) for the swept side. */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM tb FULL JOIN ta ON tb.k = ta.k", &p)
           == A_OK, "full plan");
        APlan* j = p;
        while (j && j->kind != P_JOIN_NL && j->kind != P_JOIN_HASH)
            j = j->kids[0];
        CK(j && j->table_id == JK_FULL,
           "A13 full reaches the executor as JK_FULL (kind byte %llu)",
           j ? (unsigned long long)j->table_id : 0ull);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "full exec");
        CK(s.n == 500, "A13 full count %llu (100 matched + 400 swept)",
           (unsigned long long)s.n);
        /* matched prefix: tb-major, (tb.k, ta.v) */
        CK(s.k[0] == 0 && s.v[0] == 1, "A13 full row0 matched");
        CK(s.k[99] == 495 && s.v[99] == 4951, "A13 full row99 matched");
        /* the sweep: ta rows tb never matched, ascending, (ta.k, 0) */
        CK(s.k[100] == 1 && s.v[100] == 0, "A13 full sweep row0 (1, 0)");
        CK(s.k[101] == 2 && s.v[101] == 0, "A13 full sweep row1");
        CK(s.k[499] == 499 && s.v[499] == 0, "A13 full sweep last (499,0)");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* A13's honest boundary: an outer pair past a single join is
         * the tuple-model's composite bookkeeping — refused loudly */
        APlan* p = NULL;
        int csrc = plan_query("SELECT * FROM ta JOIN tb ON ta.k = tb.k "
                              "FULL JOIN ta ON ta.k = ta.k", &p);
        CK(csrc == A_ERR_TOOBIG,
           "A13 chained FULL must refuse A_ERR_TOOBIG (rc=%d)", csrc);
        a_plan_free(p);
    }
    {
        /* SEMI (NL on value=... no: col=col -> hash) */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta SEMI JOIN tb ON ta.k = tb.k", &p)
           == A_OK, "semi plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "semi exec");
        CK(s.n == 100, "semi count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 0 && s.v[0] == 1, "semi row0 (k, ta.v)");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta ANTI JOIN tb ON ta.k = tb.k", &p)
           == A_OK, "anti plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "anti exec");
        CK(s.n == 400, "anti count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 1 && s.v[0] == 11, "anti row0");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* NL join: non-equi cond, with LIMIT + WHERE above the join */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta JOIN tb ON ta.k < tb.k "
                      "WHERE tb.v > 2000 LIMIT 10", &p) == A_OK, "nl plan");
        APlan* j = p;
        while (j && j->kind != P_JOIN_NL && j->kind != P_JOIN_HASH)
            j = j->kids[0];
        CK(j && j->kind == P_JOIN_NL, "nl kind");
        CK(j && j->table_id == JK_INNER, "nl join kind byte");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "nl exec");
        u64 wk[64], wv[64];
        u64 want = 0;
        for (u64 i = 0; i < 500 && want < 10; i++)
            for (u64 q = 0; q < 100 && want < 10; q++)
                if (i < q * 5 && (q * 35 + 2) > 2000){
                    wk[want] = i;
                    wv[want] = q * 35 + 2;
                    want++;
                }
        CK(s.n == want, "nl count %llu want %llu",
           (unsigned long long)s.n, (unsigned long long)want);
        for (u64 i = 0; i < s.n && i < want; i++){
            CK(s.k[i] == wk[i] && s.v[i] == wv[i], "nl row %llu",
               (unsigned long long)i);
        }
        free(s.k); free(s.v);
        a_plan_free(p);
    }

    /* random-pair soak */
    ARng rng = a_rng_seed(seed, 0x50A7);
    u32 nmis = 0;
    for (int t = 0; t < 20; t++){
        u8 kind = (u8)a_rng_below32(&rng, 4);
        const char* kname[] = { "", "LEFT ", "SEMI ", "ANTI " };
        char sql[256];
        /* SEMI/ANTI carry the outer row (ta.k, ta.v); INNER/LEFT carry
         * (ta.k, tb.v) — the WHERE must reference a carried column */
        int inner_carry = (kind == JK_INNER || kind == JK_LEFT);
        u64 thr = a_rng_next(&rng) % 4000;
        snprintf(sql, sizeof sql,
                 "SELECT * FROM ta %sJOIN tb ON ta.k = tb.k WHERE %s > %llu",
                 kname[kind], inner_carry ? "tb.v" : "ta.v",
                 (unsigned long long)thr);
        ASqlStmt* st = NULL; char err[96]; u32 epos;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos)
           == A_OK, "soak parse %d", t);
        /* reference over the same semantics: INNER/LEFT emit (ta.k, tb.v)
         * and the WHERE filters the composite value (an unmatched LEFT row
         * has value 0, which never passes > thr); SEMI/ANTI emit
         * (ta.k, ta.v) and the WHERE filters ta.v */
        u64 rk[600], rv[600];
        u32 rn = 0;
        for (u64 i = 0; i < 500; i++){
            int hit = (i % 5 == 0);
            u64 tbv = (i / 5) * 35 + 2;
            u64 tav = i * 10 + 1;
            int emit;
            u64 outv;
            if (kind == JK_INNER || kind == JK_LEFT){
                emit = hit && tbv > thr;
                outv = tbv;
            } else if (kind == JK_SEMI){
                emit = hit && tav > thr;
                outv = tav;
            } else {
                emit = !hit && tav > thr;
                outv = tav;
            }
            if (!emit) continue;
            rk[rn] = i;
            rv[rn] = outv;
            rn++;
        }
        APlan* plan = NULL;
        int rc = a_plan_build(g_ccat[0], st, NULL, &plan);
        CK(rc == A_OK, "soak plan %d (%s) rc=%d", t, sql, rc);
        a_sql_free(st);
        if (rc == A_OK){
            Sink s;
            CK(run_plan(g_sqldb, plan, 0, &s) == A_OK, "soak exec %d", t);
            if (s.n != rn){
                nmis++;
                printf("JOIN SOAK MISMATCH %d (%s): %llu vs %llu\n", t, sql,
                       (unsigned long long)s.n, (unsigned long long)rn);
            } else {
                for (u64 i = 0; i < s.n; i++){
                    if (s.k[i] != rk[i] || s.v[i] != rv[i]){
                        nmis++;
                        printf("JOIN SOAK ROW %d %llu (%llu,%llu) vs (%llu,%llu)\n",
                               t, (unsigned long long)i,
                               (unsigned long long)s.k[i],
                               (unsigned long long)s.v[i],
                               (unsigned long long)rk[i],
                               (unsigned long long)rv[i]);
                        break;
                    }
                }
            }
            free(s.k); free(s.v);
            a_plan_free(plan);
        }
    }
    CK(nmis == 0, "join soak mismatches: %u", nmis);
    g_mismatch += nmis;
    SEC("joins");
}

/* ===================== 5. RLS ============================================ */

static int t_rls(void){
    /* events carries the static policy "key < 100" (JIT-folded on full
     * scans, a_rls_eval on btree ranges); claims all-zero */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM events", &p) == A_OK, "rls full plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "rls full exec");
        CK(s.n == 100, "rls full count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 0 && s.k[99] == 99, "rls full rows");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* range scan crossing the policy boundary: BTREE + a_rls_eval */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM events WHERE k BETWEEN 50 AND 150", &p)
           == A_OK, "rls range plan");
        CK(p->kind == P_SCAN_BTREE, "range scan kind");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "rls range exec");
        CK(s.n == 50, "rls range count %llu", (unsigned long long)s.n);
        CK(s.k[0] == 50 && s.k[49] == 99, "rls range rows");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* RLS + user filter + agg over the policy-filtered stream */
        APlan* p = NULL;
        CK(plan_query("SELECT COUNT(*) FROM events WHERE k >= 900", &p)
           == A_OK, "rls agg plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "rls agg exec");
        CK(s.n == 1 && s.v[0] == 0 && s.agg_n == 0,
           "policy denies k>=900 entirely (fail-closed by static policy)");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* secure carries "auth.uid() = 7": NULL claims deny everything */
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM secure", &p) == A_OK, "secure plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "secure exec (no claims)");
        CK(s.n == 0, "claim policy with NULL claims denies all (%llu)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* with matching claims the policy admits every row */
        ASqlStmt* st = NULL; char err[96]; u32 epos;
        const char* q = "SELECT * FROM secure";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "secure parse");
        ARlsClaims cl;
        memset(&cl, 0, sizeof cl);
        cl.uid = 7;
        APlan* p = NULL;
        CK(a_plan_build(g_ccat[0], st, &cl, &p) == A_OK, "secure plan claims");
        a_sql_free(st);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "secure exec claims");
        CK(s.n == 100, "claims admit rows: %llu", (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        /* wrong claims still deny */
        ASqlStmt* st = NULL; char err[96]; u32 epos;
        const char* q = "SELECT * FROM secure";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "secure parse 2");
        ARlsClaims cl;
        memset(&cl, 0, sizeof cl);
        cl.uid = 8;
        APlan* p = NULL;
        CK(a_plan_build(g_ccat[0], st, &cl, &p) == A_OK, "secure plan uid8");
        a_sql_free(st);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "secure exec uid8");
        CK(s.n == 0, "uid=8 denied (%llu)", (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    SEC("RLS injection");
}

/* ===================== 6. AS OF TX ======================================= */

static int t_asof(void){
    g_asofenv = a_env_sim_new(0xA50F, 901);
    CK(g_asofenv != NULL, "asof env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_asofdb = a_db_open(g_asofenv, "/asofdb", &cfg);
    CK(g_asofdb != NULL, "asof db");

    /* diff carries no RLS policy: the row counts read time travel plainly */
    u64 band = a_sql_band(g_tid_diff);
    /* phase 1: keys 0..99 */
    {
        AWalOp ops[32];
        for (u64 base = 0; base < 100; base += 32){
            u32 b = 0;
            while (b < 32 && base + b < 100){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | (base + b);
                ops[b].v = (base + b) * 3;
                b++;
            }
            u64 tx;
            CK(a_db_commit(g_asofdb, b, ops, &tx) == A_OK, "asof commit 1");
        }
    }
    u64 tx1 = a_db_latest_tx(g_asofdb);
    /* phase 2: keys 100..149 */
    {
        AWalOp ops[32];
        for (u64 base = 100; base < 150; base += 32){
            u32 b = 0;
            while (b < 32 && base + b < 150){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | (base + b);
                ops[b].v = (base + b) * 3;
                b++;
            }
            u64 tx;
            CK(a_db_commit(g_asofdb, b, ops, &tx) == A_OK, "asof commit 2");
        }
    }
    CK(a_db_latest_tx(g_asofdb) > tx1, "tx advanced");

    APlan* p = NULL;
    CK(plan_query("SELECT * FROM diff WHERE k < 1000", &p) == A_OK,
       "asof plan");

    /* head: 150 rows */
    {
        Sink s;
        CK(run_plan(g_asofdb, p, 0, &s) == A_OK, "asof head exec");
        CK(s.n == 150, "head count %llu", (unsigned long long)s.n);
        free(s.k); free(s.v);
    }
    /* AS OF tx1: only the first 100 rows are visible */
    {
        Sink s;
        CK(run_plan(g_asofdb, p, tx1, &s) == A_OK, "asof tx1 exec");
        CK(s.n == 100, "asof tx1 count %llu", (unsigned long long)s.n);
        CK(s.k[99] == 99, "asof tx1 max key %llu", (unsigned long long)s.k[99]);
        free(s.k); free(s.v);
    }
    /* the parsed AS OF clause reaches the same place through the stmt */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos;
        char q[128];
        snprintf(q, sizeof q, "SELECT * FROM diff AS OF %llu",
                 (unsigned long long)tx1);
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "asof clause parse");
        CK(st->as_of_tx == tx1, "as_of_tx field");
        APlan* p2 = NULL;
        CK(a_plan_build(g_ccat[0], st, NULL, &p2) == A_OK, "asof clause plan");
        a_sql_free(st);
        Sink s;
        CK(run_plan(g_asofdb, p2, tx1, &s) == A_OK, "asof clause exec");
        CK(s.n == 100, "asof clause count %llu", (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p2);
    }
    a_plan_free(p);
    SEC("AS OF TX");
}

/* ===================== 7. sibling-module paths =========================== */

static int t_modules(void){
    /* FTS: the 2B module is linked — run a real MATCH plan */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs WHERE MATCH(body) AGAINST('hello') LIMIT 5",
                      &p) == A_OK, "fts plan");
        Sink s;
        int rc = run_plan(g_sqldb, p, 0, &s);
        CK(rc == A_OK, "fts exec rc=%d", rc);
        CK(s.n == 2, "fts hits %llu want 2", (unsigned long long)s.n);
        u64 a = s.k[0], b = s.k[1];
        CK((a == 1 && b == 2) || (a == 2 && b == 1),
           "fts hit ids %llu,%llu", (unsigned long long)a,
           (unsigned long long)b);
        printf("    P_SCAN_FTS: exercised for real (2B linked), hits=%llu\n",
               (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    /* P_FUSION: exercised with two FTS subplans (the vector module is not
     * linked yet, so kid 0 is a second row-id source) */
    {
        APlan f1, f2, fus;
        memset(&f1, 0, sizeof f1);
        memset(&f2, 0, sizeof f2);
        memset(&fus, 0, sizeof fus);
        f1.kind = P_SCAN_FTS; f1.table_id = g_tid_docs;
        f1.terms[0] = (char*)"hello"; f1.n_terms = 1; f1.top_k = 5;
        f2.kind = P_SCAN_FTS; f2.table_id = g_tid_docs;
        f2.terms[0] = (char*)"goodbye"; f2.n_terms = 1; f2.top_k = 5;
        fus.kind = P_FUSION;
        fus.kids[0] = &f1; fus.kids[1] = &f2;
        fus.top_k = 5;
        Sink s;
        int rc = run_plan(g_sqldb, &fus, 0, &s);
        CK(rc == A_OK, "fusion rc=%d", rc);
        u64 seen = 0;
        for (u64 i = 0; i < s.n; i++) seen |= (u64)1 << s.k[i];
        CK(seen == 14ull, "fusion union ids %llu (want 1|2|3)",
           (unsigned long long)seen);
        printf("    P_FUSION: exercised via a_hyb_rrf (2B linked)\n");
        free(s.k); free(s.v);
    }
    /* vector: the 2A module IS linked in the integrated build — the two
     * frozen-signature refusals/behaviors are the integrated contract:
     * $1 is unbound (no bind channel in the frozen exec signature) and the
     * executor must refuse with A_ERR_BUSY, never guess; a literal vector
     * runs for real against an empty index (no vectors were loaded into
     * this table) and must return zero hits. */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3",
                      &p) == A_OK, "vector plan");
        Sink s;
        int rc = run_plan(g_sqldb, p, 0, &s);
        CK(rc == A_ERR_BUSY, "vector exec rc=%d (want A_ERR_BUSY: "
           "unbound $n, no bind channel)", rc);
        printf("    P_SCAN_VECTOR: $n refusal honest (A_ERR_BUSY)\n");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <-> [1, 2, 3] LIMIT 3",
                      &p) == A_OK, "vector literal plan");
        Sink s;
        int rc = run_plan(g_sqldb, p, 0, &s);
        CK(rc == A_OK && s.n == 0, "vector literal exec rc=%d n=%llu "
           "(want A_OK, 0 hits on an empty index)", rc,
           (unsigned long long)s.n);
        printf("    P_SCAN_VECTOR: exercised for real (2A linked), "
               "empty index -> 0 hits\n");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    /* leader-side raft db: exec reads a raft-mode db too (rows applied
     * through a_db_apply, the sanctioned direct-write path) */
    {
        int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
        ADb* rdb = a_node_db(g_cnode[lead]);
        u64 band = a_sql_band(g_tid_events);
        for (u64 i = 0; i < 50; i += 32){
            AWalOp ops[32];
            u32 b = 0;
            while (b < 32 && i + b < 50){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | (i + b);
                ops[b].v = 7;
                b++;
            }
            CK(a_db_apply(rdb, 0x5AULL + i, b, ops) == A_OK, "raft apply");
        }
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM events WHERE k = 42", &p) == A_OK,
           "raft point plan");
        CK(p->kind == P_SCAN_BTREE && p->lo == (band | 42) && p->hi == (band | 42),
           "point range band-folded");
        Sink s;
        int rc = run_plan(rdb, p, 0, &s);
        CK(rc == A_OK, "raft point exec rc=%d", rc);
        CK(s.n == 1 && s.k[0] == 42 && s.v[0] == 7, "raft point row");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    SEC("sibling-module paths");
}

/* ===================== main ============================================== */

/* ============ alpha wave-2 round-3 catch-proofs (planner findings) ======== */

/* create one (name, c0, c1) table on the leader, pump both replicas */
static u64 alpha_mk_table(const char* name, const char* c0, const char* c1,
                          u8 t1){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    ACatalog* lc = g_ccat[lead];
    ATableDef d;
    mkdef(&d, name, 2, 1);
    snprintf(d.cols[0].name, 32, "%s", c0);
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "%s", c1);
    d.cols[1].type = t1;
    u64 id = 0;
    CK(a_catalog_create_table(lc, &d, &id) == A_OK, "create %s", name);
    g_wid = id; g_wpresent = 1;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_table, 1500) == 0, "%s not on node0", name);
    g_wcat = g_ccat[1];
    CK(m_pump(cond_table, 1500) == 0, "%s not on node1", name);
    /* the id-COUNTER row replicates as its own entry (cluster_setup's
     * trailing cond_count2 pump): a follower whose counter lags serves
     * get-by-id but MISSES the table in lookup-by-name (the planner's
     * path), so pump the count to the dense id on both nodes */
    g_wid = id;
    CK(m_pump(cond_count2, 1500) == 0, "%s counter not on node0", name);
    g_wcat = g_ccat[1];
    CK(m_pump(cond_count2, 1500) == 0, "%s counter not on node1", name);
    return id;
}

static int alpha_put_rls(u64 tid, u32 slot, const char* expr){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    ARlsPolicy* p = NULL;
    CK(a_rls_parse(expr, &p) == A_OK, "rls parse %s (the policy grammar: "
       "key/val operands — rls.h)", expr);
    u8 buf[256];
    u32 len = a_rls_encode(p, buf, sizeof buf);
    CK(len > 0, "rls encode %s", expr);
    CK(a_catalog_put_meta(g_ccat[lead], tid, A_CAT_META_RLS, slot,
                         buf, len) == A_OK, "rls put %s @%u", expr, slot);
    a_rls_free(p);
    g_wid = tid; g_wkind = A_CAT_META_RLS;
    g_wslot = slot; g_wpresent = 1;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_meta, 1500) == 0, "rls %s@%u not on node0", expr, slot);
    g_wcat = g_ccat[1];
    CK(m_pump(cond_meta, 1500) == 0, "rls %s@%u not on node1", expr, slot);
    return 0;
}

static int alpha_del_rls(u64 tid, u32 slot){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    CK(a_catalog_del_meta(g_ccat[lead], tid, A_CAT_META_RLS, slot) == A_OK,
       "rls del @%u", slot);
    g_wid = tid; g_wkind = A_CAT_META_RLS;
    g_wslot = slot; g_wpresent = 0;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_meta, 1500) == 0, "rls del @%u not on node0", slot);
    g_wcat = g_ccat[1];
    CK(m_pump(cond_meta, 1500) == 0, "rls del @%u not on node1", slot);
    return 0;
}

static int t_alpha_round3(void){
    /* ---- alpha-query-12: ORDER BY <similarity> DESC rejects loudly.
     * The direction used to be dropped on the floor and the DESC form
     * silently answered the k CLOSEST rows — the opposite end. */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <=> $1 DESC LIMIT 3",
                      &p) == A_ERR_TOOBIG, "12: <=> DESC must reject");
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <-> [1,2,3] DESC LIMIT 3",
                      &p) == A_ERR_TOOBIG, "12: <-> DESC must reject");
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <#> [1,2,3] DESC LIMIT 3",
                      &p) == A_ERR_TOOBIG, "12: <#> DESC must reject");
        /* the ASC forms still plan (9-term below re-checks the shape) */
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <-> [1,2,3] LIMIT 3",
                      &p) == A_OK, "12: ASC still plans");
        a_plan_free(p);
        p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <=> $1 DESC LIMIT 3",
                      &p) == A_ERR_TOOBIG, "12: re-check");
        printf("    12: vector DESC rejects A_ERR_TOOBIG (was: the ASC "
               "answer, silently)\n");
    }
    /* ---- alpha-query-23 (plan half): a >= 2^63 vector literal converts
     * in the UNSIGNED domain — the old (f32)(i64) spelling produced
     * -1.0f for 0xFFFFFFFFFFFFFFFF; the defined conversion gives
     * +1.8446744e19f (bits 0x5F800000). */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs ORDER BY embedding <-> "
                      "[18446744073709551615] LIMIT 3", &p) == A_OK,
           "23: huge literal plans");
        CK(p && p->qvec, "23: qvec present");
        u32 bits;
        memcpy(&bits, &p->qvec[0], 4);
        CK(bits == 0x5F800000u, "23: qvec[0] bits %08x want 5F800000 "
           "(the unsigned conversion; the impl-defined (i64) path gave "
           "0xBF800000 = -1.0f)", bits);
        a_plan_free(p);
        printf("    23: u64->f32 literal conversion defined (unsigned "
               "domain)\n");
    }
    /* ---- alpha-query-13: the query tokenizer is the INDEX tokenizer.
     * 'hello_world' splits into [hello, world] (the index splits at
     * '_'); the old private copy probed the single term 'hello_world',
     * which exists in NO posting list — MATCH silently returned 0 rows
     * for text the document plainly contains. */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs WHERE MATCH(body) AGAINST('hello_world') LIMIT 5",
                      &p) == A_OK, "13: underscore MATCH plans");
        CK(p->n_terms == 2, "13: n_terms %u want 2 (split at '_')",
           p->n_terms);
        CK(strcmp(p->terms[0], "hello") == 0 &&
           strcmp(p->terms[1], "world") == 0,
           "13: terms '%s','%s'", p->terms[0], p->terms[1]);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "13: exec");
        CK(s.n == 1 && s.k[0] == 1,
           "13: hits %llu want 1 (doc 1 'hello world' — the old "
           "single-term probe answered 0)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    13: MATCH('hello_world') finds doc 1 (was 0 hits)\n");
    }
    /* 13 (long runs): a 70-byte token chunks 64 + 6 on UTF-8 boundaries —
     * the old copy truncated at 63 and DROPPED the tail, so even the
     * first chunk mismatched the index's 64-byte chunk. */
    {
        char big[128];
        memset(big, 'a', 70);
        big[70] = '\0';
        char sql[256];
        snprintf(sql, sizeof sql,
                 "SELECT * FROM docs WHERE MATCH(body) AGAINST('%s') LIMIT 5",
                 big);
        APlan* p = NULL;
        CK(plan_query(sql, &p) == A_OK, "13: long-run MATCH plans");
        CK(p->n_terms == 2, "13: long run chunks to %u terms (want 2)",
           p->n_terms);
        CK(strlen(p->terms[0]) == 64 && strlen(p->terms[1]) == 6,
           "13: chunk lens %zu,%zu want 64,6",
           strlen(p->terms[0]), strlen(p->terms[1]));
        a_plan_free(p);
        printf("    13: >64-byte tokens chunk 64+6 (was 63+dropped)\n");
    }
    /* ---- alpha-query-14: >8 MATCH terms reject — the old silent drop
     * quietly WEAKENED the AND (docs containing terms 1..8 but lacking
     * 9 matched). */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM docs WHERE MATCH(body) AGAINST("
                      "'a b c d e f g h') LIMIT 5", &p) == A_OK,
           "14: 8 terms plan");
        CK(p->n_terms == 8, "14: 8 terms kept");
        a_plan_free(p);
        p = NULL;
        CK(plan_query("SELECT * FROM docs WHERE MATCH(body) AGAINST("
                      "'a b c d e f g h i') LIMIT 5", &p) == A_ERR_TOOBIG,
           "14: 9 terms must reject A_ERR_TOOBIG (was: silent drop)");
        printf("    14: 9-term MATCH rejects (8 terms plan)\n");
    }
    /* ---- alpha-query-16 + 15: qa/qb/qc/qd —
     * 16: a CTE body with a JOIN materializes COMPOSITE rows; the
     *     registered value-column name is the LAST INNER side's, so the
     *     names and the data agree (before: the base's name served the
     *     inner's data).
     * 15: the 3-INNER chain [non-equi ON `w > v`, equi, pinned] is the
     *     exact reorder shape: greedy moved the equi join first, the
     *     composite value slot at the non-equi join became qc's "v",
     *     the unqualified `v` in `w > v` re-bound silently, and the
     *     answer used qc's data instead of qa's. The reorder now skips
     *     (the ON touches the carried value); the proof runs the query
     *     and asserts the SYNTACTIC answer. */
    {
        u64 qa = alpha_mk_table("qa", "k", "v", A_COL_U64);
        u64 qb = alpha_mk_table("qb", "k", "w", A_COL_U64);
        u64 qc = alpha_mk_table("qc", "k", "v", A_COL_U64);
        u64 qd = alpha_mk_table("qd", "k", "v", A_COL_U64);
        u64 qk[3] = { 1, 2, 3 };
        u64 va[3] = { 100, 200, 300 };   /* qa.v */
        u64 wb[3] = { 150, 150, 150 };   /* qb.w */
        u64 vc[3] = { 50, 250, 50 };     /* qc.v */
        u64 vd[3] = { 0, 0, 0 };         /* qd.v */
        CK(db_put_rows(g_sqldb, qa, qk, va, 3) == 0, "seed qa");
        CK(db_put_rows(g_sqldb, qb, qk, wb, 3) == 0, "seed qb");
        CK(db_put_rows(g_sqldb, qc, qk, vc, 3) == 0, "seed qc");
        CK(db_put_rows(g_sqldb, qd, qk, vd, 3) == 0, "seed qd");

        /* 16: the CTE's value column is qb's "w" — the composite carry */
        {
            APlan* p = NULL;
            CK(plan_query("WITH c AS (SELECT * FROM qa JOIN qb ON qa.k = qb.k) "
                          "SELECT c.w FROM c", &p) == A_OK,
               "16: c.w plans (the carried name)");
            Sink s;
            CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "16: exec");
            CK(s.n == 3, "16: rows %llu want 3", (unsigned long long)s.n);
            for (u64 i = 0; i < s.n && i < 3; i++)
                CK(s.v[i] == 150, "16: row %llu = qb.w (%llu) — the "
                   "composite carry, not qa.v",
                   (unsigned long long)i, (unsigned long long)s.v[i]);
            free(s.k); free(s.v);
            a_plan_free(p);
            p = NULL;
            /* the base's value-column name is NOT carried: an honest
             * reject (the qualified-wrong-column law — TOOBIG; pre-fix:
             * A_OK serving qb.w under the name "v") */
            CK(plan_query("WITH c AS (SELECT * FROM qa JOIN qb ON qa.k = qb.k) "
                          "SELECT c.v FROM c", &p) == A_ERR_TOOBIG,
               "16: c.v must reject (the base's v is not carried)");
            printf("    16: CTE join schema follows the carry (c.w works, "
                   "c.v rejects honestly)\n");
        }
        /* 15: the reorder repro. Syntactic answer: qb's `w > v` filters
         * on qa.v (150 > {100,200,300} -> row k=1) -> 1 row. The
         * greedy order bound `v` to qc.v (150 > {50,250,50} -> k=1,3)
         * -> 2 rows. The row count IS the order check: 1 = syntactic
         * (the guard held), 2 = reordered (the bug). */
        {
            APlan* p = NULL;
            const char* sql =
                "SELECT * FROM qa "
                "JOIN qb ON w > v "
                "JOIN qc ON qa.k = qc.k "
                "JOIN qd ON qd.k = qa.k";
            int prc = plan_query(sql, &p);
            CK(prc == A_OK, "15: reorder repro plans (rc=%d)", prc);
            /* the join tree must be SYNTACTIC (the guard held): the
             * EXPLAIN shows the NL(qb) innermost; a reorder would nest
             * qc innermost instead */
            {
                char eb[2048];
                CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "15: explain");
                const char* nl = strstr(eb, "P_JOIN_NL");
                const char* sc7 = strstr(eb, "t=7");
                const char* sc8 = strstr(eb, "t=8");
                const char* sc9 = strstr(eb, "t=9");
                CK(nl && sc7 && sc8 && sc9 && sc8 > nl && sc9 > sc8,
                   "15: join order must be syntactic (qb innermost)");
            }
            Sink s;
            CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "15: exec");
            /* the non-equi ON cross-matches (a pure filter): only
             * qa(1) survives `150 > qa.v=100` and pairs with all three
             * qb rows -> 3 rows, every key == 1 (composite key = qa.k;
             * the last INNER carries qd.v = 0). The greedy reorder
             * bound `v` to qc.v: 150 > {50,250,50} keeps k=1 AND k=3
             * -> 6 rows with key set {1,3}. Every key == 1 is the
             * binding proof. */
            CK(s.n == 3, "15: rows %llu want 3",
               (unsigned long long)s.n);
            for (u64 i = 0; i < s.n; i++)
                CK(s.k[i] == 1 && s.v[i] == 0,
                   "15: row %llu = (%llu,%llu) want (1,0) — the "
                   "SYNTACTIC binding of `v` to qa.v (the greedy "
                   "reorder answered key set {1,3} from qc's data)",
                   (unsigned long long)i, (unsigned long long)s.k[i],
                   (unsigned long long)s.v[i]);
            free(s.k); free(s.v);
            a_plan_free(p);
            printf("    15: the reorder repro answers 3 rows all key=1 "
                   "(the syntactic binding of `v` to qa.v; the greedy "
                   "order re-bound `v` to qc.v -> key set {1,3})\n");
        }
    }
    /* ---- alpha-query-22: the RLS reader walks the full 64-slot grid.
     * A policy at slot 256 (the 5th grid cell) loaded silently-missing
     * before; now it loads — and a 5th policy on one table rejects the
     * plan loudly. */
    {
        APlan* p = NULL;
        /* two policies, slots 192 and 256: BOTH must load (pre-fix the
         * slot-256 one never did) */
        CK(alpha_put_rls(g_tid_diff, 192, "val > 5") == 0, "22: put @192");
        CK(alpha_put_rls(g_tid_diff, 256, "val > 5000") == 0, "22: put @256");
        CK(plan_query("SELECT * FROM diff WHERE k < 10", &p) == A_OK,
           "22: plan with grid policies");
        CK(p->n_rls == 2, "22: n_rls %u want 2 (the slot-256 policy "
           "loaded; pre-fix it never did)", (u32)p->n_rls);
        a_plan_free(p);
        p = NULL;
        /* the 5th policy is a LOUD TOOBIG — never a silently-missing
         * policy again */
        CK(alpha_put_rls(g_tid_diff, 0,   "val > 1") == 0, "22: put @0");
        CK(alpha_put_rls(g_tid_diff, 64,  "val > 2") == 0, "22: put @64");
        CK(alpha_put_rls(g_tid_diff, 128, "val > 3") == 0, "22: put @128");
        CK(plan_query("SELECT * FROM diff WHERE k < 10", &p) == A_ERR_TOOBIG,
           "22: 5 policies must reject A_ERR_TOOBIG (was: planned with 4, "
           "the 5th silently missing)");
        p = NULL;
        /* cleanup: the diff table feeds the differential below nothing —
         * this section runs last, but restore the table anyway */
        CK(alpha_del_rls(g_tid_diff, 0) == 0, "22: del @0");
        CK(alpha_del_rls(g_tid_diff, 64) == 0, "22: del @64");
        CK(alpha_del_rls(g_tid_diff, 128) == 0, "22: del @128");
        CK(alpha_del_rls(g_tid_diff, 192) == 0, "22: del @192");
        CK(alpha_del_rls(g_tid_diff, 256) == 0, "22: del @256");
        CK(plan_query("SELECT * FROM diff WHERE k < 10", &p) == A_OK,
           "22: post-cleanup plan");
        CK(p->n_rls == 0, "22: post-cleanup n_rls");
        a_plan_free(p);
        printf("    22: slot-256 policy loads; 5 policies reject TOOBIG\n");
    }
    /* ---- alpha-query-26: sx_resolve rejects nargs > 8 loudly. The
     * shipped parser caps at 8; a hand-built SX_CASE with 9 args used
     * to plan fine and arm ev()'s args[] loop with a NULL pointer. */
    {
        ASqlStmt* st = (ASqlStmt*)calloc(1, sizeof(ASqlStmt));
        CK(st != NULL, "26: oom");
        st->kind = SQL_SELECT;
        st->limit = A_U64_MAX;
        ASqlExpr* ft = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        CK(ft != NULL, "26: oom");
        ft->kind = SX_COL;
        ft->col = (char*)malloc(8);
        CK(ft->col != NULL, "26: oom");
        strcpy(ft->col, "diff");
        st->from_table = ft;
        ASqlExpr* w = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        CK(w != NULL, "26: oom");
        w->kind = SX_CASE;
        /* the finding's exact shape: nargs=9 but args[] holds 8 — the
         * resolver used to keep the full nargs and resolve only 8,
         * arming ev()'s loop with args[8] == NULL. The OOB WRITE is
         * the producer's bug; here the ninth argument is simply absent
         * (args is an [8] array — never write index 8). */
        w->nargs = 9;
        for (u32 i = 0; i < 8; i++){
            ASqlExpr* a = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
            CK(a != NULL, "26: oom");
            a->kind = SX_NUM;
            a->num = i;
            w->args[i] = a;
        }
        st->where = w;
        APlan* p = NULL;
        CK(a_plan_build(g_ccat[0], st, NULL, &p) == A_ERR_TOOBIG,
           "26: nargs=9 CASE must reject A_ERR_TOOBIG (was: planned, "
           "ev()'s args[8] deref armed)");
        if (p) a_plan_free(p);
        for (u32 i = 0; i < 8; i++) free(w->args[i]);
        free(w);
        free(ft->col);
        free(ft);
        free(st);
        printf("    26: sx_resolve rejects 9-arg CASE (TOOBIG)\n");
    }

    SEC("alpha round-3 planner catch-proofs (12/13/14/15/16/22/23/26)");
}

/* ============ alpha wave-2 (A4): secondary-index proofs ================= */

static int t_alpha_a4(void){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* create idx_diffv on diff.v (2000 seeded rows, values rng%4096 —
     * duplicate values guaranteed) */
    CK(a_sql_create_index(g_ccat[lead], g_sqldb, g_tid_diff,
                          "idx_diffv", "v") == A_OK, "a4: create index");
    g_wid = g_tid_diff; g_wkind = A_CAT_META_INDEX;
    g_wslot = 0; g_wpresent = 1;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_meta, 1500) == 0, "a4: index def not on node0");
    g_wcat = g_ccat[1];
    CK(m_pump(cond_meta, 1500) == 0, "a4: index def not on node1");
    CK(a_sql_index_count(g_ccat[0], g_tid_diff) == 1, "a4: registry count");

    /* (a) the equality probe plans P_SCAN_INDEX and answers the exact
     * brute-force set, including DUPLICATE values (the lossless
     * entry-key proof) */
    {
        /* pick a value with >= 2 rows from the seeded corpus */
        u64 want_v = 0;
        u64 want_n = 0;
        for (u64 c = 0; c < 4096 && want_n < 2; c++){
            want_n = 0;
            for (u64 i = 0; i < 2000; i++)
                if (g_mv[i] == (u64)c) want_n++;
            if (want_n >= 2) want_v = c;
        }
        CK(want_n >= 2, "a4: corpus has a duplicate value");
        char sql[128];
        snprintf(sql, sizeof sql,
                 "SELECT * FROM diff WHERE v == %llu LIMIT 2000",
                 (unsigned long long)want_v);
        APlan* p = NULL;
        CK(plan_query(sql, &p) == A_OK, "a4: probe plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a4: explain");
        CK(strstr(eb, "P_SCAN_INDEX") != NULL,
           "a4: the planner must pick the index (explain: %s)", eb);
        CK(strstr(eb, "cond=1") != NULL,
           "a4: the probe carries the recheck cond");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "a4: probe exec");
        CK(s.n == want_n, "a4: probe rows %llu want %llu (duplicates)",
           (unsigned long long)s.n, (unsigned long long)want_n);
        /* every returned row carries the probed value (the recheck)
         * and the key SEQUENCE equals the brute force exactly (entries
         * are (h24, key)-ordered so probe keys arrive ascending; the
         * corpus g_mk is ascending) */
        u64 bi = 0;
        for (u64 i = 0; i < s.n; i++){
            CK(s.v[i] == want_v, "a4: row %llu value %llu (recheck)",
               (unsigned long long)i, (unsigned long long)s.v[i]);
            while (bi < 2000 && g_mv[bi] != want_v) bi++;
            CK(bi < 2000, "a4: probe returned more rows than exist");
            if (bi >= 2000) break;
            CK(s.k[i] == g_mk[bi],
               "a4: row %llu key %llu want %llu (the brute-force set)",
               (unsigned long long)i, (unsigned long long)s.k[i],
               (unsigned long long)g_mk[bi]);
            bi++;
        }
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    a4: v==%llu probe -> P_SCAN_INDEX, %llu rows "
               "(duplicates exact)\n", (unsigned long long)want_v,
               (unsigned long long)want_n);
    }
    /* (b) non-equality and key-ranged queries do NOT take the index */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM diff WHERE v > 2000 LIMIT 5", &p)
           == A_OK, "a4: range plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a4: explain2");
        CK(strstr(eb, "P_SCAN_JIT") != NULL,
           "a4: ranges stay on the scan path (hash keys carry no order)");
        a_plan_free(p);
        p = NULL;
        CK(plan_query("SELECT * FROM diff WHERE v == 7 AND k < 50 LIMIT 5",
                      &p) == A_OK, "a4: key-range plan");
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a4: explain3");
        CK(strstr(eb, "P_SCAN_BTREE") != NULL,
           "a4: a key range beats the value index");
        a_plan_free(p);
        printf("    a4: ranges and key-ranged queries stay on their "
               "canonical scans\n");
    }
    /* (c) maintenance: maint applies PUTs/DELs through the index with
     * the crash-safe phase order */
    {
        u64 band = a_sql_band(g_tid_diff);
        /* PUT k=5000 v=777777 through the maintenance path */
        AWalOp ops[2];
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_PUT;
        ops[0].k = band | 5000;
        ops[0].v = 777777;
        CK(a_sql_index_maint(g_ccat[0], g_sqldb, g_tid_diff, 1, ops)
           == A_OK, "a4: maint put");
        APlan* p = NULL;
        char sql[128];
        snprintf(sql, sizeof sql,
                 "SELECT * FROM diff WHERE v == 777777 LIMIT 10");
        CK(plan_query(sql, &p) == A_OK, "a4: probe plan2");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "a4: probe exec2");
        CK(s.n == 1 && s.k[0] == 5000,
           "a4: the maintained row is probe-visible (%llu rows)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        /* DEL it back through the maintenance path */
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_DEL;
        ops[0].k = band | 5000;
        CK(a_sql_index_maint(g_ccat[0], g_sqldb, g_tid_diff, 1, ops)
           == A_OK, "a4: maint del");
        p = NULL;
        CK(plan_query(sql, &p) == A_OK, "a4: probe plan3");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "a4: probe exec3");
        CK(s.n == 0, "a4: the deleted row is probe-absent (%llu rows)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        /* PUT-then-DEL in ONE batch: the entry added in phase 1 is the
         * one phase 3 deletes (the base read at phase-3 time sees the
         * PUT) — the net state is absent */
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_PUT;  ops[0].k = band | 5001; ops[0].v = 888888;
        ops[1].op = AWAL_DEL;  ops[1].k = band | 5001;
        CK(a_sql_index_maint(g_ccat[0], g_sqldb, g_tid_diff, 2, ops)
           == A_OK, "a4: maint put+del");
        p = NULL;
        snprintf(sql, sizeof sql,
                 "SELECT * FROM diff WHERE v == 888888 LIMIT 10");
        CK(plan_query(sql, &p) == A_OK, "a4: probe plan4");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "a4: probe exec4");
        CK(s.n == 0, "a4: net-absent after put+del (%llu rows)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    a4: maintenance puts/dels through the index "
               "(phases proven)\n");
    }
    /* (d) drop: the registry empties and the planner returns to scans */
    {
        int lead2 = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
        CK(a_sql_drop_index(g_ccat[lead2], g_sqldb, g_tid_diff,
                           "idx_diffv") == A_OK, "a4: drop index");
        g_wid = g_tid_diff; g_wkind = A_CAT_META_INDEX;
        g_wslot = 0; g_wpresent = 0;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_meta, 1500) == 0, "a4: drop not on node0");
        g_wcat = g_ccat[1];
        CK(m_pump(cond_meta, 1500) == 0, "a4: drop not on node1");
        CK(a_sql_index_count(g_ccat[0], g_tid_diff) == 0,
           "a4: registry empty after drop");
        APlan* p = NULL;
        char sql[128];
        snprintf(sql, sizeof sql, "SELECT * FROM diff WHERE v == 7 LIMIT 10");
        CK(plan_query(sql, &p) == A_OK, "a4: post-drop plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a4: explain5");
        CK(strstr(eb, "P_SCAN_JIT") != NULL,
           "a4: post-drop queries take the scan path");
        a_plan_free(p);
        printf("    a4: drop empties the registry; scans return\n");
    }

    SEC("alpha A4 secondary indexes (create/probe/maintain/drop)");
}

/* ============ alpha wave-2 (D1): stats + EXPLAIN cost proofs ============= */

static int t_alpha_d1(void){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* before analyze: the uniform prior */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM tb LIMIT 5", &p) == A_OK,
           "d1: prior plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d1: explain");
        CK(strstr(eb, "[est=1024]") != NULL,
           "d1: the uniform prior prints (est=1024): %s", eb);
        a_plan_free(p);
    }
    /* analyze ta (3 rows) + tb (3 rows) through the leader catalog; the
     * stats blob replicates and the planner reads it on node0 */
    CK(a_sql_analyze(g_ccat[lead], g_sqldb, g_tid_ta) == A_OK,
       "d1: analyze ta");
    g_wid = g_tid_ta; g_wkind = A_SQL_META_STATS;
    g_wslot = 0; g_wpresent = 1;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_meta, 1500) == 0, "d1: stats not on node0");
    g_wcat = g_ccat[1];
    CK(m_pump(cond_meta, 1500) == 0, "d1: stats not on node1");
    {
        ASqlStats st;
        CK(a_sql_stats_get(g_ccat[0], g_tid_ta, &st) == A_OK,
           "d1: stats readable on node0");
        CK(st.nrows == 500 && st.kmin == 0 && st.kmax == 499,
           "d1: ta stats (%llu,%llu,%llu)",
           (unsigned long long)st.nrows, (unsigned long long)st.kmin,
           (unsigned long long)st.kmax);
        CK(st.avg_width_q8 > 0, "d1: value width collected");
    }
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta LIMIT 5", &p) == A_OK,
           "d1: post-analyze plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d1: explain2");
        CK(strstr(eb, "[est=500]") != NULL,
           "d1: the analyzed row count prints (est=500): %s", eb);
        /* ANALYZE agrees with EXPLAIN byte-for-byte modulo rows (the
         * battery's own law, re-proven with the est annotation) */
        char ab[2048], stripped[2048];
        CK(a_plan_explain_analyze(g_sqldb, p, 0, ab, sizeof ab) == A_OK,
           "d1: analyze run");
        /* strip EVERY " [rows=N]" (one per node line) */
        for (;;){
            char* q = strstr(ab, " [rows=");
            if (!q) break;
            char* e = strchr(q, ']');
            if (!e) break;
            memmove(q, e + 1, strlen(e + 1) + 1);
        }
        (void)stripped;
        CK(strcmp(ab, eb) == 0, "d1: analyze == explain modulo rows "
           "(analyze: %s | explain: %s)", ab, eb);
        a_plan_free(p);
    }
    /* the range model: events (2000 rows, k = i) analyzed; a half-range
     * query estimates half the rows */
    CK(a_sql_analyze(g_ccat[lead], g_sqldb, g_tid_events) == A_OK,
       "d1: analyze events");
    g_wid = g_tid_events; g_wkind = A_SQL_META_STATS;
    g_wslot = 0; g_wpresent = 1;
    g_wcat = g_ccat[0];
    CK(m_pump(cond_meta, 1500) == 0, "d1: events stats not on node0");
    g_wcat = g_ccat[1];
    CK(m_pump(cond_meta, 1500) == 0, "d1: events stats not on node1");
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM events WHERE k >= 0 AND k <= 999",
                      &p) == A_OK, "d1: range plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d1: explain3");
        /* kmin=0 kmax=1999: span 2000, range 1000 -> est 1000 */
        CK(strstr(eb, "[est=1000]") != NULL,
           "d1: the linear range model (est=1000): %s", eb);
        a_plan_free(p);
        printf("    d1: stats -> est (prior 1024, analyzed 500, "
               "range-scaled 1000)\n");
    }

    SEC("alpha D1 stats + EXPLAIN cost estimates");
}

/* ============ alpha wave-2 (D2): DISTINCT / set-ops / TRUNCATE / ALTER == */

static int t_alpha_d2(void){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* ---- SELECT DISTINCT ---- */
    {
        /* ta: 500 rows v=k*10+1 (all distinct); tb: k=0,5,... v=k*7+2.
         * diff has duplicate v's: DISTINCT v dedups them. */
        APlan* p = NULL;
        CK(plan_query("SELECT DISTINCT v FROM diff", &p) == A_OK,
           "d2: distinct plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d2: explain");
        CK(strstr(eb, "P_DISTINCT") != NULL,
           "d2: P_DISTINCT in the plan: %s", eb);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: distinct exec");
        /* brute: distinct g_mv values */
        u64 want = 0;
        {
            int seen[4096];
            memset(seen, 0, sizeof seen);
            for (u64 i = 0; i < 2000; i++)
                if (!seen[g_mv[i]]){ seen[g_mv[i]] = 1; want++; }
        }
        CK(s.n == want, "d2: distinct rows %llu want %llu",
           (unsigned long long)s.n, (unsigned long long)want);
        /* first-seen order + no duplicates */
        for (u64 i = 1; i < s.n; i++)
            CK(s.v[i] != s.v[i-1], "d2: consecutive duplicates leaked");
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    d2: DISTINCT v -> P_DISTINCT, %llu rows\n",
               (unsigned long long)want);
    }
    /* ---- UNION [ALL] / INTERSECT / EXCEPT ---- */
    {
        /* ta: k=0..499 v=k*10+1; tb: k=0,5,10..495 v=k*7+2 (100 rows).
         * UNION of the two k-sets: 500 + 100 distinct keys = every key
         * of ta (tb's keys are a subset of ta's) — rows differ in v. */
        APlan* p = NULL;
        int urc = plan_query("SELECT k, v FROM ta UNION SELECT k, v FROM tb",
                            &p);
        CK(urc == A_OK, "d2: union plan (rc=%d)", urc);
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d2: u-explain");
        CK(strstr(eb, "P_SETOP(union)") != NULL,
           "d2: P_SETOP(union): %s", eb);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: union exec");
        /* lhs first (500 rows), then rhs rows not on the lhs: tb's
         * (k,v) rows all differ from ta's (v differs) -> +100 */
        CK(s.n == 600, "d2: union rows %llu want 600",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);

        p = NULL;
        CK(plan_query("SELECT k, v FROM ta UNION ALL SELECT k, v FROM tb",
                      &p) == A_OK, "d2: union all plan");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: union all exec");
        CK(s.n == 600, "d2: union all rows %llu want 600 (bag sum: "
           "500 + 100, no overlap)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);

        /* the dedup/ALL differential: ta UNION ta dedups to 500,
         * ta UNION ALL ta keeps the bag (1000) */
        p = NULL;
        CK(plan_query("SELECT k, v FROM ta UNION SELECT k, v FROM ta",
                      &p) == A_OK, "d2: self union plan");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: self union exec");
        CK(s.n == 500, "d2: self-union rows %llu want 500 (deduped)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        p = NULL;
        CK(plan_query("SELECT k, v FROM ta UNION ALL SELECT k, v FROM ta",
                      &p) == A_OK, "d2: self union all plan");
        char aeb[2048];
        CK(a_plan_explain(p, aeb, sizeof aeb) == A_OK, "d2: ua explain");
        CK(strstr(aeb, "P_SETOP(union all)") != NULL,
           "d2: the ALL flag rides the plan: %s", aeb);
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: self union all exec");
        CK(s.n == 1000, "d2: self-union-all rows %llu want 1000 (bag)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);

        /* INTERSECT on the VALUE column overlap: ta.v=k*10+1 vs
         * tb.v=k*7+2 — brute-force the (k,v) pair overlap */
        p = NULL;
        CK(plan_query("SELECT k, v FROM ta INTERSECT SELECT k, v FROM tb",
                      &p) == A_OK, "d2: intersect plan");
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "d2: i-explain");
        CK(strstr(eb, "P_SETOP(intersect)") != NULL, "d2: P_SETOP(intersect)");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: intersect exec");
        CK(s.n == 0, "d2: intersect rows %llu want 0 (no shared (k,v))",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        /* EXCEPT: ta minus tb = all 500 (none shared) */
        p = NULL;
        CK(plan_query("SELECT k, v FROM ta EXCEPT SELECT k, v FROM tb",
                      &p) == A_OK, "d2: except plan");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: except exec");
        CK(s.n == 500, "d2: except rows %llu want 500",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        a_plan_free(p);
        /* set-op sides with ORDER BY/LIMIT reject honestly */
        p = (APlan*)1;
        CK(plan_query("SELECT k FROM ta UNION SELECT k FROM tb LIMIT 5",
                      &p) == A_ERR_TOOBIG,
           "d2: LIMIT on a set-op side must reject TOOBIG");
        CK(p == (APlan*)1 || p == NULL, "d2: no plan on reject");
        if (p && p != (APlan*)1) a_plan_free(p);
        printf("    d2: UNION 600 / UNION ALL 600 / self-union 500 vs "
               "1000 / INTERSECT 0 / EXCEPT 500; side LIMIT rejects\n");
    }
    /* ---- TRUNCATE ---- */
    {
        /* events: 2000 rows + the RLS policy (stats scans ignore RLS —
         * truncate walks raw rows). Truncate, count via a range query,
         * re-seed one row. */
        CK(a_sql_truncate(g_sqldb, g_tid_events) == A_OK,
           "d2: truncate events");
        APlan* p = NULL;
        CK(plan_query("SELECT COUNT(*) FROM events", &p) == A_OK,
           "d2: post-truncate count plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: count exec");
        CK(s.agg_n == 0, "d2: events empty after truncate (agg_n=%u)",
           s.agg_n);
        free(s.k); free(s.v);
        a_plan_free(p);
        /* re-seed one row through the raw path and confirm */
        u64 band = a_sql_band(g_tid_events);
        AWalOp op;
        memset(&op, 0, sizeof op);
        op.op = AWAL_PUT; op.k = band | 42; op.v = 7;
        u64 tx;
        CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "d2: re-seed one");
        p = NULL;
        CK(plan_query("SELECT COUNT(*) FROM events", &p) == A_OK,
           "d2: recount plan");
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: recount exec");
        CK(s.agg_n == 1, "d2: one row after re-seed (agg_n=%u)", s.agg_n);
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    d2: TRUNCATE empties events (0 rows); re-seed works\n");
    }
    /* ---- ALTER ADD / DROP COLUMN ---- */
    {
        /* events is (k, v): ADD a third column — catalog accepts, the
         * SELECT surface honestly rejects; DROP restores it */
        CK(a_sql_alter_add_column(g_ccat[lead], g_tid_events,
                                  "extra", A_COL_U64) == A_OK,
           "d2: alter add");
        /* the catalog's DDL is submit-then-pump (a_node_client_submit
         * acks at apply): wait for the descriptor on both replicas */
        g_wid = g_tid_events; g_wncols = 3;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_ncols, 1500) == 0, "d2: alter not on node0");
        g_wcat = g_ccat[1];
        CK(m_pump(cond_ncols, 1500) == 0, "d2: alter not on node1");
        ATableDef d;
        CK(a_catalog_get(g_ccat[lead], g_tid_events, &d) == A_OK,
           "d2: post-alter get");
        CK(d.ncols == 3 && strcmp(d.cols[2].name, "extra") == 0,
           "d2: the catalog recorded the column (ncols=%u col2='%s')",
           d.ncols, d.ncols > 2 ? d.cols[2].name : "?");
        APlan* p = (APlan*)1;
        CK(plan_query("SELECT * FROM events", &p) == A_ERR_TOOBIG,
           "d2: 3-column table must reject SELECT (TOOBIG)");
        if (p && p != (APlan*)1) a_plan_free(p);

        if (p && p != (APlan*)1) a_plan_free(p);
        CK(a_sql_alter_drop_column(g_ccat[lead], g_tid_events,
                                   "extra") == A_OK, "d2: alter drop");
        g_wid = g_tid_events; g_wncols = 2;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_ncols, 1500) == 0, "d2: drop not on node0");
        g_wcat = g_ccat[1];
        CK(m_pump(cond_ncols, 1500) == 0, "d2: drop not on node1");
        p = NULL;
        CK(plan_query("SELECT COUNT(*) FROM events", &p) == A_OK,
           "d2: (k,v) restored -> SELECT plans again");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "d2: post-drop count");
        CK(s.agg_n == 1, "d2: the re-seeded row survived the alter pair");
        free(s.k); free(s.v);
        a_plan_free(p);
        printf("    d2: ALTER ADD (3 cols -> SELECT TOOBIG) then DROP "
               "(restored)\n");
    }

    SEC("alpha D2 DISTINCT/UNION/INTERSECT/EXCEPT/TRUNCATE/ALTER");
}

/* ============ alpha wave-2 (A6): the hash-join order proof ============== */

static int t_alpha_a6(void){
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    /* (a) the hash join runs for key equality and answers exactly */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT ta.k, tb.v FROM ta JOIN tb ON ta.k = tb.k",
                      &p) == A_OK, "a6: equi plan");
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a6: explain");
        CK(strstr(eb, "P_JOIN_HASH") != NULL,
           "a6: key equality hash-joins: %s", eb);
        /* tb: k=0,5,..,495 v=k*7+2; ta k=0..499 -> 100 rows (k, tb.v) */
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "a6: equi exec");
        CK(s.n == 100, "a6: equi rows %llu want 100",
           (unsigned long long)s.n);
        for (u64 i = 0; i < s.n && i < 100; i++)
            CK(s.k[i] == 5 * i && s.v[i] == 5 * i * 7 + 2,
               "a6: row %llu (%llu,%llu)", (unsigned long long)i,
               (unsigned long long)s.k[i], (unsigned long long)s.v[i]);
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    /* (b) the stats-driven greedy: the SMALLER analyzed table joins
     * first (becomes the build side at its position). events now holds
     * 1 row (the d2 re-seed) — re-analyze it, analyze tb (100), and a
     * 3-join chain flips from the uniform order [tb, events, qd] to
     * [events, tb, qd]: events' scan must appear INNERMOST. All conds
     * qualified (the alpha-query-15 guard's reorder-safe class). */
    {
        CK(a_sql_analyze(g_ccat[lead], g_sqldb, g_tid_events) == A_OK,
           "a6: re-analyze events");
        CK(a_sql_analyze(g_ccat[lead], g_sqldb, g_tid_tb) == A_OK,
           "a6: analyze tb");
        g_wid = g_tid_events; g_wkind = A_SQL_META_STATS;
        g_wslot = 0; g_wpresent = 1;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_meta, 1500) == 0, "a6: events stats not on node0");
        g_wcat = g_ccat[1];
        CK(m_pump(cond_meta, 1500) == 0, "a6: events stats not on node1");
        g_wid = g_tid_tb;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_meta, 1500) == 0, "a6: tb stats not on node0");
        g_wcat = g_ccat[1];
        CK(m_pump(cond_meta, 1500) == 0, "a6: tb stats not on node1");

        APlan* p = NULL;
        const char* sql =
            "SELECT ta.k, qd.v FROM ta "
            "JOIN tb ON ta.k = tb.k "
            "JOIN events ON ta.k = events.k "
            "JOIN qd ON ta.k = qd.k";
        int prc = plan_query(sql, &p);
        CK(prc == A_OK, "a6: 3-join plan (rc=%d)", prc);
        char eb[2048];
        CK(a_plan_explain(p, eb, sizeof eb) == A_OK, "a6: explain2");
        /* innermost-first pre-order: the events scan must precede the
         * tb scan in the dump (the stats moved the 1-row table first;
         * the uniform prior kept the syntactic order) */
        char pev[32], ptb[32];
        snprintf(pev, sizeof pev, "t=%llu,",
                 (unsigned long long)g_tid_events);
        snprintf(ptb, sizeof ptb, "t=%llu,",
                 (unsigned long long)g_tid_tb);
        const char* ev = strstr(eb, pev);
        const char* tb = strstr(eb, ptb);
        CK(ev && tb && ev < tb,
           "a6: the smaller table's scan is innermost "
           "(events@%zd tb@%zd): %s",
           ev ? ev - eb : -1, tb ? tb - eb : -1, eb);
        a_plan_free(p);
        printf("    a6: hash join 100/100 exact; the stats-driven greedy "
               "puts the 1-row table's scan innermost\n");
    }

    SEC("alpha A6 hash join (equi exact + stats-driven build order)");
}

/* ============ 0.0.2 item 13 + A12: the plan cache (the correctness spine) ==
 * The prepared-statement cache: repeat (text -> stmt, plan) pairs skip
 * parse AND plan; A12's DDL epoch invalidates every entry the moment a
 * schema mutation lands (the sql.c DDL executors bump it — proven here
 * through the REAL a_sql_create_index path, not just the manual bump).
 * The equivalence law: a cached-plan execution answers bit-for-bit
 * what a fresh parse+plan answers — zero stale-plan results. */

static int t_plancache(void){
    APlanCache* pc = a_plancache_new(8);
    CK(pc != NULL, "13: cache new");

    /* (a) miss -> stake -> hit: the borrowed pair is the SAME plan
     * object (no rebuild), and its execution matches a fresh build */
    const char* q1 = "SELECT * FROM diff WHERE k >= 100 AND k < 120";
    ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
    CK(a_sql_parse(q1, (u32)strlen(q1), &st, err, sizeof err, &epos) == A_OK,
       "13: parse q1");
    APlan* plan = NULL;
    CK(a_plan_build(g_ccat[0], st, NULL, &plan) == A_OK, "13: plan q1");
    Sink s_fresh;
    CK(run_plan(g_sqldb, plan, 0, &s_fresh) == A_OK, "13: fresh exec");
    CK(a_plancache_put(pc, q1, (u32)strlen(q1), st, plan) == A_OK,
       "13: put (ownership transferred)");
    CK(a_plancache_count(pc) == 1, "13: count 1");

    ASqlStmt* st2 = NULL; APlan* plan2 = NULL;
    CK(a_plancache_get(pc, q1, (u32)strlen(q1), &st2, &plan2) == A_OK,
       "13: hit");
    CK(plan2 == plan, "13: the hit lends the SAME plan (no rebuild)");
    Sink s_hit;
    CK(run_plan(g_sqldb, plan2, 0, &s_hit) == A_OK, "13: hit exec");
    CK(s_fresh.n == s_hit.n,
       "13: cached rows %llu vs fresh %llu — zero stale-plan results",
       (unsigned long long)s_hit.n, (unsigned long long)s_fresh.n);
    for (u64 i = 0; i < s_fresh.n; i++){
        CK(s_fresh.k[i] == s_hit.k[i] && s_fresh.v[i] == s_hit.v[i],
           "13: row %llu diverged", (unsigned long long)i);
    }
    free(s_fresh.k); free(s_fresh.v); free(s_hit.k); free(s_hit.v);

    /* (b) the manual A12 bump (the embedder's catalog-DDL channel) */
    u64 ep0 = a_plancache_ddl_epoch();
    a_plancache_note_ddl();
    CK(a_plancache_ddl_epoch() == ep0 + 1, "13: epoch moved");
    CK(a_plancache_get(pc, q1, (u32)strlen(q1), &st2, &plan2)
       == A_ERR_NOTFOUND, "13: the moved epoch self-invalidates the entry");
    CK(a_plancache_count(pc) == 0, "13: entry dropped, not served stale");

    /* (c) the REAL DDL path: a_sql_create_index bumps the epoch (the
     * sql.c wiring), and the index actually exists for the re-plan */
    ASqlStmt* st3 = NULL; APlan* plan3 = NULL;
    CK(a_sql_parse(q1, (u32)strlen(q1), &st3, err, sizeof err, &epos)
       == A_OK, "13: reparse");
    CK(a_plan_build(g_ccat[0], st3, NULL, &plan3) == A_OK, "13: replan");
    Sink s_pre;
    CK(run_plan(g_sqldb, plan3, 0, &s_pre) == A_OK, "13: pre-ddl exec");
    free(s_pre.k); free(s_pre.v);
    CK(a_plancache_put(pc, q1, (u32)strlen(q1), st3, plan3) == A_OK,
       "13: re-put");
    ep0 = a_plancache_ddl_epoch();
    int lead13 = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    CK(a_sql_create_index(g_ccat[lead13], g_sqldb, g_tid_diff, "qc_pc_ix", "v")
       == A_OK, "13: create index (the real DDL)");
    /* the catalog write rides the node's replicated commit — pump the
     * cluster until the index row applies (the a4 section's
     * discipline), THEN the drop can find it */
    for (int i = 0; i < 1500; i++) m_step();
    CK(a_plancache_ddl_epoch() == ep0 + 1,
       "13: a_sql_create_index bumped the epoch (the A12 wiring)");
    CK(a_plancache_get(pc, q1, (u32)strlen(q1), &st2, &plan2)
       == A_ERR_NOTFOUND, "13: DDL mid-prepare -> next execute re-plans");
    /* the re-plan can now legitimately see the index; the ANSWER is
     * identical either way (index-vs-scan is a cost choice, the
     * recheck law holds) */
    ASqlStmt* st4 = NULL; APlan* plan4 = NULL;
    CK(a_sql_parse(q1, (u32)strlen(q1), &st4, err, sizeof err, &epos)
       == A_OK, "13: parse post-ddl");
    CK(a_plan_build(g_ccat[0], st4, NULL, &plan4) == A_OK, "13: plan post");
    Sink s_post;
    CK(run_plan(g_sqldb, plan4, 0, &s_post) == A_OK, "13: post exec");
    CK(s_post.n == 20, "13: post-ddl rows %llu want 20",
       (unsigned long long)s_post.n);
    free(s_post.k); free(s_post.v);
    a_sql_free(st4);
    a_plan_free(plan4);
    CK(a_sql_drop_index(g_ccat[lead13], g_sqldb, g_tid_diff, "qc_pc_ix")
       == A_OK, "13: drop index (cleanup; bumps the epoch again)");

    /* (d) LRU eviction + counters */
    char qq[64];
    for (int i = 0; i < 12; i++){
        snprintf(qq, sizeof qq,
                 "SELECT COUNT(*) FROM diff WHERE k = %d", i);
        ASqlStmt* s5 = NULL; APlan* p5 = NULL; u32 e2 = 0;
        CK(a_sql_parse(qq, (u32)strlen(qq), &s5, err, sizeof err, &e2)
           == A_OK, "13: lru parse %d", i);
        CK(a_plan_build(g_ccat[0], s5, NULL, &p5) == A_OK, "13: lru plan");
        CK(a_plancache_put(pc, qq, (u32)strlen(qq), s5, p5) == A_OK,
           "13: lru put %d", i);
    }
    CK(a_plancache_count(pc) == 8, "13: capped at 8 (%u)",
       a_plancache_count(pc));
    CK(a_plancache_evictions(pc) >= 4, "13: evictions happened (%llu)",
       (unsigned long long)a_plancache_evictions(pc));
    CK(a_plancache_hits(pc) >= 1 && a_plancache_misses(pc) >= 1,
       "13: counters moved");

    a_plancache_free(pc);
    SEC("item 13 + A12 plan cache: stake/hit/lend, epoch invalidation "
        "(manual + the real DDL bump), LRU, zero stale-plan results");
}

/* ============ 0.0.2 item 18: recursive CTEs ============================== */
static int t_recursive_cte(void){
    /* (a) the terminating series: seed = ta's k=1 row (v=11); term
     * (k+1, v) while k<10 — generation-major emission 1..10 with the
     * carried seed value, exhaustion ends A_OK */
    {
        APlan* p = NULL;
        CK(plan_query("WITH RECURSIVE s AS "
                      "(SELECT k, v FROM ta WHERE k = 1 UNION ALL "
                      "SELECT k + 1, v FROM s WHERE k < 10) SELECT * FROM s",
                      &p) == A_OK,
           "18: series plan");
        char ex[2048];
        CK(a_plan_explain(p, ex, sizeof ex) == A_OK, "18: series explain");
        CK(strstr(ex, "P_RECURSIVE(cte=0, depth<=64)") != NULL,
           "18: the driver renders under the CTE scan: %.60s", ex);
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK, "18: series exec");
        CK(s.n == 10, "18: series rows %llu want 10",
           (unsigned long long)s.n);
        for (u64 i = 0; i < s.n && i < 10; i++)
            CK(s.k[i] == i + 1 && s.v[i] == 11,
               "18: series row %llu (%llu,%llu) want (%llu,11)",
               (unsigned long long)i,
               (unsigned long long)s.k[i], (unsigned long long)s.v[i],
               (unsigned long long)(i + 1));
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    /* (b) THE CYCLE GUARD: seed = ta's k=1 row (1,11); term (v, k)
     * — the swap walks (1,11) -> (11,1) -> (1,11)[seen: dropped] ->
     * worklist empty: A_OK, exactly two rows */
    {
        APlan* p = NULL;
        CK(plan_query("WITH RECURSIVE s AS "
                      "(SELECT k, v FROM ta WHERE k = 1 UNION ALL "
                      "SELECT v, k FROM s) SELECT * FROM s", &p) == A_OK,
           "18: cycle plan (a non-converging term, guard-provided)");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_OK,
           "18: the cycle guard ends the walk A_OK");
        CK(s.n == 2, "18: cycle rows %llu want 2",
           (unsigned long long)s.n);
        CK(s.k[0] == 1 && s.v[0] == 11 && s.k[1] == 11 && s.v[1] == 1,
           "18: cycle rows (1,11),(11,1)");
        free(s.k); free(s.v);
        a_plan_free(p);
    }
    /* (c) THE DEPTH CAP, loud: a term that never converges and never
     * repeats (k+1 forever) must refuse A_ERR_TOOBIG at the cap —
     * never a silent truncation */
    {
        APlan* p = NULL;
        CK(plan_query("WITH RECURSIVE s AS "
                      "(SELECT k, v FROM ta WHERE k = 1 UNION ALL "
                      "SELECT k + 1, v FROM s) SELECT * FROM s",
                      &p) == A_OK, "18: cap plan");
        Sink s;
        CK(run_plan(g_sqldb, p, 0, &s) == A_ERR_TOOBIG,
           "18: the unbounded walk must refuse A_ERR_TOOBIG at the cap");
        a_plan_free(p);
    }
    /* (d) the parser laws: plain UNION refused; a set-op term refused */
    {
        ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
        CK(a_sql_parse("WITH RECURSIVE s AS (SELECT k, v FROM ta UNION "
                       "SELECT k + 1, v FROM s) SELECT * FROM s",
                       71, &st, err, sizeof err, &epos) != A_OK,
           "18: plain UNION body must refuse");
        a_sql_free(st);
        CK(a_sql_parse("WITH RECURSIVE s AS (SELECT k, v FROM ta UNION ALL "
                       "SELECT k, v FROM s UNION ALL SELECT k, v FROM s) "
                       "SELECT * FROM s", 100, &st, err, sizeof err,
                       &epos) != A_OK,
           "18: a chained set-op term must refuse");
        a_sql_free(st);
    }
    /* (e) the honest boundary: the self-reference as a JOIN side is
     * the tuple model's bookkeeping — refused loudly */
    {
        APlan* p = NULL;
        CK(plan_query("WITH RECURSIVE s AS "
                      "(SELECT k, v FROM ta UNION ALL SELECT s.k, s.v "
                      "FROM ta JOIN s ON ta.k = s.k) SELECT * FROM s", &p)
           == A_ERR_TOOBIG,
           "18: self-ref join side must refuse A_ERR_TOOBIG");
        a_plan_free(p);
    }
    SEC("item 18 recursive CTEs: series walk, cycle guard, loud depth "
        "cap, parser laws, the honest boundaries");
}

int main(int argc, char** argv){
    u64 seed = 0x5A1;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_sql: seed %llx\n", (unsigned long long)seed);
    setvbuf(stdout, NULL, _IONBF, 0);

    if (cluster_setup()) goto done;
    if (seed_standalone()) goto done;

    t_parser();
    t_planner();
    t_differential(seed);
    t_agg_differential(seed);
    t_joins(seed);
    t_rls();
    t_asof();
    t_modules();
    if (t_alpha_round3()) goto done;
    if (t_alpha_a4()) goto done;
    if (t_alpha_d1()) goto done;
    if (t_alpha_d2()) goto done;
    if (t_alpha_a6()) goto done;
    if (t_plancache()) goto done;
    if (t_recursive_cte()) goto done;

done:
    if (g_asofdb) a_db_close(g_asofdb);
    if (g_asofenv) a_env_free(g_asofenv);
    if (g_sqldb) a_db_close(g_sqldb);
    if (g_sqlenv) a_env_free(g_sqlenv);
    cluster_teardown();

    printf("test_sql: %u/%u passed\n", g_pass, g_pass + g_fail);
    return (g_fail || g_mismatch) ? 1 : 0;
}

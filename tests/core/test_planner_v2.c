/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_planner_v2.c — v2.1 planner gate: window functions, CTEs,
 * multi-column GROUP BY, greedy multi-way join ordering, EXISTS/NOT
 * EXISTS + IN-subquery semi-joins, LIKE [ESCAPE].
 *
 * Standalone main; seed via argv[1] (default 31337 -- the check-v2
 * seed). Sections:
 *   1. parser goldens for the v2.1 grammar (window spec structure,
 *      ESCAPE, EXISTS/IN-subquery desugar shapes) + parse rejections
 *   2. planner EXPLAIN canonicals (incl. a deterministic greedy
 *      join-order reorder) + honest rejects
 *   4. item 21: the plan-node registry seam -- a test-registered
 *      P_SCAN_GEO kind executes, composes, explains and ANALYZEs with
 *      zero exec.c edits (the β-2 seam proof)
 *   3. THE DIFFERENTIAL: 200 seeded random queries over a 2000-row
 *      table with joins, windows, CTEs and multi-column GROUP BYs vs
 *      an in-test reference interpreter -- ZERO mismatches
 *
 * The reference computes expected results naively (in-memory rows,
 * insertion sorts, direct folds) under the documented frozen-semantics
 * contracts: composite carry (outer key, latest INNER/LEFT value),
 * first-seen group order, (group_id fold, agg) rows for multi-key
 * groups, (row key, rank) rows for windows, 8-LE-byte LIKE globs.
 *
 * Exit 0; last line "test_planner_v2: N/N passed".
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
#include "explain.h"   /* item 21 proof: a_plan_explain_analyze over the
                      * registered node (the census-wrap half of the seam) */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

extern u64 a_sql_band(u64 table_id);   /* plan.c */

/* JK_* join-kind bytes (documented in sql.c/plan.c) */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3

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
static int cond_count4(void){
    for (int i = 0; i < 2; i++){
        if (a_catalog_count(g_ccat[i]) != 4) return 0;
    }
    return 1;
}

static int mkdef(ATableDef* d, const char* name){
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = 2;
    d->nkeycols = 1;
    snprintf(d->cols[0].name, 32, "k");
    d->cols[0].type = A_COL_U64;
    snprintf(d->cols[1].name, 32, "v");
    d->cols[1].type = A_COL_U64;
    return 0;
}

static AEnv* g_sqlenv;
static ADb* g_sqldb;
static u64 g_tid_diff, g_tid_ta, g_tid_tb, g_tid_aux;

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0xA11EC71 + (u64)i, 600 + (u64)i);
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
        snprintf(dir, sizeof dir, "/plnode-%d", i);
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
        { "aux",  &g_tid_aux },
    };
    for (u32 i = 0; i < sizeof tdef / sizeof tdef[0]; i++){
        ATableDef d;
        mkdef(&d, tdef[i].name);
        u64 id = 0;
        CK(a_catalog_create_table(lc, &d, &id) == A_OK, "create %s", tdef[i].name);
        *tdef[i].id = id;
        g_wid = id; g_wpresent = 1;
        g_wcat = g_ccat[0];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node0", tdef[i].name);
        g_wcat = g_ccat[1];
        CK(m_pump(cond_table, 1500) == 0, "table %s not on node1", tdef[i].name);
    }
    CK(m_pump(cond_count4, 1500) == 0, "counter not applied");

    u64 tids[4] = { g_tid_diff, g_tid_ta, g_tid_tb, g_tid_aux };
    for (u32 i = 0; i < 4; i++){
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

/* ===================== seeding + reference tables ======================== */

static u64 g_mk[2000], g_mv[2000];       /* diff: k asc */
static u64 g_tak[500], g_tav[500];       /* ta */
static u64 g_tbk[100], g_tbv[100];       /* tb: 20% key overlap with ta */
static u64 g_auxk[200], g_auxv[200];     /* aux */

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

static int seed_standalone(void){
    g_sqlenv = a_env_sim_new(0xD1FF, 902);
    CK(g_sqlenv != NULL, "sim env sqldb");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_sqldb = a_db_open(g_sqlenv, "/pldb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");

    ARng r = a_rng_seed(0xD1FF, 42);
    for (u64 i = 0; i < 2000; i++){
        g_mk[i] = i;
        g_mv[i] = a_rng_next(&r) % 4096;   /* ties for ranks / groups */
    }
    CK(db_put_rows(g_sqldb, g_tid_diff, g_mk, g_mv, 2000) == 0, "seed diff");
    for (u64 i = 0; i < 500; i++){ g_tak[i] = i; g_tav[i] = i * 10 + 1; }
    CK(db_put_rows(g_sqldb, g_tid_ta, g_tak, g_tav, 500) == 0, "seed ta");
    for (u64 i = 0; i < 100; i++){ g_tbk[i] = i * 5; g_tbv[i] = i * 35 + 2; }
    CK(db_put_rows(g_sqldb, g_tid_tb, g_tbk, g_tbv, 100) == 0, "seed tb");
    for (u64 i = 0; i < 200; i++){ g_auxk[i] = i; g_auxv[i] = i * 3 + 7; }
    CK(db_put_rows(g_sqldb, g_tid_aux, g_auxk, g_auxv, 200) == 0, "seed aux");
    return 0;
}

/* ===================== helpers =========================================== */

typedef struct Sink {
    u64* k; u64* v;
    u64 n, cap;
} Sink;

static int sinkfn(void* c, const AExecOut* b){
    Sink* s = (Sink*)c;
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

static int run_plan(ADb* db, const APlan* p, Sink* s){
    memset(s, 0, sizeof *s);
    return a_exec_run(db, p, 0, sinkfn, s);
}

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

/* ===================== reference interpreter ============================= */

static int ref_like(const u8* v, u32 vlen, const char* p, u32 plen,
                    u32 pi, u32 vi, char esc);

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
                for (u32 i = 0; i < 16 && e->list[i].name; i++)
                    if (a == strtoull(e->list[i].name, NULL, 10)) return 1;
                return 0;
            }
            if (e->op == SOP_LIKE){
                if (!e->r || e->r->kind != SX_STR || !e->r->str) return 0;
                u8 vb[8];
                for (u32 q = 0; q < 8; q++) vb[q] = (u8)(a >> (8*q));
                char esc = (e->list[0].name && e->list[0].name[0])
                          ? e->list[0].name[0] : 0;
                return (u64)ref_like(vb, 8, e->r->str, e->r->str_len, 0, 0, esc);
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

/* LIKE glob over the value's 8 LE bytes (mirrors exec.c like_glob) */
static int ref_like(const u8* v, u32 vlen, const char* p, u32 plen,
                    u32 pi, u32 vi, char esc){
    while (pi < plen){
        int lit = 0;
        char c = p[pi];
        if (esc && c == esc && pi + 1 < plen){
            pi++;
            c = p[pi];
            lit = 1;
        }
        if (!lit && c == '%'){
            while (pi < plen && p[pi] == '%') pi++;
            if (pi == plen) return 1;
            for (u32 t = vi; t <= vlen; t++)
                if (ref_like(v, vlen, p, plen, pi, t, esc)) return 1;
            return 0;
        }
        if (!lit && c == '_'){
            if (vi >= vlen) return 0;
            vi++; pi++;
            continue;
        }
        if (vi >= vlen || v[vi] != (u8)c) return 0;
        vi++; pi++;
    }
    return vi == vlen;
}

/* the P_AGG_HASH group-id fold (mirrors exec.c group_mix) */
static u64 group_mix_ref(const u64* key, u32 ng){
    u64 h = 0;
    for (u32 i = 0; i < ng; i++)
        h = a_hash_mix64(h ^ (key[i] + 0x9E3779B97F4A7C15ull + (u64)(i + 1)));
    return h;
}

/* a materialized row set for reference folding */
#define RMAX 8192
typedef struct RS { u64 k[RMAX], v[RMAX]; u64 n; } RS;

static u64 g_mismatch;

static void cmp_rows(const Sink* s, const RS* want, const char* sql, int t){
    if (s->n != want->n){
        g_mismatch++;
        printf("MISMATCH q%d: exec=%llu ref=%llu (%s)\n", t,
               (unsigned long long)s->n, (unsigned long long)want->n, sql);
        return;
    }
    for (u64 i = 0; i < s->n; i++){
        if (s->k[i] != want->k[i] || s->v[i] != want->v[i]){
            g_mismatch++;
            printf("MISMATCH q%d row %llu: (%llu,%llu) vs (%llu,%llu) (%s)\n",
                   t, (unsigned long long)i,
                   (unsigned long long)s->k[i], (unsigned long long)s->v[i],
                   (unsigned long long)want->k[i],
                   (unsigned long long)want->v[i], sql);
            u64 d = i > 2 ? i - 3 : 0;
            printf("  exec[%llu..]: ", (unsigned long long)d);
            for (u64 q = d; q < s->n && q < d + 5; q++)
                printf("(%llu,%llu) ", (unsigned long long)s->k[q],
                       (unsigned long long)s->v[q]);
            printf("\n  ref [%llu..]: ", (unsigned long long)d);
            for (u64 q = d; q < want->n && q < d + 5; q++)
                printf("(%llu,%llu) ", (unsigned long long)want->k[q],
                       (unsigned long long)want->v[q]);
            printf("\n");
            return;
        }
    }
}

/* run one query end-to-end and compare against `want` */
static void check_query(const char* sql, const RS* want, int t){
    APlan* p = NULL;
    int rc = plan_query(sql, &p);
    if (rc != A_OK){
        g_mismatch++;
        printf("MISMATCH q%d: plan rc=%d (%s)\n", t, rc, sql);
        return;
    }
    Sink s;
    rc = run_plan(g_sqldb, p, &s);
    if (rc != A_OK){
        g_mismatch++;
        printf("MISMATCH q%d: exec rc=%d (%s)\n", t, rc, sql);
        a_plan_free(p);
        return;
    }
    cmp_rows(&s, want, sql, t);
    free(s.k); free(s.v);
    a_plan_free(p);
}

/* ===================== 1. parser goldens (v2.1 grammar) ================== */

static int t_parser_v2(void){
    /* window spec parses STRUCTURED: flags in op, exprs in args, and
     * the verbatim spec text still rides path */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT row_number() OVER (PARTITION BY k ORDER BY v DESC) FROM diff";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "win parse");
        ASqlExpr* e = st->items[0].e;
        CK(e && e->kind == SX_FUNC && e->nargs == 2 &&
           e->op == (1|2|4), "window flags partition|order|desc");
        CK(e->args[0] && e->args[0]->kind == SX_COL &&
           strcmp(e->args[0]->col, "k") == 0, "partition expr");
        CK(e->args[1] && e->args[1]->kind == SX_COL &&
           strcmp(e->args[1]->col, "v") == 0, "order expr");
        CK(e->path && strcmp(e->path, "PARTITION BY k ORDER BY v DESC") == 0,
           "verbatim path");
        a_sql_free(st);
    }
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT rank() OVER (ORDER BY k) FROM diff";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "win-order-only parse");
        ASqlExpr* e = st->items[0].e;
        CK(e && e->nargs == 1 && e->op == 2 &&
           e->args[0] && strcmp(e->args[0]->col, "k") == 0,
           "order-only window args");
        a_sql_free(st);
    }
    /* LIKE ... ESCAPE rides list[0] */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT * FROM diff WHERE v LIKE 'a\\_%' ESCAPE '\\'";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "like-escape parse");
        CK(st->where && st->where->kind == SX_BINOP &&
           st->where->op == SOP_LIKE &&
           st->where->list[0].name && st->where->list[0].name[0] == '\\',
           "escape char in list[0]");
        CK(st->where->r && st->where->r->kind == SX_STR &&
           strcmp(st->where->r->str, "a\\_%") == 0, "pattern text");
        a_sql_free(st);
    }
    /* EXISTS desugars: ctes[] + a SEMI join; correlated conjunct hoists */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT * FROM ta WHERE EXISTS "
                        "(SELECT * FROM tb WHERE tb.v > 100 AND tb.k = ta.k)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "exists parse");
        CK(st->where == NULL, "exists conjunct left the WHERE");
        CK(st->n_ctes == 1 && st->n_joins == 1, "exists desugar counts");
        CK(st->joins[0].join_kind == JK_SEMI, "exists -> SEMI");
        CK(st->joins[0].table && strncmp(st->joins[0].table, "__sq", 4) == 0,
           "synthetic cte name");
        CK(st->joins[0].table == st->joins[0].alias, "alias is same pointer");
        CK(st->joins[0].cond && st->joins[0].cond->kind == SX_BINOP,
           "correlation hoisted to ON");
        CK(st->ctes[0].sub && st->ctes[0].sub->from_table &&
           strcmp(st->ctes[0].sub->from_table->col, "tb") == 0,
           "sub body FROM parsed structurally");
        CK(st->ctes[0].sub->n_items == 0, "sub body is SELECT *");
        CK(st->ctes[0].sub->where &&
           st->ctes[0].sub->where->op == SOP_GT,
           "inner-only conjunct stayed inside");
        a_sql_free(st);
    }
    /* NOT EXISTS -> ANTI */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT * FROM ta WHERE NOT EXISTS "
                        "(SELECT * FROM tb WHERE tb.k = ta.k)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "not-exists parse");
        CK(st->n_joins == 1 && st->joins[0].join_kind == JK_ANTI,
           "not exists -> ANTI");
        a_sql_free(st);
    }
    /* IN (SELECT ...): one column, cond is x = __sqN.col */
    {
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        const char* q = "SELECT * FROM ta WHERE ta.v IN "
                        "(SELECT v FROM diff WHERE k < 500)";
        CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
           "in-subq parse");
        CK(st->where == NULL && st->n_ctes == 1 && st->n_joins == 1,
           "in-subq desugar counts");
        CK(st->joins[0].join_kind == JK_SEMI, "in-subq -> SEMI");
        CK(st->joins[0].cond && st->joins[0].cond->op == SOP_EQ &&
           st->joins[0].cond->l && strcmp(st->joins[0].cond->l->col, "ta.v") == 0,
           "in-subq ON lhs");
        a_sql_free(st);
    }
    /* parse rejections */
    const char* bad[] = {
        "SELECT EXISTS (SELECT * FROM tb) FROM ta",   /* outside WHERE */
        "SELECT * FROM ta WHERE v IN (SELECT v, k FROM tb)",
        "SELECT * FROM ta WHERE v IN (SELECT v FROM tb WHERE tb.k = ta.k)",
        "SELECT * FROM ta WHERE v LIKE 'a' ESCAPE 'ab'",
        "SELECT row_number() OVER (PARTITION k ORDER BY v) FROM diff",
    };
    for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
        ASqlStmt* st = (ASqlStmt*)1;
        char err[96]; u32 epos = 0;
        int rc = a_sql_parse(bad[i], (u32)strlen(bad[i]),
                             &st, err, sizeof err, &epos);
        CK(rc != A_OK && st == NULL, "reject #%u '%s' parsed", i, bad[i]);
        (void)epos;
    }
    SEC("parser v2.1 goldens");
}

/* ===================== 2. planner canonicals ============================= */

static int t_planner_v2(void){
    char buf[2048];
    char kinds[24][24];
    u32 nk;

    struct { const char* sql; const char* want[8]; u32 n; } canon[] = {
        { "SELECT row_number() OVER (ORDER BY v) FROM diff",
          { "P_WINDOW", "P_SORT", "P_SCAN_JIT" }, 3 },
        { "SELECT rank() OVER (PARTITION BY v % 4 ORDER BY k DESC) FROM diff",
          { "P_WINDOW", "P_SORT", "P_SCAN_JIT" }, 3 },
        { "WITH c AS (SELECT * FROM diff) SELECT * FROM c",
          { "P_SCAN_TEMP", "P_SCAN_JIT" }, 2 },
        { "WITH c AS (SELECT k, v FROM diff WHERE v < 99) "
          "SELECT * FROM c JOIN ta ON c.k = ta.k",
          { "P_JOIN_HASH", "P_SCAN_TEMP", "P_SCAN_JIT", "P_SCAN_JIT" }, 4 },
        { "SELECT COUNT(*) FROM diff GROUP BY k % 2, v % 3",
          { "P_AGG_HASH", "P_SCAN_JIT" }, 2 },
        { "SELECT SUM(v) FROM diff GROUP BY k % 3, v % 5 "
          "HAVING SUM(v) > 10",
          { "P_FILTER", "P_AGG_HASH", "P_SCAN_JIT" }, 3 },
        { "SELECT * FROM ta WHERE EXISTS "
          "(SELECT * FROM tb WHERE tb.k = ta.k)",
          { "P_JOIN_SEMI", "P_SCAN_JIT", "P_SCAN_TEMP", "P_SCAN_JIT" }, 4 },
        { "SELECT * FROM ta WHERE ta.k IN "
          "(SELECT k FROM diff WHERE diff.v > 2000) LIMIT 5",
          { "P_LIMIT", "P_JOIN_SEMI", "P_SCAN_JIT", "P_SCAN_TEMP",
            "P_PROJECT", "P_SCAN_JIT" }, 6 },
        /* greedy min-intermediate: the NL cross (ta.k < tb.k) estimates
         * cur*R, the equi joins min(cur,R) — the greedy runs the equi
         * aux join FIRST and leaves the last INNER (diff, the v
         * producer) pinned at the end. Syntactic order would be
         * NL(tb), HASH(aux), HASH(diff). */
        { "SELECT * FROM ta JOIN tb ON ta.k < tb.k "
          "JOIN aux ON ta.k = aux.k JOIN diff ON ta.k = diff.k",
          { "P_JOIN_HASH", "P_JOIN_NL", "P_JOIN_HASH", "P_SCAN_JIT",
            "P_SCAN_JIT", "P_SCAN_JIT", "P_SCAN_JIT" }, 7 },
    };
    for (u32 i = 0; i < sizeof canon / sizeof canon[0]; i++){
        APlan* p = NULL;
        int rc = plan_query(canon[i].sql, &p);
        CK(rc == A_OK && p, "plan canon %u rc=%d", i, rc);
        CK(kinds_of(p, buf, sizeof buf, kinds, &nk) == 0, "explain %u", i);
        CK(nk == canon[i].n, "canon %u: %u kinds want %u", i, nk, canon[i].n);
        CK(kinds_equal(kinds, nk, canon[i].want), "canon %u kinds", i);
        a_plan_free(p);
    }

    /* NOT EXISTS lowers to P_JOIN_SEMI with the ANTI kind byte */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta WHERE NOT EXISTS "
                      "(SELECT * FROM tb WHERE tb.k = ta.k)", &p) == A_OK,
           "not-exists plan");
        CK(p->kind == P_JOIN_SEMI && p->table_id == JK_ANTI,
           "not-exists kind byte");
        a_plan_free(p);
    }
    /* EXISTS lowers to P_JOIN_SEMI with the SEMI kind byte */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM ta WHERE EXISTS "
                      "(SELECT * FROM tb WHERE tb.k = ta.k)", &p) == A_OK,
           "exists plan");
        CK(p->kind == P_JOIN_SEMI && p->table_id == JK_SEMI, "exists kind byte");
        a_plan_free(p);
    }
    /* ESCAPE'd LIKE rides an interpreted P_FILTER above the scan */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM diff WHERE v LIKE 'a\\_%' ESCAPE '\\'",
                      &p) == A_OK, "esc-like plan");
        CK(p->kind == P_FILTER, "esc-like filter root");
        CK(p->kids[0] && p->kids[0]->kind == P_SCAN_JIT, "esc-like scan kid");
        a_plan_free(p);
    }
    /* plain LIKE rides the scan cond (Wave-2C JIT path) */
    {
        APlan* p = NULL;
        CK(plan_query("SELECT * FROM diff WHERE v LIKE 'a%'", &p) == A_OK,
           "plain-like plan");
        CK(p->kind == P_SCAN_JIT && p->cond != NULL, "plain-like scan cond");
        a_plan_free(p);
    }

    /* honest rejects */
    struct { const char* sql; int rc; } rej[] = {
        { "SELECT row_number() OVER (ORDER BY k), COUNT(*) FROM diff", A_ERR_TOOBIG },
        { "SELECT row_number() OVER (ORDER BY k), rank() OVER (ORDER BY v) FROM diff", A_ERR_TOOBIG },
        { "SELECT row_number() OVER (ORDER BY k) FROM diff GROUP BY k", A_ERR_TOOBIG },
        { "SELECT rank(k) OVER (ORDER BY v) FROM diff", A_ERR_TOOBIG },
        { "SELECT COUNT(*) FROM diff GROUP BY k % 2, v % 3, k % 5, v % 7, k % 11", A_ERR_TOOBIG },
        { "SELECT COUNT(*) FROM diff GROUP BY k % 2, v % 3 "
          "HAVING k % 2 = 1", A_ERR_TOOBIG },
        { "SELECT * FROM diff WHERE v LIKE k", A_ERR_TOOBIG },
        { "WITH c AS (SELECT k + v FROM diff) SELECT * FROM c", A_ERR_TOOBIG },
        { "WITH c AS (SELECT * FROM diff) SELECT * FROM c JOIN nosuch ON c.k = nosuch.k", A_ERR_NOTFOUND },
        { "SELECT * FROM __sq0", A_ERR_NOTFOUND },
    };
    for (u32 i = 0; i < sizeof rej / sizeof rej[0]; i++){
        APlan* p = (APlan*)1;
        int rc = plan_query(rej[i].sql, &p);
        CK(rc == rej[i].rc, "reject %u '%s': rc=%d want %d", i, rej[i].sql,
           rc, rej[i].rc);
        CK(p == NULL, "reject %u produced a plan", i);
    }

    SEC("planner v2.1 canonicals");
}

/* ===================== 3. THE differential (200 queries) ================== */

/* stable ORDER BY on a materialized row set: keys computed by
 * ref_eval over (k,v), DESC keys bit-inverted (~x == 0-(x+1)) */
typedef struct ORow { u64 k, v, a, b; u32 idx; } ORow;

static void orow_key(ORow* r, const ASqlStmt* st, u32 i){
    r->a = r->b = 0;
    if (st->n_order > 0){
        u64 ka = ref_eval(st->order_by[0].e, r->k, r->v);
        r->a = st->order_by[0].desc ? ~ka : ka;
    }
    if (st->n_order > 1){
        u64 kb = ref_eval(st->order_by[1].e, r->k, r->v);
        r->b = st->order_by[1].desc ? ~kb : kb;
    }
    r->idx = i;
}

static int orow_less(const ORow* x, const ORow* y){
    if (x->a != y->a) return x->a < y->a;
    if (x->b != y->b) return x->b < y->b;
    return x->idx < y->idx;
}

/* apply ORDER BY (stable) + LIMIT/OFFSET to a materialized row set */
static void ref_order_clip(RS* rs, const ASqlStmt* st){
    if (st->n_order > 0 && rs->n > 1){
        static ORow tmp[RMAX];
        for (u64 i = 0; i < rs->n; i++){
            tmp[i].k = rs->k[i];
            tmp[i].v = rs->v[i];
            orow_key(&tmp[i], st, (u32)i);
        }
        for (u64 i = 1; i < rs->n; i++){
            ORow cur = tmp[i];
            u64 j = i;
            while (j > 0 && orow_less(&cur, &tmp[j-1])){
                tmp[j] = tmp[j-1];
                j--;
            }
            tmp[j] = cur;
        }
        for (u64 i = 0; i < rs->n; i++){
            rs->k[i] = tmp[i].k;
            rs->v[i] = tmp[i].v;
        }
    }
    u64 start = st->offset;
    u64 count = rs->n > start ? rs->n - start : 0;
    if (st->limit != A_U64_MAX && count > st->limit) count = st->limit;
    for (u64 i = 0; i < count; i++){
        rs->k[i] = rs->k[start + i];
        rs->v[i] = rs->v[start + i];
    }
    rs->n = count;
}

/* the diff table as a row set */
static void ref_diff_all(RS* rs){
    rs->n = 2000;
    for (u64 i = 0; i < 2000; i++){ rs->k[i] = g_mk[i]; rs->v[i] = g_mv[i]; }
}

/* -------- per-family reference computations -------- */

/* A: single-table WHERE/ORDER/LIMIT over diff */
static void ref_family_a(RS* rs, const ASqlStmt* st){
    ref_diff_all(rs);
    if (st->where){
        u64 w = 0;
        for (u64 i = 0; i < rs->n; i++)
            if (ref_eval(st->where, rs->k[i], rs->v[i])){
                rs->k[w] = rs->k[i]; rs->v[w] = rs->v[i]; w++;
            }
        rs->n = w;
    }
    ref_order_clip(rs, st);
}

/* B: LIKE families over diff */
static void ref_family_b(RS* rs, const ASqlStmt* st){
    ref_family_a(rs, st);   /* LIKE is just a predicate to the reference */
}

/* C: joins — fold per the composite-carry rule, syntactic order */
typedef struct JSpec {
    u32 nj;                       /* 1..3 */
    u32 inner[3];                 /* 0=tb 1=aux 2=diff */
    u8 kind[3];                   /* JK_* per join */
    int nl;                       /* the ON is non-equi (ta.k < tb.k) */
    u64 nl_limit;                 /* LIMIT above the NL join */
    int where_on_last;            /* WHERE references the last INNER v */
    u64 where_thr;
    int where_on_base;            /* WHERE references ta.k */
    u64 base_thr;
} JSpec;

static void inner_rows(u32 which, const u64** k, const u64** v, u64* n){
    switch (which){
        case 0: *k = g_tbk; *v = g_tbv; *n = 100; break;
        case 1: *k = g_auxk; *v = g_auxv; *n = 200; break;
        default: *k = g_mk; *v = g_mv; *n = 2000; break;
    }
}

static void ref_join_query(RS* rs, const JSpec* js, const ASqlStmt* st){
    u64 k[RMAX], v[RMAX];
    u64 n = 500;
    for (u64 i = 0; i < 500; i++){ k[i] = g_tak[i]; v[i] = g_tav[i]; }
    /* the NL shape carries its LIMIT above the join: the fold stops
     * once that many rows survive the WHERE (evaluated inline on the
     * composite (k, tb.v) row — exactly what the executor streams
     * through P_FILTER -> P_LIMIT). */
    u64 limit = (js->nl && js->nl_limit) ? js->nl_limit : A_U64_MAX;
    u64 emitted = 0;

    for (u32 j = 0; j < js->nj; j++){
        const u64* ik; const u64* iv; u64 in;
        inner_rows(js->inner[j], &ik, &iv, &in);
        static u64 nk[RMAX], nv[RMAX];   /* statics: 2 x 64KB */
        u64 nn = 0;
        int nl_here = js->nl && j == 0;
        u8 kd = js->kind[j];
        for (u64 o = 0; o < n; o++){
            if (nl_here && emitted >= limit) break;
            int matched = 0;
            for (u64 q = 0; q < in; q++){
                int hit = nl_here ? (k[o] < ik[q]) : (k[o] == ik[q]);
                if (!hit) continue;
                matched = 1;
                if (kd == JK_INNER || kd == JK_LEFT){
                    if (nl_here){
                        /* stream through the WHERE + LIMIT */
                        if (emitted >= limit) break;
                        if (st->where && !ref_eval(st->where, k[o], iv[q]))
                            continue;
                        emitted++;
                    }
                    if (nn < RMAX){ nk[nn] = k[o]; nv[nn] = iv[q]; nn++; }
                    if (!nl_here) break;   /* ta.k unique on tb/aux/diff */
                } else {
                    break;   /* SEMI: existence check only */
                }
            }
            if (!matched){
                if (kd == JK_LEFT && nn < RMAX){
                    nk[nn] = k[o]; nv[nn] = 0; nn++;
                } else if (kd == JK_ANTI && nn < RMAX){
                    nk[nn] = k[o]; nv[nn] = v[o]; nn++;
                }
            } else if (kd == JK_SEMI && nn < RMAX){
                nk[nn] = k[o]; nv[nn] = v[o]; nn++;
            }
        }
        memcpy(k, nk, sizeof k);
        memcpy(v, nv, sizeof v);
        n = nn;
        if (nl_here && emitted >= limit) break;
    }
    /* WHERE above the join (skip for the NL shape: applied inline) */
    u64 w = 0;
    if (!(js->nl && js->nl_limit)){
        for (u64 i = 0; i < n; i++){
            int keep = 1;
            if (js->where_on_last && !(v[i] > js->where_thr)) keep = 0;
            if (js->where_on_base && !(k[i] < js->base_thr)) keep = 0;
            if (st->where && keep)
                keep = ref_eval(st->where, k[i], v[i]) != 0;
            if (keep){ k[w] = k[i]; v[w] = v[i]; w++; }
        }
    } else {
        w = n;
    }
    rs->n = w;
    for (u64 i = 0; i < w; i++){ rs->k[i] = k[i]; rs->v[i] = v[i]; }
    ref_order_clip(rs, st);
}

/* D: windows over diff */
typedef struct WSpec {
    const char* fn;       /* row_number | rank | dense_rank */
    int has_part;
    const char* pexpr;    /* e.g. "v % 4" */
    int has_order;
    const char* oexpr;
    int desc;
} WSpec;

static void ref_window_query(RS* rs, const ASqlStmt* st, const WSpec* ws){
    /* 1. filter (scan order) */
    RS base;
    ref_diff_all(&base);
    if (st->where){
        u64 w = 0;
        for (u64 i = 0; i < base.n; i++)
            if (ref_eval(st->where, base.k[i], base.v[i])){
                base.k[w] = base.k[i]; base.v[w] = base.v[i]; w++;
            }
        base.n = w;
    }
    /* 2. stable sort by (partition, order-asc-or-desc) */
    typedef struct WR { u64 k, v, part, ord; u32 idx; } WR;
    static WR rows[RMAX];
    u64 n = 0;
    for (u64 i = 0; i < base.n; i++){
        rows[n].k = base.k[i];
        rows[n].v = base.v[i];
        rows[n].idx = (u32)n;
        n++;
    }
    /* sort keys: the structured window spec rides the item (partition
     * at args[0], order at args[has_partition]); DESC = bit-inverted */
    const ASqlExpr* witem = st->items[0].e;
    const ASqlExpr* pe = NULL, *oe = NULL;
    if (witem && witem->kind == SX_FUNC && witem->path){
        if (witem->op & 1) pe = witem->args[0];
        if (witem->op & 2) oe = witem->args[witem->op & 1 ? 1 : 0];
    }
    for (u64 i = 0; i < n; i++){
        rows[i].part = pe ? ref_eval(pe, rows[i].k, rows[i].v) : 0;
        u64 o = oe ? ref_eval(oe, rows[i].k, rows[i].v) : 0;
        rows[i].ord = ws->desc ? ~o : o;
    }
    for (u64 i = 1; i < n; i++){
        WR cur = rows[i];
        u64 j = i;
        while (j > 0){
            const WR* x = &cur; const WR* y = &rows[j-1];
            int less = x->part != y->part ? x->part < y->part :
                       (x->ord != y->ord ? x->ord < y->ord : x->idx < y->idx);
            if (!less) break;
            rows[j] = rows[j-1];
            j--;
        }
        rows[j] = cur;
    }
    /* 3. streaming ranks (mirror exec.c win_row) */
    u64 rn = 0, rk = 0, dk = 0, pp = 0, po = 0;
    int have = 0;
    rs->n = 0;
    for (u64 i = 0; i < n; i++){
        u64 part = rows[i].part;
        u64 ord = rows[i].ord;
        if (!have || part != pp){
            rn = rk = dk = 1;
        } else {
            rn++;
            if (ord != po){ rk = rn; dk++; }
        }
        have = 1; pp = part; po = ord;
        u64 res = strcmp(ws->fn, "row_number")==0 ? rn :
                  strcmp(ws->fn, "rank")==0 ? rk : dk;
        rs->k[rs->n] = rows[i].k;
        rs->v[rs->n] = res;
        rs->n++;
    }
    /* 4. outer ORDER BY / LIMIT: v is now the rank */
    ref_order_clip(rs, st);
}

/* E: CTE queries — materialize the body, then run the main shape */
typedef struct CSpec {
    int body_star;          /* SELECT * vs SELECT k, v */
    u64 body_thr;           /* body: WHERE v < thr */
    int join_ta;            /* main: JOIN ta ON c.k = ta.k */
    int where_main;         /* main: WHERE on ta.v > thr */
    u64 main_thr;
    int window;             /* main: rank() over the CTE */
    int plain_order;        /* main: ORDER BY k */
} CSpec;

static void ref_cte_query(RS* rs, const ASqlStmt* st, const CSpec* cs){
    RS c;
    c.n = 0;
    for (u64 i = 0; i < 2000; i++){
        if (g_mv[i] < cs->body_thr){
            c.k[c.n] = g_mk[i];
            c.v[c.n] = g_mv[i];
            c.n++;
        }
    }
    if (cs->join_ta){
        RS j;
        j.n = 0;
        for (u64 i = 0; i < c.n; i++)
            for (u64 q = 0; q < 500; q++)
                if (c.k[i] == g_tak[q]){
                    j.k[j.n] = c.k[i];
                    j.v[j.n] = g_tav[q];
                    j.n++;
                }
        c = j;
        if (cs->where_main){
            u64 w = 0;
            for (u64 i = 0; i < c.n; i++)
                if (c.v[i] > cs->main_thr){
                    c.k[w] = c.k[i]; c.v[w] = c.v[i]; w++;
                }
            c.n = w;
        }
    }
    rs->n = c.n;
    for (u64 i = 0; i < c.n; i++){ rs->k[i] = c.k[i]; rs->v[i] = c.v[i]; }
    if (cs->window){
        /* rank() over the materialized CTE: stable (partition, order)
         * sort + streaming ranks — the generated spec is fixed */
        typedef struct WR { u64 k, v, part, ord; u32 idx; } WR;
        static WR rows[RMAX];
        u64 n = rs->n;
        for (u64 i = 0; i < n; i++){
            rows[i].k = rs->k[i];
            rows[i].v = rs->v[i];
            rows[i].part = rows[i].k % 4;    /* PARTITION BY k % 4 */
            rows[i].ord = rows[i].v;          /* ORDER BY v (ASC) */
            rows[i].idx = (u32)i;
        }
        for (u64 i = 1; i < n; i++){
            WR cur = rows[i];
            u64 j = i;
            while (j > 0){
                const WR* x = &cur; const WR* y = &rows[j-1];
                int less = x->part != y->part ? x->part < y->part :
                           (x->ord != y->ord ? x->ord < y->ord : x->idx < y->idx);
                if (!less) break;
                rows[j] = rows[j-1];
                j--;
            }
            rows[j] = cur;
        }
        u64 rn = 0, rk = 0, dk = 0, pp = 0, po = 0;
        int have = 0;
        rs->n = 0;
        for (u64 i = 0; i < n; i++){
            if (!have || rows[i].part != pp){ rn = rk = dk = 1; }
            else { rn++; if (rows[i].ord != po){ rk = rn; dk++; } }
            have = 1; pp = rows[i].part; po = rows[i].ord;
            rs->k[rs->n] = rows[i].k;
            rs->v[rs->n] = rk;
            rs->n++;
        }
    }
    ref_order_clip(rs, st);
}

/* F: multi-column GROUP BY */
typedef struct GSpec {
    const char* agg;        /* COUNT(*) | SUM(v) | MIN(v) | MAX(v) */
    u32 ng;                 /* 2..3 */
    const char* gexpr[3];   /* group expression texts */
    int having;             /* HAVING agg > h */
    u64 having_thr;
    int order_desc;         /* ORDER BY agg DESC */
} GSpec;

static void ref_group_query(RS* rs, const ASqlStmt* st, const GSpec* gs){
    /* group exprs come from the statement (parsed); fold first-seen */
    const ASqlExpr* ge[3];
    u32 ng = 0;
    for (u32 i = 0; i < st->n_group && i < 3; i++) ge[ng++] = st->group_by[i];
    u64 keys[RMAX][3];
    u64 cnt[RMAX], sum[RMAX], mn[RMAX], mx[RMAX];
    u32 ngroups = 0;
    for (u64 i = 0; i < 2000; i++){
        u64 kv[3];
        for (u32 g = 0; g < ng; g++)
            kv[g] = ref_eval(ge[g], g_mk[i], g_mv[i]);
        u64 found = ngroups;
        for (u64 q = 0; q < ngroups; q++){
            int same = 1;
            for (u32 g = 0; g < ng; g++)
                if (keys[q][g] != kv[g]){ same = 0; break; }
            if (same){ found = q; break; }
        }
        if (found == ngroups){
            for (u32 g = 0; g < ng; g++) keys[ngroups][g] = kv[g];
            cnt[ngroups] = 0; sum[ngroups] = 0;
            mn[ngroups] = g_mv[i]; mx[ngroups] = g_mv[i];
            ngroups++;
        }
        cnt[found]++;
        sum[found] += g_mv[i];
        if (g_mv[i] < mn[found]) mn[found] = g_mv[i];
        if (g_mv[i] > mx[found]) mx[found] = g_mv[i];
    }
    /* emit (group_mix, aggval) first-seen */
    typedef struct GRow { u64 gid, val, first; } GRow;
    static GRow gr[RMAX];
    u64 gn = 0;
    for (u64 q = 0; q < ngroups; q++){
        u64 val;
        if (strcmp(gs->agg, "COUNT(*)")==0) val = cnt[q];
        else if (strcmp(gs->agg, "SUM(v)")==0) val = sum[q];
        else if (strcmp(gs->agg, "MIN(v)")==0) val = mn[q];
        else val = mx[q];
        if (gs->having && !(val > gs->having_thr)) continue;
        gr[gn].gid = group_mix_ref(keys[q], ng);
        gr[gn].val = val;
        gr[gn].first = q;
        gn++;
    }
    if (gs->order_desc && gn > 1){
        for (u64 i = 1; i < gn; i++){
            GRow cur = gr[i];
            u64 j = i;
            while (j > 0 && (~(cur.val)) < (~(gr[j-1].val))){
                gr[j] = gr[j-1];
                j--;
            }
            gr[j] = cur;
        }
    }
    rs->n = 0;
    for (u64 i = 0; i < gn; i++){
        rs->k[rs->n] = gr[i].gid;
        rs->v[rs->n] = gr[i].val;
        rs->n++;
    }
    ref_order_clip(rs, st);
}

/* ============ 4. item 21: the plan-node registry seam (the proof) =========
 * THE ITEM'S OWN GATE is "geo/columnar/ts nodes added without exec.c
 * edits (proven by the next wave)" -- this section proves the seam NOW
 * from the outside, through exactly the channel β-2's geo/ts/columnar
 * modules will use: a P_SCAN_GEO node REGISTERED FROM THE TEST BINARY
 * executes through a_exec_run, composes with a built-in scan beneath
 * it via the public a_exec_node_drain_child channel, renders through
 * the registry label in EXPLAIN, and the EXPLAIN ANALYZE census wrap
 * counts its rows -- with exec.c untouched by any of it. */

/* the fake store's row: (cell id, ring) then the kid's rows beneath */
static int geo_drain(AExecNodeCtx* xc, const APlan* p, AExecRowCb fn,
                    void* rctx){
    if (fn(rctx, p->table_id, p->lo) != 0) return A_OK;  /* consumer stop */
    /* the kid drains through the PUBLIC channel: guard + census wrap +
     * registry dispatch -- the same path every built-in kid rides */
    return a_exec_node_drain_child(xc, p->kids[0], fn, rctx);
}

static void geo_label(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_GEO(cell=%llu, ring=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)p->hi);
}

static const APlanNodeOps k_geo_ops = { "P_SCAN_GEO", geo_label, geo_drain };

static int t_node_registry(void){
    /* (a) built-in census: the 19 pre-registry kinds are in */
    u32 base = a_plan_node_registry_count();
    CK(base >= 19, "registry count %u < 19", base);

    /* (b) an UNREGISTERED kind is corruption at execution and an empty
     * line at EXPLAIN -- the pre-registry switch tail, preserved */
    APlan* kid = NULL;
    CK(plan_query("SELECT * FROM diff WHERE k < 10", &kid) == A_OK,
       "kid plan");
    APlan* ts = (APlan*)calloc(1, sizeof(APlan));
    CK(ts != NULL, "oom");
    ts->kind = P_SCAN_TS;
    ts->kids[0] = kid;
    Sink s;
    CK(run_plan(g_sqldb, ts, &s) == A_ERR_CORRUPT,
       "unregistered P_SCAN_TS must be A_ERR_CORRUPT (never silent)");
    free(s.k); free(s.v);
    char eb[512], kb[256];
    CK(a_plan_explain(kid, kb, sizeof kb) == A_OK, "kid explain");
    CK(a_plan_explain(ts, eb, sizeof eb) == A_OK, "ts explain");
    char want[512];
    snprintf(want, sizeof want, "\n  %s", kb);
    CK(strcmp(eb, want) == 0,
       "unregistered kind renders an empty line: '%s' vs '%s'", eb, want);

    /* (c) registration: the module channel β-2 uses */
    CK(a_plan_node_register(P_SCAN_GEO, &k_geo_ops) == A_OK, "register geo");
    CK(a_plan_node_register(P_SCAN_GEO, &k_geo_ops) == A_OK,
       "re-register replaces the module's own entry (idempotent init)");
    CK(a_plan_node_register(P_FILTER, &k_geo_ops) == A_ERR_BUSY,
       "built-in kinds refuse displacement");
    CK(a_plan_node_registry_count() == base + 1, "count after register");
    CK(a_plan_node_ops(P_SCAN_GEO) == &k_geo_ops, "ops lookup");
    CK(a_plan_node_ops((APlanKind)(P_SCAN_GEO | A_PLAN_HINT)) == &k_geo_ops,
       "hint bit stripped by the lookup");

    /* (d) execution: the registered node runs through a_exec_run and
     * composes with the built-in scan beneath it */
    APlan* geo = (APlan*)calloc(1, sizeof(APlan));
    CK(geo != NULL, "oom");
    geo->kind = P_SCAN_GEO;
    geo->kids[0] = kid;
    geo->table_id = 0xFEED;
    geo->lo = 0x77;
    geo->hi = 3;
    memset(&s, 0, sizeof s);
    CK(a_exec_run(g_sqldb, geo, 0, sinkfn, &s) == A_OK, "geo exec rc");
    CK(s.n == 11, "geo rows %llu want 11 (1 cell + 10 kid)",
       (unsigned long long)s.n);
    CK(s.k[0] == 0xFEED && s.v[0] == 0x77, "the cell row leads");
    free(s.k); free(s.v);

    /* (e) EXPLAIN: the registry label renders, byte-shaped */
    char gb[512];
    CK(a_plan_explain(geo, gb, sizeof gb) == A_OK, "geo explain");
    snprintf(want, sizeof want, "P_SCAN_GEO(cell=65261, ring=3)\n  %s", kb);
    CK(strcmp(gb, want) == 0, "geo explain '%s' vs '%s'", gb, want);

    /* (f) EXPLAIN ANALYZE: the census wrap counts the registered node's
     * emissions through the public drain channel -- 11 at the geo node,
     * 10 at the built-in kid */
    char ab[512];
    int rc = a_plan_explain_analyze(g_sqldb, geo, 0, ab, sizeof ab);
    CK(rc == A_OK, "geo analyze rc=%d", rc);
    CK(strncmp(ab, "P_SCAN_GEO(cell=65261, ring=3) [rows=11]\n",
               sizeof "P_SCAN_GEO(cell=65261, ring=3) [rows=11]\n" - 1) == 0,
       "analyze geo line: '%.60s'", ab);
    CK(strstr(ab, "[rows=10]\n") != NULL, "analyze kid rows: '%s'", ab);

    a_plan_free(geo);   /* frees the kid tree */
    free(ts);           /* the kid moved into geo; ts is bare */

    SEC("item 21 plan-node registry: external kind executes, composes, "
        "explains, and ANALYZEs with zero exec.c edits");
    return 0;
}

/* -------- the generator -------- */

static int t_differential(u64 seed){
    ARng rng = a_rng_seed(seed, 0xD1FF);
    char sql[640];
    for (int t = 0; t < 200; t++){
        int fam = t % 7;    /* interleaved families */
        ASqlStmt* st = NULL;
        char err[128]; u32 epos = 0;
        int rc = A_ERR_IO;
        RS want;

        if (fam == 0 || fam == 1){    /* A: base WHERE/ORDER/LIMIT (30) */
            sql[0] = '\0';
            strcat(sql, "SELECT * FROM diff WHERE ");
            char one[160];
            int npred = 1 + (int)(a_rng_next(&rng) % 2);
            for (int p = 0; p < npred; p++){
                if (p) strcat(sql, " AND ");
                u64 shape = a_rng_next(&rng) % 8;
                switch (shape){
                    case 0: case 1:
                        snprintf(one, sizeof one, "k %s %llu",
                                 (const char*[]){"=", "!=", "<", "<=", ">", ">="}
                                 [a_rng_below32(&rng, 6)],
                                 (unsigned long long)(a_rng_next(&rng) % 2200));
                        break;
                    case 2: case 3:
                        snprintf(one, sizeof one, "v %s %llu",
                                 (const char*[]){"=", "!=", "<", "<=", ">", ">="}
                                 [a_rng_below32(&rng, 6)],
                                 (unsigned long long)(a_rng_next(&rng) % 4096));
                        break;
                    case 4:
                        snprintf(one, sizeof one, "v BETWEEN %llu AND %llu",
                                 (unsigned long long)(a_rng_next(&rng) % 3000),
                                 (unsigned long long)(3000 + a_rng_next(&rng) % 1500));
                        break;
                    case 5:
                        snprintf(one, sizeof one, "k IN (%llu, %llu, %llu)",
                                 (unsigned long long)(a_rng_next(&rng) % 2000),
                                 (unsigned long long)(a_rng_next(&rng) % 2000),
                                 (unsigned long long)(a_rng_next(&rng) % 2000));
                        break;
                    case 6:
                        snprintf(one, sizeof one, "(k + v) %% %llu %s %llu",
                                 (unsigned long long)(3 + a_rng_below32(&rng, 10)),
                                 (a_rng_next(&rng) & 1) ? "=" : ">",
                                 (unsigned long long)(a_rng_next(&rng) % 2000));
                        break;
                    default:
                        snprintf(one, sizeof one,
                                 "CASE WHEN k < 1000 THEN v ELSE k END %s %llu",
                                 (a_rng_next(&rng) & 1) ? ">" : "<=",
                                 (unsigned long long)(a_rng_next(&rng) % 4096));
                        break;
                }
                if (npred > 1 && (shape == 4 || shape == 5)){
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
            if (a_rng_next(&rng) % 4 != 0){
                snprintf(one, sizeof one, " LIMIT %llu",
                         (unsigned long long)a_rng_below32(&rng, 41));
                strcat(sql, one);
                if (a_rng_next(&rng) % 2){
                    snprintf(one, sizeof one, " OFFSET %llu",
                             (unsigned long long)a_rng_below32(&rng, 26));
                    strcat(sql, one);
                }
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "A parse %d: %s @%u (%s)", t, err, epos, sql);
            ref_family_a(&want, st);
        }
        else if (fam == 2){         /* B: LIKE [ESCAPE] (25) */
            sql[0] = '\0';
            strcat(sql, "SELECT * FROM diff WHERE ");
            char one[160];
            u64 shape = a_rng_next(&rng) % 6;
            char c = (char)(0x21 + a_rng_below32(&rng, 0x5e));
            char esc = (a_rng_next(&rng) & 1) ? '\\' : '|';
            switch (shape){
                case 0: snprintf(one, sizeof one, "v LIKE '%c%%'", c); break;
                case 1: snprintf(one, sizeof one, "v LIKE '_%c%%'", c); break;
                case 2: snprintf(one, sizeof one, "v LIKE '%%%c%%'", c); break;
                case 3: snprintf(one, sizeof one, "v LIKE '%c\\_%%' ESCAPE '%c'", c, esc); break;
                case 4: snprintf(one, sizeof one, "v LIKE '%c\\%%%%' ESCAPE '%c'", c, esc); break;
                default: snprintf(one, sizeof one, "v NOT LIKE '%c%%'", c); break;
            }
            strcat(sql, one);
            if (a_rng_next(&rng) % 2){
                strcat(sql, " ORDER BY k");
                if (a_rng_next(&rng) & 1) strcat(sql, " DESC");
            }
            if (a_rng_next(&rng) % 3 != 0){
                char lim[48];
                snprintf(lim, sizeof lim, " LIMIT %llu",
                         (unsigned long long)a_rng_below32(&rng, 30));
                strcat(sql, lim);
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "B parse %d: %s @%u (%s)", t, err, epos, sql);
            ref_family_b(&want, st);
        }
        else if (fam == 3){         /* C: joins (29) */
            JSpec js;
            memset(&js, 0, sizeof js);
            u64 shape = a_rng_next(&rng) % 6;
            const char* jname[3] = { "tb", "aux", "diff" };
            const char* kname[4] = { "", "LEFT ", "SEMI ", "ANTI " };
            sql[0] = '\0';
            strcat(sql, "SELECT * FROM ta ");
            if (shape == 0){
                /* one join, any kind; WHERE references the carried v */
                js.nj = 1;
                js.inner[0] = 0;
                js.kind[0] = (u8)a_rng_below32(&rng, 4);
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "%sJOIN tb ON ta.k = tb.k", kname[js.kind[0]]);
                if (js.kind[0] == JK_INNER || js.kind[0] == JK_LEFT){
                    js.where_on_last = 1;
                    js.where_thr = a_rng_next(&rng) % 4000;
                    snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                             " WHERE tb.v > %llu",
                             (unsigned long long)js.where_thr);
                } else {
                    js.where_on_base = 1;
                    js.base_thr = 200 + a_rng_next(&rng) % 300;
                    /* bare k: the reference evaluator knows bare (k,v)
                     * names only, and unqualified k resolves to the
                     * base key at WHERE time */
                    snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                             " WHERE k < %llu",
                             (unsigned long long)js.base_thr);
                }
            } else if (shape == 1){
                /* NL cross, WHERE on tb.v + a tight LIMIT */
                js.nj = 1;
                js.inner[0] = 0;
                js.kind[0] = JK_INNER;
                js.nl = 1;
                js.nl_limit = 1 + a_rng_below32(&rng, 20);
                strcat(sql, "JOIN tb ON ta.k < tb.k ");
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "WHERE tb.v > 2000 LIMIT %llu",
                         (unsigned long long)js.nl_limit);
            } else {
                /* 2-3 equi joins; the LAST join is the INNER diff (the
                 * v producer the greedy order pins last) */
                js.nj = (shape == 2) ? 2 : 3;
                u32 first = a_rng_next(&rng) & 1;      /* tb or aux first */
                for (u32 j = 0; j + 1 < js.nj; j++){
                    js.inner[j] = (j == 0) ? first : (1 - first);
                    js.kind[j] = (a_rng_next(&rng) & 1) ? JK_INNER : JK_SEMI;
                    snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                             "%sJOIN %s ON ta.k = %s.k ",
                             js.kind[j] == JK_SEMI ? "SEMI " : "",
                             jname[js.inner[j]], jname[js.inner[j]]);
                }
                js.inner[js.nj - 1] = 2;
                js.kind[js.nj - 1] = JK_INNER;
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "JOIN diff ON ta.k = diff.k ");
                js.where_on_last = 1;
                js.where_thr = a_rng_next(&rng) % 4096;
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "WHERE diff.v > %llu ",
                         (unsigned long long)js.where_thr);
                if (a_rng_next(&rng) % 2){
                    strcat(sql, "ORDER BY k ");
                    if (a_rng_next(&rng) & 1) strcat(sql, "DESC ");
                }
                if (a_rng_next(&rng) % 2){
                    snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                             "LIMIT %llu ",
                             (unsigned long long)a_rng_below32(&rng, 50));
                }
                /* trim trailing spaces */
                u32 L = (u32)strlen(sql);
                while (L > 1 && sql[L-1] == ' ') sql[--L] = '\0';
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "C parse %d: %s @%u (%s)", t, err, epos, sql);
            if (rc == A_OK){
                ref_join_query(&want, &js, st);
            }
        }
        else if (fam == 4){         /* D: windows (40) */
            WSpec ws;
            memset(&ws, 0, sizeof ws);
            const char* fns[3] = { "row_number", "rank", "dense_rank" };
            ws.fn = fns[a_rng_below32(&rng, 3)];
            const char* pexprs[4] = { NULL, "v % 3", "v % 5", "k % 7" };
            const char* oexprs[4] = { "v", "k", "v + k", "k % 97" };
            ws.has_part = (int)(a_rng_next(&rng) % 4 != 0);
            ws.pexpr = pexprs[ws.has_part ? 1 + a_rng_below32(&rng, 3) : 0];
            ws.has_order = (int)(a_rng_next(&rng) % 8 != 0);
            ws.oexpr = oexprs[a_rng_below32(&rng, 4)];
            ws.desc = (int)(a_rng_next(&rng) & 1);
            sql[0] = '\0';
            strcat(sql, "SELECT ");
            strcat(sql, ws.fn);
            strcat(sql, "() OVER (");
            int sp = 0;
            if (ws.has_part){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "PARTITION BY %s", ws.pexpr);
                sp = 1;
            }
            if (ws.has_order){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         "%sORDER BY %s%s", sp ? " " : "", ws.oexpr,
                         ws.desc ? " DESC" : "");
            }
            strcat(sql, ") FROM diff");
            if (a_rng_next(&rng) % 3 == 0)
                strcat(sql, " WHERE k % 2 = 0");
            if (a_rng_next(&rng) % 2)
                strcat(sql, " ORDER BY k");
            if (a_rng_next(&rng) % 3 != 0){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         " LIMIT %llu", (unsigned long long)a_rng_below32(&rng, 60));
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "D parse %d: %s @%u (%s)", t, err, epos, sql);
            if (rc == A_OK)
                ref_window_query(&want, st, &ws);
        }
        else if (fam == 5){         /* E: CTEs (35) */
            CSpec cs;
            memset(&cs, 0, sizeof cs);
            cs.body_star = (int)(a_rng_next(&rng) & 1);
            cs.body_thr = 500 + a_rng_next(&rng) % 3600;
            cs.join_ta = (int)(a_rng_next(&rng) % 2);
            cs.where_main = cs.join_ta && (int)(a_rng_next(&rng) % 2);
            cs.main_thr = a_rng_next(&rng) % 4000;
            cs.window = !cs.join_ta && (int)(a_rng_next(&rng) % 4 == 0);
            cs.plain_order = 1;
            sql[0] = '\0';
            strcat(sql, "WITH c AS (SELECT ");
            if (cs.body_star) strcat(sql, "*");
            else strcat(sql, "k, v");
            snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                     " FROM diff WHERE v < %llu) SELECT ", 
                     (unsigned long long)cs.body_thr);
            if (cs.join_ta){
                strcat(sql, "* FROM c JOIN ta ON c.k = ta.k");
                if (cs.where_main){
                    snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                             " WHERE ta.v > %llu",
                             (unsigned long long)cs.main_thr);
                }
            } else if (cs.window){
                strcat(sql, "rank() OVER (PARTITION BY k % 4 ORDER BY v) FROM c");
            } else {
                strcat(sql, "* FROM c");
            }
            if (a_rng_next(&rng) % 2){
                strcat(sql, " ORDER BY k");
                if (a_rng_next(&rng) & 1) strcat(sql, " DESC");
            }
            if (a_rng_next(&rng) % 3 != 0){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         " LIMIT %llu", (unsigned long long)a_rng_below32(&rng, 50));
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "E parse %d: %s @%u (%s)", t, err, epos, sql);
            if (rc == A_OK)
                ref_cte_query(&want, st, &cs);
        }
        else {                       /* F: multi-column GROUP BY (35) */
            GSpec gs;
            memset(&gs, 0, sizeof gs);
            const char* aggs[4] = { "COUNT(*)", "SUM(v)", "MIN(v)", "MAX(v)" };
            gs.agg = aggs[a_rng_below32(&rng, 4)];
            const char* gexprs[5] = { "k % 3", "v % 5", "k / 100",
                                      "v / 512", "k % 7" };
            gs.ng = 2 + (a_rng_next(&rng) % 2);
            u32 e0 = a_rng_below32(&rng, 5);
            u32 e1 = (e0 + 1 + a_rng_below32(&rng, 4)) % 5;
            gs.gexpr[0] = gexprs[e0];
            gs.gexpr[1] = gexprs[e1];
            if (gs.ng == 3){
                u32 e2 = (e1 + 1 + a_rng_below32(&rng, 4)) % 5;
                gs.gexpr[2] = gexprs[e2];
            }
            gs.having = (int)(a_rng_next(&rng) % 2);
            gs.having_thr = a_rng_next(&rng) % 3000;
            gs.order_desc = (int)(a_rng_next(&rng) % 2);
            sql[0] = '\0';
            snprintf(sql, sizeof sql, "SELECT %s FROM diff GROUP BY %s, %s",
                     gs.agg, gs.gexpr[0], gs.gexpr[1]);
            if (gs.ng == 3){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         ", %s", gs.gexpr[2]);
            }
            if (gs.having){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         " HAVING %s > %llu", gs.agg,
                         (unsigned long long)gs.having_thr);
            }
            if (gs.order_desc){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         " ORDER BY %s DESC", gs.agg);
            }
            if (a_rng_next(&rng) % 3 != 0){
                snprintf(sql + strlen(sql), sizeof sql - strlen(sql),
                         " LIMIT %llu", (unsigned long long)a_rng_below32(&rng, 25));
            }
            rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
            CK(rc == A_OK, "F parse %d: %s @%u (%s)", t, err, epos, sql);
            if (rc == A_OK)
                ref_group_query(&want, st, &gs);
        }

        if (rc != A_OK || !st) continue;
        check_query(sql, &want, t);
        a_sql_free(st);
    }
    CK(g_mismatch == 0, "differential mismatches: %llu",
       (unsigned long long)g_mismatch);
    printf("    differential: 200 random queries, mismatches=%llu\n",
           (unsigned long long)g_mismatch);
    SEC("planner v2.1 differential");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    u64 seed = 31337;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_planner_v2: seed %llx\n", (unsigned long long)seed);
    setvbuf(stdout, NULL, _IONBF, 0);

    if (cluster_setup()) goto done;
    if (seed_standalone()) goto done;

    t_parser_v2();
    t_planner_v2();
    t_node_registry();
    t_differential(seed);

done:
    if (g_sqldb) a_db_close(g_sqldb);
    if (g_sqlenv) a_env_free(g_sqlenv);
    cluster_teardown();

    printf("test_planner_v2: %u/%u passed\n", g_pass, g_pass + g_fail);
    return (g_fail || g_mismatch) ? 1 : 0;
}

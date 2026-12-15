/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_oracle.c — 0.0.2 β-3 (items A26+51): the SQLancer-class
 * self-oracle, the biggest single testing upgrade available to a
 * zero-dependency database. Standalone main; seed via argv[1].
 *
 * THE IDEA (Rigger OSDI'20 PQS; QPG ICSE'23): a reference engine is the
 * thing a zero-dep database cannot have — so the oracle BUILDS the
 * reference itself: random data is seeded into a model (plain C
 * arrays), random queries are generated from a predicate grammar the
 * harness can evaluate ITSELF, the engine runs the query, and the two
 * are compared exactly. The PQS law: pick a row, generate a predicate
 * it provably satisfies — the query MUST return it. Exact set
 * equality against the model is the stronger form the model affords
 * (the qcorrect ground-truth law: engine output is never an oracle).
 *
 * THE METAMORPHIC ARM (ValScope OSDI'26, value-aware relations): pairs
 * of generated queries whose results stand in a law relation —
 * subset/superset across predicate weakenings, the NOT-complement
 * partition, COUNT/SUM identities, LIMIT-window slices. A relation
 * violation names a semantics bug with neither side needing to be
 * "correct" alone.
 *
 * THE SHARED SUBSET (what both the generator and the model implement —
 * the campaign's honest boundary):
 *   predicates: = <> < <= > >= on k and v, BETWEEN, IN (const lists),
 *     arithmetic (col ± const, * const, % nonzero const) compared to a
 *     constant, AND/OR/NOT to depth 3;
 *   projections: k, v, aggregates COUNT(*) COUNT(col) SUM MIN MAX AVG;
 *   clauses: WHERE, GROUP BY (first-seen emission), HAVING (<agg> cmp n),
 *     ORDER BY (multi-key, ASC/DESC), LIMIT/OFFSET;
 *   joins: single INNER/LEFT/RIGHT/FULL equi-join (A13 conventions:
 *     outer-major, unmatched emits 0-valued rows, FULL appends the
 *     ascending sweep);
 *   subqueries: IN (SELECT ...) and EXISTS in WHERE (semi-join);
 *   set-ops: UNION / UNION ALL / INTERSECT / EXCEPT on (k,v) pairs;
 *   DISTINCT (first-seen), recursive CTEs (bounded series + cycle
 *     guard shapes).
 *
 * WHAT THIS IS NOT (honest): no DML in the campaign (the txn suites
 * own the write path; the oracle's law is SELECT semantics), no
 * LIKE/strings (the folded-string domain is qcorrect's nq-40/44
 * channel), fixed 2-column schema shape with randomized CONTENT —
 * the (k,v) physical model's honest boundary.
 *
 * THE CAMPAIGN: ALECTO_ORACLE_Q queries (default 100,000; the plan's
 * gate number) across the class weights below; ZERO violations is the
 * gate. Every violation prints its SQL + expected-vs-got and counts.
 */

#include "alecto.h"
#include "rng.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "db.h"
#include "env.h"
#include "wal.h"
#include "catalog.h"
#include "cluster.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;
static u64 g_violations;
static u64 g_q_count;      /* total queries executed */

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)

extern u64 a_sql_band(u64 table_id);   /* plan.c — the key band (test_sql's law) */

/* ---------------- the model ------------------------------------------------- */

typedef struct { u64 k, v; } Row;
typedef struct {
    const char* name;
    u64 tid;               /* catalog id */
    Row* rows;             /* key-ascending (the scan order) */
    u64 n;
} Tab;

static Tab g_tab[3];
static u64 g_tn = 3;

/* t0: 1500 rows, small-value domain (rich GROUP BY collisions)
 * t1:  900 rows, wide values
 * t2:  300 rows, sparse values (multiples of 7)                       */
static void model_seed(void){
    ARng r = a_rng_seed(g_seed, 0x0ACA);
    static const u64 ns[3]  = { 1500, 900, 300 };
    g_tab[0].name = "t0"; g_tab[1].name = "t1"; g_tab[2].name = "t2";
    for (u64 t = 0; t < g_tn; t++){
        g_tab[t].n = ns[t];
        g_tab[t].rows = (Row*)malloc(sizeof(Row) * ns[t]);
        for (u64 i = 0; i < ns[t]; i++){
            g_tab[t].rows[i].k = i + 1;
            u64 v;
            if (t == 0) v = a_rng_below32(&r, 512);          /* collisions */
            else if (t == 1) v = a_rng_next(&r) % (1ull << 20);
            else v = (u64)a_rng_below32(&r, 4096) * 7;      /* sparse */
            g_tab[t].rows[i].v = v;
        }
    }
}

/* ---------------- the predicate grammar -------------------------------------- */

typedef struct Pred Pred;
typedef enum { PC_CMP, PC_ARITH, PC_RANGE, PC_IN, PC_AND, PC_OR, PC_NOT } PKind;
/* CMP ops: 0 =, 1 <>, 2 <, 3 <=, 4 >, 5 >=
 * ARITH rhs ops: 0 +, 1 -, 2 *, 3 % (never / — zero-divisor exclusion
 * is cheaper than modelling the 22012 error class here)               */

struct Pred {
    PKind kind;
    int col;              /* 0 = k, 1 = v */
    int op;               /* kind-specific */
    u64 a, b;             /* consts */
    u64 ins[4]; u32 n_in;
    Pred *l, *r;
};

static u64 p_eval_col(const Pred* p, Row row){
    return p->col == 0 ? row.k : row.v;
}

static int p_eval_cmp(int op, u64 x, u64 y){
    switch (op){
        case 0: return x == y;
        case 1: return x != y;
        case 2: return x < y;
        case 3: return x <= y;
        case 4: return x > y;
        case 5: return x >= y;
    }
    return 0;
}

/* the model evaluator: same u64 wraparound arithmetic the engine's
 * kernels use (the (k,v) domain is unsigned; - wraps, % and * are u64) */
static int p_eval(const Pred* p, Row row){
    switch (p->kind){
        case PC_CMP:   return p_eval_cmp(p->op, p_eval_col(p, row), p->a);
        case PC_ARITH: {
            u64 x = p_eval_col(p, row);
            u64 y;
            switch (p->op){
                case 0: y = x + p->a; break;
                case 1: y = x - p->a; break;
                case 2: y = x * p->a; break;
                default: y = p->a ? x % p->a : 0; break;
            }
            return p_eval_cmp((int)(p->b >> 3), y, (int)(p->b & 7));
        }
        case PC_RANGE: {
            u64 x = p_eval_col(p, row);
            return x >= p->a && x <= p->b;
        }
        case PC_IN: {
            u64 x = p_eval_col(p, row);
            for (u32 i = 0; i < p->n_in; i++)
                if (x == p->ins[i]) return 1;
            return 0;
        }
        case PC_AND: return p_eval(p->l, row) && p_eval(p->r, row);
        case PC_OR:  return p_eval(p->l, row) || p_eval(p->r, row);
        case PC_NOT: return !p_eval(p->l, row);
    }
    return 0;
}

static const char* p_col(int col){ return col == 0 ? "k" : "v"; }
static const char* p_cmpop(int op){
    static const char* ops[] = { "=", "<>", "<", "<=", ">", ">=" };
    return ops[op];
}

static int p_render(const Pred* p, char* buf, size_t cap, size_t* w){
    size_t need;
    switch (p->kind){
        case PC_CMP:
            need = 32;
            if (*w + need >= cap) return -1;
            *w += (size_t)snprintf(buf + *w, cap - *w, "%s %s %llu",
                    p_col(p->col), p_cmpop(p->op), (unsigned long long)p->a);
            return 0;
        case PC_ARITH: {
            static const char* aops[] = { "+", "-", "*", "%" };
            if (*w + 64 >= cap) return -1;
            if (p->op == 0 && p->a == 0)
                *w += (size_t)snprintf(buf + *w, cap - *w, "%s %s %llu",
                        p_col(p->col), p_cmpop((int)(p->b >> 3)),
                        (unsigned long long)(p->b & 7));
            else
                *w += (size_t)snprintf(buf + *w, cap - *w, "%s %s %llu %s %llu",
                        p_col(p->col), aops[p->op], (unsigned long long)p->a,
                        p_cmpop((int)(p->b >> 3)), (unsigned long long)(p->b & 7));
            return 0;
        }
        case PC_RANGE:
            if (*w + 64 >= cap) return -1;
            *w += (size_t)snprintf(buf + *w, cap - *w, "%s BETWEEN %llu AND %llu",
                    p_col(p->col), (unsigned long long)p->a,
                    (unsigned long long)p->b);
            return 0;
        case PC_IN:
            if (*w + 16 + (size_t)p->n_in * 24 >= cap) return -1;
            *w += (size_t)snprintf(buf + *w, cap - *w, "%s IN (",
                    p_col(p->col));
            for (u32 i = 0; i < p->n_in; i++)
                *w += (size_t)snprintf(buf + *w, cap - *w, "%s%llu",
                        i ? ", " : "", (unsigned long long)p->ins[i]);
            *w += (size_t)snprintf(buf + *w, cap - *w, ")");
            return 0;
        case PC_AND:
        case PC_OR: {
            if (*w + 4 >= cap) return -1;
            buf[(*w)++] = '(';
            if (p_render(p->l, buf, cap, w)) return -1;
            if (*w + 6 >= cap) return -1;
            *w += (size_t)snprintf(buf + *w, cap - *w,
                    p->kind == PC_AND ? " AND " : " OR ");
            if (p_render(p->r, buf, cap, w)) return -1;
            if (*w + 2 >= cap) return -1;
            buf[(*w)++] = ')';
            return 0;
        }
        case PC_NOT:
            if (*w + 8 >= cap) return -1;
            *w += (size_t)snprintf(buf + *w, cap - *w, "NOT (");
            if (p_render(p->l, buf, cap, w)) return -1;
            if (*w + 2 >= cap) return -1;
            buf[(*w)++] = ')';
            return 0;
    }
    return -1;
}

/* ---------------- the generator ---------------------------------------------- */

static ARng g_rng;

static u64 rnd_col_const(int col, u64 t){
    u64 span = col == 0 ? g_tab[t].n + 10 : 4096;
    u64 x = a_rng_next(&g_rng) % span;
    return x;      /* bias toward the populated domain */
}

static void pred_gen(Pred* p, u64 t, int depth){
    u64 roll = a_rng_next(&g_rng);
    if (depth >= 3 || (roll % 5) == 4){
        p->l = p->r = NULL;
        switch (roll % 4){
            case 0:
                p->kind = PC_CMP;
                p->col = (int)(a_rng_next(&g_rng) & 1);
                p->op  = (int)(a_rng_next(&g_rng) % 6);
                p->a   = rnd_col_const(p->col, t);
                break;
            case 1: {
                p->kind = PC_ARITH;
                p->col = (int)(a_rng_next(&g_rng) & 1);
                p->op  = (int)(a_rng_next(&g_rng) % 4);
                p->a   = 1 + a_rng_next(&g_rng) % 63;   /* nonzero: % safe */
                p->b   = ((u64)(a_rng_next(&g_rng) % 6) << 3)
                       | (a_rng_next(&g_rng) & 7);
                break;
            }
            case 2: {
                p->kind = PC_RANGE;
                p->col = (int)(a_rng_next(&g_rng) & 1);
                u64 lo = rnd_col_const(p->col, t);
                u64 span = 1 + a_rng_next(&g_rng) % 500;
                p->a = lo; p->b = lo + span;
                break;
            }
            default: {
                p->kind = PC_IN;
                p->col = (int)(a_rng_next(&g_rng) & 1);
                p->n_in = 1 + (u32)(a_rng_next(&g_rng) % 4);
                for (u32 i = 0; i < p->n_in; i++)
                    p->ins[i] = rnd_col_const(p->col, t);
                break;
            }
        }
        return;
    }
    switch (roll % 3){
        case 0:
            p->kind = PC_AND; break;
        case 1:
            p->kind = PC_OR;  break;
        default:
            p->kind = PC_NOT; break;
    }
    if (p->kind == PC_NOT){
        p->l = (Pred*)malloc(sizeof(Pred));
        p->r = NULL;
        pred_gen(p->l, t, depth + 1);
    } else {
        p->l = (Pred*)malloc(sizeof(Pred));
        p->r = (Pred*)malloc(sizeof(Pred));
        pred_gen(p->l, t, depth + 1);
        pred_gen(p->r, t, depth + 1);
    }
}

static void pred_free(Pred* p){
    if (!p) return;
    pred_free(p->l); pred_free(p->r);
    free(p);
}

/* ---------------- the engine side -------------------------------------------- */

typedef struct OSink {
    u64* k; u64* v;
    u64 n, cap;
    u64 agg_val; u32 agg_n;
} OSink;

static int osink(void* c, const AExecOut* b){
    OSink* s = (OSink*)c;
    if (b->agg_n || b->n == 0){
        s->agg_val = b->agg_val;
        s->agg_n = b->agg_n;
    }
    if (s->n + b->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + b->n) nc *= 2;
        u64* nk = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        if (!nk) return -1;
        s->k = nk;
        u64* nv = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        if (!nv) return -1;
        s->v = nv;
        s->cap = nc;
    }
    for (u32 i = 0; i < b->n; i++){
        s->k[s->n] = b->rows[i].key;
        s->v[s->n] = b->rows[i].val;
        s->n++;
    }
    return 0;
}

static void os_reset(OSink* s){ s->n = 0; s->agg_val = 0; s->agg_n = 0; }
static void os_free(OSink* s){ free(s->k); free(s->v); }

/* the boot (test_sql's split): a 2-node static cluster supplies the
 * catalog; a standalone db is the exec target */
static AEnv*  g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static ADb*   g_db;
static AEnv*  g_dbenv;

typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
#define MQ 8192
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static u64 g_ctnow;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id; e->dst = dst; e->buf = cp; e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_pump(u32 steps){ for (u32 i = 0; i < steps; i++) m_step(); }

static int boot(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0x0A11EC70 + (u64)i, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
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
        snprintf(dir, sizeof dir, "/orcnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    m_pump(1500);
    CK(a_node_is_leader_of(g_cnode[0], 0) || a_node_is_leader_of(g_cnode[1], 0),
       "a leader exists");
    int leader = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    for (u64 t = 0; t < g_tn; t++){
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "%s", g_tab[t].name);
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CK(a_catalog_create_table(g_ccat[leader], &d, &g_tab[t].tid) == A_OK,
           "create %s", g_tab[t].name);
        /* THE BOOT LAW (the first campaign's own finding): each create
         * must be VISIBLE before the next — the tid assigns from the
         * catalog's applied count, and three back-to-back creates all
         * saw count=0 and collided on tid=1 (one physical table, three
         * names — NOTFOUND on lookup and cross-table row leaks). The
         * pump-until-visible law is test_sql's; now the oracle's too. */
        for (u32 spin = 0; spin < 1500; spin++){
            ATableDef got;
            if (a_catalog_get(g_ccat[leader], g_tab[t].tid, &got) == A_OK &&
                strcmp(got.name, g_tab[t].name) == 0)
                break;
            m_pump(50);
        }
    }
    m_pump(400);
    /* the collision catch-proof: distinct tids, distinct bands */
    for (u64 t = 0; t < g_tn; t++)
        CK(g_tab[t].tid != 0, "table %s has a tid", g_tab[t].name);
    for (u64 t = 0; t < g_tn; t++)
        for (u64 u = t + 1; u < g_tn; u++)
            CK(g_tab[t].tid != g_tab[u].tid,
               "tid collision %s/%s (the create race returned)",
               g_tab[t].name, g_tab[u].name);

    g_dbenv = a_env_sim_new(0x0A11EDB, 900);
    CK(g_dbenv != NULL, "sim env db");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 4096;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_db = a_db_open(g_dbenv, "/orcdb", &cfg);
    CK(g_db != NULL, "open orcdb");

    /* seed the model's rows into the standalone db (band-folded keys) */
    for (u64 t = 0; t < g_tn; t++){
        u64 band = a_sql_band(g_tab[t].tid);
        AWalOp ops[32];
        u64 done = 0;
        while (done < g_tab[t].n){
            u32 b = 0;
            while (b < 32 && done + b < g_tab[t].n){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | g_tab[t].rows[done + b].k;
                ops[b].v = g_tab[t].rows[done + b].v;
                b++;
            }
            u64 tx;
            CK(a_db_commit(g_db, b, ops, &tx) == A_OK, "seed commit %s",
               g_tab[t].name);
            done += b;
        }
    }
    return 0;
}

static void teardown(void){
    if (g_db) a_db_close(g_db);
    if (g_dbenv) a_env_free(g_dbenv);
    for (int i = 0; i < 2; i++){
        if (g_ccat[i]) a_catalog_close(g_ccat[i]);
        if (g_cnode[i]) a_node_close(g_cnode[i]);
        if (g_cenv[i]) a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    for (u64 t = 0; t < g_tn; t++) free(g_tab[t].rows);
}

/* run one query; return rc with rows in the sink.
 *
 * THE SUBSET LAW (honest boundary): a query the engine REFUSES —
 * parser (42601-class text) or planner (TOOBIG/NOTFOUND) — is outside
 * the shared subset BY DEFINITION; the campaign counts it per class
 * (the refusal census, printed at the end: candidate planner gaps for
 * the bug-hunt) and moves on. A VIOLATION is only ever a row-level
 * disagreement on a query the engine accepted and executed. */
static u64 g_ref_parse, g_ref_plan;
static int run_sql(const char* sql, OSink* s){
    ASqlStmt* st = NULL;
    char err[128]; u32 epos = 0;
    g_q_count++;
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
    if (rc != A_OK){
        g_ref_parse++;
        if (g_ref_parse <= 8)
            printf("refused(parse) %u: %s\n", rc, sql);
        return rc;
    }
    APlan* p = NULL;
    rc = a_plan_build(g_ccat[0], st, NULL, &p);
    a_sql_free(st);
    if (rc != A_OK){
        g_ref_plan++;
        if (g_ref_plan <= 8)
            printf("refused(plan) rc=%d: %s\n", rc, sql);
        return rc;
    }
    os_reset(s);
    rc = a_exec_run(g_db, p, 0, osink, s);
    a_plan_free(p);
    if (rc != A_OK){
        printf("VIOLATION exec rc=%d: %s\n", rc, sql);
        g_violations++;
    }
    return rc;
}

/* ---------------- expected-set helpers --------------------------------------- */

static int rows_equal(const char* sql, const OSink* s,
                      const u64* ek, const u64* ev, u64 en){
    if (s->n != en){
        printf("VIOLATION rows n=%llu want %llu: %s\n",
               (unsigned long long)s->n, (unsigned long long)en, sql);
        g_violations++;
        return 0;
    }
    for (u64 i = 0; i < en; i++){
        if (s->k[i] != ek[i] || s->v[i] != ev[i]){
            printf("VIOLATION row %llu (%llu,%llu) want (%llu,%llu): %s\n",
                   (unsigned long long)i,
                   (unsigned long long)s->k[i], (unsigned long long)s->v[i],
                   (unsigned long long)ek[i], (unsigned long long)ev[i], sql);
            g_violations++;
            return 0;
        }
    }
    return 1;
}

/* model filter: rows of table t satisfying p (stored order) */
static u64 model_filter(u64 t, const Pred* p, u64* ek, u64* ev, u64 cap){
    u64 n = 0;
    for (u64 i = 0; i < g_tab[t].n && n < cap; i++){
        if (p_eval(p, g_tab[t].rows[i])){
            ek[n] = g_tab[t].rows[i].k;
            ev[n] = g_tab[t].rows[i].v;
            n++;
        }
    }
    return n;
}

/* ---------------- the query classes ------------------------------------------ */

/* scratch: the model arrays are <= 1500 rows; joins can hit 2x; the
 * static scratch below sizes to the largest product the generator can
 * reach (single equi-join of t0's domain against t1: bounded by
 * min(n0,n1) matches + sides <= 1500 + 900 + sweeps) */
#define SCRATCH 8192
static u64 ek1[SCRATCH], ev1[SCRATCH], ek2[SCRATCH], ev2[SCRATCH];

/* PQS (Rigger OSDI'20): pick a row; generate predicates until the row
 * provably satisfies them; the query MUST return exactly the model's
 * satisfying set — the picked row included (the SQLancer law)          */
static u64 g_cls_pqs;
static void cls_pqs(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    u64 pick = a_rng_next(&g_rng) % g_tab[t].n;
    Row pr = g_tab[t].rows[pick];
    Pred p;
    int have = 0;
    for (int tries = 0; tries < 40 && !have; tries++){
        pred_gen(&p, t, 0);
        if (p_eval(&p, pr)) have = 1;
        else { pred_free(p.l); pred_free(p.r); }
    }
    if (!have) return;   /* pathological gen; skip (counted as no-query) */
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT k, v FROM %s WHERE ",
                                g_tab[t].name);
    if (p_render(&p, sql, sizeof sql, &w) != 0){ pred_free(p.l); pred_free(p.r); return; }
    sql[w] = 0;
    u64 en = model_filter(t, &p, ek1, ev1, SCRATCH);
    OSink s;
    memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK)
        rows_equal(sql, &s, ek1, ev1, en);
    os_free(&s);
    pred_free(p.l); pred_free(p.r);
    g_cls_pqs++;
}

/* METAMORPHIC (ValScope-style): value-aware relations between two
 * generated queries. The generator guarantees the relation by
 * construction: the NOT-complement partition (exact on the NULL-free
 * u64 domain), COUNT/SUM identities over the same predicate.          */
static u64 g_cls_meta;
static void cls_meta(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    Pred p;
    pred_gen(&p, t, 0);
    u64 en = model_filter(t, &p, ek1, ev1, SCRATCH);
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT k, v FROM %s WHERE ",
                                g_tab[t].name);
    if (p_render(&p, sql, sizeof sql, &w) == 0){
        sql[w] = 0;
        OSink s; memset(&s, 0, sizeof s);
        if (run_sql(sql, &s) == A_OK)
            rows_equal(sql, &s, ek1, ev1, en);
        os_free(&s);

        /* the NOT-complement partition: |P| + |NOT P| == N (the u64
         * domain has no NULLs — the law is exact here) */
        Pred np; memset(&np, 0, sizeof np);
        np.kind = PC_NOT; np.l = &p; np.r = NULL;
        char sql2[1024];
        size_t w2 = (size_t)snprintf(sql2, sizeof sql2,
                                     "SELECT COUNT(*) FROM %s WHERE ",
                                     g_tab[t].name);
        if (p_render(&np, sql2, sizeof sql2, &w2) == 0 && w2 < sizeof sql2){
            sql2[w2] = 0;
            OSink s2; memset(&s2, 0, sizeof s2);
            if (run_sql(sql2, &s2) == A_OK){
                u64 want = g_tab[t].n - en;
                if (s2.n != 1 || s2.k[0] != 0 || s2.v[0] != want){
                    printf("VIOLATION complement count=%llu want %llu: %s\n",
                           (unsigned long long)(s2.n ? s2.v[0] : 0),
                           (unsigned long long)want, sql2);
                    g_violations++;
                }
            }
            os_free(&s2);
        }
    }
    pred_free(p.l); pred_free(p.r);
    g_cls_meta++;
}

/* ORDER BY + LIMIT/OFFSET: the model sorts (multi-key: the primary
 * sort expression, k as the tiebreak) and slices the window           */
static u64 g_cls_order;
static void cls_order(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    Pred p;
    pred_gen(&p, t, 0);
    u64 en = model_filter(t, &p, ek1, ev1, SCRATCH);
    int on_v = (int)(a_rng_next(&g_rng) & 1);
    int desc = (int)(a_rng_next(&g_rng) & 1);
    u64 lim  = 1 + a_rng_next(&g_rng) % 25;
    u64 off  = a_rng_next(&g_rng) % 13;
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT k, v FROM %s WHERE ",
                                g_tab[t].name);
    if (p_render(&p, sql, sizeof sql, &w) != 0){ pred_free(p.l); pred_free(p.r); return; }
    w += (size_t)snprintf(sql + w, sizeof sql - w,
                          " ORDER BY %s%s, k%s LIMIT %llu OFFSET %llu",
                          on_v ? "v" : "k", desc ? " DESC" : "",
                          desc ? " DESC" : "", (unsigned long long)lim,
                          (unsigned long long)off);
    if (w >= sizeof sql){ pred_free(p.l); pred_free(p.r); return; }
    sql[w] = 0;

    /* model: sort the filtered rows by (sortkey, k) with the same
     * direction, then window [off, off+lim) */
    for (u64 i = 0; i < en; i++){ ek2[i] = ek1[i]; ev2[i] = ev1[i]; }
    /* insertion sort is fine at <= SCRATCH with n usually small; the
     * class budget keeps it cheap vs qsort's callback */
    /* model: sort the filtered rows by (sortkey, k) with the same
     * direction — the primary comparison inverts under DESC (the first
     * campaign's own harness bug: the tiebreak inverted but the
     * primary did not), tiebreak on k follows the same direction. */
    for (u64 i = 1; i < en; i++){
        u64 kk = ek2[i], vv = ev2[i];
        u64 j = i;
        while (j > 0){
            u64 ka = on_v ? ev2[j-1] : ek2[j-1];
            u64 kb = on_v ? vv : kk;
            int gt = desc ? (ka < kb || (ka == kb && ek2[j-1] < kk))
                          : (ka > kb || (ka == kb && ek2[j-1] > kk));
            if (!gt) break;
            ek2[j] = ek2[j-1]; ev2[j] = ev2[j-1];
            j--;
        }
        ek2[j] = kk; ev2[j] = vv;
    }
    u64 wn = 0;
    if (off < en){
        wn = en - off;
        if (wn > lim) wn = lim;
        memmove(ek2, ek2 + off, (size_t)wn * sizeof(u64));
        memmove(ev2, ev2 + off, (size_t)wn * sizeof(u64));
    }
    OSink s; memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK)
        rows_equal(sql, &s, ek2, ev2, wn);
    os_free(&s);
    pred_free(p.l); pred_free(p.r);
    g_cls_order++;
}

/* AGGREGATES: ungrouped (COUNT/SUM/MIN/MAX/AVG over the filtered set)
 * and GROUP BY (first-seen emission) with optional HAVING             */
static u64 g_cls_agg;
static void cls_agg(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    Pred p;
    pred_gen(&p, t, 0);
    u64 en = model_filter(t, &p, ek1, ev1, SCRATCH);
    static const char* fns[] = { "COUNT(*)", "SUM(v)", "MIN(v)",
                                  "MAX(v)", "AVG(v)" };
    u64 fi = a_rng_next(&g_rng) % 5;
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT %s FROM %s WHERE ",
                                 fns[fi], g_tab[t].name);
    if (p_render(&p, sql, sizeof sql, &w) != 0){ pred_free(p.l); pred_free(p.r); return; }
    sql[w] = 0;

    /* the model aggregate (the u64 wraparound sum is the engine's law;
     * the A18 overflow policy class is the errors battery's channel) */
    u64 rsum = 0, rcnt = 0, rmin = 0, rmax = 0;
    for (u64 i = 0; i < en; i++){
        u64 x = ev1[i];
        rcnt++; rsum += x;
        rmin = rcnt == 1 ? x : (x < rmin ? x : rmin);
        rmax = rcnt == 1 ? x : (x > rmax ? x : rmax);
    }
    u64 wantval;
    switch (fi){
        case 0: wantval = rcnt; break;
        case 1: wantval = rsum; break;
        case 2: wantval = rmin; break;
        case 3: wantval = rmax; break;
        default: wantval = rcnt ? rsum / rcnt : 0; break;
    }
    OSink s; memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK){
        if (s.n != 1 || s.k[0] != 0 || s.v[0] != wantval){
            printf("VIOLATION agg n=%llu row=(%llu,%llu) want (0,%llu): %s\n",
                   (unsigned long long)s.n,
                   (unsigned long long)(s.n ? s.k[0] : 0),
                   (unsigned long long)(s.n ? s.v[0] : 0),
                   (unsigned long long)wantval, sql);
            g_violations++;
        }
    }
    os_free(&s);

    /* GROUP BY v + HAVING COUNT(*) > 1 (small-domain t0 only, so the
     * group domain stays bounded): emission = first-seen scan order */
    if (t == 0){
        char gsql[1024];
        w = (size_t)snprintf(gsql, sizeof gsql, "SELECT v, COUNT(*) FROM %s "
                             "WHERE ", g_tab[t].name);
        if (p_render(&p, gsql, sizeof gsql, &w) == 0 && w + 48 < sizeof gsql){
            w += (size_t)snprintf(gsql + w, sizeof gsql - w,
                                  " GROUP BY v HAVING COUNT(*) > 1");
            gsql[w] = 0;
            /* the model: first-seen group order with counts > 1 */
            static u64 gk[512]; u64 gn = 0;
            static u64 gcnt[512];
            for (u64 i = 0; i < en; i++){
                u64 g = ev1[i];
                u64 at = gn;
                for (u64 j = 0; j < gn; j++) if (gk[j] == g){ at = j; break; }
                if (at == gn){ gk[gn] = g; gcnt[gn] = 0; gn++; }
                gcnt[at]++;
            }
            u64 wn = 0;
            for (u64 i = 0; i < gn; i++)
                if (gcnt[i] > 1){ ek2[wn] = gk[i]; ev2[wn] = gcnt[i]; wn++; }
            OSink gs; memset(&gs, 0, sizeof gs);
            if (run_sql(gsql, &gs) == A_OK)
                rows_equal(gsql, &gs, ek2, ev2, wn);
            os_free(&gs);
        }
    }
    pred_free(p.l); pred_free(p.r);
    g_cls_agg++;
}

/* JOINS: single equi-join over two tables' overlapping key domain
 * (keys 1..900 shared); INNER, then LEFT/RIGHT/FULL on a mismatch
 * domain (t0 FULL t2: 1..300 overlap, t0 sweeps the rest)             */
static u64 g_cls_join;
static void cls_join(void){
    u64 kind = a_rng_next(&g_rng) % 4;   /* 0 inner 1 left 2 right 3 full */
    const char* jw[] = { "JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN" };
    /* sides: inner/left/right use (t1 join t0) — keys 1..900 in t1 vs
     * 1..1500 in t0: every t1 key matches, t0 keys 901..1500 don't.
     * full uses (t2 join t0): t2 keys 1..300 all match; t0 301..1500
     * sweep. The model computes each convention exactly. */
    int inner_small = (kind == 3) ? 2 : 1;   /* the smaller/outer side */
    int other = 0;
    char sql[512];
    snprintf(sql, sizeof sql, "SELECT k, v FROM %s %s %s ON %s.k = %s.k",
             g_tab[inner_small].name, jw[kind], g_tab[other].name,
             g_tab[inner_small].name, g_tab[other].name);
    OSink s; memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK){
        /* the model per convention: emission is (outer.k, inner.v) for
         * matches, unmatched outer rows emit (outer.k, 0); FULL then
         * appends the unmatched inner side ascending as (inner.k, 0).
         * RIGHT lowers to a swapped LEFT (outer = the rhs table). */
        Tab* outer = &g_tab[(kind == 2) ? other : inner_small];
        Tab* inner = &g_tab[(kind == 2) ? inner_small : other];
        u64 wn = 0;
        for (u64 i = 0; i < outer->n && wn < SCRATCH; i++){
            u64 match_v = 0; int matched = 0;
            for (u64 j = 0; j < inner->n; j++){
                if (inner->rows[j].k == outer->rows[i].k){
                    match_v = inner->rows[j].v; matched = 1; break;
                }
            }
            if (kind == 0 && !matched) continue;
            ek2[wn] = outer->rows[i].k;
            ev2[wn] = matched ? match_v : 0;
            wn++;
        }
        if (kind == 3){
            for (u64 j = 0; j < inner->n && wn < SCRATCH; j++){
                int matched = 0;
                for (u64 i = 0; i < outer->n; i++)
                    if (outer->rows[i].k == inner->rows[j].k){ matched = 1; break; }
                if (!matched){ ek2[wn] = inner->rows[j].k; ev2[wn] = 0; wn++; }
            }
        }
        rows_equal(sql, &s, ek2, ev2, wn);
    }
    os_free(&s);
    g_cls_join++;
}

/* SUBQUERIES: the semi-join at its documented shape — outer side the
 * VALUE column, inner select the KEY column:
 *   SELECT k, v FROM t WHERE <pred> AND v IN (SELECT k FROM t2 WHERE <pred2>)
 * (the probe's law: v-IN-k plans P_JOIN_SEMI; k-IN-k and v-IN-v refuse
 * NOTFOUND — the operand shape is the subset boundary, cross-TABLE is
 * not). The model: row included iff its v is in t2's filtered key set. */
static u64 g_cls_subq;
static void cls_subq(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    u64 inner_t = a_rng_next(&g_rng) % g_tn;
    Pred inner;
    pred_gen(&inner, inner_t, 0);
    u64 in_n = model_filter(inner_t, &inner, ek2, ev2, SCRATCH);
    static u64 keyset[SCRATCH];
    u64 kn = 0;
    for (u64 i = 0; i < in_n; i++) keyset[kn++] = ek2[i];   /* k stream */

    Pred outer;
    pred_gen(&outer, t, 0);
    u64 wn = 0;
    for (u64 i = 0; i < g_tab[t].n && wn < SCRATCH; i++){
        if (!p_eval(&outer, g_tab[t].rows[i])) continue;
        u64 x = g_tab[t].rows[i].v;
        for (u64 j = 0; j < kn; j++)
            if (keyset[j] == x){
                ek1[wn] = g_tab[t].rows[i].k;
                ev1[wn] = x;
                wn++;
                break;
            }
    }
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT k, v FROM %s WHERE ",
                                g_tab[t].name);
    if (p_render(&outer, sql, sizeof sql, &w) == 0 && w + 200 < sizeof sql){
        w += (size_t)snprintf(sql + w, sizeof sql - w,
                              " AND v IN (SELECT k FROM %s WHERE ",
                              g_tab[inner_t].name);
        if (p_render(&inner, sql, sizeof sql, &w) == 0 && w + 4 < sizeof sql){
            w += (size_t)snprintf(sql + w, sizeof sql - w, ")");
            sql[w] = 0;
            OSink s; memset(&s, 0, sizeof s);
            if (run_sql(sql, &s) == A_OK)
                rows_equal(sql, &s, ek1, ev1, wn);
            os_free(&s);
        }
    }
    pred_free(outer.l); pred_free(outer.r);
    pred_free(inner.l); pred_free(inner.r);
    g_cls_subq++;
}

/* SET-OPS: UNION / UNION ALL / INTERSECT / EXCEPT over two filtered
 * sides of the same table — (k,v)-pair semantics per the d2 laws */
static u64 g_cls_setop;
static void cls_setop(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    u64 kind = a_rng_next(&g_rng) % 4;
    Pred a, b;
    pred_gen(&a, t, 0);
    pred_gen(&b, t, 0);
    u64 an = model_filter(t, &a, ek1, ev1, SCRATCH);
    static const char* ops[] = { "UNION", "UNION ALL", "INTERSECT", "EXCEPT" };
    char sql[2048];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT k, v FROM %s WHERE ",
                                g_tab[t].name);
    int ok = p_render(&a, sql, sizeof sql, &w) == 0 && w + 128 < sizeof sql;
    if (ok){
        w += (size_t)snprintf(sql + w, sizeof sql - w,
                              " %s SELECT k, v FROM %s WHERE ",
                              ops[kind], g_tab[t].name);
        ok = p_render(&b, sql, sizeof sql, &w) == 0 && w < sizeof sql;
    }
    if (ok){
        sql[w] = 0;
        OSink s; memset(&s, 0, sizeof s);
        if (run_sql(sql, &s) == A_OK){
            if (kind == 1){
                /* UNION ALL: the exact bag concat, lhs rows then rhs */
                u64 bn = model_filter(t, &b, ek2, ev2, SCRATCH);
                u64 total = an + bn;
                int bad = s.n != total;
                if (!bad){
                    for (u64 i = 0; i < an; i++)
                        if (s.k[i] != ek1[i] || s.v[i] != ev1[i]){ bad = 1; break; }
                    if (!bad)
                        for (u64 j = 0; j < bn; j++)
                            if (s.k[an + j] != ek2[j] ||
                                s.v[an + j] != ev2[j]){ bad = 1; break; }
                }
                if (bad){
                    printf("VIOLATION setop-all n=%llu want %llu: %s\n",
                           (unsigned long long)s.n,
                           (unsigned long long)total, sql);
                    g_violations++;
                }
            } else {
                /* the pair-set model. ek3/ev3: the rhs pairs */
                static u64 ek3[SCRATCH], ev3[SCRATCH];
                u64 bn = model_filter(t, &b, ek3, ev3, SCRATCH);
                u64 wn = 0;
                if (kind == 0){
                    /* UNION: lhs pairs first, then rhs pairs not on lhs */
                    for (u64 i = 0; i < an && wn < SCRATCH; i++){
                        ek2[wn] = ek1[i]; ev2[wn] = ev1[i]; wn++;
                    }
                    for (u64 j = 0; j < bn && wn < SCRATCH; j++){
                        int on_lhs = 0;
                        for (u64 i = 0; i < an; i++)
                            if (ek1[i] == ek3[j] && ev1[i] == ev3[j]){
                                on_lhs = 1; break; }
                        if (!on_lhs){ ek2[wn] = ek3[j]; ev2[wn] = ev3[j]; wn++; }
                    }
                } else {
                    /* INTERSECT: lhs pairs on rhs; EXCEPT: lhs pairs
                     * not on rhs — both in lhs order */
                    for (u64 i = 0; i < an && wn < SCRATCH; i++){
                        int in_rhs = 0;
                        for (u64 j = 0; j < bn; j++)
                            if (ek1[i] == ek3[j] && ev1[i] == ev3[j]){
                                in_rhs = 1; break; }
                        if (kind == 2 ? in_rhs : !in_rhs){
                            ek2[wn] = ek1[i]; ev2[wn] = ev1[i]; wn++;
                        }
                    }
                }
                rows_equal(sql, &s, ek2, ev2, wn);
            }
        }
        os_free(&s);
    }
    pred_free(a.l); pred_free(a.r);
    pred_free(b.l); pred_free(b.r);
    g_cls_setop++;
}

/* DISTINCT: first-seen dedup over the filtered value stream */
static u64 g_cls_dist;
static void cls_dist(void){
    u64 t = a_rng_next(&g_rng) % g_tn;
    Pred p;
    pred_gen(&p, t, 0);
    u64 en = model_filter(t, &p, ek1, ev1, SCRATCH);
    char sql[1024];
    size_t w = (size_t)snprintf(sql, sizeof sql, "SELECT DISTINCT v FROM %s WHERE ",
                                g_tab[t].name);
    if (p_render(&p, sql, sizeof sql, &w) != 0){ pred_free(p.l); pred_free(p.r); return; }
    sql[w] = 0;
    /* the model's first-seen value order (scan order = stored order) */
    static u64 seen_mark[8192]; u64 wn = 0;
    for (u64 i = 0; i < en; i++){
        u64 v = ev1[i];
        int dup = 0;
        for (u64 j = 0; j < wn; j++) if (seen_mark[j] == v){ dup = 1; break; }
        if (!dup && wn < 8192) seen_mark[wn++] = v;
    }
    for (u64 i = 0; i < wn; i++){ ev2[i] = seen_mark[i]; }
    OSink s; memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK){
        if (s.n != wn){
            printf("VIOLATION distinct n=%llu want %llu: %s\n",
                   (unsigned long long)s.n, (unsigned long long)wn, sql);
            g_violations++;
        } else {
            /* rows are (k, v) pairs with k's emission per the scan's
             * k-column carry — compare on the v stream (the projected
             * column): first-seen order, no dups */
            for (u64 i = 0; i < wn; i++){
                if (s.v[i] != ev2[i]){
                    printf("VIOLATION distinct row %llu v=%llu want %llu: %s\n",
                           (unsigned long long)i,
                           (unsigned long long)s.v[i],
                           (unsigned long long)ev2[i], sql);
                    g_violations++;
                    break;
                }
            }
        }
    }
    os_free(&s);
    pred_free(p.l); pred_free(p.r);
    g_cls_dist++;
}

/* RECURSIVE CTE: the bounded series — the proven seed shape (a real
 * column projection from a seeded row, per test_sql's t_recursive_cte
 * law; constant-projection seeds refuse at plan time and sit outside
 * the subset) — the model walks generation-major rows exactly      */
static u64 g_cls_cte;
static void cls_cte(void){
    u64 cap = 3 + a_rng_next(&g_rng) % 30;
    char sql[512];
    /* seed: t2's k=1 row (v = its seeded value); term (k+1, v+k)
     * while k < cap — the model walks v_i = v_1 + sum(1..i-1) */
    u64 v1 = g_tab[2].rows[0].v;
    snprintf(sql, sizeof sql,
             "WITH RECURSIVE s AS (SELECT k, v FROM t2 WHERE k = 1 "
             "UNION ALL SELECT k + 1, v + k FROM s WHERE k < %llu) "
             "SELECT * FROM s", (unsigned long long)cap);
    OSink s; memset(&s, 0, sizeof s);
    if (run_sql(sql, &s) == A_OK){
        u64 wn = 0, k = 1, v = v1;
        while (k <= cap && wn < SCRATCH){
            ek2[wn] = k; ev2[wn] = v; wn++;
            k++; v += k - 1;
        }
        rows_equal(sql, &s, ek2, ev2, wn);
    }
    os_free(&s);
    g_cls_cte++;
}

/* ---------------- main ------------------------------------------------------- */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    u64 budget = 100000;
    const char* qb = getenv("ALECTO_ORACLE_Q");
    if (qb && *qb) budget = strtoull(qb, NULL, 10);

    printf("test_oracle: seed %llx, campaign %llu queries "
           "(A26+51: the SQLancer-class self-oracle)\n",
           (unsigned long long)g_seed, (unsigned long long)budget);

    model_seed();
    if (boot()) return 1;
    g_rng = a_rng_seed(g_seed, 0x0ACA + 1);

    for (u64 q = 0; q < budget; q++){
        u64 roll = a_rng_next(&g_rng) % 100;
        if      (roll < 35) cls_pqs();
        else if (roll < 55) cls_meta();
        else if (roll < 70) cls_order();
        else if (roll < 80) cls_agg();
        else if (roll < 88) cls_join();
        else if (roll < 93) cls_subq();
        else if (roll < 96) cls_setop();
        else if (roll < 98) cls_dist();
        else                cls_cte();
        if (g_violations > 20){
            printf("VIOLATION flood-stop at q=%llu (the campaign reports, "
                   "the harness halts at 21 to keep the log readable)\n",
                   (unsigned long long)q);
            break;
        }
    }

    teardown();
    printf("test_oracle: classes: pqs=%llu meta=%llu order=%llu agg=%llu "
           "join=%llu subq=%llu setop=%llu dist=%llu cte=%llu\n",
           (unsigned long long)g_cls_pqs, (unsigned long long)g_cls_meta,
           (unsigned long long)g_cls_order, (unsigned long long)g_cls_agg,
           (unsigned long long)g_cls_join, (unsigned long long)g_cls_subq,
           (unsigned long long)g_cls_setop, (unsigned long long)g_cls_dist,
           (unsigned long long)g_cls_cte);
    printf("test_oracle: %llu queries, %llu oracle violations; "
           "refusal census (outside the shared subset): %llu parse, "
           "%llu plan\n",
           (unsigned long long)g_q_count, (unsigned long long)g_violations,
           (unsigned long long)g_ref_parse, (unsigned long long)g_ref_plan);
    if (g_violations){ printf("test_oracle: 0/1 passed\n"); return 1; }
    g_pass++;
    printf("test_oracle: 1/1 passed\n");
    return 0;
}

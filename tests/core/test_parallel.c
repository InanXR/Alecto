/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_parallel.c — v2.1 wave-2A gate: parallel query execution.
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. differential: 100 seeded random queries over a 2000-row table —
 *      a_parallel_exec vs a_exec_run, identical rc, batch stream, rows
 *      and aggregate fields (the serial side may JIT while the parallel
 *      side interprets — the executor's bit-for-bit JIT==interp
 *      invariant is part of what this proves)
 *   2. aggregate correctness: SUM/COUNT/MIN/MAX/AVG x {k,v,*} x
 *      {ungrouped, GROUP BY k, GROUP BY v} across 4 workers vs serial,
 *      spot-checked against an in-test ground-truth model
 *   3. scan sharding audit: leaf-aligned contiguous sub-ranges, per-
 *      shard row counts sum to the table, cover + ordering
 *   4. worker starvation: a slow last shard does not block the others —
 *      the sink receives their rows while the straggler still runs
 *   5. thread safety: concurrent a_parallel_exec calls on the same db
 *      all return exact serial results and leave the pool consistent
 *   6. serial fallback: workers==1, NULL pool, unshardable shapes —
 *      bit-identical to a_exec_run
 *   7. gate: 4-worker parallel scan of a 200K-row table >= 3.5x the
 *      single-threaded executor (timings printed)
 *
 * No cluster needed: plans are built directly in the planner's own
 * payload encoding (plan.c's header documents it) over a standalone sim
 * db seeded in the folded physical layout (a_sql_band(t) | k) via
 * a_db_commit — the deployment shape the executor reads.
 *
 * A_PAR_TINY=1 runs the smallest config (2-worker differential subset,
 * no 200K gate) for the ASan/TSan passes.
 */
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "parallel.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

extern u64 a_sql_band(u64 table_id);                       /* plan.c */
extern int  a_parallel_debug_shards(const AParallel*, u64*, u64*, u64*,
                                    u32, u32*);             /* parallel.c */
extern void a_parallel_debug_slow(AParallel*, u32, u32);  /* parallel.c */
extern void a_pool_debug_lists(APool*, u32*, u32*, u32*); /* pool.c bench */

/* the parallelizable-plan mark (parallel.h contract; parallel.c's value) */
#define T_PAR_HINT 0x40

/* logical keys are 40-bit (plan.c's A_SQL_KEY_BITS) */
#define T_KEY_MAX  ((1ull << 40) - 1ull)

static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define CKP(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return NULL; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

static int g_tiny;
static double now_ms(void){
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1e6;
}

/* ===================== standalone db ==================================== */

static AEnv* g_env;
static ADb*  g_db;
static u64   g_t_small = 1, g_t_big = 2, g_t_empty = 3;
static u64   g_small_k[2000], g_small_v[2000];
static u64   g_big_rows;

static int db_put(ADb* db, u64 tid, const u64* k, const u64* v, u64 n){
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
        int rc = a_db_commit(db, b, ops, &tx);
        if (rc != A_OK){
            if (getenv("A_PAR_DBG")){
                ATree* t = a_db_tree(db);
                u32 a1 = 0, am = 0, fr = 0;
                a_pool_debug_lists(t->pool, &a1, &am, &fr);
                printf("db_put: commit rc=%d at row %llu pinned=%u a1=%u am=%u free=%u\n",
                       rc, (unsigned long long)done,
                       a_pool_pinned(t->pool), a1, am, fr);
            }
            return -1;
        }
        done += b;
    }
    return 0;
}

static int setup_db(u64 seed){
    g_env = a_env_sim_new(0xAA1EC7, 900 + seed);
    CK(g_env != NULL, "sim env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = g_tiny ? 8192 : 32768;
    /* v2.1 fix-session: realistic retention + checkpoint cadence. The
     * old config (retain 1M versions, checkpoint at 1TB of WAL) never
     * reclaimed anything: the COW file grew ~4 blocks per put and the
     * sim env's in-memory file buffers blew the 2 GB process cap at
     * ~169K rows — the failure previously misfiled as a pool 2Q bug.
     * A 64-version window with 256 KB checkpoints keeps the file
     * bounded (~live tree + window), exercises the checkpoint + GC
     * machinery the production standalone path runs, and leaves the
     * scan-timing gate measuring scans, not retention. */
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 18;
    g_db = a_db_open(g_env, "/pardb", &cfg);
    CK(g_db != NULL, "open pardb");

    /* distinct bands, outside the catalog/branch ranges */
    u64 bands[3];
    for (u64 t = 1; t <= 3; t++){
        bands[t-1] = a_sql_band(t) >> 40;
        CK(!(bands[t-1] >= 0x7D0000ull && bands[t-1] < 0x7F0000ull),
           "band %llu reserved", (unsigned long long)bands[t-1]);
    }
    CK(bands[0] != bands[1] && bands[0] != bands[2] && bands[1] != bands[2],
       "band collision");

    /* small: 2000 rows, k = i, v ties (i*7)%1000 */
    for (u64 i = 0; i < 2000; i++){
        g_small_k[i] = i;
        g_small_v[i] = (i * 7) % 1000;
    }
    CK(db_put(g_db, g_t_small, g_small_k, g_small_v, 2000) == 0, "seed small");

    /* big: 200K rows (20K in tiny mode). A_PAR_ROWS overrides for the
     * plan's 1M-row gate measurement — the retention + checkpoint
     * config bounds memory at any size since the fix session. */
    g_big_rows = g_tiny ? 20000 : 200000;
    {
        const char* e = getenv("A_PAR_ROWS");
        if (e && !g_tiny){
            long v = atol(e);
            if (v >= 1000) g_big_rows = (u64)v;
        }
    }
    {
        u64* k = (u64*)malloc((size_t)g_big_rows * sizeof(u64));
        u64* v = (u64*)malloc((size_t)g_big_rows * sizeof(u64));
        CK(k && v, "big alloc");
        for (u64 i = 0; i < g_big_rows; i++){
            k[i] = i;
            v[i] = (i * 1103515245ull + 12345ull) % 1000003ull;
        }
        CK(db_put(g_db, g_t_big, k, v, g_big_rows) == 0, "seed big");
        free(k); free(v);
    }
    /* g_t_empty stays at 0 rows */
    return 0;
}

/* ===================== plan builders (the planner's encoding) ============ */

static ASqlExpr* sx_new(void){ return (ASqlExpr*)calloc(1, sizeof(ASqlExpr)); }

static ASqlExpr* sx_num(u64 x){
    ASqlExpr* e = sx_new();
    CKP(e, "oom sx_num");
    e->kind = SX_NUM;
    e->num = x;
    return e;
}

static ASqlExpr* sx_tag(const char* t){
    ASqlExpr* e = sx_new();
    CKP(e, "oom sx_tag");
    e->kind = SX_COL;
    e->col = (char*)malloc(strlen(t) + 1);
    CKP(e->col, "oom tag");
    strcpy(e->col, t);
    return e;
}

static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e = sx_new();
    CKP(e, "oom sx_bin");
    e->kind = SX_BINOP;
    e->op = (ASqlOp)op;
    e->l = l; e->r = r;
    return e;
}

static APlan* pl_new(APlanKind kind){
    APlan* p = (APlan*)calloc(1, sizeof(APlan));
    CKP(p, "oom plan");
    p->kind = kind;
    return p;
}

static APlan* mk_scan_jit(u64 tid, ASqlExpr* cond){
    APlan* p = pl_new(P_SCAN_JIT);
    p->table_id = tid;
    p->lo = a_sql_band(tid);
    p->hi = a_sql_band(tid) | T_KEY_MAX;
    p->cond = cond;
    return p;
}

static APlan* mk_scan_btree(u64 tid, ASqlExpr* cond, u64 klo, u64 khi){
    APlan* p = pl_new(P_SCAN_BTREE);
    p->table_id = tid;
    p->lo = a_sql_band(tid) | klo;
    p->hi = a_sql_band(tid) | khi;
    p->cond = cond;
    return p;
}

/* P_AGG: cond = SX_FUNC(fn, args[0] = "k"|"v"|"*",
 *                       args[1] = group tag when grouped) */
static APlan* mk_agg(APlan* kid, const char* fn, const char* arg,
                     const char* group){
    APlan* p = pl_new(P_AGG);
    ASqlExpr* c = sx_new();
    CKP(c, "oom agg cond");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(strlen(fn) + 1);
    CKP(c->col, "oom agg name");
    strcpy(c->col, fn);
    c->args[0] = sx_tag(arg);
    c->nargs = 1;
    if (group){
        c->args[1] = sx_tag(group);
        c->nargs = 2;
    }
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

/* P_PROJECT: cond = SX_FUNC("proj", args[0..1] = output exprs) */
static APlan* mk_proj(APlan* kid, ASqlExpr* e0, ASqlExpr* e1){
    APlan* p = pl_new(P_PROJECT);
    ASqlExpr* c = sx_new();
    CKP(c, "oom proj cond");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(5);
    CKP(c->col, "oom proj name");
    strcpy(c->col, "proj");
    c->args[0] = e0;
    c->args[1] = e1;
    c->nargs = 2;
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

static APlan* mk_filter(APlan* kid, ASqlExpr* cond){
    APlan* p = pl_new(P_FILTER);
    p->kids[0] = kid;
    p->cond = cond;
    return p;
}

/* P_SORT: cond = SX_FUNC("order", args = key exprs, DESC pre-negated
 * with the planner's ~x == 0-(x+1) encoding) */
static APlan* mk_sort(APlan* kid, ASqlExpr* key, int desc){
    if (desc){
        ASqlExpr* one = sx_num(1);
        ASqlExpr* zero = sx_num(0);
        ASqlExpr* add = sx_bin(SOP_ADD, key, one);
        key = sx_bin(SOP_SUB, zero, add);
    }
    APlan* p = pl_new(P_SORT);
    ASqlExpr* c = sx_new();
    CKP(c, "oom sort cond");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(6);
    CKP(c->col, "oom sort name");
    strcpy(c->col, "order");
    c->args[0] = key;
    c->nargs = 1;
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

static APlan* mk_limit(APlan* kid, u64 off, u32 lim){
    APlan* p = pl_new(P_LIMIT);
    p->kids[0] = kid;
    p->lo = off;
    p->top_k = lim;
    return p;
}

static void add_hint(APlan* p){
    p->kind = (APlanKind)((int)p->kind | T_PAR_HINT);
}

/* ===================== sink + comparison ================================ */

typedef struct TBatch { u32 n; u64 aval; u32 an; } TBatch;

typedef struct TS {
    u64* k; u64* v;
    u64 n, cap;
    TBatch* b; u64 nb, bcap;
    u64 calls;
    double t_first;
} TS;

static int tsink(void* c, const AExecOut* out){
    TS* s = (TS*)c;
    if (s->calls == 0) s->t_first = now_ms();
    s->calls++;
    if (s->nb >= s->bcap){
        u64 nc = s->bcap ? s->bcap * 2 : 64;
        TBatch* nb = (TBatch*)realloc(s->b, (size_t)nc * sizeof(TBatch));
        if (!nb) return -1;
        s->b = nb; s->bcap = nc;
    }
    s->b[s->nb].n = out->n;
    s->b[s->nb].aval = out->agg_val;
    s->b[s->nb].an = out->agg_n;
    s->nb++;
    if (s->n + out->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + out->n) nc *= 2;
        u64* nk = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        u64* nv = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        if (!nk || !nv) return -1;
        s->k = nk; s->v = nv; s->cap = nc;
    }
    for (u32 i = 0; i < out->n; i++){
        s->k[s->n] = out->rows[i].key;
        s->v[s->n] = out->rows[i].val;
        s->n++;
    }
    return 0;
}

static void ts_reset(TS* s){ memset(s, 0, sizeof *s); }
static void ts_free(TS* s){ free(s->k); free(s->v); free(s->b); }

static int ts_equal(const char* what, const TS* a, const TS* b){
    if (a->calls != b->calls){
        printf("  %s: sink calls %llu vs %llu\n", what,
               (unsigned long long)a->calls, (unsigned long long)b->calls);
        return 0;
    }
    if (a->n != b->n){
        printf("  %s: rows %llu vs %llu\n", what,
               (unsigned long long)a->n, (unsigned long long)b->n);
        return 0;
    }
    for (u64 i = 0; i < a->n; i++){
        if (a->k[i] != b->k[i] || a->v[i] != b->v[i]){
            printf("  %s: row %llu (%llu,%llu) vs (%llu,%llu)\n", what,
                   (unsigned long long)i,
                   (unsigned long long)a->k[i], (unsigned long long)a->v[i],
                   (unsigned long long)b->k[i], (unsigned long long)b->v[i]);
            return 0;
        }
    }
    if (a->nb != b->nb){
        printf("  %s: batch count %llu vs %llu\n", what,
               (unsigned long long)a->nb, (unsigned long long)b->nb);
        return 0;
    }
    for (u64 i = 0; i < a->nb; i++){
        if (a->b[i].n != b->b[i].n || a->b[i].aval != b->b[i].aval ||
            a->b[i].an != b->b[i].an){
            printf("  %s: batch %llu (%u,%llu,%u) vs (%u,%llu,%u)\n", what,
                   (unsigned long long)i,
                   a->b[i].n, (unsigned long long)a->b[i].aval, a->b[i].an,
                   b->b[i].n, (unsigned long long)b->b[i].aval, b->b[i].an);
            return 0;
        }
    }
    return 1;
}

/* run serial + parallel, require identical rc and identical streams */
static int run_pair(const char* what, AParallel* par, APlan* p,
                    TS* sa, TS* sb, int* rca, int* rcb);

/* debug dumper (A_PAR_DBG): prints the plan's residual expression tree
 * so a divergent query can be replayed by hand. */
static const char* sop_name(u8 op){
    switch (op){
        case SOP_AND: return "AND"; case SOP_OR: return "OR";
        case SOP_ADD: return "+";   case SOP_SUB: return "-";
        case SOP_MUL: return "*";   case SOP_DIV: return "/";
        case SOP_MOD: return "%";   case SOP_EQ: return "=";
        case SOP_NE: return "<>";   case SOP_LT: return "<";
        case SOP_LE: return "<=";   case SOP_GT: return ">";
        case SOP_GE: return ">=";   case SOP_IN: return "IN";
        case SOP_NOT: return "NOT"; case SOP_LIKE: return "LIKE";
        default: return "?op";
    }
}
static void dump_expr(const ASqlExpr* e, int d){
    if (!e){ printf("%*s(nil)\n", d*2, ""); return; }
    switch (e->kind){
        case SX_NUM: printf("%*sNUM %llu\n", d*2, "",
                            (unsigned long long)e->num); break;
        case SX_COL: printf("%*sCOL %s\n", d*2, "",
                            e->col ? e->col : "?"); break;
        case SX_STR: printf("%*sSTR '%s'(%u)\n", d*2, "",
                            e->str ? e->str : "", e->str_len); break;
        case SX_UNOP:
            printf("%*s%s\n", d*2, "", sop_name(e->op));
            dump_expr(e->l, d+1);
            break;
        case SX_BINOP:
            printf("%*s%s\n", d*2, "", sop_name(e->op));
            dump_expr(e->l, d+1);
            if (e->op == SOP_IN){
                for (u32 i = 0; i < 16 && e->list[i].name; i++)
                    printf("%*sINEL %s\n", (d+1)*2, "", e->list[i].name);
            } else {
                dump_expr(e->r, d+1);
            }
            break;
        default: printf("%*s(kind %d)\n", d*2, "", (int)e->kind); break;
    }
}

static int run_pair(const char* what, AParallel* par, APlan* p,
                    TS* sa, TS* sb, int* rca, int* rcb){
    ts_reset(sa); ts_reset(sb);
    *rca = a_exec_run(g_db, p, 0, tsink, sa);
    *rcb = a_parallel_exec(par, g_db, p, 0, tsink, sb);
    if (getenv("A_PAR_DBG2")){
        if (p->cond) dump_expr(p->cond, 0);
        printf("  [%s] lo=%llx hi=%llx chain:", what,
               (unsigned long long)(p->lo & 0xFFFFFFFFFFull),
               (unsigned long long)(p->hi & 0xFFFFFFFFFFull));
        for (APlan* n = p; n; n = n->kids[0]){
            printf(" k%d", (int)n->kind);
            if (n->kind == P_AGG && n->cond && n->cond->kind == SX_FUNC)
                printf("(%s:%s)", n->cond->col ? n->cond->col : "?",
                       n->cond->args[0] && n->cond->args[0]->col
                       ? n->cond->args[0]->col : "?");
        }
        printf("  rows=%lu calls=%lu batches=%lu\n",
               (unsigned long)sa->n,
               (unsigned long)sa->calls, (unsigned long)sa->nb);
        for (u64 i = 0; i < sa->nb && i < 3; i++)
            printf("    serial b[%lu]=(n=%u,aval=%lu,an=%u)  "
                   "par b=(n=%u,aval=%lu,an=%u)\n", (unsigned long)i,
                   sa->b[i].n, (unsigned long)sa->b[i].aval,
                   sa->b[i].an,
                   sb->b[i].n, (unsigned long)sb->b[i].aval,
                   sb->b[i].an);
        printf("    totals: serial n=%lu par n=%lu\n",
               (unsigned long)sa->n, (unsigned long)sb->n);
        for (u64 i = 0; i < sa->n && i < 4; i++)
            printf("    row %lu: k=%llu v=%llu | k=%llu v=%llu\n",
                   (unsigned long)i,
                   (unsigned long long)(sa->k[i] & 0xFFFFFFFFFFull),
                   (unsigned long long)sa->v[i],
                   (unsigned long long)(sb->k[i] & 0xFFFFFFFFFFull),
                   (unsigned long long)sb->v[i]);
        for (u64 i = sa->n; i < sb->n && i < sa->n + 4; i++)
            printf("    par-only row %lu: k=%llu v=%llu\n",
                   (unsigned long)i,
                   (unsigned long long)(sb->k[i] & 0xFFFFFFFFFFull),
                   (unsigned long long)sb->v[i]);
    }
    if (*rca != *rcb){
        printf("  %s: rc %d vs %d\n", what, *rca, *rcb);
        return 0;
    }
    if (!ts_equal(what, sa, sb)) return 0;
    return 1;
}

/* ===================== random query generation =========================== */

static const u64 T_CONSTS[] = { 0, 1, 2, 3, 4, 5, 7, 8, 16, 64, 100, 500,
                                997, 1000, 1024, 4096, 999983, 1000003 };
#define T_NCONST (sizeof T_CONSTS / sizeof T_CONSTS[0])
static const u8 T_CMP[] = { SOP_EQ, SOP_NE, SOP_LT, SOP_LE, SOP_GT, SOP_GE };

static u64 t_const(ARng* r){
    if (a_rng_next(r) % 3 == 0) return a_rng_next(r) % 4096;
    return T_CONSTS[a_rng_below32(r, (u32)T_NCONST)];
}

static ASqlExpr* gen_leaf(ARng* r){
    const char* col = (a_rng_next(r) & 1) ? "k" : "v";
    u8 op = T_CMP[a_rng_below32(r, 6)];
    return sx_bin(op, sx_tag(col), sx_num(t_const(r)));
}

static ASqlExpr* gen_expr(ARng* r, int depth){
    if (depth <= 0) return gen_leaf(r);
    u64 dice = a_rng_next(r) % 12;
    if (dice < 3){
        u8 op = (a_rng_next(r) & 1) ? SOP_AND : SOP_OR;
        ASqlExpr* l = gen_expr(r, depth - 1);
        ASqlExpr* rr = gen_expr(r, depth - 1);
        return sx_bin(op, l, rr);
    }
    if (dice < 5){
        /* arithmetic comparison: (col <arith> const) CMP const */
        static const u8 arith[3] = { SOP_ADD, SOP_SUB, SOP_MUL };
        const char* col = (a_rng_next(r) & 1) ? "k" : "v";
        u8 a = arith[a_rng_below32(r, 3)];
        ASqlExpr* e = sx_bin(a, sx_tag(col), sx_num(t_const(r)));
        return sx_bin(T_CMP[a_rng_below32(r, 6)], e, sx_num(t_const(r)));
    }
    if (dice < 6){
        /* div/mod by a constant: non-pow2 divisors keep the serial side
         * on the interpreted path; pow2 ones exercise JIT==interp */
        const char* col = (a_rng_next(r) & 1) ? "k" : "v";
        u8 a = (a_rng_next(r) & 1) ? SOP_DIV : SOP_MOD;
        ASqlExpr* e = sx_bin(a, sx_tag(col), sx_num(t_const(r)));
        return sx_bin(T_CMP[a_rng_below32(r, 6)], e, sx_num(t_const(r)));
    }
    if (dice < 7){
        /* IN list (ev parses the list names) */
        const char* col = (a_rng_next(r) & 1) ? "k" : "v";
        ASqlExpr* e = sx_bin(SOP_IN, sx_tag(col), NULL);
        u32 n = 1 + a_rng_below32(r, 4);
        for (u32 i = 0; i < n; i++){
            char buf[24];
            snprintf(buf, sizeof buf, "%llu",
                     (unsigned long long)t_const(r));
            e->list[i].name = (char*)malloc(strlen(buf) + 1);
            CKP(e->list[i].name, "oom in-list");
            strcpy(e->list[i].name, buf);
        }
        return e;
    }
    return gen_leaf(r);
}

static APlan* gen_plan(ARng* r, u64 tid){
    u64 shape = a_rng_next(r) % 20;
    if (shape < 9){
        /* full scan, residual filter 70% */
        ASqlExpr* cond = (a_rng_next(r) % 10 < 7)
                         ? gen_expr(r, 2) : NULL;
        return mk_scan_jit(tid, cond);
    }
    if (shape < 11){
        /* projection of two expressions */
        static const char* items[2] = { "k", "v" };
        ASqlExpr* e0 = sx_bin(SOP_ADD,
                               sx_tag(items[a_rng_below32(r, 2)]),
                               sx_num(t_const(r)));
        ASqlExpr* e1 = sx_bin(SOP_MUL, sx_tag("v"), sx_num(3));
        return mk_proj(mk_scan_jit(tid, gen_expr(r, 1)), e0, e1);
    }
    if (shape < 16){
        /* aggregate, optionally grouped */
        static const char* fns[5] = { "sum", "count", "min", "max", "avg" };
        const char* fn = fns[a_rng_below32(r, 5)];
        const char* arg = (strcmp(fn, "count") == 0)
                          ? "*" : ((a_rng_next(r) & 1) ? "k" : "v");
        const char* group = NULL;
        if (a_rng_next(r) & 1) group = (a_rng_next(r) & 1) ? "k" : "v";
        return mk_agg(mk_scan_jit(tid, gen_expr(r, 1)), fn, arg, group);
    }
    if (shape < 17){
        /* HAVING above a grouped aggregate */
        APlan* ap = mk_agg(mk_scan_jit(tid, NULL), "sum", "v", "k");
        return mk_filter(ap, sx_bin(SOP_LT, sx_tag("v"), sx_num(900)));
    }
    if (shape < 18){
        /* ORDER BY: the planner wraps a sort — parallel exec rejects */
        int desc = (int)(a_rng_next(r) & 1);
        ASqlExpr* key = sx_tag((a_rng_next(r) & 1) ? "k" : "v");
        return mk_sort(mk_scan_jit(tid, gen_expr(r, 1)), key, desc);
    }
    if (shape < 19){
        /* LIMIT/OFFSET: not shardable */
        u32 lim = 1 + a_rng_below32(r, 300);
        u64 off = a_rng_below32(r, 50);
        return mk_limit(mk_scan_jit(tid, gen_expr(r, 1)), off, lim);
    }
    /* single-range btree filter: 50% planner hint */
    u64 klo = a_rng_below32(r, 1400);
    u64 khi = klo + 1 + a_rng_below32(r, 599);
    APlan* p = mk_scan_btree(tid, gen_expr(r, 1), klo, khi);
    if (a_rng_next(r) & 1) add_hint(p);
    return p;
}

/* ===================== 1. differential =================================== */

static int t_differential(u64 seed){
    ARng r = a_rng_seed(0xD1FFE, seed);
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = g_tiny ? 2 : 4;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");
    CK(a_parallel_workers(par) == (g_tiny ? 2u : 4u), "worker count");

    u32 nq = g_tiny ? 30 : 100;
    TS sa, sb;
    memset(&sa, 0, sizeof sa);
    memset(&sb, 0, sizeof sb);
    u64 par_execs = 0;
    for (u32 q = 0; q < nq; q++){
        APlan* p = gen_plan(&r, g_t_small);
        if (getenv("A_PAR_DUMP")) dump_expr(p->cond, 0);
        int rca, rcb;
        char what[32];
        snprintf(what, sizeof what, "q%u", q);
        CK(run_pair(what, par, p, &sa, &sb, &rca, &rcb),
           "query %u diverged (rc %d/%d)", q, rca, rcb);
        u32 nsh = 0;
        a_parallel_debug_shards(par, NULL, NULL, NULL, 0, &nsh);
        if (nsh > 0) par_execs++;
        if (getenv("A_PAR_DBG3"))
            printf("    q%u: nsh=%u queries=%llu execs=%llu\n", q, nsh,
                   (unsigned long long)a_parallel_queries(par),
                   (unsigned long long)par_execs);
        a_plan_free(p);
    }
    CK(par_execs >= nq / 3,
       "too few parallel executions: %llu of %u",
       (unsigned long long)par_execs, nq);
    CK(a_parallel_queries(par) == par_execs,
       "query counter %llu vs %llu executed",
       (unsigned long long)a_parallel_queries(par),
       (unsigned long long)par_execs);
    ts_free(&sa); ts_free(&sb);
    a_parallel_free(par);
    SEC("differential parallel vs serial");
}

/* ===================== 2. aggregate correctness ========================= */

/* ground-truth model over the small table (k-ascending seed order) */
static int model_agg(const char* fn, const char* arg, const char* group,
                     TS* out){
    memset(out, 0, sizeof *out);
    out->k = (u64*)malloc(4096 * sizeof(u64));
    out->v = (u64*)malloc(4096 * sizeof(u64));
    if (!out->k || !out->v) return -1;
    out->cap = 4096;

    u8 kind;
    if (!strcmp(fn, "sum")) kind = 0;
    else if (!strcmp(fn, "count")) kind = 1;
    else if (!strcmp(fn, "min")) kind = 2;
    else if (!strcmp(fn, "max")) kind = 3;
    else kind = 4;   /* avg — model divides at publication (BUG-Q1) */

    u64 tot_sum = 0, tot_cnt = 0, tot_min = 0, tot_max = 0;
    u64* gk   = (u64*)malloc(2048 * sizeof(u64));
    u64* gsum = (u64*)malloc(2048 * sizeof(u64));
    u64* gcnt = (u64*)malloc(2048 * sizeof(u64));
    u64* gmin = (u64*)malloc(2048 * sizeof(u64));
    u64* gmax = (u64*)malloc(2048 * sizeof(u64));
    if (!gk || !gsum || !gcnt || !gmin || !gmax) return -1;
    u64 ng = 0;

    for (u64 i = 0; i < 2000; i++){
        u64 x = (arg[0] == 'k') ? g_small_k[i] : g_small_v[i];
        tot_cnt++;
        switch (kind){
            case 0: case 4: tot_sum += x; break;
            case 2: tot_min = tot_cnt == 1 ? x : (x < tot_min ? x : tot_min); break;
            case 3: tot_max = tot_cnt == 1 ? x : (x > tot_max ? x : tot_max); break;
            default: break;
        }
        if (group){
            u64 g = (group[0] == 'k') ? g_small_k[i] : g_small_v[i];
            int found = 0;
            for (u64 j = 0; j < ng && !found; j++){
                if (gk[j] == g){
                    found = 1;
                    gcnt[j]++;
                    switch (kind){
                        case 0: case 4: gsum[j] += x; break;
                        case 2: gmin[j] = x < gmin[j] ? x : gmin[j]; break;
                        case 3: gmax[j] = x > gmax[j] ? x : gmax[j]; break;
                        default: break;
                    }
                }
            }
            if (!found){
                gk[ng] = g; gsum[ng] = 0; gcnt[ng] = 0;
                gmin[ng] = 0; gmax[ng] = 0;
                gcnt[ng] = 1;
                switch (kind){
                    case 0: case 4: gsum[ng] = x; break;
                    case 2: gmin[ng] = x; break;
                    case 3: gmax[ng] = x; break;
                    default: break;
                }
                ng++;
            }
        }
    }
    /* emission mirrors the serial executor exactly */
    if (!group){
        /* v2.1.2 BUG-Q1 before/after: kind 4 (avg) used to publish the
         * raw total sum ("avg == serial sum semantics"); the serial
         * executor now divides at agg_result, so the model does too. */
        u64 val = kind == 1 ? tot_cnt
                : kind == 2 ? (tot_cnt ? tot_min : 0)
                : kind == 3 ? (tot_cnt ? tot_max : 0)
                : kind == 4 ? (tot_cnt ? tot_sum / tot_cnt : 0)
                : tot_sum;
        out->k[0] = 0; out->v[0] = val; out->n = 1;
    } else {
        for (u64 j = 0; j < ng; j++){
            u64 val = kind == 1 ? gcnt[j]
                    : kind == 2 ? gmin[j]
                    : kind == 3 ? gmax[j]
                    : kind == 4 ? (gcnt[j] ? gsum[j] / gcnt[j] : 0)
                    : gsum[j];
            out->k[out->n] = gk[j];
            out->v[out->n] = val;
            out->n++;
        }
    }
    u64 aval = kind == 1 ? tot_cnt
             : kind == 2 ? (tot_cnt ? tot_min : 0)
             : kind == 3 ? (tot_cnt ? tot_max : 0)
             : kind == 4 ? (tot_cnt ? tot_sum / tot_cnt : 0)
             : tot_sum;
    out->b = (TBatch*)malloc(sizeof(TBatch));
    if (!out->b) return -1;
    out->nb = 1;
    out->b[0].n = (u32)out->n;
    out->b[0].aval = aval;
    out->b[0].an = (u32)tot_cnt;
    free(gk); free(gsum); free(gcnt); free(gmin); free(gmax);
    return 0;
}

static int t_aggregates(void){
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 4;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");

    static const char* fns[5] = { "sum", "count", "min", "max", "avg" };
    static const char* groups[3] = { NULL, "k", "v" };
    TS sa, sb;
    memset(&sa, 0, sizeof sa);
    memset(&sb, 0, sizeof sb);
    for (u32 f = 0; f < 5; f++){
        for (int onk = 0; onk < 2; onk++){
            for (u32 g = 0; g < 3; g++){
                const char* arg = onk ? "k" : "v";
                if (!strcmp(fns[f], "count")) arg = "*";
                APlan* p = mk_agg(mk_scan_jit(g_t_small, NULL),
                                  fns[f], arg, groups[g]);
                char what[64];
                snprintf(what, sizeof what, "%s(%s) group=%s",
                         fns[f], arg, groups[g] ? groups[g] : "-");
                int rca, rcb;
                CK(run_pair(what, par, p, &sa, &sb, &rca, &rcb),
                   "agg diverged %s", what);
                a_plan_free(p);
            }
        }
    }
    /* ground-truth spot checks (both serial and parallel vs the model) */
    struct { const char* fn; const char* arg; const char* grp; } spot[] = {
        { "sum", "v", NULL }, { "count", "*", NULL }, { "min", "v", NULL },
        { "max", "k", NULL }, { "avg", "v", NULL },
        { "sum", "v", "k" },   { "count", "*", "v" }, { "max", "v", "v" },
        { "min", "k", "k" },
    };
    for (u32 i = 0; i < sizeof spot / sizeof spot[0]; i++){
        TS model;
        CK(model_agg(spot[i].fn, spot[i].arg, spot[i].grp, &model) == 0,
           "model oom");
        APlan* p = mk_agg(mk_scan_jit(g_t_small, NULL),
                          spot[i].fn, spot[i].arg, spot[i].grp);
        char what[64];
        snprintf(what, sizeof what, "model %s(%s) g=%s", spot[i].fn,
                 spot[i].arg, spot[i].grp ? spot[i].grp : "-");
        ts_reset(&sa);
        CK(a_exec_run(g_db, p, 0, tsink, &sa) == A_OK, "serial rc");
        CK(sa.n == model.n, "%s: serial rows %llu vs model %llu", what,
           (unsigned long long)sa.n, (unsigned long long)model.n);
        for (u64 j = 0; j < sa.n && j < model.n; j++){
            CK(sa.k[j] == model.k[j] && sa.v[j] == model.v[j],
               "%s: serial row %llu (%llu,%llu) model (%llu,%llu)", what,
               (unsigned long long)j, (unsigned long long)sa.k[j],
               (unsigned long long)sa.v[j],
               (unsigned long long)model.k[j],
               (unsigned long long)model.v[j]);
        }
        CK(sa.nb >= 1 && sa.b[sa.nb-1].aval == model.b[0].aval &&
           sa.b[sa.nb-1].an == model.b[0].an,
           "%s: serial aggregate fields", what);
        ts_reset(&sb);
        CK(a_parallel_exec(par, g_db, p, 0, tsink, &sb) == A_OK,
           "parallel rc");
        CK(sb.n == model.n, "%s: parallel rows vs model", what);
        for (u64 j = 0; j < sb.n && j < model.n; j++){
            CK(sb.k[j] == model.k[j] && sb.v[j] == model.v[j],
               "%s: parallel row %llu vs model", what, (unsigned long long)j);
        }
        CK(sb.nb >= 1 && sb.b[sb.nb-1].aval == model.b[0].aval &&
           sb.b[sb.nb-1].an == model.b[0].an,
           "%s: parallel aggregate fields", what);
        a_plan_free(p);
        ts_free(&model);
    }
    /* empty table: bare aggregate still yields the single (0,0) row;
     * grouped aggregate over nothing yields nothing */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_empty, NULL), "sum", "v", NULL);
        int rca, rcb;
        CK(run_pair("empty sum", par, p, &sa, &sb, &rca, &rcb), "empty sum");
        CK(sb.n == 1 && sb.k[0] == 0 && sb.v[0] == 0, "empty sum row");
        a_plan_free(p);
        p = mk_agg(mk_scan_jit(g_t_empty, NULL), "count", "*", "v");
        CK(run_pair("empty group", par, p, &sa, &sb, &rca, &rcb),
           "empty group");
        CK(sb.n == 0 && sb.calls == 0, "empty group emits nothing");
        a_plan_free(p);
    }
    ts_free(&sa); ts_free(&sb);
    a_parallel_free(par);
    SEC("aggregate correctness (4 workers vs serial)");
}

/* ===================== 3. scan sharding audit ============================ */

static int t_sharding(void){
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 4;
    cfg.queue_depth = 16;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");
    CK(a_parallel_workers(par) == 4, "workers");

    /* full scan: 8 shards over >= 8 leaves, counts sum to the table */
    {
        APlan* p = mk_scan_jit(g_t_small, NULL);
        TS sa, sb;
        int rca, rcb;
        CK(run_pair("shard scan", par, p, &sa, &sb, &rca, &rcb),
           "shard scan");
        u64 lo[128], hi[128], rows[128];
        u32 n = 1;
        CK(a_parallel_debug_shards(par, lo, hi, rows, 128, &n) == A_OK,
           "debug shards");
        CK(n == 8, "n_shards %u (want 8)", n);
        u64 sum = 0;
        for (u32 i = 0; i < n; i++) sum += rows[i];
        CK(sum == 2000, "shard rows sum %llu (want 2000)",
           (unsigned long long)sum);
        CK(sb.n == 2000, "sink rows");
        u64 band = a_sql_band(g_t_small);
        CK(lo[0] >= band, "first shard starts in band");
        CK(hi[n-1] <= (band | T_KEY_MAX), "last shard ends in band");
        for (u32 i = 0; i < n; i++){
            CK(rows[i] > 0, "shard %u empty", i);
            if (i) CK(hi[i-1] < lo[i], "shards %u/%u overlap", i-1, i);
        }
        a_plan_free(p);
        ts_free(&sa); ts_free(&sb);
    }
    /* aggregate over a btree range: still sharded (partial-agg merge) */
    {
        APlan* p = mk_agg(mk_scan_btree(g_t_small, NULL, 100, 1700),
                           "sum", "v", NULL);
        TS sa, sb;
        int rca, rcb;
        CK(run_pair("btree agg", par, p, &sa, &sb, &rca, &rcb),
           "btree agg");
        u32 n = 1;
        CK(a_parallel_debug_shards(par, NULL, NULL, NULL, 0, &n) == A_OK,
           "debug");
        CK(n >= 2, "btree agg sharded (n=%u)", n);
        a_plan_free(p);
        ts_free(&sa); ts_free(&sb);
    }
    /* inline shapes: no decomposition at all */
    {
        APlan* shapes[3];
        shapes[0] = mk_scan_btree(g_t_small, NULL, 10, 900);   /* no hint */
        shapes[1] = mk_sort(mk_scan_jit(g_t_small, NULL), sx_tag("v"), 0);
        shapes[2] = mk_limit(mk_scan_jit(g_t_small, NULL), 0, 10);
        for (int i = 0; i < 3; i++){
            TS sa, sb;
            int rca, rcb;
            char what[24];
            snprintf(what, sizeof what, "inline %d", i);
            CK(run_pair(what, par, shapes[i], &sa, &sb, &rca, &rcb),
               "inline %d diverged", i);
            u32 n = 1;
            CK(a_parallel_debug_shards(par, NULL, NULL, NULL, 0, &n) == A_OK,
               "debug");
            CK(n == 0, "inline %d unexpectedly sharded (n=%u)", i, n);
            a_plan_free(shapes[i]);
            ts_free(&sa); ts_free(&sb);
        }
    }
    /* planner hint overrides the single-range-filter inline rule */
    {
        APlan* p = mk_scan_btree(g_t_small, NULL, 10, 900);
        add_hint(p);
        TS sa, sb;
        int rca, rcb;
        CK(run_pair("hinted btree", par, p, &sa, &sb, &rca, &rcb),
           "hinted btree");
        u32 n = 1;
        CK(a_parallel_debug_shards(par, NULL, NULL, NULL, 0, &n) == A_OK,
           "debug");
        CK(n >= 2, "hinted btree sharded");
        a_plan_free(p);
        ts_free(&sa); ts_free(&sb);
    }
    a_parallel_free(par);
    SEC("scan sharding verification");
}

/* ===================== 4. worker starvation ============================== */

static int t_starvation(void){
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 4;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");

    /* a filter heavy enough that shards take measurable work */
    ASqlExpr* c1 = sx_bin(SOP_MOD, sx_tag("v"), sx_num(1000003));
    ASqlExpr* c1e = sx_bin(SOP_EQ, c1, sx_num(1));
    ASqlExpr* c2 = sx_bin(SOP_MOD, sx_tag("k"), sx_num(999983));
    ASqlExpr* c2e = sx_bin(SOP_EQ, c2, sx_num(2));
    ASqlExpr* cond = sx_bin(SOP_AND, c1e, c2e);
    APlan* p = mk_scan_jit(g_t_small, cond);

    /* learn the decomposition, then stall the LAST shard */
    TS sa, sb;
    int rca, rcb;
    CK(run_pair("preslow", par, p, &sa, &sb, &rca, &rcb), "preslow");
    u32 n = 1;
    CK(a_parallel_debug_shards(par, NULL, NULL, NULL, 0, &n) == A_OK, "dbg");
    CK(n >= 2, "shards");

    u32 delay_ms = g_tiny ? 120 : 250;
    a_parallel_debug_slow(par, n - 1, delay_ms * 1000);
    ts_reset(&sa); ts_reset(&sb);
    double t0 = now_ms();
    int rcp = a_parallel_exec(par, g_db, p, 0, tsink, &sb);
    double t_all = now_ms() - t0;
    double t_first = sb.t_first - t0;
    CK(rcp == A_OK, "slow exec rc %d", rcp);
    a_parallel_debug_slow(par, 0, 0);

    /* serial reference for correctness */
    ts_reset(&sa);
    CK(a_exec_run(g_db, p, 0, tsink, &sa) == A_OK, "serial rc");
    CK(ts_equal("slow vs serial", &sa, &sb), "slow run rows diverged");

    /* the sink saw the OTHER shards' rows long before the straggler
     * finished: streaming is not blocked by the slow shard */
    CK(t_first < (double)delay_ms * 0.5,
       "sink first batch at %.1fms — blocked behind the slow shard?",
       t_first);
    CK(t_all >= (double)delay_ms * 0.9,
       "whole exec %.1fms — the delay did not happen?", t_all);
    CK(t_all < (double)delay_ms * 2.5,
       "whole exec %.1fms — other shards piled up behind the straggler",
       t_all);
    CK(sb.n == sa.n, "row counts");
    a_plan_free(p);
    ts_free(&sa); ts_free(&sb);
    a_parallel_free(par);
    SEC("worker starvation");
}

/* ===================== 5. thread safety =================================== */

#define T_NQ 25
static APlan* g_thr_plans[T_NQ];
static TS     g_thr_exp[T_NQ];

typedef struct ThrArg {
    AParallel* par;
    int fails;
} ThrArg;

static void* thr_run(void* arg){
    ThrArg* a = (ThrArg*)arg;
    for (u32 q = 0; q < T_NQ; q++){
        TS got;
        memset(&got, 0, sizeof got);
        int rc = a_parallel_exec(a->par, g_db, g_thr_plans[q], 0, tsink, &got);
        if (rc != A_OK){ a->fails++; continue; }
        if (!ts_equal("concurrent", &g_thr_exp[q], &got)) a->fails++;
        ts_free(&got);
    }
    return NULL;
}

static int t_threads(u64 seed){
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 4;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");

    u32 nthreads = g_tiny ? 2 : 4;
    ARng r = a_rng_seed(0xCC0C, seed);

    /* every thread runs the same 25 parallel-path plans; expected
     * results computed serially up front */
    for (u32 q = 0; q < T_NQ; q++){
        APlan* p = gen_plan(&r, g_t_small);
        /* parallel-path roots only: full scans, aggregates, HAVING */
        while (p->kind != P_SCAN_JIT && p->kind != P_AGG &&
               p->kind != P_FILTER){
            a_plan_free(p);
            p = gen_plan(&r, g_t_small);
        }
        g_thr_plans[q] = p;
        memset(&g_thr_exp[q], 0, sizeof(TS));
        CK(a_exec_run(g_db, p, 0, tsink, &g_thr_exp[q]) == A_OK,
           "expected serial run");
    }

    u64 q0 = a_parallel_queries(par);
    ThrArg ta[4];
    memset(ta, 0, sizeof ta);
    pthread_t th[4];
    for (u32 t = 0; t < nthreads; t++){
        ta[t].par = par;
        CK(pthread_create(&th[t], NULL, thr_run, &ta[t]) == 0, "spawn %u", t);
    }
    for (u32 t = 0; t < nthreads; t++) pthread_join(th[t], NULL);
    for (u32 t = 0; t < nthreads; t++)
        CK(ta[t].fails == 0, "thread %u: %d mismatches", t, ta[t].fails);

    /* the pool's state is intact: every concurrent exec counted, worker
     * count stable, and a fresh query still answers exactly */
    u64 q1 = a_parallel_queries(par);
    CK(q1 - q0 == (u64)nthreads * T_NQ,
       "query counter +%llu, want %u",
       (unsigned long long)(q1 - q0), nthreads * T_NQ);
    CK(a_parallel_workers(par) == 4, "worker count drifted");

    {
        APlan* p = mk_scan_jit(g_t_small, NULL);
        TS sa, sb;
        int rca, rcb;
        CK(run_pair("post-concurrency", par, p, &sa, &sb, &rca, &rcb),
           "post-concurrency diverged");
        a_plan_free(p);
        ts_free(&sa); ts_free(&sb);
    }
    for (u32 q = 0; q < T_NQ; q++){
        a_plan_free(g_thr_plans[q]);
        ts_free(&g_thr_exp[q]);
    }
    a_parallel_free(par);
    SEC("thread safety: concurrent parallel execs");
}

/* ===================== 6. serial fallback ================================ */

static int t_fallback(u64 seed){
    /* workers == 1: the pool exists but every exec must delegate */
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 1;
    AParallel* par1 = a_parallel_init(&cfg);
    CK(par1 != NULL, "pool1 init");
    CK(a_parallel_workers(par1) == 1, "pool1 workers");

    ARng r = a_rng_seed(0xFA11, seed);
    TS sa, sb;
    memset(&sa, 0, sizeof sa);
    memset(&sb, 0, sizeof sb);
    for (u32 q = 0; q < 12; q++){
        APlan* p = gen_plan(&r, g_t_small);
        int rca, rcb;
        char what[24];
        snprintf(what, sizeof what, "w1 q%u", q);
        CK(run_pair(what, par1, p, &sa, &sb, &rca, &rcb),
           "workers==1 query %u diverged", q);
        u32 n = 1;
        CK(a_parallel_debug_shards(par1, NULL, NULL, NULL, 0, &n) == A_OK,
           "dbg");
        CK(n == 0, "workers==1 sharded anyway (n=%u)", n);
        a_plan_free(p);
    }
    CK(a_parallel_queries(par1) == 0, "serial pool executed nothing");
    a_parallel_free(par1);

    /* NULL pool: full delegation, including a_exec_run's arg errors */
    {
        APlan* p = mk_scan_jit(g_t_small, NULL);
        int rca = a_exec_run(g_db, p, 0, tsink, &sa);
        int rcb = a_parallel_exec(NULL, g_db, p, 0, tsink, &sb);
        CK(rca == rcb, "null pool rc %d vs %d", rca, rcb);
        CK(ts_equal("null pool", &sa, &sb), "null pool diverged");
        a_plan_free(p);
        CK(a_parallel_exec(NULL, NULL, NULL, 0, tsink, &sb) == A_ERR_IO,
           "null pool null args");
        ts_free(&sa); ts_free(&sb);
        memset(&sa, 0, sizeof sa); memset(&sb, 0, sizeof sb);
    }

    /* unshardable shapes through a real 4-worker pool */
    {
        AParallelCfg c4;
        memset(&c4, 0, sizeof c4);
        c4.workers = 4;
        AParallel* par4 = a_parallel_init(&c4);
        CK(par4 != NULL, "pool4 init");

        APlan* pjs = mk_scan_jit(g_t_small, NULL);
        APlan* pin = mk_scan_jit(g_t_small, sx_bin(SOP_GT, sx_tag("v"),
                                                    sx_num(999999)));
        APlan* join = pl_new(P_JOIN_NL);
        join->kids[0] = pjs;
        join->kids[1] = pin;
        join->cond = sx_bin(SOP_EQ, sx_tag("k"), sx_tag("v"));
        join->table_id = 0;

        APlan* shapes[4];
        shapes[0] = mk_sort(mk_scan_jit(g_t_small, NULL), sx_tag("v"), 1);
        shapes[1] = mk_limit(mk_scan_jit(g_t_small, NULL), 10, 5);
        shapes[2] = join;
        shapes[3] = mk_scan_btree(g_t_small, NULL, 5, 55);  /* no hint */
        u64 q0 = a_parallel_queries(par4);
        for (int i = 0; i < 4; i++){
            int rca, rcb;
            char what[24];
            snprintf(what, sizeof what, "unshardable %d", i);
            CK(run_pair(what, par4, shapes[i], &sa, &sb, &rca, &rcb),
               "unshardable %d diverged (rc %d/%d)", i, rca, rcb);
            u32 n = 1;
            CK(a_parallel_debug_shards(par4, NULL, NULL, NULL, 0, &n) == A_OK,
               "dbg");
            CK(n == 0, "unshardable %d sharded (n=%u)", i, n);
        }
        CK(a_parallel_queries(par4) == q0,
           "serial fallbacks must not count as pool queries");
        a_parallel_free(par4);
        for (int i = 0; i < 4; i++) a_plan_free(shapes[i]);
    }
    ts_free(&sa); ts_free(&sb);
    SEC("serial fallback identical to a_exec_run");
}

/* ===================== 7. the gate ======================================= */

static APlan* gate_plan(void){
    /* heavy interpreted filter: chained non-pow2 modulo conjuncts — the
     * v1 JIT only lowers power-of-two divisors, so both sides run the
     * interpreter and the comparison is parallelism, not compiler luck */
    ASqlExpr* acc = NULL;
    static const u64 mods[5] = { 1000003, 999983, 998244353, 999999937,
                                 998749 };
    for (u32 i = 0; i < 5; i++){
        const char* col = (i & 1) ? "k" : "v";
        ASqlExpr* m = sx_bin(SOP_MOD, sx_tag(col), sx_num(mods[i]));
        ASqlExpr* e = sx_bin(SOP_EQ, m, sx_num(i + 1));
        acc = acc ? sx_bin(SOP_AND, acc, e) : e;
    }
    return mk_scan_jit(g_t_big, acc);
}

static int t_gate(void){
    if (g_tiny){
        printf("ok  gate (skipped in tiny mode)\n");
        return 0;
    }
    AParallelCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.workers = 4;            /* the gate's 4-worker pool */
    cfg.queue_depth = 16;
    AParallel* par = a_parallel_init(&cfg);
    CK(par != NULL, "pool init");
    APlan* p = gate_plan();

    TS warm, sa, sb;
    memset(&warm, 0, sizeof warm);
    memset(&sa, 0, sizeof sa);
    memset(&sb, 0, sizeof sb);

    /* warm the pool pages so both sides pay the same I/O path */
    CK(a_exec_run(g_db, p, 0, tsink, &warm) == A_OK, "warmup");
    ts_free(&warm);

    /* serial timing: best of 3 */
    double t_ser = 1e9;
    for (u32 i = 0; i < 3; i++){
        ts_reset(&sa);
        double t0 = now_ms();
        int rc = a_exec_run(g_db, p, 0, tsink, &sa);
        double dt = now_ms() - t0;
        CK(rc == A_OK, "serial rc");
        if (dt < t_ser) t_ser = dt;
    }
    /* parallel timing: best of 3 */
    double t_par = 1e9;
    for (u32 i = 0; i < 3; i++){
        ts_reset(&sb);
        double t0 = now_ms();
        int rc = a_parallel_exec(par, g_db, p, 0, tsink, &sb);
        double dt = now_ms() - t0;
        CK(rc == A_OK, "parallel rc");
        if (dt < t_par) t_par = dt;
    }
    CK(ts_equal("gate", &sa, &sb), "gate results diverged");

    /* sharding sanity at scale: 8 shards, counts sum to the table */
    {
        u64 rows[128];
        u32 n = 1;
        CK(a_parallel_debug_shards(par, NULL, NULL, rows, 128, &n) == A_OK,
           "dbg");
        CK(n == 8, "gate shards %u", n);
        u64 sum = 0;
        for (u32 i = 0; i < n; i++) sum += rows[i];
        CK(sum == g_big_rows, "gate shard rows %llu of %llu",
           (unsigned long long)sum, (unsigned long long)g_big_rows);
    }

    double speedup = t_ser / t_par;
    printf("gate: serial %.2f ms, 4-worker parallel %.2f ms, speedup %.2fx\n",
           t_ser, t_par, speedup);
    CK(speedup >= 3.5,
       "gate speedup %.2fx < 3.5x (serial %.2fms, parallel %.2fms)",
       speedup, t_ser, t_par);
    a_plan_free(p);
    ts_free(&sa); ts_free(&sb);
    a_parallel_free(par);
    { char lbl[64]; snprintf(lbl, sizeof lbl,
          "gate: 4-worker scan of %llu rows", (unsigned long long)g_big_rows);
      SEC(lbl); }
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    u64 seed = 0xB165EED;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    g_tiny = getenv("A_PAR_TINY") != NULL;
    printf("test_parallel: seed %llx%s\n", (unsigned long long)seed,
           g_tiny ? " (tiny)" : "");
    setvbuf(stdout, NULL, _IONBF, 0);

    if (setup_db(seed)) goto done;

    if (t_differential(seed)) goto done;
    if (t_aggregates()) goto done;
    if (t_sharding()) goto done;
    if (t_starvation()) goto done;
    if (t_threads(seed)) goto done;
    if (t_fallback(seed)) goto done;
    if (t_gate()) goto done;

done:
    if (g_db) a_db_close(g_db);
    if (g_env) a_env_free(g_env);   /* frees the sim fs too */

    printf("test_parallel: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

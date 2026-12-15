/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_qcorrect.c — v2.1.2 wave 5A gate: the query-correctness cluster.
 * Standalone main; seed via argv[1] (default 31337 — the check-v2 seed).
 *
 * THE GROUND-TRUTH LAW (operator's audit round 2, finding #4): every
 * expected value below is computed by THIS harness in plain arithmetic
 * over the raw seeded model arrays. Engine output is never an oracle:
 * serial==parallel comparisons prove engine/engine equality, and engine
 * outputs are only ever compared AGAINST the harness's own brute force.
 * (The wave's companion audit — every pre-existing AVG expectation in
 * the corpus, classified independent vs engine-derived — lives in the
 * wave commit message and the wave report.)
 *
 * Sections (each names its catalog file):
 *   1. BUG-Q1   — AVG differential: AVG(x) == SUM(x)/COUNT(x) vs the
 *                 harness brute force over randomized datasets, for all
 *                 three SQL executor paths (serial interpreted scan,
 *                 JIT-compiled scan, parallel-sharded) + grouped/empty;
 *                 plus the kernel-layer AQOut contract (AVG rides as its
 *                 SUM with nmatch — qlang.h — divided at publication).
 *   2. nq-36/41 — the AVX2 blend encoding audit: emitted-kernel bytes vs
 *                 GNU-as-generated ISA references, and native execution
 *                 of the fullvec MIN/MAX folds (VBLENDVPD sites) and
 *                 the rabitq/f16 kernels (VBLENDVPS sites) vs the C
 *                 references over randomized inputs. Closes both catalog
 *                 entries as FALSE POSITIVES with evidence (the
 *                 catalog's dst=r/m reading contradicts GNU as AND the
 *                 silicon; dst=ModRM.reg — see the section header).
 *   3. nq-35    — x % 2^k for k>=32: kernel vs harness brute force (the
 *                 sign-extended imm32 mask used to compile to identity).
 *   4. nq-37    — star-capture guard: the stale-flags row loss (running
 *                 SUM crossing zero) and the NULL star_k guard.
 *   5. nq-38    — vector-stack PEAK: right-deep vectorizable predicates
 *                 must not clobber reserved ymm registers; kernels ==
 *                 plain-C brute force.
 *   6. nq-39    — unary-minus pool: expanded-JIT kernels over -x shapes
 *                 vs plain-C brute force (the double sx_free used to
 *                 underflow the register pool).
 *   7. nq-40    — 32-byte LIKE segments: the 1u<<32 lmask UB used to
 *                 make exact-32-byte patterns match every row.
 *   8. nq-31    — IN-list: full membership semantics vs brute force
 *                 (the chain collapse kept only the last element), incl.
 *                 string literals folded to their 8-LE-byte value domain,
 *                 NOT IN, and the $n chain shape.
 *   9. nq-44    — parallel LIKE == serial LIKE, both orders, forced down
 *                 the workers' pev path (escape and >32-byte segments
 *                 reject the compiled pre-filter) and through the
 *                 compiled path.
 *  10. nq-45    — serial vs parallel over the expanded-JIT shape family
 *                 (non-pow2 %, OR, LIKE %..%, IN, CASE) — bit-equal on
 *                 this box; the live gate behind the wave's 45 deferral.
 *  11. nq-42    — join-tag aggregates on hand-built plans (the frozen
 *                 a_exec_run channel): the four-way 0k/0v/1k/1v vocab
 *                 maps to the composite row per the header's carry law;
 *                 non-carried tags are rejected. (Wave 7A; the planner
 *                 path was probe-verified to emit k/v — the catalog's
 *                 SQL trigger does not reproduce.)
 *  12. nq-43    — P_FUSION top_k clamp: the 128-bound heap path; the
 *                 unclamped stack array used to take a 1 KiB write.
 *  13. nq-48    — a_interp_run early-stop publishes the partial folds
 *                 (nmatch/agg[] consistency).
 *  14. BUG-Q2   — checked SUM/AVG on every SQL executor path (serial,
 *                 parallel, P_AGG group, P_AGG_HASH): overflow fails
 *                 A_ERR_RANGE; MIN/MAX/COUNT clean; kernel wrap gated.
 *  15. engine-49 — the env file registry grows past the old silent
 *                 24-slot cap; churn + teardown stay exact.
 *  16. engine-05 — a refused a_transport_send (TOOBIG) burns no
 *                 sequence: the stream still delivers in order after it.
 *
 * No cluster: plans are hand-built in the planner's payload encoding (the
 * test_parallel.c discipline) over a standalone sim db seeded in the
 * folded physical layout (a_sql_band(t) | k). Parsed SQL WHERE trees are
 * BORROWED from a_sql_parse statements (arena-owned; plans NULL their
 * cond pointers before a_plan_free — see plan_free_borrowed).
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
#include "interp.h"
#include "jit.h"
#include "jit_vec.h"
#include "qlang.h"
#include "pool.h"
#include "vpage.h"
#include "transport.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

/* vector.h's f32 gap (same local fix as every wave-2 test) */
typedef float f32;

extern u64 a_sql_band(u64 table_id);                       /* plan.c */

/* the expanded-lowering surface (defined in src/query/jit.c; the same
 * sibling-declaration discipline exec.c/test_jit_expand.c use) */
typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int a_jit_compile_sql(AJit*, const ASqlExpr* where, u64 band, void*,
                             AJitVFetchFn vf, AJitMode mode, AJitFn* out);

static u64 g_seed = 31337;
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

#define T_KEY_MAX  ((1ull << 40) - 1ull)

/* JK_* join-kind bytes (sql.c/plan.c/exec.c law) */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3
#define JK_FULL  5   /* amendment A13 */

/* ===================== the harness reference evaluator ====================
 * A tiny structural evaluator for cond filtering, written here against
 * the FROZEN semantics doc (exec.c's header): u64 wrapping, x/0 and x%0
 * -> 0, unsigned compares, strings -> 0 in the u64 domain. It is NOT
 * ev(): separate code, same contract, so a bug in ev cannot hide inside
 * the oracle. LIKE is owned by qc_match (its own implementation). */
static u64 ref_eval_row(const ASqlExpr* e, u64 k, u64 v);

static u64 ref_binop(const ASqlExpr* e, u64 k, u64 v){
    u64 a = ref_eval_row(e->l, k, v);
    if (e->op == SOP_AND) return a ? (ref_eval_row(e->r, k, v) ? 1 : 0) : 0;
    if (e->op == SOP_OR)  return a ? 1 : (ref_eval_row(e->r, k, v) ? 1 : 0);
    if (e->op == SOP_IN){
        for (u32 i = 0; i < 16 && e->list[i].name; i++)
            if (a == strtoull(e->list[i].name, NULL, 10)) return 1;
        return 0;
    }
    if (e->op == SOP_LIKE) return 0;   /* the LIKE sections own patterns */
    u64 b = ref_eval_row(e->r, k, v);
    switch (e->op){
        case SOP_EQ:  return a == b;
        case SOP_NE:  return a != b;
        case SOP_LT:  return a <  b;
        case SOP_LE:  return a <= b;
        case SOP_GT:  return a >  b;
        case SOP_GE:  return a >= b;
        case SOP_ADD: return a + b;
        case SOP_SUB: return a - b;
        case SOP_MUL: return a * b;
        case SOP_DIV: return b ? a / b : 0;
        case SOP_MOD: return b ? a % b : 0;
        default: return 0;
    }
}
static u64 ref_eval_row(const ASqlExpr* e, u64 k, u64 v){
    if (!e) return 1;
    switch (e->kind){
        case SX_NUM: return e->num;
        case SX_COL:
            if (!e->col) return 0;
            if (e->col[1] == '\0') return e->col[0] == 'k' ? k : v;
            return 0;
        case SX_UNOP:
            if (e->op == SOP_SUB) return (u64)0 - ref_eval_row(e->l, k, v);
            if (e->op == SOP_NOT) return ref_eval_row(e->l, k, v) ? 0 : 1;
            if (e->op == SOP_IS_NULL) return 0;
            if (e->op == SOP_IS_NOT_NULL) return 1;
            return 0;
        case SX_BINOP: return ref_binop(e, k, v);
        case SX_CASE: {
            for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2)
                if (ref_eval_row(e->args[i], k, v))
                    return ref_eval_row(e->args[i+1], k, v);
            if (e->nargs & 1)
                return ref_eval_row(e->args[e->nargs - 1], k, v);
            return 0;
        }
        default: return 0;
    }
}

/* the harness's OWN glob matcher (independent implementation: leftmost
 * middles, optional escape — the documented segment semantics, written
 * here rather than cloned from the engine) */
static int qc_match(const u8* v, u32 vlen, const char* p, u32 plen, char esc){
    u32 pos = 0;
    for (u32 i = 0; i < plen; ){
        int lit = 0;
        if (esc && p[i] == esc && i + 1 < plen){ i++; lit = 1; }
        if (!lit && p[i] == '%'){
            while (i < plen && p[i] == '%') i++;
            if (i == plen) return 1;
            for (u32 t = pos; ; t++){
                if (t > vlen) return 0;
                if (qc_match(v + t, vlen - t, p + i, plen - i, esc)) return 1;
            }
        }
        if (!lit && p[i] == '_'){
            if (pos >= vlen) return 0;
            pos++; i++;
            continue;
        }
        if (pos >= vlen || v[pos] != (u8)p[i]) return 0;
        pos++; i++;
    }
    return pos == vlen;
}

/* ===================== the harness brute force (BUG-Q1 law) ==============
 * Plain arithmetic over the raw model arrays. Nothing here calls the
 * engine. sum wraps mod 2^64 exactly like the documented (k,v) domain. */
typedef struct Brute { u64 sum, cnt, min, max; } Brute;

static void brute_over(Brute* b, const u64* k, const u64* v, u64 n,
                      int on_k, const ASqlExpr* cond){
    memset(b, 0, sizeof *b);
    for (u64 i = 0; i < n; i++){
        if (cond && !ref_eval_row(cond, k[i], v[i])) continue;
        u64 x = on_k ? k[i] : v[i];
        b->cnt++;
        b->sum += x;
        if (b->cnt == 1){ b->min = x; b->max = x; }
        else {
            if (x < b->min) b->min = x;
            if (x > b->max) b->max = x;
        }
    }
}
static u64 brute_val(const Brute* b, const char* fn){
    if (!strcasecmp(fn, "sum"))   return b->sum;
    if (!strcasecmp(fn, "count")) return b->cnt;
    if (!strcasecmp(fn, "min"))   return b->cnt ? b->min : 0;
    if (!strcasecmp(fn, "max"))   return b->cnt ? b->max : 0;
    /* AVG: THE flagship — sum over count, computed here, once */
    if (!strcasecmp(fn, "avg"))   return b->cnt ? b->sum / b->cnt : 0;
    return 0;
}

/* ===================== standalone db ==================================== */

static AEnv* g_env;
static ADb*  g_db;
static AParallel* g_par;

static u64 g_t_avg = 1;      /* the S1/S3 datasets */
static u64 g_t_str = 2;      /* packed-string values (S8) */
static u64 g_t_like = 3;     /* LIKE values (S9/S10) */
static u64 g_t_empty = 6;    /* zero rows */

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
        if (a_db_commit(db, b, ops, &tx) != A_OK) return -1;
        done += b;
    }
    return 0;
}

/* ===================== plan builders (the planner's encoding) =========== */

static ASqlExpr* sx_new(void){ return (ASqlExpr*)calloc(1, sizeof(ASqlExpr)); }
/* forward: mk_agg_hash is defined later in this file (alpha-query-01's
 * regression rides it early, in the agg-differential section) */
static APlan* mk_agg_hash(APlan*, const char*, const char*, ASqlExpr**, u32);
static ASqlExpr* sx_num(u64 x){
    ASqlExpr* e = sx_new(); CKP(e, "oom");
    e->kind = SX_NUM; e->num = x; return e;
}
static ASqlExpr* sx_tag(const char* t){
    ASqlExpr* e = sx_new(); CKP(e, "oom");
    e->kind = SX_COL;
    e->col = (char*)malloc(strlen(t) + 1);
    CKP(e->col, "oom");
    strcpy(e->col, t);
    return e;
}
static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e = sx_new(); CKP(e, "oom");
    e->kind = SX_BINOP; e->op = (ASqlOp)op; e->l = l; e->r = r;
    return e;
}
static ASqlExpr* sx_str(const char* s){
    ASqlExpr* e = sx_new(); CKP(e, "oom");
    e->kind = SX_STR;
    e->str_len = (u32)strlen(s);
    e->str = (char*)malloc(e->str_len + 1);
    CKP(e->str, "oom");
    strcpy(e->str, s);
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
static APlan* mk_agg(APlan* kid, const char* fn, const char* arg,
                     const char* group){
    APlan* p = pl_new(P_AGG);
    ASqlExpr* c = sx_new(); CKP(c, "oom");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(strlen(fn) + 1);
    CKP(c->col, "oom");
    strcpy(c->col, fn);
    c->args[0] = sx_tag(arg);
    c->nargs = 1;
    if (group){ c->args[1] = sx_tag(group); c->nargs = 2; }
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

/* borrowed conds (parser-arena trees): NULL every cond in the tree, then
 * free the shells — the statement owns the expression nodes */
static void borrow_clear(APlan* p){
    if (!p) return;
    p->cond = NULL;
    borrow_clear(p->kids[0]);
    borrow_clear(p->kids[1]);
}
static void plan_free(APlan* p){ a_plan_free(p); }
static void plan_free_borrowed(APlan* p, ASqlStmt* st){
    borrow_clear(p);
    plan_free(p);
    a_sql_free(st);
}

/* parse a WHERE clause out of a full SELECT (no catalog needed) */
static int parse_where(const char* sql, ASqlStmt** st, ASqlExpr** where){
    char err[128]; u32 epos = 0;
    *where = NULL;
    if (a_sql_parse(sql, (u32)strlen(sql), st, err, sizeof err, &epos) != A_OK){
        printf("  parse failed: %s @%u: %s\n", sql, epos, err);
        return -1;
    }
    *where = (*st)->where;
    return 0;
}

/* ===================== sink + comparison ================================ */

typedef struct TBatch { u32 n; u64 aval; u32 an; } TBatch;
typedef struct TS {
    u64* k; u64* v;
    u64 n, cap;
    TBatch* b; u64 nb, bcap;
} TS;

static int tsink(void* c, const AExecOut* out){
    TS* s = (TS*)c;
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
    if (a->n != b->n){
        printf("  %s: rows %llu vs %llu\n", what,
               (unsigned long long)a->n, (unsigned long long)b->n);
        return 0;
    }
    for (u64 i = 0; i < a->n; i++)
        if (a->k[i] != b->k[i] || a->v[i] != b->v[i]){
            printf("  %s: row %llu (%llu,%llu) vs (%llu,%llu)\n", what,
                   (unsigned long long)i,
                   (unsigned long long)a->k[i], (unsigned long long)a->v[i],
                   (unsigned long long)b->k[i], (unsigned long long)b->v[i]);
            return 0;
        }
    if (a->nb != b->nb){
        printf("  %s: batch count %llu vs %llu\n", what,
               (unsigned long long)a->nb, (unsigned long long)b->nb);
        return 0;
    }
    for (u64 i = 0; i < a->nb; i++)
        if (a->b[i].n != b->b[i].n || a->b[i].aval != b->b[i].aval ||
            a->b[i].an != b->b[i].an){
            printf("  %s: batch %llu (%u,%llu,%u) vs (%u,%llu,%u)\n", what,
                   (unsigned long long)i,
                   a->b[i].n, (unsigned long long)a->b[i].aval, a->b[i].an,
                   b->b[i].n, (unsigned long long)b->b[i].aval, b->b[i].an);
            return 0;
        }
    return 1;
}

static int run_serial(ADb* db, APlan* p, TS* s){
    ts_reset(s);
    return a_exec_run(db, p, 0, tsink, s);
}
static int run_parallel(AParallel* par, ADb* db, APlan* p, TS* s){
    ts_reset(s);
    return a_parallel_exec(par, db, p, 0, tsink, s);
}

/* ===================== 1. BUG-Q1 — the AVG differential ================== */

typedef struct DS { u64 n; u64* k; u64* v; } DS;
static DS g_ds[6];
static u32 g_nds;

static void ds_build(u32 idx, u64 n, u64 seed, int pattern){
    DS* d = &g_ds[idx];
    d->n = n;
    d->k = (u64*)malloc((size_t)(n ? n : 1) * sizeof(u64));
    d->v = (u64*)malloc((size_t)(n ? n : 1) * sizeof(u64));
    ARng r = a_rng_seed(seed, 0xA0C);
    for (u64 i = 0; i < n; i++){
        d->k[i] = i;
        switch (pattern){
            case 0: d->v[i] = a_rng_next(&r) % 100000; break;
            case 1: d->v[i] = (i & 1) ? 0x100000000ull - 1 - i
                                      : i + 1;         break;
            case 2: d->v[i] = 7;                        break; /* degenerate */
            case 3: d->v[i] = (i * 1103515245ull + 12345ull) % 1000003ull; break;
            default: d->v[i] = a_rng_next(&r) % 4096;   break;
        }
    }
}

/* fresh cond per plan: the plan OWNS its tree (a_plan_free frees
 * p->kids[0]->cond) — never share one across plans */
static ASqlExpr* mk_cond(int cf){
    if (cf == 0) return NULL;
    if (cf == 1) return sx_bin(SOP_LT, sx_tag("v"), sx_num(12345));
    return sx_bin(SOP_EQ, sx_bin(SOP_MOD, sx_tag("v"), sx_num(1000003)),
                  sx_num(5));
}

static int s1_avg_differential(void){
    /* six datasets: n=1 (mean==value), {10,20} (mean 15 != sum 30), the
     * catalog repro {10,20,30} -> 20 NOT 60, 63, 257, 2048 */
    g_nds = 6;
    ds_build(0, 1,    11, 0);
    ds_build(1, 2,    12, 0);   g_ds[1].v[0] = 10; g_ds[1].v[1] = 20;
    ds_build(2, 3,    13, 0);   g_ds[2].v[0] = 10; g_ds[2].v[1] = 20;
                                g_ds[2].v[2] = 30;
    ds_build(3, 63,   14, 0);
    ds_build(4, 257,  15, 1);   /* huge values crossing 2^31 */
    ds_build(5, 2048, 16, 3);

    static const char* fns[5] = { "sum", "count", "min", "max", "avg" };

    for (u32 dsi = 0; dsi < g_nds; dsi++){
        DS* d = &g_ds[dsi];
        CK(db_put(g_db, g_t_avg, d->k, d->v, d->n) == 0, "seed ds%u", dsi);

        for (int cf = 0; cf < 3; cf++){
            for (int on_k = 0; on_k < 2; on_k++){
                const char* arg = on_k ? "k" : "v";
                for (u32 f = 0; f < 5; f++){
                    ASqlExpr* cond = mk_cond(cf);
                    Brute want;
                    brute_over(&want, d->k, d->v, d->n, on_k, cond);
                    u64 wantval = brute_val(&want, fns[f]);

                    APlan* p = mk_agg(mk_scan_jit(g_t_avg, cond),
                                      fns[f], arg, NULL);
                    /* serial: the interpreted scan (cf 0/2) and the
                     * JIT-compiled scan (cf 1) both feed P_AGG's
                     * agg_result publication */
                    TS sa;
                    CK(run_serial(g_db, p, &sa) == A_OK, "serial rc ds%u cf%d",
                       dsi, cf);
                    CK(sa.n == 1 && sa.k[0] == 0,
                       "ds%u cf%d %s(%s): serial rows %llu",
                       dsi, cf, fns[f], arg, (unsigned long long)sa.n);
                    CK(sa.v[0] == wantval,
                       "ds%u cf%d SERIAL %s(%s): got %llu want %llu "
                       "(cnt %llu sum %llu)", dsi, cf, fns[f], arg,
                       (unsigned long long)sa.v[0],
                       (unsigned long long)wantval,
                       (unsigned long long)want.cnt,
                       (unsigned long long)want.sum);
                    CK(sa.nb >= 1 && sa.b[sa.nb-1].an == (u32)want.cnt &&
                       sa.b[sa.nb-1].aval == wantval,
                       "ds%u cf%d %s(%s): serial agg fields (%llu,%u)",
                       dsi, cf, fns[f], arg,
                       (unsigned long long)sa.b[sa.nb-1].aval,
                       sa.b[sa.nb-1].an);
                    ts_free(&sa);

                    /* parallel-sharded: the pagg_result publication */
                    TS sb;
                    CK(run_parallel(g_par, g_db, p, &sb) == A_OK,
                       "parallel rc ds%u cf%d", dsi, cf);
                    CK(sb.n == 1 && sb.k[0] == 0 && sb.v[0] == wantval,
                       "ds%u cf%d PARALLEL %s(%s): got %llu want %llu",
                       dsi, cf, fns[f], arg,
                       (unsigned long long)(sb.n ? sb.v[0] : 0),
                       (unsigned long long)wantval);
                    ts_free(&sb);
                    plan_free(p);   /* frees this iteration's cond */
                }
            }
        }
    }

    /* ---- the kernel layer: AQOut's frozen AVG contract ----
     * qlang.h: "AVG is exposed as its SUM; divide by nmatch for the
     * mean." Both kernels below must carry (sum, nmatch) so per-leaf
     * a_qout_merge stays sound; the HARNESS computes the mean. On this
     * AVX2 box the query compiles fullvec — the MIN/MAX folds execute
     * the audited VBLENDVPD sites. */
    {
        DS* d = &g_ds[5];
        char qtext[96];
        snprintf(qtext, sizeof qtext,
                 "SELECT AVG(v), MIN(v), MAX(v), COUNT(*) WHERE v < 12345");
        AQuery q; char err[96];
        CK(a_qlang_parse(qtext, &q, err, sizeof err) == 0,
           "qlang parse: %s", err);
        u64 band = a_sql_band(g_t_avg);
        static u64 pk[2048], pv[2048];
        for (u64 i = 0; i < d->n; i++){ pk[i] = band | d->k[i]; pv[i] = d->v[i]; }

        /* plain-C brute force over the same arrays (v < 12345) */
        Brute want; memset(&want, 0, sizeof want);
        for (u64 i = 0; i < d->n; i++){
            if (!(d->v[i] < 12345)) continue;
            u64 x = d->v[i];
            want.cnt++; want.sum += x;
            if (want.cnt == 1){ want.min = x; want.max = x; }
            else {
                if (x < want.min) want.min = x;
                if (x > want.max) want.max = x;
            }
        }

        AQOut oi; a_qout_init(&oi);
        a_interp_run(&q, pk, pv, d->n, &oi, NULL, NULL);
        CK(oi.nmatch == want.cnt, "interp nmatch %llu want %llu",
           (unsigned long long)oi.nmatch, (unsigned long long)want.cnt);
        CK(oi.agg[0] == want.sum, "interp AVG carries the SUM: %llu want %llu",
           (unsigned long long)oi.agg[0], (unsigned long long)want.sum);
        CK(oi.agg[1] == want.min && oi.agg[2] == want.max &&
           oi.agg[3] == want.cnt, "interp min/max/count");

        AJit* jit = a_jit_new();
        AJitFn jf;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK, "kernel compile");
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&jf, pk, pv, d->n, &oj);
        CK(oj.nmatch == want.cnt, "kernel nmatch %llu want %llu",
           (unsigned long long)oj.nmatch, (unsigned long long)want.cnt);
        CK(oj.agg[0] == want.sum, "kernel AVG carries the SUM: %llu",
           (unsigned long long)oj.agg[0]);
        CK(oj.agg[1] == want.min && oj.agg[2] == want.max &&
           oj.agg[3] == want.cnt, "kernel min/max/count (%llu,%llu,%llu)",
           (unsigned long long)oj.agg[1], (unsigned long long)oj.agg[2],
           (unsigned long long)oj.agg[3]);
        /* kernel == interpreter, bit-for-bit, at the kernel contract */
        CK(oi.nmatch == oj.nmatch && oi.agg[0] == oj.agg[0] &&
           oi.agg[1] == oj.agg[1] && oi.agg[2] == oj.agg[2] &&
           oi.agg[3] == oj.agg[3], "kernel==interp (AQOut contract)");
        a_jit_free(jit);
        a_qlang_free(&q);
    }

    /* ---- grouped AVG + empty input ---- */
    {
        /* a dedicated grouping table: v = i % 4 -> exactly 4 groups */
        static u64 gk[100], gv[100];
        for (u64 i = 0; i < 100; i++){ gk[i] = i; gv[i] = i % 4; }
        CK(db_put(g_db, g_t_like, gk, gv, 100) == 0, "seed grp table");
        u64 gsum[4], gcnt[4];
        memset(gsum, 0, sizeof gsum); memset(gcnt, 0, sizeof gcnt);
        for (u64 i = 0; i < 100; i++){
            gcnt[gv[i]]++; gsum[gv[i]] += gv[i];
        }
        APlan* p = mk_agg(mk_scan_jit(g_t_like, NULL), "avg", "v", "v");
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "grouped serial rc");
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "grouped parallel rc");
        CK(sa.n == 4 && sb.n == 4, "grouped rows %llu/%llu",
           (unsigned long long)sa.n, (unsigned long long)sb.n);
        for (u64 i = 0; i < sa.n && i < 4; i++){
            u64 g = sa.k[i];
            CK(gcnt[g] ? sa.v[i] == gsum[g] / gcnt[g] : sa.v[i] == 0,
               "grouped serial AVG group %llu: %llu want %llu/%llu",
               (unsigned long long)g, (unsigned long long)sa.v[i],
               (unsigned long long)gsum[g], (unsigned long long)gcnt[g]);
        }
        CK(ts_equal("grouped avg serial vs parallel", &sa, &sb),
           "grouped avg diverged");
        ts_free(&sa); ts_free(&sb);
        plan_free(p);

        /* empty input: single (0,0) row, agg fields 0/0 */
        APlan* pe = mk_agg(mk_scan_jit(g_t_empty, NULL), "avg", "v", NULL);
        TS se, se2;
        CK(run_serial(g_db, pe, &se) == A_OK, "empty serial rc");
        CK(se.n == 1 && se.k[0] == 0 && se.v[0] == 0,
           "empty AVG row (%llu,%llu)", (unsigned long long)se.k[0],
           (unsigned long long)se.v[0]);
        CK(run_parallel(g_par, g_db, pe, &se2) == A_OK, "empty parallel rc");
        CK(se2.n == 1 && se2.v[0] == 0, "empty parallel AVG");
        ts_free(&se); ts_free(&se2);
        plan_free(pe);

        /* alpha-query-01: P_AGG_HASH (2-key GROUP BY) over the SAME empty
         * table must emit ZERO rows — grouped-empty is not a bare agg.
         * Pre-fix: one spurious (0,0) row where P_AGG/parallel emit 0. */
        ASqlExpr* gk2[2] = { sx_tag("k"), sx_tag("v") };
        APlan* ph = mk_agg_hash(mk_scan_jit(g_t_empty, NULL), "count", "v", gk2, 2);
        TS sh, sh2;
        CK(run_serial(g_db, ph, &sh) == A_OK, "empty agg-hash serial rc");
        CK(sh.n == 0, "P_AGG_HASH empty grouped input: %llu rows (want 0)",
           (unsigned long long)sh.n);
        CK(run_parallel(g_par, g_db, ph, &sh2) == A_OK, "empty agg-hash parallel rc");
        CK(sh2.n == 0, "parallel empty grouped: %llu rows (want 0)",
           (unsigned long long)sh2.n);
        ts_free(&sh); ts_free(&sh2);
        plan_free(ph);
    }
    printf("    avg differential: %u datasets x 3 conds x 2 cols x 5 aggs "
           "x 2 executors + kernel contract\n", g_nds);
    SEC("BUG-Q1 AVG differential (all three executor paths)");
}

/* ===================== 2. nq-36/41 — the blend encoding audit ============
 * THE AUDIT TRAIL (wave 5A, this box: 11th-gen Tiger Lake, binutils 2.46):
 *
 *   % as: vblendvpd ymm10, ymm14, ymm10, ymm1   -> c4 43 0d 4b d2 10
 *   % as: vblendvpd ymm12, ymm12, ymm10, ymm9    -> c4 43 1d 4b e2 90
 *   % as: vblendvps ymm10, ymm15, ymm9, ymm11    -> c4 43 05 4a d1 b0
 *   % as: vblendvps ymm3,  ymm4,  ymm14, ymm13   -> c4 c3 5d 4a de d0
 *
 * Operand mapping, ARBITRATED ON THE SILICON (distinct-register loads,
 * per-lane selectors, all candidate registers dumped): dst=ModRM.reg,
 * src1=VEX.vvvv, src2=ModRM.r/m, selector=imm8[7:4]. GNU as encodes and
 * the CPU decodes the same mapping. The catalog's net-query-36/41 premise
 * (dst=r/m) is refuted by both; the emitters in jit.c/jit_vec.c already
 * put d in the reg field and s2 in r/m — the encodings were CORRECT, and
 * the catalog's suggested "fix" would have swapped two correct operands
 * into two wrong ones. VEX.W: the blends are W=0 here (byte2 bit7 clear);
 * the W=1 spelling #UDs on this silicon (measured) — the emitters' w=0
 * is required, not cosmetic.
 *
 * This section locks that in: byte-presence of the as-generated encodings
 * in the real emitted kernels (register allocation for these query shapes
 * is deterministic), plus native execution against plain-C brute force
 * and the module's C reference kernels over randomized inputs. */
static int mem_contains(const void* hay, size_t n, const void* needle,
                        size_t m){
    if (m == 0 || m > n) return 0;
    const u8* h = (const u8*)hay;
    for (size_t i = 0; i + m <= n; i++)
        if (memcmp(h + i, needle, m) == 0) return 1;
    return 0;
}

static int s2_blend_audit(void){
    if (!a_jit_has_avx2()){
        printf("    (no AVX2 on this host: audit reduced)\n");
        SEC("nq-36/41 blend encoding audit (no AVX2)");
        return 0;
    }
    /* fullvec MIN(v) WHERE v < C — deterministic allocation:
     * acc=ymm12 count=ymm11 ys1=ymm10 ys2=ymm9 const@ymm8 mask=ymm1 */
    {
        AQuery q; char err[96];
        CK(a_qlang_parse("SELECT MIN(v) WHERE v < 12345", &q, err,
                         sizeof err) == 0, "parse min: %s", err);
        AJit* jit = a_jit_new();
        AJitFn jf;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK, "min compile");
        CK(jf.emitted == AJIT_SIMD, "min kernel not fullvec (mode %d)",
           (int)jf.emitted);
        static const u8 SITE_A[]  = {0xc4,0x43,0x0d,0x4b,0xd2,0x10};
        static const u8 SITE_BC[] = {0xc4,0x43,0x1d,0x4b,0xe2,0x90};
        CK(mem_contains(jf.entry, jf.code_bytes, SITE_A, sizeof SITE_A),
           "MIN kernel missing the audited sel-site encoding");
        CK(mem_contains(jf.entry, jf.code_bytes, SITE_BC, sizeof SITE_BC),
           "MIN kernel missing the audited fold-site encoding");
        a_qlang_free(&q);
        a_jit_free(jit);
    }

    /* native execution of the MIN/MAX folds against plain-C brute force:
     * 300 randomized rounds over adversarial value populations */
    {
        ARng r = a_rng_seed(g_seed, 0xB1E);
        static u64 pk[300], pv[300];
        u64 band = a_sql_band(g_t_avg);
        static const char* shapes[4] = {
            "SELECT MIN(v) WHERE v < 12345",
            "SELECT MAX(v) WHERE v < 12345",
            "SELECT MIN(v), MAX(v), SUM(v), COUNT(*), AVG(v) WHERE v < 12345",
            "SELECT MIN(v), MAX(v) WHERE v >= 0 AND v < 12345"
        };
        AJit* jit = a_jit_new();
        u64 bad = 0, checked = 0;
        for (u32 round = 0; round < 300; round++){
            for (u64 i = 0; i < 300; i++){
                pk[i] = band | i;
                u64 dice = a_rng_next(&r) % 5;
                pv[i] = dice == 0 ? 0 :
                        dice == 1 ? A_U64_MAX :
                        dice == 2 ? 12345 :
                        dice == 3 ? (i & 1) : a_rng_next(&r) % 100000;
            }
            const char* qt = shapes[round % 4];
            AQuery q; char err[96];
            if (a_qlang_parse(qt, &q, err, sizeof err) != 0) continue;
            AJitFn f2;
            if (a_jit_compile(jit, &q, AJIT_AUTO, &f2) != A_OK){
                a_qlang_free(&q);
                continue;
            }
            AQOut o; a_qout_init(&o);
            a_jit_call(&f2, pk, pv, 300, &o);
            /* plain-C brute force over the same arrays */
            Brute b; memset(&b, 0, sizeof b);
            for (u64 i = 0; i < 300; i++){
                if (q.where && !a_interp_eval((AExpr*)q.where,
                                              pk[i] - band, pv[i])) continue;
                u64 x = pv[i];
                b.cnt++; b.sum += x;
                if (b.cnt == 1){ b.min = x; b.max = x; }
                else {
                    if (x < b.min) b.min = x;
                    if (x > b.max) b.max = x;
                }
            }
            checked++;
            int ok = (o.nmatch == b.cnt);
            for (u8 a = 0; a < q.aggs_n; a++){
                u64 got = o.agg[a];
                u64 wantv;
                switch (q.aggs[a].kind){
                    case AGG_SUM:   wantv = b.sum; break;
                    case AGG_COUNT: wantv = b.cnt; break;
                    case AGG_MIN:   wantv = b.cnt ? b.min : 0; break;
                    case AGG_MAX:   wantv = b.cnt ? b.max : 0; break;
                    /* the kernel layer's frozen AQOut contract: AVG rides
                     * as its SUM with nmatch alongside (qlang.h); the
                     * division happens at publication (s1's SQL-side
                     * blocks prove that half). */
                    default:        wantv = b.sum; break;
                }
                if (got != wantv) ok = 0;
            }
            if (!ok){
                bad++;
                printf("  blend fold round %u (%s): nmatch %llu/%llu "
                       "aggs differ\n", round, qt,
                       (unsigned long long)o.nmatch,
                       (unsigned long long)b.cnt);
            }
            a_qlang_free(&q);
            if (bad > 3) break;
        }
        a_jit_free(jit);
        CK(bad == 0, "blend folds: %llu/%llu rounds wrong",
           (unsigned long long)bad, (unsigned long long)checked);
        CK(checked >= 295, "blend rounds compiled %llu",
           (unsigned long long)checked);
        printf("    blend folds: %llu randomized native rounds, 0 wrong\n",
               (unsigned long long)checked);
    }

    /* jit_vec: the VBLENDVPS sites — byte presence + JIT==C over
     * randomized inputs (deeper than test_vector's dim-64 pass:
     * dims {8,64,256} x ranks {1,2,4} + the 3 f16 metrics) */
    {
        AVecRabitQFn rq = NULL;
        CK(a_jit_vec_rabitq(64, 2, &rq) == A_OK && rq != NULL,
           "rabitq kernel emit");
        static const u8 RAB[] = {0xc4,0x43,0x05,0x4a,0xd1,0xb0};
        CK(mem_contains((const void*)(uintptr_t)rq, 2048, RAB, sizeof RAB),
           "rabitq kernel missing the audited blend encoding");
        AVecF16Fn f16 = NULL;
        CK(a_jit_vec_f16(64, 0, &f16) == A_OK && f16 != NULL,
           "f16 kernel emit");
        static const u8 F16[] = {0xc4,0xc3,0x5d,0x4a,0xde,0xd0};
        CK(mem_contains((const void*)(uintptr_t)f16, 2048, F16, sizeof F16),
           "f16 kernel missing the audited blend encoding");

        ARng rr = a_rng_seed(g_seed, 0x5EED);
        static u8 code[8 + 16 + 4*40];
        static f32 qv[256];
        static u16 h[256];
        u32 mism = 0, runs = 0;
        static const u32 dims[3] = { 8, 64, 256 };
        static const u32 ranks[3] = { 1, 2, 4 };
        for (int di = 0; di < 3; di++){
            u32 dim = dims[di];
            for (int ki = 0; ki < 3; ki++){
                u32 rank = ranks[ki];
                AVecRabitQFn fn = NULL;
                if (a_jit_vec_rabitq(dim, rank, &fn) != A_OK || !fn)
                    continue;
                for (int it = 0; it < 40; it++){
                    u32 cb = ((dim + 63) / 64) * 8;
                    for (u32 i = 0; i < 8 + 4*rank + rank*cb; i++)
                        code[i] = (u8)a_rng_next(&rr);
                    for (u32 w = 0; w < 2 + rank; w++){
                        u32 b2; memcpy(&b2, code + 4*w, 4);
                        b2 = (b2 & 0x807FFFFFu) | 0x3F000000u;
                        memcpy(code + 4*w, &b2, 4);
                    }
                    for (u32 i = 0; i < dim; i++)
                        qv[i] = (f32)(a_rng_unit(&rr) * 2.0 - 1.0);
                    f32 c = a_jit_vec_rabitq_c(code, qv, dim, rank);
                    f32 j = fn(code, qv, dim, rank);
                    u32 cb2, jb;
                    memcpy(&cb2, &c, 4); memcpy(&jb, &j, 4);
                    if (cb2 != jb) mism++;
                    runs++;
                }
            }
        }
        for (int m = 0; m < 3; m++){
            AVecF16Fn fn = NULL;
            if (a_jit_vec_f16(64, m, &fn) != A_OK || !fn) continue;
            for (int it = 0; it < 40; it++){
                for (u32 i = 0; i < 64; i++){
                    u16 v2 = (u16)a_rng_next(&rr);
                    if ((v2 & 0x7C00) == 0x7C00) v2 &= 0x03FF;
                    h[i] = v2;
                    qv[i] = (f32)(a_rng_unit(&rr) * 4.0 - 2.0);
                }
                f32 c = a_jit_vec_f16_c((const u8*)h, qv, 64, m);
                f32 j = fn((const u8*)h, qv, 64, m);
                u32 cb2, jb;
                memcpy(&cb2, &c, 4); memcpy(&jb, &j, 4);
                if (cb2 != jb) mism++;
                runs++;
            }
        }
        CK(mism == 0, "jit_vec blend kernels: %u/%u mismatches", mism, runs);
        CK(runs > 300, "jit_vec rounds %u", runs);
        printf("    jit_vec blends: %u bit-exact rounds vs the C refs\n",
               runs);
    }
    SEC("nq-36/41 blend encoding audit + native execution");
}

/* ===================== 3. nq-35 — x % 2^k =============================== */

static int s3_mod2k(void){
    AJit* jit = a_jit_new();
    ARng r = a_rng_seed(g_seed, 0x35);
    static u64 pk[512], pv[512];
    u64 band = a_sql_band(g_t_avg);
    for (u64 i = 0; i < 512; i++){
        pk[i] = band | i;
        pv[i] = a_rng_next(&r);
    }
    u64 bad = 0, tested = 0;
    static const int ks[9] = { 1, 2, 5, 16, 31, 32, 33, 48, 63 };
    for (u32 ki = 0; ki < 9; ki++){
        u64 d = 1ull << ks[ki];
        char qt[96];
        snprintf(qt, sizeof qt, "SELECT * WHERE v %% %llu == 3",
                 (unsigned long long)d);
        AQuery q; char err[96];
        if (a_qlang_parse(qt, &q, err, sizeof err) != 0) continue;
        AJitFn jf;
        if (a_jit_compile(jit, &q, AJIT_AUTO, &jf) != A_OK){
            a_qlang_free(&q);
            continue;
        }
        static u64 sk[512], sv[512];
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 512;
        a_jit_call(&jf, pk, pv, 512, &o);
        /* plain-C brute force */
        u64 want_n = 0;
        static u64 wk[512], wv[512];
        for (u64 i = 0; i < 512; i++)
            if ((pv[i] % d) == 3){ wk[want_n] = pk[i]; wv[want_n] = pv[i];
                                    want_n++; }
        tested++;
        int ok = (o.nmatch == want_n);
        for (u64 i = 0; ok && i < want_n && i < o.nmatch; i++)
            if (sk[i] != wk[i] || sv[i] != wv[i]) ok = 0;
        /* the interpreter as a second engine (bonus differential) */
        u64 interp_n = 0;
        for (u64 i = 0; i < 512; i++)
            if (a_interp_eval((AExpr*)q.where, pk[i] - band, pv[i]))
                interp_n++;
        if (interp_n != want_n) ok = 0;
        if (!ok){
            bad++;
            printf("  MOD 2^%d: jit=%llu interp=%llu brute=%llu\n",
                   ks[ki], (unsigned long long)o.nmatch,
                   (unsigned long long)interp_n,
                   (unsigned long long)want_n);
        }
        a_qlang_free(&q);
    }
    a_jit_free(jit);
    CK(bad == 0, "mod-2^k: %llu/%llu wrong", (unsigned long long)bad,
       (unsigned long long)tested);
    CK(tested == 9, "mod-2^k compiled %llu/9", (unsigned long long)tested);

    /* SQL surface: WHERE v % 4294967296 = 0, serial + parallel vs brute.
     * Values engineered to straddle the 2^32 boundary (the nq-35 repro
     * class): even rows are exact multiples of 2^32, odd rows carry a
     * low-32 residue of 5. */
    {
        static u64 mk[128], mv[128];
        for (u64 i = 0; i < 128; i++){
            mk[i] = i;
            mv[i] = (i << 32) | (i & 1 ? 5 : 0);
        }
        CK(db_put(g_db, g_t_like, mk, mv, 128) == 0, "seed mod table");
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where("SELECT * FROM t WHERE v % 4294967296 = 0", &st, &w)
           == 0, "parse mod sql");
        APlan* p = mk_scan_jit(g_t_like, w);
        u64 want_n = 0;
        static u64 wantv[128];
        for (u64 i = 0; i < 128; i++)
            if ((mv[i] % 4294967296ull) == 0) wantv[want_n++] = mv[i];
        CK(want_n == 64, "mod sql brute %llu (dataset broken)",
           (unsigned long long)want_n);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "mod sql serial rc");
        CK(sa.n == want_n, "mod sql serial rows %llu want %llu",
           (unsigned long long)sa.n, (unsigned long long)want_n);
        for (u64 i = 0; i < sa.n && i < want_n; i++)
            if (sa.v[i] != wantv[i]){
                CK(0, "mod sql serial row %llu", (unsigned long long)i);
                break;
            }
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "mod sql parallel rc");
        CK(ts_equal("mod sql serial vs parallel", &sa, &sb),
           "mod sql diverged");
        ts_free(&sa); ts_free(&sb);
        plan_free_borrowed(p, st);
    }
    printf("    mod 2^k: 9 exponents (incl. k=32..63) kernel==interp=="
           "brute; SQL surface serial==parallel==brute\n");
    SEC("nq-35 mod 2^k (k>=32 no longer compiles to identity)");
}

/* ===================== 4. nq-37 — the star-capture guard ================= */

/* hand-built v1 AExpr trees: the star+aggs kernel shape is reachable
 * only through the raw a_jit_compile API (the qlang front door is
 * either SELECT * or an aggregate list, never both — the kernel ABI
 * itself accepts any AQuery, which is exactly the catalog's repro). */
static AExpr* v1_num(u64 n){
    AExpr* e = (AExpr*)calloc(1, sizeof(AExpr));
    CKP(e, "oom v1");
    e->type = EX_NUM; e->num = n;
    return e;
}
static AExpr* v1_col(u8 c){
    AExpr* e = (AExpr*)calloc(1, sizeof(AExpr));
    CKP(e, "oom v1");
    e->type = EX_COL; e->col = c;
    return e;
}
static AExpr* v1_bin(u8 op, AExpr* l, AExpr* r){
    AExpr* e = (AExpr*)calloc(1, sizeof(AExpr));
    CKP(e, "oom v1");
    e->type = EX_BIN; e->op = op; e->l = l; e->r = r;
    return e;
}
static void v1_free(AExpr* e){
    if (!e) return;
    v1_free(e->l); v1_free(e->r); v1_free(e->mid);
    free(e);
}

static int s4_star_guard(void){
    AJit* jit = a_jit_new();

    /* (1) running-SUM-crosses-zero: +5/-5 alternating pairs. Pre-fix the
     * first jcc read the last fold's ZF and dropped every star row whose
     * add zeroed the accumulator (the odd rows here). Brute force: ALL
     * rows match; the star must hold every one.
     * (raw a_jit_compile API: no band folding — that is exec.c's SQL
     * lowering — so the arrays carry plain keys.) */
    {
        static u64 pk[64], pv[64], sk[64], sv[64];
        for (u64 i = 0; i < 64; i++){
            pk[i] = i;
            pv[i] = (i & 1) ? (u64)0 - 5 : 5;
        }
        AQuery q;
        memset(&q, 0, sizeof q);
        /* alpha-query-07: the compiled kernels refuse capped queries
         * (the interpreter owns them); these full-capture differentials
         * want the UNcapped compile — 0 is the hand-built "no cap". */
        q.star = 1; q.limit = 0;
        q.aggs[0].kind = AGG_SUM; q.aggs[0].col = COL_V; q.aggs_n = 1;
        q.where = v1_bin(OP_LT, v1_col(COL_K), v1_num(64));
        AJitFn jf;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK,
           "star+sum compile");
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 64;
        memset(sk, 0xEE, sizeof sk); memset(sv, 0xEE, sizeof sv);
        a_jit_call(&jf, pk, pv, 64, &o);
        CK(o.nmatch == 64, "star+sum nmatch %llu",
           (unsigned long long)o.nmatch);
        CK(o.agg[0] == 0, "star+sum SUM %llu (alternating +5/-5)",
           (unsigned long long)o.agg[0]);
        u64 held = 0;
        for (u64 i = 0; i < 64; i++)
            if (sk[i] == pk[i] && sv[i] == pv[i]) held++;
        CK(held == 64, "star rows held %llu/64 (the zero-crossing rows "
           "were dropped pre-fix)", (unsigned long long)held);
        v1_free((AExpr*)q.where);
    }

    /* (2) NULL star_k with live star_v: the guard must reject the
     * capture (pre-fix the stale first jcc fell through and the kernel
     * stored to [NULL + nmatch*8 - 8] — a near-NULL write). */
    {
        static u64 pk[8], pv[8], sv[8];
        for (u64 i = 0; i < 8; i++){ pk[i] = i; pv[i] = i + 1; }
        AQuery q;
        memset(&q, 0, sizeof q);
        q.star = 1; q.limit = 0;   /* alpha-query-07: 0 = uncapped */
        q.aggs[0].kind = AGG_SUM; q.aggs[0].col = COL_V; q.aggs_n = 1;
        q.where = v1_bin(OP_LT, v1_col(COL_K), v1_num(8));
        AJitFn jf;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK,
           "null-star compile");
        AQOut o; a_qout_init(&o);
        o.star_k = NULL;                 /* the trigger */
        o.star_v = sv; o.star_cap = 8;
        memset(sv, 0xEE, sizeof sv);
        a_jit_call(&jf, pk, pv, 8, &o);  /* pre-fix: SEGV here */
        CK(o.nmatch == 8, "null-star nmatch");
        int dirty = 0;
        for (u64 i = 0; i < 8; i++)
            if (sv[i] != 0xEEEEEEEEEEEEEEEEull) dirty = 1;
        CK(!dirty, "null-star_k: star_v must stay untouched");
        v1_free((AExpr*)q.where);
    }
    a_jit_free(jit);
    SEC("nq-37 star-capture flag guard");
}

/* ===================== 5. nq-38 — vector-stack PEAK ====================== */

static int s5_vstack_peak(void){
    /* right-deep vectorizable predicates: 12 nested ADDs, peak stack ~13.
     * With the wide agg set the accumulators sit at ymm8..12 — pre-fix the
     * fullvec kernel compiled (the old FINAL-depth check passed) and the
     * expression clobbered them; v_alloc now rejects at the cap and the
     * compiler falls through to a correct kernel.
     * (raw a_jit_compile API: plain keys, no band folding) */
    static u64 pk[256], pv[256];
    ARng r = a_rng_seed(g_seed, 0x38);
    for (u64 i = 0; i < 256; i++){
        pk[i] = i % 97;
        pv[i] = a_rng_next(&r) % 4096;
    }
    pv[0] = 2; pv[1] = 2;                 /* known hits for shape 2 */
    /* the two deep shapes, hand-built through the raw API (identical to
     * the qlang trees): shape 0 = k<1000 AND 12-term right-deep k-sum==0
     * over the wide 5-agg set; shape 1 = k<1000 AND 12-term right-deep
     * v-sum==24. */
    for (int qi = 0; qi < 2; qi++){
        AQuery q;
        memset(&q, 0, sizeof q);
        AExpr* deep = v1_col(qi == 0 ? COL_K : COL_V);
        for (int d = 0; d < 11; d++)
            deep = v1_bin(OP_ADD, v1_col(qi == 0 ? COL_K : COL_V), deep);
        AExpr* eq = v1_bin(OP_EQ, deep, v1_num(qi == 0 ? 0 : 24));
        AExpr* lt = v1_bin(OP_LT, v1_col(COL_K), v1_num(1000));
        q.where = v1_bin(OP_AND, lt, eq);
        if (qi == 0){
            static const u8 kinds[5] = { AGG_SUM, AGG_COUNT, AGG_MIN,
                                         AGG_MAX, AGG_AVG };
            for (u8 a = 0; a < 5; a++){
                q.aggs[a].kind = kinds[a]; q.aggs[a].col = COL_V;
            }
            q.aggs_n = 5;
        } else {
            q.aggs[0].kind = AGG_SUM; q.aggs[0].col = COL_V; q.aggs_n = 1;
        }
        Brute want; memset(&want, 0, sizeof want);
        for (u64 i = 0; i < 256; i++){
            u64 k = pk[i], v = pv[i];
            int hit = (qi == 0) ? (13 * k == 0) : (12 * v == 24);
            if (!hit) continue;
            want.cnt++; want.sum += v;
            if (want.cnt == 1){ want.min = v; want.max = v; }
            else {
                if (v < want.min) want.min = v;
                if (v > want.max) want.max = v;
            }
        }
        CK(want.cnt > 0, "deep %d: no hits (test broken)", qi);

        /* net-query-38's contract: "exhausting the pool fails compile and
         * the caller falls back to the interpreter — never a wrong
         * answer". The 12-deep right-nest needs 11 simultaneously-live
         * columns (more than even the scalar 6-reg pool), so the expected
         * post-fix outcome is a REJECT + interpreted fallback (pre-fix
         * the fullvec kernel accepted it — the stale final-depth check —
         * and the clobbered accumulators produced wrong MIN/MAX/AVG). If
         * a kernel IS accepted (a future deep-capable emitter), its
         * answers must match the brute force. */
        AJit* jit = a_jit_new();
        AJitFn jf;
        AQOut o; a_qout_init(&o);
        int compiled = (a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK);
        if (compiled){
            a_jit_call(&jf, pk, pv, 256, &o);
        } else {
            a_interp_run(&q, pk, pv, 256, &o, NULL, NULL);
        }
        CK(o.nmatch == want.cnt, "deep %d: %s nmatch %llu want %llu",
           qi, compiled ? "kernel" : "interp",
           (unsigned long long)o.nmatch, (unsigned long long)want.cnt);
        for (u8 a = 0; a < q.aggs_n; a++){
            u64 got = o.agg[a];
            u64 wantv;
            switch (q.aggs[a].kind){
                case AGG_SUM:   wantv = want.sum; break;
                case AGG_COUNT: wantv = want.cnt; break;
                case AGG_MIN:   wantv = want.cnt ? want.min : 0; break;
                case AGG_MAX:   wantv = want.cnt ? want.max : 0; break;
                /* the kernel layer's frozen AQOut contract: AVG rides as
                 * its SUM (qlang.h); division happens at publication */
                default:        wantv = want.sum; break;
            }
            CK(got == wantv, "deep %d agg %u: %s %llu want %llu",
               qi, a, compiled ? "kernel" : "interp",
               (unsigned long long)got, (unsigned long long)wantv);
        }
        if (!compiled)
            printf("    deep %d: rejected by all kernels -> interpreted "
                   "fallback (the documented contract)\n", qi);
        a_jit_free(jit);
        v1_free((AExpr*)q.where);
    }

    /* the over-rejection companion: the SAME wide agg set with a shallow
     * predicate (peak 2) must still compile fullvec on AVX2 and answer
     * correctly — the cap may never bite a legal expression. */
    {
        AQuery q;
        memset(&q, 0, sizeof q);
        static const u8 kinds[5] = { AGG_SUM, AGG_COUNT, AGG_MIN,
                                     AGG_MAX, AGG_AVG };
        for (u8 a = 0; a < 5; a++){ q.aggs[a].kind = kinds[a];
                                     q.aggs[a].col = COL_V; }
        q.aggs_n = 5;
        q.where = v1_bin(OP_AND, v1_bin(OP_LT, v1_col(COL_K), v1_num(1000)),
                          v1_bin(OP_EQ, v1_bin(OP_ADD, v1_col(COL_V),
                                               v1_col(COL_V)), v1_num(4)));
        Brute want; memset(&want, 0, sizeof want);
        for (u64 i = 0; i < 256; i++){
            if (!(pk[i] < 1000) || !(pv[i] + pv[i] == 4)) continue;
            u64 x = pv[i];
            want.cnt++; want.sum += x;
            if (want.cnt == 1){ want.min = x; want.max = x; }
            else {
                if (x < want.min) want.min = x;
                if (x > want.max) want.max = x;
            }
        }
        CK(want.cnt > 0, "shallow: no hits (test broken)");
        AJit* jit = a_jit_new();
        AJitFn jf;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK,
           "shallow wide-agg query must compile");
        if (a_jit_has_avx2())
            CK(jf.emitted == AJIT_SIMD, "shallow query not fullvec (%d)",
               (int)jf.emitted);
        AQOut o; a_qout_init(&o);
        a_jit_call(&jf, pk, pv, 256, &o);
        CK(o.nmatch == want.cnt, "shallow: nmatch %llu want %llu",
           (unsigned long long)o.nmatch, (unsigned long long)want.cnt);
        CK(o.agg[0] == want.sum && o.agg[1] == want.cnt &&
           o.agg[2] == want.min && o.agg[3] == want.max &&
           o.agg[4] == want.sum, "shallow: aggs (%llu,%llu,%llu,%llu,%llu)",
           (unsigned long long)o.agg[0], (unsigned long long)o.agg[1],
           (unsigned long long)o.agg[2], (unsigned long long)o.agg[3],
           (unsigned long long)o.agg[4]);
        a_jit_free(jit);
        v1_free((AExpr*)q.where);
    }
    SEC("nq-38 vector-stack peak cap (deep predicates fall back, correct)");
    SEC("nq-38 vector-stack peak cap (deep predicates fall back, correct)");
}

/* ===================== 6. nq-39 — unary-minus pool ======================= */

static int s6_neg_pool(void){
    /* expanded-JIT kernels over -x shapes vs plain-C brute force. The
     * pre-fix double sx_free underflowed the register pool mid-tree, so
     * SIBLING conjuncts after the negation mis-evaluated — every shape
     * below carries siblings. */
    static u64 pk[300], pv[300];
    u64 band = a_sql_band(g_t_avg);
    ARng r = a_rng_seed(g_seed, 0x39);
    for (u64 i = 0; i < 300; i++){
        pk[i] = band | (i % 211);
        pv[i] = a_rng_next(&r) % 5000;
    }
    pv[5] = 5; pv[17] = 8;               /* known hits */
    const char* sqls[4] = {
        "SELECT * FROM t WHERE -v = -5 AND k < 200 AND v % 9 = 2",
        "SELECT * FROM t WHERE -k = -7 AND v > 100",
        "SELECT * FROM t WHERE -v % 7 = 1 AND v < 4000",
        "SELECT * FROM t WHERE -(v + 1) = -9 AND k % 5 = 1"
    };
    AJit* jit = a_jit_new();
    for (int si = 0; si < 4; si++){
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where(sqls[si], &st, &w) == 0, "parse neg %d", si);
        AJitFn jf;
        CK(a_jit_compile_sql(jit, w, band, NULL, NULL, AJIT_AUTO, &jf)
           == A_OK, "neg shape %d: compile", si);
        static u64 sk[300], sv[300];
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 300;
        a_jit_call(&jf, pk, pv, 300, &o);
        /* plain-C brute force, ref_eval semantics but written inline */
        u64 want_n = 0;
        static u64 wv[300];
        for (u64 i = 0; i < 300; i++){
            u64 k = pk[i] - band, v = pv[i];
            int hit = 0;
            switch (si){
                case 0: hit = ((u64)0 - v == (u64)0 - 5) && k < 200 &&
                               (v % 9) == 2; break;
                case 1: hit = ((u64)0 - k == (u64)0 - 7) && v > 100; break;
                case 2: hit = (((u64)0 - v) % 7) == 1 && v < 4000; break;
                default: hit = ((u64)0 - (v + 1) == (u64)0 - 9) &&
                               (k % 5) == 1; break;
            }
            if (hit) wv[want_n++] = v;
        }
        CK(o.nmatch == want_n, "neg %d: jit=%llu brute=%llu", si,
           (unsigned long long)o.nmatch, (unsigned long long)want_n);
        u64 bad = 0;
        for (u64 i = 0; i < want_n && i < o.nmatch; i++)
            if (sv[i] != wv[i]) bad++;
        CK(bad == 0, "neg %d: %llu wrong rows", si, (unsigned long long)bad);
        a_sql_free(st);
    }
    a_jit_free(jit);
    SEC("nq-39 unary-minus register pool (no double sx_free)");
}

/* ===================== 7. nq-40 — 32-byte LIKE masks ===================== */

/* the harness's vfetch resolver (mirrors the product/test contract:
 * bit-63 locators resolve through the vpage pool; inline cells are their
 * own 8 bytes) */
static u8 g_qc_vbuf[160];
static APool* g_qc_vpool;

static void qc_vfetch(void* ctx, u64 cell, AJitV* out){
    (void)ctx;
    memset(g_qc_vbuf, 0, sizeof g_qc_vbuf);
    out->trunc = 0;
    if (!(cell >> 63)){
        memcpy(g_qc_vbuf, &cell, 8);
        out->p = (u64)(uintptr_t)g_qc_vbuf;
        out->len = out->total = 8;
        return;
    }
    u64 blk = cell & 0xFFFFFFFFFFull;
    u32 slot = (u32)((cell >> 40) & 0xFFFF);
    u32 vl = 0;
    if (a_vpage_get(g_qc_vpool, blk, (u16)slot, g_qc_vbuf, 128, &vl) == A_OK){
        out->p = (u64)(uintptr_t)g_qc_vbuf;
        out->len = out->total = vl;
        memset(g_qc_vbuf + vl, 0, sizeof g_qc_vbuf - vl);
        return;
    }
    out->trunc = 1;
    out->len = 0;
    out->p = 0;
}

static int s7_like32(void){
    /* ---- raw mode: the length guards (an 8-byte value never matches a
     * 32-byte segment) and the 33-byte compile reject ---- */
    static u64 pk[200], pv[200];
    u64 band = a_sql_band(g_t_avg);
    ARng r = a_rng_seed(g_seed, 0x40);
    for (u64 i = 0; i < 200; i++){
        pk[i] = band | i;
        pv[i] = a_rng_next(&r);
    }
    pv[0] = 0x636261;                    /* 'abc' in LE bytes: a known hit */
    char p32[33];  memset(p32, 'A', 32);  p32[32] = 0;
    char pm34[80];
    snprintf(pm34, sizeof pm34, "B%%%s%%C", p32);
    char p33[34];  memset(p33, 'A', 33);  p33[33] = 0;

    struct { const char* pat; int compiles; } shapes[4] = {
        { p32,   1 },   /* exact-32: lmask=0xFFFFFFFF — matched ALL pre-fix */
        { pm34,  1 },   /* 32-byte middle segment (split-path flush) */
        { p33,   0 },   /* 33 bytes: like_compile rejects */
        { "abc", 1 },
    };
    AJit* jit = a_jit_new();
    for (int si = 0; si < 4; si++){
        ASqlExpr* w = sx_bin(SOP_LIKE, sx_tag("v"), sx_str(shapes[si].pat));
        AJitFn jf;
        int rc = a_jit_compile_sql(jit, w, band, NULL, NULL, AJIT_AUTO, &jf);
        if (!shapes[si].compiles){
            CK(rc != A_OK, "33-byte pattern compiled (must reject)");
            free(w->r->str); free(w->r); free(w->l); free(w);
            continue;
        }
        CK(rc == A_OK, "like '%s': compile rc=%d", shapes[si].pat, rc);
        static u64 sk[200], sv[200];
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 200;
        a_jit_call(&jf, pk, pv, 200, &o);
        /* brute force: the value is its 8 LE bytes (harness matcher) */
        u64 want_n = 0;
        for (u64 i = 0; i < 200; i++){
            u8 vb[8];
            for (u32 q2 = 0; q2 < 8; q2++) vb[q2] = (u8)(pv[i] >> (8*q2));
            if (qc_match(vb, 8, shapes[si].pat,
                         (u32)strlen(shapes[si].pat), 0)) want_n++;
        }
        CK(o.nmatch == want_n, "like '%s': jit=%llu brute=%llu%s",
           shapes[si].pat, (unsigned long long)o.nmatch,
           (unsigned long long)want_n,
           want_n == 0 ? " (an 8-byte value never matches 32+ bytes)" : "");
        free(w->r->str); free(w->r); free(w->l); free(w);
    }
    a_jit_free(jit);

    /* ---- the vfetch channel: values >= 32 bytes, where the lmask
     * actually executes. This is the real nq-40 catch: pre-fix, the
     * 32-byte segment's compare did `and eax,0 / cmp eax,0` and matched
     * EVERY candidate, so all len>=32 rows hit. Post-fix only the
     * genuinely prefix-equal rows match. ---- */
    {
        AEnv* env = a_env_sim_new(g_seed, 0x2A2C);
        CK(env != NULL, "vfetch env");
        AFile* f = (AFile*)calloc(1, sizeof(AFile));
        CK(f != NULL, "vfetch file");
        CK(env->file_open(env, f, "/vpage-qc40", 512) == A_OK,
           "vfetch file open");
        APool* pool = a_pool_new(env, f, 256);
        CK(pool != NULL, "vfetch pool");
        g_qc_vpool = pool;
        u64 blk;
        APage* pg = a_pool_alloc(pool, &blk);
        CK(pg != NULL, "vfetch page");
        a_pool_unpin(pool, pg);
        CK(a_vpage_init(pool, blk) == A_OK, "vfetch vpage init");

        /* the corpus (all strings over 'A'/'B' plus anchors, so the
         * planted segments are exact):
         *   rows 0..4  : PAT32 + 4 junk bytes     (len 36, HEAD hits)
         *   rows 5..9  : 'Q' + 'X' + PAT32 + 'X' + 'Q'  (MIDDLE hits)
         *   rows 10..39: 'Q' + junk + 'Q'         (len 36, no hits)
         *   rows 40..44: PAT32 exactly             (len 32, HEAD+EXACT hits)
         *   rows 45..49: junk A/B                  (len 32, EXACT misses)
         *   rows 50..57: inline 8-byte "abcdefgh" cells
         */
        static const char PAT32[33] = "ABABABABABABABABABABABABABABABAB";
        static u64 cells[70];
        static char ref[70][64];
        static u32 reflen[70];
        int n = 0;
        u64 blk_cur = blk;
        ARng rr = a_rng_seed(g_seed, 0x3E40);
        for (int i = 0; i < 58; i++){
            u32 len;
            if (i < 5){       /* HEAD hits: PAT32 + 4 junk (len 36) */
                len = 36; memcpy(ref[i], PAT32, 32);
                for (int j = 32; j < 36; j++)
                    ref[i][j] = "AB"[(int)(a_rng_next(&rr) & 1)];
            } else if (i < 10){   /* MIDDLE hits: Q X PAT32 X Q (len 36) */
                len = 36; ref[i][0] = 'Q'; ref[i][1] = 'X';
                memcpy(ref[i] + 2, PAT32, 32);
                ref[i][34] = 'X'; ref[i][35] = 'Q';
            } else if (i < 40){   /* anchored junk: Q junk Q (len 36) */
                len = 36; ref[i][0] = 'Q';
                for (int j = 1; j < 35; j++)
                    ref[i][j] = "AB"[(int)(a_rng_next(&rr) & 1)];
                ref[i][35] = 'Q';
            } else if (i < 50){   /* len 32: 40..44 == PAT32, 45..49 junk */
                len = 32;
                if (i < 45) memcpy(ref[i], PAT32, 32);
                else for (int j = 0; j < 32; j++)
                    ref[i][j] = "AB"[(int)(a_rng_next(&rr) & 1)];
            } else {              /* inline 8-byte "abcdefgh" cells */
                u64 c = 0x6162636465666768ull;
                memcpy(ref[i], &c, 8);
                cells[n] = c;
                reflen[n] = 8;
                n++;
                continue;
            }
            u16 slot;
            int rc2 = a_vpage_put(pool, blk_cur, ref[i], len, &slot);
            if (rc2 < 0){
                u64 nb;
                APage* npg = a_pool_alloc(pool, &nb);
                CK(npg != NULL, "vfetch page %d", i);
                a_pool_unpin(pool, npg);
                CK(a_vpage_init(pool, nb) == A_OK, "vfetch init %d", i);
                blk_cur = nb;
                rc2 = a_vpage_put(pool, blk_cur, ref[i], len, &slot);
            }
            CK(rc2 >= 0, "vfetch put %d", i);
            cells[n] = 0x8000000000000000ull | ((u64)(u16)slot << 40) | blk_cur;
            reflen[n] = len;
            n++;
        }

        char phead[40], pmid[80];
        snprintf(phead, sizeof phead, "%.32s%%", PAT32);
        snprintf(pmid, sizeof pmid, "Q%%%.32s%%Q", PAT32);
        const char* vpats[3] = { phead, PAT32, pmid };
        const char* vdesc[3] = { "32-byte head + %", "exact 32 bytes",
                                "Q%<32 bytes>%Q" };
        AJit* jit2 = a_jit_new();
        for (int pi = 0; pi < 3; pi++){
            ASqlExpr* w = sx_bin(SOP_LIKE, sx_tag("v"), sx_str(vpats[pi]));
            AJitFn jf;
            CK(a_jit_compile_sql(jit2, w, 0, pool, qc_vfetch, AJIT_AUTO, &jf)
               == A_OK, "vfetch compile %s", vdesc[pi]);
            static u64 sk[70], sv[70];
            AQOut o; a_qout_init(&o);
            o.star_k = sk; o.star_v = sv; o.star_cap = 70;
            a_jit_call(&jf, cells, cells, (u64)n, &o);
            u64 want_n = 0;
            for (int i = 0; i < n; i++)
                if (qc_match((const u8*)ref[i], reflen[i], vpats[pi],
                             (u32)strlen(vpats[pi]), 0)) want_n++;
            CK(o.nmatch == want_n,
               "vfetch like '%s': jit=%llu brute=%llu (pre-fix the 32-byte "
               "segment matched every candidate)", vdesc[pi],
               (unsigned long long)o.nmatch, (unsigned long long)want_n);
            free(w->r->str); free(w->r); free(w->l); free(w);
        }
        a_jit_free(jit2);
        /* NOTE: pool/env leak into the test process (bounded, exits with
         * the battery) — the vpage corpus is intentionally left live
         * because the kernels resolve through it at call time. */
    }
    SEC("nq-40 32-byte LIKE masks (1u<<32 UB fixed)");
}

/* ===================== 8. nq-31 — IN-list membership ===================== */

static u64 pack_le(const char* s){
    u64 x = 0;
    for (u32 i = 0; s[i]; i++) x |= (u64)(u8)s[i] << (8 * i);
    return x;
}

static int s8_inlist(void){
    /* packed-string table: 'a','bb','ccc','dd','e', zeros, junk */
    static u64 k[300], v[300];
    static const char* words[5] = { "a", "bb", "ccc", "dd", "e" };
    ARng r = a_rng_seed(g_seed, 0x31);
    for (u64 i = 0; i < 300; i++){
        k[i] = i;
        if (i < 5)       v[i] = pack_le(words[i]);
        else if (i < 10) v[i] = 7;         /* numeric membership zone */
        else             v[i] = a_rng_next(&r) % 4096;
    }
    CK(db_put(g_db, g_t_str, k, v, 300) == 0, "seed str table");

    /* (1) parse shape: the string list rides SOP_IN with the packed
     * values as decimal text (the harness computes the packs itself) */
    {
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where("SELECT * FROM t WHERE v IN ('a','bb','ccc')",
                       &st, &w) == 0, "parse in-strings");
        CK(w && w->kind == SX_BINOP && w->op == SOP_IN,
           "string IN must ride SOP_IN (got kind %d op %d)",
           w ? (int)w->kind : -1, w ? (int)w->op : -1);
        u64 wantv[3] = { pack_le("a"), pack_le("bb"), pack_le("ccc") };
        for (u32 i = 0; i < 3; i++){
            CK(w->list[i].name != NULL, "IN slot %u empty", i);
            u64 got = strtoull(w->list[i].name, NULL, 10);
            CK(got == wantv[i], "IN slot %u: %llu want pack %llu",
               i, (unsigned long long)got, (unsigned long long)wantv[i]);
        }
        CK(w->list[3].name == NULL, "IN slot 3 must be empty");
        a_sql_free(st);
    }
    /* (2) end-to-end membership, serial + parallel + NOT IN, vs the
     * harness brute force */
    {
        const char* sqls[4] = {
            "SELECT * FROM t WHERE v IN ('a','bb','ccc')",
            "SELECT * FROM t WHERE v IN ('a','bb','ccc','dd','e')",
            "SELECT * FROM t WHERE v NOT IN ('a','bb','ccc')",
            "SELECT * FROM t WHERE v IN (7, 'a', 43981)"
        };
        for (int si = 0; si < 4; si++){
            ASqlStmt* st = NULL; ASqlExpr* w = NULL;
            CK(parse_where(sqls[si], &st, &w) == 0, "parse %s", sqls[si]);
            APlan* p = mk_scan_jit(g_t_str, w);
            u64 set[8]; u32 ns = 0;
            if (si == 3){
                /* the mixed list's EXACT membership: 7, pack('a'), 43981 */
                set[ns++] = 7;
                set[ns++] = pack_le("a");
                set[ns++] = 43981;
            } else {
                set[ns++] = pack_le("a");
                set[ns++] = pack_le("bb");
                set[ns++] = pack_le("ccc");
                if (si == 1){ set[ns++] = pack_le("dd");
                              set[ns++] = pack_le("e"); }
            }
            int negate = (strstr(sqls[si], "NOT IN") != NULL);
            u64 want_n = 0;
            static u64 wk[300];
            for (u64 i = 0; i < 300; i++){
                int in = 0;
                for (u32 q2 = 0; q2 < ns; q2++) if (v[i] == set[q2]) in = 1;
                if (negate) in = !in;
                if (in) wk[want_n++] = k[i];
            }
            CK(want_n > 0, "in %s: brute set empty (test broken)", sqls[si]);
            TS sa, sb;
            CK(run_serial(g_db, p, &sa) == A_OK, "in serial rc %s", sqls[si]);
            CK(sa.n == want_n, "in %s: serial %llu want %llu", sqls[si],
               (unsigned long long)sa.n, (unsigned long long)want_n);
            for (u64 i = 0; i < sa.n && i < want_n; i++)
                if (sa.k[i] != wk[i]){
                    CK(0, "in %s: serial row %llu key %llu want %llu",
                       sqls[si], (unsigned long long)i,
                       (unsigned long long)sa.k[i], (unsigned long long)wk[i]);
                    break;
                }
            CK(run_parallel(g_par, g_db, p, &sb) == A_OK,
               "in parallel rc %s", sqls[si]);
            CK(ts_equal("in serial vs parallel", &sa, &sb),
               "in %s diverged", sqls[si]);
            ts_free(&sa); ts_free(&sb);
            plan_free_borrowed(p, st);
        }
    }
    /* (3) the 16-element boundary (parser cap) */
    {
        char sql[256];
        strcpy(sql, "SELECT * FROM t WHERE v IN ('a'");
        for (int i = 1; i < 16; i++) strcat(sql, ",'b'");
        strcat(sql, ")");
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where(sql, &st, &w) == 0, "parse in16");
        CK(w && w->op == SOP_IN && w->list[0].name != NULL &&
           w->list[15].name != NULL,
           "in16 shape (list[0] and list[15] populated)");
        APlan* p = mk_scan_jit(g_t_str, w);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "in16 serial rc");
        u64 want_n = 0;
        for (u64 i = 0; i < 300; i++)
            if (v[i] == pack_le("a") || v[i] == pack_le("b")) want_n++;
        CK(want_n > 0, "in16 brute empty");
        CK(sa.n == want_n, "in16 rows %llu want %llu",
           (unsigned long long)sa.n, (unsigned long long)want_n);
        ts_free(&sa);
        plan_free_borrowed(p, st);
    }
    /* (4) the non-foldable chain: k IN (1, $2, 3) must keep ALL THREE
     * terms now (pre-fix it collapsed to k = $2); parse succeeds (the
     * golden-set behavior), planning stays the honest reject */
    {
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where("SELECT * FROM t WHERE k IN (1, $2, 3)", &st, &w)
           == 0, "parse in-param (golden shape must parse)");
        u32 leaves = 0;
        int shape_ok = 1;
        for (const ASqlExpr* e = w; e; ){
            if (e->kind == SX_BINOP && e->op == SOP_OR){
                if (!e->r || e->r->kind != SX_BINOP ||
                    e->r->op != SOP_EQ){ shape_ok = 0; break; }
                leaves++;
                e = e->l;
            } else {
                if (e->kind != SX_BINOP || e->op != SOP_EQ){
                    shape_ok = 0; break;
                }
                leaves++;
                break;
            }
        }
        CK(shape_ok, "chain term shape");
        CK(leaves == 3, "k IN (1,$2,3): %u terms (the collapse kept 1)",
           leaves);
        a_sql_free(st);
    }
    /* (5) long-string element: parse OK (chain route), the value domain
     * cannot fold it — the honest plan reject, same observable as
     * v = 'ninechars...' */
    {
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where("SELECT * FROM t WHERE v IN ('ninechars')",
                       &st, &w) == 0, "parse in-longstr");
        CK(w != NULL, "long-string IN parses (chain route)");
        a_sql_free(st);
    }
    printf("    in-list: 5 parse shapes + 4 end-to-end memberships "
           "(serial==parallel==brute)\n");
    SEC("nq-31 IN-list membership (no collapse; strings fold to LE bytes)");
}

/* ===================== 9. nq-44 — parallel LIKE =========================== */

static int s9_parallel_like(void){
    /* byte0='x' always; some rows byte1='%' (escaped-LIKE hits), some
     * byte7='y' (suffix hits), planted + randomized middles */
    static u64 k[400], v[400];
    ARng r = a_rng_seed(g_seed, 0x44);
    for (u64 i = 0; i < 400; i++){
        k[i] = i;
        u64 x = (u64)'x';
        if (i % 3 == 0) x |= (u64)'%' << 8;      /* x%...... rows */
        if (i % 4 == 0) x |= (u64)'y' << 56;    /* ......-y rows */
        if (i % 29)
            x |= ((u64)(a_rng_next(&r) % 26 + 'a')) << 16;
        v[i] = x;
    }
    CK(db_put(g_db, g_t_like, k, v, 400) == 0, "seed like table");

    /* shapes 0-3 compile into the pre-filter kernel (raw-mode LIKE);
     * shape 4 (39-byte segment) and shape 5 (ESCAPE) are compile
     * REJECTS — the workers run pev, the clone path that used to omit
     * SOP_LIKE and answer zero rows. The escaped shape spans all 8
     * value bytes (x, literal %, SIX wildcards — the escaped % consumes
     * two pattern bytes for one value byte) so its true match set is
     * the full x%-prefixed population: pre-fix pev answered 0 rows for
     * it — the catalog's divergence. */
    const char* sqls[6] = {
        "SELECT * FROM t WHERE v LIKE 'x%'",
        "SELECT * FROM t WHERE v LIKE '%y'",
        "SELECT * FROM t WHERE v LIKE 'x%y'",
        "SELECT * FROM t WHERE v LIKE 'x_a%'",
        "SELECT * FROM t WHERE v LIKE 'x%qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq%y'",
        "SELECT * FROM t WHERE v LIKE 'x\\%______' ESCAPE '\\'"
    };
    for (int si = 0; si < 6; si++){
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        CK(parse_where(sqls[si], &st, &w) == 0, "parse like %d", si);
        APlan* p = mk_scan_jit(g_t_like, w);
        /* brute force: extract pattern(s) + escape from the raw tree */
        const char* pats[2] = { NULL, NULL };
        char esc = 0;
        {
            const ASqlExpr* e = w;
            if (e && e->kind == SX_BINOP && e->op == SOP_AND){
                if (e->l && e->l->r) pats[0] = e->l->r->str;
                if (e->r && e->r->r) pats[1] = e->r->r->str;
            } else if (e && e->kind == SX_BINOP && e->op == SOP_LIKE){
                pats[0] = e->r->str;
                if (e->list[0].name && e->list[0].name[0])
                    esc = e->list[0].name[0];
            }
        }
        u64 want_n = 0;
        for (u64 i = 0; i < 400; i++){
            u8 vb[8];
            for (u32 q2 = 0; q2 < 8; q2++) vb[q2] = (u8)(v[i] >> (8*q2));
            int m = 1;
            for (int pi = 0; pi < 2; pi++)
                if (pats[pi])
                    m = m && qc_match(vb, 8, pats[pi],
                                      (u32)strlen(pats[pi]), esc);
            if (m) want_n++;
        }
        /* both orders: serial->parallel and parallel->serial */
        for (int order = 0; order < 2; order++){
            TS a, b;
            if (order == 0){
                CK(run_serial(g_db, p, &a) == A_OK, "like serial rc %d", si);
                CK(run_parallel(g_par, g_db, p, &b) == A_OK,
                   "like parallel rc %d", si);
            } else {
                CK(run_parallel(g_par, g_db, p, &b) == A_OK,
                   "like parallel rc2 %d", si);
                CK(run_serial(g_db, p, &a) == A_OK, "like serial rc2 %d", si);
            }
            CK(a.n == want_n, "like %d order %d: serial %llu brute %llu",
               si, order, (unsigned long long)a.n,
               (unsigned long long)want_n);
            CK(ts_equal("like serial vs parallel", &a, &b),
               "like %d order %d diverged (%s)", si, order, sqls[si]);
            ts_free(&a); ts_free(&b);
        }
        plan_free_borrowed(p, st);
    }
    printf("    parallel LIKE: 6 patterns x 2 orders, serial==parallel=="
           "brute (incl. the pev-forced escape + 39-byte-segment shapes)\n");
    SEC("nq-44 parallel LIKE (pev carries SOP_LIKE)");
}

/* ===================== 10. nq-45 — serial vs parallel, xjit shapes ======== */

static int s10_xjit_shapes(void){
    /* the shape family exec.c's disabled door names (non-pow2 %, OR,
     * LIKE %..%, IN, CASE): serial (interpreted ev) vs parallel (compiled
     * pre-filter through the expanded kernel) must answer identically on
     * this box. This is the live gate behind the wave's 45 deferral (the
     * two-door flip is a product decision; bit-equality is not). */
    const char* sqls[7] = {
        "SELECT * FROM t WHERE v % 1000003 = 5",
        "SELECT * FROM t WHERE (v % 999983 = 1) OR (v % 998244353 = 2)",
        "SELECT * FROM t WHERE v LIKE 'x%y'",
        "SELECT * FROM t WHERE v IN ('x')",
        "SELECT * FROM t WHERE (v + 3) % 998749 = 1 AND v < 100000",
        "SELECT * FROM t WHERE CASE WHEN v < 100 THEN 1 WHEN v > 900000 "
            "THEN 2 ELSE 0 END = 1",
        "SELECT * FROM t WHERE v % 4294967296 = 0"
    };
    for (int si = 0; si < 7; si++){
        ASqlStmt* st = NULL; ASqlExpr* w = NULL;
        if (parse_where(sqls[si], &st, &w) != 0){
            printf("  (skip %d: parse)\n", si);
            continue;
        }
        APlan* p = mk_scan_jit(g_t_like, w);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "45 serial rc %d", si);
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "45 parallel rc %d", si);
        CK(ts_equal("45 serial vs parallel", &sa, &sb),
           "45 shape %d diverged (%s)", si, sqls[si]);
        ts_free(&sa); ts_free(&sb);
        plan_free_borrowed(p, st);
    }
    printf("    xjit shapes: 7 queries, serial==parallel bit-for-bit\n");
    SEC("nq-45 serial==parallel over the expanded-JIT shape family");
}

/* ============ 11. nq-42 — join-tag aggregates on hand-built plans =========
 * The probe this wave proved the PLANNER never emits join tags into
 * P_AGG/P_AGG_HASH (the post-chain Res carries "k"/"v"; a_plan_build
 * answers sum(t.k) = 6 over the catalog repro, and refuses sum(t.v)
 * over an INNER join outright), so the battery's planned-path goldens
 * already pin the planner correct. What remains is the frozen a_exec_run
 * channel: hand-built plans in the planner's payload encoding (this
 * file's discipline) may carry the four-way vocabulary, and the old
 * col[0]=='k' sniff mis-aggregated and mis-grouped them. The header's
 * own carry law (plan.c:124-129) governs: composite = (outer key,
 * INNER/LEFT inner value) — SEMI/ANTI pass the outer row through —
 * and non-carried references are REJECTED, not mis-evaluated. */

static u64 g_t_jt   = 7;     /* join outer side */
static u64 g_t_ji   = 8;     /* join inner side */
static u64 g_t_fus  = 9;     /* fusion source A */
static u64 g_t_fus2 = 10;    /* fusion source B */
static u64 g_t_ovf  = 11;    /* Q2 overflow rows */
static u64 g_t_ovf2 = 12;    /* Q2 non-overflow control */

static APlan* mk_join(int hash, int jk, ASqlExpr* cond,
                      APlan* outer, APlan* inner){
    APlan* p = pl_new(hash ? P_JOIN_HASH : P_JOIN_NL);
    p->table_id = (u64)jk;
    p->cond = cond;
    p->kids[0] = outer;
    p->kids[1] = inner;
    return p;
}

static ASqlExpr* sx_join_cond(void){
    return sx_bin(SOP_EQ, sx_tag("0k"), sx_tag("1k"));
}

/* P_AGG_HASH builder: fn over `arg`, grouped on ng group exprs */
static APlan* mk_agg_hash(APlan* kid, const char* fn, const char* arg,
                          ASqlExpr** gkeys, u32 ng){
    APlan* p = pl_new(P_AGG_HASH);
    ASqlExpr* c = sx_new(); CKP(c, "oom");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(strlen(fn) + 1);
    CKP(c->col, "oom");
    strcpy(c->col, fn);
    c->args[0] = sx_tag(arg);
    c->nargs = 1;
    for (u32 i = 0; i < ng; i++){
        c->args[1 + i] = gkeys[i];
        c->nargs++;
    }
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

/* the harness mirror of exec.c's group_mix (a_hash_mix64 is alecto.h's
 * public inline — same arithmetic, written independently) */
static u64 qc_group_mix(const u64* key, u32 ng){
    u64 h = 0;
    for (u32 i = 0; i < ng; i++)
        h = a_hash_mix64(h ^ (key[i] + 0x9E3779B97F4A7C15ull + (u64)(i + 1)));
    return h;
}

static int s11_join_tag_aggs(void){
    /* bands must be disjoint or the scans alias */
    u64 b7 = a_sql_band(g_t_jt), b8 = a_sql_band(g_t_ji);
    CK(b7 != b8, "band collision t7/t8");
    for (u32 t = 0; t < 6; t++)
        CK(a_sql_band((u64)t + 1) != b7 && a_sql_band((u64)t + 1) != b8,
           "band collision t%u", t + 1);

    /* the catalog repro data: t.k = 1,2,3 (values 100,200,300);
     * u keyed 1,2,3 with values 7,7,8 — one match per outer row */
    u64 tk[3] = { 1, 2, 3 }, tv[3] = { 100, 200, 300 };
    u64 uk[3] = { 1, 2, 3 }, uv[3] = { 7, 7, 8 };
    CK(db_put(g_db, g_t_jt, tk, tv, 3) == 0, "seed jt");
    CK(db_put(g_db, g_t_ji, uk, uv, 3) == 0, "seed ji");

    /* ---- bare SUM over the outer key: the nq-42 headline. The old sniff
     * read "0k" as VALUE, so sum(t.k) summed u.v (22) instead of t.k (6).
     * The composite row is (t.k, u.v): "0k" is the key side. */
    for (int hash = 0; hash < 2; hash++){
        APlan* j = mk_join(hash, 0 /* INNER */, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "sum", "0k", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 bare serial rc");
        CK(sa.n == 1 && sa.k[0] == 0, "42 bare shape (%llu,%llu)",
           (unsigned long long)sa.n,
           sa.n ? (unsigned long long)sa.k[0] : 0);
        CK(sa.v[0] == 6, "42 sum(\"0k\"): got %llu want 6 (the outer "
           "keys 1+2+3 — the old sniff summed the inner values: 22)",
           (unsigned long long)(sa.n ? sa.v[0] : 0));
        CK(sa.nb >= 1 && sa.b[sa.nb-1].aval == 6 && sa.b[sa.nb-1].an == 3,
           "42 bare agg fields (%llu,%u)",
           (unsigned long long)(sa.nb ? sa.b[sa.nb-1].aval : 0),
           sa.nb ? sa.b[sa.nb-1].an : 0);
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- GROUP BY the outer key: one group per t.k, not per inner value.
     * count(u.v) — "1v" — is the composite VALUE side (carried). */
    {
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "count", "1v", "0k");
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 group serial rc");
        CK(sa.n == 3, "42 group rows %llu want 3",
           (unsigned long long)sa.n);
        for (u64 i = 0; i < sa.n && i < 3; i++){
            CK(sa.k[i] == tk[i],
               "42 group id row %llu: %llu want %llu (per-key groups; the "
               "old sniff grouped by the inner value)",
               (unsigned long long)i, (unsigned long long)sa.k[i],
               (unsigned long long)tk[i]);
            CK(sa.v[i] == 1, "42 group count row %llu: %llu want 1",
               (unsigned long long)i, (unsigned long long)sa.v[i]);
        }
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- the inner value aggregates ("1v" side), grouped per outer key */
    {
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "sum", "1v", "0k");
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 groupv serial rc");
        CK(sa.n == 3, "42 groupv rows");
        for (u64 i = 0; i < sa.n && i < 3; i++){
            CK(sa.k[i] == tk[i], "42 groupv id row %llu", (unsigned long long)i);
            CK(sa.v[i] == uv[i], "42 groupv sum row %llu: %llu want %llu",
               (unsigned long long)i, (unsigned long long)sa.v[i],
               (unsigned long long)uv[i]);
        }
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- P_AGG_HASH with join-tag group exprs: the old ev(..., NULL)
     * folded every "0k"/"1v" leaf to 0 — the whole input collapsed into
     * ONE group. Two keys ("0k","1v") over the join: with the repro data
     * every (t.k, u.v) pair is distinct → 3 groups, each sum(u.v)=its
     * pair's value; the emitted group id is the splitmix fold. */
    {
        ASqlExpr* gk[2];
        gk[0] = sx_tag("0k");
        gk[1] = sx_tag("1v");
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg_hash(j, "sum", "1v", gk, 2);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 hash serial rc");
        CK(sa.n == 3, "42 hash rows %llu want 3 (the old j==NULL fold "
           "collapsed the join to 1 group)", (unsigned long long)sa.n);
        for (u64 i = 0; i < sa.n && i < 3; i++){
            u64 key[2] = { tk[i], uv[i] };
            u64 want_id = qc_group_mix(key, 2);
            CK(sa.k[i] == want_id, "42 hash gid row %llu: %llu want %llu",
               (unsigned long long)i, (unsigned long long)sa.k[i],
               (unsigned long long)want_id);
            CK(sa.v[i] == uv[i], "42 hash sum row %llu: %llu want %llu",
               (unsigned long long)i, (unsigned long long)sa.v[i],
               (unsigned long long)uv[i]);
        }
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- expression group keys: ("0k" + 0, "1v") — nested SX_BINOP leaves
     * must remap too */
    {
        ASqlExpr* gk[2];
        gk[0] = sx_bin(SOP_ADD, sx_tag("0k"), sx_num(0));
        gk[1] = sx_tag("1v");
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg_hash(j, "count", "1v", gk, 2);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 hashexpr serial rc");
        CK(sa.n == 3, "42 hashexpr rows %llu", (unsigned long long)sa.n);
        for (u64 i = 0; i < sa.n && i < 3; i++){
            u64 key[2] = { tk[i], uv[i] };
            CK(sa.k[i] == qc_group_mix(key, 2), "42 hashexpr gid row %llu",
               (unsigned long long)i);
            CK(sa.v[i] == 1, "42 hashexpr count row %llu", (unsigned long long)i);
        }
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- SEMI composite: the join passes the OUTER row through, so the
     * carried value tag is "0v" (sum(t.v) = 600) and the inner tags are
     * NOT carried (A_ERR_CORRUPT, the header's rejection law). */
    {
        APlan* j = mk_join(1, 2 /* JK_SEMI */, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "sum", "0v", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 semi serial rc");
        CK(sa.n == 1 && sa.v[0] == 600, "42 semi sum(\"0v\"): %llu want 600 "
           "(the OUTER values)", (unsigned long long)(sa.n ? sa.v[0] : 0));
        ts_free(&sa);
        plan_free(p);

        APlan* j2 = mk_join(1, 2, sx_join_cond(),
                            mk_scan_jit(g_t_jt, NULL),
                            mk_scan_jit(g_t_ji, NULL));
        APlan* p2 = mk_agg(j2, "sum", "1v", NULL);
        TS sb;
        CK(run_serial(g_db, p2, &sb) == A_ERR_CORRUPT,
           "42 semi \"1v\" must be rejected (not carried)");
        ts_free(&sb);
        plan_free(p2);
    }

    /* ---- INNER/LEFT: "0v" (outer value) and "1k" (inner key) are not
     * carried by the composite — the header's rejection law, both for
     * the aggregate argument and the group tag */
    const char* bad_args[2] = { "0v", "1k" };
    for (int i = 0; i < 2; i++){
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "sum", bad_args[i], NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_CORRUPT,
           "42 INNER arg \"%s\" must be rejected (not carried)", bad_args[i]);
        ts_free(&sa);
        plan_free(p);

        APlan* j2 = mk_join(1, 0, sx_join_cond(),
                            mk_scan_jit(g_t_jt, NULL),
                            mk_scan_jit(g_t_ji, NULL));
        APlan* p2 = mk_agg(j2, "sum", "1v", bad_args[i]);
        TS sb;
        CK(run_serial(g_db, p2, &sb) == A_ERR_CORRUPT,
           "42 INNER group tag \"%s\" must be rejected", bad_args[i]);
        ts_free(&sb);
        plan_free(p2);
    }

    /* ---- join tags with NO join below are corruption (the vocabulary
     * law: "0k"/"1v" exist only inside join contexts) */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_jt, NULL), "sum", "0k", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_CORRUPT,
           "42 no-join \"0k\" must be rejected");
        ts_free(&sa);
        plan_free(p);
    }

    /* ---- COUNT(*) stays valid over joins ("*": the never-read side) */
    {
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        APlan* p = mk_agg(j, "count", "*", "0k");
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "42 star serial rc");
        CK(sa.n == 3, "42 star rows");
        for (u64 i = 0; i < sa.n && i < 3; i++){
            CK(sa.k[i] == tk[i], "42 star gid row %llu", (unsigned long long)i);
            CK(sa.v[i] == 1, "42 star count row %llu", (unsigned long long)i);
        }
        ts_free(&sa);
        plan_free(p);
    }
    printf("    nq-42: hand-built join-tag aggregates carry-mapped; "
           "non-carried tags rejected\n");
    SEC("nq-42 join-tag aggregates (carry law on the frozen channel)");
}

/* ============ 12. nq-43 — P_FUSION top_k clamp on hand-built plans =======
 * out[64] went to a_hyb_rrf with the plan-controlled top_k unclamped;
 * the two collectors cap at 64 hits each, so the merged union reaches
 * 128 and a hand-built top_k > 64 wrote up to 1 KiB past the stack
 * array. The fix serves top_k <= 128 (the union bound) from a heap
 * array and clamps above it. The planner never emits P_FUSION, so the
 * gate is the frozen channel: two scan kids over disjoint tables. */

static APlan* mk_fusion(u32 top_k, APlan* a, APlan* b){
    APlan* p = pl_new(P_FUSION);
    p->top_k = top_k;
    p->kids[0] = a;
    p->kids[1] = b;
    return p;
}

static int s12_fusion_topk(void){
    u64 b9 = a_sql_band(g_t_fus), b10 = a_sql_band(g_t_fus2);
    CK(b9 != b10, "fusion band collision");

    /* 100 rows per source table; the collectors keep the first 64 each.
     * NOTE: the serial executor emits LOGICAL keys (raw_leaf_cb unfolds
     * the band), so the two sources' row ids must be disjoint in the
     * LOGICAL domain or the RRF union dedups them: A owns 1..100,
     * B owns 101..200. */
    static u64 k100[100], v100[100];
    for (u64 i = 0; i < 100; i++){ k100[i] = i + 1; v100[i] = (i * 2654435761ull) & 0xFFFF; }
    CK(db_put(g_db, g_t_fus, k100, v100, 100) == 0, "seed fus A");
    for (u64 i = 0; i < 100; i++){ k100[i] = i + 101; }
    CK(db_put(g_db, g_t_fus2, k100, v100, 100) == 0, "seed fus B");

    /* union = 64 + 64 = 128 distinct row ids. top_k = 1000 used to hand
     * hyb_emit min(128, 1000) = 128 writes into out[64]. */
    for (int t = 0; t < 2; t++){
        u32 top_k = t ? 100000u : 1000u;
        APlan* p = mk_fusion(top_k,
                             mk_scan_jit(g_t_fus, NULL),
                             mk_scan_jit(g_t_fus2, NULL));
        TS sa;
        int rc = run_serial(g_db, p, &sa);
        CK(rc == A_OK, "43 fusion rc top_k=%u: %d", top_k, rc);
        /* 128 rows: both collectors at their 64 caps, no row dropped,
         * no stack corruption — the pre-fix run smashed 1 KiB past
         * out[64] before a single row reached the sink. */
        CK(sa.n == 128, "43 fusion rows top_k=%u: %llu want 128",
           top_k, (unsigned long long)sa.n);
        /* every row id is one of the 64 kept logical keys of either
         * table — all distinct, none duplicated by the union */
        u64 seen_a = 0, seen_b = 0;
        for (u64 i = 0; i < sa.n; i++){
            u64 id = sa.k[i];
            if (id >= 1 && id <= 64){
                u64 bit = 1ull << (id - 1);
                CK(!(seen_a & bit), "43 dup A row %llu", (unsigned long long)id);
                seen_a |= bit;
            } else if (id >= 101 && id <= 164){
                u64 bit = 1ull << (id - 101);
                CK(!(seen_b & bit), "43 dup B row %llu", (unsigned long long)id);
                seen_b |= bit;
            }
            else CK(0, "43 row id %llu from neither source range",
                   (unsigned long long)id);
        }
        ts_free(&sa);
        plan_free(p);
    }

    /* a modest top_k still works: 10 rows, RRF order, no clamp hit */
    {
        APlan* p = mk_fusion(10,
                             mk_scan_jit(g_t_fus, NULL),
                             mk_scan_jit(g_t_fus2, NULL));
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "43 small rc");
        CK(sa.n == 10, "43 small rows %llu want 10",
           (unsigned long long)sa.n);
        ts_free(&sa);
        plan_free(p);
    }
    printf("    nq-43: top_k 1000/100000 fusion serves the full 128-row "
           "union from the heap path; no write past out[64]\n");
    SEC("nq-43 P_FUSION top_k clamp (128-bound heap path)");
}

/* ============ 13. nq-48 — interp early-stop publishes the folds ========= */

struct QcStop { u64 seen; u64 stop_at; };
static int qc_stop_fn(void* ctx, u64 k, u64 v){
    struct QcStop* c = (struct QcStop*)ctx;
    (void)k; (void)v;
    return ++c->seen >= c->stop_at;
}

static int s13_interp_stop(void){
    /* 1000 matching rows; the row_fn stops after K seen. nq-48's bug:
     * agg[] stayed all-zero while nmatch was already committed. */
    static u64 k1000[1000], v1000[1000];
    for (u64 i = 0; i < 1000; i++){
        k1000[i] = i;
        v1000[i] = (i * 7919ull) % 100003ull;
    }
    for (int K = 1; K <= 1000; K += 449){
        char qtext[96];
        snprintf(qtext, sizeof qtext, "SELECT SUM(v), MIN(v), MAX(v), COUNT(*)");
        AQuery q; char err[96];
        CK(a_qlang_parse(qtext, &q, err, sizeof err) == 0, "48 parse: %s", err);
        struct QcStop sc = { 0, (u64)K };
        AQOut o;
        a_interp_run(&q, k1000, v1000, 1000, &o, qc_stop_fn, &sc);
        /* the harness's OWN folds over the first K-1 accepted rows (the
         * stop row is gated out by the row_fn contract) */
        u64 wsum = 0, wcnt = 0, wmin = 0, wmax = 0;
        for (u64 i = 0; i < 1000 && wcnt < (u64)K - 1; i++){
            wsum += v1000[i];
            if (wcnt == 0){ wmin = wmax = v1000[i]; }
            else {
                if (v1000[i] < wmin) wmin = v1000[i];
                if (v1000[i] > wmax) wmax = v1000[i];
            }
            wcnt++;
        }
        CK(o.nmatch == (u64)K, "48 nmatch %llu want %llu",
           (unsigned long long)o.nmatch, (unsigned long long)K);
        CK(o.agg[0] == wsum, "48 SUM %llu want %llu (was 0 pre-fix)",
           (unsigned long long)o.agg[0], (unsigned long long)wsum);
        CK(o.agg[1] == wmin, "48 MIN %llu want %llu",
           (unsigned long long)o.agg[1], (unsigned long long)wmin);
        CK(o.agg[2] == wmax, "48 MAX %llu want %llu",
           (unsigned long long)o.agg[2], (unsigned long long)wmax);
        CK(o.agg[3] == wcnt, "48 COUNT %llu want %llu",
           (unsigned long long)o.agg[3], (unsigned long long)wcnt);
        a_qlang_free(&q);
    }
    /* full completion (no row_fn) is byte-identical to the old path */
    {
        char qtext[96];
        snprintf(qtext, sizeof qtext, "SELECT SUM(v), MIN(v), MAX(v), COUNT(*)");
        AQuery q; char err[96];
        CK(a_qlang_parse(qtext, &q, err, sizeof err) == 0, "48 parse2");
        AQOut o;
        a_interp_run(&q, k1000, v1000, 1000, &o, NULL, NULL);
        u64 wsum = 0, wcnt = 0, wmin = 0, wmax = 0;
        for (u64 i = 0; i < 1000; i++){
            wsum += v1000[i];
            if (wcnt == 0){ wmin = wmax = v1000[i]; }
            else {
                if (v1000[i] < wmin) wmin = v1000[i];
                if (v1000[i] > wmax) wmax = v1000[i];
            }
            wcnt++;
        }
        CK(o.nmatch == 1000 && o.agg[0] == wsum && o.agg[1] == wmin &&
           o.agg[2] == wmax && o.agg[3] == 1000, "48 full-run folds");
        a_qlang_free(&q);
    }
    printf("    nq-48: early-stop publishes the partial folds "
           "(nmatch and agg[] are now consistent)\n");
    SEC("nq-48 interp early-stop aggregate publication");
}

/* ============ 18. alpha round-3 frozen-channel proofs (06/25/27/28) ==== */

static APlan* mk_filter(APlan* kid, ASqlExpr* cond){
    APlan* p = pl_new(P_FILTER);
    p->kids[0] = kid;
    p->cond = cond;
    return p;
}

static APlan* mk_limit(APlan* kid, u32 top_k){
    APlan* p = pl_new(P_LIMIT);
    p->kids[0] = kid;
    p->lo = 0;
    p->top_k = top_k;
    return p;
}

static ASqlExpr* mk_func(const char* name, ASqlExpr** args, u32 nargs){
    ASqlExpr* c = sx_new(); CKP(c, "oom");
    c->kind = SX_FUNC;
    c->col = (char*)malloc(strlen(name) + 1);
    CKP(c->col, "oom");
    strcpy(c->col, name);
    for (u32 i = 0; i < nargs; i++) c->args[i] = args[i];
    c->nargs = (u8)nargs;
    return c;
}

static int s18_alpha_frozen(void){
    /* repro data (s11's tables, already seeded): g_t_jt k=1,2,3
     * v=100,200,300; g_t_ji k=1,2,3 v=7,7,8. */

    /* ---- alpha-query-06: the hint bit must not change a working
     * P_JOIN's fate. Non-hashable arithmetic cond (0k+1)==1k: the old
     * raw-kind branch test sent the HINTED plan into the hash arm,
     * whose shape check rejected the legal plan with A_ERR_CORRUPT
     * while the unhinted twin ran fine. */
    {
        for (int hint = 0; hint < 2; hint++){
            /* fresh cond per plan: plan_free owns and frees it */
            ASqlExpr* nonhash = sx_bin(SOP_EQ,
                sx_bin(SOP_ADD, sx_tag("0k"), sx_num(1)),
                sx_tag("1k"));
            APlan* j = mk_join(0 /* NL */, 0 /* INNER */, nonhash,
                               mk_scan_jit(g_t_jt, NULL),
                               mk_scan_jit(g_t_ji, NULL));
            if (hint) j->kind = (APlanKind)(j->kind | A_PLAN_HINT);
            TS sa;
            int rc = run_serial(g_db, j, &sa);
            CK(rc == A_OK, "06: hinted=%d rc=%d (the raw-kind branch "
               "test turned the hinted plan into A_ERR_CORRUPT)", hint, rc);
            /* (0k+1)==1k: jt.k+1 == ji.k -> (1,ji[2].v=7),(2,ji[3].v=8) */
            CK(sa.n == 2, "06: hinted=%d rows %llu want 2", hint,
               (unsigned long long)sa.n);
            CK(sa.n >= 2 && sa.k[0] == 1 && sa.v[0] == 7 &&
               sa.k[1] == 2 && sa.v[1] == 8,
               "06: hinted=%d rows (%llu,%llu),(%llu,%llu) want "
               "(1,7),(2,8)", hint,
               (unsigned long long)sa.k[0], (unsigned long long)sa.v[0],
               (unsigned long long)sa.k[1], (unsigned long long)sa.v[1]);
            ts_free(&sa);
            plan_free(j);
        }
        printf("    06: the hint bit no longer flips P_JOIN into "
               "A_ERR_CORRUPT (hinted == unhinted: 2 rows)\n");
    }

    /* ---- alpha-query-27: a benign early stop under the P_JOIN inner
     * side (a P_LIMIT) is the partial-materialization channel — the
     * old code published the raw stop code 1 (not an A_ERR_*) as the
     * whole query's error. */
    {
        APlan* inner = mk_limit(mk_scan_jit(g_t_ji, NULL), 2);
        APlan* j = mk_join(0, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL), inner);
        TS sa;
        int rc = run_serial(g_db, j, &sa);
        CK(rc == A_OK, "27: rc=%d (the raw early-stop code 1 leaked as "
           "the query's error)", rc);
        /* inner materialized through its LIMIT: ji rows (1,7),(2,7);
         * 0k==1k matches jt(1)->(1,7), jt(2)->(2,7) */
        CK(sa.n == 2 && sa.k[0] == 1 && sa.v[0] == 7 &&
           sa.k[1] == 2 && sa.v[1] == 7,
           "27: rows (%llu,%llu),(%llu,%llu) want (1,7),(2,7)",
           (unsigned long long)(sa.n > 0 ? sa.k[0] : 0),
           (unsigned long long)(sa.n > 0 ? sa.v[0] : 0),
           (unsigned long long)(sa.n > 1 ? sa.k[1] : 0),
           (unsigned long long)(sa.n > 1 ? sa.v[1] : 0));
        ts_free(&sa);
        plan_free(j);
        printf("    27: P_LIMIT under the join inner side materializes "
               "partially, A_OK (was: error code 1)\n");
    }

    /* ---- alpha-query-28: a NULL kid under a row-consuming node is
     * corruption — the raw A_ERR_IO left x->rc unset and the flattener
     * answered silent success with zero rows. */
    {
        ASqlExpr* c = sx_bin(SOP_GT, sx_tag("v"), sx_num(5));
        APlan* f = mk_filter(NULL, c);
        TS sa;
        CK(run_serial(g_db, f, &sa) == A_ERR_CORRUPT,
           "28: NULL kid under P_FILTER must be A_ERR_CORRUPT "
           "(was: A_OK, zero rows)");
        ts_free(&sa);
        plan_free(f);
        /* the same for P_SORT (drain-level guard) */
        ASqlExpr* oargs[1]; oargs[0] = sx_tag("k");
        APlan* s2 = pl_new(P_SORT);
        CK(s2 != NULL, "oom");
        s2->cond = mk_func("order", oargs, 1);
        s2->kids[0] = NULL;
        TS sb;
        CK(run_serial(g_db, s2, &sb) == A_ERR_CORRUPT,
           "28: NULL kid under P_SORT must be A_ERR_CORRUPT");
        ts_free(&sb);
        plan_free(s2);
        printf("    28: NULL kids reject A_ERR_CORRUPT (was: silent "
               "success, zero rows)\n");
    }

    /* ---- alpha-query-25: the nq-42 carry law on the four other
     * row-consuming nodes. Non-join input + join tags => A_ERR_CORRUPT
     * (never silent zeros); carried tags over a real join evaluate
     * through the composite. */
    {
        /* (a) P_FILTER over a PLAIN scan referencing "1v": corruption */
        ASqlExpr* c = sx_bin(SOP_GT, sx_tag("1v"), sx_num(0));
        APlan* f = mk_filter(mk_scan_jit(g_t_jt, NULL), c);
        TS sa;
        CK(run_serial(g_db, f, &sa) == A_ERR_CORRUPT,
           "25: P_FILTER '1v' over a non-join must be A_ERR_CORRUPT "
           "(was: ev folded the tag to 0 and filtered silently)");
        ts_free(&sa);
        plan_free(f);

        /* (b) P_FILTER over a JOIN with a CARRIED tag: "1v" is the
         * composite value (INNER carry = inner value); the predicate
         * must evaluate it (7,7,8 -> only k=3 passes > 7), not fold to
         * 0 and drop every row. */
        APlan* j = mk_join(1, 0, sx_join_cond(),
                           mk_scan_jit(g_t_jt, NULL),
                           mk_scan_jit(g_t_ji, NULL));
        ASqlExpr* c2 = sx_bin(SOP_GT, sx_tag("1v"), sx_num(7));
        APlan* f2 = mk_filter(j, c2);
        TS sb;
        CK(run_serial(g_db, f2, &sb) == A_OK, "25: carried-tag filter rc");
        CK(sb.n == 1 && sb.k[0] == 3 && sb.v[0] == 8,
           "25: carried '1v' evaluated (%llu rows: (%llu,%llu)) want "
           "1 row (3,8) — the composite mapping, not the constant 0",
           (unsigned long long)sb.n,
           (unsigned long long)(sb.n ? sb.k[0] : 0),
           (unsigned long long)(sb.n ? sb.v[0] : 0));
        ts_free(&sb);
        plan_free(f2);

        /* (c) P_SORT over a plain scan ordered by "0v": corruption */
        ASqlExpr* oargs[1]; oargs[0] = sx_tag("0v");
        APlan* s3 = pl_new(P_SORT);
        CK(s3 != NULL, "oom");
        s3->cond = mk_func("order", oargs, 1);
        s3->kids[0] = mk_scan_jit(g_t_jt, NULL);
        TS sc;
        CK(run_serial(g_db, s3, &sc) == A_ERR_CORRUPT,
           "25: P_SORT ordered by '0v' over a non-join must be "
           "A_ERR_CORRUPT (was: sorted as the constant 0)");
        ts_free(&sc);
        plan_free(s3);

        /* (d) P_PROJECT over a plain scan projecting "1v": corruption */
        ASqlExpr* pargs[2]; pargs[0] = sx_tag("k"); pargs[1] = sx_tag("1v");
        APlan* pj = pl_new(P_PROJECT);
        CK(pj != NULL, "oom");
        pj->cond = mk_func("proj", pargs, 2);
        pj->kids[0] = mk_scan_jit(g_t_jt, NULL);
        TS sd;
        CK(run_serial(g_db, pj, &sd) == A_ERR_CORRUPT,
           "25: P_PROJECT projecting '1v' over a non-join must be "
           "A_ERR_CORRUPT (was: projected zeros)");
        ts_free(&sd);
        plan_free(pj);

        /* (e) P_WINDOW over a plain scan partitioned by "1k": corruption */
        ASqlExpr* wargs[1]; wargs[0] = sx_tag("1k");
        APlan* w = pl_new(P_WINDOW);
        CK(w != NULL, "oom");
        ASqlExpr* wc = mk_func("row_number", wargs, 1);
        wc->op = 1;                     /* bit0: partition present */
        w->cond = wc;
        w->kids[0] = mk_scan_jit(g_t_jt, NULL);
        TS se;
        CK(run_serial(g_db, w, &se) == A_ERR_CORRUPT,
           "25: P_WINDOW partitioned by '1k' over a non-join must be "
           "A_ERR_CORRUPT (was: one giant partition, ranks computed "
           "from zeros)");
        ts_free(&se);
        plan_free(w);
        printf("    25: join tags on the four row nodes: non-join "
               "rejects CORRUPT, carried evaluates (3,8)\n");
    }

    /* ---- alpha-query-23 (qlang): the negative-literal fold in the
     * unsigned domain. -(2^64-1) == 1; the predicate v == 1 matches the
     * one seeded row. (On gcc the old impl-defined spelling coincided;
     * the defined spelling is the point, this is the regression net.) */
    {
        static u64 pk[3] = { 0, 1, 2 };
        static u64 pv[3] = { 1, 5, 9 };
        AQuery q; char err[96];
        CK(a_qlang_parse("SELECT COUNT(*) WHERE v == -18446744073709551615",
                         &q, err, sizeof err) == 0, "23: parse: %s", err);
        AQOut o; a_qout_init(&o);
        a_interp_run(&q, pk, pv, 3, &o, NULL, NULL);
        CK(o.nmatch == 1, "23: -(2^64-1) folds to 1: nmatch %llu want 1",
           (unsigned long long)o.nmatch);
        a_qlang_free(&q);
        printf("    23: qlang negative literal folds in the unsigned "
               "domain (v == -(2^64-1) matches v == 1)\n");
    }

    SEC("alpha round-3 frozen-channel proofs (06/23/25/27/28)");
}

/* ============ 14. BUG-Q2 — checked SUM/AVG on the SQL executor paths =====
 * The wire contract decided the policy: pgwire types aggregates int8
 * (OID 20, signed) and PostgreSQL errors 22003 on int8 sum overflow, so
 * a wrapped SUM is a valid-looking lie in the ledger flagship. The
 * folds are checked; publication fails A_ERR_RANGE. The kernel/qlang
 * layer keeps its documented wrap (qlang.h) — gated below. */

static int s14_sum_overflow(void){
    CK(a_sql_band(g_t_ovf) != a_sql_band(g_t_ovf2), "Q2 band collision");
    static u64 kk[4], vv[4];
    /* 3 rows of 0x6000000000000000: sum = 0x1200000000000000 > 2^64 */
    vv[0] = 0x6000000000000000ull;
    vv[1] = 0x6000000000000000ull;
    vv[2] = 0x6000000000000000ull;
    kk[0] = 1; kk[1] = 2; kk[2] = 3;
    CK(db_put(g_db, g_t_ovf, kk, vv, 3) == 0, "seed ovf");

    /* serial: bare SUM overflows -> A_ERR_RANGE, no rows published */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_RANGE,
           "Q2 serial bare SUM must fail A_ERR_RANGE (got a wrapped "
           "value pre-fix)");
        CK(sa.n == 0, "Q2 no rows on overflow");
        ts_free(&sa);
        plan_free(p);
    }
    /* parallel: same plan through a_parallel_exec — the serial==parallel
     * law extends to the error */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", NULL);
        TS sb;
        CK(run_parallel(g_par, g_db, p, &sb) == A_ERR_RANGE,
           "Q2 parallel bare SUM must fail A_ERR_RANGE (merge wraps too)");
        ts_free(&sb);
        plan_free(p);
    }
    /* AVG overflows through the same sum fold */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "avg", "v", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_RANGE, "Q2 serial AVG");
        ts_free(&sa);
        plan_free(p);
    }
    /* GROUP BY: alpha-query-17 — the UNREQUESTED grand total no longer
     * fails a grouped query. Keys are distinct, so every per-group SUM
     * is a single 0x6000000000000000 (representable) while the total
     * wraps: the flagship ledger case (per-account balances fit, the
     * universe total does not). The old publication gate failed the
     * whole query with A_ERR_RANGE; the group values it would have
     * published are all valid. Both engines must answer. */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", "k");
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK,
           "Q2 grouped SUM: total wraps, groups fit -> A_OK");
        CK(sa.n == 3, "Q2 grouped rows %llu", (unsigned long long)sa.n);
        for (u64 i = 0; i < sa.n && i < 3; i++)
            CK(sa.k[i] == kk[i] && sa.v[i] == 0x6000000000000000ull,
               "Q2 group %llu = (%llu, %llu)", (unsigned long long)i,
               (unsigned long long)sa.k[i], (unsigned long long)sa.v[i]);
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK,
           "Q2 grouped SUM parallel: same answer");
        CK(sb.n == 3, "Q2 grouped parallel rows %llu",
           (unsigned long long)sb.n);
        ts_free(&sa); ts_free(&sb);
        plan_free(p);
    }
    /* ...but a GROUP whose own SUM overflows still fails the query:
     * all values equal -> one group, its sum wraps (the group IS a
     * published value; the gate that protects it stays) */
    {
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", "v");
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_RANGE,
           "Q2 single overflowing group still fails A_ERR_RANGE");
        ts_free(&sa);
        plan_free(p);
    }
    /* P_AGG_HASH multi-key: same law — groups fit, total wraps */
    {
        ASqlExpr* gk[2];
        gk[0] = sx_tag("k");
        gk[1] = sx_bin(SOP_MOD, sx_tag("v"), sx_num(2));
        APlan* p = mk_agg_hash(mk_scan_jit(g_t_ovf, NULL), "sum", "v", gk, 2);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK,
           "Q2 AGG_HASH SUM: total wraps, per-group fits -> A_OK");
        CK(sa.n == 3, "Q2 AGG_HASH rows %llu", (unsigned long long)sa.n);
        ts_free(&sa);
        plan_free(p);
    }
    /* P_AGG_HASH with ONE group whose sum wraps still fails */
    {
        ASqlExpr* gk[2];
        gk[0] = sx_tag("v");
        gk[1] = sx_bin(SOP_MOD, sx_tag("v"), sx_num(2));
        APlan* p = mk_agg_hash(mk_scan_jit(g_t_ovf, NULL), "sum", "v", gk, 2);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_ERR_RANGE,
           "Q2 AGG_HASH single overflowing group");
        ts_free(&sa);
        plan_free(p);
    }
    /* MIN / MAX / COUNT never overflow — no false positives */
    {
        const char* fns[3] = { "min", "max", "count" };
        for (int i = 0; i < 3; i++){
            APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), fns[i], "v", NULL);
            TS sa;
            CK(run_serial(g_db, p, &sa) == A_OK, "Q2 %s rc", fns[i]);
            CK(sa.n == 1 && sa.v[0] == (i == 2 ? 3 : 0x6000000000000000ull),
               "Q2 %s value %llu", fns[i], (unsigned long long)(sa.n ? sa.v[0] : 0));
            ts_free(&sa);
            plan_free(p);
        }
    }
    /* a NON-overflowing sum still works exactly as before (3 x 2^62 =
     * 0xC000000000000000 < 2^64: no wrap, no error) */
    {
        vv[0] = vv[1] = vv[2] = 1ull << 62;
        CK(db_put(g_db, g_t_ovf2, kk, vv, 3) == 0, "seed ovf2");
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf2, NULL), "sum", "v", NULL);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "Q2 ok serial");
        CK(sa.n == 1 && sa.v[0] == 3ull << 62, "Q2 ok sum %llu",
           (unsigned long long)(sa.n ? sa.v[0] : 0));
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "Q2 ok parallel");
        CK(sb.n == 1 && sb.v[0] == 3ull << 62, "Q2 ok parallel sum");
        ts_free(&sa); ts_free(&sb);
        plan_free(p);
    }
    /* the KERNEL layer keeps its documented wrap (qlang.h: "unsigned
     * 64-bit, wrapping") — the SQL surface's check must not leak into
     * the AQOut contract the cluster scan path depends on */
    {
        char qtext[96];
        snprintf(qtext, sizeof qtext, "SELECT SUM(v)");
        AQuery q; char err[96];
        CK(a_qlang_parse(qtext, &q, err, sizeof err) == 0, "Q2 qlang parse");
        u64 band = a_sql_band(g_t_ovf);
        static u64 pk[4], pv[4];
        for (u64 i = 0; i < 3; i++){ pk[i] = band | kk[i]; pv[i] = 0x6000000000000000ull; }
        AQOut o;
        a_interp_run(&q, pk, pv, 3, &o, NULL, NULL);
        CK(o.agg[0] == 3ull * 0x6000000000000000ull,
           "Q2 kernel wrap: %llu want %llu (the DOCUMENTED kernel "
           "contract — alectoQL wraps; only the SQL/pgwire surface checks)",
           (unsigned long long)o.agg[0],
           (unsigned long long)(3ull * 0x6000000000000000ull));
        a_qlang_free(&q);
    }
    /* A18 (amendment): the NEGATIVE direction — values carrying the
     * sign bit (int8's negative class as u64 bit patterns) whose u64
     * sum wraps past the boundary the other way. The same fold check
     * must catch it: never silent UB, both directions gated. */
    {
        vv[0] = 0xD000000000000000ull;
        vv[1] = 0xD000000000000000ull;
        vv[2] = 0xD000000000000000ull;
        CK(db_put(g_db, g_t_ovf, kk, vv, 3) == 0, "seed ovf-neg");
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", NULL);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_ERR_RANGE,
           "A18 negative-direction SUM must fail A_ERR_RANGE (the "
           "sign-crossing wrap is the same overflow)");
        CK(sa.n == 0, "A18 no rows published");
        CK(run_parallel(g_par, g_db, p, &sb) == A_ERR_RANGE,
           "A18 negative-direction parallel SUM fails too");
        ts_free(&sa); ts_free(&sb);
        plan_free(p);
    }
    /* and the negative-direction FIT case: two high-bit values whose
     * sum stays in range (0xD000... + 0x2000... = 0xF000... < 2^64) */
    {
        vv[0] = 0xD000000000000000ull;
        vv[1] = 0x2000000000000000ull;
        vv[2] = 0x0000000000000001ull;
        CK(db_put(g_db, g_t_ovf, kk, vv, 3) == 0, "seed ovf-neg-fit");
        APlan* p = mk_agg(mk_scan_jit(g_t_ovf, NULL), "sum", "v", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK,
           "A18 negative-direction fit case must succeed");
        CK(sa.n == 1 && sa.v[0] == 0xF000000000000001ull,
           "A18 fit sum %llu", (unsigned long long)(sa.n ? sa.v[0] : 0));
        ts_free(&sa);
        plan_free(p);
    }
    printf("    BUG-Q2: SUM/AVG overflow fails A_ERR_RANGE on serial, "
           "parallel, grouped and AGG_HASH paths; MIN/MAX/COUNT clean; "
           "kernel wrap intact; A18: both directions gated\n");
    SEC("BUG-Q2 checked aggregate sums (int8 wire contract; A18 both directions)");
}

/* ============ 19. amendment A17 — the NULL conformance channel =============
 * The (k,v) u64 row model carries no NULLs; the surface states that as
 * LAW (docs/reference/sql.md's NULL section) and this channel pins it:
 * IS NULL / IS NOT NULL evaluate as the constants 0/1 everywhere the
 * three evaluators run (ev, pev, and any compiled kernel — the same
 * frozen answer), aggregates over an IS-NULL-filtered input see the
 * empty input, and 0 is a VALUE, never a NULL (DISTINCT keeps it).
 * The index-probe recheck rides the same ev() — the constants are
 * index-agnostic; the real index paths are test_sql a4's domain. */
static int s19_null_channel(void){
    /* seed: keys 1..3, values 5, 0, 5 — the 0 is the null-confusable */
    static u64 kk[4], vv[4];
    kk[0] = 1; kk[1] = 2; kk[2] = 3;
    vv[0] = 5; vv[1] = 0; vv[2] = 5;
    CK(db_put(g_db, g_t_ovf2, kk, vv, 3) == 0, "A17 seed");

    /* IS NULL: constant 0 — no rows, in both engines */
    {
        ASqlExpr* nul = sx_new(); CK(nul, "oom");
        nul->kind = SX_UNOP; nul->op = SOP_IS_NULL; nul->l = sx_tag("k");
        APlan* p = mk_filter(mk_scan_jit(g_t_ovf2, NULL), nul);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "A17 IS NULL serial rc");
        CK(sa.n == 0, "A17 IS NULL answers zero rows (%llu) — the "
           "constant-0 law", (unsigned long long)sa.n);
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "A17 parallel rc");
        CK(sb.n == 0, "A17 IS NULL parallel zero rows");
        ts_free(&sa); ts_free(&sb);
        plan_free(p);
    }
    /* IS NOT NULL: constant 1 — every row, in both engines */
    {
        ASqlExpr* nn = sx_new(); CK(nn, "oom");
        nn->kind = SX_UNOP; nn->op = SOP_IS_NOT_NULL; nn->l = sx_tag("k");
        APlan* p = mk_filter(mk_scan_jit(g_t_ovf2, NULL), nn);
        TS sa, sb;
        CK(run_serial(g_db, p, &sa) == A_OK, "A17 IS NOT NULL serial rc");
        CK(sa.n == 3, "A17 IS NOT NULL answers all %llu rows",
           (unsigned long long)sa.n);
        CK(run_parallel(g_par, g_db, p, &sb) == A_OK, "A17 parallel rc2");
        CK(sb.n == 3, "A17 IS NOT NULL parallel all rows");
        ts_free(&sa); ts_free(&sb);
        plan_free(p);
    }
    /* aggregates over the IS-NULL-filtered input: the EMPTY input law
     * (one (0, 0) row for a bare aggregate) — the aggregate layer
     * treats the constant predicate like any other filter */
    {
        ASqlExpr* nul = sx_new(); CK(nul, "oom");
        nul->kind = SX_UNOP; nul->op = SOP_IS_NULL; nul->l = sx_tag("v");
        APlan* p = mk_agg(mk_filter(mk_scan_jit(g_t_ovf2, NULL), nul),
                          "count", "*", NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "A17 agg-empty rc");
        CK(sa.n == 1 && sa.k[0] == 0 && sa.v[0] == 0,
           "A17 empty input yields the single (0,0) row — SUM/COUNT "
           "over nothing");
        ts_free(&sa);
        plan_free(p);
    }
    /* DISTINCT: 0 is a VALUE — a row whose value is 0 exists and
     * deduplicates only against equal pairs, never against a NULL */
    {
        APlan* p = pl_new(P_DISTINCT);
        CK(p, "oom");
        p->kids[0] = mk_scan_jit(g_t_ovf2, NULL);
        TS sa;
        CK(run_serial(g_db, p, &sa) == A_OK, "A17 distinct rc");
        CK(sa.n == 3, "A17 distinct rows %llu want 3 (the 0-valued row "
           "survives)", (unsigned long long)sa.n);
        ts_free(&sa);
        plan_free(p);
    }
    printf("    A17: IS NULL/IS NOT NULL constant laws hold in serial "
           "and parallel; empty-input aggregate law; 0-is-a-value "
           "DISTINCT law\n");
    SEC("A17 NULL conformance channel (the (k,v) boundary as tested law)");
}

/* ============ 15. engine-49 — the env file registry grows =================
 * The registry used to be a silent inline 24-slot cap: every open past
 * 24 was untracked (the real env leaked the O_DIRECT fd for the process
 * life — an 8-group node holds >24 files legitimately; nothing could
 * even detect the truncation). Now it doubles on demand and a full
 * machine fails the open loudly. The catalog's crash-walk claim (b) is
 * moot in the current tree: a_sim_crash_all/a_sim_bitflip walk the
 * sim_fs table, not this registry — gated here too. */

/* ============ 20. amendment A13 — the FULL OUTER executor channel ===========
 * test_sql proves the SQL surface end-to-end (RIGHT's swapped-LEFT
 * lowering + FULL's plan bytes + oracle rows); this channel pins the
 * EXECUTOR's JK_FULL on the NL arm (a non-equi cond — the hash arm is
 * test_sql's shape) against a brute-force oracle, plus the sweep's
 * emission law: outer-major rows first, then the null-extended inner
 * side ascending. */
static int s20_outer_full(void){
    u64 b7 = a_sql_band(g_t_jt), b8 = a_sql_band(g_t_ji);
    (void)b7; (void)b8;
    /* jt: k=1,2,3 (v=100,200,300); ji: k=1,2,3 (v=7,7,8) — shared seed
     * with s11; a non-equi cond: 0k < 1k
     *   outer k=1: matches inner 2,3 -> (1, 7), (1, 8)
     *   outer k=2: matches inner 3   -> (2, 8)
     *   outer k=3: no match          -> (3, 0)
     *   sweep: inner 1 unmatched     -> (1, 0)
     * rows: (1,7),(1,8),(2,8),(3,0),(1,0) — the sweep LAST */
    ASqlExpr* c = sx_bin(SOP_LT, sx_tag("0k"), sx_tag("1k"));
    APlan* p = mk_join(0, JK_FULL, c, mk_scan_jit(g_t_jt, NULL),
                       mk_scan_jit(g_t_ji, NULL));
    TS sa;
    CK(run_serial(g_db, p, &sa) == A_OK, "A13 full-nl rc");
    CK(sa.n == 5, "A13 full-nl rows %llu want 5",
       (unsigned long long)sa.n);
    static const struct { u64 k, v; } want[] = {
        { 1, 7 }, { 1, 8 }, { 2, 8 }, { 3, 0 }, { 1, 0 },
    };
    for (u64 i = 0; i < sa.n && i < 5; i++)
        CK(sa.k[i] == want[i].k && sa.v[i] == want[i].v,
           "A13 full-nl row %llu (%llu,%llu) want (%llu,%llu)",
           (unsigned long long)i,
           (unsigned long long)sa.k[i], (unsigned long long)sa.v[i],
           (unsigned long long)want[i].k, (unsigned long long)want[i].v);
    ts_free(&sa);
    plan_free(p);

    /* the LEFT-composite carry law extends: a P_FILTER above the FULL
     * join references "1v" (the composite value slot); the unmatched
     * outer rows AND the swept inner rows carry v == 0 there */
    {
        ASqlExpr* c2 = sx_bin(SOP_LT, sx_tag("0k"), sx_tag("1k"));
        ASqlExpr* f = sx_bin(SOP_EQ, sx_tag("1v"), sx_num(0));
        APlan* p2 = mk_join(0, JK_FULL, c2, mk_scan_jit(g_t_jt, NULL),
                            mk_scan_jit(g_t_ji, NULL));
        APlan* pf = mk_filter(p2, f);
        TS sb;
        CK(run_serial(g_db, pf, &sb) == A_OK, "A13 full-filter rc");
        /* (3,0) outer-unmatched and (1,0) swept — both carry v==0 */
        CK(sb.n == 2, "A13 full-filter rows %llu want 2",
           (unsigned long long)sb.n);
        if (sb.n == 2){
            CK(sb.k[0] == 3 && sb.v[0] == 0, "A13 filter row0 (3,0)");
            CK(sb.k[1] == 1 && sb.v[1] == 0, "A13 filter row1 (1,0)");
        }
        ts_free(&sb);
        plan_free(pf);
    }
    printf("    A13: FULL's NL arm == brute-force oracle (5 rows, sweep "
           "last); the composite carry extends to the null-extended "
           "sides\n");
    SEC("A13 FULL OUTER executor channel (NL arm + the carry law)");
}

static int s15_env_registry(void){
    AEnv* e = a_env_sim_new(g_seed ^ 0xE49, 5);
    CK(e != NULL, "e49 env");
    enum { N = 40 };                        /* > 24 and > the first doubling */
    AFile f[N];
    char path[32];
    for (u32 i = 0; i < N; i++){
        snprintf(path, sizeof path, "/e49-%u.alog", i);
        int rc = e->file_open(e, &f[i], path, 64);
        CK(rc == A_OK, "e49 open %u rc=%d (the silent cap used to let "
           "this succeed UNTRACKED)", i, rc);
    }
    CK(e->nfiles == N, "e49 nfiles %u want %d (every open registered)",
       e->nfiles, (int)N);
    CK(e->file_cap >= N, "e49 cap %u", e->file_cap);

    /* churn: close half, reopen them — the registry count must stay
     * exact (close removes by swap-pop) */
    for (u32 i = 0; i < N; i += 2)
        e->file_close(e, &f[i]);
    CK(e->nfiles == N / 2, "e49 after closes nfiles %u want %d",
       e->nfiles, N / 2);
    for (u32 i = 0; i < N; i += 2){
        snprintf(path, sizeof path, "/e49-%u.alog", i);
        CK(e->file_open(e, &f[i], path, 64) == A_OK, "e49 reopen %u", i);
    }
    CK(e->nfiles == N, "e49 after reopen nfiles %u want %d",
       e->nfiles, (int)N);

    /* the crash walk is the sim_fs table (independent of the registry):
     * 40 registered handles, N distinct persisted files */
    CK(a_sim_file_count(e) == N, "e49 sim_fs count %u want %d",
       a_sim_file_count(e), (int)N);

    /* teardown closes EVERYTHING registered — pre-fix the files past 24
     * were never in the loop. a_env_free leaves nfiles==0; the sim fs
     * destroy then frees the persisted store (ASan-clean under the
     * debug battery). */
    a_env_free(e);

    /* a fresh env: the doubling path from zero, plus a close-everything
     * sweep through a_env_free (exercises the grown-array free) */
    AEnv* e2 = a_env_sim_new(g_seed ^ 0xE49, 6);
    CK(e2 != NULL, "e49 env2");
    AFile g2[N];
    for (u32 i = 0; i < N; i++){
        snprintf(path, sizeof path, "/e49b-%u.alog", i);
        CK(e2->file_open(e2, &g2[i], path, 64) == A_OK, "e49 open2 %u", i);
    }
    CK(e2->nfiles == N, "e49b nfiles");
    a_env_free(e2);
    printf("    engine-49: %d files registered, churned and torn down "
           "through one env (the 24-slot silent cap is gone)\n", (int)N);
    SEC("engine-49 env file registry growth (no silent cap)");
}

/* ============ 16. engine-05 — the refused send must not burn a seq =========
 * a_transport_send took next_send_seq BEFORE the two fallible steps
 * (frame encode, tx-slot malloc): the TOOBIG/ENOMEM paths returned with
 * the sequence burned and no TXBuf recorded — the receiver's expect_seq
 * stalled at the gap forever and no retransmit could ever fill it. One
 * failed send wedged the one-way stream permanently. The fix builds the
 * frame first and commits the seq only once the bytes exist. Two
 * transports wired through one sim env: the refused (oversize) send,
 * then valid traffic — every frame must still deliver, in order. */

#define E05_Q 64
typedef struct E05Frame { u8* buf; u32 len; u32 dst; } E05Frame;
static E05Frame e05_q[E05_Q];
static u32 e05_qh, e05_qt;
static u32 e05_nrecv;
static u64 e05_recv_sum;

static int e05_send(AEnv* env, u32 dst, const void* buf, u32 len){
    (void)env;
    if (e05_qt - e05_qh == E05_Q) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    e05_q[e05_qt % E05_Q].buf = cp;
    e05_q[e05_qt % E05_Q].len = len;
    e05_q[e05_qt % E05_Q].dst = dst;
    e05_qt++;
    return A_OK;
}

static void e05_recv(void* ctx, u32 src, u32 stream, u16 mtype,
                     const u8* payload, u32 len){
    (void)ctx; (void)src; (void)stream; (void)mtype;
    e05_nrecv++;
    if (len == 8) e05_recv_sum += a_get_le64(payload);
}

static int s16_transport_seq(void){
    AEnv* e = a_env_sim_new(g_seed ^ 0xE05, 7);
    CK(e != NULL, "e05 env");
    e->send = e05_send;
    e05_qh = e05_qt = 0;
    e05_nrecv = 0;
    e05_recv_sum = 0;

    ATransport* x1 = a_transport_new(e, 1, NULL, e05_recv);
    ATransport* x2 = a_transport_new(e, 2, NULL, e05_recv);
    CK(x1 && x2, "e05 transports");

    /* the refused send: payload one byte past the frame domain */
    static u8 big[A_MAX_PAYLOAD + 1];
    memset(big, 0x5A, sizeof big);
    int rc = a_transport_send(x1, 2, 0, 0x11, big, sizeof big);
    CK(rc == A_ERR_TOOBIG, "e05 oversize rc=%d (want TOOBIG)", rc);
    /* nothing hit the wire for the refused frame */
    CK(e05_qt == e05_qh, "e05 no frame queued for the refused send "
       "(%u queued)", e05_qt - e05_qh);

    /* valid traffic must still flow: seq 0 was NOT burned (pre-fix the
     * first valid frame carried seq 1, x2 expected 0 and held every
     * frame forever — zero deliveries) */
    for (u64 i = 1; i <= 3; i++){
        u64 v = i * 100;
        int src = a_transport_send(x1, 2, 0, 0x11, (const u8*)&v, 8);
        CK(src == A_OK, "e05 send %llu rc=%d", (unsigned long long)i, src);
    }
    /* drain both directions (frames + PM_ACKs) */
    for (int round = 0; round < 8 && e05_qh != e05_qt; round++){
        while (e05_qh != e05_qt){
            E05Frame f = e05_q[e05_qh % E05_Q];
            e05_qh++;
            if (f.dst == 2) a_transport_input(x2, 1, f.buf, f.len);
            else            a_transport_input(x1, 2, f.buf, f.len);
            free(f.buf);
        }
        e->now_us += 1000;
        a_transport_tick(x1, e->now_us);
        a_transport_tick(x2, e->now_us);
    }
    CK(e05_nrecv == 3, "e05 deliveries %u want 3 (the burned seq wedged "
       "the stream pre-fix: x2 held everything against expect_seq=0)",
       e05_nrecv);
    CK(e05_recv_sum == 600, "e05 payload sum %llu want 600",
       (unsigned long long)e05_recv_sum);

    /* the stream keeps working after the refusal: more frames, more
     * deliveries, and the ack drain retires the window */
    for (u64 i = 4; i <= 6; i++){
        u64 v = i * 100;
        CK(a_transport_send(x1, 2, 0, 0x11, (const u8*)&v, 8) == A_OK,
           "e05 send2 %llu", (unsigned long long)i);
    }
    for (int round = 0; round < 8 && e05_qh != e05_qt; round++){
        while (e05_qh != e05_qt){
            E05Frame f = e05_q[e05_qh % E05_Q];
            e05_qh++;
            if (f.dst == 2) a_transport_input(x2, 1, f.buf, f.len);
            else            a_transport_input(x1, 2, f.buf, f.len);
            free(f.buf);
        }
        e->now_us += 1000;
        a_transport_tick(x1, e->now_us);
        a_transport_tick(x2, e->now_us);
    }
    CK(e05_nrecv == 6, "e05 later deliveries %u want 6", e05_nrecv);
    CK(e05_recv_sum == 2100, "e05 later sum %llu want 2100",
       (unsigned long long)e05_recv_sum);

    /* residual queued frames (unacked retransmit backups) — free via tick
     * teardown path */
    while (e05_qh != e05_qt){ E05Frame f = e05_q[e05_qh % E05_Q]; e05_qh++; free(f.buf); }
    a_transport_free(x1);
    a_transport_free(x2);
    a_env_free(e);
    printf("    engine-05: the refused oversize send burns no sequence; "
           "the stream delivers 6/6 frames in order after it\n");
    SEC("engine-05 transport seq reserved on success only");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    printf("test_qcorrect: seed %llx (avx2=%d)\n",
           (unsigned long long)g_seed, a_jit_has_avx2());
    setvbuf(stdout, NULL, _IONBF, 0);

    g_env = a_env_sim_new(0x0A11EC7, 900 + g_seed);
    if (!g_env){ printf("FAIL: sim env\n"); return 1; }
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 8192;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 18;
    g_db = a_db_open(g_env, "/qcdb", &cfg);
    if (!g_db){ printf("FAIL: open db\n"); return 1; }

    AParallelCfg pc;
    memset(&pc, 0, sizeof pc);
    pc.workers = 4;
    pc.queue_depth = 16;
    g_par = a_parallel_init(&pc);
    if (!g_par){ printf("FAIL: parallel init\n"); return 1; }

    int rc = 0;
    if (s1_avg_differential()) rc = 1;
    else if (s2_blend_audit()) rc = 1;
    else if (s3_mod2k()) rc = 1;
    else if (s4_star_guard()) rc = 1;
    else if (s5_vstack_peak()) rc = 1;
    else if (s6_neg_pool()) rc = 1;
    else if (s7_like32()) rc = 1;
    else if (s8_inlist()) rc = 1;
    else if (s9_parallel_like()) rc = 1;
    else if (s10_xjit_shapes()) rc = 1;
    else if (s11_join_tag_aggs()) rc = 1;
    else if (s12_fusion_topk()) rc = 1;
    else if (s13_interp_stop()) rc = 1;
    else if (s14_sum_overflow()) rc = 1;
    else if (s19_null_channel()) rc = 1;
    else if (s20_outer_full()) rc = 1;
    else if (s15_env_registry()) rc = 1;
    else if (s16_transport_seq()) rc = 1;
    else if (s18_alpha_frozen()) rc = 1;
    (void)rc;

    a_parallel_free(g_par);
    a_db_close(g_db);
    a_env_free(g_env);
    for (u32 i = 0; i < g_nds; i++){ free(g_ds[i].k); free(g_ds[i].v); }
    printf("test_qcorrect: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

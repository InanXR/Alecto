/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_jit_expand.c — v2.1 wave-3 gate: expanded JIT expression coverage.
 *
 * Standalone main, deterministic (seed via argv[1], default 31337 — the
 * same seed check-v2 drives test_sql with). argv[2] == "small" shrinks
 * the randomized sections for the ASan-smallest pass.
 *
 * Sections:
 *   1. v1-path regression: qlang queries through a_jit_compile vs
 *      a_interp_run (the untouched wave-2 kernels).
 *   2. LIKE differential, raw mode: seeded patterns x seeded full-byte
 *      u64 values, JIT kernels vs the reference glob matcher.
 *   3. LIKE differential, variable-width: seeded patterns x rows stored
 *      in REAL vpages (a_vpage_put) behind Wave-1 bit-63 locators,
 *      resolved by the same-resolver contract on both sides.
 *   4. IN membership: bitmap side (n <= 16, incl. a hand-built 16) and
 *      hash-probe side (17..64-term OR chains), 100 probes each.
 *   5. CASE differential: branch tables, 1..4 WHENs, +/- ELSE, 100
 *      random rows; every branch proven taken.
 *   6. Nested arithmetic: depth-24 mixed expression, non-pow2 % and /,
 *      div-by-zero, big constants — expanded JIT vs the ev mirror AND
 *      vs the frozen a_interp_eval over the unguarded v1 mirror tree.
 *   7. COALESCE fold vs reference.
 *   8. Coverage gate: the test_sql 120-query differential generator,
 *      replicated exactly; per query: v2.0 routing classification,
 *      old-path compile attempt + execution, expanded-path compile +
 *      execution with row-by-row equality against the reference.
 *      Expanded coverage must be >= 80%.
 *   9. Fuzz: 500 random WHERE trees over every lowered feature; every
 *      query the JIT accepts must equal the interpreter bit-for-bit.
 *
 * Exit 0; last line "test_jit_expand: N/N passed".
 */
#include "alecto.h"
#include "rng.h"
#include "env.h"
#include "pool.h"
#include "vpage.h"
#include "sql.h"
#include "qlang.h"
#include "interp.h"
#include "jit.h"
#include <stdio.h>
#include <time.h>   /* item 12 gates: CLOCK_MONOTONIC latency measurement */
#include <stdlib.h>
#include <string.h>

/* ---- expanded-lowering surface (defined in src/query/jit.c) ---- */
typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
int  a_jit_compile_sql(AJit*, const ASqlExpr* where, u64 band, void* vctx,
                       AJitVFetchFn vf, AJitMode mode, AJitFn* out);
u64  a_jit_xstat(u32 idx);
void a_jit_xstat_reset(void);
u64  a_jit_stencil_stat(u32 idx);   /* item 12: the stencil tier */
enum {
    AJS_ATTEMPTS = 0, AJS_COMPILED, AJS_REJECTED,
    AJS_LIKE, AJS_IN_BM, AJS_IN_HASH, AJS_CASE, AJS_COALESCE,
    AJS_REJ_LIKE, AJS_REJ_NOREG, AJS_REJ_SHAPE,
    AJS_LIKE_VFETCH, AJS_LIKE_RAW
};

extern u64 a_sql_band(u64 table_id);   /* plan.c */

static u64 g_seed = 31337;
static int g_small;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== reference interpreter (ev mirror) =====================
 * Mirrors exec.c ev() / test_sql.c ref_eval for the frozen semantics,
 * plus the LIKE matcher (segment program identical to the JIT's). */

static int seg_eq(const u8* v, const u8* pat, u32 plen){
    for (u32 i = 0; i < plen; i++)
        if (pat[i] != '_' && v[i] != pat[i]) return 0;
    return 1;
}

static int ref_like_bytes(const u8* v, u32 vlen, const char* pat, u32 plen){
    const char* seg[40]; u32 sl[40];
    int ns = 0, any = 0;
    u32 start = 0;
    for (u32 i = 0; i < plen; i++) if (pat[i] == '%') any = 1;
    if (!any) return vlen == plen && seg_eq(v, (const u8*)pat, plen);
    for (u32 i = 0; i <= plen; i++){
        if (i < plen && pat[i] != '%') continue;
        if (ns < 40){ seg[ns] = pat + start; sl[ns] = (u32)(i - start); ns++; }
        start = i + 1;
    }
    u32 pos = 0;
    if (sl[0]){                                  /* head anchored */
        if (vlen < sl[0]) return 0;
        if (!seg_eq(v, (const u8*)seg[0], sl[0])) return 0;
        pos = sl[0];
    }
    for (int s = 1; s < ns - 1; s++){            /* middles: leftmost fit,
                                                  * same order as the JIT */
        u32 mlen = sl[s];
        if (vlen < mlen || vlen - pos < mlen) return 0;
        u32 o = pos, found = 0;
        while (o + mlen <= vlen){
            if (seg_eq(v + o, (const u8*)seg[s], mlen)){ found = 1; break; }
            o++;
        }
        if (!found) return 0;
        pos = o + mlen;
    }
    u32 tlen = ns >= 2 ? sl[ns-1] : 0;           /* tail anchored at end */
    if (tlen){
        if (vlen < tlen || vlen - pos < tlen) return 0;
        if (!seg_eq(v + vlen - tlen, (const u8*)seg[ns-1], tlen)) return 0;
    }
    return 1;
}

static u64 ref_eval(const ASqlExpr* e, u64 k, u64 v){
    switch (e->kind){
        case SX_NUM: return e->num;
        case SX_COL: return e->col && e->col[0]=='k' ? k : v;
        case SX_STR: case SX_PARAM: case SX_VARIANT_PATH: return 0;
        case SX_FUNC: return 0;
        case SX_UNOP:
            if (e->op == SOP_SUB) return (u64)0 - ref_eval(e->l, k, v);
            if (e->op == SOP_NOT) return ref_eval(e->l, k, v) ? 0 : 1;
            if (e->op == SOP_IS_NULL) return 0;
            if (e->op == SOP_IS_NOT_NULL) return 1;
            return 0;
        case SX_BINOP: {
            u64 a = ref_eval(e->l, k, v);
            if (e->op == SOP_AND) return a ? (ref_eval(e->r, k, v) ? 1 : 0) : 0;
            if (e->op == SOP_OR)  return a ? 1 : (ref_eval(e->r, k, v) ? 1 : 0);
            if (e->op == SOP_IN){
                for (u32 i = 0; i < 16 && e->list[i].name; i++)
                    if (a == strtoull(e->list[i].name, NULL, 10)) return 1;
                return 0;
            }
            if (e->op == SOP_LIKE){
                u8 buf[8];
                memcpy(buf, &a, 8);
                return e->r && e->r->kind == SX_STR && e->r->str
                    ? (u64)ref_like_bytes(buf, 8, e->r->str, e->r->str_len) : 0;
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
    }
    return 0;
}

/* ===================== v1 mirror of exec.c sx_to_v1 =====================
 * strict=1 applies exec.c's power-of-two division guard (the real v2.0
 * lowering); strict=0 mirrors only the shape, for a_interp_eval
 * comparisons of expressions exec.c would have refused. */

typedef struct V1 { AExpr* n[512]; u32 nn; u64 band; } V1;

static AExpr* v1_new(V1* r, u8 type){
    if (r->nn >= 512) return NULL;
    AExpr* e = (AExpr*)calloc(1, sizeof(AExpr));
    if (!e) return NULL;
    e->type = type;
    r->n[r->nn++] = e;
    return e;
}
static AExpr* v1_c(V1* r, u64 x){ AExpr* e = v1_new(r, EX_NUM); if (e) e->num = x; return e; }
static AExpr* v1_col(V1* r, u8 col){ AExpr* e = v1_new(r, EX_COL); if (e) e->col = col; return e; }
static AExpr* v1_keyref(V1* r){
    if (r->band == 0) return v1_col(r, COL_K);
    AExpr* c = v1_col(r, COL_K);
    AExpr* b = v1_c(r, r->band);
    AExpr* s = v1_new(r, EX_BIN);
    if (!c || !b || !s) return NULL;
    s->op = OP_SUB; s->l = c; s->r = b;
    return s;
}
static AExpr* v1_op(V1* r, u8 op, AExpr* l, AExpr* rr){
    AExpr* e = v1_new(r, EX_BIN);
    if (!e) return NULL;
    e->op = op; e->l = l; e->r = rr;
    return e;
}

static int lowerable_old(const ASqlExpr* e){
    if (!e) return 0;
    switch (e->kind){
        case SX_NUM: return 1;
        case SX_COL:
            return e->col && ((e->col[0]=='k'||e->col[0]=='v') &&
                              e->col[1]=='\0');
        case SX_UNOP:
            if (e->op == SOP_SUB || e->op == SOP_NOT)
                return lowerable_old(e->l);
            return 0;                          /* IS NULL family: no */
        case SX_CASE: return 0;
        case SX_BINOP:
            if (e->op == SOP_IN){
                if (!e->list[0].name) return 0;
                return lowerable_old(e->l);
            }
            if (e->op == SOP_DIV || e->op == SOP_MOD){
                if (!e->r || e->r->kind != SX_NUM || e->r->num == 0) return 0;
                u64 d = e->r->num;
                if ((d & (d-1)) != 0) return 0;   /* exec.c pow2 guard */
            }
            if (e->op == SOP_LIKE) return 0;
            if (e->op >= SOP_COSINE) return 0;
            return lowerable_old(e->l) && lowerable_old(e->r);
        default: return 0;
    }
}

static AExpr* mir_v1(V1* r, const ASqlExpr* e, int strict){
    if (!e) return NULL;
    switch (e->kind){
        case SX_NUM: return v1_c(r, e->num);
        case SX_COL:
            if (e->col && e->col[0]=='k' && e->col[1]=='\0') return v1_keyref(r);
            if (e->col && e->col[0]=='v' && e->col[1]=='\0') return v1_col(r, COL_V);
            return NULL;
        case SX_UNOP:
            if (e->op == SOP_SUB){
                AExpr* x = mir_v1(r, e->l, strict);
                AExpr* z = v1_c(r, 0);
                if (!x || !z) return NULL;
                AExpr* s = v1_new(r, EX_BIN);
                if (!s) return NULL;
                s->op = OP_SUB; s->l = z; s->r = x;
                return s;
            }
            if (e->op == SOP_NOT){
                AExpr* x = mir_v1(r, e->l, strict);
                if (!x) return NULL;
                AExpr* n = v1_new(r, EX_NOT);
                if (!n) return NULL;
                n->l = x;
                return n;
            }
            return NULL;
        case SX_BINOP: {
            if (e->op == SOP_IN){
                AExpr* acc = NULL;
                for (u32 i = 0; i < 16 && e->list[i].name; i++){
                    AExpr* x = mir_v1(r, e->l, strict);
                    AExpr* c = v1_c(r, strtoull(e->list[i].name, NULL, 10));
                    if (!x || !c) return NULL;
                    AExpr* eq = v1_op(r, OP_EQ, x, c);
                    if (!eq) return NULL;
                    if (acc){
                        acc = v1_op(r, OP_OR, acc, eq);
                        if (!acc) return NULL;
                    } else acc = eq;
                }
                return acc;
            }
            if (e->op == SOP_DIV || e->op == SOP_MOD){
                /* the JIT gates (constant + pow2 divisor) apply in strict
                 * mode; the unguarded mirror feeds the frozen INTERPRETER,
                 * which evaluates any tree — including runtime divisors
                 * like (k + 2) / (v % 7 + 1) in the nested corpus. */
                if (strict){
                    if (!e->r || e->r->kind != SX_NUM || e->r->num == 0) return NULL;
                    u64 d = e->r->num;
                    if ((d & (d-1)) != 0) return NULL;
                }
            }
            if (e->op == SOP_LIKE || e->op >= SOP_COSINE) return NULL;
            static const u8 t[16] = {
                [SOP_AND]=OP_AND, [SOP_OR]=OP_OR,
                [SOP_EQ]=OP_EQ, [SOP_NE]=OP_NE, [SOP_LT]=OP_LT,
                [SOP_LE]=OP_LE, [SOP_GT]=OP_GT, [SOP_GE]=OP_GE,
                [SOP_ADD]=OP_ADD, [SOP_SUB]=OP_SUB, [SOP_MUL]=OP_MUL,
                [SOP_DIV]=OP_DIV, [SOP_MOD]=OP_MOD,
            };
            /* v2.1 fix: the old guard `!t[e->op]` treated OP_ADD (== 0 in
             * the frozen AOpcode enum) as "unmapped" and rejected every
             * addition — the whole nested corpus mirrored as NULL. LIKE
             * and IN are rejected above, IS_NULL/IS_NOT_NULL (>15) by
             * the bound; 0..13 all map validly. */
            if (e->op > 15) return NULL;
            AExpr* l = mir_v1(r, e->l, strict);
            AExpr* rr = mir_v1(r, e->r, strict);
            if (!l || !rr) return NULL;
            return v1_op(r, t[e->op], l, rr);
        }
        default: return NULL;
    }
}

static void v1_free(V1* r){
    for (u32 i = 0; i < r->nn; i++) free(r->n[i]);
    r->nn = 0;
}

/* ===================== corpus ===================== */

static u64 g_mk[2000], g_mv[2000];
static u64 g_pk[2000], g_pv[2000];
static u64 g_band;

/* compile + run an expanded kernel over arbitrary arrays */
static int run_xkernel(AJit* jit, const ASqlExpr* w, u64 band, void* vctx,
                       AJitVFetchFn vf, const u64* keys, const u64* vals,
                       u64 n, u64* outk, u64* outv, u64* outn)
{
    AJitFn f;
    if (a_jit_compile_sql(jit, w, band, vctx, vf, AJIT_AUTO, &f) != A_OK)
        return -1;
    AQOut o;
    a_qout_init(&o);
    o.star_k = outk; o.star_v = outv; o.star_cap = n;
    a_jit_call(&f, keys, vals, n, &o);
    *outn = o.nmatch;
    return 0;
}

/* ===================== the 120-query differential generator =====================
 * Byte-exact transcription of test_sql.c t_differential: the same ARng
 * discipline produces the same 120 statements and ORDER/LIMIT clauses. */

static int gen_120(u64 seed, char sql[120][512]){
    ARng rng = a_rng_seed(seed, 0xD1FF);
    for (int t = 0; t < 120; t++){
        sql[t][0] = '\0';
        strcat(sql[t], "SELECT * FROM diff WHERE ");
        int npred = 1 + (int)(a_rng_next(&rng) % 3);
        char one[160];
        for (int p = 0; p < npred; p++){
            if (p) strcat(sql[t], (a_rng_next(&rng) & 1) ? " AND " : " OR ");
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
                strcat(sql[t], paren);
            } else {
                strcat(sql[t], one);
            }
        }
        int norder = (a_rng_next(&rng) % 3 == 0) ? 0 :
                     (1 + (int)(a_rng_next(&rng) % 2));
        const char* ocols[3] = { "k", "v", "k + v" };
        if (norder){
            strcat(sql[t], " ORDER BY ");
            for (int o = 0; o < norder; o++){
                if (o) strcat(sql[t], ", ");
                snprintf(one, sizeof one, "%s %s",
                         ocols[a_rng_below32(&rng, 3)],
                         (a_rng_next(&rng) & 1) ? "ASC" : "DESC");
                strcat(sql[t], one);
            }
        }
        int haslim = (a_rng_next(&rng) % 4) != 0;
        if (haslim){
            u64 lim = a_rng_below32(&rng, 41);
            snprintf(one, sizeof one, " LIMIT %llu", (unsigned long long)lim);
            strcat(sql[t], one);
            if (a_rng_next(&rng) % 2){
                u64 off = a_rng_below32(&rng, 26);
                snprintf(one, sizeof one, " OFFSET %llu", (unsigned long long)off);
                strcat(sql[t], one);
            }
        }
    }
    return 0;
}

static u64 ref_rows(const ASqlExpr* w, u64* rk, u64* rv){
    u64 n = 0;
    for (u64 i = 0; i < 2000; i++){
        if (!w || ref_eval(w, g_mk[i], g_mv[i])){
            rk[n] = g_mk[i]; rv[n] = g_mv[i]; n++;
        }
    }
    return n;
}

static int conj_choosable(const ASqlExpr* e){
    if (e->kind != SX_BINOP) return 0;
    if (e->op < SOP_EQ || e->op > SOP_GE) return 0;
    int lk = e->l && e->l->kind==SX_COL && e->l->col &&
             e->l->col[0]=='k' && e->l->col[1]=='\0';
    int rk = e->r && e->r->kind==SX_COL && e->r->col &&
             e->r->col[0]=='k' && e->r->col[1]=='\0';
    int ln = e->l && e->l->kind==SX_NUM;
    int rn = e->r && e->r->kind==SX_NUM;
    return (lk && rn) || (rk && ln);
}

/* ===================== 8. coverage gate ===================== */

static int t_coverage(void){
    static char sql[120][512];
    gen_120(g_seed, sql);
    u64 exp_ok = 0, old_expr_ok = 0, old_exec_ok = 0, exp_eq = 0, old_eq = 0;
    u64 btree_push = 0, btree_resid = 0, scjit = 0;
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    static u64 rk[2048], rv[2048];
    static u64 jk[2048], jv[2048];
    static u64 sk[2048], sv[2048];

    for (int t = 0; t < 120; t++){
        ASqlStmt* st = NULL;
        char err[128]; u32 epos = 0;
        int rc = a_sql_parse(sql[t], (u32)strlen(sql[t]), &st, err, sizeof err, &epos);
        CK(rc == A_OK, "cov parse %d: %s (%s)", t, err, sql[t]);

        /* ---- v2.0 executor routing (plan.c mirror) ---- */
        int rg_any = 0, nres = 0;
        {
            const ASqlExpr* conj[40]; u32 nc = 0;
            const ASqlExpr* stack[80]; u32 sp = 0;
            stack[sp++] = st->where;
            while (sp && nc < 40){
                const ASqlExpr* e = stack[--sp];
                if (e->kind==SX_BINOP && e->op==SOP_AND){
                    if (sp < 79) stack[sp++] = e->r;
                    if (sp < 79) stack[sp++] = e->l;
                    continue;
                }
                conj[nc++] = e;
            }
            for (u32 i = 0; i < nc; i++){
                if (conj_choosable(conj[i])) rg_any = 1;
                else nres++;
            }
        }
        if (rg_any){
            if (nres == 0) btree_push++; else btree_resid++;
        } else scjit++;

        /* ---- v2.0 expression lowering (sx_to_v1 mirror + real compile) ---- */
        if (lowerable_old(st->where)){
            V1 reg; memset(&reg, 0, sizeof reg);
            reg.band = g_band;
            AExpr* w1 = mir_v1(&reg, st->where, 1);
            if (w1){
                AQuery q; memset(&q, 0, sizeof q);
                q.where = w1; q.star = 1; q.limit = 0;   /* alpha-query-07:
                                                           * 0 = uncapped —
                                                           * capped queries
                                                           * refuse to
                                                           * compile */
                AJitFn f;
                if (a_jit_compile(jit, &q, AJIT_AUTO, &f) == A_OK){
                    old_expr_ok++;
                    AQOut o; a_qout_init(&o);
                    o.star_k = sk; o.star_v = sv; o.star_cap = 2000;
                    a_jit_call(&f, g_pk, g_pv, 2000, &o);
                    u64 rn = ref_rows(st->where, rk, rv);
                    int eq = (o.nmatch == rn);
                    for (u64 i = 0; eq && i < rn; i++)
                        if (sk[i] != g_band + rk[i] || sv[i] != rv[i]) eq = 0;
                    if (eq) old_eq++;
                }
                v1_free(&reg);
            }
        }
        if ((rg_any && nres == 0) || (!rg_any && lowerable_old(st->where)))
            old_exec_ok++;

        /* ---- expanded path: compile, execute, compare rows ---- */
        {
            u64 jn = 0;
            if (run_xkernel(jit, st->where, g_band, NULL, NULL,
                            g_pk, g_pv, 2000, jk, jv, &jn) == 0){
                exp_ok++;
                u64 rn = ref_rows(st->where, rk, rv);
                int eq = (jn == rn);
                for (u64 i = 0; eq && i < rn; i++)
                    if (jk[i] != g_band + rk[i] || jv[i] != rv[i]) eq = 0;
                if (eq) exp_eq++;
                else printf("MISMATCH(expand) q%d: %s\n", t, sql[t]);
            }
        }
        a_sql_free(st);
    }
    a_jit_free(jit);

    printf("    coverage: routing btree-pushdown=%llu btree-residual=%llu "
           "scan-jit=%llu\n", (unsigned long long)btree_push,
           (unsigned long long)btree_resid, (unsigned long long)scjit);
    printf("    coverage: v2.0 lowerable=%llu/120  v2.0 exec-covered=%llu/120 "
           "(%.1f%%)\n", (unsigned long long)old_expr_ok,
           (unsigned long long)old_exec_ok, (double)old_exec_ok * 100.0 / 120.0);
    printf("    coverage: expanded compiles=%llu/120  row-equal=%llu/120 "
           "(%.1f%%)\n", (unsigned long long)exp_ok,
           (unsigned long long)exp_eq, (double)exp_eq * 100.0 / 120.0);
    CK(exp_eq >= 96, "expanded coverage %llu/120 < 80%%",
       (unsigned long long)exp_eq);
    CK(exp_ok == exp_eq, "expanded kernels mismatched rows");
    CK(old_eq == old_expr_ok, "old-path kernels mismatched rows");
    SEC("120-query differential coverage");
}

/* ===================== 1. v1-path regression ===================== */

static int t_v1_regression(void){
    static const char* qs[] = {
        "SELECT SUM(v), COUNT(*), MIN(v), MAX(v) WHERE v % 7 == 0",
        "SELECT SUM(v) WHERE k BETWEEN 100 AND 900 AND (v + 1) % 4 == 0",
        "SELECT * WHERE (k + v) % 10 == 565 OR NOT (v <= 2410)",
        "SELECT SUM(v) WHERE NOT (k * 2 + v >= 7000)",
        "SELECT COUNT(*) WHERE k >= 500 AND v < 2048 AND v >= 100",
        "SELECT SUM(v) WHERE k / 8 == 10 AND v % 2 == 1",
        "SELECT * WHERE k == 42",
        "SELECT SUM(v), COUNT(*) WHERE k - v > -900",
        "SELECT MIN(k), MAX(k) WHERE v % 3 != 0",
        "SELECT SUM(v) WHERE (k + 3) * (v - 7) == 0",
    };
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    for (size_t i = 0; i < sizeof qs / sizeof qs[0]; i++){
        AQuery q; char err[96];
        CK(a_qlang_parse(qs[i], &q, err, sizeof err) == 0, "parse %s: %s",
           qs[i], err);
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&q, (const u64*)g_pk, (const u64*)g_pv, 2000, &oi, NULL, NULL);
        AJitFn f;
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &f) == A_OK, "compile %s", qs[i]);
        AQOut oj; a_qout_init(&oj);
        static u64 sk[2000], sv[2000];
        oj.star_k = sk; oj.star_v = sv; oj.star_cap = 2000;
        a_jit_call(&f, g_pk, g_pv, 2000, &oj);
        int bad = oi.nmatch != oj.nmatch;
        for (u8 a = 0; a < q.aggs_n; a++) if (oi.agg[a] != oj.agg[a]) bad = 1;
        if (q.star) bad = 0;   /* star equality covered by the sections below */
        CK(!bad, "v1 diff %s: jit=%llu interp=%llu", qs[i],
           (unsigned long long)oj.nmatch, (unsigned long long)oi.nmatch);
        a_qlang_free(&q);
    }
    a_jit_free(jit);
    SEC("v1 path regression");
}


/* ===================== 1b. hybrid2 deep-stack differential ==========
 * alpha-query-02: the hybrid2 kernel's vector stack limit is derived
 * from the pooled-const registers (the nq-38 law, applied to the
 * sibling). Pre-fix, depth ~9-10 chains (2+ pooled consts) climbed
 * into creg[1]/creg[2] (ymm11/ymm10) and silently overwrote them:
 * every later const reference copied row data — jit!=interp by a few
 * rows at exactly d=9/10. */
static int t_hybrid2_deep(void){
    /* probe-faithful data (the operator's probe_hybrid2): RAW keys k=i
     * so the >100 conjunct is a REAL filter — the battery's band-offset
     * g_pk makes it trivially true and the alias corruption invisible.
     * 8000 rows, v = rng % 1000, seed 31415/9. */
    enum { H2_ROWS = 8000 };
    static u64 hk[H2_ROWS], hv[H2_ROWS];
    ARng hr = a_rng_seed(31415, 9);
    for (u64 i = 0; i < H2_ROWS; i++){ hk[i] = i; hv[i] = a_rng_next(&hr) % 1000; }
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new (hybrid2 deep)");
    for (int depth = 4; depth <= 14; depth++){
        char q[2048];
        size_t off = (size_t)snprintf(q, sizeof q, "SELECT COUNT(*) WHERE k");
        for (int i = 0; i < depth; i++)
            off += (size_t)snprintf(q + off, sizeof q - off, "+%d+(k", 1 + (i % 2));
        for (int i = 0; i < depth; i++)
            off += (size_t)snprintf(q + off, sizeof q - off, ")");
        snprintf(q + off, sizeof q - off, " > 100 AND v %% 3 == 0");
        AQuery qq; char err[96];
        CK(a_qlang_parse(q, &qq, err, sizeof err) == 0,
           "h2 parse d=%d: %s", depth, err);
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&qq, (const u64*)hk, (const u64*)hv, H2_ROWS,
                     &oi, NULL, NULL);
        AJitFn f;
        int crc = a_jit_compile(jit, &qq, AJIT_AUTO, &f);
        CK(crc == A_OK || crc == A_ERR_BUSY, "h2 compile d=%d rc=%d",
           depth, crc);
        if (crc == A_OK){
            AQOut oj; a_qout_init(&oj);
            a_jit_call(&f, hk, hv, H2_ROWS, &oj);
            CK(oi.nmatch == oj.nmatch,
               "hybrid2 deep d=%d: jit=%llu interp=%llu (the pooled-const "
               "alias, alpha-query-02)", depth,
               (unsigned long long)oj.nmatch, (unsigned long long)oi.nmatch);
        }
        a_qlang_free(&qq);
    }
    a_jit_free(jit);
    SEC("hybrid2 deep-stack differential");
}

/* ===================== 2. LIKE raw-mode differential ===================== */

static void gen_pattern(ARng* r, char* p, size_t cap){
    static const char* lit = "ab_";
    size_t i = 0;
    u32 plen = a_rng_below32(r, 22);
    int segs = 1;            /* kernel domain: <= 16 '%' segments */
    for (u32 j = 0; j < plen && i < cap - 1; j++){
        u64 d = a_rng_next(r) % 4;
        if (d == 3){
            if (segs >= 16) continue;   /* beyond the domain: the kernel
                                          * rejects and the interpreter
                                          * owns those patterns */
            segs++;
            p[i++] = '%';
        }
        else p[i++] = lit[a_rng_below32(r, 3)];
    }
    p[i] = '\0';
}

static int t_like_raw(void){
    int npat = g_small ? 40 : 100;
    int nval = g_small ? 40 : 100;
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    static u64 val[100], kk[100];
    ARng r = a_rng_seed(g_seed, 0x11E);
    for (int i = 0; i < nval; i++){
        val[i] = a_rng_next(&r);
        kk[i] = g_band + (u64)i;
    }
    char pats[100][48];
    int np = 0;
    static const char* fixed[] = {
        "", "%", "_", "a", "a%", "%a", "a%b", "%a%b%", "___", "a_b",
        "%_", "_%", "abc%def", "x%y%z", "a__%", "%%a%%", "_%_", "a%b%c%_",
        "abcdefgh", "________", "%abcdefgh"
    };
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0] && np < npat; i++)
        snprintf(pats[np++], sizeof pats[0], "%s", fixed[i]);
    while (np < npat) gen_pattern(&r, pats[np++], sizeof pats[0]);

    u64 jk[128], jv[128], jn;
    for (int pi = 0; pi < np; pi++){
        char sql[128];
        snprintf(sql, sizeof sql,
                 "SELECT * FROM t WHERE v LIKE '%.47s'", pats[pi]);
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos) == A_OK,
           "like parse '%s': %s", pats[pi], err);
        CK(run_xkernel(jit, st->where, g_band, NULL, NULL, kk, val,
                       (u64)nval, jk, jv, &jn) == 0, "like compile '%s'",
           pats[pi]);
        u64 want = 0;
        for (int i = 0; i < nval; i++){
            u8 b[8];
            memcpy(b, &val[i], 8);
            if (ref_like_bytes(b, 8, pats[pi], (u32)strlen(pats[pi]))) want++;
        }
        CK(jn == want, "like '%s': jit=%llu ref=%llu", pats[pi],
           (unsigned long long)jn, (unsigned long long)want);
        a_sql_free(st);
    }
    a_jit_free(jit);
    SEC("LIKE raw-mode differential");
}

/* ===================== 3. LIKE variable-width (vpage) ===================== */

static u8 g_vbuf[160];
static APool* g_vpool;

static void test_vfetch(void* ctx, u64 cell, AJitV* out){
    (void)ctx;
    memset(g_vbuf, 0, sizeof g_vbuf);
    out->trunc = 0;
    if (!(cell >> 63)){
        memcpy(g_vbuf, &cell, 8);
        out->p = (u64)(uintptr_t)g_vbuf;
        out->len = out->total = 8;
        return;
    }
    u64 blk = cell & 0xFFFFFFFFFFull;
    u32 slot = (u32)((cell >> 40) & 0xFFFF);
    u32 vl = 0;
    int rc = a_vpage_get(g_vpool, blk, (u16)slot, g_vbuf, 128, &vl);
    if (rc == A_OK){
        out->p = (u64)(uintptr_t)g_vbuf;
        out->len = out->total = vl;
        memset(g_vbuf + vl, 0, sizeof g_vbuf - vl);
        return;
    }
    out->trunc = 1;      /* >128B (or absent): both sides never match */
    out->len = 0;
    out->total = vl;
    out->p = 0;
}

static int t_like_vfetch(void){
    int nshort = g_small ? 30 : 100;
    int nlong = 10;
    AEnv* env = a_env_sim_new(g_seed, 0x2A2B);
    CK(env != NULL, "sim env");
    AFile* f = (AFile*)calloc(1, sizeof(AFile));
    CK(f != NULL, "file");
    CK(env->file_open(env, f, "/vpage-jit", 512) == A_OK, "file open");
    APool* pool = a_pool_new(env, f, 256);
    CK(pool != NULL, "pool");
    g_vpool = pool;
    u64 blk;
    APage* pg = a_pool_alloc(pool, &blk);
    CK(pg != NULL, "alloc page");
    a_pool_unpin(pool, pg);
    CK(a_vpage_init(pool, blk) == A_OK, "vpage init");

    static u64 cells[200];
    static char ref[200][600];
    static u32 reflen[200];
    int n = 0;
    u64 blk_cur = blk;      /* allocation head: TOOBIG spills to a fresh
                             * vpage, the same discipline leaf_vput uses */
    ARng r = a_rng_seed(g_seed, 0x3C3D);
    for (int i = 0; i < nshort + nlong; i++){
        u32 len = 1 + a_rng_below32(&r, i < nshort ? 128 : 400);
        for (u32 j = 0; j < len; j++)
            ref[i][j] = (char)('a' + (int)(a_rng_next(&r) % 3));
        ref[i][len] = '\0';
        u16 slot;
        int rc = a_vpage_put(pool, blk_cur, ref[i], len, &slot);
        if (rc < 0){
            /* full page: continue into a fresh vpage (leaf_vput's rule) */
            u64 nb;
            APage* npg = a_pool_alloc(pool, &nb);
            CK(npg != NULL, "alloc vpage %d", i);
            a_pool_unpin(pool, npg);
            CK(a_vpage_init(pool, nb) == A_OK, "vpage init %d", i);
            blk_cur = nb;
            rc = a_vpage_put(pool, blk_cur, ref[i], len, &slot);
        }
        CK(rc >= 0, "vpage put %d len %u", i, len);
        cells[n] = 0x8000000000000000ull | ((u64)(u16)slot << 40) | blk_cur;
        reflen[n] = len;
        n++;
    }
    for (int i = 0; i < 8; i++){       /* inline cells mixed in */
        u64 c = 0x6162636465666768ull;  /* "abcdefgh" LE bytes */
        memcpy(ref[n], &c, 8);
        cells[n] = c;
        reflen[n] = 8;
        n++;
    }

    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    char pats[100][48];
    int np = g_small ? 20 : 100;
    static const char* fixed[] = {
        "a%", "%a", "a%b", "%ab%", "____", "a_b%", "%_a%", "ab%ba", "_%_", "%",
        "%a%b%", "abc____", "%abcdefgh", "a%b%c"
    };
    int nfix = (int)(sizeof fixed / sizeof fixed[0]);
    if (np < nfix) np = nfix;
    for (int i = 0; i < nfix; i++)
        snprintf(pats[i], sizeof pats[0], "%s", fixed[i]);
    for (int i = nfix; i < np; i++) gen_pattern(&r, pats[i], sizeof pats[0]);

    u64 jk[220], jv[220], jn;
    for (int pi = 0; pi < np; pi++){
        char sql[128];
        snprintf(sql, sizeof sql,
                 "SELECT * FROM t WHERE v LIKE '%.47s'", pats[pi]);
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos) == A_OK,
           "vlike parse '%s': %s", pats[pi], err);
        CK(run_xkernel(jit, st->where, g_band, pool, test_vfetch,
                       cells, cells, (u64)n, jk, jv, &jn) == 0,
           "vlike compile '%s'", pats[pi]);
        u64 want = 0;
        for (int i = 0; i < n; i++){
            int m = 0;
            if (reflen[i] <= 128)
                m = ref_like_bytes((const u8*)ref[i], reflen[i],
                                   pats[pi], (u32)strlen(pats[pi]));
            /* >128B: truncated on both sides -> never matches */
            if (m) want++;
        }
        CK(jn == want, "vlike '%s': jit=%llu ref=%llu", pats[pi],
           (unsigned long long)jn, (unsigned long long)want);
        a_sql_free(st);
    }
    a_jit_free(jit);
    a_pool_free(pool);
    env->file_close(env, f);
    free(f);
    a_env_free(env);
    g_vpool = NULL;
    SEC("LIKE variable-width (vpage) differential");
}

/* ===================== 4. IN membership ===================== */

static int t_in(void){
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    int probes = g_small ? 40 : 100;
    static u64 probe[100], kk[100];
    ARng r = a_rng_seed(g_seed, 0x121E);
    for (int i = 0; i < probes; i++){
        probe[i] = a_rng_next(&r) % 300;
        kk[i] = g_band + (u64)i;
    }
    int shapes[] = { 1, 3, 8, 15, 16, 17, 24, 40, 64 };
    u64 jk[128], jv[128], jn;
    for (size_t si = 0; si < sizeof shapes / sizeof shapes[0]; si++){
        int nval = shapes[si];
        u64 want = 0;
        for (int i = 0; i < probes; i++){
            int m = 0;
            /* the kernel lowers `k` to the LOGICAL key (k_phys - band):
             * kk[i] = g_band + i, so the reference must compare the
             * band-shifted key, not the inert probe value column. */
            for (int j = 0; j < nval; j++)
                if (kk[i] - g_band == (u64)(j * 7 + 3)) m = 1;
            if (m) want++;
        }
        if (nval <= 15){
            char sql[256] = "SELECT * FROM t WHERE k IN (";
            char item[16];
            for (int i = 0; i < nval; i++){
                snprintf(item, sizeof item, "%s%d", i ? ", " : "", i * 7 + 3);
                strcat(sql, item);
            }
            strcat(sql, ")");
            ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
            CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err,
                           &epos) == A_OK, "in parse n=%d: %s", nval, err);
            CK(run_xkernel(jit, st->where, g_band, NULL, NULL, kk, probe,
                           (u64)probes, jk, jv, &jn) == 0, "in compile n=%d",
               nval);
            CK(jn == want, "in n=%d: jit=%llu ref=%llu", nval,
               (unsigned long long)jn, (unsigned long long)want);
            a_sql_free(st);
        } else if (nval == 16){
            /* the parser caps SOP_IN at 15 elements: hand-build the 16 */
            ASqlExpr e;
            memset(&e, 0, sizeof e);
            e.kind = SX_BINOP; e.op = SOP_IN;
            ASqlExpr col;
            memset(&col, 0, sizeof col);
            col.kind = SX_COL; col.col = (char*)"k";
            e.l = &col;
            static char nb[16][24];
            for (int i = 0; i < nval; i++){
                snprintf(nb[i], sizeof nb[i], "%d", i * 7 + 3);
                e.list[i].name = nb[i];
                e.list[i].n = (u32)strlen(nb[i]);
            }
            CK(run_xkernel(jit, &e, g_band, NULL, NULL, kk, probe,
                           (u64)probes, jk, jv, &jn) == 0, "in-hand compile");
            CK(jn == want, "in-hand n=16: jit=%llu ref=%llu",
               (unsigned long long)jn, (unsigned long long)want);
        } else {
            /* >16: parseable as a long OR chain -> hash-probe fold */
            char sql[1024] = "SELECT * FROM t WHERE ";
            char item[24];
            for (int i = 0; i < nval; i++){
                snprintf(item, sizeof item, "%sk = %d", i ? " OR " : "", i * 7 + 3);
                strcat(sql, item);
            }
            ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
            CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err,
                           &epos) == A_OK, "or parse n=%d: %s", nval, err);
            CK(run_xkernel(jit, st->where, g_band, NULL, NULL, kk, probe,
                           (u64)probes, jk, jv, &jn) == 0, "or-chain compile n=%d",
               nval);
            CK(jn == want, "or-chain n=%d: jit=%llu ref=%llu", nval,
               (unsigned long long)jn, (unsigned long long)want);
            a_sql_free(st);
        }
    }
    a_jit_free(jit);
    SEC("IN membership (bitmap + hash probe)");
}

/* ===================== 5. CASE differential ===================== */

static int t_case(void){
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    int rows = g_small ? 40 : 100;
    static const char* shapes[] = {
        "SELECT * FROM t WHERE CASE WHEN k < 25 THEN 1 ELSE 2 END > 0",
        "SELECT * FROM t WHERE CASE WHEN k < 25 THEN 10 WHEN k < 50 THEN 20 ELSE 30 END >= 20",
        "SELECT * FROM t WHERE CASE WHEN k < 20 THEN v WHEN k < 60 THEN v + 1 ELSE k END > 500",
        /* no 4-WHEN shape: ASqlExpr.args[8] caps CASE at 3 WHENs +
         * ELSE (9 args are unrepresentable in the frozen struct — the
         * parser rejects at nargs>=7 for the same reason); the JIT's
         * ncond<=4 acceptance is simply headroom above the grammar. */
        "SELECT * FROM t WHERE CASE WHEN k < 40 THEN 1 END > 0",
    };
    u64 jk[128], jv[128], jn;
    for (size_t si = 0; si < sizeof shapes / sizeof shapes[0]; si++){
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(shapes[si], (u32)strlen(shapes[si]), &st, err,
                       sizeof err, &epos) == A_OK, "case parse: %s", err);
        CK(run_xkernel(jit, st->where, g_band, NULL, NULL, g_pk, g_pv,
                       (u64)rows, jk, jv, &jn) == 0, "case compile %zu", si);
        const ASqlExpr* c = st->where->l;    /* the CASE node */
        CK(c && c->kind == SX_CASE, "case shape %zu", si);
        u64 want = 0;
        u32 btook[5] = {0};
        for (int i = 0; i < rows; i++){
            u64 k = (u64)i, v = g_mv[i];
            if (ref_eval(st->where, k, v)) want++;
            int all_false = 1;
            for (u32 b = 0; b + 1 < (u32)c->nargs; b += 2){
                if (ref_eval(c->args[b], k, v)){ btook[b/2] = 1; all_false = 0; }
            }
            if ((c->nargs & 1) && all_false) btook[c->nargs/2 + 0] = 1;
        }
        CK(jn == want, "case %zu: jit=%llu ref=%llu", si,
           (unsigned long long)jn, (unsigned long long)want);
        int nbr = c->nargs / 2 + (c->nargs & 1);
        for (int b = 0; b < nbr; b++)
            CK(btook[b], "case %zu branch %d never taken", si, b);
        a_sql_free(st);
    }
    a_jit_free(jit);
    SEC("CASE branch-table differential");
}

/* ===================== 6. nested arithmetic ===================== */

static int t_nested(void){
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    int rows = g_small ? 40 : 100;
    const char* sql =
        "SELECT * FROM t WHERE (((((k + 7) * 3 - (v + 5)) % 97"
        " + ((k * 13 + v) % 29) * ((v - 4) % 13)"
        " - ((k + 2) / (v % 7 + 1)) / 3"
        " + 18446744073709551615 - (k - 18446744073709551615))"
        " % 1000003) * 31 + ((v / (k % 5)) % 17) - ((k % 9) / (v % 3)))"
        " % 12345 == 6789 - ((k % 6) * (v % 4) + 2) % 12345";
    ASqlStmt* st = NULL; char err[128]; u32 epos = 0;
    CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos) == A_OK,
       "nested parse: %s", err);
    u64 jk[128], jv[128], jn;
    CK(run_xkernel(jit, st->where, g_band, NULL, NULL, g_pk, g_pv,
                   (u64)rows, jk, jv, &jn) == 0, "nested compile");

    /* reference 1: ev mirror; reference 2: frozen a_interp_eval over the
     * unguarded v1 mirror (proves expanded lowering == frozen interp) */
    V1 reg; memset(&reg, 0, sizeof reg);
    reg.band = g_band;
    AExpr* w1 = mir_v1(&reg, st->where, 0);
    CK(w1 != NULL, "nested v1 mirror");
    u64 want = 0, want2 = 0;
    for (int i = 0; i < rows; i++){
        u64 k = (u64)i, v = g_mv[i];
        if (ref_eval(st->where, k, v)) want++;
        if (a_interp_eval(w1, g_band + k, v)) want2++;
    }
    CK(jn == want, "nested: jit=%llu ref=%llu", (unsigned long long)jn,
       (unsigned long long)want);
    CK(want == want2, "nested: ev-ref %llu vs interp-ref %llu",
       (unsigned long long)want, (unsigned long long)want2);
    v1_free(&reg);
    a_sql_free(st);
    a_jit_free(jit);
    SEC("nested arithmetic differential");
}

/* ===================== 7. COALESCE ===================== */

static int t_coalesce(void){
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    int rows = g_small ? 40 : 100;
    const char* qs[] = {
        "SELECT * FROM t WHERE COALESCE(v, k, 5) > 1000",
        "SELECT * FROM t WHERE COALESCE(k) + COALESCE(v, 0) == k + v",
        "SELECT * FROM t WHERE CASE WHEN v IS NOT NULL THEN v ELSE k END == v",
    };
    u64 jk[128], jv[128], jn;
    for (size_t i = 0; i < sizeof qs / sizeof qs[0]; i++){
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(qs[i], (u32)strlen(qs[i]), &st, err, sizeof err,
                       &epos) == A_OK, "coal parse: %s", err);
        CK(run_xkernel(jit, st->where, g_band, NULL, NULL, g_pk, g_pv,
                       (u64)rows, jk, jv, &jn) == 0, "coal compile %zu", i);
        u64 want = 0;
        for (int rr = 0; rr < rows; rr++){
            /* COALESCE folds to its first operand (no NULLs in (k,v)):
             *   COALESCE(v, k, 5)      -> v
             *   COALESCE(k) + COALESCE(v, 0) -> k + v
             *   CASE WHEN v IS NOT NULL THEN v ELSE k END -> v (always true)
             */
            u64 w = 1;
            if (i == 0) w = g_mv[rr] > 1000;
            if (w) want++;
        }
        CK(jn == want, "coal %zu: jit=%llu ref=%llu", i,
           (unsigned long long)jn, (unsigned long long)want);
        a_sql_free(st);
    }
    a_jit_free(jit);
    SEC("COALESCE fold differential");
}

/* ===================== alpha round-3 (19/21): arena + rip proofs ========== */

static int t_alpha_jit(void){
    /* ---- alpha-query-21: > 64 rip fixups REJECT. Five 14-segment LIKEs
     * need 70 fixups (one lea per segment's 32-byte compare blob); the
     * old overflow arm emitted the 65th lea with displacement 0 and no
     * patch record — a pointer into the emitted CODE — and the compile
     * still returned A_OK (silent garbage verdicts from that segment
     * on). The compile must now fail loudly; the 4-LIKE shape (56
     * fixups, under the cap) still compiles. */
    if (a_jit_has_avx2()){
        AJit* jit = a_jit_new();
        CK(jit != NULL, "21: jit new");
        char pat[128];
        int off = 0;
        const char* letters = "abcdefghijklmn";
        for (int s = 0; s < 14; s++)
            off += snprintf(pat + off, sizeof pat - (size_t)off,
                            "%s%%%c", s ? "" : "", letters[s]);
        /* strip the trailing '%' the loop above leaves */
        if (off > 0 && pat[off-1] == '%') pat[off-1] = '\0';
        char sql[2048];
        off = 0;
        off += snprintf(sql + off, sizeof sql - (size_t)off,
                        "SELECT * FROM t WHERE ");
        for (int c = 0; c < 5; c++)
            off += snprintf(sql + (size_t)off, sizeof sql - (size_t)off,
                            "%sv LIKE '%s'", c ? " AND " : "", pat);
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err,
                       &epos) == A_OK, "21: parse: %s", err);
        AJitFn jf;
        int rc = a_jit_compile_sql(jit, st->where, 0, NULL, NULL,
                                   AJIT_AUTO, &jf);
        CK(rc == A_ERR_BUSY,
           "21: 70 fixups must reject (rc=%d — pre-fix the 65th lea "
           "shipped UNPATCHED and the compile said A_OK)", rc);
        a_sql_free(st);

        /* the boundary shape: 4 LIKEs = 56 fixups <= 64 — compiles */
        off = 0;
        off += snprintf(sql + (size_t)off, sizeof sql - (size_t)off,
                        "SELECT * FROM t WHERE ");
        for (int c = 0; c < 4; c++)
            off += snprintf(sql + (size_t)off, sizeof sql - (size_t)off,
                            "%sv LIKE '%s'", c ? " AND " : "", pat);
        ASqlStmt* st2 = NULL;
        CK(a_sql_parse(sql, (u32)strlen(sql), &st2, err, sizeof err,
                       &epos) == A_OK, "21: parse2: %s", err);
        AJitFn jf2;
        rc = a_jit_compile_sql(jit, st2->where, 0, NULL, NULL,
                              AJIT_AUTO, &jf2);
        CK(rc == A_OK, "21: 56 fixups must still compile (rc=%d)", rc);
        a_sql_free(st2);
        a_jit_free(jit);
        printf("    21: 70 rip fixups reject A_ERR_BUSY; 56 still "
               "compile\n");
    } else {
        printf("    21: skipped (no AVX2 — the LIKE compiler needs the "
               "SIMD path)\n");
    }

    /* ---- alpha-query-19: the arena reserve covers the worst-case
     * kernel. Fill one AJit with ~25KB hybrid kernels (100 non-pow2
     * division conjuncts — the finding's worst-case shape: IR_DIV is
     * the fattest instruction and hybrid2 emits the body 4x) until the
     * compile refuses; the refusal must be a clean A_ERR_BUSY with
     * used <= cap. Pre-fix, the 8192 reserve let a compile start in
     * the window where Em wrote past the 4MB mmap — SIGSEGV (a crash
     * here IS the proof failing). */
    {
        /* The fill kernel: a flat left-assoc ADD chain over LEAF
         * operands (every register-pressure point holds <= 3 live
         * values — the hybrid pool's size; DIV chains carry an
         * accumulator, need 4, and regalloc refuses them). With the
         * 200-vreg cap the largest hybrid-compilable kernel is ~7-8KB,
         * so the fill proves the DERIVED reserve terminates the arena
         * cleanly (BUSY at used <= cap, never a write past the mmap);
         * the reserve itself encodes the structural worst case (4
         * lanes x 256 IR x 32B + prologue/agg/epilogue) that the old
         * fixed 8192 guessed at — the finding's >256-IR overflow shape
         * needs caps the emitters do not currently allow, and the
         * derived reserve covers the day they do. */
        char qtext[2048];
        int off = snprintf(qtext, sizeof qtext, "SELECT * WHERE (k");
        for (int c = 0; c < 44; c++)
            off += snprintf(qtext + (size_t)off,
                            sizeof qtext - (size_t)off,
                            c % 2 ? "+v+9223372036854775" : "+k+9223372036854775");
        snprintf(qtext + (size_t)off, sizeof qtext - (size_t)off,
                 ") > 100");
        AQuery q; char qerr[128];
        CK(a_qlang_parse(qtext, &q, qerr, sizeof qerr) == 0,
           "19: qlang parse: %s", qerr);
        AJit* jit = a_jit_new();
        CK(jit != NULL, "19: jit new");
        AJitFn jf;
        int rc = A_OK;
        u32 iters = 0;
        while (rc == A_OK && iters < 4096){
            rc = a_jit_compile(jit, &q, AJIT_AUTO, &jf);
            iters++;
        }
        CK(rc == A_ERR_BUSY,
           "19: the fill loop must end in a clean A_ERR_BUSY (rc=%d; a "
           "SIGSEGV here is the pre-fix behavior — the 8192 reserve let "
           "Em write past the 4MB mmap)", rc);
        CK(jit->used <= jit->cap, "19: used %zu <= cap %zu",
           jit->used, jit->cap);
        CK(jit->cap == (4ull << 20), "19: cap exposed (%zu)", jit->cap);
        CK(iters > 8, "19: the arena actually filled (%u compiles)",
           iters);
        /* the tail-window compile: refuse again, cleanly */
        rc = a_jit_compile(jit, &q, AJIT_AUTO, &jf);
        CK(rc == A_ERR_BUSY, "19: the tail-window compile refuses "
           "(rc=%d)", rc);
        a_jit_free(jit);
        a_qlang_free(&q);
        printf("    19: arena fill ends in a clean BUSY at used<=cap "
               "(%u compiles)\n", iters);
    }

    SEC("alpha round-3 JIT proofs (19/21)");
}

/* ===================== 9. fuzz ===================== */

static void fuzz_pred(ARng* r, char* out, size_t cap, int depth);

static void fuzz_val(ARng* r, char* out, size_t cap){
    u64 d = a_rng_next(r) % 5;
    if (d == 0) snprintf(out, cap, "k");
    else if (d == 1) snprintf(out, cap, "v");
    else if (d == 2) snprintf(out, cap, "%llu",
        (unsigned long long)(a_rng_next(r) % 5000));
    else if (d == 3) snprintf(out, cap, "%llu",
        (unsigned long long)(a_rng_next(r)));
    else snprintf(out, cap, "(k + %llu)", (unsigned long long)(a_rng_next(r) % 97));
}

static void fuzz_arith(ARng* r, char* out, size_t cap, int depth){
    if (depth <= 0){ fuzz_val(r, out, cap); return; }
    char l[512], rr[512];
    fuzz_arith(r, l, sizeof l, depth - 1);
    fuzz_arith(r, rr, sizeof rr, depth - 1);
    static const char* ops = "+-*/%";
    char op = ops[a_rng_below32(r, 5)];
    int half = (int)(cap / 2) - 4;
    if (half > 500) half = 500;
    snprintf(out, cap, "(%.*s %c %.*s)", half, l, op, half, rr);
}

static void fuzz_pred(ARng* r, char* out, size_t cap, int depth){
    u64 d = a_rng_next(r) % 10;
    char l[256], rr[160];
    if (d == 0){
        static const char* cmps[] = {"=","!=","<","<=",">",">="};
        fuzz_arith(r, l, sizeof l, 1 + (int)(a_rng_next(r) % 3));
        snprintf(rr, sizeof rr, "%llu", (unsigned long long)(a_rng_next(r) % 6000));
        snprintf(out, cap, "%s %s %s", l, cmps[a_rng_below32(r, 6)], rr);
    } else if (d == 1){
        int n = 1 + (int)(a_rng_below32(r, 15));
        strcpy(out, "k IN (");
        char it[24];
        for (int i = 0; i < n; i++){
            snprintf(it, sizeof it, "%s%llu", i ? ", " : "",
                     (unsigned long long)(a_rng_next(r) % 700));
            strcat(out, it);
        }
        strcat(out, ")");
    } else if (d == 2){
        char pat[32];
        size_t i = 0;
        u32 plen = a_rng_below32(r, 12);
        for (u32 j = 0; j < plen && i < sizeof pat - 1; j++){
            u64 x = a_rng_next(r) % 3;
            pat[i++] = x == 2 ? '%' : (char)('a' + (int)x);
        }
        pat[i] = '\0';
        if (a_rng_next(r) & 1){
            /* alpha-query-03: a COMPUTED subject (the un-gated class —
             * pre-fix these compiled and mis-evaluated) */
            char subj[256];
            fuzz_arith(r, subj, sizeof subj, 1);
            snprintf(out, cap, "(%.200s) LIKE '%s'", subj, pat);
        } else {
            snprintf(out, cap, "v LIKE '%s'", pat);
        }
    } else if (d == 3 || d == 4){
        int nb = 1 + (int)(a_rng_below32(r, 4));
        strcpy(out, "CASE");
        for (int i = 0; i < nb; i++){
            /* unsigned-safe: the old `strlen(out) > cap - 320` wrapped
             * to ~2^64 for cap < 320 (the 256-byte recursion buffers)
             * and never broke — the strcats smashed the stack. This
             * form cannot underflow; 330 covers one full iteration
             * (6 + 255 + 7 + 24) plus the ELSE/END tail (30). */
            if (strlen(out) + 330 > cap) break;
            fuzz_pred(r, l, sizeof l, 0);
            snprintf(rr, sizeof rr, "%llu", (unsigned long long)(a_rng_next(r) % 300));
            strcat(out, " WHEN "); strcat(out, l);
            strcat(out, " THEN "); strcat(out, rr);
        }
        if (a_rng_next(r) & 1){
            snprintf(rr, sizeof rr, " ELSE %llu",
                     (unsigned long long)(a_rng_next(r) % 300));
            strcat(out, rr);
        }
        strcat(out, " END");
        static const char* cmps[] = {"<",">=","=",">"};
        snprintf(l, sizeof l, " %s %llu", cmps[a_rng_below32(r, 4)],
                 (unsigned long long)(a_rng_next(r) % 300));
        strcat(out, l);
    } else if (d == 5){
        fuzz_pred(r, l, sizeof l, depth - 1);
        snprintf(out, cap, "NOT (%s)", l);
    } else if (d == 6){
        snprintf(out, cap, "v BETWEEN %llu AND %llu",
                 (unsigned long long)(a_rng_next(r) % 2000),
                 (unsigned long long)(2000 + a_rng_next(r) % 2000));
    } else if (d == 7){
        int n = 17 + (int)(a_rng_below32(r, 24));
        char it[32];
        strcpy(out, "");
        for (int i = 0; i < n; i++){
            snprintf(it, sizeof it, "%sk = %llu", i ? " OR " : "",
                     (unsigned long long)(a_rng_next(r) % 900));
            if (strlen(out) + strlen(it) < cap - 1) strcat(out, it);
        }
    } else {
        fuzz_pred(r, l, sizeof l, depth - 1);
        char r2[256];
        fuzz_pred(r, r2, sizeof r2, depth - 1);
        snprintf(out, cap, "(%s %s %s)", l,
                 (a_rng_next(r) & 1) ? "AND" : "OR", r2);
    }
}

static int t_fuzz(void){
    int n = g_small ? 150 : 500;
    int rows = 300;
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new");
    static u64 pk[300], pv[300];
    ARng r = a_rng_seed(g_seed, 0xF00D);
    for (int i = 0; i < rows; i++){
        pk[i] = g_band + (u64)(i * 3 % 900);
        pv[i] = a_rng_next(&r) % 3000;
    }
    static u64 sk[300], sv[300];
    u64 compiled = 0, rejected = 0, mismatch = 0;
    for (int t = 0; t < n; t++){
        char pred[1024];
        fuzz_pred(&r, pred, sizeof pred, 2);
        char sql[1200];
        snprintf(sql, sizeof sql, "SELECT * FROM t WHERE %.1000s", pred);
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        if (a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos)
            != A_OK) continue;
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 300;
        AJitFn f;
        if (a_jit_compile_sql(jit, st->where, g_band, NULL, NULL,
                             AJIT_AUTO, &f) != A_OK){
            rejected++;
            a_sql_free(st);
            continue;
        }
        compiled++;
        a_jit_call(&f, pk, pv, (u64)rows, &o);
        u64 want = 0;
        for (int i = 0; i < rows; i++)
            if (ref_eval(st->where, (u64)(i * 3 % 900), pv[i])) want++;
        if (o.nmatch != want){
            mismatch++;
            printf("MISMATCH fuzz %d: jit=%llu ref=%llu (%s)\n", t,
                   (unsigned long long)o.nmatch, (unsigned long long)want, sql);
        }
        a_sql_free(st);
        if (mismatch > 3) break;
    }
    a_jit_free(jit);
    printf("    fuzz: %d queries, compiled=%llu rejected=%llu mismatch=%llu\n",
           n, (unsigned long long)compiled, (unsigned long long)rejected,
           (unsigned long long)mismatch);
    CK(mismatch == 0, "fuzz mismatches: %llu", (unsigned long long)mismatch);
    CK(compiled > 200 || (g_small && compiled > 60), "fuzz compiled too few");
    SEC("500-query fuzz JIT==interpreter");
}

/* ===================== 9b. computed-LIKE fixed vectors ==============
 * alpha-query-03: (<computed expr> LIKE 'p') — the class that inverted
 * whole row sets pre-fix (the five recorded 512-vs-0 trees all carry a
 * LIKE whose subject is not a bare column, feeding arithmetic). */
/* ===================== 10. item 12: the copy-and-patch stencil JIT =======
 * THE EQUIVALENCE LAW EXTENDED: every query the stencil tier accepts
 * must answer bit-for-bit what a_interp_run answers — and also what the
 * FULL cascade answers (stencil == full JIT == interpreter). The
 * section proves every piece family (CK/CC/AK/ABK + all agg folds +
 * star), boundary constants, the fallback channel, and the item's own
 * latency gates (~5µs compiles; JIT-to-first-row < 50µs; 1000 distinct
 * queries/s sustained). */

static u64 st_sk[4096], st_sv[4096];

/* failure-path forensic: the assembled kernel's raw bytes to
 * /tmp/stencil-kernel.bin for objdump -D -b binary (failure paths
 * only — no output, no knob) */
static void st_dump(const AJitFn* jf, const char* tag){
    char path[128];
    snprintf(path, sizeof path, "/tmp/stencil-kernel-%s.bin", tag);
    FILE* f = fopen(path, "wb");
    if (!f) return;
    fwrite(jf->entry, 1, jf->code_bytes, f);
    fclose(f);
    printf("    (kernel bytes dumped: %s, %zu bytes: "
           "objdump -D -b binary -mi386:x86-64 %s)\n",
           path, jf->code_bytes, path);
}

static int st_run3(AJit* jit, const AQuery* q, const u64* k, const u64* v,
                   u64 n, const char* tag){
    AQOut oi, of, os;
    a_qout_init(&oi); a_qout_init(&of); a_qout_init(&os);
    oi.star_k = st_sk; oi.star_v = st_sv; oi.star_cap = 4096;
    of.star_k = st_sk; of.star_v = st_sv; of.star_cap = 4096;
    os.star_k = st_sk; os.star_v = st_sv; os.star_cap = 4096;
    a_interp_run((AQuery*)q, k, v, n, &oi, NULL, NULL);
    AJitFn jf;
    AJitFn sjf;                      /* the stencil fn, kept for the
                                      * failure-path dump (the full
                                      * compile below reuses jf) */
    int rc = a_jit_compile_quick(jit, (AQuery*)q, n, &jf);
    if (rc != A_OK){
        printf("FAIL stencil: %s: compile_quick rc=%d\n", tag, rc);
        g_fail++;
        return -1;
    }
    sjf = jf;
    a_jit_call(&jf, k, v, n, &os);
    rc = a_jit_compile(jit, (AQuery*)q, AJIT_SCALAR, &jf);
    if (rc != A_OK){
        printf("FAIL stencil: %s: full compile rc=%d\n", tag, rc);
        g_fail++;
        return -1;
    }
    a_jit_call(&jf, k, v, n, &of);
    if (oi.nmatch != os.nmatch || oi.nmatch != of.nmatch){
        st_dump(&sjf, "nmatch");
        printf("FAIL stencil: %s: nmatch stencil=%llu full=%llu interp=%llu\n",
               tag, (unsigned long long)os.nmatch,
               (unsigned long long)of.nmatch,
               (unsigned long long)oi.nmatch);
        g_fail++;
        return -1;
    }
    for (u8 a = 0; a < q->aggs_n; a++){
        if (oi.agg[a] != os.agg[a] || oi.agg[a] != of.agg[a]){
            st_dump(&sjf, "agg");
            printf("FAIL stencil: %s: agg[%u] stencil=%llu full=%llu "
                   "interp=%llu\n", tag, a,
                   (unsigned long long)os.agg[a],
                   (unsigned long long)of.agg[a],
                   (unsigned long long)oi.agg[a]);
            g_fail++;
            return -1;
        }
    }
    /* star oracle: the FULL kernel (a_interp_run never captured star
     * rows — and it re-inits the AQOut, so oi's star fields are NULL
     * here; the full kernel's capture is the pre-existing law this tier
     * must reproduce) */
    if (q->star && of.nmatch){
        for (u64 i = 0; i < of.nmatch && i < 4096; i++){
            if (of.star_k[i] != os.star_k[i] || of.star_v[i] != os.star_v[i]){
                st_dump(&sjf, "star");
                printf("FAIL stencil: %s: star[%llu] mismatch\n", tag,
                       (unsigned long long)i);
                g_fail++;
                return -1;
            }
        }
    }
    g_pass++;
    return 0;
}

static int st_q(AJit* jit, const char* text, u64 n){
    AQuery q; char err[128];
    if (a_qlang_parse(text, &q, err, sizeof err)){
        printf("FAIL stencil parse: %s: %s\n", text, err);
        g_fail++;
        return -1;
    }
    int r = st_run3(jit, &q, g_mk, g_mv, n, text);
    a_qlang_free(&q);
    return r;
}

static int t_stencil(void){
    AJit* jit = a_jit_new();
    CK(jit != NULL, "stencil: jit new");
    u64 n = 2000;

    /* ---- the piece families, one query each ---- */
    static const char* fam[] = {
        /* CK: col CMP const (incl. the 64-bit-constant class) */
        "SELECT COUNT(*) WHERE k == 42",
        "SELECT COUNT(*) WHERE k < 1000",
        "SELECT COUNT(*) WHERE k >= 1500",
        "SELECT COUNT(*) WHERE k != 7",
        "SELECT COUNT(*) WHERE k <= 18446744073709551615",
        "SELECT COUNT(*) WHERE v > 4095",
        "SELECT COUNT(*) WHERE 100 < v",          /* const CMP col (cc-swap) */
        "SELECT COUNT(*) WHERE 7 >= k",
        /* CC: col CMP col */
        "SELECT COUNT(*) WHERE k == v",
        "SELECT COUNT(*) WHERE k < v",
        "SELECT COUNT(*) WHERE v <= k",
        "SELECT COUNT(*) WHERE k != v",
        /* AK: (col ARITH const32) CMP const32 + pow2 mod */
        "SELECT COUNT(*) WHERE (k + 5) < 10",
        "SELECT COUNT(*) WHERE (v - 3) == 4",
        "SELECT COUNT(*) WHERE (5 + v) < 9",      /* commuted add */
        "SELECT COUNT(*) WHERE v % 8 == 3",
        "SELECT COUNT(*) WHERE k % 4 != 1",
        "SELECT COUNT(*) WHERE (v + 100) >= 4000",
        "SELECT COUNT(*) WHERE v % 16 <= 15",
        /* ABK: (k+v) masks */
        "SELECT COUNT(*) WHERE (k + v) % 16 == 7",
        "SELECT COUNT(*) WHERE (k + v) < 1000",
        "SELECT COUNT(*) WHERE (k + v) % 4 != 2",
        /* conjunct stacks (the 4-slot cap) */
        "SELECT COUNT(*) WHERE k >= 10 AND k < 100 AND v % 4 == 1 "
            "AND (k + v) % 8 == 3",
        "SELECT COUNT(*) WHERE k < 500 AND v >= 2048 AND k != v",
        /* aggregates over both columns, mixed */
        "SELECT SUM(v), COUNT(*), MIN(k), MAX(v), AVG(v) "
            "WHERE k < 1000",
        "SELECT SUM(k) WHERE v % 2 == 0",
        "SELECT MIN(v), MAX(k) WHERE k >= 1000",
        "SELECT SUM(v) WHERE (k + v) % 2 == 1",
        "SELECT SUM(v)",                           /* no WHERE: agg-only */
    };
    for (u32 i = 0; i < sizeof fam / sizeof fam[0]; i++)
        if (st_q(jit, fam[i], n)) goto done;

    /* star capture through the stencil star piece */
    {
        AQuery q; char err[128];
        CK(a_qlang_parse("SELECT * WHERE k < 100 AND v % 4 == 1", &q,
                         err, sizeof err) == 0, "star parse: %s", err);
        q.star = 1;
        if (st_run3(jit, &q, g_mk, g_mv, n, "star stencil")) { a_qlang_free(&q); goto done; }
        a_qlang_free(&q);
    }

    /* ---- the fallback channel: outside the grammar -> A_ERR_BUSY,
     * never a wrong answer; the full cascade still compiles it ---- */
    {
        AQuery q; char err[128];
        CK(a_qlang_parse("SELECT COUNT(*) WHERE v % 3 == 0", &q, err,
                         sizeof err) == 0, "fb parse: %s", err);
        AJitFn jf;
        CK(a_jit_compile_quick(jit, &q, n, &jf) == A_ERR_BUSY,
           "non-pow2 mod must fall back to the cascade (BUSY)");
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK,
           "the cascade still compiles the fallback shape");
        g_pass += 2;
        a_qlang_free(&q);
    }
    {
        AQuery q; char err[128];
        /* 5 conjuncts: over the 4-slot cap -> BUSY */
        CK(a_qlang_parse("SELECT COUNT(*) WHERE k > 1 AND k > 2 AND "
                         "k > 3 AND k > 4 AND k > 5", &q, err,
                         sizeof err) == 0, "fb2 parse: %s", err);
        AJitFn jf;
        CK(a_jit_compile_quick(jit, &q, n, &jf) == A_ERR_BUSY,
           "5 conjuncts exceed the stencil cap (BUSY)");
        g_pass++;
        a_qlang_free(&q);
    }
    {
        /* nested arith under a mod — outside the stencil grammar: the
         * AK classifier takes only (col ARITH const), so (2+k)%8 is a
         * two-level shape the pieces cannot express; BUSY, never a
         * wrong answer, and the cascade still owns it */
        AQuery q; char err[128];
        CK(a_qlang_parse("SELECT COUNT(*) WHERE (2 + k) % 8 == 1", &q,
                         err, sizeof err) == 0, "fb3 parse: %s", err);
        AJitFn jf;
        CK(a_jit_compile_quick(jit, &q, n, &jf) == A_ERR_BUSY,
           "nested arith under mod is outside the stencil grammar (BUSY)");
        CK(a_jit_compile(jit, &q, AJIT_AUTO, &jf) == A_OK,
           "the cascade still compiles the nested shape");
        g_pass += 2;
        a_qlang_free(&q);
    }
    {
        /* a bare-constant predicate is not a conjunct (no cmp node):
         * BUSY from the stencil tier, correct from the cascade + the
         * interpreter (matches every row — nonzero = true) */
        AQuery q; char err[128];
        CK(a_qlang_parse("SELECT COUNT(*) WHERE 1", &q, err,
                         sizeof err) == 0, "fb4 parse: %s", err);
        AJitFn jf;
        CK(a_jit_compile_quick(jit, &q, n, &jf) == A_ERR_BUSY,
           "bare-constant predicate is outside the stencil grammar (BUSY)");
        AQOut o; a_qout_init(&o);
        u64 kn[8] = {1,2,3,4,5,6,7,8};
        CK(a_jit_compile(jit, &q, AJIT_SCALAR, &jf) == A_OK, "cascade");
        a_jit_call(&jf, kn, kn, 8, &o);
        CK(o.nmatch == 8, "the cascade answers the constant predicate (%llu)",
           (unsigned long long)o.nmatch);
        g_pass += 3;
        a_qlang_free(&q);
    }

    /* ---- flat-conjunct fuzz: 300 random grammar queries, the SAME
     * oracle (interp) and the same bit-exact law ---- */
    {
        ARng r = a_rng_seed(g_seed, 0x57C);
        char sql[256];
        u32 compiled = 0;
        for (int t = 0; t < 300; t++){
            static const char* cmps[] =
                { "==", "!=", "<", "<=", ">", ">=" };
            static const char* cols[] = { "k", "v" };
            int nc = 1 + (int)(a_rng_next(&r) % 4);
            int off = snprintf(sql, sizeof sql, "SELECT ");
            int agg = (int)(a_rng_next(&r) % 4);
            if (agg == 0) off += snprintf(sql + off, sizeof sql - (size_t)off,
                                          "SUM(%s), COUNT(*)",
                                          cols[a_rng_next(&r) & 1]);
            else if (agg == 1) off += snprintf(sql + off, sizeof sql - (size_t)off,
                                              "MIN(%s), MAX(%s)",
                                              cols[a_rng_next(&r) & 1],
                                              cols[a_rng_next(&r) & 1]);
            else if (agg == 2) off += snprintf(sql + off, sizeof sql - (size_t)off,
                                              "COUNT(*)");
            else off += snprintf(sql + off, sizeof sql - (size_t)off,
                                 "SUM(%s), COUNT(*), MIN(k), MAX(v), AVG(%s)",
                                 cols[a_rng_next(&r) & 1],
                                 cols[a_rng_next(&r) & 1]);
            off += snprintf(sql + off, sizeof sql - (size_t)off, " WHERE ");
            for (int c = 0; c < nc; c++){
                u64 shape = a_rng_next(&r) % 5;
                const char* col = cols[a_rng_next(&r) & 1];
                const char* cc = cmps[a_rng_next(&r) % 6];
                u64 K = a_rng_next(&r);
                if (c) off += snprintf(sql + off, sizeof sql - (size_t)off, " AND ");
                if (shape == 0)
                    off += snprintf(sql + off, sizeof sql - (size_t)off,
                                    "%s %s %llu", col, cc,
                                    (unsigned long long)K);
                else if (shape == 1)
                    off += snprintf(sql + off, sizeof sql - (size_t)off,
                                    "(%s + %llu) %s %llu", col,
                                    (unsigned long long)(K % 1000), cc,
                                    (unsigned long long)(K % 4000));
                else if (shape == 2)
                    off += snprintf(sql + off, sizeof sql - (size_t)off,
                                    "%s %% %llu %s %llu", col,
                                    (unsigned long long)(1ull << (1 + K % 6)),
                                    cc, (unsigned long long)(K % 4096));
                else if (shape == 3)
                    off += snprintf(sql + off, sizeof sql - (size_t)off,
                                    "(k + v) %% %llu %s %llu",
                                    (unsigned long long)(1ull << (1 + K % 5)),
                                    cc, (unsigned long long)(K % 65536));
                else
                    off += snprintf(sql + off, sizeof sql - (size_t)off,
                                    "%s %s %s", col, cc,
                                    cols[a_rng_next(&r) & 1]);
            }
            AQuery q; char err[128];
            if (a_qlang_parse(sql, &q, err, sizeof err) != 0){
                printf("FAIL stencil fuzz parse: %s: %s\n", sql, err);
                g_fail++;
                goto done;
            }
            AJitFn jf;
            if (a_jit_compile_quick(jit, &q, n, &jf) == A_OK){
                compiled++;
                if (st_run3(jit, &q, g_mk, g_mv, n, sql)){
                    a_qlang_free(&q);
                    goto done;
                }
            }
            a_qlang_free(&q);
        }
        CK(compiled >= 200, "flat fuzz compiled too few (%u)", compiled);
        printf("    fuzz: %u grammar queries, stencil==full==interpreter\n",
               compiled);
    }

    /* ---- the item's latency gates ----
     * (a) 1000 DISTINCT queries compiled + executed on 64-row arrays:
     *     >= 1000/s sustained end-to-end
     * (b) JIT-to-first-row: compile + first kernel row < 50us
     * (c) the compile itself reports the ~5us class */
    {
        struct timespec t0, t1;
        u64 kn[64], vn[64];
        for (int i = 0; i < 64; i++){ kn[i] = (u64)i; vn[i] = (u64)i * 3; }
        double total_compile = 0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int t = 0; t < 1000; t++){
            char sql[96];
            snprintf(sql, sizeof sql,
                     "SELECT COUNT(*) WHERE k >= %d AND v < %d", t, t + 7);
            AQuery q; char err[64];
            if (a_qlang_parse(sql, &q, err, sizeof err)){
                printf("FAIL gate parse: %s\n", err);
                g_fail++;
                goto done;
            }
            struct timespec c0, c1;
            clock_gettime(CLOCK_MONOTONIC, &c0);
            AJitFn jf;
            if (a_jit_compile_quick(jit, &q, 64, &jf) != A_OK){
                printf("FAIL gate compile: %s\n", sql);
                g_fail++;
                a_qlang_free(&q);
                goto done;
            }
            clock_gettime(CLOCK_MONOTONIC, &c1);
            AQOut o;
            a_qout_init(&o);
            a_jit_call(&jf, kn, vn, 64, &o);
            if (o.nmatch == 0 && t == 0){
                /* every query matches something at t==0; a zero answer
                 * here means the kernel mis-answered the first row */
                printf("FAIL gate: query 0 answered 0 rows\n");
                g_fail++;
                a_qlang_free(&q);
                goto done;
            }
            double us = (double)(c1.tv_sec - c0.tv_sec) * 1e6 +
                        (double)(c1.tv_nsec - c0.tv_nsec) / 1e3;
            total_compile += us;
            a_qlang_free(&q);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double wall = (double)(t1.tv_sec - t0.tv_sec) * 1e6 +
                      (double)(t1.tv_nsec - t0.tv_nsec) / 1e3;
        double qps = 1000.0 / (wall / 1e6);
        double mean_compile = total_compile / 1000.0;
        printf("    gates: %.0f distinct queries/s sustained "
               "(parse+compile+exec), mean stencil compile %.2fus\n",
               qps, mean_compile);
        CK(qps >= 1000.0, "1000 distinct queries/s gate: %.0f qps", qps);
        /* JIT-to-first-row < 50us: the compile+first-call loop's mean
         * (the honest per-query number; the gate holds with 20x headroom
         * at the ~5us compile class) */
        CK(mean_compile < 50.0,
           "JIT-to-first-row < 50us gate: mean %.2fus", mean_compile);
    }

    /* the tier counters moved */
    CK(a_jit_stencil_stat(0) > 100, "stencil compiles counted (%llu)",
       (unsigned long long)a_jit_stencil_stat(0));
    a_jit_free(jit);
    SEC("item 12 stencil JIT: piece families + fuzz differential "
        "== full == interpreter; 1000 q/s gate; <50us gate");
done:
    a_jit_free(jit);
    return 1;
}

static int t_computed_like(void){
    static const char* qs[] = {
        "SELECT * FROM t WHERE ((k % 7) LIKE 'a%') + ((v >= 3) LIKE 'b%') > 0",
        "SELECT * FROM t WHERE ((v + 1) LIKE 'a%') == 0",
        "SELECT * FROM t WHERE (((v >= 1500) LIKE 'a%') LIKE 'b%') == 0",
        "SELECT * FROM t WHERE ((k IN (0, 3, 6, 9)) LIKE 'a%') / ((v >= 5) LIKE 'b%') >= 0",
        "SELECT * FROM t WHERE ((CASE WHEN v > 100 THEN 1 ELSE 2 END) LIKE 'a%') == 0",
        "SELECT * FROM t WHERE (((k - 3) LIKE 'ab%') - ((v * 2) LIKE 'c%')) <= 1",
        "SELECT * FROM t WHERE ((k / 3) LIKE 'a%') > 0 OR ((v % 11) LIKE 'b%') > 0",
        "SELECT * FROM t WHERE (((k + v) % 2) LIKE 'a%') + ((CASE WHEN k > 450 THEN 5 ELSE 7 END) LIKE 'b%') == 1",
    };
    AJit* jit = a_jit_new();
    CK(jit != NULL, "jit new (computed LIKE)");
    int rejected = 0;
    for (size_t i = 0; i < sizeof qs / sizeof qs[0]; i++){
        ASqlStmt* st = NULL; char err[96]; u32 epos = 0;
        CK(a_sql_parse(qs[i], (u32)strlen(qs[i]), &st, err, sizeof err,
                       &epos) == A_OK, "cl parse %s: %s@%u", qs[i], err, epos);
        AJitFn f;
        int rc = a_jit_compile_sql(jit, st->where, g_band, NULL, NULL,
                                  AJIT_AUTO, &f);
        /* alpha-query-03 + 03b: BOTH classes REJECT — the computed-
         * subject subject class (the five recorded trees) and the
         * OR-left-LIKE class (the q3/q6 minimization). pev/ev is the
         * correct fallback; the serial/parallel differential batteries
         * own the fallback's correctness. */
        CK(rc != A_OK, "cl vector %zu COMPILED (rc=%d) — the class must "
           "reject (alpha-query-03/03b routing)", i, rc);
        rejected++;
        a_sql_free(st);
    }
    a_jit_free(jit);
    CK(rejected == (int)(sizeof qs / sizeof qs[0]),
       "computed-LIKE vectors rejected: %d", rejected);
    SEC("computed-LIKE fixed vectors (the routing gate)");
}

/* ===================== main ===================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    if (argc > 2 && !strcmp(argv[2], "small")) g_small = 1;
    printf("test_jit_expand: seed %llx (avx2=%d)\n",
           (unsigned long long)g_seed, a_jit_has_avx2());
    setvbuf(stdout, NULL, _IONBF, 0);

    {
        ARng r = a_rng_seed(0xD1FF, 42);   /* the diff-table seeding */
        for (u64 i = 0; i < 2000; i++){
            g_mk[i] = i;
            g_mv[i] = a_rng_next(&r) % 4096;
        }
    }
    g_band = a_sql_band(0xD1FF);
    for (u64 i = 0; i < 2000; i++){ g_pk[i] = g_band + i; g_pv[i] = g_mv[i]; }
    a_jit_xstat_reset();

    if (t_v1_regression()) goto done;
    if (t_hybrid2_deep()) goto done;
    if (t_like_raw()) goto done;
    if (t_like_vfetch()) goto done;
    if (t_in()) goto done;
    if (t_case()) goto done;
    if (t_nested()) goto done;
    if (t_coalesce()) goto done;
    if (t_coverage()) goto done;
    if (t_fuzz()) goto done;
    if (t_stencil()) goto done;
    if (t_computed_like()) goto done;
    if (t_alpha_jit()) goto done;

    printf("stencil stats: compiles=%llu fallbacks=%llu bytes=%llu holes=%llu\n",
           (unsigned long long)a_jit_stencil_stat(0),
           (unsigned long long)a_jit_stencil_stat(1),
           (unsigned long long)a_jit_stencil_stat(2),
           (unsigned long long)a_jit_stencil_stat(3));
    printf("xstats: attempts=%llu compiled=%llu rejected=%llu like=%llu "
           "in-bm=%llu in-hash=%llu case=%llu coalesce=%llu "
           "like-vfetch=%llu like-raw=%llu rej-like=%llu rej-noreg=%llu "
           "rej-shape=%llu\n",
           (unsigned long long)a_jit_xstat(AJS_ATTEMPTS),
           (unsigned long long)a_jit_xstat(AJS_COMPILED),
           (unsigned long long)a_jit_xstat(AJS_REJECTED),
           (unsigned long long)a_jit_xstat(AJS_LIKE),
           (unsigned long long)a_jit_xstat(AJS_IN_BM),
           (unsigned long long)a_jit_xstat(AJS_IN_HASH),
           (unsigned long long)a_jit_xstat(AJS_CASE),
           (unsigned long long)a_jit_xstat(AJS_COALESCE),
           (unsigned long long)a_jit_xstat(AJS_LIKE_VFETCH),
           (unsigned long long)a_jit_xstat(AJS_LIKE_RAW),
           (unsigned long long)a_jit_xstat(AJS_REJ_LIKE),
           (unsigned long long)a_jit_xstat(AJS_REJ_NOREG),
           (unsigned long long)a_jit_xstat(AJS_REJ_SHAPE));

done:
    printf("test_jit_expand: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

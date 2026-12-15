/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* exec.c — vectorized batch executor: drives APlan trees over one node's
 * ADb at a single snapshot, streaming 1024-row AExecOut batches to the
 * sink. Scan/filter subtrees whose predicates lower onto the v1 (k,v)
 * expression subset compile through the v1 JIT (a_jit_compile — the same
 * machine-code kernels alecto-jit benchmarks); everything else runs as
 * interpreted per-row batches. Every node runs under the SAME asof_tx
 * snapshot (the frozen exec.h signature): MVCC snapshots are immutable,
 * so per-scan resolution of one asof is consistent by construction.
 *
 * ============================ semantics (the differential gate) ===========
 * All arithmetic is u64 wrapping; x/0 and x%0 evaluate to 0; comparisons
 * are unsigned — identical to the v1 qlang interpreter the JIT lowers
 * to, so JIT, interpreted and reference evaluations agree bit-for-bit.
 * Scans emit rows in ascending LOGICAL key order (physical rows are
 * band|k; the executor unfolds k = phys - band on every emission — the
 * JIT path lowers key references to (k_phys - band) so the kernel itself
 * computes logical keys). P_SORT is a stable merge sort (ties keep input
 * order). P_AGG emits groups in first-seen order. Joins emit outer-major
 * with inner matches ascending. INNER/LEFT emit (outer.k, inner.v); an
 * unmatched LEFT row emits (outer.k, 0); SEMI emits (outer.k, outer.v)
 * once per matching outer row; ANTI emits (outer.k, outer.v) per
 * non-matching outer row.
 *
 * ============================ RLS execution ================================
 * Policies ride the scan nodes (plan.c injected them before pushdown).
 * Claim-free policies lower through a_rls_tokens into the same v1 AExpr
 * the JIT compiles, so security filters execute inside the SIMD kernel.
 * Policies that reference session claims are evaluated per row with
 * a_rls_eval; an all-zero claims struct reads as "no session" (NULL
 * pointer to a_rls_eval) and fails closed, per rls.c.
 *
 * ============================ sibling modules ==============================
 * The wave-2A vector module and the 2B FTS/hybrid modules are called
 * STRICTLY through their frozen headers, bound weakly: a plan referencing
 * a module that is not linked fails the weak-binding probe and the
 * executor returns A_ERR_NOTFOUND ("module absent") instead of guessing.
 * With 2B's modules linked the P_SCAN_FTS and P_FUSION paths run for
 * real; the vector path stays skipped until 2A lands.
 *
 * Vector/FTS scan rows emit (row_id, bitcast(score)): the row id is the
 * LOGICAL key; the score is the rerank distance / BM25 weight bitcast to
 * u64 (deterministic). P_FUSION emits (row_id, bitcast(fused score)).
 * RLS policies on those scans evaluate against (row_id, 0). The plan
 * carries no ACatalog, so index handles open with cat=NULL (read-local,
 * per fts.c's documented contract).
 *
 * ============================ caps (documented) ============================
 * Spilling is wave 3: P_SORT buffers at most A_EXEC_SORT_MAX rows and
 * join inner sides at most A_EXEC_JOIN_MAX rows; both fail with
 * A_ERR_TOOBIG at runtime beyond that. P_AGG keeps at most
 * A_EXEC_AGG_MAX distinct group keys. v2.1: P_SCAN_TEMP materializes
 * CTE bodies under the same A_EXEC_SORT_MAX row cap and P_AGG_HASH
 * keeps at most A_EXEC_AGG_MAX distinct group tuples.
 *
 * ============================ place in the DAG =============================
 * Query layer, over storage: plans arrive from plan.c (a_plan_build),
 * rows flow through db.h's asof scans, and this file owns no storage
 * state — one snapshot per run, immutable by MVCC. THE GATE that
 * binds the directory: three evaluators — ev() below, interp.c's
 * tree walk, and every compiled kernel (jit.c, jit_a64.c, and
 * parallel.c's pev clone) — must answer bit-for-bit on the same
 * resolved expression; test_qcorrect and test_parallel's
 * serial-vs-sharded differential enforce it, and a divergence
 * indicts the kernel, never the reference.
 */

#include "exec.h"
#include "explain.h"
#include "jit.h"
#include "hybrid.h"
#include "catalog.h"     /* the INSERT executor's table resolution (the
                          * alpha wave-3 propagation item) */
#include "error.h"       /* the INSERT executor's structured refusals */
#include <dlfcn.h>
#include <strings.h>      /* strcasecmp (the INSERT column resolution) */
#include <pthread.h>     /* item 21: the registry's once-init */

typedef float f32;      /* the frozen vector.h/fts.h use f32; the frozen
                         * headers do not define it (same gap 2A/2B hit) */

/* ---- sibling module entry points (weak: headers only) ----
 * The weakly-bound symbols are the CALL sites; presence is probed with
 * dlsym because a PIE gives undefined weak FUNCTIONS a non-NULL PLT stub
 * address, so a plain pointer test cannot detect "module not linked". */
extern int  a_vec_open(ADb*, ACatalog*, u64, u32, u32, u64, u64, AVecIdx**) __attribute__((weak));
extern void a_vec_close(AVecIdx*) __attribute__((weak));
extern int  a_vec_search(AVecIdx*, const f32*, u32, const AVecFilter*, AVecHit*, u32*) __attribute__((weak));
extern int  a_fts_open(ADb*, ACatalog*, u64, AFtsIdx**) __attribute__((weak));
extern void a_fts_close(AFtsIdx*) __attribute__((weak));
extern int  a_fts_search(AFtsIdx*, const char* const*, u32, u32, AFtsHit*, u32*) __attribute__((weak));
extern int  a_fts_phrase(AFtsIdx*, const char* const*, u32, u32, AFtsHit*, u32*) __attribute__((weak)); /* 0.0.2 item 26 */
extern int  a_hyb_rrf(const AHybSource*, u32, u32, u32, AHybHit*, u32*) __attribute__((weak));

/* Wave-2C expanded SQL lowering (defined in jit.c; declared here the
 * same way test_jit_expand.c declares it). Raw mode (vf == NULL): a
 * LIKE value is the u64's 8 LE bytes. */
typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int  a_jit_compile_sql(AJit*, const ASqlExpr* where, u64 band,
                              void* vctx, AJitVFetchFn vf, AJitMode mode,
                              AJitFn* out);

static int mod_present(const char* sym){
    return dlsym(RTLD_DEFAULT, sym) != NULL;
}

/* row layout (mirrors plan.c's exported band function) */
extern u64 a_sql_band(u64 table_id);

#define A_EXEC_JOIN_MAX   (1u << 20)   /* inner side materialization cap */
/* item 18: the recursive self-reference mark (plan.c's pair) + the
 * worklist caps — the driver's per-iteration buffer reuses TempRun's
 * A_EXEC_SORT_MAX row cap; the seen-set reuses PairSet's; the depth
 * cap rides the plan node's lo (planner default 64) */
#define A_RECUR_MARK      (1ull << 62)
#define A_RECUR_DEPTH_DEF 64ull
/* item 13 (Kohn/Leis/Neumann adaptive execution): the tier boundary.
 * Scans whose (range-wide) row estimate fits under this take the
 * ~0.5us copy-and-patch stencil compile (item 12) — point reads and
 * short ranges, the wire workload's hot shape; wider scans keep the
 * vectorizing cascade (the >=1B rows/s law). The boundary is a cost
 * decision, not a heat threshold: EVERY query compiles, tier by its
 * own estimate, re-decided per execution. */
#define A_EXEC_STENCIL_ROWS 65536ull
/* the tier's LOWER bound (the same doctrine's other half): a scan this
 * small costs more in JIT setup (a fresh arena: memfd + two mmaps +
 * the stencil library emission, ~15us measured) than the interpreted
 * per-row walk (~120ns/row) ever could — the tier hands it to the
 * interpreter and skips the arena entirely. Point reads and tiny
 * ranges are the interpreter's tier BY ADAPTATION, not by fallback. */
#define A_EXEC_TIER_FLOOR 256ull
#define A_EXEC_SORT_MAX   (1u << 18)   /* buffered rows under P_SORT */
#define A_EXEC_AGG_MAX    (1u << 20)   /* distinct group keys */
#define A_EXEC_PARAM_MARK 0x80000000u  /* matches plan.c's unbound-$n mark */

/* join kinds (plan.c encodes them into APlan.table_id) */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3
/* amendment A13 (0.0.2): the outer-join pair. JK_RIGHT exists between
 * the parser and the planner (which lowers it to a swapped LEFT — it
 * never reaches the executor); JK_FULL reaches the executor's sweep */
#define JK_RIGHT 4
#define JK_FULL  5

/* =========================== expression evaluation ======================= */

typedef struct JR { u64 k0, v0, k1, v1; } JR;

/* ---- LIKE over raw (k,v) u64 values ------------------------------- v2.1
 * The value is its 8 little-endian bytes; '%' matches any byte run and
 * '_' one byte — the exact domain of the Wave-2C JIT kernels
 * (like_compile splits the pattern at '%' into literal segments and runs
 * a leftmost-fit match, which is glob semantics; this recursive glob is
 * expression-equal to that segment program). With an ESCAPE char the
 * next pattern byte is literal (including '%', '_' and the escape
 * itself); a trailing escape is a literal escape byte. Escaped LIKEs
 * never reach the JIT (the planner routes them to an interpreted
 * P_FILTER), so this path owns their semantics outright. */
static int like_glob(const u8* v, u32 vlen, const char* p, u32 plen,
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
            if (pi == plen) return 1;          /* trailing %: rest free */
            for (u32 t = vi; t <= vlen; t++)
                if (like_glob(v, vlen, p, plen, pi, t, esc)) return 1;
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

/* the serial reference evaluator over RESOLVED plan expressions —
 * column tags "k"/"v" and the four-way join vocabulary through j.
 * The directory's equivalence gate anchors here: parallel.c's pev
 * clone and every JIT kernel must answer exactly what this switch
 * answers, and a divergence indicts the kernel, never the reference. */
static u64 ev(const ASqlExpr* e, u64 k, u64 v, const JR* j){
    switch (e->kind){
        case SX_NUM: return e->num;
        case SX_COL:
            if (e->col == NULL) return 0;
            if (e->col[1] == '\0')          /* "k" / "v" */
                return e->col[0]=='k' ? k : v;
            if (e->col[0] == '0' && j)
                return e->col[1]=='k' ? j->k0 : j->v0;
            if (e->col[0] == '1' && j)
                return e->col[1]=='k' ? j->k1 : j->v1;
            return 0;   /* "*" or unknown: COUNT(*) never reads it */
        case SX_UNOP:
            switch (e->op){
                case SOP_SUB:       return (u64)0 - ev(e->l, k, v, j);
                case SOP_NOT:       return ev(e->l, k, v, j) ? 0 : 1;
                case SOP_IS_NULL:   return 0;   /* (k,v) rows carry no NULLs */
                case SOP_IS_NOT_NULL: return 1;
                default: return 0;
            }
        case SX_BINOP: {
            u64 a = ev(e->l, k, v, j);
            switch (e->op){
                case SOP_AND: return a ? (ev(e->r, k, v, j) ? 1 : 0) : 0;
                case SOP_OR:  return a ? 1 : (ev(e->r, k, v, j) ? 1 : 0);
                default: break;
            }
            if (e->op == SOP_IN){
                /* the element list lives in list[]; e->r is NULL */
                for (u32 i = 0; i < 16 && e->list[i].name; i++){
                    u64 x = strtoull(e->list[i].name, NULL, 10);
                    if (a == x) return 1;
                }
                return 0;
            }
            if (e->op == SOP_LIKE){
                /* plan-owned pattern (SX_STR); optional escape in list[0] */
                if (!e->r || e->r->kind != SX_STR || !e->r->str) return 0;
                u64 x = ev(e->l, k, v, j);
                u8 vb[8];
                for (u32 q = 0; q < 8; q++) vb[q] = (u8)(x >> (8 * q));
                char esc = (e->list[0].name && e->list[0].name[0])
                          ? e->list[0].name[0] : 0;
                return (u64)like_glob(vb, 8, e->r->str, e->r->str_len, 0u, 0u, esc);
            }
            u64 b = ev(e->r, k, v, j);
            switch (e->op){
                case SOP_EQ:  return a == b;
                case SOP_NE:  return a != b;
                case SOP_LT:  return a < b;
                case SOP_LE:  return a <= b;
                case SOP_GT:  return a > b;
                case SOP_GE:  return a >= b;
                case SOP_ADD: return a + b;
                case SOP_SUB: return a - b;
                case SOP_MUL: return a * b;
                case SOP_DIV: return b ? a / b : 0;
                case SOP_MOD: return b ? a % b : 0;
                /* SOP_IN is handled BEFORE ev(e->r) above (e->r is NULL
                 * for IN-lists — this second switch would deref it); the
                 * duplicate case here was dead since the round-1 audit
                 * (bug-hunt/exec-deadcode-01, BUG-R5) — removed v2.1.2 */
                default: return 0;   /* LIKE / vector ops: planner rejects */
            }
        }
        case SX_CASE: {
            for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2){
                if (ev(e->args[i], k, v, j))
                    return ev(e->args[i+1], k, v, j);
            }
            if (e->nargs & 1)
                return ev(e->args[e->nargs - 1], k, v, j);
            return 0;
        }
        case SX_FUNC:
            /* alpha-query-20: COALESCE folds to its first operand — the
             * same fold the expanded JIT (sx_emit) has always applied,
             * now mirrored here so ev()/pev()/kernel agree (the (k,v)
             * model carries no NULLs: SOP_IS_NOT_NULL is the constant 1
             * above, so COALESCE(a,...) == a is the frozen semantics).
             * The planner rejects non-aggregate SX_FUNC in plan conds,
             * so this fires only on the hand-built/resolved channel —
             * exactly where the three evaluators could drift. */
            if (e->col && e->nargs >= 1 &&
                e->col[0]=='c' && strcmp(e->col, "coalesce") == 0)
                return ev(e->args[0], k, v, j);
            return 0;   /* other plan encodings are handled structurally */
        default:
            return 0;   /* plan encodings are handled structurally */
    }
}

/* ============================ SQL -> v1 lowering ========================= */

/* Registry of v1 AExpr nodes built per scan; freed after the scan. */
typedef struct V1 {
    AExpr* nodes[512];
    u32 n;
    u64 band;           /* physical band: key refs lower to (k_phys - band) */
} V1;

static AExpr* v1_new(V1* r, u8 type){
    if (r->n >= 512) return NULL;
    AExpr* e = (AExpr*)calloc(1, sizeof(AExpr));
    if (!e) return NULL;
    e->type = type;
    r->nodes[r->n++] = e;
    return e;
}

static AExpr* v1_const(V1* r, u64 x){
    AExpr* e = v1_new(r, EX_NUM);
    if (e) e->num = x;
    return e;
}

static AExpr* v1_col(V1* r, u8 col){
    AExpr* e = v1_new(r, EX_COL);
    if (e) e->col = col;
    return e;
}

static AExpr* v1_keyref(V1* r){
    /* logical k = physical k - band (SUB vectorizes in the v1 kernel) */
    if (r->band == 0) return v1_col(r, COL_K);
    AExpr* col = v1_col(r, COL_K);
    AExpr* c = v1_const(r, r->band);
    AExpr* sub = v1_new(r, EX_BIN);
    if (!col || !c || !sub) return NULL;
    sub->op = OP_SUB; sub->l = col; sub->r = c;
    return sub;
}

static AExpr* v1_op(V1* r, u8 op, AExpr* l, AExpr* rr){
    AExpr* e = v1_new(r, EX_BIN);
    if (!e) return NULL;
    e->op = op; e->l = l; e->r = rr;
    return e;
}

/* lower a resolved ASqlExpr onto the v1 subset; NULL when unlowerable */
static AExpr* sx_to_v1(V1* r, const ASqlExpr* e){
    if (!e) return NULL;
    switch (e->kind){
        case SX_NUM: return v1_const(r, e->num);
        case SX_COL:
            if (!e->col) return NULL;
            if (e->col[0]=='k' && e->col[1]=='\0') return v1_keyref(r);
            if (e->col[0]=='v' && e->col[1]=='\0') return v1_col(r, COL_V);
            return NULL;    /* join tags: only the join node lowers those */
        case SX_UNOP:
            if (e->op == SOP_SUB){
                AExpr* x = sx_to_v1(r, e->l);
                AExpr* z = v1_const(r, 0);
                if (!x || !z) return NULL;
                AExpr* sub = v1_new(r, EX_BIN);
                if (!sub) return NULL;
                sub->op = OP_SUB; sub->l = z; sub->r = x;
                return sub;
            }
            if (e->op == SOP_NOT){
                AExpr* x = sx_to_v1(r, e->l);
                if (!x) return NULL;
                AExpr* n = v1_new(r, EX_NOT);
                if (!n) return NULL;
                n->l = x;
                return n;
            }
            return NULL;    /* IS NULL / IS NOT NULL are constant on (k,v)
                             * rows — the planner keeps them out of scans */
        case SX_BINOP: {
            if (e->op == SOP_IN){
                AExpr* acc = NULL;
                for (u32 i = 0; i < 16 && e->list[i].name; i++){
                    AExpr* x = sx_to_v1(r, e->l);
                    AExpr* c = v1_const(r, strtoull(e->list[i].name, NULL, 10));
                    if (!x || !c) return NULL;
                    AExpr* eq = v1_op(r, OP_EQ, x, c);
                    if (!eq) return NULL;
                    if (acc){
                        acc = v1_op(r, OP_OR, acc, eq);
                        if (!acc) return NULL;
                    } else {
                        acc = eq;
                    }
                }
                return acc;
            }
            /* item 13: THE BAND FOLD — (k - band) CMP const rewrites to
             * k CMP (band + const): the exact same u64 predicate for
             * every key the band-clamped scan range can visit (the
             * planner's lo/hi are band|k slices; out-of-band keys never
             * reach a kernel), and band + const never wraps (the band
             * is the top 24 bits, the key law caps const at 2^40).
             * Without the fold the stencil tier's sign-extension law
             * (jit.c) must reject the 24-bit-shifted band constant, and
             * with it every point/range scan — the wire workload's hot
             * shape — compiles at the ~0.5us tier instead of the ~70us
             * cascade. */
            if (r->band && e->op >= SOP_EQ && e->op <= SOP_GE &&
                e->l && e->l->kind == SX_BINOP && e->l->op == SOP_SUB &&
                e->l->l && e->l->l->kind == SX_COL &&
                e->l->l->col && e->l->l->col[0] == 'k' &&
                !e->l->l->col[1] &&
                e->l->r && e->l->r->kind == SX_NUM &&
                e->l->r->num == r->band &&   /* EXACTLY the band: a hand-
                     * built (k - 5) CMP c is a DIFFERENT predicate (its
                     * k is whatever the caller's rows mean) and must
                     * take the generic path — test_parallel's random
                     * (k - n) conds caught exactly this overreach */
                e->r && e->r->kind == SX_NUM &&
                r->band + e->r->num >= r->band){
                AExpr* col = v1_col(r, COL_K);
                AExpr* c = v1_const(r, r->band + e->r->num);
                if (!col || !c) return NULL;
                u8 fop;
                switch (e->op){
                    case SOP_EQ:  fop = OP_EQ;  break;
                    case SOP_NE:  fop = OP_NE;  break;
                    case SOP_LT:  fop = OP_LT;  break;
                    case SOP_LE:  fop = OP_LE;  break;
                    case SOP_GT:  fop = OP_GT;  break;
                    default:      fop = OP_GE;  break;
                }
                return v1_op(r, fop, col, c);
            }
            /* v1-jit hazard (reported): the scalar kernel's div sequence
             * hardcodes rcx as scratch while rcx is in the scalar register
             * pool, so a value live across a non-power-of-two DIV/MOD can
             * be clobbered. Only constant power-of-two divisors lower —
             * the v1 IR compiles those to shift/mask (IR_DIVC/IR_MODC),
             * which never executes the div instruction. Everything else
             * stays on the interpreted path (correct, just not JIT'd). */
            if (e->op == SOP_DIV || e->op == SOP_MOD){
                if (!e->r || e->r->kind != SX_NUM || e->r->num == 0)
                    return NULL;
                u64 d = e->r->num;
                if ((d & (d - 1)) != 0) return NULL;   /* not pow2 */
            }
            AExpr* l = sx_to_v1(r, e->l);
            AExpr* rr = sx_to_v1(r, e->r);
            if (!l || !rr) return NULL;
            u8 op;
            switch (e->op){
                case SOP_ADD: op = OP_ADD; break;
                case SOP_SUB: op = OP_SUB; break;
                case SOP_MUL: op = OP_MUL; break;
                case SOP_DIV: op = OP_DIV; break;
                case SOP_MOD: op = OP_MOD; break;
                case SOP_EQ:  op = OP_EQ;  break;
                case SOP_NE:  op = OP_NE;  break;
                case SOP_LT:  op = OP_LT;  break;
                case SOP_LE:  op = OP_LE;  break;
                case SOP_GT:  op = OP_GT;  break;
                case SOP_GE:  op = OP_GE;  break;
                case SOP_AND: op = OP_AND; break;
                case SOP_OR:  op = OP_OR;  break;
                default: return NULL;    /* LIKE / vector ops */
            }
            return v1_op(r, op, l, rr);
        }
        default:
            return NULL;    /* CASE / STR / PARAM / FUNC / VARIANT */
    }
}

static void v1_free(V1* r){
    for (u32 i = 0; i < r->n; i++) free(r->nodes[i]);
    r->n = 0;
}

/* ---- RLS token stream -> v1 AExpr (claim-free policies only) ----
 * Token grammar per rls.c: 0x01..0x06 CMP [lk][rk] (+8B per LIT operand),
 * 0x10 AND, 0x11 OR, 0x12 NOT; operands 0 KEY, 1 VAL, 2 UID, 3 TENANT,
 * 4 ROLE, 5 LIT. A claim operand aborts the lowering (the policy is
 * evaluated per row with a_rls_eval instead, fail-closed). */

static AExpr* rls_operand(V1* r, u8 kind, u64 lit){
    switch (kind){
        case 0: return v1_keyref(r);
        case 1: return v1_col(r, COL_V);
        case 5: return v1_const(r, lit);
        default: return NULL;   /* claim operand: not lowerable */
    }
}

static AExpr* rls_tokens_to_v1(V1* r, const u8* buf, u32 len){
    AExpr* st[140];
    u32 sp = 0;
    u32 i = 0;
    while (i < len){
        u8 opc = buf[i++];
        if (opc >= 0x01 && opc <= 0x06){
            if (i + 2 > len) return NULL;
            u8 lk = buf[i++];
            u8 rk = buf[i++];
            u64 lv = 0, rv = 0;
            if (lk == 5){ if (i + 8 > len) return NULL; lv = a_get_le64(buf + i); i += 8; }
            if (rk == 5){ if (i + 8 > len) return NULL; rv = a_get_le64(buf + i); i += 8; }
            AExpr* l = rls_operand(r, lk, lv);
            AExpr* rr = rls_operand(r, rk, rv);
            if (!l || !rr) return NULL;
            static const u8 cmp2op[6] = { OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE };
            AExpr* cmp = v1_op(r, cmp2op[opc - 1], l, rr);
            if (!cmp) return NULL;
            if (sp >= 130) return NULL;
            st[sp++] = cmp;
        } else if (opc == 0x10 || opc == 0x11){
            if (sp < 2) return NULL;
            AExpr* b2 = st[--sp];
            AExpr* a2 = st[--sp];
            AExpr* n = v1_op(r, opc == 0x10 ? OP_AND : OP_OR, a2, b2);
            if (!n) return NULL;
            st[sp++] = n;
        } else if (opc == 0x12){
            if (sp < 1) return NULL;
            AExpr* c2 = st[--sp];
            AExpr* n = v1_new(r, EX_NOT);
            if (!n) return NULL;
            n->l = c2;
            st[sp++] = n;
        } else {
            return NULL;
        }
    }
    if (sp != 1) return NULL;
    return st[0];
}

/* ============================== executor ctx ============================== */

typedef int (*RowFn)(void* ctx, u64 k, u64 v);

/* ---- v2.1.1 wave-4A: the EXPLAIN ANALYZE census (exec-internal) ----
 * Rows each node EMITS to its parent are counted at the node boundary:
 * ex_drain wraps the parent callback exactly once per visited node, so
 * the counts are the executor's own emission numbers — a_exec_run's
 * counts, not a re-derivation. The plan tree is const/read-only; the
 * pre-pass (a_plan_explain_analyze, bottom of file) indexes the nodes
 * in pre-order and the side arrays key off that table. A NULL census
 * (every ordinary a_exec_run call) takes the uninstrumented path: one
 * predictable branch per node visit, output byte-identical. */
typedef struct AExecCensus {
    const APlan* const* nodes;   /* pre-order node table (pre-pass) */
    u32 n_nodes;
    u64* rows;                    /* rows[i] = nodes[i]'s emitted rows */
    u64* ns;                      /* item 23: inclusive drain wall time
                                   * per node (2.0 only; NULL = 1.0)   */
} AExecCensus;

typedef struct CWrap {
    AExecCensus* cen;
    u32 idx;
    RowFn fn;
    void* rctx;
} CWrap;

static int census_row(void* c, u64 k, u64 v){
    CWrap* w = (CWrap*)c;
    w->cen->rows[w->idx]++;
    return w->fn(w->rctx, k, v);
}

static u32 census_find(const AExecCensus* c, const APlan* p){
    for (u32 i = 0; i < c->n_nodes; i++)
        if (c->nodes[i] == p) return i;
    return 0;   /* unreachable: the pre-pass indexed every node */
}

typedef struct ExCtx {
    AExecNodeCtx pub;         /* item 21: FIRST member — the registry's
                                * public projection (db/asof/claims/
                                * census/rc); a pointer to it IS a
                                * pointer to the ExCtx (C17 6.7.2.1),
                                * which is how the built-in drains cast
                                * their AExecNodeCtx* back. */
    AExecRowFn sink;
    void* sctx;
    AExecOut cur;
    AJit* jit;
    u64 agg_total_val;         /* root-P_AGG whole-input aggregate */
    u64 agg_total_rows;
    const struct TempRun* recur_wl;  /* item 18: the P_RECURSIVE
                                * driver's CURRENT iteration buffer —
                                * the marked self-scans read it (NULL
                                * outside a recursive drain) */
} ExCtx;

static int ex_flush(ExCtx* x){
    int r = x->sink(x->sctx, &x->cur);
    x->cur.n = 0;
    if (r != 0 && !x->pub.rc) x->pub.rc = r;
    return r;
}

static int emit_row(void* ctx, u64 k, u64 v){
    ExCtx* x = (ExCtx*)ctx;
    if (x->pub.rc) return 1;
    x->cur.rows[x->cur.n].key = k;
    x->cur.rows[x->cur.n].val = v;
    x->cur.n++;
    if (x->cur.n == A_EXEC_BATCH){
        if (ex_flush(x) != 0) return 1;
    }
    return 0;
}

/* claims pointer for a_rls_eval: an all-zero struct is "no session" */
/* leaf error channel: errors ride ExCtx.rc so the top level can tell a
 * real error from a rowfn early-stop (which also returns nonzero) */
static int ex_err(ExCtx* x, int code){
    if (x->pub.rc == 0) x->pub.rc = code;
    return code;
}

static ARlsClaims* claims_ptr(ExCtx* x){
    if (!x->pub.claims) return NULL;
    if (x->pub.claims->uid || x->pub.claims->tenant_id || x->pub.claims->role)
        return x->pub.claims;
    return NULL;
}

static int rls_allows(ExCtx* x, const APlan* p, u64 k, u64 v){
    for (u32 i = 0; i < p->n_rls && i < 4; i++){
        int allow = 0;
        if (a_rls_eval(p->rls[i], claims_ptr(x), k, v, &allow) != A_OK)
            return 0;
        if (!allow) return 0;
    }
    return 1;
}

static int ex_drain_node(ExCtx* x, const APlan* p, RowFn fn, void* rctx);

/* item 23: CLOCK_MONOTONIC nanoseconds (the 2.0 analyze path only) */
static u64 a_exec_now_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

/* the census boundary (see AExecCensus above): one wrap per node visit,
 * so the node's own emissions — not its parent's — are what increment.
 * item 21: the wrap + guard live here once; dispatch is table-driven
 * through the plan-node registry (bottom of file), and the public
 * a_exec_node_drain_child is this same function seen through the
 * AExecNodeCtx projection registered modules get. */
static int ex_drain(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    /* alpha-query-28: the raw A_ERR_IO return left x->rc unset, so the
     * parent case's `x->rc ? x->rc : rc` handed the raw code to
     * exec_run_c's early-stop flattener ("a nonzero drain is an early
     * stop") and genuine corruption (a NULL kid under a P_FILTER /
     * P_SORT / P_WINDOW / P_PROJECT / P_AGG / P_JOIN) became silent
     * success with zero rows — the exact pre-v2.1 behavior the
     * switch-tail fix at the bottom of ex_drain_node documents as
     * closed. Route through ex_err so x->rc is armed and the flattener
     * can never swallow it. */
    if (!p || !fn) return ex_err(x, A_ERR_CORRUPT);
    if (!x->pub.census) return ex_drain_node(x, p, fn, rctx);
    CWrap w;
    w.cen = (AExecCensus*)x->pub.census;
    w.idx = census_find(w.cen, p);
    w.fn = fn;
    w.rctx = rctx;
    /* item 23: the 2.0 census times each node's INCLUSIVE drain (the
     * node's own work plus its kids'); the 1.0 census passes ns=NULL
     * and the timing cost never lands on it */
    AExecCensus* cen2 = (AExecCensus*)x->pub.census;
    if (!cen2->ns) return ex_drain_node(x, p, census_row, &w);
    u64 t0 = a_exec_now_ns();
    int trc = ex_drain_node(x, p, census_row, &w);
    cen2->ns[w.idx] += a_exec_now_ns() - t0;
    return trc;
}

/* ============================== scans ==================================== */

typedef struct ScanCtx {
    ExCtx* x;
    const APlan* p;
    const ASqlExpr* cond;
    u64 band;
    RowFn fn;
    void* rctx;
} ScanCtx;

static int scan_row(void* c, u64 pk, u64 v){
    ScanCtx* s = (ScanCtx*)c;
    u64 k = pk - s->band;              /* unfold the logical key */
    if (s->cond && !ev(s->cond, k, v, NULL)) return 0;
    if (!rls_allows(s->x, s->p, k, v)) return 0;
    return s->fn(s->rctx, k, v);
}

/* ---- JIT leaf path ---- */

typedef struct JitLeaf {
    RowFn fn;
    void* rctx;
    u64 band;
    AJitFn jf;
    u64* sk;                  /* star capture buffers (32B overread pad) */
    u64* sv;
    ARlsPolicy* claimp[4];   /* claim-referencing policies (post-filter) */
    u32 n_claimp;
    ARlsClaims* claims;
} JitLeaf;

static int jit_leaf_cb(void* c, APage* leaf, u32 from, u32 to){
    JitLeaf* jl = (JitLeaf*)c;
    AQOut o;
    a_qout_init(&o);
    o.star_k = jl->sk;
    o.star_v = jl->sv;
    o.star_cap = A_EXEC_BATCH;
    a_jit_call(&jl->jf, an_keys(leaf) + from, an_vals(leaf) + from,
               to - from, &o);
    for (u64 i = 0; i < o.nmatch; i++){
        u64 k = jl->sk[i] - jl->band;
        u64 v = jl->sv[i];
        int ok = 1;
        for (u32 j = 0; j < jl->n_claimp && ok; j++){
            int allow = 0;
            if (a_rls_eval(jl->claimp[j], jl->claims, k, v, &allow) != A_OK)
                allow = 0;
            ok = allow;
        }
        if (!ok) continue;
        if (jl->fn(jl->rctx, k, v) != 0) return 1;
    }
    return 0;
}

/* no-kernel leaf walk: emit every row (cond==NULL, no static policies) */
typedef struct RawLeaf {
    RowFn fn;
    void* rctx;
    u64 band;
} RawLeaf;

static int raw_leaf_cb(void* c, APage* leaf, u32 from, u32 to){
    RawLeaf* rl = (RawLeaf*)c;
    u64* keys = an_keys(leaf);
    u64* vals = an_vals(leaf);
    for (u32 i = from; i < to; i++){
        if (rl->fn(rl->rctx, keys[i] - rl->band, vals[i]) != 0) return 1;
    }
    return 0;
}

/* the scan doors, cheapest first — every door must answer what the
 * last one answers (the equivalence gate):
 *   1. no cond and no policies: raw leaf walk, zero per-row work
 *   2. lowerable cond and/or claim-free policies: compile the v1
 *      subset through the JIT and run the kernel over leaf memory;
 *      claim-referencing policies post-filter each matched row
 *   3. the Wave-2C expanded front door (a_jit_compile_sql) — compiled
 *      out (`&& 0`): the net-query-45 status note below owns the why
 *   4. interpreted ev() over the band range — the reference path */
static int scan_jit(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    u64 band = a_sql_band(p->table_id);

    /* no filter and no policies: straight leaf walk */
    if (!p->cond && p->n_rls == 0){
        RawLeaf rl = { fn, rctx, band };
        int rc = a_db_scan_leaves(x->pub.db, p->lo, p->hi, x->pub.asof,
                                  raw_leaf_cb, &rl);
        if (x->pub.rc) return x->pub.rc;
        return (rc == A_OK || rc == A_ERR_NOTFOUND) ? A_OK : rc;
    }

    /* classify policies: claim-free lower into the kernel, the rest
     * post-filter per row */
    V1 reg;
    memset(&reg, 0, sizeof reg);
    reg.band = band;
    ARlsPolicy* claimp[4];
    u32 n_claimp = 0;
    AExpr* where = NULL;
    int lower_ok = (p->cond != NULL);

    if (p->cond){
        where = sx_to_v1(&reg, p->cond);
        if (!where) lower_ok = 0;
    }
    if (lower_ok){
        for (u32 i = 0; i < p->n_rls && i < 4; i++){
            u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
            u32 len = 0;
            if (a_rls_tokens(p->rls[i], buf, sizeof buf, &len) != A_OK){
                lower_ok = 0;
                break;
            }
            AExpr* t = rls_tokens_to_v1(&reg, buf, len);
            if (t){
                where = where ? v1_op(&reg, OP_AND, where, t) : t;
                if (!where){ lower_ok = 0; break; }
            } else {
                if (n_claimp < 4) claimp[n_claimp++] = p->rls[i];
            }
        }
    }

    if (lower_ok){
        AQuery q;
        memset(&q, 0, sizeof q);
        q.where = where;
        q.star = 1;
        /* alpha-query-07: the limit field is now LOAD-BEARING (the
         * interpreter honors it; the compiled kernels refuse capped
         * queries). The executor's scan path must stay uncapped — its
         * row flow is the parent's drain (P_LIMIT enforces SQL caps at
         * the plan level); the old cosmetic A_EXEC_BATCH here would
         * have refused every scan-cond JIT compile. */
        q.limit = A_U64_MAX;
        AJitFn jf;
        /* item 13: the adaptive tier — short scans compile through the
         * stencil front door (a_jit_compile_quick), long scans keep
         * the vectorizing cascade; the grammar fallback inside the
         * quick path (A_ERR_BUSY) drops through untouched */
        u64 tier_est = (p->hi > p->lo) ? (p->hi - p->lo) : p->est_rows;
        int crc = A_ERR_BUSY;
        /* the arena is created ONLY when a tier actually compiles: the
         * fresh-arena cost (memfd + two mmaps + the stencil library,
         * ~12us measured) must never charge a scan the tier handed to
         * the interpreter (the floor) or the raw walk (no cond) */
        if (tier_est >= A_EXEC_TIER_FLOOR &&
            tier_est <= A_EXEC_STENCIL_ROWS){
            if (!x->jit){
                x->jit = a_jit_new();
                if (!x->jit){ v1_free(&reg); return ex_err(x, A_ERR_NOMEM); }
            }
            crc = a_jit_compile_quick(x->jit, &q, tier_est, &jf);
        }
        if (crc != A_OK && tier_est >= A_EXEC_TIER_FLOOR){
            if (!x->jit){
                x->jit = a_jit_new();
                if (!x->jit){ v1_free(&reg); return ex_err(x, A_ERR_NOMEM); }
            }
            crc = a_jit_compile(x->jit, &q, AJIT_AUTO, &jf);
        }
        if (crc == A_OK){
            JitLeaf jl;
            memset(&jl, 0, sizeof jl);
            jl.fn = fn; jl.rctx = rctx; jl.band = band; jl.jf = jf;
            jl.sk = (u64*)malloc((size_t)(A_EXEC_BATCH + 4) * sizeof(u64));
            jl.sv = (u64*)malloc((size_t)(A_EXEC_BATCH + 4) * sizeof(u64));
            for (u32 i = 0; i < n_claimp; i++) jl.claimp[i] = claimp[i];
            jl.n_claimp = n_claimp;
            jl.claims = claims_ptr(x);
            int rc = A_OK;
            if (jl.sk && jl.sv){
                rc = a_db_scan_leaves(x->pub.db, p->lo, p->hi, x->pub.asof,
                                      jit_leaf_cb, &jl);
            } else {
                rc = ex_err(x, A_ERR_NOMEM);
            }
            free(jl.sk);
            free(jl.sv);
            v1_free(&reg);
            if (x->pub.rc) return x->pub.rc;
            if (rc != A_OK && rc != A_ERR_NOTFOUND) return ex_err(x, rc);
            return A_OK;
        }
    }
    v1_free(&reg);

    /* v2.1: Wave-2C expanded front door (a_jit_compile_sql — LIKE / IN /
     * CASE / nested arithmetic the v1 subset cannot fold). DISABLED AT
     * INTEGRATION: the kernel's own gate (test_jit_expand section 2)
     * failed at HEAD ('%%a%%' patterns mis-match: jit=0 ref=4), and this
     * executor wiring surfaced the same mis-evaluation on OR / CASE /
     * non-pow2-% scan conds (test_sql differential). Until that gate is
     * green the executor routes these conds to the interpreted ev(),
     * whose LIKE glob mirrors the kernel's documented segment semantics
     * bit-for-bit — correct, just not JIT'd. Flip A_EXEC_XJIT to 1 when
     * the Wave-2C differential passes.
     *
     * v2.1.2 net-query-45 (docs/bug-hunt/net-query-45.md) status note:
     * the Wave-2C differential above is GREEN at HEAD — the in-kernel
     * v2.1 fixes landed with test_jit_expand (its 120-query coverage,
     * 500-fuzz bit-equality and LIKE sections all pass; the wave-5A
     * serial-vs-parallel differential in tests/test_qcorrect.c re-proves
     * the shapes this note listed as mis-evaluating). The flip condition
     * has therefore ARRIVED; the flip itself stays a deliberate product
     * decision, not a correctness fix: parallel.c's compiled pre-filter
     * rides this exact kernel (its 3.5x gate was re-armed on it), so
     * enabling the serial door changes the perf-gate's comparison shape
     * and both doors must flip together. Tracked for the orchestrator;
     * until then `&& 0` keeps the serial executor on ev(). */
    if (p->cond && 0){
        if (!x->jit){
            x->jit = a_jit_new();
            if (!x->jit) return ex_err(x, A_ERR_NOMEM);
        }
        AJitFn jf;
        if (a_jit_compile_sql(x->jit, p->cond, band, NULL, NULL,
                             AJIT_AUTO, &jf) == A_OK){
            JitLeaf jl;
            memset(&jl, 0, sizeof jl);
            jl.fn = fn; jl.rctx = rctx; jl.band = band; jl.jf = jf;
            jl.sk = (u64*)malloc((size_t)(A_EXEC_BATCH + 4) * sizeof(u64));
            jl.sv = (u64*)malloc((size_t)(A_EXEC_BATCH + 4) * sizeof(u64));
            u32 ncp = 0;
            for (u32 i = 0; i < p->n_rls && i < 4; i++)
                jl.claimp[ncp++] = p->rls[i];
            jl.n_claimp = ncp;
            jl.claims = claims_ptr(x);
            int rc2 = A_OK;
            if (jl.sk && jl.sv){
                rc2 = a_db_scan_leaves(x->pub.db, p->lo, p->hi, x->pub.asof,
                                       jit_leaf_cb, &jl);
            } else {
                rc2 = ex_err(x, A_ERR_NOMEM);
            }
            free(jl.sk);
            free(jl.sv);
            if (x->pub.rc) return x->pub.rc;
            return (rc2 == A_OK || rc2 == A_ERR_NOTFOUND) ? A_OK
                                                          : ex_err(x, rc2);
        }
    }

    /* interpreted fallback: per-row eval over the band range */
    ScanCtx sc;
    sc.x = x; sc.p = p; sc.cond = p->cond; sc.band = band;
    sc.fn = fn; sc.rctx = rctx;
    int rc = a_db_scan(x->pub.db, p->lo, p->hi, x->pub.asof, scan_row, &sc);
    if (x->pub.rc) return x->pub.rc;
    return (rc == A_OK || rc == A_ERR_NOTFOUND) ? A_OK : rc;
}

/* ---- alpha A4: the secondary-index probe ----
 * Entry layout (plan.c's index builder): entry key = idx_band |
 * h24(value)<<16 | seq16, entry value = the row's FULL logical key.
 * The scan walks the bucket [lo, hi] (the planner pre-folded the probe
 * value's hash into the range), fetches each candidate row from the
 * base band, and RECHECKS the residual cond — hash collisions are
 * legal false positives (scope note 3: index-only answers are never
 * published). RLS evaluates per fetched row, exactly like the base
 * scans. The NOTFOUND skip is a belt: entries commit atomically with
 * their rows, so at one asof an entry implies its row. */
typedef struct IdxProbe {
    ExCtx* x;
    const APlan* p;
    u64 base;                 /* base_band | table_id fold (const tree) */
    RowFn fn;
    void* rctx;
} IdxProbe;

static int idx_row(void* c, u64 entry_key, u64 full_key){
    (void)entry_key;
    IdxProbe* ip = (IdxProbe*)c;
    u64 row_v = 0;
    if (a_db_get(ip->x->pub.db, ip->base | full_key, &row_v,
                 ip->x->pub.asof) != A_OK)
        return 0;                        /* stale entry: skip */
    if (ip->p->cond && !ev(ip->p->cond, full_key, row_v, NULL))
        return 0;                        /* the mandatory recheck */
    if (!rls_allows(ip->x, ip->p, full_key, row_v)) return 0;
    return ip->fn(ip->rctx, full_key, row_v);
}

static int scan_index(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    if (!p->n_terms || !p->terms[0])
        return ex_err(x, A_ERR_CORRUPT);   /* no index name: malformed */
    ADb* ix = a_sql_index_db_open(x->pub.db, p->terms[0]);
    if (!ix) return ex_err(x, A_ERR_NOMEM);
    IdxProbe ip;
    ip.x = x; ip.p = p; ip.fn = fn; ip.rctx = rctx;
    ip.base = p->base_band ? p->base_band : a_sql_band(p->table_id);
    /* The entry scan runs at HEAD (the index db has its own tx space;
    * an entry is only ever ADDED before its row commits and deleted
    * after, so head holds a superset of every asof's entries — extra
    * entries are false positives the recheck below drops. The row
    * fetch and the recheck run at the QUERY's asof, so the answer set
    * is exact for asof=0 (the wire path); historical asof can miss
    * rows whose entries a later commit deleted — the documented alpha
    * boundary in sql.h). */
    int rc = a_db_scan(ix, p->lo, p->hi, 0, idx_row, &ip);
    a_db_close(ix);
    if (x->pub.rc) return x->pub.rc;
    return (rc == A_OK || rc == A_ERR_NOTFOUND) ? A_OK : ex_err(x, rc);
}

/* ---- vector / fts (weakly bound sibling modules) ---- */

static u64 bitcast_f32(f32 f){
    u32 u;
    memcpy(&u, &f, 4);
    return (u64)u;
}

static f32 unbit_f32(u64 v){
    u32 u = (u32)v;
    f32 f;
    memcpy(&f, &u, 4);
    return f;
}

static int scan_vector(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    if (!mod_present("a_vec_open") || !mod_present("a_vec_search") ||
        !mod_present("a_vec_close"))
        return ex_err(x, A_ERR_NOTFOUND);      /* module absent (2A) */
    if (!p->qvec || (p->qdim & A_EXEC_PARAM_MARK))
        return ex_err(x, A_ERR_BUSY);          /* unbound $n: no channel */
    AVecIdx* ix = NULL;
    int rc = a_vec_open(x->pub.db, NULL, p->table_id, p->qdim, 1, 0, 0, &ix);
    if (rc != A_OK) return ex_err(x, rc);
    AVecHit* hits = (AVecHit*)malloc((size_t)p->top_k * sizeof(AVecHit));
    if (!hits){ a_vec_close(ix); return ex_err(x, A_ERR_NOMEM); }
    u32 n = 0;
    rc = a_vec_search(ix, p->qvec, p->top_k, NULL, hits, &n);
    if (rc == A_OK){
        for (u32 i = 0; i < n; i++){
            u64 k = hits[i].row_id;
            if (!rls_allows(x, p, k, 0)) continue;
            if (fn(rctx, k, bitcast_f32(hits[i].dist)) != 0) break;
        }
    }
    free(hits);
    a_vec_close(ix);
    return rc == A_OK ? A_OK : ex_err(x, rc);
}

static int scan_fts(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    if (!mod_present("a_fts_open") || !mod_present("a_fts_close") ||
        !mod_present(p->phrase ? "a_fts_phrase" : "a_fts_search"))
        return ex_err(x, A_ERR_NOTFOUND);      /* module absent (2B) */
    AFtsIdx* ix = NULL;
    int rc = a_fts_open(x->pub.db, NULL, p->table_id, &ix);
    if (rc != A_OK) return ex_err(x, rc);
    AFtsHit* hits = (AFtsHit*)malloc((size_t)p->top_k * sizeof(AFtsHit));
    if (!hits){ a_fts_close(ix); return ex_err(x, A_ERR_NOMEM); }
    u32 n = 0;
    /* 0.0.2 item 26: a quoted AGAINST argument plans p->phrase and runs
     * the positional engine; the unquoted shape is byte-identical to
     * the pre-item-26 search call */
    if (p->phrase)
        rc = a_fts_phrase(ix, (const char* const*)p->terms, p->n_terms,
                          p->top_k, hits, &n);
    else
        rc = a_fts_search(ix, (const char* const*)p->terms, p->n_terms,
                          p->top_k, hits, &n);
    if (rc == A_OK){
        for (u32 i = 0; i < n; i++){
            u64 k = hits[i].doc_id;
            if (!rls_allows(x, p, k, 0)) continue;
            if (fn(rctx, k, bitcast_f32(hits[i].bm25)) != 0) break;
        }
    }
    free(hits);
    a_fts_close(ix);
    return rc == A_OK ? A_OK : ex_err(x, rc);
}

/* ============================ filter / project ============================ */

/* alpha-query-25: the four row-consuming nodes (P_FILTER / P_PROJECT /
 * P_SORT / P_WINDOW) evaluated their expressions through ev(..., j=NULL),
 * folding every four-way join-tag leaf ("0k"/"0v"/"1k"/"1v") to the
 * constant 0 — the header's own carry law ("references to columns not
 * carried by the composite are rejected, not mis-evaluated") was
 * enforced only in the aggregate paths (nq-42). Two halves, mirroring
 * the P_AGG fix exactly: (1) every expression leaf is validated against
 * the composite at drain time (agg_expr_carried — non-carried tags are
 * A_ERR_CORRUPT, never silent zeros); (2) CARRIED tags evaluate through
 * the composite mapping below. The planner resolves these positions
 * against the post-chain Res (single-row "k"/"v" vocabulary only), so
 * SQL-driven plans take the j==NULL fast path, byte-identical. */
static JR composite_jr(const APlan* join, u64 k, u64 v){
    JR j;
    memset(&j, 0, sizeof j);
    if (join->table_id == JK_SEMI || join->table_id == JK_ANTI){
        j.k0 = k; j.v0 = v;      /* SEMI/ANTI pass the outer row through */
    } else {
        j.k0 = k; j.v1 = v;      /* INNER/LEFT composite: (outer.k, inner.v) */
    }
    return j;
}

typedef struct FWrap {
    const ASqlExpr* cond;
    RowFn fn;
    void* rctx;
    const APlan* join;      /* alpha-query-25: NULL = single-row shape */
} FWrap;

static int filter_row(void* c, u64 k, u64 v){
    FWrap* w = (FWrap*)c;
    if (w->join){
        JR jr = composite_jr(w->join, k, v);
        if (!ev(w->cond, k, v, &jr)) return 0;
    } else if (!ev(w->cond, k, v, NULL)){
        return 0;
    }
    return w->fn(w->rctx, k, v);
}

typedef struct PWrap {
    const ASqlExpr* e0;
    const ASqlExpr* e1;
    RowFn fn;
    void* rctx;
    const APlan* join;
} PWrap;

static int project_row(void* c, u64 k, u64 v){
    PWrap* w = (PWrap*)c;
    JR jr;
    const JR* j = NULL;
    if (w->join){ jr = composite_jr(w->join, k, v); j = &jr; }
    u64 nk = ev(w->e0, k, v, j);
    u64 nv = ev(w->e1, k, v, j);
    return w->fn(w->rctx, nk, nv);
}

/* ================================ joins ================================== */

typedef struct JoinRun {
    u64* ik;
    u64* iv;
    u64 n, cap;
    int rc;
} JoinRun;

static int join_build_row(void* c, u64 k, u64 v){
    JoinRun* j = (JoinRun*)c;
    if (j->n >= j->cap){
        if (j->n >= A_EXEC_JOIN_MAX){ j->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = j->cap ? j->cap * 2 : 1024;
        /* alpha-query-09: grow ONE array at a time, updating the struct
         * between the calls. The old paired-realloc checked both results
         * together: when #1 succeeded and #2 failed, realloc #1 had
         * already freed the old block while the struct still held the
         * dangling pointer and the new block leaked — the callers'
         * cleanup (free(inner.ik)) then double-freed the stale pointer.
         * Growing sequentially keeps every struct pointer valid at all
         * times; cleanup frees each block exactly once. */
        u64* nk = (u64*)realloc(j->ik, (size_t)nc * sizeof(u64));
        if (!nk){ j->rc = A_ERR_NOMEM; return 1; }
        j->ik = nk;
        u64* nv = (u64*)realloc(j->iv, (size_t)nc * sizeof(u64));
        if (!nv){ j->rc = A_ERR_NOMEM; return 1; }
        j->iv = nv; j->cap = nc;
    }
    j->ik[j->n] = k;
    j->iv[j->n] = v;
    j->n++;
    return 0;
}

typedef struct NLProbe {
    RowFn fn;
    void* rctx;
    const ASqlExpr* cond;
    u8 kind;
    JoinRun* inner;
    u8* matched;      /* A13 JK_FULL: inner-side matched bitmap */
} NLProbe;

static int nl_outer_row(void* c, u64 k, u64 v){
    NLProbe* pr = (NLProbe*)c;
    JoinRun* in = pr->inner;
    if (pr->kind == JK_INNER || pr->kind == JK_LEFT ||
        pr->kind == JK_FULL){
        int matched = 0;
        for (u64 i = 0; i < in->n; i++){
            JR jr = { k, v, in->ik[i], in->iv[i] };
            if (ev(pr->cond, k, v, &jr)){
                matched = 1;
                if (pr->matched) pr->matched[i >> 3] |= (u8)(1u << (i & 7));
                if (pr->fn(pr->rctx, k, in->iv[i]) != 0) return 1;
            }
        }
        if (!matched && (pr->kind == JK_LEFT || pr->kind == JK_FULL))
            return pr->fn(pr->rctx, k, 0) != 0;
        return 0;
    }
    if (pr->kind == JK_SEMI){
        for (u64 i = 0; i < in->n; i++){
            JR jr = { k, v, in->ik[i], in->iv[i] };
            if (ev(pr->cond, k, v, &jr))
                return pr->fn(pr->rctx, k, v) != 0;
        }
        return 0;
    }
    /* ANTI */
    for (u64 i = 0; i < in->n; i++){
        JR jr = { k, v, in->ik[i], in->iv[i] };
        if (ev(pr->cond, k, v, &jr)) return 0;
    }
    return pr->fn(pr->rctx, k, v) != 0;
}

typedef struct HashProbe {
    RowFn fn;
    void* rctx;
    const ASqlExpr* pe;      /* probe expr (side 0) */
    const ASqlExpr* be;      /* build expr (side 1) */
    u8 kind;
    JoinRun* inner;
    i64* heads;
    u32 hcap;
    u64* next;
    u8* matched;             /* A13 JK_FULL: inner-side matched bitmap */
} HashProbe;

static int hash_outer_row(void* c, u64 k, u64 v){
    HashProbe* hp = (HashProbe*)c;
    JR jr0 = { k, v, 0, 0 };
    u64 hkey = ev(hp->pe, k, v, &jr0);
    u32 h = (u32)(a_hash_mix64(hkey) & (hp->hcap - 1));
    int matched = 0;
    for (i64 idx = hp->heads[h]; idx >= 0; idx = (i64)hp->next[(u64)idx]){
        u64 iidx = (u64)idx;
        u64 iv = hp->inner->iv[iidx];
        JR jr1 = { k, v, hp->inner->ik[iidx], iv };
        if (ev(hp->be, k, v, &jr1) != hkey) continue;   /* hash collision */
        matched = 1;
        if (hp->matched) hp->matched[iidx >> 3] |= (u8)(1u << (iidx & 7));
        if (hp->kind == JK_INNER || hp->kind == JK_LEFT ||
            hp->kind == JK_FULL){
            if (hp->fn(hp->rctx, k, iv) != 0) return 1;
        } else {
            break;   /* SEMI: one hit is enough; ANTI: matched */
        }
    }
    if (!matched && (hp->kind == JK_LEFT || hp->kind == JK_FULL))
        return hp->fn(hp->rctx, k, 0) != 0;
    if (!matched && hp->kind == JK_ANTI)
        return hp->fn(hp->rctx, k, v) != 0;
    if (matched && hp->kind == JK_SEMI)
        return hp->fn(hp->rctx, k, v) != 0;
    return 0;
}

/* ================================ sort =================================== */

#define A_EXEC_SORT_KEYS 8

typedef struct SortRow {
    u64 k, v;
    u64 key[A_EXEC_SORT_KEYS];
} SortRow;

typedef struct SortRun {
    SortRow* rows;
    u64 n, cap;
    u32 nkeys;
    const ASqlExpr* order;
    const APlan* join;       /* alpha-query-25: composite mapping */
    int rc;
} SortRun;

static int sort_row(void* c, u64 k, u64 v){
    SortRun* s = (SortRun*)c;
    if (s->n >= s->cap){
        if (s->n >= A_EXEC_SORT_MAX){ s->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = s->cap ? s->cap * 2 : 1024;
        SortRow* nr = (SortRow*)realloc(s->rows, (size_t)nc * sizeof(SortRow));
        if (!nr){ s->rc = A_ERR_NOMEM; return 1; }
        s->rows = nr; s->cap = nc;
    }
    SortRow* r = &s->rows[s->n];
    r->k = k;
    r->v = v;
    if (s->join){
        JR jr = composite_jr(s->join, k, v);
        for (u32 q = 0; q < s->nkeys; q++)
            r->key[q] = ev(s->order->args[q], k, v, &jr);
    } else {
        for (u32 q = 0; q < s->nkeys; q++)
            r->key[q] = ev(s->order->args[q], k, v, NULL);
    }
    s->n++;
    return 0;
}

/* lexicographic over key vectors; ties keep input order (stable merge) */
static int sort_cmp(const SortRow* a, const SortRow* b, u32 nkeys){
    for (u32 q = 0; q < nkeys; q++){
        if (a->key[q] < b->key[q]) return -1;
        if (a->key[q] > b->key[q]) return 1;
    }
    return 0;
}

static void sort_merge(SortRun* s, SortRow* tmp, u64 lo, u64 mid, u64 hi){
    u64 i = lo, j = mid, t = lo;
    while (i < mid && j < hi){
        if (sort_cmp(&s->rows[i], &s->rows[j], s->nkeys) <= 0)
            tmp[t++] = s->rows[i++];
        else
            tmp[t++] = s->rows[j++];
    }
    while (i < mid) tmp[t++] = s->rows[i++];
    while (j < hi)  tmp[t++] = s->rows[j++];
    for (u64 q = lo; q < hi; q++) s->rows[q] = tmp[q];
}

/* ================================ agg ==================================== */

/* v2.1.2 BUG-Q2 (docs/bug-hunt/query-exec-01-03.md): SUM/AVG folded with
 * a bare u64 += and a wrap was silent — in the ledger flagship that is a
 * corrupt total that looks valid. The SQL/pgwire surface types aggregate
 * columns int8 (OID 20, signed; pgwire.c "aggregates report int8"), and
 * PostgreSQL errors 22003 on int8 sum overflow, so the fold is CHECKED
 * here and the publication fails A_ERR_RANGE (pgwire maps it to 22003).
 * The kernel/qlang contract (qlang.h: all arithmetic unsigned 64-bit,
 * wrapping) is untouched — interp.c and the AQOut merges keep their
 * documented wrap. This AggSt serves only the SQL executor paths. */
typedef struct AggSt { u64 sum, cnt, min, max; int ovr; } AggSt;

typedef struct AggRun {
    u64* slots;              /* open addressing: group idx + 1 (0 empty) */
    u32 slot_cap, slot_mask;
    u64* gk;
    AggSt* gst;
    u64 n, cap;
    u8 agg_kind;             /* AGG_* (v1) */
    int agg_on_k;
    int group_on_k;
    int grouped;
    AggSt total;
    int rc;
} AggRun;

static void agg_fold(AggSt* st, u8 kind, u64 x){
    st->cnt++;
    switch (kind){
        case AGG_SUM:
        case AGG_AVG:
            if (st->sum > A_U64_MAX - x) st->ovr = 1;   /* BUG-Q2 */
            st->sum += x;
            break;
        case AGG_MIN:  st->min = st->cnt == 1 ? x : (x < st->min ? x : st->min); break;
        case AGG_MAX:  st->max = st->cnt == 1 ? x : (x > st->max ? x : st->max); break;
        default: break;   /* AGG_COUNT */
    }
}

/* BUG-Q2's publication gate: any fold (total or per-group) that wrapped
 * fails the query loudly before a value is published. */
static int agg_overflow(const AggSt* st){
    return st->ovr != 0;
}

static u64 agg_result(const AggSt* st, u8 kind){
    switch (kind){
        case AGG_SUM:  return st->sum;
        /* v2.1.2 BUG-Q1 (docs/bug-hunt/query-exec-01-03.md): AVG published
         * its SUM — every AVG query returned SUM(x). The count was folded
         * all along (st->cnt); divide at this single publication point,
         * which serves both serial executor paths (the interpreted ev()
         * scan and the v1-JIT-compiled scan feed the same AggRun through
         * agg_row). The kernel-layer AQOut keeps its frozen contract
         * (qlang.h: "AVG is exposed as its SUM") — per-leaf merges must
         * add sums; the division belongs to publication, not merge.
         * Empty input stays 0 (the documented no-NULL (k,v) model; a NULL
         * wire translation is catalog BUG-Q3, a pgwire concern). */
        case AGG_AVG:  return st->cnt ? st->sum / st->cnt : 0;
        case AGG_COUNT: return st->cnt;
        case AGG_MIN:  return st->cnt ? st->min : 0;
        case AGG_MAX:  return st->cnt ? st->max : 0;
        default: return 0;
    }
}

static int agg_rehash(AggRun* a){
    u32 nsc = a->slot_cap * 2;
    u64* ns = (u64*)calloc(nsc, sizeof(u64));
    if (!ns){ a->rc = A_ERR_NOMEM; return -1; }
    for (u64 i = 0; i < a->n; i++){
        u64 h = a_hash_mix64(a->gk[i]) & (nsc - 1);
        while (ns[h]) h = (h + 1) & (nsc - 1);
        ns[h] = i + 1;
    }
    free(a->slots);
    a->slots = ns;
    a->slot_cap = nsc;
    a->slot_mask = nsc - 1;
    return 0;
}

static int agg_row(void* c, u64 k, u64 v){
    AggRun* a = (AggRun*)c;
    u64 x = a->agg_on_k ? k : v;
    agg_fold(&a->total, a->agg_kind, x);

    u64 gk = a->grouped ? (a->group_on_k ? k : v) : 0;
    if (a->n + 1 > a->slot_cap / 2 && agg_rehash(a) != 0) return 1;
    u64 home = a_hash_mix64(gk) & a->slot_mask;
    while (a->slots[home]){
        u64 idx = a->slots[home] - 1;
        if (a->gk[idx] == gk){
            agg_fold(&a->gst[idx], a->agg_kind, x);
            return 0;
        }
        home = (home + 1) & a->slot_mask;
    }
    if (a->n >= a->cap){
        if (a->n >= A_EXEC_AGG_MAX){ a->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = a->cap ? a->cap * 2 : 1024;
        /* alpha-query-09: sequential grow — see join_build_row. The old
         * paired form left a->gk dangling (old block freed by realloc
         * #1) while the second failed, and the error paths' free(a->gk)
         * double-freed it. */
        u64* ngk = (u64*)realloc(a->gk, (size_t)nc * sizeof(u64));
        if (!ngk){ a->rc = A_ERR_NOMEM; return 1; }
        a->gk = ngk;
        AggSt* nst = (AggSt*)realloc(a->gst, (size_t)nc * sizeof(AggSt));
        if (!nst){ a->rc = A_ERR_NOMEM; return 1; }
        a->gst = nst; a->cap = nc;
    }
    a->slots[home] = a->n + 1;
    a->gk[a->n] = gk;
    memset(&a->gst[a->n], 0, sizeof(AggSt));   /* BUG-Q2: zeroes ovr too —
                                                 * the old field-by-field
                                                 * init left it as heap
                                                 * garbage and random
                                                 * A_ERR_RANGEs fired */
    agg_fold(&a->gst[a->n], a->agg_kind, x);
    a->n++;
    return 0;
}

static u8 agg_kind_of(const char* n){
    /* aggregate names arrive in the writer's case */
    if (!n) return AGG_COUNT;
    if (!strcasecmp(n, "sum")) return AGG_SUM;
    if (!strcasecmp(n, "min")) return AGG_MIN;
    if (!strcasecmp(n, "max")) return AGG_MAX;
    if (!strcasecmp(n, "avg")) return AGG_AVG;
    return AGG_COUNT;
}

/* ---- v2.1.2 nq-42 (docs/bug-hunt/net-query-42.md): join-tag carry map ----
 * A hand-built P_AGG / P_AGG_HASH above a join receives the join's
 * COMPOSITE rows, and its arg / group tags may use the four-way join
 * vocabulary ("0k"/"0v"/"1k"/"1v" — plan.c:124-129) instead of "k"/"v".
 * The old dispatch sniffed only col[0]=='k', so "0k" read as VALUE: the
 * aggregate folded the inner value for an argument written as the base
 * key, GROUP BY the outer key grouped by the inner value, and P_AGG_HASH
 * group keys evaluated via ev(..., j==NULL) folded every join-tag leaf
 * to 0 (one giant group). The planner itself never emits these shapes
 * (the post-chain Res carries "k"/"v"; probe-verified this wave — the
 * catalog's SQL trigger does not reproduce through a_plan_build), but
 * a_exec_run is the frozen public channel and must honor the header's
 * own carry law: composite = (outer key, INNER/LEFT inner value), and
 * "references to columns not carried by the composite are rejected
 * rather than mis-evaluated". */
static const APlan* agg_join_below(const APlan* p){
    const APlan* k = p->kids[0];
    while (k && a_plan_kind(k) == P_FILTER)
        k = k->kids[0];
    if (k && (a_plan_kind(k) == P_JOIN_NL ||
              a_plan_kind(k) == P_JOIN_HASH ||
              a_plan_kind(k) == P_JOIN_SEMI))
        return k;
    return NULL;
}

/* classify an aggregate/group column tag against the composite row:
 * 1 = key side, 0 = value side, -1 = not carried (A_ERR_CORRUPT).
 * join==NULL: the single-row vocabulary ("k"/"v"); a plan that uses
 * join tags without a join below is corruption. "*" is COUNT(*)'s
 * never-read placeholder — value side, like the old sniff. */
static int agg_tag_side(const char* col, const APlan* join){
    if (!col) return -1;
    if (col[1] == '\0'){
        if (col[0] == 'k') return 1;
        if (col[0] == 'v' || col[0] == '*') return 0;
        return -1;
    }
    if (!join) return -1;      /* the four-way vocabulary exists only
                                * inside join contexts (plan.c:124-125) */
    if (col[2] != '\0') return -1;
    int semi = join && (join->table_id == JK_SEMI || join->table_id == JK_ANTI);
    if (col[0] == '0'){
        if (col[1] == 'k') return 1;                 /* outer key: always carried */
        if (col[1] == 'v') return semi ? 0 : -1;      /* outer v: SEMI/ANTI pass-through */
        return -1;
    }
    if (col[0] == '1'){
        if (col[1] == 'v') return semi ? -1 : 0;     /* inner v: INNER/LEFT composite */
        return -1;                                    /* inner key never carried */
    }
    return -1;
}

/* walk a group-key expression tree: every SX_COL leaf must be carried by
 * the composite (0 on success, -1 on a non-carried reference) */
static int agg_expr_carried(const ASqlExpr* e, const APlan* join){
    if (!e) return 0;
    if (e->kind == SX_COL){
        if (e->col && e->col[0] == '*' && e->col[1] == '\0') return 0;
        return agg_tag_side(e->col, join) >= 0 ? 0 : -1;
    }
    if (agg_expr_carried(e->l, join) != 0) return -1;
    if (agg_expr_carried(e->r, join) != 0) return -1;
    for (u32 i = 0; i < (u32)e->nargs && i < 8; i++)
        if (agg_expr_carried(e->args[i], join) != 0) return -1;
    return 0;
}

/* ============================ v2.1 runtimes ============================== */

/* ---- P_SCAN_TEMP: materialize a CTE subplan into an AExecRow buffer ----
 * (cap A_EXEC_SORT_MAX per the documented caps; spill fails TOOBIG).
 * Each plan-tree reference re-executes the subplan: MVCC snapshots are
 * immutable, so re-materialization is byte-identical to sharing. */

typedef struct TempRun {
    AExecRow* rows;
    u64 n, cap;
    int rc;
} TempRun;

static int temp_row(void* c, u64 k, u64 v){
    TempRun* t = (TempRun*)c;
    if (t->n >= t->cap){
        if (t->n >= A_EXEC_SORT_MAX){ t->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = t->cap ? t->cap * 2 : 1024;
        AExecRow* nr = (AExecRow*)realloc(t->rows,
                                          (size_t)nc * sizeof(AExecRow));
        if (!nr){ t->rc = A_ERR_NOMEM; return 1; }
        t->rows = nr; t->cap = nc;
    }
    t->rows[t->n].key = k;
    t->rows[t->n].val = v;
    t->n++;
    return 0;
}

/* ---- P_WINDOW: streaming rank pass over (partition, order)-sorted input
 * (single pass, O(n) after the planner's P_SORT; state is O(1)). The
 * cond carries the partition / order expressions (op flags: bit0 = has
 * partition, bit1 = has order) and the function name in col. Output
 * rows are (row key, rank). */

typedef struct WinRun {
    RowFn fn;
    void* rctx;
    const ASqlExpr* pe;      /* partition expr (NULL = none) */
    const ASqlExpr* oe;      /* order expr (NULL = none) */
    const APlan* join;       /* alpha-query-25: composite mapping */
    u8 kind;                 /* 0 row_number, 1 rank, 2 dense_rank */
    int have;
    u64 pp, po;              /* previous partition / order values */
    u64 rn, rk, dk;
} WinRun;

static int win_row(void* c, u64 k, u64 v){
    WinRun* w = (WinRun*)c;
    JR jr;
    const JR* j = NULL;
    if (w->join){ jr = composite_jr(w->join, k, v); j = &jr; }
    u64 part = w->pe ? ev(w->pe, k, v, j) : 0;
    u64 ord  = w->oe ? ev(w->oe, k, v, j) : 0;
    if (!w->have || part != w->pp){
        w->rn = 1; w->rk = 1; w->dk = 1;
    } else {
        w->rn++;
        if (ord != w->po){ w->rk = w->rn; w->dk++; }
    }
    w->have = 1; w->pp = part; w->po = ord;
    u64 res = w->kind == 0 ? w->rn : (w->kind == 1 ? w->rk : w->dk);
    return w->fn(w->rctx, k, res);
}

/* ---- P_AGG_HASH: multi-key hash aggregation ----
 * Open addressing over a splitmix64 fold of the group tuple; probe
 * compares the FULL tuple (hash collisions never merge groups). Cap
 * A_EXEC_AGG_MAX distinct groups (spill fails A_ERR_TOOBIG). Groups
 * emit in first-seen order as (fold(group tuple), agg value) — the
 * fold is the visible group id. */

#define A_EXEC_GROUP_KEYS 4

typedef struct GHGroup { u64 key[A_EXEC_GROUP_KEYS]; AggSt st; } GHGroup;

typedef struct GHAgg {
    u64* slots;               /* open addressing: group idx + 1 (0 empty) */
    u32 slot_cap, slot_mask;
    GHGroup* g;
    u64 n, cap;
    u8 agg_kind;
    int agg_on_k;
    u32 ng;
    const ASqlExpr* gkey[A_EXEC_GROUP_KEYS];
    int semi_composite;       /* nq-42: join below passes the OUTER row
                               * through (SEMI/ANTI) — composite v is "0v" */
    AggSt total;
    int rc;
} GHAgg;

static u64 group_mix(const u64* key, u32 ng){
    u64 h = 0;
    for (u32 i = 0; i < ng; i++)
        h = a_hash_mix64(h ^ (key[i] + 0x9E3779B97F4A7C15ull + (u64)(i + 1)));
    return h;
}

static int gha_rehash(GHAgg* a){
    u32 nsc = a->slot_cap * 2;
    u64* ns = (u64*)calloc(nsc, sizeof(u64));
    if (!ns){ a->rc = A_ERR_NOMEM; return -1; }
    for (u64 i = 0; i < a->n; i++){
        u64 h = group_mix(a->g[i].key, a->ng) & (nsc - 1);
        while (ns[h]) h = (h + 1) & (nsc - 1);
        ns[h] = i + 1;
    }
    free(a->slots);
    a->slots = ns;
    a->slot_cap = nsc;
    a->slot_mask = nsc - 1;
    return 0;
}

static int gha_row(void* c, u64 k, u64 v){
    GHAgg* a = (GHAgg*)c;
    u64 x = a->agg_on_k ? k : v;
    agg_fold(&a->total, a->agg_kind, x);
    /* nq-42: group keys evaluate against the join's composite mapping —
     * "0k" reads the outer key, the composite value slot ("1v" under
     * INNER/LEFT, "0v" under SEMI/ANTI) reads v. The old ev(..., NULL)
     * folded every join-tag leaf to 0 and collapsed the whole input
     * into one group. */
    JR jr;
    memset(&jr, 0, sizeof jr);
    if (a->semi_composite){ jr.k0 = k; jr.v0 = v; }
    else                  { jr.k0 = k; jr.v1 = v; }
    u64 key[A_EXEC_GROUP_KEYS];
    for (u32 i = 0; i < a->ng; i++)
        key[i] = ev(a->gkey[i], k, v, &jr);
    if (a->n + 1 > a->slot_cap / 2 && gha_rehash(a) != 0) return 1;
    u64 home = group_mix(key, a->ng) & a->slot_mask;
    while (a->slots[home]){
        u64 idx = a->slots[home] - 1;
        if (memcmp(a->g[idx].key, key, sizeof(u64) * a->ng) == 0){
            agg_fold(&a->g[idx].st, a->agg_kind, x);
            return 0;
        }
        home = (home + 1) & a->slot_mask;
    }
    if (a->n >= a->cap){
        if (a->n >= A_EXEC_AGG_MAX){ a->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = a->cap ? a->cap * 2 : 1024;
        GHGroup* ng2 = (GHGroup*)realloc(a->g, (size_t)nc * sizeof(GHGroup));
        if (!ng2){ a->rc = A_ERR_NOMEM; return 1; }
        a->g = ng2; a->cap = nc;
    }
    a->slots[home] = a->n + 1;
    memcpy(a->g[a->n].key, key, sizeof(u64) * a->ng);
    memset(&a->g[a->n].st, 0, sizeof(AggSt));
    agg_fold(&a->g[a->n].st, a->agg_kind, x);
    a->n++;
    return 0;
}

/* P_JOIN_SEMI hashability (mirror of the planner's hashable_cond) */
static int cond_hashable_exec(const ASqlExpr* c){
    if (!c || c->kind != SX_BINOP || c->op != SOP_EQ) return 0;
    if (!c->l || !c->r || c->l->kind != SX_COL || c->r->kind != SX_COL)
        return 0;
    if (!c->l->col || !c->r->col) return 0;
    int l0 = c->l->col[0]=='0', l1 = c->l->col[0]=='1';
    int r0 = c->r->col[0]=='0', r1 = c->r->col[0]=='1';
    return (l0 && r1) || (l1 && r0);
}

/* ---- alpha D2: P_DISTINCT / P_SETOP ----
 * A shared open-addressing (k,v) pair set, first-seen emission order,
 * capped at A_EXEC_SORT_MAX distinct rows (spill fails A_ERR_TOOBIG —
 * the P_SORT law). The mix is splitmix over the pair so distinct rows
 * land in distinct slots (the exact hash never merges two rows: the
 * probe compares the full pair). */
typedef struct PairSet {
    u64* slot;            /* open addressing: 0 empty, else idx+1 */
    u32 cap, mask;
    AExecRow* rows;       /* first-seen order buffer */
    u64 n, cap_rows;
    int rc;
} PairSet;

static u64 pair_mix(u64 k, u64 v){
    return a_hash_mix64(k ^ a_hash_mix64(v + 0x9E3779B97F4A7C15ull));
}

static int pset_grow(PairSet* s){
    u32 nsc = s->cap ? s->cap * 2 : 1024;
    u64* ns = (u64*)calloc(nsc, sizeof(u64));
    if (!ns){ s->rc = A_ERR_NOMEM; return -1; }
    for (u64 i = 0; i < s->n; i++){
        u64 h = pair_mix(s->rows[i].key, s->rows[i].val) & (nsc - 1);
        while (ns[h]) h = (h + 1) & (nsc - 1);
        ns[h] = i + 1;
    }
    free(s->slot);
    s->slot = ns;
    s->cap = nsc;
    s->mask = nsc - 1;
    return 0;
}

/* returns 1 when the pair is NEW (and remembers it) */
static int pset_add(PairSet* s, u64 k, u64 v){
    if (s->n + 1 > s->cap / 2 && pset_grow(s) != 0) return -1;
    u64 h = pair_mix(k, v) & s->mask;
    while (s->slot[h]){
        u64 idx = s->slot[h] - 1;
        if (s->rows[idx].key == k && s->rows[idx].val == v) return 0;
        h = (h + 1) & s->mask;
    }
    if (s->n >= s->cap_rows){
        if (s->n >= A_EXEC_SORT_MAX){ s->rc = A_ERR_TOOBIG; return -1; }
        u64 nc = s->cap_rows ? s->cap_rows * 2 : 1024;
        AExecRow* nr = (AExecRow*)realloc(s->rows,
                                          (size_t)nc * sizeof(AExecRow));
        if (!nr){ s->rc = A_ERR_NOMEM; return -1; }
        s->rows = nr; s->cap_rows = nc;
    }
    s->slot[h] = s->n + 1;
    s->rows[s->n].key = k;
    s->rows[s->n].val = v;
    s->n++;
    return 1;
}

static void pset_free(PairSet* s){
    free(s->slot);
    free(s->rows);
}

/* ---- P_DISTINCT: emit each distinct input row once ---- */
typedef struct DistRun {
    PairSet set;
    RowFn fn;
    void* rctx;
} DistRun;

static int distinct_row(void* c, u64 k, u64 v){
    DistRun* d = (DistRun*)c;
    int fresh = pset_add(&d->set, k, v);
    if (fresh < 0) return 1;
    if (!fresh) return 0;
    return d->fn(d->rctx, k, v);
}

/* ---- P_SETOP: the materialized lhs + the streamed rhs ---- */
typedef struct SetRun {
    AExecRow* lhs;           /* materialized left side */
    u64 n_lhs, cap_lhs;
    PairSet rhs_set;         /* INTERSECT/EXCEPT: the rhs membership */
    PairSet out_set;          /* dedup on emission (non-ALL) */
    RowFn fn;
    void* rctx;
    int rc;
    int stopped;             /* the consumer's benign early stop */
    u8 op;                   /* 1 union 2 intersect 3 except */
    u8 all;
    int have_rhs_set;
} SetRun;

static int setop_lhs_row(void* c, u64 k, u64 v){
    SetRun* s = (SetRun*)c;
    if (s->op == 1){
        /* UNION: the lhs streams OUT as it materializes (dedup on
         * non-ALL through the shared out_set — the rhs stream consults
         * the same set, so a pair seen on the lhs never re-emits) */
        if (!s->all){
            int fresh = pset_add(&s->out_set, k, v);
            if (fresh < 0){ s->rc = s->out_set.rc; return 1; }
            if (!fresh) return 0;
        }
        if (s->fn(s->rctx, k, v) != 0){ s->stopped = 1; return 1; }
        return 0;
    }
    if (s->n_lhs >= s->cap_lhs){
        if (s->n_lhs >= A_EXEC_SORT_MAX){ s->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = s->cap_lhs ? s->cap_lhs * 2 : 1024;
        AExecRow* nr = (AExecRow*)realloc(s->lhs,
                                          (size_t)nc * sizeof(AExecRow));
        if (!nr){ s->rc = A_ERR_NOMEM; return 1; }
        s->lhs = nr; s->cap_lhs = nc;
    }
    s->lhs[s->n_lhs].key = k;
    s->lhs[s->n_lhs].val = v;
    s->n_lhs++;
    return 0;
}

static int setop_rhs_row(void* c, u64 k, u64 v){
    SetRun* s = (SetRun*)c;
    switch (s->op){
        case 1:  /* UNION: rhs rows not seen on the lhs (non-ALL also
                    dedups within the rhs) */
            if (!s->all){
                int fresh = pset_add(&s->out_set, k, v);
                if (fresh < 0){ s->rc = s->out_set.rc; return 1; }
                if (!fresh) return 0;
            }
            return s->fn(s->rctx, k, v);
        case 2:  /* INTERSECT: remember the rhs pair */
        case 3:  /* EXCEPT: same */
            s->have_rhs_set = 1;
            if (pset_add(&s->rhs_set, k, v) < 0){
                s->rc = s->rhs_set.rc;
                return 1;
            }
            return 0;
    }
    return 0;
}

/* ================================ limit ================================== */

typedef struct LimRun {
    u64 skip, take, limit;
    RowFn fn;
    void* rctx;
} LimRun;

static int limit_row(void* c, u64 k, u64 v){
    LimRun* l = (LimRun*)c;
    if (l->skip > 0){ l->skip--; return 0; }
    if (l->take >= l->limit) return 1;   /* stop the drain early */
    l->take++;
    return l->fn(l->rctx, k, v);
}

/* ================================ fusion ================================= */

typedef struct FusRun {
    AVecHit* vh; u32 nv;      /* kid 0: vector hits */
    AFtsHit* fh; u32 nf;      /* kid 1: fts hits */
} FusRun;

static int fus_vec_row(void* c, u64 k, u64 v){
    FusRun* f = (FusRun*)c;
    if (f->nv < 64){
        f->vh[f->nv].row_id = k;
        f->vh[f->nv].dist = unbit_f32(v);
        f->nv++;
    }
    return 0;
}

static int fus_fts_row(void* c, u64 k, u64 v){
    FusRun* f = (FusRun*)c;
    if (f->nf < 64){
        f->fh[f->nf].doc_id = k;
        f->fh[f->nf].bm25 = unbit_f32(v);
        f->nf++;
    }
    return 0;
}

/* ===================== item 21: the built-in node drains ===============
 * One dr_* per plan kind (the join triple shares one body -- exactly the
 * switch arm it came from). Each receives the registry's public
 * AExecNodeCtx and casts it back to ExCtx (the first-member law); the
 * bodies are the pre-registry switch arms verbatim, indentation kept --
 * the byte-identity refactor guarantee, re-proven by the battery at
 * this commit. */

static int dr_scan_btree(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    /* item 13: the range scans ride the SAME tiered machinery the full
     * scans ride — scan_jit lowers the cond (or the claim-free RLS
     * policies) through the adaptive tier (stencil for short ranges,
     * the vectorizing cascade for long ones, the interpreted per-row
     * path for everything the grammar cannot take). The three paths
     * answer bit-for-bit identical rows (the directory's equivalence
     * gate); the point/range scan was the last interpreter-only scan
     * shape, and the wire workload's hottest one. */
    return scan_jit(x, p, fn, rctx);
}

static int dr_scan_jit(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
            return scan_jit(x, p, fn, rctx);
}

static int dr_scan_index(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
            return scan_index(x, p, fn, rctx);
}

static int dr_scan_vector(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
            return scan_vector(x, p, fn, rctx);
}

static int dr_scan_fts(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
            return scan_fts(x, p, fn, rctx);
}

static int dr_filter(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond) return ex_drain(x, p->kids[0], fn, rctx);
            /* alpha-query-25: validate the carry vocabulary before any
             * row flows (the nq-42 law, extended from the agg paths) */
            {
                const APlan* fj = agg_join_below(p);
                if (agg_expr_carried(p->cond, fj) != 0)
                    return ex_err(x, A_ERR_CORRUPT);
                FWrap w = { p->cond, fn, rctx, fj };
                rc = ex_drain(x, p->kids[0], filter_row, &w);
                return x->pub.rc ? x->pub.rc : rc;
            }
}

static int dr_project(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            PWrap w = { NULL, NULL, fn, rctx, NULL };
            if (p->cond && p->cond->kind == SX_FUNC && p->cond->nargs >= 2){
                w.e0 = p->cond->args[0];
                w.e1 = p->cond->args[1];
            }
            if (!w.e0 || !w.e1) return ex_err(x, A_ERR_CORRUPT);
            {
                const APlan* pj = agg_join_below(p);
                if (agg_expr_carried(w.e0, pj) != 0 ||
                    agg_expr_carried(w.e1, pj) != 0)
                    return ex_err(x, A_ERR_CORRUPT);
                w.join = pj;
            }
            rc = ex_drain(x, p->kids[0], project_row, &w);
            return x->pub.rc ? x->pub.rc : rc;
}

static int dr_join(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            /* materialize the inner side first */
            JoinRun inner;
            memset(&inner, 0, sizeof inner);
            rc = ex_drain(x, p->kids[1], join_build_row, &inner);
            if (x->pub.rc){ free(inner.ik); free(inner.iv); return x->pub.rc; }
            if (inner.rc){
                free(inner.ik); free(inner.iv);
                return ex_err(x, inner.rc);
            }
            /* alpha-query-27: rc != A_OK with x->rc==0 and inner.rc==0
             * is the documented benign early-stop channel (a P_LIMIT
             * under the inner side fires it; the planner never builds
             * that shape, but a_exec_run is the frozen public channel).
             * The partial materialization IS the inner side — the same
             * discipline P_SCAN_TEMP applies to its body drain. The
             * old code published the raw stop code (1 — not an A_ERR_*
             * value; the error enum spans -1..-10) as the query's
             * error, half-emitting the outer side first. */
            u8 kind = (u8)p->table_id;
            /* amendment A13: JK_FULL's unmatched-inner bitmap — sized
             * over the materialized side, freed on every exit below */
            u8* matched = NULL;
            if (kind == JK_FULL && inner.n){
                matched = (u8*)calloc((size_t)((inner.n + 7) >> 3), 1);
                if (!matched){
                    free(inner.ik); free(inner.iv);
                    return ex_err(x, A_ERR_NOMEM);
                }
            }
            /* alpha-query-06: the branch tests must use the MASKED kind
             * (plan.h's dispatch law — the same v2.1 fix the outer switch
             * got). A hinted P_JOIN_NL (A_PLAN_HINT rides the raw kind)
             * fell through the NL test into the hash-join arm, whose
             * shape check rejected the legal plan with A_ERR_CORRUPT. */
            APlanKind pk_ = a_plan_kind(p);
            if (pk_ == P_JOIN_NL ||
                (pk_ == P_JOIN_SEMI && !cond_hashable_exec(p->cond))){
                if (!p->cond){ free(inner.ik); free(inner.iv);
                free(matched);
                return ex_err(x, A_ERR_CORRUPT); }
                NLProbe pr;
                memset(&pr, 0, sizeof pr);
                pr.fn = fn; pr.rctx = rctx;
                pr.cond = p->cond;
                pr.kind = kind;
                pr.inner = &inner;
                pr.matched = matched;
                rc = ex_drain(x, p->kids[0], nl_outer_row, &pr);
                /* A13: the FULL sweep — inner rows no outer row matched
                 * emit (inner key, 0), ascending inner order (the
                 * documented emission law: outer-major first, then the
                 * null-extended inner side) */
                if (kind == JK_FULL && !x->pub.rc && rc == A_OK && matched){
                    for (u64 i = 0; i < inner.n; i++){
                        if (matched[i >> 3] & (u8)(1u << (i & 7))) continue;
                        if (fn(rctx, inner.ik[i], 0) != 0) break;
                    }
                }
                free(inner.ik); free(inner.iv);
                free(matched);
                return x->pub.rc ? x->pub.rc : rc;
            }
            /* hash join: cond must be col=col across the two sides */
            if (!p->cond || p->cond->kind != SX_BINOP || p->cond->op != SOP_EQ ||
                !p->cond->l || !p->cond->r ||
                p->cond->l->kind != SX_COL || p->cond->r->kind != SX_COL){
                free(inner.ik); free(inner.iv);
                free(matched);
                return ex_err(x, A_ERR_CORRUPT);
            }
            const ASqlExpr* pe = p->cond->l;
            const ASqlExpr* be = p->cond->r;
            if (pe->col[0] == '1'){
                const ASqlExpr* t = pe; pe = be; be = t;
            }
            if (pe->col[0] != '0' || be->col[0] != '1'){
                free(inner.ik); free(inner.iv);
                free(matched);
                return ex_err(x, A_ERR_CORRUPT);
            }
            u32 hcap = 16;
            while ((u64)hcap * 2 < inner.n * 2) hcap <<= 1;
            i64* heads = (i64*)malloc((size_t)hcap * sizeof(i64));
            u64* next = (u64*)malloc((size_t)(inner.n ? inner.n : 1) * sizeof(u64));
            if (!heads || !next){
                free(heads); free(next);
                free(inner.ik); free(inner.iv);
                free(matched);
                return ex_err(x, A_ERR_NOMEM);
            }
            for (u32 i = 0; i < hcap; i++) heads[i] = -1;
            /* insert REVERSED so bucket traversal is ascending inner order */
            for (u64 i = inner.n; i > 0; i--){
                u64 idx = i - 1;
                JR jr = { 0, 0, inner.ik[idx], inner.iv[idx] };
                u64 hkey = ev(be, 0, 0, &jr);
                u32 h = (u32)(a_hash_mix64(hkey) & (hcap - 1));
                next[idx] = (heads[h] < 0) ? A_U64_MAX : (u64)heads[h];
                heads[h] = (i64)idx;
            }
            HashProbe hp;
            memset(&hp, 0, sizeof hp);
            hp.fn = fn; hp.rctx = rctx;
            hp.pe = pe; hp.be = be;
            hp.kind = kind;
            hp.inner = &inner;
            hp.heads = heads; hp.hcap = hcap; hp.next = next;
            hp.matched = matched;
            rc = ex_drain(x, p->kids[0], hash_outer_row, &hp);
            /* A13: the FULL sweep (the NL arm's law, verbatim) */
            if (kind == JK_FULL && !x->pub.rc && rc == A_OK && matched){
                for (u64 i = 0; i < inner.n; i++){
                    if (matched[i >> 3] & (u8)(1u << (i & 7))) continue;
                    if (fn(rctx, inner.ik[i], 0) != 0) break;
                }
            }
            free(heads); free(next);
            free(inner.ik); free(inner.iv);
            free(matched);
            return x->pub.rc ? x->pub.rc : rc;
}

static int dr_agg(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond || p->cond->kind != SX_FUNC || p->cond->nargs < 1 ||
                !p->cond->args[0] || p->cond->args[0]->kind != SX_COL ||
                !p->cond->args[0]->col)
                return ex_err(x, A_ERR_CORRUPT);
            /* nq-42: classify arg/group tags against the composite row */
            const APlan* aj = agg_join_below(p);
            int side = agg_tag_side(p->cond->args[0]->col, aj);
            if (side < 0) return ex_err(x, A_ERR_CORRUPT);
            int gside = 0;
            int grouped = p->cond->nargs == 2 && p->cond->args[1];
            if (grouped){
                if (p->cond->args[1]->kind != SX_COL ||
                    !p->cond->args[1]->col)
                    return ex_err(x, A_ERR_CORRUPT);
                gside = agg_tag_side(p->cond->args[1]->col, aj);
                if (gside < 0) return ex_err(x, A_ERR_CORRUPT);
            }
            AggRun a;
            memset(&a, 0, sizeof a);
            a.slot_cap = 1024;
            a.slots = (u64*)calloc(a.slot_cap, sizeof(u64));
            if (!a.slots) return A_ERR_NOMEM;
            a.slot_mask = a.slot_cap - 1;
            a.agg_kind = agg_kind_of(p->cond->col);
            a.agg_on_k = side == 1;
            a.grouped = grouped;
            a.group_on_k = gside == 1;
            rc = ex_drain(x, p->kids[0], agg_row, &a);
            if (x->pub.rc || rc != A_OK || a.rc){
                int r = x->pub.rc ? x->pub.rc : (a.rc ? a.rc : rc);
                free(a.slots); free(a.gk); free(a.gst);
                return ex_err(x, r);
            }
            /* BUG-Q2: a wrapped SUM/AVG fails loudly before publication.
             * alpha-query-17: the UNREQUESTED grand total must not fail
             * a GROUP BY query — every per-group SUM can be perfectly
             * representable while the sum-of-all-input wraps u64 (the
             * flagship ledger case: per-account balances fit, the
             * universe total does not; PostgreSQL answers these). The
             * total still feeds the root's agg_val/agg_n wire fields
             * with its documented wrap; only the values the query
             * actually publishes are gated. */
            if (!a.grouped && agg_overflow(&a.total)){
                free(a.slots); free(a.gk); free(a.gst);
                return ex_err(x, A_ERR_RANGE);
            }
            for (u64 i = 0; i < a.n; i++){
                if (agg_overflow(&a.gst[i])){
                    free(a.slots); free(a.gk); free(a.gst);
                    return ex_err(x, A_ERR_RANGE);
                }
            }
            /* whole-input totals ride the out struct when P_AGG is root */
            x->agg_total_val = agg_result(&a.total, a.agg_kind);
            x->agg_total_rows = a.total.cnt;
            if (!a.grouped && a.n == 0){
                /* a bare aggregate over an empty input still yields the
                 * single whole-table row (0, agg over nothing) */
                fn(rctx, 0, agg_result(&a.total, a.agg_kind));
            }
            for (u64 i = 0; i < a.n; i++){
                u64 val = agg_result(&a.gst[i], a.agg_kind);
                if (fn(rctx, a.gk[i], val) != 0) break;
            }
            free(a.slots); free(a.gk); free(a.gst);
            return x->pub.rc ? x->pub.rc : A_OK;
}

static int dr_sort(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond || p->cond->kind != SX_FUNC || p->cond->nargs < 1 ||
                p->cond->nargs > A_EXEC_SORT_KEYS)
                return ex_err(x, A_ERR_CORRUPT);
            SortRun s;
            memset(&s, 0, sizeof s);
            s.nkeys = p->cond->nargs;
            s.order = p->cond;
            {
                const APlan* sj = agg_join_below(p);
                for (u32 q = 0; q < s.nkeys; q++)
                    if (agg_expr_carried(p->cond->args[q], sj) != 0)
                        return ex_err(x, A_ERR_CORRUPT);
                s.join = sj;
            }
            rc = ex_drain(x, p->kids[0], sort_row, &s);
            if (x->pub.rc || rc != A_OK || s.rc){
                int r = x->pub.rc ? x->pub.rc : (s.rc ? s.rc : rc);
                free(s.rows);
                return ex_err(x, r);
            }
            if (s.n > 1){
                SortRow* tmp = (SortRow*)malloc((size_t)s.n * sizeof(SortRow));
                if (!tmp){ free(s.rows); return ex_err(x, A_ERR_NOMEM); }
                for (u64 width = 1; width < s.n; width *= 2){
                    for (u64 lo = 0; lo < s.n; lo += 2*width){
                        u64 mid = lo + width < s.n ? lo + width : s.n;
                        u64 hi = lo + 2*width < s.n ? lo + 2*width : s.n;
                        if (mid < hi)
                            sort_merge(&s, tmp, lo, mid, hi);
                    }
                }
                free(tmp);
            }
            for (u64 i = 0; i < s.n; i++){
                if (fn(rctx, s.rows[i].k, s.rows[i].v) != 0) break;
            }
            free(s.rows);
            return x->pub.rc ? x->pub.rc : A_OK;
}

/* ---- item 18: the P_RECURSIVE worklist driver ----
 * Semantics (documented in the commit + sql.h): drain the SEED into the
 * first buffer; emit it; then iterate — drain the TERM (whose marked
 * self-scan reads the CURRENT buffer) into the next buffer, drop rows
 * the CYCLE GUARD has already seen, emit the fresh ones, and repeat
 * until the worklist empties or the DEPTH CAP refuses loudly (a cap
 * hit with pending work is A_ERR_TOOBIG, never a silent truncation).
 * Emission order: generation-major (seed, then term output per
 * iteration), key order preserved within each generation. */
typedef struct RecurCollect {
    TempRun* t;
    PairSet* seen;       /* the cycle guard (NULL = off) */
    int rc;
} RecurCollect;

static int recur_row(void* c, u64 k, u64 v){
    RecurCollect* rc_ = (RecurCollect*)c;
    if (rc_->seen){
        int fresh = pset_add(rc_->seen, k, v);
        if (fresh < 0){ rc_->rc = rc_->seen->rc; return 1; }
        if (!fresh) return 0;    /* the cycle guard: seen already */
    }
    if (rc_->t->n >= rc_->t->cap){
        if (rc_->t->n >= A_EXEC_SORT_MAX){
            rc_->rc = A_ERR_TOOBIG;
            return 1;
        }
        u64 nc = rc_->t->cap ? rc_->t->cap * 2 : 1024;
        AExecRow* nr = (AExecRow*)realloc(rc_->t->rows,
                                          (size_t)nc * sizeof(AExecRow));
        if (!nr){ rc_->rc = A_ERR_NOMEM; return 1; }
        rc_->t->rows = nr; rc_->t->cap = nc;
    }
    rc_->t->rows[rc_->t->n].key = k;
    rc_->t->rows[rc_->t->n].val = v;
    rc_->t->n++;
    return 0;
}

static int dr_recursive(AExecNodeCtx* xc, const APlan* p, RowFn fn,
                        void* rctx){
    ExCtx* x = (ExCtx*)xc;
    if (!p->kids[0] || !p->kids[1])
        return ex_err(x, A_ERR_CORRUPT);
    u64 cap = p->lo ? p->lo : A_RECUR_DEPTH_DEF;
    int guard = (p->hi & 1) != 0;

    /* the seed generation */
    TempRun cur;
    memset(&cur, 0, sizeof cur);
    PairSet seen;
    memset(&seen, 0, sizeof seen);
    RecurCollect c0 = { &cur, guard ? &seen : NULL, 0 };
    int rc = ex_drain(x, p->kids[0], recur_row, &c0);
    if (x->pub.rc || c0.rc){
        free(cur.rows); pset_free(&seen);
        return ex_err(x, x->pub.rc ? x->pub.rc : c0.rc);
    }
    for (u64 i = 0; i < cur.n; i++)
        if (fn(rctx, cur.rows[i].key, cur.rows[i].val) != 0){
            free(cur.rows); pset_free(&seen);
            return x->pub.rc ? x->pub.rc : A_OK;
        }

    /* the term iterations */
    u64 depth = 1;
    while (cur.n && depth < cap){
        TempRun next;
        memset(&next, 0, sizeof next);
        x->recur_wl = &cur;
        RecurCollect c1 = { &next, guard ? &seen : NULL, 0 };
        rc = ex_drain(x, p->kids[1], recur_row, &c1);
        x->recur_wl = NULL;
        (void)rc;   /* the collect channel owns the term's errors; the
                     * drain's benign-stop rc folds into the buffer */
        if (x->pub.rc || c1.rc){
            free(cur.rows); free(next.rows); pset_free(&seen);
            return ex_err(x, x->pub.rc ? x->pub.rc : c1.rc);
        }
        free(cur.rows);
        cur = next;
        depth++;
        if (!cur.n) break;
        for (u64 i = 0; i < cur.n; i++)
            if (fn(rctx, cur.rows[i].key, cur.rows[i].val) != 0){
                free(cur.rows); pset_free(&seen);
                return x->pub.rc ? x->pub.rc : A_OK;
            }
    }
    int stopped_at_cap = (cur.n != 0 && depth >= cap);
    free(cur.rows);
    pset_free(&seen);
    if (stopped_at_cap){
        /* 0.0.2 β-3 (amendment A25, the stack-depth law): the recursive
         * CTE depth cap is the recursion class the parser's expression
         * caps and the sigaltstack guard belong to — PG's 54001
         * statement_too_complex (E0032), not the generic width family.
         * The rc stays TOOBIG (the loud, never-truncated contract);
         * the structured slot carries the depth class. */
        a_err_set_msg(A_EID_STATEMENT_TOO_COMPLEX,
                      "recursive cte depth limit exceeded");
        return ex_err(x, A_ERR_TOOBIG);  /* loud, never truncated */
    }
    return x->pub.rc ? x->pub.rc : A_OK;
}

static int dr_scan_temp(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
    /* item 18: the marked self-reference — the rows come from the
     * P_RECURSIVE driver's current worklist, never a sub-plan */
    if (p->table_id & A_RECUR_MARK){
        const TempRun* wl = x->recur_wl;
        if (!wl) return ex_err(x, A_ERR_CORRUPT);
        for (u64 i = 0; i < wl->n; i++){
            if (p->cond && !ev(p->cond, wl->rows[i].key, wl->rows[i].val, NULL))
                continue;
            if (fn(rctx, wl->rows[i].key, wl->rows[i].val) != 0) break;
        }
        return x->pub.rc ? x->pub.rc : A_OK;
    }
            /* v2.1: materialize the CTE subplan, then scan the buffer
             * (residual cond interpreted — temp scans never JIT) */
            if (!p->kids[0]) return ex_err(x, A_ERR_CORRUPT);
            TempRun t;
            memset(&t, 0, sizeof t);
            rc = ex_drain(x, p->kids[0], temp_row, &t);
            if (x->pub.rc || t.rc){
                free(t.rows);
                return ex_err(x, x->pub.rc ? x->pub.rc : t.rc);
            }
            /* rc != A_OK without x->rc/t.rc is a benign early stop (a
             * LIMIT inside the CTE body): the partial buffer is the CTE
             * (the value is deliberately unread — the old switch's
             * shared `rc` hid that; the registry's per-node scope
             * makes it explicit) */
            (void)rc;
            for (u64 i = 0; i < t.n; i++){
                if (p->cond &&
                    !ev(p->cond, t.rows[i].key, t.rows[i].val, NULL))
                    continue;
                if (fn(rctx, t.rows[i].key, t.rows[i].val) != 0) break;
            }
            free(t.rows);
            return x->pub.rc ? x->pub.rc : A_OK;
}

static int dr_window(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond || p->cond->kind != SX_FUNC || !p->cond->col ||
                p->cond->nargs > 2)
                return ex_err(x, A_ERR_CORRUPT);
            WinRun w;
            memset(&w, 0, sizeof w);
            if (!strcasecmp(p->cond->col, "row_number")) w.kind = 0;
            else if (!strcasecmp(p->cond->col, "rank")) w.kind = 1;
            else if (!strcasecmp(p->cond->col, "dense_rank")) w.kind = 2;
            else return ex_err(x, A_ERR_CORRUPT);
            int has_p = p->cond->op & 1;
            int has_o = p->cond->op & 2;
            if (has_p) w.pe = p->cond->args[0];
            if (has_o) w.oe = p->cond->args[has_p ? 1 : 0];
            {
                const APlan* wj = agg_join_below(p);
                if ((w.pe && agg_expr_carried(w.pe, wj) != 0) ||
                    (w.oe && agg_expr_carried(w.oe, wj) != 0))
                    return ex_err(x, A_ERR_CORRUPT);
                w.join = wj;
            }
            w.fn = fn; w.rctx = rctx;
            rc = ex_drain(x, p->kids[0], win_row, &w);
            return x->pub.rc ? x->pub.rc : rc;
}

static int dr_agg_hash(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond || p->cond->kind != SX_FUNC || !p->cond->col ||
                p->cond->nargs < 3 ||
                (u32)(p->cond->nargs - 1) > A_EXEC_GROUP_KEYS ||
                !p->cond->args[0] || p->cond->args[0]->kind != SX_COL ||
                !p->cond->args[0]->col)
                return ex_err(x, A_ERR_CORRUPT);
            /* nq-42: classify the arg and every group-key expression's
             * leaves against the composite row */
            const APlan* aj = agg_join_below(p);
            int side = agg_tag_side(p->cond->args[0]->col, aj);
            if (side < 0) return ex_err(x, A_ERR_CORRUPT);
            for (u32 i = 0; i < (u32)(p->cond->nargs - 1); i++){
                if (!p->cond->args[1 + i])
                    return ex_err(x, A_ERR_CORRUPT);
                if (agg_expr_carried(p->cond->args[1 + i], aj) != 0)
                    return ex_err(x, A_ERR_CORRUPT);
            }
            GHAgg a;
            memset(&a, 0, sizeof a);
            a.slot_cap = 1024;
            a.slots = (u64*)calloc(a.slot_cap, sizeof(u64));
            if (!a.slots) return A_ERR_NOMEM;
            a.slot_mask = a.slot_cap - 1;
            a.agg_kind = agg_kind_of(p->cond->col);
            a.agg_on_k = side == 1;
            a.semi_composite = aj &&
                (aj->table_id == JK_SEMI || aj->table_id == JK_ANTI);
            a.ng = (u32)(p->cond->nargs - 1);
            for (u32 i = 0; i < a.ng; i++)
                a.gkey[i] = p->cond->args[1 + i];
            rc = ex_drain(x, p->kids[0], gha_row, &a);
            if (x->pub.rc || rc != A_OK || a.rc){
                int r = x->pub.rc ? x->pub.rc : (a.rc ? a.rc : rc);
                free(a.slots); free(a.g);
                return ex_err(x, r);
            }
            /* BUG-Q2 per-group gate. alpha-query-17: the total gate is
             * GONE here — P_AGG_HASH exists only for GROUP BY (the
             * planner requires n_group 2..4; see the alpha-query-01 note
             * below), so the whole-input total is never a value this
             * query publishes; it feeds agg_val/agg_n with its wrap. */
            for (u64 i = 0; i < a.n; i++){
                if (agg_overflow(&a.g[i].st)){
                    free(a.slots); free(a.g);
                    return ex_err(x, A_ERR_RANGE);
                }
            }
            x->agg_total_val = agg_result(&a.total, a.agg_kind);
            x->agg_total_rows = a.total.cnt;
            /* alpha-query-01: NO bare-row emission for empty input here.
             * P_AGG_HASH is only ever produced for GROUPED aggregates
             * (the planner requires n_group in 2..4), so a.n == 0 means
             * "GROUP BY with zero groups" — SQL (and the 1-key P_AGG
             * path, and the parallel executor) correctly emit ZERO rows.
             * The old block emitted a spurious (0, agg) row; the
             * "matching P_AGG" comment was false — P_AGG guards with
             * !a.grouped, which is never true here. */
            for (u64 i = 0; i < a.n; i++){
                u64 gid = group_mix(a.g[i].key, a.ng);
                u64 val = agg_result(&a.g[i].st, a.agg_kind);
                if (fn(rctx, gid, val) != 0) break;
            }
            free(a.slots); free(a.g);
            return x->pub.rc ? x->pub.rc : A_OK;
}

static int dr_limit(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            LimRun l;
            l.skip = p->lo;
            l.take = 0;
            l.limit = p->top_k;
            l.fn = fn; l.rctx = rctx;
            rc = ex_drain(x, p->kids[0], limit_row, &l);
            return x->pub.rc ? x->pub.rc : rc;
}

static int dr_distinct(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            DistRun d;
            memset(&d, 0, sizeof d);
            d.fn = fn; d.rctx = rctx;
            rc = ex_drain(x, p->kids[0], distinct_row, &d);
            int r = x->pub.rc ? x->pub.rc : (d.set.rc ? d.set.rc : rc);
            pset_free(&d.set);
            return r == A_OK ? A_OK : ex_err(x, r);
}

static int dr_setop(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!p->cond || p->cond->kind != SX_FUNC || !p->cond->col)
                return ex_err(x, A_ERR_CORRUPT);
            SetRun s;
            memset(&s, 0, sizeof s);
            s.fn = fn; s.rctx = rctx;
            s.op = strcmp(p->cond->col, "union") == 0 ? 1
                 : strcmp(p->cond->col, "intersect") == 0 ? 2 : 3;
            s.all = (u8)(p->cond->op & 1);
            /* materialize the lhs (its rows flow first, first-seen) */
            rc = ex_drain(x, p->kids[0], setop_lhs_row, &s);
            if (x->pub.rc || s.rc){
                int r = x->pub.rc ? x->pub.rc : s.rc;
                free(s.lhs); pset_free(&s.rhs_set); pset_free(&s.out_set);
                return ex_err(x, r);
            }
            if (s.stopped){
                /* the consumer's early stop: the emitted prefix IS the
                 * answer (the LIMIT discipline — never the raw-code-1
                 * leak, alpha-query-27's law) */
                free(s.lhs); pset_free(&s.rhs_set); pset_free(&s.out_set);
                return x->pub.rc ? x->pub.rc : A_OK;
            }
            if (rc != A_OK && !s.stopped){
                /* a benign stop deeper in the lhs (LIMIT under the
                 * setop side): partial lhs, no rhs — same channel */
                free(s.lhs); pset_free(&s.rhs_set); pset_free(&s.out_set);
                return x->pub.rc ? x->pub.rc : A_OK;
            }
            /* stream the rhs */
            rc = ex_drain(x, p->kids[1], setop_rhs_row, &s);
            if (x->pub.rc || rc != A_OK || s.rc){
                int r = x->pub.rc ? x->pub.rc : (s.rc ? s.rc : rc);
                free(s.lhs); pset_free(&s.rhs_set); pset_free(&s.out_set);
                return ex_err(x, r);
            }
            /* emit: UNION already streamed both sides above; the
             * membership ops emit from the materialized lhs */
            int r2 = A_OK;
            if (s.op != 1){
                for (u64 i = 0; i < s.n_lhs; i++){
                    u64 k = s.lhs[i].key, v = s.lhs[i].val;
                    int in_rhs = 0;
                    u64 h = pair_mix(k, v) & s.rhs_set.mask;
                    if (s.rhs_set.slot){
                        while (s.rhs_set.slot[h]){
                            u64 idx = s.rhs_set.slot[h] - 1;
                            if (s.rhs_set.rows[idx].key == k &&
                                s.rhs_set.rows[idx].val == v){ in_rhs = 1; break; }
                            h = (h + 1) & s.rhs_set.mask;
                        }
                    }
                    if (s.op == 2 && !in_rhs) continue;   /* INTERSECT */
                    if (s.op == 3 && in_rhs) continue;    /* EXCEPT */
                    if (!s.all){
                        int fresh = pset_add(&s.out_set, k, v);
                        if (fresh < 0){ r2 = s.out_set.rc; break; }
                        if (!fresh) continue;
                    }
                    if (fn(rctx, k, v) != 0) break;
                }
            }
            free(s.lhs); pset_free(&s.rhs_set); pset_free(&s.out_set);
            if (r2 != A_OK) return ex_err(x, r2);
            return x->pub.rc ? x->pub.rc : A_OK;
}

static int dr_fusion(AExecNodeCtx* xc, const APlan* p, RowFn fn, void* rctx){
    ExCtx* x = (ExCtx*)xc;
    int rc;
            if (!mod_present("a_hyb_rrf")) return A_ERR_NOTFOUND;
            FusRun f;
            memset(&f, 0, sizeof f);
            f.vh = (AVecHit*)malloc(64 * sizeof(AVecHit));
            f.fh = (AFtsHit*)malloc(64 * sizeof(AFtsHit));
            if (!f.vh || !f.fh){ free(f.vh); free(f.fh); return ex_err(x, A_ERR_NOMEM); }
            rc = ex_drain(x, p->kids[0], fus_vec_row, &f);
            if (rc == A_OK) rc = ex_drain(x, p->kids[1], fus_fts_row, &f);
            int r = x->pub.rc ? x->pub.rc : rc;
            if (r == A_OK){
                AHybSource src[2];
                memset(src, 0, sizeof src);
                src[0].n = f.nv; src[0].hits = f.vh; src[0].kind = 0;
                src[1].n = f.nf; src[1].hits = f.fh; src[1].kind = 1;
                /* v2.1.2 nq-43 (docs/bug-hunt/net-query-43.md): the plan-
                 * controlled top_k went to a_hyb_rrf unclamped while out
                 * was a 64-entry stack array — hyb_emit writes
                 * min(union, top_k) entries and the fusion sources
                 * collect up to 64+64 candidates, so a hand-built plan
                 * with top_k > 64 smashed up to 1 KiB past the array into
                 * this frame. The planner never emits P_FUSION; this guards
                 * the frozen a_exec_run channel. The honest bound is the
                 * sources' own 128-candidate cap: requests up to it are
                 * served from a heap array, beyond it clamped. */
                u32 k = p->top_k > 128 ? 128 : p->top_k;
                AHybHit sout[64];
                AHybHit* out = sout;
                AHybHit* heap_out = NULL;
                if (k > 64){
                    heap_out = (AHybHit*)malloc((size_t)k * sizeof(AHybHit));
                    if (!heap_out){
                        free(f.vh); free(f.fh);
                        return ex_err(x, A_ERR_NOMEM);
                    }
                    out = heap_out;
                }
                u32 nout = 0;
                rc = a_hyb_rrf(src, 2, 60, k, out, &nout);
                if (rc == A_OK){
                    for (u32 i = 0; i < nout; i++){
                        if (fn(rctx, out[i].row_id,
                               bitcast_f32(out[i].fused)) != 0)
                            break;
                    }
                }
                free(heap_out);
                r = x->pub.rc ? x->pub.rc : rc;
            }
            free(f.vh); free(f.fh);
            return r == A_OK ? A_OK : ex_err(x, r);
}

/* ===================== item 21: the built-in node labels =================
 * ops->label renders the node's EXPLAIN line body (no newline, no
 * [rows=] tail) — ONE function per kind serving BOTH renderers, so the
 * plain-EXPLAIN byte-law and the ANALYZE mirror-fidelity law hold by
 * construction. The scan kinds share the annotation helper (cond=/rls=/
 * [est=]); every byte is the pre-registry plan.c switch's, verbatim --
 * with ONE deliberate unification this refactor owns: ANALYZE's
 * P_SCAN_INDEX line now carries the idx= name plain EXPLAIN always
 * printed (the latent renderer drift the registry closes; the corpus in
 * test_explain_analyze does not exercise the kind, and the mirror law
 * now protects it too). */

static void scan_notes(APlanText* x, const APlan* p, int with_est){
    if (p->cond) a_plan_text_printf(x, " cond=1");
    if (p->n_rls) a_plan_text_printf(x, " rls=%u", p->n_rls);
    /* w-sec item 69, leak-census channel 1 (PG CVE-2019-10130): the
     * estimate is table-wide metadata; a claim-referencing policy makes
     * it a forbidden-tenant volume channel — suppressed HERE, at the one
     * shared helper both renderers go through (the registry's one-label
     * law makes the symmetric closure structural: plain EXPLAIN and
     * ANALYZE suppress identically, the byte-equality law holds).
     * Static-only policies stay annotated: uniformly-hidden metadata,
     * not a tenant channel. See rls.c's header for the full census. */
    int rls_claims_est = 0;
    for (u32 i = 0; i < p->n_rls && i < 4; i++)
        if (a_rls_references_claims(p->rls[i])) rls_claims_est = 1;
    /* alpha D1: the cost estimate -- stats when analyzed, the uniform
     * prior otherwise. EXPLAIN's contract: rows=N is the ESTIMATE
     * (a_plan_explain), [rows=N] is the MEASURE (ANALYZE). */
    if (with_est && p->est_rows && !rls_claims_est)
        a_plan_text_printf(x, " [est=%llu]", (unsigned long long)p->est_rows);
}

static void lb_scan_btree(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_BTREE(t=%llu, lo=%llu, hi=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)p->lo, (unsigned long long)p->hi);
    scan_notes(x, p, 1);
}

static void lb_scan_jit(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_JIT(t=%llu, lo=%llu, hi=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)p->lo, (unsigned long long)p->hi);
    scan_notes(x, p, 1);
}

static void lb_scan_vector(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_VECTOR(t=%llu, dim=%u, k=%u)",
                       (unsigned long long)p->table_id, p->qdim, p->top_k);
    scan_notes(x, p, 0);
}

static void lb_scan_fts(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_FTS(t=%llu, terms=%u, k=%u%s)",
                       (unsigned long long)p->table_id, p->n_terms,
                       p->top_k, p->phrase ? ", phrase" : "");
    scan_notes(x, p, 0);
}

static void lb_scan_temp(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_TEMP(cte=%llu)",
                       (unsigned long long)p->table_id);
    scan_notes(x, p, 0);
}

static void lb_scan_index(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_INDEX(t=%llu, idx=%s)",
                       (unsigned long long)p->table_id,
                       p->n_terms ? p->terms[0] : "?");
    scan_notes(x, p, 1);
}

static void lb_distinct(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_DISTINCT");
}

static void lb_setop(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SETOP(%s%s)",
                       p->cond && p->cond->col ? p->cond->col : "?",
                       (p->cond && (p->cond->op & 1)) ? " all" : "");
}

static void lb_filter(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_FILTER");
}

static void lb_project(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_PROJECT");
}

static void lb_join_nl(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_JOIN_NL(kind=%llu)",
                       (unsigned long long)p->table_id);
}

static void lb_join_hash(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_JOIN_HASH(kind=%llu)",
                       (unsigned long long)p->table_id);
}

static void lb_join_semi(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_JOIN_SEMI(kind=%llu)",
                       (unsigned long long)p->table_id);
}

static void lb_agg(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_AGG");
}

static void lb_agg_hash(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_AGG_HASH");
}

static void lb_sort(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_SORT");
}

static void lb_window(const APlan* p, APlanText* x){
    (void)p; a_plan_text_printf(x, "P_WINDOW");
}

static void lb_limit(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_LIMIT(k=%u, off=%llu)", p->top_k,
                       (unsigned long long)p->lo);
}

static void lb_fusion(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_FUSION(k=%u)", p->top_k);
}

static void lb_recursive(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_RECURSIVE(cte=%llu, depth<=%llu)",
                       (unsigned long long)(p->table_id & ~A_RECUR_MARK),
                       (unsigned long long)(p->lo ? p->lo
                                                   : A_RECUR_DEPTH_DEF));
}

/* ===================== item 21: the registry ==============================
 * The table-driven dispatch seam. exec.c fills the built-in slots once
 * (pthread_once: every a_plan_node_ops caller -- the drain dispatcher
 * and both EXPLAIN renderers -- lands on the initialized table); NEW
 * modules register their own kinds through a_plan_node_register and the
 * executor runs them with ZERO edits here -- item 21's own gate. The
 * hint bit (A_PLAN_HINT, 0x40) is stripped by the lookup; kind values
 * live below it. Slot ownership: built-ins refuse displacement
 * (A_ERR_BUSY); an external kind may re-register (idempotent module
 * init replaces the module's own prior entry). */

#define A_PLAN_NODE_MAX 64     /* kinds are 0..63; the hint bit is 0x40 */

typedef struct ANodeSlot {
    const APlanNodeOps* ops;
    u8 builtin;
    u8 used;
} ANodeSlot;

static ANodeSlot g_plan_nodes[A_PLAN_NODE_MAX];
static pthread_once_t g_plan_nodes_once = PTHREAD_ONCE_INIT;

static const APlanNodeOps k_ops_scan_btree  = { "P_SCAN_BTREE",  lb_scan_btree,  dr_scan_btree  };
static const APlanNodeOps k_ops_scan_jit     = { "P_SCAN_JIT",     lb_scan_jit,     dr_scan_jit     };
static const APlanNodeOps k_ops_scan_vector  = { "P_SCAN_VECTOR",  lb_scan_vector,  dr_scan_vector  };
static const APlanNodeOps k_ops_scan_fts     = { "P_SCAN_FTS",     lb_scan_fts,     dr_scan_fts     };
static const APlanNodeOps k_ops_scan_index   = { "P_SCAN_INDEX",   lb_scan_index,   dr_scan_index   };
static const APlanNodeOps k_ops_scan_temp    = { "P_SCAN_TEMP",    lb_scan_temp,    dr_scan_temp    };
static const APlanNodeOps k_ops_filter       = { "P_FILTER",       lb_filter,       dr_filter       };
static const APlanNodeOps k_ops_project      = { "P_PROJECT",      lb_project,      dr_project      };
static const APlanNodeOps k_ops_join_nl      = { "P_JOIN_NL",      lb_join_nl,      dr_join         };
static const APlanNodeOps k_ops_join_hash    = { "P_JOIN_HASH",    lb_join_hash,    dr_join         };
static const APlanNodeOps k_ops_join_semi    = { "P_JOIN_SEMI",    lb_join_semi,    dr_join         };
static const APlanNodeOps k_ops_agg          = { "P_AGG",          lb_agg,          dr_agg          };
static const APlanNodeOps k_ops_agg_hash    = { "P_AGG_HASH",     lb_agg_hash,     dr_agg_hash     };
static const APlanNodeOps k_ops_sort         = { "P_SORT",         lb_sort,         dr_sort         };
static const APlanNodeOps k_ops_window       = { "P_WINDOW",       lb_window,       dr_window       };
static const APlanNodeOps k_ops_limit        = { "P_LIMIT",        lb_limit,        dr_limit        };
static const APlanNodeOps k_ops_distinct     = { "P_DISTINCT",     lb_distinct,     dr_distinct     };
static const APlanNodeOps k_ops_setop        = { "P_SETOP",        lb_setop,        dr_setop        };
static const APlanNodeOps k_ops_fusion       = { "P_FUSION",       lb_fusion,       dr_fusion       };
static const APlanNodeOps k_ops_recursive    = { "P_RECURSIVE",    lb_recursive,    dr_recursive    };

static void plan_nodes_init(void){
    static const struct { APlanKind k; const APlanNodeOps* o; } tab[] = {
        { P_SCAN_BTREE,  &k_ops_scan_btree  },
        { P_SCAN_JIT,     &k_ops_scan_jit     },
        { P_SCAN_VECTOR,  &k_ops_scan_vector  },
        { P_SCAN_FTS,     &k_ops_scan_fts     },
        { P_SCAN_INDEX,   &k_ops_scan_index   },
        { P_SCAN_TEMP,    &k_ops_scan_temp    },
        { P_FILTER,       &k_ops_filter       },
        { P_PROJECT,      &k_ops_project      },
        { P_JOIN_NL,      &k_ops_join_nl      },
        { P_JOIN_HASH,    &k_ops_join_hash    },
        { P_JOIN_SEMI,    &k_ops_join_semi    },
        { P_AGG,          &k_ops_agg          },
        { P_AGG_HASH,     &k_ops_agg_hash     },
        { P_SORT,         &k_ops_sort         },
        { P_WINDOW,       &k_ops_window       },
        { P_LIMIT,        &k_ops_limit        },
        { P_DISTINCT,     &k_ops_distinct     },
        { P_SETOP,        &k_ops_setop        },
        { P_FUSION,       &k_ops_fusion       },
        { P_RECURSIVE,    &k_ops_recursive    },
    };
    for (u32 i = 0; i < sizeof tab / sizeof tab[0]; i++){
        ANodeSlot* s = &g_plan_nodes[tab[i].k];
        s->ops = tab[i].o; s->builtin = 1; s->used = 1;
    }
}

int a_plan_node_register(APlanKind kind, const APlanNodeOps* ops){
    if (!ops || !ops->drain) return A_ERR_IO;
    int k = (int)kind & ~A_PLAN_HINT;
    if (k < 0 || k >= A_PLAN_NODE_MAX) return A_ERR_IO;
    pthread_once(&g_plan_nodes_once, plan_nodes_init);
    ANodeSlot* s = &g_plan_nodes[k];
    if (s->used && s->builtin) return A_ERR_BUSY;
    s->ops = ops; s->builtin = 0; s->used = 1;
    return A_OK;
}

const APlanNodeOps* a_plan_node_ops(APlanKind kind){
    pthread_once(&g_plan_nodes_once, plan_nodes_init);
    int k = (int)kind & ~A_PLAN_HINT;
    if (k < 0 || k >= A_PLAN_NODE_MAX) return NULL;
    return g_plan_nodes[k].used ? g_plan_nodes[k].ops : NULL;
}

u32 a_plan_node_registry_count(void){
    pthread_once(&g_plan_nodes_once, plan_nodes_init);
    u32 n = 0;
    for (u32 i = 0; i < A_PLAN_NODE_MAX; i++)
        if (g_plan_nodes[i].used) n++;
    return n;
}

/* ===================== the dispatcher ====================================
 * The old switch is gone; dispatch is the registry lookup. An
 * unregistered kind lands exactly where the switch tail landed --
 * A_ERR_CORRUPT through ex_err (never silent success with zero rows,
 * alpha-query-28's law). */
static int ex_drain_node(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    if (!p || !fn) return A_ERR_IO;   /* the unreachable belt: ex_drain guards */
    const APlanNodeOps* ops = a_plan_node_ops(p->kind);
    if (!ops || !ops->drain)
        /* v2.1 fix: route through ex_err — the raw return never set x->rc,
         * so a_exec_run's early-stop flattening ("a nonzero drain is an
         * early stop") converted genuine corruption into silent success
         * with zero rows. */
        return ex_err(x, A_ERR_CORRUPT);
    return ops->drain(&x->pub, p, fn, rctx);
}

/* the registry's public half (exec.h): registered modules drive kids
 * through the same guard + census-wrap + dispatch the built-ins ride.
 * The cast back is the first-member law (this ctx IS an ExCtx's pub —
 * the contract every caller of a_exec_run implies). */
int a_exec_node_drain_child(AExecNodeCtx* xc, const APlan* kid,
                            AExecRowCb fn, void* rctx){
    if (!xc) return A_ERR_IO;
    return ex_drain((ExCtx*)xc, kid, fn, rctx);
}

int a_exec_node_fail(AExecNodeCtx* xc, int code){
    return ex_err((ExCtx*)xc, code);
}

int a_exec_node_rls_allows(AExecNodeCtx* xc, const APlan* p, u64 k, u64 v){
    return rls_allows((ExCtx*)xc, p, k, v);
}

/* ================================ run ==================================== */

/* shared body: a_exec_run with an optional census hook (the ANALYZE
 * path). census==NULL is a_exec_run — identical behavior. */
static int exec_run_c(ADb* db, const APlan* plan, u64 asof_tx,
                      AExecRowFn sink, void* ctx, AExecCensus* census){
    if (!db || !plan || !sink) return A_ERR_IO;
    ExCtx x;
    memset(&x, 0, sizeof x);
    x.pub.db = db;
    x.pub.asof = asof_tx;
    x.sink = sink;
    x.sctx = ctx;
    x.pub.claims = &((APlan*)plan)->claims;
    x.pub.census = census;

    int rc = ex_drain(&x, plan, emit_row, &x);
    if (x.pub.rc){ rc = x.pub.rc; goto out; }
    if (rc != A_OK) rc = A_OK;      /* a nonzero drain is an early stop */

    if (a_plan_kind(plan) == P_AGG || a_plan_kind(plan) == P_AGG_HASH){
        x.cur.agg_val = x.agg_total_val;
        x.cur.agg_n = (u32)(x.agg_total_rows > 0xFFFFFFFFull
                            ? 0xFFFFFFFFull : x.agg_total_rows);
    }
    if (x.cur.n > 0){
        if (ex_flush(&x) != 0) rc = x.pub.rc;
    }
out:
    if (x.jit) a_jit_free(x.jit);
    return rc;
}

int a_exec_run(ADb* db, const APlan* plan, u64 asof_tx,
               AExecRowFn sink, void* ctx){
    return exec_run_c(db, plan, asof_tx, sink, ctx, NULL);
}

/* ===================== explain analyze (v2.1.1 wave 4A) ==================== */

/* pre-pass: index the const plan tree in pre-order — the same order
 * analyze_rec renders, so table order == line order */
static u32 census_count(const APlan* p){
    if (!p) return 0;
    return 1 + census_count(p->kids[0]) + census_count(p->kids[1]);
}

static void census_index(const APlan* p, const APlan** tab, u32* n){
    if (!p) return;
    tab[(*n)++] = p;
    census_index(p->kids[0], tab, n);
    census_index(p->kids[1], tab, n);
}

/* ANALYZE's sink: accept every batch — the run must never truncate */
static int analyze_sink(void* ctx, const AExecOut* b){
    (void)ctx; (void)b;
    return 0;
}

/* item 21: the renderer is plan.c's public a_plan_text_printf over the
 * public APlanText (the byte-identical Ax twin is retired — one
 * renderer, one law). */
/* the ANALYZE renderer: the registry's label (the SAME function plain
 * EXPLAIN uses — item 21's one-renderer law) plus one [rows=N] census
 * tail per node line. Masked-kind dispatch (alpha-query-10's fix) rides
 * the registry lookup itself. An unregistered kind renders an empty
 * body — the pre-registry switch behavior — and the census tail still
 * lands. */
static void analyze_rec(const APlan* p, const AExecCensus* c, APlanText* x,
                        u32 depth){
    if (!p) return;
    for (u32 i = 0; i < depth; i++) a_plan_text_printf(x, "  ");
    const APlanNodeOps* ops = a_plan_node_ops(p->kind);
    if (ops && ops->label) ops->label(p, x);
    a_plan_text_printf(x, " [rows=%llu]\n",
                       (unsigned long long)c->rows[census_find(c, p)]);
    analyze_rec(p->kids[0], c, x, depth + 1);
    analyze_rec(p->kids[1], c, x, depth + 1);
}

int a_plan_explain_analyze(ADb* db, const APlan* p, u64 asof_tx,
                           char* buf, u32 cap){
    if (!db || !p || !buf || cap == 0) return A_ERR_IO;
    buf[0] = '\0';
    u32 n = census_count(p);
    const APlan** tab = (const APlan**)malloc((size_t)n * sizeof(APlan*));
    u64* rows = (u64*)calloc(n, sizeof(u64));
    if (!tab || !rows){
        free(tab); free(rows);
        return A_ERR_NOMEM;
    }
    u32 nn = 0;
    census_index(p, tab, &nn);
    AExecCensus c;
    c.nodes = tab;
    c.n_nodes = n;
    c.rows = rows;
    c.ns = NULL;    /* item 23: the 1.0 census carries no timer */
    int rc = exec_run_c(db, p, asof_tx, analyze_sink, NULL, &c);
    if (rc != A_OK){
        free(tab); free(rows);
        buf[0] = '\0';
        return rc;
    }
    APlanText ax = { buf, cap, 0, 0 };
    analyze_rec(p, &c, &ax, 0);
    free(tab);
    free(rows);
    return ax.over ? A_ERR_TOOBIG : A_OK;
}

/* ===================== item 23: EXPLAIN ANALYZE 2.0 ====================== */

int a_plan_analyze2(ADb* db, const APlan* p, u64 asof_tx,
                    APlanAnalyze2* out){
    if (!db || !p || !out) return A_ERR_IO;
    memset(out, 0, sizeof *out);
    u32 n = census_count(p);
    if (n == 0 || n > A_PLAN_A2_MAX) return A_ERR_TOOBIG;
    const APlan** tab = (const APlan**)malloc((size_t)n * sizeof(APlan*));
    u64* rows = (u64*)calloc(n, sizeof(u64));
    u64* ns = (u64*)calloc(n, sizeof(u64));
    if (!tab || !rows || !ns){
        free(tab); free(rows); free(ns);
        return A_ERR_NOMEM;
    }
    u32 nn = 0;
    census_index(p, tab, &nn);
    AExecCensus c;
    c.nodes = tab;
    c.n_nodes = n;
    c.rows = rows;
    c.ns = ns;               /* the 2.0 arm: the ex_drain wrap times */
    int rc = exec_run_c(db, p, asof_tx, analyze_sink, NULL, &c);
    out->rc = rc;
    for (u32 i = 0; i < n; i++){
        out->nodes[i].node = tab[i];
        const APlanNodeOps* ops = a_plan_node_ops(tab[i]->kind);
        out->nodes[i].op = ops && ops->name ? ops->name : "P_?";
        out->nodes[i].rows = rows[i];
        out->nodes[i].ns = ns[i];
    }
    out->n = n;
    free(tab); free(rows); free(ns);
    /* item 22: the observation IS the feedback — this run's scan rows
     * arm the planner's estimate store for the next EXPLAIN of the
     * same shape (plan.h's key law) */
    a_plan_feedback_record(p, out);
    return rc == A_OK ? A_OK : rc;
}

/* ============ alpha wave-3: the INSERT executor (the propagation item) ==
 * exec.h's law block carries the contract. Implementation notes:
 *  - the statement shape is p_insert's (sql.c): st->table the target,
 *    st->cols[] the (explicit or positional) column list, st->rows[]
 *    the FLATTENED value expressions (tuples * arity), st->limit the
 *    tuple count, st->n_rows == tuples * arity;
 *  - the (k,v) row model: the table must be the two-column shape the
 *    SELECT surface plans over; the column list must resolve to the
 *    key column then the value column (named or positional arity 2);
 *  - every error is a structured AErr (error.h) with a site message
 *    that obeys the style law — lowercase, no trailing period, the
 *    reason always stated. */
int a_sql_insert(ACatalog* cat, ADb* db, const ASqlStmt* st, u64* tx_out){
    if (!cat || !db || !st) return A_ERR_IO;
    if (st->kind != SQL_INSERT){
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "the statement is not an INSERT");
        return A_ERR_TOOBIG;
    }
    if (st->n_items){
        /* RETURNING parses into items[] (p_insert); the read-back
         * surface is the SELECT path's, not the write path's */
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "returning is unsupported this wave");
        return A_ERR_TOOBIG;
    }
    if (!a_db_has_wal(db)){
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "INSERT executes on the standalone write path; "
                      "the cluster surface is the client submit");
        return A_ERR_TOOBIG;
    }
    ATableDef def;
    int rc = a_catalog_lookup(cat, st->table, &def);
    if (rc != A_OK){
        a_err_set_msg(A_EID_RELATION_NOT_FOUND,
                      "relation \"%s\" does not exist", st->table);
        return rc;
    }
    if (def.ncols != 2 || def.nkeycols < 1){
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "the row model stores two columns this wave");
        return A_ERR_TOOBIG;
    }
    u32 arity = st->n_cols;
    if (arity != 2){
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "INSERT takes the key and value columns this wave");
        return A_ERR_TOOBIG;
    }
    if (st->limit == 0 || (u64)st->n_rows != (u64)st->limit * arity){
        a_err_set_msg(A_EID_INVALID_SYNTAX, "the VALUES list is empty");
        return A_ERR_TOOBIG;
    }
    /* constant-value tuples only: the write path has no expression
     * context (no row to evaluate against — the row IS the output) */
    for (u32 i = 0; i < st->n_rows; i++){
        if (!st->rows[i] || st->rows[i]->kind != SX_NUM){
            a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                          "INSERT values must be numeric constants this wave");
            return A_ERR_TOOBIG;
        }
    }
    u32 tuples = (u32)st->limit;
    if (tuples > A_MAX_OPS){
        a_err_set_msg(A_EID_INSUFFICIENT_RESOURCES,
                      "too many rows for one statement");
        return A_ERR_TOOBIG;
    }
    /* the column list resolves key-then-value against the table's own
     * column order (the descriptor's cols[0] is the key). Named lists
     * must spell exactly that order — permuting columns needs the
     * tuple layer (the same reason the SELECT surface plans (k,v)). */
    if (st->cols[0][0] &&
        (strcasecmp(st->cols[0], def.cols[0].name) != 0 ||
         strcasecmp(st->cols[1], def.cols[1].name) != 0)){
        a_err_set_msg(A_EID_FEATURE_NOT_SUPPORTED,
                      "INSERT columns must follow the key, value order");
        return A_ERR_TOOBIG;
    }
    /* THE TTL PROPAGATION: register the table on the db's engine when
     * the descriptor carries a TTL (a_ttl_register is idempotent; the
     * tid16-alias refusal propagates loudly — never a silent immortal
     * table). Registered-or-not, ttl==0 never stamps side rows. */
    if (def.ttl > 0){
        rc = a_ttl_register(db, def.id, def.ttl);
        if (rc != A_OK){
            a_err_set_msg(A_EID_INSUFFICIENT_RESOURCES,
                          "the table cannot register on this db's ttl engine");
            return rc;
        }
    }
    u64 band = a_sql_band(def.id);
    u64 now  = a_db_ttl_now(db);
    AWalOp ops[A_MAX_OPS * 2];
    u32 n = 0;
    for (u32 t = 0; t < tuples; t++){
        u64 k = st->rows[t * 2]->num;
        u64 v = st->rows[t * 2 + 1]->num;
        memset(&ops[n], 0, sizeof ops[n]);
        ops[n].op = AWAL_PUT;
        ops[n].k = band | (k & 0xFFFFFFFFFFull);   /* the 40-bit key law */
        ops[n].v = v;
        n++;
        if (def.ttl > 0){
            memset(&ops[n], 0, sizeof ops[n]);
            ops[n].op = AWAL_PUT;
            ops[n].k = a_ttl_side_key(def.id, k);
            ops[n].v = now + def.ttl;               /* absolute expiry */
            n++;
        }
    }
    /* ONE commit for the whole statement: statement-atomic by the batch
     * law (rows + side rows + any trigger writes ride one tx + one
     * barrier); the commit refuses past the group knob loudly. */
    u64 tx = 0;
    rc = a_db_commit(db, n, ops, &tx);
    if (rc == A_OK && tx_out) *tx_out = tx;
    return rc;
}

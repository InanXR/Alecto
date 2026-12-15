/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* interp.c — the v1 AlectoQL interpreter: the tree-walking evaluator
 * over packed (k,v) row arrays — the separate keys/vals SoA shape
 * jit.h documents, the same layout the kernels run over page memory.
 * Query layer, over storage; the sibling of jit.c (the v1 JIT) and
 * exec.c (the SQL executor) on the same frozen AQuery.
 *
 * BINDING LAW — the interpreter-vs-JIT equivalence gate: every compiled
 * kernel (jit.c's scalar/AVX2 cascade, jit_a64.c's A64 twins, the
 * expanded-SQL front door) and every evaluator clone (exec.c's ev(),
 * parallel.c's pev()) must answer bit-for-bit what this tree walk
 * answers for the same (AQuery, rows); test_jit_expand, test_qcorrect
 * and test_parallel's serial-vs-sharded differential are the gates, and
 * a divergence indicts the kernel — never the reference. qlang.h owns
 * the arithmetic laws these gates freeze: all arithmetic u64 wrapping,
 * x/0 and x%0 evaluate to 0, comparisons unsigned.
 */
#include "interp.h"

/* one row's evaluation of the v1 grammar: arithmetic answers the raw
 * wrapped u64, and the caller reads a where-predicate's answer as
 * nonzero = match (0/1 from the comparison ops, raw u64 otherwise). */
u64 a_interp_eval(const AExpr* e, u64 k, u64 v){
    switch (e->type){
        case EX_NUM:  return e->num;
        case EX_COL:  return e->col==COL_K ? k : v;
        case EX_NEG:  return (u64)0 - a_interp_eval(e->l,k,v);
        case EX_NOT:  return a_interp_eval(e->l,k,v) ? 0 : 1;
        case EX_BETWEEN: {
            u64 x = a_interp_eval(e->l,k,v);
            return x >= a_interp_eval(e->mid,k,v) && x <= a_interp_eval(e->r,k,v);
        }
        case EX_BIN: {
            u64 a = a_interp_eval(e->l,k,v);
            u64 b = a_interp_eval(e->r,k,v);
            switch (e->op){
                case OP_ADD: return a+b;
                case OP_SUB: return a-b;
                case OP_MUL: return a*b;
                case OP_DIV: return b ? a/b : 0;
                case OP_MOD: return b ? a%b : 0;
                case OP_EQ:  return a==b;
                case OP_NE:  return a!=b;
                case OP_LT:  return a<b;
                case OP_LE:  return a<=b;
                case OP_GT:  return a>b;
                case OP_GE:  return a>=b;
                case OP_AND: return (a!=0) && (b!=0);
                case OP_OR:  return (a!=0) || (b!=0);
            }
            return 0;
        }
    }
    return 0;
}

/* the interpreted loop: walks n packed rows, folds the aggregates into
 * out->agg[] and counts accepted rows in out->nmatch. Every exit path
 * — the limit cap, the row_fn early stop, the natural end — publishes
 * acc[] (nq-48's consistency law); row_fn nonzero means "not this
 * row", so the stop row never folds and the cap row never matches. */
void a_interp_run(const AQuery* q, const u64* keys, const u64* vals, u64 n, AQOut* out,
                  int (*row_fn)(void* ctx, u64 k, u64 v), void* row_ctx){
    a_qout_init(out);
    u64 acc[8] = {0};
    for (u64 i=0;i<n;i++){
        if (q->where && !a_interp_eval(q->where, keys[i], vals[i]))
            continue;
        /* alpha-query-07: AQuery.limit is the documented row cap and is
         * now honored (qlang.h: 0 = uncapped for hand-built queries;
         * the parser writes A_U64_MAX when no LIMIT clause is present,
         * so every pre-existing parse-driven caller keeps its full-scan
         * behavior and only explicit LIMITs cap). Stop with the same
         * publication discipline as the row_fn early stop below: the
         * cap row itself never matches, agg[] carries the folds of the
         * rows the caller accepted. */
        if (q->limit && out->nmatch >= q->limit){
            for (u8 a=0;a<q->aggs_n;a++) out->agg[a] = acc[a];
            return;
        }
        u64 k = keys[i], v = vals[i];
        out->nmatch++;
        if (row_fn && row_fn(row_ctx, k, v)!=0){
            /* v2.1.2 nq-48 (docs/bug-hunt/net-query-48.md): the early-stop
             * channel returned WITHOUT publishing acc[] — nmatch was
             * already committed, so the caller's AQOut read "rows matched,
             * aggregates all zero", internally inconsistent exactly when
             * a limit fired. Every other engine path (exec.c's exec_run_c,
             * the JIT epilogues) publishes the totals; publish the partial
             * folds here too. The stop row itself never folded (row_fn is
             * the inclusion gate — a nonzero return means "not this row"),
             * so agg[] carries the folds of the rows the caller accepted. */
            for (u8 a=0;a<q->aggs_n;a++) out->agg[a] = acc[a];
            return;
        }
        for (u8 a=0;a<q->aggs_n;a++){
            u64 x = q->aggs[a].col==COL_K ? k : v;
            switch (q->aggs[a].kind){
                case AGG_SUM: case AGG_AVG: acc[a] += x; break;
                case AGG_COUNT: acc[a]++; break;
                case AGG_MIN: acc[a] = out->nmatch==1 ? x : (acc[a] < x ? acc[a] : x); break;
                case AGG_MAX: acc[a] = out->nmatch==1 ? x : (acc[a] > x ? acc[a] : x); break;
            }
        }
    }
    for (u8 a=0;a<q->aggs_n;a++) out->agg[a] = acc[a];
}

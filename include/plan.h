/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PLAN_H
#define A_PLAN_H
#include "alecto.h"
#include "sql.h"
#include "rls.h"
#include "vector.h"
#include "fts.h"

/* Cost-based planner: lowers an ASqlStmt to a plan tree, choosing between
 * btree range scans, ACORN filtered vector search, BMW full-text search,
 * and full-table JIT scans. RLS policies inject as predicates BEFORE
 * pushdown so security filters ride the same vectorized kernels. */

typedef enum {
    P_SCAN_BTREE,          /* range scan over the mvcc btree */
    P_SCAN_JIT,            /* full scan lowered to the v1 JIT (alecto-jit) */
    P_SCAN_VECTOR,         /* a_vec_search (filtered ANN) */
    P_SCAN_FTS,            /* a_fts_search (BMW top-k) */
    P_FILTER, P_PROJECT,
    P_JOIN_NL, P_JOIN_HASH,
    P_AGG, P_SORT, P_LIMIT,
    P_FUSION,              /* hybrid RRF / weighted */
    /* ---- v2.1 planner kinds (appended; existing values unchanged) ---- */
    P_WINDOW,              /* streaming window ranks over sorted input */
    P_AGG_HASH,            /* multi-key hash aggregation */
    P_JOIN_SEMI,           /* EXISTS / IN-subquery semi join */
    P_SCAN_TEMP,           /* materialized CTE buffer scan */
    /* ---- alpha wave-2 (A4/D1; appended) ---- */
    P_SCAN_INDEX,          /* secondary-index probe -> row fetch + recheck */
    P_DISTINCT,            /* alpha D2: first-seen (k,v) dedup */
    P_SETOP,               /* alpha D2: UNION [ALL]/INTERSECT/EXCEPT */
    /* ---- 0.0.2 β-1 (item 21 registry wave; appended, values unchanged
     * above — the plan.h law) ---- */
    P_RECURSIVE,           /* item 18: WITH RECURSIVE worklist driver */
    P_JOIN_GRACE,          /* item 19: spill-capable GRACE hash join */
    /* the β-2 seam slots: geo/ts/columnar stores register these kinds
     * with the plan-node registry (below) from THEIR own modules —
     * the executor never grows a case for them (item 21's gate). */
    P_SCAN_GEO,            /* β-2: geo cell / Hilbert-range scans */
    P_SCAN_TS,             /* β-2: cascading-view time-series scans */
    P_SCAN_COL,            /* β-2: FastLanes columnar projections */
} APlanKind;


typedef struct APlan APlan;
struct APlan {
    APlanKind kind;
    APlan* kids[2];
    /* scan payloads */
    u64 table_id;
    u64 lo, hi;                    /* btree range */
    f32* qvec; u32 qdim;           /* vector query */
    char* terms[8]; u32 n_terms;   /* fts terms */
    u8   phrase;                   /* 0.0.2 item 26: terms are a quoted
                                     * phrase (a_fts_phrase, positional) */
    u32 top_k;
    /* alpha A4: P_SCAN_INDEX — the BASE band for row fetches (lo/hi
     * carry the index-bucket physical range; the index band is implied
     * by lo's top bits). alpha D1: every scan node's row estimate. */
    u64 base_band;
    u64 est_rows;
    /* filter/project: typed expression (SQL AST subset) */
    ASqlExpr* cond;
    /* RLS: session claims + policies injected at plan time */
    ARlsClaims claims;
    ARlsPolicy* rls[4]; u8 n_rls;
    /* fusion weights */
    f32 weights[2];
};

/* v2.1: the planner's parallelizable mark — a FLAG BIT above the kind
 * (parallel.c's P_PARALLEL_HINT / the tests' T_PAR_HINT, same value).
 * Every kind dispatch must mask it via a_plan_kind(): unmasked switches
 * either rejected hinted plans (the sharding audit) or fell through to
 * the corruption tail (the serial executor, whose raw A_ERR_CORRUPT was
 * then flattened to silent success-with-zero-rows by the early-stop
 * conflation in a_exec_run). */
#define A_PLAN_HINT 0x40
static inline APlanKind a_plan_kind(const APlan* p){
    return (APlanKind)((int)p->kind & ~A_PLAN_HINT);
}

/* build a plan: catalog lookups + index selection + RLS injection.
 * errors: A_ERR_NOTFOUND unknown table, A_ERR_TOOBIG unsupported shape
 * (wave-2 planner rejects what it can't lower — never guesses). */
/* ===================== 0.0.2 item 21: the plan-node registry =============
 * THE SEAM (the wave's first landing, alone): every plan kind's executor
 * dispatch and EXPLAIN rendering is TABLE-DRIVEN through a registry of
 * per-kind ops. exec.c registers the built-in table at first use; NEW
 * stores (β-2's geo/ts/columnar) register their kinds from their own
 * modules via a_plan_node_register and the executor runs them WITHOUT
 * a single exec.c edit — the item's own gate, proven by the next wave
 * (and by this wave's registry proof in test_planner_v2, which drives a
 * test-registered kind end-to-end through a_exec_run / a_plan_explain).
 *
 * RENDERING CONTRACT (byte-identity): ops->label writes the node's
 * EXPLAIN line body (no newline, no [rows=] tail) into an APlanText —
 * the SAME function serves plain EXPLAIN (which appends "\n") and
 * EXPLAIN ANALYZE (which appends " [rows=N]\n"), so the two renderers
 * cannot drift again (the latent P_SCAN_INDEX idx= divergence this
 * refactor unifies — ANALYZE now prints the idx= plain EXPLAIN always
 * printed; the mirror-fidelity law in test_explain_analyze still
 * holds, now by construction). An unregistered kind renders an EMPTY
 * line in both — exactly the pre-registry switch behavior.
 *
 * DRAIN CONTRACT: ops->drain receives the public AExecNodeCtx (exec.h —
 * db, asof, the claims channel, the error channel) and the parent's
 * row callback; it drains its kids through a_exec_node_drain_child
 * (the census wrap + re-dispatch), so a registered node composes with
 * the whole tree: RLS, the ANALYZE census and early-stop semantics
 * ride the same paths the built-ins ride. A kind with no registered
 * ops is A_ERR_CORRUPT at execution — never a silent fall-through. */

/* bounded text renderer (the plan.c/exec.c Ex/Ax layout, made public so
 * registered labels share one printf) */
typedef struct APlanText { char* p; u32 cap, n; int over; } APlanText;
void a_plan_text_printf(APlanText* x, const char* fmt, ...);

typedef struct AExecNodeCtx AExecNodeCtx;   /* exec.h owns the body */

/* the per-row callback the drains and kids exchange (exec.c's RowFn,
 * named for the registered modules) */
typedef int (*AExecRowCb)(void* ctx, u64 k, u64 v);

typedef struct APlanNodeOps {
    const char* name;       /* diagnostics + EXPLAIN fallback */
    /* render the node's label line (no trailing newline) */
    void (*label)(const APlan* p, APlanText* x);
    /* drain the node: emit (k,v) rows to fn; A_OK or a negative code */
    int  (*drain)(AExecNodeCtx* x, const APlan* p, AExecRowCb fn, void* rctx);
} APlanNodeOps;

/* register ops for a kind (the masked kind — hints ride the flag bit
 * and are stripped by the lookup). First registration wins for a kind
 * already registered: built-ins cannot be displaced by a module, and a
 * module re-registering its own kind replaces its own prior entry
 * (idempotent module init). Returns A_OK, A_ERR_IO (bad args / kind
 * out of range), or A_ERR_BUSY (a built-in kind already owned). */
int  a_plan_node_register(APlanKind kind, const APlanNodeOps* ops);

/* ops for the masked kind, or NULL when unregistered (the caller's
 * corruption path — exactly the pre-registry switch fall-through) */
const APlanNodeOps* a_plan_node_ops(APlanKind kind);

/* how many kinds are registered (the audit/diagnostics counter) */
u32  a_plan_node_registry_count(void);

int  a_plan_build(ACatalog*, const ASqlStmt*, const ARlsClaims*,
                  APlan** out);
void a_plan_free(APlan*);

/* text dump for EXPLAIN (bounded 2 KB) */
int  a_plan_explain(const APlan*, char* buf, u32 cap);

/* ============ 0.0.2 item 22: cardinality feedback (no ML) ================
 * Execution-observed row counts correct the planner's estimates: every
 * EXPLAIN ANALYZE 2.0 run (a_plan_analyze2, explain.h) RECORDS the
 * actual rows each scan node emitted under its exact (table, lo, hi)
 * scan shape; the planner's estimate step CONSULTS the store before the
 * catalog-stats path. A repeat EXPLAIN of the same shape then
 * publishes the observed count as [est=N] — the estimate error the
 * uniform prior leaves (no stats, stale stats, skewed ranges) collapses
 * to zero on the second observation. Plain SELECTs never touch the
 * store (their execution carries no census); the batteries' EXPLAIN
 * byte-laws hold because the store starts empty and arms only through
 * the explicit ANALYZE channel.
 *
 * KEY LAW: the key is (table_id, lo, hi) with NO db — a_plan_build sees
 * a catalog, never an ADb, and the band law makes the triple unique
 * per process (a catalog pair is one logical schema; same-tid tables
 * across the pair ARE the same table). */

typedef struct APlanAnalyze2 APlanAnalyze2;   /* explain.h owns the body */

/* record one 2.0 result's scan observations (idempotent per shape) */
void a_plan_feedback_record(const APlan* root,
                            const APlanAnalyze2* observed);
/* consult: A_OK + exact observed rows for this scan shape, or
 * A_ERR_NOTFOUND when nobody observed it yet */
int  a_plan_feedback_get(u64 table_id, u64 lo, u64 hi, u64* est);
/* drop every observation (the test/bench lever) */
void a_plan_feedback_reset(void);

#endif

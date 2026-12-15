/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_EXPLAIN_H
#define A_EXPLAIN_H
#include "alecto.h"
#include "plan.h"
#include "db.h"

/* v2.1.1 wave 4A — EXPLAIN ANALYZE.
 *
 * a_plan_explain (plan.h) renders the plan tree statically. ANALYZE
 * executes the SAME plan through the SAME executor and renders the SAME
 * tree annotated with the row count each node actually emitted:
 *
 *   int a_plan_explain_analyze(ADb* db, const APlan* p, u64 asof_tx,
 *                              char* buf, u32 cap);
 *
 * renders the plan tree with per-node [rows=N] annotations. Executes
 * the plan EXACTLY as a_exec_run does — the counts ARE a_exec_run's
 * counts, not a re-derivation. Zero overhead when not called.
 *
 * Mechanism: the plan tree is const/read-only; a pre-pass indexes its
 * nodes in pre-order into a side table, and the executor wraps each
 * node's output boundary once per visit (a census pointer threaded
 * through the executor context — NULL for every ordinary a_exec_run
 * call, which keeps the uninstrumented path byte-identical). rows[i]
 * therefore counts what node[i] EMITTED to its parent; the root count
 * is exactly the row stream a_exec_run's sink receives.
 *
 * Output: one line per node, a_plan_explain's layout with " [rows=N]"
 * appended. Counts only — no wall times: the rendered text is byte-
 * deterministic across reruns and machines (the gate compares counts).
 * Push-based caveat, documented honestly: a node stopped by a boundary
 * refusal (a LIMIT above a SORT) still shows the row it pushed at the
 * refused boundary — the count is rows pushed through the boundary,
 * which is what the executor actually did.
 *
 * errors: A_ERR_IO bad args; A_ERR_NOMEM; A_ERR_TOOBIG buffer overrun
 * (bounded and NUL-terminated like a_plan_explain); otherwise the
 * executor's own error code with an empty buffer.
 */
int a_plan_explain_analyze(ADb* db, const APlan* p, u64 asof_tx,
                           char* buf, u32 cap);

#endif

/* ============ 0.0.2 item 23: EXPLAIN ANALYZE 2.0 ==========================
 * Per-operator ACTUAL rows AND time, structured, plus the plan as JSON —
 * the 1.0 text format above is UNCHANGED (its byte-determinism law and
 * both renderers' byte-laws are the item's own gate; a wall time can
 * never be byte-deterministic, so the time lives here, in the
 * structured and JSON outputs, never in the text renderer).
 *
 * TIME LAW (documented): each node's ns is its INCLUSIVE drain wall
 * time — the node's own work plus everything its kids did inside it.
 * The root's ns is the query's executor wall time; a node's self time
 * is ns minus its children's ns (the tree sums, by construction).
 * CLOCK_MONOTONIC nanoseconds, measured only in the 2.0 path (the
 * uninstrumented a_exec_run and the 1.0 census stay byte-identical).
 *
 * ROWS: the same census the 1.0 renderer counts — 2.0's rows[i] equals
 * the 1.0 text's [rows=N] for every node, bit-for-bit.
 *
 * JSON: a_plan_json renders the plan SHAPE (+ the planner's est);
 * a_plan_analyze_json renders the plan WITH the measured rows/ns
 * threaded in. Both are bounded renderers (A_ERR_TOOBIG on overflow),
 * both use the plan-node registry's op names (item 21's one-source
 * law: the JSON's "op" and the text renderer's label can never drift). */

#define A_PLAN_A2_MAX 64     /* pre-order nodes; the corpus max is 8 */

typedef struct APlanANode {
    const APlan* node;        /* the pre-order node table entry      */
    const char*  op;          /* the registry's name (or "P_?")      */
    u64          rows;        /* emitted to the parent (the census)  */
    u64          ns;          /* INCLUSIVE drain wall time           */
} APlanANode;

typedef struct APlanAnalyze2 {
    APlanANode nodes[A_PLAN_A2_MAX];
    u32 n;
    int rc;                   /* the executor's own rc              */
} APlanAnalyze2;

/* run + measure: A_OK or the executor's error (out->rc carries it;
 * nodes[] holds the partial census on error). Pre-order, aligned with
 * the 1.0 text renderer's node order. */
int a_plan_analyze2(ADb* db, const APlan* p, u64 asof_tx,
                    APlanAnalyze2* out);

/* the plan shape as JSON: {"op":...,"est":N,"kids":[...]} */
int a_plan_json(const APlan* p, char* buf, u32 cap);

/* the analyzed plan as JSON: adds "rows":N and "ns":T per node */
int a_plan_analyze_json(const APlan* p, const APlanAnalyze2* a,
                        char* buf, u32 cap);

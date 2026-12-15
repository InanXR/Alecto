/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_EXEC_H
#define A_EXEC_H
#include "alecto.h"
#include "plan.h"
#include "db.h"

/* Vectorized batch executor: drives plans over 1024-row column batches.
 * Scan/filter/project subtrees that the v1 JIT can lower (u64 col ops)
 * compile to machine code; everything else runs interpreted batches.
 * Multi-shard scatter-gather is wave-3 (net/): the wave-2 executor runs
 * against one node's local replica. */

#define A_EXEC_BATCH 1024

typedef struct AExecRow { u64 key, val; } AExecRow;

typedef struct AExecOut {
    /* row batches, row-major; capacity = A_EXEC_BATCH */
    AExecRow rows[A_EXEC_BATCH];
    u32 n;
    /* aggregate outputs when the plan root is P_AGG */
    u64 agg_val;
    u32 agg_n;
} AExecOut;

typedef int (*AExecRowFn)(void* ctx, const AExecOut* batch);

/* execute the plan to completion over the node's db at the given
 * snapshot (asof_tx 0 = mainline head); batches stream to sink. Returns
 * A_OK or the first error. */
int  a_exec_run(ADb* db, const APlan*, u64 asof_tx, AExecRowFn sink, void* ctx);

/* ===================== 0.0.2 item 21: the node-execution context ========
 * The registry's public half (plan.h carries the ops table + the law).
 * AExecNodeCtx is what a REGISTERED node sees: the run's db and frozen
 * asof snapshot, the plan root's RLS claims channel, the error channel,
 * and — through a_exec_node_drain_child — the full drain machinery
 * (registry re-dispatch + the EXPLAIN ANALYZE census wrap) for its
 * kids. Built-in drains cast to exec.c's ExCtx (this struct is its
 * FIRST member — C17 6.7.2.1's first-member guarantee); external
 * modules touch ONLY these fields. */
struct AExecNodeCtx {
    ADb*        db;         /* the run's single node db          */
    u64         asof;      /* the frozen snapshot (0 = head)     */
    ARlsClaims* claims;    /* the plan root's claims (may be NULL
                            * — an all-zero struct means "no session";
                            * rls.c's fail-closed law applies)      */
    void*       census;    /* exec-internal: the ANALYZE row census
                            * (opaque to registered modules)        */
    int         rc;        /* the error channel: the FIRST nonzero
                            * code sticks (a_exec_node_fail), and
                            * exec_run_c flattens only when it is
                            * zero — a real error is never swallowed
                            * as an early stop (alpha-query-28's law) */
};

/* the registry's drain continuation: guards, census-wraps, and
 * re-dispatches a kid plan node through the registry. Registered nodes
 * call this for their children — the same path the built-ins ride. */
int  a_exec_node_drain_child(AExecNodeCtx* x, const APlan* kid,
                             AExecRowCb fn, void* rctx);

/* the error channel (exec.c's ex_err, exported): sets rc when unset and
 * returns the code — registered nodes fail loudly through this. */
int  a_exec_node_fail(AExecNodeCtx* x, int code);

/* RLS gate for registered scan-like nodes: evaluates the plan node's
 * injected policies against (k,v) under the ctx's claims, exactly the
 * built-in scans' per-row gate (fail-closed per rls.c). */
int  a_exec_node_rls_allows(AExecNodeCtx* x, const APlan* p, u64 k, u64 v);

/* ===================== alpha wave-3: the INSERT executor ==================
 * The DML surface's first write path (the propagation wave's item):
 * executes ONE parsed SQL_INSERT statement against the (k,v) row model
 * through a single a_db_commit — statement-atomic by the batch law.
 *
 * SCOPE (the honest alpha surface): constant-value tuples only (SX_NUM;
 * parameters/strings are refused loudly), the two-column row model
 * (tables past 2 columns are catalog-legal but refuse here exactly as
 * the SELECT surface does), STANDALONE dbs only (raft-mode node dbs
 * keep the client submit as their write surface — the daemon wires the
 * engine, the expansion rides raft at the leader's submit path).
 *
 * THE TTL PROPAGATION (the broker item's core): the table's catalog
 * descriptor carries the CREATE TABLE TTL; when ttl > 0 the executor
 * registers the table on the db's TTL engine (a_ttl_register —
 * idempotent, the alias refusal propagates loudly) and stamps every
 * row's side row (a_ttl_side_key, expiry = the db's TTL clock + the
 * descriptor ttl) INTO THE SAME COMMIT — an SQL-inserted row expires
 * under exactly the MVCC law a_ttl_put's rows do. ttl == 0 tables
 * write the plain row ops only: the pre-feature op shape, nothing else
 * staged (byte-identity by construction).
 *
 * TRIGGERS compose by the commit law itself: the insert's PUTs ride
 * a_db_commit, so a wired trigger engine fires on them with the same
 * atomicity + veto semantics as any standalone batch (sql.h's law). */
int  a_sql_insert(ACatalog* cat, ADb* db, const ASqlStmt* st, u64* tx_out);
     /* A_OK + the commit's tx. Errors: NOTFOUND the table, TOOBIG the
      * shape refusals above (a structured AErr names the reason at
      * every site), BUSY a trigger veto (nothing staged), the commit's
      * own codes otherwise */

#endif

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PARALLEL_H
#define A_PARALLEL_H
#include "alecto.h"
#include "db.h"
#include "plan.h"
#include "exec.h"

/* Parallel query execution: decomposes a plan into independent scan
 * shards, runs them on a worker pool, and merges the results. The sim
 * stays single-threaded (determinism law); only the daemon and bench
 * initialize the pool. Plans that cannot be sharded (point scans,
 * single-range filters with no aggregate) run inline on the caller. */

typedef struct AParallelCfg {
    u32 workers;         /* 0 = auto (cores/2); 1 = serial fallback */
    u32 queue_depth;     /* per-worker scan-range queue; default 16 */
} AParallelCfg;

typedef struct AParallel AParallel;   /* opaque pool handle */

/* Initialize the worker pool. Call once before the first parallel query;
 * NULL on failure (caller falls back to serial execution). */
AParallel* a_parallel_init(const AParallelCfg* cfg);
void       a_parallel_free(AParallel*);

/* Execute a plan in parallel over `n_shards` ranges. The plan must be
 * a P_SCAN_* root with a filter/project/agg subtree (the planner marks
 * parallelizable plans with P_PARALLEL_HINT in the kind field).
 *
 * Sharding: the scan range [lo, hi] splits into n_shards contiguous
 * sub-ranges (n_shards = workers × 2 by default). Each worker runs the
 * full plan-subtree against its sub-range; results merge in the sink.
 *
 * Aggregates: P_AGG nodes accumulate per-shard partial results, merged
 * in a reduce step after all shards complete (sum/count/min/max/avg
 * are all order-independent). ORDER BY requires a final sort pass.
 *
 * Returns A_OK or the first worker error; never blocks if the pool is
 * unavailable (silently falls back to a_exec_run single-threaded). */
int  a_parallel_exec(AParallel*, ADb* db, const APlan*,
                     u64 asof_tx, AExecRowFn sink, void* ctx);

/* stats */
u32  a_parallel_workers(const AParallel*);
u64  a_parallel_queries(const AParallel*);      /* total executed */
u64  a_parallel_shard_us(const AParallel*);     /* cumulative shard time */

#endif

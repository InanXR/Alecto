/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_DBSP_H
#define A_DBSP_H
#include "alecto.h"
#include "db.h"

/* DBSP (Database Stream Processor) incremental view maintenance: every
 * relation change is a Z-set (map tuple -> signed 64-bit weight: +1
 * insert, -1 delete, (-1,+1) update). Operators consume input deltas and
 * produce output deltas in O(delta) time; persistent views fold deltas
 * incrementally so restarts resume from the last applied raft index
 * without recomputation.
 *
 * Tuples are (u64 key, u64 val) rows — the v2 storage model — keyed by
 * the view's own key selector. The engine is pure: hosts (cdc.c, the sim,
 * tests) feed ordered delta batches and collect output deltas. */

typedef struct AZSet {
    /* sorted-by-key delta rows; weight != 0 */
    u64* keys;
    i64* weights;
    u64* vals;
    u32 n, cap;
    int oom;
} AZSet;

void a_zset_init(AZSet*);
int  a_zset_add(AZSet*, u64 key, i64 weight, u64 val);   /* merges by key */
void a_zset_free(AZSet*);
u64  a_zset_nonzero(const AZSet*);                       /* distinct keys with weight != 0 */

/* ---- incremental operators ----
 * Each operator keeps persistent state (prev inputs) and computes
 * delta_out from delta_in. All are pure functions of (state, delta). */

typedef struct ADbspNode ADbspNode;   /* a running operator instance */

typedef enum {
    A_DBSP_FILTER = 1,
    A_DBSP_PROJECT,          /* value transform: (k,v) -> (k, v') via fn */
    A_DBSP_DISTINCT,
    A_DBSP_GROUP_AGG,        /* aggregate over groups with invertible state */
    A_DBSP_JOIN,             /* bilinear: d(A∧B) = dA∧B ⊕ A∧dB ⊕ dA∧dB */
} ADbspOp;

typedef u64 (*ADbspKeyFn)(void* ctx, u64 key, u64 val);
typedef u64 (*ADbspValFn)(void* ctx, u64 key, u64 val);
typedef int  (*ADbspPredFn)(void* ctx, u64 key, u64 val);

typedef enum {
    A_AGG_SUM = 0, A_AGG_COUNT, A_AGG_MIN, A_AGG_MAX, A_AGG_AVG,
} ADbspAgg;

/* operator construction: state is heap-owned by the node (arena-style);
 * all ctx callbacks must be pure (the sim requires determinism). */
ADbspNode* a_dbsp_filter(ADbspPredFn pred, void* ctx);
ADbspNode* a_dbsp_project(ADbspKeyFn kf, ADbspValFn vf, void* ctx);
ADbspNode* a_dbsp_distinct(void);
ADbspNode* a_dbsp_group(ADbspKeyFn group_of, ADbspAgg agg, void* ctx);
ADbspNode* a_dbsp_join(ADbspKeyFn left_key, ADbspKeyFn right_key, void* ctx);
void a_dbsp_free(ADbspNode*);

/* feed one input delta (input port 0 = left, 1 = right for join);
 * output delta lands in *out (caller's AZSet, merged). */
int  a_dbsp_step(ADbspNode*, u32 port, const AZSet* delta_in, AZSet* out);

/* current output state of the node (for checkpointing: the state row set) */
int  a_dbsp_state(ADbspNode*, AZSet* out);

#endif

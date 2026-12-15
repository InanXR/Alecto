/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_GRAPH_H
#define A_GRAPH_H
#include "alecto.h"
#include "db.h"

/* Property-graph primitives over the MVCC btree: dual adjacency indexes
 * (forward + reverse) so k-hop traversals and GraphRAG neighborhood
 * expansion run in both directions from one snapshot.
 *
 * v1 data model is u64->u64, so vertex/label identifiers pack into one
 * key with a documented bit split (Wave 2 generalizes via tuple keys):
 *   fwd key  = (src & MASK_V) << 40 | (label & MASK_L) << 32 | (dst & MASK_V)
 *   rev key  = A_GH_REV_BIT | same layout with dst promoted to the high field
 *   MASK_V   = 0xFFFFFFFF (32-bit lane), BUT vertex ids must stay < 2^23:
 *              bit 23 of the high field aliases A_GH_REV_BIT, so the
 *              effective vertex id space is 23 bits (~8.4M vertices).
 *   MASK_L   = 0xFF       (256 edge labels)
 * The edge value is the caller's u64 payload (a variant/blob reference in
 * the Wave 2 catalog world); it is stored on BOTH fwd and rev rows so
 * reverse traversal delivers it. a_gh_rev_key(dst, label, src) takes the
 * ORIGINAL edge's (src,label,dst) — the reversal is the function's job,
 * not the caller's. */

#define A_GH_REV_BIT  0x8000000000000000ull
#define A_GH_MASK_V   0xFFFFFFFFull
#define A_GH_MASK_L   0xFFull

static inline u64 a_gh_fwd_key(u64 src, u32 label, u64 dst){
    return ((src & A_GH_MASK_V) << 40) | (((u64)(label & A_GH_MASK_L)) << 32) | (dst & A_GH_MASK_V);
}
static inline u64 a_gh_rev_key(u64 dst, u32 label, u64 src){
    return A_GH_REV_BIT | a_gh_fwd_key(src, label, dst);   /* dst-indexed copy */
}
static inline u64 a_gh_key_src(u64 key){ return (key >> 40) & A_GH_MASK_V; }
static inline u64 a_gh_key_label(u64 key){ return (key >> 32) & A_GH_MASK_L; }
static inline u64 a_gh_key_dst(u64 key){ return key & A_GH_MASK_V; }

typedef int (*AGraphVisitFn)(void* ctx, u64 other, u32 label, u64 edge_val);
/* cb != 0 stops the walk early (visitor-driven truncation) */

int a_graph_edge_put(ADb* db, u64 src, u32 label, u64 dst, u64 edge_val,
                     u64 asof_or_commit_tx_hint);
int a_graph_edge_del(ADb* db, u64 src, u32 label, u64 dst);
int a_graph_edge_get(ADb* db, u64 src, u32 label, u64 dst, u64* edge_val);

/* one-hop: forward (out-edges of src) or reverse (in-edges of src) */
int a_graph_neighbors(ADb* db, u64 src, u32 label, int reverse,
                      AGraphVisitFn, void* ctx);

/* bounded k-hop BFS (deduplicated, visit-capped); reverse traverses
 * in-edges. Returns A_ERR_TOOBIG if max_visits exceeded (walk truncated). */
int a_graph_khop(ADb* db, u64 start, u32 label, u32 max_hops, int reverse,
                 AGraphVisitFn, void* ctx, u64 max_visits);

#endif

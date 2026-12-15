/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — property-graph primitives over the MVCC btree.
 *
 * Dual adjacency in the u64 KV: every edge (src, label, dst) writes TWO
 * rows so both traversal directions are pure range scans from one snapshot:
 *   fwd row: a_gh_fwd_key(src, label, dst) = (src<<40)|(label<<32)|dst
 *   rev row: a_gh_rev_key(src, label, dst) — parameter names read from the
 *            REVERSED edge's perspective, so passing the ORIGINAL edge's
 *            (src, label, dst) yields REV_BIT | (dst<<40)|(label<<32)|src:
 *            the edge stored as its own reversal, flagged by the top bit
 *            ("dst promoted to the high field" per graph.h). Range scans
 *            of the rev range for vertex v therefore enumerate exactly the
 *            in-edges of v, and the OTHER endpoint of a rev row is
 *            a_gh_key_dst() (the edge's original src) — endpoints swap.
 *
 * The edge value rides on BOTH rows, so reverse traversal delivers it.
 *
 * v1 bit-split caveats (frozen header; see Wave-1 report): vertex ids are
 * 32-bit and labels 8-bit, but only vertices < 2^23 keep the fwd and rev
 * key spaces disjoint — id bit 23 lands exactly on A_GH_REV_BIT. Labels
 * above 0xFF and vertices above 0xFFFFFFFF are silently masked by the
 * packing. Callers use 23-bit vertex ids and 8-bit labels.
 *
 * Memory law: edge put/del/get and neighbor scans are allocation-free
 * (caller buffers + stack only). khop allocates its visited set + queue
 * ONCE per call — per-query scratch, never per-row: walks capped at
 * A_GH_STACK_VIS visits run from a single 64KB stack block; larger caps
 * fall back to one heap block. */

#include "graph.h"

/* ---------------- edge rows ---------------- */

int a_graph_edge_put(ADb* db, u64 src, u32 label, u64 dst, u64 edge_val,
                     u64 commit_tx_hint){
    if (!db) return A_ERR_IO;
    /* value on BOTH rows so reverse traversal delivers it */
    AWalOp ops[2];
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT;
    ops[0].k = a_gh_fwd_key(src, label, dst);
    ops[0].v = edge_val;
    ops[1].op = AWAL_PUT;
    ops[1].k = a_gh_rev_key(src, label, dst);   /* dst-indexed copy */
    ops[1].v = edge_val;
    /* hint == 0: standalone db — own WAL provides durability.
     * hint != 0: raft-mode db — the raft log already covers this entry's
     * durability; hint is the commit id a_db_apply tags the version with. */
    if (commit_tx_hint == 0)
        return a_db_commit(db, 2, ops, NULL);
    return a_db_apply(db, commit_tx_hint, 2, ops);
}

int a_graph_edge_del(ADb* db, u64 src, u32 label, u64 dst){
    if (!db) return A_ERR_IO;
    AWalOp ops[2];
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_DEL;
    ops[0].k = a_gh_fwd_key(src, label, dst);
    ops[1].op = AWAL_DEL;
    ops[1].k = a_gh_rev_key(src, label, dst);
    return a_db_commit(db, 2, ops, NULL);
}

int a_graph_edge_get(ADb* db, u64 src, u32 label, u64 dst, u64* edge_val){
    if (!db) return A_ERR_IO;
    /* a_tree_get stores through the cell on a hit: presence probes need a
     * real one */
    u64 dummy;
    if (!edge_val) edge_val = &dummy;
    return a_db_get(db, a_gh_fwd_key(src, label, dst), edge_val, 0);
}

/* ---------------- one-hop neighborhood scans ---------------- */

typedef struct GN {
    AGraphVisitFn fn;
    void* ctx;
} GN;

static int gn_row(void* vctx, u64 k, u64 v){
    GN* g = (GN*)vctx;
    /* fwd row: low field is dst; rev row: low field is the edge's ORIGINAL
     * src — either way a_gh_key_dst() is the vertex on the OTHER end of a
     * walk rooted at the scan's fixed high-field vertex */
    return g->fn(g->ctx, a_gh_key_dst(k), (u32)a_gh_key_label(k), v);
    /* visitor nonzero stops the scan (a_db_scan maps it to A_OK) */
}

int a_graph_neighbors(ADb* db, u64 src, u32 label, int reverse,
                      AGraphVisitFn fn, void* ctx){
    if (!db) return A_ERR_IO;
    if (!fn) return A_ERR_CORRUPT;      /* a walk with no sink is a bug */
    /* (src,label) fixes every key bit above the 32-bit endpoint field, so
     * the range is [packed, packed | 0xFFFFFFFF] — exact, no neighbor bleed */
    u64 lo = a_gh_fwd_key(src, label, 0);
    if (reverse) lo |= A_GH_REV_BIT;    /* in-edges: dst promoted to the high field */
    GN g = { fn, ctx };
    return a_db_scan(db, lo, lo | A_GH_MASK_V, 0, gn_row, &g);
}

/* ---------------- bounded k-hop BFS ---------------- */

#define A_GH_STACK_VIS  2048u           /* 64KB of stack scratch: 4096 hash
                                        * slots + 2 x 2048 queue words */
#define A_GH_MIN_SLOTS  64ull

typedef struct GK {
    /* visited set: open-addressing, entry = vertex+1 so 0 marks empty
     * (vertex 0 is a legal id) */
    u64* vis;
    u64  vmask;
    /* queue: (vertex, hop) packed in qmeta, discovering edge value in qval;
     * every vertex is enqueued at most once, so cap == max_visits */
    u64* qmeta;
    u64* qval;
    u64  head, tail;
    u64  visits, max_visits;
    u32  label;
    u32  cur_hop;                      /* hop of the vertex being expanded */
    int  toobig;
} GK;

static int gk_seen(GK* g, u64 v){
    u64 i = a_hash_mix64(v) & g->vmask;
    while (g->vis[i]){
        if (g->vis[i] == v + 1) return 1;
        i = (i + 1) & g->vmask;
    }
    return 0;
}

static void gk_mark(GK* g, u64 v){
    u64 i = a_hash_mix64(v) & g->vmask;
    while (g->vis[i]) i = (i + 1) & g->vmask;
    g->vis[i] = v + 1;
}

static int gk_visit(void* vctx, u64 other, u32 label, u64 edge_val){
    GK* g = (GK*)vctx;
    (void)label;                      /* the walk's single fixed label */
    if (gk_seen(g, other)) return 0;  /* dedup: visited once, ever */
    if (g->visits >= g->max_visits){ g->toobig = 1; return 1; }
    gk_mark(g, other);
    g->qmeta[g->tail] = ((u64)(g->cur_hop + 1) << 32) | other;
    g->qval[g->tail] = edge_val;      /* discovering edge delivers the value */
    g->tail++;
    g->visits++;
    return 0;
}

int a_graph_khop(ADb* db, u64 start, u32 label, u32 max_hops, int reverse,
                 AGraphVisitFn fn, void* ctx, u64 max_visits){
    if (!db) return A_ERR_IO;
    if (!fn) return A_ERR_CORRUPT;
    if (max_visits == 0) return A_ERR_TOOBIG;   /* nothing may be visited */

    start &= A_GH_MASK_V;              /* the packing is 32-bit; documented */

    /* visited hash sized 2x visits (open addressing needs headroom);
     * queue holds one entry per allowed visit. Guard BEFORE the shift
     * loops: a hostile max_visits must not wrap the size math. */
    if (max_visits > A_U64_MAX / 32) return A_ERR_TOOBIG;
    u64 nslots = A_GH_MIN_SLOTS;
    while (nslots < max_visits * 2) nslots <<= 1;
    u64 stack_vis[A_GH_STACK_VIS * 2];
    u64 stack_qmeta[A_GH_STACK_VIS];
    u64 stack_qval[A_GH_STACK_VIS];
    memset(stack_vis, 0, sizeof stack_vis);   /* empty = 0: the hash probe
                                               * stops on it */
    u64* vis = stack_vis;
    u64* qmeta = stack_qmeta;
    u64* qval = stack_qval;
    int heap = 0;
    if (max_visits > A_GH_STACK_VIS){
        /* per-call scratch (documented): one block, freed on every path */
        heap = 1;
        size_t bytes = (size_t)(nslots + 2 * max_visits) * sizeof(u64);
        u8* blk = (u8*)calloc(1, bytes);
        if (!blk) return A_ERR_NOMEM;
        vis = (u64*)blk;
        qmeta = (u64*)(blk + nslots * sizeof(u64));
        qval = (u64*)(blk + (nslots + max_visits) * sizeof(u64));
    }

    GK g;
    memset(&g, 0, sizeof g);
    g.vis = vis; g.vmask = nslots - 1;
    g.qmeta = qmeta; g.qval = qval;
    g.max_visits = max_visits;
    g.label = label;

    gk_mark(&g, start);
    qmeta[0] = (0ull << 32) | start;   /* start: hop 0, edge value 0 */
    qval[0] = 0;
    g.tail = 1;
    g.visits = 1;

    int rc = A_OK;
    while (g.head < g.tail){
        u64 meta = qmeta[g.head];
        u64 v = meta & 0xFFFFFFFF;
        u32 hop = (u32)(meta >> 32);
        u64 ev = qval[g.head];
        g.head++;

        /* visitor sees each vertex exactly once: label of the walk, edge
         * value of the discovering edge (start: 0) */
        if (fn(ctx, v, label, ev)){ rc = A_OK; goto out; }  /* visitor truncation */

        if (hop >= max_hops) continue;  /* depth cap: no expansion */
        g.cur_hop = hop;
        rc = a_graph_neighbors(db, v, label, reverse, gk_visit, &g);
        if (rc != A_OK) goto out;       /* scan/io error propagates */
        if (g.toobig){ rc = A_ERR_TOOBIG; goto out; }
    }
    rc = A_OK;
out:
    if (heap) free(vis);
    return rc;
}

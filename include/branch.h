/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_BRANCH_H
#define A_BRANCH_H
#include "alecto.h"
#include "db.h"

/* O(1) zero-copy database branching over Alecto's COW MVCC roots.
 *
 * A branch is a named, retained snapshot triple (tx, root, depth) of its
 * parent's btree at a point in time, stored as a descriptor row in a
 * reserved band INSIDE the same db — so branch metadata is itself
 * MVCC-versioned, crash-safe and (in raft mode) replicated. Creating a
 * branch pins the root; all writes COW from it; dropping un-pins and lets
 * GC reclaim pages unique to the branch.
 *
 * The mainline (unnamed) history is branch 0 — created implicitly from
 * the db's head at first use and always present. */

#define A_BRANCH_BAND      0x7E00000000000000ull
#define A_BRANCH_MAX       64
#define A_BRANCH_MAINLINE  0

typedef struct ABranchInfo {
    u64 id;                       /* A_BRANCH_MAINLINE for the mainline */
    u64 parent_id;                /* 0 = none */
    u64 base_tx;                  /* snapshot tx the root was taken at */
    u64 root;
    u32 depth;
    char name[A_NAME_MAX];
} ABranchInfo;

/* descriptor row codec (value payload of A_BRANCH_BAND ^ id) */
u32  a_branch_encode(u8* buf, u32 cap, const ABranchInfo*);
int  a_branch_decode(const u8* buf, u32 len, ABranchInfo*);

/* create (or open) the mainline branch; must be called once after db open
 * before any other branch call. Idempotent. */
int  a_branch_init_mainline(ADb* db);

/* create a branch `name` from parent (A_BRANCH_MAINLINE = current head);
 * asof_tx=0 means parent's current head. The new branch's root is pinned
 * as a retained snapshot. */
int  a_branch_create(ADb* db, const char* name, u64 parent_id, u64 asof_tx,
                     ABranchInfo* out);

int  a_branch_lookup(ADb* db, const char* name, ABranchInfo* out);
int  a_branch_list(ADb* db, int (*cb)(void*, const ABranchInfo*), void* ctx);

/* drop: un-pins the root; the branch's unique pages become GC-able.
 * Refuses while child branches exist. Mainline cannot be dropped. */
int  a_branch_drop(ADb* db, u64 branch_id);

/* read the branch's current head as a snapshot (caller pins it if it
 * needs stability across writes). */
int  a_branch_snap(ADb* db, u64 branch_id, u64* root, u32* depth, u64* tx);

/* point reads / writes inside a branch (COW from the branch root):
 * the module maintains a per-branch head tx by writing through the
 * standard a_db_apply path with branch-scoped version tags.
 * v2.1.2 (alpha-storage-14): the write guard admits USER KEYSPACE
 * ONLY — keys at or above the blob band (0x7C…, which includes the
 * catalog and branch bands) are refused with A_ERR_TOOBIG; they are
 * other modules' replicated state. Session-row exclusion (cluster.c's
 * gi*w + w/2 + client layout) needs the cluster's group arithmetic
 * and is deferred to the next header thaw with the txn-side band
 * guard (alpha-storage-21).
 * v2.1.2 (alpha-storage-23, documented limitation): branch values are
 * the fixed u64 plane. A leaf cell with bit 63 set is an INDIRECT
 * vpage reference — diff/merge compare and carry cells, not resolved
 * bytes (content-identical spilled values can report as conflicting;
 * a merge transplants the winning locator, which is MVCC-safe — the
 * vpage layer is db-global and the GC marks bit-63 cells — but
 * opaque), and a_branch_get returns that raw cell. Reading spilled
 * values through the branch API needs the value-aware merge plane
 * (a_branch_get_v + content compare); deferred to the branch-2
 * redesign with the streaming merge (alpha-storage-30). */
int  a_branch_get(ADb* db, u64 branch_id, u64 k, u64* v);
int  a_branch_put(ADb* db, u64 branch_id, u64 k, u64 v);
int  a_branch_del(ADb* db, u64 branch_id, u64 k);

/* v2.1.2 (alpha-storage-04): named-branch version history obeys the
 * db's retain_versions window — unpinned band snaps beyond the window
 * age out exactly like mainline MVCC versions (the pinned base and
 * current head always survive; branch AS OF reads fall off the window
 * with A_ERR_NOTFOUND, the same law as mainline AS OF). */

typedef int (*ABranchDiffFn)(void* ctx, u64 k, int in_a, int in_b, u64 va, u64 vb);
/* keyset/value diff between two branches' heads. Stops early if cb!=0. */
int  a_branch_diff(ADb* db, u64 a_id, u64 b_id, ABranchDiffFn, void* ctx);

/* three-way merge src->dst using their common ancestor base as referee:
 * keys changed only on src apply to dst; keys changed on both sides call
 * `conflict` (NULL = src wins). Returns A_ERR_BUSY if the branches have
 * no shared ancestor.
 * v2.1.2 (alpha-storage-27, documented limitation): the callback carries
 * values only — a src DELETE is reported as src_v == 0, so presence-
 * based policies ("deletes always win") cannot be written correctly
 * (contrast ABranchDiffFn's in_a/in_b). The signature is a frozen
 * public contract; extending it with presence flags batches with the
 * next contract thaw (the plumbing exists — pass 1 computes in_s/in_d
 * already). Mainline landings commit in <=db group_ops chunks: a crash
 * mid-merge leaves a durable prefix a merge re-run converges over
 * (alpha-storage-24's residual; chunks are atomic, the whole landing
 * is not). */
int  a_branch_merge(ADb* db, u64 src_id, u64 dst_id,
                    int (*conflict)(void*, u64 k, u64 src_v, u64 dst_v), void* ctx);

/* GC integration: enumerate every live branch root so the mark phase can
 * keep them reachable (the orchestrator wires this into db_gc mark). */
int  a_branch_gc_roots(ADb* db, int (*cb)(void*, u64 root, u32 depth), void* ctx);

#endif

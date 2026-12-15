/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_BTREE_H
#define A_BTREE_H
#include "pool.h"
#include "wal.h"    /* AWalOp: 0.0.2 item 2's a_tree_apply_batch takes
                     * record ops (wal.h has no btree dependency — no cycle) */

/* Copy-on-write B+Tree over the buffer pool. Every committed tx produces a
 * new tree version (new root); readers pin an immutable snapshot and never
 * block writers. Time travel: AS OF any retained snapshot tx.
 * Deletes allow underflow (no merge) — height shrinks at the root only. */

typedef struct ASnap {
    struct ASnap *prev, *next;   /* list: newest first */
    u64 tx, root;
    u32 depth;
    u32 pins;                    /* reader pins keep the version alive */
} ASnap;

typedef struct ATree {
    APool* pool;
    ASnap* snaps;                /* newest first */
    u32   nsnaps;
    /* alpha (the read-path fixes): the cached LATEST MAINLINE snap.
     * a_tree_snap_latest_mainline used to WALK the snap list on every
     * asof=0 read (a_db_get's point path) — past every branch head,
     * whose count the per-band branch retention keeps alive. The hint
     * is maintained by every snap install (a mainline install ahead
     * of it refreshes it) and cleared on its drop (the getter lazily
     * re-derives — the old cost, once). */
    ASnap* mainline_hint;
    /* ============ 0.0.2 β-1 (item 6): the per-tree bloom ============
     * Key-presence filter, ~9.6 bits/key at 1% FPR (7 hashes, the
     * textbook optimum m/n = -ln(0.01)/ln(2)^2). ONE-WAY BY
     * CONSTRUCTION: inserts OR bits in, deletes clear nothing — so
     * bloom-absent is a PROOF the key was never inserted in the
     * tree's LIFETIME (every retained snapshot included: a key
     * visible to an old snap was inserted at some point and its bits
     * survive). The miss path (a_tree_get / a_tree_get_v) consults
     * before the FIRST pin: absent => NOTFOUND with zero page pins.
     * Rebuild on saturation (>1/2 bits set) re-ORs every key of
     * EVERY retained snapshot — expensive, amortized against the
     * inserts that saturated it. ALECTO_BTREE_BLOOM=1 arms (read at
     * tree creation); default off = byte-identity for every existing
     * battery. Deterministic: the hash constants are fixed, the bit
     * layout is a pure function of the insert history. */
    u64*  bl_bits;               /* the bit array (m bits, power of 2) */
    u64   bl_m;                  /* bits */
    u64   bl_nset;               /* set-bit census (saturation watch) */
    u64   bl_nins;              /* lifetime inserts (sizing) */
    u8    bl_on;
} ATree;

/* v2.1.2 (alpha-storage-26): THE mainline floor — one definition, one
 * law. Branch writes live in disjoint high tx bands, tx = ((0x80|b)<<56)
 * | seq with b >= 1 (named branches, bytes 0x81..0xBF); byte 0x80 is
 * band 0's reserved byte in that arithmetic — the mainline's own
 * marker space, above every reachable mainline tag and below every
 * named branch band. Every mainline-vs-band decision — this header's
 * a_tree_snap_latest_mainline, db.c's retention band-skip, branch.c's
 * B_TX_FLOOR — cites THIS constant. The modules previously disagreed
 * (btree.c/db.c excluded 0x80.. while branch.c's 0x81<<56 floor
 * treated byte-0x80 snaps as mainline), leaving the disagreement band
 * "branch, never pruned" to one module and "mainline head" to the
 * other. */
#define A_SNAP_BAND_FLOOR 0x8000000000000000ull

ATree* a_tree_new(APool*);          /* creates empty leaf root, snapshot tx=0 */
void   a_tree_free(ATree*);

/* readers */
int    a_tree_get(ATree*, const ASnap* snap, u64 k, u64* v);       /* 0/NOTFOUND */
int    a_tree_locate(ATree*, const ASnap* snap, u64 k, u64* blk, u32* slot, u64* lsn); /* forensic */
ASnap* a_tree_snap_latest(ATree*);
ASnap* a_tree_snap_latest_mainline(ATree*);                     /* newest snap below the branch bands */
ASnap* a_tree_snap_at(ATree*, u64 tx);                            /* newest snap with tx <= given */

/* leaf-level scan: visit every leaf intersecting [lo,hi]; stop when cb!=0.
 * v2.1.2 (alpha-storage-25): the snapshot is PINNED for the walk's
 * duration — a leaf callback that commits triggers the auto-GC, whose
 * retention pass must not free the snap being walked (the B7 class).
 * Callers holding their own pin are unaffected (the scan's pin is
 * balanced inside the call). */
typedef int (*ALeafFn)(void* ctx, APage* leaf, u32 from, u32 to);  /* [from,to) key range */
int    a_tree_scan(ATree*, const ASnap* snap, u64 lo, u64 hi, ALeafFn fn, void* ctx);

/* single writer */
int    a_tree_insert(ATree*, u64 tx, u64 k, u64 v, ASnap** snap_out);
int    a_tree_delete(ATree*, u64 tx, u64 k, int* found, ASnap** snap_out);
void   a_tree_drop_snap(ATree*, ASnap*);    /* unlink (caller triggers sweep) */

/* 0.0.2 β-1 (item 2, recovery 2.0): apply ONE WAL record's ops (<=
 * A_MAX_OPS, one tx) as ONE tree version — per-key last-op reduce, the
 * clone-cached COW recursions, one snapshot at the end. Observationally
 * identical to per-op applies at every tx the WAL can name (the
 * equal-tx front-most law); internal granularity (nsnaps, dead pages)
 * differs, which no read observes. RECOVERY'S apply engine — the live
 * commit path keeps per-op inserts. */
int    a_tree_apply_batch(ATree*, u64 tx, const AWalOp* ops, u32 n);

/* 0.0.2 β-1 (item 6): arm/disarm the per-tree bloom after creation
 * (db.c's reopen path builds the tree by hand, not through
 * a_tree_new — this is its arm point). Arming an already-armed tree
 * is a no-op; disarming frees the filter. */
void   a_tree_bloom_arm(ATree*, int on);

/* v2.1 variable-width values over the vpage contract (include/vpage.h).
 * Leaf value cells are u64s: bit 63 clear = inline u64, the existing
 * fixed-width path byte-for-byte (insert/get/scan untouched). Bit 63
 * set = indirect reference to a vpage slot:
 *     bits 62..56 chain_flag:u7  (continuation-block count, clamped 127)
 *     bits 55..40 slot:u16
 *     bits 39..0  vpage_block:u40
 * insert_v appends a FRESH vpage slot every call (MVCC: no in-place
 * slot mutation — retained snapshots keep their own bytes); vlen must
 * be >= 1 (len 0 is the vpage tombstone marker); values beyond an
 * empty vpage's chain budget fail A_ERR_TOOBIG.
 * Caveat: an inline u64 with bit 63 set is indistinguishable from an
 * indirect ref — read those through a_tree_get, never a_tree_get_v. */
int    a_tree_insert_v(ATree*, u64 tx, u64 k, const void* v, u32 vlen);
/* read either class as bytes: inline -> the u64 as 8 little-endian
 * bytes; indirect -> the vpage value. Buffer too small: A_ERR_TOOBIG
 * with *vlen_out set to the actual length (cap=0 probes the length). */
int    a_tree_get_v(ATree*, const ASnap* snap, u64 k, void* out, u32 cap, u32* vlen_out);

/* debug/stats */
u64    a_tree_count(ATree*, const ASnap* snap);
#endif

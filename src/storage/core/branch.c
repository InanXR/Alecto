/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* branch.c — O(1) zero-copy database branching over Alecto's COW MVCC
 * btree. See include/branch.h for the contract.
 *
 * ============================== BRANCH VERSION-TAG SCHEME ==============================
 * The db's MVCC spine is the ATree snap list, sorted tx-DESCENDING, and
 * every COW base selection is snap_pred(tx) = "first snap with tx <= tx"
 * (= the MAXIMUM tx <= tx, because the list is sorted). Both invariants
 * are load-bearing v1 fixes (see src/storage/btree.c): "latest" must be
 * the highest tag, never the most recent insertion, and equal-tx batches
 * must chain front-most-newest.
 *
 * Version tags:
 *   mainline (branch 0): plain integers — a_db_commit's last_tx+1 or
 *                        raft mode's ++ver_seq, exactly as v1 assigns
 *                        them. Mainline writes made through THIS module
 *                        go through a_db_commit (durable, standalone) /
 *                        a_db_apply (raft), never through raw tree calls,
 *                        so mainline durability semantics are untouched.
 *   named branch b:      tx = ((0x80|b) << 56) | seq,  b in [1,63],
 *                        seq >= 0. Band bytes 0x81..0xBF are pairwise
 *                        disjoint across branches and sit far above any
 *                        reachable mainline tag (mainline would need
 *                        2^57+ commits to collide), so:
 *     - a mainline write's snap_pred(m) skips every branch snap (all of
 *       them sort above m) and lands on the mainline head — mainline
 *       history never forks off a branch;
 *     - a branch write's snap_pred(band|seq+1) walks the descending
 *       list past the other, HIGHER bands, then finds its own band's
 *       head first (the max tx <= new-tx is always this branch's head:
 *       lower bands and mainline snaps sort strictly below it) — branch
 *       writes chain strictly within their own band;
 *     - seq 0 is the branch's pinned BASE snap (installed at create,
 *       see below), so the FIRST branch write also chains from the
 *       branch base rather than from the global head.
 *
 * Consequence (ORCHESTRATOR integration note): with this scheme the
 * front of the snap list is a branch head whenever a branch has written
 * more recently than the mainline. v1's a_db_get(asof=0) and
 * a_db_checkpoint both resolve the LIST FRONT as "the db head", so both
 * must become mainline-band-aware when branches are wired into the
 * daemon (a_branch_snap(db, A_BRANCH_MAINLINE, ...) already resolves
 * the mainline head correctly for that purpose). This module resolves
 * "mainline head" itself as "first snap with tx < 0x8100000000000000".
 *
 * ============================== BRANCH HEADS AND PINS ==============================
 * A named branch's state lives in three places:
 *   1. The pinned BASE snap: tx = band|0, root/depth copied from the
 *      parent's head at creation, pins=1, hand-linked into the tree's
 *      snap list in the same tx-DESCENDING discipline a_tree_insert
 *      uses. It is the COW anchor for the branch's first write and —
 *      being a list member — keeps the base root's pages marked by any
 *      mark phase that walks the snap list. It stays pinned for the
 *      branch's whole life (it is also the merge referee content).
 *   2. The HEAD snap: the branch's last write (or the base snap until
 *      the first write). Pinned (pins=1); the pin MIGRATES forward on
 *      each write (new head pinned, previous head unpinned), so exactly
 *      the current head is protected from GC retention pruning while
 *      old branch versions age out like any other MVCC versions.
 *   3. The descriptor row (durable, see below) records the immutable
 *      FORK triple (parent head at creation) so the fork point survives
 *      crashes and is replicated in raft mode.
 *
 * Branch data writes (a_branch_put/del on named branches) are raw tree
 * versions in Wave 1: they are NOT in the WAL, so they are process-
 * local. Mainline writes and descriptor writes are fully durable. Re-
 * materializing branch heads after a crash requires a recovery hook
 * (ORCHESTRATOR wiring: re-install band|0 snaps from descriptor rows
 * after recover, and make the open-time mark phase consult
 * a_branch_gc_roots).
 *
 * ============================== DESCRIPTOR ROWS ==============================
 * Key layout: lane j of branch id's descriptor lives at
 *     A_BRANCH_BAND | (j << 6) | id        id in [0,63], j in [0,16]
 * (id occupies the low 6 bits, so lane 0's key is exactly the
 * A_BRANCH_BAND ^ id the header names). The 136-byte a_branch_encode
 * payload is split across 17 u64 lanes and written/deleted as ONE
 * commit, so descriptors are MVCC-versioned, crash-safe and replicated
 * exactly like user data. Layout of the payload:
 *     [0..8)   u64 id
 *     [8..16)  u64 parent_id
 *     [16..24) u64 base_tx   (parent head tx at the fork)
 *     [24..32) u64 root      (parent head root at the fork)
 *     [32..36) u32 depth
 *     [36..40) u32 zero pad
 *     [40..136) name[96], zero-padded, NUL-terminated
 * The registry (per-process, below) is the reader-of-record for live
 * branch state; rows are the durable interchange format. NAMED
 * branches' rows record the immutable FORK triple (parent head at
 * creation). The MAINLINE row (id 0) is a pure marker: its
 * root/depth/base_tx lanes are ZERO by construction (alpha-storage-29
 * — the mainline head moves with every commit and an init-time triple
 * would point at blocks the GC reclaims; interchange consumers must
 * not follow them, and re-init migrates stale pre-fix rows).
 *
 * ============================== REGISTRY ==============================
 * Per-process, per-db: a malloc'd BReg holds 64 slots (branch 0 =
 * mainline, always live once a_branch_init_mainline ran). Branch setup
 * is explicitly allowed to malloc small descriptors; nothing here runs
 * per-row on hot paths. The registry dies with the process (a_db_close
 * frees the tree's snaps — including the ones this module installed —
 * so touching branches after close is caller UB, like the rest of the
 * v1 API).
 *
 * ============================== MERGE SEMANTICS ==============================
 * Three-way merge src -> dst with the nearest common ancestor (LCA) of
 * the two branch ids in the parent tree as referee. The referee CONTENT
 * is the recorded fork triple off the LCA's line: the base snap of the
 * chain element whose parent is the LCA (on the src side if dst is the
 * LCA, on the dst side if src is the LCA, and the EARLIER base_tx of
 * the two fork elements when src and dst are siblings — the earlier
 * fork content is provably an ancestor of both heads because a branch
 * line's version chain is linear). Keys:
 *   - changed only on src  -> applied to dst (put or del)
 *   - changed on both      -> conflict fn (NULL = src wins); callback
 *                             returns 0 = apply src, nonzero = keep dst
 *   - changed identically  -> converged, nothing applied
 *   - changed only on dst  -> kept
 * A_ERR_BUSY when the parent chains have no common element (registry
 * corruption or a parent cycle). Applies to a named dst land as one
 * equal-tx batch (v1 commit semantics); applies to the mainline dst go
 * through a_db_commit in <=A_MAX_OPS chunks and are durable.
 */

#include "branch.h"
#include "btree.h"
#include "blob.h"      /* A_BLOB_BAND: the branch guard's lower bound
                        * (alpha-storage-14 — the blob/catalog bands
                        * below the branch band are other modules'
                        * replicated state, not user keyspace) */
#include <stddef.h>
#include <string.h>

/* The sanctioned accessor landed (integration pass): a_db_tree in db.h.
 * The interim ADb-prefix mirror this file carried was deleted per its own
 * instructions; the canary discipline lives on in the tests. */
static ATree* b_tree(ADb* db, int* rc_out){
    ATree* t = a_db_tree(db);
    *rc_out = A_ERR_CORRUPT;
    if (!t || !t->snaps) return NULL;
    *rc_out = A_OK;
    return t;
}

/* ============================== constants ============================== */

/* v2.1.2 (alpha-storage-26): ONE mainline floor. This module's old
 * private 0x81<<56 floor disagreed with btree.c/db.c's 0x80<<56 over
 * the reserved byte-0x80 band; both now cite A_SNAP_BAND_FLOOR
 * (include/btree.h) — the branch bands begin one byte above it. */
#define B_TX_FLOOR   A_SNAP_BAND_FLOOR
#define B_DESC_BYTES 136
#define B_DESC_LANES (B_DESC_BYTES / 8)

static inline u64 b_band_base(u64 id){ return ((u64)(0x80 | (u8)id) << 56); }
static inline u8  b_band_byte(u64 id){ return (u8)(0x80 | (u8)id); }
static inline u64 b_lane_key(u64 id, u32 j){ return A_BRANCH_BAND | ((u64)j << 6) | id; }

/* ---- glass-box view of the frozen ADb (db.c) — the SAME pinned-layout
 * law backup.c documents ("db.c's layout is pinned this wave; the
 * struct begins {AEnv* env; char dir[240]; ADbCfg cfg;}"), extended one
 * field: branch-side retention (alpha-storage-04) must obey the db's
 * configured retain_versions, and db.h froze ADb opaque with no
 * accessor. The view is validated before use: the dir canary must
 * strcmp-equal a_db_dir(db) (a layout drift changes the string), and
 * the cfg's flag fields must be 0/1. A failed canary fails LOUD and the
 * caller skips the prune (today's unbounded behavior, never a wrong
 * window) — the branch batteries would catch any drift at landing. */
typedef struct BDbView {
    AEnv*   env;
    char    dir[240];
    ADbCfg  cfg;
} BDbView;

static int b_db_view(ADb* db, BDbView* v){
    memcpy(v, (const void*)db, sizeof *v);
    const char* pub = a_db_dir(db);
    if (!pub || !v->env || strcmp(pub, v->dir) != 0) goto bad;
    if (v->cfg.raft_mode != 0 && v->cfg.raft_mode != 1) goto bad;
    if (v->cfg.gc_manual != 0 && v->cfg.gc_manual != 1) goto bad;
    if (v->cfg.retain_versions > 0xFFFFFFFu) goto bad;   /* no sane window */
    return 1;
bad:
    fprintf(stderr, "branch: ADb glass-box view failed its canary — "
            "retention pruning skipped (layout drift?)\n");
    return 0;
}

/* ============================== registry ============================== */

typedef struct BSlot {
    u8   live;
    u64  id;
    u64  parent_id;
    u64  base_tx;              /* parent head tx at the fork */
    char name[A_NAME_MAX];
    ASnap* base_snap;          /* pinned band|0 (named branches) */
    ASnap* head_snap;          /* named: current head; mainline: NULL */
    u64   seq;                 /* last write seq in the band */
} BSlot;

typedef struct BReg {
    ADb* db;
    struct BReg* next;
    int  inited;
    BSlot s[A_BRANCH_MAX];
} BReg;

static BReg* g_regs;

static BReg* b_reg(ADb* db, int create){
    BReg* r = g_regs;
    while (r){ if (r->db == db) return r; r = r->next; }
    if (!create) return NULL;
    r = (BReg*)calloc(1, sizeof *r);
    if (!r) return NULL;
    r->db = db;
    r->next = g_regs;
    g_regs = r;
    return r;
}

/* A closed db can be reborn at the same heap address, and a_db_close
 * gives this module no notification. A FRESH db's tree can never contain
 * band snaps (branch versions are process-local in Wave 1), so a
 * registry whose named slots reference snaps absent from the list is
 * provably a stale registry for a dead db at the same address — reset
 * it. Slots surviving the check mean this really is the same live db. */
static int b_reg_stale(BReg* reg, ATree* t){
    for (u64 i=1;i<A_BRANCH_MAX;i++){
        if (!reg->s[i].live) continue;
        int found_head = 0, found_base = 0;
        for (ASnap* s = t->snaps; s; s = s->next){
            if (s == reg->s[i].head_snap) found_head = 1;
            if (s == reg->s[i].base_snap) found_base = 1;
            if (found_head && found_base) break;
        }
        if (!found_head || !found_base) return 1;
    }
    return 0;
}

static BSlot* b_find(BReg* reg, u64 id){
    if (!reg || id >= A_BRANCH_MAX) return NULL;
    return reg->s[id].live ? &reg->s[id] : NULL;
}

static BSlot* b_find_name(BReg* reg, const char* name){
    if (!reg || !name || !name[0]) return NULL;
    for (u64 i=0;i<A_BRANCH_MAX;i++)
        if (reg->s[i].live && strcmp(reg->s[i].name, name)==0)
            return &reg->s[i];
    return NULL;
}

/* ============================== snap plumbing ============================== */

/* mainline head = first non-band snap on the descending list */
static ASnap* b_head_mainline(ATree* t){
    for (ASnap* s = t->snaps; s; s = s->next)
        if (s->tx < B_TX_FLOOR) return s;
    return NULL;
}

static ASnap* b_slot_head(ATree* t, BSlot* s){
    return s->id == A_BRANCH_MAINLINE ? b_head_mainline(t) : s->head_snap;
}

static void b_unpin(ASnap* s){ if (s && s->pins) s->pins--; }

/* hand-link a snapshot with an arbitrary root at a band tx, exactly in
 * a_tree_insert's tx-DESCENDING discipline (equal tx fronts newest) */
static ASnap* b_snap_install(ATree* t, u64 tx, u64 root, u32 depth, u32 pins){
    ASnap* s = (ASnap*)malloc(sizeof *s);
    if (!s) return NULL;
    s->tx = tx; s->root = root; s->depth = depth; s->pins = pins;
    ASnap* at = t->snaps;
    ASnap* prev = NULL;
    while (at && at->tx > tx){ prev = at; at = at->next; }
    s->prev = prev; s->next = at;
    if (at) at->prev = s;
    if (prev) prev->next = s; else t->snaps = s;
    t->nsnaps++;
    return s;
}

/* remove every snap in a branch's band (post-unpin; makes the band's
 * tx range clean for slot reuse — see a_branch_drop) */
static void b_band_strip(ATree* t, u64 id){
    u8 band = b_band_byte(id);
    ASnap* s = t->snaps;
    while (s){
        ASnap* nx = s->next;
        if ((u8)(s->tx >> 56) == band) a_tree_drop_snap(t, s);
        s = nx;
    }
}

/* parent's history as of asof_tx (band-aware: mainline = non-band snaps,
 * named = its own band's snaps) */
static ASnap* b_snap_at_branch(ATree* t, BSlot* parent, u64 asof){
    if (parent->id == A_BRANCH_MAINLINE){
        for (ASnap* s = t->snaps; s; s = s->next)
            if (s->tx < B_TX_FLOOR && s->tx <= asof) return s;
        return NULL;
    }
    u8 band = b_band_byte(parent->id);
    for (ASnap* s = t->snaps; s; s = s->next)
        if ((u8)(s->tx >> 56) == band && s->tx <= asof) return s;
    return NULL;
}

/* v2.1.2 (alpha-storage-04): per-band retention. The pin-migration
 * contract (this file's header: "old branch versions age out like any
 * other MVCC version") was dead code — db_gc_internal's retention step
 * skips EVERY band snap, so a named branch's entire version history
 * piled up for the process lifetime (a 1M-write branch = 1M snaps, each
 * marked live by every later GC: unbounded file growth, O(history)
 * mark cost on every sweep, and the auto-GC cadence permanently
 * triggered). The branch's own write paths now prune their band after
 * each pin migration, applying db.c's exact mainline law per band:
 * keep the PINNED snaps unconditionally (base + current head — they
 * never consume window slots, matching db.c's engine-50 rule), keep
 * the newest `retain_versions` unpinned band snaps, drop the rest.
 * AS OF reads on the branch obey the same window law as the mainline
 * (b_snap_at_branch falls off the retained window -> NOTFOUND), which
 * is what "age out like any other MVCC version" has always promised. */
static void b_band_prune(ATree* t, BSlot* s, u32 retain){
    u8 band = b_band_byte(s->id);
    u32 kept = 0;
    int seen = 0;
    ASnap* sn = t->snaps;
    /* the snap list is tx-DESCENDING, so one band's snaps are one
     * contiguous run: once the run ends, nothing below belongs to it. */
    while (sn){
        ASnap* nx = sn->next;
        u8 b = (u8)(sn->tx >> 56);
        if (b == band){
            seen = 1;
            if (!sn->pins){
                if (kept >= retain) a_tree_drop_snap(t, sn);
                else kept++;
            }
        } else if (seen){
            break;
        }
        sn = nx;
    }
}

/* the db's configured retention window through the canaried glass box;
 * 0 (or a failed view) means "prune nothing" — the caller decides */
static u32 b_db_retain(ADb* db){
    BDbView v;
    if (!b_db_view(db, &v)) return 0;
    return v.cfg.retain_versions;
}

/* ============================== durable writes ============================== */

/* standalone: WAL commit (durable). raft (wal==NULL): a_db_apply. The
 * fallback only fires in raft mode, so standalone never mixes ver_seq
 * tags with commit tags. */
static int b_commit(ADb* db, u32 n, const AWalOp* ops){
    int rc = a_db_commit(db, n, ops, NULL);
    /* v2.1.2 (bug-hunt engine-17): the fallback is the RAFT-mode path
     * ONLY (no own WAL — a_db_wal_bytes() == 0 there; the raft log is
     * the WAL). In standalone mode a_db_commit returns A_ERR_IO on any
     * real durability failure (disk full, fsync error, append fault),
     * and re-applying the ops through a_db_apply made the changes
     * visible in memory with NO WAL record — write-ahead logging
     * violated, the writes vanished on restart, and the staged-but-
     * unflushed record could replay beside the in-memory apply into
     * divergent states. Standalone fails loud. */
    if (rc == A_ERR_IO && !a_db_has_wal(db)) rc = a_db_apply(db, 0, n, ops);
    return rc;
}

/* ============================== descriptor codec ============================== */

u32 a_branch_encode(u8* buf, u32 cap, const ABranchInfo* bi){
    if (!bi) return 0;
    if (!buf || cap < B_DESC_BYTES) return B_DESC_BYTES;   /* required length */
    a_put_le64(buf+0,  bi->id);
    a_put_le64(buf+8,  bi->parent_id);
    a_put_le64(buf+16, bi->base_tx);
    a_put_le64(buf+24, bi->root);
    a_put_le32(buf+32, bi->depth);
    a_put_le32(buf+36, 0);
    memset(buf+40, 0, A_NAME_MAX);
    u32 i = 0;
    while (i < A_NAME_MAX-1 && bi->name[i]){ buf[40+i] = (u8)bi->name[i]; i++; }
    return B_DESC_BYTES;
}

int a_branch_decode(const u8* buf, u32 len, ABranchInfo* bi){
    if (!buf || !bi || len != B_DESC_BYTES) return A_ERR_CORRUPT;
    bi->id        = a_get_le64(buf);
    bi->parent_id = a_get_le64(buf+8);
    bi->base_tx   = a_get_le64(buf+16);
    bi->root      = a_get_le64(buf+24);
    bi->depth     = a_get_le32(buf+32);
    memcpy(bi->name, buf+40, A_NAME_MAX);
    bi->name[A_NAME_MAX-1] = 0;
    if (bi->id >= A_BRANCH_MAX) return A_ERR_CORRUPT;
    return A_OK;
}

static void b_desc_ops(const ABranchInfo* bi, u8 wal_op, AWalOp* ops){
    u8 enc[B_DESC_BYTES];
    a_branch_encode(enc, sizeof enc, bi);
    for (u32 j=0;j<B_DESC_LANES;j++){
        AWalOp o = {0};
        o.op = wal_op;
        o.k  = b_lane_key(bi->id, j);
        o.v  = wal_op==AWAL_DEL ? 0 : a_get_le64(enc + 8ull*j);
        ops[j] = o;
    }
}

/* ============================== info views ============================== */

/* ABranchInfo describes the branch's CURRENT head: base_tx carries the
 * tx the current root was taken at (head tx). */
static int b_info(ATree* t, BSlot* s, ABranchInfo* out){
    ASnap* h = b_slot_head(t, s);
    if (!h) return A_ERR_CORRUPT;
    memset(out, 0, sizeof *out);
    out->id        = s->id;
    out->parent_id = s->parent_id;
    out->base_tx   = h->tx;
    out->root      = h->root;
    out->depth     = h->depth;
    memcpy(out->name, s->name, sizeof out->name);
    return A_OK;
}

/* ============================== public API ============================== */

int a_branch_init_mainline(ADb* db){
    if (!db) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 1);
    if (!reg) return A_ERR_NOMEM;
    if (reg->inited){
        if (b_reg_stale(reg, t)){
            memset(reg->s, 0, sizeof reg->s);
            reg->inited = 0;
        } else {
            return A_OK;            /* idempotent on a live db */
        }
    }
    ASnap* head = b_head_mainline(t);
    if (!head) return A_ERR_CORRUPT;
    BSlot* s0 = &reg->s[A_BRANCH_MAINLINE];
    memset(s0, 0, sizeof *s0);
    s0->live = 1; s0->id = A_BRANCH_MAINLINE;
    s0->base_tx = head->tx;
    /* v2.1.2 (alpha-storage-29): the mainline descriptor row is a PURE
     * MARKER. The old code recorded the INIT-TIME (base_tx, root,
     * depth) triple once and never refreshed it — but the mainline head
     * moves with every commit and the ordinary GC reclaims the
     * init-time root's pages after the first checkpoint, so any
     * interchange consumer following the row's root walked into
     * recycled blocks (b_info, the reader of record, serves the live
     * head from the registry). The marker carries identity only
     * (id/parent lanes; root/depth/base_tx stay ZERO by construction),
     * branch.h documents the contract, and a row written by older code
     * (nonzero triple) is migrated to the zeroed marker on re-init. */
    ABranchInfo bi;
    memset(&bi, 0, sizeof bi);
    bi.id = 0; bi.parent_id = 0;
    int need_write = 0;
    u64 v = 0;
    if (a_db_get(db, b_lane_key(0,0), &v, 0) != A_OK){
        need_write = 1;               /* fresh db: install the marker */
    } else {
        u64 root = 0, depth_lane = 0, btx = 0;
        if (a_db_get(db, b_lane_key(0,3), &root, 0) == A_OK &&
            a_db_get(db, b_lane_key(0,4), &depth_lane, 0) == A_OK &&
            a_db_get(db, b_lane_key(0,2), &btx, 0) == A_OK &&
            root == 0 && depth_lane == 0 && btx == 0){
            /* already a marker row */
        } else {
            need_write = 1;           /* stale triple (or torn row): migrate */
        }
    }
    if (need_write){
        AWalOp ops[B_DESC_LANES];
        b_desc_ops(&bi, AWAL_PUT, ops);
        rc = b_commit(db, B_DESC_LANES, ops);
        if (rc) return rc;
    }
    reg->inited = 1;
    return A_OK;
}

int a_branch_create(ADb* db, const char* name, u64 parent_id, u64 asof_tx,
                    ABranchInfo* out){
    if (!db || !name) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;   /* init_mainline first */
    size_t nlen = strlen(name);
    if (nlen == 0 || nlen >= A_NAME_MAX) return A_ERR_CORRUPT;
    if (b_find_name(reg, name)) return A_ERR_BUSY; /* duplicate name */
    BSlot* parent = b_find(reg, parent_id);
    if (!parent) return A_ERR_NOTFOUND;
    ASnap* phead = asof_tx ? b_snap_at_branch(t, parent, asof_tx)
                           : b_slot_head(t, parent);
    if (!phead) return A_ERR_NOTFOUND;             /* asof before the parent */
    u64 id = 0;
    for (u64 i=1;i<A_BRANCH_MAX;i++)
        if (!reg->s[i].live){ id = i; break; }
    if (!id) return A_ERR_BUSY;                    /* out of branch slots */

    ASnap* base = b_snap_install(t, b_band_base(id), phead->root, phead->depth, 1);
    if (!base) return A_ERR_NOMEM;
    BSlot* s = &reg->s[id];
    memset(s, 0, sizeof *s);
    s->live = 1; s->id = id; s->parent_id = parent_id;
    s->base_tx = phead->tx;
    memcpy(s->name, name, nlen + 1);
    s->base_snap = base; s->head_snap = base; s->seq = 0;

    ABranchInfo bi;
    memset(&bi, 0, sizeof bi);
    bi.id = id; bi.parent_id = parent_id;
    bi.base_tx = phead->tx; bi.root = phead->root; bi.depth = phead->depth;
    memcpy(bi.name, name, nlen + 1);
    AWalOp ops[B_DESC_LANES];
    b_desc_ops(&bi, AWAL_PUT, ops);
    rc = b_commit(db, B_DESC_LANES, ops);
    /* alpha-storage-22 catch-proof gate (the SIMPROG test-gate pattern):
     * the battery cannot make a real WAL flush fail deterministically,
     * so A_BRANCH_TEST_CREATEFAIL=1 forces the post-stage unknown-
     * durability shape (engine-15: the record may be durable anyway). */
    if (rc == A_OK && getenv("A_BRANCH_TEST_CREATEFAIL")) rc = A_ERR_IO;
    if (rc){
        /* v2.1.2 (alpha-storage-22): a commit failure is a DURABILITY
         * UNKNOWN, not "nothing happened" — engine-15's law. The
         * staged WAL record typically reaches the platter anyway, so
         * the old rollback (drop the base snap, clear the registry
         * slot) manufactured exactly the phantom it was trying to
         * avoid: durable descriptor rows describing a branch no code
         * knows. The in-memory branch STAYS and the error returns —
         * the caller's recovery is a_branch_lookup (the branch
         * exists; consult it), and a later same-name create cannot
         * double-register (b_find_name refuses). A retry after a
         * process restart reuses the freed id and the idempotent PUT
         * lanes overwrite any leftover rows. */
        return rc;
    }
    if (out) *out = bi;
    return A_OK;
}

int a_branch_lookup(ADb* db, const char* name, ABranchInfo* out){
    if (!db || !name || !out) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* s = b_find_name(reg, name);
    if (!s) return A_ERR_NOTFOUND;
    return b_info(t, s, out);
}

int a_branch_list(ADb* db, int (*cb)(void*, const ABranchInfo*), void* ctx){
    if (!db || !cb) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    for (u64 i=0;i<A_BRANCH_MAX;i++){
        if (!reg->s[i].live) continue;
        ABranchInfo bi;
        rc = b_info(t, &reg->s[i], &bi);
        if (rc) return rc;
        int r = cb(ctx, &bi);
        if (r) return r;   /* early stop: propagate the callback's code */
    }
    return A_OK;
}

int a_branch_drop(ADb* db, u64 branch_id){
    if (!db) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    if (branch_id == A_BRANCH_MAINLINE) return A_ERR_BUSY;   /* mainline is permanent */
    BSlot* s = b_find(reg, branch_id);
    if (!s) return A_ERR_NOTFOUND;
    for (u64 i=0;i<A_BRANCH_MAX;i++)
        if (reg->s[i].live && reg->s[i].parent_id == branch_id)
            return A_ERR_BUSY;                              /* live children */
    /* 1. durable row first: on failure the branch is fully intact */
    ABranchInfo bi;
    memset(&bi, 0, sizeof bi);
    bi.id = branch_id;
    AWalOp ops[B_DESC_LANES];
    b_desc_ops(&bi, AWAL_DEL, ops);
    rc = b_commit(db, B_DESC_LANES, ops);
    if (rc) return rc;
    /* 2. unpin; strip the band (its unique pages become GC-able and the
     *    band's tx range is clean for slot reuse) */
    if (s->head_snap != s->base_snap) b_unpin(s->head_snap);
    b_unpin(s->base_snap);
    b_band_strip(t, branch_id);
    memset(s, 0, sizeof *s);
    return A_OK;
}

int a_branch_snap(ADb* db, u64 branch_id, u64* root, u32* depth, u64* tx){
    if (!db) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* s = b_find(reg, branch_id);
    if (!s) return A_ERR_NOTFOUND;
    ASnap* h = b_slot_head(t, s);
    if (!h) return A_ERR_CORRUPT;
    if (root)  *root  = h->root;
    if (depth) *depth = h->depth;
    if (tx)    *tx    = h->tx;
    return A_OK;
}

/* user keyspace only. v2.1.2 (alpha-storage-14): the guard's comment
 * finally matches its intent — everything from the BLOB band upward is
 * another module's reserved space, not user keyspace: the blob band
 * (0x7C…, manifests/chunks/witness rows), the catalog band (0x7D…,
 * descriptors/counters — a forged counter row re-bases create_table's
 * id allocation), this module's own band (0x7E…), and — the alpha
 * wave-3 blessing (db.h's reservation block, BROKERED by the
 * reactive-data wave) — the TTL side-row band (0x7F…, A_TTL_BAND:
 * absolute-expiry rows the TTL engine owns; a branch put there could
 * fabricate an expiry over a laundered merge the same way a forged
 * catalog row re-bases ids). Pre-fix only the branch band was
 * blocked, so a branch put could fabricate replicated-band rows and
 * a merge into the mainline laundered them through a_db_commit as
 * durable, replicated state.
 * THE BLESSING'S PROOF (compile-time, the class's catch-proof): the
 * bound below rejects k >= A_BLOB_BAND, and the static assert pins
 * A_TTL_BAND inside that bound — if a future band reshuffle ever
 * moves the TTL band BELOW the blob band, the build breaks instead of
 * silently un-guarding the side rows.
 * KNOWN RESIDUAL (documented, deferred): cluster session rows
 * (gi*w + w/2 + client, cluster.c's layout) can sit BELOW the blob band
 * for small n_groups; excluding them needs the cluster's group
 * arithmetic (a cluster.h helper at the next header thaw — the same
 * coupling alpha-storage-21's txn-side guard notes). */
_Static_assert(A_TTL_BAND >= A_BLOB_BAND,
               "the ttl side-row band must stay inside the guard's bound");
static int b_key_ok(u64 k){
    return k < A_BLOB_BAND ? A_OK : A_ERR_TOOBIG;
}

int a_branch_get(ADb* db, u64 branch_id, u64 k, u64* v){
    if (!db) return A_ERR_CORRUPT;
    int rc = b_key_ok(k);
    if (rc) return rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* s = b_find(reg, branch_id);
    if (!s) return A_ERR_NOTFOUND;
    return a_tree_get(t, b_slot_head(t, s), k, v);
}

int a_branch_put(ADb* db, u64 branch_id, u64 k, u64 v){
    if (!db) return A_ERR_CORRUPT;
    int rc = b_key_ok(k);
    if (rc) return rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* s = b_find(reg, branch_id);
    if (!s) return A_ERR_NOTFOUND;
    if (s->id == A_BRANCH_MAINLINE){
        AWalOp op = {0};
        op.op = AWAL_PUT; op.k = k; op.v = v;
        return b_commit(db, 1, &op);
    }
    u64 tx = b_band_base(s->id) | (++s->seq);
    ASnap* ns = NULL;
    rc = a_tree_insert(t, tx, k, v, &ns);
    if (rc) return rc;   /* seq gap left behind on failure: harmless, the
                          * band only needs monotonicity, not density */
    ns->pins++;                        /* head pin migrates forward */
    if (s->head_snap != s->base_snap) b_unpin(s->head_snap);
    s->head_snap = ns;
    b_band_prune(t, s, b_db_retain(db));   /* alpha-storage-04 */
    return A_OK;
}

int a_branch_del(ADb* db, u64 branch_id, u64 k){
    if (!db) return A_ERR_CORRUPT;
    int rc = b_key_ok(k);
    if (rc) return rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* s = b_find(reg, branch_id);
    if (!s) return A_ERR_NOTFOUND;
    /* pre-check: absent keys never create a junk version */
    u64 old = 0;
    if (a_tree_get(t, b_slot_head(t, s), k, &old) != A_OK) return A_ERR_NOTFOUND;
    if (s->id == A_BRANCH_MAINLINE){
        AWalOp op = {0};
        op.op = AWAL_DEL; op.k = k;
        return b_commit(db, 1, &op);
    }
    u64 tx = b_band_base(s->id) | (++s->seq);
    ASnap* ns = NULL;
    int found = 0;
    rc = a_tree_delete(t, tx, k, &found, &ns);
    if (rc) return rc;
    ns->pins++;
    if (s->head_snap != s->base_snap) b_unpin(s->head_snap);
    s->head_snap = ns;
    b_band_prune(t, s, b_db_retain(db));   /* alpha-storage-04 */
    return A_OK;
}

/* ============================== diff ============================== */

typedef struct BVec { u64* k; u64* v; u32 n, cap; int oom; } BVec;

static int bvec_push(BVec* b, u64 k, u64 v){
    if (b->n == b->cap){
        u32 nc = b->cap ? b->cap*2 : 64;
        u64* nk = (u64*)realloc(b->k, (size_t)nc*8);
        if (!nk) return A_ERR_NOMEM;
        b->k = nk;
        u64* nv = (u64*)realloc(b->v, (size_t)nc*8);
        if (!nv) return A_ERR_NOMEM;
        b->v = nv;
        b->cap = nc;
    }
    b->k[b->n] = k; b->v[b->n] = v; b->n++;
    return A_OK;
}

static void bvec_free(BVec* b){
    free(b->k); free(b->v);
    b->k = b->v = NULL; b->n = b->cap = 0;
}

/* a_tree_scan swallows leaf-callback aborts, so OOM travels via the flag */
static int bleaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    BVec* b = (BVec*)ctx;
    u64* keys = an_keys(leaf);
    u64* vals = an_vals(leaf);
    for (u32 i=from;i<to;i++){
        if (bvec_push(b, keys[i], vals[i])){ b->oom = 1; return 1; }
    }
    return 0;
}

/* collect a head's user keyspace ([0, branch band)), ascending */
static int b_collect(ATree* t, const ASnap* head, BVec* out){
    int rc = a_tree_scan(t, head, 0, A_BRANCH_BAND-1, bleaf_cb, out);
    if (rc) return rc;
    return out->oom ? A_ERR_NOMEM : A_OK;
}

int a_branch_diff(ADb* db, u64 a_id, u64 b_id, ABranchDiffFn fn, void* ctx){
    if (!db || !fn) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* sa = b_find(reg, a_id);
    BSlot* sb = b_find(reg, b_id);
    if (!sa || !sb) return A_ERR_NOTFOUND;
    BVec A = {0}, B = {0};
    rc = b_collect(t, b_slot_head(t, sa), &A);
    if (rc == A_OK) rc = b_collect(t, b_slot_head(t, sb), &B);
    if (rc){ bvec_free(&A); bvec_free(&B); return rc; }
    u32 i = 0, j = 0;
    int stop = 0;
    while (i < A.n || j < B.n){
        u64 k; int in_a, in_b; u64 va = 0, vb = 0;
        if (i < A.n && (j >= B.n || A.k[i] <= B.k[j])){
            if (j < B.n && A.k[i] == B.k[j]){
                k = A.k[i]; in_a = in_b = 1;
                va = A.v[i]; vb = B.v[j];
                i++; j++;
            } else {
                k = A.k[i]; in_a = 1; in_b = 0;
                va = A.v[i];
                i++;
            }
        } else {
            k = B.k[j]; in_a = 0; in_b = 1;
            vb = B.v[j];
            j++;
        }
        /* both-present-equal rows are still delivered: callers filter */
        int r = fn(ctx, k, in_a, in_b, va, vb);
        if (r){ stop = r; break; }
    }
    bvec_free(&A);
    bvec_free(&B);
    return stop ? stop : A_OK;
}

/* ============================== merge ============================== */

typedef int (*BConflictFn)(void*, u64 k, u64 src_v, u64 dst_v);

/* alpha-storage-24: the mainline merge's commit-chunk capacity, mirroring
 * db.c's own group-commit knob law verbatim (ALECTO_WAL_GROUP_OPS, clamp
 * [A_MAX_OPS, A_WAL_GROUP_MAX=128], default A_WAL_GROUP_DEF=128 — the
 * measured winner on this host). db.c reads the knob per a_db_open; this
 * mirror reads the same variable at merge time, so a chunk can never
 * exceed what the db's a_db_commit accepts. */
#define B_MAINLINE_CHUNK_MAX 128u
static u32 b_mainline_chunk_ops(void){
    u32 chunk = B_MAINLINE_CHUNK_MAX;
    const char* e = getenv("ALECTO_WAL_GROUP_OPS");
    if (e){
        long v = atol(e);
        if (v >= (long)A_MAX_OPS && v <= (long)B_MAINLINE_CHUNK_MAX)
            chunk = (u32)v;
    }
    return chunk;
}

/* walk a slot's parent chain up to the mainline; cycle-guarded */
static int b_chain(BReg* reg, u64 id, u64 ids[A_BRANCH_MAX], u32* n_out){
    u32 n = 0;
    u64 cur = id;
    while (n < A_BRANCH_MAX){
        BSlot* s = b_find(reg, cur);
        if (!s) return A_ERR_BUSY;   /* broken chain: registry corruption */
        ids[n++] = cur;
        if (cur == A_BRANCH_MAINLINE){ *n_out = n; return A_OK; }
        cur = s->parent_id;
    }
    return A_ERR_BUSY;               /* parent cycle */
}

/* resolve the merge referee: the recorded fork triple off the LCA's line */
static ASnap* b_merge_base(BReg* reg, BSlot* ss, BSlot* ds, int* rc_out){
    u64 sc[A_BRANCH_MAX], dc[A_BRANCH_MAX];
    u32 sn = 0, dn = 0;
    int rc = b_chain(reg, ss->id, sc, &sn);
    if (rc){ *rc_out = rc; return NULL; }
    rc = b_chain(reg, ds->id, dc, &dn);
    if (rc){ *rc_out = rc; return NULL; }
    /* LCA: the first element of src's chain that appears in dst's */
    u32 si = 0;
    int found = 0;
    for (; si<sn; si++){
        for (u32 j=0;j<dn;j++) if (sc[si]==dc[j]){ found = 1; break; }
        if (found) break;
    }
    if (!found){ *rc_out = A_ERR_BUSY; return NULL; }   /* no shared ancestor */
    u32 di = 0;
    for (; di<dn; di++) if (dc[di] == sc[si]) break;
    /* fork element off the LCA on each side: the chain element whose
     * parent is the LCA (si/di index the LCA itself in each chain) */
    if (si == 0){
        /* src is the LCA: referee = dst-side fork */
        if (di == 0){ *rc_out = A_ERR_BUSY; return NULL; }  /* impossible */
        BSlot* fd = b_find(reg, dc[di-1]);
        *rc_out = fd ? A_OK : A_ERR_BUSY;
        return fd ? fd->base_snap : NULL;
    }
    BSlot* fs = b_find(reg, sc[si-1]);
    if (!fs){ *rc_out = A_ERR_BUSY; return NULL; }
    if (di == 0){
        /* dst is the LCA: referee = src-side fork */
        *rc_out = A_OK;
        return fs->base_snap;
    }
    /* siblings: the earlier fork content is an ancestor of both heads */
    BSlot* fd = b_find(reg, dc[di-1]);
    if (!fd){ *rc_out = A_ERR_BUSY; return NULL; }
    *rc_out = A_OK;
    return fs->base_tx <= fd->base_tx ? fs->base_snap : fd->base_snap;
}

/* v2.1.2 (alpha-storage-13): a mid-batch failure UNWINDS the batch.
 * Every a_tree_insert/delete at tx installs its snapshot immediately
 * (no staging area), so the old code's early returns left the applied
 * prefix of the batch linked into the tree at the merge's own version
 * tag — and because equal-tx snaps chain front-most-newest, the next
 * branch write based its COW on the half-merge, permanently. The
 * unwind drops every snap at exactly this batch's tx (they are all
 * ours: the band's seq is strictly monotonic, so no other write can
 * hold this tx), restoring the pre-merge state; the caller re-runs the
 * whole merge on retry. The dropped snaps' COW pages become unreachable
 * garbage the next mark-sweep reclaims. A failing op itself installs
 * nothing (btree.c's writers install the snap LAST — a rc != A_OK
 * never leaves a snap behind). */
static void b_unwind_batch(ATree* t, u64 tx){
    ASnap* s = t->snaps;
    while (s){
        ASnap* nx = s->next;
        if (s->tx == tx) a_tree_drop_snap(t, s);
        s = nx;
    }
}

/* alpha-storage-13 catch-proof gate (the SIMPROG test-gate pattern):
 * pool exhaustion mid-batch cannot be staged deterministically in the
 * battery, so A_BRANCH_TEST_APPLYFAILN=<n> makes the n-th op of a named
 * merge landing fail with A_ERR_BUSY (the class a_pool_alloc reports)
 * BEFORE applying — the exact mid-batch shape the unwind must survive. */
static int b_apply_fault(void){
    static u32 n_ops;
    const char* e = getenv("A_BRANCH_TEST_APPLYFAILN");
    if (e && *e && ++n_ops == (u32)strtoul(e, NULL, 10))
        return A_ERR_BUSY;
    return A_OK;
}

/* apply one op to a named dst inside an equal-tx batch (v1 commit
 * semantics: one tx per merged batch, ops chain front-most-newest) */
static int b_apply_named(ATree* t, BSlot* ds, u64 tx,
                         const u64* pk, const u64* pv, u32 np,
                         const u64* dels, u32 nd){
    ASnap* last = NULL;
    for (u32 i=0;i<np;i++){
        ASnap* ns = NULL;
        int frc = b_apply_fault();
        if (frc){ b_unwind_batch(t, tx); return frc; }
        int rc = a_tree_insert(t, tx, pk[i], pv[i], &ns);
        if (rc){ b_unwind_batch(t, tx); return rc; }
        last = ns;
    }
    for (u32 i=0;i<nd;i++){
        ASnap* ns = NULL;
        int found = 0;
        int frc = b_apply_fault();
        if (frc){ b_unwind_batch(t, tx); return frc; }
        int rc = a_tree_delete(t, tx, dels[i], &found, &ns);
        if (rc){ b_unwind_batch(t, tx); return rc; }
        last = ns;
    }
    if (last){
        last->pins++;
        if (ds->head_snap != ds->base_snap) b_unpin(ds->head_snap);
        ds->head_snap = last;
    }
    return A_OK;
}

int a_branch_merge(ADb* db, u64 src_id, u64 dst_id,
                   int (*conflict)(void*, u64 k, u64 src_v, u64 dst_v), void* ctx){
    if (!db) return A_ERR_CORRUPT;
    if (src_id == dst_id) return A_OK;   /* self-merge: identity */
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    BSlot* ss = b_find(reg, src_id);
    BSlot* ds = b_find(reg, dst_id);
    if (!ss || !ds) return A_ERR_NOTFOUND;

    ASnap* base = b_merge_base(reg, ss, ds, &rc);
    if (!base) return rc;

    BVec S = {0}, D = {0}, B = {0};
    rc = b_collect(t, b_slot_head(t, ss), &S);
    if (rc == A_OK) rc = b_collect(t, b_slot_head(t, ds), &D);
    if (rc == A_OK) rc = b_collect(t, base, &B);
    if (rc){ bvec_free(&S); bvec_free(&D); bvec_free(&B); return rc; }

    /* pass 1: decide the apply set (puts/dels to land on dst) */
    BVec P = {0}, X = {0};
    u32 i = 0, j = 0, k = 0;
    rc = A_OK;
    while ((i < S.n || j < D.n || k < B.n) && rc == A_OK){
        u64 key = 0;
        int in_s = i < S.n, in_d = j < D.n, in_b = k < B.n;
        if (in_s && (!in_d || S.k[i] <= D.k[j]) && (!in_b || S.k[i] <= B.k[k])) key = S.k[i];
        else if (in_d && (!in_b || D.k[j] <= B.k[k])) key = D.k[j];
        else key = B.k[k];
        if (in_s) in_s = (S.k[i] == key);
        if (in_d) in_d = (D.k[j] == key);
        if (in_b) in_b = (B.k[k] == key);
        u64 vs = in_s ? S.v[i] : 0;
        u64 vd = in_d ? D.v[j] : 0;
        u64 vb = in_b ? B.v[k] : 0;
        if (in_s) i++;
        if (in_d) j++;
        if (in_b) k++;
        int src_ch = !(in_s == in_b && (!in_b || vs == vb));
        int dst_ch = !(in_d == in_b && (!in_b || vd == vb));
        if (!src_ch) continue;                     /* dst-only change: keep */
        if (dst_ch){
            if (in_s == in_d && (!in_s || vs == vd)) continue;   /* converged */
            if (conflict && conflict(ctx, key, vs, vd) != 0) continue;  /* dst wins */
        }
        /* src wins this key */
        if (in_s) rc = bvec_push(&P, key, vs);
        else if (in_d) rc = bvec_push(&X, key, 0);
    }
    bvec_free(&S); bvec_free(&D); bvec_free(&B);
    if (rc){ bvec_free(&P); bvec_free(&X); return rc; }

    /* pass 2: apply. P is a parallel-array vector: P.n puts, P.k[i]/P.v[i] */
    if (ds->id == A_BRANCH_MAINLINE){
        /* durable path: chunked WAL commits at the engine's real group
         * capacity — v2.1.2 (alpha-storage-24): the old fixed
         * A_MAX_OPS=32 chunks were written before the B1 group-commit
         * knob existed; a_db_commit accepts up to db->group_ops ops in
         * ONE tx (default 128), so every 4x-larger chunk quarters the
         * torn-visibility window and the crash-exposure window. The
         * chunk size mirrors db.c's own knob law exactly (same env
         * var, same clamp, same default) so it can never exceed what
         * one a_db_commit accepts. RESIDUAL (documented, deferred):
         * chunks are still independent txs — full cross-chunk
         * atomicity needs the multi-record-one-tx landing (db.c/wal.c
         * surface, out of this module's frozen files); a crash mid-
         * merge leaves a durable prefix that a merge re-run converges
         * over (the three-way diff treats applied chunks as
         * converged), but no in-progress marker exists. */
        u32 chunk = b_mainline_chunk_ops();
        u32 pi = 0, xi = 0;
        while ((pi < P.n || xi < X.n) && rc == A_OK){
            AWalOp ops[B_MAINLINE_CHUNK_MAX];
            u32 n = 0;
            while (n < chunk && pi < P.n){
                AWalOp o = {0};
                o.op = AWAL_PUT; o.k = P.k[pi]; o.v = P.v[pi];
                ops[n++] = o; pi++;
            }
            while (n < chunk && xi < X.n){
                AWalOp o = {0};
                o.op = AWAL_DEL; o.k = X.k[xi];
                ops[n++] = o; xi++;
            }
            if (n) rc = b_commit(db, n, ops);
        }
    } else {
        u64 tx = b_band_base(ds->id) | (++ds->seq);
        rc = b_apply_named(t, ds, tx, P.k, P.v, P.n, X.k, X.n);
        if (rc == A_OK)
            b_band_prune(t, ds, b_db_retain(db));   /* alpha-storage-04 */
    }
    bvec_free(&P);
    bvec_free(&X);
    return rc;
}

/* ============================== GC integration ============================== */

int a_branch_gc_roots(ADb* db, int (*cb)(void*, u64 root, u32 depth), void* ctx){
    if (!db || !cb) return A_ERR_CORRUPT;
    int rc;
    ATree* t = b_tree(db, &rc);
    if (!t) return rc;
    BReg* reg = b_reg(db, 0);
    if (!reg || !reg->inited) return A_ERR_BUSY;
    /* mainline head first, then each live named branch head, id order:
     * exactly the live branch root set, each once */
    ASnap* h = b_head_mainline(t);
    if (h){
        int r = cb(ctx, h->root, h->depth);
        if (r) return r;
    }
    for (u64 i=1;i<A_BRANCH_MAX;i++){
        if (!reg->s[i].live) continue;
        ASnap* hh = b_slot_head(t, &reg->s[i]);
        if (!hh) continue;
        int r = cb(ctx, hh->root, hh->depth);
        if (r) return r;
    }
    return A_OK;
}

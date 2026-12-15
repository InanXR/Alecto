/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* cluster.c — the ANode: the process-local cluster member that binds
 * everything consensus touches on disk and in the db.
 *
 * WHAT LIVES HERE: the shard mapping; one GState per group (its raft,
 * WAL, meta file, snapshot regions, read-batch queue); the ARaftIO
 * bindings (persist/apply/snapshot/send/poison); client request service
 * (dedup table, pending slots, session rows); the A1 off-log read
 * batching; open/recovery (snapshot load, WAL replay, the db-rebuild
 * ladder, the resync marker); and the open-node registry the txn-band
 * retention sweep consults.
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): this file is
 * the composition root where consensus meets storage — raft's ARaftIO
 * vtable binds HERE to a WAL per group, the dual-slot meta file, and
 * the ONE shared db. The net layers (pgwire, http, ws_realtime, sync,
 * arrow_flight) never touch a raft directly: they submit through
 * a_node_client_submit and read through the node's db.
 *
 * BINDING LAWS:
 *   shard law      — contiguous equal ranges of the u64 key space; txn
 *                    intents (the 0xA band) fold to colocate with their
 *                    plain key or parallel-commit atomicity breaks at
 *                    group boundaries (a_cluster_shard_of).
 *   range law      — group gi owns [gi*w, (gi+1)*w); snapshots build,
 *                    install, and blank-reset are RANGE-scoped
 *                    wipe+reinsert, never whole-db.
 *   view law (B12) — the db is a MATERIALIZED VIEW of the raft log:
 *                    the per-group meta + WALs + snapshot regions are
 *                    the truth. A rotten db is rebuilt FROM that truth
 *                    (a_db_nuke + reopen), never trusted over it.
 *   idempotence    — each client owns a replicated session row in the
 *                    group's reserved band; a retried op that already
 *                    applied is a zombie (apply_ent) and the dedup
 *                    table replays the recorded reply before any
 *                    propose (exactly-once client semantics).
 *   fail-stop      — any apply/persist/install failure sets `poisoned`:
 *                    the node stops serving, and open-time poison
 *                    triggers the bounded rebuild ladder below.
 *   regions (B12)  — snapshot builds alternate meta-file regions, so a
 *                    torn write can never destroy the last known-good
 *                    snapshot; the loader adopts CRC-valid state.
 *   pending slots  — keyed (index, term); freed on every propose
 *                    refusal (engine-51 — a leaked slot silently
 *                    starves future clients).
 */
#include "cluster.h"
#include "txn.h"       /* B12 retention poll (v2.1.2): the txn-band sweep
                        * is txn-module law, driven from the node tick */
#include <time.h>
#include "crc32c.h"
#include "jit.h"
#include "interp.h"
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>     /* unlink: the db-rebuild path's real-env branch */

/* v2.1 wave 1: variable-width ops ride the raft entry; the tree side is
 * 1B's value-indirection API (btree.h: a_tree_insert_v / a_tree_get_v). */

/* The replicated session-row key (the idempotence watermark): the
 * middle of the group's band + the client id. The band width is
 * ceil(2^64 / n_groups); for n_groups==1 that width is 2^64 — NOT
 * REPRESENTABLE — and the `A_U64_MAX / n + 1` arithmetic wraps to
 * ZERO, putting the session row at the RAW client id: a single-node
 * cluster's session watermark then collides with user key `client`
 * (bench_reads' k=500 client=500 read back the preload watermark
 * 512; sys.submits reported user values as watermarks). The exact
 * math for one group is band 0, half-width 2^63. */
u64 a_cluster_session_key(u32 n_groups, u32 gi, u32 client){
    if (n_groups <= 1) return (1ull << 63) + client;
    u64 w = A_U64_MAX / n_groups + 1;
    return (u64)gi * w + (w >> 1) + client;
}

/* shard mapping: contiguous equal ranges of the u64 key space */
u32 a_cluster_shard_of(u64 k, u32 n_groups){
    if (n_groups <= 1) return 0;
    /* Txn intents (top nibble 0xA, see include/txn.h) colocate with their
     * plain key's shard: fold the marker before the contiguous split, or
     * parallel-commit atomicity breaks at group boundaries. All other
     * reserved bands (catalog 0x7D, branch 0x7E, txn status 0x7F, last-
     * group session rows 0xC0+) keep their raw routing by construction. */
    if ((k >> 60) == 0xAull) k ^= 0xA000000000000000ull;
    u64 w = A_U64_MAX / n_groups + 1;
    return (u32)(k / w);
}

/* ---------------- per-group state ---------------- */
/* A1 (alpha wave-1): one queued read awaiting its group's ReadIndex
 * confirm round. cb==NULL means a network client (client_id is the
 * transport id; the reply rides PM_CLIENT_RSP), exactly like Pending.
 * The queue is the batching: a burst of reads joins the in-flight
 * round and the whole FIFO is served (and charged ONE barrier entry)
 * at confirm — reads beyond the cap take the always-correct log path. */
#define A_RI_QCAP 512
typedef struct RQEnt {
    u32 client_id; u64 req_id; u64 k;
    AClientCb cb; void* ctx;
} RQEnt;

typedef struct GState {
    ARaft raft;
    AWal* log;
    AFile meta_file;          /* blocks: 0/1 meta slots, then the snapshot
                               * regions (see SNAP_REGION_STRIDE) */
    u64  meta_gen;
    u32  snap_region;         /* B12: the region the CURRENT durable
                               * snapshot occupies; the next build writes
                               * the OTHER region — a torn/tear-committed
                               * new write can never destroy the last
                               * known-good snapshot (same-region
                               * overwrite made every mid-write crash a
                               * full group reset: 8 UNUSABLE resets in
                               * one seed-1 90 v-s run fed the all-resync
                               * amnesia collapse) */
    u64  snap_idx, snap_term;
    u8*  snap_data; u32 snap_len;
    int  snap_ready;
    u64  rx_idx, rx_term, rx_off;    /* follower snapshot rx */
    u32  rx_walk; u32 rx_rows;       /* v1 snapshot: incremental row walk
                                      * (O(n) completeness across chunks) */
    u8*  rx_buf; u32 rx_len, rx_cap;
    char metapath[256], logdir[128];
    void* user;
    /* A1 (alpha wave-1): the group's read-batch queue. CL_OP_GETs that
     * joined an in-flight ReadIndex confirm round wait here; the pump
     * serves the whole FIFO from applied state the moment the round
     * confirms, then closes it — one barrier entry per BATCH. */
    RQEnt rq[A_RI_QCAP];
    u32  rq_n;
} GState;

/* alpha wave-2 (the test_sim_vals VA regression, found by the bisect
 * the orchestrator ran): the dedup slot used to embed a FULL ARMsg per
 * entry — 8192 slots x sizeof(ARMsg) per node. At the wave-2 pack-16
 * frame (ents[16]) that is 230MB PER NODE x 5 nodes, and the p2
 * battery (five nodes + the blob shadow + the harness) runs under the
 * battery's 2GB VA cap: the process hit the ceiling, the WAL's
 * allocations started failing as A_ERR_IO, the raft fail-stop law
 * poisoned the cluster (the [persistpoison] storm), and the workload
 * recorded the cascade as 25 step-invariant breaks. The reply the
 * table actually stores is the PM_CLIENT_RSP shape — proto.c's encode
 * arm reads exactly six fields plus the type. Store those. */
typedef struct DedupRsp {
    u8  type, op;
    u32 client_id, granted;
    u64 req_id, k, v;
} DedupRsp;
typedef struct DedupEnt { u32 client_id; u64 req_id; DedupRsp rsp; int valid; } DedupEnt;
#define DEDUP_SLOTS 8192
typedef struct Pending {
    int used;
    u32 client_id; u64 req_id; u64 index; u32 group; u64 term;
    AClientCb cb; void* ctx;
    u8 op; u64 k, v; u16 qlen; char qtext[128];
} Pending;
#define PENDING_SLOTS 1024

struct ANode {
    AEnv* env;
    AClusterCfg cfg;
    char dir[240];
    ADb* db;
    u32 next_pending;
    ATransport* xport;
    GState groups[A_MAX_GROUPS];
    ATimers* timers;
    DedupEnt dedup[DEDUP_SLOTS];
    Pending pending[PENDING_SLOTS];
    AJit* jit;
    u64 corruptions;
    u8  poisoned;        /* local state diverged from the log: fail-stop */
    AApplyObs obs_fn; void* obs_ctx;
    /* A1 read-path introspection + the resolved batch cap */
    u64 rd_served, rd_fallback;
    u32 ri_cap;
};

/* open-node registry (B12 retention support, defined near the
 * introspection section): a_node_open adds, a_node_close removes */
static void a_node_registry_add(ANode* n);
static void a_node_registry_del(ANode* n);

/* ---------------- persistent formats ---------------- */
typedef struct RaftMeta {
    u32 magic, crc;
    u64 gen, term;
    u32 voted_for;
    u64 commit_hint, snap_idx, snap_term;
    u32 cfg_a_n, cfg_b_n, joint;
    u32 cfg_a[A_MAX_NODES], cfg_b[A_MAX_NODES];
    u32 resync;      /* durable await-reinstatement marker: the group's
                      * committed state was wiped for divergence; the node
                      * must not vote, campaign, or serve until a leader
                      * snapshot reinstalls the data — ACROSS RESTARTS.
                      * Without it, a crash between the wipe and the
                      * reinstatement reopens a blank voter (an amnesiac
                      * kingmaker that elects stale-log candidates over
                      * committed data — seed 42's term-28 fork). */
} RaftMeta;
#define RAFT_META_MAGIC A_MAGIC('A','R','M','T')

typedef struct SnapHdr {
    u32 magic, crc;
    u64 idx, term;
    u32 len;
    u32 dcrc;      /* crc32c over the payload pages */
} SnapHdr;
#define SNAP_MAGIC A_MAGIC('A','S','N','P')

/* B12 snapshot regions (v2.1.2): the meta file's snapshot storage is
 * two alternating regions; a build writes the region the current durable
 * snapshot does NOT occupy, so a crash (or a tear-commit) mid-write
 * leaves the last known-good region byte-identical. The header page
 * (region base) names (idx, term, len, crcs); the loader reads both
 * headers and picks the best valid one — the meta-matching region, or
 * the newest CRC-valid one when the meta is older (the compaction
 * crash window: file written, meta not yet persisted — the ADOPT
 * case). A region stride covers the reload cap (16 MiB / 4 KiB). */
#define SNAP_REGION_STRIDE 4096u
#define SNAP_REGION_BASE(r) (2ull + (u64)(r) * SNAP_REGION_STRIDE)

/* ---------------- entry codec (raw WAL records) ----------------
 * The durable form of one raft entry — NOT the wire form: proto.c's
 * a_rmsg_* carries frames between nodes, ent_* carries the local log.
 * Same field order both ways; the mirrors of the decoder's bounds live
 * in the encode cap checks and in proto.c/apply_config_entry. */

/* Encode one entry into buf. Returns the byte count, or 0 when the
 * record cannot fit the page cap or vlen exceeds A_MAX_VLEN — callers
 * treat 0 as a loud refusal (persist path fails the append). */
static u32 ent_encode(const ARaftEnt* e, u8* buf, u32 cap){
    u32 need = 26 + (u32)e->n_ops*29 + (u32)e->cfg_n*4 + 4 + e->vlen;   /* op = 1+8+8+4+8 bytes */
    if (need > cap || e->vlen > A_MAX_VLEN) return 0;
    u8* p = buf;
    a_put_le64(p, e->term); p+=8;
    a_put_le64(p, e->index); p+=8;
    *p++ = e->type; *p++ = e->n_ops;
    a_put_le32(p, e->cfg_n); p+=4;
    a_put_le32(p, e->cfg_old_n); p+=4;
    for (u8 i=0;i<e->n_ops;i++){
        *p++ = e->ops[i].op;
        a_put_le64(p, e->ops[i].k); p+=8;
        a_put_le64(p, e->ops[i].v); p+=8;
        a_put_le32(p, e->ops[i].client); p+=4;
        a_put_le64(p, e->ops[i].req); p+=8;
    }
    for (u32 i=0;i<e->cfg_n;i++){ a_put_le32(p, e->cfg[i]); p+=4; }
    a_put_le32(p, e->vlen); p+=4;
    if (e->vlen){ memcpy(p, e->vdata, e->vlen); p += e->vlen; }
    return (u32)(p - buf);
}
/* Decode one raw WAL record. Pre-v2.1 records (no value tail) decode
 * with vlen 0 — replay reads the log's own history across the wave. */
static int ent_decode(const u8* buf, u32 len, ARaftEnt* e){
    memset(e, 0, sizeof *e);
    if (len < 26) return A_ERR_CORRUPT;
    const u8* p = buf;
    e->term = a_get_le64(p); p+=8;
    e->index = a_get_le64(p); p+=8;
    e->type = *p++;
    e->n_ops = *p++;
    e->cfg_n = a_get_le32(p); p+=4;
    e->cfg_old_n = a_get_le32(p); p+=4;
    /* v2.1.2 (bug-hunt engine-02 mirror): the WAL replay path admits
     * the same crafted cfg_old_n the wire decoder now refuses */
    if (e->cfg_old_n > A_MAX_NODES || e->cfg_n < e->cfg_old_n ||
        e->cfg_n - e->cfg_old_n > A_MAX_NODES || e->cfg_n > 2*A_MAX_NODES)
        return A_ERR_CORRUPT;
    if (e->n_ops > A_MAX_OPS || e->cfg_n > 2*A_MAX_NODES) return A_ERR_CORRUPT;
    u32 head = 26 + (u32)e->n_ops*29 + (u32)e->cfg_n*4;
    if (head > len) return A_ERR_CORRUPT;
    for (u8 i=0;i<e->n_ops;i++){
        e->ops[i].op = *p++;
        e->ops[i].k = a_get_le64(p); p+=8;
        e->ops[i].v = a_get_le64(p); p+=8;
        e->ops[i].client = a_get_le32(p); p+=4;
        e->ops[i].req = a_get_le64(p); p+=8;
    }
    for (u32 i=0;i<e->cfg_n;i++){ e->cfg[i] = a_get_le32(p); p+=4; }
    u32 rem = len - head;
    if (rem == 0) return A_OK;              /* pre-v2.1 record: no value */
    if (rem < 4) return A_ERR_CORRUPT;
    e->vlen = a_get_le32(p); p+=4;
    if (e->vlen > A_MAX_VLEN || (u64)4 + e->vlen != rem) return A_ERR_CORRUPT;
    if (e->vlen) memcpy(e->vdata, p, e->vlen);
    return A_OK;
}

/* ---------------- range rows (snapshot serialization) ----------------
 * v2.1 format (fmt 1) carries variable-width values alongside inline u64s;
 * pre-v2.1 files/messages are fmt 0 (16-byte rows) and stay readable:
 *   header: [u32 nrows][u32 fmt]   (fmt 0: [u32 npairs], rows at +4)
 *   fmt 1 row: [u64 k][u8 tag] tag==0: [u64 v]        (inline)
 *                          tag==1: [u32 vlen][vlen bytes]  (variable)
 * Row CONTENT is preserved regardless of the storage class the tree chose:
 * the collector probes get_v and writes 8-byte answers as inline rows. */
typedef struct RowBuf { u8* p; u32 len, cap; int oom; } RowBuf;
static void rowbuf_grow(RowBuf* b, u32 need){
    if (b->len + need <= b->cap) return;
    /* v2.1.2 (bug-hunt engine-20): the doubling loop ran in u32 — a
     * requirement past 2^31 wrapped nc to 0 and spun forever (0 < need,
     * 0*2 == 0), wedging the snapshot builder/collector thread before
     * any realloc could fail; b->len + need wrapped the same way. u64
     * arithmetic, and a requirement that cannot fit a u32-sized buffer
     * fails loudly into the caller's oom path instead of hanging. */
    u64 want = (u64)b->len + need;
    u64 nc = b->cap ? (u64)b->cap*2 : 256;
    while (nc < want) nc *= 2;
    if (nc > 0xFFFFFFFFull){ b->oom = 1; return; }
    u8* np = (u8*)realloc(b->p, (size_t)nc);
    if (!np){ b->oom = 1; return; }
    b->p = np; b->cap = (u32)nc;
}

typedef struct SnapWalk { RowBuf b; ATree* t; const ASnap* snap; u32 nrows; int toobig; } SnapWalk;
static int snap_collect_cb(void* ctx, u64 k, u64 v){
    SnapWalk* w = (SnapWalk*)ctx;
    if (v & (1ull<<63)){
        /* bit-63 cell: a vpage reference, or an inline u64 that happens
         * to use the high bit (1B's caveat). Resolve through get_v, but
         * only when the cell's block field names an ALLOCATED pool
         * block: a_vpage_get PINS the decoded block, and pinning past
         * the file edge GROWS the file — probing a random bit-63 inline
         * value would balloon the pool toward the 2^40 block ceiling and
         * wedge every later GC sweep. In-range garbage pins a real
         * block, fails the vpage magic, and falls back to inline. */
        u64 blk = v & 0xFFFFFFFFFFull;   /* AV_BLKMASK: btree.h layout */
        if (blk < a_pool_alloc_top(w->t->pool)){
            u8 vbuf[A_MAX_VLEN]; u32 vlen = 0;
            int rc = a_tree_get_v(w->t, w->snap, k, vbuf, sizeof vbuf, &vlen);
            if (rc==A_ERR_TOOBIG && vlen > A_MAX_VLEN){
                /* genuine value too wide for a snapshot row: refuse the build
                 * (installing a ref-as-inline row would corrupt on reinstall) */
                w->toobig = 1;
                return 1;
            }
            if (rc==A_OK && vlen && vlen != 8 && vlen <= A_MAX_VLEN){
                rowbuf_grow(&w->b, 8+1+4+vlen);
                if (w->b.oom) return 1;
                a_put_le64(w->b.p + w->b.len, k); w->b.len += 8;
                w->b.p[w->b.len++] = 1;
                a_put_le32(w->b.p + w->b.len, vlen); w->b.len += 4;
                memcpy(w->b.p + w->b.len, vbuf, vlen); w->b.len += vlen;
                w->nrows++;
                return 0;
            }
        }
    }
    rowbuf_grow(&w->b, 17);
    if (w->b.oom) return 1;
    a_put_le64(w->b.p + w->b.len, k); w->b.len += 8;
    w->b.p[w->b.len++] = 0;
    a_put_le64(w->b.p + w->b.len, v); w->b.len += 8;
    w->nrows++;
    return 0;
}

/* walk fmt-1 rows starting at *off (== 8: after the header).
 * rc 1: row out (advance *off) | rc 0: clean end-of-rows at exactly *off
 * rc -1: truncated mid-row (more bytes coming) | rc -2: corrupt */
static int snap_row_next(const u8* buf, u32 len, u32* off,
                         u64* k, u64* v, const u8** vb, u32* vlen){
    u32 o = *off;
    if (len == o) return 0;               /* clean row boundary */
    if (len - o < 9) return -1;           /* torn row head */
    *k = a_get_le64(buf + o); o += 8;
    u8 tag = buf[o++];
    if (tag == 0){
        if (len - o < 8) return -1;
        *v = a_get_le64(buf + o); o += 8;
        *vb = NULL; *vlen = 0;
    } else if (tag == 1){
        if (len - o < 4) return -1;
        u32 n = a_get_le32(buf + o); o += 4;
        if (n > A_MAX_VLEN) return -2;
        if (len - o < n) return -1;
        *vb = buf + o; o += n;
        *vlen = n; *v = 0;
    } else return -2;
    *off = o;
    return 1;
}

/* ---------------- snapshot install into db (replace range) ---------------- */
/* The range law: group gi owns [gi*w, (gi+1)*w); the LAST group's range
 * runs to A_U64_MAX (the +1 width arithmetic cannot tile the space
 * exactly). Every range-scoped db operation derives its bounds here. */
static void group_range(ANode* n, u32 gi, u64* lo, u64* hi){
    u64 w = A_U64_MAX / n->cfg.n_groups + 1;
    *lo = (u64)gi * w;
    *hi = (gi+1 < n->cfg.n_groups) ? ((u64)(gi+1)*w - 1) : A_U64_MAX;
}
static int range_delete_cb(void* ctx, u64 k, u64 v){
    RowBuf* b = (RowBuf*)ctx;
    rowbuf_grow(b, 8);
    if (b->oom) return 1;
    a_put_le64(b->p + b->len, k); b->len += 8;   /* collect keys to delete */
    (void)v;
    return 0;
}

/* install a serialized group-range snapshot (v2.1 fmt 1 with variable-width
 * rows, or legacy fmt 0 = 16-byte inline pairs): wipe the range, reinsert
 * every row. Variable rows go through a_tree_insert_v under the MVCC
 * version the NEXT a_db_apply will allocate (single-threaded apply makes
 * the prediction exact; the value snapshot and the following inline row
 * then chain at the same version — one COW lineage). */
static int install_snap_state(ANode* n, GState* g, u64 tag,
                              const u8* buf, u32 len){
    u64 lo, hi;
    group_range(n, (u32)(g - n->groups), &lo, &hi);
    /* 1. delete existing keys in range */
    RowBuf del = {0};
    if (a_db_scan(n->db, lo, hi, 0, range_delete_cb, &del)!=A_OK){
        /* partial wipe leaves stale keys under the incoming state */
        free(del.p);
        n->poisoned = 1;
        n->corruptions++;
        return A_ERR_IO;
    }
    /* v2.1.2 (bug-hunt engine-20): the collector's OOM used to fall out
     * of the scan loop cleanly and the `!del.oom` guard below skipped
     * the ENTIRE delete phase while step 2 still reinserted — a silent
     * partial install (stale keys survive beside the incoming state)
     * that failed none of the fail-stop checks around it. An
     * un-wipeable range refuses the install, exactly like the scan
     * failure above it. */
    if (del.oom){
        free(del.p);
        n->poisoned = 1;
        n->corruptions++;
        return A_ERR_IO;
    }
    for (u32 i=0;i<del.len/8;i++){
        AWalOp op = { .op = AWAL_DEL, .k = a_get_le64(del.p + i*8) };
        if (a_db_apply(n->db, tag, 1, &op)!=A_OK){ free(del.p); n->poisoned=1; n->corruptions++; return A_ERR_IO; }
    }
    free(del.p);
    /* 2. reinsert rows */
    if (len == 0) return A_OK;           /* pure range wipe */
    if (len >= 8 && a_get_le32(buf + 4) == 1){
        /* fmt 1 */
        u32 nrows = a_get_le32(buf);
        u32 off = 8, walked = 0;
        for (;;){
            u64 k, v; const u8* vb; u32 vlen;
            int rc = snap_row_next(buf, len, &off, &k, &v, &vb, &vlen);
            if (rc == 0) break;
            if (rc != 1){ n->poisoned = 1; n->corruptions++; return A_ERR_IO; }
            if (vb){
                u64 ver = a_debug_ver_seq(n->db) + 1;
                if (a_tree_insert_v(a_db_tree(n->db), ver, k, vb, vlen)!=A_OK){
                    n->poisoned = 1; n->corruptions++; return A_ERR_IO;
                }
            } else {
                AWalOp op = { .op = AWAL_PUT };
                op.k = k; op.v = v;
                if (a_db_apply(n->db, tag, 1, &op)!=A_OK){ n->poisoned=1; n->corruptions++; return A_ERR_IO; }
            }
            walked++;
        }
        if (walked != nrows){ n->poisoned = 1; n->corruptions++; return A_ERR_IO; }
    } else {
        /* legacy fmt 0: [u32 npairs][16-byte rows] */
        if (len < 4) return A_ERR_IO;
        u32 npairs = a_get_le32(buf);
        if ((u64)npairs*16 + 4 > len) return A_ERR_IO;
        for (u32 i=0;i<npairs;i++){
            AWalOp op = { .op = AWAL_PUT };
            op.k = a_get_le64(buf + 4 + (size_t)i*16);
            op.v = a_get_le64(buf + 4 + (size_t)i*16 + 8);
            if (a_db_apply(n->db, tag, 1, &op)!=A_OK){ n->poisoned=1; n->corruptions++; return A_ERR_IO; }
        }
    }
    return A_OK;
}

/* ---------------- forward decls ---------------- */
static int apply_ent(ANode* n, GState* g, const ARaftEnt* e);
static ARMsg* dedup_lookup(ANode* n, u32 client_id, u64 req_id, ARMsg* out);

/* ---------------- raft IO implementation ---------------- */
/* Persist the raft meta into the NEXT gen slot (gen&1): two alternating
 * 4 KiB slots in the meta file, flush after write, CRC over the record.
 * A torn slot loses to its sibling on open — the same two-copy law the
 * snapshot regions use, at the metadata scale. */
static int io_persist_meta(void* ctx, u64 term, u32 voted_for, u64 commit_hint,
                           const ARaftCfgSet* cfg, u64 snap_idx, u64 snap_term){
    GState* g = (GState*)ctx;
    AEnv* env = g->raft.env;
    RaftMeta m; memset(&m, 0, sizeof m);
    m.magic = RAFT_META_MAGIC;
    m.gen = g->meta_gen + 1;
    m.term = term; m.voted_for = voted_for; m.commit_hint = commit_hint;
    m.snap_idx = snap_idx; m.snap_term = snap_term;
    m.joint = cfg->joint ? 1u : 0u;
    m.cfg_a_n = cfg->a.n; m.cfg_b_n = cfg->b.n;
    for (u32 i=0;i<cfg->a.n && i<A_MAX_NODES;i++) m.cfg_a[i] = cfg->a.ids[i];
    for (u32 i=0;i<cfg->b.n && i<A_MAX_NODES;i++) m.cfg_b[i] = cfg->b.ids[i];
    m.resync = g->raft.resync_needed ? 1u : 0u;
    m.crc = a_crc32c(&m, sizeof m);
    u8* buf = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!buf) return A_ERR_NOMEM;
    memset(buf, 0, A_PAGE_SIZE);
    memcpy(buf, &m, sizeof m);
    u32 slot = (u32)(m.gen & 1);
    int rc = env->file_write(env, &g->meta_file, slot, buf);
    if (rc==A_OK) rc = env->file_flush(env, &g->meta_file);
    free(buf);
    if (rc==A_OK) g->meta_gen = m.gen;
    return rc;
}

static int io_persist_entries(void* ctx, const ARaftEnt* ents, u32 n){
    GState* g = (GState*)ctx;
    for (u32 i=0;i<n;i++){
        u8 buf[A_PAGE_SIZE];
        u32 len = ent_encode(&ents[i], buf, sizeof buf);
        if (!len) return A_ERR_TOOBIG;
        if (a_wal_append_raw(g->log, ents[i].index, buf, len)!=A_OK) return A_ERR_IO;
    }
    if (a_wal_flush(g->log)!=A_OK) return A_ERR_IO;
    return A_OK;
}

static int io_persist_staged(void* ctx, const ARaftEnt* ents, u32 n){
    /* alpha (group-persist): the leader's staged append — same records,
     * no barrier. One io_persist_commit flush covers the whole burst
     * before commit may pass it (raft.c gates on durable_upto). */
    GState* g = (GState*)ctx;
    for (u32 i=0;i<n;i++){
        u8 buf[A_PAGE_SIZE];
        u32 len = ent_encode(&ents[i], buf, sizeof buf);
        if (!len) return A_ERR_TOOBIG;
        if (a_wal_append_raw(g->log, ents[i].index, buf, len)!=A_OK) return A_ERR_IO;
    }
    return A_OK;
}

static int io_persist_commit(void* ctx){
    GState* g = (GState*)ctx;
    return a_wal_flush(g->log);
}

#include "probe.h"

static int io_log_reset(void* ctx){
    GState* g = (GState*)ctx;
    return a_wal_rotate(g->log);
}

static void io_poison(void* ctx, u32 group){
    GState* g = (GState*)ctx;
    ANode* n = (ANode*)g->user;
    (void)group;
    n->poisoned = 1;
    n->corruptions++;
    /* The applied prefix diverged from the cluster (phantom snapshot or
     * phantom commit). Drop the snapshot claim DURABLY so the next open
     * takes the mismatch -> blank-reset -> resync path instead of
     * re-installing the same phantom state. */
    g->raft.snap_idx = 0; g->raft.snap_term = 0;
    g->raft.resync_needed = 1;
    a_raft_persist_meta(&g->raft);
}

static int io_apply(void* ctx, const ARaftEnt* e){
    GState* g = (GState*)ctx;
    return apply_ent((ANode*)g->user, g, e);
}

/* durably store a snapshot as the group's snapshot file (alternating
 * meta-file regions — see SNAP_REGION_STRIDE) and make it the group's
 * current in-memory snapshot. Write order within the region: payload
 * pages first, header page LAST, then one flush — a tear can only ever
 * reach the region being written; the loader never treats a torn
 * region as the current one (its header either never landed or fails
 * its own CRC), so the last known-good snapshot survives every crash
 * inside this function. The raft meta that names (snap_idx, snap_term)
 * is persisted only after this — so disk file, meta, and the streamed
 * buffer can never name three different states. */
static int snapshot_store(ANode* n, GState* g, u64 idx, u64 term,
                         const u8* data, u32 len){
    /* v2.1.2 (bug-hunt engine-19): a region holds one header block plus
     * payload pages; its stride is 4096 blocks, so the largest payload
     * that FITS is (4096-1) pages. The old 16 MiB acceptance let the
     * last payload page land exactly on the sibling region's header —
     * a legal-sized build silently destroyed the last-known-good
     * snapshot B12's alternating regions exist to protect. Refuse
     * loudly (the B12 compaction failure path); the loader mirrors. */
    if (len > (SNAP_REGION_STRIDE - 1) * A_PAGE_SIZE) return A_ERR_TOOBIG;
    SnapHdr h; memset(&h, 0, sizeof h);
    h.magic = SNAP_MAGIC; h.idx = idx; h.term = term; h.len = len;
    h.dcrc = a_crc32c(data, len);
    h.crc = a_crc32c(&h, sizeof h);
    /* B12 meta-grow (v2.1.2): the meta file is opened with a 64-block
     * HINT and used to be never grown — snapshot_store wrote blocks 2+
     * and hard-failed past ~62 payload pages (6,466 [simwrite-fail]s on
     * this file in a ZERO-fault run), which permanently killed
     * compaction, walked the raft log WAL into the VA cap, and surfaced
     * the silent persist-drop wedge. Growth is the env's law everywhere
     * else (wal.c, pool.c grow on demand); the 64-block open hint stays
     * the hint, growth is the pool/env's doubling law, and the sim env
     * keeps the grown size across reopen (the real env re-derives it
     * from st_size). */
    u32 region = g->snap_region ^ 1u;
    u64 base = SNAP_REGION_BASE(region);
    u64 need = base + 1 + ((u64)len + A_PAGE_SIZE - 1)/A_PAGE_SIZE;
    while (need > g->meta_file.nblocks){
        u64 nn = g->meta_file.nblocks ? g->meta_file.nblocks*2 : 64;
        if (nn <= g->meta_file.nblocks || nn > (1ull<<40)) return A_ERR_TOOBIG;
        if (n->env->file_grow(n->env, &g->meta_file, nn)!=A_OK) return A_ERR_IO;
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[metagrow] node%u g%zu %s: nblocks -> %llu (need %llu, len=%u)\n",
                n->cfg.self_id, (size_t)(g - n->groups), g->metapath,
                (unsigned long long)nn, (unsigned long long)need, len);
    }
    u8* page = (u8*)a_env_alloc2(n->env, A_PAGE_SIZE);
    if (!page) return A_ERR_NOMEM;
    for (u64 off = 0; off < len; off += A_PAGE_SIZE){
        u32 chunk = len - off > A_PAGE_SIZE ? A_PAGE_SIZE : (u32)(len - off);
        memset(page, 0, A_PAGE_SIZE);
        memcpy(page, data + off, chunk);
        int rc = n->env->file_write(n->env, &g->meta_file, base + 1 + off/A_PAGE_SIZE, page);
        if (rc!=A_OK){ free(page); return A_ERR_IO; }
    }
    memset(page, 0, A_PAGE_SIZE);
    memcpy(page, &h, sizeof h);
    int rc = n->env->file_write(n->env, &g->meta_file, base, page);
    free(page);
    if (rc!=A_OK) return A_ERR_IO;
    rc = n->env->file_flush(n->env, &g->meta_file);
    if (rc!=A_OK) return A_ERR_IO;
    u8* mine = (u8*)malloc(len);
    if (!mine) return A_ERR_NOMEM;
    memcpy(mine, data, len);
    free(g->snap_data);
    g->snap_data = mine;
    g->snap_len = len;
    g->snap_idx = idx;
    g->snap_term = term;
    g->snap_region = region;
    g->snap_ready = 1;
    return A_OK;
}

/* io.snapshot_build (leader side): collect the group's key range into a
 * fmt-1 row image at the applied state and hand it to snapshot_store.
 * A partial scan or an over-wide value refuses — a snapshot that missed
 * keys would be installed as truth on every replica. */
static int io_snapshot_build(void* ctx, u64 idx, u64 term){
    GState* g = (GState*)ctx;
    ANode* n = (ANode*)g->user;
    u32 gi = (u32)(g - n->groups);
    u64 lo, hi;
    group_range(n, gi, &lo, &hi);

    SnapWalk w; memset(&w, 0, sizeof w);
    w.t = a_db_tree(n->db);
    w.snap = a_tree_snap_latest_mainline(w.t);
    rowbuf_grow(&w.b, 8);
    if (w.b.oom) return A_ERR_NOMEM;
    w.b.len = 8;   /* [nrows][fmt] header */
    if (a_db_scan(n->db, lo, hi, 0, snap_collect_cb, &w)!=A_OK){
        /* unreadable page mid-scan: a snapshot from a partial scan would be
         * installed as a wipe+reinsert and silently LOSE the missing keys
         * on every installer. Refuse; the compaction retries later. */
        free(w.b.p);
        n->corruptions++;
        return A_ERR_IO;
    }
    if (w.toobig){
        free(w.b.p);
        n->corruptions++;
        return A_ERR_IO;
    }
    if (w.b.oom){ free(w.b.p); return A_ERR_NOMEM; }
    a_put_le32(w.b.p, w.nrows);
    a_put_le32(w.b.p + 4, 1);
    (void)idx; (void)term; (void)lo; (void)hi; (void)gi;
    if (getenv("KWATCH")){
        u64 kw = strtoull(getenv("KWATCH"),NULL,10);
        int kwp = 0;
        u32 o = 8;
        for (;;){
            u64 k, v; const u8* vb; u32 vlen;
            int rc = snap_row_next(w.b.p, w.b.len, &o, &k, &v, &vb, &vlen);
            if (rc != 1) break;
            if (k == kw){ kwp = 1; break; }
        }
        fprintf(stderr, "[kwinsnap] node%u g%u BUILD idx=%llu rows=%u kwatch_present=%d\n",
            n->cfg.self_id, gi, (unsigned long long)idx, w.nrows, kwp);
    }

    int rc = snapshot_store(n, g, idx, term, w.b.p, w.b.len);
    free(w.b.p);
    if (rc!=A_OK) return rc;
    if (getenv("SNAPDBG"))
        fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT BUILT at idx=%llu rows=%u\n",
            (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
            (unsigned long long)idx, w.nrows);
    return A_OK;
}

/* io.snapshot_read (leader side): stream the in-memory snapshot buffer
 * in <=1 KiB chunks; *len 0 at EOF is the sender's "switch to entries". */
static int io_snapshot_read(void* ctx, u64 off, u8* buf, u32* len){
    GState* g = (GState*)ctx;
    *len = 0;
    if (!g->snap_ready || off >= g->snap_len) return A_OK;
    u32 chunk = (u32)(g->snap_len - off);
    if (chunk > 1024) chunk = 1024;
    memcpy(buf, g->snap_data + off, chunk);
    *len = chunk;
    return A_OK;
}

/* follower: accumulate snapshot chunks; A_OK only when fully assembled and
 * installed into the db (replacing the group's key range) */
static int io_snapshot_install(void* ctx, const ARMsg* m, u64* next_off){
    GState* g = (GState*)ctx;
    ANode* n = (ANode*)g->user;
    if (m->snap_off == 0 || g->rx_idx != m->snap_last_idx){
        g->rx_idx = m->snap_last_idx;
        g->rx_term = m->snap_last_term;
        g->rx_off = 0;
        g->rx_len = 0;
        g->rx_walk = 8;   /* past the [nrows][fmt] header */
        g->rx_rows = 0;
    }
    if (next_off) *next_off = g->rx_off;
    if (m->snap_off != g->rx_off) return A_ERR_IO;     /* lost chunk: leader resends
                                                        * from OUR true offset */
    /* v2.1.2 (bug-hunt engine-20): the receive buffer doubled in u32 —
     * a stream past 2 GiB wrapped nc to 0 and the assembler spun
     * forever (0 < need, 0*2 == 0), and nothing bounded how much a
     * leader could make a follower buffer. u64 math, plus the snapshot
     * region law up front: an assembled stream larger than one region
     * can never be stored (snapshot_store refuses the same bound) nor
     * loaded — reject at the first offending chunk instead of
     * buffering toward the wrap. need is function-scope so the
     * post-memcpy update below reuses the VALIDATED u64 sum (the
     * conversion sweep's law: no fresh narrowing add past a proof). */
    u64 need = (u64)g->rx_len + m->snap_len;
    if (need > (u64)(SNAP_REGION_STRIDE - 1) * A_PAGE_SIZE)
        return A_ERR_TOOBIG;
    if (need > g->rx_cap){
        u64 nc = g->rx_cap ? (u64)g->rx_cap*2 : 4096;
        while (nc < need) nc *= 2;
        u8* nb = (u8*)realloc(g->rx_buf, (size_t)nc);
        if (!nb) return A_ERR_NOMEM;
        g->rx_buf = nb; g->rx_cap = (u32)nc;
    }
    memcpy(g->rx_buf + g->rx_len, m->snap_data, m->snap_len);
    g->rx_len = (u32)need;
    g->rx_off += m->snap_len;
    if (next_off) *next_off = g->rx_off;
    if (g->rx_len < 4) return A_ERR_BUSY;
    u32 total = a_get_le32(g->rx_buf);
    /* completeness: fmt-1 buffers walk rows incrementally as chunks arrive
     * (row count AND byte tail must both close exactly); legacy buffers
     * keep the old stride arithmetic. */
    if (g->rx_len >= 8 && a_get_le32(g->rx_buf + 4) == 1){
        while (g->rx_rows < total){
            u64 k, v; const u8* vb; u32 vlen;
            int rc = snap_row_next(g->rx_buf, g->rx_len, &g->rx_walk,
                                   &k, &v, &vb, &vlen);
            if (rc == 0) return A_ERR_BUSY;   /* row boundary mid-assembly:
                                               * counted rows still short of
                                               * total — more chunks coming */
            if (rc == -2){ n->corruptions++; return A_ERR_IO; } /* junk row */
            if (rc == -1) return A_ERR_BUSY;                     /* more coming */
            g->rx_rows++;
        }
        if (g->rx_walk != g->rx_len) return A_ERR_BUSY;  /* last row's tail is
                                                          * still in flight */
    } else if ((u64)total*16 + 4 > g->rx_len) return A_ERR_BUSY;   /* more chunks coming */
    /* complete: install */
    if (getenv("SNAPDBG"))
        fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT INSTALL idx=%llu rows=%u\n",
            (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
            (unsigned long long)m->snap_last_idx, total);
    /* durably store the received snapshot FIRST: the raft meta naming this
     * (snap_idx, snap_term) is persisted only after we return A_OK, and the
     * restart path requires file == meta. Installers that skipped this
     * rolled back to their own stale snapshot file on restart. */
    if (snapshot_store(n, g, m->snap_last_idx, m->snap_last_term,
                       g->rx_buf, g->rx_len)!=A_OK)
        return A_ERR_IO;
    int irc = install_snap_state(n, g, ((u64)(g - n->groups) << 56) | m->snap_last_idx,
                                 g->rx_buf, g->rx_len);
    if (irc == A_OK){
        /* the log we proposed against is GONE: pending entries of this group
         * can never apply. Leaked slots filled the 1024-entry table and the
         * node silently dropped every future client request (total client
         * freeze minutes into a chaos run). */
        for (u32 i=0;i<PENDING_SLOTS;i++){
            Pending* p = &n->pending[i];
            if (p->used && p->group == (u32)(g - n->groups)) memset(p, 0, sizeof *p);
        }
    }
    return irc;
}

static int io_send(void* ctx, u32 to, ARMsg* m){
    GState* g = (GState*)ctx;
    ANode* n = (ANode*)g->user;
    m->group = g->raft.cfg.group;   /* every raft message is group-addressed:
                                     * vote reqs from g1 routed into g0 rafts
                                     * otherwise, so g1 could never elect */
    u8 buf[A_HDR + A_MAX_PAYLOAD];
    u32 len = a_rmsg_encode(buf + A_HDR, A_MAX_PAYLOAD, m);
    if (!len) return A_ERR_TOOBIG;
    int rc = a_transport_send(n->xport, to, m->group, m->type, buf + A_HDR, len);
    if (rc != A_OK && a_debug)
        fprintf(stderr, "[sendfail] node%u to=%u g%u mtype=%u rc=%d\n",
            n->cfg.self_id, to, m->group, m->type, rc);
    return rc;
}

/* ---------------- apply ---------------- */
/* the (group, index) apply tag: the db's MVCC version dimension — one
 * tag per applied entry keeps replay, snapshot re-install, and the
 * live apply in one idempotent namespace */
static u64 group_tag(u32 group, u64 index){ return ((u64)group << 56) | index; }

/* find the pending slot for an applying entry — (index, term) is the
 * identity: a leadership race can propose the same index twice in
 * different terms, and only the committed one's slot answers */
static Pending* pending_find(ANode* n, u32 group, u64 index, u64 term){
    for (u32 i=0;i<PENDING_SLOTS;i++){
        Pending* p = &n->pending[i];
        if (p->used && p->index==index && p->group==group && p->term==term) return p;
    }
    return NULL;
}
/* round-robin free-slot scan: the table has no collision handling —
 * a full table refuses BUSY (the engine-51 law keeps slots draining) */
static Pending* pending_slot(ANode* n){
    for (u32 i=0;i<PENDING_SLOTS;i++){
        u32 idx = (n->next_pending + i) % PENDING_SLOTS;
        if (!n->pending[idx].used){ n->next_pending = (idx+1)%PENDING_SLOTS; return &n->pending[idx]; }
    }
    return NULL;
}

static void send_client_rsp(ANode* n, u32 client_id, const ARMsg* rsp){
    u8 buf[A_HDR + A_MAX_PAYLOAD];
    u32 len = a_rmsg_encode(buf + A_HDR, A_MAX_PAYLOAD, rsp);
    if (!len) return;
    a_transport_send(n->xport, client_id, 0, PM_CLIENT_RSP, buf + A_HDR, len);
}

/* Record the reply in the dedup table, then answer the client through
 * the callback (local submitter) or the transport (network client). The
 * slot frees here — the pending lifecycle ends exactly once per entry. */
static void reply_pending(ANode* n, Pending* p, const ARMsg* rsp){
    u32 slot = (u32)((p->client_id * 0x9E3779B1u) ^ (u32)((p->req_id*0x85EBCA77ull)>>32)) % DEDUP_SLOTS;
    DedupEnt* d = &n->dedup[slot];
    d->client_id = p->client_id; d->req_id = p->req_id;
    {   /* the reply core (see DedupRsp): the six fields + type the
         * PM_CLIENT_RSP encode arm reads — the old full-ARMsg memcpy
         * also copied the 28KB frame's dead append array per reply */
        d->rsp.type = rsp->type; d->rsp.op = rsp->op;
        d->rsp.client_id = rsp->client_id; d->rsp.granted = rsp->granted;
        d->rsp.req_id = rsp->req_id; d->rsp.k = rsp->k; d->rsp.v = rsp->v;
    }
    d->valid = 1;
    if (p->cb) p->cb(p->ctx, rsp);
    else send_client_rsp(n, p->client_id, rsp);
    memset(p, 0, sizeof *p);
}

/* ---- scan execution (interpreter over rows; JIT when available per leaf) ---- */
typedef struct ScanCtx {
    AQuery q;
    AJit* jit;
    AJitFn fn;
    int have_jit;
    u64 nmatch;
    u64 agg[8];
    u64* star_k, *star_v;
    u64 star_cap;
} ScanCtx;

static int scan_leaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    ScanCtx* sc = (ScanCtx*)ctx;
    u64* keys = an_keys(leaf);
    u64* vals = an_vals(leaf);
    u32 n = to - from;
    AQOut o; a_qout_init(&o);
    u64 cap_before = sc->star_cap;
    o.star_k = sc->star_k; o.star_v = sc->star_v; o.star_cap = sc->star_cap;
    if (sc->have_jit){
        a_jit_call(&sc->fn, keys+from, vals+from, n, &o);
    } else {
        /* interpreter with row_fn=NULL captures aggs only */
        a_interp_run(&sc->q, keys+from, vals+from, n, &o, NULL, NULL);
    }
    /* merge aggs (MIN/MAX fold, SUM/COUNT/AVG add) */
    for (u8 a=0;a<sc->q.aggs_n;a++){
        u64 s = o.agg[a];
        switch (sc->q.aggs[a].kind){
            case AGG_MIN: if (o.nmatch) sc->agg[a] = (sc->nmatch==0 || s < sc->agg[a]) ? s : sc->agg[a]; break;
            case AGG_MAX: if (o.nmatch) sc->agg[a] = (sc->nmatch==0 || s > sc->agg[a]) ? s : sc->agg[a]; break;
            default: sc->agg[a] += s; break;
        }
    }
    sc->nmatch += o.nmatch;
    /* star capture: the JIT kernel stores at most star_cap rows; advance the
     * pointers by what could actually have been stored, NOT the full match
     * count (queries without LIMIT can match far more rows than the buffer) */
    if (o.star_k){
        u64 stored = sc->have_jit ? (o.nmatch < cap_before ? o.nmatch : cap_before) : 0;
        sc->star_k += stored; sc->star_v += stored;
        sc->star_cap = cap_before > stored ? cap_before - stored : 0;
    }
    /* alpha-query-07 (the query wave's relay): AQuery.limit is now a
     * load-bearing row cap (qlang.h: 0 = uncapped hand-built queries,
     * A_U64_MAX = parsed no-LIMIT) — the interpreter honors it within a
     * leaf and the JIT refuses capped queries outright, so this walk's
     * kernel is the interpreter whenever a cap is in force. The LEAF
     * WALK must stop too: without this, a capped cluster scan still
     * pinned and filtered every leaf in the range (the tree_scan
     * contract: a nonzero callback return ends the walk, A_OK). */
    if (sc->q.limit && sc->nmatch >= sc->q.limit) return 1;
    return 0;
}

/* THE apply callback (raft's io.apply): one committed entry against the
 * db. Idempotence is the load-bearing law below — the session-row
 * duplicate test must read the same data on every replica, so it reads
 * the replicated log prefix, not local memory. A GET/SCAN answers from
 * the applied state here; the reply rides the pending found by
 * (index, term). Refusal poisons the node (a replica that cannot
 * apply is dead). */
/* ============ 0.0.2 A5: THE CLIENT-DEDUP DURABILITY CONTRACT ============
 * THE LOAD-BEARING SEAM under the error changelist's probe fix (Δ1,
 * commit_unknown): a client that lost its ack and re-issues must land
 * exactly once — the probe ("is my tx in? re-issue if absent") is only
 * safe if the re-issue can never double-apply, INCLUDING across the
 * leader failover that lost the ack in the first place.
 *
 * THE THREE TIERS (and the window each covers):
 *
 *   1. THE REPLY TABLE (n->dedup, in-memory, leader-local): replays the
 *      recorded RESPONSE for an exact (client_id, req_id) hit without
 *      re-proposing — an availability nicety; it dies with the leader
 *      and that is FINE, because:
 *   2. THE SESSION ROWS (replicated, durable): every applied client op
 *      writes its req_id into the client's row in the group's reserved
 *      band (apply_ent below); the ZOMBIE CHECK re-reads that row from
 *      the applied prefix — the same data on every replica, carried by
 *      snapshots — and SKIPS any op whose req <= the row. This is the
 *      tier that survives failover: the replay proposes a fresh entry
 *      at the NEW leader (its reply table is empty), the entry
 *      commits, and the apply zombie-skips the op: the write lands
 *      exactly once, the client still gets its ack ("the entry DID
 *      commit — the client is owed its answer").
 *   3. THE ONE-IN-FLIGHT CONTRACT (the window's boundary, documented):
 *      the row holds the HIGHEST applied req per (client, group); a
 *      replay of an OLDER req than the row skips — correct for a
 *      retry (the replayed req is the client's latest, its data either
 *      already in the row's history or... precisely: correct IFF the
 *      client never has TWO concurrent outstanding reqs on one
 *      (client, group) with a retry of the older after the newer
 *      applied — the one-op-in-flight session contract every current
 *      client (sim, txn coordinator, pgwire sessions) holds. A
 *      pipelining future client needs the bounded last-N cache
 *      (Kafka's producer-entry shape); that is the documented upgrade
 *      path, not today's contract.
 *
 * WHAT DEDUP DOES NOT COVER (documented, not hidden): the read fast
 * path (A1's off-log GETs) is stateless by design — reads are
 * idempotent, a retried GET re-executes, linearizable either way;
 * fallback log-GETs ride the same session rows as writes. */
static int apply_ent(ANode* n, GState* g, const ARaftEnt* e){
    if (getenv("APPLYDBG"))
        fprintf(stderr, "[node%u g%zu] apply idx=%llu type=%u nops=%u obs=%d\n",
            n->cfg.self_id, (size_t)(g - n->groups), (unsigned long long)e->index,
            e->type, e->n_ops, n->obs_fn!=NULL);
    if (e->type != ENT_NORMAL || e->n_ops == 0) return A_OK;
    u32 gi = (u32)(g - n->groups);
    if (getenv("APTRACE") && e->type==ENT_NORMAL && e->n_ops && e->ops[0].op==AWAL_PUT)
        fprintf(stderr, "[node%u g%u] APPLY idx=%llu k=%llu v=%llu c=%u r=%llu\n",
            n->cfg.self_id, gi, (unsigned long long)e->index,
            (unsigned long long)e->ops[0].k, (unsigned long long)e->ops[0].v,
            e->ops[0].client, (unsigned long long)e->ops[0].req);
    /* idempotence via SESSION ROWS: a retried op that raced a leadership
     * change can be proposed twice; both entries commit; the second
     * application would clobber writes that were acked in between. Each
     * client owns a replicated row in the group's reserved key band holding
     * its highest applied request id. The duplicate test reads the log
     * prefix — the same data on every node, carried by snapshots like any
     * other row — so the decision cannot diverge. (Session semantics: a
     * client's request ids are strictly increasing; a retransmission reuses
     * the previous id.)
     *
     * A duplicate skips the user write but still completes the pending: the
     * entry DID commit, and the client is owed its answer. */
    int is_zombie = 0;
    u64 session_key = 0;
    if (e->ops[0].client){
        session_key = a_cluster_session_key(n->cfg.n_groups, gi,
                                            e->ops[0].client);
        if (!getenv("NOZOMBIE")){
            u64 last = 0;
            if (a_db_get(n->db, session_key, &last, 0)==A_OK && e->ops[0].req <= last){
                if (a_debug)
                    fprintf(stderr, "[zombie] node%u g%u: dup proposal client=%u req=%llu at idx=%llu dropped\n",
                        n->cfg.self_id, gi, e->ops[0].client, (unsigned long long)e->ops[0].req,
                        (unsigned long long)e->index);
                is_zombie = 1;
            }
        }
    }
    if (getenv("CHQDBG")){
        static u64 kw; static int kw_init;
        if (!kw_init){ const char* ks = getenv("KWATCH"); kw = ks ? strtoull(ks,NULL,10) : (u64)-1; kw_init = 1; }
        for (u8 i=0;i<e->n_ops;i++){
            if (e->ops[i].k==kw && e->ops[i].op!=AWAL_NOOP){
                u64 srow = 0; (void)a_db_get(n->db, session_key, &srow, 0);
                u64 tops[8]; u32 ntop = a_debug_snap_top(n->db, tops, 8);
                fprintf(stderr, "[k90ap] node%u g%u idx=%llu term=%llu op=%u v=%llu z=%d cli=%u req=%llu srow=%llu head=%#llx nsn=%u ver=%#llx top=",
                    n->cfg.self_id, gi,
                    (unsigned long long)e->index, (unsigned long long)e->term,
                    e->ops[i].op, (unsigned long long)e->ops[i].v,
                    is_zombie, e->ops[0].client,
                    (unsigned long long)e->ops[0].req, (unsigned long long)srow,
                    (unsigned long long)a_debug_head_tx(n->db),
                    a_debug_nsnaps(n->db),
                    (unsigned long long)a_debug_ver_seq(n->db));
                for (u32 ti=0; ti<ntop; ti++) fprintf(stderr, "%s%#llx", ti?" ":"", (unsigned long long)tops[ti]);
                fprintf(stderr, "\n");
            }
        }
    }
    if (!is_zombie){
        if (e->vlen){
            /* variable-width op (v2.1): ONE value -> a_tree_insert_v, plus
             * the session row under the SAME MVCC version. Single-threaded
             * apply makes the version prediction exact: insert_v publishes
             * at ver_seq+1 WITHOUT allocating it, the a_db_apply below then
             * allocates that very version for the session row — one COW
             * lineage, readers see value + watermark atomically. */
            u64 ver = a_debug_ver_seq(n->db) + 1;
            if (a_tree_insert_v(a_db_tree(n->db), ver, e->ops[0].k,
                                e->vdata, e->vlen)!=A_OK){
                n->poisoned = 1;
                n->corruptions++;
                return A_ERR_IO;
            }
            AWalOp srow; memset(&srow, 0, sizeof srow);
            u32 sn = 0;
            if (session_key){
                srow.op = AWAL_PUT;
                srow.k = session_key;
                srow.v = e->ops[0].req;
                sn = 1;
            }
            if (a_db_apply(n->db, group_tag(gi, e->index), sn, sn ? &srow : NULL)!=A_OK){
                n->poisoned = 1;
                n->corruptions++;
                return A_ERR_IO;
            }
        } else {
        /* append the session-row write to the entry's ops: one atomic apply
         * under the entry's version tag — crash/replay/snapshot reproduce it */
        /* v2.1.2 (bug-hunt engine-16): the array is sized A_MAX_OPS+1 so a
         * full 32-op entry whose first op carries a client id (the session
         * row append is what pushed xn past the array) APPLIES instead of
         * failing — the old capacity check returned TOOBIG without
         * poisoning (the only non-poisoning failure in this function)
         * while apply_committed ignored the rc and advanced last_applied:
         * committed writes silently vanished on every replica. */
        AWalOp xops[A_MAX_OPS + 1];
        u32 xn = e->n_ops;
        memcpy(xops, e->ops, xn * sizeof(AWalOp));
        if (session_key){
            memset(&xops[xn], 0, sizeof(AWalOp));
            xops[xn].op = AWAL_PUT;
            xops[xn].k = session_key;
            xops[xn].v = e->ops[0].req;
            xn++;
        }
        if (a_db_apply(n->db, group_tag(gi, e->index), xn, xops)!=A_OK){
            /* The log says COMMITTED but local state can't take it (rotten
             * page, io failure, oom). Swallowing this made the node a silent
             * liar that then SNAPSHOTTED its holes and poisoned every
             * installer. A replica that cannot apply is dead: fail-stop and
             * resync on restart. */
            n->poisoned = 1;
            n->corruptions++;
            return A_ERR_IO;
        }
        }
    }

    if (n->obs_fn){
        for (u8 i=0;i<e->n_ops;i++)
            if (e->ops[i].op != AWAL_NOOP)
                n->obs_fn(n->obs_ctx, gi, e->index, e->ops[i].op, e->ops[i].k, e->ops[i].v);
    }

    Pending* p = pending_find(n, gi, e->index, e->term);
    if (!p){
        if (getenv("APTRACE")) fprintf(stderr, "[node%u g%u] apply idx=%llu: NO PENDING (nops=%u)\n",
            n->cfg.self_id, gi, (unsigned long long)e->index, e->n_ops);
        return A_OK;
    }

    ARMsg rsp; memset(&rsp, 0, sizeof rsp);
    rsp.type = PM_CLIENT_RSP;
    rsp.client_id = p->client_id;
    rsp.req_id = p->req_id;
    rsp.op = p->op;
    rsp.k = p->k;
    switch (p->op){
        case CL_OP_PUT: case CL_OP_DEL: case CL_OP_PUT_V:
            rsp.granted = 1;
            if (p->op == CL_OP_PUT_V) rsp.v = p->v;   /* applied length */
            break;
        case CL_OP_GET: {
            u64 v=0;
            int rc = a_db_get(n->db, p->k, &v, 0);
            if (getenv("CHQDBG"))
                fprintf(stderr, "[getreply] node%u g%u k=%llu idx=%llu term=%llu cli=%u req=%llu v=%llu rc=%d commit=%llu applied=%llu snap=%llu resync=%d\n",
                    n->cfg.self_id, gi, (unsigned long long)p->k,
                    (unsigned long long)e->index, (unsigned long long)e->term,
                    p->client_id, (unsigned long long)p->req_id,
                    (unsigned long long)v, rc,
                    (unsigned long long)g->raft.commit_index,
                    (unsigned long long)g->raft.last_applied,
                    (unsigned long long)g->raft.snap_idx, g->raft.resync_needed);
            if (a_debug && rc!=A_OK){
                extern int a_tree_dbg_scan(ADb*, u64);
                int inany = a_tree_dbg_scan(n->db, p->k);
                fprintf(stderr, "[absentread] node%u g%u k=%llu idx=%llu snap=%llu commit=%llu term=%llu resync=%d inanyversion=%d\n",
                    n->cfg.self_id, p->group, (unsigned long long)p->k,
                    (unsigned long long)p->index, (unsigned long long)g->raft.snap_idx,
                    (unsigned long long)g->raft.commit_index,
                    (unsigned long long)g->raft.current_term, g->raft.resync_needed, inany);
            }
            rsp.granted = (rc==A_OK);
            rsp.v = v;
            break;
        }
        case CL_OP_SCAN: {
            char qtext[130];
            memcpy(qtext, p->qtext, p->qlen); qtext[p->qlen]=0;
            AQuery q; char err[128];
            if (a_qlang_parse(qtext, &q, err, sizeof err)==0){
                ScanCtx sc; memset(&sc, 0, sizeof sc);
                sc.q = q;
                static u64 star_k[256], star_v[256];
                if (q.star){
                    sc.star_k = star_k; sc.star_v = star_v; sc.star_cap = 256;
                }
                sc.have_jit = (a_jit_compile(n->jit, &q, AJIT_AUTO, &sc.fn)==A_OK);
                if (getenv("NOJIT")) sc.have_jit = 0;
                u64 lo, hi;
                a_query_range(&q, &lo, &hi);
                a_db_scan_leaves(n->db, lo, hi, q.has_asof ? q.asof_tx : 0, scan_leaf_cb, &sc);
                rsp.granted = 1;
                rsp.v = sc.nmatch;
                rsp.k = sc.agg[0];
                a_qlang_free(&q);
            } else {
                rsp.granted = 0;
            }
            break;
        }
    }
    reply_pending(n, p, &rsp);    return A_OK;
}


/* ---------------- A1 (alpha wave-1): the off-log read path ----------------
 * CL_OP_GET takes the ReadIndex/lease path when this node leads the key's
 * group; everything else (and every read the fast path refuses) keeps
 * the pre-A1 log serialization unchanged. Reads are stateless: the fast
 * path does not touch the dedup table (each physical GET executes; a
 * retried GET re-executes — linearizable either way), while fallback
 * reads keep the old dedup/replay semantics exactly. */

static int submit_get_via_log(ANode* n, GState* g, u32 client_id, u64 req_id,
                              u64 k, AClientCb cb, void* ctx){
    /* the pre-A1 read: one NOOP entry through the group log; the reply
     * fires at apply time (linearizable by construction). Also the
     * drain path for a queued read whose round died under it. */
    if (!a_raft_is_leader(&g->raft)){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = req_id; rsp.op = CL_OP_GET; rsp.k = k;
        rsp.client_id = client_id;
        rsp.granted = 2;                    /* NOT_LEADER */
        rsp.v = g->raft.leader_hint;        /* redirect hint */
        if (cb) cb(ctx, &rsp);
        else send_client_rsp(n, client_id, &rsp);
        return A_ERR_BUSY;
    }
    Pending* p = pending_slot(n);
    if (!p) return A_ERR_BUSY;
    p->used = 1;
    p->client_id = client_id;
    p->req_id = req_id;
    p->group = (u32)(g - n->groups);
    p->op = CL_OP_GET; p->k = k; p->v = 0;
    p->cb = cb; p->ctx = ctx;
    AWalOp noop = { .op = AWAL_NOOP, .k = 0, .v = 0 };
    p->index = a_raft_last_index(&g->raft) + 1;
    p->term = g->raft.current_term;
    int rc = a_raft_propose(&g->raft, &noop, 1);
    if (rc != A_OK){ memset(p, 0, sizeof *p); return rc; }
    return A_OK;
}

static void read_reply(ANode* n, RQEnt* q, int found, u64 v){
    ARMsg rsp; memset(&rsp, 0, sizeof rsp);
    rsp.type = PM_CLIENT_RSP;
    rsp.client_id = q->client_id; rsp.req_id = q->req_id;
    rsp.op = CL_OP_GET; rsp.k = q->k;
    rsp.granted = found ? 1 : 0;   /* granted=0: absent key (the exact
                                    * old-path shape the clients check) */
    rsp.v = found ? v : 0;
    if (q->cb) q->cb(q->ctx, &rsp);
    else send_client_rsp(n, q->client_id, &rsp);
}

/* Attempt a GET on the fast path. Returns 1 when the read was handled
 * (served inline, or queued on a confirm round); 0 when the caller must
 * run the pre-A1 log serialization. */
static int read_fast_submit(ANode* n, GState* g, u32 client_id, u64 req_id,
                            u64 k, AClientCb cb, void* ctx){
    if (getenv("A_RIDBG"))
        fprintf(stderr, "[ri] node%u READFAST enter k=%llu poisoned=%d\n",
            n->cfg.self_id, (unsigned long long)k, n->poisoned);
    if (n->poisoned){
        if (getenv("A_RIDBG"))
            fprintf(stderr, "[ri] node%u READ-FAST REFUSED: POISONED corruptions=%llu\n",
                n->cfg.self_id, (unsigned long long)n->corruptions);
        n->rd_fallback++; return 0;
    }
    int rb = a_raft_read_begin(&g->raft);
    if (rb == A_RAFT_READ_FALLBACK){ n->rd_fallback++; return 0; }
    if (rb == A_RAFT_READ_SERVE){
        u64 v = 0;
        int grc = a_db_get(n->db, k, &v, 0);
        if (getenv("A_RIDBG"))
            fprintf(stderr, "[ri] node%u g%zu serve k=%llu found=%d v=%llu (lease/single)\n",
                n->cfg.self_id, (size_t)(g - n->groups),
                (unsigned long long)k, grc==A_OK, (unsigned long long)v);
        ARMsg rsp; memset(&rsp, 0, sizeof rsp);
        rsp.type = PM_CLIENT_RSP;
        rsp.client_id = client_id; rsp.req_id = req_id;
        rsp.op = CL_OP_GET; rsp.k = k;
        rsp.granted = grc==A_OK ? 1 : 0;
        rsp.v = grc==A_OK ? v : 0;
        if (cb) cb(ctx, &rsp);
        else send_client_rsp(n, client_id, &rsp);
        n->rd_served++;
        return 1;
    }
    /* A_RAFT_READ_ROUND: join the in-flight batch (bounded — a read past
     * the cap takes the log path, which is always correct). */
    if (g->rq_n >= n->ri_cap){ n->rd_fallback++; return 0; }
    RQEnt* q = &g->rq[g->rq_n++];
    q->client_id = client_id; q->req_id = req_id; q->k = k;
    q->cb = cb; q->ctx = ctx;
    return 1;
}

/* Serve/drain every group's queued reads. Called after each raft event
 * window (node input, node tick): a confirmed round serves its whole
 * FIFO from the applied state at the confirmed index; a dead round
 * (deposed mid-flight) drains through the log path or a redirect —
 * exactly what the pre-A1 read did when its leadership was lost. */
static void pump_read_rounds(ANode* n){
    for (u32 gi = 0; gi < n->cfg.n_groups; gi++){
        GState* g = &n->groups[gi];
        if (!g->rq_n) continue;
        u64 ri;
        int rc = a_raft_read_confirm(&g->raft, &ri);
        if (rc == 1){
            for (u32 i = 0; i < g->rq_n; i++){
                u64 v = 0;
                int grc = a_db_get(n->db, g->rq[i].k, &v, 0);
                read_reply(n, &g->rq[i], grc==A_OK, v);
                n->rd_served++;
            }
            g->rq_n = 0;
            a_raft_read_close(&g->raft);
        } else if (rc == -1){
            /* the round died (term change / deposition): nobody may
             * serve these reads off-log anymore. Drain them through the
             * log path — still leader: they serialize as before; not:
             * the client gets its NOT_LEADER redirect — and CLOSE the
             * stale round so the next read opens a fresh one. */
            for (u32 i = 0; i < g->rq_n; i++){
                RQEnt q = g->rq[i];
                n->rd_fallback++;
                (void)submit_get_via_log(n, g, q.client_id, q.req_id, q.k, q.cb, q.ctx);
            }
            g->rq_n = 0;
            a_raft_read_close(&g->raft);
        }
        /* rc == 0: the round is still in flight — the next raft event
         * (an AppendRep accept, a tick) re-reaches this pump. */
    }
}

/* ---------------- client requests ---------------- */
/* The dedup lookup: one hash slot per (client, req) — a single-slot
 * cache with no collision handling (the same shape a_sync_push's
 * stride law routes around). A hit replays the recorded reply; the
 * caller never re-proposes. */
static ARMsg* dedup_lookup(ANode* n, u32 client_id, u64 req_id, ARMsg* out){
    u32 slot = (u32)((client_id * 0x9E3779B1u) ^ (u32)((req_id*0x85EBCA77ull)>>32)) % DEDUP_SLOTS;
    DedupEnt* d = &n->dedup[slot];
    if (d->valid && d->client_id==client_id && d->req_id==req_id){
        memset(out, 0, sizeof *out);
        out->type = d->rsp.type; out->op = d->rsp.op;
        out->client_id = d->rsp.client_id; out->granted = d->rsp.granted;
        out->req_id = d->rsp.req_id; out->k = d->rsp.k; out->v = d->rsp.v;
        return out;
    }
    return NULL;
}

/* ============ alpha wave-3 propagation: triggers through raft =============
 * The hook law (db.h's ADbTrigHook) is standalone-commit-scoped — raft
 * dbs never call a_db_commit, so the reactive wave brokered the cluster
 * fire path. THE DESIGN: the LEADER expands at SUBMIT time — the
 * installed engine (sql.c's, wired on the node db) fires on the
 * proposed PUT (the same pre-batch trig_read window, the same depth
 * cap, the same veto), and the engine's trig_write ops join the SAME
 * raft entry: one entry, one apply, one crash-atomic unit on every
 * replica (the 17/17 law's raft extension). Followers never run wasm —
 * the effects ride the log, so replication stays deterministic and a
 * veto can never diverge the cluster.
 *
 * VETO/TRAP (the hook's nonzero return): the submit refuses — nothing
 * proposed, the pending slot freed, the client's retry a clean
 * re-entry (the standalone veto contract, verbatim).
 *
 * BYTE-IDENTITY: a db with no installed hook (every pre-feature node)
 * expands to the single base op and proposes the EXACT pre-feature
 * shape — the entries, the batteries, the wire bytes unchanged. */
static int leader_expand_put(ANode* n, const AWalOp* base, AWalOp* batch){
    /* returns the op count (>0) or the hook's veto/trap code (<0) */
    batch[0] = *base;
    u32 n_extra = 0;
    int rc = a_db_trigger_expand(n->db, base, 1,
                                 batch + 1, A_MAX_OPS - 1, &n_extra);
    if (rc != A_OK) return rc;
    return (int)(1u + n_extra);
}

/* The network client ingress: dedup, resync gate, leader gate with the
 * redirect hint (granted=2), then the A1 fast-path attempt for GETs,
 * then one pending slot and one propose. A full pending table drops
 * silently — the client's retry is the recovery (dedup makes the
 * re-entry safe). */
static void handle_client_req(ANode* n, u32 src, const ARMsg* m){
    /* duplicate request? replay the recorded response */
    ARMsg dr; ARMsg* d = dedup_lookup(n, m->client_id, m->req_id, &dr);
    if (d){ send_client_rsp(n, src, d); return; }

    u32 gi = a_cluster_shard_of(m->k, n->cfg.n_groups);
    GState* g = &n->groups[gi];
    if (g->raft.resync_needed){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = m->req_id;
        rsp.client_id = m->client_id;
        rsp.op = m->op; rsp.k = m->k;
        rsp.granted = 2;   /* resync pending: not serving */
        send_client_rsp(n, src, &rsp);
        return;
    }
    if (!a_raft_is_leader(&g->raft)){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = m->req_id;
        rsp.client_id = m->client_id;   /* routing key: never omit this */
        rsp.op = m->op; rsp.k = m->k;
        rsp.granted = 2;   /* NOT_LEADER */
        rsp.v = g->raft.leader_hint;   /* redirect hint */
        send_client_rsp(n, src, &rsp);
        return;
    }
    /* A1: GETs attempt the off-log path first (ReadIndex round or lease);
     * on FALLBACK the pre-A1 log serialization below runs unchanged. */
    if (m->op == CL_OP_GET &&
        read_fast_submit(n, g, src, m->req_id, m->k, NULL, NULL))
        return;
    Pending* p = pending_slot(n);
    if (!p) return;
    if (getenv("APTRACE")) fprintf(stderr, "[node%u g%u] PENDING client=%u req=%llu op=%d\n",
        n->cfg.self_id, gi, src, (unsigned long long)m->req_id, m->op);
    p->used = 1;
    p->client_id = src;
    p->req_id = m->req_id;
    p->group = gi;
    p->op = m->op; p->k = m->k; p->v = m->v;
    p->qlen = m->qlen;
    memcpy(p->qtext, m->qtext, m->qlen < sizeof p->qtext ? m->qlen : sizeof p->qtext-1);
    p->cb = NULL; p->ctx = NULL;

    AWalOp op;
    memset(&op, 0, sizeof op);
    switch (m->op){
        case CL_OP_PUT: op.op = AWAL_PUT; break;
        case CL_OP_DEL: op.op = AWAL_DEL; break;
        case CL_OP_GET: op.op = AWAL_PUT; op.k = m->k; op.v = a_db_latest_tx(n->db) | (1ull<<63); break; /* placeholder */
        default: op.op = AWAL_PUT; break;
    }
    op.k = m->k;
    if (m->op==CL_OP_PUT) op.v = m->v;

    /* GET and SCAN are logged as no-op reads (they still serialize through
     * the log for linearizability); PUT/DEL carry the mutation. */
    AWalOp pop;
    memset(&pop, 0, sizeof pop);
    if (m->op==CL_OP_GET || m->op==CL_OP_SCAN) pop.op = AWAL_NOOP;
    else {
        pop = op;
        pop.client = m->client_id;
        pop.req = m->req_id;
    }
    p->index = a_raft_last_index(&g->raft) + 1;
    p->term = g->raft.current_term;
    /* alpha wave-3: the leader's trigger expansion (AFTER INSERT on
     * PUTs only — DEL proposes keep the exact pre-feature shape). The
     * expanded batch rides ONE entry; a veto/trap skips the propose
     * and frees the slot (the engine-51 law: no slot leak on a refused
     * submit) — the client sees the refusal, the retry is clean. */
    int prc;
    if (m->op == CL_OP_PUT){
        AWalOp b[A_MAX_OPS];
        int nb = leader_expand_put(n, &pop, b);
        if (nb < 0){
            memset(p, 0, sizeof *p);
            ARMsg rsp; memset(&rsp, 0, sizeof rsp);
            rsp.type = PM_CLIENT_RSP; rsp.req_id = m->req_id;
            rsp.client_id = m->client_id;
            rsp.op = m->op; rsp.k = m->k;
            rsp.granted = 0;   /* the trigger refused the write */
            send_client_rsp(n, src, &rsp);
            return;
        }
        prc = a_raft_propose(&g->raft, b, (u32)nb);
    } else {
        prc = a_raft_propose(&g->raft, &pop, 1);
    }
    if (a_debug){
        static u64 pp=0;
        if (prc!=A_OK || (++pp & 255)==0)
            fprintf(stderr, "[hcr] node%u PROPOSE(rc=%d) idx=%llu term=%llu op=%u\n",
                n->cfg.self_id, prc, (unsigned long long)p->index,
                (unsigned long long)p->term, m->op);
    }
    if (prc!=A_OK){ memset(p, 0, sizeof *p); return; }
}

/* variable-width client op over the wire (PM_CLIENT_REQ_V): same leader /
 * dedup / session-row discipline as the fixed path; the value rides the
 * single raft entry proposed here. */
static void handle_client_req_v(ANode* n, u32 src, const ARMsg* m){
    ARMsg dr; ARMsg* d = dedup_lookup(n, m->client_id, m->req_id, &dr);
    if (d){ send_client_rsp(n, src, d); return; }

    u32 gi = a_cluster_shard_of(m->k, n->cfg.n_groups);
    GState* g = &n->groups[gi];
    if (g->raft.resync_needed){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = m->req_id;
        rsp.client_id = m->client_id;
        rsp.op = m->op; rsp.k = m->k;
        rsp.granted = 2;   /* resync pending: not serving */
        send_client_rsp(n, src, &rsp);
        return;
    }
    if (!a_raft_is_leader(&g->raft)){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = m->req_id;
        rsp.client_id = m->client_id;   /* routing key: never omit this */
        rsp.op = m->op; rsp.k = m->k;
        rsp.granted = 2;   /* NOT_LEADER */
        rsp.v = g->raft.leader_hint;   /* redirect hint */
        send_client_rsp(n, src, &rsp);
        return;
    }
    if (!m->vlen || m->vlen > A_MAX_VLEN) return;   /* malformed: drop */
    Pending* p = pending_slot(n);
    if (!p) return;
    p->used = 1;
    p->client_id = m->client_id;
    p->req_id = m->req_id;
    p->group = gi;
    p->op = CL_OP_PUT_V; p->k = m->k; p->v = m->vlen;
    p->cb = NULL; p->ctx = NULL;

    AWalOp pop; memset(&pop, 0, sizeof pop);
    pop.op = AWAL_PUT;
    pop.k = m->k;
    pop.v = m->vlen;
    pop.client = m->client_id;
    pop.req = m->req_id;
    p->index = a_raft_last_index(&g->raft) + 1;
    p->term = g->raft.current_term;
    int prc = a_raft_propose_v(&g->raft, &pop, 1, m->vdata, m->vlen);
    if (prc!=A_OK){ memset(p, 0, sizeof *p); return; }
}


/* ---------------- transport ingress ---------------- */
/* Every delivered frame's terminal demux: decode, bound src (engine-03),
 * route raft messages into the addressed group's raft, client requests
 * into the service path. A bad payload drops silently — the sender's
 * transport retransmits. */
static void route_msg(void* nctx, u32 src, u32 stream, u16 mtype, const u8* payload, u32 len){
    ANode* n = (ANode*)nctx;
    ARMsg m;
    if (a_rmsg_decode(payload, len, &m)!=A_OK) return;
    switch (m.type){
        case PM_VOTE_REQ: case PM_VOTE_REP:
        case PM_PREVOTE_REQ: case PM_PREVOTE_REP:   /* 0.0.2 A1: the
            * disposable probes ride the same group-addressed raft path
            * (same engine-03 src bound, same group demux) */
        case PM_TIMEOUT_NOW:                        /* 0.0.2 A2: the
            * handoff trigger rides the same path */
        case PM_APPEND_REQ: case PM_APPEND_REP:
        case PM_SNAP_REQ: case PM_SNAP_REP:
            /* v2.1.2 (bug-hunt engine-03): src is verbatim from the
             * wire — h_vote_rep's votes[src/32] with src >= 32 ORs
             * into the adjacent log pointer in the ARaft struct. The
             * ingress bound is the real fix (one check covers every
             * handler that indexes by src). */
            if (src >= A_MAX_NODES) break;
            if (m.group < n->cfg.n_groups)
                a_raft_handle(&n->groups[m.group].raft, src, &m);
            break;
        case PM_CLIENT_REQ:
            handle_client_req(n, src, &m);
            break;
        case PM_CLIENT_REQ_V:
            handle_client_req_v(n, src, &m);
            break;
        default: break;
    }
}

void a_node_input(ANode* n, u32 src, const u8* buf, u32 len){
    a_transport_input(n->xport, src, buf, len);
    /* A1: accepts delivered above may have confirmed a read round */
    pump_read_rounds(n);
}

/* ---------------- local submit (sim clients / embedded) ---------------- */
typedef struct LocalOp {
    ANode* n;
    AClientCb cb; void* ctx;
    u32 client_id; u64 req_id;
    int done;
} LocalOp;

/* The LOCAL client path — same discipline as the network ingress
 * (dedup -> leader gate -> one slot -> one propose) so a retry through
 * either door is indistinguishable at the raft. Returns A_ERR_BUSY
 * with the redirect reply for a non-leader; engine-51's slot-leak law
 * frees the slot on every refusal. */
int a_node_client_submit(ANode* n, u32 client_id, u64 req_id, u8 op,
                         u64 k, u64 v, const char* qtext, AClientCb cb, void* ctx){
    ARMsg m; memset(&m, 0, sizeof m);
    m.type = PM_CLIENT_REQ;
    m.client_id = client_id; m.req_id = req_id; m.op = op;
    m.k = k; m.v = v;
    if (qtext){
        size_t l = strlen(qtext);
        if (l > sizeof m.qtext) l = sizeof m.qtext;
        m.qlen = (u16)l;
        memcpy(m.qtext, qtext, l);
    }
    /* route through the same ingress path as network clients */
    u32 gi = a_cluster_shard_of(k, n->cfg.n_groups);
    GState* g = &n->groups[gi];

    /* local submissions bypass the transport: run the leader path directly */
    ARMsg dr; ARMsg* d = dedup_lookup(n, client_id, req_id, &dr);
    if (getenv("A_RIDBG"))
        fprintf(stderr, "[submit] node%u op=%u leader=%d dedup=%d\n",
            n->cfg.self_id, (int)op, a_raft_is_leader(&g->raft), d != NULL);
    if (d){
        if (cb) cb(ctx, d);
        return A_OK;
    }
    if (!a_raft_is_leader(&g->raft)){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = req_id; rsp.op = op; rsp.k = k;
        rsp.client_id = client_id;
        rsp.granted = 2;
        if (cb) cb(ctx, &rsp);
        return A_ERR_BUSY;
    }
    /* A1: GETs attempt the off-log path first; the SCAN/PUT/DEL flow and
     * every fast-path FALLBACK keep the pre-A1 code below unchanged. */
    if (op == CL_OP_GET &&
        read_fast_submit(n, g, client_id, req_id, k, cb, ctx))
        return A_OK;
    Pending* p = pending_slot(n);
    if (!p) return A_ERR_BUSY;
    p->used = 1;
    p->client_id = client_id;
    p->req_id = req_id;
    p->group = gi;
    p->op = op; p->k = k; p->v = v;
    p->qlen = m.qlen;
    memcpy(p->qtext, m.qtext, m.qlen);
    p->cb = cb; p->ctx = ctx;

    /* v2.1.2 (bug-hunt engine-51): propose can fail after the leader gate
     * passed (persist fault, deposition race) — the pending slot used to
     * stay used=1 forever, and 1024 such leaks silently dropped EVERY
     * future client request (no callback, no error). Mirror the network
     * ingress path (line ~1030): free the slot before returning the rc. */
    if (op==CL_OP_GET || op==CL_OP_SCAN){
        AWalOp noop = { .op = AWAL_NOOP, .k = 0, .v = 0 };
        p->index = a_raft_last_index(&g->raft) + 1;
        p->term = g->raft.current_term;
        int rc = a_raft_propose(&g->raft, &noop, 1);
        if (rc != A_OK){ memset(p, 0, sizeof *p); return rc; }
        return A_OK;
    }
    AWalOp o; memset(&o, 0, sizeof o);
    o.op = (op==CL_OP_DEL) ? AWAL_DEL : AWAL_PUT;
    o.k = k; o.v = v;
    /* 0.0.2 A5 (the verify-first grep's find): the LOCAL path never
     * stamped the session-row identity — every locally-submitted write
     * applied with client=0/req=0, so apply_ent wrote NO session row
     * and the zombie check never covered it: local client ops had NO
     * durable dedup across failover (the network ingress and the _v
     * path both stamp it; the local path's own comment already claimed
     * the parity). The stamp makes the three tiers' contract hold on
     * every door. */
    o.client = client_id;
    o.req = req_id;
    p->index = a_raft_last_index(&g->raft) + 1;
    p->term = g->raft.current_term;
    /* alpha wave-3: the leader's trigger expansion (the raft fire path —
     * the law block at leader_expand_put). PUTs only: DEL proposes keep
     * the exact pre-feature shape. The slot frees on every refusal
     * (engine-51's law); a veto returns the hook's code to the caller
     * — nothing proposed, the retry clean. */
    int rc;
    if (op == CL_OP_PUT){
        AWalOp b[A_MAX_OPS];
        int nb = leader_expand_put(n, &o, b);
        if (nb < 0){ memset(p, 0, sizeof *p); return nb; }
        rc = a_raft_propose(&g->raft, b, (u32)nb);
    } else {
        rc = a_raft_propose(&g->raft, &o, 1);
    }
    if (rc != A_OK){ memset(p, 0, sizeof *p); return rc; }
    return A_OK;
}

int a_node_client_submit_v(ANode* n, u32 client_id, u64 req_id, u8 op,
                           u64 k, const void* v, u32 vlen,
                           AClientCb cb, void* ctx){
    if (op != CL_OP_PUT_V) return A_ERR_IO;
    if (!v || !vlen || vlen > A_MAX_VLEN) return A_ERR_TOOBIG;

    u32 gi = a_cluster_shard_of(k, n->cfg.n_groups);
    GState* g = &n->groups[gi];

    /* same ingress discipline as the fixed path: dedup, then leader check,
     * then one entry. The value rides the entry itself. */
    ARMsg dr; ARMsg* d = dedup_lookup(n, client_id, req_id, &dr);
    if (d){
        if (cb) cb(ctx, d);
        return A_OK;
    }
    if (!a_raft_is_leader(&g->raft)){
        ARMsg rsp; memset(&rsp,0,sizeof rsp);
        rsp.type = PM_CLIENT_RSP; rsp.req_id = req_id; rsp.op = op; rsp.k = k;
        rsp.client_id = client_id;
        rsp.granted = 2;
        if (cb) cb(ctx, &rsp);
        return A_ERR_BUSY;
    }
    Pending* p = pending_slot(n);
    if (!p) return A_ERR_BUSY;
    p->used = 1;
    p->client_id = client_id;
    p->req_id = req_id;
    p->group = gi;
    p->op = CL_OP_PUT_V; p->k = k; p->v = vlen;
    p->cb = cb; p->ctx = ctx;

    AWalOp o; memset(&o, 0, sizeof o);
    o.op = AWAL_PUT;
    o.k = k;
    o.v = vlen;              /* size echo for traces/observer; bytes in vdata */
    o.client = client_id;     /* session row: same dedup discipline as the
                               * network client path */
    o.req = req_id;
    p->index = a_raft_last_index(&g->raft) + 1;
    p->term = g->raft.current_term;
    /* v2.1.2 (bug-hunt engine-51): same slot-leak law as the scalar path */
    int rc = a_raft_propose_v(&g->raft, &o, 1, v, vlen);
    if (rc != A_OK){ memset(p, 0, sizeof *p); return rc; }
    return A_OK;
}

int a_node_change_member(ANode* n, u32 node_id, int add){
    int rc = A_OK;
    for (u32 gi=0; gi<n->cfg.n_groups; gi++){
        int r = a_raft_change_member(&n->groups[gi].raft, node_id, add);
        if (r!=A_OK) rc = r;
    }
    return rc;
}

int a_node_change_member_group(ANode* n, u32 group, u32 node_id, int add){
    if (group >= n->cfg.n_groups) return A_ERR_IO;
    return a_raft_change_member(&n->groups[group].raft, node_id, add);
}

/* ---- 0.0.2 item 39: the learner path at the node level --------------
 * The online add's catch-up half, per group: the LEADER registers the
 * joining node as a learner (replication without quorum rights); the
 * PROMOTE refuses until the learner is within A_LEARNER_PROMOTE_LAG of
 * the log head, then commits the single-server config entry. The sim's
 * membership churn drives exactly this pair; the daemon's admin surface
 * (alectoctl member add) gets the same semantics. */
int a_node_add_learner_group(ANode* n, u32 group, u32 node_id){
    if (group >= n->cfg.n_groups) return A_ERR_IO;
    return a_raft_add_learner(&n->groups[group].raft, node_id);
}
int a_node_promote_learner_group(ANode* n, u32 group, u32 node_id){
    if (group >= n->cfg.n_groups) return A_ERR_IO;
    return a_raft_promote_learner(&n->groups[group].raft, node_id);
}

/* 0.0.2 A2: the node-level leadership transfer (graceful drain). The
 * daemon's shutdown path and the sim's drain scenario call this at the
 * group's CURRENT leader. */
int a_node_transfer_leadership_group(ANode* n, u32 group, u32 to){
    if (group >= n->cfg.n_groups) return A_ERR_IO;
    return a_raft_transfer_leadership(&n->groups[group].raft, to);
}

void a_node_set_observer(ANode* n, void* ctx, AApplyObs fn){
    n->obs_ctx = ctx; n->obs_fn = fn;
}

/* ---------------- open / recovery / close ---------------- */
/* returns 0 = loaded ok, 1 = unusable/mismatch: the caller must reset the
 * group to blank (the db does NOT hold the state the raft's meta claims).
 *
 * B12 regions (v2.1.2): both snapshot regions are probed; among the
 * CRC-valid headers the NEWEST wins — it either matches the meta or is
 * the ADOPT case (a crash between the durable snapshot write and the
 * meta persist: the file is a CRC-validated image of an applied point,
 * so the honest recovery adopts it; wiping destroyed a healthy node
 * every time a kill hit the window — seed 1's blank-cluster collapse).
 * A newest-valid header OLDER than the meta means the meta names state
 * the file cannot back (rot / lying flush): reset the group. */
static int load_snapshot_file(ANode* n, GState* g, u64 sidx, u64 sterm){
    u8* page = (u8*)a_env_alloc2(n->env, A_PAGE_SIZE);
    if (!page) return 0;
    int have_best = 0;
    SnapHdr best; memset(&best, 0, sizeof best); u64 best_base = 0; u32 best_region = 0;
    for (u32 r = 0; r < 2; r++){
        u64 base = SNAP_REGION_BASE(r);
        if (n->env->file_read(n->env, &g->meta_file, base, page)!=A_OK)
            continue;
        SnapHdr h; memcpy(&h, page, sizeof h);
        u32 crc = h.crc; h.crc = 0;
        if (h.magic!=SNAP_MAGIC || a_crc32c(&h, sizeof h)!=crc)
            continue;                     /* torn / never-written region */
        if (!have_best || h.idx > best.idx){
            have_best = 1; best = h; best_base = base; best_region = r;
        }
    }
    if (!have_best){
        n->corruptions++;
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT NO VALID REGION\n",
                (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups));
        free(page); return 1;
    }
    if (best.idx == sidx && best.term != sterm){
        /* same index, different term: the meta and the file name two
         * different histories for one entry — the phantom-snapshot
         * signature. The db cannot be trusted at the meta's snapshot
         * point: reset the group. */
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT FILE MISMATCH file=%llu:%llu meta=%llu:%llu\n",
                (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
                (unsigned long long)best.idx, (unsigned long long)best.term,
                (unsigned long long)sidx, (unsigned long long)sterm);
        free(page);
        return 1;
    }
    if (best.idx < sidx){
        if (best.idx > 0){
            /* B12 old-region fallback (v2.1.2): the meta names a
             * snapshot the newest valid region cannot back (the
             * current region rotted) — but an OLDER region holds a
             * CRC-valid image of a provable prefix. Install it and
             * fall through: the caller sees the picked-up point from
             * g->snap_idx, opens the raft AT it (hint clamped down)
             * with NO blank reset and NO resync mark — the node
             * rejoins as a normal lagging follower whose prefix is
             * durable truth, and the leader's entries resync fills
             * the gap. The old behavior (reset to blank + a durable
             * resync mark) fed the all-resync amnesia trap: enough
             * marks and no node could campaign, lead, or reinstate
             * anyone. */
            if (getenv("SNAPDBG"))
                fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT OLD-REGION FALLBACK file=%llu:%llu meta=%llu:%llu\n",
                    (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
                    (unsigned long long)best.idx, (unsigned long long)best.term,
                    (unsigned long long)sidx, (unsigned long long)sterm);
            sidx = best.idx; sterm = best.term;
            /* fall through: payload CRC + row walk gate the install */
        } else {
            /* no region can prove anything: reset the group */
            if (getenv("SNAPDBG"))
                fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT FILE MISMATCH file=%llu:%llu meta=%llu:%llu\n",
                    (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
                    (unsigned long long)best.idx, (unsigned long long)best.term,
                    (unsigned long long)sidx, (unsigned long long)sterm);
            free(page);
            return 1;
        }
    }
    if (best.idx > sidx){
        /* B12 (v2.1.2): the file is NEWER than the meta — the crash
         * landed between the durable snapshot write and the meta
         * persist (a window the compaction's log-rotation +
         * tail-repersist keeps open for many writes). The file is a
         * CRC-validated snapshot of an APPLIED point (the builder
         * runs at last_applied), so the honest recovery ADOPTS it —
         * wiping here (the old behavior) destroyed a healthy node
         * every time a kill hit the window, and enough wipes
         * collapsed the whole cluster to blank (seed 1: every group
         * c/a=0/0, total loss of committed data). Fall through: the
         * payload CRC + row walk below still gate the install, and
         * the caller picks the adopted point up from g->snap_idx. */
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT FILE ADOPTED file=%llu:%llu meta=%llu:%llu\n",
                (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
                (unsigned long long)best.idx, (unsigned long long)best.term,
                (unsigned long long)sidx, (unsigned long long)sterm);
    }
    /* B12 (v2.1.2): the old 1 MiB ceiling rejected any snapshot the
     * grown meta file can now legitimately hold (the plain data alone —
     * ledger transfer rows, session rows — passes it at long durations),
     * which turned every restart past that size into a full group wipe.
     * 16 MiB keeps the "this is a group-range image, not a disk" sanity
     * bound while covering every bounded-retention snapshot the gates
     * exercise; SnapHdr.len is u32 and npages derives from it, so the
     * loader itself is size-generic. */
    /* v2.1.2 (bug-hunt engine-19): region-fit cap, not 16 MiB — a header
     * written by the old acceptance overwrote the sibling region. */
    if (best.len < 4 || best.len > (SNAP_REGION_STRIDE - 1) * A_PAGE_SIZE){
        free(page); return 1;
    }
    u32 npages = (best.len + A_PAGE_SIZE - 1)/A_PAGE_SIZE;
    u8* data = (u8*)malloc(best.len);
    if (!data){ free(page); return 1; }
    for (u32 i=0;i<npages;i++){
        if (n->env->file_read(n->env, &g->meta_file, best_base + 1 + i, page)!=A_OK){
            free(data); free(page); return 1;
        }
        u32 chunk = best.len - i*A_PAGE_SIZE > A_PAGE_SIZE ? A_PAGE_SIZE : best.len - i*A_PAGE_SIZE;
        memcpy(data + i*A_PAGE_SIZE, page, chunk);
    }
    free(page);
    if (a_crc32c(data, best.len) != best.dcrc){
        /* payload rot/lying flush: the state on disk is not what was built */
        n->corruptions++;
        free(data);
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT DATA CRC BAD\n",
                (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups));
        return 1;
    }
    u32 nrows = a_get_le32(data);
    u32 fmt = best.len >= 8 ? a_get_le32(data + 4) : 0;
    if (fmt == 1){
        /* v2.1: walk the rows — the count and the byte tail must close */
        u32 off = 8, walked = 0;
        for (;;){
            u64 k, v; const u8* vb; u32 vlen;
            int rc = snap_row_next(data, best.len, &off, &k, &v, &vb, &vlen);
            if (rc == 0) break;
            if (rc != 1){
                n->corruptions++;
                if (getenv("SNAPDBG"))
                    fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT ROW WALK BAD rc=%d\n",
                        (unsigned long long)n->env->now_us, n->cfg.self_id,
                        (size_t)(g - n->groups), rc);
                free(data); return 1;
            }
            walked++;
        }
        if (walked != nrows){
            n->corruptions++;
            if (getenv("SNAPDBG"))
                fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT ROW COUNT %u != %u\n",
                    (unsigned long long)n->env->now_us, n->cfg.self_id,
                    (size_t)(g - n->groups), walked, nrows);
            free(data); return 1;
        }
    } else if ((u64)nrows*16 + 4 > best.len){
        n->corruptions++;
        free(data);
        return 1;
    }
    if (getenv("SNAPDBG"))
        fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT LOAD-FILE idx=%llu rows=%u fmt=%u\n",
            (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups),
            (unsigned long long)best.idx, nrows, fmt);
    if (install_snap_state(n, g, ((u64)(g - n->groups) << 56) | best.idx, data, best.len)!=A_OK){
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u g%zu] SNAPSHOT INSTALL FAILED (poisoned)\n",
                (unsigned long long)n->env->now_us, n->cfg.self_id, (size_t)(g - n->groups));
        free(data);   /* poisoned path leaked the snapshot payload */
        return 1;   /* poisoned: state unusable; caller resets the group */
    }
    /* keep as the group's current snapshot */
    free(g->snap_data);
    g->snap_data = data; g->snap_len = best.len;
    g->snap_idx = best.idx; g->snap_term = best.term;
    g->snap_region = best_region;
    g->snap_ready = 1;   /* was dead code after the return: a restarted
                          * follower could never serve its restored
                          * snapshot back to a leader (a_snapshot_read
                          * gates on snap_ready) */
    return 0;
}

typedef struct RecCtx { ANode* n; GState* g; } RecCtx;
static int log_replay_cb(void* ctx, u64 tx, const u8* payload, u32 len){
    RecCtx* rc = (RecCtx*)ctx;
    ARaftEnt e;
    if (ent_decode(payload, len, &e)==A_OK)
        return a_raft_load_entry(&rc->g->raft, &e);
    (void)tx;
    return A_OK;
}

/* B12 (v2.1.2): one bounded db rebuild on open-time poison. The db is a
 * MATERIALIZED VIEW of the raft log — the per-group raft meta + WALs and
 * the snapshot regions in the meta file are the truth. When the db's own
 * pages are rotten (silent bit rot), the open-time snapshot install or
 * the replay trips an unreadable page, poisons the node, and the old
 * recovery (reset-to-blank + a durable resync mark) fed the all-resync
 * amnesia trap: 8 rot-installs in one seed-1 90 v-s run (all within the
 * first 11 v-s — small early files put most rot draws on live pages)
 * outpaced the leaders' snapshot reinstatement and the cluster spent its
 * last 83 v-s leaderless with every member marked. Rebuilding the db
 * from the raft truth heals the node WITHOUT the resync mark (its
 * committed prefix comes back from its own snapshot + log) — and when
 * the snapshot itself is the broken thing the second attempt fails the
 * same way and takes the designed blank-reset path.
 *
 * ORDERING IS LOAD-BEARING: the early-abort (allow_retry) fires BEFORE
 * the blank-reset's destructive meta write (snap_idx=0 + a durable
 * resync mark). The naive wrapper-retry healed the db but attempt-1 had
 * already zeroed the meta, so attempt-2 reopened with sidx=0 — nothing
 * to load, nothing to un-mark, and the healed node still fed the trap
 * (observed: 85 rebuilds, 0 marks cleared). */
static ANode* a_node_open_once(AEnv* env, const char* dir,
                               const AClusterCfg* cfg, int allow_retry,
                               int* retry_me);

static void a_db_nuke(AEnv* env, const char* dir){
    char dbpath[300];
    snprintf(dbpath, sizeof dbpath, "%s/db.alog", dir);
    if (env->is_sim) a_sim_unlink(env, dbpath);
    else unlink(dbpath);
}

/* THE OPEN LADDER: a poisoned open retries by REBUILDING the db from
 * the raft truth (the view law) — attempt 1 aborts before any durable
 * meta write, attempt 2 runs on the rebuilt db, and a second poison
 * takes the classic close + rebuild + reopen. A node that still cannot
 * open is returned poisoned for the caller's reset paths. */
ANode* a_node_open(AEnv* env, const char* dir, const AClusterCfg* cfg){
    int retry_me = 0;
    ANode* n = a_node_open_once(env, dir, cfg, 1, &retry_me);
    if (retry_me && !n){
        /* install poisoned on the old (rotten) db: the raft truth is
         * intact — rebuild the view and retry before anything durable
         * was destroyed */
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u] OPEN POISONED — rebuilding db from raft truth\n",
                (unsigned long long)env->now_us, cfg->self_id);
        a_db_nuke(env, dir);
        retry_me = 0;
        n = a_node_open_once(env, dir, cfg, 0, &retry_me);
        if (getenv("SNAPDBG") && n)
            fprintf(stderr, "[t=%llu node%u] OPEN REBUILD DONE poisoned=%d\n",
                (unsigned long long)env->now_us, cfg->self_id, n->poisoned ? 1 : 0);
    }
    if (n && n->poisoned){
        /* end-of-open poison (the replay class): one more rebuild, then
         * the classic paths */
        if (getenv("SNAPDBG"))
            fprintf(stderr, "[t=%llu node%u] OPEN STILL POISONED — second rebuild\n",
                (unsigned long long)env->now_us, cfg->self_id);
        a_node_close(n);
        a_db_nuke(env, dir);
        retry_me = 0;
        n = a_node_open_once(env, dir, cfg, 0, &retry_me);
    }
    return n;
}

static ANode* a_node_open_once(AEnv* env, const char* dir,
                               const AClusterCfg* cfg, int allow_retry,
                               int* retry_me){
    struct timespec o0,o1,o2,o3;
    if (getenv("SIMPROG")) clock_gettime(CLOCK_MONOTONIC, &o0);
    ANode* n = (ANode*)calloc(1,sizeof(ANode));
    if (!n) return NULL;
    n->env = env;
    n->cfg = *cfg;
    snprintf(n->dir, sizeof n->dir, "%s", dir);
    n->timers = a_timers_new();
    n->xport = a_transport_new(env, cfg->self_id, (void*)n, route_msg);
    n->jit = a_jit_new();
    if (!n->timers || !n->xport || !n->jit){ a_node_close(n); return NULL; }
    /* A1: resolve the read-batch cap (cfg.ri_batch: 0 = default 64,
     * clamped into [1, A_RI_QCAP]) */
    n->ri_cap = A_RI_QCAP;
    if (cfg->ri_batch){
        n->ri_cap = cfg->ri_batch > A_RI_QCAP ? A_RI_QCAP : cfg->ri_batch;
    }

    /* db in raft mode */
    ADbCfg dbc = cfg->db;
    dbc.raft_mode = 1;
    n->db = a_db_open(env, dir, &dbc);
    if (!n->db){ a_node_close(n); return NULL; }
    a_node_registry_add(n);   /* B12 retention: open-node registry */

    for (u32 gi=0; gi<cfg->n_groups; gi++){
        GState* g = &n->groups[gi];
        g->user = n;
        snprintf(g->metapath, sizeof g->metapath, "%s/raft-g%u.alog", dir, gi);
        snprintf(g->logdir, sizeof g->logdir, "%s/raftlog-g%u", dir, gi);
        if (env->file_open(env, &g->meta_file, g->metapath, 64)!=A_OK){ a_node_close(n); return NULL; }
        g->log = a_wal_open(env, g->logdir);
        if (!g->log){ a_node_close(n); return NULL; }

        /* load meta (highest valid gen) */
        u64 term=0; u32 voted=UINT32_MAX; u64 hint=0, sidx=0, sterm=0;
        int meta_resync = 0;
        ARaftCfgSet cfgs; memset(&cfgs, 0, sizeof cfgs);
        int have=0; u64 best_gen=0;
        u8* page = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
        if (!page){ a_node_close(n); return NULL; }
        for (u32 slot=0; slot<2; slot++){
            if (env->file_read(env, &g->meta_file, slot, page)!=A_OK) continue;
            RaftMeta m; memcpy(&m, page, sizeof m);
            u32 crc = m.crc; m.crc = 0;
            if (m.magic!=RAFT_META_MAGIC || a_crc32c(&m,sizeof m)!=crc){
                n->corruptions++;
                continue;
            }
            if (!have || m.gen > best_gen){
                best_gen = m.gen;
                g->meta_gen = m.gen;
                term = m.term; voted = m.voted_for; hint = m.commit_hint;
                sidx = m.snap_idx; sterm = m.snap_term;
                meta_resync = m.resync ? 1 : 0;
                cfgs.joint = m.joint ? 1 : 0;   /* u32 flag -> the int
                                                  * field (the resync
                                                  * idiom, one line up) */
                cfgs.a.n = m.cfg_a_n > A_MAX_NODES ? A_MAX_NODES : m.cfg_a_n;
                cfgs.b.n = m.cfg_b_n > A_MAX_NODES ? A_MAX_NODES : m.cfg_b_n;
                for (u32 i=0;i<cfgs.a.n;i++) cfgs.a.ids[i] = m.cfg_a[i];
                for (u32 i=0;i<cfgs.b.n;i++) cfgs.b.ids[i] = m.cfg_b[i];
                have = 1;
            }
        }
        free(page);
        if (!have){
            /* fresh group */
            cfgs.joint = 0;
            cfgs.a.n = cfg->n_nodes;
            for (u32 i=0;i<cfg->n_nodes;i++) cfgs.a.ids[i] = i;
        }
        if (cfgs.a.n==0){ cfgs.a.n = cfg->n_nodes; for (u32 i=0;i<cfg->n_nodes;i++) cfgs.a.ids[i]=i; }

        if (getenv("SIMPROG")) clock_gettime(CLOCK_MONOTONIC, &o1);
        /* snapshot restore (before log replay: log may reference it) */
        int blank_reset = 0;
        if (sidx && load_snapshot_file(n, g, sidx, sterm)!=0){
            if (allow_retry && n->poisoned){
                /* the install itself tripped (rotten db pages): abort
                 * the open NOW — the raft meta and snapshot regions
                 * are intact, and the wrapper rebuilds the db before
                 * ANY destructive meta write. Falling through to the
                 * blank-reset would durably zero snap_idx and set the
                 * resync mark, and the rebuilt node would reopen with
                 * nothing to load and nothing to un-mark (observed: 85
                 * rebuilds, 0 marks cleared, the amnesia trap fed). */
                a_node_close(n);
                *retry_me = 1;
                return NULL;
            }
            /* The db cannot be trusted at the meta's snapshot point. Wipe the
             * group's range and open the raft BLANK: the leader's reject
             * backoff snapshots it back to health. Serving from torn state
             * while claiming snap_idx==meta was a divergence machine. */
            if (getenv("SNAPDBG"))
                fprintf(stderr, "[t=%llu node%u g%u] SNAPSHOT UNUSABLE: group reset to blank\n",
                    (unsigned long long)env->now_us, cfg->self_id, gi);
            install_snap_state(n, g, ((u64)gi << 56) | sidx, NULL, 0);
            sidx = 0; sterm = 0;
            /* Open with NO commit hint: the db is blank, so the replay
             * must re-apply the whole durable log or the node stays
             * permanently empty while believing entries applied. */
            hint = 0;
            blank_reset = 1;
        } else if (sidx && g->snap_idx > sidx){
            /* B12: the loader ADOPTED a file snapshot newer than the meta
             * (crash between the durable file write and the meta persist).
             * Open at the adopted point: the snapshot was built at an
             * applied index, so the commit hint covers it. */
            sidx = g->snap_idx; sterm = g->snap_term;
            if (hint < sidx) hint = sidx;
        } else if (sidx && g->snap_idx && g->snap_idx < sidx){
            /* B12 old-region fallback: the current region rotted; the
             * loader installed the newest VALID region — an older,
             * CRC-proven prefix. Open the raft exactly there: the hint
             * clamps DOWN to it (the node can prove nothing past the
             * installed prefix) and the group is NOT blank-reset or
             * resync-marked — its durable prefix is ordinary raft
             * truth and the leader's entries resync fills forward. */
            sidx = g->snap_idx; sterm = g->snap_term;
            hint = sidx;
        }

        ARaftCfg rcfg = { .self_id = cfg->self_id, .group = gi,
                          .election_us = cfg->election_us, .heartbeat_us = cfg->heartbeat_us,
                          .snap_threshold = cfg->snap_threshold,
                          .snap_count = cfg->snap_count, .snap_retain = cfg->snap_retain,
                          .max_skew_us = cfg->max_skew_us,
                          .lease_ttl_us = cfg->lease_ttl_us };
        ARaftIO io = { .ctx = g, .persist_meta = io_persist_meta,
                       .persist_entries = io_persist_entries,
                       .persist_staged = io_persist_staged,
                       .persist_commit = io_persist_commit, .apply = io_apply,
                       .snapshot_build = io_snapshot_build, .snapshot_install = io_snapshot_install,
                       .snapshot_read = io_snapshot_read, .send = io_send,
                       .log_reset = io_log_reset, .poison = io_poison };
        a_raft_init(&g->raft, env, &rcfg, io, term, voted, hint, sidx, sterm, &cfgs);
        a_timers_free(g->raft.timers);
        g->raft.timers = n->timers;   /* shared node heap: a_node_tick drives it */
        g->raft.timers_owned = 0;
        if (blank_reset || meta_resync){
            if (!blank_reset && meta_resync && sidx){
                if (getenv("SNAPDBG"))
                    fprintf(stderr, "[t=%llu node%u g%u] RESYNC MARK CLEARED (snapshot proved data back)\n",
                        (unsigned long long)env->now_us, cfg->self_id, gi);
                /* B12 (v2.1.2): the durable resync marker says a prior
                 * epoch awaited reinstatement — but THIS open proved the
                 * data back: the node's own CRC-valid snapshot loaded
                 * and installed. A snapshot at open is reinstatement
                 * (the adopt law: a CRC-validated image of an applied
                 * point is honest state) — keeping the mark makes a
                 * healthy node a non-voting spectator, and enough of
                 * them is the all-resync amnesia trap (no node may
                 * campaign or lead, so nobody can ever reinstate
                 * anybody; observed: the 240 v-s seed-1 cluster went
                 * permanently blank at t=114 v-s). The WAL-replay
                 * divergence checks below still run and re-mark on real
                 * divergence. Persist the cleared marker so a crash
                 * before the next meta write cannot resurrect it. */
                a_raft_persist_meta(&g->raft);
            } else {
                /* An amnesiac member is a kingmaker: an empty-log voter lets a
                 * forked-log candidate beat honest majorities and replace their
                 * committed entries. Blank members never vote, campaign, or serve
                 * until a leader snapshot reinstalls them. The marker is
                 * DURABLE (persisted in RaftMeta): the reset paths used to
                 * mark resync only in RAM — and persist meta BEFORE marking —
                 * so a crash between the wipe and the reinstatement reopened a
                 * blank voter with full rights (seed 42: node2 g0 blank-voted a
                 * term-12-era candidate into power in term 26; the term-28
                 * leadership then replaced a committed, snapshotted prefix).
                 * Mark first, then persist, so disk carries resync=1; the
                 * reopen path re-marks from the loaded meta. */
                a_raft_mark_resync(&g->raft);
                a_raft_persist_meta(&g->raft);
            }
        }
        if (getenv("SIMPROG")) clock_gettime(CLOCK_MONOTONIC, &o2);
        /* replay log entries (from_tx = 0 skips <= commit_hint automatically
         * via a_raft_load_entry's applied bookkeeping) */
        RecCtx rcx = { n, g };
        u64 last_tx=0;
        int rrc = a_wal_replay(g->log, 0, log_replay_cb, &rcx, &last_tx);
        (void)last_tx;
        if (rrc == A_ERR_WALHOLE){
            if (a_debug)
                fprintf(stderr, "[walhole] node%u g%u: torn tail after idx=%llu — leader resends\n",
                    cfg->self_id, gi, (unsigned long long)a_raft_last_index(&g->raft));
        }
        if (rrc == A_ERR_DIVERGED){
            /* The durable log diverged from the cluster INSIDE the applied
             * prefix (a phantom commit whose quorum counted a lying-drive
             * ack). Nothing this group stored can be trusted: wipe the key
             * range, discard the WAL, and rejoin blank — the leader's
             * reject-backoff snapshots the group back to health. */
            if (a_debug)
                fprintf(stderr, "[diverged] node%u g%u: durable state diverged (phantom commit) — group reset to blank\n",
                    cfg->self_id, gi);
            install_snap_state(n, g, group_tag(gi, (1ull<<56) - 2), NULL, 0);
            a_wal_rotate(g->log);
            g->raft.current_term = 0; g->raft.commit_index = 0; g->raft.last_applied = 0;
            g->raft.snap_idx = 0; g->raft.snap_term = 0; g->raft.log_n = 0;
            a_raft_mark_resync(&g->raft);   /* BEFORE the persist: the durable
             * meta must carry resync=1 so a crash before the reinstating
             * snapshot cannot resurrect a blank voter (amnesiac kingmaker) */
            a_raft_persist_meta(&g->raft);
            (void)0;
        }
        /* ============ 0.0.2 β-1 (engine-60): THE PROVABLE-PREFIX LAW ============
         * The meta's commit hint is a CLAIM; the restored log (plus the
         * installed snapshot, whichever names the higher index) is the
         * PROOF. a_wal_replay stops at the first torn or corrupted
         * record — a lying-drive bit flip inside the log's committed
         * tail, a torn sector — and every record after the stop in the
         * segment is dropped from the restore. The replayed prefix
         * comes back CONTIGUOUS but SHORTER than the hint the meta
         * still asserts: no index gap trips a_raft_load_entry's
         * A_ERR_WALHOLE and no conflicting entry trips A_ERR_DIVERGED,
         * so the old open fell through trusting the hint (a_raft_init
         * sets last_applied = commit_hint sight-unseen) while the
         * leader probes the follower at hint+1 — the window between
         * the restored tail and the hint never re-arrives, yet the
         * node serves, votes, and reports itself caught-up. That is
         * the engine-60 tear: an equal-index content fork whose
         * missing entries are exactly the window's publishes — a
         * ledger row absent or split across old/new field values on
         * ONE node, persistent through every later settle, restart,
         * and snapshot (the watermark the snapshots ride is already
         * forked, so no raft resync ever revisits the hole).
         *
         * THE LAW (the open-time twin of B1's match_leader clamp on
         * the live path): a node may claim only the prefix its durable
         * log can prove. A hint above the provable prefix is CLAMPED
         * to it; the follower now reports the honest tail, the
         * leader's normal append resync re-sends the window, and the
         * window re-applies idempotently (each resent entry's session
         * row rides the entry itself, and index order keeps its req
         * newer than anything the restored prefix holds — nothing
         * zombie-skips). The clamped watermark is persisted so a
         * crash before the resend re-opens at the same honest point.
         * A hint with NOTHING provable beneath it — no snapshot, an
         * empty restored log — is the phantom-commit class: the same
         * blank reset + durable resync mark the A_ERR_DIVERGED path
         * takes. */
        {
            u64 provable = a_raft_last_index(&g->raft);
            if (g->raft.snap_idx > provable) provable = g->raft.snap_idx;
            if (g->raft.commit_index > provable){
                if (provable == 0){
                    if (a_debug)
                        fprintf(stderr, "[prefixclamp] node%u g%u: hint=%llu proves NOTHING — blank reset (engine-60)\n",
                            cfg->self_id, gi,
                            (unsigned long long)g->raft.commit_index);
                    install_snap_state(n, g, group_tag(gi, (1ull<<56) - 2), NULL, 0);
                    a_wal_rotate(g->log);
                    g->raft.current_term = 0; g->raft.commit_index = 0;
                    g->raft.last_applied = 0;
                    g->raft.snap_idx = 0; g->raft.snap_term = 0; g->raft.log_n = 0;
                    a_raft_mark_resync(&g->raft);
                    a_raft_persist_meta(&g->raft);
                } else {
                    if (a_debug)
                        fprintf(stderr, "[prefixclamp] node%u g%u: hint=%llu > provable=%llu — clamped (engine-60)\n",
                            cfg->self_id, gi,
                            (unsigned long long)g->raft.commit_index,
                            (unsigned long long)provable);
                    g->raft.commit_index = provable;
                    g->raft.last_applied = provable;
                    g->raft.match_leader = provable;
                    a_raft_persist_meta(&g->raft);
                }
            }
        }
        a_raft_start(&g->raft);
        if (getenv("SIMPROG")){
            clock_gettime(CLOCK_MONOTONIC, &o3);
            fprintf(stderr, "[open] node%u g%u stages ms: pre-snap=%lld snap=%lld replay=%lld\n",
                cfg->self_id, gi,
                (long long)((o1.tv_sec-o0.tv_sec)*1000+(o1.tv_nsec-o0.tv_nsec)/1000000),
                (long long)((o2.tv_sec-o1.tv_sec)*1000+(o2.tv_nsec-o1.tv_nsec)/1000000),
                (long long)((o3.tv_sec-o2.tv_sec)*1000+(o3.tv_nsec-o2.tv_nsec)/1000000));
        }
    }
    return n;
}

/* Teardown is total: the registry discount first (retention contract),
 * then every group's raft/WAL/meta/snapshot, the db, the transport, the
 * shared timer heap. A closed node's memory is gone — the graveyard
 * discipline (registry block below) is what keeps stale pointers safe. */
/* ===== 0.0.2 w-sec (item 65): the Noise transport's node glue —
 * thin forwardings to the transport's own API (cluster.h's block
 * comment carries the contract). */
int a_node_arm_noise(ANode* n, const u8 own_static_sk[32]){
    if (!n || !n->xport) return A_ERR_CORRUPT;
    return a_transport_arm_noise(n->xport, own_static_sk);
}
int a_node_pin_noise(ANode* n, u32 peer_id, const u8 peer_static_pk[32]){
    if (!n || !n->xport) return A_ERR_CORRUPT;
    return a_transport_pin_noise(n->xport, peer_id, peer_static_pk);
}
int a_node_noise_ready(ANode* n, u32 peer_id){
    if (!n || !n->xport) return 0;
    return a_transport_noise_ready(n->xport, peer_id);
}

void a_node_close(ANode* n){
    if (!n) return;
    a_node_registry_del(n);   /* retention registry: the node's txns are
                               * contractually dead from here on */
    for (u32 gi=0; gi<A_MAX_GROUPS; gi++){
        GState* g = &n->groups[gi];
        a_raft_free(&g->raft);
        if (g->log) a_wal_close(g->log);
        if (g->meta_file.impl) n->env->file_close(n->env, &g->meta_file);
        free(g->snap_data); free(g->rx_buf);
    }
    a_db_close(n->db);
    a_transport_free(n->xport);
    a_timers_free(n->timers);
    a_jit_free(n->jit);
    free(n);
}

/* The node's periodic driver: raft timers (heartbeats, elections,
 * compaction), transport ack/retransmit housekeeping, the read-round
 * pump, and the txn-band retention poll (self-gated inside). One tick
 * is the daemon/sim's atomic unit of cluster progress. */
void a_node_tick(ANode* n){
    a_timers_run_due(n->timers, n->env->now_us);
    a_transport_tick(n->xport, n->env->now_us);
    /* A1: commit advances / heartbeats may have confirmed a read round */
    pump_read_rounds(n);
    /* B12 retention (v2.1.2): drive the txn-band sweep on every tick;
     * the poll self-gates (group-0 leader at an established term, fixed
     * cadence, bounded batch) and is a no-op everywhere else. */
    a_txn_retention_poll(n, n->env->now_us, n->cfg.txn_retain_us);
}

/* the sim's sleep point: earliest of the next raft timer and the next
 * transport retransmit deadline (0 = nothing scheduled) */
u64 a_node_next_event(ANode* n){
    u64 t = a_timers_next(n->timers);
    u64 x = a_transport_next_timeout(n->xport);
    if (x && (t==0 || x < t)) t = x;
    return t;
}

/* ---------------- introspection ---------------- */
int  a_node_is_leader_of(ANode* n, u32 group){ return a_raft_is_leader(&n->groups[group].raft); }
u32  a_node_leader_hint(ANode* n, u32 group){ return n->groups[group].raft.leader_hint; }
u64  a_node_group_commit(ANode* n, u32 group){ return n->groups[group].raft.commit_index; }
u64  a_node_group_applied(ANode* n, u32 group){ return n->groups[group].raft.last_applied; }
u64  a_node_group_term(ANode* n, u32 group){ return n->groups[group].raft.current_term; }
/* 0.0.2 item 39: membership introspection (the gate battery's
 * voter/learner/stranger check) */
int  a_node_in_config_group(ANode* n, u32 group, u32 id){
    return a_raft_in_config(&n->groups[group].raft, id);
}
/* ---- 0.0.2 amendment A1 (pre-vote) introspection: the rejoin gate's
 * instruments. campaigns counts REAL term-bumping elections started
 * (the election-storm numerator: an isolated node's delta across a
 * partition must be zero); prevote_rounds counts the disposable probe
 * rounds (the proof the machinery actually ran — a flat campaign
 * counter with zero probes would be a silently dead election path,
 * not a liveness win). */
u64  a_node_group_campaigns(ANode* n, u32 group){ return n->groups[group].raft.campaigns; }
u64  a_node_group_prevotes(ANode* n, u32 group){ return n->groups[group].raft.prevote_rounds; }
/* 0.0.2 items 40+A6: the catch-up gate's instruments — snapshot
 * chunks the group's leader streamed, the peak CONCURRENT snapshot
 * streams observed (must hold at A_SNAP_XFER_CAP under the storm),
 * and the group's durable snapshot point. */
u64  a_node_snap_chunks(ANode* n, u32 group){ return n->groups[group].raft.snap_chunks; }
u64  a_node_snap_stream_peak(ANode* n, u32 group){ return n->groups[group].raft.snap_stream_peak; }
u64  a_node_snap_idx(ANode* n, u32 group){ return n->groups[group].raft.snap_idx; }
/* 0.0.2 A3: the log tail (the window length = last - snapshot base) */
u64  a_node_group_last_index(ANode* n, u32 group){
    return a_raft_last_index(&n->groups[group].raft);
}
int  a_node_leader_ready(ANode* n, u32 group){
    /* client-ready leadership: this term's commit-establishing no-op has
     * committed (so the node's applied db contains every entry any prior
     * leadership committed). Serving coordinator reads before that reads
     * the stale durable-commit world while writing into the fresh term
     * (B1 v2.1.2: a stage-time re-publish regressed a committed plain
     * row with a value from ~1000 entries earlier). */
    ARaft* r = &n->groups[group].raft;
    return a_raft_is_leader(r) && r->commit_index >= r->term_ready_idx &&
           r->last_applied >= r->term_ready_idx;
}
ADb* a_node_db(ANode* n){ return n->db; }
u32  a_node_shard_of(ANode* n, u64 k){ return a_cluster_shard_of(k, n->cfg.n_groups); }
void a_node_checkpoint(ANode* n){ a_db_checkpoint(n->db); }
u64  a_node_corruptions(ANode* n){ return n->corruptions + a_db_corruptions(n->db); }
int  a_node_poisoned(ANode* n){ return n && n->poisoned; }

/* ---------------- open-node registry (B12 retention support) -----------
 * The txn-band sweep must not delete the rows of a txn a live coordinator
 * can still read through its own rec. A coordinator's ATxn holds its
 * ANode pointer; the W1D harness parks DEAD-coordinator ATxns in a
 * graveyard without freeing them (their submit callbacks died with the
 * node — the frozen-API zombie discipline), so id-liveness alone would
 * block the sweep forever on graveyard growth. A txn whose node is
 * CLOSED is contractually dead: reading through it dereferences a
 * freed ANode (the harness reaps in-flight coordinator state before
 * teardown — its own law), so the registry discounts those txns. */
static ANode* g_open_nodes[2*A_MAX_NODES];
static u32   g_open_nodes_n;

int a_node_is_open(ANode* n){
    for (u32 i = 0; i < g_open_nodes_n; i++)
        if (g_open_nodes[i] == n) return 1;
    return 0;
}
void a_node_registry_reset(void){
    /* harness part boundary: forget every node pointer (the parts'
     * determinism law — see a_txn_retention_reset) */
    g_open_nodes_n = 0;
}
static void a_node_registry_add(ANode* n){
    if (!n || a_node_is_open(n)) return;
    if (g_open_nodes_n < 2*A_MAX_NODES) g_open_nodes[g_open_nodes_n++] = n;
}
static void a_node_registry_del(ANode* n){
    for (u32 i = 0; i < g_open_nodes_n; i++){
        if (g_open_nodes[i] == n){
            g_open_nodes[i] = g_open_nodes[--g_open_nodes_n];
            return;
        }
    }
}
void a_node_stats(ANode* n, u64* retx, u64* sent, u64* acked){
    *retx = a_transport_stat_retx(n->xport);
    *sent = a_transport_stat_sent(n->xport);
    *acked = a_transport_stat_acked(n->xport);
}
/* 0.0.2 item 38 (the mux gate's instrument) */
u32 a_node_xport_peers(ANode* n){ return a_transport_stat_peers(n->xport); }

void a_node_read_stats(ANode* n, u64* served, u64* rounds, u64* fallback, u64* queued){
    u64 sv = 0, ro = 0, fb = 0, qu = 0;
    if (n){
        sv = n->rd_served;
        fb = n->rd_fallback;
        for (u32 gi=0; gi<n->cfg.n_groups; gi++){
            ro += n->groups[gi].raft.ri_rounds;
            qu += n->groups[gi].rq_n;
        }
    }
    if (served) *served = sv;
    if (rounds) *rounds = ro;
    if (fallback) *fallback = fb;
    if (queued) *queued = qu;
}

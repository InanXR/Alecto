/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — local-first delta sync (wave 3B).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): the sync
 * layer's model rides consensus twice — mutations submit through the
 * node's replicated client path (session rows make retransmits
 * idempotent), and the delta log it replays from is captured under
 * RAFT APPLY (cdc), so version order IS causal order.
 *
 * include/sync.h is the frozen contract; this file pins its semantics:
 *
 * MODEL (Rocicorp Zero / ElectricSQL lineage): a client subscribes to a
 * parameterized SHAPE (wave 3: a table + one key-mask filter, the
 * RLS-composed WHERE skeleton), hydrates an MVCC snapshot, then pulls
 * resumable, causally ordered Z-set delta batches keyed by (branch_id,
 * packed HLC). Mutations submit through the node's replicated client path
 * where the (client_id, req_id) session rows make retransmits idempotent.
 *
 * SHAPES. Registered in the catalog band as meta blobs: kind
 * A_CAT_META_SYNC_SHAPE (= 5, the next unclaimed kind after the frozen
 * A_CAT_META_VIEW = 4 — reported), table id the magic A_SYNC_META_TABLE
 * (passes catalog.c's cat_id_ok and never collides with real monotonic
 * table ids), one blob per 64-stride base slot, shape_id = slot / 64.
 * Blob (136 B): magic 'ASYC', version 1, table_id, key_mask, key_match,
 * branch_id, name[96]. Registration assigns the first free stride
 * (deterministic, crash-consistent via the meta grid's delete-then-put).
 *
 * LOGICAL KEY FILTER. The shape's (key_mask, key_match) applies to the
 * row's LOGICAL key — the low 40 bits under the table's a_sql_band —
 * keep iff ((k - band) & key_mask) == key_match. mask=0,match=0 admits
 * the whole table. RLS composition: whoever builds the shape (ws
 * subscribe, the daemon) bakes the tenant filter into the mask/match and
 * the policy row is additionally enforced by the ws layer's per-row
 * wrapper; a_sync_hydrate/advance enforce ONLY the mask/match (the pure
 * shape contract in the frozen header).
 *
 * DELIVERY SEMANTICS (v2.1.2, measured by the realtime benchmark):
 * the delta layer is PER-KEY-LATEST STATE SYNC, not an op stream. The
 * CDC Z-set carries (+1/-1, key, val) weights; a hot key overwritten
 * N times between consumer pulls coalesces to its final state —
 * benchmarked: 256 hot keys at 16K ops/s deliver 2.0-row coalesced
 * frames; distinct-key streams (chat/append shapes) deliver 1-row
 * frames and every op survives. Subscribers see final states, not
 * history. This is the contract for workload design: message rows
 * (distinct keys) are lossless; presence/counter-style hot updates
 * coalesce by design. Fanout fidelity under pump capacity is exact
 * (8.0x measured for 8 subscribers; above capacity, delivery
 * saturates at one delta frame per subscriber per pump pass — a
 * property of the PUMP CADENCE, which the embedder owns).
 *
 * OBSERVER WIRING RULE (v2.1.2 B16): the CDC apply observer batches
 * ops per applied entry and a batch stays pending until the NEXT
 * entry's first op arrives — in any quiescent stream the LAST batch
 * never flushes (a one-entry invisible lag in continuous streams).
 * THE RULE for every embedder (the daemon included): flush the
 * observer at QUISCE — after each pump pass that applied entries,
 * flush before idling. The gauntlet's per-round obs_flush() is this
 * rule in action.
 *
 * DELTA LOG + VERSION KEYS. a_cdc_apply_batch is push-based (one
 * subscriber slot per ACdc, "last a_cdc_subscribe wins"), but the sync
 * contract is PULL ("advance pulls ... since the cursor", "replaying a
 * cursor redelivers the same batch"). sync.c therefore owns THE
 * subscriber slot on any ACdc passed to it: the capture callback appends
 * every emitted view delta to a per-ACdc append-only log, stamps it with
 * the next value of a process-global sequence packed in HLC layout
 * (phys = seq>>16, ctr = seq&0xFFFF), then forwards to chained hooks
 * (ws_realtime's fan-out — the internal a_sync_hook_hook_add below; other
 * modules must NOT call a_cdc_subscribe on a managed cdc). Raft apply
 * order IS causal order, so the sequence is a causally ordered version
 * key with no wall clock — deterministic under the simulator (real-HLC
 * stamping lands with the wave-4 tuple-key apply router, which carries
 * per-batch timestamps; reported). Versions are globally unique, so
 * cursors stay unambiguous across logs.
 *
 * HYDRATE stamps the cursor with the head of the capture logs (the
 * snapshot's watermark: everything version <= it is either already in
 * the snapshot or permanently below it), plus the shape's branch.
 * shape_id is NOT stamped (hydrate sees the shape by value; ids live
 * with the caller — reported).
 *
 * ADVANCE delivers, in version order, every log batch after the cursor
 * filtered by the shape's band + mask/match; empty after filtering
 * batches advance the cursor silently (deterministic replay); a
 * callback error aborts the drain and leaves the cursor at the last
 * DELIVERED batch (at-least-once redelivery). Note the host ordering
 * contract: capture is installed by the FIRST advance/hook_add on a
 * given cdc, so feeds must not run before sync has touched it.
 *
 * PUSH. Caller-owned clock (the a_txn_begin discipline: the host owns
 * the only env clocks); push stamps the batch with *clock and returns
 * it in *applied_out. Each mutation consumes one (client_id,
 * req_id + i) session row: +1 weight PUTs (key,val) at band|key, -1
 * DELs; weight-0 rows are skipped. Submits are the raft client path —
 * retransmitting the same (client, req) pair is dropped either by the
 * submit-side dedup cache or by the replicated session row at apply.
 * Logical keys must be < 2^40. Submit failures abort the batch (earlier
 * submits stand — the session rows keep the partial batch idempotent).
 *
 * CONFLICT. Pure first-writer-wins: strictly less (hlc, client_id,
 * req_id) wins; a full tie loses to the incumbent (i_win_out = 0).
 */

#include "catalog.h"      /* BEFORE sync.h: frozen cdc.h uses ACatalog but
                           * does not include catalog.h (reported gap) */
#include "sync.h"

extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c (wave-2 public) */

/* ---- internal (non-frozen) contract with ws_realtime.c + tests ---- */
typedef int (*ASyncHookFn)(void* ctx, u64 view_id, u64 apply_index,
                           const AZSet* delta, u64 version);
int  a_sync_hook_hook_add(ACdc*, ASyncHookFn, void* ctx);
int  a_sync_hook_hook_del(ASyncHookFn, void* ctx);
u64  a_sync_hook_log_head(ACdc*);
void a_sync_hook_log_free(ACdc*);          /* daemon/test teardown hook */
void a_sync_hook_hooks_reset(void);        /* test teardown: drop all hooks  */

#define A_SYNC_META_TABLE      0x51A1CEull   /* < 2^24, != any real id */
#define A_CAT_META_SYNC_SHAPE  5u            /* next free meta kind    */
#define A_SYNC_BLOB_LEN        136u
#define A_SYNC_MAX_SHAPES      63u           /* 64-stride slot grid    */
#define A_SYNC_MAX_LOGS         8u
#define A_SYNC_LOG_MAX_BATCHES  (1u << 16)
#define A_SYNC_MAX_HOOKS        8u

typedef struct SyncBatch {
    u64   version;
    u64   view_id;
    u64   apply_index;
    AZSet z;
} SyncBatch;

typedef struct SyncLog {
    ACdc*       cdc;
    SyncBatch*  b;
    u32         n, cap;
} SyncLog;

static SyncLog* g_logs[A_SYNC_MAX_LOGS];
static u32      g_nlogs;
static u64      g_ver_seq;
u64             g_sync_log_dropped;   /* batches refused: capture log full */

static struct { ASyncHookFn fn; void* ctx; } g_hooks[A_SYNC_MAX_HOOKS];
static u32 g_nhooks;

/* ---- batch versions ----
 * v2.1.2 (bug-hunt BUG-V1): ver_pack was the identity function —
 * ((seq>>16)<<16)|(seq&0xFFFF) is seq — while its comment claimed an
 * HLC re-pack. Nothing downstream decodes a phys/ctr layout (every
 * consumer compares whole versions for monotonicity: last_hlc_packed,
 * the consumer fn, the frame writer), so the values were, are, and
 * must remain the raw g_ver_seq counters — that IS the wire format.
 * The misleading no-op is deleted; the layout comment corrected. */

/* ============================ shapes =================================== */

/* The 136-byte catalog blob (header SHAPES section): magic/version/
 * table_id/mask/match/branch then the NUL-padded name. Fixed layout —
 * decode refuses any other length or version. */
static void shape_encode(const ASyncShape* s, u8* blob){
    u32 p = 0;
    a_put_le32(blob + p, A_MAGIC('A','S','Y','C')); p += 4;
    a_put_le32(blob + p, 1);                        p += 4;
    a_put_le64(blob + p, s->table_id);              p += 8;
    a_put_le64(blob + p, s->key_mask);              p += 8;
    a_put_le64(blob + p, s->key_match);             p += 8;
    a_put_le64(blob + p, s->branch_id);             p += 8;
    memset(blob + p, 0, A_NAME_MAX);
    u32 nl = 0;
    while (nl < A_NAME_MAX - 1 && s->name[nl]) nl++;
    memcpy(blob + p, s->name, nl);
}

static int shape_decode(const u8* blob, u32 len, ASyncShape* s){
    if (len != A_SYNC_BLOB_LEN) return A_ERR_CORRUPT;
    if (a_get_le32(blob) != A_MAGIC('A','S','Y','C')) return A_ERR_CORRUPT;
    if (a_get_le32(blob + 4) != 1) return A_ERR_CORRUPT;
    memset(s, 0, sizeof *s);
    s->table_id  = a_get_le64(blob + 8);
    s->key_mask  = a_get_le64(blob + 16);
    s->key_match = a_get_le64(blob + 24);
    s->branch_id = a_get_le64(blob + 32);
    memcpy(s->name, blob + 40, A_NAME_MAX);
    s->name[A_NAME_MAX - 1] = 0;
    return A_OK;
}

int a_sync_shape_register(ACatalog* c, const ASyncShape* s, u64* id_out){
    if (!c || !s) return A_ERR_IO;
    if (s->table_id == 0 || s->table_id >= (1ull << 24)) return A_ERR_CORRUPT;
    u8 blob[A_SYNC_BLOB_LEN];
    shape_encode(s, blob);
    u8 got[A_SYNC_BLOB_LEN];
    u32 glen = 0;
    for (u64 id = 1; id <= A_SYNC_MAX_SHAPES; id++){
        int rc = a_catalog_get_meta(c, A_SYNC_META_TABLE, A_CAT_META_SYNC_SHAPE,
                                    (u32)(64 * id), got, sizeof got, &glen);
        if (rc == A_OK)
            continue;                    /* slot taken */
        if (rc != A_ERR_NOTFOUND) return rc;
        rc = a_catalog_put_meta(c, A_SYNC_META_TABLE, A_CAT_META_SYNC_SHAPE,
                                (u32)(64 * id), blob, A_SYNC_BLOB_LEN);
        if (rc != A_OK) return rc;
        if (id_out) *id_out = id;
        return A_OK;
    }
    return A_ERR_TOOBIG;
}

int a_sync_shape_lookup(ACatalog* c, u64 shape_id, ASyncShape* out){
    if (!c || !out) return A_ERR_IO;
    if (shape_id == 0 || shape_id > A_SYNC_MAX_SHAPES) return A_ERR_NOTFOUND;
    u8 got[A_SYNC_BLOB_LEN];
    u32 glen = 0;
    int rc = a_catalog_get_meta(c, A_SYNC_META_TABLE, A_CAT_META_SYNC_SHAPE,
                                (u32)(64 * shape_id), got, sizeof got, &glen);
    if (rc != A_OK) return rc;
    return shape_decode(got, glen, out);
}

/* ======================== capture log + hooks ========================== */

/* find the managed log for a cdc (NULL = unmanaged) */
static SyncLog* log_of(ACdc* cdc){
    for (u32 i = 0; i < g_nlogs; i++)
        if (g_logs[i]->cdc == cdc) return g_logs[i];
    return NULL;
}

static u64 log_head(const SyncLog* l){
    return (l && l->n) ? l->b[l->n - 1].version : 0;
}

static int zcopy(AZSet* dst, const AZSet* src){
    if (!src->n) return A_OK;
    dst->keys    = (u64*)malloc((size_t)src->n * sizeof(u64));
    dst->weights = (i64*)malloc((size_t)src->n * sizeof(i64));
    dst->vals    = (u64*)malloc((size_t)src->n * sizeof(u64));
    if (!dst->keys || !dst->weights || !dst->vals){
        free(dst->keys); free(dst->weights); free(dst->vals);
        memset(dst, 0, sizeof *dst);
        return A_ERR_NOMEM;
    }
    memcpy(dst->keys, src->keys, (size_t)src->n * sizeof(u64));
    memcpy(dst->weights, src->weights, (size_t)src->n * sizeof(i64));
    memcpy(dst->vals, src->vals, (size_t)src->n * sizeof(u64));
    dst->n = src->n;
    dst->cap = src->n;
    return A_OK;
}

static int capture(void* ctx, u64 view_id, u64 apply_index, const AZSet* d){
    SyncLog* l = (SyncLog*)ctx;
    if (l->n >= A_SYNC_LOG_MAX_BATCHES){
        /* v2.1.2 (bug-hunt net-query-27): the log is a bounded, append-only
         * capture (65,536 batches; no trim API in the wave-3 contract).
         * Full is LOUD, not silent: the refusal propagates as
         * a_cdc_apply_batch's return code to the apply caller, and the
         * counter below is the observable signal (a non-zero count means
         * a_sync_advance readers behind the cursor are missing data — the
         * host's cue to drain or log_free + re-subscribe). */
        g_sync_log_dropped++;
        return A_ERR_TOOBIG;                /* host trims with the daemon */
    }
    if (l->n >= l->cap){
        u32 nc = l->cap ? l->cap * 2 : 64;
        if (nc > A_SYNC_LOG_MAX_BATCHES) nc = A_SYNC_LOG_MAX_BATCHES;
        SyncBatch* nb = (SyncBatch*)realloc(l->b, (size_t)nc * sizeof *nb);
        if (!nb) return A_ERR_NOMEM;
        l->b = nb;
        l->cap = nc;
    }
    SyncBatch* e = &l->b[l->n];
    e->version     = ++g_ver_seq;   /* raw counter — the wire format (BUG-V1 note above) */
    e->view_id     = view_id;
    e->apply_index = apply_index;
    a_zset_init(&e->z);
    int rc = zcopy(&e->z, d);
    if (rc != A_OK) return rc;
    l->n++;

    rc = A_OK;
    for (u32 i = 0; i < g_nhooks; i++){
        int r = g_hooks[i].fn(g_hooks[i].ctx, view_id, apply_index, &e->z,
                              e->version);
        if (r != A_OK && rc == A_OK) rc = r;
    }
    return rc;
}

/* first-touch conversion: THE one subscriber slot of this cdc becomes
 * sync's capture (header DELTA LOG section). Idempotent; NULL at the
 * global log cap. Feeds must not run before the first advance/hook_add
 * touches a cdc, or the host ordering contract is violated. */
static SyncLog* capture_ensure(ACdc* cdc){
    SyncLog* l = log_of(cdc);
    if (l) return l;
    if (g_nlogs >= A_SYNC_MAX_LOGS) return NULL;
    l = (SyncLog*)calloc(1, sizeof *l);
    if (!l) return NULL;
    l->cdc = cdc;
    if (a_cdc_subscribe(cdc, capture, l) != A_OK){
        free(l);
        return NULL;
    }
    g_logs[g_nlogs++] = l;
    return l;
}

u64 a_sync_hook_log_head(ACdc* cdc){
    SyncLog* l = log_of(cdc);
    return l ? log_head(l) : 0;
}

/* the version the NEXT captured batch on ANY managed cdc will receive
 * (test/daemon bookkeeping: frame versions are process-globally unique) */
u64 a_sync_hook_ver_next(void){
    return g_ver_seq + 1;            /* same raw-counter wire format */
}

int a_sync_hook_hook_add(ACdc* cdc, ASyncHookFn fn, void* ctx){
    if (!cdc || !fn) return A_ERR_IO;
    /* v2.1.2 (bug-hunt net-query-28): the cheap local limit is checked
     * FIRST — capture_ensure used to run before it, so a 9th (refused)
     * hook_add had already permanently converted the cdc into a managed
     * one (subscribed + registered in g_logs) as a side effect of a
     * call that returned failure. */
    if (g_nhooks >= A_SYNC_MAX_HOOKS) return A_ERR_TOOBIG;
    if (!capture_ensure(cdc)) return A_ERR_BUSY;
    g_hooks[g_nhooks].fn = fn;
    g_hooks[g_nhooks].ctx = ctx;
    g_nhooks++;
    return A_OK;
}

int a_sync_hook_hook_del(ASyncHookFn fn, void* ctx){
    for (u32 i = 0; i < g_nhooks; i++){
        if (g_hooks[i].fn == fn && g_hooks[i].ctx == ctx){
            g_hooks[i] = g_hooks[g_nhooks - 1];
            g_nhooks--;
            return A_OK;
        }
    }
    return A_ERR_NOTFOUND;
}

void a_sync_hook_hooks_reset(void){
    g_nhooks = 0;
}

/* v2.1.2 (bug-hunt net-query-25): the no-op subscriber installed by
 * a_sync_hook_log_free — the cdc has ONE subscription slot with no
 * unsubscribe API, so freeing the SyncLog without reseating the slot
 * left (capture, dangling SyncLog*) armed: the next a_cdc_apply_batch
 * on that cdc called capture on freed memory (UAF fed by ordinary write
 * traffic). Reseating to this no-op makes log_free safe for a cdc that
 * keeps applying; the next advance/hook_add re-subscribes a fresh log. */
static int capture_noop(void* ctx, u64 view_id, u64 apply_index,
                        const AZSet* d){
    (void)ctx; (void)view_id; (void)apply_index; (void)d;
    return A_OK;
}

void a_sync_hook_log_free(ACdc* cdc){
    for (u32 i = 0; i < g_nlogs; i++){
        if (g_logs[i]->cdc == cdc){
            /* reseat FIRST (last subscribe wins), then free — the slot
             * must never observe the free */
            a_cdc_subscribe(cdc, capture_noop, NULL);
            for (u32 j = 0; j < g_logs[i]->n; j++)
                a_zset_free(&g_logs[i]->b[j].z);
            free(g_logs[i]->b);
            free(g_logs[i]);
            g_logs[i] = g_logs[g_nlogs - 1];
            g_nlogs--;
            return;
        }
    }
}

/* ======================== hydrate / advance ============================ */

/* the scan-filter context: band + the shape's mask/match */
typedef struct HydCtx {
    u64   band, mask, match;
    int (*row_fn)(void*, u64, u64);
    void* ctx;
} HydCtx;

static int hyd_row(void* vctx, u64 k, u64 val){
    HydCtx* h = (HydCtx*)vctx;
    if (k < h->band) return 0;
    u64 rk = k - h->band;
    if ((rk & h->mask) != h->match) return 0;
    return h->row_fn(h->ctx, rk, val);
}

/* The snapshot half: scan the shape's band through the applied db,
 * filter rows by the logical-key mask, deliver each row once, then
 * stamp the cursor with the capture logs' HEAD (the watermark law in
 * the header — everything <= it is in the snapshot or below it). */
int a_sync_hydrate(ADb* db, const ASyncShape* s, ASyncCursor* cur,
                   int (*row_fn)(void*, u64, u64), void* ctx){
    if (!db || !s || !cur || !row_fn) return A_ERR_IO;
    u64 band = a_sql_band(s->table_id);
    HydCtx h = { band, s->key_mask, s->key_match, row_fn, ctx };
    int rc = a_db_scan(db, band, band | 0xFFFFFFFFFFull, 0, hyd_row, &h);
    if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;

    u64 head = 0;
    for (u32 i = 0; i < g_nlogs; i++){
        u64 v = log_head(g_logs[i]);
        if (v > head) head = v;
    }
    memset(cur, 0, sizeof *cur);
    cur->shape_id = 0;                     /* ids live with the caller */
    cur->last_hlc_packed = head;
    cur->branch_id = s->branch_id;
    return A_OK;
}

/* The delta half: drain every version-ordered batch after the cursor,
 * filtered by band + mask/match; empty-after-filter batches advance
 * the cursor silently; a callback error aborts with the cursor left at
 * the last DELIVERED batch (at-least-once, header ADVANCE section). */
int a_sync_advance(ACdc* cdc, const ASyncShape* s, ASyncCursor* cur,
                   ASyncDeltaFn fn, void* ctx){
    if (!cdc || !s || !cur || !fn) return A_ERR_IO;
    SyncLog* l = capture_ensure(cdc);
    if (!l) return A_ERR_BUSY;
    u64 band = a_sql_band(s->table_id);

    for (u32 i = 0; i < l->n; i++){
        SyncBatch* e = &l->b[i];
        if (e->version <= cur->last_hlc_packed) continue;

        AZSet filt;
        a_zset_init(&filt);
        int rc = A_OK;
        for (u32 j = 0; j < e->z.n; j++){
            u64 k = e->z.keys[j];
            if (k < band) continue;
            u64 rk = k - band;
            if ((rk & s->key_mask) != s->key_match) continue;
            rc = a_zset_add(&filt, k, e->z.weights[j], e->z.vals[j]);
            if (rc != A_OK){ a_zset_free(&filt); return rc; }
        }
        if (filt.n){
            rc = fn(ctx, &filt, e->version);
            a_zset_free(&filt);
            if (rc != A_OK) return rc;      /* cursor stays: at-least-once */
        } else {
            a_zset_free(&filt);
        }
        cur->last_hlc_packed = e->version;  /* empties advance silently */
    }
    cur->branch_id = s->branch_id;
    return A_OK;
}

/* ============================ push / conflict =========================== */

/* local submits need a sink: a NULL callback makes the node route the
 * response over the transport to the client id as a NODE id */
static void push_sink(void* ctx, const ARMsg* rsp){
    (void)ctx; (void)rsp;
}

/* Mutation req ids are STRIDED (base + i * 4096) rather than consecutive:
 * the node's in-memory dedup cache is a single-slot hash with no collision
 * handling, and consecutive req ids of one client alias to the same slot —
 * a multi-mutation push's later replies would clobber the earlier ones
 * and a retransmit could re-apply. The stride separates every mutation's
 * reply slot (local submits carry no (client, req) in the WAL op, so the
 * replicated session-row idempotence never engages for them — both wave-2
 * gaps reported). 0.0.2 A5 CORRECTION: the local path NOW stamps
 * (client, req) — the session-row idempotence ENGAGES for these pushes —
 * and "strictly-increasing per client" holds IFF the CALLER's bases
 * advance by the stride span: a push's derived reqs run base..base +
 * (n_muts-1)*4096, so the NEXT base must exceed base + (n_muts-1)*4096
 * (a 50000 -> 50010 caller fails the zombie check: 50010 <= 58192).
 * The documented caller contract; the harvest's seam catch. */
#define A_SYNC_REQ_STRIDE 4096ull

int a_sync_push(ANode* node, u32 client_id, u64 req_id, const ASyncShape* s,
                const AZSet* mut, AHlc* clock, AHlc* applied_out){
    if (!node || !s || !mut) return A_ERR_IO;
    if (mut->oom) return A_ERR_CORRUPT;
    u64 band = a_sql_band(s->table_id);
    u64 req = req_id;
    for (u32 i = 0; i < mut->n; i++){
        u64 k = mut->keys[i];
        if (k > 0xFFFFFFFFFFull) return A_ERR_CORRUPT;
        i64 w = mut->weights[i];
        if (w == 0) continue;               /* a zero row is a non-row */
        u8 op = (w > 0) ? CL_OP_PUT : CL_OP_DEL;
        u64 v = (w > 0) ? mut->vals[i] : 0;
        int rc = a_node_client_submit(node, client_id, req, op,
                                      band | k, v, NULL, push_sink, NULL);
        if (rc != A_OK) return rc;
        /* v2.1.2 (bug-hunt net-query-26): req += 4096 wraps u64 for a
         * base near A_U64_MAX — the wrapped ids collide with this
         * client's earlier session rows and retransmit idempotence (the
         * whole stride design) breaks silently. Refuse the wrap loudly;
         * the earlier submits stand (session rows keep them idempotent). */
        if (req > A_U64_MAX - A_SYNC_REQ_STRIDE) return A_ERR_TOOBIG;
        req += A_SYNC_REQ_STRIDE;
    }
    if (clock) *applied_out = *clock;       /* caller-owned stamp */
    else if (applied_out) *applied_out = 0;
    return A_OK;
}

int a_sync_conflict(const AHlc* mine, u32 my_client, u64 my_req,
                    const AHlc* theirs, u32 their_client, u64 their_req,
                    int* i_win_out){
    if (!mine || !theirs || !i_win_out) return A_ERR_IO;
    u64 m = *mine, t = *theirs;
    int win;
    if (m != t)      win = m < t;
    else if (my_client != their_client) win = my_client < their_client;
    else if (my_req != their_req)       win = my_req < their_req;
    else                                win = 0;   /* full tie: incumbent */
    *i_win_out = win;
    return A_OK;
}

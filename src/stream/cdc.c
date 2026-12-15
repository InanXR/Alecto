/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — CDC: the raft-apply hook into DBSP view maintenance.
 *
 * include/cdc.h is the frozen contract; this file pins its semantics:
 *
 * MODEL. An ACdc wraps one node's catalog and a registry of live views.
 * a_cdc_apply_batch is the apply hook the raft observer path calls for
 * every committed batch: it converts the batch's AWalOps into Z-set
 * presence deltas (+1 insert / -1 delete, a (-1,+1) pair for an update)
 * and steps every registered view's pipeline, then emits each view's
 * output delta to the subscriber. Wave 2 routing: the frozen AWalOp
 * carries no table identity (v1 rows are folded u64 keys — table routing
 * is the wave-2D tuple-key chokepoint), so EVERY op feeds EVERY view;
 * AViewDef.source_table_id is carried through to the checkpoint manifest
 * (validated on restore) and reserved for the tuple-key router.
 *
 * PER-VIEW SOURCE TRACKING. An update/delete can only be turned into a
 * correct (-1, +1) delta by knowing the row's PREVIOUS value — which the
 * post-apply database no longer holds. Each view therefore tracks its
 * OWN source state (the fold of every delta it has been fed; an AZSet of
 * (key, +1, val) rows) and converts ops against it. This makes view
 * semantics uniform: a view is incremental from its registration (or
 * restored-checkpoint) point; two views over one table registered at
 * different indices stay independently correct. The source fold is part
 * of the view's checkpoint, so a restart resumes exactly.
 *
 * APPLY-INDEX SEMANTICS. Views track a per-group high-water mark
 * last_idx[group] (raft indices are per-group). A batch with
 * apply_index <= last_idx[group] is a DUPLICATE: skipped as a no-op and
 * acknowledged A_OK (idempotent — at-least-once apply observers are
 * safe). A forward jump (apply_index > last+1) is ACCEPTED and advances
 * the resume point: the host owns feeding completeness for fresh views.
 * n_ops == 0 batches still advance the high-water (config/no-op entries
 * count as consumed history). The checkpoint persists the full per-group
 * vector; the register_view out-param returns max(last_idx[]) — exact
 * for the single-group wave-2 clusters, and the vector is what restore
 * actually uses (frozen single-u64 API limitation, reported).
 *
 * AViewDef.op_raw FORMAT (per pipeline slot i, 24 bytes at op_raw+i*24,
 * little-endian — what wave 2D's CREATE LIVE VIEW writes and this file
 * reads):
 *     [0]      u8  op_kind — must equal AViewDef.ops[i]
 *     [1..3]   u8  pad (zero)
 *     [4..7]   u32 n      — op selector: GROUP_AGG's ADbspAgg (0..4);
 *                            required 0 for every other op
 *     [8..15]  u64 p0, [16..23] u64 p1 — the raw fallback args installed
 *                            via a_dbsp_set_raw (see dbsp.c's table):
 *     FILTER   : keep iff (val & p0) == p1
 *     PROJECT  : key' = key, val' = (val + p0) ^ p1
 *     DISTINCT : p0, p1 reserved, must be 0
 *     GROUP_AGG: group = p0 ? (val & p0) : key; p1 reserved, must be 0
 *     JOIN     : left key = p0 ? (key & p0) : key; right likewise p1
 * In wave 2 all host callbacks are NULL (the SQL layer that would
 * supply them lands with wave 2D), so register_view-built pipelines
 * run these VALUE-LEVEL semantics; hosts with real callbacks build
 * ADbspNode pipelines with a_dbsp_* directly.
 *
 * CHECKPOINT FORMAT (catalog meta kind A_CAT_META_VIEW, keyed by
 * (table_id = view_id, slot on the 64-stride meta grid), chunked at 504
 * bytes per stride because v1's client path carries one u64 per submit):
 *   slot 0 (manifest, 120 bytes, little-endian):
 *     u32 magic 'ACVK', u32 version 1,
 *     u64 view_id, u64 source_table_id,
 *     u32 n_ops, u32 n_chunks,
 *     u64 payload_len,
 *     u64 last_idx[8] (per-group applied high-water),
 *     u8  op_kinds[8], u8 op_aggs[8] (agg per op, 0xFF if not GROUP_AGG)
 *   slots 64*i (i >= 1): payload chunk i-1 (raw bytes)
 *   payload stream:
 *     per pipeline op, in order: [u32 blob_len][operator state blob]
 *       (blob produced/consumed by dbsp.c's a_dbsp_encode_state /
 *        a_dbsp_restore_state)
 *     then [u32 n_src][source rows (u64 key, i64 w, u64 val)]
 * Raft applies the chunk submits in order, so the MANIFEST — written
 * LAST — is the commit point: a partially-written checkpoint reads as
 * A_ERR_CORRUPT and the host simply re-registers after the pump. The
 * v1 meta grid caps a view's checkpoint at 63 chunks x 504 B = 31,752
 * payload bytes (~1326 rows); larger views fail a_cdc_checkpoint_view
 * with A_ERR_TOOBIG until wave 2's blob-capable client path collapses
 * the grid (documented limitation, reported).
 *
 * CHECKPOINT VALIDATION. register_view refuses a persisted checkpoint
 * whose view_id / source_table_id / pipeline shape disagrees with the
 * AViewDef it was handed (A_ERR_CORRUPT, loud, never silent): a view
 * definition that changed under a live view_id is corruption, not drift.
 *
 * SUBSCRIBER. One subscription slot (last a_cdc_subscribe wins). The
 * delta z-set is valid only inside the callback (the engine's scratch);
 * every committed batch — including empty output — is delivered so
 * subscribers can track apply indices. A subscriber error aborts no
 * state (the batch is already committed raft history) but is returned
 * from a_cdc_apply_batch after all views have been stepped.
 */

#include "catalog.h"
#include "cdc.h"

/* wave-2 internal contract with dbsp.c (not in the frozen headers) */
extern void a_dbsp_set_raw(ADbspNode* nd, u64 p0, u64 p1);
extern u32  a_dbsp_encode_state(ADbspNode* nd, u8* buf, u32 cap);
extern int  a_dbsp_restore_state(ADbspNode* nd, const u8* buf, u32 len);

#define CDC_MAX_VIEWS     16
#define CDC_MAX_STAGES    9        /* pipeline depth 8 + the batch delta */
#define CDC_MAN_MAGIC     A_MAGIC('A','C','V','K')
#define CDC_MAN_VER       1u
#define CDC_MAN_LEN       120u
#define CDC_MAN_CAP       504u     /* one meta stride */
#define CDC_CHUNK_BYTES   504u     /* A_CAT_META_CHUNK_BYTES */
#define CDC_MAX_CHUNKS    64u      /* base slots 0, 64, ..., 4032 */
#define CDC_MAX_PAYLOAD   ((CDC_MAX_CHUNKS - 1) * CDC_CHUNK_BYTES)

/* ---------------- view registry ---------------- */

typedef struct AView {
    AViewDef def;
    ADbspNode* ops[8];
    u32 n_ops;
    AZSet src;                            /* source rows this view has seen */
    u64 last_idx[A_MAX_GROUPS];           /* per-group apply high-water */
    AZSet tmp[CDC_MAX_STAGES];            /* stage scratch; caps persist */
    int restored;                         /* 1: state came from the band */
} AView;

struct ACdc {
    ANode* node;                          /* wave 2D: observer plumbing */
    ACatalog* cat;
    AView* views[CDC_MAX_VIEWS];
    u32 n_views;
    ACdcDeltaFn sub_fn;
    void* sub_ctx;
};

ACdc* a_cdc_open(ANode* node, ACatalog* cat){
    if (!node || !cat) return NULL;
    ACdc* c = (ACdc*)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->node = node;
    c->cat = cat;
    return c;
}

static AView* cdc_find(ACdc* c, u64 view_id){
    for (u32 i = 0; i < c->n_views; i++)
        if (c->views[i]->def.view_id == view_id) return c->views[i];
    return NULL;
}

static void view_free(AView* v){
    if (!v) return;
    for (u32 i = 0; i < v->n_ops; i++) a_dbsp_free(v->ops[i]);
    a_zset_free(&v->src);
    for (u32 i = 0; i < CDC_MAX_STAGES; i++) a_zset_free(&v->tmp[i]);
    free(v);
}

void a_cdc_close(ACdc* c){
    if (!c) return;
    for (u32 i = 0; i < c->n_views; i++) view_free(c->views[i]);
    free(c);
}

int a_cdc_subscribe(ACdc* c, ACdcDeltaFn fn, void* ctx){
    if (!c) return A_ERR_IO;
    c->sub_fn = fn;
    c->sub_ctx = ctx;
    return A_OK;
}

/* ---------------- op_raw decode + validation ---------------- */

typedef struct RawOp { u8 kind; u32 n; u64 p0, p1; } RawOp;

static void raw_decode(const AViewDef* d, u32 i, RawOp* r){
    const u8* p = d->op_raw + i * 24;
    r->kind = p[0];
    r->n = a_get_le32(p + 4);
    r->p0 = a_get_le64(p + 8);
    r->p1 = a_get_le64(p + 16);
}

static int raw_valid(const AViewDef* d, u32 i, RawOp* r){
    raw_decode(d, i, r);
    if (r->kind != (u8)d->ops[i]) return 0;         /* shape vs args */
    switch (d->ops[i]){
        case A_DBSP_FILTER:
        case A_DBSP_PROJECT:
        case A_DBSP_JOIN:
            return r->n == 0;
        case A_DBSP_DISTINCT:
            return r->n == 0 && r->p0 == 0 && r->p1 == 0;
        case A_DBSP_GROUP_AGG:
            return r->n <= A_AGG_AVG && r->p1 == 0;
        default:
            return 0;
    }
}

/* ---------------- checkpoint: byte buffer ---------------- */

typedef struct CkBuf { u8* p; u32 len, cap; int oom; } CkBuf;

static int ck_reserve(CkBuf* b, u32 n){
    if ((u64)b->len + n <= b->cap) return A_OK;
    u32 nc = b->cap ? b->cap : 256;
    while ((u64)nc < (u64)b->len + n) nc *= 2;
    u8* np = (u8*)realloc(b->p, nc);
    if (!np){ b->oom = 1; return A_ERR_NOMEM; }
    b->p = np;
    b->cap = nc;
    return A_OK;
}

static void ck_put(CkBuf* b, const void* src, u32 n){
    if (ck_reserve(b, n) != A_OK) return;
    memcpy(b->p + b->len, src, n);
    b->len += n;
}

static void ck_put_u32(CkBuf* b, u32 v){ u8 t[4]; a_put_le32(t, v); ck_put(b, t, 4); }
static void ck_put_u64(CkBuf* b, u64 v){ u8 t[8]; a_put_le64(t, v); ck_put(b, t, 8); }

static void ck_put_rows(CkBuf* b, const AZSet* z){
    ck_put_u32(b, z->n);
    for (u32 i = 0; i < z->n; i++){
        ck_put_u64(b, z->keys[i]);
        ck_put_u64(b, (u64)z->weights[i]);
        ck_put_u64(b, z->vals[i]);
    }
}

typedef struct Rd { const u8* p; u32 len, pos; } Rd;

static int rd_take(Rd* r, u32 n){
    if ((u64)r->pos + n > r->len) return A_ERR_CORRUPT;
    return A_OK;
}
static u32 rd_u32(Rd* r){ u32 v = a_get_le32(r->p + r->pos); r->pos += 4; return v; }
static u64 rd_u64(Rd* r){ u64 v = a_get_le64(r->p + r->pos); r->pos += 8; return v; }

/* ---------------- checkpoint: write ---------------- */

static void ck_manifest(AView* v, u8* man, u32 payload_len, u32 n_chunks){
    memset(man, 0, CDC_MAN_LEN);
    u32 pos = 0;
    a_put_le32(man + pos, CDC_MAN_MAGIC); pos += 4;
    a_put_le32(man + pos, CDC_MAN_VER);   pos += 4;
    a_put_le64(man + pos, v->def.view_id); pos += 8;
    a_put_le64(man + pos, v->def.source_table_id); pos += 8;
    a_put_le32(man + pos, v->n_ops); pos += 4;
    a_put_le32(man + pos, n_chunks); pos += 4;
    a_put_le64(man + pos, payload_len); pos += 8;
    for (u32 g = 0; g < A_MAX_GROUPS; g++){ a_put_le64(man + pos, v->last_idx[g]); pos += 8; }
    /* op shape echo: used slots only (unused slots are def padding) */
    for (u32 i = 0; i < 8; i++) man[pos++] = (u8)v->def.ops[i];
    for (u32 i = 0; i < 8; i++) man[pos++] = 0xFF;
    for (u32 i = 0; i < v->n_ops; i++){
        if (v->def.ops[i] == A_DBSP_GROUP_AGG){
            RawOp r;
            raw_decode(&v->def, i, &r);
            man[112 + i] = (u8)r.n;
        }
    }
}

int a_cdc_checkpoint_view_on(ACdc* c, u64 view_id, ACatalog* cat){
    if (!c || !cat) return A_ERR_IO;
    AView* v = cdc_find(c, view_id);
    if (!v) return A_ERR_NOTFOUND;

    /* serialize: per-op state blobs, then the view's source fold */
    CkBuf pay = {0};
    for (u32 i = 0; i < v->n_ops; i++){
        u32 blen = a_dbsp_encode_state(v->ops[i], NULL, 0);
        if (blen == 0){ free(pay.p); return A_ERR_NOMEM; }
        if (ck_reserve(&pay, 4 + blen) != A_OK){ free(pay.p); return A_ERR_NOMEM; }
        a_put_le32(pay.p + pay.len, blen);
        pay.len += 4;
        if (a_dbsp_encode_state(v->ops[i], pay.p + pay.len, blen) != blen){
            free(pay.p);
            return A_ERR_NOMEM;
        }
        pay.len += blen;
    }
    if (ck_reserve(&pay, 4 + v->src.n * 24) != A_OK){ free(pay.p); return A_ERR_NOMEM; }
    ck_put_rows(&pay, &v->src);
    if (pay.oom || pay.len > CDC_MAX_PAYLOAD){
        free(pay.p);
        return pay.oom ? A_ERR_NOMEM : A_ERR_TOOBIG;   /* v1 meta-grid cap */
    }

    u32 n_chunks = (pay.len + CDC_CHUNK_BYTES - 1) / CDC_CHUNK_BYTES;
    u8 man[CDC_MAN_CAP];
    ck_manifest(v, man, pay.len, n_chunks);

    /* stale-chunk bookkeeping from the CURRENT manifest (the durable
     * previous generation — in-flight submits are the host's pump) */
    u8 old[CDC_MAN_CAP];
    u32 olen = 0;
    u32 old_chunks = 0;
    if (a_catalog_get_meta(cat, view_id, A_CAT_META_VIEW, 0, old,
                           sizeof old, &olen) == A_OK && olen == CDC_MAN_LEN){
        old_chunks = a_get_le32(old + 28);
        if (old_chunks >= CDC_MAX_CHUNKS) old_chunks = 0;   /* refuse to trust */
    }

    /* chunks first, manifest LAST: raft applies submits in order, so the
     * manifest's commit is the checkpoint's atomic publish point */
    int rc = A_OK;
    for (u32 i = 0; i < n_chunks && rc == A_OK; i++){
        u32 off = i * CDC_CHUNK_BYTES;
        u32 take = pay.len - off;
        if (take > CDC_CHUNK_BYTES) take = CDC_CHUNK_BYTES;
        rc = a_catalog_put_meta(cat, view_id, A_CAT_META_VIEW,
                               64 * (i + 1), pay.p + off, take);
    }
    if (rc == A_OK)
        rc = a_catalog_put_meta(cat, view_id, A_CAT_META_VIEW, 0,
                                man, CDC_MAN_LEN);
    for (u32 i = n_chunks; rc == A_OK && i < old_chunks; i++)
        rc = a_catalog_del_meta(cat, view_id, A_CAT_META_VIEW, 64 * (i + 1));
    free(pay.p);
    return rc;
}

int a_cdc_checkpoint_view(ACdc* c, u64 view_id){
    if (!c) return A_ERR_IO;
    return a_cdc_checkpoint_view_on(c, view_id, c->cat);
}

/* ---------------- checkpoint: read + restore ---------------- */

static int man_matches_def(const u8* man, const AViewDef* d){
    if (a_get_le32(man) != CDC_MAN_MAGIC) return 0;
    if (a_get_le32(man + 4) != CDC_MAN_VER) return 0;
    if (a_get_le64(man + 8) != d->view_id) return 0;
    if (a_get_le64(man + 16) != d->source_table_id) return 0;
    if (a_get_le32(man + 24) != d->n_ops) return 0;
    /* used slots only: the def's unused ops[] padding is not semantic */
    for (u32 i = 0; i < d->n_ops; i++){
        if (man[104 + i] != (u8)d->ops[i]) return 0;
        u8 want_agg = 0xFF;
        if (d->ops[i] == A_DBSP_GROUP_AGG){
            RawOp r;
            raw_decode(d, i, &r);
            want_agg = (u8)r.n;
        }
        if (man[112 + i] != want_agg) return 0;
    }
    return 1;
}

static int cdc_restore(ACdc* c, AView* v, u64* caught_up){
    *caught_up = 0;
    u8 man[CDC_MAN_CAP];
    u32 mlen = 0;
    int rc = a_catalog_get_meta(c->cat, v->def.view_id, A_CAT_META_VIEW, 0,
                                man, sizeof man, &mlen);
    if (rc == A_ERR_NOTFOUND) return A_OK;         /* fresh view */
    if (rc != A_OK) return rc;
    if (mlen != CDC_MAN_LEN) return A_ERR_CORRUPT;
    if (!man_matches_def(man, &v->def)) return A_ERR_CORRUPT;

    u32 payload_len = (u32)a_get_le64(man + 32);
    u32 n_chunks = a_get_le32(man + 28);
    if (payload_len > CDC_MAX_PAYLOAD) return A_ERR_CORRUPT;
    if (n_chunks != (payload_len + CDC_CHUNK_BYTES - 1) / CDC_CHUNK_BYTES)
        return A_ERR_CORRUPT;

    u8* pl = (u8*)malloc(payload_len ? payload_len : 1);
    if (!pl) return A_ERR_NOMEM;
    for (u32 i = 0; i < n_chunks; i++){
        u32 off = i * CDC_CHUNK_BYTES;
        u32 take = payload_len - off;
        if (take > CDC_CHUNK_BYTES) take = CDC_CHUNK_BYTES;
        u32 clen = 0;
        rc = a_catalog_get_meta(c->cat, v->def.view_id, A_CAT_META_VIEW,
                                64 * (i + 1), pl + off, take, &clen);
        if (rc != A_OK || clen != take){ free(pl); return A_ERR_CORRUPT; }
    }

    /* decode the operator state blobs, then the source fold */
    Rd r = { pl, payload_len, 0 };
    for (u32 i = 0; i < v->n_ops; i++){
        if (rd_take(&r, 4) != A_OK){ free(pl); return A_ERR_CORRUPT; }
        u32 blen = rd_u32(&r);
        if (rd_take(&r, blen) != A_OK){ free(pl); return A_ERR_CORRUPT; }
        rc = a_dbsp_restore_state(v->ops[i], pl + r.pos, blen);
        r.pos += blen;
        if (rc != A_OK){ free(pl); return rc; }
    }
    if (rd_take(&r, 4) != A_OK){ free(pl); return A_ERR_CORRUPT; }
    u32 n_src = rd_u32(&r);
    /* v2.1.2 (bug-hunt engine-22): n_src * 24 was a u32 multiply —
     * n_src = 0x2AAAAAAB wraps it to 8, the single wrapped rd_take
     * passed, and the row loop below (rd_u64 does no bounds check of
     * its own) walked ~17 GB past the payload, feeding garbage rows
     * into the source fold until a_zset_add's own NOMEM. The u64
     * comparison refuses CORRUPT before a single row is read; the
     * checkpoint bytes are catalog-replicated and any torn or hostile
     * chunk reaches this path on every node. */
    if ((u64)n_src * 24 > (u64)r.len - r.pos){ free(pl); return A_ERR_CORRUPT; }
    for (u32 i = 0; i < n_src; i++){
        u64 k = rd_u64(&r);
        i64 w = (i64)rd_u64(&r);
        u64 val = rd_u64(&r);
        rc = a_zset_add(&v->src, k, w, val);
        if (rc != A_OK){ free(pl); return rc; }
    }
    free(pl);
    if (r.pos != r.len) return A_ERR_CORRUPT;

    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        v->last_idx[g] = a_get_le64(man + 40 + g * 8);
    u64 mx = 0;
    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        if (v->last_idx[g] > mx) mx = v->last_idx[g];
    *caught_up = mx;
    v->restored = 1;
    return A_OK;
}

/* ---------------- register / apply ---------------- */

int a_cdc_register_view(ACdc* c, const AViewDef* def, u64* caught_up_index){
    if (!c || !def) return A_ERR_IO;
    if (def->view_id == 0 || def->view_id >= (1ull << 24))
        return A_ERR_CORRUPT;          /* catalog row-key width (v1) */
    if (def->n_ops > 8) return A_ERR_CORRUPT;

    AView* ex = cdc_find(c, def->view_id);
    if (ex){
        /* idempotent on view_id: the def must agree with the running one
         * (used slots only; unused ops[] padding is not semantic) */
        if (ex->n_ops != def->n_ops ||
            ex->def.source_table_id != def->source_table_id ||
            memcmp(ex->def.ops, def->ops, def->n_ops * sizeof(ADbspOp)) != 0 ||
            memcmp(ex->def.op_raw, def->op_raw, def->n_ops * 24) != 0)
            return A_ERR_CORRUPT;
        if (caught_up_index){
            u64 mx = 0;
            for (u32 g = 0; g < A_MAX_GROUPS; g++)
                if (ex->last_idx[g] > mx) mx = ex->last_idx[g];
            *caught_up_index = mx;
        }
        return A_OK;
    }
    if (c->n_views >= CDC_MAX_VIEWS) return A_ERR_TOOBIG;

    for (u32 i = 0; i < def->n_ops; i++){
        RawOp r;
        if (!raw_valid(def, i, &r)) return A_ERR_CORRUPT;
    }

    AView* v = (AView*)calloc(1, sizeof *v);
    if (!v) return A_ERR_NOMEM;
    v->def = *def;
    v->n_ops = def->n_ops;
    a_zset_init(&v->src);
    for (u32 i = 0; i < CDC_MAX_STAGES; i++) a_zset_init(&v->tmp[i]);

    for (u32 i = 0; i < v->n_ops; i++){
        RawOp r;
        raw_decode(def, i, &r);
        ADbspNode* nd = NULL;
        switch (def->ops[i]){
            case A_DBSP_FILTER:   nd = a_dbsp_filter(NULL, NULL); break;
            case A_DBSP_PROJECT:  nd = a_dbsp_project(NULL, NULL, NULL); break;
            case A_DBSP_DISTINCT: nd = a_dbsp_distinct(); break;
            case A_DBSP_GROUP_AGG: nd = a_dbsp_group(NULL, (ADbspAgg)r.n, NULL); break;
            case A_DBSP_JOIN:     nd = a_dbsp_join(NULL, NULL, NULL); break;
            default: break;
        }
        if (!nd){ view_free(v); return A_ERR_CORRUPT; }
        a_dbsp_set_raw(nd, r.p0, r.p1);
        v->ops[i] = nd;
    }

    u64 cu = 0;
    int rc = cdc_restore(c, v, &cu);
    if (rc != A_OK){ view_free(v); return rc; }
    c->views[c->n_views++] = v;
    if (caught_up_index) *caught_up_index = cu;
    return A_OK;
}

/* current source-row val for a key (the src fold holds one +1 row per
 * present key: puts cancel the old row before adding the new one) */
static int src_val(const AZSet* src, u64 k, u64* val){
    u32 lo = 0, hi = src->n;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        if (src->keys[mid] < k) lo = mid + 1;
        else hi = mid;
    }
    if (lo < src->n && src->keys[lo] == k){
        *val = src->vals[lo];
        return 1;
    }
    return 0;
}

int a_cdc_apply_batch(ACdc* c, u32 group, u64 apply_index,
                      const AWalOp* ops, u32 n_ops){
    if (!c) return A_ERR_IO;
    if (group >= A_MAX_GROUPS) return A_ERR_CORRUPT;
    if (n_ops > A_MAX_OPS) return A_ERR_TOOBIG;
    if (n_ops && !ops) return A_ERR_CORRUPT;
    for (u32 i = 0; i < n_ops; i++)
        if (ops[i].op != AWAL_PUT && ops[i].op != AWAL_DEL &&
            ops[i].op != AWAL_NOOP)
            return A_ERR_CORRUPT;

    int sub_err = A_OK;
    for (u32 vi = 0; vi < c->n_views; vi++){
        AView* v = c->views[vi];
        if (v->last_idx[group] >= apply_index)
            continue;                   /* duplicate/late: idempotent skip */

        /* build this view's source delta against ITS source fold */
        AZSet* d = &v->tmp[0];
        d->n = 0;
        for (u32 i = 0; i < n_ops; i++){
            const AWalOp* op = &ops[i];
            if (op->op == AWAL_NOOP) continue;
            u64 cur = 0;
            int have = src_val(&v->src, op->k, &cur);
            int rc = A_OK;
            if (op->op == AWAL_PUT){
                if (have && cur == op->v)
                    continue;                       /* no-op overwrite */
                if (have)
                    rc = a_zset_add(d, op->k, -1, cur);    /* update: -old */
                if (rc == A_OK)
                    rc = a_zset_add(d, op->k, +1, op->v);  /* insert / +new */
                if (rc == A_OK && have)
                    rc = a_zset_add(&v->src, op->k, -1, cur);
                if (rc == A_OK)
                    rc = a_zset_add(&v->src, op->k, +1, op->v);
            } else {                                     /* AWAL_DEL */
                if (!have)
                    continue;                       /* delete of absent */
                rc = a_zset_add(d, op->k, -1, cur);
                if (rc == A_OK)
                    rc = a_zset_add(&v->src, op->k, -1, cur);
            }
            if (rc != A_OK) return rc;
        }

        /* step the pipeline; a JOIN stage is fed on both ports (wave-2
         * single-source self-join; two-source joins go through
         * a_dbsp_step directly — see the file header) */
        AZSet* cur = d;
        for (u32 i = 0; i < v->n_ops; i++){
            AZSet* nxt = &v->tmp[i + 1];
            nxt->n = 0;
            int rc = a_dbsp_step(v->ops[i], 0, cur, nxt);
            if (rc == A_OK && v->def.ops[i] == A_DBSP_JOIN)
                rc = a_dbsp_step(v->ops[i], 1, cur, nxt);
            if (rc != A_OK) return rc;
            cur = nxt;
        }

        if (c->sub_fn){
            int sr = c->sub_fn(c->sub_ctx, v->def.view_id, apply_index, cur);
            if (sr != A_OK && sub_err == A_OK) sub_err = sr;
        }
        v->last_idx[group] = apply_index;
    }
    return sub_err;
}

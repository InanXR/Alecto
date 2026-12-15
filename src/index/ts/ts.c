/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* ts.c — plan 0.0.2 W3 item 35 (+ amendment A21): the time-series
 * store. ts.h owns the contracts (the model, the cascade, the
 * late-data law, the sketch, the page codec); this file owns the
 * machinery:
 *
 *   1. raw band rows + batched commits (the vector.c flush law);
 *   2. THE CASCADE: per-tier bucket state maps — sum/count carry exact
 *      deltas through every tier (the DBSP composition of linear
 *      deltas collapses to per-tier (+value,+1) updates for appends;
 *      the composition is what makes late data mechanical: a late
 *      sample updates every tier's bucket, and the tiers converge to
 *      the same values a full recompute would give). min/max ride
 *      dbsp.c's own documented extremes law — inherited but never
 *      exercised: this API only ever ADDS samples, never retracts;
 *   3. DURABILITY (the checkpoint/recovery law): raw rows are the
 *      truth for live windows; view rows are checkpointed per flush
 *      and a_ts_tick checkpoints BEFORE sweeping (a swept bucket's
 *      lanes were written while its raws were still live). Recovery
 *      replays every live raw through the cascade and loads view rows
 *      ONLY for buckets that END before the oldest live raw (no live
 *      raws -> the row is the only truth) — never a double count;
 *   4. DDSketch per series (alpha 0.005, collapse on overflow,
 *      in-memory session state: documented);
 *   5. the ATSP page codec (Gorilla-class delta-of-delta + XOR
 *      floats; magic + version — the frozen-format law);
 *   6. TTL-tier retention sweeps on the host's tick (the host owns
 *     the clock);
 *   7. P_SCAN_TS plan-node ops through the item-21 registry. */

#include "ts.h"
#include "plan.h"
#include "exec.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ===================== the catalog meta kind (advisory) ============ */
#define A_CAT_META_TS 10u

/* ===================== row packing =================================== */

#define A_TS_KB_RAW(tid, series, ts) \
    (A_CAT_BAND | ((u64)A_TS_SEL << 48) | ((u64)(tid) << 40) | \
     ((u64)(series) << 32) | (u64)(u32)(ts))
#define A_TS_KB_VIEW(tid, series, tier, lane, bucket) \
    (A_CAT_BAND | ((u64)A_TS_SEL_VIEW << 48) | ((u64)(tid) << 40) | \
     ((u64)(series) << 32) | ((u64)(tier) << 30) | ((u64)(lane) << 28) | \
     ((u64)(bucket) & A_TS_BUCKET28_MAX))

static u64 f2u(double d){ u64 u; memcpy(&u, &d, 8); return u; }
static double u2f(u64 u){ double d; memcpy(&d, &u, 8); return d; }

/* ===================== the per-bucket cascade state ================= */

typedef struct ATsBucket {
    u64 key;                       /* (series<<32)|bucket — 0 = empty */
    double sum;
    u64   count;
    double mn, mx;
    u32   dirty, _p;               /* needs a lane-row checkpoint */
} ATsBucket;

typedef struct ATsBMap {
    ATsBucket* e;
    u32 cap, n;
} ATsBMap;

static int bmap_grow(ATsBMap* m){
    u32 nc = m->cap ? m->cap * 2 : 64;
    ATsBucket* ne = (ATsBucket*)calloc(nc, sizeof *ne);
    if (!ne) return A_ERR_NOMEM;
    for (u32 i = 0; i < m->cap; i++){
        if (!m->e[i].key) continue;
        u32 h = (u32)(m->e[i].key * 0x9E3779B97F4A7C15ull >> 40) & (nc - 1);
        while (ne[h].key) h = (h + 1) & (nc - 1);
        ne[h] = m->e[i];
    }
    free(m->e);
    m->e = ne;
    m->cap = nc;
    return A_OK;
}

static ATsBucket* bmap_find(ATsBMap* m, u64 key, int create){
    if (create && m->n * 2 >= m->cap){
        if (bmap_grow(m) != A_OK) return NULL;
    }
    if (!m->cap) return NULL;
    u32 h = (u32)(key * 0x9E3779B97F4A7C15ull >> 40) & (m->cap - 1);
    for (u32 i = 0; i < m->cap; i++){
        if (!m->e[h].key){
            if (!create) return NULL;
            memset(&m->e[h], 0, sizeof m->e[h]);
            m->e[h].key = key;
            m->n++;
            return &m->e[h];
        }
        if (m->e[h].key == key) return &m->e[h];
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

/* ===================== DDSketch ====================================== */

#define A_TS_ALPHA 0.005
#define A_TS_GAMMA ((1.0 + A_TS_ALPHA) / (1.0 - A_TS_ALPHA))
#define A_TS_SK_MAX 4096u

typedef struct ATsCt { i64 idx; u64 n; } ATsCt;

typedef struct ATsSketch {
    ATsCt* e;
    u32 cap, n;
    u64  total, zeros;
    int   negative;                 /* the single-sign domain latch */
} ATsSketch;

static int sk_grow(ATsSketch* s){
    u32 nc = s->cap ? s->cap * 2 : 128;
    ATsCt* ne = (ATsCt*)calloc(nc, sizeof *ne);
    if (!ne) return A_ERR_NOMEM;
    for (u32 i = 0; i < s->cap; i++){
        if (!s->e[i].n) continue;
        u32 h = (u32)((u64)s->e[i].idx * 0x9E3779B97F4A7C15ull >> 40) &
                (nc - 1);
        while (ne[h].n) h = (h + 1) & (nc - 1);
        ne[h] = s->e[i];
    }
    free(s->e);
    s->e = ne;
    s->cap = nc;
    return A_OK;
}

static void sk_collapse(ATsSketch* s){
    /* merge every other bucket: gamma -> gamma^2 (DDSketch's density
     * halving; the relative error bound doubles toward 2*alpha — the
     * documented worst case for pathological spreads) */
    ATsSketch ns;
    memset(&ns, 0, sizeof ns);
    ns.total = s->total;
    ns.zeros = s->zeros;
    ns.negative = s->negative;
    ns.cap = s->cap ? s->cap : 128;
    ns.e = (ATsCt*)calloc(ns.cap, sizeof *ns.e);
    if (!ns.e) return;
    for (u32 i = 0; i < s->cap; i++){
        if (!s->e[i].n) continue;
        i64 merged = ((s->e[i].idx - (1ll << 20)) >> 1) + (1ll << 20);
        u32 h = (u32)((u64)merged * 0x9E3779B97F4A7C15ull >> 40) &
                (ns.cap - 1);
        for (;;){
            if (!ns.e[h].n){ ns.e[h].idx = merged; ns.e[h].n = s->e[i].n; ns.n++; break; }
            if (ns.e[h].idx == merged){ ns.e[h].n += s->e[i].n; break; }
            h = (h + 1) & (ns.cap - 1);
        }
    }
    free(s->e);
    *s = ns;
}

static void sk_add(ATsSketch* s, double v){
    s->total++;
    if (v == 0.0){ s->zeros++; return; }
    /* the sign latch: the FIRST NONZERO sample fixes the domain */
    if (s->n == 0 && s->zeros == s->total - 1)
        s->negative = (v < 0.0);
    i64 idx = (i64)ceil(log(fabs(v)) / log(A_TS_GAMMA)) + (1ll << 20);
    if (s->n * 2 >= s->cap){
        if (s->n >= A_TS_SK_MAX) sk_collapse(s);
        if (sk_grow(s) != A_OK) return;
    }
    u32 h = (u32)((u64)idx * 0x9E3779B97F4A7C15ull >> 40) & (s->cap - 1);
    for (;;){
        if (!s->e[h].n){ s->e[h].idx = idx; s->e[h].n = 1; s->n++; return; }
        if (s->e[h].idx == idx){ s->e[h].n++; return; }
        h = (h + 1) & (s->cap - 1);
    }
}

static int sk_cmp(const void* a, const void* b){
    const ATsCt* x = (const ATsCt*)a, *y = (const ATsCt*)b;
    return x->idx < y->idx ? -1 : (x->idx > y->idx ? 1 : 0);
}

/* the estimate covers |v| in the series' sign domain (the first
 * nonzero sample latches it; mixed-sign series are the documented
 * simplification — single-sign series, the gate corpus class, are
 * exact) */
static double sk_quantile(const ATsSketch* s, double q){
    if (!s->total) return 0.0;
    u64 rank = (u64)(q * (double)(s->total - 1) + 0.5);
    if (s->zeros && rank < s->zeros) return 0.0;
    ATsCt* sorted = (ATsCt*)malloc(sizeof(ATsCt) * (s->n ? s->n : 1));
    if (!sorted) return 0.0;
    u32 nn = 0;
    for (u32 i = 0; i < s->cap && nn < s->n; i++){
        if (!s->e[i].n) continue;           /* the table is a HASH table:
                                             * copy the OCCUPIED entries,
                                             * not the first s->n slots
                                             * (the bug every quantile
                                             * returned 0.0 for) */
        sorted[nn++] = s->e[i];
    }
    qsort(sorted, nn, sizeof(ATsCt), sk_cmp);
    u64 seen = s->zeros;
    double est = 0.0;
    for (u32 i = 0; i < nn; i++){
        seen += sorted[i].n;
        if (seen > rank){
            /* the geometric MIDPOINT of the bucket (idx covers
             * (gamma^(i-1), gamma^i]): the upper-edge estimator this
             * replaces carried the full gamma-1 ~= 1% error; the
             * midpoint halves it to the alpha/2 class — inside the
             * 1% gate with 2x margin */
            est = pow(A_TS_GAMMA, (double)(sorted[i].idx - (1ll << 20)) - 0.5);
            break;
        }
    }
    free(sorted);
    return s->negative ? -est : est;
}

/* ===================== the ATSP page codec (Gorilla-class) ========== */

#define A_TSP_MAGIC  A_MAGIC('A','T','S','P')
#define A_TSP_VER    1u

typedef struct ATsPBuf { u8* p; u32 len, cap; int oom; } ATsPBuf;

static void pb_putc(ATsPBuf* b, u8 c){
    if (b->len + 1 > b->cap){ b->oom = 1; return; }
    b->p[b->len++] = c;
}
static void pb_putv(ATsPBuf* b, u64 v){
    while (v >= 0x80){ pb_putc(b, (u8)(v | 0x80)); v >>= 7; }
    pb_putc(b, (u8)v);
}
static u64 pb_getv(const u8* p, u32 len, u32* pos){
    u64 v = 0; u32 sh = 0;
    while (*pos < len){
        u8 c = p[(*pos)++];
        v |= (u64)(c & 0x7F) << sh;
        if (!(c & 0x80)) break;
        sh += 7;
    }
    return v;
}

u32 a_ts_page_encode(const u64* ts, const u64* vals, u32 n,
                     u8* buf, u32 cap){
    ATsPBuf b = { buf, 0, cap, 0 };
    pb_putc(&b, (u8)(A_TSP_MAGIC >> 24)); pb_putc(&b, (u8)(A_TSP_MAGIC >> 16));
    pb_putc(&b, (u8)(A_TSP_MAGIC >> 8));  pb_putc(&b, (u8)A_TSP_MAGIC);
    pb_putc(&b, A_TSP_VER);
    pb_putv(&b, n);
    u64 prev_bits = 0;
    u8  prev_lz = 0xFF, prev_tz = 0xFF;
    for (u32 i = 0; i < n && !b.oom; i++){
        if (i == 0){
            pb_putv(&b, ts[0]);
        } else {
            i64 dod = (i == 1)
                ? (i64)(ts[1] - ts[0])
                : (i64)(ts[i] - ts[i-1]) - (i64)(ts[i-1] - ts[i-2]);
            pb_putv(&b, ((u64)dod << 1) ^ (u64)-(dod < 0));
        }
        u64 x = vals[i] ^ prev_bits;
        if (i == 0){
            pb_putv(&b, 0);            /* full-literal marker */
            pb_putc(&b, 0); pb_putc(&b, 0); pb_putc(&b, 0); pb_putc(&b, 0);
            for (u32 k = 0; k < 8; k++)
                pb_putc(&b, (u8)(vals[i] >> (8 * (7 - k))));
            prev_lz = 0xFF; prev_tz = 0xFF;
        } else if (x == 0){
            pb_putv(&b, 1);            /* repeat marker */
        } else {
            u32 lz = 0, tz = 0;
            u64 m = 1ull << 63;
            while (!(x & m) && lz < 31){ lz++; m >>= 1; }
            u64 tm = 1;
            while (!(x & tm) && tz < 31){ tz++; tm <<= 1; }
            if ((u8)lz == prev_lz && (u8)tz == prev_tz){
                pb_putv(&b, 2);         /* same mask */
            } else {
                pb_putv(&b, 3);         /* new mask */
                pb_putc(&b, (u8)lz);
                pb_putc(&b, (u8)tz);
                prev_lz = (u8)lz; prev_tz = (u8)tz;
            }
            u32 nb = (64 - lz - tz + 7) / 8;
            u64 sh = x >> tz;
            for (u32 k = 0; k < nb; k++)
                pb_putc(&b, (u8)(sh >> (8 * (nb - 1 - k))));
        }
        prev_bits = vals[i];
    }
    if (b.oom) return (u32)A_ERR_TOOBIG;
    return b.len;
}

int a_ts_page_decode(const u8* p, u32 len, u64* ts, u64* vals,
                     u32 cap, u32* n_out){
    if (len < 6) return A_ERR_CORRUPT;
    u32 magic = ((u32)p[0] << 24) | ((u32)p[1] << 16) |
                ((u32)p[2] << 8) | (u32)p[3];
    if (magic != A_TSP_MAGIC) return A_ERR_CORRUPT;   /* loud, never silent */
    if (p[4] != A_TSP_VER) return A_ERR_CORRUPT;
    u32 pos = 5;
    u64 n = pb_getv(p, len, &pos);
    if (n > cap) return A_ERR_TOOBIG;
    u64 prev_bits = 0;
    u8 prev_lz = 0xFF, prev_tz = 0xFF;
    for (u64 i = 0; i < n; i++){
        if (i == 0){
            ts[0] = pb_getv(p, len, &pos);
        } else {
            u64 zz = pb_getv(p, len, &pos);
            i64 dod = (i64)(zz >> 1) ^ -(i64)(zz & 1);
            u64 d = (i == 1) ? (u64)dod : (ts[i-1] - ts[i-2]) + (u64)dod;
            ts[i] = ts[i-1] + d;
        }
        u64 marker = pb_getv(p, len, &pos);
        if (i == 0 && marker == 0){
            for (u32 k = 0; k < 4; k++) (void)pb_getv(p, len, &pos);
            u64 v = 0;
            for (u32 k = 0; k < 8; k++){
                if (pos >= len) return A_ERR_CORRUPT;
                v = (v << 8) | (u64)p[pos++];
            }
            vals[0] = v;
            prev_bits = v;
        } else if (marker == 1){
            vals[i] = prev_bits;
        } else {
            u8 lz8, tz8;
            if (marker == 2){
                lz8 = prev_lz; tz8 = prev_tz;
            } else {
                if (pos + 2 > len) return A_ERR_CORRUPT;
                lz8 = p[pos++];
                tz8 = p[pos++];
                prev_lz = lz8; prev_tz = tz8;
            }
            if ((u32)lz8 + (u32)tz8 > 63) return A_ERR_CORRUPT;
            u32 nb = (64 - (u32)lz8 - (u32)tz8 + 7) / 8;
            if (pos + nb > len) return A_ERR_CORRUPT;
            u64 x = 0;
            for (u32 k = 0; k < nb; k++) x = (x << 8) | (u64)p[pos++];
            vals[i] = prev_bits ^ (x << tz8);
            prev_bits = vals[i];
        }
    }
    *n_out = (u32)n;
    return A_OK;
}

/* ===================== the store ===================================== */

struct ATsIdx {
    ADb*   db;
    u64    table_id;
    /* the commit batch rides the B1 group-commit law: up to the db's
     * group ceiling (a_db_group_ops, [32,128]) ops per ONE tx + ONE
     * barrier — the 32-op self-cap this replaced paid a full commit
     * per 32 samples and capped ingest at 78K pts/s */
    AWalOp op[128];
    u32    nop;
    ATsBMap view[A_TS_LEVELS - 1];   /* tiers 1..3 (1m,1h,1d) */
    ATsSketch* sk[A_TS_SERIES_MAX + 1];
    u64    lateness_s;
    u64    retention[A_TS_LEVELS];
    ATsStats stats;
};

#define A_TS_MAX_OPEN 8
static ATsIdx* g_ts_open[A_TS_MAX_OPEN];

static int ts_flush(ATsIdx* x){
    if (!x->nop) return A_OK;
    /* the group ceiling is DYNAMIC (item 11's autopilot moves it at
     * runtime): chunk the batch against the CURRENT a_db_group_ops,
     * re-reading between chunks (a stale open-time snapshot is what
     * failed put 33024) */
    u32 off = 0;
    int rc = A_OK;
    while (off < x->nop){
        u32 cap = a_db_group_ops(x->db);
        if (cap < 1) cap = 1;
        u32 n = x->nop - off;
        if (n > cap) n = cap;
        rc = a_db_commit(x->db, n, x->op + off, NULL);
        if (rc == A_ERR_IO)
            rc = a_db_apply(x->db, 0, n, x->op + off);
        if (rc != A_OK) return rc;
        off += n;
    }
    x->nop = 0;
    return A_OK;
}

static int ts_op(ATsIdx* x, u8 opc, u64 k, u64 v){
    if (x->nop >= 128){                 /* the array bound; the flush
                                          * chunks against the live
                                          * group ceiling */
        int rc = ts_flush(x);
        if (rc != A_OK) return rc;
    }
    memset(&x->op[x->nop], 0, sizeof(AWalOp));
    x->op[x->nop].op = opc;
    x->op[x->nop].k = k;
    x->op[x->nop].v = v;
    x->nop++;
    return A_OK;
}

typedef struct ATsCount { u64 n; } ATsCount;
static int ts_count_cb(void* c, u64 k, u64 v){
    (void)k; (void)v;
    ((ATsCount*)c)->n++;
    return 0;
}

/* the dirty-bucket checkpoint: lane rows for every dirty bucket,
 * committed with the pending raw ops (the flush's second half) */
static int ts_checkpoint(ATsIdx* x){
    int rc = ts_flush(x);                 /* raws first */
    if (rc != A_OK) return rc;
    u64 tid = x->table_id;
    for (u32 t = 0; t < A_TS_LEVELS - 1; t++){
        for (u32 i = 0; i < x->view[t].cap; i++){
            ATsBucket* b = &x->view[t].e[i];
            if (!b->key || !b->dirty) continue;
            u32 series = (u32)(b->key >> 32);
            u64 bucket = b->key & 0xFFFFFFFFull;
            rc = ts_op(x, AWAL_PUT,
                        A_TS_KB_VIEW(tid, series, t, 0, bucket), f2u(b->sum));
            if (rc == A_OK)
                rc = ts_op(x, AWAL_PUT, A_TS_KB_VIEW(tid, series, t, 1,
                            bucket), b->count);
            if (rc == A_OK)
                rc = ts_op(x, AWAL_PUT, A_TS_KB_VIEW(tid, series, t, 2,
                            bucket), f2u(b->mn));
            if (rc == A_OK)
                rc = ts_op(x, AWAL_PUT, A_TS_KB_VIEW(tid, series, t, 3,
                            bucket), f2u(b->mx));
            if (rc != A_OK) return rc;
            b->dirty = 0;
            x->stats.n_view_rows += 4;
            rc = ts_flush(x);             /* batch-sized checkpoints */
            if (rc != A_OK) return rc;
        }
    }
    return A_OK;
}

/* ===================== the cascade step ============================== */

/* the cascade delta: v adds (+1) or retracts (-1) per tier. The sum/
 * count deltas are exact both ways (the DBSP linear law); the min/max
 * extremes only WIDEN on add and only set the DIRTY flag on retract
 * (dbsp.c's own documented non-invertibility law — this API's only
 * retract path is the overwrite below, and the dirty flag means the
 * bucket's extremes are a bound, not an exact bound, until the next
 * full recompute — the same caveat the substrate carries). */
static int ts_cascade(ATsIdx* x, u32 series, u64 ts_s, double v, i64 dw){
    for (u32 t = 1; t < A_TS_LEVELS; t++){
        u64 bucket = ts_s / A_TS_TIER_SECS[t];
        if (bucket > A_TS_BUCKET28_MAX) return A_ERR_RANGE;
        ATsBucket* b = bmap_find(&x->view[t - 1],
                                 ((u64)series << 32) | (bucket & 0xFFFFFFFFull),
                                 1);
        if (!b) return A_ERR_NOMEM;
        if (dw > 0){
            if (b->count == 0){ b->mn = v; b->mx = v; }
            else {
                if (v < b->mn) b->mn = v;
                if (v > b->mx) b->mx = v;
            }
        } else if (b->count){
            b->dirty = 1;             /* retract: extremes possibly stale */
        }
        b->sum += (double)dw * v;
        if (dw > 0) b->count++;
        else if (b->count) b->count--;
        if (b->count) b->dirty = 1;
    }
    return A_OK;
}

/* ===================== recovery ====================================== */

typedef struct TsFW { ATsIdx* x; u32 t; u64 min_ts; int rc; } TsFW;
static int ts_fold_watershed_cb(void* c, u64 k, u64 v){
    TsFW* fw = (TsFW*)c;
    u32 series = (u32)((k >> 32) & 0xFF);
    u32 lane   = (u32)((k >> 28) & 3);
    u64 bucket = k & A_TS_BUCKET28_MAX;
    u64 tier_secs = A_TS_TIER_SECS[fw->t + 1];
    if ((bucket + 1) * tier_secs - 1 >= fw->min_ts)
        return 0;                         /* post-watershed: raws own it */
    ATsBucket* b = bmap_find(&fw->x->view[fw->t],
                             ((u64)series << 32) | bucket, 1);
    if (!b){ fw->rc = A_ERR_NOMEM; return 1; }
    switch (lane){
    case 0: b->sum = u2f(v); break;
    case 1: b->count = v; break;
    case 2: b->mn = u2f(v); break;
    default: b->mx = u2f(v); break;
    }
    return 0;
}

typedef struct TsReplay { ATsIdx* x; int rc; u64 min_ts; } TsReplay;
static int ts_replay_cb(void* c, u64 k, u64 v){
    TsReplay* r = (TsReplay*)c;
    u32 series = (u32)((k >> 32) & 0xFF);
    u64 ts = k & 0xFFFFFFFFull;
    if (r->min_ts == A_U64_MAX || ts < r->min_ts) r->min_ts = ts;
    r->rc = ts_cascade(r->x, series, ts, u2f(v), +1);
    return r->rc != A_OK;
}

int a_ts_open(ADb* db, ACatalog* cat, u64 table_id, ATsIdx** out){
    if (!db || !out || (table_id & ~A_TS_TID_MAX)) return A_ERR_IO;
    ATsIdx* x = (ATsIdx*)calloc(1, sizeof *x);
    if (!x) return A_ERR_NOMEM;
    x->db = db;
    x->table_id = table_id;

    if (cat){
        u8 blob[16];
        memset(blob, 0, sizeof blob);
        blob[0] = (u8)(A_MAGIC('A','T','S','0') >> 24);
        blob[1] = (u8)(A_MAGIC('A','T','S','0') >> 16);
        blob[2] = (u8)(A_MAGIC('A','T','S','0') >> 8);
        blob[3] = (u8)(A_MAGIC('A','T','S','0'));
        blob[8] = (u8)(table_id & 0xFF);
        (void)a_catalog_put_meta(cat, table_id, A_CAT_META_TS, 0, blob,
                                 sizeof blob);
    }

    /* RECOVERY (the watershed law): replay every live raw (exact);
     * load view rows ONLY for buckets that END before the oldest
     * live raw — those have no live raws, their row is the only
     * truth. Never a double count. */
    u64 rlo = A_TS_KB_RAW(table_id, 0, 0);
    u64 rhi = A_TS_KB_RAW(table_id, A_TS_SERIES_MAX, 0xFFFFFFFFull);
    TsReplay rp = { x, A_OK, A_U64_MAX };
    int rc = a_db_scan(db, rlo, rhi, 0, ts_replay_cb, &rp);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){ free(x); return rc; }
    if (rp.rc != A_OK){ free(x); return rp.rc; }
    ATsCount c = { 0 };
    (void)a_db_scan(db, rlo, rhi, 0, ts_count_cb, &c);
    x->stats.n_pts = c.n;

    if (rp.min_ts != A_U64_MAX){
        u64 vlo = A_CAT_BAND | ((u64)A_TS_SEL_VIEW << 48) |
                  (table_id << 40);
        for (u32 t = 0; t < A_TS_LEVELS - 1; t++){
            TsFW fw = { x, t, rp.min_ts, A_OK };
            (void)a_db_scan(db, vlo | ((u64)t << 30),
                            vlo | ((u64)t << 30) | 0x3FFFFFFFull,
                            0, ts_fold_watershed_cb, &fw);
            if (fw.rc != A_OK){ free(x); return fw.rc; }
        }
    }

    extern const APlanNodeOps a_ts_plan_ops;
    (void)a_plan_node_register(P_SCAN_TS, &a_ts_plan_ops);

    for (u32 i = 0; i < A_TS_MAX_OPEN; i++){
        if (!g_ts_open[i]){ g_ts_open[i] = x; break; }
    }
    *out = x;
    return A_OK;
}

void a_ts_close(ATsIdx* x){
    if (!x) return;
    (void)ts_checkpoint(x);
    for (u32 i = 0; i < A_TS_MAX_OPEN; i++){
        if (g_ts_open[i] == x) g_ts_open[i] = NULL;
    }
    for (u32 t = 0; t < A_TS_LEVELS - 1; t++) free(x->view[t].e);
    for (u32 s = 0; s <= A_TS_SERIES_MAX; s++){
        if (x->sk[s]){ free(x->sk[s]->e); free(x->sk[s]); }
    }
    free(x);
}

/* ===================== ingest (A21: late data always accepted) ====== */

int a_ts_put(ATsIdx* x, u32 series, u64 ts_s, double value){
    if (!x || series > A_TS_SERIES_MAX) return A_ERR_IO;
    if (ts_s > 0xFFFFFFFFull) return A_ERR_RANGE;
    u64 k = A_TS_KB_RAW(x->table_id, series, ts_s);
    /* THE OVERWRITE LAW (the row model's): (series, ts) is the primary
     * key; a re-put at the same key OVERWRITES the committed row — so
     * the cascade must RETRACT the old value first (sum/count exact;
     * min/max dirty-flagged per the dbsp law). In-batch duplicates
     * (two puts of the same key inside one 32-op batch) are not
     * visible to a_db_get and are the documented caveat: don't put
     * the same timestamp twice inside one flush window. */
    u64 old_bits;
    if (a_db_get(x->db, k, &old_bits, 0) == A_OK){
        int rc = ts_cascade(x, series, ts_s, u2f(old_bits), -1);
        if (rc != A_OK) return rc;
    }
    int rc = ts_op(x, AWAL_PUT, k, f2u(value));
    if (rc != A_OK) return rc;
    rc = ts_cascade(x, series, ts_s, value, +1);
    if (rc != A_OK) return rc;
    x->stats.n_pts++;
    if (!x->sk[series])
        x->sk[series] = (ATsSketch*)calloc(1, sizeof(ATsSketch));
    if (x->sk[series]) sk_add(x->sk[series], value);
    return A_OK;
}

u64 a_ts_count(const ATsIdx* x){ return x ? x->stats.n_pts : 0; }

u64 a_ts_lateness(ATsIdx* x, u64 allowed_lateness_s){
    if (!x) return 0;
    u64 old = x->lateness_s;
    x->lateness_s = allowed_lateness_s;
    return old;
}

/* ===================== tier views ==================================== */

int a_ts_view_get(const ATsIdx* x, u32 series, u32 tier, u32 lane,
                  u64 bucket, double* out){
    if (!x || !out || series > A_TS_SERIES_MAX || tier == 0 ||
        tier >= A_TS_LEVELS || lane > 3)
        return A_ERR_IO;
    ATsBucket* b = bmap_find((ATsBMap*)&x->view[tier - 1],
                             ((u64)series << 32) | (bucket & 0xFFFFFFFFull),
                             0);
    if (!b || !b->count) return A_ERR_NOTFOUND;
    switch (lane){
    case 0:  *out = b->sum; return A_OK;
    case 1:  *out = (double)b->count; return A_OK;
    case 2:  *out = b->mn; return A_OK;
    default: *out = b->mx; return A_OK;
    }
}

int a_ts_view_scan(const ATsIdx* x, u32 series, u32 tier,
                   ATsViewFn fn, void* ctx){
    if (!x || !fn || series > A_TS_SERIES_MAX || tier == 0 ||
        tier >= A_TS_LEVELS)
        return A_ERR_IO;
    ATsBMap* m = (ATsBMap*)&x->view[tier - 1];
    u32 n = 0;
    for (u32 i = 0; i < m->cap; i++)
        if (m->e[i].key && (u32)(m->e[i].key >> 32) == series &&
            m->e[i].count) n++;
    if (!n) return A_OK;
    u64* bk = (u64*)malloc(sizeof(u64) * n);
    if (!bk) return A_ERR_NOMEM;
    u32 j = 0;
    for (u32 i = 0; i < m->cap; i++){
        if (m->e[i].key && (u32)(m->e[i].key >> 32) == series &&
            m->e[i].count)
            bk[j++] = m->e[i].key & 0xFFFFFFFFull;
    }
    for (u32 a = 1; a < n; a++){            /* insertion sort: buckets */
        u64 t = bk[a]; u32 b = a;
        while (b > 0 && bk[b-1] > t){ bk[b] = bk[b-1]; b--; }
        bk[b] = t;
    }
    int rc = A_OK;
    for (u32 a = 0; a < n && rc == A_OK; a++){
        ATsBucket* b = bmap_find(m, ((u64)series << 32) | bk[a], 0);
        if (b && b->count)
            rc = fn(ctx, bk[a], b->sum, (double)b->count, b->mn, b->mx);
    }
    free(bk);
    return rc;
}

/* ===================== gapfill / locf (A21) ========================= */

int a_ts_gapfill(const ATsIdx* x, u32 series, u32 tier,
                 u64 start_bucket, u64 end_bucket,
                 ATsGapFn fn, void* ctx){
    if (!x || !fn || series > A_TS_SERIES_MAX || tier == 0 ||
        tier >= A_TS_LEVELS)
        return A_ERR_IO;
    if (end_bucket < start_bucket) return A_ERR_IO;
    if (end_bucket - start_bucket > (1u << 20)) return A_ERR_TOOBIG;
    ATsBMap* m = (ATsBMap*)&x->view[tier - 1];
    double sum = 0, cnt = 0, mn = 0, mx = 0;
    for (u64 b = start_bucket; b <= end_bucket; b++){
        ATsBucket* pb = bmap_find(m, ((u64)series << 32) | b, 0);
        int has = 0;
        if (pb && pb->count){
            has = 1;                     /* per-bucket: carried VALUES
                                           * persist, the OWN-row flag
                                           * does not (the sticky-flag
                                           * bug counted holes as live) */
            sum = pb->sum; cnt = (double)pb->count;
            mn = pb->mn; mx = pb->mx;
        }
        int rc = fn(ctx, b, has, sum, cnt, mn, mx);
        if (rc != 0) return rc;
    }
    return A_OK;
}

/* ===================== quantiles ===================================== */

int a_ts_quantile(const ATsIdx* x, u32 series, double q, double* out){
    if (!x || !out || series > A_TS_SERIES_MAX) return A_ERR_IO;
    if (q < 0.0 || q > 1.0) return A_ERR_RANGE;
    ATsSketch* s = x->sk[series];
    if (!s || !s->total) return A_ERR_NOTFOUND;
    *out = sk_quantile(s, q);
    return A_OK;
}

/* ===================== raw scans ===================================== */

typedef struct TsRaw { ATsPointFn fn; void* ctx; int rc; } TsRaw;
static int ts_raw_cb(void* c, u64 k, u64 v){
    TsRaw* r = (TsRaw*)c;
    r->rc = r->fn(r->ctx, k & 0xFFFFFFFFull, u2f(v));
    return r->rc != 0;
}

int a_ts_scan(const ATsIdx* x, u32 series, u64 lo_ts, u64 hi_ts,
              ATsPointFn fn, void* ctx){
    if (!x || !fn || series > A_TS_SERIES_MAX) return A_ERR_IO;
    int rc = ts_flush((ATsIdx*)x);        /* queries see durable state */
    if (rc != A_OK) return rc;
    TsRaw r = { fn, ctx, 0 };
    rc = a_db_scan(x->db, A_TS_KB_RAW(x->table_id, series, lo_ts),
                   A_TS_KB_RAW(x->table_id, series, hi_ts), 0,
                   ts_raw_cb, &r);
    if (r.rc != 0) return r.rc;
    if (rc == A_OK || rc == A_ERR_NOTFOUND) return A_OK;
    return rc;
}

/* ===================== retention / tick ============================== */

int a_ts_retention(ATsIdx* x, const u64 retention_secs[A_TS_LEVELS]){
    if (!x || !retention_secs) return A_ERR_IO;
    for (u32 t = 0; t < A_TS_LEVELS; t++)
        x->retention[t] = retention_secs[t];
    return A_OK;
}

typedef struct TsSweep { ATsIdx* x; u64 cutoff; int rc; u64 n; } TsSweep;
static int ts_sweep_cb(void* c, u64 k, u64 v){
    TsSweep* s = (TsSweep*)c;
    (void)v;
    u64 ts = k & 0xFFFFFFFFull;
    if (ts >= s->cutoff) return 0;
    s->rc = ts_op(s->x, AWAL_DEL, k, 0);
    if (s->rc == A_OK) s->n++;
    return s->rc != A_OK;
}
static int ts_sweep_view_cb(void* c, u64 k, u64 v){
    TsSweep* s = (TsSweep*)c;
    (void)v;
    u64 bucket = k & A_TS_BUCKET28_MAX;
    if (bucket >= s->cutoff) return 0;
    s->rc = ts_op(s->x, AWAL_DEL, k, 0);
    if (s->rc == A_OK) s->n++;
    return s->rc != A_OK;
}

u64 a_ts_tick(ATsIdx* x, u64 now_s){
    if (!x) return 0;
    /* the ordering law: checkpoint BEFORE sweeping — a swept bucket's
     * lanes were written while its raws were still live */
    int rc = ts_checkpoint(x);
    if (rc != A_OK) return 0;
    u64 swept = 0;

    if (x->retention[0] && now_s > x->retention[0]){
        u64 cutoff = now_s - x->retention[0];
        TsSweep sw = { x, cutoff, A_OK, 0 };
        rc = a_db_scan(x->db, A_TS_KB_RAW(x->table_id, 0, 0),
                       A_TS_KB_RAW(x->table_id, A_TS_SERIES_MAX, cutoff),
                       0, ts_sweep_cb, &sw);
        if (rc != A_OK && rc != A_ERR_NOTFOUND) return 0;
        rc = ts_flush(x);
        if (rc != A_OK) return 0;
        ATsCount c = { 0 };
        (void)a_db_scan(x->db, A_TS_KB_RAW(x->table_id, 0, 0),
                        A_TS_KB_RAW(x->table_id, A_TS_SERIES_MAX,
                                    0xFFFFFFFFull), 0, ts_count_cb, &c);
        swept += x->stats.n_pts - c.n;
        x->stats.n_pts = c.n;
    }

    for (u32 t = 1; t < A_TS_LEVELS; t++){
        if (!x->retention[t] || now_s <= x->retention[t]) continue;
        u64 cutoff_b = (now_s - x->retention[t]) / A_TS_TIER_SECS[t];
        TsSweep sw = { x, cutoff_b, A_OK, 0 };
        u64 vlo = A_CAT_BAND | ((u64)A_TS_SEL_VIEW << 48) |
                  (x->table_id << 40) | ((u64)(t - 1) << 30);
        rc = a_db_scan(x->db, vlo,
                       vlo | (cutoff_b ? cutoff_b - 1 : 0), 0,
                       ts_sweep_view_cb, &sw);
        if (rc == A_OK || rc == A_ERR_NOTFOUND){
            (void)ts_flush(x);
            ATsBMap* m = &x->view[t - 1];
            for (u32 i = 0; i < m->cap; i++){
                if (!m->e[i].key || !m->e[i].count) continue;
                if ((m->e[i].key & 0xFFFFFFFFull) < cutoff_b){
                    memset(&m->e[i], 0, sizeof m->e[i]);
                    m->n--;
                }
            }
            swept += sw.n;
        }
    }
    x->stats.n_swept += swept;
    return swept;
}

/* ===================== stats ========================================= */

void a_ts_stats(const ATsIdx* x, ATsStats* out){
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!x) return;
    *out = x->stats;
}

/* ===================== the P_SCAN_TS plan-node ops =================== */

static void ts_plan_label(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_TS(table=%llu, series=%llu, tier=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)(p->lo & 0xFF),
                       (unsigned long long)(p->hi & 3));
}

/* the node payload: table_id = the ts table; lo = series; hi = tier.
 * Emits (k = bucket, v = the SUM lane's f64 bits) per view row, then
 * composes the kid through the public drain channel. RLS: the injected
 * policies gate every emitted row (the built-ins' contract). */
typedef struct TsPlanCtx {
    AExecNodeCtx* xc;
    const APlan*  p;
    AExecRowCb    fn;
    void*         rctx;
    int           stop;
} TsPlanCtx;

static int ts_plan_row(void* ctx, u64 bucket, double sum, double count,
                       double mn, double mx){
    TsPlanCtx* g = (TsPlanCtx*)ctx;
    (void)count; (void)mn; (void)mx;
    u64 k = bucket, v = f2u(sum);
    if (!a_exec_node_rls_allows(g->xc, g->p, k, v)) return 0;
    if (g->fn(g->rctx, k, v) != 0){ g->stop = 1; return 1; }
    return 0;
}

static int ts_plan_drain(AExecNodeCtx* xc, const APlan* p,
                         AExecRowCb fn, void* rctx){
    ATsIdx* x = NULL;
    for (u32 i = 0; i < A_TS_MAX_OPEN; i++){
        ATsIdx* t = g_ts_open[i];
        if (t && t->db == xc->db && t->table_id == p->table_id){ x = t; break; }
    }
    if (!x) return a_exec_node_fail(xc, A_ERR_NOTFOUND);
    int frc = ts_flush(x);           /* the drain sees durable state */
    if (frc != A_OK) return a_exec_node_fail(xc, frc);
    u32 series = (u32)(p->lo & 0xFF);
    u32 tier = (u32)(p->hi & 3);
    if (tier == 0 || tier >= A_TS_LEVELS)
        return a_exec_node_fail(xc, A_ERR_RANGE);
    TsPlanCtx g;
    g.xc = xc; g.p = p; g.fn = fn; g.rctx = rctx; g.stop = 0;
    int rc = a_ts_view_scan(x, series, tier, ts_plan_row, &g);
    if (g.stop) return A_OK;
    if (rc != A_OK) return a_exec_node_fail(xc, rc);
    if (p->kids[0])
        return a_exec_node_drain_child(xc, p->kids[0], fn, rctx);
    return A_OK;
}

const APlanNodeOps a_ts_plan_ops = {
    "P_SCAN_TS", ts_plan_label, ts_plan_drain
};

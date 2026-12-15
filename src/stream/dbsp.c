/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — DBSP incremental view maintenance (Z-set engine).
 *
 * include/dbsp.h is the frozen contract; this file pins its semantics:
 *
 * Z-SETS. A Z-set is a finite map TUPLE -> i64 weight. Tuples are the v2
 * storage rows (u64 key, u64 val). The AZSet stores rows sorted by key,
 * ties by val, and a_zset_add MERGES rows whose full tuple (key,val) is
 * equal, accumulating weights; a row whose weight reaches 0 is dropped.
 * Tuple-keyed merging (not key-only) is what makes a (-1,+1) update of
 * one key representable: the two rows (k,-1,v_old) and (k,+1,v_new) have
 * the same key and MUST NOT cancel — they are different tuples. This is
 * the reading "Tuples are (u64 key, u64 val) rows ... keyed by the view's
 * own key selector" (dbsp.h) implies; the header's "merges by key" is
 * satisfied by the primary sort on key. a_zset_nonzero counts DISTINCT
 * KEYS present (any tuple of that key with nonzero weight counts once).
 *
 * Weight overflow (i64 add/mul) saturates to INT64_MAX/MIN and raises the
 * AZSet's oom flag: the set stays usable but is no longer exact — callers
 * check z->oom after feeding (a_dbsp_step also returns A_ERR_NOMEM when
 * any of its sets is flagged). An allocation failure drops the row being
 * added, raises oom and returns A_ERR_NOMEM.
 *
 * ALLOCATION LAW. All arrays grow by amortized doubling (a_zset_add,
 * operator state, join relations); there are no per-row allocations, so
 * the delta step does O(1) amortized allocations — the wave-2 reading of
 * the no-malloc-in-the-hot-path directive (documented deviation: callers
 * that pre-size their AZSet outs by first filling and clearing them keep
 * the hot path allocation-free after warmup).
 *
 * OPERATORS (delta-in -> delta-out, O(delta) work each):
 *   FILTER   Diagonal map: out(k,v,w) = w if pred(k,v) else nothing. The
 *            predicate is evaluated on the TUPLE ("the key's presence"),
 *            never multiplied into the weight: a row with weight -1 that
 *            passes removes the tuple from the output state. NULL pred +
 *            raw args: keep iff (val & p0) == p1 (p0=p1=0: pass-through).
 *   PROJECT  Tuple morphism: out(kf(k,v), vf(k,v), w). Collisions merge.
 *            NULL kf -> key unchanged; NULL vf -> val' = (val + p0) ^ p1
 *            ((0,0) is the identity).
 *   DISTINCT Presence clamp: out(t) = sign(in_state(t)) — each tuple
 *            present exactly once. The node keeps the accumulated input
 *            (its in_state Z-set) so a touched tuple emits
 *            sign(new)-sign(old) in {-2..+2}. "Aggregation by key with
 *            weight clamping": the Z-set's map key IS the tuple; the
 *            clamp is the sign.
 *   GROUP_AGG Per-group invertible state (n, sum, min, max, flags):
 *            n   = SUM of weights, mod 2^64,
 *            sum = SUM of weight*val, mod 2^64,
 *            min/max = u64 extremes among seen rows.
 *            Output row = (group, agg_value) with weight +1 while the
 *            group exists; PRESENCE IS n != 0. Entries are never
 *            discarded: a group parked at n==0 (all weights cancelled —
 *            possible with live negative-weight rows) keeps its
 *            accumulator so a later row that flips it present again is
 *            still exact vs a full batch recomputation. SUM/COUNT are
 *            exact under deletes (u64 arithmetic cancels); AVG =
 *            sum / n in UNSIGNED division (floor, mod-2^64 domain) —
 *            exact for the same reason. MIN/MAX are NOT invertible:
 *            a delete never shrinks them, and they are never re-derived.
 *            Chosen semantics: the extremes are kept; a group whose
 *            delta row removes a value AT the current extreme
 *            (v <= min || v >= max) is marked dirty in its flags
 *            (DIRTY bit) — the value is then potentially stale until a
 *            wave-4 recompute replaces it. Interior deletes
 *            (min < v < max) stay exact and do not set the flag. The
 *            dirty bit is carried by cdc.c's checkpoint so restore is
 *            bit-exact.
 *   JOIN     Bilinear d(A^B) = dA^B_prev + A_prev^dB + dA^dB, split
 *            across the two step ports: stepping port p first applies the
 *            delta to that side and pairs it against the OTHER side's
 *            current rows, so the emitted delta always satisfies
 *            state_after = state_before + emitted and state == L_cur^R_cur
 *            at every point (the third term materializes when the other
 *            port steps: A_cur^dB = A_prev^dB + dA^dB). Matched pair
 *            (l, r) emits tuple (join_rowkey(l.k, r.k), l.v + r.v) with
 *            weight w_l * w_r; join_rowkey is the role-asymmetric 64-bit
 *            mix mix64(mix64(l.k) ^ r.k*GOLDEN) — distinct pairs that
 *            hash-collide (about 2^-64) merge, a fixed-width-row-model
 *            limitation. NULL key fns fall back to raw args: left key =
 *            p0 ? (k & p0) : k, right key = p1 ? (k & p1) : k.
 *
 * The raw-arg pair (p0,p1) for every operator is installed AFTER
 * construction by a_dbsp_set_raw() — a non-static extension shared with
 * cdc.c (which decodes AViewDef.op_raw into it); the a_dbsp_* builder
 * defaults are p0=p1=0 (the identity semantics above).
 *
 * Callbacks are HOST contracts (dbsp.h: "must be pure"). This engine is
 * deterministic: same (state, delta) -> same output, bit for bit.
 */

#include "dbsp.h"

/* ---------------- checked arithmetic (no UB, no compiler extensions) --- */

static int chk_add_i64(i64 a, i64 b, i64* r){
    /* wrapping add in u64 (defined), then sign-flip detection */
    u64 s = (u64)a + (u64)b;
    i64 t = (i64)s;                      /* two's complement reinterpret */
    if (((a < 0) == (b < 0)) && ((a < 0) != (t < 0))) return 1;
    *r = t;
    return 0;
}

static int chk_mul_i64(i64 a, i64 b, i64* r){
    /* magnitudes |a|,|b| <= 2^63 computed overflow-free (-(a+1) dodges
     * -INT64_MIN); overflow iff |a|*|b| > INT64_MAX, except the exact
     * 2^63 with negative sign, which is INT64_MIN and representable */
    int neg = (a < 0) != (b < 0);
    u64 ma = (a < 0) ? (u64)(-(a + 1)) + 1 : (u64)a;
    u64 mb = (b < 0) ? (u64)(-(b + 1)) + 1 : (u64)b;
    u64 lim = (u64)INT64_MAX;
    if (mb != 0 && ma > lim / mb){
        u64 half = (u64)1 << 63;
        if (neg && (half % mb) == 0 && ma == half / mb){ *r = INT64_MIN; return 0; }
        return 1;
    }
    u64 m = ma * mb;                     /* <= INT64_MAX: no wrap */
    *r = neg ? -(i64)m : (i64)m;
    return 0;
}

static i64 sat_mul(i64 a, i64 b, int* overflow){
    i64 r;
    if (!chk_mul_i64(a, b, &r)){ if (overflow) *overflow = 0; return r; }
    if (overflow) *overflow = 1;
    return ((a < 0) == (b < 0)) ? INT64_MAX : INT64_MIN;
}

/* ---------------- Z-set core ---------------- */

static int zs_row_lt(u64 k1, u64 v1, u64 k2, u64 v2){
    return k1 < k2 || (k1 == k2 && v1 < v2);
}

/* first row position with (key,val) >= (k,v) */
static u32 zs_lower(const AZSet* z, u64 k, u64 v){
    u32 lo = 0, hi = z->n;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        if (zs_row_lt(z->keys[mid], z->vals[mid], k, v)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int zs_grow(AZSet* z, u32 want){
    if (z->cap >= want) return A_OK;
    u32 nc = z->cap ? z->cap : 16;
    while (nc < want) nc *= 2;
    u64* nk = (u64*)realloc(z->keys, (size_t)nc * sizeof(u64));
    if (!nk) goto fail;
    i64* nw = (i64*)realloc(z->weights, (size_t)nc * sizeof(i64));
    if (!nw) goto fail;
    u64* nv = (u64*)realloc(z->vals, (size_t)nc * sizeof(u64));
    if (!nv) goto fail;
    z->keys = nk; z->weights = nw; z->vals = nv;
    z->cap = nc;
    return A_OK;
fail:
    z->oom = 1;                          /* the failed row is not added */
    return A_ERR_NOMEM;
}

void a_zset_init(AZSet* z){
    if (z) memset(z, 0, sizeof *z);
}

void a_zset_free(AZSet* z){
    if (!z) return;
    free(z->keys);
    free(z->weights);
    free(z->vals);
    memset(z, 0, sizeof *z);
}

int a_zset_add(AZSet* z, u64 key, i64 weight, u64 val){
    if (!z) return A_ERR_IO;
    if (weight == 0) return A_OK;       /* a zero row is a non-row */
    u32 pos = zs_lower(z, key, val);
    if (pos < z->n && z->keys[pos] == key && z->vals[pos] == val){
        i64 nw;
        if (chk_add_i64(z->weights[pos], weight, &nw)){
            nw = (weight < 0) ? INT64_MIN : INT64_MAX;
            z->oom = 1;                  /* saturated: no longer exact */
        }
        if (nw == 0){
            /* weight cancelled: drop the row, keep sortedness */
            memmove(&z->keys[pos], &z->keys[pos + 1], (size_t)(z->n - pos - 1) * sizeof(u64));
            memmove(&z->weights[pos], &z->weights[pos + 1], (size_t)(z->n - pos - 1) * sizeof(i64));
            memmove(&z->vals[pos], &z->vals[pos + 1], (size_t)(z->n - pos - 1) * sizeof(u64));
            z->n--;
        } else {
            z->weights[pos] = nw;
        }
        return A_OK;
    }
    int rc = zs_grow(z, z->n + 1);
    if (rc != A_OK) return rc;
    memmove(&z->keys[pos + 1], &z->keys[pos], (size_t)(z->n - pos) * sizeof(u64));
    memmove(&z->weights[pos + 1], &z->weights[pos], (size_t)(z->n - pos) * sizeof(i64));
    memmove(&z->vals[pos + 1], &z->vals[pos], (size_t)(z->n - pos) * sizeof(u64));
    z->keys[pos] = key;
    z->weights[pos] = weight;
    z->vals[pos] = val;
    z->n++;
    return A_OK;
}

u64 a_zset_nonzero(const AZSet* z){
    if (!z) return 0;
    u64 c = 0;
    for (u32 i = 0; i < z->n; i++)
        if (i == 0 || z->keys[i] != z->keys[i - 1]) c++;
    return c;
}

/* ---------------- operator state ---------------- */

#define G_DIRTY 1u

typedef struct GRow {                    /* one group's invertible state */
    u64 g;                               /* group key (sorted, unique) */
    u64 n;                               /* SUM of weights, mod 2^64 */
    u64 sum;                             /* SUM of weight*val, mod 2^64 */
    u64 min, max;                        /* u64 extremes seen */
    u64 flags;                           /* G_DIRTY: min/max may be stale */
} GRow;

typedef struct JRow {                    /* one join-side tuple */
    u64 jk;                              /* the row's join key */
    u64 k, v;                            /* the tuple */
    i64 w;                               /* accumulated weight (!= 0) */
} JRow;

typedef struct JRel {                    /* join side: sorted by (jk,k,v) */
    JRow* rows;
    u32 n, cap;
    int oom;
} JRel;

struct ADbspNode {
    u8 kind;                             /* ADbspOp */
    u8 agg;                              /* ADbspAgg (GROUP_AGG) */
    ADbspPredFn pred;
    ADbspKeyFn kf, vf, group_of, lkey, rkey;
    void* ctx;
    u64 p0, p1;                          /* raw fallback args */
    AZSet out;                           /* accumulated output state */
    AZSet in_state;                      /* DISTINCT: accumulated input */
    GRow* gr; u32 gn, gcap;              /* GROUP_AGG state */
    JRel jl, jr;                         /* JOIN prev-input relations */
};

static ADbspNode* node_new(u8 kind){
    ADbspNode* nd = (ADbspNode*)calloc(1, sizeof *nd);
    if (!nd) return NULL;
    nd->kind = kind;
    a_zset_init(&nd->out);
    a_zset_init(&nd->in_state);
    return nd;
}

ADbspNode* a_dbsp_filter(ADbspPredFn pred, void* ctx){
    ADbspNode* nd = node_new(A_DBSP_FILTER);
    if (!nd) return NULL;
    nd->pred = pred;
    nd->ctx = ctx;
    return nd;
}

ADbspNode* a_dbsp_project(ADbspKeyFn kf, ADbspValFn vf, void* ctx){
    ADbspNode* nd = node_new(A_DBSP_PROJECT);
    if (!nd) return NULL;
    nd->kf = kf;
    nd->vf = vf;
    nd->ctx = ctx;
    return nd;
}

ADbspNode* a_dbsp_distinct(void){
    return node_new(A_DBSP_DISTINCT);
}

ADbspNode* a_dbsp_group(ADbspKeyFn group_of, ADbspAgg agg, void* ctx){
    if (agg > A_AGG_AVG) return NULL;
    ADbspNode* nd = node_new(A_DBSP_GROUP_AGG);
    if (!nd) return NULL;
    nd->group_of = group_of;
    nd->agg = (u8)agg;
    nd->ctx = ctx;
    return nd;
}

ADbspNode* a_dbsp_join(ADbspKeyFn left_key, ADbspKeyFn right_key, void* ctx){
    ADbspNode* nd = node_new(A_DBSP_JOIN);
    if (!nd) return NULL;
    nd->lkey = left_key;
    nd->rkey = right_key;
    nd->ctx = ctx;
    return nd;
}

/* raw fallback args (see file header): shared with cdc.c's AViewDef decode
 * — NOT part of the frozen include/dbsp.h surface. */
void a_dbsp_set_raw(ADbspNode* nd, u64 p0, u64 p1){
    if (!nd) return;
    nd->p0 = p0;
    nd->p1 = p1;
}

void a_dbsp_free(ADbspNode* nd){
    if (!nd) return;
    a_zset_free(&nd->out);
    a_zset_free(&nd->in_state);
    free(nd->gr);
    free(nd->jl.rows);
    free(nd->jr.rows);
    free(nd);
}

/* emit one output row to the caller's delta AND the node's state */
static int emit(ADbspNode* nd, AZSet* out, u64 k, i64 w, u64 v){
    if (w == 0) return A_OK;
    int rc = a_zset_add(&nd->out, k, w, v);
    if (rc != A_OK) return rc;
    return a_zset_add(out, k, w, v);
}

/* ---------------- FILTER ---------------- */

static int op_filter_step(ADbspNode* nd, const AZSet* in, AZSet* out){
    for (u32 i = 0; i < in->n; i++){
        u64 k = in->keys[i], v = in->vals[i];
        i64 w = in->weights[i];
        int pass = nd->pred
            ? (nd->pred(nd->ctx, k, v) != 0)
            : ((v & nd->p0) == nd->p1);
        if (!pass) continue;
        int rc = emit(nd, out, k, w, v);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ---------------- PROJECT ---------------- */

static int op_project_step(ADbspNode* nd, const AZSet* in, AZSet* out){
    for (u32 i = 0; i < in->n; i++){
        u64 k = in->keys[i], v = in->vals[i];
        i64 w = in->weights[i];
        u64 k2 = nd->kf ? nd->kf(nd->ctx, k, v) : k;
        u64 v2 = nd->vf ? nd->vf(nd->ctx, k, v) : ((v + nd->p0) ^ nd->p1);
        int rc = emit(nd, out, k2, w, v2);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ---------------- DISTINCT ---------------- */

static i64 zs_weight_of(const AZSet* z, u64 k, u64 v){
    u32 pos = zs_lower(z, k, v);
    if (pos < z->n && z->keys[pos] == k && z->vals[pos] == v)
        return z->weights[pos];
    return 0;
}

static i64 sign_i64(i64 x){ return (x > 0) - (x < 0); }

static int op_distinct_step(ADbspNode* nd, const AZSet* in, AZSet* out){
    for (u32 i = 0; i < in->n; i++){
        u64 k = in->keys[i], v = in->vals[i];
        i64 w = in->weights[i];
        i64 old = zs_weight_of(&nd->in_state, k, v);
        int rc = a_zset_add(&nd->in_state, k, w, v);
        if (rc != A_OK) return rc;
        i64 now = zs_weight_of(&nd->in_state, k, v);
        i64 os = sign_i64(old), ns = sign_i64(now);
        if (ns != os){
            rc = emit(nd, out, k, ns - os, v);
            if (rc != A_OK) return rc;
        }
    }
    return A_OK;
}

/* ---------------- GROUP_AGG ---------------- */

static u32 gr_lower(const ADbspNode* nd, u64 g){
    u32 lo = 0, hi = nd->gn;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        if (nd->gr[mid].g < g) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int gr_grow(ADbspNode* nd, u32 want){
    if (nd->gcap >= want) return A_OK;
    u32 nc = nd->gcap ? nd->gcap : 16;
    while (nc < want) nc *= 2;
    GRow* ng = (GRow*)realloc(nd->gr, (size_t)nc * sizeof(GRow));
    if (!ng) return A_ERR_NOMEM;
    nd->gr = ng;
    nd->gcap = nc;
    return A_OK;
}

static u64 group_val(u8 agg, const GRow* e){
    switch (agg){
        case A_AGG_SUM:   return e->sum;
        case A_AGG_COUNT: return e->n;
        case A_AGG_MIN:   return e->min;
        case A_AGG_MAX:   return e->max;
        default:          return e->n ? e->sum / e->n : 0;   /* AVG: unsigned floor */
    }
}

static int op_group_step(ADbspNode* nd, const AZSet* in, AZSet* out){
    for (u32 i = 0; i < in->n; i++){
        u64 k = in->keys[i], v = in->vals[i];
        i64 w = in->weights[i];
        u64 g = nd->group_of
            ? nd->group_of(nd->ctx, k, v)
            : (nd->p0 ? (v & nd->p0) : k);
        u32 pos = gr_lower(nd, g);
        int had = (pos < nd->gn) && (nd->gr[pos].g == g);
        /* old presence: an entry parked at n==0 (all weights cancelled) is
         * ABSENT even though its accumulator lives on */
        int oldp = had && (nd->gr[pos].n != 0);
        u64 oldv = oldp ? group_val(nd->agg, &nd->gr[pos]) : 0;
        int newp = 0;
        u64 newv = 0;

        if (!had){
            if (gr_grow(nd, nd->gn + 1) != A_OK) return A_ERR_NOMEM;
            memmove(&nd->gr[pos + 1], &nd->gr[pos],
                    (size_t)(nd->gn - pos) * sizeof(GRow));
            nd->gn++;
            GRow* e = &nd->gr[pos];
            e->g = g;
            e->n = (u64)w;                /* mod-2^64 accumulation */
            e->sum = (u64)w * v;
            e->min = v;
            e->max = v;
            e->flags = (w < 0) ? (u64)G_DIRTY : 0;
            newp = 1;
            newv = group_val(nd->agg, e);
        } else {
            GRow* e = &nd->gr[pos];
            e->n += (u64)w;
            e->sum += (u64)w * v;
            if (w > 0){
                if (v < e->min) e->min = v;
                if (v > e->max) e->max = v;
            } else if (v <= e->min || v >= e->max){
                /* the extreme may have just left the group: keep it and
                 * flag the group dirty (see file header) */
                e->flags |= G_DIRTY;
            }
            if (e->n == 0){
                /* entry RETAINED: the accumulator stays exact when later
                 * rows flip the group present again (negative weights can
                 * park a group at n==0 while its rows are still live);
                 * presence is purely n != 0 */
                newp = 0;
            } else {
                newp = 1;
                newv = group_val(nd->agg, e);
            }
        }

        /* the emitted pair is the group row's before/after difference */
        if (oldp && (!newp || oldv != newv)){
            int rc = emit(nd, out, g, -1, oldv);
            if (rc != A_OK) return rc;
        }
        if (newp && (!oldp || oldv != newv)){
            int rc = emit(nd, out, g, +1, newv);
            if (rc != A_OK) return rc;
        }
    }
    return A_OK;
}

/* ---------------- JOIN ---------------- */

static u64 join_rowkey(u64 lk, u64 rk){
    u64 h = a_hash_mix64(lk);
    return a_hash_mix64(h ^ (rk * 0x9E3779B97F4A7C15ull));
}

static u32 jrel_lower(const JRel* r, u64 jk, u64 k, u64 v){
    u32 lo = 0, hi = r->n;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        const JRow* x = &r->rows[mid];
        if (x->jk < jk || (x->jk == jk && (x->k < k || (x->k == k && x->v < v))))
            lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int jrel_grow(JRel* r, u32 want){
    if (r->cap >= want) return A_OK;
    u32 nc = r->cap ? r->cap : 16;
    while (nc < want) nc *= 2;
    JRow* nr = (JRow*)realloc(r->rows, (size_t)nc * sizeof(JRow));
    if (!nr) return A_ERR_NOMEM;
    r->rows = nr;
    r->cap = nc;
    return A_OK;
}

static int jrel_add(JRel* r, u64 jk, u64 k, i64 w, u64 v){
    if (w == 0) return A_OK;
    u32 pos = jrel_lower(r, jk, k, v);
    if (pos < r->n && r->rows[pos].jk == jk && r->rows[pos].k == k &&
        r->rows[pos].v == v){
        i64 nw;
        if (chk_add_i64(r->rows[pos].w, w, &nw)){
            nw = (w < 0) ? INT64_MIN : INT64_MAX;
            r->oom = 1;                  /* saturated: relation no longer exact */
        }
        if (nw == 0){
            memmove(&r->rows[pos], &r->rows[pos + 1],
                    (size_t)(r->n - pos - 1) * sizeof(JRow));
            r->n--;
        } else {
            r->rows[pos].w = nw;
        }
        return A_OK;
    }
    if (jrel_grow(r, r->n + 1) != A_OK) return A_ERR_NOMEM;
    memmove(&r->rows[pos + 1], &r->rows[pos],
            (size_t)(r->n - pos) * sizeof(JRow));
    r->rows[pos].jk = jk;
    r->rows[pos].k = k;
    r->rows[pos].v = v;
    r->rows[pos].w = w;
    r->n++;
    return A_OK;
}

static int op_join_step(ADbspNode* nd, u32 port, const AZSet* in, AZSet* out){
    JRel* mine = port ? &nd->jr : &nd->jl;
    JRel* other = port ? &nd->jl : &nd->jr;
    ADbspKeyFn kf = port ? nd->rkey : nd->lkey;
    u64 mask = port ? nd->p1 : nd->p0;

    for (u32 i = 0; i < in->n; i++){
        u64 k = in->keys[i], v = in->vals[i];
        i64 w = in->weights[i];
        u64 jk = kf ? kf(nd->ctx, k, v) : (mask ? (k & mask) : k);

        /* pair this delta row against the OTHER side's current rows */
        u32 j = jrel_lower(other, jk, 0, 0);
        for (; j < other->n && other->rows[j].jk == jk; j++){
            const JRow* r = &other->rows[j];
            u64 lk = port ? r->k : k, rk = port ? k : r->k;
            u64 lv = port ? r->v : v, rv = port ? v : r->v;
            i64 lw = port ? r->w : w, rw = port ? w : r->w;
            int ovf = 0;
            i64 ow = sat_mul(lw, rw, &ovf);
            if (ovf) mine->oom = 1;
            int rc = emit(nd, out, join_rowkey(lk, rk), ow, lv + rv);
            if (rc != A_OK) return rc;
        }
        if (jrel_add(mine, jk, k, w, v) != A_OK){
            mine->oom = 1;
            return A_ERR_NOMEM;
        }
        if (mine->oom) return A_ERR_NOMEM;
    }
    return A_OK;
}

/* ---------------- step / state ---------------- */

int a_dbsp_step(ADbspNode* nd, u32 port, const AZSet* delta_in, AZSet* out){
    if (!nd || !out || !delta_in) return A_ERR_IO;
    if (port > 1) return A_ERR_IO;
    if (nd->kind != A_DBSP_JOIN && port != 0) return A_ERR_IO;

    int rc;
    switch (nd->kind){
        case A_DBSP_FILTER:   rc = op_filter_step(nd, delta_in, out); break;
        case A_DBSP_PROJECT:  rc = op_project_step(nd, delta_in, out); break;
        case A_DBSP_DISTINCT: rc = op_distinct_step(nd, delta_in, out); break;
        case A_DBSP_GROUP_AGG: rc = op_group_step(nd, delta_in, out); break;
        case A_DBSP_JOIN:     rc = op_join_step(nd, port, delta_in, out); break;
        default: return A_ERR_CORRUPT;
    }
    if (rc != A_OK) return rc;
    if (out->oom || nd->out.oom || nd->in_state.oom ||
        nd->jl.oom || nd->jr.oom)
        return A_ERR_NOMEM;              /* flagged: no longer exact */
    return A_OK;
}

int a_dbsp_state(ADbspNode* nd, AZSet* out){
    if (!nd || !out) return A_ERR_IO;
    if (out->n == 0 && nd->out.n > 0){
        /* bulk copy into an empty caller set (grows it to fit exactly) */
        if (zs_grow(out, nd->out.n) != A_OK) return A_ERR_NOMEM;
        memcpy(out->keys, nd->out.keys, (size_t)nd->out.n * sizeof(u64));
        memcpy(out->weights, nd->out.weights, (size_t)nd->out.n * sizeof(i64));
        memcpy(out->vals, nd->out.vals, (size_t)nd->out.n * sizeof(u64));
        out->n = nd->out.n;
        return out->oom ? A_ERR_NOMEM : A_OK;
    }
    for (u32 i = 0; i < nd->out.n; i++){
        int rc = a_zset_add(out, nd->out.keys[i], nd->out.weights[i],
                            nd->out.vals[i]);
        if (rc != A_OK) return rc;
    }
    return out->oom ? A_ERR_NOMEM : A_OK;
}

/* ---------------- per-op state codec (the cdc.c checkpoint contract) -------
 * One opaque blob per pipeline node; cdc.c frames and persists it. Layout
 * (little-endian):
 *   [u8 tag][u8 pad[3]][u32 count][entries...]
 *     tag 0 FILTER/PROJECT: count rows (u64 key, i64 w, u64 val) = node->out
 *     tag 1 DISTINCT:      count rows = the node's in_state (out is derived
 *                          as the sign rows on restore)
 *     tag 2 GROUP_AGG:     count groups (u64 g, n, sum, min, max, flags)
 *                          (out is derived from the group state on restore)
 *     tag 3 JOIN:          count = |L| rows (key, w, val), then u32 |R| and
 *                          the right rows; join keys are recomputed from
 *                          the node's key fns on restore, and out is
 *                          derived by re-joining the two relations.
 * encode_state(buf==NULL, 0) is a sizing call. restore_state validates
 * strictly, rebuilds every derived structure, and is bit-exact: state ->
 * blob -> state round-trips, so a restored node produces identical output
 * deltas from identical future input. */

static u8 op_state_tag(u8 kind){
    switch (kind){
        case A_DBSP_FILTER:
        case A_DBSP_PROJECT:  return 0;
        case A_DBSP_DISTINCT: return 1;
        case A_DBSP_GROUP_AGG: return 2;
        default:              return 3;   /* JOIN */
    }
}

static void enc_row(u8* p, u64 k, i64 w, u64 v){
    a_put_le64(p, k);
    a_put_le64(p + 8, (u64)w);
    a_put_le64(p + 16, v);
}

u32 a_dbsp_encode_state(ADbspNode* nd, u8* buf, u32 cap){
    if (!nd) return 0;
    u8 tag = op_state_tag(nd->kind);
    /* v2.1.2 (bug-hunt engine-46): the sizing multiplies ran in u32 —
     * past ~179M rows (n*24 >= 2^32) the wrapped `need` under-allocated
     * the caller's buffer and the encode loop (bounded by the REAL n)
     * wrote far past it. u64 end to end; a total past the 2 GB blob
     * ceiling (half the u32 range, the machine law's own VA ceiling)
     * returns 0, which every caller maps to A_ERR_NOMEM. */
    u64 need64 = 8;
    const AZSet* rows = NULL;
    if (tag <= 1){
        rows = (tag == 0) ? &nd->out : &nd->in_state;
        need64 += (u64)rows->n * 24;
    } else if (tag == 2){
        need64 += (u64)nd->gn * 48;
    } else {
        need64 += ((u64)nd->jl.n + (u64)nd->jr.n) * 24 + 4;
    }
    if (need64 > 0x7FFFFFFFull) return 0;
    u32 need = (u32)need64;
    if (!buf) return need;
    if (cap < need) return 0;

    u8* p = buf;
    *p++ = tag;
    p[0] = p[1] = p[2] = 0; p += 3;
    if (tag <= 1){
        a_put_le32(p, rows->n); p += 4;
        for (u32 i = 0; i < rows->n; i++){
            enc_row(p, rows->keys[i], rows->weights[i], rows->vals[i]);
            p += 24;
        }
    } else if (tag == 2){
        a_put_le32(p, nd->gn); p += 4;
        for (u32 i = 0; i < nd->gn; i++){
            const GRow* e = &nd->gr[i];
            a_put_le64(p, e->g);         p += 8;
            a_put_le64(p, e->n);         p += 8;
            a_put_le64(p, e->sum);       p += 8;
            a_put_le64(p, e->min);       p += 8;
            a_put_le64(p, e->max);       p += 8;
            a_put_le64(p, e->flags);     p += 8;
        }
    } else {
        a_put_le32(p, nd->jl.n); p += 4;
        for (u32 i = 0; i < nd->jl.n; i++){
            const JRow* r = &nd->jl.rows[i];
            enc_row(p, r->k, r->w, r->v);
            p += 24;
        }
        a_put_le32(p, nd->jr.n); p += 4;
        for (u32 i = 0; i < nd->jr.n; i++){
            const JRow* r = &nd->jr.rows[i];
            enc_row(p, r->k, r->w, r->v);
            p += 24;
        }
    }
    return (u32)(p - buf);
}

/* JOIN row key on the given side (mirrors op_join_step's fallback) */
static u64 join_key_of(ADbspNode* nd, u32 port, u64 k, u64 v){
    ADbspKeyFn kf = port ? nd->rkey : nd->lkey;
    u64 mask = port ? nd->p1 : nd->p0;
    return kf ? kf(nd->ctx, k, v) : (mask ? (k & mask) : k);
}

/* rebuild the JOIN output state from the restored relations */
static int join_rebuild_out(ADbspNode* nd){
    for (u32 i = 0; i < nd->jl.n; i++){
        const JRow* l = &nd->jl.rows[i];
        u32 j = jrel_lower(&nd->jr, l->jk, 0, 0);
        for (; j < nd->jr.n && nd->jr.rows[j].jk == l->jk; j++){
            const JRow* r = &nd->jr.rows[j];
            int ovf = 0;
            i64 w = sat_mul(l->w, r->w, &ovf);
            if (ovf) nd->jl.oom = 1;
            int rc = a_zset_add(&nd->out, join_rowkey(l->k, r->k), w,
                                l->v + r->v);
            if (rc != A_OK) return rc;
        }
    }
    return A_OK;
}

int a_dbsp_restore_state(ADbspNode* nd, const u8* buf, u32 len){
    if (!nd || !buf || len < 8) return A_ERR_CORRUPT;
    u8 tag = buf[0];
    if (tag != op_state_tag(nd->kind)) return A_ERR_CORRUPT;
    u32 count = a_get_le32(buf + 4);
    u32 pos = 8;

#define TAKE(bytes) do{ if ((u64)pos + (bytes) > len) return A_ERR_CORRUPT; }while(0)

    if (tag <= 1){
        TAKE((u64)count * 24);
        for (u32 i = 0; i < count; i++){
            const u8* p = buf + pos;
            u64 k = a_get_le64(p);
            i64 w = (i64)a_get_le64(p + 8);
            u64 v = a_get_le64(p + 16);
            pos += 24;
            int rc = (tag == 0)
                ? a_zset_add(&nd->out, k, w, v)
                : a_zset_add(&nd->in_state, k, w, v);
            if (rc != A_OK) return rc;
        }
        if (tag == 1){
            /* derive the DISTINCT output: one sign row per tuple */
            for (u32 i = 0; i < nd->in_state.n; i++){
                i64 s = sign_i64(nd->in_state.weights[i]);
                if (s == 0) continue;    /* defensive: state rows are nonzero */
                int rc = a_zset_add(&nd->out, nd->in_state.keys[i], s,
                                    nd->in_state.vals[i]);
                if (rc != A_OK) return rc;
            }
        }
    } else if (tag == 2){
        TAKE((u64)count * 48);
        if (gr_grow(nd, count ? count : 1) != A_OK) return A_ERR_NOMEM;
        nd->gn = 0;
        for (u32 i = 0; i < count; i++){
            const u8* p = buf + pos;
            GRow e;
            e.g     = a_get_le64(p);
            e.n     = a_get_le64(p + 8);
            e.sum   = a_get_le64(p + 16);
            e.min   = a_get_le64(p + 24);
            e.max   = a_get_le64(p + 32);
            e.flags = a_get_le64(p + 40);
            pos += 48;
            if (i && e.g <= nd->gr[nd->gn - 1].g) return A_ERR_CORRUPT;
            nd->gr[nd->gn++] = e;   /* n==0 entries persist (see op_group_step) */
        }
        /* derive the GROUP_AGG output rows from the group state.
         * v2.1.2 (bug-hunt engine-21): presence is n != 0 — the live
         * op_group_step law. The parked n==0 rows persist in gr[] but
         * publish NO output row; publishing (g,+1,0) made the restored
         * node hold a row the live one does not, and the next step
         * double-flipped the group — restored pipelines answered
         * differently from never-restarted ones, violating the
         * bit-exact state->blob->state contract. */
        for (u32 i = 0; i < nd->gn; i++){
            const GRow* e = &nd->gr[i];
            if (!e->n) continue;          /* parked group: absent */
            int rc = a_zset_add(&nd->out, e->g, 1, group_val(nd->agg, e));
            if (rc != A_OK) return rc;
        }
    } else {
        TAKE((u64)count * 24 + 4);
        for (u32 i = 0; i < count; i++){
            const u8* p = buf + pos;
            u64 k = a_get_le64(p);
            i64 w = (i64)a_get_le64(p + 8);
            u64 v = a_get_le64(p + 16);
            pos += 24;
            u64 jk = join_key_of(nd, 0, k, v);
            if (jrel_add(&nd->jl, jk, k, w, v) != A_OK) return A_ERR_NOMEM;
        }
        u32 nR = a_get_le32(buf + pos);
        pos += 4;
        TAKE((u64)nR * 24);
        for (u32 i = 0; i < nR; i++){
            const u8* p = buf + pos;
            u64 k = a_get_le64(p);
            i64 w = (i64)a_get_le64(p + 8);
            u64 v = a_get_le64(p + 16);
            pos += 24;
            u64 jk = join_key_of(nd, 1, k, v);
            if (jrel_add(&nd->jr, jk, k, w, v) != A_OK) return A_ERR_NOMEM;
        }
        int rc = join_rebuild_out(nd);
        if (rc != A_OK) return rc;
    }
#undef TAKE
    if (pos != len) return A_ERR_CORRUPT;   /* trailing junk: loud */
    return A_OK;
}

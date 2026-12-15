/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* geo.c — plan 0.0.2 W3 item 34 (+ amendment A23): the geospatial store.
 *
 * THE PIECES (the frozen header geo.h owns the contracts; this header
 * owns the mechanisms):
 *   1. the Hilbert codec (Butz's 2D mapping, the iterative canonical
 *      form) over a 2^32 x 2^32 lattice — 32 two-bit Gray steps, u64
 *      curve positions, bijectivity + consecutive-d adjacency proven by
 *      the test at three resolutions;
 *   2. durable band rows under the catalog band's fts.c sub-selector
 *      discipline (geo owns selector 0xE0; the collision law is the
 *      bounded forward-probe documented in geo.h);
 *   3. rectangle queries: recursive cell decomposition on the curve
 *      (Abel & Mark 1990's interval enumeration; level 0..18 cells of
 *      the 36-bit key space), interval fusion under budget, and the
 *      intersection filter JIT-COMPILED through the engine's public
 *      kernel surface (a_jit_compile of an OR-of-range conjuncts on k,
 *      a_jit_call over leaf memory — mirroring exec.c's jit_leaf_cb;
 *      ZERO jit.c/exec.c edits, the item-21 registry law);
 *   4. expanding-ring kNN over contiguous curve-key ranges with the
 *      common-prefix-cell termination bound (exact: it only stops when
 *      the cell containing the whole scanned range cannot beat the kth
 *      hit — endpoint boxes are NOT sound bounds on a space-filling
 *      curve, the prefix cell is);
 *   5. P_SCAN_GEO plan-node ops registered through a_plan_node_register
 *      (the plug-in pattern: the executor runs geo nodes with no
 *      exec.c case — proven end-to-end by the registry section of
 *      test_geo).
 *
 * DISTANCE MODEL: haversine on the WGS84 sphere (R = 6,371,008.8 m) —
 * documented in geo.h; kNN RANKING uses it, geometry uses exact lattice
 * re-derivation from the packed (k,v) pair (the full u64 curve position
 * reconstructs as (cell36 << 28) | d_fine, so no precision is ever lost
 * between put and query).
 *
 * THE DISPLACEMENT ACCOUNTING (why queries stay exact): a put probes
 * k, k+1, .. k+7 for a free slot ONLY on same-cell collisions; the
 * displaced row keeps its EXACT geometry in v, and every query widens
 * interval his by A_GEO_DISPLACE_MAX and post-filters on re-derived
 * (lon,lat) — a displaced row is always scanned by its home cell's
 * interval and never admitted by a neighbor's. Same-batch collisions
 * are caught by the in-memory claimed-set (a_db_get only sees flushed
 * rows); the set clears per flush. */

#include "geo.h"
#include "plan.h"
#include "exec.h"
#include "jit.h"
#include "qlang.h"
#include "pool.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ===================== the catalog meta kind (advisory DDL mirror) ========
 * kinds 0..8 are taken (TABLE/RLS/INDEX/LEDGER/VIEW/edge/SYSVIEW/?/TRIGGER);
 * the three β-2 stores take 9/10/11 — defined in the stores' own headers
 * (the frozen catalog.h is not this wave's to edit); the meta grid law
 * (slot % 64 == 0, one blob per stride) applies unchanged. */
#define A_CAT_META_GEO 9u

/* ===================== the curve codec =================================== */

/* the iterative Butz mapping. Each level consumes the current quadrant
 * bits (rx,ry), folds its index into d's 2-bit field, and rotates the
 * remaining coordinate frame. The n-1 reflection in rot() looks global
 * but only bits BELOW the current level are read afterwards, which makes
 * it the quadrant-local transform (verified by the adjacency tests). */
static void geo_rot(u32 n, u32* x, u32* y, u32 rx, u32 ry){
    if (ry == 0){
        if (rx == 1){
            *x = n - 1 - *x;
            *y = n - 1 - *y;
        }
        u32 t = *x; *x = *y; *y = t;
    }
}

u64 a_geo_hilbert_xy(u32 x, u32 y){
    u64 d = 0;
    u32 n = 1u << 31;
    for (u64 s = (u64)1 << 31; s > 0; s >>= 1){
        u32 rx = (x & (u32)s) ? 1u : 0u;
        u32 ry = (y & (u32)s) ? 1u : 0u;
        d += s * s * (u64)((3u * rx) ^ ry);
        geo_rot(n, &x, &y, rx, ry);
    }
    return d;
}

void a_geo_xy(u64 d, u32* x, u32* y){
    u32 xx = 0, yy = 0;
    u64 t = d;
    for (u32 s = 1;; s <<= 1){
        u32 rx = (u32)(1u & (t >> 1));
        u32 ry = (u32)(1u & (t ^ rx));
        geo_rot(s, &xx, &yy, rx, ry);
        xx += s * rx;
        yy += s * ry;
        t >>= 2;
        if (s == (1u << 31)) break;
    }
    *x = xx;
    *y = yy;
}

/* degrees -> lattice: lon wraps into [-180,180); lat clamps to the poles */
static u32 geo_lon_x(double lon){
    if (lon >= 180.0) lon -= 360.0;
    if (lon < -180.0) lon += 360.0;
    double f = (lon + 180.0) * (double)(1u << 31) / 180.0;
    if (f < 0.0) f = 0.0;
    if (f > 4294967295.0) f = 4294967295.0;
    return (u32)f;
}

static u32 geo_lat_y(double lat){
    double f = (lat + 90.0) * (double)(1u << 31) / 90.0;
    if (f < 0.0) f = 0.0;
    if (f > 4294967295.0) f = 4294967295.0;
    return (u32)f;
}

u64 a_geo_hilbert(double lon, double lat){
    return a_geo_hilbert_xy(geo_lon_x(lon), geo_lat_y(lat));
}

void a_geo_unhilbert(u64 d, double* lon, double* lat){
    u32 x, y;
    a_geo_xy(d, &x, &y);
    *lon = (double)x * 180.0 / (double)(1u << 31) - 180.0;
    *lat = (double)y * 90.0 / (double)(1u << 31) - 90.0;
}

/* ===================== row packing ======================================== */

#define A_GEO_CELL_BITS 36
#define A_GEO_CELL_MAX  ((1ull << A_GEO_CELL_BITS) - 1ull)
#define A_GEO_FINE_BITS 28                       /* 36 + 28 = the u64 curve */
#define A_GEO_FINE_MAX  ((1ull << A_GEO_FINE_BITS) - 1ull)
#define A_GEO_ROW_BITS  33                       /* v: fine28|disp3|row33 */
#define A_GEO_DISP_BITS  3                        /* displacement j in 0..7 */

static u64 geo_band_tid(u64 table_id){
    return A_CAT_BAND | ((u64)A_GEO_SEL << 48) |
           ((table_id & A_GEO_TID_MAX) << A_GEO_CELL_BITS);
}

static u64 geo_k(u64 bandtid, u64 cell36){
    return bandtid | (cell36 & A_GEO_CELL_MAX);
}
/* v packs the EXACT geometry independent of the key: the fine curve
 * bits, the displacement delta (the home cell is key_cell - disp — a
 * displaced row's key cell LIES, the value never does), and the row
 * id. This is what makes displacement exact: every reader reconstructs
 * geometry from v + the key's cell minus the recorded delta. */
static u64 geo_v(u64 d64, u64 row_id, u32 disp){
    return ((d64 & A_GEO_FINE_MAX) << (A_GEO_ROW_BITS + A_GEO_DISP_BITS)) |
           ((u64)(disp & 7) << A_GEO_ROW_BITS) |
           (row_id & ((1ull << A_GEO_ROW_BITS) - 1ull));
}
static u64 geo_d_of(u64 cell36, u64 v){
    u32 disp = (u32)((v >> A_GEO_ROW_BITS) & 7);
    u64 home = cell36 >= disp ? cell36 - disp : 0;   /* belt + braces */
    return ((home & A_GEO_CELL_MAX) << A_GEO_FINE_BITS) |
           (v >> (A_GEO_ROW_BITS + A_GEO_DISP_BITS));
}
static u64 geo_row_of(u64 v){
    return v & ((1ull << A_GEO_ROW_BITS) - 1ull);
}

static double geo_lon_of(u64 d){
    u32 x, y;
    a_geo_xy(d, &x, &y);
    return (double)x * 180.0 / (double)(1u << 31) - 180.0;
}
static double geo_lat_of(u64 d){
    u32 x, y;
    a_geo_xy(d, &x, &y);
    return (double)y * 90.0 / (double)(1u << 31) - 90.0;
}

/* ===================== the store ========================================= */

struct AGeoIdx {
    ADb*   db;
    u64    table_id;
    u64    bandtid;
    /* batched commits (vector.c's vec_flush law: standalone dbs take
     * a_db_commit; raft-mode dbs fall back to a_db_apply(0)); the
     * batch rides the B1 group-commit ceiling (a_db_group_ops) —
     * ops per ONE tx + ONE barrier */
    AWalOp op[128];
    u32    nop;
    /* same-batch collision set: open-addressing u64 keys + their pending
     * values, claimed since the last flush (a_db_get cannot see
     * unflushed rows — the value is what makes re-puts idempotent) */
    u64*   claimed;
    u64*   claimed_val;
    u32    nclaimed, capclaimed;
    u64    n_pts;
    AGeoStats stats;
    struct AJit* jit;                 /* compiled-filter arena (lazy) */
};

/* the open-store registry (the plan-ops lookup; single-threaded engine) */
#define A_GEO_MAX_OPEN 8
static AGeoIdx* g_geo_open[A_GEO_MAX_OPEN];

static int geo_flush(AGeoIdx* x){
    /* the group ceiling is DYNAMIC (item 11's autopilot): chunk the
     * batch against the CURRENT a_db_group_ops */
    u32 off = 0;
    int rc = A_OK;
    while (off < x->nop){
        u32 cap = a_db_group_ops(x->db);
        if (cap < 1) cap = 1;
        u32 n = x->nop - off;
        if (n > cap) n = cap;
        rc = a_db_commit(x->db, n, x->op + off, NULL);
        if (rc == A_ERR_IO)               /* raft-mode db: no own WAL */
            rc = a_db_apply(x->db, 0, n, x->op + off);
        if (rc != A_OK) return rc;
        off += n;
    }
    x->nop = 0;
    /* the claimed keys are durable rows now — CLEAR the table, not
     * just the count (stale slots would wedge the probe loop and
     * phantom-take live keys: the bug the 4000-put hang caught) */
    if (x->nclaimed && x->claimed)
        memset(x->claimed, 0, (size_t)x->capclaimed * sizeof(u64));
    x->nclaimed = 0;
    return rc;
}

static int geo_op(AGeoIdx* x, u8 opc, u64 k, u64 v){
    if (x->nop >= 128){                 /* the array bound; the flush
                                          * chunks against the live
                                          * group ceiling */
        int rc = geo_flush(x);
        if (rc != A_OK) return rc;
    }
    memset(&x->op[x->nop], 0, sizeof(AWalOp));
    x->op[x->nop].op = opc;
    x->op[x->nop].k = k;
    x->op[x->nop].v = v;
    x->nop++;
    return A_OK;
}

/* claimed-set: linear-probe u64 hash table (slot holds key+1; 0 = empty),
 * with the pending value riding a parallel array */
static int geo_claimed_grow(AGeoIdx* x, u32 want){
    u32 nc = x->capclaimed ? x->capclaimed * 2 : 256;
    while (nc < want) nc *= 2;
    u64* nb = (u64*)calloc(nc, sizeof(u64));
    u64* nv = (u64*)malloc(nc * sizeof(u64));
    if (!nb || !nv){ free(nb); free(nv); return A_ERR_NOMEM; }
    for (u32 i = 0; i < x->capclaimed; i++){
        u64 kk = x->claimed[i];
        if (!kk) continue;
        u32 h = (u32)((kk * 0x9E3779B97F4A7C15ull) >> 40) & (nc - 1);
        while (nb[h]) h = (h + 1) & (nc - 1);
        nb[h] = kk;
        nv[h] = x->claimed_val[i];
    }
    free(x->claimed);
    free(x->claimed_val);
    x->claimed = nb;
    x->claimed_val = nv;
    x->capclaimed = nc;
    return A_OK;
}

static int geo_claimed_has(const AGeoIdx* x, u64 k, u64* v_out){
    if (!x->capclaimed) return 0;
    u32 h = (u32)(((k + 1) * 0x9E3779B97F4A7C15ull) >> 40) &
            (x->capclaimed - 1);
    for (u32 i = 0; i < x->capclaimed; i++){
        u64 kk = x->claimed[h];
        if (!kk) return 0;
        if (kk == k + 1){
            if (v_out) *v_out = x->claimed_val[h];
            return 1;
        }
        h = (h + 1) & (x->capclaimed - 1);
    }
    return 0;
}

static int geo_claimed_add(AGeoIdx* x, u64 k, u64 v){
    if (x->nclaimed * 2 >= x->capclaimed){
        int rc = geo_claimed_grow(x, x->nclaimed * 2 + 1);
        if (rc != A_OK) return rc;
    }
    u32 h = (u32)(((k + 1) * 0x9E3779B97F4A7C15ull) >> 40) &
            (x->capclaimed - 1);
    while (x->claimed[h]){
        if (x->claimed[h] == k + 1) return A_OK;
        h = (h + 1) & (x->capclaimed - 1);
    }
    x->claimed[h] = k + 1;
    x->claimed_val[h] = v;
    x->nclaimed++;
    return A_OK;
}

/* is this key a live or pending row? (v_out = the row value, if any) */
static int geo_key_taken(AGeoIdx* x, u64 k, u64* v_out){
    u64 v;
    if (a_db_get(x->db, k, &v, 0) == A_OK){
        if (v_out) *v_out = v;
        return 1;
    }
    if (geo_claimed_has(x, k, v_out)) return 1;
    return 0;
}

typedef struct GeoCount { u64 n; } GeoCount;
static int geo_count_cb(void* c, u64 k, u64 v){
    (void)k; (void)v;
    ((GeoCount*)c)->n++;
    return 0;
}

/* ===================== lifecycle ========================================= */

int a_geo_open(ADb* db, ACatalog* cat, u64 table_id, AGeoIdx** out){
    if (!db || !out || (table_id & ~A_GEO_TID_MAX)) return A_ERR_IO;
    AGeoIdx* x = (AGeoIdx*)calloc(1, sizeof *x);
    if (!x) return A_ERR_NOMEM;
    x->db = db;
    x->table_id = table_id;
    x->bandtid = geo_band_tid(table_id);

    GeoCount gc = { 0 };
    int rc = a_db_scan(db, x->bandtid, x->bandtid | A_GEO_CELL_MAX, 0,
                       geo_count_cb, &gc);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){ free(x); return rc; }
    x->n_pts = gc.n;

    /* the advisory DDL mirror (the vector.h contract: best effort; the
     * in-band rows are the truth, a refused mirror never fails open) */
    if (cat){
        u8 blob[16];
        memset(blob, 0, sizeof blob);
        blob[0] = (u8)(A_MAGIC('A','G','E','O') >> 24);
        blob[1] = (u8)(A_MAGIC('A','G','E','O') >> 16);
        blob[2] = (u8)(A_MAGIC('A','G','E','O') >> 8);
        blob[3] = (u8)(A_MAGIC('A','G','E','O'));
        blob[8] = (u8)(table_id & 0xFF);
        blob[9] = (u8)(table_id >> 8);
        (void)a_catalog_put_meta(cat, table_id, A_CAT_META_GEO, 0, blob,
                                 sizeof blob);
    }

    /* the item-21 plug-in: register P_SCAN_GEO ops for this process.
     * First owner wins (a test binary may have registered its own —
     * test_planner_v2's proof does): A_ERR_BUSY is tolerated and the C
     * API stays fully functional (documented in geo.h). */
    extern const APlanNodeOps a_geo_plan_ops;
    (void)a_plan_node_register(P_SCAN_GEO, &a_geo_plan_ops);

    for (u32 i = 0; i < A_GEO_MAX_OPEN; i++){
        if (!g_geo_open[i]){ g_geo_open[i] = x; break; }
    }
    *out = x;
    return A_OK;
}

void a_geo_close(AGeoIdx* x){
    if (!x) return;
    (void)geo_flush(x);
    for (u32 i = 0; i < A_GEO_MAX_OPEN; i++){
        if (g_geo_open[i] == x) g_geo_open[i] = NULL;
    }
    if (x->jit) a_jit_free(x->jit);
    free(x->claimed);
    free(x->claimed_val);
    free(x);
}

/* ===================== writes =========================================== */

int a_geo_put(AGeoIdx* x, double lon, double lat, u64 row_id){
    if (!x || row_id >= (1ull << A_GEO_ROW_BITS)) return A_ERR_RANGE;
    u64 d = a_geo_hilbert(lon, lat);
    u64 cell = d >> A_GEO_FINE_BITS;
    for (u32 j = 0; j < A_GEO_DISPLACE_MAX; j++){
        u64 k = geo_k(x->bandtid, cell + j);
        u64 v_old = 0;
        int taken = geo_key_taken(x, k, &v_old);
        u64 want = geo_v(d, row_id, j);
        if (taken && v_old == want) return A_OK;   /* idempotent re-put */
        if (taken) continue;
        int rc = geo_claimed_add(x, k, want);
        if (rc != A_OK) return rc;
        rc = geo_op(x, AWAL_PUT, k, want);
        if (rc != A_OK) return rc;
        x->n_pts++;
        if (j) x->stats.n_collisions++;
        x->stats.n_rows_put++;
        return A_OK;
    }
    return A_ERR_BUSY;                /* the collision law: loud, bounded */
}

int a_geo_del(AGeoIdx* x, double lon, double lat, u64 row_id){
    if (!x) return A_ERR_IO;
    int rc = geo_flush(x);            /* del sees the durable state */
    if (rc != A_OK) return rc;
    u64 d = a_geo_hilbert(lon, lat);
    u64 cell = d >> A_GEO_FINE_BITS;
    for (u32 j = 0; j < A_GEO_DISPLACE_MAX; j++){
        u64 k = geo_k(x->bandtid, cell + j);
        u64 v;
        if (a_db_get(x->db, k, &v, 0) != A_OK) continue;
        if (v != geo_v(d, row_id, j)) continue;
        rc = geo_op(x, AWAL_DEL, k, 0);
        if (rc != A_OK) return rc;
        x->n_pts--;
        return geo_flush(x);          /* del flushes: the count stays honest */
    }
    return A_ERR_NOTFOUND;
}

u64 a_geo_count(AGeoIdx* x){ return x ? x->n_pts : 0; }

void a_geo_stats(const AGeoIdx* x, AGeoStats* out){
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!x) return;
    out->n_pts = x->n_pts;
    out->n_rows_put = x->stats.n_rows_put;
    out->n_collisions = x->stats.n_collisions;
}

/* ===================== haversine (the ranking metric) ==================== */

static double geo_hav(double lon0, double lat0, double lon1, double lat1){
    static const double R = 6371008.8;
    double p0 = lat0 * (M_PI / 180.0), p1 = lat1 * (M_PI / 180.0);
    double dp = (lat1 - lat0) * (M_PI / 180.0);
    double dl = (lon1 - lon0) * (M_PI / 180.0);
    double s1 = sin(dp * 0.5), s2 = sin(dl * 0.5);
    double h = s1 * s1 + cos(p0) * cos(p1) * s2 * s2;
    if (h > 1.0) h = 1.0;
    return 2.0 * R * asin(sqrt(h));
}

/* ===================== rect -> curve intervals =========================== */

typedef struct GeoRect { u32 x0, y0, x1, y1; } GeoRect;   /* lattice [x0,x1] */

typedef struct GeoIv { u64 lo, hi; u8 exact; } GeoIv;

#define A_GEO_MAX_IV 512u
#define A_GEO_EDGE_CELLS 64u        /* the adaptive depth cap: a rect's
                                     * edge may cross at most this many
                                     * cells at the decomposition level */

typedef struct GeoDecomp {
    GeoRect r;
    GeoIv  iv[A_GEO_MAX_IV];
    u32    niv;
    u32    overflow;
    u32    visits;                 /* the recursion budget meter */
    u32    budget;
    u32    Lstop;                  /* inside cells stop here (coarse)  */
    u32    Lbound;                 /* boundary cells stop here (fine) */
    u64    minlo, maxhi;           /* the TRUE emission bound (any pass) */
} GeoDecomp;

/* the level-L cell (prefix p, 2L bits) is one supercell of the 2^L x 2^L
 * sub-grid: its corner is the full walk applied to the zero-extended
 * prefix p<<(64-2L) — the walk's FIRST 32-L iterations read zeros and
 * their coordinate swaps are LOAD-BEARING (they rotate the sub-grid
 * frame; the original L-iteration shortcut dropped them and
 * misclassified cells) — and the cell square is the 2^(32-L) supercell
 * containing that corner.
 *
 * THE ENDPOINT TRAP (the first bug here): the sub-curve's d-range
 * endpoints decode to the ENTRY and EXIT corners — ADJACENT corners,
 * one axis collapses. The corner walk is the sound construction. */
static void geo_cell_square(u64 p, u32 L,
                            u32* x0, u32* y0, u32* x1, u32* y1){
    if (L == 0){
        *x0 = 0; *y0 = 0; *x1 = 0xFFFFFFFFu; *y1 = 0xFFFFFFFFu;
        return;
    }
    u32 X, Y;
    a_geo_xy(p << (64 - 2 * (u64)L), &X, &Y);
    u32 sh = 32 - L;
    u32 side = (1u << sh) - 1u;
    *x0 = (X >> sh) << sh;
    *y0 = (Y >> sh) << sh;
    *x1 = *x0 | side;
    *y1 = *y0 | side;
}

/* classify: 0 = disjoint, 1 = partial, 2 = cell inside rect */
static int geo_classify(const GeoRect* r, u32 x0, u32 y0, u32 x1, u32 y1){
    if (x1 < r->x0 || x0 > r->x1 || y1 < r->y0 || y0 > r->y1) return 0;
    if (x0 >= r->x0 && x1 <= r->x1 && y0 >= r->y0 && y1 <= r->y1) return 2;
    return 1;
}

static void geo_emit(GeoDecomp* D, u64 lo, u64 hi, int exact);
static void geo_fuse(GeoIv* iv, u32* niv, u32 want);

static void geo_emit(GeoDecomp* D, u64 lo, u64 hi, int exact){
    /* the TRUE bound accumulates on every emission — even fused ones —
     * so the fallback is the union of everything the rect touched,
     * not the (unsound) four-corner box: interior curve extremes can
     * lie beyond any corner (the regression the mid-size rects
     * caught) */
    if (lo < D->minlo) D->minlo = lo;
    if (hi > D->maxhi) D->maxhi = hi;
    if (D->niv && lo == D->iv[D->niv - 1].hi + 1 &&
        !!D->iv[D->niv - 1].exact == !!exact){
        /* extend the previous run. SAME-EXACTNESS ONLY: a boundary
         * sliver (exact=0) must never merge into an inside run and
         * clear its flag — the mixed merge this replaced turned
         * every Europe curve pass into one non-exact run and checked
         * all 27K interior rows (the checked==seen smoking gun) */
        D->iv[D->niv - 1].hi = hi;
        return;
    }
    if (D->niv == A_GEO_MAX_IV){
        /* ONLINE FUSION: the list self-compacts by the smallest gap
         * before appending — the drop-on-overflow path this replaces
         * LOST emitted cells (unsound: unscanned), and Europe's 600+
         * runs fell to the one-interval whole-extent fallback where
         * every row paid the geometry check (68ms) */
        geo_fuse(D->iv, &D->niv, A_GEO_MAX_IV - 1);
    }
    D->iv[D->niv].lo = lo;
    D->iv[D->niv].hi = hi;
    D->iv[D->niv].exact = (u8)(exact ? 1 : 0);
    D->niv++;
}

/* the adaptive decomposition level: a rect's edge may cross at most
 * A_GEO_EDGE_CELLS cells at the stop level, so wide rects decompose at
 * coarser cells (their partial cells become bounded supersets instead
 * of thousand-leaf descents — the 31ms equatorial band's fix). Small
 * rects run at full level-18 resolution. */
static u32 geo_level_stop(const GeoRect* r){
    u64 w = (u64)r->x1 - r->x0 + 1;
    u64 h = (u64)r->y1 - r->y0 + 1;
    u64 m = w > h ? w : h;
    u32 mb = 0;
    while (m >>= 1) mb++;                    /* floor(log2 m) */
    u32 L = 32 + 6;                           /* side(L)=2^(32-L) */
    L = (mb >= 6) ? (38 - mb) : 32;           /* 32-L >= m/64 */
    if (L < 1) L = 1;
    if (L > 18) L = 18;
    return L;
}

static void geo_descend(GeoDecomp* D, u64 p, u32 L){
    if (++D->visits > D->budget){
        /* the budget law: a partial cell beyond the budget emits as a
         * superset (safe — the exact-geometry post-filter owns
         * admission); the recursion can never run away on thin
         * wide rects (the bug the 31ms equatorial band exposed) */
        u64 shift = A_GEO_CELL_BITS - 2 * (u64)L;
        geo_emit(D, p << shift, ((p + 1) << shift) - 1, 0);
        return;
    }
    u32 x0, y0, x1, y1;
    geo_cell_square(p, L, &x0, &y0, &x1, &y1);
    int c = geo_classify(&D->r, x0, y0, x1, y1);
    if (c == 0) return;
    if (c == 2 || L >= D->Lbound || L == 18){
        /* inside cells (c==2) emit the moment they classify inside —
         * their rows are EXACT and never pay the geometry check; only
         * boundary cells descend, to Lbound (4 levels finer than the
         * old single stop, so the CHECKED strip is a thin rim instead
         * of a fat slab — the 16.7ms Europe rect's fix). The single
         * Lstop this replaced also caught PARTIAL cells and kept the
         * whole boundary at 2.8° slabs. */
        u64 shift = A_GEO_CELL_BITS - 2 * (u64)L;
        geo_emit(D, p << shift, ((p + 1) << shift) - 1, c == 2);
        return;
    }
    for (u32 q = 0; q < 4; q++)
        geo_descend(D, (p << 2) | q, L + 1);
}

/* the interval budget law: fuse the pair with the smallest gap until the
 * list fits (fused ranges cover undecomposed gaps — the post-filter
 * keeps them exact, so the fused interval is never "exact") */
static void geo_fuse(GeoIv* iv, u32* niv, u32 want){
    while (*niv > want){
        u32 best = 0;
        u64 bg = A_U64_MAX;
        for (u32 i = 0; i + 1 < *niv; i++){
            u64 g = iv[i + 1].lo - iv[i].hi;      /* emitted sorted */
            if (g < bg){ bg = g; best = i; }
        }
        iv[best].hi = iv[best + 1].hi;
        iv[best].exact = 0;
        memmove(&iv[best + 1], &iv[best + 2],
                (*niv - best - 2) * sizeof(GeoIv));
        (*niv)--;
    }
}

/* ===================== the intersection filter (JIT-compiled) ============ */

/* exec.c's jit_leaf_cb shape, driven from geo: the compiled kernel
 * evaluates interval membership over leaf memory and star-captures the
 * survivors; exact geometry confirms in C for the rows that need it.
 *
 * THE EXACT-INTERVAL RULE (why most rows skip the geometry check): an
 * interval emitted from a fully-inside cell is exact — every key in
 * [lo+DISP, hi-DISP] holds a row whose HOME cell lies inside the
 * interval's inside-rect cells. Only the displacement fringes (a key
 * near lo can be a row displaced up from below; a near-hi key can be
 * the widened tail) and partial-cell intervals pay the unhilbert.
 * This is what keeps whole-world and big-city rects off the per-row
 * decode path (the 100ms -> sub-ms class move at 1M points). */
typedef struct GeoScan {
    const GeoRect* rects;      /* 1 or 2 (dateline split) */
    u32       nrects;
    AGeoRowFn fn;
    void*     ctx;
    u64       nseen;
    u64       nchecked;                /* rows that paid the full check */
    const GeoIv* iv;                   /* the admission rules */
    u32       niv;
    AJitFn    jf;              /* set when the compiled path is live */
    u64*      sk;
    u64*      sv;
} GeoScan;

/* admission: returns 1 with d64_out set when the row is in-rect.
 * The interval locate is a BINARY SEARCH (sorted list). The geometry
 * check works in LATTICE space directly — a_geo_xy yields the lattice
 * point and the rect already lives in lattice (the degree round-trip
 * this replaces paid two full walks per checked row). The hit carries
 * the exact curve position; degrees are the caller's choice. */
static int geo_row_admit(GeoScan* g, u64 k, u64 v, u64* d64_out){
    u64 cell = k & A_GEO_CELL_MAX;
    u32 lo = 0, hi = g->niv;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        if (cell < g->iv[mid].lo) hi = mid;
        else if (cell > g->iv[mid].hi) lo = mid + 1;
        else {
            const GeoIv* iv = &g->iv[mid];
            u64 d = geo_d_of(cell, v);
            if (iv->exact &&
                cell >= iv->lo + A_GEO_DISPLACE_MAX &&
                cell + A_GEO_DISPLACE_MAX <= iv->hi){
                *d64_out = d;         /* check-free: home cell inside */
                return 1;
            }
            g->nchecked++;
            u32 X, Y;
            a_geo_xy(d, &X, &Y);
            for (u32 j = 0; j < g->nrects; j++){
                const GeoRect* r = &g->rects[j];
                if (X >= r->x0 && X <= r->x1 && Y >= r->y0 && Y <= r->y1){
                    *d64_out = d;
                    return 1;
                }
            }
            return 0;
        }
    }
    return 0;
}

static int geo_leaf_exact(void* c, APage* leaf, u32 from, u32 to){
    GeoScan* g = (GeoScan*)c;
    u64* keys = an_keys(leaf);
    u64* vals = an_vals(leaf);
    for (u32 i = from; i < to; i++){
        u64 d = 0;
        if (!geo_row_admit(g, keys[i], vals[i], &d)) continue;
        g->nseen++;
        if (g->fn(g->ctx, geo_row_of(vals[i]), d) != 0) return 1;
    }
    return 0;
}

static int geo_leaf_jit(void* c, APage* leaf, u32 from, u32 to){
    GeoScan* g = (GeoScan*)c;
    AQOut o;
    a_qout_init(&o);
    o.star_k = g->sk;
    o.star_v = g->sv;
    o.star_cap = A_EXEC_BATCH;
    a_jit_call(&g->jf, an_keys(leaf) + from, an_vals(leaf) + from,
               to - from, &o);
    for (u64 i = 0; i < o.nmatch; i++){
        u64 d = 0;
        if (!geo_row_admit(g, o.star_k[i], o.star_v[i], &d)) continue;
        g->nseen++;
        if (g->fn(g->ctx, geo_row_of(o.star_v[i]), d) != 0) return 1;
    }
    return 0;
}

/* hand-build (k>=a AND k<=b) OR (...) — the v1-lowerable subset */
static AExpr* geo_ex_new(u8 type, u8 op, u64 num){
    AExpr* e = (AExpr*)calloc(1, sizeof *e);
    if (e){ e->type = type; e->op = op; e->num = num; }
    return e;
}
static AExpr* geo_ex_bin(u8 op, AExpr* l, AExpr* r){
    AExpr* e = (AExpr*)calloc(1, sizeof *e);
    if (e){ e->type = EX_BIN; e->op = op; e->l = l; e->r = r; }
    return e;
}
static void geo_expr_free(AExpr* e){
    AExpr* st[256]; int sp = 0;
    if (e) st[sp++] = e;
    while (sp){
        AExpr* t = st[--sp];
        if (t->l && sp < 256) st[sp++] = t->l;
        if (t->r && sp < 256) st[sp++] = t->r;
        if (t->mid && sp < 256) st[sp++] = t->mid;
        free(t);
    }
}

/* ===================== rect queries (the A23 surface) =================== */

static int geo_rect_one(AGeoIdx* x, const GeoRect* r, u32 nrects,
                        const GeoRect* rects, AGeoRowFn fn, void* ctx){
    /* queries see the durable state: flush the pending batch (a no-op
     * when clean — the 32-row tail the world-rect hang exposed) */
    int rc = geo_flush(x);
    if (rc != A_OK) return rc;

    GeoDecomp D;
    memset(&D, 0, sizeof D);
    D.r = *r;
    D.budget = 32768;                 /* the visits law (see geo_descend) */
    D.Lstop = geo_level_stop(r);
    D.Lbound = D.Lstop + 1;           /* boundary cells: one level finer
                                       * than the inside tier (the +2
                                       * built slabs fine enough to
                                       * overflow the 512-run list and
                                       * fuse away the interior runs'
                                       * exactness: 12ms) */
    if (D.Lbound > 18) D.Lbound = 18;
    D.minlo = A_U64_MAX;
    D.maxhi = 0;
    geo_descend(&D, 0, 0);
    if (D.overflow){
        /* the TRUE bounding fallback: the union of every emission the
         * decomposition made (minlo..maxhi tracks them all, including
         * overflowed ones) — a proven superset; the four-corner box
         * was NOT (interior curve extremes can pass any corner) */
        u64 lo = D.minlo, hi = D.maxhi;
        memset(&D, 0, sizeof D);
        D.iv[0].lo = lo;
        D.iv[0].hi = hi;
        D.iv[0].exact = 0;
        D.niv = 1;
    }
    if (D.niv == 0) return A_OK;
    /* the band list is already bounded by the online fusion in
     * geo_emit (512 max, self-compacting). NO further fuse: every
     * fusion clears the merged run's exact flag and re-imposes the
     * per-row geometry check on the interior rows — the fuse-16 this
     * removed checked all 27K Europe rows (12ms) where the surviving
     * exact runs check only the ~4K boundary strip */
    u32 band_cap = 512;
    (void)band_cap;

    /* widen his by the displacement window (the collision law: probes
     * walk forward only), clamped to the cell field */
    for (u32 i = 0; i < D.niv; i++){
        if (D.iv[i].hi > A_GEO_CELL_MAX - A_GEO_DISPLACE_MAX)
            D.iv[i].hi = A_GEO_CELL_MAX;
        else
            D.iv[i].hi += A_GEO_DISPLACE_MAX;
    }

    GeoScan g;
    memset(&g, 0, sizeof g);
    g.rects = rects;
    g.nrects = nrects;
    g.fn = fn;
    g.ctx = ctx;
    g.iv = D.iv;
    g.niv = D.niv;

    /* THE TWO DOORS (both exact; both admit through the SAME
     * unfused band list, so the exact/check-free rule is identical):
     *  - few bands (2..8): ONE bounding scan with the compiled union
     *    predicate over leaf memory — the JIT-compiled intersection
     *    filter (item 34's own words). The constants carry the FULL
     *    BAND KEY (bandtid|cell): the kernel sees raw db keys, the
     *    band prefix is constant across the scan, and the star
     *    capture carries matched (k,v) to admission. (The compiled
     *    grammar vectorizes small conjunct counts; wide OR-chains
     *    fall to the scalar emitter — the 16-band kernel measured
     *    18ms over Europe's 172K-row extent — so many-band shapes
     *    take the other door.)
     *  - many bands: PER-BAND C range walks — each band's own scan
     *    range is already tight, gap rows are never touched, and the
     *    exact/check-free rule does the rest (the 8.5ms this door
     *    once showed was the pre-fix check storm, not scan overhead:
     *    459 short scans cost ~2us each). */
    int use_jit = (D.niv >= 2 && D.niv <= 8);
    if (use_jit){
        if (!x->jit){
            x->jit = a_jit_new();
            if (!x->jit) return A_ERR_NOMEM;
        }
        AExpr* root = NULL;
        int oom = 0;
        for (u32 i = 0; i < D.niv && !oom; i++){
            AExpr* lo = geo_ex_bin(OP_GE, geo_ex_new(EX_COL, 0, COL_K),
                                    geo_ex_new(EX_NUM, 0,
                                               x->bandtid | D.iv[i].lo));
            AExpr* hi = geo_ex_bin(OP_LE, geo_ex_new(EX_COL, 0, COL_K),
                                    geo_ex_new(EX_NUM, 0,
                                               x->bandtid | D.iv[i].hi));
            AExpr* band = geo_ex_bin(OP_AND, lo, hi);
            if (!lo || !hi || !band){ oom = 1; break; }
            if (root){
                AExpr* nr = geo_ex_bin(OP_OR, root, band);
                if (!nr){ oom = 1; break; }
                root = nr;
            } else {
                root = band;
            }
        }
        if (!oom){
            AQuery q;
            memset(&q, 0, sizeof q);
            q.where = root;
            q.star = 1;                /* the star capture carries the
                                          * matched (k,v) to admission */
            q.limit = A_U64_MAX;
            AJitFn jf;
            if (a_jit_compile(x->jit, &q, AJIT_AUTO, &jf) == A_OK)
                g.jf = jf;
        }
        geo_expr_free(root);
        if (oom) return A_ERR_NOMEM;
        if (!g.jf.entry) use_jit = 0;  /* documented fallback */
    }

    if (use_jit){
        /* the compiled kernel rejects gap rows over the whole extent;
         * the star capture hands the survivors to the admission list */
        g.sk = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
        g.sv = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
        if (!g.sk || !g.sv){
            free(g.sk); free(g.sv);
            return A_ERR_NOMEM;
        }
        u64 lo = D.iv[0].lo, hi = D.iv[D.niv - 1].hi;
        rc = a_db_scan_leaves(x->db, geo_k(x->bandtid, lo),
                              geo_k(x->bandtid, hi), 0,
                              geo_leaf_jit, &g);
        free(g.sk); free(g.sv);
    } else {
        /* per-band walks: tight ranges, no gap rows touched */
        for (u32 i = 0; i < D.niv; i++){
            rc = a_db_scan_leaves(x->db, geo_k(x->bandtid, D.iv[i].lo),
                                  geo_k(x->bandtid, D.iv[i].hi), 0,
                                  geo_leaf_exact, &g);
            if (rc != A_OK && rc != A_ERR_NOTFOUND) break;
            rc = A_OK;
        }
    }
    if (rc == A_OK || rc == A_ERR_NOTFOUND) return A_OK;
    return rc;
}

int a_geo_rect(AGeoIdx* x, double lon0, double lat0, double lon1,
               double lat1, AGeoRowFn fn, void* ctx){
    if (!x || !fn) return A_ERR_IO;
    if (lat0 > lat1){ double t = lat0; lat0 = lat1; lat1 = t; }
    GeoRect r[2];
    u32 nrects = 1;
    if (lon0 <= lon1){
        r[0].x0 = geo_lon_x(lon0);
        /* the east edge at +180 is the seam: geo_lon_x wraps it to 0,
         * but the INCLUSIVE rect reading of [-180,180] is the whole
         * space — clamp the closed bound (the dateline split below
         * never hits this: its caps are strictly inside) */
        r[0].x1 = (lon1 >= 180.0) ? 0xFFFFFFFFu : geo_lon_x(lon1);
    } else {
        /* the antimeridian spelling (A23): west cap + east cap */
        r[0].x0 = geo_lon_x(lon0); r[0].x1 = 0xFFFFFFFFu;
        r[1].x0 = 0; r[1].x1 = geo_lon_x(lon1);
        r[1].y0 = 0; r[1].y1 = 0;
        nrects = 2;
    }
    r[0].y0 = geo_lat_y(lat0); r[0].y1 = geo_lat_y(lat1);
    if (nrects == 2){ r[1].y0 = r[0].y0; r[1].y1 = r[0].y1; }

    for (u32 i = 0; i < nrects; i++){
        int rc = geo_rect_one(x, &r[i], nrects, r, fn, ctx);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ===================== kNN (expanding ring) ============================== */

typedef struct GeoKn {
    AGeoHit* hits;
    u32      k, n;
    double   lon, lat;
} GeoKn;

/* insert (lon,lat,row,dist) keeping hits[0..n) sorted ascending by
 * distance; when full, only a strictly-better-than-tail candidate enters */
static void geo_kn_insert(GeoKn* g, double lon, double lat, u64 row,
                          double dist){
    u32 n = g->n;
    if (n >= g->k){
        if (dist >= g->hits[g->k - 1].dist_m) return;
        n = g->k - 1;                /* displace the tail */
    }
    u32 i = n;
    while (i > 0 && g->hits[i - 1].dist_m > dist){
        g->hits[i] = g->hits[i - 1];
        i--;
    }
    g->hits[i].row_id = row;
    g->hits[i].lon = lon;
    g->hits[i].lat = lat;
    g->hits[i].dist_m = dist;
    if (g->n < g->k) g->n++;
}

static int geo_kn_cb(void* c, u64 k, u64 v){
    GeoKn* g = (GeoKn*)c;
    u64 d = geo_d_of(k & A_GEO_CELL_MAX, v);
    double lon = geo_lon_of(d), lat = geo_lat_of(d);
    double dist = geo_hav(g->lon, g->lat, lon, lat);
    geo_kn_insert(g, lon, lat, geo_row_of(v), dist);
    return 0;
}

/* the cell distance: a RIGOROUS lower bound on the great-circle
 * distance from the query to any point of the cell, via the 3D chord:
 * chord <= arc always, and the chord's components minimize in closed
 * form — z-gap against the cell's sin(lat) band, planar-gap with the
 * planar radius clamped to the cell's cos(lat) annulus and the
 * longitude gap at its minimum. THE EQUIRECTANGULAR ESTIMATE this
 * replaces was an UPPER bound on the arc (great circles bow poleward
 * and beat the parallel path): the ring stopped early and the k=100
 * legs at seeds 31337/555 returned false negatives. */
static double geo_cell_dist(double lon, double lat, u64 p, u32 L){
    static const double R = 6371008.8;
    u32 x0, y0, x1, y1;
    geo_cell_square(p, L, &x0, &y0, &x1, &y1);
    u32 X = geo_lon_x(lon);
    double lamq = lat * (M_PI / 180.0);
    double zq = sin(lamq), rq = cos(lamq);
    /* the cell's latitude band (degrees) */
    double b0 = (double)y0 * 90.0 / (double)(1u << 31) - 90.0;
    double b1 = (double)y1 * 90.0 / (double)(1u << 31) - 90.0;
    double z0 = sin(b0 * (M_PI / 180.0));
    double z1 = sin(b1 * (M_PI / 180.0));
    double zlo = z0 < z1 ? z0 : z1, zhi = z0 < z1 ? z1 : z0;
    double z_gap = zq < zlo ? zlo - zq : (zq > zhi ? zq - zhi : 0.0);
    /* the planar-radius annulus [r_lo, r_hi] = cos at the band's
     * pole-most / equator-most latitudes */
    double apole = fabs(b0) > fabs(b1) ? b0 : b1;
    double aeq = fabs(b0) > fabs(b1) ? b1 : b0;
    double r_lo = cos(apole * (M_PI / 180.0));
    double r_hi = cos(aeq * (M_PI / 180.0));
    /* the minimum longitude gap, SEAM-AWARE: the lattice's x=0 line is
     * the antimeridian, and the true gap to a cell across the seam is
     * the WRAPPED one (the query at 165E and a cell at 179W are 15.5
     * degrees apart, not 344.5 — the un-wrapped gap this replaced is
     * the bug the seed-31337 k=100 leg caught) */
    double dgap = 0.0;
    if (X < x0){
        dgap = (double)(x0 - X);
        double wrap = (double)(X) + (double)(4294967295u - x1);
        if (wrap < dgap) dgap = wrap;
    } else if (X > x1){
        dgap = (double)(X - x1);
        double wrap = (double)(4294967295u - X) + (double)(x0);
        if (wrap < dgap) dgap = wrap;
    }
    double drad = dgap * 360.0 / (double)(1ull << 32) * (M_PI / 180.0);
    /* planar-gap minimizer: r* = clamp(rq * cos(drad)) */
    double rs = rq * cos(drad);
    if (rs < r_lo) rs = r_lo;
    if (rs > r_hi) rs = r_hi;
    double pgap = rq * rq + rs * rs - 2.0 * rq * rs * cos(drad);
    if (pgap < 0.0) pgap = 0.0;
    return R * sqrt(z_gap * z_gap + pgap);
}

/* THE BEST-FIRST CELL RING (the expanding-ring kNN the plan names):
 * a min-distance priority queue of curve cells, seeded with the root.
 * Pop the nearest cell: split it while it is coarser than the scan
 * level, else scan its key-run whole. The kth hit is final the moment
 * the next cell's min-distance exceeds it — every unscanned point lies
 * in a queued cell that is farther. The scan level adapts to the
 * corpus so a scanned cell holds ~4k rows (dense corpora scan fine
 * cells, sparse ones coarse — the ring does not pay per-corpus
 * tuning). The fixed 54-sibling frontier this replaces had to scan a
 * quarter-globe sibling whole whenever its near edge touched the
 * query (10ms outliers); splitting amortizes that to the ball. */
typedef struct GeoQCell { double dist; u64 p; u32 L; } GeoQCell;

typedef struct GeoPQ {
    GeoQCell h[256];
    u32 n;
} GeoPQ;

static int pq_push(GeoPQ* q, GeoQCell c){
    if (q->n >= 256) return 0;              /* full: the caller scans */
    u32 i = q->n++;
    q->h[i] = c;
    while (i > 0){
        u32 par = (i - 1) / 2;
        if (q->h[par].dist <= q->h[i].dist) break;
        GeoQCell t = q->h[par]; q->h[par] = q->h[i]; q->h[i] = t;
        i = par;
    }
    return 1;
}

static GeoQCell pq_pop(GeoPQ* q){
    GeoQCell top = q->h[0];
    q->h[0] = q->h[--q->n];
    u32 i = 0;
    for (;;){
        u32 l = 2 * i + 1, r = l + 1, s = i;
        if (l < q->n && q->h[l].dist < q->h[s].dist) s = l;
        if (r < q->n && q->h[r].dist < q->h[s].dist) s = r;
        if (s == i) break;
        GeoQCell t = q->h[s]; q->h[s] = q->h[i]; q->h[i] = t;
        i = s;
    }
    return top;
}

int a_geo_knn(AGeoIdx* x, double lon, double lat, u32 k,
              AGeoHit* out, u32 cap){
    if (!x || !out) return A_ERR_IO;
    if (!k) return 0;
    if (k > cap) k = cap;
    int frc = geo_flush(x);           /* queries see the durable state */
    if (frc != A_OK) return frc;
    GeoKn g;
    memset(&g, 0, sizeof g);
    g.hits = out; g.k = k; g.n = 0;
    g.lon = lon; g.lat = lat;

    /* the scan level: cells hold ~2-3k rows (rows per level-L cell =
     * n/4^L; climb levels until they thin to the target — the inverted
     * formula scanned 0.06-row cells and popped 1600 of them) */
    u64 n = x->n_pts ? x->n_pts : 1;
    u32 Lscan = 1;
    while (Lscan < 18 && n / (1ull << (2 * Lscan)) > 3ull * k)
        Lscan++;

    GeoPQ pq;
    pq.n = 0;
    GeoQCell root = { 0.0, 0, 0 };
    pq_push(&pq, root);
    while (pq.n){
        GeoQCell c = pq_pop(&pq);
        if (g.n >= k && c.dist > out[k - 1].dist_m)
            break;                    /* every queued cell is farther */
        /* scan the cell whole when at the scan level — or when the
         * queue is full (sound: scanning never loses points) */
        int scan_whole = (c.L >= Lscan);
        if (!scan_whole){
            if (pq.n + 4 <= 256){
                for (u32 q2 = 0; q2 < 4; q2++){
                    GeoQCell kid;
                    kid.p = (c.p << 2) | q2;
                    kid.L = c.L + 1;
                    kid.dist = geo_cell_dist(lon, lat, kid.p, kid.L);
                    pq_push(&pq, kid);
                }
                continue;
            }
            /* queue ran full: scan the four kids whole — disjoint
             * ranges, complete coverage of c, nothing double-pushed */
            for (u32 q2 = 0; q2 < 4; q2++){
                u64 kshift = A_GEO_CELL_BITS - 2 * (u64)(c.L + 1);
                u64 klo = ((c.p << 2) | q2) << kshift;
                u64 khi = ((((c.p << 2) | q2) + 1) << kshift) - 1;
                int rc = a_db_scan(x->db, geo_k(x->bandtid, klo),
                                   geo_k(x->bandtid, khi), 0,
                                   geo_kn_cb, &g);
                if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
            }
            continue;
        }
        u64 shift = A_GEO_CELL_BITS - 2 * (u64)c.L;
        u64 lo = c.p << shift;
        u64 hi = ((c.p + 1) << shift) - 1;
        /* the displacement law: a point homed in this cell can sit at
         * key home+j (j < A_GEO_DISPLACE_MAX) — widen hi so the home
         * cell's scan catches its own displaced rows (their geometry is
         * exact in v; the heap ranks them by true position) */
        if (hi > A_GEO_CELL_MAX - A_GEO_DISPLACE_MAX)
            hi = A_GEO_CELL_MAX;
        else
            hi += A_GEO_DISPLACE_MAX;
        int rc = a_db_scan(x->db, geo_k(x->bandtid, lo),
                           geo_k(x->bandtid, hi), 0, geo_kn_cb, &g);
        if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
    }
    return (int)g.n;
}

/* ===================== the P_SCAN_GEO plan-node ops ====================== */

static void geo_plan_label(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_GEO(table=%llu, cell=%llu, ring=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)(p->lo & A_GEO_CELL_MAX),
                       (unsigned long long)p->hi);
}

/* the node payload: table_id = the geo table; lo = center cell36;
 * hi = ring width. Emits (row_id, full curve position) per hit, then
 * composes the kid through the public drain channel (the registry law).
 * RLS: injected policies gate every emitted row through
 * a_exec_node_rls_allows — the built-in scans' contract. */
typedef struct GeoPlanCtx {
    AExecNodeCtx* xc;
    const APlan*  p;
    AExecRowCb    fn;
    void*         rctx;
    int           stop;
} GeoPlanCtx;

static int geo_plan_row(void* c, u64 k, u64 v){
    GeoPlanCtx* g = (GeoPlanCtx*)c;
    u64 d64 = geo_d_of(k & A_GEO_CELL_MAX, v);
    u64 row = geo_row_of(v);
    if (!a_exec_node_rls_allows(g->xc, g->p, row, d64)) return 0;
    if (g->fn(g->rctx, row, d64) != 0){ g->stop = 1; return 1; }
    return 0;
}

static int geo_plan_drain(AExecNodeCtx* xc, const APlan* p,
                          AExecRowCb fn, void* rctx){
    AGeoIdx* x = NULL;
    for (u32 i = 0; i < A_GEO_MAX_OPEN; i++){
        AGeoIdx* t = g_geo_open[i];
        if (t && t->db == xc->db && t->table_id == p->table_id){ x = t; break; }
    }
    if (!x) return a_exec_node_fail(xc, A_ERR_NOTFOUND);
    int frc = geo_flush(x);           /* the drain sees the durable state */
    if (frc != A_OK) return a_exec_node_fail(xc, frc);
    u64 cell = p->lo & A_GEO_CELL_MAX;
    u64 w = p->hi ? p->hi : 1;
    u64 klo = (cell > w) ? cell - w : 0;
    u64 khi = (cell + w < A_GEO_CELL_MAX) ? cell + w : A_GEO_CELL_MAX;

    GeoPlanCtx g;
    g.xc = xc; g.p = p; g.fn = fn; g.rctx = rctx; g.stop = 0;
    int rc = a_db_scan(xc->db, x->bandtid | klo, x->bandtid | khi, 0,
                       geo_plan_row, &g);
    if (g.stop) return A_OK;                    /* consumer stop */
    if (rc != A_OK && rc != A_ERR_NOTFOUND)
        return a_exec_node_fail(xc, rc);
    if (p->kids[0])
        return a_exec_node_drain_child(xc, p->kids[0], fn, rctx);
    return A_OK;
}

const APlanNodeOps a_geo_plan_ops = {
    "P_SCAN_GEO", geo_plan_label, geo_plan_drain
};

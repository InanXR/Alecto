/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* hybrid.c — hybrid fusion of heterogeneous retrieval results.
 * See include/hybrid.h for the frozen contract.
 *
 * Sources are pre-ranked hit arrays: vector sources (kind 0, AVecHit,
 * ascending rerank distance) and FTS sources (kind 1, AFtsHit, descending
 * BM25). Rank is the 1-based POSITION in the provided array. Rows are
 * fused across sources; each row carries its best (smallest) individual
 * rank for the tie-break.
 *
 *   RRF     : fused(row) = sum over sources containing the row of
 *             1/(k_const + rank). k_const is the caller's (60 standard).
 *   Weighted: per source, scores are min-max normalized WITH DIRECTION
 *             (kind 0: best = smallest distance, norm = (max-x)/(max-min);
 *              kind 1: best = largest bm25,    norm = (x-min)/(max-min));
 *             a degenerate source (max == min, incl. single-hit and
 *             empty sources) normalizes every entry to 0 — it carries no
 *             ordering information. Weights are normalized to sum 1
 *             (a negative weight is a caller bug: A_ERR_CORRUPT; an
 *             all-zero weight vector normalizes to all-zero weights, so
 *             ordering falls to the tie-break).
 *
 * All accumulation runs in double, in source order (deterministic); the
 * fused value is cast to f32 exactly once per row on output. Ordering:
 * descending f64 fused, then ascending best individual rank, then
 * ascending row_id — a total order (row ids are unique after the union),
 * so qsort is deterministic. NaN fused values order last (worst) via the
 * explicit comparator; no degenerate input can crash the merge.
 */

#include "alecto.h"
typedef float f32;      /* hybrid.h uses f32; not defined by the frozen
                         * headers yet (wave-2 umbrella pending) */
#include "hmap.h"
#include "hybrid.h"
#include <math.h>

typedef struct HRRow {
    u64   row;
    double fused;
    u32   bestrank;
} HRRow;

/* double compare with NaN = smallest (worst); total order for qsort */
static int hyb_gt(double a, double b){
    if (isnan(a)) return 0;
    if (isnan(b)) return 1;
    return a > b;
}

static int hyb_row_cmp(const void* pa, const void* pb){
    const HRRow* x = (const HRRow*)pa;
    const HRRow* y = (const HRRow*)pb;
    if (hyb_gt(x->fused, y->fused)) return -1;
    if (hyb_gt(y->fused, x->fused)) return 1;
    if (x->bestrank != y->bestrank)
        return x->bestrank < y->bestrank ? -1 : 1;
    if (x->row != y->row) return x->row < y->row ? -1 : 1;
    return 0;
}

/* per-source score accessor: vector hits carry ascending distance, fts
 * hits carry descending bm25 — both are just f32 fields at the same
 * offset in their (same-shaped) structs, but read through the typed
 * unions for clarity */
static f32 hyb_score(const AHybSource* s, u32 i){
    if (s->kind == 0){
        const AVecHit* h = (const AVecHit*)s->hits;
        return h[i].dist;
    }
    const AFtsHit* h = (const AFtsHit*)s->hits;
    return h[i].bm25;
}
static u64 hyb_row(const AHybSource* s, u32 i){
    if (s->kind == 0){
        const AVecHit* h = (const AVecHit*)s->hits;
        return h[i].row_id;
    }
    const AFtsHit* h = (const AFtsHit*)s->hits;
    return h[i].doc_id;
}

/* validate sources; returns A_OK or the error */
static int hyb_sources_ok(const AHybSource* sources, u32 n_sources){
    if (!sources && n_sources) return A_ERR_CORRUPT;
    for (u32 i = 0; i < n_sources; i++){
        if (sources[i].n && !sources[i].hits) return A_ERR_CORRUPT;
        if (sources[i].kind > 1) return A_ERR_CORRUPT;
    }
    return A_OK;
}

/* union collector shared by both fusions */
typedef struct HU {
    AHMap*  map;        /* row -> index into rows[] */
    HRRow*  rows;
    u32     n, cap;
} HU;

static int hu_find_or_add(HU* u, u64 row, u32 rank){
    u64 v;
    if (a_hmap_get(u->map, row, &v) == A_OK){
        HRRow* r = &u->rows[v];
        if (rank < r->bestrank) r->bestrank = rank;
        return (int)v;
    }
    if (u->n == u->cap){
        u32 nc = u->cap ? u->cap * 2 : 64;
        HRRow* nr = (HRRow*)realloc(u->rows, (size_t)nc * sizeof *nr);
        if (!nr) return -1;
        u->rows = nr;
        u->cap = nc;
    }
    HRRow* r = &u->rows[u->n];
    r->row = row;
    r->fused = 0.0;
    r->bestrank = rank;
    if (a_hmap_put(u->map, row, u->n) != A_OK) return -1;
    return (int)u->n++;
}

static void hu_free(HU* u){
    a_hmap_free(u->map);
    free(u->rows);
}

static int hyb_emit(HU* u, u32 top_k, AHybHit* out, u32* n_out){
    if (n_out) *n_out = 0;
    if (u->n == 0 || top_k == 0) return A_OK;
    qsort(u->rows, u->n, sizeof *u->rows, hyb_row_cmp);
    u32 n = u->n < top_k ? u->n : top_k;
    for (u32 i = 0; i < n; i++){
        out[i].row_id = u->rows[i].row;
        out[i].fused = (f32)u->rows[i].fused;
    }
    if (n_out) *n_out = n;
    return A_OK;
}

/* ------------------------------ RRF ------------------------------ */

int a_hyb_rrf(const AHybSource* sources, u32 n_sources, u32 k_const,
              u32 top_k, AHybHit* out, u32* n_out){
    if (n_out) *n_out = 0;
    if (!sources && n_sources) return A_ERR_CORRUPT;
    if (top_k && !out) return A_ERR_CORRUPT;
    int rc = hyb_sources_ok(sources, n_sources);
    if (rc != A_OK) return rc;

    HU u = { NULL, NULL, 0, 0 };
    u.map = a_hmap_new(64);
    if (!u.map) return A_ERR_NOMEM;
    for (u32 s = 0; s < n_sources; s++){
        for (u32 i = 0; i < sources[s].n; i++){
            u32 rank = i + 1;
            int idx = hu_find_or_add(&u, hyb_row(&sources[s], i), rank);
            if (idx < 0){ hu_free(&u); return A_ERR_NOMEM; }
            u.rows[idx].fused += 1.0 / ((double)k_const + (double)rank);
        }
    }
    rc = hyb_emit(&u, top_k, out, n_out);
    hu_free(&u);
    return rc;
}

/* ------------------------------ weighted ------------------------------ */

int a_hyb_weighted(const AHybSource* sources, u32 n_sources,
                   const f32* weights, u32 top_k, AHybHit* out, u32* n_out){
    if (n_out) *n_out = 0;
    if (!sources && n_sources) return A_ERR_CORRUPT;
    if (n_sources && !weights) return A_ERR_CORRUPT;
    if (top_k && !out) return A_ERR_CORRUPT;
    int rc = hyb_sources_ok(sources, n_sources);
    if (rc != A_OK) return rc;
    for (u32 s = 0; s < n_sources; s++)
        if (weights[s] < 0.0f) return A_ERR_CORRUPT;

    double wsum = 0.0;
    for (u32 s = 0; s < n_sources; s++) wsum += (double)weights[s];

    HU u = { NULL, NULL, 0, 0 };
    u.map = a_hmap_new(64);
    if (!u.map) return A_ERR_NOMEM;
    for (u32 s = 0; s < n_sources; s++){
        if (sources[s].n == 0) continue;
        /* min-max over this source's scores (direction by kind).
         * v2.1.2 (sim-index-37): a NaN never seeds min/max and never
         * reaches the norm — one NaN at slot 0 used to poison mn/mx so
         * span went NaN, zeroing the ENTIRE source's contribution (and
         * a NaN mid-stream would NaN-poison every fused score). */
        f32 mn = 0.0f, mx = 0.0f; int any = 0;
        for (u32 i = 0; i < sources[s].n; i++){
            f32 v = hyb_score(&sources[s], i);
            if (v != v) continue;                       /* NaN: skip */
            if (!any){ mn = v; mx = v; any = 1; }
            else { if (v < mn) mn = v; if (v > mx) mx = v; }
        }
        double w = wsum > 0.0 ? (double)weights[s] / wsum : 0.0;
        double span = any ? (double)mx - (double)mn : 0.0;
        for (u32 i = 0; i < sources[s].n; i++){
            u32 rank = i + 1;
            int idx = hu_find_or_add(&u, hyb_row(&sources[s], i), rank);
            if (idx < 0){ hu_free(&u); return A_ERR_NOMEM; }
            double norm = 0.0;
            if (span > 0.0){
                double x = (double)hyb_score(&sources[s], i);
                if (x == x){                             /* NaN row: norm 0 */
                    if (sources[s].kind == 0)
                        norm = ((double)mx - x) / span;  /* smaller dist = better */
                    else
                        norm = (x - (double)mn) / span;  /* larger bm25 = better */
                }
            }
            u.rows[idx].fused += w * norm;
        }
    }
    rc = hyb_emit(&u, top_k, out, n_out);
    hu_free(&u);
    return rc;
}

/* ---- calibrated fusion (item 27): deterministic coordinate ascent ----
 * precision@k of the weighted fusion, averaged over the probe set,
 * evaluated on an 11-step grid per source (0.0 .. 1.0); each pass
 * fixes one coordinate at its best grid point. Two sweeps, earliest
 * grid index wins ties — fully deterministic. The final weights are
 * normalized to sum 1 (a_hyb_weighted normalizes again internally,
 * making the fitted vector scale-free). */

static double hyb_precision_at(const AHybProbe* probes, u32 n_probes,
                               u32 n_sources, u32 k, const f32* weights){
    double sum = 0.0;
    u32 used = 0;
    for (u32 q = 0; q < n_probes; q++){
        AHybHit hits[64];
        u32 nh = 0;
        if (a_hyb_weighted(probes[q].sources, n_sources, weights,
                           k > 64 ? 64 : k, hits, &nh) != A_OK)
            continue;
        if (nh == 0) continue;
        u32 good = 0;
        for (u32 i = 0; i < nh; i++)
            for (u32 r = 0; r < probes[q].n_relevant; r++)
                if (probes[q].relevant[r] == hits[i].row_id){
                    good++;
                    break;
                }
        sum += (double)good / (double)nh;
        used++;
    }
    return used ? sum / (double)used : 0.0;
}

int a_hyb_calibrate(const AHybProbe* probes, u32 n_probes, u32 n_sources,
                    u32 top_k, f32* out_weights){
    if (!out_weights) return A_ERR_CORRUPT;
    if (n_sources == 0 || n_sources > 8) return A_ERR_TOOBIG;
    if (n_probes && !probes) return A_ERR_CORRUPT;
    if (top_k == 0 || top_k > 64) return A_ERR_TOOBIG;
    if (n_probes == 0){
        for (u32 s = 0; s < n_sources; s++) out_weights[s] = 1.0f;
        return A_OK;
    }
    f32 w[8];
    for (u32 s = 0; s < n_sources; s++) w[s] = 0.0f;
    w[0] = 1.0f;                     /* the ascent's start: source 0 only */
    double best = hyb_precision_at(probes, n_probes, n_sources, top_k, w);
    for (u32 sweep = 0; sweep < 2; sweep++){
        for (u32 s = 0; s < n_sources; s++){
            f32 keep = w[s];
            u32 best_g = (u32)(keep * 10.0f + 0.5f);
            for (u32 g = 0; g <= 10; g++){
                w[s] = (f32)g / 10.0f;
                double p = hyb_precision_at(probes, n_probes, n_sources,
                                           top_k, w);
                /* strict > : ties keep the EARLIER grid point (and a
                 * sweep only moves on a measured win — deterministic) */
                if (p > best){
                    best = p;
                    best_g = g;
                }
            }
            w[s] = (f32)best_g / 10.0f;
        }
    }
    f32 sum = 0.0f;
    for (u32 s = 0; s < n_sources; s++) sum += w[s];
    if (sum <= 0.0f){
        for (u32 s = 0; s < n_sources; s++)
            out_weights[s] = 1.0f / (f32)n_sources;
        return A_OK;
    }
    for (u32 s = 0; s < n_sources; s++) out_weights[s] = w[s] / sum;
    return A_OK;
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_HYBRID_H
#define A_HYBRID_H
#include "alecto.h"
#include "vector.h"
#include "fts.h"

/* Hybrid fusion: single-snapshot combination of BM25 text scores, dense
 * vector scores and (wave-2) graph proximity, via Reciprocal Rank Fusion
 * with a tunable k constant, or calibrated score fusion. Every candidate
 * honors the caller's snapshot: the SQL layer passes the same ASnap to
 * all three retrievers and the fusion only merges their outputs. */

typedef struct AHybSource {
    u32      n;
    const void* hits;        /* AVecHit* or AFtsHit* by kind */
    u8       kind;           /* 0 = vector (AVecHit), 1 = fts (AFtsHit) */
    u8       pad[7];
} AHybSource;

typedef struct AHybHit { u64 row_id; f32 fused; } AHybHit;

/* Reciprocal Rank Fusion: fused = sum over sources of 1/(k + rank_i).
 * k = 60 (standard); ties broken by best individual rank, then row_id. */
int a_hyb_rrf(const AHybSource* sources, u32 n_sources, u32 k_const,
              u32 top_k, AHybHit* out, u32* n_out);

/* weighted min-max score normalization + weighted sum (weights per
 * source, normalized internally); deterministic ordering. */
int a_hyb_weighted(const AHybSource* sources, u32 n_sources,
                   const f32* weights, u32 top_k, AHybHit* out, u32* n_out);

/* ---- calibrated fusion (item 27): RRF -> fitted weights ----
 * Deterministic (no ML-in-process, per the plan's NO-list): coordinate
 * ascent over an 11-step weight grid, maximizing MEAN precision@k
 * across the probe queries; ties keep the earlier grid point (the
 * first-source-heavy default wins only on measured equality). Each
 * probe query carries its per-source hit arrays plus the row ids the
 * caller labels RELEVANT for it. out_weights (n_sources) receives the
 * fitted weights, normalized to sum 1. The gate: fusion with the
 * fitted weights must measure precision@10 >= the RRF baseline on
 * held-out queries (the battery asserts it). */
typedef struct AHybProbe {
    const AHybSource* sources;   /* n_sources entries, this query's hits */
    const u64* relevant;         /* labeled-relevant row ids */
    u32 n_relevant;
} AHybProbe;

int a_hyb_calibrate(const AHybProbe* probes, u32 n_probes, u32 n_sources,
                    u32 top_k, f32* out_weights);

#endif

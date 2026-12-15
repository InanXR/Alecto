/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_TS_H
#define A_TS_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"
#include "dbsp.h"

/* ts.c — plan 0.0.2 W3 item 35 (+ amendment A21): the time-series
 * store.
 *
 * ========================= THE MODEL ================================
 * A sample is (series, timestamp, f64 value). Timestamps are EPOCH
 * SECONDS (the v2 row model's arithmetic: the raw band keys carry
 * 32 bits of ts + 8 of series + 8 of table under the selector, and
 * second resolution is what fits — the ms grid is staged for Wave-2's
 * tuple keys; documented). One raw row per sample:
 *   k = A_CAT_BAND | (0xE1<<48) | (table_id:8 <<40) | (series:8 <<32)
 *       | (ts_s:32)
 *   v = the f64 value's IEEE bits
 * so raw points of one series are one contiguous B+Tree range, scans
 * are range scans, and the durable truth is the row set.
 *
 * ========================= THE CASCADE (DBSP) =======================
 * Four downsampling tiers — raw -> 1m -> 1h -> 1d — wired as a DBSP
 * cascade: each tier is an incremental view whose OUTPUT deltas feed
 * the next tier's input (Z-set deltas, +1/-1 weights, exactly the
 * dbsp.h contract). THE F64 NOTE (honest attribution): dbsp.c's
 * A_AGG_* operators aggregate in the u64 domain — they cannot sum
 * doubles — so the per-tier group operator (sum/count/min/max per
 * bucket over f64 values) lives in ts.c over the SAME Z-set delta
 * interface; the cascade's retractability (the A21 machinery) is the
 * substrate's, the float accumulator is ours.
 *
 * View rows are durable at their own band:
 *   k = A_CAT_BAND | (0xE2<<48) | (table_id:8 <<40) | (series:8 <<32)
 *       | (level:2 <<30) | (lane:2 <<28) | (bucket:28)
 *   v = the lane's aggregate (sum/count/min/max lanes)
 * (bucket = ts_s / tier_seconds, 28 bits: 1d buckets cover 213 years.)
 *
 * ========================= A21 — THE LATE-DATA CONTRACT =============
 * a_ts_put ALWAYS accepts a sample, however late; the affected buckets
 * of every tier UPDATE (Z-set retraction is mechanical — the point of
 * the cascade). a_ts_lateness sets the documented watermark knob
 * (advisory only: it NEVER gates acceptance — it exists so operators
 * can reason about "closed" buckets; the contract is: late samples
 * are visible everywhere they belong, retroactively, and the view
 * rows converge to the same values a full recompute would give).
 * time_bucket / gapfill / locf ride the view rows (below).
 *
 * ========================= TTL TIERS =================================
 * VictoriaMetrics-style retention per tier: a_ts_retention sets
 * per-level seconds (0 = keep forever); a_ts_tick sweeps expired rows
 * (raw first, then views — a tier's outlives its input's by law).
 *
 * ========================= DDSKETCH ==================================
 * Streaming quantiles per series over RAW values (Collis et al. 2022):
 * log-space bucket counters at relative error alpha (default 0.005 —
 * the P99 <= 1% gate's margin), collapse on overflow, mergeable.
 * Sketches are IN-MEMORY session state (documented): the durable
 * truth is the row set; a reopen rebuilds them if the host re-feeds
 * or accepts the gap.
 *
 * ========================= THE PAGE CACHE (Gorilla-class) ===========
 * Raw points compress into per-series ATSP pages (magic + version —
 * the frozen-format law): delta-of-delta timestamps (Gorilla's varint
 * scheme) + XOR-encoded f64 values (leading/trailing zero masks). The
 * cache is DERIVED state (band rows are the truth); the compression
 * ratio is the measured gate (Gorilla/Chimp class on smooth signals,
 * honestly worse on noise). */

#define A_TS_SEL        0xE1u      /* raw sample rows        */
#define A_TS_SEL_VIEW   0xE2u      /* view (bucket) rows     */
#define A_TS_TID_MAX    255u       /* 8 table-id bits        */
#define A_TS_SERIES_MAX 255u       /* 8 series bits per table */
#define A_TS_LEVELS     4          /* raw,1m,1h,1d           */
#define A_TS_BUCKET28_MAX ((1ull<<28)-1)

typedef struct ATsIdx ATsIdx;    /* opaque store handle */

/* the tier granularities, seconds (raw=1s sample grid) */
static const u32 A_TS_TIER_SECS[4] = { 1, 60, 3600, 86400 };

/* ---- lifecycle ----
 * cat: ADVISORY ONLY (the vector.h contract; a descriptor blob is
 * mirrored through a_catalog_put_meta on open; NULL legal). Open
 * registers the P_SCAN_TS plan-node ops (the item-21 registry; first
 * owner wins — A_ERR_BUSY tolerated, the C API unaffected). */
int  a_ts_open(ADb* db, ACatalog* cat_or_null, u64 table_id, ATsIdx** out);
void a_ts_close(ATsIdx*);

/* ---- ingest (THE A21 CONTRACT: late data always accepted) ---- */
int  a_ts_put(ATsIdx*, u32 series, u64 ts_s, double value);
u64  a_ts_count(const ATsIdx*);            /* raw samples, all series */
/* the watermark knob (advisory; never gates acceptance). Returns the
 * previous value. */
u64  a_ts_lateness(ATsIdx*, u64 allowed_lateness_s);

/* ---- tier views (durable; late-updated) ----
 * One call per (tier, lane): lane 0=sum 1=count 2=min 3=max.
 * Returns the lane's aggregate for the bucket, or A_ERR_NOTFOUND. */
int  a_ts_view_get(const ATsIdx*, u32 series, u32 tier, u32 lane,
                   u64 bucket, double* out);
/* iterate a series' view rows for one tier in bucket order:
 * cb(bucket, sum, count, min, max); the exact row set, no gapfill */
typedef int (*ATsViewFn)(void* ctx, u64 bucket, double sum, double count,
                         double mn, double mx);
int  a_ts_view_scan(const ATsIdx*, u32 series, u32 tier,
                     ATsViewFn fn, void* ctx);

/* ---- time_bucket / gapfill / locf (A21's function surface) ---- */
static inline u64 a_ts_time_bucket(u64 ts_s, u32 tier){
    return ts_s / (u64)A_TS_TIER_SECS[tier];
}
/* gapfill+locf: walk [start_bucket, end_bucket] of the series' tier;
 * buckets with no view row repeat the LAST observation (locf);
 * buckets before the first emit fn with has=0 once and stop. Returns
 * A_OK or the first nonzero callback code. */
typedef int (*ATsGapFn)(void* ctx, u64 bucket, int has, double sum,
                        double count, double mn, double mx);
int  a_ts_gapfill(const ATsIdx*, u32 series, u32 tier,
                  u64 start_bucket, u64 end_bucket,
                  ATsGapFn fn, void* ctx);

/* ---- DDSketch: streaming quantiles over raw values ----
 * quantile in [0,1] over the series' samples; the estimate's relative
 * error <= 2*alpha (default alpha 0.005). A_ERR_NOTFOUND if the series
 * has no samples. */
int  a_ts_quantile(const ATsIdx*, u32 series, double q, double* out);

/* ---- raw range scans (the compressed page cache rides here) ----
 * cb(ts_s, value) over [lo_ts, hi_ts] inclusive, in ts order. */
typedef int (*ATsPointFn)(void* ctx, u64 ts_s, double value);
int  a_ts_scan(const ATsIdx*, u32 series, u64 lo_ts, u64 hi_ts,
               ATsPointFn fn, void* ctx);

/* ---- TTL-tier retention ----
 * retention[tier] in seconds (0 = never expire); tier 0 is the raw
 * tier. Sweeps happen on a_ts_tick (host cadence); the HOST OWNS THE
 * CLOCK (now_s) — the store never reads wall time. */
int  a_ts_retention(ATsIdx*, const u64 retention_secs[A_TS_LEVELS]);
u64  a_ts_tick(ATsIdx*, u64 now_s);      /* rows swept this tick */

/* ---- the ATSP page codec (Gorilla-class; the compression gate) ----
 * encode n (ts, bits) points into buf (returns bytes or A_ERR_TOOBIG);
 * decode back (loud A_ERR_CORRUPT on foreign magic/version — the
 * frozen-format law). The round-trip is the test's law. */
u32  a_ts_page_encode(const u64* ts, const u64* vals, u32 n,
                      u8* buf, u32 cap);
int  a_ts_page_decode(const u8* buf, u32 len, u64* ts, u64* vals,
                      u32 cap, u32* n_out);

/* ---- instrumentation (the honest-attribution law) ---- */
typedef struct ATsStats {
    u64 n_pts, n_view_rows, n_late, n_swept;
    u64 pages_built, page_bytes_in, page_bytes_out;
} ATsStats;
void a_ts_stats(const ATsIdx*, ATsStats* out);

#endif

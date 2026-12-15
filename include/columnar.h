/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_COLUMNAR_H
#define A_COLUMNAR_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"

/* columnar.c — plan 0.0.2 W3 item 36 (+ amendments A22 and the
 * item-36 Arrow amendment): CDC-fed columnar projections.
 *
 * ========================= THE MODEL ================================
 * A projection mirrors a source table's (k,v) rows into columnar
 * pages: column 0 = k, column 1 = v (typed per the projection def:
 * A_COLC_U64 or A_COLC_F64). Pages are DERIVED cache (the vector.c
 * pattern): the source band rows are the truth; open rebuilds from
 * them; the CDC feed keeps pages current.
 *
 * ========================= THE ENCODINGS ===========================
 * INT columns: FOR (per-page base) + FastLanes bit-packing — the
 * TRANSPOSED plane layout (value j's bit i lives in plane i, word
 * j>>6, bit j&63; 1024 values per packet, 8 packets per page). The
 * layout's payoff: aggregation without unpacking —
 *     sum(values) = n*base + sum_i(2^i * popcount(plane_i))
 * one popcount per plane word, ~b/64 popcnts per value class — the
 * fused kernels run at population-count speed (the >=5B values/s
 * gate's mechanism, the FastLanes lineage's own move).
 * FLOAT columns: ALP (adaptive lossless floating-point, CIDR '24
 * lineage): per-chunk best (exponent, factor) search; integers via
 * FOR+bitpack; a small exceptions vector (raw f64 + position).
 * STRING columns: an FSST-derived dictionary coder (256 symbols,
 * frequency-built pair merges, longest-match encode). Honest
 * attribution: the full FSST's verify/escape passes are simplified
 * out; the codec is exact-round-trip, not byte-identical to FSST.
 *
 * ========================= ZONE MAPS ===============================
 * Every page carries (min, max) per column in the page header — the
 * JIT consults them before descent (the item-5 page-header lineage);
 * range-predicated scans skip whole pages.
 *
 * ========================= LATE MATERIALIZATION ====================
 * Aggregates (SUM/COUNT/MIN/MAX) and predicates run over the PACKED
 * representation; rows materialize only for the surviving selection
 * (P_SCAN_COL emits (row_id, value) pairs on demand).
 *
 * ========================= THE CDC FEED ============================
 * a_col_apply_batch(col, ops, n): committed source ops, the same
 * shape the daemon hands cdc.c — PUTs append (fragment pages), DELs
 * clear live bits. PROJECTION LAG = feed time to page visibility
 * (the <=10s gate at 100M rows).
 *
 * ========================= A22 — COMPACTION =========================
 * Size-tiered: fragments (tail pages) merge at >=4; a page whose live
 * fraction drops below 1/2 rewrites. Space-amp = page bytes /
 * live-value bytes <= 1.5x under 24h churn (the gate).
 *
 * ========================= THE ARROW AMENDMENT ======================
 * Packed pages export over the existing Arrow Flight surface
 * (arrow_flight.c's AArrowQueryFn ticket contract): the columnar
 * query fn serves "col/<tid>/<col>" tickets — page bytes ride the
 * batch's UTF8 column (the documented alecto binary-in-utf8
 * convention), the out-of-process client decodes with this header's
 * kernels. Gate: >=2B values/s across the process boundary.
 *
 * THE FROZEN-FORMAT LAW: every page carries magic + version; foreign
 * bytes refuse loudly. */

#define A_COL_PAGE_VALUES 8192u        /* values per page           */
#define A_COL_PACKET      1024u        /* FastLanes packet size     */
#define A_COL_MAX_COLS    2            /* k and v (the row model)    */

typedef struct AColIdx AColIdx;       /* opaque projection handle */

typedef enum { A_COLC_U64, A_COLC_F64 } AColColType;

/* the per-column projection definition */
typedef struct AColSpec {
    u8 type;                          /* AColColType for column 1 (v);
                                        * column 0 (k) is always U64 */
} AColSpec;

/* ---- lifecycle ----
 * cat: ADVISORY ONLY (the vector.h contract). Open registers the
 * P_SCAN_COL plan-node ops (the item-21 registry; first owner wins,
 * A_ERR_BUSY tolerated). Rebuilds pages from the source table's band
 * rows (the derived-cache law). */
int  a_col_open(ADb* db, ACatalog* cat_or_null, u64 table_id,
                const AColSpec* def, AColIdx** out);
void a_col_close(AColIdx*);

/* ---- the CDC feed (the daemon's committed batches) ---- */
int  a_col_apply_batch(AColIdx*, const AWalOp* ops, u32 n_ops);
/* rows in the source band + pages fed (the lag gate's counters) */
u64  a_col_rows(const AColIdx*);
u64  a_col_pages(const AColIdx*);

/* ---- the fused aggregate kernels (over the PACKED pages) ----
 * Zone-map-pruned (lo/hi in the VALUE domain; 0..A_U64_MAX = all).
 * Exact for U64 columns; F64 columns aggregate their ALP-decoded
 * doubles. Returns A_OK with *out set, or A_ERR_NOTFOUND when no
 * page intersects the range. */
typedef struct AColAgg {
    u64   count;                      /* rows in intersecting pages */
    u64   sum;                        /* u64 domain (mod 2^64)       */
    u64   mn, mx;                     /* value extremes              */
} AColAgg;
int  a_col_agg(const AColIdx*, u32 col, u64 lo, u64 hi, AColAgg* out);

/* ---- late materialization: the row selection ----
 * cb(row_id, value) for rows with value in [lo,hi], ascending row_id;
 * at most cap rows (A_ERR_TOOBIG if more — never silent truncation). */
typedef int (*AColRowFn)(void* ctx, u64 row_id, u64 value);
int  a_col_select(const AColIdx*, u32 col, u64 lo, u64 hi,
                  AColRowFn fn, void* ctx, u64 cap_rows, u64* n_out);

/* ---- the codec surfaces (public: the Arrow client + tests) ---- */
/* FastLanes bitpack: n values (<= 8192) into buf; returns bytes used.
 * width b in [0,64]; base is the FOR base (subtracted by the caller).
 * Zero width = constant column (no payload). */
u32  a_col_bitpack(const u64* vals, u32 n, u32 width, u8* buf, u32 cap);
int  a_col_bitunpack(const u8* buf, u32 len, u32 n, u32 width, u64* vals);
/* the popcount-sum over a packed page (the fused kernel's core) */
u64  a_col_popcount_sum(const u8* buf, u32 n, u32 width);
/* ALP (exact round-trip; the F64 column's page codec) */
u32  a_col_alp_encode(const double* vals, u32 n, u8* buf, u32 cap);
int  a_col_alp_decode(const u8* buf, u32 len, double* vals, u32 cap);
/* the FSST-derived string coder (exact round-trip) */
u32  a_col_fsst_encode(const u8* corpus, u64 n, u8* buf, u32 cap);
int  a_col_fsst_decode(const u8* buf, u32 len, u8* out, u64 cap,
                       u64* n_out);

/* ---- A22: compaction (the tick's second half) ---- */
u64  a_col_compact(AColIdx*);         /* pages rewritten; bytes saved */

/* ---- the Arrow Flight export (the item-36 amendment) ----
 * The ticket query fn serving PACKED pages over arrow_flight.c's
 * AArrowQueryFn contract: "col/<tid>/<col>" tickets; page bytes ride
 * the batch's UTF8 column (the documented binary-in-utf8 convention);
 * the out-of-process client decodes with this header's kernels.
 * The opaque forward typedefs mirror arrow.h's own (C11 allows the
 * identical redefinition; no f64 dependency leaks into includers). */
typedef struct AArrowSchema AArrowSchema;
typedef struct AArrowBatch AArrowBatch;
int  a_col_arrow_query(void* ctx, const char* ticket, u32 len,
                       const AArrowSchema** schema_out,
                       int (*batch_fn)(void*, const AArrowBatch*));

/* ---- instrumentation ---- */
typedef struct AColStats {
    u64 n_rows, n_pages, n_fragments, n_dead_slots;
    u64 pack_ns, unpack_ns;           /* codec cost meters (ns)      */
} AColStats;
void a_col_stats(const AColIdx*, AColStats* out);

#endif

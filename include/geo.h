/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_GEO_H
#define A_GEO_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"

/* geo.c — plan 0.0.2 W3 item 34 (+ amendment A23): geospatial store.
 *
 * Hilbert-curve u64 encoding over (lon,lat) with the point+rect scope
 * law (A23: polygons are PostGIS-grade validity machinery — documented
 * OUT of 0.0.2 scope), cell hierarchy over the curve's prefix cells,
 * durable B+Tree range scans over order-preserving band rows, expanding-
 * ring kNN, and cell-interval intersection filters JIT-compiled through
 * the engine's public kernel surface (a_jit — zero jit.c edits).
 *
 * ========================= THE CURVE (the encoding law) ====================
 * Points map to the 2D Hilbert curve over a 2^32 x 2^32 integer lattice:
 *   x = floor((lon + 180) / 360 * 2^32)   (lon in [-180, +180), wrap)
 *   y = floor((lat  + 90) / 180  * 2^32)   (lat  in [-90, +90], clamped)
 *   d  = hilbert2d(x, y)                  (u64: 16 two-bit Gray steps)
 * The curve is self-similar: a prefix of d of 2L bits is the cell at
 * level L, and a level-L cell occupies ONE CONTIGUOUS run of d-space —
 * the property Z-order lacks and the reason Hilbert clusters better
 * (BUTZ 1971; the FastLanes team's 2023 layout study measures it).
 *
 * PRECISION AT THE EQUATOR (A23's documented number): the lattice pitch
 * is 360 / 2^32 = 8.38e-8 degrees of longitude = 9.32 mm at the equator
 * (and 4.66 mm of latitude). Two points closer than one pitch encode to
 * the same d — the caller's row_id disambiguates identity; geometry is
 * stored exactly in the packed (k,v) pair and re-derived on read, so
 * equal-d points return the same geometry (the encoder is deterministic).
 *
 * ========================= ROW LAYOUT (the band law) ======================
 * Rows live under the catalog band's fts.c sub-selector discipline
 * (bits 55..48; catalog.c's own XOR-addressed rows stay under 2^32 so
 * the selector byte is 0x00 there; fts.c owns 0xF0..0xF3 — geo takes
 * 0xE0):
 *   k = A_CAT_BAND | (0xE0<<48) | (table_id:12 <<36) | cell:36
 *   v = (d_fine:28) <<36 | (disp:3) <<33 | (row_id:33)
 * where cell = d >> 28 (the TOP 36 curve bits) and d_fine = d & 2^28-1.
 * THE DISPLACEMENT DELTA is the load-bearing field: a displaced row's
 * KEY cell lies (it is home+disp), so every reader reconstructs the
 * exact curve position as ((key_cell - disp) << 28) | d_fine — the
 * value never lies, displacement is therefore fully transparent to
 * queries, and row ids live in 33 bits (A_GEO_ROW_MAX, ~8.6B rows).
 *
 * THE COLLISION LAW: two points whose top-36 curve bits are equal share
 * a k. A put probes k, k+1, .. k+7 for a free slot (bounded, so range
 * scans widen by A_GEO_DISPLACE_MAX and post-filter on exact geometry);
 * exhausting the probe window fails A_ERR_BUSY loudly — raise the probe
 * window or thin the corpus; silent loss is refused by construction.
 *
 * ========================= SCOPE (A23, frozen for 0.0.2) ===================
 * Point + rectangle queries only. Rectangles are (lon0, lat0, lon1, lat1)
 * with lon0 <= lon1 UNLESS the rectangle spans the antimeridian — then
 * lon0 > lon1 is the LEGAL dateline-wrap spelling and the query splits
 * into two rectangles (the west cap [lon0,180) and the east cap
 * [-180,lon1)) — the A23 gate: a rect spanning +/-180 returns exactly
 * the wrapped set, verified against the brute-force oracle. Polygons,
 * Linestring, and SRID-aware projections are documented OUT: PostGIS-
 * grade validity machinery (ring closure, self-intersection, OGC
 * winding) is its own research surface; the 0.0.2 store does not
 * pretend to it. Distances for kNN ranking are haversine on the WGS84
 * sphere (R = 6,371,008.8 m) — honest for ranking; documented. */

#define A_GEO_SEL       0xE0u       /* the bits-55..48 sub-selector */
#define A_GEO_DISPLACE_MAX 8u      /* the bounded collision probe window */
#define A_GEO_TID_MAX   4095u       /* 12 table-id bits under the selector */
#define A_GEO_ROW_MAX   ((1ull<<33)-1) /* row ids: v packs fine28|disp3|row33 */

typedef struct AGeoIdx AGeoIdx;    /* opaque store handle */

/* ---- the curve codec (pure; test-verifiable against a reference walk) ---- */
u64  a_geo_hilbert(double lon, double lat);          /* encode (deg -> d)   */
void a_geo_unhilbert(u64 d, double* lon, double* lat); /* decode (d -> deg) */
/* the raw lattice codec (public for tests: golden vectors) */
u64  a_geo_hilbert_xy(u32 x, u32 y);
void a_geo_xy(u64 d, u32* x, u32* y);

/* ---- store lifecycle ----
 * table_id: the catalog table this store indexes (advisory: geo rows
 * live in geo's own band; the table's row ids are what put() carries).
 * cat: ADVISORY ONLY (the vector.h contract): a descriptor blob is
 * mirrored through a_catalog_put_meta(table_id, A_CAT_META_GEO...) on
 * open for observability; NULL cat is legal and nothing degrades.
 * Registration law: open registers the P_SCAN_GEO plan-node ops (the
 * item-21 registry) for this process — the FIRST owner wins, so a
 * binary that already registered its own P_SCAN_GEO ops (the
 * test_planner_v2 proof) keeps them: open tolerates A_ERR_BUSY from
 * the registry and stays fully functional on the C API. */
int  a_geo_open(ADb* db, ACatalog* cat_or_null, u64 table_id, AGeoIdx** out);
void a_geo_close(AGeoIdx*);

/* ---- writes ---- */
/* upsert one point; row_id is the caller's row identity (33 bits —
 * the value packs fine28|disp3|row33, the displacement-exact layout).
 * Errors: A_ERR_BUSY the displacement window filled (the collision
 * law above); A_ERR_RANGE row_id > A_GEO_ROW_MAX; A_ERR_IO db failure. */
int  a_geo_put(AGeoIdx*, double lon, double lat, u64 row_id);
/* remove the point at (lon, lat, row_id) — the exact triple, so the
 * bounded displacement never removes the wrong neighbor. */
int  a_geo_del(AGeoIdx*, double lon, double lat, u64 row_id);
u64  a_geo_count(AGeoIdx*);

/* ---- kNN (expanding-ring) ---- */
typedef struct AGeoHit { u64 row_id; double lon, lat, dist_m; } AGeoHit;
/* k nearest points to (lon, lat), haversine-ranked, sorted ascending.
 * Returns the count found (<= k) or a negative A_ERR_* code. */
int  a_geo_knn(AGeoIdx*, double lon, double lat, u32 k,
               AGeoHit* out, u32 cap);

/* ---- rectangle queries (A23 scope; dateline-aware) ---- */
/* row callback: (row_id, d64) — d64 is the row's EXACT curve position
 * (the full u64 Hilbert index; a_geo_unhilbert materializes (lon,lat)
 * on demand). The rect gate streams hits at scan speed; per-row degree
 * materialization is the CALLER's choice, not the store's tax. */
typedef int (*AGeoRowFn)(void* ctx, u64 row_id, u64 d64);
/* rect inclusive of its edges; lon0 > lon1 = the antimeridian wrap.
 * Returns A_OK or the first nonzero callback code (consumer stop),
 * never silently truncates. */
int  a_geo_rect(AGeoIdx*, double lon0, double lat0, double lon1,
                double lat1, AGeoRowFn fn, void* ctx);

/* ---- instrumentation (the honest-attribution law) ---- */
typedef struct AGeoStats { u64 n_pts, n_rows_put, n_collisions; } AGeoStats;
void a_geo_stats(const AGeoIdx*, AGeoStats* out);

#endif

# Geospatial reference (geo store)

Austere reference for the geospatial store: Hilbert-curve u64 encoding,
cell hierarchy, durable B+Tree range scans, expanding-ring kNN, and
dateline-aware rectangle queries. Contract source: `include/geo.h`;
implementation: `src/index/geo/geo.c`. Measured gates:
[benchmarks.md](benchmarks.md).

## Encoding and precision

Points map to the 2D Hilbert curve over a 2^32 × 2^32 integer lattice:

```
x = floor((lon + 180) / 360 * 2^32)   (lon in [-180, +180), wrap)
y = floor((lat  + 90) / 180  * 2^32)   (lat in [-90, +90], clamped)
d = hilbert2d(x, y)                    (u64: 16 two-bit Gray steps)
```

A prefix of `d` of 2L bits is the level-L cell and occupies one
contiguous run of d-space. Lattice pitch: 360 / 2^32 = 8.38e-8 degrees
of longitude = **9.32 mm at the equator** (4.66 mm of latitude). Two
points closer than one pitch share `d`; `row_id` disambiguates
identity, geometry is stored exactly in the packed (k,v) pair and
re-derived on read. Distances for kNN ranking are haversine on the
WGS84 sphere (R = 6,371,008.8 m).

## Row layout and collision law

Rows live in the catalog band under selector `0xE0`:

```
k = A_CAT_BAND | (0xE0<<48) | (table_id:12 <<36) | cell:36
v = (d_fine:28) <<36 | (disp:3) <<33 | (row_id:33)
```

`cell = d >> 28` (top 36 curve bits), `d_fine = d & 2^28-1`. A
displaced row's key cell is `home + disp`; readers reconstruct
`((key_cell - disp) << 28) | d_fine`. A put probes `k..k+7` for a free
slot (`A_GEO_DISPLACE_MAX = 8`); exhausting the window fails
`A_ERR_BUSY` loudly. Row ids are 33 bits (`A_GEO_ROW_MAX`); table ids
12 bits (`A_GEO_TID_MAX = 4095`). Query scans widen by the probe window
and post-filter on exact geometry.

## Scope law (amendment A23)

- **Point + rectangle queries only** for 0.0.2. Rectangles are
  `(lon0, lat0, lon1, lat1)` inclusive of edges; `lon0 > lon1` is the
  legal antimeridian-wrap spelling (splits into west/east caps).
- **Out of scope** (documented): polygons, linestrings, SRID-aware
  projections — PostGIS-grade validity machinery is its own research
  surface.

## API surface

| call | contract |
| --- | --- |
| `a_geo_open(db, cat_or_null, table_id, &geo)` | open; registers `P_SCAN_GEO` plan-node ops (first owner wins; `A_ERR_BUSY` from registry tolerated) |
| `a_geo_close(geo)` | close |
| `a_geo_put(geo, lon, lat, row_id)` | upsert one point; `A_ERR_BUSY` when displacement window fills; `A_ERR_RANGE` if row_id > 33 bits |
| `a_geo_del(geo, lon, lat, row_id)` | delete exact triple |
| `a_geo_count(geo)` | point count |
| `a_geo_knn(geo, lon, lat, k, out, cap)` | expanding-ring kNN, haversine-ranked ascending; returns count or negative `A_ERR_*` |
| `a_geo_rect(geo, lon0, lat0, lon1, lat1, fn, ctx)` | rectangle row callback `(row_id, d64)`; dateline-aware; returns first nonzero callback code |
| `a_geo_hilbert(lon, lat)` / `a_geo_unhilbert(d, &lon, &lat)` | curve codec |
| `a_geo_hilbert_xy(x, y)` / `a_geo_xy(d, &x, &y)` | raw lattice codec (golden vectors) |
| `a_geo_stats(geo, &st)` | `n_pts`, `n_rows_put`, `n_collisions` |

The store registers the plan-node kind `P_SCAN_GEO` through the item-21
registry (executes/composes/EXPLAINs through `a_exec_run` with zero
`exec.c` edits). There is no dedicated SQL grammar for geo at this
tree; the surface is the C API and the registered plan node.

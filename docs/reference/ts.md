# Time-series reference (ts store)

Austere reference for the time-series store: the raw→1m→1h→1d DBSP
cascading views, the A21 late-data contract, time_bucket/gapfill/locf,
DDSketch quantiles, Gorilla-class ATSP page compression, and TTL-tier
retention. Contract source: `include/ts.h`; implementation:
`src/index/ts/ts.c`. Measured gates: [benchmarks.md](benchmarks.md).

## Model and layout

A sample is `(series, timestamp, f64 value)`. Timestamps are epoch
seconds (`u32` in the raw key: 32 bits ts + 8 series + 8 table under
the selector; second resolution). One raw row per sample:

```
k = A_CAT_BAND | (0xE1<<48) | (table_id:8 <<40) | (series:8 <<32) | (ts_s:32)
v = the f64 value's IEEE bits
```

View rows live in their own band (`0xE2`), per tier level 0..3
(raw, 1m, 1h, 1d; `A_TS_TIER_SECS = {1, 60, 3600, 86400}`), lane 0=sum,
1=count, 2=min, 3=max, bucket 28 bits:

```
k = A_CAT_BAND | (0xE2<<48) | (table_id:8 <<40) | (series:8 <<32)
    | (level:2 <<30) | (lane:2 <<28) | (bucket:28)
v = the lane's aggregate
```

Caps: table ids 0..255 (`A_TS_TID_MAX`), series 0..255
(`A_TS_SERIES_MAX`), bucket < 2^28.

## Cascade and late data (A21)

- Every tier is an incremental view over Z-set deltas; each tier's
  output feeds the next. The f64 group accumulator lives in `ts.c` over
  the same delta interface (dbsp's u64 aggregates cannot sum doubles).
- **Late data is always accepted**; every affected bucket of every tier
  updates retroactively and converges to a full recompute.
  `a_ts_lateness` sets an advisory watermark (never gates acceptance).
- **Overwrite law**: `(series, ts)` is the primary key; a re-put
  retracts the committed row's value from the cascade first.
- **Durability**: raw rows are the truth for live windows; view rows
  checkpoint per flush; `a_ts_tick` checkpoints before sweeping;
  recovery replays live raws and loads view rows only for pre-watershed
  buckets.
- **TTL tiers**: per-level retention seconds (0 = keep forever); the
  host owns the clock (`now_s`); raw sweeps before views.

## API surface

| call | contract |
| --- | --- |
| `a_ts_open(db, cat_or_null, table_id, &ts)` | open; registers `P_SCAN_TS` plan-node ops |
| `a_ts_close(ts)` | close |
| `a_ts_put(ts, series, ts_s, value)` | ingest; always accepts late samples; re-put retracts first |
| `a_ts_count(ts)` | raw sample count |
| `a_ts_lateness(ts, allowed_lateness_s)` | advisory watermark; returns previous |
| `a_ts_view_get(ts, series, tier, lane, bucket, &out)` | one lane aggregate; `A_ERR_NOTFOUND` if absent |
| `a_ts_view_scan(ts, series, tier, fn, ctx)` | iterate view rows in bucket order; cb `(bucket, sum, count, min, max)` |
| `a_ts_time_bucket(ts_s, tier)` | `ts_s / A_TS_TIER_SECS[tier]` |
| `a_ts_gapfill(ts, series, tier, start_bucket, end_bucket, fn, ctx)` | walk inclusive bucket range; missing buckets repeat last observation (locf); before first observation emits `has=0` once and stops |
| `a_ts_quantile(ts, series, q, &out)` | DDSketch quantile in [0,1]; relative error <= 2*alpha (default alpha 0.005); `A_ERR_NOTFOUND` if no samples |
| `a_ts_scan(ts, series, lo_ts, hi_ts, fn, ctx)` | raw range scan inclusive, ts order |
| `a_ts_retention(ts, retention_secs[4])` | per-tier retention seconds |
| `a_ts_tick(ts, now_s)` | sweep expired rows; returns rows swept |
| `a_ts_page_encode` / `a_ts_page_decode` | ATSP page codec (magic + version; loud `A_ERR_CORRUPT` on foreign bytes) |
| `a_ts_stats(ts, &st)` | `n_pts`, `n_view_rows`, `n_late`, `n_swept`, page counters |

The page cache is derived state: delta-of-delta timestamps (Gorilla
varint) + XOR-encoded f64 values (leading/trailing zero masks). The
durable truth is the row set. The plan node `P_SCAN_TS` is registered
through the item-21 registry; no dedicated SQL grammar exists at this
tree (API + plan node surface).

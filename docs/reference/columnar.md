# Columnar projections reference

Austere reference for the CDC-fed columnar projection store: FastLanes
bit-packing + FOR integer planes, ALP floats, the FSST-derived string
coder, zone maps, late materialization, A22 compaction, and the Arrow
Flight export. Contract source: `include/columnar.h`; implementation:
`src/index/columnar/columnar.c`. Measured gates:
[benchmarks.md](benchmarks.md).

## Model and layout

A projection mirrors a source table's `(k,v)` rows into columnar pages:
column 0 is always `k` (U64), column 1 is `v` typed `A_COLC_U64` or
`A_COLC_F64` per the projection spec. Pages are derived cache: the
source band rows are the truth, open rebuilds from them, and the CDC
feed keeps pages current. Every page carries magic + version; foreign
bytes refuse loudly.

Constants: `A_COL_PAGE_VALUES = 8192`, `A_COL_PACKET = 1024`,
`A_COL_MAX_COLS = 2`.

## Encodings

- **Integers**: per-page FOR base + FastLanes bit-packing in the
  transposed plane layout (value j's bit i lives in plane i, word
  j>>6, bit j&63; 1024 values per packet, 8 packets per page). The
  aggregation identity:
  `sum(values) = n*base + Σ_i 2^i * popcount(plane_i)` — one popcount
  per plane word, no unpacking.
- **Floats**: ALP (adaptive lossless floating-point): per-chunk best
  `(exponent, factor)` search; integers via FOR+bitpack; small
  exceptions vector (raw f64 + position).
- **Strings**: FSST-derived dictionary coder (256 symbols,
  frequency-built pair merges, longest-match encode); exact round-trip,
  not byte-identical to full FSST (documented simplification).
- **Zone maps**: every page carries per-column `(min,max)` in its
  header; range-predicated scans skip whole pages.
- **Late materialization**: aggregates and predicates run over packed
  pages; rows materialize only for surviving selections.

## API surface

| call | contract |
| --- | --- |
| `a_col_open(db, cat_or_null, table_id, &spec, &col)` | open; rebuilds pages from source rows; registers `P_SCAN_COL` plan-node ops |
| `a_col_close(col)` | close |
| `a_col_apply_batch(col, ops, n_ops)` | CDC feed of committed source ops (PUT appends fragment pages, DEL clears live bits) |
| `a_col_rows(col)` / `a_col_pages(col)` | counters |
| `a_col_agg(col, col_idx, lo, hi, &agg)` | fused aggregate over packed pages, zone-map pruned; `AColAgg{count,sum,mn,mx}`; `A_ERR_NOTFOUND` if no page intersects |
| `a_col_select(col, col_idx, lo, hi, fn, ctx, cap_rows, &n_out)` | late-materialized row callback `(row_id, value)` ascending; `A_ERR_TOOBIG` if more than cap (never silent truncation) |
| `a_col_bitpack` / `a_col_bitunpack` / `a_col_popcount_sum` | FastLanes codec surfaces |
| `a_col_alp_encode` / `a_col_alp_decode` | ALP codec (exact round-trip) |
| `a_col_fsst_encode` / `a_col_fsst_decode` | FSST-derived codec (exact round-trip) |
| `a_col_compact(col)` | A22 size-tiered compaction; returns pages rewritten |
| `a_col_arrow_query` | Arrow Flight ticket query fn for `col/<tid>/<col>` tickets (page bytes ride UTF8 column per the binary-in-utf8 convention) |
| `a_col_stats(col, &st)` | `n_rows`, `n_pages`, `n_fragments`, `n_dead_slots`, `pack_ns`, `unpack_ns` |

## A22 compaction

Size-tiered: fragments merge at >=4; a page whose live fraction drops
below 1/2 rewrites. Space amplification is bounded by the gate in
[benchmarks.md](benchmarks.md).

## Arrow export (item-36 amendment)

Packed pages export over the existing Arrow Flight surface
(`src/net/arrow_flight.c`'s `AArrowQueryFn` ticket contract); the
out-of-process client decodes with this header's kernels. The surface
is API/plan-registry (no dedicated SQL grammar at this tree).

# Vector search reference (Vector 2.0)

Austere reference for the filtered vector index: Extended-RaBitQ with
the SAQ-informed unbiased estimator, ACORN filtered ANN, FP16 rerank,
the binary-quantization tier, the filter planner, tombstones/compaction,
and Matryoshka prefix storage. Contract source: `include/vector.h`;
implementation: `src/index/vec/vector.c`. Measured gates:
[benchmarks.md](benchmarks.md).

## Model and caps

- Dimension: 1..`A_VEC_MAX_DIM` (1536). Rank bits 1..4 per vector.
- Index state is per-table: a contiguous pool page run holds RaBitQ
  codes + rotation metadata; FP16 rerank vectors live in pinned vpages;
  ACORN adjacency lives in plain DB rows below reserved bands. Updates
  flow through the raft commit path (ACID + MVCC-versioned).
- `cat` is advisory only (NULL legal; nothing degrades).
- Capacity law: the pinned vpage floor plus the walk's edge-btree
  working set must fit the buffer pool; `a_vec_open`/`a_vec_put`
  project the footprint and refuse `A_ERR_TOOBIG` when it cannot fit.
  Storage failures propagate (never a silent degraded result).

## SQL surface

Vector top-k lowers to `P_SCAN_VECTOR` from
`ORDER BY <vector-col> <op> <$n|[...]> LIMIT k`:

| operator | metric |
| --- | --- |
| `<=>` | cosine (`SOP_COSINE`) |
| `<->` | L2 (`SOP_L2`) |
| `<#>` | dot (`SOP_DOT`) |

The query vector is either a bind parameter `$n` or a literal vector
`[e1, e2, ...]` (<= 8 constant elements). `ORDER BY ... DESC` is
rejected `A_ERR_TOOBIG` (the search API is ascending top-k only; no
farthest-k mode). `LIMIT` is required. Unbound `$n` at execution
refuses `A_ERR_BUSY` (never guesses).

```sql
SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3
SELECT * FROM docs ORDER BY embedding <-> [1, 2, 3] LIMIT 3
```

## API surface

| call | contract |
| --- | --- |
| `a_vec_open(db, cat, table_id, dim, rank_bits, capacity_hint, seed, &idx)` / `a_vec_open2(..., flags, &idx)` | open; `A_VEC_OPEN_BINARY` selects codes-only tier at open, `A_VEC_OPEN_MATRYOSHKA` adds the 1/4-dim coarse prefix region (dim must be a multiple of 32; else `A_ERR_TOOBIG`) |
| `a_vec_close` | unregisters GC roots |
| `a_vec_put(idx, row_id, v, flags)` | upsert; `A_VEC_PUT_NORMALIZE` normalizes; re-put replaces; delete/re-put supported |
| `a_vec_del(idx, row_id)` | soft delete (vpage tombstone + live-map gate) |
| `a_vec_count(idx)` | live count |
| `a_vec_search(idx, q, k, filter, hits, &n_out)` | top-k filtered ANN; returns hit count (0 = zero hits, not an error); binary tier refuses `A_ERR_BUSY` |
| `a_vec_tier_binary(idx)` | switch to codes-only tier after open, before first put; `A_ERR_BUSY` otherwise |
| `a_vec_search_binary(idx, q, k, overscan, fetch, ctx, hits, &n_out)` | exhaustive estimate scan + rescore of top `overscan` (0 = default 512) via caller fetch callback; `A_ERR_NOTFOUND` drops a candidate |
| `a_vec_binary_footprint(idx)` | measured bytes/vector |
| `a_vec_filter_plan(idx, filter, &mode, &n_pass_est)` | planner probe: 0 = inline (ACORN two-hop), 1 = pre, 2 = post |
| `a_vec_compact(idx, &dead_edges, &vp_before, &vp_after)` | A19 tombstones compaction: rewrites neighbor lists without dead targets, rebuilds back-rings, copies live FP16 values into fresh vpages; transactional; no-op on binary tier |
| `a_vec_dbg_stale_edges(idx)` | stale edge diagnostic (O(live*M0), test/measurement) |
| `a_vec_set_kernels` | override RaBitQ/FP16 kernel function pointers (C reference vs SIMD/A64 differentials) |
| `a_vec_ttl_watch` | register TTL prune hook |

## The 2.0 mechanisms

- **Unbiased RaBitQ estimator (item 29 / B19 closure)**: stores
  `ip = <uu,u>` per vector; the kernels divide by the unbiased
  alignment-corrected form (RaBitQ SIGMOD'24 Eq. 5, SAQ lineage). The
  estimator error leg measures the reduction against the biased alpha
  form. Recall gates run at 512d and 1536d; B19 is closed.
- **Binary tier (item 30)**: stores only rank-bit codes + scalars; no
  FP16 vpages, no ACORN graph. At 512d rank 1 the slot is 96 B/vec
  (code plane 64 B = exactly 1/32 of fp32). Search is exhaustive
  estimate scan + shortlist rescore.
- **Filtered planner (item 31)**: deterministic from mask popcount:
  PRE (exhaustive estimate + exact rerank over passing rows) while
  `n_pass <= 4096`; POST (unfiltered walk widened to 4k/selectivity,
  filter rerank output) for light filters beyond it; INLINE (ACORN
  plain/two-hop) for the hard middle band. `AVecFilter.min_rank` keeps
  override semantics (1 = plain inline, >=2 = two-hop; 0 = auto).
  Every mode honors the filter.
- **Tombstones + compaction (A19)**: deletes are soft; `a_vec_compact`
  reclaims vpage pages and rewrites edge lists so churn does not grow
  the pinned floor or the stale-edge working set.
- **Matryoshka (item 33)**: rank-1 code of the first 1/4 of rotated
  dims; scan paths run a coarse pass and refine promising candidates
  with the full-rank code.

## Boundaries

- Disk-resident ANN (item 32) is deferred: it rides the blob page store
  (item 8, deferred) and the 10M×512d gate corpus is not expressible
  on this 7.6 GB box under VA caps.
- TLS/X.509, HNSW graph index, and in-process ML are on the plan's NO
  list.

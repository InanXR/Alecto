# Full-text search reference (FTS 2.0)

Austere reference for the full-text index surface: the FST term
dictionary, positional phrase queries, the Levenshtein fuzzy automaton
and suggester, BM25F fielded scoring, Stream VByte postings, and the
A20 segment/merge policy. Contract source: `include/fts.h` and
`include/hybrid.h`; implementation: `src/index/fts/fts.c`,
`src/index/hybrid/hybrid.c`. Measured gates: [benchmarks.md](benchmarks.md).

## Storage model and caps

Rows live in the catalog band under FTS's sub-selector. The dictionary
is a minimal acyclic FST (Daciuk-built, Lucene BlockTree-informed) plus
a bounded pending tail; term ordinals (`gord:21`) replace the 0.0.1
16-bit slots. Every cap is physical key bit-packing and refuses
`A_ERR_TOOBIG` loudly, never truncates:

| cap | value |
| --- | --- |
| tables | 1..1023 |
| distinct terms per table | < 2^21 = 2,097,152 ever (incl. retired) |
| term bytes | 64 |
| doc ids | < 2^21 = 2,097,152 |
| one doc row | 2^17 lanes × 8 B = 1 MiB header + 8 B per distinct term + position streams |
| tf / doc length | <= 65535 (clamped; weighted tf clamps identically) |

## SQL surface

`MATCH(col) AGAINST('terms')` lowers to `P_SCAN_FTS` (top-k row-id
search; requires `LIMIT k`, no joins/group/order/where conjunctions —
the planner rejects other shapes with `A_ERR_TOOBIG`). Terms are
AND-combined and capped at 8 terms per query (alpha-query-14: >8 terms
is an honest reject, never a silently narrowed AND).

Phrase queries (item 26) use a **double-quoted AGAINST argument**: the
whole argument must be exactly one quoted span (`"term1 term2"` inside
the SQL string literal); mixed quoted/unquoted text is `A_ERR_TOOBIG`.
Phrase adjacency stops at a BM25F field boundary.

```sql
SELECT * FROM docs WHERE MATCH(body) AGAINST('hello world') LIMIT 5
SELECT * FROM docs WHERE MATCH(body) AGAINST('"shares words"') LIMIT 5
```

Fuzzy search and the suggester are C API surfaces (no SQL grammar at
this tree). The SQL FTS path is single-field; fielded scoring is set
through the API.

## API surface

| call | contract |
| --- | --- |
| `a_fts_open(db, cat, table_id, &idx)` / `a_fts_close` | open/close the index for a table |
| `a_fts_put(idx, doc_id, text, len)` | idempotent per doc_id (re-put replaces); single field weight 1.0, bit-identical to `a_fts_put_fields` with one such field |
| `a_fts_fields_set(idx, weights, n_fields)` | BM25F field weights baked before first put; later calls `A_ERR_BUSY` |
| `a_fts_put_fields(idx, doc_id, fields, n_fields)` | fielded indexing; field 0 is the default single field |
| `a_fts_del(idx, doc_id)` | delete a doc |
| `a_fts_count(idx)` / `a_fts_term_count(idx)` | live doc/term counts |
| `a_fts_search(idx, terms, n_terms, k, hits, &n_out)` | BMW top-k, AND-combined, exact vs brute-force BM25 |
| `a_fts_phrase(idx, terms, n_terms, k, hits, &n_out)` | positional + next-word phrase top-k, BM25 over phrase terms |
| `a_fts_prefix(idx, prefix, plen, fn, ctx)` | lexicographic prefix walk over FST + tail |
| `a_fts_range(idx, lo, lo_len, hi, hi_len, fn, ctx)` | byte-order range walk, hi inclusive |
| `a_fts_fuzzy(idx, term, max_edits, fn, ctx)` | Levenshtein automaton (distance <= 2, pattern <= 64 bytes; larger `A_ERR_TOOBIG`) intersected with the FST; ASCII-lowercase folded; every live term emitted once |
| `a_fts_suggest(idx, term, fn, ctx)` | symmetric-delete precompute over top-8192-DF terms unioned with the automaton, deduped (the error-suggester consumer) |
| `a_fts_sv_encode` / `a_fts_sv_decode` | Stream VByte: one control byte per 4 ints (2 bits each: 00=1B, 01=2B, 10=3B, 11=4B) |
| `a_fts_tokenize` | shared tokenizer (lowercase ASCII fold, unicode codepoints kept) |
| `a_fts_ttl_watch` | register the index as the TTL sweep prune hook |
| `a_fts_fst_pending` / `a_fts_fst_pending_bound` / `a_fts_fst_merges` | A20 diagnostics: pending tail, size-tiered bound `max(64K, last FST epoch)`, completed merges |

## A20 segment/merge policy

One persisted FST snapshot plus a bounded pending tail (created +
deleted events). The tail merges (rebuild + persist) at
`A_FTS_FST_PENDING_MAX` or the size-tiered bound; the segment-count
bound is 1 FST + 1 pending tail, never an unbounded segment list.

## Hybrid fusion

`include/hybrid.h`: `a_hyb_rrf` (Reciprocal Rank Fusion, k=60, ties by
best individual rank then row_id), `a_hyb_weighted` (min-max
normalized weighted sum), and `a_hyb_calibrate` (deterministic
coordinate ascent over an 11-step weight grid maximizing mean
precision@k; no ML in process). `P_FUSION` is the executor plan node;
the planner does not emit it.

## Unicode boundary (item 96)

UTF-8 text round-trips byte-exact through storage and the FTS tokenizer
(tokenizer folds ASCII A-Z only; non-ASCII codepoints are kept as-is
and the FST dictionary is byte-level over the term bytes). The
case-fold boundary is therefore ASCII today — full Unicode folding is
the additive path the byte-level FST design leaves open, documented as
a boundary rather than silently half-done.

## Errors and style

All index refusals are cataloged errors (`A_ERR_TOOBIG`, `A_ERR_BUSY`,
`A_ERR_NOTFOUND`, `A_ERR_NOMEM`); see [ERRORS.md](ERRORS.md). The
single-field path is bit-identical to the pre-0.0.2 engine; the BM25
differential gate pins it.

# β-2 WAVE REPORT — F-2: FTS 2.0 (items 24-28 + amendment A20)

**Agent:** F-2 (FTS 2.0) · **Clone:** `clones/f2` ·
**Base:** `1c5d006` (the prior F-2 commits; fresh-session adoption) ·
**License:** every commit rides the frozen BSL 1.1 + Alecto Additional
Use Grant.

**All five W3 FTS items (24-28) and the A20 amendment are LANDED —
zero deferrals. Items 24, 25, 26, 28 were committed by the prior F-2
instances; this session audited them, completed item 27's dirty WIP,
fixed the wave-end gate blockers, and measured every gate on the
final tree.**

## THE PER-ITEM TABLE

| # | Item | Verdict | Where |
|---|------|---------|-------|
| 24 | FTS 2.0: FST term dictionary — kills slot:16 + fold32 horizon; prefix/range | **LANDED** | 993a8a1 (+ this commit's FST build/load fixes) |
| 25 | Fuzzy search: Levenshtein automata over the FST + symmetric-delete suggester | **LANDED** | 1c5d006 (+ this commit's epsilon-closure + bit-parallel NFA + ≤1ms gate) |
| 26 | Phrase queries: positional index + Bahle '01 next-word accelerator | **LANDED** | d8a10fa (+ this commit's field-boundary phrase law) |
| 27 | BM25F fielded scoring + weighted hybrid fusion (RRF → calibrated weights) | **LANDED** | this commit |
| 28 | Posting-list compression: Stream VByte SIMD | **LANDED** | 7e4c074 (re-measured this session) |
| A20 | FTS segment/merge policy (attached to 24) | **LANDED** | 993a8a1 + this commit (size-tiered merge, diagnostics, 100K loop gate) |

## THE GATES — every number (final tree, this clone)

| Gate | Result |
|------|--------|
| selftest | **15/15** |
| test_tx | **7,859,429/7,859,429 passed — output md5 `843ecaa52a3e5bfb660c5702400192dd`, byte-identical to the historical golden** |
| test_fts_hybrid (`A_FTS_DOCS=5000`) | **13/13** — includes bm25f, fusion_calibrated, capacity, phrase, fst, wal_watermark |
| test_fts_fst (heavy: `A_FTS_FST_LIGHT=0 A_FTS_PHRASE_GATE=1`) | **4/4** — 2^20 FST + fuzzy ≤1ms + 100K-doc phrase <10ms |
| bench_fts_v2 (VByte + A20 loop) | **PASS** — svbyte gate 4,197 M ints/s; A20 loop stable |
| test_errors (style gate) | **500/500** — style sweep 408 call sites / 437 message literals |
| audit-tests | clean — every main-bearing test binary wired |
| audit-knobs | clean — every knob classified, every axis armed |
| C17 `-Werror -pedantic -Wconversion -Wsign-conversion` | clean on every changed file |

### Item 24 — the 2^20-term FST gate (the P0)

Measured by `test_fts_fst` with `A_FTS_FST_LIGHT=0` at the 98,304-page
pool (seed 31337):

- **2^20 = 1,048,576 distinct terms indexed** — build 318,481 ms
  (3,292 terms/s, sim env); `a_fts_term_count == 1,048,576`.
- **No collision class**: 1,024 seeded exact-lookup probes each
  resolve uniquely; the full ordered walk emits all 1,048,576 terms in
  lexicographic reference order, each once (no fold32 hash address).
- **Prefix gate: 64 queries, mean 0.022 ms, worst 0.040 ms (< 1 ms
  required)**; full walk 1,048,576 terms in 11.7 ms; range
  `[w007, w007z)` 4,096 terms in 0.046 ms.
- **Reopen: 556 ms**; term count and ordered walk identical after
  replay (the FST rows the merge policy persisted are load-bearing).

### Item 25 — fuzzy ≤1 ms at 2^20 terms

- **Differential exactness at 2^20**: `a_fts_fuzzy("w260abc", D=2)`
  emitted **45 terms == brute-force edit-distance scan over all
  2^20 terms** (set equality checked term-by-term). This gate caught
  the missing epsilon-closure class (trailing pattern deletes:
  `w260abc` vs `w0260ab`); fixed with the closed bit-parallel NFA.
- **Timing gate: 32 queries, mean 0.345 ms, worst 0.827 ms** (max
  hits 3,172) — **< 1 ms PASS**. The NFA is bit-parallel (u64 rows
  per edit distance, 2-word path for 64-byte patterns); the light
  differential (24 seeded queries) and the suggester union/dedup pass
  in `test_fts_fst` fuzzy_gate.

### Item 26 — phrase <10 ms at 100,000 docs

`test_fts_fst` with `A_FTS_PHRASE_GATE=1`:

- **100,000 docs** built in 133,249 ms; selective 2-term phrase
  (`tokenN tail`, 200 queries): **mean 0.00 ms, worst 0.01 ms** —
  the plan's `< 10 ms` gate passes with margin.
- The every-doc phrase (`shares words`, O(100K) candidates) is
  asserted for correctness at k=10 and measured at 82.48 ms; it is
  reported, not gated (the honest O(matching docs) floor).
- Field-boundary law fixed in this session: phrase adjacency stops at
  a BM25F field boundary (next-word sentinel), and the doc-row stream
  decoder reads per-field tf vbytes — pinned by the cross-field test.

### Item 27 — BM25F + calibrated fusion (this session's completion)

- **BM25F fielded scoring**: `a_fts_fields_set` (weights baked before
  first put; BUSY after), `a_fts_put_fields`; weighted tf + weighted
  len stored; single-field path (weight 1.0) is bit-identical to the
  pre-item-27 engine (the BMW differential remains 0/200 mismatches,
  bit-identical scores).
- **Calibrated fusion**: deterministic coordinate ascent over the
  11-step weight grid maximizing mean precision@k across probes;
  **fusion gate: calibrated precision@10 0.2000 vs RRF 0.0000**
  (weights 1.00/0.00/0.00) — the measured `>= RRF baseline` margin.
- Fielded puts, weighted rank order, BUSY law and reopen durability
  pass in `test_fts_hybrid` 13/13.

### Item 28 — Stream VByte ≥1B ints/s

`bench_fts_v2` (seed 31337):

- shape 0 (gap lane, width-1): **5,588 M ints/s**
- shape 1 (width-clustered tfs): **3,361 M ints/s**
- **posting-decode composite: 4,197 M ints/s** (≥ 1,000 M gate — PASS)
- shape 2 adversarial random mix: 222 M ints/s (reported, ungated —
  no uniform control runs exist in that shape).

### A20 — segment/merge policy (ingest-then-query at 100K docs)

- **Size-tiered merge policy**: the pending tail merges at
  `max(64K, last FST epoch)` (geometric tiers 64K, 128K, 256K, ...),
  so one persisted FST snapshot + one bounded pending tail — never an
  unbounded segment list. `a_fts_fst_pending` / `a_fts_fst_pending_bound`
  / `a_fts_fst_merges` expose the state.
- **2^20-term ingest: merges = 5, pending tail = 0 (< 1,048,576 bound)**
  — the policy fired across the full vocabulary.
- **bench_fts_v2 A20 loop**: **100,000 docs in 60.6 s (1,650 docs/s)**;
  100 query samples (constant-selectivity fixed term + prefix):
  **mean 0.974 ms, worst 2.775 ms; early median 0.708 ms → late median
  1.314 ms** (stable within the 4×+0.5 ms gate); **merges = 2, pending
  end 68,926 (max observed 68,926) < bound 131,075; segments = 1 FST +
  bounded tail**.
- A20 also exposed and fixed the FST build's O(n²) final-node
  signature collision (all final nodes shared one hash bucket: 65K-term
  merge 33.4 s → 2.7 s), the O(terms) reopen posting scans (now 8
  ordered sub-band scans), and the commit-path GC storm at 2^20 terms.

## BYTE-IDENTITY VERDICTS

- **test_tx: IDENTICAL** — 7,859,429/7,859,429 passed; output md5 `843ecaa52a3e5bfb660c5702400192dd`, the historical golden, unbroken through the wave.
- **Single-field FTS path: IDENTICAL** — `a_fts_put` == single-field
  `a_fts_put_fields` with weight 1.0; the item-27 weighted arithmetic
  is exact identity in IEEE; the BMW differential gate (200 queries)
  is bit-identical (0 mismatches); item-26 single-field position
  streams are byte-identical (field sentinel only changes multi-field
  streams).
- **Stream VByte**: round-trip byte-exact on all three shapes; scalar
  and AVX2 paths identical output.
- **Style gate**: `test_errors` 500/500; style sweep 408 call sites /
  437 message literals validated (no new error literals added).

## MACHINE-LAW COMPLIANCE

Every heavy ran `nice -n 19`, explicit `ulimit -v` caps (2,000,000 KB
battery legs; 2,500,000 bench; 2,800,000 test_tx; 3,500,000 the 2^20
FST gate), `timeout`, ONE heavy process at a time; `/proc/loadavg`,
`ps` and `free` checked before the heavy runs; builds single-job/light
`make -j2`. No sibling heavy was running during the measured gates.
The sim-env test knobs `A_FTS_FST_LIGHT`, `A_FTS_PHRASE_GATE`,
`A_FTS_CAP_FULL` are classified AXIS in `scripts/audit-knobs.sh` and
armed in `scripts/knob-matrix.sh`.

## HONEST ATTRIBUTION

- **Items 24, 25, 26, 28** were landed by the prior F-2 instances
  (`993a8a1`, `1c5d006`, `d8a10fa`, `7e4c074`); this session adopted
  the clone, audited the committed work, and kept those landings.
- **Item 27** (BM25F + calibrated fusion) was the prior instance's
  uncommitted WIP; this session reviewed/finished it, strengthened the
  calibration gate to a real margin (0.2000 vs 0.0000), fixed the
  multi-field phrase stream decode + field-boundary sentinel, and
  committed it.
- **This session's fixes to committed work** (all forced by the
  wave-end gates, all pinned): FST signature includes `ford` (the
  O(n²) merge blocker); FST persist ascending seq order; posting load
  one scan per sub-band; FST row-batch writer rides the 128-op group
  ceiling; A20 size-tiered merge threshold + diagnostics; fuzzy NFA
  epsilon closure + bit-parallel state + NUL-terminated walk paths;
  2^20 test GC/pool tuning (assertions unchanged).
- **engine-62** (real-env recovery post-checkpoint tail window) was
  filed by the prior F-2 item-24 work at `20b04b4`; it is an open
  storage-side finding, untouched by this wave's sim gates.
- No new external dependencies; zero-dep C17 throughout; new code is
  `-Wconversion -Wsign-conversion` clean.

## CENSUS DISPOSITION

| Row | Disposition |
|-----|-------------|
| 24 (FTS 2.0 FST, the P0) | **LANDED** — all gates measured above |
| 25 (fuzzy + suggester) | **LANDED** — 1M differential + ≤1 ms gate measured |
| 26 (phrase queries) | **LANDED** — 100K-doc <10 ms gate measured |
| 27 (BM25F + calibrated fusion) | **LANDED** — precision@10 ≥ RRF measured |
| 28 (Stream VByte) | **LANDED** — 4,197 M ints/s ≥1B measured |
| A20 (segment/merge) | **LANDED** — 100K ingest-query loop stable, bounded tail, merges fired |

## COMMIT MAP

| Commit | Content |
|--------|---------|
| 993a8a1 | item 24 — FST term dictionary |
| d8a10fa | item 26 — phrase queries + next-word |
| 7e4c074 | item 28 — Stream VByte |
| 1c5d006 | item 25 — fuzzy search + suggester |
| 20b04b4 | engine-62 open finding (filed by F-2) |
| (this commit) | item 27 completion + wave-end gate fixes + report |

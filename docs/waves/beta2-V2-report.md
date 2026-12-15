# β-2 WAVE REPORT — V-2: VECTOR 2.0 (items 29-33 + amendment A19)

**Agent:** V-2 (VECTOR 2.0) · **Clone:** /tmp/alecto-beta2-v2 ·
**Base:** f045a24 (the Q-2 harvest) · **License:** every commit rides
the frozen BSL 1.1 + Alecto Additional Use Grant.

**Every in-scope item landed: 29 (the P0, closes B19), 30, 31, 33,
and the A19 amendment — five commits, every gate's number measured at
the final tree; item 32 deferred with its written reason below.**

## THE PER-ITEM TABLE

| # | Item | Verdict | Where |
|---|------|---------|-------|
| 29 | Vector 2.0: SAQ-informed RaBitQ encoding — **closes B19** (THE P0) | **LANDED** | 91c7129 |
| 30 | Binary-quantization tier + rescoring (96%-memory class) | **LANDED** | 05c2189 |
| 31 | Filtered vector search: the pre/post/inline planner (PVLDB 18) | **LANDED** | 11c13d0 |
| A19 | Vector deletion/tombstones + the compaction pass (attached to 29) | **LANDED** | 2462880 |
| 33 | Matryoshka prefix storage: coarse 1/4-dim pass, refine on hit | **LANDED** | (this commit) |
| 32 | Disk-resident ANN on the blob page store | **DEFERRED — reason below** | — |

Five of five in-scope items + the amendment landed; item 32 deferred
with its written reason.

## ITEM 32 — THE DEFERRAL (written reason)

The plan seats DiskANN-class layout ON the blob page store (item 8,
S-2's W1 territory). At this tree (the Q-2 harvest) item 8 has NOT
landed: blob.c is still the v2.1 content-addressed CHUNK store
(SHA-256-addressed 64 KB blobs in the 0x7C band) — the wrong
substrate for a DiskANN layout: no (page, off, len) tuple
indirection, no random-access page reads (chunk rows stream
content-addressed), no reclaim-unit-aligned placement. Building the
>RAM tier on the chunk store would mean re-uploading whole 64 KB
chunks per random page read — the design the plan's item 8 exists to
replace. Coded against the CURRENT blob API it would not be a
DiskANN-class layout; pretending otherwise would be dishonest.
Second reason: the item's gate corpus (10M x 512d = ~10 GB on disk)
is not expressible on this 7.6 GB box under the VA caps — the gate
could not have been measured here today. Hand-off: the moment S-2's
blob page store lands, the >RAM tier builds on it — the engine's
pieces are in place (the binary tier's page-wise scan + the fetch
rescore hook ARE the DiskANN beam/cache/rescore skeleton; the blob
page store supplies the page-backed code/vector files).

## THE GATES (every number, from the runs at the landings)

| Gate | Law | Number | Verdict |
|------|-----|--------|---------|
| selftest | 15/15 | 15/15 at every landing | PASS |
| test_tx | 7,859,429 | 7859429/7859429 at every landing | **BYTE-IDENTICAL** (4 runs, one per landing; zero vector-engine linkage in the tx battery — structural neutrality verified) |
| test_vector | 7 legs | 7/7 at every landing | jit differential 2000x4 bit-identical |
| test_vector_v2 | 5 legs | 5 -> 11/11 | +est_error (81%), +dim1536, +binary_tier, +filter_planner, +tombstone_compact, +matryoshka |
| test_edge | 620 | 620/620 | PASS (the edge consumer) |
| test_sim_index | 11/11 | 11/11 | vec workload rec 1.000/1.000, fails 0 |
| audit-tests | clean | every main-bearing binary wired | test_vec_a64_harness wired (the qemu leg) |
| audit-knobs | clean | no new env knobs | the overscan/min_rank/flags are API parameters |
| A64 differential | qemu gate | 24/24 bit-identical (harness) + native disassembly clean | see the item-29 broker note |

## ITEM 29 — the P0: B19 closed, every number

- THE MECHANISM: the alpha's estimator was the biased form (<q,uu>
  with no alignment correction — every candidate carried its own
  scale noise ~ (sum|u_j|)^2/d_eff). The landing stores ip = <uu,u>
  per vector and the kernels divide (RaBitQ's SIGMOD'24 Eq. 5
  unbiased form; the SAQ sweep's -80% lineage, arXiv 2509.12086).
- **est_error leg (real engine codes, 512d, rank 4, 4800 pairs):
  biased 0.0367 -> unbiased 0.0070 mean relative distance-estimate
  error = 81% reduction** — the SAQ band, on this engine's encoding.
- THE RECALL GATES (fair rows: real env, fresh gen_vectors corpora,
  GT verified file == cosine == L2 over all 100 queries at BOTH dims;
  the engine returns L2 — the equivalence is what makes the rows fair):
  - 512d, N=12000, Q=100: **recall@10 = 1.0000** (before the encoding
    1.0000; p50 614ms -> 558ms; est/query 12319 -> 12325 — flat, the
    flood regime dominates at this scale; the walk converges on
    ranking quality, not visit count).
  - 1536d, N=5000, Q=100: **recall@10 = 1.0000** (before 1.0000).
  B19's 0.0090-class was already re-attributed to the pool wedge
  (v2.1.2 4A: fail-loudly + the capacity law); this landing closes
  the plan's P0 with the measured rows at BOTH gate dims plus the
  mechanism number behind them. The battery now runs recall legs at
  BOTH media dims (the coverage-gap law extended).
- All three estimator implementations bit-identical: C reference ==
  AVX2 (test_vector jit_diff, 2000x4) == A64 (the mini-harness under
  qemu-aarch64, 24/24). The kernel ABI grew the ip word — the two
  differentials finite-ize it (test_vector.c mine; test_jit_a64.c
  BROKERED, Q-2's file, 4 lines, same envelope rule as r/nrm).

## ITEM 30 — the 96%-memory class

- Footprint measured at 512d rank 1: **96 B/vec total slot (95.3%
  saved vs fp32's 2048B); the code plane alone is 64B == EXACTLY
  1/32 of fp32** (the identity the leg gates). The tier stores no
  FP16 vpages (the pinned-vpage floor is zero), no ACORN graph (no
  edge rows).
- Scan+rescore accuracy@10 = **1.0000** (N=2000, 20 queries, the
  default overscan 512); the loud A_ERR_BUSY refusal of a_vec_search
  on the tier; delete/re-put; the overscan curve measured: rank-1
  0.56@32 -> 0.99@64 -> 1.00@128+.
- THE BUG THE PROBE CAUGHT (fixed pre-landing): the rescore stopped
  at the first k fetches — accuracy FELL as overscan rose (0.05 ->
  0.01); the whole-shortlist rescore flipped the leg to 1.0000.

## ITEM 31 — the planner (PVLDB 18(12) lineage)

- The decision (deterministic from the filter's popcount):
  PRE (filter-then-exact over the qualified set) while n_pass <=
  4096; POST (unfiltered walk, filter the rerank output) for light
  filters beyond it; INLINE (the alpha ACORN walk) in the hard middle
  band. min_rank overrides preserved.
- **THE ITEM GATE: filtered recall@10 at 1% selectivity (popcount 7)
  at 512d = 1.0000** (auto-PRE; the qualified set reranks exactly).
- The decision table asserted across the popcount matrix (@10K:
  pc1=POST, pc2/3/7=PRE); POST behavior 0.9900 at pc=1; forced
  INLINE two-hop 0.9900 at 1/16 (the alpha path intact); every mode
  leak-checked (no mode may return a failing row).
- The first cut narrowed POST's pool to the survey's multiple-of-k
  (80) and measured 0.85 — the multiple is a FLOOR, not a target;
  the full-width pool measured 0.99 (fixed pre-landing).

## A19 — tombstones + compaction (the churn gate)

- The hole measured: 50% delete+re-add @512d N=800 grew the pinned
  vpage floor 267 -> 400 (+133; the 4A capacity law then rejects
  corpora the pool could hold) and left **10,518 stale edge rows**
  (live-map-skipped — correct, but the walk's real working set drifts
  above the law's n_live projection — the wedge returns under churn).
- a_vec_compact: edge lists rewritten without dead targets (10,518
  -> 0), back-rings rebuilt, the vpage store rebuilt into fresh pages
  (400 -> 267, exactly the pre-churn base — reclaimed) transactionally
  (mint-fill-swap; failure leaves the index untouched).
- The churn gate: recall@10 = 1.0000 pre-churn, **1.0000 post-churn
  pre-compact** (tombstones cost no correctness), **1.0000
  post-compact**; deleted ids never resurrect; double-delete NOTFOUND.

## ITEM 33 — Matryoshka prefix storage

- Storage: +32 B/vec at 512d (96 -> 128 on the binary tier) — a
  self-contained rank-1 code of the first 1/4 rotated dims, laid out
  at the item-29 kernel contract (the first cut forgot the ip-after-
  planes layout — caught by the probe, fixed).
- THE THROUGHPUT GATE: the coarse-pass instrument (overscan 1, 100
  queries; the rescore/refine pushed out): full-scan vs coarse+refine
  = 2.02x (>= 2x gated; observed 2.02x in-battery under load
  at nice 19, 2.98x quiet-box).
- RECALL RETAINED: default overscan 1.0000 (gated >= 0.95); the
  tight-band overscan-64 point: tiers agree within 0.02 (0.93 ==
  0.93 — the full-scan baseline itself sits at the corpus's band).
- TWO REAL BUGS the gate work forced into the open, both fixed:
  the scans' O(N*W) linear-eviction pool (replaced by a total-order
  bounded heap — bit-identical results, 20000x4000-differential
  proven) and the never-put-slot NaN pollution (liveness now read
  from the canonical row_of[] mirror; slots stamped FREE at mint —
  the item-30 tier's overscan-64 accuracy rose 0.65 -> 0.95+).
  The coarse kernel is a SEPARATE baked kernel ((dc,1)) — the JIT
  bakes dim/rank at emit time; reusing the main kernel was the first
  cut's 0.03-accuracy bug (caught by the probe).

## THE FAIR ROWS (the operator's cross-engine bench, byte-format unchanged)

| dim | N | Q | rank | build | QPS | p50 | recall@10 |
|-----|---|---|------|-------|-----|-----|-----------|
| 512 | 12000 | 100 | 4 | 385s (old) / 372-680s* | 2 | 614ms -> 558ms | 1.0000 -> 1.0000 |
| 1536 | 5000 | 100 | 4 | 246s (old) / 251s | 5 | 193ms -> 200ms | 1.0000 -> 1.0000 |

*build wall-clock is box-load-dependent (three sibling agents; the
old/new deltas are within the observed load variance — the CPU work
per put changed only by ip's 4 bytes + 2 flops).

## MACHINE-LAW COMPLIANCE

Every heavy ran nice 19 + ulimit -v 2000000 + timeout, ONE of mine at
a time; the fuzz campaigns and the siblings' batteries were yielded
to (the box ran at load 5-9 for stretches — my runs waited); /tmp
(tmpfs) pressure from bench databases was drained when it broke
a_node_open (the "node open" failures were tmpfs exhaustion —
reclaimed ~1.8 GB of my own dead bench dirs). The aarch64 cross-
build is blocked at HEAD by a PRE-EXISTING -Werror fortify break in
src/util/error.c (verified on the pristine tree — the cross gcc
15.2's __snprintf_chk truncation warning) — brokered to the error.c
owner; my A64 differential ran through the landed mini-harness
(make aarch64-vec: qemu-aarch64, 24/24).

## THE BROKER LIST

1. test_jit_a64.c (Q-2's file): the 4-line finite-ip envelope
   extension — required by the kernel ABI's ip word (item 29).
2. src/util/error.c (owner TBD): the pre-existing aarch64
   cross-build break (__snprintf_chk truncation under the cross
   gcc's fortify headers) blocks `make aarch64` at HEAD for every
   agent — the standing qemu gate is unreachable until it's fixed;
   the aarch64-vec make target + test_vec_a64_harness are the
   reproducible interim.
3. Item 32's hand-off (see the deferral): S-2's blob page store is
   the substrate; the fetch-rescore hook is the DiskANN rescore
   skeleton waiting for it.

## THE FINAL-TREE GATE SWEEP (post-dec4e5d, the exact landed code)

| Gate | Number |
|------|--------|
| selftest | 15/15 |
| test_tx | 7,859,429/7,859,429 byte-identical |
| test_vector | 7/7 (jit differential 2000x4 bit-identical, ip finite-ized) |
| test_vector_v2 | **11/11** (5 pre-existing legs + 6 new) |
| test_edge | 620/620 |
| test_sim_index | 11/11 (vec workload rec 1.000/1.000, fails 0) |
| audit-tests | clean |
| A64 qemu differential | 24/24 bit-identical (make aarch64-vec; the kernels are unchanged since item 29's landing) |

## THE COMMIT MAP

| Commit | Item |
|--------|------|
| 91c7129 | 29 — SAQ-informed RaBitQ, closes B19 (the P0) |
| 05c2189 | 30 — the binary tier + rescoring |
| 11c13d0 | 31 — the filtered-search planner |
| 2462880 | A19 — tombstones + compaction |
| dec4e5d | 33 — Matryoshka prefix storage |
| (this) | the wave report + item 32's deferral record |

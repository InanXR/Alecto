# Changelog

Alecto follows the honest-versioning doctrine: 0.0.x is pre-1.0
engineering proof, not a compatibility promise; every release states
what landed, what deferred, and why in its census. The canonical
per-item ledger is `docs/waves/0.0.2-census.md`; this file is the
human-readable summary and never introduces a claim the census does not
carry.

## v0.0.1-prealpha — 2026-12-15 (the Scale & Sophistication milestone)

Thirteen feature waves + the release wave, every commit under the
frozen BSL 1.1 + Alecto Additional Use Grant LICENSE.

### Storage 2.0
- io_uring async-read replay pipeline; raw-syscall ring + classic
  fallback (NVMe write gate pending hardware — no NVMe on this host)
- Recovery 2.0: batched per-record replay + replay retention cadence +
  recover-end snapshot checkpoints (64 MB SMR tail 250s → 13.5s)
- Chunked backup copier; A7 WAL frame compression; A8 full-page-write
  torn-page protection; A9 paced dirty-flush cleaner; A10 O_DIRECT
  alignment probe; A11 EINTR discipline sweep; group-commit autopilot
- B+Tree prefix+tail key compression (1.82× leaf density), page bloom
  filters (100% descent-skip on the gate corpus), zone-map seam,
  pool modes + OPTIMISTIC peek; blob page store, xxHash3-64, TinyLFU
  admission, FDP deferred with written reasons

### Query 2.0
- Copy-and-patch stencil JIT (0.44 µs compile class, 758K distinct
  queries/s), adaptive tiering + prepared-statement plan cache with A12
  DDL-epoch invalidation, plan-node registry (item 21, landed first),
  cardinality feedback, EXPLAIN ANALYZE 2.0, recursive CTEs, A13
  OUTER JOINs, A17 NULL conformance, A18 checked SUM
- B3 (JIT vs gcc ≥0.90×), full-plan fusion, morsel parallelism, window
  functions, GRACE join + A16, SQL:2023 + A14, A15 sort spill deferred
  with written reasons

### Search & data types 2.0
- FTS 2.0: FST term dictionary (2^20-term gate), Levenshtein fuzzy +
  suggester, phrase queries + Bahle next-word, BM25F + calibrated
  hybrid fusion, Stream VByte postings, A20 segment/merge
- Vector 2.0: SAQ-informed unbiased RaBitQ (B19 closed at 512d/1536d),
  binary tier (96 B/vec), filtered planner, A19 tombstones/compaction,
  Matryoshka prefix storage; disk-resident ANN deferred
- Geo: Hilbert u64 store, kNN, dateline-aware rect, A23 scope law
- Time-series: cascading raw→1m→1h→1d views, A21 late-data contract,
  DDSketch quantiles, Gorilla-class ATSP codec, TTL tiers
- Columnar: CDC-fed projections, FastLanes/FOR + popcount-sum, ALP,
  FSST-derived strings, zone maps, A22 compaction, Arrow Flight export
- WASM 2.0 deferred with reason

### Consensus & scale 2.0
- Transport 2.0 multiplexing + pre-vote/check-quorum (A1), membership
  changes, snapshot transfer (+A4/A6), lease formalization, A2/A3/A5
  gates; sharding 2.0, GC 2.0, SSI 2.0, read replicas, admission,
  witness replicas deferred with written reasons

### Safety & verification 2.0
- OpenSSF hardening profile (FORTIFY=3, stack-protector-strong, CET,
  full RELRO), -Wconversion/-Wsign-conversion clean tree, EBR + ASan
  pool redzones, static analysis battery (Coccinelle + sparse +
  census), differential self-oracle (123,397 queries, zero
  violations), protocol-aware DST + checker 2.0, soak harness, Gauntlet
  3.0 (four fault classes + conservation gate)

### Operability, errors, security, release
- pgwire 2.0: pipeline mode, wire txn bracket, SCRAM-SHA-256, COPY
  binary, cancel contract, A29-A32
- WebSocket 4096-connection event loop with EBR session table
- Metrics 2.0 (OpenMetrics exemplars, OTel event ring, /events),
  sampling profiler (/debug/profile), Introspection 2.0
  (information_schema, /agent/discovery, live views)
- Errors 2.0: Δ1-Δ15 complete — E0031 `commit_unknown` + probe fix
  payload, five-class retry taxonomy, ORA-600 prohibition, CWE-209
  scrub, catalog-as-source generation (`tools/errors.src` +
  `errors.json` + `ERRORS.md`), fingerprints, fault-class SLI,
  correlation ids, storm suppression, degraded banner, auto_apply,
  batch errors[], verbosity knob, OTel `error.type`, self-correction
  gate 165/165
- Security 2.0 (items 65-76): Noise_ik/XX encrypted transport,
  TDE-lite at-rest encryption with DEK/KEK envelope, auth-required-by-
  default, AST agent guardrails, RLS leak-channel audit, hash-chained
  audit log + `sys.audit_digest`, wire fuzz campaign (225M iterations
  ASan+UBSan), DoS perimeter, power-on crypto self-test, Ed25519
  release signing, secret-hygiene sweep, security docs set + security.txt
- Release wave (items 61-64): repository reorganization
  (`src/`, `tests/`, `scripts/`), Part-E 2.0 re-measured on this
  hardware + reproducible harness + README contract v2, docs 2.0 +
  LICENSE header sweep + CI, ARM qemu differential re-verified
  (silicon PENDING-ARM-HARDWARE)

### Honest misses and boundaries
- No NVMe on the measurement host: NVMe-class storage gates stay
  pending-hardware (the SMR drive's 17-35 ms random-write ceiling is
  the mechanism behind the storage-bound rows).
- ARM silicon pending hardware; qemu-aarch64 differential is the
  standing gate.
- B3 (0.82× vs gcc -O3), full-plan fusion, morsel parallelism, window
  functions, GRACE join, SQL:2023, disk-ANN, sharding 2.0, GC 2.0,
  SSI 2.0, read replicas, admission, witness replicas, blob page store,
  xxHash3-64, TinyLFU, FDP, WASM 2.0 deferred with written reasons in
  the census.
- Known open engine findings stay in the census findings ledger
  (engine-58 deferred, engine-61 open, engine-62 open).

## v0.0.1-alpha — 2026-12-13

The operability milestone: lease reads, SSI, secondary indexes, the
SQL expansion, the operability surface, the error system, TTL, WASM
triggers, page compression, the ARM64 JIT; 61 battery legs zero
failures; Part-E measured; census 515/515.

## v2.1.2 — "The Bug Hunt"

252 bug rows accounted: 176 fixed with gates, 24 closed with evidence,
51 deferred with written reasons (`docs/history/V2.1.2-PLAN.md`).

## v2.1.1 and earlier

See `docs/history/` for the historical plans and censuses.

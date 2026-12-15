# Alecto

*Named for the Greek Fury whose name means "the unceasing."*

A zero-dependency, crash-safe, distributed key-value database with a
hand-rolled native JIT query compiler, PostgreSQL wire protocol,
full-text/vector/geo/time-series/columnar indexes, encrypted transport
and at-rest storage, and a single-threaded deterministic chaos
simulator — C17 and libc only, no third-party libraries, ever.

**v0.0.1-prealpha** — the Scale & Sophistication milestone, tagged
2026-12-15. Thirteen feature waves + the release wave landed and
verified: 97/97 plan items dispositioned in
`docs/waves/0.0.2-census.md` (every landed row with its gate, every
deferred row with its written reason), Part-E 2.0 re-measured on this
hardware (`docs/reference/benchmarks.md` — the contract), the
repository reorganized (`docs/design/REPO-LAYOUT.md`), docs 2.0 +
LICENSE header sweep + CI, and the qemu-aarch64 differential
re-verified (ARM silicon: PENDING-ARM-HARDWARE).

**One honest sentence:** the engine is proven harder than most
software ever gets proven, the feature surface is broad and gated,
and the benchmark table states plainly which targets this hardware
could not meet and why — `docs/reference/benchmarks.md` is the
contract.

```
alectod        single-node / cluster daemon (UDP/Noise transport + HTTP surface)
alecto-sim     deterministic chaos simulator + linearizability gate
alecto-jit     JIT query compiler tool (run, bench, fuzz, stencil, emit)
alecto-bench   real-hardware performance gates (O_DIRECT disk, signing)
```

Build: `make` (C17, libc only). First fifteen minutes:
[docs/getting-started/](docs/getting-started/install.md). Full battery:
`ALECTO_FTS_DOCS=600 make check-v2`. Reproducible benchmarks:
`scripts/bench/part-e-2.0.sh` (`make part-e`).

## The honest boundary (read this second)

What 0.0.1-prealpha is not, stated plainly rather than papered over:

- **The daemon's client surface is HTTP CRUD** over catalog tables
  (`/health`, `/metrics`, `/events`, `/agent/discovery`, auto-CRUD).
  The PostgreSQL wire protocol is engine-proven (251,147-check
  `test_pgwire` + 4,857 `pgwire_prod` + 439 `test_pgwire_v2`) and
  includes pipeline mode, COPY binary, SCRAM-SHA-256 and the wire txn
  bracket, but the daemon does not expose a SQL TCP port at this tree
  — SQL runs through the query tools and the wire protocol.
- **No NVMe on the measurement host.** The reference laptop's SMR HDD
  has a measured 17–35ms random-write ceiling (4 KB direct
  pwrite+fdatasync p50 17.8ms) and ~24 MB/s sequential direct writes:
  the NVMe-class storage gates (150K durable writes/s, cold reads
  ≥10K QPS, <500ms recovery, 1GB <5s) stay **pending hardware** and
  the table carries the measured SMR numbers + mechanism.
- **ARM silicon is PENDING-ARM-HARDWARE.** The qemu-aarch64
  differential (147 encoding cases + 610-query interpreter-vs-JIT +
  NEON kernel bit-identity) is the standing gate; the native runbook
  stands in `docs/design/ALPHA-ARM64-JIT.md`.
- **The deferred list is written, not hidden:** B3 codegen (0.82× vs
  gcc -O3), full-plan fusion + morsel parallelism (no fused join+agg
  kernel), window functions, GRACE join, SQL:2023 + RETURNING/ON
  CONFLICT, disk-resident ANN, sharding 2.0 (`A_MAX_GROUPS` stays 8),
  GC 2.0, SSI 2.0, read replicas, admission control, witness replicas,
  blob page store, xxHash3-64, TinyLFU admission, FDP placement, WASM
  2.0, SET/SHOW, cursors, slow log, sys.sessions, space reclamation,
  online index rebuild, alectoctl, UDS, full IPv6 dual-stack — each
  with its reason in `docs/waves/0.0.2-census.md`.
- **Known open engine findings** stay in the census findings ledger:
  engine-58 (sim RAM disk demand, deferred), engine-61
  (`pub_batch_classify` case-2, open), and engine-62 (real-env
  recovery drops a nondeterministic window of the post-checkpoint
  tail, open — found by F-2). The release-wave `bench_reads`
  functional failure (6/3000 reads) was the n_groups==1 session-row
  key wrap and is fixed (`bench_reads` 25/25); the transport wedge is
  fixed and the gauntlet 3.0 live run is all phases green.
- **Single-threaded by design** (the TigerBeetle argument: the OLTP
  workload is contentious and synchronization dominates). Everything
  that means "one thing at a time" — the backup copy is
  writer-visible, the JIT scan is single-core — follows from that
  choice, and the benchmark table prices it honestly.

## The headline numbers (Part-E 2.0)

(i5-1135G7, 8 GB RAM, SMR HDD — every row with its gate, mechanism,
and reproduction command in [docs/reference/benchmarks.md](docs/reference/benchmarks.md)):

- **JIT scan 1.58B rows/s** (25.2 GB/s, 43.0× the interpreter; 0.82×
  gcc -O3 — miss named) · **0.44µs copy-and-patch stencil compiles**,
  9,335 distinct queries/s, JIT-to-first-row <50µs
- **Geo kNN 367K pts/s** at 1M points, rect 0.98ms avg · **TS ingest
  167K pts/s** through the views, P99 sketch 0.31% · **Columnar SUM
  9.52B values/s** (25M ints), lag 2.16s, Arrow 3.15B values/s out of
  process
- **Vector recall@10 1.0000 at 512d AND 1536d** (B19 closed; 96 B/vec
  binary tier; 1%-selectivity filtered recall 1.0000) · **FTS 2^20
  terms**, fuzzy 0.345ms mean / 0.827ms worst, 100K-doc phrase 0.01ms
  worst, posting decode 3.76B ints/s
- **4096 WebSocket connections** with 1024-member fanout 100% ·
  **test_tx 7,859,429/7,859,429 — byte-identical through every wave**
  (md5 `843ecaa52a3e5bfb660c5702400192dd`) · selftest 15/15 · chaos
  seed-3 zero linearizability violations
- **Backup stall 16.1ms** (gate <500ms) · **Recovery 2.0 64MB tail:
  **13.5s first-serve** (64MB tail on SMR; 18.5× the alpha 250s; NVMe <500ms gate pending hardware)** · **Durable writes 336/s on SMR** (NVMe gate
  pending hardware; mechanism: drive's 17–35ms random-write ceiling)
  · **Replicated writes 3,253/s sustained** (p99 0.29ms; quiet-window
  peaks 331–349K/s; standing-pump collapse documented)
- **Pipeline mode **82.6K simple q/s vs 245K pipelined cycles/s (2.97×)**** · **test_errors 1,798/1,798**
  style sweep · **Δ15 self-correction gate 165/165** ·
  **security 2.0:** Noise transport, TDE-lite, auth-required-by-
  default, AST guardrails, RLS leak audit, hash-chained audit,
  225M-iteration ASan+UBSan wire-fuzz campaign

## What it is

1. **Direct-I/O storage engine with time-travel MVCC.** A 4 KB page
   buffer pool with adaptive eviction over `O_DIRECT` files (io_uring
   async reads, pwritev+fdatasync fallback); a copy-on-write B+Tree
   with prefix+tail key compression, page blooms, zone-map seam, and
   immutable snapshots (`AS OF tx_id`); CRC32C-checksummed WAL with
   group-commit autopilot, frame compression, full-page-write
   torn-page protection, and recover-end snapshot checkpoints; page
   compression and optional at-rest ChaCha20-Poly1305 encryption with
   a DEK/KEK envelope.

2. **Query engine 2.0.** Copy-and-patch stencil JIT + full x86-64
   AVX2 JIT + ARM64 emitter (same IR); adaptive tiering and a
   prepared-statement plan cache with DDL-epoch invalidation; a
   table-driven plan-node registry (geo/ts/columnar register without
   touching `exec.c`); cardinality feedback; EXPLAIN ANALYZE 2.0;
   recursive CTEs; OUTER JOINs; NULL conformance; checked SUM; SQL
   frontend with MATCH/AGAINST, vector `<=>`/`<->`/`<#>`, joins,
   CTEs, views, triggers, TTL.

3. **Search & data types 2.0.** FTS 2.0 (FST dictionary, fuzzy
   Levenshtein + suggester, phrase/next-word, BM25F, calibrated hybrid
   fusion, Stream VByte, A20 merge policy); Vector 2.0 (unbiased
   RaBitQ, binary tier, filtered planner, tombstones/compaction,
   Matryoshka); geo Hilbert store; cascading time-series views with
   late-data contract and DDSketch; CDC-fed columnar projections with
   FastLanes/FOR, ALP, FSST-derived strings, A22 compaction and Arrow
   Flight export.

4. **Multi-Raft over raw UDP + Noise.** Leader election with
   pre-vote/check-quorum, log replication, snapshot transfer,
   joint-consensus membership, witnesses/learners, lease/ReadIndex
   reads, transport multiplexing, and Noise_ik/XX encrypted links
   (25519_ChaChaPoly_SHA256, pinned static keys, fail-closed).

5. **Security 2.0.** SCRAM-SHA-256 pgwire auth, auth-required-by-
   default (E0027), AST-level agent guardrails per API key, RLS leak-
   channel audit, hash-chained audit store (`sys.audit_digest`),
   power-on crypto self-test, DoS perimeter, secret-hygiene sweep,
   Ed25519 release signing, and the STRIDE threat model where every
   named threat maps to a running gate (`docs/security/`).

6. **Errors 2.0.** Stable `ALECTO-EXXXX` ids generated from one
   source (`tools/errors.src` → `error_catalog.inc`, `errors.json`,
   `ERRORS.md`), the five-class retry taxonomy with the `probe` class
   (E0031 `commit_unknown` + `sys.submits` watermark probe), no
   ORA-600 catch-all, CWE-209 sanitization, fingerprints + error
   stats, fault-class SLI, correlation ids, storm suppression,
   degraded banner, auto_apply, batch errors[], verbosity, OTel
   `error.type`, and the quantified self-correction gate.

7. **Deterministic simulation testing.** Every source of
   nondeterminism hides behind one environment interface: the 5-node
   cluster, its disks (including lying drives and torn sectors), its
   network (partitions, drops, reordering), and its clocks run in a
   single-threaded discrete-event loop driven by one seed — while a
   Wing-Gong linearizability checker validates every client history,
   and the checker itself is gated by permanent made-to-fail
   proof-of-teeth vectors. The self-oracle runs 123,397 queries with
   zero violations.

## The testing discipline (why the numbers mean something)

The full battery (`ALECTO_FTS_DOCS=600 make check-v2`) is selftests +
chaos seed-3 (zero linearizability violations) + every wave battery;
`make audit-tests` proves no main-bearing test is unwired;
`make audit-knobs` proves every env knob is classified and every axis
armed; `make gen-check` proves the error catalog artifacts agree with
`tools/errors.src`; `make static-check` proves the Coccinelle + sparse
census is exact; `make docs-check` gates links, fences, paths and
runnable commands; `make aarch64-check` runs the qemu-aarch64
differential; sanitizers (ASan+UBSan) and the gauntlet 3.0 fault
classes are part of the release verification. Every behavior-neutral
landing is proven byte-identical (`test_tx` 7,859,429 checks; the
reorg and LICENSE header sweep were gated the same way); the
error-message style is mechanically enforced on every battery run
(1,798 checks); and findings are filed with their evidence in
`docs/bug-hunt/` and the census ledger.

## Documentation

The docs follow the Diátaxis structure — every page serves exactly one
of the four needs:

- [Getting started](docs/getting-started/install.md) — tutorials:
  build, first query
- [How-to guides](docs/how-to/deploy-3node.md) — deploy a cluster,
  configure, monitor, shut down, back up, TTL, triggers, tune, bulk
  COPY
- [Reference](docs/reference/benchmarks.md) — the benchmark table,
  SQL, configuration keys, HTTP API, system views, FTS, vector, geo,
  time-series, columnar, the error contract + frozen error catalog,
  release signing
- [Design](docs/design/ARCHITECTURE.md) — architecture, repo layout,
  design decisions, debugging instrumentation, ARM64 JIT
- [Security](docs/security/threat-model.md) — STRIDE threat model,
  crypto disclosure, hardening reference, disclosure policy
- [History](docs/history/V2.1.2-PLAN.md) — the bug-hunt census and
  wave plans; [waves](docs/waves/0.0.2-census.md) — the 0.0.2 census
  and reports; [bug-hunt](docs/bug-hunt/) — the findings record,
  sacred and untouched

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Security policy:
[SECURITY.md](SECURITY.md) + [security.txt](security.txt). Changelog:
[CHANGELOG.md](CHANGELOG.md).

## Zero dependencies, forever

C17 and libc. No TLS library, no JSON library, no parser generator,
no compression library, no math library beyond what the CPU gives.
The build is one Makefile; the layout is the kernel's (`src/`,
`include/`, `cmd/`, `tests/`, `scripts/`, `docs/` — see
[REPO-LAYOUT.md](docs/design/REPO-LAYOUT.md)); everything hand-rolled
because everything was audited. Licensed under the frozen BSL 1.1 +
Alecto Additional Use Grant ([LICENSE](LICENSE); Apache-2.0 Change
License, Change Date 2030-12-31).

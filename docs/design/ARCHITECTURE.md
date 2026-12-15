# ALECTO ARCHITECTURE — Module Charters (0.0.2)

Every module owns its files, its naming, and its public surface. A module
may not reach into another module's internals; if it needs something,
the other module promotes a public API or the request goes to arbitration.
The repository layout (0.0.2 W7 item 61) is documented in
[REPO-LAYOUT.md](REPO-LAYOUT.md); paths below are the post-reorg ones.

## src/util/ — Leaf libraries (no deps on anything above)
- **crc32c.c**: CRC32C (slicing-by-8). Constants: none tunable.
- **rng.c**: SplitMix64-based seeded RNG. Every consumer owns its stream.
- **hmap.c**: Open-addressing u64→u64 hash map. Fixed-capacity, no resize.
- **slab.c**: Cell-bump allocator. Setup-path only, never per-row.
- **crypto.c**: SHA-256/HMAC/PBKDF2/SCRAM/Ed25519/ChaCha20-Poly1305/X25519.
  Constant-time on all secret-dependent paths. RFC vectors in tests.
- **crypto_selftest.c**: power-on KAT battery (shared vectors in
  `include/crypto_kat.h`); daemon refusal E0018/exit 3.
- **error.c**: structured error catalog (generated from `tools/errors.src`),
  style law, retry taxonomy, fingerprints, correlation.
- **log.c / ops.c / profile.c / stackguard.c / twheel.c**: structured log,
  config + signals + systemd unit, SIGPROF sampler, sigaltstack crash
  guard, timer wheel.

## src/storage/ — DIO storage engine
### core/
- **db.c**: The database facade. Owns: checkpoint, GC (mark+freelist),
  meta double-buffering, MVCC version sequence, recovery 2.0 (batched
  replay + recover-end snapshot checkpoint). Integrates btree+pool+wal.
- **btree.c**: COW MVCC B+tree. Owns: insert/delete/get/scan, snapshot
  list, snap_pred, inline u64 AND vpage-ref values, bloom/zone seam.
- **vpage.c**: Variable-width slotted pages. Owns: slot allocation,
  compaction, variable-width value storage.
- **tuple.c**: Order-preserving composite-key codec. Pure functions.
- **catalog.c**: System catalog over reserved band rows. DDL through raft;
  the sysview registry (sys.stats/txns/gc/last_error/audit_digest) and
  the live-view seam.
- **variant.c**: Binary VARIANT encode/decode + shredding. Pure.
- **branch.c**: Zero-copy DB branching over MVCC roots.
- **blob.c**: Content-addressed 64KB chunk store. Owns: dedup, refcount.

### io/
- **env.c**: AEnv vtable: file I/O (sim + real), TCP/UDP hooks, mem,
  clock. All nondeterminism enters here; O_DIRECT probe + io_uring.
- **pool.c**: Page cache over the data file. Slots, eviction, freelist,
  page modes, encryption seal/open seam, dirty tracking.
- **wal.c**: Write-ahead log. Block-per-flush, per-record CRC, segment
  rotation, torn-tail truncation, group commit, frame compression/FPW.
- **backup.c**: online backup, restore, PITR, chunked copier.

## src/tx/ — Transactions & financial ledger
- **hlc.c**: Hybrid logical clock (48-bit physical + 16-bit counter).
- **txn.c**: Parallel-commit coordinator. Owns: intent/status rows,
  resolve protocol, racing-pair first-committer-wins.
- **ledger.c**: Double-entry 128-bit ledger. Pure state machine + codecs.

## src/query/ — Query engine
### parser/
- **qlang.c / sql.c**: AlectoQL mini-language and the SQL frontend.
- **plan.c** (planner/): Cost-based planner; lowers AST → plan tree;
  plan-node registry dispatch; RLS injection.
- **plancache.c** (planner/): LRU prepared-statement cache with the A12
  DDL-epoch invalidation stamp.
### exec/
- **interp.c**: AlectoQL interpreter; the differential reference.
- **exec.c**: Batch executor (1024-row vectors, JIT lowering, registry
  dispatch).
- **parallel.c**: Worker pool for parallel plan execution.
- **rls.c**: Row-level security policies (fail-closed).
- **session.c**: Server-side transaction sessions, SSI.
### jit/
- **jit.c**: x86-64 AVX2 JIT + copy-and-patch stencil tier.
- **jit_a64.c**: ARM64 emitter (same IR, fixed 4-byte words).
- **jit_vec.c / jit_vec_a64.c**: RaBitQ / FP16 vector kernels.

## src/consensus/ — Multi-Raft
- **raft.c**: Raft state machine: elections (pre-vote + check-quorum),
  replication, snapshots, joint-consensus membership, ReadIndex/lease.
- **transport.c**: Reliable ordered per-peer streams over datagrams;
  Noise handshake frames ride the stream as PM_NOISE_HS.
- **noise.c**: Noise_ik / Noise_XX (25519_ChaChaPoly_SHA256) core.
- **cluster.c**: Node glue: apply hook, snapshot build/install, client
  submit, group ranges, membership, witnesses/learners.
- **proto.c**: Message encode/decode (wire format with CRC).

## src/index/ — Secondary indexes & stores
- **fts/fts.c**: FST term dictionary, positional/phrase index, fuzzy
  Levenshtein automaton, BM25F, Stream VByte postings, A20 merge policy.
- **vec/vector.c**: RaBitQ 2.0 (unbiased estimator), ACORN filtered ANN,
  binary tier, filtered planner, tombstones/compaction, Matryoshka.
- **geo/geo.c**: Hilbert-curve u64 store, cell hierarchy, expanding-ring
  kNN, dateline-aware rect, JIT intersection filters.
- **ts/ts.c**: cascading raw→1m→1h→1d DBSP views, DDSketch quantiles,
  Gorilla-class ATSP page codec, TTL tiers, late-data contract.
- **columnar/columnar.c**: CDC-fed projections, FastLanes/FOR bitpack,
  ALP, FSST-derived strings, zone maps, A22 compaction, Arrow export.
- **graph/graph.c**: Dual-adjacency property graph.
- **hybrid/hybrid.c**: RRF, weighted, calibrated fusion.

## src/stream/ — Incremental computation
- **dbsp.c**: Z-set algebra + incremental operators. Pure state machines.
- **cdc.c**: Raft apply → Z-set deltas → view pipelines. Checkpoint/restore.

## src/net/ — Protocol servers
- **pgwire.c**: PostgreSQL v3.0 wire protocol; Simple/Extended, pipeline
  mode, COPY binary, SCRAM-SHA-256, cancel contract, live views.
- **http.c**: HTTP/1.1 parser + auto-CRUD REST routes, /health, /metrics,
  /events, /debug/profile, /agent/discovery.
- **ws_realtime.c**: RFC 6455 WebSocket + live queries + broadcast +
  presence (4096-connection event loop, EBR session table).
- **sync.c**: Local-first delta sync.
- **arrow_flight.c**: Arrow IPC writer + Flight-style streaming server.

## src/auth/ — Identity, tenancy, audit
- **auth.c**: Tenants, users, JWT (EdDSA), refresh tokens, API keys,
  quotas, guardrail profiles.
- **audit.c**: Hash-chained append-only audit store + sys.audit_digest.

## src/compute/ — Sandboxed compute
- **wasm_vm.c**: WASM 1.0 interpreter with fuel + linear memory bounds.
- **wasm_jit.c**: WASM-to-x86-64 JIT.
- **edge.c**: Edge function registry + SQL/realtime integration.

## src/sim/ — Deterministic simulation
- **sim.c**: The chaos kernel. Owns: fault schedule, event loop, checker
  invocation, workload dispatch.
- **check.c**: Wing-Gong linearizability checker + checker 2.0 additions.
- **sim_tx/sim_dbsp/sim_index/sim_sec/sim_parallel/sim_vals**: DST
  workload plugins; linked per harness (excluded from SIM_SRC).

## Naming law
- Public function: `a_<module>_<verb>[_<obj>]` (e.g. `a_btree_insert`)
- Public type: `A<Module><Concept>` (e.g. `ATree`, `AVecIdx`)
- Public constant: `A_<MODULE>_<NAME>` (e.g. `A_WAL_BLOCK_SIZE`)
- Internal helper: file-static, `<module>_` prefix (e.g. `wal_write_cur`)
- Inter-module contract: NO `x` suffix — promote or delete
- Test binary: `test_<module>` (e.g. `test_btree`)
- Env knob: `ALECTO_<MODULE>_<KNOB>` (e.g. `ALECTO_SIM_SEED`)
- Debug master switch: `a_debug` (was `a_sim_prog`)

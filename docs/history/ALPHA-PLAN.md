# ALECTO 0.0.1-ALPHA — THE ENGINEERING GROUNDWORK

**Base:** 0.0.1-prealpha @ b4480e5 (the v2.1.2 "Bug Hunt" tree — 252 bug
rows accounted, the sound checker, the real crash harness, the
demand-gated gauntlet, the byte-identical battery). **Ship gate:** every
Part-E benchmark number measured on this hardware, published in the
README, tagged `v0.0.1-alpha`.

## The philosophy

Prealpha proved the engine. Alpha proves the **product**: the operator
can install it, configure it, monitor it, recover from failures, tune
performance, and trust the numbers. When an AI agent eventually reads
the docs and the API surface, it can figure the system out without a
human in the loop: self-describing APIs, rich introspection, honest
error messages, and docs that don't lie.

## The ship list

| # | Item | Est. lines | Priority | Wave |
|---|------|-----------|----------|------|
| A1 | Lease reads (read index first, lease behind config) | ~300 | **P0** | α-1 |
| A2 | Auto-GC (background vacuum on the version-fanout axis) | ~200 | **P0** | α-1 |
| A3 | SERIALIZABLE isolation via SSI (single-node first) | ~400 | P1 | α-2 |
| A4 | Secondary indexes (compound-key B+Tree) | ~500 | P1 | α-2 |
| A5 | Large-value overflow (vpage → blob chain) | ~300 | P1 | α-1 |
| A6 | Hash JOIN (INNER, key equality) | ~600 | P2 | α-2 |
| B1 | WAL batch tuning (64-128 ops/flush) | ~100 | **P0** | α-1 |
| B2 | Pool auto-tuning (hit-rate driven) | ~50 | P1 | α-1 |
| B3 | JIT closing to ≥0.90× of gcc -O3 | ~200 | P2 | α-3 |
| C1 | Structured logging (levels, timestamps, fields, JSON opt) | ~200 | **P0** | α-1 |
| C2 | /health + /metrics (Prometheus text) | ~150 | **P0** | α-1 |
| C3 | Config file (INI, --print-config) | ~100 | **P0** | α-1 |
| C4 | Graceful shutdown (SIGTERM/USR1/HUP/QUIT) | ~100 | **P0** | α-1 |
| C5 | systemd integration (--print-systemd-unit, sd_notify direct) | ~50 | P1 | α-1 |
| D1 | EXPLAIN (cost) + table statistics | ~300 | P1 | α-2 |
| D2 | SQL expansion (CREATE INDEX/ALTER/TRUNCATE/DISTINCT/UNION) | ~800 | P1 | α-2 |
| D3 | SQLSTATE mapping (complete, tested) | ~50 | **P0** | α-1 |
| E  | The benchmark baseline (the alpha contract) | ~500 | **P0** | α-1 scaffold → α-3 numbers |
| F  | Agent-friendly prep (introspection, error messages, docs) | ~200 | P2 | α-3 |

Total ~5,000 lines on 113K — a 4.4% addition: "proven engine" →
"operable database."

## The alpha performance targets (Part E — the README contract)

| Benchmark | Alpha gate |
|---|---|
| Point reads hot (lease/read-index) | ≥100K QPS, p50 <10µs, p99 <50µs |
| Point reads cold | ≥10K QPS (NVMe) |
| Durable writes (NVMe) | ≥100K/s (B1 target 150K/s) |
| Mixed 50/50 | ≥80K/s combined |
| Range scan 1M rows (DRAM) | ≥1B rows/s JIT |
| Replicated writes 3-node | >50K/s, p99 <2ms LAN |
| Crash recovery 64MB WAL tail | <500ms (1GB <5s) |
| Online backup stall | <100ms |
| Vector 1M×512d | ≥1K QPS, recall@10 ≥0.95 |
| FTS 100K docs | ≥100 QPS, precision@10 = 1.0 |
| Pool hit rates | point >95%, seq >90%, eviction <5% |
| JIT vs gcc -O3 -march=native | ≥0.90× |
| Parallel scan (4 workers) | ≥6× |

## SCOPE NOTES (the engineering review — binding)

1. **B1 coalescing is WITHIN-BATCH ONLY.** Consecutive PUTs to the same
   key inside ONE group-commit batch may collapse to the last value —
   the batch is the atomicity unit (B2's law). Coalescing ACROSS
   batches breaks the acked-replay contract and is forbidden.
2. **A3 SSI is single-node/session-scoped for alpha.** Read-set
   tracking + write-set overlap detect-abort (SQLSTATE 40001) on the
   session's snapshot path. Distributed SSI across cluster nodes is a
   beta-scale design item — document it as the scoped boundary.
3. **A4 index collisions recheck.** The 32-bit-hash + 32-bit-key
   compound is a filter: index-only scans MUST recheck the predicate
   against the row (hash collisions are legal false positives).
   Uniqueness enforcement needs the full-value compare path.
4. **C5 stays zero-dep.** sd_notify is a datagram write to
   $NOTIFY_SOCKET — no libsystemd. The INI parser, the Prometheus text
   emitter, the JSON log option: all hand-rolled, C17, -Werror clean.
5. **A1 lands Read Index first** (heartbeat quorum confirm, no clock
   assumptions), lease reads behind a config flag; the lease fails safe
   to ReadIndex whenever unexpired-proof is unavailable. The sim's
   clock-skew fault class is the lease's chaos gate — the
   linearizability checker must pass with reads served off-log in BOTH
   modes.
6. **The v2.1.2 laws carry over in full:** machine law (nice 19,
   per-test ulimit, ONE heavy process machine-wide, ps+free check
   before every run/build, single-job builds), census accounting (every
   item fixed/closed/deferred with its reason — nothing silently
   dropped), byte-identity for behavior-neutral changes (before/after
   diffs in the commit), honest attribution, every new binary wired
   (audit-tests) and every new knob classified (audit-knobs).

## THE WAVE PARTITION (file-disjoint, 4 agents max concurrent)

**Wave α-1** (spawn now):
- **Agent L (lease):** A1 — src/consensus/{raft.c, transport.c,
  cluster.c}, include/{raft.h, cluster.h}; the sim's read path
  (src/sim/sim.c read-drive + the lease knob); the read-QPS bench.
- **Agent O (operability):** C1-C5 + D3 — src/util/log.c (new),
  src/net/http.c, src/net/pgwire.c, cmd/alectod.c, the config/log
  includes; a new test_binary for log/config/shutdown + the SQLSTATE
  table test.
- **Agent S (storage-perf):** A2 + B1 + B2 — src/storage/{wal.c,
  pool.c, db.c}, the sys-stats surfaces they report; wal_perf +
  pool_perf + the F5-line gates.
- **Agent B (baseline):** E-scaffold + A5 — tests/bench_* (the E
  suite: read/recovery/replicated/vector/FTS benches — the operator's
  preserved harnesses are the starting point), src/storage/{vpage.c,
  blob.c} for the overflow.

**Wave α-2** (after α-1 merges): the query cluster, serialized by file
ownership — A3 (session.c/txn.c) ∥ A4 (catalog.c/btree.c/sql.c DDL/
plan.c) → A6 + D2 (plan.c/exec.c/parallel.c) → D1 (plan.c + stats).

**Wave α-3:** B3 (jit.c) + F (introspection + docs + the README
contract) + the final E numbers → release commit + tag `v0.0.1-alpha`.

## The board law

Every agent reports: the item table (fixed/deferred with reasons), the
gates run with numbers, byte-identity verdicts, caps + coordination
compliance. The orchestrator verifies each landing against the battery
and keeps the census.

---

## WAVE α-2 (the partition, frozen at b130933)

The query cluster's files (sql.c/plan.c/exec.c) cannot parallelize —
one agent owns them per phase. Three concurrent + one queued:

- **Agent C (consensus)**: alpha-consensus-01 (the vote-deny liveness
  wedge — the quorum-anchored deny window; L's candidate patch at
  docs/waves/reports/vote-deny-candidate.patch is BLOCKED by the
  seed-2 gate: read the finding) + alpha-consensus-02 (the peak-rate
  apply-path fail-stop race). Files: src/consensus/*, tests/bench_*.
  Gate: bench_reads m3 leg 21/25 → 25/25 + the 13-seed × 2-mode chaos
  matrix at zero + the repl-rate fail-stop gone.
- **Agent T (transactions)**: A3 SSI (single-node/session-scoped,
  per the scope note) + the round-3 txn.c findings (alpha-storage-07
  through 12) + alpha-query-29 (the session scan tax). Files:
  src/tx/txn.c, src/query/session.c, tests. The isolation surface
  ships as the session-layer behavior + an env knob; SQL syntax
  wiring lands with the query wave.
- **Agent X (storage-sweep)**: the round-3 storage findings in
  catalog/branch/backup/vpage/btree (alpha-storage-02..06, 13..25,
  26..30 minus the txn-owned). The census discipline: fix what is
  real, close what is not, defer design items with reasons.
- **Agent Q (query, α-2b — queued)**: A4 secondary indexes + A6 hash
  join + D1 EXPLAIN/stats + D2 SQL expansion + the round-3 query
  findings (alpha-query-06..28, 30). Spawns when C or T lands.

---

## WAVE α-2 — THE LEDGER (as landed; C still in flight)

- **T (transactions)**: A3 SSI at the session layer (detect-abort,
  40001, read-only never aborts, Cahill's dangerous-structure
  predicate, the 1024-entry ring) + storage-07 (the sweep-side
  lost-publish repair), 08 (closed-as-designed), 09 (the bit-47 band
  split), 10/11 (the error-conflation fixes), 12 (group-0), and
  query-29 (the 131K-iteration scan tax). test_ssi 390,840 new.
- **X (storage-sweep)**: 22 items — 17 fixed with recorded
  catch-proofs (02/03/04/05/06/13/14/15/16/17/18/19/20/22/25/26/28/29),
  4 deferred with owners (20-structural, 23, 27, 30), 2 documented
  residuals inside fixed items (14's session rows, 15's count
  signature). test_backup 47, variant_branch 14, btree_vals 8,
  catalog_graph 9.
- **Q (query)**: ALL 24 round-3 query findings dispositioned (23
  fixed, 18 closed-with-evidence + brokered — the broker's pad half
  LANDED by the orchestrator: the ASlot 32B tail pad, the JIT's
  32-past-the-page contract now true by construction) + all four
  features: A4 secondary indexes (lossless h24(v)<<40|key probe,
  mandatory recheck, crash-safe 3-phase maintenance), A6's
  stats-driven build order, D1 EXPLAIN+stats (the [est=N] byte-law),
  D2's remainder (DISTINCT, UNION/INTERSECT/EXCEPT, TRUNCATE, ALTER,
  HAVING verified). test_sql 1208→3142, test_qcorrect→4080.
- **alpha-storage-21** (the txn band guard — the item that fell
  between T's 07-12 and X's file scope): DISPOSITION = the v2.1.2
  BUG-R3 deferral covers it verbatim (the reserved-band validation
  belongs at an API ownership boundary — an every-caller audit; owner:
  the v0.x hardening pass). Documented here so the census keeps its
  every-row-accounted law.
- **The brokered items outstanding**: CL_OP_SCAN's cross-leaf cap
  stop (relayed to C, in flight); A4 index-db raft replication (the
  next consensus+storage item — standalone is fully correct, the
  phase order guarantees only-benign staleness); catalog.h's RLS-grid
  constant naming (cosmetic, the next storage pass).
- **Byte-identity across the wave**: test_tx 7,859,429, test_session
  305,869, test_ssi 390,840 — every landing byte-identical; the two
  intentional output changes (EXPLAIN's [est=N], the new plan labels)
  are feature outputs gated by their own laws.

---

## WAVE α-3 (the operator's four new plans, frozen; all four agents spawned)

- **THE ERROR SYSTEM** (~1,150 lines): the AErr struct (PostgreSQL's
  5-tuple + Rust-style stable IDs ALECTO-EXXXX + position/context/
  schema-object fields), the error catalog (never-renamed messages),
  the did-you-mean engine (Levenshtein cap-3, distance<=2), parser
  position tracking, the full pgwire ErrorResponse fields, the HTTP
  JSON form (fix/retry/suggestion — the agent contract), the context
  chain, sys.last_error, the style-guide TEST GATE (lowercase, no
  period, no function names, reason always stated — enforced on every
  call site by test_errors in check-v2), docs/ERRORS.md.
- **TTL / KEY EXPIRATION** (~200): table-level TTL in the catalog,
  per-write override, the 1Hz sweeper on the A2 maintenance tick
  (batch DELETEs through raft — physical cleanup only; MVCC hides
  expired rows at the boundary), vec/fts prune via a_vec_del/a_fts_del.
- **WASM TRIGGERS** (~300): the catalog-band registry, the apply-path
  fire via a_wasm_call (the VM untouched), same-transaction writes +
  the veto, the recursion cap, atomicity extending the 17/17 law.
- **PAGE COMPRESSION** (~500): delta-encoded keys (sorted u64, ~50%
  leaf reduction), measured-RLE values, the page-header flag bit (the
  reserved-zero answer documented), decompress-on-pin/compress-on-
  flush, the JIT's per-page branch, the frozen-format compatibility
  contract, the backup-verifier law.
- **ARM64** (~1,380): the A64 emitter (fixed 4-byte encoding, 10
  callee-saved regs, xzr), CSEL/CCMP, NEON 128-bit paths (VCNT popcnt,
  native FP16, the movemask gap), __clear_cache (the #1 gotcha), the
  AAPCS64 ABI, the objdump encoding gate on this box + the ARM-box
  differential runbook.

Partition: error-system (error.h/error.c/pgwire/http + sql.c's ps_fail
region + catalog.c's sysview region), reactive-data (catalog/sql/db
DDL+TTL+triggers), compression (pool/btree/vpage + jit.c's scan
branch), ARM64 (new jit_a64 files + jit.c/jit.h ifdefs). The two
sim-harness laws from the wave-2 close carry: test_sim_tx at 2800MB
(the VA-graze calibration), test_sim_dbsp at 7700MB (the VA-spike).

---

## WAVE α-3 — THE LEDGER (as landed; every item accounted)

The five plan items + the read-path + the propagation broker all landed
through four agents (E error, R reactive-data, P compression, A ARM64,
PROP propagation) plus the orchestrator's own two commits. Zero
unaccounted rows.

### LANDED

- **THE ERROR SYSTEM** (E, 4 commits): the AErr record, the ALECTO-E0001
  ..E0026 catalog, the did-you-mean engine (15 proofs, Levenshtein cap-3,
  distance<=2), parser positions (6 byte-proofs), the full-field
  pgwire ErrorResponse, the HTTP JSON agent contract (fix/retry/
  suggestion), sys.last_error, the CONTEXT chain — and the mechanical
  STYLE GATE (test_errors: 375 call sites / 423 literals validated on
  every battery run; 16 conflated messages fixed at landing). The gate's
  first post-landing catches: R's 7 uppercase-keyword messages lowercased
  + the scanner's keyword-token rule (52ce946). docs/ERRORS.md is the
  frozen contract.
- **TTL / KEY EXPIRATION** (R + PROP): DDL `CREATE TABLE .. TTL <sec>`,
  side rows in the A_TTL_BAND, MVCC-invisible expiry (no tick on the
  correctness path; AS OF replays unfiltered), the 1Hz sweeper through
  the maintenance tick, daemon attach at boot + per-second, TTL stamped
  through SQL INSERTs — the INSERT EXECUTOR ITSELF was built (the tree
  had parse-only INSERT; exec.c a_sql_insert, one statement one commit,
  TTL=0 writes the plain pre-feature bytes), the band blessed in
  b_key_ok + `_Static_assert(A_TTL_BAND >= A_BLOB_BAND)` (a reshuffle
  breaks the build, not a merge). test_ttl 174 -> 214.
- **WASM TRIGGERS** (R + PROP): the ATRG registry (212-byte codec,
  catalog band), the commit hook (after coalescing, before first staged
  record), the veto (A_ERR_BUSY, nothing staged), recursion cap 8, the
  17/17 atomicity law extended — and THROUGH RAFT: leader_expand_put at
  both propose sites fires the engine at submit, extras ride the SAME
  entry (one entry, one apply — crash-atomic), followers never run
  wasm, DEL proposes byte-identical. Daemon trigger-engine wiring at
  boot. test_triggers 129 -> 152.
- **PAGE COMPRESSION** (P, 5 commits): K_DELTA keys (LEB128 gaps,
  unsorted refused) / V_RAW|V_RLE|V_DELTA vals, measured-pick,
  refuse-never-worse (structural), the magic-pair discriminator
  ('ALC1'/'ALC2' vs 'ALN1'/'ALN2' — reserved-not-reader-safe, the
  frozen-format answer), pool decode-on-pin/encode-on-flush, the growth
  law (raw 254 floor unchanged; armed pools promote at the engagement
  floor >= 1/8 headroom; coded cap 508; observed 507-key pre-split
  peak = the catch-proof), density 2.00x on compressible corpora,
  random refused (never worse). Default OFF, decode never gated. JIT
  untouched (an_vals + pool_load carry the branch). **Two latent v2
  bugs found + fixed**: pool_load rejected the vpage-family magics and
  tree-CRC-stamped VPG1/VPC1 headers (every post-eviction vpage pin was
  A_ERR_CORRUPT since v2.1, masked by never-evicting batteries), and
  slot_flush tree-CRC-stamped VPC1 pages corrupting next-pointers on
  disk since v2 — both in 1e35df7, catch-proofed. test_compress 12
  sections, 101,525 checks.
- **ARM64** (A, 4 commits): the IR extraction (include/jit_ir.h —
  arch-independent by construction), the A64 emitter (jit_a64.c ~1300
  lines: word-pushing, full helper set, rel26/19/14 patching), CSEL/
  CCMP/CSINC, NEON (rabitq via CMTST lane masks + USHR #31 — the plan's
  VCNT REJECTED: u8 lane overflow at dim 1536; f16 via FCVTL — native
  FP16 REJECTED: rounding breaks frozen bit-identity), W^X with
  __clear_cache before mprotect (both seal sites), AAPCS64 STP/LDP
  pairs incl. d8-d15 saves, the ENCODING GATE on this box (147 cases /
  176 instructions objdump-verified word-for-word; 8 structural kernel
  gates) + the qemu-aarch64 differential rc=0 (10 fixed + 600 fuzz
  byte-identical; rabitq 6x4 + f16 6x3 bit-identical). Three in-flight
  defects fixed with full forensics (the imm19 mask typo, the AAPCS64
  d8-d15 violations, the s10/v10 alias). selftest 14 -> 15 (jit_arch).
  **PENDING-ARM-HARDWARE**: the native differential is one command on
  the operator's ARM box — `make && bin/test_jit_a64`; the perf leg
  (the 2-lane-gap table) stays open with it.
- **THE READ-PATH FIXES** (orchestrator, 27b79e0): fix 4 — the
  mainline-snap hint (a_tree_snap_latest_mainline walked past every
  branch head per point read; the hint kills the walk, maintained at
  all three install sites, cleared on the hinted snap's drop). fix 2 —
  pg_point_read_fast (the point shape served from the planner's own
  three reads + one a_db_get; the slow path owns every error). fix 3
  DEFERRED UNSOUND (a permanent top-level pin holds a dead block in a
  COW tree — the root path rewrites every commit). fix 1 half-exists
  (the v2.1 named-statement parse cache); the simple-protocol text
  cache is scoped to the next pgwire pass. **Measured (this tree,
  seed 31337): single-node hot point reads 682,718 QPS, p50 1.0us,
  p99 4.0us, 0.000 log entries/read** — the alpha gate was >=100K;
  the wire-level number (the 86K baseline shape) re-measures on the
  operator's bench.
- **THE PROPAGATION BROKER** (PROP, 3 commits): the daemon wiring
  (catalog + ttl_attach + trigger engine + edge host at boot;
  shutdown order documented), engine-56's VM fix VERBATIM + the corpus
  pin (t_engine56), the A_TTL_BAND blessing, the SQL INSERT executor
  (above), triggers through raft (above).

### NEW FINDINGS THIS WAVE (all fixed in-wave, catch-proofed)

- **engine-56** (R found, PROP fixed): the interpreter's untaken
  else-less IF pushed its label and jumped past the end byte that pops
  it — execution ran off the body (A_ERR_TOOBIG on a spec-legal
  module). docs/bug-hunt/engine-56.md.
- **engine-57** (PROP): trg_hook never cleared the round queue at entry
  — a vetoed round's queued trig_writes were absorbed by the NEXT
  commit as extras (durable state from a vetoed transaction; replicated
  under raft). One-line fix (g->qn = 0) + the different-key catch-proof
  pin. docs/bug-hunt/engine-57.md.
- **P's two latent vpage corruptions** (load-side + flush-side, both
  silent since v2/v2.1): documented in the P3 design doc + 1e35df7.

### DEFERRED / UNOWNED (with reasons — the straggler ledger)

- **alpha-consensus-03** (catchup term-churn bimodality): filed,
  unowned; the next consensus pass.
- **alpha-dbsp-va-spike** (the ~3.2GB untouched VA at VmPeak 7.5GB):
  filed for the next wave's maps-diff forensic.
- **Fix 1's remainder** (the simple-protocol statement cache): the next
  pgwire pass, alongside ErrorResponse maintenance.
- **vec/fts TTL watches**: DEFERRED — the daemon holds no index handles
  and the catalog carries no vec/FTS index metadata (no dim/kind rows);
  the adapters belong to the index owners. Reason documented in the
  wiring block.
- **The raft-side edge registry**: registrations through the daemon's
  node-db refuse at the blob put (a_blob_put is standalone-only this
  wave); the client-submit blob-write path is the next consensus+storage
  item. PROP's sub-finding, documented in the wiring block.
- **A4 index-db raft replication** (from the α-2 broker list): still
  outstanding; standalone is fully correct.
- **catalog.h's RLS-grid constant naming** (cosmetic): the next storage
  pass.
- **B3's perf leg**: JIT-vs-gcc-0.90x on x86 measured earlier; the
  ARM64 2-lane-gap table rides PENDING-ARM-HARDWARE.

### BYTE-IDENTITY ACROSS THE WAVE (the law held at every landing)

test_tx 7,859,429/7,859,429 (exact, every harvest); test_session
305,869; test_ssi 390,840; test_sql 3,142; test_pgwire 251,147;
test_pgwire_prod 4,857; test_qcorrect 4,080; test_jit_expand 1,006;
selftest 14 -> 15 (additive). The two intentional output surfaces (the
ErrorResponse's new optional fields; sys.last_error's new rows) are
feature outputs gated by their own contracts.

### THE FINAL BATTERY COUNTS (this tree, canonical seed 31337)

test_ttl 214/214, test_triggers 152/152, test_operability 383/383,
test_errors 456/456, test_compress 101,525/101,525, test_jit_a64 all
gates (147 cases / 176 instructions), test_variant_branch 14/14,
test_auth_wasm 347/347, test_edge 620/620, test_gc_auto 16/16,
test_cluster_vals 98/98, test_vpage 9/9, test_btree_vals 8/8,
test_a5_overflow 5/5, test_backup 47/47, test_pool_perf 5/5,
test_vector_v2 5/5, smoke-single-node PASS both phases — and the full
check-v2 battery (ALECTO_FTS_DOCS=600) as the release gate, logged at
/tmp/alecto_checkv2_alpha3.log.

### POST-BATTERY FINDING — engine-58 (found by the release battery; DEFERRED with reason — the next wave's first item)

The full α-3 battery failed one leg (test_sim_tx's B1 settle law — the
retired class's signature) and the triage went the full distance: no
standalone repro at the cap, a repro at unlimited VA with Maximum RSS
5.03GB on this 7.6GB box, the smaps attributing all 4.8GB to one
anonymous heap, and the bisect proving the balloon BYTE-IDENTICAL AT THE
WAVE-2 CLOSE — α-3 fully exonerated, every byte-identity verdict stands.
Root cause: the sim env's RAM disk holds EVERY BLOCK EVER WRITTEN
(sim_file_write's per-block malloc, no free path) — the wave-2
calibration (6274974) measured VmPeak UNDER its cap and named a masked
demand a "VA-cap graze". THE RAM FIX WAS ATTEMPTED TWICE IN-CLOSE (the
optional AEnv.file_punch vtable slot; the sim env frees the dead block;
the real env NULL = zero change) and REFUTED BOTH TIMES by the battery:
punch-at-push broke sim_tx outright (5 settle divergences at the
canonical seed, no memory pressure — a genuine correctness break);
punch-at-pop still diverged (2 settles + a node-open failure) and broke
test_backup's image-invariance twice. THE NEW FACT THE ATTEMPTS
MEASURED: the engine ROUTINELY READS blocks whose ids sit in the
freelist — 468,002 reads of punched blocks across 9,122 distinct
(contiguous ranges 14-104x, meta blocks included; the bulk is the 2D
read-ahead, which tolerates garbage, but a DEMAND reader exists — the
pin path's CRC failure on holes is the divergence mechanism).
Distinguishing the demand reader (a latent v2 bug vs a load-bearing
masked behavior) is the next wave's forensic and the precondition for
any safe punch site. THE DISPOSITION: the engine changes are REVERTED;
the finding, the refutation evidence, and the next-wave work item are
docs/bug-hunt/engine-58.md; the sim_tx cap stays at its standing 2800
(the documented marginal zone — the cap sits inside the true demand by
construction on a box that cannot host it); the battery re-run is the
release gate. alpha-dbsp-va-spike's anticipated maps-diff answer: same
family, now named.

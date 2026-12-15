# β-4 WAVE REPORT — R-2: THE RELEASE WAVE (items 61-64)

**Agent:** R-2 (release: reorg, Part-E 2.0, docs 2.0 + open-source prep,
ARM differential) · **Clone:** `clones/r2` ·
**Base:** `2bb76cd` (the thirteen-wave harvest) · **License:** every
commit rides the frozen BSL 1.1 + Alecto Additional Use Grant LICENSE
(untouched).

## THE PER-ITEM TABLE

| # | Item | Verdict | Where |
|---|------|---------|-------|
| 61 | Repo reorganization | **LANDED** — five sequenced move-sets (src/storage core\|io, src/query parser\|planner\|exec\|jit, src/index per-family, tests by category, scripts split, LICENSE header sweep); Makefile + wiring in every commit; shape documented in `docs/design/REPO-LAYOUT.md` | `931d025`, `4101048`, `6e9a9cb`, `73ede66`, `0a85476` |
| 62 | Part-E 2.0 | **LANDED** — every row re-measured on this hardware 2026-12-15; `docs/reference/benchmarks.md`; README contract v2; reproducible harness `scripts/bench/part-e-2.0.sh` + `make part-e`; new `bench_pgwire_pipeline`; honest attribution on every miss (SMR ceiling, NVMe pending hardware, deferred kernels) | this report + benchmarks.md |
| 63 | Docs 2.0 + open-source prep | **LANDED** — reference pages for FTS/vector/geo/ts/columnar/errors-contract + COPY how-to; CONTRIBUTING; SECURITY.md (+ security.txt existing); CHANGELOG.md; docs-check gate; LICENSE BSL header sweep across every source file (behavior-neutral, byte-identity gated); GitHub-hosted CI workflow `.github/workflows/ci.yml`; active docs path sweep + security docs freshness updates | `0a85476` + docs commits |
| 64 | ARM hardware differential | **PENDING-ARM-HARDWARE** — `make aarch64-check` re-verified at the final tree (147 encoding cases / 176 instructions via cross objdump; 10 fixed + 600 fuzz interpreter-vs-JIT byte-identical; star append; NEON rabitq/f16 bit-identical; runtime differential PASSED under qemu-aarch64); runbook stands in `docs/design/ALPHA-ARM64-JIT.md`; no silicon on this box | `make aarch64-check` |

## THE REORG MANIFEST (item 61)

Every move + its Makefile/wiring edit landed in the SAME commit; every
set was built clean and verified before the next. The byte-identity
battery after each set: `test_tx` 7,859,429/7,859,429 output md5
`843ecaa52a3e5bfb660c5702400192dd`; `selftest` 15/15; audit-tests /
audit-knobs / gen-check green; static census exact.

| Set | Commit | Moves | Wiring edits in-commit | Byte-identity verdict |
|---|---|---|---|---|
| 1 | `931d025` | src/storage 12 files -> `core/` (btree, branch, blob, catalog, db, tuple, variant, vpage) + `io/` (backup, env, pool, wal); src/query 13 files -> `parser/` (qlang, sql), `planner/` (plan, plancache), `exec/` (exec, interp, parallel, rls, session), `jit/` (jit, jit_a64, jit_vec, jit_vec_a64) | Makefile STORAGE_SRC/QUERY_SRC wildcards, A64 vec source paths, .d include depth; test_errors sweep paths; fuzz-campaign/smoke-single-node/gauntlet_v2/gauntlet_v3 object discovery (`find build/src`); static census regenerated | test_tx 7,859,429 md5 `843ecaa5…`; selftest 15/15; test_errors 1,798; test_sql 3,268; audit-tests/knobs/gen-check/static-check green |
| 2 | `4101048` | src/index 7 files -> `fts/fts.c`, `vec/vector.c`, `geo/geo.c`, `ts/ts.c`, `columnar/columnar.c`, `graph/graph.c`, `hybrid/hybrid.c` | Makefile INDEX_SRC; cov-floors module paths; static census regenerated | test_tx identical; selftest 15/15; test_geo 6,447; test_ts 44,652; test_columnar 13,335; audit/gen/static green |
| 3 | `6e9a9cb` | tests 107 files -> `core/` (40), `sim/` (20), `net/` (7), `security/` (11), `bench/` (21 + new pipeline bench), `support/` (afail + microbench baseline), `probes/` (13) | Makefile recursive TEST_ALL_SRC + per-binary mirrored `<name>_OBJ` explicit link rules; recursive audit-tests (`find tests -name 'test_*.c'`); cov/aarch64 rules; test_micro + microgate baseline path; fuzz-campaign source path; audit-knobs comments | test_tx identical; selftest 15/15; test_errors 1,798; test_micro 3/3; audit-tests/knobs/gen-check green |
| 4 | `73ede66` | scripts 14 files -> `bench/` (alpha-bench), `gates/` (audit-knobs, check-v2-loop, cov-floors, knob-matrix, microgate, smoke-single-node, static-analysis + census), `chaos/` (fuzz-campaign, gauntlet_v2, gauntlet_v3, live_chaos), `release/` (release-sign), `tools/` (splice-errors-md.py); coccinelle rule set stays | ROOT anchors `../..`; Makefile invocations; audit-knobs matrix path; static-analysis census path; active doc links | audit-tests/audit-knobs/gen-check/smoke 3/3/static-check green |
| 5 | `0a85476` | LICENSE copyright header across 274 .c/.h/.sh/.py source files + 5 coccinelle rules + Makefile; generated `src/util/error_catalog.inc` header emitted by `cmd/gen_errors.c` | gen_errors.c emits the BSL header; `make gen` regenerated (errors.json + ERRORS.md unchanged); static census regenerated for shifted lines | test_tx identical md5 `843ecaa5…`; selftest 15/15; test_errors 1,798; test_sql 3,268; test_geo 6,447; gen-check exact; static-check exact |

The Makefile is the hard constraint and it stayed the single wiring
authority: source wildcards, mirrored object paths, per-binary explicit
link rules, recursive audit-tests, the aarch64 cross target and the
cov/aarch64 profiles all track the new layout.

## PART-E 2.0 (item 62) — the measured contract

Hardware: **i5-1135G7 (4c/8t), 8 GB RAM, Seagate ST1000LM035 SMR HDD,
ext4**; date **2026-12-15**; every row in
`docs/reference/benchmarks.md` with gate, mechanism and reproduction
command. Harness: `scripts/bench/part-e-2.0.sh` (`make part-e`;
`QUICK=1 make part-e` smoke shape) — sequential, load < 3.0 before each
leg, nice 19, VA caps, timeouts.

| Benchmark | Gate | Measured | Verdict |
|---|---|---|---|
| Point reads hot (lease) | ≥100K QPS, p50<10µs, p99<50µs | `bench_reads` quick: 478,240 QPS, p50 2µs, p99 3µs, 0.000 log entries/read (2nd run 311,365 QPS p50 3µs p99 5µs); direct storage path `bench_alpha_read hot`: 5,321,274 QPS, p50 <1µs, p99 1µs | PASS on the read loop; **bench's own 6/3000 functional check fails at HEAD — pre-existing open finding (census'd, not fixed)** |
| Point reads cold | ≥10K QPS (NVMe) | 139 QPS, p50 7.2ms, p99 20.3ms | MISS — SMR seek ceiling; NVMe pending hardware |
| Durable writes | ≥150K/s NVMe | 336/s on SMR (rerun; earlier 292/s), p50 140ms p99 987ms, group commit 32 ops/commit; direct 4K pwrite+fdatasync p50 17.8ms | MISS — SMR 17–35ms random-write ceiling + COW dirty pages; NVMe pending hardware; alpha 83,772/s not reproducible |
| Mixed 50/50 | ≥80K/s combined NVMe | 261 writes/s + 261 reads/s; read p50 35µs p99 861ms | MISS — SMR; NVMe pending hardware |
| io_uring | ≥150K/s NVMe; CPU/write −20%; async replay wins | tmpfs uring 16,852 vs classic 17,196 ops/s; CPU 58.878 vs 58.101µs (ratio 1.01 — CPU gate MISS); SMR uring 981 vs classic 989 ops/s; replay piped 2,837 vs serial 3,316 MB/s | MEASURED — NVMe pending hardware; pipeline does not win at 32MB on this box |
| Recovery 2.0 | 64MB <500ms; 1GB <5s (NVMe-class) | 64MB tail on SMR: **13,526.3ms first-serve** (replay 12,591.7ms; kill-9 shape, sentinel byte-exact; alpha 250s → 18.5×); post-checkpoint second recovery replays nothing (30,705.6ms cold-tree open-GC on spinner) | MISS on SMR <500ms; NVMe pending hardware; 1GB shape not staged (extrapolated SMR replay ~200s) |
| Backup stall | <500ms (Part-E 2.0) | **16.1ms** (20K keys/4MB db; backup wall 15,860µs) | PASS |
| Range scan 1M rows (JIT) | ≥1B rows/s retained | **1,576.0 M rows/s (25.2 GB/s)** at 10M rows; 43.0× interpreter | PASS |
| Complex scan (join+agg fused) | ≥3× interpreter; ≥1B rows/s | — | DEFERRED (items 15/16 deferred; no fused kernel exists) |
| JIT vs gcc -O3 | ≥0.90× (B3) | **0.82×** vs autovec (1,576.0 vs 1,914.8 M rows/s; 0.85× vs hand-C) | MISS — scalar `v % 3` per lane; B3 deferred with mechanism |
| JIT-to-first-row | <50µs; ≥1000 q/s | **0.44µs mean stencil compile**, 2000/2000, 0 mismatches, **9,335 distinct q/s** | PASS |
| Plan cache | repeat latency −40% | **77.8%** reduction (19,415/19,415) | PASS |
| FTS 1M terms | 1M+ terms; fuzzy ≤1ms; phrase <10ms | **2^20 = 1,048,576 terms**, build 324,373ms (3,233 terms/s), exact walk 17.7ms, prefix mean 0.042ms worst 0.051ms, range 0.062ms; fuzzy mean 0.373ms worst 0.884ms; reopen 564ms; 100K-doc phrase selective mean 0.00ms worst 0.01ms (every-doc 87.62ms correctness-only); 4/4 | PASS |
| FTS A20 100K docs | stable, bounded segments | 100,000 docs 61,985ms (1,613 docs/s); query mean 0.963ms worst 2.322ms; early 0.671 → late 1.272ms; merges 2, pending 68,926 < 131,075; 1 FST + bounded tail | PASS |
| Stream VByte decode | ≥1B ints/s | **3,760 M ints/s** composite (gaps 4,799 + tfs 3,091; adversarial 207 ungated) | PASS |
| Vector recall 512d | ≥0.95 (B19) | **1.0000** at N=12,000 Q=100 rank 4 (GT verified); build 254.4s; search 2 QPS p50 424ms | PASS |
| Vector recall 1536d | ≥0.95 (B19) | **1.0000** at N=5,000 Q=100 rank 4 (GT verified); build 176.7s; search 7 QPS p50 147ms | PASS |
| Columnar scan | ≥5B values/s; lag ≤10s | **9.52B values/s** SUM at 25M ints (sum verified; 100M shape not staged on 7.6GB); lag 2.16s; space-amp 1.43×; Arrow out-of-process 3.15B values/s | PASS at 25M shape |
| Geo kNN | ≥100K pts/s at 1M; rect <5ms | **367,408 pts/s** (3,674 q/s × k=100; 3/3 exact), 1M points; rect 980µs avg/1,608µs p99; dateline 6,139 rows 498µs | PASS |
| TS ingest | ≥150K pts/s; P99 ≤1% | **167,069 pts/s** (600K pts); P99 error 0.31%; codec 9.78 B/pt; views exact | PASS |
| Replicated writes 3-node | ≥100K/s; p99<2ms | **3,253 acked/s sustained** (inflight 32, batch 1), p50 143µs p99 291µs; poisoned=0, corruptions=12; quiet-window peaks 331–349K/s (bench note) | p99 PASS; throughput MISS (standing-pump collapse documented, consensus owner) |
| WS connections | 4096+ 100% fanout | 4096 conns, 1024-member fanout 100%, test_ws_scale 25,636/25,636 | PASS |
| Sharding 64+ groups | linear in sim | — | DEFERRED (item 43 deferred; A_MAX_GROUPS=8) |
| Pipeline mode | pipeline throughput | **82,577 simple q/s vs 244,978 pipelined cycles/s (2.97×)**, batch=32 P/B/D/E + one Sync (`bench_pgwire_pipeline`; engine-level socketpair session; daemon has no SQL TCP port) | MEASURED |
| Pool hit rates | point >95%, seq >90% | point 100.0%, seq 99.8% under churn; read-ahead 96.2% (25,772/26,802); warm point p50 0.40µs p99 0.85µs; 5/5 | PASS |
| Parallel scan 4 workers | ≥6× | **3.63×** (serial 6.48ms → 1.78ms, 200K rows); in-battery ≥3.5× PASS | MISS on ≥6× (4c/8t laptop) |
| Full battery | every gate green | selftest 15/15; chaos seed-3 PASS (0 violations, 84.91s); gen-check PASS; WAVE_TESTS split-run: every leg passes except three pre-existing failures (test_sim_dbsp 7/8 seed 31340 apply rc=-6; test_sim_index 6/12 fts fails=1; bench_reads 21/25) + test_vector_v2 timing-marginal (passed 11/11 on rerun 2.04×); R-2 fixed stale test_auth_wasm 347/347, test_operability 420/420, test_pgwire_v2 439/439 | RED at HEAD (pre-existing findings census'd; all non-pre-existing legs green) |

## DOCS 2.0 + OPEN-SOURCE PREP (item 63)

- **New reference pages** (austere, link to the single-source benchmark
  table; docs-check gated): `docs/reference/fts.md` (FST dictionary,
  caps, SQL MATCH/phrase, fuzzy/suggester API, BM25F, hybrid fusion,
  Stream VByte, A20, Unicode boundary), `vector.md` (RaBitQ 2.0,
  binary tier, planner, tombstones/compaction, Matryoshka, SQL vector
  operators, boundaries), `geo.md` (Hilbert curve, precision 9.32mm,
  A23 point+rect/antimeridian, layout/collision law, API),
  `ts.md` (cascade, A21 late data, time_bucket/gapfill/locf, DDSketch,
  ATSP codec, retention, API), `columnar.md` (FastLanes/FOR, ALP,
  FSST-derived, zone maps, A22 compaction, Arrow export, API),
  `errors-contract.md` (Δ1-Δ15, probe class E0031 payload, surfaces),
  plus `docs/how-to/copy.md` (text/PGCOPY/txn/HTTP flows, honest
  no-SQL-port boundary).
- **Updated active docs**: `sql.md` (new surfaces + links), `config.md`
  (CLI precedence fixed; one remaining `--print-config` empty-key
  discrepancy documented), `sys-tables.md` (sys.audit_digest 5th view;
  live views; module-store boundary), `security/hardening.md` (A31
  hardened unit shipped, daemon audit opener, 4096 WS caps, current
  test counts), `security/threat-model.md` (closed discrepancies,
  current counts), `security/crypto.md` (stale-comment gap closed),
  `design/ALPHA-ARM64-JIT.md` (status + runbook), `design/ARCHITECTURE.md`
  + new `design/REPO-LAYOUT.md` (the reorg shape), getting-started tag
  refs, deploy-3node loopback honesty, backup/tuning numbers
  de-duplicated to benchmarks.md, ERRORS.md cross-links.
- **New root docs**: `CONTRIBUTING.md` (build/test/laws/submission),
  `SECURITY.md` (policy pointing to security.txt + docs/security),
  `CHANGELOG.md` (v0.0.1-prealpha summary + honest-versioning doctrine).
- **LICENSE header sweep**: BSL 1.1 + Alecto Additional Use Grant
  header on every source file (274 .c/.h/.sh/.py + 5 coccinelle rules +
  Makefile; generated catalog via gen_errors.c); behavior-neutral,
  byte-identity gated (`test_tx` md5 unchanged; `selftest` 15/15).
- **CI**: `.github/workflows/ci.yml` — GitHub-hosted ubuntu runner
  (machine law exempt): installs gcc/aarch64 cross/qemu/sparse/
  coccinelle, builds `make -j`, runs selftest, byte-identity md5 check,
  audit-tests/knobs/gen-check/docs-check/static-check, aarch64-check,
  and the full battery with `ALECTO_FTS_DOCS=600`.
- **docs gate**: `scripts/gates/docs-check.sh` (`make docs-check`) —
  balanced fences, relative link resolution, repo-path existence,
  runnable `bin/`/`scripts/`/`make` command validation across 39 active
  pages.

## ARM (item 64) — qemu differential at the final tree

`make aarch64-check` PASS: 147 encoding cases / 176 instructions
verified via aarch64-linux-gnu-objdump; 8 structural kernel
disassemblies; 10 fixed + 600 fuzz interpreter-vs-JIT byte-identical;
star append 1,625 rows in order; NEON rabitq/f16 kernels bit-identical
to the C reference; runtime differential PASSED under qemu-aarch64.
Silicon PASS remains **PENDING-ARM-HARDWARE**; the one-command runbook
(`make && bin/test_jit_a64`) stands in `docs/design/ALPHA-ARM64-JIT.md`.

## GATES

| Gate | Result |
|---|---|
| selftest | **15/15** |
| test_tx | **7,859,429/7,859,429**, md5 `843ecaa52a3e5bfb660c5702400192dd` — byte-identical through every move-set and the header sweep |
| test_pgwire / pgwire_prod | 251,147/251,147 / 4,857/4,857 unchanged |
| test_errors | 1,798/1,798 |
| test_fts_fst (heavy) | 4/4 (2^20 terms + 100K-doc phrase) |
| test_geo / test_ts / test_columnar | 6,447 / 44,652 / 13,335 |
| test_ws_scale | 25,636/25,636 |
| test_pool_perf / test_parallel | 5/5 / 14,251/14,251 |
| bench_plancache | 19,415/19,415 |
| audit-tests / audit-knobs | green (recursive after reorg; every knob classified) |
| gen-check | exact (errors.json/ERRORS.md/.inc agree with tools/errors.src) |
| static-check | exact (292 census lines, dispositions in h2 report + R-2 addendum) |
| docs-check | 39 active pages clean |
| aarch64-check | PASS under qemu-aarch64 (147 encoding cases + 610 differential + NEON bit-identity) |
| sanitizers (ASan+UBSan) | ASan+UBSan build (`-g -O1 -fsanitize=address,undefined`, -Werror clean after a behavior-neutral cast at `src/util/crypto.c:1581` for the sanitizer-profile sign-conversion warning) — 14 batteries run: **9 clean** (selftest 15/15, test_errors 1,798, test_geo 6,447, test_ts 44,652, test_fts_hybrid 13/13, test_audit 991, test_selfcorrect 165, test_sec_auth 191, test_agent_guard 188); **5 pre-existing findings filed open** (census): test_columnar UBSan misaligned u64 load at `columnar.c:116`; test_tde UBSan signed overflow at `vpage.c:1186`; leaks test_sql 64,824B/31 allocs (parser/plan paths), test_pgwire_v2 7,720B/1 (`a_txn_begin`), test_noise 2,341,552B/6 (transport/test). Not fixed by the release wave |
| gauntlet 3.0 live | ATTEMPTED / BLOCKED — harness tooling fixed (embedded driver `_GNU_SOURCE` guard, `DPID` trap init, `g3-data/n*` dirs); live run then failed at phase-1 boot: `V3 baseline: FAIL no leader (l0=-1 l1=-1)` (5-node real-env harness election did not form in the 10s window). Live PASS rides the operator's window; harness fixes landed; no engine bug claimed |

## INTEGRATION CATCHES (release-wave, non-engine)

- **`test_auth_wasm` stale PBKDF2 assertion (FIXED)**: O-2's broker fix
  raised `A_AUTH_PBKDF2_ITERS` to 100000 (test_sec_auth updated to
  check it); `test_auth_wasm` still asserted 4096 at lines 328/335, so
  the full battery failed at that leg. R-2 aligned the test's white-box
  expectation + KDF derivation to 100000 (engine unchanged; 347/347).
  Not an engine fix — an integration catch from O-2's landing.
- **`test_vector_v2` matryoshka timing gate (noted, unchanged)**: the
  coarse-pass 2× throughput gate measured 1.95× on the first battery
  pass and 2.04× on the immediate rerun (11/11 passed; V-2's landing
  measured 2.02–2.98×) — timing-marginal on the shared laptop, not a
  regression; gate unchanged.
- **`test_operability` `--print-config` round-trip (FIXED)**: the
  printed empty `cluster-static-key =` line (and the redacted
  `<set: 64-hex redacted>` peer lines) were rejected by the parser —
  test_operability 174/175 at HEAD. R-2 made ops.c emit key-material
  lines as comments (secret never prints); test_operability 420/420;
  test_tx md5 unchanged. Integration catch, not an engine fix.
- **`test_pgwire_v2` stale A5 assertion + COPY-client collision
  (FIXED)**: local-path watermark assertion pinned pre-A5 truth
  (430/431); aligning it to the A5 stamp exposed the test's own
  network-submit leg reusing COPY client 0xC0D3 (its req 2 collided
  with COPY's global req counter → key 200 dedup-replayed). Moved the
  network leg to catalog client 3239; test_pgwire_v2 439/439. Test-only
  integration fix; engine unchanged.
- **`test_sim_dbsp` failure (OPEN, pre-existing)**: full-scope seed
  31337 fails at seed 31340 with `apply rc=-6` (A_ERR_TOOBIG) at
  `idx=65555 g=1 op=0 tgt=2 lastsub vid=5` (7/8 passed); reproduced on
  the pristine HEAD binary. Pre-existing at the harvest HEAD, census'd,
  not fixed by the release wave.
- **`test_sim_index` failure (OPEN, pre-existing)**: seed 31337
  scale=100 fails `fts fails=1` at steps=0 (6/12 passed); reproduced
  on the pristine HEAD binary. Pre-existing at the harvest HEAD,
  census'd, not fixed by the release wave.
- **Sanitizer-profile straggler (FIXED, behavior-neutral)**: SEC-1's
  X25519 added `src/util/crypto.c:1581` whose implicit int→unsigned
  promotion warns only under `-fsanitize=address,undefined` at -Werror;
  cast to `(u32)` (behavior-neutral; test_tx md5 unchanged) so the
  sanitizer tree builds. The sanitizer run's 5 pre-existing findings
  are open in the census, not fixed.
- **Gauntlet 3.0 harness tooling (FIXED)**: `scripts/chaos/gauntlet_v3.sh`
  embedded driver redefined `_GNU_SOURCE` under `-Werror`; the EXIT
  trap referenced unset `DPID`; `g3-data/n*` dirs were not created.
  Fixed; the live run then reached boot and failed `no leader
  (l0=-1 l1=-1)` — recorded as attempted/blocked, operator window owed.
- **Static census drift (CLOSED)**: the H-2 census was stale at HEAD
  (shifted lines, moved paths, F-2's immintrin system-header noise);
  regenerated at the release tree (292 lines; same dispositioned
  classes + system-header class), `make static-check` exact; addendum
  appended to `docs/reports/h2-static-analysis.md`.
- **`bench_reads` functional check failure (OPEN, pre-existing)**:
  `bin/bench_reads 31337` quick fails 6/3000 single-node reads
  wrong/unanswered and 1/64 m3 legs while the read loop measures
  311–478K QPS, p50 2–3µs, p99 3–5µs, 0.000 log entries/read; the
  same failure reproduces on the pristine HEAD binary. Pre-existing at
  HEAD (not caused by the release wave), census'd in the findings
  ledger, not fixed (release wave does not fix engine bugs).

## MACHINE-LAW COMPLIANCE

Load checked (<3.0) before every build/gate/heavy; nice 19 on every
child; per-test VA caps (2000MB default, 2.8GB test_tx, 3.5–4GB
benches); one heavy process at a time (benches and battery legs
strictly sequential; light doc/analysis work between); deferred gates
when the box was above threshold (load 3.11 refused the bench_reads
rerun once — the runner printed LOAD_FAIL and stopped). The build tree
was cleaned between move-sets so object discovery could never link
stale objects.

## CENSUS CLOSE

97/97 plan items dispositioned; A1-A36 closed (A34/A35 deferred with
reasons); Δ1-Δ15 complete; findings ledger carries engine-58
(deferred), engine-61 (open), engine-62 (open), the C-2 transport
wedge (filed), the R-2 bench_reads finding (open, pre-existing) and
the closed SEC-4 discrepancies. `docs/waves/0.0.2-census.md` is the
ledger.

## WHAT REMAINS FOR THE ORCHESTRATOR

- Tag `v0.0.1-prealpha` on the fetched tree; publish under the frozen
  LICENSE; run the release signing script with the operator key
  (`ALECTO_SECRET_KEY=... scripts/release/release-sign.sh v0.0.1-prealpha`).
- The open engine findings (engine-61, engine-62, bench_reads) ride
  the next engine pass; engine-58 remains deferred with its evidence
  chain.
- ARM silicon PASS recorded the day the box exists; NVMe-class Part-E
  gates re-measured on NVMe hardware.

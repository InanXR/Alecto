# Repository layout (0.0.2 W7 item 61)

The tree is organized by layer and domain. The build tree mirrors the
source paths; the Makefile is the single wiring authority, and every
move landed with its Makefile edit in the same commit. The move sets
were reviewable and green individually (byte-identity after each:
`test_tx` 7,859,429 checks, md5 `843ecaa52a3e5bfb660c5702400192dd`;
`selftest` 15/15; `audit-tests`/`audit-knobs`/`gen-check`/`static-check`
green).

## The shape

```
include/                 public headers (the frozen contracts)
src/
  util/                  leaf libraries: crc32c, crypto, crypto_selftest,
                         error, hmap, log, ops, profile, rng, slab,
                         stackguard, twheel
  storage/
    core/                btree, branch, blob, catalog, db, tuple,
                         variant, vpage
    io/                  env, pool, wal, backup
  query/
    parser/              qlang, sql
    planner/             plan, plancache
    exec/                exec, interp, parallel, rls, session
    jit/                 jit, jit_a64, jit_vec, jit_vec_a64
  index/
    fts/                 fts (FST dictionary, fuzzy, phrase, BM25F)
    vec/                 vector (RaBitQ 2.0, binary tier, tombstones)
    geo/                 geo (Hilbert store, kNN, rect)
    ts/                  ts (cascading views, DDSketch, ATSP codec)
    columnar/            columnar (FastLanes/FOR, ALP, FSST-derived)
    graph/               graph
    hybrid/              hybrid (RRF, weighted, calibrated fusion)
  consensus/             cluster, noise, proto, raft, transport
  tx/                    hlc, ledger, txn
  stream/                cdc, dbsp
  net/                   arrow_flight, http, pgwire, sync, ws_realtime
  auth/                  auth, audit
  compute/               edge, wasm_jit, wasm_vm
  sim/                   sim, check, sim_* workloads (the four workload
                         plugins are excluded from SIM_SRC and linked per
                         harness)
cmd/                     the four product binaries + the catalog generator
tests/
  core/                  engine/query/index/type unit batteries + selftest
  sim/                   deterministic-sim/consensus/durability harnesses
  net/                   pgwire/http/ws/arrow/ingress batteries
  security/              crypto/auth/RLS/audit/DoS/fuzz/TDE/noise batteries
  bench/                 bench_*.c, gen_*, the python comparison harnesses
  support/               afail.c (dev-only injector shim), microbench baseline
  probes/                historical qa-probes (not built by the battery)
scripts/
  bench/                 alpha-bench.sh, part-e-2.0.sh (the Part-E harness)
  gates/                 audit-knobs, check-v2-loop, cov-floors, knob-matrix,
                         microgate, smoke-single-node, static-analysis +
                         static-analysis-census.txt
  chaos/                 fuzz-campaign, gauntlet_v2, gauntlet_v3, live_chaos
  release/               release-sign.sh
  tools/                 splice-errors-md.py
  coccinelle/            the five semantic patches (rule set, not scripts)
tools/errors.src         the error catalog single source
docs/                    Diátaxis tree: getting-started, how-to, reference,
                         design, security, history, waves, bug-hunt
```

## The wiring laws

- **Build tree mirrors source paths.** `$(OBJ)/src/%.o: src/%.c` and
  `$(OBJ)/tests/%.o: tests/%.c` carry the nested directories; the
  Makefile discovers the test sources recursively and maps each
  basename to its mirrored object path (`<name>_OBJ`), generating one
  explicit link rule per battery/bench/gen binary.
- **audit-tests is recursive.** `make audit-tests` walks
  `find tests -name 'test_*.c'`, skips files with no `main`, and fails
  on any basename not in `WAVE_TESTS`. Moving a test between
  categories never silently unwires it.
- **audit-knobs is recursive.** The inventory greps `tests/ src/
  scripts/` recursively; the knob matrix path is
  `scripts/gates/knob-matrix.sh`.
- **Scripts anchor at the repo root.** Every script that needs the
  root computes it from its own directory (`../..` from a bucket
  subdirectory) and `cd`s there; no script assumes it lives in
  `scripts/` directly.
- **The static census carries paths + line numbers.** Moving a source
  file or inserting a header changes census lines; the census is
  regenerated in the same commit and `make static-check` must be exact.
  Dispositions live in `docs/reports/h2-static-analysis.md` (with the
  R-2 addendum for the regenerated census).

## The move-set record (item 61)

| Set | Commit subject | Moves | Byte-identity verdict |
|---|---|---|---|
| 1 | `src/storage -> core|io, src/query -> parser|planner|exec|jit` | 22 sources | `test_tx` 7,859,429 md5 `843ecaa5…`; selftest 15/15 |
| 2 | `src/index -> per-family subfolders` | 7 sources | `test_tx` identical; selftest 15/15; geo/ts/columnar batteries green |
| 3 | `tests/ by category` | 107 files into core/sim/net/security/bench/support/probes | `test_tx` identical; selftest 15/15; errors/micro/audit gates green |
| 4 | `scripts/ split` | 14 scripts into bench/gates/chaos/release/tools | audit-tests/audit-knobs/gen-check/smoke/static-check green |
| 5 | `LICENSE copyright-header sweep` | 274 source files + 5 coccinelle rules + Makefile + generated catalog | `test_tx` identical; selftest 15/15; gen-check exact; static census exact |

The frozen plan's `src/` moves landed AFTER all feature waves (the
plan's own ordering: R-2 last, move-set churn minimized). `docs/waves/`
and `docs/bug-hunt/` are historical records and were not rewritten for
the move; active docs (reference, how-to, security, design) carry the
new paths.

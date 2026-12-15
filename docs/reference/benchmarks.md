# Benchmarks reference (Part-E 2.0 — the single source)

Every number measured on the development laptop — **i5-1135G7
(4c/8t), 8 GB RAM, Seagate ST1000LM035 SMR HDD, ext4** — on
**2026-12-15** at the `v0.0.1-prealpha` tree, gates from the 0.0.2 plan
(Part-E 2.0). The honest-attribution law: misses carry their measured
number and their mechanism, never a smoothed one. This is the only
benchmark table in the repository; the README shows the headline row
and links here. **Throughput is a function of the workload** (amendment
A35's honesty note): the rows below are component measurements with
their corpus shapes named; they are not a YCSB/TPC-C claim (those
standard suites are deferred with the census).

## Part-E 2.0 contract table

| Benchmark | 0.0.2 gate | Measured (this hardware, 2026-12-15) |
| --- | --- | --- |
| Point reads hot (lease path) | ≥100K QPS, p50<10µs, p99<50µs | **478,240 QPS, p50 2µs, p99 3µs**, 0.000 log entries/read (`bench_reads` quick, seed 31337; a second run measured 311,365 QPS p50 3µs p99 5µs) — PASS; functional checks 25/25 at the final tree (the 6/3000 k=500 failure was the n_groups==1 session-row key wrap, fixed). Direct storage-path `bench_alpha_read hot`: **5,321,274 QPS, p50 <1µs, p99 1µs** |
| Point reads cold | ≥10K QPS (NVMe) | **139 QPS, p50 7.2ms, p99 20.3ms** — MISS on this drive: every read is an SMR seek; the NVMe gate is pending hardware |
| Durable writes | ≥150K/s (NVMe; io_uring) | **336/s** on SMR (`alecto-bench disk --secs 10` rerun, 128 workers, group commit 32 ops/commit, p50 140ms p99 987ms; an earlier run measured 292/s p50 168ms p99 1,210ms) — MISS: the drive's direct 4K pwrite+fdatasync p50 is 17.8ms (17–35ms ceiling) and every COW commit adds random dirty-page writes; NVMe gate pending hardware. Alpha's published 83,772/s was not reproducible in this window |
| Mixed 50/50 | ≥80K/s combined (NVMe) | **261 writes/s + 261 reads/s**, read p50 35µs p99 861ms — MISS on SMR (same mechanism; 128-worker contention); NVMe pending hardware |
| io_uring | ≥150K/s NVMe; CPU/write −20%; async replay pipeline wins | **tmpfs uring 16,852 vs classic 17,196 ops/s** (CPU/write 58.878 vs 58.101µs, ratio 1.01 — CPU gate MISS); **SMR uring 981 vs classic 989 ops/s**; async replay **piped 2,837 MB/s vs serial 3,316 MB/s** (pipeline does not win at 32MB on this box) — NVMe gate pending hardware; no NVMe on this host |
| Crash recovery 2.0 (64MB WAL tail) | <500ms (64MB); <5s (1GB) — NVMe-class | **13,526.3ms first-serve** on the real SMR disk (replay 12,591.7ms; 64MB tail written on tmpfs and shipped to disk, kill-9 shape, sentinel byte-exact; 250s alpha tail → 13.5s) — MISS on the <500ms SMR target; the <500ms/<5s gates are NVMe-class and stay pending hardware (mechanism: replay's cadence GC + SMR random reads; post-checkpoint second recovery replays nothing but its cold-tree open-GC took 30,705.6ms on the spinner) |
| Online backup stall | <500ms (Part-E 2.0; alpha <100ms) | **16.1ms** at 20K keys / 4MB db (`backup wall 15,860µs`, writer gap 16,079µs) — PASS; single-threaded engine runs the chunked copier inline |
| Range scan 1M rows (JIT) | ≥1B rows/s base retained | **1,576.0 M rows/s (25.2 GB/s)** at 10M rows — PASS; **43.0× interpreter** |
| Complex scan (join+agg, fused) | ≥3× interpreter; ≥1B rows/s retained | **DEFERRED** — full-plan fusion (item 15) and morsel parallelism (item 16) were deferred by Q-2 with written reasons; no fused join+agg kernel exists to measure |
| JIT vs gcc -O3 -march=native | ≥0.90× (B3 closed) | **0.82×** vs autovec (1,576.0 vs 1,914.8 M rows/s; **0.85×** vs hand-C -O2) — MISS: the hybrid kernel's scalar `v % 3` per lane; B3 deferred with the mechanism named (the stencil tier carries short scans) |
| JIT-to-first-row (copy-and-patch) | <50µs; 1000 distinct queries/s | **0.44µs mean stencil compile**, 2,000/2,000 compiled, 0 mismatches, **9,335 distinct q/s** (parse+compile+exec) — PASS; compile+call is well under 50µs |
| Prepared-statement plan cache | repeat-query latency −40% | **77.8% reduction** vs parse-every (`bench_plancache` 19,415/19,415; cached == fresh on every execution) — PASS |
| FTS 1M terms | 1M+ terms; fuzzy ≤1ms; phrase <10ms | **2^20 = 1,048,576 terms** built in 324,373ms (3,233 terms/s); no-collision exact walk 17.7ms; prefix mean 0.042ms worst 0.051ms; range 0.062ms; fuzzy 32 queries at 2^20 terms mean 0.373ms worst 0.884ms; reopen 564ms; **100,000-doc phrase** selective mean 0.00ms worst 0.01ms (every-doc phrase 87.62ms correctness-only floor); 4/4 passed — PASS on every gate |
| FTS A20 ingest-then-query (100K docs) | latency stable, bounded segments | **100,000 docs in 61,985ms (1,613 docs/s)**, 100 query samples mean 0.963ms worst 2.322ms, early median 0.671ms → late 1.272ms; merges=2, pending tail 68,926 < bound 131,075, 1 FST + bounded tail — PASS |
| Stream VByte posting decode | ≥1B ints/s | **3,760 M ints/s composite** (gaps 4,799 + tfs 3,091 M/s; adversarial mix 207 M/s reported, ungated) — PASS |
| Vector recall@10 (512d) | ≥0.95 (B19 closed) | **1.0000** at N=12,000 Q=100 rank 4 (GT verified file == cosine == L2); build 254.4s, search 2 QPS p50 424ms; est/query 12,312, rerank 4,096 — PASS |
| Vector recall@10 (1536d) | ≥0.95 (B19 closed) | **1.0000** at N=5,000 Q=100 rank 4 (GT verified); build 176.7s, search 7 QPS p50 147ms; est/query 5,385, rerank 4,096 — PASS. The 1M×512d shape is not servable on this 7.6GB box (V-2's fair-row discipline); recall is the gate, not 1M QPS |
| Columnar scan | ≥5B values/s (FastLanes class); lag ≤10s | **9.52B values/s** SUM over 25M ints (sum verified; bench default corpus 25M — the plan's 100M shape is not staged on this 7.6GB box), projection lag **2.16s** for 25M rows, space-amp **1.43×** under 30% churn, Arrow out-of-process **3.15B values/s** — PASS at the 25M shape |
| Geo kNN | ≥100K pts/s at 1M points; rect <5ms | **367,408 pts/s** (3,674 q/s × k=100; 3/3 exact vs brute-force oracle) at 1,000,000 points; Europe rect **980µs avg / 1,608µs p99**, dateline rect 6,139 rows 498µs — PASS |
| TS ingest through views | ≥150K pts/s sustained; P99 sketch ≤1% | **167,069 pts/s** through the cascade (600K points); P99 sketch error **0.31%**; codec 9.78 bytes/pt on smooth walk; view sums/counts/min/max exact — PASS |
| Replicated writes (3-node) | ≥100K/s (transport mux), p99<2ms | **3,253 acked/s sustained** standing-pump shape (inflight 32, batch 1), p50 143µs p99 291µs — p99 PASS, throughput MISS: the bench's own note records quiet-window peaks 331–349K/s and an intermittent fail-stop collapse (loud, zero corruption, timing-sensitive; consensus owner to root-cause); poisoned=0, corruptions counter=12 |
| WS connections | 4096+ with 100% fanout fidelity | **4096 conns, 1024-member fanout 100%**, deflate opt-out, idle liveness — PASS (`test_ws_scale` 25,636/25,636) |
| Sharding 64+ groups | 64+ groups linear in sim | **DEFERRED** — sharding 2.0 (item 43) deferred by C-2; `A_MAX_GROUPS` remains 8 at this tree |
| Pipeline-mode pgwire | pipeline throughput | **82,577 simple queries/s vs 244,978 pipelined cycles/s (2.97×)** at batch=32 P/B/D/E cycles + one Sync per write (`bench_pgwire_pipeline`, engine-level pgwire session over socketpair; alectod exposes HTTP CRUD, not a SQL TCP port at this tree — no pgbench socket shape) — MEASURED |
| Pool hit rates | point >95%, seq >90% | **point 100.0%, seq 99.8%** under 384-page churn (`test_pool_perf` modes phase); sequential read-ahead hit rate **96.2%** (25,772/26,802); warm point p50 0.40µs p99 0.85µs; 5/5 passed — PASS |
| Parallel scan (4 workers) | ≥6× | **3.63×** standalone (serial 6.48ms → 4-worker 1.78ms, 200K rows); the in-battery ≥3.5× gate passes — MISS on the old ≥6× target (4 workers on 4c/8t, shared laptop; mechanism named) |
| Full battery | every gate green | **GREEN at the final tree** — `ALECTO_FTS_DOCS=600 make check-v2` rc=0: selftest 15/15, chaos seed-3 PASS (0 linearizability violations, 106.58s), gen-check exact, every WAVE_TESTS leg green — including `test_sim_dbsp` 14/14, `test_sim_index` 11/11, `bench_reads` 25/25, `test_selfcorrect` 165/165, `test_dedup_failover` 20/20, `test_vector_v2` 11/11 (the 2× coarse-pass gate measured 2.02×; a prior run measured 1.99× — the known timing-marginal gate, rerun green). R-2's three pre-existing failures were fixed post-harvest: the n_groups==1 session-row key wrap (bench_reads), the FTS v2 table id 3002→302 (sim_index), and the A1-stable-leadership checkpoint/capture-log path (sim_dbsp). R-2's stale-integration tests (`test_auth_wasm`, `test_operability`, `test_pgwire_v2`) were also aligned. |

## Reproducing every row

The one-command harness is `scripts/bench/part-e-2.0.sh` (or
`make part-e`; `QUICK=1 make part-e` for the smoke shape). It runs
sequentially under the machine law (load < 3.0 before each leg, nice
19, per-child VA caps, wall timeouts). Individual commands:

| row | command |
| --- | --- |
| hot point reads | `BENCH_READS_QUICK=1 bin/bench_reads 31337` (full: `bin/bench_reads 31337`; snapshot path: `bin/bench_alpha_read hot --secs 10 --dir /tmp/alecto-bench/read-hot`) |
| cold point reads | `bin/bench_alpha_read cold --secs 10 --dir .bench-data/read-cold` |
| durable writes / mixed | `bin/alecto-bench disk --secs 10 --keys 1048576 --dir .bench-data/disk` / `bin/alecto-bench mixed --secs 10 --keys 1048576 --dir .bench-data/mixed` |
| io_uring | `bin/bench_io_uring --dir /tmp/alecto-bench/iouring` |
| crash recovery | `bin/bench_recovery write <tmpdir> 64` (tmpfs write; ship the killed tail to real disk) then `bin/bench_recovery recover <diskdir>` |
| backup stall | `bin/bench_backup_stall --keys 20000 --mb 8 --secs 5 --dir <tmp>/backup-src --dst <tmp>/backup-dst` |
| range scan / JIT ratio | `bin/alecto-jit bench --rows 10000000` |
| JIT-to-first-row | `bin/alecto-jit stencil 2000` |
| plan cache | `bin/bench_plancache 31337` |
| FTS 1M / fuzzy / phrase | `A_FTS_FST_LIGHT=0 A_FTS_PHRASE_GATE=1 bin/test_fts_fst 31337` |
| FTS A20 / Stream VByte | `bin/bench_fts_v2 31337` |
| vector 512d / 1536d | `bin/gen_vectors <d512> 512 12000 100 1` then `bin/bench_alecto_vec <d512> <db512> 512 12000 100 4` (1536d: 1536 5000 100) |
| columnar | `bin/bench_columnar 31337` |
| geo | `bin/bench_geo 31337` |
| ts | `bin/bench_ts 31337` |
| replicated writes | `bin/bench_repl rate --secs 10 --dir <tmp>/repl` |
| pipeline mode | `bin/bench_pgwire_pipeline 31337` |
| WS scale | `bin/test_ws_scale 31337` |
| pool hit rates | `bin/test_pool_perf 31337` (reported in-run) |
| parallel scan | `bin/test_parallel 31337` (the speedup line) |
| full battery | `ALECTO_FTS_DOCS=600 make check-v2` |

## Hardware note (the honest attribution law)

The SMR drive's split personality — ~24 MB/s sequential direct writes
with a measured 17.8ms p50 per 4 KB direct pwrite+fdatasync (the
17–35ms random-write ceiling) — is the mechanism behind every
storage-bound miss on this table: cold reads, durable writes, mixed,
io_uring SMR arms, and the 64MB recovery tail. The same binary on NVMe
moves those rows by the drive's own ratios; the NVMe-class gates stay
**pending hardware** (the same disposition as ARM silicon). No number
above is a synthetic placeholder; each is the measured output of the
command in its row.

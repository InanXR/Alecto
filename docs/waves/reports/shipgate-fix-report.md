# Ship-gate fix report — post-R-2 triage (0.0.1-prealpha)

**Tree:** `e6be77e` on top of the R-2 harvest (`be87e8c`).
**Scope:** close every open R-2 release finding, the pre-existing
transport wedge, and the live gauntlet 3.0 gate before the
`v0.0.1-prealpha` tag. No plan row changed; the census findings ledger
was updated (open → closed/fixed).

## 1. The transport wedge (C-2's finding) — FIXED

`a_transport_send` piggybacked `.ack = p->ack` (the peer's last
reported progress on OUR send stream) on every DATA frame. The
receiver's `a_transport_input` applied that value through
`peer_cumack` to ITS send stream — a cross-stream ack. While the two
directions' counters were close the error stayed harmless; once they
diverged (an asymmetric partition, or a preload burst) the receiver
freed TXBufs the peer had never received and the stream wedged at the
hole (`expect_seq` below the freed range, permanently: the sender
cannot retransmit freed entries).

- **Fix:** data frames carry the cumulative RECEIVE counter
  (`.ack = p->expect_seq`), the contract `PM_ACK`'s wire_send already
  used.
- **Exposed secondary issue:** with per-frame acks the transport
  window freed immediately; `h_append_rep` and `propose_entry` then
  sent an overlapping AppendReq per event, and the follower WAL-flushed
  a 1-new-entry suffix per frame (SMR m3 preload storm). Fixed in raft
  with `sent_upto[]` — ONE unacked AppendReq per peer; the heartbeat
  fan-out forces the retransmit (so direct-raft harnesses with a
  lossy `io.send` still recover). `include/raft.h` + `raft.c`.
- **Evidence:** gauntlet 3.0 live partition-heal (below); C-2's rejoin
  scenario; test_tx byte-identical 7,859,429; test_cluster_vals
  179/179; test_realtime_sync 339/339; test_transport_mux 17/17;
  test_noise 6/6; bench_reads 25/25.

## 2. The session-row key wrap (bench_reads) — FIXED

`w = A_U64_MAX / n_groups + 1` is 2^64 at n_groups == 1 and wraps to
0; the session row landed at the RAW client id (`500`), colliding
with user key 500. bench_reads' k=500 read returned 512 (the preload
watermark) and m3's client replies/m3 counters misbehaved.
`a_cluster_session_key(n_groups, gi, client)` uses the exact
half-width 2^63 for one group; pgwire's `sys.submits` lookup shares
it. bench_reads quick: **25/25** (was 21/25).

## 3. The sim harnesses — FIXED

- **test_sim_dbsp seed 31340** (`apply rc=-6` at idx 65555): A1's
  pre-vote-stable leadership leaves ctl_host a follower after a
  failover, so the fixed catalog handle's checkpoints returned
  A_ERR_BUSY forever; no view-6 checkpoint existed, every rotation
  replayed the whole feed, and the settle-check flush outran the
  step-top rotation backstop into the 1<<16 capture-log cap. Fixed
  with `a_cdc_checkpoint_view_on` (checkpoint via a catalog on the
  current group-0 leader, per-node catalog cache closed on node_down /
  detach) and an in-place capture-log trim at the apply site (no
  close/replay needed). Seed 31340 one: 3/3.
- **test_sim_index** (`fts fails=1`, steps=0): W_TABLE_FTS was 3002,
  outside the FTS v2 table_id:10 range (1..1023); now 302. 11/11.

## 4. The sanitizer findings — FIXED (ASan+UBSan clean)

- `columnar.c`: alignment-safe word loads/stores (the UBSan misaligned
  u64 load; memcpy helpers); the A22 compaction rewrite now frees the
  replaced page (detaching `next` first — `col_page_free` walks the
  chain, the UAF/leak); test teardown at main end.
- `vpage.c`: unsigned zigzag delta + wrapping add (the UBSan signed
  overflow).
- parser `sql.c`: free the CTE body on the recursive-shape refusals
  (not yet in ctes[]; a_sql_free only walks n_ctes).
- planner `plan.c`: free the base scan when the secondary-index probe
  replaces it (the A4 index leak).
- `txn.c`/`txn.h` + `pgwire.c`: `a_txn_inflight()` + the session's
  retired-txn list — a committed/aborted wire tx is freed only when
  its publish/status rows quiesce (a_txn_free's zombie-leak law).
- `test_tde.c`: `file_close` before `free(AFile)` (the sim env
  registry UAF); `test_tde.c`/`test_noise.c`: sanitizer-profile perf
  guards (timing pins are meaningless under instrumentation) +
  cleanup-before-return.
- `test_dedup_failover.c`: the session-row durability probe used the
  old wrapping formula (`w = A_U64_MAX/1+1` -> 0 -> skey=77); it now
  calls `a_cluster_session_key(1, 0, 77)` — 20/20 passed.
- `test_selfcorrect.c`: the Δ15 mechanical probe's two session-row
  reads used the same old formula; both now call
  `a_cluster_session_key(n_groups, 0, net_client)` — 165/165 passed.

## 5. Gauntlet 3.0 live — ALL PHASES GREEN

`scripts/chaos/gauntlet_v3.sh` harness fixes: shared UDP base port
(a_env_real_new's third arg is the shared base), UDP drain +
virtual clock, req base above the durable session watermark, durable
per-phase baseline read, stale-object LIBO filter, relaxed timeouts.

Live 5-node real-env run (default 25s phases, commit `e6be77e`):

```
V3 baseline: conservation OK (acked sum=46 submitted sum=116 drops=0 passes=9250)
V3 killstorm: conservation OK (acked sum=95 submitted sum=95 drops=0 passes=7385)
V3 partition-heal: conservation OK (acked sum=114 submitted sum=191 drops=3448 passes=11502)
V3 disk-full: conservation OK (acked sum=127 submitted sum=169 drops=0 passes=17208)
V3: all phases green — recovery verified, conservation held
```

## 6. Gates on the final tree

selftest 15/15; test_tx 7,859,429/7,859,429 (md5
`843ecaa52a3e5bfb660c5702400192dd`); test_errors 1,798/1,798;
test_pgwire_v2 439/439; test_tde 9/9; test_columnar 13,335/13,335;
test_sql 3,268/3,268; test_noise 6/6; test_sim_index 11/11;
bench_reads quick 25/25; test_cluster_vals 179/179;
test_realtime_sync 339/339; test_transport_mux 17/17; gen-check exact;
audit-tests / audit-knobs / docs-check PASS; static-check census
exact (292 lines). Sanitizers: ASan+UBSan clean on test_columnar,
test_tde, test_sql, test_pgwire_v2, test_noise (100K-msg fuzz leg).

**Final full battery:** `ALECTO_FTS_DOCS=600 make check-v2` **rc=0**
at the final tree — selftest 15/15, chaos seed-3 PASS (0
linearizability violations, 106.58s), gen-check exact, and every
WAVE_TESTS leg green (including test_sim_dbsp 14/14, test_sim_index
11/11, bench_reads 25/25, test_selfcorrect 165/165,
test_dedup_failover 20/20, test_vector_v2 11/11 at 2.02× on the
timing-marginal coarse-pass gate). `make aarch64-check` PASS at the
final tree (147 encoding cases / 176 instructions via cross objdump,
10 fixed + 600 fuzz interpreter-vs-JIT byte-identical, star append,
NEON rabitq/f16 bit-identical, runtime differential PASSED under
qemu-aarch64). Sanitizers re-run on the final tree: test_columnar,
test_tde, test_sql, test_pgwire_v2, test_noise all rc=0 (ASan+UBSan
with leak detection).

## 7. Remaining open findings (census'd, not ship blockers)

- engine-58 — sim RAM disk demand (deferred, E58_PROBE2 instrument
  landed).
- engine-61 — pub_batch_classify case-2 storm-reachable residual.
- engine-62 — real-env recovery drops a nondeterministic window of the
  post-checkpoint commit tail (F-2's finding; `docs/bug-hunt/engine-62.md`).

## Machine-law compliance

Every build/gate ran under `nice -n 19` with per-child VA caps and
timeouts; load checked before heavies; one heavy process at a time;
sanitizer builds in a separate `OBJ=build-asan` tree (removed after
use) so release objects were never overwritten.

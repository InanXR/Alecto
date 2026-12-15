WAVE 2A BRIEF — B12: the snapshot/meta-cap → silent-persist-wedge chain

You are the v2.1.2 wave-2A agent for Alecto (git; check log for HEAD —
wave 1A landed; the parallel agents own src/query/session.c +
tests/test_session.c (B7) and, until they report, src/storage/{blob.c}
+ src/sim/sim_vals.c (1B/B2) — DO NOT TOUCH THOSE).

READ FIRST: /tmp/alecto-w1a/B12-wedge-evidence.md — the complete
chain, every link proven, the evidence logs named. Then docs/V2.1.2-PLAN.md's
B12 entry; then the code: src/consensus/raft.c (snapshot_store, the
compaction block: [snapshot file write+flush] → [log WAL rotate + tail
re-persist] → [persist_meta]; a_node_open's 64-block meta file_open),
src/consensus/cluster.c (load_snapshot_file — the snapshot-ADOPT fix
already landed in wave 1A), src/tx/txn.c (the txn bands: status rows,
vrows, identity/intent spills — keys 0x7F00000000000000..0x7F01.. and
the A-band; NOTHING GCs them), src/consensus/transport.c (the
hold-malloc check already landed).

THE SIX LINKS (the evidence doc proves each):
1. The raft meta file: fixed 64-block cap, never grown → snapshots
   past ~62 pages hard-fail (6,466 simwrite-fails in a ZERO-fault
   run) → compaction permanently stops.
2. The snapshot grows with the txn-band history (one row-set per txn,
   forever — the same "nothing GCs it" family as B3).
3. The compaction crash window: file names the NEW snapshot, meta the
   OLD → the pre-1A code wiped a CRC-valid applied snapshot (seed 1's
   blank-cluster collapse; 104 baseline collapse-flavor failures).
   The landed snapshot-ADOPT covers file-newer; a crash DURING the
   file write still wipes correctly, but the rotated-WAL tail loss
   keeps hurting.
4. With compaction dead the raft log WAL grows unboundedly; the sim
   env is heap-resident → the VA cap.
5. persist_entries fails NOMEM inside h_append_req and returns
   SILENTLY — no reply, no poison. Instrumented: 10,548 PERSIST drops
   while the leader retransmits forever; the cluster freezes at a
   small commit gap (12,000 pump rounds, never converges). FAIL-STOP
   LAW: a persist failure must poison the node loudly, never silently
   wedge the cluster.
6. (landed already) the transport hold-malloc check.

THE WORK, in dependency order:
1. FAIL-STOP first (smallest, unblocks everything): persist NOMEM →
   poison the node (the existing poison machinery — a_node_poisoned
   exists; the harness's poison_streak machinery observes it). The
   silent-drop wedge becomes a loud, recoverable node loss.
2. META-GROW: snapshot_store grows the meta file to fit (the file_grow
   machinery exists everywhere else; the 64-block open cap stays as
   the open hint, growth is the pool/env's law). Compaction resumes.
3. THE TXN-BAND RETENTION (the real design piece): status rows, vrows,
   identity spills accumulate per-txn forever. Design + land a
   retention law for the bands: resolved txns (COMMITTED or ABORTED)
   older than a bounded window can be swept — their plain-key
   publishes already landed; the rows only serve resolve, dedup
   (DedupEnt is in-memory, separate), and limbo reads. Read the txn
   protocol's liveness doc (txn.c header) and the W1D harness's ghost/
   limbo classes to bound the window safely; a swept txn must be
   indistinguishable from "never existed" to every reader EXCEPT the
   resolved-state reads that already fall back to plain rows (M4's
   out=2 fallback). The window: cfg-driven, default conservative;
   the harness knobs (W4A_*) stay bisection levers.
4. THE COMPACTION ORDER: with 1-3 landed, re-examine the crash window
   — the evidence's remaining tail loss ("a crash DURING the file
   write still wipes, correctly, but the rotated WAL's tail loss keeps
   hurting"). If the window still bites after meta-grow (compaction
   now SUCCEEDS, so the window is entered rarely), document the
   residual as the durability contract; only redesign the order if a
   repro survives 1-3.

THE B13 BOUNDARY (NOT yours — documented for wave 3): the meta-grow +
retention prototype UNMASKED the racing-pair double-win (s_race2) and
an equal-index content fork (XNOREF) — /tmp/alecto-w1a/fixtest-7.log
+ forensic-8.log. Your gates will surface them too: they are EXPECTED
failures in the B12-churn configuration, NOT your regressions.
Document every occurrence (seed, keys, the racing pair's txns) in your
report — that documentation IS a deliverable; do not chase the fix.

GATES (machine law: nice 19, ulimit -v 2000000 for sim_tx, timeout
2700, ONE process at a time):
1. Seeds 1 and 3 (the B12-blocked rows of B1's 5-seed gate) go GREEN:
   W4A_P2ONLY=1 W4A_VDUR=90000000 and =240000000, zero settle
   divergences, zero drained/convergence FAILs, rc=0.
2. The zero-fault meta evidence: seed 31337 W4A_NOFAULT=1 — the 6,466
   simwrite-fails → 0.
3. The wedge repro un-wedges: the persist-drop instrumentation shows
   either no drops (retention bounds the heap) or loud poisons (never
   silent).
4. The heap law: the txn-band retention keeps the sim env bounded
   under LONG durations (W4A_VDUR=240000000 at the 2000000 VA cap).
5. Byte-identity: test_tx and test_sim_parallel green (your diff
   touches the txn/raft apply paths — prove nothing moved for the
   battery's green binaries; run them at the battery seed).
6. The battery-seed sim_tx run: still zero settle lines (B1's law).

REPORT: the retention design (window, sweep trigger, what a swept txn
looks like to each reader class), the compaction-order verdict, the
seed 1/3 green table, the simwrite/wedge evidence after, the B13
occurrence log, byte-identity verdicts, caps compliance, deferrals.

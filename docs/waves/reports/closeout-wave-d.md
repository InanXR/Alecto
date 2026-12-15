# Closeout wave D — the comment wave over sim/index/compute/tx/auth/stream

**Agent D, respawned** (the prior instance died on the inference rate
limit; its WIP was adopted and audited, not rewritten). Scope:
src/index/, src/compute/, src/tx/, src/auth/, src/stream/, src/sim/ —
~26.8K lines. The binding law: docs/waves/closeout-doctrine.md §2
(the comment law) + §5 (the verification law: byte-identical battery or
the wave fails).

## The adopted WIP (audited before adoption)

The clone carried modified wasm_vm.c, sim_tx.c, txn.c — 164 added
lines. Audit verdict: comments-only. Every added line is a comment; the
single `-` line in the diff is the sim_tx.c file-header terminator
relocated verbatim (the header text itself preserved word-for-word).
The engine-59/58 material cites docs/bug-hunt/engine-59.md and
engine-58.md faithfully — the revocable latch, the latefix
classification, the ram-disk tenant — never paraphrased. Zero
code-logic edits. Adopted wholesale with attribution in the first
commit.

## What landed

39 comment blocks, 335 lines, across 8 files. By the doctrine's three
layers:

- FILE HEADERS (5 units): sim.c and check.c — the wave's two real
  header gaps — got full headers (the kernel's deterministic-simulation
  law: virtual time, the (t,seq) total order, the four named rng
  streams, the send-hook network, the honest-majority chaos budget,
  quit->drain->converge->final-check; the checker's op-class contract:
  required resolved ops, Wing-Gong optional maybe-writes, the
  bounded-DFS shared-pool law, the 6A time-scoped fold). sim_tx.c's
  header gained the settle laws (engine-59's revocable latch +
  engine-58's ram-disk tenant); txn.c's header gained the reader-side
  parallel-commit proof and the status-row laws. The remaining 16
  files' headers were audited against the file-header law and already
  compliant — including wasm_vm.c's fuel/limits block.
- CONTRACTS (34 blocks): sim_tx.c 14 (the check's gate table, the
  step-order-is-protocol law, the durable schema the settle decoders
  mirror, the launch dispatch, the shadow-moves-only-on-ack law);
  txn.c 4 (THE READER, stage_and_fire, a_txn_commit,
  fire_aborted_status); wasm_vm.c 8; wasm_jit.c 3 (the tiering
  sentinel, the W^X arena copy, the r13 fuel write-back); fts.c 5;
  vector.c 1.
- PRESERVATION: zero existing comments deleted or paraphrased; all
  bug-hunt citations (engine-33/34/56/58/59, alpha-storage-01/07/09/10/
  11/12, B1/B12/B13/B18/B21, 6A, GAP-#2) intact and untouched.

graph.c, hybrid.c, ledger.c, auth.c, cdc.c, dbsp.c, hlc.c and the five
untouched sim workloads: audited, found already at census density —
adding more would be noise, and noise is a bug.

## The gates (byte-identity verdicts)

- selftest: 15/15
- test_tx: 7,859,429/7,859,429 (ulimit -v 2800000, nice 19, timeout 2700)
- test_ssi: 390,840/390,840
- test_edge: 620/620
- test_auth_wasm: 347/347
- test_ttl: 214/214
- test_triggers: 152/152
- test_sim_vals: 179/179 (ulimit -v 2000000, determinism pair verified)
- audit-tests + audit-knobs green; C17 -Werror -pedantic clean.

## The bonus-leg forensic (recorded for the next wave)

test_sim_tx (not on this wave's gate list; run as preservation
verification of the most-edited file) reproduced the engine-59
reproducer family in this clone's context: 3x "FAIL 770: p2 seed 31337
settle check: node0 k=1000000000023 want 68ec0d4a9a9a68a9 got
1/2805521ed4de44b3" (lf=0 — the latefix classification did not cover
this trajectory's shape), plus the documented rc=1 residual (FAIL 639
node-open, the determinism-p2 trio). 1356/1363.

THE WAVE IS EXONERATED BY CONSTRUCTION: a pristine worktree at the
pre-wave head 7c56762 was built and `cmp`'d — bin/test_sim_tx,
bin/test_tx, bin/alecto-sim, bin/test_edge are all BYTE-IDENTICAL to
the post-wave binaries, and build/src/sim/sim.o is md5-identical with
the 38-line header comment added. Identical bytes cannot behave
differently; the divergence is the pre-existing head's trajectory in a
non-canonical run context (different CWD/env than the repo-tree
battery), which is exactly engine-59's recorded open question ("an
address/env sensitivity that is its own finding — the reproducer
family; finding the address-dependence source is filed with the
next-wave items"). Whether this trajectory's shape is that family or
the genuine lost-write class returning needs W4A_FORENSIC
instrumentation — next-wave work, recorded here so it is not a shrug.

## Machine-law compliance

Load checked before every leg (never above 2.1 at launch; the law's
ceiling is 4); available memory never below 4.2 GB (floor 2500); ONE
heavy process at a time (legs strictly sequential, backgrounded the
two long ones); nice 19 on everything including builds; single-job
builds throughout; per-test ulimits exactly as specified; ps-checked
before each launch (yielded to siblings' test_ingress/test_pool_perf/
test_backup legs).

## Honest attribution

The engine-59/58 header invariants and the core sim_tx/txn/wasm_vm
contracts are the prior instance's work, adopted after audit; this
instance completed sim_tx.c, added the wasm_vm decoder/walk/loader
contracts, the wasm_jit tiering contracts, the fts/vector contracts,
and the two new file headers, then ran the gates and the forensic. The
test_sim_tx divergence predates the wave (proven at the binary level);
the battery context dependence it exhibits is recorded above for the
next wave.

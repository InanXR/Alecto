# BUG-60 [CLOSED — the named mechanism; the residual face split to engine-61]: the union tree tears a ledger row — the zombie finalize's transfer row had no check coverage
**Area:** sim-harness (test_sim_tx/sim_tx.c: the settle check's transfer-row gate) × the txn layer's legal commit-after-unknown windows | **Found:** the S-2 harvest's integrated verification, 2026-12-14 | **Closed:** the S-2 respawn's focused forensic, 2026-12-14

## The signature (the integrated tree: Q-2 + SEC-2 + S-2 + the unions)

- `test_sim_tx 31337`: **126 settle divergences** (`lost=126`), `1220/1350`,
  one state re-checked every pass:
  `node2 acct0 d=0/29f6682 c=0/4de p=0/394` — plus, on sibling rolls of the
  same tree, `node0 tfr154 fields diverge` (14 FAILs) and a final-convergence
  failure — the failure is a **trajectory class** (the engine-59 law), and
  the forensic below proves every face is one family.
- Counters: `lf=0 pfix=62 fx=542 r1=125` — lf=0 ruled out the KV-side
  engine-59 latefix window; pfix=62 (the frozen-coordinator fixup residue)
  turned out to be the fingerprint of the true mechanism.
- test_tx 7,859,429 byte-identical (the golden md5 unbroken) — the engine's
  standalone txn behavior was never implicated.

## The forensic (how the mechanism was named)

1. **The instrumentation lesson**: no env knob is observation-only in this
   sim — the trace hooks consume simulated time (`a_db_get`/file opens
   advance `env->now_us` → raft timers shift), so every instrumented roll
   is a new trajectory. Three independent rolls of the union tree each
   produced a red gate (acct0/126 FAILs; tfr154/14; a convergence failure)
   — the class reproduces on every roll; the victim is the lottery.
2. **The pinned-down instance**: the diagnostic build
   (`W1D_TEARDUMP`, pure-fprintf field dumps on already-computed state)
   caught the tear live:
   `tfr154 want: id=154 d=20 c=21 amt=0:3a2 ph=1 flags=40000000 |
   got: f0=1/9a f1=1/14 f2=1/15 f3=1/3a2 f4=1/0 f5=1/c0000000 f6=1/9a`
   — every field present, ONLY the phase word diverging: the durable row
   reads VOIDED (bits 30+31) against the shadow's RESERVED.
3. **The resolution trace** (`res60`, in a_txn_get): the phase field serves
   `proven=1 anchor=<txn> vrow=1 v=c0000000` — the VOIDED value comes
   through the **parallel-commit proof** from a **fully-staged, still-
   STAGING zombie txn**: an abandoned ledger-finalize whose staging set
   legally shows its finalize phase to every reader while the model
   believes the abort. Its fixup never landed during the run (the
   frozen-coordinator residue, pfix=62); the KV values of the same
   abandon are covered by the (a) check's engine-59 latefix + the
   (b) check's lacct dirty map; the accounts are covered; **the transfer
   row had NO abandon coverage at all** — `WAband` records kv keys and
   accounts, never the tfr row — so the (c) check read the zombie's
   VOIDED phase as a hard divergence at every settle and the FINAL.

## The isolation verdict (total)

S-2's four wave commits (`3e752b6..26d40e3`) touch **zero bytes** under
`src/consensus/`, `src/tx/`, `src/sim/`, or `tests/` —
`git diff 1d1216b..26d40e3 --stat` is empty for every file the
mechanism lives in. The defect is pre-existing harness code, byte-
identical at the pre-S-2 base and at the union HEAD; the union's
binary layout re-rolled the sim onto the trajectory that reaches it
(the engine-59 trajectory-selection class, this time reaching a REAL
pre-existing bug). The harvest's framing — "the recovery/finalization
path", the replay/retention/checkpoint suspects — is disproved by the
timeline: the tear entered a **live node** (no restart in the window)
and the recovery path's corrupted-log shape was separately proven
healthy (the `test_cluster_vals` log-tear heal pin, 179/179 green
pre-fix).

## The fix (the tfr-side twin of the engine-59 latch)

1. `WAband.ltfr`: the abandon watch now records the finalize flight's
   transfer index (reserve flights are excluded — their rows are not in
   the shadow until their own ack; finalizes carry it).
2. The (c) check's **dirty skip**: an un-latched abandon's transfer is
   mid-protocol exactly like its accounts — skipped while the fixup
   re-fires.
3. The (c) check's **latefix twin**: a LATCHED abandon whose zombie
   re-flipped the status row (it reads non-ABORTED) is classified as
   the legal commit-after-unknown window — counted in `s_latefix`,
   un-latched so the fixup re-fires, never a divergence.
4. The (a) check's latefix extends to the **just-flipped** shape: when
   the value matches a watched abandon's staged write but the status row
   reads ABORTED *and the anchor still names the abandon's txn*, the
   ABORTED word landed mid-check (between the value read and the status
   read) — classify the same window instead of hard-failing a state
   that heals by the next settle.
5. Harness hardening found by the forensic: reserve flights' `memset`
   left `tfr_idx = 0`, so a reserve's release
   (`w_release_ledger_busy`) cleared **tfr 0's** busy flag — breaching
   the finalize picker's exclusivity (a second finalize could race an
   in-flight one on transfer 0). Reserve flights now set `tfr_idx=-1`.

## The catch-proof (deterministic, in the battery)

`run_e60_pin` (test_sim_tx, full battery): boots a fresh cluster,
publishes a transfer's acked-reserve truth (raw client PUTs), stages a
REAL void through a REAL txn (the fully-staged zombie), records the
watched un-latched abandon, then asserts both arms:
- **arm 1**: `a_sim_work_check` passes with the zombie's VOIDED phase
  legally visible (the dirty skip — pre-fix this is the 126-settle
  tear, hard FAIL);
- **arm 2**: the real fixup drive fires, the ABORTED word lands
  durable, the intent path retracts to the plain truth, the recheck
  passes, and the abandon latches.
The pin fails on the pre-fix tree and passes with the law. Plus the
`test_cluster_vals` log-tear heal pin keeps the recovery path's honest
behavior proven (179/179).

## The residual face (engine-61 material — documented, not hidden)

One sibling face survived the forensic: a **one-settle kv divergence**
(~1 in 2 rolls, self-healing by the next settle). Fully decoded from
the failure forensic (`anchor=1/<txn> status=1/ph=2` + the watch dump +
offline tag brute-force): the durable plain row serves a **stale**
committed value because (a) a later acked commit's publish row was
retired unfired — `pub_batch_classify` case 2's "documented residual,
unreachable at the harness's bounded pending-table occupancy" **is
reached by the storm** — and (b) the successor staging batch that
should have re-published the predecessor's value (the "one extra row,
ordered before the anchor overwrite") itself landed broken (anchor
without the extra row), so the stale plain serves through the zombie's
limbo anchor. That is an engine-side defect (txn.c's stage/resolve
batch atomicity under submit failure), pre-existing, untouched by the
S-2 wave, and it needs its own forensic: the evidence trail is in
`/tmp/alecto-e60_pinroll*.log` and the failure-message forensic now
names the anchor and its status phase on every (a)-side failure.

## The gates (all measured at the landing commit b8eabca)

- **test_cluster_vals: 179/179** (with the log-tear heal pin).
- **selftest: 15/15** (alecto-sim).
- **test_tx: 7,859,429/7,859,429, output md5 `843ecaa52a3e5bfb660c5702400192dd`
  — the historical golden, byte-identical.**
- **test_btree_vals: 9/9. test_vpage: 9/9. test_backup: 47/47.
  test_compress: 101,555/101,555. test_wal_perf: PASS (both arms).
  test_pool_perf: 5/5.**
- **bench_recovery**: 64MB tail write/recover — first-serve 4,356.8ms
  on tmpfs (the SMR 13.5s arm is the operator's hardware bench; the
  landing touches zero recovery-path bytes — cluster.c/txn.c deltas
  are trace-only or reverted — so the SMR number carries), and the
  second recovery **236.4ms with the tail bounded to zero** (the
  snapshot checkpoint's law, unchanged).
- **The engine-60 pin: both arms green**, in-battery, every run.
- **The trajectory spread** (the fix's robustness): p2-only rolls at
  cap 2800 — seed 31337 `lost=0` (×3 rolls), seed 31338 `lost=1` (the
  engine-61 kv face, once, self-healing), seed 31339 `lost=0`;
  the full battery on seed 31337: **zero content divergences** (the
  only FAILs: the documented node-open residual 639 + its determinism
  rerun cascade — both pre-existing, both present in the
  orchestrator's own pre-fix log).
- **A methodology discovery, recorded**: small static layout pads do
  NOT re-roll this sim's trajectory (three differently-padded
  binaries produced bit-identical p2 counters) — the trajectory lever
  is SIM-TIME consumption (env hooks that add db reads/file opens
  advance `env->now_us` and re-roll it; the engine-59 "layout"
  observation is the same mechanism seen from the outside). The
  perturbation proof therefore rides the seed spread above — three
  genuinely distinct trajectories, the tfr class dead on all of them.

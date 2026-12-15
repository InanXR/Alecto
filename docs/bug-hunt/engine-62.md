# BUG-62 [OPEN]: real-env recovery drops a nondeterministic window of the post-checkpoint commit tail — rows durable in the WAL (verified in the segment bytes), gone from the recovered tree
**Area:** engine (storage: the checkpoint → close → reopen/recovery anchor path — wal.c/db.c; NOT the 0.0.2 FTS wave's code) | **Found:** F-2's item-24 gate work, 2026-12-15, via a pure-engine repro (no fts.c in the link) | **State:** OPEN — engine-side, pre-existing, unreachable by the sim-env battery (every battery leg runs a_env_sim_new); the sim-env legs of the same shapes pass clean

## The class

Real-disk env (`a_env_real_new`). A caller checkpoints at a cadence,
keeps committing in 32-op batches (A_MAX_OPS), closes, reopens, and
recovers: a window of the commits AFTER the last checkpoint is ABSENT
from the recovered tree. The window is nondeterministic run to run
(boundary and extent move); the ops ARE durable — the probe key's
bytes are present in the on-disk WAL segment (verified by grepping the
segment file for the little-endian key; exactly 1 hit), and a_db_get
on the LIVE (pre-close) db finds every row.

Variants observed:
- With checkpoints every 8/16/20/32 rounds over a 40-200-round run:
  the FIRST term-like row committed after the last checkpoint is
  missing; sometimes the loss extends through whole batches; the
  last doc-like row set is eaten in other shapes (the boundary moves
  BETWEEN RUNS at the same shape — 1,432 / 1,504 / 880 / 752 rows in
  four identical FTS-shaped runs).
- With NO caller checkpoints at ~40-70 MB of WAL: segments rotate
  anyway at ~16-32 MB (wal-0004/5/6 observed — ALECTO_WAL_SEG_MAX
  default is 2 GiB, so something else rotates), and
  a_db_recover FAILS outright (returns nonzero; the sim battery's
  B23 watermark leg pins the no-checkpoint shape only in sim).
- The loss is pool-size independent (512 / 8192 / 32768 pages all
  reproduce), checkpoint-count independent (2 checkpoints at 40 rounds
  reproduce; ckpt=8 over 200 rounds survived in one probe — the
  moving boundary again), and commit-batch-aligned (whole 32-op
  batches vanish; rows from the SAME puts on different key bands
  survive in some runs — doc-band rows recovered while term-band rows
  of the same window did not, and vice versa in other runs).

The class is invisible to the standing battery: every battery leg
(test_tx, test_fts_hybrid's capacity/watermark legs, backup, recovery)
runs the SIM env; the real-env recovery paths are exercised only by
the operator's one-command benches (bench_recovery, bench_alecto_fts),
whose cadence (ckpt every 4096 docs) and shape have not walked into
this window. F-2's 80K-term real-env gate repro walked into it on the
first try.

## The pure-engine repro (dbg3 — no index code linked)

200 rounds (env-tunable); each round commits 400x (2 "term"-band rows
+ 1 "post"-band row, 3-op commits) + 451 "doc"-band lanes in 32-op
batches — the FTS 2.0 row shape at table_id 80 — then checkpoints
every 32 rounds (env-tunable), closes, reopens, recovers, probes:

```
PRE-CLOSE gord 76800: rc=0            <- present on the live db
POST-RECOVER gord 76800: rc=-4         <- A_ERR_NOTFOUND after recovery
POST-RECOVER gord 76799: rc=0          <- the last pre-checkpoint row lives
POST-RECOVER doc292 lane0: rc=-4      <- a doc-band row of the same window
term rows after recover: 153600       <- exactly HALF of 307,200...
```

(the "exactly half" is an artifact of the 32-round cadence: the tail
of 8 rounds vanishes whole). The repro binary links build/src/{storage,
util,tx,consensus,query,net,stream,auth,compute,sim} minus ALL of
src/index — fts.c is not in the link. /tmp/alecto-dbg3.c at the
finding session; the key-band constants are in the file.

## The forensic pointers

- The WAL segment file wal-0006.alog contains the probe key's bytes
  (python struct search, 1 hit) while the recovered btree lacks the
  row: recovery's replay is dropping committed segment ops, or the
  checkpoint's meta anchors replay past them, or the close's final
  state races the segment handoff — the three candidate mechanisms,
  all engine-side.
- a_db_get BEFORE close: rc=0 for the same key (the pool view holds
  it) — the loss happens across close→reopen→recover, not at commit.
- Segment rotation without a checkpoint meta (the no-ckpt variant)
  yields recover failing outright — possibly the same anchor class
  one layer earlier.

## The disposition

OPEN, owner: the storage-side pass (S-2's domain: wal.c/db.c/pool.c —
the F-2 wave's file-disjoint law kept the finding clean of fts.c).
The F-2 wave proceeds: every F-2 battery leg runs sim (the engine-62
class cannot touch them), the sim-env reopen legs at 65K+ terms pass,
and the wave report carries this row. The fix law when it lands: a
real-env deterministic pin (the dbg3 shape, frozen boundary, zero
row loss across the seed spread) + the no-ckpt rotation decode.

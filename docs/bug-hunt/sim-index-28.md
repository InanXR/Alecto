# BUG-28: the torn-batch crash cycle never replays the WAL — P4's all-or-nothing audit is vacuous because nothing ever survives a crash
**Area:** sim/sim_parallel | **File:** src/sim/sim_parallel.c:921-948 (cycle), 488-496 (never-checkpointed db), 811-846 (vacuous audit) | **Severity:** critical

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth (per-defect citations in the 6A commit).**
**Status: FIXED (v2.1.2 wave 6A)** — svp_engine_build now follows the v2.1.1 standalone-db reopen contract (a_db_recover on every reopen + the recovery-settle checkpoint, mirroring sim_vals' sv_blob_engine_build law); the crash cycle no longer re-seeds (recovery returns the acked seed batches whole — re-seeding would mask exactly the loss the audit exists to catch); and svp_tb_replay's loss gate is re-derived windowed in id order. The first real crash runs exposed what the vacuous cycle never could: a_tree_insert_v rows are pool-resident, NOT WAL-durable — markers and data rows replay back whole, var rows do not — so the replay gate is var-aware (an owner-id whose var bytes are missing is a loss, exactly as raft's apply path re-drives its var entries on replay). The new kill-at-every-op-window sweep (a_simw4_par_crash_sweep, driven by tests/test_sim_parallel.c PART 3) kills between every consecutive pair of a batch drive's ops — before each var publish, between publish and commit (the in-flight window: the published-but-uncommitted row must not survive), after each commit — through 17 windows alternating torn/drop crash modes, asserting the prefix law (acked batches whole on the WAL side, unacked absent, in-flight var absent) and re-running the parallel-vs-serial differential on every recovered snapshot. Pre-fix proof (the wave-6A report): the sweep fails its FIRST window with "seeds rows=0 want=10000" — nothing ever survived. Post-fix: 17/17 windows atomic, 12 in-cadence crashes, zero atomicity violations.

## Code
```c
921: static int svp_crash_cycle(ASimWork* w, char* msg, u32 cap){
922:     svp_writer_pause(w);
923:     a_db_close(w->db);          /* no checkpoint, no flush (db.c:380-392) */
924:     w->db = NULL;
...
933:     a_sim_crash_all(w->env);
934:     w->s_crash++;
935:     w->s_torn += torn ? 1 : 0;
936:     if (svp_engine_build(w, msg, cap) != A_OK) return A_ERR_IO;   /* NO a_db_recover */
...
944:     if (svp_tb_atomic_audit(w, msg, cap) != A_OK) return A_ERR_CORRUPT;
945: 
946:     /* replay + full verify (the recovery settle law)                  */
947:     if (svp_tb_replay(w, msg, cap) != A_OK) return A_ERR_CORRUPT;
```
The db is configured to never checkpoint:
```c
494:     cfg.ckpt_wal_bytes = 1ull << 40; /* stay pure-WAL: checkpoint churn is
495:                                       * the pool-flush bug's blast radius   */
```
and `svp_engine_build` (475-504) only calls `a_db_open` — which loads the checkpoint meta (db.c:298-338) and **does not replay the WAL**; replay is the separate `a_db_recover` (db.c:442), which sim_parallel never calls (grep: zero occurrences of a_db_recover in the file).

## Why this is a bug
This is the exact contract violation sim_vals.c documents as F4 and fixes ("the cycle re-opened WITHOUT a_db_recover — the v2.1.1 standalone-db reopen contract (8460fe6) ... every cycle silently discarded ALL acked-uncheckpointed rows", sim_vals.c:1720-1740), reintroduced in the sibling workload. With `ckpt_wal_bytes = 1<<40` no checkpoint ever runs, so the meta names nothing; after `a_sim_crash_all` the reopen yields an **empty database**: every marker and data row of every batch reads NOTFOUND.

The P4 charter claims (file header lines 53-58): "A crash (drop-pending AND torn-sector) inside the burst must leave every WAL-committed batch all-or-nothing after reopen ... never a mix". With no recovery, the audit at 811-846 can only ever observe total absence:
```c
816:         if (mrc == A_OK && mv == id) present = 1;
...
822:             if (present == 0 && drc != A_ERR_NOTFOUND){   /* can never be true: all rows absent */
823:                 ... "torn: marker absent, row %u present" ...
```
The "torn" branch (822-827) is dead code — torn-atomicity, the entire point of the axis, is unobservable. `svp_tb_replay` then "re-drives" (line 909-915) every batch from scratch, so the verify passes on a rebuild, not on recovery: the run proves the workload can reconstruct its own data, not that the engine preserves batch atomicity across tears. `s_crash`/`s_torn` still count cycles (and tests/test_sim_parallel.c:172-173 gates `crash=0` non-empty), so the battery *believes* it exercised torn-write recovery.

Note the audit would also be the only detector of a *partial* WAL replay; since replay never runs, a WAL that half-applies torn sectors can't be caught here.

**RESOLVED (v2.1.2 wave 6A): the reopen contract landed (a_db_recover + the recovery-settle checkpoint), the vacuous re-seed was removed, the replay gate is windowed in id order and var-aware (the first real crash runs proved insert_v rows are pool-resident, not WAL-durable — markers and data rows replay whole, var rows are re-driven exactly as raft's apply path re-drives them), and the harness gained the kill-at-every-op-window crash-atomicity sweep (17 windows, torn/drop alternating, the prefix law + the in-flight var row + the executor differential on every recovered snapshot). Pre-fix the sweep's first window failed with "seeds rows=0 want=10000" — nothing ever survived a crash; post-fix 17/17 windows atomic, 12 in-cadence crashes, zero atomicity violations: the parallel executor's batch atomicity held under real crash conditions at every op window.**

## Reproduction / trigger
Run any seed; every 6th phase-3 step crashes. Instrument `svp_tb_atomic_audit`'s `present==0` rate: 100% of batches on every cycle. Compare sim_index.c's `w4_reopen_all` (line 1985: `a_db_recover` + checkpoint), which follows the contract.

## Suggested fix
In `svp_engine_build` after `a_db_open`:
```c
if (a_db_recover(w->db) != A_OK){ ... fail loudly ... }
```
and land the recovered state with a checkpoint before re-driving (mirror sim_vals.c's `sv_blob_engine_build` recovery-settle). Also fix `svp_tb_replay`'s owner computation before enabling it: a loss-gated re-drive of an OLD slot-mate inserts a fresh version above newer durable ones, so `svp_tb_verify`'s `owner` (highest id per slot, lines 878-883) will mismatch once partial survival is actually observable.

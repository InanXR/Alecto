# BUG-06: t_raft_chaos_small claims "3-node kill/partition/bitrot chaos" but runs 5 nodes with bitrot and lies disabled
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:392-412 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
392: static int t_raft_chaos_small(void){
393:     ASimCfg cfg;
394:     a_sim_cfg_defaults(&cfg, 777, 2000000);   /* 2s virtual */
395:     cfg.n_nodes = 5;
...
400:     cfg.kill_interval = 800000; cfg.part_interval = 1000000;
401:     cfg.part_min = 20000; cfg.part_max = 60000;
402:     cfg.flip_interval = 0; cfg.lie_interval = 0;
403:     cfg.member_interval = 0;
...
408:     CHECK(st->commits_observed > 10, "too few commits under chaos (%llu)", ...);
409:     CHECK(rc == 0, "3-node chaos rc=%d", rc);
...
411:     OK("raft: 3-node under kill/partition/bitrot chaos");
```

## Why this is a bug
Three mislabeled claims in the test's own gate strings and OK banner:
1. "3-node" — `cfg.n_nodes = 5` (the CHECK message at 409 and the OK banner at
   411 both say 3-node).
2. "bitrot chaos" — `cfg.flip_interval = 0` disables silent bit-rot entirely
   (sim's flip fault), so the OK banner's "bitrot" claim is false.
3. `cfg.member_interval = 0` also disables membership churn, though the header
   comment for part 1 elsewhere promises the "full kernel chaos battery".
The battery is therefore weaker than advertised: rotation/bitrot fault classes
have zero coverage in the standalone selftest (they are only exercised inside
the p2 hand-rolled harness of test_sim_tx, and there only against a 5-node
1-group cluster). Misleading gate names cause exactly the "we tested that"
false confidence the harness exists to prevent.

## Reproduction / trigger
Read the output: `ok raft: 3-node under kill/partition/bitrot chaos` after a
run with n_nodes=5, flip_interval=0, lie_interval=0, member_interval=0.

## Suggested fix
Either set `cfg.flip_interval` to a nonzero interval (kernel default 400000 is
commented out) and fix the strings to "5-node kill/partition/rot chaos", or
rename the test to what it is ("5-node kill/partition soak"). If 3-node was the
intent, set `n_nodes = 3`.

# BUG-42: the checker's ground-truth commit log is write-only — 64K-capped, never consulted by any check
**Area:** sim/checker | **File:** src/sim/check.c:97-108; include/check.h:37-38 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
 97: void a_check_commit(AChecker* c, u32 group, u64 index, u64 commit_t,
 98:                     u8 op, u64 k, u64 v){
 99:     if (c->n_commits >= (1u<<16)) return;
100:     size_t ix = c->n_commits++;
101:     c->commits[ix].commit_t = commit_t;
...
108: }
```
`AChecker.commits[1<<16]` (check.h) is filled here and read nowhere — grep shows no reader of `c->commits` outside these two lines in the whole tree.

## Why this is a bug
check.h sells this as ground truth ("ground truth: final committed state per group shard + full op stream"), which implies the linearizability verdicts are cross-checkable against what actually committed. In reality: (a) no check ever consults the log, so the "silent corruptions are cross-checked against ground truth" claim in the header comment is implemented only through the end-state scan in sim.c; (b) the 64K cap at line 99 silently truncates the stream — a long soak commits far more than 65536 entries, and nothing marks the truncation (contrast: the observation dedup in sim_dbsp counts `reuse_events` for exactly this class); (c) the array itself costs 2.5 MB of resident memory per checker for data nobody reads — a real cost in the documented 2 GB-capped battery.

If an engine bug drops a committed entry, the log that could prove it exists but is never opened.

## Reproduction / trigger
Grep `->commits` / `c->commits` across src/ and tests/ — writers only. Run a soak: `n_commits` pins at 65536 early.

## Suggested fix
Either wire it into a check (e.g. `a_check_run` verifying every acked write appears in the commit stream before the cap), or delete the API and the 2.5 MB array; if kept, flag the truncation (`g_unverified++` at line 99).

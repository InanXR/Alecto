# BUG-09: Part-1 node up/down transition detector is half dead — `node_up` branch is provably unreachable
**Area:** tests/gauntlet/contracts | **File:** tests/test_sim_tx.c:167-179 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
167:     /* post-run hooks for the availability deltas the run produced */
168:     u8 was_up[A_MAX_NODES];
169:     for (u32 i = 0; i < A_MAX_NODES; i++) was_up[i] = 1;   /* prime saw all */
170:     for (u32 i = 0; i < A_MAX_NODES; i++){
171:         u8 up = nodes[i] != NULL;
172:         if (up && !was_up[i])
173:             CHECK(a_sim_work_node_up(w, i) == 0,
174:                   "p1 seed %llu node_up %u", (unsigned long long)seed, i);
175:         else if (!up && was_up[i])
176:             CHECK(a_sim_work_node_down(w, i) == 0,
177:                   "p1 seed %llu node_down %u",
178:                   (unsigned long long)seed, i);
179:     }
```

## Why this is a bug
This is written as a before/after transition detector, but nothing ever writes
`was_up[i] = 0`: the array is primed to all-1s and only read. Therefore:
- `up && !was_up[i]` is **always false** — `a_sim_work_node_up` is never called
  in part 1. The dead branch is the "always-true/false condition" class.
- Because the "before" state is fabricated (all-up) rather than recorded before
  `a_sim_run`, the detector reports only the *final* downs. A node that the
  kernel killed and restarted mid-run produces no notification at all (it is
  "up" at the end), and a node down at t=0 (if the kernel ever starts with one)
  would be misreported.
For the TX workload the missed `node_up` calls are currently harmless only
because the workload is idle through phase A (per the header) and
`sv_node_up_hook`-style implementations re-discover availability lazily. But
the code's shape promises transition tracking it does not deliver, and any
future workload that does bookkeeping in `node_up` (e.g. the vals workload's
`w->node_snap[id] = NULL` on down, re-arm on up) is silently never re-armed in
part 1.

## Reproduction / trigger
Add a counter inside any `a_sim_work_node_up` implementation and run part 1
with a kill_interval that lets a node restart before the run ends: the counter
never moves.

## Suggested fix
Either delete the dead `if (up && !was_up[i])` branch and the `was_up` array
(the "prime saw all" comment documents the intent — report current downs only),
or actually snapshot `was_up[i] = (nodes[i] != NULL)` before `a_sim_run` and
keep both branches, which additionally reports recovered nodes.

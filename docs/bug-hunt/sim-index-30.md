# BUG-30: the writer-idle handshake has a wake-up race — the step thread can pass the wbusy gate while the writer is entering its burst
**Area:** sim/sim_parallel | **File:** src/sim/sim_parallel.c:426-461 (writer), 465-471 (pause), 606-609 (scan's gate close) | **Severity:** low-medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
The writer sets its busy flag *after* leaving the condvar wait:
```c
429:         pthread_mutex_lock(&w->wmu);
430:         while (!atomic_load_explicit(&w->wgate, memory_order_acquire) && !w->wstop)
431:             pthread_cond_wait(&w->wcv, &w->wmu);
432:         int stop = w->wstop;
433:         pthread_mutex_unlock(&w->wmu);
434:         if (stop) break;
435: 
436:         atomic_store(&w->wbusy, 1);
437:         ... burst of a_db_commit calls against w->db ...
456:         atomic_store(&w->wbusy, 0);
```
The coordinator's margin check:
```c
606:     pthread_mutex_lock(&w->wmu);
607:     atomic_store(&w->wgate, 0);
608:     pthread_mutex_unlock(&w->wmu);
609:     while (atomic_load(&w->wbusy)) sched_yield();
610:     a_parallel_debug_slow(w->par, 0, 0);
```

## Why this is a bug
There is a window between the writer's `pthread_cond_wait` return (line 431) and `atomic_store(&w->wbusy, 1)` (436) — the gate was observed open, the mutex dropped, but wbusy is still 0. If the parallel scan finishes in that window (small tables / fast plans: shard 0 streams, the straggler is only 20 ms and the pool is warm), line 609 observes `wbusy == 0` and the step thread proceeds — then the writer bursts 3 × `a_db_commit` *concurrently with the coordinator's post-exec pool work* (debug_slow clear, sink compare, and the next phase's `svp_run_pair` baseline scan at 983). Two contract violations follow:

1. **P1's documented margin** ("the step thread confirms the writer went idle before its own next storage call", header lines 27-29) is not actually enforced — a burst can overlap the coordinator's next snapshot resolution.
2. **P5 determinism**: whether the burst lands inside or outside the window changes `w->wrows` (72 rows or 0), which is printed in the report (`wrows=%llu`, line 1118) — the same seed can produce different report bytes, and tests/test_sim_parallel.c:206 asserts byte-identical reports across runs. Today the 20 ms straggler usually hides the race; it is a latent flake, not a guaranteed pass.

## Reproduction / trigger
Shrink `SVP_STRAGGLER_US` to 0 (or run on a loaded host): the determinism pair in test_sim_parallel.c intermittently fails on `wrows`.

## Suggested fix
Set `wbusy` inside the mutex before signaling is not enough (the writer is the waiter); instead have the *coordinator* drive the state machine: set `wbusy=1` at gate-open time under the mutex (line 568-571 in svp_cw_sink), so the flag is visible before the writer can ever be in the ambiguous state, and have the writer clear it only after parking (456 stays). Then the 609 wait covers the whole burst window deterministically.

# ALECTO DEBUGGING — The Forensic Tools

The fix session and wave harnesses left the tree with three purpose-built
instruments. Reach for these BEFORE reading source — each one was built
because eyeballing the code failed.

## 1. The pool census — `ALECTO_POOL_VERIFY=N`

The buffer pool is the most-instrumented module for a reason: the v2.1
"2Q desync" wore a pool costume for two waves while being a retention
bug. The census turns pool state into a hard invariant.

```
ALECTO_POOL_VERIFY=512 ./bin/test_...   # full structural census every
                                         # 512 verify calls; O(1) sanity
                                         # always
```

It aborts at the FIRST divergence with:
- which invariant broke (chain integrity, flag census, hmap residency,
  block < alloc_top),
- both views of the state (the chain walk and the flag walk),
- **the last 64 pool operations** (pin hit/miss, prefetch, evict, alloc,
  discard, trim) with their arguments.

The op ring is the workhorse: the sim_vals blob corruption was found by
reading the ring backwards from the violation — the `discard` with
`pins=1` that should never have been issued jumped out immediately.

Invariants it enforces (any violation = abort):
- A1in/Am/free chains partition ALL slots exactly once
- back-links agree, counts match, no cycles
- every listed slot is hmap-resident at its own index (orphan check)
- every listed block < alloc_top (the header-stomp check)
- quick checks on EVERY call: head/tail threading, count sanity

`make check-v2-debug` runs the whole battery with `ALECTO_POOL_VERIFY=4096`
(~10-15% wall cost) — the census runs somewhere regular.

## 2. The GC phase profiler — `SIMPROF=1`

Per-phase wall costs of `db_gc_internal`, printed to stderr:

```
[gc] phase1(retain) took ... us, snaps now=N
[gc] phase2(mark) took ... us, top=...
[gc] phase3(sweep) took ... us top=...
```

Use it when GC behavior (not crash data) is the question: retention
windows, mark cost growth, sweep stalls. The freelist-rebuild skip note
(`ballooned alloc_top`) appears here when the corrupted-frontier guard
trips — that means the FILE, not the GC, is wrong.

## 3. The allocation watcher — `SIMWTCH=1`

Prints every pool allocation (`nslots`, base pointer, span, file) plus
the sweep-progress lines. Use it to answer "who is eating the memory":
the poolnew lines show every pool the process creates and its exact
footprint. The 2GB-cap exhaustion in test_fts_hybrid and test_sim_dbsp
were both diagnosed by watching poolnew spans grow against the ulimit.

## The known-fail pin — `KNOWNFAIL_TX`

`make check-v2` runs `test_sim_tx` as a pinned known-fail: the battery
accepts exactly `673/902` and NOTHING else. If an engine change moves
that harness — better OR worse — the gate fails with `KNOWN-FAIL MOVED`.
This keeps a pre-existing finding (p2 stale-read divergence, verified at
the v2.1 tag by tree-bisect) visible and bounded instead of silently
red or silently forgotten. Fix the finding, then retire the pin by
moving the binary to the normal gate and deleting the case.

## Reading a DST failure

The sim harnesses print their own fingerprints before failing:
`a_sim_work_report` lines (committed/verified/GC counters), the
`W1D_*`/`W4*` env knobs documented in each harness header, and the
determinism rerun verdicts. Every harness is deterministic from argv[1]:
the SAME seed always fails the SAME way — repro before theorizing, and
diff against the v2.1 tag (`git worktree add ... 75e40f5`) to separate
regression from never-run.

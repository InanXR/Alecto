# BUG-46: parallel.c — unchecked `malloc` of per-worker star-capture buffers; NULL buffers flow into the JIT kernel's capture path
**Area:** query | **File:** src/query/parallel.c:1311-1314 (alloc), 739-743 (use) | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave: a_parallel_init checks both per-worker star-capture allocations, unwinds everything on failure, and returns NULL loud — NULL buffers no longer flow into the JIT kernel's capture path.**

## Code
```c
1311:     for (u32 i = 0; i < workers; i++){
1312:         p->wsk[i] = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
1313:         p->wsv[i] = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
1314:     }
```
Use in `par_run_shard`:
```c
739:             o.star_k = p->wsk[me];
740:             o.star_v = p->wsv[me];
741:             o.star_cap = A_EXEC_BATCH;
742:             a_jit_call(&ph->jf, keys + f, vals + f, (u64)(t - f), &o);
743:             for (u64 m = 0; m < o.nmatch; m++){
744:                 u64 k = o.star_k[m] - ph->band;   /* deref star_k */
```

## Why this is a bug
The two `malloc` calls are the only unchecked allocations in `a_parallel_init` (every other allocation in the file is tested). On failure the NULL pointers are installed into `p->wsk/wsv` and construction "succeeds". At shard runtime the kernel increments `nmatch` for every matching row while the star store is (supposed to be) guarded by `star_k && star_v && nmatch <= cap` (jit.c:643) — a guard that is itself broken (see BUG-37: the first check branches on stale flags). Even with the guard fixed, `o.nmatch` counts all matches while the capture arrays are NULL, so the loop at 743-744 dereferences `o.star_k[m]` for `m < o.nmatch` — a NULL-pointer read on the very first matched row. Under the current code the stale-flags guard makes the failure mode flag-dependent rather than deterministic, which is worse, not better.

## Reproduction / trigger
`malloc` failure injection (or RLIMIT_AS) at pool init; then run any shardable full-scan query with a compiled pre-filter and ≥1 matching row.

## Suggested fix
Check both allocations and tear down the partially built pool on failure (return NULL, like the deque/thread failure paths at 1326-1346); optionally defensively refuse the JIT path in `par_run_shard` when `!p->wsk[me] || !p->wsv[me]`.

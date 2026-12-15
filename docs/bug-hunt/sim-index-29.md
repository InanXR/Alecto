# BUG-29: svp_sink's paired realloc can free one side and keep the stale pointer — the error path double-frees it
**Area:** sim/sim_parallel | **File:** src/sim/sim_parallel.c:363-370, 379-382 | **Severity:** low-medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
363:     if (s->n + out->n > s->cap){
364:         u64 nc = s->cap ? s->cap * 2 : 4096;
365:         while (nc < s->n + out->n) nc *= 2;
366:         u64* nk = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
367:         u64* nv = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
368:         if (!nk || !nv) return -1;
369:         s->k = nk; s->v = nv; s->cap = nc;
370:     }
...
379: static void svp_sink_reset(SvpSink* s){
380:     free(s->k); free(s->v);
381:     memset(s, 0, sizeof *s);
382: }
```

## Why this is a bug
If the first `realloc` succeeds and the second fails, line 368 returns -1 *without updating `s->k`* — but realloc already moved (and freed) the k buffer to `nk`. `s->k` now dangles. Every caller treats a -1 from the sink as a query error and calls `svp_sink_reset` (e.g. svp_run_pair:548, svp_concurrent_scan:628-630), whose `free(s->k)` frees the **old** pointer — a double free/heap corruption. Symmetrically, if `nk == NULL` and `nv != NULL`, `s->v` dangles. It is reachable mid-scan on OOM, in a harness whose own header documents memory pressure as a live condition (the 2 GB machine cap), and it converts a clean NOMEM into an allocator abort — misattributing a harness OOM as an engine corruption crash.

## Reproduction / trigger
Inject a failing realloc for the second call (or run at the documented 2 GB cap during a large t1 scan, 10K rows × sink growth): the sink returns -1, reset double-frees.

## Suggested fix
Assign each result immediately and roll back on failure:
```c
u64* nk = realloc(s->k, nc*8); if (!nk) return -1; s->k = nk;
u64* nv = realloc(s->v, nc*8); if (!nv) return -1; s->v = nv; s->cap = nc;
```
(realloc failure leaves the original block intact, so the early return after the first assignment is safe).

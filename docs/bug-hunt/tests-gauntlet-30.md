# BUG-30: t_parallel_rerank has no proof the parallel path engaged — bit-identical passes trivially if the hook is a silent no-op, and init failure passes as OK
**Area:** tests/gauntlet/contracts | **File:** tests/test_vector_v2.c:583-647 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
598:     AParallelCfg cfg;
599:     memset(&cfg, 0, sizeof cfg);
600:     cfg.workers = 2;
601:     AParallel* par = a_parallel_init(&cfg);
602:     if (!par){
603:         printf("    NOTE: a_parallel_init failed on this host — "
604:              "parallel hook reported, serial path remains the contract\n");
605:         a_vec_close(x);
...
609:         OK("parallel rerank hook: UNAVAILABLE (reported, serial fallback)");
610:     }
...
621:     u64 rr_serial = a_vec_stat_rerank(x);
622:     a_vec_set_parallel(x, par);          /* daemon mode: fan out rerank */
623:     ARng rq2 = a_rng_seed(g_seed, 0xFAB);
624:     for (u32 t = 0; t < QN; t++){
...
627:         CHECK(a_vec_search(x, q, K, NULL, h2[t], &n2[t])==(int)n2[t], "parallel");
628:     }
629:     u64 rr_par = a_vec_stat_rerank(x) - rr_serial;
630:     a_vec_set_parallel(x, NULL);         /* back to serial */
...
639:     printf("    parallel rerank (workers 2) bit-identical over %u searches; "
640:            "%llu rerank calls\n", QN, (unsigned long long)rr_par);
641:     a_parallel_free(par);
```

## Why this is a bug
The section's entire verdict is "parallel results are bit-identical to serial"
(lines 631-637). But if `a_vec_set_parallel(x, par)` is a silent no-op —
hook not wired into vector.c's rerank, pool queue full, fan-out disabled —
the "parallel" leg just re-runs the serial path, and bit-identity is true *by
construction*. Nothing distinguishes "the fan-out works and is bit-identical"
from "the fan-out never happened":
1. `rr_par` (line 629) is exactly the engagement evidence (rerank call count
   delta) but it is only PRINTED, never checked — unlike the recall section,
   which gates its equivalent (`CHECK(est_b < est_a, "IVF pruning did not cut
   estimator calls")`, line 388). There is no `CHECK(rr_par > 0)` and no
   check that the parallel leg's rerank count differs in shape from serial
   (e.g. per-worker chunking).
2. The `!par` early-out (602-610) returns OK — a host (or a thread-limit
   regression in a_parallel_init) where the pool can NEVER be created prints
   "UNAVAILABLE" and the section counts as passed forever, so the parallel
   hook has no gate at all on such hosts.
So the "parallel.h pool hook: fan-out rerank bit-identical to serial" gate
can pass with zero parallel work ever executed.

## Reproduction / trigger
Make `a_vec_set_parallel` store the pool but never consult it (or make
vector.c's rerank ignore `x->par`): the test passes, rr_par equals the serial
count and nobody looks. Similarly, `ulimit -u 2` before running makes
a_parallel_init fail — the section reports OK.

## Suggested fix
After the parallel leg: `CHECK(rr_par > 0, "parallel rerank never ran")` and,
to prove the fan-out (not just a second serial pass), assert a distinguisher —
e.g. expose a parallel-dispatch counter (`a_vec_stat_par_dispatch`) and check
it ≥ QN, or require `rr_par >= rr_serial-equivalent` with worker-chunk
granularity. For the `!par` path, count it as a SKIP (print + g_fail or a
separate skipped counter) rather than OK.

# BUG-37: JIT — `emit_agg_block` star-capture guard: `jcc` on stale flags (missing `test rdi,rdi` before the first null check)
**Area:** query | **File:** src/query/jit.c:642-651 | **Severity:** medium

## Code
```c
642:     if (q->star){
643:         /* if (out->star_k && out->star_v && nmatch <= out->star_cap) */
644:         mov_r_mem(e, 7 /*rdi*/, 14 /*r14=out*/, 4 /*rsp,idx none*/, 72);
645:         size_t j_null = jcc8(e, CC_E);
646:         mov_r_mem(e, 0 /*rax*/, 14, 4, 80);
647:         test_rr(e, 0, 0);
648:         size_t j_null2 = jcc8(e, CC_E);
```

## Why this is a bug
x86 `mov` does not set flags. The `jcc8(CC_E)` at line 645 tests ZF left over from whatever instruction ran before the star block — `inc rbp` (when `aggs_n == 0`, the exec.c/expanded-kernel case: ZF set exactly when nmatch wrapped to 0, i.e. ~never), or the last aggregate's `add [rsp+8a], rax` (ZF set iff the running SUM is zero), or the MIN/MAX `cmovcc` residue. Two concrete failures:

1. **Silent row loss**: with a SUM aggregate whose running total happens to be 0 after this row's add (e.g. values +n/−n pairs, or all-zero values), ZF=1, the branch is taken, and the star capture for that row is skipped even though `star_k/star_v` are perfectly valid buffers — `SELECT *`-style kernels drop arbitrary rows whenever the accumulator crosses zero.
2. **Wild write through NULL**: when `star_k == NULL` but `star_v != NULL`, garbage flags fall through the first guard, the second guard (which *does* test) passes, and line 654's `mov_mem_r(e, 7, 5, -8, 8)` stores to `[NULL + nmatch*8 − 8]` — a near-NULL write, crashing the process.

The very next guard (647) shows the correct idiom — `test_rr(e, 0, 0)` before `jcc` — the first one just misses it.

## Reproduction / trigger
(1) qlang `SELECT SUM(v), * WHERE ...` with rows summing transiently to 0: star output is missing rows whose add zeroed the accumulator. (2) Hand-built AQOut `{star_k = NULL, star_v = buf, star_cap = N}` with `q->star = 1`: kernel writes to address `nmatch*8-8`.

## Suggested fix
```c
mov_r_mem(e, 7, 14, 4, 72);
test_rr(e, 7, 7);
size_t j_null = jcc8(e, CC_E);
```

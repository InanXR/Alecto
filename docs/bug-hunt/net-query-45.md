# BUG-45: parallel.c routes scan predicates through `a_jit_compile_sql` — the exact integration exec.c disabled as known-broken
**Area:** query | **File:** src/query/parallel.c:1117-1135 vs src/query/exec.c:694-703 | **Severity:** medium

## Code
exec.c — the disabled integration, with its rationale:
```c
694:     /* v2.1: Wave-2C expanded front door (a_jit_compile_sql — LIKE / IN /
695:      * CASE / nested arithmetic the v1 subset cannot fold). DISABLED AT
696:      * INTEGRATION: the kernel's own gate (test_jit_expand section 2)
697:      * fails at HEAD ('%%a%%' patterns mis-match: jit=0 ref=4), and this
698:      * executor wiring surfaced the same mis-evaluation on OR / CASE /
699:      * non-pow2-% scan conds (test_sql differential). Until that gate is
700:      * green the executor routes these conds to the interpreted ev(),
701:      * whose LIKE glob mirrors the kernel's documented segment semantics
702:      * bit-for-bit — correct, just not JIT'd. Flip A_EXEC_XJIT to 1 when
703:      * the Wave-2C differential passes. */
704:     if (p->cond && 0){
```
parallel.c — the same compiler, enabled:
```c
1119:     if (ph->n_pre > 0){
...
1130:         ph->ej = a_jit_new();
1131:         if (ph->ej &&
1132:             a_jit_compile_sql(ph->ej, fold, ph->band, NULL, NULL,
1133:                               AJIT_AUTO, &ph->jf) == A_OK)
1134:             ph->have_jf = 1;
1135:     }
```

## Why this is a bug
The project's own integration note (exec.c:694-703) states the expanded-JIT kernel **mis-evaluates** `'%%a%%'`-style LIKE patterns, OR / CASE, and non-pow2 modulo scan conds — the Wave-2C differential fails at HEAD — and that is why the serial executor hard-disables it (`&& 0`) and runs the interpreter instead. parallel.c compiles the very same predicate shapes (`pre[]` holds scan cond + residual filters, which per plan.c include LIKE-with-literal and IN conds) into that broken kernel whenever compilation *succeeds* — which for simple conds it does. Result: the same query answered by `a_exec_run` (interpreted, correct) and `a_parallel_exec` (expanded JIT, known-mis-evaluating on the listed shapes) can produce different row sets — the parallel/serial differential contract (parallel.c:46-50, "JIT, interpreted and reference evaluation agree bit-for-bit") is violated by construction. parallel.c:1131's comment claims bit-equality is "what test_jit_expand's ... differentials gate", but exec.c:696-699 documents that gate as currently failing.

## Reproduction / trigger
Workers > 1; a full-scan plan whose cond is a non-pow2 `%` or an OR/CASE shape that the expanded compiler accepts (compile success is common; the mis-evaluation is on specific value/pattern classes per the note). Compare `a_parallel_exec` vs `a_exec_run` outputs on the affected inputs — they diverge exactly where the kernel's known bugs live.

## Suggested fix
Gate the parallel wiring on the same flag exec.c uses (share one `A_EXEC_XJIT` switch defaulting to 0), or restrict the fold passed at 1132 to shapes the passing differential covers (exclude LIKE with `%…%` segments, OR chains, CASE, non-pow2 `%`).

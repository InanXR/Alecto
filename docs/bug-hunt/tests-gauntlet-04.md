# BUG-04: selftest's interpreter reference encodes AVG == SUM — the differential blesses the known AVG bug
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:26-31 (with tests/test_parallel.c:666) | **Severity:** high

**STATUS: FIXED — wave 5A (5481e10): the ground-truth audit rewrote every AVG expectation from independent harness arithmetic — engines are never the oracle.**

## Code
```c
20: static int rowcb(void* ctx, u64 k, u64 v){
21:     ICtx* ic = (ICtx*)ctx;
22:     if (!a_interp_eval((AExpr*)ic->q->where, k, v)) return 0;
23:     ic->o->nmatch++;
24:     for (u8 a=0;a<ic->q->aggs_n;a++){
25:         u64 x = ic->q->aggs[a].col==COL_K ? k : v;
26:         switch (ic->q->aggs[a].kind){
27:             case AGG_SUM: case AGG_AVG: ic->o->agg[a]+=x; break;
28:             case AGG_COUNT: ic->o->agg[a]++; break;
...
34:     return 0;
35: }
```
Companion in the "ground-truth" model of test_parallel.c:
```c
662:     if (!strcmp(fn, "sum")) kind = 0;
663:     else if (!strcmp(fn, "count")) kind = 1;
664:     else if (!strcmp(fn, "min")) kind = 2;
665:     else if (!strcmp(fn, "max")) kind = 3;
666:     else kind = 4;   /* avg == serial sum semantics */
```

## Why this is a bug
`rowcb` is the *reference* interpreter for selftest's JIT-vs-interpreter
differential (`t_jit_db`), and `model_agg` is the *ground-truth* oracle for
test_parallel's aggregate spot checks. Both encode `AGG_AVG` as a plain sum —
i.e. they reproduce, rather than check, the engine's known AVG-returns-SUM
product bug (already documented as BUG-Q1 in this corpus). Consequences:
- Any future AVG query added to `t_jit_db`'s `qs[]` list produces a
  differential that *requires* the wrong behavior from both sides.
- test_parallel's spot list explicitly includes `{ "avg", "v", NULL }`
  (tests/test_parallel.c:776) — so that battery currently *asserts* the
  wrong AVG semantics against its "model", and will start FAILING the moment
  the engine bug is fixed, actively blocking the fix.
A reference implementation must define AVG independently of the system under
test; these two embed the system's bug.

## Reproduction / trigger
Add `"SELECT AVG(v) WHERE k < 100"` to `qs[]` in t_jit_db: the differential
passes with AVG behaving as SUM. Separately, fix exec.c/jit/interp to divide
and re-run test_parallel: `t_aggregates` fails at the model row for avg.

## Suggested fix
In `model_agg` compute `kind==4` as `gsum/gcnt` (with the engine's documented
division semantics), and in `rowcb` either implement the division or drop
`AGG_AVG` from the reference and add an explicit AVG-vs-known-constant check
instead. Coordinate with the BUG-Q1 fix so the oracle flips in the same commit.

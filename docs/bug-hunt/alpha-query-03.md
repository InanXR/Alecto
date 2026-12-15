# BUG-3: The expanded SQL JIT (a_jit_compile_sql) mis-evaluates compound predicates — 100%-wrong row sets on shapes the wave-5A differential never covered
**Area:** query | **File:** src/query/jit.c:1916-2109 (sx_emit family) | **Severity:** high (silent wrong results)

## Code
The consumer is live: parallel.c:1189-1204 compiles the whole `pre[]`
chain (scan cond + residual filters — arbitrarily deep SQL predicates)
into ONE `a_jit_compile_sql` kernel and workers evaluate it per leaf
(par_run_shard, parallel.c:800-824). exec.c's serial door is disabled
(`if (p->cond && 0)`, exec.c:714), so **serial runs ev() while parallel
runs this kernel** for the same query.

```c
1189:         ASqlExpr ands[A_PAR_PRE_MAX - 1];
1191:         ASqlExpr* fold = (ASqlExpr*)ph->pre[0];
1192:         for (u32 i = 0; i + 1 < ph->n_pre; i++){
1193:             ands[i].kind = SX_BINOP;
1194:             ands[i].op = SOP_AND;
1195:             ands[i].l = fold;
1196:             ands[i].r = (ASqlExpr*)ph->pre[i + 1];
1197:             fold = &ands[i];
1198:         }
1199:         ph->ej = a_jit_new();
1200:         if (ph->ej &&
1201:             a_jit_compile_sql(ph->ej, fold, ph->band, NULL, NULL,
1202:                               AJIT_AUTO, &ph->jf) == A_OK)
1203:             ph->have_jf = 1;
```

## Why this is a bug
A random differential of `a_jit_compile_sql` against ev()'s documented
semantics (u64 wrap, x/0=0, unsigned compares, 8-LE-byte LIKE, strtoull
IN, CASE pairs) over 6000 generated trees (depth-4 mixes of arithmetic,
comparison, AND/OR, CASE, IN, LIKE) found **5 mis-evaluations in the 348
kernels that compiled** — ~1.4% of compound shapes, including complete
inversions (every row wrong):

```
MISMATCH nmatch 512 vs ref 0
  expr=(((IN (k+k) {46442,59777,85560,}) < (CASE(k,4876928769647616426,k,k,k)
        + (v - 14977342679660652561)))
        / (((3471367759748837562 LIKE 'p') AND CASE(...)) % 12709616009311416058))
MISMATCH nmatch 512 vs ref 0
  expr=(((13504342965176045279 == 3153874428104821361) <= (IN ...)) LIKE 'p')
        + ((CASE(...) LIKE 'p') % ((13367604036593269594 LIKE 'p') LIKE 'p'))
MISMATCH nmatch 0 vs ref 512
  expr=(((IN v {35885,27621,}) LIKE 'p') - ((c + v) AND (c LIKE 'p')))
        == (((c >= v) LIKE 'p') LIKE 'p')
MISMATCH nmatch 0 vs ref 512
  expr=(((CASE(k,c,v) LIKE 'p') LIKE 'p') - CASE(...))
MISMATCH nmatch 1 vs ref 0
  expr=((((c AND k) AND v) <= ((c LIKE 'p') / (k LIKE 'p'))) OR ...)
```

The common ingredient in all five recorded trees is a **LIKE whose subject
is not a bare column** (a constant, comparison result, IN result, CASE
result, or another LIKE result), typically feeding arithmetic whose
reference value is 0 (division by a LIKE-derived zero divisor). Ten
hand-fixed shapes with plain-column LIKE subjects (including
`(v LIKE 'aa') + (v LIKE 'aa')) == 2`, `(v LIKE 'aa') / (v LIKE 'aa')`,
and CASE-with-LIKE-branch) all agree, which isolates the defect to the
computed-subject path of sx_like (jit.c:1577-1665) and/or its interaction
with the pool (the subject `v` is freed at 1636 and p/len/t/dst are
re-reserved over it at 1637-1654). The exact minimizing tree could not be
shrunk further under the current execution budget, but the divergence is
deterministic and reproducible from the recorded seeds/expressions
(fuzzer seed pair 1770/13; harness preserved at
/tmp/alecto-qa-probes/fuzz_xjit.c).

test_jit_expand's 120-query battery and test_qcorrect's §9/§10 gates
cover flat LIKE/IN/CASE/OR/mod shapes; none cover a computed LIKE subject
inside arithmetic, so the class is un-gated at HEAD.

## Reproduction / trigger
Any parallel-executed query whose scan/filter chain contains a compound
`(<non-column expr> LIKE 'pattern')` used inside arithmetic — e.g. SQL
`WHERE ((k % 7) LIKE 'a%') + ((v >= 3) LIKE 'b%') > 0` resolves through
the planner into a residual cond that parallel.c compiles into the
mis-evaluating kernel while the serial executor answers correctly — the
serial/parallel differential contract (parallel.c:46-50) is violated.

## Suggested fix
1. Gate the compiled pre-filter off shapes with non-column LIKE subjects
   until the emitter is fixed (pev is the correct fallback), or
2. Fix sx_like's computed-subject path: trace the value-flow from
   `sx_emit(e->l, &v)` through the RAW-buffer write at jit.c:1634-1635
   into the segment matcher with a targeted differential
   (test_jit_expand: add `(x LIKE p)` with x = IN/CASE/comparison
   subjects, nested in arithmetic — the recorded trees are ready-made
   regression vectors).

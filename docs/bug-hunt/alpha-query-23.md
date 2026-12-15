# BUG-23: Implementation-defined u64→i64 conversions in literal lowering (qlang negatives, vector literals)
**Area:** query | **File:** src/query/qlang.c:146; src/query/plan.c:784 | **Severity:** low (impl-defined conversion; UB-adjacent)

## Code
qlang.c's negative-literal folding:
```c
140:     if (ps->lx.tk==T_MINUS){
141:         /* constant negative: -(2^64 - n) wrap; -(k) supported via EX_NEG */
142:         ASqlExpr* e = ex_new(ps, EX_NEG); if (!e) return -1;
143:         lex_next(&ps->lx);
144:         AExpr* in;
145:         if (parse_primary(ps, &in)!=0) return -1;
146:         if (in->type==EX_NUM){ e->type=EX_NUM; e->num = (u64)0-(i64)in->num; }
```
plan.c's vector literal lowering:
```c
784:             v[i] = (f32)(i64)e->r->args[i]->num;
```

## Why this is a bug
Both cast a u64 to i64 when the value can exceed INT64_MAX. C17
6.3.1.3p3: "either the result is implementation-defined or an
implementation-defined signal is raised" — not UB, but explicitly
outside portable semantics, and the kind of thing -fsanitize and
non-gcc hosts treat differently. In both sites the cast is also
UNNECESSARY: the intent is two's-complement wrap/rounding, which the
unsigned domain already gives:
- qlang.c:146 wants `0 - n` (mod 2^64); `(u64)0 - in->num` is the
  clean spelling. (The lexer already rejects literals that overflow
  u64, sim-index-33, so in->num is always a valid u64.)
- plan.c:784 wants u64→f32 conversion; `(f32)e->r->args[i]->num`
  (unsigned→float, fully defined) is the clean spelling — for
  num ≥ 2^63 the current code converts the NEGATIVE i64 instead,
  which happens to produce the same f32 bit pattern on gcc only
  because both paths round through the same magnitude... actually
  they do not: for values in [2^63, 2^64) the signed path yields a
  negative f32 and the unsigned path a positive one — e.g. num =
  0xFFFFFFFFFFFFFFFF: (i64)num = -1 → -1.0f; (f32)num = 1.8e19.
  Whichever is intended, the current spelling's result is decided by
  an implementation-defined conversion.

## Reproduction / trigger
qlang: `SELECT COUNT(*) WHERE v == -18446744073709551615` (2^64-1) —
the fold passes through `(i64)0xFFFF...FF`. vector literal:
`ORDER BY v <=> vec(18446744073709551615)` → plan.c:784 casts it.

## Suggested fix
```c
(qlang.c:146)   e->num = (u64)0 - in->num;
(plan.c:784)    v[i] = (f32)e->r->args[i]->num;   /* and document the
                                                    * unsigned rounding
                                                    * as the contract */
```

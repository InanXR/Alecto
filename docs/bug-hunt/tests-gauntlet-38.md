# BUG-38: The SQL differentials never generate a reversed BETWEEN (or a mixed-type IN list) — the classic empty-range edge cases have zero coverage
**Area:** tests/gauntlet/contracts | **File:** tests/test_sql.c:959-963, tests/test_planner_v2.c:1168-1171 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
test_sql.c:
```c
959:                 case 5:
960:                     snprintf(one, sizeof one, "v BETWEEN %llu AND %llu",
961:                              (unsigned long long)(a_rng_next(&rng) % 3000),
962:                              (unsigned long long)(3000 + a_rng_next(&rng) % 1500));
963:                     break;
```
test_planner_v2.c (same generator):
```c
1168:                     case 4:
1169:                         snprintf(one, sizeof one, "v BETWEEN %llu AND %llu",
1170:                                  (unsigned long long)(a_rng_next(&rng) % 3000),
1171:                                  (unsigned long long)(3000 + a_rng_next(&rng) % 1500));
1172:                         break;
```

## Why this is a bug
Both "differential vs reference interpreter" generators construct BETWEEN
with `lo ∈ [0,3000)` and `hi = 3000 + r ∈ [3000,4500)` — the construction
**guarantees lo < hi by a margin of at least 1**. The canonical BETWEEN edge
cases are therefore unreachable across 120 + 200 random queries:
- `BETWEEN 5 AND 3` (reversed ⇒ empty range; a planner that swaps bounds or
  a `lo <= v AND v <= hi` desugar with flipped operands produces a NON-empty
  scan and would pass every generated query while being wrong);
- `BETWEEN x AND x` (single-point range — degenerate equality path);
- NULL-ish/absent-value interactions are covered only via `v` never holding
  them (the corpus is fully present), fine, but reversed/point ranges are pure
  generator gaps.
Similarly the IN generator (`k IN (%llu, %llu, %llu)`, both files) draws
three *numeric* literals of the same type; no mixed-type list (numbers and
strings — the shape of the excluded net-query-31 bug class), no empty list,
no single-element list, and — because duplicates are possible but
`(a,b,c)` with `b==c` still exercises only the equality-or path — no
list-of-500 cap probing. The generators test the happy paths of the grammar
they themselves restrict; the brief these files were written against
("edge cases, not just happy paths") is not met for range/list predicates.

## Reproduction / trigger
Change plan.c's BETWEEN desugar to `v >= hi AND v <= lo` (a realistic
transposition typo): every generated query in both differentials still
behaves identically to the reference (their lo/hi never overlap), the parser
goldens pass, and the bug ships — exactly how transposition bugs survive
this battery today.

## Suggested fix
In both generators, draw bounds without the ordering constraint and let the
reference define the (possibly empty) result:
`u64 a = rng % 4500, b = rng % 4500; lo = min(a,b); hi = max(a,b);` — and add
explicit fixed edge queries to the golden set: `v BETWEEN 7 AND 3`,
`v BETWEEN 5 AND 5`, `k IN (7)`, and a mixed-type rejection case.

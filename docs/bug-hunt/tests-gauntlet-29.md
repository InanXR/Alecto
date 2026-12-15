# BUG-29: test_parallel's "ground-truth" model hard-codes avg==SUM — the aggregate spot-check blesses and enforces the known AVG bug
**Area:** tests/gauntlet/contracts | **File:** tests/test_parallel.c:653-742, 774-779 | **Severity:** high

**STATUS: FIXED — wave 5A (5481e10): the ground-truth audit rewrote every AVG expectation from independent harness arithmetic — engines are never the oracle.**

## Code
```c
653: static int model_agg(const char* fn, const char* arg, const char* group,
654:                      TS* out){
...
661:     u8 kind;
662:     if (!strcmp(fn, "sum")) kind = 0;
663:     else if (!strcmp(fn, "count")) kind = 1;
664:     else if (!strcmp(fn, "min")) kind = 2;
665:     else if (!strcmp(fn, "max")) kind = 3;
666:     else kind = 4;   /* avg == serial sum semantics */
...
715:     /* emission mirrors the serial executor exactly */
...
731:     u64 aval = kind == 1 ? tot_cnt
732:              : kind == 2 ? (tot_cnt ? tot_min : 0)
733:              : kind == 3 ? (tot_cnt ? tot_max : 0) : tot_sum;
...
774:     struct { const char* fn; const char* arg; const char* grp; } spot[] = {
775:         { "sum", "v", NULL }, { "count", "*", NULL }, { "min", "v", NULL },
776:         { "max", "k", NULL }, { "avg", "v", NULL },
777:         { "sum", "v", "k" },   { "count", "*", "v" }, { "max", "v", "v" },
778:         { "min", "k", "k" },
779:     };
```

## Why this is a bug
`model_agg` is documented as the in-test *ground-truth* model ("aggregate
correctness: ... spot-checked against an in-test ground-truth model", header
line 10), but for AVG it deliberately implements the engine's known-wrong SUM
semantics — the comment even names it: "avg == serial sum semantics", and the
emission block is labeled "mirrors the serial executor exactly". A model that
is defined as a mirror of the system under test is not an oracle for that
system. Two concrete harms:
1. The spot list at 776 includes `{ "avg", "v", NULL }`, so the battery today
   *positively asserts* AVG==SUM against 2000 rows — it is a regression trap
   that will fail (rows/CHECK at 794/801) the moment the engine's AVG bug
   (BUG-Q1 in this corpus) is fixed, i.e. the test actively blocks its own
   product bug's fix.
2. The differential section (t_aggregates' run_pair loop over fns[]
   including "avg", lines 756-772) only proves serial-parallel agreement on
   the wrong semantics, so a JIT or parallel-executor AVG regression on the
   SUM path is also invisible.
The companion sin in selftest.c (rowcb's `case AGG_SUM: case AGG_AVG:` at
tests/selftest.c:27) means both AVG-facing "references" in the tree encode
the bug (see tests-gauntlet-04).

## Reproduction / trigger
Apply the AVG fix (divide by count in interp/jit/exec) and run
`bin/test_parallel`: `t_aggregates` fails at "model avg(v) g=-: serial row 0
... want <sum> got <avg>" — the ground truth demands the bug.

## Suggested fix
Compute real AVG in the model: track `gsum/gcnt` per group and emit
`kind==4 ? (cnt ? sum/cnt : 0)` using the engine's documented integer-division
rule; keep the differential's serial-vs-parallel compare unchanged. Land it in
the same commit as the engine fix, or gate the avg spot-check behind an env
flag until then — but do not leave the oracle asserting the wrong value.

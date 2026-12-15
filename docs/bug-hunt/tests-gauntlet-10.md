# BUG-10: Determinism rerun reads uninitialized `ra[0]`/`rb[0]` when the first pass failed early
**Area:** tests/gauntlet/contracts | **File:** tests/test_sim_tx.c:873-899 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
873:     WRep ra[16], rb[16];
...
876:     for (u32 s = 0; s < nseeds; s++){
877:         if (!p2only && run_part1(seeds[s], 1, &ra[s])) continue;
878:         if (!p2only) rep_print("p1", seeds[s], &ra[s]);
...
882:         if (run_part2(seeds[s], p2dur, &rb[s])) continue;
883:         rep_print("p2", seeds[s], &rb[s]);
884:     }
...
891:     /* determinism: same seed twice -> byte-identical reports */
892:     {
893:         WRep da, db;
894:         CHECK(run_part1(seeds[0], 1, &da) == 0, "determinism p1 rerun");
895:         CHECK(run_part2(seeds[0], 90000000ull, &db) == 0, "determinism p2 rerun");
896:         CHECK(strcmp(da.str, ra[0].str) == 0,
897:               "determinism part1 report:\n  '%s'\n  '%s'", da.str, ra[0].str);
898:         CHECK(strcmp(db.str, rb[0].str) == 0,
899:               "determinism part2 report:\n  '%s'\n  '%s'", db.str, rb[0].str);
```

## Why this is a bug
`run_part1`/`run_part2` write `rep->str` only on their success paths and return
1 early on allocation failures (`if (!sim) return 1;`, `if (!w){...return 1;}`,
`if (!mc.w) return 1;`). When the first pass at seeds[0] failed early, `ra[0]`
is an **uninitialized stack array** (224 indeterminate bytes). The determinism
block then:
- always executes `strcmp(da.str, ra[0].str)` even though the preceding CHECK
  (which would itself have failed) does not stop execution — the CHECK macro in
  this file counts the failure and continues;
- passes `ra[0].str` to printf as a `%s` — an indeterminate, non-terminated
  buffer — reading past the array until a random NUL, which is both undefined
  behavior and a potential crash/garbage report on exactly the failure path
  where a clean diagnostic matters.

Note `run_part1(seeds[0],...)` failing also means `da.str` is uninitialized for
the *second* strcmp at 898 (via `db`/`rb[0]` symmetric argument).

## Reproduction / trigger
Force `a_sim_new` to return NULL for the first call only (fault injection), run
`bin/test_sim_tx 1`: the determinism block prints a garbage
"determinism part1 report" pair and may segfault inside printf.

## Suggested fix
Track success: `int ra_ok[16] = {0};` set on the non-continue path, and guard
the determinism block with `CHECK(ra_ok[0] && p2done[0], "first pass failed");
if (ra_ok[0]) { strcmp... }`. Also make CHECK-family failures in this section
skip dependent comparisons.

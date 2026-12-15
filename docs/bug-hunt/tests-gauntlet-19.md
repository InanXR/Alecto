# BUG-19: gauntlet edge phase never checks the gadd result — the WASM/JIT-native path is exercised but never validated
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:932-948 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
932: static void edge_round(u64 round){
933:     if (!g_edge) return;
934:     /* 4 calls per round: the 3rd call of the first round trips the JIT
935:      * threshold, so edge kernels run NATIVE under the kill cadence */
936:     for (u32 i = 0; i < 4; i++){
937:         u64 args[2] = { round * 4 + i, (round * 7 + i) & 0xFF };
938:         u64 r = 0;
939:         if (a_edge_call(g_edge, "gadd", args, 2, &r, 1) == A_OK)
940:             c_edge_calls++;
941:     }
942:     if ((round & 15) == 15){
943:         (void)a_edge_sql(g_edge, g_edb, 0,
944:                          "SELECT edge_fn('gadd', v) FROM edge_t"
945:                          " WHERE k >= 0 AND k < 64",
946:                          edge_rowsink, NULL);
947:     }
948: }
```

## Why this is a bug
The module is `gadd(a,b) = a+b` (built bytewise at 896-924: `local.get 0`,
`local.get 1`, `i64.add`, `end`). The driver:
- counts a successful *call* (`c_edge_calls++`) but never checks that
  `r == args[0] + args[1]`;
- runs `edge_rowsink` (926-930) which counts rows but never checks values;
  the edge_fn SQL result (`v + ?` per row) is discarded — the sink increments
  `c_edge_rows` only.
The phase's stated purpose (sh lines 39-44) is that "edge kernels run NATIVE
under the kill cadence" — i.e. the phase exists to validate the JIT tier
threshold path. A JIT-compiled kernel that returns garbage, drops an argument,
or returns the un-JIT interpreter's stale value still passes: rc==A_OK,
counter increments. This matters because the tree's known JIT bugs
(VBLENDVPD swap, modulo no-op — net-query-35/36/41) were all *result* bugs
invisible to rc checks; the gauntlet repeats that exact measurement mistake
for the WASM→native tier, the one surface whose regression story is "3rd call
trips the JIT threshold".

## Reproduction / trigger
Corrupt one byte of the gadd code body in `gmod_build` (e.g. 0x7C `i64.add`
→ 0x7D `i64.sub`): the gauntlet runs green; only a result check would catch it.

## Suggested fix
`u64 want = args[0] + args[1]; if (a_edge_call(...) == A_OK){ c_edge_calls++;
if (r != want) die("edge gadd wrong result"); }` and in edge_rowsink compare
each row's value against `k*7 + k` (the seeded edge_t value plus the same arg
the SQL passes). Keep a mismatch counter if dying is too harsh mid-run.

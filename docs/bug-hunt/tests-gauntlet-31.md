# BUG-31: The delta stream's denied-key invariant inspects only row 0 of each recorded batch
**Area:** tests/gauntlet/contracts | **File:** tests/test_realtime_sync.c:1300-1301 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
```c
1292:     Recorder got1;
1293:     memset(&got1, 0, sizeof got1);
1294:     CK(a_sync_advance(cdc, &shape, &cur, rec_add, &got1) == A_OK,
1295:        "advance #2");
1296:     CK(rec_eq(&got1, &want), "delta stream matches reference "
1297:        "(nb=%u want %u)", got1.nb, want.nb);
1298:     CK(cur.last_hlc_packed == 7, "cursor at head %llu", ...);
1300:     for (u32 i = 0; i < got1.nb; i++)
1301:         CK((got1.b[i].r[0].k & ~band) < 64, "no denied key in batch %u", i);
```

## Why this is a bug
The loop's stated invariant is "rows outside 0..63 must never arrive" (line
1224), but it only examines `got1.b[i].r[0]` — the FIRST row of each batch.
Batch 0 of the reference contains TWO rows (the update's tombstone `r[0]` and
insert `r[1]`, lines 1283-1284); any batch with n>1 has its rows 1..n-1
unchecked by this invariant. In the current scripted run the hand-built `want`
comparison (rec_eq at 1296) happens to cover every row, so the weak loop is
redundant today — but the loop exists precisely to be the *generic* denied-key
law for shape filtering, and any future edit that widens the script (or a
regression that appends an out-of-shape row after an in-shape row) is missed
by the invariant while still passing rec_eq only if `want` was updated to
match. As written it's an assertion that tests the wrong thing: batch heads,
not rows.

## Reproduction / trigger
Modify the recorder to accept an extra trailing row in a batch (simulate a CDC
bug that appends an unfiltered op after a filtered one) — the per-batch loop
still passes for every batch whose r[0] is in-range; only the exact-string
reference would catch it, and only for this fixed script.

## Suggested fix
Loop the full row count:
```c
for (u32 i = 0; i < got1.nb; i++)
    for (u32 j = 0; j < got1.b[i].n; j++)
        CK((got1.b[i].r[j].k & ~band) < 64, "no denied key in batch %u row %u", i, j);
```
The Recorder's per-batch row count is available (`b[i].n` is set by rec_add —
verify field name; the struct records rows per batch).

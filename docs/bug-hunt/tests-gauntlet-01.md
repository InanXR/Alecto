# BUG-01: WAL replay continuity detector (`wal_bad`) is computed but never asserted
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:67-99 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
 67: typedef struct WC { u64 last; int n; u8 expect[64]; } WC;
 68: static int wal_bad = 0;
 69: static int wal_cb(void* ctx, u64 tx, const u8* payload, u32 len){
 70:     (void)payload; (void)len;
 71:     WC* w = (WC*)ctx;
 72:     w->n++;
 73:     if (tx != w->last+1) wal_bad = 1;
 74:     w->last = tx;
 75:     return A_OK;
 76: }
...
 87:     WC wc = { .last = 10, .n = 0 };
 88:     u64 last=0;
 89:     CHECK(a_wal_replay(w, 10, wal_cb, &wc, &last)==A_OK, "replay");
 90:     CHECK(wc.n == 90, "replay count %d", wc.n);
 91:     CHECK(last == 100, "last tx %llu", (unsigned long long)last);
...
116:     WC wc = { .last = 0, .n = 0 };
117:     CHECK(a_wal_replay(w, 0, wal_cb, &wc, &last)==A_OK, "replay after crash");
118:     CHECK(last == 50, "torn tail: last=%llu (want 50)", (unsigned long long)last);
```

## Why this is a bug
`wal_cb` implements a per-record sequence-continuity check (`tx != w->last+1`) and
records violations in the global `wal_bad` — but no test ever asserts `wal_bad == 0`.
The detector is dead: if `a_wal_replay` ever hands records out of order, skips a
tx, or duplicates one, `wc.n`/`last` may still match the CHECKs (e.g. a swapped
pair keeps count and last-tx identical) and the flag is silently ignored. Every
WAL test in the battery (`t_wal`, `t_wal_crash`, `t_wal_torn`) runs the callback
but none reads its output, so the one invariant the callback exists to detect is
never gated.

## Reproduction / trigger
Introduce an off-by-one in `a_wal_replay`'s from_tx filter that yields a
non-contiguous prefix (e.g. replay 11,13,14..100). `wc.n` becomes 89 (fails) —
but a reordering bug (replay 12 before 11) keeps n=90 and last=100 and passes
every CHECK while `wal_bad == 1` goes unread.

## Suggested fix
Add after each replay CHECK: `CHECK(wal_bad == 0, "wal replay continuity")` and
reset `wal_bad = 0` at each test entry (it is global and never cleared even
between tests, so a single historical violation would poison all later runs once
asserted).

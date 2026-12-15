# BUG-05: t_wal_torn's lying-drive gate accepts total WAL loss (`wc.n <= 10`)
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:145-152 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
145:     CHECK(a_wal_replay(w, 0, wal_cb, &wc, &last)==A_OK, "replay");
146:     /* with a lying drive the acked 11..20 are lost: single-node physics.
147:      * The CLUSTER tolerates it (quorum); here we verify detection: the
148:      * replay halts and the count is < 20 */
149:     CHECK(wc.n <= 10, "lying drive: replay stops (%d records)", wc.n);
150:     a_wal_close(w);
151:     a_env_free(e);
152:     OK("wal lying-drive detection");
```

## Why this is a bug
The test flushes records 1..10 durably, sets `lie_pct = 100`, appends 11..20,
flushes (which lies), and crashes. With `lie_pct = 100` *every* pending block is
dropped but *every already-stable block survives*, so the correct, expected
result is exactly 10 records and `last == 10`. The assertion `wc.n <= 10`
instead accepts any count from 0 to 10:
- `wc.n == 0` (the WAL completely empty — open/replay totally broken, or the
  first flush also lied) passes.
- Any partial loss of the durable prefix (records 1..10 losing their tail —
  a genuine durability violation for *flushed* data, which wal.h promises is
  never lost) passes.
The comment says "we verify detection" but the bound verifies nothing beyond
"not more than before". Note also `last` is never checked in this test at all
(unlike t_wal_crash's `last == 50`), so the torn-frontier position is unverified.

## Reproduction / trigger
Make `a_sim_crash_sf` (src/storage/env.c:137) also tear *stable* blocks
(`tear_on_crash` applied to the stable map). Records 1..10 corrupt, replay
yields 0..10 records — test still prints `ok wal lying-drive detection`.

## Suggested fix
`CHECK(wc.n == 10 && last == 10, ...)` — with lie_pct=100 the durable prefix is
deterministically 1..10; anything else is a real bug. If the intent is to
tolerate implementation freedom, split into `wc.n == 10` (prefix intact) plus a
separate deliberately-torn-stable case that allows the smaller count.

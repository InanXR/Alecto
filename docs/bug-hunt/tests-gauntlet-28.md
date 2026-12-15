# BUG-28: law_check2 leaks the restored ADb on every CHECK failure — failure paths grow the footprint under the 2 GB cap
**Area:** tests/gauntlet/contracts | **File:** tests/test_backup.c:376-416 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
376: static int law_check2(Fixture* fx, const char* dir, u64 restore_target,
377:                       u64 check_tx, int use_live, const char* what){
378:     ADb* r = NULL;
379:     int rc = a_backup_restore(fx->benv, dir, restore_target, &r);
380:     CHECK(rc == A_OK, "%s: restore(%s,%llu) rc=%d", ...);
381:     CHECK(a_db_latest_tx(r) == check_tx,
382:           "%s: restored head tx %llu want %llu", ...);
383:     for (u32 j = 0; j < NPROBE; j++){
...
387:         int grc = a_db_get(r, fx->probe[j], &v, 0);
388:         CHECK(grc == A_OK || grc == A_ERR_NOTFOUND,
389:               "%s: probe %u read rc=%d (garbage)", ...);
...
391:         CHECK((grc == A_OK) == want,
392:               "%s: tx %llu probe %u present=%d restored=%d", ...);
...
413:     checked_close(r);
```

## Why this is a bug
The CHECK macro (test_backup.c:106-108) does `g_fail++; return 1;` — it does
not close `r` first. Every failing assertion inside law_check2 (and the same
pattern in law_capture's CHECK at 423-425) returns with the restored ADb
still open: its pool, WAL handle and env-registration slot leak for the
remainder of the process. law_check2 is called ~100+ times per run (sweeps,
windows, independence); a systematic divergence that fails the FIRST probe of
every restore leaks 100+ dbs, each with a pool_pages=64..512 pool and a
registered AFile — under the harness's own machine law (`ulimit -v 2000000`,
header line 60-62) a genuine failure can turn into an OOM abort of later,
unrelated sections (determinism rebuilds allocate three more full fixtures),
masking the original diagnostic. The failure path is precisely where the test
most needs to keep running (sections after the failure still print their
verdicts).

## Reproduction / trigger
Break one probe value in the shadow (or the engine) so every law_check2 fails
its first row-compare: the binary's RSS climbs by one restored-db per section
call; under the VA cap the process dies mid-determinism with an allocation
failure instead of reporting the law violation.

## Suggested fix
Wrap the body: on entry `ADb* r = NULL;` then replace the failure exits with
`goto fail;` and a single `fail: if (r) a_db_close(r); return 1;` — or make a
local variant CHECKR that closes first. Same fix for law_capture (torn-dbl,
noMut, post-1/2, x-mid/x-slow captures).

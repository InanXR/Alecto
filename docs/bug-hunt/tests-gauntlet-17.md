# BUG-17: gauntlet pg_query treats EAGAIN as end-of-stream and discards partial header bytes — stale frames counted into later queries
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:427-453 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
427:     for (int i = 0; i < 40; i++){
428:         if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
429:         usleep(500);
430:     }
431:     u64 rows = 0;
432:     for (;;){
433:         u8 h[5];
434:         ssize_t r = recv(g_pg_cfd, h, 5, MSG_DONTWAIT);
435:         if (r != 5) break;
436:         u32 len = ((u32)h[1] << 24) | ...;
437:         if (len < 4) break;
438:         if (h[0] == 'D') rows++;
...
442:         while (body){
443:             ssize_t r2 = recv(g_pg_cfd, b, ..., MSG_DONTWAIT);
444:             if (r2 <= 0){ body = 0; break; }
445:             body -= (u32)r2;
446:         }
447:         if (h[0] == 'Z') break;
448:         if (h[0] == 'E') break;               /* clean SQL error: count 0 */
449:     }
450:     if (rows_out) *rows_out = rows;
451:     return 0;
452: }
```

## Why this is a bug
Three distinct protocol-accounting defects in the row-counting drain:
1. **`r != 5` conflates "no data yet" with "done"**: a would-block (EAGAIN) or
   partial (1-4 bytes) read breaks the loop and pg_query returns the rows seen
   so far while the response is still in flight. The 40-pump warmup (~20 ms
   plus pump time) is the only synchronization — under the gauntlet's own load
   (fsync-bound real disks, kill cadence) a 128-row SELECT easily takes longer.
2. **Partial header bytes are discarded**: a 1-4 byte read consumes those bytes
   from the socket and throws them away; the *next* pg_query then parses
   mid-frame bytes as a header tag/length — permanent desync. The driver
   already knows this class is real: `pg_read_frame` (line 460-499) exists
   precisely to carry partial header/body state, but pg_query doesn't use it.
3. **Stale frames are misattributed**: leftover 'D' rows of an earlier
   incomplete query are counted by the next query's `rows`, and a leftover 'Z'
   terminates the next query early with 0 rows — `c_pg_rows` becomes a mixture
   of different queries, silently.
Also, `h[0] == 'E'` (line 448) swallows server errors as "count 0" — the gate
can't distinguish an erroring SQL surface from an empty result (no error
counter exists).

## Reproduction / trigger
Run the final round with `SECS=60` on slow storage: instrument pg_query to log
`(r != 5)` errno — EAGAIN occurs; subsequent rounds show rows counts that
exceed the actual per-query row counts (stale 'D' frames), or 0 rows for a
query that returned rows (stale 'Z' consumed first).

## Suggested fix
Route pg_query through `pg_read_frame` (it already carries g_fr_hdr/g_fr_body
across calls), counting 'D' until 'Z' or 'E', and count errors in a
`c_pg_err` counter. Treat 'E' as a distinguishable outcome (return -1 or a
separate counter), not as "count 0".

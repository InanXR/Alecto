# BUG-47: parallel.c — non-aggregate shards buffer their entire output in RAM; the "streaming" contract degrades to full-result materialization
**Area:** query | **File:** src/query/parallel.c:674-686 (shard_buf_push), 860-872, 1240-1246 | **Severity:** low

**STATUS: DEFERRED — DESIGN — v2.1.2 release wave: the spooling-handshake redesign of the parallel drain (bounded shard buffers + incremental drain instead of whole-shard completion) is real architecture work on the coordinator; the serial path's bounded 1024-row batch contract is the reference; owner: the v0.x performance hardening pass.**

## Code
```c
674: static int shard_buf_push(Shard* sh, u64 k, u64 v){
675:     if (sh->on >= sh->ocap){
676:         u64 nc = sh->ocap ? sh->ocap * 2 : 2048;
677:         AExecRow* nr = (AExecRow*)realloc(sh->rows, (size_t)nc * sizeof(AExecRow));
...
682:     sh->rows[sh->on].key = k;
...
```
Drain order (coordinator):
```c
1240:             for (u32 s = 0; s < n_shards && !rc; s++){
1241:                 par_wait_shard(&shards[s]);      /* shard s must be DONE */
1242:                 if (shards[s].rc){ rc = shards[s].rc; break; }
1243:                 carry_append(&c, &shards[s]);
1244:             }
```

## Why this is a bug
The serial executor streams results in bounded 1024-row `AExecOut` batches (exec.h:17-26 — "batches stream to sink"); peak memory is O(batch). The parallel path, for non-aggregate shapes, has every worker append *every* produced row to an unbounded per-shard `rows` buffer (`shard_buf_push` has no cap — contrast the documented caps on joins/sorts/aggs in both files). Because the coordinator only drains shard `s` after `par_wait_shard` — and shards are visited strictly in order — all *later* shards run to completion first, so by the time shard 0 drains, the entire result set of the query is simultaneously resident in the shard buffers. A full scan of a 100M-row table materializes ~1.6 GB (16 B/row) in worker-allocated buffers before the sink sees row one, versus the serial path's 16 KB working set — an O(N) memory commitment reachable by one ordinary query, violating the module's own framing (parallel.c:53: "Row emission replicates the serial batch contract").

## Reproduction / trigger
Large table (>50M rows), workers ≥ 2, plain `SELECT *`-shaped full-scan plan, slow sink — RSS grows to result-set size.

## Suggested fix
Bound `sh->on` (e.g. `A_EXEC_SORT_MAX` like P_SCAN_TEMP) and switch the drain to a spooling handshake: workers block (or spill) when their buffer is full and the coordinator drains shard s's buffer incrementally as it fills, rather than gating delivery on whole-shard completion.

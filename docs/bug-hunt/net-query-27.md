# BUG-27: sync.c capture log is a hard 65536-batch FIFO-less buffer with no eviction/trim API — sync silently stops delivering new deltas
**Area:** net | **File:** src/net/sync.c:240-241, 242-249 | **Severity:** medium

## Code
```c
238: static int capture(void* ctx, u64 view_id, u64 apply_index, const AZSet* d){
239:     SyncLog* l = (SyncLog*)ctx;
240:     if (l->n >= A_SYNC_LOG_MAX_BATCHES)
241:         return A_ERR_TOOBIG;                    /* host trims with the daemon */
242:     if (l->n >= l->cap){
243:         u32 nc = l->cap ? l->cap * 2 : 64;
244:         if (nc > A_SYNC_LOG_MAX_BATCHES) nc = A_SYNC_LOG_MAX_BATCHES;
```

## Why this is a bug
The append-only log fills at 65,536 batches and then *rejects every subsequent batch forever* (line 240-241). The comment says "host trims with the daemon" — but the only teardown entry point is `a_sync_hook_log_free` (which, per BUG-25, additionally corrupts the subscription), and there is **no trim/compaction API at all** in the internal contract (sync.c:103-110): nothing advances a "start" cursor, drops delivered prefix batches, or wraps the ring. The retained prefix is never released either — `l->b[0..n)` holds every Z-set copy (full key/val/weight arrays) for the process lifetime.

Net effect on a long-running node: after 65,536 committed batches (any table, since capture logs *every* view delta process-wide), (a) memory pins at the full log (~65k × batch size), and (b) every new delta is dropped from the sync log — reconnecting clients replaying from any cursor silently miss all data committed after the fill, and live `a_sync_advance` readers stop receiving batches with no error surfaced to subscribers (the error only propagates into the cdc apply path).

## Reproduction / trigger
Run the gauntlet/daemon long enough to commit 65,536 view-delta batches; then `a_sync_advance` from an old cursor never delivers the 65,537th.

## Suggested fix
Add a trim entry point (drop batches with `version <= min(all-cursor)`; the cdc hook consumers' `last_hlc` values are already tracked in `ARealtimeSub.last_hlc` / `ASyncCursor`) and turn the full-log rejection into a documented loud failure rather than a silent drop.

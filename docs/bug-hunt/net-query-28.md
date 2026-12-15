# BUG-28: sync.c `a_sync_hook_hook_add` creates the capture log before checking the hook-limit — failed call leaves a side effect
**Area:** net | **File:** src/net/sync.c:294-302 | **Severity:** low

## Code
```c
294: int a_sync_hook_hook_add(ACdc* cdc, ASyncHookFn fn, void* ctx){
295:     if (!cdc || !fn) return A_ERR_IO;
296:     if (!capture_ensure(cdc)) return A_ERR_BUSY;
297:     if (g_nhooks >= A_SYNC_MAX_HOOKS) return A_ERR_TOOBIG;
298:     g_hooks[g_nhooks].fn = fn;
299:     g_hooks[g_nhooks].ctx = ctx;
300:     g_nhooks++;
301:     return A_OK;
302: }
```

## Why this is a bug
Order of operations: `capture_ensure(cdc)` (line 296) allocates a `SyncLog`, subscribes `capture` into the cdc's one subscriber slot, and registers it in the global `g_logs` table — *before* the hook-table limit is checked (line 297). A caller whose 9th hook add fails with `A_ERR_TOOBIG` has nevertheless permanently converted the cdc into a managed/logged cdc (capture now snapshots every future batch into a 65k-entry log that, per BUG-27, can never be trimmed). For a cdc the caller only wanted to *try* attaching a hook to, the failed call changes the cdc's lifecycle and memory behavior with no way to undo except the (buggy) `log_free`. The correct order is to check the cheap local limit first.

## Reproduction / trigger
Call `a_sync_hook_hook_add` 9 times (A_SYNC_MAX_HOOKS = 8) on a fresh cdc; the 9th returns TOOBIG, but `a_sync_hook_log_head(cdc)` now returns non-zero and the cdc is in `g_logs`.

## Suggested fix
```c
if (g_nhooks >= A_SYNC_MAX_HOOKS) return A_ERR_TOOBIG;
if (!capture_ensure(cdc)) return A_ERR_BUSY;
```

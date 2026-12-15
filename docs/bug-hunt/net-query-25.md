# BUG-25: sync.c `a_sync_hook_log_free` frees the SyncLog but leaves the CDC capture callback subscribed — use-after-free on the next apply
**Area:** net | **File:** src/net/sync.c:319-331 (vs. 275, 238-241) | **Severity:** high

## Code
```c
268: static SyncLog* capture_ensure(ACdc* cdc){
...
275:     if (a_cdc_subscribe(cdc, capture, l) != A_OK){   /* ONE subscriber slot */
...
278:     g_logs[g_nlogs++] = l;
```
```c
319: void a_sync_hook_log_free(ACdc* cdc){
320:     for (u32 i = 0; i < g_nlogs; i++){
321:         if (g_logs[i]->cdc == cdc){
322:             for (u32 j = 0; j < g_logs[i]->n; j++)
323:                 a_zset_free(&g_logs[i]->b[j].z);
324:             free(g_logs[i]->b);
325:             free(g_logs[i]);
326:             g_logs[i] = g_logs[g_nlogs - 1];
327:             g_nlogs--;
328:             return;
329:         }
330:     }
331: }
```

## Why this is a bug
`a_cdc_subscribe` installs `capture` with the `SyncLog*` as its ctx into the ACdc's single subscriber slot (the frozen cdc.h contract: "One subscription slot (last a_cdc_subscribe wins)" — there is no unsubscribe API). `a_sync_hook_log_free` — the daemon/test teardown hook declared at sync.c:109 — frees the `SyncLog` and drops it from `g_logs`, but the cdc still holds `(capture, dangling_l)`. The next `a_cdc_apply_batch` on that cdc invokes `capture(dangling_l, …)`:

- `l->n >= A_SYNC_LOG_MAX_BATCHES` — read of freed memory;
- possibly `l->b[l->n]` writes, `realloc` on `l->b`, and hook dispatch with `&e->z` pointing into freed batches — a full use-after-free chain fed by normal write traffic.

The only safe ways to call this function today are (a) never apply again, or (b) re-subscribe something else first — neither is documented.

## Reproduction / trigger
```c
a_sync_hook_hook_add(cdc, ws_cdc_hook, s);          /* creates the capture log */
... apply batches ...
a_sync_hook_log_free(cdc);                          /* frees SyncLog */
a_cdc_apply_batch(cdc, g, idx, ops, n);              /* capture(dangling) — UAF */
```
Valgrind/ASan report the read at `capture`'s `l->n` check immediately.

## Suggested fix
Reseat the subscription before freeing: either add `a_cdc_subscribe(cdc, NULL, NULL)`-style clearing to the cdc contract, or install a no-op capture (`a_cdc_subscribe(cdc, noop, NULL)`) in `a_sync_hook_log_free`; alternatively keep the SyncLog allocated but reset (`l->n = 0`) and document that the log may not be truly freed while the cdc lives.

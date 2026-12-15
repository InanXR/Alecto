# BUG-21: WebSocket — no output cap or backpressure on conn out-buffers (offline conns with live subs grow without bound; u32 wrap in conn_reserve)
**Area:** net | **File:** src/net/ws_realtime.c:590-599 (conn_reserve), 1501-1515 (flush skip), 703, 739-743 | **Severity:** medium

## Code
```c
590: static int conn_reserve(ARealtimeConn* c, u32 need){
591:     if (c->olen + need <= c->ocap) return 1;
592:     u32 nc = c->ocap ? c->ocap : 1024;
593:     while (nc < c->olen + need) nc *= 2;
```
```c
1501: static void conn_flush(ARealtimeServer* s, ARealtimeConn* c){
1502:     (void)s;
1503:     if (c->fd < 0) return;               /* offline test conn */
```
```c
887: static int sub_emit(ARealtimeSub* sub, const AZSet* d, u64 version){
...
896:     int rc = conn_text(sub->conn, &b);       /* every delta batch, no cap */
```

## Why this is a bug
Every fan-out path — `sub_emit` (CDC delta batches for each subscriber), `ws_publish` broadcasts, presence snapshots — appends framed bytes via `conn_text`/`conn_reserve` with no ceiling. Two concrete failures:

1. **Offline conns** (`a_realtime_conn_test_conn`, fd = −1): `conn_flush` returns immediately for fd < 0, so a live subscription attached to an offline connection (created by the exported test hook, ws_realtime.c:756-758) accumulates every delta batch forever — the documented C-API surface with no reclamation. `sub->conn` stays live until unsubscribe, so `olen` grows unbounded (multi-MB per hour on a busy table).
2. **u32 wrap**: `while (nc < c->olen + need) nc *= 2;` — `c->olen + need` is u32; near the 4 GiB boundary the sum wraps, the loop exits with `nc` smaller than the backlog, `realloc` shrinks the allocation, and `memcpy(c->out + c->olen, fp, fl)` (line 613) writes far past the buffer. Reachable by the unbounded paths above on a long-running server.

For *online* slow clients the situation is bounded only by the same absence of a cap: a subscriber that never reads accumulates the full delta stream in RAM.

## Reproduction / trigger
Daemon + `a_realtime_conn_test_conn` + subscribe to a chatty table; watch `olen` grow linearly in `a_realtime_conn_conn_out` drains that never come.

## Suggested fix
Add an `A_WS_OUT_MAX` cap to `conn_reserve` (drop/dead-mark the conn when exceeded), and either flush or explicitly detach subscriptions when a conn goes offline.

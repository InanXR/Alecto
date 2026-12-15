# BUG-04: pgwire — no output backpressure inside one Execute: unbounded out-buffer growth (and u32 wrap in sess_out)
**Area:** net | **File:** src/net/pgwire.c:599-615 (sess_out), 915-989 (run_sink), 2860-2916 (pump) | **Severity:** high

## Code
```c
599: static int sess_out(APgwireSession* s, const void* b, u32 n){
600:     if (s->dead) return A_ERR_CLOSED;
601:     if (n > A_PG_OUT_MAX) return A_ERR_TOOBIG;
602:     if (s->out_n + n > s->out_cap){
603:         u32 nc = s->out_cap ? s->out_cap : 4096;
604:         while (nc < s->out_n + n) nc *= 2;
...
612:     if (s->out_n >= A_PG_OUT_FLUSH)
613:         return sess_flush(s);
```
```c
945:         if (r->limit != A_U64_MAX && r->emitted >= r->limit){
...
964:         char kbuf[24], vbuf[24];
...
984:         int rc = sess_out(s, scratch, n);
985:         if (rc != A_OK) return rc;
986:         r->emitted++;
```
```c
2900:                 if (s->out_n >= A_PG_OUT_FLUSH){   /* pump checks only BETWEEN messages */
2904:                 if (s->out_n >= A_PG_OUT_MAX){ done = 1; break; }
```

## Why this is a bug
The documented cap is "output backlog … pump stops reading past 8 MB unflushed" (pgwire.c:71), but `A_PG_OUT_MAX` is only enforced **between messages** in `a_pgwire_session_pump`. Inside a single message — an Execute with `max_rows = 0` (unlimited) on a large table, or an unlimited Execute against a `pg_catalog` view (`pg_catalog_emit`, lines 1160-1194) — `run_sink` streams every result row into `sess_out` with no cap. If the peer stops reading, `sess_flush` writes nothing, and `s->out_n` grows to the entire result size: hundreds of MB / GB for big tables — an unbounded memory commitment a single small query can force.

Additionally, `while (nc < s->out_n + n) nc *= 2;` (line 604) is u32 arithmetic: once `out_n + n` approaches 2^32, `nc` wraps to 0, the loop exits with a too-small capacity, `realloc` shrinks the buffer, and `memcpy(s->out + s->out_n, b, n)` writes ~4 GiB past it.

## Reproduction / trigger
1. Bind a portal over a table with ≥ 10^8 rows.
2. `Execute(portal, max_rows=0)`.
3. Stop reading the socket (zero-window).

Memory climbs without bound until OOM; in the extreme, `nc *= 2` wraps and the realloc/memcpy corrupts the heap.

## Suggested fix
Check `s->out_n` against `A_PG_OUT_MAX` inside `run_sink` (and `pg_catalog_emit`), stopping the drain and marking the portal suspended when the cap is hit; and make `sess_out`'s growth loop use `(u64)s->out_n + n` with a hard reject.

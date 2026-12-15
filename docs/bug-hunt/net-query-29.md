# BUG-29: arrow_flight `sess_flush` writes the entire backlog in one all-or-nothing `tcp_write` — responses bigger than the socket buffer kill the session
**Area:** net | **File:** src/net/arrow_flight.c:992-1005 (semantics: src/storage/env.c:372-376) | **Severity:** high

## Code
```c
 992: static int sess_flush(AArrowServer* s, AArrowSession* q){
 993:     while (q->out_n){
 994:         struct pollfd pf = { q->fd, POLLOUT, 0 };
 995:         int pr = poll(&pf, 1, 0);
...
1000:         if (s->env->tcp_write(s->env, q->fd, q->out, q->out_n) != A_OK)
1001:             return A_ERR_IO;
1002:         q->out_n = 0;
1003:     }
1004:     return A_OK;
1005: }
```
env hook (src/storage/env.c:372-376):
```c
372: static int env_tcp_write(AEnv* e, int fd, const void* buf, size_t n){
373:     (void)e;
374:     ssize_t r = send(fd, buf, n, MSG_NOSIGNAL);
375:     return r == (ssize_t)n ? A_OK : A_ERR_IO;
376: }
```

## Why this is a bug
`env_tcp_write` is all-or-nothing by contract (pgwire.c:556-560 documents exactly this: "a partial write would silently lose the tail, so never offer more than the kernel can take"). The pgwire server respects it by chunking with `pg_snd_free` (SO_SNDBUF − SIOCOUTQ); arrow_flight's `sess_flush` hands the **whole** backlog — up to `A_ARR_STREAM_MAX` (8 MiB) of staged schema + batches + EOS — to a single `send()` on a nonblocking fd. When the socket buffer can't take it all, `send` returns a short count (or -1/EAGAIN), `env_tcp_write` returns `A_ERR_IO`, and `arr_sweep`'s caller marks the session dead (`sess_flush(...) != A_OK → q->dead = 1`, line 1056) mid-response. Any result stream larger than the kernel send buffer (~a few hundred KB to a couple MB even on loopback) is truncated and the connection dropped.

## Reproduction / trigger
Query a table with enough rows that `sess_run_query` stages >2 MB of IPC batches (e.g. 100k rows × 16B+schema), with the client draining slower than staging; `send` short-writes, the session dies, and the client sees a partial stream then FIN.

## Suggested fix
Chunk like pgwire: cap each write at `SO_SNDBUF - SIOCOUTQ - margin` (loop `while (q->out_n)` over bounded chunks), or use plain `send()` with memmove on partial counts as http.c's `sess_send_all` does.

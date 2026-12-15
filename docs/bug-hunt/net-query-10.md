# BUG-10: pgwire `sess_flush` — after a failed write it re-tests stale `poll` revents, swallowing real errors
**Area:** net | **File:** src/net/pgwire.c:573-597 | **Severity:** low

## Code
```c
573: static int sess_flush(APgwireSession* s){
574:     while (s->out_n > 0){
575:         struct pollfd pfd = { s->fd, POLLOUT, 0 };
576:         int pr = poll(&pfd, 1, 0);
...
585:         if (s->env->tcp_write(s->env, s->fd, s->out, chunk) != A_OK){
586:             /* EAGAIN raced past POLLOUT on a nonblocking fd: keep the
587:              * backlog and retry on the next pump; a real socket error
588:              * surfaces as POLLERR / read EOF and is handled there. */
589:             if (pfd.revents & (POLLERR | POLLHUP)) return A_ERR_IO;
590:             return A_OK;
591:         }
```

## Why this is a bug
`pfd.revents` was sampled by the `poll()` at the top of the *current* iteration — before the `tcp_write` attempt. The comment's reasoning ("a real socket error surfaces as POLLERR") is wrong for errors that occur between the poll and the write, and worse: `POLLERR`/`POLLHUP` are *level*-triggered conditions that may not yet be set in a revents snapshot taken before the failing write. A connection reset (ECONNRESET, EPIPE from `send` with MSG_NOSIGNAL) is reported by `tcp_write` as `A_ERR_IO`, but the stale `revents` has no `POLLERR|POLLHUP` bits, so the function returns `A_OK`, keeps the backlog, and the session stays "alive" writing to a dead socket until the read side notices — meanwhile `errno` is discarded and the write error is unobservable.

## Reproduction / trigger
Have the peer RST the connection in the window between the level-triggered poll (POLLOUT set, no POLLERR yet) and the write; the write fails with ECONNRESET and `sess_flush` returns A_OK.

## Suggested fix
Treat any `tcp_write` failure as terminal unless the env reports transient (or check `errno == EAGAIN` explicitly):
```c
if (s->env->tcp_write(...) != A_OK)
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? A_OK : A_ERR_IO;
```

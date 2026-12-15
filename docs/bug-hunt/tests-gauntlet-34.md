# BUG-34: env_tcp_write treats a partial send as a hard error and env_tcp_accept doesn't retry EINTR — protocol sessions die on backpressure and signals
**Area:** tests/gauntlet/contracts | **File:** src/storage/env.c:361-380 | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
```c
361: static int env_tcp_accept(AEnv* e, int lfd){
362:     (void)e;
363:     int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
364:     return fd < 0 ? A_ERR_IO : fd;
365: }
366: static int env_tcp_read(AEnv* e, int fd, void* buf, size_t n){
367:     (void)e;
368:     ssize_t r = recv(fd, buf, n, 0);
369:     if (r < 0) return A_ERR_IO;
370:     return (int)r;    /* 0 = EOF */
371: }
372: static int env_tcp_write(AEnv* e, int fd, const void* buf, size_t n){
373:     (void)e;
374:     ssize_t r = send(fd, buf, n, MSG_NOSIGNAL);
375:     return r == (ssize_t)n ? A_OK : A_ERR_IO;
376: }
```

## Why this is a bug
1. **env_tcp_write: one send, no loop.** A blocking TCP socket can and does
   accept short sends when the send buffer fills (peer reading slowly — the
   gauntlet's pgwire client only pumps/drains between rounds; a COPY TO STDOUT
   with hundreds of rows is exactly this shape). `r < n` here returns A_ERR_IO;
   the pgwire/http session layers interpret an env write error as a dead
   connection and tear down the session, losing a mid-response client that was
   merely slow. The remaining `n - r` bytes are never sent, so the client sees
   a truncated protocol stream even if the session survives.
2. **env_tcp_accept: no EINTR retry.** accept4 interrupted by a signal
   (the kill-cadence's process-group signals, or any profiler/timer signal)
   returns -1/EINTR → A_ERR_IO. Callers like the gauntlet's `pg_connect`
   (sh:379-380) treat accept failure as "no server" and silently skip
   connecting for the round; alectod-style servers would drop a perfectly
   valid incoming connection. This is the classic accept-loop bug.
3. **env_tcp_read: no EINTR distinction either** — recv interrupted before
   data returns A_ERR_IO (line 369) instead of a retryable indication; a
   session pumped during a signal window dies. (0/n>0 semantics are fine.)
These hooks are shared by BOTH env kinds (sim + real, line 336-337/745-746),
so every in-tree protocol test inherits the fragility, and under the gauntlet
the failure mode is silent counters (BUG-16/17) rather than loud errors.

## Reproduction / trigger
(a) Partial send: throttle the ws/pgwire client (read every 200 ms) while the
server writes a 100 KiB COPY response: `env_tcp_write` returns A_ERR_IO
mid-response (strace shows a successful short sendmsg followed by the session
being torn down).
(b) EINTR: attach strace or send a SIGWINCH-like signal to the driver during
`pg_connect`'s accept; accept4 returns EINTR, the gauntlet round skips pgwire.

## Suggested fix
`env_tcp_write`: loop `while (n){ r = send(...); if (r > 0){p+=r;n-=r;continue;} if
(r < 0 && errno == EINTR) continue; return A_ERR_IO; }`.
`env_tcp_accept`/`env_tcp_read`: retry on EINTR (`if (fd < 0 && errno ==
EINTR) fd = accept4(...)` / return a distinct would-block code for EAGAIN if
the callers are ever made nonblocking).

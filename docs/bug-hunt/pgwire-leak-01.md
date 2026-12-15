# BUG-R6: pgwire server has no exported cleanup — epoll fd + listener fd + session array leak on embedder exit
**STATUS: DEFERRED — src/net/pgwire.c is active WIP (the engine-leftovers agent); the a_pgwire_serve_stop/serve_free API addition rides their merge (or the release wave) to avoid a mid-flight conflict in the file. The gap is real: the HTTP server has a free, pgwire does not.**
**Area:** net/pgwire | **File:** src/net/pgwire.c:3025-3119, include/pgwire.h | **Severity:** low (fd leak)

## Why this is a bug
`a_pgwire_serve` opens: a TCP listener fd, an epoll fd, and allocates a session array. There is no exported `a_pgwire_serve_free` or `a_pgwire_serve_stop` in include/pgwire.h. The HTTP server has `a_http_server_free` (http.h:41, http.c:1144). The pgwire server does not.

The cleanup at pgwire.c:3119 (`close(ep)`) is inside the serve loop (likely the exit path of a forked process). An embedder who calls `a_pgwire_serve` in a thread and later shuts down has no API to close the listener, epoll, or sessions — they leak file descriptors and heap memory until process exit.

This is an API surface gap, not a crash bug. But it violates the project's own resource-management discipline (the http server has proper cleanup; pgwire doesn't).

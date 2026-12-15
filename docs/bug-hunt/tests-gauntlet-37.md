# BUG-37: a_env_sim_new leaves the send/now hooks unregistered — any engine call to e->send on a harness-wired-later sim env is a NULL deref, and the real env's registration is the only complete one
**Area:** tests/gauntlet/contracts | **File:** src/storage/env.c:327-340 vs 734-768 | **Severity:** low

**STATUS: CLOSED — NOT A BUG — v2.1.2 release wave: the NULL send hook is the load-bearing "not yet wired" marker (the sim harness wires its own MPkt delivery); a loud-refuse stub was landed and REVERTED with proof — test_sim_dbsp 9/10 deterministic with the stub, 14/14 with NULL at the battery cap.**

## Code
sim constructor:
```c
327: AEnv* a_env_sim_new(u64 seed, u64 stream){
328:     AEnv* e = (AEnv*)calloc(1,sizeof(AEnv));
329:     if (!e) return NULL;
330:     e->is_sim=1;
331:     e->rng = a_rng_seed(seed, stream);
332:     e->file_open=sim_file_open; e->file_close=sim_file_close; e->file_grow=sim_file_grow;
333:     e->file_read=sim_file_read; e->file_write=sim_file_write; e->file_flush=sim_file_flush;
334:     e->mem_alloc=sim_mem_alloc; e->mem_free=sim_mem_free;
335:     e->log_line=sim_log;
336:     e->tcp_listen=env_tcp_listen; e->tcp_accept=env_tcp_accept;
337:     e->tcp_read=env_tcp_read; e->tcp_write=env_tcp_write; e->tcp_close=env_tcp_close;
338:     e->udp_fd=-1;
339:     return e;
340: }
```
real constructor (for contrast):
```c
740:     e->file_open=real_file_open; ... e->file_flush=real_file_flush; e->dir_flush=real_dir_flush;
...
744:     e->send=real_send;
745:     e->tcp_listen=env_tcp_listen; ...
751:     if (!getenv("ALECTO_NO_IOURING")){
752:         e->io_submit = env_io_submit;
753:         e->io_complete = env_io_complete;
754:         g_ring_users++;
755:     }
```

## Why this is a bug
The two env constructors register *different* hook subsets, and nothing in
env.h documents which hooks a consumer may call unconditionally:
- `e->send` is registered by the real env but left NULL by the sim env. The
  cluster/transport stack and the ws_realtime UDP fanout
  (`a_realtime_attach` + fanout datagrams, exercised in the gauntlet on a real
  env and in test_realtime_sync only because the harness assigns
  `g_cenv[i]->send` itself) call through the node's env. Any sim-env node that
  reaches an `e->send` path without harness wiring (e.g. attaching a realtime
  server to a sim-env node, or the transport's gossip/keepalive path on a
  freshly-built hand-rolled cluster where the harness forgot `envs[i]->send`)
  dereferences NULL — a crash whose root cause is an env-constructor contract,
  not the caller's logic. test_sim_tx's p2 and every hand-rolled harness must
  know to assign `->send` (mc_send at test_sim_tx.c:597) — knowledge duplicated
  per-harness, with no assertion anywhere.
- Conversely the sim registers no `dir_flush` and no io hooks — the WAL guards
  those (`if (!w->env->io_submit ...)`, wal.c:125/236), but `dir_flush` is
  guarded only inside real_file_open, so the asymmetry is at least locally
  safe. The remaining hazard is exactly the `send` hook.
- `now_us` is likewise never initialized by either constructor (the sim caller
  must tick it; the real env offers `a_env_time_real`) — fine as documented
  practice, but `send` is the one hook whose absence crashes instead of
  misbehaving.

## Reproduction / trigger
`ASim* s`-less hand-rolled cluster: create 3 sim envs, open nodes, and attach
a realtime server (or route any transport send) without setting
`envs[i]->send`; the first fanout/heartbeat send dereferences NULL+0x... and
segfaults inside `a_transport_send`'s env indirection.

## Suggested fix
Register a sim default `e->send` that either drops-and-counts (a "black-hole
network" safe default) or asserts loudly:
`static int sim_send_drop(AEnv* e, u32 dst, const void* b, u32 n){ (void)e;(void)dst;(void)b;
if (n) e->io.pkt_drop_cnt++; return A_ERR_IO; }` — and add an env.h comment
listing which hooks are optional (io_submit/io_complete/dir_flush) vs required
(file_*, mem_*, log_line, tcp_*, send).

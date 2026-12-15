# BUG-27: a_timers_add silently drops the timer on OOM — the raft tick chain then dies permanently
**Area:** util/consensus | **File:** src/util/twheel.c:41-47 + src/consensus/raft.c:111-113,979 | **Severity:** medium

## Code
twheel.c:
```c
41: void a_timers_add(ATimers* t, u64 when, void* self, ATimerFn fn){
42:     if (t->n == t->cap){
43:         size_t nc = t->cap*2;
44:         Ev* nh = (Ev*)realloc(t->h, nc*sizeof(Ev));
45:         if (!nh) return;                 /* <-- silent drop */
...
48:     t->h[t->n] = (Ev){ when, ++t->seq, self, fn };
```
raft.c (the only re-arm path):
```c
111: static void schedule_timer(ARaft* r){
112:     a_timers_add(r->timers, r->env->now_us + r->cfg.heartbeat_us, r, raft_timer_cb);
113: }
...
979:     schedule_timer(r);     /* raft_timer_cb tail */
```

## Why this is a bug
raft's entire timer model is a self-re-arming chain: each raft_timer_cb call
ends with schedule_timer (raft.c:979). If the heap realloc inside
a_timers_add fails once, the new timer is silently dropped, no error is
returned (a_timers_add is void), and nothing re-arms it afterwards — that
group's raft never ticks again: no elections (election_deadline never
checked), no heartbeats, no B15 lone-leader commit driver. The node becomes a
silent zombie member while its transport still acks. The same silent drop
affects a_node_tick's shared timer heap (cluster.c:1576). Also note
a_timers_new (twheel.c:7-12) doesn't check its own calloc, so an OOM there is a
NULL-deref at t->cap instead.

## Reproduction / trigger
Force the realloc in a_timers_add to fail once under a memory cap during
a tick storm; that raft stops scheduling forever (no signal, node looks
up but never campaigns or heartbeats).

## Suggested fix
Return an int from a_timers_add; have schedule_timer poison/fail-stop the raft
on failure (the B12 discipline), and check a_timers_new's calloc.

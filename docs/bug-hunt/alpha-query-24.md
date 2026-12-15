# BUG-24: PDeque's u32 tail/head counters never reset — wraparound after 2^32 pushes breaks pop/steal and hangs the coordinator mid-phase
**Area:** query | **File:** src/query/parallel.c:692-721 (deque), 578-582 (lifetimes) | **Severity:** medium-low (liveness; same class as transport-01)

## Code
```c
557: typedef struct PDeque {
558:     pthread_mutex_t mu;
559:     Shard** items;
560:     u32 cap, head, tail;
561: } PDeque;
...
692: static int dq_push(PDeque* q, Shard* s){
693:     pthread_mutex_lock(&q->mu);
694:     if (q->tail - q->head >= q->cap){ pthread_mutex_unlock(&q->mu); return A_ERR_TOOBIG; }
695:     q->items[q->tail % q->cap] = s;
696:     q->tail++;
...
701: static Shard* dq_pop(PDeque* q){
...
704:     if (q->tail > q->head){
705:         q->tail--;
706:         s = q->items[q->tail % q->cap];
...
712: static Shard* dq_steal(PDeque* q){
...
715:     if (q->tail > q->head){
716:         s = q->items[q->head % q->cap];
717:         q->head++;
```
The deques live for the POOL's lifetime (allocated once in
a_parallel_init, parallel.c:1414-1415; never drained between phases
except by consumption) and tail increments once per pushed shard —
across all phases the pool ever serves.

## Why this is a bug
`tail` and `head` are u32 monotonically increasing counters, and the
emptiness checks are signed-style comparisons (`tail > head`,
`tail - head >= cap`) that are only valid before the first wrap. At
2^32 cumulative pushes on one worker's deque:
- `q->tail - q->head` underflows to a huge u32 → every subsequent
  `dq_push` fails A_ERR_TOOBIG → `par_exec_locked` silently degrades
  every future query to serial (fallback at 1354-1366) — permanent
  performance collapse with no diagnostic;
- if the wrap lands mid-phase (tail wraps while shards are queued),
  `tail > head` goes false → `dq_pop`/`dq_steal` return NULL forever →
  no worker can claim the remaining shards → the coordinator's
  `par_wait_shard` (parallel.c:954-957) spins forever — **a hard hang
  of the query and the pool's exec mutex**.

This is the identical defect shape to transport-01 ("Transport u32
sequence wraparound breaks cumulative-ACK protocol" — filed for
src/tx/transport.c) in a different subsystem; the deque was never
audited for it.

## Reproduction / trigger
2^32 pushes per deque ≈ 2^31 parallel queries at ~2 shards/worker
(the default 4-worker × depth-16 pool). At a sustained 1M parallel
scans/sec that is ~36 days of uptime; at 100K/sec, a year. A synthetic
driver that calls a_parallel_exec in a loop on a small table reaches it
deterministically.

## Suggested fix
Drain-normalize between phases (in `par_exec_locked`'s cleanup, after
the exited-wait, when all deques are provably empty):
```c
for (u32 i = 0; i < p->n_workers; i++)
    pthread_mutex_lock(&p->dq[i].mu),
    p->dq[i].head = p->dq[i].tail = 0,     /* both zero: empty either
                                             * side of the wrap */
    pthread_mutex_unlock(&p->dq[i].mu);
```
or make the counters u64 (the struct has room; cap/head/tail semantics
unchanged since the modulo already isolates the index).

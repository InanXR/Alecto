# BUG-57: trigger veto leaks the round's queued trig_writes into the next commit
**Area:** compute/sql | **File:** src/query/sql.c (trg_hook, the round queue) | **Severity:** high (vetoed writes commit later — on a raft db they REPLICATE) | **Found:** alpha wave-3 propagation, while building the raft veto gate (the broker item's test)

## Code (pre-fix)
```c
static int trg_hook(void* vctx, const AWalOp* ops, u32 n_ops,
                    AWalOp* extra, u32 cap, u32* n_extra){
    ATrgEng* g = (ATrgEng*)vctx;
    *n_extra = 0;
    /* NO g->qn reset */
    ...
    for (;;){
        for (u32 i = scan_from; i < nwork; i++){
            ...
            if (verdict != 0) return A_ERR_BUSY;   /* g->q still holds
                                                     * this round's
                                                     * queued writes */
        }
```

## Why this is a bug
The round queue (`g->q`, filled by the trig_write import) is
PER-INVOCATION state, but trg_hook never cleared it at entry. Every
early return — the VETO (`A_ERR_BUSY`), a wasm trap (the propagated
rc), the depth cap (`A_ERR_TOOBIG`) — left the round's already-queued
trig_writes in `g->q`. The NEXT commit on the same db entered the
hook, saw `g->qn != 0` at the fixpoint check, and appended the
VETOED round's writes to THAT commit's extras: a write the trigger
produced for a batch that NEVER COMMITTED lands as durable state
inside an unrelated later transaction.

On the standalone path the law "A nonzero return VETOES: nothing
staged" was violated one commit late. On the raft path (the wave-3
leader submit expansion, cluster.c's leader_expand_put) the leak is
worse: the leaked write rides the next client's raft entry and
REPLICATES to every follower.

## Why the landed gate missed it
test_triggers' standalone veto section (t_fire) retries the SAME key
after dropping the veto trigger. copyz's re-fire on the retry queues
the same aux key, so the stale entry and the fresh one coalesce
(last-write-wins on one key) to the same value — the leak is masked
by the test's own shape. The value equality is why the bug survived:
no assertion reads the aux row between the veto and the retry.

## Reproduction (the raft gate's exact pin)
Register copyz (writes aux k = v+1) AND a veto fn on the same table.
Submit PUT k=82 → copyz queues aux|82=8201, the veto refuses the
submit (nothing proposed). Drop the veto, submit PUT k=83 → the
retry's entry carries [row83, aux|83=8302] — and, pre-fix, ALSO
aux|82=8201: a replicated row for the vetoed k82. The pin asserts
aux|82 stays absent on leader AND follower (test_triggers' raft
section, the engine-57 lines).

## The fix (landed with the wave-3 propagation wave, one line)
```c
    *n_extra = 0;
    g->qn = 0;   /* the round queue is per-invocation state */
```
Clearing at entry makes every hook invocation self-contained. The same
clearing absorbs the adjacent hazard class: a stray a_wasm_call on a
trigger-carrying module (outside any commit) used to queue writes
that the next commit would silently absorb.

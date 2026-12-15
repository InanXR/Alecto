# BUG-25: a_hmap_put failure in a_simw4_dbsp_observe silently drops a committed batch from the model feed
**Area:** sim/sim_dbsp | **File:** src/sim/sim_dbsp.c:561-574 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
561:     if (a_hmap_put(w->seen, key, fp) != A_OK) return;
562:     W4Grp* g = &w->grp[group];
563:     if (g->n == g->cap){
564:         u32 nc = g->cap ? g->cap * 2 : 256;
565:         W4Op* np = (W4Op*)realloc(g->pend, (size_t)nc * sizeof(W4Op));
566:         if (!np) return;
...
574:     g->n++;
```

## Why this is a bug
Two silent-drop paths guard the *ingress of ground truth*: a failed `a_hmap_put` (seen map full/OOM) returns before enqueueing, and a failed `realloc` at 565-566 also returns — but the observation was already deduped as unseen (the put at 561 succeeded in the realloc case), so the batch is permanently lost from `w->grp[]`: it will never be fed (the next apply of the same index short-circuits at 555-559 as "seen"). The source model then diverges from the durable database by exactly that batch, and the divergence surfaces later as a *misattributed* `db != shadow` phantom-class event (db_shadow_cmp counts `st.phantom++` and, on a clean fault window, fails the run as engine corruption when the cause was the harness's own dropped observation).

The right behavior for a bounded-verification harness is to latch loudly on ingress failure — dropping ground truth silently is how false engine-bug reports (and worse, missed ones when the window is fault-active) happen.

## Reproduction / trigger
OOM at the 2 GB cap during a high-commit window (the F5/F6 documented pressure), or a full `seen` map on pathological index reuse.

## Suggested fix
Latch on both failures (`snprintf(w->fail_msg, ...); w->fail_latched = 1;`) instead of returning silently — the same discipline the feed side already applies (feed_pending latches via step).

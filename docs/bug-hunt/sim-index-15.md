# BUG-15: watch "dropped" resolution is unsound when the commit quorum is entirely down at settle time — the shadow then disagrees with the cluster and the next settle reports a false corruption
**Area:** sim/sim_vals | **File:** src/sim/sim_vals.c:744-837 (resolver), 2228-2262 (caught-up definition) | **Severity:** medium

**STATUS: DEFERRED — DESIGN — v2.1.2 release wave: the watch-resolution redesign (down-node fencing, submit-frontier tracking) is design work on the watcher contract; owner: the v0.x hardening pass.**

## Code
```c
752:         for (u32 r = 0; r < nread && !decided && !phantom; r++){
753:             VObs o;
754:             sv_observe(w, readers[r], f->key, need_var, &o);
...
765:             if (f->op == 0){
766:                 landed = (f->klass == 1)
...
774:             } else if (landed){
775:                 dropped = 0;
776:             } else {
777:                 dropped = (f->pre_present)
...
782:                     : (o.db_rc == A_ERR_NOTFOUND);
783:             }
784:             if (landed){ ... decided = 1; }
792:             else if (dropped){ ... decided = 1; }
```
Readers are "caught up" only to the *current* maximum applied watermark:
```c
2244:         for (u32 g = 0; g < A_MAX_GROUPS && ok; g++){
2245:             u64 c = a_node_group_commit(nodes[id], g);
2246:             if (c < maxc[g]) ok = 0;
2247:             else if (a_node_group_applied(nodes[id], g) < c) ok = 0;
```

## Why this is a bug
The ground-truth law (file header lines 98-110) says a watch resolves "at the next settle with a caught-up read": state == pre ⇒ absorbed as never-landed. But "caught-up" is relative to the maximum watermark over *up* nodes at that instant. If the quorum that committed the flight is entirely down at the settle (chaos kills are one-at-a-time but a partition+kill window can take out the leader and its ackers), `maxc` drops to the lagging survivors' watermark; those survivors legitimately read the pre-state; the resolver classifies the flight **dropped** and the shadow flips to pre/absent. When the killed quorum members restart and replay, the key holds the submitted value — the next settle's stage-3 assertion (line 2381 `sv_obs_matches`) fails against a shadow that is now wrong, and the harness reports A_ERR_CORRUPT for a system that behaved correctly (the write DID commit on a quorum; the harness just guessed "dropped" too early).

The reverse direction is safe (`landed` requires reading the exact unique submitted bytes), so the hole is one-sided: false corruption failures of the gate, or — if the run ends first — a final-gate failure attributed to the engine.

## Reproduction / trigger
Long soak with `kill_interval` high and partitions active: kill the leader plus a majority of a key's replication group while a var-class flight is in flight to them; let the settle run while they are down; watch it resolve "dropped"; restart them and observe the next settle's mismatch (`w->kv` absent vs `o.var_rc == A_OK`).

## Suggested fix
Resolve `dropped` only with evidence the commit *cannot* have landed: e.g. defer dropped-resolution until the flight's original coordinator group's commit watermark is observed ≥ the flight's submit frontier on a live node, or only resolve watches at settles where every *recently-down* node has rejoined/applied (the harness already tracks node identity changes in sv_poll — reuse that to fence resolutions).

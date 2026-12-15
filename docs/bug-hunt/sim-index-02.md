# BUG-02: poss values are time-unscoped — folded write values excuse stale reads that linearize entirely after a newer acknowledged write
**Area:** sim/checker | **File:** src/sim/check.c:362,365 (excusal) + 682,664,677 (pollution) | **Severity:** high

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**
**Status: FIXED (v2.1.2 wave 6A)** — folded ACKED writes never feed poss again. Each folded write that can still be the FINAL write of the folded prefix (real-time sufficiency: no folded write starts after its end, and no folded resolved read starting after its end observes anything else — modulo maybe-explainability) is retained as a SYNTHETIC RECORD with its REAL interval, and the DFS enforces the real-time order per read in every later window. Non-final folded writes are dropped outright: no post-fold read can legally reach them (the successor forces them under). poss stays reserved for MAYBE writes, whose unbounded linearization makes the unscoped excusal sound. The permanent selftest vector `checker_teeth` (sim-index-02) proves the stale-read chain this entry describes now reports.

## Code
Read placement in the DFS:
```c
362:             int poss_val = ko->o[i].found && poss_has(d->chk, d->key, ko->o[i].ret);
363:             int poss_del = !ko->o[i].found && poss_absent_has(d->chk, d->key);
364:             if (expect_found != ko->o[i].found && !poss_val && !poss_del) continue;
365:             if (expect_found && ko->o[i].ret != ko->o[val].wval && !poss_val) continue;
```
Every folded acked PUT compresses its value into the global per-key set with no time bound:
```c
682:             if (r->op==CHK_PUT) poss_add(c, k, r->val);  /* folded acked write */
```
(and evicted maybe-writes: lines 663-664, 677).

## Why this is a bug
`poss` records "value v of key k was written at *some* past time", but the excusal at 362/365 applies it to reads with **any** interval — including reads that start strictly after a *newer* acknowledged write's ack. Linearizability's real-time constraint makes such a read a hard violation (the new write's linearization point precedes the read's invocation, so the old value is unreachable), but `poss_has(k, old_v)` lets the DFS place the read anyway.

Concrete chain: tick T folds key k with last acked write v1 → `poss_add(k, v1)` + baseline synth(v1). Tick T+1: PUT v2 acks. Read R with interval entirely after v2's ack returns **v1** (a real stale-read bug). At the next fold the DFS holds the baseline (v2), and R's check at 365 sees `ret(v1) != wval(v2)` — but `poss_val` is true (v1 was folded at tick T) → R is placed → **no violation is counted**. The file's own comment (635-637) restricts the intent to "a GET whose interval began before a newer write's ack" — the implementation lost the interval condition.

Because `a_check_tick` folds every 64 ticks for the whole run, every key with ≥2 writes accumulates old values in `poss`, so the mid-run folds and the final pass are both blind to this entire stale-read class.

## Reproduction / trigger
Any history: `PUT k=v1 (acked, folded at tick T)`, then `PUT k=v2 (acked)`, then `GET k` → v1 with invocation after v2's response. Checker accepts. Compare with the same history compressed into a single fold window (no prior fold): correctly flagged.

## Suggested fix
Store a validity horizon with each poss entry — the END time of the next write that overwrote it (the folded write's successor ack time, or `start` of the retained baseline): excusal at 362/365 must additionally require `ko->o[i].start < poss_horizon(k, ret)` (read overlaps the window where the old value was latest). Minimal version: when a key is folded, record `poss_until[k] = last->start` for the folded values and refuse the excusal for reads whose `start >= poss_until[k]`.

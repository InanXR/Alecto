# BUG-07: poss / poss_absent are keyed by hash only — colliding (key,val) pairs cross-excuse each other
**Area:** sim/checker | **File:** src/sim/check.c:16-19, 27-29, 35, 38 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
16: static u64 poss_hash(u64 k, u64 v){
17:     return (k*0x9E3779B97F4A7C15ull) ^ v ^ (k>>32);
18: }
...
28:     a_hmap_put(c->poss, poss_hash(k, v), 1);
...
35:     a_hmap_put(c->poss_absent, k ^ 0xC0FFEE11C0FFEE11ull, 1);
```

## Why this is a bug
The `(key,val)` pair is compressed to a single u64 *before* it enters the hmap, and the hmap is keyed by that u64 alone. Two different pairs `(k1,v1) ≠ (k2,v2)` with `poss_hash(k1,v1) == poss_hash(k2,v2)` (or a plain key collision inside the hmap's own open addressing — `a_hmap_get` compares stored keys, which here are the hashes themselves) make `poss_has(k2,v2)` return true although v2 of k2 was never written. A stale/phantom read of `(k2,v2)` is then excused at check.c:365 — a false negative in the bounded-verification excusal. The `poss_absent` XOR constant is cosmetic (it is a separate map), not a domain separator.

Birthday math over a long soak (millions of folded values) puts collisions in play; determinism makes them reproducible but nothing counts them.

## Reproduction / trigger
Feed `poss_add` pairs until a collision occurs (search offline: with the 2^64 hash, a 60M-entry soak has ~1e-4 collision probability — small but nonzero; the hmap's internal probing on equal-hash keys is the likelier collision source once the map is dense).

## Suggested fix
Store the full pair as a composite key (`k ^ (v * PHI)` mixes no better) — or store `k` in the hmap value slot and verify `v` on lookup; simplest: key the map on `k` and keep a small vector of values per key.

# BUG-24: push_landed counts every replica's apply of the mobile push — the counter is inflated by the cluster fan-out
**Area:** sim/sim_dbsp | **File:** src/sim/sim_dbsp.c:548-550 (count site) vs 553-560 (dedup site) | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
546:     /* source-band filter: only the workload's table feeds the views */
547:     if (k < w->band || (k - w->band) >= W4_KEYS) return;
548:     u64 rk = k - w->band;
549:     if (rk == W4_MOBILE_KEY && op == AWAL_PUT && v == w->push_expect &&
550:         w->push_expect)
551:         w->st.push_landed++;
552:     u64 key = ((u64)group << 56) | index;
553:     u64 fp = ((u64)op << 62) ^ k ^ (v * 0x9E3779B97F4A7C15ull >> 3);
554:     u64 prev = 0;
555:     if (a_hmap_get(w->seen, key, &prev) == A_OK){
556:         /* another node applied the same entry: benign replay. ... */
...
559:         return;
560:     }
```

## Why this is a bug
`push_landed` is meant to prove the mobile push landed ("push=%llu/%llu" — pushes issued vs pushes observed landing). The increment at 549-551 runs *before* the `seen` dedup, so every replica that applies the push entry bumps the counter: on the default 5-node cluster one landed push reports as up to 5. The report therefore can't be used to reason about push durability (the "did the push land" question the counter exists to answer), and any harness gate written against `push_landed == pushes` would be wrong by design — as would ratio math (e.g. "mobile push reliability 3/5" when 3 of 3 landed).

## Reproduction / trigger
One mobile push on a healthy cluster: report shows `push=1/5` (or however many nodes apply before the count gate), not `1/1`.

## Suggested fix
Move the increment after the dedup return (i.e. count once per (group,index) like `st.fed`), or count in `feed_batch` where the entry is deduped by `fed_frontier`.

# BUG-10: three of six chaos fault types can never hit the spare node — partitions, skews and bitflips are hard-wired to id < n_nodes
**Area:** sim/fault-injection | **File:** src/sim/sim.c:358-364 (partition), 369-385 (bitflip), 402-406 (skew) | **Severity:** medium-low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
358:     } else if (r < 50 && c->part_interval){
359:         /* asymmetric partition: random directed edges */
360:         u32 maxn = c->n_nodes;
361:         for (u32 a=0;a<maxn;a++)
362:             for (u32 b=0;b<maxn;b++)
...
369:     } else if (r < 62 && c->flip_interval){
...
375:         u32 maxn = c->n_nodes;
376:         u32 victim = a_rng_below32(&s->frng, maxn);
...
402:     } else if (r < 84 && c->skew_interval){
...
404:         u32 victim = a_rng_below32(&s->frng, c->n_nodes);
405:         s->skew_us[victim] = (i64)(a_rng_next(&s->frng) % 4000) - 2000;
```
while node kills *do* include the spare (line 348: `u32 maxn = c->n_nodes + (s->spare_up?1:0);`) and the spare is a full member after `a_node_change_member_group` (member_added).

## Why this is a bug
The spare node (id `n_nodes`) joins via joint consensus and then votes, leads, and serves — but the partition matrix only ever sets `part[a][b]` for `a,b < n_nodes`, and the flip/skew victims are drawn `< n_nodes`. After membership the spare is a *partition-immune, rot-immune, skew-immune* replica in every fault schedule: exactly the asymmetric fault surface the checker's histories assume the chaos engine exercises. It is also the node clients are routed to (`client_fire` line 218 targets `n_nodes + spare_up`), so a whole class of "write lands on the never-failing member" histories is unreachable.

Additionally the spare is opened at sim start (sim.c:500, `node_open_at(s, cfg->n_nodes)`) with `cc.n_nodes = cfg->n_nodes` while its `self_id == n_nodes` — an identity one past the configured member range — so its fault-coverage gap starts even before joint consensus makes it a real member.

## Reproduction / trigger
Run any battery with membership churn enabled (`member_interval`); observe `s->part[N][x]` stays 0 for the entire run and `skew_us[N]` never moves, while kills/restarts do land on node N.

## Suggested fix
Use the live-member count everywhere: `u32 maxn = c->n_nodes + (s->member_added ? 1 : 0);` for partition/flip/skew draws (or include `spare_up` like the kill path does, gated on actual membership for partitions).

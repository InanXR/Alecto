# BUG-23: tenant_round builds the plan from the leader's catalog but executes against node 0's replica
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:848-885 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
848:         int lead = leader_of(0);
849:         if (lead < 0) continue;
...
879:         APlan* plan = NULL;
880:         if (a_plan_build(g_cat[lead], st, &claims, &plan) != A_OK){
881:             a_sql_free(st);
882:             continue;
883:         }
884:         TenRun run = { t, 0, 0, (shape == 3) };
885:         (void)a_exec_run(a_node_db(g_node[0]), plan, 0, ten_sink, &run);
```

## Why this is a bug
The RLS tenancy phase mixes two nodes' views in one query: the PLAN (table
descriptor + RLS policy bytes, copied into the plan at build time) comes from
the **current group-0 leader's** catalog, while the executed rows come from
**node 0's replica** (`a_node_db(g_node[0])`, hardcoded). The phase's own
comment says reads "work on any replica" — but then the plan's catalog inputs
should also come from that replica (`g_cat[0]`). Two divergences result:
1. If the leader's catalog is ahead of node 0's applied prefix (leadership just
   moved, RLS policy just re-put), the plan enforces a policy node 0 has not yet
   applied, or references a table descriptor node 0 cannot see — the exec reads
   stale/unfiltered data. The RLS "leak" counter then measures replica skew,
   which the driver's own setup comment (line 1687-1690) explicitly says the
   gate must not do ("the gate must measure the engine, not setup lag").
2. The failure is silent in the other direction too: `a_exec_run`'s rc is
   `(void)`-discarded, so a plan/data mismatch that errors out is invisible
   (no c_tenant_q increment, no failure — see BUG-16).

## Reproduction / trigger
Start a round, depose the group-0 leader right after a `catalog_put_meta`
re-put of the RLS policy (the setup does re-put every ~128 passes under churn):
the new leader's catalog has the policy; node 0 may lag it by entries.
Tenant queries planned on the leader run against node 0's pre-policy data
until it catches up — exactly the window the readiness gates tried to close.

## Suggested fix
Use one node for both halves: `if (a_plan_build(g_cat[0], ...) != A_OK)`
with `a_exec_run(a_node_db(g_node[0]), ...)` (node 0 is where the wire servers
run anyway), or plan on the leader and execute on `a_node_db(g_node[lead])`.
Also capture `a_exec_run`'s rc and count failures.

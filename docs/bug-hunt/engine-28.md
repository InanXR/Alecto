# BUG-28: push_election_deadline divides by the configured election_us — zero config crashes the node
**STATUS: FIXED — v2.1.2 backlog sweep batch 4 (fail-stop via the poison callback at the first deadline draw; pre-fix the harness died SIGFPE rc=136).**
**Area:** consensus | **File:** src/consensus/raft.c:114-123 | **Severity:** low

## Code
```c
114: static void push_election_deadline(ARaft* r){
115:     u64 base = r->cfg.election_us;
117:     r->election_deadline = r->env->now_us + base + a_rng_next(r->rng) % (3*base);
```

## Why this is a bug
`a_rng_next(...) % (3*base)` divides by zero when cfg.election_us == 0 — an
integer division fault (SIGFPE) that kills the process. a_raft_init copies
cfg verbatim (raft.c:991) with no validation of election_us/heartbeat_us, and
AClusterCfg comes from the embedder (AClusterCfg fields are plain u64s). The
same function also runs from a_raft_start and every h_append_req/h_vote_req,
so a misconfigured or zero-initialized cluster struct crashes at first tick
rather than failing loudly with a config error.

## Reproduction / trigger
ARaftCfg{ .election_us = 0, .heartbeat_us = x } → a_raft_init + a_raft_start
→ SIGFPE in push_election_deadline.

## Suggested fix
Validate in a_raft_init (`if (!cfg->election_us || !cfg->heartbeat_us) return
A_ERR_CORRUPT;` or clamp to sane minimums).

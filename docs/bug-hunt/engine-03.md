# BUG-3: h_vote_rep indexes votes[src/32] with an unbounded wire src — OOB write into the ARaft struct
**Area:** consensus | **File:** src/consensus/raft.c:556 (decl: include/raft.h votes[A_MAX_NODES/32+1]) | **Severity:** high

## Code
```c
555:     if (m->term != r->current_term || r->state != RAFT_CANDIDATE) return;
556:     if (m->granted) r->votes[src/32] |= 1u << (src%32);
```
Declaration (include/raft.h):
```c
    u32 votes[A_MAX_NODES/32+1];      /* A_MAX_NODES == 16 → votes[1] */
```

## Why this is a bug
`A_MAX_NODES/32+1` is `0+1 = 1`, so `votes` is a single u32 sized for member ids
0..31. `src` is the frame's src_id taken verbatim from the wire
(route_msg → a_raft_handle passes the transport's src with no range check,
cluster.c:1038-1057). Any src >= 32 (e.g., the sim's client-id range 32..63, a
spoofed loopback peer, or a corrupted frame) writes `r->votes[1]`, which lands
past the array onto the adjacent `ARaftEnt* log` field — an OR of
`1u << (src%32)` into the low 32 bits of the log pointer. Subsequent
log_at()/log_push() dereference a corrupted pointer. start_election's own vote
(self_id < 16, raft.c:427) stays in votes[0]; only the src-indexed path is
unbounded.

## Reproduction / trigger
While a node is RAFT_CANDIDATE, feed it a PM_VOTE_REP frame with granted=1 and
src_id=32 (or 40, ...). votes[1] |= bit → log pointer corrupted → crash or heap
corruption at the next log access.

## Suggested fix
Bound-check src at ingress (`if (src >= A_MAX_NODES) return;` in a_raft_handle or
route_msg), and/or size votes as `[(A_MAX_NODES+31)/32]` with an explicit guard
in h_vote_rep.

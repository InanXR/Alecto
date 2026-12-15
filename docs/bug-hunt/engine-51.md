# BUG-51: a_node_client_submit/_v leak their pending slot when the raft propose fails — the 1024-slot table fills and the node silently drops all future clients
**Area:** consensus | **File:** src/consensus/cluster.c:1101-1123 (submit), 1150-1168 (submit_v) — contrast 983 (network path) | **Severity:** medium

## Code
Local submit path (no cleanup on failure):
```c
1101:     Pending* p = pending_slot(n);
1102:     if (!p) return A_ERR_BUSY;
1103:     p->used = 1;
1104:     p->client_id = client_id;
...
1112:     if (op==CL_OP_GET || op==CL_OP_SCAN){
1113:         AWalOp noop = { .op = AWAL_NOOP, .k = 0, .v = 0 };
1114:         p->index = a_raft_last_index(&g->raft) + 1;
1115:         p->term = g->raft.current_term;
1116:         return a_raft_propose(&g->raft, &noop, 1);      /* rc lost, p stays used */
1117:     }
...
1123:     return a_raft_propose(&g->raft, &o, 1);             /* same for PUT/DEL */
```
The network ingress path gets it right (cluster.c:983):
```c
983:     if (prc!=A_OK){ memset(p, 0, sizeof *p); return; }
```
and a_node_client_submit_v repeats the leak (lines 1156-1168: `p->used = 1; ... return a_raft_propose_v(...);`).

## Why this is a bug
a_raft_propose can fail after the leader check passed: persist_entries failure
returns A_ERR_IO (raft.c:865-885, propose_entry), and propose also returns
A_ERR_BUSY when deposed between the caller's is_leader gate and the propose
(any code path that steps the node down in between, e.g. the poison machinery).
On such a failure the Pending slot is left used=1 forever: its index will never
apply, no callback fires, and nothing ever clears it (only io_snapshot_install
mass-clears a group's pendings, cluster.c:612-615, whose comment documents the
exact death spiral: "Leaked slots filled the 1024-entry table and the node
silently dropped every future client request"). Repeated failed submits (e.g. a
persist-broken leader under client load — the B12 fault schedule) leak one
slot each until pending_slot returns NULL, at which point EVERY client request
(GET/SCAN/PUT/DEL, local and network) is silently dropped with no reply and
no error.

## Reproduction / trigger
Node whose WAL persist is made to fail (harness fault injection) while clients
poll via a_node_client_submit: each failed propose burns one pending slot;
after 1024 failures the node stops serving anything (busy-loop of
`if (!p) return;` in handle_client_req / `A_ERR_BUSY` locally) until restart.

## Suggested fix
Capture the propose rc and `memset(p, 0, sizeof *p)` before returning the
error, mirroring line 983.

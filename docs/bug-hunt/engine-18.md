# BUG-18: raft-mode branch descriptor writes bypass raft entirely — local-only a_db_apply against the module's replication contract
**STATUS: DEFERRED — design decision: routing branch descriptor rows through raft crosses the storage->consensus layer boundary (needs an ARaftIO-style hook or an orchestrator ruling to de-scope the header's replication claim — a frozen-contract edit). The one-line truth-fix to branch.c:61's claim is the contract change the release law freezes.**
**Area:** storage | **File:** src/storage/branch.c:272-276 (callers 368-374, 412-421, 471-476) | **Severity:** medium

## Code
```c
272: static int b_commit(ADb* db, u32 n, const AWalOp* ops){
273:     int rc = a_db_commit(db, n, ops, NULL);
274:     if (rc == A_ERR_IO) rc = a_db_apply(db, 0, n, ops);
275:     return rc;
276: }
```
In raft mode (db->wal == NULL, a_db_open with cfg.raft_mode=1 — the only mode a
node's db uses, cluster.c:1463-1465), every b_commit resolves to
`a_db_apply(db, 0, n, ops)` — a purely LOCAL MVCC apply with no raft proposal.

## Why this is a bug
The module header (branch.c:71-87) states descriptor rows are "committed ...
exactly like user data ... MVCC-versioned, crash-safe and replicated in raft
mode", and the merge notes claim durability for mainline writes. But in raft
mode the write is never proposed to any group: it mutates only the local node's
db. Two divergence consequences: (a) a_branch_create/put/del on node A leave
nodes B/C without the descriptor rows — a_branch_lookup/recovery on another
node (or after failover) sees a different branch registry; (b) the rows are not
in the raft log, so a node rebuilt from the log (cluster.c's db-rebuild path)
loses every branch descriptor while the creating node still has them — split
registry state, permanently, with no signal.

## Reproduction / trigger
Open a 3-node cluster, a_branch_init_mainline + a_branch_create on node 0, then
a_branch_lookup on node 1: NOTFOUND (registry is process-local on 0), and after
node 0 is wiped/resynced from the log the descriptors are gone everywhere.

## Suggested fix
Route descriptor rows through a_node_client_submit (like catalog.c does) in raft
mode, or document/remove the replication claim; keep a_db_apply only for
process-local Wave-1 semantics and gate it on an explicit "non-replicated" flag.

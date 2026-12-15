# BUG-31: a_graph_edge_del has no raft-mode path — deletes commit through the standalone WAL while puts replicate through raft
**Area:** sim/index | **File:** src/index/graph.c:33-51 (put), 53-62 (del) | **Severity:** medium

**STATUS: CLOSED — BY DESIGN — raft-mode graph deletes refuse loud since v1.0 (db.c:557: A_ERR_IO "use a_db_apply") — a silent replica-fork is impossible; the residual is an API feature gap, not a bug.**

## Code
```c
33: int a_graph_edge_put(ADb* db, u64 src, u32 label, u64 dst, u64 edge_val,
34:                      u64 commit_tx_hint){
...
48:     if (commit_tx_hint == 0)
49:         return a_db_commit(db, 2, ops, NULL);      /* standalone */
50:     return a_db_apply(db, commit_tx_hint, 2, ops);  /* raft-mode  */
51: }
53: int a_graph_edge_del(ADb* db, u64 src, u32 label, u64 dst){
...
61:     return a_db_commit(db, 2, ops, NULL);           /* always standalone */
62: }
```

## Why this is a bug
`a_graph_edge_put` carries an explicit dual-durability contract: raft-mode dbs (an `a_node_db`) must take the `a_db_apply` path so the edge rides the raft log like every other cluster write. `a_graph_edge_del` takes no hint and unconditionally calls `a_db_commit` — on a raft-mode db this either (a) fails outright (the node db's writes are supposed to flow through raft; a local commit on the cluster db is exactly the "raft-mode ... bypass" class the engine agent documented for branch descriptors, engine-18), or (b) if it succeeds, the deletion is durable only on the local node: **the fwd and rev rows vanish locally while every replica still holds them**. Since graph.c's own doc makes both halves of the dual adjacency the unit of correctness ("every edge ... writes TWO rows so both traversal directions ... range scans"), a del that replicates nowhere silently forks the graph across replicas — in-edges enumerate on followers but not on the deleter (or vice versa), and k-hop walks return different neighborhoods per replica with no corruption counter moving.

The asymmetry also means there is no way for a cluster caller to delete an edge correctly through this API at all — `commit_tx_hint` exists only on put.

## Reproduction / trigger
```c
ADb* db = a_node_db(node);           /* raft_mode = 1 */
a_graph_edge_put(db, 1, 0, 2, 42, commit_tx);   /* replicates */
a_graph_edge_del(db, 1, 0, 2);                 /* local-only */
```
then read the edge on any peer: still present; on the deleter: gone.

## Suggested fix
Mirror the put contract: `int a_graph_edge_del(ADb*, u64 src, u32 label, u64 dst, u64 commit_tx_hint)` with the same 0 ⇒ standalone / nonzero ⇒ `a_db_apply(db, hint, 2, ops)` split, and route the cluster callers through the raft path.

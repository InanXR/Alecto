# BUG-16: apply_committed ignores the apply return code, and apply_ent's 32-op + session-row path fails without poisoning — silently dropped committed entries
**Area:** consensus | **File:** src/consensus/raft.c:190 (caller) + src/consensus/cluster.c:780-832 (apply_ent) | **Severity:** high

## Code
raft.c apply loop — the rc of io.apply is discarded:
```c
190:         r->io.apply(r->io.ctx, e);
...
204:         r->last_applied = e->index;
```
cluster.c apply_ent — the only non-poisoning failure:
```c
811:         AWalOp xops[A_MAX_OPS];
812:         u32 xn = e->n_ops;
813:         memcpy(xops, e->ops, xn * sizeof(AWalOp));
814:         if (session_key){
815:             if (xn >= A_MAX_OPS) return A_ERR_TOOBIG;   /* <-- no n->poisoned = 1 */
816:             ...
822:         if (a_db_apply(n->db, group_tag(gi, e->index), xn, xops)!=A_OK){
...
828:             n->poisoned = 1;
829:             n->corruptions++;
830:             return A_ERR_IO;
831:         }
```

## Why this is a bug
Two defects compose: (1) an entry with n_ops == A_MAX_OPS (32) whose first op
carries a client id (session row required) fails apply_ent's capacity check at
line 815 and returns A_ERR_TOOBIG WITHOUT setting n->poisoned — every other
apply failure in this function fail-stops; this one doesn't. (2) apply_committed
ignores the returned code entirely and advances last_applied (raft.c:204), so
the committed entry is marked applied on every replica while its ops never land
in any db — silent, cluster-wide data loss of that transaction with no signal.
The 32-op shape is reachable through the public a_raft_propose(ops, 32) API
(a_max ops is A_MAX_OPS=32), and the session-row append is what pushes xn past
the array.

## Reproduction / trigger
As leader: a_raft_propose(&raft, ops32, 32) where ops[0].client != 0; wait for
commit. apply_ent returns TOOBIG on all nodes; raft advances last_applied; the
writes vanish.

## Suggested fix
Check the apply rc in apply_committed (fail-stop on any nonzero like the other
B12 paths), and in apply_ent make the xops array A_MAX_OPS+1 or return the
error via the poison path.

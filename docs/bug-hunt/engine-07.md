# BUG-7: send_append_or_snapshot can pack a batch larger than A_MAX_PAYLOAD — follower resync livelocks
**STATUS: FIXED — v2.1.2 backlog sweep batch 4 (size-aware pack loop; raw-raft 4x32-op resync regression in test_cluster_vals).**
**Area:** consensus | **File:** src/consensus/raft.c:371-389 (with src/consensus/cluster.c:620-633) | **Severity:** medium

## Code
```c
371:     for (u64 i=ni; i<=a_raft_last_index(r) && n<4; i++){
...
376:         m.ents[n].term = e->term; m.ents[n].index = e->index;
377:         m.ents[n].type = e->type; m.ents[n].n_ops = e->n_ops;
378:         for (u8 o=0;o<e->n_ops;o++) m.ents[n].ops[o] = e->ops[o];
...
389:     m.n_ents = n;
390:     send_to(r, to, &m);
```
Caller (cluster.c io_send):
```c
627:     u32 len = a_rmsg_encode(buf + A_HDR, A_MAX_PAYLOAD, m);
628:     if (!len) return A_ERR_TOOBIG;
```

## Why this is a bug
The batch is packed by count only (up to 4 entries), never by encoded size.
Per proto.c's layout each entry costs 16 + 2 + n_ops*29 + 8 + 4 bytes plus the
40-byte payload header. With A_MAX_OPS=32-op entries (a_raft_propose accepts
n_ops up to A_MAX_OPS), 4 entries cost 40 + 4*958 = 3872 > A_MAX_PAYLOAD (3800),
so a_rmsg_encode fails and io_send returns A_ERR_TOOBIG — the AppendReq is
never transmitted. Because the leader re-runs the identical deterministic batch
on every heartbeat/tick (leader_replicate_all), the same over-sized batch is
re-built and re-fails forever: the follower behind that batch can never catch
up, and the cluster's commit frontier stalls whenever it depends on that
follower. The failure is silent (io_send's rc is ignored by send_to/raft).

## Reproduction / trigger
A workload that appends ≥4 raft entries of 32 ops each (via a_raft_propose's
public multi-op API) while a follower needs the resync.

## Suggested fix
Track the running encoded size in the pack loop (e.g., `if (n &&
40 + est(0..n) + est(e) > A_MAX_PAYLOAD) break;`), or lower the entry count to
3 for worst-case ops.

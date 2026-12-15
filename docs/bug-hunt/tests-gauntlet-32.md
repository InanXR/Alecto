# BUG-32: Session-row key derivation degenerates for n_groups==1 (w wraps to 0) — session rows land on raw client ids in user key space; group-0 rows are outside the reserved band for any n_groups
**Area:** tests/gauntlet/contracts | **File:** src/consensus/cluster.c:744-758 + 16-26 vs include/txn.h:62-72, tests/test_cluster_vals.c:231-232 | **Severity:** high

**STATUS: DEFERRED — DESIGN — v2.1.2 release wave: the session-key band redesign (n_groups==1 wraps the stride so session rows alias client keyspace) is a wire-visible layout change — frozen for the release; owner: the v0.x API hardening pass (same owner as BUG-R3).**

## Code
```c
/* include/txn.h:62-72 documents the reserved tops: catalog 0x7D, branch
 * 0x7E, status 0x7F, last-group session rows 0xC0+. cluster.c:22: */
 22:  * group session rows 0xC0+) keep their raw routing by construction. */
...
744:     int is_zombie = 0;
745:     u64 session_key = 0;
746:     if (e->ops[0].client){
747:         u64 w = A_U64_MAX / n->cfg.n_groups + 1;
748:         session_key = (u64)gi * w + (w >> 1) + e->ops[0].client;
...
750:         if (!getenv("NOZOMBIE")){
751:             u64 last = 0;
752:             if (a_db_get(n->db, session_key, &last, 0)==A_OK && e->ops[0].req <= last){
...
755:                 is_zombie = 1;
756:             }
757:         }
758:     }
...
797:             if (session_key){
798:                 srow.op = AWAL_PUT;
799:                 srow.k = session_key;
800:                 srow.v = e->ops[0].req;
```
Single-group in-tree user:
```c
tests/test_cluster_vals.c:231:        cc.n_nodes = TN;
232:        cc.n_groups = 1;
tests/test_cluster_vals.c:297:    CHECK(a_node_client_submit_v(ln, 900, 7001, CL_OP_PUT_V, k, ...
```

## Why this is a bug
1. **n_groups == 1 wraps w to zero**: `A_U64_MAX / 1 + 1 == 0` (u64 overflow).
   Then `session_key = 0*w + (0>>1) + client == client` — the "reserved
   session band" collapses onto the raw client id. Any entry carrying
   client/req (the network client path `pop.client = m->client_id` at
   cluster.c:970/1028, and local PUT_V submits `o.client = client_id` at
   1163-1165) writes its watermark row at USER KEY `client` and the zombie
   check reads a user row as the "highest applied req". test_cluster_vals runs
   exactly this configuration (n_groups=1) with PUT_V clients 900/901 — their
   session rows land at keys 900/901. With the sim kernel's client ids
   (32..47) on any 1-group deployment, session rows would land at keys
   32..47, *inside* the sim's own 0..199 key space: a client's data write to
   key 40 is interpreted as another client's session watermark (`req <= last`
   with a huge data value ⇒ every later op of that client silently dropped as
   a "zombie"; a small value ⇒ dedup disabled).
2. **Even for n_groups ≥ 2 the "reserved band" claim is false for group 0**:
   w = 2^63, so group-0 session rows are `0x4000000000000000 + client` — top
   nibble 0x4, which is NOT among the reserved tops (0x7D/0x7E/0x7F/0xA/0xC0)
   and is ordinary user key space; only the LAST group's rows land at 0xC0+.
   A user table band folded to 0x4000000000000000 (plan.c's a_sql_band masks
   to the top 24 bits — any of 2^24 bands can land there) or plain user keys
   in the 0x4 range collide with session rows exactly as above.
Not covered by engine-36 (that finding is the 0xA intent-fold vs group_range)
or engine-16 (apply rc); this is the session band's own arithmetic.

## Reproduction / trigger
n_groups=1 cluster (test_cluster_vals config): submit two PUT_V ops from
client 900 with reqs 7001, 7002, then a plain user PUT to key 900 with value
v ≥ 7003, then a third PUT_V from client 900 with req 7003 — the zombie
check reads key 900 (user data) as `last`, drops the op as a duplicate and
skips the user write. In-tree tests don't read key 900 as data, so the
corruption is silent today.

## Suggested fix
Compute the session band without the wrap and reserve it explicitly:
`u64 w = (A_U64_MAX / n_groups) + 1; if (n_groups == 1) w = A_U64_MAX;` is
still wrong — instead use a dedicated per-group band that no shard function
can produce from user keys, e.g. key = ((0xC0ull + gi) << 56) ^ client, and
make a_cluster_shard_of fold that band to group gi (the same 0xA-style fold),
so the zombie row is addressable per group without overlapping user space.
Update the comment at cluster.c:22 accordingly.

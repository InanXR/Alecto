# BUG-2: apply_config_entry fills nc.b.ids without a bound — wire-controlled cfg_old_n overflows the stack
**Area:** consensus | **File:** src/consensus/raft.c:129-149 (with src/consensus/proto.c:159) | **Severity:** critical

## Code
```c
129: static void apply_config_entry(ARaft* r, const ARaftEnt* e){
130:     if (e->cfg_old_n > 0){
...
135:         for (u32 i=0;i<e->cfg_old_n && i<A_MAX_NODES;i++) nc.a.ids[nc.a.n++] = e->cfg[i];
136:         for (u32 i=e->cfg_old_n;i<e->cfg_n;i++) nc.b.ids[nc.b.n++] = e->cfg[i];
137:         r->cfgs = nc;
138:     } else {
...
142:         for (u32 i=0;i<e->cfg_n && i<A_MAX_NODES;i++) nc.a.ids[nc.a.n++] = e->cfg[i];
```
And the decode side that admits the fields (proto.c):
```c
159:                     m->ents[i].cfg_n=GET32(); m->ents[i].cfg_old_n=GET32();
160:                     if (m->ents[i].cfg_n > 2*A_MAX_NODES) return A_ERR_CORRUPT;
```

## Why this is a bug
`ARaftMember.ids` is `u32 ids[A_MAX_NODES]` (16). The phase-1 a-set fill is
guarded by `i<A_MAX_NODES`, but the b-set fill `for (i=e->cfg_old_n; i<e->cfg_n;
i++) nc.b.ids[nc.b.n++]` has no bound against `A_MAX_NODES`. cfg_old_n is a raw
u32 taken from the wire (and persisted/replayed via ent_decode, cluster.c:157,
also unbounded): with cfg_old_n < cfg_n - 16 the loop writes up to
`cfg_n - cfg_old_n <= 32` entries into the 16-entry `nc.b.ids`, overflowing the
stack-local `ARaftCfgSet nc` (64+ bytes past) in `apply_config_entry`. It then
persists via io_persist_meta (`m.cfg_b_n = cfg->b.n` up to 32 > 16).

## Reproduction / trigger
A PM_APPEND_REQ entry with cfg_n=32, cfg_old_n=1, cfg_old_n>0 passes
a_rmsg_decode (only cfg_n is checked) and is stored by h_append_req
(`local.cfg_old_n = me->cfg_old_n`). When that entry commits and
apply_committed → apply_config_entry runs on any node, the b-set loop writes 31
entries into ids[16] → stack smash. A WAL/env bitflip on a stored config
record reaches the same code from a_raft_load_entry → apply_config_entry.

## Suggested fix
```c
if (e->cfg_old_n > A_MAX_NODES || e->cfg_n > e->cfg_old_n + A_MAX_NODES ||
    e->cfg_n > 2*A_MAX_NODES) { /* corrupt: refuse loudly */ }
```
before the fill, plus mirror checks in a_rmsg_decode/ent_decode.

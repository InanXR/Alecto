# BUG-20: WebSocket — joining a 9th room corrupts bookkeeping: dead connection IDs leak into room member lists forever
**Area:** net | **File:** src/net/ws_realtime.c:1064-1073, 1237-1245 | **Severity:** medium

## Code
```c
1064:     if (!conn_in_room(r, c->id, NULL)){
1065:         if (r->n_members >= A_WS_ROOM_MAX_MEM) return A_ERR_TOOBIG;
1066:         r->members[r->n_members++] = c->id;
1067:     }
1068:     if (c->n_rooms < 8){
1069:         int seen = 0;
1070:         for (u32 i = 0; i < c->n_rooms; i++)
1071:             if (&s->rooms[c->rooms[i]] == r) seen = 1;
1072:         if (!seen) c->rooms[c->n_rooms++] = (u32)(r - s->rooms);
1073:     }
```
Teardown uses only the per-conn list:
```c
1237:     for (u32 i = 0; i < c->n_rooms; i++){
1238:         ARealtimeRoom* r = &s->rooms[c->rooms[i]];
1239:         for (u32 j = 0; j < r->n_members; j++){
1240:             if (r->members[j] == c->id){
1241:                 r->members[j] = r->members[--r->n_members];
```

## Why this is a bug
`ARealtimeConn.rooms` is a fixed 8-entry list, but nothing stops the connection from *joining* more than 8 rooms: the member list at line 1066 is updated unconditionally while the per-conn index is silently skipped for the 9th+ join (line 1068 `if` fails with no error). Consequences:

1. **Dead-ID leak**: on disconnect, `conn_free` iterates only `c->rooms[0..8)`; the 9th+ room never removes the dead `c->id` from its `members[]`. The stale ID stays forever (`ws_publish` just fails its `id→conn` lookup and skips it), consuming one of `A_WS_ROOM_MAX_MEM` (32) slots.
2. **Permanent room lockout**: after 32 such leaked IDs accumulate in one room (32 reconnect cycles of a >8-room client), `r->n_members >= A_WS_ROOM_MAX_MEM` rejects all new joins with `A_ERR_TOOBIG` — unrecoverable, since the IDs can never be removed.
3. Same for `presence_up` (line 1179 iterates `c->n_rooms`): the 9th room gets membership but never gets presence backfill or tombstoning on down/disconnect.

The join should have failed loudly at the cap instead of half-registering.

## Reproduction / trigger
One connection: `join` 9 distinct rooms, then disconnect. Room #9's member list permanently contains the dead id; repeat with fresh connections until that room rejects all joins.

## Suggested fix
Reject the join when `c->n_rooms >= 8` (return `A_ERR_TOOBIG` before touching `r->members`), or make `c->rooms` growable; at minimum, `conn_free` must sweep *all* rooms for the dead id, not just the indexed 8.

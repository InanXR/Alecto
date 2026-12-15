# BUG-19: WebSocket room registry never recycles empty rooms — 32 distinct names permanently exhaust it
**Area:** net | **File:** src/net/ws_realtime.c:1042-1051, 1097-1110 | **Severity:** medium

## Code
```c
1042: static ARealtimeRoom* room_get(ARealtimeServer* s, const char* name, u32 len){
1043:     ARealtimeRoom* r = room_find(s, name, len);
1044:     if (r) return r;
1045:     if (s->n_rooms >= A_WS_MAX_ROOMS) return NULL;      /* 32 */
1046:     if (len >= A_NAME_MAX) return NULL;
1047:     r = &s->rooms[s->n_rooms++];
...
1097: static int room_leave(ARealtimeServer* s, ARealtimeConn* c, const char* name, u32 len){
1098:     ARealtimeRoom* r = room_find(s, name, len);
1099:     if (!r) return A_ERR_NOTFOUND;
1100:     u32 slot;
1101:     if (!conn_in_room(r, c->id, &slot)) return A_ERR_NOTFOUND;
1102:     r->members[slot] = r->members[--r->n_members];
...
1109:     return A_OK;
1110: }
```

## Why this is a bug
Rooms are only ever *created* (`room_get` bumps `n_rooms`); `room_leave` and connection teardown remove members but never free the room, even when `n_members` drops to 0 and `n_pres` holds nothing live. There is no eviction path anywhere in the file. `A_WS_MAX_ROOMS` is 32. Once 32 distinct room names have been used during the process lifetime — even if every one of them is now completely empty — `room_get` returns NULL for every new name, and `a_realtime_room_join` answers `A_ERR_TOOBIG` forever. On a long-lived server, room functionality dies permanently after the 33rd distinct room name, with no recovery short of restart. (`join` to an *existing* room still works, so the failure is silent and partial, making it nastier to diagnose.)

## Reproduction / trigger
```
for i in 0..32: send {"op":"join","room":"room<i>"} then {"op":"leave","room":"room<i>"} on fresh conns
send {"op":"join","room":"brand-new"}   →  {"err":"join failed"} forever
```

## Suggested fix
Free a room when its last member leaves (and no live presence entries exist): in `room_leave` (and `conn_free`'s member-removal loop) check `r->n_members == 0` and compact `s->rooms` — note `ARealtimeConn.rooms[]` stores indices, so either swap-remove with index fixups or use stable slots + a free list.

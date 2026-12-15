# BUG-24: WebSocket presence OR-Set never evicts tombstones — rooms permanently reject presence after 1024 total entries
**Area:** net | **File:** src/net/ws_realtime.c:1179-1196, 1200-1209 | **Severity:** medium

## Code
```c
1188:         if (r->n_pres >= A_WS_ROOM_MAX_PRES){ rc = A_ERR_TOOBIG; continue; }
1189:         r->pres[r->n_pres].tag = ++s->pres_tag;
...
1200: int a_realtime_presence_down(ARealtimeServer* s, ARealtimeConn* c){
...
1204:         for (u32 j = 0; j < r->n_pres; j++)
1205:             if (r->pres[j].owner == c->id) r->pres[j].live = 0;   /* tombstone stays */
```

## Why this is a bug
The presence log is append-only: `presence_up` appends live tags, `presence_down`/`a_realtime_room_join` tombstone them (`live = 0`), and *nothing ever compacts* — the file header says "the log is kept (tombstones ARE the state) so cluster merge is additive", but the per-room cap `A_WS_ROOM_MAX_PRES` (1024) counts **all** entries including dead ones (`r->n_pres` never decreases anywhere in the file). Every join/leave or presence_up/presence_off cycle burns a slot permanently. After 1024 cumulative add-tag entries on one room, `a_realtime_presence_up` returns `A_ERR_TOOBIG` forever and `presence`/`presence_list` break for that room — even with zero live members. A chatty room (presence toggling) dies within hours on a long-lived server.

## Reproduction / trigger
Loop 1025 times: `{"op":"presence","t":N,"u":1,"e":1}` then `{"op":"presence_off"}` on a joined room. The 1025th `presence` gets `{"err":"presence failed"}` and never recovers.

## Suggested fix
Compact on down: when tombstoning, remove entries whose (t,u,e) no longer has any live tag (the OR-Set merge law only needs tags that were ever added *and could still be re-added* — compaction of fully-dead elements is the standard OR-Set GC); or at minimum evict tombstones when `n_pres` hits the cap.

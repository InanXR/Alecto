# BUG-18: WebSocket `{"op":"presence_list"}` — missing room-name length check → stack buffer overflow
**Area:** net | **File:** src/net/ws_realtime.c:1442-1451 | **Severity:** critical

## Code
```c
1442:     if (ol == 13 && !memcmp(ov, "presence_list", 13)){
1443:         const u8* rn; u32 rl;
1444:         if (!jkey(b, n, "room", &rn, &rl))
1445:             return conn_reply_err(c, "no room");
1446:         char name[A_NAME_MAX];              /* 96 bytes */
1447:         memcpy(name, rn, rl);
1448:         name[rl] = 0;
1449:         ARealtimeRoom* r = room_find(s, name, rl);
1450:         if (!r) return conn_reply_err(c, "no room");
1451:         return reply_join_snapshot(s, c, r);
```

## Why this is a bug
Identical defect to BUG-17 in a sibling op handler: the `rl` bound is never checked against `sizeof name` before the `memcpy`. `jkey`'s quoted-string value can span the entire 1 MiB frame payload, so `{"op":"presence_list","room":"<96+ bytes>"}` writes attacker data past the 96-byte stack buffer and then writes a NUL at `name[rl]` far past it. Remote code execution; reachable by any connected WebSocket client with no preconditions (unlike `leave`, this op needs no prior `join`).

## Reproduction / trigger
Send one text frame on any realtime connection:
```json
{"op":"presence_list","room":"<200 B characters>"}
```

## Suggested fix
```c
if (!jkey(b, n, "room", &rn, &rl) || rl >= A_NAME_MAX)
    return conn_reply_err(c, "bad room");
```
Audit *every* `jkey` + stack-`memcpy` pattern (the `"leave"`, `"presence_list"` pair are the two current offenders).

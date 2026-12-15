# BUG-17: WebSocket `{"op":"leave"}` — missing room-name length check → stack buffer overflow
**Area:** net | **File:** src/net/ws_realtime.c:1404-1413 | **Severity:** critical

## Code
```c
1404:     if (ol == 5 && !memcmp(ov, "leave", 5)){
1405:         const u8* rn; u32 rl;
1406:         if (!jkey(b, n, "room", &rn, &rl))
1407:             return conn_reply_err(c, "no room");
1408:         char name[A_NAME_MAX];              /* 96 bytes */
1409:         memcpy(name, rn, rl);
1410:         name[rl] = 0;
1411:         if (room_leave(s, c, name, rl) != A_OK)
1412:             return conn_reply_err(c, "not in room");
1413:         return conn_reply(c, "{\"ok\":1}");
```
`jkey` (ws_realtime.c:1268-1294) returns `*vl = j - s` for a quoted string, scanning to the closing quote — i.e. up to the full frame payload, which the codec allows up to `A_WS_MAX_PAYLOAD` (1 MiB).

## Why this is a bug
The `"join"` handler validates `rl >= A_NAME_MAX` before copying (line 1394); the `"publish"` handler does too (line 1421). The `"leave"` handler does not. `rl` can be up to ~1 MiB of attacker bytes, copied into a 96-byte stack buffer, with `name[rl] = 0` writing past it as well. This is a textbook stack smash: a `{"op":"leave","room":"AAAA…"}` frame with a ≥96-byte room string overwrites the return address range of `wire_dispatch` — straightforward remote code execution on any Alecto deployment exposing the realtime endpoint.

## Reproduction / trigger
Open a WebSocket connection and send a single text frame:
```json
{"op":"leave","room":"<300 A characters>"}
```
The 300-byte `memcpy` into `char name[96]` smashes the stack (crash under ASan/stack-protector; control-flow hijack otherwise).

## Suggested fix
```c
if (!jkey(b, n, "room", &rn, &rl) || rl >= A_NAME_MAX)
    return conn_reply_err(c, "bad room");
```
matching the `"join"`/`"publish"` guards (also see BUG-18 — `"presence_list"` has the same hole).

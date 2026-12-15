# BUG-23: WebSocket close frame with a 1-byte payload accepted as a valid close (RFC 6455 protocol violation)
**Area:** net | **File:** src/net/ws_realtime.c:1466-1481 | **Severity:** low

## Code
```c
1466:         case 0x8:{
1467:             /* close handshake: echo the peer's code (or 1000) */
1468:             u16 code = 1000;
1469:             if (f->payload_len >= 2){
1470:                 code = (u16)(((u16)f->payload[0] << 8) | f->payload[1]);
1471:                 if (code < 1000 || code == 1004 || code == 1005 ||
1472:                     code == 1006 || (code >= 1016 && code <= 2999))
1473:                     code = 1002;         /* protocol error codes */
1474:             }
1475:             u8 cf[128];
1476:             u32 n = a_realtime_close_frame(code, NULL, cf, sizeof cf);
```

## Why this is a bug
RFC 6455 §5.5.1: "If an endpoint receives a Close frame and … the payload length is 1 … the endpoint MUST _Fail the WebSocket Connection_" — a 1-byte close body is a protocol error requiring a 1002 failure. This implementation treats `payload_len == 1` the same as 0 (defaults to echoing 1000 and completes a clean close handshake). Interop-only impact (a strict peer sees a clean close where the spec mandates 1002), but it is a documented wire-protocol rule the file otherwise implements carefully (the codec itself correctly enforces the ≤125 and FIN rules). Also note `payload_len == 0` with a status echo of 1000 is correct per RFC.

## Reproduction / trigger
Send `0x88 0x81 0x00` (close, masked, 1-byte payload). The server replies with a clean close(1000) instead of close(1002) + connection failure.

## Suggested fix
```c
if (f->payload_len == 1){ /* 1002 fail */ }
```
i.e. treat `payload_len == 1` as a protocol error and reply with close frame 1002 before dropping.

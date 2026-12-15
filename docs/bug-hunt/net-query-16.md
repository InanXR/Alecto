# BUG-16: HTTP — WebSocket takeover path leaks the parsed request body
**Area:** net | **File:** src/http…/src/net/http.c:1203-1216 | **Severity:** medium

## Code
```c
1203:         AHttpReq req;
1204:         int rc = a_http_parse(q->p, buf, (u32)r, &req);
1205:         for (;;){
1206:             if (rc == 1){
1207:                 if (dispatch(s, q, &req)) return;   /* taken over (ws) */
1208:                 free(req.body);
1209:                 rc = a_http_parse(q->p, NULL, 0, &req);
1210:             } else {
...
1216:             }
1217:         }
```
Contract (`include/http.h:17`): `u8* body; /* malloc'd (caller frees) */`.

## Why this is a bug
When `dispatch` returns 1 (WebSocket upgrade took the fd), `pump_read` returns immediately at line 1207 and `free(req.body)` at line 1208 is skipped. The upgrade request's body — ownership of which the frozen header assigns to the caller — is leaked. Although ordinary `GET` upgrade requests have no body, nothing prevents an upgrade request carrying one: the parser happily reads a `Content-Length` body before dispatch (a GET with Content-Length is unusual but accepted by this parser), so a client can leak an arbitrary-size allocation per upgrade, and any `Connection: keep-alive` + `Upgrade: websocket` request with a body does exactly that. With `a_http_pump` looping forever this is an unbounded leak driven by reconnect cycles.

## Reproduction / trigger
```bash
printf 'GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 100000\r\n\r\n<100000 bytes>' | nc host port
```
Each such upgraded connection leaks ~100 KB (visible in valgrind/ASan as `definitely lost` from `request_done`'s `out->body = p->body`).

## Suggested fix
```c
if (dispatch(s, q, &req)){ free(req.body); return; }
```
(or have the ws takeover hook own and free the body — but the header pins ownership on the pump caller).

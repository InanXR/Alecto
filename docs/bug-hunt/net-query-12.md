# BUG-12: HTTP parser applies the 8 KiB *head* cap to the whole accumulated buffer — bodies and pipelined bytes are counted
**Area:** net | **File:** src/net/http.c:371-385, 428-430 (checks), 1188 (16 KiB read), 573-585 (reset) | **Severity:** high

## Code
```c
 371:     u32 pos = p->pos;      /* consumed bytes of the in-flight request */
 372:     for (;;){
...
 375:         switch (p->state){
 376:         case ST_LINE:
...
 382:             if (p->alen > A_HTTP_HEAD_MAX) goto toobig;
...
 426:         case ST_HDR:
 427:         case ST_TRAILER:
 428:             if (p->state == ST_HDR && p->alen > A_HTTP_HEAD_MAX) goto toobig;
```
```c
1187: static void pump_read(AHttpServer* s, ASess* q){
1188:     u8 buf[16384];
...
1204:     int rc = a_http_parse(q->p, buf, (u32)r, &req);
```
```c
 579: toobig:
 580:     parse_reset(p);
 581:     return A_ERR_TOOBIG;
```

## Why this is a bug
`p->alen` is the total accumulated byte count — head **plus body plus any pipelined bytes** — and the check runs at `ST_LINE`/`ST_HDR` entry, before the parser knows which bytes are head. The pump feeds up to 16 KiB per `tcp_read`. Consequences:

1. **Any request whose head+body arrive together in the first read and exceed 8192 bytes is rejected with 400/431.** A POST with a 200-byte head and an 8 KB body (well under the documented 16 MiB body cap, line 14) written by the client in one `write()` is delivered by the kernel in one segment; the first `a_http_parse` call enters `ST_LINE` with `alen ≈ 8.4 KB > 8192` and the parser resets, killing the connection. This makes the advertised 16 MiB body limit unreachable in practice for single-shot bodies.
2. **Pipelined keep-alive requests are destroyed**: `request_done` leaves leftover bytes in `acc`; the next request's `ST_LINE` entry sees `alen` including the *previous* request's pipelined tail. Two 5 KB requests sent back-to-back fail the second one.
3. The `ST_TRAILER` check (429-430) has the same defect: `p->trailer_bytes + (p->alen - pos)` counts bytes of any pipelined next request against the current request's trailer cap.

## Reproduction / trigger
```bash
printf 'POST /t/1 HTTP/1.1\r\nHost: x\r\nContent-Length: 9000\r\n\r\n%0.sA{9000}' | nc host port
```
One TCP segment carries head+body (~9.2 KB); server answers 400 and closes.

## Suggested fix
Cap the head by the *consumed head position* rather than the total buffer, e.g. track `head_bytes` (= `pos` while in `ST_LINE`/`ST_HDR`) and check `head_bytes > A_HTTP_HEAD_MAX`, leaving pipelined/body bytes out of the accounting.

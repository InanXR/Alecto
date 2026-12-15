# BUG-13: HTTP `head_finish` matches Content-Length / Transfer-Encoding / Host case-sensitively
**Area:** net | **File:** src/net/http.c:290-316 | **Severity:** high

## Code
```c
290:     for (u32 i = 0; i < p->nh; i++){
291:         const u8* n = p->acc + p->hdr[i].noff;
292:         u32 nn = p->hdr[i].nlen;
...
295:         if (nn == 14 && !memcmp(n, "Content-Length", 14)){
...
307:         } else if (nn == 17 && !memcmp(n, "Transfer-Encoding", 17)){
...
312:         } else if (nn == 4 && !memcmp(n, "Host", 4)){
313:             have_host = 1;
314:         }
315:     }
316:     if (p->ver == 11 && !have_host) return A_ERR_CORRUPT;
```

## Why this is a bug
RFC 7230 §3.2: "Field names are case-insensitive." The parser's own header *lookup* path gets this right — `hdr_find` lowercases via `(n[j] | 0x20)` (http.c:236-252) — but `head_finish`'s semantic pass uses raw `memcmp` against canonical-cased literals. A request with `content-length: 9000` (lowercase, common from HTTP/2-bridging proxies and many clients) is accepted as a header line but:

- `Content-Length` is ignored → `content_len = 0` → the 9000 body bytes are parsed as a new request line → garbage → 400 and connection close;
- `transfer-encoding: chunked` is ignored → the chunked body is parsed as a request line;
- HTTP/1.1 with `host:` (lowercase) → `have_host = 0` → `A_ERR_CORRUPT` → 400 for a perfectly valid request.

The stored `noff` is also missing a case-fold, so this isn't just an unused branch — the semantics diverge from the protocol and from the file's own line-discipline rules.

## Reproduction / trigger
```bash
printf 'GET / HTTP/1.1\r\nhost: x\r\n\r\n' | nc host port    # 400 — should be 200/404
printf 'POST /t/1 HTTP/1.1\r\nHost: x\r\ncontent-length: 4\r\n\r\nbody' | nc host port
```

## Suggested fix
Fold the name before matching (the `hdr_find` trick): compare case-insensitively, e.g. a small `name_ieq(n, nn, "content-length")` helper for the three recognized headers.

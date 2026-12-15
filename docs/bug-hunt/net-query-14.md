# BUG-14: HTTP `acc_grow` u32 wrap → infinite loop in the fuzzer-exposed parser
**Area:** net | **File:** src/net/http.c:190-199 (call: 366-370) | **Severity:** medium

## Code
```c
190: static int acc_grow(AHttpParser* p, u32 need){
191:     if ((u64)p->alen + need <= p->acap) return A_OK;
192:     u32 nc = p->acap ? p->acap : 1024;
193:     while ((u64)nc < (u64)p->alen + need) nc *= 2;
194:     u8* np = (u8*)realloc(p->acc, nc);
...
```
```c
366:     if (n){
367:         if (!acc_grow(p, n)){ parse_reset(p); return A_ERR_NOMEM; }
368:         memcpy(p->acc + p->alen, buf, n);
369:         p->alen += n;
370:     }
```

## Why this is a bug
The comparisons were hardened to u64 (unlike pgwire's `pg_grow`), but the doubling variable `nc` itself is still `u32`: when `p->alen + need` exceeds 2^31, `nc` reaches 2^31, the next `nc *= 2` wraps to 0, and `(u64)0 < (u64)alen+need` remains true forever — an infinite loop with no allocation. Because `AHttpParser` is documented as "fuzzer food" (`a_http_parse` is the pure byte-stream entry point per the file header, lines 5-9) and `n` is caller-controlled up to 4 GiB−1, a single large feed (or accumulated feeds approaching 2 GiB via the pipelining that `acc` retains) hangs the process. Note `body_grow` in the same file guards its loop (`if (nc > A_HTTP_BODY_MAX) return 0;`) — `acc_grow` lacks the equivalent.

## Reproduction / trigger
```c
AHttpParser* p = a_http_parser_new();
a_http_parse(p, buf_2GiB, 0x80000000u, &req);   /* nc: 1024→…→2^31→0 → hang */
```

## Suggested fix
```c
u64 n64 = (u64)p->alen + need;
if (n64 > A_HTTP_HEAD_MAX + A_HTTP_BODY_MAX) return 0;   /* or another sane bound */
u32 nc = p->acap ? p->acap : 1024;
while (nc < n64){ if (nc > (1u<<30)) return 0; nc *= 2; }
```

# BUG-01: pgwire parser `pg_grow` u32 overflow — infinite loop / undersized realloc
**Area:** net | **File:** src/net/pgwire.c:295-304 (with call site 329-337) | **Severity:** high

## Code
```c
295: static int pg_grow(APgwireParser* p, u32 need){
296:     if (p->len + need <= p->cap) return A_OK;
297:     u32 nc = p->cap ? p->cap : 512;
298:     while (nc - p->len < need) nc *= 2;
299:     u8* nb = (u8*)realloc(p->buf, nc);
300:     if (!nb) return A_ERR_NOMEM;
301:     p->buf = nb;
302:     p->cap = nc;
303:     return A_OK;
304: }
```
```c
332:     if (buf && n){
333:         int rc = pg_grow(p, n);
334:         if (rc != A_OK){ p->err = A_ERR_NOMEM; return p->err; }
335:         memcpy(p->buf + p->len, buf, n);
336:         p->len += n;
337:     }
```

## Why this is a bug
Two distinct u32-arithmetic failures in the fuzzer-exposed pure parser (`a_pgwire_parse` is documented as wave-4 fuzzer food and takes an attacker-controlled `u32 n`):

1. **Wrap in the capacity check.** `p->len + need` is u32 arithmetic. If `p->len` is large and `need` pushes the sum past 2^32, the sum wraps small, the check `p->len + need <= p->cap` passes, and `memcpy(p->buf + p->len, buf, n)` writes `n` bytes far past a buffer allocated at `p->cap` — a heap overflow.
2. **Infinite loop in the doubling.** `while (nc - p->len < need) nc *= 2;` — when the required capacity exceeds 2^31, `nc` doubles to 2^31, then `nc *= 2` wraps to 0 and the loop spins forever (`0 - p->len < need` stays true, `0*2 = 0`). `realloc` is never reached; the process hangs.

The parser API contract (`pgwire.h:29-31`) allows arbitrary `n` per call; nothing upstream caps a single feed before `pg_grow`.

## Reproduction / trigger
Direct parser use (the documented fuzzer path):
```c
APgwireParser* p = a_pgwire_parser_new();
static u8 big[1u << 31];           /* 2 GiB feed in one call */
a_pgwire_parse(p, big, 0x80000000u, &msg);   /* need = 2^31: nc doubles 512→…→2^31 → 0 → hang */
```
For the wrap variant, feed ~4 GiB−ε across calls so `p->len + need` wraps.

## Suggested fix
Use 64-bit math and fail loudly on overflow:
```c
static int pg_grow(APgwireParser* p, u32 need){
    if ((u64)p->len + need <= p->cap) return A_OK;
    u64 nc = p->cap ? p->cap : 512;
    while (nc - p->len < need){
        if (nc > (1ull << 31)) return A_ERR_TOOBIG;   /* refuse before wrap */
        nc *= 2;
    }
    u8* nb = realloc(p->buf, (size_t)nc);
    ...
}
```

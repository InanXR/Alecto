# BUG-05: pgwire `pg_copy_num` accepts 20-digit keys that silently overflow u64
**Area:** net | **File:** src/net/pgwire.c:1689-1698 | **Severity:** low

## Code
```c
1689: static int pg_copy_num(const char* f, u32 n, u64* out){
1690:     if (n == 0 || n > 20) return 0;
1691:     u64 v = 0;
1692:     for (u32 i = 0; i < n; i++){
1693:         if (f[i] < '0' || f[i] > '9') return 0;
1694:         v = v * 10 + (u64)(f[i] - '0');
1695:     }
1696:     *out = v;
1697:     return 1;
1698: }
```

## Why this is a bug
The `n <= 20` guard allows exactly the digit count at which `v * 10 + d` overflows u64 (2^64 needs 20 digits: max u64 = 18446744073709551615). There is no overflow check, so `COPY FROM STDIN` rows with 20-digit values wrap modulo 2^64 and are stored under a different logical key than the client sent. The key is then compared against `A_PG_COPY_KMAX` (line 1720) on the *wrapped* value, so even the band check validates the wrong number. The HTTP layer's `dec_u64` (http.c:768-779) and the SQL lexer (sql.c:261) both do this check correctly; this copy-path parser does not.

## Reproduction / trigger
```
COPY events FROM STDIN;
99999999999999999999\t5\n
\.
```
The key wraps to `7766279631452241919` (mod 2^64) and is stored there.

## Suggested fix
```c
u64 d = (u64)(f[i] - '0');
if (v > (A_U64_MAX - d) / 10) return 0;
v = v * 10 + d;
```

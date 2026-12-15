# BUG-08: `%llu` used with `uint64_t` (unsigned long on LP64) — varargs type mismatch
**Area:** net | **File:** src/net/pgwire.c:865 (also the ws/http files' SBuf helpers are correct — this site is not) | **Severity:** low

**STATUS: FIXED — every %llu site in pgwire.c now carries the explicit (unsigned long long) cast (the relid mat_str at :905, the COPY rows at :988-992, the portal kbuf/vbuf at :1034-1036 — all verified in-tree); the one missed site the catalog cited was corrected.**

## Code
```c
861:     for (u32 t = 0; t < ntabs && !m->oom; t++){
862:         u64 relid = 20000u + (u64)t + 1u;
863:         for (u32 c = 0; c < defs[t].ncols && (u64)m->nrows < total; c++){
864:             const char** v = m->ptrs + m->nrows * PG_ATTRIBUTE_NCOLS;
865:             v[0] = mat_str(m, "%llu", relid);
```
with (`include/alecto.h:21`):
```c
typedef uint64_t u64;
```

## Why this is a bug
On LP64 Linux `uint64_t` is `unsigned long`, but `%llu` consumes an `unsigned long long`. The widths happen to match so the value prints correctly on the x86-64 SysV ABI, but this is undefined behavior per C17 7.21.6.1p9 and is exactly the class of defect `-Wformat` flags. Every other u64 print in these files casts explicitly — `pgwire.c:924-927`, `1629`, `1757`, `2325-2326` all use `(unsigned long long)` — this one site (passed through the variadic `mat_str` → `vsnprintf`) was missed. On any ABI where `unsigned long` differs in width or passing convention from `unsigned long long`, `pg_attribute.relid` renders garbage.

## Reproduction / trigger
Compile with `-Wformat -Werror` (or run under a UBSan varargs check); query `SELECT * FROM pg_attribute` on a table and observe the attrelid column. Static analysis (clang-tidy `cert-printf64`) flags line 865 directly.

## Suggested fix
```c
v[0] = mat_str(m, "%llu", (unsigned long long)relid);
```

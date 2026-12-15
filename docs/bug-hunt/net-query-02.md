# BUG-02: pgwire Bind reads uninitialized `fmts[i]` when more params than format codes
**Area:** net | **File:** src/net/pgwire.c:2471-2506 | **Severity:** medium

## Code
```c
2471:     u32 nfmt = ((u32)m->body[off] << 8) | m->body[off + 1];
2472:     off += 2;
2473:     if (nfmt > A_PG_MAX_PARAMS || off + 2 * nfmt > m->len)
2474:         return sess_error(s, "08P01", "bad Bind format codes");
2475:     u16 fmts[A_PG_MAX_PARAMS];
2476:     for (u32 i = 0; i < nfmt; i++){
2477:         fmts[i] = (u16)(((u32)m->body[off] << 8) | m->body[off + 1]);
2478:         off += 2;
2479:     }
...
2503:         ...
2506:         u16 f = (nfmt == 0) ? 0 : (nfmt == 1 ? fmts[0] : fmts[i]);
```

## Why this is a bug
Per PostgreSQL's Frontend/Backend protocol, if the Bind message's parameter-format-code count differs from the parameter count, it is an error (PostgreSQL uses the last format for trailing params — this code does neither). Here, when `2 <= nfmt < nparams`, the loop at 2506 indexes `fmts[i]` for `i >= nfmt` — entries of the stack array that were never written. The read is in-bounds of `fmts[16]` but **uninitialized stack memory**. If the garbage value equals `1`, the parameter is treated as a *binary* int4/int8 parameter (`pgwire.c:2507-2525`) when the client actually sent text, producing a wrong value or a spurious "malformed Bind parameter" error; if it equals something else, text is assumed. Behavior is nondeterministic per stack contents.

## Reproduction / trigger
Send a Bind with `nfmt = 2` and `nparams = 16` (parameter i ≥ 2 gets `fmts[i]` uninitialized). Repeat across connections until a dirty stack slot holds `0x0001`.

## Suggested fix
Reject mismatched counts (or apply the last code to the remainder):
```c
if (nfmt != 0 && nfmt != 1 && nfmt != nparams)
    return sess_error(s, "08P01", "bad Bind format code count");
```
and only then index `fmts[i]` when `nfmt == nparams`.

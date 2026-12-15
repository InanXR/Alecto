# BUG-33: qlang numeric literals wrap silently — a 20-digit constant becomes its low 64 bits with no error
**Area:** sim/query | **File:** src/query/qlang.c:29-40 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
29:     if (isdigit((unsigned char)*s)){
30:         u64 v=0;
31:         if (s[0]=='0' && (s[1]=='x'||s[1]=='X')){
32:             s+=2;
33:             while (isxdigit((unsigned char)*s)){
34:                 u8 d = (u8)(*s<='9'? *s-'0' : (*s|32)-'a'+10);
35:                 v = v*16 + d; s++;
36:             }
37:         } else {
38:             while (isdigit((unsigned char)*s)) v = v*10 + (u64)(*s++ - '0');
39:         }
40:         lx->num=v; lx->p=s; lx->tk=T_NUM; return;
41:     }
```

## Why this is a bug
Neither loop bounds the accumulator: `0xFFFFFFFFFFFFFFFFF` (17 hex digits) or `99999999999999999999` (20 decimal digits) wrap modulo 2^64 and produce a T_NUM with a silently different value. The predicate the user wrote (`k = 18446744073709551616`) becomes `k = 0` — matching every zero-keyed row instead of none; in a range context the pruning from `a_query_range` then shrinks the scan to the wrong band (cluster.c:889 uses it directly for the scan bounds, and the per-row re-check compares against the *wrapped* constant too, so the wrong answer is fully self-consistent and invisible). The pgwire path rejects exactly this class (`pg_copy_num` rejects >u64, documented as BUG-05 by the net-query auditor); AlectoQL accepts it.

## Reproduction / trigger
`SELECT * WHERE k = 18446744073709551616` returns rows with k=0 (should return nothing). Same for `AS OF 99999999999999999999` (asof_tx wraps to a bogus snapshot tx).

## Suggested fix
Detect the wrap: `if (v > (U64_MAX - d) / base) { lx->tk = T_EOF; return; }` per digit (turning the literal into a parse error), or at least flag >= 2^64 literals once at the end.

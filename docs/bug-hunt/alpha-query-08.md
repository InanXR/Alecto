# BUG-8: alecto-jit `run` never wires star buffers — `SELECT *` prints zero rows
**Area:** query | **File:** cmd/alecto_jit.c:36-45, 54-57 | **Severity:** low (tool defect)

## Code
```c
36:     AQOut o; a_qout_init(&o);          /* star_k / star_v stay NULL */
...
54:     if (q.star && o.star_k){
55:         for (u64 i=0;i<o.nmatch && i<40;i++)
56:             printf("  k=%llu v=%llu\n", ..., o.star_k[i], o.star_v[i]);
57:     }
```

## Why this is a bug
`a_qout_init` zeroes the struct, and nothing in cmd_run assigns
`o.star_k`/`o.star_v` before `a_jit_call` — so for `SELECT *` queries
(`q.star == 1`, the exact case the 40-row print loop exists for) the
guard `o.star_k` is false and **no rows are ever printed**. The JIT
kernel also skips the star store entirely because `out->star_k == NULL`
(the nq-37 guard) — correct engine behavior, dead CLI feature. The
`i < 40` print cap additionally suggests the intent was to show up to
40 matched rows; today `alecto-jit run "SELECT * WHERE ..."` prints only
`mode=`/`rows=`/`matched=`/`time:` lines.

## Reproduction / trigger (executed)
```
$ ./bin/alecto-jit run "SELECT * WHERE k >= 0 LIMIT 3" 100000
mode=SIMD  625 bytes of machine code
rows=100000  matched=100000
time: ...          <-- no k=/v= rows, for any SELECT * query
```

## Suggested fix
```c
u64* sk = aligned_alloc(4096, (40 + 8) * sizeof(u64));
u64* sv = aligned_alloc(4096, (40 + 8) * sizeof(u64));
o.star_k = sk; o.star_v = sv; o.star_cap = 40;   /* + the pad the JIT
                                                  * contract requires */
... a_jit_call ...
/* print loop unchanged; free sk/sv at the end */
```

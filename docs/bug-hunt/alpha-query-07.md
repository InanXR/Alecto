# BUG-7: qlang's documented LIMIT is unimplemented in every engine — the cluster scan returns uncapped match counts
**Area:** query | **File:** include/qlang.h:34 vs src/query/interp.c:37-70 and src/query/jit.c (all kernels) | **Severity:** medium (documented contract violated; misleading wire value)

## Code
The contract (qlang.h):
```c
30: typedef struct AQuery {
31:     AExpr* where;                 /* NULL => match all */
32:     AAggSel aggs[8];
33:     u8  aggs_n;
34:     u64 limit;                    /* SELECT * row cap (default 256) */
```
The interpreter never reads it:
```c
(interp.c:37-70)  a_interp_run(...): the loop is
    for (u64 i=0;i<n;i++){ if (where) ...; nmatch++; if (row_fn && ...) ...
        for (a<aggs_n) fold; }
    — q->limit is never referenced.
```
No JIT kernel references it either: emit_scalar_kernel (jit.c:789-821),
emit_fullvec_kernel (852-1006) and emit_hybrid2 (1008-1101) contain no
limit check; the star-capture block in emit_agg_block (jit.c:692-719)
caps only against the caller's `star_cap`, and `nmatch` counts every
matching row.

## Why this is a bug
`A_QUERY.limit` is a documented public field with a documented default
("256") and neither engine honors it. The one production consumer that
parses user qtext — cluster.c's CL_OP_SCAN (cluster.c:960-975) —
answers `rsp.v = sc.nmatch`: a client sending
`SELECT * WHERE k >= 0 LIMIT 3` is told the match count of the UNLIMITED
query. The star buffers there are 256 entries regardless, so the
"row cap" is effectively dead API. (exec.c's `q.limit = A_EXEC_BATCH`
at exec.c:663 is equally cosmetic.)

## Reproduction / trigger (executed against the current tree)
```
$ ./bin/alecto-jit run "SELECT * WHERE k >= 0 LIMIT 3" 100000
mode=SIMD  625 bytes of machine code
rows=100000  matched=100000          <-- cap of 3 ignored
```
(The interpreter agrees — `a_interp_run` has no limit path — so the JIT
and interpreter are consistently wrong together; no differential catches
it.)

## Suggested fix
Either implement it once, at the single choke point:
```c
/* interp.c, inside the row loop after the where check */
if (out->nmatch >= q->limit) { publish partials; return; }
```
plus a matching budget check in the JIT kernels (a compiled limit
counter, or simply refuse to compile `q->limit != A_U64_MAX` shapes and
let the interpreter own them) — or delete the field and its doc line
(qlang.h:34) and document that star capture is bounded only by
`AQOut.star_cap`.

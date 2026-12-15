# BUG-46: a_dbsp_encode_state computes its blob size in u32 — huge pipelines wrap the sizing call and undersize the buffer
**STATUS: FIXED — v2.1.2 backlog sweep batch 7 (u64 sizing; totals past the 2GB blob ceiling return 0 -> A_ERR_NOMEM).**
**Area:** stream | **File:** src/stream/dbsp.c:655-669 | **Severity:** low

## Code
```c
655: u32 a_dbsp_encode_state(ADbspNode* nd, u8* buf, u32 cap){
656:     if (!nd) return 0;
657:     u8 tag = op_state_tag(nd->kind);
658:     u32 need = 8;
659:     const AZSet* rows = NULL;
660:     if (tag <= 1){
661:         rows = (tag == 0) ? &nd->out : &nd->in_state;
662:         need += rows->n * 24;
663:     } else if (tag == 2){
664:         need += nd->gn * 48;
665:     } else {
666:         need += (nd->jl.n + nd->jr.n) * 24 + 4;
667:     }
668:     if (!buf) return need;
669:     if (cap < need) return 0;
```

## Why this is a bug
`rows->n * 24` (and gn*48, (jl.n+jr.n)*24) are u32 multiplies that wrap for
element counts above ~179M (n*24 ≥ 2^32). The sizing call (`buf == NULL`)
returns the wrapped `need`, cdc.c allocates that many bytes
(a_cdc_checkpoint_view, cdc.c:273-283), and the second
a_dbsp_encode_state(nd, pay.p + pay.len, blen) call — which writes from the
same wrapped arithmetic — memcpy's per-row data in a loop bounded by the REAL
n (lines 676-679: `for (i = 0; i < rows->n; i++)`) far past the allocation.
Reaching 179M rows needs a ~4-5 GB Z-set in memory, so this is a scale-ceiling
bug: the engine has no cap on Z-set size (the arrays are plain doubling
reallocs), and the failure mode at the ceiling is a heap overflow rather than
a loud A_ERR_TOOBIG.

## Reproduction / trigger
Feed a view > 179,139,789 accumulated distinct tuples (or a JOIN state of
that order), then checkpoint it.

## Suggested fix
Compute `need` in u64 and return 0 (callers already map 0 → A_ERR_NOMEM) when
it exceeds a fixed cap (the cdc side is anyway capped at ~31 KB by the meta
grid — but tag-0 encodes are also used by larger host pipelines directly).

# BUG-38: JIT — vector expression stack depth is validated on the *final* stack pointer, not the peak; deep expressions clobber reserved ymm registers
**Area:** query | **File:** src/query/jit.c:519-520 (v_alloc/v_free), 857 (fullvec check), 1004 (hybrid check) | **Severity:** high

## Code
```c
519: static int v_alloc(VCtx* v){ return v->sp++; }      /* unbounded */
520: static void v_free(VCtx* v){ v->sp--; }
```
```c
851:         for (int i=0;i<plan->nvec;i++){
852:             int m2 = vec_eval(&vc, plan->vec[i]);   /* allocates freely */
...
857:         if (vc.sp-1 > vsp_max) return A_ERR_BUSY;   /* FINAL sp, after all v_frees */
```
```c
998:         for (int i=0;i<plan->nvec;i++){
999:             int m2 = vec_eval(&vc, plan->vec[i]);
...
1004:         if (vc.sp-1 > 11){ free(c); return A_ERR_BUSY; }  /* same final-only check */
```

## Why this is a bug
`vec_eval` allocates a ymm per sub-expression *before* freeing on completion, so a right-deep expression `a + (b + (c + (…)))` pushes the stack monotonically down its spine: peak `sp` = nesting depth + 1. The guard is evaluated **after** the whole expression has been emitted and all temporaries freed — `vc.sp-1` is back at ~1 — so any expression whose *peak* exceeds `vsp_max` passes the check while its emitted instructions already used ymm registers above the reserved boundary. Those registers are the accumulator range (acc_ymm/count_ymm live at ymm4..12 in `emit_fullvec_kernel`), the hoisted constant pool, `ysign`(15)/`yones`(14)/`ylanes`(13). Mid-loop the expression overwrites:

- an aggregate accumulator → wrong sums/counts (accumulator value destroyed between blocks, only one block's contribution survives);
- a hoisted constant → comparisons against garbage;
- and for peak ≥ 16, `v_alloc` returns 15+ where `vex_prefix` computes `R = !HI(dst)` with `HI = reg>>3` — index 16 encodes as **ymm0**, silently aliasing the broadcast scratch.

The correct invariant is in the code's own comment (jit.c:807-816: "keeping >= 3 ymm for the expression stack") but it is enforced against the wrong variable.

## Reproduction / trigger
Full-scan with a right-deep vectorizable predicate, e.g. `WHERE k + (k + (k + (k + (k + (k + (k + (k + (k + (k + (k + k))))))))))) = 0` (11 nested ADDs, peak sp 13 with a wide agg set) — kernel compiles (final sp 2 ≤ vsp_max), accumulators get clobbered per block, results diverge from the interpreter.

## Suggested fix
Cap inside `v_alloc`: `if (v->sp > vsp_max) { fail }` (thread the limit through VCtx), or track `max_sp` in `v_alloc` and check the peak at 857/1004 before accepting the kernel.

# BUG-55: interpreter br_table selects vec[idx-1] — and the COUNT for idx == 0
**Area:** compute | **File:** src/compute/wasm_vm.c (wv_run's br family, case 0x0C/0x0D/0x0E) | **Severity:** high (wrong execution, found by the v2.1.2 backlog sweep's engine-34 coverage gate)

## Code (pre-fix)
```c
u32 take = in.b;                     /* default            */
if (idx < in.c){
    RR rv = { w->code, w->code_len, in.vec };
    if (rdu32(&rv, &take) != A_OK) return A_ERR_TOOBIG;   /* reads the COUNT into `take` */
    for (u32 k = 0; k < idx; k++)
        if (rdu32(&rv, &take) != A_OK) return A_ERR_TOOBIG;
}
depth = take;
```

## Why this is a bug
`in.vec` is the vector COUNT's position (wv_validate_body's own re-read
of the vector documents this and consumes count + vec[0..n-1] + default
correctly). The runtime loop reads 1+idx words after the offset — the
first read loads the COUNT into `take`, the next idx words load
vec[0..idx-1]. The selected target is therefore **vec[idx-1]**, and for
idx == 0 it is **the count itself**: a valid module whose br_table has
1024 targets branches to "depth 1024" and traps A_WASM_TRAP_STACK,
while the JIT compiles and runs the same module correctly (vec[0],
returning the carried value). Every interpreter br_table with more than
one target mis-branches; single-target tables (vec[0] == the default in
practice) and the corpus's br-free modules masked it — the JIT/interp
differential never exercised br_table before the sweep's engine-34
coverage section.

## Reproduction / trigger (the sweep's gate, exact)
Module `(func "f" (result i32)` = 4x[i32.const 127; drop] +
[i32.const 7][i32.const 0][br_table 1024x{depth 0} default 0][end].
Pre-fix: interpreter A_WASM_TRAP_STACK (r untouched), JIT A_OK r=7 —
the differential fails. Post-fix: both A_OK r=7.

## Suggested fix (landed with this entry)
```c
u32 nvec;
if (rdu32(&rv, &nvec) != A_OK) return A_ERR_TOOBIG;   /* the count */
for (u32 k = 0; k <= idx; k++)                        /* vec[0..idx] */
    if (rdu32(&rv, &take) != A_OK) return A_ERR_TOOBIG;
```

**STATUS: FIXED — v2.1.2 backlog sweep batch 8 (engine-32/33/34 commit),
with the differential gate in test_edge's backlog sections.**

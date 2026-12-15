# BUG-27: the JIT differential still downgrades STACK-trap disagreements to "known" although the comment claims the screen was removed
**Area:** sim/sim_sec | **File:** src/sim/sim_sec.c:1277-1299 | **Severity:** low-medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1287:                         if (rc == A_WASM_TRAP_STACK
1288:                             || (ti && tj && rcj == A_WASM_TRAP_STACK))
1289:                             known = 1;
1290:                         /* KNOWN GAP #1 screen: REMOVED — ... */
...
1297:                         if (known){
1298:                             w->cnt[SEC_C_JIT_KSUSP]++;
...
1312:                         } else {
1313:                             w->cnt[SEC_C_JIT_DIFF]++;
```
The comment block right above says the class is now unreachable:
```
1279:                         /* KNOWN GAP #2 screen: REMOVED (v2.1.1 wave
1280:                          * 1). wasm_vm.c's load pass now DEPTH-TYPES the
1281:                          * operand stack: a module that could pop an
1282:                          * empty stack rejects at load in BOTH engines
1283:                          * with identical rcs, so the trap-taxonomy
1284:                          * divergence class is unreachable through
1285:                          * admitted modules and every remaining
1286:                          * disagreement gates. */
```

## Why this is a bug
The code contradicts the comment: any interpreter/JIT disagreement where *either* side reports `A_WASM_TRAP_STACK` is classified `known`, counted as `SEC_C_JIT_KSUSP`, and **does not latch the run** (a_sim_work_check gates only `SEC_C_JIT_DIFF`, line 1469). The report prints `ksusp=%llu` but no gate asserts it is zero — so if the depth-typing premise is wrong (a JIT miscompilation that corrupts the operand stack and traps STACK on one side only, or an interpreter stack bug that the JIT exposes), the differential — this workload's sharpest tool for exactly the wasm JIT — silently tolerates the whole class while the comments claim it gates. The "expected zero" accounting the file header promises ("the residual STACK-trap screen stays only as belt-and-suspenders (counted, reported, expected zero)") has no zero-check anywhere.

## Reproduction / trigger
Mutate wasm_jit.c to push an extra value in one branch (a stack-shape bug): the interpreter traps STACK, the JIT computes A_OK — `known=1`, ksusp++, run green. Remove lines 1287-1289 and the same mutation fails the gate.

## Suggested fix
Either delete the screen (trusting the depth-typing premise, as the comment already asserts) or gate it: fail the check when `SEC_C_JIT_KSUSP > 0` outside an explicitly documented transition window.

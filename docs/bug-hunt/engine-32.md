# BUG-32: code-section validation rejects forward function calls — wv_insn bounds call indices by the in-progress ndef
**STATUS: FIXED — v2.1.2 backlog sweep batch 8 (bounds by the declared total — in BOTH the decode pass and the validator's stack-effect pass).**
**Area:** compute | **File:** src/compute/wasm_vm.c:337-341 (with 913-934) | **Severity:** medium

## Code
wv_insn (shared by load-time validation and runtime):
```c
337:     case 0x10:{
338:         if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
339:         if (in->a >= w->nimp + w->ndef) return A_ERR_TOOBIG;
340:         return A_OK;
341:     }
```
sec_code validates each body immediately, counting ndef as it goes:
```c
917:     for (u32 i = 0; i < n; i++){
...
929:         w->ndef++;
...
931:         int rc = wv_validate_body(w, w->nimp + i, off, size, &ent);
```

## Why this is a bug
During body i's validation, `w->ndef` is only i+1 (incremented at line 929
before the validate call). The check at line 339 therefore accepts calls only
to functions 0..i — any call to a function defined LATER in the code section
(function j > i) fails with A_ERR_TOOBIG and the whole module is rejected.
Forward calls and mutual recursion are core, ubiquitous wasm patterns
(toolchains routinely emit a call from body 0 to helper body 1), and the wasm
spec explicitly allows referencing any function index in the funcidx space at
validation time. The runtime (wv_run) uses the same wv_insn, but the final
ndef is complete by then — only the load pass is broken.

## Reproduction / trigger
Minimal module: (type (func)) (func $a (call $b)) (func $b) exported $a —
i.e., body 0 calling function index 1: a_wasm_load returns NULL (TOOBIG)
though the module is fully valid.

## Suggested fix
In wv_insn's call check, use the declared count instead of the running one
(pass the section's total via WVCtx, or validate calls against
`w->nimp + nfunc_decl` by storing the declared total before the loop).

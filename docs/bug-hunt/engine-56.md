# BUG-56: interpreter's untaken `if` (no else) leaks its label — execution runs off the body
**Area:** compute | **File:** src/compute/wasm_vm.c (wv_run's control case 0x02/0x03/0x04, the not-taken branch) | **Severity:** high (wrong execution of spec-legal modules, found by the wave-3 trigger gate's read-conditional module)

## Code (pre-fix)
```c
            } else {
                /* not taken: still push the label so the else-branch's
                 * end pops the right one                                */
                if (w->nlab >= A_WV_MAX_LABELS) return A_WASM_TRAP_STACK;
                w->lab[w->nlab].height  = w->sp;
                w->lab[w->nlab].arity   = e->arity;
                w->lab[w->nlab].target  = e->end + 1;
                w->lab[w->nlab].endpc   = e->end;
                w->lab[w->nlab].is_loop = 0;
                w->lab[w->nlab].is_func = 0;
                w->nlab++;
                pc = e->els ? e->els + 1 : e->end + 1;
            }
```

## Why this is a bug
The pushed label exists for the ELSE case: a false condition jumps INTO
the else branch, and the if's `end` pops the label on the way out. But
for `if` WITHOUT else — `if bt instr* end` is spec-legal, the false
condition exits the block — the jump goes to `e->end + 1`, PAST the end
byte that would pop the label. The label leaks. The next enclosing
`end` (typically the function's own) sees `nlab == lab_base + 2`,
takes its block-end path instead of returning, pops the leaked label
and continues execution PAST the function body — the interpreter then
decodes out-of-bounds body bytes and fails with A_ERR_TOOBIG from the
per-instruction decoder ("validated at load" — the load validation is
fine; the RUNTIME label stack is what broke). The taken path and every
else-carrying if are correct; the corpus (test_edge's ten modules,
test_auth_wasm) never executes an untaken else-less if, which is why
the backlog sweep's engine-34 differential did not catch it.

## Reproduction / trigger (the wave-3 gate, exact)
`tests/test_triggers.c`'s copyz module — the canonical read-conditional
trigger shape:
```wasm
(local.set 2 (call $trig_read (i64.const TB) (local.get 0)))
(if (i64.eqz (local.get 2))     ;; first fire: absent -> TAKEN, works
  (then (drop (call $trig_write ...))))
(i64.const 0)
```
First fire (aux row absent): the then-branch runs, 17 fuel, A_OK.
Second fire (aux row present): the condition is false — per-instruction
trace:
```
pc=14 op=0x04 (if) -> false path, pc := end+1
pc=29 op=0x42 (i64.const 0)
pc=31 op=0x0B (function end)  <- sees the leaked label, does NOT return
decode fail pc=32              <- past the body: A_ERR_TOOBIG
```
The failing commit returns A_ERR_TOOBIG through a_edge_call ->
ADbTrigHook -> a_db_commit — a legal trigger vetoes the write with a
bogus TOOBIG.

## Suggested fix (NOT landed — wasm_vm.c's core is outside the
reactive-data mission's files; BROKERED to the orchestrator for the VM
owner)
```c
            } else if (e->els) {
                /* not taken WITH an else: jump into it; the if's end
                 * pops this label on the way out */
                ... push label ...
                pc = e->els + 1;
            } else {
                /* not taken, NO else: the jump IS the block exit —
                 * no end will run, so no label to push */
                pc = e->end + 1;
            }
```
The gate's modules meanwhile use the spec-identical `if ... else
(empty) end` spelling (engine-56-safe on both paths: the else branch
executes, its end pops the label) — documented in
tests/test_triggers.c's builder comments. Any future corpus additions
should pin the no-else false path once the VM fix lands.

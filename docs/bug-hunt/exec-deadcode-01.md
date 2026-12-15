# BUG-R5: exec.c has dead duplicate SOP_IN handler — maintenance divergence hazard
**Area:** query/exec | **File:** src/query/exec.c:173-179 vs 204-209 | **Severity:** low
**STATUS: FIXED — v2.1.2 release wave: the dead duplicate `case SOP_IN` deleted from exec.c's second switch (unreachable since the e->r-NULL early handler at the head of ev(); the file's own suggested fix). Unreachable code — byte-identity trivially holds; the SOP_IN battery (test_sql's IN shapes incl. 5A's mixed-IN golden) gates the live handler.**

## Code
Two identical SOP_IN handlers exist in the same function:

```c
// Line 173-179: BEFORE `u64 b = ev(e->r, ...)` — the live handler
if (e->op == SOP_IN){
    for (u32 i = 0; i < 16 && e->list[i].name; i++){
        u64 x = strtoull(e->list[i].name, NULL, 10);
        if (a == x) return 1;
    }
    return 0;
}

// Line 204-209: AFTER `u64 b = ev(e->r, ...)` — DEAD CODE
case SOP_IN: {
    for (u32 i = 0; i < 16 && e->list[i].name; i++){
        u64 x = strtoull(e->list[i].name, NULL, 10);
        if (a == x) return 1;
    }
    return 0;
}
```

## Why this is a bug
The `case SOP_IN` at line 204 is unreachable — the `if` at line 173 handles SOP_IN and returns before `ev(e->r)` is called (which would crash on NULL `e->r` for IN-lists). The dead copy is a maintenance hazard: a fix applied to one copy and not the other creates a divergence that manifests if the code order ever changes.

## Suggested fix
Delete the `case SOP_IN` at line 204-209. Or add `case SOP_IN: break;` with a comment pointing to the primary handler.

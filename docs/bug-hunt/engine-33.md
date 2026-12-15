# BUG-33: a_wasm_mem_read/write bounds check `offset + n` wraps in u64
**STATUS: FIXED — v2.1.2 backlog sweep batch 8 (subtractive bound).**
**Area:** compute | **File:** src/compute/wasm_vm.c:1745-1757 | **Severity:** low

## Code
```c
1745: int a_wasm_mem_read(AWasm* w, u64 offset, void* out, u32 n){
1746:     if (!w || !out) return A_ERR_IO;
1747:     if (offset + n > (u64)w->mempages * 65536ull) return A_ERR_TOOBIG;
1748:     memcpy(out, w->mem + offset, n);
...
1752: int a_wasm_mem_write(AWasm* w, u64 offset, const void* in, u32 n){
1754:     if (offset + n > (u64)w->mempages * 65536ull) return A_ERR_TOOBIG;
1755:     memcpy(w->mem + offset, in, n);
```

## Why this is a bug
`offset + n` is u64 arithmetic that wraps: with offset = 0xFFFFFFFFFFFFFFF8
and n = 8 the sum is 0, the check passes, and the memcpy touches
`w->mem + 0xFFFFFFFFFFFFFFF8` — a wild pointer. These are the HOST-side
bridges (the sqludf per-row path and edge reaction hooks copy values in/out
through them), so the offset is host-supplied; any caller computing an offset
from wasm-controlled data (the documented pattern: read the function's result
buffer at the address the module returned) turns module output into an OOB
read/write.

## Reproduction / trigger
A UDF returns i64 -8 as an out-pointer; host code calls
a_wasm_mem_write(w, (u64)(i64)-8, ..., 8).

## Suggested fix
```c
if (offset > (u64)w->mempages * 65536ull || n > (u64)w->mempages * 65536ull - offset)
    return A_ERR_TOOBIG;
```
(subtractive form cannot wrap).

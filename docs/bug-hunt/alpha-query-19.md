# BUG-19: a_jit_compile's fixed 8192-byte arena reserve is smaller than the worst-case kernel it can emit — a long-lived AJit overflows the 4MB mmap at the tail
**Area:** query | **File:** src/query/jit.c:1132 (reserve) vs 789-821/1008-1101 (emitters) | **Severity:** medium-low (arena overflow → SIGSEGV)

## Code
```c
1104: static const size_t JIT_CAP = 4u<<20;
...
1130: int a_jit_compile(AJit* j, const AQuery* q, AJitMode mode, AJitFn* out){
1131:     if (!j || !q || !out) return A_ERR_IO;
1132:     if (j->used + 8192 > JIT_CAP) return A_ERR_BUSY;
1133:     if (jit_unseal(j)!=A_OK) return A_ERR_IO;
```
The emitter has no per-kernel byte budget: the scalar kernel emits at
most IR_MAX=256 instructions, but emit_hybrid2 emits the IR body **four
times** (per lane, jit.c:1075-1091) with the worst-case instruction at
~25 bytes (IR_DIV: mov+xor+mov+test+jcc8+div+mov+jmp8+xor = 25 bytes,
jit.c:377-391):
```
worst case ≈ 4 lanes × 256 IR × 25B  ≈ 25.6 KB   (+ prologue/agg blocks)
```
`Em` writes directly into `j->arena + j->used` (jit.c:1135) with no
bounds checking, and there is no reset API — `j->used` only grows
(jit.c:1160).

## Why this is a bug
The 8192 check is a guess about maximum kernel size, and it is wrong
by ~3x for the hybrid path. Any AJit that lives across many compiles
(cluster.c's per-node `n->jit` — one AJit for the process lifetime —
or any host embedding that reuses one AJit, which the API invites since
a_jit_new mmaps 4MB per instance) eventually reaches the window where
`used` is within 8192 of 4MB. A compile in that window whose kernel
needs more than the remaining bytes writes past the mmap → SIGSEGV /
adjacent-mapping corruption. The failed-compile path is otherwise
clean (seal on failure, jit.c:1155), so the bug is specifically the
mismatch between the fixed reserve and the real worst-case emission.

## Reproduction / trigger
Compile ~500 kernels of ~8KB into one AJit (used ≈ 4MB - 8KB), then
compile a query whose scalar part needs >256 IR with non-pow2 divisions
(a qlang WHERE with ~85 chained `k/3` terms — a 17KB hybrid2 kernel):
`j->used + 8192 <= JIT_CAP` passes and Em writes past the mapping.

## Suggested fix
Size the reserve to the actual worst case, or bound emission:
```c
#define A_JIT_RESERVE  (4096/*code*/ + 4*(IR_MAX*32)/*hybrid 4-lane IR*/ \
                        + 4096/*agg blocks + epilogue*/)
if (j->used + A_JIT_RESERVE > JIT_CAP) return A_ERR_BUSY;
```
(and/or add an `Em` high-water check in the emit loops that aborts with
A_ERR_BUSY when `e->len` crosses the remaining space — the expanded
door already does this with its local buffer and 49152 budget,
jit.c:2191).

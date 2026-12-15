# BUG-4: memory.grow page count addition wraps u32 — undersized allocation then 64KiB-granularity memcpy heap overflow
**Area:** compute | **File:** src/compute/wasm_vm.c:1348-1366 | **Severity:** critical

## Code
```c
1348:         case 0x40:{                                  /* memory.grow        */
1349:             u64 n;
1350:             POP(n);
1351:             u32 want = w->mempages + U32(n);
1352:             u64 old = w->mempages;
1353:             if (want > w->memcap_pages){
1354:                 PUSH(0xFFFFFFFFull);                  /* i32 -1           */
1355:             } else {
1356:                 u8* nm = (u8*)calloc(1, (size_t)((u64)want * 65536ull) + 1);
1357:                 if (!nm){
1358:                     PUSH(0xFFFFFFFFull);              /* documented -1    */
1359:                 } else {
1360:                     memcpy(nm, w->mem, (size_t)((u64)w->mempages * 65536ull));
1361:                     free(w->mem);
1362:                     w->mem = nm;
1363:                     w->mempages = want;
```

## Why this is a bug
`want` is u32 and `w->mempages + U32(n)` wraps modulo 2^32. For
n in [2^32 - mempages, 2^32 - 1], want wraps to [0, mempages-1], passes the
`want > memcap_pages` check, and the else-branch allocates `want*65536+1` bytes
(possibly 1 byte) and then memcpy's the CURRENT `mempages*65536` bytes (up to
16 MiB) into it — a massive heap buffer overflow, from a single wasm
instruction whose argument the module fully controls (edge functions/UDFs are
attacker-supplied modules).

## Reproduction / trigger
Load a module with 1 memory page containing:
`i32.const 0xFFFFFFFF; memory.grow; drop` — want = (1 + 0xFFFFFFFF) mod 2^32 = 0;
calloc(1) succeeds; memcpy of 65536 bytes into the 1-byte buffer. ASan aborts;
without ASan this is a controlled-heap overwrite primitive.

## Suggested fix
```c
u64 want64 = (u64)w->mempages + U32(n);
if (want64 > w->memcap_pages){ PUSH(0xFFFFFFFFull); ... }
u32 want = (u32)want64;
```
Compute in u64 before comparing/allocating.

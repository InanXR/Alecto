# BUG-36: sim_file_write enforces the nblocks bound but real_file_write doesn't — the same call silently extends files on real disks and errors on sim
**Area:** tests/gauntlet/contracts | **File:** src/storage/env.c:177-183 vs 692-706 | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
sim (bounds-checked, loud):
```c
177:     if (block >= f->nblocks){
178:         if (getenv("ALECTO_POOL_VERIFY"))
179:             fprintf(stderr, "[simwrite-fail] file=%s block=%llu nblocks=%llu\n", ...);
180:         return A_ERR_IO;
183:     }
```
real (no bound at all):
```c
692: static int real_file_write(AEnv* e, AFile* f, u64 block, const void* buf){
693:     int fd=(int)(intptr_t)f->impl;
694:     ssize_t r = pwrite(fd, buf, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
695:     if (r != (ssize_t)A_PAGE_SIZE){
...
701:         if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
702:     }
703:     e->io.writes++;
704:     if (block >= f->alloc_top) f->alloc_top = block+1;
705:     return A_OK;
706: }
```

## Why this is a bug
The env contract (env.h's file_grow exists precisely so writes stay inside
nblocks) is enforced by the sim and not by the real env: a caller bug that
writes past `f->nblocks` fails loudly under the simulator and silently
succeeds on real disks (pwrite past EOF extends the file; `f->alloc_top`
even records the extension at 704 as if it were legitimate). Consequences:
- **Tests validate the wrong env**: every storage test runs on sim, so the
  out-of-bounds-write bug class is caught only if someone runs the sim —
  while production (real env) accepts the corruption until the next
  open, where real_file_open's `fstat`-based nblocks recovery (env.c:632-637)
  quietly adopts the over-grown size as the new truth. The COW freelist/GC's
  "blocks at or past alloc_top" ceiling (pool.c:539) then disagrees with the
  file's real extent — the exact family of divergence the sim was built to
  prevent, defeated by the asymmetry.
- `sim_file_read` (163-172) similarly has NO bound check while real_file_read
  fails at EOF — the inverse asymmetry (BUG-33 §4): sim reads out-of-range
  blocks as zeros, real errors. One of the two behaviors is right; the env
  implementations must agree, or every env-level test is testing a
  differently-behaving disk.

## Reproduction / trigger
Open a db on each env kind with nblocks=8; `file_write` block 20. Sim:
A_ERR_IO (with ALECTO_POOL_VERIFY, a loud trace). Real: A_OK, file is now ≥
21 blocks; `fstat` on the next open reports the growth and real_file_open
adopts nblocks=21.

## Suggested fix
Make the real env enforce the same bound: in real_file_write,
`if (block >= f->nblocks) return A_ERR_IO;` (keeping alloc_top tracking).
And add the bound to sim_file_read for symmetry (`if (block >= f->nblocks)
return A_ERR_IO;` or zero-fill by contract — pick one and document it in
env.h so both envs and all harnesses agree).

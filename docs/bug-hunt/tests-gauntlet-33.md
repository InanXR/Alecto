# BUG-33: real_file_read/real_file_write have no EINTR or short-op handling, and probe errno after non-failing returns — partial writes become hard errors, stale errno can misroute the fallback
**Area:** tests/gauntlet/contracts | **File:** src/storage/env.c:675-706 | **Severity:** high

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
```c
675: static int real_file_read(AEnv* e, AFile* f, u64 block, void* buf){
676:     int fd=(int)(intptr_t)f->impl;
677:     u8* p = (u8*)buf;
678:     ssize_t r = pread(fd, p, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
679:     if (r != (ssize_t)A_PAGE_SIZE){
680:         if (errno==EINVAL && ((uintptr_t)buf % A_PAGE_SIZE)){ /* unaligned buf on O_DIRECT */
681:             __attribute__((aligned(A_PAGE_SIZE))) static u8 tmp[A_PAGE_SIZE];
682:             r = pread(fd, tmp, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
683:             if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
684:             memcpy(buf, tmp, A_PAGE_SIZE);
685:             return A_OK;
686:         }
687:         if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
688:     }
689:     e->io.reads++;
690:     return A_OK;
691: }
692: static int real_file_write(AEnv* e, AFile* f, u64 block, const void* buf){
693:     int fd=(int)(intptr_t)f->impl;
694:     ssize_t r = pwrite(fd, buf, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
695:     if (r != (ssize_t)A_PAGE_SIZE){
696:         if (errno==EINVAL && ((uintptr_t)buf % A_PAGE_SIZE)){
697:             __attribute__((aligned(A_PAGE_SIZE))) static u8 tmp[A_PAGE_SIZE];
698:             memcpy(tmp, buf, A_PAGE_SIZE);
699:             r = pwrite(fd, tmp, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
700:         }
701:         if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
702:     }
703:     e->io.writes++;
704:     if (block >= f->alloc_top) f->alloc_top = block+1;
705:     return A_OK;
706: }
```

## Why this is a bug
1. **No EINTR retry**: pwrite/pread interrupted before writing anything return
   -1/EINTR; both functions convert that to A_ERR_IO. The WAL/page-write
   callers treat A_ERR_IO as a hard failure (pool marks the write failed; the
   gauntlet's nodes poison on it). Under the gauntlet's own kill-cadence (SIGKILL
   storms arriving at the process group, profiler signals) a spurious write
   failure is a fabricated I/O error — the exact "5 nodes die mid-fsync"
   scenario can be self-inflicted by a signal, not the disk.
2. **Short writes are not completed**: a pwrite that transfers 0 < r < PAGE
   (legal for O_DIRECT at ENOSPC boundaries and for regular files after
   EINTR-mid-write) fails the `!= A_PAGE_SIZE` check and returns A_ERR_IO
   with the tail untransferred and un-retried — a *partial* durable write is
   reported as a *failed* one, but the first r bytes ARE on disk (torn write
   with no retry and no warning). Same for short reads.
3. **Stale errno probe**: `errno==EINVAL` is only meaningful when r == -1.
   For r >= 0 (short write/read) errno is leftover from an unrelated prior
   call; if it happens to be EINVAL and the caller's buffer is unaligned, the
   code re-runs the whole op through the static tmp buffer (harmless) — but if
   it's EINVAL with an *aligned* buffer and the true failure was ENOSPC, the
   error is still just A_ERR_IO, losing the errno entirely (no mapping to
   A_ERR_NOMEM/ENOSPC class; e->io counters also skip failed ops, so io
   statistics diverge from the sim env's counting on the same failure).
4. **Contract divergence with sim**: sim_file_read returns A_OK with zero-fill
   for any block (env.c:163-172 has no bounds check); real_file_read returns
   A_ERR_IO for any block whose pread lands at EOF (r==0) — callers validated
   against the sim (e.g. WAL tail reads of grown-but-unwritten regions) work
   under sim and hard-fail on real disks.

## Reproduction / trigger
(a) strace the gauntlet driver, send SIGSTOP/SIGCONT pairs during the load
loop: any pread/pwrite interrupted at the wrong moment returns EINTR → A_ERR_IO
→ poisoned node ("driver: node poisoned (fail-stop)") with a healthy disk.
(b) Write a page to the last block of a nearly-full filesystem with 2 KiB
free: short pwrite → A_ERR_IO, first 2 KiB durable — silent torn page.

## Suggested fix
Wrap both with a retry loop: `for(;;){ r = pread/pwrite(...); if (r ==
(ssize_t)PAGE) break; if (r < 0 && errno == EINTR) continue; if (r >= 0 &&
r < PAGE){ advance buf/offset by r; continue; } return map_errno(errno); }`
Keep the EINVAL unaligned-buffer fallback only for r < 0. Map errno to the
error class (ENOSPC→A_ERR_TOOBIG/NOMEM etc.) and count the io op even on
failure to match the sim.

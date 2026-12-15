# BUG-40: JIT emit/seal failures leave the W^X arena writable — already-published kernels stay RW while live
**Area:** sim/query (vector JIT) | **File:** src/query/jit_vec.c:582-591, 600-609 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
582:     if (jv_open_rw()!=A_OK) return A_OK;      /* arena now PROT_READ|PROT_WRITE */
583:     if (jv_used + JV_EMIT_CAP > JV_ARENA_CAP) return A_OK;
584:     u8 buf[JV_EMIT_CAP];
585:     Em e = { buf, 0, JV_EMIT_CAP };
586:     if (jv_emit_rabitq(&e, dim, rank_bits)!=A_OK) return A_OK;   /* <-- no re-seal */
587:     memcpy(jv_arena + jv_used, buf, e.len);
588:     if (jv_seal()!=A_OK) return A_OK;         /* <-- seal failed: stays RW */
```
(same shape in `a_jit_vec_f16`, 600-609; `jv_open_rw` at 324-338 unseals with `mprotect(PROT_READ|PROT_WRITE)`).

## Why this is a bug
The file's own contract (lines 79-84) is a "strict W^X flip": executable kernels must never be writable. But every early-return *after* a successful `jv_open_rw()` — emit failure (586), the capacity check (583, which runs after the open), and a failed `jv_seal()` (588) — returns with `jv_sealed == 0`, i.e. the whole 1 MiB arena holding **previously emitted, still-handed-out kernels** remains PROT_READ|PROT_WRITE. A failed `mprotect` in jv_seal is precisely the degraded-environment case (the header documents mprotect failure as a supported fallback), and under that condition the arena is permanently writable for the rest of the process. Any stray write (buffer overflow elsewhere, a corrupted Em pointer in a future emitter change) can now silently patch live executable kernels — the exact class W^X exists to prevent, in a JIT whose emitters already shipped one operand-swap bug.

## Reproduction / trigger
Make the second emit fail (e.g. dim such that `jv_em_ok` trips — or stub `jv_seal` to return A_ERR_IO): after `a_jit_vec_rabitq(...)` returns with *fn set from the FIRST call, `/proc/self/maps` shows the arena `rw` (not `r-x`).

## Suggested fix
Route every post-open failure through a cleanup that re-seals:
```c
if (jv_emit_rabitq(&e, dim, rank_bits)!=A_OK){ (void)jv_seal(); return A_OK; }
```
and likewise for the capacity check (move it before `jv_open_rw`) and the seal-failure return.

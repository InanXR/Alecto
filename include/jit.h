/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_JIT_H
#define A_JIT_H
#include "qlang.h"

/* Hand-rolled native x86-64 JIT for AlectoQL predicates and aggregations.
 * The AST compiles to an SSA-style IR, gets a linear-scan register
 * allocation, and is emitted as raw opcode bytes into an mmap arena that
 * flips PROT_READ|PROT_WRITE -> PROT_READ|PROT_EXEC (strict W^X). No LLVM,
 * no external assembler: every machine byte is emitted by this file.
 *
 * Kernel ABI (SysV):  void kernel(const u64* keys, const u64* vals,
 *                                 u64 n, AQOut* out)
 *
 * Modes:
 *   SCALAR — pure emitted scalar loop (works everywhere)
 *   SIMD   — AVX2: filter predicates evaluated 4xu64 lanes at a time over
 *            the packed page layout (256-bit VEX encodings emitted by hand);
 *            any conjunct containing % / * drops to a scalar sub-block for
 *            the surviving lanes (two-phase hybrid).
 *
 * Rows are (k,v) u64 pairs in separate packed arrays (SoA) — the exact
 * layout of B+Tree leaf pages, so the JIT runs directly over page memory. */

typedef struct AJit AJit;

typedef enum { AJIT_SCALAR, AJIT_SIMD, AJIT_AUTO } AJitMode;

/* alpha ARM64 wave item 6: the arch probe. X86_64 = the AVX2 emitter
 * (this file's original path), AARCH64 = the NEON word emitter
 * (src/query/jit_a64.c + jit_vec_a64.c), INTERPRETER = anything else
 * (no native emission; callers stay on the interpreter). */
typedef enum { A_JIT_X86_64, A_JIT_AARCH64, A_JIT_INTERPRETER } AJitArch;
AJitArch a_jit_arch(void);

struct AJit {
    /* item 12: TWO views of one arena. `arena` is the EXECUTABLE view
     * (RX): every AJitFn entry points into it. `wmap` is the WRITABLE
     * view (RW) of the same pages — all emission and every stencil
     * copy goes through it. Strict W^X holds at every instant (the
     * executable mapping is never writable; no mprotect flips, whose
     * exec-range TLB/IPI flush measured at ~33us/pair on this 8-core
     * box — the cost that kept compile_quick at 14us instead of the
     * ~5us class). wmap == arena on the fallback single-map (a sealed
     * MAP_PRIVATE arena, the pre-item-12 flip discipline). */
    u8* arena;                      /* the RX view (entries live here) */
    u8* wmap;                       /* the RW alias (emission)          */
    size_t cap, used;               /* exposed for tests */
    int   dual;                     /* 1 = the two-view arena is live */
    void* st;
};
typedef struct AJitFn {
    void* entry;            /* call as void(*)(const u64*,const u64*,u64,AQOut*) */
    AJitMode emitted;
    size_t code_bytes;
} AJitFn;

int  a_jit_has_avx2(void);
int  a_jit_has_avx512(void);
AJit* a_jit_new(void);
void a_jit_free(AJit*);

/* returns A_OK + handle, or negative error (caller falls back to interp) */
int  a_jit_compile(AJit*, const AQuery* q, AJitMode mode, AJitFn* out);

static inline void a_jit_call(AJitFn* f, const u64* keys, const u64* vals, u64 n, AQOut* out){
    /* object pointer -> function pointer is a GNU extension; the union
     * reinterp is the portable spelling (C17 6.5.2.3/3, common initial
     * sequence practice used by POSIX dlsym consumers) */
    union { void* o; void (*fn)(const u64*, const u64*, u64, AQOut*); } u;
    u.o = f->entry;
    u.fn(keys, vals, n, out);
}

/* alpha-query-18: the REAL overread contract. The vectorized kernels
 * load 4 rows (32 bytes) at [rowbase + rowidx*8]; for a FULL leaf
 * (to == A_MAX_KV == 254) the last block reads vals[252..255] — 16
 * bytes PAST the APage (pool.h lays keys at body[0..2032) and vals at
 * body[2032..4064): the vals array ends exactly at the page end, so a
 * leaf page provides ZERO readable bytes past it within the page). The
 * loaded lanes are masked off by the validity mask (results are
 * correct); what the stray bytes actually hit is the following memory:
 * exec.c's star buffers are allocated with an explicit +4 pad for
 * exactly this, but the PAGE path stays safe only by the pool's
 * incidental layout (APage is the first member of ASlot and the slots
 * array is contiguous — the overread lands in the slot's own metadata,
 * and past the array at the very last slot: an ASAN heap-buffer-
 * overflow waiting to fire, and a segfault under any future pool
 * layout change). FIXED (the brokered half landed): ASlot now carries
 * a 32-byte jit_tail_pad — any 32-byte read past a full leaf page
 * stays inside the slot's own storage BY CONSTRUCTION. The masked
 * lanes are correct AND the memory they touch are owned.
 *
 * v2.1.3 (alpha P3) note: the kernels stay byte-agnostic — the pool
 * DECODES coded pages at pin, so the (keys, vals) pointers above are
 * always the expanded plain arrays. The contract covers BOTH forms: a
 * full coded leaf (n == A_MAX_KV_EXP == 508) ends its vals exactly at
 * the expanded page end (overread -> the pad); a raw full leaf ends
 * at +4064 inside the page buffer's own tail. One form-branch in the
 * an_vals accessor (pool.h) resolves the two layouts — jit.c never
 * branches on page form. */
void a_jit_pad_hint(size_t rows_bytes);

/* ============ 0.0.2 item 12: the copy-and-patch stencil JIT ==============
 * THE DESIGN (Xu/Kjolstad lineage, zero-dep spelling): a LIBRARY of
 * precompiled operator stencils is emitted ONCE per AJit through the
 * existing Em emitter (the scope note's "emitted via the existing
 * emitter machinery" — no LLVM, no external templates; every stencil
 * byte is produced by this tree's C17). Per query, compilation is
 * COPY-AND-PATCH: memcpy the head/conjunct/aggregate/tail pieces into
 * the arena and patch the recorded holes (condition-code bytes, 32/64-
 * bit immediates, disp8 slots, cross-piece rel32 jumps) — a handful of
 * small memcpys plus ~20 hole writes, ~5µs class, so EVERY query in
 * the flat conjunctive grammar compiles with no heat threshold.
 *
 * THE TIER LAW: a_jit_compile_quick(n_hint) is the adaptive tier's
 * front door (item 13's caller picks it for short scans; the full
 * vectorizing cascade stays the long-scan tier and keeps the >=1B
 * rows/s gates). a_jit_compile's behavior is UNCHANGED — every
 * existing caller, bench and byte-gate runs the exact same kernels as
 * before this item.
 *
 * THE EQUIVALENCE LAW carries: the stencil kernels answer bit-for-bit
 * what interp.c answers (test_jit_expand's stencil differential + the
 * same fuzz generator); qlang.h's arithmetic laws (u64 wrapping,
 * x/0==0, unsigned compares) hold in every patched piece.
 *
 * Stencil grammar (outside -> the full cascade, correct, just slower):
 *   conjunct (<=4, AND-combined):  col CMP col | col CMP const |
 *     col ARITH const32 CMP const32 (ARITH = + - &pow2-mask, i.e.
 *     also col % pow2) | (k+v) & mask32 CMP const32 (i.e. (k+v)%pow2)
 *   aggs (<=8): SUM/AVG/COUNT/MIN/MAX over k or v; star capture yes.
 *   limit: uncapped only (the interpreter owns caps, the kernel law). */
int  a_jit_compile_quick(AJit*, const AQuery* q, u64 n_hint, AJitFn* out);

/* stencil tier counters (a_jit_xstat's discipline): 0 = stencil
 * compiles, 1 = grammar fallbacks to the full cascade, 2 = bytes
 * copied, 3 = holes patched. Reset with the xstat reset. */
u64  a_jit_stencil_stat(u32 idx);
#endif

# ALPHA-ARM64-JIT — the ARM64 emitter wave

The operator's ARM64 plan, as landed. The IR (expression lowering,
linear-scan regalloc, vectorization planner) is arch-independent and now
lives in `include/jit_ir.h` — included by both emitters, each owning an
internal-linkage copy exactly as before the extraction. The x86-64
emitter (`src/query/jit/jit.c`) is byte-identical in behavior; the A64 word
emitter (`src/query/jit/jit_a64.c`, `src/query/jit/jit_vec_a64.c`) consumes the
same IR and emits fixed 4-byte A64/NEON instructions — no VEX/REX/ModRM/
SIB, u32 words with fixed bit fields.

## The six items

1. **The A64 scalar emitter** (`src/query/jit/jit_a64.c`): `EmA64 {u32* p;
   size_t n, cap}` with `em64_ok` bounds; helpers add/sub/subs/and/orr/
   eor/lsl/lsr/mul=MADD-XZR/udiv/cmp=SUBS-XZR/csel/ccmp/cset/ldr/str
   (imm12 hardware-scaled)/bl/ret/b.cond. Register map: x19=keys,
   x20=vals, x21=n, x22=out, x23=rowidx, x24=nmatch; scratch x0-x7;
   predicate vregs x8-x15 (the linear-scan pool); xzr=x31.
2. **CSEL/CCMP/CSINC conditionals**: CSET is the one-word setcc+movzx;
   IR_MOD closes the x/0=0 law branchless (`cmp b,0; udiv; msub; csel
   xzr`) — A64's divide does not trap, ev()'s law is native.
3. **The NEON paths**: 128-bit 2xu64 lanes (the honest gap: the outer
   loop doubles vs AVX2's 4 lanes). AND/ORR/EOR/ADD/SUB map 1:1; BSL for
   the blend; unsigned compares are NATIVE (CMHI/CMHS — no sign-bias
   dance); **VMOVMSKPD has no NEON equivalent** — the hybrid extracts
   each lane with `MOV Xn, Vd.D[i]` + TBZ (2-3 words where AVX2 needs
   1). The fullvec count rides all-ones masks (ADD + NEG at the reduce).
   RaBitQ (`src/query/jit/jit_vec_a64.c`): the plan's VCNT+VADDV mapping
   was evaluated and REJECTED with reason — CNT's u8-lane popcounts
   overflow at A_VEC_MAX_DIM (192 blocks x 8 bits > 255 per u8 lane);
   the pop rides CMTST lane masks + USHR #31 (integer, order-free).
   The f16 rerank uses FCVTL/FCVTL2 — one instruction where the x86
   kernel needs the 2^112 magic; the plan's native-fp16 FCMP idea was
   evaluated and REJECTED: f16-native arithmetic rounds at f16 precision
   and would break the frozen bit-identity contract with the C
   reference. FCVTL is armv8.0 baseline — the kernels run on any
   AArch64; `-march=armv8.2-a+fp16` only widens what the C build may
   use.
4. **W^X + I-cache**: `__builtin___clear_cache(arena, arena+cap)` after
   emit, BEFORE `mprotect(PROT_EXEC)` — in `jit_seal` (jit.c) and
   `jva_seal` (jit_vec_a64.c). The #1 gotcha, honored at both seal sites.
5. **The kernel ABI**: AAPCS64 — the C call already lands args in
   x0-x3; STP/LDP pair prologue/epilogue (x29,x30 / x19,x20 / x21,x22 /
   x23,x24) plus the AAPCS64 d8-d15 callee-save pairs where vector
   register pressure squats the callee-saved bank (see the bug ledger).
6. **Build + detection + the differential**: `a_jit_arch()` returns
   X86_64 / AARCH64 / INTERPRETER; non-x86 non-aarch64 hosts reject
   compile and stay on the interpreter. The Makefile gains the
   `aarch64` cross target (aarch64-linux-gnu-gcc, static, single job)
   and `aarch64-check` (qemu-aarch64 user-mode — the sanctioned
   intermediate gate: slower than native, byte-exact).

## The gates

- **THE ENCODING GATE** (`tests/core/test_jit_a64.c`, wired into
  WAVE_TESTS): 147 canned emitter cases -> emit -> `objdump -d` ->
  assert the disassembly matches, one gate per helper; plus six query
  kernels and two vec kernels disassembled word-for-word with no
  undefined encodings. Runnable on the x86 host; SKIPs loudly where no
  A64-capable objdump exists.
- **The runtime differential** (`__aarch64__` only): interpreter vs JIT
  over 10 fixed + 600 fuzz queries + the star append path — nmatch and
  every aggregate byte-identical; the NEON rabitq (6 dims x 4 ranks)
  and f16 (6 dims x 3 metrics) kernels bit-identical to the frozen C
  reference.
- **The x86 byte-identity law**: test_tx 7,859,429/7,859,429 identical;
  selftest 15/15 (the 14 originals untouched + jit_arch); test_jit_expand,
  test_qcorrect byte-identical; test_vector_v2 identical modulo wall-clock
  lines.

## The bug ledger (found by the gates, fixed in-flight)

1. **The back-patch mask typo** (`v_patch_bcond`): the 19-bit imm19
   field masked with 0x7FFFFF (23 bits) — negative rel's bits 19-22 rode
   the <<5 into opcode bits 27:24; b.ne -19 emitted 0x5FFFFDA1
   (undefined encoding, SIGILL under qemu). Caught by the encoding
   suite's regression case on its first run. The 05:49 predecessor fix
   had one F too many; the suite exists precisely to catch this class.
2. **The AAPCS64 d8-d15 violations**: the rabitq register map put the
   S/P accumulators in v8-v15 (the callee-saved bank) with no prologue
   save — the first differential's phantom "c" values were the test's
   own locals read back out of smashed d-registers. Fixed: rabitq saves
   d8-d15 (4 STP/LDP D-pairs, frame 80 -> 144); the f16 kernel remaps
   entirely into caller-saved v16-v21 (stays a legal zero-frame leaf);
   the fullvec/hybrid query kernels save d8-d15 in the shared
   prologue/epilogue (frames 128/192).
3. **The s10/v10 alias collision**: the rabitq scalar tail used s10 as
   its mbar scratch — s10 IS v10 lane 0, and v10 is the P(0) pop
   accumulator. The accS block's mb load (emitted before the P-reduce)
   smashed the pop lane; ADDV then float-summed mb's bits as the pop
   (mb=1.0f gave pop=0x3F800000). Found by gdb-under-qemu
   single-stepping after the crafted-input bisection isolated it to
   "any case with a nonzero plane byte". x86 never sees this class:
   SysV keeps scalar scratch in GPRs, away from the ymm bank; AAPCS64's
   S-registers ARE V-register lanes. The mbar scratch moved to s20
   (RQ_BYTE, dead past the loop).
4. **FFP-contract** (a law, not a bug): aarch64 gcc defaults to
   -ffp-contract=fast and would fuse a*b+c into FMADD in the frozen C
   reference kernels, breaking their op-for-op rounding against both
   the hand-emitted kernels and the x86 baseline that froze them. The
   cross path compiles with -ffp-contract=off; a native aarch64 `cc`
   gets the flag auto-added by the Makefile's dumpmachine probe
   (inert on x86-64).

## Status at v0.0.1-prealpha (item 64)

**PENDING-ARM-HARDWARE.** The qemu-aarch64 differential (`make
aarch64-check`: the 147-case encoding suite + the 10 fixed + 600 fuzz
interpreter-vs-JIT differential + the NEON kernel bit-identity matrix)
is the standing gate and is re-verified at this tree. No ARM silicon
exists on this box; the runbook below stands for the day it does.

## The ARM-box runbook (the real differential — PENDING HARDWARE)

Any AArch64 Linux box with gcc and binutils:

    git checkout <this-wave>; make -j$(nproc) && bin/test_jit_a64

That single binary runs, in order: the 147-case objdump encoding suite,
the eight structural kernel gates, the 610-query interpreter-vs-JIT
differential, the star append check, and the NEON-vs-C-reference
rabitq/f16 bit-identity matrix — natively, at full speed. `make check`
then runs the whole battery on the ARM box (every wave binary,
machine-law caps included). No qemu, no cross toolchain needed on the
box itself.

For the performance item (>=0.80x gcc, >=800M rows/s target): the JIT
bench comparison is `bin/alecto-jit bench` (the x86 baseline's harness)
— run it on the ARM box for the honest scalar/vector/AVX2-vs-NEON gap
table; the 2-lane honest gap puts the vector kernels at ~half the AVX2
per-iteration width by construction.

## The machine law, as observed on this box

Single-job `nice -n 19` builds; `ulimit -v 2000000` + `timeout` on
every gate; no parallel heavy processes (the wave's builds serialized
behind the sibling agents'); free-memory checked before each heavy leg.

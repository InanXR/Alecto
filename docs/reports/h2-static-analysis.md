# H-2 item 50 — the static analysis battery: census + dispositions

**Agent:** H-2 · **Base:** 2adbc8c + the sweep/flags/EBR landings
**Tools:** Coccinelle 1.3.0 (spatch) + sparse 0.6.4 — dev-tools, installed
system-wide, never a compile or link input of any product binary
(zero runtime dependency by construction).

## THE RULE SET (scripts/coccinelle/, committed)

| Rule | Class | Shape |
|---|---|---|
| `unchecked_alloc.cocci` | alloc → deref with no NULL check at first use | python-callback reporting; the honest bound stated in the rule: no dataflow past first use |
| `memcpy_sizeof_ptr.cocci` | sizeof(pointer-arg) as copy length — the 8-byte smash | transformation-diff channel |
| `free_use.cocci` | adjacent use-after-free | AST-adjacent by design: `...` follows CFG back-edges, so a loop-body free matches itself one iteration later — the wal.c false positive that set the rule's shape; distance cases are the runtime EBR/poison layer's job |
| `double_free.cocci` | adjacent double free | same adjacency law |
| `snprintf_fit.cocci` | snprintf into a fixed buffer with a size arg that is not sizeof(buf) | broad match + python disposition: sizeof(buf) forms silenced, everything else reported |

## THE RUNNER (scripts/static-analysis.sh + `make static-check`)

Machine-law compliant (refuses at load >= 3.0 like every gate runner).
Findings land in build/static/findings.txt; the committed census is
scripts/static-analysis-census.txt; `--check` fails on any live
finding not in the census (new findings cannot appear silently — they
must be fixed or gain a disposition line) and on census lines the tree
no longer produces (stale dispositions are pruned with their code).

## THE CENSUS + DISPOSITIONS

### FIXED (real findings, this wave)

- **The plain-integer-NULL class (20 sites):** `strtoull(x, 0, base)`
  with literal 0 as endptr (sim_vals.c ×10 (src + tests), check.c ×3, cluster.c ×3,
  blob.c ×2, db.c, raft.c ×2 incl. the `(u64)-1` KWATCH forms) and
  jit.c:1645's `const u32 *h_cc = 0, ...` chain — all now NULL.
  Behavior-identical (NULL == 0); sparse's class is zero tree-wide.

### DISPOSITIONED (classes, not defects)

- **~80 "symbol was not declared, should it be static"** — the tree's
  DOCUMENTED internal test/debug surface: extern symbols consumed by
  tests/benches via local extern decls (the a_realtime_conn_test_conn
  pattern: a_wjit_*, a_simw4_*, a_vec_*, g_pgwire_* counters, ...).
  Deliberately NOT silenced by flag: a new member of the class still
  shows up in a census diff instead of hiding behind -Wno-decl.
- **~40 "cast truncates bits from constant value"** — two sub-classes:
  alecto.h's A_MAGIC fourccs split through the LE-serializer inline
  helpers (a_put_le16/32 store constant magic bytes — the narrowing IS
  the operation, pinned by wire tests), and wasm_jit.c's wj_rex REX-
  prefix folding (sparse constant-folds the int ternary chain's high
  bits; runtime values are 0x40-0x4f by construction, pinned by the
  JIT differential batteries).
- **8 RWF_* "preprocessor token redefined"** — kernel-header vs glibc
  duplication (RWF_SYNC/RWF_NOWAIT/...) on the io_uring path; system
  header noise, not this tree's code.

### THE RULES' OWN FINDINGS

- unchecked_alloc: zero hits on the tree (the E0010 campaign's law
  holds at the source level too).
- memcpy_sizeof_ptr: zero hits.
- free_use / double_free (adjacent forms): zero hits.
- snprintf_fit: zero hits — every snprintf into a fixed buffer in
  src/ carries sizeof(buf).

## GATE

`scripts/static-analysis.sh --check`: census exact — every live
finding dispositioned, no stale census lines. Numbers in the wave
report.

## R-2 addendum (0.0.2 W7 item 61/63 — the release-tree census)

The H-2 census (188 lines) was generated at the H-2 landing; later
feature waves (O-2, F-2) shifted source line numbers and added
findings, and F-2's `src/index/fts/fts.c` added `#include <immintrin.h>`
(the compiler's own header), which makes sparse 0.6.4 parse system
AVX-512FP16 intrinsics it does not understand and emit
`/usr/lib/gcc/.../avx512fp16intrin.h` parse-error lines. The release
tree's reorg moved paths and the LICENSE header sweep shifted every
line number, so the census was regenerated at the final tree:

- **292 lines** = the H-2 dispositioned classes (extern test/debug
  symbols, constant-magic cast truncations, system-header RWF_*
  redefinitions, the `/usr/include` noise) at their current
  paths/lines + the new system-header class from `immintrin.h`
  (146 `/usr/lib/gcc/.../avx512fp16intrin.h` lines + the one
  `note: in included file (through .../immintrin.h)` line).
- **No new source-code finding class**: a normalized message-class
  diff against the H-2 census shows zero new warning messages — every
  source finding is in a previously dispositioned class (the ~80
  extern symbols including the newly added O-2/G-2/F-2 entries, and
  the constant-magic casts).
- **Disposition of the immintrin class**: system-header parser noise
  (same class as the RWF_* redefinitions): sparse parses the compiler
  header pulled by `fts.c`'s SIMD guard; the native release build
  (`-Werror -pedantic -Wconversion -Wsign-conversion`) is clean and
  the battery gates the FTS SIMD path at runtime. Not silenced by
  flag — recorded in the census so a new member still shows up in a
  census diff.
- `scripts/gates/static-analysis-census.txt` is exact at the release
  tree (`make static-check` green); the census travels with the moves
  in each move-set commit.

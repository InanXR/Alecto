# β-1 WAVE BRIEF — Q-2: QUERY 2.0 (items 12-23)

**Base:** v0.0.1-alpha + closeout (`bfeb852` is the freeze). **Plan of
record:** docs/design/V0.0.2-PLAN.md (binding). **License:** every
commit rides the frozen BSL 1.1 + Alecto Additional Use Grant.

## THE MISSION

Query 2.0: the execution engine rebuilt to the SOTA-competitive
targets — copy-and-patch compilation at ~5µs, full-plan fusion,
morsel parallelism, the SQL:2023 surface, and B3 closed. Twelve items.

## THE ITEMS (gates are the plan's, verbatim)

| # | Item | Gate |
|---|------|------|
| 12 | Copy-and-patch stencil JIT: precompiled operator stencils, ~5µs compiles — every query compiled, no heat threshold. **Scope note 1: the stencils are C17-compiled artifacts of this tree — no LLVM, no external templates; emitted via the existing emitter machinery or hand-written prologue/epilogue patterns** | JIT-to-first-row <50µs; 1000 distinct queries/s sustained |
| 13 | Adaptive execution tiering (Kohn/Leis/Neumann) + prepared-statement plan cache keyed by SQL text hash — **the alpha's read-path fix 1 remainder** | repeat-query latency −40% vs parse-every |
| 14 | B3 completion: codegen quality pass with the stencil path | 0.82× → ≥0.90× gcc -O3 on the roofline harness |
| 15 | Full-plan fusion: compiled scan→filter→probe→aggregate pipelines, registers across operators (the HyPer/Umbra data-centric move) | 3-join+GROUP BY ≥3× interpreter; ≥1B rows/s retained |
| 16 | Morsel-driven parallelism for all operators: fixed-size morsels, work-stealing (Leis '14) | ≥6× on 4 workers for JOIN+GROUP BY (not just scans) |
| 17 | Window functions: ROW_NUMBER/RANK/DENSE_RANK/LAG/LEAD + aggregate frames (segmented sort) | qcorrect suite; frames verified vs oracle |
| 18 | Recursive CTEs: worklist semantics, depth cap, cycle guard | graph walk queries correct + capped |
| 19 | GRACE hash join (Kuiper, PVLDB 18): spill-capable, main-memory-tuned | 10M×10M join completes within VA caps |
| 20 | SQL:2023 subset: REGEXP_LIKE, JSON ops expansion, DISTINCT ON, aggregate FILTER | parser conformance tests |
| 21 | **LANDS FIRST (scope note 3): plan-node registry — new nodes register, executor dispatch table-driven. β-2's geo/ts/columnar stores plug in WITHOUT touching exec.c** | geo/columnar/ts nodes added without exec.c edits (proven by the next wave) |
| 22 | Cardinality feedback: execution-observed rows correct estimates (no ML) | EXPLAIN est. error −50% on repeat workloads |
| 23 | EXPLAIN ANALYZE 2.0: per-operator actual rows/time + plan JSON | byte-law on plain EXPLAIN preserved |

## FILES (yours alone)

src/query/ (jit.c interp.c sql.c plan.c exec.c parallel.c session.c +
jit_vec*.c jit_a64.c) + include/jit.h jit_ir.h plan.h exec.h sql.h
session.h interp.h + cmd/alecto_jit.c. THE SEAM: S-2 lands the
zone-map page-header struct in its first commit — your jit.c consults
it READ-ONLY for zone-map pruning (item 5's consumer). No
src/storage/ edits; needs land via the seam or the report's broker
list.

## THE LAWS

- Zero-dep C17 `-Werror -pedantic`; the machine law in full; 4 agents
  max machine-wide.
- **Byte-identity**: test_tx 7,859,429 and test_sql 3,142 at every
  behavior-neutral landing. Item 23's JSON out and the new SQL
  surface are feature outputs gated by their own laws; plain EXPLAIN's
  byte-law is PRESERVED (the item's own gate).
- **The interpreter-vs-JIT equivalence is the alpha's deepest gate —
  every new compilation path (12, 14, 15) extends it**: the
  differential batteries (test_jit_expand, test_qcorrect, the alecto-jit
  fuzz) stay green at every landing; the copy-and-patch path runs the
  same oracles.
- **The closeout's comment census is sacred**; audit-tests/audit-knobs
  at landing; every item landed or deferred with its written reason.

## GATES

selftest 15/15; test_tx 7,859,429; test_sql 3,142; test_qcorrect
4,080; test_jit_expand 1,006; test_jit_a64 all gates (the qemu
differential at the wave boundary — the ARM-silicon standing gate);
test_pgwire 251,147 + pgwire_prod 4,857 (item 13's cache must not move
wire bytes); the interpreter×JIT fuzz campaigns for the new paths.

## REPORT

The per-item table, every gate's number, byte-identity verdicts, the
equivalence-campaign counts, machine-law compliance, honest
attribution. The orchestrator fetches from your clone.

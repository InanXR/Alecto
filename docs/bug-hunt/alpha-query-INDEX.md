# Alpha query-layer second-pass audit — INDEX
**Date:** Dec 12, 2026 | **Tree:** ~/Documents/Projects/Alecto @ v2.1.2 post-fix state
**Scope:** src/query/plan.c, exec.c, interp.c, session.c, jit.c (+ parallel.c
via the census/pev/jit interaction questions). WIP exclusions honored
(consensus/, wal.c, pool.c, db.c, alectod.c, http.c, pgwire.c, vpage.c, blob.c).
**Method:** full-file reads, then targeted differential probes compiled against
the tree's existing build objects (no source touched, no test binaries run);
probes preserved at /tmp/alecto-qa-probes/ with a link line in each header.
Execution was halted by resource constraint partway — findings marked
[PROVEN] carry recorded probe output; the rest are code-proven by line-level
tracing.

## Findings (30)

| # | File | Severity | Title | Proof |
|---|------|----------|-------|-------|
| 01 | exec.c:1710 | high | P_AGG_HASH emits spurious (0,agg) row for empty grouped input | [PROVEN] probeA: P_AGG 0 rows, P_AGG_HASH 1 row (0,0), parallel 0 |
| 02 | jit.c:1057 | high | hybrid2 hardcodes vec stack limit 11; deep exprs alias pooled consts — silent wrong rows | [PROVEN] interp 2625 vs jit 2630 (d=9); fullvec-fallback interp 7991 vs jit 8000 |
| 03 | jit.c sx_emit family | high | expanded-JIT (a_jit_compile_sql) mis-evaluates compound predicates; 5/348 random shapes, incl. 512-vs-0 inversions | [PROVEN] fuzz diff, 5 recorded trees |
| 04 | plan.c:1309 | high | split_and silently drops WHERE conjuncts beyond 32 (sql.c fix was desugar-only) | [PROVEN] 40-conjunct parse OK; 8 dropped |
| 05 | sql.c:1387 | high | IN-subquery synthetic CTE "__sq%u" collides with user CTE names — wrong relation joined | [PROVEN] `WITH __sq1` collision |
| 06 | exec.c:1466 | medium | P_JOIN branch tests raw kind — hint bit turns working plan into A_ERR_CORRUPT | [PROVEN] unhinted rc=0/3 rows vs hinted rc=-3 |
| 07 | qlang.h:34 / interp.c / jit.c | medium | documented LIMIT unimplemented in every engine; cluster scan returns uncapped nmatch | [PROVEN] `LIMIT 3` → matched=100000 |
| 08 | cmd/alecto_jit.c:36-57 | low | cmd_run never wires star buffers — SELECT * prints no rows | [PROVEN] run output |
| 09 | exec.c:862,1112; parallel.c:357,1011 | medium | paired-realloc OOM path: dangling old ptr + leak → double free in cleanup | code |
| 10 | plan.c:1839,1900 | med-low | a_plan_explain switches raw kind — blank EXPLAIN for hinted plans (violates plan.h law) | code |
| 11 | plan.c:1505,276-282 | low | window spec copies (pe2/oe2) + negate_key's ke leak on NOMEM paths | code |
| 12 | plan.c:750-801 | medium | try_vector ignores ORDER BY DESC — vector DESC silently returns closest rows | code |
| 13 | plan.c:711-740 vs fts.c:287 | medium | private FTS tokenizer diverges from a_fts_tokenize ('_' split, 63-byte truncate vs 64-byte chunk) — MATCH silently misses | code |
| 14 | plan.c:829 | low | MATCH terms beyond 8 silently dropped (AND quietly weakened) | code |
| 15 | plan.c:970-1007 | med-high | greedy join reorder silently re-binds unqualified composite-v refs (fallback only catches resolution failures) | code |
| 16 | plan.c:889-925 | medium | cte_schema ignores n_joins — CTE value column mis-named; inner table's data served under base's name | code |
| 17 | exec.c:1562 (+P_AGG_HASH, parallel) | low-med | unrequested grand-total overflow fails valid grouped queries (A_ERR_RANGE) | code |
| 18 | jit.h:52 vs pool.h | low | "32 readable bytes past end — leaf pages satisfy this" is false; vals-tail vload reads into ASlot metadata | code |
| 19 | jit.c:1132 | med-low | 8192 arena reserve < ~25.6KB worst-case hybrid kernel — tail overflow of the 4MB mmap on a long-lived AJit | code |
| 20 | jit.c:1205,1926 vs ev() | low | COALESCE fold's "bit-identical to ev()" is false — ev gives 0; latent kernel/interpreter drift | code |
| 21 | jit.c:1344 | med-low | lea_rip_fix emits UNPATCHED rip operand past 64 fixups — silent wrong code, compile succeeds | code |
| 22 | plan.c:649-666 | med-low | rls_load reads 4 of 64 catalog slots — 5th+ RLS policy silently never loads | code |
| 23 | qlang.c:146; plan.c:784 | low | impl-defined u64→i64 casts in literal lowering (signed/unsigned result decided by the compiler) | code |
| 24 | parallel.c:692-721 | med-low | PDeque u32 tail/head never reset — wrap breaks pop/steal; mid-phase wrap hangs the coordinator | code |
| 25 | exec.c:1437+ | med-low | P_FILTER/P_PROJECT/P_SORT/P_WINDOW evaluate join-tag cols to 0 — the "rejected, not mis-evaluated" law enforced only in agg paths | code |
| 26 | plan.c:500-517 | low | sx_resolve truncates args to 8 but keeps full nargs — nargs>8 source → ev() NULL-deref | code |
| 27 | exec.c:1461 | low | P_JOIN inner drain publishes benign early-stop as error code 1 (not an A_ERR_*) | code |
| 28 | exec.c:525 vs 1785-1789 | med-low | ex_drain's raw A_ERR_IO on NULL kid is flattened to silent success — the v2.1 corruption-tail fix is incomplete one layer up | code |
| 29 | session.c:272-287 | low | a_sess_scan walks all 65536 overlay slots twice per scan — fixed ~130K-iteration tax per range read | code |
| 30 | jit.c:521-527 | low | vconst_reserve's EX_NEG arm dereferences e->r (NULL) — armed crash one expr_vec_ok line away | code |

## Instruction checklist — items audited and found CORRECT (no finding)

For the record, these were explicitly hunted and cleared by code tracing
(so a future pass doesn't redo them):

- **Session chunking at A_MAX_OPS boundaries**: exact at 32/64/96 (loop
  `i += A_MAX_OPS` with `n = min(rest, 32)`; a ≤32-op buffer is one
  a_db_commit — session.c:194-198). No off-by-one.
- **COMMIT with zero buffered ops**: the chunk loop never runs; no
  spurious empty commit (session.c:193-198).
- **Session close during an active transaction**: sess_unpin is
  unconditional in a_sess_close; the pins>0 guard makes underflow
  structurally impossible (session.c:124-129, 142-151).
- **Savepoint name resolution post-S5**: whole-or-refuse at 63 bytes,
  strncmp-exact, newest-live-wins (session.c:338-368). Correct.
- **Overlay hash at high load**: distinct keys ≤ 32768 = OV_CAP/2
  exactly; open addressing terminates by construction (session.c:70-99).
- **Scan BETWEEN reversed ranges (hi < lo)**: empty semantics correct
  everywhere — plan.c's desugared (k>=lo AND k<=hi) yields an empty
  range; a_query_range's [900,100] prunes to zero leaves; empirically
  `COUNT(*) WHERE k BETWEEN 900 AND 100` = 0 via both engines.
- **The census through the parallel executor**: a_plan_explain_analyze
  runs the serial exec_run_c exclusively (no parallel dispatch), so the
  per-node counts are the executor's own emissions — correct by
  construction; the only defect is the plan.c-side blank-EXPLAIN (10).
- **Window OVER () (no partition, no order)**: planner skips P_SORT,
  P_WINDOW runs with pe/oe NULL; row_number increments, rank/dense_rank
  stay 1 — matches SQL. No crash.
- **AVG/INT64_MIN÷-1/CASE-no-ELSE/COALESCE-all-NULL/u64 edge inputs
  (0, UINT64_MAX)**: the fixed items hold; the expression machine is
  u64 end-to-end and interpreter/JIT agree on a 7874-kernel random
  differential (fuzzdiff: 0 mismatches).
- **serial vs parallel over 400 randomized plan shapes** (scan/filter/
  project/agg/having, incl. empty tables): 0 mismatches (fuzzsp).

## Severity-recommended triage

1. **01-05** (wrong answers, two of them silently so: the empty-group
   spurious row and the JIT mis-compilations) — plus **15/16** which are
   silent wrong SQL results on specific-but-real query shapes.
2. **06, 22, 24** — contract/security/liveness defects with narrow but
   production-reachable windows.
3. The remainder as hygiene waves; 09's double-free is the first thing
   to fix under any fault-injection hardening pass.

WAVE 4A BRIEF — B19: the vector index returns random results at dim >= 512

You are the v2.1.2 wave-4A agent for Alecto at the repository root
(git; HEAD — check the log, B18 just landed; the parallel agents own
scripts/gauntlet_v2.sh (B4+B5) and src/storage/{blob.c,db.c,wal.c} +
src/sim/sim_vals.c (1B) — DO NOT TOUCH THOSE).

READ FIRST: this brief in full; then the vector engine end to end —
src/index/vector.c (RaBitQ quantization, the f16 rerank, the estimate
path, a_vec_search's traversal), include/vector.h (the frozen
contract), the existing gates tests/test_vector.c and
tests/test_vector_v2.c (NOTE WELL: every gate runs at DIM=64 — the
dimension axis is the coverage gap that hid this bug for two
releases), and the operator's repro harness tests/bench_alecto_vec.c
(one-command repro: it takes <datadir> <dbdir> <dim> <N> <Q> and a
sim mode flag; the dimension sweep at N=2000 is the repro).

THE BUG (the operator's benchmark found it; the numbers are
load-independent facts):
- recall@10 at dim 64/128/256/320 = 1.0000; 384 = 0.9990; **512 =
  0.0090 — random-level (10/2000)**. The break is in (384, 512], and
  512 IS the CLIP media profile; 768/1024/1536 inherit it.
- Both the sim path (test_vector_v2's configuration verbatim) AND the
  real-env node+catalog path — ENGINE-level, not harness or env.
- THE MECHANISM HYPOTHESIS (verify first): search cost scales linearly
  at ~12-15us/element — the exhaustive RaBitQ-ESTIMATED scan — and the
  f16 rerank evidently only touches a subset the broken estimates
  chose. At dim >= 512 the estimates misrank badly enough that the
  true top-10 never reach the rerank. THE FIRST INSTRUMENT: the
  a_vec_stat_est / a_vec_stat_rerank counters (or their equivalents in
  vector.c's stat surface) per query at 512d vs 256d: if est scans
  everything but rerank touches few, the estimate QUALITY is the
  break; compare the estimated ranking vs the true ranking on the same
  query at 384d vs 512d and find WHERE the estimate degrades (RaBitQ's
  random-projection/quantization constants at higher dim? a fixed-width
  field overflowing at 512? the f16 table sized for <= 384? a block
  layout stride that divides 384 but not 512?).
- ALSO CHARACTERIZED, same engine, land or ledger each honestly:
  (a) build throughput collapses superlinearly: 95-274 vecs/s at N=2K
      dropping to 48/s at 10K and 29/s at 20K (512d) — a 150K build
      extrapolates to hours and the original 150K run wedged.
  (b) ~800MB of db.alog churn for a 3MB corpus — CONSTANT across
      N=2K..150K, i.e. pool-config-proportional COW version churn,
      not data (the index pages themselves are a compact 1.6KB/vec —
      the RaBitQ+f16 size design goal is real). This is the B3-family
      "nothing GCs it" cousin: the vector index's version churn has no
      retention driver. If the root cause is the same class as B3
      (gc/retention), document it for the B3 wave rather than fixing
      it here — SCOPE: your wave is the RECALL break; the churn lands
      in the ledger as B20 with your numbers.
  (c) with cat=NULL (the sim test's own call), inserts silently
      degrade to linear-scan neighbor search — the API accepts it and
      does something pathological instead of failing loudly. The
      fail-loudly law: either cat=NULL is legal (then the linear-scan
      neighbor search is a documented fallback, name it in vector.h)
      or it is not (return A_ERR_*). Pick by the contract's intent,
      land the law.

THE COVERAGE LAW (your harness deliverable): the dimension axis is
the third instance of the gap class (unwired binaries -> unrun knob
axes -> toy parameter spaces). test_vector_v2 gains a dim=512
section at a bounded corpus (small N — the recall assertion is the
gate, not the throughput) so THE BREAK CLASS can never return
silently: the battery must search at a media-representative dim. The
existing dim=64 sections stay byte-identical.

REPRO QUICKSTART: tests/bench_alecto_vec.c with gen_vectors.c's
corpora (clustered-cosine manifolds — the same generator the
operator used; regenerate at dim 512, N=2000). The recall@10
computation is in the harness.

GATES (machine law + the aggregate-load coordination law — absolute:
nice 19, ulimit -v 2000000, ONE process; check ps for the parallel
agents' processes before every run/build and WAIT for theirs to exit;
free -m available < 2500MB -> wait; single-job builds while theirs
live):
1. recall@10 at dim 512 (and 768/1024/1536 spot points) >= 0.99 at
   N=2000 — the operator's exact repro matrix row goes green.
2. The dim sweep 64..1536 shows no cliff: every dim's recall within
   the f16-rerank design tolerance.
3. The NEW dim=512 battery section green (and the whole test_vector_v2
   + test_vector batteries byte-identical at their existing dims).
4. test_sim_sec/test_sim_index byte-identity (the vector engine
   serves both — prove nothing moved at their configs).
5. If the build-scaling or churn items turn out to share your root
   cause, fix what shares it and document the rest as B20 with
   numbers.

REPORT: the break's exact root cause (the field/constant/stride that
dies in (384,512]), the fix, the recall matrix (dim x N) before/after,
the estimate-vs-true ranking evidence at 384 vs 512, the cat=NULL law
decision, the dim=512 battery section, byte-identity verdicts, caps +
coordination compliance, B20's documented numbers, deferrals.

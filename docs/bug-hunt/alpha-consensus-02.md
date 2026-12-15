# BUG-alpha-consensus-02: sustained peak-rate replication hits a timing-sensitive apply-path fail-stop — poison at the a_db_apply site (cluster.c), 4/4 without perturbation, 0/4 with a ~1µs getenv per applied entry
**Area:** consensus/cluster | **File:** src/consensus/cluster.c (the a_db_apply call site) | **Severity:** high (fail-stop; loud, zero corruption observed) | **Status: FIXED (alpha wave-2, agent C) — the root cause is NOT a check-then-act race: it is a memory-ceiling fail-stop at the raft log array's doubling; the mechanism correction and both fixes are below**

## The finding (Agent B's Part-E escalation)
The sustained-peak replicated-write bench (standing pump shape; quiet-
window peaks 331-349K/s over 20s windows) intermittently hits the
apply-path fail-stop: the node poisons at the a_db_apply site in
cluster.c. Reproduction is timing-sensitive to the point of binary
certainty: 4/4 runs poisoned with NO perturbation; 0/4 poisoned with
a ~1 microsecond getenv call inserted per applied entry. A loud
fail-stop (the engine's own law working), zero corruption in any run
— but a sustained-throughput stability bug that will bite any real
write-heavy deployment.

## The suspects (untested, for the owning wave)
The apply path's interaction with the B1 group-commit/reorder window
or the A1 read-path's barrier entries under peak pump rates — the
timing sensitivity says a check-then-act window between the apply
loop's view (log index / applied state) and the db's committed view.
The ~1µs perturbation closing the window points at a small race, not
an algorithmic error.

## The standing measurement (the honest split)
- Standing pump shape: 7.4-15.7K/s stable, p50 51-87µs, p99
  106-356µs — the LATENCY GATE PASSES (p99 < 2ms).
- Quiet-window peaks: 331-349K/s (6.6-7.0M ops in 20s).
- The >50K/s sustained-rate gate FAILs at the standing shape.
- Catch-up after heal: 6.3-8.1K entries/s at a 20K lag.

Owner: the next consensus wave (with alpha-consensus-01 — the two
may share a forensic: both live in the cluster apply/read machinery
under stress).

## THE FORENSIC AS RUN (alpha wave-2, agent C) — the mechanism correction

**Reproduced without any peak regime:** at batch>=8 (the pump's burst
shape), the poison fires within 10 SECONDS at a mere 6.5K ops/s —
`ALECTO_ALPHA_REPL_BATCH=8` poisoned 2/2 runs, `16/128` 2/2; the
finding's 4/4-vs-0/4 sensitivity was never about 331-349K/s peaks.

**The exact failure:** `[persistpoison] node0 g0: persist rc=-2
term=8 last=65536` (rc=-2 = A_ERR_NOMEM) on the leader AND a follower
at the SAME log index — from `log_push`'s growth path:
`realloc(r->log, nc * sizeof(ARaftEnt))` at the 65536-entry doubling.

**The memory math (sizeof(ARaftEnt) = 5032 bytes — 71% of it the
inline vdata[3584] slot):** a 65536-entry in-memory log = 314.5MB PER
NODE; the doubling to 131072 demands a fresh contiguous 629MB region
with old+new live simultaneously; x3 nodes in one process under the
battery's 2GB VA cap = ~2.8GB transient — the realloc fails at the
exact same entry count on every node at once. The bench's rate leg
had compaction disabled (1<<30 — a CATCHUP-mode rationale it
inherited), so the log grew with every op.

**The honest re-attribution:** NOT a check-then-act race between the
apply loop and the db's committed view — a resource-ceiling fail-stop
(the engine's own B12 law firing correctly, loudly, zero corruption)
at the log array's contiguous-doubling wall. The ~1µs-perturbation
evidence re-reads as boundary-straddling: the runs sat at the 65536-
entry doubling where NOMEM is a function of the process's transient
VA state; the perturbation shifted which runs crossed the wall. The
"4/4 without / 0/4 with" was the wall's edge, not a race window.

## THE FIXES AS LANDED

1. **The paged log (raft.c, engine-side):** the contiguous
   `ARaftEnt* log` array is replaced by 64-entry pages behind a
   pointer table — growth is one 322KB page per step, the table
   doubles in 8-byte slots, no contiguity requirement, no old+new
   double-live, and truncation/compaction now RELEASE dead pages (the
   old array could not shrink at all). All access via log_at()/
   log_pos(); entry semantics byte-identical. The steady-state
   per-entry footprint (5KB, dominated by the inline vdata) is the
   honest documented boundary — a beta-scale packing item, tracked in
   the plan, not this wave.
2. **The rate leg compacts (bench_repl.c):** the rate mode gets
   snap_threshold=16384 (its 20s op volume walks 150-300K entries —
   5032B each — into the VA cap at ANY reachable rate with
   compaction off); the catchup mode keeps 1<<30 (its 20K-lag
   heal-by-log-replay measurement).
3. **The transport's unbounded retransmit backoff (transport.c), the
   channel-jam companion found in the catchup leg's forensic:**
   `deadline = first_sent + attempts * rto_us` with attempts unbounded
   — a T-second partition ran the per-frame retransmit interval to T
   (linear growth), so a healed channel delivered one window per
   interval-seconds. Capped at 8 RTOs (640ms): a partitioned peer
   still backs off, but the channel heals within one interval of the
   partition ending.

**The gates:** `bin/bench_repl rate --secs 20` x4 on the final tree —
4/4 ZERO poisons at 290-305K ops per run (14.2-15.3K/s standing — the
group-persist lifted the standing rate ~4.5x by removing the
per-propose leader flush; p50 56-64µs, p99 105-115µs, lat gate PASS).
The rate>50K/s Part-E gate remains FAIL at the standing pump shape
(documented; the >50K/s target needs the quiet-window peak regime —
wave alpha-3's numbers). The catchup leg: see
alpha-consensus-03 (the residual recovery-fragility finding — the
backoff cap fixed the channel; the catch-up phase itself now runs at
56-69K entries/s when the recovery round completes, vs 6.3-8.1K/s in
the wave-1 record). The benign constant "corruptions=12" in the
bench's internal line is the fresh-open empty-meta-slot accounting
(2 slots x 2 meta files x 3 nodes) — present on the shipped tree,
not a defect.

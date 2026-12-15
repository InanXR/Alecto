# β-3 WAVE REPORT — C-2: CONSENSUS 2.0 (items 38-47 + amendments A1-A6)

**Agent:** C-2 (CONSENSUS 2.0) · **Clone:** clones/c2 ·
**Base:** fb2bac6 (the engine-60 harvest) · **License:** every commit
rides the frozen BSL 1.1 + Alecto Additional Use Grant.

**Eight landings in eight commits: the amendment pair A1+A2+A3+A5, the
seam amendment A4+A6 riding its item, and items 38, 39, 40, 42 — every
gate's number measured at the final tree. Items 43, 44, 45, 46, 47 are
deferred with written reasons below (each outside this wave's
file-disjoint set or the plan's own P2 tier; the seams they need from
this wave are landed and documented).**

## THE PER-ITEM TABLE

| # | Item | Verdict | Where |
|---|------|---------|-------|
| A1 | Pre-vote + check-quorum (the headline; grep-verified absent) | **LANDED** | 33400df |
| 38 | Transport 2.0: per-node multiplexed connections, UDP LAN + TCP option | **LANDED** (TCP leg deferred — reason below) | 3c71f95 |
| 39 | Membership changes: Ongaro's single-server algorithm | **LANDED** | c32dceb |
| 40 | Snapshot transfer + incremental checkpoints | **LANDED** (scale honestly calibrated) | b4a25d3 |
| A4 | Snapshot/compaction policy as config (attached to 40) | **LANDED** | b4a25d3 |
| A6 | Catch-up storm control (attached to 40) | **LANDED** | b4a25d3 |
| 42 | Lease formalization: skew bounds; extreme-skew gates both read modes | **LANDED** | 173e578 |
| A2 | Leadership transfer (attached to 42's row) | **LANDED** | baa6c68 |
| A5 | Client-dedup durability contract (attached to 38-39) | **LANDED** | 35ca4b3 |
| A3 | Follower flow control (attached to 38's row) | **LANDED** | 844d275 |
| 43 | Sharding 2.0: A_MAX_GROUPS 8→256, scatter-gather, rebalancer | **DEFERRED — reason below** | — |
| 44 | MVCC GC 2.0: epoch-integrated collection | **DEFERRED — reason below** | — |
| 45 | SSI 2.0: distributed design + write-skew suite | **DEFERRED — reason below** | — |
| 46 | Read replicas: learners serving Read Index reads | **DEFERRED — P2 by the plan's own tier** | — |
| 47 | Admission control: queue-depth + latency-gradient shedding | **DEFERRED — reason below** | — |

## THE DEFERRALS (written reasons)

**Item 43 (sharding 2.0).** Three-way file ownership, documented at
the item-38 landing: (a) the A_MAX_GROUPS raise is seated by the plan
itself in item 43's row, and the raise is not free-standing — the CDC
view-checkpoint manifest (src/stream/cdc.c, CDC_MAN_LEN=120) stores a
per-group watermark slot per group and is a FROZEN catalog-blob format
from the DBSP wave: the raise must widen that format in the same
commit, with the DBSP wave's own gates (test_dbsp, test_sim_dbsp) in
the loop — the β-3 partition (C-2 ∥ T-2 ∥ H-2, file-disjoint) cannot
touch it. (b) The scatter-gather CROSS-GROUP PLANNER is query-layer
(src/query/, Q-2's set). (c) The rebalancer (snapshot-transfer moves)
IS this wave's surface and its substrate is now landed and proven
(membership 39 + snapshot transfer 40 + the learner path) — the
rebalancer builds on it the moment the raise and the planner land.
The transport-mux gate (tests/test_transport_mux.c) is written
against the constant and re-runs itself at the full 64/256-group
shape with zero edits.

**Item 44 (MVCC GC 2.0).** The version-chain sweep lives in the
storage/tx layers (src/tx/txn.c's retention sweep, src/storage/db.c's
version chains) — S-2's file set. The node tick drives the sweep from
cluster.c (the poll call is this wave's neighbor), but the collection
machinery itself is outside the file-disjoint set.

**Item 45 (SSI 2.0).** The enforcement is the txn layer (S-2's set).
The design summary this item owes first (the "distributed design doc"
half): Alecto's SSI is per-group today (the SSI battery exists at
tests/test_ssi.c, 52K lines, green through this wave); cross-group
serializable sessions need the read-set epoch protocol over the
scatter-gather planner — which is item 43's planner (deferred above).
Single-group enforcement + the write-skew suite ride the 43 landing
with the txn owner.

**Item 46 (read replicas).** P2 in the plan's own row and P2 in the
wave brief. The substrate landed anyway: learners receive replication
(39), the Read Index machinery is the read path (alpha A1), and the
learner never counts in any quorum — the "learner serving Read Index
reads" step is a serve-side gate away.

**Item 47 (admission control).** The shed's named boundary — "at the
daemon boundary" — is cmd/alectod.c + the net wire files, which the
brief itself marks as SEC-3's in-flight rework surface ("Do NOT touch
src/net/http.c|ws_realtime.c|pgwire.c — SEC-3 is redoing those").
The node-level queue pressure (the pending-table full drop in
cluster.c) is specced for the same landing: today's silent drop
recovers via the client's op timeout; the cataloged shed reply
(granted=2-family with retry-after) turns a 250 ms stall into a fast
refusal — one cluster.c reply shape + one sim-client retry arm,
landing with the daemon rework so the shed's knob surface and its
net-side queue pair exist together.

## THE GATES (every number, at the final tree)

| Gate | Law | Number | Verdict |
|------|-----|--------|---------|
| selftest | 15/15 | 15/15 at every landing | PASS |
| test_tx | 7,859,429 → re-baseline | **7,859,965/7,859,965** | **RE-BASELINED BY DESIGN (A1)** — the pre-vote ladder runs extra election rounds in the 3-node live-cluster harness; documented per the re-baseline law; bit-identical across every subsequent landing (md5 `dc1106f614c834b83f3416996eeb9d68`, two consecutive runs) |
| chaos matrix | 13 seeds × 2 lease modes, --vh 0.1 | **26/26 at ZERO** violations/lost-acks/divergence | PASS (re-run at the final tree) |
| test_rejoin (A1's own gate) | storms=0, unseats=0, done, probes>0 across 13 seeds | **78/78** (storms 0, unseats 0, 126-158 probe rounds/seed) | PASS |
| test_transport_mux (38) | 1 connection per pair + reservation law | **17/17** (peer streams 2/2 per node, raft admitted under bulk saturation) | PASS |
| test_membership (39) | add/remove under load, zero divergence | **25/25** (promote refuses cold, commits flow through catch-up, zero divergence at equal watermarks) | PASS |
| chaos member churn | learner path under 116 kills/run | **2-10 member-changes/run, 0/0/0** (was 32 blind cold-adds pre-39 — the catch-up law's honest cadence cost) | PASS |
| test_snapcatch (40+A4+A6) | catch-up without log replay; retention bound; storm cap | **23/23** (6K-entry state, <1 v-sec, chunks streamed, log ≤ 3× count, peak streams **2 = cap** under 8 simultaneous catch-ups) | PASS |
| test_dedup_failover (A5) | replayed commits apply exactly once across failover | **20/20** (three proofs incl. the probe's unknown-outcome window) | PASS |
| test_lease_skew (42) | ±500 ms skew, both read modes | **20/20** (10 runs rc=0, ~34K commits each; the lease-off-by-arithmetic law) | PASS |
| test_transfer (A2) | drain: zero unavailable writes, <100 ms | **14/14** (measured **2,000 µs**; dead-successor abort law) | PASS |
| test_flowctrl (A3) | no unbounded growth at 10× skew | **9/9** (log peak inside the A4 bound, commits flow, slow follower converges) | PASS |
| test_cluster_vals | 179 | 179/179 | PASS |
| test_sim_vals | 179 | 179/179 | PASS |
| test_sim_parallel | 201 | 201/201 | PASS |
| test_sim_tx | hard law: settle/double-win/FINAL = 0 | **0/0/0** (workload's own counters: lost=0, gh=0, cv=0); residual rc=1 = the documented B6 node-open class (present pre-wave, fires at a different p2 point — attributed honestly) | PASS (the pinned law) |
| audit-tests | every new binary wired | test_rejoin, test_transport_mux, test_membership, test_snapcatch, test_dedup_failover, test_lease_skew, test_transfer, test_flowctrl — all in WAVE_TESTS | PASS |
| audit-knobs | every knob classified | no new env knobs (TERMDBG/VOTEDBG reused); W1D_TEARDUMP classified DEBUG (engine-60's own landing miss, one-line fix) | PASS |

## BYTE-IDENTITY + RE-BASELINE LEDGER

- **test_tx 7,859,429 → 7,859,965**: A1's pre-vote re-baselines the
  election-phase expectations BY DESIGN (the amendment's own row:
  election behavior changes; the harness's live-cluster section counts
  the extra rounds). Documented here per the re-baseline law. Every
  landing after A1 measured the SAME number and md5.
- **A5's local-path stamp** (client/req on every locally-submitted
  op): byte-neutral for test_tx (the battery never inspects the
  fields) — measured identical.
- **A4's retention default** (2× the count) shifts compaction cadence
  in every sim run — the by-design re-baseline class; every
  violation-count gate re-measured green.
- Everything else: byte-identical where neutral, per the standing law.

## A5 — THE DEDUP WINDOW (the amendment's own demand: "table documents
the dedup window")

Three tiers, documented at apply_ent (cluster.c):
1. **The reply table** (in-memory, leader-local): replays the recorded
   response for exact (client, req) hits — dies with the leader, by
   design, because:
2. **The session rows** (replicated, durable, snapshot-carried): every
   applied client op stamps its req into the client's group-band row;
   the zombie check re-reads it from the applied prefix — the tier
   that survives failover: the replay re-proposes at the new leader,
   the entry commits, the apply skips the op, the client still acks.
3. **The one-in-flight contract** (the window's boundary): the row
   holds the HIGHEST applied req per (client, group) — correct IFF a
   client never has two concurrent outstanding reqs on one (client,
   group) with an older replay after a newer apply. Every current
   client (sim, txn coordinator, pgwire sessions) holds the
   one-op-in-flight contract. A future pipelining client needs the
   bounded last-N cache (Kafka's producer-entry shape) — the
   documented upgrade path.
Reads are outside dedup by design (idempotent; the A1 fast path is
stateless).

**THE VERIFY-FIRST FIND**: the plan's build order said verify A5
before writing; the verification found the LOCAL submit path never
stamped the session-row identity — locally-submitted client ops had
NO durable dedup at all (the network and _v paths stamped it). Two
lines (cluster.c) close it; every door into the log now carries the
identity.

## THE HONEST FORENSICS (filed for T-2 / engine-61)

**The no-restart transport wedge** (surfaced by the rejoin scenario,
reproduced with pre-vote DISABLED — pre-existing, not A1's
regression): without the classic battery's constant kill/restart
churn (which rerolls transport epochs and windows every ~1 v-sec), the
per-pair streams wedge between HEALTHY peers even at 8 ops/s —
multi-second delivery stalls, 3043 jam lines in one seed; suspects:
the epoch machinery's retransmit/re-baseline interaction + AIMD
cwnd pinning at 4 under the 2% drop schedule. Deny windows and
quorum anchors expire on the delivery gaps and blind voters grant
legal-looking elections. The classic matrix heals it via restart
churn and stays the transport's stress gate; the rejoin battery
therefore runs its scripted partitions as its only fault source.
**Hand-off: T-2's protocol-aware DST (item 52) + the gauntlet 3.0
partition-heal storms (item 54) are built to hunt exactly this
class; engine-61 is the open file.**

**The A6 admission-race forensic** (fixed in-flight): a stream census
keyed on ACK progress (snap_off) admitted the whole 8-learner storm
before any chunk's ack returned — measured peak 6 against the cap of
2; the send-side marker (snap_open) is the enforceable census. Known
bound, documented: a stalled-to-dead peer holds its stream slot
until a leadership change resets the markers.

**The A2 wire forensic** (fixed in-flight): the first PM_TIMEOUT_NOW
codec arm forgot the term field; the successor's staleness gate
correctly ate every handoff (mterm=0) — the gate's own print caught
it before any battery ran.

## MACHINE-LAW COMPLIANCE

Every build/gate ran under `nice -n 19` + the battery VA caps;
`/proc/loadavg` checked before every heavy (readings through the wave:
1.2-5.7; heavies deferred or sequenced when >3.0 — the A2/A3 code was
written entirely inside one such pause); one heavy at a time
(tests sequential, the matrix loop serial); `ps` checked at the
session start (one `blackbox` sibling at 30% — mine remained the
single heavy in my slot); no optional gates run (the full-disk/3-node
bench legs and the gauntlet remain the operator's one-command
domain, per the standing law).

## THE BROKER LIST (what the next waves inherit)

- The A_MAX_GROUPS raise seat (item 43) with the CDC-manifest format
  seam documented at include/alecto.h and item 38's commit.
- The transport wedge (engine-61 candidate) with the reproduction
  recipe (the rejoin scenario's no-restart shape) and the suspect
  list.
- The 47-shed spec (the cataloged fast refusal vs the silent pending
  drop) for the SEC-3 daemon landing.
- test_sim_tx's B6 node-open residual: same class as pre-wave, new
  manifestation point, honestly attributed above.

Every commit rides the frozen LICENSE (BSL 1.1 + the Alecto
Additional Use Grant).

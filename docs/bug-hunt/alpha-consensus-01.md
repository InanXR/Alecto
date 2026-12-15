# BUG-alpha-consensus-01: the A1 vote-deny wedges liveness — a heartbeat-starved follower can neither hear the leader nor replace it (the bench_reads m3 wedge)
**Area:** consensus | **File:** src/consensus/raft.c (h_vote_req) | **Severity:** high (liveness — a wedged election; no corruption) | **Status: FIXED (alpha wave-2, agent C) — the quorum-anchored deny; the m3 leg 25/25; the full 13-seed x 2-mode chaos matrix at zero on the fixed tree**

## The wedge (found by the lease agent's late round; verified twice by the orchestrator)
The A1 lease-proof companion added a vote-deny to h_vote_req: a node
that is a leader, or a follower inside its leader-contact window,
DENIES a higher-term RequestVote without adopting the challenger's
claimed term. The follower-deny is the lease proof's actual leg (every
barrier-acking voter refuses to elect a challenger until the contact
window expires). The LEADER half of the condition is the wedge: a
leader that can no longer reach a quorum (partitioned, disk-stalled)
still self-observes its own leadership and denies every challenger;
a heartbeat-starved follower can neither hear the leader (to push its
deadline) nor win an election against the denying leader. The
bench_reads m3 leg (3-node, the boot-election path) hangs >45 minutes
on this — the integrated battery died in it (the machine reboot
mid-bench was the only reason it stopped).

## The candidate fix (preserved, NOT landed)
Remove `r->state == RAFT_LEADER ||` from the deny condition — the
leader steps down on a higher-term claim (raft §5.2), followers keep
the in-window deny (the lease proof). L's safety argument: a
challenger's quorum must include a barrier-acking follower (the deny)
or the old leader itself — whose grant raft already gates on
log-up-to-dateness, which no stale challenger passes.

## Why it does not land (the orchestrator's gate)
With the candidate applied, the ReadIndex-only chaos leg
(ALECTO_LEASE_READS=0) drops to 11-12/13 where the shipped tree
answers 13/13: seed 2 fails with 1 linearizability violation (and the
failing set varies run-to-run — the flakiness itself is evidence of a
race the removal opens). The default-lease leg stays 13/13 with the
candidate. A liveness fix that weakens the barrier's election-blocking
proof is not a fix.

## The direction for the real fix (owner: the next consensus wave)
The deny window for the LEADER must be anchored on its last
QUORUM-CONFIRMED contact (a leader that cannot prove quorum contact
stops denying and lets the cluster replace it), not on self-observed
leadership — the plain removal trades the wedge for a proof hole. The
log-up-to-dateness gate on the deposed leader's vote grant is the
safety net the candidate leans on; the seed-2 forensic (which
interleaving, which read, which barrier round) is the missing chain —
reproduce with the patch applied, A_RIDBG on, seed 2, =0 leg.

## THE FIX AS LANDED (alpha wave-2, agent C — the forensic chain first)

**The seed-2 forensic (the candidate reproduced on e969a51):**
ALECTO_LEASE_READS=0, chaos seed 2, the candidate applied — 1
linearizability violation, reproduced twice. The violating op: client
47 req 883, a GET of key 83 at virtual t=165342274, served off
node4's fast-path read-round machinery (rounds barrier=11914/11922
open/confirm bracket it in the [ri] trace) — and it returned
ret=15843826815337757022, a value NO recorded write to key 83 ever
carried (the checker's POSSMISS class, on the three-times-corrected
fold). The candidate did not open a read-side ordering hole: the
removal's step-down churn walks the schedule into the pre-existing
B12 phantom-fork window (the wave-1 A1 exoneration class — "stale
reads served off a DIVERGENT branch's leadership; no read-side
protocol can refuse a collapsed-quorum fork leader"). The candidate
still cannot land — the gate is the gate — but the mechanism is
timing-displacement into a tracked engine defect, not a lease-proof
hole in the removal itself.

**The landed fix — the deny's leader half re-anchored (raft.c
h_vote_req, become_leader, h_append_rep + quorum_anchor_note):**
- `quorum_seen_us` = the last QUORUM-CONFIRMED contact: set at
  become_leader (the election win IS a quorum contact — every granting
  voter pushed its deadline at grant time), then re-armed by every
  arriving AppendRep accept that completes a fresh quorum count
  (per-member `ack_us[]` arrival times, freshness window =
  election_us, joint configs demand both sets — mirroring ri_quorum).
- The deny condition: a LEADER denies only while
  `now < quorum_seen_us + election_us`; a FOLLOWER keeps the exact
  in-window leader-contact deny (the lease proof's leg, untouched).
- **The wedge dies**: a leader that loses quorum contact stops
  denying within one election_us of its last confirmed contact, then
  adopts/steps down (or grants, log-permitting) — the cluster replaces
  it. A leader that KEEPS quorum keeps denying — the lease proof's
  teeth.
- **The proof stays true** (the h_append_rep lease-renewal comment is
  amended in place): at a round's confirm, the completing accept
  re-arms quorum_seen_us, so the leader denies until
  confirm_time + election_us, and every barrier-acking follower denies
  until its own pushed deadline — the whole acking quorum {leader +
  followers} denies past ri_begin_t + election_us > lease_until in
  every group size (a challenger quorum must intersect it); the 3-node
  {C, L} challenger quorum — the hole the candidate opened — is closed
  by the anchored leader-deny again.
- Liveness bound: one election_us past the last confirmed quorum
  contact — the documented deny bound, now with the quorum evidence
  to justify it.

**The m3 leg's second act (the flush-count law):** the bench-side
forensic showed the m3 21/25 reproduced on the spinning disk with
ZERO vote-denies and a healthy leader throughout — the checks died on
WAL-flush latency (io_uring enters averaging 117ms with 0.4-1.0s
tails under concurrent load, ~one flush per proposed entry leader-
side). Two engine-side fixes in the same landing: the leader's
group-persist (propose stages; ONE barrier flush per quorum-confirmed
commit advance, gated on the new durable_upto — an entry is never
counted, applied, or acked before its WAL record is flushed; the
single-node path keeps flush-per-commit, byte-identical) and the
append-frame pack 8->16 (the wire struct's count cap; the size bound
still governs). The read-round barrier flushes EAGERLY at round open
(runs parallel with the follower's durability flush — the round waits
on one flush, not two). bench_reads quick-mode from the repo dir
(spinning ext4): 25/25 x3 consecutive runs.

**The gates:** the FULL 13-seed x 2-mode chaos matrix (seeds 1..12 +
31337, ALECTO_LEASE_READS=0 AND =1, --vh 0.1) at ZERO violations,
lost acks, and divergence — 26/26 PASS on the final tree; selftest
14/14; test_tx 7,859,429/7,859,429 byte-identical (md5
843ecaa52a3e5bfb660c5702400192dd, both trees); test_cluster_vals
98/98; test_realtime_sync 339/339; the battery re-admission landed
(bench_reads back in WAVE_TESTS, BENCH_READS_QUICK wired, the loop
runs it green). The candidate patch's content is restored at
docs/waves/reports/vote-deny-candidate.patch (the file had landed
empty; honest attribution — the lease agent's diagnosis and the
blocked-candidate record are the foundation this fix stands on).

## THE LANDING'S OWN REGRESSION, FOUND AND FIXED (the orchestrator's
## bisect: 98abf48 green -> the landing 186/187, deterministic)

**The repro:** `bin/test_sim_vals 31337` — p2 seed 10952, 25 step
invariant breaks, all in t=3100000..3300000 (the [persistpoison]
storm: persist rc=-1 at last=332 on four nodes at once; the balloon
sentinel's 2^30-nblocks events; blob-store reads in IO/NOTFOUND
costumes). W1D_NOFAULT/W1D_SNAP isolation proved it fault-free; the
per-change bisect (group-persist, pack-16, the deny anchor, the page
release, the transport backoff — each env-gated off in turn) left the
failure standing through every gate.

**The root — VA, not the engine:** VmPeak told it. The failing tree
hit the battery's 2GB cap EXACTLY (1,999,988kB) where the pre-landing
tree sat at 1,790,668kB. The dedup table embeds a FULL ARMsg per slot
(`DedupEnt { ...; ARMsg rsp; }` x 8192 slots x 5 nodes): the pack-16
frame grew ARMsg 16,464 -> 28,104B, so the embed grew to 230MB PER
NODE (+475MB process-wide). At the cap the WAL's allocations failed
as A_ERR_IO -> the raft fail-stop law poisoned the cluster ->
kills/restarts -> the ballooned-file reopen path -> garbage-read
settle failures and the blob store's own allocation failures, which
the workload recorded as the 25 breaks. At a 4GB cap the same tree
ran green — the engine was never wrong; the VA budget was.

**The fix (cluster.c): the dedup slot stores the reply CORE, not the
frame.** proto.c's PM_CLIENT_RSP encode arm reads six fields plus the
type; `DedupRsp` holds exactly those (40B vs 28KB); reply_pending
field-copies into it and dedup_lookup rebuilds a caller-provided
ARMsg on hit — wire-identical replies, dedup behavior identical.
Per-node footprint: 230MB -> 590KB; process VmPeak 1,999,988 ->
1,050,096kB — 740MB BELOW the pre-landing baseline itself (the
shipped tree's own 675MB of embed waste went with it).

**The re-gate on the fixed tree:** test_sim_vals 179/179 at the 2GB
cap (the p2 10952 leg green; faults/stalls/NOFAULT axes all clean);
the FULL 13-seed x 2-mode matrix at ZERO, 26/26; bench_reads 25/25
x3 from the repo dir; bench_repl rate --secs 20 x4, zero poisons at
306-312K ops (15.3-15.6K/s standing); test_tx 7,859,429/7,859,429
md5 843ecaa52a3e5bfb660c5702400192dd byte-identical; cluster_vals
98/98; realtime_sync 339/339; selftest 14/14; the battery loop runs
bench_reads green.

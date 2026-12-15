# BUG-alpha-consensus-03: the repl catch-up leg's recovery is bimodal after a long partition — a term-churn dance can outlast the 120s heal budget (report-only leg; pre-existing at e969a51, aggravated by the A1 vote-deny)
**Area:** consensus/transport | **Files:** src/consensus/transport.c (fixed here: the unbounded backoff), src/consensus/raft.c (the vote-deny interplay) | **Severity:** medium (a measurement leg, report-only — `gate="report" status=MEASURED`; the leg's rc=1 on timeout makes it a battery-hard-fail if ever wired into a gate) | **Status: OPEN — the channel-jam root cause is FIXED (alpha-consensus-02's transport backoff cap); the residual bimodal recovery is this finding, next consensus wave**

## The forensic (alpha wave-2, agent C)
`bin/bench_repl catchup` (20K-lag partition-heal) times out at
e969a51 (the shipped tree) AND at 98abf48 — pre-existing, reproduced
on the clean baseline before any of this wave's fixes. --lag 2000
and --lag 500 heal fine; the stall is a long-partition regime.

**The channel jam (FIXED — alpha-consensus-02 item 3):** during the
partition the leader's transport window to the follower fills with
stale frames whose retransmit deadline is `first_sent +
attempts*rto_us` — attempts grows once per RTO through the whole
partition, so a 14s partition leaves the next retransmit 14+ seconds
out. The starved follower (never ticked during the partition) wakes
at heal, its deadline is long past, and it campaigns; the leader
(with a live quorum through the other follower) denies per the A1
vote-deny — correctly — but the jammed channel means the leader
cannot deliver AppendReqs either, and the follower climbs terms (3 →
138 observed) while the leader stays at its own term. With the
backoff cap (640ms max interval) the channel heals.

**The residual (OPEN, this finding):** recovery is now bimodal.
2/3 observed runs complete in 0.28-0.34s at 56-69K entries/s (vs the
wave-1 record's 6.3-8.1K/s — the paged log + group-persist + pack-16
compound); 1/3 hit the term-churn dance past the 120s budget: the
follower rejects the leader's stale-term AppendReqs, the leader
adopts the follower's reject-term and re-elections, and the race
between the old leader's re-election and the follower's next campaign
(the follower can never WIN — its log is 19K behind and every voter's
log-up-to-dateness gate refuses it — but each round churns the term
and resets the window walk). The mechanism evidence: follower
applied=0/commit=0 with term climbing every ~500ms while the leader
holds term=2 and a working quorum through the other follower;
transport [wndfull] with inflight=cwnd=5 (the multiplicative-decrease
floor) on the leader->follower pair.

## The direction for the real fix (next consensus wave)
The churn resolves when ONE of the old leader's post-adoption
re-elections lands above the follower's current term before the
follower's next campaign. Candidate levers, untested: (a) the leader
step-down-on-reject path could adopt the reject-term and immediately
trigger its own election with a SHORTENED deadline (the raft
dissertation's depose-and-replace tightening); (b) the follower's
campaign backoff after a denied round (the §3.6.2 disruptive-server
counsel — a follower whose RequestVote was DENIED by a live leader
should treat the deny as leader contact and push its deadline, which
also closes the churn at its root: today the deny does NOT push the
challenger's deadline); (c) transport cwnd recovery after a long
partition (the 5-frame floor makes each churn round crawl).

## The standing measurements (the honest split, final tree)
- Partition phase (20K entries proposed behind a partition): 4.0-4.3s
  (was 13.1s on the baseline — the group-persist again).
- Catch-up when the recovery round completes: 19,009 entries in
  0.28-0.34s = 56-69K entries/s (wave-1 record: 6.3-8.1K/s).
- Timeout incidence at the 20K lag: ~1/3 observed runs.

Owner: the next consensus wave (agent C's successor); the catchup leg
is report-only — no battery gate consumes its rc today.

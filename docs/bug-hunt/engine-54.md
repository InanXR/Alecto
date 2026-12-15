# BUG-54: "the cluster serves stale reads" — RESOLVED: the 41 were the checker's own artifacts; the engine's read path is linearizable by construction
**Area:** engine/consensus → checker/sim (the verdict flipped on the evidence) | **Found:** v2.1.2 wave 6A | **Resolved:** v2.1.2 wave 7A (engine-54 wave)
**Status: CLOSED — 12/12 seeds at ZERO violations; the chaos gate demands PASS; the class may never return.**

## The retirement, in one paragraph
Wave 6A's sound checker measured **41 linearizability violations (0/12)** and
forensically pinned seed 2's key-95 violation as a client-observed stale read.
The engine-54 wave reproduced that forensic chain to its end and found the
opposite verdict: **the engine served the correct committed value in every
one of the 41 cases; the checker was silently dropping acked writes from its
own retained history.** Two checker defects produced the 41 (39 + 2); both
are fixed; the battery is 12/12 PASS and the Makefile's chaos gate demands
zero violations from here on.

## Defect 1 — the psyn-slot lifecycle (39 of the 41; the seed-2/key-95 proof)
`a_check_tick`'s fold retains possibly-final acked writes in per-key
`PSynBlock` slots, and re-appends the ACTIVE slots to the checker's op list
after compaction. The append used a delta — slots `[prev_live, blk->n)` —
assuming `blk->live` always names the slots currently in the op list. It
does not: **a fold that retains nothing (`ncand==0`) never fetches `blk`,
drops the stale slot records from the op list (they are ordinary `ok==1`
records to that fold's compaction), and leaves `blk->live` untouched.** The
next fold that DOES retain a candidate rewrites slot 0 with a fresh
possibly-final acked write, then appends `[live=1, n=1)` — an empty range.
The retained write silently vanishes from the history.

The seed-2 forensic, completed (all deterministic, `--seed 2 --vh 0.1`,
`KWATCH=95 CHQDBG=1`):
1. The GET (client 42, req 1214, [229168979, 229170672]) returned
   `0x51743de532996f58` — served by node3 applying its read entry at
   raft index 16842, term 109 (`[getreply]`).
2. The value's write W1 (client 42, req 1188, `0x5174...`) was proposed at
   raft index **16461** — one entry AFTER the baseline overwrite W2
   (client 39, req 1168, `0x483d...`, index **16460**), both term 107 on
   node4, both committed and applied on all five nodes in that order
   (`[k90prop]`/`[k90ap]`; SIMNEEDLE confirms the value's first durable
   write in node4's WAL).
3. The client intervals OVERLAP — W1 [224742148, 224779475] acked, W2
   [224742291, 224779603] acked (the 128 µs ack-order inversion is reply
   delivery, not log order) — so W2→W1→R is a legal linearization, and the
   read of `0x5174...` at index 16842 observed the cluster's actual last
   committed write for key 95. **The engine's answer was correct.**
4. The checker's fold RETAINED W1 as possibly-final (`[foldcand+] RETAIN
   v=5869...`, `prev_live=1 ncand=1`) — and the slot-append delta then
   dropped it (`[foldret]`: W1 absent from the retained set one fold
   later). The read became POSSMISS against a history that had forgotten
   its own write.

**The fix:** slot membership in the op list is now self-healing — the
compaction drops ALL of the key's slot records and the append re-adds
`[0, blk->n)` unconditionally (the block is fetched even on `ncand==0`
folds so stale slots are always recognized and dropped). One definition of
"a slot is in the list"; no live-counter invariant to break. This defect
accounted for 39 of the 41 (every seed's count but seed 10's pair).

## Defect 2 — the one-ack-at-a-time lost-ack demotion (2 of the 41; seed 10)
Seed 10's residual pair (keys 123, 198) had a different shape: two
overlapping acked PUTs correctly retained (the slot fix working), no reads,
no DELs — and the key ABSENT in the observed final state. The engine side
is the designed lying-drive cost, confirmed end to end: both writes
committed in term 28 (index 10099/10100, applied on four nodes), the
quorum's durability was a lying flush, the cluster's honest containment
fail-stopped the phantom boundary (`[badtrunc] node0 g0: truncating
APPLIED 10164` / node2 at 10214), the blank resets reclaimed the key, and
the acks were lost — the exact Jepsen lost-ack semantics the checker's
reclassification exists to separate from consistency failures. But the
reclassification demoted exactly ONE acked write (the latest by end); a
key with TWO retained acked writes inside the same lying flush stays
inconsistent after one excusal, and the durability loss was reported as a
linearizability violation.

**The fix:** the reclassification now demotes successively earlier acked
writes (latest end first), re-searching after each; the first k demotions
that restore consistency classify the key as k lost acks (198→202 on seed
10, exactly the two 2-ack batches). A key that stays inconsistent after
EVERY acked write is excused is a true violation — demotion makes an ack
optional, it never invents a value, so a read that observed a value
nothing wrote cannot be rescued (the made-to-fail teeth vectors are
unaffected: they run with `phantom_possible == 0`, where no demotion
exists; `checker_teeth` stays 14/14).

## Why the 6A forensics concluded otherwise — and what settled it
The 6A chain was correct on every fact it measured: the value was real
(SIMNEEDLE), submitted, acked, and folded; the retained key-95 history at
the read held only the baseline and maybes. What it could not see was that
the retained history itself was corrupt — the fold's possibly-final
analysis HAD retained W1 (the `RETAIN` decision fires; the proof is in the
instrumented fold), and the slot-append delta dropped it after the fact.
6A read the post-compaction history as ground truth; the engine-54 wave
instrumented the fold itself (`[foldwin]`/`[foldret]`, KWATCH-gated) and
caught the eviction live. The two rounds are consistent: the 6A
"unscoped-excusal" fixes were right, and the sound checker they built was
good enough to detect its own retention bug the moment a run lined up the
right intervals — the seed-2 overlap was exactly that run.

## The retirement evidence (all deterministic, rerun-verified)
- 12-seed matrix (1-11, 42) at `--vh 0.1`: **0 violations, 12/12 PASS**
  (was 41, 3,1,3,3,2,3,6,4,10,2,1,3). Lost acks: seeds 1 (3) and 10
  (202) only — the documented lying-drive cost, batch-demote classified.
- Selftest 14/14 (`checker_teeth` intact — the fix weakens nothing).
- Byte-identity at seed 31337: test_sim_tx, test_sim_parallel, test_sim_sec,
  test_sim_dbsp, test_sim_index, test_tx, test_backup — all identical to
  the pre-wave tree (the fix's designed change is confined to the chaos
  battery's verdicts).
- Determinism: rerun-identical modulo the wall-clock line.
- The Makefile's chaos gate now demands PASS (rc 0 AND zero violations);
  any nonzero deterministic count re-fails the release.

## The read-path audit (the wave's original question, answered)
A GET is proposed as a no-op entry through the group's Raft log, committed
like a write, and answered from the applying node's state at that
committed index (`apply_ent`'s `CL_OP_GET` case; `KWATCH`/`[getreply]`
forensics now print the serving node, index, term, and state). By Raft's
invariants the applied prefix at a committed index is the committed
history, so the reply is the register state at the read's linearization
point — linearizable by construction, at the cost of one commit round per
read batch (the strongest of the standard menu; read-index and lease reads
remain pure throughput work, with no correctness debt). The wave's
forensics also left the read path permanently instrumented:
`[getreply]` (server side) and `[recdone]` (client intervals), both
CHQDBG/KWATCH-gated.

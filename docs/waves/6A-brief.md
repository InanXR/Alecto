WAVE 6A BRIEF — infrastructure soundness: the linearizability checker + the vacuous parallel crash test

You are the v2.1.2 infrastructure-soundness agent for Alecto at
the repository root (git; HEAD — check the log; the
criticals and B19 are landed; the parallel agents own
scripts/gauntlet_v2.sh (B4+B5 — findings #3/#5 relayed to them) and
the query files (5A — finding #4 relayed). DO NOT TOUCH THOSE).

THE OPERATOR'S TRIAGE ORDER IS THE LAW OF THIS RELEASE: infrastructure
soundness BEFORE engine correctness — until the checker can catch
violations and the crash tests actually crash, every engine fix is
being validated by tools that cannot validate. Your wave is the two
deepest findings.

FINDING #1 — THE LINEARIZABILITY CHECKER MISSES VIOLATIONS BY
CONSTRUCTION (docs/bug-hunt/ — read the round-2 entry; the audit names
three defects: violations=0 is reset AFTER mid-run folds erase the
evidence; the fold compression is time-unscoped; the chunker gives the
DFS 80 records but the loader reads 40 — ops 41-80 silently
unverified). THE HEADLINE CLAIM "0 linearizability violations" on
every chaos gate is NOT a verified claim. YOUR JOB:
1. Fix all three defects (the catalog carries the code/lines/suggested
   fixes).
2. Prove the checker can now CATCH violations: seed it with a
   deliberately-linearizability-violating history (a synthetic
   inversion — a read returning a future write's value) and show the
   checker reports it. A checker that cannot be made to fail cannot be
   trusted to pass.
3. RE-RUN the chaos battery (alecto-sim chaos, the standard seed/cadence)
   with the sound checker and report the REAL violation count. If it is
   nonzero, that is the release's most important number: the ledger
   records it honestly and a new bug entry is filed for any real
   violation it exposes. If it is zero, the claim is finally EARNED.

FINDING #2 — SIM_PARALLEL'S CRASH TEST IS VACUOUS: it never calls
a_db_recover, so nothing ever survives a crash and "all-or-nothing"
trivially holds — the parallel executor's atomicity has NEVER been
tested under actual crash conditions. YOUR JOB:
1. Fix the harness: the crash axis recovers (a_db_recover on reopen —
   the standalone-db reopen contract, the same law the gauntlet's dbs
   learned in v2.1.1), and the all-or-nothing gate compares durable
   post-crash state against the committed-batch shadow.
2. The gate: batch-level atomicity under kill-at-every-op-window
   sweeps (the crash lands between every consecutive pair of a batch's
   ops; every recovered state is either the whole batch or none of it
   — the prefix law).
3. If the real crash test exposes genuine atomicity violations in the
   parallel executor, they are engine bugs: document with repro and
   file the ledger entry — do not fix the executor in this wave
   unless the fix is trivial and the evidence complete.

METHOD (the release standard): each fix cites its catalog file; each
lands with its proof-of-teeth (the checker made to fail; the crash
test made to catch); the batteries stay byte-identical EXCEPT where
the unsound checker/vacuous test was the source of a wrong green —
document every changed output with the before/after and the reason.
MACHINE LAW + THE AGGREGATE-LOAD COORDINATION LAW (absolute): nice
19, per-test caps, ONE process; check ps for the parallel agents'
processes before every run/build; free -m < 2500MB -> wait; single-job
builds while theirs live. The chaos battery is ~25 min — budget it in
a quiet window.

REPORT: the three checker defects + fixes + the made-to-fail proof,
the REAL post-fix chaos violation count (the headline number), the
crash-harness fix + the atomicity sweep table, any new engine bugs
the sound tools exposed (with repro), byte-identity verdicts, caps +
coordination compliance, deferrals with reasons.

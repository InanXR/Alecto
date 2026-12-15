WAVE 5B BRIEF — the parser-hardening cluster (P-bugs: every protocol parser's unchecked lengths + the fail-stop consistency sweep)

You are the v2.1.2 parser-hardening agent for Alecto at
the repository root (git; HEAD — check the log; all
five criticals are landed, including this cluster's first members:
a_frame_decode's plen wrap, apply_config_entry's cfg bounds, the WS
room-name guards. Your wave finishes the class).

THE SYSTEMIC FINDING (the operator's audit): every protocol parser in
the tree has at least one unchecked length — raft wire (three RCEs,
now fixed), WebSocket (stack smash, now fixed), HTTP (rejects
legitimate POSTs), pgwire (UAF), sync (UAF). Built feature-first,
never adversarially. YOUR JOB: make every ingress path bounds-checked,
fail-loud, and TESTED at its edges.

SCOPE — from docs/bug-hunt/ (read each entry; the INDEX lists them
by area):
1. The remaining net-layer bugs: HTTP's POST rejection (the parser
   mis-accepts/rejects at a length boundary), the pgwire UAF (the
   exact free/use site in the entry's file), the sync UAF, and every
   remaining net-query-* item that is a bounds/lifetime/UAF class
   (the catalog's net area). Each fix lands with a forged/truncated/
   oversized-input regression test — the trigger conditions in each
   entry ARE the test cases.
2. THE CLASS LAW (the wave's deliverable beyond the items): a
   fuzz-grade ingress audit of every decoder in src/net/ and
   src/consensus/proto.c — enumerate every length field read from a
   buffer, verify each is bounds-checked against the ACTUAL remaining
   buffer (not a wrapped computation), and fail loud. Where the audit
   finds a hole the catalog missed, fix it and add it to the ledger.
3. THE FAIL-STOP CONSISTENCY SWEEP (the audit's third systemic
   finding): some paths abort loudly on internal inconsistency,
   others silently continue with corrupted state. Sweep the catalog's
   fail-stop items (the util/engine/cross-cutting entries naming
   silent-continue paths); each gets the loud-abort law (the pattern
   is in the tree: persist_fail_stop, g_mark_failed, the B12/B15
   machinery). Document any case where silent-continue is the
   CORRECT contract (with the reason) rather than converting it.

METHOD: each fix cites its catalog file; each lands with its
regression test (the trigger conditions are the test shape); the
battery's existing binaries byte-identical; the new tests wire into a
battery binary (tests/test_ingress.c — one binary for the cluster,
wired into WAVE_TESTS; classify any new knobs).
MACHINE LAW + THE AGGREGATE-LOAD COORDINATION LAW (absolute): as the
5A brief.
OWNED FILES: src/net/* (http.c, pgwire.c, sync.c, ws_realtime.c —
the WS guards are landed, do not re-fix), src/consensus/proto.c
(the landed frame fixes stand), tests/test_ingress.c. The query/JIT
files belong to the parallel 5A agent.

REPORT: the cluster table (each catalog id: root cause, fix, gate),
the ingress-audit table (every decoder x every length field x
checked?), the fail-stop sweep table (each: converted / already-loud /
documented-correct-contract), byte-identity verdicts, caps +
coordination compliance, deferrals with reasons.

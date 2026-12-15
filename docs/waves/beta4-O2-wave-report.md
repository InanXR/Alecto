# β-4 O-2 WAVE REPORT — OPERABILITY & AGENT SURFACE 2.0 + THE ERROR CHANGELIST

**Agent:** O-2 (β-4) · **Scope:** plan W6 items 55-60 + the item-58
amendment's 15 deltas (Δ1-Δ15) + the amendments touching my rows
(A29-A33, A31) + the SEC-4 broker's four daemon/config fixes.
**Base:** 2adbc8c (green; the E0031 reservation check restated).
**Final tree:** c21b24f + this report. Ten commits, all under the
frozen LICENSE.

## THE COMMIT LEDGER

| Commit | Content |
|---|---|
| 04abf7d | Δ1→Δ5: E0031 claimed (commit_unknown + the probe payload), the five-class retry taxonomy, the ORA-600 prohibition (E0033-36), the CWE-209 scrub, catalog-as-source generation (errors.src → the .inc + errors.json + ERRORS.md; gen-check) |
| 06e9581 | Δ6→Δ8: the query fingerprint + sys.error_stats, the fault-classed error totals, correlation ids end-to-end, the live-view family (sys.submits — Δ1's probe surface) + THE BROKER FINDING (the local-submit watermark gap, filed to C-2/A5) |
| 27c5a63 | Δ9→Δ13: error-storm suppression, the degraded-mode banner, rustc's auto_apply, the HTTP batch errors[] (Δ12), the verbosity knob |
| 404428c | Item 55-A + the SEC-4 broker fixes: the wire txn bracket (the 'T' byte — T-2's proto-DST finding closed) over the replicated a_txn machinery, pipeline mode's Flush law, A29/A30/A31, the CLI-precedence inversion, the daemon's audit store, the PBKDF2 floor + per-row SCRAM iters |
| e89f8f2 | Item 55-B: COPY binary (the PGCOPY format both ways) + A32's cancel contract (knob-gated keys, the mid-scan sink poll, the wrong-key inertness) |
| 9f1aca6 | Item 56: WS 32→4096 — the caps, the one-poll event loop, the 4K sim with 1024-member fanout at 100% fidelity, the listen-backlog fix the gate exposed |
| 778e1fb | Δ15: THE SELF-CORRECTION GATE — which caught a real Δ3 regression (the classifier's terminal 42601 arm) + three broker findings |
| e006266 | Item 57 + Δ14: OpenMetrics exemplars (the strict grammar), the OTel event ring (error.type), /events |
| c7fa7b8 | Item 60: information_schema over the live-view family, the agent discovery endpoint, the blind-agent gate — which caught the live views' double-CommandComplete bug |
| c21b24f | Item 59: the SIGPROF sampling profiler, folded stacks, /debug/profile, the stack-window walk guard |

## THE ITEM TABLE

| # | Item | Status | The landed surface |
|---|------|--------|--------------------|
| 55 | pgwire 2.0 | **CLOSED** | Pipeline mode (Flush flushes; 3-cycles-one-write battery); the txn bracket (BEGIN/COMMIT/ROLLBACK over a_txn — strict-serializable, atomic COPY, the 'T' byte); SCRAM-SHA-256 verified landed + the per-row iters hardening; COPY binary (PGCOPY both ways, split-chunk carry); A29 NODELAY everywhere; A30's E0037 clean refusal; A31's hardened unit (MDWE documented OUT — the W^X JIT law); A32's cancel contract (BackendKeyData knob-gated, the sink polls the listener per batch, E0025 <1 batch) |
| 56 | WebSocket 32→4096 | **CLOSED** | Caps 4096 conns/128 rooms/4096 subs/1024-member rooms; ONE poll per pump; SEC-3's 8MB out cap stays the kill law; the deflate opt-out asserted per upgrade; the 4K sim: 4096 real upgrades batched, 1024-member fanout 1024/1024 zero-wrong, idle ping/pong, clean reap. The gate exposed env_tcp_listen's 64-backlog (the 65th connect blocked) — raised to 1024 |
| 57 | Metrics 2.0 | **CLOSED** | OpenMetrics exemplars on alecto_errors_total (ALECTO_EXEMPLARS, AXIS; the strict in-battery grammar parser — "exemplars parse" proven against our own emission; knob-off = byte-identical); the OTel event ring + /events (JSON lines, newest first) |
| 58 | Errors 2.0 | **CLOSED (Δ1-Δ15 all landed)** | The full changelist: Δ1 commit_unknown (E0031 + the probe payload); Δ2 the five-class taxonomy (every row classified; E0022/E0037 the reviewed upgrade set); Δ3 the ORA-600 prohibition (E0033 + the enumeration sweep — three more rows, E0034-36); Δ4 the CWE-209 scrub (prod renders redact; debug keeps); Δ5 catalog-as-source (errors.src + gen_errors + the gen-check gate); Δ6 fingerprint + sys.error_stats; Δ7 fault-classed totals; Δ8 correlation ids (both surfaces' arms); Δ9 storm suppression; Δ10 the degraded banner (three surfaces); Δ11 auto_apply; Δ12 the HTTP batch errors[]; Δ13 the verbosity knob; Δ14 error.type (with 57); Δ15 the gate |
| 59 | Sampling profiler | **CLOSED** | SIGPROF/ITIMER_PROF at ALECTO_PROF_HZ (AXIS, default off); the guarded frame walk; the folded dump (consumed per read); /debug/profile on the daemon; verified live with real multi-frame stacks |
| 60 | Introspection 2.0 | **CLOSED (the landed modules' rows)** | information_schema.tables/columns/schemata over the live-view family; the agent discovery endpoint (/agent/discovery: routes, tables, the error registry + taxonomy, the views); the blind-agent gate (enumerate via the standard schema, correct-query from the captured shape — proven). The geo/ts/columnar sys.* rows land with those modules through the same family (the seam documented in sys-tables.md) |

## THE GATES (final tree c21b24f, seed 31337)

| Gate | Result | Verdict |
|------|--------|---------|
| selftest | 15/15 | PASS |
| **test_tx** | **7,859,429/7,859,429** | **BYTE-IDENTICAL** (re-verified at the final tree) |
| **test_pgwire** | **251,147/251,147** | **UNCHANGED** through the txn bracket, the cancel machinery, the auth changes, and the live-view fix |
| **pgwire_prod** | **4,857/4,857** | UNCHANGED |
| test_errors | 1,798/1,798 | grew 456→1,798 with every Δ (the law: the sweep grows with the catalog — 36 rows now) |
| test_fuzz_wire | 300,038/300,038 | +3 (the E0031 claim law) |
| test_ingress | 71,052/71,052 | PASS |
| test_realtime_sync | 339/339 | the frozen realtime battery, byte-identical through the event-loop rework |
| test_operability | 420/420 | +37: the batch endpoint, the discovery contract, the A31 unit law, Δ7's metrics check |
| test_sim_proto | 79/79 | the 'T'-byte re-baseline (count unchanged — the values flipped with the fix) |
| test_sec_auth | 191/191 | the PBKDF2 floor + the generalized iters |
| test_crypto_rls | 110/110 | the RFC vectors untouched |
| test_pgwire_v2 | 439/439 | **NEW** (wired): the live views, the txn bracket, pipeline, COPY binary, A32, the blind agent |
| test_ws_scale | 25,636/25,636 | **NEW** (wired): the 4K gate |
| test_selfcorrect | 165/165 | **NEW** (wired): the Δ15 gate |
| test_metrics2 | 25/25 | **NEW** (wired): the item-57 gate |
| test_profiler | 28/28 | **NEW** (wired): the item-59 gate — the count varies with the sampled stack set (data-dependent CKVs); RC=0 is the gate |
| test_agent_guard / test_rls_leak / test_secret_hygiene / test_dos_perimeter / test_audit | 188 / 104 / 45 / 130 / 991 | all PASS |
| audit-tests | clean | every new battery wired (five new bins) |
| audit-knobs | clean | every new knob classified (ALECTO_ERR_VERBOSITY, ALECTO_AUDIT_OFF, ALECTO_EXEMPLARS, ALECTO_PROF_HZ, ALECTO_WS_SCALE_N, ALECTO_PG_CANCELKEY) |
| gen-check | clean | the catalog, errors.json and ERRORS.md agree with errors.src (36 rows) |

## BYTE-IDENTITY VERDICTS

test_tx 7,859,429 and test_pgwire 251,147 + pgwire_prod 4,857 held
through every landing. The wire laws that made it possible: the cancel
keys, the ParameterStatus trio and the degraded banner ride knobs
(default off); the 'T' byte only flips inside an explicit bracket;
the live-view fix moved no frozen byte (the views had no frozen-gate
coverage — which is exactly how the double-C bug survived until the
strict item-60 gate caught it). test_realtime_sync 339 unchanged
through the ws event-loop rework. The intentional output surfaces:
ERRORS.md (now generated), errors.json (new), /events (new),
/agent/discovery (new), /debug/profile (new) — each gated by its own
contract.

## THE BUGS THE GATES CAUGHT (the honest list — every one fixed in-tree)

1. **Δ15 caught Δ3's regression** — the classifier's 42601 arm was
   terminal, so "string literal too long" classified E0004 instead of
   E0002: a mechanical agent would have taken the wrong remediation
   for every oversized-literal error.
2. **Item 60 caught the live-view double-C** — the family emitted its
   own CommandComplete AND the default lowering appended a second
   with a wrong count, leaving a stale ReadyForQuery downstream of
   every live-view query.
3. **test_ws_scale caught the listen backlog** — env_tcp_listen's 64
   made the 65th concurrent connect BLOCK (found by strace:
   ERESTARTSYS on connect).
4. **The profiler battery caught its own handler segfault** — the
   unguarded frame walk crossed leaf-optimized libc frames; the
   stack-window guard landed.
5. **The SEC-4 broker caught four** — the CLI-precedence inversion
   (the file beat the CLI), the daemon's never-opened audit store,
   the PBKDF2 floor (4096 vs the documented ≥100k) and the store
   bridge's conflated verifier the raise exposed.

## THE BROKER LIST (filed to the owning waves)

1. **THE LOCAL-SUBMIT WATERMARK GAP (C-2/A5, load-bearing):** the
   fixed-width local submit path (a_node_client_submit) never stamps
   op.client/op.req — no session row, no durable watermark for local
   writers (COPY FROM, HTTP auto-CRUD); the network ingress and the
   variable-width path both stamp. txn.c's own comment confirms the
   seam. Δ1's probe contract is true today for network-path clients
   only; the stamp is A5's. The battery pins the current truth both
   ways. Side proof: the in-memory dedup table spans BOTH doors.
2. **E0002's plain-item raise site** (Δ15's finding): a >1024-byte
   plain string-literal SELECT item parses clean and dies at the
   planner with the conflated "$n placeholders" message (E0009); the
   "string literal too long" site exists only on the AGAINST path.
3. **E0007's plain-literal site** (Δ15): the unterminated literal
   surfaces as "expected expression" (E0004) — the classifier's
   "unterminated" arm is dead code on that path.
4. **E0032's paren-literal path** (Δ15): a 600-paren expression
   classifies E0004 on this tree — the depth-guarded recursion is
   not the path the paren-literal takes.
5. **The A30 max_connections cap as a config**: the E0037 refusal is
   wired at the serve cap; the knob-ification (a configurable cap
   beyond the embedder's table size) rides the config-doc wave.
6. **The stale SCRAM comments in crypto.c**: the orchestrator's
   (not duplicated).

## HONEST ATTRIBUTION

- The SCRAM-SHA-256 chain and verifier table were landed (SEC-2)
  before this wave; item 55 verified them and hardened the store
  bridge's iters conflation the PBKDF2 raise exposed.
- The DoS caps, the origin validation, the 8MB out cap and the
  audit-store seam on the ws/http surfaces are SEC-3's; this wave
  built on them (the audit STORE opener, the event ring).
- The string-literal/depth parser findings are filed, not fixed —
  src/query is Q-2's territory and the seeds are in the batteries.
- The sys.* views for geo/ts/columnar wait on those modules (β-2
  in flight); the live-view family is the documented seam they plug
  into.

## MACHINE-LAW COMPLIANCE

nice 19 on every gate; ulimit -v caps (2GB default, 2.8GB for
test_tx per the loop's calibration); one heavy process at a time
(test_tx ran alone; the batteries batched around it); load checked
before builds (the wave waited on sibling fts/chaos runs multiple
times); gen-check and the audit gates run in milliseconds. The
debug instrumentation used to chase the item-56/59/60 bugs was
stripped in-commit — the shipped tree carries zero trace lines
(audit-knobs verifies no unclassified getenv remains).

## WHAT REMAINS FOR THE ORCHESTRATOR

- C-2's A5 stamp (broker item 1) closes Δ1's probe for local
  writers; the battery's pinned assertions flip with it.
- The Δ15 broker findings 2-4 (parser raise sites) are Q-2's.
- The wave-level battery (make check-v2) re-run at the integrated
  tree — my per-commit numbers above are at c21b24f.

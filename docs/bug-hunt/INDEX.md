# Alecto Bug Hunt — Final Comprehensive Index
**Date:** Dec 11, 2026 | **Tree:** bf045d3 (v2.1.2) | **Scope:** Full codebase, B1-B23 excluded

## FINAL TALLY: 226 bugs documented across 244 markdown files

| Source | Bugs |
|--------|------|
| Resident agent, round 1 (systematic full-tree audit) | 33 |
| Engine agent, round 1 (storage/consensus/util/tx/stream/auth/compute) | 53 |
| Net/query agent, round 1 (pgwire/http/ws/jit/sql/plan/exec/parallel) | 50 |
| Resident agent, round 2 (boundary conditions, cross-cutting, btree/db/exec) | 6 |
| Tests/gauntlet agent, round 2 (test harness quality, gauntlet driver, contracts) | 38 |
| Sim/index agent, round 2 (sim kernel, check.c, graph, hybrid, qlang, jit_vec) | 43 |
| Wave 6A (the checker made to fail — two defects the unsound checker hid) | +2 |
| Wave 6A (the sound checker's first battery — the stale-read class it exposed) | +1 |
| **TOTAL** | **226** |

## Severity distribution (all sources combined)

| Severity | Count |
|----------|-------|
| Critical | ~12 |
| High | ~45 |
| Medium | ~90 |
| Low | ~76 |

## The seven findings that change the project's self-understanding

### 1. The linearizability checker misses violations by construction (sim-index-01/02/03/04, critical)
`a_check_run` resets `violations=0` after mid-run folds have already compacted away the evidence. The fold's compression is time-unscoped — a folded DEL excuses all future absent reads. The chunker's overlap extension hands the DFS 80 records but the loader reads 40 — ops 41-80 silently unverified. **The "0 linearizability violations" in every README gate is not a verified claim — the checker can miss violations by design.**
**RESOLVED (v2.1.2 wave 6A): all five checker-soundness defects fixed (sim-index-01..05) plus two the unsound checker had been hiding — sim-index-45 (the chunker's tail chunks fabricated violations for legal histories; the unscoped poss was papering over them — two wrongs cancelled) and sim-index-44 (the linear-scan memo made budget exhaustion itself un-affordable). The checker now has permanent proof-of-teeth vectors (selftest `checker_teeth`, 5 defects, each made to fail pre-fix), a time-scoped fold summary (possibly-final synthetic records with real intervals), causally self-contained chunking with carry, a hash memo, a dynamic final-pass bucket, and an honest bounded-verification census printed on every gate (`unverified`/`truncated`). The chaos battery was re-run with the sound checker — the real violation count is the wave-6A report's headline number.**

### 2. sim_parallel's crash cycle never calls a_db_recover (sim-index-28, critical)
**RESOLVED (v2.1.2 wave 6A): the reopen contract landed (a_db_recover + the recovery-settle checkpoint), the vacuous re-seed removed, the replay gate windowed in id order and var-aware (insert_v rows are pool-resident, not WAL-durable — re-driven on replay exactly as raft re-drives its var entries), and the harness gained the kill-at-every-op-window crash-atomicity sweep: pre-fix its first window failed with "seeds rows=0 want=10000" — nothing ever survived; post-fix 17/17 windows atomic, 12 in-cadence crashes, zero atomicity violations. THE HEADLINE CONSEQUENCE OF FINDING 1's FIX: the sound checker's first battery reports 41 linearizability violations across 12 seeds (0/12 pass) — pinned, not excused. RESOLVED (v2.1.2 wave 7A, engine-54): the 41 decomposed into two checker defects — a psyn-slot lifecycle bug that silently evicted possibly-final acked writes from the fold's retained history (39), and a one-ack-at-a-time lost-ack demotion that could not excuse a lying flush's whole ack batch (2, seed 10). The engine's read path was exonerated by the completed forensic chain (seed-2 key 95: the served value was the cluster's actual last committed write, a legal linearization of overlapping acks). 12/12 PASS at zero; the chaos gate demands PASS; the class may never return.**

### 3. The gauntlet's kill scenario never fires (tests-gauntlet-12, critical)
The tenant readiness poll runs before the seed it polls for. The 60-second no-ACK timer kills the driver mid-setup. **The "5 nodes die mid-fsync mid-load" headline scenario never happens — the PASS is theater.**

### 4. The AVG test ground truths encode the AVG-returns-SUM engine bug (BUG-Q1 + tests-gauntlet-04/29)
The engine bug (AVG returns SUM) is encoded in the test's expected values. **Fixing the engine breaks the test; "fixing" the test to match the engine makes the bug permanent. Both must be fixed in the same wave.**

### 5. The gauntlet's 7/10 surfaces have no nonzero gate (tests-gauntlet-16, critical)
WebSocket deltas, vector, pgwire, COPY, portals, edge, tenant queries, ledger — all can be identically zero and the gauntlet still prints PASS. **The gauntlet's green light doesn't mean what it says it means.**

### 6. Raft wire protocol has three independent RCE-class bugs (engine-01/02/03)
- Unvalidated config entry overflows a stack array on every applying node
- Frame length overflow reads ~4 GiB from the datagram buffer
- Wire source index ≥ 32 ORs into the adjacent log pointer
**One forged UDP datagram can remotely execute code on any Alecto node.**

### 7. WASM memory.grow u32 wrap → heap overflow (engine-04 / resident BUG-W3)
A single WASM instruction from any edge function allocates a tiny buffer and memcpys 16 MiB into it. **Found independently by two auditors.**

## Cross-validated findings (independently confirmed)

| Finding | Auditors |
|---------|----------|
| WASM memory.grow overflow | resident + engine |
| Transport u32 seq wraparound | resident + engine |
| AVG returns SUM | resident + tests-gauntlet (ground truth encoding) |
| SOP_LIKE missing from parallel | net-query + tests-gauntlet |
| a_flist_new unchecked | resident + engine |
| a_timers silent OOM | resident + engine |
| vpslld/vpsrld encoding swap | sim-index (objdump-verified) + net-query (VBLENDVPD class) |

## Systemic patterns across all 223 findings

### 1. Protocol parsers built feature-first, not adversarially (20+ bugs)
Every wire protocol — raft proto, pgwire, HTTP, WebSocket, sync, Arrow — has at least one unchecked length, integer overflow, or missing bounds check. The raft wire has three RCEs; the WebSocket handler has a remote stack smash.

### 2. Test infrastructure asserts less than it claims (30+ bugs)
The linearizability checker misses violations. The gauntlet's kill scenario never fires. The AVG ground truth encodes the engine bug. The crash recovery test never recovers. The "verified" counters in the sim harnesses are not always verified. **The testing infrastructure needs its own audit gate.**

### 3. Error-path discipline is inconsistent (25+ bugs)
Some paths abort loudly (poison), some silently continue, some return errors that are ignored by callers, some leak resources. The fail-stop law is a good design that's applied to about 70% of the error paths.

### 4. JIT encoding has host-masked bugs (8 bugs)
The VBLENDVPD/VBLENDVPS/vpslld/vpsrld encodings produce wrong results on real AVX2 hardware. The sim can't catch them (no AVX2 in the sim's differential — both sides run the same wrong code).

### 5. Reserved-band key collision (4 bugs)
User data can write into the blob store, branch state, and catalog key spaces. The txn layer guards its own band; no other layer does.

## Deliverable
All 223 bugs documented in 241 markdown files at `/tmp/alecto-bug-hunt/`. Each contains: exact code snippet with line numbers, severity, why it's a bug, trigger/reproduction, and suggested fix.

**Recommended triage order:**
1. The 12 criticals (remote code execution, data loss, testing-infrastructure unsoundness)
2. The AVG feedback loop (engine + test ground truth must be fixed together)
3. The linearizability checker soundness (sim-index-01 through 05 — the checker itself needs a checker)
4. The gauntlet's silent-zero surfaces (tests-gauntlet-16 — the gauntlet needs its own audit gate)
5. The JIT AVX2 encoding errors (produce wrong user-visible results on real hardware)

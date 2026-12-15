# β-1 WAVE BRIEF — S-2: STORAGE 2.0 (items 1-11)

**Base:** v0.0.1-alpha + closeout (`bfeb852` is the freeze). **Plan of
record:** docs/design/V0.0.2-PLAN.md (binding — items, gates, and scope
notes verbatim). **License:** every commit from wave one rides the
frozen BSL 1.1 + Alecto Additional Use Grant.

## THE MISSION

Storage 2.0: the I/O layer, the page family, and the pool rebuilt to
the research-informed targets. Eleven items, every one with its gate.
The plan's research citations are design inputs, not cargo — the
zero-dependency C17 law holds at every line.

## THE ITEMS (gates are the plan's, verbatim)

| # | Item | Gate |
|---|------|------|
| 1 | io_uring write path — RAW SYSCALLS (`io_uring_setup/enter/mmap`, NO liburing): WAL batched fsync, O_DIRECT async reads. **The pwritev+fdatasync fallback stays the default when io_uring is unavailable (ARM box, older kernels) — format law unchanged either way** (scope note 2) | ≥150K durable writes/s NVMe; CPU/write −20% |
| 2 | Recovery 2.0: parallel WAL replay + snapshot checkpoints (bounds the measured 250s SMR tail — the alpha's Part-E miss) | 64MB <500ms; 1GB <5s |
| 3 | Backup parallelism (multi-stream, chunked — the measured 2,746ms stall) | stall <500ms NVMe |
| 4 | Page checksum 2.0: xxHash3-64 alongside CRC32C — format bit, verifier accepts both (frozen-format law: version field + backup-verifier law day one) | corruption tripped in gauntlet on both algs |
| 5 | **THE SEAM ITEM — LANDS FIRST, IN THE FIRST COMMIT:** zone maps: per-page min/max in the page header; the header struct is S-2's to define and land before anything else — Q-2's jit.c consumes it read-only | selective cold scan I/O −80% |
| 6 | Page Bloom filters (key presence, ~9.6 bits/key @1% FPR) for point-lookup pruning | miss-path reads skip B+Tree descent ≥60% |
| 7 | B+Tree prefix+tail key compression (Gao '24) | +50% leaf density; scan retained ≥1B rows/s |
| 8 | Blob page store: direct blob pages, B+Tree holds (page,off,len) — closes the 70× amplification | blob write amp ≤3×; 800 MB/s class |
| 9 | Pool 2.0: LeanStore-informed exclusive/shared/optimistic page modes + adaptive eviction (TinyLFU/AdaptiveClimb-class autopilot) | point hit >95%, seq hit >90% under churn |
| 10 | SMR/FDP placement awareness: sequential-band WAL layout (ZoneFS-informed); FDP reclaim-unit hints when NVMe exposes them | SMR recovery <2× NVMe; no 4.6s seek storms |
| 11 | Group-commit autopilot (fsync-cost × hit-rate driven batch sizing) | durable writes variance −50% under burst |

## FILES (yours alone)

src/storage/ (wal.c pool.c db.c btree.c vpage.c blob.c backup.c env.c)
+ include/wal.h pool.h btree.h vpage.h blob.h backup.h env.h. Q-2 owns
src/query/* — the ONLY cross-boundary artifact is the zone-map page
header struct: you land it (first commit), Q-2 reads it. No other
query-file touches.

## THE LAWS

- **Zero-dep C17 `-Werror -pedantic`**; the v2.1.2 machine law in full
  (nice 19, per-test VA caps, ONE heavy process, ps+free check,
  single-job builds, 4 agents max machine-wide).
- **Byte-identity** where behavior-neutral: test_tx 7,859,429
  byte-identical at every landing that doesn't intentionally change
  bytes. Items 4/5/6/7/8 change formats — each carries the
  frozen-format law (version field, loud refusal on foreign magic,
  old-reader safety, backup-verifier law) and its own re-baselined
  gate.
- **The comment census is sacred** — the closeout's headers and the
  bug-hunt citations ride every edit.
- **audit-tests/audit-knobs**: every new binary wired, every new knob
  classified, at landing.
- **Census**: every item landed or deferred with its written reason.

## GATES (the standing battery + the new)

selftest 15/15; test_tx 7,859,429 byte-identical; the storage legs
(btree_vals, vpage, backup, gc_auto, pool_perf, wal_perf, a5_overflow,
compress) green at every landing; the sim legs (sim_vals, sim_tx's
settle law, sim_dbsp at the calibrated caps); the gauntlet at the wave
boundary. New benches for the new gates (recovery 2.0, io_uring,
backup parallel) land WITH the items and wire into WAVE_TESTS or the
bench set per the plan.

## REPORT

The per-item table (landed/deferred + reason), every gate's number,
byte-identity verdicts, format-law compliance per new structure,
machine-law compliance, honest attribution. The orchestrator fetches
from your clone.

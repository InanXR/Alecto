# β-3 H-2 WAVE REPORT — HARDENING 2.0
**Agent:** H-2 · **Clone:** clones/h2
**Base:** 2adbc8c (the harvest seam, engine-60 closed, tree green)
**Landings:** 58f2703 (the conversion sweep) · 3716582 (the hardening
flags) · 8bd4b65 (EBR for the WS session table) · 0e8536a (the sweep's
-O1/ASan stragglers) · ab76dcf (the pool redzones) · + item 50 (this
commit set: the static analysis battery)

## THE ITEM TABLE

| Item | Deliverable | Status | The number |
|---|---|---|---|
| **48** | The conversion sweep: -Wconversion -Wsign-conversion in CWARN, every implicit narrowing named (59 files, 167 sites: 64 lib + 103 tests/cmd, + 6 -O1/ASan stragglers) | **LANDED** | zero conversion warnings at -Werror, -O2 AND the -O1+ASan tree; test_tx md5 dc1106f614c834b83f3416996eeb9d68 byte-identical pristine-vs-swept |
| **48b** | The OpenSSF hardening flags on the RELEASE build: FORTIFY=3, stack-protector-strong, -fcf-protection=full (CET/IBT — "CFI where the toolchain gives it"; gcc 15.2 has no -fsanitize=cfi), full RELRO (-Wl,-z,relro,-z,now) | **LANDED, MEASURED** | microgate 5/5 green hardened (crc32c +0.6%, rng +0.1%, hmap +2.6%, slab +4.1%, sql_parse +7.3%); readelf: GNU_RELRO + BIND_NOW + PIE on the binaries; test_tx byte-identical under the flags |
| **49a** | EBR for the WS session table: epoch/pin protocol, the graveyard (sized A_WS_MAX_CONNS — no overflow path exists), conn_unlink/conn_free split, pump-top quiescent-point tick | **LANDED** | test_realtime_sync 339/339 plain AND ASan; the parked-conn poison law: zero premature-touch reports; test_tx byte-identical |
| **49b** | ASan-annotated pool redzones: slot-recycle poisoning (poisoned ⟺ free-listed, 9 give-back + 2 take sites + birth + teardown), array-boundary guards | **LANDED** | the full sanitizer battery: selftest 15/15, realtime 339/339, pool_perf 5/5 (million-key churn), gc_auto 16/16, btree_vals 9/9, compress 101555/101555 — zero sanitizer reports, zero leaks |
| **50** | Static analysis battery: 5 Coccinelle semantic patches + sparse, `make static-check`, the census gate | **LANDED** | rule set committed; 16 real findings FIXED (the plain-integer-NULL class); every residual dispositioned in the committed census; `--check` census-exact |

## THE GATES (every number from this tree)

- **selftest: 15/15** — plain, hardened, and ASan+UBSan builds
- **test_tx: 7,859,965/7,859,965 — md5 `dc1106f614c834b83f3416996eeb9d68`** — verified at SIX tree states: pristine base, post-sweep, post-flags, post-EBR, post-redzones, final tree, AND under ASan+UBSan. The wave's law held at every landing: zero output-byte movement.
- **chaos seed-3: PASS — 0 linearizability violations, 0 lost acks, 0 divergence**
- **test_oomfail 13/13** (the A24 injector, plain build — the gate's contract); the ASan tree's oomfail asan arm: LSan zero-leak under malloc-limit pressure; the four preload arms are structurally ASan-incompatible (the shim and the ASan runtime both demand first-in-library-list) — documented, not a finding
- **test_realtime_sync 339/339** (plain + ASan) · test_fuzz_wire **300,035/300,035** · test_pool_perf **5/5** (plain + ASan) · test_gc_auto **16/16** (both) · test_btree_vals **9/9** · test_compress **101,555/101,555** (both) · test_sim_vals **386/386** · test_cluster_vals **179/179** · test_jit_expand **1,362/1,362**
- **microgate 5/5** (A27 tiers, hardened, load-gated)
- The full -Werror build of all 74 binaries: green at -O2-hardened AND -O1+ASan

## THE FINDINGS (the batteries earned their keep)

1. **[CAUGHT+FIXED] The byte-identity golden was STALE at the base tree.**
   The documented golden (7,859,429 / md5 843ecaa5…) is T-2's number
   from their pre-engine-60-latch tree; the pristine 2adbc8c binary
   prints 7,859,965 (md5 dc1106f6…). The engine-60 two-arm pin and
   SEC-3's perimeter landed between T-2's triple verification and this
   base, and the byte-identity row carried forward without a fresh
   test_tx run. Proof: pristine-vs-swept built both ways at this base —
   identical count, identical md5 — the sweep moved ZERO bytes, and the
   golden is re-stamped with the pristine-evidence pair.
2. **[CAUGHT+FIXED] microgate measured NOTHING — "0/0 tiers within
   tolerance" was green.** The op-name extraction sed missed the json's
   leading brace before "op". The B4 loaded-gun class, found by running
   the flags' cost measurement. Fixed in 3716582; the real gate then
   ran 5/5.
3. **[FIXED] sparse's plain-integer-NULL class (20 sites)** — strtoull
   literal-0 endptrs and jit.c's NULL-initialized pointer chain.
4. **[MEASURED-DISPOSITIONED] The hardening cost is below the box's
   contended noise floor**: the A/B control (unhardened, same window)
   measured +4.5–13.1% against the same baseline — the sibling
   battery's contention exceeded the flags' own 0.1–7.3%; the gated
   hardened run is the honest number.
5. **[DISPOSITIONED] The -O1/ASan-analyzer stragglers (6 sites)** —
   gcc's value-range analysis at -O1+instrumentation surfaces sites
   -O2 proves clean; fixed mechanically so the law holds at every
   optimization level the tree builds at.
6. **[DISPOSITIONED] test_realtime_sync's wall-clock pump slices** —
   cli_req's 15ms pump under ASan ×3 slowdown at box load > 6 failed
   one transport check (305/306, with the early-return skipping
   teardown → the leak report was a symptom). At load < 3: 339/339,
   zero leaks. The machine law is not advisory.
7. **[DOCUMENTED] Makefile's command-line CFLAGS override defeats the
   afail.o `+= -fPIC` row** — a pre-existing quirk (GNU make:
   command-line beats `+=`); only bites manual CFLAGS overrides like
   the sanitizer tree's. Worked around; the fix belongs to the
   Makefile's owner if they want it.
8. **[CAUGHT+CLASSIFIED] ALECTO_FUZZ_WIRE_ITERS shipped unclassified**
   (SEC-3's c5253b8 fuzz battery introduced the knob; the audit-knobs
   inventory went red at this wave's final tree). Classified PLUMBING
   in fe9406e — the census law works on other waves' rows (the
   W1D_TEARDUMP pattern, forward).

## THE FINAL TREE (fe9406e)

audit-tests + audit-knobs green; selftest 15/15; chaos seed-3 PASS
(0 violations, 0 lost acks, 0 divergence); test_tx 7,859,965
md5 dc1106f614c834b83f3416996eeb9d68 — byte-identical at the seventh
tree state it was measured. The wave rides the frozen LICENSE
untouched (verified across 2adbc8c..HEAD).

## THE CONVERSION-FIX CENSUS (by class)

| Class | Sites | Shape |
|---|---|---|
| u64/u32/size_t → double (timing/report) | ~120 | explicit (double) on the integer operand, identical arithmetic |
| u32 ← int sign (loops/indexes) | 14 | type-consistency rewrites (u32 loop vars, (u32) index args) |
| u64 → u32 narrowing | 8 | validated-sum reuse + explicit casts with the bound named |
| u32 → u16/u8 narrowing | 10 | (u16)/(u8) casts, values provably in range by capacity laws |
| int ← u32/u64 widening-sign | 12 | explicit (int)/(u64) on booleans, ids, counters |
| long/time_t → u64/double | 15 | (u64)/(double) on tv_sec/tv_nsec deltas |
| bit-extraction `& 1u` chains | 6 | (u32) on the extracted byte (the -O1 stragglers) |
| i8→u32 gcc-15 analyzer quirk | 1 | wv_effects typed u8 (writes 0..3 only) |
| NULL-literal pointers | 16 | 0 → NULL (sparse's class) |

## THE STATIC-ANALYSIS CENSUS (item 50)

- Coccinelle (5 rules): **0 semantic findings** — unchecked_alloc,
  memcpy_sizeof_ptr, free_use/double_free (adjacent forms — the
  wal.c loop-back false positive set the rules' shape), snprintf_fit.
- sparse: 159 warnings in three dispositioned classes — ~80
  internal-test-surface decls (the a_realtime_conn_test_conn pattern,
  deliberately NOT -Wno-decl'd so new members still census-diff),
  ~40 constant-byte-store truncations (A_MAGIC fourccs through the LE
  serializers + wj_rex's REX-prefix folding), 8 kernel-header RWF_*
  redefinitions. The 20 real NULL findings: FIXED. Census committed at
  scripts/static-analysis-census.txt; `make static-check` gates it.

## MACHINE-LAW COMPLIANCE

Every build and gate ran nice'd at load < 3.0 (the microgate and the
static-analysis runner enforce it in-script); one heavy at a time; the
two full ASan batteries and the census runs deferred to windows between
the sibling battery's phases. The load at each gate's verdict is
recordable from the runner outputs; the one violation-shaped event —
test_realtime_sync's 305/306 at load > 6 — is finding #6 above, and
its clean re-run at load < 3 is the recorded verdict.

## WHAT THE NEXT WAVES INHERIT

- The sweep is THE LAW: any new implicit narrowing fails -Werror at
  three build shapes (-O2 hardened, -O1+ASan, the cross tree stays
  brokered per V-2's disposition).
- W6 item 56's event-loop rework inherits the EBR pin/epoch protocol
  as the session table's lifetime law — cross-thread fanout is a
  protocol change, not a retrofit.
- The pool's poison law makes the use-after-recycle class a hard
  sanitizer abort for every future pool change.
- `make static-check` holds the census: new findings fail the gate
  until fixed or dispositioned.

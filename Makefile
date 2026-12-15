# Alecto — zero-dependency, crash-safe, distributed key-value database.
# Copyright (c) 2026 Inan (the Alecto author), operating under trade
# license issued by Netrakona Municipality, Bangladesh. Licensed under
# the Business Source License 1.1 with the Alecto Additional Use Grant —
# see LICENSE in the repository root. Change License: Apache-2.0;
# Change Date: 2030-12-31.
#
# Layers (src/):
#   util/       leaf libraries: hashing, RNG, CRC, allocation, timers
#   storage/    DIO storage engine: pool, btree, WAL, database
#   query/      query language: parser, interpreter, x86-64 JIT
#   consensus/  Multi-Raft: log replication, transport, node glue
#   sim/        deterministic chaos simulator + linearizability checker
#
# Binaries (bin/):
#   alecto-sim    simulator, selftests, chaos, soak
#   alecto-jit    JIT micro-benchmarks and differential tests
#   alecto-bench  real-disk throughput/latency benchmarks
#   alectod       the database daemon
#
# Zero external dependencies: libc and the OS only.

CC       ?= cc
CFLAGS   ?= -O2
CWARN    := -std=c17 -Wall -Wextra -Wshadow -pedantic -Werror -Wno-unused-parameter
# 0.0.2 W5 item 48 (the conversion sweep): -Wconversion -Wsign-conversion
# are THE LAW now — every implicit narrowing is named at the site as an
# explicit cast (or restructured when the narrowing was a bug) and the
# tree compiles warning-clean under both flags forever after. Byte-
# identity gates the sweep: test_tx's 7,859,429 output bytes and the
# golden md5 must not move (casts are behavior-neutral by proof).
CWARN    += -Wconversion -Wsign-conversion
# alpha ARM64 wave: on a native aarch64 host the compiler defaults to
# -ffp-contract=fast and would fuse a*b+c into FMADD, breaking the
# frozen C reference kernels' op-for-op rounding against BOTH the
# hand-emitted A64 kernels and the x86 baseline. The flag is inert on
# x86-64 (baseline ISA has no FMA) — the x86 build does not move.
ifeq ($(findstring aarch64,$(shell $(CC) -dumpmachine 2>/dev/null)),aarch64)
CWARN += -ffp-contract=off
endif
CDEFS    := -D_GNU_SOURCE -D_DEFAULT_SOURCE
CINCLUDE := -Iinclude
LIBS     := -lm

# --- 0.0.2 W5 item 48: the OpenSSF hardening profile (RELEASE) ---------
# The C-memory-safety program's flag half, on the native release build
# only (the aarch64 cross rows keep their own documented flag law — the
# cross gcc's format-truncation break in error.c stays brokered per
# V-2's disposition; hardening the cross build is not this wave's
# motion). The -Wl pair rides CFLAGS: every link rule passes $(CFLAGS)
# and compile-only invocations ignore -Wl (verified: zero new warnings
# at -c under -Werror).
#   -D_FORTIFY_SOURCE=3  __builtin_dynamic_object_size checking (glibc
#                         2.34+ level; upgrades Ubuntu's default =2);
#                         aborts instead of corrupting on a caught
#                         overflow — no legal path changes anywhere.
#   -fstack-protector-strong  canaries on frames with arrays or address
#                         locals (the smash-the-stack tripwire).
#   -fcf-protection=full  gcc's forward-edge CFI (Intel CET: IBT+SHSTK
#                         emission) — "CFI where the toolchain gives
#                         it": clang's -fsanitize=cfi does not exist in
#                         gcc; CET is what gcc 15 gives. Runtime
#                         enforcement needs CET hardware; the emission
#                         is OpenSSF-standard and inert on pre-CET
#                         silicon.
#   -Wl,-z,relro -Wl,-z,now   full RELRO: the GOT lands in a read-only
#                         page after relocation (defeats GOT overwrite).
# COST (measured on this box, A27 microgate, load-gated): every tier
# inside the noise floor — numbers in the wave report. The debug
# target REPLACES CFLAGS wholesale (-O0 cannot host FORTIFY; ASan owns
# checking there) and the jit_scalar_base rows keep their override
# CFLAGS (the bench baseline is a frozen artifact).
CFLAGS   += -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fcf-protection=full
CFLAGS   += -Wl,-z,relro -Wl,-z,now

# --- sources -----------------------------------------------------------------
UTIL_SRC      := $(sort $(wildcard src/util/*.c))
STORAGE_SRC   := $(sort $(wildcard src/storage/core/*.c src/storage/io/*.c))
QUERY_SRC     := $(sort $(wildcard src/query/parser/*.c src/query/planner/*.c src/query/exec/*.c src/query/jit/*.c))
CONSENSUS_SRC := $(sort $(wildcard src/consensus/*.c))
SIM_SRC       := $(sort $(filter-out src/sim/sim_tx.c src/sim/sim_dbsp.c src/sim/sim_index.c src/sim/sim_sec.c,$(wildcard src/sim/*.c)))
TX_SRC        := $(sort $(wildcard src/tx/*.c))
INDEX_SRC     := $(sort $(wildcard src/index/*/*.c))
STREAM_SRC    := $(sort $(wildcard src/stream/*.c))
NET_SRC       := $(sort $(wildcard src/net/*.c))
AUTH_SRC      := $(sort $(wildcard src/auth/*.c))
COMPUTE_SRC   := $(sort $(wildcard src/compute/*.c))
LIB_SRC       := $(UTIL_SRC) $(STORAGE_SRC) $(QUERY_SRC) $(CONSENSUS_SRC) $(SIM_SRC) $(TX_SRC) $(INDEX_SRC) $(STREAM_SRC) $(NET_SRC) $(AUTH_SRC) $(COMPUTE_SRC)

# tests/ is organized by category (core, sim, net, security, bench,
# support, probes); the object tree mirrors the category paths.
TEST_ALL_SRC  := $(sort $(wildcard tests/*/*.c))
# v2 wave test binaries (standalone mains; seed via argv)
# alpha wave α-1 (Agent O): test_operability is the C1-C5+D3 battery —
# appended to the wire's end to keep the historical prefixes untouched.
WAVE_TESTS    := test_tx test_variant_branch test_crypto_rls test_catalog_graph \
                test_vector test_fts_hybrid test_fts_fst test_dbsp test_sql test_pgwire test_realtime_sync \
                test_arrow_blob test_auth_wasm test_vpage test_btree_vals \
                test_cluster_vals test_sim_vals test_pgwire_prod test_planner_v2 test_vector_v2 test_edge test_sim_parallel test_sim_dbsp test_sim_sec test_sim_index test_sim_tx test_rejoin test_transport_mux test_membership test_snapcatch test_dedup_failover test_lease_skew test_transfer test_flowctrl test_pool_perf test_wal_perf test_gc_auto test_jit_expand test_backup test_parallel test_explain_analyze test_session test_sysviews \
                test_qcorrect \
                bench_plancache \
                test_ingress \
                test_geo \
                test_ts \
                test_columnar \
                test_jit_a64 \
                test_vec_a64_harness \
                test_operability \
                test_errors \
                test_pgwire_v2 \
                test_ws_scale \
                test_selfcorrect \
                test_metrics2 \
                test_profiler \
                test_sec_auth \
                test_agent_guard \
                test_audit \
                test_dos_perimeter \
                test_fuzz_wire \
                test_rls_leak \
                test_secret_hygiene \
                test_tde \
                test_noise \
                test_a5_overflow \
                test_compress \
                test_ssi \
                test_ttl \
                test_triggers \
                bench_reads \
                test_stacklaw \
                test_oomfail \
                test_micro \
                test_oracle \
                test_soak \
                test_sim_proto
# alpha wave-2 (alpha-consensus-01 landed): bench_reads EARNS its battery
# re-admission — the m3 wedge is dead (the quorum-anchored deny + the
# group-persist flush-count law); the battery runs the quick shape
# (BENCH_READS_QUICK=1, wired in scripts/gates/check-v2-loop.sh) and the
# full-disk/3-node legs remain the operator's one-command bench.

# --- objects (build tree mirrors the source tree) -----------------------------
OBJ     := build
LIB_OBJ := $(patsubst src/%.c,$(OBJ)/src/%.o,$(LIB_SRC))
# mirrored object path per test source basename: <name>_OBJ
$(foreach s,$(TEST_ALL_SRC),$(eval $(basename $(notdir $(s)))_OBJ := $(patsubst tests/%.c,$(OBJ)/tests/%.o,$(s))))
DEPS    := $(LIB_OBJ:.o=.d) $(selftest_OBJ:.o=.d) $(OBJ)/cmd/%.d

# --- binaries ------------------------------------------------------------------
BINS := bin/alecto-sim bin/alecto-jit bin/alecto-bench bin/alectod

# 0.0.1-alpha Part-E benchmark binaries (the E-scaffold): the new
# tests/bench_*.c over the full lib object set PLUS the operator's
# preserved harnesses (bench_alecto_vec/fts, gen_vectors/ft) wired into
# the build for the first time — one-command reproducibility is the
# alpha contract. The runner is scripts/bench/alpha-bench.sh.
# 0.0.2 β-1 (item 1): bench_io_uring joins the set — the io_uring
# write path's own gate numbers (durable writes, CPU/write, the
# async-read replay pipeline).
# 0.0.2 β-2 (item 34, G-2): bench_geo joins the set — the geo gates at
# 1M points (kNN pts/s, the <5ms rect, the dateline shape).
ALPHA_BENCHES := bench_alpha_read bench_repl bench_recovery bench_backup_stall \
                 bench_alecto_vec bench_alecto_fts bench_io_uring bench_geo bench_ts bench_columnar bench_fts_v2 \
                 bench_pgwire_pipeline
ALPHA_GEN := gen_vectors gen_fts
ALPHA_BENCH_BINS := $(patsubst %,bin/%,$(ALPHA_BENCHES) $(ALPHA_GEN))
WAVE_TEST_BINS := $(patsubst %,bin/%,$(WAVE_TESTS))

all: $(BINS) $(WAVE_TEST_BINS) $(ALPHA_BENCH_BINS)

# --- rules ---------------------------------------------------------------------
define COMPILE
@mkdir -p $(dir $@)
@echo "  CC  $<"
@$(CC) $(CFLAGS) $(CWARN) $(CDEFS) $(CINCLUDE) -MMD -MP -c $< -o $@
endef

$(OBJ)/src/%.o: src/%.c
	$(COMPILE)

$(OBJ)/tests/%.o: tests/%.c
	$(COMPILE)

$(OBJ)/cmd/%.o: cmd/%.c
	$(COMPILE)

# --- scalar baselines for the JIT bench -------------------------------------------
# cmd/jit_scalar_base.c is compiled twice from one identical source: once
# letting gcc -O3 -march=native auto-vectorize the natural loop (with a
# vectorization report as evidence), once pinned scalar as the honest floor.
# SCALAR_SUF renames the exported symbols so both objects link into one binary.
VEC_REPORT := build/vec-report.txt

$(OBJ)/cmd/jit_scalar_base.o: override CFLAGS := -O3 -march=native -DSCALAR_SUF=_o3 -fopt-info-vec-optimized=$(VEC_REPORT)
$(OBJ)/cmd/jit_scalar_base.o: cmd/jit_scalar_base.c
	$(COMPILE)

$(OBJ)/cmd/jit_scalar_base_novec.o: override CFLAGS := -O3 -march=native -fno-tree-vectorize -DSCALAR_SUF=_novec
$(OBJ)/cmd/jit_scalar_base_novec.o: cmd/jit_scalar_base.c
	$(COMPILE)

bin/alecto-sim: $(LIB_OBJ) $(selftest_OBJ) $(OBJ)/cmd/alecto_sim.o
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -rdynamic -o $@ $^ $(LIBS)

bin/alecto-jit: $(LIB_OBJ) $(OBJ)/cmd/alecto_jit.o $(OBJ)/cmd/jit_scalar_base.o $(OBJ)/cmd/jit_scalar_base_novec.o
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -rdynamic -o $@ $^ $(LIBS)

# wave test binaries: standalone mains over the full lib object set.
# Every test/bench/gen source lives in a tests/<category>/ subfolder; the
# mirrored object path is looked up by basename via <name>_OBJ (defined
# above), and one explicit link rule is generated per binary so the
# category layout stays the single source of truth.
define LINK_BIN
bin/$(1): $$(LIB_OBJ) $$($(1)_OBJ)
	@mkdir -p bin
	@echo "  LD  $$@"
	@$$(CC) $$(CFLAGS) -rdynamic -o $$@ $$^ $$(LIBS)
endef
BENCH_ALL := $(filter-out $(WAVE_TESTS) $(ALPHA_BENCHES) $(ALPHA_GEN),$(basename $(notdir $(wildcard tests/bench/*.c))))
$(foreach t,$(WAVE_TESTS) $(ALPHA_BENCHES) $(ALPHA_GEN) $(BENCH_ALL),$(eval $(call LINK_BIN,$(t))))

# v2.1.1 wave 1: sim-workload harnesses link their workload object.
# The four workloads (tx/dbsp/index/sec) are excluded from SIM_SRC to
# avoid a_sim_work_* symbol collisions; each harness carries exactly
# one, appended here. Without these rules the binaries do not link —
# which is how four harnesses shipped unwired for an entire release.
bin/test_sim_tx:    $(OBJ)/src/sim/sim_tx.o
bin/test_sim_dbsp:  $(OBJ)/src/sim/sim_dbsp.o
bin/test_sim_index: $(OBJ)/src/sim/sim_index.o
bin/test_sim_sec:   $(OBJ)/src/sim/sim_sec.o

# 0.0.2 β-3 (amendment A24): the deterministic malloc-failure injector —
# a DEV-TOOL preload shim, never linked into any product binary. The OOM
# battery (test_oomfail) preloads it into its sweep children; arming is
# ALECTO_FAIL_ALLOC=N (default: disarmed, every release byte identical).
bin/libafail.so: $(afail_OBJ)
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -shared -fPIC -o $@ $^ -ldl
# the shim must compile PIC (it is loaded into arbitrary processes);
# it links libdl for dlsym on the toolchain's default resolver
$(afail_OBJ): CFLAGS += -fPIC

# the OOM battery needs the shim present next to the binary (the
# children resolve bin/libafail.so relative to /proc/self/exe).
# Prerequisite-only rule: the generated link rule above supplies the
# link recipe; this line adds the .so as a dependency.
bin/test_oomfail: bin/libafail.so

bin/alecto-bench: $(LIB_OBJ) $(OBJ)/cmd/alecto_bench.o
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -rdynamic -o $@ $^ $(LIBS)

alpha-benches: $(ALPHA_BENCH_BINS)

bin/alectod: $(LIB_OBJ) $(OBJ)/cmd/alectod.o
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -rdynamic -o $@ $^ $(LIBS)

# --- 0.0.2 item-58 Δ5: the catalog's generator -------------------------------
# tools/errors.src is the single source; bin/gen_errors emits the .inc,
# errors.json and the ERRORS.md block. `make gen` regenerates the three
# committed artifacts; `make gen-check` (wired into check-v2) regenerates
# into a scratch dir and diffs — the doc/catalog bidirectional gate.
GEN_MAX := $(shell sed -n 's/^ *A_EID_MAX *= *\([0-9]*\).*/\1/p' include/error.h | head -1)
bin/gen_errors: $(OBJ)/cmd/gen_errors.o
	@mkdir -p bin
	@echo "  LD  $@"
	@$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

gen: bin/gen_errors
	@bin/gen_errors tools/errors.src src/util/error_catalog.inc \
	    errors.json /tmp/alecto-errors_table.md --max $(GEN_MAX)
	@python3 scripts/tools/splice-errors-md.py /tmp/alecto-errors_table.md \
	    docs/reference/ERRORS.md
	@echo "gen: artifacts regenerated from tools/errors.src"

gen-check: bin/gen_errors
	@mkdir -p /tmp/alecto-genchk
	@bin/gen_errors tools/errors.src /tmp/alecto-genchk/error_catalog.inc \
	    /tmp/alecto-genchk/errors.json /tmp/alecto-genchk/errors_table.md \
	    --max $(GEN_MAX) >/dev/null
	@cmp -s /tmp/alecto-genchk/error_catalog.inc src/util/error_catalog.inc \
	  || { echo "GEN DRIFT: src/util/error_catalog.inc != errors.src (run: make gen)"; exit 1; }
	@cmp -s /tmp/alecto-genchk/errors.json errors.json \
	  || { echo "GEN DRIFT: errors.json != errors.src (run: make gen)"; exit 1; }
	@python3 scripts/tools/splice-errors-md.py --check /tmp/alecto-genchk/errors_table.md \
	    docs/reference/ERRORS.md \
	  || { echo "GEN DRIFT: the ERRORS.md catalog block is stale (run: make gen)"; exit 1; }
	@echo "gen-check: catalog, errors.json and ERRORS.md agree with errors.src"

# debug build with symbols (separate tree so release objects survive)
# closeout note 1: -O0 wakes gcc's format-truncation analyzer on paths the
# -O2 release proves clean (sim_parallel.c:1215's snprintf — the release
# -Werror -pedantic gate stays absolute; the sanitizer tree only silences
# the -O0-only analyzer class, the build-config place for it).
# closeout note 2: the sanitizer flags ride CFLAGS not CWARN — the link
# rules pass $(CFLAGS) only, and CWARN-carried flags never reach the
# linker (the first debug build linked instrumented objects without the
# runtime: __asan_init undefined).
debug: CWARN += -Wno-error=format-truncation
debug: CFLAGS := -g -O0 -fsanitize=address,undefined
debug: clean
debug: $(BINS)

# --- verification ---------------------------------------------------------------
# v2.1.2 (bug-hunt build-cmd-02): `check` is THE gate — it now aliases
# the full battery (check-v2: selftests + chaos + every wave test bin).
# Until this sweep the name belonged to a two-command smoke (13 selftest
# components + one chaos seed) — a green `make check` measured none of
# the 30+ wave batteries that only ran under check-v2, the exact
# B4-class "green gate that measures less than it claims". The fast
# smoke survives, honestly named: `make check-quick`.
check-quick: $(BINS)
	@bin/alecto-sim selftest
	@bin/alecto-sim chaos --seed 3 --vh 0.1

check: check-v2

# v2 acceptance gate (grown wave by wave): selftests + chaos + wave test bins.
# v2.1 fix-session machine-protection law: every child runs nice'd under a
# 2 GB virtual-memory cap and a wall timeout — the sim env keeps every
# written block in RAM, so an uncapped runaway test OOMs the whole box
# (the machine froze twice mid-battery before this). Capped tests fail
# with ENOMEM instead of taking the machine down. ALECTO_NO_CAP=1 runs
# the old uncapped behavior; ALECTO_CAP_MB=N overrides the cap.
# test_fts_hybrid legitimately needs >2 GB VA (session law) — it gets
# ALECTO_CAP_MB_FTS (default 2800: caps RSS hard, leaving the desktop
# ~800 MB of the 7.5 GB box — 3.5 GB froze nothing but never left
# headroom either).
CAP_DEFAULT := $(if $(ALECTO_CAP_MB),$(ALECTO_CAP_MB),2000)
CAP_FTS     := $(if $(ALECTO_CAP_MB_FTS),$(ALECTO_CAP_MB_FTS),2000)
# v2.1.1 wave 6: the dbsp soak's TRUE peak was ~3.93GB RSS; 4800 fit.
# alpha wave-2 RE-CALIBRATION (the measured law): the wave's landings
# (C's paged log + flush buffers, T's SSI ring, Q's index machinery)
# grew the soak to 4.34GB RSS (measured at unlimited, 14/14) — and the
# VA peak to 7.5GB (VmPeak measured): ~3.2GB of untouched address
# space beyond resident, overcommit-safe but beyond any VA cap this
# 7.6GB-RAM machine can express. THE LAW CHANGES: ulimit -v is the
# wrong protection for this binary now — the cap is lifted to the
# machine's whole space (effectively RSS-bound: the box's own memory is
# the protection, the timeout bounds the run) and the VA-spike
# attribution is FILED (docs/bug-hunt/alpha-dbsp-va-spike.md) for the
# next wave's /proc/maps forensic. The old 4800 shape is preserved via
# ALECTO_CAP_MB_DBSP for anyone who wants the historical ceiling.
CAP_DBSP    := $(if $(ALECTO_CAP_MB_DBSP),$(ALECTO_CAP_MB_DBSP),7700)
# v2.1.2 (bug-hunt build-cmd-01): the v2.1.1 wave-1 known-fail pin is
# RETIRED — B1 landed in wave 1A and the gate now hard-fails on any
# settle-divergence line (check-v2-loop.sh); the old KNOWNFAIL_TX
# 673/902 definition and its dead $4 parameter are gone. Any engine
# change that moves test_sim_tx fails the gate loudly; there is no
# accepted failure signature anymore.
RUNCAP = nice -n 19 bash -c 'ulimit -v $$(( $$1 * 1024 )); exec timeout "$$2" "$${@:3}"' _
check-v2: $(BINS) $(WAVE_TEST_BINS) bin/gen_errors
	@$(RUNCAP) $(CAP_DEFAULT) 600 bin/alecto-sim selftest
	@out=$$($(RUNCAP) $(CAP_DEFAULT) 2700 bin/alecto-sim chaos --seed 3 --vh 0.1 2>&1); rc=$$?; \
	echo "$$out" | tail -2; \
	if [ $$rc -ne 0 ]; then echo "CHAOS GATE FAILURE (rc=$$rc)"; exit 1; fi; \
	v=$$(echo "$$out" | grep -oE "[0-9]+ linearizability violations" | head -1 | grep -oE "^[0-9]+"); \
	if [ -z "$$v" ]; then echo "CHAOS GATE FAILURE (no verdict line)"; exit 1; fi; \
	if [ "$$v" != "0" ]; then \
		echo "CHAOS GATE FAILURE: $$v linearizability violations — the engine-54 class returned"; exit 1; \
	fi; \
	echo "chaos: 0 linearizability violations — engine-54 retired (v2.1.2 wave 7A); the gate demands PASS, the class may never return"
	@$(MAKE) gen-check
	@sh scripts/gates/check-v2-loop.sh $(CAP_DEFAULT) $(CAP_FTS) $(CAP_DBSP) $${ALECTO_FTS_DOCS:-5000} $(WAVE_TESTS)

# v2.1.1 wave 1: the audit-tests law — a test binary that exists but is
# never run is a loaded gun (test_jit_expand hid six JIT miscompile
# classes for an entire release behind exactly this gap). The gate
# diffs every tests/test_*.c with a main against WAVE_TESTS and fails
# on any unwired binary. Exempt only files with no main (include-style
# helpers).
audit-tests:
	@bad=0; for f in $$(find tests -name 'test_*.c' | sort); do \
		grep -qE '^int main\b|^int main\(' $$f || continue; \
		t=$$(basename $$f .c); \
		case " $(WAVE_TESTS) " in *" $$t "*) continue;; esac; \
		echo "AUDIT-FAIL: $$t is not wired into WAVE_TESTS"; bad=1; \
	done; \
	if [ $$bad -ne 0 ]; then exit 1; fi; \
	echo "audit-tests: every main-bearing test binary is wired"

# v2.1.2 B10: the audit-knobs law — a TEST-AXIS env knob armed by no
# battery phase is the same loaded gun as an unwired binary (v2.1's F4
# survived a whole release behind exactly this gap).
audit-knobs:
	@sh scripts/gates/audit-knobs.sh

# 0.0.2 W7 item 63: the docs runnable-code gate — fences, links, repo
# paths and runnable commands across the active docs tree.
docs-check:
	@sh scripts/gates/docs-check.sh

# v2.1.2 B15: the single-node daemon smoke — alectod defaults to
# nodes=1 and nothing exercised the shape until the fix; this gate
# holds it (elect + commit at quorum=1, real env).
smoke-single-node:
	@sh scripts/gates/smoke-single-node.sh

# v2.1.1: the forensic census battery — the tool that solved the fix
# session's "2Q desync" runs somewhere regular (~10-15%% wall cost).
check-v2-debug: export ALECTO_POOL_VERIFY := 4096
check-v2-debug: check-v2

# --- aarch64 cross path (alpha ARM64 wave) ----------------------------------------
# `make aarch64` cross-builds the A64 differential binary for any host
# with aarch64-linux-gnu-gcc (this box). Static, so qemu-aarch64 can
# run it user-mode with no sysroot. `make aarch64-check` builds and
# runs it under qemu-aarch64 when the emulator exists — the plan's
# sanctioned intermediate gate: slower than native, byte-exact.
# On a native ARM64 box (the operator's runbook): plain `make` builds
# everything with the host cc, and `bin/test_jit_a64` IS the one-command
# differential. AARCH64_MARCH: armv8.2-a+fp16 targets Graviton3+/Apple
# M1+ (the plan's production target); the EMITTED kernels are armv8.0
# baseline (hand-encoded words, no fp16 hardware needed) — the flag
# only widens what the C build may use.
# FFP-CONTRACT LAW (measured on this box's aarch64-linux-gnu-gcc 15.2):
# the default -ffp-contract=fast fuses a*b+c into FMADD — single
# rounding — while the hand-emitted A64 kernels (and the x86 baseline
# that froze the C reference kernels) compute op-for-op FMUL then FADD.
# The first qemu differential run diverged on exactly that (ULP diffs +
# the inf*0 fused-vs-unfused NaN class). -ffp-contract=off restores the
# source's IEEE op order; inert on x86-64 (baseline ISA has no FMA to
# fuse). The native-ARM branch below carries the same law.
A64_CC     ?= aarch64-linux-gnu-gcc
A64_MARCH  ?= armv8.2-a+fp16
# 0.0.2 wave-boundary disposition (flagged by Q-2 + V-2 as pre-existing):
# the cross gcc's -O2 format-truncation analyzer trips on error.c:274's
# err_raise snprintf — a path the native -O2 -Werror -pedantic build
# proves clean and test_errors' 500-check sweep proves at runtime. The
# native RELEASE gate stays absolute; the cross DIFFERENTIAL target (a
# test artifact — the encoding gate's consumer) silences the analyzer
# class only, the same disposition as the closeout's debug target.
A64_WARN   := -std=c17 -Wall -Wextra -Wshadow -pedantic -Werror -Wno-unused-parameter -Wno-error=format-truncation -ffp-contract=off
A64_DEFS   := -D_GNU_SOURCE -D_DEFAULT_SOURCE
A64_BUILD  := build/aarch64
A64_DIR    := bin/aarch64
A64_LIB_OBJ := $(patsubst src/%.c,$(A64_BUILD)/src/%.o,$(LIB_SRC))

$(A64_BUILD)/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	@echo "  A64 $<"
	@$(A64_CC) -O2 -march=$(A64_MARCH) $(A64_WARN) $(A64_DEFS) -Iinclude -MMD -MP -c $< -o $@

$(A64_BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(dir $@)
	@echo "  A64 $<"
	@$(A64_CC) -O2 -march=$(A64_MARCH) $(A64_WARN) $(A64_DEFS) -Iinclude -MMD -MP -c $< -o $@

$(A64_DIR)/test_jit_a64: $(A64_LIB_OBJ) $(patsubst tests/%.c,$(A64_BUILD)/tests/%.o,$(wildcard tests/*/test_jit_a64.c))
	@mkdir -p $(A64_DIR)
	@echo "  A64LD $@"
	@$(A64_CC) -static -o $@ $^ -lm

aarch64: $(A64_DIR)/test_jit_a64

aarch64-check: aarch64
	@if command -v qemu-aarch64 >/dev/null 2>&1; then \
	  nice -n 19 bash -c 'ulimit -v 2000000; exec timeout 2700 qemu-aarch64 $(A64_DIR)/test_jit_a64'; \
	else echo "aarch64-check: qemu-aarch64 not found (install qemu-user)"; exit 1; fi

# 0.0.2 V-2 (item 29): the vec-kernel A64 differential WITHOUT the full
# lib link — `make aarch64` is blocked at this tree by the PRE-EXISTING
# -Werror fortify break in src/util/error.c (the cross gcc 15.2's
# __snprintf_chk truncation warning; brokered to the error.c owner).
# This target cross-builds only the vec kernels + the harness and runs
# the REAL A64 emitters under qemu: the 24/24 bit-identity leg behind
# the item-29 estimator change (C reference vs NEON emission).
aarch64-vec:
	@mkdir -p $(A64_DIR)
	@$(A64_CC) -O2 -march=$(A64_MARCH) $(A64_WARN) $(A64_DEFS) -Iinclude -static \
	  -o $(A64_DIR)/test_vec_a64_harness tests/core/test_vec_a64_harness.c \
	  src/query/jit/jit_vec.c src/query/jit/jit_vec_a64.c src/util/rng.c -lm
	@if command -v qemu-aarch64 >/dev/null 2>&1; then \
	  nice -n 19 bash -c 'ulimit -v 2000000; exec timeout 900 qemu-aarch64 $(A64_DIR)/test_vec_a64_harness 42'; \
	else echo "aarch64-vec: qemu-aarch64 not found (install qemu-user)"; exit 1; fi

# --- 0.0.2 β-3 (amendments A27 + A28): the tiered microbenchmark and
# coverage dev profiles -----------------------------------------------------
# A27: the micro tier binary (bin/test_micro) + the gate runner
# (scripts/gates/microgate.sh). A per-op harness with median/MAD noise
# floors; the gate compares against the committed baseline so a 20%
# single-op regression cannot hide inside an averaged full bench
# (the CockroachDB '26 multi-tier law). Baselines are HARDWARE-SPECIFIC:
# make microbaseline RE-BASELINES on this box, honestly stamped.
microbaseline: bin/test_micro
	@ALECTO_MICRO_BASELINE=1 nice -n 19 bin/test_micro 31337

microgate: bin/test_micro
	@sh scripts/gates/microgate.sh

# 0.0.2 W7 item 62: the Part-E 2.0 reproducible harness (machine-law
# compliant, sequential; logs to /tmp/alecto-part-e-2.0-logs).
part-e: $(BINS) $(WAVE_TEST_BINS) $(ALPHA_BENCH_BINS)
	@sh scripts/bench/part-e-2.0.sh $(if $(QUICK),quick)

# A28: the gcov dev profile. COV*CFLAGS build into build/cov (separate
# object tree so release objects survive); the battery binaries relink
# against the instrumented lib. Heavy: run it explicitly (the machine
# law — never inside check-v2); scripts/gates/cov-floors.sh runs the coverage
# corpus and renders the floor table.
COV_BUILD := build/cov
COV_LIB_OBJ := $(patsubst src/%.c,$(COV_BUILD)/src/%.o,$(LIB_SRC))
$(COV_BUILD)/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	@echo "  COV $<"
	@$(CC) $(CFLAGS) $(CWARN) $(CDEFS) $(CINCLUDE) --coverage -MMD -MP -c $< -o $@
$(COV_BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(dir $@)
	@echo "  COV $<"
	@$(CC) $(CFLAGS) $(CWARN) $(CDEFS) $(CINCLUDE) --coverage -MMD -MP -c $< -o $@
define COV_LINK
bin/cov-$(1): $$(COV_LIB_OBJ) $(patsubst tests/%.c,$$(COV_BUILD)/tests/%.o,$(wildcard tests/*/$(1).c))
	@mkdir -p bin
	@echo "  COVLD $$@"
	@$$(CC) $$(CFLAGS) --coverage -rdynamic -o $$@ $$^ $$(LIBS)
endef
$(foreach t,test_sql test_qcorrect test_stacklaw test_oomfail,$(eval $(call COV_LINK,$(t))))
cov-floors: bin/cov-test_sql bin/cov-test_qcorrect bin/cov-test_stacklaw bin/cov-test_oomfail
	@sh scripts/gates/cov-floors.sh

# --- 0.0.2 W5 item 50: the static analysis battery (dev-tools only) ---
# Coccinelle semantic patches (scripts/coccinelle/) + sparse, per-file
# over src/. ZERO runtime dependency: neither tool is ever a compile
# or link input of any product binary. The gate is the committed rule
# set + the census (scripts/gates/static-analysis-census.txt): `--check`
# fails on any live finding outside the census and on stale census
# lines — dispositions live in docs/reports/h2-static-analysis.md.
# Machine law: the runner refuses at load >= 3.0.
static-check:
	@sh scripts/gates/static-analysis.sh --check

static-census:
	@sh scripts/gates/static-analysis.sh

# --- housekeeping ----------------------------------------------------------------
clean:
	rm -rf build bin

distclean: clean
	rm -rf live-chaos-data

.PHONY: all debug check check-quick clean distclean alpha-benches aarch64 aarch64-check static-check static-census docs-check part-e

-include $(wildcard $(OBJ)/*.d $(OBJ)/*/*.d $(OBJ)/*/*/*.d $(OBJ)/*/*/*/*.d $(A64_BUILD)/*.d $(A64_BUILD)/*/*.d $(A64_BUILD)/*/*/*.d $(A64_BUILD)/*/*/*/*.d)

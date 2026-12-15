#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# part-e-2.0.sh — 0.0.2 W7 item 62: THE PART-E 2.0 HARNESS.
#
# One command reproduces the 0.0.2 benchmark rows on THIS machine,
# sequentially under the machine law (load < 3.0 before each leg,
# nice 19, per-child VA caps, wall timeouts, one heavy at a time).
# The reference table is docs/reference/benchmarks.md; this script is
# its reproduction command set.
#
# usage: scripts/bench/part-e-2.0.sh [quick]
#   quick   shrinks corpora/durations to a smoke pass (minutes)
#   full    (default) the standing Part-E 2.0 contract run
#
# env:
#   ALECTO_PARTE_DIR       tmpfs scratch root (default /tmp/alecto-bench-e2)
#   ALECTO_PARTE_DISK_DIR  real-disk root for storage-bound legs
#                          (default <repo>/.bench-data — SMR HDD on the
#                          reference host; the NVMe-class gates are
#                          pending hardware and the rows say so)
#   ALECTO_PARTE_LOG       log directory (default /tmp/alecto-part-e-2.0-logs)
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

QUICK=0
[ "${1:-}" = "quick" ] && QUICK=1
BENCH=${ALECTO_PARTE_DIR:-/tmp/alecto-bench-e2}
DISK=${ALECTO_PARTE_DISK_DIR:-$ROOT/.bench-data}
LOGS=${ALECTO_PARTE_LOG:-/tmp/alecto-part-e-2.0-logs}
mkdir -p "$BENCH" "$DISK" "$LOGS"

[ -x bin/test_tx ] || { echo "part-e-2.0: build first (make)"; exit 1; }

load_ok() {
    load=$(cut -d' ' -f1 /proc/loadavg)
    awk -v l="$load" 'BEGIN{exit !(l<3.0)}' || {
        echo "part-e-2.0: machine law — load $load >= 3.0, refusing"
        exit 1
    }
}

# run <logname> <va_mb> <timeout_s> <cmd...>
run() {
    name=$1; cap=$2; tmo=$3; shift 3
    load_ok
    echo "== $name (load $(cut -d' ' -f1 /proc/loadavg)) =="
    nice -n 19 bash -c "ulimit -v $((cap * 1024)); exec timeout $tmo $*" \
        > "$LOGS/$name.log" 2>&1
    rc=$?
    echo "   rc=$rc  log=$LOGS/$name.log"
    grep -E 'VERDICT |geo\.knn|geo\.rect\[0\]|ts\.ingest|ts\.p99|col\.sum|col\.feed|col\.arrow out|col\.churn|svbyte gate|a20 loop|a20 query stability|a20 dictionary|stencil:|stencil gates|speedup JIT|alecto-jit  |recovery:|recovery-2|backup_stall|pipeline_mode|read_hot|read_cold|durable writes|point reads|write latency|recall@10|search: |exact|bench_.*done' \
        "$LOGS/$name.log" | tail -8
    return $rc
}

SECS=10
[ $QUICK -eq 1 ] && SECS=2

# 1. point reads (hot lease path + cold real-disk)
run hot_reads 2800 900 "env BENCH_READS_QUICK=$QUICK bin/bench_reads 31337"
run cold_reads 3000 900 "bin/bench_alpha_read cold --secs $SECS --dir $DISK/read-cold"
run alpha_hot 2500 300 "bin/bench_alpha_read hot --secs $SECS --dir $BENCH/read-hot"

# 2. durable writes / mixed (real disk; SMR ceiling on the reference box)
run durable_writes 3500 300 "bin/alecto-bench disk --secs $SECS --keys 1048576 --dir $DISK/disk"
run mixed_5050 3500 300 "bin/alecto-bench mixed --secs $SECS --keys 1048576 --dir $DISK/mixed"

# 3. io_uring arms (tmpfs + real disk)
run io_uring 3500 900 "bin/bench_io_uring --dir $BENCH/iouring"

# 4. recovery 2.0: write the WAL tail on tmpfs (the SMR random-write
# ceiling makes a 64MB tail's write phase hours-long on this drive),
# ship the killed tail to the real disk, then recover on the real disk
# — the recovery measurement is the real-disk one.
RECOVERY_MB=64
[ $QUICK -eq 1 ] && RECOVERY_MB=4
rm -rf "$BENCH/rec-tmp" "$DISK/recovery"
mkdir -p "$BENCH/rec-tmp" "$DISK/recovery"
load_ok
nice -n 19 bash -c "ulimit -v 4000000; exec timeout 900 bin/bench_recovery write $BENCH/rec-tmp $RECOVERY_MB" \
    > "$LOGS/recovery-write.log" 2>&1
echo "== recovery-write rc=$? =="
cp -a "$BENCH/rec-tmp/." "$DISK/recovery/"
rm -rf "$BENCH/rec-tmp"
run recovery 4000 900 "bin/bench_recovery recover $DISK/recovery"

# 5. backup stall
run backup_stall 2500 300 "bin/bench_backup_stall --keys 20000 --mb 8 --secs $SECS --dir $BENCH/backup-src --dst $BENCH/backup-dst"
rm -rf "$BENCH/backup-src" "$BENCH/backup-dst"

# 6. JIT rows (range scan / vs gcc / JIT-to-first-row)
run jit_bench 4000 600 "bin/alecto-jit bench --rows $([ $QUICK -eq 1 ] && echo 2000000 || echo 10000000)"
run jit_stencil 2000 300 "bin/alecto-jit stencil 2000"
run plancache 2500 300 "bin/bench_plancache 31337"

# 7. geo / ts / columnar
run geo 4000 1200 "bin/bench_geo 31337"
run ts 3500 1200 "bin/bench_ts 31337"
run columnar 4000 1200 "bin/bench_columnar 31337"

# 8. FTS (v2 bench + the heavy 2^20-term / 100K-doc phrase gate)
run fts_bench 3000 1200 "bin/bench_fts_v2 31337"
run fts_heavy 4000 1800 "env A_FTS_FST_LIGHT=0 A_FTS_PHRASE_GATE=1 bin/test_fts_fst 31337"

# 9. vector 512d / 1536d (fresh corpora, GT verified)
V=$BENCH/vec
if [ $QUICK -eq 1 ]; then N512=2000; N1536=1000; else N512=12000; N1536=5000; fi
rm -rf "$V"; mkdir -p "$V/d512" "$V/d1536"
load_ok
nice -n 19 bash -c "ulimit -v 4000000; exec timeout 600 bin/gen_vectors $V/d512 512 $N512 100 1" > "$LOGS/vec512-gen.log" 2>&1
run vec512 4000 1800 "bin/bench_alecto_vec $V/d512 $V/db512 512 $N512 100 4"
load_ok
nice -n 19 bash -c "ulimit -v 4000000; exec timeout 600 bin/gen_vectors $V/d1536 1536 $N1536 100 1" > "$LOGS/vec1536-gen.log" 2>&1
run vec1536 4000 1800 "bin/bench_alecto_vec $V/d1536 $V/db1536 1536 $N1536 100 4"

# 10. replicated writes + pgwire pipeline mode + WS scale
run replicated 2500 300 "bin/bench_repl rate --secs $SECS --dir $BENCH/repl"
run pipeline 2500 300 "bin/bench_pgwire_pipeline 31337"
run ws_scale 2500 600 "bin/test_ws_scale 31337"

rm -rf "$BENCH/iouring" "$BENCH/repl"
echo "part-e-2.0: logs in $LOGS — build the reference table from docs/reference/benchmarks.md"

#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# alpha-bench.sh — 0.0.1-alpha Part-E: THE BENCHMARK SUITE RUNNER.
#
# One command reproduces every Part-E benchmark on THIS machine, same
# methodology per bench, and emits the alpha contract table with a
# one-line machine-readable verdict per row. Where a target cannot be
# met YET (the lease-read gate pending A1, the 1M-vector gate pending
# the B3/B20 retention wave), the row prints the MEASURED number, the
# target, and PENDING <owner> — honest placeholders, never fabricated.
#
# usage: scripts/bench/alpha-bench.sh [quick]
#   quick   shrink durations/sizes to a smoke pass (minutes)
#   full    (default) the standing contract run
# env:
#   ALECTO_ALPHA_BENCH_DIR   tmpfs scratch root (default /tmp/alecto-bench)
#   ALECTO_ALPHA_DISK_DIR    real-disk root for the disk-bound benches
#                            (default <repo>/.bench-data — this machine's
#                            drive is an SMR laptop HDD, not NVMe; the SMR
#                            caveat is printed where it applies)
#   ALECTO_ALPHA_RECOVERY_MB standing WAL-tail size (default 4)
#
# Machine laws (ALPHA-PLAN scope note 6): every child nice 19 under an
# honest per-bench ulimit; the runner is strictly sequential (ONE heavy
# process at a time); ps+free printed before the suite. The corpus
# generators and the operator's preserved harnesses are built first
# (make alpha-benches wires them).
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

QUICK=0
[ "${1:-}" = "quick" ] && QUICK=1
BENCH=${ALECTO_ALPHA_BENCH_DIR:-/tmp/alecto-bench}
DISK=${ALECTO_ALPHA_DISK_DIR:-$ROOT/.bench-data}
RECOVERY_MB=${ALECTO_ALPHA_RECOVERY_MB:-4}
if [ $QUICK -eq 1 ]; then RECOVERY_MB=1; fi
mkdir -p "$BENCH" "$DISK"

SECS=10
if [ $QUICK -eq 1 ]; then SECS=2; fi

caprun() {  # caprun <va_mb> <cmd...>  — the machine law per child
    mb=$1; shift
    nice -n 19 bash -c "ulimit -v $((mb * 1024)); exec timeout 3600 $*" 2>&1
}

echo "# alpha-bench: $(date '+%Y-%m-%d %H:%M:%S')  quick=$QUICK  root=$ROOT"
echo "# hardware: $(lsblk -d -o MODEL 2>/dev/null | sed -n '/sda\|nvme/p' | head -1 | xargs echo)  cores=$(nproc)"
free -m | sed -n '1,2p'
echo "# other heavy processes before start:"
ps aux | grep -E "bin/(test|bench|alecto)" | grep -v grep | grep -v "alpha-bench" || echo "#   (none)"
echo

V=$BENCH/verdicts.txt
: > $V

emit() { echo "VERDICT $*" | tee -a $V; }

# ---------------------------------------------------------------------------
echo "=== [1/10] durable writes (alecto-bench disk — the operator's harness) ==="
out=$(caprun 2500 bin/alecto-bench disk --secs $SECS --keys $((1<<20)) --dir "$DISK/disk")
echo "$out" | tail -5
w=$(echo "$out" | sed -n 's/^durable writes: *[0-9]* *(\([0-9]*\)\/s).*/\1/p')
wp50=$(echo "$out" | sed -n 's/^write latency: p50=\([0-9]*\)us.*/\1/p')
wp99=$(echo "$out" | sed -n 's/^write latency: p50=[0-9]*us p99=\([0-9]*\)us.*/\1/p')
emit "durable_writes qps=${w:-NA} p50_us=${wp50:-NA} p99_us=${wp99:-NA} gate=\">=100K/s (NVMe; B1 target 150K/s)\" status=MEASURED note=\"SMR laptop drive: the NVMe gate cannot be met on this hardware\""

echo
echo "=== [2/10] mixed 50/50 (alecto-bench mixed) ==="
out=$(caprun 2500 bin/alecto-bench mixed --secs $SECS --keys $((1<<20)) --dir "$DISK/mixed")
echo "$out" | tail -5
w=$(echo "$out" | sed -n 's/^durable writes: *[0-9]* *(\([0-9]*\)\/s).*/\1/p')
r=$(echo "$out" | sed -n 's/^point reads: * *[0-9]* *(\([0-9]*\)\/s).*/\1/p')
rp99=$(echo "$out" | sed -n 's/^read  latency: p50=[0-9]*us p99=\([0-9]*\)us.*/\1/p')
comb=$(( ${w:-0} + ${r:-0} ))
emit "mixed_5050 combined_qps=${comb} (w=${w:-NA} r=${r:-NA}) read_p99_us=${rp99:-NA} gate=\">=80K/s combined (NVMe)\" status=MEASURED note=SMR"

echo
echo "=== [3/10] point reads hot (pre-A1 lease baseline; tmpfs, pool-resident) ==="
out=$(caprun 2500 bin/bench_alpha_read hot --secs $SECS --dir "$BENCH/read-hot")
echo "$out"
v=$(echo "$out" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [4/10] point reads cold (real disk: every leaf walk misses) ==="
out=$(caprun 2500 bin/bench_alpha_read cold --secs $SECS --dir "$DISK/read-cold")
echo "$out"
v=$(echo "$out" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [5/10] replicated writes 3-node (loopback UDP, tmpfs dirs) ==="
out=$(caprun 2500 bin/bench_repl rate --secs $SECS --dir "$BENCH/repl")
echo "$out"
v=$(echo "$out" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [6/10] partition heal catch-up (3-node) ==="
out=$(caprun 2500 bin/bench_repl catchup --lag 20000 --dir "$BENCH/repl")
echo "$out"
v=$(echo "$out" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [7/10] crash recovery: ${RECOVERY_MB}MB WAL tail (real disk, kill -9 shape) ==="
out=$(caprun 4000 bin/bench_recovery write "$DISK/recovery" $RECOVERY_MB)
echo "$out"
out2=$(caprun 4000 bin/bench_recovery recover "$DISK/recovery")
echo "$out2"
v=$(echo "$out2" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [8/10] online backup stall (tmpfs) ==="
out=$(caprun 2500 bin/bench_backup_stall --secs $SECS --dir "$BENCH/backup-src" --dst "$BENCH/backup-dst")
echo "$out"
v=$(echo "$out" | sed -n 's/^VERDICT //p')
[ -n "$v" ] && echo "$v" >> $V

echo
echo "=== [9/10] range scan 1M rows (alecto-jit bench, DRAM arrays) ==="
out=$(caprun 4000 bin/alecto-jit bench --rows 1000000)
echo "$out" | grep -E "AlectoQL|alecto-jit|speedup"
jit=$(echo "$out" | sed -n '/^alecto-jit/s/^\(.*[^ ]\)  *[0-9.]* *G.*$/\1/p' | sed -n 's/.*ms *\([0-9.]*\) M rows\/s.*/\1/p')
ratio=$(echo "$out" | sed -n 's/^speedup JIT vs scalar -O3 -march=native: \([0-9.]*\)x/\1/p')
emit "range_scan_1M jit_M_rows_per_s=${jit:-NA} jit_vs_O3=${ratio:-NA}x gate=\">=1B rows/s JIT; >=0.90x gcc -O3 -march=native (B3, wave a-3)\" status=MEASURED"

echo
echo "=== [10/10] vector + FTS (the operator's preserved harnesses) ==="
if [ $QUICK -eq 1 ]; then VEC_N=2000; FTS_N=5000; else VEC_N=10000; FTS_N=20000; fi
VD=$BENCH/vec-corpus; mkdir -p "$VD"
if [ ! -f "$VD/v512.f32" ]; then
    echo "gen_vectors 512d N=$VEC_N (the GT brute force is the generator's own pass):"
    caprun 4000 bin/gen_vectors "$VD" 512 $VEC_N 200 1 | tail -1
fi
rm -rf "$BENCH/vec-db"
out=$(caprun 4000 bin/bench_alecto_vec "$VD" "$BENCH/vec-db" 512 $VEC_N 200 4)
echo "$out"
qps=$(echo "$out" | sed -n 's/.*search: *\([0-9.]*\) QPS.*/\1/p' | cut -d. -f1)
rec=$(echo "$out" | sed -n 's/.*recall@10: \([0-9.]*\).*/\1/p')
emit "vector_${VEC_N}x512d qps=${qps:-NA} recall10=${rec:-NA} gate=\">=1K QPS recall@10>=0.95 at 1M x 512d\" status=PENDING note=\"measured at the largest honestly-buildable N at HEAD; 1M needs the B3/B20 retention wave (Agent S A2/B1/B2, alpha wave 3)\""

FD=$BENCH/fts-corpus-$FTS_N; mkdir -p "$FD"
if [ ! -f "$FD/docs.txt" ]; then
    echo "gen_fts N=$FTS_N docs (exact-match-set GT):"
    caprun 4000 bin/gen_fts "$FD" $FTS_N 1 | tail -1
fi
rm -rf "$BENCH/fts-db"
out=$(caprun 4000 bin/bench_alecto_fts "$FD" "$BENCH/fts-db")
echo "$out"
qps=$(echo "$out" | sed -n 's/.*search: *\([0-9.]*\) QPS.*/\1/p' | cut -d. -f1)
prec=$(echo "$out" | sed -n 's/.*precision@10: \([0-9.]*\).*/\1/p')
docs=$(echo "$out" | sed -n 's/.*N=\([0-9]*\) Q=.*/\1/p' | head -1)
emit "fts_${FTS_N}docs qps=${qps:-NA} precision10=${prec:-NA} gate=\">=100 QPS precision@10=1.0\" status=MEASURED"

echo
echo "=================== THE ALPHA CONTRACT TABLE (Part E) ==================="
printf "%-26s %-46s %s\n" "benchmark" "measured (this machine)" "gate [status]"
printf "%-26s %-46s %s\n" "-------------------------" "------------------------" "--------------"
while IFS= read -r line; do
    name=$(echo "$line" | awk '{print ($1=="VERDICT") ? $2 : $1}')
    rest=$(echo "$line" | sed 's/^VERDICT //')
    rest=$(echo "$rest" | cut -d' ' -f2-)
    gate=$(echo "$rest" | sed -n 's/.*gate="\([^"]*\)".*/\1/p')
    status=$(echo "$rest" | sed -n 's/.*status=\([A-Z_-]*\).*/\1/p')
    val=$(echo "$rest" | sed -n 's/^\(.*\) gate=.*/\1/p')
    printf "%-26s %-46s %s [%s]\n" "$name" "$val" "$gate" "$status"
done < $V
echo "========================================================================="
echo "# PENDING: lease reads (Agent L / A1) — the read rows are the pre-lease"
echo "#           baseline; re-measure at the merge. Vector 1M x 512d — the"
echo "#           B3/B20 retention wave (Agent S A2/B1/B2 + alpha wave 3)."
echo "# SMR caveat: durable/mixed/cold-read/recovery rows run on this machine's"
echo "#             SMR laptop drive (not NVMe) — gates naming NVMe cannot be"
echo "#             met on this hardware; rows carry the measured truth."

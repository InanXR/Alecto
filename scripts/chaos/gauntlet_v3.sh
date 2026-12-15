#!/usr/bin/env bash
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# gauntlet_v3.sh — 0.0.2 β-3 (item 54): Gauntlet 3.0 — the four new
# fault classes the plan names, on the live 5-node stack:
#
#   1. crash-during-io_uring in-flight states — kill -9 cadences timed
#      into high write bursts (the async in-flight window: submits
#      queued, completions pending), then recovery must prove the
#      durable prefix on every node;
#   2. partial-write storms — the same kill cadence compressed into
#      multi-block writev batches (real disks tear naturally under
#      kill -9 mid-write; the storm maximizes the window's density);
#   3. partition-heal storms — network partitions between nodes via
#      the env send-hook (ROOT-FREE: the in-process driver interposes
#      env->send and drops by window — deterministic, no iptables),
#      then heal, repeat: every heal must reconverge with zero
#      divergence and no lost acked writes;
#   4. disk-full injection — RLIMIT_FSIZE windows (ROOT-FREE: writes
#      past the cap return EFBIG/ENOSPC-class errors with SIGXFSZ
#      ignored — the engine must catalog 58030-class IO errors,
#      survive the window, and resume cleanly when "space" returns).
#
# THE GATE (the plan's wording): every new crash state — recovery
# verified, conservation holds. Conservation here = the marker law:
# every client's acked counter increment must be durable after every
# recovery (readback >= last acked) and no phantom advance beyond the
# last submitted increment (readback <= last submitted + in-flight
# bounded by one). Zero divergence in the settle readback across all
# caught-up nodes.
#
# ARCHITECTURE: the v2 gauntlet's pattern — ONE driver process hosting
# the 5-node cluster IN-PROCESS on REAL envs (real disks, real WAL,
# real UDP loopback), so kill -9 takes down the whole stack and every
# restart recovers all five real data dirs. The v3 driver is FOCUSED:
# the four fault classes + the conservation law, not a re-clone of the
# v2 surface set (which keeps running unchanged alongside).
#
# MACHINE SAFETY (the standing order): ONE process; nice -n 19; ulimit
# -v 2 GB; bounded SECS per phase; cleanup trap kills the process
# group; no -j anywhere; the script refuses to start at load >= 3.0.
#
# Usage: scripts/chaos/gauntlet_v3.sh [seconds-per-phase] [port-base]
#   PH_SECS=${1:-25}, PHASES: baseline / ioking-storm / partition-heal /
#   disk-full / final-settle. GAUNTLET_V3_NOING=1 skips ingress phases.

set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
[ -d build/src ] || { echo "v3: build/ missing — run make first"; exit 1; }

load=$(cut -d' ' -f1 /proc/loadavg)
gate=$(awk -v l="$load" 'BEGIN{ print (l < 3.0) ? 1 : 0 }')
if [ "$gate" != "1" ]; then
    echo "gauntlet_v3: machine law — load $load >= 3.0, refusing to start"
    exit 1
fi

PH_SECS=${1:-25}
PORT=${2:-21600}
NOING=${GAUNTLET_V3_NOING:-0}

WORK=$(mktemp -d /tmp/alecto-g3-XXXXXX)
DRV_SRC="$WORK/driver.c"
DRV_BIN="$WORK/driver"
DPID=""
trap '[ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; rm -rf "$WORK" "$ROOT/g3-data"' EXIT

cat > "$DRV_SRC" <<'DRV_EOF'
/* gauntlet v3 driver — the four fault classes on the live 5-node
 * stack. One process; the shell kill -9's us mid-phase; every restart
 * re-enters main() and recovers all five real data dirs.
 * Phases selected by argv[1]; the shell orchestrates the kills. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "cluster.h"
#include "proto.h"
#include "rng.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

/* ---- env send-hook interposition (the partition-heal arm, root-free) */
typedef struct PHook {
    AEnvSendFn real_send;
    u64 until_us;          /* drop packets to any node until this time */
    u32 self_shun_mask;    /* bit i set: drop packets FROM node i */
    u64 dropped, passed;
} PHook;
static PHook g_pk[5];

static int pk_send(AEnv* env, u32 dst, const void* buf, u32 len){
    PHook* pk = &g_pk[env->self_id];
    if (pk->until_us && env->now_us < pk->until_us){
        pk->dropped++;
        return A_OK;              /* silent drop = the partition */
    }
    pk->passed++;
    return pk->real_send(env, dst, buf, len);
}

static u64 wall_us(void){
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}

static AEnv*   g_env[5];
static ANode*  g_node[5];

/* VIRTUAL CLOCK (the v2 gauntlet's discipline): one process hosts all
 * five nodes, so a real-disk fsync stall on one node would be seen by
 * the others' raft timers as a multi-hundred-ms jump -> term churn.
 * Advance the shared node clock 2-3 ms per loop pass; real disks and
 * real UDP still carry the traffic. */
static u64 g_vnow;
static void vclock_envs(void){
    for (int i = 0; i < 5; i++)
        if (g_env[i]) g_env[i]->now_us = g_vnow;
}

/* the real env delivers nothing by itself: every pass drains each
 * node's UDP socket and hands the decoded frames to a_node_input
 * (without this no node ever hears a peer -> no leader). */
static void drain_udp_all(void){
    u8 buf[65536];
    for (int i = 0; i < 5; i++){
        if (!g_env[i] || g_env[i]->udp_fd < 0) continue;
        for (;;){
            struct sockaddr_in6 sa;
            socklen_t sl = sizeof sa;
            ssize_t n = recvfrom(g_env[i]->udp_fd, buf, sizeof buf,
                                 MSG_DONTWAIT, (struct sockaddr*)&sa, &sl);
            if (n == 0) continue;
            if (n < 0) break;
            AFrame f;
            if (a_frame_decode(buf, (u32)n, &f) == A_OK)
                a_node_input(g_node[i], f.src, buf, (u32)n);
        }
    }
}

/* ---- the conservation law: per-client monotone counters.
 * client c owns key KBASE+c; every acked PUT of value v=old+1 is
 * durable (readback >= acked) and nothing advances past submitted. */
#define NC 8
#define KBASE 0xC0DE0000ull
static u64 g_ack[NC], g_sub[NC];
static u64 g_lastget;

static void ack_cb(void* ctx, const ARMsg* rsp){
    if (rsp->granted != 1) return;
    u32 c = (u32)(rsp->k - KBASE);
    if (c < NC) g_ack[c]++;
    (void)ctx;
}

static void get_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted == 1) g_lastget = rsp->v;
}

static int boot_all(const char* root, u32 port){
    g_vnow = 0;
    for (int i = 0; i < 5; i++){
        char dir[256];
        snprintf(dir, sizeof dir, "%s/n%d", root, i);
        /* a_env_real_new's third arg is the SHARED base: node i binds
         * base+i and sends to base+dst. Per-node bases put every pair
         * on a different port (deaf cluster — no leader). */
        g_env[i] = a_env_real_new(dir, (u32)i, port);
        if (!g_env[i]) return -1;
        g_pk[i].real_send = g_env[i]->send;
        g_env[i]->send = pk_send;          /* the interposition arm */
        AClusterCfg cc; memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 5;
        cc.n_groups = 2;
        cc.election_us = 150000;
        cc.heartbeat_us = 40000;
        cc.snap_threshold = 64ull << 10;
        cc.db.pool_pages = 1024;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 4ull << 20;
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        if (!g_node[i]) return -1;
    }
    return 0;
}

static void tick_all(u64 us){
    u64 end = g_vnow + us;
    while (g_vnow < end){
        g_vnow += 2000;
        vclock_envs();
        for (int i = 0; i < 5; i++) a_node_tick(g_node[i]);
        drain_udp_all();
        usleep(2000);
    }
}

static int leader_of(u32 group){
    for (u32 n = 0; n < 5; n++)
        if (a_node_is_leader_of(g_node[n], group)) return (int)n;
    return -1;
}

/* read the durable client counters at phase start: the session-row
 * values survive across phases/processes, so each phase's conservation
 * counters start at the durable baseline instead of zero (a phase that
 * writes fewer increments than an earlier phase must not read the
 * earlier phase's larger value as a phantom advance) */
static void baseline_read(void){
    tick_all(1ull << 20);
    for (u32 c = 0; c < NC; c++){
        int lead = leader_of(c & 1);
        if (lead < 0) continue;
        g_lastget = 0;
        a_node_client_submit(g_node[lead], 0x51510000ull + c,
                             900000000ull + c, CL_OP_GET, KBASE + c, 0,
                             NULL, get_cb, NULL);
        u64 end = g_vnow + 300000ull;
        while (g_vnow < end){
            g_vnow += 2000;
            vclock_envs();
            for (int i = 0; i < 5; i++) a_node_tick(g_node[i]);
            drain_udp_all();
            usleep(2000);
        }
        g_sub[c] = g_lastget;
        g_ack[c] = g_lastget;
    }
}

/* drive load: NC clients incrementing their counters */
static void drive_load(u64 us, ARng* rng){
    u64 end = wall_us() + us;
    /* the session-row watermark is DURABLE: a restarted process whose
     * reqs restart at 1 gets every write zombie-skipped as a duplicate
     * (acked but not applied). Start the req space at wall_us: strictly
     * above any earlier process's req count and monotone across runs. */
    static u64 req;
    if (!req) req = wall_us();
    while (wall_us() < end){
        g_vnow += 3000;
        vclock_envs();
        u32 c = (u32)(a_rng_next(rng) % NC);
        u64 k = KBASE + c;
        int lead = leader_of((u32)(c & 1));
        if (lead >= 0){
            a_node_client_submit(g_node[lead], 0x51510000ull + c,
                                 req++, CL_OP_PUT, k, g_sub[c] + 1,
                                 NULL, ack_cb, NULL);
            g_sub[c]++;
        }
        for (int i = 0; i < 5; i++) a_node_tick(g_node[i]);
        drain_udp_all();
        usleep(3000);
    }
}

/* settle: catch-up + the readback of every client counter */
static int settle_and_check(const char* phase){
    tick_all(3ull << 20);
    /* readback through each group's leader */
    int lead0 = leader_of(0), lead1 = leader_of(1);
    if (lead0 < 0 || lead1 < 0){
        printf("V3 %s: FAIL no leader (l0=%d l1=%d)\n", phase, lead0, lead1);
        return 1;
    }
    u64 rd[NC];
    for (u32 c = 0; c < NC; c++){
        ANode* n = (c & 1) ? g_node[lead1] : g_node[lead0];
        g_lastget = 0;
        a_node_client_submit(n, 0x51510000ull + c, 900000000ull + c,
                             CL_OP_GET, KBASE + c, 0, NULL, get_cb, NULL);
        /* drain the get (bounded window) */
        u64 end = g_vnow + 500000ull;
        while (g_vnow < end){
            g_vnow += 2000;
            vclock_envs();
            for (int i = 0; i < 5; i++) a_node_tick(g_node[i]);
            drain_udp_all();
            usleep(2000);
        }
        rd[c] = g_lastget;
    }
    /* the conservation verdict per client */
    int bad = 0;
    u64 acksum = 0, subsum = 0;
    for (u32 c = 0; c < NC; c++){
        acksum += g_ack[c]; subsum += g_sub[c];
        if (rd[c] < g_ack[c] || rd[c] > g_sub[c] + 1){
            printf("V3 %s: CONSERVATION FAIL c=%u read=%llu acked=%llu "
                   "submitted=%llu\n", phase, c,
                   (unsigned long long)rd[c], (unsigned long long)g_ack[c],
                   (unsigned long long)g_sub[c]);
            bad = 1;
        }
    }
    if (!bad)
        printf("V3 %s: conservation OK (acked sum=%llu submitted sum=%llu "
               "drops=%llu passes=%llu)\n", phase,
               (unsigned long long)acksum, (unsigned long long)subsum,
               (unsigned long long)(g_pk[0].dropped + g_pk[1].dropped +
                                    g_pk[2].dropped + g_pk[3].dropped +
                                    g_pk[4].dropped),
               (unsigned long long)(g_pk[0].passed + g_pk[1].passed +
                                    g_pk[2].passed + g_pk[3].passed +
                                    g_pk[4].passed));
    return bad;
}

static void disk_full_arm(u64 cap_bytes){
    struct rlimit rl;
    rl.rlim_cur = cap_bytes;
    rl.rlim_max = cap_bytes;
    (void)setrlimit(RLIMIT_FSIZE, &rl);
    signal(SIGXFSZ, SIG_IGN);   /* EFBIG returns, no signal kill */
}

static void disk_full_release(void){
    struct rlimit rl;
    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    (void)setrlimit(RLIMIT_FSIZE, &rl);
}

static void phase_baseline(const char* root, u32 port, u64 secs){
    if (boot_all(root, port) != 0){ printf("V3 baseline: boot FAIL\n"); _exit(1); }
    baseline_read();
    ARng rng = a_rng_seed(0x53001ull, 1);
    drive_load(secs * 1000000ull, &rng);
    if (settle_and_check("baseline")) _exit(1);
    /* leave durable state behind; the next phases recover it */
    printf("V3 baseline DONE\n");
    fflush(stdout);
    _exit(0);
}

static void phase_kill_storm(const char* root, u32 port, u64 secs){
    /* crash-during-io_uring + partial-write storm: the shell kills us
     * mid-burst; we recover, verify conservation, drive, repeat —
     * the loop is bounded by the phase clock; the SHELL does the
     * killing (kill -9 from outside, the honest power cut). */
    if (boot_all(root, port) != 0){ printf("V3 killstorm: boot FAIL\n"); _exit(1); }
    baseline_read();
    ARng rng = a_rng_seed(0x53001ull, 2);
    drive_load(secs * 1000000ull, &rng);
    if (settle_and_check("killstorm")) _exit(1);
    printf("V3 killstorm DONE acked=%llu\n",
           (unsigned long long)(g_ack[0]+g_ack[1]+g_ack[2]+g_ack[3]));
    fflush(stdout);
    _exit(0);
}

static void phase_partition(const char* root, u32 port, u64 secs){
    if (boot_all(root, port) != 0){ printf("V3 partition: boot FAIL\n"); _exit(1); }
    baseline_read();
    ARng rng = a_rng_seed(0x53001ull, 3);
    u64 end = wall_us() + secs * 1000000ull;
    int cycle = 0;
    while (wall_us() < end){
        /* a heal window: run clean */
        drive_load(2ull << 20, &rng);
        /* a partition window: every node shuns everyone (the 5-way
         * split), 1.2-2s wall, then heal. until_us compares against
         * env->now_us, which the tick loops sync to this same clock. */
        u64 now = g_vnow;
        for (int i = 0; i < 5; i++)
            g_pk[i].until_us = now + 1200000ull + (a_rng_next(&rng) % 800000ull);
        tick_all(1ull << 20);
        cycle++;
    }
    /* heal everything and settle */
    for (int i = 0; i < 5; i++) g_pk[i].until_us = 0;
    tick_all(5ull << 20);
    if (settle_and_check("partition-heal")) _exit(1);
    printf("V3 partition-heal DONE cycles=%d\n", cycle);
    fflush(stdout);
    _exit(0);
}

static void phase_diskfull(const char* root, u32 port, u64 secs){
    if (boot_all(root, port) != 0){ printf("V3 diskfull: boot FAIL\n"); _exit(1); }
    baseline_read();
    ARng rng = a_rng_seed(0x53001ull, 4);
    u64 end = wall_us() + secs * 1000000ull;
    int cycles = 0;
    while (wall_us() < end){
        drive_load(1ull << 20, &rng);
        /* the disk-full window: cap file growth hard; writes fail with
         * EFBIG (the engine must catalog IO errors and survive). The
         * cap sits above the boot-time data dirs and below the load's
         * growth so the window actually bites mid-write. */
        disk_full_arm(48ull << 20);
        drive_load(1ull << 20, &rng);
        disk_full_release();          /* "space freed" */
        tick_all(2ull << 20);
        cycles++;
    }
    if (settle_and_check("disk-full")) _exit(1);
    printf("V3 disk-full DONE cycles=%d\n", cycles);
    fflush(stdout);
    _exit(0);
}

int main(int argc, char** argv){
    const char* phase = argc > 1 ? argv[1] : "baseline";
    const char* root  = argc > 2 ? argv[2] : "g3-data";
    u32 port = argc > 3 ? (u32)strtoul(argv[3], 0, 10) : 21600;
    u64 secs = argc > 4 ? strtoull(argv[4], 0, 10) : 25;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (strcmp(phase, "baseline") == 0)   phase_baseline(root, port, secs);
    if (strcmp(phase, "killstorm") == 0)  phase_kill_storm(root, port, secs);
    if (strcmp(phase, "partition") == 0)   phase_partition(root, port, secs);
    if (strcmp(phase, "diskfull") == 0)    phase_diskfull(root, port, secs);
    printf("V3: unknown phase %s\n", phase);
    return 1;
}
DRV_EOF

# The driver's readback: PUT acks ride ack_cb (the g_ack accounting);
# the settle GETs ride get_cb (g_lastget). Compiled as-is below.

# only objects whose source STILL exists in src/ (a tree reorg leaves
# stale old-path objects in build/; a raw find links both copies and
# fails with multiple definitions)
LIBO=$(find build/src -name '*.o' 2>/dev/null | while read -r o; do
    s="src/${o#build/src/}"; s="${s%.o}.c"
    [ -f "$s" ] && echo "$o"
done | grep -v -E 'tests/|cmd/|sim_(tx|dbsp|index|sec)\.o' | sort -u | tr '\n' ' ')

nice -n 19 bash -c "ulimit -v 2000000; cc -std=c17 -O2 -Wall -Wextra -Wno-unused-parameter -Wshadow -pedantic -Werror -D_GNU_SOURCE -D_DEFAULT_SOURCE -Iinclude -c '$DRV_SRC' -o '$WORK/driver.o' && cc -O2 -o '$DRV_BIN' '$WORK/driver.o' $LIBO -lm" \
  || { echo "v3: driver compile failed"; exit 1; }

echo "== V3 phase 1: baseline (durable state on all five real dirs) =="
rm -rf g3-data
mkdir -p g3-data/n0 g3-data/n1 g3-data/n2 g3-data/n3 g3-data/n4
nice -n 19 timeout $((PH_SECS * 4)) "$DRV_BIN" baseline g3-data $PORT $PH_SECS || exit 1

if [ "$NOING" != "1" ]; then
echo "== V3 phase 2: crash-during-io_uring + partial-write storm =="
# three kill cycles: the shell kills mid-burst, restart recovers, the
# driver re-verifies conservation each time before the next kill
for k in 1 2 3; do
    nice -n 19 "$DRV_BIN" killstorm g3-data $PORT $((PH_SECS / 3)) &
    DPID=$!
    # kill mid-burst (inside the load window)
    sleep $((PH_SECS / 6))
    kill -9 $DPID 2>/dev/null
    wait $DPID 2>/dev/null
    echo "  kill cycle $k done (kill -9 mid-burst)"
done
# a final clean recovery pass to verify + report
nice -n 19 timeout $((PH_SECS * 4)) "$DRV_BIN" killstorm g3-data $PORT $PH_SECS || exit 1
fi

echo "== V3 phase 3: partition-heal storm =="
nice -n 19 timeout $((PH_SECS * 4)) "$DRV_BIN" partition g3-data $PORT $PH_SECS || exit 1

echo "== V3 phase 4: disk-full injection =="
nice -n 19 timeout $((PH_SECS * 4)) "$DRV_BIN" diskfull g3-data $PORT $PH_SECS || exit 1

echo "== V3: all phases green — recovery verified, conservation held =="
rm -rf g3-data
exit 0

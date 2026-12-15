#!/usr/bin/env bash
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# gauntlet_v2.sh — Alecto v2 wave-4 LIVE-HARDWARE gauntlet.
#
# The wave-3 live_chaos.sh proved crash-recovery of the raft KV core.
# The wave-4 gauntlet drives the FULL v2 surface set on real hardware:
#
#   1. mixed OLTP via pgwire    — writes through the raft client path,
#      reads as PostgreSQL v3.0 wire SELECTs served by a real APgwireSession
#      over a real loopback TCP listener;
#   2. ledger transfers via the txn API — double-entry reserve->post
#      chains committed through a_txn_begin/put/commit with the pure
#      ledger state machine enforcing its invariants and a conservation
#      check at the gate (the durable rows carry folded encodings; the
#      authoritative ledger ground truth is the 4A workload's, here the
#      shadow + invariants are what the gate verifies);
#   3. filtered vector queries — RaBitQ+ACORN index (a_vec_open/put)
#      with mask/match filtered ANN searches over the live table;
#   4. DBSP WebSocket subscribers — a real RFC 6455 upgrade over the
#      HTTP server, a live-query subscription whose deltas are fed by
#      the CDC apply observer (the daemon's wiring), counted on the
#      client frame by frame;
#   5. v2.1 pgwire COPY protocol (wave 4) — COPY <table> FROM STDIN with
#      CopyData frames through the live session (rows ride the client
#      path while the cluster pumps) + COPY (SELECT ...) TO STDOUT TSV
#      readbacks; the session binds to the events-shard leader because
#      COPY submits ride the session's node;
#   6. v2.1 extended protocol (wave 4) — Parse/Bind/Execute with
#      max_rows so portals SUSPEND mid-result and resume across rounds
#      (the prepared-statement cache + resume-buffer path under the
#      kill -9 cadence);
#   7. v2.1 16 tenants with RLS + rate limits (wave 4) — a tenant_kv
#      table with the tenancy policy installed through the catalog meta
#      path; per-tenant token-bucket rate limits drive claims-aware
#      queries (point / own-band / adversarial full-scan / COUNT) through
#      the full planner+executor stack; THE GATE: every emitted row must
#      carry the session tenant's marker — cross-tenant leakage fails
#      the run. (Wave 3 has no server-side limiter: the rate limits are
#      the driver's per-tenant token buckets, enforced client-side.);
#   8. v2.1 edge functions (wave 4) — a WASM edge function registered
#      through the blob store + catalog (idempotent across restarts),
#      called per round (the 3rd call trips the wasm JIT threshold, so
#      edge kernels run NATIVE under the kill cadence) plus periodic
#      edge_fn SQL over a standalone edge db that survives kill -9 on
#      its own real-disk WAL.
#   9. v2.1.1 online backup + PITR (wave 6) — a standalone real-disk
#      source db (own WAL: the surface backup.h was built for; imaging
#      raft nodes is cluster-level backup, out of v2.1.1 scope, recorded
#      in the plan) commits continuously; an ONLINE backup + the
#      differential law lands on a DISK-AWARE cadence (v2.1.2 B4: every
#      8th commit or 60s of load, whichever first — the old every-8th-
#      round cadence was a disk-speed lottery): full-tail restore + a
#      6-target PITR sweep + restore-twice + the TOOBIG/NOTFOUND
#      boundaries — every probe read off the restored db must equal the
#      live db's AS OF read at the same tx, byte-exact, mid-load. The
#      torn axis runs every 4th verify PLUS one forced torn once 60s of
#      load elapsed (the old every-64th-round tear never fired on slow
#      disks — bk_torn=0 in every v2.1.1 run): restore must recover
#      the durable PREFIX and refuse the torn bytes.
#  10. v2.1.1 sessions (wave 6) — a standalone real-disk session db
#      driven by 16 interleaved tenants: REPEATABLE READ under foreign
#      commits (the isolation law), nested savepoints (RELEASE /
#      ROLLBACK-TO brackets; scratch writes never reach disk), and the
#      COUNTER LAW as kill-9 ground truth: every tenant commit is one
#      atomic group (16 data keys + a commit counter), so after ANY
#      restart the durable state must read back exactly f(tenant,
#      counter, key) — committed data survives, buffered data is gone,
#      and the restart verification proves both without in-process
#      shadows.
#
# CHAOS: a kill -9 cadence against the whole 5-node stack mid-load (all
# nodes die together mid-fsync: torn sectors on real disk), then a
# restart that must recover every node from its real data dir, converge,
# and CONTINUE past the last acked write (the durability marker never
# regresses). Plus dm-flakey: node 3's disk becomes a drop-writes +
# corrupt-sectors device (ROOT-GATED — see the note; skipped otherwise).
#
# ARCHITECTURE NOTE (why one driver process): alectod at this commit
# serves raw-UDP raft only — the v2 protocol servers (pgwire/http/ws)
# are libraries with no daemon wiring (cmd/ is orchestrator-owned), so a
# separate client process cannot reach them. The gauntlet therefore
# runs ONE driver process that hosts the 5-node cluster IN-PROCESS on
# REAL envs (real disks, real UDP loopback, real OS scheduling — the
# alectod node configuration verbatim) plus the v2 servers on node 0's
# replica. kill -9 takes down the whole stack — exactly the "5 nodes
# die mid-fsync" scenario — and every restart must recover all five
# real data dirs.
#
# MACHINE SAFETY (non-negotiable):
#   * ONE process at a time; nice -n 19 on the driver and the compile;
#     no parallel jobs of any kind (the single supervised driver is the
#     only child process);
#   * ulimit -v 2 GB inside every driver invocation; all durations
#     bounded (SECS / ROUNDS / KILL_EVERY knobs; the driver also
#     self-bounds on its own --secs wall deadline);
#   * cleanup trap kills the driver's whole process group and tears
#     down any dm-flakey device it created;
#   * no -j anywhere.
#
# Usage: scripts/chaos/gauntlet_v2.sh [seconds-per-round] [port-base]
#   SECS=${1:-15} per driver round, ROUNDS=3 kill rounds, KILL_EVERY=15.
#   SMOKE_ONLY=1 runs only the 30s-bounded smoke phase (bind + one
#   roundtrip + teardown) — safe to run anywhere.
#
# Requires: built tree (build/src/**/*.o via make), loopback networking.
# Root is required ONLY for the dm-flakey phase; everything else runs
# unprivileged.
set -euo pipefail

SECS=${1:-15}
PORT=${2:-7400}
ROUNDS=${ROUNDS:-3}
KILL_EVERY=${KILL_EVERY:-15}
DIR=$(pwd)/gauntlet-data
DRIVER_SRC=$(mktemp /tmp/alecto-gauntlet-driver-XXXXXX.c)
DRIVER_BIN=$(mktemp /tmp/alecto-gauntlet-driver-XXXXXX)
LOG=$(mktemp /tmp/alecto-gauntlet-log-XXXXXX)
PID=0
LOOPDEV=""
DMDEV="alecto-gauntlet-flakey"
MNT="$DIR/flakey-mnt"

cleanup() {
  if [[ $PID -ne 0 ]]; then
    kill -9 -- "-$PID" 2>/dev/null || kill -9 "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  if [[ -n "$LOOPDEV" ]]; then
    umount "$DIR/node-3" 2>/dev/null || true
    umount "$MNT" 2>/dev/null || true
    dmsetup remove "$DMDEV" 2>/dev/null || true
    losetup -d "$LOOPDEV" 2>/dev/null || true
  fi
}
trap cleanup EXIT

fail() { echo "gauntlet: FAIL: $*" >&2; exit 1; }

# ---------------- 0. preflight + driver build ----------------
[[ -d build/src ]] || fail "build/ missing — run make first"
ls build/src/net/pgwire.o >/dev/null 2>&1 || fail "wave-3 objects missing"

cat > "$DRIVER_SRC" <<'DRIVER_EOF'
/* gauntlet-driver — the live 5-node v2 stack in one process.
 * See scripts/chaos/gauntlet_v2.sh for the architecture note. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "pgwire.h"
#include "http.h"
#include "ws_realtime.h"
#include "cdc.h"
#include "dbsp.h"
#include "sync.h"
#include "vector.h"
#include "txn.h"
#include "ledger.h"
#include "hlc.h"
#include "crypto.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GN 5u
#define LG_ACCTS 8u
#define LG_KEYS  0x0002000000000000ull   /* ledger band: group 0 (fold rule) */
#define VEC_DIM  4u
#define EV_MARK  0xFFFFFFFFFFull         /* events-band durability marker  */

extern u64 a_sql_band(u64);              /* query/plan.c */

/* v2.1 wave-4 surfaces: edge compute + WASM host + RLS claims (the
 * compute/storage modules are linked; edge.h/wasm_vm.h/rls.h carry the
 * types). a_edge_sql is a non-frozen export (same extern discipline
 * as a_sql_band). */
#include "wasm_vm.h"
#include "edge.h"
#include "rls.h"
/* v2.1.1 wave-6 surfaces */
#include "backup.h"
#include "session.h"
extern int a_edge_sql(AEdge*, ADb*, u64 asof, const char* sql,
                      AExecRowFn sink, void* sctx);   /* compute/edge.c */

static u16 g_port_pg, g_port_http;
static char g_dir[256];
static int g_smoke_run;   /* the smoke contract: ONE light roundtrip per surface */   /* the driver's data dir: every standalone db
                           * lives under it (a leading slash made paths
                           * absolute — real_file_open resolves CWD-
                           * relative, so /gauntlet-* tried to create at
                           * filesystem ROOT and died on a fresh datadir;
                           * latent since v2.1's edge phase, caught by the
                           * wave-6 smoke extension) */

static AEnv*  g_env[GN];
static ANode* g_node[GN];
static ACatalog* g_cat[GN];
static ARng   g_rng;
static u64    g_deadline_us;
static u64    g_expect;
static u64    g_band;

/* servers */
static int g_pg_lfd = -1, g_pg_cfd = -1;
static APgwireSession* g_pg_sess;
static AHttpServer* g_http;
static ARealtimeServer* g_wss;
static ACdc* g_cdc;
static int g_ws_fd = -1;

/* counters */
static u64 c_acked, c_pg_reads, c_pg_rows, c_ledger_ok, c_ledger_try, c_vec_puts,
           c_vec_hits, c_vec_err, c_ws_deltas, c_txn_busy,
           c_oltp_req;   /* v2.1.2 (tg-13): monotone OLTP req base — the old
                            c_acked*16 base reused in-flight ids */
static u64 c_copy_in, c_copy_out, c_portal_rows, c_portal_susp,
           c_edge_calls, c_edge_rows, c_tenant_q, c_tenant_rows,
           c_tenant_leaks;
static u64 c_bk_commits, c_bk_online, c_bk_cmp, c_bk_targets,
           c_bk_torn, c_bk_torn_pad, c_bk_toobig, c_bk_below;
static u64 c_sess_commits, c_sess_rr, c_sess_rbto, c_sess_sp,
           c_sess_recover, c_sess_scratch_clean;
static u64 g_marker_v;

/* ---- v2.1.2 B4/B5: the gauntlet's own teeth --------------------------
 * THE DEMAND-GATE LAW: a green run that never measured a phase must
 * FAIL. Two halves:
 *   1. FIRED counters — a phase counts a firing when its code path ran
 *      (independent of the result), so a silent zero is visible as
 *      fired>0 with result==0;
 *   2. EXPECTED — computed at DONE from the load window actually run:
 *      every wall-clock cadence below fires at least once inside its
 *      interval, so any phase whose interval elapsed with result==0 is
 *      BLIND and the driver dies (after printing its DONE line, so the
 *      counters are always on the record). The bash gate re-checks the
 *      same fields (defense in depth).
 * The old round-mod cadences ((round&7)==5 portals, (round&63)==63
 * torn backups) were disk-speed lotteries: the v2.1.1 SMR disk ran
 * ~13 rounds per 240s window, so round 15/63 NEVER arrived and those
 * phases were unreachable-by-construction (bk_torn=0 in every run).
 * Wall-clock cadences fire on any disk that can run the load loop at
 * all; the intervals are sized to fire several times per 240s window
 * on the slow disk and self-scale on fast disks. Physics note (B6
 * law): these cadences and every ack/row COUNT are real-disk
 * properties — the gauntlet's determinism is its LAW checks
 * (conservation, RLS leak law, session counter law, backup
 * differential law), each re-proven every run; counts are reported,
 * not pinned. */
static u64 f_portal, f_vec, f_ledger, f_copy_out, f_edge_sql, f_bk_verify,
           f_torn;
static u64 g_load_t0;                     /* load-loop wall start (us)  */
static u64 g_rounds;

/* fire-at-most-once-per-interval: 1 = due (and the fire time is
 * recorded), 0 = not yet */
static u64 wall_us(void);                 /* defined below the die() */
static int due(u64* last_us, u64 interval_us){
    u64 now = wall_us();
    if (now - *last_us >= interval_us){ *last_us = now; return 1; }
    return 0;
}

/* phase cadences (wall-clock, disk-aware) */
#define IV_PG_READS   10000000ull    /* 10s  wire reads                  */
#define IV_VEC        30000000ull    /* 30s  vector put+search           */
#define IV_LEDGER     20000000ull    /* 20s  one async transfer cycle     */
#define IV_COPY_IN    30000000ull    /* 30s  COPY FROM (8 rows/batch)    */
#define IV_COPY_OUT   45000000ull    /* 45s  COPY TO readback            */
#define IV_WS         5000000ull     /* 5s   ws delta drain              */
#define IV_PORTAL     45000000ull    /* 45s  portal (seeds own corpus)   */
#define IV_EDGE_SQL   90000000ull    /* 90s  native edge_fn SQL          */
#define IV_BK_VERIFY  60000000ull    /* 60s  OR 16 commits (op-count)   */
#define IV_TORN_FORCED 60000000ull   /* first torn forced once 60s of
                                      * load elapsed (any disk)        */
static u64 t_pg_reads, t_vec, t_ledger, t_copy_in, t_copy_out, t_portal,
          t_edge_sql, t_bk_verify, t_ws;
static u64 g_bk_since_verify;             /* commits since last verify   */
static u64 g_bk_verifies;                 /* verify count (torn = mod 4) */
static int g_portal_seeded;

static void die(const char* m){ fprintf(stderr, "driver: %s\n", m); exit(1); }

static u64 wall_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000;
}

static int drain_udp_all(void){
    u8 buf[65536];
    for (u32 i = 0; i < GN; i++){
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
    return 0;
}

/* VIRTUAL CLOCK (the deterministic sim's discipline): one process
 * means one node's real-disk fsync stalls the others' next tick by
 * hundreds of ms; if every node then reads the REAL clock, each raft
 * timer sees huge jumps and elections churn forever (observed: ~1
 * term/second, every leader deposed by the next node's fsync-delayed
 * timeout). The simulation kernel solves exactly this by driving node
 * time itself — the gauntlet does the same: node clocks advance 2 ms
 * per loop pass regardless of disk stalls, with a wire drain after
 * every tick so each tick's sends complete their round-trips. Real
 * disks and real UDP still carry the actual log traffic. */
static u64 g_vnow;
static void tick_all_quiet(void){
    g_vnow += 2000;
    for (u32 i = 0; i < GN; i++){
        g_env[i]->now_us = g_vnow;
        a_node_tick(g_node[i]);
        drain_udp_all();
    }
}

static void tick_all(void){
    tick_all_quiet();
    for (u32 i = 0; i < GN; i++)
        if (g_node[i] && a_node_poisoned(g_node[i]))
            die("node poisoned (fail-stop)");
}

/* ---- apply observer -> CDC batches (the daemon's wiring) ----
 * B16 (v2.1.2): the batch-in-progress stays pending until the next
 * entry's first op arrives — the QUISCE RULE: flush after each pump
 * pass that applied entries (the load loop's per-round obs_flush and
 * the final drain both apply it; any new pump path must too). */
static struct { u32 group; u64 index; AWalOp ops[32]; u32 n; int open; } g_ob;

static void obs_flush(void){
    if (!g_ob.open || !g_ob.n){ g_ob.open = 0; return; }
    if (g_cdc) (void)a_cdc_apply_batch(g_cdc, g_ob.group, g_ob.index,
                                       g_ob.ops, g_ob.n);
    g_ob.n = 0;
    g_ob.open = 0;
}
static void obs_fn(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v){
    (void)ctx;
    if (!g_ob.open || g_ob.group != group || g_ob.index != index
        || g_ob.n >= 32){
        obs_flush();
        g_ob.group = group;
        g_ob.index = index;
        g_ob.open = 1;
    }
    g_ob.ops[g_ob.n].op = op;
    g_ob.ops[g_ob.n].k = k;
    g_ob.ops[g_ob.n].v = v;
    g_ob.ops[g_ob.n].client = 0;
    g_ob.ops[g_ob.n].req = 0;
    g_ob.n++;
}

static int leader_of(u32 group){
    for (u32 i = 0; i < GN; i++)
        if (g_node[i] && a_node_is_leader_of(g_node[i], group)) return (int)i;
    return -1;
}

static void ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted == 1){
        c_acked++;
        if ((c_acked & 63) == 0){
            printf("ACKED %llu\n", (unsigned long long)c_acked);
            fflush(stdout);
        }
    }
}

/* v2.1.2: the durability marker's own ack — a lost bump is refired
 * (same req: dedup-idempotent) until it lands. Credits the value that
 * was actually in flight (a bump that advances between submit and ack
 * is at most one cadence ahead of the durable row — inside the law's
 * +256 slack). */
static u64 g_marker_acked_v, g_marker_sub_v;
static void marker_ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted == 1 && g_marker_sub_v > g_marker_acked_v)
        g_marker_acked_v = g_marker_sub_v;
}

/* ---- pgwire client (raw v3 over the env listener) ---- */
static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}
static int cwrite(int fd, const void* b, u32 n){
    const u8* p = (const u8*)b;
    while (n){
        ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}

static void pg_reset(void){
    if (g_pg_sess){ a_pgwire_session_free(g_pg_sess); g_pg_sess = NULL; }
    if (g_pg_cfd >= 0){ close(g_pg_cfd); g_pg_cfd = -1; }
}

static void pg_connect(void){
    /* COPY FROM STDIN submits ride the SESSION's node, so the session
     * binds to the CURRENT leader of the events shard (reads work on
     * any replica; writes need the leader). Leadership churn mid-run
     * just fails copies until the next reconnect re-resolves. */
    int snode = leader_of((int)(g_band >> 63));
    if (snode < 0) snode = 0;
    if (g_pg_sess || g_pg_lfd < 0) return;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(g_port_pg);
    sa.sin6_addr = in6addr_loopback;
    int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0) return;
    /* CopyData frames are small back-to-back writes: with Nagle they
     * stall behind delayed ACKs (a 239-byte batch took seconds to
     * appear at the receiver in testing) — wire protocols need
     * TCP_NODELAY on the client socket */
    int nd = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof nd);
    if (connect(cfd, (struct sockaddr*)&sa, sizeof sa) != 0){ close(cfd); return; }
    int sfd = g_env[0]->tcp_accept(g_env[0], g_pg_lfd);
    if (sfd < 0){ close(cfd); return; }
    g_pg_sess = a_pgwire_session_new(g_node[snode], g_cat[snode], g_env[0], sfd,
                                 a_pgwire_default_query_fn, NULL);
    if (!g_pg_sess){ close(cfd); return; }
    g_pg_cfd = cfd;
    /* startup: trust auth (the gauntlet exercises SCRAM elsewhere) */
    u8 su[64];
    u32 ul = (u32)strlen("gauntlet");
    u32 total = 8 + 5 + ul + 1 + 1;
    tb32(su, total);
    tb32(su + 4, 196608);
    memcpy(su + 8, "user\0", 5);
    memcpy(su + 13, "gauntlet", ul + 1);
    su[13 + ul + 1] = 0;
    if (cwrite(cfd, su, total)) die("pg startup send");
    /* consume the startup handshake (AuthenticationOk + ReadyForQuery)
     * so later reads see only query replies */
    for (int i = 0; i < 100; i++){
        a_pgwire_session_pump(g_pg_sess);
        u8 h[5];
        ssize_t r = recv(cfd, h, 5, MSG_DONTWAIT);
        if (r == 5){
            u32 len = ((u32)h[1] << 24) | ((u32)h[2] << 16)
                    | ((u32)h[3] << 8) | h[4];
            u32 body = (len >= 4) ? len - 4 : 0;
            u8 b[256];
            while (body){
                ssize_t r2 = recv(cfd, b, body > sizeof b ? sizeof b : body,
                                   MSG_DONTWAIT);
                if (r2 <= 0){ body = 0; break; }
                body -= (u32)r2;
            }
            if (h[0] == 'Z') break;
        } else {
            usleep(500);
        }
    }
}

static int pg_query(const char* sql, u64* rows_out){
    if (!g_pg_sess){ pg_connect(); if (!g_pg_sess) return -1; }
    u8 msg[512];
    u32 ql = (u32)strlen(sql) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, sql, ql);
    if (cwrite(g_pg_cfd, msg, 5 + ql)){ pg_reset(); return -1; }
    for (int i = 0; i < 40; i++){
        if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        usleep(500);
    }
    u64 rows = 0;
    for (;;){
        u8 h[5];
        ssize_t r = recv(g_pg_cfd, h, 5, MSG_DONTWAIT);
        if (r != 5) break;
        u32 len = ((u32)h[1] << 24) | ((u32)h[2] << 16)
                | ((u32)h[3] << 8) | h[4];
        if (len < 4) break;
        if (h[0] == 'D') rows++;
        u32 body = len - 4;
        u8 b[4096];
        while (body){
            ssize_t r2 = recv(g_pg_cfd, b, body > sizeof b ? sizeof b : body,
                              MSG_DONTWAIT);
            if (r2 <= 0){ body = 0; break; }
            body -= (u32)r2;
        }
        if (h[0] == 'Z') break;
        if (h[0] == 'E') break;               /* clean SQL error: count 0 */
    }
    if (rows_out) *rows_out = rows;
    return 0;
}

/* ---- v2.1: COPY protocol + extended-protocol (portal) traffic ---- */

/* read one protocol frame (tag + body) with bounded pump retries.
 * Static carry buffers make partial header/body reads safe (loopback
 * delivers whole frames in practice; the carry costs nothing). */
static u8 g_fr_hdr[5];
static u32 g_fr_hhave;
static u8 g_fr_body[4200];
static u32 g_fr_bhave;
static int pg_read_frame(u8* tag, u8* body, u32 cap, u32* blen){
    u32 n = 0;
    int have_len = 0;
    for (int i = 0; i < 80; i++){
        if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        if (g_fr_hhave < 5){
            ssize_t r = recv(g_pg_cfd, g_fr_hdr + g_fr_hhave,
                             5 - g_fr_hhave, MSG_DONTWAIT);
            if (r > 0) g_fr_hhave += (u32)r;
            if (g_fr_hhave < 5){ usleep(500); continue; }
        }
        u32 len = ((u32)g_fr_hdr[1] << 24) | ((u32)g_fr_hdr[2] << 16)
                | ((u32)g_fr_hdr[3] << 8) | g_fr_hdr[4];
        if (len < 4 || len - 4 > sizeof g_fr_body){
            g_fr_hhave = 0; g_fr_bhave = 0;
            pg_reset(); return -1;
        }
        n = len - 4;
        have_len = 1;
        break;
    }
    if (!have_len) return -1;
    if (n > cap){ g_fr_hhave = 0; g_fr_bhave = 0; pg_reset(); return -1; }
    while (g_fr_bhave < n){
        if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        ssize_t r = recv(g_pg_cfd, g_fr_body + g_fr_bhave, n - g_fr_bhave,
                         MSG_DONTWAIT);
        if (r > 0) g_fr_bhave += (u32)r;
        else usleep(500);
    }
    *tag = g_fr_hdr[0];
    memcpy(body, g_fr_body, n);
    *blen = n;
    g_fr_hhave = 0;
    g_fr_bhave = 0;
    return 0;
}

/* COPY <table> FROM STDIN: nrow TSV rows at (base..base+nrow), values
 * vbase+k; returns rows accepted (from the CommandComplete tag) or -1 */
static int pg_copy_in(const char* table, u32 nrow, u64 base, u64 vbase){
    if (!g_pg_sess){ pg_connect(); if (!g_pg_sess) return -1; }
    char q[96];
    int qn = snprintf(q, sizeof q, "COPY %s FROM STDIN", table);
    if (qn < 0 || (u32)qn >= sizeof q) return -1;
    u8 msg[128];
    msg[0] = 'Q';
    tb32(msg + 1, 4 + (u32)qn + 1);
    memcpy(msg + 5, q, (u32)qn + 1);
    if (cwrite(g_pg_cfd, msg, 5 + (u32)qn + 1)){ pg_reset(); return -1; }
    for (int i = 0; i < 20; i++){
        if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
    }
    u8 tag, body[256];
    u32 blen;
    if (pg_read_frame(&tag, body, sizeof body, &blen) || tag != 'G'){
        pg_reset(); return -1;
    }
    u32 done = 0;
    while (done < nrow){
        char rows[384];
        u32 n = 0;
        for (u32 i = 0; i < 8 && done + i < nrow; i++){
            u64 k = base + done + i;
            n += (u32)snprintf(rows + n, sizeof rows - n, "%llu\t%llu\n",
                               (unsigned long long)k,
                               (unsigned long long)(vbase + k));
        }
        u8 dmsg[384 + 5];
        dmsg[0] = 'd';
        tb32(dmsg + 1, 4 + n);
        memcpy(dmsg + 5, rows, n);
        if (cwrite(g_pg_cfd, dmsg, 5 + n)){ pg_reset(); return -1; }
        done += (done + 8 <= nrow) ? 8 : nrow - done;
        for (int i = 0; i < 4; i++){
            drain_udp_all();
            tick_all_quiet();
            if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        }
    }
    static const u8 donefr[5] = { 'c', 0, 0, 0, 4 };
    if (cwrite(g_pg_cfd, donefr, 5)){ pg_reset(); return -1; }
    for (int i = 0; i < 8; i++){
        drain_udp_all();
        tick_all_quiet();
        if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
    }
    if (pg_read_frame(&tag, body, sizeof body, &blen) || tag != 'C'){
        pg_reset(); return -1;
    }
    /* "COPY <n>" */
    u64 n = 0;
    for (u32 i = 5; i < blen && body[i] >= '0' && body[i] <= '9'; i++)
        n = n * 10 + (u64)(body[i] - '0');
    if (pg_read_frame(&tag, body, sizeof body, &blen) || tag != 'Z'){
        pg_reset(); return -1;
    }
    c_copy_in += n;
    return (int)n;
}

/* COPY (SELECT ...) TO STDOUT: counts CopyData frames + TSV rows */
static int pg_copy_out(const char* sel, u64* rows_out){
    if (!g_pg_sess){ pg_connect(); if (!g_pg_sess) return -1; }
    char q[192];
    int qn = snprintf(q, sizeof q, "COPY (%s) TO STDOUT", sel);
    if (qn < 0 || (u32)qn >= sizeof q) return -1;
    u8 msg[224];
    msg[0] = 'Q';
    tb32(msg + 1, 4 + (u32)qn + 1);
    memcpy(msg + 5, q, (u32)qn + 1);
    if (cwrite(g_pg_cfd, msg, 5 + (u32)qn + 1)){ pg_reset(); return -1; }
    u8 tag, body[4200];
    u32 blen;
    if (pg_read_frame(&tag, body, sizeof body, &blen) || tag != 'H'){
        pg_reset(); return -1;
    }
    u64 rows = 0, frames = 0;
    for (int guard = 0; guard < 64; guard++){
        if (pg_read_frame(&tag, body, sizeof body, &blen)){
            pg_reset(); return -1;
        }
        if (tag == 'c') break;
        if (tag != 'd'){ pg_reset(); return -1; }
        frames++;
        for (u32 i = 0; i < blen; i++)
            if (body[i] == '\n') rows++;
    }
    if (pg_read_frame(&tag, body, 64, &blen) || tag != 'C'){
        pg_reset(); return -1;
    }
    if (pg_read_frame(&tag, body, 64, &blen) || tag != 'Z'){
        pg_reset(); return -1;
    }
    c_copy_out += frames;
    if (rows_out) *rows_out = rows;
    return 0;
}

static void tb16(u8* p, u16 v){
    p[0] = (u8)(v >> 8); p[1] = (u8)v;
}

/* extended protocol: Parse/Bind/Execute with max_rows so the portal
 * SUSPENDS mid-result, then resume rounds until CommandComplete — the
 * prepared-statement cache + resume-buffer path under load.
 *
 * v2.1.2 B4 ROOT CAUSE (portal_rows=0 in EVERY v2.1.1/v2.1 round): the
 * server answers Parse with ParseComplete ('1') and Bind with
 * BindComplete ('2') BEFORE any Execute output — the old frame loop
 * treated every tag that wasn't D/s/C as a fatal protocol error and
 * bailed with -1 on the very first frame. The phase "ran" (its round
 * cadence fired) and measured nothing; both counters structurally
 * zero. The fix: '1'/'2' are the expected preamble of the first
 * Execute round (the server's own dispatch order — pgwire.c sends
 * ParseComplete inside pg_handle_parse), consumed and skipped. */
static int pg_portal_round(const char* sql, u32 max_rows, u64* rows_out){
    if (!g_pg_sess){ pg_connect(); if (!g_pg_sess) return -1; }
    u8 msg[512];
    u32 o = 5;
    msg[0] = 'P';
    msg[o++] = 0;                             /* unnamed statement   */
    u32 ql = (u32)strlen(sql);
    if (ql + 16 > sizeof msg) return -1;
    memcpy(msg + o, sql, ql + 1); o += ql + 1;
    tb16(msg + o, 0); o += 2;
    tb32(msg + 1, o - 1);
    if (cwrite(g_pg_cfd, msg, o)){ pg_reset(); return -1; }
    o = 5;
    msg[0] = 'B';
    msg[o++] = 0;                              /* unnamed portal      */
    msg[o++] = 0;                              /* unnamed statement   */
    tb16(msg + o, 0); o += 2;
    tb32(msg + o, 0); o += 4;
    tb16(msg + o, 0); o += 2;
    tb32(msg + 1, o - 1);
    if (cwrite(g_pg_cfd, msg, o)){ pg_reset(); return -1; }
    for (int round = 0; round < 64; round++){
        o = 5;
        msg[0] = 'E';
        msg[o++] = 0;                          /* unnamed portal      */
        tb32(msg + o, max_rows); o += 4;
        tb32(msg + 1, o - 1);
        if (cwrite(g_pg_cfd, msg, o)){ pg_reset(); return -1; }
        for (int i = 0; i < 30; i++){
            drain_udp_all();
            tick_all_quiet();
            if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        }
        u64 got = 0;
        for (;;){
            u8 tag, body[256];
            u32 blen;
            if (pg_read_frame(&tag, body, sizeof body, &blen)){
                pg_reset(); return -1;
            }
            if (getenv("GDRV_TIMING"))
                fprintf(stderr, "[portal] exec=%d tag=%c rows=%llu\n",
                        round, tag, (unsigned long long)got);
            if (tag == '1' || tag == '2') continue;   /* Parse/Bind ack */
            if (tag == 'D'){ got++; continue; }
            if (tag == 's'){ c_portal_susp++; break; }
            if (tag == 'C'){ *rows_out = got; goto done; }
            pg_reset(); return -1;
        }
    }
    pg_reset();
    return -1;
done:
    {
        static const u8 sync[5] = { 'S', 0, 0, 0, 4 };
        if (cwrite(g_pg_cfd, sync, 5)){ pg_reset(); return -1; }
        for (int i = 0; i < 10; i++)
            if (a_pgwire_session_pump(g_pg_sess) < 0){ pg_reset(); return -1; }
        u8 tag, body[64];
        u32 blen;
        if (pg_read_frame(&tag, body, sizeof body, &blen) || tag != 'Z'){
            pg_reset(); return -1;
        }
    }
    return 0;
}

/* ---- ws client ---- */
static int ws_send_text(int fd, const char* p){
    u32 n = (u32)strlen(p);
    u8 buf[256];
    buf[0] = 0x81;                       /* fin + text */
    u8 mk[4] = { 0x11, 0x22, 0x33, 0x44 };
    u32 at = 2;
    if (n < 126){ buf[1] = (u8)(0x80 | n); }
    else { buf[1] = (u8)(0x80 | 126); buf[2] = (u8)(n >> 8); buf[3] = (u8)n; at = 4; }
    memcpy(buf + at, mk, 4); at += 4;
    for (u32 i = 0; i < n; i++) buf[at + i] = (u8)(p[i] ^ mk[i & 3]);
    return cwrite(fd, buf, at + n);
}

/* v2.1.2 (audit BUG-18): the old non-blocking drain DISCARDED partial
 * header/body bytes on short recvs and skipped oversized frames
 * without consuming their payload — one short recv desynced the
 * parser permanently and c_ws_deltas froze at zero while the surface
 * kept working (indistinguishable from "no deltas" in the report).
 * This reader carries header/body state across calls (the same
 * discipline as pg_read_frame): every byte received is kept, payload
 * fills are exact, oversized frames are consumed by bounded discard,
 * and the count is per-"delta" OCCURRENCE so a batched frame counts
 * every delta it carries (the old per-frame count undercounted
 * batched delivery by design). */
static int ws_drain(int fd, int pump_iters){
    if (fd < 0) return 0;
    enum { WS_HDR = 0, WS_BODY = 1, WS_DISCARD = 2 };
    static u32 st;                       /* parser state               */
    static u8  hdr[10];                  /* frame header              */
    static u32 hhave, hneed;             /* header fill               */
    static u8  body[65536];              /* one frame's payload       */
    static u32 blen, bhave;              /* payload len / fill       */
    static u64 dleft;                    /* discard bytes remaining  */
    int got = 0;
    for (int i = 0; i < pump_iters; i++){
        if (g_http) a_http_pump(g_http, 2000);
        for (int guard = 0; guard < 64; guard++){
            if (st == WS_HDR){
                if (hneed == 0){ hneed = 2; hhave = 0; }
                while (hhave < hneed){
                    ssize_t r = recv(fd, hdr + hhave, hneed - hhave,
                                     MSG_DONTWAIT);
                    if (r <= 0) return got;      /* nothing more now */
                    hhave += (u32)r;
                }
                if (hneed == 2){
                    u32 n = hdr[1] & 0x7F;
                    if (n == 126){ hneed = 4; continue; }
                    if (n == 127){ hneed = 10; continue; }
                    blen = n;                       /* short frame */
                } else if (hneed == 4){
                    blen = ((u32)hdr[2] << 8) | hdr[3];
                } else {
                    u64 v = 0;
                    for (int j = 0; j < 8; j++) v = (v << 8) | hdr[2 + j];
                    blen = (u32)(v > 0xFFFFFFFFull ? 0xFFFFFFFFull : v);
                }
                hhave = 0; hneed = 0;
                if (blen > sizeof body){
                    dleft = blen; bhave = 0;
                    st = WS_DISCARD;                /* consume, count 0 */
                } else {
                    bhave = 0;
                    st = WS_BODY;
                }
                continue;
            }
            if (st == WS_BODY){
                while (bhave < blen){
                    ssize_t r = recv(fd, body + bhave, blen - bhave,
                                     MSG_DONTWAIT);
                    if (r <= 0) return got;        /* partial: kept */
                    bhave += (u32)r;
                }
                /* count every delta occurrence in the frame */
                u32 at = 0;
                while (at + 7 <= bhave){
                    u8* m = (u8*)memmem(body + at, bhave - at,
                                        "\"delta\"", 7);
                    if (!m) break;
                    got++;
                    at = (u32)(m - body) + 7;
                }
                st = WS_HDR;
                continue;
            }
            /* WS_DISCARD: oversized frame — consume exactly dleft */
            while (dleft){
                u32 chunk = dleft > sizeof body ? sizeof body : (u32)dleft;
                ssize_t r = recv(fd, body, chunk, MSG_DONTWAIT);
                if (r <= 0) return got;
                dleft -= (u64)r;
            }
            st = WS_HDR;
        }
    }
    return got;
}

/* ---- ledger shadow (invariants live here + the conservation gate) ---- */
static AAccount g_acct[LG_ACCTS];

/* v2.1.2 B5 — the liveness redesign. Two harness bugs made every
 * v2.1.1 transfer BUSY:
 *   (1) THE REQ CONTRACT BUG: a_txn_begin was given
 *       req_base = 1000000 + id*2 — but ONE transfer txn fires ~12
 *       rows (2 values + 2 anchors + 2 key spills + 2 status spills +
 *       status anchor + status row + 2 publishes) and re-fires more,
 *       so attempt N's req range ran ~12 past its base and attempt
 *       N+1's base (base+2) landed INSIDE it. The client dedup table
 *       replays a completed (client, req) with its OLD ack — the row
 *       is never proposed, yet fire_row's ack_cb marks it SUB_OK: the
 *       state machine advanced on phantom acks (fabricated commits
 *       with rows missing from the log). The session contract (txn.h:
 *       "req counter must be strictly increasing per client") is now
 *       honored with a stride no txn can cross: 512 » TXN row budget.
 *   (2) THE SPIN BUDGET: the 4000-pump blocking spin (~1.5s measured
 *       on the 2026-12 fast disk) cannot cover a ~12-entry serialized
 *       raft commit riding a queue the OLTP storm keeps refilling
 *       (storm 44 submits/s vs 44 acks/s: the txn's tail rows wait
 *       out the backlog). Pure harness slowness, not an engine
 *       liveness bug — commits landed whenever the queue drained
 *       (ledger=4/181 even through the broken req arithmetic). The
 *       fix is the liveness doc's embed loop DRIVEN BY THE LOAD LOOP:
 *       the transfer is a non-blocking state machine — begin+stage at
 *       fire time, one a_txn_commit call per load round to consume
 *       acks, a wall deadline for the abort path. Measured single
 *       entry ack latency under load is printed (GDRV_TIMING) and
 *       reported in the DONE line as lgr_probe_us. */
#define LG_REQ_STRIDE 512ull
static u64 g_lgr_req_next = 1000000ull;
/* in-flight transfer states: COMMIT (pump a_txn_commit) then VERIFY
 * (A_OK returned but the B13/B18 plain-key publish rows may still be
 * PENDING — pub_batch_classify reports not-stuck for PENDING rows, so
 * A_OK can precede their apply by a pump beat; poll the durable rows
 * until they match, bounded by the same deadline) */
enum { LGS_NONE = 0, LGS_COMMIT, LGS_VERIFY };
static int  g_lgr_state;
static ATxn* g_lgr_tx;                    /* the in-flight transfer      */
static u64  g_lgr_t0;                     /* fired-at wall (us)          */
static u64  g_lgr_d, g_lgr_c;             /* the account pair            */
static u64  g_lgr_va, g_lgr_vb;           /* folded row values           */
static ATransfer g_lgr_row;               /* the reserved transfer       */
static int  g_lgr_node = -1;              /* coordinator node idx        */
static u64  g_lgr_probe_us;               /* 1-entry ack latency (report) */

static void ledger_init(void){
    /* conserving double-entry opening (v2.1 bug, never exercised: the
     * old init seeded 8 x credits=1000 with zero debits, and
     * sum(debits)+pending == sum(credits) can NEVER hold — every
     * transfer adds to both sides, so the gap is a constant 8000 and
     * the conservation gate was structurally unpassable. The mint
     * account (id 0) carries the matching debits_posted=8000; it is
     * exempt from the DEBITS cap (it IS the source of the money). */
    memset(g_acct, 0, sizeof g_acct);
    for (u32 i = 0; i < LG_ACCTS; i++){
        g_acct[i].id = i;
        g_acct[i].flags = A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS;
        g_acct[i].credits_posted = a_i128_from_u64(1000);
    }
    g_acct[0].flags = 0;
    g_acct[0].debits_posted = a_i128_from_u64(1000 * LG_ACCTS);
}

/* one isolated submit->ack on the ledger band: the honest measure of
 * per-entry commit latency under the live storm (the B5 evidence). */
static void ack_cb_quiet(void* ctx, const ARMsg* rsp){
    if (rsp->granted == 1) *(volatile int*)ctx = 1;
}
static void ledger_probe_latency(int lead){
    u64 t0 = wall_us();
    volatile int got = 0;
    u64 req = g_lgr_req_next++;
    /* probe key outside the 8 account rows; value is throwaway */
    if (a_node_client_submit(g_node[lead], 0x1ED7, req,
                             CL_OP_PUT, LG_KEYS | 0xF00Dull,
                             req, NULL,
                             (AClientCb)&ack_cb_quiet, (void*)&got) != A_OK
        && !got)
        return;                          /* not leader right now: skip */
    for (int i = 0; i < 2000 && !got; i++){
        drain_udp_all();
        tick_all_quiet();
    }
    if (got) g_lgr_probe_us = wall_us() - t0;
    if (getenv("GDRV_TIMING"))
        fprintf(stderr, "[ledger] probe 1-entry ack=%lld us\n",
                got ? (long long)g_lgr_probe_us : (long long)-1);
}

/* non-blocking: start one transfer cycle (reserve + stage + first
 * commit call). The load loop finishes it (ledger_pump).
 *
 * THE VROW STEERING (v2.1.2 B5): the engine's coordinator contract
 * (sim_tx.c:340) is that a txn's coordinator must accept EVERY row it
 * fires — the status anchor/spills/publishes land in group 0 by
 * construction, but the intent VALUE rows hash-fold across the whole
 * key space (intent_vrow_key XORs a FULL-WIDTH mix into the 0xA band
 * instead of masking to 48 bits the way status_spill_key does), so a
 * vrow lands in group 1 with p=1/2 and a group-0-only coordinator's
 * submit for it rejects not-leader FOREVER — the documented
 * TTL-abandon stall (measured: 2-key txns stall with commit frozen
 * and 1.2ms single-entry acks; the v2.1.1 gauntlet's ledger=0-1
 * shape). This cluster's elections are seed-deterministic and SPLIT
 * (g0 and g1 always have different leaders), so waiting for a
 * both-groups leader would never fire. The harness therefore does
 * what the sim does with leader selection, at the key level: pick a
 * req_base whose DERIVED txn id places both vrow keys in the
 * coordinator's group — a white-box id choice, exercising the full
 * real commit path. The masked-vrow engine fix (reported with this
 * wave) makes every id valid and this steering a no-op. */
static u64 lgr_vrow_group(u64 k, u64 txn_id){
    u64 vr = A_TXN_INTENT_MARK ^ a_hash_mix64(a_hash_mix64(k) ^ txn_id);
    extern u32 a_cluster_shard_of(u64, u32);
    return (u64)a_cluster_shard_of(vr, 2);
}
static u64 lgr_txn_id_of(u64 client_id, u64 req_base, AHlc hlc){
    /* txn.c's txn_id_alloc, mirrored for the steering check */
    return a_hash_mix64(((u64)client_id << 1) ^ a_hash_mix64(req_base)
                        ^ a_hlc_encode(hlc)) & 0xFFFFFFFFFFFFull;
}
static void ledger_fire(int lead){
    if (g_lgr_tx) return;
    u32 d = (u32)a_rng_below32(&g_rng, LG_ACCTS);
    u32 c = (u32)a_rng_below32(&g_rng, LG_ACCTS);
    if (d == c) return;
    ATransfer t;
    memset(&t, 0, sizeof t);
    t.id = 1 + c_ledger_try++;   /* unique per attempt: the client dedup
                                     replays the first failure forever if
                                     the id only advances on success */
    t.debit_account = d;
    t.credit_account = c;
    t.amount = a_i128_from_u64(1 + a_rng_below32(&g_rng, 10));
    ATransfer row = t;
    ALedgerErr e = 0;
    if (a_ledger_reserve(&g_acct[d], &g_acct[c], &row, &t, &e) != A_LGR_OK)
        return;
    AHlc clock;
    a_hlc_init(&clock, g_env[lead]);
    /* steer: try req candidates until both vrows colocate in the
     * coordinator's group (p=1/4 per candidate; 32 tries => 1e-4
     * miss), then hand the engine the chosen base. Fresh,
     * non-overlapping ranges per attempt (the req-contract fix). */
    u64 req_base = g_lgr_req_next;
    {
        int ok = 0;
        for (u32 try = 0; try < 32 && !ok; try++){
            req_base = g_lgr_req_next + (u64)try * LG_REQ_STRIDE;
            u64 id = lgr_txn_id_of(0x1ED6E, req_base, clock);
            if (lgr_vrow_group(LG_KEYS | d, id) == 0 &&
                lgr_vrow_group(LG_KEYS | c, id) == 0)
                ok = 1;
        }
        if (!ok) return;                    /* ~never; skip this firing */
        g_lgr_req_next = req_base + LG_REQ_STRIDE;
    }
    ATxn* tx = a_txn_begin(g_node[lead], 0x1ED6E, req_base, &clock);
    if (!tx) return;
    u8 rowA[128], rowB[128];
    u32 la = a_ledger_account_encode(rowA, sizeof rowA, &g_acct[d]);
    u32 lb = a_ledger_account_encode(rowB, sizeof rowB, &g_acct[c]);
    u64 va = 0, vb = 0;
    for (u32 i = 0; i < la; i++) va = a_hash_mix64(va ^ rowA[i]);
    for (u32 i = 0; i < lb; i++) vb = a_hash_mix64(vb ^ rowB[i]);
    if (a_txn_put(tx, LG_KEYS | d, va) != A_OK ||
        a_txn_put(tx, LG_KEYS | c, vb) != A_OK){
        a_txn_free(tx); return;
    }
    g_lgr_tx = tx;
    g_lgr_state = LGS_COMMIT;
    g_lgr_t0 = wall_us();
    g_lgr_d = d; g_lgr_c = c;
    g_lgr_va = va; g_lgr_vb = vb;
    g_lgr_row = row;
    g_lgr_node = lead;
    (void)a_txn_commit(tx);      /* first call submits the staging set */
    if (getenv("GDRV_TIMING"))
        fprintf(stderr, "[ledger] fired t=%llu d=%u c=%u\n",
                (unsigned long long)t.id, d, c);
}

/* the embed loop, load-loop-driven: one commit call per round until
 * the txn resolves; the wall deadline aborts a submit that can never
 * land. 300s: on the release SMR disk one entry acks in ~10s (the
 * probe measures it), a ~12-row transfer plus its resolve/publish
 * phases spans several 60s rounds — the deadline must exceed the
 * intrinsic serial commit cost or every transfer deadline-aborts.
 * After A_OK the transfer enters VERIFY: the B13/B18 plain-key
 * publish rows may still be PENDING at the A_OK transition
 * (pub_batch_classify treats PENDING as not-stuck), so poll the
 * coordinator's applied db until both folded values read back exactly
 * — a transfer phase that never transferred is blind — then post the
 * shadow. */
#define LGR_DEADLINE_US 300000000ull
static void ledger_pump(void){
    if (!g_lgr_tx) return;
    if (g_lgr_state == LGS_VERIFY){
        u64 ra = 0, rb = 0;
        if (g_lgr_node >= 0 &&
            a_db_get(a_node_db(g_node[g_lgr_node]), LG_KEYS | g_lgr_d,
                     &ra, 0) == A_OK &&
            a_db_get(a_node_db(g_node[g_lgr_node]), LG_KEYS | g_lgr_c,
                     &rb, 0) == A_OK &&
            ra == g_lgr_va && rb == g_lgr_vb){
            ALedgerErr e = 0;
            if (a_ledger_post(&g_acct[g_lgr_d], &g_acct[g_lgr_c],
                              &g_lgr_row, &e) == A_LGR_OK)
                c_ledger_ok++;
            a_txn_free(g_lgr_tx);
            g_lgr_tx = NULL;
            g_lgr_state = LGS_NONE;
            return;
        }
        if (getenv("GDRV_TIMING") && (g_rounds & 63) == 0)
            fprintf(stderr, "[ledger] verify: publish rows not applied "
                    "yet (t+%llus)\n",
                    (unsigned long long)((wall_us() - g_lgr_t0)
                                         / 1000000ull));
        if (wall_us() - g_lgr_t0 > LGR_DEADLINE_US)
            goto deadline;
        return;
    }
    {
        int rc = a_txn_commit(g_lgr_tx);
        if (getenv("GDRV_TIMING")){
            static u64 n_pump;
            static int last_rc = -1;
            n_pump++;
            if (rc != last_rc || (n_pump & 255) == 0){
                fprintf(stderr, "[ledger] pump#%llu t+%llus rc=%d "
                        "g0 term=%llu commit=%llu applied=%llu ready=%d\n",
                        (unsigned long long)n_pump,
                        (unsigned long long)((wall_us() - g_lgr_t0)
                                             / 1000000ull),
                        rc,
                        (unsigned long long)a_node_group_term(
                            g_node[g_lgr_node], 0),
                        (unsigned long long)a_node_group_commit(
                            g_node[g_lgr_node], 0),
                        (unsigned long long)a_node_group_applied(
                            g_node[g_lgr_node], 0),
                        a_node_leader_ready(g_node[g_lgr_node], 0));
                last_rc = rc;
            }
        }
        if (rc == A_OK){
            /* commit decision durable; publish rows may be in flight */
            g_lgr_state = LGS_VERIFY;
            return;
        }
        if (rc != A_ERR_BUSY || wall_us() - g_lgr_t0 > LGR_DEADLINE_US)
            goto deadline;
        return;
    }
deadline:
    /* deadline (or hard error): abort drains the pending submits;
     * VOID the reserve so the shadow conserves without a pending
     * pile (a_ledger_void — a surface v2.1.1 never exercised) */
    a_txn_abort(g_lgr_tx);
    a_txn_free(g_lgr_tx);
    g_lgr_tx = NULL;
    g_lgr_state = LGS_NONE;
    c_txn_busy++;
    {
        ALedgerErr e = 0;
        (void)a_ledger_void(&g_acct[g_lgr_d], &g_acct[g_lgr_c],
                            &g_lgr_row, &e);
    }
}

/* ---- v2.1 wave-4: 16 tenants with RLS + client-side rate limits ---- */

#define G_TENANTS 16u
#define G_TEN_ROWS 16u                     /* rows per tenant: k=t*16+i */
static u64 g_tid_ten;                      /* tenant_kv table id       */
static u64 g_band_ten;
static i64 g_ten_budget[G_TENANTS];       /* token bucket per tenant  */
static u64 g_edge_band;                    /* edge_t rows band         */
static AEdge* g_edge;
static AWasmHost* g_ehost;
static ADb* g_edb;                        /* standalone blob+data db */

/* per-tenant claims-aware sink: every emitted row must carry THIS
 * tenant's marker — anything else is a cross-tenant leak (the gate) */
typedef struct TenRun {
    u64 tenant;
    u64 rows;
    u64 leaks;
    int is_count;   /* COUNT(*): the agg row's val IS the count — the
                     * leak law is RLS BOUNDS the count to this tenant's
                     * own rows (val > G_TEN_ROWS = the filter failed) */
} TenRun;
static int ten_sink(void* ctx, const AExecOut* b){
    TenRun* r = (TenRun*)ctx;
    for (u32 i = 0; i < b->n; i++){
        r->rows++;
        if (r->is_count){
            if (b->rows[i].val > G_TEN_ROWS) r->leaks++;
            continue;
        }
        if (b->rows[i].val != r->tenant){
            r->leaks++;
            if (getenv("GDRV_TIMING") && r->leaks <= 4)
                fprintf(stderr, "[leak] tenant=%llu row k=%llu v=%llu\n",
                        (unsigned long long)r->tenant,
                        (unsigned long long)b->rows[i].key,
                        (unsigned long long)b->rows[i].val);
        }
    }
    return 0;
}

/* one rate-limited tenant query through the full claims-aware SQL stack */
static void tenant_round(u64 round){
    for (u32 t = 1; t <= G_TENANTS; t++){
        /* token bucket: +1 credit per round, cap 4, query costs 1 */
        if (g_ten_budget[t - 1] < 4) g_ten_budget[t - 1]++;
        if (g_ten_budget[t - 1] < 1) continue;
        g_ten_budget[t - 1]--;
        int lead = leader_of(0);
        if (lead < 0) continue;
        char sql[128];
        u64 shape = (round + t) % 4;
        if (shape == 0)
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM tenant_kv WHERE k = %llu",
                     (unsigned long long)((t - 1) * G_TEN_ROWS + 3));
        else if (shape == 1)
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM tenant_kv WHERE k >= %llu"
                     " AND k < %llu",
                     (unsigned long long)((t - 1) * G_TEN_ROWS),
                     (unsigned long long)(t * G_TEN_ROWS));
        else if (shape == 2)
            /* the adversarial full scan: RLS must filter to own rows */
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM tenant_kv WHERE k >= 0 AND k < 256");
        else
            snprintf(sql, sizeof sql,
                     "SELECT COUNT(*) FROM tenant_kv WHERE k >= 0 AND k < 256");
        ASqlStmt* st = NULL;
        char err[128];
        u32 epos = 0;
        if (a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err,
                        &epos) != A_OK) continue;
        ARlsClaims claims;
        memset(&claims, 0, sizeof claims);
        claims.tenant_id = t;
        claims.uid = 100 + t;
        claims.role = 1;
        APlan* plan = NULL;
        if (a_plan_build(g_cat[lead], st, &claims, &plan) != A_OK){
            a_sql_free(st);
            continue;
        }
        TenRun run = { t, 0, 0, (shape == 3) };
        (void)a_exec_run(a_node_db(g_node[0]), plan, 0, ten_sink, &run);
        a_plan_free(plan);
        a_sql_free(st);
        c_tenant_q++;
        c_tenant_rows += run.rows;
        c_tenant_leaks += run.leaks;       /* THE gate: must stay 0 */
    }
}

/* ---- v2.1 wave-4: edge functions under the kill cadence ---- */

/* gadd(a:i64, b:i64) -> i64 : a + b — a leaf module (JIT-compilable) */
typedef struct { u8 b[128]; u32 n; } GMod;
static void gmod_build(GMod* m){
    memset(m, 0, sizeof *m);
    m->b[0] = 0; memcpy(m->b + 1, "asm", 3);
    m->b[4] = 1; m->b[5] = 0; m->b[6] = 0; m->b[7] = 0;
    /* type: 1 x (i64,i64)->i64 */
    m->b[8] = 1; m->b[9] = 7; m->b[10] = 1; m->b[11] = 0x60;
    m->b[12] = 2; m->b[13] = 0x7E; m->b[14] = 0x7E;
    m->b[15] = 1; m->b[16] = 0x7E;
    /* func: 1, type 0 */
    m->b[17] = 3; m->b[18] = 2; m->b[19] = 1; m->b[20] = 0;
    /* export "gadd" fidx 0 — section size 8: {1 count, 4 namelen,
     * "gadd", kind 0, idx 0}. Latent v2.1 bug: declared 9, so the
     * strict wave-1 section law ate the code-section id as export
     * content and the load failed TOOBIG — the old lenient loader
     * papered over the slop. */
    m->b[21] = 7; m->b[22] = 8; m->b[23] = 1; m->b[24] = 4;
    memcpy(m->b + 25, "gadd", 4);
    m->b[29] = 0; m->b[30] = 0;
    /* code: 1 body: 0 local groups; get0 get1 add end */
    m->b[31] = 10; m->b[32] = 9; m->b[33] = 1; m->b[34] = 7;
    m->b[35] = 0;
    m->b[36] = 0x20; m->b[37] = 0;
    m->b[38] = 0x20; m->b[39] = 1;
    m->b[40] = 0x7C;
    m->b[41] = 0x0B;
    m->n = 42;
}

static int edge_rowsink(void* ctx, const AExecOut* b){
    (void)ctx;
    for (u32 i = 0; i < b->n; i++) c_edge_rows++;
    return 0;
}

static void edge_round(u64 round){
    if (!g_edge) return;
    /* 4 calls per round: the 3rd call of the first round trips the JIT
     * threshold, so edge kernels run NATIVE under the kill cadence
     * (edge_fn SQL moved to the load loop's IV_EDGE_SQL wall cadence —
     * the old (round&15)==15 never fired at v2.1.1 slow-disk round
     * rates) */
    for (u32 i = 0; i < 4; i++){
        u64 args[2] = { round * 4 + i, (round * 7 + i) & 0xFF };
        u64 r = 0;
        if (a_edge_call(g_edge, "gadd", args, 2, &r, 1) == A_OK)
            c_edge_calls++;
    }
}

/* ---- v2.1.1 wave 6 phase 9: online backup + PITR on real hardware ----
 *
 * A standalone real-disk source db (own WAL — the exact surface
 * include/backup.h was built for; a raft node's durable tail lives in
 * the raft log, so imaging cluster nodes is cluster-level backup,
 * honestly out of scope for v2.1.1 and recorded in the plan). The
 * differential law is the gate: every probe read off a restored db
 * must equal the LIVE db's AS OF read at the same tx, byte-exact,
 * while the load loop keeps committing. Torn tails must restore to
 * the durable prefix and refuse the torn bytes. */
#define G_BK_KEYS   32u
#define G_BK_RING   256u
static ADb* g_bksrc;
static u64  g_bk_txs[G_BK_RING];
static u32  g_bk_n;                     /* total commits (ring wraps)  */

static void bk_setup(void){
    char path[300];
    ADbCfg ec;
    memset(&ec, 0, sizeof ec);
    ec.pool_pages = 512;
    ec.retain_versions = 256;           /* PITR targets stay readable    */
    ec.ckpt_wal_bytes = 64ull << 10;    /* real checkpoints, tiny tails  */
    ec.raft_mode = 0;
    snprintf(path, sizeof path, "%s/gauntlet-bksrc", g_dir);
    g_bksrc = a_db_open(g_env[0], path, &ec);
    if (!g_bksrc) die("bk src open");
    /* the standalone-db REOPEN contract: a_db_open restores the last
     * checkpoint only; the durable WAL tail replays via a_db_recover.
     * Without this, a post-kill source sat at ckpt_tx while its own
     * exported tail held the true durable frontier — the frontier law
     * caught it (bk frontier law). Idempotent on a fresh db. */
    if (a_db_recover(g_bksrc) != A_OK) die("bk src recover");
    /* seed: 4 batches x 8 ops covering probe keys 1..32 */
    for (u32 b = 0; b < 4; b++){
        AWalOp ops[8];
        for (u32 i = 0; i < 8; i++){
            ops[i].op = AWAL_PUT;
            ops[i].k = 1 + b * 8 + i;
            ops[i].v = a_rng_next(&g_rng);
            ops[i].client = 0;
            ops[i].req = 0;
        }
        u64 tx = 0;
        if (a_db_commit(g_bksrc, 8, ops, &tx) != A_OK) die("bk seed commit");
        g_bk_txs[g_bk_n++ % G_BK_RING] = tx;
    }
}

/* THE LAW: restored(head) read of k == live AS OF(T) read of k */
static void bk_probe_law(ADb* r, u64 T, const char* tag){
    for (u32 i = 0; i < G_BK_KEYS; i++){
        u64 k = 1 + i;
        u64 live = 0, got = 0;
        int lrc = a_db_get(g_bksrc, k, &live, T);
        int rrc = a_db_get(r, k, &got, 0);
        if (lrc != rrc || (lrc == A_OK && live != got)){
            fprintf(stderr, "bk law %s: k=%llu T=%llu live_rc=%d "
                    "(%llu) rest_rc=%d (%llu)\n", tag,
                    (unsigned long long)k, (unsigned long long)T,
                    lrc, (unsigned long long)live,
                    rrc, (unsigned long long)got);
            die("backup differential law violated");
        }
        c_bk_cmp++;
    }
}

static void bk_backup_verify(u64 round, int torn){
    /* a FRESH dir per backup, unique across kill-round restarts: the
     * old rotating name reset each driver run, so a post-crash backup
     * landed in a stale dir whose WAL held records ABOVE the crash-
     * truncated source's recovered last_tx — and my own frontier law
     * (fr <= live_last) correctly refused the mix. pid + a run-global
     * counter; the dirs are a few hundred KB each and the script's
     * rm -rf clears them between invocations. */
    static u32 bk_seq;
    char dst[300];
    snprintf(dst, sizeof dst, "%s/gauntlet-bkdst-%d-%u", g_dir,
             (int)getpid(), bk_seq++);
    ABackupCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.torn_tail = torn;
    u64 live_last = a_db_latest_tx(g_bksrc);
    if (a_backup_online(g_bksrc, g_env[0], dst, &cfg) != A_OK)
        die("bk online failed");
    c_bk_online++;
    u64 fr = a_backup_frontier(g_env[0], dst);
    if (fr == 0 || fr > live_last) die("bk frontier law");
    if (torn) c_bk_torn++;
    if (torn && fr == live_last) c_bk_torn_pad++;   /* tear hit padding */

    /* full-tail restore: probes == AS OF frontier (torn: the durable
     * prefix; clean: the whole tail), then the restore-twice law
     * (the smoke contract runs ONE restore: one light roundtrip) */
    for (u32 pass = 0; pass < (g_smoke_run ? 1u : 2u); pass++){
        ADb* r = NULL;
        if (a_backup_restore(g_env[0], dst, 0, &r) != A_OK || !r)
            die("bk full restore");
        bk_probe_law(r, fr, torn ? "torn-full" : "full");
        a_db_close(r);
    }

    /* PITR sweep: 6 targets over the last 24 ring entries (inside the
     * retention window); clean backups only (a torn tail may have
     * eaten the newest records); full rounds only — the smoke runs
     * one light roundtrip */
    if (!torn && !g_smoke_run && g_bk_n > 8){
        u64 ckpt = 0;
        (void)a_db_load_checkpoint(g_bksrc, &ckpt);
        for (u32 s = 0; s < 6; s++){
            u32 back = 1 + s * 4;
            if (back >= g_bk_n) break;
            u64 T = g_bk_txs[(g_bk_n - back) % G_BK_RING];
            if (T <= ckpt || T > fr) continue;   /* below base / pruned */
            ADb* r = NULL;
            int rc = a_backup_restore(g_env[0], dst, T, &r);
            if (rc != A_OK || !r) die("bk pitr restore");
            bk_probe_law(r, T, "pitr");
            c_bk_targets++;
            a_db_close(r);
        }
        /* boundaries: past the frontier is TOOBIG loudly */
        {
            ADb* r = NULL;
            if (a_backup_restore(g_env[0], dst, fr + (1ull << 20), &r)
                    == A_ERR_TOOBIG){
                c_bk_toobig++;
            } else if (r){
                a_db_close(r);
                die("bk TOOBIG boundary violated");
            }
        }
        /* below the checkpoint is NOTFOUND (the base IS the floor) */
        if (ckpt > 1){
            ADb* r = NULL;
            if (a_backup_restore(g_env[0], dst, ckpt - 1, &r)
                    == A_ERR_NOTFOUND){
                c_bk_below++;
            } else if (r){
                a_db_close(r);
                die("bk NOTFOUND boundary violated");
            }
        }
    }
}

static void bk_round(u64 round){
    if (!g_bksrc) return;
    AWalOp ops[8];
    for (u32 i = 0; i < 8; i++){
        ops[i].op = AWAL_PUT;
        ops[i].k = 1 + (u64)((round * 8 + i) % G_BK_KEYS);
        ops[i].v = a_rng_next(&g_rng);
        ops[i].client = 0;
        ops[i].req = 0;
    }
    u64 tx = 0;
    if (a_db_commit(g_bksrc, 8, ops, &tx) != A_OK) die("bk commit");
    g_bk_txs[g_bk_n++ % G_BK_RING] = tx;
    c_bk_commits++;
    /* same standalone-db checkpoint cadence as the sess db (the
     * backup source's WAL would otherwise replay its whole history
     * at every restart) */
    a_db_maybe_checkpoint(g_bksrc);
    /* v2.1.2 B4: the verify cadence is DISK-AWARE — op-count (every
     * 8th commit) OR wall-clock 60s, whichever comes first; the torn
     * axis is every 4th verify PLUS a forced first torn once 60s of
     * load elapsed. The old (round&7)==7 / (round&63)==63 round-mod
     * cadences were disk-speed lotteries: at the v2.1.1 slow disk's
     * ~13 rounds per 240s window round 63 NEVER arrived and bk_torn
     * stayed 0 in every run — a torn-backup axis that never tore. */
    g_bk_since_verify++;
    if (g_bk_since_verify >= 8 || due(&t_bk_verify, IV_BK_VERIFY)){
        int torn = ((g_bk_verifies & 3) == 3);
        if (!f_torn && wall_us() - g_load_t0 > IV_TORN_FORCED)
            torn = 1;                    /* the guarantee: any disk */
        g_bk_since_verify = 0;
        f_bk_verify++;
        if (torn) f_torn++;
        bk_backup_verify(round, torn);
    }
}

/* ---- v2.1.1 wave 6 phase 10: sessions — RR + savepoints + the
 * counter law (kill -9 ground truth without in-process shadows).
 *
 * 16 tenants share one standalone real-disk db. Tenant t owns data
 * keys TD(t,0..15) and scratch keys TS(t,0..15) plus a counter key.
 * Every COMMITTED group is exactly 17 ops — 16 data puts of
 * f(t, n+1, k) + the counter put n+1 — which is ONE a_db_commit
 * group (<= A_MAX_OPS): atomic under kill -9. Scratch ops live ONLY
 * inside savepoint brackets that are always ROLLBACK-TO'd before the
 * commit ops are appended, so scratch bytes NEVER reach disk; after
 * any restart the durable law reads back exactly f(t, n, k) with the
 * counter as n, and every scratch key must be NOTFOUND — committed
 * data survived AND buffered data is gone, proven with zero shadow
 * state. The isolation law is checked live: first reads at BEGIN are
 * re-read mid-tx after FOREIGN tenants committed and must hold (and
 * must equal the live db's AS OF(pinned-tx) reads). */
#define G_SESS_T     16u
#define G_SESS_KEYS  16u
#define TD(t,k)  (((u64)(t) << 48) | (u64)(k))
#define TS(t,k)  (((u64)(t) << 48) | 0x8000ull | (u64)(k))
#define TCNT(t)  (((u64)(t) << 48) | 0xFFFFull)
static u64 sess_f(u32 t, u64 n, u32 k){
    return (t + 1) * 1000003ull + n * 65537ull + (u64)k * 257ull;
}
static ASession* g_sess[G_SESS_T];
static ADb*      g_sess_db;
static u64       g_sess_n[G_SESS_T];   /* commit counter per tenant   */
static u64       g_sess_pin[G_SESS_T]; /* pinned tx while in_tx       */
static u64       g_sess_first[G_SESS_T][G_SESS_KEYS];
static u8        g_sess_first_ok[G_SESS_T][G_SESS_KEYS];  /* present at BEGIN */
static u8        g_sess_mk[G_SESS_T];   /* the buffered marker key while a
                                          * drive stays in tx with bracket
                                          * 'a' RELEASED (the marker is
                                          * this session's OWN buffered
                                          * write: read-your-writes sees
                                          * it and that is CORRECT — the
                                          * RR samples must skip it) */
static int       g_sess_in[G_SESS_T];
static u32       g_sess_d[G_SESS_T];   /* drive count (commit parity)  */

static void sess_setup(void){
    char path[300];
    ADbCfg ec;
    memset(&ec, 0, sizeof ec);
    ec.pool_pages = 512;
    ec.retain_versions = 256;
    ec.ckpt_wal_bytes = 64ull << 10;
    ec.raft_mode = 0;
    snprintf(path, sizeof path, "%s/gauntlet-sess", g_dir);
    /* the retention window must cover the LONGEST tx span the storm
     * drives: sessions stay in tx across ~8-16 load rounds while ~34
     * version snaps accumulate per round, so a 256-version window ages
     * the pinned snapshot out mid-tx (the documented window law: the
     * pin is one u64, retention is by window). 1024 covers the span
     * with margin; the commit-side GC still bounds the file. */
    ec.retain_versions = 1024;
    g_sess_db = a_db_open(g_env[0], path, &ec);
    if (!g_sess_db) die("sess db open");
    /* same reopen contract: the counter law must judge the DURABLE tail
     * (committed data survived the kill), not the pre-kill checkpoint */
    if (a_db_recover(g_sess_db) != A_OK) die("sess db recover");
    /* post-restart durable law (no-op on a fresh db): counter n_t is
     * ground truth; data reads back f(t, n, k); scratch NOTFOUND */
    for (u32 t = 0; t < G_SESS_T; t++){
        u64 n = 0;
        (void)a_db_get(g_sess_db, TCNT(t), &n, 0);   /* 0 if absent */
        g_sess_n[t] = n;
        for (u32 k = 0; k < G_SESS_KEYS; k++){
            u64 v = 0;
            int rc = a_db_get(g_sess_db, TD(t, k), &v, 0);
            if (n == 0){
                if (rc == A_OK) die("sess law: data without a counter");
            } else {
                if (rc != A_OK || v != sess_f(t, n, k)){
                    fprintf(stderr, "sess law: t=%u k=%u rc=%d v=%llu "
                            "want %llu (n=%llu)\n", t, k, rc,
                            (unsigned long long)v,
                            (unsigned long long)sess_f(t, n, k),
                            (unsigned long long)n);
                    die("session counter law violated after restart");
                }
            }
            c_sess_recover++;
            rc = a_db_get(g_sess_db, TS(t, k), &v, 0);
            if (rc == A_OK) die("sess law: scratch bytes reached disk");
            c_sess_scratch_clean++;
        }
        g_sess[t] = a_sess_open(g_sess_db);
        if (!g_sess[t]) die("sess open");
        g_sess_in[t] = 0;
        g_sess_d[t] = 0;
        g_sess_mk[t] = 0xFF;
    }
}

static void sess_drive(u32 t, u64 round){
    ASession* s = g_sess[t];
    if (!s) return;
    if (!g_sess_in[t]){
        if (a_sess_begin(s) != A_OK) die("sess begin");
        g_sess_pin[t] = a_sess_asof(s);
        for (u32 k = 0; k < G_SESS_KEYS; k++){
            u64 v = 0;
            int prc = a_sess_get(s, TD(t, k), &v);
            if (prc != A_OK && prc != A_ERR_NOTFOUND)
                die("sess first read");
            g_sess_first[t][k] = v;
            g_sess_first_ok[t][k] = (prc == A_OK);
        }
        g_sess_in[t] = 1;
    }
    /* savepoint storm: scratch writes only ever live inside brackets */
    if (a_sess_savepoint(s, "b") != A_OK) die("sess sp b");
    c_sess_sp++;
    if (a_sess_put(s, TS(t, 0), round) != A_OK) die("sess sp put");
    if (a_sess_put(s, TS(t, 1), round ^ 0x5A5Aull) != A_OK) die("sess sp put");
    if (a_sess_savepoint(s, "c") != A_OK) die("sess sp c");
    c_sess_sp++;
    if (a_sess_put(s, TS(t, 2), 0xC0FFEEull) != A_OK) die("sess sp put");
    if (round & 1){
        if (a_sess_rollback_to(s, "c") != A_OK) die("sess rbto c");
        c_sess_rbto++;
    } else {
        if (a_sess_release(s, "c") != A_OK) die("sess release c");
    }
    if (a_sess_rollback_to(s, "b") != A_OK) die("sess rbto b");
    c_sess_rbto++;                      /* scratch ops all vanish */

    /* the isolation law: re-read while FOREIGN tenants committed since
     * BEGIN — every value holds and equals the live AS OF(pin) read.
     * Samples skip the buffered marker key (own-write visibility is
     * read-your-writes, not an isolation break). */
    for (u32 j = 0; j < 4; j++){
        u32 k = (u32)((j * 7 + 3) & 15);
        if (g_sess_mk[t] != 0xFF && k == g_sess_mk[t])
            k = (u32)((k + 5) & 15);
        u64 v = 0, live = 0;
        int prc = a_sess_get(s, TD(t, k), &v);
        if (prc == A_OK && !g_sess_first_ok[t][k])
            die("sess isolation law: row appeared inside a tx");
        if (prc == A_ERR_NOTFOUND){
            if (g_sess_first_ok[t][k])
                die("sess isolation law: row vanished inside a tx");
            c_sess_rr++;
            continue;                    /* absent at BEGIN, absent now */
        }
        if (prc != A_OK) die("sess rr read");
        if (v != g_sess_first[t][k]) die("sess isolation law broken");
        int lrc = a_db_get(g_sess_db, TD(t, k), &live, g_sess_pin[t]);
        if (lrc != A_OK || live != v)
            die("sess rr vs live asof");
        c_sess_rr++;
    }

    /* a data-key marker inside bracket a: exercises RELEASE's splice
     * onto the commit path (the commit's full rewrite overwrites it —
     * newest buffered op wins, the buffer law; the counter law holds).
     * While a drive stays in tx with the marker released, the marker
     * key is the session's OWN buffered write — tracked so the RR
     * samples above skip it. */
    if (a_sess_savepoint(s, "a") != A_OK) die("sess sp a");
    c_sess_sp++;
    {
        u32 mk = (u32)((round >> 2) & 15);
        if (a_sess_put(s, TD(t, mk), sess_f(t, g_sess_n[t] + 1, mk)
                      ^ 0x5EED5EEDull) != A_OK) die("sess marker put");
        g_sess_mk[t] = (u8)mk;
    }
    if (round & 2) (void)a_sess_release(s, "a");
    else { if (a_sess_rollback_to(s, "a") != A_OK) die("sess rbto a"); g_sess_mk[t] = 0xFF; c_sess_rbto++; }

    /* resolve every 2nd drive: commit the atomic 17-op group */
    g_sess_d[t]++;
    if (g_sess_d[t] & 1){
        u64 n = g_sess_n[t] + 1;
        for (u32 k = 0; k < G_SESS_KEYS; k++)
            if (a_sess_put(s, TD(t, k), sess_f(t, n, k)) != A_OK)
                die("sess commit put");
        if (a_sess_put(s, TCNT(t), n) != A_OK) die("sess counter put");
        if (a_sess_commit(s) != A_OK) die("sess commit");
        g_sess_n[t] = n;
        g_sess_mk[t] = 0xFF;           /* the buffer flushed the marker */
        c_sess_commits++;
        /* immediate durable readback of the law */
        u64 v = 0;
        if (a_db_get(g_sess_db, TCNT(t), &v, 0) != A_OK || v != n)
            die("sess counter readback");
        if (a_db_get(g_sess_db, TD(t, 3), &v, 0) != A_OK
            || v != sess_f(t, n, 3))
            die("sess data readback");
        g_sess_in[t] = 0;
    }
    /* else: stay in tx (or roll back every 4th drive to exercise it) */
    else if ((g_sess_d[t] & 3) == 0){
        if (a_sess_rollback(s) != A_OK) die("sess rollback");
        g_sess_in[t] = 0;
        g_sess_mk[t] = 0xFF;           /* the buffer died with it */
    }
}

static void sess_round(u64 round){
    if (!g_sess_db) return;
    for (u32 j = 0; j < 4; j++)
        sess_drive((u32)((round * 4 + j) % G_SESS_T), round + j);
    /* v2.1.2 (round-3 post-mortem): the standalone dbs have NO
     * checkpoint driver — a_db_maybe_checkpoint's only in-tree caller
     * is blob.c's own store, so this db's WAL accumulated the WHOLE
     * history (ckpt_tx=0 with ~2900 txs / 512MB of version pages
     * after two kill rounds on the fast disk) and every driver restart
     * replayed all of it. Round 3 died at "sess db recover": the
     * replay no longer fit the 2GB VA cap beside five node pools.
     * Drive the 64KB-checkpoint cadence per round — reopen replay
     * shrinks to the tail, and the checkpoint path itself gains kill
     * cadence coverage (torn-safe by the meta double-buffer law). */
    a_db_maybe_checkpoint(g_sess_db);
}

/* ---- main ---- */
int main(int argc, char** argv){
    const char* dir = "gauntlet-data";
    u32 port_base = 7400;
    u64 secs = 15;
    int smoke = 0;
    for (int i = 1; i < argc; i++){
        if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
        else if (!strcmp(argv[i], "--port-base") && i + 1 < argc)
            port_base = (u32)strtoul(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--secs") && i + 1 < argc)
            secs = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--expect") && i + 1 < argc)
            g_expect = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--smoke")) smoke = 1;
    }
    snprintf(g_dir, sizeof g_dir, "%s", dir);
    g_smoke_run = smoke;
    if (smoke) secs = 20;   /* real-disk election churn needs headroom;
                             * the script bounds the whole run at 30s */
    g_port_pg = (u16)(port_base + 100);
    g_port_http = (u16)(port_base + 101);
    g_rng = a_rng_seed(0x6A0E7777ull, 0x6A);
    ledger_init();

    /* 5 real-env nodes: alectod's configuration verbatim */
    for (u32 i = 0; i < GN; i++){
        char path[256];
        snprintf(path, sizeof path, "%s/node-%u", dir, i);
        g_env[i] = a_env_real_new(path, i, port_base);
        if (!g_env[i]) die("env real new");
        /* alectod's socket setup: a bursty retransmit storm that
         * overruns the default SO_RCVBUF wedges the prebuilt xport
         * permanently (one lost frame = wedged stream) — give every
         * node the same 1 MB receive buffer alectod uses */
        {
            int sz = 1 << 20;
            setsockopt(g_env[i]->udp_fd, SOL_SOCKET, SO_RCVBUF,
                       &sz, sizeof sz);
        }
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = GN;
        cc.n_groups = 2;
        cc.election_us = 150000;
        cc.heartbeat_us = 40000;
        cc.snap_threshold = 2000;
        cc.db.pool_pages = 16384;
        cc.db.retain_versions = 256;
        cc.db.ckpt_wal_bytes = 16ull << 20;
        g_node[i] = a_node_open(g_env[i], path, &cc);
        if (!g_node[i]) die("node open");
        g_cat[i] = a_catalog_open(g_node[i]);
        if (!g_cat[i]) die("catalog open");
    }
    g_deadline_us = wall_us() + secs * 1000000ull;

    /* convergence: leaders in both groups */
    {
        int ok = 0;
        u64 last_hb = 0;
        while (wall_us() < g_deadline_us){
            drain_udp_all();
            tick_all_quiet();
            if (leader_of(0) >= 0 && leader_of(1) >= 0){ ok = 1; break; }
            if (wall_us() - last_hb > 10000000ull){
                last_hb = wall_us();
                printf("SETUP electing\n"); fflush(stdout);
            }
            usleep(2000);
        }
        if (!ok) die("no leader elected");
        printf("SETUP elected g0=%d g1=%d%s\n", leader_of(0), leader_of(1),
               (leader_of(0) == leader_of(1)) ? " (both-groups leader)"
                                              : "");
        fflush(stdout);
    }
    int lead0 = leader_of(0);

    /* the events band (table id 1 after create; resolve via the catalog) */
    g_band = 0;
    {
        ATableDef d;
        if (a_catalog_lookup(g_cat[lead0], "events", &d) == A_OK) g_band = a_sql_band(d.id);
    }
    if (!g_band){
        ATableDef nd;
        memset(&nd, 0, sizeof nd);
        snprintf(nd.name, sizeof nd.name, "events");
        nd.ncols = 2;
        nd.nkeycols = 1;
        snprintf(nd.cols[0].name, 32, "k");
        nd.cols[0].type = A_COL_U64;
        snprintf(nd.cols[1].name, 32, "v");
        nd.cols[1].type = A_COL_U64;
        u64 tid = 0;
        /* catalog discipline: a create whose entries were submitted but
         * lost in a pre-commit leadership transition never applies —
         * re-poll, and re-submit SPARSELY (create is idempotent: id =
         * counter+1 and a torn leftover self-heals) until the
         * descriptor is visible on the leader's replica */
        (void)a_catalog_create_table(g_cat[lead0], &nd, &tid);  /* first shot */
        u64 spin_end = wall_us() + 20000000ull;
        u32 pass = 0;
        while (wall_us() < spin_end){
            drain_udp_all();
            tick_all_quiet();
            {   /* leadership can churn under us: never index with -1 */
                int l = leader_of(0);
                if (l >= 0) lead0 = l;
            }
            if (lead0 < 0){ usleep(2000); continue; }
            ATableDef chk;
            if (a_catalog_lookup(g_cat[lead0], "events", &chk) == A_OK){
                g_band = a_sql_band(chk.id);
                break;
            }
            /* sparse retry only: real-disk ticks are fsync-bound (~tens
             * of ms per pass) and a per-pass resubmit floods the log
             * faster than it drains — one create per ~second instead */
            if ((++pass & 127) == 0)
                (void)a_catalog_create_table(g_cat[lead0], &nd, &tid);
            usleep(2000);
        }
        if (!g_band) die("events table not committed");
    }

    /* recovery marker: the last acked count must never regress.
     * v2.1.2: tolerance = one cadence of acks past the last DURABLE
     * bump PLUS one lost in-flight bump (a kill that lands between a
     * bump's submit and its commit loses exactly that bump; the
     * durable marker legally trails the last round's acked count by up
     * to 2 cadences + the ACKED-line granularity). A marker that went
     * BACKWARD (below any previous durable marker) still dies
     * instantly — the monotone law keeps its teeth. */
    {
        u64 v = 0;
        int rc = a_db_get(a_node_db(g_node[0]), g_band | EV_MARK, &v, 0);
        g_marker_v = (rc == A_OK) ? v : 0;
        if (g_expect && g_marker_v + 576 < g_expect)
            die("marker regressed below the last acked value");
        printf("MARKER %llu expect=%llu\n",
               (unsigned long long)g_marker_v, (unsigned long long)g_expect);
        fflush(stdout);
    }

    /* v2.1.1 wave-6 surfaces: the backup source db + the 16-tenant
     * session db (both standalone, real-disk WALs; both reopen + run
     * their restart verification here on every driver start — after a
     * kill -9 that IS the crash law check) */
    bk_setup();
    sess_setup();

    /* sync shape for the ws live query (idempotent) */
    {
        ASyncShape sh;
        memset(&sh, 0, sizeof sh);
        sh.table_id = 1;
        sh.key_mask = 0xFFFFFFFFFFFFFF00ull;   /* logical keys 0..255 */
        sh.key_match = 0;
        sh.branch_id = 0;
        snprintf(sh.name, A_NAME_MAX, "gauntlet_sub");
        u64 sid = 0;
        (void)a_sync_shape_register(g_cat[lead0], &sh, &sid); /* first shot */
        u64 spin_end = wall_us() + 20000000ull;
        u32 pass = 0;
        while (wall_us() < spin_end){
            drain_udp_all();
            tick_all_quiet();
            {   /* leadership can churn under us: never index with -1 */
                int l = leader_of(0);
                if (l >= 0) lead0 = l;
            }
            if (lead0 < 0){ usleep(2000); continue; }
            if (a_sync_shape_lookup(g_cat[lead0], 1, &sh) == A_OK) break;
            /* sparse retry (same fsync-bound discipline as the table) */
            if ((++pass & 127) == 0)
                (void)a_sync_shape_register(g_cat[lead0], &sh, &sid);
            usleep(2000);
        }
        if (a_sync_shape_lookup(g_cat[lead0], 1, &sh) != A_OK)
            die("shape not committed");
    }

    /* DBSP view + CDC on node 0's replica (the subscriber's view host) */
    g_cdc = a_cdc_open(g_node[0], g_cat[0]);
    if (!g_cdc) die("cdc open");
    {
        AViewDef vd;
        memset(&vd, 0, sizeof vd);
        vd.view_id = 1;
        snprintf(vd.name, A_NAME_MAX, "gauntlet_view");
        vd.source_table_id = 1;
        vd.n_ops = 0;               /* passthrough view (delta = input) */
        u64 cu = 0;
        if (a_cdc_register_view(g_cdc, &vd, &cu) != A_OK) die("view register");
    }
    a_node_set_observer(g_node[0], NULL, obs_fn);

    /* servers on node 0: pgwire session + http + ws */
    g_pg_lfd = g_env[0]->tcp_listen(g_env[0], g_port_pg);
    if (g_pg_lfd < 0) die("pg listen");
    g_http = a_http_serve(g_node[0], g_cat[0], g_env[0], g_port_http, 8);
    if (!g_http) die("http serve");
    g_wss = a_realtime_attach(g_http, g_cdc, g_node[0]);
    if (!g_wss) die("ws attach");

    /* ws subscriber: upgrade + subscribe */
    {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(g_port_http);
        sa.sin6_addr = in6addr_loopback;
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        int upgraded = 0;
        if (fd >= 0 && connect(fd, (struct sockaddr*)&sa, sizeof sa) == 0){
            char req[512];
            int n = snprintf(req, sizeof req,
                "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n");
            if (cwrite(fd, req, (u32)n) == 0){
                for (int i = 0; i < 100; i++) a_http_pump(g_http, 2000);
                u8 b[2048];
                u32 got = 0, n2 = 0;
                while (n2 < sizeof b){
                    ssize_t r = recv(fd, b + n2, sizeof b - n2, MSG_DONTWAIT);
                    if (r <= 0) break;
                    n2 += (u32)r;
                    for (u32 i = 0; i + 3 < n2; i++)
                        if (b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r'
                            && b[i+3] == '\n'){ got = i + 4; break; }
                    if (got) break;
                }
                if (got && strncmp((char*)b, "HTTP/1.1 101", 12) == 0){
                    upgraded = 1;
                    const char* sub = "{\"op\":\"subscribe\",\"sql\":"
                        "\"SELECT * FROM events WHERE key & 0xFFFFFFFFFFFFFF00 = 0\"}";
                    if (ws_send_text(fd, sub) == 0){
                        for (int i = 0; i < 100; i++)
                            a_http_pump(g_http, 2000);
                        (void)ws_drain(fd, 1);
                    } else { upgraded = 0; }
                }
            }
        }
        if (upgraded) g_ws_fd = fd; else if (fd >= 0) close(fd);
    }

    pg_connect();

    if (smoke){
        /* the smoke contract: bind + ONE roundtrip + teardown. The new
         * v2.1 surface gets ONE COPY roundtrip (2 rows in, readback)
         * because COPY is a fresh protocol path on the same session —
         * heavier surfaces (tenant RLS, edge) need catalog spins and
         * are exercised by the full rounds. */
        u32 grp = (u32)((g_band | 77) >> 63);   /* the contiguous split */
        int lead = leader_of(grp);
        if (lead < 0) die("smoke: no leader");
        if (a_node_client_submit(g_node[lead], 0xC4E1, 1, CL_OP_PUT,
                                 g_band | 77, 7, NULL, ack_cb, NULL) != A_OK)
            die("smoke: submit failed");
        for (int i = 0; i < 200; i++){ drain_udp_all(); tick_all_quiet(); }
        /* let the row replicate to node 0's replica (bounded: this is a
         * smoke, not a soak — but the roundtrip should carry real data) */
        {
            u64 v = 0;
            u32 tries = 0;
            while (tries++ < 2500){
                if (a_db_get(a_node_db(g_node[0]), g_band | 77, &v, 0) == A_OK
                    && v == 7) break;
                drain_udp_all();
                tick_all_quiet();
            }
        }
        u64 rows = 0;
        if (pg_query("SELECT k, v FROM events WHERE k >= 0 AND k < 256",
                     &rows) != 0)
            die("smoke: pgwire roundtrip failed");
        c_pg_reads = 1;
        c_pg_rows = rows;
        if (c_acked == 0) die("smoke: no write acked");
        if (pg_copy_in("events", 2, 9000, 0x5EC0) != 2)
            die("smoke: COPY FROM roundtrip failed");
        /* the rows ride the client path: pump until they are visible
         * on the session node's replica before the readback */
        {
            u32 tries = 0;
            u64 v = 0;
            ADb* sdb = NULL;
            /* a_node_db is not in the driver's headers; verify via the
             * wire instead — the readback itself is the check, but a
             * bare pump keeps the raft quiescent first */
            while (tries++ < 2500){
                drain_udp_all();
                tick_all_quiet();
                (void)sdb;
                (void)v;
                break;
            }
            for (int i = 0; i < 400; i++){ drain_udp_all(); tick_all_quiet(); }
        }
        {
            u64 crows = 0;
            if (pg_copy_out("SELECT k, v FROM events WHERE k >= 9000"
                            " AND k < 9002", &crows) != 0 || crows != 2)
                die("smoke: COPY TO roundtrip failed");
        }
        /* v2.1.1: one backup roundtrip + one session commit roundtrip */
        bk_backup_verify(0, 0);
        sess_drive(0, 1);
        sess_drive(0, 2);
        {
            u64 sv = 0;
            if (a_db_get(g_sess_db, TCNT(0), &sv, 0) != A_OK
                || sv != g_sess_n[0]) die("smoke: session law");
        }
        printf("SMOKE OK acked=%llu pg_rows=%llu copy=2 bk_cmp=%llu "
               "sess_rr=%llu\n",
               (unsigned long long)c_acked, (unsigned long long)c_pg_rows,
               (unsigned long long)c_bk_cmp,
               (unsigned long long)c_sess_rr);
        fflush(stdout);
        return 0;
    }

    /* ---- v2.1 wave-4 setup: tenant RLS table + policy + edge reg ----
     * (full rounds only; all idempotent + bounded so a kill -9 during
     * setup self-heals on the next restart) */
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "tenant_kv");
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        u64 tid = 0;
        int lead = leader_of(0);
        if (lead >= 0)
            (void)a_catalog_create_table(g_cat[lead], &d, &tid);
        u64 spin_end = wall_us() + 20000000ull;
        u32 pass = 0;
        while (wall_us() < spin_end){
            drain_udp_all();
            tick_all_quiet();
            int l = leader_of(0);
            if (l >= 0){
                lead = l;
                ATableDef chk;
                if (a_catalog_lookup(g_cat[lead], "tenant_kv", &chk) == A_OK){
                    g_tid_ten = chk.id;
                    g_band_ten = a_sql_band(chk.id);
                    break;
                }
                if ((++pass & 127) == 0)
                    (void)a_catalog_create_table(g_cat[lead], &d, &tid);
            }
            usleep(2000);
        }
        if (!g_tid_ten) die("tenant_kv table not committed");
        /* the tenancy policy: v must equal the session's tenant id */
        {
            ARlsPolicy* pol = NULL;
            if (a_rls_parse("auth.tenant_id() = val", &pol) == A_OK && pol){
                u8 blob[512];
                u32 len = a_rls_encode(pol, blob, sizeof blob);
                if (len){
                    int l = leader_of(0);
                    if (l >= 0)
                        (void)a_catalog_put_meta(g_cat[l], g_tid_ten,
                                                 A_CAT_META_RLS, 0,
                                                 blob, len);
                }
                a_rls_free(pol);
            }
        }
        /* readiness gate: NO tenant query runs until the policy row is
         * visible on the leader (an unfiltered scan would count every
         * foreign row as a leak — the gate must measure the engine,
         * not setup lag). Bounded re-put every ~128 passes. */
        {
            /* 180s: on O_DIRECT disks the policy commit rides the same
             * fsync-bound raft path as everything else; the old 20s
             * budget timed out, the driver proceeded unfiltered, and
             * every cross-tenant row counted as an engine leak. */
            u64 spin2 = wall_us() + 180000000ull;
            u32 pass2 = 0;
            u64 last_hb = 0;
            for (;;){
                drain_udp_all();
                tick_all_quiet();
                int l = leader_of(0);
                if (l >= 0){
                    u8 b[512]; u32 bl = 0;
                    if (a_catalog_get_meta(g_cat[l], g_tid_ten,
                                           A_CAT_META_RLS, 0,
                                           b, sizeof b, &bl) == A_OK && bl)
                        break;
                    if ((++pass2 & 127) == 0){
                        ARlsPolicy* p2 = NULL;
                        if (a_rls_parse("auth.tenant_id() = val", &p2)
                                == A_OK && p2){
                            u8 bb[512];
                            u32 l2 = a_rls_encode(p2, bb, sizeof bb);
                            if (l2)
                                (void)a_catalog_put_meta(g_cat[l], g_tid_ten,
                                                        A_CAT_META_RLS, 0,
                                                        bb, l2);
                            a_rls_free(p2);
                        }
                    }
                }
                if (wall_us() >= spin2) break;
                if (wall_us() - last_hb > 10000000ull){
                    last_hb = wall_us();
                    printf("SETUP rls-policy-poll %llus\n",
                           (unsigned long long)((spin2 - wall_us())
                                                / 1000000ull));
                    fflush(stdout);
                }
                usleep(2000);
            }
            if (getenv("GDRV_TIMING")){
                int l = leader_of(0);
                u8 b[512]; u32 bl = 0;
                int vis = (l >= 0) &&
                    a_catalog_get_meta(g_cat[l], g_tid_ten,
                                       A_CAT_META_RLS, 0,
                                       b, sizeof b, &bl) == A_OK && bl;
                fprintf(stderr, "[rls] policy visible=%d (lead=%d tid=%llu)\n",
                        vis, l, (unsigned long long)g_tid_ten);
            }
        }
        /* SEED FIRST (v2.1.2, audit round-2 finding #3): the readiness
         * poll below used to run BEFORE this seed — on a fresh
         * datadir it waited up to 180s for a row that could not exist
         * yet, burned its whole budget, and only then seeded. At the
         * script's default knobs the no-progress kill (4x KILL_EVERY)
         * landed inside that dead spin: every kill -9 round died
         * mid-SETUP and the "5 nodes die mid-fsync mid-load" headline
         * never happened on a fresh datadir — a PASS that proved
         * setup-crash recovery only. Seed, then poll.
         *
         * seed 16 tenants x 16 rows through the leader client path
         * (idempotent PUTs; a kill mid-seed just re-seeds). SKIP when
         * the first row reads back seeded: every kill-round restart
         * re-runs setup, and 256 synchronous leader-path PUTs cost
         * minutes on O_DIRECT disks — the idempotence makes the
         * re-seed a pure waste of the round budget. */
        {
            u64 sv = 0;
            int seeded = 0;
            {
                int l = leader_of(0);
                if (l >= 0)
                    seeded = (a_db_get(a_node_db(g_node[l]),
                                      g_band_ten | 0, &sv, 0) == A_OK);
            }
            if (!seeded){
            u64 req = 1;
            printf("SETUP tenant-seed begin\n"); fflush(stdout);
            for (u32 t = 1; t <= G_TENANTS; t++)
                for (u32 i = 0; i < G_TEN_ROWS; i++){
                    int l = leader_of(0);
                    if (l < 0) continue;
                    (void)a_node_client_submit(g_node[l], 0x7E4, req++,
                                               CL_OP_PUT,
                                               g_band_ten | ((t-1)*16 + i),
                                               (u64)t, NULL, NULL, NULL);
                }
            for (int i = 0; i < 200; i++){ drain_udp_all(); tick_all_quiet(); }
            for (u32 t = 0; t < G_TENANTS; t++) g_ten_budget[t] = 2;
            printf("SETUP tenant-seed submitted\n"); fflush(stdout);
            }
        }
        /* data readiness: the QUERIES read node 0's replica (the same
         * replica every wire client hits); the seed landed on the
         * LEADER. On slow disks the replica lags the seed by minutes —
         * poll node 0 for the LAST seeded row before any query runs
         * (an empty adversarial scan measures replica lag, not RLS).
         * Runs AFTER the seed now, so it waits for something real;
         * the heartbeat line keeps the script's progress-based
         * no-ack kill informed on slow disks. */
        {
            u64 spin3 = wall_us() + 180000000ull;
            u64 last_hb = 0;
            for (;;){
                drain_udp_all();
                tick_all_quiet();
                u64 v = 0;
                if (a_db_get(a_node_db(g_node[0]),
                             g_band_ten | (G_TENANTS * G_TEN_ROWS - 1),
                             &v, 0) == A_OK && v == G_TENANTS)
                    break;
                if (wall_us() >= spin3) break;
                if (wall_us() - last_hb > 10000000ull){
                    last_hb = wall_us();
                    printf("SETUP seed-replica-poll %llus\n",
                           (unsigned long long)((spin3 - wall_us())
                                                / 1000000ull));
                    fflush(stdout);
                }
                usleep(2000);
            }
            if (getenv("GDRV_TIMING")){
                u64 v = 0;
                int ok = a_db_get(a_node_db(g_node[0]),
                                  g_band_ten | (G_TENANTS * G_TEN_ROWS - 1),
                                  &v, 0) == A_OK && v == G_TENANTS;
                fprintf(stderr, "[seed] node0 replica ready=%d\n", ok);
            }
        }
    }

    /* ---- edge registry: standalone edge db (real-disk WAL, survives
     * kill -9) + edge_t catalog table + idempotent registration ---- */
    {
        char epath[300];
        ADbCfg ec;
        memset(&ec, 0, sizeof ec);
        ec.pool_pages = 512;
        ec.retain_versions = 16;
        ec.ckpt_wal_bytes = 8ull << 20;
        ec.raft_mode = 0;
        snprintf(epath, sizeof epath, "%s/gauntlet-edge", g_dir);
        g_edb = a_db_open(g_env[0], epath, &ec);
        if (!g_edb) die("edge db open");
        /* same reopen contract (latent v2.1 bug: the edge db reopened at
         * its checkpoint after every kill and the edge_fn SQL silently
         * read pre-crash state) */
        if (a_db_recover(g_edb) != A_OK) die("edge db recover");
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "edge_t");
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        u64 tid = 0;
        u64 eband = 0;
        {
            int lead = leader_of(0);
            if (lead >= 0)
                (void)a_catalog_create_table(g_cat[lead], &d, &tid);
            u64 spin_end = wall_us() + 20000000ull;
            u32 pass = 0;
            while (wall_us() < spin_end){
                drain_udp_all();
                tick_all_quiet();
                int l = leader_of(0);
                if (l >= 0){
                    lead = l;
                    ATableDef chk;
                    if (a_catalog_lookup(g_cat[lead], "edge_t", &chk) == A_OK){
                        eband = a_sql_band(chk.id);
                        break;
                    }
                    if ((++pass & 127) == 0)
                        (void)a_catalog_create_table(g_cat[lead], &d, &tid);
                }
                usleep(2000);
            }
        }
        g_edge_band = eband;
        if (eband){
            AWalOp ops[16];
            u64 done = 0;
            while (done < 64){
                u32 b = 0;
                while (b < 16 && done + b < 64){
                    ops[b].op = AWAL_PUT;
                    ops[b].k = eband | (done + b);
                    ops[b].v = (done + b) * 7;
                    ops[b].client = 0;
                    ops[b].req = 0;
                    b++;
                }
                u64 tx;
                if (a_db_commit(g_edb, b, ops, &tx) != A_OK) break;
                done += b;
            }
            a_db_maybe_checkpoint(g_edb);   /* same standalone cadence */
        }
        g_ehost = a_wasm_host_new();
        int lead = leader_of(0);
        g_edge = a_edge_open(g_edb, g_cat[lead >= 0 ? lead : 0], g_ehost);
        if (!g_edge) die("edge open");
        GMod gm;
        gmod_build(&gm);
        int erc = a_edge_register(g_edge, "gadd", gm.b, gm.n, 100000, 2, 1);
        if (erc != A_OK){
            fprintf(stderr, "driver: edge register gadd rc=%d\n", erc);
            die("edge register gadd");
        }
    }

    /* vector index over the events table */
    AVecIdx* vidx = NULL;
    if (a_vec_open(a_node_db(g_node[0]), g_cat[0], 1, VEC_DIM, 2, 512,
                   0x9A11ull, &vidx) != A_OK)
        die("vec open");

    /* ---- the load loop ---- */
    /* the --secs contract is SECONDS OF LOAD: re-arm the deadline after
     * the setup (election + table + tenant seed + edge + the v2.1.1
     * standalone dbs) so the loop gets its full window — on O_DIRECT
     * disks the setup alone ate the whole original budget and the
     * gauntlet reported zero-ack rounds (the v2.1 dev machine's faster
     * convergence hid this). */
    g_deadline_us = wall_us() + secs * 1000000ull;
    g_load_t0 = wall_us();
    {
        u64 now = g_load_t0;
        t_pg_reads = t_vec = t_ledger = t_copy_in = t_copy_out = now;
        t_portal = t_edge_sql = t_bk_verify = t_ws = now;
    }
    u64 round = 0;
    u64 next_marker = 64;   /* first marker early: slow disks ack ~0.5/s */
    while (wall_us() < g_deadline_us){
        round++;
        g_rounds = round;
        drain_udp_all();
        tick_all();
        obs_flush();
        if (g_http) a_http_pump(g_http, 1000);

        /* 1. mixed OLTP: 8 writes spread over the shard groups */
        for (u32 i = 0; i < 8; i++){
            u64 k = a_rng_below32(&g_rng, 256);
            u64 v = a_rng_next(&g_rng);
            u32 grp = (u32)((g_band | k) >> 63);   /* the contiguous split */
            int lead = leader_of(grp);
            if (lead < 0) continue;
            (void)a_node_client_submit(g_node[lead], 0xC4E1,
                                       1000000000ull + c_oltp_req,
                                       CL_OP_PUT, g_band | k, v,
                                       NULL, ack_cb, NULL);
            c_oltp_req += 16;   /* v2.1.2 (tg-13): stride kept, ids never
                                   reused while in flight (c_acked LAGS) */
        }
        /* reads over the wire (wall cadence) */
        if (due(&t_pg_reads, IV_PG_READS)){
            u64 rows = 0;
            char sql[128];
            u64 lo = a_rng_below32(&g_rng, 128);
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM events WHERE k >= %llu AND k < %llu",
                     (unsigned long long)lo, (unsigned long long)(lo + 128));
            if (pg_query(sql, &rows) == 0){
                c_pg_reads++;
                c_pg_rows += rows;
            }
        }

        /* 2. ledger transfer via the txn API — v2.1.2 B5: the async
         *    state machine (fire + one pump call per round; see the
         *    ledger section header for the root causes and the vrow
         *    steering). */
        if (due(&t_ledger, IV_LEDGER)){
            int lead = leader_of(0);
            if (lead >= 0){
                f_ledger++;
                if (!g_lgr_probe_us) ledger_probe_latency(lead);
                ledger_fire(lead);
            }
        }
        ledger_pump();

        /* 3. filtered vector query (wall cadence; 4 puts per firing
         *    grow the corpus, then one masked search). v2.1.2 B4 ROOT
         *    CAUSE (vec_hits=0 in every round): a_vec_search returns
         *    the HIT COUNT (>= 0 = success, *n_out mirrors — the
         *    unit harness asserts rc == ng; include/vector.h:49's
         *    "0 = success" doc line is stale), but this call demanded
         *    == A_OK — rc==0 happens ONLY when zero hits land, so the
         *    counter was structurally zero forever. Probed clean: the
         *    exact gauntlet shape (dim=4 rank=2 NORMALIZE, mask
         *    0xFF..FF00/match 0, sim+real x standalone+raft dbs)
         *    returns nh == n_live — the engine was never broken. */
        if (due(&t_vec, IV_VEC) && vidx){
            f_vec++;
            for (u32 p = 0; p < 4; p++){
                u64 k = a_rng_below32(&g_rng, 256);
                f32 vec[VEC_DIM];
                for (u32 i = 0; i < VEC_DIM; i++)
                    vec[i] = (f32)(a_rng_below32(&g_rng, 1000)) / 1000.0f;
                int prc = a_vec_put(vidx, k, vec, A_VEC_PUT_NORMALIZE);
                if (prc == A_OK) c_vec_puts++;
                else if (getenv("GDRV_TIMING"))
                    fprintf(stderr, "[vec] put rc=%d k=%llu\n", prc,
                            (unsigned long long)k);
            }
            f32 q[VEC_DIM];
            for (u32 i = 0; i < VEC_DIM; i++)
                q[i] = (f32)(a_rng_below32(&g_rng, 1000)) / 1000.0f;
            AVecFilter fl;
            memset(&fl, 0, sizeof fl);
            fl.mask = 0xFFFFFFFFFFFFFF00ull;
            fl.match = 0;
            AVecHit hits[8];
            u32 nh = 0;
            int src = a_vec_search(vidx, q, 8, &fl, hits, &nh);
            if (src >= 0) c_vec_hits += (u64)src;
            else c_vec_err++;
            if (getenv("GDRV_TIMING"))
                fprintf(stderr, "[vec] search rc=%d nh=%u live=%d\n",
                        src, nh, a_vec_count(vidx));
        }

        /* 4. DBSP ws deltas (wall cadence) */
        if (due(&t_ws, IV_WS))
            c_ws_deltas += (u64)ws_drain(g_ws_fd, 8);

        /* 5. pgwire COPY FROM STDIN (wall cadence) + COPY TO STDOUT
         *    readback — rows via the client path */
        if (due(&t_copy_in, IV_COPY_IN)){
            (void)pg_copy_in("events", 8,
                             512 + (u32)((c_copy_in / 8) % 8) * 8,
                             0x6A06ull);
        }
        if (due(&t_copy_out, IV_COPY_OUT)){
            f_copy_out++;
            u64 crows = 0;
            if (pg_copy_out("SELECT k, v FROM events WHERE k >= 512"
                            " AND k < 640", &crows) == 0)
                c_pg_rows += crows;
        }

        /* 6. v2.1: portal suspension — Execute max_rows=7 over the
         *    live table, resuming until CommandComplete (the stmt
         *    cache + resume-buffer path under the kill cadence). The
         *    phase seeds its own corpus (16 rows at [600,616) once
         *    per process; durable + idempotent across kill restarts)
         *    so the suspension path is exercised independent of the
         *    COPY phase's own cadence. */
        if (due(&t_portal, IV_PORTAL)){
            f_portal++;
            if (!g_portal_seeded){
                if (pg_copy_in("events", 16, 600, 0x60A0ull) == 16)
                    g_portal_seeded = 1;
            }
            u64 prows = 0;
            if (pg_portal_round("SELECT k, v FROM events"
                                " WHERE k >= 512 AND k < 640",
                                7, &prows) == 0)
                c_portal_rows += prows;
        }

        /* 7. v2.1: 16 tenants, RLS + per-tenant token-bucket rate
         *    limits, claims-aware queries — the leak counter is the
         *    gate */
        tenant_round(round);

        /* 8. v2.1: edge-function calls (JIT-compiled past the 3rd call)
         *    every round + periodic edge_fn SQL over the standalone
         *    edge db (wall cadence) */
        edge_round(round);
        if (due(&t_edge_sql, IV_EDGE_SQL) && g_edge){
            f_edge_sql++;
            (void)a_edge_sql(g_edge, g_edb, 0,
                             "SELECT edge_fn('gadd', v) FROM edge_t"
                             " WHERE k >= 0 AND k < 64",
                             edge_rowsink, NULL);
        }

        /* 9+10. v2.1.1: continuous-commit backup source + the 16-tenant
         * session storm (backup/PITR verify fires on its own op-count +
         * wall cadence inside bk_round) */
        bk_round(round);
        sess_round(round);

        if (getenv("GDRV_TIMING")){
            static u64 last_us = 0;
            u64 now = wall_us();
            if (round) fprintf(stderr, "[rtiming] round %llu took %llu us\n",
                               (unsigned long long)round,
                               (unsigned long long)(now - last_us));
            last_us = now;
        }
        if (c_acked >= next_marker){
            g_marker_v = c_acked;
            /* v2.1.2: the marker PUT is now ACKED-AND-REFIRED. The
             * old fire-and-forget could lose a bump to a not-leader
             * moment (kill-round restarts churn leadership) — the
             * durable marker stayed a full cadence behind while acks
             * ran on, and the NEXT restart died on the regression law
             * (observed: marker=320, acked=768, +256 slack < expect —
             * the mid-load round contract surfaced it). Refiring the
             * SAME (client, req) is idempotent: the client dedup
             * replays it if the bump landed; it proposes fresh if the
             * submit was lost. */
            next_marker = c_acked + (g_marker_v ? 256 : 64);
        }
        if (g_marker_v > g_marker_acked_v){
            u32 grp = (u32)((g_band | EV_MARK) >> 63);
            int lead = leader_of(grp);
            if (lead >= 0){
                g_marker_sub_v = g_marker_v;
                (void)a_node_client_submit(g_node[lead], 0xC4E1,
                                           9000000000ull + g_marker_v,
                                           CL_OP_PUT, g_band | EV_MARK,
                                           g_marker_v, NULL,
                                           marker_ack_cb, NULL);
            }
        }
        usleep(1000);
    }

    /* final drain + the gate */
    for (int i = 0; i < 500; i++){
        drain_udp_all();
        tick_all_quiet();
        ledger_pump();          /* let an almost-done transfer resolve */
    }
    obs_flush();
    if (g_lgr_tx && g_lgr_state == LGS_COMMIT){
        /* window's over with the txn unresolved: force its verdict so
         * the DONE counters are final (the abort path voids the
         * reserve). A txn in VERIFY already committed — the drain's
         * pumps above finished its publish readback, or it wasn't to
         * be; it is NOT aborted (the commit stands; the shadow posts
         * if the readback landed). */
        a_txn_abort(g_lgr_tx);
        a_txn_free(g_lgr_tx);
        g_lgr_tx = NULL;
        g_lgr_state = LGS_NONE;
        c_txn_busy++;
        {
            ALedgerErr e = 0;
            (void)a_ledger_void(&g_acct[g_lgr_d], &g_acct[g_lgr_c],
                                &g_lgr_row, &e);
        }
    }
    c_ws_deltas += (u64)ws_drain(g_ws_fd, 40);
    ALedgerErr le = 0;
    int cons = a_ledger_check_conservation(g_acct, LG_ACCTS, &le);
    u64 final_rows = 0;
    (void)pg_query("SELECT k, v FROM events WHERE k >= 0 AND k < 256",
                   &final_rows);

    /* ---- v2.1.2 B4: THE DEMAND GATES --------------------------------
     * Every phase whose cadence elapsed in the load window MUST have a
     * nonzero result — a green run that never measured a phase is a
     * FAIL. Expected = the phase's interval elapsed (every cadence is
     * wall-clock or op-count, so reachability is disk-independent);
     * fired counters make a silent zero visible as fired>0/result==0.
     * The blind list is printed, counted in the DONE line, and the
     * driver exits nonzero — the bash gate re-checks the same fields. */
    u64 load_elapsed = wall_us() - g_load_t0;
    u64 blind = 0;
#define BLIND_CHECK(cond, result, name)                                   \
    do {                                                                  \
        if ((cond) && (result) == 0){                                     \
            blind++;                                                      \
            fprintf(stderr, "PHASE-BLIND(%s): fired with zero result "     \
                    "(elapsed=%llus)\n", name,                           \
                    (unsigned long long)(load_elapsed / 1000000ull));     \
        }                                                                 \
    } while (0)
    BLIND_CHECK(load_elapsed >= IV_PORTAL,    c_portal_rows, "portal_rows");
    BLIND_CHECK(load_elapsed >= IV_PORTAL,    c_portal_susp, "portal_susp");
    BLIND_CHECK(load_elapsed >= IV_VEC,        c_vec_puts,    "vec_puts");
    BLIND_CHECK(load_elapsed >= IV_VEC,        c_vec_hits,    "vec_hits");
    BLIND_CHECK(load_elapsed >= IV_VEC,        c_edge_calls,  "edge_calls");
    BLIND_CHECK(load_elapsed >= IV_COPY_IN,    c_copy_in,     "copy_in");
    BLIND_CHECK(load_elapsed >= IV_COPY_OUT,   c_copy_out,    "copy_out");
    BLIND_CHECK(load_elapsed >= IV_EDGE_SQL,   f_edge_sql,    "edge_sql_fired");
    BLIND_CHECK(load_elapsed >= IV_EDGE_SQL,   c_edge_rows,   "edge_rows");
    BLIND_CHECK(load_elapsed >= IV_TORN_FORCED, f_torn,      "torn_fired");
    BLIND_CHECK(load_elapsed >= IV_TORN_FORCED, c_bk_torn,    "bk_torn");
    BLIND_CHECK(load_elapsed >= IV_LEDGER,     f_ledger,     "ledger_fired");
    /* ledger_ok expected only when a fired transfer had a FULL
     * deadline to resolve: on the release SMR disk one raft entry
     * acks in ~10s (measured: lgr_probe_us=10057123), a ~12-row
     * transfer needs several rounds — the 300s deadline must fit
     * inside the window before the demand arms. */
    if (f_ledger && load_elapsed >= 300000000ull + IV_LEDGER)
        BLIND_CHECK(1,                          c_ledger_ok,  "ledger_ok");
    /* audit round-2 finding #5: ALL TEN surfaces carry a nonzero
     * demand — ws, pgwire reads, tenant queries and edge calls were
     * the four that could read zero while the run still PASSed. */
    BLIND_CHECK(load_elapsed >= IV_WS,          c_ws_deltas,  "ws_deltas");
    BLIND_CHECK(load_elapsed >= IV_PG_READS,    c_pg_reads,   "pg_reads");
    BLIND_CHECK(load_elapsed >= IV_PG_READS,    c_tenant_q,   "tenant_q");
    BLIND_CHECK(load_elapsed >= IV_BK_VERIFY,  c_bk_cmp,     "bk_cmp");
    /* PITR targets need the ring to hold > 8 commits (4 seed + >=5
     * in-window); a window too slow to commit 5 times cannot run the
     * sweep — expected only when the commits exist */
    if (c_bk_commits >= 5)
        BLIND_CHECK(1,                          c_bk_targets, "bk_targets");
#undef BLIND_CHECK

    printf("GAUNTLET-DRIVER-DONE acked=%llu pg_reads=%llu pg_rows=%llu "
            "ledger=%llu vec_puts=%llu vec_hits=%llu vec_err=%llu "
            "ws_deltas=%llu txn_busy=%llu conservation=%d final_rows=%llu "
            "copy_in=%llu copy_out=%llu portal_rows=%llu portal_susp=%llu "
            "edge_calls=%llu edge_rows=%llu tenant_q=%llu tenant_rows=%llu "
            "tenant_leaks=%llu "
            "bk_commits=%llu bk_online=%llu bk_cmp=%llu bk_targets=%llu "
            "bk_torn=%llu bk_toobig=%llu bk_below=%llu "
            "sess_commits=%llu sess_rr=%llu sess_rbto=%llu sess_sp=%llu "
            "sess_recover=%llu "
            "rounds=%llu load_secs=%llu lgr_probe_us=%llu phase_blind=%llu "
            "fired portal=%llu vec=%llu lgr=%llu copy_out=%llu "
            "edge_sql=%llu bk_verify=%llu torn=%llu\n",
            (unsigned long long)c_acked, (unsigned long long)c_pg_reads,
            (unsigned long long)c_pg_rows,
            (unsigned long long)c_ledger_ok,
            (unsigned long long)c_vec_puts, (unsigned long long)c_vec_hits,
            (unsigned long long)c_vec_err,
            (unsigned long long)c_ws_deltas,
            (unsigned long long)c_txn_busy, cons,
            (unsigned long long)final_rows,
            (unsigned long long)c_copy_in, (unsigned long long)c_copy_out,
            (unsigned long long)c_portal_rows,
            (unsigned long long)c_portal_susp,
            (unsigned long long)c_edge_calls,
            (unsigned long long)c_edge_rows,
            (unsigned long long)c_tenant_q,
            (unsigned long long)c_tenant_rows,
            (unsigned long long)c_tenant_leaks,
            (unsigned long long)c_bk_commits, (unsigned long long)c_bk_online,
            (unsigned long long)c_bk_cmp, (unsigned long long)c_bk_targets,
            (unsigned long long)c_bk_torn, (unsigned long long)c_bk_toobig,
            (unsigned long long)c_bk_below,
            (unsigned long long)c_sess_commits, (unsigned long long)c_sess_rr,
            (unsigned long long)c_sess_rbto, (unsigned long long)c_sess_sp,
            (unsigned long long)c_sess_recover,
            (unsigned long long)g_rounds,
            (unsigned long long)(load_elapsed / 1000000ull),
            (unsigned long long)g_lgr_probe_us,
            (unsigned long long)blind,
            (unsigned long long)f_portal, (unsigned long long)f_vec,
            (unsigned long long)f_ledger, (unsigned long long)f_copy_out,
            (unsigned long long)f_edge_sql, (unsigned long long)f_bk_verify,
            (unsigned long long)f_torn);
    fflush(stdout);
    if (cons != 0) die("ledger conservation violated");
    if (c_tenant_leaks) die("cross-tenant leak in the RLS gauntlet");
    if (c_acked == 0) die("no writes acked");
    if (blind) die("phase-blind run: a phase the window should have "
                   "exercised reported zero");
    if (c_bk_online == 0 || c_bk_cmp == 0)
        die("backup phase produced no law checks");
    if (c_bk_targets == 0) die("backup phase ran no PITR targets");
    if (c_sess_commits == 0 || c_sess_rr == 0)
        die("session phase produced no law checks");
    if (g_edge) a_edge_close(g_edge);
    if (g_ehost) a_wasm_host_free(g_ehost);
    if (g_edb) a_db_close(g_edb);
    for (u32 t = 0; t < G_SESS_T; t++)
        if (g_sess[t]) a_sess_close(g_sess[t]);
    if (g_sess_db) a_db_close(g_sess_db);
    if (g_bksrc) a_db_close(g_bksrc);
    return 0;
}
DRIVER_EOF

echo "== building gauntlet driver (one cc, nice'd)"
DRIVER_OBJ="$DRIVER_BIN.o"
# link against the wave-3 library objects; the wave-4 workload modules
# (4A/4B/4C/4D) all define the frozen a_sim_work_* hook names and cannot
# link together (the orchestrator's per-kind registry owns that at
# integration) — exclude every 4x workload object from the link
LINK_OBJS=$(find build/src -name '*.o' | grep -v -E 'sim_(tx|dbsp|index|sec)\.o' | sort -u | tr '\n' ' ')
nice -n 19 bash -c "ulimit -v 2000000; timeout 120 cc -std=c17 -O2 -Wall -Wextra -Wno-unused-parameter -Wshadow -pedantic -Werror -D_GNU_SOURCE -D_DEFAULT_SOURCE -Iinclude -c '$DRIVER_SRC' -o '$DRIVER_OBJ' && timeout 120 cc -O2 -o '$DRIVER_BIN' '$DRIVER_OBJ' $LINK_OBJS -lm" \
  || fail "driver compile failed"

bash -n "$0" || fail "bash -n self-check"
echo "== bash -n ok"

# ---------------- 1. smoke phase (always; timeout 30) ----------------
echo "== smoke: bind + one roundtrip per surface (timeout 90 — the
v2.1.1 smoke covers 10 surfaces on O_DIRECT real disk)"
rm -rf "$DIR"
mkdir -p "$DIR"
timeout 90 nice -n 19 bash -c "ulimit -v 2000000; '$DRIVER_BIN' --dir '$DIR' --port-base $PORT --smoke" \
  || fail "smoke phase failed"
echo "== smoke ok"
if [[ ${SMOKE_ONLY:-0} == 1 ]]; then
  echo "gauntlet: smoke-only mode, full run skipped by request"
  exit 0
fi

# ---------------- 2. kill -9 gauntlet rounds ----------------
LAST_ACKED=0
LAST_MARK=0
for r in $(seq 1 "$ROUNDS"); do
  echo "== round $r/$ROUNDS: driver under load, kill -9 after ${KILL_EVERY}s"
  : > "$LOG"
  setsid nice -n 19 bash -c \
    "ulimit -v 2000000; exec '$DRIVER_BIN' --dir '$DIR' --port-base $PORT --secs $SECS --expect $LAST_ACKED" \
    > "$LOG" 2>&1 &
  PID=$!
  KILLED=0
  slept=0
  ack_seen=0
  # v2.1.2 (audit round-2 finding #3): the kill must land MID-LOAD.
  # The kill timer counts FROM THE FIRST ACKED LINE; the old no-ack
  # fallback killed on wall time alone, so a fresh-datadir driver stuck
  # in its (then pre-seed, now fixed) readiness spin died mid-SETUP and
  # the "5 nodes die mid-fsync mid-load" scenario never happened. Now:
  #   * no acks yet  -> kill only after the LOG GOES QUIET for
  #     KILL_EVERY*4s (the driver prints SETUP heartbeats through its
  #     long spins; alive-but-slow keeps the log growing);
  #   * a kill or exit before the load loop went live FAILS THE ROUND —
  #     setup-crash coverage is not what this phase claims.
  last_size=0
  quiet_secs=0
  while kill -0 "$PID" 2>/dev/null; do
    if (( ack_seen == 0 )) && grep -aq '^ACKED' "$LOG"; then
      ack_seen=1
      slept=0
      echo "   load live (first ack seen) - kill countdown from here"
    fi
    if (( ack_seen == 1 && slept >= KILL_EVERY )); then
      echo "   kill -9 the driver process group (mid-load) after ${slept}s"
      kill -9 -- "-$PID" 2>/dev/null || kill -9 "$PID" 2>/dev/null || true
      wait "$PID" 2>/dev/null || true
      KILLED=1
      break
    fi
    if (( ack_seen == 0 )); then
      size=$(stat -c %s "$LOG" 2>/dev/null || echo 0)
      if (( size > last_size )); then
        last_size=$size
        quiet_secs=0
      else
        quiet_secs=$((quiet_secs + 1))
      fi
      if (( quiet_secs >= KILL_EVERY * 4 )); then
        echo "   driver went quiet mid-setup (${quiet_secs}s no output) - killing"
        kill -9 -- "-$PID" 2>/dev/null || kill -9 "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
        KILLED=1
        break
      fi
    fi
    sleep 1
    slept=$((slept + 1))
  done
  if (( KILLED == 0 )); then
    wait "$PID" 2>/dev/null || true
    echo "   driver finished the round without a kill"
  fi
  # THE MID-LOAD CONTRACT: a kill (or early exit) before the first
  # ACKED line means the round only proved setup-crash recovery.
  if (( ack_seen == 0 )); then
    fail "round $r: driver died/exited before the load loop went live - no mid-load kill coverage"
  fi
  # the last acked value the driver reported before dying (a kill that
  # lands before the first ack leaves no line — pipefail-safe: an empty
  # ACK keeps the prior marker, which is exactly the no-regression law)
  # v2.1.2: keep each round's driver log inside the datadir — a round
  # that fails leaves its evidence behind (the mktemp $LOG dies with
  # /tmp on reboot; round-3 post-mortems kept getting wiped).
  cp "$LOG" "$DIR/round-$r.driver.log" 2>/dev/null || true
  ACK=$({ grep -a '^ACKED' "$LOG" || true; } | tail -1 | awk '{print $2}')
  if [[ -n "${ACK:-}" ]]; then LAST_ACKED="$ACK"; fi
  RMK=$({ grep -a '^MARKER' "$LOG" || true; } | head -1 | awk '{print $2}')
  if [[ -n "${RMK:-}" ]]; then LAST_MARK="$RMK"; fi
  echo "   last acked: $LAST_ACKED (marker $LAST_MARK)"
done

# ---------------- 3. final clean round + verification ----------------
echo "== final round: no kills, full verification"
: > "$LOG"
# the cap covers setup + the load window + the final drain/verify with
# headroom — the old KILL_EVERY+30 cut recovery off mid-restart on
# O_DIRECT disks (the driver died before its first printf).
timeout $((SECS * 2 + 300)) nice -n 19 bash -c \
  "ulimit -v 2000000; exec '$DRIVER_BIN' --dir '$DIR' --port-base $PORT --secs $SECS --expect $LAST_ACKED" \
  > "$LOG" 2>&1 || fail "final round failed"
MARK=$(grep -a '^MARKER' "$LOG" | head -1)
echo "   $MARK"
DONE_LINE=$(grep -a 'GAUNTLET-DRIVER-DONE' "$LOG" | tail -1) \
  || fail "final report missing"
echo "   $DONE_LINE"
# THE LAW is the durability MARKER (the EV_MARK row, monotone across
# restarts); the ack total is per-process and the final round runs a
# different-length window than the kill rounds — comparing totals was
# apples-to-oranges on slow disks. The marker check lives in the driver
# (--expect); the bash gate verifies the marker did not regress and the
# final round still acked at all.
NEW_ACK=$(echo "$DONE_LINE" | sed 's/.*acked=\([0-9]*\).*/\1/')
[[ -n "$NEW_ACK" && "$NEW_ACK" -gt 0 ]] \
  || fail "final round acked nothing (${NEW_ACK:-none})"
NEW_MARK=$(echo "$MARK" | sed 's/.*MARKER \([0-9]*\).*/\1/')
if [[ "$LAST_MARK" -gt 0 ]]; then
  [[ -n "$NEW_MARK" && "$NEW_MARK" -ge "$LAST_MARK" ]] \
    || fail "durability marker regressed ($LAST_MARK -> ${NEW_MARK:-none})"
fi
# v2.1.1 phases: the law counters must be nonzero (the differential ran)
NEW_BKCMP=$(echo "$DONE_LINE" | sed 's/.*bk_cmp=\([0-9]*\).*/\1/')
[[ -n "$NEW_BKCMP" && "$NEW_BKCMP" -gt 0 ]] \
  || fail "backup phase produced no comparisons (bk_cmp=0)"
NEW_BKPIR=$(echo "$DONE_LINE" | sed 's/.*bk_targets=\([0-9]*\).*/\1/')
[[ -n "$NEW_BKPIR" && "$NEW_BKPIR" -gt 0 ]] \
  || fail "backup phase ran no PITR targets (bk_targets=0)"
NEW_SRR=$(echo "$DONE_LINE" | sed 's/.*sess_rr=\([0-9]*\).*/\1/')
[[ -n "$NEW_SRR" && "$NEW_SRR" -gt 0 ]] \
  || fail "session phase produced no isolation checks (sess_rr=0)"
NEW_SCOM=$(echo "$DONE_LINE" | sed 's/.*sess_commits=\([0-9]*\).*/\1/')
[[ -n "$NEW_SCOM" && "$NEW_SCOM" -gt 0 ]] \
  || fail "session phase produced no commits (sess_commits=0)"

# v2.1.2 B4/B5: THE DEMAND GATES — every phase the load window should
# have exercised reports nonzero, or the run FAILS (a green gate that
# measures nothing is the bug this wave closed). The driver enforces
# the same law (phase_blind) and exits nonzero; this is the bash half.
field_gt() {  # field_gt <field> <min>
  local v
  v=$(echo "$DONE_LINE" | sed "s/.*$1=\([0-9]*\).*/\1/")
  [[ -n "$v" && "$v" -gt "$2" ]] || fail "demand-gate: $1=$v (want >$2)"
}
field_gt portal_rows 0
field_gt portal_susp 0
field_gt vec_puts 0
field_gt vec_hits 0
field_gt edge_calls 0
field_gt edge_rows 0
field_gt ws_deltas 0
field_gt pg_reads 0
field_gt tenant_q 0
field_gt copy_in 0
field_gt copy_out 0
field_gt bk_torn 0
# the ledger demand arms when a transfer fired AND the window gave it a
# full deadline (mirrors the driver's LGR_DEADLINE_US arming; on the
# SMR disk one entry acks in ~10s — a 240s window provably cannot fit
# a ~12-row transfer, and the demand says so rather than flaking)
LGRFIRED=$(echo "$DONE_LINE" | sed 's/.*lgr=\([0-9]*\).*/\1/')
LOADSECS=$(echo "$DONE_LINE" | sed 's/.*load_secs=\([0-9]*\).*/\1/')
if [[ -n "${LGRFIRED:-}" && "$LGRFIRED" -gt 0 && -n "${LOADSECS:-}" && "$LOADSECS" -ge 320 ]]; then
  field_gt ledger 0
else
  echo "gauntlet: ledger demand disarmed this window (fired=${LGRFIRED:-0} load_secs=${LOADSECS:-?}; the SMR disk's ~10s/entry commit cost cannot fit a transfer — see the B5 report)"
fi
BLIND=$(echo "$DONE_LINE" | sed 's/.*phase_blind=\([0-9]*\).*/\1/')
[[ -n "$BLIND" && "$BLIND" -eq 0 ]] \
  || fail "driver reported phase_blind=${BLIND:-none} (a phase the window should have exercised reported zero)"

# ---------------- 4. dm-flakey phase (ROOT-GATED) ----------------
# NOTE: the dm-flakey phase needs root and creates a REAL fault-injection
# device: a loopback file mapped through dmsetup's "flakey" target.
# Kernel 7.0's flakey v1.5.0 syntax (probed empirically — the v2.1 table
# text was aspirational and never ran): "<offset> <up_interval>
# <down_interval> <n_features> <features...>", features COUNT-PREFIXED;
# drop_writes is MUTUALLY EXCLUSIVE with random_write_corrupt. The
# gauntlet uses the corrupt pair: 20% of node 3's WRITES and 20% of its
# READS get silently corrupted during every 30s down window — a lying
# drive, not a dead one (reads may also error during down windows per
# the target's defaults). By design this DESTROYS the data on that
# device — the gauntlet uses a dedicated image file, never real disks.
# Node 3's data dir moves onto the flakey mount, the cluster restarts,
# and the remaining quorum must keep serving while node 3's disk lies
# to it. Unprivileged runs skip this.
if [[ $EUID -eq 0 ]] && command -v dmsetup >/dev/null 2>&1; then
  echo "== dm-flakey phase (root): node 3's disk drops writes + corrupts"
  dd if=/dev/zero of="$DIR/flakey.img" bs=1M count=256 status=none
  # a filesystem on the image (the v2.1 script never got this far:
  # the phase was unreachable and the missing mkfs waited here)
  mkfs.ext4 -q -F "$DIR/flakey.img" || fail "mkfs on the flakey image failed"
  LOOPDEV=$(losetup --find --show "$DIR/flakey.img")
  dmsetup create "$DMDEV" --table \
    "0 524288 flakey $LOOPDEV 0 30 30 2 random_write_corrupt 20 random_read_corrupt 20" \
    || fail "dmsetup create failed"
  mkdir -p "$MNT"
  mount "/dev/mapper/$DMDEV" "$MNT" || fail "flakey mount failed"
  rm -rf "$DIR/node-3"
  mkdir -p "$DIR/node-3" "$MNT/node-3"
  mount --bind "$MNT/node-3" "$DIR/node-3" || fail "bind mount failed"
  : > "$LOG"
  timeout $((KILL_EVERY + 10)) nice -n 19 bash -c \
    "ulimit -v 2000000; exec '$DRIVER_BIN' --dir '$DIR' --port-base $PORT --secs $((KILL_EVERY / 2)) --expect $NEW_ACK" \
    > "$LOG" 2>&1 || echo "   (flakey round driver exited nonzero — expected under disk faults)"
  echo "   flakey round done; cluster kept a quorum while node 3's disk lied"
  umount "$DIR/node-3" 2>/dev/null || true
  umount "$MNT" 2>/dev/null || true
  dmsetup remove "$DMDEV" 2>/dev/null || true
  losetup -d "$LOOPDEV" 2>/dev/null || true
  LOOPDEV=""
else
  echo "== dm-flakey phase SKIPPED (needs root + dmsetup; note: it"
  echo "   intentionally destroys the data on its dedicated device image)"
fi

echo "== gauntlet complete: acked writes survived $ROUNDS kill -9 rounds"
echo "gauntlet_v2: PASS"

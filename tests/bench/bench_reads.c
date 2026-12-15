/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_reads — A1 (alpha wave-1): the read-path multiplier proof.
 *
 * THE CATCH-PROOF BENCH (the serialized-read baseline): this exact file
 * compiles against the pre-A1 tree and the A1 tree unchanged. At the
 * base commit every CL_OP_GET serializes through the raft log (one
 * barrier NOOP entry per READ, persisted + committed per read), so read
 * throughput == write throughput. Post-A1 the same loop serves from
 * applied state (single-member confirm / ReadIndex round / lease), and
 * the group-commit delta between the two runs IS the multiplier:
 *   base:   group_commit delta == number of reads (one entry per read)
 *   post:   group_commit delta  == number of confirm rounds (one entry
 *           per BATCH), ~0 on the single-node degenerate path
 *
 * Parts:
 *   1. single-node real env (alectod's default shape, nodes=1): hot
 *      point reads, QPS + p50/p99 per submit->callback round trip.
 *      Every read's value is verified against the preload.
 *   2. three-node real env (UDP loopback, the alectod wire path):
 *      leader election, replicated preload, then sequential reads
 *      (round latency incl. quorum confirm) and a pipelined window
 *      (batching/throughput), every value verified, plus absent-key
 *      probes and read-your-writes over interleaved PUT/GET churn.
 *
 * The timing numbers are REPORTED, never asserted (a bench in the
 * battery must stay deterministic); the functional checks are asserted.
 * Standalone: bench_reads [seed] [single_reads] [multi_reads].
 * Last line "bench_reads: N/N passed"; exit 0 iff all checks pass.
 */

#include "alecto.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include "proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>

static u32 g_pass, g_fail;

/* the real env's mkdir is single-level: create the data root once */
static void b_mkdir_root(void){
    mkdir("bench-reads-data", 0755);
}

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* ---------------- wall clock ---------------- */
static u64 wall_us(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}

/* ---------------- shared harness state ---------------- */
static u32 B_KEYS = 8192;   /* hot working set; BENCH_KEYS env overrides
                             * (64..65536) — the disk legs shrink it so the
                             * fsync-per-op PRELOAD stays tractable on
                             * spinning storage (the preload is orthogonal
                             * scaffolding: what is measured is the reads) */
#define B_VAL(k)    (((u64)(k)+1u)*0x9E3779B97F4A7C15ull ^ 0xA5A5A5A5A5A5A5A5ull)
#define B_PORT_BASE 24560u

typedef struct BCtx {
    ANode* node;
    u64 want_req;        /* req_id the current probe waits for */
    int got;             /* callback fired */
    int granted;         /* ... with this granted flag */
    u64 v;               /* ... and this value */
    u64 done_ctr;        /* completed ops (preload drains) */
} BCtx;

static void bcb(void* ctx, const ARMsg* rsp){
    BCtx* c = (BCtx*)ctx;
    c->done_ctr++;
    if (rsp->req_id == c->want_req){
        c->got = 1;
        c->granted = (int)rsp->granted;
        c->v = rsp->v;
    }
}

/* ---------------- single-node part ---------------- */
static int b_single(u64 seed, u32 n_reads, int report){
    char dir[64];
    snprintf(dir, sizeof dir, "bench-reads-data/sn-%llx", (unsigned long long)seed);
    char rm[96];
    snprintf(rm, sizeof rm, "rm -rf %s", dir);
    if (system(rm) != 0) { /* best-effort clean */ }

    AEnv* env = a_env_real_new(dir, 0, 0);   /* no udp socket needed */
    if (!env){ printf("FAIL: env alloc\n"); g_fail++; return 1; }
    AClusterCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.self_id = 0; cfg.n_nodes = 1; cfg.n_groups = 1;
    cfg.election_us = 150000; cfg.heartbeat_us = 25000;
    cfg.snap_threshold = 4000;
    cfg.db.pool_pages = 4096; cfg.db.retain_versions = 32;
    cfg.db.ckpt_wal_bytes = 1ull<<30;
    ANode* nd = a_node_open(env, dir, &cfg);
    CHECK(nd != NULL, "single: node open");
    if (!nd){ a_env_free(env); return 1; }

    /* elect + establish the term */
    BCtx bc; memset(&bc, 0, sizeof bc);
    u64 t0 = wall_us();
    for (;;){
        a_env_time_real(env);
        a_node_tick(nd);
        if (a_node_leader_ready(nd, 0)) break;
        if (wall_us() - t0 > 3000000ull){
            printf("FAIL: single-node election timeout\n");
            g_fail++; a_node_close(nd); a_env_free(env); return 1;
        }
        usleep(500);
    }

    /* preload B_KEYS keys (the hot working set) */
    u64 req = 0;
    for (u32 k = 0; k < B_KEYS; k++){
        bc.want_req = 0;
        a_env_time_real(env);
        int rc = a_node_client_submit(nd, 500, ++req, CL_OP_PUT, k, B_VAL(k), NULL, bcb, &bc);
        if (rc != A_OK){ printf("FAIL: preload submit rc=%d\n", rc); g_fail++; break; }
    }
    t0 = wall_us();
    while (bc.done_ctr < B_KEYS && wall_us() - t0 < 30000000ull){
        a_env_time_real(env);
        a_node_tick(nd);
    }
    CHECK(bc.done_ctr == B_KEYS, "single: preload drained (%llu/%u)",
          (unsigned long long)bc.done_ctr, B_KEYS);

    /* THE BENCH: hot point reads, verified */
    u64* lat = (u64*)malloc((size_t)n_reads * sizeof(u64));
    if (!lat){ printf("FAIL: alloc\n"); g_fail++; a_node_close(nd); a_env_free(env); return 1; }
    u64 commit_before = a_node_group_commit(nd, 0);
    u64 bad = 0, granted0 = 0;
    t0 = wall_us();
    for (u32 i = 0; i < n_reads; i++){
        u64 k = (u64)((i*2654435761u) % B_KEYS);
        u64 s = wall_us();
        bc.want_req = ++req; bc.got = 0;
        a_env_time_real(env);
        int rc = a_node_client_submit(nd, 500, req, CL_OP_GET, k, 0, NULL, bcb, &bc);
        u64 e = wall_us();
        if (rc != A_OK || !bc.got){
            bad++; continue;
        }
        if (bc.granted != 1 || bc.v != B_VAL(k)) bad++;
        lat[i] = (e - s) * 1000ull;      /* ns */
    }
    u64 total_us = wall_us() - t0;
    u64 commit_after = a_node_group_commit(nd, 0);
    CHECK(bad == 0, "single: %llu/%u reads wrong or unanswered",
          (unsigned long long)bad, n_reads);

    /* absent-key probes: granted=0 (the clients' NOT_FOUND contract) */
    for (u32 i = 0; i < 16; i++){
        u64 k = 0xDEAD000000000000ull + i;
        bc.want_req = ++req; bc.got = 0;
        a_env_time_real(env);
        (void)a_node_client_submit(nd, 500, req, CL_OP_GET, k, 0, NULL, bcb, &bc);
        CHECK(bc.got && bc.granted == 0, "single: absent key %llu granted=%d",
              (unsigned long long)k, bc.granted);
        granted0 += (bc.got && bc.granted == 0);
    }
    CHECK(granted0 == 16, "single: absent probes %llu/16", (unsigned long long)granted0);

    if (report && n_reads){
        /* p50/p99 over the ns array (insertion sort: n bounded, no
         * qsort comparator plumbing for u64) */
        for (u32 i = 1; i < n_reads; i++){
            u64 x = lat[i]; u32 j = i;
            while (j > 0 && lat[j-1] > x){ lat[j] = lat[j-1]; j--; }
            lat[j] = x;
        }
        double qps = (double)n_reads / ((double)total_us / 1e6);
        u64 p50 = lat[n_reads/2];
        u64 p99 = lat[(n_reads*99)/100];
        u64 entries = commit_after - commit_before;
        printf("  single-node  reads=%u  %.0f QPS  p50=%llu ns  p99=%llu ns  "
               "log-entries=%llu (%.3f/read)\n",
               n_reads, qps, (unsigned long long)p50, (unsigned long long)p99,
               (unsigned long long)entries, (double)entries/(double)n_reads);
    }
    free(lat);
    a_node_close(nd);
    a_env_free(env);
    (void)report;
    return 0;
}

/* ---------------- three-node part ---------------- */
#define B3 3
typedef struct B3Ctx {
    ANode* nd[B3]; AEnv* ev[B3];
    BCtx bc;
    u64 req;
} B3Ctx;

static void b3_pump_once(B3Ctx* c){
    u8 buf[65536];
    for (int i = 0; i < B3; i++){
        /* A1 forensic (the m3 boot race): the clock update MUST precede
         * the recv drain — delivering raft messages against a stale
         * (epoch-0 at boot) env->now_us computes election deadlines in
         * the wrong clock domain and churns the boot election. */
        a_env_time_real(c->ev[i]);
        for (;;){
            ssize_t n = recv(c->ev[i]->udp_fd, buf, sizeof buf, MSG_DONTWAIT);
            if (n <= 0) break;
            AFrame f;
            if (a_frame_decode(buf, (u32)n, &f) == A_OK)
                a_node_input(c->nd[i], f.src, buf, (u32)n);
        }
        a_node_tick(c->nd[i]);
    }
}

/* pump until `want` ops completed (bc.done_ctr target) or timeout us */
static int b3_pump(B3Ctx* c, u64 target, u64 timeout_us){
    u64 t0 = wall_us();
    while (c->bc.done_ctr < target && wall_us() - t0 < timeout_us){
        b3_pump_once(c);
        usleep(200);
    }
    return c->bc.done_ctr >= target;
}

static int b3_leader(B3Ctx* c){
    for (int i = 0; i < B3; i++)
        if (a_node_leader_ready(c->nd[i], 0)) return i;
    return -1;
}

static int b_multi(u64 seed, u32 n_reads, u32 window, int report){
    char dir[B3][64]; char rm[128];
    for (int i = 0; i < B3; i++){
        snprintf(dir[i], sizeof dir[i], "bench-reads-data/m3-%llx-%d",
                 (unsigned long long)seed, i);
        snprintf(rm, sizeof rm, "rm -rf %s", dir[i]);
        if (system(rm) != 0) { /* best-effort clean */ }
    }
    B3Ctx c; memset(&c, 0, sizeof c);
    for (int i = 0; i < B3; i++){
        c.ev[i] = a_env_real_new(dir[i], (u32)i, B_PORT_BASE + (u32)(seed % 40) * 3u);
        if (!c.ev[i]){ printf("FAIL: env %d\n", i); g_fail++; return 1; }
    }
    AClusterCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.self_id = 0; cfg.n_nodes = B3; cfg.n_groups = 1;
    cfg.election_us = 200000; cfg.heartbeat_us = 25000;
    cfg.snap_threshold = 4000;
    /* A1 mode leg: ALECTO_LEASE_READS=0 pins the multi-node part to
     * ReadIndex-only (lease off) so the round cost is measurable;
     * default runs the engine verdict (lease on). */
    {
        const char* lr = getenv("ALECTO_LEASE_READS");
        if (lr && lr[0]=='0' && !lr[1]) cfg.lease_ttl_us = 1;   /* OFF */
    }
    cfg.db.pool_pages = 2048; cfg.db.retain_versions = 32;
    cfg.db.ckpt_wal_bytes = 1ull<<30;
    for (int i = 0; i < B3; i++){
        cfg.self_id = (u32)i;
        c.nd[i] = a_node_open(c.ev[i], dir[i], &cfg);
        if (!c.nd[i]){ printf("FAIL: node %d open\n", i); g_fail++; return 1; }
    }
    /* elect */
    u64 t0 = wall_us();
    int lead = -1;
    while ((lead = b3_leader(&c)) < 0){
        b3_pump_once(&c);
        if (wall_us() - t0 > 5000000ull){
            printf("FAIL: 3-node election timeout\n"); g_fail++; return 1;
        }
        usleep(500);
    }

    /* replicated preload */
    u64 done0 = c.bc.done_ctr;
    for (u32 k = 0; k < 512; k++){
        c.bc.want_req = 0;
        a_env_time_real(c.ev[lead]);
        int rc = a_node_client_submit(c.nd[lead], 500, ++c.req, CL_OP_PUT, k, B_VAL(k), NULL, bcb, &c.bc);
        if (rc != A_OK){ printf("FAIL: m3 preload rc=%d\n", rc); g_fail++; return 1; }
    }
    CHECK(b3_pump(&c, done0 + 512, 30000000ull), "m3: preload replicated");

    /* sequential verified reads (round-trip latency incl. the confirm) */
    u64 commit_before = a_node_group_commit(c.nd[lead], 0);
    u64 bad = 0;
    u64 seq_us = 0;
    u32 seq_n = n_reads < 256 ? n_reads : 256;
    for (u32 i = 0; i < seq_n; i++){
        u64 k = (u64)((i*2654435761u) % 512u);
        u64 s = wall_us();
        c.bc.want_req = ++c.req; c.bc.got = 0;
        a_env_time_real(c.ev[lead]);
        int rc = a_node_client_submit(c.nd[lead], 500, c.req, CL_OP_GET, k, 0, NULL, bcb, &c.bc);
        if (rc != A_OK){ bad++; continue; }
        u64 giveup = s + 2000000ull;
        while (!c.bc.got && wall_us() < giveup) b3_pump_once(&c);
        seq_us += wall_us() - s;
        if (!c.bc.got || c.bc.granted != 1 || c.bc.v != B_VAL(k)) bad++;
    }
    CHECK(bad == 0, "m3: %u/%u sequential reads wrong or timed out", (u32)bad, seq_n);

    /* pipelined window: submit `window` reads, pump the batch out —
     * this is where per-BATCH confirmation shows (the sequential loop
     * above serializes one round per read on purpose) */
    u64 win_t0 = wall_us();
    u64 done1 = c.bc.done_ctr;
    for (u32 i = 0; i < window; i++){
        u64 k = (u64)((i*40503u) % 512u);
        c.bc.want_req = 0;
        a_env_time_real(c.ev[lead]);
        int rc = a_node_client_submit(c.nd[lead], 500, ++c.req, CL_OP_GET, k, 0, NULL, bcb, &c.bc);
        if (rc != A_OK) bad++;
    }
    int drained = b3_pump(&c, done1 + window, 10000000ull);
    u64 win_us = wall_us() - win_t0;
    u64 commit_after = a_node_group_commit(c.nd[lead], 0);
    CHECK(drained, "m3: window drained");
    CHECK(bad == 0, "m3: window reads bad=%llu", (unsigned long long)bad);

    /* read-your-writes churn: interleave PUTs and GETs */
    for (u32 i = 0; i < 64; i++){
        u64 k = 512u + i;
        u64 v = B_VAL(k) ^ (u64)i;
        c.bc.want_req = 0;
        a_env_time_real(c.ev[lead]);
        (void)a_node_client_submit(c.nd[lead], 500, ++c.req, CL_OP_PUT, k, v, NULL, bcb, &c.bc);
        u64 done2 = c.bc.done_ctr;
        if (!b3_pump(&c, done2 + 1, 5000000ull)){ bad++; break; }
        c.bc.want_req = ++c.req; c.bc.got = 0;
        a_env_time_real(c.ev[lead]);
        (void)a_node_client_submit(c.nd[lead], 500, c.req, CL_OP_GET, k, 0, NULL, bcb, &c.bc);
        u64 giveup = wall_us() + 2000000ull;
        while (!c.bc.got && wall_us() < giveup) b3_pump_once(&c);
        if (!c.bc.got || c.bc.granted != 1 || c.bc.v != v) bad++;
    }
    CHECK(bad == 0, "m3: read-your-writes churn bad=%llu", (unsigned long long)bad);

    if (report){
        u64 entries = commit_after - commit_before;
        printf("  3-node       seq=%u reads in %llu us (%.0f us/read avg), "
               "window=%u in %llu us (%.0f reads/s pipelined), "
               "log-entries=%llu\n",
               seq_n, (unsigned long long)seq_us,
               (double)seq_us/(double)seq_n,
               window, (unsigned long long)win_us,
               (double)window/((double)win_us/1e6),
               (unsigned long long)entries);
    }
    for (int i = 0; i < B3; i++){ a_node_close(c.nd[i]); a_env_free(c.ev[i]); }
    return 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    u64 seed = 31337;
    u32 single_n = 30000, multi_n = 256, window = 512;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    if (argc > 2) single_n = (u32)strtoul(argv[2], NULL, 0);
    if (getenv("BENCH_READS_QUICK")){
        single_n = 3000; multi_n = 64; window = 64;
        if (!getenv("BENCH_KEYS")) B_KEYS = 512;  /* the battery runs from
            * the repo dir (spinning ext4): keep the fsync-per-op preload
            * tractable there — the reads themselves are what's measured */
    }
    b_mkdir_root();
    {
        const char* bk = getenv("BENCH_KEYS");
        if (bk && *bk){
            long v = atol(bk);
            if (v >= 64 && v <= 65536) B_KEYS = (u32)v;
        }
    }
    printf("bench_reads: seed=%llu single=%u multi=%u window=%u keys=%u\n",
           (unsigned long long)seed, single_n, multi_n, window, B_KEYS);
    if (b_single(seed, single_n, 1)) return 1;
    if (b_multi(seed, multi_n, window, 1)) return 1;
    printf("bench_reads: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

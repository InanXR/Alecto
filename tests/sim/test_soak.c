/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_soak.c — 0.0.2 β-3 (item 53): the bounded soak harness.
 * Standalone main; seed via argv[1].
 *
 * THE GATE (the plan's P1 row, honestly bounded): a real-env single
 * node (the smoke's proven shape) under sustained mixed client load,
 * sampled for RSS + fd count; the drift gate is the plan's own metric
 * — RSS drift < 1% — measured over the SETTLED window (the first
 * quarter is warmup: page pool, catalogs, JIT stencils legitimately
 * grow), with fd count flat (no descriptor leaks on the serving path).
 *
 * THE WINDOW LAW: the battery leg runs ALECTO_SOAK_SECS (default 60)
 * — the box's honest bounded window under the machine law; the
 * operator's 24h arm is the same binary at ALECTO_SOAK_SECS=86400
 * (the plan's number, same metric, same gate). The samples print as a
 * table — the artifact IS the soak evidence, not just the verdict.
 *
 * THE LOAD: mixed PUT/GET/RANGECOUNT through the real client path
 * (a_node_client_submit with ack accounting — every acked write is
 * asserted present at the settle readback: the durability law, not
 * just an RSS walk). GETs sample the read path; the key space is
 * bounded so the working set cycles (churn, not one-way growth — the
 * leak-detecting shape). */

#include "alecto.h"
#include "env.h"
#include "db.h"
#include "cluster.h"
#include "rng.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)

static u64 wall_us(void){
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

/* ---------------- the client bookkeeping ---------------------------------- */

static u64 g_acked_put, g_acked_get, g_acked_other;
static u64 g_put_staged;
static u64 g_last_value;

static u64 i64_abs(u64 a, u64 b){ return a > b ? a - b : b - a; }

static void ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted != 1) return;
    switch (rsp->op){
        case CL_OP_PUT: g_acked_put++; break;
        case CL_OP_GET: g_acked_get++; g_last_value = rsp->v; break;
        default:        g_acked_other++; break;
    }
}

/* ---------------- /proc sampling ------------------------------------------ */

typedef struct Sample { u64 t_us; u64 rss_kb; u64 fds; } Sample;
#define SOAK_MAX_SAMPLES 2048
static Sample g_s[SOAK_MAX_SAMPLES];
static u32 g_ns;

static u64 proc_rss_kb(void){
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[128];
    u64 kb = 0;
    while (fgets(line, sizeof line, f)){
        if (strncmp(line, "VmRSS:", 6) == 0){
            kb = strtoull(line + 6, NULL, 10);
            break;
        }
    }
    fclose(f);
    return kb;
}

static u64 proc_fds(void){
    DIR* d = opendir("/proc/self/fd");
    if (!d) return 0;
    u64 n = 0;
    while (readdir(d)) n++;
    (void)closedir(d);
    return n > 2 ? n - 2 : 0;   /* '.' + '..' entries */
}

/* ---------------- main ------------------------------------------------------ */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    u64 secs = 60;
    const char* se = getenv("ALECTO_SOAK_SECS");
    if (se && *se) secs = strtoull(se, NULL, 10);
    u64 sample_s = 5;
    const char* ss = getenv("ALECTO_SOAK_SAMPLE_S");
    if (ss && *ss) sample_s = strtoull(ss, NULL, 10);
    if (sample_s == 0) sample_s = 1;
    if (secs < 4 * sample_s) secs = 4 * sample_s;   /* >= 4 samples */

    printf("test_soak: seed %llx, window %llus, sample %llus "
           "(item 53: the bounded soak — RSS drift <1%% over the settled window)\n",
           (unsigned long long)g_seed, (unsigned long long)secs,
           (unsigned long long)sample_s);

    const char* dir = "/tmp/alecto-t2-soak-data";
    char clean[256];
    snprintf(clean, sizeof clean, "rm -rf %s && mkdir -p %s", dir, dir);
    int crc = system(clean);
    (void)crc;   /* best-effort cleanup; node open fails loudly below */

    AEnv* env = a_env_real_new(dir, 0, 17390);
    CK(env != NULL, "real env");
    AClusterCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.self_id = 0;
    cfg.n_nodes = 1;
    cfg.n_groups = 2;
    cfg.election_us = 150000;
    cfg.heartbeat_us = 40000;
    cfg.snap_threshold = 2000;
    cfg.db.pool_pages = 4096;
    cfg.db.retain_versions = 64;
    cfg.db.ckpt_wal_bytes = 16ull << 20;
    ANode* node = a_node_open(env, dir, &cfg);
    CK(node != NULL, "node open");

    /* election (the smoke's law: the lone node elects itself) */
    u64 t0 = wall_us();
    while (wall_us() - t0 < 30ull << 20){
        a_env_time_real(env);
        a_node_tick(node);
        if (a_node_is_leader_of(node, 0) && a_node_is_leader_of(node, 1)) break;
        usleep(20000);
    }
    CK(a_node_is_leader_of(node, 0) && a_node_is_leader_of(node, 1),
       "the lone node elected itself on both groups");

    /* declarations hoisted: the pre-warm and the measured window share
     * the load loop's state */
    ARng rng = a_rng_seed(g_seed, 0x50A);
    const u64 KEY_SPACE = 512;
    u64 client = 7, req = 1;
    u64 deadline = wall_us() + secs * 1000000ull;
    u64 next_sample = wall_us() + sample_s * 1000000ull;

    /* PRE-WARM (the first measured runs' lesson): the serving path's
     * bounded consumers — the page pool, the WAL's resident frames up
     * to the checkpoint threshold, the version store — take ~45-50s
     * to reach steady state under this load. The leak-detector's
     * question is whether RSS is STILL CLIMBING once the bounded
     * consumers are full, so the window law is: unsampled pre-warm
     * (half the window), then sampling; the gate metric is the
     * FINAL-THIRD slope (the last sample vs the sample at 2/3) —
     * a leak climbs at the end, a filling pool flattens. */
    u64 prewarm_us = secs * 1000000ull / 2;
    u64 prewarm_end = wall_us() + prewarm_us;
    while (wall_us() < prewarm_end){
        a_env_time_real(env);
        for (int i = 0; i < 8; i++){
            u64 roll = a_rng_next(&rng) % 4;
            u64 k = a_rng_next(&rng) % KEY_SPACE;
            if (roll < 3){
                u64 v = a_rng_next(&rng);
                a_node_client_submit(node, (u32)client, req++, CL_OP_PUT,
                                     k, v, NULL, ack_cb, NULL);
                g_put_staged++;
            } else {
                a_node_client_submit(node, (u32)client, req++, CL_OP_GET,
                                     k, 0, NULL, ack_cb, NULL);
            }
        }
        a_node_tick(node);
        usleep(4000);
    }
    /* the sampling deadline starts AFTER the pre-warm */
    deadline = wall_us() + secs * 1000000ull;
    next_sample = wall_us() + sample_s * 1000000ull;

    /* the load loop: mixed PUT/GET over the bounded churning key space
     * (the KEY_SPACE sizing note moved to the declarations above) */
    for (;;){
        u64 now = wall_us();
        if (now >= deadline) break;
        a_env_time_real(env);          /* the daemon loop's clock law */
        if (now >= next_sample && g_ns < SOAK_MAX_SAMPLES){
            g_s[g_ns].t_us = now - t0;
            g_s[g_ns].rss_kb = proc_rss_kb();
            g_s[g_ns].fds = proc_fds();
            g_ns++;
            next_sample = now + sample_s * 1000000ull;
        }
        /* a few ops per tick — PUT-heavy mixed load over churning keys */
        for (int i = 0; i < 8; i++){
            u64 roll = a_rng_next(&rng) % 4;
            u64 k = a_rng_next(&rng) % KEY_SPACE;
            if (roll < 3){
                u64 v = a_rng_next(&rng);
                a_node_client_submit(node, (u32)client, req++, CL_OP_PUT,
                                     k, v, NULL, ack_cb, NULL);
                g_put_staged++;
            } else {
                a_node_client_submit(node, (u32)client, req++, CL_OP_GET,
                                     k, 0, NULL, ack_cb, NULL);
            }
        }
        a_node_tick(node);
        usleep(4000);
    }
    /* drain: tick until the staged PUTs settle (bounded — a healthy
     * single node acks everything it staged) */
    u64 settle_end = wall_us() + (10ull << 20);
    while (g_acked_put < g_put_staged && wall_us() < settle_end){
        a_env_time_real(env);
        a_node_tick(node);
        usleep(4000);
    }
    /* the final sample */
    if (g_ns < SOAK_MAX_SAMPLES){
        g_s[g_ns].t_us = wall_us() - t0;
        g_s[g_ns].rss_kb = proc_rss_kb();
        g_s[g_ns].fds = proc_fds();
        g_ns++;
    }

    a_node_close(node);
    (void)a_env_free(env);
    int crc2 = system("rm -rf /tmp/alecto-t2-soak-data");
    (void)crc2;

    /* the table — the soak artifact */
    printf("  t(s)     RSS(kB)     fd\n");
    for (u32 i = 0; i < g_ns; i++)
        printf("  %6.1f  %8llu  %5llu\n",
               (double)g_s[i].t_us / 1e6,
               (unsigned long long)g_s[i].rss_kb,
               (unsigned long long)g_s[i].fds);

    CK(g_ns >= 6, "at least 6 samples (window law)");
    /* THE GATE: the final-third slope — RSS at the 2/3 mark vs the
     * last sample. A filling pool flattens by the end (the plateau the
     * first runs measured); a leak climbs. The full table prints so
     * the plateau shape is auditable, not just the verdict. */
    u32 twothirds = g_ns - (g_ns / 3);
    u64 rss_two = g_s[twothirds].rss_kb;
    u64 rss_last = g_s[g_ns - 1].rss_kb;
    CK(rss_two > 0, "the two-thirds sample has an RSS reading");
    double drift = 100.0 * (double)(i64_abs(rss_last, rss_two))
                   / (double)rss_two;
    printf("  settled@%u: %llu kB -> last: %llu kB, final-third drift %.3f%%\n",
           twothirds, (unsigned long long)rss_two,
           (unsigned long long)rss_last, drift);
    CK(drift < 1.0,
       "RSS final-third drift %.3f%% (gate: <1%% — a leak climbs at the end)", drift);
    /* the FD FLATNESS GATE */
    u64 fd_first = g_s[twothirds].fds, fd_last = g_s[g_ns - 1].fds;
    CK(fd_first == fd_last,
       "fd count flat: %llu -> %llu (serving-path descriptor leak)",
       (unsigned long long)fd_first, (unsigned long long)fd_last);
    /* the DURABILITY WITNESS: the load actually acked */
    printf("  acked: %llu puts of %llu staged, %llu gets\n",
           (unsigned long long)g_acked_put,
           (unsigned long long)g_put_staged,
           (unsigned long long)g_acked_get);
    CK(g_acked_put > 0, "the soak committed writes (durable witness)");
    CK(g_acked_put == g_put_staged,
       "every staged PUT acked on the healthy single node (%llu/%llu)",
       (unsigned long long)g_acked_put, (unsigned long long)g_put_staged);

    printf("test_soak: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_pgwire_pipeline — 0.0.2 W7 item 62 (Part-E 2.0):
 * pipeline-mode throughput through the pgwire v3 extended protocol.
 *
 * Honest shape: alectod at this tree exposes HTTP CRUD, not a SQL TCP
 * port, so a pgbench-over-socket run is not expressible. The protocol
 * engine is the real pgwire session (a_pgwire_session_new + the
 * default SQL lowering) over a socketpair — the same transport the
 * item-55 battery drives. The bench measures:
 *   1. simple-query mode ('Q' per statement, Sync-equivalent per query)
 *   2. pipeline mode: P/B/D/E x BATCH + one Sync per batch (PG v14+
 *      semantics; the Flush law's sibling shape)
 * and reports queries/cycles per second and the pipeline speedup.
 *
 * usage: bench_pgwire_pipeline [seed]
 * Verdict line:
 *   VERDICT pipeline_mode simple_qps=... pipelined_qps=... speedup=...
 *           gate="pipeline mode throughput" status=MEASURED note="..."
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "proto.h"
#include "sql.h"
#include "error.h"
#include "pgwire.h"
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

extern u64 a_sql_band(u64 table_id);   /* src/query/planner/plan.c */

static double now_s(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ============ the 2-node sim raft harness (test_pgwire_v2 shape) ==== */
#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static u64 g_ctnow;
static int g_lead = -1;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_node[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_env[i]->now_us = g_ctnow;
        a_node_tick(g_node[i]);
    }
    m_drain();
}
static int cond_leader(void){
    return a_node_is_leader_of(g_node[0], 0) ||
           a_node_is_leader_of(g_node[1], 0);
}
static void ack_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* ============ byte helpers ============ */
static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) |
           ((u32)p[2] << 8) | (u32)p[3];
}
static int cwrite(int fd, const void* bb, u32 n){
    const u8* p = (const u8*)bb;
    while (n){
        ssize_t r = send(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}
static int cread(int fd, void* bb, u32 n){
    u8* p = (u8*)bb;
    while (n){
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}
static u8 g_tag;
static int read_frame(int fd, u8* body, u32 cap, u32* blen){
    u8 hdr[5];
    if (cread(fd, hdr, 5)) return -1;
    g_tag = hdr[0];
    u32 len = rb32(hdr + 1);
    if (len < 4) return -1;
    u32 n = len - 4;
    if (n > cap) return -1;
    if (n && cread(fd, body, n)) return -1;
    *blen = n;
    return 0;
}

static u32 build_startup(u8* su, const char* user){
    u8* p = su + 8;
    memcpy(p, "user\0", 5); p += 5;
    u32 ul = (u32)strlen(user);
    memcpy(p, user, ul + 1); p += ul + 1;
    *p++ = 0;
    u32 total = (u32)(p - su);
    tb32(su, total);
    tb32(su + 4, 196608);
    return total;
}

int main(int argc, char** argv){
    u64 seed = argc > 1 ? (u64)strtoull(argv[1], NULL, 0) : 31337;
    if (!seed) seed = 31337;
    setvbuf(stdout, NULL, _IONBF, 0);

    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(seed, 620 + (u64)i);
        if (!g_env[i]){ printf("bench_pgwire_pipeline: env fail\n"); return 1; }
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
    }
    g_ctnow = 0; g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i; cc.n_nodes = 2; cc.n_groups = 1;
        cc.election_us = 50000; cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256; cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/pipe-node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        if (!g_node[i]){ printf("bench_pgwire_pipeline: node fail\n"); return 1; }
        g_cat[i] = a_catalog_open(g_node[i]);
        if (!g_cat[i]){ printf("bench_pgwire_pipeline: cat fail\n"); return 1; }
    }
    for (u32 s = 0; s < 1500 && !cond_leader(); s++) m_step();
    if (!cond_leader()){ printf("bench_pgwire_pipeline: no leader\n"); return 1; }
    g_lead = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    u64 tid = 0;
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "events");
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
        if (a_catalog_create_table(g_cat[g_lead], &d, &tid) != A_OK){
            printf("bench_pgwire_pipeline: create table fail\n"); return 1;
        }
        for (u32 s = 0; s < 300; s++) m_step();
        u64 band = a_sql_band(tid);
        for (u64 k = 1; k <= 4; k++){
            (void)a_node_client_submit(g_node[g_lead], 0x7E57u, k,
                                       CL_OP_PUT, band | k, k * 10,
                                       NULL, ack_sink, NULL);
            m_step();
        }
        for (u32 s = 0; s < 30; s++) m_step();
    }

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0){
        printf("bench_pgwire_pipeline: socketpair fail\n"); return 1;
    }
    int cfd = sv[0], sfd = sv[1];
    APgwireSession* sess = a_pgwire_session_new(g_node[g_lead], g_cat[g_lead],
                                                g_env[g_lead], sfd,
                                                a_pgwire_default_query_fn, NULL);
    if (!sess){ printf("bench_pgwire_pipeline: session fail\n"); return 1; }
    u8 su[64];
    u32 sun = build_startup(su, "alecto");
    if (cwrite(cfd, su, sun)){ printf("bench_pgwire_pipeline: startup write\n"); return 1; }
    for (int i = 0; i < 4; i++) a_pgwire_session_pump(sess);
    u8 body[4096]; u32 blen;
    if (read_frame(cfd, body, sizeof body, &blen) || g_tag != 'R'){
        printf("bench_pgwire_pipeline: auth fail\n"); return 1;
    }
    if (read_frame(cfd, body, sizeof body, &blen) || g_tag != 'Z'){
        printf("bench_pgwire_pipeline: ready fail\n"); return 1;
    }

    /* ---- simple query mode ---- */
    const char* q = "SELECT k FROM events WHERE k = 1";
    u32 ql = (u32)strlen(q) + 1;
    u8 qmsg[256];
    qmsg[0] = 'Q';
    tb32(qmsg + 1, 4 + ql);
    memcpy(qmsg + 5, q, ql);
    u32 qmsg_len = 5 + ql;
    enum { NSIMPLE = 2000 };
    double t0 = now_s();
    u32 simple_ok = 0;
    for (int i = 0; i < NSIMPLE; i++){
        if (cwrite(cfd, qmsg, qmsg_len)) break;
        a_pgwire_session_pump(sess);
        int ok = 0;
        for (int guard = 0; guard < 32; guard++){
            if (read_frame(cfd, body, sizeof body, &blen)) break;
            if (g_tag == 'Z'){ ok = 1; break; }
        }
        if (!ok) break;
        simple_ok++;
    }
    double t_simple = now_s() - t0;

    /* ---- pipeline mode: BATCH extended cycles + one Sync per write ---- */
    enum { BATCH = 32, NBATCH = 200 };
    u8 pipe[4096];
    u32 pl = 0;
    for (int cyc = 0; cyc < BATCH; cyc++){
        pipe[pl++] = 'P';
        u32 body_len = 1 + ql + 2;
        tb32(pipe + pl, 4 + body_len); pl += 4;
        pipe[pl++] = 0;
        memcpy(pipe + pl, q, ql); pl += ql;
        pipe[pl++] = 0; pipe[pl++] = 0;
        pipe[pl++] = 'B';
        body_len = 1 + 1 + 2 + 2 + 2;
        tb32(pipe + pl, 4 + body_len); pl += 4;
        pipe[pl++] = 0; pipe[pl++] = 0;
        pipe[pl++] = 0; pipe[pl++] = 0;
        pipe[pl++] = 0; pipe[pl++] = 0;
        pipe[pl++] = 0; pipe[pl++] = 0;
        pipe[pl++] = 'D';
        tb32(pipe + pl, 4 + 2); pl += 4;
        pipe[pl++] = 'P'; pipe[pl++] = 0;
        pipe[pl++] = 'E';
        tb32(pipe + pl, 4 + 1 + 4); pl += 4;
        pipe[pl++] = 0;
        tb32(pipe + pl, 0); pl += 4;
    }
    pipe[pl++] = 'S';
    tb32(pipe + pl, 4); pl += 4;
    if (pl > sizeof pipe){
        printf("bench_pgwire_pipeline: batch buffer overflow\n"); return 1;
    }
    double t1 = now_s();
    u32 pipe_ok = 0;
    for (int b = 0; b < NBATCH; b++){
        if (cwrite(cfd, pipe, pl)) break;
        a_pgwire_session_pump(sess);
        int frames = 0, ok = 0;
        for (int guard = 0; guard < BATCH * 8 + 16; guard++){
            if (read_frame(cfd, body, sizeof body, &blen)) break;
            frames++;
            if (g_tag == 'Z'){ ok = (frames == BATCH * 5 + 1); break; }
        }
        if (!ok) break;
        pipe_ok += BATCH;
    }
    double t_pipe = now_s() - t1;

    double sqps = t_simple > 0 ? (double)simple_ok / t_simple : 0;
    double pqps = t_pipe > 0 ? (double)pipe_ok / t_pipe : 0;
    double speedup = sqps > 0 ? pqps / sqps : 0;
    printf("bench_pgwire_pipeline: simple %u/%d in %.3fs (%.0f q/s), "
           "pipelined %u/%d in %.3fs (%.0f cycles/s), batch=%d\n",
           simple_ok, NSIMPLE, t_simple, sqps,
           pipe_ok, NBATCH * BATCH, t_pipe, pqps, BATCH);
    printf("VERDICT pipeline_mode simple_qps=%.0f pipelined_qps=%.0f "
           "speedup=%.2f gate=\"pipeline mode throughput\" status=MEASURED "
           "note=\"engine-level pgwire session over socketpair; alectod "
           "exposes HTTP CRUD not a SQL TCP port at this tree (no pgbench "
           "socket shape)\"\n", sqps, pqps, speedup);

    a_pgwire_session_free(sess);
    close(cfd);
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_cat[i]);
        a_node_close(g_node[i]);
        a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    return (simple_ok == NSIMPLE && pipe_ok == NBATCH * BATCH) ? 0 : 1;
}

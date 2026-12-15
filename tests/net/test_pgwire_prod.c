/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_pgwire_prod.c — v2.1 production-gate for pgwire: epoll connection
 * pool, COPY FROM/TO round trip, LISTEN/NOTIFY, portal result streaming,
 * and the prepared-statement RowDescription cache. Standalone main; seed
 * via argv[1] (default fixed). Sections:
 *   1. connection-pool stress: 100 sequential + 16-connection concurrent
 *      burst through ONE forked a_pgwire_serve epoll loop, each connection
 *      running the full SSL/startup/SELECT exchange
 *   2. COPY FROM STDIN round trip: 100 TSV rows over CopyData frames ->
 *      committed through the leader's client path -> replicated to BOTH
 *      nodes -> read back via COPY TO STDOUT TSV (with rows/sec timing)
 *   3. LISTEN/NOTIFY: two sessions on one serve-process channel registry;
 *      payload delivery, UNLISTEN detachment, no-listener no-op
 *   4. portal streaming + statement cache: Execute max_rows=5 over 20
 *      rows in 4 rounds with the query executed ONCE (counter-verified),
 *      Describe cache hit, and 300-statement LRU eviction churn
 *
 * SCRAM and pg_catalog paths are covered by test_pgwire.c — not re-tested.
 * Data rows are real raft-replicated rows seeded through the leader's
 * client path (same harness as test_pgwire.c).
 */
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
#include "pgwire.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>

/* v2.1 production counters exported by src/net/pgwire.c */
extern u64 g_pgwire_exec_runs, g_pgwire_portal_replays;
extern u64 g_pgwire_rd_hits, g_pgwire_rd_misses;
extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c */

static u64 g_seed = 0xA11E;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== byte/frame helpers ================================ */

static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static void tb16(u8* buf, u32 off, u16 v){
    buf[off] = (u8)(v >> 8); buf[off + 1] = (u8)v;
}

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(25300u + ((u32)getpid() * 13u + t * 271u) % 3000u);
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(p);
        sa.sin6_addr = in6addr_loopback;
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0){
            close(fd);
            return p;
        }
        close(fd);
    }
    return 25300;
}

typedef struct Pair {
    int cfd;        /* client side (plain OS socket) */
    int lfd;        /* listener (env) */
    int sfd;        /* server side (env accept) */
    u16 port;
} Pair;

static int pair_new(AEnv* env, Pair* pr){
    pr->port = pick_port();
    pr->lfd = env->tcp_listen(env, pr->port);
    if (pr->lfd < 0) return -1;
    pr->cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (pr->cfd < 0){ env->tcp_close(env, pr->lfd); return -1; }
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(pr->port);
    sa.sin6_addr = in6addr_loopback;
    int ok = 0;
    for (int t = 0; t < 200; t++){
        if (connect(pr->cfd, (struct sockaddr*)&sa, sizeof sa) == 0){ ok = 1; break; }
        usleep(1000);
    }
    if (!ok){ close(pr->cfd); env->tcp_close(env, pr->lfd); return -1; }
    pr->sfd = env->tcp_accept(env, pr->lfd);
    if (pr->sfd < 0){
        close(pr->cfd);
        env->tcp_close(env, pr->lfd);
        return -1;
    }
    return 0;
}

static void pair_free(AEnv* env, Pair* pr){
    close(pr->cfd);
    env->tcp_close(env, pr->lfd);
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

static void pump_settle(APgwireSession* s){
    for (int i = 0; i < 20; i++){
        a_pgwire_session_pump(s);
        usleep(1000);
    }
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

/* ===================== 2-node raft cluster harness ======================= */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static u64 g_tid_events, g_tid_bulk;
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
    e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();
}
static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}

static u64 g_want_k, g_want_v;
static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static int cond_table_events(void){
    ATableDef d;
    return a_catalog_get(g_ccat[0], g_tid_events, &d) == A_OK;
}
static int cond_table_bulk(void){
    ATableDef d;
    return a_catalog_get(g_ccat[0], g_tid_bulk, &d) == A_OK;
}
static int cond_row0(void){
    u64 v;
    return a_db_get(a_node_db(g_cnode[0]), g_want_k, &v, 0) == A_OK &&
           v == g_want_v;
}
static int cond_row1(void){
    u64 v;
    return a_db_get(a_node_db(g_cnode[1]), g_want_k, &v, 0) == A_OK &&
           v == g_want_v;
}

static void seed_cb(void* ctx, const ARMsg* rsp){
    (void)ctx; (void)rsp;
}

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0xB1D2C70 + (u64)i, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/pgprod-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* events: 20 seeded rows k=1..20, v=k*3 */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "events");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    u64 id = 0;
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &id) == A_OK, "create events");
    g_tid_events = id;
    CK(m_pump(cond_table_events, 1500) == 0, "events not on node0");

    u64 band = a_sql_band(g_tid_events);
    u64 req = 1;
    u64 client_id = 0x7E57;
    for (u64 k = 1; k <= 20; k++){
        int rc = a_node_client_submit(g_cnode[g_lead], (u32)client_id, req++,
                                      CL_OP_PUT, band | k, k * 3,
                                      NULL, seed_cb, NULL);
        CK(rc == A_OK, "seed events k=%llu rc=%d", (unsigned long long)k, rc);
        m_step();
    }
    g_want_k = band | 20;
    g_want_v = 60;
    CK(m_pump(cond_row0, 3000) == 0, "seed row on node0");
    CK(m_pump(cond_row1, 3000) == 0, "seed row on node1");

    /* bulk: empty (k,v) target for the COPY tests */
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "bulk");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    id = 0;
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &id) == A_OK, "create bulk");
    g_tid_bulk = id;
    CK(m_pump(cond_table_bulk, 1500) == 0, "bulk not on node0");
    return 0;
}

static void cluster_teardown(void){
    for (int i = 0; i < 2; i++){
        if (g_ccat[i]) a_catalog_close(g_ccat[i]);
        if (g_cnode[i]) a_node_close(g_cnode[i]);
        if (g_cenv[i]) a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
}

/* trust-mode session on the LEADER node over a fresh pair */
static int trust_connect(AEnv* env, Pair* pr, APgwireSession** out){
    CK(pair_new(env, pr) == 0, "pair");
    APgwireSession* s = a_pgwire_session_new(g_cnode[g_lead], g_ccat[g_lead],
                                             env, pr->sfd,
                                             a_pgwire_default_query_fn, NULL);
    CK(s != NULL, "trust session");
    u8 su[64];
    u32 n = build_startup(su, "alecto");
    CK(cwrite(pr->cfd, su, n) == 0, "startup send");
    pump_settle(s);
    u8 body[512];
    u32 blen;
    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read R");
    CK(g_tag == 'R' && blen == 4 && rb32(body) == 0, "trust auth ok tag=%c",
       g_tag);
    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read Z");
    CK(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready");
    *out = s;
    return 0;
}

static int send_simple(Pair* pr, APgwireSession* s, const char* sql){
    u8 msg[2048];
    u32 ql = (u32)strlen(sql) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, sql, ql);
    if (cwrite(pr->cfd, msg, 5 + ql)) return -1;
    pump_settle(s);
    m_step();
    return A_OK;
}

/* ===================== 1. connection-pool stress ======================== */

/* one full v3 exchange over a serve-loop connection: SSLRequest -> 'N',
 * startup -> AuthenticationOk + ReadyForQuery, one SELECT -> T, 3 rows,
 * CommandComplete, ReadyForQuery. Returns the connected fd. */
static int stress_one(u16 port, int idx){
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(fd >= 0, "stress socket %d", idx);
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    int conn = -1;
    for (int t = 0; t < 500 && conn != 0; t++){
        conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
        if (conn != 0) usleep(2000);
    }
    CK(conn == 0, "stress connect %d", idx);

    u8 msg[128];
    tb32(msg, 8);
    tb32(msg + 4, 80877101);
    CK(cwrite(fd, msg, 8) == 0, "sslreq %d", idx);
    u8 N = 0;
    CK(cread(fd, &N, 1) == 0 && N == 'N', "ssl reply %d", idx);

    u8 su[64];
    u32 n = build_startup(su, "alecto");
    CK(cwrite(fd, su, n) == 0, "startup %d", idx);
    u8 body[512];
    u32 blen;
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read R %d", idx);
    CK(g_tag == 'R' && blen == 4 && rb32(body) == 0, "auth %d", idx);
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read Z %d", idx);
    CK(g_tag == 'Z' && body[0] == 'I', "ready %d", idx);

    const char* q = "SELECT * FROM events WHERE k <= 3 ORDER BY k ASC";
    u32 ql = (u32)strlen(q) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, q, ql);
    CK(cwrite(fd, msg, 5 + ql) == 0, "query %d", idx);
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read T %d", idx);
    CK(g_tag == 'T' && blen == 42, "rowdesc %d tag=%c len=%u", idx, g_tag,
       blen);
    for (int r = 1; r <= 3; r++){
        CK(read_frame(fd, body, sizeof body, &blen) == 0, "read D %d", idx);
        CK(g_tag == 'D' && body[0] == 0 && body[1] == 2, "row %d/%d", idx, r);
        u32 klen = rb32(body + 2);
        CK(klen == 1 && body[6] == (u8)('0' + r), "k %d/%d", idx, r);
        u32 vlen = rb32(body + 7);
        char vtxt[24];
        snprintf(vtxt, sizeof vtxt, "%d", r * 3);
        CK(vlen == strlen(vtxt) &&
           memcmp(body + 11, vtxt, vlen) == 0, "v %d/%d", idx, r);
    }
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read C %d", idx);
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "SELECT 3", 8) == 0,
       "complete %d", idx);
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read Z2 %d", idx);
    CK(g_tag == 'Z' && body[0] == 'I', "final ready %d", idx);
    return fd;
}

static int t_pool_stress(void){
    u16 port = pick_port();
    pid_t pid = fork();
    CK(pid >= 0, "fork");
    if (pid == 0){
        int rc = a_pgwire_serve(g_cnode[0], g_ccat[0], g_cenv[0], port, 1024,
                                30000000ull);
        _exit(rc == A_OK ? 0 : 1);
    }

    /* 100 sequential connections with an overlapping handoff so the
     * session count never drops to zero inside ONE serve loop */
    int prev = -1;
    for (int i = 0; i < 100; i++){
        int fd = stress_one(port, i);
        CK(fd >= 0, "stress %d", i);
        if (prev >= 0) close(prev);
        prev = fd;
    }

    /* concurrent burst on top: 16 connections open at once, then closed */
    int burst[16];
    for (int i = 0; i < 16; i++){
        burst[i] = stress_one(port, 100 + i);
        CK(burst[i] >= 0, "burst %d", i);
    }
    for (int i = 0; i < 16; i++) close(burst[i]);
    close(prev);                    /* last session: serve exits A_OK */

    int st = 0;
    u32 waited = 0;
    while (waitpid(pid, &st, WNOHANG) == 0){
        usleep(2000);
        waited += 2;
        CK(waited < 15000, "serve did not exit");
    }
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "serve exit status %d", st);
    SEC("connection pool: 100 sequential + 16 concurrent, one epoll loop");
}

/* ===================== 2. COPY FROM/TO round trip ======================== */

static int t_copy_roundtrip(void){
    AEnv* env = a_env_sim_new(g_seed, 991);
    CK(env != NULL, "copy env");
    Pair pr;
    APgwireSession* s = NULL;
    CK(trust_connect(env, &pr, &s) == 0, "copy connect");
    u8 body[16384];
    u32 blen;

    /* COPY bulk FROM STDIN -> CopyInResponse 'G' */
    CK(send_simple(&pr, s, "COPY bulk FROM STDIN") == A_OK, "copy query");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read G");
    CK(g_tag == 'G', "want G got %c", g_tag);
    CK(blen == 1 + 2 + 4 && body[0] == 0 && body[1] == 0 && body[2] == 2,
       "G body fmt=%u ncols=%u", body[0], (unsigned)body[2]);

    /* 100 TSV rows, 10 per CopyData frame; the leader path commits while
     * the cluster pump runs between frames */
    u64 band = a_sql_band(g_tid_bulk);
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    for (u32 b = 0; b < 10; b++){
        char rows[512];
        u32 rl = 0;
        for (u32 r = 1; r <= 10; r++){
            u64 k = (u64)b * 10 + r;
            u64 v = k * 7;
            rl += (u32)snprintf(rows + rl, sizeof rows - rl, "%llu\t%llu\n",
                                 (unsigned long long)k,
                                 (unsigned long long)v);
        }
        u8 msg[512 + 5];
        msg[0] = 'd';
        tb32(msg + 1, 4 + rl);
        memcpy(msg + 5, rows, rl);
        CK(cwrite(pr.cfd, msg, 5 + rl) == 0, "copydata %u", b);
        pump_settle(s);
        m_step();
    }
    /* CopyDone 'c' */
    u8 done[5] = { 'c', 0, 0, 0, 4 };
    CK(cwrite(pr.cfd, done, 5) == 0, "copydone");
    pump_settle(s);
    m_step();
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read C");
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "COPY 100", 8) == 0,
       "copy complete tag=%c blen=%u", g_tag, blen);
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z");
    CK(g_tag == 'Z' && body[0] == 'I', "ready after copy");
    double secs = (double)(ts1.tv_sec - ts0.tv_sec) +
                  (double)(ts1.tv_nsec - ts0.tv_nsec) / 1e9;

    /* committed + replicated: read the last row back on BOTH replicas */
    g_want_k = band | 100;
    g_want_v = 700;
    CK(m_pump(cond_row0, 3000) == 0, "copy row on node0");
    CK(m_pump(cond_row1, 3000) == 0, "copy row on node1");
    /* spot-check row 37 too */
    g_want_k = band | 37;
    g_want_v = 259;
    CK(m_pump(cond_row0, 2000) == 0, "copy row 37 on node0");
    CK(m_pump(cond_row1, 2000) == 0, "copy row 37 on node1");

    /* COPY (SELECT ...) TO STDOUT -> 'H' + 'd'* + 'c' + CommandComplete */
    CK(send_simple(&pr, s,
        "COPY (SELECT * FROM bulk ORDER BY k ASC) TO STDOUT") == A_OK,
       "copy out query");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read H");
    CK(g_tag == 'H' && blen >= 5 && body[0] == 0, "copyout resp tag=%c",
       g_tag);
    char tsv[16384];
    u32 tsv_len = 0;
    u64 ndata = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read copy d");
        if (g_tag == 'c') break;
        CK(g_tag == 'd', "want d got %c", g_tag);
        CK(tsv_len + blen <= sizeof tsv, "tsv overflow");
        memcpy(tsv + tsv_len, body, blen);
        tsv_len += blen;
        ndata++;
    }
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read C out");
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "COPY 100", 8) == 0,
       "copyout complete tag=%c", g_tag);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z out");
    CK(g_tag == 'Z', "ready after copyout");

    /* parse the TSV: 100 rows k=1..100, v=k*7, in order */
    tsv[tsv_len < sizeof tsv ? tsv_len : sizeof tsv - 1] = '\0';
    u32 k_expected = 1;
    char* line = tsv;
    while (line && *line){
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        char* tab = strchr(line, '\t');
        CK(tab != NULL, "tsv row %u missing tab", k_expected);
        *tab = '\0';
        u64 k = strtoull(line, NULL, 10);
        u64 v = strtoull(tab + 1, NULL, 10);
        CK(k == k_expected, "tsv k %llu want %u", (unsigned long long)k,
           k_expected);
        CK(v == k * 7, "tsv v %llu want %llu", (unsigned long long)v,
           (unsigned long long)(k * 7));
        k_expected++;
        line = nl ? nl + 1 : NULL;
    }
    CK(k_expected == 101, "tsv row count %u", k_expected - 1);
    printf("    copy: %llu CopyData frames back, %lld rows in %.3fs (%.0f "
           "rows/sec incl. raft pump)\n", (unsigned long long)ndata,
           (long long)100, secs, 100.0 / (secs > 0 ? secs : 1e-9));

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("COPY FROM STDIN 100 rows committed; COPY TO STDOUT readback");
}

/* ===================== 3. LISTEN/NOTIFY ================================= */

static int t_listen_notify(void){
    AEnv* env = a_env_sim_new(g_seed, 992);
    CK(env != NULL, "ln env");
    Pair pl, pn;
    APgwireSession *sl = NULL, *sn = NULL;
    CK(trust_connect(env, &pl, &sl) == 0, "listener connect");
    CK(trust_connect(env, &pn, &sn) == 0, "notifier connect");
    u8 body[1024];
    u32 blen;

    /* listener: LISTEN alerts */
    CK(send_simple(&pl, sl, "LISTEN alerts") == A_OK, "listen query");
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read C listen");
    CK(g_tag == 'C' && blen == 7 && memcmp(body, "LISTEN", 6) == 0,
       "listen complete tag=%c", g_tag);
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read Z listen");
    CK(g_tag == 'Z', "listen ready");

    /* notifier: NOTIFY with payload — synchronous in-process delivery */
    CK(send_simple(&pn, sn, "NOTIFY alerts, 'copy done 42'") == A_OK,
       "notify query");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read C notify");
    CK(g_tag == 'C' && blen == 7 && memcmp(body, "NOTIFY", 6) == 0,
       "notify complete tag=%c", g_tag);
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read Z notify");
    CK(g_tag == 'Z', "notify ready");

    /* listener receives NotificationResponse 'A' */
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read A");
    CK(g_tag == 'A', "want A got %c", g_tag);
    u32 pid = rb32(body);
    CK(pid != 0, "notification pid");
    CK(blen > 4 && strcmp((char*)body + 4, "alerts") == 0, "channel");
    const char* payload = (char*)body + 4 + 7;
    CK(strcmp(payload, "copy done 42") == 0, "payload '%s'", payload);

    /* NOTIFY with no payload -> empty payload field */
    CK(send_simple(&pn, sn, "NOTIFY alerts") == A_OK, "notify 2");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read C n2");
    CK(g_tag == 'C', "notify2 complete");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read Z n2");
    CK(g_tag == 'Z', "notify2 ready");
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read A2");
    CK(g_tag == 'A' && blen == 4 + 7 + 1, "bare notification blen=%u", blen);

    /* no-listener channel is a clean no-op */
    CK(send_simple(&pn, sn, "NOTIFY ghost") == A_OK, "notify ghost");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read C ghost");
    CK(g_tag == 'C' && memcmp(body, "NOTIFY", 6) == 0, "ghost complete");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read Z ghost");
    CK(g_tag == 'Z', "ghost ready");

    /* UNLISTEN detaches: a further NOTIFY must NOT deliver ('A' would sit
     * queued ahead of the next response) */
    CK(send_simple(&pl, sl, "UNLISTEN alerts") == A_OK, "unlisten");
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read C unl");
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "UNLISTEN", 8) == 0,
       "unlisten complete tag=%c", g_tag);
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read Z unl");
    CK(g_tag == 'Z', "unlisten ready");
    CK(send_simple(&pn, sn, "NOTIFY alerts, 'after detach'") == A_OK,
       "notify 3");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read C n3");
    CK(g_tag == 'C', "notify3 complete");
    CK(read_frame(pn.cfd, body, sizeof body, &blen) == 0, "read Z n3");
    CK(g_tag == 'Z', "notify3 ready");
    /* the next frame from the listener must be its own SELECT's 'T',
     * proving nothing was delivered after UNLISTEN */
    CK(send_simple(&pl, sl, "SELECT v FROM events WHERE k = 1") == A_OK,
       "probe select");
    CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "read probe");
    CK(g_tag == 'T', "post-unlisten next frame is T, got %c", g_tag);
    for (;;){
        CK(read_frame(pl.cfd, body, sizeof body, &blen) == 0, "drain probe");
        if (g_tag == 'Z') break;
        CK(g_tag == 'D' || g_tag == 'C', "probe frame %c", g_tag);
    }

    a_pgwire_session_free(sl);
    a_pgwire_session_free(sn);
    pair_free(env, &pl);
    pair_free(env, &pn);
    a_env_free(env);
    SEC("LISTEN/NOTIFY: delivery, payload, UNLISTEN detachment");
}

/* ===================== 4. portal streaming + stmt cache ================== */

static int send_parse(Pair* pr, APgwireSession* s, const char* name,
                      const char* sql, u32 nparams){
    u8 msg[1152];
    u32 o = 5;
    msg[0] = 'P';
    u32 nl = (u32)strlen(name);
    memcpy(msg + o, name, nl + 1);
    o += nl + 1;
    u32 ql = (u32)strlen(sql);
    memcpy(msg + o, sql, ql + 1);
    o += ql + 1;
    tb16(msg, o, (u16)nparams);
    o += 2;
    for (u32 i = 0; i < nparams; i++){
        tb32(msg + o, 20);          /* int8 */
        o += 4;
    }
    tb32(msg + 1, o - 1);
    CK(cwrite(pr->cfd, msg, o) == 0, "send parse");
    pump_settle(s);
    return 0;
}

static int send_bind(Pair* pr, APgwireSession* s, const char* portal,
                     const char* stmt){
    u8 msg[128];
    u32 o = 5;
    msg[0] = 'B';
    u32 pl = (u32)strlen(portal);
    u32 sl2 = (u32)strlen(stmt);
    memcpy(msg + o, portal, pl + 1); o += pl + 1;
    memcpy(msg + o, stmt, sl2 + 1);  o += sl2 + 1;
    tb16(msg, o, 0); o += 2;              /* zero param format codes */
    tb32(msg + o, 0); o += 4;             /* zero parameter values */
    tb16(msg, o, 0); o += 2;              /* zero result format codes */
    tb32(msg + 1, o - 1);
    CK(cwrite(pr->cfd, msg, o) == 0, "send bind");
    pump_settle(s);
    return 0;
}

static int send_describe(Pair* pr, APgwireSession* s, char kind,
                         const char* name){
    u8 msg[128];
    u32 o = 5;
    msg[0] = 'D';
    msg[o++] = (u8)kind;
    u32 nl = (u32)strlen(name);
    memcpy(msg + o, name, nl + 1);
    o += nl + 1;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr->cfd, msg, o) == 0, "send describe");
    pump_settle(s);
    return 0;
}

static int send_execute(Pair* pr, APgwireSession* s, const char* portal,
                        u32 max_rows){
    u8 msg[128];
    u32 o = 5;
    msg[0] = 'E';
    u32 pl = (u32)strlen(portal);
    memcpy(msg + o, portal, pl + 1);
    o += pl + 1;
    tb32(msg + o, max_rows);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr->cfd, msg, o) == 0, "send execute");
    pump_settle(s);
    return 0;
}

static int t_portal_stream(void){
    AEnv* env = a_env_sim_new(g_seed, 993);
    CK(env != NULL, "portal env");
    Pair pr;
    APgwireSession* s = NULL;
    CK(trust_connect(env, &pr, &s) == 0, "portal connect");
    u8 body[8192];
    u32 blen;

    /* ---- RowDescription cache: identical bytes on the second Describe ---- */
    CK(send_parse(&pr, s, "st1", "SELECT v FROM events WHERE k = $1", 1) == 0,
       "parse st1");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 1 st1");
    CK(g_tag == '1', "parse ack st1");
    u64 hits0 = g_pgwire_rd_hits, misses0 = g_pgwire_rd_misses;
    CK(send_describe(&pr, s, 'S', "st1") == 0, "describe st1 #1");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read t st1");
    CK(g_tag == 't', "paramdesc st1");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read T st1 #1");
    CK(g_tag == 'T', "rowdesc st1 #1");
    u8 rd1[512];
    u32 rd1_len = blen;
    CK(rd1_len <= sizeof rd1, "rd size");
    memcpy(rd1, body, blen);
    CK(send_describe(&pr, s, 'S', "st1") == 0, "describe st1 #2");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read t st1 2");
    CK(g_tag == 't', "paramdesc st1 2");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read T st1 #2");
    CK(g_tag == 'T' && blen == rd1_len && memcmp(body, rd1, blen) == 0,
       "cached rowdesc identical");
    CK(g_pgwire_rd_hits == hits0 + 1, "rd cache hit counted %llu->%llu",
       (unsigned long long)hits0, (unsigned long long)g_pgwire_rd_hits);
    CK(g_pgwire_rd_misses == misses0 + 1, "rd cache miss counted");

    /* ---- LRU eviction churn: 300 named statements into 256 slots ---- */
    for (u32 batch = 0; batch < 300; batch += 50){
        u8 msg[256];
        char sql[128];
        for (u32 i = 0; i < 50; i++){
            u32 idx = batch + i;
            char name[16];
            snprintf(name, sizeof name, "s%03u", idx);
            snprintf(sql, sizeof sql, "SELECT v FROM events WHERE k = %u",
                     idx % 20 + 1);
            u32 o = 5;
            msg[0] = 'P';
            u32 nl = (u32)strlen(name);
            memcpy(msg + o, name, nl + 1); o += nl + 1;
            u32 ql = (u32)strlen(sql);
            memcpy(msg + o, sql, ql + 1); o += ql + 1;
            tb16(msg, o, 0); o += 2;
            tb32(msg + 1, o - 1);
            CK(cwrite(pr.cfd, msg, o) == 0, "churn parse %u", idx);
        }
        pump_settle(s);
        for (u32 i = 0; i < 50; i++){
            CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0,
               "churn ack %u", batch + i);
            CK(g_tag == '1', "churn parse ack %u", batch + i);
        }
    }
    /* s000 was evicted by LRU: Describe must report 26000 */
    CK(send_describe(&pr, s, 'S', "s000") == 0, "describe evicted");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read E evicted");
    CK(g_tag == 'E' && memmem(body, blen, "26000", 5) != NULL,
       "evicted statement error tag=%c", g_tag);
    /* Sync clears the error's skip-until-sync state */
    u8 syncmsg[5] = { 'S', 0, 0, 0, 4 };
    CK(cwrite(pr.cfd, syncmsg, 5) == 0, "sync after eviction");
    pump_settle(s);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z evicted");
    CK(g_tag == 'Z', "eviction ready");
    /* s299 is resident: Describe compiles and serves */
    CK(send_describe(&pr, s, 'S', "s299") == 0, "describe resident");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read t resident");
    CK(g_tag == 't', "resident paramdesc");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read T resident");
    CK(g_tag == 'T', "resident rowdesc");

    /* ---- portal streaming: 20 rows in 4 rounds of max_rows=5, the query
     * executed exactly once (g_pgwire_exec_runs delta == 1) ---- */
    CK(send_parse(&pr, s, "", "SELECT * FROM events ORDER BY k ASC", 0) == 0,
       "parse portal stmt");
    CK(send_bind(&pr, s, "", "") == 0, "bind portal");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 1 portal");
    CK(g_tag == '1', "parse ack portal");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 2 portal");
    CK(g_tag == '2', "bind ack portal");

    u64 runs0 = g_pgwire_exec_runs, replay0 = g_pgwire_portal_replays;
    u64 want_k = 1;
    for (int round = 0; round < 4; round++){
        CK(send_execute(&pr, s, "", 5) == 0, "execute round %d", round);
        for (int r = 0; r < 5; r++){
            CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0,
               "read D r%d.%d", round, r);
            CK(g_tag == 'D' && body[0] == 0 && body[1] == 2,
               "row shape r%d.%d tag=%c", round, r, g_tag);
            char ktxt[24], vtxt[24];
            snprintf(ktxt, sizeof ktxt, "%llu", (unsigned long long)want_k);
            snprintf(vtxt, sizeof vtxt, "%llu",
                     (unsigned long long)(want_k * 3));
            u32 klen = rb32(body + 2);
            CK(klen == strlen(ktxt) && memcmp(body + 6, ktxt, klen) == 0,
               "k r%d.%d got %.*s", round, r, (int)klen, (char*)body + 6);
            u32 vlen = rb32(body + 6 + klen);
            CK(vlen == strlen(vtxt) &&
               memcmp(body + 10 + klen, vtxt, vlen) == 0,
               "v r%d.%d", round, r);
            want_k++;
        }
        if (round < 3){
            CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0,
               "read s r%d", round);
            CK(g_tag == 's' && blen == 0, "suspended r%d tag=%c", round,
               g_tag);
        } else {
            CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0,
               "read C r3");
            CK(g_tag == 'C' && blen == 9 && memcmp(body, "SELECT 5", 8) == 0,
               "final complete tag=%c", g_tag);
        }
    }
    CK(want_k == 21, "rows delivered %llu", (unsigned long long)(want_k - 1));
    CK(g_pgwire_exec_runs == runs0 + 1,
       "portal executed once: runs %llu -> %llu",
       (unsigned long long)runs0, (unsigned long long)g_pgwire_exec_runs);
    CK(g_pgwire_portal_replays == replay0 + 15,
       "replays %llu -> %llu", (unsigned long long)replay0,
       (unsigned long long)g_pgwire_portal_replays);
    CK(cwrite(pr.cfd, syncmsg, 5) == 0, "final sync");
    pump_settle(s);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z final");
    CK(g_tag == 'Z' && body[0] == 'I', "portal final ready");

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("portal: 20 rows/4 rounds, one execution; rd cache; LRU churn");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0xA11E;

    if (cluster_setup()) goto done;
    if (t_pool_stress()) goto done;
    if (t_copy_roundtrip()) goto done;
    if (t_listen_notify()) goto done;
    if (t_portal_stream()) goto done;
    cluster_teardown();

done:
    printf("test_pgwire_prod: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

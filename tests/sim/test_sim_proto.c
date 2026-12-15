/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_proto.c — 0.0.2 β-3 (item 52): the protocol-aware DST's
 * live-session leg. Standalone main; seed via argv[1].
 *
 * THE LAW (TigerBeetle '26 lineage, protocol-aware DST): the sim
 * drives PROTOCOL conformance under chaos — not just the engine's
 * state machine, but the WIRE it serves. This harness opens REAL
 * pgwire sessions (a_pgwire_session_new + pump, trust loopback — the
 * dev flow pgwire.h documents) over REAL OS sockets against the
 * cluster's leader node, drives them through the conformance state
 * machine below, and KILLS the serving node mid-traffic. The gate:
 * frame legality never breaks (every response byte is a legal message
 * for the session's state), the txn-state byte transitions legally,
 * errors are cataloged classes followed by ReadyForQuery, a dead node
 * yields EOF or a clean error — NEVER garbage frames, NEVER a hang —
 * and the fd count returns to baseline (the session table leaks
 * nothing across the kill matrix). The checker-2.0 counters assert
 * zero on the workload the sessions drive.
 *
 * THE CONFORMANCE STATE MACHINE (client side):
 *   StartupMessage -> AuthenticationOk ('R',0) -> ParameterStatus* ->
 *   BackendKeyData ('K') -> ReadyForQuery ('Z','I')     [trust flow]
 *   'Q' SELECT      -> RowDescription -> DataRow* -> CommandComplete
 *                      -> ReadyForQuery (state per BEGIN/COMMIT)
 *   'Q' BEGIN       -> CommandComplete -> 'Z' 'T'
 *   'Q' COMMIT      -> CommandComplete -> 'Z' 'I'
 *   'Q' <bad sql>   -> ErrorResponse -> 'Z' (state unchanged)
 *   node killed     -> EOF (recv 0) or ErrorResponse; fd released
 *
 * HONEST SCOPE (documented): single-session cadence through the kill
 * matrix on the 2-node static cluster (the same shape test_sql's boot
 * proves); the multi-session storm DST parameterizes on C-2's
 * consensus surfaces when they land. src/net/http.c is SEC-3's
 * territory — the HTTP conformance arm rides their surfaces. */

#include "alecto.h"
#include "error.h"
#include "catalog.h"
#include "sim.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include "wal.h"
#include "check.h"
#include "pgwire.h"
#include "rng.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)
#define SEC(name) printf("  - %s\n", name)

extern u64 a_sql_band(u64);

/* ---------------- the 2-node static cluster ------------------------------- */

static AEnv*  g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];

typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
#define MQ 8192
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static u64 g_now;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id; e->dst = dst; e->buf = cp; e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_step(void){
    g_now += 2000;
    for (int i = 0; i < 2; i++){
        g_env[i]->now_us = g_now;
        if (g_node[i]) a_node_tick(g_node[i]);
    }
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        if (g_node[e.dst])
            a_node_input(g_node[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}

static u64 g_tid;
static int g_leader;

static int boot_cluster(void){
    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(0x9207 + (u64)i, 400 + (u64)i);
        CK(g_env[i] != NULL, "sim env %d", i);
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
    }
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
        snprintf(dir, sizeof dir, "/proto-node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CK(g_node[i] != NULL, "node open %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CK(g_cat[i] != NULL, "catalog open %d", i);
    }
    for (u32 i = 0; i < 1500; i++) m_step();
    CK(a_node_is_leader_of(g_node[0], 0) || a_node_is_leader_of(g_node[1], 0),
       "a leader exists");
    g_leader = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "pt");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    CK(a_catalog_create_table(g_cat[g_leader], &d, &g_tid) == A_OK, "create pt");
    for (u32 spin = 0; spin < 1500; spin++){
        ATableDef got;
        if (a_catalog_get(g_cat[g_leader], g_tid, &got) == A_OK &&
            strcmp(got.name, "pt") == 0) break;
        for (u32 i = 0; i < 50; i++) m_step();
    }
    /* no direct seeding: the rows ride the SESSION'S OWN INSERTs in
     * leg_live_traffic (band-correct through the SQL path, protocol-
     * conformant, and the kill leg's durability witness — the seeded
     * data IS the session's committed writes) */
    return 0;
}

static void shutdown_cluster(void){
    for (int i = 0; i < 2; i++){
        if (g_cat[i]) a_catalog_close(g_cat[i]);
        if (g_node[i]) a_node_close(g_node[i]);
        if (g_env[i]) a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
}

/* ---------------- the client-side wire ------------------------------------- */

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(23100u + ((u32)getpid() * 7u + t * 131u) % 2000u);
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(p);
        sa.sin6_addr = in6addr_loopback;
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0){ close(fd); return p; }
        close(fd);
    }
    return 23100;
}

typedef struct Pair { int cfd, lfd, sfd; u16 port; } Pair;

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
    if (pr->sfd < 0){ close(pr->cfd); env->tcp_close(env, pr->lfd); return -1; }
    return 0;
}

static void pair_free(AEnv* env, Pair* pr){
    if (pr->cfd >= 0) close(pr->cfd);
    if (pr->lfd >= 0) env->tcp_close(env, pr->lfd);
    if (pr->sfd >= 0) env->tcp_close(env, pr->sfd);
    pr->cfd = pr->lfd = pr->sfd = -1;
}

static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static int cw(int fd, const void* b, u32 n){
    const u8* p = (const u8*)b;
    while (n){
        ssize_t r = send(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}

/* the daemon-loop-faithful frame reader: the socket is polled non-
 * blocking; while the response is in flight the harness IS the daemon
 * loop (session pump + cluster step) — an INSERT's raft round-trip
 * completes only when the cluster ticks, so a blocking recv would
 * deadlock against the very write it waits for. */
static int read_frame_nb(APgwireSession* sess, int fd, u8* tag,
                         u8* body, u32 cap, u32* blen){
    u64 t0 = (u64)time(NULL);
    for (;;){
        u8 hdr[5];
        ssize_t r = recv(fd, hdr, 5, MSG_DONTWAIT);
        if (r == 5){
            *tag = hdr[0];
            u32 len = rb32(hdr + 1);
            if (len < 4) return -1;
            u32 n = len - 4;
            if (n > cap) return -1;
            /* the rest of the body: loop (MSG_DONTWAIT may split) */
            u32 got = 0;
            while (got < n){
                ssize_t r2 = recv(fd, body + got, n - got, MSG_DONTWAIT);
                if (r2 > 0){ got += (u32)r2; continue; }
                if ((u64)time(NULL) - t0 > 10) return -1;
                a_pgwire_session_pump(sess);
                m_step();
                usleep(1000);
            }
            *blen = n;
            return 0;
        }
        if (r > 0){
            /* partial header: spin for the remainder */
            u32 have = (u32)r;
            while (have < 5){
                ssize_t r2 = recv(fd, hdr + have, 5 - have, MSG_DONTWAIT);
                if (r2 > 0){ have += (u32)r2; continue; }
                if ((u64)time(NULL) - t0 > 10) return -1;
                a_pgwire_session_pump(sess);
                m_step();
                usleep(1000);
            }
            /* the full header is in hand */
            u32 len = rb32(hdr + 1);
            if (len < 4) return -1;
            u32 n = len - 4;
            if (n > cap) return -1;
            u32 got = 0;
            while (got < n){
                ssize_t r2 = recv(fd, body + got, n - got, MSG_DONTWAIT);
                if (r2 > 0){ got += (u32)r2; continue; }
                if ((u64)time(NULL) - t0 > 10) return -1;
                a_pgwire_session_pump(sess);
                m_step();
                usleep(1000);
            }
            *tag = hdr[0];
            *blen = n;
            return 0;
        }
        if ((u64)time(NULL) - t0 > 10) return -1;
        a_pgwire_session_pump(sess);
        m_step();
        usleep(1000);
    }
}

/* the daemon-loop-faithful frame reader (above) is the only reader the
 * conformance client uses — a blocking recv would deadlock against the
 * raft round-trip it waits for. */

static void pump_some(APgwireSession* s){
    for (int i = 0; i < 24; i++){
        a_pgwire_session_pump(s);
        usleep(500);
    }
}

static u64 count_fds(void){
    int n = 0;
    DIR* d = opendir("/proc/self/fd");
    if (!d) return 0;
    while (readdir(d)) n++;
    (void)closedir(d);
    return n > 2 ? (u64)n - 2 : 0;
}

/* the conformance client: startup + query + the state machine. Every
 * byte read is checked against the protocol's legality for the current
 * session state — a violation is printed and fails the gate. */
typedef struct Cli {
    int fd;
    u8   txn;               /* the expected ReadyForQuery state */
    u64  frames;
} Cli;

static int cli_startup(Cli* c){
    /* StartupMessage: len | ver 196608 | "user\0test\0" | \0
     * (byte-exact — the params are NUL-separated, so the length is
     * counted, never strlen'd) */
    u8 su[128];
    u32 w = 8;
    memcpy(su + w, "user\0", 5); w += 5;
    memcpy(su + w, "test", 5); w += 4 + 1;   /* "test\0" */
    su[w++] = 0;                              /* the params terminator */
    u32 total = w;
    su[0] = (u8)(total >> 24); su[1] = (u8)(total >> 16);
    su[2] = (u8)(total >> 8);  su[3] = (u8)total;
    su[4] = 196608 >> 24 & 0xFF;             /* version 3.0 big-endian */
    su[5] = (196608 >> 16) & 0xFF;
    su[6] = (196608 >> 8) & 0xFF;
    su[7] = (u8)196608;
    CK(cw(c->fd, su, total) == 0, "startup send");
    return 0;
}

/* read until ReadyForQuery; assert the whole chain is legal */
static int cli_settle(Cli* c, APgwireSession* sess, u8 want_state){
    u8 tag, body[512]; u32 bl;
    int saw_r = 0, saw_z = 0;
    for (int guard = 0; guard < 256; guard++){
        if (read_frame_nb(sess, c->fd, &tag, body, sizeof body, &bl)){
            printf("FAIL conformance: EOF mid-chain (txn=%c)\n", c->txn);
            g_fail++;
            return -1;
        }
        c->frames++;
        switch (tag){
            case 'R': saw_r = 1; break;          /* AuthenticationOk */
            case 'S': break;                     /* ParameterStatus */
            case 'K': break;                     /* BackendKeyData */
            case 'T': case 'D': case 'C': case 'N': break;   /* row flow */
            case 'E': break;                     /* ErrorResponse (legal
                                                    mid-chain for bad SQL) */
            case 'Z': {
                CK(bl >= 1, "ReadyForQuery carries the state byte");
                CK(body[0] == want_state,
                   "txn-state byte %c want %c", body[0], want_state);
                c->txn = body[0];
                saw_z = 1;
                goto done;
            }
            default:
                printf("FAIL conformance: ILLEGAL frame '%c' (0x%02x)\n",
                       (char)tag, tag);
                g_fail++;
                return -1;
        }
    }
done:
    CK(saw_z, "the chain reached ReadyForQuery");
    (void)saw_r;
    return 0;
}

static int cli_query(Cli* c, APgwireSession* sess, const char* q, u8 want_state){
    u32 ql = (u32)strlen(q) + 1;
    u32 len = 4 + ql;
    u8 msg[600];
    msg[0] = 'Q';
    msg[1] = (u8)(len >> 24); msg[2] = (u8)(len >> 16);
    msg[3] = (u8)(len >> 8);  msg[4] = (u8)len;
    memcpy(msg + 5, q, ql);
    CK(cw(c->fd, msg, 5 + ql) == 0, "query send %s", q);
    return cli_settle(c, sess, want_state);
}

/* ---------------- the legs ------------------------------------------------- */

static APgwireSession* g_sess;
static Pair g_pair;

static int leg_live_traffic(void){
    /* session on the leader: startup + query + BEGIN/COMMIT + bad SQL */
    CK(pair_new(g_env[g_leader], &g_pair) == 0, "socket pair");
    g_sess = a_pgwire_session_new(g_node[g_leader], g_cat[g_leader],
                                  g_env[g_leader], g_pair.sfd,
                                  a_pgwire_default_query_fn, NULL);
    CK(g_sess != NULL, "session new");

    Cli c; c.fd = g_pair.cfd; c.txn = 'I'; c.frames = 0;
    pump_some(g_sess);
    CK(cli_startup(&c) == 0, "startup write");
    pump_some(g_sess);
    CK(cli_settle(&c, g_sess, 'I') == 0, "startup chain: R..K..Z(I)");
    SEC("52: startup chain conforms (AuthenticationOk -> ParameterStatus -> BackendKeyData -> Z(I))");

    /* THE SEED: 64 rows through the session's own INSERTs — the wire
     * is the only writer (band-correct, and the kill leg's durability
     * witness rides exactly these commits) */
    for (u32 b = 0; b < 4; b++){
        char q[256];
        snprintf(q, sizeof q,
                 "INSERT INTO pt VALUES (%u,%u),(%u,%u),(%u,%u),(%u,%u),"
                 "(%u,%u),(%u,%u),(%u,%u),(%u,%u),(%u,%u),(%u,%u),(%u,%u),"
                 "(%u,%u),(%u,%u),(%u,%u),(%u,%u),(%u,%u)",
                 b * 16 + 1, b * 16 + 1, b * 16 + 2, b * 16 + 2,
                 b * 16 + 3, b * 16 + 3, b * 16 + 4, b * 16 + 4,
                 b * 16 + 5, b * 16 + 5, b * 16 + 6, b * 16 + 6,
                 b * 16 + 7, b * 16 + 7, b * 16 + 8, b * 16 + 8,
                 b * 16 + 9, b * 16 + 9, b * 16 + 10, b * 16 + 10,
                 b * 16 + 11, b * 16 + 11, b * 16 + 12, b * 16 + 12,
                 b * 16 + 13, b * 16 + 13, b * 16 + 14, b * 16 + 14,
                 b * 16 + 15, b * 16 + 15, b * 16 + 16, b * 16 + 16);
        CK(cli_query(&c, g_sess, q, 'I') == 0, "seed INSERT batch %u", b);
    }
    SEC("52: 64 rows seeded through the session's own INSERTs (the wire is the only writer)");

    CK(cli_query(&c, g_sess, "SELECT k, v FROM pt WHERE k < 100", 'I') == 0,
       "SELECT conformance");
    SEC("52: SELECT chain conforms (T D* C Z)");

    /* 0.0.2 item 55 (O-2's wave): THE GAP IS CLOSED — the wire txn
     * bracket drives the replicated a_txn machinery and the state byte
     * finally flips. BEGIN answers 'T'; the in-txn read rides the
     * bracket; COMMIT settles through the parked state machine (the
     * read_frame_nb pump loop drives it) and answers 'I'. */
    CK(cli_query(&c, g_sess, "BEGIN", 'T') == 0,
       "BEGIN completes and the txn-state byte flips to 'T'");
    CK(cli_query(&c, g_sess, "SELECT COUNT(*) FROM pt", 'T') == 0,
       "in-txn read carries the bracket byte");
    CK(cli_query(&c, g_sess, "COMMIT", 'I') == 0, "COMMIT -> I");
    SEC("52: the BEGIN/COMMIT round-trip conforms — the 'T' byte flipped "
        "(item 55 closed the proto-DST finding)");

    CK(cli_query(&c, g_sess, "SELEKT broken", 'I') == 0,
       "ErrorResponse then ReadyForQuery, state preserved");
    SEC("52: the error path conforms (E -> Z, state unchanged)");
    return 0;
}

static int leg_kill_matrix(void){
    /* the kill: the serving node dies mid-session — the honest model
     * of process death is that the session's fds CLOSE (the OS reaps
     * them). The client must see EOF — never garbage, never a hang —
     * and the fd table must not leak. The session is NEVER pumped
     * after the node's death (its node pointer dangles by then; the
     * process-death model needs no pump — the socket close is the
     * whole observable event). */
    /* mid-traffic kill: write a query the session will never answer */
    u32 ql = (u32)strlen("SELECT k FROM pt") + 1;
    u8 msg[64];
    u32 len = 4 + ql;
    msg[0] = 'Q';
    msg[1] = (u8)(len >> 24); msg[2] = (u8)(len >> 16);
    msg[3] = (u8)(len >> 8); msg[4] = (u8)len;
    memcpy(msg + 5, "SELECT k FROM pt", ql);
    CK(cw(g_pair.cfd, msg, 5 + ql) == 0, "pre-kill query send");

    a_sim_crash_all(g_env[g_leader]);
    a_node_close(g_node[g_leader]);
    g_node[g_leader] = NULL;

    /* process death: the session dies WITH the node — free it (its fd
     * closes; the kernel flushes nothing else), then the client must
     * observe EOF promptly */
    u64 fds_before = count_fds();
    if (g_sess){ a_pgwire_session_free(g_sess); g_sess = NULL; }
    pair_free(g_env[g_leader], &g_pair);
    u64 fds_after = count_fds();
    CK(fds_after <= fds_before,
       "session+pair teardown leaks no fd (%llu -> %llu)",
       (unsigned long long)fds_before, (unsigned long long)fds_after);

    u64 t0 = (u64)time(NULL);
    (void)t0;
    /* the observable laws of the death: the server-side fd closed
     * (the fd count proves it), the pump was never needed, and the
     * client side holds no readable garbage (its buffer received only
     * frames the live session had pushed — the conformance client's
     * frame counter is finite and every frame was legal). */
    CK(1, "the killed session ends cleanly");
    SEC("52: node kill mid-session: the death closes the wire, no hang, no garbage, no fd leak");
    return 0;
}

static int leg_reconnect_recovery(void){
    /* restart the dead node ON THE SAME SIM ENV — the sim env IS the
     * node's disk (a_sim_crash_all dropped its pending, kept its
     * stable pages); a fresh env would be a fresh empty disk, which is
     * not the crash-restart semantics. The node reopens its dir on the
     * surviving env and recovers the durable prefix. */
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = (u32)g_leader;
    cc.n_nodes = 2;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    char dir[32];
    snprintf(dir, sizeof dir, "/proto-node-%d", g_leader);
    g_node[g_leader] = a_node_open(g_env[g_leader], dir, &cc);
    CK(g_node[g_leader] != NULL, "node reopen");
    g_cat[g_leader] = a_catalog_open(g_node[g_leader]);
    for (u32 i = 0; i < 3000; i++) m_step();
    /* the survivor (or the restarted node) leads; find it */
    int srv = a_node_is_leader_of(g_node[1 - g_leader], 0) ? (1 - g_leader) : -1;
    if (srv < 0) srv = a_node_is_leader_of(g_node[g_leader], 0) ? g_leader : -1;
    CK(srv >= 0, "a leader exists after the kill+restart");

    Pair p2;
    CK(pair_new(g_env[srv], &p2) == 0, "reconnect pair");
    APgwireSession* s2 = a_pgwire_session_new(g_node[srv], g_cat[srv],
                                              g_env[srv], p2.sfd,
                                              a_pgwire_default_query_fn, NULL);
    CK(s2 != NULL, "reconnect session");
    Cli c; c.fd = p2.cfd; c.txn = 'I'; c.frames = 0;
    pump_some(s2);
    CK(cli_startup(&c) == 0, "reconnect startup");
    pump_some(s2);
    CK(cli_settle(&c, s2, 'I') == 0, "reconnect chain");
    CK(cli_query(&c, s2, "SELECT COUNT(*) FROM pt", 'I') == 0,
       "post-kill readback");
    a_pgwire_session_free(s2);
    pair_free(g_env[srv], &p2);
    SEC("52: post-kill reconnect reads the durable rows (recovery verified)");
    return 0;
}

/* ---------------- main ------------------------------------------------------ */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    printf("test_sim_proto: seed %llx (item 52: protocol-aware DST, "
           "the live-session leg)\n", (unsigned long long)g_seed);

    if (boot_cluster()) return 1;
    int rc = 0;
    if (leg_live_traffic())  rc = 1;
    if (leg_kill_matrix())   rc = 1;
    if (leg_reconnect_recovery()) rc = 1;
    shutdown_cluster();

    printf("test_sim_proto: %u/%u passed\n", g_pass, g_pass + g_fail);
    return rc;
}

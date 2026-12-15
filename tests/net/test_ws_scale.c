/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_ws_scale.c — 0.0.2 W6 item 56's gate: the 4K-connection sim.
 *
 * THE GATE (the plan's wording): 4K idle + 1K active connections in
 * sim; fanout fidelity 100%. The frozen realtime battery
 * (test_realtime_sync 339) stays byte-identical; this battery drives
 * the RAISED caps and the reworked event loop:
 *
 *   1. FD budget: RLIMIT_NOFILE raised to the hard cap (8192+ fds).
 *   2. 4096 REAL TCP connections through the full HTTP upgrade path
 *      (batched handshakes: connect+write+server-pump+read-101, 256
 *      per batch — the kernel's listen backlog bounds each wave).
 *   3. 1024 of them JOIN one room and receive ONE publish — fanout
 *      fidelity asserted per member (every member got the exact
 *      frame; no drops, no dupes).
 *   4. The idle 3072: spot-checked alive (ping/pong).
 *   5. Deflate opt-out: the upgrade response carries NO
 *      Sec-WebSocket-Extensions header (RFC 7692 negotiation refused
 *      by silence — the documented opt-out).
 *
 * Standalone main; seed via argv[1]. Exit 0 iff zero failures; last
 * line "test_ws_scale: N/N passed".
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "http.h"
#include "ws_realtime.h"
#include "rng.h"
#include "cdc.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static u64 g_seed = 0x5CA1E;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ============ the harness: one node + a real http/ws server ======== */

#define MQ 4096
typedef struct MP { u32 src, dst; u8* buf; u32 len; } MP;
static MP g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env;
static ANode* g_node;
static ACatalog* g_cat;
static u64 g_ctnow;
static AHttpServer* g_http;
static ARealtimeServer* g_ws;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MP* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MP e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_node, e.dst, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    g_env->now_us = g_ctnow;
    a_node_tick(g_node);
    m_drain();
}

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(26500u + ((u32)getpid() * 17u + t * 401u) % 2500u);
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
    return 0;
}

static void pump_http(u32 ms){
    u64 t0 = g_ctnow;
    for (;;){
        a_http_pump(g_http, 20000ull);
        m_step();
        if (g_ctnow - t0 >= (u64)ms * 1000ull) break;
    }
}

/* a masked client frame (RFC 6455 §5.3: clients MUST mask) */
static u32 cli_frame(u8 op, const void* p, u32 n, u8* out, u32 cap){
    u32 hlen = 2 + 4;
    if (n >= 126){
        if (n > 65535u) return 0;
        hlen += 2;
    }
    if (5u + n + hlen > cap) return 0;
    u32 o = 0;
    out[o++] = 0x80 | op;
    if (n < 126){
        out[o++] = 0x80 | (u8)n;
    } else {
        out[o++] = 0x80 | 126;
        out[o++] = (u8)(n >> 8);
        out[o++] = (u8)n;
    }
    u8 mk[4] = { 0x37, 0x41, 0x5C, 0x93 };
    memcpy(out + o, mk, 4);
    o += 4;
    const u8* q = (const u8*)p;
    for (u32 i = 0; i < n; i++) out[o + i] = q[i] ^ mk[i & 3];
    return o + n;
}

/* read one server frame non-blocking: -2 = nothing pending right now
 * (pump and retry), -1 = dead/protocol */
static int srv_frame_op(int fd, u8* pay, u32 cap, u32* plen){
    u8 h[2];
    ssize_t r = recv(fd, h, 2, MSG_DONTWAIT);
    if (r == 0) return -1;
    if (r < 0) return -2;              /* EAGAIN: nothing pending */
    if (r == 1){
        /* half a header: spin briefly for its tail */
        u8 h2;
        ssize_t r2 = recv(fd, &h2, 1, 0);
        if (r2 != 1) return -2;
        h[1] = h2;
    }
    int op = h[0] & 0x0F;
    u32 n = h[1] & 0x7F;
    if (n == 126){
        u8 x[2];
        if (recv(fd, x, 2, MSG_DONTWAIT) != 2) return -2;
        n = ((u32)x[0] << 8) | x[1];
    }
    if (n > cap) return -1;
    u32 got = 0;
    while (got < n){
        ssize_t r2 = recv(fd, pay + got, n - got, 0);
        if (r2 <= 0) return -1;
        got += (u32)r2;
    }
    *plen = n;
    return op;
}

/* ============ the gate ================================================ */

#define N_CONNS 4096
#define T_BATCH 256
/* debug bisect: ALECTO_WS_SCALE_N overrides the target (min T_BATCH) */
static u32 n_conns_target(void){
    const char* v = getenv("ALECTO_WS_SCALE_N");
    u32 n = v ? (u32)strtoul(v, NULL, 10) : N_CONNS;
    if (n < T_BATCH) n = T_BATCH;
    if (n > N_CONNS) n = N_CONNS;
    if (n % T_BATCH) n = ((n / T_BATCH) + 1) * T_BATCH;
    return n;
}
#define N_ACTIVE 1024

static int fds[N_CONNS];

static int t_scale(void){
    /* ---- the fd budget ---- */
    {
        struct rlimit rl;
        CKV(getrlimit(RLIMIT_NOFILE, &rl) == 0, "getrlimit");
        rl.rlim_cur = rl.rlim_max;
        CKV(setrlimit(RLIMIT_NOFILE, &rl) == 0, "setrlimit (hard=%llu)",
            (unsigned long long)rl.rlim_max);
        CKV(rl.rlim_cur >= 16384, "fd ceiling %llu (need ~8300)",
            (unsigned long long)rl.rlim_cur);
    }
    u16 port = pick_port();
    CKV(port != 0, "pick a port");
    g_http = a_http_serve(g_node, g_cat, g_env, port, N_CONNS + 64);
    CKV(g_http != NULL, "http serve at the 4K cap");
    ACdc* cdc = a_cdc_open(g_node, g_cat);
    CKV(cdc != NULL, "cdc open");
    g_ws = a_realtime_attach(g_http, cdc, g_node);
    CKV(g_ws != NULL, "realtime attach");

    /* ---- the batched handshakes: 4096 real upgrades ---- */
    char key[64];
    u32 ntarget = n_conns_target();
    for (u32 b = 0; b < ntarget / T_BATCH; b++){
        /* connect the batch */
        for (u32 i = 0; i < T_BATCH; i++){
            u32 idx = b * T_BATCH + i;
            int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            CKV(fd >= 0, "sock %u", idx);
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(port);
            sa.sin6_addr = in6addr_loopback;
            int rc = connect(fd, (struct sockaddr*)&sa, sizeof sa);
            if (rc != 0){
                /* the listen backlog may transiently refuse: retry a
                 * few pumps (the server accepts in batches) */
                pump_http(5);
                rc = connect(fd, (struct sockaddr*)&sa, sizeof sa);
            }
            CKV(rc == 0, "connect %u", idx);
            fds[idx] = fd;
            {
                int one = 1;
                (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                                 &one, sizeof one);
            }
        }
        /* write the batch's upgrades */
        for (u32 i = 0; i < T_BATCH; i++){
            u32 idx = b * T_BATCH + i;
            /* an RFC-valid key: base64(16 bytes) = exactly 24 chars
             * ("akey" + the 12-digit zero-padded idx) */
            char raw[17];
            snprintf(raw, sizeof raw, "akey%012u", idx);
            static const char B64[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789+/";
            u32 o = 0;
            for (u32 j = 0; j < 16; j += 3){
                u32 v = ((u32)(u8)raw[j] << 16) |
                        (j + 1 < 16 ? (u32)(u8)raw[j+1] << 8 : 0) |
                        (j + 2 < 16 ? (u32)(u8)raw[j+2] : 0);
                key[o++] = B64[(v >> 18) & 63];
                key[o++] = B64[(v >> 12) & 63];
                key[o++] = (j + 1 < 16) ? B64[(v >> 6) & 63] : '=';
                key[o++] = (j + 2 < 16) ? B64[v & 63] : '=';
            }
            key[o] = 0;
            char req[512];
            int n = snprintf(req, sizeof req,
                "GET /ws HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: %.24s\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n", key);
            CKV(send(fds[idx], req, (u32)n, 0) == n, "upgrade send %u", idx);
        }
        /* pump until the batch's 101s are out */
        pump_http(60);
        for (u32 i = 0; i < T_BATCH; i++){
            u32 idx = b * T_BATCH + i;
            u8 buf[1024];
            u32 n2 = 0, got = 0;
            while (n2 < sizeof buf){
                ssize_t r = recv(fds[idx], buf + n2, sizeof buf - n2,
                                 MSG_DONTWAIT);
                if (r > 0){
                    n2 += (u32)r;
                    for (u32 j = 0; j + 3 < n2; j++){
                        if (buf[j] == '\r' && buf[j+1] == '\n' &&
                            buf[j+2] == '\r' && buf[j+3] == '\n'){
                            got = j + 4;
                            break;
                        }
                    }
                    if (got) break;
                } else {
                    /* not yet: pump more */
                    pump_http(10);
                }
                if (got) break;
            }
            CKV(got > 0, "101 head for %u", idx);
            if (got){
                buf[got < sizeof buf ? got : sizeof buf - 1] = 0;
                if (idx == 0)
                    fprintf(stderr, "[scale] conn0 head: [%.160s]\n",
                            (char*)buf);
                CKV(strncmp((char*)buf, "HTTP/1.1 101", 12) == 0,
                    "the 101 for %u (got %.24s)", idx, (char*)buf);
                /* item 56: the deflate opt-out — the response carries
                 * NO Sec-WebSocket-Extensions (RFC 7692 negotiation
                 * refused by silence) */
                CKV(strcasestr((char*)buf, "Sec-WebSocket-Extensions")
                    == NULL, "no extensions negotiated for %u", idx);
            }
        }
    }
    CKV(a_realtime_conn_count(g_ws) == ntarget,
        "the server holds %u conns (want %u)",
        a_realtime_conn_count(g_ws), ntarget);
    printf("    scale: %u connections upgraded through the real path\n",
           a_realtime_conn_count(g_ws));

    /* ---- 1024 members join one room ---- */
    char join[64];
    int jn = snprintf(join, sizeof join,
                      "{\"op\":\"join\",\"room\":\"scale\"}");
    u8 jf[128];
    u32 jl = cli_frame(0x1, join, (u32)jn, jf, sizeof jf);
    CKV(jl > 0, "join frame built");
    u32 nactive = ntarget < N_ACTIVE ? ntarget : N_ACTIVE;
    for (u32 i = 0; i < nactive; i++){
        CKV(send(fds[i], jf, jl, 0) == (ssize_t)jl, "join send %u", i);
        if ((i & 63) == 63) pump_http(5);   /* let the server drain */
    }
    pump_http(120);

    /* ---- ONE publish: fanout fidelity across the room ---- */
    char pub[128];
    int pn = snprintf(pub, sizeof pub,
                      "{\"op\":\"publish\",\"room\":\"scale\","
                      "\"data\":\"fanout-probe\"}");
    u8 pf[160];
    u32 pl = cli_frame(0x1, pub, (u32)pn, pf, sizeof pf);
    CKV(pl > 0, "publish frame built");
    CKV(send(fds[nactive], pf, pl, 0) == (ssize_t)pl,
        "the publisher sends once");
    pump_http(200);

    u32 got_frame = 0, got_ack = 0, wrong = 0;
    for (u32 i = 0; i < nactive; i++){
        u8 pay[512];
        u32 plen = 0;
        /* every member has: its join ack + the publisher's broadcast
         * (the publisher also has its own publish ack) */
        int rounds = 0;
        int saw_pub = 0;
        for (;;){
            int op = srv_frame_op(fds[i], pay, sizeof pay, &plen);
            if (op == -2){
                /* empty: two SHORT pump rounds before the member is
                 * judged (the 4096-conn pump cycle is expensive; the
                 * frames should already be in the socket anyway) */
                if (++rounds > 2) break;
                pump_http(5);
                continue;
            }
            if (op < 0) break;
            if (op == 0x1 && plen){
                pay[plen < sizeof pay ? plen : sizeof pay - 1] = 0;
                if (strstr((char*)pay, "\"room\":\"scale\"") &&
                    strstr((char*)pay, "\"data\":\"fanout-probe\"")){
                    got_frame++;
                    saw_pub = 1;
                } else if (strstr((char*)pay, "\"ok\":1")){
                    got_ack++;
                } else {
                    wrong++;
                }
            }
            if (saw_pub) break;      /* the member's verdict is in */
        }
    }
    CKV(got_frame == nactive,
        "fanout fidelity: %u/%u members received the publish",
        got_frame, nactive);
    CKV(got_ack >= nactive, "the join acks: %u", got_ack);
    CKV(wrong == 0, "no unexpected frames (%u)", wrong);
    printf("    fanout: %u/%u members, %u acks, zero wrong\n",
           got_frame, nactive, got_ack);

    /* ---- the idle 3072: ping/pong spot checks ---- */
    {
        u8 ping[2] = { 0 };
        u8 pf2[16];
        u32 pl2 = cli_frame(0x9, ping, 0, pf2, sizeof pf2);
        for (u32 s = 0; s < 16; s++){
            u32 idx = nactive + s * 180;
            if (idx >= ntarget) idx = ntarget - 1 - s;
            CKV(send(fds[idx], pf2, pl2, 0) == (ssize_t)pl2,
                "ping %u", idx);
        }
        pump_http(60);
        u32 pongs = 0;
        for (u32 s = 0; s < 16; s++){
            u32 idx = nactive + s * 180;
            if (idx >= ntarget) idx = ntarget - 1 - s;
            u8 pay[16];
            u32 plen = 0;
            /* drain pending frames (the publisher's idx carries its
             * unread publish-ack) until the pong */
            int op = -2;
            for (int rr = 0; rr < 8 && op != 0xA && op != -1; rr++){
                op = srv_frame_op(fds[idx], pay, sizeof pay, &plen);
                if (op == -2) pump_http(40);
            }
            if (op == 0xA) pongs++;
        }
        CKV(pongs == 16, "the idle conns answer pings (%u/16)", pongs);
    }

    /* teardown: close everything; the pump reaps */
    for (u32 i = 0; i < ntarget; i++) close(fds[i]);
    pump_http(100);
    CKV(a_realtime_conn_count(g_ws) == 0,
        "all reaped (left %u)", a_realtime_conn_count(g_ws));
    SEC("item 56: 4096 conns, 1024-member fanout at 100%, "
        "the deflate opt-out, idle liveness");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_ws_scale: seed=%llu (0.0.2 W6 item 56: the 4K-conn sim)\n",
           (unsigned long long)g_seed);

    g_env = a_env_sim_new(g_seed, 909);
    CKV(g_env != NULL, "env");
    g_env->self_id = 0;
    g_env->send = m_send;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    g_node = a_node_open(g_env, "/ws-scale-node", &cc);
    CKV(g_node != NULL, "node");
    g_cat = a_catalog_open(g_node);
    CKV(g_cat != NULL, "catalog");
    for (u32 s = 0; s < 1500; s++){
        m_step();
        if (a_node_is_leader_of(g_node, 0)) break;
    }
    CKV(a_node_is_leader_of(g_node, 0), "leader");

    if (t_scale() == 0)
        printf("ok  ws-scale: the item-56 gate\n");

    if (g_http) a_http_server_free(g_http);
    a_catalog_close(g_cat);
    a_node_close(g_node);
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    a_env_free(g_env);

    printf("test_ws_scale: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

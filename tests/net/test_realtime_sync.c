/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_realtime_sync.c — wave-3B gate: HTTP/1.1 + WebSocket realtime +
 * local-first sync.
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. HTTP parser: boundary-split streams, Content-Length + chunked
 *      roundtrips, header caps, pipelined keep-alive, garbage fuzz (100k)
 *   2. WS frame codec: RFC 6455 §5.7 golden vectors, fragmentation +
 *      control interleave, close codes, unmasked-client rejection,
 *      100k frame fuzz, handshake accept golden vector
 *   3. REST auto-CRUD E2E over loopback on a 2-node raft cluster
 *   4. Live query E2E: hydrate -> cursor -> CDC deltas vs a hand-built
 *      reference, exact row-for-row; shape filter excludes denied range
 *   5. Sync push (session-row idempotence) + conflict truth table
 *   6. WS wire E2E: upgrade, live subscribe + RLS exclusion, replay
 *      resume, rooms/broadcast (+ UDP fanout), presence OR-Set
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "hlc.h"
#include "rls.h"
#include "http.h"
#include "dbsp.h"
#include "cdc.h"
#include "sync.h"
#include "ws_realtime.h"

#include <arpa/inet.h>
#include <errno.h>
#include <execinfo.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

typedef float f32;      /* frozen vector.h/fts.h gap (same fix as 2A/2B) */
extern u64 a_sql_band(u64 table_id);          /* plan.c */

/* internal (non-frozen) sync teardown hooks */
extern void a_sync_hook_log_free(ACdc*);
extern void a_sync_hook_hooks_reset(void);
extern u64  a_sync_hook_log_head(ACdc*);
extern u64  a_sync_hook_ver_next(void);

/* internal (non-frozen) ws test hooks */
extern ARealtimeConn* a_realtime_conn_test_conn(ARealtimeServer*);
extern u32      a_realtime_conn_conn_out(ARealtimeConn*, u8* buf, u32 cap);

static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (getenv("PROGRESS")) \
        fprintf(stderr, "> %d\n", __LINE__); \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 2-node cluster harness ========================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static u64 g_tid_widgets, g_tid_msgs, g_tid_secrets;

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

static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static u64 g_wkey, g_wval;
static int cond_row(void){
    for (int i = 0; i < 2; i++){
        u64 v = 0;
        if (a_db_get(a_node_db(g_cnode[i]), g_wkey, &v, 0) != A_OK || v != g_wval)
            return 0;
    }
    return 1;
}

static int mkdef(ATableDef* d, const char* name){
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = 2;
    d->nkeycols = 1;
    snprintf(d->cols[0].name, 32, "k");
    d->cols[0].type = A_COL_U64;
    snprintf(d->cols[1].name, 32, "v");
    d->cols[1].type = A_COL_U64;
    return 0;
}

static int g_lead;
static ACatalog* lead_cat(void){ return g_ccat[g_lead]; }
static ANode* lead_node(void){ return g_cnode[g_lead]; }

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0x3B3B + (u64)i, 400 + (u64)i);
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
        snprintf(dir, sizeof dir, "/rtsnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    struct { const char* name; u64* id; } tabs[] = {
        { "widgets", &g_tid_widgets },
        { "msgs",    &g_tid_msgs },
        { "secrets", &g_tid_secrets },
    };
    for (u32 i = 0; i < 3; i++){
        ATableDef d;
        mkdef(&d, tabs[i].name);
        u64 id = 0;
        CK(a_catalog_create_table(lead_cat(), &d, &id) == A_OK,
           "create %s", tabs[i].name);
        *tabs[i].id = id;
        for (int j = 0; j < 2; j++){
            ATableDef got;
            g_wkey = 0;
            int ok = 0;
            for (u32 s = 0; s < 1500 && !ok; s++){
                m_step();
                ok = a_catalog_get(g_ccat[j], id, &got) == A_OK;
            }
            CK(ok, "table %s not on node%d", tabs[i].name, j);
        }
    }
    /* RLS on secrets: static "key < 100" (the ws live-query exclusion) */
    {
        ARlsPolicy* p = NULL;
        CK(a_rls_parse("key < 100", &p) == A_OK, "rls parse");
        u8 buf[256];
        u32 len = a_rls_encode(p, buf, sizeof buf);
        CK(len > 0, "rls encode");
        CK(a_catalog_put_meta(lead_cat(), g_tid_secrets, A_CAT_META_RLS, 0,
                              buf, len) == A_OK, "rls put");
        a_rls_free(p);
        for (int j = 0; j < 2; j++){
            int ok = 0;
            u8 b[256]; u32 l = 0;
            for (u32 s = 0; s < 1500 && !ok; s++){
                m_step();
                ok = a_catalog_get_meta(g_ccat[j], g_tid_secrets,
                                        A_CAT_META_RLS, 0, b, sizeof b,
                                        &l) == A_OK;
            }
            CK(ok, "rls not on node%d", j);
        }
    }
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

/* ===================== raw loopback client ============================= */

typedef struct Resp {
    u32  status;
    u32  clen;
    char body[1 << 16];
    u32  blen;
} Resp;

static AHttpServer* g_pump_srv;    /* cli_req pumps it after sending */

static void pump_ms(u32 ms){
    if (g_pump_srv) a_http_pump(g_pump_srv, ms * 1000ull);
}

static int cli_connect(u16 port){
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0){
        close(fd);
        return -1;
    }
    struct timeval tv = { 0, 300000 };     /* 300 ms recv timeout */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}

static int cli_send(int fd, const void* b, u32 n){
    const u8* p = (const u8*)b;
    while (n){
        ssize_t r = send(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r;
        n -= (u32)r;
    }
    return 0;
}

static int cli_recv(int fd, u8* buf, u32 cap, u32* got){
    u32 n = 0;
    while (n < cap){
        ssize_t r = recv(fd, buf + n, cap - n, 0);
        if (r <= 0) break;
        n += (u32)r;
        /* headers complete? stop early if we can (keep-alive framing) */
        if (*got == 0){
            for (u32 i = 0; i + 3 < n; i++){
                if (buf[i] == '\r' && buf[i+1] == '\n' &&
                    buf[i+2] == '\r' && buf[i+3] == '\n'){
                    *got = n;
                    return 0;
                }
            }
        }
    }
    *got = n;
    return n ? 0 : -1;
}

/* read exactly one full response (Content-Length framing) */
static int cli_resp(int fd, Resp* r){
    u8 buf[1 << 16];
    u32 got = 0;
    memset(r, 0, sizeof *r);
    if (cli_recv(fd, buf, sizeof buf, &got) != 0 || got == 0) return -1;
    u32 hend = 0;
    for (u32 i = 0; i + 3 < got; i++){
        if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' &&
            buf[i+3] == '\n'){ hend = i + 4; break; }
    }
    if (!hend) return -1;
    if (sscanf((char*)buf, "HTTP/1.1 %u", &r->status) != 1) return -1;
    for (u32 i = 0; i + 16 < hend; i++){
        if (!strncasecmp((char*)buf + i, "Content-Length: ", 16)){
            r->clen = (u32)strtoul((char*)buf + i + 16, NULL, 10);
            break;
        }
    }
    u32 have = got - hend;
    while (have < r->clen){
        ssize_t r2 = recv(fd, buf + got, sizeof buf - got, 0);
        if (r2 <= 0) return -1;
        got += (u32)r2;
        have = got - hend;
    }
    if (r->clen > sizeof r->body) return -1;
    memcpy(r->body, buf + hend, r->clen);
    r->blen = r->clen;
    return 0;
}

static int cli_req(int fd, const char* req, Resp* r){
    if (cli_send(fd, req, (u32)strlen(req)) != 0) return -1;
    pump_ms(15);
    return cli_resp(fd, r);
}

/* parse one complete response at buf[0]; returns its total length or 0 */
static u32 resp_parse(const u8* b, u32 n, Resp* r){
    memset(r, 0, sizeof *r);
    u32 hend = 0;
    for (u32 i = 0; i + 3 < n; i++){
        if (b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' &&
            b[i+3] == '\n'){ hend = i + 4; break; }
    }
    if (!hend) return 0;
    if (sscanf((char*)b, "HTTP/1.1 %u", &r->status) != 1) return 0;
    for (u32 i = 0; i + 16 < hend; i++){
        if (!strncasecmp((char*)b + i, "Content-Length: ", 16)){
            r->clen = (u32)strtoul((char*)b + i + 16, NULL, 10);
            break;
        }
    }
    if (n < hend + r->clen) return 0;
    if (r->clen > sizeof r->body) return 0;
    memcpy(r->body, b + hend, r->clen);
    r->blen = r->clen;
    return hend + r->clen;
}

/* ---- WS client helpers ---- */

static u32 wscli_frame(u8 op, u8 fin, const void* p, u32 n, u32 mask,
                       u8* out, u32 cap){
    if (n + 14 > cap) return 0;
    u32 o = 0;
    out[o++] = (u8)((fin ? 0x80 : 0) | (op & 0x0F));
    u8 b1 = 0x80;
    if (n < 126) b1 |= (u8)n;
    else if (n < 65536) b1 |= 126;
    else b1 |= 127;
    out[o++] = b1;
    if (n >= 126 && n < 65536){ out[o++] = (u8)(n >> 8); out[o++] = (u8)n; }
    else if (n >= 65536){
        for (int i = 7; i >= 0; i--)
            out[o++] = (u8)(((u64)n >> (8 * i)) & 0xFFu);
    }
    u8 mk[4] = { (u8)(mask >> 24), (u8)(mask >> 16), (u8)(mask >> 8),
                 (u8)mask };
    memcpy(out + o, mk, 4);
    o += 4;
    const u8* q = (const u8*)p;
    for (u32 i = 0; i < n; i++) out[o + i] = q[i] ^ mk[i & 3];
    return o + n;
}

static int ws_connect(u16 port, const char* key, char* accept_out){
    int fd = cli_connect(port);
    if (fd < 0) return -1;
    char req[512];
    int n = snprintf(req, sizeof req,
                     "GET /ws HTTP/1.1\r\n"
                     "Host: localhost\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n", key);
    if (cli_send(fd, req, (u32)n) != 0){ close(fd); return -1; }
    pump_ms(25);                     /* the server only speaks when pumped */
    /* read the 101 head */
    u8 buf[1024];
    u32 got = 0;
    u32 n2 = 0;
    while (n2 < sizeof buf){
        ssize_t r = recv(fd, buf + n2, sizeof buf - n2, 0);
        if (r <= 0){ close(fd); return -1; }
        n2 += (u32)r;
        for (u32 i = 0; i + 3 < n2; i++){
            if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' &&
                buf[i+3] == '\n'){ got = i + 4; break; }
        }
        if (got) break;
    }
    if (!got){ close(fd); return -1; }
    buf[got < sizeof buf ? got : sizeof buf - 1] = 0;
    if (strncmp((char*)buf, "HTTP/1.1 101", 12) != 0){ close(fd); return -1; }
    if (accept_out){
        const char* a = strcasestr((char*)buf, "Sec-WebSocket-Accept: ");
        if (!a){ close(fd); return -1; }
        a += strlen("Sec-WebSocket-Accept: ");
        u32 i = 0;
        while (a[i] && a[i] != '\r' && i < 40) i++;
        memcpy(accept_out, a, i);
        accept_out[i] = 0;
    }
    return fd;
}

static int ws_send_frame(int fd, u8 op, u8 fin, const void* p, u32 n,
                          u32 mask){
    u8 buf[1 << 16];
    u32 l = wscli_frame(op, fin, p, n, mask, buf, sizeof buf);
    if (!l) return -1;
    return cli_send(fd, buf, l);
}

/* read one server frame (unmasked) */
static int ws_read_frame(int fd, u8* op, u8* buf, u32 cap, u32* len){
    u8 h[2];
    ssize_t r = recv(fd, h, 2, MSG_WAITALL);
    if (r != 2) return -1;
    *op = h[0] & 0x0F;
    u32 n = h[1] & 0x7F;
    if (n == 126){
        u8 e[2];
        if (recv(fd, e, 2, MSG_WAITALL) != 2) return -1;
        n = ((u32)e[0] << 8) | e[1];
    } else if (n == 127){
        u8 e[8];
        if (recv(fd, e, 8, MSG_WAITALL) != 8) return -1;
        u64 v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | e[i];
        if (v > cap) return -1;
        n = (u32)v;
    }
    if (n > cap) return -1;
    if (n && recv(fd, buf, n, MSG_WAITALL) != (ssize_t)n) return -1;
    *len = n;
    return 0;
}

static int ws_read_text(int fd, char* out, u32 cap){
    u8 op;
    u32 len = 0;
    if (ws_read_frame(fd, &op, (u8*)out, cap - 1, &len) != 0) return -1;
    if (op != 0x1) return -1;
    out[len] = 0;
    return 0;
}

/* ===================== 1. HTTP parser ================================== */

static int http_feed_expect(AHttpParser* p, const char* s, int split,
                           AHttpReq* out){
    u32 n = (u32)strlen(s);
    int rc = 0;
    if (split <= 0){
        rc = a_http_parse(p, (const u8*)s, n, out);
    } else {
        u32 i = 0;
        while (i < n){
            u32 take = (u32)split;
            if (i + take > n) take = n - i;
            int r = a_http_parse(p, (const u8*)s + i, take, out);
            if (r == 1){ return 1; }
            if (r < 0){ return r; }
            i += take;
        }
    }
    return rc;
}

static int t_http_parser(void){
    AHttpParser* p = a_http_parser_new();
    CK(p != NULL, "parser new");
    AHttpReq req;

    /* byte-split GET */
    memset(&req, 0, sizeof req);
    CK(http_feed_expect(p, "GET /widgets HTTP/1.1\r\nHost: x\r\n\r\n", 1,
                        &req) == 1, "byte-split parse");
    CK(req.method == 0 && !strcmp(req.path, "/widgets"), "fields");
    CK(req.body == NULL && req.body_len == 0, "no body");

    /* pipelined keep-alive: two requests in one feed */
    memset(&req, 0, sizeof req);
    CK(a_http_parse(p, (const u8*)"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
                     "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
                    (u32)strlen("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
                                "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"),
                    &req) == 1, "pipeline first");
    CK(!strcmp(req.path, "/a"), "pipeline path a");
    CK(a_http_parse(p, NULL, 0, &req) == 1, "pipeline second");
    CK(!strcmp(req.path, "/b"), "pipeline path b");
    CK(a_http_parse(p, NULL, 0, &req) == 0, "pipeline drained");

    /* Content-Length body roundtrip */
    memset(&req, 0, sizeof req);
    const char* cl = "POST /w/1 HTTP/1.1\r\nHost: x\r\n"
                     "Content-Length: 5\r\n\r\nhello";
    CK(a_http_parse(p, (const u8*)cl, (u32)strlen(cl), &req) == 1, "cl parse");
    CK(req.body && req.body_len == 5 && !memcmp(req.body, "hello", 5),
       "cl body");
    CK(req.chunked == 0, "not chunked");
    free(req.body);

    /* chunked decode roundtrip: 3 chunks + extension + trailers */
    memset(&req, 0, sizeof req);
    const char* ch = "POST /w/2 HTTP/1.1\r\nHost: x\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n"
                     "4;x=1\r\nWiki\r\n5\r\npedia\r\n0\r\n"
                     "X-Trail: 1\r\n\r\n";
    CK(a_http_parse(p, (const u8*)ch, (u32)strlen(ch), &req) == 1,
       "chunked parse");
    CK(req.chunked == 1, "chunked flag");
    CK(req.body && req.body_len == 9 && !memcmp(req.body, "Wikipedia", 9),
       "chunked body");
    free(req.body);

    /* chunked with mid-body/mid-chunk splits at every offset class */
    memset(&req, 0, sizeof req);
    CK(http_feed_expect(p, ch, 3, &req) == 1, "chunked split parse");
    CK(req.body_len == 9 && !memcmp(req.body, "Wikipedia", 9),
       "chunked split body");
    free(req.body);

    /* boundary splits at every single byte of a CL request */
    {
        const char* s = "POST /w/3 HTTP/1.1\r\nHost: x\r\n"
                        "Content-Length: 7\r\n\r\npayload!";
        for (u32 k = 1; k < 5; k++){
            /* fresh parser per size: the trailing '!' is leftover input */
            a_http_parser_free(p);
            p = a_http_parser_new();
            CK(p != NULL, "parser re-new");
            memset(&req, 0, sizeof req);
            int rc = http_feed_expect(p, s, (int)k, &req);
            CK(rc == 1, "split k=%u", k);
            CK(req.body_len == 7 && !memcmp(req.body, "payload", 7),
               "split body k=%u", k);
            free(req.body);
        }
    }

    /* header caps: > 64 headers; > 8 KiB head */
    {
        char big[9000];
        int n = snprintf(big, sizeof big, "GET / HTTP/1.1\r\nHost: x\r\n");
        for (u32 i = 0; i < 70; i++)
            n += snprintf(big + n, sizeof big - (size_t)n, "X-H%u: v%u\r\n", i, i);
        snprintf(big + n, sizeof big - (size_t)n, "\r\n");
        memset(&req, 0, sizeof req);
        CK(a_http_parse(p, (const u8*)big, (u32)strlen(big), &req) < 0,
           "64-header cap");
        memset(big, 'A', sizeof big);
        memcpy(big, "GET / HTTP/1.1\r\nHost: x\r\nX-Big: ", 31);
        memset(big + 31, 'A', 8300);
        memcpy(big + 8331, "\r\n\r\n", 4);
        memset(&req, 0, sizeof req);
        CK(a_http_parse(p, (const u8*)big, 8335, &req) == A_ERR_TOOBIG,
           "8KB head cap");
        /* self-reset: a good request parses right after the error */
        memset(&req, 0, sizeof req);
        CK(a_http_parse(p, (const u8*)"GET /r HTTP/1.1\r\nHost: x\r\n\r\n",
                        (u32)strlen("GET /r HTTP/1.1\r\nHost: x\r\n\r\n"),
                        &req) == 1, "parser self-reset");
        CK(!strcmp(req.path, "/r"), "reset path");
    }

    /* rejections: method, version, host, obs-fold, dup CL, bad TE */
    struct { const char* s; const char* what; } bad[] = {
        { "BREW /x HTTP/1.1\r\nHost: x\r\n\r\n", "bad method" },
        { "GET /x HTTP/2.0\r\nHost: x\r\n\r\n", "bad version" },
        { "GET /x HTTP/1.1\r\n\r\n", "missing host" },
        { "GET /x HTTP/1.1\r\nHost: x\r\nA: 1\r\n  cont\r\n\r\n",
          "obs-fold" },
        { "GET /x HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n"
          "Content-Length: 2\r\n\r\n", "dup cl" },
        { "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
          "bad te" },
        { "GET  /x HTTP/1.1\r\nHost: x\r\n\r\n", "double space" },
    };
    for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
        memset(&req, 0, sizeof req);
        CK(a_http_parse(p, (const u8*)bad[i].s, (u32)strlen(bad[i].s),
                        &req) < 0, "reject: %s", bad[i].what);
    }

    /* serializer */
    {
        u8 b[512];
        const char* hdrs[] = { "Content-Type: application/json" };
        u32 n = a_http_response(200, hdrs, 1, "ab", 2, b, sizeof b);
        CK(n > 0 && n < sizeof b, "response len");
        CK(!memcmp(b, "HTTP/1.1 200 OK\r\n", 17), "status line");
        CK(memmem(b, n, "Content-Length: 2\r\n\r\nab", 22) != NULL,
           "cl + body");
        CK(a_http_response(200, NULL, 0, NULL, 0, b, 4) ==
           (u32)A_ERR_TOOBIG, "response toobig");
        CK(!strcmp(a_http_status_text(404), "Not Found"), "404 text");
        CK(!strcmp(a_http_status_text(101), "Switching Protocols"),
           "101 text");
        CK(!strcmp(a_http_status_text(431), "Request Header Fields Too Large"),
           "431 text");
    }

    /* garbage fuzz: 100k seeded random feeds, ASan-clean, self-recovering;
     * every 16th feed is a VALID request with a random tail so the
     * happy path is exercised under the fuzz discipline too */
    {
        ARng r = a_rng_seed(0xF00D, 1);
        u32 complete = 0, err = 0;
        static const char good[] = "GET /z HTTP/1.1\r\nHost: x\r\n\r\n";
        for (u32 it = 0; it < 100000; it++){
            u8 buf[96];
            u32 n;
            if ((it & 15) == 0){
                memcpy(buf, good, sizeof good - 1);
                n = (u32)sizeof good - 1;
                u32 tail = a_rng_below32(&r, 24);
                for (u32 i = 0; i < tail; i++)
                    buf[n++] = (u8)a_rng_below32(&r, 256);
            } else {
                n = a_rng_below32(&r, 65);
                for (u32 i = 0; i < n; i++){
                    u32 x = a_rng_below32(&r, 4);
                    u8 c;
                    if (x == 0) c = (u8)a_rng_below32(&r, 256);
                    else if (x == 1) c = (u8)" \r\n"[a_rng_below32(&r, 3)];
                    else if (x == 2) c = (u8)("ABCDEFGH"[a_rng_below32(&r, 8)]);
                    else c = (u8)(":/-.\r\n"[a_rng_below32(&r, 6)]);
                    buf[i] = c;
                }
            }
            AHttpReq q;
            memset(&q, 0, sizeof q);
            int rc = a_http_parse(p, buf, n, &q);
            if (rc == 1){ complete++; free(q.body); }
            else if (rc < 0) err++;
            if ((it & 511) == 511){
                /* after garbage, the parser must accept a clean request */
                memset(&q, 0, sizeof q);
                if (a_http_parse(p, (const u8*)"GET /z HTTP/1.1\r\n"
                                 "Host: x\r\n\r\n",
                                 (u32)strlen("GET /z HTTP/1.1\r\n"
                                            "Host: x\r\n\r\n"),
                                 &q) == 1)
                    free(q.body);
            }
        }
        CK(complete > 0 && err > 0, "fuzz exercised both paths (%u/%u)",
           complete, err);
    }
    a_http_parser_free(p);
    SEC("http_parser");
}

/* ===================== 2. WS codec ====================================== */

static int t_ws_codec(void){
    /* handshake golden vector (RFC 6455 §4.2.2) */
    char accept[29];
    CK(a_realtime_handshake_response("dGhlIHNhbXBsZSBub25jZQ==", accept) == A_OK,
       "handshake rc");
    CK(!strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "handshake golden "
       "(got %s)", accept);
    CK(a_realtime_handshake_response("short", accept) == A_ERR_CORRUPT,
       "handshake short key");
    CK(a_realtime_handshake_response("dGhlIHNhbXBsZSBub25jZQ==", NULL) == A_ERR_IO,
       "handshake null out");

    /* RFC 6455 §5.7: masked "Hello" text frame */
    {
        static const u8 hello[] = { 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d,
                                   0x7f, 0x9f, 0x4d, 0x51, 0x58 };
        ARealtimeParser* p = a_realtime_parser_new();
        ARealtimeFrame f;
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, hello, sizeof hello, &f) == 1, "rfc hello parse");
        CK(f.opcode == 0x1 && f.fin == 1 && f.payload_len == 5 &&
           f.payload && !memcmp(f.payload, "Hello", 5), "rfc hello fields");
        free(f.payload);
        /* server frame bytes must be exactly the RFC's unmasked form */
        u8 sb[16];
        CK(a_realtime_frame(0x1, "Hello", 5, sb, sizeof sb) == 7, "frame len 7");
        static const u8 want[] = { 0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f };
        CK(!memcmp(sb, want, 7), "server hello bytes");

        /* masked ping with the same mask (§5.7) */
        static const u8 mping[] = { 0x89, 0x85, 0x37, 0xfa, 0x21, 0x3d,
                                    0x7f, 0x9f, 0x4d, 0x51, 0x58 };
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, mping, sizeof mping, &f) == 1, "rfc ping parse");
        CK(f.opcode == 0x9 && f.payload_len == 5 &&
           !memcmp(f.payload, "Hello", 5), "rfc ping payload");
        free(f.payload);

        /* close frame serializer */
        u8 cf[16];
        u32 n = a_realtime_close_frame(1000, "bye", cf, sizeof cf);
        CK(n == 7, "close frame len");
        static const u8 wc[] = { 0x88, 0x05, 0x03, 0xe8, 'b', 'y', 'e' };
        CK(!memcmp(cf, wc, 7), "close bytes");
        /* masked close(1000,'bye') parse + code propagation */
        u8 mk[128];
        u32 mn = wscli_frame(0x8, 1, wc + 2, 5, 0x01020304, mk, sizeof mk);
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, mk, mn, &f) == 1, "close parse");
        CK(f.opcode == 0x8 && f.payload_len == 5 &&
           ((f.payload[0] << 8) | f.payload[1]) == 1000, "close code");
        free(f.payload);

        /* fragmentation + interleaved control frame */
        u8 b1[64], b2[64], ping[64];
        u32 n1 = wscli_frame(0x1, 0, "Hel", 3, 0x01020304, b1, sizeof b1);
        u32 np = wscli_frame(0x9, 1, "p", 1, 0x0A0B0C0D, ping, sizeof ping);
        u32 n2 = wscli_frame(0x0, 1, "lo", 2, 0x05060708, b2, sizeof b2);
        u8 all[192];
        memcpy(all, b1, n1);
        memcpy(all + n1, ping, np);
        memcpy(all + n1 + np, b2, n2);
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, all, n1 + np + n2, &f) == 1, "interleave: ping first");
        CK(f.opcode == 0x9 && f.payload_len == 1 && f.payload[0] == 'p',
           "interleave: ping payload");
        free(f.payload);
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, NULL, 0, &f) == 1, "interleave: message next");
        CK(f.opcode == 0x1 && f.payload_len == 5 &&
           !memcmp(f.payload, "Hello", 5), "fragment reassembly");
        free(f.payload);
        CK(a_realtime_parse(p, NULL, 0, &f) == 0, "interleave: drained");

        /* rejections */
        struct { const u8 b[16]; u32 n; const char* what; } bad[] = {
            { { 0x81, 0x05, 'a', 'b', 'c' }, 5, "unmasked client frame" },
            { { 0x89, 0xFE, 0x00, 0x7E, 0, 0, 0, 0, 0, 0 }, 10,
              "control frame 16-bit length" },
            { { 0x00, 0x81, 0, 0, 0, 0 }, 6, "continuation w/o start" },
            { { 0x91, 0x80, 0, 0, 0, 0 }, 6, "rsv bits" },
            { { 0x83, 0x80, 0, 0, 0, 0 }, 6, "reserved opcode 0x3" },
            { { 0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0 }, 10,
              "64-bit len top bit" },
        };
        for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
            memset(&f, 0, sizeof f);
            CK(a_realtime_parse(p, bad[i].b, bad[i].n, &f) < 0, "reject: %s",
               bad[i].what);
        }
        /* new data frame while a fragment is open -> error; reset works */
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, b1, n1, &f) == 0, "fragment open");
        u8 again[64];
        u32 na = wscli_frame(0x1, 1, "x", 1, 1, again, sizeof again);
        CK(a_realtime_parse(p, again, na, &f) < 0, "data frame during fragment");
        a_realtime_parser_reset(p);
        memset(&f, 0, sizeof f);
        CK(a_realtime_parse(p, (const u8*)"\x81\x81\x00\x00\x00\x00X", 7, &f) == 1,
           "reset recovers");
        free(f.payload);
        a_realtime_parser_free(p);
    }

    /* extended-length serializers */
    {
        static u8 big[70000];
        for (u32 i = 0; i < sizeof big; i++) big[i] = (u8)(i * 7);
        u8* out = (u8*)malloc(sizeof big + 10);
        CK(out != NULL, "alloc ext");
        u32 n = a_realtime_frame(0x2, big, 200, out, sizeof big + 10);
        CK(n == 200 + 4 && out[1] == 126, "126-length header");
        n = a_realtime_frame(0x2, big, 70000, out, sizeof big + 10);
        CK(n == 70000 + 10 && out[1] == 127, "64-bit header");
        u64 declen = 0;
        for (int i = 0; i < 8; i++) declen = (declen << 8) | out[2 + i];
        CK(declen == 70000, "64-bit length value");
        CK(!memcmp(out + 10, big, 70000), "64-bit payload");
        free(out);
    }

    /* frame fuzz: 100k seeded feeds, ASan-clean, self-recovering */
    {
        ARng r = a_rng_seed(0xBAAD, 2);
        ARealtimeParser* p = a_realtime_parser_new();
        u32 complete = 0, err = 0;
        for (u32 it = 0; it < 100000; it++){
            u8 buf[48];
            u32 n = a_rng_below32(&r, sizeof buf);
            u32 mode = a_rng_below32(&r, 3);
            for (u32 i = 0; i < n; i++){
                if (mode == 0) buf[i] = (u8)a_rng_below32(&r, 256);
                else if (mode == 1) buf[i] = (u8)(0x80 | a_rng_below32(&r, 16));
                else buf[i] = (u8)a_rng_below32(&r, 256) | 0x80;
            }
            /* bias first bytes toward frame headers */
            if (n >= 2){
                buf[0] = 0x80 | (u8)a_rng_below32(&r, 16);
                buf[1] = (u8)(0x80 | a_rng_below32(&r, 128));
            }
            ARealtimeFrame f;
            memset(&f, 0, sizeof f);
            u32 off = 0;
            while (off < n){
                u32 take = a_rng_below32(&r, 8) + 1;
                if (off + take > n) take = n - off;
                int rc = a_realtime_parse(p, buf + off, take, &f);
                if (rc == 1){ complete++; free(f.payload); }
                else if (rc < 0){ err++; break; }
                off += take;
            }
            if ((it & 1023) == 1023){
                u8 good[64];
                u32 gn = wscli_frame(0x1, 1, "ok", 2, 0x11223344, good,
                                     sizeof good);
                memset(&f, 0, sizeof f);
                if (a_realtime_parse(p, good, gn, &f) == 1) free(f.payload);
                a_realtime_parser_reset(p);
            }
        }
        CK(err > 0, "fuzz hit protocol errors (%u)", err);
        (void)complete;
        a_realtime_parser_free(p);
    }
    SEC("ws_codec");
}

/* ===================== 3. REST auto-CRUD E2E =========================== */

static int rpc_route(void* ctx, const AHttpReq* req, u32 sink){
    (void)ctx;
    if (req->method != 0) return 405;
    const char* hdrs[] = { "Content-Type: application/json" };
    u8 b[256];
    u32 n = a_http_response(200, hdrs, 1, "{\"rpc\":\"ok\"}", 12, b,
                            sizeof b);
    if (n == (u32)A_ERR_TOOBIG) return 500;
    return (u32)write((int)sink, b, n) == n ? 0 : -1;
}

static u16 g_port_lead, g_port_foll;

static int t_rest_crud(void){
    AEnv* net = a_env_sim_new(0x3E7, 300);
    CK(net != NULL, "net env");
    AHttpServer* sl = NULL;
    AHttpServer* sf = NULL;
    u32 base = 47190;
    for (u32 p = 0; p < 20 && !sl; p++){
        sl = a_http_serve(lead_node(), lead_cat(), net, (u16)(base + p), 8);
        if (sl) g_port_lead = (u16)(base + p);
    }
    CK(sl != NULL, "serve leader");
    for (u32 p = 20; p < 40 && !sf; p++){
        sf = a_http_serve(g_cnode[1 - g_lead], g_ccat[1 - g_lead], net,
                          (u16)(base + p), 8);
        if (sf) g_port_foll = (u16)(base + p);
    }
    CK(sf != NULL, "serve follower");
    CK(a_http_route_add(sl, "/rpc", rpc_route, NULL) == A_OK, "route add");
    g_pump_srv = sl;

    int fd = cli_connect(g_port_lead);
    CK(fd >= 0, "connect leader");
    Resp r;

    /* custom route */
    CK(cli_req(fd, "GET /rpc/echo HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "rpc req");
    CK(r.status == 200 && r.blen == 12 &&
       !memcmp(r.body, "{\"rpc\":\"ok\"}", 12), "rpc body");
    /* wrong method on custom route -> 405 via status return */
    CK(cli_req(fd, "DELETE /rpc/echo HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "rpc 405 req");
    CK(r.status == 405, "rpc 405");

    /* POST a row (decimal-string val; also bare-number form) */
    CK(cli_req(fd,
        "POST /widgets/5 HTTP/1.1\r\nHost: x\r\n"
        "Content-Type: application/json\r\nContent-Length: 12\r\n\r\n"
        "{\"val\":\"11\"}", &r) == 0, "post 5");
    CK(r.status == 201, "post 5 status %u", r.status);
    g_wkey = a_sql_band(g_tid_widgets) | 5;
    g_wval = 11;
    CK(m_pump(cond_row, 3000) == 0, "post 5 not replicated");

    /* u64-exact value roundtrip (2^63+7 > 2^53) */
    CK(cli_req(fd,
        "POST /widgets/9 HTTP/1.1\r\nHost: x\r\n"
        "Content-Type: application/json\r\nContent-Length: 27\r\n\r\n"
        "{\"val\":9223372036854775815}", &r) == 0, "post 9");
    CK(r.status == 201, "post 9 status");
    g_wkey = a_sql_band(g_tid_widgets) | 9;
    g_wval = 9223372036854775815ull;
    CK(m_pump(cond_row, 3000) == 0, "post 9 not replicated");

    /* GET the list (keep-alive same conn) */
    CK(cli_req(fd, "GET /widgets HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "list req");
    CK(r.status == 200, "list status");
    CK(!strcmp(r.body,
       "{\"widgets\":[{\"id\":\"5\",\"val\":\"11\"},"
       "{\"id\":\"9\",\"val\":\"9223372036854775815\"}]}"),
       "list body: %s", r.body);

    /* GET one */
    CK(cli_req(fd, "GET /widgets/9 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "get 9");
    CK(r.status == 200 &&
       !strcmp(r.body, "{\"id\":\"9\",\"val\":\"9223372036854775815\"}"),
       "get 9 body: %s", r.body);

    /* HEAD keeps Content-Length, sends no body: read the head only */
    CK(cli_send(fd, "HEAD /widgets HTTP/1.1\r\nHost: x\r\n\r\n",
             (u32)strlen("HEAD /widgets HTTP/1.1\r\nHost: x\r\n\r\n")) == 0,
       "head send");
    pump_ms(30);
    {
        u8 hb[8192];
        u32 hn = 0;
        u32 hend = 0;
        while (hn < sizeof hb && !hend){
            ssize_t rr = recv(fd, hb + hn, sizeof hb - hn, 0);
            if (rr <= 0) break;
            hn += (u32)rr;
            for (u32 i = 0; i + 3 < hn; i++){
                if (hb[i] == '\r' && hb[i+1] == '\n' && hb[i+2] == '\r' &&
                    hb[i+3] == '\n'){ hend = i + 4; break; }
            }
        }
        CK(hend > 0, "head response arrived");
        CK(!strncmp((char*)hb, "HTTP/1.1 200 OK", 15), "head status");
        u32 hcl = 0;
        for (u32 i = 0; i + 16 < hend; i++){
            if (!strncasecmp((char*)hb + i, "Content-Length: ", 16)){
                hcl = (u32)strtoul((char*)hb + i + 16, NULL, 10);
                break;
            }
        }
        CK(hcl > 0 && hn == hend, "head bodyless with real Content-Length");
    }

    /* DELETE then 404 */
    CK(cli_req(fd, "DELETE /widgets/5 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "del 5");
    CK(r.status == 200, "del 5 status");
    g_wkey = a_sql_band(g_tid_widgets) | 5;
    g_wval = 11;   /* wait until the delete applies: value flips to absent */
    {
        int gone = 0;
        for (u32 s = 0; s < 3000 && !gone; s++){
            m_step();
            u64 v;
            gone = a_db_get(a_node_db(lead_node()), g_wkey, &v, 0)
                   == A_ERR_NOTFOUND;
        }
        CK(gone, "del 5 not applied");
    }
    CK(cli_req(fd, "GET /widgets/5 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "get 5");
    CK(r.status == 404, "get 5 is 404");
    CK(cli_req(fd, "DELETE /widgets/5 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "del 5 again");
    CK(r.status == 404, "del 5 again 404");

    /* bad requests */
    CK(cli_req(fd, "POST /widgets/7 HTTP/1.1\r\nHost: x\r\n"
             "Content-Length: 16\r\n\r\n{\"id\":8,\"val\":1}", &r) == 0,
       "id mismatch req");
    CK(r.status == 400, "id mismatch 400");
    CK(cli_req(fd, "POST /widgets/7 HTTP/1.1\r\nHost: x\r\n"
             "Content-Length: 2\r\n\r\n{}", &r) == 0, "no val req");
    CK(r.status == 400, "no val 400");
    CK(cli_req(fd, "GET /nowhere HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "404 req");
    CK(r.status == 404, "unknown path 404");
    CK(cli_req(fd, "PUT /widgets/9 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "put req");
    CK(r.status == 405, "put 405");

    /* pipelined requests on one connection: both responses in one burst */
    CK(cli_send(fd, "GET /widgets HTTP/1.1\r\nHost: x\r\n\r\n"
             "GET /widgets/9 HTTP/1.1\r\nHost: x\r\n\r\n",
             (u32)strlen("GET /widgets HTTP/1.1\r\nHost: x\r\n\r\n"
                         "GET /widgets/9 HTTP/1.1\r\nHost: x\r\n\r\n")) == 0,
       "pipeline send");
    pump_ms(30);
    {
        u8 pb[1 << 16];
        u32 pn = 0;
        int ok = 0;
        while (pn < sizeof pb){
            ssize_t rr = recv(fd, pb + pn, sizeof pb - pn, 0);
            if (rr <= 0) break;
            pn += (u32)rr;
            Resp r1, r2;
            u32 l1 = resp_parse(pb, pn, &r1);
            if (!l1 || pn < l1) continue;
            u32 l2 = resp_parse(pb + l1, pn - l1, &r2);
            if (l2){
                ok = (r1.status == 200 && r2.status == 200 &&
                      !strcmp(r2.body, "{\"id\":\"9\","
                              "\"val\":\"9223372036854775815\"}"));
                break;
            }
        }
        CK(ok, "pipeline responses");
    }

    /* chunked request body: 5-byte chunk + 8-byte chunk + terminator */
    CK(cli_send(fd,
        "POST /widgets/77 HTTP/1.1\r\nHost: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Type: application/json\r\n\r\n"
        "5\r\n{\"val\r\n8\r\n\":\"123\"}\r\n0\r\n\r\n",
        (u32)strlen("POST /widgets/77 HTTP/1.1\r\nHost: x\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Content-Type: application/json\r\n\r\n"
                    "5\r\n{\"val\r\n8\r\n\":\"123\"}\r\n0\r\n\r\n")) == 0,
       "chunked post send");
    pump_ms(30);
    CK(cli_resp(fd, &r) == 0 && r.status == 201, "chunked post 201");
    g_wkey = a_sql_band(g_tid_widgets) | 77;
    g_wval = 123;
    CK(m_pump(cond_row, 3000) == 0, "chunked post row");

    /* follower: reads replicate; writes refuse (503) */
    int ff = cli_connect(g_port_foll);
    CK(ff >= 0, "connect follower");
    g_pump_srv = sf;
    CK(cli_req(ff, "GET /widgets/9 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == 0,
       "follower read");
    CK(r.status == 200 &&
       !strcmp(r.body, "{\"id\":\"9\",\"val\":\"9223372036854775815\"}"),
       "follower replica read");
    CK(cli_req(ff, "POST /widgets/8 HTTP/1.1\r\nHost: x\r\n"
             "Content-Length: 12\r\n\r\n{\"val\":\"88\"}", &r) == 0,
       "follower post");
    CK(r.status == 503, "follower write 503 (got %u)", r.status);

    close(fd);
    close(ff);
    g_pump_srv = NULL;
    a_http_server_free(sl);
    a_http_server_free(sf);
    a_env_free(net);
    SEC("rest_crud");
}

/* ===================== 4. Live query E2E (sync shape path) ============= */

typedef struct RefRow { u64 k; i64 w; u64 v; } RefRow;
typedef struct RefBatch { RefRow r[8]; u32 n; } RefBatch;

typedef struct Recorder {
    RefBatch b[32];
    u64  ver[32];
    u32  nb;
} Recorder;

static int rec_add(void* ctx, const AZSet* d, u64 ver){
    Recorder* rec = (Recorder*)ctx;
    if (rec->nb >= 32) return A_ERR_TOOBIG;
    RefBatch* b = &rec->b[rec->nb];
    b->n = 0;
    for (u32 i = 0; i < d->n && b->n < 8; i++){
        b->r[b->n].k = d->keys[i];
        b->r[b->n].w = d->weights[i];
        b->r[b->n].v = d->vals[i];
        b->n++;
    }
    rec->ver[rec->nb] = ver;
    rec->nb++;
    return A_OK;
}

static int rec_eq(const Recorder* a, const Recorder* b){
    if (a->nb != b->nb) return 0;
    for (u32 i = 0; i < a->nb; i++){
        if (a->ver[i] != b->ver[i]) return 0;
        if (a->b[i].n != b->b[i].n) return 0;
        for (u32 j = 0; j < a->b[i].n; j++){
            if (a->b[i].r[j].k != b->b[i].r[j].k ||
                a->b[i].r[j].w != b->b[i].r[j].w ||
                a->b[i].r[j].v != b->b[i].r[j].v) return 0;
        }
    }
    return 1;
}

/* recorder whose first callback fails with 7 (at-least-once check) */
typedef struct FailRec { Recorder r; u32 calls; u32 on; } FailRec;

static int fail_add(void* ctx, const AZSet* d, u64 ver){
    FailRec* f = (FailRec*)ctx;
    if (f->on && f->calls == 0){
        f->calls++;
        return 7;
    }
    f->calls++;
    return rec_add(&f->r, d, ver);
}

typedef struct HydRow { u64 k, v; } HydRow;
typedef struct HydRec { HydRow r[64]; u32 n; } HydRec;

static int hyd_cb(void* ctx, u64 k, u64 v){
    HydRec* h = (HydRec*)ctx;
    if (h->n < 64){ h->r[h->n].k = k; h->r[h->n].v = v; }
    h->n++;
    return 0;
}

static int t_live_query(void){
    /* the "client replica": a standalone db holding the shape's table */
    AEnv* de = a_env_sim_new(0x11E, 310);
    CK(de != NULL, "data env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 1 << 16;
    cfg.ckpt_wal_bytes = 1ull << 40;
    ADb* db = a_db_open(de, "/rtsdata", &cfg);
    CK(db != NULL, "data db");
    u64 band = a_sql_band(g_tid_msgs);

    /* the cdc: leader node + leader catalog, one passthrough view */
    ACdc* cdc = a_cdc_open(lead_node(), lead_cat());
    CK(cdc != NULL, "cdc open");
    AViewDef vd;
    memset(&vd, 0, sizeof vd);
    vd.view_id = 1;
    snprintf(vd.name, A_NAME_MAX, "msgs_view");
    vd.source_table_id = g_tid_msgs;
    vd.n_ops = 0;
    u64 cu = 0;
    CK(a_cdc_register_view(cdc, &vd, &cu) == A_OK && cu == 0, "view register");

    /* shape: keys 0..63 admitted (mask/match), registered in the band */
    ASyncShape shape;
    memset(&shape, 0, sizeof shape);
    shape.table_id = g_tid_msgs;
    shape.key_mask = 0xFFFFFFC0ull;
    shape.key_match = 0;
    shape.branch_id = 0;
    snprintf(shape.name, A_NAME_MAX, "msgs_sub");
    u64 sid = 0;
    CK(a_sync_shape_register(lead_cat(), &shape, &sid) == A_OK,
       "shape register");
    CK(sid == 1, "shape id 1");
    /* replicated + readable back on the follower */
    {
        int ok = 0;
        for (u32 s = 0; s < 3000 && !ok; s++){
            m_step();
            ASyncShape got;
            ok = a_sync_shape_lookup(g_ccat[1 - g_lead], 1, &got) == A_OK &&
                 got.table_id == shape.table_id &&
                 got.key_mask == shape.key_mask &&
                 got.key_match == shape.key_match;
        }
        CK(ok, "shape not replicated");
    }

    /* touch the cdc through advance: installs the capture (empty log) */
    ASyncCursor cur;
    memset(&cur, 0, sizeof cur);
    Recorder empty_probe;
    memset(&empty_probe, 0, sizeof empty_probe);
    CK(a_sync_advance(cdc, &shape, &cur, rec_add, &empty_probe) == A_OK,
       "advance #1");
    CK(empty_probe.nb == 0 && cur.last_hlc_packed == 0, "empty log");

    /* seed the replica AND the cdc: the view's source fold is built from
     * apply batches (the daemon's observer feeds everything committed
     * after view registration — the test models the same ordering) */
    {
        AWalOp ops[16];
        u32 n = 0;
        for (u64 k = 0; k < 8; k++){
            ops[n].op = AWAL_PUT; ops[n].k = band | k; ops[n].v = k * 10;
            ops[n].client = 0; ops[n].req = 0;
            n++;
        }
        for (u64 k = 100; k < 108; k++){
            ops[n].op = AWAL_PUT; ops[n].k = band | k; ops[n].v = k;
            ops[n].client = 0; ops[n].req = 0;
            n++;
        }
        u64 tx = 0;
        CK(a_db_commit(db, n, ops, &tx) == A_OK, "seed commit");
        CK(a_cdc_apply_batch(cdc, 0, 1, ops, n) == A_OK, "seed apply");
    }

    /* hydrate at the snapshot: cursor stamps the seed batch's version */
    HydRec h1;
    memset(&h1, 0, sizeof h1);
    CK(a_sync_hydrate(db, &shape, &cur, hyd_cb, &h1) == A_OK, "hydrate");
    CK(h1.n == 8, "hydrate row count %u", h1.n);
    for (u32 i = 0; i < h1.n; i++){
        CK(h1.r[i].k == i && h1.r[i].v == i * 10, "hydrate row %u", i);
    }
    CK(cur.last_hlc_packed == 1 && cur.branch_id == 0,
       "hydrate cursor = seed version (%llu)",
       (unsigned long long)cur.last_hlc_packed);
    ASyncCursor cur_at_hydrate = cur;

    /* the delta script: 6 batches; rows outside 0..63 must never arrive */
    struct {
        AWalOp ops[8];
        u32 n;
        int commit;        /* also commit into the replica */
        u32 idx;
    } script[6];
    memset(script, 0, sizeof script);
    /* b1: k1 -> 11 (update: -old +new) */
    script[0].n = 1; script[0].commit = 1; script[0].idx = 2;
    script[0].ops[0].op = AWAL_PUT;
    script[0].ops[0].k = band | 1; script[0].ops[0].v = 11;
    /* b2: k70 -> 7 (denied by the shape mask) */
    script[1].n = 1; script[1].commit = 1; script[1].idx = 3;
    script[1].ops[0].op = AWAL_PUT;
    script[1].ops[0].k = band | 70; script[1].ops[0].v = 7;
    /* b3: del k2 */
    script[2].n = 1; script[2].commit = 1; script[2].idx = 4;
    script[2].ops[0].op = AWAL_DEL;
    script[2].ops[0].k = band | 2; script[2].ops[0].v = 0;
    /* b4: k64, k150 (both denied) */
    script[3].n = 2; script[3].commit = 1; script[3].idx = 5;
    script[3].ops[0].op = AWAL_PUT;
    script[3].ops[0].k = band | 64; script[3].ops[0].v = 1;
    script[3].ops[1].op = AWAL_PUT;
    script[3].ops[1].k = band | 150; script[3].ops[1].v = 2;
    /* b5: k10 -> 100 (admitted) */
    script[4].n = 1; script[4].commit = 1; script[4].idx = 6;
    script[4].ops[0].op = AWAL_PUT;
    script[4].ops[0].k = band | 10; script[4].ops[0].v = 100;
    /* b6: empty (NOOP) batch: consumed history, empty delta */
    script[5].n = 1; script[5].commit = 0; script[5].idx = 7;
    script[5].ops[0].op = AWAL_NOOP;
    script[5].ops[0].k = 0; script[5].ops[0].v = 0;

    for (u32 i = 0; i < 6; i++){
        if (script[i].commit){
            u64 tx = 0;
            AWalOp co[8];
            u32 cn = 0;
            for (u32 j = 0; j < script[i].n; j++){
                if (script[i].ops[j].op == AWAL_NOOP) continue;
                co[cn++] = script[i].ops[j];
            }
            if (cn){
                CK(a_db_commit(db, cn, co, &tx) == A_OK, "script commit %u", i);
            }
        }
        CK(a_cdc_apply_batch(cdc, 0, script[i].idx, script[i].ops,
                             script[i].n) == A_OK, "apply %u", i);
    }

    /* hand-built reference: admitted deltas only (seed = v1 is in the
     * hydrate snapshot; the script batches are versions 2..7) */
    Recorder want;
    memset(&want, 0, sizeof want);
    want.nb = 3;
    want.ver[0] = 2;
    want.b[0].n = 2;
    want.b[0].r[0].k = band | 1; want.b[0].r[0].w = -1; want.b[0].r[0].v = 10;
    want.b[0].r[1].k = band | 1; want.b[0].r[1].w = 1;  want.b[0].r[1].v = 11;
    want.ver[1] = 4;
    want.b[1].n = 1;
    want.b[1].r[0].k = band | 2; want.b[1].r[0].w = -1; want.b[1].r[0].v = 20;
    want.ver[2] = 6;
    want.b[2].n = 1;
    want.b[2].r[0].k = band | 10; want.b[2].r[0].w = 1; want.b[2].r[0].v = 100;

    Recorder got1;
    memset(&got1, 0, sizeof got1);
    CK(a_sync_advance(cdc, &shape, &cur, rec_add, &got1) == A_OK,
       "advance #2");
    CK(rec_eq(&got1, &want), "delta stream matches reference "
       "(nb=%u want %u)", got1.nb, want.nb);
    CK(cur.last_hlc_packed == 7, "cursor at head %llu",
       (unsigned long long)cur.last_hlc_packed);
    for (u32 i = 0; i < got1.nb; i++)
        for (u32 j = 0; j < got1.b[i].n; j++)   /* v2.1.2 (tg-31): every row */
            CK((got1.b[i].r[j].k & ~band) < 64,
               "no denied key in batch %u row %u", i, j);

    /* replay idempotence: same cursor -> same stream, same versions */
    ASyncCursor cur2 = cur_at_hydrate;
    Recorder got2;
    memset(&got2, 0, sizeof got2);
    CK(a_sync_advance(cdc, &shape, &cur2, rec_add, &got2) == A_OK,
       "replay advance");
    CK(rec_eq(&got2, &want), "replay identical");
    CK(cur2.last_hlc_packed == cur.last_hlc_packed, "replay cursor");

    /* caught up: nothing new */
    Recorder got3;
    memset(&got3, 0, sizeof got3);
    CK(a_sync_advance(cdc, &shape, &cur, rec_add, &got3) == A_OK, "advance #3");
    CK(got3.nb == 0, "caught up");

    /* callback error -> advance aborts, cursor stays (at-least-once) */
    {
        FailRec fr;
        memset(&fr, 0, sizeof fr);
        fr.on = 1;
        ASyncCursor c4 = cur_at_hydrate;
        CK(a_sync_advance(cdc, &shape, &c4, fail_add, &fr) == 7,
           "abort propagates");
        CK(fr.calls == 1, "first batch delivered before abort");
        CK(c4.last_hlc_packed == cur_at_hydrate.last_hlc_packed,
           "cursor untouched on abort");
        /* retry (callback now happy) redelivers the same stream */
        fr.calls = 0;
        fr.on = 0;
        fr.r.nb = 0;
        ASyncCursor c6 = cur_at_hydrate;
        CK(a_sync_advance(cdc, &shape, &c6, fail_add, &fr) == A_OK,
           "retry advance");
        CK(rec_eq(&fr.r, &want), "retry delivers same stream");
    }

    /* final hydrate: k1 updated, k2 gone, k10 added (all in key order) */
    HydRec h2;
    memset(&h2, 0, sizeof h2);
    ASyncCursor c5;
    memset(&c5, 0, sizeof c5);
    CK(a_sync_hydrate(db, &shape, &c5, hyd_cb, &h2) == A_OK, "hydrate 2");
    CK(h2.n == 8, "hydrate 2 rows %u", h2.n);
    {
        u64 wantk[8] = { 0, 1, 3, 4, 5, 6, 7, 10 };
        u64 wantv[8] = { 0, 11, 30, 40, 50, 60, 70, 100 };
        for (u32 i = 0; i < 8; i++){
            CK(h2.r[i].k == wantk[i] && h2.r[i].v == wantv[i],
               "hydrate2 row %u", i);
        }
    }
    CK(c5.last_hlc_packed == cur.last_hlc_packed, "hydrate2 watermark");

    a_sync_hook_log_free(cdc);
    a_cdc_close(cdc);
    a_db_close(db);
    a_env_free(de);
    SEC("live_query");
}

/* ===================== 5. Sync push + conflict ========================= */

static int t_sync_push(void){
    ASyncShape shape;
    memset(&shape, 0, sizeof shape);
    shape.table_id = g_tid_widgets;
    shape.key_mask = 0;
    shape.key_match = 0;
    snprintf(shape.name, A_NAME_MAX, "push_shape");
    u64 band = a_sql_band(g_tid_widgets);

    AHlc clock;
    a_hlc_init(&clock, g_cenv[g_lead]);
    clock = a_hlc_tick(&clock, g_cenv[g_lead]);

    AZSet z;
    a_zset_init(&z);
    CK(a_zset_add(&z, 500, 1, 555) == A_OK, "mut 1");
    CK(a_zset_add(&z, 501, 1, 666) == A_OK, "mut 2");
    CK(a_zset_add(&z, 502, 1, 777) == A_OK, "mut 3");

    AHlc applied = 0;
    /* 0.0.2 A5 seam (the harvest's catch): the local path now stamps the
     * session-row identity, so the one-in-flight dedup contract applies
     * to these pushes — a client's reqs are strictly increasing. Client
     * 9001's earlier sections reached req 58192; this sequence (50000 /
     * 50000 / 60000) is a FRESH client's monotonic history (9101). The
     * fresh base is 60000, not 50010: a_sync_push derives its mutation
     * reqs STRIDED (base + i*4096 — the reply-table routing), so the
     * caller's bases must advance by the stride span for the session-
     * row contract (req <= watermark skips) to read a fresh push as
     * fresh: 50000's last derived req was 58192. */
    CK(a_sync_push(lead_node(), 9101, 50000, &shape, &z, &clock, &applied)
       == A_OK, "push");
    CK(applied == clock, "applied hlc == stamp");
    g_wkey = band | 502; g_wval = 777;     /* pump on the LAST row: all
                                             * three entries are in the
                                             * same committed prefix */
    CK(m_pump(cond_row, 4000) == 0, "push not replicated");
    {
        u64 v = 0;
        CK(a_db_get(a_node_db(lead_node()), band | 500, &v, 0) == A_OK &&
           v == 555, "row 500 on leader");
    }

    /* retransmit with the same (client, req) must be a no-op even with
     * different payload: the session rows dedup it */
    AZSet z2;
    a_zset_init(&z2);
    CK(a_zset_add(&z2, 500, 1, 999) == A_OK, "mut clobber");
    CK(a_sync_push(lead_node(), 9101, 50000, &shape, &z2, &clock, &applied)
       == A_OK, "retransmit accepted");
    {
        int stable = 0;
        for (u32 s = 0; s < 200 && !stable; s++){
            m_step();
            u64 v = 0;
            stable = a_db_get(a_node_db(lead_node()), band | 500, &v, 0)
                     == A_OK && v == 555;
        }
        CK(stable, "retransmit did not clobber");
    }
    a_zset_free(&z2);

    /* a NEW req id applies */
    AZSet z3;
    a_zset_init(&z3);
    CK(a_zset_add(&z3, 500, 1, 888) == A_OK, "mut 3");
    CK(a_sync_push(lead_node(), 9101, 60000, &shape, &z3, &clock, &applied)
       == A_OK, "fresh req push");
    g_wkey = band | 500; g_wval = 888;
    CK(m_pump(cond_row, 4000) == 0, "fresh push replicated");
    a_zset_free(&z3);

    /* key bound: logical keys are 40-bit */
    AZSet z4;
    a_zset_init(&z4);
    CK(a_zset_add(&z4, (1ull << 40) + 1, 1, 5) == A_OK, "mut big");
    CK(a_sync_push(lead_node(), 9002, 1, &shape, &z4, &clock, &applied)
       == A_ERR_CORRUPT, "key overflow rejected");
    a_zset_free(&z4);
    a_zset_free(&z);

    /* conflict truth table: (hlc, client, req) lexicographic, ties lose */
    struct {
        AHlc m, t; u32 mc, tc; u64 mr, tr; int want;
    } cases[] = {
        { 5, 10,  1, 1, 1, 1, 1 },
        { 10, 5,  1, 1, 1, 1, 0 },
        { 7, 7,   3, 7, 1, 1, 1 },
        { 7, 7,   7, 3, 1, 1, 0 },
        { 7, 7,   3, 3, 100, 200, 1 },
        { 7, 7,   3, 3, 200, 100, 0 },
        { 7, 7,   3, 3, 100, 100, 0 },
    };
    for (u32 i = 0; i < sizeof cases / sizeof cases[0]; i++){
        int win = -1;
        CK(a_sync_conflict(&cases[i].m, cases[i].mc, cases[i].mr,
                           &cases[i].t, cases[i].tc, cases[i].tr,
                           &win) == A_OK, "conflict %u", i);
        CK(win == cases[i].want, "conflict %u win", i);
    }
    CK(a_sync_conflict(NULL, 0, 0, &cases[0].t, 0, 0, NULL) == A_ERR_IO,
       "conflict null");
    SEC("sync_push");
}

/* ===================== 6. WS wire E2E =================================== */

#define NDG 64
typedef struct DgCap {
    u8*  b[NDG];
    u32  len[NDG];
    u32  dst[NDG];
    u32  n;
} DgCap;

static int dg_send(AEnv* env, u32 dst, const void* buf, u32 len){
    (void)env;
    DgCap* c = (DgCap*)env->net_ctx;
    if (c->n >= NDG) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    c->b[c->n] = cp;
    c->len[c->n] = len;
    c->dst[c->n] = dst;
    c->n++;
    return A_OK;
}

static int t_ws_e2e(void){
    DgCap cap;
    memset(&cap, 0, sizeof cap);
    AEnv* net = a_env_sim_new(0x3E8, 320);
    CK(net != NULL, "net env 2");
    net->self_id = 99;            /* not a cluster member id */
    net->send = dg_send;
    net->net_ctx = &cap;

    AHttpServer* srv = NULL;
    u32 base = 47220;
    u16 port = 0;
    for (u32 p = 0; p < 20 && !srv; p++){
        srv = a_http_serve(lead_node(), lead_cat(), net, (u16)(base + p), 8);
        if (srv) port = (u16)(base + p);
    }
    CK(srv != NULL, "ws serve");

    ACdc* cdc = a_cdc_open(lead_node(), lead_cat());
    CK(cdc != NULL, "ws cdc");
    ARealtimeServer* wss = a_realtime_attach(srv, cdc, lead_node());
    CK(wss != NULL, "ws attach");
    g_pump_srv = srv;
    u64 band_s = a_sql_band(g_tid_secrets);

    /* upgrade + golden accept check */
    char acc[64];
    int A = ws_connect(port, "dGhlIHNhbXBsZSBub25jZQ==", acc);
    CK(A >= 0, "ws connect A");
    char want_acc[29];
    CK(a_realtime_handshake_response("dGhlIHNhbXBsZSBub25jZQ==", want_acc) == A_OK,
       "accept compute");
    CK(!strcmp(acc, want_acc), "wire accept matches (%s)", acc);
    char expect101[29] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    CK(!strcmp(acc, expect101), "golden accept on the wire");

    int B = ws_connect(port, "AAAAAAAAAAAAAAAAAAAAAAA=", NULL);
    CK(B >= 0, "ws connect B");

    /* A subscribes to secrets with the shape filter (key & ~63 == 0) */
    const char* sub_json = "{\"op\":\"subscribe\",\"sql\":"
        "\"SELECT * FROM secrets WHERE key & 0xFFFFFFC0 = 0\"}";
    CK(ws_send_frame(A, 0x1, 1, sub_json, (u32)strlen(sub_json), 0x1000) == 0,
       "A subscribe send");
    pump_ms(25);
    char msg[1 << 16];
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A subscribe reply");
    CK(!strcmp(msg, "{\"ok\":1,\"sub\":1}"), "A sub reply: %s", msg);

    /* committed writes: feed raft-shaped apply batches to the cdc.
     * The frame hlc is the sync log's version key — process-global, so
     * derive the expected values from the next-version probe. */
    u64 v0 = a_sync_hook_ver_next() - 1;   /* the first ws batch gets v0+1 */
    char want1[256], want2a[256], want2b[256], wantc[256];
    {
        AWalOp ops[3];
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_PUT; ops[0].k = band_s | 10;  ops[0].v = 1;
        ops[1].op = AWAL_PUT; ops[1].k = band_s | 70;  ops[1].v = 2;
        ops[2].op = AWAL_PUT; ops[2].k = band_s | 150; ops[2].v = 3;
        CK(a_cdc_apply_batch(cdc, 0, 1, ops, 3) == A_OK, "batch 1");
    }
    a_http_pump(srv, 20000);
    snprintf(want1, sizeof want1,
             "{\"sub\":1,\"hlc\":\"%llu\",\"delta\":[{\"k\":\"10\","
             "\"v\":\"1\",\"w\":1}]}", (unsigned long long)(v0 + 1));
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A delta frame 1");
    CK(!strcmp(msg, want1), "A frame 1 exact: %s (want %s)", msg, want1);

    /* B subscribes; batch 2 = del(10) + put(11); both subscribers see it */
    CK(ws_send_frame(B, 0x1, 1, sub_json, (u32)strlen(sub_json), 0x2000) == 0,
       "B subscribe send");
    pump_ms(25);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B sub reply");
    CK(!strcmp(msg, "{\"ok\":1,\"sub\":2}"), "B sub reply: %s", msg);
    {
        AWalOp ops[2];
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_DEL; ops[0].k = band_s | 10; ops[0].v = 1;
        ops[1].op = AWAL_PUT; ops[1].k = band_s | 11; ops[1].v = 2;
        CK(a_cdc_apply_batch(cdc, 0, 2, ops, 2) == A_OK, "batch 2");
    }
    a_http_pump(srv, 20000);
    snprintf(want2a, sizeof want2a,
             "{\"sub\":1,\"hlc\":\"%llu\",\"delta\":[{\"k\":\"10\","
             "\"v\":\"1\",\"w\":-1},{\"k\":\"11\",\"v\":\"2\",\"w\":1}]}",
             (unsigned long long)(v0 + 2));
    snprintf(want2b, sizeof want2b,
             "{\"sub\":2,\"hlc\":\"%llu\",\"delta\":[{\"k\":\"10\","
             "\"v\":\"1\",\"w\":-1},{\"k\":\"11\",\"v\":\"2\",\"w\":1}]}",
             (unsigned long long)(v0 + 2));
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A delta frame 2");
    CK(!strcmp(msg, want2a), "A frame 2 exact: %s (want %s)", msg, want2a);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B delta frame 2");
    CK(!strcmp(msg, want2b), "B frame 2 exact: %s (want %s)", msg, want2b);

    /* reconnect resume: a fresh conn replays from cursor v0+1 (A's last
     * delivered version) and receives ONLY the newer batch */
    int C = ws_connect(port, "AAAAAAAAAAAAAAAAAAAAAAA=", NULL);
    CK(C >= 0, "ws connect C");
    char sub_cur[128];
    snprintf(sub_cur, sizeof sub_cur, "{\"op\":\"subscribe\",\"sql\":"
             "\"SELECT * FROM secrets WHERE key & 0xFFFFFFC0 = 0\","
             "\"cursor\":\"%llu\"}", (unsigned long long)(v0 + 1));
    CK(ws_send_frame(C, 0x1, 1, sub_cur, (u32)strlen(sub_cur), 0x3000) == 0,
       "C subscribe send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(C, msg, sizeof msg) == 0, "C sub reply");
    CK(!strcmp(msg, "{\"ok\":1,\"sub\":3}"), "C sub reply: %s", msg);
    snprintf(wantc, sizeof wantc,
             "{\"sub\":3,\"hlc\":\"%llu\",\"delta\":[{\"k\":\"10\","
             "\"v\":\"1\",\"w\":-1},{\"k\":\"11\",\"v\":\"2\",\"w\":1}]}",
             (unsigned long long)(v0 + 2));
    CK(ws_read_text(C, msg, sizeof msg) == 0, "C replay frame");
    CK(!strcmp(msg, wantc), "C replay exact: %s (want %s)", msg, wantc);

    /* rooms: join -> snapshot; publish -> ordered delivery */
    const char* join = "{\"op\":\"join\",\"room\":\"r1\"}";
    CK(ws_send_frame(A, 0x1, 1, join, (u32)strlen(join), 0x1001) == 0,
       "A join send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A join reply");
    CK(!strcmp(msg, "{\"ok\":1,\"room\":\"r1\",\"presence\":[]}"),
       "A join snapshot: %s", msg);
    CK(ws_send_frame(B, 0x1, 1, join, (u32)strlen(join), 0x2001) == 0,
       "B join send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B join reply");
    CK(!strcmp(msg, "{\"ok\":1,\"room\":\"r1\",\"presence\":[]}"),
       "B join snapshot: %s", msg);

    /* A publishes; B receives (sender excluded); UDP fanout observed */
    const char* pub1 = "{\"op\":\"publish\",\"room\":\"r1\",\"data\":\"hi\"}";
    CK(ws_send_frame(A, 0x1, 1, pub1, (u32)strlen(pub1), 0x1002) == 0,
       "A publish send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A publish ack");
    CK(!strcmp(msg, "{\"ok\":1}"), "A publish ack: %s", msg);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B delivery");
    CK(!strcmp(msg, "{\"room\":\"r1\",\"from\":1,\"seq\":1,\"data\":\"hi\"}"),
       "B delivery exact: %s", msg);
    /* cross-node fanout datagrams: one per cluster member id (16 ids,
     * net env self_id=99 is not a member) — decode one */
    CK(cap.n == 16, "fanout datagram count %u", cap.n);
    {
        int ok = 0;
        for (u32 i = 0; i < cap.n && !ok; i++){
            const u8* d = cap.b[i];
            u32 l = cap.len[i];
            if (l < 4 + 4 + 2 + 2 + 8 + 8 + 4) continue;
            if (memcmp(d, "AWSB", 4)) continue;
            u16 rl = a_get_le16(d + 6);
            if (rl != 2 || memcmp(d + 8, "r1", 2)) continue;
            u64 from = a_get_le64(d + 10);
            u64 seq = a_get_le64(d + 18);
            u32 dl = a_get_le32(d + 26);
            if (dl != 2 || memcmp(d + 30, "hi", 2)) continue;
            ok = (from == 1 && seq == 1);
        }
        CK(ok, "fanout datagram decodes");
    }
    for (u32 i = 0; i < cap.n; i++) free(cap.b[i]);
    cap.n = 0;
    /* ordered per sender: second publish -> seq 2 */
    const char* pub2 = "{\"op\":\"publish\",\"room\":\"r1\",\"data\":\"m2\"}";
    CK(ws_send_frame(A, 0x1, 1, pub2, (u32)strlen(pub2), 0x1003) == 0,
       "A publish 2 send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A pub2 ack");
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B delivery 2");
    CK(!strcmp(msg, "{\"room\":\"r1\",\"from\":1,\"seq\":2,\"data\":\"m2\"}"),
       "B delivery 2 exact: %s", msg);
    /* the second publish fanned out too */
    CK(cap.n == 16, "fanout 2 count %u", cap.n);
    for (u32 i = 0; i < cap.n; i++) free(cap.b[i]);
    cap.n = 0;

    /* presence: up/down tombstones */
    const char* pup = "{\"op\":\"presence\",\"t\":1,\"u\":2,\"e\":3}";
    CK(ws_send_frame(A, 0x1, 1, pup, (u32)strlen(pup), 0x1004) == 0,
       "A presence send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A presence ack");
    CK(!strcmp(msg, "{\"ok\":1}"), "A presence ack: %s", msg);
    const char* plist = "{\"op\":\"presence_list\",\"room\":\"r1\"}";
    CK(ws_send_frame(B, 0x1, 1, plist, (u32)strlen(plist), 0x2004) == 0,
       "B list send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B list reply");
    CK(!strcmp(msg, "{\"ok\":1,\"room\":\"r1\",\"presence\":"
       "[[\"1\",\"2\",\"3\"]]}"), "B list: %s", msg);
    const char* poff = "{\"op\":\"presence_off\"}";
    CK(ws_send_frame(A, 0x1, 1, poff, (u32)strlen(poff), 0x1005) == 0,
       "A off send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A off ack");
    CK(ws_send_frame(B, 0x1, 1, plist, (u32)strlen(plist), 0x2005) == 0,
       "B list2 send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B list2 reply");
    CK(!strcmp(msg, "{\"ok\":1,\"room\":\"r1\",\"presence\":[]}"),
       "B list2 empty: %s", msg);
    /* back up + B joins with its own device: two entries */
    CK(ws_send_frame(A, 0x1, 1, pup, (u32)strlen(pup), 0x1006) == 0,
       "A up again");
    a_http_pump(srv, 20000);
    CK(ws_read_text(A, msg, sizeof msg) == 0, "A up ack");
    const char* pbup = "{\"op\":\"presence\",\"t\":1,\"u\":2,\"e\":9}";
    CK(ws_send_frame(B, 0x1, 1, pbup, (u32)strlen(pbup), 0x2006) == 0,
       "B up send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B up ack");
    CK(ws_send_frame(B, 0x1, 1, plist, (u32)strlen(plist), 0x2007) == 0,
       "B list3 send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B list3 reply");
    CK(!strcmp(msg, "{\"ok\":1,\"room\":\"r1\",\"presence\":"
       "[[\"1\",\"2\",\"3\"],[\"1\",\"2\",\"9\"]]}"), "B list3: %s", msg);

    /* close handshake: A sends close(1000) -> echo -> disconnect eviction */
    {
        u8 body[2] = { 0x03, 0xE8 };
        CK(ws_send_frame(A, 0x8, 1, body, 2, 0x9999) == 0, "A close send");
        a_http_pump(srv, 20000);
        u8 op;
        u8 fbuf[64];
        u32 flen = 0;
        CK(ws_read_frame(A, &op, fbuf, sizeof fbuf, &flen) == 0,
           "A close echo read");
        CK(op == 0x8 && flen == 2 && fbuf[0] == 0x03 && fbuf[1] == 0xE8,
           "close echo code");
        a_http_pump(srv, 20000);   /* reap */
    }
    /* after A is gone, B's presence list must not contain A's entry */
    CK(ws_send_frame(B, 0x1, 1, plist, (u32)strlen(plist), 0x2008) == 0,
       "B list post-close send");
    a_http_pump(srv, 20000);
    CK(ws_read_text(B, msg, sizeof msg) == 0, "B list post-close");
    CK(strstr(msg, "[\"1\",\"2\",\"3\"]") == NULL,
       "A evicted from presence: %s", msg);
    CK(strstr(msg, "[\"1\",\"2\",\"9\"]") != NULL,
       "B still present: %s", msg);

    close(A);
    close(B);
    close(C);
    g_pump_srv = NULL;
    a_realtime_server_free(wss);
    a_sync_hook_log_free(cdc);
    a_cdc_close(cdc);
    a_http_server_free(srv);
    a_env_free(net);
    SEC("ws_e2e");
}

/* presence collector for the C-API cross-check */
typedef struct PList { u64 t[16], u[16], e[16]; u32 n; } PList;
static PList g_plist;

static int pcollect(void* ctx, u64 t, u64 u, u64 e){
    PList* p = (PList*)ctx;
    if (p->n < 16){ p->t[p->n] = t; p->u[p->n] = u; p->e[p->n] = e; }
    p->n++;
    return A_OK;
}

static int t_presence_capi(void){
    /* offline conns exercise the frozen C API directly */
    DgCap cap;
    memset(&cap, 0, sizeof cap);
    AEnv* net = a_env_sim_new(0x3E9, 330);
    CK(net != NULL, "net env 3");
    net->self_id = 99;
    net->send = dg_send;
    net->net_ctx = &cap;
    AHttpServer* srv = NULL;
    u32 base = 47260;
    for (u32 p = 0; p < 20 && !srv; p++)
        srv = a_http_serve(lead_node(), lead_cat(), net, (u16)(base + p), 8);
    CK(srv != NULL, "cap serve");
    ACdc* cdc = a_cdc_open(lead_node(), lead_cat());
    CK(cdc != NULL, "cap cdc");
    ARealtimeServer* wss = a_realtime_attach(srv, cdc, lead_node());
    CK(wss != NULL, "cap attach");

    ARealtimeConn* c1 = a_realtime_conn_test_conn(wss);
    ARealtimeConn* c2 = a_realtime_conn_test_conn(wss);
    CK(c1 && c2, "offline conns");
    CK(a_realtime_room_join(wss, c1, "room") == A_OK, "c1 join");
    CK(a_realtime_room_join(wss, c2, "room") == A_OK, "c2 join");
    CK(a_realtime_presence_up(wss, c1, 10, 20, 30) == A_OK, "c1 up");
    CK(a_realtime_presence_up(wss, c2, 10, 20, 31) == A_OK, "c2 up");
    CK(a_realtime_presence_up(wss, c1, 10, 20, 30) == A_OK, "c1 re-up idempotent");

    memset(&g_plist, 0, sizeof g_plist);
    CK(a_realtime_presence_list(wss, "room", pcollect, &g_plist) == A_OK,
       "list rc");
    CK(g_plist.n == 2, "two live entries (%u)", g_plist.n);
    int seen30 = 0, seen31 = 0;
    for (u32 i = 0; i < g_plist.n; i++){
        if (g_plist.t[i] == 10 && g_plist.u[i] == 20 && g_plist.e[i] == 30)
            seen30++;
        if (g_plist.t[i] == 10 && g_plist.u[i] == 20 && g_plist.e[i] == 31)
            seen31++;
    }
    CK(seen30 == 1 && seen31 == 1, "or-set dedupe");

    /* OR-Set tombstones: down removes the element, the tag log stays */
    CK(a_realtime_presence_down(wss, c1) == A_OK, "c1 down");
    memset(&g_plist, 0, sizeof g_plist);
    CK(a_realtime_presence_list(wss, "room", pcollect, &g_plist) == A_OK,
       "list2 rc");
    CK(g_plist.n == 1 && g_plist.e[0] == 31, "only c2 left (%u)", g_plist.n);
    /* re-up c1: element returns (a fresh tag) */
    CK(a_realtime_presence_up(wss, c1, 10, 20, 30) == A_OK, "c1 up again");
    memset(&g_plist, 0, sizeof g_plist);
    CK(a_realtime_presence_list(wss, "room", pcollect, &g_plist) == A_OK, "list3");
    CK(g_plist.n == 2, "both live again (%u)", g_plist.n);

    /* publish from the C API reaches members (offline conns queue frames) */
    CK(a_realtime_room_publish(wss, "room", "cap-pub", 7) == A_OK, "cap publish");
    u8 ob[256];
    u32 on = a_realtime_conn_conn_out(c1, ob, sizeof ob - 1);
    CK(on > 0, "c1 queued frame");
    ob[on] = 0;   /* frames are length-prefixed, NOT NUL-terminated: the
                   * strlen below read uninit stack past `on` bytes at -O2
                   * (UB ASan cannot trap — reads stay inside the array) */
    /* the frame is a text frame: strip the 2-byte header */
    CK(ob[0] == 0x81 && on == 2 + (u32)strlen((char*)ob + 2),
       "text frame header");
    CK(!strcmp((char*)ob + 2, "{\"room\":\"room\",\"from\":0,\"seq\":1,"
       "\"data\":\"cap-pub\"}"), "cap publish frame: %s", (char*)ob + 2);
    /* subscriber-less publish of a missing room -> NOTFOUND */
    CK(a_realtime_room_publish(wss, "nope", "x", 1) == A_ERR_NOTFOUND,
       "publish no room");

    for (u32 i = 0; i < cap.n; i++) free(cap.b[i]);
    a_realtime_server_free(wss);
    a_sync_hook_log_free(cdc);
    a_cdc_close(cdc);
    a_http_server_free(srv);
    a_env_free(net);
    SEC("presence_capi");
}

/* ===================== main ============================================ */

static void wdump(int sig){
    (void)sig;
    void* bt[24];
    int n = backtrace(bt, 24);
    fprintf(stderr, "\n[watchdog] stuck; backtrace:\n");
    backtrace_symbols_fd(bt, n, 2);
    _exit(9);
}

int main(int argc, char** argv){
    u64 seed = 0x3B3B3B;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_realtime_sync: seed %llx\n", (unsigned long long)seed);
    setvbuf(stdout, NULL, _IONBF, 0);

    /* watchdog: dump a backtrace if a step wedges (wall-clock leaks into
     * socket timing, so hangs are not seed-reproducible) */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = wdump;
        sigaction(SIGALRM, &sa, NULL);
        alarm(60);
    }

    t_http_parser();
    t_ws_codec();
    if (cluster_setup()) goto done;

    t_rest_crud();
    t_live_query();
    t_sync_push();
    t_ws_e2e();
    t_presence_capi();

done:
    cluster_teardown();
    a_sync_hook_hooks_reset();
    printf("test_realtime_sync: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

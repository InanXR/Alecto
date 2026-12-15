/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_pgwire.c — wave-3A gate: PostgreSQL wire protocol v3.0 server.
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. parser unit: startup/SSL/tagged framing, every-boundary splits,
 *      garbage lengths, error latching + reset, multi-message feeds
 *   2. serializer golden bytes: 'Z','E','T','D','Q' vs hand-computed vectors
 *   3. SCRAM-SHA-256 E2E over an env TCP pair: positive, wrong password,
 *      tampered client-final (client shim built on crypto.h directly)
 *   4. loopback E2E on a real 2-node raft cluster: SSLRequest -> 'N',
 *      Startup + SCRAM, simple 'Q' SELECT, extended Parse/Bind/Describe/
 *      Execute/Sync, portal suspension, pg_catalog introspection
 *   5. a_pgwire_serve accept-loop smoke (forked server, raw v3 client)
 *   6. seeded random-byte fuzz: 100k frames through the pure parser
 *
 * Data rows are real raft-replicated rows: the test submits CL_OP_PUTs
 * through the leader's client path and pumps until both replicas see them.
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
#include "crypto.h"
#include "pgwire.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

extern u64 a_sql_band(u64 table_id);   /* plan.c */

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

/* ===================== 1. parser unit =================================== */

static u32 build_startup(u8* su, const char* user){
    /* len | ver 3.0 | "user\0<user>\0\0"; returns total packet size */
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

static int t_parser_basic(void){
    APgwireParser* ps = a_pgwire_parser_new();
    CK(ps != NULL, "parser_new");
    APgwireMsg m;

    u8 su[64];
    u32 n = build_startup(su, "bob");
    int rc = a_pgwire_parse(ps, su, n, &m);
    CK(rc == 1 && m.type == 0x01 && m.len == n - 4,
       "startup msg rc=%d type=%u len=%u want %u", rc, m.type, m.len, n - 4);
    CK(rb32(m.body) == 196608, "startup version in body");
    CK(memcmp(m.body + 4, "user\0bob\0", 10) == 0, "startup params");
    free(m.body);

    /* after a real startup the stream is tagged */
    u8 q[64];
    q[0] = 'Q';
    tb32(q + 1, 4 + 9);
    memcpy(q + 5, "SELECT 1", 9);
    rc = a_pgwire_parse(ps, q, 14, &m);
    CK(rc == 1 && m.type == 'Q' && m.len == 9, "tagged Q rc=%d type=%u", rc, m.type);
    CK(memcmp(m.body, "SELECT 1\0", 9) == 0, "Q body");
    free(m.body);
    a_pgwire_parser_free(ps);

    /* SSL request keeps the parser in startup phase */
    ps = a_pgwire_parser_new();
    u8 ssl[8];
    tb32(ssl, 8);
    tb32(ssl + 4, 80877101);
    rc = a_pgwire_parse(ps, ssl, 8, &m);
    CK(rc == 1 && m.type == 0x02, "sslreq rc=%d type=%u", rc, m.type);
    free(m.body);
    n = build_startup(su, "bob");
    rc = a_pgwire_parse(ps, su, n, &m);
    CK(rc == 1 && m.type == 0x01, "startup after ssl rc=%d type=%u", rc, m.type);
    free(m.body);
    a_pgwire_parser_free(ps);

    /* cancel request */
    ps = a_pgwire_parser_new();
    u8 can[16];
    tb32(can, 16);
    tb32(can + 4, 80877102);
    tb32(can + 8, 12345);
    tb32(can + 12, 777);
    rc = a_pgwire_parse(ps, can, 16, &m);
    CK(rc == 1 && m.type == 0x03 && m.len == 12, "cancel rc=%d", rc);
    free(m.body);
    a_pgwire_parser_free(ps);

    /* protocol 3.1 (196609) is accepted as major-3 */
    ps = a_pgwire_parser_new();
    n = build_startup(su, "bob");
    tb32(su + 4, 196609);
    rc = a_pgwire_parse(ps, su, n, &m);
    CK(rc == 1 && m.type == 0x01, "3.1 startup rc=%d", rc);
    free(m.body);
    a_pgwire_parser_free(ps);
    SEC("parser basics");
}

static int t_parser_split(void){
    u8 stream[128];
    u32 n = 0;
    stream[n] = 'Q'; tb32(stream + n + 1, 4 + 4);
    memcpy(stream + n + 5, "abc\0", 4); n += 9;
    stream[n] = 'Z'; tb32(stream + n + 1, 4); n += 5;
    stream[n] = 'D'; tb32(stream + n + 1, 4 + 7);
    memcpy(stream + n + 5, "1234567", 7); n += 12;
    CK(n == 26, "stream built %u", n);

    for (u32 split = 0; split <= n; split++){
        APgwireParser* ps = a_pgwire_parser_new();
        APgwireMsg m;
        /* flip into stream phase with a minimal startup first */
        u8 su[16];
        tb32(su, 9);
        tb32(su + 4, 196608);
        su[8] = 0;
        int rc = a_pgwire_parse(ps, su, 9, &m);
        CK(rc == 1, "split %u: phase flip rc=%d", split, rc);
        free(m.body);
        u32 got = 0;
        u8 types[8];
        u32 lens[8];
        rc = a_pgwire_parse(ps, stream, split, &m);
        while (rc == 1){
            types[got] = m.type;
            lens[got] = m.len;
            got++;
            free(m.body);
            rc = a_pgwire_parse(ps, NULL, 0, &m);
        }
        rc = a_pgwire_parse(ps, stream + split, n - split, &m);
        while (rc == 1){
            types[got] = m.type;
            lens[got] = m.len;
            got++;
            free(m.body);
            rc = a_pgwire_parse(ps, NULL, 0, &m);
        }
        CK(rc == 0, "split %u: drained rc=%d", split, rc);
        CK(got == 3, "split %u: got %u messages", split, got);
        CK(types[0] == 'Q' && lens[0] == 4, "split %u msg0", split);
        CK(types[1] == 'Z' && lens[1] == 0, "split %u msg1", split);
        CK(types[2] == 'D' && lens[2] == 7, "split %u msg2", split);
        a_pgwire_parser_free(ps);
    }

    for (u32 chunk = 1; chunk <= n; chunk++){
        APgwireParser* ps = a_pgwire_parser_new();
        APgwireMsg m;
        /* flip into stream phase first (the chunk stream is tagged) */
        u8 su[16];
        tb32(su, 9);
        tb32(su + 4, 196608);
        su[8] = 0;
        int rc = a_pgwire_parse(ps, su, 9, &m);
        CK(rc == 1, "chunk %u: phase flip rc=%d", chunk, rc);
        free(m.body);
        u32 got = 0;
        for (u32 off = 0; off < n; off += chunk){
            u32 take = n - off < chunk ? n - off : chunk;
            rc = a_pgwire_parse(ps, stream + off, take, &m);
            while (rc == 1){
                got++;
                free(m.body);
                rc = a_pgwire_parse(ps, NULL, 0, &m);
            }
        }
        CK(got == 3, "chunk %u: got %u", chunk, got);
        a_pgwire_parser_free(ps);
    }
    SEC("parser splits");
}

static int t_parser_errors(void){
    APgwireParser* ps = a_pgwire_parser_new();
    APgwireMsg m;

    /* flip into stream phase with a minimal startup */
    u8 su[16];
    tb32(su, 9);
    tb32(su + 4, 196608);
    su[8] = 0;
    int rc = a_pgwire_parse(ps, su, 9, &m);
    CK(rc == 1, "errors: phase flip rc=%d", rc);
    free(m.body);

    /* tagged len < 4 is a protocol error */
    u8 bad1[5] = { 'Q', 0, 0, 0, 3 };
    rc = a_pgwire_parse(ps, bad1, 5, &m);
    CK(rc < 0, "len<4 tagged rc=%d", rc);
    /* error latches: more feeds keep failing */
    u8 more[8] = { 'Q', 0, 0, 0, 4, 1, 2, 3 };
    rc = a_pgwire_parse(ps, more, 8, &m);
    CK(rc < 0, "latched rc=%d", rc);
    /* reset recovers ("tag+restart"); reset returns to fresh-connection
     * semantics, so the startup handshake repeats first */
    a_pgwire_parser_reset(ps);
    tb32(su, 9);
    tb32(su + 4, 196608);
    su[8] = 0;
    rc = a_pgwire_parse(ps, su, 9, &m);
    CK(rc == 1, "post-reset startup rc=%d", rc);
    free(m.body);
    rc = a_pgwire_parse(ps, more, 8, &m);
    CK(rc == 1 && m.type == 'Q' && m.len == 0, "post-reset rc=%d", rc);
    free(m.body);

    /* startup len < 8: the error fires once the 8-byte header is in */
    a_pgwire_parser_reset(ps);
    u8 bad2[9];
    tb32(bad2, 7);
    tb32(bad2 + 4, 196608);
    bad2[8] = 0;
    rc = a_pgwire_parse(ps, bad2, 9, &m);
    CK(rc < 0, "short startup rc=%d", rc);

    /* garbage protocol version (PGv2) */
    a_pgwire_parser_reset(ps);
    u8 bad3[16];
    tb32(bad3, 16);
    tb32(bad3 + 4, 0x02000000);
    rc = a_pgwire_parse(ps, bad3, 16, &m);
    CK(rc < 0, "v2 startup rc=%d", rc);

    /* oversize startup */
    a_pgwire_parser_reset(ps);
    u8 bad4[8];
    tb32(bad4, 0x00F00000u + 8);
    tb32(bad4 + 4, 196608);
    rc = a_pgwire_parse(ps, bad4, 8, &m);
    CK(rc == A_ERR_TOOBIG, "startup cap rc=%d", rc);
    a_pgwire_parser_free(ps);

    /* oversize tagged message (stream phase: reuse the minimal startup) */
    ps = a_pgwire_parser_new();
    tb32(su, 9);
    tb32(su + 4, 196608);
    su[8] = 0;
    rc = a_pgwire_parse(ps, su, 9, &m);
    CK(rc == 1, "minimal startup");
    free(m.body);
    u8 big[5] = { 'Q', 0x07, 0, 0, 0 };   /* ~117MB > 64MB cap */
    rc = a_pgwire_parse(ps, big, 5, &m);
    CK(rc == A_ERR_TOOBIG, "msg cap rc=%d", rc);
    a_pgwire_parser_free(ps);
    SEC("parser errors");
}

/* ===================== 2. serializer golden bytes ======================== */

static int t_serializer_golden(void){
    u8 buf[512];
    u32 n = a_pgwire_ready('I', buf, sizeof buf);
    static const u8 want_z[6] = { 'Z', 0, 0, 0, 5, 'I' };
    CK(n == 6 && memcmp(buf, want_z, 6) == 0, "ready bytes n=%u", n);

    /* ErrorResponse 'E': S=ERROR C=42601 M=syntax error
     * body = (1+6)+(1+6)+(1+13)+1 = 29 -> len = 33 */
    n = a_pgwire_error("ERROR", "42601", "syntax error", buf, sizeof buf);
    CK(n == 5 + 29, "error size n=%u", n);
    CK(buf[0] == 'E' && rb32(buf + 1) == 33, "error header");
    u8* b = buf + 5;
    CK(b[0] == 'S' && memcmp(b + 1, "ERROR", 5) == 0 && b[6] == 0, "error S");
    CK(b[7] == 'C' && memcmp(b + 8, "42601", 5) == 0 && b[13] == 0, "error C");
    CK(b[14] == 'M' && memcmp(b + 15, "syntax error", 12) == 0 && b[27] == 0,
       "error M");
    CK(b[28] == 0, "error terminator");

    /* RowDescription 'T': 2 cols k,v both int8 (oid 20)
     * body = 2 + 2*(2 + 18) = 42 -> len = 46, total 47 */
    const char* names[2] = { "k", "v" };
    u32 oids[2] = { 20, 20 };
    n = a_pgwire_row_desc(2, names, oids, buf, sizeof buf);
    CK(n == 47, "rowdesc size n=%u", n);
    CK(buf[0] == 'T' && rb32(buf + 1) == 46, "rowdesc header %u", rb32(buf + 1));
    CK(buf[5] == 0 && buf[6] == 2, "rowdesc ncols");
    CK(buf[7] == 'k' && buf[8] == 0, "rowdesc col0 name");
    CK(rb32(buf + 9) == 0, "rowdesc tableoid");
    CK(buf[13] == 0 && buf[14] == 0, "rowdesc attnum");
    CK(rb32(buf + 15) == 20, "rowdesc typoid");
    CK(buf[19] == 0 && buf[20] == 8, "rowdesc typlen int8=8");
    CK(rb32(buf + 21) == 0xFFFFFFFFu, "rowdesc typmod -1");
    CK(buf[25] == 0 && buf[26] == 0, "rowdesc fmt text");
    CK(buf[27] == 'v' && buf[28] == 0, "rowdesc col1 name");

    /* DataRow 'D': 2 values "7","42"
     * body = 2 + (4+1) + (4+2) = 13 -> len 17, total 18 */
    const char* vals[2] = { "7", "42" };
    n = a_pgwire_data_row_text(2, vals, buf, sizeof buf);
    CK(n == 18, "datarow size n=%u", n);
    CK(buf[0] == 'D' && rb32(buf + 1) == 17, "datarow header");
    CK(buf[5] == 0 && buf[6] == 2, "datarow ncols");
    CK(rb32(buf + 7) == 1 && buf[11] == '7', "datarow col0");
    CK(rb32(buf + 12) == 2 && buf[16] == '4' && buf[17] == '2', "datarow col1");

    /* NULL column: length -1; body = 2 + (4+1) + 4 = 11 -> total 16 */
    const char* nvals[2] = { "x", NULL };
    n = a_pgwire_data_row_text(2, nvals, buf, sizeof buf);
    CK(rb32(buf + 12) == 0xFFFFFFFFu, "datarow NULL len");
    CK(n == 16, "datarow NULL size n=%u", n);

    /* generic message: 'Q' with "SELECT 1\0" (9-byte body) */
    n = a_pgwire_msg('Q', (const u8*)"SELECT 1", 9, buf, sizeof buf);
    CK(n == 14 && buf[0] == 'Q' && rb32(buf + 1) == 13, "msg Q n=%u", n);

    /* cap enforcement */
    CK(a_pgwire_ready('I', buf, 5) == (u32)A_ERR_TOOBIG, "ready cap");
    CK(a_pgwire_row_desc(2, names, oids, buf, 40) == (u32)A_ERR_TOOBIG, "rowdesc cap");
    CK(a_pgwire_data_row_text(2, vals, buf, 10) == (u32)A_ERR_TOOBIG, "datarow cap");
    CK(a_pgwire_msg('Q', (const u8*)"abc", 3, buf, 7) == (u32)A_ERR_TOOBIG, "msg cap");
    SEC("serializer goldens");
}

/* ===================== TCP pair (env hooks + OS client) ================== */

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(21000u + ((u32)getpid() * 13u + t * 137u) % 4000u);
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
    return 21000;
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

/* Pump a session until the wire settles. On same-process loopback the
 * kernel may hand the server's recv a multi-write request in separate
 * segments (backlog timing), so one pump per write batch is not enough
 * for a deterministic test; a short bounded pump loop is. The real serve
 * loop is immune by construction (it re-polls every cycle). */
static void pump_settle(APgwireSession* s){
    for (int i = 0; i < 20; i++){
        a_pgwire_session_pump(s);
        usleep(1000);
    }
}

/* ===================== 3. SCRAM E2E ====================================== */

static const char SCRAM_USER[] = "alice";
static const char SCRAM_PASS[] = "correct horse battery staple";

static void test_salt(const char* user, u8 salt[16]){
    char seed[128];
    int n = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s", user);
    u8 h[32];
    a_sha256(seed, (size_t)n, h);
    memcpy(salt, h, 16);
}

static const char* const B64A =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64e(const u8* in, u32 n, char* out){
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3){
        u32 v = ((u32)in[i]) << 16;
        if (i + 1 < n) v |= ((u32)in[i + 1]) << 8;
        if (i + 2 < n) v |= (u32)in[i + 2];
        out[o++] = B64A[(v >> 18) & 63];
        out[o++] = B64A[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? B64A[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? B64A[v & 63] : '=';
    }
    out[o] = '\0';
}

static int b64d(const char* s, u32 len, u8* out, u32* outlen){
    u32 o = 0, acc = 0, nbits = 0;
    for (u32 i = 0; i < len; i++){
        char c = s[i];
        if (c == '=') break;
        int d = -1;
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        if (d < 0) return 0;
        acc = (acc << 6) | (u32)d;
        nbits += 6;
        if (nbits >= 8){ out[o++] = (u8)(acc >> (nbits - 8)); nbits -= 8; }
    }
    *outlen = o;
    return 1;
}

/* runs the client side of SCRAM over the pair. tamper: 0 ok, 1 wrong
 * password, 2 corrupt proof byte. */
static int scram_client_run(Pair* pr, APgwireSession* sess, ARng* rng,
                            int tamper, int check_server_sig){
    u8 body[512];
    u32 blen;
    char authmsg[600];
    u8 salted[32], ckey[32];
    int wn = 0;

    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read R");
    CK(g_tag == 'R' && blen >= 8 && rb32(body) == 10, "auth sasl code=%u",
       blen >= 4 ? rb32(body) : 0);
    CK(memcmp(body + 8, "SCRAM-SHA-256", 13) == 0, "mech list");

    /* client-first (no trailing NUL on the wire) */
    char cnc[25];
    for (int i = 0; i < 18; i++) cnc[i] = B64A[a_rng_below32(rng, 64)];
    cnc[18] = '\0';
    char cfirst[128];
    int cn = snprintf(cfirst, sizeof cfirst, "n,,n=,r=%s", cnc);
    CK(cn > 0 && (u32)cn < sizeof cfirst, "cfirst");
    u8 msg[512];
    u32 pl = 14;                                   /* "SCRAM-SHA-256\0" */
    memcpy(msg + 5, "SCRAM-SHA-256\0", 14);
    memcpy(msg + 5 + pl, cfirst, (u32)cn);
    pl += (u32)cn;
    msg[0] = 'p';
    tb32(msg + 1, 4 + pl);
    CK(cwrite(pr->cfd, msg, 5 + pl) == 0, "send client-first");
    pump_settle(sess);

    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read cont");
    CK(g_tag == 'R' && blen > 4 && rb32(body) == 11, "sasl continue");
    char sfirst[256];
    CK(blen - 4 < sizeof sfirst, "sfirst fits");
    memcpy(sfirst, body + 4, blen - 4);
    sfirst[blen - 4] = '\0';

    /* parse from a COPY: the AuthMessage below needs sfirst verbatim */
    char sp[256];
    snprintf(sp, sizeof sp, "%s", sfirst);
    char* combined = strstr(sp, "r=");
    char* s_mark = strstr(sp, "s=");
    char* i_mark = strstr(sp, "i=");
    CK(combined && s_mark && i_mark, "sfirst fields");
    u8 salt[16];
    u32 saltlen = 0;
    char* s_end = strchr(s_mark + 2, ',');
    CK(s_end, "sfirst salt end");
    *s_end = '\0';
    CK(b64d(s_mark + 2, (u32)(s_end - (s_mark + 2)), salt, &saltlen) &&
       saltlen == 16, "salt decode len=%u", saltlen);
    u32 iters = (u32)strtoul(i_mark + 2, NULL, 10);
    CK(iters == 4096, "iters %u", iters);
    char* r_end = strchr(combined + 2, ',');
    CK(r_end, "sfirst r end");
    u32 cnlen = (u32)(r_end - (combined + 2));
    CK(cnlen >= 18 && cnlen <= 82, "combined nonce len %u", cnlen);
    char cnbuf[96];
    memcpy(cnbuf, combined + 2, cnlen);
    cnbuf[cnlen] = '\0';
    CK(strncmp(cnbuf, cnc, 18) == 0, "cnonce prefix");

    const char* pass = (tamper == 1) ? "wrong password" : SCRAM_PASS;
    a_scram_salted_password((const u8*)pass, strlen(pass), salt, iters, salted);
    a_scram_client_key(salted, ckey);
    char cfinal[256];
    snprintf(cfinal, sizeof cfinal, "c=biws,r=%s", cnbuf);
    /* AuthMessage = client-first-bare "," server-first "," client-final-
     * without-proof (the ",p=" placeholder is NOT part of it) */
    wn = snprintf(authmsg, sizeof authmsg, "%s,%s,%s",
                  cfirst + 3, sfirst, cfinal);
    CK(wn > 0 && (u32)wn < sizeof authmsg, "authmsg");
    u8 proof[32];
    a_scram_client_proof(ckey, authmsg, (size_t)wn, proof);
    if (tamper == 2) proof[7] ^= 0x40;
    char pb64[64];
    b64e(proof, 32, pb64);
    strcat(cfinal, ",p=");
    strcat(cfinal, pb64);
    u32 cfl = (u32)strlen(cfinal);
    msg[0] = 'p';
    tb32(msg + 1, 4 + cfl);
    memcpy(msg + 5, cfinal, cfl);
    CK(cwrite(pr->cfd, msg, 5 + cfl) == 0, "send client-final");
    pump_settle(sess);

    if (tamper){
        CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read err");
        CK(g_tag == 'E', "tamper: tag %c", g_tag);
        CK(memmem(body, blen, "28P01", 5) != NULL, "tamper: code");
        return 0;
    }
    /* AuthenticationSASLFinal then AuthenticationOk then ReadyForQuery */
    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read saslfinal");
    CK(g_tag == 'R' && rb32(body) == 12, "sasl final code=%u", rb32(body));
    char* vsig = (char*)body + 4;
    CK(strncmp(vsig, "v=", 2) == 0, "v= marker");
    u8 sig[32];
    u32 siglen = 0;
    CK(b64d(vsig + 2, (u32)strlen(vsig + 2), sig, &siglen) && siglen == 32,
       "sig decode %u", siglen);
    if (check_server_sig)
        CK(a_scram_client_verify_server_sig(salted, authmsg, (size_t)wn, sig)
           == 1, "server signature verify");
    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read ok");
    CK(g_tag == 'R' && blen == 4 && rb32(body) == 0, "auth ok");
    CK(read_frame(pr->cfd, body, sizeof body, &blen) == 0, "read ready");
    CK(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready after auth");
    return 0;
}

static int scram_session_start(AEnv* env, Pair* pr, APgwireSession** out){
    CK(pair_new(env, pr) == 0, "pair");
    u8 salted[32], salt[16];
    test_salt(SCRAM_USER, salt);
    a_scram_salted_password((const u8*)SCRAM_PASS, strlen(SCRAM_PASS),
                            salt, 4096, salted);
    APgwireSession* s = a_pgwire_session_new(NULL, NULL, env, pr->sfd,
                                     a_pgwire_default_query_fn, NULL);
    CK(s != NULL, "session");
    CK(a_pgwire_session_authenticate(s, SCRAM_USER, salted) == A_OK, "authenticate");
    u8 su[64];
    u32 n = build_startup(su, SCRAM_USER);
    CK(cwrite(pr->cfd, su, n) == 0, "send startup");
    pump_settle(s);
    *out = s;
    return 0;
}

static int t_scram_e2e(void){
    AEnv* env = a_env_sim_new(g_seed, 777);
    CK(env != NULL, "sim env");
    Pair pr;
    APgwireSession* s = NULL;
    ARng rng;

    CK(scram_session_start(env, &pr, &s) == 0, "scram session");
    rng = a_rng_seed(g_seed ^ 0x5C4A6, 9);
    CK(scram_client_run(&pr, s, &rng, 0, 1) == 0, "scram positive");
    a_pgwire_session_free(s);               /* closes pr.sfd */
    pair_free(env, &pr);

    CK(scram_session_start(env, &pr, &s) == 0, "scram session 2");
    rng = a_rng_seed(g_seed ^ 0x5C4A7, 10);
    CK(scram_client_run(&pr, s, &rng, 1, 0) == 0, "scram wrong-password");
    a_pgwire_session_free(s);
    pair_free(env, &pr);

    CK(scram_session_start(env, &pr, &s) == 0, "scram session 3");
    rng = a_rng_seed(g_seed ^ 0x5C4A8, 11);
    CK(scram_client_run(&pr, s, &rng, 2, 0) == 0, "scram tampered");
    a_pgwire_session_free(s);
    pair_free(env, &pr);

    a_env_free(env);
    SEC("scram e2e");
}

/* ===================== 4. loopback E2E on raft ========================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static u64 g_tid_events;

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
static int cond_table(void){
    ATableDef d;
    return a_catalog_get(g_ccat[0], g_tid_events, &d) == A_OK;
}

/* ack sink: keeps the client response out of the transport (with no cb
 * the node routes PM_CLIENT_RSP to client_id via env->send — see
 * reply_pending in cluster.c — which would index our 2-node array) */
static void seed_cb(void* ctx, const ARMsg* rsp){
    (void)ctx; (void)rsp;
}

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0xA11EC70 + (u64)i, 400 + (u64)i);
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
        snprintf(dir, sizeof dir, "/pgnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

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
    CK(a_catalog_create_table(g_ccat[lead], &d, &id) == A_OK, "create events");
    g_tid_events = id;
    CK(m_pump(cond_table, 1500) == 0, "table not on node0");

    /* seed 10 rows through the leader's client path (real raft traffic) */
    u64 band = a_sql_band(g_tid_events);
    u64 req = 1;
    u64 client_id = 0x7E57;
    for (u64 k = 1; k <= 10; k++){
        int rc = a_node_client_submit(g_cnode[lead], (u32)client_id, req++,
                                      CL_OP_PUT, band | k, k * 10,
                                      NULL, seed_cb, NULL);
        CK(rc == A_OK, "submit put k=%llu rc=%d", (unsigned long long)k, rc);
        m_step();
    }
    g_want_k = band | 10;
    g_want_v = 100;
    CK(m_pump(cond_row0, 3000) == 0, "row on node0");
    CK(m_pump(cond_row1, 3000) == 0, "row on node1");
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

/* full v3 client: SSLRequest -> 'N', Startup, SCRAM, ready */
static int e2e_connect(AEnv* env, Pair* pr, APgwireSession** sess_out){
    CK(pair_new(env, pr) == 0, "e2e pair");
    u8 salted[32], salt[16];
    test_salt(SCRAM_USER, salt);
    a_scram_salted_password((const u8*)SCRAM_PASS, strlen(SCRAM_PASS),
                            salt, 4096, salted);
    APgwireSession* s = a_pgwire_session_new(g_cnode[0], g_ccat[0], env, pr->sfd,
                                     a_pgwire_default_query_fn, NULL);
    CK(s != NULL, "e2e session");
    CK(a_pgwire_session_authenticate(s, SCRAM_USER, salted) == A_OK, "e2e auth");

    u8 msg[64];
    tb32(msg, 8);
    tb32(msg + 4, 80877101);
    CK(cwrite(pr->cfd, msg, 8) == 0, "sslreq send");
    pump_settle(s);
    u8 N = 0;
    CK(cread(pr->cfd, &N, 1) == 0 && N == 'N', "ssl reply %c", N);

    u8 su[64];
    u32 n = build_startup(su, SCRAM_USER);
    CK(cwrite(pr->cfd, su, n) == 0, "e2e startup");
    pump_settle(s);
    ARng rng = a_rng_seed(g_seed ^ 0xE2E, 21);
    CK(scram_client_run(pr, s, &rng, 0, 1) == 0, "e2e scram");
    *sess_out = s;
    return 0;
}

static int send_simple(Pair* pr, APgwireSession* s, const char* sql){
    u8 msg[1152];
    u32 ql = (u32)strlen(sql) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, sql, ql);
    if (cwrite(pr->cfd, msg, 5 + ql)) return -1;
    pump_settle(s);
    return A_OK;
}

static int t_e2e_simple(void){
    AEnv* env = a_env_sim_new(g_seed, 888);
    CK(env != NULL, "e2e env");
    Pair pr;
    APgwireSession* s = NULL;
    CK(e2e_connect(env, &pr, &s) == 0, "connect");

    CK(send_simple(&pr, s, "SELECT * FROM events WHERE k < 5 ORDER BY k ASC")
       == A_OK, "simple query");
    u8 body[4096];
    u32 blen;
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read T");
    CK(g_tag == 'T', "want T got %c", g_tag);
    CK(blen == 42, "T len %u", blen);          /* 2 cols k,v */
    CK(body[0] == 0 && body[1] == 2, "T ncols");
    CK(memcmp(body + 2, "k\0", 2) == 0 && rb32(body + 10) == 20, "T col k");
    u64 expect_k = 1;
    for (u32 r = 0; r < 4; r++){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read D");
        CK(g_tag == 'D', "want D got %c", g_tag);
        CK(body[0] == 0 && body[1] == 2, "D ncols");
        char ktxt[24], vtxt[24];
        snprintf(ktxt, sizeof ktxt, "%llu", (unsigned long long)expect_k);
        snprintf(vtxt, sizeof vtxt, "%llu", (unsigned long long)(expect_k * 10));
        u32 klen = rb32(body + 2);
        CK(klen == strlen(ktxt) &&
           memcmp(body + 6, ktxt, klen) == 0, "D k row %u", r);
        u32 vlen = rb32(body + 6 + klen);
        CK(vlen == strlen(vtxt) &&
           memcmp(body + 10 + klen, vtxt, vlen) == 0, "D v row %u", r);
        expect_k++;
    }
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read C");
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "SELECT 4", 8) == 0,
       "cmd complete tag %c blen %u", g_tag, blen);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z");
    CK(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready");

    /* aggregate via simple query */
    CK(send_simple(&pr, s, "SELECT COUNT(*) FROM events") == A_OK, "agg query");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read T agg");
    CK(g_tag == 'T' && body[1] == 1 && memcmp(body + 2, "count\0", 6) == 0,
       "agg rowdesc");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read D agg");
    CK(g_tag == 'D' && body[1] == 1 && rb32(body + 2) == 2 &&
       memcmp(body + 6, "10", 2) == 0, "agg value tag=%c ncols=%u len=%u %.8s",
       g_tag, body[1], rb32(body + 2), (char*)body + 6);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read C agg");
    CK(g_tag == 'C' && memcmp(body, "SELECT 1", 8) == 0, "agg complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z agg");
    CK(g_tag == 'Z', "agg ready");

    /* unknown relation -> ErrorResponse with 42P01 */
    CK(send_simple(&pr, s, "SELECT * FROM nosuchrel") == A_OK, "err query");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read E");
    CK(g_tag == 'E', "want E got %c", g_tag);
    CK(memmem(body, blen, "42P01", 5) != NULL, "sqlstate 42P01");
    /* alpha wave-3 (additive wire fields): the conflation fix names the
     * relation (before: a bare "relation does not exist"), the V field
     * rides alongside S, and the D detail carries the structured record */
    CK(memmem(body, blen, "VERROR", 6) != NULL, "wave-3: V severity field");
    CK(memmem(body, blen, "relation \"nosuchrel\" does not exist",
              strlen("relation \"nosuchrel\" does not exist")) != NULL,
       "wave-3: named relation");
    CK(memmem(body, blen, "Dthe FROM relation is not registered in the catalog",
              strlen("Dthe FROM relation is not registered in the catalog")) != NULL,
       "wave-3: D detail field");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z err");
    CK(g_tag == 'Z' && body[0] == 'I', "ready after error is 'I'");

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("e2e simple query");
}

static int t_e2e_extended(void){
    AEnv* env = a_env_sim_new(g_seed, 889);
    Pair pr;
    APgwireSession* s = NULL;
    CK(e2e_connect(env, &pr, &s) == 0, "connect ext");

    /* Parse: unnamed statement, 1 param (int8) */
    u8 msg[512];
    u32 o = 5;
    msg[0] = 'P';
    msg[o++] = 0;
    const char* q = "SELECT * FROM events WHERE k = $1";
    memcpy(msg + o, q, strlen(q) + 1);
    o += (u32)strlen(q) + 1;
    tb16(msg, o, 1);
    o += 2;
    tb32(msg + o, 20);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "send parse");
    pump_settle(s);

    /* Bind: unnamed portal/stmt, param "3" */
    o = 5;
    msg[0] = 'B';
    msg[o++] = 0;
    msg[o++] = 0;
    tb16(msg, o, 0);
    o += 2;
    tb32(msg + o, 1);
    o += 4;
    tb32(msg + o, 1);
    o += 4;
    msg[o++] = '3';
    tb16(msg, o, 0);
    o += 2;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "send bind");
    pump_settle(s);

    /* Describe portal */
    o = 5;
    msg[0] = 'D';
    msg[o++] = 'P';
    msg[o++] = 0;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "send describe");
    pump_settle(s);

    /* Execute (max_rows 0 = all) + Sync */
    o = 5;
    msg[0] = 'E';
    msg[o++] = 0;
    tb32(msg + o, 0);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "send execute");
    o = 5;
    msg[0] = 'S';
    tb32(msg + 1, 4);
    CK(cwrite(pr.cfd, msg, 5) == 0, "send sync");
    pump_settle(s);

    /* expected tag sequence: 1 2 T D C Z (exactly, byte-tag-exact) */
    u8 body[4096];
    u32 blen;
    static const u8 want[6] = { '1', '2', 'T', 'D', 'C', 'Z' };
    for (u32 i = 0; i < 6; i++){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read %c", want[i]);
        CK(g_tag == want[i], "ext tag[%u] got %c want %c", i, g_tag, want[i]);
        if (want[i] == 'D'){
            /* the single row: k=3, v=30 */
            CK(body[1] == 2, "ext D ncols");
            u32 klen = rb32(body + 2);
            CK(klen == 1 && body[6] == '3', "ext D k");
            u32 vlen = rb32(body + 7);
            CK(vlen == 2 && memcmp(body + 11, "30", 2) == 0, "ext D v");
        }
        if (want[i] == 'C')
            CK(blen == 9 && memcmp(body, "SELECT 1", 8) == 0, "ext C tag");
        if (want[i] == 'Z')
            CK(blen == 1 && body[0] == 'I', "ext Z state");
    }

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("e2e extended protocol");
}

static int t_e2e_extended_rows(void){
    /* suspension: Execute max_rows=2 over 4 matching rows */
    AEnv* env = a_env_sim_new(g_seed, 890);
    Pair pr;
    APgwireSession* s = NULL;
    CK(e2e_connect(env, &pr, &s) == 0, "connect ext2");

    u8 msg[512];
    u32 o = 5;
    msg[0] = 'P';
    msg[o++] = 0;
    const char* q = "SELECT * FROM events WHERE k < $1 ORDER BY k ASC";
    memcpy(msg + o, q, strlen(q) + 1);
    o += (u32)strlen(q) + 1;
    tb16(msg, o, 1);
    o += 2;
    tb32(msg + o, 20);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "parse2");
    pump_settle(s);

    /* Bind param "5" -> k < 5 -> rows k=1..4 */
    o = 5;
    msg[0] = 'B';
    msg[o++] = 0;
    msg[o++] = 0;
    tb16(msg, o, 0);
    o += 2;
    tb32(msg + o, 1);
    o += 4;
    tb32(msg + o, 1);
    o += 4;
    msg[o++] = '5';
    tb16(msg, o, 0);
    o += 2;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "bind2");
    pump_settle(s);

    /* Execute max_rows 2 -> 2 rows + PortalSuspended */
    o = 5;
    msg[0] = 'E';
    msg[o++] = 0;
    tb32(msg + o, 2);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "exec max2");
    pump_settle(s);

    /* drain the Parse/Bind acknowledgements first */
    u8 body[4096];
    u32 blen;
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 1");
    CK(g_tag == '1' && blen == 0, "parse2 ack tag=%c", g_tag);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 2");
    CK(g_tag == '2' && blen == 0, "bind2 ack tag=%c", g_tag);

    for (int r = 0; r < 2; r++){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read D susp");
        CK(g_tag == 'D' && body[1] == 2, "susp row %d tag %c", r, g_tag);
    }
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read s");
    CK(g_tag == 's' && blen == 0, "portal suspended tag %c", g_tag);

    /* Execute again with max_rows 2 -> remaining rows + CommandComplete */
    o = 5;
    msg[0] = 'E';
    msg[o++] = 0;
    tb32(msg + o, 2);
    o += 4;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "exec resume");
    pump_settle(s);
    u64 want_k = 3;
    for (int r = 0; r < 2; r++){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read D res");
        CK(g_tag == 'D', "resume row %d tag %c", r, g_tag);
        char ktxt[24];
        snprintf(ktxt, sizeof ktxt, "%llu", (unsigned long long)want_k);
        u32 klen = rb32(body + 2);
        CK(klen == 1 && body[6] == ktxt[0], "resume k=%llu",
           (unsigned long long)want_k);
        want_k++;
    }
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read C res");
    CK(g_tag == 'C' && blen == 9 && memcmp(body, "SELECT 2", 8) == 0,
       "resume complete");

    /* Sync -> Z */
    o = 5;
    msg[0] = 'S';
    tb32(msg + 1, 4);
    CK(cwrite(pr.cfd, msg, 5) == 0, "sync2");
    pump_settle(s);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read Z2");
    CK(g_tag == 'Z' && body[0] == 'I', "final ready");

    /* Close statement -> CloseComplete */
    o = 5;
    msg[0] = 'C';
    msg[o++] = 'S';
    msg[o++] = 0;
    tb32(msg + 1, o - 1);
    CK(cwrite(pr.cfd, msg, o) == 0, "close stmt");
    pump_settle(s);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "read 3");
    CK(g_tag == '3' && blen == 0, "close complete");

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("e2e extended rows + suspension");
}

static int t_e2e_catalog(void){
    AEnv* env = a_env_sim_new(g_seed, 891);
    Pair pr;
    APgwireSession* s = NULL;
    CK(e2e_connect(env, &pr, &s) == 0, "connect cat");

    CK(send_simple(&pr, s, "SELECT * FROM pg_type") == A_OK, "pg_type");
    u8 body[8192];
    u32 blen;
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "cat T");
    CK(g_tag == 'T', "cat rowdesc tag %c", g_tag);
    CK(body[0] == 0 && body[1] == 14, "pg_type ncols %u", body[1]);
    u32 nrows = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "cat D read");
        if (g_tag != 'D') break;
        nrows++;
        if (nrows == 1){
            CK(body[1] == 14, "first row ncols");
            u32 l0 = rb32(body + 2);
            CK(l0 == 2 && memcmp(body + 6, "16", 2) == 0, "row0 oid");
            u32 l1 = rb32(body + 6 + 2);
            CK(l1 == 4 && memcmp(body + 12, "bool", 4) == 0, "row0 typname");
        }
    }
    CK(nrows == 32, "pg_type rows %u", nrows);
    CK(g_tag == 'C' && blen == 10 && memcmp(body, "SELECT 32", 9) == 0,
       "cat complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "cat Z");
    CK(g_tag == 'Z', "cat ready");

    /* projection: SELECT typname, oid FROM pg_type */
    CK(send_simple(&pr, s, "SELECT typname, oid FROM pg_type") == A_OK,
       "pg_type proj");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "proj T");
    CK(g_tag == 'T' && body[1] == 2, "proj ncols");
    CK(memcmp(body + 2, "typname\0", 8) == 0, "proj col0");
    u32 nrows2 = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "proj D");
        if (g_tag != 'D') break;
        CK(body[1] == 2, "proj row shape");
        nrows2++;
    }
    CK(nrows2 == 32, "proj rows %u", nrows2);
    CK(g_tag == 'C', "proj complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "proj Z");
    CK(g_tag == 'Z', "proj ready");

    /* qualified projection with alias + LIMIT */
    CK(send_simple(&pr, s,
                   "SELECT pg_type.typname AS t FROM pg_type LIMIT 3") == A_OK,
       "qual");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "qual T");
    CK(g_tag == 'T' && body[1] == 1 && memcmp(body + 2, "t\0", 2) == 0,
       "qual col alias");
    u32 nrows3 = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "qual D");
        if (g_tag != 'D') break;
        nrows3++;
    }
    CK(nrows3 == 3, "LIMIT 3 rows %u", nrows3);
    CK(g_tag == 'C', "qual complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "qual Z");
    CK(g_tag == 'Z', "qual ready");

    /* unknown catalog column -> 42703 */
    CK(send_simple(&pr, s, "SELECT nosuch FROM pg_type") == A_OK, "bad col");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "badcol E");
    CK(g_tag == 'E' && memmem(body, blen, "42703", 5) != NULL, "badcol code");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "badcol Z");
    CK(g_tag == 'Z', "badcol ready");

    /* pg_class: 5 view rows + the events table */
    CK(send_simple(&pr, s, "SELECT relname, relkind FROM pg_class") == A_OK,
       "pg_class");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "class T");
    CK(g_tag == 'T' && body[1] == 2, "class cols");
    u32 class_rows = 0;
    int saw_events = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "class D");
        if (g_tag != 'D') break;
        class_rows++;
        if (memmem(body, blen, "events", 6)) saw_events = 1;
    }
    CK(class_rows == 6, "pg_class rows %u", class_rows);
    CK(saw_events, "pg_class contains events table");
    CK(g_tag == 'C', "class complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "class Z");
    CK(g_tag == 'Z', "class ready");

    /* pg_attribute: 2 rows for events (k, v) */
    CK(send_simple(&pr, s, "SELECT attname FROM pg_attribute") == A_OK,
       "pg_attribute");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "attr T");
    CK(g_tag == 'T' && body[1] == 1, "attr col");
    u32 attr_rows = 0;
    int saw_k = 0, saw_v = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "attr D");
        if (g_tag != 'D') break;
        attr_rows++;
        if (blen == 7 && body[6] == 'k') saw_k++;
        if (blen == 7 && body[6] == 'v') saw_v++;
    }
    CK(attr_rows == 2, "pg_attribute rows %u", attr_rows);
    CK(saw_k == 1 && saw_v == 1, "pg_attribute k,v cols");
    CK(g_tag == 'C', "attr complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "attr Z");
    CK(g_tag == 'Z', "attr ready");

    /* pg_namespace: 2 rows */
    CK(send_simple(&pr, s, "SELECT nspname FROM pg_namespace") == A_OK, "ns");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "ns T");
    u32 ns_rows = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "ns D");
        if (g_tag != 'D') break;
        ns_rows++;
    }
    CK(ns_rows == 2, "pg_namespace rows %u", ns_rows);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "ns Z");
    CK(g_tag == 'Z', "ns ready");

    /* pg_database: 3 rows */
    CK(send_simple(&pr, s, "SELECT datname FROM pg_database") == A_OK, "db");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "db T");
    u32 db_rows = 0;
    for (;;){
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "db D");
        if (g_tag != 'D') break;
        db_rows++;
    }
    CK(db_rows == 3, "pg_database rows %u", db_rows);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "db Z");
    CK(g_tag == 'Z', "db ready");

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("e2e pg_catalog");
}

/* ============ 6. wave 7A — the aggregate wire contract (BUG-Q2/Q3) ======
 * Q2: pgwire types aggregate columns int8 (OID 20, signed); PostgreSQL
 * errors 22003 on int8 sum overflow, so the engine's checked fold maps
 * to exactly that SQLSTATE on the wire.
 * Q3: the SQL standard returns NULL for SUM/AVG/MIN/MAX over an empty
 * input (COUNT stays 0). The engine's no-NULL (k,v) model publishes the
 * (0,0)/agg_n==0 row; run_sink translates it to a NULL field (len -1). */

static int t_e2e_agg_wire(void){
    AEnv* env = a_env_sim_new(g_seed, 889);
    CK(env != NULL, "agg env");
    Pair pr;
    APgwireSession* s = NULL;
    CK(e2e_connect(env, &pr, &s) == 0, "agg connect");

    u8 body[4096];
    u32 blen;

    /* seed three 0x6000000000000000 rows at k=900..902 through the
     * leader's real client path — SUM over them is 0x1200000000000000,
     * past the u64/int8 domain */
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    u64 band = a_sql_band(g_tid_events);
    u64 req = 100;
    for (u64 k = 900; k <= 902; k++){
        int rc = a_node_client_submit(g_cnode[lead], 0x7E57, req++,
                                      CL_OP_PUT, band | k,
                                      0x6000000000000000ull,
                                      NULL, seed_cb, NULL);
        CK(rc == A_OK, "agg seed submit k=%llu", (unsigned long long)k);
        m_step();
    }
    g_want_k = band | 902;
    g_want_v = 0x6000000000000000ull;
    CK(m_pump(cond_row0, 3000) == 0, "agg seed row0");
    CK(m_pump(cond_row1, 3000) == 0, "agg seed row1");

    /* ---- Q2: the overflow is a LOUD 22003, not a wrapped value. The
     * RowDescription goes out first (pg_exec_one classifies + describes
     * before executing), the ErrorResponse follows it. ---- */
    CK(send_simple(&pr, s, "SELECT SUM(v) FROM events WHERE k >= 900") == A_OK,
       "Q2 send");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q2 read T");
    CK(g_tag == 'T' && body[1] == 1, "Q2 rowdesc (sum int8) tag=%c", g_tag);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q2 read E");
    CK(g_tag == 'E', "Q2 want E got %c", g_tag);
    CK(memmem(body, blen, "22003", 5) != NULL,
       "Q2 sqlstate 22003 (int8 out of range)");
    CK(memmem(body, blen, "overflow", 8) != NULL, "Q2 message names it");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q2 read Z");
    CK(g_tag == 'Z' && body[0] == 'I', "Q2 ready after error");

    /* ---- Q3: empty SUM -> a single DataRow whose one field is NULL ---- */
    CK(send_simple(&pr, s, "SELECT SUM(v) FROM events WHERE k > 1000") == A_OK,
       "Q3 send sum");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 read T");
    CK(g_tag == 'T' && body[1] == 1 && memcmp(body + 2, "sum\0", 4) == 0,
       "Q3 rowdesc sum");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 read D");
    CK(g_tag == 'D' && blen == 6 && body[1] == 1 &&
       rb32(body + 2) == 0xFFFFFFFFu,
       "Q3 NULL DataRow: tag=%c blen=%u ncols=%u len=%u (the old wire "
       "sent the value 0 here)", g_tag, blen, body[1], rb32(body + 2));
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 read C");
    CK(g_tag == 'C' && memcmp(body, "SELECT 1", 8) == 0, "Q3 complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 read Z");
    CK(g_tag == 'Z', "Q3 ready");

    /* MIN/MAX/AVG over empty are NULL too */
    const char* empties[3] = { "MIN", "MAX", "AVG" };
    for (int i = 0; i < 3; i++){
        char sql[80];
        snprintf(sql, sizeof sql,
                 "SELECT %s(v) FROM events WHERE k > 1000", empties[i]);
        CK(send_simple(&pr, s, sql) == A_OK, "Q3 send %s", empties[i]);
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 %s T",
           empties[i]);
        CK(g_tag == 'T', "Q3 %s rowdesc", empties[i]);
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 %s D",
           empties[i]);
        CK(g_tag == 'D' && blen == 6 && rb32(body + 2) == 0xFFFFFFFFu,
           "Q3 %s NULL field", empties[i]);
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 %s C",
           empties[i]);
        CK(g_tag == 'C', "Q3 %s complete", empties[i]);
        CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 %s Z",
           empties[i]);
        CK(g_tag == 'Z', "Q3 %s ready", empties[i]);
    }

    /* ---- COUNT over empty stays 0 (the SQL standard) ---- */
    CK(send_simple(&pr, s, "SELECT COUNT(*) FROM events WHERE k > 1000")
       == A_OK, "Q3 send count");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 count T");
    CK(g_tag == 'T', "Q3 count rowdesc");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 count D");
    CK(g_tag == 'D' && body[1] == 1 && rb32(body + 2) == 1 &&
       body[6] == '0', "Q3 count is 0, not NULL (len=%u %.2s)",
       rb32(body + 2), (char*)body + 6);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 count C");
    CK(g_tag == 'C', "Q3 count complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 count Z");
    CK(g_tag == 'Z', "Q3 count ready");

    /* ---- non-empty control: SUM over k < 5 is 100, a real value ---- */
    CK(send_simple(&pr, s, "SELECT SUM(v) FROM events WHERE k < 5") == A_OK,
       "Q3 send ctrl");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 ctrl T");
    CK(g_tag == 'T', "Q3 ctrl rowdesc");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 ctrl D");
    CK(g_tag == 'D' && body[1] == 1 && rb32(body + 2) == 3 &&
       memcmp(body + 6, "100", 3) == 0,
       "Q3 ctrl value 100 (len=%u %.3s)", rb32(body + 2), (char*)body + 6);
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 ctrl C");
    CK(g_tag == 'C', "Q3 ctrl complete");
    CK(read_frame(pr.cfd, body, sizeof body, &blen) == 0, "Q3 ctrl Z");
    CK(g_tag == 'Z', "Q3 ctrl ready");

    a_pgwire_session_free(s);
    pair_free(env, &pr);
    a_env_free(env);
    SEC("e2e aggregate wire contract (Q2 22003, Q3 NULL, COUNT 0)");
}

/* ===================== 5. a_pgwire_serve smoke (fork) ======================== */

static int t_serve_loop(void){
    u16 port = pick_port();
    pid_t pid = fork();
    CK(pid >= 0, "fork");
    if (pid == 0){
        int rc = a_pgwire_serve(g_cnode[0], g_ccat[0], g_cenv[0], port, 8,
                            30000000ull);
        _exit(rc == A_OK ? 0 : 1);
    }
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(fd >= 0, "client socket");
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
    CK(conn == 0, "client connect");
    u8 msg[16];
    tb32(msg, 8);
    tb32(msg + 4, 80877101);
    CK(cwrite(fd, msg, 8) == 0, "serve sslreq");
    u8 N = 0;
    CK(cread(fd, &N, 1) == 0 && N == 'N', "serve ssl reply");
    close(fd);                       /* EOF: the session drops, serve exits */
    int st = 0;
    u32 waited = 0;
    while (waitpid(pid, &st, WNOHANG) == 0){
        usleep(2000);
        waited += 2;
        CK(waited < 15000, "serve did not exit");
    }
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "serve exit status %d", st);
    SEC("a_pgwire_serve accept loop");
}

/* ===================== 5b. a_pgwire_serve_stop (pgwire-leak-01) =============
 * The embedder's shutdown handle: an in-flight serve (huge deadline)
 * unwinds its full cleanup within one epoll cycle and the listener fd
 * is RELEASED — the same port rebinds immediately, which is exactly
 * the leak the catalog filed (fds + heap held until process exit). */
#include <pthread.h>

typedef struct SrvTh { int rc; u64 deadline_us; } SrvTh;
static u16 g_stop_port;
static void* srv_thread(void* arg){
    SrvTh* t = (SrvTh*)arg;
    t->rc = a_pgwire_serve(g_cnode[0], g_ccat[0], g_cenv[0],
                           g_stop_port, 8, t->deadline_us);
    return NULL;
}

static int t_serve_stop(void){
    g_stop_port = pick_port();
    SrvTh t; t.rc = 0x7BAD; t.deadline_us = 60ull*1000000ull*1000000ull;
    pthread_t th;
    CK(pthread_create(&th, NULL, srv_thread, &t) == 0, "stop: thread");
    /* wait for the listener: connect-probe like the smoke above */
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(fd >= 0, "stop: probe socket");
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(g_stop_port);
    sa.sin6_addr = in6addr_loopback;
    int conn = -1;
    for (int i = 0; i < 500 && conn != 0; i++){
        conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
        if (conn != 0) usleep(2000);
    }
    CK(conn == 0, "stop: serve is listening");
    close(fd);

    a_pgwire_serve_stop();
    struct timespec j0, j1;
    clock_gettime(CLOCK_MONOTONIC, &j0);
    int joined = 0;
    for (int i = 0; i < 2500 && !joined; i++){
        joined = (pthread_tryjoin_np(th, NULL) == 0);
        if (!joined) usleep(2000);
    }
    clock_gettime(CLOCK_MONOTONIC, &j1);
    u64 join_ms = ((u64)j1.tv_sec - (u64)j0.tv_sec) * 1000ull +
                  ((u64)j1.tv_nsec - (u64)j0.tv_nsec) / 1000000ull;
    CK(joined, "stop: serve thread joined (ms=%llu)",
       (unsigned long long)join_ms);
    CK(t.rc == A_ERR_BUSY, "stop: serve unwound with BUSY (rc=%d)", t.rc);
    CK(join_ms < 5000, "stop: unwind bounded (ms=%llu)",
       (unsigned long long)join_ms);

    /* the teeth: the listener fd was RELEASED — the same port binds
     * again immediately. tcp_listen failing here would BE the leak
     * (the fd held until process exit). */
    {
        int lfd2 = g_cenv[0]->tcp_listen(g_cenv[0], g_stop_port);
        CK(lfd2 >= 0, "stop: listener released, port rebinds (rc=%d)", lfd2);
        if (lfd2 >= 0) g_cenv[0]->tcp_close(g_cenv[0], lfd2);
    }
    SEC("a_pgwire_serve_stop");
}

/* ===================== 6. parser fuzz ==================================== */

static int t_fuzz(void){
    APgwireParser* ps = a_pgwire_parser_new();
    CK(ps != NULL, "fuzz parser");
    ARng rng = a_rng_seed(g_seed ^ 0xF00D, 61);
    u8 buf[128];
    APgwireMsg m;

    /* minimal startup: flip into the tagged stream phase */
    u8 su[16];
    tb32(su, 9);
    tb32(su + 4, 196608);
    su[8] = 0;
    int rc = a_pgwire_parse(ps, su, 9, &m);
    CK(rc == 1, "fuzz phase flip");
    free(m.body);

    u64 msgs = 0, errs = 0, resets = 0;
    for (u64 i = 0; i < 100000; i++){
        if (a_rng_below32(&rng, 2) == 0){
            /* valid frame fed in random 1..(len/2+1)-byte chunks; the
             * delivered message must match the generated bytes exactly.
             * Start from a clean stream-phase state so the count is exact. */
            a_pgwire_parser_reset(ps);
            resets++;
            rc = a_pgwire_parse(ps, su, 9, &m);
            CK(rc == 1, "fuzz reflip rc=%d", rc);
            free(m.body);
            u32 blen = a_rng_below32(&rng, 40);
            u8 frame[64];
            frame[0] = (u8)(1 + a_rng_below32(&rng, 255));
            tb32(frame + 1, 4 + blen);
            for (u32 k = 0; k < blen; k++)
                frame[5 + k] = (u8)a_rng_below32(&rng, 256);
            u32 total = 5 + blen;
            u32 off = 0;
            int got = 0;
            while (off < total){
                u32 take = 1 + a_rng_below32(&rng, (total - off) / 2 + 1);
                if (take > total - off) take = total - off;
                rc = a_pgwire_parse(ps, frame + off, take, &m);
                off += take;
                while (rc == 1){
                    CK(got == 0, "fuzz extra message");
                    CK(m.type == frame[0] && m.len == blen,
                       "fuzz frame mismatch type=%u len=%u want %u/%u",
                       m.type, m.len, frame[0], blen);
                    CK(blen == 0 || memcmp(m.body, frame + 5, blen) == 0,
                       "fuzz body corruption");
                    got++;
                    free(m.body);
                    msgs++;
                    rc = a_pgwire_parse(ps, NULL, 0, &m);
                }
                if (rc < 0){
                    errs++;
                    a_pgwire_parser_reset(ps);
                    resets++;
                    rc = a_pgwire_parse(ps, su, 9, &m);
                    if (rc == 1) free(m.body);
                    break;
                }
            }
            CK(got == 1, "fuzz lost a frame (got %d)", got);
        } else {
            /* random garbage chunk */
            u32 n = a_rng_below32(&rng, 65);
            for (u32 k = 0; k < n; k++)
                buf[k] = (u8)a_rng_below32(&rng, 256);
            rc = a_pgwire_parse(ps, buf, n, &m);
            if (rc == 1){
                msgs++;
                CK(m.body != NULL || m.len == 0,
                   "fuzz msg body null len=%u", m.len);
                free(m.body);
            } else if (rc < 0){
                errs++;
                /* error recovery: reset returns to startup phase, so
                 * re-run the startup handshake before more garbage */
                a_pgwire_parser_reset(ps);
                resets++;
                rc = a_pgwire_parse(ps, su, 9, &m);
                if (rc == 1) free(m.body);
            }
        }
    }
    CK(msgs > 40000, "fuzz parsed too few messages: %llu",
       (unsigned long long)msgs);
    printf("    fuzz: msgs=%llu errors=%llu resets=%llu\n",
           (unsigned long long)msgs, (unsigned long long)errs,
           (unsigned long long)resets);
    a_pgwire_parser_free(ps);
    SEC("parser fuzz 100k");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0xA11E;

    if (t_parser_basic()) goto done;
    if (t_parser_split()) goto done;
    if (t_parser_errors()) goto done;
    if (t_serializer_golden()) goto done;
    if (t_scram_e2e()) goto done;
    if (t_fuzz()) goto done;

    if (cluster_setup()) goto done;
    if (t_e2e_simple()) goto done;
    if (t_e2e_extended()) goto done;
    if (t_e2e_extended_rows()) goto done;
    if (t_e2e_catalog()) goto done;
    if (t_e2e_agg_wire()) goto done;
    if (t_serve_loop()) goto done;
    if (t_serve_stop()) goto done;
    cluster_teardown();

done:
    printf("test_pgwire: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

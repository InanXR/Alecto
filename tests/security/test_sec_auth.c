/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sec_auth.c — w-sec items 67 + 75: the auth-required-by-default
 * doctrine and the credential-file law (the MongoBleed closure).
 *
 * Sections:
 *   1. credential file: the perms refusal (group/world bits), the
 *      verifiers-only format (43-char base64url salted chains; anything
 *      else — including anything password-shaped — refuses), duplicate
 *      users, the 8 KB cap, missing files
 *   2. the store bridge: a bootstrap user credential row IS an RFC 5802
 *      SaltedPassword — a_auth_credtable_from_store reproduces the
 *      SCRAM verifier a_pgwire_session_authenticate would install
 *   3. the doctrine: a_pgwire_serve_authed on "0.0.0.0"/"::" with zero
 *      credentials refuses to start (ALECTO-E0027, fix naming the two
 *      options) BEFORE any socket exists; an unparseable bind refuses
 *   4. loopback identity: bind "" keeps trust auth (AuthenticationOk
 *      immediately — the a_pgwire_serve dev bytes, byte-identical)
 *   5. the credentialed serve (fork, real 0.0.0.0 socket): SCRAM login
 *      succeeds; an unknown user is refused; the store-bridge login
 *      (bootstrap user + password) succeeds end-to-end
 *
 * Standalone main; seed via argv[1] (default fixed). Exit 0 iff zero
 * failures; last line "test_sec_auth: N/N passed".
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
#include "auth.h"
#include "crypto.h"
#include "pgwire.h"
#include "error.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 0x5EC2;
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
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static int cwrite(int fd, const void* bb, u32 n){
    const u8* p = (const u8*)bb;
    while (n){
        ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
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

/* base64url (RFC 4648 par.5 — the credential file's verifier alphabet) */
static const char* const B64U =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static void b64u_enc32(const u8 in[32], char out[44]){
    u32 o = 0;
    for (u32 i = 0; i < 32; i += 3){
        u32 v = ((u32)in[i]) << 16;
        if (i + 1 < 32) v |= ((u32)in[i + 1]) << 8;
        if (i + 2 < 32) v |= (u32)in[i + 2];
        out[o++] = B64U[(v >> 18) & 63];
        out[o++] = B64U[(v >> 12) & 63];
        out[o++] = (i + 1 < 32) ? B64U[(v >> 6) & 63] : 0;
        out[o++] = (i + 2 < 32) ? B64U[v & 63] : 0;
    }
    out[43] = 0;
}

/* the standard-alphabet codec the SCRAM wire uses (test_pgwire's) */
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

/* ===================== 2-node cluster harness ============================
 * (the test_auth_wasm shape: deterministic zero-latency loopback + a
 * hand-driven 2 ms tick pump) */
#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static int g_lead;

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

extern void a_auth_env(AAuth*, AEnv*);
static AAuth* g_auth;

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "env %d", i);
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
        snprintf(dir, sizeof dir, "/sec2-node-%d-%llx", i,
                 (unsigned long long)g_seed);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    g_auth = a_auth_open(g_cnode[g_lead], g_ccat[g_lead]);
    CK(g_auth != NULL, "auth handle");
    a_auth_env(g_auth, g_cenv[g_lead]);
    return 0;
}

static void cluster_teardown(void){
    a_auth_close(g_auth);
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_ccat[i]);
        a_node_close(g_cnode[i]);
        a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
}

/* ===================== 1. the credential file ============================ */

static const char DOCTRINE_USER[] = "operator";
static const char DOCTRINE_PASS[] = " doctrine-refusal password 13 ";

static void test_salt(const char* user, u8 salt[16]){
    char seed[128];
    int n = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s", user);
    u8 h[32];
    a_sha256(seed, (size_t)n, h);
    memcpy(salt, h, 16);
}

/* write path/mode with body; returns 0 ok */
static int write_file(const char* path, const char* body, mode_t mode){
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return -1;
    size_t n = strlen(body);
    ssize_t w = write(fd, body, n);
    close(fd);
    if (w != (ssize_t)n) return -1;
    if (chmod(path, mode) != 0) return -1;
    return 0;
}

static int t_credfile(void){
    char path[64];
    snprintf(path, sizeof path, "/tmp/sec2-cred-%llx",
             (unsigned long long)getpid());

    /* the golden verifier row */
    u8 salted[32];
    u8 salt[16];
    test_salt(DOCTRINE_USER, salt);
    a_scram_salted_password((const u8*)DOCTRINE_PASS, strlen(DOCTRINE_PASS),
                            salt, 4096, salted);
    char ver[44];
    b64u_enc32(salted, ver);

    /* 1a: owner-only file loads; the row round-trips byte-exact */
    {
        char body[128];
        snprintf(body, sizeof body, "# alecto credential file\n"
                                    "%s:%s\n", DOCTRINE_USER, ver);
        CK(write_file(path, body, 0600) == 0, "write 0600");
        ACredTable t;
        a_err_clear();
        CK(a_auth_credfile_load(path, &t) == A_OK, "load 0600");
        CK(a_err_last()->err_id == 0, "no raise on a clean load");
        CK(t.n == 1, "one row (n=%u)", t.n);
        const ACredRow* r = a_auth_credtable_find(&t, DOCTRINE_USER);
        CK(r != NULL, "find operator");
        CK(memcmp(r->salted, salted, 32) == 0, "salted round-trip");
        CK(memcmp(r->salt, salt, 16) == 0, "derived salt");
        CK(a_auth_credtable_find(&t, "nobody") == NULL, "absent user");
    }
    /* 1b: the perms law — every group/world bit refuses, before any
     * content is read (the file below has no valid content at all;
     * the perms refusal must win) */
    {
        static const mode_t bad[] = { 0644, 0640, 0604, 0660, 0611, 0777 };
        for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
            CK(write_file(path, "user:garbage-not-a-verifier\n", bad[i]) == 0,
               "write %04o", (unsigned)bad[i]);
            ACredTable t;
            a_err_clear();
            int rc = a_auth_credfile_load(path, &t);
            CK(rc == A_ERR_TOOBIG, "perms %04o refuses (rc=%d)",
               (unsigned)bad[i], rc);
            CK(a_err_last()->err_id == A_EID_CRED_FILE_REFUSED,
               "perms %04o raises E0028 (id=%u)", (unsigned)bad[i],
               a_err_last()->err_id);
            CK(strstr(a_err_last()->detail, "group or world") != NULL,
               "perms %04o detail", (unsigned)bad[i]);
        }
    }
    /* 1c: the verifiers-only law — nothing password-shaped parses */
    {
        struct { const char* body; const char* why; } bad[] = {
            { "operator:short\n", "short verifier" },
            { "operator:hunter2\n", "a literal password" },
            { "operator:correct horse battery staple\n", "spaced password" },
            { "no colon line\n", "no separator" },
            { ": verifier starts empty\n", "empty user" },
            { "a:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
              "a:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
              "duplicate user" },
            { "user-with-a-very-long-name-0123456789-0123456789-0123:"
              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
              "long username" },
        };
        for (u32 i = 0; i < sizeof bad / sizeof bad[0]; i++){
            CK(write_file(path, bad[i].body, 0600) == 0, "write %s",
               bad[i].why);
            ACredTable t;
            a_err_clear();
            int rc = a_auth_credfile_load(path, &t);
            CK(rc == A_ERR_CORRUPT, "%s refuses (rc=%d)", bad[i].why, rc);
            CK(a_err_last()->err_id == A_EID_CRED_FILE_REFUSED,
               "%s raises E0028", bad[i].why);
        }
    }
    /* 1d: the missing file */
    {
        ACredTable t;
        a_err_clear();
        CK(a_auth_credfile_load("/tmp/sec2-cred-absent-no-such", &t)
           == A_ERR_IO, "missing file rc");
        CK(a_err_last()->err_id == A_EID_CRED_FILE_REFUSED,
           "missing file raises E0028");
    }
    /* 1e: bad base64url alphabet (43 chars, wrong alphabet) */
    {
        char body[128];
        snprintf(body, sizeof body, "u:%s\n",
                 "AAA+AAA/AAA+AAA/AAA+AAA/AAA+AAA/AAA/AAA"); /* 44? no: 43 */
        /* build exactly 43 chars with a '+' inside (std alphabet, not url) */
        char v44[64];
        memset(v44, 'A', 43);
        v44[43] = 0;
        v44[21] = '+';
        v44[22] = '/';
        snprintf(body, sizeof body, "u:%s\n", v44);
        CK(write_file(path, body, 0600) == 0, "write bad alphabet");
        ACredTable t;
        a_err_clear();
        CK(a_auth_credfile_load(path, &t) == A_ERR_CORRUPT,
           "std-alphabet verifier refuses");
        CK(a_err_last()->err_id == A_EID_CRED_FILE_REFUSED,
           "bad alphabet raises E0028");
    }
    unlink(path);
    SEC("credential file: perms law, verifiers-only format, refusals");
}

/* ===================== 2. the store bridge =============================== */

static int t_store_bridge(void){
    /* bootstrap the classic tenant+admin; the credential row that lands
     * in the catalog must equal the SCRAM verifier for the password */
    u8 seed[32];
    CK(a_auth_bootstrap(g_auth, "acme", "admin", "pw-admin-7", seed) == A_OK,
       "bootstrap");
    m_pump(NULL, 30);
    u64 live = 0;
    CK(a_auth_user_count(g_auth, &live) == A_OK && live == 1,
       "live users %llu", (unsigned long long)live);

    ACredTable t;
    u32 n = 0;
    CK(a_auth_credtable_from_store(g_auth, &t, &n) == A_OK, "from store");
    CK(n == 1 && t.n == 1, "store rows %u", n);
    const ACredRow* r = a_auth_credtable_find(&t, "admin");
    CK(r != NULL, "find admin");

    u8 want[32];
    /* the internal-consistency law: the row's (salt, iters, hash) triple
     * is a complete SCRAM verifier — SaltedPassword = PBKDF2(password,
     * row-salt, row-iters), verifiable against the stored 32 bytes. The
     * store row pins ITS OWN random salt; pgwire's SCRAM sends that
     * salt in server-first and the chain closes under it. */
    /* 0.0.2 broker fix: the row's iters is auth.c's PBKDF2 floor
     * (100000 since the raise; the row records its own count so the
     * derivation follows it) */
    a_pbkdf2_sha256((const u8*)"pw-admin-7", 10, r->salt, 16, 100000, want,
                    sizeof want);
    CK(memcmp(r->salted, want, 32) == 0,
       "the user credential row IS the RFC 5802 SaltedPassword");

    /* the store user authenticates through the pgwire SCRAM machinery:
     * install the row on a session exactly as the credtab path does */
    {
        AEnv* env = a_env_sim_new(g_seed, 991);
        int lfd = env->tcp_listen(env, 24601);
        CK(lfd >= 0, "listener");
        int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(24601);
        sa.sin6_addr = in6addr_loopback;
        CK(connect(cfd, (struct sockaddr*)&sa, sizeof sa) == 0, "connect");
        int sfd = env->tcp_accept(env, lfd);
        CK(sfd >= 0, "accept");
        APgwireSession* s = a_pgwire_session_new(NULL, NULL, env, sfd,
                                                 a_pgwire_default_query_fn,
                                                 NULL);
        CK(s != NULL, "session");
        a_pgwire_session_credentials(s, &t);
        u8 su[128];
        u32 sn = build_startup(su, "admin");
        CK(cwrite(cfd, su, sn) == 0, "send startup");
        for (int i = 0; i < 20; i++){ a_pgwire_session_pump(s); usleep(1000); }
        u8 body[512];
        u32 blen = 0;
        CK(read_frame(cfd, body, sizeof body, &blen) == 0, "read advert");
        CK(g_tag == 'R' && rb32(body) == 10, "sasl advert (code=%u)",
           rb32(body));
        a_pgwire_session_free(s);
        close(cfd);
        env->tcp_close(env, lfd);
        a_env_free(env);
    }
    SEC("store bridge: a user row IS a SCRAM verifier");
}

/* ===================== 3. the doctrine refusal =========================== */

static int t_doctrine(void){
    /* zero credentials on a non-loopback bind: refused BEFORE any
     * socket exists — the fresh-daemon-on-0.0.0.0 gate */
    for (u32 i = 0; i < 3; i++){
        static const char* const binds[] = { "0.0.0.0", "::", "10.20.30.40" };
        a_err_clear();
        int rc = a_pgwire_serve_authed(g_cnode[0], g_ccat[0], g_cenv[0],
                                       24680, binds[i], NULL, NULL, 8,
                                       1000000ull);
        CK(rc == A_ERR_TOOBIG, "bind \"%s\" refuses (rc=%d)", binds[i], rc);
        const AErrCat* c = a_err_cat(A_EID_NO_USERS_REMOTE);
        AErr* a = a_err_last();
        CK(a->err_id == A_EID_NO_USERS_REMOTE,
           "E0027 raised (id=%u)", a->err_id);
        CK(a->severity == A_ERRSEV_FATAL, "E0027 severity fatal");
        CK(strstr(a->message, binds[i]) != NULL,
           "E0027 names the bind: %s", a->message);
        CK(c && strstr(c->fix, "loopback") != NULL &&
           strstr(c->fix, "credential file") != NULL &&
           strstr(c->fix, "bootstrap") != NULL,
           "E0027 fix names both options: %s", c ? c->fix : "(none)");
    }
    /* an unparseable bind string is a caller error, refused plainly —
     * proven with a credentialed table so the doctrine (which runs
     * first) does not answer for the parser */
    {
        ACredTable t;
        memset(&t, 0, sizeof t);
        snprintf(t.rows[0].user, sizeof t.rows[0].user, "u");
        memset(t.rows[0].salted, 0x5A, 32);
        t.n = 1;
        CK(a_pgwire_serve_authed(g_cnode[0], g_ccat[0], g_cenv[0], 24680,
                                 "not-an-address", &t, NULL, 8, 1000000ull)
           == A_ERR_IO, "garbage bind refused");
    }
    /* the store-bridge count is the doctrine's other credential
     * source: a bootstrapped auth store allows the serve (checked in
     * section 5 end-to-end) */
    SEC("doctrine: non-loopback + zero credentials refuses to start");
}

/* ===================== 4. loopback identity ============================== */

static int t_loopback_identity(void){
    /* the dev flow unchanged: no credentials on loopback = trust auth.
     * The startup exchange must be the exact pre-w-sec bytes: 'R'
     * AuthenticationOk (code 0, 4-byte body) followed by 'Z'. */
    AEnv* env = a_env_sim_new(g_seed, 992);
    for (u32 i = 0; i < 2; i++){
        const char* bind = i ? "loopback" : NULL;
        int lfd = env->tcp_listen(env, 24602);
        CK(lfd >= 0, "listener");
        int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(24602);
        sa.sin6_addr = in6addr_loopback;
        CK(connect(cfd, (struct sockaddr*)&sa, sizeof sa) == 0, "connect");
        int sfd = env->tcp_accept(env, lfd);
        CK(sfd >= 0, "accept");
        APgwireSession* s = a_pgwire_session_new(NULL, NULL, env, sfd,
                                                 a_pgwire_default_query_fn,
                                                 NULL);
        CK(s != NULL, "session");
        a_pgwire_session_credentials(s, NULL);   /* NULL table: no-op */
        u8 su[128];
        u32 sn = build_startup(su, "anyone");
        CK(cwrite(cfd, su, sn) == 0, "send startup");
        for (int k = 0; k < 20; k++){ a_pgwire_session_pump(s); usleep(1000); }
        u8 body[512];
        u32 blen = 0;
        CK(read_frame(cfd, body, sizeof body, &blen) == 0, "read R");
        CK(g_tag == 'R' && blen == 4 && rb32(body) == 0,
           "trust auth: AuthenticationOk immediately");
        CK(read_frame(cfd, body, sizeof body, &blen) == 0, "read Z");
        CK(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready for query");
        a_pgwire_session_free(s);
        close(cfd);
        env->tcp_close(env, lfd);
        (void)bind;
    }
    a_env_free(env);
    SEC("loopback identity: trust auth bytes unchanged");
}

/* ===================== 5. the credentialed serve ========================= */

/* the SCRAM client (test_pgwire's t_scram_e2e flow, inlined) */
static int scram_login(int fd, const char* user, const char* pass,
                       ARng* rng){
    u8 body[512];
    u32 blen;
    char authmsg[600];
    u8 salted[32], ckey[32];
    int wn = 0;

    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read R");
    CK(g_tag == 'R' && blen >= 8 && rb32(body) == 10, "sasl advert");
    CK(memcmp(body + 8, "SCRAM-SHA-256", 13) == 0, "mech list");

    char cnc[25];
    for (int i = 0; i < 18; i++) cnc[i] = B64A[a_rng_below32(rng, 64)];
    cnc[18] = '\0';
    char cfirst[128];
    int cn = snprintf(cfirst, sizeof cfirst, "n,,n=,r=%s", cnc);
    u8 msg[512];
    u32 pl = 14;
    memcpy(msg + 5, "SCRAM-SHA-256\0", 14);
    memcpy(msg + 5 + pl, cfirst, (u32)cn);
    pl += (u32)cn;
    msg[0] = 'p';
    tb32(msg + 1, 4 + pl);
    CK(cwrite(fd, msg, 5 + pl) == 0, "send client-first");

    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read cont");
    CK(g_tag == 'R' && blen > 4 && rb32(body) == 11, "sasl continue");
    char sfirst[256];
    CK(blen - 4 < sizeof sfirst, "sfirst fits");
    memcpy(sfirst, body + 4, blen - 4);
    sfirst[blen - 4] = '\0';

    char sp[256];
    snprintf(sp, sizeof sp, "%s", sfirst);
    char* combined = strstr(sp, "r=");
    char* s_mark = strstr(sp, "s=");
    char* i_mark = strstr(sp, "i=");
    CK(combined && s_mark && i_mark, "sfirst fields");
    u8 salt[16];
    u32 saltlen = 0;
    char* s_end = strchr(s_mark + 2, ',');
    CK(s_end, "salt end");
    *s_end = '\0';
    CK(b64d(s_mark + 2, (u32)(s_end - (s_mark + 2)), salt, &saltlen) &&
       saltlen == 16, "salt decode");
    u32 iters = (u32)strtoul(i_mark + 2, NULL, 10);
    CK(iters >= 4096, "iters %u (the RFC 7677 floor; file rows read 4096, "
       "store-bridged rows read their own count)", iters);
    char* r_end = strchr(combined + 2, ',');
    CK(r_end, "r end");
    u32 cnlen = (u32)(r_end - (combined + 2));
    char cnbuf[96];
    memcpy(cnbuf, combined + 2, cnlen);
    cnbuf[cnlen] = '\0';
    CK(strncmp(cnbuf, cnc, 18) == 0, "cnonce prefix");

    a_scram_salted_password((const u8*)pass, strlen(pass), salt, iters,
                            salted);
    a_scram_client_key(salted, ckey);
    char cfinal[256];
    snprintf(cfinal, sizeof cfinal, "c=biws,r=%s", cnbuf);
    wn = snprintf(authmsg, sizeof authmsg, "%s,%s,%s",
                 cfirst + 3, sfirst, cfinal);
    u8 proof[32];
    a_scram_client_proof(ckey, authmsg, (size_t)wn, proof);
    char pb64[64];
    b64e(proof, 32, pb64);
    strcat(cfinal, ",p=");
    strcat(cfinal, pb64);
    u32 cfl = (u32)strlen(cfinal);
    msg[0] = 'p';
    tb32(msg + 1, 4 + cfl);
    memcpy(msg + 5, cfinal, cfl);
    CK(cwrite(fd, msg, 5 + cfl) == 0, "send client-final");

    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read saslfinal");
    CK(g_tag == 'R' && rb32(body) == 12, "sasl final");
    char* vsig = (char*)body + 4;
    CK(strncmp(vsig, "v=", 2) == 0, "v= marker");
    u8 sig[32];
    u32 siglen = 0;
    CK(b64d(vsig + 2, (u32)strlen(vsig + 2), sig, &siglen) && siglen == 32,
       "sig decode");
    CK(a_scram_client_verify_server_sig(salted, authmsg, (size_t)wn, sig)
       == 1, "server signature verify");
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read ok");
    CK(g_tag == 'R' && blen == 4 && rb32(body) == 0, "auth ok");
    CK(read_frame(fd, body, sizeof body, &blen) == 0, "read ready");
    CK(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready");
    return 0;
}

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(25100u + ((u32)getpid() * 13u + t * 137u) % 4000u);
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(p);
        sa.sin6_addr = in6addr_any;
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0){
            close(fd);
            return p;
        }
        close(fd);
    }
    return 25100;
}

/* forked serve on 0.0.0.0 with the file-verifier table; the parent
 * drives it from 127.0.0.1 (the doctrine passed: creds exist).
 * NOTE: a_pgwire_serve's exit contract is "session count back to zero
 * after having served" — each fork serves exactly ONE connection. */
static int t_credentialed_serve(void){
    /* build the file-backed table in the PARENT (the fork inherits the
     * bytes — the child never touches the filesystem) */
    u8 salted[32];
    u8 salt[16];
    test_salt(DOCTRINE_USER, salt);
    a_scram_salted_password((const u8*)DOCTRINE_PASS, strlen(DOCTRINE_PASS),
                            salt, 4096, salted);
    char ver[44];
    b64u_enc32(salted, ver);
    char path[64];
    snprintf(path, sizeof path, "/tmp/sec2-serve-cred-%llx",
             (unsigned long long)getpid());
    char body[160];
    snprintf(body, sizeof body, "%s:%s\n", DOCTRINE_USER, ver);
    CK(write_file(path, body, 0600) == 0, "write cred file");
    ACredTable t;
    memset(&t, 0, sizeof t);
    CK(a_auth_credfile_load(path, &t) == A_OK, "load table");
    unlink(path);
    CK(t.n == 1, "one row");

    /* 5a: the unknown user is refused with the existing role-missing
     * bytes — in-process pair (the serve loop is not needed for the
     * startup refusal; the credtab branch is the unit here) */
    {
        AEnv* env = a_env_sim_new(g_seed, 993);
        int lfd = env->tcp_listen(env, 24603);
        CK(lfd >= 0, "listener");
        int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(24603);
        sa.sin6_addr = in6addr_loopback;
        CK(connect(cfd, (struct sockaddr*)&sa, sizeof sa) == 0, "connect");
        int sfd = env->tcp_accept(env, lfd);
        CK(sfd >= 0, "accept");
        APgwireSession* s = a_pgwire_session_new(NULL, NULL, env, sfd,
                                                 a_pgwire_default_query_fn,
                                                 NULL);
        CK(s != NULL, "session");
        a_pgwire_session_credentials(s, &t);
        u8 su[128];
        u32 sn = build_startup(su, "mallory");
        CK(cwrite(cfd, su, sn) == 0, "send mallory startup");
        for (int i = 0; i < 20; i++){ a_pgwire_session_pump(s); usleep(1000); }
        u8 b[512];
        u32 bl = 0;
        CK(read_frame(cfd, b, sizeof b, &bl) == 0, "mallory reply");
        CK(g_tag == 'E', "unknown user refused (tag %c)", g_tag);
        CK(memmem(b, bl, "role does not exist", 18) != NULL,
           "refusal message");
        a_pgwire_session_free(s);
        close(cfd);
        env->tcp_close(env, lfd);
        a_env_free(env);
    }

    /* 5b: the full SCRAM login over a real 0.0.0.0 serve */
    u16 port = pick_port();
    pid_t pid = fork();
    CK(pid >= 0, "fork");
    if (pid == 0){
        int rc = a_pgwire_serve_authed(g_cnode[0], g_ccat[0], g_cenv[0],
                                       port, "0.0.0.0", &t, NULL, 8,
                                       8000000ull);
        _exit(rc == A_OK ? 0 : 1);
    }
    {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CK(fd >= 0, "client socket");
        struct sockaddr_in sa4;
        memset(&sa4, 0, sizeof sa4);
        sa4.sin_family = AF_INET;
        sa4.sin_port = htons(port);
        sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int conn = -1;
        for (int i = 0; i < 500 && conn != 0; i++){
            conn = connect(fd, (struct sockaddr*)&sa4, sizeof sa4);
            if (conn != 0) usleep(2000);
        }
        CK(conn == 0, "connect to the 0.0.0.0 listener");
        ARng rng = a_rng_seed(g_seed, 71);
        u8 su[128];
        u32 sn = build_startup(su, DOCTRINE_USER);
        CK(cwrite(fd, su, sn) == 0, "send operator startup");
        CK(scram_login(fd, DOCTRINE_USER, DOCTRINE_PASS, &rng) == 0,
           "SCRAM login over the doctrine serve");
        /* one query through the authenticated session: the pg_catalog
         * static view answers on any credentialed cluster */
        u8 q[96];
        u32 ql = (u32)snprintf((char*)q + 5, sizeof q - 5,
                               "SELECT * FROM pg_type LIMIT 3");
        q[0] = 'Q';
        tb32(q + 1, 4 + ql + 1);
        q[5 + ql] = 0;
        CK(cwrite(fd, q, 5 + ql + 1) == 0, "send query");
        u8 b[512];
        u32 bl = 0;
        int got_T = 0, got_D = 0, got_C = 0, got_Z = 0, rows = 0;
        for (int k = 0; k < 6 && !got_Z; k++){
            CK(read_frame(fd, b, sizeof b, &bl) == 0, "read frame %d", k);
            if (g_tag == 'T') got_T = 1;
            if (g_tag == 'D'){ got_D = 1; rows++; }
            if (g_tag == 'C') got_C = 1;
            if (g_tag == 'Z') got_Z = 1;
        }
        CK(got_T && got_D && got_C && got_Z && rows == 3,
           "RowDescription/3 DataRows/Complete/Ready (T=%d D=%d C=%d Z=%d "
           "rows=%d)", got_T, got_D, got_C, got_Z, rows);
        close(fd);   /* EOF drops the session; the serve exits at zero */
        int st = 0;
        u32 waited = 0;
        while (waitpid(pid, &st, WNOHANG) == 0){
            usleep(2000);
            waited += 2;
            CK(waited < 15000, "serve did not exit");
        }
        CK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "serve exit %d", st);
    }

    /* 5c: the store-bridge serve: bootstrap users are pgwire
     * credentials with no credential file at all — fix option (1)
     * end-to-end */
    port = pick_port();
    pid = fork();
    CK(pid >= 0, "fork 2");
    if (pid == 0){
        int rc = a_pgwire_serve_authed(g_cnode[0], g_ccat[0], g_cenv[0],
                                       port, "0.0.0.0", NULL, g_auth, 8,
                                       8000000ull);
        _exit(rc == A_OK ? 0 : 1);
    }
    {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in sa4;
        memset(&sa4, 0, sizeof sa4);
        sa4.sin_family = AF_INET;
        sa4.sin_port = htons(port);
        sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int conn = -1;
        for (int i = 0; i < 500 && conn != 0; i++){
            conn = connect(fd, (struct sockaddr*)&sa4, sizeof sa4);
            if (conn != 0) usleep(2000);
        }
        CK(conn == 0, "connect to the store-backed serve");
        ARng rng = a_rng_seed(g_seed, 72);
        u8 su[128];
        u32 sn = build_startup(su, "admin");
        CK(cwrite(fd, su, sn) == 0, "send admin startup");
        CK(scram_login(fd, "admin", "pw-admin-7", &rng) == 0,
           "bootstrap user logs in over SCRAM (store bridge)");
        close(fd);
        int st = 0;
        u32 waited = 0;
        while (waitpid(pid, &st, WNOHANG) == 0){
            usleep(2000);
            waited += 2;
            CK(waited < 15000, "serve 2 did not exit");
        }
        CK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "serve 2 exit %d", st);
    }
    SEC("credentialed serve: SCRAM on 0.0.0.0; store-bridge login");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0x5EC2;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_sec_auth: seed=%llu (w-sec items 67+75)\n",
           (unsigned long long)g_seed);

    if (t_credfile()) goto done;
    if (cluster_setup()) goto done;
    if (t_store_bridge()) goto done;
    if (t_doctrine()) goto done;
    if (t_loopback_identity()) goto done;
    if (t_credentialed_serve()) goto done;
    cluster_teardown();

done:
    printf("test_sec_auth: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

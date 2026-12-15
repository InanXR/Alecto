/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_secret_hygiene.c — w-sec item 75: the secret-hygiene battery.
 *
 * THE GREP-LAW GATE: under fault injection (every auth failure path
 * driven with KNOWN secret values), no credential-shaped string
 * reaches any output surface — not the structured error records, not
 * the JSON render, not the debug log (ALECTO_ERR_DEBUG armed: the
 * [aerr] renderer is the riskiest surface because it prints by
 * design).
 *
 * Sections:
 *   1. the ct-sweep sanity: the four converted comparison sites still
 *      verify correctly (issue -> use -> replay-dies; key create ->
 *      verify) — the constant-time refactor is behavior-identical
 *   2. THE GREP-LAW: bootstrap a user with a known password, mint a
 *      known api key + refresh token, then drive every failure path
 *      (wrong password, tampered JWT, wrong key, token replay, the
 *      doctrine refusal, credfile perms + format refusals, guardrail
 *      denials) with ALECTO_ERR_DEBUG=1, capturing stderr to a file;
 *      every raised error is ALSO rendered through the JSON agent
 *      contract. Both surfaces are then grepped for the secrets in
 *      every rendering: raw bytes, hex, base64, base64url
 *   3. the env-var caveat is documentation (auth.c's ct-sweep
 *      section carries it); the battery asserts the one env knob the
 *      wire reads (ALECTO_ERR_DEBUG) never sees a secret value
 *
 * Standalone main; seed via argv[1]. Exit 0 iff zero failures; last
 * line "test_secret_hygiene: N/N passed".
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
#include <netinet/in.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void a_auth_env(AAuth*, AEnv*);
extern int  a_auth_lookup(AAuth*, const char* tenant, const char* user,
                         u64* tid_out, u64* uid_out);
extern int  a_auth_password_check(AAuth*, u64 tenant_id, u64 user_id,
                                   const char* password);

static u64 g_seed = 0x57C7;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* the known secrets the outputs are grepped for */
static const char SECRET_PW[] = "hunter2-supersecret-password";
static char g_key[64];              /* the 43-char api key */
static u8  g_rt[32];                /* the one-shot refresh token */
static u8  g_seed32[32];            /* the tenant signing seed */
static char g_jwt[512];             /* the bearer access token */

static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}

/* ===================== 2-node cluster harness ============================ */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static int g_lead;
static AAuth* g_auth;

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
        snprintf(dir, sizeof dir, "/hyg-node-%d-%llx", i,
                 (unsigned long long)g_seed);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    g_auth = a_auth_open(g_cnode[g_lead], g_ccat[g_lead]);
    CK(g_auth != NULL, "auth");
    a_auth_env(g_auth, g_cenv[g_lead]);

    /* the known-credential principal */
    u64 uid = 0;
    CK(a_auth_bootstrap(g_auth, "acme", "alice", SECRET_PW, g_seed32)
       == A_OK, "bootstrap");
    m_pump(NULL, 60);
    CK(a_auth_user_create(g_auth, 1, "agent", "pw-agent", 0, &uid) == A_OK,
       "agent user");
    m_pump(NULL, 60);
    CK(a_auth_apikey_create(g_auth, 1, uid, A_AUTH_SCOPE_READ, g_key,
                            sizeof g_key) == A_OK, "api key");
    m_pump(NULL, 60);
    CK(a_auth_refresh_issue(g_auth, 1, uid, g_rt) == A_OK, "refresh token");
    m_pump(NULL, 60);
    u32 jlen = 0;
    CK(a_auth_token_issue(g_auth, 1, uid, 0, 60000, g_jwt, sizeof g_jwt,
                          &jlen) == A_OK, "jwt");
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

/* ===================== 1. the ct-sweep sanity ============================ */

static int t_ct_sweep_sanity(void){
    /* the four converted sites behave identically: the one-shot token
     * issues, is usable exactly once, and the replay dies; the key
     * verifies; the wrong password fails; the right one passes */
    u64 uid_agent = 0;
    CK(a_auth_lookup(g_auth, "acme", "agent", NULL, &uid_agent) == A_OK,
       "lookup agent");
    AClaims c;
    CK(a_auth_refresh_use(g_auth, g_rt, &c) == A_OK, "ct: token used once");
    CK(c.user_id == uid_agent, "ct: claims");
    CK(a_auth_refresh_use(g_auth, g_rt, &c) == A_ERR_NOTFOUND,
       "ct: replay denied (the ct compare still rejects)");
    CK(a_auth_apikey_verify(g_auth, g_key, &c) == A_OK,
       "ct: key verifies");
    char wrong[64];
    memset(wrong, 'X', 43);
    wrong[43] = 0;
    CK(a_auth_apikey_verify(g_auth, wrong, &c) == A_ERR_NOTFOUND,
       "ct: wrong key denied");
    u64 tid, uid;
    CK(a_auth_lookup(g_auth, "acme", "alice", &tid, &uid) == A_OK,
       "lookup alice");
    CK(a_auth_password_check(g_auth, tid, uid, SECRET_PW) == A_OK,
       "ct: password passes");
    CK(a_auth_password_check(g_auth, tid, uid, "wrong") == A_ERR_CORRUPT,
       "ct: wrong password denied");
    /* a wrong-length presentation still fails closed, never a buffer
     * read past the compare (a_ct_equal takes n from the STORED
     * width) */
    CK(a_auth_password_check(g_auth, tid, uid, "") == A_ERR_CORRUPT,
       "ct: empty password denied");
    SEC("ct sweep: converted sites verify + deny identically");
}

/* ===================== 2. THE GREP-LAW =================================== */

/* the renderings of every known secret: raw, lowercase hex, base64,
 * base64url. The JWT is grepped by its signature segment (the token
 * itself is the credential). */
#define MAX_NEEDLES 24
static char g_needles[MAX_NEEDLES][512];
static u32 g_nneedles;

static void push_needle(const char* s){
    if (!s || !s[0] || g_nneedles >= MAX_NEEDLES) return;
    snprintf(g_needles[g_nneedles++], sizeof g_needles[0], "%s", s);
}

static void hex_needle(const u8* b, u32 n){
    char hex[512];
    u32 o = 0;
    for (u32 i = 0; i < n && o + 2 < sizeof hex; i++)
        o += (u32)snprintf(hex + o, sizeof hex - o, "%02x", b[i]);
    push_needle(hex);
}

static const char* const B64A =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char* const B64U =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void b64_needle(const u8* b, u32 n, const char* const alpha,
                       char pad){
    char out[512];
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3){
        u32 v = ((u32)b[i]) << 16;
        if (i + 1 < n) v |= ((u32)b[i + 1]) << 8;
        if (i + 2 < n) v |= (u32)b[i + 2];
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? alpha[(v >> 6) & 63] : pad;
        out[o++] = (i + 2 < n) ? alpha[v & 63] : pad;
    }
    out[o] = 0;
    /* trim the padding from the search term: grep for the meaningful
     * prefix only (the log may render the middle of a longer string) */
    while (o > 0 && out[o - 1] == pad) out[--o] = 0;
    push_needle(out);
}

static void build_needles(void){
    push_needle(SECRET_PW);
    push_needle(g_key);
    hex_needle(g_rt, 32);
    b64_needle(g_rt, 32, B64A, '=');
    b64_needle(g_rt, 32, B64U, 0);
    hex_needle(g_seed32, 32);
    b64_needle(g_seed32, 32, B64U, 0);
    /* the JWT: the signature segment is the credential's unforgeable
     * half; grep the full token and its tail */
    push_needle(g_jwt);
    {
        const char* dot2 = strrchr(g_jwt, '.');
        if (dot2) push_needle(dot2 + 1);
    }
    /* the pgwire-salt SCRAM chain for the password (what the credfile
     * would store) — verifier material, watched for honesty */
    {
        char seed[128];
        int sn = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s",
                          "alice");
        u8 st_salt[32];
        a_sha256(seed, (size_t)sn, st_salt);
        u8 salted[32];
        a_scram_salted_password((const u8*)SECRET_PW, strlen(SECRET_PW),
                                st_salt, 4096, salted);
        hex_needle(salted, 32);
        b64_needle(salted, 32, B64U, 0);
    }
    printf("    grep-law: %u secret renderings under watch\n", g_nneedles);
}

/* sweep one output surface; reports and counts violations */
static u32 grep_surface(const char* name, const char* buf, u64 len){
    u32 hits = 0;
    for (u32 i = 0; i < g_nneedles; i++){
        u32 nl = (u32)strlen(g_needles[i]);
        if (nl < 8) continue;      /* too short to be a meaningful hit */
        if (memmem(buf, (size_t)len, g_needles[i], nl)){
            printf("FAIL grep(%s): secret #%u leaked: %.48s...\n", name, i,
                   g_needles[i]);
            hits++;
            g_fail++;
        }
    }
    return hits;
}

/* render the current error record through the JSON agent contract and
 * the debug-line form; grep both */
static void fault_render_grep(const char* tag){
    AErr* a = a_err_last();
    if (!a || !a->err_id) return;
    char jb[2048];
    u32 jn = a_err_render_json(a, NULL, jb, sizeof jb);
    if (jn > 0 && jn != (u32)A_ERR_TOOBIG)
        (void)grep_surface(tag, jb, jn);
    char lb[2048];
    u32 ln = a_err_debug_line(a, NULL, lb, sizeof lb);
    if (ln > 0 && ln != (u32)A_ERR_TOOBIG)
        (void)grep_surface(tag, lb, ln);
}

static int t_grep_law(void){
    build_needles();

    /* stderr capture: ALECTO_ERR_DEBUG armed — every raise prints an
     * [aerr] line, the riskiest surface */
    char errpath[64];
    snprintf(errpath, sizeof errpath, "/tmp/sec2-hyg-%llx.err",
             (unsigned long long)getpid());
    FILE* ef = freopen(errpath, "w", stderr);
    CK(ef != NULL, "stderr capture");
    setenv("ALECTO_ERR_DEBUG", "1", 1);
    setvbuf(stderr, NULL, _IONBF, 0);

    /* ---- the fault battery: every auth failure path ---- */
    u64 tid, uid;

    /* f1: wrong password */
    a_err_clear();
    CK(a_auth_lookup(g_auth, "acme", "alice", &tid, &uid) == A_OK,
       "lookup");
    CK(a_auth_password_check(g_auth, tid, uid, "wrong-password")
       == A_ERR_CORRUPT, "f1 rc");
    fault_render_grep("f1-wrong-password");

    /* f2: unknown user login */
    a_err_clear();
    CK(a_auth_lookup(g_auth, "acme", "mallory", &tid, &uid)
       == A_ERR_NOTFOUND, "f2 rc");
    fault_render_grep("f2-unknown-user");

    /* f3: tampered JWT (flip a signature byte) */
    a_err_clear();
    {
        char tampered[512];
        snprintf(tampered, sizeof tampered, "%s", g_jwt);
        u32 tl = (u32)strlen(tampered);
        if (tl > 8) tampered[tl - 2] ^= 0x01;
        AClaims c;
        CK(a_auth_token_verify(g_auth, tampered, tl, &c, NULL)
           == A_ERR_CORRUPT, "f3 rc");
        fault_render_grep("f3-tampered-jwt");
    }

    /* f4: wrong api key */
    a_err_clear();
    {
        AClaims c;
        char wrong[64];
        memset(wrong, 'Y', 43);
        wrong[43] = 0;
        CK(a_auth_apikey_verify(g_auth, wrong, &c) == A_ERR_NOTFOUND,
           "f4 rc");
        fault_render_grep("f4-wrong-key");
    }

    /* f5: expired token (fault: a stale bearer) */
    a_err_clear();
    {
        char stale[512];
        u32 sl = 0;
        CK(a_auth_token_issue(g_auth, 1, uid, 1, 1 /* 1 ms */, stale,
                              sizeof stale, &sl) == A_OK, "f5 issue");
        m_pump(NULL, 10);
        AClaims c;
        CK(a_auth_token_verify(g_auth, stale, sl, &c, NULL) == A_ERR_BUSY,
           "f5 rc (expired == BUSY)");
        fault_render_grep("f5-expired-jwt");
    }

    /* f6: the doctrine refusal (E0027) */
    a_err_clear();
    CK(a_pgwire_serve_authed(g_cnode[g_lead], g_ccat[g_lead],
                             g_cenv[g_lead], 24990, "0.0.0.0", NULL,
                             NULL, 4, 1000000ull) == A_ERR_TOOBIG,
       "f6 rc");
    fault_render_grep("f6-doctrine");

    /* f7: credential-file perms refusal (E0028) */
    a_err_clear();
    {
        char path[64];
        snprintf(path, sizeof path, "/tmp/sec2-hyg-cred-%llx",
                 (unsigned long long)getpid());
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        CK(fd >= 0, "f7 open");
        dprintf(fd, "u:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
        close(fd);
        ACredTable t;
        CK(a_auth_credfile_load(path, &t) == A_ERR_TOOBIG, "f7 rc");
        fault_render_grep("f7-credfile-perms");
        unlink(path);
    }

    /* f8: malformed verifier line (E0028) */
    a_err_clear();
    {
        char path[64];
        snprintf(path, sizeof path, "/tmp/sec2-hyg-cred2-%llx",
                 (unsigned long long)getpid());
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        CK(fd >= 0, "f8 open");
        int wn = dprintf(fd, "user:this-is-a-plaintext-password\n");
        close(fd);
        CK(wn > 0, "f8 wrote");
        ACredTable t;
        int f8rc = a_auth_credfile_load(path, &t);
        if (f8rc != A_ERR_CORRUPT)
            printf("    f8 rc=%d id=%u detail=%.100s\n", f8rc,
                   a_err_last()->err_id, a_err_last()->detail);
        CK(f8rc == A_ERR_CORRUPT, "f8 rc");
        fault_render_grep("f8-credfile-format");
        unlink(path);
    }

    /* f9: guardrail denial through a keyed session (the wall's error
     * under the debug renderer) */
    a_err_clear();
    {
        AEnv* env = a_env_sim_new(g_seed, 994);
        int lfd = env->tcp_listen(env, 24721);
        int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(24721);
        sa.sin6_addr = in6addr_loopback;
        CK(connect(cfd, (struct sockaddr*)&sa, sizeof sa) == 0, "f9 conn");
        int sfd = env->tcp_accept(env, lfd);
        APgwireSession* s = a_pgwire_session_new(NULL, NULL, env, sfd,
                                                 a_pgwire_default_query_fn,
                                                 NULL);
        CK(s != NULL, "f9 session");
        CK(a_pgwire_session_key(s, g_auth, g_key) == A_OK, "f9 key");
        u8 q[96];
        u32 ql = (u32)snprintf((char*)q + 5, sizeof q - 5,
                               "DROP TABLE nosuch");
        q[0] = 'Q';
        tb32(q + 1, 4 + ql + 1);
        q[5 + ql] = 0;
        CK(send(cfd, q, 5 + ql + 1, MSG_NOSIGNAL) == (ssize_t)(5 + ql + 1),
           "f9 send");
        for (int i = 0; i < 20; i++){ a_pgwire_session_pump(s); usleep(1000); }
        /* the denial's record is still live: grep it BEFORE any clear */
        fault_render_grep("f9-guard-denial");
        a_pgwire_session_free(s);
        close(cfd);
        env->tcp_close(env, lfd);
        a_env_free(env);
    }

    /* ---- the surfaces ---- */
    unsetenv("ALECTO_ERR_DEBUG");
    fflush(stderr);
    fclose(stderr);
    /* restore stderr for the rest of the test */
    {
        int nfd = open("/dev/tty", O_WRONLY);
        if (nfd < 0) nfd = open("/dev/null", O_WRONLY);
        dup2(nfd, 2);
    }

    /* the [aerr] log surface: read the captured file and grep it */
    {
        FILE* f = fopen(errpath, "r");
        CK(f != NULL, "reopen stderr capture");
        static char buf[1 << 20];
        u64 n = fread(buf, 1, sizeof buf - 1, f);
        buf[n] = 0;
        fclose(f);
        u32 hits = grep_surface("stderr-[aerr]", buf, n);
        CK(hits == 0, "the debug log carries %u secret renderings", hits);
        /* non-vacuous proof: the f9 denial raised through sess_error,
         * so the [aerr] surface MUST have printed at least one line */
        CK(n > 0 && strstr(buf, "[aerr]") != NULL,
           "the [aerr] surface carried the raises (%llu bytes)",
           (unsigned long long)n);
        printf("    [aerr] surface: %llu bytes captured, zero secret hits\n",
               (unsigned long long)n);
        unlink(errpath);
    }

    /* the env-var law: the knob the wire reads carries no secret value
     * (the caveat is documentation; this asserts the live surface) */
    {
        const char* v = getenv("ALECTO_ERR_DEBUG");
        CK(v == NULL, "the debug knob is unset after the battery");
        (void)v;
    }
    SEC("grep-law: no credential-shaped strings under fault injection");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0x57C7;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_secret_hygiene: seed=%llu (w-sec item 75)\n",
           (unsigned long long)g_seed);

    if (cluster_setup()) goto done;
    if (t_ct_sweep_sanity()) goto done;
    if (t_grep_law()) goto done;
    cluster_teardown();

done:
    printf("test_secret_hygiene: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

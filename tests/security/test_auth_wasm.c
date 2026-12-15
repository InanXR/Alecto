/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_auth_wasm.c — wave 3D gate: built-in auth/multi-tenancy engine
 * (src/auth/auth.c) + the deterministic WASM sandbox (src/compute/wasm_vm.c).
 *
 * Standalone main; seed via argv[1] (default fixed). Deterministic: the
 * auth cluster runs under sim envs with a hand-driven pump — no time(),
 * no rand(). Exit 0 on pass; last line "test_auth_wasm: N/N passed".
 *
 * Auth sections (each run twice on fresh clusters with the SAME seed;
 * the bootstrap seed / first refresh token / first api key / first JWT
 * must be bit-identical across the runs — the determinism gate):
 *   bootstrap idempotence, PBKDF2 credentials, JWT issue/verify + byte
 *   layout, wrong-signature + expiry + revocation, refresh rotation
 *   (one-shot), api-key scope masks, quota bucket/storage/branch.
 *
 * WASM sections: hand-assembled module bytes (a tiny in-test encoder):
 *   (a) const fn, (b) add, (c) factorial vs fuel, (d) OOB load,
 *   (e) div/rem by zero, (f) unreachable, (g) call_indirect signature
 *   mismatch, (h) deep recursion, (i) host imports (incl. the
 *   "alecto"/"sqludf" bridge name), (j) memory write/read — plus exact
 *   fuel accounting on a hand-counted loop, a_wasm_mem_read/write
 *   roundtrips, decoder rejects (SIMD/threads/bad magic/... — the
 *   loader's NULL is the loud A_ERR_TOOBIG surface; the frozen header
 *   returns AWasm* only) and the double-run determinism assert.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "hlc.h"
#include "crypto.h"
#include "auth.h"
#include "wasm_vm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 0x3D3D;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define OKS(name) do{ printf("ok  %s\n", name); g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* internal (non-frozen) contracts exported by auth.c (a_auth_* pattern,
 * same discipline as a_sync_hook_* in wave 3B) */
extern void a_auth_env(AAuth*, AEnv*);
extern int  a_auth_lookup(AAuth*, const char* tenant, const char* user,
                           u64* tid_out, u64* uid_out);
extern int  a_auth_password_check(AAuth*, u64 tid, u64 uid, const char* pw);
extern int  a_auth_counters(AAuth*, u64* tenants, u64* users);
extern int  a_auth_branch_charge(AAuth*, u64 tid, i64 delta);
extern int  a_auth_quota_peek(AAuth*, u64 tid, u64* qps, u64* storage,
                                u64* branches);

/* auth.c row-space mirror (documented there; white-box replication probes) */
#define T_AUTH_TABLE   0xA17Cull
#define T_AUTH_K_USER  7u
#define T_AUTH_K_RT    58u
#define T_USER_KIND(uid)  (T_AUTH_K_USER + (u32)((uid) >> 6))
#define T_USER_SLOT(uid)  (64u * (u32)((uid) & 63u))
static void t_rt_cell(const u8 tok[32], u32* kind, u32* slot){
    u8 sha[32];
    a_sha256(tok, 32, sha);
    u64 h = 0;
    for (u32 i = 0; i < 4; i++)
        h = a_hash_mix64(h ^ a_get_le64(sha + 8 * i));
    u64 idx = h % 3200ull;
    *kind = T_AUTH_K_RT + (u32)(idx >> 6);
    *slot = 64u * (u32)(idx & 63u);
}

/* ===================== 2-node cluster harness ==========================
 * (same shape as test_catalog_graph.c: deterministic zero-latency
 * loopback + a hand-driven 2 ms tick pump)                               */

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

/* pump conditions */
static AAuth* g_auth;      /* leader handle  */
static AAuth* g_fauth;     /* follower handle */
static u64 g_tid, g_admin, g_alice, g_bob;
static const char* g_lname;
static u64 g_probe_uid;
static u8  g_rt_probe[32];
static char g_keyprobe[64];
static AClaims g_keyclaims;

static int cond_user_in(void){
    u64 t, u;
    return a_auth_lookup(g_auth, "acme", g_lname, &t, &u) == A_OK;
}
static int cond_user_gone(void){
    u64 t, u;
    return a_auth_lookup(g_auth, "acme", g_lname, &t, &u) == A_ERR_NOTFOUND;
}
static int cond_foll_user(void){
    u8 b[160]; u32 l = 0;
    return a_catalog_get_meta(g_ccat[1 - g_lead], T_AUTH_TABLE,
                              T_USER_KIND(g_probe_uid), T_USER_SLOT(g_probe_uid),
                              b, sizeof b, &l) == A_OK &&
           a_get_le32(b) == A_MAGIC('A','U','S','R');
}
static int cond_foll_rt(void){
    u32 kind, slot;
    t_rt_cell(g_rt_probe, &kind, &slot);
    u8 b[80]; u32 l = 0;
    return a_catalog_get_meta(g_ccat[1 - g_lead], T_AUTH_TABLE, kind, slot,
                              b, sizeof b, &l) == A_OK;
}
static int cond_foll_key(void){
    return a_auth_apikey_verify(g_fauth, g_keyprobe, &g_keyclaims) == A_OK;
}

/* ====================== test-side JWT helpers ========================== */

static int t_b64(const char* s, u32 n, u8* out, u32 cap){
    static const char A[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (n % 4 == 1) return -1;
    if (cap < (n / 4) * 3 + 3) return -1;
    u32 o = 0;
    for (u32 i = 0; i + 4 <= n; i += 4){
        int v[4];
        for (u32 k = 0; k < 4; k++){
            const char* p = strchr(A, s[i + k]);
            if (!p || s[i + k] == 0) return -1;
            v[k] = (int)(p - A);
        }
        u32 x = ((u32)v[0] << 18) | ((u32)v[1] << 12) | ((u32)v[2] << 6) | (u32)v[3];
        out[o++] = (u8)(x >> 16);
        out[o++] = (u8)(x >> 8);
        out[o++] = (u8)x;
    }
    u32 rem = n & 3u;
    if (rem == 2){
        const char* p0 = strchr(A, s[n - 2]);
        const char* p1 = strchr(A, s[n - 1]);
        if (!p0 || !p1) return -1;
        u32 x = ((u32)(p0 - A) << 18) | ((u32)(p1 - A) << 12);
        out[o++] = (u8)(x >> 16);
    } else if (rem == 3){
        const char* p0 = strchr(A, s[n - 3]);
        const char* p1 = strchr(A, s[n - 2]);
        const char* p2 = strchr(A, s[n - 1]);
        if (!p0 || !p1 || !p2) return -1;
        u32 x = ((u32)(p0 - A) << 18) | ((u32)(p1 - A) << 12) | ((u32)(p2 - A) << 6);
        out[o++] = (u8)(x >> 16);
        out[o++] = (u8)(x >> 8);
    }
    return (int)o;
}

static u64 t_field(const char* pay, const char* key){
    char pat[16];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char* p = strstr(pay, pat);
    if (!p) return 0;
    return strtoull(p + strlen(pat), NULL, 10);
}

/* ======================= the auth test sequence ======================== */

typedef struct {
    u8   seed[32];
    u8   rt[32];
    char key[64];
    char jwt[512];
} AArt;

static int auth_run(AArt* art){
    memset(art, 0, sizeof *art);
    g_auth = g_fauth = NULL;

    /* cluster up */
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 400 + (u64)i);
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
        snprintf(dir, sizeof dir, "/aw3dnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    g_auth = a_auth_open(g_cnode[g_lead], g_ccat[g_lead]);
    CK(g_auth != NULL, "auth open");
    a_auth_env(g_auth, g_cenv[g_lead]);      /* frozen-header env gap */

    /* ---- bootstrap + idempotence ---- */
    CK(a_auth_bootstrap(g_auth, "acme", "admin", "hunter2!", art->seed)
       == A_OK, "bootstrap");
    g_lname = "admin";
    CK(m_pump(cond_user_in, 1500) == 0, "bootstrap rows not committed");
    CK(m_pump(cond_leader, 200) == 0, "cluster unstable");
    g_fauth = a_auth_open(g_cnode[1 - g_lead], g_ccat[1 - g_lead]);
    CK(g_fauth != NULL, "follower auth open");
    a_auth_env(g_fauth, g_cenv[1 - g_lead]);
    CK(a_auth_lookup(g_auth, "acme", "admin", &g_tid, &g_admin) == A_OK,
       "lookup admin");
    CK(g_tid == 1 && g_admin == 1, "bootstrap ids (tid=%llu uid=%llu)",
       (unsigned long long)g_tid, (unsigned long long)g_admin);
    g_probe_uid = g_admin;
    CK(m_pump(cond_foll_user, 1500) == 0, "user row not replicated");

    /* second bootstrap: same ids, same seed, counters not bumped twice */
    {
        u8 seed2[32];
        u64 t2, u2, tc, uc;
        CK(a_auth_bootstrap(g_auth, "acme", "admin", "hunter2!", seed2) == A_OK,
           "bootstrap re-run");
        CK(memcmp(seed2, art->seed, 32) == 0, "seed not idempotent");
        CK(a_auth_lookup(g_auth, "acme", "admin", &t2, &u2) == A_OK &&
           t2 == g_tid && u2 == g_admin, "ids not idempotent");
        CK(a_auth_counters(g_auth, &tc, &uc) == A_OK && tc == 1 && uc == 1,
           "counters double-bumped (t=%llu u=%llu)",
           (unsigned long long)tc, (unsigned long long)uc);
    }
    OKS("auth bootstrap idempotent (tenant+admin+seed)");

    /* ---- users + PBKDF2 credentials ---- */
    CK(a_auth_user_create(g_auth, g_tid, "alice", "pw-alice", 0, &g_alice)
       == A_OK, "create alice");
    g_lname = "alice";
    CK(m_pump(cond_user_in, 1500) == 0, "alice not committed");
    CK(g_alice != g_admin, "uid collision");
    g_probe_uid = g_alice;
    CK(m_pump(cond_foll_user, 1500) == 0, "alice row not replicated");
    CK(a_auth_password_check(g_auth, g_tid, g_alice, "pw-alice") == A_OK,
       "alice password check");
    CK(a_auth_password_check(g_auth, g_tid, g_alice, "WRONG") == A_ERR_CORRUPT,
       "wrong password accepted");
    CK(a_auth_user_create(g_auth, g_tid, "bob", "pw-bob", 0, &g_bob) == A_OK,
       "create bob");
    g_lname = "bob";
    CK(m_pump(cond_user_in, 1500) == 0, "bob not committed");
    /* white-box: PBKDF2 iteration count + salted layout on the replica */
    {
        u8 b[160]; u32 l = 0;
        CK(a_catalog_get_meta(g_ccat[1 - g_lead], T_AUTH_TABLE,
                              T_USER_KIND(g_alice), T_USER_SLOT(g_alice),
                              b, sizeof b, &l) == A_OK, "alice row read");
        CK(a_get_le32(b) == A_MAGIC('A','U','S','R'), "user row magic");
        CK(a_get_le32(b + 28) == 100000, "pbkdf2 iters != 100000 (%llu)",
           (unsigned long long)a_get_le32(b + 28));
        CK(a_get_le64(b + 8) == g_tid && a_get_le64(b + 16) == g_alice,
           "user row ids");
        u8 salt2[16];
        memcpy(salt2, b + 32, 16);
        u8 want[32];
        a_pbkdf2_sha256((const u8*)"pw-alice", 8, salt2, 16, 100000, want, 32);
        CK(memcmp(want, b + 48, 32) == 0, "stored pbkdf2 hash mismatch");
    }

    /* ---- v2.1.2 engine-29: (tenant, username) is UNIQUE at create ----
     * create used to allocate a duplicate name under a fresh uid while
     * every name->id path resolves by FIRST match; deleting the original
     * then silently substituted the duplicate's credentials under the
     * same login. The gate runs on a dedicated user (carol) so the
     * fixture's alice uid stays intact for the later sections. */
    {
        /* the headline on the section's own user: a duplicate alice
         * is refused, the original untouched */
        u64 dup_uid = 0;
        CK(a_auth_user_create(g_auth, g_tid, "alice", "pw-evil", 2,
                              &dup_uid) == A_ERR_BUSY,
           "engine-29: duplicate alice create must fail A_ERR_BUSY "
           "(pre-fix it succeeded and became a takeover vehicle)");
        CK(dup_uid == 0, "engine-29: no uid handed out for the duplicate");
        u64 t2, u2;
        CK(a_auth_lookup(g_auth, "acme", "alice", &t2, &u2) == A_OK &&
           u2 == g_alice, "engine-29: original alice still resolves");
        CK(a_auth_password_check(g_auth, g_tid, g_alice, "pw-alice")
           == A_OK, "engine-29: original credentials intact");

        /* the full takeover scenario on carol: duplicate refused, then
         * delete leaves NO second carol waiting behind the name. Creates
         * are raft-asynchronous — pump each one to the leader's view
         * (the section's own cond_user_in law) before asserting. */
        u64 carol = 0;
        CK(a_auth_user_create(g_auth, g_tid, "carol", "pw-carol", 0,
                              &carol) == A_OK, "engine-29: create carol");
        g_lname = "carol";
        CK(m_pump(cond_user_in, 1500) == 0, "engine-29: carol not committed");
        CK(a_auth_user_create(g_auth, g_tid, "carol", "pw-evil", 2,
                              &dup_uid) == A_ERR_BUSY,
           "engine-29: duplicate carol refused");
        CK(a_auth_user_delete(g_auth, g_tid, carol) == A_OK,
           "engine-29: delete carol");
        CK(m_pump(cond_user_gone, 1500) == 0,
           "engine-29: carol delete not committed");
        CK(a_auth_lookup(g_auth, "acme", "carol", &t2, &u2)
           == A_ERR_NOTFOUND,
           "engine-29: carol gone — pre-fix the duplicate (pw-evil, "
           "service role) answered the NEXT login");
        /* a legitimately fresh carol is fine (uid counter monotonic) */
        u64 fresh = 0;
        CK(a_auth_user_create(g_auth, g_tid, "carol", "pw-carol", 0,
                              &fresh) == A_OK,
           "engine-29: recreate carol after delete");
        CK(fresh != carol && fresh != g_alice && fresh != g_bob,
           "engine-29: fresh uid %llu", (unsigned long long)fresh);
        CK(m_pump(cond_user_in, 1500) == 0,
           "engine-29: fresh carol not committed");
        CK(a_auth_password_check(g_auth, g_tid, fresh, "pw-carol") == A_OK,
           "engine-29: fresh credentials");
        /* leave the fixture as this section found it: no carol */
        CK(a_auth_user_delete(g_auth, g_tid, fresh) == A_OK,
           "engine-29: delete fresh carol");
        CK(m_pump(cond_user_gone, 1500) == 0,
           "engine-29: fresh carol delete not committed");
    }
    OKS("auth users + PBKDF2 credentials (salt/iters/hash replicated)");

    /* ---- JWT issue/verify + byte layout ---- */
    {
        u32 tlen = 0;
        CK(a_auth_token_issue(g_auth, g_tid, g_admin, 1, 600000,
                              art->jwt, sizeof art->jwt, &tlen) == A_OK,
           "token issue");
        CK(tlen > 100 && tlen < sizeof art->jwt, "token len %u", tlen);
        AClaims c;
        CK(a_auth_token_verify(g_auth, art->jwt, tlen, &c, NULL) == A_OK,
           "token verify");
        CK(c.tenant_id == g_tid && c.user_id == g_admin && c.role == 1 &&
           c.flags == 0, "claims mismatch");
        /* cross-node verify from the follower handle (fresh seed cache) */
        CK(a_auth_token_verify(g_fauth, art->jwt, tlen, &c, NULL) == A_OK,
           "follower verify");
        CK(c.tenant_id == g_tid && c.user_id == g_admin && c.role == 1,
           "follower claims");
        /* byte layout: hdr.payload.sig, b64url, fixed header, exp-iat */
        char* d1 = strchr(art->jwt, '.');
        char* d2 = d1 ? strchr(d1 + 1, '.') : NULL;
        CK(d1 && d2 && !strchr(d2 + 1, '.'), "token dots");
        u8 hdr[64];
        int hl = t_b64(art->jwt, (u32)(d1 - art->jwt), hdr, sizeof hdr);
        CK(hl == 27 &&
           memcmp(hdr, "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}", 27) == 0,
           "jwt header bytes");
        u8 pay[256];
        int pl = t_b64(d1 + 1, (u32)(d2 - d1 - 1), pay, sizeof pay - 1);
        CK(pl > 40, "payload decode");
        pay[pl] = 0;
        u64 iat = t_field((const char*)pay, "iat");
        u64 exp = t_field((const char*)pay, "exp");
        CK(t_field((const char*)pay, "iss") == 0, "iss sanity");  /* string field */
        CK(exp - iat == 600000, "exp-iat=%llu",
           (unsigned long long)(exp - iat));
        CK(t_field((const char*)pay, "sub") == g_admin &&
           t_field((const char*)pay, "tid") == g_tid &&
           t_field((const char*)pay, "rol") == 1, "payload fields");
        u8 sig[80];
        int sl = t_b64(d2 + 1, (u32)(art->jwt + tlen - (d2 + 1)), sig, sizeof sig);
        CK(sl == 64, "sig len %d", sl);
        /* role escalation: issuing with a role the user lacks fails */
        char junk[512]; u32 jl = 0;
        CK(a_auth_token_issue(g_auth, g_tid, g_admin, 2, 600000,
                              junk, sizeof junk, &jl) == A_ERR_CORRUPT,
           "role escalation allowed");
    }
    OKS("auth JWT issue/verify + byte layout + follower verify");

    /* ---- wrong signature + expiry + revocation ---- */
    {
        u32 tlen = (u32)strlen(art->jwt);
        char bad[512];
        snprintf(bad, sizeof bad, "%s", art->jwt);
        char* d1 = strchr(bad, '.');
        d1[1] = (d1[1] == 'A') ? 'B' : 'A';        /* tamper payload     */
        AClaims c;
        CK(a_auth_token_verify(g_auth, bad, tlen, &c, NULL) == A_ERR_CORRUPT,
           "tampered payload accepted");
        snprintf(bad, sizeof bad, "%s", art->jwt);
        {   /* tamper the FIRST signature char: it encodes the top bits of
             * sig[0] (the b64url tail has slack bits, the head does not) */
            char* d2 = strchr(strchr(bad, '.') + 1, '.');
            d2[1] = (d2[1] == 'A') ? 'B' : 'A';
        }
        CK(a_auth_token_verify(g_auth, bad, tlen, &c, NULL) == A_ERR_CORRUPT,
           "tampered signature accepted");
        CK(a_auth_token_verify(g_auth, "not.a.jwt", 10, &c, NULL) != A_OK,
           "garbage token accepted");

        /* expiry: short ttl, advance the env clock (virtual time) */
        char tok2[512]; u32 t2len = 0;
        CK(a_auth_token_issue(g_auth, g_tid, g_admin, 1, 1000,
                              tok2, sizeof tok2, &t2len) == A_OK, "short ttl");
        /* fresh token verifies against its own issue-time clock         */
        u8 pay[256];
        char* e1 = strchr(tok2, '.');
        char* e2 = strchr(e1 + 1, '.');
        int pl = t_b64(e1 + 1, (u32)(e2 - e1 - 1), pay, sizeof pay - 1);
        CK(pl > 40, "short payload");
        pay[pl] = 0;
        AHlc then = (AHlc)(t_field((const char*)pay, "iat") << 16);
        CK(a_auth_token_verify(g_auth, tok2, t2len, &c, &then) == A_OK,
           "verify at issue time");
        /* expired via the explicit clock param */
        AHlc far = (AHlc)((t_field((const char*)pay, "iat") + 100000ull) << 16);
        CK(a_auth_token_verify(g_auth, tok2, t2len, &c, &far) == A_ERR_BUSY,
           "expired token (clock) accepted");
        /* expired via env time (NULL clock) */
        g_cenv[g_lead]->now_us += 5000000ull;
        CK(a_auth_token_verify(g_auth, tok2, t2len, &c, NULL) == A_ERR_BUSY,
           "expired token (env) accepted");
        /* the long-lived artifact token still verifies after the bump  */
        CK(a_auth_token_verify(g_auth, art->jwt, (u32)strlen(art->jwt),
                              &c, NULL) == A_OK, "artifact token still valid");

        /* revocation: delete the user, the token dies with the row      */
        char btok[512]; u32 blen = 0;
        CK(a_auth_token_issue(g_auth, g_tid, g_bob, 0, 600000,
                              btok, sizeof btok, &blen) == A_OK, "bob token");
        CK(a_auth_token_verify(g_auth, btok, blen, &c, NULL) == A_OK,
           "bob token verify");
        CK(a_auth_user_delete(g_auth, g_tid, g_bob) == A_OK, "delete bob");
        g_lname = "bob";
        CK(m_pump(cond_user_gone, 1500) == 0, "bob delete not committed");
        CK(a_auth_token_verify(g_auth, btok, blen, &c, NULL) == A_ERR_NOTFOUND,
           "revoked user token accepted");
    }
    OKS("auth wrong-sig + expiry + revocation");

    /* ---- refresh rotation (one-shot) ---- */
    {
        AClaims c;
        CK(a_auth_refresh_issue(g_auth, g_tid, g_admin, art->rt) == A_OK,
           "refresh issue");
        memcpy(g_rt_probe, art->rt, 32);
        CK(m_pump(cond_foll_rt, 1500) == 0, "refresh row not replicated");
        /* a follower cannot DURABLY consume (the delete is a raft
         * write): it refuses with BUSY — forward-to-leader semantics */
        CK(a_auth_refresh_use(g_fauth, art->rt, &c) == A_ERR_BUSY,
           "follower refresh use must refuse");
        /* the leader consumes; claims match */
        CK(a_auth_refresh_use(g_auth, art->rt, &c) == A_OK,
           "leader refresh use");
        CK(c.tenant_id == g_tid && c.user_id == g_admin && c.role == 1,
           "refresh claims");
        /* immediate replay inside the async-delete window: dead        */
        CK(a_auth_refresh_use(g_auth, art->rt, &c) == A_ERR_NOTFOUND,
           "replayed refresh on leader");
        /* same-process one-shot: issue, use, immediate replay          */
        u8 rt2[32], rt3[32];
        CK(a_auth_refresh_issue(g_auth, g_tid, g_admin, rt2) == A_OK, "rt2");
        CK(memcmp(rt2, art->rt, 32) != 0, "refresh rng not advancing");
        CK(a_auth_refresh_use(g_auth, rt2, &c) == A_OK, "rt2 use");
        CK(a_auth_refresh_use(g_auth, rt2, &c) == A_ERR_NOTFOUND,
           "same-process replay inside the async-delete window");
        CK(a_auth_refresh_issue(g_auth, g_tid, g_admin, rt3) == A_OK, "rt3");
        CK(a_auth_refresh_use(g_auth, rt3, &c) == A_OK, "rt3 use");
        m_pump(NULL, 20);   /* let the deletes commit */
    }
    OKS("auth refresh rotation (one-shot, cross-process replay dead)");

    /* ---- api keys ---- */
    {
        char bad[64];
        CK(a_auth_apikey_create(g_auth, g_tid, g_admin, 0x1 | 0x4,
                                bad, 4) == A_ERR_TOOBIG, "small cap accepted");
        CK(a_auth_apikey_create(g_auth, g_tid, g_admin, A_AUTH_SCOPE_READ |
                                A_AUTH_SCOPE_ADMIN, art->key,
                                sizeof art->key) == A_OK, "apikey create");
        CK(strlen(art->key) == 43, "key len %u", (unsigned)strlen(art->key));
        snprintf(g_keyprobe, sizeof g_keyprobe, "%s", art->key);
        CK(m_pump(cond_foll_key, 1500) == 0, "apikey row not replicated");
        AClaims c;
        CK(g_keyclaims.tenant_id == g_tid && g_keyclaims.user_id == g_admin &&
           g_keyclaims.role == 1, "follower key claims");
        CK(a_auth_apikey_verify(g_auth, art->key, &c) == A_OK, "key verify");
        CK(c.flags == (A_AUTH_SCOPE_READ | A_AUTH_SCOPE_ADMIN),
           "scope mask %llx", (unsigned long long)c.flags);
        CK(a_auth_apikey_verify(g_auth, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                               &c) == A_ERR_NOTFOUND, "bogus key accepted");
        char k2[64];
        CK(a_auth_apikey_create(g_auth, g_tid, g_alice, A_AUTH_SCOPE_WRITE,
                                k2, sizeof k2) == A_OK, "alice key");
        snprintf(g_keyprobe, sizeof g_keyprobe, "%s", k2);
        CK(m_pump(cond_foll_key, 1500) == 0, "alice key not replicated");
        CK(a_auth_apikey_verify(g_auth, k2, &c) == A_OK, "alice key verify");
        CK(c.user_id == g_alice && c.flags == A_AUTH_SCOPE_WRITE,
           "alice key claims");
        CK(strcmp(k2, art->key) != 0, "apikey rng not advancing");
        m_pump(NULL, 20);
    }
    OKS("auth api keys (sha-stored, scope masks, replicated)");

    /* ---- quotas ---- */
    {
        u64 rem = 0, qps = 0, storage = 0, branches = 0;
        CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_OK && rem == 2000,
           "bucket not full (rem=%llu)", (unsigned long long)rem);
        /* drain: bulk charges then the edge (consecutive submits are
         * fine; thousands of uncommitted ones would exhaust the raft
         * client pipeline — the same visibility discipline as DDL)     */
        CK(a_auth_quota_charge_qps(g_auth, g_tid, 1000) == A_OK, "drain 1000");
        CK(a_auth_quota_charge_qps(g_auth, g_tid, 999) == A_OK, "drain 999");
        CK(a_auth_quota_charge_qps(g_auth, g_tid, 1) == A_OK, "drain 1");
        CK(a_auth_quota_charge_qps(g_auth, g_tid, 1) == A_ERR_BUSY,
           "overdraft allowed");
        CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_ERR_BUSY,
           "empty bucket admitted");
        /* refill over virtual time: RATE=1000/s */
        g_cenv[g_lead]->now_us += 1000000ull;
        CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_OK && rem == 1000,
           "refill 1s (rem=%llu)", (unsigned long long)rem);
        CK(a_auth_quota_charge_qps(g_auth, g_tid, 500) == A_OK, "charge 500");
        g_cenv[g_lead]->now_us += 1000000ull;
        CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_OK && rem == 1500,
           "refill 1s after charge (rem=%llu)", (unsigned long long)rem);
        g_cenv[g_lead]->now_us += 1000000ull;
        g_cenv[g_lead]->now_us += 1000000ull;
        CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_OK && rem == 2000,
           "burst cap (rem=%llu)", (unsigned long long)rem);
        /* storage accounting + over-limit */
        CK(a_auth_quota_charge_storage(g_auth, g_tid, 60ull << 30) == A_OK,
           "storage 60GB");
        CK(a_auth_quota_check(g_auth, g_tid, 5ull << 30, &rem) == A_ERR_TOOBIG,
           "storage delta over-limit admitted");
        CK(a_auth_quota_charge_storage(g_auth, g_tid, 5ull << 30) == A_ERR_TOOBIG,
           "storage over-limit charged");
        CK(a_auth_quota_charge_storage(g_auth, g_tid, 4ull << 30) == A_OK,
           "storage to 64GB");
        CK(a_auth_quota_charge_storage(g_auth, g_tid, 1) == A_ERR_TOOBIG,
           "one byte past 64GB");
        CK(a_auth_quota_peek(g_auth, g_tid, &qps, &storage, &branches) == A_OK,
           "quota peek");
        CK(storage == (64ull << 30), "storage %llu",
           (unsigned long long)storage);
        /* branch-count hook (wave-4 integration point) */
        CK(a_auth_branch_charge(g_auth, g_tid, 3) == A_OK, "branch +3");
        CK(a_auth_branch_charge(g_auth, g_tid, -1) == A_OK, "branch -1");
        CK(a_auth_quota_peek(g_auth, g_tid, &qps, &storage, &branches) == A_OK
           && branches == 2, "branch count %llu", (unsigned long long)branches);

        /* ---- engine-31: the refill multiply wraps for long-idle anchors.
         * Drain the bucket, then jump the clock by elapsed = 2^64/1000 +
         * 384/1000 microseconds: pre-fix, elapsed * RATE wrapped to 384
         * micro (the bucket stays drained: a spurious BUSY denial);
         * post-fix the elapsed clamp saturates the refill — the full
         * bucket returns. The clock is snapshotted and restored so the
         * rest of the harness keeps its timeline. */
        {
            u64 keep = g_cenv[g_lead]->now_us;
            CK(a_auth_quota_charge_qps(g_auth, g_tid, 2000) == A_OK,
               "e31 drain to empty");
            CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_ERR_BUSY,
               "e31 drained bucket is BUSY");
            g_cenv[g_lead]->now_us += 18446744073709552ull; /* ~2^64/1000 */
            CK(a_auth_quota_check(g_auth, g_tid, 0, &rem) == A_OK &&
               rem == 2000,
               "engine-31: wrapped-refill jump still refills the bucket "
               "(rem=%llu; pre-fix the wrapped gain throttled)", 
               (unsigned long long)rem);
            g_cenv[g_lead]->now_us = keep;
        }
        m_pump(NULL, 20);
    }
    OKS("auth quotas (bucket drain/refill/cap, storage limit, branches)");

    /* teardown */
    a_auth_close(g_auth); g_auth = NULL;
    a_auth_close(g_fauth); g_fauth = NULL;
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_ccat[i]);
        a_node_close(g_cnode[i]);
        a_env_free(g_cenv[i]);
        g_ccat[i] = NULL; g_cnode[i] = NULL; g_cenv[i] = NULL;
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    return 0;
}

/* ===================== WASM module assembler =========================== */

typedef struct { u8 b[8192]; u32 n; } MB;

static void mbput(MB* m, const void* p, u32 n){
    memcpy(m->b + m->n, p, n);
    m->n += n;
}
static void mb8(MB* m, u8 v){ m->b[m->n++] = v; }
static void mbleb(MB* m, u32 v){
    do { u8 x = (u8)(v & 0x7F); v >>= 7; if (v) x |= 0x80; m->b[m->n++] = x; }
    while (v);
}
static void mbstr(MB* m, const char* s){
    u32 n = (u32)strlen(s);
    mbleb(m, n);
    mbput(m, s, n);
}
static void mbmagic(MB* m){
    mb8(m, 0); mbput(m, "asm", 3);
    mb8(m, 1); mb8(m, 0); mb8(m, 0); mb8(m, 0);
}
static void mbsec(MB* m, u8 id, const MB* body){
    mb8(m, id);
    mbleb(m, body->n);
    mbput(m, body->b, body->n);
}
static void mbvt(MB* m, char c){
    mb8(m, c == 'i' ? 0x7F : c == 'I' ? 0x7E : c == 'f' ? 0x7D : 0x7C);
}
static void mbft(MB* m, const char* params, const char* results){
    mb8(m, 0x60);
    mbleb(m, (u32)strlen(params));
    for (const char* p = params; *p; p++) mbvt(m, *p);
    mbleb(m, (u32)strlen(results));
    for (const char* p = results; *p; p++) mbvt(m, *p);
}
static void mbfn(MB* code_sec, const MB* body){
    mbleb(code_sec, body->n);
    mbput(code_sec, body->b, body->n);
}

/* ============================ WASM tests =============================== */

/* (a) empty function returning a const; (b) add-two-i32; (c) factorial
 * loop with fuel checks; (6) exact fuel accounting on the count loop    */
static int t_wasm_core(void){
    MB m, s;

    /* (a) const fn */
    memset(&m, 0, sizeof m); memset(&s, 0, sizeof s);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);      mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "f"); mb8(&s, 0);
    mbleb(&s, 0);                                            mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    { MB b; memset(&b, 0, sizeof b);
      mb8(&b, 0x00); mb8(&b, 0x41); mb8(&b, 42); mb8(&b, 0x0B);
      mbfn(&s, &b); }                                        mbsec(&m, 10, &s);
    AWasm* w = a_wasm_load(NULL, m.b, m.n, 1000);
    CK(w != NULL, "const module load");
    u64 r = 0;
    CK(a_wasm_call(w, "f", NULL, 0, &r, 1) == A_OK && r == 42, "const fn");
    a_wasm_free(w);

    /* (b) add-two-i32 */
    memset(&m, 0, sizeof m); memset(&s, 0, sizeof s);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "ii", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "add"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    { MB b; memset(&b, 0, sizeof b);
      const u8 code[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B };
      mbput(&b, code, sizeof code);
      mbfn(&s, &b); }                                          mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1000);
    CK(w != NULL, "add module load");
    u64 args[2] = { 7, 35 };
    CK(a_wasm_call(w, "add", args, 2, &r, 1) == A_OK && r == 42, "add fn");
    CK(a_wasm_call(w, "add", args, 1, &r, 1) == A_ERR_CORRUPT, "arity check");
    CK(a_wasm_call(w, "nosuch", args, 2, &r, 1) == A_ERR_NOTFOUND, "no export");
    a_wasm_free(w);

    /* (c) factorial: enough fuel vs fuel-exhaust trap */
    memset(&m, 0, sizeof m); memset(&s, 0, sizeof s);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "fact"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    { MB b; memset(&b, 0, sizeof b);
      const u8 code[] = {
          0x01, 0x01, 0x7F,             /* locals: 1 x i32              */
          0x41, 0x01,                   /* i32.const 1                 */
          0x21, 0x01,                   /* local.set 1 (r = 1)         */
          0x02, 0x40,                   /* block                       */
          0x03, 0x40,                   /*   loop                      */
          0x20, 0x00,                   /*     local.get 0 (n)         */
          0x45,                         /*     i32.eqz                 */
          0x0D, 0x01,                   /*     br_if 1 (n==0 -> exit)   */
          0x20, 0x01, 0x20, 0x00, 0x6C, /*     r *= n                  */
          0x21, 0x01,
          0x20, 0x00, 0x41, 0x01, 0x6B, /*     n -= 1                  */
          0x21, 0x00,
          0x0C, 0x00,                   /*     br 0                     */
          0x0B, 0x0B,                   /*   end end                   */
          0x20, 0x01,                   /* local.get 1 (r)             */
          0x0B };
      mbput(&b, code, sizeof code);
      mbfn(&s, &b); }                                          mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 10000);
    CK(w != NULL, "fact load");
    u64 n6 = 6;
    CK(a_wasm_call(w, "fact", &n6, 1, &r, 1) == A_OK && r == 720, "fact(6)=%llu",
       (unsigned long long)r);
    a_wasm_free(w);
    w = a_wasm_load(NULL, m.b, m.n, 10);
    CK(w != NULL, "fact load 2");
    u64 n5 = 5;
    CK(a_wasm_call(w, "fact", &n5, 1, &r, 1) == A_WASM_TRAP_FUEL,
       "fact fuel trap rc");
    CK(a_wasm_fuel_left(w) == 0, "fuel left after trap");
    a_wasm_free(w);

    /* (6) exact fuel accounting: count(n) consumes 9n + 8 instructions
     * (hand-verified: block, loop, 9 per iteration, 4 in the exiting
     * check, the final local.get, the function end)                     */
    memset(&m, 0, sizeof m); memset(&s, 0, sizeof s);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "count"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    { MB b; memset(&b, 0, sizeof b);
      const u8 code[] = {
          0x01, 0x01, 0x7F,             /* locals: 1 x i32              */
          0x02, 0x40,                   /* block                       */
          0x03, 0x40,                   /*   loop                      */
          0x20, 0x01, 0x20, 0x00, 0x4E, /*     i >= n ?                 */
          0x0D, 0x01,                   /*     br_if 1                   */
          0x20, 0x01, 0x41, 0x01, 0x6A, /*     i += 1                    */
          0x21, 0x01,
          0x0C, 0x00,                   /*     br 0                       */
          0x0B, 0x0B,                   /*   end end                    */
          0x20, 0x01,                   /* local.get 1                   */
          0x0B };
      mbput(&b, code, sizeof code);
      mbfn(&s, &b); }                                          mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1000);
    CK(w != NULL, "count load");
    u64 nn = 3;
    CK(a_wasm_call(w, "count", &nn, 1, &r, 1) == A_OK && r == 3, "count(3)");
    CK(a_wasm_fuel_left(w) == 1000 - (9 * 3 + 8),
       "count(3) fuel %llu != 35",
       (unsigned long long)a_wasm_fuel_left(w));
    nn = 0;
    CK(a_wasm_call(w, "count", &nn, 1, &r, 1) == A_OK && r == 0, "count(0)");
    CK(a_wasm_fuel_left(w) == 1000 - 35 - 8, "count(0) fuel (9*0+8)");
    nn = 2;
    CK(a_wasm_call(w, "count", &nn, 1, &r, 1) == A_OK && r == 2, "count(2)");
    CK(a_wasm_fuel_left(w) == 1000 - 35 - 8 - (9 * 2 + 8),
       "count(2) fuel (9*2+8)");
    a_wasm_free(w);

    SEC("wasm core (const, add, fact+fuel, exact fuel accounting)");
}

/* (d) OOB load, (e) div/rem by zero + overflow, (f) unreachable,
 * (g) call_indirect signature mismatch, (h) deep recursion,
 * (j) memory write then read back + the host memory view               */
static int t_wasm_traps(void){
    MB m, s, b;
    u64 r = 0;

    /* (d) out-of-bounds loads: 1 page = 65536 bytes */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mbft(&s, "", "i"); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 3);
    mbleb(&s, 0); mbleb(&s, 1); mbleb(&s, 0); mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mb8(&s, 0); mb8(&s, 1);
    mbsec(&m, 5, &s);                       /* memory: min 1            */
    memset(&s, 0, sizeof s); mb8(&s, 3);
    mbstr(&s, "oob"); mb8(&s, 0); mbleb(&s, 0);
    mbstr(&s, "rd");  mb8(&s, 0); mbleb(&s, 1);
    mbstr(&s, "oob2"); mb8(&s, 0); mbleb(&s, 2);
    mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 3);
    memset(&b, 0, sizeof b);
    { const u8 c1[] = { 0x00, 0x41, 0x80, 0x80, 0x04, 0x28, 0x02, 0x00, 0x0B };
      mbput(&b, c1, sizeof c1); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c2[] = { 0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0B };
      mbput(&b, c2, sizeof c2); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c3[] = { 0x00, 0x41, 0x00, 0x28, 0x02, 0x80, 0x80, 0x04, 0x0B };
      mbput(&b, c3, sizeof c3); mbfn(&s, &b); }
    mbsec(&m, 10, &s);
    AWasm* w = a_wasm_load(NULL, m.b, m.n, 100000);
    CK(w != NULL, "oob module load");
    u64 addr = 65532;
    CK(a_wasm_call(w, "rd", &addr, 1, &r, 1) == A_OK && r == 0, "in-bounds rd");
    addr = 65533;
    CK(a_wasm_call(w, "rd", &addr, 1, &r, 1) == A_WASM_TRAP_OOB, "partial OOB");
    CK(a_wasm_call(w, "oob", NULL, 0, &r, 1) == A_WASM_TRAP_OOB, "addr 65536");
    CK(a_wasm_call(w, "oob2", NULL, 0, &r, 1) == A_WASM_TRAP_OOB,
       "offset imm OOB");
    a_wasm_free(w);

    /* (e) div by zero + INT_MIN/-1 overflow + rem */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "ii", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "div"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x6D, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }                  mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1000);
    CK(w != NULL, "div load");
    u64 dv[2] = { 7, 0 };
    CK(a_wasm_call(w, "div", dv, 2, &r, 1) == A_WASM_TRAP_DIV, "div by zero");
    u64 mm[2] = { 0x80000000ull, 0xFFFFFFFFull };
    CK(a_wasm_call(w, "div", mm, 2, &r, 1) == A_WASM_TRAP_DIV, "INT_MIN/-1");
    u64 ok[2] = { 20, 6 };
    CK(a_wasm_call(w, "div", ok, 2, &r, 1) == A_OK && r == 3, "20/6");
    a_wasm_free(w);
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "ii", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "rem"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x6F, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }                  mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1000);
    dv[1] = 0;
    CK(a_wasm_call(w, "rem", dv, 2, &r, 1) == A_WASM_TRAP_DIV, "rem by zero");
    u64 mn[2] = { 0x80000000ull, 0xFFFFFFFFull };
    CK(a_wasm_call(w, "rem", mn, 2, &r, 1) == A_OK && r == 0,
       "rem INT_MIN/-1 == 0");
    a_wasm_free(w);

    /* (f) unreachable */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "", ""); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "trap"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x00, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }                  mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1000);
    CK(w != NULL, "unreach load");
    CK(a_wasm_call(w, "trap", NULL, 0, NULL, 0) == A_WASM_TRAP_UNREACH,
       "unreachable trap");
    a_wasm_free(w);

    /* (g) call_indirect: table [f0 ()->() , f1 (i32)->(i32)]; wrapper
     * declares (i32,i32)->(i32): f1 matches, f0 -> BADTYPE, OOB idx    */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 3);
    mbft(&s, "", ""); mbft(&s, "i", "i"); mbft(&s, "ii", "i");
    mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 3);
    mbleb(&s, 0); mbleb(&s, 1); mbleb(&s, 2); mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mb8(&s, 0x70); mb8(&s, 0);
    mb8(&s, 2);                                                mbsec(&m, 4, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "ci"); mb8(&s, 0);
    mbleb(&s, 2);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);                       /* element */
    mb8(&s, 0); mb8(&s, 0x41); mb8(&s, 0); mb8(&s, 0x0B); mb8(&s, 0x00);
    mb8(&s, 2); mb8(&s, 0); mb8(&s, 1);
    mbsec(&m, 9, &s);
    memset(&s, 0, sizeof s); mb8(&s, 3);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x01, 0x0B }; mbput(&b, c, sizeof c); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x0B }; mbput(&b, c, sizeof c); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x11, 0x01, 0x00, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }
    mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 100000);
    CK(w != NULL, "ci load");
    u64 ci[2] = { 5, 1 };
    CK(a_wasm_call(w, "ci", ci, 2, &r, 1) == A_OK && r == 5, "ci good type");
    ci[1] = 0;
    CK(a_wasm_call(w, "ci", ci, 2, &r, 1) == A_WASM_TRAP_BADTYPE,
       "ci signature mismatch");
    ci[1] = 99;
    CK(a_wasm_call(w, "ci", ci, 2, &r, 1) == A_WASM_TRAP_OOB, "ci OOB index");
    a_wasm_free(w);

    /* (h) deep recursion: rec(10)=55 ok; rec(100000) -> STACK */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "rec"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    memset(&b, 0, sizeof b);
    { const u8 c[] = {
        0x00,
        0x20, 0x00,             /* local.get 0                */
        0x45,                   /* i32.eqz                    */
        0x04, 0x7F,             /* if (result i32)            */
        0x41, 0x00,             /*   i32.const 0              */
        0x05,                   /* else                       */
        0x20, 0x00, 0x41, 0x01, 0x6B,  /*   n-1               */
        0x10, 0x00,             /*   call 0 (self)            */
        0x20, 0x00, 0x6A,       /*   + n                      */
        0x0B, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }                  mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 1ull << 20);
    CK(w != NULL, "rec load");
    u64 n10 = 10;
    CK(a_wasm_call(w, "rec", &n10, 1, &r, 1) == A_OK && r == 55, "rec(10)");
    u64 deep = 100000;
    CK(a_wasm_call(w, "rec", &deep, 1, &r, 1) == A_WASM_TRAP_STACK,
       "deep recursion trap");
    a_wasm_free(w);

    /* (j) memory write then read back + the host-side view */
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mbft(&s, "ii", ""); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2); mbleb(&s, 0); mbleb(&s, 1);
    mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mb8(&s, 0); mb8(&s, 1);
    mbsec(&m, 5, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mbstr(&s, "poke"); mb8(&s, 0); mbleb(&s, 0);
    mbstr(&s, "peek"); mb8(&s, 0); mbleb(&s, 1);
    mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }
    mbsec(&m, 10, &s);
    w = a_wasm_load(NULL, m.b, m.n, 100000);
    CK(w != NULL, "mem module load");
    u64 pk[2] = { 100, 0xDEADBEEFull };
    CK(a_wasm_call(w, "poke", pk, 2, NULL, 0) == A_OK, "poke");
    addr = 100;
    CK(a_wasm_call(w, "peek", &addr, 1, &r, 1) == A_OK &&
       r == 0xDEADBEEFull, "peek");
    /* host view of the same bytes: little-endian on the wire */
    u8 buf[8];
    CK(a_wasm_mem_read(w, 100, buf, 4) == A_OK, "mem_read");
    CK(buf[0] == 0xEF && buf[1] == 0xBE && buf[2] == 0xAD && buf[3] == 0xDE,
       "mem bytes");
    CK(a_wasm_mem_write(w, 200, "ABCD", 4) == A_OK, "mem_write");
    addr = 200;
    CK(a_wasm_call(w, "peek", &addr, 1, &r, 1) == A_OK && r == 0x44434241ull,
       "peek after mem_write");
    /* bounds on the host view */
    CK(a_wasm_mem_write(w, 65528, buf, 8) == A_OK, "mem_write edge");
    CK(a_wasm_mem_write(w, 65529, buf, 8) == A_ERR_TOOBIG, "mem_write OOB");
    CK(a_wasm_mem_read(w, 65529, buf, 8) == A_ERR_TOOBIG, "mem_read OOB");
    CK(a_wasm_mem_read(w, 65536, buf, 1) == A_ERR_TOOBIG, "mem_read past end");
    a_wasm_free(w);

    SEC("wasm traps: OOB, DIV, UNREACH, BADTYPE, STACK + memory E2E");
}

/* (i) host imports: args/rets flow through the registry, including the
 * header's "alecto"/"sqludf" bridge name                               */
static u64 g_mul2_args[2], g_udf_args[3];
static u32 g_mul2_n, g_udf_n;

static void host_mul2(void* ctx, const u64* args, u32 nargs, u64* rets,
                      u32 nrets){
    (void)ctx; (void)nrets;
    g_mul2_n = nargs;
    for (u32 i = 0; i < nargs && i < 2; i++) g_mul2_args[i] = args[i];
    rets[0] = args[0] * 2ull + args[1];
}
static void host_sqludf(void* ctx, const u64* args, u32 nargs, u64* rets,
                        u32 nrets){
    (void)ctx; (void)nrets;
    g_udf_n = nargs;
    for (u32 i = 0; i < nargs && i < 3; i++) g_udf_args[i] = args[i];
    rets[0] = args[0] + args[1] + args[2];
}

static int t_wasm_import(void){
    AWasmHost* h = a_wasm_host_new();
    CK(h != NULL, "host new");
    CK(a_wasm_host_add(h, "t", "mul2", 2, 1, host_mul2, NULL) == A_OK,
       "register mul2");
    CK(a_wasm_host_add(h, "alecto", "sqludf", 3, 1, host_sqludf, NULL) == A_OK,
       "register sqludf");
    CK(a_wasm_host_add(h, "t", "mul2", 2, 1, host_mul2, NULL) == A_ERR_CORRUPT,
       "dup registration accepted");

    MB m, s, b;
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 4);
    mbft(&s, "II", "I"); mbft(&s, "III", "I");
    mbft(&s, "II", "I"); mbft(&s, "III", "I");
    mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mbstr(&s, "t"); mbstr(&s, "mul2"); mb8(&s, 0); mbleb(&s, 0);
    mbstr(&s, "alecto"); mbstr(&s, "sqludf"); mb8(&s, 0); mbleb(&s, 1);
    mbsec(&m, 2, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2); mbleb(&s, 2); mbleb(&s, 3);
    mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mbstr(&s, "hm"); mb8(&s, 0); mbleb(&s, 2);
    mbstr(&s, "hs"); mb8(&s, 0); mbleb(&s, 3);
    mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }
    memset(&b, 0, sizeof b);
    { const u8 c[] = { 0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x10, 0x01, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }
    mbsec(&m, 10, &s);

    AWasm* w = a_wasm_load(h, m.b, m.n, 10000);
    CK(w != NULL, "import module load");
    u64 args[3] = { 3, 4, 5 };
    u64 r = 0;
    CK(a_wasm_call(w, "hm", args, 2, &r, 1) == A_OK && r == 10, "hm(3,4)=10");
    CK(g_mul2_n == 2 && g_mul2_args[0] == 3 && g_mul2_args[1] == 4,
       "mul2 args flow");
    CK(a_wasm_call(w, "hs", args, 3, &r, 1) == A_OK && r == 12, "hs(3,4,5)=12");
    CK(g_udf_n == 3 && g_udf_args[0] == 3 && g_udf_args[1] == 4 &&
       g_udf_args[2] == 5, "sqludf args flow");
    a_wasm_free(w);

    /* unresolved import: load fails loudly */
    memset(&s, 0, sizeof s);
    mbstr(&s, "t"); mbstr(&s, "nope"); mb8(&s, 0); mbleb(&s, 0);
    /* rebuild a module whose import is not registered */
    MB m2;
    memset(&m2, 0, sizeof m2);
    mbmagic(&m2);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "", ""); mbsec(&m2, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    mbstr(&s, "t"); mbstr(&s, "nope"); mb8(&s, 0); mbleb(&s, 0);
    mbsec(&m2, 2, &s);
    CK(a_wasm_load(h, m2.b, m2.n, 100) == NULL, "unresolved import loaded");
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "imports w/o registry");
    a_wasm_host_free(h);
    SEC("wasm host imports (mul2 + alecto/sqludf bridge)");
}

/* decoder rejects: all LOUD at load (a_wasm_load -> NULL; the frozen
 * header surfaces load rejections through the pointer, the documented
 * A_ERR_TOOBIG path), never at run                                  */
static int t_wasm_rejects(void){
    MB m, s, b;

    /* bad magic */
    { const u8 bad[] = { 'w', 'a', 's', 'm', 1, 0, 0, 0 };
      CK(a_wasm_load(NULL, bad, sizeof bad, 100) == NULL, "bad magic"); }
    /* bad version */
    { const u8 bad[] = { 0, 'a', 's', 'm', 2, 0, 0, 0 };
      CK(a_wasm_load(NULL, bad, sizeof bad, 100) == NULL, "bad version"); }
    /* truncated */
    { const u8 bad[] = { 0, 'a', 's', 'm', 1, 0, 0 };
      CK(a_wasm_load(NULL, bad, sizeof bad, 100) == NULL, "truncated header"); }

    /* helper: a minimal module with one ()->() function whose body is
     * the given code bytes — the reject vector                          */
    #define REJECT_MODULE(code_bytes, len, label) do{                 \
        memset(&m, 0, sizeof m); mbmagic(&m);                          \
        memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "", "");        \
        mbsec(&m, 1, &s);                                              \
        memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);             \
        mbsec(&m, 3, &s);                                              \
        memset(&s, 0, sizeof s); mb8(&s, 1);                            \
        memset(&b, 0, sizeof b); mb8(&b, 0x00); mbput(&b, code_bytes, len); \
        mb8(&b, 0x0B); mbfn(&s, &b); mbsec(&m, 10, &s);                \
        CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, label);           \
    }while(0)

    { const u8 c[] = { 0xFD, 0x00, 0x00 };   /* v128.load: SIMD          */
      REJECT_MODULE(c, sizeof c, "SIMD opcode"); }
    { const u8 c[] = { 0xFE, 0x00, 0x00 };  /* memory.atomic.notify     */
      REJECT_MODULE(c, sizeof c, "threads opcode"); }
    { const u8 c[] = { 0x12, 0x00 };        /* return_call              */
      REJECT_MODULE(c, sizeof c, "tail call"); }
    { const u8 c[] = { 0xD0, 0x70 };        /* ref.null funcref          */
      REJECT_MODULE(c, sizeof c, "reference type"); }
    { const u8 c[] = { 0x06, 0x40 };        /* try (legacy exceptions)  */
      REJECT_MODULE(c, sizeof c, "exceptions"); }
    { const u8 c[] = { 0x0C, 0x05 };        /* br depth 5, no blocks     */
      REJECT_MODULE(c, sizeof c, "br depth"); }
    { const u8 c[] = { 0xFC, 0x00 };        /* sat truncation (0xFC)     */
      REJECT_MODULE(c, sizeof c, "0xFC extended op"); }
    #undef REJECT_MODULE

    /* multi-value: two results */
    memset(&m, 0, sizeof m); mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    mb8(&s, 0x60); mb8(&s, 0); mb8(&s, 0); mb8(&s, 2);
    mb8(&s, 0x7F); mb8(&s, 0x7F);
    mbsec(&m, 1, &s);
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "multi-value results");

    /* multi-memory: two memories */
    memset(&m, 0, sizeof m); mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 2);
    mb8(&s, 0); mb8(&s, 1); mb8(&s, 0); mb8(&s, 1);
    mbsec(&m, 5, &s);
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "multi-memory");

    /* memory over 16 MB */
    memset(&m, 0, sizeof m); mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mb8(&s, 0);
    mb8(&s, 0x81); mb8(&s, 0x02);           /* min = 257 pages           */
    mbsec(&m, 5, &s);
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "memory > 16MB");

    /* data section (id 11) and start section (id 8) */
    memset(&m, 0, sizeof m); mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 0);    /* empty data section       */
    mbsec(&m, 11, &s);
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "data section");
    memset(&m, 0, sizeof m); mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 0);    /* empty start section      */
    mbsec(&m, 8, &s);
    CK(a_wasm_load(NULL, m.b, m.n, 100) == NULL, "start section");

    /* fuel above the pinned cap */
    memset(&m, 0, sizeof m); mbmagic(&m);
    CK(a_wasm_load(NULL, m.b, m.n, A_WASM_MAX_FUEL + 1) == NULL, "fuel cap");

    /* the empty module (magic + version only) loads; nothing to call  */
    memset(&m, 0, sizeof m); mbmagic(&m);
    AWasm* w = a_wasm_load(NULL, m.b, m.n, 100);
    CK(w != NULL, "empty module");
    CK(a_wasm_call(w, "x", NULL, 0, NULL, 0) == A_ERR_NOTFOUND,
       "empty module export");
    CK(a_wasm_fuel_left(w) == 100, "fuel untouched");
    a_wasm_free(w);

    SEC("wasm decoder rejects (SIMD/threads/ref/tail/EH/multi-*)");
}

/* determinism: same module bytes + fuel -> identical results + fuel    */
static int t_wasm_determinism(void){
    MB m, s, b;
    memset(&m, 0, sizeof m);
    mbmagic(&m);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbft(&s, "i", "i"); mbsec(&m, 1, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbleb(&s, 0);        mbsec(&m, 3, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1); mbstr(&s, "fact"); mb8(&s, 0);
    mbleb(&s, 0);                                              mbsec(&m, 7, &s);
    memset(&s, 0, sizeof s); mb8(&s, 1);
    memset(&b, 0, sizeof b);
    { const u8 c[] = {
        0x01, 0x01, 0x7F,
        0x41, 0x01, 0x21, 0x01,
        0x02, 0x40, 0x03, 0x40,
        0x20, 0x00, 0x45, 0x0D, 0x01,
        0x20, 0x01, 0x20, 0x00, 0x6C, 0x21, 0x01,
        0x20, 0x00, 0x41, 0x01, 0x6B, 0x21, 0x00,
        0x0C, 0x00, 0x0B, 0x0B,
        0x20, 0x01, 0x0B };
      mbput(&b, c, sizeof c); mbfn(&s, &b); }                  mbsec(&m, 10, &s);

    AWasm* w1 = a_wasm_load(NULL, m.b, m.n, 10000);
    AWasm* w2 = a_wasm_load(NULL, m.b, m.n, 10000);
    CK(w1 && w2, "determinism loads");
    u64 n = 6, r1 = 0, r2 = 0;
    CK(a_wasm_call(w1, "fact", &n, 1, &r1, 1) == A_OK, "run 1");
    CK(a_wasm_call(w2, "fact", &n, 1, &r2, 1) == A_OK, "run 2");
    CK(r1 == 720 && r2 == 720, "fact(6) both");
    CK(a_wasm_fuel_left(w1) == a_wasm_fuel_left(w2), "fuel identical");
    a_wasm_free(w1);
    a_wasm_free(w2);
    SEC("wasm determinism (double-run identical)");
}

/* ================================ main ================================= */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    printf("test_auth_wasm: seed %llx\n", (unsigned long long)g_seed);
    setvbuf(stdout, NULL, _IONBF, 0);

    /* the auth sequence runs TWICE on fresh clusters with the same seed;
     * rng-derived artifacts must match bit-for-bit */
    AArt a1, a2;
    if (auth_run(&a1)) goto done;
    if (auth_run(&a2)) goto done;
    if (memcmp(a1.seed, a2.seed, 32) != 0 ||
        memcmp(a1.rt, a2.rt, 32) != 0 ||
        strcmp(a1.key, a2.key) != 0 ||
        strcmp(a1.jwt, a2.jwt) != 0){
        printf("FAIL auth determinism: same seed produced different "
               "seed/refresh/key/jwt\n");
        g_fail++;
    } else {
        printf("ok  auth determinism (bootstrap seed, refresh, key, jwt)\n");
        g_pass++;
    }

    t_wasm_core();
    t_wasm_traps();
    t_wasm_import();
    t_wasm_rejects();
    t_wasm_determinism();

done:
    printf("test_auth_wasm: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

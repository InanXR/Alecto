/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 wave 3D — built-in auth + multi-tenancy engine.
 *
 * Tenants, users with PBKDF2 credentials, Ed25519-signed JWT access
 * tokens, rotating one-shot refresh tokens, scoped hash-stored API keys
 * and per-tenant quotas (QPS token bucket, storage accounting, branch
 * counting) enforced at request admission. All durable state lives in
 * catalog band rows via the public meta API (a_catalog_put/get/del_meta)
 * — the same serialized-raft path DDL uses, so an auth row is atomic
 * with everything else on the log.
 *
 * ============================ row space ================================
 * Catalog meta kinds 1..5 are claimed (rls/index/ledger/view/sync_shape;
 * wave 3B took 5 for sync shapes). Auth starts at kind 6 and owns the
 * rest of the byte, all under its own magic table id (never a real
 * catalog table, same discipline as sync.c's A_SYNC_META_TABLE):
 *
 *   table id : 0xA17C ("auth"; < 2^24, above the 1..1024 table-id range)
 *   kind  6      tenant record        slot 64*(tid&63)          tid<64
 *   kind  7..56  user credential row  kind 7+(uid>>6) slot 64*(uid&63)
 *                                                     uid<3200
 *   kind 57      tenant signing seed  slot 64*(tid&63)
 *   kind 58..107 refresh token row   hash(token) -> (kind,slot)
 *   kind 108..157 api key row         hash(key)    -> (kind,slot)
 *   kind 158     quota record         slot 64*(tid&63)
 *   kind 159     id counters          slot 0: tenants, 64: users
 *
 * The 50-kind x 64-slot grids cap v1 at 64 tenants / 3200 users / 3200
 * live refresh tokens / 3200 api keys — the documented v1 meta-grid
 * ceiling Wave 2's blob-capable client path removes (same cap family
 * as cdc.c's 63-chunk checkpoints).
 *
 * Credential row layout (the header points here), little-endian:
 *   off  0  u32 magic 'AUSR'      off 48  u8 pbkdf2_hash[32]
 *   off  4  u32 version 1          off 80  u8 name_len
 *   off  8  u64 tenant_id          off 81  char name[name_len]
 *   off 16  u64 user_id
 *   off 24  u32 role               (80 + 1 + 63 = 144 bytes max)
 *   off 28  u32 pbkdf2_iters
 *   off 32  u8  salt[16]
 *
 * PBKDF2 iterations: the header's >=100k floor is now MET (0.0.2's
 * broker fix — SEC-4's runnable-code catch found the constant pinned at
 * 4096 against the documented floor). The count is STORED IN THE ROW,
 * so the raise is format-compatible: existing rows keep verifying
 * against their own recorded count; new rows record 100000. Derivation
 * cost is ~50ms/password on the reference box — the login path's
 * honest price.
 *
 * ======================= credential + signing ==========================
 * Passwords: PBKDF2-HMAC-SHA-256, per-user 16-byte salt drawn from the
 * env rng, 32-byte derived hash, both stored; verification is
 * constant-time (a_ct_equal). Salt+hash — not the password — is all a
 * leaked db yields.
 *
 * Ed25519 signing seed: bootstrap is the ONLY place a seed is
 * materialized. The 32-byte seed is returned to the operator (outside
 * vault) AND — wave 3, explicit operator decision — stored in a band
 * row IN THE CLEAR inside the db (kind 57), documented as the
 * operator-vault handoff: v1 trusts the db + disk for secret-at-rest,
 * Wave 4 lands envelope encryption via the ledger/KMS work.
 *
 * =========================== JWT byte layout ===========================
 * ASCII header  (fixed 27 bytes): {"alg":"EdDSA","typ":"JWT"}
 * ASCII payload (emitted exactly, decimal integers):
 *   {"iss":"alecto","sub":<uid>,"tid":<tid>,"rol":<role>,
 *    "iat":<hlc_phys_ms>,"exp":<hlc_phys_ms>}
 * signature: Ed25519(seed) over ASCII(header)||'.'||ASCII(payload)
 * wire token: base64url(header).base64url(payload).base64url(sig)
 *   RFC 4648 par.5 alphabet, NO '=' padding. Typical sizes: 36 + 1 +
 *   ~140 + 1 + 86 bytes. The payload parser is format-locked (fixed
 * field order/widths) — anything else is A_ERR_CORRUPT, loudly.
 *
 * iat/exp come from the env clock via the handle's HLC (a_hlc_tick);
 * exp = iat + ttl_ms. No random claims: a token is a pure function of
 * (seed, ids, role, ttl, clock) — deterministic under the sim.
 *
 * ====================== refresh tokens + api keys =======================
 * Refresh tokens: 32 random bytes from the env's OWN rng stream
 * (a_rng over env->rng — documented choice; a per-call a_rng_seed
 * reseed was rejected because AEnv does not retain its seed. The env
 * stream is deterministic under the sim's fixed event sequence, which
 * is exactly the reproducibility the sim needs). One-shot rotation:
 * use consumes the token (mirror + row delete); a second use fails
 * even before the raft delete commits thanks to the in-handle overlay.
 *
 * API keys: 32 rng bytes base64url-encoded (43 chars) handed to the
 * caller exactly once; the row stores SHA-256 of the ASCII key plus
 * tenant/user/role/scope mask. Rows are hash-addressed by the key so
 * verify is one row read. Verify sets AClaims.flags = scope mask.
 *
 * ============================= quotas ==================================
 * Token bucket: fixed-point micro-tokens (1 token = 1e6 micro), refill
 * A_AUTH_QPS_RATE micro per us (== RATE tokens/sec), capped at
 * A_AUTH_QPS_BURST. a_auth_quota_check is the admission decision: it
 * returns A_ERR_TOOBIG when storage_delta would exceed the storage
 * budget, A_ERR_BUSY when the bucket is empty, else A_OK + the
 * remaining whole tokens. charge_qps/charge_storage mutate the
 * write-through mirror and submit the durable row. The mirror is the
 * per-node admission state (single auth admission controller per
 * tenant, the orchestrator serializes — same discipline as catalog
 * DDL); the band row is the durable accounting record, and a restart
 * recomputes the refill identically from (micro, last_us) persisted at
 * the last charge.
 *
 * ==================== w-sec item 75: THE CT-COMPARISON SWEEP ===========
 * The constant-time law, audited: every comparison of secret material
 * in the auth engine is a_ct_equal (crypto.c's word-wise XOR
 * accumulate); every non-ct comparison over secret-shaped bytes was
 * either converted or is dispositioned below. The audit is the named
 * sweep; the sites carry "ct-audit site N" markers at the code.
 *
 *   CONVERTED (w-sec item 75, this sweep):
 *     site 1  refresh_issue: overlay re-draw compare, the live one-shot
 *             token (32 bytes) — memcmp -> a_ct_equal
 *     site 2  refresh_use: the overlay replay window, the same token
 *             on consumption — memcmp -> a_ct_equal
 *     site 3  refresh_use: the durable row's stored token —
 *             memcmp -> a_ct_equal
 *     site 4  apikey_create: the same-key re-draw probe over the
 *             SHA-256 of key material (credential-derived) —
 *             memcmp -> a_ct_equal
 *   ALREADY CT (verified, no change):
 *     - a_auth_password_check: PBKDF2 test hash vs stored hash —
 *       a_ct_equal (the original wave-3D discipline)
 *     - a_auth_apikey_verify: SHA-256 of the presented key vs the
 *       stored digest — a_ct_equal
 *     - pgwire's SCRAM server verify: a_scram_server_verify hashes
 *       the recovered ClientKey and compares against StoredKey with
 *       a_ct_equal inside crypto.c
 *     - a_auth_keyguard_set: the profile-write provenance probe —
 *       a_ct_equal
 *   DISPOSITIONED (public material, comparison NOT secret-bearing):
 *     - usernames (a_auth_credtable_find, user_find, pgwire's
 *       startup role check): identity strings ride the wire in the
 *       clear by protocol design; their comparison leaks nothing an
 *       attacker does not already control
 *     - SCRAM nonces (pgwire's client-first/final checks): both ride
 *       the wire in the clear within the same exchange
 *     - JWT header/payload prefix compares (pay_parse): fixed public
 *       format bytes
 *     - verifier-file usernames and the guard's forbidden-table list:
 *       configuration, not credentials
 *
 * THE NEVER-PLAINTEXT LAW (item 75): the auth store keeps PBKDF2
 * chains (salt + iterations + derived hash); the credential file keeps
 * base64url SaltedPassword chains — a plaintext password is not
 * representable in either format. No code path stores, logs or
 * compares a raw password outside the PBKDF2 call.
 *
 * THE ENV-VAR CAVEAT (documented): environment variables holding
 * secrets survive in crash dumps (core files carry the full address
 * space) and in /proc/<pid>/environ for the process's life. Alecto's
 * sanctioned credential channels are the 0600 verifier file and the
 * auth store — both operator-held, neither env-borne. The env knobs
 * this tree reads (ALECTO_ERR_DEBUG and friends) never carry secret
 * values; the law for future knobs: no credential may be passed by
 * environment.
 *
 * ======================= known gaps ===================================
 *  - FROZEN-HEADER GAP (reported): a_auth_open(ANode*, ACatalog*) carries
 *    no AEnv* — unlike the wave-3A/3B handles (a_pgwire_serve/a_http_serve
 *    take env explicitly), and no a_node_env() accessor exists. The env
 *    therefore arrives through the internal (non-frozen) contract
 *    a_auth_env() right after open; clock/rng-dependent ops return
 *    A_ERR_BUSY until it is wired (the daemon/sim orchestrator does this
 *    at integration, exactly like it hands env to pgwire/http).
 *  - Writes are catalog submits: async, leader-side, visible after the
 *    host pumps (identical to DDL visibility). Id allocation is
 *    submit-side from counter rows, counter bumped LAST (torn creates
 *    self-heal on retry) — the catalog's own documented discipline.
 *  - user_delete does not cascade refresh/apikey rows (they die at their
 *    token's exp / next verify misses only if the user row is checked —
 *    token verify does check it, so revocation is row-delete).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "auth.h"
#include "error.h"
#include "sql.h"     /* the guard's AST classification (item 68) */
#include <strings.h>  /* strcasecmp (identifier-fold compares) */
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

/* ---------------- row space constants (documented above) --------------- */

#define A_AUTH_META_TABLE   0xA17Cull     /* magic table id, "auth"       */
#define A_AUTH_K_TENANT     6u
#define A_AUTH_K_USER        7u
#define A_AUTH_K_USER_HI    56u           /* kinds 7..56: 3200 users     */
#define A_AUTH_K_SEED       57u
#define A_AUTH_K_RT         58u
#define A_AUTH_K_RT_HI     107u           /* kinds 58..107: 3200 tokens  */
#define A_AUTH_K_KEY       108u
#define A_AUTH_K_KEY_HI    157u           /* kinds 108..157: 3200 keys    */
#define A_AUTH_K_QUOTA     158u
#define A_AUTH_K_CNTR      159u
/* w-sec item 68: the per-key guardrail profiles — their own 50-kind
 * hash grid, addressed by the SAME cell index as the key row (the
 * sha of the key material folds once, both grids read it). */
#define A_AUTH_K_GUARD     160u
#define A_AUTH_K_GUARD_HI  209u           /* kinds 160..209: 3200 profiles */
#define A_AUTH_CNTR_TEN    0u             /* kind 159 slot 0             */
#define A_AUTH_CNTR_USER  64u             /* kind 159 slot 64            */

#define A_AUTH_MAX_TENANTS  64u           /* kind 6 x 64-slot grid       */
#define A_AUTH_GRID_KINDS   50u           /* kinds per hashed grid       */
#define A_AUTH_MAX_USERS    (A_AUTH_GRID_KINDS * 64u)     /* 3200        */
#define A_AUTH_MAX_RT       (A_AUTH_GRID_KINDS * 64u)     /* 3200        */
#define A_AUTH_MAX_KEYS     (A_AUTH_GRID_KINDS * 64u)     /* 3200        */
#define A_AUTH_MAX_RT_LIVE  256u          /* in-handle one-shot overlay   */

/* PBKDF2 work factor — the header's >=100k floor (broker-fixed) */
#define A_AUTH_PBKDF2_ITERS 100000u

#define A_AUTH_NAME_MAX  63u
#define A_AUTH_SALT_LEN  16u

/* record magics */
#define A_AUTH_M_TEN  A_MAGIC('A','T','E','N')
#define A_AUTH_M_USER A_MAGIC('A','U','S','R')
#define A_AUTH_M_SEED A_MAGIC('A','S','E','D')
#define A_AUTH_M_RT   A_MAGIC('A','R','F','T')
#define A_AUTH_M_KEY  A_MAGIC('A','K','E','Y')
#define A_AUTH_M_QUO  A_MAGIC('A','Q','U','O')

/* JWT fixed header (27 bytes) */
static const char A_JWT_HDR[] = "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}";
#define A_JWT_HDR_LEN 27
#define A_JWT_SIG_LEN 64
#define A_JWT_PAYLOAD_CAP 192

struct AAuth {
    ANode*    node;
    ACatalog* cat;
    AEnv*     env;          /* via a_auth_env (frozen-signature gap)    */
    AHlc      hlc;
    int       hlc_ready;
    /* tenant signing keys (immutable rows; read-through cache)          */
    struct { u64 tid; u8 seed[32]; u8 pub[32]; u8 loaded; } keyc[A_AUTH_MAX_TENANTS];
    /* quota write-through mirror, indexed tid-1                         */
    struct {
        u8  used;
        u64 micro;         /* micro-tokens                                */
        u64 last_us;       /* refill anchor                               */
        u64 storage;
        u64 branches;
    } qc[A_AUTH_MAX_TENANTS];
    /* one-shot refresh overlay (same-process replay window closer):
     * live entries hold the token, tombstones (live==0) hold a consumed
     * cell so a replay INSIDE the async-delete window fails too       */
    struct {
        u8  token[32];
        u64 tid, uid;
        u32 role;
        u32 kind, slot;
        u8  live;
    } rtm[A_AUTH_MAX_RT_LIVE];
    u32 n_rtm;
};

/* ============================ tiny utilities ============================ */

static u32 au_strnlen(const char* s, u32 max){
    u32 n = 0;
    while (n < max && s[n]) n++;
    return n;
}

static int au_name_ok(const char* s){
    if (!s) return 0;
    u32 n = au_strnlen(s, A_AUTH_NAME_MAX + 1);
    return n > 0 && n <= A_AUTH_NAME_MAX;
}

static u32 user_kind(u64 uid){ return A_AUTH_K_USER + (u32)(uid >> 6); }
static u32 user_slot(u64 uid){ return 64u * (u32)(uid & 63u); }

/* 64-bit avalanche fold of a 32-byte digest -> one (kind,slot) grid cell */
static void hash_grid(const u8 h[32], u32 kbase, u32* kind, u32* slot){
    u64 x = 0;
    for (u32 i = 0; i < 4; i++)
        x = a_hash_mix64(x ^ a_get_le64(h + 8 * i));
    u64 idx = x % (u64)(A_AUTH_GRID_KINDS * 64u);
    *kind = kbase + (u32)(idx >> 6);
    *slot = 64u * (u32)(idx & 63u);
}

/* ---------------- row blob codecs (little-endian, magic/versioned) ----- */

static u32 rec_str(u8* p, const char* s){
    u32 n = au_strnlen(s, A_AUTH_NAME_MAX);
    p[0] = (u8)n;
    memcpy(p + 1, s, n);
    return 1 + n;
}

static int rec_str_ok(const u8* p, const u8* end, char* out, u32* used){
    if (p >= end) return 0;
    u32 n = p[0];
    if (n > A_AUTH_NAME_MAX || p + 1 + n > end) return 0;
    memcpy(out, p + 1, n);
    out[n] = 0;
    *used = 1 + n;
    return 1;
}

static u32 enc_tenant(u8* b, u64 tid, AHlc created, const char* name){
    a_put_le32(b, A_AUTH_M_TEN);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, a_hlc_encode(created));
    return 24 + rec_str(b + 24, name);
}

static int dec_tenant(const u8* b, u32 len, u64* tid, char* name){
    if (len < 25 || a_get_le32(b) != A_AUTH_M_TEN || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    u32 used = 0;
    if (!rec_str_ok(b + 24, b + len, name, &used)) return A_ERR_CORRUPT;
    if (24 + used != len) return A_ERR_CORRUPT;
    return A_OK;
}

static u32 enc_user(u8* b, u64 tid, u64 uid, u32 role, u32 iters,
                    const u8 salt[16], const u8 hash[32], const char* name){
    a_put_le32(b, A_AUTH_M_USER);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, uid);
    a_put_le32(b + 24, role);
    a_put_le32(b + 28, iters);
    memcpy(b + 32, salt, 16);
    memcpy(b + 48, hash, 32);
    return 80 + rec_str(b + 80, name);
}

static int dec_user(const u8* b, u32 len, u64* tid, u64* uid, u32* role,
                    u32* iters, u8 salt[16], u8 hash[32], char* name){
    if (len < 81 || a_get_le32(b) != A_AUTH_M_USER || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    *uid = a_get_le64(b + 16);
    *role = a_get_le32(b + 24);
    *iters = a_get_le32(b + 28);
    if (*iters == 0 || *iters > 10000000u) return A_ERR_CORRUPT;
    memcpy(salt, b + 32, 16);
    memcpy(hash, b + 48, 32);
    u32 used = 0;
    if (!rec_str_ok(b + 80, b + len, name, &used)) return A_ERR_CORRUPT;
    if (80 + used != len) return A_ERR_CORRUPT;
    return A_OK;
}

static u32 enc_seed(u8* b, u64 tid, const u8 seed[32], const u8 pub[32]){
    a_put_le32(b, A_AUTH_M_SEED);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    memcpy(b + 16, seed, 32);
    memcpy(b + 48, pub, 32);
    return 80;
}

static int dec_seed(const u8* b, u32 len, u64* tid, u8 seed[32], u8 pub[32]){
    if (len != 80 || a_get_le32(b) != A_AUTH_M_SEED || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    memcpy(seed, b + 16, 32);
    memcpy(pub, b + 48, 32);
    return A_OK;
}

static u32 enc_rt(u8* b, u64 tid, u64 uid, u32 role,
                  const u8 token[32], AHlc iat){
    a_put_le32(b, A_AUTH_M_RT);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, uid);
    a_put_le32(b + 24, role);
    a_put_le32(b + 28, 0);           /* reserved                          */
    memcpy(b + 32, token, 32);
    a_put_le64(b + 64, a_hlc_encode(iat));
    return 72;
}

static int dec_rt(const u8* b, u32 len, u64* tid, u64* uid, u32* role,
                  u8 token[32]){
    if (len != 72 || a_get_le32(b) != A_AUTH_M_RT || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    *uid = a_get_le64(b + 16);
    *role = a_get_le32(b + 24);
    memcpy(token, b + 32, 32);
    return A_OK;
}

static u32 enc_key(u8* b, u64 tid, u64 uid, u32 role, u32 scopes,
                   const u8 sha[32]){
    a_put_le32(b, A_AUTH_M_KEY);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, uid);
    a_put_le32(b + 24, role);
    a_put_le32(b + 28, scopes);
    memcpy(b + 32, sha, 32);
    return 64;
}

static int dec_key(const u8* b, u32 len, u64* tid, u64* uid, u32* role,
                   u32* scopes, u8 sha[32]){
    if (len != 64 || a_get_le32(b) != A_AUTH_M_KEY || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    *uid = a_get_le64(b + 16);
    *role = a_get_le32(b + 24);
    *scopes = a_get_le32(b + 28);
    memcpy(sha, b + 32, 32);
    return A_OK;
}

static u32 enc_quota(u8* b, u64 tid, u64 micro, u64 last_us,
                     u64 storage, u64 branches){
    a_put_le32(b, A_AUTH_M_QUO);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, micro);
    a_put_le64(b + 24, last_us);
    a_put_le64(b + 32, storage);
    a_put_le64(b + 40, branches);
    return 48;
}

static int dec_quota(const u8* b, u32 len, u64* tid, u64* micro,
                     u64* last_us, u64* storage, u64* branches){
    if (len != 48 || a_get_le32(b) != A_AUTH_M_QUO || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    *tid = a_get_le64(b + 8);
    *micro = a_get_le64(b + 16);
    *last_us = a_get_le64(b + 24);
    *storage = a_get_le64(b + 32);
    *branches = a_get_le64(b + 40);
    return A_OK;
}

/* ---------------- band row I/O (catalog meta grid) ---------------------- */

static int row_put(AAuth* a, u32 kind, u32 slot, const u8* blob, u32 len){
    return a_catalog_put_meta(a->cat, A_AUTH_META_TABLE, kind, slot, blob, len);
}

static int row_get(AAuth* a, u32 kind, u32 slot, u8* buf, u32 cap, u32* len){
    return a_catalog_get_meta(a->cat, A_AUTH_META_TABLE, kind, slot,
                              buf, cap, len);
}

static int row_del(AAuth* a, u32 kind, u32 slot){
    return a_catalog_del_meta(a->cat, A_AUTH_META_TABLE, kind, slot);
}

static int counter_get(AAuth* a, u32 slot, u64* v){
    u8 b[8]; u32 l = 0;
    int rc = row_get(a, A_AUTH_K_CNTR, slot, b, sizeof b, &l);
    if (rc == A_ERR_NOTFOUND){ *v = 0; return A_OK; }
    if (rc != A_OK) return rc;
    if (l != 8) return A_ERR_CORRUPT;
    *v = a_get_le64(b);
    return A_OK;
}

static int counter_put(AAuth* a, u32 slot, u64 v){
    u8 b[8];
    a_put_le64(b, v);
    return row_put(a, A_AUTH_K_CNTR, slot, b, 8);
}

/* ============================ handle =================================== */

AAuth* a_auth_open(ANode* node, ACatalog* cat){
    if (!node || !cat) return NULL;
    AAuth* a = (AAuth*)calloc(1, sizeof *a);
    if (!a) return NULL;
    a->node = node;      /* kept for the wave-4 admission hooks; v1 I/O
                          * flows through the catalog handle            */
    a->cat  = cat;
    return a;
}

void a_auth_close(AAuth* a){ free(a); }

/* internal (non-frozen) contract: env wiring — see the frozen-header gap
 * note in the file header. Read-only after the first clock/rng use. */
void a_auth_env(AAuth* a, AEnv* env){
    if (!a) return;
    a->env = env;
    a->hlc_ready = 0;
    memset(a->qc, 0, sizeof a->qc);   /* quota anchors re-lazily         */
}

/* internal: id counters (white-box for tests + orchestrator introspection) */
int a_auth_counters(AAuth* a, u64* tenants, u64* users){
    if (!a) return A_ERR_IO;
    int rc = counter_get(a, A_AUTH_CNTR_TEN, tenants);
    if (rc != A_OK) return rc;
    return counter_get(a, A_AUTH_CNTR_USER, users);
}

/* env clock discipline: one shared HLC in the handle */
static int hlc_now(AAuth* a, AHlc* out){
    if (!a->env) return A_ERR_BUSY;
    if (!a->hlc_ready){ a_hlc_init(&a->hlc, a->env); a->hlc_ready = 1; }
    *out = a_hlc_tick(&a->hlc, a->env);
    return A_OK;
}

/* 32 random bytes from the env's own rng stream (documented choice) */
static void rng_bytes(AAuth* a, u8 out[32]){
    for (u32 i = 0; i < 4; i++)
        a_put_le64(out + 8 * i, a_rng_next(&a->env->rng));
}

/* ====================== lookups (v1 O(n) scans, catalog-style) ======== */

static int tenant_find(AAuth* a, const char* name, u64* tid_out){
    u64 tc;
    int rc = counter_get(a, A_AUTH_CNTR_TEN, &tc);
    if (rc != A_OK) return rc;
    u64 lim = tc < A_AUTH_MAX_TENANTS ? tc : A_AUTH_MAX_TENANTS;
    for (u64 t = 1; t <= lim; t++){
        u8 b[128]; u32 l = 0;
        rc = row_get(a, A_AUTH_K_TENANT, 64u * (u32)(t & 63u), b, sizeof b, &l);
        if (rc != A_OK) continue;              /* torn/dropped: skip      */
        u64 tid; char nm[A_AUTH_NAME_MAX + 1];
        if (dec_tenant(b, l, &tid, nm) != A_OK) continue;
        if (tid == t && strcmp(nm, name) == 0){ *tid_out = tid; return A_OK; }
    }
    return A_ERR_NOTFOUND;
}

static int user_find(AAuth* a, u64 tid, const char* name, u64* uid_out){
    u64 uc;
    int rc = counter_get(a, A_AUTH_CNTR_USER, &uc);
    if (rc != A_OK) return rc;
    u64 lim = uc < A_AUTH_MAX_USERS ? uc : A_AUTH_MAX_USERS;
    for (u64 u = 1; u <= lim; u++){
        u8 b[160]; u32 l = 0;
        rc = row_get(a, user_kind(u), user_slot(u), b, sizeof b, &l);
        if (rc != A_OK) continue;
        u64 rt, ru; u32 role, iters; u8 salt[16], hash[32];
        char nm[A_AUTH_NAME_MAX + 1];
        if (dec_user(b, l, &rt, &ru, &role, &iters, salt, hash, nm) != A_OK)
            continue;
        if (rt == tid && ru == u && strcmp(nm, name) == 0){
            if (uid_out) *uid_out = u;
            return A_OK;
        }
    }
    return A_ERR_NOTFOUND;
}

/* internal: name -> ids (bootstrap idempotence + pgwire login hook) */
int a_auth_lookup(AAuth* a, const char* tenant, const char* user,
                   u64* tid_out, u64* uid_out){
    if (!a || !au_name_ok(tenant) || !au_name_ok(user)) return A_ERR_IO;
    u64 tid;
    int rc = tenant_find(a, tenant, &tid);
    if (rc != A_OK) return rc;
    rc = user_find(a, tid, user, uid_out);
    if (rc != A_OK) return rc;
    if (tid_out) *tid_out = tid;
    return A_OK;
}

/* ============================ users ==================================== */

static int user_put(AAuth* a, u64 tid, const char* name, const char* pw,
                    u32 role, u64* uid_out){
    if (!a->env) return A_ERR_BUSY;            /* salt needs the rng      */
    u64 uc;
    int rc = counter_get(a, A_AUTH_CNTR_USER, &uc);
    if (rc != A_OK) return rc;
    u64 uid = uc + 1;
    if (uid >= A_AUTH_MAX_USERS) return A_ERR_TOOBIG;

    u8 salt[16];
    a_put_le64(salt,     a_rng_next(&a->env->rng));
    a_put_le64(salt + 8, a_rng_next(&a->env->rng));
    u8 hash[32];
    a_pbkdf2_sha256((const u8*)pw, strlen(pw), salt, A_AUTH_SALT_LEN,
                    A_AUTH_PBKDF2_ITERS, hash, sizeof hash);

    u8 row[160];
    u32 len = enc_user(row, tid, uid, role, A_AUTH_PBKDF2_ITERS,
                       salt, hash, name);
    rc = row_put(a, user_kind(uid), user_slot(uid), row, len);
    if (rc != A_OK) return rc;
    rc = counter_put(a, A_AUTH_CNTR_USER, uid);   /* counter LAST         */
    if (rc != A_OK) return rc;
    if (uid_out) *uid_out = uid;
    return A_OK;
}

int a_auth_user_create(AAuth* a, u64 tenant_id, const char* user,
                       const char* password, u32 role, u64* user_id_out){
    if (!a) return A_ERR_IO;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (!au_name_ok(user)) return A_ERR_CORRUPT;
    if (!password || !password[0]) return A_ERR_CORRUPT;
    if (role > 2) return A_ERR_CORRUPT;
    /* tenant must exist (header row is the existence bit) */
    u8 b[128]; u32 l = 0;
    int rc = row_get(a, A_AUTH_K_TENANT, 64u * (u32)(tenant_id & 63u),
                     b, sizeof b, &l);
    if (rc != A_OK) return rc == A_ERR_NOTFOUND ? A_ERR_NOTFOUND : rc;
    /* v2.1.2 engine-29 (docs/bug-hunt/engine-29.md): (tenant, name) is a
     * uniqueness key — create used to allocate a second "alice" under a
     * fresh uid while every name->id path (a_auth_lookup, user_find)
     * resolves by FIRST match; deleting the original then silently
     * substituted the duplicate's credentials under the same login name.
     * bootstrap is idempotent-by-name-check; create now enforces the same
     * law loudly: A_ERR_BUSY on an existing (tenant, user). */
    rc = user_find(a, tenant_id, user, NULL);
    if (rc == A_OK) return A_ERR_BUSY;
    if (rc != A_ERR_NOTFOUND) return rc;
    return user_put(a, tenant_id, user, password, role, user_id_out);
}

int a_auth_user_delete(AAuth* a, u64 tenant_id, u64 user_id){
    if (!a) return A_ERR_IO;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (user_id == 0 || user_id >= A_AUTH_MAX_USERS) return A_ERR_NOTFOUND;
    u8 b[160]; u32 l = 0;
    int rc = row_get(a, user_kind(user_id), user_slot(user_id), b, sizeof b, &l);
    if (rc != A_OK) return rc;
    u64 tid, uid; u32 role, iters; u8 salt[16], hash[32];
    char nm[A_AUTH_NAME_MAX + 1];
    rc = dec_user(b, l, &tid, &uid, &role, &iters, salt, hash, nm);
    if (rc != A_OK) return rc;
    if (tid != tenant_id || uid != user_id) return A_ERR_CORRUPT;
    return row_del(a, user_kind(user_id), user_slot(user_id));
}

/* internal: credential check (pgwire login hook). A_OK / A_ERR_CORRUPT
 * (mismatch) / A_ERR_NOTFOUND (no row). */
int a_auth_password_check(AAuth* a, u64 tenant_id, u64 user_id,
                           const char* password){
    if (!a) return A_ERR_IO;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (user_id == 0 || user_id >= A_AUTH_MAX_USERS) return A_ERR_NOTFOUND;
    u8 b[160]; u32 l = 0;
    int rc = row_get(a, user_kind(user_id), user_slot(user_id), b, sizeof b, &l);
    if (rc != A_OK) return rc;
    u64 tid, uid; u32 role, iters; u8 salt[16], hash[32];
    char nm[A_AUTH_NAME_MAX + 1];
    rc = dec_user(b, l, &tid, &uid, &role, &iters, salt, hash, nm);
    if (rc != A_OK) return rc;
    if (tid != tenant_id || uid != user_id) return A_ERR_CORRUPT;
    if (!password || !password[0]) return A_ERR_CORRUPT;
    u8 test[32];
    a_pbkdf2_sha256((const u8*)password, strlen(password), salt,
                    A_AUTH_SALT_LEN, iters, test, sizeof test);
    return a_ct_equal(test, hash, 32) ? A_OK : A_ERR_CORRUPT;
}

/* ====================== signing key material =========================== */

static int seed_load(AAuth* a, u64 tid, u8 seed[32], u8 pub[32]){
    if (tid == 0 || tid > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (a->keyc[tid - 1].loaded){
        memcpy(seed, a->keyc[tid - 1].seed, 32);
        memcpy(pub,   a->keyc[tid - 1].pub, 32);
        return A_OK;
    }
    u8 b[80]; u32 l = 0;
    int rc = row_get(a, A_AUTH_K_SEED, 64u * (u32)(tid & 63u), b, sizeof b, &l);
    if (rc != A_OK) return rc;
    u64 t;
    rc = dec_seed(b, l, &t, seed, pub);
    if (rc != A_OK) return rc;
    if (t != tid) return A_ERR_CORRUPT;
    memcpy(a->keyc[tid - 1].seed, seed, 32);
    memcpy(a->keyc[tid - 1].pub, pub, 32);
    a->keyc[tid - 1].tid = tid;
    a->keyc[tid - 1].loaded = 1;
    return A_OK;
}

/* ========================== bootstrap =================================== */

int a_auth_bootstrap(AAuth* a, const char* tenant, const char* user,
                     const char* password, u8 seed_out[32]){
    if (!a) return A_ERR_IO;
    if (!au_name_ok(tenant) || !au_name_ok(user)) return A_ERR_CORRUPT;
    if (!password || !password[0]) return A_ERR_CORRUPT;
    if (!a->env) return A_ERR_BUSY;

    u64 tid;
    int rc = tenant_find(a, tenant, &tid);
    int fresh_tenant = (rc == A_ERR_NOTFOUND);
    if (rc != A_OK && !fresh_tenant) return rc;

    if (fresh_tenant){
        u64 tc;
        rc = counter_get(a, A_AUTH_CNTR_TEN, &tc);
        if (rc != A_OK) return rc;
        tid = tc + 1;
        if (tid > A_AUTH_MAX_TENANTS) return A_ERR_TOOBIG;
    }

    /* the admin user: idempotence means a second bootstrap of the same
     * (tenant, user) finds it; a torn earlier attempt (tenant row
     * committed, user row not) heals by creating it now. */
    u64 uid;
    rc = user_find(a, tid, user, &uid);
    int fresh_user = (rc == A_ERR_NOTFOUND);
    if (rc != A_OK && !fresh_user) return rc;

    AHlc now;
    rc = hlc_now(a, &now);
    if (rc != A_OK) return rc;

    if (fresh_user){
        rc = user_put(a, tid, user, password, 1 /* admin */, &uid);
        if (rc != A_OK) return rc;
    }

    /* the seed row: bootstrap is the ONLY materializer. On a fresh
     * bootstrap generate from the env rng; on a re-run hand back the
     * stored bytes; on a torn first attempt (rows committed without
     * the seed) materialize + store — the vault copy never existed. */
    u8 seed[32], pub[32];
    rc = seed_load(a, tid, seed, pub);
    if (rc == A_ERR_NOTFOUND){
        rng_bytes(a, seed);
        if (a_ed25519_keypair(seed, pub) != A_OK) return A_ERR_CORRUPT;
        u8 row[80];
        u32 len = enc_seed(row, tid, seed, pub);
        rc = row_put(a, A_AUTH_K_SEED, 64u * (u32)(tid & 63u), row, len);
        if (rc != A_OK) return rc;
        memcpy(a->keyc[tid - 1].seed, seed, 32);
        memcpy(a->keyc[tid - 1].pub, pub, 32);
        a->keyc[tid - 1].tid = tid;
        a->keyc[tid - 1].loaded = 1;
    } else if (rc != A_OK){
        return rc;
    }

    if (fresh_tenant){
        u8 row[128];
        u32 len = enc_tenant(row, tid, now, tenant);
        rc = row_put(a, A_AUTH_K_TENANT, 64u * (u32)(tid & 63u), row, len);
        if (rc != A_OK) return rc;
        rc = counter_put(a, A_AUTH_CNTR_TEN, tid);    /* counter LAST     */
        if (rc != A_OK) return rc;
    }

    memcpy(seed_out, seed, 32);
    return A_OK;
}

/* ====================== base64url (RFC 4648 par.5) ===================== */

static const char A_B64U[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static u32 b64u_enc(const u8* in, u32 n, char* out){
    u32 i = 0, o = 0;
    while (i + 3 <= n){
        u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8) | (u32)in[i + 2];
        out[o++] = A_B64U[(v >> 18) & 63];
        out[o++] = A_B64U[(v >> 12) & 63];
        out[o++] = A_B64U[(v >> 6) & 63];
        out[o++] = A_B64U[v & 63];
        i += 3;
    }
    u32 rem = n - i;
    if (rem == 1){
        u32 v = (u32)in[i] << 16;
        out[o++] = A_B64U[(v >> 18) & 63];
        out[o++] = A_B64U[(v >> 12) & 63];
    } else if (rem == 2){
        u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8);
        out[o++] = A_B64U[(v >> 18) & 63];
        out[o++] = A_B64U[(v >> 12) & 63];
        out[o++] = A_B64U[(v >> 6) & 63];
    }
    return o;
}

static int b64u_val(char c){
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;                       /* '=' padding is rejected here too */
}

static int b64u_dec(const char* in, u32 n, u8* out, u32 cap, u32* outn){
    if (n % 4 == 1) return A_ERR_CORRUPT;
    u32 o = 0;
    u32 i = 0;
    while (i + 4 <= n){
        int v0 = b64u_val(in[i]), v1 = b64u_val(in[i + 1]),
            v2 = b64u_val(in[i + 2]), v3 = b64u_val(in[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return A_ERR_CORRUPT;
        u32 v = ((u32)v0 << 18) | ((u32)v1 << 12) | ((u32)v2 << 6) | (u32)v3;
        if (o + 3 > cap) return A_ERR_TOOBIG;
        out[o++] = (u8)(v >> 16);
        out[o++] = (u8)(v >> 8);
        out[o++] = (u8)v;
        i += 4;
    }
    u32 rem = n - i;
    if (rem == 2){
        int v0 = b64u_val(in[i]), v1 = b64u_val(in[i + 1]);
        if (v0 < 0 || v1 < 0) return A_ERR_CORRUPT;
        u32 v = ((u32)v0 << 18) | ((u32)v1 << 12);
        if (o + 1 > cap) return A_ERR_TOOBIG;
        out[o++] = (u8)(v >> 16);
    } else if (rem == 3){
        int v0 = b64u_val(in[i]), v1 = b64u_val(in[i + 1]),
            v2 = b64u_val(in[i + 2]);
        if (v0 < 0 || v1 < 0 || v2 < 0) return A_ERR_CORRUPT;
        u32 v = ((u32)v0 << 18) | ((u32)v1 << 12) | ((u32)v2 << 6);
        if (o + 2 > cap) return A_ERR_TOOBIG;
        out[o++] = (u8)(v >> 16);
        out[o++] = (u8)(v >> 8);
    }
    *outn = o;
    return A_OK;
}

/* ============================== JWT ==================================== */

int a_auth_token_issue(AAuth* a, u64 tenant_id, u64 user_id, u32 role,
                       u64 ttl_ms, char* token_out, u32 cap, u32* len_out){
    if (!a) return A_ERR_IO;
    if (!token_out || cap == 0) return A_ERR_CORRUPT;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (user_id == 0 || user_id >= A_AUTH_MAX_USERS) return A_ERR_NOTFOUND;
    if (role > 2) return A_ERR_CORRUPT;

    /* the role claim must match the credential row — tokens cannot mint
     * privileges the caller does not hold (wrong role -> loud reject) */
    u8 ub[160]; u32 ul = 0;
    int rc = row_get(a, user_kind(user_id), user_slot(user_id),
                     ub, sizeof ub, &ul);
    if (rc != A_OK) return rc;
    u64 utid, uuid; u32 urole, iters; u8 salt[16], hash[32];
    char nm[A_AUTH_NAME_MAX + 1];
    rc = dec_user(ub, ul, &utid, &uuid, &urole, &iters, salt, hash, nm);
    if (rc != A_OK) return rc;
    if (utid != tenant_id || uuid != user_id) return A_ERR_CORRUPT;
    if (urole != role) return A_ERR_CORRUPT;

    u8 seed[32], pub[32];
    rc = seed_load(a, tenant_id, seed, pub);
    if (rc != A_OK) return rc;

    AHlc now;
    rc = hlc_now(a, &now);
    if (rc != A_OK) return rc;
    u64 iat_ms = a_hlc_phys_ms(now);
    u64 exp_ms = iat_ms + ttl_ms;

    char pay[A_JWT_PAYLOAD_CAP];
    int pn = snprintf(pay, sizeof pay,
        "{\"iss\":\"alecto\",\"sub\":%llu,\"tid\":%llu,"
        "\"rol\":%u,\"iat\":%llu,\"exp\":%llu}",
        (unsigned long long)user_id, (unsigned long long)tenant_id,
        role, (unsigned long long)iat_ms, (unsigned long long)exp_ms);
    if (pn < 0 || (u32)pn >= sizeof pay) return A_ERR_TOOBIG;

    char msg[A_JWT_HDR_LEN + 1 + A_JWT_PAYLOAD_CAP];
    u32 mlen = (u32)snprintf(msg, sizeof msg, "%s.%s", A_JWT_HDR, pay);
    u8 sig[A_JWT_SIG_LEN];
    if (a_ed25519_sign(seed, pub, msg, mlen, sig) != A_OK)
        return A_ERR_CORRUPT;

    char hp[64], pp[A_JWT_PAYLOAD_CAP * 2], sp[A_JWT_SIG_LEN * 2];
    u32 hl = b64u_enc((const u8*)A_JWT_HDR, A_JWT_HDR_LEN, hp);
    u32 pl = b64u_enc((const u8*)pay, (u32)pn, pp);
    u32 sl = b64u_enc(sig, A_JWT_SIG_LEN, sp);
    u32 need = hl + 1 + pl + 1 + sl + 1;
    if (cap < need) return A_ERR_TOOBIG;
    snprintf(token_out, cap, "%.*s.%.*s.%.*s",
             (int)hl, hp, (int)pl, pp, (int)sl, sp);
    if (len_out) *len_out = need - 1;
    return A_OK;
}

/* strict, format-locked payload parse (the emitter's exact shape) */
static int pay_parse(const char* p, u32 n, AClaims* c, u64* iat, u64* exp){
    if (!p || n < 2 || p[0] != '{' || p[n - 1] != '}') return A_ERR_CORRUPT;
    u32 i = 0;
    /* {"iss":"alecto", */
    static const char P0[] = "{\"iss\":\"alecto\",\"sub\":";
    if (n < sizeof P0 - 1 || memcmp(p, P0, sizeof P0 - 1) != 0)
        return A_ERR_CORRUPT;
    i = (u32)(sizeof P0 - 1);
    u64 v;
    u32 d = 0;
    char f1[] = ",\"tid\":", f2[] = ",\"rol\":", f3[] = ",\"iat\":",
         f4[] = ",\"exp\":";
    /* sub */
    v = 0; d = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9'){ v = v * 10 + (u64)(p[i] - '0'); i++; d++; }
    if (!d || d > 20) return A_ERR_CORRUPT;
    u64 sub = v;
    if (i + 7 > n || memcmp(p + i, f1, 7) != 0) return A_ERR_CORRUPT;
    i += 7;
    v = 0; d = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9'){ v = v * 10 + (u64)(p[i] - '0'); i++; d++; }
    if (!d || d > 20) return A_ERR_CORRUPT;
    u64 tid = v;
    if (i + 7 > n || memcmp(p + i, f2, 7) != 0) return A_ERR_CORRUPT;
    i += 7;
    v = 0; d = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9'){ v = v * 10 + (u64)(p[i] - '0'); i++; d++; }
    if (!d || d > 10) return A_ERR_CORRUPT;
    u64 rol = v;
    if (rol > 2) return A_ERR_CORRUPT;
    if (i + 7 > n || memcmp(p + i, f3, 7) != 0) return A_ERR_CORRUPT;
    i += 7;
    v = 0; d = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9'){ v = v * 10 + (u64)(p[i] - '0'); i++; d++; }
    if (!d || d > 20) return A_ERR_CORRUPT;
    *iat = v;
    if (i + 7 > n || memcmp(p + i, f4, 7) != 0) return A_ERR_CORRUPT;
    i += 7;
    v = 0; d = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9'){ v = v * 10 + (u64)(p[i] - '0'); i++; d++; }
    if (!d || d > 20) return A_ERR_CORRUPT;
    *exp = v;
    if (i + 1 != n || p[i] != '}') return A_ERR_CORRUPT;
    c->tenant_id = tid;
    c->user_id = sub;
    c->role = (u32)rol;
    c->flags = 0;
    return A_OK;
}

int a_auth_token_verify(AAuth* a, const char* token, u32 len,
                        AClaims* claims_out, AHlc* clock){
    if (!a || !token) return A_ERR_IO;
    if (claims_out) memset(claims_out, 0, sizeof *claims_out);
    if (len < 10) return A_ERR_CORRUPT;

    /* split header.payload.signature (exactly two dots) */
    u32 d1 = 0, d2 = 0, nd = 0;
    for (u32 i = 0; i < len; i++){
        if (token[i] == '.'){
            if (nd == 0) d1 = i;
            else if (nd == 1) d2 = i;
            else return A_ERR_CORRUPT;
            nd++;
        }
    }
    if (nd != 2 || d1 == 0 || d2 <= d1 + 1 || d2 == len - 1)
        return A_ERR_CORRUPT;

    u8 hdr[A_JWT_HDR_LEN + 8]; u32 hl = 0;
    int rc = b64u_dec(token, d1, hdr, sizeof hdr, &hl);
    if (rc != A_OK) return rc;
    if (hl != A_JWT_HDR_LEN || memcmp(hdr, A_JWT_HDR, A_JWT_HDR_LEN) != 0)
        return A_ERR_CORRUPT;

    u8 pay[A_JWT_PAYLOAD_CAP + 8]; u32 pl = 0;
    rc = b64u_dec(token + d1 + 1, d2 - d1 - 1, pay, sizeof pay, &pl);
    if (rc != A_OK || pl == 0 || pl >= A_JWT_PAYLOAD_CAP) return A_ERR_CORRUPT;
    pay[pl] = 0;

    u8 sig[A_JWT_SIG_LEN + 8]; u32 sl = 0;
    rc = b64u_dec(token + d2 + 1, len - d2 - 1, sig, sizeof sig, &sl);
    if (rc != A_OK) return rc;
    if (sl != A_JWT_SIG_LEN) return A_ERR_CORRUPT;

    /* the signed message is ASCII(header)||'.'||ASCII(payload) */
    char msg[A_JWT_HDR_LEN + 1 + A_JWT_PAYLOAD_CAP + 8];
    u32 mlen = (u32)snprintf(msg, sizeof msg, "%s.%s", A_JWT_HDR, (const char*)pay);

    AClaims c;
    u64 iat, exp;
    rc = pay_parse((const char*)pay, pl, &c, &iat, &exp);
    if (rc != A_OK) return rc;

    u8 seed[32], pub[32];
    rc = seed_load(a, c.tenant_id, seed, pub);
    if (rc != A_OK) return rc;
    if (a_ed25519_verify(pub, msg, mlen, sig) != A_OK) return A_ERR_CORRUPT;

    /* expiry: caller-supplied clock wins (tests + cross-node verify),
     * else the env's physical time. expired == admission deny == BUSY. */
    u64 now_ms;
    if (clock) now_ms = a_hlc_phys_ms(*clock);
    else {
        if (!a->env) return A_ERR_BUSY;
        now_ms = a->env->now_us / 1000;
    }
    if (exp <= now_ms) return A_ERR_BUSY;

    /* revocation: the user row IS the revocation list (delete = revoke) */
    u8 ub[160]; u32 ul = 0;
    rc = row_get(a, user_kind(c.user_id), user_slot(c.user_id),
                 ub, sizeof ub, &ul);
    if (rc != A_OK) return rc;

    if (claims_out) *claims_out = c;
    return A_OK;
}

/* ========================= refresh tokens ============================== */

int a_auth_refresh_issue(AAuth* a, u64 tenant_id, u64 user_id,
                         u8 token_out[32]){
    if (!a) return A_ERR_IO;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (user_id == 0 || user_id >= A_AUTH_MAX_USERS) return A_ERR_NOTFOUND;
    if (!a->env) return A_ERR_BUSY;

    /* live user check (revocation semantics) */
    u8 ub[160]; u32 ul = 0;
    int rc = row_get(a, user_kind(user_id), user_slot(user_id),
                     ub, sizeof ub, &ul);
    if (rc != A_OK) return rc;
    u64 utid, uuid; u32 role, iters; u8 salt[16], hash[32];
    char nm[A_AUTH_NAME_MAX + 1];
    rc = dec_user(ub, ul, &utid, &uuid, &role, &iters, salt, hash, nm);
    if (rc != A_OK) return rc;
    if (utid != tenant_id || uuid != user_id) return A_ERR_CORRUPT;

    u8 tok[32];
    u32 kind = 0, slot = 0;
    int placed = 0;
    for (u32 attempt = 0; attempt < 8 && !placed; attempt++){
        rng_bytes(a, tok);
        u8 sha[32];
        a_sha256(tok, 32, sha);
        hash_grid(sha, A_AUTH_K_RT, &kind, &slot);
        /* mirror hit = same-process token already live: redraw. Row
         * present with different bytes = 3200-cell grid collision or an
         * earlier-epoch leftover: the cell is treated as free (the old
         * token dies) — documented v1 collision policy. Same bytes =
         * impossible fresh-draw artifact; handled as free. */
        u32 hit = 0xFFFFFFFFu;
        for (u32 i = 0; i < a->n_rtm; i++)
            if (a->rtm[i].kind == kind && a->rtm[i].slot == slot){ hit = i; break; }
        if (hit != 0xFFFFFFFFu){
            /* ct-audit site 1: the one-shot credential itself */
            if (a->rtm[hit].live && a_ct_equal(a->rtm[hit].token, tok, 32))
                placed = 1;                       /* impossible re-draw    */
            else if (!a->rtm[hit].live)            /* tombstone: cell free */
                placed = 1;
            continue;                              /* live cell: redraw     */
        }
        u8 rb[80]; u32 rl = 0;
        rc = row_get(a, kind, slot, rb, sizeof rb, &rl);
        if (rc == A_ERR_NOTFOUND){ placed = 1; break; }
        if (rc != A_OK) return rc;
        placed = 1;
    }
    if (!placed) return A_ERR_BUSY;

    /* v2.1.2 (bug-hunt engine-44): the overlay slot is decided BEFORE
     * the durable write. The old order committed the row first and
     * then returned A_ERR_TOOBIG on a full overlay — a live one-shot
     * credential in the catalog whose bytes never left the node:
     * unclaimable, non-expiring, and permanently counted against the
     * 3200-cell grid until a restart's durable path consumed it (which
     * no legitimate caller could ever do). Refusing before row_put
     * leaves nothing behind. */
    u32 dst = a->n_rtm;
    if (dst >= A_AUTH_MAX_RT_LIVE){
        dst = A_AUTH_MAX_RT_LIVE;                 /* find oldest tombstone */
        for (u32 i = 0; i < a->n_rtm; i++)
            if (!a->rtm[i].live){ dst = i; break; }
        if (dst == A_AUTH_MAX_RT_LIVE) return A_ERR_TOOBIG;
    } else {
        for (u32 i = 0; i < a->n_rtm; i++)
            if (a->rtm[i].kind == kind && a->rtm[i].slot == slot &&
                !a->rtm[i].live){ dst = i; break; }
    }

    AHlc now;
    rc = hlc_now(a, &now);
    if (rc != A_OK) return rc;

    u8 row[80];
    u32 len = enc_rt(row, tenant_id, user_id, role, tok, now);
    rc = row_put(a, kind, slot, row, len);
    if (rc != A_OK) return rc;
    a->rtm[dst].tid = tenant_id;
    a->rtm[dst].uid = user_id;
    a->rtm[dst].role = role;
    a->rtm[dst].kind = kind;
    a->rtm[dst].slot = slot;
    memcpy(a->rtm[dst].token, tok, 32);
    a->rtm[dst].live = 1;
    if (dst == a->n_rtm) a->n_rtm++;
    memcpy(token_out, tok, 32);
    return A_OK;
}

int a_auth_refresh_use(AAuth* a, const u8 token[32], AClaims* out){
    if (!a || !token) return A_ERR_IO;
    if (out) memset(out, 0, sizeof *out);

    u8 sha[32];
    a_sha256(token, 32, sha);
    u32 kind, slot;
    hash_grid(sha, A_AUTH_K_RT, &kind, &slot);

    /* one-shot: the in-handle overlay closes the same-process replay
     * window BEFORE the raft delete commits — consumption leaves a
     * tombstone, so an immediate replay hits the overlay and dies even
     * while the durable row is still visible on the local replica      */
    for (u32 i = 0; i < a->n_rtm; i++){
        if (a->rtm[i].kind != kind || a->rtm[i].slot != slot) continue;
        /* ct-audit site 2: constant-time on the live credential */
        if (!a->rtm[i].live || !a_ct_equal(a->rtm[i].token, token, 32))
            return A_ERR_NOTFOUND;               /* tombstone or mismatch  */
        u64 tid = a->rtm[i].tid, uid = a->rtm[i].uid;
        u32 role = a->rtm[i].role;
        /* v2.1.2 (bug-hunt engine-30): the delete is a raft write — on
         * a NON-LEADER it is refused synchronously with A_ERR_BUSY and
         * nothing durable happened; the old code tombstoned anyway and
         * returned A_OK with claims, so the one-shot token stayed live
         * cluster-wide (and re-minted on any other node or after a
         * restart). The durable path below treats BUSY as "not
         * consumed"; the overlay now does too: un-tombstone, return.
         * NOTFOUND is the LEGITIMATE same-leader window — the issue's
         * row_put is still in flight, cat_del_blob has nothing to
         * delete yet, and the tombstone is exactly what holds the
         * same-process one-shot in that window (the row follows in the
         * log; the durable path owns it after a restart). */
        int drc = row_del(a, kind, slot);
        if (drc == A_ERR_BUSY){
            a->rtm[i].live = 1;
            memcpy(a->rtm[i].token, token, 32);
            return drc;
        }
        a->rtm[i].live = 0;                      /* tombstone               */
        memset(a->rtm[i].token, 0, 32);
        if (out){ out->tenant_id = tid; out->user_id = uid; out->role = role; }
        return A_OK;
    }

    /* not in this process: durable row (post-restart path). A valid use
     * consumes it and plants a tombstone so the same window is closed
     * here too; a full overlay with no free tombstone skips the plant
     * (best-effort, documented). NOTE: consumption is a raft write —
     * on a NON-LEADER node the delete is refused with A_ERR_BUSY
     * (forward the request to the leader); the row stays live.        */
    u8 rb[80]; u32 rl = 0;
    int rc = row_get(a, kind, slot, rb, sizeof rb, &rl);
    if (rc != A_OK) return A_ERR_NOTFOUND;
    u64 tid, uid; u32 role; u8 tok[32];
    if (dec_rt(rb, rl, &tid, &uid, &role, tok) != A_OK) return A_ERR_CORRUPT;
    /* ct-audit site 3: constant-time on the durable credential */
    if (!a_ct_equal(tok, token, 32)) return A_ERR_NOTFOUND;
    rc = row_del(a, kind, slot);
    if (rc != A_OK) return rc;
    u32 dst = a->n_rtm;
    if (dst >= A_AUTH_MAX_RT_LIVE)
        for (u32 i = 0; i < a->n_rtm; i++)
            if (!a->rtm[i].live){ dst = i; break; }
    if (dst < A_AUTH_MAX_RT_LIVE){
        a->rtm[dst].tid = tid;
        a->rtm[dst].uid = uid;
        a->rtm[dst].role = role;
        a->rtm[dst].kind = kind;
        a->rtm[dst].slot = slot;
        memset(a->rtm[dst].token, 0, 32);
        a->rtm[dst].live = 0;
        if (dst == a->n_rtm) a->n_rtm++;
    }
    if (out){ out->tenant_id = tid; out->user_id = uid; out->role = role; }
    return A_OK;
}

/* ============================ API keys ================================== */

int a_auth_apikey_create(AAuth* a, u64 tenant_id, u64 user_id, u32 scopes,
                         char* key_out, u32 cap){
    if (!a) return A_ERR_IO;
    if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (user_id == 0 || user_id >= A_AUTH_MAX_USERS) return A_ERR_NOTFOUND;
    if (!key_out || cap < 44) return A_ERR_TOOBIG;   /* 43 chars + NUL   */
    if (!a->env) return A_ERR_BUSY;

    u8 ub[160]; u32 ul = 0;
    int rc = row_get(a, user_kind(user_id), user_slot(user_id),
                     ub, sizeof ub, &ul);
    if (rc != A_OK) return rc;
    u64 utid, uuid; u32 role, iters; u8 salt[16], hash[32];
    char nm[A_AUTH_NAME_MAX + 1];
    rc = dec_user(ub, ul, &utid, &uuid, &role, &iters, salt, hash, nm);
    if (rc != A_OK) return rc;
    if (utid != tenant_id || uuid != user_id) return A_ERR_CORRUPT;

    u32 kind = 0, slot = 0;
    int placed = 0;
    char key[44];
    for (u32 attempt = 0; attempt < 8 && !placed; attempt++){
        u8 raw[32];
        rng_bytes(a, raw);
        u32 kl = b64u_enc(raw, 32, key);
        key[kl] = 0;                                 /* 43 chars         */
        u8 sha[32];
        a_sha256(key, kl, sha);
        hash_grid(sha, A_AUTH_K_KEY, &kind, &slot);
        u8 rb[80]; u32 rl = 0;
        rc = row_get(a, kind, slot, rb, sizeof rb, &rl);
        if (rc == A_ERR_NOTFOUND){ placed = 1; break; }
        if (rc != A_OK) return rc;
        u64 t, u; u32 r, sc; u8 sha2[32];
        if (dec_key(rb, rl, &t, &u, &r, &sc, sha2) != A_OK) return A_ERR_CORRUPT;
        /* ct-audit site 4: key-derived material, constant-time */
        if (a_ct_equal(sha2, sha, 32)) placed = 1; /* same key re-draw */
        /* different live key in the cell: 3200-cell grid collision;
          * redraw (bounded attempts, then BUSY)                    */
    }
    if (!placed) return A_ERR_BUSY;

    u8 sha[32];
    a_sha256(key, 43, sha);
    u8 row[80];
    u32 len = enc_key(row, tenant_id, user_id, role, scopes, sha);
    rc = row_put(a, kind, slot, row, len);
    if (rc != A_OK) return rc;
    snprintf(key_out, cap, "%s", key);
    return A_OK;
}

int a_auth_apikey_verify(AAuth* a, const char* key, AClaims* out){
    if (!a || !key) return A_ERR_IO;
    if (out) memset(out, 0, sizeof *out);
    u32 klen = au_strnlen(key, 64);
    if (klen != 43) return A_ERR_NOTFOUND;    /* exact key shape          */
    u8 sha[32];
    a_sha256(key, klen, sha);
    u32 kind, slot;
    hash_grid(sha, A_AUTH_K_KEY, &kind, &slot);
    u8 rb[80]; u32 rl = 0;
    int rc = row_get(a, kind, slot, rb, sizeof rb, &rl);
    if (rc != A_OK) return rc;
    u64 tid, uid; u32 role, scopes; u8 sha2[32];
    if (dec_key(rb, rl, &tid, &uid, &role, &scopes, sha2) != A_OK)
        return A_ERR_CORRUPT;
    if (!a_ct_equal(sha, sha2, 32)) return A_ERR_NOTFOUND;
    if (out){
        out->tenant_id = tid;
        out->user_id = uid;
        out->role = role;
        out->flags = scopes;                    /* the scope mask         */
    }
    return A_OK;
}

/* ============================= quotas =================================== */

typedef struct AAuthQ { u64 micro, last_us, storage, branches; } AAuthQ;

static int q_load(AAuth* a, u64 tid, AAuthQ* q){
    if (tid == 0 || tid > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
    if (!a->qc[tid - 1].used){
        u8 b[64]; u32 l = 0;
        int rc = row_get(a, A_AUTH_K_QUOTA, 64u * (u32)(tid & 63u),
                         b, sizeof b, &l);
        if (rc == A_OK){
            u64 t, micro, last_us, storage, branches;
            if (dec_quota(b, l, &t, &micro, &last_us, &storage, &branches) != A_OK)
                return A_ERR_CORRUPT;
            if (t != tid) return A_ERR_CORRUPT;
            a->qc[tid - 1].micro = micro;
            a->qc[tid - 1].last_us = last_us;
            a->qc[tid - 1].storage = storage;
            a->qc[tid - 1].branches = branches;
        } else if (rc == A_ERR_NOTFOUND){
            /* fresh tenant: full bucket, anchored at the env clock */
            if (!a->env) return A_ERR_BUSY;
            a->qc[tid - 1].micro = (u64)A_AUTH_QPS_BURST * 1000000ull;
            a->qc[tid - 1].last_us = a->env->now_us;
            a->qc[tid - 1].storage = 0;
            a->qc[tid - 1].branches = 0;
        } else {
            return rc;
        }
        a->qc[tid - 1].used = 1;
    }
    q->micro    = a->qc[tid - 1].micro;
    q->last_us  = a->qc[tid - 1].last_us;
    q->storage  = a->qc[tid - 1].storage;
    q->branches = a->qc[tid - 1].branches;
    return A_OK;
}

/* pure refill: RATE tokens/sec == RATE micro-tokens per us; clamped at
 * the burst ceiling; a regressed clock (sim skew) refills nothing. */
static void q_refill(AAuth* a, u64 tid, AAuthQ* q){
    if (!a->env) return;
    u64 now = a->env->now_us;
    if (now > q->last_us){
        u64 cap  = (u64)A_AUTH_QPS_BURST * 1000000ull;
        /* v2.1.2 (bug-hunt engine-31): elapsed * RATE was a raw u64
         * multiply — a tenant idle past 2^64/RATE microseconds (months
         * in real deployments; one sim-clock jump) wrapped the gain to
         * an arbitrary value: spurious throttles or inconsistent full
         * buckets, breaking the "restart recomputes the refill
         * identically" law. Clamp the elapsed time at the point where
         * the gain already saturates the bucket. */
        u64 elapsed = now - q->last_us;
        u64 gain = (elapsed > cap / (u64)A_AUTH_QPS_RATE)
                     ? cap
                     : elapsed * (u64)A_AUTH_QPS_RATE;
        q->micro = (q->micro + gain > cap || q->micro + gain < q->micro)
                     ? cap : q->micro + gain;
        q->last_us = now;
    }
    a->qc[tid - 1].micro = q->micro;
    a->qc[tid - 1].last_us = q->last_us;
}

static int q_persist(AAuth* a, u64 tid, const AAuthQ* q){
    u8 row[64];
    u32 len = enc_quota(row, tid, q->micro, q->last_us, q->storage,
                        q->branches);
    return row_put(a, A_AUTH_K_QUOTA, 64u * (u32)(tid & 63u), row, len);
}

int a_auth_quota_check(AAuth* a, u64 tenant_id, u64 storage_delta,
                       u64* qps_remaining_out){
    if (!a) return A_ERR_IO;
    AAuthQ q;
    int rc = q_load(a, tenant_id, &q);
    if (rc != A_OK) return rc;
    q_refill(a, tenant_id, &q);
    if (q.storage > A_AUTH_STORAGE_MAX ||
        storage_delta > A_AUTH_STORAGE_MAX - q.storage)
        return A_ERR_TOOBIG;
    u64 tokens = q.micro / 1000000ull;
    if (tokens == 0) return A_ERR_BUSY;
    if (qps_remaining_out) *qps_remaining_out = tokens;
    return A_OK;
}

int a_auth_quota_charge_qps(AAuth* a, u64 tenant_id, u32 n){
    if (!a) return A_ERR_IO;
    AAuthQ q;
    int rc = q_load(a, tenant_id, &q);
    if (rc != A_OK) return rc;
    q_refill(a, tenant_id, &q);
    if ((u64)n * 1000000ull > q.micro) return A_ERR_BUSY;   /* no overdraft */
    q.micro -= (u64)n * 1000000ull;
    a->qc[tenant_id - 1].micro = q.micro;
    a->qc[tenant_id - 1].last_us = q.last_us;
    return q_persist(a, tenant_id, &q);
}

int a_auth_quota_charge_storage(AAuth* a, u64 tenant_id, u64 bytes){
    if (!a) return A_ERR_IO;
    if (bytes > A_AUTH_STORAGE_MAX) return A_ERR_TOOBIG;
    AAuthQ q;
    int rc = q_load(a, tenant_id, &q);
    if (rc != A_OK) return rc;
    q_refill(a, tenant_id, &q);
    if (q.storage > A_AUTH_STORAGE_MAX || bytes > A_AUTH_STORAGE_MAX - q.storage)
        return A_ERR_TOOBIG;
    q.storage += bytes;
    a->qc[tenant_id - 1].storage = q.storage;
    a->qc[tenant_id - 1].last_us = q.last_us;
    return q_persist(a, tenant_id, &q);
}

/* internal: branch-count hook (wave-4 branch.c integration point; the
 * frozen header has no branch API — the quota row carries the counter). */
int a_auth_branch_charge(AAuth* a, u64 tenant_id, i64 delta){
    if (!a) return A_ERR_IO;
    AAuthQ q;
    int rc = q_load(a, tenant_id, &q);
    if (rc != A_OK) return rc;
    q_refill(a, tenant_id, &q);
    if (delta > 0) q.branches += (u64)delta;
    else {
        u64 d = (u64)(-delta);
        q.branches = q.branches > d ? q.branches - d : 0;
    }
    a->qc[tenant_id - 1].branches = q.branches;
    a->qc[tenant_id - 1].last_us = q.last_us;
    return q_persist(a, tenant_id, &q);
}

/* ================= w-sec item 67: the SCRAM verifier table ==============
 * The pgwire credential surface. Two invariants make this the
 * MongoBleed closure rather than a new feature:
 *   1. A user credential row IS an RFC 5802 SaltedPassword: the row
 *      stores PBKDF2-HMAC-SHA-256(password, salt[16], iters)[32] —
 *      the exact SCRAM SaltedPassword for (salt, iters). The auth
 *      store and the pgwire SCRAM chain are one derivation, so the
 *      store can back wire logins with zero new secret material.
 *   2. The credential FILE is verifiers-only by shape: each line is
 *      "user:<43-char base64url 32-byte salted chain>". A plaintext
 *      password is not representable — nothing else parses (item 75:
 *      the never-plaintext law is the format, not a convention). */

int a_auth_user_count(AAuth* a, u64* live_out){
    if (!a || !live_out) return A_ERR_IO;
    *live_out = 0;
    u64 uc;
    int rc = counter_get(a, A_AUTH_CNTR_USER, &uc);
    if (rc != A_OK) return rc;
    u64 lim = uc < A_AUTH_MAX_USERS ? uc : A_AUTH_MAX_USERS;
    for (u64 u = 1; u <= lim; u++){
        u8 b[160]; u32 l = 0;
        rc = row_get(a, user_kind(u), user_slot(u), b, sizeof b, &l);
        if (rc != A_OK) continue;              /* deleted/torn: not live */
        u64 rt, ru; u32 role, iters; u8 salt[16], hash[32];
        char nm[A_AUTH_NAME_MAX + 1];
        if (dec_user(b, l, &rt, &ru, &role, &iters, salt, hash, nm) == A_OK)
            (*live_out)++;
    }
    return A_OK;
}

int a_auth_credtable_from_store(AAuth* a, ACredTable* t, u32* n_out){
    if (!t) return A_ERR_IO;
    memset(t, 0, sizeof *t);
    if (n_out) *n_out = 0;
    return a_auth_credtable_add_store(a, t, n_out);
}

int a_auth_credtable_add_store(AAuth* a, ACredTable* t, u32* n_out){
    if (!a || !t || !n_out) return A_ERR_IO;
    *n_out = 0;
    u64 uc;
    int rc = counter_get(a, A_AUTH_CNTR_USER, &uc);
    if (rc != A_OK) return rc;
    u64 lim = uc < A_AUTH_MAX_USERS ? uc : A_AUTH_MAX_USERS;
    for (u64 u = 1; u <= lim; u++){
        u8 b[160]; u32 l = 0;
        rc = row_get(a, user_kind(u), user_slot(u), b, sizeof b, &l);
        if (rc != A_OK) continue;
        u64 rt, ru; u32 role, iters; u8 salt[16], hash[32];
        char nm[A_AUTH_NAME_MAX + 1];
        if (dec_user(b, l, &rt, &ru, &role, &iters, salt, hash, nm) != A_OK)
            continue;
        u32 nl = au_strnlen(nm, A_AUTH_CRED_USER_MAX);
        if (nl == 0 || nm[nl] != 0)
            continue;   /* >47-byte names cannot ride the 48-byte wire field */
        if (t->n >= A_AUTH_CRED_FILE_MAX) return A_ERR_TOOBIG;
        /* explicit config wins: a same-named file row is not overridden */
        if (a_auth_credtable_find(t, nm)) continue;
        ACredRow* r = &t->rows[t->n++];
        memcpy(r->user, nm, nl);
        r->user[nl] = 0;
        memcpy(r->salted, hash, 32);
        memcpy(r->salt, salt, 16);
        r->scram_iters = iters;   /* the broker fix: the bridge advertises
                                   * the row's own derivation count */
        (*n_out)++;
    }
    return A_OK;
}

/* the credential file's refusal raise: E0028 with the reason as the
 * detail (the path rides the record's offender field only) */
static void credfile_refuse(const char* path, const char* reason){
    AErr* e = a_err_set(A_EID_CRED_FILE_REFUSED, path);
    if (e) a_err_set_detail("%s", reason);
}

int a_auth_credfile_load(const char* path, ACredTable* t){
    if (!path || !path[0] || !t) return A_ERR_IO;

    /* the perms law runs BEFORE any content is read: any group/world
     * access bit refuses (PostgreSQL's pg_hba "file too open" rule —
     * stricter than the item's "group/world-readable" wording because
     * a group-writable verifier file is an integrity hole too). */
    struct stat st;
    if (stat(path, &st) != 0){
        credfile_refuse(path, "the file does not exist or cannot be reached");
        return A_ERR_IO;
    }
    if (st.st_mode & (S_IRWXG | S_IRWXO)){
        AErr* e = a_err_set(A_EID_CRED_FILE_REFUSED, path);
        if (e) a_err_set_detail("the file carries group or world access "
                                "bits (mode %04o); owner-only (0600) is "
                                "the law", (unsigned)(st.st_mode & 0777));
        return A_ERR_TOOBIG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0){
        credfile_refuse(path, "the file cannot be opened for reading");
        return A_ERR_IO;
    }

    /* one "user:verifier" line per row; '#' comments and blank lines
     * allowed; no trailing whitespace tolerance (a verifier file is
     * machine-written, and lenient parsing is where format drift
     * breeds). Cap: 8 KB — A_AUTH_CRED_FILE_MAX rows cannot need more. */
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0){
        credfile_refuse(path, "the file read failed");
        return A_ERR_IO;
    }
    buf[n < 0 ? 0 : n] = 0;
    if ((size_t)n == sizeof buf - 1){
        credfile_refuse(path, "the file exceeds the 8192-byte load cap");
        return A_ERR_CORRUPT;
    }

    u32 line_no = 0;
    char* p = buf;
    while (p && *p){
        line_no++;
        char* nl = strchr(p, '\n');
        const char* line = p;
        size_t ll = nl ? (size_t)(nl - p) : strlen(p);
        p = nl ? nl + 1 : NULL;
        if (ll && line[ll - 1] == '\r') ll--;
        if (!ll || line[0] == '#') continue;      /* blank / comment */
        char reason[128];
        /* split on the single ':' */
        const char* colon = (const char*)memchr(line, ':', ll);
        if (!colon){
            snprintf(reason, sizeof reason,
                     "line %u has no user:verifier separator", line_no);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        size_t ul = (size_t)(colon - line);
        size_t vl = ll - ul - 1;
        if (ul == 0 || ul > A_AUTH_CRED_USER_MAX){
            snprintf(reason, sizeof reason,
                     "line %u: the username is empty or longer than %u bytes",
                     line_no, (unsigned)A_AUTH_CRED_USER_MAX);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        /* the verifier shape IS the never-plaintext law: exactly 43
         * base64url characters decoding to 32 bytes. Nothing a human
         * would call a password parses here. */
        if (vl != 43){
            snprintf(reason, sizeof reason,
                     "line %u: the verifier must be a 43-character "
                     "base64url salted chain", line_no);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        char user[A_AUTH_CRED_USER_MAX + 1];
        memcpy(user, line, ul);
        user[ul] = 0;
        if (a_auth_credtable_find(t, user)){
            snprintf(reason, sizeof reason,
                     "line %u: the user \"%s\" appears twice",
                     line_no, user);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        if (t->n >= A_AUTH_CRED_FILE_MAX){
            snprintf(reason, sizeof reason,
                     "the file exceeds the %u-row table cap",
                     (unsigned)A_AUTH_CRED_FILE_MAX);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        u8 salted[32];
        u32 dec = 0;
        if (b64u_dec(colon + 1, 43, salted, sizeof salted, &dec) != A_OK ||
            dec != 32){
            snprintf(reason, sizeof reason,
                     "line %u: the verifier is not a valid 32-byte "
                     "base64url chain", line_no);
            credfile_refuse(path, reason);
            return A_ERR_CORRUPT;
        }
        ACredRow* r = &t->rows[t->n++];
        snprintf(r->user, sizeof r->user, "%s", user);
        memcpy(r->salted, salted, 32);
        /* the file's salt rule matches a_pgwire_session_authenticate's
         * documented stored-credential format (pgwire.c): the salt is
         * derived from the username so the frozen 32-byte header contract
         * stays whole. */
        {
            char seed[128];
            int sn = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s",
                              user);
            if (sn < 0) sn = 0;
            u8 h[32];
            a_sha256(seed, (size_t)sn, h);
            memcpy(r->salt, h, 16);
        }
    }
    return A_OK;
}

const ACredRow* a_auth_credtable_find(const ACredTable* t, const char* user){
    if (!t || !user) return NULL;
    for (u32 i = 0; i < t->n; i++)
        if (strcmp(t->rows[i].user, user) == 0) return &t->rows[i];
    return NULL;
}

/* ================= w-sec item 68: the agent statement wall ==============
 * Deterministic AST classification — the 2026 consensus wall. The
 * class map is closed over ASqlKind; anything unrecognized is DDL
 * (the most restrictive class) so a future statement kind can never
 * slip past the wall by being new. Table collection walks every
 * relation a statement can name: the DML/DDL target, the SELECT base,
 * every JOIN side, every CTE BODY (the cte's own statement — CTE
 * names are not relations), and the set-operation right-hand side. */

static int stmt_class_kind(ASqlKind k, u32* cls_out){
    switch (k){
        case SQL_SELECT:
            *cls_out = A_STCLASS_READ;  return A_OK;
        case SQL_INSERT:
        case SQL_UPDATE:
        case SQL_DELETE:
        case SQL_TRUNCATE:
            *cls_out = A_STCLASS_WRITE; return A_OK;
        case SQL_CREATE_TABLE:
        case SQL_DROP_TABLE:
        case SQL_ALTER_TABLE:
        case SQL_CREATE_VIEW:
        case SQL_CREATE_LIVE_VIEW:
        case SQL_CREATE_INDEX:
        case SQL_CREATE_TRIGGER:
        case SQL_DROP_TRIGGER:
        case SQL_BRANCH:
        case SQL_TRANSFER:
            *cls_out = A_STCLASS_DDL;   return A_OK;
        default:
            *cls_out = A_STCLASS_DDL;   return A_OK;  /* fail closed */
    }
}

int a_guard_class_of(const struct ASqlStmt* st, u32* cls_out){
    if (!st || !cls_out) return A_ERR_IO;
    return stmt_class_kind(st->kind, cls_out);
}

/* does the profile forbid this name? (case-insensitive: the lexer
 * folds unquoted identifiers, the operator's list may not) */
static int forbid_hit(const AKeyGuardSpec* g, const char* name){
    if (!g || !name || !name[0]) return 0;
    for (u32 i = 0; i < g->n_forbid && i < A_AUTH_GUARD_TABLES; i++)
        if (g->forbid[i][0] && strcasecmp(g->forbid[i], name) == 0)
            return 1;
    return 0;
}

/* walk every table one statement (or CTE body) names */
static int tables_walk(const AKeyGuardSpec* g, const ASqlStmt* st,
                       const char** hit){
    if (!st) return A_OK;
    if (st->table[0] && forbid_hit(g, st->table)){ *hit = st->table; return 2; }
    if (st->from_table && st->from_table->col &&
        forbid_hit(g, st->from_table->col)){
        *hit = st->from_table->col;
        return 2;
    }
    for (u32 j = 0; j < st->n_joins && j < 8; j++){
        if (st->joins[j].table && forbid_hit(g, st->joins[j].table)){
            *hit = st->joins[j].table;
            return 2;
        }
    }
    for (u32 i = 0; i < st->n_ctes && i < 8; i++){
        int rc = tables_walk(g, st->ctes[i].sub, hit);
        if (rc) return rc;
    }
    if (st->set_rhs){
        int rc = tables_walk(g, st->set_rhs, hit);
        if (rc) return rc;
    }
    return A_OK;
}

int a_guard_check(const AKeyGuardSpec* g, const struct ASqlStmt* st,
                  u32* cls_out, const char** table_out){
    if (!g || !st) return A_ERR_IO;
    u32 cls = 0;
    int rc = stmt_class_kind(st->kind, &cls);
    if (rc != A_OK) return rc;
    if (cls_out) *cls_out = cls;
    if (!(g->classes & cls)) return 1;
    const char* hit = NULL;
    rc = tables_walk(g, st, &hit);
    if (rc == 2 && table_out) *table_out = hit;
    return rc == 2 ? 2 : A_OK;
}

/* the wire's special statements (served ahead of the grammar):
 *   COPY <t> FROM STDIN / COPY ... TO STDOUT -> write (table: <t> on
 *     FROM-STDIN shapes; COPY (SELECT...) TO STDOUT names no table)
 *   LISTEN / UNLISTEN -> read (session registration, no data motion)
 *   NOTIFY -> write (fan-out side effect) */
static int guard_ident_after(const char* q, u32 qlen, const char* kw,
                             const char** name_out, char* buf, u32 cap){
    /* skip the keyword, then the first identifier run */
    u32 klen = (u32)strlen(kw);
    if (qlen <= klen || strncasecmp(q, kw, klen) != 0) return 0;
    u32 i = klen;
    while (i < qlen && (q[i] == ' ' || q[i] == '\t' || q[i] == '\n')) i++;
    /* "COPY ( SELECT ... ) TO STDOUT" carries no table */
    if (i >= qlen || q[i] == '(') return 0;
    u32 n = 0;
    while (i < qlen && n + 1 < cap &&
           ((q[i] >= 'a' && q[i] <= 'z') || (q[i] >= 'A' && q[i] <= 'Z') ||
            (q[i] >= '0' && q[i] <= '9') || q[i] == '_')){
        buf[n++] = q[i];
        i++;
    }
    buf[n] = 0;
    if (n && name_out) *name_out = buf;
    return n != 0;
}

int a_guard_special_check(const AKeyGuardSpec* g, const char* q, u32 qlen,
                          u32* cls_out, const char** table_out){
    if (!g || !q || !cls_out) return A_ERR_IO;
    static char name[A_AUTH_TABLE_NAME + 1];   /* single-threaded serving */
    u32 cls = A_STCLASS_DDL;
    const char* tn = NULL;
    if (qlen > 5 && strncasecmp(q, "COPY", 4) == 0 &&
        (q[4] == ' ' || q[4] == '\t' || q[4] == '\n')){
        cls = A_STCLASS_WRITE;
        (void)guard_ident_after(q, qlen, "COPY", &tn, name, sizeof name);
    } else if (qlen > 7 && strncasecmp(q, "NOTIFY", 6) == 0 &&
               (q[6] == ' ' || q[6] == '\t' || q[6] == '\n')){
        cls = A_STCLASS_WRITE;
    } else if ((qlen > 6 && strncasecmp(q, "LISTEN", 6) == 0 &&
                (q[6] == ' ' || q[6] == '\t' || q[6] == '\n' || q[6] == 0)) ||
               (qlen > 8 && strncasecmp(q, "UNLISTEN", 8) == 0 &&
                (q[8] == ' ' || q[8] == '\t' || q[8] == '\n' || q[8] == 0))){
        cls = A_STCLASS_READ;
    }
    *cls_out = cls;
    if (table_out) *table_out = tn;   /* NULL when the shape names no table */
    if (!(g->classes & cls)) return 1;
    if (tn && forbid_hit(g, tn)){
        return 2;
    }
    return A_OK;
}

int a_guard_admit(const AKeyGuardSpec* g, AKeyGuardRun* r, u64 now_us){
    if (!g || !r) return A_ERR_IO;
    if (g->rate_per_sec == 0) return A_OK;
    if (now_us < r->window_us || now_us - r->window_us >= 1000000ull)
        r->window_us = now_us, r->stmts_in_window = 0;
    if (r->stmts_in_window >= g->rate_per_sec) return A_ERR_TOOBIG;
    r->stmts_in_window++;
    return A_OK;
}

void a_guard_charge(AKeyGuardRun* r, u64 rows, u64 bytes){
    if (!r) return;
    r->rows_used += rows;
    r->bytes_used += bytes;
}

int a_guard_over_budget(const AKeyGuardSpec* g, const AKeyGuardRun* r){
    if (!g || !r) return 0;
    if (g->row_budget && r->rows_used > g->row_budget) return 1;
    if (g->byte_budget && r->bytes_used > g->byte_budget) return 2;
    return 0;
}

void a_guard_stmt_reset(AKeyGuardRun* r){
    if (!r) return;
    r->rows_used = 0;
    r->bytes_used = 0;
}

/* ---- the durable per-key profile (band row, key-hash addressed) -----
 * Layout v1 (little-endian):
 *   off  0  u32 magic 'AGRD'      off 24  u64 row_budget
 *   off  4  u32 version 1         off 32  u64 byte_budget
 *   off  8  u64 tenant_id         off 40  u32 rate_per_sec
 *   off 16  u64 user_id           off 44  u32 classes
 *   off 48  u32 n_forbid          off 52  u8  names[n][1+31]
 */
#define A_AUTH_M_GRD A_MAGIC('A','G','R','D')

static u32 enc_guard(u8* b, u64 tid, u64 uid, const AKeyGuardSpec* g){
    a_put_le32(b, A_AUTH_M_GRD);
    a_put_le32(b + 4, 1);
    a_put_le64(b + 8, tid);
    a_put_le64(b + 16, uid);
    a_put_le64(b + 24, g->row_budget);
    a_put_le64(b + 32, g->byte_budget);
    a_put_le32(b + 40, g->rate_per_sec);
    a_put_le32(b + 44, g->classes);
    a_put_le32(b + 48, g->n_forbid);
    u32 off = 52;
    for (u32 i = 0; i < g->n_forbid && i < A_AUTH_GUARD_TABLES; i++){
        u32 n = au_strnlen(g->forbid[i], A_AUTH_TABLE_NAME);
        b[off++] = (u8)n;
        memcpy(b + off, g->forbid[i], n);
        off += n;
    }
    return off;
}

static int dec_guard(const u8* b, u32 len, AKeyGuardSpec* g){
    if (len < 52 || a_get_le32(b) != A_AUTH_M_GRD || a_get_le32(b + 4) != 1)
        return A_ERR_CORRUPT;
    memset(g, 0, sizeof *g);
    g->row_budget    = a_get_le64(b + 24);
    g->byte_budget   = a_get_le64(b + 32);
    g->rate_per_sec  = a_get_le32(b + 40);
    g->classes       = a_get_le32(b + 44);
    g->n_forbid      = a_get_le32(b + 48);
    if (g->n_forbid > A_AUTH_GUARD_TABLES) return A_ERR_CORRUPT;
    u32 off = 52;
    for (u32 i = 0; i < g->n_forbid; i++){
        if (off >= len) return A_ERR_CORRUPT;
        u32 n = b[off++];
        if (n > A_AUTH_TABLE_NAME || off + n > len) return A_ERR_CORRUPT;
        memcpy(g->forbid[i], b + off, n);
        g->forbid[i][n] = 0;
        off += n;
    }
    if (off != len) return A_ERR_CORRUPT;
    return A_OK;
}

int a_auth_keyguard_set(AAuth* a, const char* key, const AKeyGuardSpec* g){
    if (!a || !key || !g) return A_ERR_IO;
    if (g->n_forbid > A_AUTH_GUARD_TABLES) return A_ERR_TOOBIG;
    u32 klen = au_strnlen(key, 64);
    if (klen != 43) return A_ERR_NOTFOUND;    /* the api-key shape */
    u8 sha[32];
    a_sha256(key, klen, sha);
    /* provenance: the profile row carries the key's own (tenant, user);
     * a guard for a non-existent key is refused loudly — orphan
     * profiles are exactly the drift an operator must not keep */
    u32 kkind, kslot;
    hash_grid(sha, A_AUTH_K_KEY, &kkind, &kslot);
    u8 krb[80]; u32 krl = 0;
    int rc = row_get(a, kkind, kslot, krb, sizeof krb, &krl);
    if (rc != A_OK) return rc;
    u64 tid, uid; u32 role, scopes; u8 ksha[32];
    if (dec_key(krb, krl, &tid, &uid, &role, &scopes, ksha) != A_OK)
        return A_ERR_CORRUPT;
    if (!a_ct_equal(ksha, sha, 32)) return A_ERR_NOTFOUND;
    u32 kind, slot;
    hash_grid(sha, A_AUTH_K_GUARD, &kind, &slot);
    u8 row[512];
    u32 len = enc_guard(row, tid, uid, g);
    return row_put(a, kind, slot, row, len);
}

int a_auth_keyguard_get(AAuth* a, const char* key, AKeyGuardSpec* g){
    if (!a || !key || !g) return A_ERR_IO;
    u32 klen = au_strnlen(key, 64);
    if (klen != 43) return A_ERR_NOTFOUND;
    u8 sha[32];
    a_sha256(key, klen, sha);
    u32 kind, slot;
    hash_grid(sha, A_AUTH_K_GUARD, &kind, &slot);
    u8 rb[512]; u32 rl = 0;
    int rc = row_get(a, kind, slot, rb, sizeof rb, &rl);
    if (rc != A_OK) return rc;
    return dec_guard(rb, rl, g);
}

/* internal: quota introspection (tests + orchestrator dashboards) */
int a_auth_quota_peek(AAuth* a, u64 tenant_id, u64* qps_tokens,
                       u64* storage, u64* branches){
    if (!a) return A_ERR_IO;
    AAuthQ q;
    int rc = q_load(a, tenant_id, &q);
    if (rc != A_OK) return rc;
    q_refill(a, tenant_id, &q);
    if (qps_tokens) *qps_tokens = q.micro / 1000000ull;
    if (storage)    *storage = q.storage;
    if (branches)   *branches = q.branches;
    return A_OK;
}

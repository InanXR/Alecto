/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_AUTH_H
#define A_AUTH_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"
#include "crypto.h"
#include "hlc.h"

/* Built-in auth + multi-tenancy: tenants, users, PBKDF2 credentials,
 * Ed25519-signed JWT access tokens, rotating refresh tokens, scoped API
 * keys, per-tenant quotas (storage bytes, QPS token-bucket, branch
 * count) enforced at request admission. All state in catalog band rows;
 * tokens verified via crypto.c constant-time primitives. */

typedef struct AAuth AAuth;
struct ASqlStmt;    /* sql.h's AST — the guard classifies it, pointers only */

AAuth* a_auth_open(ANode* node, ACatalog* cat);
void   a_auth_close(AAuth*);

/* bootstrap: create tenant + first admin user (idempotent); returns the
 * tenant's Ed25519 signing seed — the ONLY place a seed is materialized;
 * store it outside (operator secret vault) or the built-in band row. */
int  a_auth_bootstrap(AAuth*, const char* tenant, const char* user,
                      const char* password, u8 seed_out[32]);

/* users + credentials: PBKDF2-HMAC-SHA-256 (per-user 16-byte salt,
 * >=100k iterations), credential row layout documented in auth.c.
 * AUserCtx is the per-request identity (claims for RLS).
 * (tenant, username) is UNIQUE: a_auth_user_create answers A_ERR_BUSY
 * for an existing name in the tenant (v2.1.2 engine-29 — first-match
 * login made duplicates a silent account-substitution primitive). */
typedef struct AClaims {
    u64 tenant_id;
    u64 user_id;
    u32 role;            /* 0=member 1=admin 2=service */
    u32 flags;
} AClaims;

int  a_auth_user_create(AAuth*, u64 tenant_id, const char* user,
                        const char* password, u32 role, u64* user_id_out);
int  a_auth_user_delete(AAuth*, u64 tenant_id, u64 user_id);

/* ---- JWT (Ed25519-signed; header.payload.signature, base64url) ----
 * header  : {"alg":"EdDSA","typ":"JWT"}  (fixed bytes)
 * payload : {"iss":"alecto","sub":<user_id>,"tid":<tenant_id>,
 *            "rol":<role>,"iat":<hlc_ms>,"exp":<hlc_ms>}
 * signature: Ed25519 over ASCII(header).ASCII(payload) with the tenant key.
 * Deterministic: no random claims; iat/exp from the env clock. */
int  a_auth_token_issue(AAuth*, u64 tenant_id, u64 user_id, u32 role,
                        u64 ttl_ms, char* token_out, u32 cap, u32* len_out);
int  a_auth_token_verify(AAuth*, const char* token, u32 len,
                         AClaims* claims_out, AHlc* clock);

/* refresh tokens: 32-byte randoms (a_rng seeded per env), rotating —
 * each use invalidates the previous; storage = catalog band row. */
int  a_auth_refresh_issue(AAuth*, u64 tenant_id, u64 user_id,
                          u8 token_out[32]);
int  a_auth_refresh_use(AAuth*, const u8 token[32], AClaims* out);

/* API keys: scoped (mask of A_AUTH_SCOPE_*), hash-stored (SHA-256 of the
 * key material; the raw key exists only at creation). */
#define A_AUTH_SCOPE_READ   0x1
#define A_AUTH_SCOPE_WRITE  0x2
#define A_AUTH_SCOPE_ADMIN  0x4
int  a_auth_apikey_create(AAuth*, u64 tenant_id, u64 user_id, u32 scopes,
                          char* key_out, u32 cap);
int  a_auth_apikey_verify(AAuth*, const char* key, AClaims* out);

/* ---- quotas (admission boundary) ---- */
int  a_auth_quota_check(AAuth*, u64 tenant_id, u64 storage_delta,
                        u64* qps_remaining_out);   /* token bucket */
int  a_auth_quota_charge_qps(AAuth*, u64 tenant_id, u32 n);
int  a_auth_quota_charge_storage(AAuth*, u64 tenant_id, u64 bytes);

/* constants: token bucket refill rate, burst, storage defaults — pinned
 * in the header so the sim and tests share them. */
#define A_AUTH_QPS_RATE       1000      /* tokens/sec refill */
#define A_AUTH_QPS_BURST      2000
#define A_AUTH_STORAGE_MAX    (64ull<<30)  /* 64 GB default per tenant */

/* ================== w-sec item 67: the SCRAM verifier table ==============
 * pgwire authenticates against rows of (user, SaltedPassword[32],
 * salt[16]). Two sources build the same table — the auth store (a user
 * credential row IS a SCRAM verifier: PBKDF2-HMAC-SHA-256 over the
 * per-user salt at the row's stored iteration count is exactly RFC
 * 5802 §3's SaltedPassword) and the credential file (the operator-held
 * config: one "user:<base64url 32-byte salted chain>" line per row,
 * 43 characters, RFC 4648 par.5, no padding). Plaintext passwords are
 * not representable in the file — nothing else parses as a verifier.
 *
 * DOCTRINE (the MongoBleed closure): a non-loopback serve with zero
 * verifier rows refuses to start (ALECTO-E0027; the fix names the two
 * options). Loopback keeps trust auth for development — byte-identical
 * to the pre-w-sec wire. The credential file additionally refuses to
 * load with any group/world access bit set (ALECTO-E0028; PostgreSQL's
 * own pg_hba "file too open" law). */
#define A_AUTH_CRED_USER_MAX  47u      /* stored username bytes (wire cap 48) */
#define A_AUTH_CRED_FILE_MAX  64u      /* rows per credential file */

typedef struct ACredRow {
    char user[A_AUTH_CRED_USER_MAX + 1];
    u8   salted[32];                   /* RFC 5802 SaltedPassword */
    u8   salt[16];                     /* stored-credential salt */
    u32  scram_iters;                  /* 0 = the documented 4096. The
                                        * 0.0.2 PBKDF2 floor (100000) made
                                        * store-bridged rows carry their own
                                        * derivation count; the exchange must
                                        * advertise what the stored verifier
                                        * was derived with or the client's
                                        * SaltedPassword math diverges. The
                                        * credential FILE format is frozen —
                                        * file rows stay 4096. */
} ACredRow;

typedef struct ACredTable {
    u32      n;
    ACredRow rows[A_AUTH_CRED_FILE_MAX];
} ACredTable;

/* the live-user count (rows present, not the id counter): the doctrine's
 * "zero users" test against the real store */
int  a_auth_user_count(AAuth*, u64* live_out);

/* verifier-table constructors. from_store RESETS t and appends every
 * live credential row; add_store appends only users t does not already
 * carry (a credential-file row wins over a same-named store row —
 * explicit config beats the catalog). A_OK; *n_out is the number
 * appended. */
int  a_auth_credtable_from_store(AAuth*, ACredTable* t, u32* n_out);
int  a_auth_credtable_add_store(AAuth*, ACredTable* t, u32* n_out);

/* load "user:verifier" lines from the credential file and APPEND them
 * to t (both sources may feed one table; duplicate users refuse).
 * Refusal law (the slot is raised, A_ERR_TOOBIG returned): any
 * group/world permission bit (E0028), an unopenable file (E0028,
 * A_ERR_IO returned), or a malformed/duplicate line (E0028,
 * A_ERR_CORRUPT returned). The path never appears beyond the record. */
int  a_auth_credfile_load(const char* path, ACredTable* t);

/* case-sensitive exact lookup (usernames are wire-public identity, not
 * secret material — the ct-audit documents the disposition) */
const ACredRow* a_auth_credtable_find(const ACredTable* t, const char* user);

/* ============ w-sec item 68: agent guardrails per api key ==============
 * THE 2026 CONSENSUS, implemented as the deterministic wall: prompts
 * fail, LLM judges fail under composition, regex walls fail on text
 * that merely CONTAINS keywords — the parse tree does not lie. Every
 * statement is classified on the AST (never on the text): read
 * (SELECT), write (INSERT/UPDATE/DELETE/TRUNCATE/COPY-in/NOTIFY), ddl
 * (CREATE/DROP/ALTER/BRANCH/TRANSFER + everything unknown — the wall
 * fails closed). A key's guardrail profile is a durable auth row keyed
 * by the key's hash grid cell; a key with no profile runs on its
 * scope mask (the existing A_AUTH_SCOPE_* wall: READ -> read-only,
 * WRITE -> read+write, ADMIN -> all).
 *
 * Budgets are per-STATEMENT (rows/bytes a single statement may ship)
 * and the rate cap is statements per rolling second — the axes that
 * stop an injected exfiltration. Budget/rate denials raise E0010 with
 * a wait-retry hint (the plan's gate wording). */
#define A_STCLASS_READ   0x1u
#define A_STCLASS_WRITE  0x2u
#define A_STCLASS_DDL    0x4u

#define A_AUTH_GUARD_TABLES 8u    /* forbidden tables per profile */
#define A_AUTH_TABLE_NAME   31u   /* name bytes (row-capacity law) */

typedef struct AKeyGuardSpec {
    u32  classes;            /* allowed A_STCLASS_* mask (0 = nothing) */
    u32  rate_per_sec;       /* statements per rolling second; 0 = off */
    u64  row_budget;         /* rows per statement; 0 = off */
    u64  byte_budget;        /* output bytes per statement; 0 = off */
    char forbid[A_AUTH_GUARD_TABLES][A_AUTH_TABLE_NAME + 1];
    u32  n_forbid;
} AKeyGuardSpec;

/* the per-session runtime counters (never durable — they are the
 * window's own accounting, restarted with every session) */
typedef struct AKeyGuardRun {
    u64  window_us;          /* rolling rate window anchor */
    u32  stmts_in_window;    /* statements charged this window */
    u64  rows_used, bytes_used;   /* THIS statement's charge */
} AKeyGuardRun;

/* the AST class of one parsed statement (a_guard_check's building
 * block, exposed for the battery): A_OK + *cls_out one of the three. */
int  a_guard_class_of(const struct ASqlStmt* st, u32* cls_out);

/* the full wall: classify, check the class against the profile, walk
 * every table the statement names (FROM/JOINs/CTE bodies/set-rhs and
 * the DML/DDL target) against the forbidden list. Returns A_OK, or
 * 1 (class denied: *cls_out is the class) / 2 (forbidden table:
 * *table_out names it, stable for the raise). Deterministic, no
 * allocation, no LLM anywhere. */
int  a_guard_check(const AKeyGuardSpec* g, const struct ASqlStmt* st,
                   u32* cls_out, const char** table_out);

/* the wire's special statements (served ahead of the grammar): the
 * full wall for one special string — returns A_OK, 1 (class denied:
 * *cls_out is the class) or 2 (forbidden table: *table_out names it).
 *   COPY <t> ...  -> write (table <t> when the shape names one;
 *                    COPY (SELECT...) TO STDOUT names no table)
 *   NOTIFY        -> write (fan-out side effect)
 *   LISTEN/UNLISTEN -> read (session registration, no data motion)
 * Anything else fails closed as ddl. */
int  a_guard_special_check(const AKeyGuardSpec* g, const char* q, u32 qlen,
                           u32* cls_out, const char** table_out);

/* rate admission: A_OK, or A_ERR_TOOBIG when the rolling window is
 * exhausted (charge happens on admit). Budget charge for the
 * statement's shipped rows/bytes; over_budget returns 1 (rows) or
 * 2 (bytes) when a cap crossed. */
int  a_guard_admit(const AKeyGuardSpec* g, AKeyGuardRun* r, u64 now_us);
void a_guard_charge(AKeyGuardRun* r, u64 rows, u64 bytes);
int  a_guard_over_budget(const AKeyGuardSpec* g, const AKeyGuardRun* r);
void a_guard_stmt_reset(AKeyGuardRun* r);

/* the durable per-key profile (auth band row, hash-addressed by the
 * key's own grid cell). set: A_OK; get: A_OK / A_ERR_NOTFOUND. The
 * NULL-auth or failed-lookup path is the caller's (scope defaults). */
int  a_auth_keyguard_set(AAuth*, const char* key, const AKeyGuardSpec* g);
int  a_auth_keyguard_get(AAuth*, const char* key, AKeyGuardSpec* g);

#endif

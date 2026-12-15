/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PGWIRE_H
#define A_PGWIRE_H
#include "alecto.h"
#include "env.h"
#include "cluster.h"
#include "catalog.h"
#include "sql.h"
#include "error.h"
#include "auth.h"

/* PostgreSQL wire protocol v3.0 server: message framing, SCRAM-SHA-256
 * auth (src/util/crypto.c), Simple + Extended query flows, and virtual
 * pg_catalog views so stock drivers connect unmodified.
 *
 * Architecture: the PARSER and the SERIALIZER are pure byte-stream state
 * machines (feed bytes, get messages) — the wave-4 fuzzer drives those
 * directly. The SESSION layer drives them over env TCP hooks and lowers
 * parsed SQL through the wave-2 planner/executor against the node. */

typedef struct APgwireMsg {
    u8  type;            /* message tag ('Q','T','D',...); 0 = none yet */
    u8* body;            /* malloc'd payload (caller frees on take) */
    u32 len;             /* body length */
    int  own;            /* session layer frees when set */
} APgwireMsg;

/* ---- pure framing parser (deterministic, fuzzer food) ---- */
typedef struct APgwireParser APgwireParser;
APgwireParser* a_pgwire_parser_new(void);
void       a_pgwire_parser_free(APgwireParser*);
/* feed bytes; returns: 1 = a complete message is ready in *out (body
 * owned by caller), 0 = need more bytes, negative = protocol error. */
int  a_pgwire_parse(APgwireParser*, const u8* buf, u32 n, APgwireMsg* out);
void a_pgwire_parser_reset(APgwireParser*);     /* protocol-level error recovery */

/* ---- serializer (pure) ---- */
/* Build a message into caller buf: returns total size or A_ERR_TOOBIG. */
u32  a_pgwire_msg(u8 tag, const u8* body, u32 body_len, u8* buf, u32 cap);
u32  a_pgwire_error(const char* severity, const char* code, const char* msg,
                u8* buf, u32 cap);      /* 'E' ErrorResponse (the frozen
                                         * 3-arg form: S, C, M only —
                                         * golden-byte pinned by the
                                         * serializer battery) */
/* alpha wave-3: the full-field ErrorResponse — every field the error
 * system carries. Field set: S,V,C,M,D,H,P + p,q,W; the F,L,R trio is
 * appended ONLY when the ALECTO_ERR_DEBUG env var is set (debug-only,
 * per the plan's wire law). `a` is the structured record (its D/H/P/
 * p/q/W slot fields ride the wire); `severity` and `code` are the
 * site's wire authority (the D3 table/sites stay the C-field law);
 * `msg` is the site-formatted primary (byte-compat M). NULL D/H/P
 * fields are omitted. Returns total size or (u32)A_ERR_TOOBIG. */
u32  a_pgwire_error_full(const AErr* a, const char* severity,
                         const char* code, const char* msg,
                         const char* file, int line,
                         u8* buf, u32 cap);
u32  a_pgwire_ready(u8 txn_state, u8* buf, u32 cap);   /* 'Z' ReadyForQuery */
u32  a_pgwire_row_desc(u32 ncols, const char* const* names, const u32* oids,
                   u8* buf, u32 cap);              /* 'T' RowDescription */
u32  a_pgwire_data_row_text(u32 ncols, const char* const* vals, u8* buf, u32 cap); /* 'D' */

/* ---- session ---- */
typedef struct APgwireSession APgwireSession;
typedef int (*APgwireQueryFn)(void* ctx, const char* sql, u32 len, APgwireSession*);

APgwireSession* a_pgwire_session_new(ANode* node, ACatalog* cat, AEnv* env,
                             int fd, APgwireQueryFn query, void* qctx);
void        a_pgwire_session_free(APgwireSession*);

/* pump one round: read available bytes, emit responses into the fd via
 * env->tcp_write. Returns A_OK to keep, A_ERR_CLOSED when the client
 * disconnected, negative on I/O error. Non-blocking, never spins. */
int  a_pgwire_session_pump(APgwireSession*);

/* auth state: the session runs SCRAM itself using crypto.c helpers */
int  a_pgwire_session_authenticate(APgwireSession*, const char* stored_user,
                                const u8 salted_password[32]);

/* server loop: binds, accepts, pumps a set of sessions (single-threaded
 * poll-style; returns when fd_count sessions drop to zero or on error) */
int  a_pgwire_serve(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                u32 max_sessions, u64 deadline_us);
/* v2.1.2 (bug-hunt pgwire-leak-01): the embedder's shutdown handle.
 * Async-safe from another thread: the in-flight a_pgwire_serve (there
 * is one server per process — single-server semantics) notices within
 * one epoll timeout (<=100ms) and unwinds its FULL cleanup — every
 * session, the session table, the epoll fd and the listener fd —
 * returning A_ERR_BUSY exactly like the deadline path. Before this
 * the HTTP server exported its cleanup and pgwire did not: an
 * embedding thread could never release the listener, and the fds +
 * heap leaked until process exit. */
void a_pgwire_serve_stop(void);

/* ---- w-sec item 67: the auth-required-by-default serve ---------------
 * The doctrine entry: a non-loopback bind with zero provisioned
 * credentials REFUSES to start (ALECTO-E0027 raised in the process
 * slot, its fix naming the two options; A_ERR_TOOBIG returned) — the
 * MongoBleed class (unauth defaults, exploited in the wild) closed by
 * construction. `bind` grammar: NULL/""/"loopback"/"localhost"/
 * "127.0.0.1"/"::1" take the env hook's loopback listener — the
 * a_pgwire_serve path, byte-identical, trust auth retained for
 * development; "0.0.0.0"/"::"/any IPv4 or IPv6 literal bind a real
 * socket on that address (loopback strings are the ONLY way to keep
 * trust auth). `creds` is the SCRAM verifier table the sessions
 * authenticate against (credential file and/or auth store; NULL is
 * legal on loopback = the dev flow, and illegal elsewhere by the
 * refusal above). `auth`, when non-NULL, contributes the store's live
 * user rows to the table (file rows win on name collisions). Every
 * session on a credentialed serve demands SCRAM — an unknown user is
 * refused with the existing "role does not exist" bytes. */
int  a_pgwire_serve_authed(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                           const char* bind, const ACredTable* creds,
                           AAuth* auth, u32 max_sessions, u64 deadline_us);

/* install the verifier table on one session (the serve loop does this
 * for credentialed serves; embedders driving sessions by hand can too) */
void a_pgwire_session_credentials(APgwireSession*, const ACredTable*);

/* w-sec item 68: bind an authenticated api key to the session — the
 * agent-as-principal bridge. The key verifies against the auth store
 * (scopes -> claims), the durable guardrail profile loads (absent ->
 * the scope-mask defaults), the claims ride every plan build (the
 * session becomes an RLS principal), and the deterministic statement
 * wall (AST classes + forbidden tables + budgets + rate cap) runs
 * ahead of the engine on every statement. A_ERR_NOTFOUND when the key
 * does not verify. */
int  a_pgwire_session_key(APgwireSession*, AAuth*, const char* key);

/* pg_catalog virtual view names served to drivers */
extern const char* const a_pgwire_catalog_views[];
extern const u32 a_pgwire_catalog_view_count;

/* 0.0.2 item 60 + item-58 Δ6: the live system-view family (sys.submits,
 * sys.error_stats — answered at the boundary from in-process state).
 * A submit surface notes its client id so its watermark row is
 * enumerable (the three in-tree ids pre-seed). */
void a_pgwire_client_note(u32 client_id);

/* 0.0.2 A32 (item 55): arm the mid-scan cancel listener — the serve
 * loop passes its listener fd at boot (the sink polls it every batch
 * so a long query is interruptible inside its own pump); a test or
 * embedder may pass any accepting socket. -1 disarms. The
 * BackendKeyData emission is the ALECTO_PG_CANCELKEY knob. */
void a_pgwire_cancel_arm(int lfd);

/* ALPHA D3: the canonical engine-error -> SQLSTATE table (complete —
 * one row per A_ERR_*; the operability battery walks every entry).
 * Statement-level literals (42601 syntax, 42P01 undefined_table,
 * 42703 undefined_column, 42P02 undefined_parameter, 08P01 protocol,
 * 0A000 unsupported shape, 54000 program limits) stay at their raising
 * sites; see pgwire.c for the class rationale. */
const char* a_pg_sqlstate(int rc);

/* SQL-engine bridge (the built-in lowering): compiles via a_sql_parse +
 * a_plan_build + a_exec_run; returns rows as text tuples. Exposed for
 * tests; the daemon wires it as the default APgwireQueryFn. */
int  a_pgwire_default_query_fn(void* ctx, const char* sql, u32 len, APgwireSession*);

#endif

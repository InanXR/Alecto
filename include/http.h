/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_HTTP_H
#define A_HTTP_H
#include "alecto.h"
#include "env.h"
#include "catalog.h"

/* HTTP/1.1 server core: keep-alive + chunked transfer, routing table
 * auto-derived from the catalog. Like pgwire: the PARSER is a pure
 * byte-stream state machine (fuzzer food); the SESSION layer runs it over
 * env TCP. No TLS in wave 3 (documented; the daemon fronts with a proxy
 * or runs loopback). */

typedef struct AHttpReq {
    u8  method;            /* 0=GET 1=POST 2=PUT 3=PATCH 4=DELETE 5=HEAD */
    char path[512];
    char query[256];       /* raw query string after '?' */
    u8* body;              /* malloc'd (caller frees) */
    u32 body_len;
    int  chunked;          /* request arrived chunked */
} AHttpReq;

typedef struct AHttpParser AHttpParser;
AHttpParser* a_http_parser_new(void);
void        a_http_parser_free(AHttpParser*);
/* feed bytes: 1 = complete request in *out (caller owns body), 0 = more,
 * negative = protocol error (parser resets itself). Handles headers,
 * Content-Length, and Transfer-Encoding: chunked bodies. */
int  a_http_parse(AHttpParser*, const u8* buf, u32 n, AHttpReq* out);

/* response serialize (pure): status text table per RFC 7231 §6 */
u32  a_http_response(u32 status, const char* const* hdrs, u32 n_hdrs,
                     const void* body, u32 body_len, u8* buf, u32 cap);
const char* a_http_status_text(u32 status);

/* ---- REST auto-API over the catalog ---- */
typedef int (*AHttpRouteFn)(void* ctx, const AHttpReq*, u32 status_sink);
typedef struct AHttpServer AHttpServer;

AHttpServer* a_http_serve(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                          u32 max_sessions);
void         a_http_server_free(AHttpServer*);

/* route table: auto-CRUD rows are generated from catalog tables at serve
 * time (GET /table, POST /table, GET /table/:id, DELETE /table/:id) gated
 * by the auth/RLS layers via route ctx; custom routes for RPC. */
int  a_http_route_add(AHttpServer*, const char* prefix, AHttpRouteFn, void* ctx);

/* pump: non-blocking accept + per-session progress; returns when the
 * deadline passes (0 = serve forever). */
int  a_http_pump(AHttpServer*, u64 deadline_us);

#endif

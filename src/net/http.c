/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — HTTP/1.1 server core (wave 3B).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): the REST front
 * door. Reads scan the node's replica db directly; writes cross into
 * consensus through the node's replicated client path (auto-CRUD's
 * a_node_client_submit below) — the 201/200 answers are SUBMIT acks,
 * visibility follows raft apply.
 *
 * include/http.h is the frozen contract; this file pins its semantics:
 *
 * ARCHITECTURE (like the pgwire header demands): the PARSER is a pure
 * byte-stream state machine (feed arbitrary chunk boundaries, get whole
 * requests out — fuzzer food, no OS contact); the SERIALIZER is pure; the
 * SESSION layer is the only code that touches env TCP hooks. No TLS in
 * wave 3: the daemon fronts with a reverse proxy or serves loopback.
 *
 * PARSER. RFC 7230 message syntax with the wave-3 bound set: the head
 * (request line + headers + final CRLF, or the trailer section) is capped
 * at A_HTTP_HEAD_MAX = 8 KiB, at most A_HTTP_MAX_HDRS = 64 header lines,
 * bodies at A_HTTP_BODY_MAX = 16 MiB (Content-Length or the sum of chunks).
 * Line discipline: CRLF strictly, bare LF tolerated (a lone CR inside a
 * line or a NUL byte is a protocol error; obs-fold continuation lines are
 * REJECTED per RFC 7230 §3.2.4). Bodies: Content-Length (duplicates must
 * be byte-identical — a smuggling guard) or Transfer-Encoding whose value
 * is exactly "chunked" (any other transfer coding is refused; when both
 * are present chunked WINS per RFC 7230 §3.3.3 and the length is ignored).
 * One request is returned per a_http_parse() == 1; pipelined bytes stay
 * buffered, so the session re-calls a_http_parse(p, NULL, 0, &req) until
 * it returns 0. A negative return is a protocol error and the parser
 * resets ITSELF (documented): the next feed starts a fresh request.
 *
 * The parsed request's header block remains readable — via the internal
 * a_httpx_req_header() below — until the parser is fed again (the frozen
 * AHttpReq carries no header array; the session dispatches synchronously,
 * inside that validity window). HTTP/1.1 without a Host header is a
 * protocol error (RFC 7230 §5.4).
 *
 * SERIALIZER. a_http_response() writes status line (RFC 7231 §6 text),
 * the caller's headers (each given WITHOUT the trailing CRLF), a
 * Content-Length, and the body. Returns total bytes or (u32)A_ERR_TOOBIG.
 *
 * AHttpRouteFn CONTRACT (the frozen signature leaves the semantics to this
 * file — reported): the third parameter, `status_sink`, is the session's
 * LOOPBACK SOCKET FD cast to u32 — the sink a custom route writes its
 * serialized response to (serialize with a_http_response(), write(2)).
 * Return 0 = "I wrote the complete response myself, keep the session
 * alive per the request's keep-alive". Return 200..599 = "respond with
 * this status, empty body" (the server serializes it). Negative = 500
 * and the session closes after flushing.
 *
 * SESSION PUMP. a_http_pump() is cooperative and non-blocking: one call
 * accepts, reads, dispatches and flushes until the deadline passes.
 * `deadline_us` is a RELATIVE wall-clock budget in microseconds (the
 * header's "deadline" reading that works for both env kinds: the sim's
 * virtual clock is frozen while the pump runs, so an absolute env-time
 * deadline could never expire inside the call — reported); 0 = serve
 * forever. Accepted fds are set O_NONBLOCK (env.c's hooks create them
 * blocking; the pump must never block the process).
 *
 * Two env-hook gaps force one direct syscall (reported): env_tcp_write
 * reports only all-or-nothing (a partial send loses the byte count), so
 * the flush path uses send(2) with MSG_NOSIGNAL itself; reads go through
 * env->tcp_read (which does return the count).
 *
 * REST AUTO-CRUD. a_http_serve() snapshots the catalog: every present
 * table id (1..A_CAT_MAX_TABLES) becomes a route pair — GET /<table>
 * (full band scan, key order), GET /<table>/<id>, POST /<table>/<id>
 * (JSON body {"id":..,"val":..} → raft submit), DELETE /<table>/<id> —
 * over the node's replica (reads: a_db_scan/a_db_get; writes:
 * a_node_client_submit, i.e. replicated session rows; the write answer
 * is 201 on SUBMIT — visibility follows raft apply, the caller pumps).
 * POST to a follower returns 503 (a_node_client_submit's A_ERR_BUSY).
 *
 * JSON ENCODING DECISION (documented in the header of the report too):
 * u64 row keys and values serialize as DECIMAL STRINGS ("id":"7") — JSON
 * numbers lose integer exactness above 2^53 and the Alecto row model is
 * u64→u64; parsers accept both quoted strings and bare numbers on input.
 * List responses are {"<table>":[{"id":"..","val":".."},...]} in key
 * order. Auto-CRUD is NOT RLS-gated in wave 3 (no auth session plumbing
 * yet; the route-ctx gate lands with the auth wave) — reported.
 *
 * Client-id note: auto-CRUD submits use client id A_HTTP_CLIENT_ID with a
 * process-global strictly-increasing req counter (two servers on one node
 * share the session-row contract that req ids never go backwards).
 *
 * Routing order per request: (1) WebSocket upgrade (GET + Upgrade:
 * websocket) → the registered upgrade hook OWNS the fd from the call on
 * (success, failure, or close — it never returns to http); no hook → 426.
 * (2) custom routes, longest prefix first. (3) auto-CRUD. (4) 404.
 *
 * ALPHA C2 (additive): a_http_serve registers two built-in custom routes
 * BEFORE any embedder route — /health (liveness JSON) and /metrics
 * (Prometheus text) — so every server (daemon, harness, embedder) is
 * operable out of the box. They obey the ordinary custom-route law,
 * including prefix matching: "health"/"metrics" are reserved names (a
 * catalog table so named loses its auto-CRUD list route to the
 * reservation; an embedder registering a longer prefix still wins).
 * Handlers render from the LIVE node/env/pool counters (the same
 * documented accessors sys.stats/sys.txns/sys.gc read) plus the
 * daemon monitor (include/ops.h) when one is registered.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "http.h"
#include "ops.h"
#include "db.h"
#include "btree.h"
#include "error.h"       /* alpha wave-3: the JSON error envelope */
#include "audit.h"       /* w-sec item 70: the denial-event seam */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>   /* A29: TCP_NODELAY */
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* wave-3 internal contract with ws_realtime.c / tests (not frozen):
 * the http session exposes its env/catalog/node, the upgrade takeover,
 * a per-pump companion hook (the ws engine's conns ride the same pump),
 * and header-block lookups valid while a request is being dispatched. */
typedef int (*AHttpUpgradeFn)(void* ctx, int fd, const AHttpReq* req);

int          a_httpx_set_upgrade(AHttpServer*, AHttpUpgradeFn, void*);
int          a_httpx_set_pump_hook(AHttpServer*, void (*fn)(void*), void* ctx);
const char*  a_httpx_req_header(const AHttpReq*, const char* name);
int          a_httpx_req_version(const AHttpReq*);    /* 10 / 11 */
int          a_httpx_fd_nonblock(int fd);
AEnv*        a_httpx_env(const AHttpServer*);
ACatalog*    a_httpx_catalog(const AHttpServer*);
ANode*       a_httpx_node(const AHttpServer*);

extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c (wave-2 public) */

#define A_HTTP_HEAD_MAX   8192u
#define A_HTTP_MAX_HDRS   64u
#define A_HTTP_BODY_MAX   (16u << 20)
#define A_HTTP_MAX_TABLES 64u
#define A_HTTP_MAX_ROUTES 16u
#define A_HTTP_CLIENT_ID  0x515u      /* http auto-CRUD client; 0xCA7=cat */
/* v2.1.2 (bug-hunt net-query-14): the accumulator may hold one in-flight
 * request (head + body) plus one fully-buffered pipelined request; feeds
 * beyond that are refused loudly instead of doubling u32 nc to the wrap. */
#define A_HTTP_ACC_MAX    (A_HTTP_HEAD_MAX + 2u * A_HTTP_BODY_MAX)
/* v2.1.2 (class-law audit): one session's pending-out ceiling — the same
 * backpressure bound pgwire documents (A_PG_OUT_MAX); without it a
 * keep-alive client that never reads grows olen without bound, and the
 * doubling loop in sess_out wraps u32 nc at the 2^31 boundary. */
#define A_HTTP_OUT_MAX    (8u << 20)

/* ================= w-sec item 72: the DoS perimeter ======================
 * The caps are KNOBS, default OFF (the byte-identity law: every existing
 * battery runs knob-off = byte-identical behavior; test_dos_perimeter
 * arms each one and asserts the refusal). The set, per the plan row:
 *   ALECTO_HTTP_HDR_TIMEOUT_MS  — slowloris receive timeout on the head
 *                                 (the mod_reqtimeout pattern: a request
 *                                 that holds the head open past the
 *                                 window gets 408 + close)
 *   ALECTO_HTTP_BODY_TIMEOUT_MS — the same law for the body phase
 *   ALECTO_HTTP_IDLE_TIMEOUT_MS — idle keep-alive reap (silent close)
 *   ALECTO_HTTP_IP_CAP          — per-peer concurrent session cap (the
 *                                 accept is refused past it; the peer
 *                                 key is the getpeername fold)
 * The message-size caps (head 8 KiB / body 16 MiB / accumulator) are the
 * parser's frozen constants — knob-ification beyond them is refused
 * (a smaller cap is a config the OPERATOR can set via the same env
 * surface in the daemon; the parser law itself does not move). Every
 * refusal is an audit DENIAL event through the default-store seam. */
struct AHttpDos { u32 hdr_ms, body_ms, idle_ms, ip_cap; };

static u32 dos_knob_ms(const char* name){
    const char* v = getenv(name);
    if (!v || !v[0]) return 0;
    long x = strtol(v, NULL, 10);
    if (x <= 0) return 0;
    if (x > 3600000L) return 3600000u;      /* one hour ceiling */
    return (u32)x;
}
static u32 dos_knob_cap(const char* name){
    const char* v = getenv(name);
    if (!v || !v[0]) return 0;
    long x = strtol(v, NULL, 10);
    if (x <= 0) return 0;
    if (x > 256L) return 256u;              /* the session cap's own law */
    return (u32)x;
}

static u64 http_peer_key(int fd){
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    if (getpeername(fd, (struct sockaddr*)&ss, &sl) != 0) return 0;
    if (ss.ss_family == AF_INET){
        const struct sockaddr_in* a = (const struct sockaddr_in*)&ss;
        u32 v4;
        memcpy(&v4, &a->sin_addr, 4);       /* alignment-safe copy */
        return 0x100000000ull | v4;
    }
    if (ss.ss_family == AF_INET6){
        const struct sockaddr_in6* a6 = (const struct sockaddr_in6*)&ss;
        u64 k = 0x200000000ull;
        for (u32 i = 0; i < 16; i += 8){
            u64 w = 0;
            for (u32 j = 0; j < 8; j++)
                w = (w << 8) | a6->sin6_addr.s6_addr[i + j];
            k ^= w;
        }
        return k;
    }
    return 1;                                /* unknown family: one bucket */
}

/* the timeout sweep: 408 + close for requests held past their window,
 * silent reap for idle keep-alives. Runs at the top of every sweep when
 * any timeout knob is armed; t_req/t_body start lazily (the first byte
 * of a request / the first body-phase observation). */
static void dos_sweep(AHttpServer* s, u64 now);

static u64 g_http_req;                 /* process-global submit ids */
u64    g_http_requests;                /* ALPHA C2: dispatched requests */
static const AHttpReq* g_cur_req;      /* dispatch window for hdr lookup */
static AHttpParser*    g_cur_parser;

/* ============================ pure parser ============================== */

enum {
    ST_LINE = 0,      /* request line                       */
    ST_HDR,           /* header lines                       */
    ST_BODY,          /* Content-Length body                */
    ST_CHUNK_SZ,      /* chunk-size line                    */
    ST_CHUNK_DATA,    /* chunk payload                      */
    ST_CHUNK_END,     /* CRLF after a chunk                 */
    ST_TRAILER,       /* trailer lines; empty line = done   */
};

struct AHttpParser {
    u8* acc;  u32 alen, acap;        /* byte accumulation                  */
    u32 pos;                        /* consumed bytes of the CURRENT req  */
    int state;
    int fresh;                       /* next ST_LINE starts a new head  */
    u8  method;                      /* 0..5                            */
    int ver;                         /* 10 / 11                         */
    char path[512];
    char query[256];
    struct { u32 noff, nlen, voff, vlen; } hdr[A_HTTP_MAX_HDRS];
    u32 nh;
    u8* head; u32 hlen, hcap;        /* stable copy of the last head    */
    u32 head_end;                    /* bytes of acc that formed it     */
    u64 content_len;
    int  chunked;
    u8*  body; u32 blen, bcap;
    u64  chunk_rem;
    u32  trailer_bytes;
};

AHttpParser* a_http_parser_new(void){
    AHttpParser* p = (AHttpParser*)calloc(1, sizeof *p);
    if (p) p->state = ST_LINE;
    return p;
}

static void parse_reset(AHttpParser* p){
    free(p->acc);  p->acc = NULL; p->alen = p->acap = 0;
    free(p->head); p->head = NULL; p->hlen = p->hcap = 0;
    free(p->body); p->body = NULL; p->blen = p->bcap = 0;
    memset(p->path, 0, sizeof p->path);
    memset(p->query, 0, sizeof p->query);
    memset(p->hdr, 0, sizeof p->hdr);
    p->nh = 0;
    p->pos = 0;
    p->state = ST_LINE;
    p->fresh = 0;
    p->head_end = 0;
    p->content_len = 0;
    p->chunked = 0;
    p->chunk_rem = 0;
    p->trailer_bytes = 0;
    p->method = 0;
    p->ver = 0;
}

void a_http_parser_free(AHttpParser* p){
    if (!p) return;
    parse_reset(p);
    free(p);
}

/* v2.1.2 (bug-hunt net-query-14): returns 1 ok, 0 OOM, -1 over the
 * documented accumulator cap. All arithmetic in u64 — the u32 doubling
 * loop wrapped nc to 0 past 2^31 and hung the fuzzer-fed parser. */
static int acc_grow(AHttpParser* p, u32 need){
    u64 n64 = (u64)p->alen + need;
    if (n64 <= p->acap) return 1;
    if (n64 > A_HTTP_ACC_MAX) return -1;
    u32 nc = p->acap ? p->acap : 1024;
    while ((u64)nc < n64){
        if (nc > (1u << 30)) return -1;
        nc *= 2;
    }
    u8* np = (u8*)realloc(p->acc, nc);
    if (!np) return 0;
    p->acc = np;
    p->acap = nc;
    return 1;
}

static int body_grow(AHttpParser* p, u32 need){
    if ((u64)p->blen + need <= p->bcap) return 1;
    u32 nc = p->bcap ? p->bcap : 256;
    while ((u64)nc < (u64)p->blen + need){
        if (nc > A_HTTP_BODY_MAX) return 0;
        nc *= 2;
    }
    u8* np = (u8*)realloc(p->body, nc);
    if (!np) return 0;
    p->body = np;
    p->bcap = nc;
    return 1;
}

/* one full line (sans terminator): 1 = taken, 0 = need more, neg = error */
static int take_line(AHttpParser* p, u32 pos, u32* ls_out, u32* ll_out){
    u32 i = pos;
    while (i < p->alen){
        u8 c = p->acc[i];
        if (c == '\n'){
            u32 len = i - pos;
            if (len && p->acc[i - 1] == '\r') len--;
            for (u32 j = pos; j < pos + len; j++){
                if (p->acc[j] == '\r' || p->acc[j] == 0)
                    return A_ERR_CORRUPT;   /* bare CR / NUL inside a line */
            }
            *ls_out = pos;
            *ll_out = len;
            return 1;
        }
        i++;
    }
    return 0;
}

static int hdr_find(AHttpParser* p, const char* name, u32 nlen,
                    const u8** v_out, u32* vlen_out){
    for (u32 i = 0; i < p->nh; i++){
        if (p->hdr[i].nlen == nlen){
            u32 j = 0;
            const u8* n = p->head + p->hdr[i].noff;
            while (j < nlen &&
                   (u8)(n[j] | 0x20) == (u8)((u8)name[j] | 0x20)) j++;
            if (j == nlen){
                if (v_out) *v_out = p->head + p->hdr[i].voff;
                if (vlen_out) *vlen_out = p->hdr[i].vlen;
                return 1;
            }
        }
    }
    return 0;
}

static int meth_of(const u8* s, u32 n){
    switch (n){
        case 3:
            if (!memcmp(s, "GET", 3))    return 0;
            if (!memcmp(s, "PUT", 3))    return 2;
            return -1;
        case 4:
            if (!memcmp(s, "POST", 4))   return 1;
            if (!memcmp(s, "HEAD", 4))   return 5;
            return -1;
        case 5:
            if (!memcmp(s, "PATCH", 5)) return 3;
            return -1;
        case 6:
            if (!memcmp(s, "DELETE", 6)) return 4;
            return -1;
        default: return -1;
    }
}

static int hexval(u8 c){
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* v2.1.2 (bug-hunt net-query-13): RFC 7230 §3.2 field names are
 * case-insensitive — hdr_find already folds with |0x20; the semantic
 * pass must too, or content-length:/host: (lowercase, common from
 * HTTP/2-bridging proxies) are parsed as headers but silently ignored
 * by the length/coding/Host logic: legitimate POSTs get 400. */
static int name_ieq(const u8* n, u32 nn, const char* lit, u32 ll){
    if (nn != ll) return 0;
    for (u32 i = 0; i < ll; i++)
        if ((u8)(n[i] | 0x20) != (u8)((u8)lit[i] | 0x20)) return 0;
    return 1;
}

/* header semantic pass at head completion: length, coding, sanity.
 * Header offsets point into acc (the head copy in p->head is made at
 * request completion, after this pass). */
static int head_finish(AHttpParser* p){
    const u8* v; u32 vl;
    p->chunked = 0;
    p->content_len = 0;
    int have_cl = 0, have_te = 0, have_host = 0;

    for (u32 i = 0; i < p->nh; i++){
        const u8* n = p->acc + p->hdr[i].noff;
        u32 nn = p->hdr[i].nlen;
        v = p->acc + p->hdr[i].voff;
        vl = p->hdr[i].vlen;
        if (name_ieq(n, nn, "Content-Length", 14)){
            if (vl == 0 || vl > 20) return A_ERR_CORRUPT;
            u64 x = 0;
            for (u32 j = 0; j < vl; j++){
                if (v[j] < '0' || v[j] > '9') return A_ERR_CORRUPT;
                u64 d = (u64)(v[j] - '0');
                if (x > (A_U64_MAX - d) / 10) return A_ERR_TOOBIG;
                x = x * 10 + d;
            }
            if (have_cl && x != p->content_len) return A_ERR_CORRUPT;
            p->content_len = x;
            have_cl = 1;
        } else if (name_ieq(n, nn, "Transfer-Encoding", 17)){
            if (vl != 7 || memcmp(v, "chunked", 7)) return A_ERR_CORRUPT;
            if (have_te) return A_ERR_CORRUPT;      /* doubled coding */
            p->chunked = 1;
            have_te = 1;
        } else if (name_ieq(n, nn, "Host", 4)){
            have_host = 1;
        }
    }
    if (p->ver == 11 && !have_host) return A_ERR_CORRUPT;
    if (p->content_len > A_HTTP_BODY_MAX) return A_ERR_TOOBIG;
    return A_OK;
}

/* fill *out for the completed request; leaves pipelined bytes buffered */
static int request_done(AHttpParser* p, AHttpReq* out, u32 consumed){
    /* stable head copy for dispatch-time lookups */
    if (p->head_end > p->hcap){
        u8* nh = (u8*)realloc(p->head, p->head_end);
        if (!nh) return A_ERR_NOMEM;
        p->head = nh;
        p->hcap = p->head_end;
    }
    memcpy(p->head, p->acc, p->head_end);
    p->hlen = p->head_end;

    memset(out, 0, sizeof *out);
    out->method   = p->method;
    out->chunked  = (u32)(p->chunked ? 1 : 0);
    memcpy(out->path, p->path, sizeof out->path);
    memcpy(out->query, p->query, sizeof out->query);
    out->body     = p->body;          /* ownership moves to the caller */
    out->body_len = p->blen;
    p->body = NULL;
    p->blen = p->bcap = 0;

    /* next request: keep hdr/head/ver readable until the next parse call
     * (the dispatch window); the fresh flag wipes them when the next
     * request's first line starts parsing */
    if (consumed < p->alen)
        memmove(p->acc, p->acc + consumed, p->alen - consumed);
    p->alen -= consumed;
    p->pos = 0;
    p->state = ST_LINE;
    p->fresh = 1;
    p->method = 0;
    p->path[0] = 0;
    p->query[0] = 0;
    p->content_len = 0;
    p->chunked = 0;
    p->chunk_rem = 0;
    p->trailer_bytes = 0;
    p->head_end = 0;
    return 1;
}

int a_http_parse(AHttpParser* p, const u8* buf, u32 n, AHttpReq* out){
    if (!p || !out) return A_ERR_IO;
    if (n && !buf) return A_ERR_IO;
    if (n){
        int grc = acc_grow(p, n);
        if (grc == 0){ parse_reset(p); return A_ERR_NOMEM; }
        if (grc < 0){ parse_reset(p); return A_ERR_TOOBIG; }
        memcpy(p->acc + p->alen, buf, n);
        p->alen += n;
    }
    u32 pos = p->pos;      /* consumed bytes of the in-flight request */
    for (;;){
        int rc;
        u32 ls = 0, ll = 0;
        switch (p->state){
        case ST_LINE:
            if (p->fresh){
                p->nh = 0;
                p->hlen = 0;
                p->fresh = 0;
            }
            /* v2.1.2 (bug-hunt net-query-12): the head cap bounds the
             * head's OWN bytes (pos = consumed head bytes while in
             * ST_LINE/ST_HDR), never the total accumulator — alen also
             * counts this request's body and pipelined requests, so
             * "alen > HEAD_MAX" rejected every POST whose head+body
             * arrived in one segment (~8 KiB together = 431) and every
             * keep-alive pipelined follow-up. The unterminated-line flood
             * is still caught at `more:` below, where head-so-far == alen. */
            if (pos > A_HTTP_HEAD_MAX) goto toobig;
            rc = take_line(p, pos, &ls, &ll);
            if (rc < 0) goto bad;
            if (rc == 0) goto more;
            pos = ls + ll;
            /* swallow the terminator */
            pos += (pos < p->alen && p->acc[pos] == '\r') ? 2 : 1;
            {
                u32 sp1 = ls;
                while (sp1 < ls + ll && p->acc[sp1] != ' ') sp1++;
                if (sp1 >= ls + ll || sp1 - ls > 15) goto bad;
                int m = meth_of(p->acc + ls, sp1 - ls);
                if (m < 0) goto bad;
                p->method = (u8)m;
                u32 sp2 = sp1 + 1;
                while (sp2 < ls + ll && p->acc[sp2] != ' ') sp2++;
                if (sp2 >= ls + ll) goto bad;
                u32 tl = sp2 - sp1 - 1;
                if (tl == 0 || p->acc[sp1 + 1] != '/') goto bad;
                u32 qm = sp1 + 1;
                while (qm < sp2 && p->acc[qm] != '?') qm++;
                u32 plen = qm - sp1 - 1;
                if (plen == 0 || plen >= sizeof p->path) goto bad;
                memcpy(p->path, p->acc + sp1 + 1, plen);
                p->path[plen] = 0;              /* terminate per request */
                if (qm < sp2){
                    u32 ql = sp2 - qm - 1;
                    if (ql >= sizeof p->query) goto bad;
                    memcpy(p->query, p->acc + qm + 1, ql);
                    p->query[ql] = 0;
                } else {
                    p->query[0] = 0;
                }
                u32 vl2 = ls + ll - sp2 - 1;
                if (vl2 != 8 || memcmp(p->acc + sp2 + 1, "HTTP/1.", 7)) goto bad;
                u8 vminor = p->acc[ls + ll - 1];
                if (vminor == '0') p->ver = 10;
                else if (vminor == '1') p->ver = 11;
                else goto bad;
            }
            p->nh = 0;
            p->state = ST_HDR;
            break;

        case ST_HDR:
        case ST_TRAILER:
            if (p->state == ST_HDR && pos > A_HTTP_HEAD_MAX) goto toobig;
            if (p->state == ST_TRAILER &&
                p->trailer_bytes + (p->alen - pos) > A_HTTP_HEAD_MAX) goto toobig;
            rc = take_line(p, pos, &ls, &ll);
            if (rc < 0) goto bad;
            if (rc == 0) goto more;
            if (p->state == ST_TRAILER)
                p->trailer_bytes += ll + 2;
            pos = ls + ll;
            pos += (pos < p->alen && p->acc[pos] == '\r') ? 2 : 1;
            if (ll == 0){
                if (p->state == ST_TRAILER){
                    rc = head_finish(p);
                    if (rc != A_OK) goto bad;
                    p->state = ST_LINE;      /* request complete below */
                    {
                        AHttpReq tmp;
                        memset(&tmp, 0, sizeof tmp);
                        int done = request_done(p, out, pos);
                        if (done == 1){
                            if (out->body_len && p->chunked) out->chunked = 1;
                            return 1;
                        }
                        return done < 0 ? done : A_ERR_IO;
                    }
                }
                p->head_end = pos;           /* end of the header block  */
                rc = head_finish(p);
                if (rc != A_OK) goto bad;
                if (p->chunked)          p->state = ST_CHUNK_SZ;
                else if (p->content_len) p->state = ST_BODY;
                else {
                    int done = request_done(p, out, pos);
                    if (done == 1) return 1;
                    return done < 0 ? done : A_ERR_IO;
                }
                break;
            }
            /* header / trailer line */
            if (p->nh >= A_HTTP_MAX_HDRS) goto toobig;
            {
                u32 colon = ls;
                while (colon < ls + ll && p->acc[colon] != ':') colon++;
                if (colon == ls + ll) goto bad;
                if (colon == ls) goto bad;                 /* empty name */
                if (p->acc[ls + colon - ls - 1] == ' ' ||
                    p->acc[ls + colon - ls - 1] == '\t') goto bad; /* obs-fold bait */
                u32 vs = colon + 1;
                while (vs < ls + ll && (p->acc[vs] == ' ' || p->acc[vs] == '\t')) vs++;
                u32 ve = ls + ll;
                while (ve > vs && (p->acc[ve - 1] == ' ' || p->acc[ve - 1] == '\t')) ve--;
                p->hdr[p->nh].noff = ls;
                p->hdr[p->nh].nlen = colon - ls;
                p->hdr[p->nh].voff = vs;
                p->hdr[p->nh].vlen = ve - vs;
                p->nh++;
            }
            break;

        case ST_BODY:{
            u64 need = p->content_len - p->blen;
            u32 take = (need > (u64)(p->alen - pos)) ? (p->alen - pos) : (u32)need;
            if (take){
                if (!body_grow(p, take)) goto nomem;
                memcpy(p->body + p->blen, p->acc + pos, take);
                p->blen += take;
                pos += take;
            }
            if (p->blen == p->content_len){
                int done = request_done(p, out, pos);
                if (done == 1) return 1;
                return done < 0 ? done : A_ERR_IO;
            }
            goto more;
        }

        case ST_CHUNK_SZ:
            rc = take_line(p, pos, &ls, &ll);
            if (rc < 0) goto bad;
            if (rc == 0) goto more;
            pos = ls + ll;
            pos += (pos < p->alen && p->acc[pos] == '\r') ? 2 : 1;
            {
                u32 hx = ls;
                u64 sz = 0;
                int d;
                while (hx < ls + ll && (d = hexval(p->acc[hx])) >= 0){
                    if (sz > (A_U64_MAX - (u64)d) / 16) goto toobig;
                    sz = sz * 16 + (u64)d;
                    hx++;
                }
                if (hx == ls) goto bad;             /* no hex digits */
                /* RFC 7230 §4.1: chunk-ext may follow (after ';'); any
                 * junk that is not ';' right after the size is refused */
                if (hx < ls + ll && p->acc[hx] != ';') goto bad;
                if (sz == 0){
                    p->state = ST_TRAILER;
                    p->trailer_bytes = 0;
                    break;
                }
                if ((u64)p->blen + sz > A_HTTP_BODY_MAX) goto toobig;
                p->chunk_rem = sz;
                p->state = ST_CHUNK_DATA;
            }
            break;

        case ST_CHUNK_DATA:{
            u32 take = (p->chunk_rem > (u64)(p->alen - pos))
                       ? (p->alen - pos) : (u32)p->chunk_rem;
            if (take){
                if (!body_grow(p, take)) goto nomem;
                memcpy(p->body + p->blen, p->acc + pos, take);
                p->blen += take;
                pos += take;
                p->chunk_rem -= take;
            }
            if (p->chunk_rem == 0) p->state = ST_CHUNK_END;
            else goto more;
            break;
        }

        case ST_CHUNK_END:
            if (p->alen - pos >= 2 && p->acc[pos] == '\r' &&
                p->acc[pos + 1] == '\n'){
                pos += 2;
                p->state = ST_CHUNK_SZ;
                break;
            }
            if (p->alen - pos >= 1 && p->acc[pos] == '\n'){
                pos += 1;
                p->state = ST_CHUNK_SZ;
                break;
            }
            if (p->alen - pos == 1 && p->acc[pos] == '\r') goto more;
            goto bad;

        default:
            goto bad;
        }
        if (pos > p->alen) goto bad;
    }

more:
    /* keep consumed bytes in place: header offsets recorded earlier in
     * this request point into acc and are only rebased at completion */
    /* v2.1.2 (bug-hunt net-query-12): while the head is still open every
     * buffered byte is head-so-far (consumed pos + the one unterminated
     * line) — exactly alen — so this is the honest early bound for the
     * newline-less flood; body and pipelined bytes are never counted
     * because the state has moved on by the time they exist. */
    if ((p->state == ST_LINE || p->state == ST_HDR) &&
        p->alen > A_HTTP_HEAD_MAX) goto toobig;
    p->pos = pos;
    return 0;

bad:
    parse_reset(p);
    return A_ERR_CORRUPT;
toobig:
    parse_reset(p);
    return A_ERR_TOOBIG;
nomem:
    parse_reset(p);
    return A_ERR_NOMEM;
}

/* ========================== serializer (pure) ========================== */

const char* a_http_status_text(u32 status){
    switch (status){
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 411: return "Length Required";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 415: return "Unsupported Media Type";
        case 426: return "Upgrade Required";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "Unknown";
    }
}

u32 a_http_response(u32 status, const char* const* hdrs, u32 n_hdrs,
                    const void* body, u32 body_len, u8* buf, u32 cap){
    char line[160];
    int n = snprintf(line, sizeof line, "HTTP/1.1 %u %s\r\n",
                     status, a_http_status_text(status));
    if (n < 0) return (u32)A_ERR_IO;

    u32 need = (u32)n;
    for (u32 i = 0; i < n_hdrs; i++){
        u32 hl = (u32)strlen(hdrs[i]);
        need += hl + 2;
        if (need > cap) return (u32)A_ERR_TOOBIG;
        memcpy(buf + need - hl - 2, hdrs[i], hl);
        memcpy(buf + need - 2, "\r\n", 2);
    }
    /* Content-Length header length: worst case 20 digits */
    int cl = snprintf(line, sizeof line, "Content-Length: %u\r\n\r\n", body_len);
    if (cl < 0) return (u32)A_ERR_IO;
    u32 total = need + (u32)cl + body_len;
    if (total > cap) return (u32)A_ERR_TOOBIG;

    u32 off = 0;
    n = snprintf((char*)buf, cap, "HTTP/1.1 %u %s\r\n", status,
                 a_http_status_text(status));
    off = (u32)n;
    for (u32 i = 0; i < n_hdrs; i++){
        u32 hl = (u32)strlen(hdrs[i]);
        memcpy(buf + off, hdrs[i], hl); off += hl;
        memcpy(buf + off, "\r\n", 2);   off += 2;
    }
    n = snprintf((char*)buf + off, cap - off, "Content-Length: %u\r\n\r\n",
                 body_len);
    off += (u32)n;
    if (body_len){
        memcpy(buf + off, body, body_len);
        off += body_len;
    }
    return off;
}

/* ======================= session + server layer ======================== */

typedef struct ASess {
    int  fd;
    AHttpParser* p;
    u8*  out;  u32 olen, ocap;
    int  close_after;   /* flush pending out, then close */
    int  dead;          /* peer EOF'd or unrecoverable    */
    /* w-sec item 72: the DoS-perimeter clock state (all zero when the
     * knobs are off — the sweep never touches them disarmed) */
    u64  ipk;           /* peer key (getpeername fold; 0 = unknown)  */
    u64  t_open_us;     /* accept time                              */
    u64  t_last_us;     /* last read activity                        */
    u64  t_req_us;      /* first byte of the in-flight request       */
    u64  t_body_us;     /* first body-phase observation of it       */
} ASess;

struct AHttpServer {
    ANode*    node;
    ACatalog* cat;
    AEnv*     env;
    int       lfd;
    u16       port;
    ASess*    sess;
    u32       cap_sess, n_sess;
    u32       sess_gen;   /* bumped on any slot removal: pf[] alignment */
    struct { char prefix[80]; AHttpRouteFn fn; void* ctx; } routes[A_HTTP_MAX_ROUTES];
    u32 n_routes;
    struct { char name[A_NAME_MAX]; u64 id; u64 band; } tabs[A_HTTP_MAX_TABLES];
    u32 n_tabs;
    AHttpUpgradeFn upfn;  void* upctx;
    void (*pump_fn)(void*); void* pump_ctx;
    struct AHttpDos dos;   /* w-sec item 72: the knob set, read at serve */
};

int a_httpx_fd_nonblock(int fd){
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return A_ERR_IO;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0 ? A_OK : A_ERR_IO;
}

static u64 mono_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

AEnv*     a_httpx_env(const AHttpServer* s)     { return s ? s->env : NULL; }
ACatalog* a_httpx_catalog(const AHttpServer* s)  { return s ? s->cat : NULL; }
ANode*    a_httpx_node(const AHttpServer* s)    { return s ? s->node : NULL; }

int a_httpx_set_upgrade(AHttpServer* s, AHttpUpgradeFn fn, void* ctx){
    if (!s) return A_ERR_IO;
    s->upfn = fn;
    s->upctx = ctx;
    return A_OK;
}

int a_httpx_set_pump_hook(AHttpServer* s, void (*fn)(void*), void* ctx){
    if (!s) return A_ERR_IO;
    s->pump_fn = fn;
    s->pump_ctx = ctx;
    return A_OK;
}

const char* a_httpx_req_header(const AHttpReq* req, const char* name){
    static char val[512];
    if (!req || !name || g_cur_req != req || !g_cur_parser)
        return NULL;
    const u8* v; u32 vl;
    if (!hdr_find(g_cur_parser, name, (u32)strlen(name), &v, &vl))
        return NULL;
    if (vl >= sizeof val) vl = sizeof val - 1;
    memcpy(val, v, vl);
    val[vl] = 0;
    return val;
}

int a_httpx_req_version(const AHttpReq* req){
    if (!req || g_cur_req != req || !g_cur_parser) return 0;
    return g_cur_parser->ver;
}

/* ---- tiny growable string buffer for JSON bodies ---- */
typedef struct SBuf { u8* p; u32 len, cap; int oom; } SBuf;

static int sb_grow(SBuf* b, u32 need){
    if ((u64)b->len + need <= b->cap) return 1;
    u32 nc = b->cap ? b->cap : 256;
    /* v2.1.2 (class-law audit): the doubling loop is u32 — past the 2^31
     * boundary nc wraps to 0 and realloc shrinks the buffer under the
     * copy. Refuse loudly instead (a >1 GiB JSON body is not a shape the
     * row model can produce legitimately). */
    while ((u64)nc < (u64)b->len + need){
        if (nc > (1u << 30)){ b->oom = 1; return 0; }
        nc *= 2;
    }
    u8* np = (u8*)realloc(b->p, nc);
    if (!np){ b->oom = 1; return 0; }
    b->p = np;
    b->cap = nc;
    return 1;
}
static void sb_put(SBuf* b, const void* s, u32 n){
    if (!sb_grow(b, n)) return;
    memcpy(b->p + b->len, s, n);
    b->len += n;
}
static void sb_str(SBuf* b, const char* s){ sb_put(b, s, (u32)strlen(s)); }
static void sb_u64(SBuf* b, u64 v){
    char t[24];
    int n = snprintf(t, sizeof t, "%llu", (unsigned long long)v);
    sb_put(b, t, (u32)n);
}

static u32 u64_dec(u64 v, char* out){      /* returns length */
    char t[24];
    int n = snprintf(t, sizeof t, "%llu", (unsigned long long)v);
    memcpy(out, t, (u32)n);
    return (u32)n;
}

static int dec_u64(const char* s, u32 len, u64* out){
    if (!len || len > 20) return A_ERR_CORRUPT;
    u64 x = 0;
    for (u32 i = 0; i < len; i++){
        if (s[i] < '0' || s[i] > '9') return A_ERR_CORRUPT;
        u64 d = (u64)(s[i] - '0');
        if (x > (A_U64_MAX - d) / 10) return A_ERR_CORRUPT;
        x = x * 10 + d;
    }
    *out = x;
    return A_OK;
}

/* ---- session plumbing ---- */

/* drop by INDEX: swap-with-last keeps unvisited higher indices stable */
static void sess_drop_idx(AHttpServer* s, u32 idx){
    ASess* q = &s->sess[idx];
    if (q->fd >= 0) s->env->tcp_close(s->env, q->fd);
    a_http_parser_free(q->p);
    free(q->out);
    *q = s->sess[s->n_sess - 1];
    s->n_sess--;
    s->sess_gen++;
}

/* a session's fd was taken over (ws): slot freed, fd NOT closed */
static void sess_taken_idx(AHttpServer* s, u32 idx){
    ASess* q = &s->sess[idx];
    a_http_parser_free(q->p);
    free(q->out);
    q->fd = -1;
    *q = s->sess[s->n_sess - 1];
    s->n_sess--;
    s->sess_gen++;
}

static int sess_send_all(ASess* q){
    /* drain the pending queue; EAGAIN parks it (the next sweep's
     * POLLOUT wakes us) — only a hard error kills the session here */
    while (q->olen){
        ssize_t r = send(q->fd, q->out, q->olen, MSG_NOSIGNAL);
        if (r < 0){
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return 0;                /* stays pending; poll wakes us */
            return A_ERR_IO;
        }
        if (r > 0){
            memmove(q->out, q->out + r, q->olen - (u32)r);
            q->olen -= (u32)r;
        }
    }
    return A_OK;
}

/* builds the response head (status + caller hdrs + Content-Length) into
 * a stack buffer, appends it and the body to the session's out queue.
 * head_only: HEAD — keep the true Content-Length, append no body bytes. */
/* 0.0.2 item-58 Δ10: the degraded-mode causes — the OBSERVABLE set.
 * fail_stop: the node's own poison flag (the fail-stop law tripped).
 * commit_lag: the apply loop is starving past a thousand committed
 * entries on any group (the steady state is 0 — apply runs in the
 * commit tick). The plan's other named causes (backup in progress,
 * io_uring fallback) ride the flags those features carry when they
 * land; the banner machinery takes any cause string. Healthy nodes
 * emit NOTHING (byte-identity). */
static u32 http_degraded_causes(ANode* node, char out[2][24]){
    u32 n = 0;
    if (node && a_node_poisoned(node))
        snprintf(out[n++], 24, "fail_stop");
    if (node){
        for (u32 g = 0; g < A_MAX_GROUPS && n < 2; g++){
            u64 c = a_node_group_commit(node, g);
            u64 a = a_node_group_applied(node, g);
            if (c > a + 1000){
                snprintf(out[n++], 24, "commit_lag");
                break;
            }
        }
    }
    return n;
}

static int sess_out(AHttpServer* s, ASess* q, u32 status,
                    const char* const* hdrs, u32 nh,
                    const void* body, u32 blen, int head_only, int keep){
    char h[2048];
    int off = snprintf(h, sizeof h, "HTTP/1.1 %u %s\r\n",
                       status, a_http_status_text(status));
    if (off < 0) return A_ERR_IO;
    for (u32 i = 0; i < nh; i++){
        int w = snprintf(h + off, sizeof h - (u32)off, "%s\r\n", hdrs[i]);
        if (w < 0 || (u32)w >= sizeof h - (u32)off) return A_ERR_TOOBIG;
        off += w;
    }
    /* 0.0.2 item-58 Δ10: the degraded-mode banner — every response
     * carries the causes as a header while degraded (absent when
     * healthy: byte-identity). Agents self-throttle before the
     * admission shed does it for them. */
    {
        char causes[2][24];
        u32 nc = http_degraded_causes(s->node, causes);
        if (nc){
            int w = snprintf(h + off, sizeof h - (u32)off,
                             "Alecto-Degraded: %s", causes[0]);
            if (w < 0 || (u32)w >= sizeof h - (u32)off) return A_ERR_TOOBIG;
            off += w;
            for (u32 i = 1; i < nc; i++){
                w = snprintf(h + off, sizeof h - (u32)off, ",%s", causes[i]);
                if (w < 0 || (u32)w >= sizeof h - (u32)off) return A_ERR_TOOBIG;
                off += w;
            }
            w = snprintf(h + off, sizeof h - (u32)off, "\r\n");
            if (w < 0 || (u32)w >= sizeof h - (u32)off) return A_ERR_TOOBIG;
            off += w;
        }
    }
    int w = snprintf(h + off, sizeof h - (u32)off,
                     "Connection: %s\r\nContent-Length: %u\r\n\r\n",
                     keep ? "keep-alive" : "close", blen);
    if (w < 0 || (u32)w >= sizeof h - (u32)off) return A_ERR_TOOBIG;
    off += w;

    u32 add = (u32)off + (head_only ? 0 : blen);
    /* v2.1.2 (class-law audit): u64 math + a hard out cap. The old u32
     * sum/doubling wrapped past 2^31 (realloc shrank, memcpy smashed the
     * heap), and a keep-alive client that never reads grew olen without
     * bound. Oversize appends now fail loudly; the sweep still drains. */
    if ((u64)q->olen + add > A_HTTP_OUT_MAX) return A_ERR_TOOBIG;
    if ((u64)q->olen + add > q->ocap){
        u32 nc = q->ocap ? q->ocap : 1024;
        while ((u64)nc < (u64)q->olen + add){
            if (nc > (1u << 30)) return A_ERR_NOMEM;
            nc *= 2;
        }
        u8* np = (u8*)realloc(q->out, nc);
        if (!np) return A_ERR_NOMEM;
        q->out = np;
        q->ocap = nc;
    }
    memcpy(q->out + q->olen, h, (u32)off);
    if (!head_only && blen) memcpy(q->out + q->olen + off, body, blen);
    q->olen += add;
    (void)s;
    return A_OK;
}

/* ---- request keep-alive decision ---- */
/* RFC 7230 §6.3: HTTP/1.1 defaults keep-alive unless a Connection token
 * says close; HTTP/1.0 defaults close unless a keep-alive token says
 * otherwise. close always wins when both appear. */
static int req_keep_alive(const AHttpReq* req){
    int ver = a_httpx_req_version(req);
    const char* conn = a_httpx_req_header(req, "Connection");
    int close = 0, keep = 0;
    if (conn){
        /* token list scan, case-insensitive */
        const char* p = conn;
        while (*p){
            while (*p == ' ' || *p == ',' || *p == '\t') p++;
            const char* st = p;
            while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
            u32 l = (u32)(p - st);
            if (l == 5 && !strncasecmp(st, "close", 5)) close = 1;
            if (l == 10 && !strncasecmp(st, "keep-alive", 10)) keep = 1;
        }
    }
    if (ver == 10) return keep && !close;
    return !close;
}

/* ================= w-sec item 72: the timeout sweep ======================
 * A request holding its head open past ALECTO_HTTP_HDR_TIMEOUT_MS (the
 * slowloris shape) or its body past ALECTO_HTTP_BODY_TIMEOUT_MS answers
 * 408 and closes; an idle keep-alive past ALECTO_HTTP_IDLE_TIMEOUT_MS
 * reaps silently. The lazy clocks keep the semantics simple: t_req starts
 * at the first byte of an in-flight request, t_body at the first
 * observation of a body-phase parser state. */
static void dos_sweep(AHttpServer* s, u64 now){
    if (!s->dos.hdr_ms && !s->dos.body_ms && !s->dos.idle_ms) return;
    for (u32 i = 0; i < s->n_sess; i++){
        ASess* q = &s->sess[i];
        if (q->dead) continue;
        /* in-flight: a request head/body is being assembled, or — with
         * the header window armed — the session holds a first request
         * that never arrived (t_req starts at accept; the slowloris
         * silent-socket class). t_req == 0 means the last request
         * COMPLETED: those are the idle-reaper's, not the 408s */
        int inflight = (q->p && (q->p->state != 0 || q->p->alen != 0)) ||
                       (s->dos.hdr_ms && q->t_req_us);
        if (inflight){
            /* ST_LINE=0, ST_HDR=1: head phase; ST_BODY(2)..ST_TRAILER(6):
             * body phase (the enum's own order — the parser's states) */
            int body = (q->p->state >= 2);
            if (body && !q->t_body_us) q->t_body_us = now;
            if (!q->t_req_us) q->t_req_us = now;
            u64 t0 = body ? q->t_body_us : q->t_req_us;
            u32 lim = body ? s->dos.body_ms : s->dos.hdr_ms;
            if (!lim || !t0) continue;
            if (now - t0 > (u64)lim * 1000ull){
                sess_out(s, q, 408, NULL, 0, NULL, 0, 0, 0);
                q->close_after = 1;
                a_audit_event_default(A_AUDIT_DENIAL, 0, 0, now,
                                     body ? "body receive timeout"
                                          : "head receive timeout");
            }
        } else if (s->dos.idle_ms && q->t_last_us &&
                   now - q->t_last_us > (u64)s->dos.idle_ms * 1000ull){
            q->dead = 1;
        }
    }
}

/* ---- flat-JSON row body scan: {"id":..,"val":..} ---- */
static int json_num_field(const u8* b, u32 n, const char* key, u64* out){
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    u32 pl = (u32)strlen(pat);
    /* v2.1.2 (bug-hunt net-query-22): i + pl == n is a legal position —
     * the quoted key occupying the buffer's last pl bytes. All reads past
     * the pattern are guarded by j < n below. */
    for (u32 i = 0; i + pl <= n; i++){
        if (memcmp(b + i, pat, pl)) continue;
        u32 j = i + pl;
        while (j < n && (b[j] == ' ' || b[j] == ':')) j++;
        int quoted = 0;
        if (j < n && b[j] == '"'){ quoted = 1; j++; }
        u32 ds = j;
        while (j < n && b[j] >= '0' && b[j] <= '9') j++;
        if (j == ds) return A_ERR_CORRUPT;          /* key found, no number */
        if (quoted){
            if (j >= n || b[j] != '"') return A_ERR_CORRUPT;
        } else if (j < n && b[j] != ',' && b[j] != '}' && b[j] != ' '){
            return A_ERR_CORRUPT;
        }
        return dec_u64((const char*)b + ds, j - ds, out) == A_OK
               ? A_OK : A_ERR_CORRUPT;
    }
    return A_ERR_NOTFOUND;
}

static int json_has_field(const u8* b, u32 n, const char* key){
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    return memmem(b, n, pat, strlen(pat)) != NULL;
}

/* ---- auto-CRUD handlers ---- */
typedef struct ListCtx {
    SBuf b;
    const char* tname;
    u64 band;
    int pending;        /* a row was already emitted (comma needed next) */
    int err;
} ListCtx;

static int list_row(void* ctx, u64 k, u64 v){
    ListCtx* c = (ListCtx*)ctx;
    char ks[24], vs[24];
    u32 kn = u64_dec(k - c->band, ks);
    u32 vn = u64_dec(v, vs);
    if (c->pending) sb_str(&c->b, ",");
    c->pending = 1;
    sb_str(&c->b, "{\"id\":\"");
    sb_put(&c->b, ks, kn);
    sb_str(&c->b, "\",\"val\":\"");
    sb_put(&c->b, vs, vn);
    sb_str(&c->b, "\"}");
    return 0;
}

static const char* json_ct = "Content-Type: application/json";

/* ---- alpha wave-3: the JSON error envelope (the agent contract) ---------
 * Every user-facing REST failure responds with the error system's
 * structured form: {"error":{id, severity, sqlstate, message, detail?,
 * hint?, position?, suggestion?, fix, retry, context_chain?}}. The
 * status code stays the REST surface's own; the body carries the
 * stable identity, the retry class and the fix. The caller RAISES the
 * slot first (a_err_set/set_msg/set_detail); this renders it. */
static int sess_err_json(AHttpServer* s, ASess* q, u32 status,
                         int head_only, int keep){
    char body[2048];
    AErr* a = a_err_last();
    /* 0.0.2 item-58 Δ8: the correlation law — the request's X-Request-Id
     * echoes into the record while the dispatch window still holds the
     * header block; client logs join server logs. Only when the client
     * sent one (byte-identity otherwise). */
    if (a && a->err_id){
        const char* rid = a_httpx_req_header(g_cur_req, "X-Request-Id");
        if (rid && rid[0]) a_err_set_request_id(rid);
        /* Δ6: the fold — the same (id x fingerprint) registry the
         * pgwire boundary notes into; HTTP errors carry no SQL text so
         * the fingerprint stays 0 (documented) */
        a_err_stats_note(a->err_id,
                         a->fingerprint_set ? a->fingerprint : 0,
                         mono_us());
    }
    u32 n = (a && a->err_id)
              ? a_err_render_json(a, NULL, body, (u32)sizeof body) : 0;
    if (!n || n == (u32)A_ERR_TOOBIG || n == (u32)A_ERR_IO){
        /* 0.0.2 item-58 Δ3 (the ORA-600 prohibition): the handler
         * broke its contract — it answered failure with no error
         * record. The never-fail envelope still goes out, but it now
         * carries the enumerated id (E0033), not an anonymous string;
         * the full context stays in the server-side debug log. */
        a_err_clear();
        a = a_err_set(A_EID_HANDLER_FAILED, NULL);
        n = a ? a_err_render_json(a, NULL, body, (u32)sizeof body) : 0;
        if (!n || n == (u32)A_ERR_TOOBIG || n == (u32)A_ERR_IO){
            const char* fb = "{\"error\":{\"id\":\"ALECTO-E0033\","
                "\"message\":\"query handler failed\"}}";
            u32 fl = (u32)strlen(fb);
            if (fl >= sizeof body) fl = sizeof body - 1;
            memcpy(body, fb, fl + 1);
            n = fl;
        }
    }
    return sess_out(s, q, status, &json_ct, 1, body, n, head_only, keep);
}

static int crud_list(AHttpServer* s, ASess* q, u32 ti,
                     int keep, int head_only){
    ListCtx c = {0};
    c.tname = s->tabs[ti].name;
    c.band  = s->tabs[ti].band;
    sb_str(&c.b, "{\"");
    sb_str(&c.b, c.tname);
    sb_str(&c.b, "\":[");
    u64 lo = c.band;
    u64 hi = c.band | 0xFFFFFFFFFFull;
    int rc = a_db_scan(a_node_db(s->node), lo, hi, 0, list_row, &c);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){
        free(c.b.p);
        a_err_set(a_err_cat_by_rc(rc)->id, NULL);
        a_err_set_detail("the table scan failed while listing \"%s\"",
                        s->tabs[ti].name);
        return sess_err_json(s, q, 500, head_only, keep);
    }
    sb_str(&c.b, "]}");
    int r = sess_out(s, q, 200, &json_ct, 1, c.b.p, c.b.len, head_only, keep);
    free(c.b.p);
    return r;
}

static int crud_get_one(AHttpServer* s, ASess* q, u32 ti, u64 id, int keep,
                        int head_only){
    u64 v = 0;
    SBuf b = {0};
    int rc = a_db_get(a_node_db(s->node), s->tabs[ti].band | id, &v, 0);
    if (rc != A_OK){
        a_err_set(A_EID_NO_DATA, NULL);
        a_err_set_detail("no row with key %llu in table \"%s\"",
                         (unsigned long long)id, s->tabs[ti].name);
        a_err_set_object(NULL, s->tabs[ti].name, NULL, NULL, NULL);
        return sess_err_json(s, q, 404, head_only, keep);
    }
    sb_str(&b, "{\"id\":\"");
    sb_u64(&b, id);
    sb_str(&b, "\",\"val\":\"");
    sb_u64(&b, v);
    sb_str(&b, "\"}");
    int r = sess_out(s, q, 200, &json_ct, 1, b.p, b.len, head_only, keep);
    free(b.p);
    return r;
}

/* auto-CRUD submits are LOCAL client submissions: a callback is mandatory —
 * with cb == NULL the node routes the response over the transport to the
 * CLIENT ID as a node id (send_client_rsp), which no harness understands */
static void http_cli_sink(void* ctx, const ARMsg* rsp){
    (void)ctx; (void)rsp;
}

static int crud_post(AHttpServer* s, ASess* q, u32 ti, u64 id,
                     const AHttpReq* req, int keep){
    u64 val = 0;
    int rc = json_num_field(req->body, req->body_len, "val", &val);
    if (rc != A_OK){
        a_err_set(A_EID_INVALID_TEXT, NULL);
        a_err_set_detail("the request body needs a \"val\" integer field");
        return sess_err_json(s, q, 400, 0, keep);
    }
    if (json_has_field(req->body, req->body_len, "id")){
        u64 bid = 0;
        if (json_num_field(req->body, req->body_len, "id", &bid) != A_OK ||
            bid != id){
            a_err_set(A_EID_INVALID_TEXT, NULL);
            a_err_set_detail("the body's \"id\" (%llu when present) must "
                            "match the URL's %llu",
                            (unsigned long long)bid,
                            (unsigned long long)id);
            return sess_err_json(s, q, 400, 0, keep);
        }
    }
    rc = a_node_client_submit(s->node, A_HTTP_CLIENT_ID, ++g_http_req,
                              CL_OP_PUT, s->tabs[ti].band | id, val,
                              NULL, http_cli_sink, NULL);
    if (rc == A_ERR_BUSY){
        a_err_set(A_EID_SERIALIZATION_FAILURE, NULL);
        a_err_set_detail("the node's client path is busy; the row was not "
                        "submitted");
        return sess_err_json(s, q, 503, 0, keep);
    }
    if (rc != A_OK){
        a_err_set(a_err_cat_by_rc(rc)->id, NULL);
        a_err_set_detail("the submit failed on the node's client path");
        return sess_err_json(s, q, 500, 0, keep);
    }
    return sess_out(s, q, 201, NULL, 0, NULL, 0, 0, keep);
}

/* 0.0.2 item-58 Δ12: the batch endpoint. POST /<table> with a JSON
 * array of row objects: every row submits through the replicated
 * client path, every row-level failure answers at once (per-item
 * index + the full error record), and the partial-success flag rides
 * the body. Rows cap at 1024 per request (E0010 beyond — the
 * admission-budget law, loudly). The single-row surface is untouched.
 *
 * Shape: {"inserted":N[,"partial":true][,"errors":[{"index":i,
 * "error":{...}},...]]} — the errors array and the partial flag appear
 * only when a row failed (byte-identity on the all-good answer). */
static int crud_post_batch(AHttpServer* s, ASess* q, u32 ti,
                           const AHttpReq* req, int keep){
    const char* b = (const char*)req->body;
    u32 bl = req->body_len;
    if (!b || bl < 2 || b[0] != '['){
        a_err_set(A_EID_INVALID_TEXT, NULL);
        a_err_set_detail("the batch body must be a JSON array of row "
                        "objects");
        return sess_err_json(s, q, 400, 0, keep);
    }
    SBuf out = {0};
    u32 inserted = 0, nerr = 0;
    u32 i = 1;                        /* past '[' */
    u32 index = 0;
    while (i < bl){
        while (i < bl && (b[i] == ' ' || b[i] == ',' || b[i] == '\n' ||
                          b[i] == '\r' || b[i] == '\t'))
            i++;
        if (i >= bl || b[i] == ']') break;
        if (b[i] != '{'){
            free(out.p);
            a_err_set(A_EID_INVALID_TEXT, NULL);
            a_err_set_detail("the batch body's element %u is not an "
                            "object", index);
            return sess_err_json(s, q, 400, 0, keep);
        }
        if (index >= 1024){
            free(out.p);
            a_err_set(A_EID_INSUFFICIENT_RESOURCES, NULL);
            a_err_set_detail("the batch exceeds 1024 rows; split the "
                            "request");
            return sess_err_json(s, q, 400, 0, keep);
        }
        /* the object's slice runs to its matching close brace */
        u32 j = i + 1, depth = 1;
        while (j < bl && depth){
            if (b[j] == '{') depth++;
            else if (b[j] == '}') depth--;
            else if (b[j] == '"'){
                j++;
                while (j < bl && b[j] != '"'){
                    if (b[j] == '\\' && j + 1 < bl) j++;
                    j++;
                }
            }
            j++;
        }
        u64 rid = 0, val = 0;
        int ok = json_num_field((const u8*)(b + i), j - i, "id", &rid) == A_OK
                 && rid <= 0xFFFFFFFFFFull
                 && json_num_field((const u8*)(b + i), j - i, "val",
                                   &val) == A_OK;
        if (ok){
            int rc = a_node_client_submit(s->node, A_HTTP_CLIENT_ID,
                                          ++g_http_req, CL_OP_PUT,
                                          s->tabs[ti].band | rid, val,
                                          NULL, http_cli_sink, NULL);
            if (rc == A_OK){
                inserted++;
            } else {
                ok = 0;
                if (rc == A_ERR_BUSY)
                    a_err_set(A_EID_SERIALIZATION_FAILURE, NULL);
                else
                    a_err_set(a_err_cat_by_rc(rc)->id, NULL);
                a_err_set_detail("the batch row %u failed on the node's "
                                "client path", index);
            }
        } else {
            a_err_set(A_EID_INVALID_TEXT, NULL);
            a_err_set_detail("the batch row %u needs decimal \"id\" and "
                            "\"val\" fields", index);
        }
        if (!ok){
            char eb[1024];
            u32 en = a_err_render_json(a_err_last(), NULL, eb, sizeof eb);
            if (nerr == 0)
                sb_str(&out, "\"errors\":[");
            else
                sb_str(&out, ",");
            sb_str(&out, "{\"index\":");
            sb_u64(&out, index);
            sb_str(&out, ",\"error\":");
            /* nest the record's INNER object: strip the
             * {"error": envelope head (9 bytes) and the envelope's
             * closing brace — {"index":i,"error":{...}} */
            if (en > 10 && en != (u32)A_ERR_TOOBIG)
                sb_put(&out, eb + 9, en - 10);
            else
                sb_str(&out, "{}");
            sb_str(&out, "}");
            nerr++;
        }
        index++;
        i = j;
    }
    SBuf body = {0};
    char pre[32];
    snprintf(pre, sizeof pre, "{\"inserted\":%u", inserted);
    sb_str(&body, pre);
    if (nerr){
        sb_str(&body, ",\"partial\":true,");
        if (out.len) sb_put(&body, out.p, out.len);
        sb_str(&body, "]}");
    } else {
        sb_str(&body, "}");
    }
    free(out.p);
    int r = sess_out(s, q, nerr ? 200 : 201, &json_ct, 1, body.p, body.len,
                     0, keep);
    free(body.p);
    return r;
}

static int crud_delete(AHttpServer* s, ASess* q, u32 ti, u64 id, int keep){
    u64 v = 0;
    if (a_db_get(a_node_db(s->node), s->tabs[ti].band | id, &v, 0) != A_OK){
        a_err_set(A_EID_NO_DATA, NULL);
        a_err_set_detail("no row with key %llu in table \"%s\"",
                         (unsigned long long)id, s->tabs[ti].name);
        a_err_set_object(NULL, s->tabs[ti].name, NULL, NULL, NULL);
        return sess_err_json(s, q, 404, 0, keep);
    }
    int rc = a_node_client_submit(s->node, A_HTTP_CLIENT_ID, ++g_http_req,
                                  CL_OP_DEL, s->tabs[ti].band | id, 0,
                                  NULL, http_cli_sink, NULL);
    if (rc == A_ERR_BUSY){
        a_err_set(A_EID_SERIALIZATION_FAILURE, NULL);
        a_err_set_detail("the node's client path is busy; the delete was "
                        "not submitted");
        return sess_err_json(s, q, 503, 0, keep);
    }
    if (rc != A_OK){
        a_err_set(a_err_cat_by_rc(rc)->id, NULL);
        a_err_set_detail("the delete failed on the node's client path");
        return sess_err_json(s, q, 500, 0, keep);
    }
    return sess_out(s, q, 200, NULL, 0, NULL, 0, 0, keep);
}

/* dispatch: returns 1 when the session was taken over (ws), else 0 */
static int dispatch(AHttpServer* s, ASess* q, AHttpReq* req){
    g_http_requests++;
    g_cur_req = req;
    g_cur_parser = q->p;
    int keep = req_keep_alive(req);
    /* the path's leading segment, kept at function scope so the
     * not-found fall-through can name the offender (wave-3) */
    char name[A_NAME_MAX];

    /* (1) websocket upgrade */
    if (req->method == 0){
        const char* up = a_httpx_req_header(req, "Upgrade");
        if (getenv("WSDBG"))
            fprintf(stderr, "[dbg] upgrade: path=%s up=%s ver=%d\n",
                    req->path, up ? up : "(null)", a_httpx_req_version(req));
        if (up && strcasestr(up, "websocket")){
            if (s->upfn){
                int idx = (int)(q - s->sess);
                s->upfn(s->upctx, q->fd, req);   /* fd ownership moves */
                g_cur_req = NULL;
                g_cur_parser = NULL;
                sess_taken_idx(s, (u32)idx);      /* q is now stale */
                return 1;
            }
            sess_out(s, q, 426, NULL, 0, NULL, 0, 0, 0);
            q->close_after = 1;
            g_cur_req = NULL;
            g_cur_parser = NULL;
            return 0;
        }
    }

    /* (2) custom routes, longest prefix first */
    int best = -1;
    u32 best_len = 0;
    for (u32 i = 0; i < s->n_routes; i++){
        u32 l = (u32)strlen(s->routes[i].prefix);
        if (!strncmp(req->path, s->routes[i].prefix, l) && l >= best_len){
            best = (int)i;
            best_len = l;
        }
    }
    if (best >= 0){
        int rc = s->routes[best].fn(s->routes[best].ctx, req, (u32)q->fd);
        if (rc == 0){
            if (!keep) q->close_after = 1;   /* route honored the request */
        } else if (rc > 99 && rc < 1000){
            sess_out(s, q, (u32)rc, NULL, 0, NULL, 0, 0, keep);
        } else {
            sess_out(s, q, 500, NULL, 0, NULL, 0, 0, 0);
            q->close_after = 1;
        }
        g_cur_req = NULL;
        g_cur_parser = NULL;
        return 0;
    }

    /* (3) auto-CRUD: /<table> and /<table>/<id> */
    if (req->path[0] == '/'){
        u32 ni = 1, nl = 0;
        while (req->path[ni] && req->path[ni] != '/'){
            if (nl + 1 >= sizeof name){ name[nl] = 0; goto notfound; }
            name[nl++] = req->path[ni++];
        }
        name[nl] = 0;
        u32 ti = 0;
        while (ti < s->n_tabs && strcmp(s->tabs[ti].name, name)) ti++;
        if (ti < s->n_tabs){
            const char* ids = req->path[ni] == '/' ? req->path + ni + 1 : NULL;
            int head_only = (req->method == 5);
            u8 m = head_only ? 0 : req->method;
            if (!ids && (m == 0 || m == 5)){
                crud_list(s, q, ti, keep, head_only);
            } else if (!ids && m == 1){
                /* 0.0.2 item-58 Δ12: the batch endpoint — POST
                 * /<table> with a JSON array of {"id","val"} rows:
                 * every row submits, every row-level failure answers
                 * at once with its index; the partial-success flag
                 * rides the body (pgwire stays one-at-a-time — the
                 * protocol law unchanged). */
                crud_post_batch(s, q, ti, req, keep);
            } else if (ids && (m == 0 || m == 1 || m == 4 || m == 5)){
                u64 id = 0;
                if (dec_u64(ids, (u32)strlen(ids), &id) != A_OK ||
                    id > 0xFFFFFFFFFFull){
                    a_err_set(A_EID_INVALID_TEXT, NULL);
                    a_err_set_detail("the path segment \"%s\" is not a "
                                    "row key (a decimal integer)",
                                    ids);
                    sess_err_json(s, q, 400, 0, keep);
                } else if (m == 0 || m == 5){
                    crud_get_one(s, q, ti, id, keep, head_only);
                } else if (m == 1){
                    crud_post(s, q, ti, id, req, keep);
                } else {
                    crud_delete(s, q, ti, id, keep);
                }
            } else {
                a_err_set(A_EID_FEATURE_NOT_SUPPORTED, NULL);
                a_err_set_detail("the method is not allowed on this "
                                "resource");
                sess_err_json(s, q, 405, 0, keep);
            }
            g_cur_req = NULL;
            g_cur_parser = NULL;
            return 0;
        }
    }

notfound:
    /* (4) not found — the path's leading segment is neither a table
     * nor a route: E0005 with the served tables as did-you-mean
     * candidates (the snapshot's own list — no catalog round trip) */
    a_err_set(A_EID_RELATION_NOT_FOUND, name[0] ? name : NULL);
    if (!name[0])
        a_err_set_detail("the path is not a route or a served table");
    {
        const char* cands[A_HTTP_MAX_TABLES];
        u32 n = s->n_tabs < A_HTTP_MAX_TABLES ? s->n_tabs : A_HTTP_MAX_TABLES;
        for (u32 i = 0; i < n; i++) cands[i] = s->tabs[i].name;
        (void)a_err_suggest(name, "table", cands, n);
    }
    sess_err_json(s, q, 404, 0, keep);
    g_cur_req = NULL;
    g_cur_parser = NULL;
    return 0;
}

/* ---- ALPHA C2: /health + /metrics (the operability routes) -----------
 * Rendered from the live counters; the exact accessors sys.stats/
 * sys.txns/sys.gc document (include/catalog.h) so SQL and Prometheus
 * can never disagree. The daemon monitor supplies the pieces only the
 * daemon loop can see (boot time, per-group commit clocks, its own
 * counters); with no monitor registered the derived gauges degrade to
 * their honest static answers (documented per field).
 */

u64 g_http_requests;      /* every request that reached dispatch (all routes) */

/* write the serialized response to the loopback fd; partial-write safe
 * (the pump leaves fds O_NONBLOCK; a full socket parks until the next
 * sweep would be wrong for a route — bound the wait instead and fail
 * loud, which closes the session per the route contract) */
static int route_write_all(int fd, const u8* buf, u32 n){
    u32 off = 0;
    int spin = 0;
    while (off < n){
        ssize_t w = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w > 0){ off += (u32)w; spin = 0; continue; }
        if (w < 0 && (errno == EINTR)) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
            if (++spin > 250) return A_ERR_IO;      /* ~250ms ceiling */
            struct pollfd pf = { fd, POLLOUT, 0 };
            poll(&pf, 1, 1);
            continue;
        }
        return A_ERR_IO;
    }
    return A_OK;
}

/* serialize status + headers + body and push it; HEAD suppresses the
 * body bytes but keeps the true Content-Length (RFC 7231 §4.3.2) */
static int route_respond(int fd, u32 status, const char* ct,
                         const u8* body, u32 blen, int head_only){
    const char* hdrs[1] = { ct };
    u8 buf[16384];
    u32 cap = sizeof buf;
    u32 n = a_http_response(status, hdrs, 1, body, blen, buf, cap);
    if (n == (u32)A_ERR_TOOBIG || n == (u32)A_ERR_IO) return A_ERR_IO;
    if (head_only && blen){
        /* the serializer appends the body last — cut at head boundary */
        n -= blen;
    }
    return route_write_all(fd, buf, n);
}

/* leader of ALL local groups (single-writer answer for a sharded node);
 * no monitor -> group 0 only (n_groups is a daemon-side fact) */
static int ops_leader_of_all(ANode* node, u32 n_groups){
    if (!node) return 0;
    u32 n = (n_groups && n_groups <= A_MAX_GROUPS) ? n_groups : 1;
    for (u32 g = 0; g < n; g++)
        if (!a_node_is_leader_of(node, g)) return 0;
    return 1;
}

/* sys.stats' documented hit-rate derivation (include/catalog.h):
 * 100*ra_hits/(ra_hits+loads) over the pool's observable reference
 * outcomes — identical numbers on the wire and in SQL */
static u32 ops_pool_hit_pct(APool* p){
    u64 hits = a_pool_stat_ra_hits(p), loads = a_pool_stat_load(p);
    u64 tot = hits + loads;
    return tot ? (u32)(hits * 100 / tot) : 0;
}

static int route_health(void* ctx, const AHttpReq* req, u32 fd){
    AHttpServer* s = (AHttpServer*)ctx;
    ANode* node = a_httpx_node(s);
    ADb* db = node ? a_node_db(node) : NULL;
    APool* pool = db ? a_db_tree(db)->pool : NULL;
    AOpsMon* mon = a_ops_mon();

    /* age of the oldest committed-but-unapplied prefix, in ms (the
     * steady state is 0: apply runs inside the same tick as commit —
     * a persistent nonzero means the apply loop is starving) */
    u64 lag_ms = 0;
    if (mon && node){
        u64 now = a_ops_mon_now_wall_us();
        for (u32 g = 0; g < mon->n_groups && g < A_MAX_GROUPS; g++){
            if (a_node_group_commit(node, g) > a_node_group_applied(node, g)){
                u64 t = mon->last_commit_us[g]
                       ? (now - mon->last_commit_us[g]) / 1000ull : 0;
                if (t > lag_ms) lag_ms = t;
            }
        }
    }
    int leader = ops_leader_of_all(node, mon ? mon->n_groups : 0);
    /* degraded = the fail-stop poison flag, or corruption RISING past the
     * boot baseline (a fresh node's blank meta slots read as CRC misses
     * by design — the baseline keeps "ok" the honest first-boot answer).
     * No monitor registered (embedder): poison-only; corruption trending
     * is a /metrics fact. */
    int degraded = (node && a_node_poisoned(node)) ||
                   (mon && db && a_db_corruptions(db) > mon->corrupt_base);
    u32 hit = pool ? ops_pool_hit_pct(pool) : 0;
    /* Δ10: the causes mirror into the body — the header on every
     * response, the array here; absent when healthy (the four-field
     * law holds byte-identical on the healthy battery) */
    char causes[2][24];
    u32 ncauses = http_degraded_causes(node, causes);

    char body[256];
    int n;
    if (ncauses){
        char arr[80];
        u32 al = (u32)snprintf(arr, sizeof arr, "\"%s\"", causes[0]);
        for (u32 i = 1; i < ncauses; i++)
            al += (u32)snprintf(arr + al, sizeof arr - al,
                                ",\"%s\"", causes[i]);
        n = snprintf(body, sizeof body,
            "{\"status\":\"%s\",\"leader\":%s,"
            "\"commit_lag_ms\":%llu,\"pool_hit_rate\":%u,"
            "\"degraded\":[%s]}",
            degraded ? "degraded" : "ok", leader ? "true" : "false",
            (unsigned long long)lag_ms, hit, arr);
    } else {
        n = snprintf(body, sizeof body,
            "{\"status\":\"%s\",\"leader\":%s,"
            "\"commit_lag_ms\":%llu,\"pool_hit_rate\":%u}",
            degraded ? "degraded" : "ok", leader ? "true" : "false",
            (unsigned long long)lag_ms, hit);
    }
    if (n < 0 || (u32)n >= sizeof body) return -1;
    return route_respond((int)fd, 200, json_ct,
                         (const u8*)body, (u32)n, req->method == 5) == A_OK
           ? 0 : -1;
}

/* Prometheus text exposition (hand-rolled — scope note 4): one
 * 'name{label="v"} number' per line; # TYPE carries the family kind. */
static void met_line(SBuf* b, const char* name, const char* type,
                     const char* labels, u64 v){
    if (type){
        sb_str(b, "# TYPE ");
        sb_str(b, name);
        sb_str(b, " ");
        sb_str(b, type);
        sb_str(b, "\n");
    }
    sb_str(b, name);
    if (labels){ sb_str(b, "{"); sb_str(b, labels); sb_str(b, "}"); }
    sb_str(b, " ");
    sb_u64(b, v);
    sb_str(b, "\n");
}

static void met_line_f(SBuf* b, const char* name, const char* type,
                       const char* labels, const char* fmt, ...){
    char v[32];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(v, sizeof v, fmt, ap);
    va_end(ap);
    if (type){ sb_str(b, "# TYPE "); sb_str(b, name); sb_str(b, " ");
               sb_str(b, type); sb_str(b, "\n"); }
    sb_str(b, name);
    if (labels){ sb_str(b, "{"); sb_str(b, labels); sb_str(b, "}"); }
    sb_str(b, " ");
    sb_str(b, v);
    sb_str(b, "\n");
}

/* 0.0.2 item 57 + Δ14: /events — the OTel-semantic event lines
 * (newest first; error rows carry error.type per the convention;
 * the ring is bounded at 64 in-process). */
static int route_events(void* ctx, const AHttpReq* req, u32 fd){
    (void)ctx;
    AErrEvent ev[32];
    u32 nev = a_err_events(ev, 32);
    SBuf b = {0};
    for (u32 i = 0; i < nev; i++){
        char idstr[16];
        a_err_id_str(ev[i].id, idstr);
        sb_str(&b, "{\"name\":\"alecto.error\"");
        sb_str(&b, ",\"time_unix_nano\":");
        sb_u64(&b, ev[i].now_us * 1000ull);
        sb_str(&b, ",\"attributes\":{\"error.type\":\"");
        sb_str(&b, idstr);
        sb_str(&b, "\"");
        if (ev[i].session_id){
            sb_str(&b, ",\"session.id\":");
            sb_u64(&b, ev[i].session_id);
        }
        if (ev[i].request_id[0]){
            sb_str(&b, ",\"http.request_id\":\"");
            sb_str(&b, ev[i].request_id);
            sb_str(&b, "\"");
        }
        if (ev[i].fingerprint){
            sb_str(&b, ",\"query.fingerprint\":");
            sb_u64(&b, ev[i].fingerprint);
        }
        sb_str(&b, "}}\n");
    }
    if (!b.p){
        static const u8 empty[] = "{\"events\":[]}\n";
        return route_respond((int)fd, 200, json_ct, empty,
                            (u32)sizeof empty - 1, req->method == 5)
               == A_OK ? 0 : -1;
    }
    int r = route_respond((int)fd, 200, json_ct, b.p, b.len,
                          req->method == 5);
    free(b.p);
    return r == A_OK ? 0 : -1;
}

/* 0.0.2 item 60: the agent discovery endpoint — the machine-readable
 * map an agent boots from: the served tables (with their columns), the
 * routes, the sys views, and the error registry's location. One round
 * trip replaces the docs crawl. */
static int route_agent_discovery(void* ctx, const AHttpReq* req, u32 fd){
    AHttpServer* s = (AHttpServer*)ctx;
    SBuf b = {0};
    sb_str(&b, "{\"version\":\"0.0.2\",\"protocol\":{\"pgwire\":3,"
        "\"http\":\"1.1\"}");
    /* the routes */
    sb_str(&b, ",\"routes\":[");
    for (u32 i = 0; i < s->n_routes; i++){
        if (i) sb_str(&b, ",");
        sb_str(&b, "\"");
        sb_str(&b, s->routes[i].prefix);
        sb_str(&b, "\"");
    }
    sb_str(&b, "],\"reserved\":[\"/health\",\"/metrics\",\"/events\","
        "\"/agent/discovery\"]");
    /* the served tables + columns (the auto-CRUD snapshot) */
    sb_str(&b, ",\"tables\":[");
    for (u32 t = 0; t < s->n_tabs; t++){
        if (t) sb_str(&b, ",");
        sb_str(&b, "{\"name\":\"");
        sb_str(&b, s->tabs[t].name);
        sb_str(&b, "\",\"rest\":\"/");
        sb_str(&b, s->tabs[t].name);
        sb_str(&b, "\"}");
    }
    sb_str(&b, "]");
    /* the error registry + the live views (the agent's fix contract) */
    sb_str(&b, ",\"errors\":{\"registry\":\"errors.json\","
        "\"reference\":\"docs/reference/ERRORS.md\","
        "\"retry_taxonomy\":[\"never\",\"retry_same\",\"wait\","
        "\"correct_state\",\"probe\"]}");
    sb_str(&b, ",\"views\":[\"sys_submits\",\"sys_error_stats\","
        "\"information_schema_tables\",\"information_schema_columns\","
        "\"information_schema_schemata\"]");
    sb_str(&b, "}");
    int r = route_respond((int)fd, 200, json_ct, b.p, b.len,
                          req->method == 5);
    free(b.p);
    return r == A_OK ? 0 : -1;
}

static int route_metrics(void* ctx, const AHttpReq* req, u32 fd){
    AHttpServer* s = (AHttpServer*)ctx;
    ANode* node = a_httpx_node(s);
    AEnv* env = a_httpx_env(s);
    ADb* db = node ? a_node_db(node) : NULL;
    APool* pool = db ? a_db_tree(db)->pool : NULL;
    AOpsMon* mon = a_ops_mon();
    u64 now_mono = mono_us();

    SBuf b = {0};
    sb_str(&b, "# Alecto metrics (Prometheus text; hand-rolled emitter)\n");

    met_line(&b, "alecto_up", "gauge", NULL, 1);
    if (mon)
        met_line_f(&b, "alecto_uptime_seconds", "gauge", NULL, "%llu.%03llu",
            (unsigned long long)((now_mono - mon->boot_mono_us) / 1000000ull),
            (unsigned long long)(((now_mono - mon->boot_mono_us) / 1000ull) % 1000ull));
    met_line(&b, "alecto_http_requests_total", "counter", NULL, g_http_requests);

    /* 0.0.2 item-58 Δ7 (fault-class attribution): per-id error totals
     * tagged client|server|mixed — server_error_rate becomes an honest
     * SLI separated from client noise (user typos don't burn the
     * reliability budget). Only ids that have fired render (a fresh
     * node carries no zero rows). */
    {
        char lbl[64];
        char idstr[16];
        AErrEvent last_ev[1];
        u32 nlast = a_err_events(last_ev, 1);
        for (u32 id = 1; id < A_EID_MAX; id++){
            u64 tot = a_err_stats_total(id);
            if (!tot) continue;
            const AErrCat* c = a_err_cat(id);
            if (!c) continue;
            a_err_id_str(id, idstr);
            snprintf(lbl, sizeof lbl, "id=\"%s\",fault_class=\"%s\"",
                     idstr, a_err_fault_class_str(c->fault_class));
            /* 0.0.2 item 57: OpenMetrics exemplars — the last raise's
             * correlation ids ride the counter line as the exemplar
             * (trace_id maps to the session; the knob keeps the
             * default exposition byte-identical) */
            if (getenv("ALECTO_EXEMPLARS") && nlast &&
                last_ev[0].id == id &&
                (last_ev[0].session_id || last_ev[0].request_id[0])){
                /* the exemplar's trace_id: the pgwire session or the
                 * http request-id — either surface's correlation (Δ8's
                 * two-arm law) */
                char ex[160];
                if (last_ev[0].session_id)
                    snprintf(ex, sizeof ex,
                             " # {trace_id=\"%llu\",seq=\"%llu\"} %llu",
                             (unsigned long long)last_ev[0].session_id,
                             (unsigned long long)last_ev[0].request_seq,
                             (unsigned long long)tot);
                else
                    snprintf(ex, sizeof ex,
                             " # {trace_id=\"%s\"} %llu",
                             last_ev[0].request_id,
                             (unsigned long long)tot);
                char line[320];
                snprintf(line, sizeof line,
                         "alecto_errors_total{%s} %llu%s\n",
                         lbl, (unsigned long long)tot, ex);
                sb_str(&b, line);
            } else {
                met_line(&b, "alecto_errors_total", "counter", lbl, tot);
            }
        }
    }

    /* sys.stats (same accessors the SQL view renders) */
    if (pool){
        met_line(&b, "alecto_pool_hit_rate_pct", "gauge", NULL,
                 ops_pool_hit_pct(pool));
        met_line(&b, "alecto_pool_evictions_total", "counter", NULL,
                 a_pool_stat_evict(pool));
        met_line(&b, "alecto_pool_loads_total", "counter", NULL,
                 a_pool_stat_load(pool));
        met_line(&b, "alecto_pool_readahead_hits_total", "counter", NULL,
                 a_pool_stat_ra_hits(pool));
        met_line(&b, "alecto_pool_readahead_loads_total", "counter", NULL,
                 a_pool_stat_ra_loads(pool));
        met_line(&b, "alecto_pool_slots", "gauge", NULL, a_pool_slots(pool));
        met_line(&b, "alecto_pool_alloc_top_blocks", "gauge", NULL,
                 a_pool_alloc_top(pool));
        /* B2's kin auto-tune surfaces (pool.c's law block names these):
         * the adjustment count, the controller's current kin, and its
         * EWMA state in permille. */
        met_line(&b, "alecto_pool_tune_steps_total", "counter", NULL,
                 a_pool_at_steps(pool));
        met_line(&b, "alecto_pool_kin_pages", "gauge", NULL,
                 a_pool_get_kin(pool));
        met_line(&b, "alecto_pool_kin_ewma_permille", "gauge", NULL,
                 a_pool_kin_ewma(pool));
    }
    if (env){
        met_line(&b, "alecto_io_reads_total", "counter", NULL, env->io.reads);
        met_line(&b, "alecto_io_writes_total", "counter", NULL, env->io.writes);
        met_line(&b, "alecto_io_flushes_total", "counter", NULL, env->io.flushes);
        met_line(&b, "alecto_io_packets_total", "counter", NULL, env->io.pkts);
    }
    if (db){
        /* own-WAL bytes; 0 in raft mode (the raft log is the WAL — the
         * same law sys.stats documents for its wal_bytes row) */
        met_line(&b, "alecto_wal_bytes", "gauge", NULL, a_db_wal_bytes(db));
        /* B1's barrier count — 0 in raft mode by the same law as
         * wal_bytes above (the raft log is the WAL there). */
        met_line(&b, "alecto_wal_flushes_total", "counter", NULL,
                 a_db_wal(db) ? a_wal_flushes(a_db_wal(db)) : 0);
        /* sys.txns */
        met_line(&b, "alecto_last_tx", "gauge", NULL, a_db_latest_tx(db));
        met_line(&b, "alecto_ver_seq", "gauge", NULL, a_debug_ver_seq(db));
        met_line(&b, "alecto_nsnaps", "gauge", NULL, a_db_nsnaps(db));
        u64 ckpt_tx = 0;
        if (a_db_load_checkpoint(db, &ckpt_tx) != A_OK) ckpt_tx = 0;
        met_line(&b, "alecto_ckpt_tx", "gauge", NULL, ckpt_tx);
        /* sys.gc — the A2 counters (the honest-gap note that sat here is
         * retired: a2 landed a_db_gc_ticks/a_db_gc_runs, and this is the
         * deferred /metrics wiring the operability agent reserved — the
         * exact names db.c's law block records). The pressure gauges
         * below stay: they are the GC observables, not duplicates. */
        met_line(&b, "alecto_gc_ticks_total", "counter", NULL,
                 a_db_gc_ticks(db));
        met_line(&b, "alecto_gc_runs_total", "counter", NULL,
                 a_db_gc_runs(db));
        met_line(&b, "alecto_freelist_blocks", "gauge", NULL,
                 a_db_freelist_n(db));
        met_line(&b, "alecto_gc_next_nsnaps", "gauge", NULL, a_db_gc_next(db));
        met_line(&b, "alecto_corruptions_total", "counter", NULL,
                 a_db_corruptions(db));
    }
    if (mon){
        met_line(&b, "alecto_checkpoints_total", "counter", NULL, mon->n_ckpt);
        met_line(&b, "alecto_diag_dumps_total", "counter", NULL,
                 mon->n_diag_dumps);
        met_line(&b, "alecto_log_reopens_total", "counter", NULL,
                 mon->n_log_reopens);
        met_line(&b, "alecto_udp_kernel_drops_total", "counter", NULL,
                 mon->kernel_drops);
        met_line(&b, "alecto_sd_watchdog_pings_total", "counter", NULL,
                 a_ops_sd_pings());
    }
    if (node){
        u32 n_groups = (mon && mon->n_groups && mon->n_groups <= A_MAX_GROUPS)
                       ? mon->n_groups : 1;
        char lbl[24];
        for (u32 g = 0; g < n_groups; g++){
            snprintf(lbl, sizeof lbl, "group=\"%u\"", g);
            met_line(&b, "alecto_raft_term", "gauge", lbl,
                     a_node_group_term(node, g));
            met_line(&b, "alecto_raft_commit_index", "gauge", lbl,
                     a_node_group_commit(node, g));
            met_line(&b, "alecto_raft_applied_index", "gauge", lbl,
                     a_node_group_applied(node, g));
            /* replication/apply lag in ENTRIES: commit - applied. The
             * health route reports its ms age; Prometheus wants the
             * gauge both schedulers can alert on. */
            u64 lag = a_node_group_commit(node, g) > a_node_group_applied(node, g)
                    ? a_node_group_commit(node, g) - a_node_group_applied(node, g)
                    : 0;
            met_line(&b, "alecto_raft_lag_entries", "gauge", lbl, lag);
            met_line(&b, "alecto_raft_leader", "gauge", lbl,
                     a_node_is_leader_of(node, g) ? 1 : 0);
            met_line(&b, "alecto_raft_leader_ready", "gauge", lbl,
                     a_node_leader_ready(node, g) ? 1 : 0);
        }
        u64 retx = 0, sent = 0, acked = 0;
        a_node_stats(node, &retx, &sent, &acked);
        met_line(&b, "alecto_raft_retransmits_total", "counter", NULL, retx);
        met_line(&b, "alecto_raft_messages_sent_total", "counter", NULL, sent);
        met_line(&b, "alecto_raft_messages_acked_total", "counter", NULL, acked);
    }

    int rc = route_respond((int)fd, 200,
        "Content-Type: text/plain; version=0.0.4; charset=utf-8",
        b.p, b.len, req->method == 5);
    free(b.p);
    return rc == A_OK ? 0 : -1;
}

/* ---- server lifecycle ---- */

AHttpServer* a_http_serve(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                          u32 max_sessions){
    if (!node || !cat || !env || !max_sessions) return NULL;
    if (max_sessions > 256) max_sessions = 256;
    int lfd = env->tcp_listen(env, port);
    if (lfd < 0) return NULL;
    a_httpx_fd_nonblock(lfd);

    AHttpServer* s = (AHttpServer*)calloc(1, sizeof *s);
    if (!s){ env->tcp_close(env, lfd); return NULL; }
    s->node = node;
    s->cat  = cat;
    s->env  = env;
    s->lfd  = lfd;
    s->port = port;
    s->sess = (ASess*)calloc(max_sessions, sizeof(ASess));
    if (!s->sess){ env->tcp_close(env, lfd); free(s); return NULL; }
    s->cap_sess = max_sessions;

    /* w-sec item 72: read the DoS knobs once per serve (the audit-knobs
     * law classifies each name; all default OFF = byte-identical) */
    s->dos.hdr_ms  = dos_knob_ms("ALECTO_HTTP_HDR_TIMEOUT_MS");
    s->dos.body_ms = dos_knob_ms("ALECTO_HTTP_BODY_TIMEOUT_MS");
    s->dos.idle_ms = dos_knob_ms("ALECTO_HTTP_IDLE_TIMEOUT_MS");
    s->dos.ip_cap  = dos_knob_cap("ALECTO_HTTP_IP_CAP");

    /* auto-CRUD route snapshot from the catalog (ids are monotonic and
     * dense up to torn/dropped attempts; a bounded id walk catches all) */
    for (u64 id = 1; id <= A_CAT_MAX_TABLES && s->n_tabs < A_HTTP_MAX_TABLES; id++){
        ATableDef d;
        if (a_catalog_get(cat, id, &d) != A_OK) continue;
        snprintf(s->tabs[s->n_tabs].name, A_NAME_MAX, "%s", d.name);
        s->tabs[s->n_tabs].id   = id;
        s->tabs[s->n_tabs].band = a_sql_band(id);
        s->n_tabs++;
    }
    /* ALPHA C2: the operability routes ride as ordinary custom routes
     * (first-registered: an embedder's same-length/later registration
     * still wins by the >= rule; "health"/"metrics" auto-CRUD names are
     * reserved — see the file header). ctx is the server itself: the
     * handlers reach node/env through the httpx accessors. */
    if (a_http_route_add(s, "/health", route_health, s) != A_OK ||
        a_http_route_add(s, "/metrics", route_metrics, s) != A_OK ||
        a_http_route_add(s, "/events", route_events, s) != A_OK ||
        a_http_route_add(s, "/agent/discovery",
                         route_agent_discovery, s) != A_OK){
        a_http_server_free(s);
        return NULL;
    }
    return s;
}

void a_http_server_free(AHttpServer* s){
    if (!s) return;
    for (u32 i = 0; i < s->n_sess; i++){
        if (s->sess[i].fd >= 0) s->env->tcp_close(s->env, s->sess[i].fd);
        a_http_parser_free(s->sess[i].p);
        free(s->sess[i].out);
    }
    if (s->lfd >= 0) s->env->tcp_close(s->env, s->lfd);
    free(s->sess);
    free(s);
}

int a_http_route_add(AHttpServer* s, const char* prefix, AHttpRouteFn fn,
                     void* ctx){
    if (!s || !prefix || !fn) return A_ERR_IO;
    if (s->n_routes >= A_HTTP_MAX_ROUTES) return A_ERR_TOOBIG;
    u32 l = (u32)strlen(prefix);
    if (l == 0 || l >= sizeof s->routes[0].prefix) return A_ERR_CORRUPT;
    if (prefix[0] != '/') return A_ERR_CORRUPT;
    snprintf(s->routes[s->n_routes].prefix, sizeof s->routes[0].prefix,
             "%s", prefix);
    s->routes[s->n_routes].fn  = fn;
    s->routes[s->n_routes].ctx = ctx;
    s->n_routes++;
    return A_OK;
}

/* ---- the pump ---- */

static void pump_accept(AHttpServer* s){
    /* drain the nonblocking backlog up to the session cap: a refused fd
     * closes immediately (the client's retry is the backpressure) */
    for (;;){
        int fd = s->env->tcp_accept(s->env, s->lfd);
        if (fd < 0) return;
        if (s->n_sess >= s->cap_sess){ s->env->tcp_close(s->env, fd); return; }
        /* w-sec item 72: the per-IP concurrent cap — the fold counts the
         * sessions this peer already holds; a new one past the cap is
         * refused before any allocation (bounded memory by construction) */
        u64 ipk = 0;
        if (s->dos.ip_cap){
            ipk = http_peer_key(fd);
            if (ipk){
                u32 same = 0;
                for (u32 i = 0; i < s->n_sess; i++)
                    if (s->sess[i].ipk == ipk) same++;
                if (same >= s->dos.ip_cap){
                    s->env->tcp_close(s->env, fd);
                    a_audit_event_default(A_AUDIT_DENIAL, 0, 0, mono_us(),
                                         "per-peer session cap");
                    continue;
                }
            }
        }
        a_httpx_fd_nonblock(fd);
        /* 0.0.2 A29: TCP_NODELAY on every accepted socket — Nagle +
         * delayed-ACK is the 40ms request/response pathology */
        {
            int one = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        }
        ASess* q = &s->sess[s->n_sess++];
        memset(q, 0, sizeof *q);
        q->fd = fd;
        q->p  = a_http_parser_new();
        if (!q->p){ s->env->tcp_close(s->env, fd); s->n_sess--; }
        /* the DoS clock state: activity starts at accept (the idle reaper
         * and the request window both measure from real time). With the
         * header window armed the FIRST request's clock starts at
         * accept — the silent-socket slowloris shape (mod_reqtimeout's
         * own semantics); completion resets it (keep-alive gaps belong
         * to the idle reaper) */
        q->t_open_us = q->t_last_us = mono_us();
        q->ipk = ipk;
        if (s->dos.hdr_ms) q->t_req_us = q->t_open_us;
    }
}

static void pump_read(AHttpServer* s, ASess* q){
    u8 buf[16384];
    for (int iter = 0; iter < 16 && !q->dead; iter++){
        struct pollfd pf = { q->fd, POLLIN, 0 };
        if (poll(&pf, 1, 0) <= 0) return;
        int r = s->env->tcp_read(s->env, q->fd, buf, sizeof buf);
        if (r == 0){ q->dead = 1; q->close_after = 1; return; }
        if (r < 0){
            struct pollfd p2 = { q->fd, POLLIN | POLLERR | POLLHUP, 0 };
            poll(&p2, 1, 0);
            if (p2.revents & (POLLERR | POLLHUP | POLLNVAL)){
                q->dead = 1;
                q->close_after = 1;
            }
            return;
        }
        /* w-sec item 72: the DoS clocks — read activity refreshes the
         * idle window and starts the request window on its first byte */
        q->t_last_us = mono_us();
        if (!q->t_req_us) q->t_req_us = q->t_last_us;
        AHttpReq req;
        int rc = a_http_parse(q->p, buf, (u32)r, &req);
        for (;;){
            if (rc == 1){
                if (dispatch(s, q, &req)){   /* taken over (ws) */
                    /* v2.1.2 (bug-hunt net-query-16): the frozen header
                     * pins body ownership on THIS caller — the upgrade
                     * hook owns only the fd, so the takeover path leaked
                     * the parsed body (a Content-Length upgrade request
                     * could leak an arbitrary-size allocation per
                     * reconnect cycle). */
                    free(req.body);
                    return;
                }
                free(req.body);
                /* w-sec item 72: the request window closes with the
                 * request (the next pipelined byte reopens it) */
                q->t_req_us = 0;
                q->t_body_us = 0;
                rc = a_http_parse(q->p, NULL, 0, &req);
            } else {
                if (rc < 0){
                    sess_out(s, q, 400, NULL, 0, NULL, 0, 0, 0);
                    q->close_after = 1;
                }
                break;
            }
        }
    }
}

static int sweep(AHttpServer* s, int timeout_ms){
    /* w-sec item 72: the DoS timeout sweep runs every pass when armed
     * (knob-off = zero cost, byte-identical — the guard is the law) */
    if (s->dos.hdr_ms || s->dos.body_ms || s->dos.idle_ms)
        dos_sweep(s, mono_us());
    struct pollfd pf[1 + 256];
    nfds_t n = 0;
    pf[n].fd = s->lfd;
    pf[n].events = POLLIN;
    pf[n].revents = 0;
    n++;
    for (u32 i = 0; i < s->n_sess; i++){
        pf[n].fd = s->sess[i].fd;
        pf[n].events = POLLIN | (s->sess[i].olen ? POLLOUT : 0);
        pf[n].revents = 0;
        n++;
    }
    /* v2.1.2 (bug-hunt net-query-15): only the sessions that were polled
     * have valid pf[] entries — pump_accept appends new fds AFTER this
     * point, and pass 1's takeover swaps the last slot mid-flight. Bounds
     * and the generation counter below keep revents honest. */
    u32 n_poll = (u32)n;
    u32 gen0 = s->sess_gen;
    int pr = poll(pf, n, timeout_ms);
    if (pr < 0) return A_ERR_IO;
    if (pf[0].revents & POLLIN) pump_accept(s);

    /* pass 1: reads + dispatch (may take sessions over: only shrinks the
     * array by swapping the LAST slot into the freed one, so unvisited
     * indices and their pf[] entries stay aligned; the swapped-in
     * session is simply served next sweep) */
    for (u32 i = 0; i < s->n_sess && i + 1 < n_poll; i++){
        ASess* q = &s->sess[i];
        if (!q->dead && (pf[i + 1].revents & POLLIN)) pump_read(s, q);
    }
    /* pass 2: flush pending output — only sessions the poll reported
     * writable (plus POLLERR/POLLHUP: those need the flush to notice a
     * dead peer). If a takeover reshuffled the array this sweep, pf
     * entries no longer name their sessions: flush unconditionally —
     * sess_send_all is EAGAIN-safe on a not-yet-writable fd. The old
     * condition reduced to `q->olen` (a tautology that left the POLLOUT
     * test dead code and stale-revents reads alive). */
    for (u32 i = 0; i < s->n_sess && i + 1 < n_poll; i++){
        ASess* q = &s->sess[i];
        if (q->olen && (s->sess_gen != gen0 ||
                        (pf[i + 1].revents & (POLLOUT | POLLERR | POLLHUP)))){
            if (sess_send_all(q) != A_OK){ q->dead = 1; q->close_after = 1; }
        }
    }
    /* pass 3: reap (backwards: swap-with-last keeps lower indices true) */
    for (u32 i = s->n_sess; i > 0; i--){
        ASess* q = &s->sess[i - 1];
        if (q->dead || (q->close_after && !q->olen)) sess_drop_idx(s, i - 1);
    }
    return A_OK;
}

int a_http_pump(AHttpServer* s, u64 deadline_us){
    if (!s || s->lfd < 0) return A_ERR_IO;
    u64 t0 = mono_us();
    for (;;){
        if (deadline_us){
            u64 el = mono_us() - t0;
            if (el >= deadline_us) return A_OK;
            u64 rem_us = deadline_us - el;
            u64 slice_us = (rem_us > 25000ull) ? 25000ull : rem_us;
            int slice_ms = (int)((slice_us + 999) / 1000);  /* µs -> ms */
            sweep(s, slice_ms);
        } else {
            sweep(s, 100);
        }
        if (s->pump_fn) s->pump_fn(s->pump_ctx);
    }
}

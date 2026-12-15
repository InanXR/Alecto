/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* pgwire.c — PostgreSQL wire protocol v3.0 server: framing, SCRAM-SHA-256
 * auth, Simple + Extended query flows, and virtual pg_catalog views, all
 * layered over the env TCP hooks (src/storage/env.c) and the wave-2 SQL
 * stack (sql.c -> plan.c -> exec.c).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): this is the
 * net layer's SQL front door. SELECTs lower through the wave-2 planner/
 * executor against the node's db; every WRITE crosses into consensus
 * through the node's replicated client path (COPY FROM rows are one
 * a_node_client_submit each) — nothing here mutates storage directly.
 *
 * ============================ wire compatibility ===========================
 * THE LAW: the bytes on this wire are a frozen interface. The
 * serializers are pinned by test_pgwire's hand-computed golden vectors
 * ('Z' ReadyForQuery, 'E' ErrorResponse, 'T' RowDescription, 'D'
 * DataRow, and the 'Q' frame); the SCRAM exchange follows RFC 5802
 * §3 byte-for-byte; every ErrorResponse keeps its exact SQLSTATE and
 * message text (the D3 table + site literals); the special-statement
 * frames (COPY G/H/d/c, NotificationResponse A) keep their documented
 * field order. A change that moves ANY wire byte is a gate failure,
 * not a refactor — new behavior gets new paths (a_pgwire_error_full
 * ADDS fields after M; the 3-arg builder stays the golden S/C/M form).
 * The extended protocol's LRU statement/RowDescription cache below is
 * the one sanctioned fast path: it replays captured bytes verbatim,
 * which is why the cache is a compatibility mechanism, not just a
 * speedup.
 *
 * =============================== architecture ==============================
 * Split per the frozen pgwire.h: the PARSER (a_pgwire_parser_new/a_pgwire_parse)
 * and the SERIALIZERS (a_pgwire_msg family) are pure byte-stream state machines
 * — the wave-4 fuzzer feeds those directly, no sockets involved. The
 * SESSION layer (a_pgwire_session_pump) drives them over env->tcp_* and lowers
 * parsed SQL through the wave-2 planner/executor against the node. The
 * SERVER loop (a_pgwire_serve) is a single-threaded EPOLL loop (v2.1): one
 * level-triggered EPOLLIN interest per fd — the listener plus every live
 * session — with accepted sockets set O_NONBLOCK via fcntl, a per-cycle
 * output drain sweep, and capacity for 1000+ concurrent sessions.
 *
 * ============================ extended-query params =======================
 * The wave-2 planner has no bind channel ($n stays unbound — exec refuses
 * with A_ERR_BUSY; plan.c marks vector params but nothing else). Wave-3
 * pgwire therefore substitutes bound parameter values into the SQL TEXT
 * before a_sql_parse, as follows:
 *   1. The SQL string is scanned with the same single-quote state machine
 *      as the lexer ('...' literals, '' escape, no backslash escapes).
 *      $n tokens are ONLY recognized outside string literals, so a
 *      parameter marker inside user data is never a placeholder.
 *      BUG-S3 (v2.1.2): double-quoted identifiers are scanned the same
 *      way — "..." regions are inert NAME text ("" escapes '"'), so a
 *      $n inside a quoted identifier is a name byte, never a
 *      placeholder (PostgreSQL rule; the lexer's quoted-identifier
 *      path owns them). An unterminated " flows to the parser, which
 *      rejects it loudly at the quote.
 *   2. A value matching ^[0-9]{1,20}$ is spliced in bare: digits only
 *      cannot change the token stream — it always forms exactly one NUM
 *      token.
 *   3. Every other value is spliced in as a single-quoted literal with
 *      every ' doubled. Alecto's lexer has no escape character inside
 *      string literals other than '', so the result is exactly one STR
 *      token for ANY value bytes; the grammar cannot be altered and a
 *      value containing '$1' or quotes stays literal data.
 * Unbound $n at execution is reported as SQLSTATE 42P02. A NULL parameter
 * (Bind length -1) coerces to 0 — the wave-2 (k,v) model has no NULL.
 *
 * ================================ auth ====================================
 * a_pgwire_session_authenticate installs the STORED credential. Per the frozen
 * header only the 32-byte SaltedPassword crosses the API, so the salt and
 * iteration count are DOCUMENTED constants of the stored-credential format:
 *   salt  = SHA-256("alecto.scram.salt.v1." || username)[0..15]
 *   iters = 4096
 * An embedder provisions a user by computing
 *   a_scram_salted_password(pass, salt, 4096, salted)
 * with the same rule and passing `salted` to a_pgwire_session_authenticate.
 * Sessions WITHOUT an installed verifier run trust auth (AuthenticationOk
 * immediately) — that is the mode a_pgwire_serve serves (it has no credential
 * parameter by contract; the authenticated path is per-session). The SCRAM
 * exchange itself follows RFC 5802 §3 exactly via crypto.h's helpers; the
 * server and client nonces are drawn from a per-session ARng.
 *
 * ============================== pg_catalog ================================
 * SELECTs against pg_type / pg_class / pg_namespace / pg_attribute /
 * pg_database are intercepted in the default query fn BEFORE planning and
 * answered from fixed schemas. pg_type/pg_namespace/pg_database carry
 * STATIC rows (introspection-grade, documented); pg_class and pg_attribute
 * are built LIVE from the node's catalog (table ids 1..a_catalog_count via
 * a_catalog_get). Predicates are ignored on catalog views (they are static
 * metadata); LIMIT/OFFSET are honored; column projection is honored with
 * the "<view>.<col>" qualified form accepted.
 *
 * =============================== caps =====================================
 * max single protocol message .... 64 MB (incl. tag; startup capped at 1 MB)
 * max SQL string ................. 1 MB ('Q' payload / Parse query)
 * per-parameter value ............ 64 KB, at most 16 params per Bind
 * named statements ............... 256 per session (LRU eviction, v2.1)
 * named portals .................. 8 per session
 * portal resume buffer ............ 65536 rows (1 MB) per suspension
 * COPY row text .................. 8192 bytes; NOTIFY payload .. 256 bytes
 * channels ....................... 64 x 128 listeners; 8 LISTENs per session
 * output backlog ................. pump stops reading past 8 MB unflushed
 *
 * ============================ txn state ===================================
 * 0.0.2 item 55: the wire transaction bracket. BEGIN/COMMIT/ROLLBACK
 * are special statements driving the replicated a_txn machinery (src/tx:
 * strict-serializable, atomic across the batch, first-committer-wins).
 * ReadyForQuery carries 'T' inside the bracket, 'I' outside. Alecto's
 * bracket does NOT poison on a failed statement (only COMMIT's conflict
 * aborts), so the wire never reports PG's 'E' failed-transaction state
 * — the variance is deliberate and documented (a failed statement
 * inside the bracket is retryable; the bracket survives).
 *
 *   BEGIN     opens a txn (per-session client id 0x5800xxxx + rising req
 *             ids; the a_txn dedup contract); a second BEGIN answers
 *             25001 (E0038)
 *   COMMIT    parks in the state machine: one a_txn_commit step per
 *             pump, the caller ticks the node between pumps; A_OK
 *             answers CommandComplete+Ready('I'); a racer that lost
 *             first-committer-wins reports BUSY forever — the 4096-step
 *             bound converts it to the retryable 40001
 *   ROLLBACK  aborts the txn: staged rows never enter the log
 *   COPY FROM STDIN inside the bracket buffers rows into the txn (the
 *   whole COPY lands or none of it does — atomicity the autocommit path
 *   never had); outside, the per-row client submits (v2.1 bytes)
 *
 * ======================= pipeline mode (item 55) ===========================
 * PG v14+ semantics: extended-protocol cycles may be pipelined (multiple
 * Parse/Bind/Describe/Execute sequences written before any read); the
 * pump dispatches buffered messages strictly in order and Flush ('H')
 * forces the output buffer out immediately (the pipeline battery drives
 * three cycles in one write plus a Flush round with no Sync). Errors
 * mid-pipeline skip until the next Sync exactly as PG does.
 *
 * ==== A29/A30 (the item-55 amendments) =====================================
 * Every accepted socket is TCP_NODELAY from the first byte (Nagle +
 * delayed-ACK is the 40ms pathology; "it's always TCP_NODELAY"). The
 * serve loop's connection cap answers overflow with the cataloged
 * E0037 (53300) ErrorResponse before the close — a clean refusal, not
 * a hang or a silent drop.
 *
 * ==== the SCRAM iters law (0.0.2 broker fix) ===============================
 * The exchange advertises i=<the stored verifier's derivation count>:
 * the documented 4096 for session-installed credentials and credential
 * FILE rows (the frozen formats); store-bridged rows carry their own
 * (auth.c's PBKDF2 floor is 100000 since the broker fix — the client
 * must derive with the count the verifier was derived with).
 *
 * ==================== portal result streaming (v2.1) ======================
 * Execute with max_rows runs the portal's substituted statement ONCE and
 * streams the executor's batch stream (AExecRowFn) two ways: rows inside
 * the round budget go to the wire as DataRows; every row beyond the budget
 * drains into the portal's resume buffer (a cursor over the batch stream,
 * position = rbuf_pos, capacity A_PG_PORTAL_ROWS). Reaching the cap with
 * rows still behind sets an overflow flag and the portal falls back to the
 * wave-3 skip-resume path (re-run + skip: correct, O(rounds*rows)). Each
 * resumed Execute replays buffered rows WITHOUT re-running the executor
 * (g_pgwire_portal_replays counts replayed rows; pg_catalog view portals
 * page through the skip path — their rows bypass run_sink). Reaching the
 * budget with rows left behind emits PortalSuspended 's'; draining the
 * source emits CommandComplete.
 *
 * ================= prepared-statement cache (v2.1) ========================
 * Named statements are LRU-capped at 256 per session (least-recently-USED
 * wins; Parse/Bind/Describe/Execute all touch the stamp). Describe('S')/
 * Describe('P') serve RowDescription from a per-session LRU cache keyed by
 * the 64-bit FNV-1a hash of (name, sql) — a hit replays the serialized 'T'
 * bytes with no substitution, plan build, or executor scan; a miss compiles
 * once via the dry-run path and stores the captured bytes. The cache assumes
 * stable table shapes (wave 3 has no DDL through the wire).
 *
 * ======================= COPY protocol (v2.1) ============================
 * COPY <table> FROM STDIN (simple 'Q' only — the drivers' path; the
 * extended protocol rejects COPY with 42601): CopyInResponse 'G' (text,
 * the table's columns) -> CopyData 'd' frames holding PG text-format TSV
 * (tab fields, \n rows, \t \n \r \b \f \v \\ escapes, \N NULL) -> CopyDone
 * 'c' (CommandComplete "COPY <n>") or CopyFail 'f' (ErrorResponse 57014).
 * Rows split across CopyData frames carry over in a line buffer. Each row
 * commits through the CLIENT PATH — one a_node_client_submit(CL_OP_PUT) of
 * band|k -> v per row on the session's node (leader-only, catalog.c
 * semantics: A_OK = accepted into the local leader log; durable acks land
 * in the session counters while the embedder pumps). Malformed rows abort
 * the copy (ErrorResponse; the client finishes with 'c'/'f'; accepted
 * rows stay — wave 3 has no transaction to roll back).
 * COPY (SELECT ...) TO STDOUT / COPY <table> TO STDOUT: CopyOutResponse
 * 'H' -> TSV rows staged 4 KB at a time inside CopyData 'd' frames ->
 * CopyDone 'c' -> CommandComplete "COPY <n>". u64 fields never need the
 * text escapes; the unescape side implements the full PG set anyway.
 *
 * ======================= LISTEN/NOTIFY (v2.1) =============================
 * LISTEN <chan> registers the session in an in-process channel registry
 * (static, single-threaded, no locks; the realtime engine's broadcast rooms
 * are the wave-3D integration point). NOTIFY <chan>[, '<payload>'] emits an
 * AsyncResponse 'A' (backend id, channel, payload) to every listener on
 * the channel, best-effort flushed immediately, then CommandComplete
 * "NOTIFY" to the notifier; notifications on channels with no listener
 * are no-ops. Delivery is synchronous in-process (wave 3 has no
 * transaction queue to defer to). UNLISTEN <chan> / UNLISTEN * detach;
 * a freed session detaches from every channel. Payloads are single-quoted
 * with '' doubling, capped at 256 bytes.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1     /* POLLRDHUP is a GNU extension; the Makefile
                          * builds with -D_GNU_SOURCE but this file must
                          * also compile under a bare cc -std=c17 -pedantic */
#endif

#include "pgwire.h"
#include "plan.h"
#include "plancache.h"   /* item 13 + A12: the session plan cache */
#include "exec.h"
#include "crypto.h"
#include "rng.h"
#include "audit.h"      /* w-sec items 70+72: auth/DDL/grant event seam */
#include "txn.h"        /* 0.0.2 item 55: the wire txn (BEGIN/COMMIT/ROLLBACK
                         * over the replicated strict-serializable machinery) */
#include "hlc.h"
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>   /* A29: TCP_NODELAY on every socket */
#include <sys/un.h>

/* wave-2 public exports used by the v2.1 data paths (same extern pattern
 * as sync.c / http.c / ws_realtime.c) */
extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c: table key band */

/* v2.1 production counters (test-observable; not in frozen headers) */
u64 g_pgwire_exec_runs;          /* pg_exec_one invocations */
u64 g_pgwire_portal_replays;      /* rows replayed from portal buffers */
u64 g_pgwire_rd_hits, g_pgwire_rd_misses;   /* RowDescription cache */
static u64 g_pg_copy_req;         /* COPY FROM submit ids (client 0xC0D3) */
static u32 g_pg_backend_seq;       /* NotificationResponse pid source */

/* ============================== protocol ================================= */

#define PG_VER_3          196608u
#define PG_SSLREQ         80877101u
#define PG_CANCELREQ      80877102u

/* parser-internal types for untagged packets (out of the ASCII tag space) */
#define PG_T_STARTUP      0x01u
#define PG_T_SSLREQ       0x02u
#define PG_T_CANCEL       0x03u

/* caps (see file header) */
#define A_PG_MAX_MSG      (64u << 20)
#define A_PG_MAX_SQL      (1u << 20)
#define A_PG_MAX_STARTUP  (1u << 20)
#define A_PG_OUT_FLUSH    (64u << 10)
#define A_PG_OUT_MAX      (8u << 20)
#define A_PG_MAX_STMTS    256u    /* named statements per session (LRU, v2.1) */
/* item 13: per-session plan-cache entries (plancache.h's LRU) */
#define A_PG_PLAN_CACHE_CAP 64u
#define A_PG_MAX_PORTALS  8u      /* named portals per session */
#define A_PG_MAX_PARAMS   16u
#define A_PG_PARAM_MAX    (64u << 10)
#define A_PG_SCRAM_ITERS  4096u
#define A_PG_NONCE_LEN    18u
#define A_PG_MAX_COLS     16u

/* v2.1 production caps (see file header) */
#define A_PG_PORTAL_ROWS  (64u << 10)  /* portal resume buffer: rows */
#define A_PG_COPY_LINE    8192u        /* COPY FROM row text cap */
#define A_PG_COPY_STAGE   4096u        /* COPY TO TSV staging frame */
#define A_PG_COPY_CID     0xC0D3u      /* COPY FROM client id (catalog 0xCA7) */
#define A_PG_COPY_KMAX    0xFFFFFFFFFFull   /* logical key fits the band */
#define A_PG_CHAN_MAX     64u          /* channels in the process registry */
#define A_PG_CHAN_SUBS    128u         /* listeners per channel */
#define A_PG_LISTEN_MAX   8u           /* channels per session */
#define A_PG_CHAN_NAME    64u
#define A_PG_NTFY_MAX     256u         /* NOTIFY payload bytes */

/* session states */
enum {
    PG_ST_STARTUP = 0,     /* waiting for the (untagged) startup packet  */
    PG_ST_SASL,            /* sent AuthenticationSASL, want client-first */
    PG_ST_CONT,            /* sent SASLContinue, want client-final        */
    PG_ST_READY,           /* authenticated: query stream                */
};

static void pg_be16(u8* p, u16 v){
    p[0] = (u8)(v >> 8); p[1] = (u8)v;
}
static void pg_be32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 pg_rd_be32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static i64 pg_rd_be_i64(const u8* p){
    return (i64)((((u64)pg_rd_be32(p)) << 32) | (u64)pg_rd_be32(p + 4));
}

/* ============================== base64 =================================== */

static const char PG_B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static u32 pg_b64_enc(const u8* in, u32 n, char* out, u32 cap){
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3){
        if (o + 4 >= cap) return 0;
        u32 v = ((u32)in[i]) << 16;
        if (i + 1 < n) v |= ((u32)in[i + 1]) << 8;
        if (i + 2 < n) v |= (u32)in[i + 2];
        out[o++] = PG_B64[(v >> 18) & 63];
        out[o++] = PG_B64[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? PG_B64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? PG_B64[v & 63] : '=';
    }
    if (o >= cap) return 0;
    out[o] = '\0';
    return o;
}

static int pg_b64_dec(const char* s, u32 len, u8* out, u32 cap, u32* outlen){
    u32 o = 0, acc = 0, nbits = 0;
    for (u32 i = 0; i < len; i++){
        char c = s[i];
        if (c == '='){ nbits = 0; continue; }
        int d = -1;
        if (c >= 'A' && c <= 'Z')      d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+')              d = 62;
        else if (c == '/')              d = 63;
        if (d < 0) return 0;
        acc = (acc << 6) | (u32)d;
        nbits += 6;
        if (nbits >= 8){
            if (o >= cap) return 0;
            out[o++] = (u8)(acc >> (nbits - 8));
            nbits -= 8;
        }
    }
    *outlen = o;
    return 1;
}

/* ============================ pure framing parser ======================= */

struct APgwireParser {
    u8*  buf;
    u32  len, cap;
    u32  phase;      /* 0 = untagged startup, 1 = tagged stream */
    int  err;        /* latched protocol error (0 = none) */
};

APgwireParser* a_pgwire_parser_new(void){
    APgwireParser* p = (APgwireParser*)calloc(1, sizeof *p);
    return p;
}

void a_pgwire_parser_free(APgwireParser* p){
    if (!p) return;
    free(p->buf);
    free(p);
}

void a_pgwire_parser_reset(APgwireParser* p){
    if (!p) return;
    p->len = 0;
    p->phase = 0;
    p->err = 0;
}

/* v2.1.2 (bug-hunt net-query-01): the capacity check `p->len + need` and
 * the doubling `nc` were u32 — a 2 GiB feed wrapped the sum past the cap
 * (memcpy heap overflow) and doubled nc 2^31 -> 0 into an infinite loop.
 * All growth math in u64, the backlog bounded by the documented message
 * cap, over-cap feeds refused loudly instead of hanging the fuzzer path. */
#define A_PG_BUF_MAX  (2u * A_PG_MAX_MSG + 64u)

static int pg_grow(APgwireParser* p, u32 need){
    u64 n64 = (u64)p->len + need;
    /* occupancy cap first — a feed into an already-grown buffer must be
     * bounded exactly like a growing one, or the backlog rides the old
     * capacity past the cap */
    if (n64 > A_PG_BUF_MAX) return A_ERR_TOOBIG;
    if (n64 <= p->cap) return A_OK;
    u64 nc = p->cap ? p->cap : 512;
    while (nc < n64){
        if (nc > (1ull << 31)) return A_ERR_TOOBIG;
        nc *= 2;
    }
    u8* nb = (u8*)realloc(p->buf, (size_t)nc);
    if (!nb) return A_ERR_NOMEM;
    p->buf = nb;
    p->cap = (u32)nc;
    return A_OK;
}

static void pg_consume(APgwireParser* p, u32 n){
    /* n <= p->len always (callers checked) */
    if (n >= p->len){ p->len = 0; return; }
    memmove(p->buf, p->buf + n, p->len - n);
    p->len -= n;
}

/* hand one parsed message to the caller: the body is COPIED (the
 * parser's backlog moves under the next feed), out->own=1 marks the
 * malloc'd body the receiver must free. */
static int pg_deliver(APgwireParser* p, u8 type, const u8* body, u32 blen,
                      u32 total_frame, APgwireMsg* out){
    u8* b = NULL;
    if (blen){
        b = (u8*)malloc(blen);
        if (!b) return A_ERR_NOMEM;
        memcpy(b, body, blen);
    }
    out->type = type;
    out->body = b;
    out->len = blen;
    out->own = 1;
    pg_consume(p, total_frame);
    return 1;
}

/* The pure framing pump. Feed arbitrary chunk boundaries; get whole
 * messages out. Returns 1 = one APgwireMsg (caller frees body when
 * out->own), 0 = need more bytes (backlog kept), negative = latched
 * error: the parser refuses every later feed until reset — a broken
 * stream never partially recovers. Startup packets are untagged and
 * switch the parser into the tagged phase on protocol version 3. */
int a_pgwire_parse(APgwireParser* p, const u8* buf, u32 n, APgwireMsg* out){
    if (!p || !out) return A_ERR_IO;
    if (p->err) return p->err;
    if (buf && n){
        int rc = pg_grow(p, n);
        if (rc != A_OK){
            p->err = (rc == A_ERR_TOOBIG) ? A_ERR_TOOBIG : A_ERR_NOMEM;
            return p->err;
        }
        memcpy(p->buf + p->len, buf, n);
        p->len += n;
    }

    if (p->phase == 0){
        /* untagged: int32 len | int32 version | params */
        if (p->len < 8) return 0;
        u32 slen = pg_rd_be32(p->buf);
        if (slen < 8){ p->err = A_ERR_CORRUPT; return p->err; }
        if (slen > A_PG_MAX_STARTUP){ p->err = A_ERR_TOOBIG; return p->err; }
        if (p->len < slen) return 0;
        u32 ver = pg_rd_be32(p->buf + 4);
        if (ver == PG_SSLREQ)
            return pg_deliver(p, PG_T_SSLREQ, p->buf + 4, slen - 4, slen, out);
        if (ver == PG_CANCELREQ)
            return pg_deliver(p, PG_T_CANCEL, p->buf + 4, slen - 4, slen, out);
        if ((ver >> 16) == 3u){
            p->phase = 1;       /* from here on the stream is tagged */
            return pg_deliver(p, PG_T_STARTUP, p->buf + 4, slen - 4, slen, out);
        }
        p->err = A_ERR_CORRUPT; /* unsupported protocol version */
        return p->err;
    }

    /* tagged: tag | int32 len (incl. the 4 len bytes, excl. tag) | body */
    if (p->len < 5) return 0;
    u32 mlen = pg_rd_be32(p->buf + 1);
    if (mlen < 4){ p->err = A_ERR_CORRUPT; return p->err; }
    u32 blen = mlen - 4;
    if (blen > A_PG_MAX_MSG){ p->err = A_ERR_TOOBIG; return p->err; }
    if (p->len < 1 + mlen) return 0;
    return pg_deliver(p, p->buf[0], p->buf + 5, blen, 1 + mlen, out);
}

/* ============================== serializers ============================== */

u32 a_pgwire_msg(u8 tag, const u8* body, u32 body_len, u8* buf, u32 cap){
    if (!buf || cap < 5u + body_len) return (u32)A_ERR_TOOBIG;
    buf[0] = tag;
    pg_be32(buf + 1, body_len + 4);
    /* body == buf+5 happens (in-place serializers like a_pgwire_ready build
     * the body at buf+5 then frame it); copying onto itself is a no-op —
     * skip it so -Werror=restrict stays honest */
    if (body_len && body && body != buf + 5) memcpy(buf + 5, body, body_len);
    return 5u + body_len;
}

u32 a_pgwire_error(const char* severity, const char* code, const char* msg,
               u8* buf, u32 cap){
    if (!severity || !code || !msg) return (u32)A_ERR_TOOBIG;
    u32 need = 1 + (u32)strlen(severity) + 1
                 + (u32)strlen(code) + 1
                 + (u32)strlen(msg) + 1 + 1;   /* 'S','C','M' fields + 0 */
    if (cap < 5u + need) return (u32)A_ERR_TOOBIG;
    u8* q = buf + 5;
    *q++ = 'S';
    u32 sl = (u32)strlen(severity); memcpy(q, severity, sl); q += sl; *q++ = 0;
    *q++ = 'C';
    sl = (u32)strlen(code); memcpy(q, code, sl); q += sl; *q++ = 0;
    *q++ = 'M';
    sl = (u32)strlen(msg); memcpy(q, msg, sl); q += sl; *q++ = 0;
    *q++ = 0;
    return a_pgwire_msg('E', buf + 5, (u32)(q - (buf + 5)), buf, cap);
}

u32 a_pgwire_ready(u8 txn_state, u8* buf, u32 cap){
    if (cap < 6) return (u32)A_ERR_TOOBIG;
    buf[5] = txn_state;
    return a_pgwire_msg('Z', buf + 5, 1, buf, cap);
}

/* ---- alpha wave-3: the full-field ErrorResponse -------------------------
 * S,V,C,M always; D,H,P,p,q,W when the structured record carries them;
 * the F,L,R trio only when ALECTO_ERR_DEBUG is set (debug-only per the
 * plan's wire law). Byte law: the 3-arg a_pgwire_error above stays the
 * golden-pinned S/C/M form; this builder only ADDS fields after M, in
 * the PostgreSQL field order. Callers degrade to the 3-arg form when
 * the fields overflow the buffer (an error must always reach the wire). */

static u8* pg_efield(u8* q, const u8* end, char tag, const char* val){
    if (!val) return NULL;
    u32 l = (u32)strlen(val);
    if ((u64)(end - q) < (u64)l + 2ull) return NULL;
    *q++ = (u8)tag;
    memcpy(q, val, l);
    q += l;
    *q++ = 0;
    return q;
}

/* Δ4 (CWE-209): the user-facing fields on the wire scrub in production
 * — no paths, no IP literals, no drive letters. ALECTO_ERR_DEBUG (the
 * same env that arms the F/L/R trio) renders raw: full context is the
 * server-side debug form's contract. Byte-identity: no existing
 * message carries a pattern — the scrub is a no-op copy on the whole
 * current catalog, so the frozen gates hold byte-for-byte. */
static u8* pg_efield_prod(u8* q, const u8* end, char tag, const char* val){
    if (!val) return NULL;
    if (getenv("ALECTO_ERR_DEBUG"))
        return pg_efield(q, end, tag, val);
    char scrub[A_ERR_DETAIL_MAX * 2];
    if (!a_err_prod_scrub(val, scrub, (u32)sizeof scrub))
        return NULL;                    /* no room: caller degrades */
    return pg_efield(q, end, tag, scrub);
}

static u8* pg_enum_field(u8* q, const u8* end, char tag, u32 v){
    char tmp[16];
    snprintf(tmp, sizeof tmp, "%u", v);
    return pg_efield(q, end, tag, tmp);
}

u32 a_pgwire_error_full(const AErr* a, const char* severity, const char* code,
                        const char* msg, const char* file, int line,
                        u8* buf, u32 cap){
    if (!severity || !code || !msg || !buf || cap < 5u) return (u32)A_ERR_TOOBIG;
    u8* end = buf + cap;
    u8* q = buf + 5;
    if (!(q = pg_efield(q, end, 'S', severity))) return (u32)A_ERR_TOOBIG;
    if (!(q = pg_efield(q, end, 'V', severity))) return (u32)A_ERR_TOOBIG;
    if (!(q = pg_efield(q, end, 'C', code)))     return (u32)A_ERR_TOOBIG;
    if (!(q = pg_efield_prod(q, end, 'M', msg))) return (u32)A_ERR_TOOBIG;
    if (a){
        if (a->detail[0] && !(q = pg_efield_prod(q, end, 'D', a->detail)))
            return (u32)A_ERR_TOOBIG;
        if (a->hint[0] && !(q = pg_efield_prod(q, end, 'H', a->hint)))
            return (u32)A_ERR_TOOBIG;
        if (a->position && !(q = pg_enum_field(q, end, 'P', a->position)))
            return (u32)A_ERR_TOOBIG;
        if (a->internal_position &&
            !(q = pg_enum_field(q, end, 'p', a->internal_position)))
            return (u32)A_ERR_TOOBIG;
        if (a->internal_query[0] &&
            !(q = pg_efield_prod(q, end, 'q', a->internal_query)))
            return (u32)A_ERR_TOOBIG;
        /* the context chain: one W field per frame, outermost first */
        for (u32 i = 0; i < a->n_context; i++)
            if (!(q = pg_efield_prod(q, end, 'W', a->context[i])))
                return (u32)A_ERR_TOOBIG;
    }
    if (getenv("ALECTO_ERR_DEBUG")){
        char ln[16];
        snprintf(ln, sizeof ln, "%d", line);
        if (!(q = pg_efield(q, end, 'F', file)))          return (u32)A_ERR_TOOBIG;
        if (!(q = pg_efield(q, end, 'L', ln)))            return (u32)A_ERR_TOOBIG;
        if (!(q = pg_efield(q, end, 'R', "sess_error")))  return (u32)A_ERR_TOOBIG;
    }
    if (end - q < 1) return (u32)A_ERR_TOOBIG;
    *q++ = 0;
    return a_pgwire_msg('E', buf + 5, (u32)(q - (buf + 5)), buf, cap);
}

static i16 pg_typ_len(u32 oid){
    switch (oid){
        case 16:  return 1;    /* bool   */
        case 18:  return 1;    /* char   */
        case 20:  return 8;    /* int8   */
        case 21:  return 2;    /* int2   */
        case 23:  return 4;    /* int4   */
        case 26:  return 4;    /* oid    */
        case 700: return 4;    /* float4 */
        case 701: return 8;    /* float8 */
        case 19:  return 64;   /* name   */
        case 1114: return 8;   /* timestamp */
        default:  return -1;   /* varlena (text, json, bytea, ...) */
    }
}

u32 a_pgwire_row_desc(u32 ncols, const char* const* names, const u32* oids,
                  u8* buf, u32 cap){
    if (!names || !oids || ncols == 0 || ncols > 1664)
        return (u32)A_ERR_TOOBIG;
    /* body: i16 n | per col: name\0 i32 i16 i32 i16 i32 i16 */
    u32 body = 2;
    for (u32 i = 0; i < ncols; i++)
        body += (u32)strlen(names[i]) + 1 + 4 + 2 + 4 + 2 + 4 + 2;
    if (cap < 5u + body) return (u32)A_ERR_TOOBIG;
    u8* q = buf + 5;
    pg_be16(q, (u16)ncols); q += 2;
    for (u32 i = 0; i < ncols; i++){
        u32 nl = (u32)strlen(names[i]);
        memcpy(q, names[i], nl); q += nl; *q++ = 0;
        pg_be32(q, 0); q += 4;               /* table oid */
        pg_be16(q, 0); q += 2;               /* attnum   */
        pg_be32(q, oids[i]); q += 4;         /* type oid */
        pg_be16(q, (u16)pg_typ_len(oids[i])); q += 2;
        pg_be32(q, 0xFFFFFFFFu); q += 4;      /* typmod -1 */
        pg_be16(q, 0); q += 2;                /* text format */
    }
    return a_pgwire_msg('T', buf + 5, body, buf, cap);
}

u32 a_pgwire_data_row_text(u32 ncols, const char* const* vals, u8* buf, u32 cap){
    if (!vals || ncols == 0 || ncols > 1664) return (u32)A_ERR_TOOBIG;
    u32 body = 2;
    for (u32 i = 0; i < ncols; i++)
        body += 4 + (vals[i] ? (u32)strlen(vals[i]) : 0);
    if (cap < 5u + body) return (u32)A_ERR_TOOBIG;
    u8* q = buf + 5;
    pg_be16(q, (u16)ncols); q += 2;
    for (u32 i = 0; i < ncols; i++){
        if (vals[i]){
            u32 vl = (u32)strlen(vals[i]);
            pg_be32(q, vl); q += 4;
            memcpy(q, vals[i], vl); q += vl;
        } else {
            pg_be32(q, 0xFFFFFFFFu); q += 4;   /* NULL: length -1 */
        }
    }
    return a_pgwire_msg('D', buf + 5, body, buf, cap);
}

/* ============================== session ================================= */

typedef struct APgwireStmtDef {
    char  name[48];
    char* sql;                /* owned copy (<= 1 MB) */
    u32   nparams;
    u64   stamp;              /* LRU clock (v2.1: any use refreshes) */
    int   used;               /* "" (unnamed) is a valid name */
    u64   fp;                 /* Δ6: the normalized-SQL shape id */
} APgwireStmtDef;

typedef struct APgwirePortal {
    char  name[48];
    char* sql;                /* owned copy taken at Bind time */
    u64   fp;                 /* Δ6: the statement's shape id (Parse) */
    char* vals[A_PG_MAX_PARAMS];
    u32   nvals;
    u64   emitted;            /* rows already sent (suspended portals) */
    int   suspended;
    int   used;               /* "" (unnamed) is a valid name */
    /* v2.1 result streaming: the portal remembers its position in the
     * executor's batch stream via the resume buffer */
    AExecRow* rbuf;           /* rows beyond the round budget */
    u32   rbuf_cap, rbuf_len, rbuf_pos;
    int   rsrc_done;          /* executor drained; rbuf holds the tail */
    int   roverflow;          /* buffer filled first: skip-resume fallback */
    u32   pcols;              /* output column count captured at 1st Execute */
} APgwirePortal;

/* in-process LISTEN/NOTIFY channel registry (single-threaded, no locks) */
typedef struct APgwireChan {
    char  name[A_PG_CHAN_NAME];
    APgwireSession* subs[A_PG_CHAN_SUBS];
    u32   nsubs;              /* 0 = free slot */
} APgwireChan;

struct APgwireSession {
    ANode*      node;
    ACatalog*   cat;
    AEnv*       env;
    int         fd;
    APgwireQueryFn  query;
    void*       qctx;
    APgwireParser*  ps;
    u8*         out;
    u32         out_n, out_cap;
    int         state;
    int         dead;
    int         skip_until_sync;
    ARng        rng;
    u32         backend_id;      /* v2.1: NotificationResponse pid field */
    /* credentials (installed by a_pgwire_session_authenticate) */
    int   has_creds;
    char  user[48];
    u8    salted[32];
    u8    salt[16];
    /* w-sec item 67: the serve-level SCRAM verifier table (borrowed —
     * the serve loop owns its life; a hand-driven session borrows its
     * caller's). When set, startup demands SCRAM for a known user. */
    const ACredTable* credtab;
    /* w-sec item 68: the agent guardrail state. A session carrying an
     * api key is a first-class database principal: claims ride every
     * plan (RLS becomes per-session), and the guard's deterministic
     * statement wall runs ahead of the engine on every statement. */
    int          guarded;
    int          claims_set;
    ARlsClaims   rclaims;
    AKeyGuardSpec guard;
    AKeyGuardRun  grun;
    /* SCRAM exchange state */
    u32   scram_iters;      /* the advertised i= count: the documented 4096
                             * for session-installed credentials and file
                             * rows; store-bridged rows carry their own
                             * (the 0.0.2 PBKDF2 floor) */
    char  cfirst_bare[256];
    u32   cfirst_len;
    char  sfirst[192];
    char  snonce[A_PG_NONCE_LEN + 1];
    u8    cnonce[72];
    u32   cnonce_len;
    /* extended query state */
    APgwireStmtDef  stmts[A_PG_MAX_STMTS];
    APgwirePortal   portals[A_PG_MAX_PORTALS];
    /* v2.1 RowDescription cache: (name, sql) hash -> serialized 'T' bytes */
    struct { u64 key; u8* rd; u32 rd_len; u64 stamp; u8 used; }
          rdc[A_PG_MAX_STMTS];
    /* 0.0.2 item 13 + A12: the session plan cache — repeat statements
     * skip parse AND plan; every entry carries the DDL epoch and
     * self-invalidates when the schema moves (plancache.h's law) */
    APlanCache* pc;
    u64   lru_clock;           /* shared LRU clock for stmts + rdc */
    /* v2.1 LISTEN registry membership */
    char  listens[A_PG_LISTEN_MAX][A_PG_CHAN_NAME];
    u32   nlistens;
    /* v2.1 COPY FROM STDIN state */
    struct {
        int  active;           /* CopyInResponse sent, rows may arrive */
        int  aborted;          /* ErrorResponse sent, draining to 'c'/'f' */
        u64  band;             /* target table's key band */
        u32  ncols;
        u64  nrows;            /* rows accepted into the leader log */
        char line[A_PG_COPY_LINE];   /* partial TSV row across CopyData */
        u32  line_len;
        u64  n_acked, n_refused;     /* durable-ack bookkeeping */
        /* 0.0.2 item 55: the binary format's parse state — the
         * signature frame first, then tuples; bytes accumulate in
         * line/line_len (the same carry buffer, binary-safe) */
        int  bin;
        int  bin_hdr;          /* the 19-byte header consumed */
    } cin;
    /* w-sec item 72: the peer key (getpeername fold at accept; 0 when
     * the serve is not armed or the socket has no peer). The auth
     * failure lockout keys on it. */
    u64   peer_key;
    /* 0.0.2 item-58 Δ6/Δ8: the current statement's normalized-SQL
     * fingerprint (set at dispatch; the error boundary attaches it)
     * and the session's raise sequence for correlation ids */
    u64   cur_fp;
    u64   err_seq;
    /* Δ10: the degraded-cause set this session already announced (the
     * WARNING NoticeResponse rides the first observation + changes) */
    u32   degraded_mask;
    /* 0.0.2 A32 (item 55): the cancel contract — per-session key
     * (backend id + secret), the mid-scan cancel flag the sink polls,
     * and the registry membership the cancel connection resolves
     * against. The 'K' BackendKeyData emission is knob-gated
     * (ALECTO_PG_CANCELKEY) so the frozen gates' byte streams never
     * move; the poll + registry are always armed (harmless without a
     * listener). */
    u32   cancel_key;
    int   cancel_pending;
    /* 0.0.2 item 55: the wire transaction — the replicated a_txn
     * bracket. tx_client is unique per session (the backend-id fold);
     * tx_req ascends per BEGIN; tx_committing parks the in-flight
     * commit across pumps (the state machine advances one step per
     * pump — the cooperative law); tx_steps bounds the wait. */
    ATxn* tx;
    AHlc  tx_clock;
    u32   tx_clock_init;
    u32   tx_client;
    u64   tx_req;
    int   tx_committing;
    u32   tx_steps;
    /* committed/aborted txns whose publish/status rows are still in
     * flight (a_txn_free would zombie-leak them while SUB_PENDING);
     * drained when quiesced — see pg_tx_retire */
    ATxn* tx_ret[8];
    u32   n_tx_ret;
};

/* ---- 0.0.2 A32 forward declarations (the cancel machinery's bodies
 * live with the session lifecycle below; run_sink at the top of the
 * file and the startup path call in) ---- */
static void pg_cancel_poll(void);
static int  pg_send_startup_extras(APgwireSession* s);
static void pg_session_register(APgwireSession* s);
static void pg_session_unregister(APgwireSession* s);
#define A_PG_MAX_SESSIONS 1024
static APgwireSession* g_pg_sessions[A_PG_MAX_SESSIONS];
static u32 g_pg_sessions_n;

static u64 pg_now_us(void);    /* w-sec items 70+72: defined with the serve loop */

/* ---- output plumbing ---- */

#ifndef TIOCOUTQ
#define TIOCOUTQ 0x5411     /* Linux: bytes queued but unacked in the socket */
#endif

/* Bytes the socket can take RIGHT NOW without a partial write. The env
 * write hook is all-or-nothing per call (env_tcp_write returns A_OK only
 * when every byte went out; a partial write would silently lose the tail),
 * so never offer more than the kernel can take: SO_SNDBUF minus SIOCOUTQ,
 * with a safety margin. Non-Linux / ioctl failure: conservative 4 KB. */
static u32 pg_snd_free(int fd){
    int sb = 0;
    socklen_t sl = sizeof sb;
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, &sl) != 0 || sb <= 0)
        return 4096;
    int q = 0;
    if (ioctl(fd, TIOCOUTQ, &q) != 0 || q < 0)
        return 4096;
    if (q + 64 >= sb) return 0;
    return (u32)(sb - q - 64);
}

static int sess_flush(APgwireSession* s){
    while (s->out_n > 0){
        struct pollfd pfd = { s->fd, POLLOUT, 0 };
        int pr = poll(&pfd, 1, 0);
        if (pr < 0) return A_ERR_IO;
        if (pr == 0) return A_OK;          /* not writable yet: keep backlog */
        if (pfd.revents & (POLLERR | POLLNVAL)) return A_ERR_IO;
        if (!(pfd.revents & POLLOUT)) return A_OK;
        u32 chunk = s->out_n;
        u32 freeb = pg_snd_free(s->fd);
        if (freeb == 0) return A_OK;      /* full: keep backlog, retry later */
        if (chunk > freeb) chunk = freeb;
        if (s->env->tcp_write(s->env, s->fd, s->out, chunk) != A_OK){
            /* v2.1.2 (bug-hunt net-query-10): a write failure is terminal
             * unless the kernel said "try again". The old code re-tested
             * pfd.revents sampled BEFORE the write — a reset arriving in
             * that window (ECONNRESET from send) left the backlog pending
             * and the session "alive" on a dead socket, the error
             * swallowed. */
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return A_OK;
            return A_ERR_IO;
        }
        if (chunk < s->out_n)
            memmove(s->out, s->out + chunk, s->out_n - chunk);
        s->out_n -= chunk;
    }
    return A_OK;
}

static int sess_out(APgwireSession* s, const void* b, u32 n){
    if (s->dead) return A_ERR_CLOSED;
    if (n > A_PG_OUT_MAX) return A_ERR_TOOBIG;
    /* v2.1.2 (bug-hunt net-query-04): the documented "stops reading past
     * 8 MB unflushed" backpressure was enforced only BETWEEN messages by
     * the pump — one unlimited Execute streamed a whole table into the
     * out buffer while the peer refused to read. The cap is now the
     * sess_out law itself: u64 math (the u32 doubling loop wrapped past
     * 2^31 into a shrinking realloc + heap smash), and the backlog hard-
     * rejected at A_PG_OUT_MAX; run_sink's error propagates and the
     * portal stays suspended for a resumed drain. */
    if ((u64)s->out_n + n > A_PG_OUT_MAX) return A_ERR_TOOBIG;
    if ((u64)s->out_n + n > s->out_cap){
        u32 nc = s->out_cap ? s->out_cap : 4096;
        while ((u64)nc < (u64)s->out_n + n){
            if (nc > (1u << 30)) return A_ERR_NOMEM;
            nc *= 2;
        }
        u8* nb = (u8*)realloc(s->out, nc);
        if (!nb) return A_ERR_NOMEM;
        s->out = nb;
        s->out_cap = nc;
    }
    memcpy(s->out + s->out_n, b, n);
    s->out_n += n;
    if (s->out_n >= A_PG_OUT_FLUSH)
        return sess_flush(s);
    return A_OK;
}

/* build a small message through the serializer and queue it */
static int sess_msg(APgwireSession* s, u8 tag, const u8* body, u32 body_len){
    u8 scratch[1024];
    u32 n = a_pgwire_msg(tag, body, body_len, scratch, sizeof scratch);
    if (n == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
    return sess_out(s, scratch, n);
}

/* Δ10: the degraded-mode causes (the observable set — the http twin
 * documents the law). Bit 0 = fail_stop, bit 1 = commit_lag. */
static u32 pg_degraded_causes(APgwireSession* s, char out[2][24]){
    u32 n = 0;
    if (s->node && a_node_poisoned(s->node))
        snprintf(out[n++], 24, "fail_stop");
    if (s->node){
        for (u32 g = 0; g < A_MAX_GROUPS && n < 2; g++){
            u64 c = a_node_group_commit(s->node, g);
            u64 a = a_node_group_applied(s->node, g);
            if (c > a + 1000){
                snprintf(out[n++], 24, "commit_lag");
                break;
            }
        }
    }
    return n;
}

/* one step of the in-flight COMMIT: the a_txn state machine advances
 * per pump (the caller keeps ticking the node between pumps). A_OK ->
 * CommandComplete; BUSY past the bound -> the retryable 40001 (an
 * aborted racer reports BUSY forever — that IS the retry signal);
 * other negatives answer with the engine's class. */
static int sess_ready(APgwireSession* s){
    /* Δ10: the WARNING row — a NoticeResponse rides the first
     * ReadyForQuery that observes a new cause set (healthy sessions
     * emit nothing; the frozen gates run healthy and stay
     * byte-identical). Agents self-throttle before the shed does it. */
    char causes[2][24];
    u32 ncauses = pg_degraded_causes(s, causes);
    u32 mask = 0;
    for (u32 i = 0; i < ncauses; i++)
        mask |= (causes[i][0] == 'f') ? 1u : 2u;
    if (mask != s->degraded_mask){
        s->degraded_mask = mask;
        if (mask){
            /* the NoticeResponse field map: S,V,C,M + NUL terminator */
            u8 nb[256];
            u32 o = 0;
            o += (u32)snprintf((char*)nb + o, sizeof nb - o,
                               "SWARNING") + 1;
            o += (u32)snprintf((char*)nb + o, sizeof nb - o,
                               "VWARNING") + 1;
            o += (u32)snprintf((char*)nb + o, sizeof nb - o, "C01000") + 1;
            u32 ml = (u32)snprintf((char*)nb + o, sizeof nb - o,
                                   "Mserver is degraded: %s", causes[0]);
            if (ml < sizeof nb - o) o += ml + 1;
            else o = sizeof nb - 1;
            for (u32 i = 1; i < ncauses; i++){
                u32 w = (u32)snprintf((char*)nb + o, sizeof nb - o,
                                      ",%s", causes[i]);
                if (o + w + 1 >= sizeof nb) break;
                o += w;
            }
            nb[o++] = 0;
            u8 fr[288];
            u32 fn = a_pgwire_msg('N', nb, o, fr, sizeof fr);
            if (fn != (u32)A_ERR_TOOBIG)
                (void)sess_out(s, fr, fn);
        }
    }
    u8 scratch[8];
    /* item 55: the txn-state byte — 'T' inside BEGIN..COMMIT/ROLLBACK,
     * 'I' outside. Alecto's bracket survives statement errors (the a_txn
     * machinery does not poison on a failed statement — only COMMIT's
     * conflict aborts), so the wire never reports 'E' (PG's
     * failed-transaction state); the variance is documented in
     * ERRORS.md and the wave report (T-2's proto-DST finding closed). */
    u32 n = a_pgwire_ready(s->tx ? 'T' : 'I', scratch, sizeof scratch);
    return sess_out(s, scratch, n);
}

/* ---- alpha wave-3: the structured-error boundary -------------------------
 * Every wire failure funnels here: the process slot is raised (or the
 * parser's raise for the same failure is adopted — position, hint and
 * suggestion survive), the site's SQLSTATE and message stay the C/M
 * authority (byte-compat), and the ErrorResponse carries the full field
 * set: S,V,C,M + D,H,P,p,q,W (F,L,R debug-only). This one function is
 * the sweep's chokepoint — all sess_error sites gain the structured
 * fields without touching their bytes. */

/* SQLSTATE-first catalog-id recovery: the D3 table/sites own the C
 * field; this map restores the stable identity for the record. Message
 * refinement only where the code alone is ambiguous. 0.0.2 item-58
 * Δ3: the map moved to the catalog module (a_err_classify_sqlstate —
 * the sweep and the boundary share one law); XX000 resolves to the
 * enumerated handler row (E0033), never a syntax family. */
static u32 pg_err_id(const char* code, const char* msg){
    return a_err_classify_sqlstate(code, msg);
}

/* the debug-log surface: one structured line per raise when
 * ALECTO_ERR_DEBUG is set (the same env gates the wire's F/L/R trio).
 * 0.0.2 item-58 Δ9: the storm filter guards this path — repeats of an
 * (id, fingerprint) class inside the window collapse to one line plus
 * the held-count note when the window closes. */
static void pg_err_debug(const AErr* a, const char* file, int line){
    if (!a || !a->err_id || !getenv("ALECTO_ERR_DEBUG")) return;
    u64 held = 0;
    if (!a_err_storm_should_log(a->err_id,
                                a->fingerprint_set ? a->fingerprint : 0,
                                pg_now_us(), &held))
        return;
    if (held)
        fprintf(stderr, "[aerr] ALECTO-E%04u repeated %llu times in 5s, "
                "suppressing\n", a->err_id % 10000u,
                (unsigned long long)held);
    char lb[A_ERR_MESSAGE_MAX + A_ERR_CTX_MAX * A_ERR_CTX_FRAME_MAX + 64];
    u32 n = a_err_debug_line(a, NULL, lb, (u32)sizeof lb);
    if (n == (u32)A_ERR_TOOBIG || n == (u32)A_ERR_IO) return;
    fprintf(stderr, "[aerr] %s:%d %s", file, line, lb);
}

static int sess_error_raised_at(APgwireSession* s, const char* code,
                                const char* msg, const char* raised,
                                const char* file, int line){
    AErr* a = a_err_last();
    u32 id = pg_err_id(code, msg);
    const AErrCat* cat = a_err_cat(id);
    /* adopt the parser's (or a site's pre-raise's) record when its
     * primary matches — position, hint and suggestion survive; else a
     * fresh raise from the site's (code, msg) */
    const char* match = raised ? raised : msg;
    if (a->err_id && match && match[0] && strcmp(a->message, match) == 0){
        a->err_id = id;
        if (cat) a->severity = cat->severity;
    } else {
        a = a_err_set_msg(id, "%s", msg ? msg : "");
    }
    if (!a) return A_ERR_CORRUPT;
    /* the site's SQLSTATE is the wire authority (D3 law); the record
     * reflects what the client actually saw */
    snprintf(a->sqlstate, sizeof a->sqlstate, "%s", code);
    /* 0.0.2 item-58 Δ6/Δ8: the telemetry boundary — the fingerprint of
     * the statement that failed, the correlation ids (session, seq),
     * and the sys.error_stats fold. One chokepoint; every sess_error
     * site gains all three without touching its bytes. */
    a_err_set_fingerprint(s->cur_fp);
    a_err_set_correlation(s->backend_id, ++s->err_seq);
    a_err_stats_note(a->err_id, s->cur_fp, pg_now_us());
    pg_err_debug(a, file, line);
    u8 scratch[2048];
    u32 n = a_pgwire_error_full(a, a_err_severity_str(a->severity), code,
                                msg, file, line, scratch, sizeof scratch);
    if (n == (u32)A_ERR_TOOBIG)
        n = a_pgwire_error("ERROR", code, msg, scratch, sizeof scratch);
    if (n == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
    int rc = sess_out(s, scratch, n);
    if (rc != A_OK) return rc;
    /* the ErrorResponse is on the wire: report failure to the caller so
     * statement chains stop and the extended protocol skips until Sync */
    return A_ERR_CORRUPT;
}

/* the 113-site sweep: the macro keeps every call site untouched while
 * giving each its own __FILE__/__LINE__ for the debug F/L/R trio */
#define sess_error(s, code, msg) \
    sess_error_raised_at((s), (code), (msg), NULL, __FILE__, __LINE__)
#define sess_error_raised(s, code, msg, raised) \
    sess_error_raised_at((s), (code), (msg), (raised), __FILE__, __LINE__)

#define A_PG_TXN_STEPS 4096
/* retire a finished txn: free immediately when quiesced, else park it
 * until its in-flight rows resolve (a_txn_free's zombie law) */
static void pg_tx_retire(APgwireSession* s, ATxn* t){
    if (!t) return;
    if (a_txn_inflight(t) == 0){ a_txn_free(t); return; }
    if (s->n_tx_ret < (u32)(sizeof s->tx_ret / sizeof s->tx_ret[0])){
        s->tx_ret[s->n_tx_ret++] = t;
        return;
    }
    a_txn_free(t);                        /* table full: bounded leak */
}
static void pg_tx_retire_drain(APgwireSession* s){
    u32 w = 0;
    for (u32 i = 0; i < s->n_tx_ret; i++){
        ATxn* t = s->tx_ret[i];
        if (a_txn_inflight(t) == 0) a_txn_free(t);
        else s->tx_ret[w++] = t;
    }
    s->n_tx_ret = w;
}

static int pg_txn_commit_step(APgwireSession* s){
    int rc = a_txn_commit(s->tx);
    s->tx_steps++;
    if (rc == A_OK){
        pg_tx_retire(s, s->tx);
        s->tx = NULL;
        s->tx_committing = 0;
        int r1 = sess_msg(s, 'C', (const u8*)"COMMIT", 6);
        if (r1 != A_OK) return r1;
        return sess_ready(s);          /* the bracket's closing 'I' */
    }
    if (rc == A_ERR_BUSY){
        if (s->tx_steps >= A_PG_TXN_STEPS){
            a_txn_abort(s->tx);
            pg_tx_retire(s, s->tx);
            s->tx = NULL;
            s->tx_committing = 0;
            int r1 = sess_error(s, "40001",
                                "the transaction conflicted or did not "
                                "settle; retry with a fresh transaction");
            if (r1 != A_OK) return r1;
            return sess_ready(s);
        }
        return A_OK;                      /* parked: the pump re-enters */
    }
    a_txn_abort(s->tx);
    pg_tx_retire(s, s->tx);
    s->tx = NULL;
    s->tx_committing = 0;
    {
        int r1 = sess_error(s, a_pg_sqlstate(rc), "the commit failed");
        if (r1 != A_OK) return r1;
    }
    return sess_ready(s);
}


/* ================= w-sec item 68: the agent statement wall ==============
 * a_pgwire_session_key binds an authenticated api key to the session:
 * the key verifies against the auth store (scopes -> claims), its
 * durable guardrail profile loads (absent -> the scope defaults:
 * READ=read, WRITE=read|write, ADMIN=all), and from here every
 * statement runs the AST wall ahead of the engine. The claims ride
 * every plan build — an agent session is an RLS principal. */
static u64 pg_now_us(void);    /* w-sec items 70+72: defined with the serve loop */
int a_pgwire_session_key(APgwireSession* s, AAuth* auth, const char* key){
    if (!s || !auth || !key) return A_ERR_IO;
    AClaims c;
    int rc = a_auth_apikey_verify(auth, key, &c);
    if (rc != A_OK) return rc;
    AKeyGuardSpec g;
    rc = a_auth_keyguard_get(auth, key, &g);
    if (rc == A_ERR_NOTFOUND){
        /* no profile: the scope mask is the wall (the existing keys' law) */
        memset(&g, 0, sizeof g);
        g.classes = (c.flags & A_AUTH_SCOPE_ADMIN) ? (A_STCLASS_READ |
                                                     A_STCLASS_WRITE |
                                                     A_STCLASS_DDL)
                  : (c.flags & A_AUTH_SCOPE_WRITE) ? (A_STCLASS_READ |
                                                     A_STCLASS_WRITE)
                  : (c.flags & A_AUTH_SCOPE_READ)  ? A_STCLASS_READ : 0;
    } else if (rc != A_OK){
        return rc;
    }
    s->rclaims.uid = c.user_id;
    s->rclaims.tenant_id = c.tenant_id;
    s->rclaims.role = c.role;
    s->claims_set = 1;
    s->guard = g;
    memset(&s->grun, 0, sizeof s->grun);
    s->guarded = 1;
    /* w-sec item 70: the scoped-key bind is a scope grant — the audit
     * chain records the principal (uid/tenant in the structured
     * fields); the key material itself never enters a log (the item-75
     * secret-hygiene law) */
    a_audit_event_default(A_AUDIT_SCOPE_GRANT, c.user_id, c.tenant_id,
                          pg_now_us(), "api key bound to session");
    return A_OK;
}

/* the wall's wire answers. class/table denials carry the structured
 * record (E0029/E0030) + the 42501 SQLSTATE; budget/rate denials
 * carry E0010 with the wait-retry hint (the plan's gate wording). */
static void pg_guard_deny_class(APgwireSession* s, u32 cls){
    const char* name = (cls == A_STCLASS_READ)  ? "read"
                     : (cls == A_STCLASS_WRITE) ? "write" : "ddl";
    AErr* a = a_err_set(A_EID_STMT_CLASS_DENIED, name);
    if (a)
        a_err_set_detail("the key's guardrail profile does not allow "
                         "this statement class (%s)", name);
    char msg[128];
    snprintf(msg, sizeof msg,
             "statement class \"%s\" is denied for this api key", name);
    sess_error_raised(s, "42501", msg, msg);
}

static void pg_guard_deny_table(APgwireSession* s, const char* table){
    char msg[160];
    snprintf(msg, sizeof msg,
             "table \"%s\" is forbidden for this api key", table);
    AErr* a = a_err_set(A_EID_TABLE_FORBIDDEN, table);
    if (a)
        a_err_set_detail("the key's guardrail profile forbids this table");
    sess_error_raised(s, "42501", msg, msg);
}

static void pg_guard_deny_budget(APgwireSession* s, int over){
    const char* what = over == 1 ? "row" : "byte";
    AErr* a = a_err_set_msg(A_EID_INSUFFICIENT_RESOURCES,
                            "api key %s budget exceeded", what);
    if (a)
        a_err_set_hint("wait for the budget window and retry the "
                       "statement (wait-retry)");
    char msg[128];
    snprintf(msg, sizeof msg, "api key %s budget exceeded", what);
    sess_error_raised(s, "54000", msg, msg);
}

/* the wall's statement gate (parsed statements): class + forbidden
 * tables + rate admission + per-statement budget reset. Sends the
 * denial itself; returns A_OK to execute, A_ERR_CORRUPT when denied. */
static int pg_guard_stmt(APgwireSession* s, const ASqlStmt* st){
    if (!s->guarded) return A_OK;
    u32 cls = 0;
    const char* table = NULL;
    int rc = a_guard_check(&s->guard, st, &cls, &table);
    if (rc == 1){
        pg_guard_deny_class(s, cls);
        return A_ERR_CORRUPT;
    }
    if (rc == 2){
        pg_guard_deny_table(s, table);
        return A_ERR_CORRUPT;
    }
    if (rc != A_OK) return rc;
    rc = a_guard_admit(&s->guard, &s->grun,
                       s->env ? s->env->now_us : 0);
    if (rc == A_ERR_TOOBIG){
        AErr* a = a_err_set_msg(A_EID_INSUFFICIENT_RESOURCES,
                                "api key rate cap exceeded");
        if (a)
            a_err_set_hint("wait for the rate window to roll over and "
                           "retry the statement (wait-retry)");
        char msg[128];
        snprintf(msg, sizeof msg, "api key rate cap exceeded");
        sess_error_raised(s, "54000", msg, msg);
        return A_ERR_CORRUPT;
    }
    a_guard_stmt_reset(&s->grun);
    return A_OK;
}

/* forward: the shared epoll loop (the v2.1 a_pgwire_serve body) */
static int pg_serve_loop(ANode* node, ACatalog* cat, AEnv* env, int lfd,
                         u32 max_sessions, u64 deadline_us,
                         const ACredTable* creds);
static void pg_set_nonblock(int fd);

int a_pgwire_serve(ANode* node, ACatalog* cat, AEnv* env, u16 port,
               u32 max_sessions, u64 deadline_us){
    if (!env || !env->tcp_listen) return A_ERR_IO;
    int lfd = env->tcp_listen(env, port);
    if (lfd < 0) return A_ERR_IO;
    pg_set_nonblock(lfd);       /* the accept-drain loop needs EAGAIN */
    return pg_serve_loop(node, cat, env, lfd, max_sessions, deadline_us,
                         NULL);
}



/* ============================== pg_catalog ============================== */

const char* const a_pgwire_catalog_views[] = {
    "pg_type", "pg_class", "pg_namespace", "pg_attribute", "pg_database"
};
const u32 a_pgwire_catalog_view_count = 5;

enum { V_PG_TYPE = 0, V_PG_CLASS, V_PG_NAMESPACE, V_PG_ATTRIBUTE, V_PG_DATABASE };

typedef struct { const char* name; u32 oid; } APgwireCatCol;

static const APgwireCatCol pg_type_cols[] = {
    { "oid", 26 }, { "typname", 19 }, { "typnamespace", 26 },
    { "typlen", 21 }, { "typbyval", 16 }, { "typtype", 18 },
    { "typcategory", 18 }, { "typispreferred", 16 }, { "typisdefined", 16 },
    { "typinput", 26 }, { "typoutput", 26 }, { "typalign", 18 },
    { "typstorage", 18 }, { "typarray", 26 },
};
#define PG_TYPE_NCOLS 14u

typedef struct {
    const char* oid, *name, *typlen, *byval, *ttype, *cat, *arr;
} APgwireTypeRow;

/* static pg_type rows (oid, name, typlen, byval, type, category, typarray);
 * typinput/typoutput are 0 (no regproc oids exposed), align 'i', storage 'p' */
static const APgwireTypeRow pg_types[] = {
    { "16",    "bool",        "1",  "t", "b", "B", "1000" },
    { "17",    "bytea",      "-1",  "f", "b", "U", "1001" },
    { "18",    "char",        "1",  "t", "b", "Z", "1002" },
    { "19",    "name",       "64",  "t", "b", "S", "1003" },
    { "20",    "int8",        "8",  "t", "b", "N", "1016" },
    { "21",    "int2",        "2",  "t", "b", "N", "1005" },
    { "23",    "int4",        "4",  "t", "b", "N", "1007" },
    { "24",    "regproc",     "4",  "t", "b", "N", "1008" },
    { "25",    "text",       "-1",  "f", "b", "S", "1009" },
    { "26",    "oid",         "4",  "t", "b", "N", "1028" },
    { "114",   "json",       "-1",  "f", "b", "U", "199"  },
    { "143",   "xml",        "-1",  "f", "b", "U", "143"  },
    { "700",   "float4",      "4",  "t", "b", "N", "1021" },
    { "701",   "float8",      "8",  "t", "b", "N", "1022" },
    { "705",   "unknown",    "-2",  "f", "b", "X", "0"    },
    { "790",   "money",       "8",  "t", "b", "N", "791"  },
    { "829",   "macaddr",     "6",  "f", "b", "U", "1040" },
    { "869",   "inet",       "-1",  "f", "b", "I", "1041" },
    { "650",   "cidr",       "-1",  "f", "b", "I", "651"  },
    { "1042",  "bpchar",     "-1",  "f", "b", "S", "1014" },
    { "1043",  "varchar",    "-1",  "f", "b", "S", "1015" },
    { "1082",  "date",        "4",  "t", "b", "D", "1182" },
    { "1083",  "time",        "8",  "t", "b", "D", "1183" },
    { "1114",  "timestamp",   "8",  "t", "b", "D", "1115" },
    { "1184",  "timestamptz", "8",  "t", "b", "D", "1185" },
    { "1186",  "interval",   "16",  "f", "b", "T", "1187" },
    { "1266",  "timetz",     "12",  "f", "b", "D", "1270" },
    { "1560",  "bit",        "-1",  "f", "b", "V", "1561" },
    { "1562",  "varbit",     "-1",  "f", "b", "V", "1563" },
    { "1700",  "numeric",    "-1",  "f", "b", "N", "1231" },
    { "2950",  "uuid",       "16",  "f", "b", "U", "2951" },
    { "3802",  "jsonb",      "-1",  "f", "b", "U", "3807" },
};
#define PG_TYPE_NROWS ((u32)(sizeof pg_types / sizeof pg_types[0]))

static void pg_type_row(u32 r, const char* v[PG_TYPE_NCOLS]){
    static char tinput[] = "0", talign[] = "i", tstor[] = "p",
                ttrue[] = "t", ns[] = "11";
    v[0] = pg_types[r].oid;    v[1] = pg_types[r].name;  v[2] = ns;
    v[3] = pg_types[r].typlen; v[4] = pg_types[r].byval;
    v[5] = pg_types[r].ttype;  v[6] = pg_types[r].cat;
    v[7] = ttrue;              v[8] = ttrue;
    v[9] = tinput;             v[10] = tinput;
    v[11] = talign;            v[12] = tstor;
    v[13] = pg_types[r].arr;
}

static const APgwireCatCol pg_class_cols[] = {
    { "oid", 26 }, { "relname", 19 }, { "relnamespace", 26 },
    { "reltype", 26 }, { "relkind", 18 }, { "relnatts", 21 },
    { "relhasindex", 16 }, { "relpersistence", 18 },
};
#define PG_CLASS_NCOLS 8u

static const APgwireCatCol pg_namespace_cols[] = {
    { "oid", 26 }, { "nspname", 19 }, { "nspowner", 26 },
};
#define PG_NAMESPACE_NCOLS 3u

static const char* const pg_namespace_rows[][3] = {
    { "11", "pg_catalog", "10" },
    { "2200", "public", "10" },
};

static const APgwireCatCol pg_attribute_cols[] = {
    { "attrelid", 26 }, { "attname", 19 }, { "atttypid", 26 },
    { "attnum", 21 }, { "attnotnull", 16 },
};
#define PG_ATTRIBUTE_NCOLS 5u

static const APgwireCatCol pg_database_cols[] = {
    { "oid", 26 }, { "datname", 19 }, { "datallowconn", 16 },
    { "datistemplate", 16 },
};
#define PG_DATABASE_NCOLS 4u

static const char* const pg_database_rows[][4] = {
    { "1", "template1", "t", "t" },
    { "5", "postgres", "t", "f" },
    { "16358", "alecto", "t", "f" },
};

/* AColType -> PostgreSQL type oid (also used by RowDescription) */
static u32 pg_col_oid(u8 actype){
    switch (actype){
        case A_COL_U64:
        case A_COL_I64: return 20;    /* int8   */
        case A_COL_F64: return 701;   /* float8 */
        case A_COL_STR: return 25;    /* text   */
        case A_COL_VARIANT: return 114;    /* json   */
        case A_COL_VECTOR: return 1021;    /* float4[] */
        case A_COL_TS: return 1114;        /* timestamp */
        case A_COL_BLOB_REF: return 17;    /* bytea  */
        default: return 25;
    }
}

/* ---- dynamic row materialization (pg_class / pg_attribute) ---- */

typedef struct {
    char*  pool;                 /* backing bytes for all strings */
    u32    used, cap;
    const char** ptrs;            /* nrows*ncols pointers */
    u32    nrows;
    int    oom;
} APgwireMat;

static const char* mat_str(APgwireMat* m, const char* fmt, ...){
    if (m->oom) return "";
    char tmp[128];
    va_list ap;
    va_start(ap, fmt);
    int wn = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (wn < 0 || (u32)wn >= sizeof tmp){ m->oom = 1; return ""; }
    if (m->used + (u32)wn + 1 > m->cap){ m->oom = 1; return ""; }
    memcpy(m->pool + m->used, tmp, (u32)wn + 1);
    const char* r = m->pool + m->used;
    m->used += (u32)wn + 1;
    return r;
}

static void mat_free(APgwireMat* m){
    free(m->pool);
    free(m->ptrs);
}

static int pg_table_rows(APgwireSession* s, u32 max_tab, ATableDef* defs, u32* n){
    /* enumerate catalog tables id 1..count into defs */
    *n = 0;
    u32 cnt = (u32)a_catalog_count(s->cat);
    if (cnt > max_tab) cnt = max_tab;
    for (u32 id = 1; id <= cnt; id++)
        if (a_catalog_get(s->cat, id, &defs[*n]) == A_OK) (*n)++;
    return A_OK;
}

static int pg_mat_class(APgwireSession* s, APgwireMat* m, u32 max_rows){
    static const char* const vnames[5] = {
        "pg_type", "pg_class", "pg_namespace", "pg_attribute", "pg_database"
    };
    static const char* vnatts[5] = { "14", "8", "3", "5", "4" };
    ATableDef defs[64];              /* catalog views enumerate <= 64 tables */
    u32 ntabs = 0;
    pg_table_rows(s, 64, defs, &ntabs);
    u32 total = 5 + ntabs;
    if (total > max_rows) total = max_rows;
    m->ptrs = (const char**)malloc((size_t)total * PG_CLASS_NCOLS * sizeof(char*));
    m->pool = (char*)malloc(8192 + (size_t)total * 96);
    if (!m->ptrs || !m->pool){ m->oom = 1; return A_ERR_NOMEM; }
    m->cap = 8192u + total * 96u;
    m->nrows = 0;
    for (u32 r = 0; r < total && !m->oom; r++){
        const char** v = m->ptrs + m->nrows * PG_CLASS_NCOLS;
        if (r < 5){
            v[0] = mat_str(m, "%u", 12400u + r);
            v[1] = vnames[r];
            v[2] = "11";
            v[3] = "0";
            v[4] = "v";
            v[5] = vnatts[r];
            v[6] = "f";
            v[7] = "p";
        } else {
            ATableDef* d = &defs[r - 5];
            v[0] = mat_str(m, "%u", 20000u + (u32)(r - 5) + 1u);
            v[1] = mat_str(m, "%s", d->name);
            v[2] = "2200";
            v[3] = mat_str(m, "%u", 40000u + (u32)(r - 5) + 1u);
            v[4] = "r";
            v[5] = mat_str(m, "%u", d->ncols);
            v[6] = "f";
            v[7] = "p";
        }
        m->nrows++;
    }
    return m->oom ? A_ERR_NOMEM : A_OK;
}

static int pg_mat_attribute(APgwireSession* s, APgwireMat* m, u32 max_rows){
    ATableDef defs[64];              /* catalog views enumerate <= 64 tables */
    u32 ntabs = 0;
    pg_table_rows(s, 64, defs, &ntabs);
    u64 total = 0;
    for (u32 i = 0; i < ntabs; i++) total += defs[i].ncols;
    if (total > max_rows) total = max_rows;
    m->ptrs = (const char**)malloc((size_t)(total ? total : 1) *
                                   PG_ATTRIBUTE_NCOLS * sizeof(char*));
    m->pool = (char*)malloc(4096 + (size_t)total * 112);
    if (!m->ptrs || !m->pool){ m->oom = 1; return A_ERR_NOMEM; }
    m->cap = 4096u + (u32)total * 112u;
    m->nrows = 0;
    for (u32 t = 0; t < ntabs && !m->oom; t++){
        u64 relid = 20000u + (u64)t + 1u;
        for (u32 c = 0; c < defs[t].ncols && (u64)m->nrows < total; c++){
            const char** v = m->ptrs + m->nrows * PG_ATTRIBUTE_NCOLS;
            v[0] = mat_str(m, "%llu", (unsigned long long)relid);
            v[1] = mat_str(m, "%s", defs[t].cols[c].name);
            v[2] = mat_str(m, "%u", pg_col_oid(defs[t].cols[c].type));
            v[3] = mat_str(m, "%u", c + 1);
            v[4] = defs[t].cols[c].nullable ? "f" : "t";
            m->nrows++;
        }
    }
    return m->oom ? A_ERR_NOMEM : A_OK;
}

/* ===================== SQL bridge (default lowering) ==================== */

typedef struct APgwireRun {
    APgwireSession* s;
    u64  skip;        /* portal resume: rows already emitted   */
    u64  limit;        /* max rows this round; A_U64_MAX = inf  */
    u64  emitted;      /* rows emitted THIS round               */
    int  suspended;    /* hit the limit with more behind        */
    int  dry;          /* Describe: emit no rows                */
    u32  ncols;       /* 1 => emit v only; 2 => (k, v)         */
    /* v2.1: first-Execute resume buffer (portal result streaming) */
    APgwirePortal* buf;        /* set: rows past the budget drain here */
    u64  buf_n;                /* rows appended to buf                 */
    int  roverflow;            /* buffer full: caller falls back to skip */
    /* v2.1: COPY TO STDOUT — stage PG text-format TSV instead of DataRows */
    int  copy_out;
    int  copy_bin;      /* 0.0.2 item 55: the PG binary COPY format (the
                         * text branch stays the default; the binary rows
                         * stage as int8 big-endian pairs) */
    char co[A_PG_COPY_STAGE];   /* staged TSV bytes pending a 'd' frame   */
    u32  co_len;
    /* v2.1.2 BUG-Q3: set when the statement is the bare SUM/AVG/MIN/MAX
     * shape — run_sink turns the engine's empty-aggregate row (0,0 with
     * agg_n==0) into a wire NULL field (length -1) */
    int  agg_null;
    /* v2.1: RowDescription capture for the Describe cache (best-effort) */
    u8*  cap;
    u32  cap_len, cap_max;
    /* w-sec item 68: budget denial flags — run_sink charges the guard
     * per shipped row/byte and latches the over-budget kind here; the
     * executor error branch renders the specific E0010 answer */
    int  budget_denied;
    int  budget_over;         /* a_guard_over_budget's 1 (rows) / 2 (bytes) */
} APgwireRun;

/* append serialized bytes to the run's RowDescription capture buffer */
static int pg_cap_append(APgwireRun* r, const u8* b, u32 n){
    if (!r->cap) return A_OK;
    if ((u64)r->cap_len + n > r->cap_max){
        u32 nc = r->cap_max ? r->cap_max : 512;
        /* v2.1.2 (class-law audit): u64 math — the u32 doubling loop
         * wrapped past 2^31 into a shrinking realloc. RowDescription
         * captures are tens of bytes; anything past 2^30 is not a 'T'. */
        while ((u64)nc < (u64)r->cap_len + n){
            if (nc > (1u << 30)) return A_ERR_TOOBIG;
            nc *= 2;
        }
        u8* nb = (u8*)realloc(r->cap, nc);
        if (!nb) return A_ERR_NOMEM;    /* capture stays best-effort */
        r->cap = nb;
        r->cap_max = nc;
    }
    memcpy(r->cap + r->cap_len, b, n);
    r->cap_len += n;
    return A_OK;
}

/* The executor's row sink: one wire 'D' per row (or staged TSV for
 * COPY TO), honoring skip (resume), dry (Describe), the round limit,
 * and the resume-buffer drain. The BUG-Q3 empty-aggregate translation
 * below is the wire's standard-compliance layer, not the engine's. */
static int run_sink(void* ctx, const AExecOut* b){
    APgwireRun* r = (APgwireRun*)ctx;
    APgwireSession* s = r->s;
    /* BUG-Q3: the engine's empty-aggregate signature — exactly one row
     * (0, 0) and agg_n == 0 (nothing folded) — is the SQL standard's
     * NULL case. Narrow by shape: a single-item SUM/AVG/MIN/MAX whose
     * final batch carries one (0,0) row and zero folded rows. A grouped
     * aggregate's earlier batches carry agg_n == 0 too (the fields ride
     * only the FINAL batch) but never the n==1/(0,0) signature; a
     * grouped final batch with one row has agg_n > 0. */
    int agg_empty_null = r->agg_null && b->agg_n == 0 && b->n == 1 &&
                         b->rows[0].key == 0;
    /* A32: the cancel poll rides every batch — the single-threaded loop
     * cannot serve the cancel connection any other way mid-scan; then
     * the flag check aborts the executor with the canceled class */
    pg_cancel_poll();
    if (s->cancel_pending)
        return A_ERR_TOOBIG;           /* the executor aborts on an error
                                         * code (NOT the suspend code 1);
                                         * pg_exec_plan's tail maps the
                                         * flag to E0025 before the budget
                                         * branch */
    for (u32 i = 0; i < b->n; i++){
        if (r->copy_out && r->copy_bin){
            /* 0.0.2 item 55: PG binary COPY — one tuple per row:
             * i16 nfields, per field i32 len + bytes (int8 BE here);
             * the signature header and the i16 -1 trailer frame around
             * the stream (pg_copy_out_binary) */
            u8 row[26];
            u32 rn = 0;
            row[rn++] = 0; row[rn++] = 2;               /* nfields */
            pg_be32(row + rn, 8); rn += 4;               /* k len */
            pg_be32(row + rn, (u32)(b->rows[i].key >> 32)); rn += 4;
            pg_be32(row + rn, (u32)b->rows[i].key); rn += 4;
            pg_be32(row + rn, 8); rn += 4;               /* v len */
            pg_be32(row + rn, (u32)(b->rows[i].val >> 32)); rn += 4;
            pg_be32(row + rn, (u32)b->rows[i].val); rn += 4;
            if (r->co_len + rn > sizeof r->co){
                int rc = sess_msg(s, 'd', (const u8*)r->co, r->co_len);
                if (rc != A_OK) return rc;
                r->co_len = 0;
            }
            if (s->guarded){
                a_guard_charge(&s->grun, 1, (u64)rn);
                if ((r->budget_over = a_guard_over_budget(&s->guard,
                                                           &s->grun)) != 0){
                    r->budget_denied = 1;
                    return A_ERR_TOOBIG;
                }
            }
            memcpy(r->co + r->co_len, row, rn);
            r->co_len += rn;
            r->emitted++;
            continue;
        }
        if (r->copy_out){
            /* COPY TO STDOUT: stage "k\tv\n" (or "v\n") as TSV text and
             * flush a CopyData frame when the staging buffer nears full */
            char row[96];
            int wn;
            if (r->ncols == 1){
                /* BUG-Q3: the empty nullable-aggregate row is the standard
                 * NULL — COPY's text spelling of NULL is \N */
                wn = agg_empty_null
                    ? snprintf(row, sizeof row, "\\N\n")
                    : snprintf(row, sizeof row, "%llu\n",
                               (unsigned long long)b->rows[i].val);
            } else {
                wn = snprintf(row, sizeof row, "%llu\t%llu\n",
                              (unsigned long long)b->rows[i].key,
                              (unsigned long long)b->rows[i].val);
            }
            if (wn <= 0 || (u32)wn >= sizeof row) return A_ERR_TOOBIG;
            if (r->co_len + (u32)wn > sizeof r->co){
                int rc = sess_msg(s, 'd', (const u8*)r->co, r->co_len);
                if (rc != A_OK) return rc;
                r->co_len = 0;
            }
            if (s->guarded){
                a_guard_charge(&s->grun, 1, (u64)wn);
                if ((r->budget_over = a_guard_over_budget(&s->guard,
                                                           &s->grun)) != 0){
                    r->budget_denied = 1;
                    return A_ERR_TOOBIG;
                }
            }
            memcpy(r->co + r->co_len, row, (u32)wn);
            r->co_len += (u32)wn;
            r->emitted++;
            continue;
        }
        if (r->skip > 0){ r->skip--; continue; }
        if (r->dry){
            r->suspended = 0;
            return 1;              /* Describe: stop at the first row */
        }
        if (r->limit != A_U64_MAX && r->emitted >= r->limit){
            if (r->buf){
                /* portal streaming: drain the rest of the batch stream
                 * into the resume buffer (bounded; overflow falls back
                 * to the skip-resume path) */
                if (r->buf_n >= A_PG_PORTAL_ROWS){ r->roverflow = 1; return 1; }
                if (r->buf_n >= r->buf->rbuf_cap){
                    u32 nc = r->buf->rbuf_cap ? r->buf->rbuf_cap * 2 : 1024;
                    if (nc > A_PG_PORTAL_ROWS) nc = A_PG_PORTAL_ROWS;
                    AExecRow* nb = (AExecRow*)realloc(
                        r->buf->rbuf, (size_t)nc * sizeof(AExecRow));
                    if (!nb){ r->roverflow = 1; return 1; }
                    r->buf->rbuf = nb;
                    r->buf->rbuf_cap = nc;
                }
                r->buf->rbuf[r->buf_n] = b->rows[i];
                r->buf_n++;
                continue;
            }
            r->suspended = 1;
            return 1;
        }
        char kbuf[24], vbuf[24];
        snprintf(kbuf, sizeof kbuf, "%llu",
                 (unsigned long long)b->rows[i].key);
        snprintf(vbuf, sizeof vbuf, "%llu",
                 (unsigned long long)b->rows[i].val);
        u8 scratch[96];
        u32 n;
        if (r->ncols == 1){
            /* one output column: the (k,v) row carries the projected
             * value in v (see the 1-vs-2-column mapping in the header).
             * BUG-Q3: the engine's bare-aggregate-over-empty row is
             * (0, 0) with agg_n == 0 — the SQL standard says the column
             * is NULL, and a_pgwire_data_row_text already spells a NULL
             * entry (length -1) for a NULL string. */
            const char* v1[1];
            v1[0] = agg_empty_null ? NULL : vbuf;
            n = a_pgwire_data_row_text(1, v1, scratch, sizeof scratch);
        } else {
            const char* v2[2] = { kbuf, vbuf };
            n = a_pgwire_data_row_text(2, v2, scratch, sizeof scratch);
        }
        if (n == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
        /* w-sec item 68: charge the budget BEFORE the row ships — a
         * row that crosses the cap never touches the wire */
        if (s->guarded){
            a_guard_charge(&s->grun, 1, (u64)n);
            if ((r->budget_over = a_guard_over_budget(&s->guard,
                                                       &s->grun)) != 0){
                r->budget_denied = 1;
                return A_ERR_TOOBIG;
            }
        }
        int rc = sess_out(s, scratch, n);
        if (rc != A_OK) return rc;
        r->emitted++;
    }
    return 0;
}

/* resolve the output columns of a plain SELECT (see file header for the
 * 1-vs-2-column mapping of the wave-2 (k,v) row shape) */
typedef struct { char name[64]; u32 oid; int agg_nullable; } APgwireOutCol;

static int pg_out_cols(APgwireSession* s, const ASqlStmt* st, APgwireOutCol cols[],
                      u32* nout, char* why){
    ATableDef def;
    int have_def = 0;
    if (st->from_table && st->from_table->col &&
        a_catalog_lookup(s->cat, st->from_table->col, &def) == A_OK)
        have_def = 1;

    if (st->n_items == 0){
        if (!have_def){ snprintf(why, 128, "table in SELECT * does not exist");
                        return A_ERR_NOTFOUND; }
        for (u32 i = 0; i < 2 && i < def.ncols; i++){
            snprintf(cols[i].name, sizeof cols[i].name, "%s", def.cols[i].name);
            cols[i].oid = pg_col_oid(def.cols[i].type);
        }
        /* v2.1.2 (bug-hunt net-query-07): *nout was unconditionally 2 —
         * a 1-column table left cols[1] as uninitialized stack that
         * COPY TO STDOUT fed to strlen/serialization before any planner
         * validation. Report the table's real column count; the 1-column
         * row shape streams as the single projected value. */
        *nout = def.ncols < 2 ? def.ncols : 2;
        return A_OK;
    }
    if (st->n_items > 2){ snprintf(why, 128, "too many select items"); return A_ERR_TOOBIG; }
    for (u32 i = 0; i < st->n_items; i++){
        const ASqlExpr* e = st->items[i].e;
        const char* nm = NULL;
        u32 oid = 25;
        int agg_nullable = 0;
        if (!e){ snprintf(why, 128, "malformed select item"); return A_ERR_CORRUPT; }
        if (st->items[i].alias[0]) nm = st->items[i].alias[0];
        else if (e->kind == SX_COL && e->col) nm = e->col;
        else if (e->kind == SX_FUNC && e->col){
            nm = e->col; oid = 20;       /* aggregates report int8 */
            /* v2.1.2 BUG-Q3 (docs/bug-hunt/query-exec-01-03.md): the SQL
             * standard returns NULL for SUM/AVG/MIN/MAX over an empty
             * input (COUNT stays 0). The engine's no-NULL (k,v) model
             * publishes the bare-aggregate row (0, 0) with agg_n == 0 —
             * run_sink translates THAT shape to a wire NULL (length -1),
             * so pgwire clients see the standard result while the engine
             * keeps its documented model. */
            if (strcasecmp(e->col, "sum")==0 || strcasecmp(e->col, "avg")==0 ||
                strcasecmp(e->col, "min")==0 || strcasecmp(e->col, "max")==0)
                agg_nullable = 1;
        }
        else nm = "?column?";
        if (e->kind == SX_COL && e->col && have_def)
            for (u32 c = 0; c < def.ncols; c++)
                if (strcmp(def.cols[c].name, e->col) == 0)
                    oid = pg_col_oid(def.cols[c].type);
        snprintf(cols[i].name, sizeof cols[i].name, "%s", nm);
        cols[i].oid = oid;
        cols[i].agg_nullable = agg_nullable;
    }
    *nout = st->n_items;
    return A_OK;
}

/* ---- D3 (alpha): the canonical A_ERR_* -> SQLSTATE table ----------------
 * One row per engine error code that can cross the wire — complete; the
 * operability battery walks every entry. Site literals override the
 * table where SQL's class semantics demand the specific code; those
 * overrides are statement-level facts, not engine-code mappings:
 *   42P01 undefined_table       planner: the FROM relation does not exist
 *   0A000 feature_not_supported planner/pg_out_cols: statement shape
 *   42601 syntax_error, 42703 undefined_column, 42P02 undefined_parameter,
 *   08P01 protocol_violation, 54000 program limits — literals at their
 *   raising sites, unchanged by this table.
 * The table rows (SQLSTATE class per the SQL standard / PostgreSQL):
 *   IO       58030 io_error — the operation's I/O failed
 *   NOMEM    54000 program_limit_exceeded — matches the existing 54000 use
 *   CORRUPT  XX001 data_corrupted — checksum/magic failed loudly
 *   NOTFOUND 02000 no_data — the engine's "key absent" (a planner-missing
 *            relation refines to 42P01 at its site)
 *   BUSY     40001 serialization_failure — retryable; stock drivers
 *            auto-retry on this class (was a misleading 0A000)
 *   TOOBIG   22001 string_data_right_truncation — a data-size limit
 *            crossed mid-execution (shape/program-limit sites keep
 *            0A000/54000)
 *   DIVERGED XX001 — the durable log diverged from the cluster inside
 *            the applied prefix: the bytes cannot be trusted
 *   WALHOLE  XX001 — a WAL block was never durably flushed: the tail
 *            past it is torn
 *   CLOSED   57P01 admin_shutdown — the serving node went away
 *   RANGE    22003 numeric_value_out_of_range (BUG-Q2 checked int8 fold)
 *   A_OK     00000 successful_completion (the walk asserts it)
 */
const char* a_pg_sqlstate(int rc){
    switch (rc){
        case A_OK:           return "00000";
        case A_ERR_IO:       return "58030";
        case A_ERR_NOMEM:    return "54000";
        case A_ERR_CORRUPT:  return "XX001";
        case A_ERR_NOTFOUND: return "02000";
        case A_ERR_BUSY:     return "40001";
        case A_ERR_TOOBIG:   return "22001";
        case A_ERR_DIVERGED: return "XX001";
        case A_ERR_WALHOLE:  return "XX001";
        case A_ERR_CLOSED:   return "57P01";
        case A_ERR_RANGE:    return "22003";
        default:             return "XX000";
    }
}

/* the statement-shaping sites report the SQL class the driver expects
 * (42P01 undefined_table, 0A000 feature_not_supported) — the engine-code
 * table above is for engine failures, not for planner semantics */
static const char* pg_plan_errcode(int rc){
    switch (rc){
        case A_ERR_NOTFOUND: return "42P01";
        case A_ERR_TOOBIG:   return "0A000";
        default:             return a_pg_sqlstate(rc);
    }
}

/* ---- catalog interception ---- */

static int pg_view_of(const char* name){
    for (u32 i = 0; i < a_pgwire_catalog_view_count; i++)
        if (strcmp(name, a_pgwire_catalog_views[i]) == 0) return (int)i;
    return -1;
}

/* emit RowDescription for a catalog view, honoring projection; then the
 * DataRows honoring SQL LIMIT/OFFSET and the run's paging. Returns rows
 * emitted or a negative error (ErrorResponse already sent). */
static int pg_catalog_emit(APgwireSession* s, const ASqlStmt* st, int view,
                           APgwireRun* run){
    const APgwireCatCol* schema = NULL;
    u32 ncols = 0;
    switch (view){
        case V_PG_TYPE:      schema = pg_type_cols;      ncols = PG_TYPE_NCOLS; break;
        case V_PG_CLASS:     schema = pg_class_cols;     ncols = PG_CLASS_NCOLS; break;
        case V_PG_NAMESPACE: schema = pg_namespace_cols; ncols = PG_NAMESPACE_NCOLS; break;
        case V_PG_ATTRIBUTE: schema = pg_attribute_cols; ncols = PG_ATTRIBUTE_NCOLS; break;
        case V_PG_DATABASE:  schema = pg_database_cols;  ncols = PG_DATABASE_NCOLS; break;
        default: return A_ERR_NOTFOUND;
    }

    /* projection */
    u32 pidx[A_PG_MAX_COLS];
    const char* pnames[A_PG_MAX_COLS];
    u32 poids[A_PG_MAX_COLS];
    u32 np = 0;
    if (st->n_items == 0){
        for (u32 i = 0; i < ncols; i++){
            pidx[np] = i;
            pnames[np] = schema[i].name;
            poids[np] = schema[i].oid;
            np++;
        }
    } else {
        if (st->n_items > A_PG_MAX_COLS) return sess_error(s, "0A000", "too many columns");
        for (u32 i = 0; i < st->n_items; i++){
            const ASqlExpr* e = st->items[i].e;
            if (!e || e->kind != SX_COL || !e->col)
                return sess_error(s, "42601", "catalog views project plain columns only");
            const char* cn = e->col;
            size_t vl = strlen(a_pgwire_catalog_views[view]);
            if (strncmp(cn, a_pgwire_catalog_views[view], vl) == 0 && cn[vl] == '.')
                cn += vl + 1;
            int found = -1;
            for (u32 c = 0; c < ncols; c++)
                if (strcmp(schema[c].name, cn) == 0){ found = (int)c; break; }
            if (found < 0){
                char msg[160];
                snprintf(msg, sizeof msg, "column \"%s\" does not exist", cn);
                AErr* a = a_err_set_msg(A_EID_COLUMN_NOT_FOUND, "%s", msg);
                if (a){
                    a_err_set_object(NULL, a_pgwire_catalog_views[view],
                                     cn, NULL, NULL);
                    const char* cands[16];
                    u32 nc = ncols < 16 ? ncols : 16;
                    for (u32 c = 0; c < nc; c++) cands[c] = schema[c].name;
                    (void)a_err_suggest(cn, "column", cands, nc);
                }
                return sess_error(s, "42703", msg);
            }
            pidx[np] = (u32)found;
            pnames[np] = st->items[i].alias[0] ? st->items[i].alias[0]
                                                : schema[found].name;
            poids[np] = schema[found].oid;
            np++;
        }
    }

    /* RowDescription */
    {
        const char* names[A_PG_MAX_COLS];
        u32 oids[A_PG_MAX_COLS];
        for (u32 i = 0; i < np; i++){ names[i] = pnames[i]; oids[i] = poids[i]; }
        u8 scratch[1024];
        u32 n = a_pgwire_row_desc(np, names, oids, scratch, sizeof scratch);
        if (n == (u32)A_ERR_TOOBIG) return sess_error(s, "54000", "row description too large");
        int rc = sess_out(s, scratch, n);
        if (rc != A_OK) return rc;
        if (run->cap) (void)pg_cap_append(run, scratch, n);
    }

    /* row source */
    APgwireMat mat;
    memset(&mat, 0, sizeof mat);
    const char** dyn = NULL;     /* dynamic views (pg_class/pg_attribute) */
    u32 nrows = 0;
    int rc = A_OK;
    switch (view){
        case V_PG_TYPE:
            nrows = PG_TYPE_NROWS;
            break;
        case V_PG_NAMESPACE:
            nrows = (u32)(sizeof pg_namespace_rows / sizeof pg_namespace_rows[0]);
            break;
        case V_PG_DATABASE:
            nrows = (u32)(sizeof pg_database_rows / sizeof pg_database_rows[0]);
            break;
        case V_PG_CLASS:
            rc = pg_mat_class(s, &mat, 4096);
            dyn = mat.ptrs;
            nrows = mat.nrows;
            break;
        case V_PG_ATTRIBUTE:
            rc = pg_mat_attribute(s, &mat, 65536);
            dyn = mat.ptrs;
            nrows = mat.nrows;
            break;
        default: break;
    }
    if (rc != A_OK){
        mat_free(&mat);
        return sess_error(s, "54000", "catalog materialization failed");
    }

    /* SQL LIMIT/OFFSET window over the source rows */
    u64 lo = st->offset;
    u64 hi = nrows;
    if (lo > (u64)nrows) lo = nrows;
    /* v2.1.2 (bug-hunt net-query-09): lo + limit is unchecked u64 — a
     * near-A_U64_MAX limit wrapped the sum below lo and the window emit
     * loop silently produced 0 rows with CommandComplete. Subtract first:
     * hi - lo cannot underflow (lo <= hi here). */
    if (st->limit != A_U64_MAX && st->limit < hi - lo) hi = lo + st->limit;

    for (u64 r = lo; r < hi; r++){
        if (run->skip > 0){ run->skip--; continue; }
        if (run->dry) break;                     /* Describe emits no rows */
        if (run->limit != A_U64_MAX && run->emitted >= run->limit){
            run->suspended = 1;
            break;
        }
        /* materialize source row r into rv[0..sc) */
        const char* rv[A_PG_MAX_COLS];
        u32 sc;
        if (view == V_PG_TYPE){
            sc = PG_TYPE_NCOLS;
            const char* tv[PG_TYPE_NCOLS];
            pg_type_row((u32)r, tv);
            for (u32 i = 0; i < sc; i++) rv[i] = tv[i];
        } else if (view == V_PG_NAMESPACE){
            sc = PG_NAMESPACE_NCOLS;
            for (u32 i = 0; i < sc; i++) rv[i] = pg_namespace_rows[r][i];
        } else if (view == V_PG_DATABASE){
            sc = PG_DATABASE_NCOLS;
            for (u32 i = 0; i < sc; i++) rv[i] = pg_database_rows[r][i];
        } else {
            sc = ncols;
            const char** base = (const char**)dyn + (u32)r * ncols;
            for (u32 i = 0; i < sc; i++) rv[i] = base[i];
        }
        const char* vals[A_PG_MAX_COLS];
        for (u32 i = 0; i < np; i++) vals[i] = rv[pidx[i]];
        u8 scratch[512];
        u32 n = a_pgwire_data_row_text(np, vals, scratch, sizeof scratch);
        if (n == (u32)A_ERR_TOOBIG){ mat_free(&mat); return A_ERR_TOOBIG; }
        rc = sess_out(s, scratch, n);
        if (rc != A_OK){ mat_free(&mat); return rc; }
        run->emitted++;
    }
    mat_free(&mat);
    return A_OK;
}

/* ================= 0.0.2 W6 item 60 + item-58 Δ6: live system views =======
 * The introspection family: live views with DYNAMIC rows, answered at
 * the wire boundary from in-process state (the same interception law
 * as pg_catalog — never planned, never a catalog table). Family law:
 *   - equality predicates are HONORED (WHERE col = const, AND chains;
 *     everything else is ignored, documented — stricter than the
 *     pg_catalog family's total ignore because Δ1's probe must be
 *     executable verbatim);
 *   - rows render in the fill's documented order (sys.error_stats is
 *     count-descending — "ORDER BY count DESC" is the natural order);
 *   - LIMIT/OFFSET honored like every other view.
 * Views:
 *   sys.submits (sys_submits): client, group, last_req — the
 *     replicated session-row watermarks (Δ1's probe surface; the
 *     client registry is the process's known submitter ids).
 *   sys.error_stats (sys_error_stats): alecto_id, fingerprint, count,
 *     first_seen_us, last_seen_us — Δ6's failure-shape table. */

/* one live-view row: fixed string cells (u64s render in <= 20 chars;
 * the information_schema columns carry 96-byte names — the cell is the
 * catalog's own A_NAME_MAX) */
typedef struct ASysRow { char v[5][96]; } ASysRow;

enum { V_SYS_SUBMITS = 0, V_SYS_ERROR_STATS = 1,
       V_INFO_TABLES = 2, V_INFO_COLUMNS = 3, V_INFO_SCHEMATA = 4,
       SYS_NVIEWS = 5 };

static const char* const g_sysview_names[SYS_NVIEWS * 2] = {
    "sys.submits",     "sys_submits",
    "sys.error_stats", "sys_error_stats",
    "information_schema.tables",   "information_schema_tables",
    "information_schema.columns",  "information_schema_columns",
    "information_schema.schemata", "information_schema_schemata",
};

static const APgwireCatCol g_sysview_cols[SYS_NVIEWS][5] = {
    [V_SYS_SUBMITS] = {
        { "client", 20 }, { "group", 23 }, { "last_req", 20 },
        { NULL, 0 }, { NULL, 0 } },
    [V_SYS_ERROR_STATS] = {
        { "alecto_id", 20 }, { "fingerprint", 20 }, { "count", 20 },
        { "first_seen_us", 20 }, { "last_seen_us", 20 } },
    /* 0.0.2 item 60: the SQL-standard introspection set (text-typed
     * columns — table_schema/table_name read "public", the physical
     * model's single schema) */
    [V_INFO_TABLES] = {
        { "table_schema", 25 }, { "table_name", 25 }, { "table_type", 25 },
        { NULL, 0 }, { NULL, 0 } },
    [V_INFO_COLUMNS] = {
        { "table_schema", 25 }, { "table_name", 25 },
        { "column_name", 25 }, { "ordinal_position", 20 },
        { "data_type", 25 } },
    [V_INFO_SCHEMATA] = {
        { "catalog_name", 25 }, { "schema_name", 25 },
        { "schema_owner", 25 }, { NULL, 0 }, { NULL, 0 } },
};
static const u32 g_sysview_ncols[SYS_NVIEWS] = { 3, 5, 3, 5, 3 };

/* the process's known submitter ids (the submit watermark registry's
 * client axis): the three in-tree client ids pre-seed; any surface
 * notes its own id at first submit so custom clients stay enumerable */
static u32 g_pg_clients[32] = { 0xCA7u, 0x515u, 0xC0D3u };
static u32 g_pg_clients_n = 3;

void a_pgwire_client_note(u32 client_id){
    for (u32 i = 0; i < g_pg_clients_n; i++)
        if (g_pg_clients[i] == client_id) return;
    if (g_pg_clients_n < 32) g_pg_clients[g_pg_clients_n++] = client_id;
}

static int pg_liveview_of(const char* name){
    if (!name) return -1;
    for (u32 i = 0; i < SYS_NVIEWS * 2; i++)
        if (strcmp(name, g_sysview_names[i]) == 0)
            return (int)(i >> 1);
    return -1;
}

/* collect equality predicates: WHERE col = const (either side), AND
 * chains left-deep; up to 4 pairs, matched against the view's columns */
typedef struct ASysPred { u32 col; u64 val; } ASysPred;
static void sys_collect_preds(const ASqlExpr* e, const APgwireCatCol* cols,
                              u32 ncols, ASysPred* preds, u32* np){
    if (!e || *np >= 4) return;
    if (e->kind == SX_BINOP && e->op == SOP_AND){
        sys_collect_preds(e->l, cols, ncols, preds, np);
        sys_collect_preds(e->r, cols, ncols, preds, np);
        return;
    }
    if (e->kind != SX_BINOP || e->op != SOP_EQ) return;
    const ASqlExpr* col = NULL;
    const ASqlExpr* num = NULL;
    if (e->l && e->l->kind == SX_COL && e->r && e->r->kind == SX_NUM){
        col = e->l; num = e->r;
    } else if (e->r && e->r->kind == SX_COL && e->l && e->l->kind == SX_NUM){
        col = e->r; num = e->l;
    } else {
        return;
    }
    for (u32 c = 0; c < ncols; c++){
        size_t vl = strlen(cols[c].name);
        const char* cn = col->col;
        if (strncmp(cn, cols[c].name, vl) == 0 &&
            (cn[vl] == '\0' ||
             (cn[vl] == '.' && strcmp(cn + vl + 1, cols[c].name) == 0))){
            preds[*np].col = c;
            preds[*np].val = num->num;
            (*np)++;
            return;
        }
    }
}

/* the fill: one row per (client, group) watermark */
static u32 sys_fill_submits(APgwireSession* s, ASysRow* rows, u32 cap){
    if (!s->node) return 0;
    u32 n_groups = a_node_shard_of(s->node, A_U64_MAX) + 1;
    if (!n_groups || n_groups > A_MAX_GROUPS) n_groups = 1;
    u32 n = 0;
    for (u32 ci = 0; ci < g_pg_clients_n; ci++){
        u32 client = g_pg_clients[ci];
        for (u32 g = 0; g < n_groups; g++){
            if (n >= cap) return n;
            u64 last = 0;
            u64 key = a_cluster_session_key(n_groups, g, client);
            (void)a_db_get(a_node_db(s->node), key, &last, 0);
            ASysRow* r = &rows[n++];
            snprintf(r->v[0], sizeof r->v[0], "%u", client);
            snprintf(r->v[1], sizeof r->v[1], "%u", g);
            snprintf(r->v[2], sizeof r->v[2], "%llu",
                     (unsigned long long)last);
        }
    }
    return n;
}

static u32 sys_fill_info_tables(APgwireSession* s, ASysRow* rows, u32 cap){
    if (!s->cat) return 0;
    int cnt = a_catalog_count(s->cat);
    if (cnt < 0) cnt = 0;
    u32 n = 0;
    for (int t = 1; t <= cnt && n < cap; t++){
        ATableDef d;
        if (a_catalog_get(s->cat, (u64)t, &d) != A_OK) continue;
        ASysRow* r = &rows[n++];
        snprintf(r->v[0], 96, "public");
        snprintf(r->v[1], 96, "%s", d.name);
        snprintf(r->v[2], 96, "BASE TABLE");
    }
    return n;
}

static u32 sys_fill_info_columns(APgwireSession* s, ASysRow* rows, u32 cap){
    if (!s->cat) return 0;
    int cnt = a_catalog_count(s->cat);
    if (cnt < 0) cnt = 0;
    u32 n = 0;
    for (int t = 1; t <= cnt && n < cap; t++){
        ATableDef d;
        if (a_catalog_get(s->cat, (u64)t, &d) != A_OK) continue;
        for (u32 c = 0; c < d.ncols && n < cap; c++){
            ASysRow* r = &rows[n++];
            snprintf(r->v[0], 96, "public");
            snprintf(r->v[1], 96, "%s", d.name);
            snprintf(r->v[2], 96, "%s", d.cols[c].name);
            snprintf(r->v[3], 96, "%u", c + 1);
            snprintf(r->v[4], 96, "%s",
                     d.cols[c].type == A_COL_U64 ? "bigint"
                     : d.cols[c].type == A_COL_I64 ? "bigint"
                     : d.cols[c].type == A_COL_F64 ? "double precision"
                     : "integer");
        }
    }
    return n;
}

static u32 sys_fill_info_schemata(APgwireSession* s, ASysRow* rows, u32 cap){
    (void)s;
    if (cap < 1) return 0;
    ASysRow* r = &rows[0];
    snprintf(r->v[0], 96, "alecto");
    snprintf(r->v[1], 96, "public");
    snprintf(r->v[2], 96, "alecto");
    return 1;
}

static u32 sys_fill_error_stats(APgwireSession* s, ASysRow* rows, u32 cap){
    (void)s;
    AErrStat st[A_ERR_STATS_CAP];
    u32 n = a_err_stats_rows(st, A_ERR_STATS_CAP);
    if (n > cap) n = cap;
    for (u32 i = 0; i < n; i++){
        ASysRow* r = &rows[i];
        snprintf(r->v[0], sizeof r->v[0], "%u", st[i].id);
        snprintf(r->v[1], sizeof r->v[1], "%llu",
                 (unsigned long long)st[i].fingerprint);
        snprintf(r->v[2], sizeof r->v[2], "%llu",
                 (unsigned long long)st[i].count);
        snprintf(r->v[3], sizeof r->v[3], "%llu",
                 (unsigned long long)st[i].first_us);
        snprintf(r->v[4], sizeof r->v[4], "%llu",
                 (unsigned long long)st[i].last_us);
    }
    return n;
}

static int pg_liveview_emit(APgwireSession* s, const ASqlStmt* st, int view,
                            APgwireRun* run){
    const APgwireCatCol* schema = g_sysview_cols[view];
    u32 ncols = g_sysview_ncols[view];

    /* projection (the pg_catalog law, verbatim shape) */
    u32 pidx[A_PG_MAX_COLS];
    const char* pnames[A_PG_MAX_COLS];
    u32 poids[A_PG_MAX_COLS];
    u32 np = 0;
    if (st->n_items == 0){
        for (u32 i = 0; i < ncols; i++){
            pidx[np] = i;
            pnames[np] = schema[i].name;
            poids[np] = schema[i].oid;
            np++;
        }
    } else {
        if (st->n_items > A_PG_MAX_COLS)
            return sess_error(s, "0A000", "too many columns");
        for (u32 i = 0; i < st->n_items; i++){
            const ASqlExpr* e = st->items[i].e;
            if (!e || e->kind != SX_COL || !e->col)
                return sess_error(s, "42601",
                                  "system views project plain columns only");
            const char* cn = e->col;
            size_t vl = strlen(g_sysview_names[view * 2 + 1]);
            if (strncmp(cn, g_sysview_names[view * 2 + 1], vl) == 0 &&
                cn[vl] == '.')
                cn += vl + 1;
            int found = -1;
            for (u32 c = 0; c < ncols; c++)
                if (strcmp(schema[c].name, cn) == 0){ found = (int)c; break; }
            if (found < 0){
                char msg[160];
                snprintf(msg, sizeof msg, "column \"%s\" does not exist", cn);
                AErr* a = a_err_set_msg(A_EID_COLUMN_NOT_FOUND, "%s", msg);
                if (a){
                    a_err_set_object(NULL, g_sysview_names[view * 2], cn,
                                     NULL, NULL);
                    const char* cands[8];
                    u32 nc = ncols < 8 ? ncols : 8;
                    for (u32 c = 0; c < nc; c++) cands[c] = schema[c].name;
                    (void)a_err_suggest(cn, "column", cands, nc);
                }
                return sess_error(s, "42703", msg);
            }
            pidx[np] = (u32)found;
            pnames[np] = st->items[i].alias[0] ? st->items[i].alias[0]
                                               : schema[found].name;
            poids[np] = schema[found].oid;
            np++;
        }
    }
    {
        const char* names[A_PG_MAX_COLS];
        u32 oids[A_PG_MAX_COLS];
        for (u32 i = 0; i < np; i++){ names[i] = pnames[i]; oids[i] = poids[i]; }
        u8 scratch[1024];
        u32 n = a_pgwire_row_desc(np, names, oids, scratch, sizeof scratch);
        if (n == (u32)A_ERR_TOOBIG)
            return sess_error(s, "54000", "row description too large");
        int rc = sess_out(s, scratch, n);
        if (rc != A_OK) return rc;
        if (run->cap) (void)pg_cap_append(run, scratch, n);
    }

    /* fill + predicate filter + window */
    static ASysRow rows[64];
    u32 nrows;
    if (view == V_SYS_SUBMITS)
        nrows = sys_fill_submits(s, rows, 64);
    else if (view == V_SYS_ERROR_STATS)
        nrows = sys_fill_error_stats(s, rows, 64);
    else if (view == V_INFO_TABLES)
        nrows = sys_fill_info_tables(s, rows, 64);
    else if (view == V_INFO_COLUMNS)
        nrows = sys_fill_info_columns(s, rows, 64);
    else
        nrows = sys_fill_info_schemata(s, rows, 64);
    ASysPred preds[4];
    u32 npred = 0;
    sys_collect_preds(st->where, schema, ncols, preds, &npred);

    char tag[40];
    u64 lo = st->offset;
    u64 emitted = 0;
    for (u32 r = 0; r < nrows; r++){
        int keep = 1;
        for (u32 p_ = 0; p_ < npred && keep; p_++){
            u64 v = strtoull(rows[r].v[preds[p_].col], NULL, 10);
            if (v != preds[p_].val) keep = 0;
        }
        if (!keep) continue;
        if (lo > 0){ lo--; continue; }
        if (run->skip > 0){ run->skip--; continue; }
        if (run->dry) break;
        if (run->limit != A_U64_MAX && emitted >= run->limit){
            run->suspended = 1;
            break;
        }
        const char* vals[A_PG_MAX_COLS];
        for (u32 i = 0; i < np; i++) vals[i] = rows[r].v[pidx[i]];
        u8 scratch[512];
        u32 n = a_pgwire_data_row_text(np, vals, scratch, sizeof scratch);
        if (n == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
        int rc = sess_out(s, scratch, n);
        if (rc != A_OK) return rc;
        emitted++;
        run->emitted++;        /* the default lowering's CommandComplete
                                 * carries the count (the single-C law:
                                 * the live view must not emit its own —
                                 * the double-C bug the item-60 gate
                                 * caught) */
        if (st->limit != A_U64_MAX && emitted >= st->limit) break;
    }
    (void)tag;
    return A_OK;
}

/* ---- one statement through the wave-2 stack ---- */

/* v2.1.1 wave 4B wire routing: a plan whose real-table scans ALL hit
 * the registered sys views executes against the catalog's view store
 * (a_catalog_sysview_db) — the node db holds no view rows. A plan that
 * mixes view scans with user-table scans cannot execute on either db:
 * refuse loudly (one db per run is the executor law). Returns:
 *   0  no view scans  -> run against the node db (today's path)
 *   1  all view scans -> run against the view store
 *  -1  mixed          -> caller errors loudly.
 * P_SCAN_TEMP is skipped: its table_id is a CTE buffer index, not a vid. */
static int pg_sysview_route(APgwireSession* s, const APlan* p){
    if (!p) return 0;
    int self = 0, any = 0;
    for (int i = 0; i < 2; i++){
        const APlan* k = p->kids[i];
        if (!k) continue;
        int sub = pg_sysview_route(s, k);
        if (sub < 0) return -1;
        if (sub == 1) self = 1;
        if (sub == 0 && k) any = 1;
    }
    APlanKind kd = a_plan_kind(p);
    if (kd == P_SCAN_BTREE || kd == P_SCAN_JIT ||
        kd == P_SCAN_VECTOR || kd == P_SCAN_FTS){
        int v = a_catalog_sysview_is_table(s->cat, p->table_id);
        if (v) return (self || any) ? -1 : 1;   /* mixed with non-view kids */
        return self ? -1 : 0;                    /* view kid under a scan?  */
    }
    if (self && any) return -1;                  /* kids disagree            */
    return self;
}

/* ---- alpha wave-3: the planner-boundary did-you-mean --------------------- */

/* candidate table names for the suggestion engine: the catalog's dense
 * [1,count] table world plus the five virtual pg_catalog views (a
 * near-miss on pg_type suggests pg_type). names buffers live on the
 * caller's stack for the duration of the a_err_suggest call only. */
static void pg_suggest_tables(APgwireSession* s, const char* input){
    char names[24][A_NAME_MAX];
    const char* cands[24];
    u32 n = 0;
    if (s->cat){
        int cnt = a_catalog_count(s->cat);
        if (cnt < 0) cnt = 0;
        for (u32 t = 1; t <= (u32)cnt && n < 24; t++){
            ATableDef d;
            if (a_catalog_get(s->cat, t, &d) == A_OK){
                snprintf(names[n], A_NAME_MAX, "%s", d.name);
                cands[n] = names[n];
                n++;
            }
        }
    }
    for (u32 v = 0; v < a_pgwire_catalog_view_count && n < 24; v++){
        snprintf(names[n], A_NAME_MAX, "%s", a_pgwire_catalog_views[v]);
        cands[n] = names[n];
        n++;
    }
    /* 0.0.2 item 60: the live family's dialect aliases are table
     * candidates too — the agent typo path finds them */
    for (u32 v = 0; v < SYS_NVIEWS * 2 && n < 24; v += 2){
        snprintf(names[n], A_NAME_MAX, "%s", g_sysview_names[v + 1]);
        cands[n] = names[n];
        n++;
    }
    (void)a_err_suggest(input, "table", cands, n);
}

static void pg_suggest_cols(const ATableDef* def, const char* input){
    const char* cands[32];
    u32 n = 0;
    for (u32 c = 0; c < def->ncols && n < 32; c++)
        cands[n++] = def->cols[c].name;
    (void)a_err_suggest(input, "column", cands, n);
}

/* depth-first over one expression tree: the first unqualified SX_COL
 * name absent from the FROM def is the miss the planner saw (the
 * resolver itself stays plan.c's region — this only narrows what the
 * boundary reports). The CTE set is NOT consulted: a CTE's columns
 * are its own statement's region. */
static const char* pg_expr_col_miss(const ASqlExpr* e, const ATableDef* def){
    if (!e) return NULL;
    if (e->kind == SX_COL && e->col && !strchr(e->col, '.')){
        u32 c;
        for (c = 0; c < def->ncols; c++)
            if (strcmp(def->cols[c].name, e->col) == 0) break;
        if (c == def->ncols) return e->col;
    }
    const char* m = pg_expr_col_miss(e->l, def);
    if (m) return m;
    m = pg_expr_col_miss(e->r, def);
    if (m) return m;
    for (u32 i = 0; i < e->nargs; i++){
        m = pg_expr_col_miss(e->args[i], def);
        if (m) return m;
    }
    return NULL;
}

/* the statement-shaped wrapper: items, WHERE, JOIN ON, GROUP BY,
 * HAVING and ORDER BY, in that order */
static const char* pg_walk_missing_col(const ASqlStmt* st,
                                       const ATableDef* def){
    if (!st || !def) return NULL;
    for (u32 i = 0; i < st->n_items; i++){
        const char* m = pg_expr_col_miss(st->items[i].e, def);
        if (m) return m;
    }
    const char* m = pg_expr_col_miss(st->where, def);
    if (m) return m;
    for (u32 j = 0; j < st->n_joins; j++){
        m = pg_expr_col_miss(st->joins[j].cond, def);
        if (m) return m;
    }
    for (u32 g = 0; g < st->n_group; g++){
        m = pg_expr_col_miss(st->group_by[g], def);
        if (m) return m;
    }
    m = pg_expr_col_miss(st->having, def);
    if (m) return m;
    for (u32 o = 0; o < st->n_order; o++){
        m = pg_expr_col_miss(st->order_by[o].e, def);
        if (m) return m;
    }
    return NULL;
}

/* One parsed SELECT through the wave-2 stack: catalog views intercept
 * BEFORE planning; the sysview routing classifies BEFORE any byte is
 * emitted (a refused mixed scan must not leak a RowDescription); the
 * NOTFOUND conflation fix names the actually-missing object and runs
 * the did-you-mean. Only then: RowDescription, execute, error mapping. */
/* item 13 + A12: the execution body. `plan` != NULL means the pair is
 * BORROWED from the session plan cache — the build step is skipped and
 * nothing here frees it (the cache owns it). `sql`/`sql_len` requests
 * the cache insert on a fresh, clean build: ownership of BOTH the
 * statement and the plan then transfers to the cache and *staked is
 * set (the caller must not free them). Every wire byte is unchanged:
 * a hit produces exactly the bytes the fresh path produced (the same
 * statement object shape, the same plan object — test_pgwire's golden
 * gates hold by construction). */
static int pg_exec_plan(APgwireSession* s, ASqlStmt* st, APlan* plan,
                        const char* sql, u32 sql_len, int* staked,
                        APgwireRun* run, int emit_rd){
    g_pgwire_exec_runs++;
    /* w-sec item 68: the deterministic statement wall runs AHEAD of the
     * engine — a denied statement never plans, never executes, and the
     * injection simulation's privilege-escalation order dies here with
     * a 42501 the agent can read. (The union: the wall precedes the
     * item-13 plan cache's ownership plumbing — a denied statement
     * touches neither the cache nor the planner.) */
    if (s->guarded && pg_guard_stmt(s, st) != A_OK) return A_ERR_CORRUPT;
    int owned = (plan == NULL);      /* fresh build => this frame frees */
    if (staked) *staked = 0;
    if (st->kind != SQL_SELECT){
        sess_error(s, "0A000",
                   "only SELECT executes in wave 3 (the wave-2 planner "
                   "rejects DML/DDL)");
        return A_ERR_TOOBIG;
    }
    /* catalog interception */
    if (st->from_table && st->from_table->col && st->n_joins == 0){
        int v = pg_view_of(st->from_table->col);
        if (v >= 0)
            return pg_catalog_emit(s, st, v, run);
        /* 0.0.2 item 60 + Δ6: the live system-view family */
        int lv = pg_liveview_of(st->from_table->col);
        if (lv >= 0)
            return pg_liveview_emit(s, st, lv, run);
    }
    /* the union of item 13's cache path and item 68's claims path: the
     * per-session cache serves only plans this session built (claims
     * bind at key-auth, before any statement — a hit is claims-
     * consistent by construction); a fresh build passes the session's
     * claims (unkeyed sessions plan with NULL, the pre-w-sec bytes) */
    int rc = A_OK;
    if (!plan)
        rc = a_plan_build(s->cat, st,
                          s->claims_set ? &s->rclaims : NULL, &plan);
    if (rc != A_OK){
        char msg[256];
        if (rc == A_ERR_NOTFOUND){
            /* the conflation fix (the wave-3 commit carries the
             * before/after): a plan NOTFOUND is either a missing
             * relation or an unresolvable column — name the object,
             * raise the structured record, run the did-you-mean over
             * the right candidate set. Before: every NOTFOUND here
             * read "relation does not exist", column misses included. */
            const char* tn = (st->from_table && st->from_table->col)
                             ? st->from_table->col : NULL;
            int is_cte = 0;
            for (u32 i = 0; i < st->n_ctes; i++)
                if (st->ctes[i].name && tn &&
                    strcmp(st->ctes[i].name, tn) == 0){ is_cte = 1; break; }
            ATableDef def;
            int have = tn && !is_cte && s->cat &&
                       a_catalog_lookup(s->cat, tn, &def) == A_OK;
            if (tn && !is_cte && !have){
                snprintf(msg, sizeof msg,
                         "relation \"%s\" does not exist", tn);
                AErr* a = a_err_set_msg(A_EID_RELATION_NOT_FOUND, "%s", msg);
                if (a){
                    a_err_set_object(NULL, tn, NULL, NULL, NULL);
                    a_err_set_detail("the FROM relation is not registered "
                                    "in the catalog");
                    pg_suggest_tables(s, tn);
                }
                sess_error(s, "42P01", msg);
                return rc;
            }
            /* a JOIN side can be the missing relation too (its own def
             * probe — never clobbers the FROM def the walk needs) */
            for (u32 j = 0; j < st->n_joins; j++){
                const char* jn = st->joins[j].table;
                ATableDef jdef;
                if (jn && s->cat && a_catalog_lookup(s->cat, jn, &jdef) != A_OK){
                    int jcte = 0;
                    for (u32 i = 0; i < st->n_ctes; i++)
                        if (st->ctes[i].name &&
                            strcmp(st->ctes[i].name, jn) == 0){ jcte = 1; break; }
                    if (!jcte){
                        snprintf(msg, sizeof msg,
                                 "relation \"%s\" does not exist", jn);
                        AErr* a = a_err_set_msg(A_EID_RELATION_NOT_FOUND,
                                                "%s", msg);
                        if (a){
                            a_err_set_object(NULL, jn, NULL, NULL, NULL);
                            pg_suggest_tables(s, jn);
                        }
                        sess_error(s, "42P01", msg);
                        return rc;
                    }
                }
            }
            const char* miss = pg_walk_missing_col(st, have ? &def : NULL);
            if (miss){
                snprintf(msg, sizeof msg,
                         "column \"%s\" does not exist", miss);
                AErr* a = a_err_set_msg(A_EID_COLUMN_NOT_FOUND, "%s", msg);
                if (a && have){
                    a_err_set_object(NULL, tn, miss, NULL, NULL);
                    pg_suggest_cols(&def, miss);
                }
                sess_error(s, "42703", msg);
                return rc;
            }
            snprintf(msg, sizeof msg, "%s",
                     "column reference is ambiguous or does not exist");
            a_err_set_msg(A_EID_COLUMN_NOT_FOUND, "%s", msg);
            sess_error(s, "42703", msg);
            return rc;
        }
        const char* base =
            rc == A_ERR_TOOBIG ? "statement shape unsupported by the wave-2 planner"
            : "planner error";
        snprintf(msg, sizeof msg, "%s%s", base,
                 rc == A_ERR_TOOBIG ? " ($n placeholders need the extended protocol)"
                                    : "");
        sess_error(s, pg_plan_errcode(rc), msg);
        return rc;
    }
    /* v2.1.1 wave 4B wire routing: classify BEFORE emitting anything — a
     * refused mixed-scan statement must error before its RowDescription. */
    int svr = pg_sysview_route(s, plan);
    if (svr < 0){
        if (owned) a_plan_free(plan);
        sess_error(s, "0A000",
                   "system views cannot join user tables in v2.1.1 "
                   "(one db per run is the executor law)");
        return A_ERR_TOOBIG;
    }
    APgwireOutCol cols[2];
    u32 ncols = 2;
    char why[128];
    char whymsg[192];
    rc = pg_out_cols(s, st, cols, &ncols, why);
    if (rc != A_OK){
        snprintf(whymsg, sizeof whymsg, "%s", why);
        if (rc == A_ERR_NOTFOUND && st->from_table && st->from_table->col){
            AErr* a = a_err_set_msg(A_EID_RELATION_NOT_FOUND, "%s", whymsg);
            if (a) pg_suggest_tables(s, st->from_table->col);
        }
        sess_error(s, pg_plan_errcode(rc), whymsg);
        if (owned) a_plan_free(plan);
        return rc;
    }
    run->ncols = ncols;
    /* BUG-Q3: remember the bare nullable-aggregate shape for run_sink */
    run->agg_null = (ncols == 1 && cols[0].agg_nullable);
    if (emit_rd){
        const char* names[2] = { cols[0].name, cols[1].name };
        u32 oids[2] = { cols[0].oid, cols[1].oid };
        u8 scratch[256];
        u32 n = a_pgwire_row_desc(ncols, names, oids, scratch, sizeof scratch);
        int orc = sess_out(s, scratch, n);
        if (orc != A_OK){ if (owned) a_plan_free(plan); return orc; }
        if (run->cap) (void)pg_cap_append(run, scratch, n);
    }
    int svr2 = pg_sysview_route(s, plan);   /* cheap tree walk; same plan */
    ADb* run_db = svr2 ? a_catalog_sysview_db(s->cat) : a_node_db(s->node);
    rc = a_exec_run(run_db, plan, 0, run_sink, run);
    if (owned && sql && (rc == A_OK || rc == 1)){
        /* item 13: stake the fresh pair on the clean path (1 = the dry
         * Describe's benign early stop — the plan is valid and the
         * next Describe hits); A12's epoch stamp rides the put */
        if (!s->pc) s->pc = a_plancache_new(A_PG_PLAN_CACHE_CAP);
        if (s->pc && a_plancache_put(s->pc, sql, sql_len, st, plan) == A_OK){
            owned = 0;
            if (staked) *staked = 1;
        }
    }
    if (owned) a_plan_free(plan);
    if (rc != A_OK && rc != 1){     /* 1 = dry/suspension early stop */
        /* A32: a canceled query answers 57014 (E0025), not the engine's
         * rc class — the flag is the query's own answer */
        if (s->cancel_pending){
            s->cancel_pending = 0;
            return sess_error(s, "57014", "query was canceled");
        }
        /* w-sec item 68: the budget denial carries its own E0010 answer
         * (run_sink latched the kind); everything else is the engine's */
        if (run->budget_denied){
            pg_guard_deny_budget(s, run->budget_over);
            return rc;
        }
        sess_error(s, a_pg_sqlstate(rc),
                   rc == A_ERR_RANGE
                     ? "bigint out of range: aggregate sum overflow "
                       "(BUG-Q2: int8 sums are checked, not wrapped)"
                   : rc == A_ERR_BUSY
                     ? "executor busy: retry the statement "
                       "(serialization_failure; stock drivers auto-retry)"
                   : "executor error");
        return rc;
    }
    return A_OK;
}

/* the uncached wrapper: every pre-item-13 caller (COPY, the simple
 * chain path's multi-statement members, tests) keeps its exact
 * build-and-free behavior */
static int pg_exec_one(APgwireSession* s, ASqlStmt* st, APgwireRun* run,
                       int emit_rd){
    int staked = 0;
    int rc = pg_exec_plan(s, st, NULL, NULL, 0, &staked, run, emit_rd);
    (void)staked;   /* no sql passed => never staked */
    return rc;
}

/* ===================== parameter substitution (see header) =============== */

static int pg_is_numeric(const char* v, u32 n){
    if (n == 0 || n > 20) return 0;
    for (u32 i = 0; i < n; i++)
        if (v[i] < '0' || v[i] > '9') return 0;
    return 1;
}

/* returns A_OK, or negative: A_ERR_CORRUPT (syntax), A_ERR_BUSY ($n unbound) */
static int pg_subst(const char* sql, u32 len, const char* const* vals,
                    u32 nvals, char* out, u32 cap, u32* out_len){
    u32 o = 0;
    int in_str = 0;
    int in_qid  = 0;    /* BUG-S3: double-quoted identifiers are inert name
                         * text — a $n inside them is a NAME, not a
                         * parameter (PostgreSQL rule); "" escapes '"' */
    for (u32 i = 0; i < len; ){
        char c = sql[i];
        if (in_qid){
            if (o + 1 > cap) return A_ERR_TOOBIG;
            out[o++] = c;
            if (c == '"' ){
                if (i + 1 < len && sql[i + 1] == '"'){
                    if (o + 1 > cap) return A_ERR_TOOBIG;
                    out[o++] = '"';
                    i++;
                } else {
                    in_qid = 0;
                }
            }
            i++;
            continue;
        }
        if (c == '"'){
            if (o + 1 > cap) return A_ERR_TOOBIG;
            out[o++] = c;
            in_qid = 1;
            i++;
            continue;
        }
        if (in_str){
            if (o + 1 > cap) return A_ERR_TOOBIG;
            out[o++] = c;
            if (c == '\'' ){
                if (i + 1 < len && sql[i + 1] == '\''){
                    if (o + 1 > cap) return A_ERR_TOOBIG;
                    out[o++] = '\'';
                    i++;
                } else {
                    in_str = 0;
                }
            }
            i++;
            continue;
        }
        if (c == '\''){
            if (o + 1 > cap) return A_ERR_TOOBIG;
            out[o++] = c;
            in_str = 1;
            i++;
            continue;
        }
        if (c == '$' && i + 1 < len && sql[i + 1] >= '0' && sql[i + 1] <= '9'){
            u32 nd = 1;
            while (i + nd < len && sql[i + nd] >= '0' && sql[i + nd] <= '9')
                nd++;
            u64 v = 0;
            for (u32 k = 1; k < nd; k++)
                v = v * 10 + (u64)(sql[i + k] - '0');
            if (v == 0 || v > 1000000ull) return A_ERR_CORRUPT;
            if (v > nvals) return A_ERR_BUSY;
            const char* pv = vals[v - 1];
            u32 pl = pv ? (u32)strlen(pv) : 0;
            if (!pv || pg_is_numeric(pv, pl)){
                if (o + pl + 1 > cap) return A_ERR_TOOBIG;
                for (u32 k = 0; k < pl; k++) out[o++] = pv[k];
                if (!pv){ out[o++] = '0'; }
            } else {
                if (o + pl * 2 + 3 > cap) return A_ERR_TOOBIG;
                out[o++] = '\'';
                for (u32 k = 0; k < pl; k++){
                    out[o++] = pv[k];
                    if (pv[k] == '\'') out[o++] = '\'';
                }
                out[o++] = '\'';
            }
            i += nd;
            continue;
        }
        if (o + 1 > cap) return A_ERR_TOOBIG;
        out[o++] = c;
        i++;
    }
    if (in_str) return A_ERR_CORRUPT;
    if (o + 1 > cap) return A_ERR_TOOBIG;
    out[o] = '\0';
    *out_len = o;
    return A_OK;
}

/* v2.1.2 (bug-hunt net-query-03): the splice buffer was sized for ONE
 * use of each $n — repeated references (SELECT $1, $1) re-spliced the
 * value per reference and pg_subst's own cap check turned a legal query
 * into a spurious 42601. Size the budget from the reference count: the
 * same single-quote state machine as pg_subst, only counting. */
static u64 pg_ref_budget(const char* sql, u32 len, const char* const* vals,
                         u32 nvals){
    u64 budget = 0;
    int in_str = 0;
    int in_qid  = 0;    /* BUG-S3: $n inside "..." is name text, not a ref */
    for (u32 i = 0; i < len; ){
        char c = sql[i];
        if (in_qid){
            if (c == '"'){
                if (i + 1 < len && sql[i + 1] == '"') i++;
                else in_qid = 0;
            }
            i++;
            continue;
        }
        if (c == '"'){ in_qid = 1; i++; continue; }
        if (in_str){
            if (c == '\''){
                if (i + 1 < len && sql[i + 1] == '\'') i++;
                else in_str = 0;
            }
            i++;
            continue;
        }
        if (c == '\''){ in_str = 1; i++; continue; }
        if (c == '$' && i + 1 < len && sql[i + 1] >= '0' && sql[i + 1] <= '9'){
            u32 nd = 1;
            while (i + nd < len && sql[i + nd] >= '0' && sql[i + nd] <= '9')
                nd++;
            u64 v = 0;
            for (u32 k = 1; k < nd; k++)
                v = v * 10 + (u64)(sql[i + k] - '0');
            if (v >= 1 && v <= nvals && vals[v - 1]){
                u32 pl = (u32)strlen(vals[v - 1]);
                budget += pg_is_numeric(vals[v - 1], pl)
                          ? (u64)pl + 1 : (u64)pl * 2 + 4;
            }
            i += nd;
            continue;
        }
        i++;
    }
    return budget;
}

/* substitute, parse, run one statement (used by the extended protocol).
 * describe: non-SELECT statements produce NO message and no error
 * (Describe only reports RowDescription for row-returning statements). */

/* alpha (the read-path fixes): the POINT-READ FAST PATH.
 * The extended protocol re-substitutes + re-parses + RE-PLANS on every
 * Execute; for the dominant point-read shape (SELECT v FROM t WHERE
 * k = <literal> — the substituted $n lands here as a literal) the
 * built plan is a one-key scan. This recognizer serves it directly:
 * the catalog lookup + the band collision check + the RLS grid probe
 * (all the same reads the planner makes), pg_out_cols + the
 * RowDescription (the byte-identical helpers), ONE a_db_get, ONE
 * DataRow. Falls through to the slow path on ANY shape it does not
 * prove — the slow path owns every error message.
 * Returns: 0 = served (or served-empty), -1 = not mine (fall through). */
static int pg_point_read_fast(APgwireSession* s, ASqlStmt* st,
                              APgwireRun* run, int emit_rd){
    /* the Describe flows (dry) keep the slow path: their RD-cache
     * accounting and frame contracts are the prod battery's asserted
     * behavior — the fast path serves real EXECUTIONS only */
    if (st->kind != SQL_SELECT || run->dry) return -1;
    if (st->n_joins || st->n_ctes || st->n_group || st->having ||
        st->n_order || st->distinct || st->set_op || st->set_rhs) return -1;
    if (st->limit != A_U64_MAX || st->offset) return -1;
    if (st->n_items != 1) return -1;
    if (!st->from_table || st->from_table->kind != SX_COL ||
        !st->from_table->col) return -1;
    if (pg_view_of(st->from_table->col) >= 0) return -1;   /* sysviews: slow */
    ASqlExpr* w = st->where;
    if (!w || w->kind != SX_BINOP || w->op != SOP_EQ) return -1;
    ASqlExpr *kc = NULL, *lit = NULL;
    if (w->l && w->l->kind == SX_COL && w->r && w->r->kind == SX_NUM){
        kc = w->l; lit = w->r;
    } else if (w->r && w->r->kind == SX_COL && w->l && w->l->kind == SX_NUM){
        kc = w->r; lit = w->l;
    } else return -1;
    if (lit->num > 0xFFFFFFFFFFull) return -1; /* out of the v1 key domain:
                                                * the slow path's range
                                                * machinery owns the empty */
    ATableDef d;
    if (a_catalog_lookup(s->cat, st->from_table->col, &d) != A_OK) return -1;
    if (d.ncols != 2 || d.nkeycols != 1) return -1;   /* not a v1 table */
    if (!kc->col || strcmp(kc->col, d.cols[0].name) != 0) return -1;
    ASqlExpr* it0 = st->items[0].e;
    if (!it0) return -1;
    if (it0->kind == SX_COL){
        if (!it0->col || strcmp(it0->col, d.cols[1].name) != 0) return -1;
    } else if (!(it0->kind == SX_COL && it0->col && it0->col[0] == '*' &&
                it0->col[1] == 0)) return -1;   /* the planner's star tag
                                                * shape: col="*" (plan.c's
                                                * TAG_STAR); anything else
                                                * is not the fast shape */
    /* the band collision check — the planner's law, replicated: a fold
     * collision makes the folded key ambiguous and the planner would
     * refuse; so does the fast path (falls through to its error) */
    {
        u64 band = a_sql_band(d.id);
        int total = a_catalog_count(s->cat);
        int seen = 0;
        for (u64 id = 1; id <= A_CAT_MAX_TABLES && total > 0; id++){
            ATableDef dx;
            if (a_catalog_get(s->cat, id, &dx) != A_OK) continue;
            seen++;
            if (id != d.id && a_sql_band(id) == band) return -1;
            if (seen >= total) break;
        }
    }
    /* the RLS grid probe — the planner's own loop shape: any policy on
     * this table and the fast path yields (the row filter is the
     * planner's to inject) */
    for (u64 slot = 0; slot < 4096u; slot += 64u){  /* the RLS grid law
                                                    * (plan.c: 4096/64) */
        u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
        u32 len = 0;
        int rc = a_catalog_get_meta(s->cat, d.id, A_CAT_META_RLS,
                                    (u32)slot, buf, (u32)sizeof buf, &len);
        if (rc == A_ERR_NOTFOUND) continue;
        return -1;   /* policy present (or probe error): the slow path */
    }
    /* serve it */
    u64 key = a_sql_band(d.id) | lit->num;
    u64 v = 0;
    int got = a_db_get(a_node_db(s->node), key, &v, 0);
    if (got != A_OK && got != A_ERR_NOTFOUND) return -1;  /* IO et al: slow */
    APgwireOutCol cols[2];
    u32 ncols = 2;
    char why[128];
    if (pg_out_cols(s, st, cols, &ncols, why) != A_OK) return -1;
    run->ncols = ncols;
    if (emit_rd){
        const char* names[2] = { cols[0].name, cols[1].name };
        u32 oids[2] = { cols[0].oid, cols[1].oid };
        u8 scratch[256];
        u32 n = a_pgwire_row_desc(ncols, names, oids, scratch, sizeof scratch);
        int orc = sess_out(s, scratch, n);
        if (orc != A_OK) return orc;
        if (run->cap) (void)pg_cap_append(run, scratch, n);
    }
    if (run->dry) return 1;   /* the Describe convention: RD emitted,
                                * dry-stops BEFORE any row — the caller
                                * sends no CommandComplete (pg_exec_one's
                                * rc==1 law, matched exactly) */
    run->emitted = 0;
    if (got == A_OK){
        char kbuf[24], vbuf[24];
        snprintf(kbuf, sizeof kbuf, "%llu", (unsigned long long)lit->num);
        snprintf(vbuf, sizeof vbuf, "%llu", (unsigned long long)v);
        u8 scratch[96];
        u32 n;
        if (ncols == 1){
            const char* v1[1] = { vbuf };
            n = a_pgwire_data_row_text(1, v1, scratch, sizeof scratch);
        } else {
            const char* v2[2] = { kbuf, vbuf };
            n = a_pgwire_data_row_text(2, v2, scratch, sizeof scratch);
        }
        if (n == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
        int rc = sess_out(s, scratch, n);
        if (rc != A_OK) return rc;
        run->emitted = 1;
    }
    return 0;
}

/* Substitute -> parse -> run one statement: budget the splice buffer
 * from the reference count (net-query-03), try the point-read fast
 * path, fall through to the planner path. Owns the substitution buffer
 * and the parsed statement on every exit. */
static int pg_run_substituted(APgwireSession* s, const char* sql,
                              const char* const* vals, u32 nvals,
                              APgwireRun* run, int emit_rd, int describe){
    u32 sql_len = (u32)strlen(sql);
    u64 need64 = (u64)sql_len + 8 + pg_ref_budget(sql, sql_len, vals, nvals);
    if (need64 > A_PG_MAX_SQL + (u64)A_PG_PARAM_MAX * A_PG_MAX_PARAMS + 64)
        return sess_error(s, "54000", "query too large after parameter binding");
    char* sub = (char*)malloc(need64);
    if (!sub) return sess_error(s, "54000", "out of memory");
    u32 sub_len = 0;
    int rc = pg_subst(sql, sql_len, vals, nvals, sub, (u32)(need64 - 1), &sub_len);
    if (rc == A_ERR_BUSY){
        free(sub);
        return sess_error(s, "42P02", "no value supplied for a parameter");
    }
    if (rc != A_OK){
        free(sub);
        return sess_error(s, "42601", "invalid parameter substitution");
    }
    if (sub_len > A_PG_MAX_SQL){
        free(sub);
        return sess_error(s, "54000", "query too large after parameter binding");
    }
    /* item 13: the plan cache — repeat (text, plan) pairs skip parse
     * AND plan. Hit entries carry A12's DDL epoch; a schema move drops
     * them inside a_plancache_get (re-plan on the miss path below) */
    ASqlStmt* st = NULL;
    APlan* cplan = NULL;
    int hit = 0;
    if (s->pc && a_plancache_get(s->pc, sub, sub_len, &st, &cplan) == A_OK)
        hit = 1;
    if (!hit){
        char err[128];
        u32 epos = 0;
        rc = a_sql_parse(sub, sub_len, &st, err, sizeof err, &epos);
        if (rc != A_OK){
            char msg[192];
            snprintf(msg, sizeof msg, "%s (at %u)", err, epos);
            free(sub);
            return sess_error_raised(s, "42601", msg, err);
        }
        if (st->next){
            a_sql_free(st);
            free(sub);
            return sess_error(s, "42601",
                              "cannot insert multiple commands into a "
                              "prepared statement");
        }
        if (describe && st->kind != SQL_SELECT){
            a_sql_free(st);
            free(sub);
            return A_OK;                 /* no RowDescription for non-SELECT */
        }
    }
    /* alpha (the read-path fixes): try the point-read fast path first */
    int frc = pg_point_read_fast(s, st, run, emit_rd);
    if (frc == 0){
        if (!hit) a_sql_free(st);
        free(sub);
        char tag[40];
        snprintf(tag, sizeof tag, "SELECT %llu",
                 (unsigned long long)run->emitted);
        return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
    }
    if (frc == 1){ if (!hit) a_sql_free(st); free(sub); return 1; }  /* dry */
    if (frc != -1){ if (!hit) a_sql_free(st); free(sub); return frc; } /* IO */
    int staked = 0;
    rc = pg_exec_plan(s, st, cplan, hit ? NULL : sub, hit ? 0 : sub_len,
                      &staked, run, emit_rd);
    if (!hit && !staked) a_sql_free(st);
    free(sub);
    return rc;
}

/* ================= v2.1: (name, sql) hash + RowDescription cache ======== */

static u64 pg_fnv64(const char* a, u32 alen, const char* b, u32 blen){
    u64 h = 0xcbf29ce484222325ull;
    for (u32 i = 0; i < alen; i++){ h ^= (u8)a[i]; h *= 0x100000001b3ull; }
    for (u32 i = 0; i < blen; i++){ h ^= (u8)b[i]; h *= 0x100000001b3ull; }
    return h;
}

/* cache lookup with LRU touch; returns the serialized 'T' bytes (owned by
 * the cache — sess_out copies before any further cache mutation) */
static const u8* pg_rdc_get(APgwireSession* s, u64 key, u32* len_out){
    for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
        if (s->rdc[i].used && s->rdc[i].key == key){
            s->rdc[i].stamp = ++s->lru_clock;
            *len_out = s->rdc[i].rd_len;
            return s->rdc[i].rd;
        }
    return NULL;
}

static void pg_rdc_put(APgwireSession* s, u64 key, const u8* rd, u32 len){
    u32 victim = A_PG_MAX_STMTS;
    /* 1: same-key replace; 2: free slot; 3: LRU eviction */
    for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
        if (s->rdc[i].used && s->rdc[i].key == key){ victim = i; break; }
    if (victim == A_PG_MAX_STMTS)
        for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
            if (!s->rdc[i].used){ victim = i; break; }
    if (victim == A_PG_MAX_STMTS){
        u64 best = A_U64_MAX;
        for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
            if (s->rdc[i].stamp < best){ best = s->rdc[i].stamp; victim = i; }
    }
    if (victim == A_PG_MAX_STMTS) return;      /* unreachable */
    /* v2.1.2 (bug-hunt net-query-11): allocate FIRST, free after. The old
     * order freed the victim before the replacement malloc was known to
     * succeed: on OOM the function returned with the slot still used==1,
     * key unchanged, and rd dangling — the next Describe on that key hit
     * the poisoned entry and sess_out read freed heap (a UAF on any
     * ordinary Describe after a transient OOM). On failure the old entry
     * now simply stays live (best-effort cache, correct contents). */
    u8* dup = (u8*)malloc(len);
    if (!dup) return;
    free(s->rdc[victim].rd);
    memcpy(dup, rd, len);
    s->rdc[victim].key = key;
    s->rdc[victim].rd = dup;
    s->rdc[victim].rd_len = len;
    s->rdc[victim].stamp = ++s->lru_clock;
    s->rdc[victim].used = 1;
}

/* Describe a statement/portal by (name, sql): cache hit replays the stored
 * RowDescription; miss compiles once through the dry-run path and caches
 * the captured bytes. Non-SELECT statements produce no RowDescription and
 * nothing to cache. */
static int pg_describe_cached(APgwireSession* s, const char* name,
                              const char* sql, const char* const* vals,
                              u32 nvals){
    u64 key = pg_fnv64(name, (u32)strlen(name), sql, (u32)strlen(sql));
    u32 rd_len = 0;
    const u8* rd = pg_rdc_get(s, key, &rd_len);
    if (rd){
        g_pgwire_rd_hits++;
        return sess_out(s, rd, rd_len);
    }
    g_pgwire_rd_misses++;
    APgwireRun run;
    memset(&run, 0, sizeof run);
    run.s = s;
    run.limit = A_U64_MAX;
    run.dry = 1;
    run.cap = (u8*)malloc(1024);
    run.cap_max = run.cap ? 1024 : 0;
    int rc = pg_run_substituted(s, sql, vals, nvals, &run, 1, 1);
    if (rc == A_OK && run.cap && run.cap_len)
        pg_rdc_put(s, key, run.cap, run.cap_len);
    free(run.cap);
    return rc;
}

/* ================= v2.1: special-statement scanner (COPY/LISTEN) ======== */

static u32 pg_ws(const char* q, u32 len, u32 off){
    while (off < len && (q[off] == ' ' || q[off] == '\t' ||
                         q[off] == '\n' || q[off] == '\r')) off++;
    return off;
}

static int pg_ncmp(const char* a, const char* b, u32 n){
    for (u32 i = 0; i < n; i++){
        char x = a[i], y = b[i];
        if (x >= 'a' && x <= 'z') x = (char)(x - 'a' + 'A');
        if (y >= 'a' && y <= 'z') y = (char)(y - 'a' + 'A');
        if (x != y) return (int)(u8)x - (int)(u8)y;
    }
    return 0;
}

/* case-insensitive keyword at *off: skips leading whitespace, demands a
 * word boundary after (ws, '(', ',' or ';' — NOTIFYX never matches
 * NOTIFY), and consumes trailing whitespace on a match */
static int pg_kw(const char* q, u32 len, u32* off, const char* kw){
    u32 start = pg_ws(q, len, *off);
    u32 k = (u32)strlen(kw);
    if (start > len || len - start < k) return 0;
    if (pg_ncmp(q + start, kw, k) != 0) return 0;
    u32 end = start + k;
    if (end < len){
        char c = q[end];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r' &&
            c != '(' && c != ';' && c != ',') return 0;
    }
    *off = pg_ws(q, len, end);
    return 1;
}

/* ident token: [A-Za-z0-9_$.-]+ (schema-qualified names keep their dots) */
static int pg_ident(const char* q, u32 len, u32* off, char* out, u32 cap,
                    u32* olen){
    u32 o = *off, n = 0;
    while (o < len){
        char c = q[o];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
            c == '$'){
            if (n + 1 >= cap) return 0;
            out[n++] = c;
            o++;
        } else break;
    }
    if (n == 0) return 0;
    out[n] = '\0';
    *off = o;
    *olen = n;
    return 1;
}

static int pg_special_probe(const char* q, u32 len){
    u32 off = pg_ws(q, len, 0);
    /* 0.0.2 item 55: BEGIN/COMMIT/ROLLBACK join the special statements
     * (the pgwire-side statement set — the grammar stays Q-2's region) */
    static const char* const kw[7] = { "COPY", "LISTEN", "UNLISTEN", "NOTIFY",
                                       "BEGIN", "COMMIT", "ROLLBACK" };
    for (int k = 0; k < 7; k++){
        u32 o = off;
        if (pg_kw(q, len, &o, kw[k])) return 1;
    }
    return 0;
}

/* ================= v2.1: COPY TO STDOUT ================================= */

/* 0.0.2 item 55: COPY ... TO STDOUT BINARY — the PG binary format:
 * 'H' CopyOutResponse carries format 1; the stream inside CopyData
 * frames is the 11-byte signature + i32 flags(0) + i32 header-ext
 * (0), then tuples (i16 nfields, i32 len + int8-BE bytes per field),
 * and the i16 -1 trailer before CopyDone. */
static const u8 PG_COPY_SIG[11] = {
    'P','G','C','O','P','Y','\n', 0xFF, '\r','\n', 0
};

static int pg_copy_out_binary(APgwireSession* s, const char* sel,
                              u32 sel_len){
    if (!s->cat) return sess_error(s, "0A000", "COPY requires the catalog");
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(sel, sel_len, &st, err, sizeof err, &epos);
    if (rc != A_OK){
        char msg[192];
        snprintf(msg, sizeof msg, "%s (at %u)", err, epos);
        return sess_error_raised(s, "42601", msg, err);
    }
    if (st->next){
        a_sql_free(st);
        return sess_error(s, "42601", "COPY takes a single statement");
    }
    if (st->kind != SQL_SELECT){
        a_sql_free(st);
        return sess_error(s, "0A000", "COPY TO requires a SELECT");
    }
    if (st->from_table && st->from_table->col && st->n_joins == 0 &&
        pg_view_of(st->from_table->col) >= 0){
        a_sql_free(st);
        return sess_error(s, "0A000", "COPY of catalog views is unsupported");
    }
    APgwireOutCol cols[2];
    u32 ncols = 2;
    char why[128];
    rc = pg_out_cols(s, st, cols, &ncols, why);
    if (rc != A_OK){
        a_sql_free(st);
        return sess_error(s, pg_plan_errcode(rc), why);
    }
    /* CopyOutResponse 'H': format 1, per-column format 1 */
    u8 hbody[1 + 2 + 2 * 2];
    u32 hl = 0;
    hbody[hl++] = 1;
    pg_be16(hbody + hl, (u16)ncols); hl += 2;
    for (u32 i = 0; i < ncols; i++){ pg_be16(hbody + hl, 1); hl += 2; }
    rc = sess_msg(s, 'H', hbody, hl);
    if (rc != A_OK){ a_sql_free(st); return rc; }
    /* the signature header frame */
    {
        u8 hdr[11 + 4 + 4];
        memcpy(hdr, PG_COPY_SIG, 11);
        pg_be32(hdr + 11, 0);
        pg_be32(hdr + 15, 0);
        rc = sess_msg(s, 'd', hdr, sizeof hdr);
        if (rc != A_OK){ a_sql_free(st); return rc; }
    }
    APgwireRun run;
    memset(&run, 0, sizeof run);
    run.s = s;
    run.limit = A_U64_MAX;
    run.copy_out = 1;
    run.copy_bin = 1;
    run.ncols = ncols;
    rc = pg_exec_one(s, st, &run, 0);
    a_sql_free(st);
    if (rc != A_OK) return rc;               /* ErrorResponse already sent */
    if (run.co_len){
        rc = sess_msg(s, 'd', (const u8*)run.co, run.co_len);
        if (rc != A_OK) return rc;
    }
    /* the trailer: i16 -1 */
    {
        u8 tl[2];
        pg_be16(tl, 0xFFFF);
        rc = sess_msg(s, 'd', tl, 2);
        if (rc != A_OK) return rc;
    }
    rc = sess_msg(s, 'c', NULL, 0);          /* CopyDone */
    if (rc != A_OK) return rc;
    char tag[40];
    snprintf(tag, sizeof tag, "COPY %llu", (unsigned long long)run.emitted);
    return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
}


static int pg_copy_out(APgwireSession* s, const char* sel, u32 sel_len){
    if (!s->cat) return sess_error(s, "0A000", "COPY requires the catalog");
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(sel, sel_len, &st, err, sizeof err, &epos);
    if (rc != A_OK){
        char msg[192];
        snprintf(msg, sizeof msg, "%s (at %u)", err, epos);
        return sess_error_raised(s, "42601", msg, err);
    }
    if (st->next){
        a_sql_free(st);
        return sess_error(s, "42601", "COPY takes a single statement");
    }
    if (st->kind != SQL_SELECT){
        a_sql_free(st);
        return sess_error(s, "0A000", "COPY TO requires a SELECT");
    }
    if (st->from_table && st->from_table->col && st->n_joins == 0 &&
        pg_view_of(st->from_table->col) >= 0){
        a_sql_free(st);
        return sess_error(s, "0A000", "COPY of catalog views is unsupported");
    }
    APgwireOutCol cols[2];
    u32 ncols = 2;
    char why[128];
    rc = pg_out_cols(s, st, cols, &ncols, why);
    if (rc != A_OK){
        a_sql_free(st);
        return sess_error(s, pg_plan_errcode(rc), why);
    }
    /* CopyOutResponse 'H': text format, column count, per-column text */
    u8 hbody[1 + 2 + 2 * 2];
    u32 hl = 0;
    hbody[hl++] = 0;
    pg_be16(hbody + hl, (u16)ncols); hl += 2;
    for (u32 i = 0; i < ncols; i++){ pg_be16(hbody + hl, 0); hl += 2; }
    rc = sess_msg(s, 'H', hbody, hl);
    if (rc != A_OK){ a_sql_free(st); return rc; }

    APgwireRun run;
    memset(&run, 0, sizeof run);
    run.s = s;
    run.limit = A_U64_MAX;
    run.copy_out = 1;
    run.ncols = ncols;
    rc = pg_exec_one(s, st, &run, 0);
    a_sql_free(st);
    if (rc != A_OK) return rc;               /* ErrorResponse already sent */
    if (run.co_len){
        rc = sess_msg(s, 'd', (const u8*)run.co, run.co_len);
        if (rc != A_OK) return rc;
    }
    rc = sess_msg(s, 'c', NULL, 0);          /* CopyDone */
    if (rc != A_OK) return rc;
    char tag[32];
    snprintf(tag, sizeof tag, "COPY %llu", (unsigned long long)run.emitted);
    return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
}

/* ================= v2.1: COPY FROM STDIN ================================ */

static void pg_copy_ack(void* ctx, const ARMsg* rsp){
    /* fires from apply_ent while the embedder pumps (catalog.c semantics);
     * bookkeeping only — the copy's CommandComplete counts accepted rows */
    APgwireSession* s = (APgwireSession*)ctx;
    if (rsp->granted == 1) s->cin.n_acked++;
    else                    s->cin.n_refused++;
}

static int pg_copy_abort(APgwireSession* s, const char* code, const char* msg){
    s->cin.aborted = 1;
    s->cin.active = 0;
    return sess_error(s, code, msg);
}

/* one unescaped PG text-format field; returns 1 = value, 2 = NULL (\N),
 * 0 = malformed. The field ends at an unescaped tab or the line end. */
static int pg_copy_field(const char* line, u32 len, u32* off, char* out,
                         u32 cap, u32* olen){
    u32 o = 0;
    while (*off < len){
        char c = line[(*off)++];
        if (c == '\t'){ *olen = o; return 1; }
        if (c == '\\'){
            if (*off >= len) return 0;
            char e = line[(*off)++];
            char r;
            switch (e){
                case 't': r = '\t'; break;
                case 'n': r = '\n'; break;
                case 'r': r = '\r'; break;
                case 'b': r = '\b'; break;
                case 'f': r = '\f'; break;
                case 'v': r = '\v'; break;
                case '\\': r = '\\'; break;
                case 'N':
                    if (o == 0 && (*off >= len || line[*off] == '\t')){
                        if (*off < len) (*off)++;
                        *olen = 0;
                        return 2;           /* NULL field */
                    }
                    return 0;
                default: return 0;
            }
            if (o + 1 > cap) return 0;
            out[o++] = r;
            continue;
        }
        if (o + 1 > cap) return 0;
        out[o++] = c;
    }
    *olen = o;
    return 1;
}

static int pg_copy_num(const char* f, u32 n, u64* out){
    if (n == 0 || n > 20) return 0;
    u64 v = 0;
    for (u32 i = 0; i < n; i++){
        if (f[i] < '0' || f[i] > '9') return 0;
        /* v2.1.2 (bug-hunt net-query-05): exactly the 20-digit shape
         * overflows u64 — the wrapped key was stored and band-checked
         * under the wrong logical id. Refuse (malformed row) instead. */
        u64 d = (u64)(f[i] - '0');
        if (v > (A_U64_MAX - d) / 10) return 0;
        v = v * 10 + d;
    }
    *out = v;
    return 1;
}

/* one complete TSV line -> one CL_OP_PUT through the leader's client path */
static int pg_copy_row_submit(APgwireSession* s, u64 k, u64 v);
static int pg_copy_row(APgwireSession* s, char* line, u32 len){
    char f0[256], f1[256];
    u32 off = 0, l0 = 0, l1 = 0;
    int r0 = pg_copy_field(line, len, &off, f0, sizeof f0, &l0);
    if (r0 != 1)
        return pg_copy_abort(s, "22P02",
                             r0 == 2 ? "NULL key is not supported"
                                     : "malformed COPY field");
    int r1 = pg_copy_field(line, len, &off, f1, sizeof f1, &l1);
    if (r1 != 1)
        return pg_copy_abort(s, "22P02",
                             r1 == 2 ? "NULL value is not supported"
                                     : "malformed COPY field");
    if (off != len)
        return pg_copy_abort(s, "22P02", "extra data after last column");
    u64 k, v;
    if (!pg_copy_num(f0, l0, &k) || !pg_copy_num(f1, l1, &v))
        return pg_copy_abort(s, "22P02",
                             "COPY expects two integer columns");
    return pg_copy_row_submit(s, k, v);
}

/* the row sink shared by the text and binary COPY parsers: inside
 * BEGIN..COMMIT the rows buffer into the replicated txn (atomic at
 * COMMIT — the whole COPY lands or none of it does); outside, the
 * per-row autocommit path (the v2.1 bytes) */
static int pg_copy_row_submit(APgwireSession* s, u64 k, u64 v){
    if (k > A_PG_COPY_KMAX)
        return pg_copy_abort(s, "0A000", "key exceeds the table band");
    int rc;
    if (s->tx){
        rc = a_txn_put(s->tx, s->cin.band | k, v);
        if (rc == A_OK){
            s->cin.nrows++;
            return A_OK;
        }
    } else {
        rc = a_node_client_submit(s->node, A_PG_COPY_CID, ++g_pg_copy_req,
                                  CL_OP_PUT, s->cin.band | k, v, NULL,
                                  pg_copy_ack, s);
    }
    /* alpha wave-3: the conflation fix — BUSY is the not-the-leader
     * retryable class (40002, drivers retry it), an IO failure is the
     * WAL-write class (58030). Before: both read 54000. Before/after
     * in the wave-3 commit. */
    if (rc == A_ERR_BUSY)
        return pg_copy_abort(s, "40002",
                             "COPY submit refused (node not leader?)");
    if (rc == A_ERR_IO)
        return pg_copy_abort(s, "58030",
                             "i/o error writing WAL during COPY submit");
    if (rc != A_OK)
        return pg_copy_abort(s, "54000",
                             "COPY submit refused (node rejected the write)");
    s->cin.nrows++;
    return A_OK;
}

static int pg_copy_data(APgwireSession* s, const APgwireMsg* m){
    if (!s->cin.active) return A_OK;        /* post-error: drain silently */
    for (u32 i = 0; i < m->len; i++){
        char c = (char)m->body[i];
        if (c != '\n'){
            if (s->cin.line_len >= A_PG_COPY_LINE)
                return pg_copy_abort(s, "54000", "COPY row too long");
            s->cin.line[s->cin.line_len++] = c;
            continue;
        }
        if (s->cin.line_len == 0) continue; /* blank line */
        int rc = pg_copy_row(s, s->cin.line, s->cin.line_len);
        s->cin.line_len = 0;
        if (rc != A_OK) return rc;          /* ErrorResponse sent; aborted */
    }
    return A_OK;
}

static int pg_copy_done(APgwireSession* s, const APgwireMsg* m){
    (void)m;
    int aborted = s->cin.aborted;
    u64 nrows = s->cin.nrows;
    memset(&s->cin, 0, sizeof s->cin);
    if (aborted) return sess_ready(s);      /* ErrorResponse already sent */
    char tag[32];
    snprintf(tag, sizeof tag, "COPY %llu", (unsigned long long)nrows);
    int rc = sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
    if (rc != A_OK) return rc;
    return sess_ready(s);
}

static int pg_copy_fail(APgwireSession* s, const APgwireMsg* m){
    char reason[128];
    u32 rl = 0;
    while (rl < m->len && rl + 1 < sizeof reason && m->body[rl] != 0){
        reason[rl] = (char)m->body[rl];
        rl++;
    }
    reason[rl] = '\0';
    int aborted = s->cin.aborted;
    memset(&s->cin, 0, sizeof s->cin);
    if (aborted) return sess_ready(s);      /* ErrorResponse already sent */
    return sess_error(s, "57014", rl ? reason : "COPY was cancelled");
}

static int pg_copy_opt_binary(const char* q, u32 len, u32 off){
    u32 o = off;
    while (o < len){
        if (pg_kw(q, len, &o, "BINARY")) return 1;
        o++;
    }
    return 0;
}

static int pg_copy_in_binary(APgwireSession* s, const char* tname){
    /* the shared table resolution (a copy of pg_copy_in_start's head:
     * the start law is identical, only the 'G' formats differ) */
    if (!s->cat) return sess_error(s, "0A000", "COPY requires the catalog");
    if (!s->node) return sess_error(s, "0A000", "COPY FROM requires the node");
    ATableDef def;
    if (a_catalog_lookup(s->cat, tname, &def) != A_OK){
        char msg[160];
        snprintf(msg, sizeof msg, "relation \"%s\" does not exist", tname);
        AErr* a = a_err_set_msg(A_EID_RELATION_NOT_FOUND, "%s", msg);
        if (a){
            a_err_set_object(NULL, tname, NULL, NULL, NULL);
            pg_suggest_tables(s, tname);
        }
        return sess_error(s, "42P01", msg);
    }
    if (def.ncols != 2)
        return sess_error(s, "0A000",
                          "COPY FROM supports (k,v) tables only in wave 3");
    memset(&s->cin, 0, sizeof s->cin);
    s->cin.band = a_sql_band(def.id);
    s->cin.ncols = 2;
    s->cin.active = 1;
    s->cin.bin = 1;
    /* CopyInResponse 'G': binary format, both columns binary */
    u8 gbody[1 + 2 + 2 * 2];
    u32 gl = 0;
    gbody[gl++] = 1;
    pg_be16(gbody + gl, 2); gl += 2;
    pg_be16(gbody + gl, 1); gl += 2;
    pg_be16(gbody + gl, 1); gl += 2;
    int rc = sess_msg(s, 'G', gbody, gl);
    if (rc != A_OK){
        s->cin.active = 0;
        return rc;
    }
    return A_OK;                  /* rows arrive as CopyData */
}

/* one binary COPY chunk: accumulate, then parse signature/tuples from
 * the carry buffer. The trailer (i16 -1) ends the stream; CopyDone
 * follows. Field count must be 2, field length 8 (int8) — the (k,v)
 * model has no NULLs in binary either. */
static int pg_copy_data_bin(APgwireSession* s, const APgwireMsg* m){
    if (s->cin.line_len + m->len > A_PG_COPY_LINE)
        return pg_copy_abort(s, "22001", "binary COPY row overflow");
    memcpy(s->cin.line + s->cin.line_len, m->body, m->len);
    s->cin.line_len += m->len;
    u32 off = 0;
    u32 have = s->cin.line_len;
    if (!s->cin.bin_hdr){
        if (have < 11)
            return A_OK;                      /* carry: more header bytes */
        if (memcmp(s->cin.line, PG_COPY_SIG, 11) != 0)
            return pg_copy_abort(s, "22P02",
                                 "binary COPY signature mismatch");
        if (have < 19)
            return A_OK;                      /* flags + ext len pending */
        off = 19;
        s->cin.bin_hdr = 1;
    }
    for (;;){
        if (off + 2 > have) break;            /* tuple header pending */
        u32 nf = ((u32)(u8)s->cin.line[off] << 8) | (u8)s->cin.line[off + 1];
        if (nf == 0xFFFF){                    /* the trailer */
            s->cin.line_len = 0;
            return A_OK;                      /* CopyDone closes */
        }
        if (nf != 2)
            return pg_copy_abort(s, "22P02",
                                 "binary COPY expects two fields per row");
        if (off + 2 + 2 * 12 > have) break;   /* the tuple is split */
        u32 p = off + 2;
        u64 kv[2];
        for (int f = 0; f < 2; f++){
            u32 fl = pg_rd_be32((const u8*)s->cin.line + p);
            p += 4;
            if (fl != 8)
                return pg_copy_abort(s, "22P02",
                                     "binary COPY fields are int8 (len 8)");
            /* PG int8's wire bits ARE the u64 cell's bits — the
             * explicit two's-complement reinterpretation */
            kv[f] = (u64)pg_rd_be_i64((const u8*)s->cin.line + p);
            p += 8;
        }
        /* the conversion sweep's union form: PG int8's wire bits ARE
         * the u64 cell's bits (the row model is u64->u64; the cast is
         * the two's-complement reinterpretation, explicit by the law) */
        int rc = pg_copy_row_submit(s, kv[0], kv[1]);
        if (rc != A_OK) return rc;
        off = p;
    }
    /* carry the remainder */
    if (off){
        memmove(s->cin.line, s->cin.line + off, have - off);
        s->cin.line_len = have - off;
    }
    return A_OK;
}

static int pg_copy_in_start(APgwireSession* s, const char* tname){
    if (!s->cat) return sess_error(s, "0A000", "COPY requires the catalog");
    if (!s->node) return sess_error(s, "0A000", "COPY FROM requires the node");
    ATableDef def;
    if (a_catalog_lookup(s->cat, tname, &def) != A_OK){
        char msg[160];
        snprintf(msg, sizeof msg, "relation \"%s\" does not exist", tname);
        AErr* a = a_err_set_msg(A_EID_RELATION_NOT_FOUND, "%s", msg);
        if (a){
            a_err_set_object(NULL, tname, NULL, NULL, NULL);
            pg_suggest_tables(s, tname);
        }
        return sess_error(s, "42P01", msg);
    }
    if (def.ncols != 2)
        return sess_error(s, "0A000",
                          "COPY FROM supports (k,v) tables only in wave 3");
    memset(&s->cin, 0, sizeof s->cin);
    s->cin.band = a_sql_band(def.id);
    s->cin.ncols = 2;
    s->cin.active = 1;
    /* CopyInResponse 'G': text format, the table's two columns, text */
    u8 gbody[1 + 2 + 2 * 2];
    u32 gl = 0;
    gbody[gl++] = 0;
    pg_be16(gbody + gl, 2); gl += 2;
    pg_be16(gbody + gl, 0); gl += 2;
    pg_be16(gbody + gl, 0); gl += 2;
    int rc = sess_msg(s, 'G', gbody, gl);
    if (rc != A_OK){
        s->cin.active = 0;
        return rc;
    }
    return A_OK;
}

static int pg_copy_cmd(APgwireSession* s, const char* q, u32 len){
    u32 off = pg_ws(q, len, 0);
    if (off < len && q[off] == '('){
        /* COPY ( <select> ) TO STDOUT */
        u32 depth = 0, end = off;
        for (end = off; end < len; end++){
            if (q[end] == '(') depth++;
            else if (q[end] == ')'){
                if (--depth == 0) break;
            }
        }
        if (end >= len || depth != 0)
            return sess_error(s, "42601", "unbalanced COPY subquery");
        u32 rest = pg_ws(q, len, end + 1);
        if (!pg_kw(q, len, &rest, "TO") ||
            !pg_kw(q, len, &rest, "STDOUT"))
            return sess_error(s, "42601", "COPY subquery requires TO STDOUT");
        if (pg_copy_opt_binary(q, len, rest))
            return pg_copy_out_binary(s, q + off + 1, end - off - 1);
        return pg_copy_out(s, q + off + 1, end - off - 1);
    }
    char table[96];
    u32 tl = 0;
    if (!pg_ident(q, len, &off, table, sizeof table, &tl))
        return sess_error(s, "42601", "COPY requires a table or a subquery");
    const char* dot = strrchr(table, '.');
    const char* tname = dot ? dot + 1 : table;   /* public.events -> events */
    off = pg_ws(q, len, off);
    if (pg_kw(q, len, &off, "TO")){
        if (!pg_kw(q, len, &off, "STDOUT"))
            return sess_error(s, "42601", "COPY TO requires STDOUT");
        if (pg_copy_opt_binary(q, len, off)){
            char sel[160];
            int wn = snprintf(sel, sizeof sel, "SELECT * FROM %s", tname);
            if (wn < 0 || (u32)wn >= sizeof sel)
                return sess_error(s, "54000", "table name too long");
            return pg_copy_out_binary(s, sel, (u32)wn);
        }
        char sel[160];
        int wn = snprintf(sel, sizeof sel, "SELECT * FROM %s", tname);
        if (wn < 0 || (u32)wn >= sizeof sel)
            return sess_error(s, "54000", "table name too long");
        return pg_copy_out(s, sel, (u32)wn);
    }
    if (pg_kw(q, len, &off, "FROM")){
        if (!pg_kw(q, len, &off, "STDIN"))
            return sess_error(s, "42601", "COPY FROM requires STDIN");
        if (pg_copy_opt_binary(q, len, off))
            return pg_copy_in_binary(s, tname);
        return pg_copy_in_start(s, tname);
    }
    return sess_error(s, "42601", "COPY requires TO STDOUT or FROM STDIN");
}

/* ================= v2.1: LISTEN/NOTIFY registry ======================== */

static APgwireChan g_pg_chan[A_PG_CHAN_MAX];   /* zero-initialized BSS */

static int pg_chan_find(const char* name){
    for (u32 i = 0; i < A_PG_CHAN_MAX; i++)
        if (g_pg_chan[i].nsubs && strcmp(g_pg_chan[i].name, name) == 0)
            return (int)i;
    return -1;
}

static int pg_chan_open(void){
    for (u32 i = 0; i < A_PG_CHAN_MAX; i++)
        if (g_pg_chan[i].nsubs == 0) return (int)i;
    return -1;
}

static void pg_chan_unsub(APgwireSession* s, const char* name){
    int ci = pg_chan_find(name);
    if (ci >= 0){
        APgwireChan* ch = &g_pg_chan[ci];
        for (u32 i = 0; i < ch->nsubs; ){
            if (ch->subs[i] == s){
                ch->subs[i] = ch->subs[ch->nsubs - 1];
                ch->nsubs--;
            } else i++;
        }
        if (ch->nsubs == 0) memset(ch, 0, sizeof *ch);
    }
    for (u32 i = 0; i < s->nlistens; ){
        if (strcmp(s->listens[i], name) == 0){
            /* swap-remove; memmove covers the i == nlistens-1 self copy */
            memmove(s->listens[i], s->listens[s->nlistens - 1],
                    A_PG_CHAN_NAME);
            s->nlistens--;
        } else i++;
    }
}

static void pg_chan_unsub_all(APgwireSession* s){
    while (s->nlistens > 0)
        pg_chan_unsub(s, s->listens[s->nlistens - 1]);
}

static int pg_listen_cmd(APgwireSession* s, const char* q, u32 len){
    u32 off = pg_ws(q, len, 0);
    char chan[A_PG_CHAN_NAME];
    u32 cl = 0;
    if (!pg_ident(q, len, &off, chan, sizeof chan, &cl))
        return sess_error(s, "42601", "LISTEN requires a channel name");
    off = pg_ws(q, len, off);
    if (off < len && q[off] != ';')
        return sess_error(s, "42601", "trailing data after LISTEN");
    for (u32 i = 0; i < s->nlistens; i++)
        if (strcmp(s->listens[i], chan) == 0)
            return sess_msg(s, 'C', (const u8*)"LISTEN", 7);   /* dup: no-op */
    if (s->nlistens >= A_PG_LISTEN_MAX)
        return sess_error(s, "54000", "too many channels for this session");
    int ci = pg_chan_find(chan);
    if (ci < 0){
        ci = pg_chan_open();
        if (ci < 0) return sess_error(s, "54000", "channel registry full");
        snprintf(g_pg_chan[ci].name, A_PG_CHAN_NAME, "%s", chan);
    }
    APgwireChan* ch = &g_pg_chan[ci];
    if (ch->nsubs >= A_PG_CHAN_SUBS)
        return sess_error(s, "54000", "too many listeners on this channel");
    ch->subs[ch->nsubs++] = s;
    snprintf(s->listens[s->nlistens], A_PG_CHAN_NAME, "%s", chan);
    s->nlistens++;
    return sess_msg(s, 'C', (const u8*)"LISTEN", 7);
}

static int pg_unlisten_cmd(APgwireSession* s, const char* q, u32 len){
    u32 off = pg_ws(q, len, 0);
    if (off < len && q[off] == '*'){
        off = pg_ws(q, len, off + 1);
        if (off < len && q[off] != ';')
            return sess_error(s, "42601", "trailing data after UNLISTEN");
        pg_chan_unsub_all(s);
        return sess_msg(s, 'C', (const u8*)"UNLISTEN", 9);
    }
    char chan[A_PG_CHAN_NAME];
    u32 cl = 0;
    if (!pg_ident(q, len, &off, chan, sizeof chan, &cl))
        return sess_error(s, "42601", "UNLISTEN requires a channel or *");
    off = pg_ws(q, len, off);
    if (off < len && q[off] != ';')
        return sess_error(s, "42601", "trailing data after UNLISTEN");
    pg_chan_unsub(s, chan);                  /* unknown channel: no-op */
    return sess_msg(s, 'C', (const u8*)"UNLISTEN", 9);
}

static int pg_notify_cmd(APgwireSession* s, const char* q, u32 len){
    u32 off = pg_ws(q, len, 0);
    char chan[A_PG_CHAN_NAME];
    u32 cl = 0;
    if (!pg_ident(q, len, &off, chan, sizeof chan, &cl))
        return sess_error(s, "42601", "NOTIFY requires a channel name");
    char payload[A_PG_NTFY_MAX];
    u32 pl = 0;
    off = pg_ws(q, len, off);
    if (off < len && q[off] == ','){
        off = pg_ws(q, len, off + 1);
        if (off >= len || q[off] != '\'')
            return sess_error(s, "42601",
                              "NOTIFY payload must be a string literal");
        off++;
        for (;;){
            if (off >= len)
                return sess_error(s, "42601", "unterminated NOTIFY payload");
            char c = q[off++];
            if (c == '\''){
                if (off < len && q[off] == '\''){
                    /* v2.1.2 (bug-hunt net-query-06): the escaped-quote
                     * branch skipped the cap check the regular path has —
                     * at pl == 256 the quote was silently DROPPED and
                     * parsing continued: a truncated, mangled payload
                     * delivered as if fine. Same 54000 as the plain path. */
                    if (pl >= sizeof payload)
                        return sess_error(s, "54000", "NOTIFY payload too long");
                    payload[pl++] = '\'';
                    off++;
                    continue;
                }
                break;
            }
            if (pl >= sizeof payload)
                return sess_error(s, "54000", "NOTIFY payload too long");
            payload[pl++] = c;
        }
    }
    off = pg_ws(q, len, off);
    if (off < len && q[off] != ';')
        return sess_error(s, "42601", "trailing data after NOTIFY");
    /* deliver an AsyncResponse 'A' to every listener (the registry is
     * in-process and single-threaded; each delivery is flushed best-effort
     * so a serve loop's drain sweep finishes the rest) */
    int ci = pg_chan_find(chan);
    if (ci >= 0){
        APgwireChan* ch = &g_pg_chan[ci];
        u8 body[4 + A_PG_CHAN_NAME + A_PG_NTFY_MAX + 8];
        u32 bl = 0;
        pg_be32(body, s->backend_id); bl = 4;
        memcpy(body + bl, chan, cl); bl += cl;
        body[bl++] = 0;
        if (pl){ memcpy(body + bl, payload, pl); bl += pl; }
        body[bl++] = 0;
        for (u32 i = 0; i < ch->nsubs; i++){
            APgwireSession* sub = ch->subs[i];
            if (sess_msg(sub, 'A', body, bl) == A_OK)
                (void)sess_flush(sub);
        }
    }
    return sess_msg(s, 'C', (const u8*)"NOTIFY", 7);
}

static int pg_special(APgwireSession* s, const char* q, u32 len){
    /* w-sec item 68: specials pass the same wall (COPY = write,
     * NOTIFY = write, LISTEN/UNLISTEN = read; unrecognized = ddl) */
    if (s->guarded){
        u32 cls = 0;
        const char* tn = NULL;
        int grc = a_guard_special_check(&s->guard, q, len, &cls, &tn);
        if (grc == 1){
            pg_guard_deny_class(s, cls);
            return A_ERR_CORRUPT;
        }
        if (grc == 2){
            pg_guard_deny_table(s, tn);
            return A_ERR_CORRUPT;
        }
        int arc = a_guard_admit(&s->guard, &s->grun,
                                s->env ? s->env->now_us : 0);
        if (arc == A_ERR_TOOBIG){
            AErr* a = a_err_set_msg(A_EID_INSUFFICIENT_RESOURCES,
                                    "api key rate cap exceeded");
            if (a)
                a_err_set_hint("wait for the rate window to roll over "
                               "and retry the statement (wait-retry)");
            char msg[96];
            snprintf(msg, sizeof msg, "api key rate cap exceeded");
            sess_error_raised(s, "54000", msg, msg);
            return A_ERR_CORRUPT;
        }
        a_guard_stmt_reset(&s->grun);
    }
    u32 off = 0;
    if (pg_kw(q, len, &off, "COPY"))     return pg_copy_cmd(s, q + off, len - off);
    if (pg_kw(q, len, &off, "LISTEN"))   return pg_listen_cmd(s, q + off, len - off);
    if (pg_kw(q, len, &off, "UNLISTEN")) return pg_unlisten_cmd(s, q + off, len - off);
    if (pg_kw(q, len, &off, "NOTIFY"))   return pg_notify_cmd(s, q + off, len - off);
    /* 0.0.2 item 55: the wire transaction bracket — BEGIN/COMMIT/
     * ROLLBACK over the replicated a_txn machinery (strict-
     * serializable, atomic across the batch; the ReadyForQuery state
     * byte carries the bracket, T-2's proto-DST finding closed) */
    if (pg_kw(q, len, &off, "BEGIN")){
        if (s->tx)
            return sess_error(s, "25001",
                              "there is already a transaction in progress");
        if (!s->tx_clock_init){
            a_hlc_init(&s->tx_clock, s->env);
            s->tx_clock_init = 1;
        }
        s->tx_req++;
        s->tx = a_txn_begin(s->node, s->tx_client, s->tx_req,
                            &s->tx_clock);
        if (!s->tx)
            return sess_error(s, "54000", "cannot begin the transaction");
        s->tx_committing = 0;
        return sess_msg(s, 'C', (const u8*)"BEGIN", 5);
    }
    if (pg_kw(q, len, &off, "COMMIT")){
        if (!s->tx)
            return sess_error(s, "25P01",
                              "there is no transaction in progress");
        if (s->tx_committing)
            return A_OK;                  /* the pump owns the in-flight commit */
        s->tx_committing = 1;
        s->tx_steps = 0;
        return pg_txn_commit_step(s);
    }
    if (pg_kw(q, len, &off, "ROLLBACK")){
        if (!s->tx)
            return sess_error(s, "25P01",
                              "there is no transaction in progress");
        a_txn_abort(s->tx);
        pg_tx_retire(s, s->tx);
        s->tx = NULL;
        s->tx_committing = 0;
        return sess_msg(s, 'C', (const u8*)"ROLLBACK", 8);
    }
    return sess_error(s, "42601", "unrecognized special statement");
}

/* ============================= SCRAM-SHA-256 ============================= */

/* stored-credential salt rule (see file header): documented format so the
 * frozen header only needs to carry the 32-byte SaltedPassword */
static void pg_scram_salt(const char* user, u8 salt[16]){
    char seed[128];
    int n = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s", user);
    if (n < 0) n = 0;
    u8 h[32];
    a_sha256(seed, (size_t)n, h);
    memcpy(salt, h, 16);
}

/* ================= w-sec items 70+72: the auth perimeter =================
 * A30's rate-limit extension, riding the landed authed serve: a failed
 * authentication (bad proof, unknown role) locks the PEER out for
 * ALECTO_PG_AUTH_LOCKOUT_MS (default 2000 when armed; the knob defaults
 * OFF — byte-identity — and test_dos_perimeter arms it). The lockout is
 * per-peer-key, cleared on that peer's next SUCCESSFUL login. A bounded
 * 64-slot table holds the penalties (round-robin eviction — an attacker
 * cannot grow it), and the accept path refuses a held peer before any
 * session allocation. Every auth outcome and DDL statement also lands
 * in the audit store through the default-store seam (item 70's classes;
 * a no-op when no store is installed).
 *
 * E0012 discipline (item 71's state-machine law, this side of the
 * session): an illegal auth transition answers the wire with the
 * existing 28P01/28000 SQLSTATEs — the site bytes are the frozen law —
 * and the classification is the protocol-violation family. */
#define A_PG_AUTHFAIL_SLOTS 64

static u64 pg_auth_lockout_us(void){
    const char* v = getenv("ALECTO_PG_AUTH_LOCKOUT_MS");
    if (!v || !v[0]) return 0;
    long x = strtol(v, NULL, 10);
    if (x <= 0) return 0;
    if (x > 3600000L) return 3600000ull * 1000ull;
    return (u64)x * 1000ull;
}

static struct { u64 key; u64 fail_us; } g_pg_authfail[A_PG_AUTHFAIL_SLOTS];
static u32 g_pg_authfail_tick;

static u64 pg_peer_key(int fd){
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    if (getpeername(fd, (struct sockaddr*)&ss, &sl) != 0) return 0;
    if (ss.ss_family == AF_INET){
        const struct sockaddr_in* a = (const struct sockaddr_in*)&ss;
        u32 v4;
        memcpy(&v4, &a->sin_addr, 4);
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
    return 0;                                /* unknown peer: not lockable */
}

static int pg_authfail_held(u64 key, u64 now, u64 lockout_us){
    if (!key || !lockout_us) return 0;
    for (u32 i = 0; i < A_PG_AUTHFAIL_SLOTS; i++)
        if (g_pg_authfail[i].key == key &&
            now > g_pg_authfail[i].fail_us &&
            now - g_pg_authfail[i].fail_us < lockout_us)
            return 1;
    return 0;
}

/* one failed attempt: record the penalty + the audit AUTH_FAIL event */
static void pg_authfail_note(APgwireSession* s){
    u64 now = pg_now_us();
    if (s->peer_key){
        u32 slot = g_pg_authfail_tick++ % A_PG_AUTHFAIL_SLOTS;
        g_pg_authfail[slot].key = s->peer_key;
        g_pg_authfail[slot].fail_us = now;
    }
    a_audit_event_default(A_AUDIT_AUTH_FAIL, 0, 0, now, s->user);
}

/* a successful login: clear the peer's penalty + the audit event */
static void pg_auth_ok(APgwireSession* s){
    u64 now = pg_now_us();
    if (s->peer_key)
        for (u32 i = 0; i < A_PG_AUTHFAIL_SLOTS; i++)
            if (g_pg_authfail[i].key == s->peer_key)
                g_pg_authfail[i].key = 0;
    a_audit_event_default(A_AUDIT_AUTH_LOGIN, 0, 0, now, s->user);
}

/* 'R' auth message: Int32 code + payload */
static int pg_send_auth(APgwireSession* s, u32 code, const char* data, u32 dlen){
    u8 body[256 + 64];
    if (4u + dlen > sizeof body) return A_ERR_TOOBIG;
    pg_be32(body, code);
    if (dlen) memcpy(body + 4, data, dlen);
    return sess_msg(s, 'R', body, 4u + dlen);
}

static int pg_b64_ok(const char* s, u32 n){
    if (n < 8 || n > 64) return 0;
    for (u32 i = 0; i < n; i++){
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/'))
            return 0;
    }
    return 1;
}

/* cstring reader: returns byte length excl. NUL; *adv past it; 0 on missing
 * NUL inside the window */
static u32 pg_cstr(const u8* b, u32 n, u32* off){
    for (u32 i = *off; i < n; i++){
        if (b[i] == 0){
            u32 r = i - *off;
            *off = i + 1;
            return r;
        }
    }
    return 0xFFFFFFFFu;   /* unterminated */
}

/* AuthenticationSASL: mechanism list "SCRAM-SHA-256" */
static int pg_send_sasl_advert(APgwireSession* s){
    u8 body[32];
    u32 o = 0;
    pg_be32(body, 10); o = 4;
    pg_be32(body + o, 1); o += 4;
    memcpy(body + o, "SCRAM-SHA-256", 13); o += 13;
    body[o++] = 0;                    /* mechanism NUL */
    body[o++] = 0;                    /* empty-string list terminator */
    return sess_msg(s, 'R', body, o);
}

/* client-first: 'p' | "SCRAM-SHA-256\0" | gs2("n,,") bare-first-message */
static int pg_scram_first(APgwireSession* s, const u8* b, u32 n){
    u32 off = 0;
    u32 mlen = pg_cstr(b, n, &off);
    if (mlen == 0xFFFFFFFFu || mlen != 13 ||
        memcmp(b, "SCRAM-SHA-256", 13) != 0){
        sess_error(s, "28000", "unsupported SASL mechanism");
        s->dead = 1;
        return A_ERR_CORRUPT;
    }
    const u8* rest = b + off;
    u32 rlen = n - off;
    if (rlen < 3 || rest[0] != 'n' || rest[1] != ',' ||
        rest[2] != ','){
        sess_error(s, "28000", "malformed SCRAM client-first message");
        s->dead = 1;
        return A_ERR_CORRUPT;
    }
    const char* bare = (const char*)rest + 3;
    u32 blen = rlen - 3;
    if (blen >= sizeof s->cfirst_bare){
        sess_error(s, "28000", "SCRAM client-first message too long");
        s->dead = 1;
        return A_ERR_CORRUPT;
    }
    memcpy(s->cfirst_bare, bare, blen);
    s->cfirst_bare[blen] = '\0';
    s->cfirst_len = blen;

    /* attrs: n=<name>?, r=<nonce> required; m=/a= reserved -> reject */
    u32 nlen = 0;
    int have_r = 0;
    u32 i = 0;
    while (i < blen){
        u32 j = i;
        while (j < blen && bare[j] != ',') j++;
        u32 alen = j - i;
        if (alen >= 2 && bare[i + 1] == '='){
            char ak = bare[i];
            const char* av = bare + i + 2;
            u32 avlen = alen - 2;
            if (ak == 'r'){
                if (!pg_b64_ok(av, avlen)){
                    sess_error(s, "28000", "malformed SCRAM client nonce");
                    s->dead = 1;
                    return A_ERR_CORRUPT;
                }
                if (avlen >= sizeof s->cnonce){
                    sess_error(s, "28000", "SCRAM client nonce too long");
                    s->dead = 1;
                    return A_ERR_CORRUPT;
                }
                memcpy(s->cnonce, av, avlen);
                nlen = avlen;
                have_r = 1;
            } else if (ak == 'n'){
                if (avlen && s->has_creds &&
                    (avlen != strlen(s->user) ||
                     memcmp(av, s->user, avlen) != 0)){
                    sess_error(s, "28P01", "username mismatch in SCRAM exchange");
                    s->dead = 1;
                    pg_authfail_note(s);
                    return A_ERR_CORRUPT;
                }
            } else if (ak == 'm' || ak == 'a'){
                sess_error(s, "28000", "unsupported SCRAM attribute");
                s->dead = 1;
                return A_ERR_CORRUPT;
            }
        }
        i = (j == blen) ? blen : j + 1;
    }
    if (!have_r){
        sess_error(s, "28000", "SCRAM client-first missing nonce");
        s->dead = 1;
        return A_ERR_CORRUPT;
    }
    s->cnonce_len = nlen;

    /* server nonce + server-first */
    for (u32 k = 0; k < A_PG_NONCE_LEN; k++)
        s->snonce[k] = PG_B64[a_rng_below32(&s->rng, 64)];
    s->snonce[A_PG_NONCE_LEN] = '\0';
    char sb64[32];
    pg_b64_enc(s->salt, 16, sb64, sizeof sb64);
    int wn = snprintf(s->sfirst, sizeof s->sfirst, "r=%.*s%.*s,s=%s,i=%u",
                      (int)s->cnonce_len, (const char*)s->cnonce,
                      (int)A_PG_NONCE_LEN, s->snonce, sb64, s->scram_iters);
    if (wn < 0 || (u32)wn >= sizeof s->sfirst) return A_ERR_TOOBIG;
    int rc = pg_send_auth(s, 11, s->sfirst, (u32)strlen(s->sfirst));
    if (rc != A_OK) return rc;
    s->state = PG_ST_CONT;
    return A_OK;
}

/* client-final: "c=biws,r=<nonce>,p=<b64 proof>" */
static int pg_scram_final(APgwireSession* s, const u8* b, u32 n){
    char cf[256];
    if (n == 0 || n >= sizeof cf){
        sess_error(s, "28000", "malformed SCRAM client-final message");
        s->dead = 1;
        return A_ERR_CORRUPT;
    }
    memcpy(cf, b, n);
    cf[n] = '\0';

    /* split at ",p=" (base64 cannot contain ',' so the first match is the
     * proof marker) */
    char* pmark = NULL;
    for (u32 i = 0; i + 2 < n; i++){
        if (cf[i] == ',' && cf[i + 1] == 'p' && cf[i + 2] == '='){
            pmark = cf + i;
            break;
        }
    }
    if (!pmark || pmark == cf){
        sess_error(s, "28P01", "password authentication failed");
        s->dead = 1;
        pg_authfail_note(s);
        return A_ERR_CORRUPT;
    }
    const char* proof_b64 = pmark + 3;
    *pmark = '\0';                      /* cf now holds c=...,r=... */

    /* channel binding must be "biws" (b64 of gs2 "n,,") */
    if (strncmp(cf, "c=biws,r=", 9) != 0){
        sess_error(s, "28P01", "password authentication failed");
        s->dead = 1;
        pg_authfail_note(s);
        return A_ERR_CORRUPT;
    }
    const char* rn = cf + 9;
    if (strlen(rn) != s->cnonce_len + A_PG_NONCE_LEN ||
        memcmp(rn, s->cnonce, s->cnonce_len) != 0 ||
        memcmp(rn + s->cnonce_len, s->snonce, A_PG_NONCE_LEN) != 0){
        sess_error(s, "28P01", "password authentication failed");
        s->dead = 1;
        pg_authfail_note(s);
        return A_ERR_CORRUPT;
    }

    u8 proof[32];
    u32 plen = 0;
    if (!pg_b64_dec(proof_b64, (u32)strlen(proof_b64), proof, sizeof proof,
                    &plen) || plen != 32){
        sess_error(s, "28P01", "password authentication failed");
        s->dead = 1;
        pg_authfail_note(s);
        return A_ERR_CORRUPT;
    }

    /* AuthMessage = client-first-bare "," server-first "," client-final */
    char authmsg[600];
    int wn = snprintf(authmsg, sizeof authmsg, "%s,%s,%s",
                      s->cfirst_bare, s->sfirst, cf);
    if (wn < 0 || (u32)wn >= sizeof authmsg){
        sess_error(s, "28000", "SCRAM AuthMessage too long");
        s->dead = 1;
        return A_ERR_TOOBIG;
    }

    u8 client_key[32], stored_key[32], server_key[32], sig[32];
    a_scram_client_key(s->salted, client_key);
    a_scram_stored_key(client_key, stored_key);
    if (!a_scram_server_verify(stored_key, proof, authmsg, (size_t)wn)){
        sess_error(s, "28P01", "password authentication failed");
        s->dead = 1;
        pg_authfail_note(s);
        return A_ERR_CORRUPT;
    }
    a_scram_server_key(s->salted, server_key);
    a_hmac_sha256(server_key, 32, authmsg, (size_t)wn, sig);
    a_ct_zero(client_key, 32);

    char vbuf[80];
    u32 vn = pg_b64_enc(sig, 32, vbuf + 2, sizeof vbuf - 2);
    if (vn == 0) return A_ERR_TOOBIG;
    vbuf[0] = 'v'; vbuf[1] = '=';
    int rc = pg_send_auth(s, 12, vbuf, vn + 2);
    a_ct_zero(server_key, 32);
    a_ct_zero(sig, 32);
    if (rc != A_OK) return rc;
    rc = pg_send_auth(s, 0, NULL, 0);       /* AuthenticationOk */
    if (rc != A_OK) return rc;
    s->state = PG_ST_READY;
    pg_auth_ok(s);        /* w-sec item 72: the peer's penalty clears */
    return sess_ready(s);
}

/* ==================== statements / portals (extended) =================== */

static void pg_stmt_clear(APgwireStmtDef* d){
    free(d->sql);
    d->sql = NULL;
    d->name[0] = '\0';
    d->nparams = 0;
    d->used = 0;
}

static void pg_portal_clear(APgwirePortal* p){
    free(p->sql);
    p->sql = NULL;
    for (u32 i = 0; i < A_PG_MAX_PARAMS; i++){ free(p->vals[i]); p->vals[i] = NULL; }
    p->nvals = 0;
    p->emitted = 0;
    p->suspended = 0;
    p->name[0] = '\0';
    p->used = 0;
    free(p->rbuf);
    p->rbuf = NULL;
    p->rbuf_cap = 0;
    p->rbuf_len = 0;
    p->rbuf_pos = 0;
    p->rsrc_done = 0;
    p->roverflow = 0;
    p->pcols = 2;
}

static void pg_portal_rbuf_reset(APgwirePortal* p){
    p->rbuf_len = 0;
    p->rbuf_pos = 0;
    p->rsrc_done = 0;
}

static APgwireStmtDef* pg_stmt_find(APgwireSession* s, const char* name){
    for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
        if (s->stmts[i].used && strcmp(s->stmts[i].name, name) == 0){
            s->stmts[i].stamp = ++s->lru_clock;   /* LRU: any use refreshes */
            return &s->stmts[i];
        }
    return NULL;
}

static APgwirePortal* pg_portal_find(APgwireSession* s, const char* name){
    for (u32 i = 0; i < A_PG_MAX_PORTALS; i++)
        if (s->portals[i].used && strcmp(s->portals[i].name, name) == 0)
            return &s->portals[i];
    return NULL;
}

/* emit up to `limit` buffered rows from a suspended portal — the executor
 * is NOT re-run; the portal's result position (rbuf_pos) simply advances */
static int pg_portal_emit_buffer(APgwireSession* s, APgwirePortal* p,
                                 u64 limit, u64* got){
    u64 avail = p->rbuf_len - p->rbuf_pos;
    u64 n = limit < avail ? limit : avail;
    for (u64 i = 0; i < n; i++){
        const AExecRow* row = &p->rbuf[p->rbuf_pos + (u32)i];
        char kbuf[24], vbuf[24];
        snprintf(kbuf, sizeof kbuf, "%llu", (unsigned long long)row->key);
        snprintf(vbuf, sizeof vbuf, "%llu", (unsigned long long)row->val);
        u8 scratch[96];
        u32 wn;
        if (p->pcols == 1){
            const char* v1[1] = { vbuf };
            wn = a_pgwire_data_row_text(1, v1, scratch, sizeof scratch);
        } else {
            const char* v2[2] = { kbuf, vbuf };
            wn = a_pgwire_data_row_text(2, v2, scratch, sizeof scratch);
        }
        if (wn == (u32)A_ERR_TOOBIG) return A_ERR_TOOBIG;
        int rc = sess_out(s, scratch, wn);
        if (rc != A_OK) return rc;
    }
    p->rbuf_pos += (u32)n;
    *got = n;
    return A_OK;
}

/* ========================= message dispatch ============================= */

/* The startup packet: parse user from the key/value block. An installed
 * verifier demands the SCRAM exchange (SASL advert -> first -> final);
 * no verifier is TRUST mode — AuthenticationOk immediately (the
 * a_pgwire_serve default; w-sec item 67 gates trust auth to loopback
 * serves and lets a serve-level verifier table authenticate its own
 * user set). A mismatched role is refused loudly. */
static int pg_startup(APgwireSession* s, const APgwireMsg* m){
    if (m->len < 8) return sess_error(s, "08P01", "malformed startup packet");
    char user[48] = "alecto";
    u32 off = 4;                       /* past the 4-byte protocol version */
    while (off < m->len){
        u32 kl = pg_cstr(m->body, m->len, &off);
        if (kl == 0xFFFFFFFFu || kl == 0) break;
        if (kl >= 32){ off = m->len; break; }
        char key[32];
        memcpy(key, m->body + off - kl - 1, kl);
        key[kl] = '\0';
        u32 vl = pg_cstr(m->body, m->len, &off);
        if (vl == 0xFFFFFFFFu) break;
        if (strcmp(key, "user") == 0 && vl < sizeof user){
            memcpy(user, m->body + off - vl - 1, vl);
            user[vl] = '\0';
        }
    }
    if (s->has_creds){
        if (strcmp(user, s->user) != 0){
            sess_error(s, "28000", "role does not exist");
            s->dead = 1;
            pg_authfail_note(s);   /* w-sec item 72: the attempt is penalized */
            return A_ERR_CORRUPT;
        }
        int rc = pg_send_sasl_advert(s);
        if (rc != A_OK) return rc;
        s->state = PG_ST_SASL;
        return A_OK;
    }
    /* w-sec item 67: a serve-level verifier table — the startup user
     * must be a table row (SCRAM then verifies the SaltedPassword); an
     * unknown user is refused with the existing bytes. Installing
     * credentials is the demand for credentials: no credtab user, no
     * session, on any bind shape. */
    if (s->credtab){
        const ACredRow* r = a_auth_credtable_find(s->credtab, user);
        if (!r){
            sess_error(s, "28000", "role does not exist");
            s->dead = 1;
            pg_authfail_note(s);   /* w-sec item 72: the attempt is penalized */
            return A_ERR_CORRUPT;
        }
        snprintf(s->user, sizeof s->user, "%s", r->user);
        memcpy(s->salted, r->salted, 32);
        memcpy(s->salt, r->salt, 16);
        s->scram_iters = r->scram_iters ? r->scram_iters : A_PG_SCRAM_ITERS;
        s->has_creds = 1;
        int rc = pg_send_sasl_advert(s);
        if (rc != A_OK) return rc;
        s->state = PG_ST_SASL;
        return A_OK;
    }
    /* trust mode (no installed verifier — the a_pgwire_serve default;
     * item 67 keeps it for loopback serves only: a non-loopback serve
     * never reaches here because a_pgwire_serve_authed refuses to
     * start without credentials) */
    int rc = pg_send_auth(s, 0, NULL, 0);
    if (rc != A_OK) return rc;
    s->state = PG_ST_READY;
    pg_auth_ok(s);        /* w-sec item 72: the peer's penalty clears */
    rc = pg_send_startup_extras(s);      /* A32: knob-gated S/K */
    if (rc != A_OK) return rc;
    return sess_ready(s);
}

/* Parse: name the statement, syntax-validate the SQL (single statement
 * only — PG's rule), store the (owned) SQL text + declared param count
 * in the 256-slot LRU table. Parsing stores NO plan: execution
 * re-substitutes and re-plans per the wave-2 contract (see the header). */
static int pg_handle_parse(APgwireSession* s, const APgwireMsg* m){
    u32 off = 0;
    u32 nl = pg_cstr(m->body, m->len, &off);
    if (nl == 0xFFFFFFFFu || nl >= 48)
        return sess_error(s, "08P01", "malformed Parse statement name");
    char name[48];
    memcpy(name, m->body + off - nl - 1, nl);
    name[nl] = '\0';
    u32 ql = pg_cstr(m->body, m->len, &off);
    if (ql == 0xFFFFFFFFu)
        return sess_error(s, "08P01", "unterminated Parse query");
    if (ql > A_PG_MAX_SQL)
        return sess_error(s, "54000", "query string too large");
    const char* q = (const char*)m->body + off - ql - 1;
    u32 rest = m->len - off;
    u32 nparams = 0;
    if (rest >= 2){
        nparams = ((u32)m->body[off] << 8) | m->body[off + 1];
        off += 2;
    }
    if (nparams > A_PG_MAX_PARAMS)
        return sess_error(s, "54000", "too many parameters");

    /* syntax-validate: single statement only */
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(q, ql, &st, err, sizeof err, &epos);
    if (rc != A_OK){
        char msg[192];
        snprintf(msg, sizeof msg, "%s (at %u)", err, epos);
        return sess_error_raised(s, "42601", msg, err);
    }
    int chained = st->next != NULL;
    a_sql_free(st);
    if (chained)
        return sess_error(s, "42601",
                          "cannot insert multiple commands into a prepared statement");

    APgwireStmtDef* slot = pg_stmt_find(s, name);
    if (!slot){
        /* free slot, else LRU eviction (v2.1: 256 named statements) */
        for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
            if (!s->stmts[i].used){ slot = &s->stmts[i]; break; }
        if (!slot){
            u64 best = A_U64_MAX;
            for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
                if (s->stmts[i].stamp < best){
                    best = s->stmts[i].stamp;
                    slot = &s->stmts[i];
                }
        }
    }
    if (!slot)
        return sess_error(s, "54000", "too many named statements");
    if (slot->used) pg_stmt_clear(slot);
    slot->sql = (char*)malloc(ql + 1);
    if (!slot->sql) return sess_error(s, "54000", "out of memory");
    memcpy(slot->sql, q, ql);
    slot->sql[ql] = '\0';
    snprintf(slot->name, sizeof slot->name, "%s", name);
    slot->nparams = nparams;
    slot->stamp = ++s->lru_clock;
    slot->fp = a_err_query_fingerprint(q, ql);   /* Δ6: the shape id */
    slot->used = 1;
    return sess_msg(s, '1', NULL, 0);       /* ParseComplete */
}

/* Bind: portal <- (statement, parameter values). Values arrive text or
 * int4/int8 binary (converted to decimal text); a NULL parameter is the
 * length -1 slot (substituted as 0 — the (k,v) model has no NULL).
 * The portal owns copies of the SQL text and every value string. */
static int pg_handle_bind(APgwireSession* s, const APgwireMsg* m){
    u32 off = 0;
    u32 pnl = pg_cstr(m->body, m->len, &off);
    if (pnl == 0xFFFFFFFFu || pnl >= 48)
        return sess_error(s, "08P01", "malformed Bind portal name");
    char pname[48];
    memcpy(pname, m->body + off - pnl - 1, pnl);
    pname[pnl] = '\0';
    u32 snl = pg_cstr(m->body, m->len, &off);
    if (snl == 0xFFFFFFFFu || snl >= 48)
        return sess_error(s, "08P01", "malformed Bind statement name");
    char sname[48];
    memcpy(sname, m->body + off - snl - 1, snl);
    sname[snl] = '\0';
    APgwireStmtDef* sd = pg_stmt_find(s, sname);
    if (!sd)
        return sess_error(s, "26000", "prepared statement does not exist");

    /* format codes */
    if (off + 2 > m->len)
        return sess_error(s, "08P01", "truncated Bind format codes");
    u32 nfmt = ((u32)m->body[off] << 8) | m->body[off + 1];
    off += 2;
    if (nfmt > A_PG_MAX_PARAMS || off + 2 * nfmt > m->len)
        return sess_error(s, "08P01", "malformed Bind format codes");
    u16 fmts[A_PG_MAX_PARAMS];
    for (u32 i = 0; i < nfmt; i++){
        fmts[i] = (u16)(((u32)m->body[off] << 8) | m->body[off + 1]);
        off += 2;
    }

    /* parameter values */
    if (off + 4 > m->len)
        return sess_error(s, "08P01", "truncated Bind parameter count");
    u32 nparams = pg_rd_be32(m->body + off);
    off += 4;
    if (nparams > A_PG_MAX_PARAMS)
        return sess_error(s, "54000", "too many Bind parameters");
    if (nparams != sd->nparams)
        return sess_error(s, "08P01", "Bind parameter count mismatch");
    /* v2.1.2 (bug-hunt net-query-02): per the wire protocol the format-
     * code count is 0 (all text), 1 (all binary), or exactly nparams.
     * Anything else made the reader below index fmts[i] for i >= nfmt —
     * uninitialized stack deciding text-vs-binary per garbage bit. */
    if (nfmt != 0 && nfmt != 1 && nfmt != nparams)
        return sess_error(s, "08P01", "malformed Bind format code count");

    char* vals[A_PG_MAX_PARAMS];
    memset(vals, 0, sizeof vals);
    u32 nv = 0;
    int bad = 0;
    for (u32 i = 0; i < nparams; i++){
        if (off + 4 > m->len){ bad = 1; break; }
        i32 plen = (i32)pg_rd_be32(m->body + off);
        off += 4;
        if (plen == -1){                    /* NULL parameter -> NULL slot */
            nv++;
            continue;
        }
        if (plen < 0 || (u32)plen > A_PG_PARAM_MAX || off + (u32)plen > m->len){
            bad = 1; break;
        }
        u16 f = (nfmt == 0) ? 0 : (nfmt == 1 ? fmts[0] : fmts[i]);
        if (f == 1){
            /* binary param: int4/int8 -> decimal text */
            if (plen == 4 || plen == 8){
                char dec[32];
                int wn;
                if (plen == 4){
                    i32 v32 = (i32)pg_rd_be32(m->body + off);
                    wn = snprintf(dec, sizeof dec, "%ld", (long)v32);
                } else {
                    i64 v64 = pg_rd_be_i64(m->body + off);
                    wn = snprintf(dec, sizeof dec, "%lld", (long long)v64);
                }
                if (wn > 0 && (u32)wn < sizeof dec){
                    vals[nv] = strdup(dec);
                    if (!vals[nv]) bad = 1;
                } else bad = 1;
            } else {
                bad = 1;   /* binary params support int4/int8 only (wave 3) */
            }
        } else {
            vals[nv] = (char*)malloc((u32)plen + 1);
            if (!vals[nv]){ bad = 1; }
            else {
                memcpy(vals[nv], m->body + off, (u32)plen);
                vals[nv][plen] = '\0';
            }
        }
        off += (u32)plen;
        nv++;
    }
    if (bad){
        for (u32 i = 0; i < nv; i++) free(vals[i]);
        return sess_error(s, "08P01", "malformed Bind parameter");
    }
    /* trailing result format codes: accepted, text is always emitted */
    if (off + 2 <= m->len){
        u32 nrf = ((u32)m->body[off] << 8) | m->body[off + 1];
        off += 2;
        if (off + 2 * nrf > m->len){
            for (u32 i = 0; i < nv; i++) free(vals[i]);
            return sess_error(s, "08P01", "malformed Bind result format codes");
        }
    }

    APgwirePortal* slot = pg_portal_find(s, pname);
    if (!slot){
        for (u32 i = 0; i < A_PG_MAX_PORTALS; i++)
            if (!s->portals[i].used){ slot = &s->portals[i]; break; }
    }
    if (!slot){
        for (u32 i = 0; i < nv; i++) free(vals[i]);
        return sess_error(s, "54000", "too many portals");
    }
    pg_portal_clear(slot);
    slot->sql = strdup(sd->sql);
    if (!slot->sql){
        for (u32 i = 0; i < nv; i++) free(vals[i]);
        return sess_error(s, "54000", "out of memory");
    }
    for (u32 i = 0; i < nv; i++) slot->vals[i] = vals[i];
    slot->nvals = nv;
    snprintf(slot->name, sizeof slot->name, "%s", pname);
    slot->fp = sd ? sd->fp : 0;              /* Δ6: the shape id rides */
    slot->used = 1;
    return sess_msg(s, '2', NULL, 0);       /* BindComplete */
}

static int pg_handle_describe(APgwireSession* s, const APgwireMsg* m){
    if (m->len < 1)
        return sess_error(s, "08P01", "truncated Describe");
    char kind = (char)m->body[0];
    if (kind == 'S'){
        u32 off = 1;
        u32 nl = pg_cstr(m->body, m->len, &off);
        if (nl == 0xFFFFFFFFu || nl >= 48)
            return sess_error(s, "08P01", "malformed Describe statement name");
        char name[48];
        memcpy(name, m->body + off - nl - 1, nl);
        name[nl] = '\0';
        APgwireStmtDef* sd = pg_stmt_find(s, name);
        if (!sd)
            return sess_error(s, "26000", "prepared statement does not exist");
        s->cur_fp = sd->fp;     /* Δ6: the described statement's shape */
        /* ParameterDescription: all params report int8 */
        u8 body[2 + 4 * A_PG_MAX_PARAMS];
        pg_be16(body, (u16)sd->nparams);
        for (u32 i = 0; i < sd->nparams; i++) pg_be32(body + 2 + 4 * i, 20);
        int rc = sess_msg(s, 't', body, 2u + 4u * sd->nparams);
        if (rc != A_OK) return rc;
        /* RowDescription from the (name, sql)-keyed LRU cache — a hit
         * avoids the substitution + plan + scan of the dry-run compile;
         * non-SELECT statements produce no RowDescription (nothing cached) */
        const char* zeros[A_PG_MAX_PARAMS];
        for (u32 i = 0; i < sd->nparams; i++) zeros[i] = "0";
        return pg_describe_cached(s, name, sd->sql, zeros, sd->nparams);
    }
    if (kind == 'P'){
        u32 off = 1;
        u32 nl = pg_cstr(m->body, m->len, &off);
        if (nl == 0xFFFFFFFFu || nl >= 48)
            return sess_error(s, "08P01", "malformed Describe portal name");
        char name[48];
        memcpy(name, m->body + off - nl - 1, nl);
        name[nl] = '\0';
        APgwirePortal* p = pg_portal_find(s, name);
        if (!p)
            return sess_error(s, "34000", "portal does not exist");
        return pg_describe_cached(s, name, p->sql,
                                  (const char* const*)p->vals, p->nvals);
    }
    return sess_error(s, "08P01", "malformed Describe kind");
}

/* Execute: run a portal up to max_rows. Three resume shapes in order —
 * (a) overflow portals re-run with skip (buffer filled or rows bypass
 * run_sink), (b) suspended portals replay buffered rows without
 * re-running, (c) a fresh execution streams within budget and drains
 * the rest into the resume buffer. Suspension emits 's', completion
 * emits the "SELECT n" tag. */
static int pg_handle_execute(APgwireSession* s, const APgwireMsg* m){
    u32 off = 0;
    u32 nl = pg_cstr(m->body, m->len, &off);
    if (nl == 0xFFFFFFFFu || nl >= 48)
        return sess_error(s, "08P01", "malformed Execute portal name");
    char name[48];
    memcpy(name, m->body + off - nl - 1, nl);
    name[nl] = '\0';
    u32 max_rows = 0;
    if (off + 4 <= m->len) max_rows = pg_rd_be32(m->body + off);
    APgwirePortal* p = pg_portal_find(s, name);
    if (!p)
        return sess_error(s, "34000", "portal does not exist");
    u64 limit = max_rows ? max_rows : A_U64_MAX;
    s->cur_fp = p->fp;         /* Δ6: the executing statement's shape */

    /* overflow portals (result exceeded the resume buffer, or catalog-view
     * portals whose rows bypass run_sink) resume via the skip path */
    if (p->roverflow){
        APgwireRun run;
        memset(&run, 0, sizeof run);
        run.s = s;
        run.skip = p->emitted;
        run.limit = limit;
        int rc = pg_run_substituted(s, p->sql, (const char* const*)p->vals,
                                    p->nvals, &run, 0, 0);
        if (rc != A_OK){
            p->emitted = 0;
            p->suspended = 0;
            p->roverflow = 0;
            return rc;                       /* ErrorResponse already sent */
        }
        p->emitted += run.emitted;
        if (run.suspended){
            p->suspended = 1;
            return sess_msg(s, 's', NULL, 0);   /* PortalSuspended */
        }
        p->emitted = 0;
        p->suspended = 0;
        p->roverflow = 0;
        char tag[40];
        snprintf(tag, sizeof tag, "SELECT %llu",
                 (unsigned long long)run.emitted);
        return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
    }

    /* suspended portal with buffered rows: replay from the buffer */
    if (p->rbuf_len > p->rbuf_pos){
        u64 got = 0;
        int rc = pg_portal_emit_buffer(s, p, limit, &got);
        if (rc != A_OK){
            pg_portal_rbuf_reset(p);
            return rc;
        }
        g_pgwire_portal_replays += got;
        if (p->rbuf_pos < p->rbuf_len){
            p->suspended = 1;
            return sess_msg(s, 's', NULL, 0);   /* PortalSuspended */
        }
        pg_portal_rbuf_reset(p);
        p->suspended = 0;
        char tag[40];
        snprintf(tag, sizeof tag, "SELECT %llu", (unsigned long long)got);
        return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
    }

    /* fresh execution: rows inside the round budget stream to the wire;
     * the rest of the executor's batch stream drains into the resume
     * buffer so resumed Executes replay without re-running the query */
    APgwireRun run;
    memset(&run, 0, sizeof run);
    run.s = s;
    run.limit = limit;
    run.buf = p;
    int rc = pg_run_substituted(s, p->sql, (const char* const*)p->vals,
                                p->nvals, &run, 0, 0);
    if (rc != A_OK){
        p->emitted = 0;
        p->suspended = 0;
        pg_portal_rbuf_reset(p);
        return rc;                           /* ErrorResponse already sent */
    }
    p->pcols = run.ncols;
    if (run.roverflow){
        pg_portal_rbuf_reset(p);
        p->emitted = run.emitted + run.buf_n;   /* skip past consumed rows */
        p->suspended = 1;
        p->roverflow = 1;
        return sess_msg(s, 's', NULL, 0);       /* PortalSuspended */
    }
    if (run.suspended && run.buf_n == 0){
        /* catalog-view portal hit the budget without buffering (its rows
         * bypass run_sink): page via the skip path */
        p->emitted = run.emitted;
        p->suspended = 1;
        p->roverflow = 1;
        return sess_msg(s, 's', NULL, 0);
    }
    p->rbuf_len = (u32)run.buf_n;
    p->rbuf_pos = 0;
    if (run.buf_n > 0){
        p->suspended = 1;
        return sess_msg(s, 's', NULL, 0);       /* PortalSuspended */
    }
    p->suspended = 0;
    char tag[40];
    snprintf(tag, sizeof tag, "SELECT %llu",
             (unsigned long long)run.emitted);
    return sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
}

static int pg_handle_close(APgwireSession* s, const APgwireMsg* m){
    if (m->len < 1)
        return sess_error(s, "08P01", "truncated Close");
    if (m->body[0] == 'S'){
        u32 off = 1;
        u32 nl = pg_cstr(m->body, m->len, &off);
        if (nl != 0xFFFFFFFFu && nl < 48){
            char name[48];
            memcpy(name, m->body + off - nl - 1, nl);
            name[nl] = '\0';
            APgwireStmtDef* sd = pg_stmt_find(s, name);
            if (sd) pg_stmt_clear(sd);
        }
    } else if (m->body[0] == 'P'){
        u32 off = 1;
        u32 nl = pg_cstr(m->body, m->len, &off);
        if (nl != 0xFFFFFFFFu && nl < 48){
            char name[48];
            memcpy(name, m->body + off - nl - 1, nl);
            name[nl] = '\0';
            APgwirePortal* p = pg_portal_find(s, name);
            if (p) pg_portal_clear(p);
        }
    } else {
        return sess_error(s, "08P01", "malformed Close kind");
    }
    return sess_msg(s, '3', NULL, 0);       /* CloseComplete */
}

/* Simple 'Q': special statements (COPY/LISTEN/UNLISTEN/NOTIFY) take the
 * scanner path; everything else goes to the session's query fn (the
 * default lowering unless the embedder installed its own). ReadyForQuery
 * closes every simple query. */
static int pg_handle_simple(APgwireSession* s, const APgwireMsg* m){
    u32 ql = 0;
    while (ql < m->len && m->body[ql] != 0) ql++;
    if (ql >= m->len)
        return sess_error(s, "08P01", "unterminated Query string");
    if (ql > A_PG_MAX_SQL)
        return sess_error(s, "54000", "query string too large");
    const char* q = (const char*)m->body;
    s->cur_fp = a_err_query_fingerprint(q, ql);   /* Δ6: the shape id */
    /* v2.1 special statements: COPY / LISTEN / UNLISTEN / NOTIFY */
    if (pg_special_probe(q, ql)){
        int rc = pg_special(s, q, ql);
        if (s->cin.active) return rc;    /* ReadyForQuery rides CopyDone */
        /* item 55: a parked COMMIT owns its closing ready (the byte is
         * 'I' when the bracket closes) */
        if (s->tx_committing) return rc;
        return sess_ready(s);            /* errors already sent 'E' above */
    }
    if (s->query){
        u32 before = s->out_n;
        int rc = s->query(s->qctx, q, ql, s);
        if (rc < 0 && s->out_n == before)
            sess_error(s, "XX000", "query handler failed");
    }
    return sess_ready(s);
}

/* One message against the session's state machine: startup/SASL first,
 * then the COPY FROM sub-protocol gate, then the PG_ST_READY stream
 * (errors in the extended protocol skip until Sync, exactly as PG does). */
static int pg_handle_msg(APgwireSession* s, const APgwireMsg* m){
    switch (s->state){
        case PG_ST_STARTUP:
            if (m->type == PG_T_STARTUP) return pg_startup(s, m);
            if (m->type == PG_T_SSLREQ){
                static const u8 N = 'N';
                return sess_out(s, &N, 1);
            }
            if (m->type == PG_T_CANCEL){
                /* A32: the out-of-band cancel — resolve the target and
                 * mark it; this connection's job is done */
                if (m->len >= 12){
                    u32 pid = pg_rd_be32(m->body + 4);
                    u32 key = pg_rd_be32(m->body + 8);
                    for (u32 i = 0; i < g_pg_sessions_n; i++){
                        APgwireSession* t = g_pg_sessions[i];
                        if (t->backend_id == pid && t->cancel_key == key){
                            t->cancel_pending = 1;
                            break;
                        }
                    }
                }
                s->dead = 1;
                return A_ERR_CLOSED;
            }
            sess_error(s, "08P01", "expected a startup packet");
            s->dead = 1;
            return A_ERR_CORRUPT;
        case PG_ST_SASL:
        case PG_ST_CONT:
            if (m->type == 'p'){
                return (s->state == PG_ST_SASL)
                    ? pg_scram_first(s, m->body, m->len)
                    : pg_scram_final(s, m->body, m->len);
            }
            sess_error(s, "08P01", "expected a PasswordMessage");
            s->dead = 1;
            return A_ERR_CORRUPT;
        default: break;
    }

    /* COPY FROM STDIN sub-protocol: only CopyData/CopyDone/CopyFail (and
     * Flush) are legal until the copy completes; anything else kills the
     * connection exactly as the PG backend does */
    if (s->cin.active || s->cin.aborted){
        switch (m->type){
            case 'd': return s->cin.bin ? pg_copy_data_bin(s, m)
                                        : pg_copy_data(s, m);
            case 'c': return pg_copy_done(s, m);
            case 'f': return pg_copy_fail(s, m);
            case 'H': return A_OK;
            case 'X': s->dead = 1; return A_ERR_CLOSED;
            default:
                sess_error(s, "08P01", "unexpected message type during COPY");
                s->dead = 1;
                return A_ERR_CORRUPT;
        }
    }

    /* PG_ST_READY */
    if (s->skip_until_sync && m->type != 'S')
        return A_OK;                        /* error: skip until Sync */
    switch (m->type){
        case 'Q': return pg_handle_simple(s, m);
        case 'P': {
            int rc = pg_handle_parse(s, m);
            if (rc < 0){ s->skip_until_sync = 1; }
            return rc;
        }
        case 'B': {
            int rc = pg_handle_bind(s, m);
            if (rc < 0){ s->skip_until_sync = 1; }
            return rc;
        }
        case 'D': {
            int rc = pg_handle_describe(s, m);
            if (rc < 0){ s->skip_until_sync = 1; }
            return rc;
        }
        case 'E': {
            int rc = pg_handle_execute(s, m);
            if (rc < 0){ s->skip_until_sync = 1; }
            return rc;
        }
        case 'C': return pg_handle_close(s, m);
        case 'S':
            s->skip_until_sync = 0;
            return sess_ready(s);
        case 'H':
            /* item 55 (pipeline mode, PG v14+ semantics): Flush means
             * FLUSH — the client that pipelines Parse/Bind/Execute/Flush
             * and reads needs the responses NOW, not at the pump's 64 KB
             * watermark. The frozen gates never send 'H' mid-stream, so
             * the bytes never moved; the pipeline battery drives it. */
            return sess_flush(s);
        case 'X': s->dead = 1; return A_ERR_CLOSED;
        default:
            sess_error(s, "08P01", "unexpected message type");
            s->dead = 1;
            return A_ERR_CORRUPT;
    }
}

/* ============================== pump ==================================== */

/* The session driver: flush, then read/dispatch rounds capped at 64
 * reads per pump (a single greedy client cannot starve the serve loop).
 * Backpressure is the documented sess_out law: at 8 MB unflushed the
 * pump stops reading until the peer drains; a flush at 64 KB keeps
 * small exchanges latency-fresh. */
int a_pgwire_session_pump(APgwireSession* s){
    if (!s) return A_ERR_IO;
    pg_tx_retire_drain(s);
    if (!s) return A_ERR_IO;
    if (s->dead) return A_ERR_CLOSED;
    /* item 55: an in-flight COMMIT advances one step per pump — the
     * caller keeps ticking the node between pumps (the cooperative
     * law); the response lands when the state machine finishes */
    if (s->tx_committing)
        pg_txn_commit_step(s);
    int rc = sess_flush(s);
    if (rc != A_OK) return rc;
    if (s->out_n >= A_PG_OUT_MAX) return A_OK;      /* backpressure */

    u8 rbuf[4096];
    int done = 0;                    /* dead or backlogged: stop reading */
    for (int round = 0; round < 64 && !done; round++){
        struct pollfd pfd;
        pfd.fd = s->fd;
        pfd.events = POLLIN | POLLRDHUP;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 0);
        if (pr < 0) return A_ERR_IO;
        if (pr == 0) break;                      /* idle: never spin */
        if (pfd.revents & (POLLERR | POLLNVAL)) return A_ERR_IO;
        if (!(pfd.revents & (POLLIN | POLLRDHUP | POLLHUP))) break;

        int r = s->env->tcp_read(s->env, s->fd, rbuf, sizeof rbuf);
        if (r == 0){ s->dead = 1; return A_ERR_CLOSED; }
        if (r < 0){
            /* nonblocking fd raced empty (EAGAIN) or a signal (EINTR):
             * retry on the next pump; anything else is a dead socket */
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            s->dead = 1;
            return A_ERR_IO;
        }

        APgwireMsg m;
        int rc2 = a_pgwire_parse(s->ps, rbuf, (u32)r, &m);
        for (;;){
            if (rc2 == 1){
                pg_handle_msg(s, &m);
                if (m.own) free(m.body);
                if (s->dead){ done = 1; break; }
                if (s->out_n >= A_PG_OUT_FLUSH){
                    rc = sess_flush(s);
                    if (rc != A_OK) return rc;
                }
                if (s->out_n >= A_PG_OUT_MAX){ done = 1; break; }
                rc2 = a_pgwire_parse(s->ps, NULL, 0, &m);
                continue;
            }
            if (rc2 < 0){
                sess_error(s, "08P01", "protocol error");
                s->dead = 1;
                done = 1;
            }
            break;
        }
    }
    return sess_flush(s);
}

/* ======================= session lifecycle =============================== */

APgwireSession* a_pgwire_session_new(ANode* node, ACatalog* cat, AEnv* env,
                              int fd, APgwireQueryFn query, void* qctx){
    /* one session = one parser, one RNG (SCRAM nonces), one backend id */
    if (!env || fd < 0) return NULL;
    APgwireSession* s = (APgwireSession*)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->node = node;
    s->cat = cat;
    s->env = env;
    s->fd = fd;
    s->query = query;
    s->qctx = qctx;
    s->ps = a_pgwire_parser_new();
    if (!s->ps){ free(s); return NULL; }
    s->state = PG_ST_STARTUP;
    s->backend_id = ++g_pg_backend_seq;   /* NotificationResponse pid field */
    /* A32: the cancel secret (random per session; the key pair is
     * (backend_id, cancel_key)) */
    s->cancel_key = (u32)(a_rng_next(&env->rng) >> 32);
    /* item 55: the wire-txn client id — unique per session (the a_txn
     * client/req dedup contract: ids are per-client monotone) */
    s->tx_client = 0x58000000u | (s->backend_id & 0x07FFFFFFu);
    pg_session_register(s);
    s->scram_iters = A_PG_SCRAM_ITERS;   /* the documented default */
    u64 sd = a_rng_next(&env->rng);
    s->rng = a_rng_seed(sd ^ (u64)(uintptr_t)s, 0x5C4A6ull);
    return s;
}

void a_pgwire_session_free(APgwireSession* s){
    if (!s) return;
    pg_session_unregister(s);
    if (s->tx){                           /* item 55: the open bracket dies */
        a_txn_abort(s->tx);
        a_txn_free(s->tx);
        s->tx = NULL;
    }
    pg_tx_retire_drain(s);
    for (u32 i = 0; i < s->n_tx_ret; i++) a_txn_free(s->tx_ret[i]);
    s->n_tx_ret = 0;
    pg_chan_unsub_all(s);                  /* detach from LISTEN registry */
    a_pgwire_parser_free(s->ps);
    for (u32 i = 0; i < A_PG_MAX_STMTS; i++){
        pg_stmt_clear(&s->stmts[i]);
        free(s->rdc[i].rd);
    }
    a_plancache_free(s->pc);
    for (u32 i = 0; i < A_PG_MAX_PORTALS; i++)
        pg_portal_clear(&s->portals[i]);
    if (s->fd >= 0 && s->env && s->env->tcp_close)
        s->env->tcp_close(s->env, s->fd);
    free(s->out);
    a_ct_zero(s->salted, 32);
    free(s);
}

int a_pgwire_session_authenticate(APgwireSession* s, const char* stored_user,
                              const u8 salted_password[32]){
    if (!s || !stored_user || !salted_password)
        return A_ERR_IO;
    size_t ul = strlen(stored_user);
    if (ul >= sizeof s->user) return A_ERR_TOOBIG;
    memcpy(s->user, stored_user, ul + 1);
    memcpy(s->salted, salted_password, 32);
    pg_scram_salt(stored_user, s->salt);
    s->has_creds = 1;
    return A_OK;
}

/* ==== 0.0.2 A32 (item 55): the cancel contract =========================
 * The PG design: clients learn (pid, secret) via BackendKeyData after
 * auth; a cancel opens a SEPARATE connection carrying a CancelRequest
 * startup packet (code 80877102 + pid + key); the server matches the
 * pair against its live-session registry and marks the target — the
 * executor's sink sees the flag at the next batch and the query
 * answers 57014 instead of running to completion.
 *
 * KNOB LAW: the 'K' emission (and the ParameterStatus trio) rides
 * ALECTO_PG_CANCELKEY=1 — the frozen gates' byte streams never move;
 * the registry + the mid-scan poll are always armed (a poll without a
 * listener is one fd>=0 check). The mid-scan delivery: run_sink polls
 * the process-global cancel listener every batch (accept + read the
 * 16-byte packet + match + close) so a long scan is interruptible
 * inside its own pump — the single-threaded loop cannot serve the
 * cancel connection otherwise. */
static int g_pg_cancel_lfd = -1;   /* armed by the serve loop / tests */

/* The arm law: the listener is forced nonblocking — the sink's poll
 * drains accept() to EAGAIN and MUST never block (a blocking listener
 * would wedge the whole executor inside run_sink; the serve loop's
 * listener is already nonblocking, tests/embedders may not be). */
void a_pgwire_cancel_arm(int lfd){
    g_pg_cancel_lfd = lfd;
    if (lfd >= 0){
        int fl = fcntl(lfd, F_GETFL, 0);
        if (fl >= 0)
            (void)fcntl(lfd, F_SETFL, fl | O_NONBLOCK);
    }
}

static void pg_session_register(APgwireSession* s){
    if (g_pg_sessions_n < A_PG_MAX_SESSIONS)
        g_pg_sessions[g_pg_sessions_n++] = s;
}
static void pg_session_unregister(APgwireSession* s){
    for (u32 i = 0; i < g_pg_sessions_n; i++){
        if (g_pg_sessions[i] == s){
            g_pg_sessions[i] = g_pg_sessions[--g_pg_sessions_n];
            return;
        }
    }
}

/* the knob-gated v2 startup tail: ParameterStatus + BackendKeyData.
 * Byte law: nothing emits without the knob (the frozen gates). */
static int pg_send_startup_extras(APgwireSession* s){
    if (!getenv("ALECTO_PG_CANCELKEY"))
        return A_OK;
    {
        /* ParameterStatus: server_version (the psql-compat trio in one) */
        const char* kv[2][2] = {
            { "server_version", "14.0 (Alecto 0.0.2)" },
            { "integer_datetimes", "on" },
        };
        for (int i = 0; i < 2; i++){
            u8 sb[128];
            u32 sl = 0;
            u32 kl = (u32)strlen(kv[i][0]);
            u32 vl = (u32)strlen(kv[i][1]);
            memcpy(sb, kv[i][0], kl + 1); sl += kl + 1;
            memcpy(sb + sl, kv[i][1], vl + 1); sl += vl + 1;
            int rc = sess_msg(s, 'S', sb, sl);
            if (rc != A_OK) return rc;
        }
        /* BackendKeyData: pid + the secret */
        u8 kb[8];
        pg_be32(kb, s->backend_id);
        pg_be32(kb + 4, s->cancel_key);
        int rc = sess_msg(s, 'K', kb, 8);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* the mid-scan poll: accept any pending cancel connection, read the
 * 16-byte packet (len + code + pid + key), match, mark, close. Called
 * from run_sink every batch — bounded by the backlog (each connection
 * is exactly one packet; the loop drains whatever accept gives). */
static void pg_cancel_poll(void){
    if (g_pg_cancel_lfd < 0) return;
    for (;;){
        int fd = accept(g_pg_cancel_lfd, NULL, NULL);
        if (fd < 0) return;          /* EAGAIN: drained */
        u8 pkt[16];
        ssize_t got = 0;
        while (got < 16){
            ssize_t r = recv(fd, pkt + got, 16 - (size_t)got, 0);
            if (r <= 0) break;
            got += r;
        }
        if (got == 16 && pg_rd_be32(pkt + 4) == PG_CANCELREQ){
            u32 pid = pg_rd_be32(pkt + 8);
            u32 key = pg_rd_be32(pkt + 12);
            for (u32 i = 0; i < g_pg_sessions_n; i++){
                APgwireSession* t = g_pg_sessions[i];
                if (t->backend_id == pid && t->cancel_key == key){
                    t->cancel_pending = 1;
                    break;
                }
            }
        }
        close(fd);
    }
}

/* ===================== the default lowering (Simple) ==================== */

/* The Simple-protocol default lowering: parse the whole string, run the
 * statement chain in order, stop at the first ErrorResponse (the chain's
 * earlier completions stand — PG's simple-query semantics). */
int a_pgwire_default_query_fn(void* ctx, const char* sql, u32 len, APgwireSession* s){
    (void)ctx;
    if (!sql || !len || !s) return A_ERR_IO;
    if (len > A_PG_MAX_SQL) return sess_error(s, "54000", "query too large");
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(sql, len, &st, err, sizeof err, &epos);
    if (rc != A_OK){
        char msg[192];
        snprintf(msg, sizeof msg, "%s (at %u)", err, epos);
        return sess_error_raised(s, "42601", msg, err);
    }
    /* w-sec item 70: DDL lands in the audit chain (the class set's row;
     * a no-op without a default store — the text truncates at the
     * store's own cap). */
    for (ASqlStmt* d = st; d; d = d->next)
        if (d->kind == SQL_CREATE_TABLE || d->kind == SQL_DROP_TABLE ||
            d->kind == SQL_ALTER_TABLE || d->kind == SQL_CREATE_VIEW ||
            d->kind == SQL_CREATE_LIVE_VIEW || d->kind == SQL_CREATE_INDEX ||
            d->kind == SQL_TRUNCATE || d->kind == SQL_CREATE_TRIGGER ||
            d->kind == SQL_DROP_TRIGGER)
            a_audit_event_default(A_AUDIT_DDL, 0, 0, pg_now_us(), sql);
    ASqlStmt* it = st;
    /* item 13: a SINGLE-statement simple query rides the plan cache
     * (keyed by the exact wire text); chains keep the fresh path — a
     * chain member's own text is a slice of the shared buffer and the
     * extended protocol already owns the prepared-statement case */
    int single = (st->next == NULL);
    int staked = 0;   /* the cache came to own the single statement */
    while (it){
        APgwireRun run;
        memset(&run, 0, sizeof run);
        run.s = s;
        run.limit = A_U64_MAX;
        if (single){
            rc = pg_exec_plan(s, it, NULL, sql, len, &staked, &run, 1);
        } else {
            rc = pg_exec_one(s, it, &run, 1);
        }
        if (rc != A_OK) break;               /* ErrorResponse sent; stop chain */
        char tag[40];
        snprintf(tag, sizeof tag, "SELECT %llu",
                 (unsigned long long)run.emitted);
        sess_msg(s, 'C', (const u8*)tag, (u32)strlen(tag) + 1);
        it = it->next;
    }
    /* staked: the plan cache owns the (single) statement now — freeing
     * the chain here would double-free it (the put transferred it) */
    if (!staked) a_sql_free(st);
    return A_OK;
}

/* ============================== serve =================================== */

static u64 pg_now_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

static void pg_set_nonblock(int fd){
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* v2.1: single-threaded EPOLL multiplexer — one level-triggered EPOLLIN
 * interest per fd (listener + every session, ~O(1) wakeups regardless of
 * session count), nonblocking fds, a per-cycle output drain sweep (NOTIFY
 * fan-out and slow clients), and the same exit contract as the wave-3
 * poll loop: return A_OK once the session count drops back to zero after
 * having served, A_ERR_BUSY on deadline, A_ERR_IO on hard failure. */
/* pgwire-leak-01: the embedder's shutdown handle — see pgwire.h. The
 * flag is a plain volatile: written once by the stopping thread, read
 * by the serve loop each cycle (<=100ms latency), no partial-write
 * window exists for an aligned int on this platform. */
static volatile int g_serve_stop;
void a_pgwire_serve_stop(void){ g_serve_stop = 1; }

/* forward: the shared epoll loop (the v2.1 a_pgwire_serve body) */
static int pg_serve_loop(ANode* node, ACatalog* cat, AEnv* env, int lfd,
                         u32 max_sessions, u64 deadline_us,
                         const ACredTable* creds);

/* w-sec item 67: install a serve-level verifier table on one session.
 * The table is BORROWED: the serve loop holds it for the loop's life. */
void a_pgwire_session_credentials(APgwireSession* s, const ACredTable* t){
    if (s) s->credtab = t;
}

/* ================= w-sec item 67: the auth-doctrine serve ================
 * The bind grammar (see pgwire.h): the loopback spellings take the env
 * hook's listener — byte-identical to a_pgwire_serve; every other
 * address is a real-socket bind on this address. The env hook binds
 * loopback only by contract, so the non-loopback path owns its socket
 * directly (accept/read/write/close still ride the fd-generic env
 * hooks — they never inspect the listener they were handed). */
static int pg_bind_is_loopback(const char* bind){
    if (!bind || !bind[0]) return 1;
    if (!strcmp(bind, "loopback") || !strcmp(bind, "localhost") ||
        !strcmp(bind, "127.0.0.1") || !strcmp(bind, "::1"))
        return 1;
    return 0;
}

static int pg_bind_listen(const char* bind_addr, u16 port){
    struct in_addr a4;
    struct in6_addr a6;
    int fd = -1;
    if (inet_pton(AF_INET, bind_addr, &a4) == 1){
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return A_ERR_IO;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr = a4;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) != 0 ||
            listen(fd, 64) != 0){
            close(fd);
            return A_ERR_IO;
        }
        return fd;
    }
    if (inet_pton(AF_INET6, bind_addr, &a6) == 1){
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return A_ERR_IO;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        sa.sin6_addr = a6;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) != 0 ||
            listen(fd, 64) != 0){
            close(fd);
            return A_ERR_IO;
        }
        return fd;
    }
    return A_ERR_IO;   /* not a bind spelling the grammar accepts */
}

int a_pgwire_serve_authed(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                          const char* bind_addr, const ACredTable* creds,
                          AAuth* auth, u32 max_sessions, u64 deadline_us){
    if (!env || !env->tcp_listen || !env->tcp_close) return A_ERR_IO;

    /* merge the verifier sources: caller's table first (explicit
     * config), then the auth store's live users (file rows win on a
     * name collision — add_store skips names already present). */
    ACredTable merged;
    memset(&merged, 0, sizeof merged);
    if (creds && creds->n > A_AUTH_CRED_FILE_MAX) return A_ERR_TOOBIG;
    if (creds)
        for (u32 i = 0; i < creds->n; i++)
            merged.rows[merged.n++] = creds->rows[i];
    if (auth){
        u32 added = 0;
        int rc = a_auth_credtable_add_store(auth, &merged, &added);
        if (rc != A_OK) return rc;
    }

    int loopback = pg_bind_is_loopback(bind_addr);

    /* THE DOCTRINE (the MongoBleed closure): a non-loopback bind with
     * zero verifier rows would serve trust auth to the network — the
     * 2017-MongoDB-open-defaults shape, CVE-2025-14847's class. Refuse
     * to start; the record's fix names the two options. The check runs
     * BEFORE any socket exists. */
    if (!loopback && merged.n == 0){
        AErr* a = a_err_set(A_EID_NO_USERS_REMOTE,
                            bind_addr ? bind_addr : "");
        if (a)
            a_err_set_detail("trust auth would answer every off-box "
                             "connection without a credential check");
        return A_ERR_TOOBIG;
    }

    int lfd;
    if (loopback){
        lfd = env->tcp_listen(env, port);
        a_pgwire_cancel_arm(lfd);    /* A32: the sink polls this listener */
        if (lfd >= 0) pg_set_nonblock(lfd);
    } else {
        lfd = pg_bind_listen(bind_addr, port);
        if (lfd >= 0) pg_set_nonblock(lfd);
    }
    if (lfd < 0) return A_ERR_IO;
    return pg_serve_loop(node, cat, env, lfd, max_sessions, deadline_us,
                         merged.n ? &merged : NULL);
}

/* the shared serve loop (the v2.1 epoll body, lifted verbatim from
 * a_pgwire_serve; creds is installed on every accepted session when
 * set — w-sec item 67) */
static int pg_serve_loop(ANode* node, ACatalog* cat, AEnv* env, int lfd,
                         u32 max_sessions, u64 deadline_us,
                         const ACredTable* creds){
    u32 cap = max_sessions ? max_sessions : 1024u;
    if (cap > 4096u) cap = 4096u;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0){ env->tcp_close(env, lfd); return A_ERR_IO; }
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = EPOLLIN;                     /* level-triggered */
    ev.data.ptr = NULL;                      /* NULL tag = the listener */
    if (epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev) != 0){
        close(ep);
        env->tcp_close(env, lfd);
        return A_ERR_IO;
    }

    APgwireSession** sess = (APgwireSession**)calloc(cap, sizeof *sess);
    if (!sess){ close(ep); env->tcp_close(env, lfd); return A_ERR_NOMEM; }
    u32 n = 0;
    int served_any = 0;
    int rc = A_OK;
    u64 t0 = pg_now_us();
    /* pgwire-leak-01: this serve owns the stop flag; a fresh serve
     * clears a stop left over from a previous shutdown. */
    g_serve_stop = 0;

    for (;;){
        u64 now = pg_now_us();
        if (g_serve_stop){ rc = A_ERR_BUSY; break; }
        if (deadline_us && now - t0 >= deadline_us){ rc = A_ERR_BUSY; break; }
        if (n == 0 && served_any){ rc = A_OK; break; }

        struct epoll_event evs[128];
        int nev = epoll_wait(ep, evs, 128, 100);
        if (nev < 0){
            if (errno == EINTR) continue;
            rc = A_ERR_IO;
            break;
        }

        for (int e = 0; e < nev; e++){
            if (evs[e].data.ptr == NULL){
                /* drain the accept backlog: the listener is nonblocking */
                for (;;){
                    int fd = env->tcp_accept(env, lfd);
                    if (fd < 0) break;      /* EAGAIN: backlog drained */
                    if (n >= cap){
                        /* 0.0.2 A30 (item 55): the clean refusal — the
                         * cataloged E0037 (53300) answers the overflow
                         * instead of a silent drop; the client retries
                         * when a connection frees */
                        u8 rb[128];
                        u32 rn = a_pgwire_error("ERROR", "53300",
                                                "too many clients",
                                                rb, sizeof rb);
                        if (rn != (u32)A_ERR_TOOBIG){
                            u8 fr[160];
                            u32 fn_ = a_pgwire_msg('E', rb + 5, rn - 5,
                                                   fr, sizeof fr);
                            if (fn_ != (u32)A_ERR_TOOBIG)
                                (void)send(fd, fr, fn_, MSG_NOSIGNAL);
                        }
                        a_err_set(A_EID_TOO_MANY_CLIENTS, NULL);
                        env->tcp_close(env, fd);
                        continue;
                    }
                    /* w-sec item 72: the auth lockout gate — a peer with a
                     * failed attempt inside the window is refused before
                     * any session allocation (the bounded-table penalty) */
                    u64 lockout = pg_auth_lockout_us();
                    u64 pkey = 0;
                    if (lockout){
                        pkey = pg_peer_key(fd);
                        if (pkey &&
                            pg_authfail_held(pkey, pg_now_us(), lockout)){
                            env->tcp_close(env, fd);
                            a_audit_event_default(A_AUDIT_DENIAL, 0, 0, 0,
                                                 "auth lockout");
                            continue;
                        }
                    }
                    pg_set_nonblock(fd);
                    /* A29: Nagle + delayed-ACK is the 40ms request/
                     * response pathology — every accepted socket is
                     * NODELAY from the first byte ("it's always
                     * TCP_NODELAY, every damn time") */
                    {
                        int one = 1;
                        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                                         &one, sizeof one);
                    }
                    APgwireSession* ns = a_pgwire_session_new(node, cat,
                                                   env, fd,
                                                   a_pgwire_default_query_fn,
                                                   NULL);
                    if (!ns){ env->tcp_close(env, fd); continue; }
                    if (creds) a_pgwire_session_credentials(ns, creds);
                    ns->peer_key = pkey;   /* w-sec item 72 */
                    memset(&ev, 0, sizeof ev);
                    ev.events = EPOLLIN;
                    ev.data.ptr = ns;
                    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0){
                        a_pgwire_session_free(ns);   /* close() drops it */
                        continue;
                    }
                    sess[n++] = ns;
                    served_any = 1;
                }
            } else {
                APgwireSession* s = (APgwireSession*)evs[e].data.ptr;
                if (evs[e].events & (EPOLLHUP | EPOLLERR)){
                    s->dead = 1;
                    continue;
                }
                if (evs[e].events & EPOLLIN){
                    if (a_pgwire_session_pump(s) != A_OK)
                        s->dead = 1;
                }
            }
        }

        /* reap dead sessions (swap-remove; close() drops the epoll entry) */
        for (u32 i = 0; i < n; ){
            if (sess[i]->dead){
                a_pgwire_session_free(sess[i]);
                sess[i] = sess[n - 1];
                n--;
            } else i++;
        }

        /* output drain sweep: sessions holding backlogged bytes (slow
         * clients, NOTIFY fan-out) get a nonblocking flush every cycle */
        for (u32 i = 0; i < n; i++)
            if (sess[i]->out_n > 0 && sess_flush(sess[i]) != A_OK)
                sess[i]->dead = 1;
    }

    for (u32 i = 0; i < n; i++) a_pgwire_session_free(sess[i]);
    free(sess);
    close(ep);
    env->tcp_close(env, lfd);
    return rc;
}

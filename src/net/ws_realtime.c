/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — RFC 6455 WebSocket realtime engine (wave 3B).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): rides the http
 * server's upgrade path (fd takeover + the shared pump), reads the node's
 * catalog/db for subscriptions, and receives live deltas through
 * sync.c's chained cdc hook — which sees them under raft apply. Room
 * publishes ALSO fan out over the env send hook: the same datagram
 * plane consensus rides (best-effort; the merge consumer is wave-4).
 *
 * include/ws_realtime.h is the frozen contract; this file pins semantics:
 *
 * LAYERS. (1) The frame CODEC is a pure byte-stream state machine: client
 * frames MUST be masked (unmasked = protocol error, close 1002), RSV bits
 * must be zero, control frames (opcode >= 8) must be FIN and <= 125 bytes
 * and may interleave inside a fragmented message, continuation frames are
 * reassembled, payloads cap at A_WS_MAX_PAYLOAD. One frame per
 * a_realtime_parse() == 1 (fuzzer food). (2) The §4.2.2 handshake: SHA-1 —
 * implemented HERE, locally, used ONLY for base64(SHA1(key + GUID)); it is
 * a handshake constant required by the RFC, not a security primitive.
 * (3) The SESSION layer: a_realtime_attach() hooks the http server's upgrade
 * path (http.c hands over the fd — from that call on the connection
 * belongs to this module) and rides the http pump through a companion
 * hook; live-query deltas arrive through sync.c's chained cdc subscriber
 * (a_sync_hook_hook_add — sync.c owns the one subscriber slot per ACdc).
 *
 * WIRE PROTOCOL (JSON text frames, defined here — the header leaves it to
 * the implementation). u64s travel as DECIMAL STRINGS (JSON-exact above
 * 2^53, same rule as the REST layer); small ints (ok/sub/seq/from/w) as
 * plain numbers. Client ops:
 *   {"op":"subscribe","sql":"SELECT * FROM t [WHERE key & M = V]",
 *    "cursor":"<hlc>","uid":N,"tenant":N,"role":N}
 *   {"op":"unsubscribe","id":N}
 *   {"op":"join","room":"r"}          -> {"ok":1,"room":"r","presence":[..]}
 *   {"op":"leave","room":"r"}
 *   {"op":"publish","room":"r","data":"..."}    (data: JSON string)
 *   {"op":"presence","t":N,"u":N,"e":N}          (OR-Set up)
 *   {"op":"presence_off"}
 *   {"op":"presence_list","room":"r"}
 * Server frames:
 *   {"ok":1,...} acks, {"err":"..."} refusals
 *   {"sub":N,"hlc":"<packed>","delta":[{"k":"..","v":"..","w":1},...]}
 *   {"room":"r","from":N,"seq":N,"data":"..."}  (broadcast delivery)
 * The k/v in delta frames are LOGICAL row keys (low 40 bits), so
 * subscribers never see the physical band fold.
 *
 * SHAPE SQL (wave-3 grammar, parsed here — the wave-2 sql.h has no bitwise
 * '&' operator, so the shape skeleton gets its own tiny parser):
 *   shape := "select" "*" "from" <ident>
 *            [ "where" "key" "&" <u64> "=" <u64> ] [ ";" ]
 * case-insensitive keywords; <u64> decimal or 0x-hex. mask=0,match=0
 * (the bare form) admits every row of the table.
 *
 * LIVE QUERIES. a_realtime_subscribe parses the shape, resolves the table in
 * the catalog, registers an idempotent PASSTHROUGH live view (n_ops = 0)
 * on the cdc, loads the table's slot-0 RLS policy, and — when the
 * subscribe carries a cursor — REPLAYS the sync delta log from it through
 * a_sync_advance before switching to live hook delivery (reconnects
 * resume from the last delivered (branch_id, hlc)). Every batch is
 * filtered per subscriber by the shape mask AND the RLS policy with the
 * subscriber's claims; frames carry the batch's packed version so the
 * client can resume again. Claim values come from the subscribe message
 * (wave 3; the auth-wave token verification replaces them later).
 *
 * BROADCAST. Rooms are an in-process registry; publish appends an
 * ordered frame to every member (wire publishes skip the sender) and
 * fans the message out to the other cluster nodes over the env send hook
 * (best-effort datagrams to every member id — the daemon's ingress
 * demux lands with the node-input observer in wave 4; reported). The
 * datagram is 'AWSB' | u8 ver=1 | u8 rsvd | u16 room_len LE | room |
 * u64 from LE | u64 seq LE | u32 data_len LE | data. Per-room sequence
 * numbers give per-sender ordered delivery.
 *
 * PRESENCE. Per-room OR-Set keyed by (tenant, user, ephemeral): each
 * presence_up appends an add-tag (monotonic per server) to every room
 * the conn has joined; the element is live while any of its tags is
 * un-evicted. presence_down (and every disconnect) tombstones all of the
 * connection's tags, then compacts fully-dead elements (OR-Set GC — an
 * element with no live tag is unobservable; the cluster-merge datagram
 * consumer does not exist yet, and when it lands it must merge BEFORE
 * compaction or carry live tags only). Empty rooms (no members, no live
 * presence) are recycled so the room registry never wears out.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "catalog.h"      /* before ws_realtime.h: frozen cdc.h uses
                            * ACatalog without including catalog.h
                            * (reported gap) */
#include "rls.h"          /* per-subscriber policy filter */
#include "http.h"         /* before ws_realtime.h: frozen header names
                            * AHttpServer without including http.h
                            * (reported gap) */
#include "ws_realtime.h"

#include "sync.h"         /* ASyncShape + the syncx internal contract   */
#include "error.h"        /* w-sec item 72: the E0012 raise on refusal */
#include "audit.h"       /* w-sec items 70+72: denial events           */

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- internal (non-frozen) contract with http.c / sync.c / tests ---- */
typedef int (*AHttpUpgradeFn)(void* ctx, int fd, const AHttpReq* req);
extern int   a_httpx_set_upgrade(AHttpServer*, AHttpUpgradeFn, void* ctx);
extern int   a_httpx_set_pump_hook(AHttpServer*, void (*fn)(void*), void* ctx);
extern const char* a_httpx_req_header(const AHttpReq*, const char* name);
extern AEnv* a_httpx_env(const AHttpServer*);
extern ACatalog* a_httpx_catalog(const AHttpServer*);

typedef int (*ASyncHookFn)(void* ctx, u64 view_id, u64 apply_index,
                           const AZSet* delta, u64 version);
extern int  a_sync_hook_hook_add(ACdc*, ASyncHookFn, void* ctx);
extern int  a_sync_hook_hook_del(ASyncHookFn, void* ctx);
extern u64  a_sync_hook_log_head(ACdc*);

extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c */

/* internal test/daemon hook: an offline conn (no fd) for direct C-API use */
ARealtimeConn* a_realtime_conn_test_conn(ARealtimeServer*);
u32      a_realtime_conn_conn_out(ARealtimeConn*, u8* buf, u32 cap);
/* v2.1.2 (wave 5B): leave promoted to the internal test surface (the
 * frozen header documents join/leave/publish; join and publish are
 * exported, leave lived only behind the wire dispatch — the room-recycle
 * regression test drives it directly). Not in the frozen header. */
int      a_realtime_room_leave(ARealtimeServer*, ARealtimeConn*, const char* room);

#define A_WS_MAX_PAYLOAD   (1u << 20)
/* 0.0.2 item 56: the scale caps — 32 connections was the alpha's
 * footprint; the gate is 4096+ idle + 1024 active in sim. The conn
 * table is pointers (32 KB at 4096) and the parser buffers grow
 * lazily, so idle conns cost ~a hundred bytes each. Rooms grow to
 * 128 (each carries the presence OR-Set; 4096 conns sharing 128
 * recyclable rooms is the documented shape); subs grow with conns. */
#define A_WS_MAX_CONNS    4096u
#define A_WS_MAX_ROOMS    128u
#define A_WS_ROOM_MAX_MEM 1024u   /* the fanout unit: 1K-member rooms
                                     * at the 4K-conn scale (8 KB/room) */
/* 0.0.2 item 56: the per-conn out cap — the backpressure law. A peer
 * that never reads (or a fanout burst larger than its drain) used to
 * grow olen without bound (conn_reserve just doubled); past the cap
 * the conn dies — the documented kill, not a silent memory hole. 1 MB
 * is ~256 of the largest frames or a million of the smallest. */

#define A_WS_ROOM_MAX_PRES 1024u
#define A_WS_MAX_SUBS     4096u

/* ================== 0.0.2 W5 item 49: EBR for the session table ==========
 * Epoch-based reclamation: a reaped conn is UNLINKED from the table at
 * reap time (rooms detached, subs detached, fd closed, parser and out
 * buffers released) but its struct is PARKED in the graveyard, poisoned
 * under ASan, and physically freed only when the server epoch has
 * advanced two pump passes past its birth. Table readers (the pump's
 * three passes, the cdc fanout hook, room publish) hold PINS for the
 * duration of their traversal; the epoch only advances at the pump-top
 * quiescent point with zero pins, so nothing a reader can still name
 * is ever freed under it.
 *
 * WHY THIS IS THE LAW HERE (honest scope): the pump is single-threaded
 * today, and its phases already only MARK (dead/closing) during
 * dispatch and reap at pass 3 — the EBR layer converts that convention
 * into an enforced protocol: the use-after-unlink class that was
 * "impossible by phase discipline" is now impossible by construction,
 * PROVEN under ASan by the graveyard poison (any touch of a parked
 * conn is a hard sanitizer error, not a silent read). This is the
 * substrate W6 item 56's event-loop rework (4096 conns) inherits:
 * when the fanout hook goes cross-thread, the pin/epoch protocol is
 * already the lifetime law instead of a retrofit.
 *
 * The graveyard is sized A_WS_MAX_CONNS by construction: at most one
 * park per table slot can happen between drains (reap parks; drains
 * run every pump top), so the ring can never overflow and needs no
 * force-drain path. */
#define A_WS_EPOCH_GRAVE A_WS_MAX_CONNS

/* the annotation layer (dev builds only, zero release bytes): gcc
 * marks ASan with __SANITIZE_ADDRESS__, clang with __has_feature. */
#if defined(__SANITIZE_ADDRESS__)
#  define A_WS_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define A_WS_ASAN 1
#  endif
#endif
#ifdef A_WS_ASAN
extern void __asan_poison_memory_region(void const volatile*, size_t);
extern void __asan_unpoison_memory_region(void const volatile*, size_t);
#define A_POISON(p, n)   __asan_poison_memory_region((p), (n))
#define A_UNPOISON(p, n) __asan_unpoison_memory_region((p), (n))
#else
#define A_POISON(p, n)   ((void)0)
#define A_UNPOISON(p, n) ((void)0)
#endif
/* v2.1.2 (bug-hunt net-query-21 + class-law audit): one conn's pending-out
 * ceiling (the same 8 MiB law as pgwire/http), and the raw-accumulator cap
 * (one max frame + a pipelined neighbor). Both bounds close u32-wrap paths:
 * conn_reserve's `nc *= 2` wrapped past 2^31 into a shrinking realloc and a
 * far-past-buffer memcpy; the parser's `p->alen + n` wrapped the same way. */
#define A_WS_OUT_MAX      (8u << 20)
#define A_WS_ACC_MAX      (2u * A_WS_MAX_PAYLOAD + 64u)
#define A_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/* ================= w-sec item 72: the upgrade perimeter ==================
 * WS ORIGIN VALIDATION (the CSWSH closure — OWASP's cheat sheet; the
 * Traccar CVE-2025-68930 shape, live in the wild): with the
 * ALECTO_WS_ORIGIN allowlist armed, an upgrade carrying an Origin header
 * that matches no entry is refused with 403 + the E0012 envelope before
 * the 101 is computed. Matching: exact full-origin equality against a
 * comma-separated list, plus the documented host-suffix form (an entry
 * starting with "." matches any origin whose host ends with it). A
 * missing Origin header passes — browsers always send it on real WS
 * upgrades, so the check binds exactly the population it exists for
 * (non-browser clients are the RLS/claims path's business). Default OFF
 * = byte-identical upgrades.
 *
 * THE STATEMENT COST CAP: ALECTO_WS_STMT_MAX bounds the subscribe SQL a
 * connection may submit (the shape parser's own cost is linear in the
 * text; the cap bounds the replay window a hostile cursor can demand).
 * Default OFF = the frame-cap law alone. Both refusals are audit DENIAL
 * events through the default-store seam. */
static const char* ws_origin_allowlist(void){
    const char* v = getenv("ALECTO_WS_ORIGIN");
    return (v && v[0]) ? v : NULL;
}
static u32 ws_stmt_max(void){
    const char* v = getenv("ALECTO_WS_STMT_MAX");
    if (!v || !v[0]) return 0;
    long x = strtol(v, NULL, 10);
    if (x <= 0) return 0;
    if (x > (long)A_WS_MAX_PAYLOAD) return A_WS_MAX_PAYLOAD;
    return (u32)x;
}

/* does `origin` (len ol) match the armed allowlist? exact entries, or
 * host-suffix entries (".example.com" style). The host is the part
 * between "://" and the first '/' or ':'; a suffix entry matches when
 * the host ends with it (the leading dot keeps bare domains from
 * matching their own suffix). Not armed / no Origin header: pass. */
static int ws_origin_matches(const char* origin, u32 ol){
    const char* list = ws_origin_allowlist();
    if (!list) return 1;                     /* not armed: everything passes */
    if (!origin || !ol) return 1;            /* non-browser client */
    const char* p = list;
    while (*p){
        const char* e = p;
        while (*e && *e != ',') e++;
        u32 el = (u32)(e - p);
        if (el){
            if (el == ol && memcmp(p, origin, ol) == 0) return 1;
            if (p[0] == '.'){
                const char* host = NULL;
                for (u32 i = 0; i + 2 < ol; i++){
                    if (origin[i] == ':' && origin[i+1] == '/' &&
                        origin[i+2] == '/'){ host = origin + i + 3; break; }
                }
                if (host){
                    const char* he = host;
                    while (he < origin + ol && *he != '/' && *he != ':') he++;
                    u32 hlen = (u32)(he - host);
                    if (hlen >= el && memcmp(host + hlen - el, p, el) == 0)
                        return 1;
                }
            }
        }
        p = (*e) ? e + 1 : e;
    }
    return 0;
}

/* ====================== SHA-1 + base64 (handshake only) ================= */

static void sha1(const u8* msg, u32 len, u8 digest[20]){
    u32 h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu,
                 0x10325476u, 0xC3D2E1F0u };
    u64 tot = (u64)len * 8;
    /* padded length: message + 0x80 + zeros + 8-byte length, multiple of 64 */
    u32 blen = ((len + 9 + 63) / 64) * 64;
    u8* b = (u8*)calloc(1, blen);
    if (!b) return;
    memcpy(b, msg, len);
    b[len] = 0x80;
    for (u32 i = 0; i < 8; i++)
        b[blen - 1 - i] = (u8)(tot >> (8 * i));       /* big-endian bits */

    for (u32 off = 0; off < blen; off += 64){
        u32 w[80];
        for (u32 i = 0; i < 16; i++)
            w[i] = ((u32)b[off + 4 * i] << 24) | ((u32)b[off + 4 * i + 1] << 16) |
                    ((u32)b[off + 4 * i + 2] << 8) | (u32)b[off + 4 * i + 3];
        for (u32 i = 16; i < 80; i++){
            u32 x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = (x << 1) | (x >> 31);
        }
        u32 a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (u32 i = 0; i < 80; i++){
            u32 f, k;
            if (i < 20){ f = (bb & c) | ((~bb) & d);        k = 0x5A827999u; }
            else if (i < 40){ f = bb ^ c ^ d;                k = 0x6ED9EBA1u; }
            else if (i < 60){ f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = bb ^ c ^ d;                           k = 0xCA62C1D6u; }
            u32 t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d; d = c; c = (bb << 30) | (bb >> 2); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (u32 i = 0; i < 5; i++){
        digest[4 * i]     = (u8)(h[i] >> 24);
        digest[4 * i + 1] = (u8)(h[i] >> 16);
        digest[4 * i + 2] = (u8)(h[i] >> 8);
        digest[4 * i + 3] = (u8)h[i];
    }
    free(b);
}

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64_20(const u8 in[20], char out[29]){
    /* 20 bytes = 6 full 3-byte groups + one 2-byte group (one '=' pad):
     * 6*4 + 4 = 28 chars, the exact Sec-WebSocket-Accept length */
    u32 o = 0;
    for (u32 g = 0; g < 6; g++){
        u32 v = ((u32)in[3 * g] << 16) | ((u32)in[3 * g + 1] << 8) |
                (u32)in[3 * g + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63];
        out[o++] = B64[v & 63];
    }
    u32 v = ((u32)in[18] << 16) | ((u32)in[19] << 8);   /* 2-byte tail */
    out[o++] = B64[(v >> 18) & 63];
    out[o++] = B64[(v >> 12) & 63];
    out[o++] = B64[(v >> 6) & 63];
    out[o++] = '=';
    out[o] = 0;
}

/* RFC 6455 §4.2.2: key is 24 base64 chars encoding 16 bytes; accept is
 * base64(SHA1(key || GUID)) — 28 chars + NUL into accept_out. */
int a_realtime_handshake_response(const char* ws_key, char* accept_out){
    if (!ws_key || !accept_out) return A_ERR_IO;
    u32 kl = 0;
    while (ws_key[kl]) kl++;
    if (kl != 24) return A_ERR_CORRUPT;
    for (u32 i = 0; i < 24; i++){
        u8 c = (u8)ws_key[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
        if (!ok) return A_ERR_CORRUPT;
    }
    char cat[24 + 36 + 1];
    memcpy(cat, ws_key, 24);
    memcpy(cat + 24, A_WS_GUID, 36);
    u8 dg[20];
    sha1((const u8*)cat, 60, dg);
    b64_20(dg, accept_out);
    return A_OK;
}

/* ===================== frame codec (pure) ============================== */

enum { WSP_HDR = 0, WSP_MASK, WSP_PAYLOAD };

struct ARealtimeParser {
    u8*  acc;  u32 alen, acap;        /* raw input accumulation          */
    int  state;
    /* current frame header */
    u8   fin, opcode;
    u64  plen, got;
    u8   mask[4];
    u32  mask_pos;
    u8*  fbuf; u32 fcap;              /* unmasked current-frame payload  */
    /* fragmented message reassembly  */
    int  msg_open;
    u8   msg_op;
    u8*  mbuf; u32 mlen, mcap;
};

ARealtimeParser* a_realtime_parser_new(void){
    ARealtimeParser* p = (ARealtimeParser*)calloc(1, sizeof *p);
    if (p) p->state = WSP_HDR;
    return p;
}

static void ws_reset(ARealtimeParser* p){
    free(p->acc);  p->acc = NULL;  p->alen = p->acap = 0;
    free(p->fbuf); p->fbuf = NULL; p->fcap = 0;
    free(p->mbuf); p->mbuf = NULL; p->mlen = p->mcap = 0;
    p->state = WSP_HDR;
    p->fin = p->opcode = 0;
    p->plen = p->got = 0;
    p->mask_pos = 0;
    p->msg_open = 0;
    p->msg_op = 0;
}

void a_realtime_parser_free(ARealtimeParser* p){
    if (!p) return;
    ws_reset(p);
    free(p);
}

void a_realtime_parser_reset(ARealtimeParser* p){
    if (p) ws_reset(p);
}

/* v2.1.2 (class-law audit): need is u64 — the u32 sum `p->alen + n`
 * wrapped past 2^32 for a large single feed and ws_grow's own u32
 * doubling could wrap nc to 0 (realloc shrink + memcpy smash). Every
 * growth is bounded by the cap and fails loud. */
static int ws_grow(u8** buf, u32* cap, u64 need){
    if (need <= *cap) return 1;
    if (need > A_WS_ACC_MAX) return 0;
    u32 nc = *cap ? *cap : 128;
    while ((u64)nc < need){
        if (nc > (1u << 30)) return 0;
        nc *= 2;
    }
    u8* nb = (u8*)realloc(*buf, nc);
    if (!nb) return 0;
    *buf = nb;
    *cap = nc;
    return 1;
}

static int ws_bad(ARealtimeParser* p){
    /* protocol error: the parser resets itself (same discipline as the
     * http parser; the session layer additionally closes with 1002) */
    ws_reset(p);
    return A_ERR_CORRUPT;       /* close-1002 semantics (frozen header) */
}

/* The pure frame codec: feed arbitrary chunk boundaries, get whole
 * frames (header LAYERS section). 1 = frame out (caller frees
 * f.payload), 0 = need more, A_ERR_CORRUPT = protocol error with the
 * parser self-reset (the session closes with 1002 on that return). */
int a_realtime_parse(ARealtimeParser* p, const u8* buf, u32 n, ARealtimeFrame* out){
    if (!p || !out) return A_ERR_IO;
    if (n && !buf) return A_ERR_IO;
    if (n){
        if ((u64)p->alen + n > p->acap){
            if (!ws_grow(&p->acc, &p->acap, (u64)p->alen + n)){
                ws_reset(p);
                return A_ERR_NOMEM;
            }
        }
        memcpy(p->acc + p->alen, buf, n);
        p->alen += n;
    }

    for (;;){
        if (p->state == WSP_HDR){
            if (p->alen < 2) return 0;
            u8 b0 = p->acc[0], b1 = p->acc[1];
            u8 fin = (u8)(b0 >> 7);
            u8 rsv = (u8)((b0 >> 4) & 7);
            u8 op  = (u8)(b0 & 0x0F);
            if (rsv) return ws_bad(p);
            u32 consumed = 2;
            u64 plen;
            u8 len7 = (u8)(b1 & 0x7F);
            if (!(b1 & 0x80)) return ws_bad(p);   /* unmasked client frame */

            if (op >= 8){
                /* control: no fragmentation, <= 125 bytes */
                if (!fin) return ws_bad(p);
                if (len7 > 125) return ws_bad(p);
                plen = len7;
            } else {
                if (op == 0){
                    if (!p->msg_open) return ws_bad(p);
                } else if (op == 1 || op == 2){
                    if (p->msg_open) return ws_bad(p);
                } else {
                    return ws_bad(p);             /* 0x3..0x7 reserved */
                }
                if (len7 < 126){
                    plen = len7;
                } else if (len7 == 126){
                    if (p->alen < 4) return 0;
                    plen = ((u64)p->acc[2] << 8) | (u64)p->acc[3];
                    consumed = 4;
                } else {
                    if (p->alen < 10) return 0;
                    u64 e = 0;
                    for (u32 i = 0; i < 8; i++) e = (e << 8) | p->acc[2 + i];
                    if (e & (1ull << 63)) return ws_bad(p);
                    if (e > A_WS_MAX_PAYLOAD) return ws_bad(p);
                    plen = e;
                    consumed = 10;
                }
            }
            if (len7 >= 126 && op >= 8) return ws_bad(p);   /* unreachable
                                             * (len7>125 caught above) */
            if (plen > A_WS_MAX_PAYLOAD) return ws_bad(p);
            p->fin = fin;
            p->opcode = op;
            p->plen = plen;
            p->got = 0;
            p->mask_pos = 0;
            if (!ws_grow(&p->fbuf, &p->fcap, (u32)(plen ? plen : 1))){
                ws_reset(p);
                return A_ERR_NOMEM;
            }
            memmove(p->acc, p->acc + consumed, p->alen - consumed);
            p->alen -= consumed;
            p->state = WSP_MASK;
        }
        if (p->state == WSP_MASK){
            if (p->alen < 4) return 0;
            memcpy(p->mask, p->acc, 4);
            memmove(p->acc, p->acc + 4, p->alen - 4);
            p->alen -= 4;
            p->state = WSP_PAYLOAD;
        }
        /* WSP_PAYLOAD: take what we have, unmask in place */
        {
            u64 need = p->plen - p->got;
            u32 take = (need > (u64)(p->alen - 0)) ? p->alen : (u32)need;
            if (take){
                u8* dst = p->fbuf + p->got;
                for (u32 i = 0; i < take; i++)
                    dst[i] = p->acc[i] ^ p->mask[(p->mask_pos + i) & 3];
                p->mask_pos = (p->mask_pos + take) & 3;
                p->got += take;
                memmove(p->acc, p->acc + take, p->alen - take);
                p->alen -= take;
            }
            if (p->got < p->plen) return 0;
        }

        /* frame complete */
        u8 op = p->opcode;
        u32 flen = (u32)p->plen;
        p->state = WSP_HDR;

        if (op >= 8){
            /* control frame: emit immediately (interleaved or not) */
            u8* pay = NULL;
            if (flen){
                pay = (u8*)malloc(flen);
                if (!pay){ ws_reset(p); return A_ERR_NOMEM; }
                memcpy(pay, p->fbuf, flen);
            }
            out->opcode = op;
            out->fin = 1;
            out->payload = pay;
            out->payload_len = flen;
            return 1;
        }

        /* data frame */
        int is_cont = (op == 0);
        u8 m_op = is_cont ? p->msg_op : op;
        if (p->fin){
            u8* pay;
            u32 plen2;
            if (p->msg_open && is_cont){
                if (!ws_grow(&p->mbuf, &p->mcap, (u64)p->mlen + flen)){
                    ws_reset(p);
                    return A_ERR_NOMEM;
                }
                memcpy(p->mbuf + p->mlen, p->fbuf, flen);
                pay = p->mbuf;
                plen2 = p->mlen + flen;
                p->mbuf = NULL;
                p->mlen = p->mcap = 0;
            } else {
                pay = NULL;
                plen2 = flen;
                if (flen){
                    pay = (u8*)malloc(flen);
                    if (!pay){ ws_reset(p); return A_ERR_NOMEM; }
                    memcpy(pay, p->fbuf, flen);
                }
            }
            p->msg_open = 0;
            p->msg_op = 0;
            out->opcode = m_op;
            out->fin = 1;
            out->payload = pay;
            out->payload_len = plen2;
            return 1;
        }
        /* continuation in flight: buffer the fragment */
        if (!is_cont) p->msg_op = op;
        if (!p->msg_open){ p->msg_open = 1; p->mlen = 0; }
        if (!ws_grow(&p->mbuf, &p->mcap, (u64)p->mlen + flen)){
            ws_reset(p);
            return A_ERR_NOMEM;
        }
        /* v2.1 fix (wave-4C finding): zero-length frame fragments made
         * this memcpy(NULL, NULL, 0) — legal C until the NULL operands
         * trip -fsanitize=nonnull-attribute. Guard the degenerate call. */
        if (flen) memcpy(p->mbuf + p->mlen, p->fbuf, flen);
        p->mlen += flen;
        if (p->mlen > A_WS_MAX_PAYLOAD){
            ws_reset(p);
            return ws_bad(p);
        }
        /* loop: maybe another frame is buffered */
    }
}

u32 a_realtime_frame(u8 opcode, const void* payload, u32 len, u8* buf, u32 cap){
    if (!buf || (!payload && len)) return (u32)A_ERR_IO;
    u32 head = 2;
    u8 b1 = (u8)(len < 126 ? len : (len < 65536 ? 126 : 127));
    if (len >= 126 && len < 65536) head = 4;
    else if (len >= 65536) head = 10;
    if ((u64)head + len > cap) return (u32)A_ERR_TOOBIG;
    buf[0] = (u8)(0x80 | (opcode & 0x0F));
    buf[1] = b1;                    /* server frames are never masked */
    if (b1 == 126){ buf[2] = (u8)(len >> 8); buf[3] = (u8)len; }
    else if (b1 == 127){
        /* (u64) cast: len is u32 and >> 32 would be UB */
        for (u32 i = 0; i < 8; i++)
            buf[2 + i] = (u8)(((u64)len >> (8 * (7 - i))) & 0xFFu);
    }
    if (len) memcpy(buf + head, payload, len);
    return head + len;
}

u32 a_realtime_close_frame(u16 code, const char* reason, u8* buf, u32 cap){
    u32 rl = 0;
    if (reason){
        while (reason[rl] && rl < 123) rl++;
    }
    u8 body[125];
    body[0] = (u8)(code >> 8);
    body[1] = (u8)code;
    if (rl) memcpy(body + 2, reason, rl);
    return a_realtime_frame(0x8, body, 2 + rl, buf, cap);
}

/* ====================== session structures ============================== */

typedef struct ARealtimeSub {
    u64          id;
    u64          view_id;
    ASyncShape   shape;
    u64          band;
    ARlsPolicy*  policy;        /* NULL + !deny = no policy */
    int          deny;         /* fail-closed: corrupt policy blob */
    ARlsClaims   claims;
    ARealtimeConn*     conn;
    u64          last_hlc;
    int          live;
} ARealtimeSub;

struct ARealtimeConn {
    int       fd;               /* < 0 = offline test conn */
    ARealtimeParser* p;
    u8*       out; u32 olen, ocap;
    u64       id;
    int       closing;          /* close handshake done: flush + reap */
    int       dead;
    u32       rooms[8];
    u32       n_rooms;
    int       pres_on;
    u64       p_t, p_u, p_e;
};

typedef struct ARealtimePres {
    u64 tag;                    /* OR-Set add tag (monotonic) */
    u64 owner;                   /* conn id */
    u64 t, u, e;
    int live;                    /* 0 = tombstone */
} ARealtimePres;

typedef struct ARealtimeRoom {
    char name[A_NAME_MAX];
    u64  members[A_WS_ROOM_MAX_MEM];
    u32  n_members;
    ARealtimePres pres[A_WS_ROOM_MAX_PRES];
    u32  n_pres;
    u64  seq;
} ARealtimeRoom;

struct ARealtimeServer {
    AHttpServer* http;
    ACdc*        cdc;
    ANode*       node;
    AEnv*        env;
    ACatalog*    cat;
    ARealtimeConn*     conns[A_WS_MAX_CONNS];
    u32          n_conns;
    u64          next_conn_id, next_sub_id, pres_tag;
    ARealtimeSub       subs[A_WS_MAX_SUBS];
    u32          n_subs;
    ARealtimeRoom      rooms[A_WS_MAX_ROOMS];
    u32          n_rooms;
    /* item 49: the EBR state — epoch advances once per pump pass at
     * the quiescent point (zero pins); a parked conn frees at
     * epoch >= birth + 2. */
    u64          epoch;
    u32          pins;
    u32          grave_n;
    struct { ARealtimeConn* c; u64 birth; } grave[A_WS_EPOCH_GRAVE];
};

/* ---- tiny builders ---- */

/* item 49: the pin/epoch primitives. Single-threaded today, the pins
 * guard the protocol's quiescent-point law: the epoch never advances
 * under a reader. ws_pump pins across its whole three-pass body; the
 * cdc fanout hook and the publish delivery loop pin their traversals.
 * Nesting is legal (a hook firing inside a pinned pump just counts
 * up). */
static void ws_pin(ARealtimeServer* s){ s->pins++; }
static void ws_unpin(ARealtimeServer* s){ if (s->pins) s->pins--; }

typedef struct SBuf { u8* p; u32 len, cap; int oom; } SBuf;

static int sb_grow(SBuf* b, u32 need){
    if ((u64)b->len + need <= b->cap) return 1;
    u32 nc = b->cap ? b->cap : 256;
    /* v2.1.2 (class-law audit): the u32 doubling wrapped past 2^31 into a
     * shrinking realloc; refuse loudly (frames are bounded by the payload
     * cap long before this). */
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
static void sb_i64(SBuf* b, i64 v){
    char t[24];
    int n = snprintf(t, sizeof t, "%lld", (long long)v);
    sb_put(b, t, (u32)n);
}
/* JSON string with escapes (used for room names and publish payloads) */
static void sb_jstr(SBuf* b, const char* s, u32 len){
    sb_put(b, "\"", 1);
    for (u32 i = 0; i < len; i++){
        u8 c = (u8)s[i];
        if (c == '"' || c == '\\'){ char e[2] = { '\\', (char)c }; sb_put(b, e, 2); }
        else if (c == '\n') sb_put(b, "\\n", 2);
        else if (c == '\r') sb_put(b, "\\r", 2);
        else if (c == '\t') sb_put(b, "\\t", 2);
        else if (c < 0x20){
            char e[8];
            snprintf(e, sizeof e, "\\u%04x", c);
            sb_put(b, e, 6);
        } else {
            sb_put(b, &s[i], 1);
        }
    }
    sb_put(b, "\"", 1);
}

/* v2.1.2 (bug-hunt net-query-21): u64 math + a hard cap. The old loop
 * `while (nc < c->olen + need) nc *= 2;` was u32: past 2^31 the sum
 * wrapped, nc wrapped to 0, realloc SHRANK the buffer and the following
 * memcpy wrote far past it; and with no ceiling an offline conn (fd < 0,
 * never flushed) or a subscriber that never reads grew olen without
 * bound. Over-cap appends now fail loudly (the caller marks the op/emit
 * failed; the conn is dropped or the sub stalls at its last_hlc). */
static int conn_reserve(ARealtimeConn* c, u32 need){
    if ((u64)c->olen + need <= c->ocap) return 1;
    if ((u64)c->olen + need > A_WS_OUT_MAX) return 0;
    u32 nc = c->ocap ? c->ocap : 1024;
    while ((u64)nc < (u64)c->olen + need){
        if (nc > (1u << 30)) return 0;
        nc *= 2;
    }
    u8* np = (u8*)realloc(c->out, nc);
    if (!np) return 0;
    c->out = np;
    c->ocap = nc;
    return 1;
}

/* queue a text frame (the JSON in b); buffer always heap-allocated */
static int conn_text(ARealtimeConn* c, const SBuf* b){
    u32 fcap = b->len + 10;
    u8* fp = (u8*)malloc(fcap);
    if (!fp) return A_ERR_NOMEM;
    u32 fl = a_realtime_frame(0x1, b->p, b->len, fp, fcap);
    int rc = A_OK;
    if (fl == (u32)A_ERR_TOOBIG || fl == (u32)A_ERR_IO){
        rc = A_ERR_TOOBIG;
    } else if (!conn_reserve(c, fl)){
        rc = A_ERR_NOMEM;
    } else {
        memcpy(c->out + c->olen, fp, fl);
        c->olen += fl;
    }
    free(fp);
    return rc;
}

static int conn_reply(ARealtimeConn* c, const char* json){
    SBuf b = {0};
    sb_str(&b, json);
    int rc = conn_text(c, &b);
    free(b.p);
    return rc;
}

static int conn_reply_err(ARealtimeConn* c, const char* msg){
    SBuf b = {0};
    sb_str(&b, "{\"err\":\"");
    sb_jstr(&b, msg, (u32)strlen(msg));
    sb_str(&b, "\"}");
    int rc = conn_text(c, &b);
    free(b.p);
    return rc;
}

static int ws_send_all(int fd, const u8* buf, u32 len){
    u32 off = 0;
    while (off < len){
        ssize_t r = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (r < 0){
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR){
                struct pollfd pf = { fd, POLLOUT, 0 };
                if (poll(&pf, 1, 100) > 0) continue;
                return A_ERR_IO;
            }
            return A_ERR_IO;
        }
        off += (u32)r;
    }
    return A_OK;
}

/* ====================== server lifecycle =============================== */

static int ws_cdc_hook(void* ctx, u64 view_id, u64 apply_index,
                       const AZSet* delta, u64 version);
static int ws_upgrade(void* ctx, int fd, const AHttpReq* req);
static void ws_pump(void* ctx);
static void conn_free(ARealtimeServer* s, ARealtimeConn* c);
/* item 49: the EBR halves + the drain, declared for the lifecycle
 * block above their definitions (the graveyard section owns them) */
static void ws_epoch_tick(ARealtimeServer* s);
static void ws_grave_drain_all(ARealtimeServer* s);

ARealtimeServer* a_realtime_attach(AHttpServer* http, ACdc* cdc, ANode* node){
    if (!http || !cdc) return NULL;
    ARealtimeServer* s = (ARealtimeServer*)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->http = http;
    s->cdc  = cdc;
    s->node = node;
    s->env  = a_httpx_env(http);
    s->cat  = a_httpx_catalog(http);
    if (!s->env || !s->cat){ free(s); return NULL; }
    if (a_httpx_set_upgrade(http, ws_upgrade, s) != A_OK ||
        a_httpx_set_pump_hook(http, ws_pump, s) != A_OK){
        free(s);
        return NULL;
    }
    if (a_sync_hook_hook_add(cdc, ws_cdc_hook, s) != A_OK){
        a_httpx_set_upgrade(http, NULL, NULL);
        a_httpx_set_pump_hook(http, NULL, NULL);
        free(s);
        return NULL;
    }
    return s;
}

void a_realtime_server_free(ARealtimeServer* s){
    if (!s) return;
    if (s->http){
        a_httpx_set_upgrade(s->http, NULL, NULL);
        a_httpx_set_pump_hook(s->http, NULL, NULL);
    }
    a_sync_hook_hook_del(ws_cdc_hook, s);
    while (s->n_conns) conn_free(s, s->conns[0]);
    ws_grave_drain_all(s);            /* item 49: release the parked */
    for (u32 i = 0; i < s->n_subs; i++)
        if (s->subs[i].policy) a_rls_free(s->subs[i].policy);
    free(s);
}

/* ====================== upgrade + conns ================================= */

static ARealtimeConn* conn_new(ARealtimeServer* s, int fd){
    if (s->n_conns >= A_WS_MAX_CONNS) return NULL;
    ARealtimeConn* c = (ARealtimeConn*)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->fd = fd;
    c->p  = a_realtime_parser_new();
    if (!c->p){ free(c); return NULL; }
    c->id = ++s->next_conn_id;
    s->conns[s->n_conns++] = c;
    return c;
}

static int ws_upgrade(void* ctx, int fd, const AHttpReq* req){
    ARealtimeServer* s = (ARealtimeServer*)ctx;
    /* a_httpx_req_header hands out ONE shared static buffer: copy each
     * value BEFORE the next lookup overwrites it (the w-sec item-72
     * restructure: the Origin lookup joined the chain, so the version
     * now needs its own copy the way the key always had one) */
    char key[64];
    const char* k = a_httpx_req_header(req, "Sec-WebSocket-Key");
    if (!k || (u32)strlen(k) >= sizeof key) key[0] = 0;
    else snprintf(key, sizeof key, "%s", k);
    char ver[8];
    const char* vv = a_httpx_req_header(req, "Sec-WebSocket-Version");
    if (!vv || (u32)strlen(vv) >= sizeof ver) ver[0] = 0;
    else snprintf(ver, sizeof ver, "%s", vv);
    char origin[256];
    const char* o = a_httpx_req_header(req, "Origin");
    if (!o || (u32)strlen(o) >= sizeof origin) origin[0] = 0;
    else snprintf(origin, sizeof origin, "%s", o);
    char accept[29];

    /* w-sec item 72: the CSWSH gate — an armed allowlist refuses a
     * browser upgrade whose Origin is absent from it, with 403 + the
     * E0012 (protocol violation) envelope, before any 101 is computed */
    if (ws_origin_allowlist() && origin[0] &&
        !ws_origin_matches(origin, (u32)strlen(origin))){
        a_err_set(A_EID_PROTOCOL_VIOLATION, origin);
        a_err_set_detail("the websocket upgrade origin is not allowed");
        char body[512];
        u32 bl = a_err_render_json(a_err_last(), NULL, body, (u32)sizeof body);
        if (!bl || bl == (u32)A_ERR_TOOBIG || bl == (u32)A_ERR_IO){
            const char* fb = "{\"error\":{\"message\":\"forbidden\"}}";
            bl = (u32)strlen(fb);
            memcpy(body, fb, bl + 1);
        }
        const char* hdrs[] = { "Content-Type: application/json" };
        u8 b[640];
        u32 n = a_http_response(403, hdrs, 1, body, bl, b, sizeof b);
        if (n != (u32)A_ERR_TOOBIG) (void)ws_send_all(fd, b, n);
        a_audit_event_default(A_AUDIT_DENIAL, 0, 0, 0, origin);
        s->env->tcp_close(s->env, fd);
        return 0;
    }

    if (!k || a_realtime_handshake_response(key, accept) != A_OK ||
        !ver[0] || strcmp(ver, "13") != 0){
        const char* body = "{\"err\":\"bad upgrade\"}";
        const char* hdrs[] = { "Content-Type: application/json" };
        u8 b[512];
        u32 n = a_http_response(400, hdrs, 1, body, (u32)strlen(body),
                                b, sizeof b);
        if (n != (u32)A_ERR_TOOBIG) (void)ws_send_all(fd, b, n);
        s->env->tcp_close(s->env, fd);
        return 0;
    }
    char rsp[256];
    int n = snprintf(rsp, sizeof rsp,
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    int src = (n < 0) ? A_ERR_IO : ws_send_all(fd, (const u8*)rsp, (u32)n);
    if (getenv("WSDBG"))
        fprintf(stderr, "[dbg] 101 n=%d sendrc=%d\n", n, src);
    if (src != A_OK){
        s->env->tcp_close(s->env, fd);
        return 0;
    }
    if (!conn_new(s, fd)){
        s->env->tcp_close(s->env, fd);
        return 0;
    }
    return 0;
}

/* 0.0.2 item 56: the scale battery's observable — the live conn count */
u32 a_realtime_conn_count(ARealtimeServer* s){
    return s ? s->n_conns : 0;
}

ARealtimeConn* a_realtime_conn_test_conn(ARealtimeServer* s){
    return s ? conn_new(s, -1) : NULL;
}

u32 a_realtime_conn_conn_out(ARealtimeConn* c, u8* buf, u32 cap){
    if (!c || !buf || !cap) return 0;
    u32 n = c->olen < cap ? c->olen : cap;
    memcpy(buf, c->out, n);
    memmove(c->out, c->out + n, c->olen - n);
    c->olen -= n;
    return n;
}

/* ====================== shape SQL + subscribe =========================== */

static int shape_ci(const char** p, const char* word){
    u32 n = (u32)strlen(word);
    if (strncasecmp(*p, word, n)) return 0;
    *p += n;
    return 1;
}

static int shape_ws(const char** p){
    while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r') (*p)++;
    return 1;
}

static int shape_u64(const char** p, u64* out){
    const char* q = *p;
    if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')){
        q += 2;
        u64 v = 0;
        const char* st = q;
        while (*q){
            int d;
            if (*q >= '0' && *q <= '9') d = *q - '0';
            else if (*q >= 'a' && *q <= 'f') d = *q - 'a' + 10;
            else if (*q >= 'A' && *q <= 'F') d = *q - 'A' + 10;
            else break;                     /* end of the hex token */
            if (v > (A_U64_MAX - (u64)d) / 16) return 0;
            v = v * 16 + (u64)d;
            q++;
        }
        if (q == st) return 0;              /* 0x with no digits */
        *p = q;
        *out = v;
        return 1;
    }
    u64 v = 0;
    const char* st = q;
    while (*q >= '0' && *q <= '9'){
        u64 d = (u64)(*q - '0');
        if (v > (A_U64_MAX - d) / 10) return 0;
        v = v * 10 + d;
        q++;
    }
    if (q == st) return 0;
    *p = q;
    *out = v;
    return 1;
}

/* "select * from <ident> [where key & <m> = <v>] [;]" */
static int parse_shape_sql(const char* sql, char* name_out, u32 name_cap,
                           u64* mask, u64* match){
    const char* p = sql;
    *mask = 0;
    *match = 0;
    if (!shape_ws(&p) || !shape_ci(&p, "select")) return A_ERR_CORRUPT;
    if (!shape_ws(&p) || *p != '*') return A_ERR_CORRUPT;
    p++;
    if (!shape_ws(&p) || !shape_ci(&p, "from")) return A_ERR_CORRUPT;
    if (!shape_ws(&p)) return A_ERR_CORRUPT;
    u32 nl = 0;
    while (*p && (isalnum((unsigned char)*p) || *p == '_')){
        if (nl + 1 >= name_cap) return A_ERR_CORRUPT;
        name_out[nl++] = *p++;
    }
    name_out[nl] = 0;
    if (!nl) return A_ERR_CORRUPT;
    shape_ws(&p);
    if (*p && *p != ';'){
        if (!shape_ci(&p, "where")) return A_ERR_CORRUPT;
        if (!shape_ws(&p) || !shape_ci(&p, "key")) return A_ERR_CORRUPT;
        if (!shape_ws(&p) || *p != '&') return A_ERR_CORRUPT;
        p++;
        if (!shape_ws(&p) || !shape_u64(&p, mask)) return A_ERR_CORRUPT;
        if (!shape_ws(&p) || *p != '=') return A_ERR_CORRUPT;
        p++;
        if (!shape_ws(&p) || !shape_u64(&p, match)) return A_ERR_CORRUPT;
        shape_ws(&p);
    }
    if (*p == ';') p++;
    return *p ? A_ERR_CORRUPT : A_OK;
}

static int rls_allow(const ARealtimeSub* sub, u64 rk, u64 val){
    if (sub->deny) return 0;                 /* corrupt policy: fail closed */
    if (!sub->policy) return 1;
    int allow = 0;
    if (a_rls_eval(sub->policy, &sub->claims, rk, val, &allow) != A_OK)
        return 0;                             /* eval failure: fail closed */
    return allow;
}

/* delta -> filtered JSON frame queued on the sub's conn */
static int sub_emit(ARealtimeSub* sub, const AZSet* d, u64 version){
    /* the per-subscriber filter chain: band, shape mask/match, then the
     * RLS policy with THIS subscriber's claims — each conn can see a
     * different subset of the same batch. last_hlc advances only on a
     * successful queue (the resume cursor trails reality, never leads). */
    SBuf b = {0};
    sb_str(&b, "{\"sub\":");
    sb_u64(&b, sub->id);
    sb_str(&b, ",\"hlc\":\"");
    sb_u64(&b, version);
    sb_str(&b, "\",\"delta\":[");
    int first = 1;
    for (u32 i = 0; i < d->n; i++){
        u64 k = d->keys[i];
        if (k < sub->band) continue;
        u64 rk = k - sub->band;
        if ((rk & sub->shape.key_mask) != sub->shape.key_match) continue;
        if (!rls_allow(sub, rk, d->vals[i])) continue;
        if (!first) sb_str(&b, ",");
        first = 0;
        sb_str(&b, "{\"k\":\"");
        sb_u64(&b, rk);
        sb_str(&b, "\",\"v\":\"");
        sb_u64(&b, d->vals[i]);
        sb_str(&b, "\",\"w\":");
        sb_i64(&b, d->weights[i]);
        sb_str(&b, "}");
    }
    sb_str(&b, "]}");
    int rc = conn_text(sub->conn, &b);
    free(b.p);
    if (rc == A_OK) sub->last_hlc = version;
    return rc;
}

static int replay_cb(void* ctx, const AZSet* delta, u64 version){
    return sub_emit((ARealtimeSub*)ctx, delta, version);
}

/* The full subscribe (C-API and wire share it): parse the shape,
 * resolve the table, register the idempotent passthrough live view
 * (collisions walk to the next view id), seat the sub slot, load the
 * slot-0 RLS policy (corrupt -> fail-closed deny), and set the resume
 * floor — the log head for fresh subs, the client's cursor for
 * reconnects. */
static int ws_subscribe_full(ARealtimeServer* s, ARealtimeConn* c, const char* sql,
                             u32 len, u64 cursor, int have_cursor,
                             const ARlsClaims* claims, u64* sub_id_out,
                             ARealtimeSub** sub_out){
    char name[A_NAME_MAX];
    u64 mask = 0, match = 0;
    /* w-sec item 72: the statement cost cap — an armed ALECTO_WS_STMT_MAX
     * bounds the subscribe text (the replay window a hostile cursor can
     * demand rides the statement); default OFF = the frame-cap law alone */
    u32 scap = ws_stmt_max();
    if (scap && len > scap){
        a_audit_event_default(A_AUDIT_DENIAL, 0, 0, 0,
                              "subscribe statement over the cost cap");
        return A_ERR_TOOBIG;
    }
    char* q = (char*)malloc((size_t)len + 1);
    if (!q) return A_ERR_NOMEM;
    memcpy(q, sql, len);
    q[len] = 0;
    int rc = parse_shape_sql(q, name, sizeof name, &mask, &match);
    free(q);
    if (getenv("WSDBG"))
        fprintf(stderr, "[dbg] shape rc=%d name=%s mask=%llx match=%llx\n",
                rc, name, (unsigned long long)mask,
                (unsigned long long)match);
    if (rc != A_OK) return rc;

    ATableDef def;
    rc = a_catalog_lookup(s->cat, name, &def);
    if (rc != A_OK) return rc;

    /* idempotent passthrough view per table */
    u64 vid = a_hash_mix64(def.id) & 0xFFFFFFull;
    if (vid == 0) vid = 1;
    for (u32 try = 0; try < 16; try++){
        AViewDef vd;
        memset(&vd, 0, sizeof vd);
        vd.view_id = vid;
        /* name is informational: cap the "ws_" prefix + table name */
        snprintf(vd.name, A_NAME_MAX, "ws_%.90s", def.name);
        vd.source_table_id = def.id;
        vd.n_ops = 0;
        rc = a_cdc_register_view(s->cdc, &vd, NULL);
        if (getenv("WSDBG"))
            fprintf(stderr, "[dbg] register vid=%llu rc=%d\n",
                    (unsigned long long)vid, rc);
        if (rc == A_OK) break;
        if (rc != A_ERR_CORRUPT) return rc;
        vid = (vid + 1) & 0xFFFFFFull;
        if (vid == 0) vid = 1;
    }
    if (rc != A_OK) return rc;

    ARealtimeSub* sub = NULL;
    for (u32 i = 0; i < s->n_subs && !sub; i++)
        if (!s->subs[i].live) sub = &s->subs[i];
    if (!sub){
        if (s->n_subs >= A_WS_MAX_SUBS) return A_ERR_TOOBIG;
        sub = &s->subs[s->n_subs++];
    }
    memset(sub, 0, sizeof *sub);
    sub->id = ++s->next_sub_id;
    sub->view_id = vid;
    sub->shape.table_id = def.id;
    sub->shape.key_mask = mask;
    sub->shape.key_match = match;
    sub->shape.branch_id = 0;
    snprintf(sub->shape.name, A_NAME_MAX, "%s", name);
    sub->band = a_sql_band(def.id);
    sub->conn = c;
    sub->live = 1;
    if (claims) sub->claims = *claims;

    u8 blob[512];
    u32 blen = 0;
    int prc = a_catalog_get_meta(s->cat, def.id, A_CAT_META_RLS, 0, blob,
                                 sizeof blob, &blen);
    if (prc == A_OK){
        if (a_rls_decode(blob, blen, &sub->policy) != A_OK)
            sub->deny = 1;               /* corrupt policy: fail closed */
    }

    sub->last_hlc = have_cursor ? cursor : a_sync_hook_log_head(s->cdc);
    if (sub_id_out) *sub_id_out = sub->id;
    if (sub_out) *sub_out = sub;
    return A_OK;
}

/* catch-up replay: drain the sync log from the cursor (the wire layer
 * runs this AFTER the subscribe ack so the client meets its sub id
 * before its first delta frame) */
static int ws_replay(ARealtimeServer* s, ARealtimeSub* sub, u64 cursor){
    ASyncCursor cur;
    memset(&cur, 0, sizeof cur);
    cur.last_hlc_packed = cursor;
    sub->last_hlc = cursor;
    if (cursor >= a_sync_hook_log_head(s->cdc)) return A_OK;
    ASyncShape shape = sub->shape;
    int rc = a_sync_advance(s->cdc, &shape, &cur, replay_cb, sub);
    if (rc != A_OK) return rc;
    if (cur.last_hlc_packed > sub->last_hlc)
        sub->last_hlc = cur.last_hlc_packed;
    return A_OK;
}

int a_realtime_subscribe(ARealtimeServer* s, ARealtimeConn* c, const char* sql, u32 len,
                   u64* sub_id_out){
    ARlsClaims zero = {0};
    ARealtimeSub* sub = NULL;
    u64 sid = 0;
    int rc = ws_subscribe_full(s, c, sql, len, 0, 0, &zero, &sid, &sub);
    if (rc != A_OK) return rc;
    /* the frozen header's contract: "returns subscription id or
     * negative" — the out param and the return both carry it (the
     * C-API had no callers until the w-sec battery; the wire path
     * drives ws_subscribe_full directly and is untouched) */
    if (sub_id_out) *sub_id_out = sid;
    rc = ws_replay(s, sub, sub->last_hlc);
    return rc == A_OK ? (int)sid : rc;
}

int a_realtime_unsubscribe(ARealtimeServer* s, ARealtimeConn* c, u64 sub_id){
    if (!s || !c) return A_ERR_IO;
    for (u32 i = 0; i < s->n_subs; i++){
        if (s->subs[i].live && s->subs[i].id == sub_id &&
            s->subs[i].conn == c){
            if (s->subs[i].policy) a_rls_free(s->subs[i].policy);
            s->subs[i].policy = NULL;
            s->subs[i].live = 0;
            return A_OK;
        }
    }
    return A_ERR_NOTFOUND;
}

/* the chained cdc hook: fan out each view's delta to its subscribers */
static int ws_cdc_hook(void* ctx, u64 view_id, u64 apply_index,
                       const AZSet* delta, u64 version){
    ARealtimeServer* s = (ARealtimeServer*)ctx;
    (void)apply_index;
    int rc = A_OK;
    /* item 49: the fanout reader pins the table — the traversal names
     * every live sub's conn; the pin holds the epoch still for its
     * duration (the hook fires from raft apply outside the pump today;
     * the pin makes the guarantee protocol rather than phase luck). */
    ws_pin(s);
    for (u32 i = 0; i < s->n_subs; i++){
        ARealtimeSub* sub = &s->subs[i];
        if (!sub->live || sub->view_id != view_id) continue;
        int r = sub_emit(sub, delta, version);
        if (r != A_OK && rc == A_OK) rc = r;
    }
    ws_unpin(s);
    return rc;
}

/* ====================== rooms / broadcast / presence ==================== */

static ARealtimeRoom* room_find(ARealtimeServer* s, const char* name, u32 len){
    for (u32 i = 0; i < s->n_rooms; i++)
        if ((u32)strlen(s->rooms[i].name) == len &&
            !memcmp(s->rooms[i].name, name, len))
            return &s->rooms[i];
    return NULL;
}

static ARealtimeRoom* room_get(ARealtimeServer* s, const char* name, u32 len){
    ARealtimeRoom* r = room_find(s, name, len);
    if (r) return r;
    if (s->n_rooms >= A_WS_MAX_ROOMS) return NULL;
    if (len >= A_NAME_MAX) return NULL;
    r = &s->rooms[s->n_rooms++];
    memset(r, 0, sizeof *r);
    memcpy(r->name, name, len);
    return r;
}

static int conn_in_room(ARealtimeRoom* r, u64 id, u32* slot){
    for (u32 i = 0; i < r->n_members; i++)
        if (r->members[i] == id){ if (slot) *slot = i; return 1; }
    return 0;
}

/* v2.1.2 (bug-hunt net-query-19): rooms were only ever CREATED — leave
 * and teardown removed members but an empty room stayed registered, so
 * 33 distinct room names permanently exhausted A_WS_MAX_ROOMS (joins to
 * EXISTING rooms kept working: a silent, partial death with no recovery
 * short of restart). A room with zero members and zero LIVE presence is
 * functionally empty — presence entries are only ever read through their
 * live flag, so compacted tombstones are unobservable — and is recycled
 * here. Swap-remove: the last room moves into the hole, so every conn's
 * rooms[] index that pointed at the moved slot is fixed up. */
static void rooms_sweep_empty(ARealtimeServer* s){
    u32 i = 0;
    while (i < s->n_rooms){
        ARealtimeRoom* r = &s->rooms[i];
        if (r->n_members){ i++; continue; }
        int live_pres = 0;
        for (u32 j = 0; j < r->n_pres; j++)
            if (r->pres[j].live){ live_pres = 1; break; }
        if (live_pres){ i++; continue; }
        u32 moved = s->n_rooms - 1;
        if (moved != i){
            s->rooms[i] = s->rooms[moved];
            for (u32 ci = 0; ci < s->n_conns; ci++){
                ARealtimeConn* cc = s->conns[ci];
                for (u32 t = 0; t < cc->n_rooms; t++)
                    if (cc->rooms[t] == moved) cc->rooms[t] = i;
            }
        }
        s->n_rooms--;      /* the moved-in room lands at i: re-check it */
    }
}

int a_realtime_room_join(ARealtimeServer* s, ARealtimeConn* c, const char* room){
    if (!s || !c || !room) return A_ERR_IO;
    u32 len = (u32)strlen(room);
    ARealtimeRoom* r = room_get(s, room, len);
    if (!r) return A_ERR_TOOBIG;
    /* v2.1.2 (bug-hunt net-query-20): the per-conn room index is a fixed
     * 8-entry list. The old code half-registered a 9th join — members[]
     * gained the id but the conn's index silently skipped it, so teardown
     * never reaped it: dead ids accumulated in the room until it
     * permanently rejected all joins. Reject loudly at the cap instead;
     * re-joining a room the conn already tracks stays idempotent. */
    int tracked = 0;
    for (u32 i = 0; i < c->n_rooms; i++)
        if (&s->rooms[c->rooms[i]] == r) tracked = 1;
    if (!tracked && c->n_rooms >= 8) return A_ERR_TOOBIG;
    if (!conn_in_room(r, c->id, NULL)){
        if (r->n_members >= A_WS_ROOM_MAX_MEM) return A_ERR_TOOBIG;
        r->members[r->n_members++] = c->id;
    }
    if (!tracked)
        c->rooms[c->n_rooms++] = (u32)(r - s->rooms);
    /* presence backfill: a conn that came up before joining covers its
     * joined rooms with its live entry */
    if (c->pres_on){
        int have = 0;
        for (u32 i = 0; i < r->n_pres; i++)
            if (r->pres[i].live && r->pres[i].owner == c->id &&
                r->pres[i].t == c->p_t && r->pres[i].u == c->p_u &&
                r->pres[i].e == c->p_e)
                have = 1;
        if (!have){
            if (r->n_pres >= A_WS_ROOM_MAX_PRES) return A_ERR_TOOBIG;
            r->pres[r->n_pres].tag = ++s->pres_tag;
            r->pres[r->n_pres].owner = c->id;
            r->pres[r->n_pres].t = c->p_t;
            r->pres[r->n_pres].u = c->p_u;
            r->pres[r->n_pres].e = c->p_e;
            r->pres[r->n_pres].live = 1;
            r->n_pres++;
        }
    }
    return A_OK;
}

int a_realtime_room_leave(ARealtimeServer* s, ARealtimeConn* c, const char* room){
    if (!s || !c || !room) return A_ERR_IO;
    u32 len = (u32)strlen(room);
    ARealtimeRoom* r = room_find(s, room, len);
    if (!r) return A_ERR_NOTFOUND;
    u32 slot;
    if (!conn_in_room(r, c->id, &slot)) return A_ERR_NOTFOUND;
    r->members[slot] = r->members[--r->n_members];
    for (u32 i = 0; i < c->n_rooms; i++){
        if (&s->rooms[c->rooms[i]] == r){
            c->rooms[i] = c->rooms[--c->n_rooms];
            break;
        }
    }
    rooms_sweep_empty(s);       /* recycle memberless, presence-dead rooms */
    return A_OK;
}

/* per-room ordered delivery to in-process members + UDP fanout */
static int ws_publish(ARealtimeServer* s, u64 from, const char* name, u32 nlen,
                      const char* data, u32 dlen, int skip_from){
    if (!s || !name) return A_ERR_IO;
    if (dlen >= 64u * 1024u) return A_ERR_TOOBIG;      /* header: < 64 KB */
    ARealtimeRoom* r = room_find(s, name, nlen);
    if (!r) return A_ERR_NOTFOUND;
    u64 seq = ++r->seq;

    SBuf b = {0};
    sb_str(&b, "{\"room\":");
    sb_jstr(&b, r->name, (u32)strlen(r->name));
    sb_str(&b, ",\"from\":");
    sb_u64(&b, from);
    sb_str(&b, ",\"seq\":");
    sb_u64(&b, seq);
    sb_str(&b, ",\"data\":");
    sb_jstr(&b, data, dlen);
    sb_str(&b, "}");

    int rc = A_OK;
    /* item 49: the delivery loop pins the table (it resolves every
     * room member's conn through s->conns mid-traversal). */
    ws_pin(s);
    for (u32 i = 0; i < r->n_members; i++){
        ARealtimeConn* m = NULL;
        for (u32 j = 0; j < s->n_conns; j++)
            if (s->conns[j]->id == r->members[i]){ m = s->conns[j]; break; }
        if (!m) continue;
        if (skip_from && m->id == from) continue;
        int e = conn_text(m, &b);
        if (e != A_OK && rc == A_OK) rc = e;
    }
    ws_unpin(s);
    free(b.p);
    if (rc != A_OK) return rc;

    /* cross-node fanout: best-effort datagram to every member id */
    u32 dg = 4 + 1 + 1 + 2 + nlen + 8 + 8 + 4 + dlen;
    u8* buf = (u8*)malloc(dg);
    if (!buf) return A_ERR_NOMEM;
    u32 o = 0;
    buf[o++] = 'A'; buf[o++] = 'W'; buf[o++] = 'S'; buf[o++] = 'B';
    buf[o++] = 1;                        /* version */
    buf[o++] = 0;                        /* rsvd */
    a_put_le16(buf + o, (u16)nlen); o += 2;
    memcpy(buf + o, name, nlen); o += nlen;
    a_put_le64(buf + o, from); o += 8;
    a_put_le64(buf + o, seq); o += 8;
    a_put_le32(buf + o, dlen); o += 4;
    if (dlen) memcpy(buf + o, data, dlen);
    for (u32 dst = 0; dst < A_MAX_NODES; dst++){
        if (dst == s->env->self_id) continue;
        (void)s->env->send(s->env, dst, buf, dg);   /* best effort */
    }
    free(buf);
    return A_OK;
}

int a_realtime_room_publish(ARealtimeServer* s, const char* room, const void* p, u32 n){
    if (!s || !room || (!p && n)) return A_ERR_IO;
    return ws_publish(s, 0, room, (u32)strlen(room), (const char*)p, n, 0);
}

/* v2.1.2 (bug-hunt net-query-24): OR-Set GC. The presence log was
 * append-only and n_pres NEVER decreased — every presence on/off or
 * join/leave cycle burned one of the 1024 tags permanently until the
 * room rejected ALL presence forever (A_ERR_TOOBIG with zero live
 * members). Compaction law: an element with no live tag left is
 * unobservable (presence_list and the join snapshot report live
 * elements only; the cluster-merge datagram consumer does not exist
 * yet), so a dead entry whose (t,u,e) has no live twin anywhere in
 * the room is dropped. Elements with a live twin tag stay — that live
 * tag IS the element. */
static void room_pres_compact(ARealtimeRoom* r){
    u32 i = 0;
    while (i < r->n_pres){
        if (r->pres[i].live){ i++; continue; }
        int live_twin = 0;
        for (u32 j = 0; j < r->n_pres && !live_twin; j++)
            if (r->pres[j].live && r->pres[j].t == r->pres[i].t &&
                r->pres[j].u == r->pres[i].u &&
                r->pres[j].e == r->pres[i].e)
                live_twin = 1;
        if (live_twin){ i++; continue; }
        r->pres[i] = r->pres[--r->n_pres];   /* swap-remove; re-check i */
    }
}

int a_realtime_presence_up(ARealtimeServer* s, ARealtimeConn* c, u64 tenant, u64 user, u64 eph){
    if (!s || !c) return A_ERR_IO;
    c->pres_on = 1;
    c->p_t = tenant;
    c->p_u = user;
    c->p_e = eph;
    int rc = A_OK;
    for (u32 i = 0; i < c->n_rooms; i++){
        ARealtimeRoom* r = &s->rooms[c->rooms[i]];
        int have = 0;
        for (u32 j = 0; j < r->n_pres; j++)
            if (r->pres[j].live && r->pres[j].owner == c->id &&
                r->pres[j].t == tenant && r->pres[j].u == user &&
                r->pres[j].e == eph)
                have = 1;
        if (have) continue;
        if (r->n_pres >= A_WS_ROOM_MAX_PRES){ rc = A_ERR_TOOBIG; continue; }
        r->pres[r->n_pres].tag = ++s->pres_tag;
        r->pres[r->n_pres].owner = c->id;
        r->pres[r->n_pres].t = tenant;
        r->pres[r->n_pres].u = user;
        r->pres[r->n_pres].e = eph;
        r->pres[r->n_pres].live = 1;
        r->n_pres++;
    }
    return rc;
}

int a_realtime_presence_down(ARealtimeServer* s, ARealtimeConn* c){
    if (!s || !c) return A_ERR_IO;
    for (u32 i = 0; i < c->n_rooms; i++){
        ARealtimeRoom* r = &s->rooms[c->rooms[i]];
        for (u32 j = 0; j < r->n_pres; j++)
            if (r->pres[j].owner == c->id) r->pres[j].live = 0;
        room_pres_compact(r);    /* OR-Set GC: reclaim fully-dead elements */
    }
    c->pres_on = 0;
    return A_OK;
}

int a_realtime_presence_list(ARealtimeServer* s, const char* room, ARealtimePresenceFn fn,
                       void* ctx){
    if (!s || !room || !fn) return A_ERR_IO;
    ARealtimeRoom* r = room_find(s, room, (u32)strlen(room));
    if (!r) return A_ERR_NOTFOUND;
    for (u32 i = 0; i < r->n_pres; i++){
        if (!r->pres[i].live) continue;
        /* OR-Set: an element is present iff ANY tag is live — report each
         * live element once */
        int seen = 0;
        for (u32 j = 0; j < i && !seen; j++)
            if (r->pres[j].live && r->pres[j].t == r->pres[i].t &&
                r->pres[j].u == r->pres[i].u && r->pres[j].e == r->pres[i].e)
                seen = 1;
        if (seen) continue;
        int rc = fn(ctx, r->pres[i].t, r->pres[i].u, r->pres[i].e);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ====================== conn teardown =================================== */

/* item 49: conn_free is now two halves. conn_unlink severs the conn
 * from every structure that names it (rooms, subs, the fd, the table)
 * and releases the parser + out buffers — after this the conn is
 * unreachable EXCEPT by an in-flight reader already holding its
 * pointer. conn_free parks the struct in the graveyard instead of
 * freeing: the physical free happens at ws_epoch_tick, two pump
 * passes later, under the pin/epoch protocol. Under ASan the parked
 * struct is POISONED — a premature touch is a sanitizer abort, the
 * enforcement of the lifetime law (see the EBR block above). */
static void conn_unlink(ARealtimeServer* s, ARealtimeConn* c){
    /* tombstone eviction on disconnect (frozen header) */
    (void)a_realtime_presence_down(s, c);
    for (u32 i = 0; i < c->n_rooms; i++){
        ARealtimeRoom* r = &s->rooms[c->rooms[i]];
        for (u32 j = 0; j < r->n_members; j++){
            if (r->members[j] == c->id){
                r->members[j] = r->members[--r->n_members];
                break;
            }
        }
    }
    for (u32 i = 0; i < s->n_subs; i++){
        if (s->subs[i].live && s->subs[i].conn == c){
            if (s->subs[i].policy) a_rls_free(s->subs[i].policy);
            s->subs[i].policy = NULL;
            s->subs[i].live = 0;
        }
    }
    if (c->fd >= 0) s->env->tcp_close(s->env, c->fd);
    a_realtime_parser_free(c->p);
    free(c->out);
    for (u32 i = 0; i < s->n_conns; i++){
        if (s->conns[i] == c){
            s->conns[i] = s->conns[--s->n_conns];
            break;
        }
    }
    /* v2.1.2 (bug-hunt net-query-19): the last member out recycles the
     * room (with the index fixups) so the room registry never wears
     * out. Runs after the conn left s->conns so no dead list is fixed. */
    rooms_sweep_empty(s);
}

static void conn_phys_free(ARealtimeConn* c){
    A_UNPOISON(c, sizeof *c);
    free(c);
}

static void conn_free(ARealtimeServer* s, ARealtimeConn* c){
    conn_unlink(s, c);
    /* EBR park: the graveyard is A_WS_MAX_CONNS deep and at most one
     * park per table slot can occur between drains (the tick drains at
     * every pump top), so the ring cannot overflow — no force-drain
     * path exists to get wrong. */
    s->grave[s->grave_n].c = c;
    s->grave[s->grave_n].birth = s->epoch;
    s->grave_n++;
    A_POISON(c, sizeof *c);
}

/* the quiescent-point tick: pump top, zero pins. Frees every parked
 * conn born two epochs ago or earlier — the classic EBR grace window,
 * degenerate-simplified for the single-threaded pump (the epoch
 * counter is the whole mechanism; when W6 item 56 takes the fanout
 * cross-thread, this drain is the point the protocol already
 * protects). */
static void ws_epoch_tick(ARealtimeServer* s){
    if (s->pins) return;               /* not quiescent: no advance */
    s->epoch++;
    for (u32 i = 0; i < s->grave_n; ){
        if (s->epoch >= s->grave[i].birth + 2){
            conn_phys_free(s->grave[i].c);
            s->grave[i] = s->grave[--s->grave_n];
        } else i++;
    }
}

/* teardown drain: the server is going away; every park releases now
 * (LSan's zero-leak verdict needs the frees). */
static void ws_grave_drain_all(ARealtimeServer* s){
    while (s->grave_n) conn_phys_free(s->grave[--s->grave_n].c);
}

/* ====================== wire dispatch =================================== */

/* flat-JSON scanners over the frame payload */
static int jkey(const u8* b, u32 n, const char* key,
                const u8** vs, u32* vl){
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    u32 pl = (u32)strlen(pat);
    /* v2.1.2 (bug-hunt net-query-22): i + pl == n is a legal position
     * (the quoted key occupying the payload's last pl bytes); all reads
     * past the pattern are guarded by j < n below. */
    for (u32 i = 0; i + pl <= n; i++){
        if (memcmp(b + i, pat, pl)) continue;
        u32 j = i + pl;
        while (j < n && (b[j] == ' ' || b[j] == ':')) j++;
        if (j >= n) return 0;
        if (b[j] == '"'){
            u32 s = ++j;
            while (j < n && b[j] != '"') j++;
            if (j >= n) return 0;
            *vs = b + s;
            *vl = j - s;
            return 1;
        }
        u32 s = j;
        while (j < n && b[j] != ',' && b[j] != '}' && b[j] != ' ') j++;
        if (j == s) return 0;
        *vs = b + s;
        *vl = j - s;
        return 1;
    }
    return 0;
}

static int jkey_u64(const u8* b, u32 n, const char* key, u64* out){
    const u8* v; u32 l;
    if (!jkey(b, n, key, &v, &l)) return A_ERR_NOTFOUND;
    if (l == 0 || l > 20) return A_ERR_CORRUPT;
    u64 x = 0;
    for (u32 i = 0; i < l; i++){
        if (v[i] < '0' || v[i] > '9') return A_ERR_CORRUPT;
        u64 d = (u64)(v[i] - '0');
        if (x > (A_U64_MAX - d) / 10) return A_ERR_CORRUPT;
        x = x * 10 + d;
    }
    *out = x;
    return A_OK;
}

/* the join snapshot reply */
static int reply_join_snapshot(ARealtimeServer* s, ARealtimeConn* c, ARealtimeRoom* r){
    SBuf b = {0};
    sb_str(&b, "{\"ok\":1,\"room\":");
    sb_jstr(&b, r->name, (u32)strlen(r->name));
    sb_str(&b, ",\"presence\":[");
    int first = 1;
    for (u32 i = 0; i < r->n_pres; i++){
        if (!r->pres[i].live) continue;
        int seen = 0;
        for (u32 j = 0; j < i && !seen; j++)
            if (r->pres[j].live && r->pres[j].t == r->pres[i].t &&
                r->pres[j].u == r->pres[i].u && r->pres[j].e == r->pres[i].e)
                seen = 1;
        if (seen) continue;
        if (!first) sb_str(&b, ",");
        first = 0;
        sb_str(&b, "[\"");
        sb_u64(&b, r->pres[i].t);
        sb_str(&b, "\",\"");
        sb_u64(&b, r->pres[i].u);
        sb_str(&b, "\",\"");
        sb_u64(&b, r->pres[i].e);
        sb_str(&b, "\"]");
    }
    sb_str(&b, "]}");
    int rc = conn_text(c, &b);
    free(b.p);
    (void)s;
    return rc;
}

/* One JSON op dispatch (the wire protocol in the header). Every handler
 * answers with a queued frame — acks first, replay streams after (the
 * subscribe law: the client meets its sub id before its first delta). */
static int wire_dispatch(ARealtimeServer* s, ARealtimeConn* c, const u8* b, u32 n){
    const u8* ov; u32 ol;
    if (!jkey(b, n, "op", &ov, &ol))
        return conn_reply_err(c, "no op");

    if (ol == 9 && !memcmp(ov, "subscribe", 9)){
        const u8* sql; u32 sl;
        if (!jkey(b, n, "sql", &sql, &sl))
            return conn_reply_err(c, "no sql");
        char* q = (char*)malloc(sl + 1);
        if (!q) return conn_reply_err(c, "oom");
        memcpy(q, sql, sl);
        q[sl] = 0;
        ARlsClaims cl = {0};
        u64 tmp;
        if (jkey_u64(b, n, "uid", &tmp) == A_OK) cl.uid = tmp;
        if (jkey_u64(b, n, "tenant", &tmp) == A_OK) cl.tenant_id = tmp;
        if (jkey_u64(b, n, "role", &tmp) == A_OK) cl.role = (u32)tmp;
        u64 cursor = 0;
        int have_cursor = (jkey_u64(b, n, "cursor", &cursor) == A_OK);
        u64 sid = 0;
        ARealtimeSub* sub = NULL;
        int rc = ws_subscribe_full(s, c, q, sl, cursor, have_cursor, &cl,
                                   &sid, &sub);
        free(q);
        if (rc != A_OK){
            char m[48];
            snprintf(m, sizeof m, "subscribe failed (rc=%d)", rc);
            return conn_reply_err(c, m);
        }
        SBuf o = {0};
        sb_str(&o, "{\"ok\":1,\"sub\":");
        sb_u64(&o, sid);
        sb_str(&o, "}");
        int r = conn_text(c, &o);
        free(o.p);
        if (r != A_OK) return r;
        /* ack FIRST, then the catch-up replay stream */
        if (have_cursor && sub)
            return ws_replay(s, sub, cursor);
        return A_OK;
    }
    if (ol == 11 && !memcmp(ov, "unsubscribe", 11)){
        u64 id = 0;
        if (jkey_u64(b, n, "id", &id) != A_OK ||
            a_realtime_unsubscribe(s, c, id) != A_OK)
            return conn_reply_err(c, "no such sub");
        return conn_reply(c, "{\"ok\":1}");
    }
    if (ol == 4 && !memcmp(ov, "join", 4)){
        const u8* rn; u32 rl;
        if (!jkey(b, n, "room", &rn, &rl) || rl >= A_NAME_MAX)
            return conn_reply_err(c, "bad room");
        char name[A_NAME_MAX];
        memcpy(name, rn, rl);
        name[rl] = 0;
        int rc = a_realtime_room_join(s, c, name);
        if (rc != A_OK) return conn_reply_err(c, "join failed");
        ARealtimeRoom* r = room_find(s, name, rl);
        return reply_join_snapshot(s, c, r);
    }
    if (ol == 5 && !memcmp(ov, "leave", 5)){
        const u8* rn; u32 rl;
        /* v2.1.2 (bug-hunt net-query-17): the length guard the join and
         * publish handlers carry — jkey's rl is bounded only by the
         * frame payload (up to 1MiB); without the check this memcpy
         * into char[96] was a remote stack smash, one text frame. */
        if (!jkey(b, n, "room", &rn, &rl) || rl >= A_NAME_MAX)
            return conn_reply_err(c, "bad room");
        char name[A_NAME_MAX];
        memcpy(name, rn, rl);
        name[rl] = 0;
        if (a_realtime_room_leave(s, c, name) != A_OK)
            return conn_reply_err(c, "not in room");
        return conn_reply(c, "{\"ok\":1}");
    }
    if (ol == 7 && !memcmp(ov, "publish", 7)){
        const u8* rn; u32 rl;
        const u8* data; u32 dl;
        if (!jkey(b, n, "room", &rn, &rl) || !jkey(b, n, "data", &data, &dl))
            return conn_reply_err(c, "bad publish");
        char name[A_NAME_MAX];
        if (rl >= A_NAME_MAX) return conn_reply_err(c, "bad room");
        memcpy(name, rn, rl);
        name[rl] = 0;
        int rc = ws_publish(s, c->id, name, rl, (const char*)data, dl, 1);
        if (rc != A_OK) return conn_reply_err(c, "publish failed");
        return conn_reply(c, "{\"ok\":1}");
    }
    if (ol == 8 && !memcmp(ov, "presence", 8)){
        u64 t = 0, u = 0, e = 0;
        if (jkey_u64(b, n, "t", &t) != A_OK ||
            jkey_u64(b, n, "u", &u) != A_OK ||
            jkey_u64(b, n, "e", &e) != A_OK)
            return conn_reply_err(c, "bad presence");
        if (a_realtime_presence_up(s, c, t, u, e) != A_OK)
            return conn_reply_err(c, "presence failed");
        return conn_reply(c, "{\"ok\":1}");
    }
    if (ol == 12 && !memcmp(ov, "presence_off", 12)){
        (void)a_realtime_presence_down(s, c);
        return conn_reply(c, "{\"ok\":1}");
    }
    if (ol == 13 && !memcmp(ov, "presence_list", 13)){
        const u8* rn; u32 rl;
        /* v2.1.2 (bug-hunt net-query-18): same guard as join/publish/
         * leave — presence_list had the same unbounded memcpy into
         * char[96]. */
        if (!jkey(b, n, "room", &rn, &rl) || rl >= A_NAME_MAX)
            return conn_reply_err(c, "bad room");
        char name[A_NAME_MAX];
        memcpy(name, rn, rl);
        name[rl] = 0;
        ARealtimeRoom* r = room_find(s, name, rl);
        if (!r) return conn_reply_err(c, "no room");
        return reply_join_snapshot(s, c, r);
    }
    (void)s;
    return conn_reply_err(c, "unknown op");
}

static int conn_frame(ARealtimeServer* s, ARealtimeConn* c, const ARealtimeFrame* f){
    switch (f->opcode){
        case 0x1:{
            int rc = wire_dispatch(s, c, f->payload, f->payload_len);
            if (rc != A_OK) c->dead = 1;
            return rc;
        }
        case 0x2:
            return A_ERR_CORRUPT;        /* unsupported data */
        case 0x8:{
            /* close handshake: echo the peer's code (or 1000) */
            u16 code = 1000;
            if (f->payload_len == 1){
                /* v2.1.2 (bug-hunt net-query-23): RFC 6455 §5.5.1 — a
                 * 1-byte close body is a framing error: the endpoint MUST
                 * fail the connection (1002), not complete a clean close.
                 * The old code treated it like an empty body. */
                code = 1002;
            } else if (f->payload_len >= 2){
                code = (u16)(((u16)f->payload[0] << 8) | f->payload[1]);
                if (code < 1000 || code == 1004 || code == 1005 ||
                    code == 1006 || (code >= 1016 && code <= 2999))
                    code = 1002;         /* protocol error codes */
            }
            u8 cf[128];
            u32 n = a_realtime_close_frame(code, NULL, cf, sizeof cf);
            if (n != (u32)A_ERR_TOOBIG && n != (u32)A_ERR_IO &&
                conn_reserve(c, n))
                { memcpy(c->out + c->olen, cf, n); c->olen += n; }
            c->closing = 1;
            return A_OK;
        }
        case 0x9:{
            /* ping -> pong with the same payload (<= 125) */
            u8 pf[1 + 8 + 125];
            u32 n = a_realtime_frame(0xA, f->payload, f->payload_len, pf, sizeof pf);
            if (n == (u32)A_ERR_TOOBIG || n == (u32)A_ERR_IO)
                return A_ERR_CORRUPT;
            if (!conn_reserve(c, n)) return A_ERR_NOMEM;
            memcpy(c->out + c->olen, pf, n);
            c->olen += n;
            return A_OK;
        }
        default:
            return A_OK;                 /* pong: ignore */
    }
}

/* ====================== the pump ======================================== */

static void conn_flush(ARealtimeServer* s, ARealtimeConn* c){
    (void)s;
    if (c->fd < 0) return;               /* offline test conn */
    while (c->olen){
        ssize_t r = send(c->fd, c->out, c->olen, MSG_NOSIGNAL);
        if (r < 0){
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return;
            c->dead = 1;
            return;
        }
        memmove(c->out, c->out + r, c->olen - (u32)r);
        c->olen -= (u32)r;
    }
}

/* The companion pump (http's pump hook): read+dispatch pass, flush
 * pass, backwards reap pass — the same three-phase shape http.c's sweep
 * uses, with the closing-handshake rule (a closing conn flushes its
 * close frame, then dies) instead of keep-alive.
 *
 * 0.0.2 item 56 — THE EVENT-LOOP REWORK: the alpha polled every conn's
 * fd one poll() per conn (4096 syscalls per pump at the new cap); the
 * pump now builds ONE pollfd array and polls ONCE, then reads the
 * ready set. The per-conn 8-iteration drain cap stays (one greedy
 * client still cannot starve the pump past its own socket). */
static void ws_pump(void* ctx){
    ARealtimeServer* s = (ARealtimeServer*)ctx;
    u8 buf[16384];

    /* item 49: the quiescent point — epoch advance + graveyard drain
     * happen HERE, before this pass takes its own reader pin, with
     * zero pins held (a reaped conn from the previous pass is two
     * epochs stale at worst by now; the drain is O(grave)). */
    ws_epoch_tick(s);
    ws_pin(s);

    /* pass 1: ONE poll over every live conn, then read the ready set */
    static struct pollfd pfds[A_WS_MAX_CONNS];
    static ARealtimeConn* cwho[A_WS_MAX_CONNS];
    u32 np = 0;
    for (u32 i = 0; i < s->n_conns; i++){
        ARealtimeConn* c = s->conns[i];
        if (c->fd < 0 || c->dead || c->closing) continue;
        pfds[np].fd = c->fd;
        pfds[np].events = POLLIN;
        pfds[np].revents = 0;
        cwho[np] = c;
        np++;
    }
    if (np && poll(pfds, (nfds_t)np, 0) <= 0)
        np = 0;                       /* nothing ready: skip to flush */
    for (u32 pi = 0; pi < np; pi++){
        ARealtimeConn* c = cwho[pi];
        if (c->fd < 0 || c->dead || c->closing) continue;
        if (!(pfds[pi].revents & POLLIN)){
            if (pfds[pi].revents & (POLLERR | POLLHUP)) c->dead = 1;
            continue;
        }
        for (int iter = 0; iter < 8; iter++){
            struct pollfd pf1 = { c->fd, POLLIN, 0 };
            if (poll(&pf1, 1, 0) <= 0) break;
            int r = s->env->tcp_read(s->env, c->fd, buf, sizeof buf);
            if (r == 0){ c->dead = 1; break; }
            if (r < 0){
                struct pollfd p2 = { c->fd, POLLERR | POLLHUP, 0 };
                poll(&p2, 1, 0);
                if (p2.revents) c->dead = 1;
                break;
            }
            ARealtimeFrame f;
            int rc = a_realtime_parse(c->p, buf, (u32)r, &f);
            for (;;){
                if (rc == 1){
                    int dr = conn_frame(s, c, &f);
                    free(f.payload);
                    if (c->dead || c->closing) break;
                    if (dr != A_OK){
                        /* protocol-level failure: close 1002 */
                        u8 cf[128];
                        u32 n = a_realtime_close_frame(1002, NULL, cf, sizeof cf);
                        if (n != (u32)A_ERR_TOOBIG && conn_reserve(c, n)){
                            memcpy(c->out + c->olen, cf, n);
                            c->olen += n;
                        }
                        c->closing = 1;
                        break;
                    }
                    rc = a_realtime_parse(c->p, NULL, 0, &f);
                } else {
                    if (rc < 0){
                        u8 cf[128];
                        u32 n = a_realtime_close_frame(1002, NULL, cf, sizeof cf);
                        if (n != (u32)A_ERR_TOOBIG && conn_reserve(c, n)){
                            memcpy(c->out + c->olen, cf, n);
                            c->olen += n;
                        }
                        c->closing = 1;
                    }
                    break;
                }
            }
            if (c->dead || c->closing) break;
        }
    }
    /* pass 2: flush */
    for (u32 i = 0; i < s->n_conns; i++)
        conn_flush(s, s->conns[i]);
    /* pass 3: reap */
    for (u32 i = s->n_conns; i > 0; i--){
        ARealtimeConn* c = s->conns[i - 1];
        if (c->dead || (c->closing && !c->olen)) conn_free(s, c);
    }
    ws_unpin(s);                      /* item 49: pass over, quiescent */
}

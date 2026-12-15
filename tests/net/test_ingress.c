/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_ingress.c — v2.1.2 wave 5B: the parser-hardening ingress battery.
 * Standalone main; seed via argv[1] (default fixed).
 *
 * Every regression test here is a catalog trigger condition, verbatim:
 * forged, truncated, oversized or adversarial input at the exact boundary
 * each bug-hunt entry named. Sections:
 *
 *   1. HTTP parser (pure): the head-cap accounting fix (net-query-12 —
 *      POSTs whose head+body share one segment, pipelined keep-alive,
 *      oversized heads, newline-less floods), case-insensitive header
 *      semantics (-13), the accumulator bound (-14), the body/head caps,
 *      split feeds at every boundary, chunked bodies.
 *   2. pgwire parser (pure): framing boundaries, garbage lengths, error
 *      latching, the u32-wrap/backlog-cap fix (net-query-01), fuzz.
 *   3. WS frame codec (pure): masking/RSV/control rules, fragmentation,
 *      the raw-accumulator bound (class-law audit), close-frame goldens.
 *   4. sync hooks over a live cdc: the log_free UAF (net-query-25), the
 *      hook_add side-effect order (-28), the full-log loud failure (-27),
 *      advance delivery.
 *   5. Single-node raft fixture, then:
 *      - the WebSocket-takeover body leak (net-query-16) end-to-end
 *      - the 1-byte close frame -> 1002 (net-query-23) over loopback
 *      - room registry recycle (-19), the 9th-join cap (-20), presence
 *        OR-Set compaction (-24)
 *      - pgwire session over a socketpair: Bind format-count mismatch
 *        (-02), repeated-$n substitution (-03), COPY 20-digit key (-05),
 *        NOTIFY cap escape (-06), 1-column COPY TO (-07), catalog LIMIT
 *        wrap (-09), the RowDescription cache still hits (-11)
 *      - sync push stride wrap (net-query-26)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "cdc.h"
#include "sync.h"
#include "http.h"
#include "ws_realtime.h"
#include "pgwire.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

/* ---- non-frozen internal surfaces this battery drives ---- */
extern int  a_httpx_set_upgrade(AHttpServer*, int (*fn)(void*, int, const AHttpReq*), void*);
extern u64  g_pgwire_rd_hits, g_pgwire_rd_misses;
extern u64  g_sync_log_dropped;
typedef int (*ASyncHookFnT)(void*, u64, u64, const AZSet*, u64);
extern int  a_sync_hook_hook_add(ACdc*, ASyncHookFnT, void*);
extern int  a_sync_hook_hook_del(ASyncHookFnT, void*);
extern u64  a_sync_hook_log_head(ACdc*);
extern void a_sync_hook_log_free(ACdc*);
extern void a_sync_hook_hooks_reset(void);
extern ARealtimeConn* a_realtime_conn_test_conn(ARealtimeServer*);
extern u32 a_realtime_conn_conn_out(ARealtimeConn*, u8*, u32);
extern int  a_realtime_room_leave(ARealtimeServer*, ARealtimeConn*, const char*);
extern u64  a_sql_band(u64 table_id);

static u64 g_seed = 0x5B5B;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 1. HTTP parser (pure) ============================ */

/* feed a whole string; returns parser rc */
static int http_str(AHttpParser* p, const char* s, AHttpReq* out){
    return a_http_parse(p, (const u8*)s, (u32)strlen(s), out);
}

static int t_http_post_one_segment(void){
    /* net-query-12: 200-byte head + 9000-byte body in ONE TCP segment
     * used to enter ST_LINE with alen ~9.2KB > HEAD_MAX and die with
     * TOOBIG/400 — the advertised 16 MiB body cap was unreachable for
     * single-shot bodies. Must parse. */
    AHttpParser* p = a_http_parser_new();
    CK(p != NULL, "parser_new");
    AHttpReq r;
    char head[256];
    int hn = snprintf(head, sizeof head,
                      "POST /t/1 HTTP/1.1\r\nHost: x\r\n"
                      "Content-Length: 9000\r\n\r\n");
    CK(hn > 0 && hn < 250, "head built");
    u8* buf = (u8*)malloc((size_t)hn + 9000);
    CK(buf != NULL, "alloc");
    memcpy(buf, head, (size_t)hn);
    memset(buf + hn, 'A', 9000);
    int rc = a_http_parse(p, buf, (u32)hn + 9000, &r);
    CK(rc == 1, "single-segment POST parsed (rc=%d)", rc);
    CK(r.body_len == 9000, "body length %u", r.body_len);
    CK(r.method == 1, "method POST");
    free(r.body);
    /* the very same parser keeps serving (no reset poison) */
    rc = http_str(p, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", &r);
    CK(rc == 1, "keep-alive follow-up parsed");
    free(r.body);
    free(buf);
    a_http_parser_free(p);
    SEC("http: POST head+body one segment parses (net-query-12)");
}

static int t_http_pipelined_pair(void){
    /* net-query-12 consequence 2: pipelined keep-alive — the second
     * request's ST_LINE saw the FIRST request's bytes against the head
     * cap. Two ~5KB requests back-to-back must both parse. */
    AHttpParser* p = a_http_parser_new();
    AHttpReq r;
    char head[128];
    int hn = snprintf(head, sizeof head,
                      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n");
    u32 one = (u32)hn + 5000;
    u8* buf = (u8*)malloc(2 * (size_t)one);
    CK(buf != NULL, "alloc");
    for (int i = 0; i < 2; i++){
        memcpy(buf + (size_t)i * one, head, (size_t)hn);
        memset(buf + (size_t)i * one + hn, 'B', 5000);
    }
    int rc = a_http_parse(p, buf, 2 * one, &r);
    CK(rc == 1, "first request parsed");
    CK(r.body_len == 5000, "first body");
    free(r.body);
    rc = a_http_parse(p, NULL, 0, &r);
    CK(rc == 1, "pipelined second request parsed (rc=%d)", rc);
    CK(r.body_len == 5000, "second body");
    free(r.body);
    rc = a_http_parse(p, NULL, 0, &r);
    CK(rc == 0, "buffer drained");
    free(buf);
    a_http_parser_free(p);
    SEC("http: pipelined keep-alive pair parses (net-query-12)");
}

static int t_http_head_caps(void){
    /* the head cap must STILL be enforced — against the head's own bytes
     * (net-query-12 fix) and against newline-less floods. */
    AHttpParser* p = a_http_parser_new();
    AHttpReq r;
    /* a real oversized head: 9 KB of header lines */
    u8* big = (u8*)malloc(9200);
    CK(big != NULL, "alloc");
    memcpy(big, "GET / HTTP/1.1\r\nHost: x\r\n", 25);   /* exactly 25, no NUL */
    u32 o = 25;
    while (o < 9100){
        int w = snprintf((char*)big + o, 60, "X-Pad-%u: 0123456789012345678901234567\r\n", o);
        o += (u32)w;
    }
    memcpy(big + o, "\r\n", 2);
    int rc = a_http_parse(p, big, o + 2, &r);
    CK(rc == A_ERR_TOOBIG, "oversized head refused (rc=%d)", rc);
    /* newline-less flood: 9 KB with no terminator */
    memset(big, 'C', 9200);
    memcpy(big, "GET / HTTP/1.1\r", 15);
    rc = a_http_parse(p, big, 9200, &r);
    CK(rc == A_ERR_TOOBIG, "newline-less flood refused (rc=%d)", rc);
    free(big);
    a_http_parser_free(p);
    SEC("http: head cap enforced on head bytes and floods");
}

static int t_http_header_case(void){
    /* net-query-13: field names are case-insensitive (RFC 7230 §3.2).
     * Lowercase content-length/host/transfer-encoding must be honored;
     * HTTP/1.1 without any Host must still be refused. */
    AHttpParser* p = a_http_parser_new();
    AHttpReq r;
    int rc = http_str(p, "POST /t HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nbody", &r);
    CK(rc == 1, "lowercase host+content-length accepted (rc=%d)", rc);
    CK(r.body_len == 4, "lowercase CL honored: body %u", r.body_len);
    CK(r.body && !memcmp(r.body, "body", 4), "body bytes");
    free(r.body);
    /* lowercase chunked */
    rc = http_str(p, "POST /t HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n"
                     "\r\n4\r\nabcd\r\n0\r\n\r\n", &r);
    CK(rc == 1, "lowercase transfer-encoding accepted (rc=%d)", rc);
    CK(r.chunked == 1 && r.body_len == 4, "chunked body decoded");
    free(r.body);
    /* no Host at all on 1.1: still a protocol error */
    rc = http_str(p, "GET / HTTP/1.1\r\n\r\n", &r);
    CK(rc == A_ERR_CORRUPT, "missing Host still refused (rc=%d)", rc);
    /* duplicate mismatched Content-Length: smuggling guard intact */
    rc = http_str(p, "POST /t HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n"
                     "content-length: 5\r\n\r\nbody!", &r);
    CK(rc == A_ERR_CORRUPT, "mismatched duplicate CL refused (rc=%d)", rc);
    a_http_parser_free(p);
    SEC("http: case-insensitive headers (net-query-13), Host/CL guards intact");
}

static int t_http_acc_bound(void){
    /* net-query-14: the accumulator doubling was a u32 that wrapped to 0
     * past 2^31 (infinite loop). The bound is now loud: a feed past
     * HEAD_MAX + 2*BODY_MAX is refused, no hang. (The wrap itself needs
     * a 2 GiB feed — the bound fires first, which is the fix.) */
    AHttpParser* p = a_http_parser_new();
    AHttpReq r;
    size_t n = 8192 + 2 * (size_t)(16u << 20) + 1024;
    u8* buf = (u8*)malloc(n);
    CK(buf != NULL, "alloc %zu", n);
    memset(buf, 'D', n);
    int rc = a_http_parse(p, buf, (u32)n, &r);
    CK(rc == A_ERR_TOOBIG, "giant feed refused loudly (rc=%d)", rc);
    free(buf);
    a_http_parser_free(p);
    SEC("http: accumulator bound refuses loud instead of hanging (net-query-14)");
}

static int t_http_split_feeds(void){
    /* byte-at-a-time and mid-header splits never regress */
    AHttpParser* p = a_http_parser_new();
    AHttpReq r;
    const char* req =
        "POST /x?q=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n0123456789";
    u32 len = (u32)strlen(req);
    int rc = 0;
    for (u32 i = 0; i < len; i++){
        rc = a_http_parse(p, (const u8*)req + i, 1, &r);
        if (rc == 1) break;
        CK(rc == 0, "split feed rc=%d at %u", rc, i);
    }
    CK(rc == 1, "byte-split request completes");
    CK(r.body_len == 10 && !memcmp(r.body, "0123456789", 10), "body intact");
    free(r.body);
    a_http_parser_free(p);
    SEC("http: split feeds at every boundary");
}

/* ===================== 2. pgwire parser (pure) ========================= */

static u32 pg_tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
    return 4;
}

static int t_pgwire_framing(void){
    APgwireParser* ps = a_pgwire_parser_new();
    CK(ps != NULL, "parser_new");
    APgwireMsg m;

    /* startup split across feeds */
    u8 su[64];
    u32 sl = 0;
    memcpy(su + sl, "user\0bob\0\0", 11); sl += 11;
    u8 frame[72];
    u32 fl = 8;                              /* len(4) + ver(4) */
    memcpy(frame + fl, su, sl); fl += sl;    /* params */
    pg_tb32(frame, fl);                      /* total length */
    pg_tb32(frame + 4, 196608);              /* protocol 3.0 */
    int rc = 0;
    for (u32 i = 0; i < fl && rc != 1; i++)
        rc = a_pgwire_parse(ps, frame + i, 1, &m);
    CK(rc == 1, "startup split-parses");
    CK(m.type == 1 /* PG_T_STARTUP */ , "startup type %u", m.type);
    CK(m.len == sl + 4, "startup body (ver + params)");
    free(m.body);

    /* garbage: a fresh parser waits for 8 bytes of startup */
    APgwireParser* ps2 = a_pgwire_parser_new();
    rc = a_pgwire_parse(ps2, (const u8*)"1234567", 7, &m);
    CK(rc == 0, "short startup waits");
    a_pgwire_parser_reset(ps2);            /* drop the partial bytes */
    u8 bad[8]; pg_tb32(bad, 6); pg_tb32(bad + 4, 196608);
    rc = a_pgwire_parse(ps2, bad, 8, &m);
    CK(rc == A_ERR_CORRUPT, "startup len<8 refused (rc=%d)", rc);
    a_pgwire_parser_free(ps2);

    /* error latch (tagged phase): mlen < 4 latches until reset */
    u8 tg[8] = { 'Q', 0, 0, 0, 3, 0, 0, 0 };
    rc = a_pgwire_parse(ps, tg, 8, &m);
    CK(rc == A_ERR_CORRUPT, "mlen<4 refused (rc=%d)", rc);
    u8 good[10] = { 'S', 0, 0, 0, 4, 0, 0, 0, 0, 0 };
    rc = a_pgwire_parse(ps, good, 10, &m);
    CK(rc < 0, "latched error sticks");
    a_pgwire_parser_reset(ps);
    /* reset also drops to phase 0: a fresh startup proves the latch is gone */
    rc = a_pgwire_parse(ps, frame, fl, &m);
    CK(rc == 1, "reset clears latch");
    free(m.body);

    /* mlen-4 > 64 MB: loud TOOBIG (5-byte forged header) */
    u8 toobig[5] = { 'Q', 0xFF, 0xFF, 0xFF, 0xFF };
    rc = a_pgwire_parse(ps, toobig, 5, &m);
    CK(rc == A_ERR_TOOBIG, "mlen>64MB refused (rc=%d)", rc);
    a_pgwire_parser_reset(ps);
    rc = a_pgwire_parse(ps, frame, fl, &m);   /* back to the tagged phase */
    CK(rc == 1, "re-startup after reset");
    free(m.body);
    /* two messages in one feed */
    u8 two[16] = { 'S', 0,0,0,4,  'H', 0,0,0,4, 0,0,0,0, 0,0 };
    rc = a_pgwire_parse(ps, two, 16, &m);
    CK(rc == 1 && m.type == 'S', "first of two");
    free(m.body);
    rc = a_pgwire_parse(ps, NULL, 0, &m);
    CK(rc == 1 && m.type == 'H', "second of two");
    free(m.body);
    a_pgwire_parser_free(ps);
    SEC("pgwire: framing boundaries, garbage lengths, error latch");
}

static int t_pgwire_backlog_cap(void){
    /* net-query-01: pg_grow's u32 math wrapped/hung on wrap-class feeds.
     * The bound is now loud: an incomplete max-size message buffered past
     * 2*MAX_MSG is refused TOOBIG (the 2^31 doubling wrap fires later,
     * so the cap is what a fuzzer reaches first — and it is checked in
     * u64, so no wrap path exists at all). */
    APgwireParser* ps = a_pgwire_parser_new();
    CK(ps != NULL, "parser_new");
    APgwireMsg m;
    u8 su[24];
    u32 fl = 8;
    memcpy(su + fl, "user\0a\0\0", 8); fl += 8;
    pg_tb32(su, fl);
    pg_tb32(su + 4, 196608);
    int rc = a_pgwire_parse(ps, su, fl, &m);
    CK(rc == 1, "startup");
    free(m.body);
    /* two whole max-size messages in ONE feed (134,217,738 = just under
     * the 2*MAX_MSG+64 cap): accepted, first message delivered. The
     * parser consumes one message per call, so the backlog only grows
     * when a single feed stages several whole messages. */
    size_t one = 1 + 4 + (size_t)(64u << 20);
    u8* two = (u8*)malloc(2 * one);
    CK(two != NULL, "alloc %zu", 2 * one);
    for (u32 i = 0; i < 2; i++){
        u8* q = two + (size_t)i * one;
        q[0] = 'd';
        pg_tb32(q + 1, 4 + (64u << 20));
        memset(q + 5, 'e', one - 5);
    }
    rc = a_pgwire_parse(ps, two, (u32)(2 * one), &m);
    CK(rc == 1 && m.type == 'd', "legal 128 MB backlog accepted (rc=%d)", rc);
    free(m.body);
    rc = a_pgwire_parse(ps, NULL, 0, &m);
    CK(rc == 1 && m.type == 'd', "second message drains");
    free(m.body);
    free(two);
    /* three whole messages in one feed: past the cap, refused loud */
    u8* three = (u8*)malloc(3 * one);
    CK(three != NULL, "alloc %zu", 3 * one);
    for (u32 i = 0; i < 3; i++){
        u8* q = three + (size_t)i * one;
        q[0] = 'd';
        pg_tb32(q + 1, 4 + (64u << 20));
        memset(q + 5, 'e', one - 5);
    }
    rc = a_pgwire_parse(ps, three, (u32)(3 * one), &m);
    CK(rc == A_ERR_TOOBIG, "backlog past 2*MAX_MSG refused loud (rc=%d)", rc);
    free(three);
    a_pgwire_parser_free(ps);
    SEC("pgwire: backlog bound refuses loud (net-query-01)");
}

static int t_pgwire_fuzz(void){
    /* seeded random-byte fuzz through the pure parser (the wave-4
     * fuzzer's shape, seconds-scale): never crashes, never hangs; every
     * rc is 0/1/negative-per-contract. */
    APgwireParser* ps = a_pgwire_parser_new();
    ARng rng = a_rng_seed(g_seed ^ 0xF00D, 0xBEEF);
    APgwireMsg m;
    u32 delivered = 0, errs = 0;
    for (u32 i = 0; i < 20000; i++){
        u8 buf[64];
        u32 n = 1 + (u32)(a_rng_next(&rng) % sizeof buf);
        for (u32 j = 0; j < n; j++) buf[j] = (u8)a_rng_next(&rng);
        int rc = a_pgwire_parse(ps, buf, n, &m);
        if (rc == 1){ delivered++; free(m.body); }
        else if (rc < 0) errs++;
        if ((i & 1023) == 1023) a_pgwire_parser_reset(ps);
    }
    CK(delivered + errs > 0, "fuzz exercised paths (d=%u e=%u)", delivered, errs);
    a_pgwire_parser_free(ps);
    SEC("pgwire: 20k-frame seeded fuzz, no crash no hang");
}

/* ===================== 3. WS frame codec (pure) ======================== */

static int t_ws_codec_rules(void){
    ARealtimeParser* p = a_realtime_parser_new();
    CK(p != NULL, "parser_new");
    ARealtimeFrame f;
    u8 mask[4] = { 0x11, 0x22, 0x33, 0x44 };

    /* masked single text frame */
    u8 fr[2 + 4 + 5];
    fr[0] = 0x81; fr[1] = (u8)(0x80 | 5);
    memcpy(fr + 2, mask, 4);
    const char* txt = "hello";
    for (int i = 0; i < 5; i++) fr[6 + i] = (u8)(txt[i] ^ mask[i & 3]);
    int rc = a_realtime_parse(p, fr, sizeof fr, &f);
    CK(rc == 1, "text frame");
    CK(f.payload_len == 5 && !memcmp(f.payload, "hello", 5), "unmasked payload");
    free(f.payload);

    /* unmasked client frame: protocol error */
    u8 um[2] = { 0x81, 0x05 };
    rc = a_realtime_parse(p, um, 2, &f);
    CK(rc == A_ERR_CORRUPT, "unmasked refused (rc=%d)", rc);
    a_realtime_parser_reset(p);

    /* RSV bits set: error */
    u8 rv[6] = { 0xC1, 0x80, 1, 2, 3, 4 };
    rc = a_realtime_parse(p, rv, 6, &f);
    CK(rc == A_ERR_CORRUPT, "RSV refused (rc=%d)", rc);
    a_realtime_parser_reset(p);

    /* control frame with 126-byte payload: error */
    u8 cf[2] = { 0x88, 0x80 | 126 };
    rc = a_realtime_parse(p, cf, 2, &f);
    CK(rc == A_ERR_CORRUPT, "control len>125 refused (rc=%d)", rc);
    a_realtime_parser_reset(p);

    /* 64-bit length with the high bit set: error */
    u8 lf[10] = { 0x81, 0x80 | 127 };
    lf[2] = 0x80;
    rc = a_realtime_parse(p, lf, 10, &f);
    CK(rc == A_ERR_CORRUPT, "len>=2^63 refused (rc=%d)", rc);
    a_realtime_parser_reset(p);

    /* 64-bit length above A_WS_MAX_PAYLOAD: error */
    u8 lf2[10] = { 0x81, 0x80 | 127 };
    lf2[6] = 0x10;   /* 2^32*16 = way over 1 MiB */
    rc = a_realtime_parse(p, lf2, 10, &f);
    CK(rc == A_ERR_CORRUPT, "len>1MiB refused (rc=%d)", rc);
    a_realtime_parser_free(p);
    SEC("ws: codec rules (mask, RSV, control caps, 64-bit lengths)");
}

static int t_ws_fragmentation(void){
    ARealtimeParser* p = a_realtime_parser_new();
    ARealtimeFrame f;
    u8 m0[4] = { 0, 0, 0, 0 };
    /* "AB", "CD" fragments then a 0-length FIN continuation carrying
     * nothing — reassembles to "ABCD"... build: fin=0 op=1 "AB";
     * fin=0 op=0 "CD"; fin=1 op=0 (empty) */
    u8 f1[2 + 4 + 2] = { 0x01, 0x80 | 2 };
    memcpy(f1 + 2, m0, 4);
    f1[6] = 'A'; f1[7] = 'B';
    u8 f2[2 + 4 + 2] = { 0x00, 0x80 | 2 };
    memcpy(f2 + 2, m0, 4);
    f2[6] = 'C'; f2[7] = 'D';
    u8 f3[2 + 4] = { 0x80, 0x80 };
    memcpy(f3 + 2, m0, 4);
    int rc = a_realtime_parse(p, f1, sizeof f1, &f);
    CK(rc == 0, "fragment 1 accepted (rc=%d)", rc);
    rc = a_realtime_parse(p, f2, sizeof f2, &f);
    CK(rc == 0, "fragment 2 accepted");
    rc = a_realtime_parse(p, f3, sizeof f3, &f);
    CK(rc == 1, "message completes");
    CK(f.payload_len == 4 && !memcmp(f.payload, "ABCD", 4), "reassembled");
    free(f.payload);
    a_realtime_parser_free(p);
    SEC("ws: fragmented reassembly across feeds");
}

static int t_ws_acc_bound(void){
    /* class-law audit: the raw accumulator's u32 alen+n wrapped on a
     * single giant feed; the bound now refuses loud (no hang, no wrap). */
    ARealtimeParser* p = a_realtime_parser_new();
    CK(p != NULL, "parser_new");
    ARealtimeFrame f;
    size_t n = 2u * (1u << 20) + 128;      /* > A_WS_ACC_MAX */
    u8* buf = (u8*)malloc(n);
    CK(buf != NULL, "alloc %zu", n);
    memset(buf, 0x81, n);                   /* junk; the bound fires first */
    int rc = a_realtime_parse(p, buf, (u32)n, &f);
    CK(rc == A_ERR_NOMEM, "giant feed refused loud (rc=%d)", rc);
    free(buf);
    a_realtime_parser_free(p);
    SEC("ws: accumulator bound refuses loud (audit)");
}

static int t_ws_close_golden(void){
    /* a_realtime_close_frame(1002) -> 88 02 03 EA (the 1-byte-close
     * reply contract, net-query-23) */
    u8 cf[8];
    u32 n = a_realtime_close_frame(1002, NULL, cf, sizeof cf);
    CK(n == 4, "close frame len %u", n);
    CK(cf[0] == 0x88 && cf[1] == 0x02 && cf[2] == 0x03 && cf[3] == 0xEA,
       "close(1002) golden bytes");
    n = a_realtime_close_frame(1000, NULL, cf, sizeof cf);
    CK(n == 4 && cf[2] == 0x03 && cf[3] == 0xE8, "close(1000) golden bytes");
    SEC("ws: close-frame golden bytes");
}

/* ===================== fixture: single-node raft ======================== */

static AEnv*   g_env;
static ANode*  g_node;
static ACatalog* g_cat;
static ACdc*   g_cdc;
static u64     g_ctnow;
static u64     g_tid;      /* 2-col table "ing" */
static u64     g_tid1;     /* 1-col table "one" */
static u64     g_submit_req;

static void fx_step(void){
    g_ctnow += 2000;
    g_env->now_us = g_ctnow;
    a_node_tick(g_node);
}
static int fx_is_leader(void){ return a_node_is_leader_of(g_node, 0); }
static int fx_pump_until(int (*cond)(void), u32 max_steps){
    for (u32 i = 0; i < max_steps; i++){
        if (cond()) return 0;
        fx_step();
    }
    return cond() ? 0 : -1;
}

static void fx_mkdef(ATableDef* d, const char* name, u32 ncols){
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = ncols;
    d->nkeycols = 1;
    snprintf(d->cols[0].name, 32, "k");
    d->cols[0].type = A_COL_U64;
    if (ncols > 1){
        snprintf(d->cols[1].name, 32, "v");
        d->cols[1].type = A_COL_U64;
    }
}

static int fx_setup(void){
    g_env = a_env_sim_new(0x1A7, 400);
    CK(g_env != NULL, "sim env");
    g_env->self_id = 0;
    g_ctnow = 0;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    g_node = a_node_open(g_env, "/ingnode", &cc);
    CK(g_node != NULL, "node open");
    CK(fx_pump_until(fx_is_leader, 2000) == 0, "single node elected itself");
    g_cat = a_catalog_open(g_node);
    CK(g_cat != NULL, "catalog open");
    g_cdc = a_cdc_open(g_node, g_cat);
    CK(g_cdc != NULL, "cdc open");

    ATableDef d;
    fx_mkdef(&d, "ing", 2);
    CK(a_catalog_create_table(g_cat, &d, &g_tid) == A_OK, "create ing");
    fx_mkdef(&d, "one", 1);
    CK(a_catalog_create_table(g_cat, &d, &g_tid1) == A_OK, "create one");
    return 0;
}

static void fx_teardown(void){
    a_sync_hook_hooks_reset();
    if (g_cdc){ a_sync_hook_log_free(g_cdc); a_cdc_close(g_cdc); }
    if (g_cat) a_catalog_close(g_cat);
    if (g_node) a_node_close(g_node);
    if (g_env) a_env_free(g_env);
}

static void row_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* seed one row through the leader's client path, pump to apply */
static int fx_put_row(u64 k, u64 v){
    int rc = a_node_client_submit(g_node, 0x7E1, ++g_submit_req, CL_OP_PUT,
                                  a_sql_band(g_tid) | k, v, NULL, row_sink, NULL);
    CK(rc == A_OK, "submit row");
    for (u32 i = 0; i < 400; i++){
        u64 got = 0;
        if (a_db_get(a_node_db(g_node), a_sql_band(g_tid) | k, &got, 0) == A_OK
            && got == v)
            return 0;
        fx_step();
    }
    CK(0, "row never applied");
    return 1;
}

/* ===================== 4. sync hooks (the UAF class) ==================== */

static u32 g_hook_calls;
static int hook_counter(void* ctx, u64 view, u64 idx, const AZSet* d, u64 ver){
    (void)ctx; (void)view; (void)idx; (void)d; (void)ver;
    g_hook_calls++;
    return A_OK;
}
static int quiet_hook(void* ctx, u64 a, u64 b, const AZSet* c, u64 d){
    (void)ctx;(void)a;(void)b;(void)c;(void)d; return A_OK;
}

static int t_sync_log_free_uaf(void){
    /* net-query-25: a_sync_hook_log_free frees the SyncLog while the cdc
     * still holds (capture, ctx) in its ONE subscriber slot — the next
     * apply called capture on freed memory. The reseat makes log_free a
     * safe teardown: applies continue, the hooks stay quiet, and a later
     * hook_add re-subscribes a fresh log. */
    a_sync_hook_hooks_reset();
    g_hook_calls = 0;
    CK(a_sync_hook_hook_add(g_cdc, hook_counter, NULL) == A_OK, "hook add");

    AViewDef vd;
    memset(&vd, 0, sizeof vd);
    vd.view_id = 0x4242;
    vd.source_table_id = g_tid;
    vd.n_ops = 0;
    u64 cu = 0;
    CK(a_cdc_register_view(g_cdc, &vd, &cu) == A_OK, "view register");

    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = a_sql_band(g_tid) | 7; op.v = 70;
    CK(a_cdc_apply_batch(g_cdc, 0, 1, &op, 1) == A_OK, "apply 1");
    CK(g_hook_calls == 1, "hook fired once (%u)", g_hook_calls);
    u64 head = a_sync_hook_log_head(g_cdc);
    CK(head > 0, "log head stamped");

    a_sync_hook_log_free(g_cdc);        /* the UAF trigger, verbatim */
    /* the next apply used to be capture(dangling): a UAF on ordinary
     * write traffic. Now: the no-op subscriber serves it cleanly. */
    g_hook_calls = 0;
    int rc = a_cdc_apply_batch(g_cdc, 0, 2, &op, 1);
    CK(rc == A_OK, "apply after log_free is safe (rc=%d)", rc);
    CK(g_hook_calls == 0, "hooks quiet after teardown");
    CK(a_sync_hook_log_head(g_cdc) == 0, "log gone");

    /* re-attach: a fresh capture log, hooks live again. Note the hook
     * LIST still carries the first registration (log_free frees the LOG,
     * not the hooks — the ws fan-out's lifecycle is hook_del), so the
     * apply now dispatches twice. */
    CK(a_sync_hook_hook_add(g_cdc, hook_counter, NULL) == A_OK, "re-add");
    rc = a_cdc_apply_batch(g_cdc, 0, 3, &op, 1);
    CK(rc == A_OK && g_hook_calls == 2, "hooks live again (rc=%d calls=%u)",
       rc, g_hook_calls);
    a_sync_hook_log_free(g_cdc);
    a_sync_hook_hooks_reset();
    SEC("sync: log_free reseats the subscriber — no UAF (net-query-25)");
}

static int t_sync_hook_add_order(void){
    /* net-query-28: a 9th (refused) hook_add must have NO side effects —
     * the hook limit is checked before capture_ensure converts the cdc. */
    a_sync_hook_hooks_reset();
    a_sync_hook_log_free(g_cdc);
    for (u32 i = 0; i < 8; i++)
        CK(a_sync_hook_hook_add(g_cdc, quiet_hook, NULL) == A_OK, "hook %u", i);
    int rc = a_sync_hook_hook_add(g_cdc, quiet_hook, NULL);
    CK(rc == A_ERR_TOOBIG, "9th hook refused (rc=%d)", rc);
    CK(a_sync_hook_log_head(g_cdc) == 0,
       "failed hook_add left NO capture log behind");
    a_sync_hook_hooks_reset();
    a_sync_hook_log_free(g_cdc);
    SEC("sync: hook_add checks the limit before side effects (net-query-28)");
}

static int t_sync_log_full_loud(void){
    /* net-query-27: the log's 65,536-batch cap rejects LOUD (the error
     * propagates out of a_cdc_apply_batch) and the refusal is observable
     * (g_sync_log_dropped), not a silent data drop. */
    a_sync_hook_hooks_reset();
    a_sync_hook_log_free(g_cdc);
    CK(a_sync_hook_hook_add(g_cdc, hook_counter, NULL) == A_OK, "hook add");
    CK(g_sync_log_dropped == 0, "drop counter starts clean");
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = a_sql_band(g_tid) | 1; op.v = 1;
    u64 idx = 1;
    for (u32 i = 0; i < 65536; i++){
        int rc = a_cdc_apply_batch(g_cdc, 0, idx++, &op, 1);
        CK(rc == A_OK, "apply %u (rc=%d)", i, rc);
        if (g_fail) return 1;
    }
    /* the view's last_idx dedup skips a few low indices reused from the
     * earlier sections — cross the cap with headroom, then assert the
     * refusal and its observable counter */
    int rc = A_OK;
    for (u32 i = 0; i < 64 && rc == A_OK; i++)
        rc = a_cdc_apply_batch(g_cdc, 0, idx++, &op, 1);
    CK(rc == A_ERR_TOOBIG, "batch past the cap refused LOUD (rc=%d)", rc);
    CK(g_sync_log_dropped >= 1, "refusal observable (dropped=%llu)",
       (unsigned long long)g_sync_log_dropped);
    a_sync_hook_log_free(g_cdc);
    a_sync_hook_hooks_reset();
    SEC("sync: full log fails loud and observable (net-query-27)");
}

static u32 g_adv_batches;
static int adv_cb(void* ctx, const AZSet* d, u64 ver){
    (void)ctx; (void)d; (void)ver;
    g_adv_batches++;
    return A_OK;
}
static int pres_cb(void* ctx, u64 t, u64 u, u64 e){
    u32* n = (u32*)ctx;
    (void)t; (void)u; (void)e;
    (*n)++;
    return A_OK;
}

static int t_sync_advance_still_delivers(void){
    /* the reseating/compaction changes must not break delivery: advance
     * from cursor 0 replays every captured batch for the shape. */
    a_sync_hook_hooks_reset();
    a_sync_hook_log_free(g_cdc);
    ASyncShape shape;
    memset(&shape, 0, sizeof shape);
    shape.table_id = g_tid;
    shape.key_mask = 0;
    shape.key_match = 0;
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = a_sql_band(g_tid) | 42; op.v = 4200;
    /* advance installs the capture (the sync contract: capture is armed
     * by the first advance/hook_add on a managed cdc) */
    ASyncCursor cur;
    memset(&cur, 0, sizeof cur);
    g_adv_batches = 0;
    CK(a_sync_advance(g_cdc, &shape, &cur, adv_cb, NULL) == A_OK, "prime advance");
    for (u64 i = 10; i < 15; i++){
        op.v = i * 100;        /* distinct values: every delta non-empty */
        CK(a_cdc_apply_batch(g_cdc, 0, i, &op, 1) == A_OK, "seed apply %u",
           (u32)i);
    }
    memset(&cur, 0, sizeof cur);
    g_adv_batches = 0;
    CK(a_sync_advance(g_cdc, &shape, &cur, adv_cb, NULL) == A_OK, "advance");
    CK(g_adv_batches == 5, "delivered %u batches", g_adv_batches);
    a_sync_hook_log_free(g_cdc);
    a_sync_hook_hooks_reset();
    SEC("sync: advance delivers the full log after the fixes");
}

/* ============ 5. fixture-backed integration ============================= */

static int   g_up_fd = -1;
static u32   g_up_len = 0xFFFFFFFF;

static int up_hook(void* ctx, int fd, const AHttpReq* req){
    (void)ctx;
    g_up_fd = fd;
    g_up_len = req->body_len;
    close(fd);                     /* the hook owns the fd from here */
    return 0;
}

static int t_takeover_body(void){
    /* net-query-16: an upgrade request carrying a body — the takeover
     * path leaked the parsed body (ownership is the pump caller's). The
     * hook must observe the complete 100-byte body; the pump frees it. */
    g_up_fd = -1; g_up_len = 0xFFFFFFFF;
    u16 port = (u16)(21000 + (getpid() % 400)*3 + 0);
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve");
    CK(a_httpx_set_upgrade(srv, up_hook, NULL) == A_OK, "upgrade hook");

    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CK(fd >= 0, "client socket");
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    CK(connect(fd, (struct sockaddr*)&sa, sizeof sa) == 0, "connect");
    char req[512];
    int n = snprintf(req, sizeof req,
        "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\nContent-Length: 100\r\n\r\n");
    CK(n > 0, "req built");
    u8* pkt = (u8*)malloc((size_t)n + 100);
    CK(pkt, "alloc");
    memcpy(pkt, req, (size_t)n);
    memset(pkt + n, 'W', 100);
    u32 off = 0;
    while (off < (u32)n + 100){
        ssize_t w = send(fd, pkt + off, (size_t)n + 100 - off, 0);
        CK(w > 0, "send");
        off += (u32)w;
    }
    free(pkt);
    a_http_pump(srv, 300 * 1000ull);
    CK(g_up_fd >= 0, "upgrade hook fired");
    CK(g_up_len == 100, "hook saw the whole body (len=%u)", g_up_len);
    close(fd);
    a_http_server_free(srv);
    SEC("http: ws takeover with body — hook sees it, pump frees it (net-query-16)");
}

/* --- ws over loopback: close-frame semantics + one wire op --- */

/* the ws tests drive the server's cooperative pump while waiting */
static int ws_upgrade_client(u16 port, AHttpServer* srv, int* out_fd){
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0){
        close(fd); return -1;
    }
    struct timeval tv = { 0, 900000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    const char* req =
        "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    if (send(fd, req, strlen(req), 0) != (ssize_t)strlen(req)){
        close(fd); return -1;
    }
    /* the server is driven by the cooperative pump: run it while the
     * 101 is being produced */
    if (srv) a_http_pump(srv, 500 * 1000ull);
    char buf[512];
    ssize_t r = recv(fd, buf, sizeof buf - 1, 0);
    if (r <= 0){ close(fd); return -1; }
    buf[r] = 0;
    if (!strstr(buf, "101")){ close(fd); return -1; }
    *out_fd = fd;
    return 0;
}

static int t_ws_close_one_byte(void){
    /* net-query-23: a 1-byte close payload is a protocol error — the
     * endpoint MUST fail with 1002, not echo a clean 1000. */
    u16 port = (u16)(21000 + (getpid() % 400)*3 + 1);
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve");
    ARealtimeServer* wss = a_realtime_attach(srv, g_cdc, g_node);
    CK(wss != NULL, "ws attach");
    int fd = -1;
    CK(ws_upgrade_client(port, srv, &fd) == 0, "ws handshake");
    /* masked close frame, 1-byte payload (0x88 0x81 mask4 payload1) */
    u8 close1[7] = { 0x88, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00 };
    CK(send(fd, close1, sizeof close1, 0) == (ssize_t)sizeof close1, "send close");
    a_http_pump(srv, 300 * 1000ull);
    u8 reply[16];
    ssize_t r = recv(fd, reply, sizeof reply - 1, 0);
    CK(r >= 4, "close reply arrived (r=%zd)", r);
    CK(reply[0] == 0x88 && reply[1] == 0x02, "close frame shape");
    u16 code = (u16)((reply[2] << 8) | reply[3]);
    CK(code == 1002, "1-byte close answered 1002 (got %u)", code);
    close(fd);
    a_http_pump(srv, 50 * 1000ull);
    a_realtime_server_free(wss);
    a_http_server_free(srv);
    SEC("ws: 1-byte close payload fails 1002 (net-query-23)");
}

static int t_ws_wire_op(void){
    /* one JSON op round-trip over the wire (the dispatch path the room
     * tests also exercise offline) — join must ack with presence. */
    u16 port = (u16)(21000 + (getpid() % 400)*3 + 2);
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve");
    ARealtimeServer* wss = a_realtime_attach(srv, g_cdc, g_node);
    CK(wss != NULL, "ws attach");
    int fd = -1;
    CK(ws_upgrade_client(port, srv, &fd) == 0, "ws handshake");
    const char* op = "{\"op\":\"join\",\"room\":\"ops\"}";
    u8 mask[4] = { 0x0F, 0xF0, 0x33, 0xCC };
    u8 fr[2 + 4 + 32];
    u32 oplen = (u32)strlen(op);
    fr[0] = 0x81; fr[1] = (u8)(0x80 | oplen);
    memcpy(fr + 2, mask, 4);
    for (u32 i = 0; i < oplen; i++) fr[6 + i] = (u8)(op[i] ^ mask[i & 3]);
    CK(send(fd, fr, 2 + 4 + oplen, 0) > 0, "send join");
    a_http_pump(srv, 300 * 1000ull);
    u8 reply[256];
    ssize_t r = recv(fd, reply, sizeof reply - 1, 0);
    CK(r > 2, "ack arrived");
    reply[r > 0 ? (u32)r : 0] = 0;
    /* frame 0x81; unmask-free server frame: strip 2-byte header */
    CK(r >= 2 && reply[0] == 0x81, "text frame reply");
    char* json = (char*)reply + 2;
    CK(strstr(json, "\"ok\":1") != NULL, "join acked: %s", json);
    close(fd);
    a_http_pump(srv, 50 * 1000ull);
    a_realtime_server_free(wss);
    a_http_server_free(srv);
    SEC("ws: wire op round-trip intact after the codec/dispatch fixes");
}

static int t_rooms_and_presence(void){
    u16 port = (u16)(21000 + (getpid() % 400)*3 + 3);
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve");
    ARealtimeServer* wss = a_realtime_attach(srv, g_cdc, g_node);
    CK(wss != NULL, "ws attach");

    ARealtimeConn* c = a_realtime_conn_test_conn(wss);
    CK(c != NULL, "offline conn");

    /* net-query-20: the 9th distinct room on one conn is refused LOUD
     * (the old code half-registered membership the teardown never
     * reaped, leaking dead ids until the room rejected all joins). */
    char room[16];
    for (u32 i = 0; i < 8; i++){
        snprintf(room, sizeof room, "cap%u", i);
        CK(a_realtime_room_join(wss, c, room) == A_OK, "join %u", i);
    }
    snprintf(room, sizeof room, "cap8");
    int rc = a_realtime_room_join(wss, c, room);
    CK(rc == A_ERR_TOOBIG, "9th join refused (rc=%d)", rc);
    /* the refused join must not have half-registered: leaving all 8
     * works, and the 9th name is joinable on a fresh conn */
    for (u32 i = 0; i < 8; i++){
        snprintf(room, sizeof room, "cap%u", i);
        CK(a_realtime_room_leave(wss, c, room) == A_OK, "leave %u", i);
    }
    ARealtimeConn* c2 = a_realtime_conn_test_conn(wss);
    CK(c2 != NULL, "conn2");
    CK(a_realtime_room_join(wss, c2, "cap8") == A_OK, "cap8 joinable fresh");
    CK(a_realtime_room_leave(wss, c2, "cap8") == A_OK, "cap8 leave");

    /* net-query-19: rooms are RECYCLED — 64 distinct names through one
     * conn used to exhaust the 32-slot registry permanently. */
    for (u32 i = 0; i < 64; i++){
        snprintf(room, sizeof room, "rr%llu", (unsigned long long)i);
        CK(a_realtime_room_join(wss, c, room) == A_OK, "recycle join %u", i);
        CK(a_realtime_room_leave(wss, c, room) == A_OK, "recycle leave %u", i);
        if (g_fail) return 1;
    }
    /* and the registry still accepts concurrent distinct rooms */
    for (u32 i = 0; i < 8; i++){
        snprintf(room, sizeof room, "live%u", i);
        CK(a_realtime_room_join(wss, c, room) == A_OK, "live join %u", i);
    }

    /* net-query-24: presence OR-Set compaction — 1025 up/down cycles used
     * to burn one of the 1024 tags per cycle until presence died. */
    for (u32 i = 0; i < 1025; i++){
        rc = a_realtime_presence_up(wss, c, 7, 7, 7);
        if (rc != A_OK){ printf("FAIL presence cycle %u rc=%d\n", i, rc); g_fail++; return 1; }
        u32 seen = 0;
        CK(a_realtime_presence_list(wss, "live0", pres_cb, &seen) == A_OK,
           "presence list");
        if (seen != 1){ printf("FAIL presence seen=%u at cycle %u\n", seen, i); g_fail++; return 1; }
        g_pass++;
        CK(a_realtime_presence_down(wss, c) == A_OK, "presence down");
        seen = 0;
        CK(a_realtime_presence_list(wss, "live0", pres_cb, &seen) == A_OK,
           "presence list after down");
        if (seen != 0){ printf("FAIL presence residue %u at cycle %u\n", seen, i); g_fail++; return 1; }
        g_pass++;
    }
    /* the 1026th cycle still works: compaction kept the room healthy */
    CK(a_realtime_presence_up(wss, c, 7, 7, 8) == A_OK, "post-cycle up");
    CK(a_realtime_presence_down(wss, c) == A_OK, "post-cycle down");

    for (u32 i = 0; i < 8; i++){
        snprintf(room, sizeof room, "live%u", i);
        CK(a_realtime_room_leave(wss, c, room) == A_OK, "live leave %u", i);
    }
    a_realtime_server_free(wss);
    a_http_server_free(srv);
    SEC("ws: room recycle (-19), 9th-join cap (-20), presence compaction (-24)");
}

/* --- pgwire session over a socketpair ------------------------------------ */

typedef struct PgCli {
    int peer;
    APgwireSession* s;
    u8 in[1 << 16];
    u32 in_n;
    u8 out[1 << 16];
    u32 out_n;
} PgCli;

static int pgc_start(PgCli* c){
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    int fl = fcntl(sv[0], F_GETFL, 0);
    fcntl(sv[0], F_SETFL, fl | O_NONBLOCK);
    c->peer = sv[1];
    struct timeval tv = { 0, 400000 };
    setsockopt(c->peer, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    c->s = a_pgwire_session_new(g_node, g_cat, g_env, sv[0],
                                a_pgwire_default_query_fn, NULL);
    if (!c->s){ close(sv[0]); close(sv[1]); return -1; }
    c->in_n = 0; c->out_n = 0;
    /* startup: len | ver 3.0 | user\0postgres\0 \0 */
    u32 l = 8 + 5 + 9 + 1;
    u8* p = c->in;
    pg_tb32(p, l); pg_tb32(p + 4, 196608);
    memcpy(p + 8, "user\0postgres\0", 15);
    c->in_n = 8 + 15;
    return 0;
}

static int pgc_flush_in(PgCli* c){
    u32 off = 0;
    while (off < c->in_n){
        ssize_t w = send(c->peer, c->in + off, c->in_n - off, 0);
        if (w <= 0) return -1;
        off += (u32)w;
    }
    c->in_n = 0;
    (void)a_pgwire_session_pump(c->s);
    /* drain all reply bytes */
    c->out_n = 0;
    for (;;){
        ssize_t r = recv(c->peer, c->out + c->out_n, sizeof c->out - c->out_n, 0);
        if (r <= 0) break;
        c->out_n += (u32)r;
        if (c->out_n >= sizeof c->out) break;
    }
    return 0;
}

/* queue one tagged message */
static void pgc_msg(PgCli* c, u8 tag, const void* body, u32 blen){
    c->in[c->in_n++] = tag;
    c->in_n += pg_tb32(c->in + c->in_n, blen + 4);
    /* UBSan (v2.1.2 pre-pass): a body-less wire frame (e.g. CopyDone 'c')
     * arrives as body=NULL, blen=0 — memcpy(NULL) is UB by the nonnull
     * contract even at length 0. Elide the copy; the bytes on the wire
     * are identical either way. */
    if (blen) memcpy(c->in + c->in_n, body, blen);
    c->in_n += blen;
}
static void pgc_q(PgCli* c, const char* sql){
    u32 l = (u32)strlen(sql) + 1;
    pgc_msg(c, 'Q', sql, l);
}
static int pgc_scan(PgCli* c, u32 idx, u8* tag, const u8** body, u32* blen){
    u32 o = 0, i = 0;
    while (o + 5 <= c->out_n){
        u8 t = c->out[o];
        u32 ml = ((u32)c->out[o+1] << 24) | ((u32)c->out[o+2] << 16) |
                 ((u32)c->out[o+3] << 8) | (u32)c->out[o+4];
        if (ml < 4 || o + 1 + ml > c->out_n) return -1;
        if (i == idx){
            *tag = t;
            *body = c->out + o + 5;
            *blen = ml - 4;
            return 0;
        }
        o += 1 + ml;
        i++;
    }
    return -1;
}

static int pgc_find_error(PgCli* c, const char* code_want, const char** msg_out){
    u32 o = 0;
    while (o + 5 <= c->out_n){
        u8 t = c->out[o];
        u32 ml = ((u32)c->out[o+1] << 24) | ((u32)c->out[o+2] << 16) |
                 ((u32)c->out[o+3] << 8) | (u32)c->out[o+4];
        if (ml < 4 || o + 1 + ml > c->out_n) break;
        if (t == 'E'){
            const u8* b = c->out + o + 5;
            u32 bl = ml - 4;
            const char* code = NULL;
            u32 i = 0;
            while (i + 2 < bl){
                if (b[i] == 'C'){ code = (const char*)b + i + 1; break; }
                i += 1 + (u32)strlen((const char*)b + i + 1) + 1;
            }
            if (code && !strncmp(code, code_want, 5)){
                if (msg_out){
                    u32 j = 0;
                    while (j + 2 < bl){
                        if (b[j] == 'M'){ *msg_out = (const char*)b + j + 1; break; }
                        j += 1 + (u32)strlen((const char*)b + j + 1) + 1;
                    }
                }
                return 0;
            }
        }
        o += 1 + ml;
    }
    return -1;
}

static int t_pgwire_session(void){
    PgCli c;
    CK(pgc_start(&c) == 0, "session start");
    CK(pgc_flush_in(&c) == 0, "startup pump");
    /* AuthenticationOk + ReadyForQuery */
    u8 tag; const u8* body; u32 blen;
    CK(pgc_scan(&c, 0, &tag, &body, &blen) == 0 && tag == 'R', "AuthOk");
    CK(pgc_scan(&c, 1, &tag, &body, &blen) == 0 && tag == 'Z', "ReadyForQuery");

    /* ---- net-query-02: Bind format-code count mismatch ---- */
    {
        const char* sql = "SELECT 1";
        u32 ql = (u32)strlen(sql) + 1;
        u8 parse_body[512];
        u32 p = 0;
        parse_body[p++] = 0;                              /* unnamed stmt */
        memcpy(parse_body + p, sql, ql); p += ql;
        parse_body[p++] = 0; parse_body[p++] = 16;       /* nparams = 16 */
        pgc_msg(&c, 'P', parse_body, p);
        /* Bind: portal\0 stmt\0 | nfmt=2 | two codes | nparams=16 | 16
         * plen=-1 NULLs | nrf=0 */
        u8 bind[128];
        u32 b = 0;
        bind[b++] = 0; bind[b++] = 0;                    /* portal, stmt */
        bind[b++] = 0; bind[b++] = 2;                    /* nfmt = 2 */
        bind[b++] = 0; bind[b++] = 0;                    /* fmt[0]=0 text */
        bind[b++] = 0; bind[b++] = 1;                    /* fmt[1]=1 bin */
        bind[b++] = 0; bind[b++] = 0; bind[b++] = 0; bind[b++] = 16; /* nparams */
        for (u32 i = 0; i < 16 * 4; i++) bind[b++] = 0;  /* 16 x -1 (NULL) */
        bind[b++] = 0; bind[b++] = 0;                    /* nrf = 0 */
        pgc_msg(&c, 'B', bind, b);
        pgc_msg(&c, 'S', "", 0);                         /* Sync */
        CK(pgc_flush_in(&c) == 0, "bind pump");
        CK(pgc_find_error(&c, "08P01", NULL) == 0,
           "Bind nfmt=2/nparams=16 refused 08P01");
        /* old behavior: fmts[2..15] uninitialized stack decided the
         * format per garbage bit — nondeterministic, no error. */
    }

    /* ---- net-query-03: repeated $n substitution ---- */
    CK(fx_put_row(11, 4242) == 0, "seed row 11");
    {
        const char* sql = "SELECT $1, $1 FROM ing WHERE k = $1";
        u32 ql = (u32)strlen(sql) + 1;
        u8 parse_body[512];
        u32 p = 0;
        memcpy(parse_body + p, "s1", 3); p += 3;
        memcpy(parse_body + p, sql, ql); p += ql;
        parse_body[p++] = 0; parse_body[p++] = 1;       /* nparams = 1 */
        pgc_msg(&c, 'P', parse_body, p);
        /* Bind: portal "" stmt "s1", $1 = 11 (bare numeric splice) */
        u8 bind[64];
        u32 b = 0;
        bind[b++] = 0;                                   /* portal "" */
        memcpy(bind + b, "s1", 3); b += 3;               /* stmt "s1" */
        bind[b++] = 0; bind[b++] = 0;                    /* nfmt = 0 */
        bind[b++] = 0; bind[b++] = 0; bind[b++] = 0; bind[b++] = 1; /* nparams */
        bind[b++] = 0; bind[b++] = 0; bind[b++] = 0; bind[b++] = 2; /* plen 2 */
        bind[b++] = '1'; bind[b++] = '1';
        bind[b++] = 0; bind[b++] = 0;                    /* nrf = 0 */
        pgc_msg(&c, 'B', bind, b);
        pgc_msg(&c, 'E', "\0", 1);                       /* Execute "" */
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "exec pump");
        CK(pgc_find_error(&c, "42601", NULL) != 0,
           "repeated $1 does NOT 42601 (sizing fix, net-query-03)");
        /* one DataRow with two columns both "11", then CommandComplete */
        int found_drow = 0, found_cc = 0;
        u32 o = 0;
        while (o + 5 <= c.out_n){
            u8 t = c.out[o];
            u32 ml = ((u32)c.out[o+1] << 24) | ((u32)c.out[o+2] << 16) |
                     ((u32)c.out[o+3] << 8) | (u32)c.out[o+4];
            if (ml < 4 || o + 1 + ml > c.out_n) break;
            if (t == 'D') found_drow++;
            if (t == 'C') found_cc++;
            o += 1 + ml;
        }
        CK(found_drow == 1, "repeated-$1 row delivered (rows=%d)", found_drow);
        CK(found_cc >= 1, "CommandComplete arrived");
    }

    /* ---- net-query-09: catalog LIMIT window arithmetic ---- */
    {
        /* The documented trigger (OFFSET 3 + a near-A_U64_MAX LIMIT) needs
         * an OFFSET the wave-2 grammar does not accept ("unexpected
         * trailing tokens") — via SQL text lo is always 0 and the wrap is
         * unreachable, so the subtract-first rewrite is defense-in-depth.
         * The reachable surface: a huge LIMIT must NOT wrap the window
         * math into an empty set (the old `lo + limit < hi` shape). */
        char q[128];
        snprintf(q, sizeof q,
                 "SELECT * FROM pg_type LIMIT %llu",
                 (unsigned long long)(A_U64_MAX - 1));
        pgc_q(&c, q);
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "limit pump");
        CK(pgc_find_error(&c, "XX000", NULL) != 0, "no error");
        u32 rows = 0;
        u32 o = 0;
        while (o + 5 <= c.out_n){
            u8 t = c.out[o];
            u32 ml = ((u32)c.out[o+1] << 24) | ((u32)c.out[o+2] << 16) |
                     ((u32)c.out[o+3] << 8) | (u32)c.out[o+4];
            if (ml < 4 || o + 1 + ml > c.out_n) break;
            if (t == 'D') rows++;
            o += 1 + ml;
        }
        CK(rows == 32, "huge LIMIT emits every pg_type row (rows=%u)", rows);
        /* and the window still cuts: LIMIT 4 */
        pgc_q(&c, "SELECT * FROM pg_type LIMIT 4");
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "limit-4 pump");
        rows = 0;
        o = 0;
        while (o + 5 <= c.out_n){
            u8 t = c.out[o];
            u32 ml = ((u32)c.out[o+1] << 24) | ((u32)c.out[o+2] << 16) |
                     ((u32)c.out[o+3] << 8) | (u32)c.out[o+4];
            if (ml < 4 || o + 1 + ml > c.out_n) break;
            if (t == 'D') rows++;
            o += 1 + ml;
        }
        CK(rows == 4, "small LIMIT windows (rows=%u)", rows);
    }

    /* ---- net-query-06: NOTIFY payload cap on the escape branch ---- */
    {
        char q[600];
        u32 p = 0;
        p += (u32)snprintf(q + p, sizeof q - p, "NOTIFY ch, '");
        for (u32 i = 0; i < 256; i++) q[p++] = 'x';     /* exactly at cap */
        p += (u32)snprintf(q + p, sizeof q - p, "''tail'");
        pgc_q(&c, q);
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "notify pump");
        CK(pgc_find_error(&c, "54000", NULL) == 0,
           "escaped quote at the cap is a loud 54000, not a silent drop");
    }

    /* ---- net-query-05: COPY 20-digit key wraps u64 ---- */
    {
        pgc_q(&c, "COPY ing FROM STDIN");
        CK(pgc_flush_in(&c) == 0, "copy start pump");
        int got_g = -1;
        u32 o = 0, i = 0;
        while (o + 5 <= c.out_n){
            u8 t = c.out[o];
            u32 ml = ((u32)c.out[o+1] << 24) | ((u32)c.out[o+2] << 16) |
                     ((u32)c.out[o+3] << 8) | (u32)c.out[o+4];
            if (ml < 4 || o + 1 + ml > c.out_n) break;
            if (t == 'G') got_g = (int)i;
            o += 1 + ml; i++;
        }
        CK(got_g >= 0, "CopyInResponse 'G'");
        u8 row[64];
        u32 rl = 0;
        const char* twenty = "99999999999999999999";
        memcpy(row + rl, twenty, 20); rl += 20;
        row[rl++] = '\t';
        row[rl++] = '5';
        row[rl++] = '\n';
        pgc_msg(&c, 'd', row, rl);
        pgc_msg(&c, 'c', NULL, 0);
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "copy row pump");
        CK(pgc_find_error(&c, "22P02", NULL) == 0,
           "20-digit COPY key refused (wrapped silently before, net-query-05)");
    }

    /* ---- net-query-07: 1-column COPY TO reports 1 column ---- */
    {
        pgc_q(&c, "COPY one TO STDOUT");
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "copy-out pump");
        /* CopyOutResponse 'H': fmt(1) + ncols be16 + ncols fmt be16s */
        u32 o = 0;
        int found_h = -1;
        u32 i = 0;
        while (o + 5 <= c.out_n){
            u8 t = c.out[o];
            u32 ml = ((u32)c.out[o+1] << 24) | ((u32)c.out[o+2] << 16) |
                     ((u32)c.out[o+3] << 8) | (u32)c.out[o+4];
            if (ml < 4 || o + 1 + ml > c.out_n) break;
            if (t == 'H'){
                const u8* b = c.out + o + 5;
                u16 ncols = (u16)(((u16)b[1] << 8) | b[2]);
                if (ncols == 1) found_h = (int)i;
            }
            o += 1 + ml; i++;
        }
        CK(found_h >= 0, "COPY of the 1-column table reports ncols=1 "
                         "(was an unguarded 2 + uninitialized cols[1])");
    }

    /* ---- net-query-11: the RowDescription cache still hits ---- */
    {
        /* the wave-2 planner wants a range shape (WHERE ... ORDER BY);
         * a WHERE-less scan is refused with the same TOOBIG the rdc
         * path surfaces — use the planner's accepted form */
        const char* sql = "SELECT * FROM ing WHERE k < 100 ORDER BY k ASC";
        u32 ql = (u32)strlen(sql) + 1;
        u8 parse_body[512];
        u32 p = 0;
        memcpy(parse_body + p, "sd", 3); p += 3;
        memcpy(parse_body + p, sql, ql); p += ql;
        parse_body[p++] = 0; parse_body[p++] = 0;       /* nparams = 0 */
        pgc_msg(&c, 'P', parse_body, p);
        u8 ds[4] = { 'S', 's', 'd', 0 };   /* kind 'S', name "sd" */
        pgc_msg(&c, 'D', ds, sizeof ds);
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "describe 1 pump");
        u64 hits0 = g_pgwire_rd_hits;
        /* second Parse+Describe of the same (name, sql): pure cache hit */
        p = 0;
        memcpy(parse_body + p, "sd", 3); p += 3;
        memcpy(parse_body + p, sql, ql); p += ql;
        parse_body[p++] = 0; parse_body[p++] = 0;
        pgc_msg(&c, 'P', parse_body, p);
        pgc_msg(&c, 'D', ds, sizeof ds);
        pgc_msg(&c, 'S', "", 0);
        CK(pgc_flush_in(&c) == 0, "describe 2 pump");
        CK(g_pgwire_rd_hits > hits0,
           "rdc cache hit after the allocate-first fix (hits %llu -> %llu)",
           (unsigned long long)hits0, (unsigned long long)g_pgwire_rd_hits);
    }

    a_pgwire_session_free(c.s);
    close(c.peer);
    SEC("pgwire: session battery (-02 -03 -05 -06 -07 -09 -11)");
}

static int t_sync_push_stride(void){
    /* net-query-26: req ids stride by 4096; a base near A_U64_MAX used
     * to wrap into a small value (idempotence broken). The guard fails
     * the push loudly; the submits that stood remain session-deduped. */
    ASyncShape shape;
    memset(&shape, 0, sizeof shape);
    shape.table_id = g_tid;
    AZSet mut;
    a_zset_init(&mut);
    /* logical keys (< 2^40): push ORs the band itself */
    CK(a_zset_add(&mut, 21, +1, 2100) == A_OK, "mut 1");
    CK(a_zset_add(&mut, 22, +1, 2200) == A_OK, "mut 2");
    int rc = a_sync_push(g_node, 0x5B1, A_U64_MAX - 100, &shape, &mut, NULL, NULL);
    CK(rc == A_ERR_TOOBIG, "stride wrap refused loudly (rc=%d)", rc);
    /* the first row went through before the wrap guard tripped */
    u32 applied = 0;
    for (u32 i = 0; i < 400; i++){
        u64 v = 0;
        if (a_db_get(a_node_db(g_node), a_sql_band(g_tid) | 21, &v, 0) == A_OK
            && v == 2100)
            applied++;
        u64 v2 = 0;
        if (a_db_get(a_node_db(g_node), a_sql_band(g_tid) | 22, &v2, 0) == A_OK
            && v2 == 2200)
            applied++;
        if (applied == 1) break;
        fx_step();
    }
    CK(applied == 1, "exactly the pre-wrap submit stood (applied=%u)", applied);
    a_zset_free(&mut);
    SEC("sync: push stride wrap fails loud (net-query-26)");
}

/* ===================== main ============================================= */

int main(int argc, char** argv){
    if (argc > 1) g_seed = (u64)strtoull(argv[1], NULL, 10) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);

    if (t_http_post_one_segment()) goto done;
    if (t_http_pipelined_pair())   goto done;
    if (t_http_head_caps())        goto done;
    if (t_http_header_case())      goto done;
    if (t_http_acc_bound())        goto done;
    if (t_http_split_feeds())      goto done;
    if (t_pgwire_framing())        goto done;
    if (t_pgwire_backlog_cap())    goto done;
    if (t_pgwire_fuzz())           goto done;
    if (t_ws_codec_rules())        goto done;
    if (t_ws_fragmentation())      goto done;
    if (t_ws_acc_bound())          goto done;
    if (t_ws_close_golden())       goto done;

    if (fx_setup())                goto done;
    if (t_sync_log_free_uaf())     goto done_teardown;
    if (t_sync_hook_add_order())   goto done_teardown;
    if (t_sync_advance_still_delivers()) goto done_teardown;
    if (t_sync_log_full_loud())    goto done_teardown;
    if (t_takeover_body())         goto done_teardown;
    if (t_ws_close_one_byte())     goto done_teardown;
    if (t_ws_wire_op())            goto done_teardown;
    if (t_rooms_and_presence())    goto done_teardown;
    if (t_pgwire_session())        goto done_teardown;
    if (t_sync_push_stride())       goto done_teardown;

done_teardown:
    fx_teardown();
done:
    printf("test_ingress: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

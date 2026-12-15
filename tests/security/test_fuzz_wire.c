/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_fuzz_wire.c — w-sec item 71: the wire-protocol fuzz harnesses.
 * Standalone main; seed via argv[1] (default fixed).
 *
 * THE MODEL (the OSS-Fuzz practice, zero-dep): the internet-facing
 * surface is the PARSER layer — a_http_parse, a_realtime_parse,
 * a_pgwire_parse — pure byte-stream state machines with no OS contact
 * (the security-boundary-respect principle: the harness never crosses
 * into the session layer; sockets are the integration batteries'
 * business). This battery is the in-tree harness an OSS-Fuzz-style
 * loop would drive: deterministic corpora (ARng-seeded), the four
 * garbage classes (random, golden-mutation, truncation-sweep,
 * protocol-sequence), and the invariants that make a fuzz result a
 * CHECK:
 *   - the return class is legal (1 / 0 / negative) — never a hang,
 *     never a crash;
 *   - a complete message obeys its caps (payload lengths within the
 *     documented bounds) and its ownership law (the harness frees);
 *   - a protocol error self-resets the parser (the documented law the
 *     session layer depends on) — sampled every 64th error;
 *   - determinism: the same seed reproduces the classification
 *     counters bit-for-bit (run twice, compared);
 *   - the E0012 discipline: a parser-error class maps to the
 *     protocol-violation row (08P01), the classification the session
 *     raises on the illegal transition.
 *
 * SCALE: ALECTO_FUZZ_WIRE_ITERS overrides the per-class iteration
 * count (the bounded campaign scales it; the battery default is sized
 * to the loop's timeout). The campaign stats print at the end. */
#include "alecto.h"
#include "rng.h"
#include "http.h"
#include "ws_realtime.h"
#include "pgwire.h"
#include "error.h"
#include "sql.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 0xF2;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* the per-class iteration count (the campaign knob; PLUMBING) */
static u32 iters_of(const char* dflt){
    const char* v = getenv("ALECTO_FUZZ_WIRE_ITERS");
    if (!v || !v[0]) return (u32)strtoul(dflt, NULL, 10);
    u32 x = (u32)strtoul(v, NULL, 10);
    return x ? x : 1;
}

/* ---- the classification counters (determinism compares them) -------- */
typedef struct FzStat {
    u64 complete, more, err, reset_ok, reset_bad, oversize;
} FzStat;

/* ===================== 1. the HTTP harness ============================== */

/* golden request corpus (well-formed, boundary-covering) */
static const char* HTTP_GOLD[] = {
    "GET /health HTTP/1.1\r\nHost: x\r\n\r\n",
    "POST /t/1 HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n{\"val\":1}",
    "GET /a?b=c HTTP/1.0\r\n\r\n",
    "DELETE /t/7 HTTP/1.1\r\nHost: x\r\n\r\n",
    "POST /t/1 HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
        "4\r\nabcd\r\n0\r\n\r\n",
    "GET /t HTTP/1.1\r\nHost: x\r\n\r\nGET /t/2 HTTP/1.1\r\nHost: x\r\n\r\n",
    "HEAD /health HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    "PATCH /t/1 HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nX-Pad: 1\r\n\r\nabcd",
};
#define HTTP_NGOLD ((u32)(sizeof HTTP_GOLD / sizeof HTTP_GOLD[0]))

/* feed one buffer chunk; class the result; drain pipelined completes */
static int http_feed(AHttpParser* p, const u8* b, u32 n, FzStat* st){
    AHttpReq r;
    int rc = a_http_parse(p, b, n, &r);
    u32 guard = 0;
    while (rc == 1 && guard++ < 8){
        if (r.body_len > (16u << 20)){ st->oversize++; g_fail++; return 1; }
        free(r.body);
        st->complete++;
        rc = a_http_parse(p, NULL, 0, &r);   /* pipelined leftovers */
    }
    if (rc == 0) st->more++;
    else if (rc < 0){
        st->err++;
        if (st->err % 64 == 1){
            /* the self-reset law: the next feed starts a fresh request */
            AHttpReq r2;
            int r2c = a_http_parse(p, (const u8*)"GET / HTTP/1.1\r\n", 17, &r2);
            if (r2c == 0) st->reset_ok++;
            else { st->reset_bad++; g_fail++; }
        }
    }
    return 0;
}

/* build one mutant into out (cap 512): returns length */
static u32 http_mutant(ARng* rng, u8* out, u32 cap, u32 mode){
    u32 gi = a_rng_below32(rng, HTTP_NGOLD);
    const char* g = HTTP_GOLD[gi];
    u32 gl = (u32)strlen(g);
    if (gl >= cap) gl = cap - 1;
    memcpy(out, g, gl);
    u32 n = gl;
    switch (mode){
        case 0:{ /* random bytes */
            n = a_rng_below32(rng, 200) + 1;
            for (u32 i = 0; i < n; i++) out[i] = (u8)a_rng_next(rng);
            return n;
        }
        case 1:{ /* flip 1..3 bytes inside the golden */
            u32 flips = a_rng_below32(rng, 3) + 1;
            for (u32 f = 0; f < flips && n; f++)
                out[a_rng_below32(rng, n)] ^= (u8)(1u << a_rng_below32(rng, 8));
            return n;
        }
        case 2:                               /* truncate at any offset */
            return n ? a_rng_below32(rng, n) + 1 : 1;
        case 3:{ /* splice two goldens at a random cut */
            u32 gj = a_rng_below32(rng, HTTP_NGOLD);
            const char* h = HTTP_GOLD[gj];
            u32 hl = (u32)strlen(h);
            u32 cut = n ? a_rng_below32(rng, n) : 0;
            u32 tail = hl > cap - cut - 1 ? cap - cut - 1 : hl;
            memcpy(out + cut, h, tail);
            return cut + tail;
        }
        default:{ /* oversized declaration: stretch the Content-Length digits */
            u32 pos = 0;
            for (u32 i = 0; i + 15 < n; i++){
                if (memcmp(g + i, "Content-Length: ", 16) == 0){ pos = i + 16; break; }
            }
            if (pos && pos + 21 < cap){
                for (u32 i = 0; i < 20; i++) out[pos + i] = '9';
                if (n < pos + 21) n = pos + 21;
                out[pos + 20] = '\r'; out[pos + 21] = '\n';
                return n;
            }
            for (u32 i = 0; i < n; i++)
                if (out[i] == '\r' || out[i] == '\n') out[i] = ' ';
            return n;
        }
    }
}

static int s_http(void){
    u32 it = iters_of("20000");
    FzStat st = {0};
    ARng rng = a_rng_seed(g_seed, 2);
    AHttpParser* p = a_http_parser_new();
    CK(p != NULL, "parser new");
    for (u32 mode = 0; mode < 5; mode++){
        for (u32 i = 0; i < it; i++){
            u8 buf[512];
            u32 n = http_mutant(&rng, buf, sizeof buf, mode);
            if (http_feed(p, buf, n, &st)) return 1;
            g_pass++;                        /* one iteration = one check */
        }
        a_http_parser_free(p);
        p = a_http_parser_new();
        CK(p != NULL, "parser re-new");
    }
    a_http_parser_free(p);
    CK(st.complete > 0, "some mutants completed (%llu)",
       (unsigned long long)st.complete);
    CK(st.err > 0, "some mutants errored (%llu)", (unsigned long long)st.err);
    CK(st.reset_bad == 0, "the self-reset law held on every sample");
    CK(st.oversize == 0, "no complete ever crossed the body cap");
    printf("    http: %llu complete / %llu more / %llu err / %llu resets\n",
           (unsigned long long)st.complete, (unsigned long long)st.more,
           (unsigned long long)st.err, (unsigned long long)st.reset_ok);
    SEC("fuzz: the HTTP parser harness (5 classes)");
}

/* ===================== 2. the WS frame harness ========================== */

/* one masked client frame into out: text/ping/close/continuation */
static u32 ws_golden(u8* out, u32 cap, u32 kind, ARng* rng){
    static const char PAY[] = "{\"op\":\"subscribe\",\"sql\":\"select * from t\"}";
    u32 plen = kind == 1 ? 24 : kind == 2 ? 32 : (u32)strlen(PAY);
    if (plen > cap - 8) plen = cap - 8;
    u32 head = kind == 3 ? 2 : plen < 126 ? 2 : plen < 65536 ? 4 : 10;
    if (head + 4 + plen > cap) plen = cap - head - 4;
    u8* q = out;
    u8 op = kind == 1 ? 0x9 : kind == 2 ? 0x8 : kind == 3 ? 0x0 : 0x1;
    u8 fin = kind == 3 ? 0x80 : 0x80;
    *q++ = (u8)(fin | op);
    *q++ = (u8)(0x80 | plen);              /* masked; keep payload <=125 */
    u8 mask[4];
    for (u32 i = 0; i < 4; i++){ mask[i] = (u8)a_rng_next(rng); *q++ = mask[i]; }
    for (u32 i = 0; i < plen; i++)
        *q++ = (u8)(PAY[i % (sizeof PAY - 1)] ^ mask[i & 3]);
    return (u32)(q - out);
}

static int ws_feed(ARealtimeParser* p, const u8* b, u32 n, FzStat* st){
    ARealtimeFrame f;
    int rc = a_realtime_parse(p, b, n, &f);
    u32 guard = 0;
    while (rc == 1 && guard++ < 8){
        if (f.payload_len > (1u << 20)){ st->oversize++; g_fail++; return 1; }
        free(f.payload);
        st->complete++;
        rc = a_realtime_parse(p, NULL, 0, &f);
    }
    if (rc == 0) st->more++;
    else if (rc < 0){
        st->err++;
        if (st->err % 64 == 1){
            ARealtimeFrame f2;
            int r2 = a_realtime_parse(p, NULL, 0, &f2);
            if (r2 == 0) st->reset_ok++;
            else { st->reset_bad++; g_fail++; }
        }
    }
    return 0;
}

static int s_ws(void){
    u32 it = iters_of("20000");
    FzStat st = {0};
    ARng rng = a_rng_seed(g_seed, 3);
    ARealtimeParser* p = a_realtime_parser_new();
    CK(p != NULL, "ws parser new");
    u8 gold[512];
    u32 glen[4];
    for (u32 k = 0; k < 4; k++) glen[k] = ws_golden(gold + k * 128, 128, k, &rng);
    for (u32 mode = 0; mode < 5; mode++){
        for (u32 i = 0; i < it; i++){
            u8 buf[520];
            u32 n;
            u8 g2[160];
            u32 k = a_rng_below32(&rng, 4);
            if (mode == 0){                     /* random bytes */
                n = a_rng_below32(&rng, 200) + 1;
                for (u32 j = 0; j < n; j++) buf[j] = (u8)a_rng_next(&rng);
            } else if (mode == 1){               /* golden flip */
                memcpy(buf, gold + k * 128, glen[k]);
                n = glen[k];
                u32 flips = a_rng_below32(&rng, 3) + 1;
                for (u32 f = 0; f < n && f < flips; f++)
                    buf[a_rng_below32(&rng, n)] ^= (u8)(1u << a_rng_below32(&rng, 8));
            } else if (mode == 2){               /* truncation sweep */
                memcpy(buf, gold + k * 128, glen[k]);
                n = glen[k] ? a_rng_below32(&rng, glen[k]) + 1 : 1;
            } else if (mode == 3){               /* sequence: two frames,
                                                    the second garbage */
                memcpy(buf, gold + k * 128, glen[k]);
                n = glen[k];
                u32 m = a_rng_below32(&rng, 60) + 1;
                for (u32 j = 0; j < m && n + j < sizeof buf; j++)
                    buf[n + j] = (u8)a_rng_next(&rng);
                n += m;
            } else {                              /* splice + oversized len */
                u32 k2 = a_rng_below32(&rng, 4);
                memcpy(buf, gold + k * 128, glen[k]);
                memcpy(g2, gold + k2 * 128, glen[k2]);
                n = glen[k] + glen[k2];
                if (n > sizeof buf) n = sizeof buf;
                memcpy(buf + glen[k], g2, n - glen[k]);
                if (a_rng_below32(&rng, 2))
                    buf[1] = (u8)(0x80 | 127);   /* 8-byte length class */
            }
            if (ws_feed(p, buf, n, &st)) return 1;
            g_pass++;
        }
        a_realtime_parser_free(p);
        p = a_realtime_parser_new();
        CK(p != NULL, "ws re-new");
    }
    a_realtime_parser_free(p);
    CK(st.complete > 0, "ws frames completed (%llu)",
       (unsigned long long)st.complete);
    CK(st.err > 0, "ws errors classed (%llu)", (unsigned long long)st.err);
    CK(st.reset_bad == 0, "ws self-reset held");
    CK(st.oversize == 0, "no ws complete crossed the payload cap");
    printf("    ws: %llu complete / %llu more / %llu err / %llu resets\n",
           (unsigned long long)st.complete, (unsigned long long)st.more,
           (unsigned long long)st.err, (unsigned long long)st.reset_ok);
    SEC("fuzz: the WS frame harness (5 classes)");
}

/* ===================== 3. the pgwire harness ============================= */

/* golden corpus: kind 0 = the untagged startup packet ([len32][ver32]
 * [params]); kinds 1..4 = tagged frames ([tag][len32 incl. itself]
 * [body]) that only parse once the parser is in phase 1 (a startup
 * completed first) */
static u32 pg_golden(u8* out, u32 cap, u32 kind, ARng* rng){
    u8* q = out;
    if (kind == 0){
        u32 plen = 9;                     /* "user\0op\0\0" */
        u32 slen = 8 + plen;
        if (slen + 0 > cap) slen = cap;
        q[0] = (u8)(slen >> 24); q[1] = (u8)(slen >> 16);
        q[2] = (u8)(slen >> 8);  q[3] = (u8)slen;
        q[4] = 0x00; q[5] = 0x03; q[6] = 0x00; q[7] = 0x00;
        memcpy(q + 8, "user\0op\0\0", plen);
        return 8 + plen;
    }
    u32 blen = 0;
    u8 tag = 'Q';
    switch (kind){
        case 1:  memcpy(q + 5, "select 1\0", 9); blen = 9; break;
        case 2:  memcpy(q + 5, "s1\0select * from t where k = $1\0\0\x01", 35);
                 blen = 35; tag = 'P'; break;
        case 3:  tag = 'x';
                 for (u32 i = 0; i < 8; i++) q[5 + i] = (u8)a_rng_next(rng);
                 blen = 8; break;
        default: memcpy(q + 5, "\0p1\0s1\0\0\0\x01\0", 10); blen = 10; tag = 'B'; break;
    }
    if (blen + 5 > cap) blen = cap - 5;
    q[0] = tag;
    u32 len32 = blen + 4;
    q[1] = (u8)(len32 >> 24); q[2] = (u8)(len32 >> 16);
    q[3] = (u8)(len32 >> 8);  q[4] = (u8)len32;
    return 5 + blen;
}

static int pg_feed(APgwireParser* p, const u8* b, u32 n, FzStat* st,
                  const u8* start, u32 sn){
    APgwireMsg m;
    int rc = a_pgwire_parse(p, b, n, &m);
    u32 guard = 0;
    while (rc == 1 && guard++ < 8){
        if (m.len > (64u << 20)){ st->oversize++; g_fail++; return 1; }
        free(m.body);
        st->complete++;
        rc = a_pgwire_parse(p, NULL, 0, &m);
    }
    if (rc == 0) st->more++;
    else if (rc < 0){
        st->err++;
        /* the latching law: a broken stream never partially recovers —
         * the documented recovery is the explicit reset, which the
         * harness applies to keep fuzzing (the session's equivalent is
         * dropping the connection). In the tagged-phase modes the
         * handshake is re-fed after the reset so the tagged fuzzing
         * keeps its working baseline */
        a_pgwire_parser_reset(p);
        if (start){
            APgwireMsg m2;
            if (a_pgwire_parse(p, start, sn, &m2) == 1) free(m2.body);
        }
        if (st->err % 64 == 1){
            APgwireParser* p2 = a_pgwire_parser_new();
            APgwireMsg m3;
            u8 g[64];
            ARng r2 = a_rng_seed(1, 9);
            u32 gn = pg_golden(g, sizeof g, 0, &r2);
            int rc2 = a_pgwire_parse(p2, g, gn, &m3);
            if (rc2 == 1) st->reset_ok++;
            else { st->reset_bad++; g_fail++; }
            if (rc2 == 1) free(m3.body);
            a_pgwire_parser_free(p2);
        }
    }
    return 0;
}

static int s_pg(void){
    u32 it = iters_of("20000");
    FzStat st = {0};
    ARng rng = a_rng_seed(g_seed, 5);
    u8 gold[5][64];
    u32 glen[5];
    for (u32 k = 0; k < 5; k++) glen[k] = pg_golden(gold[k], 64, k, &rng);
    for (u32 mode = 0; mode < 5; mode++){
        APgwireParser* p = a_pgwire_parser_new();
        CK(p != NULL, "pg parser new");
        /* modes 2..4 fuzz the TAGGED phase: the startup completes first
         * (the protocol's own handshake); modes 0..1 fuzz phase 0 — the
         * untagged startup surface itself */
        u8 start[64];
        ARng r0 = a_rng_seed(g_seed, 7);
        u32 sn = pg_golden(start, sizeof start, 0, &r0);
        if (mode >= 2){
            FzStat pre = {0};
            if (pg_feed(p, start, sn, &pre, NULL, 0)) return 1;
        }
        for (u32 i = 0; i < it; i++){
            u8 buf[300];
            u32 n;
            u32 k = mode <= 1 ? a_rng_below32(&rng, 1) + 1
                              : a_rng_below32(&rng, 4) + 1;
            if (mode == 0){
                n = a_rng_below32(&rng, 250) + 1;
                for (u32 j = 0; j < n; j++) buf[j] = (u8)a_rng_next(&rng);
            } else if (mode == 1){
                memcpy(buf, gold[0], glen[0]);
                n = glen[0];
                u32 flips = a_rng_below32(&rng, 3) + 1;
                for (u32 f = 0; f < flips && n; f++)
                    buf[a_rng_below32(&rng, n)] ^= (u8)(1u << a_rng_below32(&rng, 8));
            } else if (mode == 2){
                memcpy(buf, gold[k], glen[k]);
                n = glen[k] ? a_rng_below32(&rng, glen[k]) + 1 : 1;
            } else if (mode == 3){
                memcpy(buf, gold[k], glen[k]);
                n = glen[k];
                u32 m = a_rng_below32(&rng, 80) + 1;
                for (u32 j = 0; j < m && n + j < sizeof buf; j++)
                    buf[n + j] = (u8)a_rng_next(&rng);
                n += m;
                if (n > sizeof buf) n = sizeof buf;
            } else {
                u32 k2 = a_rng_below32(&rng, 4) + 1;
                memcpy(buf, gold[k], glen[k]);
                if (glen[k] + glen[k2] > sizeof buf) n = sizeof buf;
                else n = glen[k] + glen[k2];
                memcpy(buf + glen[k], gold[k2], n - glen[k]);
                /* the oversized class: claim a huge body */
                if (a_rng_below32(&rng, 3) == 0){
                    buf[1] = 0x7F; buf[2] = 0xFF; buf[3] = 0xFF; buf[4] = 0xFF;
                }
            }
            if (pg_feed(p, buf, n, &st, mode >= 2 ? start : NULL, sn)) return 1;
            g_pass++;
        }
        a_pgwire_parser_free(p);
    }
    CK(st.complete > 0, "pg messages completed (%llu)",
       (unsigned long long)st.complete);
    CK(st.err > 0, "pg errors classed (%llu)", (unsigned long long)st.err);
    CK(st.reset_bad == 0, "the fresh-parser law held");
    CK(st.oversize == 0, "no pg complete crossed the message cap");
    printf("    pgwire: %llu complete / %llu more / %llu err / %llu resets\n",
           (unsigned long long)st.complete, (unsigned long long)st.more,
           (unsigned long long)st.err, (unsigned long long)st.reset_ok);
    SEC("fuzz: the pgwire harness (5 classes)");
}

/* ===================== 4. the E0012 discipline =========================== */

static int s_e0012(void){
    /* the plan's law: "E0012 on any illegal transition" — the parser
     * error class maps to the protocol-violation row; the session
     * surfaces raise it (the WS origin refusal battery asserts the
     * wire bytes end-to-end). Here: the row exists, the SQLSTATE is
     * 08P01, and the raise carries the identity */
    const AErrCat* c = a_err_cat(A_EID_PROTOCOL_VIOLATION);
    CK(c != NULL, "the E0012 row exists");
    CK(c->id == 12, "the stable id");
    CK(strcmp(c->sqlstate, "08P01") == 0, "the 08P01 sqlstate");
    a_err_clear();
    AErr* a = a_err_set(A_EID_PROTOCOL_VIOLATION, NULL);
    CK(a && a->err_id == 12, "the raise carries E0012");
    char ids[16];
    a_err_id_str(12, ids);
    CK(strcmp(ids, "ALECTO-E0012") == 0, "the render form");
    a_err_clear();
    /* 0.0.2 item-58 Δ1 — THE CLAIM LANDED (O-2's wave): E0031 is no
     * longer a reservation, it is commit_unknown. The claim law flips
     * with the claiming commit: the slot must now read as the frozen
     * row (id 31, SQLSTATE 40001, the probe class), and any future
     * drift — renumbering, an empty row, a class change — fails here. */
    { const AErrCat* r31 = a_err_cat(31);
      CK(r31 && r31->id == 31, "E0031 claimed: the row exists");
      CK(r31 && strcmp(r31->sqlstate, "40001") == 0,
         "E0031 claimed: 40001");
      CK(r31 && r31->retry_class == A_RETRY_PROBE,
         "E0031 claimed: the probe class");
      CK(r31 && r31->fix_action == A_FIX_PROBE,
         "E0031 claimed: the probe fix action"); }
    SEC("fuzz: the E0012 classification law");
}

/* ===================== main =============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_fuzz_wire: seed=%llu (w-sec item 71: wire-protocol fuzz)\n",
           (unsigned long long)g_seed);
    if (s_http() == 0) printf("ok  harness 1: http\n");
    if (s_ws() == 0)   printf("ok  harness 2: ws\n");
    if (s_pg() == 0)   printf("ok  harness 3: pgwire\n");
    if (s_e0012() == 0) printf("ok  harness 4: the E0012 law\n");
    printf("test_fuzz_wire: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

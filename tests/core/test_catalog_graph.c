/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 1D battery: tuple codec order property, catalog DDL over
 * a live two-node raft cluster, graph primitives + soak.
 *
 * Standalone main. Deterministic: every seed derives from argv[1] (default
 * 42) via a_rng_seed/g_env_sim_new — no time(), no rand().
 * Exit 0 on pass; last line "test_catalog_graph: N/N passed".
 *
 * The cluster test runs the REAL node stack (ANode: raft + xport + raft-
 * mode db) under the sim env with a deterministic zero-latency loopback
 * hook and a hand-driven 2ms tick pump — the same shape of drive loop the
 * chaos kernel uses, minus the chaos. */

#include "alecto.h"
#include "tuple.h"
#include "catalog.h"
#include "graph.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include "cluster.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static u64 g_seed = 42;

static int g_pass = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
static int g_fail = 0;
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* =====================================================================
 * tuple codec — the order property
 * ===================================================================== */

typedef struct ETup {
    u64 a;
    i64 b;
    double c;
    u8  s[20];
    u32 slen;
    u32 idx;
    u8  enc[104];        /* 32 prefix + 8+8+8 + string (worst 20*2+1) */
    u32 elen;
} ETup;

/* the total order on doubles induced by the sortable encoding */
static u64 f64_key(double d){
    u64 bits;
    memcpy(&bits, &d, 8);
    if (bits >> 63) bits = ~bits;
    else             bits ^= 0x8000000000000000ull;
    return bits;
}

static int tup_cmp_fields(const ETup* p, const ETup* q){
    if (p->a != q->a) return p->a < q->a ? -1 : 1;
    if (p->b != q->b) return p->b < q->b ? -1 : 1;
    u64 fc = f64_key(p->c), fd = f64_key(q->c);
    if (fc != fd) return fc < fd ? -1 : 1;
    u32 m = p->slen < q->slen ? p->slen : q->slen;
    int c = memcmp(p->s, q->s, m);
    if (c) return c < 0 ? -1 : 1;
    if (p->slen != q->slen) return p->slen < q->slen ? -1 : 1;
    return 0;
}

static int cmp_by_enc(const void* x, const void* y){
    const ETup* p = (const ETup*)x, *q = (const ETup*)y;
    int c = a_tup_cmp(p->enc, p->elen, q->enc, q->elen);
    if (c) return c;
    return p->idx < q->idx ? -1 : (p->idx > q->idx ? 1 : 0);
}

static int cmp_by_tup(const void* x, const void* y){
    const ETup* p = (const ETup*)x, *q = (const ETup*)y;
    int c = tup_cmp_fields(p, q);
    if (c) return c;
    return p->idx < q->idx ? -1 : (p->idx > q->idx ? 1 : 0);
}

static double gen_f64(ARng* r){
    /* finite doubles: every exponent except 0x7FF, both signs — subnormals
     * included; NaN/inf are covered by the targeted vectors */
    u64 bits = a_rng_next(r) & 0x000FFFFFFFFFFFFFull;
    bits |= (u64)a_rng_below32(r, 2047) << 52;
    bits |= (a_rng_next(r) & 1ull) << 63;
    double d;
    memcpy(&d, &bits, 8);
    return d;
}

static void gen_str(ARng* r, u8* s, u32* len_out, u32 maxlen, int allow_empty){
    u32 n = allow_empty ? a_rng_below32(r, maxlen + 1)
                        : 1 + a_rng_below32(r, maxlen);
    for (u32 i = 0; i < n; i++) s[i] = (u8)a_rng_below32(r, 256);
    *len_out = n;
}

static void tup_encode(ETup* t){
    ATupBuf tb = { t->enc, 0, (u32)sizeof t->enc, 0 };
    u32 off = a_tup_key_prefix(&tb, 1, 2, 3, 4);
    a_tup_u64(&tb, t->a);
    a_tup_i64(&tb, t->b);
    a_tup_f64(&tb, t->c);
    a_tup_str(&tb, (const char*)t->s, t->slen);
    t->elen = tb.len;
    (void)off;
}

/* dec_str returns a pointer into the buffer plus the DECODED length; with
 * embedded NULs the region holds 00 01 escape pairs. This walks the span
 * and compares against the raw bytes — the exact documented semantics. */
static int span_matches(const u8* span, u32 declen, const u8* raw, u32 rawlen){
    if (declen != rawlen) return 0;
    u32 si = 0, di = 0;
    while (di < declen){
        if (span[si] == 0x00){
            if (raw[di] != 0x00) return 0;
            si += 2;                        /* escaped NUL */
        } else {
            if (span[si] != raw[di]) return 0;
            si += 1;
        }
        di++;
    }
    return 1;
}

/* sort both ways on a corpus, require the identical permutation, and
 * decode-verify every encoding in place */
static int order_corpus(ETup* t, ETup* b, u32 n, const char* what){
    memcpy(b, t, (size_t)n * sizeof *t);
    qsort(t, n, sizeof *t, cmp_by_enc);
    qsort(b, n, sizeof *b, cmp_by_tup);

    for (u32 i = 0; i < n; i++){
        CHECK(t[i].idx == b[i].idx,
              "%s: permutation mismatch at %u: enc-idx %u vs tup-idx %u",
              what, i, t[i].idx, b[i].idx);
        if (i){
            CHECK(a_tup_cmp(t[i-1].enc, t[i-1].elen, t[i].enc, t[i].elen) <= 0,
                  "%s: encodings not sorted at %u", what, i);
            /* equal encodings must imply equal tuples (codec injectivity) */
            if (a_tup_cmp(t[i-1].enc, t[i-1].elen, t[i].enc, t[i].elen) == 0
                && t[i-1].idx != t[i].idx)
                CHECK(tup_cmp_fields(&t[i-1], &t[i]) == 0,
                      "%s: equal encodings, different tuples at %u", what, i);
        }
        /* decode-verify in place: prefix quadruple, fields, exact span */
        u32 pos = 0;
        u64 ns, br, tid, ix, av;
        i64 bv;
        double cv;
        const u8* sp;
        u32 sl;
        CHECK(a_tup_dec_u64(t[i].enc, t[i].elen, &pos, &ns) == A_OK && ns == 1 &&
              a_tup_dec_u64(t[i].enc, t[i].elen, &pos, &br) == A_OK && br == 2 &&
              a_tup_dec_u64(t[i].enc, t[i].elen, &pos, &tid) == A_OK && tid == 3 &&
              a_tup_dec_u64(t[i].enc, t[i].elen, &pos, &ix) == A_OK && ix == 4,
              "%s: prefix decode at %u", what, i);
        CHECK(a_tup_dec_u64(t[i].enc, t[i].elen, &pos, &av) == A_OK && av == t[i].a &&
              a_tup_dec_i64(t[i].enc, t[i].elen, &pos, &bv) == A_OK && bv == t[i].b &&
              a_tup_dec_f64(t[i].enc, t[i].elen, &pos, &cv) == A_OK &&
              memcmp(&cv, &t[i].c, 8) == 0,
              "%s: field decode at %u", what, i);
        CHECK(a_tup_dec_str(t[i].enc, t[i].elen, &pos, &sp, &sl) == A_OK &&
              span_matches(sp, sl, t[i].s, t[i].slen) && pos == t[i].elen,
              "%s: string decode at %u", what, i);
    }
    return 0;
}

static int t_tuple_order(void){
    /* corpus 1: mixed columns — ties in the numerics are measure-zero, so
     * nearly every comparison resolves before the string column */
    const u32 N1 = 100000;
    ETup* t = (ETup*)malloc((size_t)N1 * sizeof *t);
    ETup* b = (ETup*)malloc((size_t)N1 * sizeof *b);
    CHECK(t && b, "oom");
    ARng r = a_rng_seed(g_seed, 101);
    for (u32 i = 0; i < N1; i++){
        t[i].a = a_rng_next(&r);
        t[i].b = (i64)a_rng_next(&r);
        t[i].c = gen_f64(&r);
        gen_str(&r, t[i].s, &t[i].slen, 16, 0);
        t[i].idx = i;
        tup_encode(&t[i]);
        CHECK(!((ATupBuf*)NULL), "unreachable");
        CHECK(t[i].elen >= 32 + 24 + 1, "enc too small at %u", i);
    }
    int rc = order_corpus(t, b, N1, "mixed");
    free(t); free(b);
    if (rc) return 1;

    /* corpus 2: all numerics equal — every comparison lands in the string
     * column, with NUL-heavy random bytes hammering the escape scheme */
    const u32 N2 = 20000;
    t = (ETup*)malloc((size_t)N2 * sizeof *t);
    b = (ETup*)malloc((size_t)N2 * sizeof *b);
    CHECK(t && b, "oom");
    r = a_rng_seed(g_seed, 102);
    for (u32 i = 0; i < N2; i++){
        t[i].a = 7;
        t[i].b = -7;
        t[i].c = 0.5;
        gen_str(&r, t[i].s, &t[i].slen, 16, 1);      /* includes "" */
        t[i].idx = i;
        tup_encode(&t[i]);
    }
    rc = order_corpus(t, b, N2, "strings");
    free(t); free(b);
    if (rc) return 1;

    OK("tuple order property (100k mixed + 20k string)");
}

static int t_tuple_targeted(void){
    /* i64: -1 < 0 < 1, and the full range */
    {
        u8 e0[8], e1[8], e2[8], emn[8], emx[8];
        ATupBuf b0 = { e0, 0, 8, 0 }, b1 = { e1, 0, 8, 0 }, b2 = { e2, 0, 8, 0 };
        ATupBuf bmn = { emn, 0, 8, 0 }, bmx = { emx, 0, 8, 0 };
        a_tup_i64(&b0, -1); a_tup_i64(&b1, 0); a_tup_i64(&b2, 1);
        a_tup_i64(&bmn, INT64_MIN); a_tup_i64(&bmx, INT64_MAX);
        CHECK(a_tup_cmp(e0, 8, e1, 8) < 0 && a_tup_cmp(e1, 8, e2, 8) < 0,
              "i64 -1<0<1");
        CHECK(a_tup_cmp(emn, 8, emx, 8) < 0 && a_tup_cmp(emn, 8, e0, 8) < 0 &&
              a_tup_cmp(e2, 8, emx, 8) < 0, "i64 extremes");
    }
    /* f64 total order: -NaN < -inf < -1.5 < -0 < +0 < 2.5 < +inf < +NaN */
    {
        double seq[8];
        u8 enc[8][8];
        u64 bits[8] = {
            0xFFF8000000000000ull,   /* -NaN */
            0xFFF0000000000000ull,   /* -inf */
            0, 0, 0, 0,
            0x7FF0000000000000ull,   /* +inf */
            0x7FF8000000000000ull,   /* +NaN */
        };
        double m15 = -1.5, m0 = -0.0, p0 = 0.0, p25 = 2.5;
        memcpy(&bits[2], &m15, 8); memcpy(&bits[3], &m0, 8);
        memcpy(&bits[4], &p0, 8);  memcpy(&bits[5], &p25, 8);
        for (int i = 0; i < 8; i++){
            memcpy(&seq[i], &bits[i], 8);
            ATupBuf tb = { enc[i], 0, 8, 0 };
            a_tup_f64(&tb, seq[i]);
        }
        for (int i = 0; i + 1 < 8; i++)
            CHECK(a_tup_cmp(enc[i], 8, enc[i+1], 8) < 0,
                  "f64 order broken at %d", i);
        u8 dup[8]; ATupBuf d = { dup, 0, 8, 0 };
        a_tup_f64(&d, 2.5);
        CHECK(a_tup_cmp(dup, 8, enc[5], 8) == 0, "f64 equal compare");
    }
    /* strings: "" < "a" < "ab" < "abc" < "b"; prefix rule */
    {
        const char* ss[] = { "", "a", "ab", "abc", "b", "a\0b" };
        u8 enc[6][16];
        u32 len[6];
        for (int i = 0; i < 6; i++){
            ATupBuf tb = { enc[i], 0, 16, 0 };
            u32 sl = (u32)(i == 5 ? 3 : strlen(ss[i]));
            a_tup_str(&tb, ss[i], sl);
            len[i] = tb.len;
        }
        for (int i = 0; i + 1 < 5; i++)
            CHECK(a_tup_cmp(enc[i], len[i], enc[i+1], len[i+1]) < 0,
                  "string order at %d", i);
        CHECK(a_tup_cmp(enc[1], len[1], enc[5], len[5]) < 0,
              "'a' < 'a\\0b' (embedded NUL extends)");
        /* byte-prefix semantics: the encoded 'ab' (61 62 00) is NOT a
         * byte-prefix of encoded 'abc' (61 62 63 00) — the terminator
         * participates. Byte-prefix matching serves key-prefix ranges
         * (namespace|branch|table|index), exercised in t_tuple_corrupt. */
        CHECK(!a_tup_has_prefix(enc[3], len[3], enc[2], len[2]),
              "terminator participates in byte-prefix");
        CHECK(a_tup_has_prefix(enc[2], len[2], enc[2], len[2] - 1),
              "self byte-prefix");
        CHECK(a_tup_cmp(enc[2], len[2], enc[2], len[2]) == 0, "self compare");
    }
    /* desc = bitwise NOT of asc, byte for byte, for every type; and for
     * NUL-free values it inverts the order exactly */
    {
        u64 uv[] = { 1, 2 };
        i64 iv[] = { -1, 5 };
        double dv[] = { -1.5, 2.5 };
        const char* sv[] = { "", "a", "ab", "abc", "b", "z" };
        for (int k = 0; k < 2; k++){
            u8 a8[8], d8[8];
            ATupBuf ba = { a8, 0, 8, 0 }, bd = { d8, 0, 8, 0 };
            a_tup_u64(&ba, uv[k]); a_tup_u64_desc(&bd, uv[k]);
            CHECK(bd.len == ba.len, "u64 desc len");
            for (u32 j = 0; j < 8; j++)
                CHECK(d8[j] == (u8)~a8[j], "u64 desc byte %u", j);
            ATupBuf b2a = { a8, 0, 8, 0 }, b2d = { d8, 0, 8, 0 };
            a_tup_i64(&b2a, iv[k]); a_tup_i64_desc(&b2d, iv[k]);
            for (u32 j = 0; j < 8; j++)
                CHECK(d8[j] == (u8)~a8[j], "i64 desc byte %u", j);
            ATupBuf b3a = { a8, 0, 8, 0 }, b3d = { d8, 0, 8, 0 };
            a_tup_f64(&b3a, dv[k]); a_tup_f64_desc(&b3d, dv[k]);
            for (u32 j = 0; j < 8; j++)
                CHECK(d8[j] == (u8)~a8[j], "f64 desc byte %u", j);
        }
        for (int i = 0; i < 5; i++){
            u8 a1[16], d1[16], a2[16], d2[16];
            ATupBuf ba1 = { a1, 0, 16, 0 }, bd1 = { d1, 0, 16, 0 };
            ATupBuf ba2 = { a2, 0, 16, 0 }, bd2 = { d2, 0, 16, 0 };
            a_tup_str(&ba1, sv[i], (u32)strlen(sv[i]));
            a_tup_str_desc(&bd1, sv[i], (u32)strlen(sv[i]));
            a_tup_str(&ba2, sv[i+1], (u32)strlen(sv[i+1]));
            a_tup_str_desc(&bd2, sv[i+1], (u32)strlen(sv[i+1]));
            CHECK(bd1.len == ba1.len, "str desc len");
            for (u32 j = 0; j < ba1.len; j++)
                CHECK(d1[j] == (u8)~a1[j], "str desc byte %u", j);
            CHECK(a_tup_cmp(a1, ba1.len, a2, ba2.len) < 0, "str asc %d", i);
            CHECK(a_tup_cmp(d1, bd1.len, d2, bd2.len) > 0, "str desc %d", i);
        }
        /* desc inversion for the numeric pairs */
        {
            u8 a1[8], d1[8], a2[8], d2[8];
            ATupBuf x = { a1, 0, 8, 0 }, y = { d1, 0, 8, 0 };
            a_tup_u64(&x, 1); a_tup_u64_desc(&y, 1);
            ATupBuf x2 = { a2, 0, 8, 0 }, y2 = { d2, 0, 8, 0 };
            a_tup_u64(&x2, 2); a_tup_u64_desc(&y2, 2);
            CHECK(a_tup_cmp(a1, 8, a2, 8) < 0 && a_tup_cmp(d1, 8, d2, 8) > 0,
                  "u64 desc inverts");
            ATupBuf x3 = { a1, 0, 8, 0 }, y3 = { d1, 0, 8, 0 };
            a_tup_i64(&x3, -1); a_tup_i64_desc(&y3, -1);
            ATupBuf x4 = { a2, 0, 8, 0 }, y4 = { d2, 0, 8, 0 };
            a_tup_i64(&x4, 5); a_tup_i64_desc(&y4, 5);
            CHECK(a_tup_cmp(a1, 8, a2, 8) < 0 && a_tup_cmp(d1, 8, d2, 8) > 0,
                  "i64 desc inverts");
            ATupBuf x5 = { a1, 0, 8, 0 }, y5 = { d1, 0, 8, 0 };
            a_tup_f64(&x5, -1.5); a_tup_f64_desc(&y5, -1.5);
            ATupBuf x6 = { a2, 0, 8, 0 }, y6 = { d2, 0, 8, 0 };
            a_tup_f64(&x6, 2.5); a_tup_f64_desc(&y6, 2.5);
            CHECK(a_tup_cmp(a1, 8, a2, 8) < 0 && a_tup_cmp(d1, 8, d2, 8) > 0,
                  "f64 desc inverts");
        }
    }
    /* escape roundtrips: exact bytes and decode inversion */
    {
        static const struct { const char* raw; u32 n; u32 enclen; u8 enc[8]; } v[] = {
            { "",      0, 1, { 0x00 } },
            { "a",     1, 2, { 'a', 0x00 } },
            { "a\0b",  3, 5, { 'a', 0x00, 0x01, 'b', 0x00 } },
            { "a\0\0", 3, 6, { 'a', 0x00, 0x01, 0x00, 0x01, 0x00 } },
        };
        for (size_t i = 0; i < sizeof v / sizeof v[0]; i++){
            u8 buf[16];
            ATupBuf tb = { buf, 0, 16, 0 };
            a_tup_str(&tb, v[i].raw, v[i].n);
            CHECK(tb.len == v[i].enclen, "escape enc len %zu", i);
            CHECK(memcmp(buf, v[i].enc, v[i].enclen) == 0, "escape enc bytes %zu", i);
            u32 pos = 0;
            const u8* sp; u32 sl;
            CHECK(a_tup_dec_str(buf, tb.len, &pos, &sp, &sl) == A_OK,
                  "escape dec %zu", i);
            CHECK(span_matches(sp, sl, (const u8*)v[i].raw, v[i].n),
                  "escape roundtrip %zu", i);
            CHECK(pos == tb.len, "escape pos %zu", i);
        }
        /* raw byte 0x01 next to an escape: 'a', NUL, 0x01 */
        {
            const u8 raw[3] = { 'a', 0x00, 0x01 };
            u8 buf[16];
            ATupBuf tb = { buf, 0, 16, 0 };
            a_tup_str(&tb, (const char*)raw, 3);
            CHECK(tb.len == 5 && buf[0]=='a' && buf[1]==0x00 && buf[2]==0x01 &&
                  buf[3]==0x01 && buf[4]==0x00, "escape adjacency bytes");
            u32 pos = 0; const u8* sp; u32 sl;
            CHECK(a_tup_dec_str(buf, tb.len, &pos, &sp, &sl) == A_OK && sl == 3,
                  "escape adjacency decode");
        }
    }
    /* key prefix: exact bytes, return value, overflow behavior */
    {
        u8 p[40];
        ATupBuf tb = { p, 0, 40, 0 };
        u32 r = a_tup_key_prefix(&tb, 0x0102030405060708ull, 9, 10, 11);
        CHECK(r == 32 && tb.len == 32, "prefix len");
        u64 want[4] = { 0x0102030405060708ull, 9, 10, 11 };
        for (int i = 0; i < 4; i++){
            u64 be = 0;
            for (int j = 0; j < 8; j++) be = (be << 8) | p[i*8 + j];
            CHECK(be == want[i], "prefix word %d", i);
        }
        u8 small[9];
        ATupBuf sb = { small, 0, 9, 0 };
        a_tup_key_prefix(&sb, 1, 2, 3, 4);
        CHECK(sb.oom == 1 && sb.len == 8, "prefix oom");
        a_tup_u64(&sb, 7);
        CHECK(sb.oom == 1 && sb.len == 8, "post-oom append is a no-op");
    }
    OK("tuple targeted vectors (NaN, desc, escapes, prefix)");
}

static int t_tuple_corrupt(void){
    u8 buf[64];
    u32 pos;
    u64 v64;
    i64 vi;
    double d;
    const u8* sp;
    u32 sl;

    /* fixed-width truncation */
    {
        u8 seven[7] = {1,2,3,4,5,6,7};
        pos = 0;
        CHECK(a_tup_dec_u64(seven, 7, &pos, &v64) == A_ERR_CORRUPT, "u64 short");
        CHECK(pos == 0, "pos untouched on corrupt");
        CHECK(a_tup_dec_i64(seven, 7, &pos, &vi) == A_ERR_CORRUPT, "i64 short");
        CHECK(a_tup_dec_f64(seven, 7, &pos, &d) == A_ERR_CORRUPT, "f64 short");
        CHECK(a_tup_dec_u64(seven, 7, &pos, &v64) == A_ERR_CORRUPT, "u64 short2");
    }
    /* string: no terminator */
    {
        u8 abc[3] = { 'a', 'b', 'c' };
        pos = 0;
        CHECK(a_tup_dec_str(abc, 3, &pos, &sp, &sl) == A_ERR_CORRUPT,
              "no terminator");
        CHECK(pos == 0, "pos untouched");
    }
    /* string: escape pair truncated at buffer end */
    {
        u8 torn[3] = { 'a', 0x00, 0x01 };
        pos = 0;
        CHECK(a_tup_dec_str(torn, 3, &pos, &sp, &sl) == A_ERR_CORRUPT,
              "torn escape");
    }
    /* string: terminator as the final byte is legal (string-at-end) */
    {
        u8 at[2] = { 'a', 0x00 };
        pos = 0;
        CHECK(a_tup_dec_str(at, 2, &pos, &sp, &sl) == A_OK && sl == 1 &&
              sp[0] == 'a' && pos == 2, "terminator at EOF");
    }
    /* string: empty buffer */
    CHECK(a_tup_dec_str(buf, 0, &pos, &sp, &sl) == A_ERR_CORRUPT, "empty buf");
    /* string: empty string is just the terminator */
    {
        u8 e[1] = { 0x00 };
        pos = 0;
        CHECK(a_tup_dec_str(e, 1, &pos, &sp, &sl) == A_OK && sl == 0 && pos == 1,
              "empty string");
    }
    /* pos beyond len */
    pos = 5;
    CHECK(a_tup_dec_u64(buf, 4, &pos, &v64) == A_ERR_CORRUPT, "pos > len");
    /* composite roundtrip through the full cursor */
    {
        ATupBuf tb = { buf, 0, 64, 0 };
        a_tup_key_prefix(&tb, 11, 22, 33, 44);
        a_tup_u64(&tb, 0x1122334455667788ull);
        a_tup_i64(&tb, -12345);
        a_tup_f64(&tb, 6.5);
        a_tup_str(&tb, "x", 1);
        CHECK(!tb.oom, "composite oom");
        pos = 0;
        u64 w;
        CHECK(a_tup_dec_u64(buf, tb.len, &pos, &w) == A_OK && w == 11 &&
              a_tup_dec_u64(buf, tb.len, &pos, &w) == A_OK && w == 22 &&
              a_tup_dec_u64(buf, tb.len, &pos, &w) == A_OK && w == 33 &&
              a_tup_dec_u64(buf, tb.len, &pos, &w) == A_OK && w == 44,
              "composite prefix");
        CHECK(a_tup_dec_u64(buf, tb.len, &pos, &v64) == A_OK &&
              v64 == 0x1122334455667788ull, "composite u64");
        CHECK(a_tup_dec_i64(buf, tb.len, &pos, &vi) == A_OK && vi == -12345,
              "composite i64");
        CHECK(a_tup_dec_f64(buf, tb.len, &pos, &d) == A_OK && d == 6.5,
              "composite f64");
        CHECK(a_tup_dec_str(buf, tb.len, &pos, &sp, &sl) == A_OK && sl == 1 &&
              sp[0] == 'x' && pos == tb.len, "composite str");
        /* prefix match on the composite */
        u8 pref[32];
        ATupBuf pb = { pref, 0, 32, 0 };
        a_tup_key_prefix(&pb, 11, 22, 33, 44);
        CHECK(a_tup_has_prefix(buf, tb.len, pref, pb.len), "composite prefix cmp");
    }
    /* ATupBuf oom discipline */
    {
        u8 ob[12];
        ATupBuf obb = { ob, 0, 12, 0 };
        a_tup_u64(&obb, 5);
        CHECK(obb.len == 8 && !obb.oom, "first fits");
        a_tup_str(&obb, "abc", 3);       /* needs 4 bytes, only 4 left: fits */
        CHECK(obb.len == 12 && !obb.oom, "second fills");
        a_tup_u64(&obb, 6);
        CHECK(obb.oom == 1 && obb.len == 12, "overflow flags oom");
        a_tup_str(&obb, "x", 1);
        CHECK(obb.oom == 1 && obb.len == 12, "post-oom no-op");
        a_tup_str_desc(&obb, "x", 1);
        CHECK(obb.oom == 1 && obb.len == 12, "post-oom no-op desc");
    }
    OK("tuple corruption vectors");
}

/* =====================================================================
 * catalog — descriptor codec + fold determinism
 * ===================================================================== */

static void build_def(ATableDef* d, const char* name, u32 ncols, u32 nkey){
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = ncols;
    d->nkeycols = nkey;
    d->flags = 0x600D0000u;
    static const char* cn[16] = { "id", "paid", "name", "ts", "amount", "kind",
                                  "src", "ref", "payload", "meta", "j", "k",
                                  "m", "n", "o", "p" };
    for (u32 i = 0; i < ncols && i < 16; i++){
        snprintf(d->cols[i].name, sizeof d->cols[i].name, "%s_%u", cn[i], i);
        d->cols[i].type = (u8)(i % 8);
        d->cols[i].nullable = (u8)(i & 1);
    }
}

static int t_cat_codec(void){
    ATableDef d;
    memset(&d, 0, sizeof d);
    for (u32 i = 0; i < A_NAME_MAX - 1; i++) d.name[i] = (char)('A' + i % 26);
    d.id = 0x1234;
    d.ncols = A_CAT_MAX_COLS;
    d.flags = 0xDEADBEEFu;
    d.nkeycols = 3;
    for (u32 i = 0; i < d.ncols; i++){
        for (u32 j = 0; j < 31; j++)
            d.cols[i].name[j] = (char)('a' + (i + j) % 26);
        d.cols[i].type = (u8)(i % 8);
        d.cols[i].nullable = (u8)(i & 1);
    }

    u32 need = a_cat_table_encode(NULL, 0, &d);
    CHECK(need > 600 && need <= 1024, "sizing call: need=%u", need);
    u8 buf[1024];
    u32 n = a_cat_table_encode(buf, sizeof buf, &d);
    CHECK(n == need, "encode len %u vs need %u", n, need);
    CHECK(a_cat_table_encode(buf, need - 1, &d) == 0, "overflow rejected");

    ATableDef e;
    CHECK(a_cat_table_decode(buf, n, &e) == A_OK, "decode");
    CHECK(e.id == d.id && e.ncols == d.ncols && e.flags == d.flags &&
          e.nkeycols == d.nkeycols, "scalar fields");
    CHECK(strcmp(e.name, d.name) == 0, "table name");
    for (u32 i = 0; i < d.ncols; i++){
        CHECK(strcmp(e.cols[i].name, d.cols[i].name) == 0 &&
              e.cols[i].type == d.cols[i].type &&
              e.cols[i].nullable == d.cols[i].nullable, "col %u", i);
    }
    /* canonical: re-encode is byte-identical */
    u8 buf2[1024];
    CHECK(a_cat_table_encode(buf2, sizeof buf2, &e) == n &&
          memcmp(buf, buf2, n) == 0, "canonical re-encode");

    /* corruption vectors */
    CHECK(a_cat_table_decode(buf, n - 1, &e) == A_ERR_CORRUPT, "truncated");
    CHECK(a_cat_table_decode(NULL, n, &e) == A_ERR_CORRUPT, "null buf");
    u8 bad = 9;
    CHECK(a_cat_table_decode(&bad, 1, &e) == A_ERR_CORRUPT, "bad version");
    buf[2 + (A_NAME_MAX - 1) + 8] = 17;      /* ncols = 17 (LE32 at that offset) */
    CHECK(a_cat_table_decode(buf, n, &e) == A_ERR_CORRUPT, "ncols > max");

    /* fold determinism + domain separation (fixed vectors) */
    {
        u8 key[40];
        ATupBuf tb = { key, 0, 40, 0 };
        a_tup_key_prefix(&tb, 1, 2, 77, 4);
        a_tup_u64(&tb, 42);
        a_tup_str(&tb, "k", 1);
        u32 klen = tb.len;
        u64 f1 = a_catalog_fold_key(77, key, klen);
        CHECK(f1 == a_catalog_fold_key(77, key, klen), "fold determinism");
        CHECK(f1 != a_catalog_fold_key(78, key, klen), "fold table separation");
        u64 f2 = a_catalog_fold_key(77, key, klen - 1);
        CHECK(f2 != f1, "fold length sensitivity");
        CHECK(a_catalog_fold_key(9, NULL, 0) == a_catalog_fold_key(9, NULL, 0),
              "fold empty");
    }
    OK("catalog descriptor codec + fold");
}

/* =====================================================================
 * catalog — live two-node raft cluster (deterministic loopback + pump)
 * ===================================================================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;

static int m_send_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;    /* cwnd keeps this far off */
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
    g_ctnow += 2000;                     /* 2ms of virtual time per step */
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();                           /* zero latency: cascade to quiescence */
}

static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}

/* pump conditions (context via file-scope targets) */
static u64 g_wid;
static int g_wpresent;
static u32 g_wncols;
static ACatalog* g_wcat;
static u32 g_wkind, g_wslot;
static u32 g_wmlen;          /* expected blob length (waits out rewrites) */
static u64 g_wcounter;

static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) || a_node_is_leader_of(g_cnode[1], 0);
}
static int cond_table(void){
    ATableDef d;
    int rc = a_catalog_get(g_wcat, g_wid, &d);
    if (g_wpresent) return rc == A_OK && (!g_wncols || d.ncols == g_wncols);
    return rc == A_ERR_NOTFOUND;
}
static int cond_meta(void){
    u8 b[512]; u32 l = 0;
    int rc = a_catalog_get_meta(g_wcat, g_wid, g_wkind, g_wslot, b, sizeof b, &l);
    if (g_wpresent) return rc == A_OK && l == g_wmlen;
    return rc == A_ERR_NOTFOUND;
}
static int cond_counter(void){
    for (int i = 0; i < 2; i++){
        u64 v = 0;
        if (a_db_get(a_node_db(g_cnode[i]), A_CAT_BAND, &v, 0) != A_OK) return 0;
        if (v != g_wcounter) return 0;
    }
    return 1;
}
static int cond_count(void){
    return a_catalog_count(g_wcat) == (int)g_wcounter;
}

static int t_catalog_ddl(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 400 + (u64)i);
        CHECK(g_cenv[i] != NULL, "sim env");
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send_hook;     /* zero sim latency: pump owns time */
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;                   /* catalog band maps to group 0 */
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/catnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CHECK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CHECK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CHECK(m_pump(cond_leader, 1500) == 0, "no leader elected (3s virtual)");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    int foll = 1 - lead;
    ACatalog* lc = g_ccat[lead];

    /* a non-leader catalog refuses writes with A_ERR_BUSY (found semantics) */
    {
        ATableDef junk;
        build_def(&junk, "junk", 1, 1);
        u64 id;
        CHECK(a_catalog_create_table(g_ccat[foll], &junk, &id) == A_ERR_BUSY,
              "follower create must refuse");
    }

    /* invalid defs are rejected loudly before any submit */
    {
        ATableDef bad;
        build_def(&bad, "bad", 1, 1);
        bad.ncols = A_CAT_MAX_COLS + 1;
        u64 id;
        CHECK(a_catalog_create_table(lc, &bad, &id) == A_ERR_CORRUPT,
              "oversized def rejected");
        build_def(&bad, "bad2", 2, 3);
        CHECK(a_catalog_create_table(lc, &bad, &id) == A_ERR_CORRUPT,
              "nkeycols > ncols rejected");
    }

    /* --- create three tables; ids 1,2,3; rows replicate to both nodes --- */
    ATableDef defs[3];
    u64 ids[3] = { 0, 0, 0 };
    build_def(&defs[0], "users", 3, 1);
    build_def(&defs[1], "orders", 4, 2);
    build_def(&defs[2], "events", 16, 1);       /* full-width descriptor */
    for (u32 i = 0; i < 3; i++){
        CHECK(a_catalog_create_table(lc, &defs[i], &ids[i]) == A_OK,
              "create %u", i);
        CHECK(ids[i] == i + 1, "id sequence: got %llu want %u",
              (unsigned long long)ids[i], i + 1);
        g_wid = ids[i];
        g_wpresent = 1;
        g_wncols = defs[i].ncols;
        g_wcat = g_ccat[0];
        CHECK(m_pump(cond_table, 1500) == 0, "table %u not visible on leader", i);
        g_wcat = g_ccat[1];
        CHECK(m_pump(cond_table, 1500) == 0, "table %u not replicated to follower", i);
        g_wcounter = ids[i];
        CHECK(m_pump(cond_counter, 1500) == 0,
              "counter %llu not applied on both nodes", (unsigned long long)ids[i]);
    }

    /* readers on both nodes */
    for (int n = 0; n < 2; n++){
        ATableDef got;
        CHECK(a_catalog_count(g_ccat[n]) == 3, "count on node %d", n);
        CHECK(a_catalog_get(g_ccat[n], 2, &got) == A_OK &&
              got.ncols == 4 && got.id == 2 && strcmp(got.name, "orders") == 0,
              "get(2) on node %d", n);
        CHECK(a_catalog_get(g_ccat[n], 999, &got) == A_ERR_NOTFOUND,
              "absent id on node %d", n);
        CHECK(a_catalog_get(g_ccat[n], 0, &got) == A_ERR_NOTFOUND,
              "reserved id 0 on node %d", n);
        CHECK(a_catalog_lookup(g_ccat[n], "events", &got) == A_OK &&
              got.ncols == 16 && got.id == 3, "lookup events on node %d", n);
        CHECK(a_catalog_lookup(g_ccat[n], "nope", &got) == A_ERR_NOTFOUND,
              "lookup miss on node %d", n);
    }

    /* --- alter table 1: 3 cols -> 4 cols --- */
    {
        ATableDef t1b;
        build_def(&t1b, "users", 4, 1);
        CHECK(a_catalog_alter_table(lc, 1, &t1b) == A_OK, "alter");
        CHECK(a_catalog_alter_table(lc, 999, &t1b) == A_ERR_NOTFOUND,
              "alter absent");
        g_wid = 1;
        g_wpresent = 1;
        g_wncols = 4;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_table, 1500) == 0, "alter not visible on node %d", n);
        }
    }

    /* --- meta blobs: small, sub-word, chunked (200B), overwritten, deleted --- */
    {
        u8 blob8[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_RLS, 0, blob8, 8) == A_OK,
              "put rls");
        g_wid = 4; g_wkind = A_CAT_META_RLS; g_wslot = 0; g_wpresent = 1;
        g_wmlen = 8;
        g_wcat = g_ccat[foll];
        CHECK(m_pump(cond_meta, 1500) == 0, "rls meta not replicated");
        u8 back[512];
        u32 blen = 0;
        CHECK(a_catalog_get_meta(g_ccat[foll], 4, A_CAT_META_RLS, 0,
                                back, sizeof back, &blen) == A_OK &&
              blen == 8 && memcmp(back, blob8, 8) == 0, "rls roundtrip");

        u8 blob3[3] = { 9, 8, 7 };
        CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_LEDGER, 64, blob3, 3) == A_OK,
              "put ledger");
        g_wkind = A_CAT_META_LEDGER; g_wslot = 64; g_wmlen = 3;
        CHECK(m_pump(cond_meta, 1500) == 0, "ledger meta not replicated");
        blen = 0;
        CHECK(a_catalog_get_meta(g_ccat[foll], 4, A_CAT_META_LEDGER, 64,
                                back, sizeof back, &blen) == A_OK &&
              blen == 3 && memcmp(back, blob3, 3) == 0, "sub-word exact length");

        u8 big[200];
        ARng r = a_rng_seed(g_seed, 404);
        for (u32 i = 0; i < sizeof big; i++) big[i] = (u8)a_rng_next(&r);
        CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_VIEW, 128, big, sizeof big) == A_OK,
              "put view (chunked)");
        g_wkind = A_CAT_META_VIEW; g_wslot = 128; g_wmlen = 200;
        CHECK(m_pump(cond_meta, 1500) == 0, "view meta not replicated");
        blen = 0;
        CHECK(a_catalog_get_meta(g_ccat[foll], 4, A_CAT_META_VIEW, 128,
                                back, sizeof back, &blen) == A_OK &&
              blen == sizeof big && memcmp(back, big, sizeof big) == 0,
              "chunked blob roundtrip");
        /* undersized buffer: TOOBIG reports the required length */
        blen = 0;
        CHECK(a_catalog_get_meta(g_ccat[foll], 4, A_CAT_META_VIEW, 128,
                                back, 16, &blen) == A_ERR_TOOBIG && blen == 200,
              "get_meta toobig sizing");

        /* overwrite with a shorter blob: stale chunks must not leak */
        u8 small[5] = { 10, 11, 12, 13, 14 };
        CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_VIEW, 128, small, 5) == A_OK,
              "overwrite view");
        g_wmlen = 5;
        CHECK(m_pump(cond_meta, 1500) == 0, "view overwrite not replicated");
        blen = 0;
        CHECK(a_catalog_get_meta(g_ccat[foll], 4, A_CAT_META_VIEW, 128,
                                back, sizeof back, &blen) == A_OK &&
              blen == 5 && memcmp(back, small, 5) == 0, "shrunk blob exact");

        CHECK(a_catalog_del_meta(lc, 4, A_CAT_META_RLS, 0) == A_OK, "del rls");
        g_wkind = A_CAT_META_RLS; g_wslot = 0; g_wpresent = 0;
        CHECK(m_pump(cond_meta, 1500) == 0, "rls delete not replicated");
        CHECK(a_catalog_del_meta(g_ccat[foll], 4, A_CAT_META_RLS, 0) ==
              A_ERR_NOTFOUND, "double del");

        /* kind 0 is the descriptor space: rejected */
        CHECK(a_catalog_put_meta(lc, 4, 0, 9, blob8, 8) == A_ERR_CORRUPT,
              "kind 0 put");
        CHECK(a_catalog_get_meta(lc, 4, 0, 9, back, sizeof back, &blen) ==
              A_ERR_CORRUPT, "kind 0 get");
        CHECK(a_catalog_del_meta(lc, 4, 0, 9) == A_ERR_CORRUPT, "kind 0 del");
        /* slot grid: off-grid base slots can never hold a blob */
        CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_RLS, 1, blob8, 8) ==
              A_ERR_CORRUPT, "off-grid slot rejected");
        CHECK(a_catalog_get_meta(lc, 4, A_CAT_META_RLS, 1, back, sizeof back,
                                 &blen) == A_ERR_CORRUPT, "off-grid get");
        /* meta blobs must fit their stride */
        {
            u8 huge[600];
            CHECK(a_catalog_put_meta(lc, 4, A_CAT_META_RLS, 64, huge, sizeof huge)
                  == A_ERR_TOOBIG, "oversize meta rejected");
        }
        {
            int frc = a_catalog_put_meta(g_ccat[foll], 4, A_CAT_META_RLS, 256,
                                         blob8, 8);
            CHECK(frc == A_ERR_BUSY,
                  "follower put_meta refuses (rc=%d leader0=%d leader1=%d)",
                  frc, a_node_is_leader_of(g_cnode[0], 0),
                  a_node_is_leader_of(g_cnode[1], 0));
        }
    }

    /* --- drop table 2; ids are never reused --- */
    {
        CHECK(a_catalog_drop_table(lc, 2) == A_OK, "drop");
        g_wid = 2;
        g_wpresent = 0;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_table, 1500) == 0, "drop not visible on node %d", n);
        }
        CHECK(a_catalog_drop_table(lc, 2) == A_ERR_NOTFOUND, "double drop");
        ATableDef got;
        CHECK(a_catalog_lookup(g_ccat[foll], "orders", &got) == A_ERR_NOTFOUND,
              "dropped table lookup");
        g_wcounter = 2;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_count, 1500) == 0, "count after drop on node %d", n);
        }
        /* the surviving tables are untouched */
        CHECK(a_catalog_get(g_ccat[foll], 1, &got) == A_OK && got.ncols == 4 &&
              a_catalog_get(g_ccat[foll], 3, &got) == A_OK && got.ncols == 16,
              "survivors intact");
    }

    /* create after drop: the counter is monotonic, id 4 (never reuse 2) */
    {
        ATableDef t4;
        build_def(&t4, "audit", 2, 2);
        u64 id = 0;
        CHECK(a_catalog_create_table(lc, &t4, &id) == A_OK, "create post-drop");
        CHECK(id == 4, "counter monotonic: got %llu", (unsigned long long)id);
        g_wid = 4; g_wpresent = 1; g_wncols = 2;
        g_wcat = g_ccat[foll];
        CHECK(m_pump(cond_table, 1500) == 0, "t4 not replicated");
        g_wcounter = 4;
        CHECK(m_pump(cond_counter, 1500) == 0, "counter 4 not applied");
        g_wcounter = 3;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_count, 1500) == 0, "final count on node %d", n);
        }
    }

    a_catalog_close(g_ccat[0]);
    a_catalog_close(g_ccat[1]);
    a_node_close(g_cnode[0]);
    a_node_close(g_cnode[1]);
    a_env_free(g_cenv[0]);
    a_env_free(g_cenv[1]);
    OK("catalog DDL over live 2-node raft");
}

/* ---- alpha storage-sweep: the round-3 catalog findings ------------------
 * 16: duplicate names refused (lookup binds lowest id forever)
 * 03: a re-opened catalog's submits must not hit the node dedup table
 * 28: the mid-DDL in-flight window reads NOTFOUND, not CORRUPT        */
static int t_catalog_alpha(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 440 + (u64)i);
        CHECK(g_cenv[i] != NULL, "alpha sim env");
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send_hook;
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
        snprintf(dir, sizeof dir, "/catnode-a%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CHECK(g_cnode[i] != NULL, "alpha node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CHECK(g_ccat[i] != NULL, "alpha catalog open %d", i);
    }
    CHECK(m_pump(cond_leader, 1500) == 0, "alpha: no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    int foll = 1 - lead;
    ACatalog* lc = g_ccat[lead];

    /* 16: duplicate names refused; lookup keeps binding the original.
     * The name check reads the applied view, so per the documented
     * DDL discipline (poll the counter row between creates) the first
     * create is pumped to visible BEFORE the duplicate is attempted. */
    {
        ATableDef d1, d2, got;
        u64 id1 = 0, id2 = 0;
        build_def(&d1, "dupx", 2, 1);
        build_def(&d2, "dupx", 5, 2);       /* same name, different shape */
        CHECK(a_catalog_create_table(lc, &d1, &id1) == A_OK && id1 == 1,
              "16: first dupx created (id %llu)", (unsigned long long)id1);
        g_wid = 1; g_wpresent = 1; g_wncols = 2;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_table, 1500) == 0, "16: dupx not visible on %d", n);
        }
        CHECK(a_catalog_create_table(lc, &d2, &id2) == A_ERR_BUSY,
              "16: duplicate name refused (rc accepted, id=%llu)",
              (unsigned long long)id2);
        CHECK(a_catalog_count(lc) == 1, "16: count still 1");
        /* lookup scans [1, counter]: pump the counter row's apply on
         * both nodes before resolving through the follower */
        g_wcounter = 1;
        CHECK(m_pump(cond_counter, 1500) == 0, "16: counter not applied");
        CHECK(a_catalog_lookup(g_ccat[foll], "dupx", &got) == A_OK &&
              got.id == 1 && got.ncols == 2,
              "16: lookup binds the original table");
    }

    /* 03: close the leader's catalog, re-open a fresh instance on the
     * same node, and create through it. The re-opened handle must not
     * reuse (client, req) pairs the node dedup table already answered
     * — pre-fix every submit replayed the OLD instance's ack, returned
     * A_OK, and never proposed a row: the create was a phantom ack
     * and this pump never converges. */
    {
        a_catalog_close(g_ccat[lead]);
        g_ccat[lead] = a_catalog_open(g_cnode[lead]);
        CHECK(g_ccat[lead] != NULL, "03: re-opened catalog");
        ATableDef d;
        build_def(&d, "reopen", 3, 1);
        u64 id = 0;
        CHECK(a_catalog_create_table(g_ccat[lead], &d, &id) == A_OK,
              "03: create through the re-opened handle");
        CHECK(id == 2, "03: id from the live counter (%llu)",
              (unsigned long long)id);
        g_wid = 2; g_wpresent = 1; g_wncols = 3;
        for (int n = 0; n < 2; n++){
            g_wcat = g_ccat[n];
            CHECK(m_pump(cond_table, 1500) == 0,
                  "03: reopened-create never landed on node %d "
                  "(phantom ack)", n);
        }
        g_wcounter = 2;
        CHECK(m_pump(cond_counter, 1500) == 0,
              "03: counter row never advanced (phantom ack)");
    }

    /* 28: the mid-DDL window — header applied, chunks not — is the
     * writer's documented in-flight state, staged here directly
     * through the node db's own apply path (the shape raft apply
     * produces between entries). A by-id read in that window must be
     * NOTFOUND (poll), never A_ERR_CORRUPT. */
    {
        const u64 tid = 90;                /* unused id, outside [1,counter] */
        u64 pay = ((u64)tid << 20) | ((u64)A_CAT_META_TABLE << 12);
        AWalOp ops[1];
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_PUT;
        ops[0].k = A_CAT_BAND ^ pay;       /* the length header, 100 bytes */
        ops[0].v = 100;                     /* names 13 chunk rows, none present */
        CHECK(a_db_apply(a_node_db(g_cnode[lead]), 0, 1, ops) == A_OK,
              "28: staged the in-flight window");
        ATableDef got;
        int grc = a_catalog_get(g_ccat[lead], tid, &got);
        CHECK(grc == A_ERR_NOTFOUND,
              "28: in-flight window reads NOTFOUND (got %d)", grc);
        CHECK(a_catalog_lookup(g_ccat[lead], "dupx", &got) == A_OK,
              "28: lookup unaffected by the in-flight id");
        /* cleanup: the window is retryable-by-design; the harness
         * removes the staged header so teardown state stays clean */
        memset(ops, 0, sizeof ops);
        ops[0].op = AWAL_DEL;
        ops[0].k = A_CAT_BAND ^ pay;
        CHECK(a_db_apply(a_node_db(g_cnode[lead]), 0, 1, ops) == A_OK,
              "28: cleanup");
    }

    a_catalog_close(g_ccat[0]);
    a_catalog_close(g_ccat[1]);
    a_node_close(g_cnode[0]);
    a_node_close(g_cnode[1]);
    a_env_free(g_cenv[0]);
    a_env_free(g_cenv[1]);
    OK("catalog alpha: dup names, re-opened handles, mid-DDL window");
}

/* =====================================================================
 * graph — lifecycle, scans, khop, soak
 * ===================================================================== */

typedef struct NC { u64 other[32]; u64 val[32]; int n; int stop_at; } NC;

static int ncb(void* ctx, u64 other, u32 label, u64 val){
    (void)label;
    NC* n = (NC*)ctx;
    if (n->n < 32){ n->other[n->n] = other; n->val[n->n] = val; }
    n->n++;
    if (n->stop_at && n->n >= n->stop_at) return 1;   /* visitor truncation */
    return 0;
}

static int t_graph_basic(void){
    AEnv* e = a_env_sim_new(g_seed, 500);
    CHECK(e != NULL, "sim env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(e, "/graphdb", &cfg);
    CHECK(db != NULL, "db open");

    /* lifecycle: both rows carry the value; delete clears both */
    u64 v = 0;
    CHECK(a_graph_edge_put(db, 1, 7, 2, 0x1111ull, 0) == A_OK, "put");
    CHECK(a_graph_edge_get(db, 1, 7, 2, &v) == A_OK && v == 0x1111, "get fwd");
    CHECK(a_db_get(db, a_gh_fwd_key(1, 7, 2), &v, 0) == A_OK && v == 0x1111,
          "raw fwd row");
    CHECK(a_db_get(db, a_gh_rev_key(1, 7, 2), &v, 0) == A_OK && v == 0x1111,
          "raw rev row carries the value");
    CHECK(a_graph_edge_get(db, 2, 7, 1, &v) == A_ERR_NOTFOUND,
          "no implicit reverse get");
    CHECK(a_graph_edge_put(db, 1, 7, 2, 0x2222ull, 0) == A_OK, "overwrite");
    CHECK(a_graph_edge_get(db, 1, 7, 2, &v) == A_OK && v == 0x2222 &&
          a_db_get(db, a_gh_rev_key(1, 7, 2), &v, 0) == A_OK && v == 0x2222,
          "overwrite lands on both rows");
    CHECK(a_graph_edge_del(db, 1, 7, 2) == A_OK, "del");
    CHECK(a_graph_edge_get(db, 1, 7, 2, &v) == A_ERR_NOTFOUND, "gone fwd");
    CHECK(a_db_get(db, a_gh_fwd_key(1, 7, 2), &v, 0) == A_ERR_NOTFOUND &&
          a_db_get(db, a_gh_rev_key(1, 7, 2), &v, 0) == A_ERR_NOTFOUND,
          "both rows removed");

    /* raft-style hint path: put via a_db_apply under a caller commit id —
     * the raft-mode contract (the raft log covers durability). v1 edge del
     * has no hint param (frozen header); integrated deletes ride the node
     * client path, so this cleanup goes through a_db_apply directly. */
    {
        ADbCfg rcfg = cfg;
        rcfg.raft_mode = 1;
        ADb* rdb = a_db_open(e, "/graphraft", &rcfg);
        CHECK(rdb != NULL, "raft db open");
        CHECK(a_graph_edge_put(rdb, 5, 1, 6, 0x777ull, 12345) == A_OK, "hint put");
        CHECK(a_graph_edge_get(rdb, 5, 1, 6, &v) == A_OK && v == 0x777, "hint get");
        CHECK(a_db_get(rdb, a_gh_rev_key(5, 1, 6), &v, 0) == A_OK && v == 0x777,
              "hint rev row");
        AWalOp hops[2];
        memset(hops, 0, sizeof hops);
        hops[0].op = AWAL_DEL; hops[0].k = a_gh_fwd_key(5, 1, 6);
        hops[1].op = AWAL_DEL; hops[1].k = a_gh_rev_key(5, 1, 6);
        CHECK(a_db_apply(rdb, 12346, 2, hops) == A_OK, "hint cleanup");
        CHECK(a_graph_edge_get(rdb, 5, 1, 6, &v) == A_ERR_NOTFOUND, "hint gone");
        a_db_close(rdb);
    }

    /* star + label filter: scans in both directions deliver values */
    for (u64 i = 1; i <= 7; i++)
        CHECK(a_graph_edge_put(db, 0, 3, i, 0x1000ull + i, 0) == A_OK, "star put");
    CHECK(a_graph_edge_put(db, 0, 9, 8, 0xBEEFull, 0) == A_OK, "other label");

    NC nc;
    memset(&nc, 0, sizeof nc);
    CHECK(a_graph_neighbors(db, 0, 3, 0, ncb, &nc) == A_OK, "fwd scan");
    CHECK(nc.n == 7, "fwd scan count %d", nc.n);
    for (int i = 0; i < 7; i++)
        CHECK(nc.other[i] == (u64)(i + 1) && nc.val[i] == (u64)0x1000 + (u64)(i + 1),
              "fwd scan order/value %d", i);

    memset(&nc, 0, sizeof nc);
    CHECK(a_graph_neighbors(db, 0, 9, 0, ncb, &nc) == A_OK, "label filter scan");
    CHECK(nc.n == 1 && nc.other[0] == 8 && nc.val[0] == 0xBEEF, "label filter");

    memset(&nc, 0, sizeof nc);
    CHECK(a_graph_neighbors(db, 3, 3, 1, ncb, &nc) == A_OK, "rev scan");
    CHECK(nc.n == 1 && nc.other[0] == 0 && nc.val[0] == 0x1003,
          "reverse scan delivers the edge value");

    memset(&nc, 0, sizeof nc);
    CHECK(a_graph_neighbors(db, 0, 3, 1, ncb, &nc) == A_OK, "rev of root");
    CHECK(nc.n == 0, "no in-edges for the root");

    /* visitor-driven truncation */
    memset(&nc, 0, sizeof nc);
    nc.stop_at = 2;
    CHECK(a_graph_neighbors(db, 0, 3, 0, ncb, &nc) == A_OK, "early stop rc");
    CHECK(nc.n == 2, "early stop count %d", nc.n);

    /* delete one star edge: scans shrink exactly */
    CHECK(a_graph_edge_del(db, 0, 3, 4) == A_OK, "star del");
    memset(&nc, 0, sizeof nc);
    CHECK(a_graph_neighbors(db, 0, 3, 0, ncb, &nc) == A_OK, "scan post-del");
    CHECK(nc.n == 6, "post-del count %d", nc.n);
    for (int i = 0; i < 6; i++)
        CHECK(nc.other[i] != 4, "deleted dst absent");

    a_db_close(db);
    a_env_free(e);
    OK("graph edge lifecycle + neighborhood scans");
}

static int t_graph_khop(void){
    AEnv* e = a_env_sim_new(g_seed, 501);
    CHECK(e != NULL, "sim env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(e, "/graphkhop", &cfg);
    CHECK(db != NULL, "db open");

    /* chain 0->1->2->3->4, label 3, edge i->i+1 valued 10+i */
    for (u64 i = 0; i < 4; i++)
        CHECK(a_graph_edge_put(db, i, 3, i + 1, 10 + i, 0) == A_OK, "chain");
    /* diamond 10->{11,12}->{13}, label 5 */
    CHECK(a_graph_edge_put(db, 10, 5, 11, 100, 0) == A_OK, "d1");
    CHECK(a_graph_edge_put(db, 10, 5, 12, 101, 0) == A_OK, "d2");
    CHECK(a_graph_edge_put(db, 11, 5, 13, 102, 0) == A_OK, "d3");
    CHECK(a_graph_edge_put(db, 12, 5, 13, 103, 0) == A_OK, "d4");
    /* cycle 20<->21, label 6 */
    CHECK(a_graph_edge_put(db, 20, 6, 21, 200, 0) == A_OK, "c1");
    CHECK(a_graph_edge_put(db, 21, 6, 20, 201, 0) == A_OK, "c2");

    NC k;
    /* forward, exact depth */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 0, 3, 2, 0, ncb, &k, 1000) == A_OK, "khop 2");
    CHECK(k.n == 3, "hops=2 visits %d", k.n);
    CHECK(k.other[0] == 0 && k.other[1] == 1 && k.other[2] == 2, "khop 2 order");
    CHECK(k.val[0] == 0 && k.val[1] == 10 && k.val[2] == 11,
          "khop 2 edge values");
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 0, 3, 0, 0, ncb, &k, 1000) == A_OK && k.n == 1 &&
          k.other[0] == 0, "hops=0 start only");
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 0, 3, 99, 0, ncb, &k, 1000) == A_OK && k.n == 5,
          "hops=99 full chain");
    for (u64 i = 0; i < 5; i++) CHECK(k.other[i] == i, "chain order %llu",
                                       (unsigned long long)i);
    /* label filter: no label-3 edges out of 20 */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 20, 3, 99, 0, ncb, &k, 1000) == A_OK && k.n == 1,
          "label filter in khop");
    /* reverse mirrors forward, with swapped endpoints and same values */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 4, 3, 2, 1, ncb, &k, 1000) == A_OK, "rev khop");
    CHECK(k.n == 3 && k.other[0] == 4 && k.other[1] == 3 && k.other[2] == 2,
          "rev khop order");
    CHECK(k.val[0] == 0 && k.val[1] == 13 && k.val[2] == 12, "rev khop values");
    /* diamond: the meet vertex visited once */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 10, 5, 2, 0, ncb, &k, 1000) == A_OK && k.n == 4,
          "diamond visits");
    CHECK(k.other[3] == 13, "diamond meet vertex");
    int seen13 = 0;
    for (int i = 0; i < 4; i++) seen13 += (k.other[i] == 13);
    CHECK(seen13 == 1, "dedup at the meet");
    /* cycle terminates, each vertex once */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 20, 6, 99, 0, ncb, &k, 1000) == A_OK && k.n == 2,
          "cycle terminates");
    /* max_visits caps: start counts as one visit */
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 0, 3, 99, 0, ncb, &k, 3) == A_ERR_TOOBIG,
          "max_visits=3 must trip");
    CHECK(k.n == 3, "cap trips after 3 visits, got %d", k.n);
    memset(&k, 0, sizeof k);
    CHECK(a_graph_khop(db, 0, 3, 99, 0, ncb, &k, 1) == A_ERR_TOOBIG && k.n == 1,
          "max_visits=1");
    CHECK(a_graph_khop(db, 0, 3, 99, 0, ncb, &k, 0) == A_ERR_TOOBIG,
          "max_visits=0");
    /* heap path: walk bigger than the 2048-slot stack block still works */
    {
        for (u64 i = 30; i < 30 + 60; i++)
            CHECK(a_graph_edge_put(db, i, 8, i + 1, i, 0) == A_OK, "heap chain");
        memset(&k, 0, sizeof k);
        CHECK(a_graph_khop(db, 30, 8, 99, 0, ncb, &k, 3000) == A_OK &&
              k.n == 61, "heap-allocated visited set");
    }

    a_db_close(db);
    a_env_free(e);
    OK("graph khop: depth, dedup, cycles, reverse, caps");
}

/* ---- soak: 10k ops on 100 vertices x 4 labels vs a reference ---- */

#define SV 100
#define SL 4
static u64 s_ref[SV][SL][SV];       /* 0 = absent; edge values forced odd */

static u64 s_other[SV];
static u64 s_sval[SV];
static int s_sn;

static int soak_cb(void* ctx, u64 other, u32 label, u64 val){
    (void)ctx; (void)label;
    if (s_sn < SV){ s_other[s_sn] = other; s_sval[s_sn] = val; }
    s_sn++;
    return 0;
}

static int soak_check(ADb* db){
    int bad = 0;
    for (u32 s = 0; s < SV; s++){
        for (u32 l = 0; l < SL; l++){
            s_sn = 0;
            a_graph_neighbors(db, s, l, 0, soak_cb, NULL);
            u32 ri = 0;
            for (u32 d = 0; d < SV; d++){
                if (!s_ref[s][l][d]) continue;
                if (ri >= (u32)s_sn || s_other[ri] != d ||
                    s_sval[ri] != s_ref[s][l][d]){ bad++; break; }
                ri++;
            }
            if (ri != (u32)s_sn) bad++;

            s_sn = 0;
            a_graph_neighbors(db, s, l, 1, soak_cb, NULL);   /* in-edges of s */
            ri = 0;
            for (u32 src = 0; src < SV; src++){
                if (!s_ref[src][l][s]) continue;
                if (ri >= (u32)s_sn || s_other[ri] != (u64)src ||
                    s_sval[ri] != s_ref[src][l][s]){ bad++; break; }
                ri++;
            }
            if (ri != (u32)s_sn) bad++;
        }
    }
    return bad;
}

static int t_graph_soak(void){
    AEnv* e = a_env_sim_new(g_seed, 502);
    CHECK(e != NULL, "sim env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(e, "/graphsoak", &cfg);
    CHECK(db != NULL, "db open");
    memset(s_ref, 0, sizeof s_ref);

    ARng r = a_rng_seed(g_seed, 777);
    for (int op = 0; op < 10000; op++){
        u32 x = a_rng_below32(&r, 10);
        u32 s = a_rng_below32(&r, SV);
        u32 l = a_rng_below32(&r, SL);
        u32 d = a_rng_below32(&r, SV);
        if (x < 7){
            u64 val = a_rng_next(&r) | 1ull;      /* odd: nonzero sentinel */
            CHECK(a_graph_edge_put(db, s, l, d, val, 0) == A_OK, "soak put %d", op);
            s_ref[s][l][d] = val;
        } else if (x < 9){
            CHECK(a_graph_edge_del(db, s, l, d) == A_OK, "soak del %d", op);
            s_ref[s][l][d] = 0;
        } else {
            u64 v = 0;
            int rc = a_graph_edge_get(db, s, l, d, &v);
            CHECK(rc == (s_ref[s][l][d] ? A_OK : A_ERR_NOTFOUND) &&
                  (!s_ref[s][l][d] || v == s_ref[s][l][d]),
                  "soak get mismatch at op %d", op);
        }
        if ((op % 500) == 499)
            CHECK(soak_check(db) == 0, "soak checkpoint %d mismatched", op);
    }
    CHECK(soak_check(db) == 0, "final soak check");

    a_db_close(db);
    a_env_free(e);
    OK("graph soak: 10k ops vs reference adjacency");
}

/* ===================================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "tuple_order",    t_tuple_order },
        { "tuple_targeted", t_tuple_targeted },
        { "tuple_corrupt",  t_tuple_corrupt },
        { "cat_codec",      t_cat_codec },
        { "catalog_ddl",    t_catalog_ddl },
        { "catalog_alpha",  t_catalog_alpha },
        { "graph_basic",    t_graph_basic },
        { "graph_khop",     t_graph_khop },
        { "graph_soak",     t_graph_soak },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_catalog_graph: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}

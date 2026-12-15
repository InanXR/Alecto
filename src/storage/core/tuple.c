/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — order-preserving composite-key codec.
 *
 * THE contract: within one schema, memcmp() over the encoded bytes equals
 * the lexicographic order of the logical tuples, so B+Tree key ranges and
 * prefix scans on the encoding ARE tuple ranges. Encodings:
 *
 *   u64  : big-endian.
 *   i64  : (u64)v XOR 0x8000000000000000, big-endian. The sign flip maps
 *          two's-complement order onto unsigned bytewise order.
 *   f64  : IEEE-754 sortable. Sign bit set: flip ALL bits (negatives
 *          become small magnitudes); sign clear: flip only the sign bit.
 *          Induced total order (documented, asserted by the Wave-1 tests):
 *              -NaN < -inf < ... < -0 < +0 < ... < +inf < +NaN
 *          NaN lands above +inf because after the flip its exponent field
 *          is maximal; NaN payloads order among themselves. -0 < +0.
 *   str  : raw bytes; each embedded 0x00 escaped as 0x00 0x01; terminated
 *          by a single 0x00 byte. Empty string encodes as the terminator
 *          alone. Decoding sees 0x00 followed by 0x01 as an escape and
 *          0x00 followed by anything else (or by end-of-buffer) as the
 *          terminator, so the codec inverts itself exactly.
 *
 *          Order analysis (why this is safe): comparing two encodings, the
 *          first differing byte pair is either two literals (identical to
 *          raw order) or involves a 0x00 — the terminator or an escape
 *          lead, both strictly below every literal byte — so a shorter
 *          prefix ("a" vs "a\0b", "ab" vs "abc") compares smaller, exactly
 *          as raw lexicographic order demands. This holds for the string
 *          column itself and when the string is the FINAL column of the
 *          key. CAVEAT (frozen-header design, see Wave-1 report): a string
 *          column followed by another column is neither order-safe (the
 *          0x01 escape byte interleaves with the next column's leading
 *          bytes) nor unambiguously decodable (a next column starting with
 *          0x01 is absorbed as an escape). Schema rule: place string
 *          columns last, the same discipline a_tup_raw already documents.
 *          The header's parenthetical "0xFF 0x00 appended" note cannot be
 *          reconciled with the pinned "single 0x00 terminator + 0x00 0x01
 *          escapes" scheme (any FF tail breaks "" < "a"); this file
 *          implements the pinned scheme.
 *
 *   desc : bitwise NOT of the ascending encoding, emitted byte for byte
 *          (identical to inverting the finished ascending sequence).
 *          Exact for the fixed-width types unconditionally. For strings it
 *          is exact as a byte-wise inversion; note one theoretical limit
 *          of ANY inversion scheme: when one string is a NUL-extension of
 *          another ("a" vs "a\0") the ascending encodings stand in a
 *          proper-prefix relation, and the memcmp prefix rule keeps
 *          desc("a") < desc("a\0") even though descending order wants the
 *          reverse. Frozen contract: desc = NOT(asc); NUL-free strings
 *          invert exactly.
 *
 * Buffers are caller-owned (p/len/cap + oom). Appends NEVER allocate — hot
 * paths pre-size; once oom is set every append is a no-op and the caller
 * checks the flag once at the end. */

#include "tuple.h"

/* ---- caller-owned buffer append (no allocation, ever) ------------------ */

static void tb_put(ATupBuf* b, const void* d, u32 n){
    if (b->oom) return;
    /* unsigned-safe room check; also tolerates a caller handing len > cap */
    if (b->len >= b->cap || n > b->cap - b->len){ b->oom = 1; return; }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}

static void tb_be64(ATupBuf* b, u64 v){
    u8 t[8];
    t[0] = (u8)(v >> 56); t[1] = (u8)(v >> 48); t[2] = (u8)(v >> 40); t[3] = (u8)(v >> 32);
    t[4] = (u8)(v >> 24); t[5] = (u8)(v >> 16); t[6] = (u8)(v >>  8); t[7] = (u8)v;
    tb_put(b, t, 8);
}

/* descending emission: same bytes, complemented */
static void tb_be64_desc(ATupBuf* b, u64 v){
    u8 t[8];
    t[0] = (u8)~(v >> 56); t[1] = (u8)~(v >> 48); t[2] = (u8)~(v >> 40); t[3] = (u8)~(v >> 32);
    t[4] = (u8)~(v >> 24); t[5] = (u8)~(v >> 16); t[6] = (u8)~(v >>  8); t[7] = (u8)~v;
    tb_put(b, t, 8);
}

/* ---- ascending appends --------------------------------------------------- */

void a_tup_u64(ATupBuf* b, u64 v){ tb_be64(b, v); }

void a_tup_i64(ATupBuf* b, i64 v){ tb_be64(b, (u64)v ^ 0x8000000000000000ull); }

void a_tup_f64(ATupBuf* b, double v){
    u64 bits;
    memcpy(&bits, &v, 8);           /* memcpy, not punning: UBSan-clean */
    if (bits >> 63) bits = ~bits;               /* negative: flip all */
    else            bits ^= 0x8000000000000000ull;  /* positive: flip sign */
    tb_be64(b, bits);
}

void a_tup_str(ATupBuf* b, const char* s, u32 len){
    for (u32 i = 0; i < len; i++){
        u8 c = (u8)s[i];
        if (c == 0x00){ u8 esc[2] = { 0x00, 0x01 }; tb_put(b, esc, 2); }
        else tb_put(b, &c, 1);
    }
    u8 term = 0x00;                 /* single 0x00 terminator (may be EOF) */
    tb_put(b, &term, 1);
}

void a_tup_raw(ATupBuf* b, const u8* d, u32 len){
    /* no escaping, no terminator: only order-safe as the LAST field */
    tb_put(b, d, len);
}

/* ---- descending appends (bit-inverted ascending) ------------------------- */

void a_tup_u64_desc(ATupBuf* b, u64 v){ tb_be64_desc(b, v); }

void a_tup_i64_desc(ATupBuf* b, i64 v){ tb_be64_desc(b, (u64)v ^ 0x8000000000000000ull); }

void a_tup_f64_desc(ATupBuf* b, double v){
    u64 bits;
    memcpy(&bits, &v, 8);
    if (bits >> 63) bits = ~bits;
    else            bits ^= 0x8000000000000000ull;
    tb_be64_desc(b, bits);
}

void a_tup_str_desc(ATupBuf* b, const char* s, u32 len){
    for (u32 i = 0; i < len; i++){
        u8 c = (u8)s[i];
        if (c == 0x00){ u8 esc[2] = { 0xFF, 0xFE }; tb_put(b, esc, 2); }  /* ~{00,01} */
        else { u8 n = (u8)~c; tb_put(b, &n, 1); }
    }
    u8 term = 0xFF;                 /* ~0x00 */
    tb_put(b, &term, 1);
}

/* ---- comparison ----------------------------------------------------------- */

int a_tup_cmp(const u8* a, u32 alen, const u8* b, u32 blen){
    u32 m = alen < blen ? alen : blen;
    int c = memcmp(a, b, m);
    if (c) return c < 0 ? -1 : 1;
    if (alen == blen) return 0;
    return alen < blen ? -1 : 1;    /* memcmp prefix rule: shorter is smaller */
}

int a_tup_has_prefix(const u8* a, u32 alen, const u8* p, u32 plen){
    return alen >= plen && memcmp(a, p, plen) == 0;
}

/* ---- decode cursor --------------------------------------------------------- */
/* every decoder: A_ERR_CORRUPT on truncation or malformed escapes; *pos
 * advances only on success */

static int dec_be64(const u8* buf, u32 len, u32* pos, u64* out){
    if (*pos > len || len - *pos < 8) return A_ERR_CORRUPT;
    u64 v = 0;
    for (u32 i = 0; i < 8; i++) v = (v << 8) | buf[*pos + i];
    *pos += 8;
    *out = v;
    return A_OK;
}

int a_tup_dec_u64(const u8* buf, u32 len, u32* pos, u64* out){
    return dec_be64(buf, len, pos, out);
}

int a_tup_dec_i64(const u8* buf, u32 len, u32* pos, i64* out){
    u64 v;
    int rc = dec_be64(buf, len, pos, &v);
    if (rc != A_OK) return rc;
    *out = (i64)(v ^ 0x8000000000000000ull);
    return A_OK;
}

int a_tup_dec_f64(const u8* buf, u32 len, u32* pos, double* out){
    u64 v;
    int rc = dec_be64(buf, len, pos, &v);
    if (rc != A_OK) return rc;
    /* inverse of the encode flip: top bit set -> positive (unflip sign);
     * top bit clear -> negative (complement everything) */
    if (v >> 63) v ^= 0x8000000000000000ull;
    else         v = ~v;
    memcpy(out, &v, 8);
    return A_OK;
}

int a_tup_dec_str(const u8* buf, u32 len, u32* pos, const u8** out, u32* outlen){
    u32 p = *pos;
    if (p > len) return A_ERR_CORRUPT;
    u32 start = p;
    u32 n = 0;                      /* decoded length: escapes count once */
    while (p < len){
        if (buf[p] == 0x00){
            if (p + 1 < len && buf[p + 1] == 0x01){
                p += 2;              /* embedded NUL (0x00 0x01) */
                n++;
                continue;
            }
            /* terminator: a 0x00 not followed by 0x01 — including a 0x00
             * as the very last byte of the buffer (string-at-end case) */
            *pos = p + 1;
            *out = buf + start;
            *outlen = n;
            return A_OK;
        }
        p++;
        n++;
    }
    return A_ERR_CORRUPT;           /* ran off the end: no terminator, or an
                                    * escape pair truncated at the buffer end */
}

/* ---- the standard key layout ---------------------------------------------- */

u32 a_tup_key_prefix(ATupBuf* b, u64 namespace_id, u64 branch_id,
                     u64 table_id, u64 index_id){
    /* (namespace|branch|table|index) as four ascending u64s — column data
     * follows immediately; returns the buffer length after the append so
     * callers can locate / strip the prefix (check b->oom for overflow) */
    a_tup_u64(b, namespace_id);
    a_tup_u64(b, branch_id);
    a_tup_u64(b, table_id);
    a_tup_u64(b, index_id);
    return b->len;
}

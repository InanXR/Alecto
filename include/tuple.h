/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_TUPLE_H
#define A_TUPLE_H
#include "alecto.h"

/* Order-preserving composite-key codec: encoded bytes sort exactly as the
 * logical tuple sorts (memcmp == tuple order), for B+Tree key ranges:
 *   namespace_id | branch_id | table_id | index_id | column values...
 *
 * Encodings (ascending unless noted):
 *   u64   : big-endian bytes
 *   i64   : sign-flipped big-endian (XOR 0x80 on the top byte)
 *   f64   : IEEE-754 sortable (flip all bits when negative, flip the sign
 *           bit when positive; total order pins -NaN < -inf < -0 < +0
 *           < +inf < +NaN)
 *   str   : raw bytes with 0x00 escaped as 0x00 0x01, terminated by a
 *           single 0x00 ("" < "a" < "ab" < "b"; prefix-safe)
 *   desc  : bit-inverted ascending encoding of any of the above
 *
 * Derived rules (load-bearing, proven by tests):
 *   1. A string column is only order-safe as the FINAL column of a
 *      composite key: the 0x00 0x01 escape interleaves with the next
 *      column (a next column whose first byte is 0x01 misparses as an
 *      escape continuation).
 *   2. Descending strings cannot invert NUL-extension prefixes ("a" vs
 *      "a\0") under any byte-inversion scheme; desc = NOT(asc) holds
 *      byte-exactly, and that is the contract.
 *
 * Buffers are caller-owned; hot paths pre-size. Decode is a cursor. */

typedef struct ATupBuf {
    u8* p;
    u32 len, cap;
    int oom;          /* set on overflow; appends become no-ops */
} ATupBuf;

/* ascending appends */
void a_tup_u64(ATupBuf*, u64);
void a_tup_i64(ATupBuf*, i64);
void a_tup_f64(ATupBuf*, double);
void a_tup_str(ATupBuf*, const char* s, u32 len);
void a_tup_raw(ATupBuf*, const u8* b, u32 len);   /* NO order guarantee (last field only) */

/* descending appends (bit-inverted) */
void a_tup_u64_desc(ATupBuf*, u64);
void a_tup_i64_desc(ATupBuf*, i64);
void a_tup_f64_desc(ATupBuf*, double);
void a_tup_str_desc(ATupBuf*, const char* s, u32 len);

/* lexicographic compare of two encoded tuples */
int  a_tup_cmp(const u8* a, u32 alen, const u8* b, u32 blen);

/* prefix compare: does `a` start with the encoded prefix `p`? */
int  a_tup_has_prefix(const u8* a, u32 alen, const u8* p, u32 plen);

/* decoding cursor: returns A_ERR_CORRUPT on malformed input; pos advances */
int  a_tup_dec_u64(const u8* buf, u32 len, u32* pos, u64* out);
int  a_tup_dec_i64(const u8* buf, u32 len, u32* pos, i64* out);
int  a_tup_dec_f64(const u8* buf, u32 len, u32* pos, double* out);
/* string decode: out points into buf (no copy); returns A_ERR_CORRUPT if
 * the terminator escapes run past len */
int  a_tup_dec_str(const u8* buf, u32 len, u32* pos, const u8** out, u32* outlen);

/* the standard Alecto key layout (namespace|branch|table|index|columns):
 * prefix helper used by catalog + index layers */
u32  a_tup_key_prefix(ATupBuf*, u64 namespace_id, u64 branch_id,
                      u64 table_id, u64 index_id);

#endif

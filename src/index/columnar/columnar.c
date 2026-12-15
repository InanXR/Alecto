/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* columnar.c — plan 0.0.2 W3 item 36 (the P0, the biggest) + A22 +
 * the item-36 Arrow amendment: CDC-fed columnar projections.
 *
 * columnar.h owns the contracts. This file owns:
 *   1. the FastLanes TRANSPOSED-plane bitpacker — value j's bit i
 *      lives in plane i, word j>>6, bit j&63 (1024-value packets).
 *      The layout's payoff: aggregation WITHOUT unpacking —
 *        sum(values) = n*base + sum_i 2^i * popcount(plane_i)
 *      one popcnt per plane word (the >=5B values/s gate's
 *      mechanism, the FastLanes lineage's own move; POPCNT rides the
 *      JIT's probe discipline: a target-attributed kernel gated by
 *      __builtin_cpu_supports, the SWAR fold beneath it);
 *   2. FOR (per-page base) + zone maps (min/max in the page header);
 *   3. ALP floats (CIDR '24 lineage, simplified): per-chunk exponent
 *      search + exceptions (pos, raw f64); exact round-trip;
 *   4. an FSST-derived string coder: top-254 pair symbols + the 0xFF
 *      escape (full FSST's verify/escape passes documented out —
 *      exact round-trip, byte counts differ from reference FSST);
 *   5. the page store: fragment-append on CDC PUTs, live-bitmaps on
 *      DELs, size-tiered compaction (A22), rebuild from the source
 *      band rows on open (the derived-cache law: vector.c's pattern);
 *   6. the fused aggregate kernels + late-materialized selection;
 *   7. the Arrow Flight export (the additive consumption of
 *      arrow_flight.c: the ticket query fn serving packed pages);
 *   8. P_SCAN_COL plan-node ops through the item-21 registry. */

#include "columnar.h"
#include "plan.h"
#include "exec.h"
#include "wal.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* the frozen arrow.h uses f64; no frozen header defines it (the
 * arrow_flight.c law) — supply it BEFORE the arrow include */
typedef double f64;
#include "arrow.h"

/* ===================== the catalog meta kind (advisory) ============ */
#define A_CAT_META_COL 11u

/* ===================== the page format ============================== */
/* A_CPG: [magic][ver][width][n u32le][base u64le][zmin u64le]
 *         [zmax u64le][row0 u64le][packed...]
 * the frozen-format law: foreign magic/version refuse loudly. */

#define A_CPG_MAGIC  A_MAGIC('A','C','P','G')
#define A_CPG_VER    1u
#define A_CPG_HDR    46u

/* the payload's u64 words sit at byte offsets that are NOT 8-aligned
 * (the 46-byte page header; callers may hand any byte pointer) — the
 * word accesses go through memcpy (UBSan's misaligned-load catch);
 * gcc folds them to the same plain moves on x86-64 */
static u64 col_ld64(const u8* p){ u64 v; memcpy(&v, p, 8); return v; }
static void col_st64(u8* p, u64 v){ memcpy(p, &v, 8); }

/* ===================== the FastLanes plane codec ==================== */

u32 a_col_bitpack(const u64* vals, u32 n, u32 width, u8* buf, u32 cap){
    if (n > A_COL_PAGE_VALUES) return (u32)A_ERR_TOOBIG;
    if (cap < A_CPG_HDR) return (u32)A_ERR_TOOBIG;
    memset(buf, 0, A_CPG_HDR);
    buf[0] = (u8)(A_CPG_MAGIC >> 24); buf[1] = (u8)(A_CPG_MAGIC >> 16);
    buf[2] = (u8)(A_CPG_MAGIC >> 8);  buf[3] = (u8)A_CPG_MAGIC;
    buf[4] = A_CPG_VER;
    buf[5] = (u8)width;
    buf[6] = (u8)(n & 0xFF); buf[7] = (u8)(n >> 8);
    buf[8] = (u8)(n >> 16); buf[9] = (u8)(n >> 24);
    /* [10..18) base, [18..26) zmin, [26..34) zmax, [34..42) row0,
     * [42..46) live count u32le — filled by the caller */
    u32 off = A_CPG_HDR;
    if (width == 0) return off;
    u32 packet_bytes = width * 16u * 8u;
    for (u32 p = 0; p * A_COL_PACKET < n; p++){
        u32 base_j = p * A_COL_PACKET;
        u32 cnt = n - base_j < A_COL_PACKET ? n - base_j : A_COL_PACKET;
        if (off + packet_bytes > cap) return (u32)A_ERR_TOOBIG;
        memset(buf + off, 0, packet_bytes);
        for (u32 i = 0; i < width; i++){
            for (u32 t = 0; t < 16 && t * 64u < cnt; t++){
                u32 j0 = t * 64u;
                u32 lim = cnt - j0 < 64u ? cnt - j0 : 64u;
                u64 w = 0;
                for (u32 b = 0; b < lim; b++)
                    if ((vals[base_j + j0 + b] >> i) & 1ull)
                        w |= 1ull << b;
                col_st64(buf + off + (size_t)(i * 16 + t) * 8, w);
            }
        }
        off += packet_bytes;
    }
    return off;
}

int a_col_bitunpack(const u8* buf, u32 len, u32 n, u32 width, u64* vals){
    if (len < A_CPG_HDR) return A_ERR_CORRUPT;
    u32 magic = ((u32)buf[0] << 24) | ((u32)buf[1] << 16) |
                ((u32)buf[2] << 8) | (u32)buf[3];
    if (magic != A_CPG_MAGIC) return A_ERR_CORRUPT;
    if (buf[4] != A_CPG_VER) return A_ERR_CORRUPT;
    if (buf[5] != (u8)width) return A_ERR_CORRUPT;
    u32 nenc = (u32)buf[6] | ((u32)buf[7] << 8) |
               ((u32)buf[8] << 16) | ((u32)buf[9] << 24);
    if (nenc < n) return A_ERR_CORRUPT;
    if (width == 0){
        memset(vals, 0, sizeof(u64) * n);
        return A_OK;
    }
    u32 off = A_CPG_HDR;
    u32 packet_bytes = width * 16u * 8u;
    for (u32 p = 0; p * A_COL_PACKET < n; p++){
        if (off + packet_bytes > len) return A_ERR_CORRUPT;
        u32 base_j = p * A_COL_PACKET;
        u32 cnt = n - base_j < A_COL_PACKET ? n - base_j : A_COL_PACKET;
        for (u32 j = 0; j < cnt; j++) vals[base_j + j] = 0;
        for (u32 i = 0; i < width; i++){
            for (u32 t = 0; t < 16 && t * 64u < cnt; t++){
                u64 w = col_ld64(buf + off + (size_t)(i * 16 + t) * 8);
                u32 j0 = t * 64u;
                u32 lim = cnt - j0 < 64u ? cnt - j0 : 64u;
                for (u32 b = 0; b < lim; b++)
                    if ((w >> b) & 1ull)
                        vals[base_j + j0 + b] |= 1ull << i;
            }
        }
        off += packet_bytes;
    }
    return A_OK;
}

/* the popcount kernels: POPCNT is not baseline x86-64 — the target
 * attribute compiles this ONE function with the ISA while the TU
 * stays baseline (the JIT's probe discipline); the SWAR fold is the
 * portable floor beneath it */
#if defined(__x86_64__) && defined(__GNUC__)
__attribute__((target("popcnt")))
static u64 pcs_fast(const u8* w, u32 fullwords, u64 tailmask){
    u64 pc = 0;
    for (u32 t = 0; t < fullwords; t++)
        pc += (u64)__builtin_popcountll(col_ld64(w + (size_t)t * 8));
    if (tailmask)
        pc += (u64)__builtin_popcountll(
            col_ld64(w + (size_t)fullwords * 8) & tailmask);
    return pc;
}
#endif

#if defined(__x86_64__) && defined(__GNUC__)
__attribute__((target("popcnt")))
static u64 pcs_fast_page(const u8* planes, u32 n_packets, u32 width){
    u64 sum = 0;
    for (u32 p = 0; p < n_packets; p++){
        const u8* pl = planes + (size_t)p * width * 16 * 8;
        for (u32 i = 0; i < width; i++){
            const u8* w = pl + (size_t)i * 16 * 8;
            u64 pc = 0;
            for (u32 t = 0; t < 16; t++)
                pc += (u64)__builtin_popcountll(col_ld64(w + (size_t)t * 8));
            sum += pc << i;
        }
    }
    return sum;
}
#endif

static u64 pcs_swar_word(u64 v){
    v = v - ((v >> 1) & 0x5555555555555555ull);
    v = (v & 0x3333333333333333ull) +
        ((v >> 2) & 0x3333333333333333ull);
    v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0Full;
    return (v * 0x0101010101010101ull) >> 56;
}

static u64 pcs_swar(const u8* w, u32 fullwords, u64 tailmask){
    u64 pc = 0;
    for (u32 t = 0; t < fullwords; t++)
        pc += pcs_swar_word(col_ld64(w + (size_t)t * 8));
    if (tailmask)
        pc += pcs_swar_word(col_ld64(w + (size_t)fullwords * 8) & tailmask);
    return pc;
}

u64 a_col_popcount_sum(const u8* payload, u32 n, u32 width){
    /* sum over the packed planes WITHOUT unpacking (the PAYLOAD
     * pointer: the caller hands the bytes AFTER the page header).
     * FULL PACKETS ride the page-level attributed kernel (ONE call
     * per page — the per-plane indirect call this replaced cost 5-10ns
     * x 23 planes x 24416 packets and halved the rate); the tail
     * packet falls back to the masked kernels. */
    if (width == 0) return 0;
    static int has_popcnt = -1;
    if (has_popcnt < 0){
#if defined(__x86_64__) && defined(__GNUC__)
        has_popcnt = __builtin_cpu_supports("popcnt") ? 1 : 0;
#else
        has_popcnt = 0;
#endif
    }
    u64 sum = 0;
    u32 full_packets = n / A_COL_PACKET;
    if (full_packets){
#if defined(__x86_64__) && defined(__GNUC__)
        if (has_popcnt)
            sum = pcs_fast_page(payload, full_packets, width);
        else
#endif
        {
            for (u32 p = 0; p < full_packets; p++){
                const u8* pl = payload + (size_t)p * width * 16 * 8;
                for (u32 i = 0; i < width; i++){
                    const u8* w = pl + (size_t)i * 16 * 8;
                    u64 pc = 0;
                    for (u32 t = 0; t < 16; t++)
                        pc += (u64)__builtin_popcountll(
                            col_ld64(w + (size_t)t * 8));
                    sum += pc << i;
                }
            }
        }
    }
    /* the tail packet: masked kernels */
    u64 (*kern)(const u8*, u32, u64) = pcs_swar;
#if defined(__x86_64__) && defined(__GNUC__)
    if (has_popcnt) kern = pcs_fast;
#endif
    u32 rem = n % A_COL_PACKET;
    if (rem){
        const u8* planes = payload + (size_t)full_packets * width * 16 * 8;
        u32 fullwords = rem >> 6;
        u64 tailmask = (rem & 63) ? (1ull << (rem & 63)) - 1 : 0;
        for (u32 i = 0; i < width; i++)
            sum += kern(planes + (size_t)i * 16 * 8, fullwords, tailmask) << i;
    }
    return sum;
}

/* ===================== ALP floats ==================================== */
/* Adaptive lossless floating-point (CIDR '24 lineage, simplified):
 * per page, search exponent e in [-3..3]: v*10^e must round-trip
 * through i64; keep the e with the most representable values (ties:
 * the narrowest bitpack width); exceptions store (pos, raw f64). */

#define A_ALP_MAGIC A_MAGIC('A','L','P','1')
#define A_ALP_VER   1u
#define A_ALP_HDR   25u      /* magic ver e n n_exc base */

static double alp_pow10(i32 e){
    static const double P[7] = { 1e-3, 1e-2, 1e-1, 1e0, 1e1, 1e2, 1e3 };
    return P[e + 3];
}

static u32 alp_encode(const double* vals, u32 n, u8* buf, u32 cap){
    if (cap < A_ALP_HDR) return (u32)A_ERR_TOOBIG;
    /* the exponent search over a deterministic sample */
    i32 best_e = 0;
    u32 best_ok = 0;
    u64 best_span = A_U64_MAX;
    u32 step = n / 64 + 1;
    for (i32 e = -3; e <= 3; e++){
        double m = alp_pow10(e);
        u32 ok = 0;
        i64 mn = INT64_MAX, mx = INT64_MIN;
        for (u32 j = 0; j < n; j += step){
            double s = vals[j] * m;
            if (!(s >= -9.0e18 && s <= 9.0e18)) continue;
            double r = (double)(i64)(s + (s < 0 ? -0.5 : 0.5));
            if (r == s){
                ok++;
                i64 iv = (i64)r;
                if (iv < mn) mn = iv;
                if (iv > mx) mx = iv;
            }
        }
        u64 span = (ok && mx >= mn) ? (u64)(mx - mn) : A_U64_MAX;
        if (ok > best_ok || (ok == best_ok && span < best_span)){
            best_ok = ok; best_e = e; best_span = span;
        }
    }
    double m = alp_pow10(best_e);
    /* fold: [is_exc u8 per value][i64 array] — two passes, exact */
    u8* is_exc = (u8*)calloc(n ? n : 1, 1);
    u64* ints = (u64*)malloc(sizeof(u64) * (size_t)(n ? n : 1));
    if (!is_exc || !ints){ free(is_exc); free(ints); return (u32)A_ERR_NOMEM; }
    u32 nexc = 0;
    i64 mn = INT64_MAX, mx = INT64_MIN;
    for (u32 j = 0; j < n; j++){
        double s = vals[j] * m;
        /* representable IFF in i64 range AND round-trips — the `: s`
         * fallback this replaces made r==s true for 1e300-class
         * values and (i64)1e300 was silent UB (INT64_MIN on x86) */
        int ok = (s >= -9.0e18 && s <= 9.0e18);
        double r = 0.0;
        if (ok){
            r = (double)(i64)(s + (s < 0 ? -0.5 : 0.5));
            ok = (r == s);
        }
        if (ok){
            i64 iv = (i64)r;
            if (iv < mn) mn = iv;
            if (iv > mx) mx = iv;
            ints[j] = (u64)iv - (u64)INT64_MIN;
        } else {
            is_exc[j] = 1;
            nexc++;
            ints[j] = 0;
        }
    }
    if (nexc == (u32)n){ mn = 0; mx = 0; }
    if (mn == INT64_MAX){ mn = 0; mx = 0; }
    u64 base = (u64)mn - (u64)INT64_MIN;
    u64 span = (u64)(mx - mn);
    u32 width = 0;
    while (span){ width++; span >>= 1; }
    /* header */
    buf[0] = (u8)(A_ALP_MAGIC >> 24); buf[1] = (u8)(A_ALP_MAGIC >> 16);
    buf[2] = (u8)(A_ALP_MAGIC >> 8);  buf[3] = (u8)A_ALP_MAGIC;
    buf[4] = A_ALP_VER;
    i32 e_be = best_e;
    memcpy(buf + 5, &e_be, 4);
    memcpy(buf + 9, &n, 4);
    memcpy(buf + 13, &nexc, 4);
    memcpy(buf + 17, &base, 8);       /* [17..25) */
    u32 off = A_ALP_HDR;
    /* the exc bitmap: 1 bit per value — ZERO THE REGION FIRST (the
     * buffer is malloc'd; |= into garbage wronged every decode) */
    if (off + (n + 7) / 8 > cap){ free(is_exc); free(ints); return (u32)A_ERR_TOOBIG; }
    memset(buf + off, 0, (n + 7) / 8);
    for (u32 j = 0; j < n; j++)
        if (is_exc[j]) buf[off + (j >> 3)] |= (u8)(1u << (j & 7));
    off += (n + 7) / 8;
    /* the FOR'd ints */
    for (u32 j = 0; j < n; j++)
        if (!is_exc[j]) ints[j] -= base;
    u32 used = a_col_bitpack(ints, n, width, buf + off, cap - off);
    if (used == (u32)A_ERR_TOOBIG || used == (u32)A_ERR_NOMEM){
        free(is_exc); free(ints);
        return used;
    }
    off += used;
    /* exceptions: [pos u32][raw u64] */
    for (u32 j = 0; j < n; j++){
        if (!is_exc[j]) continue;
        if (off + 12 > cap){ free(is_exc); free(ints); return (u32)A_ERR_TOOBIG; }
        memcpy(buf + off, &j, 4);
        memcpy(buf + off + 4, &vals[j], 8);
        off += 12;
    }
    free(is_exc); free(ints);
    return off;
}

static int alp_decode(const u8* buf, u32 len, double* vals, u32 cap){
    if (len < 25) return A_ERR_CORRUPT;
    u32 magic = ((u32)buf[0] << 24) | ((u32)buf[1] << 16) |
                ((u32)buf[2] << 8) | (u32)buf[3];
    if (magic != A_ALP_MAGIC || buf[4] != A_ALP_VER) return A_ERR_CORRUPT;
    i32 e; u32 n, nexc; u64 base;
    memcpy(&e, buf + 5, 4);
    memcpy(&n, buf + 9, 4);
    memcpy(&nexc, buf + 13, 4);
    memcpy(&base, buf + 17, 8);
    if (n > cap) return A_ERR_TOOBIG;
    u32 off = A_ALP_HDR;
    if (off + (n + 7) / 8 > len) return A_ERR_CORRUPT;
    const u8* exc = buf + off;
    off += (n + 7) / 8;
    /* the width comes from the bitpack header at off */
    if (off + A_CPG_HDR > len) return A_ERR_CORRUPT;
    u32 width = buf[off + 5];
    u64* ints = (u64*)malloc(sizeof(u64) * (size_t)(n ? n : 1));
    if (!ints) return A_ERR_NOMEM;
    int rc = a_col_bitunpack(buf + off, len - off, n, width, ints);
    if (rc != A_OK){ free(ints); return rc; }
    u32 pbytes = A_CPG_HDR + (width ? width * 16u * 8u *
                     ((n + A_COL_PACKET - 1) / A_COL_PACKET) : 0);
    off += pbytes;
    double m = 1.0 / alp_pow10(e);
    for (u32 j = 0; j < n; j++){
        if (exc[j >> 3] & (1u << (j & 7))) continue;
        i64 iv = (i64)(ints[j] + base + (u64)INT64_MIN);
        vals[j] = (double)iv * m;
    }
    free(ints);
    for (u32 x = 0; x < nexc; x++){
        if (off + 12 > len) return A_ERR_CORRUPT;
        u32 pos;
        memcpy(&pos, buf + off, 4);
        if (pos >= n) return A_ERR_CORRUPT;
        memcpy(&vals[pos], buf + off + 4, 8);
        off += 12;
    }
    return A_OK;
}

/* ===================== the FSST-derived string coder ================= */
/* Top-254 pair dictionary (symbols 0..253), 0xFF pair-symbol slot
 * RESERVED as the escape: output byte 0xFF = "next byte is a raw
 * literal". Greedy longest (2-byte) match. Exact round-trip. */

#define A_FSST_MAGIC A_MAGIC('F','S','T','1')
#define A_FSST_VER   1u
#define A_FSST_ESC   255u

typedef struct {
    u8 pairs[254][2];
    u32 nsym;
} AFSstDict;

static void fsst_build(const u8* corpus, u64 n, AFSstDict* d){
    memset(d, 0, sizeof *d);
    d->nsym = 0;
    if (n < 2) return;
    /* the pair histogram (heap: 256KB) */
    u32* hist = (u32*)calloc(65536, sizeof(u32));
    if (!hist) return;
    for (u64 i = 0; i + 1 < n; i++)
        hist[(u32)corpus[i] << 8 | corpus[i + 1]]++;
    /* the top 254 pairs (excluding any that would need the escape
     * slot — the escape is a CODE, not a pair) */
    for (u32 want = 0; want < 254 && d->nsym < 254; want++){
        u32 best = 0;
        u32 bi = 0;
        for (u32 p = 0; p < 65536; p++)
            if (hist[p] > best){ best = hist[p]; bi = p; }
        if (!best) break;
        hist[bi] = 0;
        d->pairs[d->nsym][0] = (u8)(bi >> 8);
        d->pairs[d->nsym][1] = (u8)(bi & 0xFF);
        d->nsym++;
    }
    free(hist);
}

/* encode: [magic][ver][nsym u32][dict 2*nsym][len u64][stream] */
static u32 fsst_encode(const u8* corpus, u64 n, u8* buf, u32 cap){
    AFSstDict d;
    fsst_build(corpus, n, &d);
    /* the symbol lookup: pair -> symbol */
    u8 rev[65536];
    memset(rev, 0xFF, sizeof rev);
    for (u32 s = 0; s < d.nsym; s++)
        rev[(u32)d.pairs[s][0] << 8 | d.pairs[s][1]] = (u8)s;
    u32 off = 0;
    if (cap < 12 + 2 * d.nsym + 8) return (u32)A_ERR_TOOBIG;
    buf[off++] = (u8)(A_FSST_MAGIC >> 24); buf[off++] = (u8)(A_FSST_MAGIC >> 16);
    buf[off++] = (u8)(A_FSST_MAGIC >> 8);  buf[off++] = (u8)A_FSST_MAGIC;
    buf[off++] = A_FSST_VER;
    memcpy(buf + off, &d.nsym, 4); off += 4;
    memcpy(buf + off, d.pairs, 2 * d.nsym); off += 2 * d.nsym;
    memcpy(buf + off, &n, 8); off += 8;
    for (u64 i = 0; i < n; ){
        if (i + 1 < n){
            u8 s = rev[(u32)corpus[i] << 8 | corpus[i + 1]];
            if (s != 0xFF){
                if (off + 1 > cap) return (u32)A_ERR_TOOBIG;
                buf[off++] = s;
                i += 2;
                continue;
            }
        }
        if (off + 2 > cap) return (u32)A_ERR_TOOBIG;
        buf[off++] = A_FSST_ESC;
        buf[off++] = corpus[i];
        i += 1;
    }
    return off;
}

static int fsst_decode(const u8* buf, u32 len, u8* out, u64 cap,
                       u64* n_out){
    if (len < 12) return A_ERR_CORRUPT;
    u32 magic = ((u32)buf[0] << 24) | ((u32)buf[1] << 16) |
                ((u32)buf[2] << 8) | (u32)buf[3];
    if (magic != A_FSST_MAGIC || buf[4] != A_FSST_VER)
        return A_ERR_CORRUPT;
    u32 nsym;
    memcpy(&nsym, buf + 5, 4);
    if (nsym > 254 || 9 + 2 * nsym + 8 > len) return A_ERR_CORRUPT;
    u64 n;
    memcpy(&n, buf + 9 + 2 * nsym, 8);
    if (n > cap) return A_ERR_TOOBIG;
    u32 off = 9 + 2 * nsym + 8;
    u64 w = 0;
    while (w < n){
        if (off >= len) return A_ERR_CORRUPT;
        u8 s = buf[off++];
        if (s == A_FSST_ESC){
            if (off >= len) return A_ERR_CORRUPT;
            out[w++] = buf[off++];
        } else {
            u32 sym = s;
            if (sym >= nsym) return A_ERR_CORRUPT;
            out[w++] = buf[9 + 2 * sym];
            out[w++] = buf[9 + 2 * sym + 1];
        }
    }
    *n_out = w;
    return A_OK;
}

/* the public codec surfaces (the tests + the Arrow client) */
u32 a_col_alp_encode(const double* vals, u32 n, u8* buf, u32 cap){
    return alp_encode(vals, n, buf, cap);
}
int a_col_alp_decode(const u8* buf, u32 len, double* vals, u32 cap){
    return alp_decode(buf, len, vals, cap);
}
u32 a_col_fsst_encode(const u8* corpus, u64 n, u8* buf, u32 cap){
    return fsst_encode(corpus, n, buf, cap);
}
int a_col_fsst_decode(const u8* buf, u32 len, u8* out, u64 cap,
                      u64* n_out){
    return fsst_decode(buf, len, out, cap, n_out);
}

/* ===================== the page store ================================ */
/* Pages are DERIVED cache: the source table's band rows are the
 * truth. A page = up to A_COL_PAGE_VALUES rows, column-partitioned,
 * with a per-page live bitmap (DELs clear bits; compaction rewrites
 * pages below the live-fraction threshold). */

typedef struct AColPage {
    struct AColPage* next;
    u64  row0;                       /* the page's first row_id        */
    u32  n;                          /* values in the page             */
    u32  live_n;                     /* live slots                     */
    u8*  live;                       /* 1 byte per slot (the bitmap)   */
    u8*  enc[A_COL_MAX_COLS];        /* per-column packed bytes        */
    u32  enclen[A_COL_MAX_COLS];
    u64  base[A_COL_MAX_COLS];       /* FOR base                       */
    u32  width[A_COL_MAX_COLS];      /* bitpack width                  */
    u64  zmin[A_COL_MAX_COLS], zmax[A_COL_MAX_COLS];
    u32  fragment:1, _p:31;         /* tail page (A22's tier)         */
    /* THE OPEN TAIL keeps RAW rows (rks/rvs/rdead): packing once at
     * the cut, not re-encoding per batch — the re-encode path this
     * replaces was O(fragment) per 128-row batch (the projection-lag
     * wall: 25M-row feeds stalled at minutes) */
    u64* rks; u64* rvs;
    u8*  rdead;
} AColPage;

struct AColIdx {
    ADb*    db;
    u64     table_id;
    u64     band;                   /* the source table's band        */
    AColSpec def;
    AColPage* pages;                /* ordered by row0                */
    AColPage* tail;                 /* the open fragment              */
    AColPage** pidx;                /* the page index (DEL binary
                                     * search — the linear walk this
                                     * replaces cost 3052 probes x
                                     * 8M churn DELs = 50s) */
    u32     npidx;
    u64     n_rows;                 /* rows fed (the CDC counter)     */
    AColStats stats;
};

#define A_COL_MAX_OPEN 8
static AColIdx* g_col_open[A_COL_MAX_OPEN];

/* the page encoder: FOR + bitpack per column; zone maps in-page */
static AColPage* col_page_new(u64 row0){
    AColPage* p = (AColPage*)calloc(1, sizeof *p);
    if (!p) return NULL;
    p->row0 = row0;
    return p;
}

static void col_page_free(AColPage* p){
    while (p){
        AColPage* nx = p->next;
        for (u32 c = 0; c < A_COL_MAX_COLS; c++) free(p->enc[c]);
        free(p->live);
        free(p->rks); free(p->rvs); free(p->rdead);
        free(p);
        p = nx;
    }
}

/* encode n rows (ks, vs) into the page. Column 1 rides ALP when the
 * projection types it F64 (the v-lane's bits reinterpreted); zone
 * maps stay the INT domain's surface (F64 columns do not zone-prune:
 * zmin=0/zmax=MAX, all pages scan — pruning correctness over speed,
 * documented). */
static int col_page_encode(AColPage* p, const u64* ks, const u64* vs,
                           u32 n, u8 col1_type, const u8* dead_mask){
    u64* cols[A_COL_MAX_COLS] = { (u64*)ks, (u64*)vs };
    for (u32 c = 0; c < A_COL_MAX_COLS; c++){
        if (c == 1 && col1_type == (u8)A_COLC_F64){
            double* dv = (double*)(void*)vs;
            u32 cap = A_ALP_HDR + n * 12 + 4096;
            u8* buf = (u8*)malloc(cap);
            if (!buf) return A_ERR_NOMEM;
            u32 used = alp_encode(dv, n, buf, cap);
            if (used == (u32)A_ERR_TOOBIG || used == (u32)A_ERR_NOMEM){
                free(buf);
                return (int)used;
            }
            free(p->enc[1]);
            p->enc[1] = buf;
            p->enclen[1] = used;
            p->base[1] = 0;
            p->width[1] = 0;
            p->zmin[1] = 0;
            p->zmax[1] = A_U64_MAX;
            continue;
        }
        /* FOR base = min */
        u64 mn = A_U64_MAX, mx = 0;
        for (u32 j = 0; j < n; j++){
            if (cols[c][j] < mn) mn = cols[c][j];
            if (cols[c][j] > mx) mx = cols[c][j];
        }
        if (n == 0){ mn = 0; mx = 0; }
        u64 span = (mx >= mn) ? mx - mn : 0;
        u32 width = 0;
        while (span){ width++; span >>= 1; }
        u64* base_vals = (u64*)malloc(sizeof(u64) * (size_t)(n ? n : 1));
        if (!base_vals) return A_ERR_NOMEM;
        for (u32 j = 0; j < n; j++) base_vals[j] = cols[c][j] - mn;
        u32 cap = A_CPG_HDR + (width ? width * 16u * 8u *
                 ((n + A_COL_PACKET - 1) / A_COL_PACKET) : 0) + 64;
        u8* buf = (u8*)malloc(cap);
        if (!buf){ free(base_vals); return A_ERR_NOMEM; }
        u32 used = a_col_bitpack(base_vals, n, width, buf, cap);
        free(base_vals);
        if (used == (u32)A_ERR_TOOBIG || used == (u32)A_ERR_NOMEM){
            free(buf);
            return (int)used;
        }
        /* header fields the packer left to us */
        memcpy(buf + 10, &mn, 8);
        memcpy(buf + 18, &mn, 8);     /* zmin */
        memcpy(buf + 26, &mx, 8);     /* zmax */
        memcpy(buf + 34, &p->row0, 8);
        memcpy(buf + 42, &n, 4);
        free(p->enc[c]);
        p->enc[c] = buf;
        p->enclen[c] = used;
        p->base[c] = mn;
        p->width[c] = width;
        p->zmin[c] = mn;
        p->zmax[c] = mx;
    }
    free(p->live);
    p->live = (u8*)malloc(n ? n : 1);
    if (!p->live) return A_ERR_NOMEM;
    memset(p->live, 1, n ? n : 1);
    if (dead_mask){
        for (u32 j = 0; j < n; j++)
            if (dead_mask[j]){ p->live[j] = 0; }
    }
    p->n = n;
    p->live_n = n;
    for (u32 j = 0; j < n; j++) p->live_n -= (p->live[j] == 0);
    return A_OK;
}

/* THE RAW TAIL: the open fragment buffers unpacked rows; a full tail
 * PACKS ONCE (col_page_encode) and cuts — the per-batch re-encode
 * this replaces was O(fragment) per 128-row batch and stalled 25M-row
 * feeds at minutes (the projection-lag wall). */
static int col_pidx_rebuild(AColIdx* x){
    u32 n = 0;
    for (const AColPage* p = x->pages; p; p = p->next) n++;
    free(x->pidx);
    x->pidx = (AColPage**)malloc(sizeof(AColPage*) * (n ? n : 1));
    if (!x->pidx){ x->npidx = 0; return A_ERR_NOMEM; }
    u32 j = 0;
    for (AColPage* p = x->pages; p; p = p->next) x->pidx[j++] = p;
    x->npidx = n;
    return A_OK;
}

static int col_tail_cut(AColIdx* x){
    AColPage* t = x->tail;
    if (!t || !t->rks) return A_OK;
    int rc = col_page_encode(t, t->rks, t->rvs, t->n, x->def.type,
                             t->rdead);
    if (rc != A_OK) return rc;
    free(t->rks); free(t->rvs); free(t->rdead);
    t->rks = NULL; t->rvs = NULL; t->rdead = NULL;
    t->fragment = (t->n < A_COL_PAGE_VALUES);
    return col_pidx_rebuild(x);
}

static int col_append(AColIdx* x, const u64* ks, const u64* vs, u32 n){
    u32 off = 0;
    while (off < n){
        if (!x->tail || x->tail->n >= A_COL_PAGE_VALUES ||
            !x->tail->rks){
            /* cut the old tail, open a new one */
            int rc = col_tail_cut(x);
            if (rc != A_OK) return rc;
            AColPage* p = col_page_new(ks[off]);
            if (!p) return A_ERR_NOMEM;
            p->rks = (u64*)malloc(sizeof(u64) * A_COL_PAGE_VALUES);
            p->rvs = (u64*)malloc(sizeof(u64) * A_COL_PAGE_VALUES);
            p->rdead = (u8*)calloc(A_COL_PAGE_VALUES, 1);
            if (!p->rks || !p->rvs || !p->rdead){
                free(p->rks); free(p->rvs); free(p->rdead); free(p);
                return A_ERR_NOMEM;
            }
            p->fragment = 1;
            p->n = 0;
            p->live_n = 0;
            if (!x->tail){
                x->pages = p;
                x->tail = p;
            } else {
                x->tail->next = p;
                x->tail = p;
            }
        }
        AColPage* t = x->tail;
        u32 room = A_COL_PAGE_VALUES - t->n;
        u32 take = n - off < room ? n - off : room;
        memcpy(t->rks + t->n, ks + off, sizeof(u64) * take);
        memcpy(t->rvs + t->n, vs + off, sizeof(u64) * take);
        t->n += take;
        t->live_n += take;
        off += take;
    }
    return A_OK;
}

/* ===================== the CDC feed ================================== */
/* The batches arrive ALREADY COMMITTED (the daemon hands the same
 * committed op stream cdc.c gets) — the projection never re-commits
 * them; pages are derived state. */

/* the pending-append staging: PUTs land in the fragment at flush
 * boundaries (the <=10s lag gate is the flush cadence, amortized) */
typedef struct AColPend {
    u64* ks; u64* vs;
    u32 n, cap;
    int oom;
} AColPend;

static AColPend g_col_pend[8];       /* per open store, by index */

int a_col_apply_batch(AColIdx* x, const AWalOp* ops, u32 n_ops){
    if (!x || !ops) return A_ERR_IO;
    u32 xi = 8;
    for (u32 i = 0; i < A_COL_MAX_OPEN; i++)
        if (g_col_open[i] == x) xi = i;
    if (xi == 8) return A_ERR_IO;
    AColPend* pd = &g_col_pend[xi];
    for (u32 i = 0; i < n_ops; i++){
        if (ops[i].op == AWAL_PUT){
            if (pd->n + 1 > pd->cap){
                u32 nc = pd->cap ? pd->cap * 2 : 4096;
                u64* nk = (u64*)realloc(pd->ks, sizeof(u64) * nc);
                u64* nv = (u64*)realloc(pd->vs, sizeof(u64) * nc);
                if (!nk || !nv){ free(nk ? nk : pd->ks); free(nv);
                                pd->ks = NULL; pd->vs = NULL;
                                pd->cap = 0; pd->oom = 1; return A_ERR_NOMEM; }
                pd->ks = nk; pd->vs = nv; pd->cap = nc;
            }
            pd->ks[pd->n] = ops[i].k;
            pd->vs[pd->n] = ops[i].v;
            pd->n++;
            x->n_rows++;
        } else if (ops[i].op == AWAL_DEL){
            /* clear the live bit: binary search the page index (the
             * pages are row0-ordered); the RAW tail by binary search
             * over its rows (keys arrive monotone) */
            AColPage* p = x->tail;
            u32 lo = 0, hi = x->npidx;
            while (lo < hi){
                u32 mid = lo + (hi - lo) / 2;
                if (x->pidx[mid]->row0 + x->pidx[mid]->n <= ops[i].k)
                    lo = mid + 1;
                else hi = mid;
            }
            p = (lo < x->npidx &&
                 ops[i].k >= x->pidx[lo]->row0) ? x->pidx[lo] : x->tail;
            if (p && ops[i].k >= p->row0 && ops[i].k < p->row0 + p->n){
                if (p->rks){
                    u32 l2 = 0, h2 = p->n;
                    while (l2 < h2){
                        u32 mid = l2 + (h2 - l2) / 2;
                        if (p->rks[mid] < ops[i].k) l2 = mid + 1;
                        else h2 = mid;
                    }
                    if (l2 < p->n && p->rks[l2] == ops[i].k &&
                        !p->rdead[l2]){
                        p->rdead[l2] = 1;
                        p->live_n--;
                        x->stats.n_dead_slots++;
                    }
                } else if (p->live[(u32)(ops[i].k - p->row0)]){
                    p->live[(u32)(ops[i].k - p->row0)] = 0;
                    p->live_n--;
                    x->stats.n_dead_slots++;
                }
            }
        }
    }
    /* the page append at batch boundaries (the lag gate's cadence) */
    if (pd->n){
        int rc = col_append(x, pd->ks, pd->vs, pd->n);
        pd->n = 0;
        if (rc != A_OK) return rc;
    }
    x->stats.n_rows = x->n_rows;
    return A_OK;
}

u64 a_col_rows(const AColIdx* x){ return x ? x->n_rows : 0; }
u64 a_col_pages(const AColIdx* x){
    if (!x) return 0;
    u64 n = 0;
    for (const AColPage* p = x->pages; p; p = p->next) n++;
    return n;
}

/* ===================== the aggregate kernels ========================= */

int a_col_agg(const AColIdx* x, u32 col, u64 lo, u64 hi, AColAgg* out){
    if (!x || !out || col >= A_COL_MAX_COLS) return A_ERR_IO;
    memset(out, 0, sizeof *out);
    out->mn = A_U64_MAX;
    int hit = 0;
    for (const AColPage* p = x->pages; p; p = p->next){
        if (!p->n || !p->live_n) continue;
        if (p->rks){
            /* the RAW tail: arithmetic (no packed form yet) */
            for (u32 j = 0; j < p->n; j++){
                if (p->rdead[j]) continue;
                u64 v = (col == 0) ? p->rks[j] : p->rvs[j];
                if (v < lo || v > hi) continue;
                hit = 1;
                out->count++;
                if (col == 1 && x->def.type == (u8)A_COLC_F64)
                    continue;      /* F64: count-only (documented) */
                out->sum += v;
                if (v < out->mn) out->mn = v;
                if (v > out->mx) out->mx = v;
            }
            continue;
        }
        /* zone-map pruning: the page's [zmin,zmax] vs [lo,hi] */
        if (p->zmax[col] < lo || p->zmin[col] > hi) continue;
        hit = 1;
        /* COUNT is PAGE-GRANULAR for ranged queries: every live row
         * of a zone-intersecting page counts (the zone map is a
         * page-level prune; the exact in-range row count is the
         * selection's number). For the full range (0..MAX) every
         * page intersects and count is exact. */
        out->count += p->live_n;
        if (col == 1 && x->def.type == (u8)A_COLC_F64){
            /* F64 columns aggregate COUNT (sum/min/max are the INT
             * columns' surface: the ALP ints are not the values, and
             * the bits domain has no order across signs) */
            continue;
        }
        if (p->zmin[col] < out->mn) out->mn = p->zmin[col];
        if (p->zmax[col] > out->mx) out->mx = p->zmax[col];
        /* THE FUSED SUM: n*base + the popcount sum over the planes */
        u64 s = p->live_n * p->base[col] +
                a_col_popcount_sum(p->enc[col] + A_CPG_HDR,
                                   p->n, p->width[col]);
        out->sum += s;
    }
    if (!hit) return A_ERR_NOTFOUND;
    return A_OK;
}

/* ===================== late materialization ========================== */

typedef struct AColSel {
    AColRowFn fn;
    void* ctx;
    u64 cap, n;
    int over;
} AColSel;

int a_col_select(const AColIdx* x, u32 col, u64 lo, u64 hi,
                 AColRowFn fn, void* ctx, u64 cap_rows, u64* n_out){
    if (!x || !fn || col >= A_COL_MAX_COLS) return A_ERR_IO;
    AColSel s = { fn, ctx, cap_rows, 0, 0 };
    u64* vals = (u64*)malloc(sizeof(u64) *
                             (size_t)(A_COL_PAGE_VALUES ? A_COL_PAGE_VALUES : 1));
    if (!vals) return A_ERR_NOMEM;
    int rc = A_OK;
    int is_alp = (col == 1 && x->def.type == (u8)A_COLC_F64);
    for (const AColPage* p = x->pages; p && rc == A_OK && !s.over;
         p = p->next){
        if (!p->n || !p->live_n) continue;
        if (p->rks){
            for (u32 j = 0; j < p->n && !s.over; j++){
                if (p->rdead[j]) continue;
                u64 v = (col == 0) ? p->rks[j] : p->rvs[j];
                if (v < lo || v > hi) continue;
                if (s.n >= s.cap){ s.over = 1; break; }
                if (fn(ctx, p->rks[j], v) != 0){ rc = 1; break; }
                s.n++;
            }
            if (rc == 1) rc = A_OK;
            continue;
        }
        if (p->zmax[col] < lo || p->zmin[col] > hi) continue;
        if (is_alp)
            rc = alp_decode(p->enc[col], p->enclen[col],
                            (double*)(void*)vals, p->n);
        else
            rc = a_col_bitunpack(p->enc[col], p->enclen[col], p->n,
                                p->width[col], vals);
        if (rc != A_OK) break;
        for (u32 j = 0; j < p->n; j++){
            if (!p->live[j]) continue;
            u64 v = vals[j] + p->base[col];
            if (v < lo || v > hi) continue;
            if (s.n >= s.cap){ s.over = 1; break; }
            if (fn(ctx, p->row0 + j, v) != 0){ rc = 1; break; }
            s.n++;
        }
        if (rc == 1) rc = A_OK;          /* consumer stop */
    }
    free(vals);
    if (s.over){ if (n_out) *n_out = s.n; return A_ERR_TOOBIG; }
    if (n_out) *n_out = s.n;
    return rc == 1 ? A_OK : rc;
}

/* ===================== A22: compaction =============================== */

u64 a_col_compact(AColIdx* x){
    if (!x) return 0;
    (void)col_tail_cut(x);          /* the raw tail packs first */
    u64 bytes_before = 0, bytes_after = 0;
    for (const AColPage* p = x->pages; p; p = p->next)
        for (u32 c = 0; c < A_COL_MAX_COLS; c++)
            bytes_before += p->enclen[c];
    /* THE SIZE-TIERED POLICY: (a) >=4 fragments merge; (b) a page
     * under half-live rewrites. Rewrite = gather live rows, re-encode,
     * re-link (fragment tail stays the tail). */
    AColPage** link = &x->pages;
    AColPage* kept_tail = NULL;
    while (*link){
        AColPage* p = *link;
        int rewrite = 0;
        u32 frags = 0;
        for (const AColPage* q = x->pages; q; q = q->next)
            if (q->fragment) frags++;
        if (p->fragment && p->n < A_COL_PAGE_VALUES && frags >= 4)
            rewrite = 1;
        if (p->n && p->live_n * 2 <= p->n) rewrite = 1;
        if (!rewrite){
            kept_tail = p;
            link = &p->next;
            continue;
        }
        /* gather the live rows of THIS page + any later fragment pages
         * (the merge): decode, filter live, re-encode as one page */
        u64* ks = (u64*)malloc(sizeof(u64) * A_COL_PAGE_VALUES);
        u64* vs = (u64*)malloc(sizeof(u64) * A_COL_PAGE_VALUES);
        u32 n = 0;
        if (!ks || !vs){ free(ks); free(vs); break; }
        u64 row0 = p->row0;
        /* collect THIS page's live rows (the fragment-tier merge is
         * per-page; repeated calls accumulate) */
        {
            u64* tmp = (u64*)malloc(sizeof(u64) *
                                    (size_t)(p->n ? p->n : 1));
            if (!tmp){ free(ks); free(vs); break; }
            if (a_col_bitunpack(p->enc[0], p->enclen[0], p->n,
                                p->width[0], tmp) == A_OK){
                for (u32 j = 0; j < p->n && n < A_COL_PAGE_VALUES; j++)
                    if (p->live[j]) ks[n++] = tmp[j] + p->base[0];
            }
            if (a_col_bitunpack(p->enc[1], p->enclen[1], p->n,
                                p->width[1], tmp) == A_OK){
                u32 m = 0;
                for (u32 j = 0; j < p->n && m < n; j++)
                    if (p->live[j]) vs[m++] = tmp[j] + p->base[1];
            }
            free(tmp);
        }
        if (n == 0){
            /* fully dead: drop the page (detach its next FIRST —
             * col_page_free walks the next chain, and *link already
             * holds the successor) */
            *link = p->next;
            if (x->tail == p) x->tail = kept_tail;
            p->next = NULL;
            col_page_free(p);
            continue;
        }
        /* rebuild the page in place */
        AColPage* np = col_page_new(row0);
        if (!np){ free(ks); free(vs); break; }
        if (col_page_encode(np, ks, vs, n, x->def.type, NULL) != A_OK){
            col_page_free(np); free(ks); free(vs); break;
        }
        np->next = p->next;
        *link = np;
        if (x->tail == p) x->tail = np;
        if (n < A_COL_PAGE_VALUES) np->fragment = 1;
        /* the rewritten page is replaced: free it (its enc[] buffers
         * were the A22 compaction leak) — detach next first (np->next
         * already holds the successor; col_page_free walks the chain) */
        p->next = NULL;
        col_page_free(p);
        free(ks); free(vs);
        link = &np->next;
        kept_tail = np;
    }
    for (const AColPage* p = x->pages; p; p = p->next)
        for (u32 c = 0; c < A_COL_MAX_COLS; c++)
            bytes_after += p->enclen[c];
    if (bytes_after < bytes_before)
        x->stats.n_dead_slots = 0;
    (void)col_pidx_rebuild(x);
    return bytes_before > bytes_after ? bytes_before - bytes_after : 0;
}

/* ===================== lifecycle ===================================== */

/* the source-band rebuild scan (the derived-cache law) */
typedef struct AColFeed { AColIdx* x; int rc; } AColFeed;
static int col_rebuild_cb(void* c, u64 k, u64 v){
    AColFeed* f = (AColFeed*)c;
    AWalOp o;
    memset(&o, 0, sizeof o);
    o.op = AWAL_PUT;
    o.k = k; o.v = v;
    f->rc = a_col_apply_batch(f->x, &o, 1);
    return f->rc != A_OK;
}

int a_col_open(ADb* db, ACatalog* cat, u64 table_id,
               const AColSpec* def, AColIdx** out){
    if (!db || !out || !def) return A_ERR_IO;
    /* the source band: the table's rows live at a_sql_band(table_id)
     * (the planner's public fold — exec.h's row model) */
    extern u64 a_sql_band(u64);
    AColIdx* x = (AColIdx*)calloc(1, sizeof *x);
    if (!x) return A_ERR_NOMEM;
    x->db = db;
    x->table_id = table_id;
    x->band = a_sql_band(table_id);
    x->def = *def;

    if (cat){
        u8 blob[16];
        memset(blob, 0, sizeof blob);
        blob[0] = (u8)(A_MAGIC('A','C','P','0') >> 24);
        blob[1] = (u8)(A_MAGIC('A','C','P','0') >> 16);
        blob[2] = (u8)(A_MAGIC('A','C','P','0') >> 8);
        blob[3] = (u8)(A_MAGIC('A','C','P','0'));
        blob[8] = (u8)(table_id & 0xFF);
        (void)a_catalog_put_meta(cat, table_id, A_CAT_META_COL, 0, blob,
                                 sizeof blob);
    }

    /* rebuild from the source band rows */
    AColFeed f = { x, A_OK };
    int rc = a_db_scan(db, x->band, x->band | 0xFFFFFFFFFFull, 0,
                       col_rebuild_cb, &f);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){ a_col_close(x); return rc; }
    if (f.rc != A_OK){ a_col_close(x); return f.rc; }

    extern const APlanNodeOps a_col_plan_ops;
    (void)a_plan_node_register(P_SCAN_COL, &a_col_plan_ops);

    u32 xi = 8;
    for (u32 i = 0; i < A_COL_MAX_OPEN; i++){
        if (!g_col_open[i]){
            g_col_open[i] = x;
            xi = i;
            break;
        }
    }
    (void)xi;
    *out = x;
    return A_OK;
}

void a_col_close(AColIdx* x){
    if (!x) return;
    for (u32 i = 0; i < A_COL_MAX_OPEN; i++){
        if (g_col_open[i] == x){
            g_col_open[i] = NULL;
            free(g_col_pend[i].ks);
            free(g_col_pend[i].vs);
            memset(&g_col_pend[i], 0, sizeof g_col_pend[i]);
        }
    }
    col_page_free(x->pages);
    free(x->pidx);
    free(x);
}

/* ===================== stats ========================================= */

void a_col_stats(const AColIdx* x, AColStats* out){
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!x) return;
    out->n_rows = x->n_rows;
    for (const AColPage* p = x->pages; p; p = p->next){
        out->n_pages++;
        if (p->fragment) out->n_fragments++;
        out->n_dead_slots += p->n - p->live_n;
    }
}

/* ===================== the Arrow Flight export ====================== */
/* the emitted-values counter (the bench child's report) */
static u64 g_col_arrow_values;

/* The additive consumption of arrow_flight.c: the ticket query fn
 * serving PACKED pages (page bytes ride the batch's UTF8 column —
 * the documented binary-in-utf8 convention; the alecto-side client
 * decodes with this header's kernels). */

int a_col_arrow_query(void* ctx, const char* ticket, u32 len,
                      const AArrowSchema** schema_out,
                      int (*batch_fn)(void*, const AArrowBatch*)){
    (void)ctx;
    (void)ctx;
    if (!ticket || !schema_out) return A_ERR_IO;
    /* ticket grammar: "col/<tid>/<col>" */
    if (len < 8 || memcmp(ticket, "col/", 4) != 0) return A_ERR_NOTFOUND;
    u64 tid = 0;
    u32 i = 4;
    for (; i < len && ticket[i] != '/'; i++){
        if (ticket[i] < '0' || ticket[i] > '9') return A_ERR_NOTFOUND;
        tid = tid * 10 + (u64)(ticket[i] - '0');
    }
    if (i >= len) return A_ERR_NOTFOUND;
    u32 col = 0;
    for (i++; i < len && ticket[i] != '@'; i++){
        if (ticket[i] < '0' || ticket[i] > '9') return A_ERR_NOTFOUND;
        col = col * 10 + (u32)(ticket[i] - '0');
    }
    /* optional chunk start: "col/<tid>/<col>@<page>" — the stream
     * staging caps one ticket's response (the 8MB law); the chunked
     * spelling serves ~6MB of pages per ticket, the client walks
     * @0, @K, @2K... until A_ERR_NOTFOUND. THE WIRE LAW: one ticket
     * per connection (arrow_flight.c's contract) — chunking rides
     * successive connections, not one giant response. */
    u64 page_start = 0;
    {
        const char* at = memchr(ticket, '@', len);
        if (at){
            u32 pos = (u32)(at - ticket) + 1;
            for (; pos < len; pos++){
                if (ticket[pos] < '0' || ticket[pos] > '9')
                    return A_ERR_NOTFOUND;
                page_start = page_start * 10 + (u64)(ticket[pos] - '0');
            }
        }
    }
    AColIdx* x = NULL;
    for (u32 s = 0; s < A_COL_MAX_OPEN; s++){
        if (g_col_open[s] && g_col_open[s]->table_id == tid){
            x = g_col_open[s];
            break;
        }
    }
    if (!x || col >= A_COL_MAX_COLS) return A_ERR_NOTFOUND;
    (void)col_tail_cut((AColIdx*)x);   /* the raw tail packs first */

    AArrowSchema* sch = a_arrow_schema_new("alecto-col");
    if (!sch) return A_ERR_NOMEM;
    if (a_arrow_schema_add_col(sch, "page", A_ARR_UTF8) != A_OK ||
        a_arrow_schema_add_col(sch, "seq", A_ARR_U64) != A_OK){
        a_arrow_schema_free(sch);
        return A_ERR_NOMEM;
    }
    *schema_out = sch;

    g_col_arrow_values = 0;
    /* MULTI-PAGE BATCHES (up to 1024 pages — A_ARR_MAX_ROWS, the
     * per-frame IPC overhead amortizes over ~4MB bodies); the CHUNK
     * CAP bounds one ticket's staged response under the 8MB stream
     * law — the client walks @start, @start+K... over successive
     * connections (one ticket per connection: the wire's own law) */
    #define A_COL_ARROW_CHUNK (6u << 20)
    #define A_COL_ARROW_ROWS 1024u
    u64 seq = 0;
    u64 chunk_bytes = 0;
    int rc = A_OK;
    int emitted = 0;
    const AColPage* p = x->pages;
    /* skip to the chunk's start page */
    u64 skip = 0;
    for (; p && skip < page_start; p = p->next, skip++, seq++){}
    while (p && chunk_bytes < A_COL_ARROW_CHUNK){
        const u8* pbytes[A_COL_ARROW_ROWS];
        u32 plens[A_COL_ARROW_ROWS];
        u64 seqs[A_COL_ARROW_ROWS];
        u32 rows = 0;
        u64 vals = 0;
        while (p && rows < A_COL_ARROW_ROWS &&
               chunk_bytes < A_COL_ARROW_CHUNK){
            const AColPage* cur = p;
            p = p->next;
            seq++;
            if (!cur->n || !cur->live_n) continue;
            pbytes[rows] = cur->enc[col];
            plens[rows] = cur->enclen[col];
            seqs[rows] = seq - 1;
            chunk_bytes += cur->enclen[col] + 4096;
            vals += cur->n;
            rows++;
        }
        if (!rows) break;
        AArrowBatch* b = a_arrow_batch_new(sch, rows);
        if (!b){ a_arrow_schema_free(sch); return A_ERR_NOMEM; }
        if (a_arrow_batch_col_blob(b, 0, pbytes, plens) != A_OK ||
            a_arrow_batch_col_u64(b, 1, seqs) != A_OK){
            a_arrow_batch_free(b);
            a_arrow_schema_free(sch);
            return A_ERR_NOMEM;
        }
        g_col_arrow_values += vals;
        emitted = 1;
        rc = batch_fn(NULL, b);
        a_arrow_batch_free(b);
        if (rc != 0){ a_arrow_schema_free(sch); return A_ERR_IO; }
    }
    a_arrow_schema_free(sch);
    /* the chunk walk's end: a start past the last page serves nothing */
    if (!emitted && page_start > 0) return A_ERR_NOTFOUND;
    return rc != 0 ? A_ERR_IO : A_OK;
}

u64 a_col_arrow_emitted(void){
    return g_col_arrow_values;
}

/* ===================== the P_SCAN_COL plan-node ops ================== */

static void col_plan_label(const APlan* p, APlanText* x){
    a_plan_text_printf(x, "P_SCAN_COL(table=%llu, col=%llu, lo=%llu, hi=%llu)",
                       (unsigned long long)p->table_id,
                       (unsigned long long)(p->lo & 0xFF),
                       (unsigned long long)p->est_rows,
                       (unsigned long long)p->hi);
}

/* the node payload: table_id = the source table; lo = col; hi = the
 * value range's hi (the range lo rides est_rows — the APlan field
 * census: reuse documented); emits (row_id, value) via the
 * materialized selection, then composes the kid. */
typedef struct ColPlanCtx {
    AExecNodeCtx* xc;
    const APlan*  p;
    AExecRowCb    fn;
    void*         rctx;
    int           stop;
} ColPlanCtx;

static int col_plan_row(void* ctx, u64 row_id, u64 value){
    ColPlanCtx* g = (ColPlanCtx*)ctx;
    if (!a_exec_node_rls_allows(g->xc, g->p, row_id, value)) return 0;
    if (g->fn(g->rctx, row_id, value) != 0){ g->stop = 1; return 1; }
    return 0;
}

static int col_plan_drain(AExecNodeCtx* xc, const APlan* p,
                          AExecRowCb fn, void* rctx){
    AColIdx* x = NULL;
    for (u32 i = 0; i < A_COL_MAX_OPEN; i++){
        AColIdx* t = g_col_open[i];
        if (t && t->db == xc->db && t->table_id == p->table_id){ x = t; break; }
    }
    if (!x) return a_exec_node_fail(xc, A_ERR_NOTFOUND);
    ColPlanCtx g;
    g.xc = xc; g.p = p; g.fn = fn; g.rctx = rctx; g.stop = 0;
    u32 col = (u32)(p->lo & 0xFF);
    if (col >= A_COL_MAX_COLS) return a_exec_node_fail(xc, A_ERR_RANGE);
    u64 n_out = 0;
    int rc = a_col_select(x, col, p->est_rows, p->hi,
                          col_plan_row, &g, A_U64_MAX, &n_out);
    if (g.stop) return A_OK;
    if (rc != A_OK && rc != A_ERR_NOTFOUND)
        return a_exec_node_fail(xc, rc);
    if (p->kids[0])
        return a_exec_node_drain_child(xc, p->kids[0], fn, rctx);
    return A_OK;
}

const APlanNodeOps a_col_plan_ops = {
    "P_SCAN_COL", col_plan_label, col_plan_drain
};

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* crypto.c — Alecto zero-dependency cryptography suite.
 *
 * References (algorithms implemented exactly as specified):
 *   - SHA-256:       NIST FIPS 180-4, section 6.2 (streaming ASha256).
 *   - SHA-512:       NIST FIPS 180-4, section 6.4 (internal only; feeds Ed25519).
 *   - HMAC:          RFC 2104 (block size 64; streaming AHmac).
 *   - PBKDF2:        RFC 8018, section 5.2 with c=HMAC-SHA-256.
 *   - SCRAM helpers: RFC 7677 / RFC 5802 EXACTLY — SaltedPassword =
 *                    PBKDF2, ClientKey = HMAC(SaltedPassword, "Client
 *                    Key"), StoredKey = SHA-256(ClientKey), ServerKey =
 *                    HMAC(SaltedPassword, "Server Key"). (A v2-era
 *                    header deviation derived ServerKey from StoredKey;
 *                    wave 1C proved it could not reproduce the RFC 7677
 *                    s3 example's v= value — the header was corrected
 *                    and the implementation follows the RFC; the chain
 *                    block at a_scram_salted_password carries the
 *                    forensic. SEC-4's discrepancy #7.)
 *   - Ed25519:       RFC 8032, sections 5.1.1-5.1.7 (clamping, extended
 *                    twisted-Edwards coordinates, [S]B == R + [k]A).
 *   - ChaCha20:      RFC 8439, section 2.3 block function, section 2.4.
 *   - Poly1305:      RFC 8439, section 2.5.
 *   - AEAD:          RFC 8439, section 2.8 (OTK from block counter 0,
 *                    ciphertext from counters 1.., MAC over
 *                    aad || pad16 || ct || pad16 || le64(aadlen) || le64(len)).
 *
 * Constant-time discipline: every operation whose input is secret material
 * (HMAC keys via plain data flow, Ed25519 scalars, the SCRAM proofs/keys,
 * AEAD tags) uses branchless masking — no early-exit compares, no
 * secret-indexed table walks.  Ed25519 signing runs a fixed 256-step
 * double-and-add ladder with masked point selection; scalar reduction mod L
 * is a fixed 512-step shift/subtract with masked conditional subtracts.
 * ChaCha20/Poly1305 are pure data-flow.  a_ct_equal is a word-wise XOR
 * accumulate; a_ct_zero stores through a volatile pointer the optimizer
 * cannot elide.
 *
 * Ed25519 field representation: 10 limbs of radix 2^25.5 (26/25/26/25/.../26/
 * 25 bits, the classic "ref10" layout) in signed 64-bit integers.  Rationale:
 * fully portable C17 (no 128-bit compiler extensions needed for the field
 * multiply), all column sums bounded below 2^62, and arithmetic right shifts
 * of negative i64 are used for floor division — defined behavior on gcc/clang
 * (documented implementation-defined semantics both implement as arithmetic
 * shift), flagged nowhere by -pedantic/UBSan.
 *
 * All crypto contexts are caller-stack; this file performs no allocation.
 */

#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>          /* engine-40's loud abort (fail-stop law) */

/* =====================================================================
 * Constant-time utilities
 * ===================================================================== */

/* 1 iff the n bytes are equal.  Word-wise XOR accumulate; the only data
 * dependent value is the accumulator, and the reduction to 0/1 is branchless.
 * Runtime depends only on n (public). */
int a_ct_equal(const void* a, const void* b, size_t n){
    const u8* x = (const u8*)a;
    const u8* y = (const u8*)b;
    u64 acc = 0;
    while (n >= 8){
        u64 w, v;
        memcpy(&w, x, 8); memcpy(&v, y, 8);   /* unaligned-safe loads */
        acc |= w ^ v;
        x += 8; y += 8; n -= 8;
    }
    while (n--){
        acc |= (u64)(u8)(*x++ ^ *y++);
    }
    /* fold all bits; ~acc&1 == 1 exactly when every XOR word was zero */
    acc |= acc >> 32; acc |= acc >> 16; acc |= acc >> 8;
    acc |= acc >> 4;  acc |= acc >> 2;  acc |= acc >> 1;
    return (int)(~acc & 1u);
}

/* Zero p so the store cannot be optimized away: through a volatile pointer
 * each byte store is an observable side effect.  Used to scrub key material
 * on stack (PBKDF2/HMAC key blocks, expanded seeds, SCRAM derived keys). */
void a_ct_zero(void* p, size_t n){
    volatile u8* v = (volatile u8*)p;
    while (n--) *v++ = 0;
}

/* =====================================================================
 * SHA-256 (FIPS 180-4 section 6.2)
 * ===================================================================== */

static const u32 K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
    0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
    0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
    0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
    0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
    0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
    0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
    0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
    0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline u32 rotr32(u32 x, unsigned n){ return (x >> n) | (x << (32 - n)); }

/* FIPS 180-4 6.2.2: one 512-bit block.  Message schedule + compression. */
static void sha256_block(ASha256* s, const u8* p){
    u32 w[64];
    u32 a,b,c,d,e,f,g,h;
    u32 t1, t2;
    unsigned t;

    for (t = 0; t < 16; t++)
        w[t] = ((u32)p[4*t] << 24) | ((u32)p[4*t+1] << 16) |
               ((u32)p[4*t+2] << 8) | (u32)p[4*t+3];
    for (t = 16; t < 64; t++){
        u32 s0 = rotr32(w[t-15],7) ^ rotr32(w[t-15],18) ^ (w[t-15] >> 3);
        u32 s1 = rotr32(w[t-2],17) ^ rotr32(w[t-2],19)  ^ (w[t-2] >> 10);
        w[t] = w[t-16] + s0 + w[t-7] + s1;
    }

    a=s->h[0]; b=s->h[1]; c=s->h[2]; d=s->h[3];
    e=s->h[4]; f=s->h[5]; g=s->h[6]; h=s->h[7];

    for (t = 0; t < 64; t++){
        u32 S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
        u32 ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + K256[t] + w[t];
        u32 S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}

void a_sha256_init(ASha256* s){
    /* FIPS 180-4 6.3.1: first 32 bits of frac parts of sqrt of first
     * 8 primes */
    s->h[0]=0x6a09e667u; s->h[1]=0xbb67ae85u; s->h[2]=0x3c6ef372u;
    s->h[3]=0xa54ff53au; s->h[4]=0x510e527fu; s->h[5]=0x9b05688cu;
    s->h[6]=0x1f83d9abu; s->h[7]=0x5be0cd19u;
    s->len = 0;
    s->buflen = 0;
}

void a_sha256_update(ASha256* s, const void* data, size_t len){
    const u8* p = (const u8*)data;
    /* v2.1.2 (bug-hunt engine-40): FIPS 180-4 caps a SHA-256 message at
     * 2^64-1 BITS (2^61-1 bytes); past it the length encoding in final
     * wraps and two stream lengths congruent mod 2^61 hash identically
     * — a silent collision by construction. Fail loud instead: poison the
     * state (s->len saturates) and let final abort rather than emit a
     * digest for an input outside the defined domain. */
    if ((s->len >= (1ull<<61)) || ((u64)s->len + (u64)len > ((1ull<<61)-1))){
        s->len = UINT64_MAX;
        return;
    }
    s->len += len;
    if (s->buflen){
        u32 need = 64 - s->buflen;
        u32 take = (u32)((len < need) ? len : need);
        memcpy(s->buf + s->buflen, p, take);
        s->buflen += take; p += take; len -= take;
        if (s->buflen == 64){
            sha256_block(s, s->buf);
            s->buflen = 0;
        }
    }
    while (len >= 64){
        sha256_block(s, p);
        p += 64; len -= 64;
    }
    if (len){
        memcpy(s->buf, p, len);
        s->buflen = (u32)len;
    }
}

void a_sha256_final(ASha256* s, u8 out[32]){
    if (s->len == UINT64_MAX || s->len >= (1ull<<61)){
        /* engine-40 fail-stop: the accumulated length left the SHA-256
         * domain — any digest from here would silently mis-frame it. */
        fprintf(stderr, "a_sha256_final: message length >= 2^61 (outside "
                       "the FIPS 180-4 domain) — aborting\n");
        abort();
    }
    u64 bits = s->len << 3;                 /* total message length in bits */
    u8 pad = 0x80;
    a_sha256_update(s, &pad, 1);
    u8 z = 0;
    while (s->buflen != 56)
        a_sha256_update(s, &z, 1);          /* zero pad to 56 mod 64 */
    u8 lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[i] = (u8)(bits >> (56 - 8*i)); /* big-endian length */
    a_sha256_update(s, lenb, 8);
    for (int i = 0; i < 8; i++){
        out[4*i]   = (u8)(s->h[i] >> 24);
        out[4*i+1] = (u8)(s->h[i] >> 16);
        out[4*i+2] = (u8)(s->h[i] >> 8);
        out[4*i+3] = (u8)(s->h[i]);
    }
}

void a_sha256(const void* data, size_t len, u8 out[32]){
    ASha256 s;
    a_sha256_init(&s);
    a_sha256_update(&s, data, len);
    a_sha256_final(&s, out);
}

/* =====================================================================
 * SHA-512 (FIPS 180-4 section 6.4) — internal primitive for Ed25519
 * ===================================================================== */

typedef struct { u64 h[8]; u64 len; u8 buf[128]; u32 buflen; } ASha512;

static const u64 K512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

static inline u64 rotr64(u64 x, unsigned n){ return (x >> n) | (x << (64 - n)); }

static void sha512_block(ASha512* s, const u8* p){
    u64 w[80];
    u64 a,b,c,d,e,f,g,h,t1,t2;
    unsigned t;

    for (t = 0; t < 16; t++)
        w[t] = ((u64)p[8*t]   << 56) | ((u64)p[8*t+1] << 48) |
               ((u64)p[8*t+2] << 40) | ((u64)p[8*t+3] << 32) |
               ((u64)p[8*t+4] << 24) | ((u64)p[8*t+5] << 16) |
               ((u64)p[8*t+6] << 8)  | (u64)p[8*t+7];
    for (t = 16; t < 80; t++){
        u64 s0 = rotr64(w[t-15],1)  ^ rotr64(w[t-15],8)  ^ (w[t-15] >> 7);
        u64 s1 = rotr64(w[t-2],19)  ^ rotr64(w[t-2],61)  ^ (w[t-2] >> 6);
        w[t] = w[t-16] + s0 + w[t-7] + s1;
    }

    a=s->h[0]; b=s->h[1]; c=s->h[2]; d=s->h[3];
    e=s->h[4]; f=s->h[5]; g=s->h[6]; h=s->h[7];

    for (t = 0; t < 80; t++){
        u64 S1 = rotr64(e,14) ^ rotr64(e,18) ^ rotr64(e,41);
        u64 ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + K512[t] + w[t];
        u64 S0 = rotr64(a,28) ^ rotr64(a,34) ^ rotr64(a,39);
        u64 mj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}

static void sha512_init(ASha512* s){
    s->h[0]=0x6a09e667f3bcc908ull; s->h[1]=0xbb67ae8584caa73bull;
    s->h[2]=0x3c6ef372fe94f82bull; s->h[3]=0xa54ff53a5f1d36f1ull;
    s->h[4]=0x510e527fade682d1ull; s->h[5]=0x9b05688c2b3e6c1full;
    s->h[6]=0x1f83d9abfb41bd6bull; s->h[7]=0x5be0cd19137e2179ull;
    s->len = 0; s->buflen = 0;
}

static void sha512_update(ASha512* s, const void* data, size_t len){
    const u8* p = (const u8*)data;
    s->len += len;
    if (s->buflen){
        u32 need = 128 - s->buflen;
        u32 take = (u32)((len < need) ? len : need);
        memcpy(s->buf + s->buflen, p, take);
        s->buflen += take; p += take; len -= take;
        if (s->buflen == 128){
            sha512_block(s, s->buf);
            s->buflen = 0;
        }
    }
    while (len >= 128){
        sha512_block(s, p);
        p += 128; len -= 128;
    }
    if (len){
        memcpy(s->buf, p, len);
        s->buflen = (u32)len;
    }
}

static void sha512_final(ASha512* s, u8 out[64]){
    u64 bits = s->len << 3;
    u8 pad = 0x80;
    sha512_update(s, &pad, 1);
    u8 z = 0;
    while (s->buflen != 112)
        sha512_update(s, &z, 1);
    u8 lenb[16];
    memset(lenb, 0, 8);                     /* high 64 bits of length (0) */
    for (int i = 0; i < 8; i++)
        lenb[8+i] = (u8)(bits >> (56 - 8*i));
    sha512_update(s, lenb, 16);
    for (int i = 0; i < 8; i++){
        out[8*i]   = (u8)(s->h[i] >> 56); out[8*i+1] = (u8)(s->h[i] >> 48);
        out[8*i+2] = (u8)(s->h[i] >> 40); out[8*i+3] = (u8)(s->h[i] >> 32);
        out[8*i+4] = (u8)(s->h[i] >> 24); out[8*i+5] = (u8)(s->h[i] >> 16);
        out[8*i+6] = (u8)(s->h[i] >> 8);  out[8*i+7] = (u8)(s->h[i]);
    }
}

/* =====================================================================
 * HMAC-SHA-256 (RFC 2104)
 * ===================================================================== */

#define HMAC_B 64   /* SHA-256 block size */

void a_hmac_init(AHmac* h, const u8* key, size_t keylen){
    u8 k0[HMAC_B];
    u8 pad[HMAC_B];

    memset(k0, 0, HMAC_B);
    if (keylen > HMAC_B){
        /* RFC 2104: keys longer than the block size are hashed first */
        a_sha256(key, keylen, k0);
    } else if (keylen){
        memcpy(k0, key, keylen);
    }

    for (u32 i = 0; i < HMAC_B; i++) pad[i] = k0[i] ^ 0x36;
    a_sha256_init(&h->inner);
    a_sha256_update(&h->inner, pad, HMAC_B);
    for (u32 i = 0; i < HMAC_B; i++) pad[i] = k0[i] ^ 0x5c;
    a_sha256_init(&h->outer);
    a_sha256_update(&h->outer, pad, HMAC_B);

    a_ct_zero(k0, HMAC_B);
    a_ct_zero(pad, HMAC_B);
}

void a_hmac_update(AHmac* h, const void* data, size_t len){
    a_sha256_update(&h->inner, data, len);
}

void a_hmac_final(AHmac* h, u8 out[32]){
    u8 inner_digest[32];
    a_sha256_final(&h->inner, inner_digest);
    a_sha256_update(&h->outer, inner_digest, 32);
    a_sha256_final(&h->outer, out);
    a_ct_zero(inner_digest, 32);
}

void a_hmac_sha256(const u8* key, size_t keylen,
                   const void* msg, size_t msglen, u8 out[32]){
    AHmac h;
    a_hmac_init(&h, key, keylen);
    a_hmac_update(&h, msg, msglen);
    a_hmac_final(&h, out);
    a_ct_zero(&h, sizeof h);
}

/* =====================================================================
 * PBKDF2-HMAC-SHA-256 (RFC 8018 section 5.2)
 * ===================================================================== */

void a_pbkdf2_sha256(const u8* pass, size_t passlen,
                      const u8* salt, size_t saltlen,
                      u32 iterations, u8* out, size_t outlen){
    AHmac base;
    u32 block = 1;                       /* INT(i), 1-based */

    /* v2.1.2 (bug-hunt engine-39): RFC 8018 s5.2 — c == 0 derives the
     * EMPTY string: no block output exists and U_1 must not be computed
     * (the old code computed it before the loop considered, handing out
     * HMAC(P, S || INT(1)) — one HMAC from raw password material — for
     * a credential-derivation primitive that public callers may point at
     * anything). out stays untouched: zero derived bytes, by definition.
     * The auth layer already rejects iters == 0 rows at decode (auth.c
     * dec_user); this makes the primitive itself spec-honest. */
    if (!iterations) return;

    /* WHY base: re-derive the ipad/opad states once, then struct-copy the
     * keyed contexts for every U_j iteration (RFC 8018 chains U_j through
     * the same password key each time). */
    a_hmac_init(&base, pass, passlen);

    while (outlen){
        AHmac h = base;
        u8 u[32], t[32];
        u8 ibe[4];
        size_t take;

        ibe[0] = (u8)(block >> 24);      /* INT(i): 4-byte big-endian */
        ibe[1] = (u8)(block >> 16);
        ibe[2] = (u8)(block >> 8);
        ibe[3] = (u8)block;

        /* U_1 = HMAC(P, S || INT(i)) */
        a_hmac_update(&h, salt, saltlen);
        a_hmac_update(&h, ibe, 4);
        a_hmac_final(&h, u);
        memcpy(t, u, 32);

        for (u32 it = 1; it < iterations; it++){
            h = base;                     /* fresh keyed context, key = P */
            a_hmac_update(&h, u, 32);     /* U_j = HMAC(P, U_{j-1}) */
            a_hmac_final(&h, u);
            for (int i = 0; i < 32; i++)
                t[i] ^= u[i];             /* T = U_1 ^ U_2 ^ ... ^ U_c */
        }

        take = (outlen < 32) ? outlen : 32;
        memcpy(out, t, take);
        out += take; outlen -= take;
        block++;
    }

    a_ct_zero(&base, sizeof base);
}

/* =====================================================================
 * SCRAM-SHA-256 helpers (RFC 7677; ServerKey chain per frozen crypto.h)
 *
 * Chain (crypto.h spelling):
 *   SaltedPassword = PBKDF2(password, salt, i, 32)
 *   ClientKey      = HMAC(SaltedPassword, "Client Key")
 *   StoredKey      = SHA-256(ClientKey)
 *   ServerKey      = HMAC(SaltedPassword, "Server Key")   [RFC 5802 s3]
 *   ClientProof    = ClientKey XOR HMAC(StoredKey, AuthMessage)
 *   ServerSignature= HMAC(ServerKey,     AuthMessage)
 * (1C proved the originally-frozen StoredKey-keyed ServerKey chain cannot
 * reproduce the RFC 7677 s3 example's v= value; the header was corrected
 * and this implementation now follows the RFC exactly.)
 * ===================================================================== */

static const char SCRAM_CLIENT_KEY_STR[] = "Client Key";
static const char SCRAM_SERVER_KEY_STR[] = "Server Key";

void a_scram_salted_password(const u8* pass, size_t passlen,
                             const u8 salt[16], u32 iters, u8 salted[32]){
    a_pbkdf2_sha256(pass, passlen, salt, 16, iters, salted, 32);
}

void a_scram_client_key(const u8 salted[32], u8 client_key[32]){
    a_hmac_sha256(salted, 32, SCRAM_CLIENT_KEY_STR, 10, client_key);
}

void a_scram_stored_key(const u8 client_key[32], u8 stored_key[32]){
    a_sha256(client_key, 32, stored_key);
}

void a_scram_server_key(const u8 salted[32], u8 server_key[32]){
    /* RFC 5802 s3: ServerKey = HMAC(SaltedPassword, "Server Key") */
    a_hmac_sha256(salted, 32, SCRAM_SERVER_KEY_STR, 10, server_key);
}

void a_scram_client_proof(const u8 client_key[32], const char* auth_msg,
                          size_t msglen, u8 proof[32]){
    u8 stored_key[32], sig[32];
    a_sha256(client_key, 32, stored_key);
    a_hmac_sha256(stored_key, 32, auth_msg, msglen, sig);
    for (int i = 0; i < 32; i++)
        proof[i] = client_key[i] ^ sig[i];
    a_ct_zero(stored_key, 32);
    a_ct_zero(sig, 32);
}

int a_scram_server_verify(const u8 stored_key[32], const u8 proof[32],
                         const char* auth_msg, size_t msglen){
    /* ClientSignature = HMAC(StoredKey, AuthMessage)
     * ClientKey = ClientProof XOR ClientSignature
     * verify H(ClientKey) == StoredKey in constant time */
    u8 sig[32], ckey[32], h[32];
    int eq;
    a_hmac_sha256(stored_key, 32, auth_msg, msglen, sig);
    for (int i = 0; i < 32; i++) ckey[i] = proof[i] ^ sig[i];
    a_sha256(ckey, 32, h);
    eq = a_ct_equal(h, stored_key, 32);
    a_ct_zero(sig, 32); a_ct_zero(ckey, 32); a_ct_zero(h, 32);
    return eq;
}

int a_scram_client_verify_server_sig(const u8 salted[32],
                                    const char* auth_msg, size_t msglen,
                                    const u8 server_sig[32]){
    /* From SaltedPassword: ClientKey -> StoredKey -> ServerKey (header chain)
     * -> ServerSignature = HMAC(ServerKey, AuthMessage); constant-time check. */
    u8 ckey[32], stored_key[32], skey[32], sig[32];
    int eq;
    a_hmac_sha256(salted, 32, SCRAM_CLIENT_KEY_STR, 10, ckey);
    a_sha256(ckey, 32, stored_key);
    a_hmac_sha256(salted, 32, SCRAM_SERVER_KEY_STR, 10, skey);   /* RFC 5802 s3 */
    a_hmac_sha256(skey, 32, auth_msg, msglen, sig);
    eq = a_ct_equal(sig, server_sig, 32);
    a_ct_zero(ckey, 32); a_ct_zero(stored_key, 32);
    a_ct_zero(skey, 32); a_ct_zero(sig, 32);
    return eq;
}

/* =====================================================================
 * ChaCha20 (RFC 8439 section 2.3) + Poly1305 (section 2.5)
 * + AEAD construction (section 2.8)
 * ===================================================================== */

static void chacha20_block(u8 out[64], const u32 key[8], u32 counter,
                          const u32 nonce[3]){
    /* RFC 8439 2.3: state = constants | key | counter | nonce */
    u32 x[16];
    static const u32 CONST[4] =
        { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };

    x[0]=CONST[0]; x[1]=CONST[1]; x[2]=CONST[2]; x[3]=CONST[3];
    x[4]=key[0];   x[5]=key[1];   x[6]=key[2];   x[7]=key[3];
    x[8]=key[4];   x[9]=key[5];   x[10]=key[6];  x[11]=key[7];
    x[12]=counter;
    x[13]=nonce[0]; x[14]=nonce[1]; x[15]=nonce[2];

    u32 orig[16];
    memcpy(orig, x, sizeof x);

#define QR(a,b,c,d)                                    \
    x[a]+=x[b]; x[d]^=x[a]; x[d]=(x[d]<<16)|(x[d]>>16); \
    x[c]+=x[d]; x[b]^=x[c]; x[b]=(x[b]<<12)|(x[b]>>20); \
    x[a]+=x[b]; x[d]^=x[a]; x[d]=(x[d]<<8) |(x[d]>>24); \
    x[c]+=x[d]; x[b]^=x[c]; x[b]=(x[b]<<7) |(x[b]>>25);

    for (int i = 0; i < 10; i++){       /* 20 rounds = 10 double rounds */
        QR( 0, 4, 8,12)                 /* column round */
        QR( 1, 5, 9,13)
        QR( 2, 6,10,14)
        QR( 3, 7,11,15)
        QR( 0, 5,10,15)                 /* diagonal round */
        QR( 1, 6,11,12)
        QR( 2, 7, 8,13)
        QR( 3, 4, 9,14)
    }
#undef QR

    /* add the original state and serialize little-endian (RFC 8439 2.3) */
    for (int i = 0; i < 16; i++)
        x[i] += orig[i];
    for (int i = 0; i < 16; i++){
        out[4*i]   = (u8)x[i];
        out[4*i+1] = (u8)(x[i] >> 8);
        out[4*i+2] = (u8)(x[i] >> 16);
        out[4*i+3] = (u8)(x[i] >> 24);
    }
}

static void chacha20_xor(u8* out, const u8* in, size_t len,
                         const u32 key[8], u32 counter, const u32 nonce[3]){
    u8 ks[64];
    size_t off = 0;
    while (len - off >= 64){
        chacha20_block(ks, key, counter++, nonce);
        for (size_t i = 0; i < 64; i++) out[off+i] = in[off+i] ^ ks[i];
        off += 64;
    }
    if (len > off){
        chacha20_block(ks, key, counter, nonce);
        for (size_t i = 0; i < len - off; i++) out[off+i] = in[off+i] ^ ks[i];
    }
    a_ct_zero(ks, sizeof ks);
}

/* ---- Poly1305 (RFC 8439 2.5), 26-bit limb portable variant ----
 * r is clamped (r &= 0x0ffffffc0ffffffc0ffffffc0fffffff) via 32-bit word
 * masks, then split into five 26-bit limbs.  The accumulator h is five
 * 26-bit limbs; after each 16-byte block: h = (h + block + 2^128) * r
 * mod (2^130 - 5) via the column multiply with the 2^130 == 5*2^? fold:
 * limb i has weight 2^(26i); h4's overflow at weight 2^130 folds to 5.
 * Full blocks append bit 128 (hibit); the final partial block appends a
 * 0x01 byte at position n instead (RFC 8439 2.5.1 padding). */

typedef struct {
    u32 r[5];      /* clamped r, 26-bit limbs */
    u32 h[5];      /* accumulator */
    u32 pad[4];    /* s: 128-bit key second half */
    u8  buf[16];
    u32 buflen;
} Poly1305;

static void poly1305_init(Poly1305* st, const u8 key[32]){
    u32 w0 = a_get_le32(key),     w1 = a_get_le32(key+4);
    u32 w2 = a_get_le32(key+8),  w3 = a_get_le32(key+12);
    /* clamp per RFC 8439 2.5: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff.
     * The four LE 32-bit words of that constant are exactly these
     * masks (bytes 3,7,11,15 keep the low nibble; 4,8,12 keep high 6). */
    w0 &= 0x0fffffffu;
    w1 &= 0x0ffffffcu;
    w2 &= 0x0ffffffcu;
    w3 &= 0x0ffffffcu;
    /* split the 128-bit clamped r into five 26-bit limbs */
    st->r[0] = w0 & 0x3ffffffu;
    st->r[1] = ((w0 >> 26) | (w1 << 6)) & 0x3ffffffu;
    st->r[2] = ((w1 >> 20) | (w2 << 12)) & 0x3ffffffu;
    st->r[3] = ((w2 >> 14) | (w3 << 18)) & 0x3ffffffu;
    st->r[4] = (w3 >> 8) & 0x3ffffffu;
    st->h[0]=st->h[1]=st->h[2]=st->h[3]=st->h[4]=0;
    st->pad[0]=a_get_le32(key+16); st->pad[1]=a_get_le32(key+20);
    st->pad[2]=a_get_le32(key+24); st->pad[3]=a_get_le32(key+28);
    st->buflen = 0;
}

static void poly1305_blocks(Poly1305* st, const u8* m, size_t bytes, u32 hibit){
    const u32 r0=st->r[0], r1=st->r[1], r2=st->r[2], r3=st->r[3], r4=st->r[4];
    const u32 s1 = r1*5, s2 = r2*5, s3 = r3*5, s4 = r4*5; /* 2^130 == 5 fold */
    u32 h0=st->h[0],h1=st->h[1],h2=st->h[2],h3=st->h[3],h4=st->h[4];
    u64 d0,d1,d2,d3,d4,c;

    while (bytes >= 16){
        /* h += m (26-bit limbs; h4 takes the 2^128 marker via hibit) */
        h0 += (a_get_le32(m+0)      ) & 0x3ffffffu;
        h1 += (a_get_le32(m+3) >> 2 ) & 0x3ffffffu;
        h2 += (a_get_le32(m+6) >> 4 ) & 0x3ffffffu;
        h3 += (a_get_le32(m+9) >> 6 ) & 0x3ffffffu;
        h4 += (a_get_le32(m+12) >> 8) | hibit;

        /* h *= r, column sums fold 2^130-weight terms as *5 */
        d0 = (u64)h0*r0 + (u64)h1*s4 + (u64)h2*s3 + (u64)h3*s2 + (u64)h4*s1;
        d1 = (u64)h0*r1 + (u64)h1*r0 + (u64)h2*s4 + (u64)h3*s3 + (u64)h4*s2;
        d2 = (u64)h0*r2 + (u64)h1*r1 + (u64)h2*r0 + (u64)h3*s4 + (u64)h4*s3;
        d3 = (u64)h0*r3 + (u64)h1*r2 + (u64)h2*r1 + (u64)h3*r0 + (u64)h4*s4;
        d4 = (u64)h0*r4 + (u64)h1*r3 + (u64)h2*r2 + (u64)h3*r1 + (u64)h4*r0;

        /* carry chain; h4 overflow (weight 2^130) folds to 5*h0 */
        c = d0 >> 26; h0 = (u32)d0 & 0x3ffffffu;
        d1 += c;      c = d1 >> 26; h1 = (u32)d1 & 0x3ffffffu;
        d2 += c;      c = d2 >> 26; h2 = (u32)d2 & 0x3ffffffu;
        d3 += c;      c = d3 >> 26; h3 = (u32)d3 & 0x3ffffffu;
        d4 += c;      c = d4 >> 26; h4 = (u32)d4 & 0x3ffffffu;
        h0 += (u32)c * 5u;
        c = h0 >> 26; h0 &= 0x3ffffffu; h1 += (u32)c;

        m += 16; bytes -= 16;
    }
    st->h[0]=h0; st->h[1]=h1; st->h[2]=h2; st->h[3]=h3; st->h[4]=h4;
}

static void poly1305_update(Poly1305* st, const u8* m, size_t len){
    if (st->buflen){
        u32 need = 16 - st->buflen;
        u32 take = (u32)((len < need) ? len : need);
        memcpy(st->buf + st->buflen, m, take);
        st->buflen += take; m += take; len -= take;
        if (st->buflen == 16){
            poly1305_blocks(st, st->buf, 16, 1u<<24);
            st->buflen = 0;
        }
    }
    while (len >= 16){
        poly1305_blocks(st, m, 16, 1u<<24);
        m += 16; len -= 16;
    }
    if (len){
        memcpy(st->buf, m, len);
        st->buflen = (u32)len;
    }
}

static void poly1305_finish(Poly1305* st, u8 tag[16]){
    u32 h0,h1,h2,h3,h4,c;
    u32 g0,g1,g2,g3,g4;
    u32 mask;
    u64 f;

    /* absorb any final partial block: 0x01 pad byte, no 2^128 bit */
    if (st->buflen){
        size_t n = st->buflen;
        st->buf[n] = 1;
        for (size_t i = n+1; i < 16; i++) st->buf[i] = 0;
        poly1305_blocks(st, st->buf, 16, 0);
    }

    /* full carry: limbs to [0,2^26) */
    h0=st->h[0];h1=st->h[1];h2=st->h[2];h3=st->h[3];h4=st->h[4];
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c*5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    /* g = h + 5 - 2^130 (i.e. h - (2^130-5)); keep h if that went
     * negative (h < 2^130-5), else take g (fully reduced).  Branchless. */
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);   /* "borrow" shows as bit 31 of g4 */

    mask = (g4 >> 31) - 1u;     /* h < 2^130-5 -> g4 sign set -> mask 0 */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;               /* else take g everywhere */
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* pack five 26-bit limbs into four 32-bit words; bits >= 2^128 (h4
     * top) drop out mod 2^128; then add s (pad) mod 2^128 */
    h0 = h0 | (h1 << 26);
    h1 = (h1 >> 6)  | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    f = (u64)h0 + st->pad[0];             h0 = (u32)f;
    f = (u64)h1 + st->pad[1] + (f >> 32); h1 = (u32)f;
    f = (u64)h2 + st->pad[2] + (f >> 32); h2 = (u32)f;
    f = (u64)h3 + st->pad[3] + (f >> 32); h3 = (u32)f;

    a_put_le32(tag,    h0);
    a_put_le32(tag+4,  h1);
    a_put_le32(tag+8,  h2);
    a_put_le32(tag+12, h3);
}

/* ---- RFC 8439 section 2.8 AEAD construction ----
 * mac input: aad || 0*pad16 || ct || 0*pad16 || le64(aadlen) || le64(ctlen),
 * zero padding to the NEXT 16-byte multiple only when a section is not
 * already aligned.  The one-time Poly1305 key comes from the ChaCha20
 * block with counter 0; encryption uses counters 1..2^32-1. */

static void aead_mac(u8 tag[16], const u8 key[32], const u8 nonce[12],
                     const u8* aad, size_t aadlen,
                     const u8* ct, size_t ctlen){
    u32 k[8], n[3];
    u8 block0[64];
    Poly1305 st;
    u8 lens[16];
    static const u8 zeros[16] = {0};
    size_t pad;

    for (int i = 0; i < 8; i++) k[i] = a_get_le32(key + 4*i);
    n[0] = a_get_le32(nonce); n[1] = a_get_le32(nonce+4); n[2] = a_get_le32(nonce+8);

    chacha20_block(block0, k, 0, n);       /* OTK material */
    poly1305_init(&st, block0);
    a_ct_zero(block0, sizeof block0);      /* poly key is one-time */

    poly1305_update(&st, aad, aadlen);
    pad = (16 - (aadlen & 15)) & 15;
    poly1305_update(&st, zeros, pad);
    poly1305_update(&st, ct, ctlen);
    pad = (16 - (ctlen & 15)) & 15;
    poly1305_update(&st, zeros, pad);
    a_put_le64(lens, aadlen);
    a_put_le64(lens+8, ctlen);
    poly1305_update(&st, lens, 16);

    poly1305_finish(&st, tag);
    a_ct_zero(&st, sizeof st);
}

int a_chacha20_poly1305_seal(const u8 key[32], const u8 nonce[12],
                             const u8* aad, size_t aadlen,
                             const u8* plaintext, size_t len,
                             u8* ciphertext, u8 tag[16]){
    /* v2.1.2 (bug-hunt engine-41): RFC 8439 §2.4 caps one (key, nonce)
     * message at (2^32-1)*64 bytes — the 32-bit block counter must never
     * wrap, or the keystream repeats (a two-time-pad). No current caller
     * reaches this; refuse loudly so no future one wraps silently. The
     * AEAD data path uses counters 1..(len/64+1), leaving 0 reserved. */
    if ((u64)len > ((1ull<<32) - 2) * 64) return A_ERR_TOOBIG;
    u32 k[8], n[3];
    for (int i = 0; i < 8; i++) k[i] = a_get_le32(key + 4*i);
    n[0] = a_get_le32(nonce); n[1] = a_get_le32(nonce+4); n[2] = a_get_le32(nonce+8);

    chacha20_xor(ciphertext, plaintext, len, k, 1, n);
    aead_mac(tag, key, nonce, aad, aadlen, ciphertext, len);
    return A_OK;
}

int a_chacha20_poly1305_open(const u8 key[32], const u8 nonce[12],
                             const u8* aad, size_t aadlen,
                             const u8* ciphertext, size_t len,
                             const u8 tag[16], u8* plaintext){
    /* engine-41: same RFC 8439 per-nonce cap on the decrypt side */
    if ((u64)len > ((1ull<<32) - 2) * 64) return A_ERR_TOOBIG;
    u32 k[8], n[3];
    u8 calc[16];

    /* tag first: on mismatch nothing is written to plaintext */
    aead_mac(calc, key, nonce, aad, aadlen, ciphertext, len);
    if (!a_ct_equal(calc, tag, 16)){
        a_ct_zero(calc, sizeof calc);
        return A_ERR_CORRUPT;
    }
    a_ct_zero(calc, sizeof calc);

    for (int i = 0; i < 8; i++) k[i] = a_get_le32(key + 4*i);
    n[0] = a_get_le32(nonce); n[1] = a_get_le32(nonce+4); n[2] = a_get_le32(nonce+8);
    chacha20_xor(plaintext, ciphertext, len, k, 1, n);
    return A_OK;
}

/* =====================================================================
 * Ed25519 (RFC 8032)
 *
 * Field F_p, p = 2^255-19: 10 signed limbs of radix 2^25.5
 * (weights 2^0,2^26,2^51,2^77,...,2^230; even limbs 26 bits, odd 25).
 * Limb bounds on entry to fe_mul are |x_i| < 2^27, so every column sum
 * in the multiply stays below 2^62 (UBSan-verified).
 * ===================================================================== */

typedef struct { i64 v[10]; } Fe;

#define M26 ((i64)0x3ffffff)
#define M25 ((i64)0x1ffffff)

/* group order L and curve constants, little-endian (verified against
 * the defining formulas: d = -121665/121666 mod p, sqrt(-1) =
 * 2^((p-1)/4) mod p, B = (even x with y = 4/5)) */
static const u8 ED_D[32] = {
    0xa3,0x78,0x59,0x13,0xca,0x4d,0xeb,0x75,0xab,0xd8,0x41,0x41,0x4d,0x0a,0x70,0x00,
    0x98,0xe8,0x79,0x77,0x79,0x40,0xc7,0x8c,0x73,0xfe,0x6f,0x2b,0xee,0x6c,0x03,0x52,
};
static const u8 ED_D2[32] = {
    0x59,0xf1,0xb2,0x26,0x94,0x9b,0xd6,0xeb,0x56,0xb1,0x83,0x82,0x9a,0x14,0xe0,0x00,
    0x30,0xd1,0xf3,0xee,0xf2,0x80,0x8e,0x19,0xe7,0xfc,0xdf,0x56,0xdc,0xd9,0x06,0x24,
};
static const u8 ED_SQRTM1[32] = {
    0xb0,0xa0,0x0e,0x4a,0x27,0x1b,0xee,0xc4,0x78,0xe4,0x2f,0xad,0x06,0x18,0x43,0x2f,
    0xa7,0xd7,0xfb,0x3d,0x99,0x00,0x4d,0x2b,0x0b,0xdf,0xc1,0x4f,0x80,0x24,0x83,0x2b,
};
static const u8 ED_BX[32] = {
    0x1a,0xd5,0x25,0x8f,0x60,0x2d,0x56,0xc9,0xb2,0xa7,0x25,0x95,0x60,0xc7,0x2c,0x69,
    0x5c,0xdc,0xd6,0xfd,0x31,0xe2,0xa4,0xc0,0xfe,0x53,0x6e,0xcd,0xd3,0x36,0x69,0x21,
};
static const u8 ED_BY[32] = {
    0x58,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
};
static const u8 ED_P[32] = {
    0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f,
};
static const u8 ED_L[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,
};
/* exponent (p-5)/8 = 2^252-3, little-endian */
static const u8 ED_EXP_P58[32] = {
    0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f,
};
/* exponent p-2, little-endian (Fermat inversion) */
static const u8 ED_EXP_PM2[32] = {
    0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f,
};
static const u64 ED_LW[8] = {
    0x5812631a5cf5d3edull, 0x14def9dea2f79cd6ull, 0ull, 0x1000000000000000ull,
    0ull, 0ull, 0ull, 0ull,
};

static void fe_copy(Fe* r, const Fe* a){ *r = *a; }
static void fe_add(Fe* r, const Fe* a, const Fe* b){
    for (int i = 0; i < 10; i++) r->v[i] = a->v[i] + b->v[i];
}
static void fe_sub(Fe* r, const Fe* a, const Fe* b){
    for (int i = 0; i < 10; i++) r->v[i] = a->v[i] - b->v[i];
}
static void fe_neg(Fe* r, const Fe* a){
    for (int i = 0; i < 10; i++) r->v[i] = -a->v[i];
}
static void fe_set1(Fe* r){
    memset(r, 0, sizeof *r);
    r->v[0] = 1;
}

/* carry chain: normalize limbs to [0, radix) except a small residue in
 * limb 1 (fold-around carry); floor semantics via arithmetic shifts. */
static void fe_carry(Fe* f){
    i64* t = f->v;
    i64 c;
    c = t[0] >> 26; t[0] &= M26; t[1] += c;
    c = t[1] >> 25; t[1] &= M25; t[2] += c;
    c = t[2] >> 26; t[2] &= M26; t[3] += c;
    c = t[3] >> 25; t[3] &= M25; t[4] += c;
    c = t[4] >> 26; t[4] &= M26; t[5] += c;
    c = t[5] >> 25; t[5] &= M25; t[6] += c;
    c = t[6] >> 26; t[6] &= M26; t[7] += c;
    c = t[7] >> 25; t[7] &= M25; t[8] += c;
    c = t[8] >> 26; t[8] &= M26; t[9] += c;
    c = t[9] >> 25; t[9] &= M25; t[0] += c*19;   /* 2^255 == 19 mod p */
    c = t[0] >> 26; t[0] &= M26; t[1] += c;
}

/* r = a*b mod p.  Column grouping: term a_i*b_j sits at weight
 * 2^(w_i+w_j); weights are [0,26,51,77,102,128,153,179,204,230], so
 * pairs with i+j == k land in limb k with power-of-2 correction (2 or 4)
 * and pairs with i+j == k+10 fold around with factor 2^255 == 19 (2x
 * that when the weight sums to 2^256). */
static void fe_mul(Fe* r, const Fe* ap, const Fe* bp){
    const i64* a = ap->v;
    const i64* b = bp->v;
    i64 h0,h1,h2,h3,h4,h5,h6,h7,h8,h9;
    Fe t;

    i64 f0g0=a[0]*b[0], f0g1=a[0]*b[1], f0g2=a[0]*b[2], f0g3=a[0]*b[3], f0g4=a[0]*b[4];
    i64 f0g5=a[0]*b[5], f0g6=a[0]*b[6], f0g7=a[0]*b[7], f0g8=a[0]*b[8], f0g9=a[0]*b[9];
    i64 f1g0=a[1]*b[0], f1g1=a[1]*b[1], f1g2=a[1]*b[2], f1g3=a[1]*b[3], f1g4=a[1]*b[4];
    i64 f1g5=a[1]*b[5], f1g6=a[1]*b[6], f1g7=a[1]*b[7], f1g8=a[1]*b[8], f1g9=a[1]*b[9];
    i64 f2g0=a[2]*b[0], f2g1=a[2]*b[1], f2g2=a[2]*b[2], f2g3=a[2]*b[3], f2g4=a[2]*b[4];
    i64 f2g5=a[2]*b[5], f2g6=a[2]*b[6], f2g7=a[2]*b[7], f2g8=a[2]*b[8], f2g9=a[2]*b[9];
    i64 f3g0=a[3]*b[0], f3g1=a[3]*b[1], f3g2=a[3]*b[2], f3g3=a[3]*b[3], f3g4=a[3]*b[4];
    i64 f3g5=a[3]*b[5], f3g6=a[3]*b[6], f3g7=a[3]*b[7], f3g8=a[3]*b[8], f3g9=a[3]*b[9];
    i64 f4g0=a[4]*b[0], f4g1=a[4]*b[1], f4g2=a[4]*b[2], f4g3=a[4]*b[3], f4g4=a[4]*b[4];
    i64 f4g5=a[4]*b[5], f4g6=a[4]*b[6], f4g7=a[4]*b[7], f4g8=a[4]*b[8], f4g9=a[4]*b[9];
    i64 f5g0=a[5]*b[0], f5g1=a[5]*b[1], f5g2=a[5]*b[2], f5g3=a[5]*b[3], f5g4=a[5]*b[4];
    i64 f5g5=a[5]*b[5], f5g6=a[5]*b[6], f5g7=a[5]*b[7], f5g8=a[5]*b[8], f5g9=a[5]*b[9];
    i64 f6g0=a[6]*b[0], f6g1=a[6]*b[1], f6g2=a[6]*b[2], f6g3=a[6]*b[3], f6g4=a[6]*b[4];
    i64 f6g5=a[6]*b[5], f6g6=a[6]*b[6], f6g7=a[6]*b[7], f6g8=a[6]*b[8], f6g9=a[6]*b[9];
    i64 f7g0=a[7]*b[0], f7g1=a[7]*b[1], f7g2=a[7]*b[2], f7g3=a[7]*b[3], f7g4=a[7]*b[4];
    i64 f7g5=a[7]*b[5], f7g6=a[7]*b[6], f7g7=a[7]*b[7], f7g8=a[7]*b[8], f7g9=a[7]*b[9];
    i64 f8g0=a[8]*b[0], f8g1=a[8]*b[1], f8g2=a[8]*b[2], f8g3=a[8]*b[3], f8g4=a[8]*b[4];
    i64 f8g5=a[8]*b[5], f8g6=a[8]*b[6], f8g7=a[8]*b[7], f8g8=a[8]*b[8], f8g9=a[8]*b[9];
    i64 f9g0=a[9]*b[0], f9g1=a[9]*b[1], f9g2=a[9]*b[2], f9g3=a[9]*b[3], f9g4=a[9]*b[4];
    i64 f9g5=a[9]*b[5], f9g6=a[9]*b[6], f9g7=a[9]*b[7], f9g8=a[9]*b[8], f9g9=a[9]*b[9];

    /* i+j == k, corrections from weight misalignment (2^1 for pairs
     * summing one bit high), folds x19 (2^255) / x38 (2^256) */
    h0 = f0g0
       + 19*(f2g8 + f8g2 + f4g6 + f6g4)
       + 38*(f1g9 + f9g1 + f3g7 + f7g3 + f5g5);
    h1 = f0g1 + f1g0
       + 19*(f2g9 + f9g2 + f3g8 + f8g3 + f4g7 + f7g4 + f5g6 + f6g5);
    h2 = f0g2 + f2g0 + 2*f1g1
       + 19*(f4g8 + f8g4 + f6g6)
       + 38*(f3g9 + f9g3 + f5g7 + f7g5);
    h3 = f0g3 + f1g2 + f2g1 + f3g0
       + 19*(f4g9 + f9g4 + f5g8 + f8g5 + f6g7 + f7g6);
    h4 = f0g4 + f4g0 + f2g2 + 2*(f1g3 + f3g1)
       + 19*(f6g8 + f8g6)
       + 38*(f5g9 + f9g5 + f7g7);
    h5 = f0g5 + f1g4 + f2g3 + f3g2 + f4g1 + f5g0
       + 19*(f6g9 + f9g6 + f7g8 + f8g7);
    h6 = f0g6 + f2g4 + f4g2 + f6g0 + 2*(f1g5 + f3g3 + f5g1)
       + 19*f8g8
       + 38*(f7g9 + f9g7);
    h7 = f0g7 + f1g6 + f2g5 + f3g4 + f4g3 + f5g2 + f6g1 + f7g0
       + 19*(f8g9 + f9g8);
    h8 = f0g8 + f2g6 + f4g4 + f6g2 + f8g0 + 2*(f1g7 + f3g5 + f5g3 + f7g1)
       + 38*f9g9;
    h9 = f0g9 + f1g8 + f2g7 + f3g6 + f4g5 + f5g4 + f6g3 + f7g2 + f8g1 + f9g0;

    t.v[0]=h0; t.v[1]=h1; t.v[2]=h2; t.v[3]=h3; t.v[4]=h4;
    t.v[5]=h5; t.v[6]=h6; t.v[7]=h7; t.v[8]=h8; t.v[9]=h9;
    fe_carry(&t);
    *r = t;
}

static void fe_sq(Fe* r, const Fe* a){ fe_mul(r, a, a); }

/* Digit bit layout (26/25-bit alternating limbs over 255 bits):
 *   d0 0..25  d1 26..50  d2 51..76  d3 77..101  d4 102..127
 *   d5 128..152 d6 153..178 d7 179..203 d8 204..229 d9 230..254
 * little-endian bytes -> limbs; bit 255 (x sign) is masked off. */
static void fe_frombytes(Fe* r, const u8 s[32]){
    u64 lo = a_get_le64(s),    mid = a_get_le64(s+8);
    u64 hi = a_get_le64(s+16), top = a_get_le64(s+24);
    r->v[0] = (i64)(lo & 0x3ffffff);
    r->v[1] = (i64)((lo >> 26) & 0x1ffffff);
    r->v[2] = (i64)(((lo >> 51) | (mid << 13)) & 0x3ffffff);
    r->v[3] = (i64)((mid >> 13) & 0x1ffffff);
    r->v[4] = (i64)((mid >> 38) & 0x3ffffff);
    r->v[5] = (i64)(hi & 0x1ffffff);
    r->v[6] = (i64)((hi >> 25) & 0x3ffffff);
    r->v[7] = (i64)(((hi >> 51) | (top << 13)) & 0x1ffffff);
    r->v[8] = (i64)((top >> 12) & 0x3ffffff);
    r->v[9] = (i64)((top >> 38) & 0x1ffffff);   /* bit 255 dropped */
}

/* canonical limbs -> 32 little-endian bytes.  Carry-wrap passes make
 * every limb a canonical digit (the 2^255->19 fold can leave a small
 * residue in limb 1; passes converge), then one masked conditional
 * subtraction of p guarantees the result is canonical (< p). */
static void fe_tobytes(u8 s[32], const Fe* ap){
    Fe t = *ap;
    i64* x = t.v;
    i64 c;
    int i;

    for (int round = 0; round < 3; round++){
        c = x[1] >> 25; x[1] &= M25; x[2] += c;
        c = x[2] >> 26; x[2] &= M26; x[3] += c;
        c = x[3] >> 25; x[3] &= M25; x[4] += c;
        c = x[4] >> 26; x[4] &= M26; x[5] += c;
        c = x[5] >> 25; x[5] &= M25; x[6] += c;
        c = x[6] >> 26; x[6] &= M26; x[7] += c;
        c = x[7] >> 25; x[7] &= M25; x[8] += c;
        c = x[8] >> 26; x[8] &= M26; x[9] += c;
        c = x[9] >> 25; x[9] &= M25; x[0] += c*19;
        c = x[0] >> 26; x[0] &= M26; x[1] += c;
    }

    /* conditional subtract p, branchless:
     * p digits = [2^26-19, 2^25-1, 2^26-1, 2^25-1, ...] */
    {
        static const i64 pd[10] = {
            0x3ffffed, 0x1ffffff, 0x3ffffff, 0x1ffffff, 0x3ffffff,
            0x1ffffff, 0x3ffffff, 0x1ffffff, 0x3ffffff, 0x1ffffff
        };
        i64 sub[10];
        i64 borrow = 0;
        u64 mask;
        for (i = 0; i < 10; i++){
            i64 bi = pd[i] + borrow;
            sub[i] = x[i] - bi;
            borrow = (x[i] < bi);            /* plain compare, no branch */
        }
        mask = 0 - (u64)(1 - (u64)borrow);   /* no borrow (x >= p): mask=~0 */
        for (i = 0; i < 10; i++)
            x[i] = (i64)((u64)x[i] ^ (((u64)x[i] ^ (u64)sub[i]) & mask));
    }

    /* pack digits per the layout table above */
    {
        u64 d0=(u64)x[0], d1=(u64)x[1], d2=(u64)x[2], d3=(u64)x[3], d4=(u64)x[4];
        u64 d5=(u64)x[5], d6=(u64)x[6], d7=(u64)x[7], d8=(u64)x[8], d9=(u64)x[9];
        u64 w0 = d0 | (d1 << 26) | ((d2 & 0x1fff) << 51);
        u64 w1 = (d2 >> 13) | (d3 << 13) | (d4 << 38);
        u64 w2 = d5 | (d6 << 25) | ((d7 & 0x1fff) << 51);
        u64 w3 = (d7 >> 13) | (d8 << 12) | (d9 << 38);
        a_put_le64(s,    w0);
        a_put_le64(s+8,  w1);
        a_put_le64(s+16, w2);
        a_put_le64(s+24, w3);
    }
}

/* b^e mod p for a fixed little-endian 32-byte exponent (e < p).  Used
 * for the sqrt-ratio powering ((p-5)/8) and Fermat inversion (p-2).
 * MSB-first square-and-multiply; the exponent is public data. */
static void fe_pow(Fe* r, const Fe* b, const u8 e[32]){
    Fe acc, base;
    int started = 0;
    fe_copy(&base, b);
    for (int i = 255; i >= 0; i--){
        if (started){
            fe_sq(&acc, &acc);
        }
        if ((e[i >> 3] >> (i & 7)) & 1){
            if (started){
                fe_mul(&acc, &acc, &base);
            } else {
                fe_copy(&acc, &base);
                started = 1;
            }
        }
    }
    if (!started) fe_set1(&acc);   /* e == 0 (unreachable for our e) */
    *r = acc;
}

static void fe_invert(Fe* r, const Fe* a){ fe_pow(r, a, ED_EXP_PM2); }

/* constant-time equality of two field elements */
static int fe_equal(const Fe* a, const Fe* b){
    u8 xa[32], xb[32];
    fe_tobytes(xa, a);
    fe_tobytes(xb, b);
    return a_ct_equal(xa, xb, 32);
}

/* ---- scalar arithmetic mod L ---- */

/* x <- x*2 | bit, then one masked conditional subtraction of L.
 * Constant-time: the comparison and subtraction never branch on data.
 * rem stays < 2L (< 2^255) between iterations, so the 512-bit shift is
 * safe. */
static void sc_bit_step(u64 rem[8], u32 bit){
    u64 carry = bit;
    u64 sub[8];
    u64 borrow = 0;
    u64 cmp = 0;      /* 1 iff rem >= L (after shift) */
    u64 mask;
    int i;

    for (i = 0; i < 8; i++){
        u64 nc = rem[i] >> 63;
        rem[i] = (rem[i] << 1) | carry;
        carry = nc;
    }
    /* constant-time compare (rem >= L): the most significant differing
     * word decides; latched so lower words cannot override it.  The
     * all-equal case (rem == L) counts as >= (subtract). */
    {
        u64 seen = 0;
        for (i = 7; i >= 0; i--){
            u64 ne = (rem[i] != ED_LW[i]);      /* 0/1 */
            u64 gt = (rem[i] > ED_LW[i]);       /* 0/1 */
            cmp |= ne & gt & ~seen;             /* first diff: rem > L */
            seen |= ne;
        }
        cmp |= ~seen & 1u;      /* no differing word at all: rem == L */
    }
    /* subtract L unconditionally, select by mask */
    for (i = 0; i < 8; i++){
        u64 bi = ED_LW[i] + borrow;
        sub[i] = rem[i] - bi;
        borrow = (rem[i] < bi);
    }
    mask = 0 - cmp;
    for (i = 0; i < 8; i++)
        rem[i] ^= (rem[i] ^ sub[i]) & mask;
}

/* 512-bit little-endian value mod L (RFC 8032 5.1.2/5.1.6 reductions) */
static void sc_mod(u8 out[32], const u8 in[64]){
    u64 rem[8] = {0,0,0,0,0,0,0,0};
    for (int i = 511; i >= 0; i--){
        u32 bit = (u32)(in[i >> 3] >> (i & 7)) & 1u;
        sc_bit_step(rem, bit);
    }
    for (int i = 0; i < 4; i++)
        a_put_le64(out + 8*i, rem[i]);
}

/* 256x256-bit multiply (32-bit limb schoolbook, no 128-bit needed:
 * out[i+j] + x[i]*y[j] + carry <= 2^64-1 exactly) */
static void sc_mul256(u32 prod[16], const u8 x[32], const u8 y[32]){
    u32 a[8], b[8];
    for (int i = 0; i < 8; i++){
        a[i] = a_get_le32(x + 4*i);
        b[i] = a_get_le32(y + 4*i);
    }
    for (int i = 0; i < 16; i++) prod[i] = 0;
    for (int i = 0; i < 8; i++){
        u64 carry = 0;
        for (int j = 0; j < 8; j++){
            u64 t = (u64)prod[i+j] + (u64)a[i] * b[j] + carry;
            prod[i+j] = (u32)t;
            carry = t >> 32;
        }
        prod[i+8] = (u32)carry;
    }
}

/* out = (k*a + r) mod L (RFC 8032 5.1.6 signature scalar) */
static void sc_muladd(u8 out[32], const u8 k[32], const u8 a[32], const u8 r[32]){
    u32 prod[16];
    u8 pb[64];
    u8 t[32];
    u64 w;

    sc_mul256(prod, k, a);
    for (int i = 0; i < 16; i++) a_put_le32(pb + 4*i, prod[i]);
    sc_mod(t, pb);                      /* k*a mod L */

    /* t + r (little-endian bytes, no overflow: both < L < 2^253) */
    w = 0;
    for (int i = 0; i < 32; i++){
        w += (u64)t[i] + (u64)r[i];
        t[i] = (u8)w;
        w >>= 8;
    }
    /* t+r < 2L: one masked conditional subtraction of L (>= semantics:
     * t+r == L subtracts to 0).  Most significant differing byte
     * decides, latched. */
    {
        u64 cmp = 0, mask;
        u8 sub[32];
        u64 wb;
        int i;
        u64 seen = 0;
        for (i = 31; i >= 0; i--){
            u64 ne = (t[i] != ED_L[i]);
            u64 gt = (t[i] > ED_L[i]);
            cmp |= ne & gt & ~seen;
            seen |= ne;
        }
        cmp |= ~seen & 1u;      /* all bytes equal: t == L */
        wb = 0;
        for (i = 0; i < 32; i++){
            u64 bi = (u64)ED_L[i] + wb;
            sub[i] = (u8)(t[i] - bi);
            wb = (t[i] < bi);
        }
        mask = 0 - cmp;
        for (i = 0; i < 32; i++)
            t[i] ^= (t[i] ^ sub[i]) & (u8)mask;
    }
    memcpy(out, t, 32);
    a_ct_zero(pb, sizeof pb);
}

/* ---- group elements: extended twisted Edwards coordinates ----
 * point (x,y) ~ (X:Y:Z:T) with x=X/Z, y=Y/Z, T=XY/Z; neutral (0:1:1:0).
 * Addition: the strongly-unified add-2008-hwcd-3 formulas (valid for
 * any input pair, including doubles and the neutral element), with the
 * curve constant d = -121665/121666 and 2d precomputed:
 *   A=(Y1-X1)(Y2-X2)  B=(Y1+X1)(Y2+X2)  C=T1*T2*2d  D=2*Z1*Z2
 *   E=B-A F=D-C G=D+C H=B+A
 *   X3=E*F Y3=G*H T3=E*H Z3=F*G */

typedef struct { Fe x, y, z, t; } Ge;

static void ge_identity(Ge* p){
    memset(p, 0, sizeof *p);
    fe_set1(&p->y);
    fe_set1(&p->z);
}

static void ge_base(Ge* p){
    fe_frombytes(&p->x, ED_BX);
    fe_frombytes(&p->y, ED_BY);
    fe_set1(&p->z);
    fe_mul(&p->t, &p->x, &p->y);
}

static void ge_add(Ge* r, const Ge* p, const Ge* q){
    Fe a,b,c,d,e,f,g,h,t0,t1;
    Fe fd2;
    fe_frombytes(&fd2, ED_D2);           /* 2d */

    fe_sub(&t0, &p->y, &p->x);
    fe_sub(&t1, &q->y, &q->x);
    fe_mul(&a, &t0, &t1);               /* A = (Y1-X1)(Y2-X2) */
    fe_add(&t0, &p->y, &p->x);
    fe_add(&t1, &q->y, &q->x);
    fe_mul(&b, &t0, &t1);               /* B = (Y1+X1)(Y2+X2) */
    fe_mul(&t0, &p->t, &q->t);
    fe_mul(&c, &t0, &fd2);              /* C = T1 T2 (2d) */
    fe_add(&t0, &p->z, &p->z);
    fe_mul(&d, &t0, &q->z);             /* D = 2 Z1 Z2 */
    fe_sub(&e, &b, &a);
    fe_sub(&f, &d, &c);
    fe_add(&g, &d, &c);
    fe_add(&h, &b, &a);
    fe_mul(&r->x, &e, &f);
    fe_mul(&r->y, &g, &h);
    fe_mul(&r->t, &e, &h);
    fe_mul(&r->z, &f, &g);
}

/* branchless limb blend: r = pick ? a : b */
static void fe_select(Fe* r, const Fe* a, const Fe* b, u64 pick){
    u64 mask = 0 - pick;
    for (int i = 0; i < 10; i++)
        r->v[i] = (i64)((u64)b->v[i] ^ (((u64)a->v[i] ^ (u64)b->v[i]) & mask));
}

static void ge_select(Ge* r, const Ge* a, const Ge* b, u64 pick){
    fe_select(&r->x, &a->x, &b->x, pick);
    fe_select(&r->y, &a->y, &b->y, pick);
    fe_select(&r->z, &a->z, &b->z, pick);
    fe_select(&r->t, &a->t, &b->t, pick);
}

/* constant-time scalar multiplication: fixed 256-step always-double-
 * and-add.  Each step computes both 2Q and 2Q+P unconditionally and
 * blends by the scalar bit.  The scalar (secret during signing) never
 * influences control flow or table indices. */
static void ge_scalarmult(Ge* r, const Ge* p, const u8 scalar[32]){
    Ge q, dbl, cand;
    ge_identity(&q);
    for (int i = 255; i >= 0; i--){
        u32 bit = (u32)(scalar[i >> 3] >> (i & 7)) & 1u;
        ge_add(&dbl, &q, &q);            /* doubling via unified add */
        ge_add(&cand, &dbl, p);          /* candidate 2Q + P */
        ge_select(&q, &cand, &dbl, bit);
    }
    *r = q;
}

/* projective equality: (X1/Z1, Y1/Z1) == (X2/Z2, Y2/Z2) iff
 * X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1 (cross-multiply, no inversion) */
static int ge_equal(const Ge* a, const Ge* b){
    Fe t0, t1;
    fe_mul(&t0, &a->x, &b->z);
    fe_mul(&t1, &b->x, &a->z);
    if (!fe_equal(&t0, &t1)) return 0;
    fe_mul(&t0, &a->y, &b->z);
    fe_mul(&t1, &b->y, &a->z);
    return fe_equal(&t0, &t1);
}

/* RFC 8032 5.1.3 point decoding.  Returns 0 on success.  Rejects:
 *   - y >= p after clearing the sign bit (step 1),
 *   - u/v not a square (step 3.3),
 *   - x == 0 with x_0 == 1 (step 4).
 * The point encoding is public data; branches here are public. */
static int ge_decode(Ge* p, const u8 s[32]){
    Fe y, y2, one, u, v, v2, v3, v7, uv7, t1, t2, cand, chk, negu, sqrtm1;
    u8 yb[32], xb[32];
    int i;
    u32 sign;
    int zero;

    memcpy(yb, s, 32);
    yb[31] &= 0x7f;                       /* clear x_0 sign bit first */
    sign = (u32)(s[31] >> 7);

    /* y >= p fails decoding (RFC 8032 5.1.3 step 1); little-endian
     * byte compare where the most significant differing byte decides,
     * and all-equal (y == p) also rejects */
    for (i = 31; i >= 0; i--)
        if (yb[i] != ED_P[i]) break;
    if (i < 0 || yb[i] > ED_P[i])
        return A_ERR_CORRUPT;

    fe_frombytes(&y, yb);
    fe_set1(&one);
    fe_sq(&y2, &y);
    fe_sub(&u, &y2, &one);                /* u = y^2 - 1 */
    fe_frombytes(&t1, ED_D);
    fe_mul(&v, &t1, &y2);
    fe_add(&v, &v, &one);                 /* v = d y^2 + 1 */

    fe_sq(&v2, &v);
    fe_mul(&v3, &v2, &v);
    fe_mul(&v7, &v3, &v3);
    fe_mul(&v7, &v7, &v);                 /* v^7 */
    fe_mul(&uv7, &u, &v7);
    fe_pow(&t2, &uv7, ED_EXP_P58);        /* (u v^7)^((p-5)/8) */
    fe_mul(&t1, &u, &v3);                 /* u v^3 */
    fe_mul(&cand, &t1, &t2);              /* x candidate, RFC 8032 5.1.3 */

    fe_sq(&t1, &cand);
    fe_mul(&chk, &v, &t1);                /* v x^2 */
    fe_neg(&negu, &u);
    if (fe_equal(&chk, &u)){
        /* x is a square root */
    } else if (fe_equal(&chk, &negu)){
        fe_frombytes(&sqrtm1, ED_SQRTM1); /* x *= 2^((p-1)/4) = sqrt(-1) */
        fe_mul(&cand, &cand, &sqrtm1);
    } else {
        return A_ERR_CORRUPT;             /* no square root exists */
    }

    fe_tobytes(xb, &cand);
    zero = 1;
    for (i = 0; i < 32; i++) zero &= (xb[i] == 0);
    if (zero && sign)
        return A_ERR_CORRUPT;             /* x = 0, x_0 = 1 */
    if ((u32)(xb[0] & 1) != sign)
        fe_neg(&cand, &cand);             /* x_0 != x mod 2: x <- p - x */

    p->x = cand;
    p->y = y;
    fe_set1(&p->z);
    fe_mul(&p->t, &p->x, &p->y);
    return 0;
}

/* encode (RFC 8032 5.1.2): 256-bit little-endian affine y with the
 * least significant bit of affine x in the top bit of byte 31 */
static void ge_encode(u8 out[32], const Ge* p){
    Fe inv, y, x;
    u8 xb[32];
    fe_invert(&inv, &p->z);
    fe_mul(&y, &p->y, &inv);
    fe_mul(&x, &p->x, &inv);
    fe_tobytes(out, &y);
    fe_tobytes(xb, &x);
    out[31] |= (u8)((xb[0] & 1) << 7);
}

int a_ed25519_keypair(const u8 seed[32], u8 pub[32]){
    ASha512 s;
    u8 h[64], a[32];
    Ge B, A;

    if (!seed || !pub) return A_ERR_CORRUPT;

    sha512_init(&s);
    sha512_update(&s, seed, 32);
    sha512_final(&s, h);

    memcpy(a, h, 32);
    a[0]  &= 248;                         /* RFC 8032 5.1.5 clamping */
    a[31] &= 127;
    a[31] |= 64;

    ge_base(&B);
    ge_scalarmult(&A, &B, a);
    ge_encode(pub, &A);

    a_ct_zero(h, sizeof h);
    a_ct_zero(a, sizeof a);
    return A_OK;
}

int a_ed25519_sign(const u8 seed[32], const u8 pub[32],
                   const void* msg, size_t len, u8 sig[64]){
    ASha512 s;
    u8 h[64], a[32], prefix[32], r[32], k[32], pub_calc[32];
    const u8* m = (const u8*)msg;
    Ge B, R, A;

    if (!seed || !sig || (!msg && len)) return A_ERR_CORRUPT;

    sha512_init(&s);
    sha512_update(&s, seed, 32);
    sha512_final(&s, h);

    memcpy(a, h, 32);
    memcpy(prefix, h+32, 32);
    a[0]  &= 248;
    a[31] &= 127;
    a[31] |= 64;

    ge_base(&B);
    ge_scalarmult(&A, &B, a);
    ge_encode(pub_calc, &A);

    /* the caller's public key must match the seed (public-data compare) */
    if (pub && !a_ct_equal(pub_calc, pub, 32)){
        a_ct_zero(h, sizeof h); a_ct_zero(a, sizeof a);
        a_ct_zero(prefix, sizeof prefix);
        return A_ERR_CORRUPT;
    }

    /* r = SHA-512(prefix || M) mod L, R = [r]B (RFC 8032 5.1.6) */
    sha512_init(&s);
    sha512_update(&s, prefix, 32);
    if (len) sha512_update(&s, m, len);
    sha512_final(&s, h);
    sc_mod(r, h);

    ge_scalarmult(&R, &B, r);
    ge_encode(sig, &R);                   /* sig[0..32) = ENC(R) */

    /* k = SHA-512(ENC(R) || ENC(A) || M) mod L */
    sha512_init(&s);
    sha512_update(&s, sig, 32);
    sha512_update(&s, pub_calc, 32);
    if (len) sha512_update(&s, m, len);
    sha512_final(&s, h);
    sc_mod(k, h);

    /* S = (r + k*a) mod L, sig[32..64) = S */
    sc_muladd(sig+32, k, a, r);

    a_ct_zero(h, sizeof h);
    a_ct_zero(a, sizeof a);
    a_ct_zero(prefix, sizeof prefix);
    a_ct_zero(r, sizeof r);
    a_ct_zero(k, sizeof k);
    return A_OK;
}

int a_ed25519_verify(const u8 pub[32], const void* msg, size_t len,
                     const u8 sig[64]){
    ASha512 s;
    const u8* m = (const u8*)msg;
    u8 h[64], k[32];
    Ge B, A, R, SB, kA, Rt;
    int i;

    if (!pub || !sig || (!msg && len)) return A_ERR_CORRUPT;

    if (ge_decode(&A, pub) != 0)  return A_ERR_CORRUPT;
    if (ge_decode(&R, sig) != 0)  return A_ERR_CORRUPT;

    /* S must satisfy 0 <= S < L (RFC 8032 5.1.7 step 1): little-endian
     * byte compare; all-equal means S == L, also rejected */
    for (i = 31; i >= 0; i--)
        if (sig[32+i] != ED_L[i]) break;
    if (i < 0 || sig[32+i] > ED_L[i])
        return A_ERR_CORRUPT;

    /* k = SHA-512(ENC(R) || ENC(A) || M) mod L */
    sha512_init(&s);
    sha512_update(&s, sig, 32);
    sha512_update(&s, pub, 32);
    if (len) sha512_update(&s, m, len);
    sha512_final(&s, h);
    sc_mod(k, h);

    /* check [S]B == R + [k]A (cofactorless form, RFC 8032 5.1.7) */
    ge_base(&B);
    ge_scalarmult(&SB, &B, sig+32);
    ge_scalarmult(&kA, &A, k);
    ge_add(&Rt, &R, &kA);

    a_ct_zero(h, sizeof h);
    a_ct_zero(k, sizeof k);
    return ge_equal(&SB, &Rt) ? A_OK : A_ERR_CORRUPT;
}

/* =====================================================================
 * X25519 (RFC 7748 section 5) — 0.0.2 w-sec item 65.
 *
 * The Montgomery ladder over the SAME field arithmetic as Ed25519:
 * curve25519 is the birational twin of edwards25519 (RFC 7748 4.1),
 * so Fe/fe_mul/fe_sq/fe_invert carry over untouched; only the group
 * law (the RFC's cswap ladder, run exactly as printed in section 5)
 * is new. Field ops stay branchless on secret data: the ladder's
 * conditional swap is a 10-limb mask blend (the RFC's cswap recipe),
 * every one of the 255 iterations executes the identical instruction
 * sequence, and the scalar never reaches a branch or index.
 *
 * The all-zero output check (RFC 7748 6.1 MAY; the Noise framework
 * section 4 makes it mandatory for DH inputs) rejects small-order
 * input points: X25519 of a point whose order divides the cofactor
 * yields zero, which would collapse a Noise MixKey to a public
 * constant. a_x25519 refuses it with A_ERR_CORRUPT — the handshake
 * fails closed (the transport's MITM gate leans on exactly this).
 * ===================================================================== */

/* branchless (x2,z2) <-> (x3,z3) swap: the RFC's cswap, 10 limbs of
 * mask blend; the mask is 0-or-all-ones from the swap bit. */
static void fe_cswap(Fe* a, Fe* b, u64 swap){
    u64 mask = 0 - (swap & 1u);
    for (int i = 0; i < 10; i++){
        u64 t = ((u64)a->v[i] ^ (u64)b->v[i]) & mask;
        a->v[i] = (i64)((u64)a->v[i] ^ t);
        b->v[i] = (i64)((u64)b->v[i] ^ t);
    }
}

int a_x25519(const u8 scalar[32], const u8 u_in[32], u8 out[32]){
    u8 k[32];
    Fe x1, x2, z2, x3, z3;
    Fe a, aa, b, bb, e, c, d, da, cb, t;
    Fe a24;
    u64 swap = 0;
    int i;
    int zero = 1;

    if (!scalar || !u_in || !out) return A_ERR_CORRUPT;

    /* RFC 7748 5: decodeScalar25519 (clamp) — identical to the
     * Ed25519 clamp (2^254 + 8k), and decodeUCoordinate (mask the
     * high bit; non-canonical u accepted per section 5's MUST). */
    memcpy(k, scalar, 32);
    k[0]  &= 248;
    k[31] &= 127;
    k[31] |= 64;
    {
        u8 ub[32];
        memcpy(ub, u_in, 32);
        ub[31] &= 0x7f;                     /* drop the sign bit */
        fe_frombytes(&x1, ub);
    }

    memset(&a24, 0, sizeof a24);
    a24.v[0] = 121665;                     /* (486662-2)/4 */

    memset(&x2, 0, sizeof x2); x2.v[0] = 1;    /* x2 = 1 */
    memset(&z2, 0, sizeof z2);                 /* z2 = 0 */
    x3 = x1;                                   /* x3 = u */
    memset(&z3, 0, sizeof z3); z3.v[0] = 1;    /* z3 = 1 */

    /* the RFC 7748 section 5 ladder, bits-1=254 down to 0 */
    for (i = 254; i >= 0; i--){
        u64 kt = (u64)(((u32)k[i >> 3] >> (i & 7)) & 1u);
        swap ^= kt;
        fe_cswap(&x2, &x3, swap);
        fe_cswap(&z2, &z3, swap);
        swap = kt;

        fe_add(&a, &x2, &z2);              /* A  = x2 + z2 */
        fe_sq(&aa, &a);                     /* AA = A^2 */
        fe_sub(&b, &x2, &z2);              /* B  = x2 - z2 */
        fe_sq(&bb, &b);                     /* BB = B^2 */
        fe_sub(&e, &aa, &bb);              /* E  = AA - BB */
        fe_add(&c, &x3, &z3);              /* C  = x3 + z3 */
        fe_sub(&d, &x3, &z3);              /* D  = x3 - z3 */
        fe_mul(&da, &d, &a);                /* DA = D * A */
        fe_mul(&cb, &c, &b);                /* CB = C * B */
        fe_add(&t, &da, &cb);
        fe_sq(&x3, &t);                     /* x3 = (DA + CB)^2 */
        fe_sub(&t, &da, &cb);
        fe_sq(&t, &t);
        fe_mul(&z3, &x1, &t);               /* z3 = x1 * (DA - CB)^2 */
        fe_mul(&x2, &aa, &bb);              /* x2 = AA * BB */
        fe_mul(&t, &a24, &e);
        fe_add(&t, &aa, &t);
        fe_mul(&z2, &e, &t);                /* z2 = E * (AA + a24*E) */
    }
    fe_cswap(&x2, &x3, swap);
    fe_cswap(&z2, &z3, swap);

    /* return x2 * z2^(p-2) */
    fe_invert(&z2, &z2);
    fe_mul(&x2, &x2, &z2);
    fe_tobytes(out, &x2);

    a_ct_zero(k, sizeof k);

    /* the small-order / degenerate-input refusal (see block comment):
     * constant-time OR-reduce of the output bytes. */
    for (i = 0; i < 32; i++) zero &= (out[i] == 0);
    if (zero) return A_ERR_CORRUPT;
    return A_OK;
}

int a_x25519_public(const u8 scalar[32], u8 pub[32]){
    static const u8 BASE[32] = {9};        /* u=9, 31 zero bytes */
    return a_x25519(scalar, BASE, pub);
}

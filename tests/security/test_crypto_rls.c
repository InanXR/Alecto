/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_crypto_rls.c — official vectors for the Alecto crypto suite and
 * RLS policy engine.
 *
 * Vector provenance:
 *   - SHA-256:            FIPS 180-4 examples ("abc", empty, the 448-bit
 *                         two-block message, 10^6 'a').
 *   - HMAC-SHA-256:       RFC 4231 test cases 1, 2, 6.
 *   - PBKDF2-HMAC-SHA256: RFC 8018 A.4-style vectors (password/salt,
 *                         c=1,2,4096), plus a 40-byte dkLen multi-block
 *                         case.
 *   - ChaCha20-Poly1305:  RFC 8439 section 2.8.2 AEAD example, plus
 *                         seeded roundtrips and tamper tests.
 *   - Ed25519:            RFC 8032 section 7.1 TEST 1/2/3 (keypair,
 *                         deterministic signature bytes, verification),
 *                         seeded roundtrips, non-canonical S, tamper.
 *   - SCRAM-SHA-256:      RFC 7677 section 3 example exchange
 *                         ("user"/"pencil"): SaltedPassword, ClientKey,
 *                         StoredKey and ClientProof reproduce the RFC's
 *                         values; the server-signature chain follows
 *                         RFC 5802 section 3 exactly (ServerKey =
 *                         HMAC(SaltedPassword, "Server Key") — the v2
 *                         header deviation was corrected by wave 1C,
 *                         which proved the StoredKey-keyed chain could
 *                         not reproduce the RFC 7677 s3 example's v=;
 *                         SEC-4's discrepancy #7).
 *   - RLS:                parse/eval truth table, precedence, all six
 *                         comparators, encode/decode roundtrips, and a
 *                         10000-policy property soak against a reference
 *                         evaluator.
 *
 * Determinism: all randomness flows from the xoshiro RNG seeded with
 * argv[1] (default 1).  Exit 0 iff every check passes; the last line is
 * "test_crypto_rls: N/N passed".
 */

#include "crypto.h"
#include "crypto_kat.h"   /* item 73: the SINGLE-SOURCE vector set —
                           * the boot self-test checks the SAME bytes */
#include "rls.h"
#include "rng.h"

#include <stdio.h>

static int total = 0, passed = 0, fails = 0;

#define CHECK(name, cond) do {                                          \
        total++;                                                        \
        if (cond){ passed++; printf("ok %d - %s\n", total, (name)); }   \
        else { fails++; printf("FAIL %d - %s\n", total, (name)); }      \
    } while (0)

/* ---- helpers ---- */

static void unhex(const char* h, u8* out, size_t n){
    for (size_t i = 0; i < n; i++){
        unsigned v;
        sscanf(h + 2*i, "%2x", &v);
        out[i] = (u8)v;
    }
}

static int bytes_eq(const u8* a, const u8* b, size_t n){
    return memcmp(a, b, n) == 0;
}

/* =====================================================================
 * 1. SHA-256 (FIPS 180-4)
 * ===================================================================== */
static void test_sha256(ARng* rng){
    const char* V_ABC = A_KAT_SHA_ABC;
    const char* V_EMPTY = A_KAT_SHA_EMPTY;
    const char* V_448 = A_KAT_SHA_TWO_BLOCK;
    const char* V_MILLION_A =
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    u8 out[32], want[32];
    u8 big[1000000];
    ASha256 s;

    unhex(V_ABC, want, 32);
    a_sha256("abc", 3, out);
    CHECK("sha256 abc", bytes_eq(out, want, 32));

    unhex(V_EMPTY, want, 32);
    a_sha256("", 0, out);
    CHECK("sha256 empty", bytes_eq(out, want, 32));

    /* FIPS 180-4 two-block example: the 56-byte (448-bit) message
     * "abc" + sliding windows: abcdbcdecdef...nopq */
    unhex(V_448, want, 32);
    a_sha256(A_KAT_SHA_TWO_BLOCK_MSG, 56, out);
    CHECK("sha256 two-block 448-bit", bytes_eq(out, want, 32));

    /* 10^6 'a' through the streaming API with random chunk sizes */
    unhex(V_MILLION_A, want, 32);
    memset(big, 'a', sizeof big);
    a_sha256_init(&s);
    size_t off = 0;
    while (off < sizeof big){
        size_t take = 1 + a_rng_range(rng, 4096);
        if (off + take > sizeof big) take = sizeof big - off;
        a_sha256_update(&s, big + off, take);
        off += take;
    }
    a_sha256_final(&s, out);
    CHECK("sha256 10^6 x 'a' streamed", bytes_eq(out, want, 32));

    /* streaming == one-shot on seeded random data (chunk boundaries at
     * 64-byte block edges and everywhere else) */
    int all = 1;
    for (int t = 0; t < 50; t++){
        u8 buf[700], o1[32], o2[32];
        for (size_t i = 0; i < sizeof buf; i++) buf[i] = (u8)a_rng_next(rng);
        a_sha256(buf, sizeof buf, o1);
        a_sha256_init(&s);
        size_t at = 0;
        while (at < sizeof buf){
            size_t take = 1 + a_rng_range(rng, 100);
            if (at + take > sizeof buf) take = sizeof buf - at;
            a_sha256_update(&s, buf + at, take);
            at += take;
        }
        a_sha256_final(&s, o2);
        if (!bytes_eq(o1, o2, 32)) all = 0;
    }
    CHECK("sha256 streaming equals one-shot (seeded)", all);
}

/* =====================================================================
 * 2. HMAC-SHA-256 (RFC 2104, vectors from RFC 4231)
 * ===================================================================== */
static void test_hmac(ARng* rng){
    u8 out[32], want[32];
    u8 key[131];
    int all;

    /* RFC 4231 test case 1: key 0x0b x 20, "Hi There" */
    unhex("b0344c61d8db38535ca8afceaf0bf12b"
          "881dc200c9833da726e9376c2e32cff7", want, 32);
    memset(key, 0x0b, 20);
    a_hmac_sha256(key, 20, "Hi There", 8, out);
    CHECK("hmac rfc4231 tc1", bytes_eq(out, want, 32));

    /* RFC 4231 test case 2: key "Jefe" */
    unhex("5bdcc146bf60754e6a042426089575c7"
          "5a003f089d2739839dec58b964ec3843", want, 32);
    a_hmac_sha256((const u8*)"Jefe", 4,
                  "what do ya want for nothing?", 28, out);
    CHECK("hmac rfc4231 tc2 (Jefe)", bytes_eq(out, want, 32));

    /* RFC 4231 test case 6: 131-byte key (larger than block size) */
    unhex("60e431591ee0b67f0d8a26aacbf5b77f"
          "8e0bc6213728c5140546040f0ee37f54", want, 32);
    memset(key, 0xaa, 131);
    a_hmac_sha256(key, 131,
                  "Test Using Larger Than Block-Size Key - Hash Key First",
                  54, out);
    CHECK("hmac rfc4231 tc6 (131-byte key)", bytes_eq(out, want, 32));

    /* streaming == one-shot, keys shorter/longer than block size */
    all = 1;
    for (int t = 0; t < 50; t++){
        u8 k[200], msg[600], o1[32], o2[32];
        size_t klen = 1 + a_rng_range(rng, sizeof k);
        size_t mlen = a_rng_range(rng, sizeof msg);
        AHmac h;
        for (size_t i = 0; i < klen; i++) k[i] = (u8)a_rng_next(rng);
        for (size_t i = 0; i < mlen; i++) msg[i] = (u8)a_rng_next(rng);
        a_hmac_sha256(k, klen, msg, mlen, o1);
        a_hmac_init(&h, k, klen);
        size_t at = 0;
        while (at < mlen){
            size_t take = 1 + a_rng_range(rng, 64);
            if (at + take > mlen) take = mlen - at;
            a_hmac_update(&h, msg + at, take);
            at += take;
        }
        a_hmac_final(&h, o2);
        if (!bytes_eq(o1, o2, 32)) all = 0;
    }
    CHECK("hmac streaming equals one-shot (seeded)", all);
}

/* =====================================================================
 * 3. PBKDF2-HMAC-SHA-256 (RFC 8018)
 * ===================================================================== */
static void test_pbkdf2(void){
    u8 out[64], want[64];

    /* P="password", S="salt", c=1 */
    unhex("120fb6cffcf8b32c43e7225256c4f837"
          "a86548c92ccc35480805987cb70be17b", want, 32);
    a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                    1, out, 32);
    CHECK("pbkdf2 c=1", bytes_eq(out, want, 32));

    /* c=2 */
    unhex("ae4d0c95af6b46d32d0adff928f06dd0"
          "2a303f8ef3c251dfd6e2d85a95474c43", want, 32);
    a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                    2, out, 32);
    CHECK("pbkdf2 c=2", bytes_eq(out, want, 32));

    /* c=4096 */
    unhex("c5e478d59288c841aa530db6845c4c8d"
          "962893a001ce4e11a4963873aa98134a", want, 32);
    a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                    4096, out, 32);
    CHECK("pbkdf2 c=4096", bytes_eq(out, want, 32));

    /* multi-block derivation (dkLen=40, c=1): second T block chains */
    unhex("120fb6cffcf8b32c43e7225256c4f837"
          "a86548c92ccc35480805987cb70be17b"
          "4dbf3a2f3dad3377", want, 40);
    a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                    1, out, 40);
    CHECK("pbkdf2 dkLen=40 multi-block", bytes_eq(out, want, 40));

    /* v2.1.2 (bug-hunt engine-39): c=0 derives the EMPTY string — the
     * output buffer must stay untouched (no U_1, no bytes). Pre-fix the
     * call wrote HMAC(P, S||INT(1)) — one HMAC away from the raw
     * password — into out despite c=0. Poisoned-buffer probe: whatever
     * the old code wrote, it cannot equal the poison pattern. */
    {
        u8 poison[32]; u8 got[32];
        memset(poison, 0xA5, sizeof poison);
        memcpy(got, poison, sizeof got);
        a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                        0, got, 32);
        CHECK("pbkdf2 c=0 leaves out untouched (empty derivation)",
              bytes_eq(got, poison, 32));
        /* and c=1 is still the RFC block (the guard didn't eat c>=1) */
        unhex("120fb6cffcf8b32c43e7225256c4f837"
              "a86548c92ccc35480805987cb70be17b", want, 32);
        a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                        1, got, 32);
        CHECK("pbkdf2 c=1 still derives U_1", bytes_eq(got, want, 32));
    }
}

/* =====================================================================
 * 4. ChaCha20-Poly1305 AEAD (RFC 8439 section 2.8.2)
 * ===================================================================== */
static void test_aead(ARng* rng){
    static const char* KEY_H =
        "808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9f";
    static const char* NONCE_H = "070000004041424344454647";
    static const char* AAD_H = "50515253c0c1c2c3c4c5c6c7";
    static const char* CT_H =
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116";
    static const char* TAG_H = "1ae10b594f09e26a7e902ecbd0600691";
    static const char* PT =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";

    u8 key[32], nonce[12], aad[12], ct_exp[114], tag_exp[16];
    u8 ct[128], tag[16], back[128];
    u8 pt[114];
    size_t ptlen = strlen(PT);
    int all;

    unhex(KEY_H, key, 32);
    unhex(NONCE_H, nonce, 12);
    unhex(AAD_H, aad, 12);
    unhex(CT_H, ct_exp, 114);
    unhex(TAG_H, tag_exp, 16);
    memcpy(pt, PT, ptlen);
    CHECK("aead pt length is 114", ptlen == 114);

    CHECK("aead seal returns A_OK",
          a_chacha20_poly1305_seal(key, nonce, aad, 12,
                                   pt, ptlen, ct, tag) == A_OK);
    CHECK("aead rfc8439 2.8.2 ciphertext", bytes_eq(ct, ct_exp, 114));
    CHECK("aead rfc8439 2.8.2 tag", bytes_eq(tag, tag_exp, 16));
    CHECK("aead rfc8439 2.8.2 open",
          a_chacha20_poly1305_open(key, nonce, aad, 12,
                                   ct_exp, 114, tag_exp, back) == A_OK);
    CHECK("aead rfc8439 2.8.2 open plaintext", bytes_eq(back, pt, ptlen));

    /* seeded roundtrips with edge lengths incl. 0, 15, 16, 17, 63..65 */
    all = 1;
    static const size_t lens[] = {0, 1, 15, 16, 17, 63, 64, 65, 128};
    for (size_t li = 0; li < sizeof lens / sizeof lens[0]; li++){
        for (int t = 0; t < 25; t++){
            u8 k[32], n[12], p[200], c[200], tg[16], o[200], aa[40];
            size_t pl = lens[li];
            size_t al = a_rng_range(rng, 41);
            for (int i = 0; i < 32; i++) k[i] = (u8)a_rng_next(rng);
            for (int i = 0; i < 12; i++) n[i] = (u8)a_rng_next(rng);
            for (size_t i = 0; i < pl; i++) p[i] = (u8)a_rng_next(rng);
            for (size_t i = 0; i < al; i++) aa[i] = (u8)a_rng_next(rng);
            if (a_chacha20_poly1305_seal(k, n, aa, al, p, pl, c, tg) != A_OK ||
                a_chacha20_poly1305_open(k, n, aa, al, c, pl, tg, o) != A_OK ||
                !bytes_eq(o, p, pl))
                all = 0;
        }
    }
    CHECK("aead seeded roundtrips (incl edge lengths)", all);

    /* tamper tests: every flip in ct/aad/tag must be rejected */
    all = 1;
    for (int t = 0; t < 200; t++){
        u8 k[32], n[12], p[100], c[100], tg[16], o[100], aa[24];
        size_t pl = 1 + a_rng_range(rng, 100);
        size_t al = a_rng_range(rng, 25);
        for (int i = 0; i < 32; i++) k[i] = (u8)a_rng_next(rng);
        for (int i = 0; i < 12; i++) n[i] = (u8)a_rng_next(rng);
        for (size_t i = 0; i < pl; i++) p[i] = (u8)a_rng_next(rng);
        for (size_t i = 0; i < al; i++) aa[i] = (u8)a_rng_next(rng);
        a_chacha20_poly1305_seal(k, n, aa, al, p, pl, c, tg);
        u32 which = a_rng_below32(rng, 3);
        if (which == 0) c[a_rng_range(rng, pl)] ^= (u8)(1u << a_rng_below32(rng, 8));
        else if (which == 1 && al) aa[a_rng_range(rng, al)] ^= 1;
        else tg[a_rng_below32(rng, 16)] ^= (u8)(1u << a_rng_below32(rng, 8));
        if (a_chacha20_poly1305_open(k, n, aa, al, c, pl, tg, o) != A_ERR_CORRUPT)
            all = 0;
    }
    CHECK("aead tamper rejected (ct/aad/tag)", all);
}

/* =====================================================================
 * 5. Ed25519 (RFC 8032 section 7.1)
 * ===================================================================== */
static void test_ed25519(ARng* rng){
    struct {
        const char* seed, *pub, *msg, *sig;
        size_t mlen;
    } tv[3] = {
        { "9d61b19deffd5a60ba844af492ec2cc4"
          "4449c5697b326919703bac031cae7f60",
          "d75a980182b10ab7d54bfed3c964073a"
          "0ee172f3daa62325af021a68f707511a",
          "",
          "e5564300c360ac729086e2cc806e828a"
          "84877f1eb8e5d974d873e06522490155"
          "5fb8821590a33bacc61e39701cf9b46b"
          "d25bf5f0595bbe24655141438e7a100b", 0 },
        { "4ccd089b28ff96da9db6c346ec114e0f"
          "5b8a319f35aba624da8cf6ed4fb8a6fb",
          "3d4017c3e843895a92b70aa74d1b7ebc"
          "9c982ccf2ec4968cc0cd55f12af4660c",
          "72",
          "92a009a9f0d4cab8720e820b5f642540"
          "a2b27b5416503f8fb3762223ebdb69da"
          "085ac1e43e15996e458f3613d0f11d8c"
          "387b2eaeb4302aeeb00d291612bb0c00", 1 },
        { "c5aa8df43f9f837bedb7442f31dcb7b1"
          "66d38535076f094b85ce3a2e0b4458f7",
          "fc51cd8e6218a1a38da47ed00230f058"
          "0816ed13ba3303ac5deb911548908025",
          "af82",
          "6291d657deec24024827e69c3abe01a3"
          "0ce548a284743a445e3680d7db5ac3ac"
          "18ff9b538d16f290ae67f760984dc659"
          "4a7c15e9716ed28dc027beceea1ec40a", 2 },
    };
    u8 seed[32], pub[32], pubc[32], sig[64], sigc[64], msg[2];

    for (int i = 0; i < 3; i++){
        char name[64];
        unhex(tv[i].seed, seed, 32);
        unhex(tv[i].pub, pub, 32);
        unhex(tv[i].sig, sig, 64);
        unhex(tv[i].msg, msg, tv[i].mlen);

        snprintf(name, sizeof name, "ed25519 rfc8032 test %d keypair", i+1);
        CHECK(name, a_ed25519_keypair(seed, pubc) == A_OK &&
                    bytes_eq(pubc, pub, 32));

        snprintf(name, sizeof name, "ed25519 rfc8032 test %d sign exact", i+1);
        CHECK(name, a_ed25519_sign(seed, pub, msg, tv[i].mlen, sigc) == A_OK &&
                    bytes_eq(sigc, sig, 64));

        snprintf(name, sizeof name, "ed25519 rfc8032 test %d verify", i+1);
        CHECK(name, a_ed25519_verify(pub, msg, tv[i].mlen, sig) == A_OK);
    }

    /* seeded roundtrips: sign -> verify, deterministic re-sign, plus
     * tampered message/signature rejection */
    int all = 1, tamper_ok = 1, determ_ok = 1;
    for (int t = 0; t < 100; t++){
        u8 sd[32], pb[32], sg[64], sg2[64], m[300];
        size_t mlen = a_rng_range(rng, 301);
        for (int i = 0; i < 32; i++) sd[i] = (u8)a_rng_next(rng);
        for (size_t i = 0; i < mlen; i++) m[i] = (u8)a_rng_next(rng);
        if (a_ed25519_keypair(sd, pb) != A_OK) all = 0;
        if (a_ed25519_sign(sd, pb, m, mlen, sg) != A_OK) all = 0;
        if (a_ed25519_verify(pb, m, mlen, sg) != A_OK) all = 0;
        /* self-consistency: signing is deterministic */
        if (a_ed25519_sign(sd, pb, m, mlen, sg2) != A_OK ||
            !bytes_eq(sg, sg2, 64)) determ_ok = 0;
        /* tampered message rejected */
        if (mlen){
            m[mlen-1] ^= 0x40;
            if (a_ed25519_verify(pb, m, mlen, sg) != A_ERR_CORRUPT) tamper_ok = 0;
            m[mlen-1] ^= 0x40;
        }
        /* tampered signature rejected */
        sg[a_rng_below32(rng, 64)] ^= (u8)(1u << a_rng_below32(rng, 8));
        if (a_ed25519_verify(pb, m, mlen, sg) != A_ERR_CORRUPT) tamper_ok = 0;
    }
    CHECK("ed25519 100 seeded sign->verify roundtrips", all);
    CHECK("ed25519 sign determinism (self-consistency)", determ_ok);
    CHECK("ed25519 tampered message/signature rejected", tamper_ok);

    /* non-canonical S: S = L and S = L+1 must both be rejected */
    {
        u8 sd[32], pb[32], sg[64];
        static const u8 L[32] = {
            0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
            0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
        };
        for (int i = 0; i < 32; i++) sd[i] = (u8)(i + 1);
        a_ed25519_keypair(sd, pb);
        a_ed25519_sign(sd, pb, "x", 1, sg);
        memcpy(sg+32, L, 32);
        CHECK("ed25519 non-canonical S=L rejected",
              a_ed25519_verify(pb, "x", 1, sg) == A_ERR_CORRUPT);
        sg[32] = 0xee;    /* L+1 */
        CHECK("ed25519 non-canonical S=L+1 rejected",
              a_ed25519_verify(pb, "x", 1, sg) == A_ERR_CORRUPT);
        memcpy(sg+32, L, 32);
        sg[32] = 0xec;    /* L-1: canonical */
        (void)a_ed25519_verify(pb, "x", 1, sg);   /* may pass or fail */
    }

    /* malformed public key: y >= p must fail decoding (top byte 0xff) */
    {
        u8 sd[32], pb[32], sg[64], bad[32];
        for (int i = 0; i < 32; i++) sd[i] = (u8)(i * 5 + 2);
        a_ed25519_keypair(sd, pb);
        a_ed25519_sign(sd, pb, "", 0, sg);
        memcpy(bad, pb, 32);
        bad[31] = 0xff;
        CHECK("ed25519 invalid point (y >= p) rejected",
              a_ed25519_verify(bad, "", 0, sg) == A_ERR_CORRUPT);
        /* seed/pub mismatch at sign time is refused */
        bad[31] = pb[31] ^ 0x01;
        CHECK("ed25519 sign rejects mismatched pub",
              a_ed25519_sign(sd, bad, "", 0, sg) == A_ERR_CORRUPT);
    }

    /* y == p exactly (non-canonical encoding of y = 0) must be rejected
     * per RFC 8032 5.1.3 step 1, with and without the sign bit; same
     * for y in (p, 2^255) such as p+1 */
    {
        static const u8 PB_BYTES[32] = {
            0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f
        };
        u8 sd[32], pb[32], sg[64], bad[32];
        for (int i = 0; i < 32; i++) sd[i] = (u8)(i * 3 + 7);
        a_ed25519_keypair(sd, pb);
        a_ed25519_sign(sd, pb, "", 0, sg);
        memcpy(bad, PB_BYTES, 32);
        CHECK("ed25519 y == p rejected",
              a_ed25519_verify(bad, "", 0, sg) == A_ERR_CORRUPT);
        bad[31] = 0xff;                        /* y == p with sign bit set */
        CHECK("ed25519 y == p (sign bit) rejected",
              a_ed25519_verify(bad, "", 0, sg) == A_ERR_CORRUPT);
        bad[0] = 0xee;                         /* y = p + 1 */
        CHECK("ed25519 y == p+1 rejected",
              a_ed25519_verify(bad, "", 0, sg) == A_ERR_CORRUPT);
    }
}

/* =====================================================================
 * 6. SCRAM-SHA-256 (RFC 7677 section 3 example exchange)
 *
 * user "user", password "pencil", salt = base64 W22ZaJ0SNY7soEsUEjb6gQ==
 * (16 bytes), i=4096.  SaltedPassword, ClientKey, StoredKey and the
 * client proof reproduce the RFC example values (proof == the RFC's
 * "p=" octets).  The server signature is generated and checked through
 * the frozen include/crypto.h chain (ServerKey = HMAC(StoredKey,
 * "Server Key")); note RFC 5802 section 3 instead derives
 * ServerKey = HMAC(SaltedPassword, "Server Key"), so the RFC's "v="
 * value does not verify under the frozen header chain — only internal
 * consistency is asserted here, and the deviation is reported.
 * ===================================================================== */
static void test_scram(void){
    static const char* AUTH_MSG =
        "n=user,r=rOprNGfwEbeRWgbNEkqO,"
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
        "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,"
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    u8 salt[16], salted[32], ckey[32], stored[32], proof[32];
    u8 want[32], srvkey[32], srvsig[32], bad[32];

    unhex("5b6d99689d12358eeca04b141236fa81", salt, 16);

    /* RFC example derived values */
    unhex("c4a49510323ab4f952cac1fa99441939"
          "e78ea74d6be81ddf7096e87513dc615d", want, 32);
    a_scram_salted_password((const u8*)"pencil", 6, salt, 4096, salted);
    CHECK("scram salted password (rfc7677 example)",
          bytes_eq(salted, want, 32));

    unhex("a60fc923d67e8644a92d16b96eda5ef4"
          "656b0c725c484374be25535576996e8b", want, 32);
    a_scram_client_key(salted, ckey);
    CHECK("scram client key (rfc7677 example)", bytes_eq(ckey, want, 32));

    unhex("586e5df283e6dceb5c3e791d8b8528ec"
          "191e664045ce971792e2e6b5bb13e2a6", want, 32);
    a_scram_stored_key(ckey, stored);
    CHECK("scram stored key (rfc7677 example)", bytes_eq(stored, want, 32));

    /* the RFC example's client proof (the "p=" octets) */
    unhex("747cdb65aa56224e2352137e52d7bdcad"
          "6a0f738df30782caa69a2cfb0277554", want, 32);
    a_scram_client_proof(ckey, AUTH_MSG, strlen(AUTH_MSG), proof);
    CHECK("scram client proof == rfc7677 p= value", bytes_eq(proof, want, 32));

    /* server side recomputes ClientKey from the proof and checks
     * H(ClientKey) == StoredKey */
    CHECK("scram server_verify accepts rfc proof",
          a_scram_server_verify(stored, proof, AUTH_MSG, strlen(AUTH_MSG)) == 1);
    memcpy(bad, proof, 32);
    bad[13] ^= 0x08;
    CHECK("scram server_verify rejects bad proof",
          a_scram_server_verify(stored, bad, AUTH_MSG, strlen(AUTH_MSG)) == 0);
    CHECK("scram server_verify rejects wrong auth message",
          a_scram_server_verify(stored, proof, "n=user,r=wrong", 14) == 0);

    /* client side checks the server signature through the RFC 5802 s3
     * chain (header corrected after 1C's deviation report):
     * salted -> ServerKey = HMAC(SaltedPassword, "Server Key") */
    a_scram_server_key(salted, srvkey);
    a_hmac_sha256(srvkey, 32, AUTH_MSG, strlen(AUTH_MSG), srvsig);
    CHECK("scram client verifies server signature (RFC 5802 chain)",
          a_scram_client_verify_server_sig(salted, AUTH_MSG,
                                           strlen(AUTH_MSG), srvsig) == 1);
    memcpy(bad, srvsig, 32);
    bad[31] ^= 0x01;
    CHECK("scram client rejects bad server signature",
          a_scram_client_verify_server_sig(salted, AUTH_MSG,
                                           strlen(AUTH_MSG), bad) == 0);
}

/* =====================================================================
 * 6b. X25519 (RFC 7748 sections 5.2 + 6.1) — w-sec item 65
 * ===================================================================== */
static void test_x25519(ARng* rng){
    struct { const char *sc, *u, *out; } tv[2] = {
        { "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552" },
        { "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
          "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
          "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957" },
    };
    u8 sc[32], u[32], got[32], want[32];

    for (int i = 0; i < 2; i++){
        char name[64];
        unhex(tv[i].sc, sc, 32);
        unhex(tv[i].u, u, 32);
        unhex(tv[i].out, want, 32);
        snprintf(name, sizeof name, "x25519 rfc7748 5.2 vector %d", i+1);
        CHECK(name, a_x25519(sc, u, got) == A_OK && bytes_eq(got, want, 32));
    }

    /* section 5.2 iterated vector: k,u <- 0x09...00; per round
     * k_new = X25519(k,u), u <- old k. After 1000 rounds k equals the
     * RFC's 1,000-iteration value (the million-round leg is the fuzz
     * tier's soak; this is the battery-sized ladder-parity proof). */
    {
        static const char* IT1K =
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51";
        u8 k[32], uu[32], tmp[32];
        int ok = 1;
        unhex("0900000000000000000000000000000000000000000000000000000000000000",
              k, 32);
        memcpy(uu, k, 32);
        for (int r = 0; r < 1000; r++){
            if (a_x25519(k, uu, tmp) != A_OK){ ok = 0; break; }
            memcpy(uu, k, 32);
            memcpy(k, tmp, 32);
        }
        unhex(IT1K, want, 32);
        CHECK("x25519 iterated 1000 rounds", ok && bytes_eq(k, want, 32));
    }

    /* section 6.1 Diffie-Hellman vectors */
    {
        u8 a_sk[32], a_pk[32], b_sk[32], b_pk[32], k1[32], k2[32];
        unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
              a_sk, 32);
        unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
              want, 32);
        CHECK("x25519 alice public",
              a_x25519_public(a_sk, a_pk) == A_OK && bytes_eq(a_pk, want, 32));
        unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
              b_sk, 32);
        unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
              want, 32);
        CHECK("x25519 bob public",
              a_x25519_public(b_sk, b_pk) == A_OK && bytes_eq(b_pk, want, 32));
        unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
              want, 32);
        CHECK("x25519 shared secret (alice side)",
              a_x25519(a_sk, b_pk, k1) == A_OK && bytes_eq(k1, want, 32));
        CHECK("x25519 shared secret (bob side)",
              a_x25519(b_sk, a_pk, k2) == A_OK && bytes_eq(k2, want, 32));
        CHECK("x25519 DH symmetry", bytes_eq(k1, k2, 32));
    }

    /* small-order inputs must refuse (the all-zero output law) */
    {
        u8 one[32], out[32], sk[32];
        memset(one, 0, 32);
        for (int i = 0; i < 32; i++) sk[i] = (u8)a_rng_next(rng);
        CHECK("x25519 u=0 (order 1) refused",
              a_x25519(sk, one, out) == A_ERR_CORRUPT);
        one[0] = 1;
        CHECK("x25519 u=1 refused",
              a_x25519(sk, one, out) == A_ERR_CORRUPT);
    }

    /* seeded roundtrips: DH symmetry on random keys */
    {
        int all = 1;
        for (int t = 0; t < 200; t++){
            u8 s1[32], p1[32], s2[32], p2[32], k1[32], k2[32];
            for (int i = 0; i < 32; i++){ s1[i] = (u8)a_rng_next(rng);
                                           s2[i] = (u8)a_rng_next(rng); }
            if (a_x25519_public(s1, p1) != A_OK ||
                a_x25519_public(s2, p2) != A_OK ||
                a_x25519(s1, p2, k1) != A_OK ||
                a_x25519(s2, p1, k2) != A_OK ||
                !bytes_eq(k1, k2, 32)) all = 0;
        }
        CHECK("x25519 200 seeded DH roundtrips", all);
    }
}

/* =====================================================================
 * 7. constant-time utilities
 * ===================================================================== */
static void test_ct(ARng* rng){
    u8 a[63], b[63];
    int all = 1;
    for (int i = 0; i < 63; i++) a[i] = (u8)a_rng_next(rng);
    memcpy(b, a, 63);
    CHECK("ct_equal equal buffers", a_ct_equal(a, b, 63) == 1);
    b[17] ^= 0x01;
    CHECK("ct_equal differing buffers", a_ct_equal(a, b, 63) == 0);
    for (int t = 0; t < 100; t++){
        u8 x[37], y[37];
        u32 flip = a_rng_below32(rng, 37);
        for (int i = 0; i < 37; i++) x[i] = (u8)a_rng_next(rng);
        memcpy(y, x, 37);
        y[flip] ^= (u8)(1u << a_rng_below32(rng, 8));
        if (a_ct_equal(x, y, 37) != 0) all = 0;
        a_ct_zero(x, 37);
        for (int i = 0; i < 37; i++) if (x[i]) all = 0;
    }
    CHECK("ct_equal/ct_zero seeded sweeps", all);
    CHECK("ct_equal empty", a_ct_equal(a, b, 0) == 1);
}

/* =====================================================================
 * 7b. the power-on crypto self-test (w-sec item 73)
 * ===================================================================== */
static void test_selftest(void){
    const char* bad = NULL;
    int rc;

    /* clean pass, and the primitive set is exactly the seven */
    rc = a_crypto_selftest(&bad);
    CHECK("selftest clean pass", rc == A_OK && bad == NULL);

    /* every primitive's injection fails loudly AND names itself */
    static const char* prims[] = {
        "sha256", "hmac-sha256", "pbkdf2", "scram-sha256",
        "ed25519", "chacha20-poly1305", "x25519"
    };
    int all = 1;
    for (u32 i = 0; i < sizeof prims / sizeof prims[0]; i++){
        setenv("ALECTO_SELFTEST_BREAK", prims[i], 1);
        bad = NULL;
        rc = a_crypto_selftest(&bad);
        if (rc != A_ERR_CORRUPT || !bad || strcmp(bad, prims[i]) != 0)
            all = 0;
    }
    unsetenv("ALECTO_SELFTEST_BREAK");
    CHECK("selftest injection: all 7 primitives fail + name themselves",
          all);
    bad = NULL;
    rc = a_crypto_selftest(&bad);
    CHECK("selftest clean again after unset", rc == A_OK && bad == NULL);

    /* the single-source law, stated as a working check: the shared
     * constants ARE the vectors — hashing the shared message constant
     * must reproduce the shared digest constant (a typo in either
     * fails here AND at daemon boot, the same bytes). The structural
     * half is the include itself: this battery and the boot test read
     * the same macros — drift is a compile error, not a runtime risk. */
    {
        u8 got[32], want2[32];
        a_sha256(A_KAT_SHA_TWO_BLOCK_MSG, 56, got);
        unhex(A_KAT_SHA_TWO_BLOCK, want2, 32);
        CHECK("selftest single-source: shared constants are the vectors",
              bytes_eq(got, want2, 32));
    }
}

/* =====================================================================
 * 8. RLS policy engine
 * ===================================================================== */

/* reference evaluator over a generated random tree (the soak's ground
 * truth, independent of the parser) */
typedef struct RNode {
    int kind;          /* 0 cmp, 1 and, 2 or, 3 not */
    int op, lk, rk;
    u64 lv, rv;
    struct RNode *l, *r;
} RNode;
enum { R_KEY = 0, R_VAL, R_UID, R_TEN, R_ROLE, R_LIT };

static const char* R_OPND[5] =
    {"key", "val", "auth.uid()", "auth.tenant_id()", "auth.role()"};
static const char* R_OP[7] = {"", "=", "!=", "<", "<=", ">", ">="};

static int ref_eval(const RNode* n, const ARlsClaims* c, u64 k, u64 v){
    switch (n->kind){
    case 0: {
        u64 a, b;
        if (n->lk == R_LIT) a = n->lv;
        else if (n->lk == R_KEY) a = k;
        else if (n->lk == R_VAL) a = v;
        else if (!c) return 0;
        else a = n->lk == R_UID ? c->uid
              : n->lk == R_TEN ? c->tenant_id : (u64)c->role;
        if (n->rk == R_LIT) b = n->rv;
        else if (n->rk == R_KEY) b = k;
        else if (n->rk == R_VAL) b = v;
        else if (!c) return 0;
        else b = n->rk == R_UID ? c->uid
              : n->rk == R_TEN ? c->tenant_id : (u64)c->role;
        switch (n->op){
        case 1: return a == b; case 2: return a != b;
        case 3: return a <  b; case 4: return a <= b;
        case 5: return a >  b; default: return a >= b;
        }
    }
    case 1: return ref_eval(n->l, c, k, v) && ref_eval(n->r, c, k, v);
    case 2: return ref_eval(n->l, c, k, v) || ref_eval(n->r, c, k, v);
    default: return !ref_eval(n->l, c, k, v);
    }
}

static RNode* rnode_gen(ARng* rng, int depth){
    RNode* n = (RNode*)calloc(1, sizeof *n);
    int roll = (int)a_rng_below32(rng, 10);
    if (depth <= 0 || roll < 4){
        n->kind = 0;
        n->op = 1 + (int)a_rng_below32(rng, 6);
        if (a_rng_below32(rng, 2)){ n->lk = R_LIT; n->lv = a_rng_next(rng) % 100; }
        else n->lk = (int)a_rng_below32(rng, 5);
        if (a_rng_below32(rng, 2)){ n->rk = R_LIT; n->rv = a_rng_next(rng) % 100; }
        else n->rk = (int)a_rng_below32(rng, 5);
    } else if (roll < 7){
        n->kind = 3;
        n->l = rnode_gen(rng, depth - 1);
    } else {
        n->kind = (roll < 9) ? 1 : 2;
        n->l = rnode_gen(rng, depth - 1);
        n->r = rnode_gen(rng, depth - 1);
    }
    return n;
}

static void rnode_free(RNode* n){
    if (!n) return;
    rnode_free(n->l);
    rnode_free(n->r);
    free(n);
}

/* minimal-parens rendering: parentheses only where precedence and
 * left-associativity require them, so the soak exercises the parser's
 * precedence handling for real */
static int rprec(int kind){ return kind == 0 ? 4 : kind == 3 ? 3 : kind == 1 ? 2 : 1; }

static void rnode_render(const RNode* n, char* out, size_t* at, int minimal){
    char tmp[1024];
    size_t ta;
    switch (n->kind){
    case 0:
        if (n->lk == R_LIT)
            *at += (size_t)snprintf(out + *at, 40, "%llu", (unsigned long long)n->lv);
        else *at += (size_t)snprintf(out + *at, 32, "%s", R_OPND[n->lk]);
        *at += (size_t)snprintf(out + *at, 8, " %s ", R_OP[n->op]);
        if (n->rk == R_LIT)
            *at += (size_t)snprintf(out + *at, 40, "%llu", (unsigned long long)n->rv);
        else *at += (size_t)snprintf(out + *at, 32, "%s", R_OPND[n->rk]);
        break;
    case 3:
        *at += (size_t)snprintf(out + *at, 8, "NOT ");
        ta = 0;
        rnode_render(n->l, tmp, &ta, minimal);
        if (n->l->kind == 1 || n->l->kind == 2){
            out[(*at)++] = '(';
            memcpy(out + *at, tmp, ta); *at += ta;
            out[(*at)++] = ')';
        } else {
            memcpy(out + *at, tmp, ta); *at += ta;
        }
        break;
    default: {
        int need_l, need_r;
        if (minimal){
            need_l = rprec(n->l->kind) < rprec(n->kind);
            need_r = rprec(n->r->kind) < rprec(n->kind) ||
                     rprec(n->r->kind) == rprec(n->kind);
        } else {
            need_l = n->l->kind != 0;
            need_r = n->r->kind != 0;
        }
        if (need_l) out[(*at)++] = '(';
        ta = 0; rnode_render(n->l, tmp, &ta, minimal);
        memcpy(out + *at, tmp, ta); *at += ta;
        if (need_l) out[(*at)++] = ')';
        *at += (size_t)snprintf(out + *at, 8, n->kind == 1 ? " AND " : " OR ");
        if (need_r) out[(*at)++] = '(';
        ta = 0; rnode_render(n->r, tmp, &ta, minimal);
        memcpy(out + *at, tmp, ta); *at += ta;
        if (need_r) out[(*at)++] = ')';
        break;
    }
    }
}

static void test_rls(ARng* rng){
    ARlsPolicy* p;
    ARlsClaims c = { 7, 42, 3, 0 };
    int allow = -1;
    int all;

    /* the header's example: tenant rows admitted, others denied */
    CHECK("rls parse tenant=key",
          a_rls_parse("auth.tenant_id() = key", &p) == A_OK);
    CHECK("rls eval admits matching row",
          a_rls_eval(p, &c, 42, 0, &allow) == A_OK && allow == 1);
    CHECK("rls eval denies other row",
          a_rls_eval(p, &c, 43, 0, &allow) == A_OK && allow == 0);
    a_rls_free(p);

    CHECK("rls parse compound example",
          a_rls_parse("auth.tenant_id() = key AND NOT (auth.role() = 99)", &p) == A_OK);
    CHECK("rls compound admits",
          a_rls_eval(p, &c, 42, 5, &allow) == A_OK && allow == 1);
    c.role = 99;
    CHECK("rls compound denies role 99",
          a_rls_eval(p, &c, 42, 5, &allow) == A_OK && allow == 0);
    c.role = 3;
    a_rls_free(p);

    /* precedence: AND binds tighter than OR; NOT tighter than AND */
    CHECK("rls parse precedence 1",
          a_rls_parse("key = 1 OR key = 2 AND val = 3", &p) == A_OK);
    CHECK("rls precedence: k=1 wins OR",
          a_rls_eval(p, &c, 1, 9, &allow) == A_OK && allow == 1);
    CHECK("rls precedence: AND branch taken",
          a_rls_eval(p, &c, 2, 3, &allow) == A_OK && allow == 1);
    CHECK("rls precedence: no branch",
          a_rls_eval(p, &c, 2, 4, &allow) == A_OK && allow == 0);
    a_rls_free(p);
    CHECK("rls parse precedence 2",
          a_rls_parse("NOT key = 1 AND val = 2", &p) == A_OK);
    CHECK("rls precedence: (NOT k=1) AND v=2",
          a_rls_eval(p, &c, 5, 2, &allow) == A_OK && allow == 1);
    CHECK("rls precedence: NOT binds on comparison only",
          a_rls_eval(p, &c, 1, 2, &allow) == A_OK && allow == 0);
    CHECK("rls precedence: right side still required",
          a_rls_eval(p, &c, 5, 3, &allow) == A_OK && allow == 0);
    a_rls_free(p);

    /* all six comparators around boundary values */
    CHECK("rls parse six comparators",
          a_rls_parse("key = 5 AND key != 4 AND key < 6 AND key <= 5"
                      " AND key > 4 AND key >= 5", &p) == A_OK);
    CHECK("rls six comparators true case",
          a_rls_eval(p, &c, 5, 0, &allow) == A_OK && allow == 1);
    a_rls_free(p);
    CHECK("rls parse six comparators (false case)",
          a_rls_parse("key = 5 AND key != 5", &p) == A_OK);
    CHECK("rls six comparators false case",
          a_rls_eval(p, &c, 5, 0, &allow) == A_OK && allow == 0);
    a_rls_free(p);

    /* case-insensitive keywords, whitespace, literal on either side */
    CHECK("rls parse case/spacing/literal-lhs",
          a_rls_parse("  KeY=5 aNd 3 <= VaL oR 5 = 5 ", &p) == A_OK);
    CHECK("rls case-insensitive eval",
          a_rls_eval(p, &c, 5, 3, &allow) == A_OK && allow == 1);
    a_rls_free(p);

    /* uid/role operands */
    CHECK("rls parse claims",
          a_rls_parse("auth.uid() = 7 AND auth.role() >= 3", &p) == A_OK);
    CHECK("rls claims eval",
          a_rls_eval(p, &c, 0, 0, &allow) == A_OK && allow == 1);
    a_rls_free(p);

    /* errors */
    CHECK("rls unknown operand corrupt",
          a_rls_parse("foo = 1", &p) == A_ERR_CORRUPT);
    CHECK("rls unknown auth fn corrupt",
          a_rls_parse("auth.nope() = 1", &p) == A_ERR_CORRUPT);
    CHECK("rls empty corrupt", a_rls_parse("", &p) == A_ERR_CORRUPT);
    CHECK("rls trailing garbage corrupt",
          a_rls_parse("key = 1 junk", &p) == A_ERR_CORRUPT);
    CHECK("rls literal overflow corrupt",
          a_rls_parse("99999999999999999999999 = 1", &p) == A_ERR_CORRUPT);
    CHECK("rls missing operand corrupt",
          a_rls_parse("key =", &p) == A_ERR_CORRUPT);
    CHECK("rls double equals corrupt",
          a_rls_parse("key == 1", &p) == A_ERR_CORRUPT);
    CHECK("rls bare NOT corrupt", a_rls_parse("NOT", &p) == A_ERR_CORRUPT);
    CHECK("rls unclosed paren corrupt",
          a_rls_parse("(key = 1", &p) == A_ERR_CORRUPT);
    CHECK("rls null expr corrupt", a_rls_parse(NULL, &p) == A_ERR_CORRUPT);

    /* u64 extremes */
    CHECK("rls parse u64 max literal",
          a_rls_parse("key = 18446744073709551615", &p) == A_OK);
    CHECK("rls u64 max literal matches",
          a_rls_eval(p, &c, A_U64_MAX, 0, &allow) == A_OK && allow == 1);
    a_rls_free(p);

    /* opmask: wave-1 policies cover all four operations */
    CHECK("rls opmask covers all ops",
          a_rls_parse("key = 1", &p) == A_OK && a_rls_opmask(p) == A_RLS_ALL);
    a_rls_free(p);
    CHECK("rls opmask NULL is none", a_rls_opmask(NULL) == A_RLS_NONE);

    /* encode/decode roundtrip and tokens */
    {
        u8 buf[512], buf2[512], tok[512];
        u32 n1, n2, tlen;
        ARlsPolicy* q;
        CHECK("rls parse for encode",
              a_rls_parse("auth.tenant_id() = key AND NOT (auth.role() = 99"
                          " OR val < 10)", &p) == A_OK);
        n1 = a_rls_encode(p, buf, sizeof buf);
        CHECK("rls encode returns length", n1 > 1);
        CHECK("rls decode roundtrip", a_rls_decode(buf, n1, &q) == A_OK);
        n2 = a_rls_encode(q, buf2, sizeof buf2);
        CHECK("rls re-encode identical", n1 == n2 && bytes_eq(buf, buf2, n1));
        CHECK("rls tokens match blob body",
              a_rls_tokens(q, tok, sizeof tok, &tlen) == A_OK &&
              tlen == n1 - 1 && bytes_eq(tok, buf + 1, tlen));
        /* capacity errors */
        CHECK("rls encode cap too small", a_rls_encode(p, buf2, n1 - 1) == 0);
        CHECK("rls tokens cap too small",
              a_rls_tokens(p, tok, tlen - 1, &tlen) == A_ERR_TOOBIG);
        /* eval equivalence across the roundtrip */
        all = 1;
        for (int i = 0; i < 200; i++){
            ARlsClaims cc = { a_rng_next(rng), a_rng_next(rng) % 500,
                              (u32)(a_rng_next(rng) % 500), 0 };
            int a1 = -1, a2 = -1;
            u64 k = a_rng_next(rng), v = a_rng_next(rng);
            a_rls_eval(p, &cc, k, v, &a1);
            a_rls_eval(q, &cc, k, v, &a2);
            if (a1 != a2) all = 0;
        }
        CHECK("rls eval stable across encode/decode", all);
        a_rls_free(q);
        a_rls_free(p);

        /* decode rejects malformed blobs */
        CHECK("rls decode empty corrupt", a_rls_decode(buf, 0, &q) == A_ERR_CORRUPT);
        buf[0] = 0x02;
        CHECK("rls decode bad version", a_rls_decode(buf, n1, &q) == A_ERR_CORRUPT);
        buf[0] = 0x01;
        { u8 bad1[4] = {1, 0xff};       /* unknown opcode */
          CHECK("rls decode unknown opcode",
                a_rls_decode(bad1, 2, &q) == A_ERR_CORRUPT); }
        { u8 bad2[8] = {1, 0x10};       /* AND underflow */
          CHECK("rls decode stack underflow",
                a_rls_decode(bad2, 2, &q) == A_ERR_CORRUPT); }
        { u8 bad3[8] = {1, 0x01, 0, 0, 0x10};  /* two pushes, one pop, leftover */
          CHECK("rls decode leftover stack",
                a_rls_decode(bad3, 5, &q) == A_ERR_CORRUPT); }
        { u8 bad4[8] = {1, 0x01, 0, 0, 5, 0, 0, 0};  /* truncated literal */
          CHECK("rls decode truncated literal",
                a_rls_decode(bad4, 5, &q) == A_ERR_CORRUPT); }
    }

    /* NULL claims: claim comparisons deny; claim-free policies still work */
    CHECK("rls parse claim-free",
          a_rls_parse("key = 1 OR val = 2", &p) == A_OK);
    CHECK("rls claim-free eval with NULL claims",
          a_rls_eval(p, NULL, 1, 9, &allow) == A_OK && allow == 1);
    a_rls_free(p);
    CHECK("rls parse claim-using",
          a_rls_parse("auth.uid() = 1", &p) == A_OK);
    CHECK("rls claim comparison denies with NULL claims",
          a_rls_eval(p, NULL, 1, 1, &allow) == A_OK && allow == 0);
    a_rls_free(p);

    /* property soak: 10k seeded random policies; the parser must agree
     * with the generator's reference tree on every evaluation, across
     * encode/decode roundtrips and the NULL-claims path */
    {
        char expr[2048];
        int mism = 0;
        for (int t = 0; t < 10000; t++){
            RNode* tree = rnode_gen(rng, 5);
            int minimal = (int)a_rng_below32(rng, 2);
            size_t at = 0;
            rnode_render(tree, expr, &at, minimal);
            expr[at] = 0;
            if (a_rls_parse(expr, &p) != A_OK){
                printf("  rls soak: PARSE FAIL: %s\n", expr);
                mism++;
                rnode_free(tree);
                continue;
            }
            for (int e = 0; e < 3; e++){
                ARlsClaims cc = { a_rng_next(rng) % 120,
                                  a_rng_next(rng) % 120,
                                  (u32)(a_rng_next(rng) % 120), 0 };
                u64 k = a_rng_next(rng) % 120, v = a_rng_next(rng) % 120;
                int ref = ref_eval(tree, &cc, k, v);
                int got = -1, got2 = -1, refn, gotn = -1;
                u8 buf[1024];
                u32 nb;
                ARlsPolicy* q = NULL;
                if (a_rls_eval(p, &cc, k, v, &got) != A_OK || got != ref) mism++;
                nb = a_rls_encode(p, buf, sizeof buf);
                if (nb == 0 || a_rls_decode(buf, nb, &q) != A_OK) mism++;
                else {
                    if (a_rls_eval(q, &cc, k, v, &got2) != A_OK || got2 != ref)
                        mism++;
                    a_rls_free(q);
                }
                refn = ref_eval(tree, NULL, k, v);
                if (a_rls_eval(p, NULL, k, v, &gotn) != A_OK || gotn != refn)
                    mism++;
            }
            a_rls_free(p);
            rnode_free(tree);
        }
        CHECK("rls 10k-policy property soak (parse+eval+roundtrip)", mism == 0);
    }
}

/* ===================================================================== */

int main(int argc, char** argv){
    u64 seed = (argc > 1) ? strtoull(argv[1], NULL, 10) : 1;
    ARng* rng = (ARng*)malloc(sizeof *rng);
    *rng = a_rng_seed(seed, 0x5EEDCA11);

    test_sha256(rng);
    test_hmac(rng);
    test_pbkdf2();
    test_aead(rng);
    test_ed25519(rng);
    test_x25519(rng);
    test_scram();
    test_ct(rng);
    test_selftest();
    test_rls(rng);

    free(rng);
    printf("test_crypto_rls: %d/%d passed\n", passed, total);
    return fails ? 1 : 0;
}

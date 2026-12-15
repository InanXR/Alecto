/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* crypto_selftest.c — the power-on crypto self-test (0.0.2 w-sec item 73).
 *
 * FIPS-style known-answer tests for every primitive the daemon leans
 * on, run at boot BEFORE anything is served: a broken build, a broken
 * compiler, or a broken CPU = refuse to serve, cataloged (E0018's
 * class — the corrupt row), never a silently-wrong cipher. The vector
 * set is include/crypto_kat.h — the SAME single source the battery
 * (tests/test_crypto_rls.c) checks against: the boot test and the
 * battery cannot drift.
 *
 * The subset is the FAST KAT spine (every primitive, official
 * vectors, total cost under ~5ms on this class of hardware): SHA-256,
 * HMAC, PBKDF2, the SCRAM chain, Ed25519 sign/verify, ChaCha20-
 * Poly1305, X25519. The battery additionally runs the heavy legs
 * (10^6-'a' streaming, c=4096 PBKDF2, the seeded roundtrips, the
 * negative cases) — boot proves correctness of the primitive, the
 * battery proves the edges.
 *
 * ALECTO_SELFTEST_BREAK=<primitive>: the TEST-AXIS injection knob —
 * forces the named primitive's KAT to fail so the refusal path itself
 * is provable (test_crypto_rls arms it; the daemon's boot line and
 * exit are the surfaces). Unset/unknown = no injection (release
 * behavior byte-identical).
 *
 * Fail-closed law: on the first mismatch the function names the
 * primitive and returns A_ERR_CORRUPT — no primitive after the
 * failure is skipped silently, but no failure is hidden either. */
#include "crypto.h"
#include "crypto_kat.h"
#include <string.h>
#include <stdio.h>

static void kat_unhex(const char* h, u8* out, size_t n){
    for (size_t i = 0; i < n; i++){
        unsigned v;
        sscanf(h + 2*i, "%2x", &v);
        out[i] = (u8)v;
    }
}

static int kat_eq(const u8* got, const char* want_hex, size_t n){
    u8 want[64];
    if (n > sizeof want) return 0;
    kat_unhex(want_hex, want, n);
    return a_ct_equal(got, want, n);
}

/* the primitive names, in check order (the injection knob's keys) */
#define K_SHA256    "sha256"
#define K_HMAC      "hmac-sha256"
#define K_PBKDF2    "pbkdf2"
#define K_SCRAM     "scram-sha256"
#define K_ED25519   "ed25519"
#define K_AEAD      "chacha20-poly1305"
#define K_X25519    "x25519"

static int broken(const char* prim){
    const char* want = getenv("ALECTO_SELFTEST_BREAK");
    return want && strcmp(want, prim) == 0;
}

int a_crypto_selftest(const char** fail_out){
    u8 out[64];
    int rc = A_ERR_CORRUPT;

    /* ---- SHA-256 ---- */
    {
        a_sha256("abc", 3, out);
        if (broken(K_SHA256) || !kat_eq(out, A_KAT_SHA_ABC, 32))
            goto fail_sha;
        a_sha256("", 0, out);
        if (!kat_eq(out, A_KAT_SHA_EMPTY, 32)) goto fail_sha;
        a_sha256(A_KAT_SHA_TWO_BLOCK_MSG, 56, out);
        if (!kat_eq(out, A_KAT_SHA_TWO_BLOCK, 32)) goto fail_sha;
    }

    /* ---- HMAC-SHA-256 ---- */
    {
        u8 key[20];
        kat_unhex(A_KAT_HMAC_TC1_KEY, key, 20);
        a_hmac_sha256(key, 20, "Hi There", 8, out);
        if (broken(K_HMAC) || !kat_eq(out, A_KAT_HMAC_TC1_OUT, 32))
            goto fail_hmac;
        a_hmac_sha256((const u8*)A_KAT_HMAC_TC2_KEY, 4,
                      A_KAT_HMAC_TC2_MSG, 28, out);
        if (!kat_eq(out, A_KAT_HMAC_TC2_OUT, 32)) goto fail_hmac;
    }

    /* ---- PBKDF2-HMAC-SHA-256 ---- */
    {
        a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                        1, out, 32);
        if (broken(K_PBKDF2) || !kat_eq(out, A_KAT_PBKDF2_C1, 32))
            goto fail_pbkdf2;
        a_pbkdf2_sha256((const u8*)"password", 8, (const u8*)"salt", 4,
                        4096, out, 32);
        if (!kat_eq(out, A_KAT_PBKDF2_C4096, 32)) goto fail_pbkdf2;
    }

    /* ---- the SCRAM chain (RFC 7677) ---- */
    {
        u8 salt[16], salted[32], ckey[32], stored[32], proof[32];
        kat_unhex(A_KAT_SCRAM_SALT, salt, 16);
        a_scram_salted_password((const u8*)"pencil", 6, salt, 4096, salted);
        if (broken(K_SCRAM) || !kat_eq(salted, A_KAT_SCRAM_SALTED, 32))
            goto fail_scram;
        a_scram_client_key(salted, ckey);
        if (!kat_eq(ckey, A_KAT_SCRAM_CKEY, 32)) goto fail_scram;
        a_scram_stored_key(ckey, stored);
        if (!kat_eq(stored, A_KAT_SCRAM_STORED, 32)) goto fail_scram;
        a_scram_client_proof(ckey, A_KAT_SCRAM_AUTH_MSG,
                             strlen(A_KAT_SCRAM_AUTH_MSG), proof);
        if (!kat_eq(proof, A_KAT_SCRAM_PROOF, 32)) goto fail_scram;
    }

    /* ---- Ed25519 (RFC 8032 7.1 TEST 1: keypair, sign, verify) ---- */
    {
        u8 seed[32], pub[32], pub2[32], sig[64];
        kat_unhex(A_KAT_ED_SEED, seed, 32);
        kat_unhex(A_KAT_ED_PUB, pub, 32);
        kat_unhex(A_KAT_ED_SIG, sig, 64);
        if (broken(K_ED25519) ||
            a_ed25519_keypair(seed, pub2) != A_OK ||
            memcmp(pub2, pub, 32) != 0)
            goto fail_ed;
        if (a_ed25519_sign(seed, pub, "", 0, out) != A_OK ||
            memcmp(out, sig, 64) != 0)
            goto fail_ed;
        if (a_ed25519_verify(pub, "", 0, sig) != A_OK) goto fail_ed;
    }

    /* ---- ChaCha20-Poly1305 (RFC 8439 2.8.2) ---- */
    {
        u8 key[32], nonce[12], aad[12], ct_exp[114], tag_exp[16];
        u8 ct[128], tag[16], back[128];
        size_t ptlen = strlen(A_KAT_AEAD_PT);
        kat_unhex(A_KAT_AEAD_KEY, key, 32);
        kat_unhex(A_KAT_AEAD_NONCE, nonce, 12);
        kat_unhex(A_KAT_AEAD_AAD, aad, 12);
        if (broken(K_AEAD) ||
            a_chacha20_poly1305_seal(key, nonce, aad, 12,
                                     (const u8*)A_KAT_AEAD_PT, ptlen,
                                     ct, tag) != A_OK)
            goto fail_aead;
        kat_unhex(A_KAT_AEAD_CT, ct_exp, 114);
        kat_unhex(A_KAT_AEAD_TAG, tag_exp, 16);
        if (memcmp(ct, ct_exp, 114) != 0 || memcmp(tag, tag_exp, 16) != 0)
            goto fail_aead;
        if (a_chacha20_poly1305_open(key, nonce, aad, 12,
                                     ct_exp, 114, tag_exp, back) != A_OK
            || memcmp(back, A_KAT_AEAD_PT, ptlen) != 0)
            goto fail_aead;
    }

    /* ---- X25519 (RFC 7748 5.2 + 6.1) ---- */
    {
        u8 sc[32], u[32];
        kat_unhex(A_KAT_X_SCALAR, sc, 32);
        kat_unhex(A_KAT_X_U, u, 32);
        if (broken(K_X25519) || a_x25519(sc, u, out) != A_OK ||
            !kat_eq(out, A_KAT_X_OUT, 32))
            goto fail_x;
        {
            u8 ask[32], apk[32], bsk[32], bpk[32], k1[32], k2[32];
            kat_unhex(A_KAT_X_ALICE_SK, ask, 32);
            kat_unhex(A_KAT_X_BOB_SK, bsk, 32);
            kat_unhex(A_KAT_X_BOB_PK, bpk, 32);
            if (a_x25519_public(ask, apk) != A_OK ||
                memcmp(apk, bpk, 32) == 0)   /* sanity: distinct pubs */
                goto fail_x;
            if (a_x25519(ask, bpk, k1) != A_OK ||
                a_x25519(bsk, apk, k2) != A_OK ||
                memcmp(k1, k2, 32) != 0 ||
                !kat_eq(k1, A_KAT_X_SHARED, 32))
                goto fail_x;
        }
    }

    return A_OK;

fail_sha:   rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_SHA256;   return rc;
fail_hmac:  rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_HMAC;     return rc;
fail_pbkdf2: rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_PBKDF2; return rc;
fail_scram: rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_SCRAM;   return rc;
fail_ed:    rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_ED25519; return rc;
fail_aead:  rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_AEAD;    return rc;
fail_x:     rc = A_ERR_CORRUPT; if (fail_out) *fail_out = K_X25519;   return rc;
}

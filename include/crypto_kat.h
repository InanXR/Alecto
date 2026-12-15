/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CRYPTO_KAT_H
#define A_CRYPTO_KAT_H
#include "alecto.h"

/* The frozen KAT vector set — ONE source, TWO consumers (the law of
 * plan 0.0.2 w-sec item 73: "vectors identical to test_crypto_rls
 * (single source)"):
 *   - tests/test_crypto_rls.c: the full battery (every vector plus
 *     the seeded sweeps and edge cases).
 *   - src/util/crypto_selftest.c: the power-on self-test alectod runs
 *     at boot — the fast KAT subset, the same bytes.
 *
 * Provenance per family (the RFC/FIPS sections are in each block);
 * these are the OFFICIAL vectors, transcribed exactly. */

/* ---- SHA-256 (FIPS 180-4 examples) ---- */
#define A_KAT_SHA_ABC \
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#define A_KAT_SHA_EMPTY \
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define A_KAT_SHA_TWO_BLOCK \
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
#define A_KAT_SHA_TWO_BLOCK_MSG \
    "abc" "dbcde" "cdef" "defg" "efgh" "fghi" "ghij" "hijk" \
    "ijkl" "jklm" "klmn" "lmno" "mnop" "nopq"

/* ---- HMAC-SHA-256 (RFC 4231 test cases 1, 2) ---- */
#define A_KAT_HMAC_TC1_KEY   "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
#define A_KAT_HMAC_TC1_OUT \
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
#define A_KAT_HMAC_TC2_KEY   "Jefe"
#define A_KAT_HMAC_TC2_MSG  "what do ya want for nothing?"
#define A_KAT_HMAC_TC2_OUT \
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

/* ---- PBKDF2-HMAC-SHA-256 (RFC 8018 A.4-style) ---- */
#define A_KAT_PBKDF2_C1 \
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
#define A_KAT_PBKDF2_C4096 \
    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"

/* ---- ChaCha20-Poly1305 AEAD (RFC 8439 section 2.8.2) ---- */
#define A_KAT_AEAD_KEY \
    "808182838485868788898a8b8c8d8e8f" \
    "909192939495969798999a9b9c9d9e9f"
#define A_KAT_AEAD_NONCE "070000004041424344454647"
#define A_KAT_AEAD_AAD   "50515253c0c1c2c3c4c5c6c7"
#define A_KAT_AEAD_PT \
    "Ladies and Gentlemen of the class of '99: If I could offer you " \
    "only one tip for the future, sunscreen would be it."
#define A_KAT_AEAD_CT \
    "d31a8d34648e60db7b86afbc53ef7ec2" \
    "a4aded51296e08fea9e2b5a736ee62d6" \
    "3dbea45e8ca9671282fafb69da92728b" \
    "1a71de0a9e060b2905d6a5b67ecd3b36" \
    "92ddbd7f2d778b8c9803aee328091b58" \
    "fab324e4fad675945585808b4831d7bc" \
    "3ff4def08e4b7a9de576d26586cec64b" \
    "6116"
#define A_KAT_AEAD_TAG "1ae10b594f09e26a7e902ecbd0600691"

/* ---- Ed25519 (RFC 8032 section 7.1 TEST 1) ---- */
#define A_KAT_ED_SEED \
    "9d61b19deffd5a60ba844af492ec2cc4" \
    "4449c5697b326919703bac031cae7f60"
#define A_KAT_ED_PUB \
    "d75a980182b10ab7d54bfed3c964073a" \
    "0ee172f3daa62325af021a68f707511a"
#define A_KAT_ED_MSG  ""
#define A_KAT_ED_SIG \
    "e5564300c360ac729086e2cc806e828a" \
    "84877f1eb8e5d974d873e06522490155" \
    "5fb8821590a33bacc61e39701cf9b46b" \
    "d25bf5f0595bbe24655141438e7a100b"

/* ---- X25519 (RFC 7748 section 5.2 vector 1 + section 6.1) ---- */
#define A_KAT_X_SCALAR \
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
#define A_KAT_X_U \
    "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
#define A_KAT_X_OUT \
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
#define A_KAT_X_ALICE_SK \
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
#define A_KAT_X_ALICE_PK \
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
#define A_KAT_X_BOB_SK \
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
#define A_KAT_X_BOB_PK \
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
#define A_KAT_X_SHARED \
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

/* ---- SCRAM-SHA-256 (RFC 7677 section 3 example) ---- */
#define A_KAT_SCRAM_SALT  "5b6d99689d12358eeca04b141236fa81"
#define A_KAT_SCRAM_SALTED \
    "c4a49510323ab4f952cac1fa99441939" \
    "e78ea74d6be81ddf7096e87513dc615d"
#define A_KAT_SCRAM_CKEY \
    "a60fc923d67e8644a92d16b96eda5ef4" \
    "656b0c725c484374be25535576996e8b"
#define A_KAT_SCRAM_STORED \
    "586e5df283e6dceb5c3e791d8b8528ec" \
    "191e664045ce971792e2e6b5bb13e2a6"
#define A_KAT_SCRAM_AUTH_MSG \
    "n=user,r=rOprNGfwEbeRWgbNEkqO," \
    "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," \
    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096," \
    "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
#define A_KAT_SCRAM_PROOF \
    "747cdb65aa56224e2352137e52d7bdcad6a0f738df30782caa69a2cfb0277554"

#endif

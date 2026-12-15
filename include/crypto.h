/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CRYPTO_H
#define A_CRYPTO_H
#include "alecto.h"

/* Zero-dependency cryptography. Constant-time implementations for all
 * secret-dependent operations; every primitive verified against the
 * official RFC/NIST test vectors in tests/test_crypto_rls.c. */

/* ---- SHA-256 (FIPS 180-4) ---- */
typedef struct ASha256 { u32 h[8]; u64 len; u8 buf[64]; u32 buflen; } ASha256;
void a_sha256_init(ASha256*);
void a_sha256_update(ASha256*, const void* data, size_t len);
void a_sha256_final(ASha256*, u8 out[32]);
void a_sha256(const void* data, size_t len, u8 out[32]);

/* ---- HMAC-SHA-256 (RFC 2104) ---- */
void a_hmac_sha256(const u8* key, size_t keylen,
                   const void* msg, size_t msglen, u8 out[32]);
/* streaming variant */
typedef struct AHmac { ASha256 inner, outer; } AHmac;
void a_hmac_init(AHmac*, const u8* key, size_t keylen);
void a_hmac_update(AHmac*, const void* data, size_t len);
void a_hmac_final(AHmac*, u8 out[32]);

/* ---- PBKDF2-HMAC-SHA-256 (RFC 8018) ---- */
void a_pbkdf2_sha256(const u8* pass, size_t passlen,
                     const u8* salt, size_t saltlen,
                     u32 iterations, u8* out, size_t outlen);

/* ---- SCRAM-SHA-256 helpers (RFC 7677) ---- */
/* Chain per RFC 5802 §3 (normative for SCRAM):
 *   SaltedPassword = PBKDF2(password, salt, i)
 *   ClientKey  = HMAC(SaltedPassword, "Client Key")
 *   StoredKey   = H(ClientKey)
 *   ServerKey   = HMAC(SaltedPassword, "Server Key")
 *   ClientProof = ClientKey XOR HMAC(StoredKey, AuthMessage)
 *   server check: H(ClientProof XOR HMAC(StoredKey, AuthMessage)) == StoredKey
 *   ServerSig  = HMAC(ServerKey, AuthMessage)   */
void a_scram_salted_password(const u8* pass, size_t passlen,
                             const u8 salt[16], u32 iters, u8 salted[32]);
void a_scram_client_key(const u8 salted[32], u8 client_key[32]);
void a_scram_stored_key(const u8 client_key[32], u8 stored_key[32]);
/* input is the SaltedPassword (RFC 5802 §3: ServerKey is keyed by
 * SaltedPassword, NOT by StoredKey — corrected after 1C proved the
 * wrong chain cannot reproduce the RFC 7677 §3 example's v= value) */
void a_scram_server_key(const u8 salted[32], u8 server_key[32]);
/* client proof = ClientKey XOR H(AuthMessage); server verifies
 * H(ClientSig) == StoredKey where ClientSig = XOR(proof, ClientKey) */
void a_scram_client_proof(const u8 client_key[32], const char* auth_msg,
                          size_t msglen, u8 proof[32]);
int  a_scram_server_verify(const u8 stored_key[32], const u8 proof[32],
                           const char* auth_msg, size_t msglen);
/* server-final signature check for the client */
int  a_scram_client_verify_server_sig(const u8 salted[32],
                                      const char* auth_msg, size_t msglen,
                                      const u8 server_sig[32]);

/* ---- Ed25519 (RFC 8032) ---- */
int a_ed25519_keypair(const u8 seed[32], u8 pub[32]);   /* A_OK / A_ERR_CORRUPT */
int a_ed25519_sign(const u8 seed[32], const u8 pub[32],
                   const void* msg, size_t len, u8 sig[64]);
int a_ed25519_verify(const u8 pub[32], const void* msg, size_t len,
                     const u8 sig[64]);   /* A_OK / A_ERR_CORRUPT */

/* ---- X25519 (RFC 7748 section 5) — 0.0.2 w-sec item 65 ----
 * scalar multiplication on curve25519's Montgomery form; the field
 * arithmetic is shared with Ed25519 (the birational twin curve).
 * A_OK, or A_ERR_CORRUPT on the all-zero output — the small-order
 * input refusal the Noise framework's DH functions require (RFC 7748
 * section 6.1's MAY, promoted to MUST by Noise section 4). */
int a_x25519(const u8 scalar[32], const u8 u_in[32], u8 out[32]);
/* public key = X25519(scalar, 9) — the section 6.1 base point */
int a_x25519_public(const u8 scalar[32], u8 pub[32]);

/* ---- ChaCha20-Poly1305 AEAD (RFC 8439) ---- */
int a_chacha20_poly1305_seal(const u8 key[32], const u8 nonce[12],
                            const u8* aad, size_t aadlen,
                            const u8* plaintext, size_t len,
                            u8* ciphertext, u8 tag[16]);
int a_chacha20_poly1305_open(const u8 key[32], const u8 nonce[12],
                            const u8* aad, size_t aadlen,
                            const u8* ciphertext, size_t len,
                            const u8 tag[16], u8* plaintext);

/* ---- constant-time utilities ---- */
int  a_ct_equal(const void* a, const void* b, size_t n);   /* 1 == equal */
void a_ct_zero(void* p, size_t n);                        /* not optimized away */

/* ---- 0.0.2 w-sec item 73: the power-on self-test ----
 * Every primitive's KAT (the single-source vector set in
 * crypto_kat.h — the same bytes the battery checks). A_OK, or
 * A_ERR_CORRUPT with *fail_out naming the broken primitive. The
 * daemon runs it at boot and REFUSES TO SERVE on failure (the
 * cataloged refusal); ALECTO_SELFTEST_BREAK=<primitive> is the
 * test-axis injection knob that makes the refusal itself provable. */
int  a_crypto_selftest(const char** fail_out);

#endif

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_NOISE_H
#define A_NOISE_H
#include "alecto.h"

/* The Noise Protocol Framework (rev 34) — 0.0.2 w-sec item 65.
 *
 * Zero-dependency Noise_ik and Noise_XX as Noise_ik_25519_ChaChaPoly_
 * SHA256 / Noise_XX_25519_ChaChaPoly_SHA256: every component primitive
 * is the in-tree, RFC-vector-tested set (X25519 on the shared curve
 * field, ChaCha20-Poly1305 AEAD, SHA-256 + HMAC for the HKDF chain).
 * Hand-rolling Noise is safe where hand-rolling TLS is not (the W-SEC
 * plan's citation: Noise* (IEEE S&P 2022) — formally verified C
 * implementations for all 59 patterns).
 *
 * What this module is NOT: a generic Noise library. It is exactly the
 * two patterns the transport needs, with the frozen decisions spelled
 * out: 0 PSKs, no rekey, no out-of-order payloads, empty prologue in
 * production (the transport passes its own), payloads capped by the
 * caller's buffer, and the DH-failure law: every X25519 refusal (the
 * small-order all-zero output) aborts the handshake LOUDLY — a MITM
 * or a malformed peer fails closed, never a degraded key.
 *
 * The official cacophony vectors (Noise_IK/XX_25519_ChaChaPoly_SHA256,
 * prologue "John Galt") are the battery in tests/test_noise.c — the
 * handshake ciphertexts, the final handshake hash, and all four
 * post-split transport messages must match byte-for-byte.
 */

/* the protocol names, exactly as Noise spells them (rev 34 section
 * 4.1 hashes these exact bytes — uppercase pattern, the corpus's
 * protocol_name fields) */
#define A_NOISE_IK_NAME "Noise_IK_25519_ChaChaPoly_SHA256"
#define A_NOISE_XX_NAME "Noise_XX_25519_ChaChaPoly_SHA256"

/* one AEAD message's overhead: 16-byte Poly1305 tag */
#define A_NOISE_TAG 16

enum {
    A_NOISE_IK = 1,        /* initiator knows the responder's static */
    A_NOISE_XX = 2,        /* statics exchanged in-flight, then verified */
    A_NOISE_INITIATOR = 0,
    A_NOISE_RESPONDER = 1,
};

typedef struct ANoiseCipher {
    u8  k[32];
    u64 n;                 /* the AEAD nonce counter; never reused */
    int has_key;
} ANoiseCipher;

typedef struct ANoise {
    /* the symmetric state: h (hash), ck (chaining key), k/n (cipher) */
    u8  h[32];
    u8  ck[32];
    u8  k[32];
    u64 n;
    int has_key;

    int pattern;           /* A_NOISE_IK / A_NOISE_XX */
    int role;              /* A_NOISE_INITIATOR / A_NOISE_RESPONDER */
    int step;              /* which handshake message is next */

    u8  s[32];             /* own static PRIVATE scalar */
    u8  rs[32];            /* remote static PUBLIC key */
    int has_rs;            /* IK initiator: pinned at init; else learned */
    int rs_verified;       /* XX: rs matched the pinned expectation */
    int premix;            /* IK: the pre-message static still to mix */

    u8  e[32];             /* own ephemeral PRIVATE scalar */
    u8  re[32];            /* peer ephemeral PUBLIC (read from msg) */
    int sent_e;            /* own ephemeral public derived+sent */

    int done;              /* handshake complete; split keys valid */
    ANoiseCipher tx, rx;   /* the Split() session keys (role-relative) */
} ANoise;

/* Initialize(hs, pattern, role, own_static_sk, remote_static_pk).
 * remote_static_pk: IK initiator — REQUIRED (the pinned key; NULL =
 * A_ERR_CORRUPT: IK without the responder's static is a config bug).
 * IK responder / XX either role — NULL until learned or verified. */
int  a_noise_init(ANoise* hs, int pattern, int role,
                  const u8 own_static_sk[32],
                  const u8 remote_static_pk[32]);

/* MixHash(prologue) — the caller's prologue, hashed after the name. */
int  a_noise_prologue(ANoise* hs, const void* prologue, size_t len);

/* seed the own ephemeral scalar (the sim's determinism law: callers
 * draw it; the transport uses the env RNG. Required before the first
 * message whose tokens touch the ephemeral). */
int  a_noise_ephemeral(ANoise* hs, const u8 own_ephemeral_sk[32]);

/* Write the next handshake message into out (capacity cap): the
 * pattern's ephemerals/statics/DHs/mixes in spec order, the payload
 * sealed under the running key. *out_len receives the message length.
 * A_ERR_CORRUPT = DH refusal or state misuse; A_ERR_TOOBIG = cap. */
int  a_noise_write(ANoise* hs,
                   const u8* payload, size_t payload_len,
                   u8* out, size_t cap, size_t* out_len);

/* Read the peer's handshake message: *msg consumed per the pattern;
 * the sealed payload lands in out (*out_len). The same failure law. */
int  a_noise_read(ANoise* hs,
                  const u8* msg, size_t msg_len,
                  u8* out, size_t cap, size_t* out_len);

/* After the last message: the Split() session keys are in hs->tx/rx
 * (role-relative: the initiator's tx = the responder's rx). */
int  a_noise_done(const ANoise* hs);

/* The learned remote static (XX: available after the exchange; IK: the
 * pinned key echoed). The XX verification hook: compare against the
 * pinned expectation — the transport refuses the session on mismatch. */
const u8* a_noise_remote_static(const ANoise* hs);

/* session AEAD: seal/open under tx/rx with the running nonce; the 12-
 * byte nonce is 4 zero bytes || LE64(n) (the Noise convention). The
 * AAD is the caller's (the transport binds its frame header). */
int  a_noise_seal(ANoiseCipher* c, const void* aad, size_t aad_len,
                  const u8* pt, size_t len, u8* ct_and_tag);
int  a_noise_open(ANoiseCipher* c, const void* aad, size_t aad_len,
                  u8* pt, size_t cap, size_t* pt_len,
                  const u8* ct_and_tag, size_t len);

#endif

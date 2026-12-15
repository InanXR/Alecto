/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* noise.c — the Noise Protocol Framework core (0.0.2 w-sec item 65).
 *
 * Noise_ik / Noise_XX as 25519_ChaChaPoly_SHA256, implemented per the
 * framework revision 34 over the in-tree primitives only:
 *   - DH25519:     a_x25519 (crypto.c — shares the Ed25519 field)
 *   - ChaChaPoly:  a_chacha20_poly1305_seal/open (crypto.c, RFC 8439)
 *   - SHA-256 + HMAC: crypto.c; the HKDF is rev 34 section 4.3's
 *     two-output chain (temp = HMAC(ck, ikm); o1 = HMAC(temp, 0x01);
 *     o2 = HMAC(temp, o1 || 0x02)).
 *
 * THE DH-TOKEN LAW (rev 34 section 7.5 — the reading the official
 * cacophony vectors verify, restated per role so the private half is
 * always the side the role owns):
 *   ee: both roles:  DH(e_priv,  re_pub)
 *   es: initiator:    DH(e_priv,  rs_pub)     responder: DH(s_priv, re_pub)
 *   se: initiator:    DH(s_priv,  re_pub)     responder: DH(e_priv, rs_pub)
 *   ss: both roles:  DH(s_priv,  rs_pub)
 *
 * FAIL-CLOSED LAW: every X25519 refusal (small-order input → the
 * all-zero output, crypto.c) aborts the handshake with A_ERR_CORRUPT
 * and no session keys are derived — a MITM or malformed peer fails
 * closed, never degraded (the transport's MITM gate leans on this).
 *
 * Message grammars, hard-coded per (pattern, step) rather than parsed
 * from token strings at runtime: six explicit flows (IK x2, XX x3)
 * read straight off the spec's pattern tables — the vectors debug
 * against code that looks like the spec.
 *
 * All contexts are caller-owned; this file allocates nothing.
 */
#include "noise.h"
#include "crypto.h"
#include <string.h>

/* ---- the symmetric state ---- */

/* h = SHA256(h || data) — MixHash (rev 34 section 5.2). */
static void mix_hash(ANoise* hs, const void* data, size_t len){
    ASha256 s;
    a_sha256_init(&s);
    a_sha256_update(&s, hs->h, 32);
    if (len) a_sha256_update(&s, data, len);
    a_sha256_final(&s, hs->h);
}

/* Noise HKDF, two outputs (rev 34 section 4.3.1). */
static void hkdf2(const u8 ck[32], const void* ikm, size_t ikm_len,
                  u8 o1[32], u8 o2[32]){
    u8 temp[32];
    AHmac h;
    u8 one = 0x01, two = 0x02;
    a_hmac_sha256(ck, 32, ikm, ikm_len, temp);
    a_hmac_sha256(temp, 32, &one, 1, o1);
    a_hmac_init(&h, temp, 32);
    a_hmac_update(&h, o1, 32);
    a_hmac_update(&h, &two, 1);
    a_hmac_final(&h, o2);
    a_ct_zero(&h, sizeof h);
    a_ct_zero(temp, sizeof temp);
}

/* MixKey (rev 34 section 5.2): ck, k = HKDF(ck, ikm, 2); n = 0. */
static void mix_key(ANoise* hs, const void* ikm, size_t ikm_len){
    hkdf2(hs->ck, ikm, ikm_len, hs->ck, hs->k);
    hs->n = 0;
    hs->has_key = 1;
}

/* the 12-byte Noise nonce: 4 zero bytes || LE64(n) (rev 34 4.2). */
static void cipher_nonce(u64 n, u8 nonce[12]){
    memset(nonce, 0, 4);
    a_put_le64(nonce + 4, n);
}

/* EncryptWithAd / DecryptWithAd on the HANDSHAKE cipher state.
 * Keyless (k unset): plaintext, no tag (rev 34 7.3 pre-DH messages). */
static int ewa_seal(ANoise* hs, const void* ad, size_t ad_len,
                    const u8* pt, size_t len, u8* out, size_t cap,
                    size_t* out_len){
    if (!hs->has_key){
        if (len > cap) return A_ERR_TOOBIG;
        if (len) memcpy(out, pt, len);
        *out_len = len;
        return A_OK;
    }
    if (len + A_NOISE_TAG > cap) return A_ERR_TOOBIG;
    u8 nonce[12], tag[16];
    int rc;
    cipher_nonce(hs->n, nonce);
    hs->n++;
    rc = a_chacha20_poly1305_seal(hs->k, nonce, ad, ad_len, pt, len,
                                  out, tag);
    if (rc != A_OK) return rc;
    memcpy(out + len, tag, A_NOISE_TAG);
    *out_len = len + A_NOISE_TAG;
    return A_OK;
}

static int ewa_open(ANoise* hs, const void* ad, size_t ad_len,
                    const u8* ct, size_t len, u8* out, size_t cap,
                    size_t* out_len, size_t* sealed_len){
    if (!hs->has_key){
        if (len > cap) return A_ERR_TOOBIG;
        if (len) memcpy(out, ct, len);
        *out_len = len;
        if (sealed_len) *sealed_len = len;
        return A_OK;
    }
    if (len < A_NOISE_TAG) return A_ERR_CORRUPT;
    size_t plen = len - A_NOISE_TAG;
    if (plen > cap) return A_ERR_TOOBIG;
    u8 nonce[12];
    cipher_nonce(hs->n, nonce);
    hs->n++;
    if (a_chacha20_poly1305_open(hs->k, nonce, ad, ad_len, ct, plen,
                                 ct + plen, out) != A_OK)
        return A_ERR_CORRUPT;
    *out_len = plen;
    if (sealed_len) *sealed_len = len;
    return A_OK;
}

/* DH into the mix chain; the fail-closed wrapper. */
static int dh_mix(ANoise* hs, const u8 sk[32], const u8 pk[32]){
    u8 out[32];
    if (a_x25519(sk, pk, out) != A_OK) return A_ERR_CORRUPT;
    mix_key(hs, out, 32);
    a_ct_zero(out, sizeof out);
    return A_OK;
}


/* the own-static-public helper (X25519(s, 9)); fail-closed. */
static int static_pub(const ANoise* hs, u8 pub[32]){
    return a_x25519_public(hs->s, pub);
}

/* ---- init / prologue ---- */

int a_noise_init(ANoise* hs, int pattern, int role,
                 const u8 own_static_sk[32],
                 const u8 remote_static_pk[static 32]){
    const char* name;
    size_t nlen;

    if (!hs || !own_static_sk) return A_ERR_CORRUPT;
    if (role != A_NOISE_INITIATOR && role != A_NOISE_RESPONDER)
        return A_ERR_CORRUPT;
    if (pattern == A_NOISE_IK){
        name = A_NOISE_IK_NAME;
        /* the K in IK: the initiator MUST hold the responder's static
         * (the pinned key — SPIFFE-equivalent identity); the responder
         * learns the initiator's static in message 1. */
        if (role == A_NOISE_INITIATOR && !remote_static_pk)
            return A_ERR_CORRUPT;
    } else if (pattern == A_NOISE_XX){
        name = A_NOISE_XX_NAME;
    } else {
        return A_ERR_CORRUPT;
    }

    memset(hs, 0, sizeof *hs);
    hs->pattern = pattern;
    hs->role = role;
    memcpy(hs->s, own_static_sk, 32);
    if (remote_static_pk){
        memcpy(hs->rs, remote_static_pk, 32);
        hs->has_rs = 1;
        hs->rs_verified = (pattern == A_NOISE_IK);
    }
    /* rev 34 section 5.2 Initialize step 5: MixHash once per PRE-MESSAGE
     * public key, AFTER the prologue. IK's pattern declares "<- s" — the
     * responder's static is a pre-message: BOTH roles mix it (the
     * initiator hashes the pinned rs; the responder its own static
     * public). XX has no pre-messages. The mix is DEFERRED to the first
     * write/read because the prologue is a separate call in this API —
     * the order name -> prologue -> pre-messages is preserved. */
    hs->premix = (pattern == A_NOISE_IK) ? 1 : 0;

    /* InitializeSymmetric (rev 34 5.2): h = the protocol name zero-
     * padded to 32 (names <= 32 bytes; ours are 32), ck = h. The name
     * is mixed as its exact bytes at its exact length. */
    nlen = strlen(name);
    if (nlen > 32) return A_ERR_CORRUPT;          /* ours are exactly 32 */
    memset(hs->h, 0, 32);
    memcpy(hs->h, name, nlen);
    memcpy(hs->ck, hs->h, 32);
    return A_OK;
}

/* the deferred pre-message mix (see init): runs before the first
 * message processing, after the caller's prologue. */
static int premix_pending(ANoise* hs){
    if (!hs->premix) return A_OK;
    if (hs->role == A_NOISE_INITIATOR){
        if (!hs->has_rs) return A_ERR_CORRUPT;
        mix_hash(hs, hs->rs, 32);
    } else {
        u8 pub[32];
        if (static_pub(hs, pub) != A_OK) return A_ERR_CORRUPT;
        mix_hash(hs, pub, 32);
    }
    hs->premix = 0;
    return A_OK;
}

int a_noise_prologue(ANoise* hs, const void* prologue, size_t len){
    if (!hs || hs->done) return A_ERR_CORRUPT;
    mix_hash(hs, prologue, len);
    return A_OK;
}

/* the ephemeral: caller-seeded (the sim's determinism law; the
 * transport draws it from the env RNG at arm time). */
int a_noise_ephemeral(ANoise* hs, const u8 own_ephemeral_sk[32]){
    if (!hs || hs->done || hs->sent_e) return A_ERR_CORRUPT;
    memcpy(hs->e, own_ephemeral_sk, 32);
    return A_OK;
}

/* ---- the six message flows, explicit ---- */

/* write the own ephemeral public into out; mix it. */
static int write_e(ANoise* hs, u8* out, size_t cap, size_t* at){
    u8 pub[32];
    if (*at + 32 > cap) return A_ERR_TOOBIG;
    if (a_x25519_public(hs->e, pub) != A_OK) return A_ERR_CORRUPT;
    memcpy(out + *at, pub, 32);
    *at += 32;
    mix_hash(hs, pub, 32);
    hs->sent_e = 1;
    return A_OK;
}

/* read the peer ephemeral (32 plaintext bytes); mix it. */
static int read_e(ANoise* hs, const u8* in, size_t in_len, size_t* at){
    if (*at + 32 > in_len) return A_ERR_CORRUPT;
    memcpy(hs->re, in + *at, 32);
    *at += 32;
    mix_hash(hs, hs->re, 32);
    return A_OK;
}

/* write the own static public, sealed under the running key. */
static int write_s(ANoise* hs, u8* out, size_t cap, size_t* at){
    u8 pub[32];
    size_t n = 0;
    int rc;
    if (static_pub(hs, pub) != A_OK) return A_ERR_CORRUPT;
    rc = ewa_seal(hs, hs->h, 32, pub, 32, out + *at, cap - *at, &n);
    if (rc != A_OK) return rc;
    *at += n;
    mix_hash(hs, out + *at - n, n);
    return A_OK;
}

/* read the peer static: a FIXED DHLEN+16 bytes when keyed, DHLEN when
 * not (rev 34 7.3 ReadMessage "s" — never "the rest of the message",
 * which still holds the sealed payload); learn rs. */
static int read_s(ANoise* hs, const u8* in, size_t in_len, size_t* at){
    u8 pub[32];
    size_t n = 0;
    size_t take = hs->has_key ? 32 + A_NOISE_TAG : 32;
    int rc;
    if (*at + take > in_len) return A_ERR_CORRUPT;
    rc = ewa_open(hs, hs->h, 32, in + *at, take, pub, 32, &n, NULL);
    if (rc != A_OK || n != 32) return A_ERR_CORRUPT;
    *at += take;
    mix_hash(hs, in + *at - take, take);
    memcpy(hs->rs, pub, 32);
    hs->has_rs = 1;
    return A_OK;
}

/* IK message 1 (initiator writes): e, es, s, ss + payload. */
static int ik_m1_write(ANoise* hs, const u8* pt, size_t plen,
                       u8* out, size_t cap, size_t* olen){
    size_t at = 0, n = 0;
    int rc;
    if (!hs->has_rs) return A_ERR_CORRUPT;
    if ((rc = write_e(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->rs)) != A_OK) return rc;   /* es */
    if ((rc = write_s(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->s, hs->rs)) != A_OK) return rc;   /* ss */
    rc = ewa_seal(hs, hs->h, 32, pt, plen, out + at, cap - at, &n);
    if (rc != A_OK) return rc;
    at += n;
    mix_hash(hs, out + at - n, n);
    *olen = at;
    return A_OK;
}

/* IK message 1 (responder reads). */
static int ik_m1_read(ANoise* hs, const u8* in, size_t in_len,
                      u8* out, size_t cap, size_t* plen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = read_e(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->s, hs->re)) != A_OK) return rc;   /* es */
    if ((rc = read_s(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->s, hs->rs)) != A_OK) return rc;   /* ss */
    size_t sealed = 0;
    rc = ewa_open(hs, hs->h, 32, in + at, in_len - at, out, cap, &n, &sealed);
    if (rc != A_OK) return rc;
    at += sealed;
    mix_hash(hs, in + at - sealed, sealed);
    *plen = n;
    return A_OK;
}

/* IK message 2 (responder writes): e, ee, se + payload. */
static int ik_m2_write(ANoise* hs, const u8* pt, size_t plen,
                       u8* out, size_t cap, size_t* olen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = write_e(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->re)) != A_OK) return rc;   /* ee */
    if ((rc = dh_mix(hs, hs->e, hs->rs)) != A_OK) return rc;   /* se */
    rc = ewa_seal(hs, hs->h, 32, pt, plen, out + at, cap - at, &n);
    if (rc != A_OK) return rc;
    at += n;
    mix_hash(hs, out + at - n, n);
    *olen = at;
    return A_OK;
}

/* IK message 2 (initiator reads). */
static int ik_m2_read(ANoise* hs, const u8* in, size_t in_len,
                      u8* out, size_t cap, size_t* plen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = read_e(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->re)) != A_OK) return rc;   /* ee */
    if ((rc = dh_mix(hs, hs->s, hs->re)) != A_OK) return rc;   /* se */
    size_t sealed = 0;
    rc = ewa_open(hs, hs->h, 32, in + at, in_len - at, out, cap, &n, &sealed);
    if (rc != A_OK) return rc;
    at += sealed;
    mix_hash(hs, in + at - sealed, sealed);
    *plen = n;
    return A_OK;
}

/* XX message 1 (initiator writes): e + payload. */
static int xx_m1_write(ANoise* hs, const u8* pt, size_t plen,
                        u8* out, size_t cap, size_t* olen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = write_e(hs, out, cap, &at)) != A_OK) return rc;
    rc = ewa_seal(hs, hs->h, 32, pt, plen, out + at, cap - at, &n);
    if (rc != A_OK) return rc;
    at += n;
    mix_hash(hs, out + at - n, n);
    *olen = at;
    return A_OK;
}

/* XX message 1 (responder reads). */
static int xx_m1_read(ANoise* hs, const u8* in, size_t in_len,
                      u8* out, size_t cap, size_t* plen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = read_e(hs, in, in_len, &at)) != A_OK) return rc;
    size_t sealed = 0;
    rc = ewa_open(hs, hs->h, 32, in + at, in_len - at, out, cap, &n, &sealed);
    if (rc != A_OK) return rc;
    at += sealed;
    mix_hash(hs, in + at - sealed, sealed);
    *plen = n;
    return A_OK;
}

/* XX message 2 (responder writes): e, ee, s, es + payload. */
static int xx_m2_write(ANoise* hs, const u8* pt, size_t plen,
                        u8* out, size_t cap, size_t* olen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = write_e(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->re)) != A_OK) return rc;   /* ee */
    if ((rc = write_s(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->s, hs->re)) != A_OK) return rc;   /* es */
    rc = ewa_seal(hs, hs->h, 32, pt, plen, out + at, cap - at, &n);
    if (rc != A_OK) return rc;
    at += n;
    mix_hash(hs, out + at - n, n);
    *olen = at;
    return A_OK;
}

/* XX message 2 (initiator reads). */
static int xx_m2_read(ANoise* hs, const u8* in, size_t in_len,
                      u8* out, size_t cap, size_t* plen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = read_e(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->re)) != A_OK) return rc;   /* ee */
    if ((rc = read_s(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->rs)) != A_OK) return rc;   /* es */
    size_t sealed = 0;
    rc = ewa_open(hs, hs->h, 32, in + at, in_len - at, out, cap, &n, &sealed);
    if (rc != A_OK) return rc;
    at += sealed;
    mix_hash(hs, in + at - sealed, sealed);
    *plen = n;
    return A_OK;
}

/* XX message 3 (initiator writes): s, se + payload. */
static int xx_m3_write(ANoise* hs, const u8* pt, size_t plen,
                       u8* out, size_t cap, size_t* olen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = write_s(hs, out, cap, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->s, hs->re)) != A_OK) return rc;   /* se */
    rc = ewa_seal(hs, hs->h, 32, pt, plen, out + at, cap - at, &n);
    if (rc != A_OK) return rc;
    at += n;
    mix_hash(hs, out + at - n, n);
    *olen = at;
    return A_OK;
}

/* XX message 3 (responder reads). */
static int xx_m3_read(ANoise* hs, const u8* in, size_t in_len,
                      u8* out, size_t cap, size_t* plen){
    size_t at = 0, n = 0;
    int rc;
    if ((rc = read_s(hs, in, in_len, &at)) != A_OK) return rc;
    if ((rc = dh_mix(hs, hs->e, hs->rs)) != A_OK) return rc;   /* se */
    size_t sealed = 0;
    rc = ewa_open(hs, hs->h, 32, in + at, in_len - at, out, cap, &n, &sealed);
    if (rc != A_OK) return rc;
    at += sealed;
    mix_hash(hs, in + at - sealed, sealed);
    *plen = n;
    return A_OK;
}

/* Split (rev 34 5.2): temp_k1, temp_k2 = HKDF(ck, ZEROLEN, 2); the
 * initiator sends on k1, the responder on k2. Marks the handshake
 * done. (Note the ikm is the zero-length string — NOT h; h is only
 * the transcript hash.) */
static void noise_split(ANoise* hs){
    u8 k1[32], k2[32];
    hkdf2(hs->ck, NULL, 0, k1, k2);
    if (hs->role == A_NOISE_INITIATOR){
        memcpy(hs->tx.k, k1, 32); memcpy(hs->rx.k, k2, 32);
    } else {
        memcpy(hs->tx.k, k2, 32); memcpy(hs->rx.k, k1, 32);
    }
    hs->tx.n = 0; hs->rx.n = 0;
    hs->tx.has_key = 1; hs->rx.has_key = 1;
    hs->done = 1;
    a_ct_zero(k1, sizeof k1); a_ct_zero(k2, sizeof k2);
    a_ct_zero(hs->k, sizeof hs->k);
    hs->has_key = 0;
    a_ct_zero(hs->e, sizeof hs->e);        /* the ephemeral is spent */
}

/* which side writes step `step` of the pattern */
static int step_writer(int pattern, int step){
    if (pattern == A_NOISE_IK)
        return (step == 0) ? A_NOISE_INITIATOR : A_NOISE_RESPONDER;
    return (step == 1) ? A_NOISE_RESPONDER : A_NOISE_INITIATOR;
}

int a_noise_write(ANoise* hs, const u8* payload, size_t plen,
                  u8* out, size_t cap, size_t* out_len){
    int rc = A_ERR_CORRUPT;
    if (!hs || hs->done) return A_ERR_CORRUPT;
    if (!out_len) return A_ERR_CORRUPT;
    if (step_writer(hs->pattern, hs->step) != hs->role)
        return A_ERR_CORRUPT;                 /* not our turn */
    if ((rc = premix_pending(hs)) != A_OK) return rc;

    if (hs->pattern == A_NOISE_IK){
        if (hs->step == 0)
            rc = ik_m1_write(hs, payload, plen, out, cap, out_len);
        else
            rc = ik_m2_write(hs, payload, plen, out, cap, out_len);
        if (rc == A_OK && hs->step == 1) noise_split(hs);
    } else {
        switch (hs->step){
        case 0: rc = xx_m1_write(hs, payload, plen, out, cap, out_len); break;
        case 1: rc = xx_m2_write(hs, payload, plen, out, cap, out_len); break;
        case 2: rc = xx_m3_write(hs, payload, plen, out, cap, out_len);
                if (rc == A_OK) noise_split(hs);
                break;
        default: return A_ERR_CORRUPT;
        }
    }
    if (rc == A_OK) hs->step++;
    return rc;
}

int a_noise_read(ANoise* hs, const u8* msg, size_t msg_len,
                 u8* out, size_t cap, size_t* out_len){
    int rc = A_ERR_CORRUPT;
    if (!hs || hs->done || !out_len) return A_ERR_CORRUPT;
    if (step_writer(hs->pattern, hs->step) == hs->role)
        return A_ERR_CORRUPT;                 /* OUR turn: not a read */
    if ((rc = premix_pending(hs)) != A_OK) return rc;

    if (hs->pattern == A_NOISE_IK){
        if (hs->step == 0)
            rc = ik_m1_read(hs, msg, msg_len, out, cap, out_len);
        else
            rc = ik_m2_read(hs, msg, msg_len, out, cap, out_len);
        if (rc == A_OK && hs->step == 1) noise_split(hs);
    } else {
        switch (hs->step){
        case 0: rc = xx_m1_read(hs, msg, msg_len, out, cap, out_len); break;
        case 1: rc = xx_m2_read(hs, msg, msg_len, out, cap, out_len); break;
        case 2: rc = xx_m3_read(hs, msg, msg_len, out, cap, out_len);
                if (rc == A_OK) noise_split(hs);
                break;
        default: return A_ERR_CORRUPT;
        }
    }
    if (rc == A_OK) hs->step++;
    return rc;
}

int a_noise_done(const ANoise* hs){
    return hs && hs->done;
}

const u8* a_noise_remote_static(const ANoise* hs){
    return hs->has_rs ? hs->rs : NULL;
}

/* ---- the session ciphers (post-Split transport AEAD) ---- */

int a_noise_seal(ANoiseCipher* c, const void* aad, size_t aad_len,
                 const u8* pt, size_t len, u8* ct_and_tag){
    u8 nonce[12], tag[16];
    int rc;
    if (!c || !c->has_key) return A_ERR_CORRUPT;
    cipher_nonce(c->n, nonce);
    c->n++;
    rc = a_chacha20_poly1305_seal(c->k, nonce, aad, aad_len, pt, len,
                                  ct_and_tag, tag);
    if (rc != A_OK) return rc;
    memcpy(ct_and_tag + len, tag, A_NOISE_TAG);
    return A_OK;
}

int a_noise_open(ANoiseCipher* c, const void* aad, size_t aad_len,
                 u8* pt, size_t cap, size_t* pt_len,
                 const u8* ct_and_tag, size_t len){
    u8 nonce[12];
    if (!c || !c->has_key) return A_ERR_CORRUPT;
    if (len < A_NOISE_TAG) return A_ERR_CORRUPT;
    if (len - A_NOISE_TAG > cap) return A_ERR_TOOBIG;
    cipher_nonce(c->n, nonce);
    c->n++;
    if (a_chacha20_poly1305_open(c->k, nonce, aad, aad_len,
                                 ct_and_tag, len - A_NOISE_TAG,
                                 ct_and_tag + len - A_NOISE_TAG,
                                 pt) != A_OK)
        return A_ERR_CORRUPT;
    *pt_len = len - A_NOISE_TAG;
    return A_OK;
}

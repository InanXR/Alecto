# BUG-39: PBKDF2 with iterations == 0 returns U_1 instead of an empty output (RFC 8018 §5.2 violation)
**STATUS: FIXED — v2.1.2 backlog sweep batch 3 (c=0 derives the empty string; poisoned-buffer regression in test_crypto_rls).**
**Area:** util (crypto) | **File:** src/util/crypto.c:377-406 | **Severity:** low

## Code
```c
377:     while (outlen){
378:         AHmac h = base;
379:         u8 u[32], t[32];
380:         u8 ibe[4];
...
388:         /* U_1 = HMAC(P, S || INT(i)) */
389:         a_hmac_update(&h, salt, saltlen);
390:         a_hmac_update(&h, ibe, 4);
391:         a_dhmac_final(&h, u);
392:         memcpy(t, u, 32);
393:
394:         for (u32 it = 1; it < iterations; it++){
395:             h = base;
396:             a_hmac_update(&h, u, 32);
397:             a_hmac_final(&h, u);
398:             for (int i = 0; i < 32; i++)
399:                 t[i] ^= u[i];
400:         }
```

## Why this is a bug
Per RFC 8012/8018 §5.2, for c = 0 the derived key is the empty string; the
iteration loop must not execute and NO block output is produced. Here U_1 is
computed and copied to t BEFORE the loop is considered, so c=0 yields a full
32-byte block equal to HMAC(password, salt || INT(1)) — a password hash one
HMAC away from the raw password material. The auth layer currently rejects
iters == 0 rows (auth.c dec_user line 281) and the writer pins 4096, so this
is a latent primitive-misuse hazard for any other consumer of
a_pbkdf2_sha256 (it's a public crypto.h export used for credential derivation)
rather than a live auth break.

## Reproduction / trigger
a_pbkdf2_sha256(pw, n, salt, 16, 0, out, 32) → out = HMAC(pw, salt||1), not
empty / not an error.

## Suggested fix
`if (!iterations) return;` (or reject with an error code) before the block
loop; optionally assert iterations >= 1 in the SCRAM wrapper
(a_scram_salted_password, crypto.c:429-432, which forwards the caller's iters
unchecked).

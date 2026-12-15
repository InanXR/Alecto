# BUG-40: SHA-256 message-length accounting overflows at 2^61 bytes — wrong digest for huge streams
**Area:** util (crypto) | **File:** src/util/crypto.c:141-181 (also sha512_final 292-310 at 2^61) | **Severity:** low

## Code
```c
141: void a_sha256_update(ASha256* s, const void* data, size_t len){
142:     const u8* p = (const u8*)data;
143:     s->len += len;
...
164: void a_sha256_final(ASha256* s, u8 out[32]){
165:     u64 bits = s->len << 3;                 /* total message length in bits */
```
Length encoding:
```c
172:     for (int i = 0; i < 8; i++)
173:         lenb[i] = (u8)(bits >> (56 - 8*i)); /* big-endian length */
```

## Why this is a bug
FIPS 180-4 caps SHA-256 messages at 2^64-1 BITS (2^61-1 bytes). `s->len << 3`
wraps for any len ≥ 2^61, silently producing a digest that does not correspond
to any defined SHA-256 input (the high length bits are lost). There is no
guard in update or final. The blob store hashes arbitrarily large streams
(blob.c put hashes the whole 4-GiB-max blob in one call — safe today), so this
is a hardening hole: any future caller streaming > 2^61 total bytes (or an
accumulated multi-update hash) gets a collision-by-construction (two
lengths congruent mod 2^61 produce identical framing).

## Reproduction / trigger
Stream 2^61 bytes through a_sha256_update in multiple calls (u64 len allows
it); the final digest's embedded length is wrong.

## Suggested fix
Track total length in two words or reject in update when s->len + len would
exceed 2^61-1 (A_ERR_TOOBIG), per the spec's message-length limit.

# BUG-41: ChaCha20 block-counter wraparound — no enforcement of the RFC 8439 message-length cap per nonce
**Area:** util (crypto) | **File:** src/util/crypto.c:540-554 | **Severity:** low

## Code
```c
540: static void chacha20_xor(u8* out, const u8* in, size_t len,
541:                          const u32 key[8], u32 counter, const u32 nonce[3]){
542:     u8 ks[64];
543:     size_t off = 0;
544:     while (len - off >= 64){
545:         chacha20_block(ks, key, counter++, nonce);
...
557: int a_chacha20_poly1305_seal(...){
...
754:     chacha20_xor(ciphertext, plaintext, len, k, 1, n);
```

## Why this is a bug
RFC 8439 §2.4 caps a ChaCha20 message at 2^38 bytes (256 GiB) per (key, nonce)
because the 32-bit block counter (here starting at 1 for the AEAD data path)
must not repeat. The implementation increments `counter` as a bare u32 and
wraps silently: sealing more than (2^32-1)*64 bytes with one nonce reuses
keystream blocks — a two-time-pad catastrophe (XOR of two ciphertexts
cancels the keystream). No length check exists in seal/open or in chacha20_xor.
No current caller moves >256 GiB under a single (key, nonce), so this is a
latent cryptographic-contract violation rather than a live break.

## Reproduction / trigger
a_chacha20_poly1305_seal with len > (2^32-1)*64 for one nonce; counter wraps
and keystream repeats.

## Suggested fix
`if (len > ((1ull<<32)-2) * 64) return A_ERR_TOOBIG;` in seal/open (the AEAD
path uses counters 1..len/64, leaving counter 0 reserved for the Poly1305 key).

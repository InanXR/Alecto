# BUG-V1: sync.c ver_pack is the identity function — packing intent broken
**Area:** net/sync | **File:** src/net/sync.c:141-143 | **Severity:** medium (silent no-op in HLC packing)
**STATUS: FIXED — v2.1.2 release wave: ver_pack was the identity function with a false "HLC re-pack" comment (bug filed as V1). No consumer decodes a phys/ctr layout — every reader compares whole versions for monotonicity — so the no-op is deleted and the wire values (raw g_ver_seq counters) are documented as the format they always were. Values unchanged by construction; test_realtime_sync (338) gates the capture path.**

## Code
```c
/* ---- version packing (HLC layout: phys<<16 | ctr) ---- */
static u64 ver_pack(u64 seq){
    return ((seq >> 16) << 16) | (seq & 0xFFFFu);
}
```

## Why this is a bug
`((seq >> 16) << 16)` extracts bits 16-63 and shifts them back (clearing bits 0-15). `| (seq & 0xFFFF)` restores bits 0-15. The result is exactly `seq`. **The function is the identity** — it does nothing.

The comment says "HLC layout: phys<<16 | ctr" — the intent was presumably to *re-pack* a raw value into the HLC layout (e.g., to normalize or re-align a version). But the expression as written preserves every bit. Either:
- The function is dead code (all callers could use `seq` directly), or
- The intent was something like `(seq & 0xFFFF) | ((seq & 0xFFFF) << 16)` (a different packing), or
- A mask/garbage field was supposed to be zeroed.

Every caller of `ver_pack` gets the input back unchanged. If any code relies on `ver_pack` producing a different layout (e.g., comparing packed vs unpacked versions, or asserting that the high bits are the physical clock), that logic silently operates on the raw sequence.

## Suggested fix
Determine the actual packing intent and implement it, or delete the function and use `seq` directly.

---

# BUG-V2: variant.c utf8_put — no bounds check on destination buffer
**Area:** storage/variant | **File:** src/storage/variant.c:200-206 | **Severity:** low (probably safe by invariant, but no explicit guard)

**STATUS: FIXED (documented-invariant, the file's own suggested fix) — v2.1.2 release wave: the safety contract is now stated at the function — the JSON-unescape caller guarantees output <= escaped-input length by the escape arithmetic (\uXXXX 6-><=4, surrogates 12->4, others 2->1, raw runs utf8_check-bounded), dst is sized from the escaped length; any new caller must preserve the invariant.**

## Code
```c
static void utf8_put(u8* dst, u32* at, u32 cp){
    u8* q = dst + *at;
    if (cp < 0x80){ q[0]=(u8)cp; *at += 1; }
    else if (cp < 0x800){ q[0]=(u8)(0xC0|(cp>>6)); q[1]=(u8)(0x80|(cp&0x3F)); *at += 2; }
    else if (cp < 0x10000){ ... *at += 3; }
    else { ... *at += 4; }
}
```

## Why this is a concern
The function writes 1-4 bytes at `dst + *at` with no check that `*at + written_bytes <= cap`. The safety depends entirely on the caller's invariant that the unescaped output is always shorter than the escaped input (which holds for JSON: `\uXXXX` = 6 input bytes → ≤4 output bytes; surrogate pairs = 12 input → 4 output). But the function itself provides no defense. If the invariant is ever violated (a future caller, or a change in escape handling), this is a silent heap overflow.

## Suggested fix
Add `if (*at + 4 > cap) return;` at the top, or document the invariant prominently.

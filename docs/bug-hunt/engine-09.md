# BUG-9: a_variant_fields bounds check `fo + fl > vsz` wraps in u32 — OOB read handed to the caller callback
**STATUS: FIXED — v2.1.2 backlog sweep batch 5 (u64 sum; corrupt-blob regression in test_variant_branch).**
**Area:** storage | **File:** src/storage/variant.c:977-988 | **Severity:** high

## Code
```c
977:     for (u32 i=0;i<cnt;i++){
978:         const u8* ent = vals + 5 + 11ull*i;
979:         u32 id = a_get_le16(ent);
980:         u8 tag = ent[2];
981:         u32 fo = a_get_le32(ent+3);
982:         u32 fl = a_get_le32(ent+7);
983:         const u8* nm; u32 nml;
984:         if (meta_name_at(var, id, &nm, &nml) != A_OK) return A_ERR_CORRUPT;
985:         if (fo + fl > vsz) return A_ERR_CORRUPT;
986:         int r = fn(ctx, (const char*)nm, nml, (AVarType)tag, vals + fo, fl);
```

## Why this is a bug
`fo` and `fl` are u32 values read from the variant blob; `fo + fl` is computed in
32-bit arithmetic. With fo near u32 max and fl small, the sum wraps below vsz,
the check passes, and line 986 hands the callback `vals + fo` — a pointer up to
4 GiB past the buffer with length fl — an uncontrolled OOB read (crash or
information leak into shredding/copy paths). The sibling navigator
a_variant_get does this correctly by holding the values in u64 locals
(`u64 noff/nlen`, line 925); only a_variant_fields narrows to u32.

## Reproduction / trigger
Feed a_variant_fields a variant whose object directory entry has
fo = 0xFFFFFFF0, fl = 0x10 (corrupt blob, bitflip chaos, or a hostile peer
writing crafted variant bytes through any write path); the wrapped sum 0 passes
and the callback reads `vals + 0xFFFFFFF0`.

## Suggested fix
```c
if ((u64)fo + fl > vsz) return A_ERR_CORRUPT;
```

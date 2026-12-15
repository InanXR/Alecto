# BUG-10: variant metadata section is never bounds-validated — n_names/offsets/namelen drive OOB reads
**STATUS: FIXED — v2.1.2 backlog sweep batch 5 (per-probe directory validation against the actual buffer end; pre-fix the same probes SIGSEGV).**
**Area:** storage | **File:** src/storage/variant.c:814-847 (and 804-812 vhdr) | **Severity:** medium

## Code
```c
814: static u32 meta_n(const u8* var){ return a_get_le32(var+4); }
816: static const u8* meta_ents(const u8* var){
817:     return var + 4 + 4 + 4ull*meta_n(var);
821: static int meta_name_at(const u8* var, u32 id, const u8** s, u32* slen){
822:     u32 n = meta_n(var);
823:     if (id >= n) return A_ERR_CORRUPT;
824:     const u8* ents = meta_ents(var);
825:     const u8* p = ents + a_get_le32(var + 8 + 4ull*id);
826:     u32 l = a_get_le16(p);
827:     *s = p + 2;
828:     *slen = l;
829:     return A_OK;
830: }
```

## Why this is a bug
vhdr (line 804-812) validates only that `len >= 4 + metadata_len` where
metadata_len is the u16 at bytes 2..3. The metadata CONTENT is trusted blindly:
`meta_n(var)` (u32 at var+4) is unchecked, so `meta_ents` computes a pointer up
to 16 GiB past the buffer; the per-name offsets (`a_get_le32(var+8+4*id)`) and
the u16 name length are likewise unchecked against the buffer end. Every
consumer (a_variant_get's meta_name_id binary search at 833-847, meta_name_at)
then reads OOB. A corrupt/hostile variant (the engine's chaos bitflip model
mutates stable storage; variants also arrive via replicated writes) crashes the
reader or feeds garbage pointers to callers.

## Reproduction / trigger
Flip bits in the metadata section of a stored variant (a_sim_bitflip targets
stable pages), then run any shredding/fields/get path over it.

## Suggested fix
On vhdr success, validate once: n_names sane (4 + 4 + 4*n + Σ(2+len) ≤
metadata_len), each name offset within the entries area, and each namelen
in-bounds; reject A_ERR_CORRUPT otherwise.

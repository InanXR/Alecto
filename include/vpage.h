/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_VPAGE_H
#define A_VPAGE_H
#include "alecto.h"
#include "env.h"
#include "pool.h"

/* Variable-width slotted pages: a second page type in the data file
 * alongside B+tree pages. Values up to A_VPAGE_MAX_INLINE bytes live
 * in-page; larger values spill to a linked chain of continuation pages.
 *
 * Page layout (A_PAGE_SIZE = 4096):
 *   [header: 32 bytes]
 *   [slot directory: n_used × 4 bytes, grows DOWN from header]
 *   [free space: gap between directory end and data start]
 *   [data: variable-width bytes, grows UP from page tail]
 *
 * Slot: [offset:u16 | len:u16] — offset from page start to the value's
 * first byte. A slot with len==0 is a tombstone (compaction reclaims).
 * Continuation slots carry len = A_VPAGE_CONTINUATION (0xFFFF) and the
 * first 8 bytes of the value region hold the next block's id.
 *
 * The allocator is bump-up for appends; deletes create tombstones.
 * Compaction is copy-forward into a fresh page (never in-place).
 *
 * GC: vpages are registered in the db's GC extra-root registry; the
 * owning module (btree value indirection, blob store, catalog rows)
 * registers and unregisters page runs.
 *
 * ===================== A5: THE TOAST OVERFLOW (0.0.1-alpha) ==============
 * Values larger than A_VPAGE_MAX_INLINE ride the A5 overflow path: the
 * FIRST chunk rides inline in the vpage (A_VPAGE_TOAST_INLINE bytes,
 * a fixed split so the tail of one value content is always the same
 * bytes) and the TAIL chains through the blob store's chunk mechanism
 * — SHA-256 content-addressed chunks in continuation-format blocks,
 * deduplicated by content digest: storing the same large value twice
 * costs ONE chain's storage (a battery-proved law, not a hope).
 *
 *   slot len == A_VPAGE_TOAST (0xFFFE) marks a TOAST value. Its region:
 *     [first_block:u64 LE]  head of the tail's chunk chain
 *     [vlen:u32 LE]         total value length
 *     [inline_len:u32 LE]   inline chunk bytes that follow this region
 *     [digest:32B]          SHA-256 of the TAIL bytes (vlen-inline_len)
 *   followed by inline_len inline bytes, all inside the page.
 *
 * Read reassembles inline+tail and re-verifies the tail digest on every
 * get (the content-addressed contract: a wrong chain is A_ERR_CORRUPT,
 * never wrong bytes). Dedup hits re-verify the stored chain's content
 * BEFORE reuse, so a chain recycled by GC can never be re-attached.
 *
 * TOAST chains are SHARED (dedup): a_vpage_del tombstones the slot and
 * frees NOTHING; chain reclamation is the mark-sweep GC's job (a chain
 * with no live slot referrer is unmarked and sweeps dead). The legacy
 * A_VPAGE_CONT spill (pre-A5 files) stays fully readable; new puts
 * never mint it (a_vpage_put_legacy_chain exists so the battery keeps
 * proving the legacy read/del/compact paths byte-for-byte).
 *
 * The digest index (digest -> first chain block) is persisted as a
 * chain of continuation-format index pages; every TOAST-carrying head
 * page names the index root in AVPageHdr._reserved, so a reopen rediscovers
 * it from the allocation head's own bytes and dedup survives restarts.
 * Index pages are held-pinned for the pool's lifetime (the same
 * cache-lifetime law the vector index applies to its vpages). */

#define A_VPAGE_MAGIC      A_MAGIC('V','P','G','1')
/* v2.1.3 (alpha P3): promoted from a vpage.c local so pool.c's load
 * path can recognize the whole family (the latent pool-magic-gap fix,
 * src/storage/pool.c's load branch) */
#define A_VPAGE_CONT_MAGIC A_MAGIC('V','P','C','1')
#define A_VPAGE_HDR        32
#define A_VPAGE_SLOT        4       /* offset:u16 | len:u16 */
#define A_VPAGE_MAX_INLINE (A_PAGE_SIZE - A_VPAGE_HDR - A_VPAGE_SLOT - 8)
#define A_VPAGE_CONT       0xFFFF   /* continuation marker in len field */
#define A_VPAGE_TOAST       0xFFFE  /* A5: TOAST marker in the len field */
#define A_VPAGE_MAX_SLOTS  ((A_PAGE_SIZE - A_VPAGE_HDR) / A_VPAGE_SLOT)

typedef struct AVPageHdr {
    u32 magic;
    u32 crc;             /* over the whole page (crc field zeroed) */
    u16 n_used;          /* slot count (incl. tombstones) */
    u16 n_live;          /* non-tombstone count */
    u16 dir_end;         /* first byte after the slot directory */
    u16 data_start;      /* first byte of the data region (grows down) */
    u16 _pad;
    u32 _reserved;
} AVPageHdr;

/* ============ v2.1.3 (alpha P3): the B+Tree page codec (a_pgc_) ========
 * THE ON-DISK CONTRACT (the first deliberate tree-page format evolution;
 * the full compatibility law is stated in include/pool.h):
 *   RAW   magic 'ALN1'/'ALN2', h._p==0 — the frozen v2 image, n <= 254.
 *   CODED magic 'ALC1'/'ALC2', h._p==A_PGC_CODEC — same ANodeHdr fields,
 *         body is the codec stream, n <= A_MAX_KV_EXP (508).
 * The codec stream (one 4 KB block, body budget A_PGC_BODY):
 *   [key_method:u8][val_method:u8][key stream][val stream][zero pad]
 *   keys: K_RAW (n*8 LE words) | K_DELTA (k0 as 8 LE bytes, then
 *         LEB128 varints of k[i]-k[i-1] — sorted pages have small
 *         deltas; the encoder REFUSES unsorted keys)
 *   vals: V_RAW (n*8) | V_RLE (runs of equal values: varint count +
 *         8-byte value) | V_DELTA (v0 + zigzag varints of
 *         v[i]-v[i-1] — sequential IDs, timestamps, COW child runs)
 * The encoder measures all methods and picks the smallest; a page whose
 * best encoding exceeds the budget is never coded (it stays raw and
 * splits at 254 — v2 behavior exactly; the codec cannot make a page
 * BIGGER on disk than raw). The decoder is a full structural verifier:
 * stream bounds, run-count sums, strict key monotonicity (the btree
 * page law), and zero tail — a valid-CRC image that does not decode is
 * A_ERR_CORRUPT, loudly, never wrong bytes.
 * Layering: pool.c calls decode on load and encode on flush (the 2Q
 * machinery never sees coded bytes; pinned pages are ALWAYS the
 * expanded plain layout); btree.c calls the growth gate at its split
 * sites. This module hosts the codec because it is the pool-adjacent
 * page-family module (vpage.c; btree.h includes pool.h, pool.c already
 * calls a_vpage_* — no layer inversion). */

#define A_PGC_CODEC   1u                      /* h._p value on coded pages */
#define A_PGC_BODY    (A_PAGE_SIZE - sizeof(ANodeHdr))   /* 4064-byte budget */
#define A_PGC_K_RAW   0u
#define A_PGC_K_DELTA 1u
/* 0.0.2 β-1 (item 7, Gao '24): the prefix+tail key method — the shared
 * HIGH-byte prefix once per page, the low (8-plen) tail bytes per key.
 * Joins the encoder's price race; old binaries refuse the unknown
 * method byte LOUDLY (pgc_walk's method whitelist = the format law). */
#define A_PGC_K_PFX   2u
#define A_PGC_V_RAW   0u
#define A_PGC_V_RLE   1u
#define A_PGC_V_DELTA 2u

/* is this 4 KB image a coded tree page? (magic only) */
int  a_pgc_is(const void* img4096);
/* does the page's coded form fit the block budget? (the split gate) */
int  a_pgc_fits(APage* pg);
/* exact coded body size (2 + streams), or SIZE_MAX when it cannot fit
 * (unsorted keys included) — same code path as encode, no drift. */
size_t a_pgc_size(APage* pg);
/* in-memory coded page (magic ALC*) -> 4 KB disk image (out4096);
 * A_ERR_TOOBIG when the streams exceed the budget. Zero-pads the tail. */
int  a_pgc_encode(APage* src, void* out4096, u32* img_bytes_out);
/* 4 KB image -> expanded in-memory page (dst->h from the image; dst and
 * img must not overlap). Full structural verify — loud on anomaly. */
int  a_pgc_decode(const void* img4096, APage* dst);
/* structural verify without materializing (the backup verifier's
 * coded-page arm): proves the streams decode. */
int  a_pgc_verify(const void* img4096);
/* promote a RAW 254-key page to the coded form in place (transpose the
 * vals to the expanded offsets, flip the magic): A_OK when the measured
 * size fits AND leaves >= 1/8 body headroom (the engagement floor — the
 * codec engages only where it wins >= 12.5% capacity), A_ERR_TOOBIG
 * when it does not (caller splits as v2 did). */
int  a_pgc_promote(APage* pg);

/* ---- lifecycle (the pool owns the blocks; vpage manages content) ---- */

/* initialize a freshly allocated page as an empty vpage */
int  a_vpage_init(APool* pool, u64 block);

/* put: append a value, return the slot id (0-based). Values larger
 * than A_VPAGE_MAX_INLINE spill per the A5 TOAST contract (vpage.h
 * header block): first chunk inline, tail in SHA-256-addressed
 * content-deduped chunk chains. Returns A_ERR_TOOBIG if the chain
 * would exceed A_VPAGE_MAX_CHAIN blocks. */
int  a_vpage_put(APool* pool, u64 block, const void* val, u32 vlen, u16* slot_out);
#define A_VPAGE_MAX_CHAIN  256      /* max continuation blocks per value */
/* A5 overflow geometry (frozen): the fixed inline split — one value's
 * tail bytes are the same for every put of that value, which is what
 * makes digest dedup exact. Region = 48B locator + digest. */
#define A_VPAGE_TOAST_INLINE  2048u                       /* fixed split */
#define A_VPAGE_TOAST_REG     48u    /* [first:u64][vlen:u32][ilen:u32][dig:32] */
#define A_VPAGE_TOAST_ENTS    92u    /* index entries per index page (44B) */

/* legacy-format compatibility mint: writes a pre-A5 A_VPAGE_CONT spill
 * (all bytes in continuation blocks). PRODUCTION NEVER CALLS THIS — it
 * exists so the battery keeps proving the legacy read/del/compact/mark
 * paths against real on-(old-)disk shapes. */
int  a_vpage_put_legacy_chain(APool* pool, u64 block, const void* val,
                              u32 vlen, u16* slot_out);

/* A5 introspection (the battery's dedup-law instrument): cumulative
 * process counters — chains stored, dedup hits (content-verified),
 * index pages allocated, digest-verify failures. */
void a_vpage_toast_stats(u64* chains_stored, u64* dedup_hits,
                         u64* index_pages, u64* verify_fails);

/* get: read a value by slot id into the caller's buffer.
 * vlen_out: actual value length (caller may size-check on a first
 * call with cap=0 to learn the length). Returns A_ERR_NOTFOUND for
 * tombstone/absent slots, A_ERR_TOOBIG if the buffer is too small. */
int  a_vpage_get(APool* pool, u64 block, u16 slot, void* out, u32 cap, u32* vlen_out);

/* del: tombstone a slot (space reclaimed at compaction). */
int  a_vpage_del(APool* pool, u64 block, u16 slot);

/* compact: copy-forward all live slots into a fresh page.
 * Returns the new block id; the old block is freed by the caller. */
int  a_vpage_compact(APool* pool, u64 block, u64* new_block_out);

/* GC mark: put the head block and the slot's continuation chain into
 * the live set. Returns the number of blocks marked, or 0 when any
 * link is unreadable (the caller must treat 0 as mark failure and
 * sweep nothing). v2.1 fix for the var-vpage GC gap: blocks here are
 * pinned-resident by the wave-1 cache-lifetime law, so the walk is a
 * cheap pin-hit chain. */
u32  a_vpage_mark(APool* pool, AHMap* live, u64 head, u16 slot);

/* offline page validation (alpha-storage-05): is `page` a WELL-FORMED
 * vpage-family page (head 'VPG1' / continuation-or-A5-index 'VPC1')
 * with a valid whole-page CRC at the vpage field offset (4)? The
 * backup copier validates every block in [0, ckpt_top) against the
 * page families that can live there, and the vpage layout knowledge
 * stays in this file. Returns:
 *   1          valid vpage-family page
 *   0          not vpage-family (caller falls through to other magics)
 *   A_ERR_CORRUPT vpage-family magic with a bad CRC/sanity — loud
 * v2.1.3 (alpha P3): the same hook now also certifies CODED tree
 * pages ('ALC1'/'ALC2') — CRC at the ANodeHdr field (8) plus a FULL
 * structural verify of the codec streams, so the backup copier never
 * blesses a coded page whose bytes do not decode (and copies valid
 * ones instead of refusing them). Raw 'ALN1'/'ALN2' pages still fall
 * through to the caller's own magic+CRC check, exactly as before. */
int  a_vpage_page_valid(void* page);

/* ===== 0.0.2 w-sec (item 66): the vpage-family packers (pool.c's
 * encryption engine calls these; the pt layouts live in vpage.c where
 * the page-family layout knowledge is). a_vpage_cont_cap exposes the
 * pool-aware continuation capacity (armed pools carry 24 fewer bytes
 * per cont — the container's geometry law). The unpackers rebuild a
 * full CRC-STAMPED image so the pool's existing post-read validators
 * run unchanged over the reconstructed bytes. */
u32  a_vpage_cont_cap(APool* pool);
int  a_vpage_enc_pack(APage* img, u8* pt, size_t cap, u32 cont_cap,
                      size_t* pt_len);
int  a_vpage_enc_unpack(const u8* pt, size_t pt_len, APage* img, u32 family);

/* stats */
u32  a_vpage_free_bytes(APool* pool, u64 block);
u32  a_vpage_live_count(APool* pool, u64 block);
/* total blocks in a value's continuation chain (0 for inline) */
u32  a_vpage_chain_blocks(APool* pool, u64 block, u16 slot);

#endif

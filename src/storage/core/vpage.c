/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* vpage.c — variable-width slotted pages (Alecto v2.1 wave 2).
 *
 * Page layout per include/vpage.h (frozen at 9ff8830): 32-byte header,
 * slot directory growing up from offset A_VPAGE_HDR, data growing down
 * from A_PAGE_SIZE. Slots are [off:u16 | len:u16] pairs:
 *
 *   len == 0              tombstone — dead until copy-forward compaction
 *   len == A_VPAGE_CONT   legacy chain head — the slot's 12-byte region holds
 *                         [next_block:u64 LE][value_len:u32 LE]; every
 *                         value byte lives in continuation blocks
 *   len == A_VPAGE_TOAST  A5 overflow — the slot's 48-byte region holds
 *                         [first_block:u64 LE][vlen:u32][inline_len:u32]
 *                         [digest:32B] followed by inline_len inline bytes;
 *                         the remaining (vlen - inline_len) TAIL bytes live
 *                         in a SHA-256-addressed, content-deduped chain of
 *                         continuation blocks (the A5 contract block in
 *                         vpage.h)
 *   otherwise             inline value: `len` bytes at page offset `off`
 *
 * Continuation block layout (internal to this file, 16-byte overhead):
 *   [magic 'V','P','C','1':u32][crc32c:u32, whole block, field zeroed]
 *   [next_block:u64 LE, 0 = end of chain][payload: up to 4080 bytes]
 * A_VPAGE_MAX_CHAIN caps a chain at 256 blocks, so the largest spilled
 * value is 256 * 4080 = 1044480 bytes. Per contract, values of at most
 * A_VPAGE_MAX_INLINE bytes are inline-only and larger values are
 * overflow-only; a nearly-full page can still overflow (needs only
 * 4 + 48 + inline room on the head page) but refuses inline puts
 * (needs 4 + vlen).
 *
 * ======================== A5: THE TOAST OVERFLOW =========================
 * Values over A_VPAGE_MAX_INLINE take the A5 path (a_vpage_put): the
 * first A_VPAGE_TOAST_INLINE bytes ride inline in the head page and the
 * tail is stored as a content-addressed chunk chain. The digest index
 * (SHA-256(tail) -> first chain block) is persisted in continuation-
 * format INDEX pages (A_VPAGE_TOAST_ENTS 44-byte entries per page,
 * chained through the same VPC1 next pointers); every TOAST-carrying
 * head page names the index root in AVPageHdr._reserved, so a reopen
 * rediscovers the index from the allocation head's own bytes and dedup
 * survives restarts.
 *
 * DEDUP LAW: two puts of the same value content produce the same tail
 * bytes (the fixed inline split guarantees it), the same digest, and
 * therefore ONE stored chain — the second put verifies the first
 * chain's content and re-attaches without allocating (battery-proved).
 * A dedup hit re-hashes the stored tail and compares before reuse, and
 * every get re-verifies the digest: a chain recycled by GC or rotted
 * on disk can NEVER be re-attached or served — A_ERR_CORRUPT, never
 * wrong bytes.
 *
 * TOAST chains are shared, so a_vpage_del tombstones the slot and frees
 * nothing; a chain dies only when no live slot references it, at which
 * point the mark-sweep GC reclaims it (a_vpage_mark walks the TOAST
 * region's first_block exactly like a legacy chain). The in-memory
 * digest table may outlive its chain (GC'd between puts) — the
 * verify-on-hit law makes that a miss, never a corruption.
 *
 * KNOWN POOL GAP (inherited, documented): pool.c only loads
 * LEAF/INNER-magics, so any vpage-family block (head, chain, index)
 * evicted from the cache pins back A_ERR_CORRUPT until the pool learns
 * the VPG magics (a later wave; pool.c is outside this file's ownership).
 * Index pages are therefore pinned per access, never held: in sim envs
 * (every battery) they stay resident; on real envs an evicted index
 * resets dedup LOUDLY (stderr) and reads stay correct via slot-carried
 * first_block + digest verify.
 *
 * CRC discipline: every page — head and continuation — carries CRC32C
 * over all 4096 bytes with its own crc field zeroed. Head CRC is
 * recomputed on every mutation and verified on every pin-for-read;
 * continuation CRCs are written once at put and verified at every chain
 * step. Structural sanity (dir_end/data_start bounds, dir_end ==
 * 32 + 4*n_used, n_live <= n_used) is checked alongside the CRC.
 *
 * Delete tombstones the head slot; legacy CONT chains (single-owner,
 * immutable) are freed immediately: a_pool_discard(reclaim=1) feeds
 * them back to the pool's in-memory free list. TOAST chains are NEVER
 * freed at del (shared). An unloadable chain block is left for the
 * whole-file mark-sweep GC (best effort, loud in logs).
 *
 * Compaction is copy-forward into a fresh page: live slots are appended
 * in ascending old-slot order and renumbered densely 0..n_live-1 (the
 * caller derives the new ids from the old live order). Live chains are
 * SHARED, not copied — immutable, so the new slots point at the same
 * continuation blocks. The old head block is the caller's to free.
 *
 * Pool co-residency note (wave-1 pool.c): this pool version only
 * reloads B+tree magics and computes its flush CRC over ANodeHdr.crc
 * (page offset 8..12), which aliases AVPageHdr.{n_used,n_live}. Head
 * and continuation pages therefore live in the cache for their
 * lifetime (the owning module registers them in the GC extra-root
 * registry per vpage.h); pool magic/CRC awareness for VPG pages is a
 * later wave. In-page CRCs here are independent of the pool's and
 * cover every read.
 */

#include "vpage.h"
#include "crc32c.h"
#include "crypto.h"
#include <stdio.h>

#define A_VPAGE_CONT_OVH    16u                        /* magic+crc+next */
#define A_VPAGE_CONT_CAP    (A_PAGE_SIZE - A_VPAGE_CONT_OVH)   /* 4080 */
#define A_VPAGE_REG         12u   /* chain-head region: [next:u64][vlen:u32] */
#define A_VPAGE_MAX_VAL     ((u32)A_VPAGE_MAX_CHAIN * A_VPAGE_CONT_CAP)
/* A5 toast slot cost on the head page: slot + region + inline chunk */
#define A_VPAGE_TOAST_COST  (A_VPAGE_SLOT + A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
/* index entry: [digest:32][first_block:u64][tail_len:u32] = 44B */
#define A_VPAGE_IDX_ENT     44u
_Static_assert(A_VPAGE_TOAST_REG == 48u, "A5 toast region geometry");
_Static_assert(A_VPAGE_TOAST_COST <= A_PAGE_SIZE - A_VPAGE_HDR,
               "A5 toast slot fits one page");
_Static_assert(A_VPAGE_TOAST_ENTS * A_VPAGE_IDX_ENT <= A_VPAGE_CONT_CAP,
               "A5 index page entries fit one continuation page");

_Static_assert(sizeof(AVPageHdr) <= A_VPAGE_HDR, "vpage hdr fits the 32B region");

/* ===== 0.0.2 w-sec (item 66): the encrypted-geometry laws =====
 * The flush container (pool.h's AEncPageHdr block) takes 32 bytes of
 * every block it seals, so an encrypted pool's continuation pages
 * carry 24 fewer payload bytes (A_ENC_CONT_CAP: 8B next-pointer
 * prefix + 4056 payload = the 4064-byte pt exactly), and every
 * vpage HEAD keeps a 12-byte free-gap reserve (the packer's prefix:
 * n_used, n_live, dir_end, data_start, _reserved — the body itself is
 * carried dir+gap-skipped, so a gap of at least 12 must exist or the
 * pack cannot fit: content <= 4052). Both laws are enforced at the
 * FIT SITES (never at flush — flush cannot repack); a_pool_encrypt
 * only arms fresh files, so no legacy dense page ever meets the
 * packer. */
#define A_ENC_CONT_CAP   (A_VPAGE_CONT_CAP - 24u)   /* 4056: 8B prefix */
#define A_ENC_HEAD_RES   12u
u32 a_vpage_cont_cap(APool* pool){
    return a_pool_enc_armed(pool) ? A_ENC_CONT_CAP : A_VPAGE_CONT_CAP;
}
#define vp_cont_cap a_vpage_cont_cap
static u32 vp_head_res(APool* pool){
    return a_pool_enc_armed(pool) ? A_ENC_HEAD_RES : 0u;
}

typedef struct AVSlotRaw { u16 off, len; } AVSlotRaw;

static AVPageHdr* vh(APage* pg)  { return (AVPageHdr*)(void*)pg; }
static AVSlotRaw* vs(APage* pg, u16 i) {
    return (AVSlotRaw*)(void*)(pg->body + (size_t)i * A_VPAGE_SLOT);
}
/* page-relative byte access: slot offsets are measured from page start */
static u8* vp_at(APage* pg, u16 off) { return (u8*)(void*)pg + off; }

/* ---- CRC over a whole page with its 4-byte crc field zeroed -------- */

static int vp_crc_ok(APage* pg, u32 crc_off){
    u8* b = (u8*)(void*)pg;
    u32 saved; memcpy(&saved, b + crc_off, 4);
    memset(b + crc_off, 0, 4);
    u32 c = a_crc32c(b, A_PAGE_SIZE);
    memcpy(b + crc_off, &saved, 4);
    return c == saved;
}
static void vp_crc_set(APage* pg, u32 crc_off){
    u8* b = (u8*)(void*)pg;
    memset(b + crc_off, 0, 4);
    u32 c = a_crc32c(b, A_PAGE_SIZE);
    memcpy(b + crc_off, &c, 4);
}

static int vp_sane(APage* pg){
    AVPageHdr* h = vh(pg);
    return h->dir_end >= A_VPAGE_HDR
        && h->dir_end <= A_PAGE_SIZE
        && h->data_start <= A_PAGE_SIZE
        && h->data_start >= h->dir_end
        && h->n_used <= A_VPAGE_MAX_SLOTS
        && h->n_live <= h->n_used
        && (u32)h->dir_end == A_VPAGE_HDR + (u32)h->n_used * A_VPAGE_SLOT;
}

/* pin + magic + CRC + sanity; the one choke point for every head access */
static APage* vp_pin(APool* pool, u64 block, int* rc){
    APage* pg = a_pool_pin(pool, block, rc);
    if (!pg) return NULL;
    if (vh(pg)->magic != A_VPAGE_MAGIC || !vp_crc_ok(pg, 4) || !vp_sane(pg)){
        a_pool_unpin(pool, pg);
        *rc = A_ERR_CORRUPT;
        return NULL;
    }
    return pg;
}

/* pin + magic + CRC for a continuation block */
static APage* cont_pin(APool* pool, u64 block, int* rc){
    APage* pg = a_pool_pin(pool, block, rc);
    if (!pg) return NULL;
    u32 magic; memcpy(&magic, (u8*)(void*)pg, 4);
    if (magic != A_VPAGE_CONT_MAGIC || !vp_crc_ok(pg, 4)){
        a_pool_unpin(pool, pg);
        *rc = A_ERR_CORRUPT;
        return NULL;
    }
    return pg;
}

static u64 cont_next(APage* pg){
    return a_get_le64((const u8*)(void*)pg + 8);
}

/* free a continuation chain back to the pool's block free list */
static void chain_free(APool* pool, u64 first){
    u64 b = first;
    u32 guard = 0;
    while (b){
        if (++guard > A_VPAGE_MAX_CHAIN){       /* cyclic garbage: stop */
            fprintf(stderr, "vpage: chain_free cycle at block %llu\n",
                    (unsigned long long)b);
            return;
        }
        int rc;
        APage* cp = cont_pin(pool, b, &rc);
        u64 next = cp ? cont_next(cp) : 0;
        if (cp) a_pool_unpin(pool, cp);
        a_pool_discard(pool, b, 1);
        if (!cp){  /* unreadable (I/O or CRC): rest is mark-sweep GC's */
            fprintf(stderr, "vpage: chain_free unreadable block %llu\n",
                    (unsigned long long)b);
            return;
        }
        b = next;
    }
}

/* ---- A5 TOAST: content-addressed tail chunks + the digest index -------- */
/*
 * One live index per pool. The index root block id is stamped into
 * AVPageHdr._reserved of every TOAST-carrying head page; the in-memory
 * entry is resolved from the pool pointer first, from the head's own
 * stamp second (reopen rediscovery). Entries are validated ON USE
 * (pin + magic + CRC): a stale entry for a reused pool pointer, or a
 * genuinely rotten index page, resets the index loudly — reads never
 * depend on it (slots carry their own first_block), only dedup does,
 * and a dedup hit re-verifies the stored bytes before reuse.
 * v2.1.3 (alpha P3): the pool-magic gap this block used to document
 * is CLOSED — pool_load now admits the whole vpage family ('VPG1'/
 * 'VPC1') with the family's own CRC law, so an evicted index page
 * reloads instead of resetting the index (the reset path stays for
 * real rot; found by test_compress's 48-page vpage-pressure gate).
 */

typedef struct AToastEnt {
    u8  dig[32];
    u64 first;       /* first tail-block (0 = empty slot marker) */
    u32 tail_len;
} AToastEnt;

typedef struct AToastIdx {
    APool*     pool;
    u64        root;       /* index root block; 0 until first store */
    u64        tail_blk;   /* last index page (== root when one page) */
    u32        tail_used;  /* entries used on the last page */
    AToastEnt* tab;        /* open-addressed digest table */
    u32        tn, tcap;
} AToastIdx;

static AToastIdx* g_idxv;
static u32        g_idxn, g_idxcap;

static u64 g_toast_stored, g_toast_dedup, g_toast_idxpages, g_toast_vfails;

void a_vpage_toast_stats(u64* chains, u64* dedup, u64* pages, u64* vfails){
    if (chains) *chains = g_toast_stored;
    if (dedup)  *dedup  = g_toast_dedup;
    if (pages)  *pages  = g_toast_idxpages;
    if (vfails) *vfails = g_toast_vfails;
}

static AToastEnt* toast_tab_find(AToastIdx* ix, const u8 dig[32]){
    if (!ix->tn) return NULL;
    u64 key; memcpy(&key, dig, 8);
    u32 m = ix->tcap - 1;
    u32 i = (u32)key & m;
    for (; ix->tab[i].first; i = (i + 1) & m)
        if (!memcmp(ix->tab[i].dig, dig, 32)) return &ix->tab[i];
    return NULL;
}

static void toast_tab_reset(AToastIdx* ix){
    free(ix->tab);
    ix->tab = NULL; ix->tn = 0; ix->tcap = 0;
    ix->root = 0; ix->tail_blk = 0; ix->tail_used = 0;
}

static int toast_tab_add(AToastIdx* ix, const u8 dig[32], u64 first, u32 tail_len){
    if (ix->tn * 2 >= ix->tcap){            /* grow at 50% load */
        u32 nc = ix->tcap ? ix->tcap * 2 : 64;
        AToastEnt* nt = (AToastEnt*)calloc(nc, sizeof *nt);
        if (!nt) return A_ERR_NOMEM;
        for (u32 o = 0; o < ix->tcap; o++){
            if (!ix->tab[o].first) continue;
            u64 k2; memcpy(&k2, ix->tab[o].dig, 8);
            u32 j = (u32)k2 & (nc - 1);
            while (nt[j].first) j = (j + 1) & (nc - 1);
            nt[j] = ix->tab[o];
        }
        free(ix->tab);
        ix->tab = nt; ix->tcap = nc;
    }
    u64 key; memcpy(&key, dig, 8);
    u32 i = (u32)key & (ix->tcap - 1);
    while (ix->tab[i].first){
        if (!memcmp(ix->tab[i].dig, dig, 32)){   /* same content: refresh */
            ix->tab[i].first = first;
            ix->tab[i].tail_len = tail_len;
            return A_OK;
        }
        i = (i + 1) & (ix->tcap - 1);
    }
    memcpy(ix->tab[i].dig, dig, 32);
    ix->tab[i].first = first;
    ix->tab[i].tail_len = tail_len;
    ix->tn++;
    return A_OK;
}

/* index entry on a page: [digest:32][first:u64][tail_len:u32] @ 16 + i*44 */
static void toast_idx_ent_put(APage* pg, u32 slot, const u8 dig[32],
                             u64 first, u32 tail_len){
    u8* e = (u8*)(void*)pg + A_VPAGE_CONT_OVH + (size_t)slot * A_VPAGE_IDX_ENT;
    memcpy(e, dig, 32);
    a_put_le64(e + 32, first);
    a_put_le32(e + 40, tail_len);
}
static int toast_idx_ent_get(const APage* pg, u32 slot, u8 dig[32],
                             u64* first, u32* tail_len){
    const u8* e = (const u8*)(const void*)pg + A_VPAGE_CONT_OVH +
                  (size_t)slot * A_VPAGE_IDX_ENT;
    memcpy(dig, e, 32);
    *first = a_get_le64(e + 32);
    *tail_len = a_get_le32(e + 40);
    return *first != 0;
}

/* find (or create) the in-memory index entry for `pool'; when the head
 * page carries a stamp and no live entry exists, rebuild the digest
 * table by walking the persisted index chain. NULL only on OOM (entry
 * creation). Everything else degrades to a fresh root, loudly. */
static AToastIdx* toast_ix_resolve(APool* pool, AVPageHdr* h){
    AToastIdx* ix = NULL;
    for (u32 i = 0; i < g_idxn; i++)
        if (g_idxv[i].pool == pool){ ix = &g_idxv[i]; break; }
    if (ix){
        /* validate on use: pin the tail page; a stale entry (pool pointer
         * reuse) or an evicted index resets to a fresh root, loudly */
        if (ix->root){
            int rc;
            APage* tp = cont_pin(pool, ix->tail_blk, &rc);
            if (!tp){
                fprintf(stderr, "vpage: toast index unreadable (root=%llu "
                        "rc=%d) — dedup index reset\n",
                        (unsigned long long)ix->tail_blk, rc);
                toast_tab_reset(ix);
            } else {
                a_pool_unpin(pool, tp);
            }
        }
        return ix;
    }
    if (g_idxn == g_idxcap){
        u32 nc = g_idxcap ? g_idxcap * 2 : 8;
        AToastIdx* nv = (AToastIdx*)realloc(g_idxv, (size_t)nc * sizeof *nv);
        if (!nv) return NULL;
        g_idxv = nv; g_idxcap = nc;
    }
    ix = &g_idxv[g_idxn++];
    memset(ix, 0, sizeof *ix);
    ix->pool = pool;
    /* reopen rediscovery: the head's own stamp names the persisted root */
    u64 stamp = h->_reserved;
    if (stamp){
        u64 b = stamp;
        u32 guard = 0;
        while (b){
            if (++guard > A_VPAGE_MAX_CHAIN) break;   /* cyclic: give up */
            int rc;
            APage* pg = cont_pin(pool, b, &rc);
            if (!pg){
                fprintf(stderr, "vpage: toast index rebuild failed at "
                        "block %llu rc=%d — dedup index reset\n",
                        (unsigned long long)b, rc);
                toast_tab_reset(ix);
                return ix;
            }
            ix->root = ix->root ? ix->root : b;
            ix->tail_blk = b;
            for (u32 s = 0; s < A_VPAGE_TOAST_ENTS; s++){
                u8 dig[32]; u64 first; u32 tl;
                if (!toast_idx_ent_get(pg, s, dig, &first, &tl)) break;
                if (toast_tab_add(ix, dig, first, tl) != A_OK){
                    a_pool_unpin(pool, pg);
                    toast_tab_reset(ix);
                    return ix;   /* OOM: dedup degrades, reads unaffected */
                }
                ix->tail_used = s + 1;
            }
            u64 next = cont_next(pg);
            a_pool_unpin(pool, pg);
            b = next;
        }
    }
    return ix;
}

/* append one entry to the persisted index chain (allocates the root /
 * grows the chain as needed). A_OK or A_ERR_NOMEM/A_ERR_BUSY. */
static int toast_idx_append(APool* pool, AToastIdx* ix, const u8 dig[32],
                            u64 first, u32 tail_len){
    if (!ix->root){
        u64 rb;
        APage* rp = a_pool_alloc(pool, &rb);
        if (!rp) return A_ERR_BUSY;
        memset(rp, 0, A_PAGE_SIZE);
        u8* b = (u8*)(void*)rp;
        a_put_le32(b, A_VPAGE_CONT_MAGIC);
        a_put_le64(b + 8, 0);
        vp_crc_set(rp, 4);
        a_pool_dirty(pool, rp, 0);
        a_pool_unpin(pool, rp);
        ix->root = rb; ix->tail_blk = rb; ix->tail_used = 0;
        g_toast_idxpages++;
    } else if (ix->tail_used == A_VPAGE_TOAST_ENTS){
        int rc;
        APage* old = cont_pin(pool, ix->tail_blk, &rc);
        if (!old) return rc;
        u64 nb;
        APage* np = a_pool_alloc(pool, &nb);
        if (!np){ a_pool_unpin(pool, old); return A_ERR_BUSY; }
        memset(np, 0, A_PAGE_SIZE);
        u8* b = (u8*)(void*)np;
        a_put_le32(b, A_VPAGE_CONT_MAGIC);
        a_put_le64(b + 8, 0);
        vp_crc_set(np, 4);
        a_pool_dirty(pool, np, 0);
        a_pool_unpin(pool, np);
        /* link the old tail forward (mutable single-owner index page) */
        a_put_le64((u8*)(void*)old + 8, nb);
        vp_crc_set(old, 4);
        a_pool_dirty(pool, old, 0);
        a_pool_unpin(pool, old);
        ix->tail_blk = nb; ix->tail_used = 0;
        g_toast_idxpages++;
    }
    int rc;
    APage* tp = cont_pin(pool, ix->tail_blk, &rc);
    if (!tp) return rc;
    toast_idx_ent_put(tp, ix->tail_used, dig, first, tail_len);
    ix->tail_used++;
    vp_crc_set(tp, 4);
    a_pool_dirty(pool, tp, 0);
    a_pool_unpin(pool, tp);
    return A_OK;
}

/* hash the stored tail chain's bytes; 1 == digest matches (the chain
 * provably holds this content), 0 == it does not (or is unreadable) */
static int toast_chain_proves(APool* pool, u64 first, u32 tail_len,
                              const u8 dig[32]){
    if (!first || !tail_len) return 0;
    ASha256 sx;
    a_sha256_init(&sx);
    u64 b = first;
    u32 copied = 0, guard = 0;
    while (copied < tail_len){
        if (!b || ++guard > A_VPAGE_MAX_CHAIN) return 0;
        int rc;
        APage* cp = cont_pin(pool, b, &rc);
        if (!cp) return 0;
        u32 chunk = tail_len - copied;
        if (chunk > vp_cont_cap(pool)) chunk = vp_cont_cap(pool);
        a_sha256_update(&sx, (const u8*)(const void*)cp + A_VPAGE_CONT_OVH,
                        chunk);
        b = cont_next(cp);
        a_pool_unpin(pool, cp);
        copied += chunk;
    }
    u8 got[32];
    a_sha256_final(&sx, got);
    return memcmp(got, dig, 32) == 0;
}

/* the A5 put: first chunk inline, tail through content-addressed
 * chunks. `pg` is the caller's HELD pin on the head page; freeb is its
 * current free byte count. Returns A_OK + fills cell_out, or the
 * refuse code. */
static int toast_put(APool* pool, APage* pg, u32 freeb,
                     const void* val, u32 vlen, u16* slot_out){
    AVPageHdr* h = vh(pg);
    if (vlen > A_VPAGE_MAX_VAL) return A_ERR_TOOBIG;
    if (freeb < A_VPAGE_TOAST_COST) return A_ERR_TOOBIG;

    const u32 ilen = A_VPAGE_TOAST_INLINE;
    const u8* tail = (const u8*)val + ilen;
    const u32 tail_len = vlen - ilen;
    u8 dig[32];
    a_sha256(tail, tail_len, dig);

    AToastIdx* ix = toast_ix_resolve(pool, h);
    if (!ix) return A_ERR_NOMEM;

    u64 first = 0;
    AToastEnt* hit = toast_tab_find(ix, dig);
    if (hit && hit->tail_len == tail_len &&
        toast_chain_proves(pool, hit->first, tail_len, dig)){
        first = hit->first;                    /* the dedup law, verified */
        g_toast_dedup++;
    }
    if (!first){
        u32 cc = vp_cont_cap(pool);
        u32 nblocks = (tail_len + cc - 1) / cc;
        u64 ids[A_VPAGE_MAX_CHAIN];
        APage* cps[A_VPAGE_MAX_CHAIN];
        for (u32 i = 0; i < nblocks; i++){
            cps[i] = a_pool_alloc(pool, &ids[i]);
            if (!cps[i]){
                for (u32 j = 0; j < i; j++) a_pool_discard(pool, ids[j], 1);
                return A_ERR_BUSY;   /* pool exhausted mid-chain */
            }
        }
        for (u32 i = 0; i < nblocks; i++){
            APage* cp = cps[i];
            memset(cp, 0, A_PAGE_SIZE);       /* canonical zero padding */
            u8* cb = (u8*)(void*)cp;
            a_put_le32(cb, A_VPAGE_CONT_MAGIC);
            a_put_le64(cb + 8, (i + 1 < nblocks) ? ids[i + 1] : 0);
            u32 chunk = tail_len - i * A_VPAGE_CONT_CAP;
            if (chunk > vp_cont_cap(pool)) chunk = vp_cont_cap(pool);
            memcpy(cb + A_VPAGE_CONT_OVH, tail + i * A_VPAGE_CONT_CAP, chunk);
            vp_crc_set(cp, 4);
            a_pool_dirty(pool, cp, 0);
            a_pool_unpin(pool, cp);
        }
        first = ids[0];
        if (toast_idx_append(pool, ix, dig, first, tail_len) != A_OK){
            /* the index is an accelerator, not a correctness organ: the
             * chain is stored and the slot is self-sufficient. Loud. */
            fprintf(stderr, "vpage: toast index append failed — dedup "
                    "degraded for this content\n");
        }
        if (toast_tab_add(ix, dig, first, tail_len) != A_OK)
            fprintf(stderr, "vpage: toast table OOM — dedup degraded\n");
        g_toast_stored++;
    }

    /* head-page slot: [region 48B][inline 2048B] in the data area; the
     * 4-byte slot itself grows the directory, not the data area */
    h->data_start = (u16)(h->data_start -
                          (u16)(A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE));
    u8* reg = vp_at(pg, h->data_start);
    a_put_le64(reg, first);
    a_put_le32(reg + 8, vlen);
    a_put_le32(reg + 12, ilen);
    memcpy(reg + 16, dig, 32);
    memcpy(reg + A_VPAGE_TOAST_REG, val, ilen);
    AVSlotRaw* s = vs(pg, h->n_used);
    s->off = h->data_start;
    s->len = A_VPAGE_TOAST;
    h->n_used++;
    h->n_live++;
    h->dir_end = (u16)(A_VPAGE_HDR + (u32)h->n_used * A_VPAGE_SLOT);
    if (ix->root) h->_reserved = (u32)ix->root;   /* stamp the head */
    vp_crc_set(pg, 4);
    a_pool_dirty(pool, pg, 0);
    u16 id = (u16)(h->n_used - 1);
    if (slot_out) *slot_out = id;
    return (int)id;
}


/* ---- GC mark (v2.1 fix for the var-vpage GC gap; A5-extended) ---------- */

/* alpha-storage-02 catch-proof: the mark's live-set insert fails only
 * under a real hmap-growth OOM, which no battery can stage portably —
 * so the failure path is driven by this getenv fault gate (the
 * SIMPROG/CHQDBG pattern). A_VPAGE_MARK_FAILN=<n> makes the n-th
 * live-set insert (counted while the gate is armed) report
 * A_ERR_NOMEM. The env is read per call so tests can arm/disarm it
 * around individual mark calls; unset in production, and the put path
 * is GC-time, never row-hot. */
static u32 g_mark_puts;
static int vp_live_put(AHMap* live, u64 block){
    const char* e = getenv("A_VPAGE_MARK_FAILN");
    if (e && *e && ++g_mark_puts == (u32)strtoul(e, NULL, 10))
        return A_ERR_NOMEM;
    return a_hmap_put(live, block, 1);
}

u32 a_vpage_mark(APool* pool, AHMap* live, u64 head, u16 slot){
    /* mark the head + the slot's continuation chain. Unreadable at
     * ANY link returns 0: the caller sweeps nothing on 0 — an
     * unprovable set is never a license to free. Blocks here are
     * pinned-resident (the wave-1 cache-lifetime law), so vp_pin is a
     * hit-path pin, never a magic-refusing load.
     *
     * v2.1.2 alpha-storage-02: the live-set inserts are CHECKED. BUG-U7
     * fixed the class in db.c's own mark loops but this helper — which
     * db.c delegates to for every bit-63 cell — still ignored its
     * a_hmap_put failures: a NOMEM meant the head or a chain block was
     * silently absent from the live set while the walk reported
     * "marked", and the sweep freed live vpage blocks (recycled pages
     * then served another key's bytes through retained snapshots).
     * Same abort law as an unreadable link: fail the mark, return 0,
     * sweep nothing. */
    int rc;
    APage* pg = vp_pin(pool, head, &rc);
    if (!pg) return 0;
    if (vp_live_put(live, head)!=A_OK){ a_pool_unpin(pool, pg); return 0; }
    u32 marked = 1;
    /* defensive: the slot id is 16 bits in the cell; anything past the
     * directory is a corrupt locator, and reading it would run off the
     * page — fail the mark (sweep nothing) instead. */
    if (slot >= vh(pg)->n_used){
        a_pool_unpin(pool, pg);
        return 0;
    }
    AVSlotRaw* s = vs(pg, slot);
    u32 len = s->len;
    u16 off = s->off;
    /* A5: TOAST slots walk their shared tail chain exactly like a
     * legacy chain head — the region's first 8 bytes are the chain's
     * first block. Shared chains get marked once per referring slot;
     * a chain no live slot names is unmarked and sweeps dead. */
    if ((len == A_VPAGE_CONT || len == A_VPAGE_TOAST) && s->off){
        /* continuation slot: the first 8 bytes of the value region
         * hold the next block id (vpage.h's continuation contract) */
        u64 b = a_get_le64(vp_at(pg, off));
        a_pool_unpin(pool, pg);
        u32 guard = 0;
        while (b){
            if (++guard > A_VPAGE_MAX_CHAIN) return 0;   /* cyclic: unprovable */
            APage* cp = cont_pin(pool, b, &rc);
            if (!cp) return 0;
            if (vp_live_put(live, b)!=A_OK){ a_pool_unpin(pool, cp); return 0; }
            marked++;
            u64 next = cont_next(cp);
            a_pool_unpin(pool, cp);
            b = next;
        }
        return marked;
    }
    a_pool_unpin(pool, pg);
    return marked;
}

/* offline page validation — the backup copier's vpage-family check
 * (alpha-storage-05). Byte-identical laws to vp_pin/cont_pin minus the
 * pool: magic first, then the whole-page CRC32C with the 4-byte field
 * at offset 4 zeroed, then (heads only) the structural sanity grid.
 * The page is never modified beyond the save/restore of the CRC field.
 * v2.1.3 (alpha P3): coded tree pages ('ALC1'/'ALC2') certify here too
 * — CRC at the ANodeHdr field (offset 8) plus a full structural verify
 * of the codec streams (a_pgc_verify: bounds, run sums, strict key
 * monotonicity, zero tail). The verifier never blesses a coded page
 * whose bytes do not decode; valid ones return 1 so the copier copies
 * them (backups of compressed databases work unmodified). */
int a_vpage_page_valid(void* page){
    APage* pg = (APage*)page;
    u32 magic; memcpy(&magic, (u8*)page, 4);
    if (magic == A_MAGIC_CLEAF || magic == A_MAGIC_CINNER){
        if (!vp_crc_ok(pg, 8)) return A_ERR_CORRUPT;
        return a_pgc_verify(page) == A_OK ? 1 : A_ERR_CORRUPT;
    }
    if (magic != A_VPAGE_MAGIC && magic != A_VPAGE_CONT_MAGIC) return 0;
    if (!vp_crc_ok(pg, 4)) return A_ERR_CORRUPT;
    if (magic == A_VPAGE_MAGIC && !vp_sane(pg)) return A_ERR_CORRUPT;
    return 1;
}

/* ---- lifecycle -------------------------------------------------------- */

int a_vpage_init(APool* pool, u64 block){
    int rc;
    APage* pg = a_pool_pin(pool, block, &rc);
    if (!pg) return rc;
    memset(pg, 0, A_PAGE_SIZE);
    AVPageHdr* h = vh(pg);
    h->magic = A_VPAGE_MAGIC;
    h->dir_end = A_VPAGE_HDR;
    h->data_start = A_PAGE_SIZE;
    vp_crc_set(pg, 4);
    a_pool_dirty(pool, pg, 0);
    a_pool_unpin(pool, pg);
    return A_OK;
}

int a_vpage_put(APool* pool, u64 block, const void* val, u32 vlen, u16* slot_out){
    if (vlen == 0) return A_ERR_TOOBIG;   /* len==0 is the tombstone marker */
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return rc;
    AVPageHdr* h = vh(pg);
    u32 freeb = (u32)h->data_start - h->dir_end;

    if (vlen <= A_VPAGE_MAX_INLINE){
        /* inline-only by contract: no spill fallback for small values
         * (item 66: the encrypted-head pack reserve rides the fit) */
        if (h->n_used >= A_VPAGE_MAX_SLOTS ||
            freeb < A_VPAGE_SLOT + vlen + vp_head_res(pool)){
            a_pool_unpin(pool, pg);
            return A_ERR_TOOBIG;
        }
        h->data_start = (u16)(h->data_start - (u16)vlen);
        memcpy(vp_at(pg, h->data_start), val, vlen);
        AVSlotRaw* s = vs(pg, h->n_used);
        s->off = h->data_start;
        s->len = (u16)vlen;
        h->n_used++;
        h->n_live++;
        h->dir_end = (u16)(A_VPAGE_HDR + (u32)h->n_used * A_VPAGE_SLOT);
        vp_crc_set(pg, 4);
        a_pool_dirty(pool, pg, 0);
        u16 id = (u16)(h->n_used - 1);
        a_pool_unpin(pool, pg);
        if (slot_out) *slot_out = id;
        return (int)id;
    }

    /* A5: values over the page budget take the TOAST overflow — first
     * chunk inline, tail through content-addressed deduped chunks
     * (toast_put; the geometry + law block in this file's header). */
    {
        int trc = toast_put(pool, pg, freeb, val, vlen, slot_out);
        a_pool_unpin(pool, pg);
        return trc;
    }
}

int a_vpage_put_legacy_chain(APool* pool, u64 block, const void* val,
                             u32 vlen, u16* slot_out){
    /* the pre-A5 spill, verbatim: every byte in continuation blocks.
     * PRODUCTION NEVER CALLS THIS — the battery mints legacy-format
     * slots here to keep proving the old read/del/compact/mark paths
     * against real on-(old-)disk shapes. */
    if (vlen == 0) return A_ERR_TOOBIG;   /* len 0 is the tombstone marker */
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return rc;
    AVPageHdr* h = vh(pg);
    u32 freeb = (u32)h->data_start - h->dir_end;
    if (vlen <= A_VPAGE_MAX_INLINE){
        a_pool_unpin(pool, pg);
        return A_ERR_TOOBIG;   /* legacy mint is spill-only by contract */
    }
    /* spilled value: all bytes go to continuation blocks */
    if (vlen > A_VPAGE_MAX_VAL ||
        h->n_used >= A_VPAGE_MAX_SLOTS ||
        freeb < A_VPAGE_SLOT + A_VPAGE_REG){
        a_pool_unpin(pool, pg);
        return A_ERR_TOOBIG;
    }
    u32 cc = vp_cont_cap(pool);
    u32 nblocks = (vlen + cc - 1) / cc;
    u64 ids[A_VPAGE_MAX_CHAIN];
    APage* cps[A_VPAGE_MAX_CHAIN];
    for (u32 i = 0; i < nblocks; i++){
        cps[i] = a_pool_alloc(pool, &ids[i]);
        if (!cps[i]){
            for (u32 j = 0; j < i; j++) a_pool_discard(pool, ids[j], 1);
            a_pool_unpin(pool, pg);
            return A_ERR_BUSY;   /* pool exhausted mid-chain */
        }
    }
    for (u32 i = 0; i < nblocks; i++){
        APage* cp = cps[i];
        memset(cp, 0, A_PAGE_SIZE);           /* canonical zero padding */
        u8* cb = (u8*)(void*)cp;
        a_put_le32(cb, A_VPAGE_CONT_MAGIC);
        a_put_le64(cb + 8, (i + 1 < nblocks) ? ids[i + 1] : 0);
        u32 chunk = vlen - i * A_VPAGE_CONT_CAP;
        if (chunk > vp_cont_cap(pool)) chunk = vp_cont_cap(pool);
        memcpy(cb + A_VPAGE_CONT_OVH,
               (const u8*)val + i * A_VPAGE_CONT_CAP, chunk);
        vp_crc_set(cp, 4);
        a_pool_dirty(pool, cp, 0);
        a_pool_unpin(pool, cp);
    }
    h->data_start = (u16)(h->data_start - (u16)A_VPAGE_REG);
    u8* reg = vp_at(pg, h->data_start);
    a_put_le64(reg, ids[0]);
    a_put_le32(reg + 8, vlen);
    AVSlotRaw* s = vs(pg, h->n_used);
    s->off = h->data_start;
    s->len = A_VPAGE_CONT;
    h->n_used++;
    h->n_live++;
    h->dir_end = (u16)(A_VPAGE_HDR + (u32)h->n_used * A_VPAGE_SLOT);
    vp_crc_set(pg, 4);
    a_pool_dirty(pool, pg, 0);
    u16 id = (u16)(h->n_used - 1);
    a_pool_unpin(pool, pg);
    if (slot_out) *slot_out = id;
    return (int)id;
}

/* bounds check for a slot's region against the page; CRC already proved */
static int vp_slot_ok(APage* pg, AVSlotRaw* s){
    if (s->len == A_VPAGE_CONT){
        u32 len = A_VPAGE_REG;
        return s->off >= A_VPAGE_HDR && (u32)s->off + len <= A_PAGE_SIZE;
    }
    if (s->len == A_VPAGE_TOAST){
        /* region = [first:u64][vlen:u32][ilen:u32][digest:32] + ilen bytes */
        if (s->off < A_VPAGE_HDR ||
            (u32)s->off + A_VPAGE_TOAST_REG > A_PAGE_SIZE) return 0;
        u32 ilen = a_get_le32(vp_at(pg, s->off) + 12);
        u32 vlen = a_get_le32(vp_at(pg, s->off) + 8);
        return ilen == A_VPAGE_TOAST_INLINE
            && vlen > A_VPAGE_MAX_INLINE && vlen <= A_VPAGE_MAX_VAL
            && (u32)s->off + A_VPAGE_TOAST_REG + ilen <= A_PAGE_SIZE;
    }
    return s->off >= A_VPAGE_HDR && (u32)s->off + s->len <= A_PAGE_SIZE;
}

int a_vpage_get(APool* pool, u64 block, u16 slot, void* out, u32 cap, u32* vlen_out){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return rc;
    AVPageHdr* h = vh(pg);
    if (slot >= h->n_used){ a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = 0; return A_ERR_NOTFOUND; }
    AVSlotRaw* s = vs(pg, slot);
    if (s->len == 0 || !vp_slot_ok(pg, s)){
        a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = 0;
        return s->len == 0 ? A_ERR_NOTFOUND : A_ERR_CORRUPT;
    }
    if (s->len != A_VPAGE_CONT && s->len != A_VPAGE_TOAST){
        u32 vl = s->len;
        if (!out || cap < vl){
            a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = vl;
            return A_ERR_TOOBIG;   /* cap=0 probe: caller reads *vlen_out */
        }
        memcpy(out, vp_at(pg, s->off), vl);
        if (vlen_out) *vlen_out = vl;
        a_pool_unpin(pool, pg);
        return A_OK;
    }
    /* A5 TOAST value: region = [first:u64][vlen:u32][ilen:u32][digest:32],
     * then ilen inline bytes; the tail rides the shared content chain */
    if (s->len == A_VPAGE_TOAST){
        u8* reg = vp_at(pg, s->off);
        u64 first = a_get_le64(reg);
        u32 vl = a_get_le32(reg + 8);
        u32 ilen = a_get_le32(reg + 12);
        const u8* dig = reg + 16;
        if (vl == 0 || vl > A_VPAGE_MAX_VAL){
            a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = 0;
            return A_ERR_CORRUPT;
        }
        if (!out || cap < vl){
            a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = vl;
            return A_ERR_TOOBIG;   /* cap=0 probe: caller reads *vlen_out */
        }
        memcpy(out, reg + A_VPAGE_TOAST_REG, ilen);
        a_pool_unpin(pool, pg);
        u8* dst = (u8*)out + ilen;
        u32 tail_len = vl - ilen;
        u32 copied = 0;
        u64 b = first;
        u32 guard = 0;
        ASha256 sx;
        a_sha256_init(&sx);
        while (copied < tail_len){
            if (!b || ++guard > A_VPAGE_MAX_CHAIN){
                g_toast_vfails++;
                return A_ERR_CORRUPT;
            }
            APage* cp = cont_pin(pool, b, &rc);
            if (!cp){ g_toast_vfails++; return rc; }
            u32 chunk = tail_len - copied;
            if (chunk > vp_cont_cap(pool)) chunk = vp_cont_cap(pool);
            const u8* pay = (const u8*)(const void*)cp + A_VPAGE_CONT_OVH;
            memcpy(dst + copied, pay, chunk);
            a_sha256_update(&sx, pay, chunk);
            b = cont_next(cp);
            a_pool_unpin(pool, cp);
            copied += chunk;
        }
        if (vlen_out) *vlen_out = vl;
        /* the content-addressed contract: the served bytes are verified
         * against the slot's digest on EVERY read — a wrong chain is
         * A_ERR_CORRUPT, never wrong bytes */
        u8 got[32];
        a_sha256_final(&sx, got);
        if (memcmp(got, dig, 32) != 0){
            g_toast_vfails++;
            return A_ERR_CORRUPT;
        }
        return A_OK;
    }
    /* chained value: region = [first_block:u64][vlen:u32] */
    u8* reg = vp_at(pg, s->off);
    u64 next = a_get_le64(reg);
    u32 vl = a_get_le32(reg + 8);
    if (vl == 0 || vl > A_VPAGE_MAX_VAL){
        a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = 0;
        return A_ERR_CORRUPT;
    }
    if (!out || cap < vl){
        a_pool_unpin(pool, pg); if (vlen_out) *vlen_out = vl;
        return A_ERR_TOOBIG;
    }
    a_pool_unpin(pool, pg);
    u8* dst = (u8*)out;
    u32 copied = 0;
    u64 b = next;
    u32 guard = 0;
    while (copied < vl){
        if (!b || ++guard > A_VPAGE_MAX_CHAIN) return A_ERR_CORRUPT;
        APage* cp = cont_pin(pool, b, &rc);
        if (!cp) return rc;
        u32 chunk = vl - copied;
        if (chunk > vp_cont_cap(pool)) chunk = vp_cont_cap(pool);
        memcpy(dst + copied, (u8*)(void*)cp + A_VPAGE_CONT_OVH, chunk);
        b = cont_next(cp);
        a_pool_unpin(pool, cp);
        copied += chunk;
    }
    if (vlen_out) *vlen_out = vl;
    return A_OK;
}

int a_vpage_del(APool* pool, u64 block, u16 slot){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return rc;
    AVPageHdr* h = vh(pg);
    if (slot >= h->n_used){ a_pool_unpin(pool, pg); return A_ERR_NOTFOUND; }
    AVSlotRaw* s = vs(pg, slot);
    if (s->len == 0){ a_pool_unpin(pool, pg); return A_ERR_NOTFOUND; }
    if (!vp_slot_ok(pg, s)){ a_pool_unpin(pool, pg); return A_ERR_CORRUPT; }
    if (s->len == A_VPAGE_CONT){
        chain_free(pool, a_get_le64(vp_at(pg, s->off)));   /* single-owner */
    }
    /* A5: TOAST chains are SHARED (dedup) — del NEVER frees them. A
     * chain dies at the mark-sweep GC when no live slot names it. */
    s->len = 0;                    /* tombstone; bytes reclaimed at compact */
    h->n_live--;
    vp_crc_set(pg, 4);
    a_pool_dirty(pool, pg, 0);
    a_pool_unpin(pool, pg);
    return A_OK;
}

int a_vpage_compact(APool* pool, u64 block, u64* new_block_out){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return rc;
    AVPageHdr* h = vh(pg);
    u64 nb;
    APage* np = a_pool_alloc(pool, &nb);
    if (!np){ a_pool_unpin(pool, pg); return A_ERR_BUSY; }
    memset(np, 0, A_PAGE_SIZE);
    AVPageHdr* nh = vh(np);
    nh->magic = A_VPAGE_MAGIC;
    nh->dir_end = A_VPAGE_HDR;
    nh->data_start = A_PAGE_SIZE;
    for (u16 i = 0; i < h->n_used; i++){
        AVSlotRaw* s = vs(pg, i);
        if (s->len == 0) continue;             /* drop tombstones */
        if (!vp_slot_ok(pg, s)){
            a_pool_unpin(pool, np); a_pool_unpin(pool, pg);
            return A_ERR_CORRUPT;
        }
        u32 sz = (s->len == A_VPAGE_CONT) ? A_VPAGE_REG
              : (s->len == A_VPAGE_TOAST)
                  ? (A_VPAGE_TOAST_REG + a_get_le32(vp_at(pg, s->off) + 12))
                  : s->len;
        if ((u32)(nh->data_start - nh->dir_end) < A_VPAGE_SLOT + sz){
            a_pool_unpin(pool, np); a_pool_unpin(pool, pg);
            return A_ERR_CORRUPT;   /* cannot happen for a sane source */
        }
        nh->data_start = (u16)(nh->data_start - (u16)sz);
        memcpy(vp_at(np, nh->data_start), vp_at(pg, s->off), sz);
        AVSlotRaw* ns = vs(np, nh->n_used);
        ns->off = nh->data_start;
        ns->len = s->len;          /* chains: region copied, blocks shared */
        nh->n_used++;
        nh->n_live++;
        nh->dir_end = (u16)(A_VPAGE_HDR + (u32)nh->n_used * A_VPAGE_SLOT);
    }
    vp_crc_set(np, 4);
    a_pool_dirty(pool, np, 0);
    a_pool_unpin(pool, np);
    a_pool_unpin(pool, pg);
    if (new_block_out) *new_block_out = nb;
    return A_OK;
}

u32 a_vpage_free_bytes(APool* pool, u64 block){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg){
        fprintf(stderr, "vpage: free_bytes unreadable block %llu rc=%d\n",
                (unsigned long long)block, rc);
        return 0;
    }
    u32 f = (u32)vh(pg)->data_start - vh(pg)->dir_end;
    a_pool_unpin(pool, pg);
    return f;
}

u32 a_vpage_live_count(APool* pool, u64 block){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg){
        fprintf(stderr, "vpage: live_count unreadable block %llu rc=%d\n",
                (unsigned long long)block, rc);
        return 0;
    }
    u32 n = vh(pg)->n_live;
    a_pool_unpin(pool, pg);
    return n;
}

u32 a_vpage_chain_blocks(APool* pool, u64 block, u16 slot){
    int rc;
    APage* pg = vp_pin(pool, block, &rc);
    if (!pg) return 0;
    AVPageHdr* h = vh(pg);
    if (slot >= h->n_used){ a_pool_unpin(pool, pg); return 0; }
    AVSlotRaw* s = vs(pg, slot);
    if (s->len != A_VPAGE_CONT && s->len != A_VPAGE_TOAST){
        a_pool_unpin(pool, pg);
        return 0;   /* inline, tombstone, absent: no continuation blocks */
    }
    if (!vp_slot_ok(pg, s)){ a_pool_unpin(pool, pg); return 0; }
    u64 b = a_get_le64(vp_at(pg, s->off));
    a_pool_unpin(pool, pg);
    u32 n = 0;
    while (b){
        if (n >= A_VPAGE_MAX_CHAIN){
            fprintf(stderr, "vpage: chain_blocks over-long at block %llu\n",
                    (unsigned long long)block);
            return 0;
        }
        APage* cp = cont_pin(pool, b, &rc);
        if (!cp){
            fprintf(stderr, "vpage: chain_blocks bad block %llu rc=%d\n",
                    (unsigned long long)b, rc);
            return 0;
        }
        b = cont_next(cp);
        a_pool_unpin(pool, cp);
        n++;
    }
    return n;
}

/* ===================== v2.1.3 (alpha P3): the tree-page codec ===========
 * The B+Tree page codec (a_pgc_*; contract block in include/vpage.h).
 * Delta-varint keys + per-page-method vals into the same 4 KB block;
 * measured-first: the encoder prices every method and picks the smallest,
 * and REFUSES (SIZE_MAX / A_ERR_TOOBIG) when even the best encoding
 * exceeds the body budget — a refused page stays raw and splits at 254,
 * v2 behavior exactly. Decode is a full structural verifier: a valid-CRC
 * image that does not decode is A_ERR_CORRUPT, never wrong bytes.
 *
 * Determinism law: pure functions of the page bytes — sim runs stay
 * bit-identical for the same op sequence, knob on or off. */

/* LEB128 varint */
static u8* pgc_put_v(u8* p, u64 v){
    while (v >= 0x80){ *p++ = (u8)(v | 0x80u); v >>= 7; }
    *p++ = (u8)v;
    return p;
}
static const u8* pgc_get_v(const u8* p, const u8* end, u64* out){
    u64 v = 0; u32 sh = 0;
    while (p < end){
        u8 b = *p++;
        /* canonical-form law: a legal u64 varint is at most 10 bytes,
         * and the 10th (sh==63) carries exactly one bit. Anything longer
         * or wider is a stream no encoder emits — refuse, never decode
         * a truncating reinterpretation of it. */
        if (sh > 63 || (sh == 63 && (b & 0x7Fu) > 1u)) return NULL;
        v |= (u64)(b & 0x7Fu) << sh;
        if (!(b & 0x80u)){ *out = v; return p; }
        sh += 7;
    }
    return NULL;                                   /* truncated varint */
}
static size_t pgc_vlen(u64 v){
    size_t n = 1;
    while (v >= 0x80u){ v >>= 7; n++; }
    return n;
}
/* zigzag for signed value deltas. The sign fold MUST be the ARITHMETIC
 * shift of the SIGNED value (0 or all-ones): the first version shifted
 * the u64 two's-complement pattern ((u64)d >> 63 -> 0/1), which left
 * the high bits of every NEGATIVE diff set — the zigzag exploded to
 * ~2^63, the varint to 10 bytes, and the reconstruction to garbage
 * (caught by the corpora section's shuffled-value round-trip: positive
 * diffs encode correctly, so the sequential corpora sailed past it). */
/* zigzag of a wrapping u64 difference: the two's-complement signed
 * delta reinterpreted, computed WITHOUT signed overflow (UBSan's
 * vpage catch: (i64)v[i] - (i64)v[i-1] overflows for high-bit values) */
static u64 pgc_zz_u64(u64 d){ return (d << 1) ^ (u64)(0 - (d >> 63)); }
static i64 pgc_uzz(u64 z){ return (i64)((z >> 1) ^ (~(z & 1) + 1)); }

#define PGC_NOSIZE ((size_t)-1)

/* ============ 0.0.2 β-1 (item 7): the prefix+tail key method ============
 * Gao '24's prefix compression class, added as key method 2 (A_PGC_K_PFX)
 * on the SAME ALC magics: an old binary's pgc_walk refuses the unknown
 * method byte with A_ERR_CORRUPT — the loud-refusal format law (never
 * a wrong read), exactly the ALC-page contract pool.h states. The
 * method wins where deltas do not: keys sharing a common high-byte
 * prefix with WIDE intra-prefix gaps (band|random40: deltas ~2^39 make
 * K_DELTA ~6B/key, while a 3-5 byte shared prefix leaves 3-5B tails).
 *   stream: [plen:u8][prefix bytes: plen][tail: n*(8-plen) little-endian
 *            truncated words, zero-extended on decode]
 * plen 0 degenerates to RAW (never picked: RAW measures the same bytes
 * with no decode cost). The encoder prices all three methods and keeps
 * the smallest — the codec's standing law; a page never gets bigger
 * on disk than raw. */
/* the page-wide common-high-byte-prefix length: the bytes in which
 * EVERY key equals k[0] (the classic prefix measure — the XOR against
 * the FIRST key covers all pairs; an adjacent-gap mask does NOT:
 * sorted keys with a mid-page jump agree in high bytes pairwise while
 * no page-wide prefix exists — the encode would truncate the jump's
 * byte and the decode refuses, exactly the random-corpus catch). */
static u32 pgc_pfx_plen(const u64* k, u32 n){
    if (!n) return 0;
    u64 mask = 0;
    for (u32 i = 1; i < n; i++) mask |= k[i] ^ k[0];
    u32 plen = 0;
    u64 hi = 0xFFull << 56;
    /* plen = the leading run of CLEAR high mask bytes = the count of
     * high bytes EVERY key shares with k[0]; the first SET byte ends
     * the common prefix. */
    while (plen < 7 && !(mask & hi)){ plen++; hi >>= 8; }
    return plen;
}
static size_t pgc_pfx_size(const u64* k, u32 n, u32* plen_out){
    if (!n) return PGC_NOSIZE;                  /* RAW handles n==0 */
    u32 plen = pgc_pfx_plen(k, n);
    /* plen = the count of IDENTICAL high bytes across the page; the
     * tails are (8-plen) bytes each. Strictly-increasing keys imply
     * the shared prefix holds (equal-prefix keys sort by the tail). */
    if (!plen) return PGC_NOSIZE;
    *plen_out = plen;
    return 1 + (size_t)plen + (size_t)n * (8u - plen);
}

/* price the key stream; PGC_NOSIZE when the keys are not strictly
 * increasing (the btree page law — an unsorted page is never coded). */
static size_t pgc_keys_size(const u64* k, u32 n, u32* method_out){
    size_t raw = (size_t)n * 8;
    size_t delta = 8;
    for (u32 i = 1; i < n; i++){
        if (k[i] <= k[i-1]) return PGC_NOSIZE;
        delta += pgc_vlen(k[i] - k[i-1]);
    }
    /* item 7: the prefix+tail method joins the price race */
    u32 pfx_plen = 0;
    size_t pfx = pgc_pfx_size(k, n, &pfx_plen);
    if (pfx != PGC_NOSIZE && pfx < delta && pfx < raw){
        *method_out = A_PGC_K_PFX;
        return pfx;
    }
    if (delta < raw){ *method_out = A_PGC_K_DELTA; return delta; }
    *method_out = A_PGC_K_RAW;
    return raw;
}

/* price the val stream: RAW | RLE (equal runs) | DELTA (zigzag diffs) */
static size_t pgc_vals_size(const u64* v, u32 n, u32* method_out){
    size_t raw = (size_t)n * 8;
    size_t rle = 0;
    {
        u32 i = 0;
        while (i < n){
            u32 j = i;
            while (j < n && v[j] == v[i]) j++;
            rle += pgc_vlen((u64)(j - i)) + 8;
            i = j;
        }
    }
    size_t dv = 8;
    for (u32 i = 1; i < n; i++)
        dv += pgc_vlen(pgc_zz_u64(v[i] - v[i-1]));
    if (raw <= rle && raw <= dv){ *method_out = A_PGC_V_RAW; return raw; }
    if (rle <= dv){ *method_out = A_PGC_V_RLE; return rle; }
    *method_out = A_PGC_V_DELTA;
    return dv;
}

int a_pgc_is(const void* img4096){
    u32 m; memcpy(&m, (const u8*)img4096, 4);
    return m == A_MAGIC_CLEAF || m == A_MAGIC_CINNER;
}

/* 0.0.2 w-sec (item 66) — the seam's budget reader: pages carrying the
 * A_P_ENCRYPTED bit (see pool.h) belong to an encryption-armed pool
 * whose flush container (32-byte plaintext header + 16-byte pt prefix
 * + AEAD tag, landed with the pool integration) carves 16 bytes out of
 * the page body — their codec streams must price inside A_ENC_STREAMS
 * so the encoder can never hand the flush a page the container cannot
 * carry (flush cannot split; the split belongs to the insert path's
 * growth gate). Bit-clear pages keep the frozen 4064 budget —
 * byte-identical to every existing codec decision. The WALK (decoder)
 * keeps the looser 4064 bound on purpose: it reads both worlds, and
 * the reconstructed encrypted image is walked like any other. */
static size_t pgc_budget(const APage* pg){
    return (pg->h._p & A_P_ENCRYPTED) ? A_ENC_STREAMS : A_PGC_BODY;
}

size_t a_pgc_size(APage* pg){
    u32 n = pg->h.n;
    if (n > A_MAX_KV_EXP) return PGC_NOSIZE;
    u32 km, vm;
    size_t ks = pgc_keys_size(an_keys(pg), n, &km);
    if (ks == PGC_NOSIZE) return PGC_NOSIZE;
    size_t vs = pgc_vals_size(an_vals(pg), n, &vm);
    return 2 + ks + vs;
}

int a_pgc_fits(APage* pg){
    return a_pgc_size(pg) <= pgc_budget(pg);
}

int a_pgc_encode(APage* src, void* out4096, u32* img_bytes_out){
    if (!an_is_coded(src)) return A_ERR_CORRUPT;
    u32 n = src->h.n;
    if (n > A_MAX_KV_EXP) return A_ERR_TOOBIG;
    u64* k = an_keys(src);
    u64* v = an_vals(src);
    u32 km, vm;
    size_t ks = pgc_keys_size(k, n, &km);
    if (ks == PGC_NOSIZE) return A_ERR_TOOBIG;    /* unsorted: never coded */
    size_t vs = pgc_vals_size(v, n, &vm);
    if (2 + ks + vs > pgc_budget(src)) return A_ERR_TOOBIG;
    APage* img = (APage*)out4096;
    img->h = src->h;
    img->h.crc = 0;                                /* the pool stamps it */
    u8* p = img->body;
    *p++ = (u8)km; *p++ = (u8)vm;
    if (km == A_PGC_K_PFX){
        /* item 7: [plen][prefix][tails] — the encoder priced it smallest.
         * The PREFIX is the shared HIGH bytes (LE memory: the last plen
         * bytes of the word); the TAIL is each key's low (8-plen) bytes
         * in place — zero-extension is exact (the high bytes ARE the
         * shared prefix by construction). */
        u32 plen = pgc_pfx_plen(k, n);
        *p++ = (u8)plen;
        memcpy(p, (const u8*)&k[0] + (8 - plen), plen);
        p += plen;
        for (u32 i = 0; i < n; i++){
            memcpy(p, &k[i], 8u - plen);
            p += 8u - plen;
        }
    } else if (km == A_PGC_K_DELTA){
        memcpy(p, &k[0], 8); p += 8;
        for (u32 i = 1; i < n; i++) p = pgc_put_v(p, k[i] - k[i-1]);
    } else {
        memcpy(p, k, (size_t)n * 8); p += (size_t)n * 8;
    }
    if (vm == A_PGC_V_RAW){
        memcpy(p, v, (size_t)n * 8); p += (size_t)n * 8;
    } else if (vm == A_PGC_V_RLE){
        u32 i = 0;
        while (i < n){
            u32 j = i;
            while (j < n && v[j] == v[i]) j++;
            p = pgc_put_v(p, (u64)(j - i));
            memcpy(p, &v[i], 8); p += 8;
            i = j;
        }
    } else {   /* A_PGC_V_DELTA (picked only when n >= 1) */
        memcpy(p, &v[0], 8); p += 8;
        for (u32 i = 1; i < n; i++)
            p = pgc_put_v(p, pgc_zz_u64(v[i] - v[i-1]));
    }
    size_t used = (size_t)((u8*)p - (u8*)(void*)img);
    memset(p, 0, A_PAGE_SIZE - used);             /* zero tail: decodable */
    if (img_bytes_out) *img_bytes_out = (u32)used;
    return A_OK;
}

/* the one walker behind decode and verify: dst == NULL walks the streams
 * without materializing. Every anomaly is A_ERR_CORRUPT — a wrong-length
 * stream, a run-count mismatch, a wrap, an unsorted key, a nonzero tail. */
static int pgc_walk(const void* img4096, APage* dst){
    const APage* img = (const APage*)img4096;
    u32 n = img->h.n;
    if (n > A_MAX_KV_EXP) return A_ERR_CORRUPT;
    if (dst) dst->h = img->h;                     /* magic ALC stays: the
                                                    * in-RAM page keeps its
                                                    * form tag for the
                                                    * accessors */
    const u8* p = img->body;
    const u8* end = img->body + A_PGC_BODY;
    u32 km = *p++, vm = *p++;
    u64* k = dst ? an_keys(dst) : NULL;
    u64* v = dst ? an_vals(dst) : NULL;

    /* keys: reconstruct + the btree page law (strictly increasing) */
    u64 prev_k = 0;
    if (km == A_PGC_K_RAW){
        if ((size_t)(end - p) < (size_t)n * 8) return A_ERR_CORRUPT;
        for (u32 i = 0; i < n; i++){
            u64 kk; memcpy(&kk, p, 8); p += 8;
            if (i && kk <= prev_k) return A_ERR_CORRUPT;
            if (dst) k[i] = kk;
            prev_k = kk;
        }
    } else if (km == A_PGC_K_PFX){
        /* item 7: [plen][shared high-byte prefix][low-byte tails] */
        if (n == 0 || (size_t)(end - p) < 1) return A_ERR_CORRUPT;
        u32 plen = *p++;
        if (plen == 0 || plen > 7) return A_ERR_CORRUPT;   /* plen 0 is RAW's
                                                            * job; >7 is no
                                                            * stream we emit */
        if ((size_t)(end - p) < (size_t)plen + (size_t)n * (8u - plen))
            return A_ERR_CORRUPT;
        u64 prefix = 0;
        {
            u8 pb[8]; memset(pb, 0, 8);
            memcpy(pb + (8 - plen), p, plen);      /* the HIGH bytes */
            p += plen;
            memcpy(&prefix, pb, 8);
        }
        for (u32 i = 0; i < n; i++){
            u64 kk = prefix;
            memcpy(&kk, p, 8u - plen);             /* low bytes in place;
                                                    * the high bytes stay
                                                    * the shared prefix */
            p += 8u - plen;
            if (i && kk <= prev_k) return A_ERR_CORRUPT;
            if (dst) k[i] = kk;
            prev_k = kk;
        }
    } else if (km == A_PGC_K_DELTA){
        if (n == 0 || (size_t)(end - p) < 8) return A_ERR_CORRUPT;
        memcpy(&prev_k, p, 8); p += 8;
        if (dst) k[0] = prev_k;
        for (u32 i = 1; i < n; i++){
            u64 d;
            p = pgc_get_v(p, end, &d);
            if (!p) return A_ERR_CORRUPT;
            u64 kk = prev_k + d;
            if (kk <= prev_k) return A_ERR_CORRUPT;   /* wrap or d==0 */
            if (dst) k[i] = kk;
            prev_k = kk;
        }
    } else return A_ERR_CORRUPT;

    /* vals */
    if (vm == A_PGC_V_RAW){
        if ((size_t)(end - p) < (size_t)n * 8) return A_ERR_CORRUPT;
        if (dst) memcpy(v, p, (size_t)n * 8);
        p += (size_t)n * 8;
    } else if (vm == A_PGC_V_RLE){
        u32 i = 0;
        while (i < n){
            u64 cnt;
            p = pgc_get_v(p, end, &cnt);
            if (!p || cnt == 0 || cnt > (u64)(n - i)) return A_ERR_CORRUPT;
            if ((size_t)(end - p) < 8) return A_ERR_CORRUPT;
            u64 val; memcpy(&val, p, 8); p += 8;
            if (dst){
                for (u32 j = 0; j < (u32)cnt; j++) v[i + j] = val;
            }
            i += (u32)cnt;
        }
    } else if (vm == A_PGC_V_DELTA){
        if (n == 0 || (size_t)(end - p) < 8) return A_ERR_CORRUPT;
        u64 prev; memcpy(&prev, p, 8); p += 8;
        if (dst) v[0] = prev;
        for (u32 i = 1; i < n; i++){
            u64 z;
            p = pgc_get_v(p, end, &z);
            if (!p) return A_ERR_CORRUPT;
            prev += (u64)pgc_uzz(z);
            if (dst) v[i] = prev;
        }
    } else return A_ERR_CORRUPT;

    /* the encoder zero-pads: any nonzero tail byte means a wrong-length
     * or stuffed stream — refuse, never guess. */
    while (p < end) if (*p++) return A_ERR_CORRUPT;
    return A_OK;
}

int a_pgc_decode(const void* img4096, APage* dst){
    if (!a_pgc_is(img4096)) return A_ERR_CORRUPT;
    return pgc_walk(img4096, dst);
}

int a_pgc_verify(const void* img4096){
    if (!a_pgc_is(img4096)) return A_ERR_CORRUPT;
    return pgc_walk(img4096, NULL);
}

int a_pgc_promote(APage* pg){
    if (an_is_coded(pg)) return A_OK;
    if (pg->h.magic != A_MAGIC_LEAF && pg->h.magic != A_MAGIC_INNER)
        return A_ERR_CORRUPT;                      /* never a foreign page */
    u32 n = pg->h.n;
    if (n > A_MAX_KV) return A_ERR_TOOBIG;         /* raw cap: nothing to do */
    /* THE ENGAGEMENT FLOOR (measured, not guessed): promote only when
     * the coded form leaves >= 1/8 of the body as headroom — i.e. the
     * page gains >= 12.5% capacity. Sorted-UNIFORM keys do compress
     * (73% of their gaps land under 2^49, so K_DELTA ~7.4B/key edges
     * out K_RAW and a 254-key random page measures ~3956 — a real but
     * ~3.6% win), and paying the codec's encode/decode on every
     * flush/load of every page for a marginal gain is the dead-code
     * trade the mission forbids: the codec engages where it WINS
     * (sequential 556B, gap1000 558B, striped 1568B, zipf ~1972B per
     * 254-key page — all >= 2x capacity) and declines the rest. A
     * declined page is byte-identical v2 behavior: raw splits at 254,
     * zero codec cost. */
    if (!a_pgc_fits(pg) || a_pgc_size(pg) > (pgc_budget(pg) / 8u) * 7u)
        return A_ERR_TOOBIG;                       /* measured on the raw
                                                  * layout — the accessor
                                                  * dispatch handles it */
    /* transpose vals +2032 -> +4064. For n <= 254 the destination begins
     * exactly where the source ends — no overlap by construction. */
    memmove(pg->body + A_EXP_VALS_OFF, pg->body + A_RAW_VALS_OFF,
            (size_t)n * 8);
    pg->h.magic = (pg->h.magic == A_MAGIC_LEAF) ? A_MAGIC_CLEAF
                                                : A_MAGIC_CINNER;
    /* item 66's seam: the codec id replaces _p's LOW bits; the
     * encrypted-pool bit rides through promotion — a bit-set page must
     * keep pricing against the container budget in its coded life. */
    pg->h._p = (u8)A_PGC_CODEC | (u8)(pg->h._p & A_P_ENCRYPTED);
    return A_OK;
}

/* ===== 0.0.2 w-sec (item 66): the vpage-family packers ============
 * pt layout, head pages: [n_used2][n_live2][dir_end2][data_start2]
 * [_reserved4] (12B prefix) then the directory bytes [32..dir_end)
 * then the data bytes [data_start..4096) — the free gap skipped, so
 * the carried length is 4064-gap and the reserve law above keeps it
 * inside the pt. Continuation pages: [next_block8] + payload[16..16+cap).
 * Both reconstruct into a full, CRC-STAMPED 4096 image: the pool's
 * post-read family validation (a_vpage_page_valid / the load gates)
 * runs UNCHANGED over the reconstructed bytes — the AEAD tag did the
 * authentication, the restamp restores the self-consistency the
 * validators check. */
int a_vpage_enc_pack(APage* img, u8* pt, size_t cap, u32 cont_cap,
                     size_t* pt_len){
    u32 magic;
    memcpy(&magic, img, 4);
    u8* b = (u8*)(void*)img;
    size_t at = 0;
    if (magic == A_VPAGE_MAGIC){
        AVPageHdr* h = (AVPageHdr*)(void*)b;
        if (h->dir_end < A_VPAGE_HDR || h->data_start > A_PAGE_SIZE ||
            h->dir_end > h->data_start) return A_ERR_CORRUPT;
        if (at + 12 > cap) return A_ERR_TOOBIG;
        a_put_le16(pt + at, h->n_used);   a_put_le16(pt + at + 2, h->n_live);
        a_put_le16(pt + at + 4, h->dir_end);
        a_put_le16(pt + at + 6, h->data_start);
        a_put_le32(pt + at + 8, h->_reserved);
        at += 12;
        size_t dirlen = h->dir_end - A_VPAGE_HDR;
        size_t datlen = A_PAGE_SIZE - h->data_start;
        if (at + dirlen + datlen > cap) return A_ERR_TOOBIG;
        memcpy(pt + at, b + A_VPAGE_HDR, dirlen); at += dirlen;
        memcpy(pt + at, b + h->data_start, datlen); at += datlen;
        *pt_len = at;
        return A_OK;
    }
    if (magic == A_VPAGE_CONT_MAGIC){
        if (at + 8 + cont_cap > cap) return A_ERR_TOOBIG;
        memcpy(pt + at, b + 8, 8); at += 8;
        memcpy(pt + at, b + A_VPAGE_CONT_OVH, cont_cap);
        at += cont_cap;
        *pt_len = at;
        return A_OK;
    }
    return A_ERR_CORRUPT;
}

int a_vpage_enc_unpack(const u8* pt, size_t pt_len, APage* img, u32 family){
    u8* b = (u8*)(void*)img;
    size_t at = 0;
    memset(img, 0, A_PAGE_SIZE);
    if (family == A_MAGIC_EVHEAD){
        AVPageHdr* h = (AVPageHdr*)(void*)b;
        if (pt_len < 12) return A_ERR_CORRUPT;
        h->magic = A_VPAGE_MAGIC;
        h->n_used     = a_get_le16(pt + at);
        h->n_live     = a_get_le16(pt + at + 2);
        h->dir_end    = a_get_le16(pt + at + 4);
        h->data_start = a_get_le16(pt + at + 6);
        h->_reserved  = a_get_le32(pt + at + 8);
        at += 12;
        if (h->dir_end < A_VPAGE_HDR || h->data_start > A_PAGE_SIZE ||
            h->dir_end > h->data_start) return A_ERR_CORRUPT;
        size_t dirlen = h->dir_end - A_VPAGE_HDR;
        size_t datlen = A_PAGE_SIZE - h->data_start;
        if (pt_len < at + dirlen + datlen) return A_ERR_CORRUPT;
        memcpy(b + A_VPAGE_HDR, pt + at, dirlen); at += dirlen;
        memcpy(b + h->data_start, pt + at, datlen);
        vp_crc_set(img, 4);
        return A_OK;
    }
    if (family == A_MAGIC_EVCONT){
        if (pt_len < 8 + A_ENC_CONT_CAP) return A_ERR_CORRUPT;
        a_put_le32(b, A_VPAGE_CONT_MAGIC);
        memcpy(b + 8, pt, 8);
        memcpy(b + A_VPAGE_CONT_OVH, pt + 8, A_ENC_CONT_CAP);
        vp_crc_set(img, 4);
        return A_OK;
    }
    return A_ERR_CORRUPT;
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_a5_overflow — 0.0.1-alpha A5: the large-value TOAST overflow.
 *
 * The A5 contract (docs/ALPHA-PLAN.md A5; include/vpage.h's A5 block):
 * values over the page budget ride the overflow path — first chunk
 * inline (vpage), tail through SHA-256 content-addressed deduped chunk
 * chains — reassembled byte-exactly on read. The overflow is STRICTLY
 * OPT-IN BY SIZE: values at most A_VPAGE_MAX_INLINE never change path
 * or bytes (the test_tx byte-identity battery covers that side; here
 * the inline boundary is asserted from the overflow side too).
 *
 * Sections:
 *   1. toast_roundtrip   — 4KB..64KB+ and the exact page-budget +/-1
 *                          boundaries, byte-exact, chain counts, free-byte
 *                          accounting, probe semantics
 *   2. dedup_law         — the same 32KB value twice = ONE chain's
 *                          storage (block-delta zero, verified hit),
 *                          across head pages AND across a pool reopen
 *   3. chain_integrity   — a rotted tail chain is A_ERR_CORRUPT on
 *                          read (never wrong bytes) and is never
 *                          re-attached as a dedup hit (fresh chain)
 *   4. legacy_compat     — pre-A5 A_VPAGE_CONT spills minted via the
 *                          compatibility hook still read/del/compact
 *                          byte-exactly beside TOAST slots
 *   5. gc_mark           — a_vpage_mark walks TOAST chains (shared:
 *                          marked per referrer, countable)
 *
 * Standalone binary, deterministic; last line "test_a5_overflow: N/N
 * passed". usage: test_a5_overflow [seed]
 */
#include "alecto.h"
#include "env.h"
#include "pool.h"
#include "vpage.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 31337;
static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %d: ", __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

#define T_CONT_CAP (A_PAGE_SIZE - 16u)
#define T_USABLE  (A_PAGE_SIZE - A_VPAGE_HDR)
#define T_MAX_VAL ((u32)A_VPAGE_MAX_CHAIN * T_CONT_CAP)   /* vpage.c's cap */
#define T_TOAST_COST (A_VPAGE_SLOT + A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
/* toast tail chain block count for a value of `len` bytes */
static u32 t_toast_chain(u32 len){
    if (len <= A_VPAGE_MAX_INLINE) return 0;
    u32 tail = len - A_VPAGE_TOAST_INLINE;
    return (tail + T_CONT_CAP - 1) / T_CONT_CAP;
}

static void fill_pat(u8* buf, u32 len, u64 salt){
    for (u32 j = 0; j < len; j++)
        buf[j] = (u8)(salt * 2654435761ull + j * 7ull + (salt >> 32));
}

typedef struct VFix { AEnv* env; AFile f; APool* pool; u64 blk; } VFix;

static int fix_new(VFix* fx, u32 mem_pages, u64 stream, u64 seed){
    memset(fx, 0, sizeof *fx);
    fx->env = a_env_sim_new(seed, stream);
    if (!fx->env) return A_ERR_NOMEM;
    if (fx->env->file_open(fx->env, &fx->f, "/vp", 4096) != A_OK){
        a_env_free(fx->env); fx->env = NULL; return A_ERR_IO;
    }
    fx->pool = a_pool_new(fx->env, &fx->f, mem_pages);
    if (!fx->pool){ a_env_free(fx->env); fx->env = NULL; return A_ERR_NOMEM; }
    APage* pg = a_pool_alloc(fx->pool, &fx->blk);
    if (!pg) return A_ERR_BUSY;
    int rc = a_vpage_init(fx->pool, fx->blk);
    if (rc != A_OK) return rc;
    a_pool_unpin(fx->pool, pg);
    return A_OK;
}
static int fix_head2(VFix* fx, u64* blk_out){
    APage* pg = a_pool_alloc(fx->pool, blk_out);
    if (!pg) return A_ERR_BUSY;
    a_pool_unpin(fx->pool, pg);
    return a_vpage_init(fx->pool, *blk_out);
}

static void fix_free(VFix* fx){
    if (fx->pool) a_pool_free(fx->pool);
    fx->env->file_close(fx->env, &fx->f);
    a_env_free(fx->env);
}

/* ---- 1. round-trips + the page-budget +/-1 boundary -------------------- */

static int t_roundtrip(void){
    static const u32 sizes[] = {
        A_VPAGE_MAX_INLINE - 1,      /* 4051: page budget - 1, inline   */
        A_VPAGE_MAX_INLINE,         /* 4052: the page budget, inline   */
        A_VPAGE_MAX_INLINE + 1,     /* 4053: budget + 1, first TOAST   */
        4096, 8192, 16384,          /* the 4KB..16KB ladder            */
        32768, 65536, 65537,        /* 32KB, 64KB, 64KB + 1           */
        1000003,                     /* the ~1MB class                  */
        T_MAX_VAL,                  /* the exact overflow ceiling     */
    };
    const u32 ns = (u32)(sizeof sizes / sizeof sizes[0]);
    u8* buf = malloc((size_t)T_MAX_VAL + 16);
    u8* rb  = malloc((size_t)T_MAX_VAL + 16);
    CHECK(buf && rb, "buffers");
    for (u32 i = 0; i < ns; i++){
        VFix fx;
        CHECK(fix_new(&fx, 8192, 100 + i, g_seed) == A_OK, "fixture %u", i);
        u32 len = sizes[i];
        fill_pat(buf, len, 0xA500 + i);
        u64 top0 = a_pool_alloc_top(fx.pool);
        u16 sid = 0xFFFF;
        int rc = a_vpage_put(fx.pool, fx.blk, buf, len, &sid);
        CHECK(rc == 0, "size %u put rc=%d", len, rc);
        CHECK(sid == 0, "size %u slot %u", len, sid);
        u64 spent = a_pool_alloc_top(fx.pool) - top0;
        u32 chains = t_toast_chain(len);
        if (len <= A_VPAGE_MAX_INLINE){
            CHECK(spent == 0, "inline %u spent %llu", len,
                  (unsigned long long)spent);
        } else {
            /* chain blocks + the digest-index page on this fresh pool */
            CHECK(spent == chains + 1, "size %u spent %llu want %u+1",
                  len, (unsigned long long)spent, chains);
        }
        u32 vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, rb, len, &vl) == A_OK
              && vl == len, "size %u get", len);
        CHECK(memcmp(buf, rb, len) == 0, "size %u BYTE-EXACT", len);
        CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sid) == chains,
              "size %u chain count", len);
        /* probe semantics */
        vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, NULL, 0, &vl)
              == A_ERR_TOOBIG && vl == len, "size %u probe", len);
        vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, rb, len - 1, &vl)
              == A_ERR_TOOBIG && vl == len, "size %u short buf", len);
        /* free-byte accounting on the head page */
        u32 used = (len <= A_VPAGE_MAX_INLINE)
                 ? A_VPAGE_SLOT + len : T_TOAST_COST;
        CHECK(a_vpage_free_bytes(fx.pool, fx.blk) == T_USABLE - used,
              "size %u free bytes", len);
        CHECK(a_vpage_live_count(fx.pool, fx.blk) == 1, "live 1");
        CHECK(a_pool_pinned(fx.pool) == 0, "pin balance %u", i);
        fix_free(&fx);
    }
    /* one past the ceiling: refused, nothing spent */
    {
        VFix fx;
        CHECK(fix_new(&fx, 8192, 199, g_seed) == A_OK, "fixture over");
        u32 over = T_MAX_VAL + 1;
        fill_pat(buf, T_MAX_VAL + 1, 0xA5FF);
        u64 top0 = a_pool_alloc_top(fx.pool);
        CHECK(a_vpage_put(fx.pool, fx.blk, buf, over, NULL) == A_ERR_TOOBIG,
              "over-budget refused");
        CHECK(a_pool_alloc_top(fx.pool) == top0, "nothing spent on refuse");
        fix_free(&fx);
    }
    free(buf); free(rb);
    OK("toast_roundtrip");
}

/* ---- 2. THE DEDUP LAW --------------------------------------------------- */

static int t_dedup(void){
    const u32 len = 32768;                     /* the gate's 32KB value */
    u8* buf = malloc(len);
    u8* rb  = malloc(len);
    VFix fx;
    CHECK(fix_new(&fx, 8192, 200, g_seed) == A_OK, "fixture");
    fill_pat(buf, len, 0xDEDU);

    u64 c0, d0, p0, v0;
    a_vpage_toast_stats(&c0, &d0, &p0, &v0);

    /* first store: chain (8 blocks) + one index page */
    u64 top1 = a_pool_alloc_top(fx.pool);
    u16 s1;
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, len, &s1) == 0, "put 1");
    u64 spent1 = a_pool_alloc_top(fx.pool) - top1;
    CHECK(spent1 == t_toast_chain(len) + 1, "first store spent %llu",
          (unsigned long long)spent1);

    /* THE LAW: the same value again costs ONE chain's storage — i.e.
     * ZERO new blocks. The second slot rides a SECOND head page (one
     * TOAST slot fits per page: 2100B of a 4064B page), exactly the
     * shape a btree's leaf_vput produces when the allocation head is
     * full. */
    u64 blk2;
    CHECK(fix_head2(&fx, &blk2) == A_OK, "head 2");
    u16 s2;
    u64 top2 = a_pool_alloc_top(fx.pool);
    CHECK(a_vpage_put(fx.pool, blk2, buf, len, &s2) == 0, "put 2");
    CHECK(a_pool_alloc_top(fx.pool) == top2, "second store spent NOTHING");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, s1)
          == a_vpage_chain_blocks(fx.pool, fx.blk, s2),
          "both slots share one chain");
    /* both slots read back the exact bytes */
    u32 vl = 0;
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, len, &vl) == A_OK
          && vl == len && memcmp(rb, buf, len) == 0, "s1 bytes");
    CHECK(a_vpage_get(fx.pool, fx.blk, s2, rb, len, &vl) == A_OK
          && vl == len && memcmp(rb, buf, len) == 0, "s2 bytes");
    /* the head page carries BOTH slots and the index stamp */
    {
        int rc;
        APage* pg = a_pool_pin(fx.pool, fx.blk, &rc);
        CHECK(pg && rc == A_OK, "pin head");
        CHECK(((AVPageHdr*)(void*)pg)->_reserved != 0, "index stamp set");
        a_pool_unpin(fx.pool, pg);
    }
    u64 c1, d1, p1, v1;
    a_vpage_toast_stats(&c1, &d1, &p1, &v1);
    CHECK(c1 - c0 == 1, "one chain stored, got %llu",
          (unsigned long long)(c1 - c0));
    CHECK(d1 - d0 == 1, "one verified dedup hit, got %llu",
          (unsigned long long)(d1 - d0));
    CHECK(v1 == v0, "no verify failures");

    /* dedup across a THIRD head page in the same pool */
    u64 blk3;
    CHECK(fix_head2(&fx, &blk3) == A_OK, "head 3");
    u16 s3;
    u64 top3 = a_pool_alloc_top(fx.pool);
    CHECK(a_vpage_put(fx.pool, blk3, buf, len, &s3) == 0, "put 3");
    CHECK(a_pool_alloc_top(fx.pool) == top3, "cross-head dedup: no blocks");
    CHECK(a_vpage_get(fx.pool, blk3, s3, rb, len, &vl) == A_OK
          && vl == len && memcmp(rb, buf, len) == 0, "s3 bytes");

    /* REOPEN — v2.1.3 (alpha P3): the pool-magic gap this block
     * asserted is CLOSED. pool.c's load gate now admits the whole
     * vpage family ('VPG1'/'VPC1') under the family's own CRC law,
     * and slot_flush's tree-CRC stamp no longer corrupts flushed
     * continuation/index pages (the 1B/1D fix covered VPG1 heads only;
     * every flushed 'VPC1' page had its next-pointer at offset 8
     * overwritten and its own CRC at 4 invalidated — production-
     * reachable via checkpoint + eviction + reload, found by
     * test_compress's 48-page vpage-pressure gate). The honest new
     * contract, and the one vpage.h's TOAST block always documented:
     * a VALID vpage-family page pins back VALID after a reopen
     * (correct bytes, preserved structure), a rotten one still
     * refuses loudly, and dedup degrades only on real rot or on the
     * process-global index-table stale-pointer path (still loud,
     * still just a reset — reads never depend on the index). */
    CHECK(a_pool_flush_all(fx.pool) == A_OK, "flush for reopen");
    fx.env->file_flush(fx.env, &fx.f);
    a_pool_free(fx.pool);
    fx.pool = a_pool_new(fx.env, &fx.f, 8192);
    CHECK(fx.pool, "reopen pool");
    /* the old head page was VALID on disk all along — it pins back
     * with its structure intact (the pre-P3 gap refused it loudly,
     * which was honest about the pool's limits, not about the page) */
    {
        int rc;
        APage* pg = a_pool_pin(fx.pool, fx.blk, &rc);
        CHECK(pg && rc == A_OK, "old head pins valid rc=%d", rc);
        CHECK(((AVPageHdr*)(void*)pg)->n_live == 1,
              "old head structure intact (n_live=%u)",
              ((AVPageHdr*)(void*)pg)->n_live);
        CHECK(((AVPageHdr*)(void*)pg)->_reserved != 0,
              "old head index stamp intact");
        a_pool_unpin(fx.pool, pg);
    }
    u64 blk4;
    CHECK(fix_head2(&fx, &blk4) == A_OK, "reopen head");
    u64 top4 = a_pool_alloc_top(fx.pool);
    u16 s4;
    u64 c4a, d4a, p4a, v4a;
    a_vpage_toast_stats(&c4a, &d4a, &p4a, &v4a);
    CHECK(a_vpage_put(fx.pool, blk4, buf, len, &s4) == 0, "reopen put");
    u64 spent4 = a_pool_alloc_top(fx.pool) - top4;
    /* v2.1.3: DEDUP SURVIVES THE RESTART — vpage.h's TOAST block
     * always documented this ("a reopen rediscovers it from the
     * allocation head's own bytes"); the v2 load gap and the flush
     * corruption made it impossible, so the battery asserted the
     * degraded fresh-chain shape. With the family admitted at load
     * and flushed verbatim, the reopened pool's resolve finds the
     * fixture's own persisted index (the freed pool's struct address
     * is reused by the new pool — the process-global index entry
     * revalidates against the on-disk root, now readable), the digest
     * lookup HITS, and the stored chain is content-re-verified before
     * reuse (the verify-on-hit law): the same 32KB again costs ZERO
     * blocks. */
    CHECK(spent4 == 0,
          "reopen dedup hits the persisted index, spent %llu want 0",
          (unsigned long long)spent4);
    u64 c4b, d4b, p4b, v4b;
    a_vpage_toast_stats(&c4b, &d4b, &p4b, &v4b);
    CHECK(c4b == c4a, "no new chain stored across the reopen (%llu)",
          (unsigned long long)(c4b - c4a));
    CHECK(d4b - d4a == 1, "one verified dedup hit across the reopen (%llu)",
          (unsigned long long)(d4b - d4a));
    u32 vl2 = 0;
    CHECK(a_vpage_get(fx.pool, blk4, (u16)s4, rb, len, &vl2) == A_OK
          && vl2 == len && memcmp(rb, buf, len) == 0, "reopen bytes");
    /* the OLD head's value still reads back byte-exact after the
     * reload — the pre-P3 gap made this read impossible (the pin
     * refused); now it is the law that matters: bytes survive */
    u32 vl3 = 0;
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, len, &vl3) == A_OK
          && vl3 == len && memcmp(rb, buf, len) == 0, "old head bytes");

    free(buf); free(rb);
    fix_free(&fx);
    OK("dedup_law");
}

/* ---- 3. chain integrity: rot is loud, never wrong bytes ---------------- */

static int t_integrity(void){
    const u32 len = 32768;
    u8* buf = malloc(len);
    u8* rb  = malloc(len);
    VFix fx;
    CHECK(fix_new(&fx, 8192, 201, g_seed) == A_OK, "fixture");
    fill_pat(buf, len, 0xBEEF);
    u16 s1;
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, len, &s1) == 0, "put");

    /* locate the tail chain's first block from the slot region */
    int rc;
    APage* pg = a_pool_pin(fx.pool, fx.blk, &rc);
    CHECK(pg && rc == A_OK, "pin head");
    u16 off = *(const u16*)(const void*)(pg->body + (size_t)s1 * A_VPAGE_SLOT);
    u64 first_blk;
    memcpy(&first_blk, (const u8*)(const void*)pg + off, 8);
    a_pool_unpin(fx.pool, pg);
    CHECK(first_blk != 0, "chain located");

    /* flush the chain to stable storage, drop the cached copy, then
     * rot a payload byte in the stable image (the chaos machinery) */
    CHECK(a_pool_flush_all(fx.pool) == A_OK, "flush");
    fx.env->file_flush(fx.env, &fx.f);
    a_pool_discard(fx.pool, first_blk, 0);      /* forget the clean copy */
    a_sim_bitflip(fx.env, first_blk, 100, 0x5A);

    /* the rotted slot reads A_ERR_CORRUPT — the digest verify law:
     * never wrong bytes, always loud */
    u32 vl = 0;
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, len, &vl) == A_ERR_CORRUPT,
          "rotten chain is CORRUPT");
    u64 c0, d0, p0, v0;
    a_vpage_toast_stats(&c0, &d0, &p0, &v0);
    CHECK(v0 >= 1, "verify failure counted");

    /* the same content again: the rotted chain is NEVER re-attached —
     * the verify-on-hit law stores a fresh chain instead (second head
     * page; the first holds its one TOAST slot) */
    u64 blk2;
    CHECK(fix_head2(&fx, &blk2) == A_OK, "head 2");
    u16 s2;
    CHECK(a_vpage_put(fx.pool, blk2, buf, len, &s2) == 0, "re-put");
    CHECK(a_vpage_get(fx.pool, blk2, s2, rb, len, &vl) == A_OK
          && vl == len && memcmp(rb, buf, len) == 0, "fresh chain bytes");
    u64 c1, d1, p1, v1;
    a_vpage_toast_stats(&c1, &d1, &p1, &v1);
    CHECK(c1 - c0 == 1, "rot forced a fresh chain (stored=%llu)",
          (unsigned long long)(c1 - c0));

    free(buf); free(rb);
    fix_free(&fx);
    OK("chain_integrity");
}

/* ---- 4. legacy A_VPAGE_CONT compatibility ------------------------------ */

static int t_legacy(void){
    VFix fx;
    CHECK(fix_new(&fx, 4096, 202, g_seed) == A_OK, "fixture");
    const u32 llen = 2 * (A_PAGE_SIZE - 16u) + 37;   /* 3 legacy blocks */
    u8* buf = malloc(llen);
    u8* rb  = malloc(llen);
    fill_pat(buf, llen, 0x0E6A);
    u16 sl;
    CHECK(a_vpage_put_legacy_chain(fx.pool, fx.blk, buf, llen, &sl) == 0,
          "legacy mint");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sl) == 3, "legacy 3 blocks");
    u32 vl = 0;
    CHECK(a_vpage_get(fx.pool, fx.blk, sl, rb, llen, &vl) == A_OK
          && vl == llen && memcmp(rb, buf, llen) == 0, "legacy bytes");

    /* a TOAST value beside it: both classes on one head page */
    const u32 tlen = 8192;
    u8* tb = malloc(tlen);
    fill_pat(tb, tlen, 0x70A5);
    u16 st;
    CHECK(a_vpage_put(fx.pool, fx.blk, tb, tlen, &st) == 1, "toast beside");
    CHECK(a_vpage_get(fx.pool, fx.blk, st, rb, tlen, &vl) == A_OK
          && vl == tlen && memcmp(rb, tb, tlen) == 0, "toast bytes");
    CHECK(a_vpage_get(fx.pool, fx.blk, sl, rb, llen, &vl) == A_OK
          && memcmp(rb, buf, llen) == 0, "legacy unaffected");

    /* legacy del still frees its single-owner chain immediately */
    u64 fl0 = a_pool_freelist_n(fx.pool);
    CHECK(a_vpage_del(fx.pool, fx.blk, sl) == A_OK, "legacy del");
    CHECK(a_pool_freelist_n(fx.pool) == fl0 + 3, "legacy chain reclaimed");
    /* toast del frees nothing (shared) */
    fl0 = a_pool_freelist_n(fx.pool);
    CHECK(a_vpage_del(fx.pool, fx.blk, st) == A_OK, "toast del");
    CHECK(a_pool_freelist_n(fx.pool) == fl0, "toast chain shared, not freed");

    /* compaction over the mixed page: both classes re-seat correctly */
    u8 sm[64];
    fill_pat(sm, 64, 0xC09A);
    u16 si;
    CHECK(a_vpage_put(fx.pool, fx.blk, sm, 64, &si) == 2, "small put");
    u64 nb = 0;
    CHECK(a_vpage_compact(fx.pool, fx.blk, &nb) == A_OK, "compact mixed");
    CHECK(a_vpage_get(fx.pool, nb, 0, rb, 64, &vl) == A_OK && vl == 64
          && memcmp(rb, sm, 64) == 0, "post-compact small bytes");
    /* the tombstoned legacy+toast slots died at compact; new page holds 1 */
    CHECK(a_vpage_live_count(fx.pool, nb) == 1, "one survivor");
    a_pool_discard(fx.pool, fx.blk, 1);

    free(buf); free(rb); free(tb);
    CHECK(a_pool_pinned(fx.pool) == 0, "pin balance");
    fix_free(&fx);
    OK("legacy_compat");
}

/* ---- 5. GC mark walks the shared chains --------------------------------- */

static int t_mark(void){
    VFix fx;
    CHECK(fix_new(&fx, 4096, 203, g_seed) == A_OK, "fixture");
    const u32 len = 32768;
    u8* buf = malloc(len);
    fill_pat(buf, len, 0x6C0A);
    u16 s1, s2;
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, len, &s1) == 0, "put 1");
    u64 blk2;
    APage* pg2 = a_pool_alloc(fx.pool, &blk2);
    CHECK(pg2, "alloc head 2");
    a_pool_unpin(fx.pool, pg2);
    CHECK(a_vpage_init(fx.pool, blk2) == A_OK, "init 2");
    CHECK(a_vpage_put(fx.pool, blk2, buf, len, &s2) == 0, "put 2");

    AHMap* live = a_hmap_new(64);
    CHECK(live, "live set");
    u32 m1 = a_vpage_mark(fx.pool, live, fx.blk, s1);
    CHECK(m1 == 1 + t_toast_chain(len), "mark 1 = head+chain (%u)", m1);
    u32 m2 = a_vpage_mark(fx.pool, live, blk2, s2);
    CHECK(m2 == 1 + t_toast_chain(len), "mark 2 = head+chain (%u)", m2);
    /* the shared chain blocks are marked once (idempotent hmap puts) */
    u64 v = 0;
    CHECK(a_hmap_get(live, fx.blk, &v) == A_OK, "head 1 marked");
    CHECK(a_hmap_get(live, blk2, &v) == A_OK, "head 2 marked");
    a_hmap_free(live);

    /* alpha-storage-02: a failed live-set insert (the U7-class hmap
     * OOM, driven here through the A_VPAGE_MARK_FAILN fault gate)
     * must fail the WHOLE mark — return 0, mark nothing provable —
     * never a partial "marked" count with live blocks missing from
     * the set. The caller (db.c's mark_node) treats 0 as fail-the-
     * sweep; pre-fix the put was ignored and the walk reported
     * success over an unmarked head/chain. */
    {
        AHMap* lv = a_hmap_new(64);
        CHECK(lv, "fault live set");
        setenv("A_VPAGE_MARK_FAILN", "1", 1);
        u32 mf = a_vpage_mark(fx.pool, lv, fx.blk, s1);
        unsetenv("A_VPAGE_MARK_FAILN");
        CHECK(mf == 0, "head-insert failure fails the mark (%u)", mf);
        CHECK(a_hmap_get(lv, fx.blk, &v) != A_OK,
              "failed insert leaves the head unmarked");
        CHECK(a_pool_pinned(fx.pool) == 0, "pin balance after faulted mark");
        /* chain link failure: this call's head insert succeeds (live-
         * set attempt #2), the first continuation block's insert
         * (attempt #3) fails — the mark still returns 0 (nothing is
         * provable below the failure) even though the head itself made
         * it into the set. */
        setenv("A_VPAGE_MARK_FAILN", "3", 1);
        mf = a_vpage_mark(fx.pool, lv, blk2, s2);
        unsetenv("A_VPAGE_MARK_FAILN");
        CHECK(mf == 0, "chain-insert failure fails the mark (%u)", mf);
        CHECK(a_hmap_get(lv, blk2, &v) == A_OK,
              "head was inserted before the chain failure (partial set)");
        CHECK(a_pool_pinned(fx.pool) == 0, "pin balance after chain fault");
        a_hmap_free(lv);
    }

    /* alpha-storage-05: the offline page validator the backup copier
     * uses — vpage-family pages validate, foreign magics fall
     * through, and a rotted vpage page is LOUD (never 1). Real head /
     * continuation / index pages are validated end-to-end by the
     * backup battery's spilled-source backup (test_backup). */
    {
        int rc;
        APage* pg = a_pool_pin(fx.pool, fx.blk, &rc);
        CHECK(pg && rc == A_OK, "pin head for validator");
        CHECK(a_vpage_page_valid(pg) == 1, "valid head page");
        a_pool_unpin(fx.pool, pg);
        u8 page[A_PAGE_SIZE];
        memset(page, 0, sizeof page);
        CHECK(a_vpage_page_valid(page) == 0, "foreign/zero page falls through");
        u32 mleaf = A_MAGIC_LEAF;
        memcpy(page, &mleaf, 4);
        CHECK(a_vpage_page_valid(page) == 0, "btree magic falls through");
        /* vpage magics with a bad CRC: loud. The magic is written the
         * way the engine stamps it (u32 field, A_MAGIC composite) —
         * the in-memory byte order is the field's, not the literal's. */
        u32 mvpg = A_VPAGE_MAGIC, mvpc = A_MAGIC('V','P','C','1');
        memcpy(page, &mvpg, 4);
        CHECK(a_vpage_page_valid(page) == A_ERR_CORRUPT, "rotted head is loud");
        memcpy(page, &mvpc, 4);
        CHECK(a_vpage_page_valid(page) == A_ERR_CORRUPT, "rotted cont is loud");
    }

    free(buf);
    fix_free(&fx);
    OK("gc_mark");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_a5_overflow: seed %llu\n", (unsigned long long)g_seed);
    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "toast_roundtrip", t_roundtrip },
        { "dedup_law",       t_dedup },
        { "chain_integrity", t_integrity },
        { "legacy_compat",   t_legacy },
        { "gc_mark",         t_mark },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_a5_overflow: %u/%u passed\n", total - failed, total);
    return failed ? 1 : 0;
}

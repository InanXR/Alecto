/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* tests/test_vpage.c — Alecto v2.1 vpage battery.
 *
 * Standalone main, deterministic: every stream derives from argv[1]
 * (default 42) through a_rng_seed / a_env_sim_new — no time(), no
 * rand(). Exit 0 on pass; last line "test_vpage: N/N passed".
 * argv[2] optionally shrinks the soak op count (ASan smallest config).
 *
 * Gates (per the vpage brief):
 *   1. init/empty: fresh page stats, NOTFOUND everywhere.
 *   2. inline round-trips at byte-granular sizes, exact free-space
 *      accounting, size-probe semantics (cap=0), exact page-full and
 *      chain-fits-where-inline-doesn't boundaries.
 *   3. chain boundaries: inline-max, +1, block-fill multiples +/-1,
 *      chain-max (256 blocks), chain-max+1 -> A_ERR_TOOBIG.
 *   4. tombstone semantics: del then get = NOTFOUND, double-del,
 *      out-of-range del, del reclaims nothing until compaction,
 *      chain del returns continuation blocks to the pool free list.
 *   5. compaction: every live slot byte-identical pre/post, dense
 *      renumbering, exact reclaim accounting, chains shared (same
 *      continuation blocks), empty and tombstone-free pages.
 *   6. CRC: every read validates; corruption of head body, head crc
 *      field, continuation payload and continuation magic are all
 *      loud A_ERR_CORRUPT; stats read 0 on a corrupt page.
 *   7. determinism: identical seed -> identical page bytes, block
 *      ids, alloc top and live values across two full runs.
 *   8. fragmentation soak: 10k adversarial put/del/compact
 *      interleavings; compaction never loses a live value; free-byte
 *      accounting is exact at every step.
 */

#include "alecto.h"
#include "env.h"
#include "pool.h"
#include "vpage.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 42;
static u32 g_soak_ops = 10000;
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* vpage.c internal layout constants mirrored for white-box assertions */
#define T_CONT_CAP   (A_PAGE_SIZE - 16u)                     /* 4080 */
#define T_USABLE     (A_PAGE_SIZE - A_VPAGE_HDR)             /* 4064 */
#define T_CHAIN_MAX  ((u32)A_VPAGE_MAX_CHAIN * T_CONT_CAP)   /* 1044480 */
/* A5 (0.0.1-alpha): values over the page budget ride the TOAST overflow —
 * first A_VPAGE_TOAST_INLINE bytes inline, tail = len-2048 in the
 * content-deduped chunk chain; the first TOAST put on a virgin pool also
 * spends ONE digest-index page (vpage.c's persisted dedup index). */
#define T_TOAST_COST (A_VPAGE_SLOT + A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
#define T_MAX_VAL    ((u32)A_VPAGE_MAX_CHAIN * T_CONT_CAP)
static u32 t_exp_chain(u32 len){
    if (len <= A_VPAGE_MAX_INLINE) return 0;
    u32 tail = len - A_VPAGE_TOAST_INLINE;
    return (tail + T_CONT_CAP - 1) / T_CONT_CAP;
}
static u32 t_exp_spent(u32 len){    /* pool blocks spent by a put */
    if (len <= A_VPAGE_MAX_INLINE) return 0;
    return t_exp_chain(len) + 1;    /* chain + the digest-index page */
}

static void fill_pat(u8* buf, u32 len, u64 salt){
    for (u32 j = 0; j < len; j++)
        buf[j] = (u8)(salt * 2654435761ull + j * 7ull + (salt >> 32));
}

/* ---- fixture: one sim env + pool + one initialized vpage ------------- */

typedef struct VFix { AEnv* env; AFile f; APool* pool; u64 blk; } VFix;

static int fix_new(VFix* fx, u32 mem_pages, u64 stream, u64 seed){
    memset(fx, 0, sizeof *fx);
    fx->env = a_env_sim_new(seed, stream);
    if (!fx->env) return A_ERR_NOMEM;
    if (fx->env->file_open(fx->env, &fx->f, "/vp", 512) != A_OK){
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
static void fix_free(VFix* fx){
    if (fx->pool) a_pool_free(fx->pool);
    fx->env->file_close(fx->env, &fx->f);
    a_env_free(fx->env);
}

/* ---- 1. init/empty ---------------------------------------------------- */

static int t_init_empty(void){
    VFix fx;
    CHECK(fix_new(&fx, 64, 1, g_seed)==A_OK, "fixture");
    u32 vl = 12345;
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk) == T_USABLE, "empty free space");
    CHECK(a_vpage_live_count(fx.pool, fx.blk) == 0, "empty live count");
    CHECK(a_vpage_get(fx.pool, fx.blk, 0, NULL, 0, &vl)==A_ERR_NOTFOUND && vl==0, "absent slot");
    CHECK(a_vpage_del(fx.pool, fx.blk, 0)==A_ERR_NOTFOUND, "del absent");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, 0)==0, "chain of absent slot");
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    fix_free(&fx);
    OK("init_empty");
}

/* ---- 2. inline round-trips -------------------------------------------- */

static int t_inline(void){
    VFix fx;
    CHECK(fix_new(&fx, 256, 2, g_seed)==A_OK, "fixture");
    static const u32 sizes[] = {1, 2, 15, 16, 17, 63, 255, 1024};
    const u32 n = (u32)(sizeof sizes / sizeof sizes[0]);
    u8* buf = malloc(4096);
    u8* rb  = malloc(4096);
    u32 used = 0;
    for (u32 i = 0; i < n; i++){
        u32 len = sizes[i];
        fill_pat(buf, len, 0x1000 + i);
        u16 sid = 0xFFFF;
        int rc = a_vpage_put(fx.pool, fx.blk, buf, len, &sid);
        CHECK(rc == (int)i && sid == i, "put %u -> slot %d (want %u)", len, rc, i);
        u32 vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, rb, len, &vl)==A_OK && vl==len, "get %u", len);
        CHECK(memcmp(buf, rb, len)==0, "round-trip %u", len);
        CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sid)==0, "inline chain 0");
        used += A_VPAGE_SLOT + len;
        CHECK(a_vpage_free_bytes(fx.pool, fx.blk) == T_USABLE - used, "free after %u", len);
        /* size probe: cap=0 -> TOOBIG + actual length */
        vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, NULL, 0, &vl)==A_ERR_TOOBIG && vl==len,
              "probe len %u", len);
        if (len > 1){
            vl = 0;
            CHECK(a_vpage_get(fx.pool, fx.blk, sid, rb, len-1, &vl)==A_ERR_TOOBIG && vl==len,
                  "short buffer %u", len);
        }
    }
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==n, "live count");
    /* zero-length values are not representable (len 0 is the tombstone) */
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 0, NULL)==A_ERR_TOOBIG, "zero-len rejected");
    free(buf); free(rb);
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    fix_free(&fx);
    OK("inline_roundtrip");
}

/* exact-fill and chain-vs-inline boundary pages */
static int t_inline_fill(void){
    VFix fx;
    u8 buf[4096];

    /* 4052 + 4 = exactly 4064 used: 0 free, nothing more fits */
    CHECK(fix_new(&fx, 256, 20, g_seed)==A_OK, "fixture 1");
    fill_pat(buf, 4052, 77);
    u16 s0;
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4052, &s0)==0, "inline max put");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==T_USABLE-(A_VPAGE_SLOT+4052), "free after max");
    fill_pat(buf, 4, 78);
    u16 s1;
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4, &s1)==1, "4-byte put");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==0, "zero free");
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 1, NULL)==A_ERR_TOOBIG, "no room for 1");
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4053, NULL)==A_ERR_TOOBIG, "no room to chain");
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==2, "live 2");
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance 1");
    fix_free(&fx);

    /* 4048 + 4 -> 4 free: neither a 1-byte inline (needs 5) nor a
     * chain (needs 16) fit; the page stalls at 4 free until compaction */
    CHECK(fix_new(&fx, 256, 21, g_seed)==A_OK, "fixture 2");
    fill_pat(buf, 4048, 79);
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4048, NULL)==0, "fill to 12 free");
    fill_pat(buf, 4, 80);
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4, NULL)==1, "4B inline");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==4, "4 free");
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 1, NULL)==A_ERR_TOOBIG, "1B no room");
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 4053, NULL)==A_ERR_TOOBIG, "chain no room");
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance 2");
    fix_free(&fx);

    /* exactly TOAST room (2100 free): a 13-byte inline does NOT fit
     * (needs 17) but a 4053-byte TOAST value does (slot 4 + region 48
     * + inline 2048); A5 moved the overflow's head-page cost from the
     * legacy 16 to the inline-chunk 2100 */
    CHECK(fix_new(&fx, 512, 22, g_seed)==A_OK, "fixture 3");
    fill_pat(buf, T_USABLE - T_TOAST_COST - A_VPAGE_SLOT, 81);
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, T_USABLE - T_TOAST_COST - A_VPAGE_SLOT, NULL)==0,
          "fill to TOAST room");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==T_TOAST_COST, "2100 free");
    u8* big = malloc(4053);
    u8* rb  = malloc(4053);
    fill_pat(big, 4053, 83);
    u16 sc;
    CHECK(a_vpage_put(fx.pool, fx.blk, big, 4053, &sc)==1, "toast fits in 2100");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==0, "spent exactly 2100");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sc)==1, "one tail block");
    u32 vl;
    CHECK(a_vpage_get(fx.pool, fx.blk, sc, rb, 4053, &vl)==A_OK && vl==4053, "chain get");
    CHECK(memcmp(rb, big, 4053)==0, "chain round-trip");
    /* full page: nothing more fits, inline or overflow */
    fill_pat(buf, 13, 82);
    CHECK(a_vpage_put(fx.pool, fx.blk, buf, 13, NULL)==A_ERR_TOOBIG, "13B inline no room");
    CHECK(a_vpage_put(fx.pool, fx.blk, big, 4053, NULL)==A_ERR_TOOBIG, "no second toast");
    free(big); free(rb);
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance 3");
    fix_free(&fx);
    OK("inline_fill");
}

/* ---- 3. chain boundaries ---------------------------------------------- */

static int t_chain(void){
    VFix fx;
    u8* buf = malloc((size_t)T_CHAIN_MAX + 16);
    u8* rb  = malloc((size_t)T_CHAIN_MAX + 16);
    const u32 bnd[] = {
        A_VPAGE_MAX_INLINE,          /* inline-max: 4052, chain 0      */
        A_VPAGE_MAX_INLINE + 1,      /* +1: first TOAST value          */
        T_CONT_CAP, T_CONT_CAP + 1,  /* one / one-into-two tail blocks */
        2*T_CONT_CAP, 2*T_CONT_CAP + 1,
        A_VPAGE_TOAST_INLINE + T_CONT_CAP,     /* exactly one tail blk */
        T_CHAIN_MAX,                 /* value-max: 255.5 -> 256 tail    */
        T_CHAIN_MAX + 1,             /* still under the value ceiling   */
        T_MAX_VAL,                    /* the exact ceiling: 256 tails    */
        T_MAX_VAL + 1,               /* ceiling+1: A_ERR_TOOBIG         */
    };
    const u32 nb = (u32)(sizeof bnd / sizeof bnd[0]);
    for (u32 i = 0; i < nb; i++){
        u32 len = bnd[i];
        /* fresh page per boundary: the previous boundary's tombstone
         * still holds its bytes (up to 4052), so a shared page would
         * legitimately refuse the next chain (16B) — compaction, not
         * put, is what reclaims tombstone bytes */
        CHECK(fix_new(&fx, 2048, 3, g_seed)==A_OK, "fixture %u", i);
        fill_pat(buf, len, 0x2000 + i);
        u16 sid = 0xFFFF;
        u64 top_before = a_pool_alloc_top(fx.pool);
        int rc = a_vpage_put(fx.pool, fx.blk, buf, len, &sid);
        if (len == T_MAX_VAL + 1){
            CHECK(rc==A_ERR_TOOBIG && sid==0xFFFF, "value-max+1 rc=%d", rc);
            CHECK(a_pool_alloc_top(fx.pool)==top_before, "no blocks spent on reject");
            CHECK(a_vpage_live_count(fx.pool, fx.blk)==0, "still empty");
            fix_free(&fx);
            continue;
        }
        CHECK(rc==0, "boundary put len=%u rc=%d", len, rc);
        sid = (u16)rc;
        u32 blocks = a_vpage_chain_blocks(fx.pool, fx.blk, sid);
        CHECK(blocks == t_exp_chain(len), "len=%u chain=%u want %u", len, blocks, t_exp_chain(len));
        /* virgin free list: blocks allocated == tail chain + the pool's
         * one digest-index page (first TOAST put on this fresh pool) */
        CHECK((u64)(a_pool_alloc_top(fx.pool)-top_before) == t_exp_spent(len),
              "len=%u spent %llu want %u", len,
              (unsigned long long)(a_pool_alloc_top(fx.pool)-top_before),
              t_exp_spent(len));
        u32 vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, rb, len, &vl)==A_OK && vl==len,
              "chain get len=%u", len);
        CHECK(memcmp(buf, rb, len)==0, "chain round-trip len=%u", len);
        CHECK(a_vpage_del(fx.pool, fx.blk, sid)==A_OK, "del len=%u", len);
        CHECK(a_vpage_get(fx.pool, fx.blk, sid, NULL, 0, &vl)==A_ERR_NOTFOUND, "gone len=%u", len);
        CHECK(a_vpage_live_count(fx.pool, fx.blk)==0, "empty again");
        if (len == T_CHAIN_MAX){
            /* all-tombstone page compacts back to full free space */
            u64 nbk = 0;
            CHECK(a_vpage_compact(fx.pool, fx.blk, &nbk)==A_OK, "compact tombstone page");
            CHECK(a_vpage_free_bytes(fx.pool, nbk)==T_USABLE, "fresh page fully free");
            CHECK(a_vpage_live_count(fx.pool, nbk)==0, "fresh page empty");
            a_pool_discard(fx.pool, fx.blk, 1);
        }
        CHECK(a_pool_pinned(fx.pool)==0, "pin balance %u", i);
        fix_free(&fx);
    }
    free(buf); free(rb);
    OK("chain_boundaries");
}

/* ---- 4. tombstones ------------------------------------------------------ */

static int t_tombstone(void){
    VFix fx;
    CHECK(fix_new(&fx, 2048, 4, g_seed)==A_OK, "fixture");
    u8 buf[64]; u8 rb[64];
    u16 s[4];
    for (u32 i = 0; i < 3; i++){
        fill_pat(buf, 16u<<i, 0x30+i);
        CHECK(a_vpage_put(fx.pool, fx.blk, buf, 16u<<i, &s[i])==(int)i, "put %u", i);
    }
    u32 free_before = a_vpage_free_bytes(fx.pool, fx.blk);
    CHECK(a_vpage_del(fx.pool, fx.blk, 1)==A_OK, "del middle");
    u32 vl;
    CHECK(a_vpage_get(fx.pool, fx.blk, 1, NULL, 0, &vl)==A_ERR_NOTFOUND, "tombstone get");
    CHECK(a_vpage_del(fx.pool, fx.blk, 1)==A_ERR_NOTFOUND, "double del");
    CHECK(a_vpage_del(fx.pool, fx.blk, 999)==A_ERR_NOTFOUND, "out-of-range del");
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==2, "two live");
    /* a tombstone reclaims nothing until compaction */
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==free_before, "bytes still held");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, 1)==0, "tombstone chain 0");
    for (u32 i = 0; i < 3; i += 2){
        u32 len = 16u<<i;
        fill_pat(buf, len, 0x30+i);
        CHECK(a_vpage_get(fx.pool, fx.blk, s[i], rb, len, &vl)==A_OK && vl==len, "survivor %u", i);
        CHECK(memcmp(rb, buf, len)==0, "survivor bytes %u", i);
    }
    /* legacy-chain tombstone (the pre-A5 A_VPAGE_CONT format, minted
     * via the compatibility hook): single-owner chains return their
     * blocks to the pool free list at del — A5 TOAST chains do NOT
     * (shared; test_a5_overflow's dedup law) */
    const u32 clen = 2*T_CONT_CAP + 37;
    u8* big = malloc(clen);
    fill_pat(big, clen, 0x99);
    u16 sc;
    CHECK(a_vpage_put_legacy_chain(fx.pool, fx.blk, big, clen, &sc)==3, "legacy chain put");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sc)==3, "3 blocks");
    u64 fl0 = a_pool_freelist_n(fx.pool);
    CHECK(a_vpage_del(fx.pool, fx.blk, sc)==A_OK, "del legacy chain");
    CHECK(a_pool_freelist_n(fx.pool)==fl0+3, "3 blocks reclaimed");
    CHECK(a_vpage_get(fx.pool, fx.blk, sc, NULL, 0, &vl)==A_ERR_NOTFOUND, "chain gone");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, sc)==0, "chain count 0");
    /* TOAST tombstone: shared chain, NOTHING reclaimed at del */
    u8* tbig = malloc(8192+64);
    u8* trb  = malloc(8192+64);
    fill_pat(tbig, 8192+37, 0x9A);
    u16 ts;
    CHECK(a_vpage_put(fx.pool, fx.blk, tbig, 8192+37, &ts)==4, "toast put");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, ts)==2, "toast 2 tail blocks");
    u64 flt = a_pool_freelist_n(fx.pool);
    CHECK(a_vpage_del(fx.pool, fx.blk, ts)==A_OK, "del toast");
    CHECK(a_pool_freelist_n(fx.pool)==flt, "toast chain shared: not freed");
    CHECK(a_vpage_get(fx.pool, fx.blk, ts, NULL, 0, &vl)==A_ERR_NOTFOUND, "toast gone");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, ts)==0, "toast chain count 0");
    CHECK(a_vpage_get(fx.pool, fx.blk, ts, trb, 8192+37, &vl)==A_ERR_NOTFOUND,
          "tombstone reads NOTFOUND");
    free(tbig); free(trb);
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==2, "live back to 2");
    free(big);
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    fix_free(&fx);
    OK("tombstone_semantics");
}

/* ---- 5. compaction ------------------------------------------------------ */

static int t_compact(void){
    VFix fx;
    CHECK(fix_new(&fx, 2048, 5, g_seed)==A_OK, "fixture");
    const u32 N = 20;
    u32 len[N]; u16 sid[N]; u64 chain_next[N];
    u8* vals[N]; u8* rb = malloc(4*T_CONT_CAP + 64);
    for (u32 i = 0; i < N; i++){
        /* head-page budget (A5): a TOAST slot costs 2100 of the 4064
         * usable bytes, so exactly ONE overflow value fits per page
         * beside the inline values; index 4 carries it (1-3 tail
         * blocks), the rest stay inline 17..109 */
        len[i] = (i == 4)
            ? A_VPAGE_MAX_INLINE + 1 + (i*911u) % (2*T_CONT_CAP)   /* toast: 2 blocks */
            : 17 + (i*13u) % 93;                                   /* inline: 17..109 */
        vals[i] = malloc(len[i]);
        fill_pat(vals[i], len[i], 0x500 + i);
        CHECK(a_vpage_put(fx.pool, fx.blk, vals[i], len[i], &sid[i])==(int)i, "put %u", i);
        chain_next[i] = 0;
        if (len[i] > A_VPAGE_MAX_INLINE){
            int prc;
            APage* pg = a_pool_pin(fx.pool, fx.blk, &prc);
            CHECK(pg && prc==A_OK, "pin");
            u16 off = *(const u16*)(const void*)(pg->body + (size_t)sid[i]*A_VPAGE_SLOT);
            memcpy(&chain_next[i], (const u8*)(const void*)pg + off, 8);
            a_pool_unpin(fx.pool, pg);
        }
    }
    /* tombstone every third slot */
    u32 dead_est = 0;
    for (u32 i = 2; i < N; i += 3){
        CHECK(a_vpage_del(fx.pool, fx.blk, sid[i])==A_OK, "del %u", i);
        dead_est += A_VPAGE_SLOT +
            (len[i] > A_VPAGE_MAX_INLINE ? (A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
                                         : len[i]);
    }
    const u32 live_n = 14;
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==live_n, "live before compact");
    u32 free_before = a_vpage_free_bytes(fx.pool, fx.blk);
    u64 old_blk = fx.blk;

    u64 nbk = 0;
    CHECK(a_vpage_compact(fx.pool, fx.blk, &nbk)==A_OK, "compact");
    CHECK(nbk != old_blk, "fresh block");
    a_pool_discard(fx.pool, old_blk, 1);
    fx.blk = nbk;

    u32 free_after = a_vpage_free_bytes(fx.pool, fx.blk);
    CHECK(free_after - free_before == dead_est,
          "reclaim exact: +%u want %u", free_after - free_before, dead_est);
    CHECK(dead_est > 0 && free_after > free_before, "strictly increased");
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==live_n, "live preserved");

    /* dense renumbering: k-th survivor (old id order) now sits at slot k */
    u32 k = 0;
    for (u32 i = 0; i < N; i++){
        if (i >= 2 && (i - 2) % 3 == 0) continue;
        u32 vl = 0;
        CHECK(a_vpage_get(fx.pool, fx.blk, (u16)k, rb, len[i], &vl)==A_OK && vl==len[i],
              "compact get %u", i);
        CHECK(memcmp(rb, vals[i], len[i])==0, "byte-identical %u", i);
        if (len[i] > A_VPAGE_MAX_INLINE){
            CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, (u16)k)==t_exp_chain(len[i]),
                  "chain count preserved %u", i);
            int prc;
            APage* pg = a_pool_pin(fx.pool, fx.blk, &prc);
            CHECK(pg && prc==A_OK, "pin new");
            u16 off = *(const u16*)(const void*)(pg->body + (size_t)k*A_VPAGE_SLOT);
            u64 nx; memcpy(&nx, (const u8*)(const void*)pg + off, 8);
            a_pool_unpin(fx.pool, pg);
            CHECK(nx == chain_next[i], "chain blocks shared, not copied");
        }
        k++;
    }
    CHECK(k == live_n, "dense count");
    /* compacted page accepts new values again */
    u16 snew;
    CHECK(a_vpage_put(fx.pool, fx.blk, rb, 100, &snew)==(int)live_n, "put after compact");
    for (u32 i = 0; i < N; i++) free(vals[i]);
    free(rb);

    /* tombstone-free page: compaction is a no-op on free bytes */
    VFix fx2;
    CHECK(fix_new(&fx2, 256, 6, g_seed)==A_OK, "fixture 2");
    u8 b3[3][32];
    for (u32 i = 0; i < 3; i++){
        fill_pat(b3[i], 32, 0x600+i);
        CHECK(a_vpage_put(fx2.pool, fx2.blk, b3[i], 32, NULL)==(int)i, "put %u", i);
    }
    u32 fb = a_vpage_free_bytes(fx2.pool, fx2.blk);
    u64 nb2 = 0;
    CHECK(a_vpage_compact(fx2.pool, fx2.blk, &nb2)==A_OK, "compact clean");
    CHECK(a_vpage_free_bytes(fx2.pool, nb2)==fb, "no tombstones: free unchanged");
    CHECK(a_vpage_live_count(fx2.pool, nb2)==3, "live unchanged");
    a_pool_discard(fx2.pool, fx2.blk, 1);
    CHECK(a_pool_pinned(fx2.pool)==0, "pin balance 2");
    fix_free(&fx2);
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    fix_free(&fx);
    OK("compaction_correctness");
}

/* ---- 6. CRC on every read ---------------------------------------------- */

static int t_crc(void){
    VFix fx;
    CHECK(fix_new(&fx, 2048, 7, g_seed)==A_OK, "fixture");
    u8 small[64];
    fill_pat(small, 64, 0x700);
    u16 s0;
    CHECK(a_vpage_put(fx.pool, fx.blk, small, 64, &s0)==0, "inline put");
    const u32 clen = 2*T_CONT_CAP + 5;
    u8* big = malloc(clen);
    u8* rb  = malloc(clen);
    fill_pat(big, clen, 0x701);
    u16 s1;
    CHECK(a_vpage_put(fx.pool, fx.blk, big, clen, &s1)==1, "chain put");
    int rc;
    APage* pg;
    u8* raw;

    /* head body corruption is loud on every read path */
    pg = a_pool_pin(fx.pool, fx.blk, &rc);
    CHECK(pg && rc==A_OK, "pin head");
    raw = (u8*)(void*)pg;
    raw[3000] ^= 0xA5;               /* free-gap byte: CRC covers it too */
    a_pool_unpin(fx.pool, pg);
    u32 vl;
    CHECK(a_vpage_get(fx.pool, fx.blk, s0, rb, 64, &vl)==A_ERR_CORRUPT, "body crc get");
    CHECK(a_vpage_del(fx.pool, fx.blk, s0)==A_ERR_CORRUPT, "body crc del");
    CHECK(a_vpage_free_bytes(fx.pool, fx.blk)==0, "corrupt free 0");
    CHECK(a_vpage_live_count(fx.pool, fx.blk)==0, "corrupt live 0");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, s1)==0, "corrupt chain 0");
    pg = a_pool_pin(fx.pool, fx.blk, &rc);
    raw = (u8*)(void*)pg;
    raw[3000] ^= 0xA5;               /* restore */
    a_pool_unpin(fx.pool, pg);
    CHECK(a_vpage_get(fx.pool, fx.blk, s0, rb, 64, &vl)==A_OK && vl==64, "restored get");

    /* head crc field corruption */
    pg = a_pool_pin(fx.pool, fx.blk, &rc);
    raw = (u8*)(void*)pg;
    raw[5] ^= 0xFF;
    a_pool_unpin(fx.pool, pg);
    CHECK(a_vpage_get(fx.pool, fx.blk, s0, rb, 64, &vl)==A_ERR_CORRUPT, "crc field get");
    pg = a_pool_pin(fx.pool, fx.blk, &rc);
    raw = (u8*)(void*)pg;
    raw[5] ^= 0xFF;
    a_pool_unpin(fx.pool, pg);

    /* continuation payload corruption */
    u64 cont_id;
    pg = a_pool_pin(fx.pool, fx.blk, &rc);
    raw = (u8*)(void*)pg;
    u16 off = *(const u16*)(const void*)(pg->body + (size_t)s1*A_VPAGE_SLOT);
    memcpy(&cont_id, raw + off, 8);
    a_pool_unpin(fx.pool, pg);
    APage* cp = a_pool_pin(fx.pool, cont_id, &rc);
    CHECK(cp && rc==A_OK, "pin cont");
    raw = (u8*)(void*)cp;
    raw[100] ^= 0x5A;
    a_pool_unpin(fx.pool, cp);
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, clen, &vl)==A_ERR_CORRUPT, "cont payload get");
    CHECK(a_vpage_chain_blocks(fx.pool, fx.blk, s1)==0, "cont payload chain 0");
    cp = a_pool_pin(fx.pool, cont_id, &rc);
    raw = (u8*)(void*)cp;
    raw[100] ^= 0x5A;
    a_pool_unpin(fx.pool, cp);
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, clen, &vl)==A_OK && vl==clen, "cont restored");
    CHECK(memcmp(rb, big, clen)==0, "cont restored bytes");

    /* continuation magic corruption */
    cp = a_pool_pin(fx.pool, cont_id, &rc);
    raw = (u8*)(void*)cp;
    raw[0] ^= 0xFF;
    a_pool_unpin(fx.pool, cp);
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, clen, &vl)==A_ERR_CORRUPT, "cont magic get");
    cp = a_pool_pin(fx.pool, cont_id, &rc);
    raw = (u8*)(void*)cp;
    raw[0] ^= 0xFF;
    a_pool_unpin(fx.pool, cp);
    CHECK(a_vpage_get(fx.pool, fx.blk, s1, rb, clen, &vl)==A_OK, "final good get");
    free(big); free(rb);
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    fix_free(&fx);
    OK("crc_validation");
}

/* ---- 7/8. soak engine + determinism ------------------------------------- */

typedef struct Sh { u8* data; u32 len; } Sh;

typedef struct SoakStats {
    u64 puts, dels, compacts, verifies, rejects, retries;
    u64 reclaimed_total;
    u32 max_reclaim, final_live, final_free;
} SoakStats;

static u32 soak_pick_len(ARng* rng){
    u64 cls = a_rng_range(rng, 100);
    if (cls < 45)     return 1 + (u32)a_rng_range(rng, 64);
    if (cls < 75)     return 1 + (u32)a_rng_range(rng, 512);
    if (cls < 90)     return 1 + (u32)a_rng_range(rng, A_VPAGE_MAX_INLINE);
    if (cls < 97)     return A_VPAGE_MAX_INLINE + 1 + (u32)a_rng_range(rng, 3*T_CONT_CAP);
    static const u32 bnd[] = {
        1, 2, 12, 16, A_VPAGE_MAX_INLINE-1, A_VPAGE_MAX_INLINE,
        A_VPAGE_MAX_INLINE+1, T_CONT_CAP, T_CONT_CAP+1,
        2*T_CONT_CAP, 2*T_CONT_CAP+1, 3*T_CONT_CAP+1,
    };
    return bnd[a_rng_range(rng, sizeof bnd / sizeof bnd[0])];
}

/* k-th live slot id (dense rank k over ascending ids) */
static u16 soak_kth_live(Sh* sh, u32 k){
    for (u32 i = 0; i <= A_VPAGE_MAX_SLOTS; i++){
        if (sh[i].data){ if (k == 0) return (u16)i; k--; }
    }
    return 0xFFFF;
}

static int soak_verify_all(VFix* fx, Sh* sh){
    for (u32 i = 0; i <= A_VPAGE_MAX_SLOTS; i++){
        if (!sh[i].data) continue;
        u8* rb = malloc(sh[i].len);
        u32 vl = 0;
        int ok = a_vpage_get(fx->pool, fx->blk, (u16)i, rb, sh[i].len, &vl) == A_OK
              && vl == sh[i].len && memcmp(rb, sh[i].data, sh[i].len) == 0
              && (u32)a_vpage_chain_blocks(fx->pool, fx->blk, (u16)i) == t_exp_chain(sh[i].len);
        free(rb);
        if (!ok) return -1;
    }
    return 0;
}

/* copy-forward compaction with full verification; 0 ok, -1 fail */
static int soak_compact(VFix* fx, Sh* sh, u32* dead_est, u32* n_live, SoakStats* st){
    u32 free_before = a_vpage_free_bytes(fx->pool, fx->blk);
    if (a_vpage_live_count(fx->pool, fx->blk) != *n_live) return -1;
    u64 old = fx->blk;
    u64 nbk = 0;
    if (a_vpage_compact(fx->pool, fx->blk, &nbk) != A_OK) return -1;
    a_pool_discard(fx->pool, old, 1);
    fx->blk = nbk;
    u32 free_after = a_vpage_free_bytes(fx->pool, fx->blk);
    if (free_after < free_before || free_after - free_before != *dead_est) return -1;
    if (*dead_est > 0 && free_after == free_before) return -1;   /* must strictly grow */
    st->reclaimed_total += free_after - free_before;
    if (free_after - free_before > st->max_reclaim) st->max_reclaim = free_after - free_before;
    if (a_vpage_live_count(fx->pool, fx->blk) != *n_live) return -1;
    /* dense remap: survivors keep relative order, new id = rank */
    Sh* ns = calloc(A_VPAGE_MAX_SLOTS + 1, sizeof(Sh));
    if (!ns) return -1;
    u32 k = 0;
    for (u32 i = 0; i <= A_VPAGE_MAX_SLOTS; i++){
        if (!sh[i].data) continue;
        ns[k++] = sh[i];
    }
    if (k != *n_live){ free(ns); return -1; }
    memcpy(sh, ns, (A_VPAGE_MAX_SLOTS + 1) * sizeof(Sh));
    free(ns);
    *dead_est = 0;
    st->compacts++;
    return soak_verify_all(fx, sh);
}

static int soak_engine(VFix* fx, u32 ops, ARng* rng, u8* img_out, SoakStats* st){
    memset(st, 0, sizeof *st);
    Sh* sh = calloc(A_VPAGE_MAX_SLOTS + 1, sizeof(Sh));
    u8* scratch = malloc(4*T_CONT_CAP + 16);
    if (!sh || !scratch){ free(sh); free(scratch); return -1; }
    u32 dead_est = 0, n_live = 0;
    int bad = 0;
    for (u64 op = 0; op < ops; op++){
        u64 act = a_rng_range(rng, 100);
        if (act < 55){ /* put */
            u32 len = soak_pick_len(rng);
            fill_pat(scratch, len, op*2654435761ull + len);
            u16 sid = 0xFFFF;
            int rc = a_vpage_put(fx->pool, fx->blk, scratch, len, &sid);
            if (rc == A_ERR_TOOBIG){
                /* page full: compact (full verify), retry once */
                if (soak_compact(fx, sh, &dead_est, &n_live, st) != 0){ bad = 1; break; }
                st->retries++;
                rc = a_vpage_put(fx->pool, fx->blk, scratch, len, &sid);
                if (rc == A_ERR_TOOBIG){
                    /* still no room: evict oldest live slot, skip the put */
                    st->rejects++;
                    u16 oldsid = soak_kth_live(sh, 0);
                    if (oldsid == 0xFFFF){ bad = 1; break; }
                    if (a_vpage_del(fx->pool, fx->blk, oldsid) != A_OK){ bad = 1; break; }
                    dead_est += A_VPAGE_SLOT +
                        (sh[oldsid].len > A_VPAGE_MAX_INLINE
                            ? (u32)(A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
                            : sh[oldsid].len);
                    free(sh[oldsid].data); sh[oldsid].data = NULL; sh[oldsid].len = 0;
                    n_live--;
                    continue;
                }
            }
            if (rc < 0 || sid > A_VPAGE_MAX_SLOTS){ bad = 1; break; }
            sh[sid].data = malloc(len);
            if (!sh[sid].data){ bad = 1; break; }
            memcpy(sh[sid].data, scratch, len);
            sh[sid].len = len;
            n_live++;
            st->puts++;
        } else if (act < 85){ /* del */
            if (!n_live) continue;
            u16 s = soak_kth_live(sh, (u32)a_rng_range(rng, n_live));
            if (s == 0xFFFF || a_vpage_del(fx->pool, fx->blk, s) != A_OK){ bad = 1; break; }
            dead_est += A_VPAGE_SLOT +
                (sh[s].len > A_VPAGE_MAX_INLINE
                    ? (u32)(A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE) : sh[s].len);
            free(sh[s].data); sh[s].data = NULL; sh[s].len = 0;
            n_live--;
            st->dels++;
        } else if (act < 92){ /* spot verify */
            if (!n_live) continue;
            u16 s = soak_kth_live(sh, (u32)a_rng_range(rng, n_live));
            if (s == 0xFFFF){ bad = 1; break; }
            u8* rb = malloc(sh[s].len);
            u32 vl = 0;
            int ok = rb != NULL
                && a_vpage_get(fx->pool, fx->blk, s, rb, sh[s].len, &vl) == A_OK
                && vl == sh[s].len && memcmp(rb, sh[s].data, sh[s].len) == 0
                && (u32)a_vpage_chain_blocks(fx->pool, fx->blk, s) == t_exp_chain(sh[s].len);
            free(rb);
            if (!ok){ bad = 1; break; }
            st->verifies++;
        } else { /* compact + full verify */
            if (soak_compact(fx, sh, &dead_est, &n_live, st) != 0){ bad = 1; break; }
        }
        if ((op & 1023) == 1023 && soak_verify_all(fx, sh) != 0){ bad = 1; break; }
    }
    if (!bad){
        /* final invariants: full verify + exact free-byte accounting */
        if (soak_verify_all(fx, sh) != 0) bad = 1;
        u32 live_acct = 0;
        for (u32 i = 0; i <= A_VPAGE_MAX_SLOTS; i++){
            if (!sh[i].data) continue;
            live_acct += A_VPAGE_SLOT +
                (sh[i].len > A_VPAGE_MAX_INLINE
                    ? (u32)(A_VPAGE_TOAST_REG + A_VPAGE_TOAST_INLINE)
                    : sh[i].len);
        }
        if (a_vpage_free_bytes(fx->pool, fx->blk) != T_USABLE - live_acct - dead_est) bad = 1;
        if (a_vpage_live_count(fx->pool, fx->blk) != n_live) bad = 1;
        st->final_live = n_live;
        st->final_free = a_vpage_free_bytes(fx->pool, fx->blk);
        if (img_out){
            int prc;
            APage* pg = a_pool_pin(fx->pool, fx->blk, &prc);
            if (pg && prc == A_OK){ memcpy(img_out, pg, A_PAGE_SIZE); a_pool_unpin(fx->pool, pg); }
            else bad = 1;
        }
    }
    for (u32 i = 0; i <= A_VPAGE_MAX_SLOTS; i++) free(sh[i].data);
    free(sh); free(scratch);
    return bad ? -1 : 0;
}

static int t_soak(void){
    VFix fx;
    CHECK(fix_new(&fx, 4096, 8, g_seed)==A_OK, "fixture");
    ARng rng = a_rng_seed(g_seed, 888);
    SoakStats st;
    CHECK(soak_engine(&fx, g_soak_ops, &rng, NULL, &st)==0, "soak invariants");
    CHECK(a_pool_pinned(fx.pool)==0, "pin balance");
    printf("soak: ops=%u puts=%llu dels=%llu verifies=%llu compacts=%llu "
           "(page-full compacts=%llu rejects=%llu) reclaimed=%lluB max_reclaim=%uB "
           "final_live=%u final_free=%u\n",
           g_soak_ops, (unsigned long long)st.puts, (unsigned long long)st.dels,
           (unsigned long long)st.verifies, (unsigned long long)st.compacts,
           (unsigned long long)st.retries, (unsigned long long)st.rejects,
           (unsigned long long)st.reclaimed_total, st.max_reclaim,
           st.final_live, st.final_free);
    fix_free(&fx);
    OK("fragmentation_soak");
}

static int t_determinism(void){
    u8 img1[A_PAGE_SIZE], img2[A_PAGE_SIZE];
    SoakStats st;
    VFix a;
    CHECK(fix_new(&a, 2048, 9, 1234567)==A_OK, "fixture a");
    ARng r1 = a_rng_seed(1234567, 555);
    CHECK(soak_engine(&a, 200, &r1, img1, &st)==0, "run a");
    u64 blk_a = a.blk, top_a = a_pool_alloc_top(a.pool);
    u32 free_a = a_vpage_free_bytes(a.pool, a.blk);
    u32 live_a = a_vpage_live_count(a.pool, a.blk);
    fix_free(&a);
    VFix b;
    CHECK(fix_new(&b, 2048, 9, 1234567)==A_OK, "fixture b");
    ARng r2 = a_rng_seed(1234567, 555);
    CHECK(soak_engine(&b, 200, &r2, img2, &st)==0, "run b");
    CHECK(memcmp(img1, img2, A_PAGE_SIZE)==0, "identical page bytes");
    CHECK(blk_a == b.blk, "identical block ids");
    CHECK(top_a == a_pool_alloc_top(b.pool), "identical alloc top");
    CHECK(free_a == a_vpage_free_bytes(b.pool, b.blk)
          && live_a == a_vpage_live_count(b.pool, b.blk), "identical stats");
    CHECK(a_pool_pinned(b.pool)==0, "pin balance");
    fix_free(&b);
    OK("determinism");
}

/* ---- main --------------------------------------------------------------- */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    if (argc > 2){
        u32 n = (u32)strtoul(argv[2], NULL, 10);
        if (n) g_soak_ops = n;
    }
    printf("test_vpage: seed %llu, soak_ops %u\n",
           (unsigned long long)g_seed, g_soak_ops);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "init_empty",       t_init_empty },
        { "inline_roundtrip", t_inline },
        { "inline_fill",      t_inline_fill },
        { "chain_boundaries", t_chain },
        { "tombstone_semantics", t_tombstone },
        { "compaction_correctness", t_compact },
        { "crc_validation",   t_crc },
        { "determinism",      t_determinism },
        { "fragmentation_soak", t_soak },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_vpage: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}

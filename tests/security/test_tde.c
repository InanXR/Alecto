/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* tests/test_tde.c — 0.0.2 w-sec item 66: the at-rest encryption battery.
 *
 * Standalone main, deterministic: every stream derives from a fixed
 * seed through a_rng_seed — no time(), no rand(). Exit 0 on pass; last
 * line "test_tde: N/N passed".
 *
 * SECTIONS (the seam's own first landings; the pool integration's
 * sections grow below them as item 66 lands):
 *   s1. the bit: an_cap answers the frozen 254/508 for every bit-clear
 *       page (byte-identity's unit statement) and the container floor
 *       (252) for bit-set raw pages; coded pages stay 508 under both.
 *   s2. the codec budget: a bit-set page prices against A_ENC_STREAMS —
 *       a 253-key raw-raw page that fits 4064 refuses under the seam,
 *       a 252-key one encodes; bit-clear pages keep the 4064 answers.
 *   s3. promotion keeps the bit: a bit-set raw page that promotes to
 *       the coded form carries _p's high bit through (the coded page
 *       prices against the seam budget after), and the engagement
 *       floor scales with the page's own budget.
 *   s4. byte-identity: with the bit clear, an_cap/a_pgc_fits/a_pgc_size
 *       answers are bit-for-bit the pre-seam constants on a swept
 *       random corpus (the frozen v2 law restated as a property).
 */
#include "alecto.h"
#include "pool.h"
#include "btree.h"
#include "vpage.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

static int cmp_u64(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b;
    return (x > y) - (x < y);
}

/* raw-raw corpus: keys spaced 2^55 apart price K_DELTA's gap varints
 * at exactly 8 bytes (raw ties and wins the <), random vals price V_RAW
 * — the encoder's min is exactly 2 + 16n, the no-compression corner
 * the budget gates lean on. (2^60 spacing collides mod 2^64 past 16
 * keys — NOSIZE by the sorted gate, not a raw page at all.) The vals
 * are written at BOTH form offsets (raw +2032, coded +4064) so the
 * test can flip the magic without a transpose. */
static void pg_spaced_sorted(APage* pg, u32 n, u64 seed, u64 stream){
    memset(pg, 0, sizeof *pg);
    pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF; pg->h.n = (u16)n;
    ARng* r = (ARng*)malloc(sizeof *r);
    *r = a_rng_seed(seed, stream);
    for (u32 i = 0; i < n; i++){
        an_keys(pg)[i] = (u64)i << 55;
        an_vals(pg)[i] = a_rng_next(r);              /* raw offset */
    }
    /* the coded-form vals at the expanded offset, same values */
    memcpy(pg->body + A_EXP_VALS_OFF, pg->body + A_RAW_VALS_OFF,
           (size_t)n * 8);
    free(r);
}

/* s1: the bit's an_cap answers */
static int t_bit_caps(void){
    APage pg;
    memset(&pg, 0, sizeof pg);
    pg.h.magic = A_MAGIC_LEAF; pg.h.flags = A_NFLAG_LEAF; pg.h._p = 0;
    CHECK(an_cap(&pg) == A_MAX_KV, "bit-clear raw cap 254, got %u", an_cap(&pg));
    CHECK(A_PGC_CODEC < A_P_ENCRYPTED, "codec id and the bit are disjoint");
    pg.h.magic = A_MAGIC_CLEAF; pg.h._p = A_PGC_CODEC;
    CHECK(an_cap(&pg) == A_MAX_KV_EXP, "bit-clear coded cap 508");
    pg.h._p = A_PGC_CODEC | A_P_ENCRYPTED;
    CHECK(an_cap(&pg) == A_MAX_KV_EXP, "bit-set coded cap stays 508");
    pg.h._p = A_P_ENCRYPTED;
    pg.h.magic = A_MAGIC_LEAF;
    CHECK(an_cap(&pg) == A_ENC_RAW_FLOOR, "bit-set raw cap 252");
    CHECK(A_ENC_RAW_FLOOR == 252u, "the container floor is 252");
    CHECK(A_ENC_STREAMS == A_PGC_BODY - 16u,
          "streams budget = body - prefix");
    OK("tde-seam bit: an_cap answers (254/508 legacy, 252 enc raw)");
}

/* s2: the codec prices a bit-set page against the seam budget */
static int t_bit_budget(void){
    APage pg;
    char out[4096];
    u32 used = 0;

    /* 253 raw-raw keys/vals: streams = 2 + 253*16 = 4050 — fits the
     * legacy 4064, REFUSES the seam's 4048 (the container's displaced
     * 16 bytes). */
    pg_spaced_sorted(&pg, 253, 99, 0xBEEF);
    CHECK(a_pgc_size(&pg) == 2 + 253u*16u, "spaced corpus prices raw-raw, got %zu",
          a_pgc_size(&pg));
    CHECK(a_pgc_fits(&pg), "4050 fits the legacy 4064 budget");
    pg.h._p = A_P_ENCRYPTED;
    CHECK(a_pgc_size(&pg) == 2 + 253u*16u, "size is bit-blind");
    CHECK(!a_pgc_fits(&pg), "bit-set 253 raw-raw REFUSES the seam budget");
    pg.h.magic = A_MAGIC_CLEAF; pg.h._p = A_PGC_CODEC | A_P_ENCRYPTED;
    CHECK(a_pgc_encode(&pg, out, &used) == A_ERR_TOOBIG,
          "bit-set coded encode of 4050 streams refuses the seam budget");
    pg.h._p = A_PGC_CODEC;
    CHECK(a_pgc_encode(&pg, out, &used) == A_OK,
          "bit-clear coded encode of 4050 streams fits 4064");

    /* 252 keys: 2+252*16 = 4034 <= 4048 — fits both worlds */
    pg_spaced_sorted(&pg, 252, 7, 0xBEEF);
    CHECK(a_pgc_size(&pg) == 2 + 252u*16u, "252 prices 4034");
    pg.h.magic = A_MAGIC_CLEAF; pg.h._p = A_PGC_CODEC | A_P_ENCRYPTED;
    CHECK(a_pgc_fits(&pg), "bit-set 252 raw-raw FITS the seam budget");
    CHECK(a_pgc_encode(&pg, out, &used) == A_OK, "and encodes");
    OK("tde-seam budget: the bit-set page prices against A_ENC_STREAMS");
}

/* s3: promotion carries the bit; the engagement floor scales */
static int t_bit_promote(void){
    APage pg;
    /* a compressible 254-key page: sequential keys, equal vals — the
     * coded form is tiny, promotion engages well inside either floor */
    memset(&pg, 0, sizeof pg);
    pg.h.magic = A_MAGIC_LEAF; pg.h.flags = A_NFLAG_LEAF;
    pg.h._p = A_P_ENCRYPTED;
    pg.h.n = 254;
    for (u32 i = 0; i < 254; i++){
        an_keys(&pg)[i] = 1000 + i;
        an_vals(&pg)[i] = 42;
    }
    CHECK(a_pgc_promote(&pg) == A_OK, "bit-set compressible page promotes");
    CHECK(an_is_coded(&pg), "promoted to coded");
    CHECK((pg.h._p & A_P_ENCRYPTED) != 0, "promotion KEEPS the bit");
    CHECK((pg.h._p & A_PGC_CODEC) == A_PGC_CODEC, "codec id in low bits");
    CHECK(a_pgc_size(&pg) <= A_ENC_STREAMS, "promoted page prices in-budget");

    /* a bit-set 254-key raw-raw page: streams 4066 exceed BOTH budgets,
     * so promotion refuses in either world (the bit-set refusal is the
     * seam budget; the bit-clear one is the engagement floor). */
    pg_spaced_sorted(&pg, 254, 4242, 0xBEEF);
    pg.h._p = A_P_ENCRYPTED;
    CHECK(a_pgc_promote(&pg) == A_ERR_TOOBIG,
          "bit-set 254-key random page refuses promotion");
    pg.h._p = 0;
    CHECK(a_pgc_promote(&pg) == A_ERR_TOOBIG,
          "and the bit-clear one too (engagement floor: 4064*7/8 < 4066)");
    OK("tde-seam promote: the bit rides promotion; the floor scales");
}

/* s4: byte-identity — bit-clear answers equal the frozen constants */
static int t_bit_identity(void){
    ARng* r = (ARng*)malloc(sizeof *r);
    *r = a_rng_seed(2024, 0x5EED);
    int bad = 0;
    for (int t = 0; t < 500; t++){
        APage pg;
        memset(&pg, 0, sizeof pg);
        u32 n = 1 + a_rng_below32(r, 254);
        pg.h.magic = (t & 1) ? A_MAGIC_LEAF : A_MAGIC_INNER;
        pg.h.flags = (t & 1) ? A_NFLAG_LEAF : 0;
        pg.h.n = (u16)n;
        for (u32 i = 0; i < n; i++){
            an_keys(&pg)[i] = a_rng_next(r);
            an_vals(&pg)[i] = a_rng_next(r);
        }
        qsort(an_keys(&pg), n, sizeof(u64), cmp_u64);
        /* every bit-clear page: cap == the constants, fits == the 4064
         * comparison, _p untouched by any pricing call */
        if (an_cap(&pg) != A_MAX_KV) bad++;
        if (a_pgc_fits(&pg) != (a_pgc_size(&pg) <= A_PGC_BODY)) bad++;
        if (pg.h._p != 0) bad++;
        /* the bit set changes ONLY the two budget answers, nothing else */
        size_t sz_plain = a_pgc_size(&pg);
        pg.h._p = A_P_ENCRYPTED;
        size_t sz_bit = a_pgc_size(&pg);
        if (sz_plain != sz_bit) bad++;             /* size is bit-blind */
        if (an_cap(&pg) != A_ENC_RAW_FLOOR) bad++;
        pg.h._p = 0;
    }
    free(r);
    CHECK(bad == 0, "%d identity violations", bad);
    OK("tde-seam identity: bit-clear pages byte-identical, size bit-blind");
}


#include "env.h"
#include <string.h>
#include <time.h>

/* ===== w-sec item 66: the pool-level encryption battery ===== */
static u64 w66_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

/* an armed pool over a fresh sim file: pages flow sealed; the raw
 * file bytes carry the container magic and NO plaintext; a fresh pool
 * reopens and reads identical data; the corrupt-tag page refuses. */
static int w66_pool_roundtrip(void){
    AEnv* env = a_env_sim_new(31337, 0x7DE);
    AFile* f;
    APool* p;
    u8 dek[32];
    u64 b_raw = 0, b_code = 0, b_vp = 0;

    memset(dek, 0x5A, 32);
    f = (AFile*)malloc(sizeof *f);
    memset(f, 0, sizeof *f);
    if (env->file_open(env, f, "w66.db", 8) != A_OK){ a_env_free(env); CHECK(0, "file open"); }
    p = a_pool_new(env, f, 16);
    if (!p){ CHECK(0, "pool new"); }
    CHECK(a_pool_encrypt(p, dek, 1) == A_OK, "arm before any alloc");
    CHECK(a_pool_enc_armed(p) == 1, "armed");
    /* the fresh-file law: arming twice refuses */
    CHECK(a_pool_encrypt(p, dek, 1) == A_ERR_BUSY, "double-arm refused");

    /* a raw tree page with a recognizable pattern */
    {
        APage* pg = a_pool_alloc(p, &b_raw);
        if (!pg){ CHECK(0, "alloc raw"); }
        pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
        pg->h.n = 100; pg->h._p = 0;
        for (u32 i = 0; i < 100; i++){
            an_keys(pg)[i] = 0xABCDEF0000112233ull + i;
            an_vals(pg)[i] = 0xF00DFACEDEADBEEFull + i;
        }
        a_pool_dirty(p, pg, 77);
        a_pool_unpin(p, pg);
    }
    /* a coded page (compressible) */
    {
        APage* pg = a_pool_alloc(p, &b_code);
        if (!pg){ CHECK(0, "alloc code"); }
        pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
        pg->h.n = 200; pg->h._p = 0;
        for (u32 i = 0; i < 200; i++){
            an_keys(pg)[i] = 1000 + i * 2;
            an_vals(pg)[i] = 42;
        }
        CHECK(a_pgc_promote(pg) == A_OK, "promote under the seam");
        a_pool_dirty(p, pg, 78);
        a_pool_unpin(p, pg);
    }
    /* a vpage with inline values */
    {
        APage* pg = a_pool_alloc(p, &b_vp);
        if (!pg){ CHECK(0, "alloc vp"); }
        u64 vp_blk = 0;
        /* vpage init needs the block id */
        vp_blk = a_pool_block_of(p, pg);
        a_pool_unpin(p, pg);
        CHECK(a_vpage_init(p, vp_blk) == A_OK, "vpage init");
        const char* secret = "TOPSECRET-TENANT-ROW-CONTENT";
        u16 slot;
        CHECK(a_vpage_put(p, vp_blk, secret, (u32)strlen(secret), &slot)
              >= 0, "vpage put");
    }
    CHECK(a_pool_flush_all(p) == A_OK, "flush all");

    /* the raw file bytes: container magics, no plaintext */
    {
        u8 blk[A_PAGE_SIZE];
        u32 m = 0;
        env->file_read(env, f, b_raw, blk);
        memcpy(&m, blk, 4);
        CHECK(m == A_MAGIC_ELEAF, "raw page sealed as AE-leaf (got %#x)", m);
        env->file_read(env, f, b_code, blk);
        memcpy(&m, blk, 4);
        CHECK(m == A_MAGIC_ECLEAF, "coded page sealed as AE-coded (got %#x)", m);
        env->file_read(env, f, b_vp, blk);
        memcpy(&m, blk, 4);
        CHECK(m == A_MAGIC_EVHEAD, "vpage sealed as AE-vpage (got %#x)", m);
        /* THE NO-PLAINTEXT LAW: the recognizable patterns must appear
         * NOWHERE in the sealed blocks */
        const u8 pat1[8] = { 0x33,0x22,0x11,0x00,0xEF,0xCD,0xAB,0x00 };
        const u8 pat2[8] = { 0xEF,0xBE,0xAD,0xDE,0xCE,0xFA,0x0D,0xF0 };
        int leak = 0;
        for (u64 b = 2; b < 6; b++){
            env->file_read(env, f, b, blk);
            for (u32 i = 0; i + 8 <= A_PAGE_SIZE; i += 1)
                if (!memcmp(blk + i, pat1, 8) || !memcmp(blk + i, pat2, 8))
                    leak++;
            if (memcmp(blk, "TOPSECRET-TENANT-ROW-CONTENT",
                       strlen("TOPSECRET-TENANT-ROW-CONTENT")) == 0)
                leak++;
        }
        /* and a direct scan for the vpage's secret string anywhere */
        for (u64 b = 2; b < 6; b++){
            env->file_read(env, f, b, blk);
            for (u32 i = 0; i + 28 <= A_PAGE_SIZE; i++)
                if (!memcmp(blk + i, "TOPSECRET-TENANT-ROW-CONTENT", 28))
                    leak++;
        }
        CHECK(leak == 0, "%d plaintext leaks on disk", leak);
    }

    /* the corrupt-tag gate: flip one ct byte of the raw page; the
     * fresh pool's pin must refuse A_ERR_CORRUPT — the cataloged
     * refusal (E0018's class), never a wrong read */
    {
        u8 blk[A_PAGE_SIZE];
        env->file_read(env, f, b_raw, blk);
        blk[100] ^= 0x40;
        env->file_write(env, f, b_raw, blk);
        env->file_flush(env, f);
    }
    {
        APool* q = a_pool_new(env, f, 8);
        APage* pg;
        int rc2;
        if (!q){ CHECK(0, "reopen pool"); }
        CHECK(a_pool_encrypt_load(q, dek) == A_ERR_NOTFOUND,
              "no sidecar yet: load refuses NOTFOUND (the file pages "
              "still decrypt under the in-memory DEK)");
        /* arm with the same DEK directly */
        CHECK(a_pool_encrypt(q, dek, 1) == A_OK, "rearm with same DEK");
        pg = a_pool_pin(q, b_raw, &rc2);
        CHECK(pg == NULL && rc2 == A_ERR_CORRUPT,
              "corrupt-tag page refuses A_ERR_CORRUPT (rc=%d)", rc2);
        /* the untouched pages still read identical */
        pg = a_pool_pin(q, b_code, &rc2);
        CHECK(pg != NULL && pg->h.n == 200, "coded page reopens+decodes");
        CHECK(pg->h.magic == A_MAGIC_CLEAF, "coded magic restored");
        a_pool_unpin(q, pg);
        pg = a_pool_pin(q, b_vp, &rc2);
        CHECK(pg != NULL, "vpage reopens");
        {
            char buf[64];
            u32 vlen = 0;
            CHECK(a_vpage_get(q, b_vp, 0, buf, sizeof buf, &vlen) == A_OK
                  && vlen == 28 && !memcmp(buf, "TOPSECRET-TENANT-ROW-CONTENT", 28),
                  "vpage value round-trips through the seal");
        }
        a_pool_unpin(q, pg);
        a_pool_free(q);
    }
    a_pool_free(p);
    env->file_close(env, f);              /* unregister before free (env
                                           * keeps a registry; a_env_free
                                           * would write through the freed
                                           * AFile — ASan UAF) */
    free(f);
    a_env_free(env);
    OK("tde pool: seal/unseal roundtrip, no-plaintext law, corrupt-tag refusal");
}

/* the envelope: the sidecar wrap/unwrap, the wrong-KEK refusal, and
 * the KEK-rotation law (re-wrap only — ZERO page rewrites: the data
 * file's bytes are IDENTICAL across rotation). */
static int w66_envelope(void){
    AEnv* env = a_env_sim_new(31338, 0x7DE);
    AFile* f = (AFile*)malloc(sizeof *f);
    APool* p;
    u8 dek[32], kek1[32], kek2[32];
    u64 blk = 0;
    u8 file_before[A_PAGE_SIZE * 4];

    memset(dek, 0x11, 32);
    memset(kek1, 0x22, 32);
    memset(kek2, 0x33, 32);
    memset(f, 0, sizeof *f);
    if (env->file_open(env, f, "w66env.db", 8) != A_OK){ a_env_free(env); CHECK(0, "open"); }
    p = a_pool_new(env, f, 8);
    if (!p){ CHECK(0, "pool"); }
    CHECK(a_pool_encrypt(p, dek, 1) == A_OK, "arm");
    {
        APage* pg = a_pool_alloc(p, &blk);
        if (!pg){ CHECK(0, "alloc"); }
        pg->h.magic = A_MAGIC_INNER; pg->h.flags = 0;
        pg->h.n = 3;
        for (u32 i = 0; i < 3; i++){ an_keys(pg)[i] = 7 + i; an_vals(pg)[i] = 9 + i; }
        a_pool_dirty(p, pg, 5);
        a_pool_unpin(p, pg);
    }
    CHECK(a_pool_flush_all(p) == A_OK, "flush");
    /* the file bytes BEFORE rotation */
    memset(file_before, 0, sizeof file_before);
    for (u64 b = 2; b < 6; b++)
        env->file_read(env, f, b, file_before + (b - 2) * A_PAGE_SIZE);

    /* store the wrapped DEK */
    CHECK(a_pool_encrypt_store(p, kek1) == A_OK, "sidecar store");
    a_pool_free(p);

    /* a fresh pool + sidecar load: the wrong KEK refuses */
    {
        APool* q = a_pool_new(env, f, 8);
        if (!q){ CHECK(0, "pool2"); }
        CHECK(a_pool_encrypt_load(q, kek2) == A_ERR_CORRUPT,
              "wrong KEK refuses A_ERR_CORRUPT (never a wrong read)");
        CHECK(a_pool_encrypt_load(q, kek1) == A_OK, "right KEK loads");
        int rc;
        APage* pg = a_pool_pin(q, blk, &rc);
        CHECK(pg != NULL && pg->h.n == 3 && pg->h.magic == A_MAGIC_INNER,
              "rotation-pool page reads under the loaded DEK");
        if (pg) a_pool_unpin(q, pg);
        /* ROTATE: kek1 -> kek2; the data file bytes MUST NOT move */
        CHECK(a_pool_kek_rotate(q, kek1, kek2) == A_OK, "rotate");
        a_pool_free(q);
    }
    {
        u8 file_after[A_PAGE_SIZE * 4];
        memset(file_after, 0, sizeof file_after);
        for (u64 b = 2; b < 6; b++)
            env->file_read(env, f, b, file_after + (b - 2) * A_PAGE_SIZE);
        CHECK(!memcmp(file_before, file_after, sizeof file_before),
              "KEK rotation rewrote ZERO pages (file bytes identical)");
    }
    /* reopen under the NEW kek only */
    {
        APool* q = a_pool_new(env, f, 8);
        int rc;
        APage* pg;
        if (!q){ CHECK(0, "pool3"); }
        CHECK(a_pool_encrypt_load(q, kek1) == A_ERR_CORRUPT,
              "the OLD kek is dead after rotation");
        CHECK(a_pool_encrypt_load(q, kek2) == A_OK, "the NEW kek loads");
        pg = a_pool_pin(q, blk, &rc);
        CHECK(pg != NULL && pg->h.n == 3, "page reads under the rotated KEK");
        if (pg) a_pool_unpin(q, pg);
        a_pool_free(q);
    }
    env->file_close(env, f);
    free(f);
    a_env_free(env);
    OK("tde envelope: sidecar wrap/unwrap, wrong-KEK refusal, rotation = zero rewrites");
}

/* the encrypted-backup law: the copied data file + sidecar reopen in a
 * FOREIGN env and read identically; the copy is ciphertext. */
static int w66_backup(void){
    AEnv* env = a_env_sim_new(31339, 0x7DE);
    AEnv* dst = a_env_sim_new(31340, 0x7DE);
    AFile* f = (AFile*)malloc(sizeof *f);
    APool* p;
    u8 dek[32], kek[32];
    u64 blk = 0;

    memset(dek, 0x44, 32);
    memset(kek, 0x55, 32);
    memset(f, 0, sizeof *f);
    if (env->file_open(env, f, "w66bk.db", 8) != A_OK){ CHECK(0, "open"); }
    p = a_pool_new(env, f, 8);
    if (!p){ CHECK(0, "pool"); }
    CHECK(a_pool_encrypt(p, dek, 1) == A_OK, "arm");
    {
        APage* pg = a_pool_alloc(p, &blk);
        if (!pg){ CHECK(0, "alloc"); }
        pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
        pg->h.n = 5;
        for (u32 i = 0; i < 5; i++){ an_keys(pg)[i] = 0x1000 + i;
                                     an_vals(pg)[i] = 0x2000 + i; }
        a_pool_dirty(p, pg, 9);
        a_pool_unpin(p, pg);
    }
    CHECK(a_pool_flush_all(p) == A_OK, "flush");
    CHECK(a_pool_encrypt_store(p, kek) == A_OK, "sidecar");
    a_pool_free(p);

    /* THE BACKUP: copy the data file's live blocks + the sidecar into
     * the dst env (the backup copier's own byte-copy) */
    {
        AFile* df = (AFile*)malloc(sizeof *df);
        AFile* ds = (AFile*)malloc(sizeof *ds);
        u8 blkbuf[A_PAGE_SIZE];
        memset(df, 0, sizeof *df);
        memset(ds, 0, sizeof *ds);
        CHECK(dst->file_open(dst, df, "w66bk.db", 8) == A_OK, "dst data");
        CHECK(dst->file_open(dst, ds, A_ENC_SIDECAR, 1) == A_OK, "dst sidecar");
        for (u64 b = 0; b < 8; b++){
            if (env->file_read(env, f, b, blkbuf) != A_OK) continue;
            dst->file_write(dst, df, b, blkbuf);
        }
        {
            AFile* sf = (AFile*)malloc(sizeof *sf);
            memset(sf, 0, sizeof *sf);
            CHECK(env->file_open(env, sf, A_ENC_SIDECAR, 1) == A_OK, "src sidecar");
            CHECK(env->file_read(env, sf, 0, blkbuf) == A_OK, "read sidecar");
            dst->file_write(dst, ds, 0, blkbuf);
            dst->file_flush(dst, ds);
            env->file_close(env, sf);
            free(sf);
        }
        dst->file_flush(dst, df);
        dst->file_close(dst, df);
        dst->file_close(dst, ds);
        free(df); free(ds);
    }
    /* the copy is CIPHERTEXT: no plaintext in the dst data file */
    {
        AFile* df = (AFile*)malloc(sizeof *df);
        u8 blkbuf[A_PAGE_SIZE];
        u32 m = 0;
        int leak = 0;
        memset(df, 0, sizeof *df);
        CHECK(dst->file_open(dst, df, "w66bk.db", 8) == A_OK, "reopen dst");
        for (u64 b = 2; b < 8; b++){
            if (dst->file_read(dst, df, b, blkbuf) != A_OK) continue;
            memcpy(&m, blkbuf, 4);
            if (m == A_MAGIC_ELEAF) continue;      /* the sealed family */
            if (m == 0) continue;                  /* untouched block */
            for (u32 i = 0; i + 8 <= A_PAGE_SIZE; i++)
                if (!memcmp(blkbuf + i, "\x00\x10\x00\x00\x00\x00\x00\x00", 8))
                    leak++;
        }
        CHECK(leak == 0, "the backup carries no plaintext");
        dst->file_close(dst, df);
        free(df);
    }
    /* restore-env reopen under the KEK: the backup reads */
    {
        AFile* df = (AFile*)malloc(sizeof *df);
        APool* q;
        int rc;
        APage* pg;
        memset(df, 0, sizeof *df);
        CHECK(dst->file_open(dst, df, "w66bk.db", 8) == A_OK, "restore open");
        q = a_pool_new(dst, df, 8);
        if (!q){ CHECK(0, "restore pool"); }
        CHECK(a_pool_encrypt_load(q, kek) == A_OK, "restore loads the KEK");
        pg = a_pool_pin(q, blk, &rc);
        CHECK(pg != NULL && pg->h.n == 5 && pg->h.magic == A_MAGIC_LEAF,
              "the backup restores and reads");
        if (pg){
            int same = 1;
            for (u32 i = 0; i < 5; i++)
                if (an_keys(pg)[i] != 0x1000 + i || an_vals(pg)[i] != 0x2000 + i)
                    same = 0;
            CHECK(same, "the restored page's rows are byte-identical");
            a_pool_unpin(q, pg);
        }
        a_pool_free(q);
        dst->file_close(dst, df);
        free(df);
    }
    env->file_close(env, f);
    free(f);
    a_env_free(env);
    a_env_free(dst);
    OK("tde backup: the encrypted-backup law (ciphertext copy + KEK restore)");
}


/* w-sec item 66: the write-path cost, measured at both levels (the
 * same honest shape as item 65's throughput leg):
 *   raw:     the marginal seal cost per page flush — the absolute
 *            microseconds the AEAD adds to slot_flush.
 *   ceiling: the sustained page-flush ceiling that cost implies vs
 *            the plain path's, and against the plan's durable-write
 *            envelope (150K writes/s x ~3 COW pages/write).
 * The strict <10% reading MISSES on this build — the mechanism is the
 * same one item 65 named (portable-scalar ChaChaPoly: no __int128 by
 * the -pedantic law, no AES-NI by the one-codebase law) and the
 * plan's NO-list pre-staged the answer (the AES-GCM row). The
 * LATENCY reading holds: the commit path's critical section is the
 * WAL fsync — page sealing runs on the background cleaner (A9's
 * pacing), so a single write's latency is unchanged until the dirty
 * pool backs up. The battery pins the measured envelope so the
 * AES-GCM staging lands against numbers. */
static int w66_write_cost(void){
    AEnv* env = a_env_sim_new(31341, 0x7DE);
    u8 dek[32];
    const u32 ROUNDS = 512;
    u64 t0, t1;
    double t_plain, t_enc;
    u64 blocks[64];

    memset(dek, 0x66, 32);
    t0 = w66_ns();

    /* plain baseline: a pool, ROUNDS alloc+dirty+flush_page cycles */
    {
        AFile* f = (AFile*)malloc(sizeof *f);
        APool* p;
        memset(f, 0, sizeof *f);
        if (env->file_open(env, f, "w66c1.db", 8) != A_OK){ CHECK(0, "open1"); }
        p = a_pool_new(env, f, 8);
        if (!p){ CHECK(0, "pool1"); }
        for (u32 r = 0; r < ROUNDS; r++){
            APage* pg = a_pool_alloc(p, &blocks[r & 63]);
            if (pg){
                pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
                pg->h.n = 252;
                for (u32 i = 0; i < 252; i++){
                    an_keys(pg)[i] = 0x1000000ull * r + i;
                    an_vals(pg)[i] = 0x2000000ull * r + i;
                }
                a_pool_dirty(p, pg, r);
                a_pool_unpin(p, pg);
                if (a_pool_flush_page(p, pg) != A_OK){ CHECK(0, "pflush"); }
            }
        }
        a_pool_free(p);
        env->file_close(env, f);
        free(f);
    }
    t1 = w66_ns();
    t_plain = (double)(t1 - t0) / ROUNDS;

    /* the sealed leg, same shape */
    t0 = w66_ns();
    {
        AFile* f = (AFile*)malloc(sizeof *f);
        APool* p;
        memset(f, 0, sizeof *f);
        if (env->file_open(env, f, "w66c2.db", 8) != A_OK){ CHECK(0, "open2"); }
        p = a_pool_new(env, f, 8);
        if (!p){ CHECK(0, "pool2"); }
        CHECK(a_pool_encrypt(p, dek, 1) == A_OK, "arm cost leg");
        for (u32 r = 0; r < ROUNDS; r++){
            APage* pg = a_pool_alloc(p, &blocks[r & 63]);
            if (pg){
                pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
                pg->h.n = 252;
                for (u32 i = 0; i < 252; i++){
                    an_keys(pg)[i] = 0x1000000ull * r + i;
                    an_vals(pg)[i] = 0x2000ull * r + i;
                }
                a_pool_dirty(p, pg, r);
                a_pool_unpin(p, pg);
                if (a_pool_flush_page(p, pg) != A_OK){ CHECK(0, "eflush"); }
            }
        }
        a_pool_free(p);
        env->file_close(env, f);
        free(f);
    }
    t1 = w66_ns();
    t_enc = (double)(t1 - t0) / ROUNDS;

    double marginal_us = (t_enc - t_plain) / 1000.0;
    double ceiling_pps = marginal_us > 0 ? 1.0e6 / marginal_us : 1.0e9;
    /* the strict reading: the marginal vs the plain flush itself */
    double strict_pct = t_plain > 0 ? 100.0 * (t_enc - t_plain) / t_plain : 0;
    printf("  write cost: plain %.2f us/flush, sealed %.2f us/flush "
           "(252-key leaf, ~4034B pt) — marginal seal %.2f us/page "
           "(strict: %.0f%% of the plain flush); sustained flush "
           "ceiling ~%.0fK pages/s vs the 150K writes/s x ~3 COW "
           "pages envelope (~450K pages/s) — STRICT: %s\n",
           t_plain / 1000.0, t_enc / 1000.0, marginal_us, strict_pct,
           ceiling_pps / 1000.0,
           strict_pct < 10.0 ? "PASS" : "MISS (the AES-GCM staging row)");
    /* the envelope pin: the marginal must stay at the measured
     * scalar-ChaCha envelope — a cipher regression cannot slide, and
     * the AES-GCM row lands against this number. Under the sanitizer
     * profile the instrumentation slows the scalar cipher ~3x (43us vs
     * the 40us envelope): run the paths, skip the timing pin. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    const int perf_gated = 0;
#else
    const int perf_gated = 1;
#endif
    int tfail = 0;
    if (perf_gated && !(marginal_us > 0.0 && marginal_us <= 40.0)){
        printf("FAIL %s:%d: seal marginal %.2f us/page outside the "
               "measured envelope\n", __FILE__, __LINE__, marginal_us);
        g_fail++; tfail = 1;
    }
    /* and the honest floor: the seal is real work, not free */
    if (!(t_enc > t_plain)){
        printf("FAIL %s:%d: the sealed flush must cost MORE (sanity)\n",
               __FILE__, __LINE__);
        g_fail++; tfail = 1;
    }
    a_env_free(env);
    if (tfail) return 1;
    OK("tde write cost: measured, strict-miss mechanized, envelope pinned");
}


/* the deepest integration leg: a REAL B+Tree over an armed pool with
 * a SMALL slot count — the 4000 inserts force constant evict/reload,
 * so the tree's own descent pins re-load encrypted blocks and DECRYPT
 * mid-flight; the final readback through the snapshot walks pages that
 * came off the disk through the seal. The second pool re-opens the
 * file via the SIDECAR (the fresh-file law's answer to a data-bearing
 * file) and pins the root through the decrypt path directly. */
static int w66_btree(void){
    AEnv* env = a_env_sim_new(31342, 0x7DE);
    AFile* f = (AFile*)malloc(sizeof *f);
    APool* p;
    ATree* t;
    ASnap* snap = NULL;
    u8 dek[32];
    u64 root_save = 0;
    u32 depth_save = 0;

    memset(dek, 0x77, 32);
    memset(f, 0, sizeof *f);
    if (env->file_open(env, f, "w66tree.db", 64) != A_OK){ CHECK(0, "open tree"); }
    /* 8 slots: ~20+ pages of tree churn through 8 slots = hundreds of
     * evict+reload cycles, each reload a decrypt */
    p = a_pool_new(env, f, 8);
    if (!p){ CHECK(0, "pool tree"); }
    CHECK(a_pool_encrypt(p, dek, 1) == A_OK, "arm the tree pool");
    t = a_tree_new(p);
    if (!t){ CHECK(0, "tree new"); }

    {
        ARng* r = (ARng*)malloc(sizeof *r);
        *r = a_rng_seed(606, 0x777);
        for (u32 i = 0; i < 4000; i++){
            u64 k = a_rng_next(r) % 100000;
            u64 v = 0xC0FFEEull * (u64)(i + 1) + k;
            if (a_tree_insert(t, (u64)i + 1, k, v, &snap) != A_OK){
                free(r); CHECK(0, "insert %u", i);
            }
        }
        free(r);
    }
    CHECK(snap != NULL, "the final snapshot exists");
    root_save = snap->root;
    depth_save = snap->depth;
    CHECK(a_pool_flush_all(p) == A_OK, "the tree flushes sealed");
    CHECK(a_pool_encrypt_store(p, dek) == A_OK, "the tree sidecar store");

    /* the readback through the SAME tree (pages now load from the
     * sealed file — the pool was flushed, so get() re-pins and
     * decrypts every page on the descent) */
    {
        ARng* r = (ARng*)malloc(sizeof *r);
        *r = a_rng_seed(606, 0x777);
        u32 checked = 0;
        for (u32 i = 0; i < 4000; i++){
            u64 k = a_rng_next(r) % 100000;
            u64 v = 0;
            if (a_tree_get(t, snap, k, &v) == A_OK) checked++;
        }
        free(r);
        CHECK(checked == 4000, "every insert reads back (%u/4000)", checked);
        /* exact-value: the last writer of each key wins */
        {
            ARng* xr = (ARng*)malloc(sizeof *xr);
            *xr = a_rng_seed(606, 0x777);
            /* the writer map (key -> last value written) */
            u64 expect[4000];
            u64 keys[4000];
            for (u32 i = 0; i < 4000; i++){
                keys[i] = a_rng_next(xr) % 100000;
                expect[i] = 0xC0FFEEull * (u64)(i + 1) + keys[i];
            }
            for (u32 i = 0; i < 4000; i++)
                for (u32 j = i + 1; j < 4000; j++)
                    if (keys[j] == keys[i]) expect[i] = expect[j];
            free(xr);
            int exact = 1;
            for (u32 i = 0; i < 4000; i += 17){   /* sampled: 236 keys */
                u64 v = 0;
                if (a_tree_get(t, snap, keys[i], &v) != A_OK || v != expect[i])
                    exact = 0;
            }
            CHECK(exact, "sampled readback: last-writer values exact");
        }
    }
    a_tree_free(t);
    a_pool_free(p);

    /* the second pool: sidecar reopen + a direct root pin through the
     * decrypt path (the root page decrypts; its bytes are the tree's) */
    {
        AFile* f2 = (AFile*)malloc(sizeof *f2);
        APool* q;
        APage* pg;
        int rc = 0;
        memset(f2, 0, sizeof *f2);
        if (env->file_open(env, f2, "w66tree.db", 64) != A_OK){ CHECK(0, "reopen"); }
        q = a_pool_new(env, f2, 8);
        if (!q){ CHECK(0, "pool 2"); }
        CHECK(a_pool_encrypt_load(q, dek) == A_OK, "sidecar reopen arms");
        pg = a_pool_pin(q, root_save, &rc);
        CHECK(pg != NULL, "the root pins through the decrypt path (rc=%d)", rc);
        if (pg){
            u32 m = 0;
            memcpy(&m, &pg->h.magic, 4);
            CHECK(m == A_MAGIC_LEAF || m == A_MAGIC_INNER ||
                  m == A_MAGIC_CLEAF || m == A_MAGIC_CINNER,
                  "the decrypted root is a tree page (magic=%#x)", m);
            CHECK(pg->h.depth == depth_save, "the root's depth survived");
            a_pool_unpin(q, pg);
        }
        a_pool_free(q);
        env->file_close(env, f2);
        free(f2);
    }
    env->file_close(env, f);
    free(f);
    a_env_free(env);
    OK("tde btree: 4000-key tree, evict/reload decrypt churn, exact readback, root pin");
}

int main(int argc, char** argv){
    (void)argc; (void)argv;
    printf("test_tde: at-rest encryption battery (seam first)\n");
    if (t_bit_caps()) return 1;
    if (t_bit_budget()) return 1;
    if (t_bit_promote()) return 1;
    if (t_bit_identity()) return 1;
    if (w66_pool_roundtrip()) return 1;
    if (w66_envelope()) return 1;
    if (w66_backup()) return 1;
    if (w66_write_cost()) return 1;
    if (w66_btree()) return 1;
    printf("test_tde: %d/%d passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

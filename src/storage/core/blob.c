/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* blob.c — transactional content-addressed blob store over the v1 row
 * engine (u64 -> u64), per the frozen include/blob.h contract.
 *
 * ============================ physical layout =============================
 * Every blob is identified by the ASCII SHA-256 of its WHOLE content
 * (64 hex chars). Rows live in the reserved band A_BLOB_BAND (0x7C..):
 *
 *   digest   : SHA-256(data)                          (a_sha256)
 *   id64     : big-endian u64 of digest bytes 0..7     (the id witness)
 *   prefix26 : id64 >> 38                             (26-bit chunk tag)
 *
 *   chunk row   : key = band | (prefix26 << 29) | (chunk_idx << 13) | word
 *                 where `word` is the u64 word index inside the chunk
 *                 (0..8191); value = 8 little-endian bytes of chunk data
 *                 (the 17-lane idiom of branch.c scaled up: a 64 KB chunk
 *                 is 16 lanes x 4 KB = 8192 lane rows of one u64 each,
 *                 all committed through the db's commit path).
 *   manifest row: key = band | 1<<55 | (prefix26 << 29) | slot, slot 0..3
 *                 slot 0: len      (u64)  -- matches the frozen header's
 *                                        "value = [len u64 | refcount u32
 *                                        | n_chunks u32]" bytes 0..8
 *                 slot 1: refcount (lo u32) | n_chunks (hi u32) -- bytes 8..16
 *                 slot 2: id64     (u64)  -- witness (see divergence below)
 *                 slot 3: zero pad         (4-slot alignment)
 *
 * Bit budget: 56 sub-band bits = 13 (word) + 16 (chunk_idx, 4 GB / 64 KB)
 * + 26 (prefix) + 1 (manifest/chunk region split). The manifest region
 * (bit 55 set) interprets the frozen header's "0x8000... ^ fold(id)" as
 * the identity fold prefix(id) << 29 — the header's literal u32(id_prefix)
 * cannot fit a u64 key alongside u32(chunk_idx) + word addressing.
 *
 * ======================== documented divergences ==========================
 * 1. The manifest carries a THIRD payload row (id64, slot 2) beyond the
 *    header's documented 16-byte value: gc must map a manifest back to its
 *    chunk rows, and the header's fold(id) is one-way — without id
 *    material a zero-ref manifest cannot name its chunks. The first two
 *    slots stay byte-compatible with the documented layout.
 * 2. Two blobs whose digests share the top 26 bits alias both chunk rows
 *    and the manifest. put() detects it (id64 witness mismatch) and fails
 *    A_ERR_BUSY loudly; get() on the loser reports A_ERR_CORRUPT. This is
 *    the prefix-addressing design the frozen header chose; collision odds
 *    are ~n^2/2^27 per store.
 * 3. "All-or-nothing" is realized manifest-last: chunk rows are
 *    content-addressed and idempotent, the manifest commits LAST as the
 *    atomic switch (one a_db_commit of all 4 slots), so a torn put leaves
 *    invisible orphan chunk rows that a retry of the same content heals
 *    and that no manifest ever references. The 32-op commit cap
 *    (A_MAX_OPS) means a large put is many commits — wave 4's
 *    blob-capable client path (see catalog.h) collapses it to one entry.
 * 4. Wave 3 writes through a_db_commit (standalone durability; raft mode
 *    replicates via a_db_apply when the cluster drives it — the
 *    node_or_null/cat handles are retained for that wave-4 wiring).
 *    put/gc run the HOST-CADENCE PAIR per commit batch so 64 KB-chunk
 *    puts stay bounded in the version store: a_db_maybe_checkpoint
 *    (WAL cadence) and the B3 version-retention a_db_gc cadence below
 *    (batch-counted). Both are no-ops in raft mode.
 * 5. gc deletes manifest rows FIRST (crash => orphan chunk rows, invisible)
 *    then chunk rows. Orphan chunk rows without a manifest are only
 *    collectible by a full-band sweep — wave 4; documented.
 * 6. THE VERSION-RETENTION CONTRACT (v2.1.2 B3, F5's fix): every
 *    a_tree_insert mints one MVCC snapshot (btree.c), so one 64 KB put
 *    is ~257 commits / ~8.2K snaps. On a gc_manual=1 db nothing on the
 *    commit path ever drops them, and a store whose host never GCs
 *    grows the version pile — and the file under it — without bound:
 *    the v2.1.1 F5 measurement, 171K snaps / 483K blocks at 63
 *    back-to-back puts, the wedge that armed the first checkpoint's
 *    full-GC mark. The store therefore drives its OWN bounded cadence:
 *    one a_db_gc every A_BLOB_GC_BATCHES committed batches (put-batch-
 *    counted, NEVER wall-clock), so the pile is bounded by
 *    cadence*A_MAX_OPS + retain_versions BY CONSTRUCTION — the
 *    B19 capacity-law pattern applied to retention: prevent the
 *    unbounded pile rather than only cleaning it after the fact. Raft
 *    mode is exempt (a_db_has_wal()==0): its harness owns sweep
 *    timing, the same contract as the checkpoint hook. The mid-run GC
 *    never frees a block below ckpt_top (the below-checkpoint freeze
 *    discipline), so it cannot race a durable checkpoint; a crash
 *    between cadence GCs replays the WAL tail exactly as before — the
 *    cadence changes only WHEN retention drops, never WHAT it drops.
 *
 * get() streams a blob with windowed a_db_scan passes over the blob's
 * chunk-key range: rows arrive in word order; any gap or short count is
 * A_ERR_CORRUPT (a manifest referencing missing chunks fails loudly —
 * never silent partial data). A missing manifest is A_ERR_NOTFOUND.
 *
 * ENGINE FINDING (reported; btree.c is outside this wave's files):
 * a_tree_scan descends on a fixed 32-entry stack and SILENTLY drops
 * internal-node children past the 32nd (`if (sp<32)` in src/storage/
 * btree.c). A 64 KB chunk is 8192 consecutive rows -> a root with 63
 * children -> one monolithic scan returns only the 32 rightmost
 * children's rows. The window size below (512 words) keeps each scan
 * call intersecting a handful of children for the blob store's leaf
 * density, and the word-continuity + short-count checks make any
 * residual drop LOUD (A_ERR_CORRUPT), never silent. An engine-side fix
 * (grow the stack / drain before pushing) removes the windowing need.
 */
#define A_BLOB_SCAN_WORDS 512

/* B3 version-retention cadence: one mid-run a_db_gc per N committed
 * batches. 64 balances the two costs the soak measured (see the wave-2B
 * table): the snap pile — hence the dead-block transient the file carries
 * between GCs — is cadence * 32 snaps (~5.7K blocks at 64), while the GC
 * itself is O(alloc_top) and fires 64KB-put-every-4-batches, keeping the
 * checkpoint full-GC mark at the retention floor (8 snaps), never the
 * F5 pile. ALECTO_BLOB_GC_BATCHES overrides for bisection (floor 1). */
#define A_BLOB_GC_BATCHES 64


#include "blob.h"

/* ============================ id helpers ================================= */

static int blob_hex_val(char c){
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void blob_hex(const u8 dig[32], char out[65]){
    static const char HEX[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++){
        out[2 * i]     = HEX[dig[i] >> 4];
        out[2 * i + 1] = HEX[dig[i] & 15];
    }
    out[64] = '\0';
}

/* digest -> id64 (BE of bytes 0..7), prefix26, and the row keys */
static u64 blob_id64(const u8 dig[32]){
    return ((u64)dig[0] << 56) | ((u64)dig[1] << 48) |
           ((u64)dig[2] << 40) | ((u64)dig[3] << 32) |
           ((u64)dig[4] << 24) | ((u64)dig[5] << 16) |
           ((u64)dig[6] << 8)  |  (u64)dig[7];
}

static u64 blob_prefix(const u8 dig[32]){
    return blob_id64(dig) >> 38;      /* 26 bits */
}

static u64 blob_chunk_key(u64 prefix, u64 w){
    /* w = global word index; chunk_idx = w >> 13, word = w & 8191 */
    return A_BLOB_BAND | (prefix << 29) | (((w >> 13) & 0xFFFFull) << 13) |
           (w & 0x1FFFull);
}

static u64 blob_man_base(u64 prefix){
    return A_BLOB_BAND | (1ull << 55) | (prefix << 29);
}

/* parse a 64-hex-char id into digest; returns A_OK or A_ERR_CORRUPT */
static int blob_parse_id(const char* id, u8 dig[32]){
    if (!id) return A_ERR_CORRUPT;
    for (u32 i = 0; i < 64; i++)
        if (blob_hex_val(id[i]) < 0) return A_ERR_CORRUPT;
    for (u32 i = 0; i < 32; i++)
        dig[i] = (u8)((blob_hex_val(id[2 * i]) << 4) |
                      blob_hex_val(id[2 * i + 1]));
    return A_OK;
}

/* ============================ handle ===================================== */

struct ABlobStore {
    ADb*      db;
    ACatalog* cat;       /* wave-4: refcount transitions with caller rows */
    ANode*    node;      /* wave-4: raft client-path wiring */
    u32       gc_batches;/* B3: committed batches since the last cadence GC */
    u32       gc_every;  /* B3: the cadence (A_BLOB_GC_BATCHES, env-tunable) */
};

ABlobStore* a_blob_open(ADb* db, ACatalog* cat, ANode* node_or_null){
    if (!db) return NULL;
    ABlobStore* st = (ABlobStore*)calloc(1, sizeof *st);
    if (!st) return NULL;
    st->db = db;
    st->cat = cat;
    st->node = node_or_null;
    st->gc_every = A_BLOB_GC_BATCHES;
    {   /* bisection knob (audit-knobs: BISECTION); floor 1 = per batch */
        const char* e = getenv("ALECTO_BLOB_GC_BATCHES");
        if (e){
            u64 v = strtoull(e, NULL, 0);
            if (v) st->gc_every = (u32)(v > 0xFFFFull ? 0xFFFFull : v);
        }
    }
    return st;
}

void a_blob_close(ABlobStore* st){
    free(st);
}

/* ======================== commit batching (<= 32 ops) =================== */

typedef struct ABlobTx {
    ABlobStore* st;
    AWalOp ops[A_MAX_OPS];
    u32   n;
    int   rc;         /* latched first error */
} ABlobTx;

static int btx_flush(ABlobTx* t){
    if (!t->n) return A_OK;
    u64 tx = 0;
    int rc = a_db_commit(t->st->db, t->n, t->ops, &tx);
    t->n = 0;
    if (rc != A_OK) return rc;
    /* host cadence pair: keep the version store bounded during chunk
     * writes. GC first (B3: the version-retention cadence — the snap
     * pile is bounded by gc_every*A_MAX_OPS + retain by construction),
     * then the WAL checkpoint hook; both no-ops in raft mode. */
    if (a_db_has_wal(t->st->db)){
        if (++t->st->gc_batches >= t->st->gc_every){
            t->st->gc_batches = 0;
            a_db_gc(t->st->db);
        }
        a_db_maybe_checkpoint(t->st->db);
    }
    return A_OK;
}

static void btx_put(ABlobTx* t, u64 k, u64 v){
    if (t->rc != A_OK) return;
    if (t->n == A_MAX_OPS){
        int rc = btx_flush(t);
        if (rc != A_OK){ t->rc = rc; return; }
    }
    AWalOp* o = &t->ops[t->n++];
    memset(o, 0, sizeof *o);
    o->op = AWAL_PUT;
    o->k = k;
    o->v = v;
}

static void btx_del(ABlobTx* t, u64 k){
    if (t->rc != A_OK) return;
    if (t->n == A_MAX_OPS){
        int rc = btx_flush(t);
        if (rc != A_OK){ t->rc = rc; return; }
    }
    AWalOp* o = &t->ops[t->n++];
    memset(o, 0, sizeof *o);
    o->op = AWAL_DEL;
    o->k = k;
}

static u64 blob_nchunks(u64 len){ return (len + A_BLOB_CHUNK - 1) / A_BLOB_CHUNK; }
static u64 blob_nwords(u64 len){ return (len + 7) / 8; }

/* ============================== put ====================================== */

int a_blob_put(ABlobStore* st, const u8* data, u64 len, char id_out[65]){
    if (!st || !id_out || (!data && len)) return A_ERR_IO;
    if (len > A_BLOB_MAX_SIZE) return A_ERR_TOOBIG;

    u8 dummy = 0;
    if (!data) data = &dummy;
    u8 dig[32];
    a_sha256(data, (size_t)len, dig);
    char id[65];
    blob_hex(dig, id);
    u64 id64 = blob_id64(dig);
    u64 pfx = blob_prefix(dig);
    u64 base = blob_man_base(pfx);
    u64 nch = blob_nchunks(len);

    /* dedup / prefix-collision gate: the id witness must match exactly */
    {
        u64 v_id = 0;
        int rc = a_db_get(st->db, base + 2, &v_id, 0);
        if (rc == A_OK){
            if (v_id != id64) return A_ERR_BUSY;      /* prefix collision */
            u64 v_len = 0;
            if (a_db_get(st->db, base + 0, &v_len, 0) != A_OK)
                return A_ERR_CORRUPT;                  /* torn manifest */
            if (v_len != len) return A_ERR_CORRUPT;
            memcpy(id_out, id, 65);                    /* idempotent hit */
            return A_OK;
        }
        if (rc != A_ERR_NOTFOUND) return rc;
    }

    /* chunk rows: content-addressed, idempotent, overwrite-safe */
    ABlobTx t = { st, {{0}}, 0, A_OK };
    u64 words = blob_nwords(len);
    for (u64 w = 0; w < words && t.rc == A_OK; w++){
        u64 word = 0;
        u32 take = (len - w * 8 < 8) ? (u32)(len - w * 8) : 8;
        memcpy(&word, data + w * 8, take);   /* native LE == row LE */
        btx_put(&t, blob_chunk_key(pfx, w), word);
    }
    /* the manifest commits LAST as the atomic switch (see file header) —
     * and all four slots MUST land in ONE a_db_commit. The batch seam
     * (chunk words leaving t.n at 29..31 mod 32) otherwise splits them:
     * the 65528-byte class is 8191 words, t.n=31 after the chunks, man0
     * rides the last chunk batch and man1..3 land in a SECOND commit —
     * a crash between the two leaves len-without-witness (base+0 reads
     * fine, base+2 NOTFOUND => A_ERR_CORRUPT), the exact partial-
     * manifest breach the all-or-nothing contract forbids (v2.1's F4 /
     * v2.1.2 B2). Flush the chunk tail first; four rows always fit. */
    if (t.n + 4 > A_MAX_OPS){
        int frc = btx_flush(&t);
        if (frc != A_OK) t.rc = frc;
    }
    btx_put(&t, base + 0, len);
    btx_put(&t, base + 1, (u64)(u32)0 | (nch << 32));
    btx_put(&t, base + 2, id64);
    btx_put(&t, base + 3, 0);
    if (t.rc == A_OK) t.rc = btx_flush(&t);
    if (t.rc != A_OK) return t.rc;

    memcpy(id_out, id, 65);
    return A_OK;
}

/* ============================== get ====================================== */

typedef struct ABlobGet {
    u64  len;             /* blob length */
    u64  expect_w;         /* next word index the scan must deliver */
    u64  words;            /* total words */
    u64  offset;           /* bytes emitted so far */
    u64  chunk_start;      /* blob offset of the chunk being assembled */
    u8   chunk[A_BLOB_CHUNK];
    u32  chunk_n;          /* bytes assembled in the current chunk */
    ABlobChunkFn fn;
    void* ctx;
    int  rc;               /* latched error */
    int  stopped;          /* consumer asked to stop */
    u64  seen;             /* words delivered by the scan */
} ABlobGet;

/* flush the assembled chunk; rc latches callback stop (NOT an error) */
static void bget_flush(ABlobGet* g){
    if (g->chunk_n == 0) return;
    if (g->fn && g->rc == A_OK && !g->stopped){
        if (g->fn(g->ctx, g->chunk_start, g->chunk, g->chunk_n) != 0)
            g->stopped = 1;
    }
    g->chunk_start += g->chunk_n;
    g->chunk_n = 0;
}

static int bget_row(void* ctx, u64 k, u64 v){
    ABlobGet* g = (ABlobGet*)ctx;
    if (g->rc != A_OK || g->stopped) return 1;
    u64 chunk_idx = (k >> 13) & 0xFFFFull;
    u64 word = k & 0x1FFFull;
    u64 w = chunk_idx * 8192ull + word;
    if (w != g->expect_w){ g->rc = A_ERR_CORRUPT; return 1; }  /* gap */
    g->expect_w++;
    g->seen++;
    u32 take = (g->len - g->offset < 8) ? (u32)(g->len - g->offset) : 8;
    u8 wb[8];
    memcpy(wb, &v, 8);
    if (g->chunk_n + take > A_BLOB_CHUNK){ g->rc = A_ERR_CORRUPT; return 1; }
    memcpy(g->chunk + g->chunk_n, wb, take);
    g->chunk_n += take;
    g->offset += take;
    if (g->chunk_n == A_BLOB_CHUNK || g->offset == g->len) bget_flush(g);
    return 0;
}

/* read the manifest of `id'; fills len/nch/id-checked state.
 * A_ERR_NOTFOUND = no manifest; A_ERR_CORRUPT = torn/foreign manifest. */
static int blob_read_manifest(ABlobStore* st, const char* id, u8 dig[32],
                              u64* base_out, u64* len_out, u64* nch_out,
                              u32* rc_out){
    if (blob_parse_id(id, dig) != A_OK) return A_ERR_CORRUPT;
    u64 pfx = blob_prefix(dig);
    u64 base = blob_man_base(pfx);
    u64 v_len = 0;
    int r = a_db_get(st->db, base + 0, &v_len, 0);
    if (r != A_OK) return r;                         /* NOTFOUND */
    if (v_len > A_BLOB_MAX_SIZE) return A_ERR_CORRUPT;
    u64 v_id = 0;
    if (a_db_get(st->db, base + 2, &v_id, 0) != A_OK) return A_ERR_CORRUPT;
    if (v_id != blob_id64(dig)) return A_ERR_CORRUPT;  /* prefix alias */
    u64 v_rc = 0;
    if (a_db_get(st->db, base + 1, &v_rc, 0) != A_OK) return A_ERR_CORRUPT;
    u64 nch = v_rc >> 32;
    if (nch != blob_nchunks(v_len)) return A_ERR_CORRUPT;
    *base_out = base;
    *len_out = v_len;
    *nch_out = nch;
    if (rc_out) *rc_out = (u32)v_rc;
    return A_OK;
}

int a_blob_get(ABlobStore* st, const char* id, ABlobChunkFn fn, void* ctx){
    if (!st || !id) return A_ERR_IO;
    u8 dig[32];
    u64 base = 0, len = 0, nch = 0;
    int rc = blob_read_manifest(st, id, dig, &base, &len, &nch, NULL);
    if (rc != A_OK) return rc;

    ABlobGet g;
    memset(&g, 0, sizeof g);
    g.len = len;
    g.words = blob_nwords(len);
    g.fn = fn;
    g.ctx = ctx;

    if (len){
        u64 pfx = blob_prefix(dig);
        /* windowed scan: the engine's a_tree_scan drops internal-node
         * children past a fixed 32-slot descent stack (see file header);
         * 512-word windows intersect only a few children at the blob
         * store's leaf density, and word-continuity makes any residual
         * drop LOUD instead of silent. NOTE: a_db_scan's range is
         * [lo, hi] INCLUSIVE (leaf filter uses keys[to] <= chi), so the
         * window end is the LAST wanted key, not one past it. */
        u64 w0 = 0;
        while (w0 < g.words && g.rc == A_OK && !g.stopped){
            u64 wn = g.words - w0 < A_BLOB_SCAN_WORDS
                     ? g.words - w0 : A_BLOB_SCAN_WORDS;
            rc = a_db_scan(st->db, blob_chunk_key(pfx, w0),
                           blob_chunk_key(pfx, w0 + wn - 1), 0, bget_row, &g);
            if (rc != A_OK && rc != 1) return rc;
            if (g.rc != A_OK) return g.rc;   /* gap inside a window */
            w0 += wn;
        }
        if (g.rc != A_OK) return g.rc;
        if (!g.stopped && g.seen != g.words) return A_ERR_CORRUPT;  /* short */
        if (!g.stopped && g.offset != len) return A_ERR_CORRUPT;
    }
    return A_OK;
}

int a_blob_size(ABlobStore* st, const char* id, u64* len_out){
    if (!st || !id || !len_out) return A_ERR_IO;
    u8 dig[32];
    u64 base = 0, len = 0, nch = 0;
    int rc = blob_read_manifest(st, id, dig, &base, &len, &nch, NULL);
    if (rc != A_OK) return rc;
    *len_out = len;
    return A_OK;
}

/* ========================= refcount transitions ========================= */

int a_blob_ref(ABlobStore* st, const char* id){
    if (!st || !id) return A_ERR_IO;
    u8 dig[32];
    u64 base = 0, len = 0, nch = 0;
    u32 rc32 = 0;
    int rc = blob_read_manifest(st, id, dig, &base, &len, &nch, &rc32);
    if (rc != A_OK) return rc;
    if (rc32 == 0xFFFFFFFFu) return A_ERR_TOOBIG;      /* saturate loudly */
    ABlobTx t = { st, {{0}}, 0, A_OK };
    btx_put(&t, base + 1, (u64)(rc32 + 1) | (nch << 32));
    if (t.rc == A_OK) t.rc = btx_flush(&t);
    return t.rc;
}

int a_blob_unref(ABlobStore* st, const char* id){
    if (!st || !id) return A_ERR_IO;
    u8 dig[32];
    u64 base = 0, len = 0, nch = 0;
    u32 rc32 = 0;
    int rc = blob_read_manifest(st, id, dig, &base, &len, &nch, &rc32);
    if (rc != A_OK) return rc;
    if (rc32 == 0) return A_ERR_CORRUPT;   /* over-unref: loud, never wrap */
    ABlobTx t = { st, {{0}}, 0, A_OK };
    btx_put(&t, base + 1, (u64)(rc32 - 1) | (nch << 32));
    if (t.rc == A_OK) t.rc = btx_flush(&t);
    return t.rc;
}

/* ================================ gc ===================================== */

typedef struct ABlobCand { u64 prefix; u64 len; } ABlobCand;

typedef struct ABlobGcScan {
    ABlobCand* c;
    u32 n, cap;
    int rc;
    /* current manifest group */
    u64 cur_pfx;
    u64 cur_len;
    int have_len;
} ABlobGcScan;

static int bgc_row(void* ctx, u64 k, u64 v){
    ABlobGcScan* g = (ABlobGcScan*)ctx;
    if (g->rc != A_OK) return 1;
    u32 slot = (u32)(k & 3);            /* manifest bases are 4-aligned */
    if (slot == 0){
        g->cur_pfx = (k & ~(A_BLOB_BAND | (1ull << 55))) >> 29;
        g->cur_len = v;
        g->have_len = (v <= A_BLOB_MAX_SIZE);
        if (!g->have_len){ g->rc = A_ERR_CORRUPT; return 1; }
    } else if (slot == 1){
        if (!g->have_len){ g->rc = A_ERR_CORRUPT; return 1; }
        u32 refc = (u32)v;
        u64 nch = v >> 32;
        if (nch != blob_nchunks(g->cur_len)){ g->rc = A_ERR_CORRUPT; return 1; }
        if (refc == 0){
            if (g->n == g->cap){
                u32 nc = g->cap ? g->cap * 2 : 16;
                ABlobCand* nb = (ABlobCand*)realloc(g->c,
                                                    (size_t)nc * sizeof *nb);
                if (!nb){ g->rc = A_ERR_NOMEM; return 1; }
                g->c = nb;
                g->cap = nc;
            }
            g->c[g->n].prefix = g->cur_pfx;
            g->c[g->n].len = g->cur_len;
            g->n++;
        }
        g->have_len = 0;                /* group complete */
    }
    /* slots 2 (id witness) and 3 (pad) are not needed for collection */
    return 0;
}

int a_blob_gc(ABlobStore* st){
    if (!st) return A_ERR_IO;
    ABlobGcScan g;
    memset(&g, 0, sizeof g);
    int rc = a_db_scan(st->db,
                       A_BLOB_BAND | (1ull << 55),
                       A_BLOB_BAND | (1ull << 56), 0, bgc_row, &g);
    if (g.rc != A_OK){ free(g.c); return g.rc; }
    if (rc != A_OK && rc != 1){ free(g.c); return rc; }

    for (u32 i = 0; i < g.n; i++){
        u64 base = blob_man_base(g.c[i].prefix);
        /* manifest FIRST: a torn gc leaves orphan chunk rows (invisible),
         * never a manifest referencing deleted chunks */
        ABlobTx t = { st, {{0}}, 0, A_OK };
        btx_del(&t, base + 0);
        btx_del(&t, base + 1);
        btx_del(&t, base + 2);
        btx_del(&t, base + 3);
        u64 words = blob_nwords(g.c[i].len);
        for (u64 w = 0; w < words && t.rc == A_OK; w++)
            btx_del(&t, blob_chunk_key(g.c[i].prefix, w));
        if (t.rc == A_OK) t.rc = btx_flush(&t);
        if (t.rc != A_OK){ free(g.c); return t.rc; }
    }
    free(g.c);
    return (int)g.n;
}

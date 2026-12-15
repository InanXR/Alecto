/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* fts.c — transactional full-text search over catalog-band rows.
 * See include/fts.h for the frozen contract.
 *
 * ==================== ROW / BYTE LAYOUT (v2, 0.0.2 item 24) ====================
 * All index state is stored as plain u64->u64 rows of the caller's ADb
 * inside the catalog band A_CAT_BAND, under a sub-band selector byte
 * (bits 55..48) that catalog.c never touches: catalog.c's own rows are
 * A_CAT_BAND ^ payload with payload < 2^44, so bits 55..44 of every
 * catalog row are zero, and the selectors below are disjoint from them,
 * from A_BRANCH_BAND (0x7E..), the txn bands (0x7F../0xA0..) and graph
 * keys (graph.c's plain (src<<40)|... keys — the same envelope audit v1
 * recorded: only graph vertices past 8.2M can reach band territory,
 * outside graph.h's 23-bit documented envelope). Placement inherits
 * the catalog's routing constraint (band keys resolve to group 0 only
 * while the cluster runs n_groups <= 2). All integers little-endian.
 *
 *   meta rows  BAND|(0xF0<<48)|(table_id:10 <<38)|tag
 *              tag 0 = live doc count (advisory; recomputed on load)
 *              tag 1 = sum of clamped weighted doc lengths (advisory)
 *              tag 2 = gord_next counter (persistent, monotonic, u32)
 *              tag 3 = format version (u64 = 2; rides the FIRST v2
 *                      commit batch atomically with the first rows)
 *              tag 4 = BM25F field count (>= 1; item 27)
 *              tag 5+i = BM25F weight of field i (f32 bits, i < 8)
 *   FST rows  BAND|(0xF4<<48)|(table_id:10 <<38)|seq:38
 *              the serialized term FST as one byte stream, 8 bytes per
 *              row at seq = byte/8 (FST FORMAT below). DERIVED: term
 *              rows are the source of truth; a torn or stale FST is
 *              discarded and rebuilt on open (self-healing).
 *   term rows BAND|(0xF6<<48)|(table_id:10 <<38)|(gord:21 <<17)|lane:17
 *              lane 0 = [tlen:8 | zero:56]
 *              lanes 1..ceil(tlen/8) = term bytes, 8 per lane, zero pad
 *   doc rows   BAND|(0xF5<<48)|(table_id:10 <<38)|(doc_id:21 <<17)|lane:17
 *              the doc's row stream, one u64 lane per row:
 *                lane 0      header = [len:16 | nterms:20 | posbytes:28]
 *                lanes 1..n  one entry per distinct term:
 *                            [gord:24 | wtf:16 | posbytes:24]
 *                lanes n+1.. the entries' position streams concatenated
 *                            in entry order (item 26: field-tf vbytes +
 *                            position deltas + next-word ordinals; until
 *                            then each stream is the vbyte of the tf)
 *   post rows  BAND|((0xF8|(gord>>18))<<48)|(table_id:10 <<38)|
 *              ((gord&0x3FFFF)<<20)|(block_idx:14 <<6)|chunk:6
 *              one BLOCK's bytes chunked 8 per row (<= 47 chunks);
 *              block_idx = doc_id>>7 covers doc ids < 2^21.
 *
 * v1 (0.0.1) FTS rows — the fold32-addressed dict (0xF1), its postings
 * (0xF2), its doc rows (0xF3) — are REFUSED loudly at open with
 * A_ERR_CORRUPT: v2 replaces 32-bit-hash row addressing (whose birthday
 * horizon made every large vocabulary a live-corruption lottery) with
 * byte-exact term rows + a finite-state dictionary. The 0.0.1 -> 0.0.2
 * upgrade path is A34's documented backup/restore + re-index (FTS rows
 * are derived state; the source text lives in the caller's table).
 *
 * ------------------- the term dictionary (item 24) -------------------
 * Two structures over the same vocabulary, Lucene BlockTree-shaped:
 *  - a term HASH (FTerm chain table) serves exact lookups O(1);
 *  - the FST — a minimal acyclic finite-state acceptor over the term
 *    bytes (Daciuk'00 incremental construction from sorted input; the
 *    signature registry minimizes shared suffixes exactly like a DAWG
 *    build) — serves structure queries: prefix, range, and (item 25)
 *    Levenshtein automata. Final states map to term ordinals through a
 *    side table (node -> gord+1), the honest zero-dep simplification of
 *    Lucene's arc-output arithmetic: same walks, same complexity, no
 *    output algebra. Term ordinals (gord:21) replace v1's slot:16 —
 *    the "terms < 65,536 EVER" cap is DEAD: 2,097,152 ordinals per
 *    table, and ordinals are never reused (a deleted term retires its
 *    gord; stale posting rows can never alias a live term).
 *
 * NRT dictionary policy (amendment A20): newly created terms are
 * queryable immediately through the hash, and enter a bounded PENDING
 * list; the FST is rebuilt from the live term set (sorted build) and
 * persisted when pending growth + pending deletions cross
 * A_FTS_FST_MERGE (a size-tiered merge — the rebuild amortizes
 * O(vocab) work over >= 64K term events, and the pending list is the
 * only unmerged dictionary state that ever exists). Between merges,
 * prefix/range answers are the union of the FST walk and a linear
 * pending scan (bounded <= 64K entries).
 *
 * ------------------- FST FORMAT (frozen, format law) -------------------
 * serialized stream (little-endian), seq 0 at byte 0:
 *   [0..3]   magic 'A','F','T','1'      (presence + orientation)
 *   [4..5]   u16 fmt = 1                (format-version field)
 *   [6..7]   u16 hdr = 32
 *   [8..11]  u32 epoch                  (live term count at build time)
 *   [12..15] u32 nnode                  (node count; node 0 = root)
 *   [16..19] u32 narcs
 *   [20..23] u32 crc32c                 (over bytes [32..end))
 *   [24..27] u32 fbits_bytes = (nnode+7)/8
 *   [28..31] u32 pad (zero)
 *   [32..]   arc_byte[narcs]            arcs grouped by node, each
 *   [.]      arc_tgt u32[narcs]          group ascending by byte,
 *   [.]      arc_start u32[nnode+1]      nodes in DFS-preorder ids
 *   [.]      final bitset (fbits_bytes)  (targets likewise preorder)
 *   [.]      ford u32[nnode]             node -> gord+1 (0 = not final)
 * A load that finds magic+fmt but a stale epoch or a failing crc
 * discards the rows and rebuilds from term rows. A partial/torn write
 * can therefore never open. The header row (seq 0) is written LAST on
 * persist and deleted FIRST, so a torn persist is absent or complete.
 *
 * ------------------- posting block bytes (v2 header + SVByte codec, item 28) -------
 * A term's postings are partitioned into blocks of 128 DOC-ID SLOTS:
 * block b covers doc ids [b*128, b*128+127] — block_idx = doc_id>>7 —
 * and holds that window's postings sorted ascending. The stored tf is
 * the WEIGHTED tf (BM25F, item 27; single field weight 1.0 => raw tf).
 * Both lanes are Stream VByte (Lemire/Boytsinas class): one control
 * byte per 4 ints, 2 bits each (00=1B 01=2B 10=3B 11=4B); the gap
 * lane (in-window doc offsets, ascending deltas) is always width 1
 * (offsets <= 127), the tf lane widths {1,2,3} (wtf <= 65535). The
 * block-max BM25 inputs ride in the header:
 *   [0]     u8  ndocs     postings in this block (1..128)
 *   [1]     u8  last_off  in-window offset of the LAST posting
 *   [2..3]  u16 tf_max    max weighted tf in this block  \ per-block
 *   [4..5]  u16 len_min   min weighted doc len in block  / bound inputs
 *   [6]     u8  gap_ctrl  control bytes in the gap lane = ceil(nd/4)
 *   [7]     u8  fmt       1 = SVByte block (the format law)
 *   [8..]   gap lane: gap_ctrl control bytes, then the data bytes
 *   [..]    tf lane: ceil(ndocs/4) control bytes, then data bytes
 *   worst = 8 + 32 + 128 + 32 + 384 = 584 -> <= 64 row chunks... the
 *   practical worst (tfs <= 65535 -> <= 2B for the common corpus) is
 *   8 + 32 + 128 + 32 + 256 = 456 <= 64 chunks; a full-width-3 block
 *   (584B = 73 chunks) EXCEEDS the chunk:6 key budget — impossible in
 *   practice (every tf >= 65536 is clamped to 65535 = 2B), but the
 *   encode refuses loudly (A_ERR_TOOBIG) rather than truncate, and the
 *   wtf clamp makes the case unreachable.
 *
 * ------------------- crash discipline -------------------
 * Row writes go through a_db_commit (<= A_MAX_OPS per tx) as one op
 * stream with per-object ordering: DELETE the object's old rows first,
 * then write payload lanes, HEADER LANE LAST. A torn tail therefore
 * leaves each object absent or complete, never a mixed old/new blob.
 * A put torn across its commits leaves the doc's postings partially
 * applied — the documented idempotent re-put heals it. gord_next is
 * monotonic: ordinals of deleted terms are retired, never reused. The
 * v2 format tag (meta 3) rides the FIRST v2 batch, so a torn first put
 * leaves no half-v2 table; the FST is derived and self-heals.
 *
 * ------------------- BM25F (item 27) -------------------
 *   k1 = 1.2, b = 0.75
 *   idf(t)   = ln(1 + (N - df + 0.5)/(df + 0.5))    (Lucene practical IDF)
 *   wtf(d,t) = sum_f w_f * tf_f(d,t)                (weighted tf, u16 clamp)
 *   |d|      = sum_f w_f * |d_f|                    (weighted length)
 *   score(d) = sum_t idf_t * wtf*(k1+1) / (wtf + k1*(1 - b + b*|d|/avgdl))
 * With the default one field (w = 1.0) every input is bit-identical
 * to v1's BM25 (1.0*x is the identity in IEEE double), so the wave's
 * byte-identity law holds on every pre-existing battery leg. Ties:
 * doc_id ascending. Block bound (no decode): ub_b(t) = idf_t *
 * wtfmax*(k1+1) / (wtfmax + k1*(1-b+b*len_min/avgdl)).
 *
 * ------------------- Block-Max WAND (exact) -------------------
 * Multi-term AND top-K, unchanged from v1: pivot D = max cursor doc,
 * seek-to-pivot with whole-block skipping, pivot accumulator of block
 * maxima, block-max early termination vs the heap threshold theta with
 * a rounding-epsilon guard. Pruning is strictly conservative: output
 * equals brute-force BM25 over all matching docs exactly (the wave gate).
 *
 * ------------------- limits (documented, v2) -------------------
 *   doc ids      < 2^21   (block_idx:14 keeps chunk:6 inside the key)
 *   table ids    1..1023  (the v2 key packing spends 10 bits; the
 *                          catalog assigns < 1024 by construction —
 *                          v1's 1024..4095 range is retired loudly)
 *   gord         < 2^21 = 2,097,152 distinct terms per table (incl.
 *                          retired; the 0.0.1 slot:16 cap is DEAD);
 *                          terms <= 64 bytes
 *   per-doc      the doc-row byte budget: 2^17 lanes * 8 B = 1 MiB of
 *                header + entries (8 B each) + position streams; a doc
 *                past it is refused A_ERR_TOOBIG loudly (v1's fixed
 *                1022-term cap is retired — the budget holds > 100K
 *                distinct terms plus full positions for clamped docs)
 *   tf, doc len  <= 65535 (clamped; weighted tf clamped to 65535)
 */

#include "alecto.h"
typedef float f32;      /* fts.h uses f32; the frozen headers do not define
                          * it yet (wave-2 umbrella pending) */
#include "db.h"
#include "catalog.h"
#include "fts.h"
#include "hmap.h"
#include "crc32c.h"
#include <math.h>

/* ------------------------------ constants ------------------------------ */

#define A_FTS_SUB_META 0xF0u
#define A_FTS_SUB_FST  0xF4u
#define A_FTS_SUB_DOC  0xF5u
#define A_FTS_SUB_TERM 0xF6u
#define A_FTS_SUB_POST 0xF8u     /* | gord>>18 -> 0xF8..0xFF */

#define A_FTS_TABLE_MAX    1024u                /* table_id:10 in the key */
#define A_FTS_GORD_MAX     (1u << 21)           /* gord:21 — term cap */
#define A_FTS_BLOCK_MAX    (1u << 14)            /* block_idx:14 */
#define A_FTS_DOC_MAX      ((u64)A_FTS_BLOCK_MAX * (u64)A_FTS_BLOCK_DOCS) /* 2^21 */
#define A_FTS_BLOCK_SHIFT  7u                    /* log2(A_FTS_BLOCK_DOCS) */
#define A_FTS_DOC_LANES    (1u << 17)           /* doc-row lane budget */
#define A_FTS_DOC_ROW_MAX  ((u64)A_FTS_DOC_LANES * 8ull)   /* 1 MiB */
#define A_FTS_TF_MAX       65535u
#define A_FTS_LEN_MAX      65535u
/* the SVByte block budget: header 8 + gap ctrl 32 + gap data 128 +
 * tf ctrl 32 + tf data <= 256 (wtf clamped to 65535 = 2B max) = 456 */
#define A_FTS_BLOCK_BYTES_MAX 512u
#define A_FTS_BLOCK_CHUNKS_MAX ((A_FTS_BLOCK_BYTES_MAX + 7) / 8)   /* 64 */
#define A_FTS_BLK_FMT 1u

#define A_FTS_K1 1.2     /* BM25 term-frequency saturation */
#define A_FTS_B  0.75    /* BM25 length normalization */

#define A_FTS_FMT_V2       2u                    /* meta tag 3 */
#define A_FTS_FST_FMT      1u                    /* serialized FST format */
#define A_FTS_FST_MERGE    A_FTS_FST_PENDING_MAX  /* A20: pending threshold */
#define A_FTS_MAX_FIELDS    8u                    /* BM25F field budget */
#define A_FTS_NW_NONE       0x200000u             /* next-word sentinel */
#define FST_NONE            0xFFFFFFFFu

#define A_FTS_NODOC A_U64_MAX

/* meta tags */
#define A_FTS_TAG_NDOCS   0u
#define A_FTS_TAG_SUMLEN  1u
#define A_FTS_TAG_GNEXT   2u
#define A_FTS_TAG_FMT     3u
#define A_FTS_TAG_NFLD    4u
#define A_FTS_TAG_WGT     5u     /* + field index, < A_FTS_MAX_FIELDS */

/* ------------------------------ row keys ------------------------------ */

static u64 fts_kmeta(u64 table_id, u32 tag){
    return A_CAT_BAND | ((u64)A_FTS_SUB_META << 48) | (table_id << 38) | tag;
}
static u64 fts_kfst(u64 table_id, u64 seq){
    return A_CAT_BAND | ((u64)A_FTS_SUB_FST << 48) | (table_id << 38) | seq;
}
static u64 fts_kdoc(u64 table_id, u64 doc_id, u32 lane){
    return A_CAT_BAND | ((u64)A_FTS_SUB_DOC << 48) | (table_id << 38) |
           (doc_id << 17) | lane;
}
static u64 fts_kterm(u64 table_id, u32 gord, u32 lane){
    return A_CAT_BAND | ((u64)A_FTS_SUB_TERM << 48) | (table_id << 38) |
           ((u64)gord << 17) | lane;
}
static u64 fts_kpost(u64 table_id, u32 gord, u32 block_idx, u32 chunk){
    return A_CAT_BAND | ((u64)(A_FTS_SUB_POST | (gord >> 18)) << 48) |
           (table_id << 38) | ((u64)(gord & 0x3FFFFu) << 20) |
           ((u64)(block_idx & 0x3FFFu) << 6) | (chunk & 0x3Fu);
}

/* ------------------------------ batched row writer ------------------------------ */

/* the batched row writer rides the engine's group-commit ceiling
 * (a_db_group_ops, default 128) instead of the old 32-op A_MAX_OPS
 * cap: the FTS row stream is write-heavy (4 rows per term, an FST
 * persist is ~1.8M rows at 2^20 terms) and every extra commit is a
 * WAL record + barrier + B-tree apply. Chunks split at the live
 * ceiling, so an autopilot that lowers group_ops still commits
 * within the engine's contract. */
#define FTS_FW_BATCH 128u
typedef struct FW {
    ADb*   db;
    AWalOp ops[FTS_FW_BATCH];
    u32    n;
    int    rc;
} FW;

static void fw_reset(FW* w, ADb* db){ w->db = db; w->n = 0; w->rc = A_OK; }

static void fw_flush(FW* w){
    if (w->rc != A_OK || w->n == 0) return;
    u32 off = 0;
    while (off < w->n && w->rc == A_OK){
        u32 cap = a_db_group_ops(w->db);
        if (cap < A_MAX_OPS) cap = A_MAX_OPS;
        u32 n = w->n - off;
        if (n > cap) n = cap;
        w->rc = a_db_commit(w->db, n, w->ops + off, NULL);
        off += n;
    }
    w->n = 0;
}

static void fw_op(FW* w, u8 op, u64 k, u64 v){
    if (w->rc != A_OK) return;
    if (w->n == FTS_FW_BATCH) fw_flush(w);
    if (w->rc != A_OK) return;
    AWalOp* o = &w->ops[w->n++];
    memset(o, 0, sizeof *o);
    o->op = op;
    o->k = k;
    o->v = v;
}

/* ------------------------------ structs ------------------------------ */

typedef struct FBlk {
    u32 block_idx;          /* doc_id >> 7, < A_FTS_BLOCK_MAX */
    u32 nbytes;
    u8* bytes;              /* encoded block (malloc'd, nbytes bytes) */
} FBlk;

typedef struct FTerm {
    struct FTerm* next;     /* hash chain */
    u32 tlen;
    u32 gord;               /* v2 ordinal (A_FTS_GORD_MAX cap) */
    u64 npost;              /* live postings (df) */
    FBlk* blks;             /* sorted by block_idx */
    u32 nblk, blkcap;
    char term[A_FTS_MAX_TERM_BYTES + 1];
} FTerm;

typedef struct FDoc {
    u64 doc_id;
    u64 len;                /* clamped WEIGHTED token count */
    u32 nterms;
    u32 entscap;
    u64* ents;              /* per distinct term: (gord<<40)|(wtf<<24)|posbytes
                             * (the same 8-byte entry as the doc row) */
} FDoc;

/* the term FST: one serialized byte buffer (owned) + offsets into it.
 * Both the built and the loaded FST share this representation — the
 * builder emits the stream and re-parses it, so every walk reads the
 * exact bytes that hit the rows (aliasing-safe, one format). */
typedef struct FFst {
    u8*   buf;              /* owned */
    u64   len;
    u32   nnode, narcs;
    u64   off_abyte, off_atgt, off_astart, off_fbit, off_ford;
    u64   epoch;           /* live term count at build */
    int   live;
} FFst;

static inline u32 fst_as(const FFst* f, u32 i){
    return a_get_le32(f->buf + f->off_astart + 4ull * i);
}
static inline u8 fst_ab(const FFst* f, u32 i){ return f->buf[f->off_abyte + i]; }
static inline u32 fst_at(const FFst* f, u32 i){
    return a_get_le32(f->buf + f->off_atgt + 4ull * i);
}
static inline int fst_final(const FFst* f, u32 n){
    return (f->buf[f->off_fbit + (n >> 3)] >> (n & 7)) & 1;
}
static inline u32 fst_ford(const FFst* f, u32 n){
    return a_get_le32(f->buf + f->off_ford + 4ull * n);
}

struct AFtsIdx {
    ADb*      db;
    ACatalog* cat;          /* optional registration handle (may be NULL) */
    u64       table_id;
    u64       n_docs;       /* live docs (recomputed on load) */
    u64       sum_len;      /* sum of clamped weighted doc lengths */
    u32       term_next;    /* next gord to assign; monotonic */
    FTerm**   tb;           /* term hash: string -> FTerm* */
    u32       tmask, tcount;
    FTerm**   bygord;       /* gord -> FTerm* (NULL = retired/dead) */
    u32       gordcap;
    AHMap*    dmap;         /* doc_id -> index into docs[] */
    FDoc*     docs;
    u32       ndocs, doccap;
    FFst      fst;
    u64       fst_nrow_prev;   /* FST row count currently on disk */
    FTerm**   pend;         /* terms created since the last FST merge */
    u32       npend, pendcap;
    u32       delpend;      /* term deletions since the last FST merge */
    AHMap*    sd_map;       /* symmetric-delete variants (suggester) */
    u32*      sd_chain;     /* (gord, next) arena for variant chains */
    u32       sd_chn, sd_chcap;
    u64       sd_epoch;     /* tcount at the last SD build */
    u64       fst_merges;   /* A20: completed pending->FST merges */
    u32       nfields;      /* BM25F field count (>= 1) */
    double    wgt[A_FTS_MAX_FIELDS];   /* BM25F field weights */
};

/* ------------------------------ small utilities ------------------------------ */

/* doc-entry packing (in-memory u64 == on-disk lane value):
 * [gord:24 | wtf:16 | posbytes:24] */
#define ENT_GORD(e)   ((u32)((e) >> 40))
#define ENT_WTF(e)    ((u32)(((e) >> 24) & 0xFFFFull))
#define ENT_POSB(e)   ((u32)((e) & 0xFFFFFFull))
static u64 fts_ent_pack(u32 gord, u32 wtf, u32 posbytes){
    return ((u64)gord << 40) | ((u64)(wtf & 0xFFFFull) << 24) |
           (u64)(posbytes & 0xFFFFFFull);
}

/* LEB128-7bit vbyte (the doc-row position stream codec; item 26 extends
 * its use to position deltas and next-word ordinals) */
static u32 fts_vput(u8* p, u32 v){
    u32 n = 0;
    while (v >= 128){ p[n++] = (u8)((v & 0x7Fu) | 0x80u); v >>= 7; }
    p[n++] = (u8)v;
    return n;
}
static u32 fts_vbytes(u32 v){ return v < (1u << 7) ? 1 : v < (1u << 14) ? 2
                              : v < (1u << 21) ? 3 : 4; }
static u32 fts_vget(const u8* p, u32* pos){
    u32 v = 0, shift = 0;
    for (;;){
        u8 b = p[(*pos)++];
        v |= (u32)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) break;
        shift += 7;
        if (shift > 28) break;               /* malformed: clamp loudly */
    }
    return v;
}
/* ------------------------------ tokenizer ------------------------------ */

static int fts_is_tok_ascii(char c){
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= '0' && c <= '9') return 1;
    return 0;
}
static int fts_is_cont(u8 b){ return (b & 0xC0) == 0x80; }

int a_fts_tokenize(const char* text, u32 len, AFtsTokenFn fn, void* ctx){
    /* Segmentation: maximal runs of token characters (ASCII alphanumerics
     * case-insensitively; any non-ASCII byte is part of a codepoint and
     * therefore a token character). Runs longer than A_FTS_MAX_TERM_BYTES
     * are split into <= 64-byte chunks that END on a UTF-8 codepoint
     * boundary (back up over at most 3 continuation bytes). The callback
     * receives byte-offset slices into the caller's buffer; ASCII case
     * folding is the consumer's job (a_fts_put folds before indexing). A
     * nonzero callback return stops the stream; the return value counts
     * the tokens the callback ACCEPTED. */
    if (!fn) return 0;
    if (!text) len = 0;
    u32 i = 0;
    int accepted = 0;
    while (i < len){
        char c = text[i];
        if (!fts_is_tok_ascii(c) && (u8)c < 0x80){ i++; continue; }
        u32 j = i;
        while (j < len){
            char r = text[j];
            if (!fts_is_tok_ascii(r) && (u8)r < 0x80) break;
            j++;
        }
        u32 p = i;
        while (p < j){
            u32 take = j - p;
            if (take > A_FTS_MAX_TERM_BYTES){
                take = A_FTS_MAX_TERM_BYTES;
                u32 back = 0;
                while (back < 3 && take > back + 1 &&
                       fts_is_cont((u8)text[p + take - back]))
                    back++;
                take -= back;
            }
            if (fn(ctx, text + p, take) == 0) accepted++;
            else return accepted;
            p += take;
        }
        i = j;
    }
    return accepted;
}

/* ------------------------------ in-memory doc table ------------------------------ */

static FDoc* fts_doc_find(AFtsIdx* ix, u64 doc_id){
    u64 v;
    if (a_hmap_get(ix->dmap, doc_id, &v) != A_OK) return NULL;
    return &ix->docs[v];
}

static int fts_doc_slot(AFtsIdx* ix, u64 doc_id, u64 len){
    u64 v = ix->ndocs;
    if (a_hmap_put(ix->dmap, doc_id, v) != A_OK) return A_ERR_NOMEM;
    if (ix->ndocs == ix->doccap){
        u32 nc = ix->doccap ? ix->doccap * 2 : 64;
        FDoc* nd = (FDoc*)realloc(ix->docs, (size_t)nc * sizeof *nd);
        if (!nd) return A_ERR_NOMEM;
        ix->docs = nd;
        ix->doccap = nc;
    }
    FDoc* d = &ix->docs[ix->ndocs++];
    memset(d, 0, sizeof *d);
    d->doc_id = doc_id;
    d->len = len;
    return A_OK;
}

static void fts_doc_remove(AFtsIdx* ix, u64 doc_id){
    u64 v;
    if (a_hmap_get(ix->dmap, doc_id, &v) != A_OK) return;
    FDoc* d = &ix->docs[v];
    free(d->ents);
    u32 last = --ix->ndocs;
    if (v != (u32)last){
        ix->docs[v] = ix->docs[last];
        a_hmap_put(ix->dmap, ix->docs[v].doc_id, v);
    }
    a_hmap_del(ix->dmap, doc_id);
}

static u32 fts_doc_nlane(const FDoc* d){
    u32 posbytes = 0;
    for (u32 i = 0; i < d->nterms; i++) posbytes += ENT_POSB(d->ents[i]);
    return 1 + d->nterms + (posbytes + 7) / 8;
}

/* ------------------------------ term hash (exact lookups) ------------------------------ */

static u64 fts_term_hash(const char* t, u32 n){
    u64 h = 0x9E37ull;
    for (u32 i = 0; i < n; i++) h = a_hash_mix64(h ^ (u8)t[i]);
    return h;
}

static FTerm* fts_term_find(AFtsIdx* ix, const char* t, u32 n){
    u64 h = fts_term_hash(t, n);
    for (FTerm* e = ix->tb[h & ix->tmask]; e; e = e->next)
        if (e->tlen == n && memcmp(e->term, t, n) == 0) return e;
    return NULL;
}

static int fts_term_grow(AFtsIdx* ix){
    u32 nc = (ix->tmask + 1) * 2;
    FTerm** nt = (FTerm**)calloc(nc, sizeof *nt);
    if (!nt) return A_ERR_NOMEM;
    for (u32 b = 0; b <= ix->tmask; b++){
        for (FTerm* e = ix->tb[b]; e;){
            FTerm* nx = e->next;
            u64 h = fts_term_hash(e->term, e->tlen);
            e->next = nt[h & (nc - 1)];
            nt[h & (nc - 1)] = e;
            e = nx;
        }
    }
    free(ix->tb);
    ix->tb = nt;
    ix->tmask = nc - 1;
    return A_OK;
}

static int fts_gord_grow(AFtsIdx* ix, u32 need){
    if (need <= ix->gordcap) return A_OK;
    u32 nc = ix->gordcap ? ix->gordcap : 64;
    while (nc < need) nc *= 2;
    FTerm** nb = (FTerm**)realloc(ix->bygord, (size_t)nc * sizeof *nb);
    if (!nb) return A_ERR_NOMEM;
    for (u32 i = ix->gordcap; i < nc; i++) nb[i] = NULL;
    ix->bygord = nb;
    ix->gordcap = nc;
    return A_OK;
}

static void fts_pend_add(AFtsIdx* ix, FTerm* t){
    if (ix->npend == ix->pendcap){
        u32 nc = ix->pendcap ? ix->pendcap * 2 : 256;
        FTerm** np = (FTerm**)realloc(ix->pend, (size_t)nc * sizeof *np);
        if (!np) return;         /* pending is advisory: the term is durable
                                  * in term rows + the hash; a lost pending
                                  * entry only delays the merge and heals
                                  * at the next rebuild */
        ix->pend = np;
        ix->pendcap = nc;
    }
    ix->pend[ix->npend++] = t;
}

static void fts_pend_drop(AFtsIdx* ix, const FTerm* t){
    for (u32 i = 0; i < ix->npend; i++){
        if (ix->pend[i] == t){
            ix->pend[i] = ix->pend[--ix->npend];
            return;
        }
    }
}

static int fts_term_new(AFtsIdx* ix, const char* t, u32 n, FTerm** out){
    if (ix->term_next >= A_FTS_GORD_MAX) return A_ERR_TOOBIG;
    if ((ix->tcount + 1) * 4 > (ix->tmask + 1) * 3){
        int rc = fts_term_grow(ix);
        if (rc != A_OK) return rc;
    }
    if (fts_gord_grow(ix, ix->term_next + 1) != A_OK) return A_ERR_NOMEM;
    FTerm* e = (FTerm*)calloc(1, sizeof *e);
    if (!e) return A_ERR_NOMEM;
    e->tlen = n;
    memcpy(e->term, t, n);
    e->gord = ix->term_next++;
    u64 h = fts_term_hash(t, n);
    e->next = ix->tb[h & ix->tmask];
    ix->tb[h & ix->tmask] = e;
    ix->tcount++;
    ix->bygord[e->gord] = e;
    fts_pend_add(ix, e);
    *out = e;
    return A_OK;
}

static void fts_term_unlink(AFtsIdx* ix, FTerm* t){
    u64 h = fts_term_hash(t->term, t->tlen);
    FTerm** pp = &ix->tb[h & ix->tmask];
    while (*pp && *pp != t) pp = &(*pp)->next;
    if (*pp) *pp = t->next;
    ix->tcount--;
    ix->bygord[t->gord] = NULL;
    fts_pend_drop(ix, t);
    for (u32 i = 0; i < t->nblk; i++) free(t->blks[i].bytes);
    free(t->blks);
    free(t);
}

/* ------------------------------ block codec (v2 header + v1 bitpack) ------------- */

typedef struct FEnt { u16 off; u32 tf; } FEnt;

/* ---- Stream VByte (item 28; Lemire/Boytsinas/Langdale/Steinberger
 * class): one control byte per 4 ints, 2 bits each (00=1B 01=2B
 * 10=3B 11=4B). The gap lane (in-window offsets, delta coded) is
 * always width 1; the tf lane needs {1,2} (wtf clamped to 65535).
 * The dominant shapes are uniform control runs, so the decoder
 * detects them and widens 8 ints per instruction on AVX2 (x86-64,
 * cpuid gated); the scalar path is the contract everywhere
 * (identical output — the jit_vec.c law). */

static const u8 A_SV_W[4] = {1, 2, 3, 4};

static u32 fts_sv_ctrl_bytes(u32 n){ return (n + 3) / 4; }

/* the data length for n ints (the LAST control byte may carry fewer
 * than 4 — the encoder writes only the present ints, so counting all
 * four codes over-counts and desyncs the loader's byte arithmetic) */
static u32 fts_sv_datalen(const u8* ctrl, u32 n){
    u32 total = 0;
    u32 base = 0, i = 0;
    for (; base < n; base += 4, i++){
        u32 m = n - base < 4 ? n - base : 4;
        u8 c = ctrl[i];
        for (u32 j = 0; j < m; j++)
            total += A_SV_W[(c >> (2 * j)) & 3];
    }
    return total;
}

/* encode n ints; ctrl (ceil(n/4) bytes) + data; returns data bytes */
static u32 fts_sv_encode(const u32* v, u32 n, u8* ctrl, u8* data){
    u32 dn = 0, ci = 0;
    for (u32 base = 0; base < n; base += 4){
        u32 m = n - base < 4 ? n - base : 4;
        u8 c = 0;
        for (u32 j = 0; j < m; j++){
            u32 x = v[base + j];
            u32 w = x < (1u << 8) ? 0 : x < (1u << 16) ? 1
                   : x < (1u << 24) ? 2 : 3;
            c |= (u8)(w << (2 * j));
            for (u32 b = 0; b < A_SV_W[w]; b++)
                data[dn++] = (u8)(x >> (8 * b));
        }
        ctrl[ci++] = c;
    }
    return dn;
}

/* scalar decode: n ints from ctrl+data; returns consumed data bytes */
static u32 fts_sv_decode(const u8* ctrl, const u8* data, u32 n, u32* out){
    u32 di = 0, ci = 0;
    for (u32 base = 0; base < n; base += 4){
        u32 m = n - base < 4 ? n - base : 4;
        u8 c = ctrl[ci++];
        for (u32 j = 0; j < m; j++){
            u32 w = (c >> (2 * j)) & 3;
            u32 x = 0;
            for (u32 b = 0; b < A_SV_W[w]; b++)
                x |= (u32)data[di++] << (8 * b);
            out[base + j] = x;
        }
    }
    return di;
}

#if defined(__x86_64__)
/* immintrin.h is the compiler's own header (zero-dep law: no external
 * library); the -Wpedantic noise it can emit is scoped away exactly
 * like consensus/proto.c does for its wire structs */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#include <immintrin.h>
#pragma GCC diagnostic pop
__attribute__((target("avx2")))
static void fts_sv_widen8(const u8* src, u32* out){
    __m128i b8 = _mm_loadl_epi64((const __m128i*)(const void*)src);
    __m256i w32 = _mm256_cvtepu8_epi32(b8);
    _mm256_storeu_si256((__m256i*)(void*)out, w32);
}
__attribute__((target("avx2")))
static void fts_sv_widen16(const u8* src, u32* out){
    __m128i b16 = _mm_loadu_si128((const __m128i*)(const void*)src);
    __m256i w32 = _mm256_cvtepu16_epi32(b16);
    _mm256_storeu_si256((__m256i*)(void*)out, w32);
}
static int fts_cpu_avx2(void){
    /* the in-tree cpuid pattern (wasm_jit.c); no <immintrin.h> needed
     * beyond the intrinsics used in the target-attributed fns */
    static int cache = -1;
    if (cache >= 0) return cache;
    cache = 0;
    {
        unsigned int a, b2, c, d;
        __asm__ volatile("cpuid":"=a"(a),"=b"(b2),"=c"(c),"=d"(d):"a"(7),"c"(0));
        if (b2 & (1u << 5)) cache = 1;        /* AVX2 */
    }
    return cache;
}
/* uniform-run AVX2 decode: 8 ctrl bytes all-1B or all-2B widen 8
 * ints per instruction; mixed control falls to the scalar tail */
__attribute__((target("avx2")))
static u32 fts_sv_decode_avx2(const u8* ctrl, const u8* data, u32 n,
                              u32* out){
    u32 di = 0, base = 0, ci = 0;
    while (base < n){
        if (base + 32 <= n && ctrl[ci] == 0 && ctrl[ci+1] == 0 &&
            ctrl[ci+2] == 0 && ctrl[ci+3] == 0 && ctrl[ci+4] == 0 &&
            ctrl[ci+5] == 0 && ctrl[ci+6] == 0 && ctrl[ci+7] == 0){
            for (u32 g = 0; g < 4; g++)
                fts_sv_widen8(data + di + g * 8, out + base + g * 8);
            di += 32;
            base += 32;
            ci += 8;
            continue;                 /* re-detect: runs can re-fire */
        }
        if (base + 32 <= n && ctrl[ci] == 0x55 && ctrl[ci+1] == 0x55 &&
            ctrl[ci+2] == 0x55 && ctrl[ci+3] == 0x55 &&
            ctrl[ci+4] == 0x55 && ctrl[ci+5] == 0x55 &&
            ctrl[ci+6] == 0x55 && ctrl[ci+7] == 0x55){
            for (u32 g = 0; g < 4; g++)
                fts_sv_widen16(data + di + g * 16, out + base + g * 8);
            di += 64;
            base += 32;
            ci += 8;
            continue;
        }
        /* one scalar ctrl-byte step, then re-detect */
        u32 m = n - base < 4 ? n - base : 4;
        u8 c = ctrl[ci++];
        for (u32 j = 0; j < m; j++){
            u32 w = (c >> (2 * j)) & 3;
            u32 x = 0;
            for (u32 b = 0; b < A_SV_W[w]; b++)
                x |= (u32)data[di++] << (8 * b);
            out[base + j] = x;
        }
        base += 4;
    }
    return di;
}
static u32 fts_sv_decode_auto(const u8* ctrl, const u8* data, u32 n,
                              u32* out){
    if (fts_cpu_avx2()) return fts_sv_decode_avx2(ctrl, data, n, out);
    return fts_sv_decode(ctrl, data, n, out);
}
#else
#define fts_sv_decode_auto fts_sv_decode
#endif

/* ---- the postings-block codec v2: SVByte lanes under the 8-byte
 * header (ndocs, last_off, tf_max, len_min, gap_nctrl, fmt) ---- */

static int fts_blk_encode(FBlk* b, const FEnt* e, u32 n, u64 len_min){
    u32 gaps[A_FTS_BLOCK_DOCS];
    u32 tfs[A_FTS_BLOCK_DOCS];
    u32 maxtf = 0;
    u32 prev = 0;
    for (u32 i = 0; i < n; i++){
        gaps[i] = (u32)e[i].off - prev;          /* first = off_0 (>=0) */
        prev = e[i].off;
        tfs[i] = e[i].tf;
        if (e[i].tf > maxtf) maxtf = e[i].tf;
    }
    u8* buf = (u8*)calloc(1, A_FTS_BLOCK_BYTES_MAX);
    if (!buf) return A_ERR_NOMEM;
    u32 gc = fts_sv_ctrl_bytes(n);
    u32 tc = gc;
    (void)fts_sv_encode(gaps, n, buf + 8, buf + 8 + gc);
    u32 tf_data = fts_sv_encode(tfs, n, buf + 8 + gc + n,
                                 buf + 8 + gc + n + tc);
    u32 nbytes = 8 + gc + n + tc + tf_data;   /* gap data = n (width 1) */
    if (nbytes > A_FTS_BLOCK_BYTES_MAX){
        free(buf);
        return A_ERR_TOOBIG;   /* unreachable: wtf clamp holds tfs <= 2B */
    }
    buf[0] = (u8)n;
    buf[1] = (u8)e[n - 1].off;
    a_put_le16(buf + 2, (u16)maxtf);
    a_put_le16(buf + 4, (u16)len_min);
    buf[6] = (u8)gc;
    buf[7] = (u8)A_FTS_BLK_FMT;
    free(b->bytes);
    b->bytes = buf;
    b->nbytes = nbytes;
    return A_OK;
}

/* decode into the scratch (u32 offs + u32 tfs); returns ndocs or 0
 * on a format/crc violation (the caller fails loudly) */
static u32 fts_blk_decode2(const FBlk* b, u32* off_out, u32* tf_out){
    u32 nd = b->bytes[0];
    if (b->bytes[7] != A_FTS_BLK_FMT || nd == 0 || nd > A_FTS_BLOCK_DOCS)
        return 0;
    u32 gc = b->bytes[6];
    if (gc != fts_sv_ctrl_bytes(nd)) return 0;
    const u8* gctrl = b->bytes + 8;
    const u8* gdata = gctrl + gc;
    const u8* tctrl = gdata + nd;               /* gaps are width-1 */
    u32 gap_used = fts_sv_decode_auto(gctrl, gdata, nd, off_out);
    const u8* tdata = tctrl + gc;
    u32 tf_used = fts_sv_decode_auto(tctrl, tdata, nd, tf_out);
    if (8 + gc + gap_used + gc + tf_used != b->nbytes) return 0;
    /* gap deltas -> ascending offsets */
    u32 prev = 0;
    for (u32 i = 0; i < nd; i++){
        prev += off_out[i];
        if (prev > 127) return 0;
        off_out[i] = prev;
    }
    return nd;
}

/* the search/loader-facing wrapper: FEnt packing preserved */
static u32 fts_blk_decode(const FBlk* b, FEnt* out){
    u32 offs[A_FTS_BLOCK_DOCS];
    u32 tfs[A_FTS_BLOCK_DOCS];
    u32 nd = fts_blk_decode2(b, offs, tfs);
    if (nd == 0) return 0;
    for (u32 i = 0; i < nd; i++){
        out[i].off = (u16)offs[i];
        out[i].tf = tfs[i];
    }
    return nd;
}

static u64 fts_blk_last(const FBlk* b){
    return ((u64)b->block_idx << A_FTS_BLOCK_SHIFT) + b->bytes[1];
}

static u32 fts_chunks(u32 nbytes){ return (nbytes + 7) / 8; }

/* ------------------------------ posting row I/O ------------------------------ */

static void fts_blk_write(FW* w, u64 table, u32 gord, FBlk* b, u32 old_nbytes){
    u32 oldn = fts_chunks(old_nbytes);
    u32 newn = fts_chunks(b->nbytes);
    for (u32 i = 0; i < newn; i++){
        u64 v = 0;
        u32 rem = b->nbytes - i * 8;
        for (u32 j = 0; j < 8 && j < rem; j++)
            v |= (u64)b->bytes[i * 8 + j] << (8 * j);
        fw_op(w, AWAL_PUT, fts_kpost(table, gord, b->block_idx, i), v);
    }
    for (u32 i = newn; i < oldn; i++)
        fw_op(w, AWAL_DEL, fts_kpost(table, gord, b->block_idx, i), 0);
}

static void fts_blk_free_rows(FW* w, u64 table, u32 gord, FBlk* b){
    u32 n = fts_chunks(b->nbytes);
    for (u32 i = 0; i < n; i++)
        fw_op(w, AWAL_DEL, fts_kpost(table, gord, b->block_idx, i), 0);
}

/* ------------------------------ term row I/O ------------------------------ */

static void fts_term_write(FW* w, u64 table, const char* t, u32 n, u32 gord){
    /* bytes first, header LAST: torn => absent => healable */
    u32 lanes = (n + 7) / 8;
    for (u32 i = 0; i < lanes; i++){
        u64 v = 0;
        for (u32 j = 0; j < 8 && i * 8 + j < n; j++)
            v |= (u64)(u8)t[i * 8 + j] << (8 * j);
        fw_op(w, AWAL_PUT, fts_kterm(table, gord, 1 + i), v);
    }
    fw_op(w, AWAL_PUT, fts_kterm(table, gord, 0), (u64)n);
}

static void fts_term_free_rows(FW* w, u64 table, u32 tlen, u32 gord){
    /* header first so a torn delete leaves the entry absent */
    fw_op(w, AWAL_DEL, fts_kterm(table, gord, 0), 0);
    u32 lanes = (tlen + 7) / 8;
    for (u32 i = 0; i < lanes; i++)
        fw_op(w, AWAL_DEL, fts_kterm(table, gord, 1 + i), 0);
}

/* ------------------------------ doc row I/O ------------------------------ */

/* the doc row stream: [header 8B][entries 8B each][position bytes] */
static void fts_doc_write(FW* w, u64 table, FDoc* d, u32 old_nlane,
                          const u8* posbuf){
    u32 posbytes = 0;
    for (u32 i = 0; i < d->nterms; i++) posbytes += ENT_POSB(d->ents[i]);
    u32 poslanes = (posbytes + 7) / 8;
    u32 nlane = 1 + d->nterms + poslanes;
    /* lane 0 carries the header: delete it first, write it last */
    fw_op(w, AWAL_DEL, fts_kdoc(table, d->doc_id, 0), 0);
    for (u32 i = nlane; i < old_nlane; i++)
        fw_op(w, AWAL_DEL, fts_kdoc(table, d->doc_id, i), 0);
    for (u32 i = 1; i < 1 + d->nterms; i++)
        fw_op(w, AWAL_PUT, fts_kdoc(table, d->doc_id, i), d->ents[i - 1]);
    for (u32 i = 0; i < poslanes; i++){
        u64 v = 0;
        for (u32 j = 0; j < 8; j++){
            u64 byte = (u64)i * 8 + j;
            if (byte < posbytes) v |= (u64)posbuf[byte] << (8 * j);
        }
        fw_op(w, AWAL_PUT, fts_kdoc(table, d->doc_id, 1 + d->nterms + i), v);
    }
    fw_op(w, AWAL_PUT, fts_kdoc(table, d->doc_id, 0),
          (d->len << 48) | ((u64)d->nterms << 28) | posbytes);
}

static void fts_doc_free_rows(FW* w, u64 table, FDoc* d, u32 nlane){
    fw_op(w, AWAL_DEL, fts_kdoc(table, d->doc_id, 0), 0);
    for (u32 i = 1; i < nlane; i++)
        fw_op(w, AWAL_DEL, fts_kdoc(table, d->doc_id, i), 0);
}

/* ------------------------------ posting mutations ------------------------------ */

/* upsert one (doc_id, wtf) into / out of a term's block list: blocks
 * cover fixed A_FTS_BLOCK_SHIFT doc ranges, binary-searched by block
 * index. A remove that empties a block deletes its rows and the block;
 * an insert into a missing block inserts it. Every rewrite re-derives
 * len_min (the block's BM25 length floor) from the doc table — the
 * mutated doc is already updated there, so put and remove see the same
 * floor. */
static int fts_post_upd(AFtsIdx* ix, FTerm* t, u64 doc_id, u32 tf,
                        int remove, FW* w){
    u32 bidx = (u32)(doc_id >> A_FTS_BLOCK_SHIFT);
    u64 base = (u64)bidx << A_FTS_BLOCK_SHIFT;
    u32 lo = 0, hi = t->nblk;
    while (lo < hi){
        u32 mid = (lo + hi) / 2;
        if (t->blks[mid].block_idx < bidx) lo = mid + 1;
        else hi = mid;
    }
    u32 at = lo;
    int have = at < t->nblk && t->blks[at].block_idx == bidx;

    FEnt ents[A_FTS_BLOCK_DOCS];
    u32 n = 0;
    u32 old_nbytes = 0;
    if (have){
        old_nbytes = t->blks[at].nbytes;
        n = fts_blk_decode(&t->blks[at], ents);
    }
    if (remove){
        u32 k = 0;
        while (k < n && base + ents[k].off < doc_id) k++;
        if (k == n || base + ents[k].off != doc_id)
            return A_ERR_CORRUPT;               /* posting bookkeeping broke */
        memmove(&ents[k], &ents[k + 1], (size_t)(n - k - 1) * sizeof *ents);
        n--;
    } else {
        u32 k = 0;
        while (k < n && base + ents[k].off < doc_id) k++;
        if (k < n && base + ents[k].off == doc_id) return A_ERR_CORRUPT;
        if (n == A_FTS_BLOCK_DOCS) return A_ERR_CORRUPT;
        memmove(&ents[k + 1], &ents[k], (size_t)(n - k) * sizeof *ents);
        ents[k].off = (u16)(doc_id - base);
        ents[k].tf = tf;
        n++;
    }
    if (!have){
        if (bidx >= A_FTS_BLOCK_MAX) return A_ERR_TOOBIG;
        if (t->nblk == t->blkcap){
            u32 nc = t->blkcap ? t->blkcap * 2 : 8;
            FBlk* nb = (FBlk*)realloc(t->blks, (size_t)nc * sizeof *nb);
            if (!nb) return A_ERR_NOMEM;
            t->blks = nb;
            t->blkcap = nc;
        }
        memmove(&t->blks[at + 1], &t->blks[at],
                (size_t)(t->nblk - at) * sizeof(FBlk));
        memset(&t->blks[at], 0, sizeof(FBlk));
        t->blks[at].block_idx = bidx;
        t->nblk++;
    }
    if (n == 0){
        fts_blk_free_rows(w, ix->table_id, t->gord, &t->blks[at]);
        free(t->blks[at].bytes);
        memmove(&t->blks[at], &t->blks[at + 1],
                (size_t)(t->nblk - at - 1) * sizeof(FBlk));
        t->nblk--;
    } else {
        /* len_min over the block's docs (their weighted lens live in
         * the doc table; the mutated doc is already there) */
        u64 len_min = A_U64_MAX;
        for (u32 k = 0; k < n; k++){
            FDoc* d = fts_doc_find(ix, base + ents[k].off);
            if (!d) return A_ERR_CORRUPT;
            if (d->len < len_min) len_min = d->len;
        }
        int rc = fts_blk_encode(&t->blks[at], ents, n, len_min);
        if (rc != A_OK) return rc;
        fts_blk_write(w, ix->table_id, t->gord, &t->blks[at], old_nbytes);
    }
    t->npost = remove ? t->npost - 1 : t->npost + 1;
    return A_OK;
}

/* =====================================================================
 * the FST (item 24): a minimal acyclic acceptor over the term bytes.
 * Built from the live term set in sorted order (Daciuk's incremental
 * algorithm with a signature registry — the DAWG minimization),
 * serialized, and re-parsed into the same FFst the loader produces.
 * ===================================================================== */

/* construction state: per-node arcs are a singly linked list (prepend),
 * so prefix nodes can gain arcs non-contiguously; sorted input makes
 * every node's list DESCENDING in byte order, which the serializer
 * reverses into the ascending on-disk layout. */
typedef struct FB {
    u8*   abyte;
    u32*  atgt;
    u32*  anext;      /* per-arc: next arc of the same node */
    u32*  ahead;      /* per-node head arc (FST_NONE) */
    u32*  ford;       /* per-node gord+1 */
    u8*   fbit;
    u32   nnode, ncap, narcs, acap;
    AHMap* reg;       /* signature -> canonical node (collision-probed) */
    u32   spine[A_FTS_MAX_TERM_BYTES + 1];
    u32   plen;
    char  prev[A_FTS_MAX_TERM_BYTES + 1];
} FB;

static int fb_node_new(FB* b){
    if (b->nnode == b->ncap){
        u32 nc = b->ncap ? b->ncap * 2 : 1024;
        u32* ah = (u32*)realloc(b->ahead, (size_t)nc * sizeof *ah);
        if (!ah) return -1;
        b->ahead = ah;
        u8*  fb2 = (u8*)realloc(b->fbit, (size_t)(nc + 7) / 8);
        if (!fb2) return -1;
        b->fbit = fb2;
        u32* fo = (u32*)realloc(b->ford, (size_t)nc * sizeof *fo);
        if (!fo) return -1;
        b->ford = fo;
        b->ncap = nc;
    }
    u32 id = b->nnode++;
    b->ahead[id] = FST_NONE;
    b->ford[id] = 0;
    b->fbit[id >> 3] &= (u8)~(1u << (id & 7));
    return (int)id;
}

static int fb_arc_push(FB* b, u32 node, u8 by, u32 tgt){
    if (b->narcs == b->acap){
        u32 nc = b->acap ? b->acap * 2 : 4096;
        u8* nb = (u8*)realloc(b->abyte, (size_t)nc * sizeof *nb);
        if (!nb) return -1;
        b->abyte = nb;
        u32* nt = (u32*)realloc(b->atgt, (size_t)nc * sizeof *nt);
        if (!nt) return -1;
        b->atgt = nt;
        u32* nn = (u32*)realloc(b->anext, (size_t)nc * sizeof *nn);
        if (!nn) return -1;
        b->anext = nn;
        b->acap = nc;
    }
    b->abyte[b->narcs] = by;
    b->atgt[b->narcs] = tgt;
    b->anext[b->narcs] = b->ahead[node];
    b->ahead[node] = b->narcs;
    return (int)b->narcs++;
}

/* structural signature hash: final + arcs in LIST order (every list is
 * descending by byte, so signatures are comparable across nodes) */
static u64 fb_sig(const FB* b, u32 n){
    u64 h = 0x51ED2701ull ^ (u64)((b->fbit[n >> 3] >> (n & 7)) & 1);
    /* ford is part of the signature: fb_eq compares it, and without it
     * every FINAL node (all final, 0 arcs) shares one hash bucket — the
     * registry probe degenerates to O(n^2) at the vocabulary scale
     * (measured: 65K-term merge 33.4s -> the fix's O(n) build) */
    h = a_hash_mix64(h ^ (u64)b->ford[n]);
    for (u32 a = b->ahead[n]; a != FST_NONE; a = b->anext[a]){
        h = a_hash_mix64(h ^ b->abyte[a]);
        h = a_hash_mix64(h ^ b->atgt[a]);
    }
    return h;
}

static int fb_eq(const FB* b, u32 x, u32 y){
    if (((b->fbit[x >> 3] >> (x & 7)) & 1) !=
        ((b->fbit[y >> 3] >> (y & 7)) & 1)) return 0;
    if (b->ford[x] != b->ford[y]) return 0;
    u32 ax = b->ahead[x], ay = b->ahead[y];
    while (ax != FST_NONE && ay != FST_NONE &&
           b->abyte[ax] == b->abyte[ay] && b->atgt[ax] == b->atgt[ay]){
        ax = b->anext[ax];
        ay = b->anext[ay];
    }
    return ax == FST_NONE && ay == FST_NONE;
}

/* Daciuk minimize: replace the frozen node n with its registry twin, or
 * register n. Hash collisions probe structurally (double hashing). */
static u32 fb_minimize(FB* b, u32 n, int* oom){
    u64 probe = fb_sig(b, n);
    u64 v;
    while (a_hmap_get(b->reg, probe, &v) == A_OK){
        if (fb_eq(b, (u32)v, n)) return (u32)v;
        probe = a_hash_mix64(probe ^ 0x9E37ull);
    }
    if (a_hmap_put(b->reg, probe, n) != A_OK) *oom = 1;
    return n;
}

/* re-point the arc parent -> child at `canon` (find it in the list) */
static void fb_redirect(FB* b, u32 parent, u32 child, u32 canon){
    for (u32 a = b->ahead[parent]; a != FST_NONE; a = b->anext[a])
        if (b->atgt[a] == child){ b->atgt[a] = canon; return; }
}

/* sorted-input incremental insertion (Daciuk'00 / DAWG construction).
 * spine[i] = the live node after consuming prev[0..i) of the LAST word;
 * the freeze loop minimizes prev's suffix below the shared prefix,
 * deepest first — those nodes can never gain arcs again. */
static int fb_insert(FB* b, const char* w, u32 len, u32 gord, int* oom){
    u32 lcp = 0;
    while (lcp < b->plen && lcp < len && w[lcp] == b->prev[lcp]) lcp++;
    for (u32 i = b->plen; i > lcp; i--){
        u32 canon = fb_minimize(b, b->spine[i], oom);
        if (canon != b->spine[i]){
            fb_redirect(b, b->spine[i - 1], b->spine[i], canon);
        }
    }
    for (u32 i = lcp; i < len; i++){
        int child = fb_node_new(b);
        if (child < 0){ *oom = 1; return A_ERR_NOMEM; }
        if (fb_arc_push(b, b->spine[i], (u8)w[i], (u32)child) < 0){
            *oom = 1; return A_ERR_NOMEM;
        }
        b->spine[i + 1] = (u32)child;
    }
    u32 last = b->spine[len];
    b->fbit[last >> 3] |= (u8)(1u << (last & 7));
    b->ford[last] = gord + 1;
    memcpy(b->prev, w, len);
    b->prev[len] = 0;
    b->plen = len;
    return A_OK;
}

static int fts_term_qcmp(const void* pa, const void* pb){
    const FTerm* a = *(const FTerm* const*)pa;
    const FTerm* b = *(const FTerm* const*)pb;
    u32 n = a->tlen < b->tlen ? a->tlen : b->tlen;
    int c = memcmp(a->term, b->term, n);
    if (c) return c;
    return a->tlen < b->tlen ? -1 : a->tlen > b->tlen ? 1 : 0;
}

static void fb_free(FB* b){
    free(b->abyte); free(b->atgt); free(b->anext); free(b->ahead);
    free(b->ford); free(b->fbit);
    a_hmap_free(b->reg);
}

/* serialize the reachable subgraph (DFS preorder ids, per-node arcs
 * ascending) into a malloc'd stream; returns A_OK plus the stream and its length. */
static int fts_fst_serialize(const FB* b, u32 root, u64 epoch,
                             u8** out, u64* out_len){
    u32* remap = (u32*)malloc((size_t)b->nnode * sizeof *remap);
    if (!remap) return A_ERR_NOMEM;
    for (u32 i = 0; i < b->nnode; i++) remap[i] = FST_NONE;
    u32* stk = (u32*)malloc((size_t)b->nnode * sizeof *stk);
    if (!stk){ free(remap); return A_ERR_NOMEM; }
    u8*  ebyte = (u8*)malloc((size_t)b->narcs ? (size_t)b->narcs : 1);
    u32* etgt  = (u32*)malloc((size_t)b->narcs ? (size_t)b->narcs * 4 : 4);
    u32* ecnt  = NULL;
    u32* estart = NULL;
    u8*  efbit = NULL;
    u32* eford = NULL;
    if (!ebyte || !etgt){ goto oom; }
    ecnt   = (u32*)calloc((size_t)b->nnode, 4);
    estart = (u32*)malloc(((size_t)b->nnode + 1) * 4);
    efbit  = (u8*)calloc((size_t)(b->nnode + 7) / 8 + 1, 1);
    eford  = (u32*)calloc((size_t)b->nnode, 4);
    if (!ecnt || !estart || !efbit || !eford) goto oom;

    /* BFS: ids are assigned at ENQUEUE (discovery), and the queue makes
     * dequeue order == id order, so each node's arcs land in the
     * emission stream exactly where the prefix-summed arc_start table
     * says. (The DFS alpha assigned ids at discovery but emitted arcs in
     * pop order — every node whose subtree intervened read another
     * node's bytes as its own arcs; chain-shaped tries passed by luck.)
     * Each node is enqueued exactly once (the remap guard). */
    u32 qt = 0, qh = 0, next_id = 0, arcs_out = 0;
    stk[qh++] = root;
    remap[root] = next_id++;
    while (qt < qh){
        u32 n = stk[qt++];
        /* collect the node's arcs (list is descending) into ascending */
        u8  cby[256];
        u32 ctg[256];
        u32 na = 0;
        for (u32 a = b->ahead[n]; a != FST_NONE; a = b->anext[a]){
            if (na < 256){ cby[na] = b->abyte[a]; ctg[na] = b->atgt[a]; }
            na++;
        }
        if (na > 256) goto oom;                /* impossible: one arc per byte */
        for (u32 i = na; i > 0; i--){
            u8  by = cby[i - 1];
            u32 tg = ctg[i - 1];
            if (remap[tg] == FST_NONE){
                remap[tg] = next_id++;
                if (qh < b->nnode) stk[qh++] = tg;
                else goto oom;
            }
            ebyte[arcs_out] = by;
            etgt[arcs_out] = remap[tg];
            arcs_out++;
        }
        ecnt[remap[n]] = na;
        if ((b->fbit[n >> 3] >> (n & 7)) & 1)
            efbit[remap[n] >> 3] |= (u8)(1u << (remap[n] & 7));
        eford[remap[n]] = b->ford[n];
    }
    {
        u32 run = 0;
        for (u32 k = 0; k < next_id; k++){
            estart[k] = run;
            run += ecnt[k];
        }
        estart[next_id] = run;
    }
    {
        u32 n2 = next_id, a2 = arcs_out;
        u64 len = 32 + (u64)a2 * 5 + (u64)(n2 + 1) * 4 +
                  ((u64)n2 + 7) / 8 + (u64)n2 * 4;
        /* the crc (and every row lane) covers the stream PADDED to a
         * multiple of 8 — allocate padded or the empty-FST parse reads
         * past the buffer */
        u8* buf = (u8*)calloc(1, (size_t)((len + 7) & ~7ull));
        if (!buf) goto oom;
        buf[0] = 'A'; buf[1] = 'F'; buf[2] = 'S'; buf[3] = 'T';
        a_put_le16(buf + 4, (u16)A_FTS_FST_FMT);
        a_put_le16(buf + 6, 32);
        a_put_le32(buf + 8, (u32)epoch);
        a_put_le32(buf + 12, n2);
        a_put_le32(buf + 16, a2);
        a_put_le32(buf + 24, (u32)(((u64)n2 + 7) / 8));
        a_put_le32(buf + 28, 0);
        memcpy(buf + 32, ebyte, a2);
        for (u32 i = 0; i < a2; i++) a_put_le32(buf + 32 + a2 + 4ull * i, etgt[i]);
        memcpy(buf + 32 + (u64)a2 * 5, estart, (size_t)(n2 + 1) * 4);
        memcpy(buf + 32 + (u64)a2 * 5 + (u64)(n2 + 1) * 4, efbit,
               (size_t)((n2 + 7) / 8));
        memcpy(buf + 32 + (u64)a2 * 5 + (u64)(n2 + 1) * 4 + ((u64)n2 + 7) / 8,
               eford, (size_t)n2 * 4);
        /* crc over the padded stream: rows carry whole 8-byte lanes, so
         * the loader always sees (len rounded up to 8) bytes */
        a_put_le32(buf + 20, a_crc32c(buf + 32,
                                      (size_t)(((len + 7) & ~7ull) - 32)));
        free(remap); free(stk); free(ebyte); free(etgt);
        free(ecnt); free(estart); free(efbit); free(eford);
        *out = buf;
        *out_len = len;
        return A_OK;
    }
oom:
    free(remap); free(stk); free(ebyte); free(etgt);
    free(ecnt); free(estart); free(efbit); free(eford);
    return A_ERR_NOMEM;
}

/* parse a serialized FST buffer (ownership moves to the FFst) */
static int fts_fst_parse(FFst* f, u8* buf, u64 len){
    memset(f, 0, sizeof *f);
    if (len < 32) return A_ERR_CORRUPT;
    if (buf[0] != 'A' || buf[1] != 'F' || buf[2] != 'S' || buf[3] != 'T')
        return A_ERR_CORRUPT;
    if (a_get_le16(buf + 4) != A_FTS_FST_FMT) return A_ERR_CORRUPT;
    if (a_get_le16(buf + 6) != 32) return A_ERR_CORRUPT;
    u32 nnode = a_get_le32(buf + 12), narcs = a_get_le32(buf + 16);
    u64 need = 32 + (u64)narcs * 5 + (u64)(nnode + 1) * 4 +
               ((u64)nnode + 7) / 8 + (u64)nnode * 4;
    if (nnode == 0 || len < need) return A_ERR_CORRUPT;
    /* crc covers the 8-byte-padded stream both ways (the builder emits
     * over padded length; row loads always present whole lanes) */
    if (a_crc32c(buf + 32, (size_t)(((len + 7) & ~7ull) - 32)) !=
        a_get_le32(buf + 20))
        return A_ERR_CORRUPT;
    f->buf = buf;
    f->len = len;
    f->nnode = nnode;
    f->narcs = narcs;
    f->off_abyte = 32;
    f->off_atgt = 32 + (u64)narcs;
    f->off_astart = f->off_atgt + (u64)narcs * 4;
    f->off_fbit = f->off_astart + (u64)(nnode + 1) * 4;
    f->off_ford = f->off_fbit + ((u64)nnode + 7) / 8;
    f->epoch = a_get_le32(buf + 8);
    f->live = 1;
    /* structural sanity: monotone arc ranges, in-range targets */
    if (fst_as(f, 0) != 0) return A_ERR_CORRUPT;
    for (u32 i = 0; i < nnode; i++){
        u32 lo = fst_as(f, i), hi = fst_as(f, i + 1);
        if (lo > hi || hi > narcs) return A_ERR_CORRUPT;
        for (u32 a = lo; a < hi; a++)
            if (fst_at(f, a) >= nnode) return A_ERR_CORRUPT;
    }
    return A_OK;
}

/* A20 size-tiered merge threshold: the pending tail merges when it
 * reaches max(64K, the live-term epoch of the last FST build) — the
 * geometric tiers (64K, 128K, 256K, ...) amortize the rebuild+persist
 * over the vocabulary size instead of rebuilding O(n) every 64K terms
 * (which made a 1M-term ingest 16 full FST persists, ~28M row writes).
 * The pending tail stays bounded by max(64K, last epoch); one persisted
 * FST + one pending tail, never a segment list. */
static u32 fts_fst_bound(const AFtsIdx* ix){
    u32 base = 0;
    if (ix->fst.live && ix->fst.epoch <= 0xFFFFFFFFull)
        base = (u32)ix->fst.epoch;
    return base > A_FTS_FST_PENDING_MAX ? base : A_FTS_FST_PENDING_MAX;
}

/* build the FST from the live term set; swaps it into ix->fst (the
 * caller persists rows when it wants them durable). */
static int fts_fst_build(AFtsIdx* ix){
    FTerm** arr = NULL;
    u32 n = 0;
    if (ix->term_next){
        arr = (FTerm**)malloc((size_t)ix->term_next * sizeof *arr);
        if (!arr) return A_ERR_NOMEM;
        for (u32 g = 0; g < ix->term_next; g++)
            if (ix->bygord[g]) arr[n++] = ix->bygord[g];
        qsort(arr, n, sizeof *arr, fts_term_qcmp);
    }
    FB b;
    memset(&b, 0, sizeof b);
    b.reg = a_hmap_new(1024);
    if (!b.reg){ free(arr); return A_ERR_NOMEM; }
    if (fb_node_new(&b) < 0){                 /* node 0 = root */
        a_hmap_free(b.reg); free(arr); return A_ERR_NOMEM;
    }
    b.spine[0] = 0;
    int oom = 0;
    for (u32 i = 0; i < n && !oom; i++){
        int rc = fb_insert(&b, arr[i]->term, arr[i]->tlen, arr[i]->gord, &oom);
        if (rc != A_OK){
            fb_free(&b); free(arr); return rc;
        }
    }
    /* freeze the last word's tail (deepest first) */
    for (u32 i = b.plen; i > 0; i--){
        u32 canon = fb_minimize(&b, b.spine[i], &oom);
        if (canon != b.spine[i])
            fb_redirect(&b, b.spine[i - 1], b.spine[i], canon);
    }
    free(arr);
    a_hmap_free(b.reg);
    b.reg = NULL;
    if (oom){ fb_free(&b); return A_ERR_NOMEM; }
    u8* sbuf = NULL;
    u64 slen = 0;
    int rc = fts_fst_serialize(&b, 0, (u64)n, &sbuf, &slen);
    fb_free(&b);
    if (rc != A_OK) return rc;
    FFst f;
    rc = fts_fst_parse(&f, sbuf, slen);
    if (rc != A_OK){ free(sbuf); return rc; }
    free(ix->fst.buf);
    ix->fst = f;
    ix->npend = 0;
    ix->delpend = 0;
    return A_OK;
}

/* persist the current FST: delete the old rows (count tracked from the
 * load/last persist), write new; the header row (seq 0) goes LAST. */
static void fts_fst_persist(AFtsIdx* ix, FW* w){
    if (!ix->fst.live) return;
    /* header row seq 0 is deleted FIRST and written LAST (the format
     * law's torn-persist order: a torn persist is absent or complete);
     * the payload rows go ASCENDING by seq so the B-tree inserts land
     * in key order instead of walking backwards through the tree (the
     * 1M-term persist is ~1.8M rows — order is a measurable factor) */
    for (u64 s = 0; s < ix->fst_nrow_prev; s++)
        fw_op(w, AWAL_DEL, fts_kfst(ix->table_id, s), 0);
    u64 nseq = (ix->fst.len + 7) / 8;
    for (u64 i = 1; i < nseq; i++){
        u64 s = i * 8;
        u64 v = 0;
        for (u32 j = 0; j < 8; j++){
            u64 byte = s + j;
            if (byte < ix->fst.len) v |= (u64)ix->fst.buf[byte] << (8 * j);
        }
        fw_op(w, AWAL_PUT, fts_kfst(ix->table_id, i), v);
    }
    {
        u64 v = 0;
        for (u32 j = 0; j < 8; j++)
            if (j < ix->fst.len) v |= (u64)ix->fst.buf[j] << (8 * j);
        fw_op(w, AWAL_PUT, fts_kfst(ix->table_id, 0), v);   /* header LAST */
    }
    ix->fst_nrow_prev = nseq;
}

/* ------------------------------ FST walks (prefix / range) ------------------------------ */

/* find the node at `prefix`; returns 0 (= root marker misuse) semantics
 * replaced: returns the node id or FST_NONE when absent. */
static u32 fst_node_at(const FFst* f, const char* p, u32 plen){
    u32 node = 0;
    for (u32 i = 0; i < plen; i++){
        u32 lo = fst_as(f, node), hi = fst_as(f, node + 1);
        u8 want = (u8)p[i];
        while (lo < hi){
            u32 mid = (lo + hi) / 2;
            if (fst_ab(f, mid) < want) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= fst_as(f, node + 1) || fst_ab(f, lo) != want)
            return FST_NONE;
        node = fst_at(f, lo);
    }
    return node;
}

/* DFS from `node` (path[0..plen) already in `path`), emitting final
 * live terms in lexicographic order; nonzero callback stops.
 *
 * The stack holds one entry per pending sibling visit: bounded by
 * depth x branching = 64 x 256 entries (a node has at most one arc
 * per byte), so the walk stack is heap-held, not a fixed frame — the
 * 0.0.2 alpha of this walk dropped siblings silently when a 66-entry
 * frame overflowed. */
#define FTS_WALK_STACK (64u * 256u + 2u)

/* stack entries carry the ARC BYTE that entered the node: a sibling's
 * push overwrites path[l], so each pop must restore its own byte
 * before emitting — without it, every second sibling walks its
 * ancestor's path bytes (the "stale path" class). */
static int fts_walk_dfs(const AFtsIdx* ix, const FFst* f, u32 node,
                        char* path, u32 plen, AFtsTermFn fn, void* ctx,
                        int* oom){
    typedef struct WEnt { u32 node; u32 len; u8 by; } WEnt;
    WEnt* stack = (WEnt*)malloc(FTS_WALK_STACK * sizeof *stack);
    if (!stack){ *oom = 1; return 0; }
    u32 sp = 0;
    stack[sp].node = node;
    stack[sp].len = plen;
    /* the anchor's pop restores path[plen-1] from `by`: seed it with the
     * path's own last byte or the restore clobbers it with NUL (the
     * anchor's children never rewrite that index) */
    stack[sp].by = plen ? (u8)path[plen - 1] : 0;
    sp++;
    int stopped = 0;
    while (sp){
        sp--;
        u32 n = stack[sp].node;
        u32 l = stack[sp].len;
        if (l) path[l - 1] = (char)stack[sp].by;
        if (fst_final(f, n)){
            u32 g1 = fst_ford(f, n);
            if (g1 && g1 - 1 < ix->gordcap && ix->bygord[g1 - 1]){
                path[l] = 0;
                if (fn(ctx, path, l, g1 - 1) != 0){ stopped = 1; break; }
            }
        }
        if (l >= A_FTS_MAX_TERM_BYTES) continue;
        u32 lo = fst_as(f, n), hi = fst_as(f, n + 1);
        /* push children reversed so pops come in ascending byte order */
        for (u32 a = hi; a > lo; a--){
            if (sp < FTS_WALK_STACK){
                stack[sp].node = fst_at(f, a - 1);
                stack[sp].len = l + 1;
                stack[sp].by = fst_ab(f, a - 1);
                sp++;
            }
        }
    }
    free(stack);
    return stopped;
}

static int fts_bytes_cmp(const char* a, u32 al, const char* b, u32 bl){
    u32 n = al < bl ? al : bl;
    int c = memcmp(a, b, n);
    if (c) return c < 0 ? -1 : 1;
    return al < bl ? -1 : al > bl ? 1 : 0;
}

/* pending terms pass a prefix and/or [lo,hi] filter (NULL = no bound) */
static void fts_pend_scan(const AFtsIdx* ix, const char* pre, u32 plen,
                          const char* lo, u32 lo_len,
                          const char* hi, u32 hi_len,
                          AFtsTermFn fn, void* ctx, int* stopped){
    for (u32 i = 0; i < ix->npend && !*stopped; i++){
        FTerm* t = ix->pend[i];
        if (!ix->bygord[t->gord]) continue;
        if (plen && (t->tlen < plen || memcmp(t->term, pre, plen) != 0))
            continue;
        if (lo && fts_bytes_cmp(t->term, t->tlen, lo, lo_len) < 0) continue;
        if (hi && fts_bytes_cmp(t->term, t->tlen, hi, hi_len) > 0) continue;
        if (fn(ctx, t->term, t->tlen, t->gord) != 0) *stopped = 1;
    }
}

int a_fts_prefix(AFtsIdx* ix, const char* prefix, u32 plen,
                 AFtsTermFn fn, void* ctx){
    if (!ix || !fn) return A_ERR_IO;
    if (plen && !prefix) return A_ERR_CORRUPT;
    if (plen > A_FTS_MAX_TERM_BYTES) return A_OK;   /* nothing can match */
    int stopped = 0;
    int oom = 0;
    char path[A_FTS_MAX_TERM_BYTES + 1];
    memcpy(path, prefix, plen);
    if (ix->fst.live){
        u32 node = fst_node_at(&ix->fst, prefix, plen);
        if (node != FST_NONE)
            stopped = fts_walk_dfs(ix, &ix->fst, node, path, plen, fn, ctx,
                                    &oom);
    }
    if (oom) return A_ERR_NOMEM;
    if (!stopped) fts_pend_scan(ix, prefix, plen, NULL, 0, NULL, 0,
                                fn, ctx, &stopped);
    return A_OK;
}

int a_fts_range(AFtsIdx* ix, const char* lo, u32 lo_len,
                const char* hi, u32 hi_len, AFtsTermFn fn, void* ctx){
    if (!ix || !fn) return A_ERR_IO;
    if (!lo || !hi) return A_ERR_CORRUPT;
    if (lo_len > A_FTS_MAX_TERM_BYTES || hi_len > A_FTS_MAX_TERM_BYTES)
        return A_ERR_TOOBIG;
    int stopped = 0;
    if (ix->fst.live){
        const FFst* f = &ix->fst;
        char path[A_FTS_MAX_TERM_BYTES + 1];
        /* walk the shared prefix of lo, then bounded DFS with per-side
         * tight clamps; hi INCLUSIVE (documented contract) */
        u32 lcp = 0;
        while (lcp < lo_len && lcp < hi_len && lo[lcp] == hi[lcp]) lcp++;
        u32 node = 0;
        u32 depth = 0;
        int ok = 1;
        for (u32 i = 0; i < lcp; i++){
            u32 next = fst_node_at(f, lo, i + 1);
            if (next == FST_NONE){ ok = 0; break; }
            node = next;
            depth = i + 1;
        }
        if (ok){
            memcpy(path, lo, depth);
            typedef struct REnt { u32 node; u32 len; u8 by;
                                   int lot, hit; } REnt;
            REnt* st = (REnt*)malloc(FTS_WALK_STACK * sizeof *st);
            if (!st) return A_ERR_NOMEM;
            u32 sp = 0;
            st[sp].node = node;
            st[sp].len = depth;
            /* anchor pop-restore seed (see the prefix walk): without it
             * path[depth-1] gets clobbered with NUL and every emission
             * below the anchor compares against a truncated path */
            st[sp].by = depth ? (u8)lo[depth - 1] : 0;
            st[sp].lot = depth < lo_len;
            st[sp].hit = depth < hi_len;
            sp++;
            while (sp){
                sp--;
                u32 n = st[sp].node;
                u32 l = st[sp].len;
                int lot = st[sp].lot, hit = st[sp].hit;
                if (l) path[l - 1] = (char)st[sp].by;
                if (fst_final(f, n)){
                    u32 g1 = fst_ford(f, n);
                    if (g1 && g1 - 1 < ix->gordcap && ix->bygord[g1 - 1]){
                        int ge = lot ? fts_bytes_cmp(path, l, lo, lo_len) >= 0
                                     : 1;
                        int le = hit ? fts_bytes_cmp(path, l, hi, hi_len) <= 0
                                     : 1;
                        if (ge && le){
                            path[l] = 0;
                            if (fn(ctx, path, l, g1 - 1) != 0){
                                stopped = 1;
                                break;
                            }
                        }
                    }
                }
                if (l >= A_FTS_MAX_TERM_BYTES) continue;
                u32 alo = fst_as(f, n), ahi = fst_as(f, n + 1);
                for (u32 a = ahi; a > alo; a--){
                    u8 by = fst_ab(f, a - 1);
                    if (lot && l < lo_len && by < (u8)lo[l]) continue;
                    if (hit && l < hi_len && by > (u8)hi[l]) continue;
                    int nlot = lot && l < lo_len && by == (u8)lo[l];
                    int nhit = hit && l < hi_len && by == (u8)hi[l];
                    if (sp < FTS_WALK_STACK){
                        st[sp].node = fst_at(f, a - 1);
                        st[sp].len = l + 1;
                        st[sp].by = by;
                        st[sp].lot = nlot;
                        st[sp].hit = nhit;
                        sp++;
                    }
                }
            }
            free(st);
        }
    }
    if (!stopped) fts_pend_scan(ix, NULL, 0, lo, lo_len, hi, hi_len,
                                fn, ctx, &stopped);
    return A_OK;
}

u64 a_fts_term_count(AFtsIdx* ix){
    if (!ix) return 0;
    return (u64)ix->tcount;
}

u32 a_fts_fst_pending(AFtsIdx* ix){
    if (!ix) return 0;
    return ix->npend + ix->delpend;
}

u32 a_fts_fst_pending_bound(AFtsIdx* ix){
    if (!ix) return 0;
    return fts_fst_bound(ix);
}

u64 a_fts_fst_merges(AFtsIdx* ix){
    if (!ix) return 0;
    return ix->fst_merges;
}

/* =====================================================================
 * FUZZY (item 25): the Levenshtein automaton as a position-set NFA,
 * intersected with the FST DAG (Daciuk/Mihov-style traversal).
 * State = set of (pattern position i, edits e) pairs, packed as bit
 * (e * 65 + i) in four u64 words (pattern <= 64 bytes, D <= 2). The
 * walk prunes: an empty state cuts the subtree (the 100x index
 * pruning — only FST paths that can still match are visited), the
 * depth caps at m + D, and a (node, state) visited set keeps shared
 * suffix subgraphs from re-expanding. Accept: position m reachable
 * with e <= D. The distance is the minimal accepting e.
 * ===================================================================== */

#define FTS_LEV_MAXPAT 64u
#define FTS_LEV_MAXD   2u

typedef struct FLev {
    const char* pat;
    u32 m;
    u32 D;
    /* per-byte match masks: bit (i+1) set when pattern[i] == byte
     * (position 64 lives in hi bit 0; positions 0..63 in lo) */
    u64 cm_lo[256];
    u64 cm_hi[256];
} FLev;

/* bit-parallel Levenshtein NFA state: row e holds the pattern positions
 * reachable after the consumed term prefix with exactly e edits.
 * Position i (0..m, m <= 64) is bit i of lo (i<64) or bit 0 of hi
 * (i==64). Rows are kept epsilon-closed (deleting pattern chars). */
typedef struct FLevState {
    u64 lo[FTS_LEV_MAXD + 1];
    u64 hi[FTS_LEV_MAXD + 1];
} FLevState;

static inline void lev_shl(u64 lo, u64 hi, u64* olo, u64* ohi){
    *olo = lo << 1;
    *ohi = (hi << 1) | (lo >> 63);
}
static inline int lev_empty(const FLevState* s, u32 D){
    for (u32 e = 0; e <= D; e++)
        if (s->lo[e] | s->hi[e]) return 0;
    return 1;
}
static inline int lev_get(const FLevState* s, u32 e, u32 i){
    return i < 64 ? (int)((s->lo[e] >> i) & 1) : (int)(s->hi[e] & 1);
}

/* one NFA step on input byte c; the state is epsilon-closed on entry
 * and exit. Match advances the pattern; substitution/deletion-epsilon
 * and insertion (an extra term char) spend one edit; the closure pass
 * deletes remaining pattern chars (the trailing-delete class the 2^20
 * differential caught: pattern w260abc vs term w0260ab). */
static FLevState lev_step(const FLev* L, const FLevState* s, u8 c){
    FLevState n;
    if (L->m < 64){
        /* the common path: all positions fit one u64 per edit row */
        n.lo[0] = n.lo[1] = n.lo[2] = 0;
        n.hi[0] = n.hi[1] = n.hi[2] = 0;
        u64 clo = L->cm_lo[c];
        for (u32 e = 0; e <= L->D; e++){
            u64 slo = s->lo[e];
            if (!slo) continue;
            u64 mlo = slo << 1;
            n.lo[e] |= mlo & clo;              /* match */
            if (e < L->D)
                n.lo[e + 1] |= mlo | slo;      /* sub/delete-eps + insert */
        }
        for (u32 e = 0; e < L->D; e++)         /* epsilon closure */
            n.lo[e + 1] |= n.lo[e] << 1;
        return n;
    }
    memset(&n, 0, sizeof n);
    u64 clo = L->cm_lo[c], chi = L->cm_hi[c];
    for (u32 e = 0; e <= L->D; e++){
        u64 slo = s->lo[e], shi = s->hi[e];
        if (!(slo | shi)) continue;
        u64 mlo, mhi;
        lev_shl(slo, shi, &mlo, &mhi);
        n.lo[e] |= mlo & clo;                  /* match */
        n.hi[e] |= mhi & chi;
        if (e < L->D){
            n.lo[e + 1] |= mlo | slo;          /* substitution/delete-eps + insertion */
            n.hi[e + 1] |= mhi | shi;
        }
    }
    for (u32 e = 0; e < L->D; e++){             /* epsilon closure */
        u64 mlo, mhi;
        lev_shl(n.lo[e], n.hi[e], &mlo, &mhi);
        n.lo[e + 1] |= mlo;
        n.hi[e + 1] |= mhi;
    }
    return n;
}

/* minimal edit distance at an accepting final node (or D+1) */
static u32 lev_accept(const FLev* L, const FLevState* s){
    for (u32 e = 0; e <= L->D; e++)
        if (lev_get(s, e, L->m)) return e;
    return FTS_LEV_MAXD + 1;
}

/* scalar edit distance for the pending tail + the SD verifier */
static u32 fts_editdist(const char* a, u32 al, const char* b, u32 bl){
    if (al > FTS_LEV_MAXPAT || bl > FTS_LEV_MAXPAT)
        return FTS_LEV_MAXD + 1;
    u32 prev[FTS_LEV_MAXPAT + 1], cur[FTS_LEV_MAXPAT + 1];
    for (u32 j = 0; j <= bl; j++) prev[j] = j;
    for (u32 i = 1; i <= al; i++){
        cur[0] = i;
        for (u32 j = 1; j <= bl; j++){
            u32 cost = (u8)a[i - 1] == (u8)b[j - 1] ? 0 : 1;
            u32 x = prev[j] + 1;
            u32 y = cur[j - 1] + 1;
            u32 z = prev[j - 1] + cost;
            cur[j] = x < y ? (x < z ? x : z) : (y < z ? y : z);
        }
        memcpy(prev, cur, (size_t)(bl + 1) * sizeof *cur);
    }
    return prev[bl];
}

static void fts_lev_walk(const AFtsIdx* ix, const FFst* f, const FLev* L,
                         char* path, AFtsTermFn fn, void* ctx,
                         int* stopped, int* oom){
    typedef struct LEnt { u32 node; u32 len; u8 by; FLevState st; } LEnt;
    /* heap stack: depth-bounded by (m + D) x branching; the exact cap
     * for this pattern is (m + D) * 255 + 2 siblings (each pop pushes
     * at most 256 children and consumes one slot). No visited set:
     * emitted terms carry the path bytes, so two prefixes reaching the
     * same minimized suffix node are distinct terms and both must
     * emit; a (node,state) skip would silently drop them. */
    u32 maxdepth = L->m + L->D;
    u32 cap = maxdepth * 256u + 2u;
    u32 cap0 = 512u < cap ? 512u : cap;
    LEnt* stk = (LEnt*)malloc((size_t)cap0 * sizeof *stk);
    if (!stk){ *oom = 1; return; }
    u32 capcur = cap0;
    FLevState s0;
    memset(&s0, 0, sizeof s0);
    /* root is epsilon-closed: deleting the first e pattern chars costs e
     * edits with no input (D <= 2 -> positions 0..D in rows 0..D) */
    for (u32 e = 0; e <= L->D; e++)
        if (e < 64) s0.lo[e] |= 1ull << e;
        else s0.hi[e] |= 1ull;
    u32 sp = 0;
    stk[sp].node = 0;
    stk[sp].len = 0;
    stk[sp].by = 0;
    stk[sp].st = s0;
    sp++;
    while (sp){
        sp--;
        u32 node = stk[sp].node, l = stk[sp].len;
        FLevState st = stk[sp].st;
        if (l) path[l - 1] = (char)stk[sp].by;
        if (lev_empty(&st, L->D)) continue;
        if (fst_final(f, node)){
            u32 d = lev_accept(L, &st);
            if (d <= L->D){
                u32 g1 = fst_ford(f, node);
                if (g1 && g1 - 1 < ix->gordcap && ix->bygord[g1 - 1]){
                    path[l] = 0;
                    if (fn(ctx, path, l, g1 - 1) != 0){ *stopped = 1; break; }
                }
            }
        }
        if (l >= maxdepth) continue;          /* the depth cap */
        u32 lo = fst_as(f, node), hi = fst_as(f, node + 1);
        for (u32 a = hi; a > lo; a--){
            u8 by = fst_ab(f, a - 1);
            FLevState ns = lev_step(L, &st, by);
            if (lev_empty(&ns, L->D)) continue;  /* the 100x pruning */
            if (sp == capcur && capcur < cap){
                u32 nc = capcur * 2;
                if (nc > cap) nc = cap;
                LEnt* ns2 = (LEnt*)realloc(stk, (size_t)nc * sizeof *ns2);
                if (!ns2){ free(stk); *oom = 1; return; }
                stk = ns2;
                capcur = nc;
            }
            if (sp < capcur){
                stk[sp].node = fst_at(f, a - 1);
                stk[sp].len = l + 1;
                stk[sp].by = by;
                stk[sp].st = ns;
                sp++;
            }
        }
    }
    free(stk);
}

/* ---- the symmetric-delete precompute (SymSpell-class), feeding the
 * error suggester: d1-deletes of the TOP-DF terms into a variant map.
 * Bounded by the memory law: at 1M terms the full-vocabulary precompute
 * would be ~7M variants (~100+ MB); the suggester's realistic service
 * class is the frequent vocabulary, so the index covers the top
 * A_FTS_SD_TERMS by document frequency, built lazily on the first
 * suggest call and rebuilt when the live term set moves. Rare-term
 * typos fall through to the automaton walk (a_fts_suggest unions
 * both, deduped). */

#define A_FTS_SD_TERMS 8192u

static void fts_sd_free(AFtsIdx* ix){
    a_hmap_free(ix->sd_map);
    free(ix->sd_chain);
    ix->sd_map = NULL;
    ix->sd_chain = NULL;
    ix->sd_chn = ix->sd_chcap = 0;
    ix->sd_epoch = 0;
}

static u64 fts_sd_hash(const char* t, u32 n){
    return fts_term_hash(t, n);
}

/* chain: (gord, next) pairs in an arena; map: variant hash -> chain idx+1 */
static void fts_sd_add(AFtsIdx* ix, const char* t, u32 n, u32 gord){
    char buf[A_FTS_MAX_TERM_BYTES + 1];
    for (u32 i = 0; i < n; i++){
        u32 k = 0;
        for (u32 j = 0; j < n; j++)
            if (j != i) buf[k++] = t[j];
        u64 h = fts_sd_hash(buf, n - 1);
        if (ix->sd_chn == ix->sd_chcap){
            u32 nc = ix->sd_chcap ? ix->sd_chcap * 2 : 4096;
            u32* nc2 = (u32*)realloc(ix->sd_chain,
                                     (size_t)nc * 2 * sizeof *nc2);
            if (!nc2) return;               /* advisory: fewer variants */
            ix->sd_chain = nc2;
            ix->sd_chcap = nc;
        }
        ix->sd_chain[ix->sd_chn * 2] = gord;
        ix->sd_chain[ix->sd_chn * 2 + 1] = 0;
        u64 v = 0;
        if (a_hmap_get(ix->sd_map, h, &v) == A_OK){
            ix->sd_chain[ix->sd_chn * 2 + 1] = (u32)v;
        }
        if (a_hmap_put(ix->sd_map, h,
                       (u64)ix->sd_chn + 1) != A_OK){
            return;                        /* map full: skip variant */
        }
        ix->sd_chn++;
    }
}

static void fts_sd_build(AFtsIdx* ix){
    fts_sd_free(ix);
    ix->sd_map = a_hmap_new(64 * 1024);
    if (!ix->sd_map) return;
    /* top-df selection: a bounded min-heap of A_FTS_SD_TERMS */
    u32 heap_n = 0;
    u32* heap_g = (u32*)malloc((size_t)A_FTS_SD_TERMS * sizeof *heap_g);
    u64* heap_df = (u64*)malloc((size_t)A_FTS_SD_TERMS * sizeof *heap_df);
    if (!heap_g || !heap_df){ free(heap_g); free(heap_df); return; }
    for (u32 g = 0; g < ix->term_next; g++){
        FTerm* t = g < ix->gordcap ? ix->bygord[g] : NULL;
        if (!t || t->npost == 0) continue;
        if (heap_n < A_FTS_SD_TERMS){
            heap_g[heap_n] = g;
            heap_df[heap_n] = t->npost;
            u32 i = heap_n++;
            while (i){
                u32 p = (i - 1) / 2;
                if (heap_df[p] <= heap_df[i]) break;
                u32 tg = heap_g[p]; heap_g[p] = heap_g[i]; heap_g[i] = tg;
                u64 td = heap_df[p]; heap_df[p] = heap_df[i]; heap_df[i] = td;
                i = p;
            }
        } else if (t->npost > heap_df[0]){
            heap_g[0] = g;
            heap_df[0] = t->npost;
            u32 i = 0;
            for (;;){
                u32 l = 2 * i + 1, r = 2 * i + 2, w = i;
                if (l < heap_n && heap_df[l] < heap_df[w]) w = l;
                if (r < heap_n && heap_df[r] < heap_df[w]) w = r;
                if (w == i) break;
                u32 tg = heap_g[w]; heap_g[w] = heap_g[i]; heap_g[i] = tg;
                u64 td = heap_df[w]; heap_df[w] = heap_df[i]; heap_df[i] = td;
                i = w;
            }
        }
    }
    for (u32 i = 0; i < heap_n; i++){
        FTerm* t = ix->bygord[heap_g[i]];
        if (t) fts_sd_add(ix, t->term, t->tlen, t->gord);
    }
    free(heap_g);
    free(heap_df);
    ix->sd_epoch = (u64)ix->tcount;
}

typedef struct FSugWrap {
    AFtsTermFn fn;
    void* ctx;
    AHMap* seen;
    int stopped;
} FSugWrap;

static int fts_sug_cb(void* vctx, const char* term, u32 len, u64 gord){
    FSugWrap* w = (FSugWrap*)vctx;
    if (a_hmap_put(w->seen, gord, 1) != A_OK)
        return 0;                       /* already emitted */
    if (w->fn(w->ctx, term, len, gord) != 0){
        w->stopped = 1;
        return 1;
    }
    return 0;
}

int a_fts_suggest(AFtsIdx* ix, const char* term, AFtsTermFn fn, void* ctx){
    if (!ix || !fn || !term) return A_ERR_IO;
    u32 tl = (u32)strlen(term);
    if (tl > FTS_LEV_MAXPAT) return A_ERR_TOOBIG;
    char folded[FTS_LEV_MAXPAT + 1];
    for (u32 i = 0; i < tl; i++){
        char c = term[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        folded[i] = c;
    }
    folded[tl] = 0;
    if (ix->sd_epoch != (u64)ix->tcount) fts_sd_build(ix);
    /* emitted-set for the union dedup (bounded by candidate count) */
    AHMap* seen = a_hmap_new(64);
    if (!seen) return A_ERR_NOMEM;
    int stopped = 0;
    /* the SD fast path: the exact term first, then each d1-delete's
     * chain (distance-verified — the SD index only nominates) */
    if (ix->sd_map){
        {
            FTerm* t = fts_term_find(ix, folded, tl);
            if (t && a_hmap_put(seen, t->gord, 1) == A_OK){
                if (fn(ctx, t->term, t->tlen, t->gord) != 0){
                    stopped = 1;
                    goto out;
                }
            }
        }
        for (u32 i = 0; i < tl && !stopped; i++){
            char buf[FTS_LEV_MAXPAT + 1];
            u32 k = 0;
            for (u32 j = 0; j < tl; j++)
                if (j != i) buf[k++] = folded[j];
            u64 hv = fts_sd_hash(buf, tl - 1);
            u64 chain = 0;
            if (a_hmap_get(ix->sd_map, hv, &chain) != A_OK) continue;
            u32 ci = (u32)chain;
            while (ci && !stopped){
                u32 gord = ix->sd_chain[(ci - 1) * 2];
                u32 next = ix->sd_chain[(ci - 1) * 2 + 1];
                FTerm* t = gord < ix->gordcap ? ix->bygord[gord] : NULL;
                if (t && fts_editdist(folded, tl, t->term, t->tlen) <= 2 &&
                    a_hmap_put(seen, gord, 1) == A_OK){
                    if (fn(ctx, t->term, t->tlen, gord) != 0){
                        stopped = 1;
                        break;
                    }
                }
                ci = next;
            }
        }
    }
    /* the automaton: full-vocabulary coverage (terms outside the SD cap
     * and distances the SD chains missed); the seen-set dedups */
    if (!stopped){
        FSugWrap sc;
        sc.fn = fn;
        sc.ctx = ctx;
        sc.seen = seen;
        sc.stopped = 0;
        (void)a_fts_fuzzy(ix, folded, FTS_LEV_MAXD, fts_sug_cb, &sc);
        stopped = sc.stopped;
    }
out:
    a_hmap_free(seen);
    return A_OK;
}

int a_fts_fuzzy(AFtsIdx* ix, const char* term, u32 max_edits,
                AFtsTermFn fn, void* ctx){
    if (!ix || !fn) return A_ERR_IO;
    if (!term) return A_ERR_CORRUPT;
    u32 tl = (u32)strlen(term);
    if (tl > FTS_LEV_MAXPAT) return A_ERR_TOOBIG;
    if (max_edits > FTS_LEV_MAXD) max_edits = FTS_LEV_MAXD;
    char folded[FTS_LEV_MAXPAT + 1];
    for (u32 i = 0; i < tl; i++){
        char c = term[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        folded[i] = c;
    }
    folded[tl] = 0;
    FLev L;
    L.pat = folded;
    L.m = tl;
    L.D = max_edits;
    memset(L.cm_lo, 0, sizeof L.cm_lo);
    memset(L.cm_hi, 0, sizeof L.cm_hi);
    for (u32 i = 0; i < tl; i++){
        u8 b = (u8)folded[i];
        u32 pos = i + 1;
        if (pos < 64) L.cm_lo[b] |= 1ull << pos;
        else L.cm_hi[b] |= 1ull;
    }
    int stopped = 0, oom = 0;
    char path[A_FTS_MAX_TERM_BYTES + 1];
    if (ix->fst.live)
        fts_lev_walk(ix, &ix->fst, &L, path, fn, ctx, &stopped, &oom);
    if (oom) return A_ERR_NOMEM;
    /* the pending tail: brute force (bounded, and exact) */
    if (!stopped){
        for (u32 i = 0; i < ix->npend && !stopped; i++){
            FTerm* t = ix->pend[i];
            if (!ix->bygord[t->gord]) continue;
            if (fts_editdist(folded, L.m, t->term, t->tlen) <= L.D){
                if (fn(ctx, t->term, t->tlen, t->gord) != 0) stopped = 1;
            }
        }
    }
    return A_OK;
}

/* ------------------------------ load (open) ------------------------------ */

typedef struct FLoad { AFtsIdx* ix; int rc; } FLoad;

/* ---- v1 row detection: any 0xF1/0xF2/0xF3 row refuses the open ---- */
static int fts_v1_seen(void* ctx, u64 k, u64 v){
    (void)k; (void)v;
    *(int*)ctx = 1;
    return 1;                               /* stop the scan */
}

static int fts_v1_probe(AFtsIdx* ix){
    int seen = 0;
    for (u32 sub = 0xF1; sub <= 0xF3 && !seen; sub++){
        u64 lo = A_CAT_BAND | ((u64)sub << 48) | (ix->table_id << 38);
        int rc = a_db_scan(ix->db, lo, lo | ((1ull << 38) - 1), 0,
                           fts_v1_seen, &seen);
        if (rc != A_OK) return rc;
    }
    return seen ? A_ERR_CORRUPT : A_OK;
}

/* ---- term rows: contiguous per gord ---- */
typedef struct FTermAcc {
    FLoad* L;
    u32    curg;
    int    have;
    u64    lanes[A_FTS_MAX_TERM_BYTES / 8 + 2];
} FTermAcc;

static void fts_load_term_flush(FTermAcc* a){
    if (!a->have) return;
    AFtsIdx* ix = a->L->ix;
    u32 tlen = (u32)(a->lanes[0] & 0xFFFFull);
    if (tlen == 0 || tlen > A_FTS_MAX_TERM_BYTES || a->curg >= A_FTS_GORD_MAX){
        a->L->rc = A_ERR_CORRUPT;
        goto out;
    }
    {
        char term[A_FTS_MAX_TERM_BYTES + 1];
        memset(term, 0, sizeof term);
        for (u32 i = 0; i < tlen; i++)
            term[i] = (char)((a->lanes[1 + i / 8] >> (8 * (i % 8))) & 0xFF);
        if (fts_term_find(ix, term, tlen)){
            a->L->rc = A_ERR_CORRUPT;       /* duplicate term rows */
            goto out;
        }
        if (fts_gord_grow(ix, a->curg + 1) != A_OK){
            a->L->rc = A_ERR_NOMEM;
            goto out;
        }
        FTerm* e = (FTerm*)calloc(1, sizeof *e);
        if (!e){ a->L->rc = A_ERR_NOMEM; goto out; }
        e->tlen = tlen;
        memcpy(e->term, term, tlen);
        e->gord = a->curg;
        if ((u64)a->curg + 1 > ix->term_next) ix->term_next = a->curg + 1;
        if ((ix->tcount + 1) * 4 > (ix->tmask + 1) * 3 &&
            fts_term_grow(ix) != A_OK){
            free(e);
            a->L->rc = A_ERR_NOMEM;
            goto out;
        }
        u64 h = fts_term_hash(e->term, e->tlen);
        e->next = ix->tb[h & ix->tmask];
        ix->tb[h & ix->tmask] = e;
        ix->tcount++;
        ix->bygord[e->gord] = e;
    }
out:
    a->have = 0;
}

static int fts_load_term_row(void* ctx, u64 k, u64 v){
    FTermAcc* a = (FTermAcc*)ctx;
    u32 gord = (u32)((k >> 17) & 0x1FFFFFull);
    u32 lane = (u32)(k & 0x1FFFF);
    if (lane >= A_FTS_MAX_TERM_BYTES / 8 + 2){
        a->L->rc = A_ERR_CORRUPT;
        return 1;
    }
    if (lane == 0 && a->have && a->curg == gord){
        a->L->rc = A_ERR_CORRUPT;           /* two headers at one gord */
        return 1;
    }
    if (!a->have || a->curg != gord){
        fts_load_term_flush(a);
        a->curg = gord;
        a->have = 1;
    }
    a->lanes[lane] = v;
    return 0;
}

/* ---- FST rows: accumulate the byte stream ---- */
typedef struct FFstAcc {
    FLoad* L;
    u8*    buf;
    u64    cap, len;
    u32    maxseq;
} FFstAcc;

static int fts_load_fst_row(void* ctx, u64 k, u64 v){
    FFstAcc* a = (FFstAcc*)ctx;
    /* seq is the payload's low 38 bits (kpost-style table/selector
     * masking); the alpha of this loader masked the selector+table
     * bits too and read every persisted row as an absurd seq */
    u64 seq = k & 0x3fffffffffull   /* 2^38 - 1: the seq payload bits */;   /* 2^38 - 1: the seq payload bits */
    if (seq >= A_FTS_DOC_ROW_MAX / 8 * 64){  /* absurd FST: corrupt */
        a->L->rc = A_ERR_CORRUPT;
        return 1;
    }
    if ((seq + 1) * 8 > a->cap){
        u64 nc = a->cap ? a->cap * 2 : 4096;
        while (nc < (seq + 1) * 8) nc *= 2;
        u8* nb = (u8*)realloc(a->buf, (size_t)nc);
        if (!nb){ a->L->rc = A_ERR_NOMEM; return 1; }
        a->buf = nb;
        a->cap = nc;
    }
    a_put_le64(a->buf + seq * 8, v);
    if (seq * 8 + 8 > a->len) a->len = seq * 8 + 8;
    if ((u32)seq + 1 > a->maxseq) a->maxseq = (u32)seq + 1;
    return 0;
}

/* ---- doc rows: contiguous per doc, byte stream per doc ---- */
typedef struct FDocAcc {
    FLoad* L;
    u64    curdoc;
    int    have;
    u8*    buf;
    u64    cap, len;
} FDocAcc;

static void fts_load_doc_flush(FDocAcc* a){
    if (!a->have) return;
    AFtsIdx* ix = a->L->ix;
    do {
        if (a->len < 8){ a->L->rc = A_ERR_CORRUPT; break; }
        u64 hdr = a_get_le64(a->buf);
        u64 dlen = hdr >> 48;
        u32 nterms = (u32)((hdr >> 28) & 0xFFFFFull);
        u32 posbytes = (u32)(hdr & 0xFFFFFFFull);
        if (dlen > A_FTS_LEN_MAX){ a->L->rc = A_ERR_CORRUPT; break; }
        u64 body = 8 + 8ull * nterms + posbytes;
        u32 lanes_calc = 1 + nterms + (posbytes + 7) / 8;
        if (nterms >= A_FTS_DOC_LANES || a->len / 8 != lanes_calc ||
            a->len < body){
            a->L->rc = A_ERR_CORRUPT;
            break;
        }
        if (fts_doc_slot(ix, a->curdoc, dlen) != A_OK){
            a->L->rc = A_ERR_NOMEM;
            break;
        }
        FDoc* d = &ix->docs[ix->ndocs - 1];
        d->nterms = nterms;
        d->entscap = nterms ? nterms : 0;
        if (nterms){
            d->ents = (u64*)malloc((size_t)nterms * sizeof *d->ents);
            if (!d->ents){ a->L->rc = A_ERR_NOMEM; break; }
            memcpy(d->ents, a->buf + 8, (size_t)nterms * 8);
            /* entries arrive in first-seen order (not gord order — a
             * doc reusing existing terms sees whatever gor ds its terms
             * already hold); positions stay on disk, phrase reads fetch
             * them */
            for (u32 i = 0; i < nterms; i++){
                if (ENT_GORD(d->ents[i]) >= A_FTS_GORD_MAX ||
                    ENT_WTF(d->ents[i]) > A_FTS_TF_MAX){
                    a->L->rc = A_ERR_CORRUPT;
                    break;
                }
            }
            if (a->L->rc != A_OK) break;
        }
        ix->n_docs++;
        ix->sum_len += dlen;
    } while (0);
    a->have = 0;
    a->len = 0;
}

static int fts_load_doc_row(void* ctx, u64 k, u64 v){
    FDocAcc* a = (FDocAcc*)ctx;
    u64 doc = (k >> 17) & 0x1FFFFFull;
    u32 lane = (u32)(k & 0x1FFFF);
    if (lane >= A_FTS_DOC_LANES){ a->L->rc = A_ERR_CORRUPT; return 1; }
    if (!a->have || a->curdoc != doc){
        fts_load_doc_flush(a);
        a->curdoc = doc;
        a->have = 1;
    }
    if ((u64)(lane + 1) * 8 > a->cap){
        u64 nc = a->cap ? a->cap * 2 : 4096;
        while (nc < (u64)(lane + 1) * 8) nc *= 2;
        u8* nb = (u8*)realloc(a->buf, (size_t)nc);
        if (!nb){ a->L->rc = A_ERR_NOMEM; return 1; }
        a->buf = nb;
        a->cap = nc;
    }
    a_put_le64(a->buf + (u64)lane * 8, v);
    if ((u64)(lane + 1) * 8 > a->len) a->len = (u64)(lane + 1) * 8;
    return 0;
}

/* ---- posting rows per term ---- */
typedef struct FPostAcc {
    FLoad* L;
    FTerm* t;
    u32    curgord;
    u32    curblk;
    int    have;
    u8     buf[A_FTS_BLOCK_BYTES_MAX];
    u32    nchunk;
} FPostAcc;

static void fts_load_post_flush(FPostAcc* a){
    if (!a->have) return;
    u32 nd = a->buf[0];
    if (nd == 0 || nd > A_FTS_BLOCK_DOCS || a->buf[7] != A_FTS_BLK_FMT){
        a->L->rc = A_ERR_CORRUPT;
        a->have = 0;
        return;
    }
    u32 gc = a->buf[6];
    if (gc != fts_sv_ctrl_bytes(nd)){
        a->L->rc = A_ERR_CORRUPT;
        a->have = 0;
        return;
    }
    u32 nbytes = 8 + gc + nd + gc +
                 fts_sv_datalen(a->buf + 8 + gc + nd, nd);
    if (nbytes > a->nchunk * 8 || nbytes > sizeof a->buf){
        a->L->rc = A_ERR_CORRUPT;
        a->have = 0;
        return;
    }
    FTerm* t = a->t;
    if (t->nblk == t->blkcap){
        u32 nc = t->blkcap ? t->blkcap * 2 : 8;
        FBlk* nb = (FBlk*)realloc(t->blks, (size_t)nc * sizeof *nb);
        if (!nb){ a->L->rc = A_ERR_NOMEM; a->have = 0; return; }
        t->blks = nb;
        t->blkcap = nc;
    }
    FBlk* b = &t->blks[t->nblk++];
    b->block_idx = a->curblk;
    b->nbytes = nbytes;
    b->bytes = (u8*)malloc(nbytes);
    if (!b->bytes){ a->L->rc = A_ERR_NOMEM; a->have = 0; return; }
    memcpy(b->bytes, a->buf, nbytes);
    t->npost += nd;
    a->have = 0;
    a->nchunk = 0;
}

static int fts_load_post_row(void* ctx, u64 k, u64 v){
    FPostAcc* a = (FPostAcc*)ctx;
    AFtsIdx* ix = a->L->ix;
    u32 sub = (u32)((k >> 48) & 0xFFu);   /* band occupies bits 56..63 */
    if (sub < A_FTS_SUB_POST){ a->L->rc = A_ERR_CORRUPT; return 1; }
    u32 gord = ((sub - A_FTS_SUB_POST) << 18) |
               (u32)((k >> 20) & 0x3FFFFu);
    if (gord != a->curgord){
        if (a->have) fts_load_post_flush(a);
        a->curgord = gord;
        a->t = gord < ix->gordcap ? ix->bygord[gord] : NULL;
        a->have = 0;
        a->nchunk = 0;
        a->curblk = 0xFFFFFFFFu;
    }
    if (!a->t) return 0;                    /* retired gord: stale rows */
    u32 blk = (u32)((k >> 6) & 0x3FFFu);
    u32 chunk = (u32)(k & 0x3F);
    if (chunk >= A_FTS_BLOCK_CHUNKS_MAX){ a->L->rc = A_ERR_CORRUPT; return 1; }
    if (!a->have || a->curblk != blk){
        if (a->have) fts_load_post_flush(a);
        a->curblk = blk;
        a->have = 1;
    }
    u32 off = chunk * 8;
    for (u32 j = 0; j < 8; j++) a->buf[off + j] = (u8)(v >> (8 * j));
    if (chunk + 1 > a->nchunk) a->nchunk = chunk + 1;
    return 0;
}

/* open-time recovery: replay the v2 bands into memory. The term rows
 * are the dictionary's source of truth; the FST rows load if fresh
 * (magic+fmt+crc+epoch) and are rebuilt otherwise. Doc rows rebuild the
 * doc table (entries; positions stay on disk — phrase reads fetch
 * them). Postings load per live gord. */
static int fts_load(AFtsIdx* ix){
    u64 t = ix->table_id;
    FLoad L = { ix, A_OK };
    int rc;

    /* format law: the v2 tag rides the first put; a table with v1 rows
     * refuses loudly (A34: re-index through backup/restore) */
    u64 v = 0;
    if (a_db_get(ix->db, fts_kmeta(t, A_FTS_TAG_FMT), &v, 0) == A_OK &&
        v != A_FTS_FMT_V2)
        return A_ERR_CORRUPT;
    rc = fts_v1_probe(ix);
    if (rc != A_OK) return rc;

    if (a_db_get(ix->db, fts_kmeta(t, A_FTS_TAG_GNEXT), &v, 0) == A_OK &&
        v > ix->term_next && v <= A_FTS_GORD_MAX)
        ix->term_next = (u32)v;

    /* fields (item 27 surface, loaded from day one so the doc-row
     * format is fixed): default single field, weight 1.0 */
    ix->nfields = 1;
    ix->wgt[0] = 1.0;
    if (a_db_get(ix->db, fts_kmeta(t, A_FTS_TAG_NFLD), &v, 0) == A_OK &&
        v >= 1 && v <= A_FTS_MAX_FIELDS){
        ix->nfields = (u32)v;
        for (u32 f = 0; f < ix->nfields; f++){
            u64 wv = 0;
            if (a_db_get(ix->db, fts_kmeta(t, A_FTS_TAG_WGT + f), &wv, 0)
                    == A_OK){
                f32 wf;
                memcpy(&wf, &wv, sizeof wf);
                ix->wgt[f] = (double)wf;
            } else {
                ix->wgt[f] = f ? 0.0 : 1.0;
            }
        }
    }

    /* term rows */
    {
        FTermAcc ta;
        memset(&ta, 0, sizeof ta);
        ta.L = &L;
        u64 lo = A_CAT_BAND | ((u64)A_FTS_SUB_TERM << 48) | (t << 38);
        rc = a_db_scan(ix->db, lo, lo | ((1ull << 38) - 1), 0,
                       fts_load_term_row, &ta);
        fts_load_term_flush(&ta);
        if (rc != A_OK) return rc;
        if (L.rc != A_OK) return L.rc;
    }

    /* FST rows: load if fresh, else build from the live set */
    {
        FFstAcc fa;
        memset(&fa, 0, sizeof fa);
        fa.L = &L;
        u64 lo = A_CAT_BAND | ((u64)A_FTS_SUB_FST << 48) | (t << 38);
        rc = a_db_scan(ix->db, lo, lo | ((1ull << 38) - 1), 0,
                       fts_load_fst_row, &fa);
        if (rc != A_OK){ free(fa.buf); return rc; }
        if (L.rc != A_OK){ free(fa.buf); return L.rc; }
        int loaded = 0;
        if (fa.len >= 32){
            FFst f;
            if (fts_fst_parse(&f, fa.buf, fa.len) == A_OK &&
                f.epoch == (u64)ix->tcount){
                free(ix->fst.buf);
                ix->fst = f;
                loaded = 1;
            }
        }
        /* the rows on disk count for deletion even when the parse was
         * rejected as stale/torn — otherwise the next persist would
         * leave a shorter FST's tail rows behind and poison every
         * later load's crc */
        ix->fst_nrow_prev = fa.maxseq;
        if (!loaded){
            free(fa.buf);
            rc = fts_fst_build(ix);
            if (rc != A_OK) return rc;
        }
    }

    /* doc rows */
    {
        FDocAcc da;
        memset(&da, 0, sizeof da);
        da.L = &L;
        u64 lo = A_CAT_BAND | ((u64)A_FTS_SUB_DOC << 48) | (t << 38);
        rc = a_db_scan(ix->db, lo, lo | ((1ull << 38) - 1), 0,
                       fts_load_doc_row, &da);
        fts_load_doc_flush(&da);
        free(da.buf);
        if (rc != A_OK) return rc;
        if (L.rc != A_OK) return L.rc;
    }

    /* postings: ONE ordered scan per post sub-band (0xF8..0xFF cover
     * gord:21 in 2^18 chunks) instead of one scan per live gord — at
     * 2^20 terms that is 8 range scans instead of 1,048,576 (the open
     * path's old O(terms x log rows) wall). Rows arrive ascending by
     * (gord, block_idx, chunk), so the accumulator flushes on gord and
     * block boundaries; retired gords skip their stale rows. */
    {
        u32 nsub = ix->term_next ? (((ix->term_next - 1) >> 18) + 1) : 0;
        for (u32 s = 0; s < nsub; s++){
            u32 sub = A_FTS_SUB_POST | s;
            u64 lo = A_CAT_BAND | ((u64)sub << 48) | (t << 38);
            FPostAcc pa;
            memset(&pa, 0, sizeof pa);
            pa.L = &L;
            pa.curgord = 0xFFFFFFFFu;
            rc = a_db_scan(ix->db, lo, lo | ((1ull << 38) - 1), 0,
                           fts_load_post_row, &pa);
            fts_load_post_flush(&pa);
            if (rc != A_OK) return rc;
            if (L.rc != A_OK) return L.rc;
        }
    }
    return A_OK;
}

/* ------------------------------ put-path term collector ------------------------------ */

#define FTS_TB (A_FTS_MAX_TERM_BYTES + 1)

typedef struct FCol {
    char (*base)[FTS_TB];
    u32* tlen;
    u32* tf;             /* per entry x field: tf[e * nfields + f] */
    u32* pos2ent;        /* token index -> entry index (positions ARE the
                          * token indexes; entry streams derive in a
                          * post-pass, keeping the collector streaming) */
    u8*  tokfield;       /* token index -> field (phrase adjacency stops
                          * at field boundaries) */
    u32  nfields;
    u32  curfield;       /* the field currently being tokenized */
    u64  tokper[A_FTS_MAX_FIELDS];       /* tokens per field */
    u32  n, cap, tokcap;
    u64  ntok;                           /* raw token count = doc len */
    AHMap* hm;                           /* term hash -> entry index+1 */
    int   nomem;
} FCol;

static int fts_col_grow(FCol* c){
    if (c->n < c->cap) return A_OK;
    u32 nc = c->cap ? c->cap * 2 : 64;
    char (*nb)[FTS_TB] = (char(*)[FTS_TB])realloc(c->base, (size_t)nc * FTS_TB);
    if (!nb) return A_ERR_NOMEM;
    c->base = nb;
    u32* tl = (u32*)realloc(c->tlen, (size_t)nc * sizeof *tl);
    if (!tl) return A_ERR_NOMEM;
    c->tlen = tl;
    u32* tv = (u32*)realloc(c->tf,
                            (size_t)nc * c->nfields * sizeof *tv);
    if (!tv) return A_ERR_NOMEM;
    c->tf = tv;
    c->cap = nc;
    return A_OK;
}

static int fts_tok_grow(FCol* c, u32 need){
    if (need <= c->tokcap) return A_OK;
    u32 nc = c->tokcap ? c->tokcap * 2 : 256;
    while (nc < need) nc *= 2;
    u32* np = (u32*)realloc(c->pos2ent, (size_t)nc * sizeof *np);
    if (!np) return A_ERR_NOMEM;
    c->pos2ent = np;
    u8* nf = (u8*)realloc(c->tokfield, (size_t)nc * sizeof *nf);
    if (!nf) return A_ERR_NOMEM;
    c->tokfield = nf;
    c->tokcap = nc;
    return A_OK;
}

static void fts_col_free(FCol* c){
    free(c->base);
    free(c->tlen);
    free(c->tf);
    free(c->pos2ent);
    free(c->tokfield);
    a_hmap_free(c->hm);
}

/* item 26: the position-stream layout, shared by the preflight and
 * the writer so the budget refusal is EXACT (the load validates the
 * doc-row lane count against this arithmetic). One pass over tokens;
 * gor ds of not-yet-created terms are PREDICTED exactly the way the
 * creator assigns them (existing terms keep theirs, new terms take
 * term_next + creation index in collector order). */
typedef struct FLayout {
    u32* ent_gord;      /* per entry: predicted/real gord */
    u32* posoff;        /* per entry: start in pos[] */
    u32* poslen;        /* per entry: position count */
    u32* pos;           /* ascending token indexes, bucketed by entry */
    u32* tok_gord;      /* per token: the token's term gord */
    u64  total;         /* exact byte count of all streams */
} FLayout;

static void fts_layout_free(FLayout* L){
    free(L->ent_gord);
    free(L->posoff);
    free(L->poslen);
    free(L->pos);
    free(L->tok_gord);
}

static int fts_layout2(AFtsIdx* ix, FCol* c, FDoc* old, FLayout* L){
    memset(L, 0, sizeof *L);
    u32 n = c->n;
    u64 ntok = c->ntok;
    L->ent_gord = (u32*)malloc((size_t)(n ? n : 1) * 4);
    L->posoff = (u32*)calloc(n ? n : 1, 4);
    L->poslen = (u32*)calloc(n ? n : 1, 4);
    L->pos = (u32*)malloc((size_t)(ntok ? ntok : 1) * 4);
    L->tok_gord = (u32*)malloc((size_t)(ntok ? ntok : 1) * 4);
    if (!L->ent_gord || !L->posoff || !L->poslen || !L->pos || !L->tok_gord){
        fts_layout_free(L);
        return A_ERR_NOMEM;
    }
    u32 next_gord = ix->term_next;
    for (u32 e = 0; e < n; e++){
        FTerm* t = fts_term_find(ix, c->base[e], c->tlen[e]);
        u32 gord = 0;
        int fresh = 1;
        if (t){
            gord = t->gord;
            fresh = 0;
            /* DEATH SIMULATION: a term whose ONLY live postings are
             * this doc's dies in the retire step and is re-created
             * with a FRESH gord — the re-put case the naive prediction
             * missed (the pinned gord-verify in the put catches any
             * drift loudly) */
            if (old){
                for (u32 i = 0; i < old->nterms; i++){
                    if (ENT_GORD(old->ents[i]) == t->gord){
                        if (t->npost == ENT_WTF(old->ents[i]))
                            fresh = 1;
                        break;
                    }
                }
            }
        }
        if (fresh) gord = next_gord++;
        L->ent_gord[e] = gord;
    }
    for (u64 i = 0; i < ntok; i++){
        L->tok_gord[i] = L->ent_gord[c->pos2ent[i]];
        L->poslen[c->pos2ent[i]]++;
    }
    {
        u32 run = 0;
        for (u32 e = 0; e < n; e++){
            L->posoff[e] = run;
            run += L->poslen[e];
        }
    }
    {
        u32* fill = (u32*)malloc((size_t)(n ? n : 1) * 4);
        if (!fill){ fts_layout_free(L); return A_ERR_NOMEM; }
        memcpy(fill, L->posoff, (size_t)n * 4);
        for (u64 i = 0; i < ntok; i++)
            L->pos[fill[c->pos2ent[i]]++] = (u32)i;
        free(fill);
    }
    u64 total = 0;
    for (u32 e = 0; e < n; e++){
        for (u32 f = 0; f < c->nfields; f++){
            u32 tf = c->tf[e * c->nfields + f];
            if (tf > A_FTS_TF_MAX) tf = A_FTS_TF_MAX;
            total += fts_vbytes(tf);
        }
        const u32* pp = L->pos + L->posoff[e];
        u32 prev = 0;
        for (u32 j = 0; j < L->poslen[e]; j++){
            total += fts_vbytes(j ? pp[j] - prev : pp[j]);
            prev = pp[j];
        }
        for (u32 j = 0; j < L->poslen[e]; j++){
            u32 p = pp[j];
            u32 nw = (p + 1 < ntok && c->tokfield[p + 1] == c->tokfield[p])
                     ? L->tok_gord[p + 1] : A_FTS_NW_NONE;
            total += fts_vbytes(nw);
        }
    }
    L->total = total;
    return A_OK;
}

/* write the streams (the layout must have been built with the SAME
 * term state the creator left — gor ds real by then, and identical to
 * the prediction) */
static void fts_streams_write(FCol* c, const FLayout* L, u8* out,
                              u32* out_posb){
    u64 off = 0;
    for (u32 e = 0; e < c->n; e++){
        u64 start = off;
        for (u32 f = 0; f < c->nfields; f++){
            u32 tf = c->tf[e * c->nfields + f];
            if (tf > A_FTS_TF_MAX) tf = A_FTS_TF_MAX;
            off += fts_vput(out + off, tf);
        }
        const u32* pp = L->pos + L->posoff[e];
        u32 prev = 0;
        for (u32 j = 0; j < L->poslen[e]; j++){
            off += fts_vput(out + off, j ? pp[j] - prev : pp[j]);
            prev = pp[j];
        }
        for (u32 j = 0; j < L->poslen[e]; j++){
            u32 p = pp[j];
            u32 nw = (p + 1 < c->ntok &&
                      c->tokfield[p + 1] == c->tokfield[p])
                     ? L->tok_gord[p + 1] : A_FTS_NW_NONE;
            off += fts_vput(out + off, nw);
        }
        out_posb[e] = (u32)(off - start);
    }
}

static int fts_put_tok(void* ctx, const char* tok, u32 len){
    FCol* c = (FCol*)ctx;
    char buf[FTS_TB];
    for (u32 i = 0; i < len; i++){
        char ch = tok[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        buf[i] = ch;
    }
    buf[len] = 0;
    u32 ent = 0;
    u64 h = fts_term_hash(buf, len);
    u64 v = 0;
    if (a_hmap_get(c->hm, h, &v) == A_OK){
        u32 i = (u32)(v - 1);
        if (i < c->n && c->tlen[i] == len &&
            memcmp(c->base[i], buf, len) == 0)
            ent = i + 1;
    }
    if (!ent){
        /* hash collision or miss: the linear scan is exact (rare) */
        for (u32 i = 0; i < c->n; i++){
            if (c->tlen[i] == len && memcmp(c->base[i], buf, len) == 0){
                ent = i + 1;
                break;
            }
        }
    }
    if (!ent){
        if (fts_col_grow(c) != A_OK){ c->nomem = 1; return 1; }
        memcpy(c->base[c->n], buf, len + 1);
        c->tlen[c->n] = len;
        for (u32 f = 0; f < c->nfields; f++)
            c->tf[c->n * c->nfields + f] = 0;
        if (a_hmap_put(c->hm, h, (u64)c->n + 1) != A_OK){ c->nomem = 1; return 1; }
        ent = (u32)++c->n;
    }
    u32 slot = (ent - 1) * c->nfields + c->curfield;
    if (c->tf[slot] < A_FTS_TF_MAX) c->tf[slot]++;
    if (fts_tok_grow(c, (u32)c->ntok + 1) != A_OK){ c->nomem = 1; return 1; }
    c->pos2ent[c->ntok] = ent - 1;
    c->tokfield[c->ntok] = (u8)c->curfield;
    c->tokper[c->curfield]++;
    c->ntok++;
    return 0;
}


/* ------------------------------ open / close / count ------------------------------ */

int a_fts_open(ADb* db, ACatalog* cat, u64 table_id, AFtsIdx** out){
    if (out) *out = NULL;
    if (!db || !out) return A_ERR_IO;
    if (table_id == 0 || table_id >= A_FTS_TABLE_MAX) return A_ERR_CORRUPT;

    /* leader-side registration blob (kind A_CAT_META_INDEX, slot 0); a
     * non-leader catalog refuses with A_ERR_BUSY and the index still
     * opens for local reads (registration is the leader's job). Other
     * errors — the caller's catalog is broken — propagate loudly. */
    if (cat){
        u8 blob[16];
        memset(blob, 0, sizeof blob);
        blob[0] = 1;                              /* registration version */
        a_put_le64(blob + 2, table_id);
        int rc = a_catalog_put_meta(cat, table_id, A_CAT_META_INDEX, 0,
                                    blob, sizeof blob);
        if (rc != A_OK && rc != A_ERR_BUSY) return rc;
    }

    AFtsIdx* ix = (AFtsIdx*)calloc(1, sizeof *ix);
    if (!ix) return A_ERR_NOMEM;
    ix->db = db;
    ix->cat = cat;
    ix->table_id = table_id;
    ix->nfields = 1;
    ix->wgt[0] = 1.0;
    ix->tmask = 15;
    ix->tb = (FTerm**)calloc(ix->tmask + 1, sizeof *ix->tb);
    ix->dmap = a_hmap_new(64);
    if (!ix->tb || !ix->dmap){
        free(ix->tb);
        a_hmap_free(ix->dmap);
        free(ix);
        return A_ERR_NOMEM;
    }
    int rc = fts_load(ix);
    if (rc != A_OK){
        a_fts_close(ix);
        return rc;
    }
    *out = ix;
    return A_OK;
}

void a_fts_close(AFtsIdx* ix){
    if (!ix) return;
    if (ix->tb){
        for (u32 b = 0; b <= ix->tmask; b++){
            FTerm* e = ix->tb[b];
            while (e){
                FTerm* nx = e->next;
                for (u32 i = 0; i < e->nblk; i++) free(e->blks[i].bytes);
                free(e->blks);
                free(e);
                e = nx;
            }
        }
    }
    free(ix->tb);
    free(ix->bygord);
    free(ix->pend);
    fts_sd_free(ix);
    free(ix->fst.buf);
    a_hmap_free(ix->dmap);
    for (u32 i = 0; i < ix->ndocs; i++) free(ix->docs[i].ents);
    free(ix->docs);
    free(ix);
}

int a_fts_count(AFtsIdx* ix){
    if (!ix) return -1;
    return (int)ix->n_docs;
}

/* ------------------------------ put / del ------------------------------ */

/* index or replace one document: tokenize, pre-flight the budgets
 * (gord headroom, doc-row byte budget), write the doc row, update every
 * term's postings (removing the old postings first on replace) and the
 * term rows. All row mutations ride the FW batch writer — one flush at
 * the end, so a mid-function failure leaves the batch unflushed and
 * memory untouched. The A20 merge trigger fires after a successful
 * flush when the pending tail crosses its bound. */
/* weighted tf + weighted len helpers (item 27): doubles throughout,
 * cast once; single field with weight 1.0 is exact-identity to the
 * pre-item-27 arithmetic (1.0 * x == x in IEEE) */
static u32 fts_wtf_of(AFtsIdx* ix, FCol* c, u32 e){
    double w = 0.0;
    for (u32 f = 0; f < c->nfields; f++){
        double tf = c->tf[e * c->nfields + f];
        if (tf > (double)A_FTS_TF_MAX) tf = (double)A_FTS_TF_MAX;
        w += ix->wgt[f] * tf;
    }
    if (w <= 0.0) return 0;
    if (w >= (double)A_FTS_TF_MAX) return A_FTS_TF_MAX;
    return (u32)(w + 0.5);
}

int a_fts_fields_set(AFtsIdx* ix, const f32* weights, u32 n_fields){
    if (!ix || !weights) return A_ERR_IO;
    if (n_fields == 0 || n_fields > A_FTS_MAX_FIELDS) return A_ERR_TOOBIG;
    for (u32 f = 0; f < n_fields; f++)
        if (weights[f] < 0.0f) return A_ERR_CORRUPT;
    /* the weights are baked into stored wtfs/lens: after anything is
     * indexed the change would silently rescore — refused loudly */
    if (ix->n_docs > 0 || ix->term_next > 0) return A_ERR_BUSY;
    {
        u64 v = 0;
        if (a_db_get(ix->db, fts_kmeta(ix->table_id, A_FTS_TAG_FMT),
                     &v, 0) == A_OK)
            return A_ERR_BUSY;       /* the table already has a format */
    }
    FW w;
    fw_reset(&w, ix->db);
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_NFLD), n_fields);
    for (u32 f = 0; f < n_fields; f++){
        u32 bits;
        memcpy(&bits, &weights[f], sizeof bits);
        fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_WGT + f), bits);
    }
    fw_flush(&w);
    if (w.rc != A_OK) return w.rc;
    ix->nfields = n_fields;
    for (u32 f = 0; f < n_fields; f++) ix->wgt[f] = (double)weights[f];
    return A_OK;
}

int a_fts_put(AFtsIdx* ix, u64 doc_id, const char* text, u32 len){
    AFtsField one;
    one.text = text;
    one.len = len;
    return a_fts_put_fields(ix, doc_id, &one, 1);
}

/* the general fielded put: fields tokenized in order (tokens carry
 * their field through the collector), positions stream per entry as
 * [vbyte tf per field][first pos][gaps][next-words] (the item-26
 * format generalized; nfields = 1 byte-for-byte IS the item-26
 * stream). dlen = the WEIGHTED token count (the len_min/avgdl input),
 * clamped. The posting tf is the WEIGHTED tf. */
static int fts_put_finish(AFtsIdx* ix, u64 doc_id, FCol* col, u64 dlen);

int a_fts_put_fields(AFtsIdx* ix, u64 doc_id, const AFtsField* fields,
                     u32 n_fields){
    if (!ix) return A_ERR_IO;
    if (doc_id >= A_FTS_DOC_MAX) return A_ERR_TOOBIG;
    if (!fields && n_fields) return A_ERR_CORRUPT;
    if (n_fields == 0 || n_fields > ix->nfields) return A_ERR_TOOBIG;

    FCol col;
    memset(&col, 0, sizeof col);
    col.hm = a_hmap_new(128);
    col.nfields = ix->nfields;
    if (!col.hm) return A_ERR_NOMEM;
    for (u32 f = 0; f < n_fields; f++){
        if (!fields[f].text && fields[f].len){ fts_col_free(&col);
                                                return A_ERR_CORRUPT; }
        col.curfield = f;
        (void)a_fts_tokenize(fields[f].text, fields[f].len,
                             fts_put_tok, &col);
        if (col.nomem){ fts_col_free(&col); return A_ERR_NOMEM; }
    }
    {
        double wlen = 0.0;
        for (u32 f = 0; f < n_fields; f++)
            wlen += ix->wgt[f] * (double)col.tokper[f];
        u64 dlen;
        if (wlen <= 0.0) dlen = 0;
        else if (wlen >= (double)A_FTS_LEN_MAX) dlen = A_FTS_LEN_MAX;
        else dlen = (u64)(wlen + 0.5);
        return fts_put_finish(ix, doc_id, &col, dlen);
    }
}

/* the shared put tail (the single-field a_fts_put lands here with
 * wgt[0] = 1.0 — every stored number bit-identical to the pre-item-27
 * engine: 1.0*x is the IEEE identity and +0.5 of an integer double
 * floors back to it) */
static int fts_put_finish(AFtsIdx* ix, u64 doc_id, FCol* col, u64 dlen){
    /* 0. pre-flight (exact, trace-free) */
    FLayout lay;
    {
        u32 need = 0;
        for (u32 i = 0; i < col->n; i++)
            if (!fts_term_find(ix, col->base[i], col->tlen[i])) need++;
        if (need > A_FTS_GORD_MAX - ix->term_next){
            fts_col_free(col);
            return A_ERR_TOOBIG;
        }
        int rc = fts_layout2(ix, col, fts_doc_find(ix, doc_id), &lay);
        if (rc != A_OK){ fts_col_free(col); return rc; }
        u64 rowbytes = 8 + 8ull * col->n + lay.total;
        if (rowbytes > A_FTS_DOC_ROW_MAX){
            fts_layout_free(&lay);
            fts_col_free(col);
            return A_ERR_TOOBIG;
        }
    }

    FDoc* old = fts_doc_find(ix, doc_id);
    u32 old_nlane = old ? fts_doc_nlane(old) : 0;
    u64 old_len = old ? old->len : 0;

    FW w;
    fw_reset(&w, ix->db);
    {
        u64 v = 0;
        if (a_db_get(ix->db, fts_kmeta(ix->table_id, A_FTS_TAG_FMT),
                     &v, 0) != A_OK)
            fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_FMT),
                  A_FTS_FMT_V2);
    }
    /* 1. retire the old postings */
    if (old){
        for (u32 i = 0; i < old->nterms; i++){
            u32 gord = ENT_GORD(old->ents[i]);
            u32 tf = ENT_WTF(old->ents[i]);
            FTerm* t = gord < ix->gordcap ? ix->bygord[gord] : NULL;
            if (!t){ fts_layout_free(&lay); fw_flush(&w);
                      fts_col_free(col); return A_ERR_CORRUPT; }
            int rc = fts_post_upd(ix, t, doc_id, tf, 1, &w);
            if (rc != A_OK){ fts_layout_free(&lay); fw_flush(&w);
                             fts_col_free(col); return rc; }
            if (t->npost == 0){
                fts_term_free_rows(&w, ix->table_id, t->tlen, t->gord);
                fts_term_unlink(ix, t);
                ix->delpend++;
            }
        }
    }
    /* 2. doc table */
    if (!old){
        int rc = fts_doc_slot(ix, doc_id, dlen);
        if (rc != A_OK){ fts_layout_free(&lay); fw_flush(&w);
                         fts_col_free(col); return rc; }
        ix->n_docs++;
        ix->sum_len += dlen;
    } else {
        ix->sum_len += dlen - old_len;
        old->len = dlen;
    }
    /* 3. terms + postings (weighted tf) */
    for (u32 i = 0; i < col->n; i++){
        const char* term = col->base[i];
        u32 tl = col->tlen[i];
        FTerm* t = fts_term_find(ix, term, tl);
        if (!t){
            int rc = fts_term_new(ix, term, tl, &t);
            if (rc != A_OK){ fts_layout_free(&lay); fw_flush(&w);
                             fts_col_free(col); return rc; }
            fts_term_write(&w, ix->table_id, term, tl, t->gord);
        }
        int rc = fts_post_upd(ix, t, doc_id, fts_wtf_of(ix, col, i), 0, &w);
        if (rc != A_OK){ fts_layout_free(&lay); fw_flush(&w);
                         fts_col_free(col); return rc; }
    }
    /* 4. verify the layout's gord prediction, write the doc rows */
    {
        FDoc* live = fts_doc_find(ix, doc_id);
        if (!live){ fts_layout_free(&lay); fw_flush(&w);
                    fts_col_free(col); return A_ERR_CORRUPT; }
        for (u32 i = 0; i < col->n; i++){
            FTerm* t = fts_term_find(ix, col->base[i], col->tlen[i]);
            if (!t || t->gord != lay.ent_gord[i]){
                fts_layout_free(&lay);
                fw_flush(&w);
                fts_col_free(col);
                return A_ERR_CORRUPT;
            }
        }
        u8* posbuf = NULL;
        u32* posb = NULL;
        if (lay.total){
            posbuf = (u8*)malloc((size_t)lay.total);
            posb = (u32*)malloc((size_t)(col->n ? col->n : 1) * sizeof *posb);
            if (!posbuf || !posb){
                free(posbuf); free(posb);
                fts_layout_free(&lay);
                fw_flush(&w);
                fts_col_free(col);
                return A_ERR_NOMEM;
            }
            fts_streams_write(col, &lay, posbuf, posb);
        }
        if (col->n){
            u64* ne = (u64*)realloc(live->ents,
                                    (size_t)col->n * sizeof *ne);
            if (!ne){
                free(posbuf); free(posb);
                fts_layout_free(&lay);
                fw_flush(&w);
                fts_col_free(col);
                return A_ERR_NOMEM;
            }
            live->ents = ne;
            live->entscap = col->n;
            for (u32 i = 0; i < col->n; i++)
                live->ents[i] = fts_ent_pack(lay.ent_gord[i],
                                             fts_wtf_of(ix, col, i),
                                             posb ? posb[i] : 0);
        } else {
            free(live->ents);
            live->ents = NULL;
            live->entscap = 0;
        }
        live->nterms = col->n;
        live->len = dlen;
        fts_doc_write(&w, ix->table_id, live, old_nlane, posbuf);
        free(posbuf);
        free(posb);
    }
    fts_layout_free(&lay);
    fts_col_free(col);
    /* 5. meta */
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_NDOCS), ix->n_docs);
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_SUMLEN), ix->sum_len);
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_GNEXT), ix->term_next);
    fw_flush(&w);
    if (w.rc != A_OK) return w.rc;
    /* 6. the A20 merge trigger */
    if ((u64)ix->npend + (u64)ix->delpend >= (u64)fts_fst_bound(ix)){
        int rc = fts_fst_build(ix);
        if (rc == A_OK){
            ix->fst_merges++;
            FW w2;
            fw_reset(&w2, ix->db);
            fts_fst_persist(ix, &w2);
            fw_flush(&w2);
        }
    }
    return A_OK;
}

/* remove a document: reverse every posting, free the doc rows, and
 * tear down terms whose postings hit zero (term rows deleted, gord
 * retired — never reused). Same batch-writer discipline as put. */
int a_fts_del(AFtsIdx* ix, u64 doc_id){
    if (!ix) return A_ERR_IO;
    if (doc_id >= A_FTS_DOC_MAX) return A_ERR_TOOBIG;
    FDoc* old = fts_doc_find(ix, doc_id);
    if (!old) return A_ERR_NOTFOUND;

    u32 old_nlane = fts_doc_nlane(old);
    FW w;
    fw_reset(&w, ix->db);
    for (u32 i = 0; i < old->nterms; i++){
        u64 e = old->ents[i];
        u32 gord = ENT_GORD(e);
        u32 tf = ENT_WTF(e);
        FTerm* t = gord < ix->gordcap ? ix->bygord[gord] : NULL;
        if (!t){ fw_flush(&w); return A_ERR_CORRUPT; }
        int rc = fts_post_upd(ix, t, doc_id, tf, 1, &w);
        if (rc != A_OK){ fw_flush(&w); return rc; }
        if (t->npost == 0){
            fts_term_free_rows(&w, ix->table_id, t->tlen, t->gord);
            fts_term_unlink(ix, t);
            ix->delpend++;
        }
    }
    fts_doc_free_rows(&w, ix->table_id, old, old_nlane);
    ix->n_docs--;
    ix->sum_len -= old->len;
    fts_doc_remove(ix, doc_id);
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_NDOCS), ix->n_docs);
    fw_op(&w, AWAL_PUT, fts_kmeta(ix->table_id, A_FTS_TAG_SUMLEN), ix->sum_len);
    fw_flush(&w);
    if (w.rc != A_OK) return w.rc;
    if ((u64)ix->npend + (u64)ix->delpend >= (u64)fts_fst_bound(ix)){
        int rc = fts_fst_build(ix);
        if (rc == A_OK){
            ix->fst_merges++;
            FW w2;
            fw_reset(&w2, ix->db);
            fts_fst_persist(ix, &w2);
            fw_flush(&w2);
        }
    }
    return A_OK;
}

/* ------------------------------ Block-Max WAND search ------------------------------ */

typedef struct FCur {
    FTerm* t;
    double idf;
    double avgdl;
    u32    bi;            /* index into t->blks */
    u32    n;             /* decoded entries of the current block */
    u16    off[A_FTS_BLOCK_DOCS];
    u32    tf[A_FTS_BLOCK_DOCS];
    u32    pi;            /* next candidate entry */
    u64    cur;           /* current doc id (A_FTS_NODOC = exhausted) */
    double ub;            /* current block's max upper bound */
    u64    blast;          /* current block's last doc */
    u64    bbase;         /* current block's frame base */
} FCur;

static void cur_block_load(FCur* c){
    FBlk* b = &c->t->blks[c->bi];
    c->bbase = (u64)b->block_idx << A_FTS_BLOCK_SHIFT;
    c->blast = fts_blk_last(b);
    u32 tfmax = a_get_le16(b->bytes + 2);
    u32 lenmin = a_get_le16(b->bytes + 4);
    c->ub = c->idf *
            ((double)tfmax * (A_FTS_K1 + 1.0)) /
            ((double)tfmax +
             A_FTS_K1 * (1.0 - A_FTS_B + A_FTS_B * ((double)lenmin / c->avgdl)));
    {
        u32 offs[A_FTS_BLOCK_DOCS];
        u32 n2 = fts_blk_decode2(b, offs, c->tf);
        if (n2 == 0){ c->n = 0; c->cur = A_FTS_NODOC; return; }
        for (u32 i = 0; i < n2; i++) c->off[i] = (u16)offs[i];
        c->n = n2;
    }
    c->pi = 0;
    c->cur = c->bbase + c->off[0];
}

/* seek to the first posting >= D; returns 1 when the cursor is exhausted */
static int cur_seek(FCur* c, u64 D){
    if (c->cur == A_FTS_NODOC) return 1;
    if (c->cur >= D) return 0;
    if (D <= c->blast){
        /* in-block binary search for the first offset >= D - base */
        u64 want = D - c->bbase;
        u32 lo = c->pi, hi = c->n;
        while (lo < hi){
            u32 mid = (lo + hi) / 2;
            if (c->off[mid] < want) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= c->n){ c->cur = A_FTS_NODOC; return 1; }
        c->pi = lo;
        c->cur = c->bbase + c->off[lo];
        return 0;
    }
    /* skip whole blocks whose last doc < D (no decode of the skipped) */
    u32 bi = c->bi + 1;
    while (bi < c->t->nblk && fts_blk_last(&c->t->blks[bi]) < D) bi++;
    if (bi >= c->t->nblk){
        c->cur = A_FTS_NODOC;
        return 1;
    }
    c->bi = bi;
    cur_block_load(c);
    if (c->cur < D){
        u64 want = D - c->bbase;
        u32 lo = 0, hi = c->n;
        while (lo < hi){
            u32 mid = (lo + hi) / 2;
            if (c->off[mid] < want) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= c->n){ c->cur = A_FTS_NODOC; return 1; }
        c->pi = lo;
        c->cur = c->bbase + c->off[lo];
    }
    return 0;
}

typedef struct FHit { f32 s; u64 doc; } FHit;

/* min-heap where the root is the WORST retained hit: smaller score is
 * worse; on equal scores the LARGER doc id is worse (ties keep the
 * smaller doc id, per the contract) */
static int fts_hit_worse(const FHit* a, const FHit* b){
    if (a->s < b->s) return 1;
    if (a->s > b->s) return 0;
    return a->doc > b->doc;
}

static void heap_sift(FHit* h, u32 n, u32 i){
    for (;;){
        u32 l = 2 * i + 1, r = 2 * i + 2, w = i;
        if (l < n && fts_hit_worse(&h[l], &h[w])) w = l;
        if (r < n && fts_hit_worse(&h[r], &h[w])) w = r;
        if (w == i) break;
        FHit tmp = h[i];
        h[i] = h[w];
        h[w] = tmp;
        i = w;
    }
}

static void heap_push(FHit* h, u32* n, FHit x){
    u32 i = (*n)++;
    h[i] = x;
    while (i){
        u32 p = (i - 1) / 2;
        if (!fts_hit_worse(&h[i], &h[p])) break;
        FHit tmp = h[i];
        h[i] = h[p];
        h[p] = tmp;
        i = p;
    }
}

static int hit_cmp(const void* pa, const void* pb){
    const FHit* a = (const FHit*)pa;
    const FHit* b = (const FHit*)pb;
    if (a->s > b->s) return -1;
    if (a->s < b->s) return 1;
    if (a->doc < b->doc) return -1;
    if (a->doc > b->doc) return 1;
    return 0;
}

static double fts_ub_slack(double theta){
    /* pruning guard: covers f64 rounding and the single f32 cast between
     * the upper-bound comparison and the exact f32 ranking */
    return 1e-6 * (1.0 + (theta > 0 ? theta : -theta));
}

int a_fts_search(AFtsIdx* ix, const char* const* terms, u32 n_terms,
                 u32 k, AFtsHit* hits, u32* n_out){
    if (n_out) *n_out = 0;
    if (!ix) return A_ERR_IO;
    if (n_terms && !terms) return A_ERR_CORRUPT;
    if (k && !hits) return A_ERR_CORRUPT;
    if (!k || !n_terms || ix->n_docs == 0) return A_OK;

    FCur* curs = (FCur*)calloc(n_terms, sizeof *curs);
    if (!curs) return A_ERR_NOMEM;
    FHit* heap = NULL;
    int rc = A_OK;
    u32 nc = 0;
    int empty = 0;

    /* dedupe folded query terms; an unknown term empties the AND */
    for (u32 i = 0; i < n_terms && rc == A_OK; i++){
        const char* q = terms[i];
        if (!q || !q[0]){ rc = A_ERR_CORRUPT; break; }
        char folded[A_FTS_MAX_TERM_BYTES + 1];
        u32 ql = (u32)strlen(q);
        if (ql > A_FTS_MAX_TERM_BYTES){ empty = 1; break; }  /* never indexed */
        for (u32 j = 0; j < ql; j++){
            char c = q[j];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            folded[j] = c;
        }
        folded[ql] = 0;
        u32 dup = 0;
        for (u32 j = 0; j < nc; j++)
            if (strcmp(curs[j].t->term, folded) == 0){ dup = 1; break; }
        if (dup) continue;
        FTerm* t = fts_term_find(ix, folded, ql);
        if (!t){ empty = 1; break; }                          /* df = 0 */
        if (t->npost == 0 || t->nblk == 0){ empty = 1; break; }/* torn dict */
        FCur* c = &curs[nc++];
        c->t = t;
        double df = (double)t->npost;
        c->idf = log(1.0 + ((double)ix->n_docs - df + 0.5) / (df + 0.5));
        c->avgdl = (double)ix->sum_len / (double)ix->n_docs;
        if (c->avgdl <= 0.0){ empty = 1; break; }
        cur_block_load(c);
    }
    if (rc != A_OK || empty || nc == 0) goto out;

    heap = (FHit*)malloc((size_t)k * sizeof *heap);
    if (!heap){ rc = A_ERR_NOMEM; goto out; }
    u32 n_h = 0;
    double theta = 0.0;                     /* k-th best f32 score (0 = unfilled) */

    for (;;){
        /* pivot D = max cursor doc; any exhausted cursor ends the AND */
        u64 D = 0;
        int alive = 1;
        for (u32 i = 0; i < nc; i++){
            if (curs[i].cur == A_FTS_NODOC){ alive = 0; break; }
            if (curs[i].cur > D) D = curs[i].cur;
        }
        if (!alive) break;

        /* seek-to-pivot: every cursor joins D, skipping whole blocks
         * whose last doc < D without decoding them */
        double acc = 0.0;
        int aligned = 1;
        for (u32 i = 0; i < nc; i++){
            if (curs[i].cur < D && cur_seek(&curs[i], D)){ alive = 0; break; }
            if (curs[i].cur != D) aligned = 0;
            acc += curs[i].ub;              /* block maxima around the pivot */
        }
        if (!alive) break;
        if (!aligned) continue;             /* D strictly increases */

        /* block-max early termination: every doc in [D, m] is provably
         * below theta, so skip the whole range at once */
        if (acc < theta - fts_ub_slack(theta)){
            u64 m = curs[0].blast;
            for (u32 i = 1; i < nc; i++)
                if (curs[i].blast < m) m = curs[i].blast;
            for (u32 i = 0; i < nc; i++)
                if (cur_seek(&curs[i], m + 1)){ alive = 0; break; }
            if (!alive) break;
            continue;
        }

        /* fully evaluate the aligned candidate */
        {
            FDoc* d = fts_doc_find(ix, D);
            if (!d){ rc = A_ERR_CORRUPT; break; }
            double s = 0.0;
            double avgdl = curs[0].avgdl;
            for (u32 i = 0; i < nc; i++){
                u32 tf = curs[i].tf[curs[i].pi];
                s += curs[i].idf * ((double)tf * (A_FTS_K1 + 1.0)) /
                     ((double)tf +
                      A_FTS_K1 * (1.0 - A_FTS_B +
                                  A_FTS_B * ((double)d->len / avgdl)));
            }
            FHit x = { (f32)s, D };
            if (n_h < k){
                heap_push(heap, &n_h, x);
            } else {
                FHit worst = heap[0];
                if (x.s > worst.s ||
                    (x.s == worst.s && x.doc < worst.doc)){
                    heap[0] = x;
                    heap_sift(heap, n_h, 0);
                }
            }
            theta = (n_h == k) ? (double)heap[0].s : 0.0;
        }
        for (u32 i = 0; i < nc; i++)
            if (cur_seek(&curs[i], D + 1)){ alive = 0; break; }
        if (!alive) break;
    }

    if (rc == A_OK){
        qsort(heap, n_h, sizeof *heap, hit_cmp);
        for (u32 i = 0; i < n_h; i++){
            hits[i].doc_id = heap[i].doc;
            hits[i].bm25 = heap[i].s;
        }
        if (n_out) *n_out = n_h;
    }
out:
    free(heap);
    free(curs);
    return rc;
}

/* ============ phrase queries (item 26): positions + next-word ========
 *
 * The per-(doc,term) position streams live in the doc rows (the item-24
 * format): [vbyte tf per field][first position][position gaps][next-word
 * ordinals]. Bahle '01: a two-term phrase answers from the FIRST term's
 * stream alone — count occurrences whose next-word equals the second
 * term's gord; longer phrases chain-verify term j at position p+j-1.
 * Positions stay on disk; a phrase candidate reads its doc row once
 * per term involved. */

typedef struct FStreamFetch {
    u8*  buf;
    u64  cap;
    u32  nlane;
    int  oom;
} FStreamFetch;

static int fts_lane_row(void* ctx, u64 k, u64 v){
    FStreamFetch* f = (FStreamFetch*)ctx;
    u32 lane = (u32)(k & 0x1FFFF);
    if (lane >= A_FTS_DOC_LANES) return 1;
    if ((u64)(lane + 1) * 8 > f->cap){
        u64 nc = f->cap ? f->cap * 2 : 4096;
        while (nc < (u64)(lane + 1) * 8) nc *= 2;
        u8* nb = (u8*)realloc(f->buf, (size_t)nc);
        if (!nb){ f->oom = 1; return 1; }
        f->buf = nb;
        f->cap = nc;
    }
    a_put_le64(f->buf + (u64)lane * 8, v);
    if (lane + 1 > f->nlane) f->nlane = lane + 1;
    return 0;
}

/* fetch one doc's full row stream (lanes 0..nlane); returns A_OK with
 * *out (malloc'd, *len bytes) — caller frees */
static int fts_doc_fetch(AFtsIdx* ix, u64 doc, u8** out, u64* len_out){
    FStreamFetch f;
    memset(&f, 0, sizeof f);
    u64 lo = fts_kdoc(ix->table_id, doc, 0);
    u64 hi = fts_kdoc(ix->table_id, doc, A_FTS_DOC_LANES - 1);
    int rc = a_db_scan(ix->db, lo, hi, 0, fts_lane_row, &f);
    if (rc != A_OK || f.oom){ free(f.buf); return rc == A_OK ? A_ERR_NOMEM : rc; }
    if (f.nlane == 0){ free(f.buf); return A_ERR_NOTFOUND; }
    *out = f.buf;
    *len_out = (u64)f.nlane * 8;
    return A_OK;
}

/* decode one entry's stream: tf, positions (ascending), next-words.
 * pos/nw arrays are caller-provided (tf entries each). */
static int fts_stream_decode(const u8* stream, u32 stream_len,
                             u32* tf_out, u32* pos, u32* nw, u32 cap,
                             u32 nfields){
    u32 at = 0;
    u32 tf = 0;
    for (u32 f = 0; f < nfields; f++){
        u32 ft = fts_vget(stream, &at);
        if (ft > cap - tf) return A_ERR_CORRUPT;
        tf += ft;
    }
    if (tf == 0 || tf > cap) return A_ERR_CORRUPT;
    u32 prev = 0;
    for (u32 j = 0; j < tf; j++){
        u32 d = fts_vget(stream, &at);
        u32 p = j ? prev + d : d;
        if (j && d == 0) return A_ERR_CORRUPT;   /* gaps are >= 1 */
        if (pos) pos[j] = p;
        prev = p;
    }
    for (u32 j = 0; j < tf; j++){
        u32 w = fts_vget(stream, &at);
        if (nw) nw[j] = w;
    }
    if (at != stream_len) return A_ERR_CORRUPT;
    *tf_out = tf;
    return A_OK;
}

/* find entry i's stream offset inside the doc's concatenated tail:
 * header(8) + 8*nterms, plus the posbytes of all preceding entries */
static int fts_stream_at(const u8* buf, u64 len, u32 gord,
                         const u8** stream_out, u32* len_out){
    if (len < 8) return A_ERR_CORRUPT;
    u64 hdr = a_get_le64(buf);
    u32 nterms = (u32)((hdr >> 28) & 0xFFFFFull);
    u32 posbytes = (u32)(hdr & 0xFFFFFFFull);
    u64 body = 8 + 8ull * nterms + posbytes;
    if (len < body) return A_ERR_CORRUPT;
    u64 off = 8 + 8ull * nterms;
    for (u32 i = 0; i < nterms; i++){
        u64 e = a_get_le64(buf + 8 + 8ull * i);
        if (ENT_GORD(e) == gord){
            *stream_out = buf + off;
            *len_out = ENT_POSB(e);
            return A_OK;
        }
        off += ENT_POSB(e);
    }
    return A_ERR_NOTFOUND;
}

int a_fts_phrase(AFtsIdx* ix, const char* const* terms, u32 n_terms,
                 u32 k, AFtsHit* hits, u32* n_out){
    if (n_out) *n_out = 0;
    if (!ix) return A_ERR_IO;
    if (n_terms && !terms) return A_ERR_CORRUPT;
    if (k && !hits) return A_ERR_CORRUPT;
    if (!k || !n_terms || ix->n_docs == 0) return A_OK;
    if (n_terms == 1) return a_fts_search(ix, terms, 1, k, hits, n_out);

    /* fold terms (NO dedupe: "new york new" is a legitimate phrase —
     * repeated terms get their own cursors and chain slots); every
     * term must exist. 16 phrase terms max (an honest TOOBIG beyond). */
    FTerm* ts[16];
    u32 nt = 0;
    int rc = A_OK;
    if (n_terms > 16) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n_terms && rc == A_OK; i++){
        const char* q = terms[i];
        if (!q || !q[0]){ rc = A_ERR_CORRUPT; break; }
        char folded[A_FTS_MAX_TERM_BYTES + 1];
        u32 ql = (u32)strlen(q);
        if (ql > A_FTS_MAX_TERM_BYTES){ rc = A_ERR_TOOBIG; break; }
        for (u32 j = 0; j < ql; j++){
            char c = q[j];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            folded[j] = c;
        }
        folded[ql] = 0;
        FTerm* t = fts_term_find(ix, folded, ql);
        if (!t){ rc = A_ERR_NOTFOUND; break; }
        ts[nt++] = t;
    }
    if (rc != A_OK) return rc;

    FCur* curs = (FCur*)calloc(nt, sizeof *curs);
    if (!curs) return A_ERR_NOMEM;
    FHit* heap = NULL;
    u32 n_h = 0;
    double avgdl = (double)ix->sum_len / (double)ix->n_docs;
    if (avgdl <= 0.0){ free(curs); return A_ERR_CORRUPT; }
    for (u32 i = 0; i < nt; i++){
        if (ts[i]->npost == 0 || ts[i]->nblk == 0){ rc = A_ERR_NOTFOUND; goto out; }
        curs[i].t = ts[i];
        double df = (double)ts[i]->npost;
        curs[i].idf = log(1.0 + ((double)ix->n_docs - df + 0.5) / (df + 0.5));
        curs[i].avgdl = avgdl;
        cur_block_load(&curs[i]);
    }

    heap = (FHit*)malloc((size_t)k * sizeof *heap);
    if (!heap){ rc = A_ERR_NOMEM; goto out; }

    /* per-candidate scratch: positions + next-words of one term */
    u32* pos = (u32*)malloc((size_t)A_FTS_TF_MAX * sizeof *pos);
    u32* nw = (u32*)malloc((size_t)A_FTS_TF_MAX * sizeof *nw);
    u32* pos2 = (u32*)malloc((size_t)A_FTS_TF_MAX * sizeof *pos2);
    u32* nw2 = (u32*)malloc((size_t)A_FTS_TF_MAX * sizeof *nw2);
    u8* docbuf = NULL;
    if (!pos || !nw || !pos2 || !nw2){
        free(pos); free(nw); free(pos2); free(nw2);
        rc = A_ERR_NOMEM; heap = NULL; goto out;
    }

    for (;;){
        /* pivot walk: intersect all terms' doc sets */
        u64 D = 0;
        int alive = 1;
        for (u32 i = 0; i < nt; i++){
            if (curs[i].cur == A_FTS_NODOC){ alive = 0; break; }
            if (curs[i].cur > D) D = curs[i].cur;
        }
        if (!alive) break;
        int aligned = 1;
        for (u32 i = 0; i < nt; i++){
            if (curs[i].cur < D && cur_seek(&curs[i], D)){ alive = 0; break; }
            if (curs[i].cur != D) aligned = 0;
        }
        if (!alive) break;
        if (!aligned) continue;

        /* candidate D: fetch its doc stream once */
        u64 dlen_bytes = 0;
        free(docbuf);
        docbuf = NULL;
        rc = fts_doc_fetch(ix, D, &docbuf, &dlen_bytes);
        if (rc != A_OK) break;

        /* anchor = first term; Bahle: its positions filtered by
         * next-word == term 2's gord; longer phrases chain-verify */
        u32 tf1 = 0, match = 0;
        {
            const u8* st = NULL;
            u32 stlen = 0;
            if (fts_stream_at(docbuf, dlen_bytes, ts[0]->gord, &st, &stlen)
                    == A_OK &&
                fts_stream_decode(st, stlen, &tf1, pos, nw, A_FTS_TF_MAX,
                                  ix->nfields) == A_OK){
                for (u32 j = 0; j < tf1; j++){
                    if (nw[j] != ts[1]->gord) continue;
                    u32 p = pos[j];
                    int ok = 1;
                    /* phrase term j (j >= 2) sits at token p+j: verify
                     * its occurrence there, and (unless it is the last)
                     * that ITS next word is term j+1 */
                    for (u32 m = 2; m < nt && ok; m++){
                        u32 want = p + m;
                        const u8* st2 = NULL;
                        u32 st2len = 0, tf2 = 0;
                        if (fts_stream_at(docbuf, dlen_bytes, ts[m]->gord,
                                          &st2, &st2len) != A_OK ||
                            fts_stream_decode(st2, st2len, &tf2, pos2, nw2,
                                              A_FTS_TF_MAX, ix->nfields)
                                != A_OK){
                            ok = 0; break;
                        }
                        /* binary-search want in pos2 (ascending) */
                        u32 lo = 0, hi = tf2;
                        while (lo < hi){
                            u32 mid = (lo + hi) / 2;
                            if (pos2[mid] < want) lo = mid + 1;
                            else hi = mid;
                        }
                        if (lo >= tf2 || pos2[lo] != want){ ok = 0; break; }
                        if (m + 1 < nt && nw2[lo] != ts[m + 1]->gord)
                            ok = 0;
                    }
                    if (ok){ match = 1; break; }
                }
            }
        }
        if (match){
            FDoc* d = fts_doc_find(ix, D);
            if (!d){ rc = A_ERR_CORRUPT; break; }
            double sc = 0.0;
            for (u32 i = 0; i < nt; i++){
                u32 tf = curs[i].tf[curs[i].pi];
                sc += curs[i].idf * ((double)tf * (A_FTS_K1 + 1.0)) /
                      ((double)tf +
                       A_FTS_K1 * (1.0 - A_FTS_B +
                                   A_FTS_B * ((double)d->len / avgdl)));
            }
            FHit x = { (f32)sc, D };
            if (n_h < k){
                heap_push(heap, &n_h, x);
            } else {
                FHit worst = heap[0];
                if (x.s > worst.s ||
                    (x.s == worst.s && x.doc < worst.doc)){
                    heap[0] = x;
                    heap_sift(heap, n_h, 0);
                }
            }
        }
        for (u32 i = 0; i < nt; i++)
            if (cur_seek(&curs[i], D + 1)){ alive = 0; break; }
        if (!alive) break;
    }
    free(docbuf);
    free(pos); free(nw); free(pos2); free(nw2);

    if (rc == A_OK){
        qsort(heap, n_h, sizeof *heap, hit_cmp);
        for (u32 i = 0; i < n_h; i++){
            hits[i].doc_id = heap[i].doc;
            hits[i].bm25 = heap[i].s;
        }
        if (n_out) *n_out = n_h;
    }
out:
    free(heap);
    free(curs);
    return rc;
}

/* ---- the public SVByte codec (item 28's bench gate surface) ---- */
u32 a_fts_sv_encode(const u32* v, u32 n, u8* ctrl, u8* data){
    return fts_sv_encode(v, n, ctrl, data);
}
u32 a_fts_sv_decode(const u8* ctrl, const u8* data, u32 n, u32* out){
    return fts_sv_decode_auto(ctrl, data, n, out);
}

/* ============ alpha TTL mission: the sweeper's FTS prune (reactive) ======
 * db.h's a_ttl_watch adapter — the sweeper calls a_fts_del for every
 * physically swept doc id of this table. Same laws as vector.c's
 * adapter: wire after a_ttl_register; the prune is idempotent, a sweep
 * tear heals on the next tick. */
static int fts_ttl_del(void* h, u64 doc_id){
    return a_fts_del((AFtsIdx*)h, doc_id);
}

int a_fts_ttl_watch(ADb* db, AFtsIdx* x){
    if (!db || !x) return A_ERR_IO;
    return a_ttl_watch(db, x->table_id, x, fts_ttl_del);
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_FTS_H
#define A_FTS_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"

/* Transactional full-text search: inverted index over catalog band rows
 * with Frame-of-Reference block-compressed posting lists and Block-Max
 * WAND top-K pruning. Doc text is UTF-8; the tokenizer is deterministic
 * (lowercase ASCII fold, unicode codepoints kept as-is, no stemming in
 * wave 2 — BM25 scoring with per-block max upper bounds).
 *
 * 0.0.2 FTS 2.0 (item 24): the term dictionary is an FST (minimal
 * acyclic acceptor over the term bytes, Lucene BlockTree-informed,
 * Daciuk-built) beside the exact-lookup hash. Term ordinals (gord)
 * replace v1's 16-bit slots; the term cap is DEAD. Prefix and range
 * term queries walk the FST; fuzzy (item 25) runs a Levenshtein
 * automaton over it. */

#define A_FTS_MAX_TERM_BYTES  64
#define A_FTS_BLOCK_DOCS      128

/* 0.0.2 capacity contract (v2, replaces v2.1.2's B21 verdict table —
 * the slot and per-doc caps re-baselined by the FST dictionary; every
 * cap stays PHYSICAL-KEY BIT PACKING, not a tuning constant, and every
 * refusal is A_ERR_TOOBIG — loudly, deterministically, non-
 * destructively — never a silent truncation):
 *   tables       1..1023   (table_id:10 in every v2 sub-band key; the
 *                          catalog assigns < 1024 — v1's 1024..4095
 *                          range is retired loudly at open)
 *   terms        < 2^21 = 2,097,152 distinct per table, EVER (incl.
 *                          retired — gord:21 in the term-row and
 *                          posting keys; ordinals are never reused).
 *                          The 0.0.1 slot:16 cap (65,536 EVER) is DEAD.
 *   one doc      the doc-row byte budget: 2^17 lanes x 8 B = 1 MiB of
 *                          header + 8 B per distinct term + position
 *                          streams (>100K distinct terms; the 0.0.1
 *                          1022-term cap is DEAD)
 *   doc ids      < 2^21 = 2,097,152 (posting block_idx:14 + chunk:6)
 *   tf, doc len  <= 65535 (clamped; weighted tf clamps identically) */

typedef struct AFtsIdx AFtsIdx;

int  a_fts_open(ADb* db, ACatalog* cat, u64 table_id, AFtsIdx** out);
void a_fts_close(AFtsIdx*);

/* index one document's text (idempotent per doc_id: re-put replaces) */
int  a_fts_put(AFtsIdx*, u64 doc_id, const char* text, u32 len);

/* ---- BM25F (item 27): fielded indexing + weighted scoring ----
 * a_fts_fields_set configures the table's fields (weights, count)
 * BEFORE the first put (the weights are baked into the stored
 * weighted tfs and lens — a later change would silently rescore the
 * index, so it is refused A_ERR_BUSY once anything is indexed).
 * Field 0 is the default single field with weight 1.0: plain
 * a_fts_put is exactly a_fts_put_fields with one such field, and
 * every score is bit-identical to the pre-item-27 engine.
 * Fields are positional (0..n-1); names live caller-side. */
typedef struct AFtsField { const char* text; u32 len; } AFtsField;
int  a_fts_fields_set(AFtsIdx*, const f32* weights, u32 n_fields);
int  a_fts_put_fields(AFtsIdx*, u64 doc_id, const AFtsField* fields,
                      u32 n_fields);
int  a_fts_del(AFtsIdx*, u64 doc_id);
int  a_fts_count(AFtsIdx*);
u64  a_fts_term_count(AFtsIdx*);            /* live distinct terms */
/* alpha TTL mission (reactive-data): register this index as the prune
 * hook for its table on the db's TTL engine — the sweeper calls
 * a_fts_del per physically swept doc. Wire after a_ttl_register. */
int  a_fts_ttl_watch(ADb*, AFtsIdx*);

typedef struct AFtsHit { u64 doc_id; f32 bm25; } AFtsHit;

/* multi-term top-k with BMW pruning; terms AND-combined. n_out: hits
 * found, sorted by descending bm25. Exact: results MUST equal brute-
 * force BM25 over all matching docs (the wave gate asserts this). */
int  a_fts_search(AFtsIdx*, const char* const* terms, u32 n_terms,
                   u32 k, AFtsHit* hits, u32* n_out);

/* streaming tokenizer shared with the SQL layer (MATCH ... AGAINST):
 * yields byte-offset term slices; returns term count written (cap). */
typedef int (*AFtsTokenFn)(void* ctx, const char* tok, u32 len);
int  a_fts_tokenize(const char* text, u32 len, AFtsTokenFn, void* ctx);

/* ---- FTS 2.0 structure queries (item 24): term-dictionary walks ----
 * Callbacks receive the term bytes and the term's gord; a nonzero
 * return stops the walk. Emission order: FST terms in lexicographic
 * byte order first, then the pending (not-yet-merged) tail in its
 * deterministic order (creation order, permuted by the O(1)
 * swap-removes of deleted terms) — identical at every repeat of an
 * index state. Range bounds are byte order, hi INCLUSIVE. */
typedef int (*AFtsTermFn)(void* ctx, const char* term, u32 len, u64 gord);
int  a_fts_prefix(AFtsIdx*, const char* prefix, u32 plen,
                  AFtsTermFn fn, void* ctx);
int  a_fts_range(AFtsIdx*, const char* lo, u32 lo_len,
                 const char* hi, u32 hi_len, AFtsTermFn fn, void* ctx);

/* ---- phrase queries (item 26): positional index + next-word ----
 * Terms must appear ADJACENTLY and IN ORDER within a document. The
 * per-(doc,term) position streams live in the doc rows: [vbyte tf
 * per field][first position][position gaps][next-word ordinals] — the
 * Bahle '01 next-word accelerator answers two-term phrases from ONE
 * position stream (count occurrences of t1 whose next word is t2);
 * longer phrases chain-verify t_j at p+j-1. Scoring and tie-breaks are
 * identical to a_fts_search (BM25 over the phrase terms, doc-asc
 * ties). n_out hits sorted by descending bm25. */
int  a_fts_phrase(AFtsIdx*, const char* const* terms, u32 n_terms,
                  u32 k, AFtsHit* hits, u32* n_out);

/* ---- Stream VByte (item 28): the posting-lane codec, exposed for
 * the decode-throughput gate and future consumers. One control byte
 * per 4 ints (2 bits each: 00=1B 01=2B 10=3B 11=4B). ctrl holds
 * ceil(n/4) bytes; a_fts_sv_encode returns the data length,
 * a_fts_sv_decode returns the consumed data length (== encode's). */
u32  a_fts_sv_encode(const u32* v, u32 n, u8* ctrl, u8* data);
u32  a_fts_sv_decode(const u8* ctrl, const u8* data, u32 n, u32* out);

/* ---- fuzzy + the error suggester (item 25) ----
 * a_fts_fuzzy: a Levenshtein automaton (position-set NFA, edit
 * distance <= 2) intersected with the FST — index-pruned (empty states
 * cut subtrees; only reachable paths are visited). Every live term
 * within max_edits of `term` (folded ASCII-lowercase) is emitted once.
 * Patterns <= 64 bytes; larger is an honest TOOBIG.
 * a_fts_suggest: the symmetric-delete precompute (d1-deletes of the
 * top-8192-DF terms, lazily built, memory-bounded) nominates
 * candidates first, the automaton completes the coverage; the union
 * is deduped. Built for the error-suggester consumer. */
int  a_fts_fuzzy(AFtsIdx*, const char* term, u32 max_edits,
                 AFtsTermFn fn, void* ctx);
int  a_fts_suggest(AFtsIdx*, const char* term, AFtsTermFn fn, void* ctx);

/* ---- A20 segment/merge policy diagnostics ----
 * The dictionary is ONE persisted FST snapshot plus a bounded pending
 * tail; terms created or deleted since the last merge accumulate there
 * and the tail merges (rebuild + persist) when it reaches
 * A_FTS_FST_PENDING_MAX. a_fts_fst_pending reports the current tail
 * size (created + deleted events), a_fts_fst_merges the completed
 * merges in this handle's lifetime. The segment-count bound is 1 FST +
 * 1 pending tail — never an unbounded segment list. */
#define A_FTS_FST_PENDING_MAX (1u << 16)
u32  a_fts_fst_pending(AFtsIdx*);
u32  a_fts_fst_pending_bound(AFtsIdx*);  /* size-tiered: max(64K, last FST epoch) */
u64  a_fts_fst_merges(AFtsIdx*);

#endif

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_BLOB_H
#define A_BLOB_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"
#include "crypto.h"

/* Transactional content-addressed object storage: arbitrary blobs as
 * 64 KB SHA-256-addressed chunks, deduplicated by content hash, GC'd by
 * refcount, replicated through the node's normal commit path — so
 * "upload blob + insert metadata row + index its embedding" is ONE
 * atomic transaction with the same RLS policies as rows. */

#define A_BLOB_CHUNK      65536u
#define A_BLOB_MAX_SIZE   (1ull<<32)   /* 4 GB per blob */

typedef struct ABlobStore ABlobStore;

ABlobStore* a_blob_open(ADb* db, ACatalog* cat, ANode* node_or_null);
void        a_blob_close(ABlobStore*);

/* store a blob: returns its ASCII SHA-256 content id (64 hex chars +
 * NUL in id_out[65]); chunk data lands as band rows via the commit path;
 * a single-blob put is atomic (all-or-nothing chunk rows). */
int  a_blob_put(ABlobStore*, const u8* data, u64 len, char id_out[65]);

/* refcounting: inserting a metadata row referencing the id takes a ref
 * (via a_blob_ref); deletes release (a_blob_unref). Zero-ref chunks are
 * collected by a_blob_gc (host cadence).
 *
 * VERSION RETENTION (v2.1.2 B3, F5's fix): every committed insert mints
 * an MVCC snapshot, so one 64 KB put is ~257 commits / ~8.2K snaps. The
 * store owns a bounded retention cadence in standalone mode: one mid-run
 * a_db_gc every A_BLOB_GC_BATCHES committed put batches (batch-counted,
 * never wall-clock; ALECTO_BLOB_GC_BATCHES overrides for bisection). The
 * snap pile is thereby bounded by cadence*A_MAX_OPS + the db's
 * retain_versions BY CONSTRUCTION — a gc_manual=1 host that never GCs
 * grows the pile and the file without bound (the v2.1.1 F5 wedge). No-op
 * in raft mode (the raft harness owns sweep timing). Hosts that want to
 * keep their own schedule must ALSO be fine with this one: it only drops
 * what retention would drop, never below ckpt_top, and a crash between
 * cadence GCs replays exactly as before. */
int  a_blob_ref(ABlobStore*, const char* id);
int  a_blob_unref(ABlobStore*, const char* id);
int  a_blob_gc(ABlobStore*);

/* read: stream the blob back chunk-by-chunk; missing blob = NOTFOUND. */
typedef int (*ABlobChunkFn)(void*, u64 offset, const u8* chunk, u32 n);
int  a_blob_get(ABlobStore*, const char* id, ABlobChunkFn, void* ctx);
int  a_blob_size(ABlobStore*, const char* id, u64* len_out);

/* chunk band layout (documented; band 0x7C… reserved for blob store):
 *   chunk row   : key = 0x7C… | u32(id_prefix) | u32(chunk_idx)
 *                 value = chunk bytes as lane rows (16 lanes x 4 KB,
 *                 same 17-lane idiom as branch descriptors)
 *   manifest row: key = 0x7C… | 0x8000… ^ fold(id)
 *                 value = [len u64 | refcount u32 | n_chunks u32]
 * refcount transitions commit transactionally with caller rows. */
#define A_BLOB_BAND 0x7C00000000000000ull

#endif

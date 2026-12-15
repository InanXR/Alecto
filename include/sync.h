/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SYNC_H
#define A_SYNC_H
#include "alecto.h"
#include "db.h"
#include "hlc.h"
#include "dbsp.h"
#include "cdc.h"

/* Local-first delta sync (Rocicorp Zero / ElectricSQL lineage): clients
 * subscribe to parameterized query SHAPES, hydrate an initial MVCC
 * snapshot, then receive resumable, causally ordered Z-set delta streams
 * keyed by (branch_id, hlc_version). Client mutations reconcile through
 * Alecto's replicated session rows (idempotent retransmit) and HLC recv
 * ordering. */

typedef struct ASyncSub ASyncSub;

/* shape = a compiled subscription template (parse once, bind per client):
 * wave 3 encodes a table + WHERE skeleton over (u64 key, u64 val); the
 * catalog owns shape metadata. */
typedef struct ASyncShape {
    u64  table_id;
    u64  key_mask, key_match;    /* parameterized filter (RLS-composed) */
    u64  branch_id;              /* 0 = mainline */
    char name[A_NAME_MAX];
} ASyncShape;

int  a_sync_shape_register(ACatalog*, const ASyncShape*, u64* shape_id_out);
int  a_sync_shape_lookup(ACatalog*, u64 shape_id, ASyncShape* out);

/* stream protocol (framing lives on the ws/transport; here are the pure
 * operations the endpoints run) */
typedef struct ASyncCursor {
    u64 shape_id;
    u64 last_hlc_packed;    /* last delivered version (resume point) */
    u64 branch_id;
    u32 pad;
} ASyncCursor;

/* initial hydration: rows visible at the caller's snapshot for the shape,
 * in key order; the returned cursor names the snapshot's HLC watermark. */
int  a_sync_hydrate(ADb* db, const ASyncShape*, ASyncCursor* cursor_out,
                    int (*row_fn)(void*, u64 key, u64 val), void* ctx);

/* delta delivery: pull the next ordered batch of Z-set deltas since the
 * cursor (CDC-backed); each delta carries its (branch, hlc) version.
 * Deltas: (+1/-1 weights over (key,val)). Idempotent by cursor: replaying
 * a cursor redelivers the same batch. */
typedef int (*ASyncDeltaFn)(void*, const AZSet* delta, u64 hlc_packed);
int  a_sync_advance(ACdc* cdc, const ASyncShape*, ASyncCursor*,
                    ASyncDeltaFn, void* ctx);

/* client-side mutation: submit through the node's session-row idempotent
 * path; the returned hlc orders it for other subscribers. */
int  a_sync_push(ANode* node, u32 client_id, u64 req_id, const ASyncShape*,
                 const AZSet* mutations, AHlc* clock, AHlc* applied_out);

/* reconciliation check (pure, testable): does a client-side mutation
 * conflict with the stream's concurrent deltas? first-writer-wins by
 * (hlc, client_id, req_id) lexicographic — deterministic cluster-wide. */
int  a_sync_conflict(const AHlc* mine, u32 my_client, u64 my_req,
                     const AHlc* theirs, u32 their_client, u64 their_req,
                     int* i_win_out);

#endif

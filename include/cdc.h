/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CDC_H
#define A_CDC_H
#include "alecto.h"
#include "cluster.h"
#include "dbsp.h"

/* CDC: feeds committed Multi-Raft apply batches into DBSP as ordered
 * Z-set deltas; materialized live views persist incremental state in
 * internal catalog-band tables keyed by (view_id, apply_index) so a
 * restart resumes from the last applied raft index — no recompute. */

typedef struct ACdc ACdc;

/* view pipeline: a named live view = a chain of DBSP operators */
typedef struct AViewDef {
    u64   view_id;             /* catalog-assigned */
    char  name[A_NAME_MAX];
    u64   source_table_id;
    u32   n_ops;               /* pipeline length */
    ADbspOp ops[8];            /* the pipeline shape */
    /* op parameters follow the A_DBSP_* constructors; encoded via the
     * same a_dbsp_* builder args serialized by the catalog (wave 2D
     * writes these from CREATE LIVE VIEW) */
    u8    op_raw[8 * 24];      /* serialized constructor args */
} AViewDef;

ACdc*     a_cdc_open(ANode* node, ACatalog* cat);
void      a_cdc_close(ACdc*);

/* register a live view (idempotent on view_id). Builds the pipeline from
 * the def; restores persisted incremental state from the catalog band;
 * returns the last applied raft index the view is caught up to. */
int  a_cdc_register_view(ACdc*, const AViewDef*, u64* caught_up_index);

/* apply hook: called from the raft apply observer path (cluster.c's
 * obs_fn or the daemon's tick) for each committed batch. Feeds the deltas
 * into every registered view's pipeline; emits output deltas to the
 * subscriber callback (ws_realtime in wave 3 registers there). */
typedef int (*ACdcDeltaFn)(void* ctx, u64 view_id, u64 apply_index, const AZSet* delta);
int  a_cdc_apply_batch(ACdc*, u32 group, u64 apply_index,
                       const AWalOp* ops, u32 n_ops);
int  a_cdc_subscribe(ACdc*, ACdcDeltaFn fn, void* ctx);

/* persistence: write a view's current state + apply_index to the catalog
 * band (checkpoint cadence owned by the host); a_cdc_register_view reads
 * it back on restart. */
int  a_cdc_checkpoint_view(ACdc*, u64 view_id);
/* checkpoint routed through an explicit catalog handle: a cdc opened on a
 * follower's catalog cannot submit its checkpoint (A_ERR_BUSY); the host
 * passes a catalog opened on the current group-0 leader */
int  a_cdc_checkpoint_view_on(ACdc*, u64 view_id, ACatalog* cat);

#endif

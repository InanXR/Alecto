/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_ARROW_H
#define A_ARROW_H
#include "alecto.h"
#include "env.h"

/* Apache Arrow integration: the C Data Interface (ArrowSchema /
 * ArrowArray structs, layout per the Arrow spec) + minimal IPC stream
 * writer so Polars/Pandas/DuckDB/PyArrow consume Alecto query batches
 * with near-zero serialization. Wave 3 scope: writer + C-data-interface
 * exporter; reader deferred to wave 4 (documented). */

typedef struct AArrowSchema AArrowSchema;   /* opaque: wraps the ABI struct */

/* schema building (column names + types from the v2 type set) */
typedef enum { A_ARR_U64, A_ARR_I64, A_ARR_F64, A_ARR_UTF8 } AArrowType;

AArrowSchema* a_arrow_schema_new(const char* name);
int  a_arrow_schema_add_col(AArrowSchema*, const char* name, AArrowType);
void a_arrow_schema_free(AArrowSchema*);

/* batch: columnar 1024-row vectors (the executor's native shape) */
typedef struct AArrowBatch AArrowBatch;
AArrowBatch* a_arrow_batch_new(const AArrowSchema*, u32 rows);
int  a_arrow_batch_col_u64(AArrowBatch*, u32 col, const u64* v);
int  a_arrow_batch_col_f64(AArrowBatch*, u32 col, const f64* v);
int  a_arrow_batch_col_str(AArrowBatch*, u32 col, const char* const* v);
/* 0.0.2 β-2 (item 36's Arrow amendment): the binary filler — same IPC
 * layout as col_str, caller-supplied (ptr,len) rows, NUL bytes legal
 * (the columnar pages' export path; binary-in-utf8 is the documented
 * alecto convention) */
int  a_arrow_batch_col_blob(AArrowBatch*, u32 col,
                            const u8* const* data, const u32* lens);
void a_arrow_batch_free(AArrowBatch*);

/* IPC stream writer (Arrow format: schema message + record-batch messages,
 * little-endian, no compression): caller buf, returns bytes or TOOBIG. */
u32  a_arrow_ipc_schema(const AArrowSchema*, u8* buf, u32 cap);
u32  a_arrow_ipc_batch(const AArrowBatch*, u8* buf, u32 cap);
u32  a_arrow_ipc_eos(u8* buf, u32 cap);

/* ---- Flight-style streaming endpoint (minimal, Arrow-IPC-over-TCP:
 * not the full gRPC Flight spec — an explicit framing protocol so
 * analytics stacks pull batches over env TCP; framed [len | ipc-bytes]).
 * Documented divergence from Arrow Flight proper: no gRPC, no TLS; the
 * wave-3 gate is the IPC byte format feeding stock pyarrow readers. */
typedef struct AArrowServer AArrowServer;
typedef int (*AArrowQueryFn)(void* ctx, const char* ticket, u32 len,
                             const AArrowSchema** schema_out,
                             int (*batch_fn)(void*, const AArrowBatch*));

AArrowServer* a_arrow_serve(AEnv* env, u16 port, AArrowQueryFn, void* ctx);
void          a_arrow_server_free(AArrowServer*);
int           a_arrow_pump(AArrowServer*, u64 deadline_us);

#endif

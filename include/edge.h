/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_EDGE_H
#define A_EDGE_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"
#include "wasm_vm.h"

/* Edge compute: named WASM functions stored as content-addressed blobs,
 * invocable from SQL (SELECT edge_fn('name', doc)) and from realtime
 * subscriptions (pre-commit validators, post-commit hooks). Each import
 * declares its side-effect class; validators run in pure mode. */

typedef enum {
    A_EDGE_PURE = 0,      /* no side effects; safe for validators */
    A_EDGE_READ,          /* reads db state; no writes */
    A_EDGE_WRITE,         /* may write; post-commit hooks only */
} AEdgeClass;

typedef struct AEdgeFn {
    char name[A_NAME_MAX];
    u64  blob_id;             /* content-addressed WASM module */
    u32  fuel_budget;         /* per-invocation instruction cap */
    u32  import_class;       /* AEdgeClass for ALL imports of this fn */
    u32  nargs, nrets;
    u32  _pad;
} AEdgeFn;

typedef struct AEdge AEdge;

AEdge* a_edge_open(ADb* db, ACatalog* cat, AWasmHost* host);
void   a_edge_close(AEdge*);

/* register a WASM module as a named edge function (idempotent on name).
 * The module bytes are stored via the blob store; the registration row
 * lives in the catalog band. */
int  a_edge_register(AEdge*, const char* name,
                     const u8* wasm_bytes, u32 wasm_len,
                     u32 fuel_budget, u32 nargs, u32 nrets);

int  a_edge_lookup(AEdge*, const char* name, AEdgeFn* out);
int  a_edge_unregister(AEdge*, const char* name);

/* invoke: args are u64 bit-patterns (per the wasm_vm.h calling conv).
 * The function runs under its fuel budget; traps surface as negative
 * return codes (A_WASM_TRAP_*). Validators (A_EDGE_PURE) run with
 * a pure host (no write imports registered). */
int  a_edge_call(AEdge*, const char* name,
                 const u64* args, u32 nargs, u64* rets, u32 nrets);

/* pre-commit validator hook: returns 0 = allow commit, nonzero = reject.
 * The validator receives (key, value, arg) as its three arguments. */
typedef int (*AEdgeValidatorFn)(void* ctx, u64 key, u64 val, u64 arg);
int  a_edge_set_validator(AEdge*, const char* fn_name,
                          AEdgeValidatorFn, void* ctx, u64 arg);

/* post-commit reaction hook: fires after a commit applies. */
typedef void (*AEdgeReactFn)(void* ctx, u64 key, u64 val, u64 arg);
int  a_edge_set_reaction(AEdge*, const char* fn_name,
                         AEdgeReactFn, void* ctx, u64 arg);

#endif

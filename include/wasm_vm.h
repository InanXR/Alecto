/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_WASM_VM_H
#define A_WASM_VM_H
#include "alecto.h"
#include "db.h"

/* Deterministic sandboxed WebAssembly 1.0 core interpreter for edge
 * functions, pre-commit validators and UDFs. Zero host non-determinism:
 * no wall clock, no RNG, no host I/O — only the imported functions the
 * host registers (deterministic signatures). Fuel metering caps total
 * instructions; linear memory is bounds-checked per access. */

typedef struct AWasm AWasm;                 /* a loaded module instance */
typedef struct AWasmHost AWasmHost;         /* host function registry */

/* imports the host may provide: pure functions (ctx -> args -> results).
 * Registered imports are the ONLY capability surface. */
typedef void (*AWasmHostFn)(void* ctx, const u64* args, u32 nargs,
                            u64* rets, u32 nrets);

AWasmHost* a_wasm_host_new(void);
void       a_wasm_host_free(AWasmHost*);
int        a_wasm_host_add(AWasmHost*, const char* module, const char* name,
                           u32 nargs, u32 nrets, AWasmHostFn, void* ctx);

/* validate + instantiate: parses the module (type/func/memory/global/
 * export sections per the WASM 1.0 binary format), rejects everything
 * the interpreter doesn't lower (documented subset below), allocates
 * linear memory. fuel = instruction budget for ALL executions. */
#define A_WASM_MAX_FUEL     (1ull<<24)     /* 16M instructions */
#define A_WASM_MAX_MEMORY   (16ull<<20)    /* 16 MB linear memory */
#define A_WASM_MAX_LOCALS   1024

AWasm* a_wasm_load(AWasmHost*, const u8* bytes, u32 len, u64 fuel);
void   a_wasm_free(AWasm*);

/* supported subset (documented rejects): the WASM 1.0 core opcodes —
 * control (block/loop/if/br/br_if/br_table/return/call/call_indirect),
 * parametric (drop/select), variable (local/global get/set/tset), memory
 * (i32/i64/f32/f64 load+store with alignment/offset), numeric const and
 * the full integer/float arithmetic + compare + convert sets.
 * REJECTED: SIMD, threads/atomics, reference types, tail calls,
 * multi-memory, exceptions — loud A_ERR_TOOBIG at load, never at run. */

/* invoke an exported function; args/results as u64 bit-patterns. */
int  a_wasm_call(AWasm*, const char* func, const u64* args, u32 nargs,
                 u64* rets, u32 nrets);

/* traps: returned as negative codes, never process signals. */
#define A_WASM_TRAP_OOB       (-10)   /* linear memory access out of bounds */
#define A_WASM_TRAP_DIV       (-11)   /* integer divide by zero */
#define A_WASM_TRAP_UNREACH   (-12)   /* unreachable executed */
#define A_WASM_TRAP_FUEL      (-13)   /* fuel exhausted */
#define A_WASM_TRAP_STACK     (-14)   /* call-stack depth exceeded */
#define A_WASM_TRAP_BADTYPE   (-15)   /* call_indirect signature mismatch */

/* deterministic memory view for validators: read linear memory (bounds
 * checked) so pre-commit validators can inspect rows. */
int  a_wasm_mem_read(AWasm*, u64 offset, void* out, u32 n);
int  a_wasm_mem_write(AWasm*, u64 offset, const void* in, u32 n);
u64  a_wasm_fuel_left(const AWasm*);

/* host-side UDF bridge: a registered import named (module "alecto",
 * "sqludf") receives (key, val, argN...) and returns a u64 — the SQL
 * layer (wave 2 exec) calls a_wasm_call per row batch with the compiled
 * shape; wired by the orchestrator at integration. */

#endif

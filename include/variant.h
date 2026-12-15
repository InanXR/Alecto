/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_VARIANT_H
#define A_VARIANT_H
#include "alecto.h"

/* Binary VARIANT (Apache Iceberg v3 / Parquet Variant design): a compact,
 * navigable binary encoding for semi-structured JSON — metadata section
 * (sorted field IDs + types) + value section — with O(log k) field lookup,
 * plus adaptive shredding: hot, type-stable fields become fixed-width
 * typed columns (scannable by the AVX2 JIT without parsing) while the
 * sparse/evolving tail stays in the variant blob.
 *
 * Pure functions; no I/O; deterministic. Memory discipline: parsing uses
 * the caller's arena (below); encoders write into caller buffers. */

typedef enum {
    AVAR_NULL = 0, AVAR_BOOL, AVAR_I64, AVAR_F64,
    AVAR_STR, AVAR_BIN, AVAR_OBJ, AVAR_ARR,
} AVarType;

/* growable arena for parse-time allocations (slab-backed by the caller) */
typedef struct AVarArena AVarArena;
AVarArena* a_var_arena_new(void* (*alloc)(void* ctx, size_t), void* ctx);
void       a_var_arena_free(AVarArena*);
void*      a_var_arena_bytes(AVarArena*, size_t n);   /* bump allocator */

/* ---- variant binary ---- */
/* encode a JSON document into VARIANT binary. `out` points to caller
 * storage; grows via *out = realloc if needed (cap in/out). A_OK or
 * A_ERR_TOOBIG (document > A_VAR_MAX_BYTES) / A_ERR_CORRUPT (bad JSON). */
#define A_VAR_MAX_BYTES (1u<<20)

int  a_variant_from_json(const char* json, u32 len,
                         u8** out, u32* cap_io, u32* out_len, AVarArena*);

/* navigate: path is a JSON-pointer-ish dot path ("a.b[2].c"); NULL-able
 * segments resolve objects/arrays. Returns A_OK + typed value, or
 * A_ERR_NOTFOUND. */
int  a_variant_get(const u8* var, u32 len, const char* path,
                   AVarType* type_out,
                   u64* int_out, double* dbl_out,
                   const u8** str_out, u32* str_len);

/* iterate top-level fields of an object value (shredding input) */
typedef int (*AVarFieldFn)(void* ctx, const char* name, u32 name_len, AVarType, const u8* raw, u32 raw_len);
int  a_variant_fields(const u8* var, u32 len, AVarFieldFn, void* ctx);

/* ---- adaptive shredding ---- */
typedef struct AVarFieldStat {
    char   name[32];
    u32    count;
    u32    type_counts[8];      /* per AVarType observations */
} AVarFieldStat;

typedef struct AVarStats {
    AVarFieldStat fields[32];
    u32 n_fields;
    u32 n_docs;
} AVarStats;

void a_varstats_init(AVarStats*);
/* observe one document (uses a scratch arena owned by the stats) */
int  a_varstats_observe_json(AVarStats*, AVarArena*, const char* json, u32 len);
/* shredding decision: a field shreds when observed in >= shred_min_frac of
 * docs AND its dominant type holds >= type_stability_frac of observations. */
int  a_varstats_shred_field(const AVarStats*, u32 field_idx,
                            double shred_min_frac, double type_stability_frac,
                            AVarType* dominant_out);

typedef struct AVarShredded {
    /* fixed-width columns for shredded fields (column i has dominant type
     * col_types[i]; present bitmap for nulls/absent) */
    u32     n_cols;
    AVarType col_types[16];
    u64     col_vals[16];        /* I64/BOOL/F64-bits; strings stay tail */
    u32     col_present_bits;    /* bit i set = column i populated */
    /* tail blob: the full variant (readers consult columns first, then
     * fall back into the tail for unshredded paths) */
    u8*     tail;
    u32     tail_len;
} AVarShredded;

int  a_variant_shred(const AVarStats*, AVarArena*,
                     const char* json, u32 len, AVarShredded* out);
void a_varshredded_free(AVarShredded*);

#endif

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_HMAP_H
#define A_HMAP_H
#include "alecto.h"

/* Open-addressing u64->u64 hash map (linear probe, tombstones).
 * Used for: buffer-pool block->slot index, sim-disk sparse blocks,
 * dedup tables, block liveness. Iteration order is deterministic
 * (slot order) — safe for sim reproducibility when iteration is only
 * used for accounting, never for control flow decisions. */
typedef struct AHMap AHMap;
AHMap* a_hmap_new(size_t cap);
void   a_hmap_free(AHMap*);
int    a_hmap_put(AHMap*, u64 key, u64 val);   /* returns A_ERR_NOMEM */
int    a_hmap_get(const AHMap*, u64 key, u64* val);
int    a_hmap_del(AHMap*, u64 key);
void   a_hmap_clear(AHMap*);

typedef void (*AHMapIterFn)(void* ctx, u64 key, u64 val);
void   a_hmap_iter(const AHMap*, AHMapIterFn fn, void* ctx);
size_t a_hmap_len(const AHMap*);
/* snapshot live keys into out (up to cap) — safe to mutate map afterwards */
size_t a_hmap_keys(const AHMap* m, u64* out, size_t cap);
#endif

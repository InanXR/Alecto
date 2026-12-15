/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SLAB_H
#define A_SLAB_H
#include "alecto.h"

/* Hot-path allocation. Banned from hot paths: malloc/new.
 * Slabs hand out fixed-size cells with zero per-alloc syscalls;
 * arenas hand out bump-pointer ranges. Backing memory comes from
 * the environment (real: malloc at init; sim: malloc at init). */

typedef struct ASlab ASlab;
ASlab* a_slab_new(size_t cell_size, size_t cells_per_block);
void   a_slab_free(ASlab*);
void*  a_slab_get(ASlab*);          /* NULL if exhausted (caller pre-sizes) */
void   a_slab_put(ASlab*, void*);

typedef struct AArena AArena;
AArena* a_arena_new(size_t initial);
void    a_arena_free(AArena*);
void*   a_arena_alloc(AArena*, size_t);       /* no individual free */
size_t  a_arena_used(AArena*);
void    a_arena_reset(AArena*);

/* intrusive freelist helper for pools */
typedef struct AFreelist AFreelist;
AFreelist* a_flist_new(size_t cap);          /* stack of u64 ids */
void       a_flist_free(AFreelist*);
int        a_flist_push(AFreelist*, u64);
int        a_flist_pop(AFreelist*, u64* out);
size_t     a_flist_len(AFreelist*);
#endif

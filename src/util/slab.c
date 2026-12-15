/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "slab.h"
#include <stdlib.h>

/* ---- slab of fixed-size cells ---- */
struct ASlab {
    size_t cell, per_block;
    size_t nblocks;
    void** blocks;        /* malloc'd blocks (cold path, init only) */
    void*  free_head;     /* intrusive freelist inside free cells */
    size_t free_count, alloc_count;
};

ASlab* a_slab_new(size_t cell_size, size_t cells_per_block){
    ASlab* s = (ASlab*)calloc(1,sizeof(ASlab));
    if (!s) return NULL;
    s->cell = cell_size < sizeof(void*) ? sizeof(void*) : cell_size;
    s->per_block = cells_per_block;
    s->blocks = (void**)calloc(64, sizeof(void*));
    /* v2.1.2 (bug-hunt U1): an unchecked NULL blocks array meant the
     * first slab_grow wrote through a NULL pointer; fail the constructor. */
    if (!s->blocks){ free(s); return NULL; }
    s->nblocks = 0;
    return s;
}

static int slab_grow(ASlab* s){
    if ((s->nblocks % 64)==0 && s->nblocks){
        void** nb = (void**)realloc(s->blocks, (s->nblocks+64)*sizeof(void*));
        if (!nb) return A_ERR_NOMEM;
        s->blocks = nb;
    }
    void* blk = malloc(s->per_block * s->cell);
    if (!blk) return A_ERR_NOMEM;
    /* thread cells onto freelist */
    for (size_t i=0;i<s->per_block;i++){
        void* c = (u8*)blk + i*s->cell;
        *(void**)c = s->free_head;
        s->free_head = c;
    }
    s->blocks[s->nblocks++] = blk;
    s->free_count += s->per_block;
    return A_OK;
}

void* a_slab_get(ASlab* s){
    if (!s->free_head && slab_grow(s)!=A_OK) return NULL;
    void* c = s->free_head;
    s->free_head = *(void**)c;
    s->free_count--; s->alloc_count++;
    return c;
}

void a_slab_put(ASlab* s, void* c){
    *(void**)c = s->free_head;
    s->free_head = c;
    s->free_count++; s->alloc_count--;
}

void a_slab_free(ASlab* s){
    if (!s) return;
    for (size_t i=0;i<s->nblocks;i++) free(s->blocks[i]);
    free(s->blocks); free(s);
}

/* ---- bump arena ---- */
typedef struct AArenaChunk { u8* base; size_t cap, used; } AArenaChunk;
struct AArena {
    AArenaChunk main_;
    AArenaChunk* chunks; size_t nchunks, chunk_cap;
};

AArena* a_arena_new(size_t initial){
    AArena* a = (AArena*)calloc(1,sizeof(AArena));
    if (!a) return NULL;
    a->chunks = (AArenaChunk*)calloc(8, sizeof(AArenaChunk));
    a->chunk_cap = 8;
    a->main_.base = (u8*)malloc(initial); a->main_.cap = initial;
    if (!a->main_.base){ free(a); return NULL; }
    return a;
}

void a_arena_free(AArena* a){
    if (!a) return;
    free(a->main_.base);
    for (size_t i=0;i<a->nchunks;i++) free(a->chunks[i].base);
    free(a->chunks); free(a);
}

size_t a_arena_used(AArena* a){
    size_t u = a->main_.used;
    for (size_t i=0;i<a->nchunks;i++) u += a->chunks[i].used;
    return u;
}

void a_arena_reset(AArena* a){
    a->main_.used = 0;
    for (size_t i=0;i<a->nchunks;i++) a->chunks[i].used = 0;
}

static u8* chunk_take(AArenaChunk* c, size_t n){
    /* v2.1.2 (bug-hunt U5): n == 0 computed need == 0 and returned the
     * same un-advanced pointer to every caller — two "different"
     * zero-size allocations aliased. Zero takes one alignment unit. */
    if (n == 0) n = 1;
    size_t need = (n + 15) & ~(size_t)15;
    if (c->used + need > c->cap) return NULL;
    u8* p = c->base + c->used;
    c->used += need;
    return p;
}

void* a_arena_alloc(AArena* a, size_t n){
    u8* p = chunk_take(&a->main_, n);
    if (p) return p;
    if (a->nchunks && (p = chunk_take(&a->chunks[a->nchunks-1], n)) != NULL) return p;
    size_t csize = (n*2 > (1<<20)) ? n*2 : (1<<20);
    if (a->nchunks == a->chunk_cap){
        size_t nc = a->chunk_cap*2;
        AArenaChunk* c = (AArenaChunk*)realloc(a->chunks, nc*sizeof(AArenaChunk));
        if (!c) return NULL;
        a->chunks = c; a->chunk_cap = nc;
    }
    AArenaChunk* c = &a->chunks[a->nchunks];
    c->base = (u8*)malloc(csize); c->cap = csize; c->used = 0;
    if (!c->base) return NULL;
    a->nchunks++;
    return chunk_take(c, n);
}

/* ---- u64 stack (freelist) ---- */
struct AFreelist { u64* v; size_t n, cap; };

AFreelist* a_flist_new(size_t cap){
    AFreelist* f = (AFreelist*)calloc(1,sizeof(AFreelist));
    if (!f) return NULL;
    /* v2.1.2 (bug-hunt U4/engine-25): cap == 0 built an object whose
     * first push realloc(v, 0)'d — NOMEM forever on glibc, or a v[0]
     * write on a zero-byte allocation elsewhere; both allocations
     * checked, cap clamped to a working minimum. */
    if (cap < 8) cap = 8;
    f->v = (u64*)malloc(cap*sizeof(u64));
    if (!f->v){ free(f); return NULL; }
    f->cap = cap;
    return f;
}
void a_flist_free(AFreelist* f){ if(f){ free(f->v); free(f); } }
int a_flist_push(AFreelist* f, u64 x){
    if (f->n==f->cap){ u64* nv=(u64*)realloc(f->v,(f->cap*2)*sizeof(u64)); if(!nv) return A_ERR_NOMEM; f->v=nv; f->cap*=2; }
    f->v[f->n++]=x; return A_OK;
}
int a_flist_pop(AFreelist* f, u64* out){
    if (!f->n) return A_ERR_NOTFOUND;
    *out = f->v[--f->n]; return A_OK;
}
size_t a_flist_len(AFreelist* f){ return f->n; }

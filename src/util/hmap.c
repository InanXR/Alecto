/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "hmap.h"
#include <stdlib.h>

struct AHMap {
    u64* keys; u64* vals;
    u8*  state;      /* 0 empty, 1 used, 2 tombstone */
    size_t cap, len, tombs, mask;
};

#define HM_EMPTY 0
#define HM_USED  1
#define HM_TOMB  2

AHMap* a_hmap_new(size_t cap){
    size_t c = 16; while (c < cap*2) c <<= 1;
    AHMap* m = (AHMap*)calloc(1,sizeof(AHMap));
    if (!m) return NULL;
    m->keys=(u64*)calloc(c,8); m->vals=(u64*)calloc(c,8); m->state=(u8*)calloc(c,1);
    /* v2.1.2 (bug-hunt U6): a partial failure leaked whichever arrays
     * had already been allocated; free(NULL) is a no-op, free all three. */
    if (!m->keys||!m->vals||!m->state){
        free(m->keys); free(m->vals); free(m->state); free(m);
        return NULL;
    }
    m->cap=c; m->mask=c-1;
    return m;
}

void a_hmap_free(AHMap* m){ if(m){ free(m->keys); free(m->vals); free(m->state); free(m);} }
size_t a_hmap_len(const AHMap* m){ return m->len; }

static int hm_grow(AHMap* m){
    size_t nc = m->cap*2;
    u64* nk=(u64*)calloc(nc,8); u64* nv=(u64*)calloc(nc,8); u8* ns=(u8*)calloc(nc,1);
    if (!nk||!nv||!ns){ free(nk);free(nv);free(ns); return A_ERR_NOMEM; }
    size_t nmask = nc-1;
    for (size_t i=0;i<m->cap;i++){
        if (m->state[i]!=HM_USED) continue;
        u64 k=m->keys[i]; size_t j=(size_t)a_hash_mix64(k)&nmask;
        while (ns[j]==HM_USED) j=(j+1)&nmask;
        ns[j]=HM_USED; nk[j]=k; nv[j]=m->vals[i];
    }
    free(m->keys); free(m->vals); free(m->state);
    m->keys=nk; m->vals=nv; m->state=ns; m->cap=nc; m->mask=nmask; m->tombs=0;
    return A_OK;
}

int a_hmap_put(AHMap* m, u64 key, u64 val){
    if (m->len + m->tombs >= m->cap*3/4 && hm_grow(m)!=A_OK) return A_ERR_NOMEM;
    size_t j=(size_t)a_hash_mix64(key)&m->mask; size_t first_tomb=(size_t)-1;
    for (;;){
        u8 st=m->state[j];
        if (st==HM_EMPTY){
            if (first_tomb!=(size_t)-1){ j=first_tomb; m->tombs--; }
            m->state[j]=HM_USED; m->keys[j]=key; m->vals[j]=val; m->len++;
            return A_OK;
        }
        if (st==HM_TOMB){ if (first_tomb==(size_t)-1) first_tomb=j; }
        else if (m->keys[j]==key){ m->vals[j]=val; return A_OK; }
        j=(j+1)&m->mask;
    }
}

int a_hmap_get(const AHMap* m, u64 key, u64* val){
    size_t j=(size_t)a_hash_mix64(key)&m->mask;
    for (;;){
        u8 st=m->state[j];
        if (st==HM_EMPTY) return A_ERR_NOTFOUND;
        if (st==HM_USED && m->keys[j]==key){ if(val)*val=m->vals[j]; return A_OK; }
        j=(j+1)&m->mask;
    }
}

int a_hmap_del(AHMap* m, u64 key){
    size_t j=(size_t)a_hash_mix64(key)&m->mask;
    for (;;){
        u8 st=m->state[j];
        if (st==HM_EMPTY) return A_ERR_NOTFOUND;
        if (st==HM_USED && m->keys[j]==key){ m->state[j]=HM_TOMB; m->len--; m->tombs++; return A_OK; }
        j=(j+1)&m->mask;
    }
}

void a_hmap_clear(AHMap* m){ memset(m->state,0,m->cap); m->len=0; m->tombs=0; }

void a_hmap_iter(const AHMap* m, AHMapIterFn fn, void* ctx){
    for (size_t i=0;i<m->cap;i++)
        if (m->state[i]==HM_USED) fn(ctx, m->keys[i], m->vals[i]);
}

size_t a_hmap_keys(const AHMap* m, u64* out, size_t cap){
    size_t n=0;
    for (size_t i=0;i<m->cap && n<cap;i++)
        if (m->state[i]==HM_USED) out[n++]=m->keys[i];
    return n;
}

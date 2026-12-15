/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* plancache.c — 0.0.2 item 13 + A12: the prepared-statement plan cache.
 *
 * A fixed-capacity LRU over (hash, text) keys; entries own the parsed
 * ASqlStmt and the APlan. THE A12 LAW lives in the epoch stamp: every
 * entry records a_plancache_ddl_epoch() at insert, every get compares
 * it against the live epoch, and a moved epoch drops the entry before
 * it can serve — a cached plan can never answer against a schema it
 * did not plan for (the "cached plan must not change result type"
 * class, closed by construction).
 *
 * Query layer, over storage: this file reads no catalog or db state —
 * the epoch is the ONLY cross-surface contract, and it is a single
 * u64 the DDL executors bump (sql.c's index/alter paths) and
 * embedders bump through a_plancache_note_ddl. Single-threaded by the
 * wire loop's law (one epoll thread per process serves sessions in
 * turn); the epoch itself is a C11 atomic so a bump from any thread
 * is visible to the next get.
 */

#include "plancache.h"
#include <stdatomic.h>
#include <string.h>

typedef struct APlanEntry {
    u64        key;      /* a_plancache_hash of the text             */
    char*      sql;      /* owned copy: collisions must not serve a
                          * wrong plan — the hash selects, the text
                          * decides                                   */
    ASqlStmt*  st;       /* owned                                     */
    APlan*     plan;     /* owned                                     */
    u64        epoch;    /* the DDL epoch at insert (A12)            */
    u64        stamp;   /* LRU clock                                */
    u8         used;
} APlanEntry;

struct APlanCache {
    APlanEntry* e;
    u32 cap;
    u64 clock;
    u64 hits, misses, evictions;
};

static _Atomic u64 g_ddl_epoch = 1;

u64 a_plancache_ddl_epoch(void){
    return atomic_load_explicit(&g_ddl_epoch, memory_order_acquire);
}

void a_plancache_note_ddl(void){
    atomic_fetch_add_explicit(&g_ddl_epoch, 1, memory_order_acq_rel);
}

u64 a_plancache_hash(const char* sql, u32 len){
    u64 h = 0xcbf29ce484222325ull;
    for (u32 i = 0; i < len; i++){
        h ^= (u8)sql[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

APlanCache* a_plancache_new(u32 capacity){
    if (capacity == 0 || capacity > 4096) return NULL;
    APlanCache* c = (APlanCache*)calloc(1, sizeof(APlanCache));
    if (!c) return NULL;
    c->e = (APlanEntry*)calloc(capacity, sizeof(APlanEntry));
    if (!c->e){ free(c); return NULL; }
    c->cap = capacity;
    return c;
}

static void entry_drop(APlanEntry* en){
    if (en->st) a_sql_free(en->st);
    if (en->plan) a_plan_free(en->plan);
    free(en->sql);
    memset(en, 0, sizeof *en);
}

void a_plancache_free(APlanCache* c){
    if (!c) return;
    for (u32 i = 0; i < c->cap; i++)
        if (c->e[i].used) entry_drop(&c->e[i]);
    free(c->e);
    free(c);
}

void a_plancache_invalidate(APlanCache* c){
    if (!c) return;
    for (u32 i = 0; i < c->cap; i++)
        if (c->e[i].used) entry_drop(&c->e[i]);
}

int a_plancache_get(APlanCache* c, const char* sql, u32 len,
                    ASqlStmt** st_out, APlan** plan_out){
    if (!c || !sql || !st_out || !plan_out) return A_ERR_IO;
    u64 key = a_plancache_hash(sql, len);
    u64 now = a_plancache_ddl_epoch();
    for (u32 i = 0; i < c->cap; i++){
        APlanEntry* en = &c->e[i];
        if (!en->used || en->key != key) continue;
        if ((u32)strlen(en->sql) != len || memcmp(en->sql, sql, len) != 0){
            /* hash collision with different text: not ours; the scan
             * continues (two texts sharing a 64-bit FNV key are legal,
             * a wrong-plan serve is not) */
            continue;
        }
        if (en->epoch != now){
            /* A12: the schema moved under this plan — drop it, count
             * the miss, re-plan on the caller's miss path */
            entry_drop(en);
            c->misses++;
            return A_ERR_NOTFOUND;
        }
        en->stamp = ++c->clock;
        c->hits++;
        *st_out = en->st;
        *plan_out = en->plan;
        return A_OK;
    }
    c->misses++;
    return A_ERR_NOTFOUND;
}

int a_plancache_put(APlanCache* c, const char* sql, u32 len,
                    ASqlStmt* st, APlan* plan){
    if (!c || !sql || !st || !plan || len == 0) return A_ERR_IO;
    u64 key = a_plancache_hash(sql, len);
    u64 now = a_plancache_ddl_epoch();
    APlanEntry* victim = NULL;
    for (u32 i = 0; i < c->cap; i++){
        APlanEntry* en = &c->e[i];
        if (!en->used){ victim = en; break; }               /* free slot */
        if (en->key == key && (u32)strlen(en->sql) == len &&
            memcmp(en->sql, sql, len) == 0){ victim = en; break; }
    }
    if (!victim){
        u64 best = A_U64_MAX;
        for (u32 i = 0; i < c->cap; i++)
            if (c->e[i].stamp < best){ best = c->e[i].stamp; victim = &c->e[i]; }
        if (!victim) return A_ERR_IO;
        c->evictions++;
    }
    if (victim->used) entry_drop(victim);
    victim->sql = (char*)malloc((size_t)len + 1);
    if (!victim->sql) return A_ERR_NOMEM;   /* old entry already dropped;
                                             * the caller keeps ownership */
    memcpy(victim->sql, sql, len);
    victim->sql[len] = '\0';
    victim->key = key;
    victim->st = st;
    victim->plan = plan;
    victim->epoch = now;
    victim->stamp = ++c->clock;
    victim->used = 1;
    return A_OK;
}

u32 a_plancache_count(const APlanCache* c){
    if (!c) return 0;
    u32 n = 0;
    for (u32 i = 0; i < c->cap; i++) if (c->e[i].used) n++;
    return n;
}

u64 a_plancache_hits(const APlanCache* c){ return c ? c->hits : 0; }
u64 a_plancache_misses(const APlanCache* c){ return c ? c->misses : 0; }
u64 a_plancache_evictions(const APlanCache* c){ return c ? c->evictions : 0; }

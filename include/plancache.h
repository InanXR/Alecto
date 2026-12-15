/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PLANCACHE_H
#define A_PLANCACHE_H
#include "alecto.h"
#include "sql.h"
#include "plan.h"

/* ALECTO 0.0.2 item 13 + amendment A12 — the prepared-statement plan
 * cache, keyed by SQL text hash, with the DDL-epoch invalidation spine.
 *
 * ===================== what is cached ====================================
 * One entry per distinct (post-substitution) SQL text: the parsed
 * ASqlStmt and the built APlan, both cache-owned. A hit skips the
 * parse AND the plan build — the repeat-query tier (the item's gate:
 * repeat-query latency -40% vs parse-every). Plans embed RLS claims
 * from the plan root (the wire path plans claims=NULL; a claims-
 * carrying surface must not share entries with it — documented).
 *
 * ===================== THE A12 SPINE (the correctness law) ================
 * "The stmt cache is a bug without it": every entry stamps the global
 * DDL EPOCH at insert (a_plancache_ddl_epoch); every lookup validates
 * it and a moved epoch self-invalidates the entry before it can serve.
 * The epoch is bumped by every schema-mutating executor in this tree
 * (sql.c's CREATE/DROP INDEX and ALTER TABLE paths); embedders
 * performing catalog DDL (catalog.c's create/drop table — outside this
 * wave's file set) bump it via a_plancache_note_ddl — the two-line
 * broker to the storage wave, on the report's list.
 *
 * Data-only writes (INSERT/DELETE/UPDATE/TRUNCATE) do NOT move the
 * epoch: a cached plan is a schema-shaped object; row contents never
 * enter it (est_rows is a cost hint, never a result).
 *
 * ===================== ownership =========================================
 * a_plancache_put takes ownership of BOTH the statement and the plan
 * on A_OK (the caller must not free them; the cache frees them at
 * evict/invalidate/free). On any put failure the caller keeps
 * ownership. a_plancache_get lends the cached pair — live until the
 * next put/evict/invalidation on the same cache, which is exactly the
 * synchronous execute window of every caller (single-threaded wire
 * loop; documented for embedders). */

typedef struct APlanCache APlanCache;

/* LRU cache with `capacity` entries (cap 0 refused) */
APlanCache* a_plancache_new(u32 capacity);
void       a_plancache_free(APlanCache*);

/* hit: A_OK + borrowed (st_out, plan_out); miss: A_ERR_NOTFOUND (and
 * any stale same-key entry self-invalidates: A12's law) */
int  a_plancache_get(APlanCache*, const char* sql, u32 len,
                     ASqlStmt** st_out, APlan** plan_out);

/* insert/refresh (LRU eviction on full); A_OK takes ownership */
int  a_plancache_put(APlanCache*, const char* sql, u32 len,
                     ASqlStmt* st, APlan* plan);

/* drop every entry (frees the owned statements and plans) */
void a_plancache_invalidate(APlanCache*);

/* ---- the A12 epoch ---- */
u64  a_plancache_ddl_epoch(void);      /* monotone; starts at 1 */
void a_plancache_note_ddl(void);       /* bump: a schema mutation landed */

/* diagnostics (the wire surface's counters, the bench's report) */
u32  a_plancache_count(const APlanCache*);
u64  a_plancache_hits(const APlanCache*);
u64  a_plancache_misses(const APlanCache*);
u64  a_plancache_evictions(const APlanCache*);

/* the key function (FNV-1a 64): one hash, shared by every caller —
 * cache, wire, bench — so keys cannot drift between surfaces */
u64  a_plancache_hash(const char* sql, u32 len);

#endif

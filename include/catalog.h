/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CATALOG_H
#define A_CATALOG_H
#include "alecto.h"
#include "cluster.h"
#include "db.h"

/* Transactional system catalog: schemas, columns, indexes, branches, RLS
 * policies, ledger definitions and live-view registrations live as
 * replicated rows in a reserved key band of group 0 — so DDL is strictly
 * serializable and atomic with DML. The v1 client path carries one
 * (u64,u64) pair per submit, so one DDL statement is one ORDERED submit
 * sequence (descriptor rows, id-counter row last): atomic-by-construction
 * against single-statement tears (put deletes old rows before new ones;
 * create stamps the counter only after the descriptor is durable; a torn
 * create self-heals on retry). The embedder serializes statements per
 * node, waiting for a statement's counter row to apply before the next
 * create.
 *
 * ROUTING CONSTRAINT: A_CAT_BAND resolves to group 0 only while the
 * cluster runs n_groups <= 2 (a_cluster_shard_of's contiguous split
 * hands 0x7D... to group 1 at n_groups 3-4 and group 3 at 5-8). Pin
 * catalog DDL to n_groups <= 2 until Wave 2 re-bands the catalog.
 *
 * Readers consult the local replica (a_node_db) at the caller's snapshot;
 * writers submit through the normal client path (a_node_client_submit),
 * which the catalog wraps (async submits + ack collection). */

#define A_CAT_BAND        0x7D00000000000000ull
#define A_CAT_MAX_TABLES  1024
#define A_CAT_MAX_COLS    16

typedef enum {
    A_COL_U64 = 0, A_COL_I64, A_COL_F64,
    A_COL_STR, A_COL_VARIANT, A_COL_VECTOR, A_COL_TS, A_COL_BLOB_REF,
} AColType;

typedef struct AColDef {
    char name[32];
    u8  type;            /* AColType */
    u8  nullable;
    u16 _pad;
} AColDef;

typedef struct ATableDef {
    u64    id;                     /* assigned by the catalog (monotonic) */
    char   name[A_NAME_MAX];
    u32    ncols;
    u32    flags;
    AColDef cols[A_CAT_MAX_COLS];
    /* key column count: the first `nkeycols` columns form the primary key */
    u32    nkeycols;
    u32    _pad;
    /* alpha TTL mission: the table's default row TTL, SECONDS, 0 = rows
     * never expire (the pre-feature behavior, byte-identical encode).
     * Set at CREATE TABLE ... TTL n; immutable this wave (no ALTER
     * TTL — documented in the mission report). The descriptor codec
     * writes version-1 bytes EXACTLY as before while ttl==0, so every
     * existing descriptor round-trips unchanged; ttl>0 bumps the codec
     * version and appends a 4-byte tail. */
    u32    ttl;
    u32    _pad2;
} ATableDef;

typedef struct ACatalog ACatalog;   /* per-node handle with ack bookkeeping */

ACatalog* a_catalog_open(ANode* node);
void      a_catalog_close(ACatalog*);

/* DDL: submit + wait for the raft ack (synchronous wrapper around the
 * async client path; one entry per statement => atomic).
 * create_table: table NAMES are unique — a duplicate name is refused
 * with A_ERR_BUSY (alpha-storage-16: lookup binds the lowest id
 * forever, so a silently-accepted duplicate would strand the second
 * table's rows); a counter-row read failure propagates instead of
 * being flattened into "0 tables" (alpha-storage-15). */
int a_catalog_create_table(ACatalog*, const ATableDef* def, u64* id_out);
int a_catalog_alter_table(ACatalog*, u64 table_id, const ATableDef* def);
int a_catalog_drop_table(ACatalog*, u64 table_id);

/* readers (local db; A_ERR_NOTFOUND if absent).
 * a_catalog_get on a table whose descriptor write is still in flight
 * (header row applied, chunk rows not yet — the writer's documented
 * retryable window, one raft entry per row) returns A_ERR_NOTFOUND:
 * poll, per the pump-and-re-poll discipline (alpha-storage-28 — the
 * same window used to read as A_ERR_CORRUPT, a false alarm on every
 * mid-DDL probe of a healthy cluster; A_ERR_CORRUPT stays reserved
 * for bytes that read wrong). a_catalog_lookup propagates counter-row
 * read errors (never masks them as absence). */
int a_catalog_lookup(ACatalog*, const char* name, ATableDef* out);
int a_catalog_get(ACatalog*, u64 table_id, ATableDef* out);
int a_catalog_count(ACatalog*);

/* per-table object registration (RLS policies, index defs, ledger
 * bindings): opaque versioned blobs addressed by (table_id, kind, slot) */
int a_catalog_put_meta(ACatalog*, u64 table_id, u32 kind, u32 slot,
                       const u8* blob, u32 len);
int a_catalog_get_meta(ACatalog*, u64 table_id, u32 kind, u32 slot,
                       u8* buf, u32 cap, u32* len_out);
int a_catalog_del_meta(ACatalog*, u64 table_id, u32 kind, u32 slot);

/* meta kinds. Kind 0 is the table descriptor itself (a_catalog uses it
 * internally; declared here so the catalog and the meta grid below stay
 * in one place). */
#define A_CAT_META_TABLE       0
#define A_CAT_META_RLS         1
#define A_CAT_META_INDEX       2
#define A_CAT_META_LEDGER      3
#define A_CAT_META_VIEW        4
/* v2.1.1 wave 4B: the system-view registration row — one blob per view at
 * (vid+i, A_CAT_META_SYSVIEW, 0), the durable freeze of the view's metric
 * set + key folds (the edge registry's A_EDGE_KIND pattern; the in-code
 * spec remains authoritative, the blob makes it auditable + replayable). */
#define A_CAT_META_SYSVIEW     6
/* alpha TTL/triggers mission: the trigger registry row — one blob per
 * trigger at (A_TRG_TABLE, A_CAT_META_TRIGGER, 64*i), the same 64-slot
 * grid law the edge registry (kind 5) uses. Layout + codec: sql.c's
 * trigger section. */
#define A_CAT_META_TRIGGER     8

/* Meta storage grid (v1 client path carries one u64 pair per submit, so
 * blobs larger than one value are chunked): a meta blob occupies slots
 * [slot, slot+ceil(len/504)) with slot % 64 == 0 as the BASE slot —
 * blobs are addressed by their base slot, 504 payload bytes per slot,
 * and a put first DELETES the old slot range, then writes the new one
 * (a torn statement leaves the meta absent and retryable, never mixed
 * with stale chunks). Wave 2's blob-capable client path collapses this
 * grid back to one row. */
#define A_CAT_META_CHUNK_BYTES 504
#define A_CAT_META_SLOT_GRID  64

/* row-key layout: with v1's u64 keys, catalog tables partition their rows
 * across the group's key range by a 64-bit folding of the encoded tuple
 * key (a_tup_key_prefix). This mapping is the single chokepoint Wave 2
 * replaces when the storage engine gains tuple keys. */
u64  a_catalog_fold_key(u64 table_id, const u8* tuple_key, u32 klen);

/* descriptor row codecs (band payloads) */
u32  a_cat_table_encode(u8* buf, u32 cap, const ATableDef*);
int  a_cat_table_decode(const u8* buf, u32 len, ATableDef*);

/* ===================== v2.1.1 wave 4B: system views =====================
 * sys.stats / sys.txns / sys.gc / sys.last_error are system views over
 * in-process counters the engine ALREADY maintains — zero new engine
 * paths. a_catalog_sysview_register bands the four views as ORDINARY
 * catalog tables at
 * FIXED ids vid..vid+3 (the edge-registry law: reserved ids far outside
 * the dense counter range, so a_catalog_count/lookup's [1,counter] world
 * is untouched), each carrying the frozen 2-column layout
 *   (key TEXT, value INT) = (A_COL_STR, A_COL_I64), nkeycols 1:
 *   sys.stats (id vid+0): pool_hit_rate_pct, evictions, loads, reads,
 *                         writes, wal_bytes, jit_kernels,
 *                         jit_coverage_pct, parallel_shard_us
 *   sys.txns  (id vid+1): last_tx, ver_seq, nsnaps, ckpt_tx
 *   sys.gc    (id vid+2): alloc_top, freelist_n, gc_next, corruptions
 *   sys.last_error (id vid+3, alpha wave-3): err_id, err_position,
 *                         err_severity, err_context, err_total, err_tx
 *
 * sys.last_error's readers are the error system's public accessors
 * (include/error.h): err_id is the stable ALECTO-EXXXX number
 * (docs/reference/ERRORS.md is its decoder ring; 0 = nothing raised since boot),
 * err_position the last raise's 1-based byte offset, err_severity the
 * A_ERRSEV_* level, err_context the context chain's frame count at the
 * raise (the chain text rides the HTTP JSON envelope + the
 * ALECTO_ERR_DEBUG log), err_total the monotone raise count, err_tx
 * the latest committed tx at statement time. The full structured
 * record does NOT ride the u64 metric grid — the grid's law is one
 * public accessor per number; the identity (the id) is the lookup key
 * into docs/reference/ERRORS.md.
 *
 * ROW KEYS (the v1 spelling of a TEXT key in the u64 layout): a metric
 * row's physical key is a_sql_band(vid+i) | sv_key, where sv_key is
 * a_catalog_sysview_key(vid+i, name) — the 40-bit fold of the metric
 * name bytes (plan.c's A_SQL_KEY_BITS law; logical keys are 40-bit).
 *
 * VALUES: every number is read from the documented public accessor AT
 * STATEMENT TIME (the refresh below runs inside a_catalog_lookup, which
 * the planner resolves FROM through — so the rows a scan sees are stamped
 * by the same statement, no stale epoch). Accessors per metric:
 *   pool_hit_rate_pct  100*ra_hits/(ra_hits+loads) over a_pool_stat_ra_hits
 *                      + a_pool_stat_load — the I/O-avoidance share of
 *                      the pool's observable reference outcomes. A true
 *                      all-pins hit rate needs a cumulative pin counter
 *                      in pool.c (deferred: named in the 4B report);
 *   evictions/loads    a_pool_stat_evict / a_pool_stat_load;
 *   reads/writes       a_db_env(db)->io.reads / io.writes (env.h's
 *                      documented public I/O counters);
 *   wal_bytes          a_db_wal_bytes(db) (own WAL; 0 in raft mode);
 *   jit_kernels        a_jit_xstat(AJS_COMPILED); jit_coverage_pct =
 *                      100*compiled/attempts, 0 when attempts==0;
 *   parallel_shard_us  a_parallel_shard_us(the pool handed to
 *                      a_catalog_sysview_set_parallel; 0 when unset);
 *   last_tx/ver_seq    a_db_latest_tx / a_debug_ver_seq;
 *   nsnaps/ckpt_tx     a_db_nsnaps / a_db_load_checkpoint;
 *   alloc_top          a_pool_alloc_top(a_db_tree(db)->pool);
 *   freelist_n         a_db_freelist_n; gc_next a_db_gc_next;
 *   corruptions        a_db_corruptions.
 *
 * STORE: rows live in a catalog-owned per-node ADb (the node's own env,
 * "<node dir>/sysviews", raft-mode cfg: no own WAL — nothing here needs
 * durability, every statement re-stamps), materialized through
 * a_db_apply(0, ops) — the same local-apply pattern src/index/vector.c
 * and src/storage/branch.c use — and retained by a refresh-driven
 * a_db_gc. Because the refresh writes THIS store and never the node db,
 * it cannot perturb the very counters the rows render. The embedder
 * SELECTs a view with the ordinary planner against the node's catalog
 * and executes against a_catalog_sysview_db (exec's db is a run
 * argument); RLS then composes exactly as on user tables — policies put
 * through a_catalog_put_meta(vid+i, A_CAT_META_RLS, slot 0) load in
 * plan build and evaluate per row in the executor, unchanged.
 *
 * NAMES: the canonical catalog names are sys.stats/sys.txns/sys.gc. The
 * v2.1 SQL lexer has no dotted identifiers, so a_catalog_lookup also
 * resolves the dialect aliases sys_stats/sys_txns/sys_gc; the dotted
 * spelling arrives with Wave 2's parser unfreeze with zero catalog
 * changes.
 *
 * REGISTRATION law: register is idempotent — descriptors and kind-6
 * rows that already match are skipped (re-register after close/reopen
 * re-stamps only what differs); a follower with the rows already
 * replicated registers read-only. Band collisions (view vs view, view
 * vs any catalog table) and 40-bit metric-key collisions are refused
 * loudly (A_ERR_TOOBIG). */
#define A_SYSVIEW_VID_BASE 0x5359u   /* reserved default ('SY'; outside the
                                      * counter range 1..1024; the edge
                                      * registry uses 0xA7E6 the same way) */

struct AParallel;                    /* parallel.h's opaque pool handle */

int   a_catalog_sysview_register(ACatalog*, u64 vid);
ADb*  a_catalog_sysview_db(ACatalog*);       /* the store the embedder
                                              * executes view scans against */
int   a_catalog_sysview_is_table(ACatalog*, u64 tid); /* 1 if tid is one of
                                              * the registered view vids
                                              * (wire-layer plan routing) */
void  a_catalog_sysview_set_parallel(ACatalog*, struct AParallel*);
u64   a_catalog_sysview_key(u64 vid, const char* metric_name);

/* ===================== alpha TTL mission: the side-row band ==============
 * Rows of TTL-enabled tables carry their expiry in a SIDE ROW at
 *   A_TTL_BAND | ((table_id & 0xFFFF) << 40) | logical_key
 * (the plan.c 40-bit key law — the physical row is band|key40, the side
 * row re-addresses the same key40 under the TTL band). Value = the
 * absolute expiry, seconds on the db's TTL clock (db.h's clock law).
 * The BAND CONSTANT lives in db.h (the storage layer owns it — db.c
 * must not include this header; see db.h's TTL section for the
 * reservation + injectivity laws). */

/* alpha triggers mission: the trigger registry's reserved table id —
 * the edge registry's A_EDGE_TABLE pattern (outside the dense counter
 * range, unique mod 2^16 against 0x5359/0xA7E6). */
#define A_TRG_TABLE 0x7252ull

/* alpha TTL mission: register every catalog table with ttl > 0 on the
 * db's TTL engine (a_ttl_register, db.h) and — when the db is raft-mode
 * (the node's own db) — the sweep sink that submits sweep DELETEs
 * through a_node_client_submit (durable, replicated; NOT a local
 * a_db_apply side channel). IDEMPOTENT + COUNTER-GATED: the catalog's
 * id counter is re-read per call and the full descriptor rescan only
 * runs when it moved (CREATE TABLE is the only TTL DDL this wave), so
 * the daemon may call this every maintenance second at counter-read
 * cost. Standalone dbs keep the in-db commit path (a_db_commit) for
 * sweep deletes and never use the sink. */
int a_catalog_ttl_attach(ACatalog*, ADb*);

#endif

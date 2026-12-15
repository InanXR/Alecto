/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SQL_H
#define A_SQL_H
#include "alecto.h"
#include "variant.h"
#include "wal.h"

/* alpha A4: the index DDL surface needs these handles; forward
 * typedefs keep sql.h free of the storage/cluster include graph (the
 * full definitions live in catalog.h/db.h, which include sql.h's
 * consumers — plan.h — not sql.h itself). */
typedef struct ACatalog ACatalog;
typedef struct ADb ADb;
/* alpha triggers mission: the trigger engine's collaborators — edge.h
 * (AEdge) and wasm_vm.h (AWasmHost) include this header's consumers,
 * so the tags are forward-declared here the same way (the declarations
 * below take pointers only). */
struct AEdge;
struct AWasmHost;

/* SQL frontend: PostgreSQL-compatible dialect parser producing a typed
 * AST. Wave 2 scope: DDL/DML, SELECT with JOIN (inner/left/semi/anti),
 * GROUP BY + HAVING, ORDER BY, LIMIT/OFFSET, WITH (CTEs), window
 * functions (row_number, rank over PARTITION BY ... ORDER BY ...),
 * RETURNING, and the multi-model extensions listed below. The planner
 * (plan.h) consumes this AST. */

typedef enum {
    SQL_SELECT, SQL_INSERT, SQL_UPDATE, SQL_DELETE,
    SQL_CREATE_TABLE, SQL_DROP_TABLE, SQL_ALTER_TABLE,
    SQL_CREATE_VIEW, SQL_CREATE_LIVE_VIEW, SQL_CREATE_INDEX,
    SQL_BRANCH, SQL_TRANSFER,   /* multi-model statements */
    SQL_TRUNCATE,               /* alpha D2: TRUNCATE TABLE */
    /* ---- alpha TTL/triggers mission (appended; existing values
     * unchanged — the plan.h law) ---- */
    SQL_CREATE_TRIGGER,         /* alpha triggers: CREATE TRIGGER … */
    SQL_DROP_TRIGGER,           /* alpha triggers: DROP TRIGGER name    */
} ASqlKind;

typedef enum {
    SX_NUM, SX_STR, SX_PARAM,        /* $1-style placeholders */
    SX_COL, SX_BINOP, SX_UNOP,
    SX_FUNC,                        /* includes window fns */
    SX_CASE,
    SX_VARIANT_PATH,                /* doc->>'$.agent.step' */
} ASqlExprKind;

typedef enum {
    SOP_AND, SOP_OR, SOP_NOT,
    SOP_EQ, SOP_NE, SOP_LT, SOP_LE, SOP_GT, SOP_GE,
    SOP_ADD, SOP_SUB, SOP_MUL, SOP_DIV, SOP_MOD,
    SOP_LIKE, SOP_IN, SOP_IS_NULL, SOP_IS_NOT_NULL,
    SOP_COSINE, SOP_L2, SOP_DOT,    /* <=> <-> <#> */
} ASqlOp;

typedef struct ASqlExpr ASqlExpr;
struct ASqlExpr {
    ASqlExprKind kind;
    ASqlOp op;
    ASqlExpr *l, *r;
    u64 num;
    char* str; u32 str_len;
    char* col;                          /* column / ident */
    char* path;                         /* variant path or window spec */
    ASqlExpr* args[8]; u8 nargs;
    struct { char* name; u32 n; } list[16];   /* IN lists */
};

typedef struct ASqlSelectItem { ASqlExpr* e; char* alias[32]; } ASqlSelectItem;

typedef struct ASqlStmt ASqlStmt;
struct ASqlStmt {
    ASqlKind kind;
    /* SELECT */
    ASqlSelectItem items[32]; u8 n_items;
    ASqlExpr* from_table;               /* base table ident (+ optional alias) */
    struct { ASqlStmt* sub; char* name; u8 recursive; } ctes[8]; u8 n_ctes;
    /* ^ item 18: WITH RECURSIVE — the parser marks the slot; the planner
     * lowers it to the P_RECURSIVE worklist driver (plan.h) and the
     * executor iterates seed/term with the depth cap + cycle guard */
    struct { ASqlExpr* cond; u8 join_kind; char* table; char* alias; } joins[8]; u8 n_joins;
    ASqlExpr* where;
    ASqlExpr* group_by[16]; u8 n_group;
    ASqlExpr* having;
    struct { ASqlExpr* e; int desc; } order_by[16]; u8 n_order;
    u64 limit, offset;
    /* alpha D2: SELECT DISTINCT + set operations. set_op: 0 none,
     * 1 UNION, 2 INTERSECT, 3 EXCEPT; set_all: the UNION/INTERSECT/
     * EXCEPT ALL flag; set_rhs: the right-hand SELECT (own registry,
     * freed with the statement). Chains (a UNION b UNION c) parse
     * recursively into set_rhs; the planner lowers ONE level. */
    u8 distinct;
    u8 set_op;
    u8 set_all;
    ASqlStmt* set_rhs;
    /* DML / DDL / multi-model */
    char table[A_NAME_MAX];
    ASqlExpr* set_vals[32]; u8 n_set;
    char cols[16][32]; u8 n_cols;
    ASqlExpr* rows[64]; u8 n_rows;         /* INSERT values */
    char* as_of_branch;
    u64 as_of_tx;
    char* target_branch;
    /* alpha TTL mission: CREATE TABLE … TTL <seconds> — the table's
     * default row TTL (0 = absent = the pre-feature statement shape;
     * stmt_alloc zeroes, so every existing parse is unchanged). */
    u64 ttl;
    /* alpha triggers mission: CREATE TRIGGER … EXECUTE edge_function
     * '<fn>' — the target function name (arena-owned, the target_branch
     * pattern; s->table carries the TRIGGER name, s->from_table the ON
     * table). NULL on every other statement kind. */
    char* trig_fn;
    ASqlStmt* next;                        /* statement chain (; separated) */
};

/* parse: returns A_OK with *out (callee frees via a_sql_free) or the
 * 1-based byte offset of the error in *err_pos and a message in err. */
int  a_sql_parse(const char* sql, u32 len, ASqlStmt** out,
                 char* err, u32 err_cap, u32* err_pos);
void a_sql_free(ASqlStmt*);

/* ============ alpha wave-2 (D1): table statistics ========================
 * a_sql_analyze scans one table's band at the head snapshot and stores
 * the blob in the catalog meta grid (kind A_SQL_META_STATS, slot 0).
 * The planner reads it for EXPLAIN cost estimates; the numbers are
 * ESTIMATES — as of the analyze call, exactly like PostgreSQL's
 * ANALYZE. Row counts and key bounds are exact at collection; the
 * value-width average is a storage-shape hint (significant-byte width,
 * q8 fixed point). Absent stats leave the planner on its uniform
 * prior. */
#define A_SQL_META_STATS  7      /* catalog meta kind (the 1..0xFF grid) */

typedef struct ASqlStats {
    u64 nrows;         /* rows at collection time */
    u64 kmin, kmax;    /* logical key bounds */
    u64 avg_width_q8;  /* avg significant bytes of the value, << 8 */
    u64 taken_tx;      /* the head tx the scan ran at */
} ASqlStats;

int a_sql_analyze(ACatalog* cat, ADb* db, u64 table_id);
int a_sql_stats_get(ACatalog* cat, u64 table_id, ASqlStats* out);

/* ============ alpha wave-2 (A4): secondary indexes ======================
 * CREATE INDEX name ON table (column) — the parser produces
 * SQL_CREATE_INDEX with the name in stmt->table, the table in
 * from_table->col and the column in cols[0]; the execution lives here.
 *
 * STORAGE: one dedicated index ADb per index ("<base db dir>.idx.<name>"
 * on the base db's env). Entry keys are the LOSSLESS packing
 *   entry key   = h24(value) << 40 | primary_key        (u64, unique
 *                 per row — h24 collisions are legal false positives,
 *                 scope note 3; the key is never truncated, so no
 *                 false negatives are possible)
 *   entry value = the row's logical key
 * so probes are one btree range scan [h24(C)<<40, h24(C)<<40 | 2^40-1]
 * followed by a row fetch and the MANDATORY predicate recheck. The
 * 40-bit-per-row band model cannot carry a (value, key) compound
 * losslessly (any in-band packing truncates the key and loses rows on
 * collision); the dedicated key space does, at the cost of a second db
 * per index — the documented alpha trade.
 *
 * DURABILITY (standalone/single-node, the alpha scope): maintenance
 * commits in the crash-safe phase order — index-entry PUTs BEFORE the
 * base batch, index-entry DELs AFTER it. A crash can therefore leave a
 * STALE entry (an entry whose row is gone or changed) — a false
 * positive the recheck drops — but never a MISSING entry (a false
 * negative would be a silently wrong answer). REPLICATION/CLUSTER:
 * the base row ops ride raft, the index db's writes do not; the apply
 * path must fan a combined batch out to the index db — BROKERED to
 * the storage/consensus agents (db.c/cluster.c), documented in the
 * wave report. Ranges on the indexed column stay on the scan path:
 * hash entry keys carry no value order (documented boundary). */
typedef struct ASqlIndexDef {
    char name[A_NAME_MAX];
    u64  table_id;
    u64  column;     /* the indexed column, hashed the band way
                      * (a_sql_band(col_index)); alpha indexes the VALUE
                      * column only (col_index 1) */
    u8   col_index;   /* 1 = the value column */
} ASqlIndexDef;

/* DDL execution (the parser owns the syntax; this owns the effects).
 * A_OK on success. Errors: NOTFOUND unknown table/column, TOOBIG wrong
 * shape / too many indexes / name too long, CORRUPT band collision
 * (the index id fold hits a table or another index). */
int  a_sql_create_index(ACatalog* cat, ADb* base_db, u64 table_id,
                        const char* name, const char* column);
int  a_sql_drop_index(ACatalog* cat, ADb* base_db, u64 table_id,
                      const char* name);

/* registry readers (the planner's lookup path) */
int  a_sql_index_get(ACatalog* cat, u64 table_id, u32 ordinal,
                     ASqlIndexDef* out);   /* A_ERR_NOTFOUND past the end */
u32  a_sql_index_count(ACatalog* cat, u64 table_id);

/* open the index's dedicated db (a fresh handle per call — no cached
 * global state; the alpha trade is documented above). NULL on failure. */
ADb* a_sql_index_db_open(ADb* base_db, const char* name);

/* entry-key packing (public: the executor, the planner and the
 * maintenance path must agree bit-for-bit) */
u64  a_sql_index_entry_key(u64 value, u64 primary_key);

/* write maintenance: apply one batch of base-table ops THROUGH the
 * index (the crash-safe phase order above; the base batch commits
 * between the phases). Returns A_OK when the whole choreography
 * committed; the base db is untouched when an error hits before the
 * base phase, and the index may hold stale (benign) entries when an
 * error hits after it. */
int  a_sql_index_maint(ACatalog* cat, ADb* base_db, u64 table_id,
                       u32 n_ops, const AWalOp* ops);

/* ============ alpha wave-2 (D2): TRUNCATE + ALTER ========================
 * TRUNCATE TABLE t: fast delete-all through the existing commit
 * machinery — one full-band scan, batched AWAL_DEL commits (the
 * session chunk law). Rows committed through a_sql_index_maint had
 * their entries deleted the same way; rows written by OTHER paths
 * leave STALE entries (benign: the probe recheck drops them — a
 * truncated row is never fetched).
 *
 * ALTER TABLE t ADD COLUMN name type / DROP COLUMN name: catalog
 * metadata through a_catalog_alter_table. The alpha storage row stays
 * (k,v): a table that grows past 2 columns is catalog-legal but the
 * SELECT surface honestly rejects it (TOOBIG) until Wave 2's tuple
 * rows; variant paths (->>) resolve through the VARIANT column the
 * same way they always have. DROP COLUMN that returns the table to
 * the (k,v) shape restores SELECT planning. */
int a_sql_truncate(ADb* db, u64 table_id);
int a_sql_alter_add_column(ACatalog* cat, u64 table_id,
                          const char* name, u8 col_type);
int a_sql_alter_drop_column(ACatalog* cat, u64 table_id,
                            const char* name);

/* ============ alpha triggers mission: WASM row triggers ================
 * CREATE TRIGGER name AFTER INSERT ON table FOR EACH ROW
 *   EXECUTE edge_function 'fn'
 *
 * The database reacts to its own data: on every standalone commit
 * carrying a PUT to a trigger-registered table's band, the engine
 * (this file) invokes the registered edge function 'fn' with the row
 * (logical key, value) as two u64 arguments; the function's return is
 * its verdict (0 = allow, nonzero = VETO — the commit fails with
 * A_ERR_BUSY, nothing staged), and its imports may read and write:
 *   ("alecto", "trig_read")  (table_id, key)        -> value (0 absent)
 *   ("alecto", "trig_write") (table_id, key, value) -> 0 queued / else refused
 * Writes join the SAME transaction — the hook fires inside a_db_commit
 * BEFORE the first staged record (db.h's ADbTrigHook law), so trigger
 * effects are crash-atomic with the triggering batch, and the trigger
 * reads see the PRE-batch state (the triggering row itself arrives as
 * an argument — the "AFTER INSERT" names the row event, not a
 * post-apply timing promise; the same-op-stream atomicity is the law).
 *
 * REGISTRY: catalog band rows at (A_TRG_TABLE, A_CAT_META_TRIGGER,
 * 64*i) — the edge registry's storage pattern (catalog.h carries the
 * constants). Row codec: 'ATRG' | ver | event | table_id | fn[96] |
 * name[96] (fixed 212 bytes, sql.c's codec).
 *
 * RECURSION BOUND: trigger-produced writes fire triggers in turn
 * (rounds); the engine caps the chain at A_TRG_DEPTH_MAX rounds and
 * fails the commit with A_ERR_TOOBIG past it — a trigger writing its
 * own table loops to the cap, never forever (documented; the
 * PostgreSQL max-stack-depth analog).
 *
 * SCOPE (alpha): event = AFTER INSERT only; the fire path is the
 * STANDALONE commit (a_db_commit — raft-mode dbs never fire: the
 * leader's submit-path expansion is brokered to the consensus agent).
 * a_sql_trigger_wire adds the trig_read/trig_write imports to the
 * caller's host — the SAME host handed to a_edge_open — and installs
 * the db hook; unwire before freeing the host/engine. */
#define A_TRG_EVENT_AFTER_INSERT 1u
#define A_TRG_MAX        64      /* registry rows (the 64-slot grid) */
#define A_TRG_DEPTH_MAX  8       /* trigger-chain rounds before TOOBIG */

typedef struct ASqlTriggerDef {
    char name[A_NAME_MAX];        /* trigger name (unique)     */
    char fn[A_NAME_MAX];          /* edge function name        */
    u64  table_id;
    u32  event;                   /* A_TRG_EVENT_*              */
    u32  slot;                    /* registry base slot (64*i)  */
} ASqlTriggerDef;

/* DDL: write the catalog row (validation: table + edge fn exist, name
 * unique, event supported); a wired engine updates its live registry. */
int  a_sql_create_trigger(ACatalog* cat, struct AEdge* edge,
                          const char* name, const char* table,
                          const char* fn, u32 event);
int  a_sql_drop_trigger(ACatalog* cat, const char* name);
/* registry readers (catalog rows — the wire path and tests) */
u32  a_sql_trigger_count(ACatalog* cat);
int  a_sql_trigger_get(ACatalog* cat, u32 ordinal, ASqlTriggerDef* out);

/* the engine: load the registry, add trig_read/trig_write to the host,
 * install the db's commit hook (db.h's ADbTrigHook). The engine ctx
 * is heap-owned and freed by a_sql_trigger_unwire — wire once per db,
 * unwire before freeing the host or closing the db. */
int  a_sql_trigger_wire(ADb* db, ACatalog* cat, struct AEdge* edge,
                        struct AWasmHost* host);
void a_sql_trigger_unwire(ADb* db);

#endif

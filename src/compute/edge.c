/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2.1 wave 3D — edge compute registry (the frozen edge.h contract).
 *
 * Named WASM functions stored as content-addressed blobs, invocable from
 * SQL (SELECT edge_fn('name', val) — the SQL bridge below), from
 * validators and from post-commit reactions. Per-invocation isolation:
 * every a_edge_call loads a FRESH AWasm instance with the function's
 * fuel_budget (wasm_vm.h keeps fuel as an instance-lifetime budget, so
 * per-invocation caps require per-invocation instances), runs it under
 * the host its class allows, and frees it. Deterministic: same module
 * bytes + same args => same result (content-addressed blobs are
 * immutable; fresh instances carry zero latent state).
 *
 * =============================== storage =================================
 * Module bytes: the blob store (a_blob_put, content-addressed SHA-256,
 * one ref per registration; re-register same content = dedup no-op,
 * re-register different content unrefs the old id). The registration
 * row lives in the catalog band: a_catalog_put_meta at
 * (A_EDGE_TABLE, A_EDGE_KIND, 64*i) — a 181-byte record:
 *     u32 magic 'AEDG' | u32 fuel | u32 nargs | u32 nrets | u32 class
 *     char id[65] (ascii blob id) | char name[96]
 * Rows are committed through the node's normal raft path (put_meta
 * submits; durability arrives with the ack — same contract as the rest
 * of the catalog). a_edge_open replays rows into its in-memory table,
 * so registrations survive close/reopen.
 *
 * ====================== capability model (validators) ===================
 * a_edge_set_validator binds a C hook (AEdgeValidatorFn) to a named
 * WASM function and stamps the registration A_EDGE_PURE: every
 * a_edge_call of that function loads the module under a PURE host —
 * an empty import registry ("no write imports registered for
 * validators"); a validator module that imports anything fails the
 * load loudly with A_ERR_NOTFOUND. The hook wrapper (caller-side)
 * receives (key, value, arg), invokes a_edge_call with those three
 * arguments and returns the WASM result: 0 = allow, nonzero = reject.
 * a_edge_set_reaction binds the post-commit hook the same way (the
 * registration keeps its import class; reactions may write).
 *
 * ============================= hot-path JIT ==============================
 * Each registry entry counts invocations; on the 3rd (the wasm JIT's
 * documented threshold) the exported function compiles once through
 * a_wjit_compile and the compiled code is cached on the entry — it is
 * instance-agnostic (the AWasm arrives as an argument), so every later
 * per-invocation instance runs native while keeping exact per-call
 * fuel accounting. Compilation consumes no fuel.
 *
 * ============================= SQL bridge ================================
 * SELECT edge_fn('name', ARG) FROM t [WHERE ...] lowers through the
 * frozen planner: a_edge_sql rewrites the parsed select item to ARG,
 * so a_plan_build emits the scan (+filters) and — for a non-identity
 * ARG — a P_PROJECT computing (k, ARG) per row via the executor's
 * function-call path (P_PROJECT cond = SX_FUNC("proj", 2 args)). The
 * executor drives the plan; edge.c's batch sink calls a_edge_call per
 * projected row (the registered function's nargs picks the argument
 * shape: 1 => {ARG}, 2 => {k, ARG}) and streams (k, result) rows to
 * the caller's sink. The function name literal must be a registered
 * edge function; the module's export must match the row's signature.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "edge.h"
#include "blob.h"
#include "exec.h"
#include "sql.h"
#include <strings.h>

/* ------------------------------ row space -------------------------------- */

#define A_EDGE_TABLE 0xA7E6ull     /* reserved edge registry id (catalog
                                    * counter range starts at 1 and stays
                                    * dense; this id is far outside it) */
#define A_EDGE_KIND  5u            /* meta-kind 5 = edge registration */
#define A_EDGE_MAGIC 0x41454447u   /* 'AEDG' */
#define A_EDGE_MAX   64            /* registrations per registry */
#define A_EDGE_ROW_BYTES (5*4 + 65 + A_NAME_MAX)

/* wasm_jit.c (sibling compute module; declared here the same way exec.c
 * declares a_jit_compile_sql — no frozen header carries it) */
typedef struct AWjit AWjit;
typedef struct AWjitFn AWjitFn;
extern AWjit*   a_wjit_new(void);
extern void    a_wjit_free(AWjit*);
extern int     a_wjit_compile(AWjit*, const u8* bytes, u32 len,
                              const char* func, AWjitFn** out);
extern int     a_wjit_run(AWjitFn*, AWasm* w, const u64* args, u32 nargs,
                          u64* rets, u32 nrets);
extern void    a_wjit_fn_free(AWjitFn*);

typedef struct AEdgeEnt {
    char name[A_NAME_MAX];
    char id[65];                  /* blob content id (ascii sha256)     */
    u8*  bytes;                   /* module bytes cache (immutable)     */
    u32  len;
    u32  slot;                    /* catalog base slot (64-grid)        */
    u32  fuel, nargs, nrets, cls;
    u32  calls;                   /* invocation counter (JIT threshold) */
    AWjitFn* jfn;                 /* cached compiled code                */
    int  jtried;
    int  has_v, has_r;
    AEdgeValidatorFn vfn; void* vctx; u64 varg;
    AEdgeReactFn     rfn; void* rctx; u64 rarg;
} AEdgeEnt;

struct AEdge {
    ADb*        db;
    ACatalog*   cat;
    AWasmHost*  full;             /* the host a_edge_open received      */
    AWasmHost*  pure;             /* empty registry: validator mode     */
    ABlobStore* blobs;
    AWjit*      jit;
    AEdgeEnt    fn[A_EDGE_MAX];
    u32         nfn;
};

/* ------------------------------ row codec -------------------------------- */

static void edge_row_encode(u8* buf, u32 fuel, u32 nargs, u32 nrets,
                            u32 cls, const char* id, const char* name){
    memset(buf, 0, A_EDGE_ROW_BYTES);
    a_put_le32(buf + 0,  A_EDGE_MAGIC);
    a_put_le32(buf + 4,  fuel);
    a_put_le32(buf + 8,  nargs);
    a_put_le32(buf + 12, nrets);
    a_put_le32(buf + 16, cls);
    memcpy(buf + 20, id, 64);
    memcpy(buf + 84, name, strlen(name));
}

static int edge_row_decode(const u8* buf, u32 len, u32* fuel, u32* nargs,
                           u32* nrets, u32* cls, char* id, char* name){
    if (len != A_EDGE_ROW_BYTES) return A_ERR_CORRUPT;
    if (a_get_le32(buf) != A_EDGE_MAGIC) return A_ERR_CORRUPT;
    *fuel  = a_get_le32(buf + 4);
    *nargs = a_get_le32(buf + 8);
    *nrets = a_get_le32(buf + 12);
    *cls   = a_get_le32(buf + 16);
    memcpy(id, buf + 20, 64); id[64] = 0;
    memcpy(name, buf + 84, A_NAME_MAX); name[A_NAME_MAX - 1] = 0;
    return A_OK;
}

/* ------------------------------ blob cache ------------------------------- */

typedef struct EdgeGet { u8* buf; u64 off; int rc; } EdgeGet;

static int edge_get_chunk(void* ctx, u64 offset, const u8* chunk, u32 n){
    EdgeGet* g = (EdgeGet*)ctx;
    if (offset != g->off){ g->rc = A_ERR_CORRUPT; return 1; }
    memcpy(g->buf + g->off, chunk, n);
    g->off += n;
    return 0;
}

static int edge_load_bytes(AEdge* e, const char* id, u8** out, u32* len_out){
    *out = NULL; *len_out = 0;
    u64 size = 0;
    int rc = a_blob_size(e->blobs, id, &size);
    if (rc != A_OK) return rc;
    if (size == 0 || size > (1u << 20)) return A_ERR_TOOBIG;
    u8* buf = (u8*)malloc((size_t)size);
    if (!buf) return A_ERR_NOMEM;
    EdgeGet g = { buf, 0, A_OK };
    rc = a_blob_get(e->blobs, id, edge_get_chunk, &g);
    if (rc != A_OK || g.rc != A_OK || g.off != size){
        free(buf);
        return rc == A_OK ? (g.rc != A_OK ? g.rc : A_ERR_CORRUPT) : rc;
    }
    *out = buf;
    *len_out = (u32)size;
    return A_OK;
}

/* ------------------------------ open/close ------------------------------- */

AEdge* a_edge_open(ADb* db, ACatalog* cat, AWasmHost* host){
    if (!db || !cat || !host) return NULL;
    AEdge* e = (AEdge*)calloc(1, sizeof *e);
    if (!e) return NULL;
    e->db = db;
    e->cat = cat;
    e->full = host;
    e->pure = a_wasm_host_new();
    e->blobs = a_blob_open(db, cat, NULL);
    e->jit = a_wjit_new();
    if (!e->pure || !e->blobs || !e->jit){ a_edge_close(e); return NULL; }

    /* replay registration rows (catalog band) into the in-memory table.
     * Scans the whole grid: unregisters leave holes, so the first gap
     * is not the end. */
    for (u32 i = 0; i < A_EDGE_MAX; i++){
        u8 buf[A_EDGE_ROW_BYTES + 8];
        u32 len = 0;
        if (a_catalog_get_meta(cat, A_EDGE_TABLE, A_EDGE_KIND, 64*i,
                               buf, sizeof buf, &len) != A_OK)
            continue;
        u32 fuel, nargs, nrets, cls;
        char id[65], name[A_NAME_MAX];
        if (edge_row_decode(buf, len, &fuel, &nargs, &nrets, &cls,
                            id, name) != A_OK)
            continue;                   /* foreign/torn row: skip loudly */
        if (e->nfn >= A_EDGE_MAX) break;
        AEdgeEnt* f = &e->fn[e->nfn++];
        snprintf(f->name, sizeof f->name, "%s", name);
        memcpy(f->id, id, 65);
        f->slot = 64*i;
        f->fuel = fuel; f->nargs = nargs; f->nrets = nrets; f->cls = cls;
    }
    return e;
}

void a_edge_close(AEdge* e){
    if (!e) return;
    for (u32 i = 0; i < e->nfn; i++){
        free(e->fn[i].bytes);
        if (e->fn[i].jfn) a_wjit_fn_free(e->fn[i].jfn);
    }
    if (e->jit) a_wjit_free(e->jit);
    if (e->blobs) a_blob_close(e->blobs);
    if (e->pure) a_wasm_host_free(e->pure);
    free(e);
}

/* ------------------------------ register --------------------------------- */

static AEdgeEnt* edge_find(AEdge* e, const char* name){
    for (u32 i = 0; i < e->nfn; i++)
        if (strcmp(e->fn[i].name, name) == 0) return &e->fn[i];
    return NULL;
}

/* next registration slot: derived from the in-memory table (the writer
 * is single-threaded per handle; catalog rows apply async through raft,
 * so reading them back for allocation would see stale state and hand
 * out colliding slots). Unregistered slots are not reused — the grid
 * holds 64 registrations per registry, far beyond the v2.1 surface. */
static u32 edge_next_slot(AEdge* e){
    u32 slot = 0;
    for (u32 i = 0; i < e->nfn; i++)
        if (e->fn[i].slot + 64u > slot) slot = e->fn[i].slot + 64u;
    return slot;
}

int a_edge_register(AEdge* e, const char* name,
                    const u8* wasm_bytes, u32 wasm_len,
                    u32 fuel_budget, u32 nargs, u32 nrets){
    if (!e || !name || !wasm_bytes || wasm_len < 8) return A_ERR_IO;
    if (!name[0] || strlen(name) >= A_NAME_MAX) return A_ERR_TOOBIG;
    if (fuel_budget == 0 || fuel_budget > A_WASM_MAX_FUEL) return A_ERR_TOOBIG;

    /* loud validation: the module must load and export `name` with the
     * declared signature (nargs/nrets pin the wasm_vm.h calling conv).
     * A_ERR_CORRUPT = signature mismatch, A_ERR_NOTFOUND = no export;
     * A_OK or a trap means the signature matched (the probe runs on a
     * throwaway instance; its side effects are unobservable). */
    AWasm* w = a_wasm_load(e->full, wasm_bytes, wasm_len, fuel_budget);
    if (!w) return A_ERR_TOOBIG;
    u64 pargs[16], prets[8];
    memset(pargs, 0, sizeof pargs);
    int rc = a_wasm_call(w, name, pargs, nargs, prets, nrets);
    a_wasm_free(w);
    if (rc == A_ERR_NOTFOUND || rc == A_ERR_CORRUPT) return rc;

    char id[65];
    rc = a_blob_put(e->blobs, wasm_bytes, wasm_len, id);
    if (rc != A_OK) return rc;

    AEdgeEnt* f = edge_find(e, name);
    if (f){
        /* idempotent on name: replace in place at the SAME slot */
        u8 row[A_EDGE_ROW_BYTES];
        edge_row_encode(row, fuel_budget, nargs, nrets, f->cls, id, name);
        rc = a_catalog_put_meta(e->cat, A_EDGE_TABLE, A_EDGE_KIND, f->slot,
                                row, A_EDGE_ROW_BYTES);
        if (rc != A_OK) return rc;
        if (strcmp(f->id, id) != 0) a_blob_unref(e->blobs, f->id);
        free(f->bytes);
        if (f->jfn){ a_wjit_fn_free(f->jfn); f->jfn = NULL; }
        memset(f->id, 0, sizeof f->id);
        snprintf(f->id, sizeof f->id, "%s", id);
        f->bytes = NULL; f->len = wasm_len;
        f->fuel = fuel_budget; f->nargs = nargs; f->nrets = nrets;
        f->calls = 0; f->jtried = 0;
        return A_OK;
    }
    if (e->nfn >= A_EDGE_MAX) return A_ERR_TOOBIG;
    u32 slot = edge_next_slot(e);
    if (slot / 64u >= A_EDGE_MAX) return A_ERR_TOOBIG;

    u8 row[A_EDGE_ROW_BYTES];
    edge_row_encode(row, fuel_budget, nargs, nrets, A_EDGE_WRITE, id, name);
    rc = a_catalog_put_meta(e->cat, A_EDGE_TABLE, A_EDGE_KIND, slot,
                            row, A_EDGE_ROW_BYTES);
    if (rc != A_OK) return rc;

    AEdgeEnt* nf = &e->fn[e->nfn++];
    memset(nf, 0, sizeof *nf);
    snprintf(nf->name, sizeof nf->name, "%s", name);
    memcpy(nf->id, id, 65);
    nf->slot = slot;
    nf->len = wasm_len;
    nf->fuel = fuel_budget; nf->nargs = nargs; nf->nrets = nrets;
    nf->cls = A_EDGE_WRITE;
    return A_OK;
}

int a_edge_lookup(AEdge* e, const char* name, AEdgeFn* out){
    if (!e || !name || !out) return A_ERR_IO;
    AEdgeEnt* f = edge_find(e, name);
    if (!f) return A_ERR_NOTFOUND;
    memset(out, 0, sizeof *out);
    snprintf(out->name, sizeof out->name, "%s", f->name);
    u64 h = 0;
    for (u32 i = 0; f->id[i]; i++) h = a_hash_mix64(h ^ (u64)(u8)f->id[i]);
    out->blob_id = h;                 /* derived from the ascii content id */
    out->fuel_budget = f->fuel;
    out->import_class = f->cls;
    out->nargs = f->nargs;
    out->nrets = f->nrets;
    return A_OK;
}

int a_edge_unregister(AEdge* e, const char* name){
    if (!e || !name) return A_ERR_IO;
    AEdgeEnt* f = edge_find(e, name);
    if (!f) return A_ERR_NOTFOUND;
    int rc = a_catalog_del_meta(e->cat, A_EDGE_TABLE, A_EDGE_KIND, f->slot);
    if (rc != A_OK) return rc;
    a_blob_unref(e->blobs, f->id);
    free(f->bytes);
    if (f->jfn) a_wjit_fn_free(f->jfn);
    *f = e->fn[--e->nfn];             /* swap-remove keeps the table dense */
    return A_OK;
}

/* ------------------------------- invoke ----------------------------------- */

int a_edge_call(AEdge* e, const char* name,
                const u64* args, u32 nargs, u64* rets, u32 nrets){
    if (!e || !name) return A_ERR_IO;
    AEdgeEnt* f = edge_find(e, name);
    if (!f) return A_ERR_NOTFOUND;
    if (nargs != f->nargs || nrets != f->nrets) return A_ERR_CORRUPT;

    if (!f->bytes){
        int rc = edge_load_bytes(e, f->id, &f->bytes, &f->len);
        if (rc != A_OK) return rc;
    }

    f->calls++;
    if (!f->jfn && !f->jtried){
        if (f->calls >= 3){
            AWjitFn* j = NULL;
            if (a_wjit_compile(e->jit, f->bytes, f->len, name, &j) == A_OK)
                f->jfn = j;
            f->jtried = 1;
        }
    }

    AWasmHost* host = (f->cls == A_EDGE_PURE) ? e->pure : e->full;
    AWasm* w = a_wasm_load(host, f->bytes, f->len, f->fuel);
    if (!w) return A_ERR_NOTFOUND;    /* pure-mode: unresolved imports */

    int rc;
    if (f->jfn){
        rc = a_wjit_run(f->jfn, w, args, nargs, rets, nrets);
    } else {
        rc = a_wasm_call(w, name, args, nargs, rets, nrets);
    }
    a_wasm_free(w);
    return rc;
}

/* --------------------------- validator / reaction ------------------------- */

int a_edge_set_validator(AEdge* e, const char* fn_name,
                         AEdgeValidatorFn fn, void* ctx, u64 arg){
    if (!e || !fn_name || !fn) return A_ERR_IO;
    AEdgeEnt* f = edge_find(e, fn_name);
    if (!f) return A_ERR_NOTFOUND;
    /* validators are pure: stamp the class + persist the row first */
    u8 row[A_EDGE_ROW_BYTES];
    edge_row_encode(row, f->fuel, f->nargs, f->nrets, A_EDGE_PURE,
                    f->id, f->name);
    int rc = a_catalog_put_meta(e->cat, A_EDGE_TABLE, A_EDGE_KIND, f->slot,
                                row, A_EDGE_ROW_BYTES);
    if (rc != A_OK) return rc;
    f->vfn = fn; f->vctx = ctx; f->varg = arg; f->has_v = 1;
    f->cls = A_EDGE_PURE;
    return A_OK;
}

int a_edge_set_reaction(AEdge* e, const char* fn_name,
                        AEdgeReactFn fn, void* ctx, u64 arg){
    if (!e || !fn_name || !fn) return A_ERR_IO;
    AEdgeEnt* f = edge_find(e, fn_name);
    if (!f) return A_ERR_NOTFOUND;
    f->rfn = fn; f->rctx = ctx; f->rarg = arg; f->has_r = 1;
    return A_OK;
}

/* ------------------------------ SQL bridge -------------------------------- */

typedef struct EdgeSink {
    AEdge*      e;
    AEdgeEnt*   f;
    AExecRowFn user;
    void*      uctx;
    AExecOut    batch;
    u64         cargs[2];
    u64         cret;
    int         rc;      /* real error code (user early-stop is not one) */
    int         stopped;
} EdgeSink;

static void edge_bridge_flush(EdgeSink* s){
    if (s->batch.n == 0) return;
    int stop = s->user(s->uctx, &s->batch);
    s->batch.n = 0;
    if (stop) s->stopped = 1;
}

static int edge_bridge_sink(void* ctx, const AExecOut* b){
    EdgeSink* s = (EdgeSink*)ctx;
    for (u32 i = 0; i < b->n; i++){
        u64 k = b->rows[i].key, arg = b->rows[i].val;
        u32 na = 0;
        if (s->f->nargs == 1){
            s->cargs[0] = arg; na = 1;
        } else if (s->f->nargs == 2){
            s->cargs[0] = k; s->cargs[1] = arg; na = 2;
        } else {
            s->rc = A_ERR_TOOBIG;      /* not SQL-callable (documented) */
            return 1;
        }
        int rc = a_edge_call(s->e, s->f->name, s->cargs, na, &s->cret, 1);
        if (rc != A_OK){ s->rc = rc; return 1; }
        s->batch.rows[s->batch.n].key = k;
        s->batch.rows[s->batch.n].val = s->cret;
        s->batch.n++;
        if (s->batch.n == A_EXEC_BATCH) edge_bridge_flush(s);
        if (s->rc != A_OK || s->stopped) return 1;
    }
    return 0;
}

/* SELECT edge_fn('name', ARG) FROM t [WHERE ...] — see file header. */
int a_edge_sql(AEdge* e, ADb* db, u64 asof, const char* sql,
               AExecRowFn sink, void* sctx){
    if (!e || !db || !sql || !sink) return A_ERR_IO;

    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
    if (rc != A_OK) return rc;
    if (st->kind != SQL_SELECT || st->n_items != 1 || !st->items[0].e ||
        st->items[0].e->kind != SX_FUNC || !st->items[0].e->col ||
        strcasecmp(st->items[0].e->col, "edge_fn") != 0 ||
        st->items[0].e->nargs != 2 || !st->items[0].e->args[0] ||
        !st->items[0].e->args[1] ||
        st->items[0].e->args[0]->kind != SX_STR ||
        !st->items[0].e->args[0]->str){
        a_sql_free(st);
        return A_ERR_TOOBIG;
    }
    const char* fname = st->items[0].e->args[0]->str;
    AEdgeEnt* f = edge_find(e, fname);
    if (!f){ a_sql_free(st); return A_ERR_NOTFOUND; }
    if (f->nrets != 1 || (f->nargs != 1 && f->nargs != 2)){
        a_sql_free(st);
        return A_ERR_TOOBIG;
    }

    /* rewrite: project (k, ARG) — the planner lowers a non-identity ARG
     * to P_PROJECT itself (its function-call extension point); an ARG
     * of exactly `v` lowers to the identity scan. */
    st->items[0].e = st->items[0].e->args[1];
    APlan* plan = NULL;
    rc = a_plan_build(e->cat, st, NULL, &plan);
    a_sql_free(st);
    if (rc != A_OK) return rc;

    EdgeSink s;
    memset(&s, 0, sizeof s);
    s.e = e; s.f = f; s.user = sink; s.uctx = sctx;
    rc = a_exec_run(db, plan, asof, edge_bridge_sink, &s);
    a_plan_free(plan);
    if (rc != A_OK) return rc;
    if (s.rc != A_OK) return s.rc;
    edge_bridge_flush(&s);
    return s.rc;
}

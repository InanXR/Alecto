/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — transactional system catalog.
 *
 * Schemas, columns, indexes, RLS policies, ledger bindings and live views
 * live as replicated rows in the reserved key band A_CAT_BAND of group 0,
 * so DDL is serialized through the same raft log as DML and every catalog
 * row is atomic with the data it describes.
 *
 * ===== a_node_client_submit semantics (READ from src/consensus/cluster.c) =====
 * The client path is ASYNCHRONOUS: a_node_client_submit() returns A_OK as
 * soon as the op is accepted into the LOCAL leader's raft log (or A_ERR_BUSY
 * when this node is not the leader / has no pending slot), and the durable
 * ack surfaces LATER through the caller's callback, fired from apply_ent()
 * when raft commits — which requires the embedder's event loop to pump
 * (a_node_tick + transport input). The catalog therefore:
 *   - returns A_OK when every submit of a statement was accepted locally;
 *   - records each callback (granted vs refused) in the handle, so ack
 *     progress is observable to the embedder through catalog state;
 *   - requires the caller to pump and re-poll the readers (a_catalog_get /
 *     lookup / count) until the statement's rows are visible — the frozen
 *     header has no flush/await entry point, and v2's host-driven event
 *     model already obliges embedders to pump (see sim.c, alectod).
 * Note: a SINGLE-node cluster can never commit — raft advances commit only
 * in h_append_rep (follower acks) — so catalog writers need >=2 members.
 * Note: local submits do not stamp client/req into the raft op, so no
 * session row is written for catalog traffic; idempotence rests on the
 * node's req-id dedup table plus the serialized-DDL discipline below.
 *
 * ===== v1 storage discipline (the Wave-2 chokepoint) =====
 * Rows are u64 -> u64. The client path carries ONE (k,v) per submit, so a
 * descriptor blob of L bytes is stored as a LENGTH HEADER row plus ceil(L/8)
 * eight-byte chunk rows at consecutive slots, and "one DDL statement = one
 * client submit" from the header comment degrades to "one statement = one
 * ordered submit sequence" (each submit still atomic and replicated on its
 * own; report to orchestrator). Statement order:
 *   create : [cleanup of a torn same-id leftover] descriptor rows, then the
 *            id-counter row LAST (an id is only committed once its
 *            descriptor is durable; a crash mid-create leaves a retryable
 *            partial blob, never a counter bump).
 *   put    : delete the old blob first (crash => absent, retryable), then
 *            write header + chunks. Never a torn mix of old/new bytes.
 *
 * ===== collision rule (documented discipline) =====
 * Table ids are allocated submit-side from the id-counter row: read counter
 * c, take id = c+1, write rows, bump counter. Correct under the documented
 * single-DDL-stream discipline: the orchestrator serializes DDL per node,
 * and a statement's counter bump must be APPLIED before the next create
 * reads the counter (poll the counter row between creates). Concurrent
 * creates would race to the same id; a fully-written leftover from a torn
 * earlier attempt at the same id is intentionally overwritten
 * (self-healing), because the counter was never bumped for it.
 *
 * Row-key layout (frozen header): band ^ ((table_id<<20)|(kind<<12)|slot));
 * the counter row is the reserved key band^0 == A_CAT_BAND (table id 0);
 * kind 0 (A_CAT_META_TABLE, defined here — report: header has no slot for
 * it) is the descriptor blob: slot 0 = length header, slots 1..n = chunks.
 * Meta kinds 1..4 address their blobs the same way. XOR is safe because the
 * band's low 48 bits are zero and payloads stay under 2^44.
 *
 * Slot grid (v1 rule the header leaves implicit — report): a blob's chunk
 * rows occupy CONSECUTIVE slot keys, so two blobs based at nearby slots of
 * the same kind would alias each other's rows. Public meta kinds therefore
 * enforce A_CAT_SLOT_STRIDE-strided base slots (slot % 64 == 0) and blob
 * sizes that fit one stride; kind 0 never collides because each table_id
 * owns exactly one descriptor blob at slot 0. Wave 2's tuple-key catalog
 * drops the whole scheme.
 *
 * Shard mapping caveat (report): a_cluster_shard_of() splits the u64 space
 * contiguously; A_CAT_BAND lands in group 0 only for n_groups <= 2. */

#include "catalog.h"
#include "parallel.h"     /* a_parallel_shard_us (wave 4B sysviews) */
#include "error.h"       /* alpha wave-3: sys.last_error's readers */
#include "audit.h"       /* w-sec item 70: sys.audit_digest's readers */
#include <sys/stat.h>
#include <errno.h>

#define A_CAT_CLIENT_ID   0xCA7u      /* catalog client id; away from the sim's
                                       * transport clients (32..63) and the
                                       * catalog band itself */
#define A_CAT_ENC_VER     1u          /* descriptor codec version byte */
#define A_CAT_ENC_VER_TTL 2u          /* alpha TTL: + 4-byte ttl tail (a
                                       * ttl==0 table still encodes ver 1 —
                                       * byte-identical, the gate's law) */
#define A_CAT_BLOB_MAX    32760u      /* (4096-1) * 8: largest blob the
                                        * (kind,slot) layout can hold */
#define A_CAT_SLOT_STRIDE 64u         /* meta-kind base-slot grid; one blob
                                       * per stride, chunks stay inside it */
#define A_CAT_META_TABLE  0            /* kind 0: the table descriptor blob
                                        * (public meta kinds start at 1) */

struct ACatalog {
    ANode* node;
    u32    client_id;
    /* ack bookkeeping: filled by cat_cb as the host pumps */
    u64    n_submitted, n_acked, n_refused;
    u64    last_ack_req;
    /* v2.1.1 wave 4B: system views (0 = unregistered; every sysview code
     * path is behind this guard, so unregistered catalogs — every
     * existing caller — execute none of it) */
    u64    sv_vid;
    ADb*   sv_db;               /* per-node view store (lazy open) */
    struct AParallel* sv_par;   /* daemon's query pool (NULL = serial) */
    /* ---- alpha TTL mission (the reactive-data region; the sysview
     * block above is the error-system agent's) ---- */
    u64    ttl_seen;            /* id counter at the last attach rescan */
    ADb*   ttl_db;              /* the db the registrations target */
};

/* ---------------- submit plumbing ---------------- */

/* v2.1.2 (alpha-storage-03): the req-id space is NODE-global, not
 * per-handle. next_req used to be a calloc'd per-instance field with a
 * fixed client id (0xCA7), so every a_catalog_open restarted at
 * (0xCA7, 1) — and the node's dedup table (cluster.c's reply_pending
 * entries, keyed (client, req), never expired) replayed the PREVIOUS
 * instance's acks: a re-opened catalog's submits returned A_OK with the
 * row never proposed (phantom acks — DDL silently absent from the log
 * on every replica). One process-global counter keeps (0xCA7, req)
 * pairs unique for the node's lifetime; the engine is single-threaded
 * and one process is one node, so plain ++ is the whole discipline. */
static u64 g_cat_req;

static void cat_cb(void* ctx, const ARMsg* rsp){
    ACatalog* c = (ACatalog*)ctx;
    if (rsp->granted == 1){ c->n_acked++; c->last_ack_req = rsp->req_id; }
    else                   c->n_refused++;
}

static int cat_submit(ACatalog* c, u8 op, u64 k, u64 v){
    u64 req = ++g_cat_req;
    c->n_submitted++;
    return a_node_client_submit(c->node, c->client_id, req, op, k, v, NULL,
                                cat_cb, c);
}

static ADb* cat_db(ACatalog* c){ return a_node_db(c->node); }

static int cat_rd(ACatalog* c, u64 k, u64* v){
    /* a_tree_get stores through v on a hit, so presence probes must pass a
     * real cell */
    u64 dummy;
    if (!v) v = &dummy;
    return a_db_get(cat_db(c), k, v, 0);   /* latest local snapshot */
}

/* ---------------- band row keys ---------------- */

/* payload bits (table_id<<20)|(kind<<12)|slot stay under 2^44, so XOR never
 * touches the band byte; chunk rows address consecutive payload words */
static u64 cat_pay(u64 table_id, u32 kind, u32 slot){
    return ((table_id & 0xFFFFFFull) << 20) | ((u64)(kind & 0xFF) << 12) |
           (u64)(slot & 0xFFF);
}

static int cat_id_ok(u64 table_id){ return table_id != 0 && table_id < (1ull << 24); }

/* The id-counter row read, with the outcome distinction alpha-storage-15
 * restored: A_ERR_NOTFOUND is the fresh-database case (counter absent,
 * zero tables) and flattens to counter 0 with A_OK; every other rc is
 * a REAL read failure (BUSY from an eviction flush, CORRUPT from a CRC
 * tripwire) and propagates — the old (void) cast turned those into
 * "0 tables", which made create_table reallocate id 1 over the live
 * table 1 and shrink lookup/count's scan window to nothing. */
static int cat_counter(ACatalog* c, u64* out){
    *out = 0;
    int rc = cat_rd(c, A_CAT_BAND, out);
    return rc == A_ERR_NOTFOUND ? A_OK : rc;
}

/* ---------------- chunked blob layer ---------------- */

static u32 cat_nchunks(u32 len){ return (len + 7) / 8; }

static int cat_put_blob(ACatalog* c, u64 table_id, u32 kind, u32 base_slot,
                        const u8* blob, u32 len){
    if (len > A_CAT_BLOB_MAX) return A_ERR_TOOBIG;
    if (kind != A_CAT_META_TABLE && len > (A_CAT_SLOT_STRIDE - 1) * 8)
        return A_ERR_TOOBIG;          /* meta blobs must fit their stride */
    u32 n = cat_nchunks(len);
    if (n == 0) n = 1;                       /* zero-length blob: header only */
    if ((u64)base_slot + 1 + n > 4096) return A_ERR_TOOBIG;

    u64 pay = cat_pay(table_id, kind, base_slot);
    u64 hdr = A_CAT_BAND ^ pay;

    /* wipe any previous blob first: crash => absent (retryable), never a
     * torn old/new mix; a leftover from an interrupted attempt heals.
     * Rows span the header (pay+0) and chunks (pay+1 .. pay+oldn). */
    u64 oldlen;
    if (cat_rd(c, hdr, &oldlen) == A_OK){
        if (oldlen > A_CAT_BLOB_MAX) return A_ERR_CORRUPT;
        u32 oldn = cat_nchunks((u32)oldlen);
        for (u32 s = 0; s <= oldn; s++){
            int rc = cat_submit(c, CL_OP_DEL, A_CAT_BAND ^ (pay + s), 0);
            if (rc != A_OK) return rc;
        }
    }
    int rc = cat_submit(c, CL_OP_PUT, hdr, len);          /* length header */
    if (rc != A_OK) return rc;
    for (u32 i = 0; i < n; i++){
        u64 w = 0;                                        /* zero-padded tail */
        u32 off = i * 8;
        for (u32 j = 0; j < 8 && off + j < len; j++)
            w |= (u64)blob[off + j] << (8 * j);           /* little-endian */
        rc = cat_submit(c, CL_OP_PUT, A_CAT_BAND ^ (pay + 1 + i), w);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* Reads are local and pure (a_db_get at the band keys) — testable against
 * any sim-env replica once rows are applied. */
static int cat_get_blob(ACatalog* c, u64 table_id, u32 kind, u32 base_slot,
                        u8* buf, u32 cap, u32* len_out){
    if (len_out) *len_out = 0;
    u64 pay = cat_pay(table_id, kind, base_slot);
    u64 hdr_v;
    int rc = cat_rd(c, A_CAT_BAND ^ pay, &hdr_v);
    if (rc != A_OK) return rc;                            /* A_ERR_NOTFOUND */
    if (hdr_v > A_CAT_BLOB_MAX) return A_ERR_CORRUPT;      /* loud, never silent */
    u32 len = (u32)hdr_v;
    if (cap < len){ if (len_out) *len_out = len; return A_ERR_TOOBIG; }
    u32 n = cat_nchunks(len);
    for (u32 i = 0; i < n; i++){
        u64 w;
        rc = cat_rd(c, A_CAT_BAND ^ (pay + 1 + i), &w);
        if (rc == A_ERR_NOTFOUND)
            /* v2.1.2 (alpha-storage-28): the writer's documented
             * in-flight window — header applied, chunks still landing
             * (each submit is its own raft entry). The same state
             * after a crash is the documented retryable partial blob
             * (catalog.c:34-38); either way it is "not yet", NOT
             * corruption — callers poll per the header's pump-and-
             * re-poll discipline. A_ERR_CORRUPT is reserved for bytes
             * that READ wrong (the header bounds check above). */
            return A_ERR_NOTFOUND;
        if (rc != A_OK) return rc;   /* real read error: propagate */
        u32 off = i * 8;
        u32 take = len - off < 8 ? len - off : 8;
        for (u32 j = 0; j < take; j++)
            buf[off + j] = (u8)(w >> (8 * j));
    }
    if (len_out) *len_out = len;
    return A_OK;
}

static int cat_del_blob(ACatalog* c, u64 table_id, u32 kind, u32 base_slot){
    u64 pay = cat_pay(table_id, kind, base_slot);
    u64 hdr_v;
    if (cat_rd(c, A_CAT_BAND ^ pay, &hdr_v) != A_OK) return A_ERR_NOTFOUND;
    if (hdr_v > A_CAT_BLOB_MAX) return A_ERR_CORRUPT;
    u32 n = cat_nchunks((u32)hdr_v);
    int rc = cat_submit(c, CL_OP_DEL, A_CAT_BAND ^ pay, 0);
    if (rc != A_OK) return rc;
    for (u32 i = 0; i < n; i++){
        rc = cat_submit(c, CL_OP_DEL, A_CAT_BAND ^ (pay + 1 + i), 0);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ---------------- descriptor codec ---------------- */

static u32 cat_strnlen(const char* s, u32 max){
    u32 n = 0;
    while (n < max && s[n]) n++;
    return n;
}

u32 a_cat_table_encode(u8* buf, u32 cap, const ATableDef* d){
    /* pure codec: no catalog state. buf==NULL is a sizing call returning the
     * required length; otherwise returns written length or 0 on overflow. */
    if (!d) return 0;
    u32 nname = cat_strnlen(d->name, A_NAME_MAX);
    if (nname == A_NAME_MAX) return 0;          /* unterminated name: refuse */
    u32 need = 2 + nname + 8 + 4 + 4 + 4 + 4;    /* ver, namelen, name, id,
                                                  * ncols, flags, nkeycols, pad */
    for (u32 i = 0; i < d->ncols && i < A_CAT_MAX_COLS; i++)
        need += 1 + cat_strnlen(d->cols[i].name, 32) + 1 + 1;
    /* alpha TTL mission: ttl>0 bumps the codec to version 2 and appends
     * a 4-byte tail; ttl==0 encodes EXACTLY the version-1 bytes (every
     * existing descriptor round-trips byte-identical — the gate's law). */
    if (d->ttl) need += 4;
    if (!buf) return need;
    if (cap < need) return 0;

    u8* p = buf;
    *p++ = (u8)(d->ttl ? A_CAT_ENC_VER_TTL : A_CAT_ENC_VER);
    *p++ = (u8)nname;
    memcpy(p, d->name, nname); p += nname;
    a_put_le64(p, d->id);      p += 8;
    a_put_le32(p, d->ncols);   p += 4;
    a_put_le32(p, d->flags);   p += 4;
    a_put_le32(p, d->nkeycols); p += 4;
    a_put_le32(p, d->_pad);    p += 4;
    for (u32 i = 0; i < d->ncols && i < A_CAT_MAX_COLS; i++){
        u32 cn = cat_strnlen(d->cols[i].name, 32);
        *p++ = (u8)cn;
        memcpy(p, d->cols[i].name, cn); p += cn;
        *p++ = d->cols[i].type;
        *p++ = d->cols[i].nullable;
    }
    if (d->ttl){ a_put_le32(p, d->ttl); p += 4; }
    return (u32)(p - buf);
}

int a_cat_table_decode(const u8* buf, u32 len, ATableDef* d){
    if (!buf || !d || len < 2) return A_ERR_CORRUPT;
    if (buf[0] != A_CAT_ENC_VER && buf[0] != A_CAT_ENC_VER_TTL)
        return A_ERR_CORRUPT;
    memset(d, 0, sizeof *d);                    /* deterministic padding:
                                                 * ttl/_pad2 zeroed here —
                                                 * a ver-1 decode yields
                                                 * ttl==0, the pre-feature
                                                 * shape */

    u32 p = 1;
    u32 nname = buf[p++];
    if (nname >= A_NAME_MAX || p + nname + 24 > len) return A_ERR_CORRUPT;
    memcpy(d->name, buf + p, nname); p += nname;
    /* name[] is zeroed: nname < 96 guarantees termination */

    d->id = a_get_le64(buf + p); p += 8;
    d->ncols = a_get_le32(buf + p); p += 4;
    d->flags = a_get_le32(buf + p); p += 4;
    d->nkeycols = a_get_le32(buf + p); p += 4;
    d->_pad = a_get_le32(buf + p); p += 4;

    if (d->ncols > A_CAT_MAX_COLS) return A_ERR_CORRUPT;
    if (d->nkeycols > d->ncols) return A_ERR_CORRUPT;
    for (u32 i = 0; i < d->ncols; i++){
        if (p + 2 > len) return A_ERR_CORRUPT;
        u32 cn = buf[p++];
        if (cn >= 32) return A_ERR_CORRUPT;
        if (p + cn + 2 > len) return A_ERR_CORRUPT;
        memcpy(d->cols[i].name, buf + p, cn); p += cn;
        d->cols[i].type = buf[p++];
        if (d->cols[i].type > A_COL_BLOB_REF) return A_ERR_CORRUPT;
        d->cols[i].nullable = buf[p++];
        if (d->cols[i].nullable > 1) return A_ERR_CORRUPT;
    }
    if (buf[0] == A_CAT_ENC_VER_TTL){
        /* alpha TTL: the version-2 tail. A torn short tail is CORRUPT
         * — loudly, never a silent ttl=0 (that would make a TTL table
         * immortal without a signal). */
        if (p + 4 > len) return A_ERR_CORRUPT;
        d->ttl = a_get_le32(buf + p); p += 4;
        if (d->ttl == 0) return A_ERR_CORRUPT;  /* ver-2 with ttl 0 is a
                                                 * malformed write (the
                                                 * encoder never makes it) */
    }
    return A_OK;
}

/* ---------------- validation (writers reject malformed defs loudly) ------- */

static int cat_def_valid(const ATableDef* d){
    if (!d) return 0;
    u32 nname = cat_strnlen(d->name, A_NAME_MAX);
    if (nname == 0 || nname >= A_NAME_MAX) return 0;
    if (d->ncols > A_CAT_MAX_COLS || d->nkeycols > d->ncols) return 0;
    for (u32 i = 0; i < d->ncols; i++){
        if (cat_strnlen(d->cols[i].name, 32) >= 32) return 0;
        if (d->cols[i].type > A_COL_BLOB_REF) return 0;
        if (d->cols[i].nullable > 1) return 0;
    }
    return 1;
}

/* ---------------- handle ---------------- */

ACatalog* a_catalog_open(ANode* node){
    if (!node) return NULL;
    ACatalog* c = (ACatalog*)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->node = node;
    c->client_id = A_CAT_CLIENT_ID;
    return c;
}

void a_catalog_close(ACatalog* c){
    if (c->sv_db) a_db_close(c->sv_db);   /* wave 4B view store, if opened */
    free(c);
}

/* ---------------- DDL writers ---------------- */

int a_catalog_create_table(ACatalog* c, const ATableDef* def, u64* id_out){
    if (!c) return A_ERR_IO;
    if (!cat_def_valid(def)) return A_ERR_CORRUPT;

    /* v2.1.2 (alpha-storage-16): names are the catalog's only join key
     * (lookup resolves every FROM), so a duplicate would silently bind
     * to the lowest id forever while the second table's rows, band and
     * meta blobs all exist and replicate. Refuse at the same applied
     * view the id-counter discipline already reads (the serialized-DDL
     * stream); A_ERR_BUSY, matching a_branch_create's duplicate-name
     * code. A torn create's partial rows are NOT yet visible here
     * (lookup masks torn ids), so the documented create-retry self-
     * heal is untouched. */
    {
        ATableDef existing;
        if (a_catalog_lookup(c, def->name, &existing) == A_OK)
            return A_ERR_BUSY;
    }

    /* id allocation is submit-side from the counter row (discipline
     * above); a real read failure propagates (alpha-storage-15) */
    u64 counter = 0;
    int crc = cat_counter(c, &counter);
    if (crc != A_OK) return crc;
    u64 id = counter + 1;
    if (id > A_CAT_MAX_TABLES) return A_ERR_TOOBIG;

    ATableDef d2 = *def;
    d2.id = id;
    u8 blob[A_CAT_BLOB_MAX];
    u32 len = a_cat_table_encode(blob, sizeof blob, &d2);
    if (len == 0) return A_ERR_CORRUPT;

    /* descriptor rows first: a torn attempt leaves a retryable partial
     * blob, and the retry (same id) cleans it via cat_put_blob's wipe */
    int rc = cat_put_blob(c, id, A_CAT_META_TABLE, 0, blob, len);
    if (rc != A_OK) return rc;
    /* counter LAST: the id commits only after its descriptor is durable */
    rc = cat_submit(c, CL_OP_PUT, A_CAT_BAND, id);
    if (rc != A_OK) return rc;
    if (id_out) *id_out = id;
    return A_OK;
}

int a_catalog_alter_table(ACatalog* c, u64 table_id, const ATableDef* def){
    if (!c) return A_ERR_IO;
    if (!cat_id_ok(table_id)) return A_ERR_NOTFOUND;
    if (!cat_def_valid(def)) return A_ERR_CORRUPT;
    /* must exist: cheap header probe (full read would race the pump anyway
     * under the serialized discipline — the header IS the existence bit) */
    u64 pay = cat_pay(table_id, A_CAT_META_TABLE, 0);
    if (cat_rd(c, A_CAT_BAND ^ pay, NULL) != A_OK) return A_ERR_NOTFOUND;

    ATableDef d2 = *def;
    d2.id = table_id;                           /* the id is immutable */
    u8 blob[A_CAT_BLOB_MAX];
    u32 len = a_cat_table_encode(blob, sizeof blob, &d2);
    if (len == 0) return A_ERR_CORRUPT;
    /* put_blob wipes the old blob first: stale chunks beyond the new
     * length are removed with it */
    return cat_put_blob(c, table_id, A_CAT_META_TABLE, 0, blob, len);
}

int a_catalog_drop_table(ACatalog* c, u64 table_id){
    if (!c) return A_ERR_IO;
    if (!cat_id_ok(table_id)) return A_ERR_NOTFOUND;
    /* cascade is the caller's contract: RLS/index/ledger/view blobs keyed
     * to this table are NOT swept (Wave-2 cascade hook; see report) */
    return cat_del_blob(c, table_id, A_CAT_META_TABLE, 0);
}

/* ---------------- readers (local, pure) ---------------- */

int a_catalog_get(ACatalog* c, u64 table_id, ATableDef* out){
    if (!c) return A_ERR_IO;
    if (!cat_id_ok(table_id)) return A_ERR_NOTFOUND;
    u8 blob[A_CAT_BLOB_MAX];
    u32 len = 0;
    int rc = cat_get_blob(c, table_id, A_CAT_META_TABLE, 0, blob, sizeof blob, &len);
    if (rc != A_OK) return rc;
    return a_cat_table_decode(blob, len, out);
}

/* ================= v2.1.1 wave 4B: system views ========================
 * The frozen contract is in include/catalog.h's sysview block. Everything
 * below is behind the c->sv_vid guard set by a_catalog_sysview_register:
 * an unregistered catalog (every existing caller) executes none of it. */

/* src/query/plan.c: the table band fold (public wave-2 surface; declared
 * ad-hoc by every sibling — exec.c, pgwire.c, http.c, sync.c) */
extern u64 a_sql_band(u64 table_id);

/* src/query/jit.c per-feature counters (no frozen header carries them —
 * the same declaration law tests/test_jit_expand.c uses; the indices
 * mirror jit.c's AJS_* enum, which is that file's documented contract) */
extern u64 a_jit_xstat(u32 idx);
enum { A_SVJS_ATTEMPTS = 0, A_SVJS_COMPILED = 1 };

#define A_SV_MAGIC     0x41535953u   /* 'ASYS' */
#define A_SV_ENC_VER   1u
#define A_SV_MAX_METRICS 9

typedef u64 (*ASvRead)(ACatalog*);
typedef struct ASvMetric { const char* name; ASvRead read; } ASvMetric;
typedef struct ASvView   { const char* name;   /* canonical catalog name */
                           const char* alias;  /* v2.1 dialect spelling */
                           const ASvMetric* m; u32 n; } ASvView;

/* every reader calls exactly the documented public accessor (see the
 * header block for the per-metric accessor map; the two percentage rows
 * are the documented derivations over their named counters) */
static APool* sv_pool(ACatalog* c){
    return a_db_tree(a_node_db(c->node))->pool;
}
static u64 sv_read_hit_pct(ACatalog* c){
    APool* p = sv_pool(c);
    u64 hits = a_pool_stat_ra_hits(p), loads = a_pool_stat_load(p);
    u64 tot = hits + loads;
    return tot ? hits * 100 / tot : 0;   /* I/O-avoidance share; see header */
}
static u64 sv_read_evict(ACatalog* c){ return a_pool_stat_evict(sv_pool(c)); }
static u64 sv_read_loads(ACatalog* c){ return a_pool_stat_load(sv_pool(c)); }
static u64 sv_read_io_reads(ACatalog* c){
    return a_db_env(a_node_db(c->node))->io.reads;
}
static u64 sv_read_io_writes(ACatalog* c){
    return a_db_env(a_node_db(c->node))->io.writes;
}
static u64 sv_read_wal_bytes(ACatalog* c){
    return a_db_wal_bytes(a_node_db(c->node));
}
static u64 sv_read_jit_kernels(ACatalog* c){
    (void)c; return a_jit_xstat(A_SVJS_COMPILED);
}
static u64 sv_read_jit_cov(ACatalog* c){
    (void)c;
    u64 att = a_jit_xstat(A_SVJS_ATTEMPTS);
    return att ? a_jit_xstat(A_SVJS_COMPILED) * 100 / att : 0;
}
static u64 sv_read_par_us(ACatalog* c){
    return a_parallel_shard_us(c->sv_par);   /* accessor guards NULL */
}
static u64 sv_read_last_tx(ACatalog* c){ return a_db_latest_tx(a_node_db(c->node)); }
static u64 sv_read_ver_seq(ACatalog* c){ return a_debug_ver_seq(a_node_db(c->node)); }
static u64 sv_read_nsnaps(ACatalog* c){ return a_db_nsnaps(a_node_db(c->node)); }
static u64 sv_read_ckpt_tx(ACatalog* c){
    u64 t = 0;
    return a_db_load_checkpoint(a_node_db(c->node), &t) == A_OK ? t : 0;
}
static u64 sv_read_alloc_top(ACatalog* c){ return a_pool_alloc_top(sv_pool(c)); }
static u64 sv_read_freelist(ACatalog* c){ return a_db_freelist_n(a_node_db(c->node)); }
static u64 sv_read_gc_next(ACatalog* c){ return a_db_gc_next(a_node_db(c->node)); }
static u64 sv_read_corrupt(ACatalog* c){ return a_db_corruptions(a_node_db(c->node)); }
/* alpha wave-3: sys.last_error's readers — the error system's public
 * accessors (the same reader law as every other metric; the full
 * structured record rides the HTTP JSON envelope + the ALECTO_ERR_DEBUG
 * log, the u64 metric grid carries the identity + the scalars) */
static u64 sv_read_err_id(ACatalog* c){ (void)c; return a_err_last_id(); }
static u64 sv_read_err_pos(ACatalog* c){ (void)c; return a_err_last_position(); }
static u64 sv_read_err_sev(ACatalog* c){ (void)c; return a_err_last_severity(); }
static u64 sv_read_err_ctx(ACatalog* c){ (void)c; return a_err_last_context(); }
static u64 sv_read_err_total(ACatalog* c){ (void)c; return a_err_count(); }
static u64 sv_read_err_tx(ACatalog* c){ return a_db_latest_tx(a_node_db(c->node)); }

static const ASvMetric SV_M_STATS[] = {
    { "pool_hit_rate_pct", sv_read_hit_pct },
    { "evictions",         sv_read_evict },
    { "loads",             sv_read_loads },
    { "reads",             sv_read_io_reads },
    { "writes",            sv_read_io_writes },
    { "wal_bytes",         sv_read_wal_bytes },
    { "jit_kernels",       sv_read_jit_kernels },
    { "jit_coverage_pct",  sv_read_jit_cov },
    { "parallel_shard_us", sv_read_par_us },
};
static const ASvMetric SV_M_TXNS[] = {
    { "last_tx", sv_read_last_tx },
    { "ver_seq", sv_read_ver_seq },
    { "nsnaps",  sv_read_nsnaps },
    { "ckpt_tx", sv_read_ckpt_tx },
};
static const ASvMetric SV_M_GC[] = {
    { "alloc_top",   sv_read_alloc_top },
    { "freelist_n",  sv_read_freelist },
    { "gc_next",     sv_read_gc_next },
    { "corruptions", sv_read_corrupt },
};
/* alpha wave-3: the view count is the registry's own law — the four
 * views are banded vid..vid+3 and every loop below reads this constant
 * (the 4B brief's hardcoded 3s became the fourth view's regression) */
/* w-sec item 70: sys.audit_digest — the hash-chained audit store's live
 * counters, read through the process-global default store (the same
 * seam the perimeter emits through; no store -> the honest zeros) */
static u64 sv_read_audit_entries(ACatalog* c){
    (void)c; AAudit* a = a_audit_default();
    return a ? a_audit_total(a) : 0;
}
static u64 sv_read_audit_head_lo(ACatalog* c){
    (void)c; AAudit* a = a_audit_default();
    if (!a) return 0;
    u8 h[32]; a_audit_head(a, h);
    return (u64)h[0] | ((u64)h[1] << 8) | ((u64)h[2] << 16) |
           ((u64)h[3] << 24) | ((u64)h[4] << 32) | ((u64)h[5] << 40) |
           ((u64)h[6] << 48) | ((u64)h[7] << 56);
}
static u64 sv_read_audit_head_hi(ACatalog* c){
    (void)c; AAudit* a = a_audit_default();
    if (!a) return 0;
    u8 h[32]; a_audit_head(a, h);
    return (u64)h[8] | ((u64)h[9] << 8) | ((u64)h[10] << 16) |
           ((u64)h[11] << 24) | ((u64)h[12] << 32) | ((u64)h[13] << 40) |
           ((u64)h[14] << 48) | ((u64)h[15] << 56);
}
static u64 sv_read_audit_anchors(ACatalog* c){
    (void)c; AAudit* a = a_audit_default();
    return a ? a_audit_anchors(a) : 0;
}
static u64 sv_read_audit_ok(ACatalog* c){
    (void)c; AAudit* a = a_audit_default();
    if (!a) return 1;
    u64 n = 0, an = 0, bad = 0;
    return a_audit_verify(a, &n, NULL, &an, &bad) == A_OK ? 1 : 0;
}
#define A_SV_NVIEWS 5
static const ASvMetric SV_M_AUDIT[] = {
    { "entries",     sv_read_audit_entries },
    { "head_lo",     sv_read_audit_head_lo },
    { "head_hi",     sv_read_audit_head_hi },
    { "anchors",     sv_read_audit_anchors },
    { "verify_ok",   sv_read_audit_ok },
};
static const ASvMetric SV_M_LASTERR[] = {
    { "err_id",       sv_read_err_id },
    { "err_position", sv_read_err_pos },
    { "err_severity", sv_read_err_sev },
    { "err_context",  sv_read_err_ctx },
    { "err_total",    sv_read_err_total },
    { "err_tx",       sv_read_err_tx },
};
static const ASvView SV_VIEWS[A_SV_NVIEWS] = {
    { "sys.stats", "sys_stats", SV_M_STATS, 9 },
    { "sys.txns",  "sys_txns",  SV_M_TXNS,  4 },
    { "sys.gc",    "sys_gc",    SV_M_GC,    4 },
    /* the wave-3 error identity: err_id is the stable ALECTO-EXXXX
     * number (docs/reference/ERRORS.md is its decoder ring), 0 = nothing raised
     * since boot; err_context is the context chain's frame count at
     * the raise (suppressed in the default display, countable here) */
    { "sys.last_error", "sys_last_error", SV_M_LASTERR, 6 },
    /* w-sec item 70: the periodic digest anchor's render surface — the
     * head bytes as two u64 grid rows (the sysview grid is u64-only),
     * the watermark, the anchor count, and the live verify verdict */
    { "sys.audit_digest", "sys_audit_digest", SV_M_AUDIT, 5 },
};

u64 a_catalog_sysview_key(u64 vid, const char* metric_name){
    /* the v1 spelling of a TEXT key in the u64 layout: the 40-bit fold
     * of the name bytes (plan.c's A_SQL_KEY_BITS law — a table's rows
     * live at band | k, logical keys are 40-bit) */
    if (!metric_name || !metric_name[0]) return 0;
    u32 n = cat_strnlen(metric_name, A_NAME_MAX);
    return a_catalog_fold_key(vid, (const u8*)metric_name, n) &
           ((1ull << 40) - 1ull);
}

/* ---- registration row codec (kind A_CAT_META_SYSVIEW) ----------------- */

static u32 sv_reg_encode(u8* buf, u32 cap, u64 id, const ASvView* v){
    u32 need = 4 + 4 + 4;
    for (u32 i = 0; i < v->n; i++)
        need += 4 + (u32)strlen(v->m[i].name) + 8;
    if (!buf) return need;
    if (cap < need) return 0;
    u8* p = buf;
    a_put_le32(p, A_SV_MAGIC);        p += 4;
    a_put_le32(p, A_SV_ENC_VER);      p += 4;
    a_put_le32(p, v->n);              p += 4;
    for (u32 i = 0; i < v->n; i++){
        u32 nl = (u32)strlen(v->m[i].name);
        a_put_le32(p, nl);            p += 4;
        memcpy(p, v->m[i].name, nl);  p += nl;
        a_put_le64(p, a_catalog_sysview_key(id, v->m[i].name)); p += 8;
    }
    return (u32)(p - buf);
}

/* ---- the per-node store (see header: why refreshes must not touch the
 * node db — they would perturb the very counters the rows render) ----- */

static int sv_open(ACatalog* c){
    if (c->sv_db) return A_OK;
    ADb* ndb = a_node_db(c->node);
    AEnv* env = a_db_env(ndb);
    const char* ndir = a_db_dir(ndb);
    if (!env || !ndir || !ndir[0]) return A_ERR_IO;
    char dir[300];
    int n = snprintf(dir, sizeof dir, "%s/sysviews", ndir);
    if (n <= 0 || (size_t)n >= sizeof dir) return A_ERR_TOOBIG;
    /* real env: the store sits in a subdir of the node's data dir — the
     * same creation law a_wal_open applies to its log dirs (wal.c) */
    if (!env->is_sim && mkdir(dir, 0755) != 0 && errno != EEXIST)
        return A_ERR_IO;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    /* The store shares the node's AEnv, so its page I/O lands in the
     * same env->io counters sys.stats renders. Sized to stay fully
     * resident in steady state (the refresh's COW churn is ~3 pages per
     * row and the refresh-driven GC recycles them into the freelist, so
     * the file settles around 2x churn + the live set — well under the
     * pool), a warm refresh does zero env I/O and the rendered numbers
     * stay exact. */
    cfg.pool_pages = 256;
    cfg.retain_versions = 2;
    cfg.raft_mode = 1;    /* no own WAL: nothing here needs durability,
                            * every statement re-stamps the rows */
    cfg.gc_manual = 1;     /* the refresh owns GC timing */
    c->sv_db = a_db_open(env, dir, &cfg);
    if (!c->sv_db) return A_ERR_IO;
    /* the store's allocation pattern (COW copies popping the LIFO
     * freelist) is a perfect stride: the pool's read-ahead would
     * prefetch dead blocks on every refresh — pure I/O noise in the
     * env counters sys.stats renders. The store is 17 rows; off. */
    a_pool_set_readahead(a_db_tree(c->sv_db)->pool, 0);
    return A_OK;
}

static int sv_refresh(ACatalog* c, u32 vi){
    int rc = sv_open(c);
    if (rc != A_OK) return rc;
    const ASvView* v = &SV_VIEWS[vi];
    u64 band = a_sql_band(c->sv_vid + vi);
    AWalOp ops[A_SV_MAX_METRICS];
    memset(ops, 0, sizeof ops);
    for (u32 i = 0; i < v->n; i++){
        ops[i].op = AWAL_PUT;
        ops[i].k  = band | a_catalog_sysview_key(c->sv_vid + vi, v->m[i].name);
        ops[i].v  = v->m[i].read(c);   /* at statement time — this is the
                                        * scan the same statement runs */
    }
    rc = a_db_apply(c->sv_db, 0, v->n, ops);
    if (rc != A_OK) return rc;
    /* bounded store: each refresh is one apply; gc_manual makes the
     * refresh the GC owner, so a daemon polling sys.* forever stays
     * flat (retention drops old refresh snapshots, sweep reclaims) */
    a_db_gc(c->sv_db);
    return A_OK;
}

/* ---- registration (idempotent; see header) ----------------------------- */

static void sv_def_build(ATableDef* d, u64 id, const char* name){
    memset(d, 0, sizeof *d);
    d->id = id;
    snprintf(d->name, sizeof d->name, "%s", name);
    d->ncols = 2;
    d->nkeycols = 1;
    snprintf(d->cols[0].name, sizeof d->cols[0].name, "key");
    d->cols[0].type = A_COL_STR;
    snprintf(d->cols[1].name, sizeof d->cols[1].name, "value");
    d->cols[1].type = A_COL_I64;
}

static int sv_def_eq(const ATableDef* a, const ATableDef* b){
    return a->id == b->id && strcmp(a->name, b->name) == 0 &&
           a->ncols == b->ncols && a->nkeycols == b->nkeycols &&
           strcmp(a->cols[0].name, b->cols[0].name) == 0 &&
           strcmp(a->cols[1].name, b->cols[1].name) == 0 &&
           a->cols[0].type == b->cols[0].type &&
           a->cols[1].type == b->cols[1].type;
}

static int sv_bands_ok(ACatalog* c, u64 vid){
    /* loud collision law: no view band may alias another view band or
     * any catalog table's band (scan_build checks table-vs-table only
     * inside [1,1024]; the views live outside, so registration owns this
     * check) */
    for (u32 vi = 0; vi < A_SV_NVIEWS; vi++){
        u64 vb = a_sql_band(vid + vi);
        for (u32 j = 0; j < vi; j++)
            if (a_sql_band(vid + j) == vb) return A_ERR_TOOBIG;
    }
    u64 counter = 0;
    if (cat_counter(c, &counter) != A_OK)
        return A_ERR_BUSY;   /* unprovable band state: refuse registration
                              * rather than skip the collision gate
                              * (alpha-storage-15) */
    for (u32 vi = 0; vi < A_SV_NVIEWS; vi++){
        u64 vb = a_sql_band(vid + vi);
        for (u64 id = 1; id <= counter; id++){
            u64 pay = cat_pay(id, A_CAT_META_TABLE, 0);
            if (cat_rd(c, A_CAT_BAND ^ pay, NULL) != A_OK) continue;
            if (a_sql_band(id) == vb) return A_ERR_TOOBIG;
        }
    }
    return A_OK;
}

static int sv_keys_ok(u64 vid){
    for (u32 vi = 0; vi < A_SV_NVIEWS; vi++)
        for (u32 i = 0; i < SV_VIEWS[vi].n; i++)
            for (u32 j = i + 1; j < SV_VIEWS[vi].n; j++)
                if (a_catalog_sysview_key(vid + vi, SV_VIEWS[vi].m[i].name) ==
                    a_catalog_sysview_key(vid + vi, SV_VIEWS[vi].m[j].name))
                    return A_ERR_TOOBIG;
    return A_OK;
}

int a_catalog_sysview_register(ACatalog* c, u64 vid){
    if (!c) return A_ERR_IO;
    if (vid == 0 || vid + A_SV_NVIEWS - 1 >= (1ull << 24)) return A_ERR_CORRUPT;
    int rc = sv_bands_ok(c, vid);
    if (rc != A_OK) return rc;
    rc = sv_keys_ok(vid);
    if (rc != A_OK) return rc;

    for (u32 vi = 0; vi < A_SV_NVIEWS; vi++){
        const ASvView* v = &SV_VIEWS[vi];
        ATableDef d, have;
        sv_def_build(&d, vid + vi, v->name);
        if (!(a_catalog_get(c, vid + vi, &have) == A_OK &&
              sv_def_eq(&d, &have))){
            u8 blob[A_CAT_BLOB_MAX];
            u32 len = a_cat_table_encode(blob, sizeof blob, &d);
            if (len == 0) return A_ERR_CORRUPT;
            rc = cat_put_blob(c, vid + vi, A_CAT_META_TABLE, 0, blob, len);
            if (rc != A_OK) return rc;
        }
        u8 reg[A_CAT_BLOB_MAX], have_reg[A_CAT_BLOB_MAX];
        u32 rlen = sv_reg_encode(reg, sizeof reg, vid + vi, v);
        if (rlen == 0) return A_ERR_CORRUPT;
        u32 hlen = 0;
        if (!(cat_get_blob(c, vid + vi, A_CAT_META_SYSVIEW, 0, have_reg,
                           sizeof have_reg, &hlen) == A_OK &&
              hlen == rlen && memcmp(have_reg, reg, rlen) == 0)){
            rc = cat_put_blob(c, vid + vi, A_CAT_META_SYSVIEW, 0, reg, rlen);
            if (rc != A_OK) return rc;
        }
    }
    c->sv_vid = vid;
    return A_OK;
}

ADb* a_catalog_sysview_db(ACatalog* c){
    if (!c || !c->sv_vid) return NULL;
    return sv_open(c) == A_OK ? c->sv_db : NULL;
}

int a_catalog_sysview_is_table(ACatalog* c, u64 tid){
    /* wave 4B wire routing: the registered vids are sv_vid..sv_vid+3;
     * sv_vid == 0 means nothing is registered (every tid is a no). */
    return c && c->sv_vid && tid >= c->sv_vid &&
           tid < c->sv_vid + A_SV_NVIEWS;
}

void a_catalog_sysview_set_parallel(ACatalog* c, struct AParallel* par){
    if (c) c->sv_par = par;
}

int a_catalog_lookup(ACatalog* c, const char* name, ATableDef* out){
    if (!c) return A_ERR_IO;
    if (!name || !name[0]) return A_ERR_NOTFOUND;
    u64 counter = 0;
    /* alpha-storage-15: a real counter-read failure must not read as
     * "no tables" — the planner would resolve no FROM targets. Only
     * the absent-row (fresh db) case flattens to zero. */
    int lrc = cat_counter(c, &counter);
    if (lrc != A_OK) return lrc;
    /* ids are dense in [1, counter] up to torn attempts and drops; a scan
     * is O(tables) — the Wave-2 name index replaces it (report) */
    for (u64 id = 1; id <= counter; id++){
        ATableDef d;
        if (a_catalog_get(c, id, &d) != A_OK) continue;   /* dropped/torn id */
        if (strcmp(d.name, name) == 0){
            if (out) *out = d;
            return A_OK;
        }
    }
    /* v2.1.1 wave 4B: system views — fixed-id descriptors outside the
     * counter range, reachable by canonical name or dialect alias. The
     * refresh runs HERE, inside the statement's plan build (the planner
     * resolves FROM through this call), so the rows the same statement
     * scans are stamped from the live counters — the scan-time freshness
     * law. Unregistered catalogs (sv_vid == 0) never enter this block. */
    if (c->sv_vid){
        for (u32 vi = 0; vi < A_SV_NVIEWS; vi++){
            const ASvView* v = &SV_VIEWS[vi];
            if (strcmp(name, v->name) != 0 && strcmp(name, v->alias) != 0)
                continue;
            ATableDef d;
            if (a_catalog_get(c, c->sv_vid + vi, &d) != A_OK) break;
            int rc = sv_refresh(c, vi);
            if (rc != A_OK) return rc;
            if (out) *out = d;
            return A_OK;
        }
    }
    return A_ERR_NOTFOUND;
}

int a_catalog_count(ACatalog* c){
    if (!c) return A_ERR_IO;
    u64 counter = 0;
    /* alpha-storage-15 residual, documented: the frozen int-return
     * signature cannot carry a read error, so a failed counter read
     * still reports 0 here (advisory count; sysviews render it). The
     * writer (create_table) and both name-resolving readers (lookup,
     * sv_bands_ok) propagate the failure — this surface is the only
     * one that cannot. */
    (void)cat_counter(c, &counter);
    int n = 0;
    for (u64 id = 1; id <= counter; id++){
        u64 pay = cat_pay(id, A_CAT_META_TABLE, 0);   /* kind 0, slot 0: header */
        if (cat_rd(c, A_CAT_BAND ^ pay, NULL) == A_OK) n++;
    }
    return n;
}

/* ---------------- per-table object registration ---------------- */

static int cat_meta_args_ok(u64 table_id, u32 kind, u32 slot){
    if (!cat_id_ok(table_id)) return 0;
    if (kind < A_CAT_META_RLS || kind > 0xFF) return 0;  /* kind 0 is the
                                                    * descriptor space */
    /* v2.1.2 (bug-hunt engine-35): the slot field is 12 bits by
     * construction (cat_pay masks & 0xFFF), but only the modulo-64 grid
     * was checked — slot 4160 passed and silently ALIASED slot 64 in
     * every reader (wrong blob served / another subsystem's blob
     * deleted, cross-object corruption with A_OK). */
    if (slot >= 4096) return 0;
    if (slot % A_CAT_SLOT_STRIDE != 0) return 0;          /* base-slot grid */
    return 1;
}

int a_catalog_put_meta(ACatalog* c, u64 table_id, u32 kind, u32 slot,
                      const u8* blob, u32 len){
    if (!c) return A_ERR_IO;
    /* args gate: kind 0 is the descriptor space, base slots live on the
     * stride grid — both are caller contract violations */
    if (!cat_meta_args_ok(table_id, kind, slot)) return A_ERR_CORRUPT;
    if (len && !blob) return A_ERR_CORRUPT;
    return cat_put_blob(c, table_id, kind, slot, blob, len);
}

int a_catalog_get_meta(ACatalog* c, u64 table_id, u32 kind, u32 slot,
                      u8* buf, u32 cap, u32* len_out){
    if (!c) return A_ERR_IO;
    if (!cat_meta_args_ok(table_id, kind, slot)) return A_ERR_CORRUPT;
    return cat_get_blob(c, table_id, kind, slot, buf, cap, len_out);
}

int a_catalog_del_meta(ACatalog* c, u64 table_id, u32 kind, u32 slot){
    if (!c) return A_ERR_IO;
    if (!cat_meta_args_ok(table_id, kind, slot)) return A_ERR_CORRUPT;
    return cat_del_blob(c, table_id, kind, slot);
}

/* ---------------- tuple-key folding (the Wave-2 chokepoint) ---------------- */

u64 a_catalog_fold_key(u64 table_id, const u8* tuple_key, u32 klen){
    /* v1 rows are u64-keyed: composite (encoded) tuple keys fold through a
     * 64-bit avalanche. table_id seeds the fold so identical column bytes
     * in two tables never map to the same physical row; callers that feed
     * a full a_tup_key_prefix'd key get the same domain separation for
     * free (the prefix already carries the id).
     *
     * Deterministic; NOT injective — fold collisions are the storage
     * engine's Wave-2 problem (documented in the frozen header). The fold
     * does NOT avoid the catalog band or raft session ranges; placement of
     * folded rows is the caller's key-layout decision. */
    u64 h = a_hash_mix64(table_id);
    for (u32 off = 0; off < klen; off += 8){
        u64 w = 0;
        for (u32 i = 0; i < 8 && off + i < klen; i++)
            w |= (u64)tuple_key[off + i] << (8 * i);   /* little-endian words */
        h = a_hash_mix64(h ^ w);
    }
    return h;
}

/* ============ alpha TTL mission: the db attach (reactive-data region) =====
 * The daemon's 1Hz path: a_catalog_ttl_attach(cat, node_db) registers
 * every catalog table with ttl > 0 on the db's TTL engine and — for a
 * raft-mode db (the node's own db, no own WAL) — wires the sweep sink
 * that submits sweep DELETEs through the normal client path (durable,
 * replicated; never a local a_db_apply side channel). IDEMPOTENT +
 * COUNTER-GATED per catalog.h's law: the id counter is re-read per call
 * and the descriptor rescan only runs when it MOVED (or the target db
 * changed) — CREATE TABLE is the only TTL DDL this wave, so a moved
 * counter is the complete signal. The a_ttl_register call itself is
 * idempotent per (table band, tid16) and REFUSES an id that would alias
 * a registered one mod 2^16 (the side-key injectivity law) — that
 * refusal propagates loudly, never silently skips. */

static void cat_ttl_sink(void* ctx, u8 op, u64 k, u64 v){
    /* db.c's sweeper hands one op per call; cat_submit gives it the
     * same ride every catalog DDL takes (client submit + async acks).
     * Fire-and-forget by design: the sweeper is idempotent, a refused
     * or lost submit re-sweeps next tick, and failures surface in the
     * catalog's own n_refused bookkeeping — the operator's signal. */
    ACatalog* c = (ACatalog*)ctx;
    (void)cat_submit(c, op, k, v);
    (void)v;
}

int a_catalog_ttl_attach(ACatalog* c, ADb* db){
    if (!c || !db) return A_ERR_IO;
    u64 counter = 0;
    int rc = cat_counter(c, &counter);
    if (rc != A_OK) return rc;          /* a real read failure propagates —
                                         * the alpha-storage-15 law: never
                                         * read a failure as "no tables" */
    if (counter == c->ttl_seen && db == c->ttl_db) return A_OK;
    for (u64 id = 1; id <= counter; id++){
        ATableDef d;
        if (a_catalog_get(c, id, &d) != A_OK) continue;   /* dropped/torn */
        if (d.ttl == 0) continue;                         /* not a TTL table */
        rc = a_ttl_register(db, d.id, d.ttl);
        if (rc != A_OK) return rc;   /* registry full / tid16 alias: loud */
    }
    c->ttl_seen = counter;
    c->ttl_db = db;
    /* raft mode: route the sweeper's deletes through the client submit
     * path so they replicate. Standalone dbs (own WAL) keep the in-db
     * a_db_commit sweep and never take the sink. */
    if (!a_db_has_wal(db)) a_ttl_set_sink(db, cat_ttl_sink, c);
    return A_OK;
}

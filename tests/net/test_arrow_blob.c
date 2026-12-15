/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_arrow_blob.c — wave-3C gate: Arrow IPC writer + C Data Interface
 * export + Flight-style endpoint (arrow_flight.c) and the transactional
 * content-addressed blob store (blob.c).
 *
 * Standalone main; seed via argv[1] (default fixed). Sections:
 *   1. schema/batch builders: 4-column schema, col fillers, mismatched-type
 *      fill errors, I64-unfillable gap, size caps
 *   2. golden bytes: hand-computed Arrow-IPC messages for a 1-column
 *      schema and a 1-row batch (locks the FlatBuffer layout), EOS bytes
 *   3. IPC round-trip through the in-test reader-shaped decoder: walks
 *      the FlatBuffer tables/vtables/vectors back, verifies schema
 *      fields, batch metadata, 64-byte buffer padding, body values
 *   4. pyarrow check: real pyarrow.ipc.open_stream parse of the written
 *      stream if the module imports; otherwise prints
 *      "pyarrow unavailable — decoder-only validation" (never silent)
 *   5. C Data Interface: ABI export of schema + batch, format strings,
 *      buffers, values, release-callback ownership
 *   6. Flight-style server over env TCP: ticket -> framed stream -> decode
 *      + value assert (batches sourced via a_db_scan)
 *   7. blob boundaries: sizes 0, 1, 64KB-1, 64KB, 64KB+1, 1 MB — chunk
 *      counts, SHA-256 ids vs crypto.h, byte-exact roundtrips, row shape
 *   8. dedup + determinism: same content -> same id, refcount to 2
 *   9. ref/unref/gc lifecycle: zero-ref collection verified via a_db_get
 *      NOTFOUND, over-unref loud, survivors intact
 *  10. crash-ish atomicity: manifest referencing missing chunks = loud
 *      A_ERR_CORRUPT; missing manifest = A_ERR_NOTFOUND
 *  11. interleaved puts through two store handles on one db
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

/* the frozen arrow.h uses f64; no frozen header defines it (see
 * arrow_flight.c). Must precede the arrow.h include. */
typedef double f64;

#include "alecto.h"
#include "arrow.h"
#include <sys/stat.h>
#include "blob.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "crypto.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/wait.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* wave-4 surface exported from arrow_flight.c (not in the frozen header).
 * The ABI structs are duplicated here per C-data-interface convention
 * (consumers embed the ArrowC.h layout) — the duplicate doubles as an
 * independent check that arrow_flight.c's definitions match. */
struct ArrowSchema {
    const char* format;
    const char* name;
    const char* metadata;
    int64_t     flags;
    int64_t     n_children;
    struct ArrowSchema** children;
    struct ArrowSchema*  dictionary;
    void (*release)(struct ArrowSchema*);
    void* private_data;
};
struct ArrowArray {
    int64_t     length;
    int64_t     null_count;
    int64_t     offset;
    int64_t     n_buffers;
    const void** buffers;
    int64_t     n_children;
    struct ArrowArray** children;
    struct ArrowArray*  dictionary;
    void (*release)(struct ArrowArray*);
    void* private_data;
};
int a_arrow_schema_export(const AArrowSchema*, struct ArrowSchema*);
int a_arrow_batch_export(const AArrowBatch*, struct ArrowArray*);

static u64 g_seed = 0xA11B10B;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== flatbuffer reader (test-only) ===================== */

static u32 rd16le(const u8* p){ return a_get_le16(p); }
static u32 rd32le(const u8* p){ return a_get_le32(p); }
static u64 rd64le(const u8* p){ return a_get_le64(p); }

/* generic table walker: root/tables/vtables/vectors/strings */
static const u8* fb_table(const u8* fb, u32* tpos){ *tpos = rd32le(fb); return fb + *tpos; }
static u32 fb_field_off(const u8* fb, u32 tpos, u32 slot){
    const u8* t = fb + tpos;
    i32 so = (i32)rd32le(t);
    const u8* vt = t - so;
    u32 vt_size = rd16le(vt);
    if (4u + slot * 2u >= vt_size) return 0;
    return rd16le(vt + 4 + slot * 2);
}
static const u8* fb_field(const u8* fb, u32 tpos, u32 slot){
    u32 off = fb_field_off(fb, tpos, slot);
    return off ? fb + tpos + off : NULL;
}
static const u8* fb_deref(const u8* fb, const u8* field){
    (void)fb;
    return field + rd32le(field);
}
static const u8* fb_vec(const u8* fb, u32 tpos, u32 slot, u32* count){
    const u8* f = fb_field(fb, tpos, slot);
    if (!f){ *count = 0; return NULL; }
    const u8* v = fb_deref(fb, f);
    *count = rd32le(v);
    return v + 4;
}
static const u8* fb_str(const u8* fb, u32 tpos, u32 slot, u32* len){
    const u8* f = fb_field(fb, tpos, slot);
    if (!f){ *len = 0; return NULL; }
    const u8* s = fb_deref(fb, f);
    *len = rd32le(s);
    return s + 4;
}

/* one encapsulated IPC message */
typedef struct TDec {
    int  kind;          /* 1 = schema, 2 = batch, 3 = eos */
    u32  total;         /* bytes consumed */
    const u8* fb;       /* flatbuffer start (== message + 8) */
    const u8* body;
    u64  body_len;
} TDec;

/* one encapsulated IPC message: 1 = decoded (see TDec), 0 = need more
 * bytes, negative = malformed */
static int dec_msg(const u8* p, u32 avail, TDec* d){
    memset(d, 0, sizeof *d);
    if (avail < 8) return 0;
    if (rd32le(p) != 0xFFFFFFFFu) return A_ERR_CORRUPT;  /* continuation */
    u32 meta = rd32le(p + 4);
    if (meta == 0){                                   /* end-of-stream */
        d->kind = 3;
        d->total = 8;
        return 1;
    }
    if (meta % 8u != 0) return A_ERR_CORRUPT;          /* 8-byte alignment */
    if (8u + meta > avail) return 0;
    d->fb = p + 8;
    u32 msg_t;
    fb_table(d->fb, &msg_t);
    const u8* vfield = fb_field(d->fb, msg_t, 0);
    if (!vfield || rd16le(vfield) != 4) return A_ERR_CORRUPT;   /* V5 */
    const u8* htype = fb_field(d->fb, msg_t, 1);
    if (!htype || (*htype != 1 && *htype != 3)) return A_ERR_CORRUPT;
    const u8* bfield = fb_field(d->fb, msg_t, 3);
    if (!bfield) return A_ERR_CORRUPT;
    d->body_len = rd64le(bfield);
    if (d->body_len > (1ull << 30)) return A_ERR_CORRUPT;
    d->total = 8 + meta + (u32)d->body_len;
    if (avail < d->total) return 0;
    d->body = p + 8 + meta;
    d->kind = (*htype == 1) ? 1 : 2;
    return 1;
}

static u32 dec_header_pos(const TDec* d){
    u32 msg_t;
    fb_table(d->fb, &msg_t);
    const u8* hfield = fb_field(d->fb, msg_t, 2);
    return (u32)(fb_deref(d->fb, hfield) - d->fb);
}

/* ===================== 1. builders ====================================== */

static int t_builders(void){
    AArrowSchema* s = a_arrow_schema_new("bench");
    CK(s != NULL, "schema_new");

    /* caps and validation */
    CK(a_arrow_schema_add_col(s, "", A_ARR_U64) == A_ERR_TOOBIG, "empty name");
    {
        char longname[100];
        memset(longname, 'a', sizeof longname);
        longname[64] = '\0';               /* 64 chars: one over the cap */
        CK(a_arrow_schema_add_col(s, longname, A_ARR_U64) == A_ERR_TOOBIG,
           "64-char name rejected (cap is 63 chars + NUL)");
        longname[63] = '\0';               /* 63 chars: fits exactly */
        CK(a_arrow_schema_add_col(s, longname, A_ARR_U64) == A_OK,
           "63-char name fits the cap");
    }
    CK(a_arrow_schema_add_col(NULL, "x", A_ARR_U64) == A_ERR_IO, "null schema");

    AArrowSchema* s4 = a_arrow_schema_new("rt");
    CK(s4 != NULL, "schema4 new");
    CK(a_arrow_schema_add_col(s4, "w", A_ARR_U64) == A_OK, "col w");
    CK(a_arrow_schema_add_col(s4, "tag", A_ARR_UTF8) == A_OK, "col tag");
    CK(a_arrow_schema_add_col(s4, "x", A_ARR_F64) == A_OK, "col x");
    CK(a_arrow_schema_add_col(s4, "y", A_ARR_U64) == A_OK, "col y");

    CK(a_arrow_batch_new(NULL, 4) == NULL, "batch needs schema");
    CK(a_arrow_batch_new(s4, 1025) == NULL, "rows cap 1024");

    AArrowBatch* b = a_arrow_batch_new(s4, 3);
    CK(b != NULL, "batch new 3 rows");
    const u64 w3[3] = { 1, 2, 3 };
    const u64 bad[3] = { 9, 9, 9 };
    const f64 x3[3] = { 1.5, -2.5, 3.25 };
    const char* const tags[3] = { "a", "bb", "ccc" };
    CK(a_arrow_batch_col_u64(b, 4, w3) == A_ERR_CORRUPT, "col out of range");
    CK(a_arrow_batch_col_u64(b, 1, w3) == A_ERR_CORRUPT, "u64 into utf8 col");
    CK(a_arrow_batch_col_f64(b, 0, x3) == A_ERR_CORRUPT, "f64 into u64 col");
    CK(a_arrow_batch_col_str(b, 2, tags) == A_ERR_CORRUPT, "str into f64 col");
    CK(a_arrow_batch_col_u64(b, 0, NULL) == A_ERR_IO, "null values");
    CK(a_arrow_batch_col_u64(b, 0, w3) == A_OK, "fill w");
    CK(a_arrow_batch_col_str(b, 1, tags) == A_OK, "fill tag");
    CK(a_arrow_batch_col_f64(b, 2, x3) == A_OK, "fill x");
    CK(a_arrow_batch_col_u64(b, 3, bad) == A_OK, "fill y");

    /* I64 columns: schema-legal, unfillable in wave 3 (no header filler) */
    AArrowSchema* si = a_arrow_schema_new("i64gap");
    CK(a_arrow_schema_add_col(si, "p", A_ARR_I64) == A_OK, "i64 col");
    AArrowBatch* bi = a_arrow_batch_new(si, 2);
    CK(bi != NULL, "i64 batch");
    const u64 tw[2] = { 1, 2 };
    CK(a_arrow_batch_col_u64(bi, 0, tw) == A_ERR_CORRUPT,
       "u64 filler into i64 col is a type mismatch");
    u8 scratch[64];
    CK(a_arrow_ipc_batch(bi, scratch, sizeof scratch) == (u32)A_ERR_CORRUPT,
       "unfilled i64 col refuses to serialize");
    a_arrow_batch_free(bi);
    a_arrow_schema_free(si);

    /* 17th column rejected */
    AArrowSchema* s17 = a_arrow_schema_new("cap");
    for (u32 i = 0; i < 16; i++)
        CK(a_arrow_schema_add_col(s17, "c", A_ARR_U64) == A_OK, "col %u", i);
    CK(a_arrow_schema_add_col(s17, "over", A_ARR_U64) == A_ERR_TOOBIG,
       "17th column rejected");
    a_arrow_schema_free(s17);

    a_arrow_batch_free(b);
    a_arrow_schema_free(s4);
    a_arrow_schema_free(s);
    SEC("builders");
}

/* ===================== 2. golden bytes ================================== */

static const u8 GOLD_SCHEMA[] = {
    0xFF,0xFF,0xFF,0xFF, 0x88,0x00,0x00,0x00,
    0x10,0x00,0x00,0x00,
    0x0C,0x00,0x18,0x00,0x04,0x00,0x06,0x00,0x08,0x00,0x10,0x00,
    0x0C,0x00,0x00,0x00, 0x04,0x00, 0x01, 0x00,
    0x18,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x08,0x00,0x0C,0x00,0x04,0x00,0x08,0x00,
    0x08,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00, 0x14,0x00,0x00,0x00,
    0x10,0x00,0x14,0x00,0x04,0x00,0x08,0x00,0x09,0x00,0x0C,0x00,0x00,0x00,0x10,0x00,
    0x10,0x00,0x00,0x00, 0x14,0x00,0x00,0x00, 0x00, 0x02, 0x00,0x00,
    0x1C,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00, 0x6B,0x00, 0x00,0x00,
    0x08,0x00,0x0C,0x00,0x04,0x00,0x08,0x00,
    0x08,0x00,0x00,0x00, 0x40,0x00,0x00,0x00, 0x00, 0x00,0x00,0x00,
};
static const u8 GOLD_BATCH[] = {
    0xFF,0xFF,0xFF,0xFF, 0x90,0x00,0x00,0x00,
    0x10,0x00,0x00,0x00,
    0x0C,0x00,0x18,0x00,0x04,0x00,0x06,0x00,0x08,0x00,0x10,0x00,
    0x0C,0x00,0x00,0x00, 0x04,0x00, 0x03, 0x00,
    0x20,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0A,0x00,0x18,0x00,0x08,0x00,0x10,0x00,0x14,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,
    0x10,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0C,0x00,0x00,0x00, 0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,                       /* vec-align pad */
    0x01,0x00,0x00,0x00,                       /* nodes count = 1 */
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* FieldNode.length = 1 */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* FieldNode.null_count = 0 */
    0x00,0x00,0x00,0x00,                       /* vec-align pad */
    0x02,0x00,0x00,0x00,                       /* buffers count = 2 */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* buf0.offset  = 0 */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* buf0.length  = 0 */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* buf1.offset  = 0 */
    0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* buf1.length  = 8 */
    0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
    /* 56 zero bytes of body padding */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,
};

static int t_golden(void){
    /* schema: one column "k", uint64 — 144 bytes, hand-derived from the
     * Arrow IPC + FlatBuffer wire formats (see the arrays above) */
    AArrowSchema* s = a_arrow_schema_new("g");
    CK(a_arrow_schema_add_col(s, "k", A_ARR_U64) == A_OK, "gold col");
    u32 need = a_arrow_ipc_schema(s, NULL, 0);
    CK(need == sizeof GOLD_SCHEMA, "gold schema size %u want %u",
       need, (u32)sizeof GOLD_SCHEMA);
    u8 buf[512];
    CK(a_arrow_ipc_schema(s, buf, need - 1) == (u32)A_ERR_TOOBIG, "gold cap");
    u32 n = a_arrow_ipc_schema(s, buf, sizeof buf);
    CK(n == need, "gold schema n=%u", n);
    CK(memcmp(buf, GOLD_SCHEMA, need) == 0, "gold schema bytes differ");
    a_arrow_schema_free(s);

    /* batch: one row, value 0x1122334455667788 — 216 bytes */
    AArrowSchema* s2 = a_arrow_schema_new("g2");
    CK(a_arrow_schema_add_col(s2, "k", A_ARR_U64) == A_OK, "gold col 2");
    AArrowBatch* b = a_arrow_batch_new(s2, 1);
    CK(b != NULL, "gold batch");
    const u64 v1[1] = { 0x1122334455667788ull };
    CK(a_arrow_batch_col_u64(b, 0, v1) == A_OK, "gold fill");
    need = a_arrow_ipc_batch(b, NULL, 0);
    CK(need == sizeof GOLD_BATCH, "gold batch size %u want %u",
       need, (u32)sizeof GOLD_BATCH);
    u8 bbuf[512];
    n = a_arrow_ipc_batch(b, bbuf, sizeof bbuf);
    CK(n == need, "gold batch n=%u", n);
    CK(memcmp(bbuf, GOLD_BATCH, need) == 0, "gold batch bytes differ");
    a_arrow_batch_free(b);
    a_arrow_schema_free(s2);

    /* EOS: exact 8 bytes */
    u8 eos[8];
    CK(a_arrow_ipc_eos(NULL, 0) == 8, "eos sizing");
    CK(a_arrow_ipc_eos(eos, 4) == (u32)A_ERR_TOOBIG, "eos cap");
    CK(a_arrow_ipc_eos(eos, sizeof eos) == 8, "eos write");
    static const u8 EOSW[8] = { 0xFF,0xFF,0xFF,0xFF, 0,0,0,0 };
    CK(memcmp(eos, EOSW, 8) == 0, "eos bytes");
    SEC("ipc golden bytes");
}

/* ===================== 3. round-trip through the decoder ================= */

static AArrowSchema* g_rt_sch;

static int rt_verify_schema(const u8* fb){
    u32 hdr = dec_header_pos(&(const TDec){ 1, 0, fb, NULL, 0 });
    /* header table == Schema table */
    u32 sc = 0;
    const u8* end_f = fb_field(fb, hdr, 0);
    CK(end_f && rd16le(end_f) == 0, "schema endianness");
    const u8* fields_v = fb_vec(fb, hdr, 1, &sc);
    CK(fields_v != NULL, "schema fields vector");
    CK(sc == 4, "schema fields count %u", sc);
    static const char* const nm[4] = { "w", "tag", "x", "y" };
    static const u8 tt[4] = { 2 /*Int*/, 5 /*Utf8*/, 3 /*FP*/, 2 /*Int*/ };
    for (u32 i = 0; i < 4; i++){
        const u8* fld = fb_deref(fb, fields_v + i * 4);
        u32 ftpos = (u32)(fld - fb);
        u32 nl = 0;
        const u8* nmf = fb_str(fb, ftpos, 0, &nl);
        CK(nmf && nl == strlen(nm[i]) && memcmp(nmf, nm[i], nl) == 0,
           "field %u name", i);
        const u8* nulf = fb_field(fb, ftpos, 1);
        CK(nulf && *nulf == 0, "field %u nullable", i);
        const u8* ttl = fb_field(fb, ftpos, 2);
        CK(ttl && *ttl == tt[i], "field %u type_type %u", i, ttl ? *ttl : 0);
        const u8* tyf = fb_field(fb, ftpos, 3);
        CK(tyf != NULL, "field %u type table", i);
        const u8* ty = fb_deref(fb, tyf);
        u32 typ = (u32)(ty - fb);
        if (i == 0 || i == 3){
            const u8* bw = fb_field(fb, typ, 0);
            const u8* sgn = fb_field(fb, typ, 1);
            CK(bw && rd32le(bw) == 64, "int bitWidth %u", rd32le(bw));
            CK(sgn && *sgn == 0, "int unsigned");
        } else if (i == 2){
            const u8* pr = fb_field(fb, typ, 0);
            CK(pr && rd16le(pr) == 2, "fp precision DOUBLE");
        } else {
            /* Utf8: empty table, but the vtable must exist */
            i32 so = (i32)rd32le(ty);
            const u8* vt = ty - so;
            CK(rd16le(vt) == 4, "utf8 vtable");
        }
        u32 nch = 0;
        const u8* chv = fb_vec(fb, ftpos, 5, &nch);
        CK(chv != NULL && nch == 0, "field %u children", i);
    }
    return 0;
}

static int rt_verify_batch(const u8* fb, const u8* body, u64 body_len,
                           u32 rows,
                           const u64* w, const char* const* tag, u32* tag_tot,
                           const f64* x, const u64* y){
    u32 hdr = dec_header_pos(&(const TDec){ 2, 0, fb, NULL, 0 });
    const u8* len_f = fb_field(fb, hdr, 0);
    CK(len_f && rd64le(len_f) == rows, "batch length %llu",
       (unsigned long long)(len_f ? rd64le(len_f) : 0));
    u32 nn = 0, nbv = 0;
    const u8* nodes = fb_vec(fb, hdr, 1, &nn);
    const u8* bufs = fb_vec(fb, hdr, 2, &nbv);
    CK(nodes && nn == 4, "nodes count %u", nn);
    for (u32 i = 0; i < 4; i++){
        CK(rd64le(nodes + i * 16) == rows, "node %u length", i);
        CK(rd64le(nodes + i * 16 + 8) == 0, "node %u nulls", i);
    }
    CK(bufs && nbv == 9, "buffers count %u", nbv);
    u64 prev_end = 0;
    for (u32 i = 0; i < nbv; i++){
        u64 off = rd64le(bufs + i * 16);
        u64 len = rd64le(bufs + i * 16 + 8);
        if (len)
            CK(off % 64 == 0, "buffer %u offset %llu not 64-aligned",
               i, (unsigned long long)off);
        CK(off + len <= body_len, "buffer %u out of body", i);
        if (len) CK(off >= prev_end, "buffer %u overlap", i);
        if (off + len > prev_end) prev_end = off + len;
    }
    CK(body_len % 64 == 0, "body_len %llu not 64-multiple",
       (unsigned long long)body_len);

    /* buffer map: col0 [v,d] col1 [v,off,val] col2 [v,d] col3 [v,d] */
    u64 w_off   = rd64le(bufs + 1 * 16);
    u64 tag_off = rd64le(bufs + 3 * 16);
    u64 tag_val = rd64le(bufs + 4 * 16);
    u64 x_off   = rd64le(bufs + 6 * 16);
    u64 y_off   = rd64le(bufs + 8 * 16);
    for (u32 r = 0; r < rows; r++){
        CK(rd64le(body + w_off + r * 8) == w[r], "w[%u]", r);
        f64 dv;
        memcpy(&dv, body + x_off + r * 8, 8);
        CK(dv == x[r], "x[%u]", r);
        CK(rd64le(body + y_off + r * 8) == y[r], "y[%u]", r);
    }
    /* utf8 offsets + values */
    u32 total = 0;
    for (u32 r = 0; r < rows; r++){
        u32 o0 = rd32le(body + tag_off + r * 4);
        u32 o1 = rd32le(body + tag_off + (r + 1) * 4);
        CK(o1 - o0 == strlen(tag[r]), "tag[%u] len", r);
        CK(memcmp(body + tag_val + o0, tag[r], o1 - o0) == 0, "tag[%u] bytes", r);
        total += o1 - o0;
    }
    *tag_tot = total;
    return 0;
}

static int t_ipc_roundtrip(void){
    g_rt_sch = a_arrow_schema_new("rt");
    CK(g_rt_sch != NULL, "rt schema");
    CK(a_arrow_schema_add_col(g_rt_sch, "w", A_ARR_U64) == A_OK, "rt w");
    CK(a_arrow_schema_add_col(g_rt_sch, "tag", A_ARR_UTF8) == A_OK, "rt tag");
    CK(a_arrow_schema_add_col(g_rt_sch, "x", A_ARR_F64) == A_OK, "rt x");
    CK(a_arrow_schema_add_col(g_rt_sch, "y", A_ARR_U64) == A_OK, "rt y");

    const u64 w1[3] = { 1, 2, 3 };
    const char* const t1[3] = { "a", "bb", "ccc" };
    const f64 x1[3] = { 1.5, -2.5, 3.25 };
    const u64 y1[3] = { 10, 20, 30 };
    const u64 w2[2] = { 4, 5 };
    const char* const t2[2] = { "dddd", "e" };
    const f64 x2[2] = { 0.0, 99.5 };
    const u64 y2[2] = { 40, 50 };

    AArrowBatch* b1 = a_arrow_batch_new(g_rt_sch, 3);
    AArrowBatch* b2 = a_arrow_batch_new(g_rt_sch, 2);
    CK(b1 && b2, "rt batches");
    CK(a_arrow_batch_col_u64(b1, 0, w1) == A_OK, "b1 w");
    CK(a_arrow_batch_col_str(b1, 1, t1) == A_OK, "b1 tag");
    CK(a_arrow_batch_col_f64(b1, 2, x1) == A_OK, "b1 x");
    CK(a_arrow_batch_col_u64(b1, 3, y1) == A_OK, "b1 y");
    CK(a_arrow_batch_col_u64(b2, 0, w2) == A_OK, "b2 w");
    CK(a_arrow_batch_col_str(b2, 1, t2) == A_OK, "b2 tag");
    CK(a_arrow_batch_col_f64(b2, 2, x2) == A_OK, "b2 x");
    CK(a_arrow_batch_col_u64(b2, 3, y2) == A_OK, "b2 y");

    /* assemble the stream: schema, batch, batch, eos */
    u32 sl = a_arrow_ipc_schema(g_rt_sch, NULL, 0);
    u32 b1l = a_arrow_ipc_batch(b1, NULL, 0);
    u32 b2l = a_arrow_ipc_batch(b2, NULL, 0);
    CK(sl < 1u<<20 && b1l < 1u<<20 && b2l < 1u<<20, "sizes sane");
    u32 stream_len = sl + b1l + b2l + 8;
    u8* stream = (u8*)malloc(stream_len);
    CK(stream != NULL, "stream alloc");
    CK(a_arrow_ipc_schema(g_rt_sch, stream, sl) == sl, "write schema");
    CK(a_arrow_ipc_batch(b1, stream + sl, b1l) == b1l, "write b1");
    CK(a_arrow_ipc_batch(b2, stream + sl + b1l, b2l) == b2l, "write b2");
    CK(a_arrow_ipc_eos(stream + sl + b1l + b2l, 8) == 8, "write eos");

    /* decode back, message by message */
    u32 off = 0;
    TDec d;
    int rc = dec_msg(stream, stream_len - off, &d);
    CK(rc == 1 && d.kind == 1 && d.total == sl,
       "msg1 kind=%d total=%u want %u", d.kind, d.total, sl);
    CK(rt_verify_schema(d.fb) == 0, "schema verify");
    off += d.total;

    u32 tagtot = 0;
    rc = dec_msg(stream + off, stream_len - off, &d);
    CK(rc == 1 && d.kind == 2 && d.total == b1l, "msg2 kind=%d total=%u",
       d.kind, d.total);
    CK(rt_verify_batch(d.fb, d.body, d.body_len, 3, w1, t1, &tagtot, x1, y1) == 0,
       "batch1 verify");
    CK(tagtot == strlen("a") + strlen("bb") + strlen("ccc"), "tag bytes b1");
    off += d.total;

    rc = dec_msg(stream + off, stream_len - off, &d);
    CK(rc == 1 && d.kind == 2 && d.total == b2l, "msg3 kind=%d", d.kind);
    CK(rt_verify_batch(d.fb, d.body, d.body_len, 2, w2, t2, &tagtot, x2, y2) == 0,
       "batch2 verify");
    off += d.total;

    rc = dec_msg(stream + off, stream_len - off, &d);
    CK(rc == 1 && d.kind == 3 && d.total == 8, "eos kind=%d total=%u",
       d.kind, d.total);
    off += d.total;
    CK(off == stream_len, "stream consumed exactly: %u of %u", off, stream_len);

    /* sizing mode must be exact for the write buffer too */
    u8* chk = (u8*)malloc(b1l);
    CK(chk && a_arrow_ipc_batch(b1, chk, b1l) == b1l &&
       memcmp(chk, stream + sl, b1l) == 0, "batch1 deterministic rewrite");
    free(chk);
    free(stream);

    a_arrow_batch_free(b1);
    a_arrow_batch_free(b2);
    /* g_rt_sch freed by the pyarrow section reuse below */
    SEC("ipc roundtrip");
}

/* ===================== 4. pyarrow (if importable) ======================= */

static int t_pyarrow(void){
    /* v2.1 fix-session: the scratch dir was created by a wave-3 agent's
     * shell and silently removed by later cleanups — the test now owns
     * its directory (mkdir is idempotent). */
    mkdir("/tmp/alecto-w3c", 0755);
    /* g_rt_sch and its batches are rebuilt here (section isolation) */
    AArrowSchema* s = a_arrow_schema_new("rt");
    CK(s != NULL, "pa schema");
    CK(a_arrow_schema_add_col(s, "w", A_ARR_U64) == A_OK, "pa w");
    CK(a_arrow_schema_add_col(s, "tag", A_ARR_UTF8) == A_OK, "pa tag");
    CK(a_arrow_schema_add_col(s, "x", A_ARR_F64) == A_OK, "pa x");
    CK(a_arrow_schema_add_col(s, "y", A_ARR_U64) == A_OK, "pa y");
    const u64 w1[3] = { 1, 2, 3 };
    const char* const t1[3] = { "a", "bb", "ccc" };
    const f64 x1[3] = { 1.5, -2.5, 3.25 };
    const u64 y1[3] = { 10, 20, 30 };
    const u64 w2[2] = { 4, 5 };
    const char* const t2[2] = { "dddd", "e" };
    const f64 x2[2] = { 0.0, 99.5 };
    const u64 y2[2] = { 40, 50 };
    AArrowBatch* b1 = a_arrow_batch_new(s, 3);
    AArrowBatch* b2 = a_arrow_batch_new(s, 2);
    CK(b1 && b2, "pa batches");
    CK(a_arrow_batch_col_u64(b1, 0, w1) == A_OK &&
       a_arrow_batch_col_str(b1, 1, t1) == A_OK &&
       a_arrow_batch_col_f64(b1, 2, x1) == A_OK &&
       a_arrow_batch_col_u64(b1, 3, y1) == A_OK, "pa fill b1");
    CK(a_arrow_batch_col_u64(b2, 0, w2) == A_OK &&
       a_arrow_batch_col_str(b2, 1, t2) == A_OK &&
       a_arrow_batch_col_f64(b2, 2, x2) == A_OK &&
       a_arrow_batch_col_u64(b2, 3, y2) == A_OK, "pa fill b2");

    u32 sl = a_arrow_ipc_schema(s, NULL, 0);
    u32 b1l = a_arrow_ipc_batch(b1, NULL, 0);
    u32 b2l = a_arrow_ipc_batch(b2, NULL, 0);
    FILE* f = fopen("/tmp/alecto-w3c/ab.ipc", "wb");
    CK(f != NULL, "open ab.ipc (mkdir -p /tmp/alecto-w3c)");
    u8* m = (u8*)malloc(sl);
    CK(m && a_arrow_ipc_schema(s, m, sl) == sl && fwrite(m, 1, sl, f) == sl,
       "pa write schema");
    free(m);
    m = (u8*)malloc(b1l);
    CK(m && a_arrow_ipc_batch(b1, m, b1l) == b1l && fwrite(m, 1, b1l, f) == b1l,
       "pa write b1");
    free(m);
    m = (u8*)malloc(b2l);
    CK(m && a_arrow_ipc_batch(b2, m, b2l) == b2l && fwrite(m, 1, b2l, f) == b2l,
       "pa write b2");
    free(m);
    u8 eos[8];
    CK(a_arrow_ipc_eos(eos, 8) == 8 && fwrite(eos, 1, 8, f) == 8, "pa write eos");
    fclose(f);
    a_arrow_batch_free(b1);
    a_arrow_batch_free(b2);
    a_arrow_schema_free(s);

    if (system("python3 -c 'import pyarrow' >/dev/null 2>&1") != 0){
        printf("    pyarrow unavailable — decoder-only validation\n");
        g_pass++;
        SEC("pyarrow (unavailable: reported, not skipped silently)");
    }

    FILE* pf = fopen("/tmp/alecto-w3c/check_ab.py", "wb");
    CK(pf != NULL, "open check script");
    static const char PY[] =
        "import pyarrow as pa, pyarrow.ipc as ipc\n"
        "exp = pa.schema([('w', pa.uint64()), ('tag', pa.string()),"
        " ('x', pa.float64()), ('y', pa.uint64())])\n"
        "with open('/tmp/alecto-w3c/ab.ipc','rb') as f:\n"
        "    r = ipc.open_stream(f)\n"
        "    bs = list(r)\n"
        "assert len(bs) == 2, len(bs)\n"
        "assert bs[0].schema == exp, bs[0].schema\n"
        "assert bs[0].num_rows == 3 and bs[1].num_rows == 2\n"
        "assert bs[0]['w'].to_pylist() == [1,2,3]\n"
        "assert bs[0]['tag'].to_pylist() == ['a','bb','ccc']\n"
        "assert bs[0]['x'].to_pylist() == [1.5,-2.5,3.25]\n"
        "assert bs[0]['y'].to_pylist() == [10,20,30]\n"
        "assert bs[1]['w'].to_pylist() == [4,5]\n"
        "assert bs[1]['tag'].to_pylist() == ['dddd','e']\n"
        "assert bs[1]['x'].to_pylist() == [0.0,99.5]\n"
        "assert bs[1]['y'].to_pylist() == [40,50]\n"
        "print('PYARROW OK')\n";
    CK(fwrite(PY, 1, sizeof PY - 1, pf) == sizeof PY - 1, "write script");
    fclose(pf);

    int st = system("python3 /tmp/alecto-w3c/check_ab.py");
    CK(st != -1, "system() ran");
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
       "pyarrow parse+assert failed (exit %d)", st);
    SEC("pyarrow real parse");
}

/* ===================== 5. C Data Interface =============================== */

static int t_cdata(void){
    AArrowSchema* s = a_arrow_schema_new("cd");
    CK(a_arrow_schema_add_col(s, "w", A_ARR_U64) == A_OK, "cd w");
    CK(a_arrow_schema_add_col(s, "tag", A_ARR_UTF8) == A_OK, "cd tag");
    CK(a_arrow_schema_add_col(s, "x", A_ARR_F64) == A_OK, "cd x");
    AArrowBatch* b = a_arrow_batch_new(s, 3);
    CK(b != NULL, "cd batch");
    const u64 w3[3] = { 1, 2, 3 };
    const char* const t3[3] = { "a", "bb", "ccc" };
    const f64 x3[3] = { 1.5, -2.5, 3.25 };
    CK(a_arrow_batch_col_u64(b, 0, w3) == A_OK, "cd w");
    CK(a_arrow_batch_col_str(b, 1, t3) == A_OK, "cd tag");
    CK(a_arrow_batch_col_f64(b, 2, x3) == A_OK, "cd x");

    struct ArrowSchema es;
    CK(a_arrow_schema_export(s, &es) == A_OK, "schema export");
    CK(es.format && strcmp(es.format, "+s") == 0, "struct format %s",
       es.format ? es.format : "(null)");
    CK(es.name == NULL, "schema name null");
    CK(es.flags == 0, "schema flags");
    CK(es.n_children == 3, "schema children %lld", (long long)es.n_children);
    static const char* const fmts[3] = { "L", "u", "g" };
    static const char* const nms[3] = { "w", "tag", "x" };
    for (int i = 0; i < 3; i++){
        struct ArrowSchema* c = es.children[i];
        CK(c != NULL, "child %d", i);
        CK(c->format && strcmp(c->format, fmts[i]) == 0, "child %d fmt %s",
           i, c->format ? c->format : "(null)");
        CK(c->name && strcmp(c->name, nms[i]) == 0, "child %d name", i);
        CK(c->flags == 0, "child %d flags", i);       /* non-nullable */
        CK(c->n_children == 0 && c->children == NULL, "child %d leaf", i);
        CK(c->dictionary == NULL, "child %d no dict", i);
        CK(c->release != NULL, "child %d release", i);
    }

    struct ArrowArray ea;
    CK(a_arrow_batch_export(b, &ea) == A_OK, "batch export");
    CK(ea.length == 3, "array length %lld", (long long)ea.length);
    CK(ea.null_count == 0, "null_count");
    CK(ea.offset == 0, "offset");
    CK(ea.n_buffers == 1 && ea.buffers[0] == NULL, "struct buffers");
    CK(ea.n_children == 3, "array children");
    /* w column */
    {
        struct ArrowArray* cw = ea.children[0];
        CK(cw->length == 3 && cw->n_buffers == 2 && cw->buffers[0] == NULL,
           "w shape");
        const u64* wd = (const u64*)cw->buffers[1];
        CK(wd[0] == 1 && wd[1] == 2 && wd[2] == 3, "w values");
    }
    /* tag column: [validity, offsets, values] */
    {
        struct ArrowArray* ct = ea.children[1];
        CK(ct->n_buffers == 3, "tag buffers %lld", (long long)ct->n_buffers);
        const u32* off = (const u32*)ct->buffers[1];
        CK(off[0] == 0 && off[1] == 1 && off[2] == 3 && off[3] == 6,
           "tag offsets %u %u %u %u", off[0], off[1], off[2], off[3]);
        CK(memcmp(ct->buffers[2], "abbccc", 6) == 0, "tag values");
    }
    /* x column */
    {
        struct ArrowArray* cx = ea.children[2];
        CK(cx->n_buffers == 2, "x buffers");
        const f64* xd = (const f64*)cx->buffers[1];
        CK(xd[0] == 1.5 && xd[1] == -2.5 && xd[2] == 3.25, "x values");
    }
    ea.release(&ea);
    es.release(&es);

    /* I64 format string coverage through the export path */
    AArrowSchema* si = a_arrow_schema_new("cdi");
    CK(a_arrow_schema_add_col(si, "p", A_ARR_I64) == A_OK, "cd i64");
    struct ArrowSchema ei;
    CK(a_arrow_schema_export(si, &ei) == A_OK, "i64 export");
    CK(ei.children[0]->format && strcmp(ei.children[0]->format, "l") == 0,
       "i64 format %s", ei.children[0]->format);
    ei.release(&ei);
    a_arrow_schema_free(si);

    a_arrow_batch_free(b);
    a_arrow_schema_free(s);
    SEC("c data interface export");
}

/* ===================== 6. Flight-style server =========================== */

static u16 t_pick_port(void){
    for (u32 tr = 0; tr < 64; tr++){
        u16 p = (u16)(24000u + ((u32)getpid() * 7u + tr * 211u) % 4000u);
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(p);
        sa.sin6_addr = in6addr_loopback;
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0){
            close(fd);
            return p;
        }
        close(fd);
    }
    return 24000;
}

typedef struct TScan { u64 k[64], v[64]; u32 n; } TScan;
static int tscan_row(void* ctx, u64 k, u64 v){
    TScan* r = (TScan*)ctx;
    if (r->n < 64){ r->k[r->n] = k; r->v[r->n] = v; }
    r->n++;
    return 0;
}

typedef struct TFlightCtx {
    ADb* db;
    AArrowSchema* sch;
    u32 nrows;
} TFlightCtx;

static int tflight_query(void* ctx, const char* ticket, u32 len,
                        const AArrowSchema** schema_out,
                        int (*batch_fn)(void*, const AArrowBatch*)){
    TFlightCtx* fc = (TFlightCtx*)ctx;
    if (len != 4 || memcmp(ticket, "scan", 4) != 0)
        return A_ERR_NOTFOUND;
    *schema_out = fc->sch;
    TScan sc;
    memset(&sc, 0, sizeof sc);
    int rc = a_db_scan(fc->db, 1, 21, 0, tscan_row, &sc);
    if (rc != A_OK) return rc;
    if (sc.n != fc->nrows) return A_ERR_CORRUPT;
    AArrowBatch* b = a_arrow_batch_new(fc->sch, sc.n);
    if (!b) return A_ERR_NOMEM;
    rc = a_arrow_batch_col_u64(b, 0, sc.k);
    if (rc == A_OK) rc = a_arrow_batch_col_u64(b, 1, sc.v);
    if (rc == A_OK && batch_fn(ctx, b) != 0) rc = A_ERR_CORRUPT;
    a_arrow_batch_free(b);
    return rc;
}

static int tcwrite(int fd, const void* bb, u32 n){
    const u8* p = (const u8*)bb;
    while (n){
        ssize_t r = send(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}
static int tcread(int fd, void* bb, u32 n){
    u8* p = (u8*)bb;
    while (n){
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}

/* read one [u32 len][payload] frame; returns 0 ok */
static int tread_frame(int fd, u8** buf, u32* cap_io, u32* blen){
    u8 hdr[4];
    if (tcread(fd, hdr, 4)) return -1;
    u32 n = rd32le(hdr);
    if (n > *cap_io){
        u32 nc = *cap_io ? *cap_io : 256;
        while (nc < n) nc *= 2;
        u8* nb = (u8*)realloc(*buf, nc);
        if (!nb) return -1;
        *buf = nb;
        *cap_io = nc;
    }
    if (n && tcread(fd, *buf, n)) return -1;
    *blen = n;
    return 0;
}

static int t_flight(void){
    AEnv* env = a_env_sim_new(g_seed, 0xF117ull);
    CK(env != NULL, "flight env");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(env, "/abflight", &cfg);
    CK(db != NULL, "flight db");
    /* seed 20 rows k=1..20 v=3k through the commit path */
    for (u64 k = 1; k <= 20; k++){
        AWalOp o;
        memset(&o, 0, sizeof o);
        o.op = AWAL_PUT;
        o.k = k;
        o.v = k * 3;
        u64 tx;
        CK(a_db_commit(db, 1, &o, &tx) == A_OK, "seed %llu",
           (unsigned long long)k);
    }

    TFlightCtx fc;
    memset(&fc, 0, sizeof fc);
    fc.db = db;
    fc.nrows = 20;
    fc.sch = a_arrow_schema_new("fl");
    CK(fc.sch != NULL, "flight schema");
    CK(a_arrow_schema_add_col(fc.sch, "k", A_ARR_U64) == A_OK, "fl k");
    CK(a_arrow_schema_add_col(fc.sch, "v", A_ARR_U64) == A_OK, "fl v");

    u16 port = t_pick_port();
    AArrowServer* srv = a_arrow_serve(env, port, tflight_query, &fc);
    CK(srv != NULL, "a_arrow_serve");

    int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(cfd >= 0, "client socket");
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    int conn = -1;
    for (int tr = 0; tr < 500 && conn != 0; tr++){
        conn = connect(cfd, (struct sockaddr*)&sa, sizeof sa);
        if (conn != 0) usleep(2000);
    }
    CK(conn == 0, "client connect");

    u8 tkt[8];
    a_put_le32(tkt, 4);
    memcpy(tkt + 4, "scan", 4);
    CK(tcwrite(cfd, tkt, 8) == 0, "send ticket");

    /* pump + read until the status frame arrives */
    u8* fbuf = NULL;
    u32 fcap = 0, flen = 0;
    int got_status = 0;
    i32 status = -999;
    int frames = 0;
    for (int round = 0; round < 400 && !got_status; round++){
        a_arrow_pump(srv, 20000ull);
        for (;;){
            struct pollfd pfd;
            pfd.fd = cfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 0) <= 0) break;
            if (tread_frame(cfd, &fbuf, &fcap, &flen)) { break; }
            frames++;
            if (flen == 4 && frames == 4){
                status = (i32)rd32le(fbuf);
                got_status = 1;
                break;
            }
        }
    }
    CK(got_status, "no status frame (frames=%d)", frames);
    CK(frames == 4, "frames=%d want 4 (schema,batch,eos,status)", frames);
    CK(status == 0, "status %d", (int)status);
    a_arrow_server_free(srv);
    close(cfd);

    /* second connection: bad ticket -> bare error status frame */
    srv = a_arrow_serve(env, port, tflight_query, &fc);
    CK(srv != NULL, "serve 2");
    cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(cfd >= 0, "client socket 2");
    conn = -1;
    for (int tr = 0; tr < 500 && conn != 0; tr++){
        conn = connect(cfd, (struct sockaddr*)&sa, sizeof sa);
        if (conn != 0) usleep(2000);
    }
    CK(conn == 0, "connect 2");
    a_put_le32(tkt, 4);
    memcpy(tkt + 4, "nope", 4);
    CK(tcwrite(cfd, tkt, 8) == 0, "send bad ticket");
    got_status = 0;
    frames = 0;
    for (int round = 0; round < 400 && !got_status; round++){
        a_arrow_pump(srv, 20000ull);
        for (;;){
            struct pollfd pfd;
            pfd.fd = cfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 0) <= 0) break;
            if (tread_frame(cfd, &fbuf, &fcap, &flen)) break;
            frames++;
            if (flen == 4){
                status = (i32)rd32le(fbuf);
                got_status = 1;
                break;
            }
        }
    }
    CK(got_status && frames == 1, "error: frames=%d", frames);
    CK(status == A_ERR_NOTFOUND, "error status %d", (int)status);
    a_arrow_server_free(srv);
    close(cfd);
    free(fbuf);
    fbuf = NULL;
    fcap = 0;

    /* verify the GOOD response bytes: rerun once, capturing the stream */
    srv = a_arrow_serve(env, port, tflight_query, &fc);
    CK(srv != NULL, "serve 3");
    cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CK(cfd >= 0, "client socket 3");
    conn = -1;
    for (int tr = 0; tr < 500 && conn != 0; tr++){
        conn = connect(cfd, (struct sockaddr*)&sa, sizeof sa);
        if (conn != 0) usleep(2000);
    }
    CK(conn == 0, "connect 3");
    a_put_le32(tkt, 4);
    memcpy(tkt + 4, "scan", 4);
    CK(tcwrite(cfd, tkt, 8) == 0, "send ticket 3");

    /* collect the four frames, then decode */
    u8* frames_buf[4];
    u32 frame_len[4];
    u32 nf = 0;
    got_status = 0;
    for (int round = 0; round < 400 && !got_status; round++){
        a_arrow_pump(srv, 20000ull);
        for (;;){
            struct pollfd pfd;
            pfd.fd = cfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 0) <= 0) break;
            if (nf >= 4){
                u8 sink[64];
                ssize_t r = recv(cfd, sink, sizeof sink, 0);
                (void)r;
                break;
            }
            if (tread_frame(cfd, &fbuf, &fcap, &flen)) break;
            frames_buf[nf] = (u8*)malloc(flen ? flen : 1);
            CK(frames_buf[nf] != NULL, "frame alloc");
            memcpy(frames_buf[nf], fbuf, flen);
            frame_len[nf] = flen;
            nf++;
            if (nf == 4 && flen == 4){
                status = (i32)rd32le(fbuf);
                got_status = 1;
            }
        }
    }
    CK(got_status && nf == 4 && status == 0, "third run frames=%u status=%d",
       nf, (int)status);

    /* frame 0 == schema message bytes; frame 1 == batch message */
    u32 sl = a_arrow_ipc_schema(fc.sch, NULL, 0);
    CK(frame_len[0] == sl, "frame0 len %u want %u", frame_len[0], sl);
    {
        u8* exp = (u8*)malloc(sl);
        CK(exp != NULL && a_arrow_ipc_schema(fc.sch, exp, sl) == sl, "exp schema");
        CK(memcmp(exp, frames_buf[0], sl) == 0, "frame0 schema bytes");
        free(exp);
    }
    {
        TDec d;
        int rc = dec_msg(frames_buf[1], frame_len[1], &d);
        CK(rc == 1 && d.kind == 2, "frame1 batch kind=%d rc=%d", d.kind, rc);
        u32 hdr = dec_header_pos(&d);
        const u8* len_f = fb_field(d.fb, hdr, 0);
        CK(len_f && rd64le(len_f) == 20, "flight batch rows %llu",
           (unsigned long long)(len_f ? rd64le(len_f) : 0));
        u32 nbv = 0;
        const u8* bufs = fb_vec(d.fb, hdr, 2, &nbv);
        CK(bufs && nbv == 4, "flight buffers %u", nbv);
        u64 k_off = rd64le(bufs + 1 * 16);
        u64 v_off = rd64le(bufs + 3 * 16);
        for (u32 r = 0; r < 20; r++){
            CK(rd64le(d.body + k_off + r * 8) == r + 1, "fl k[%u]", r);
            CK(rd64le(d.body + v_off + r * 8) == (r + 1) * 3, "fl v[%u]", r);
        }
    }
    CK(frame_len[2] == 8, "frame2 eos len %u", frame_len[2]);
    static const u8 EOSW[8] = { 0xFF,0xFF,0xFF,0xFF, 0,0,0,0 };
    CK(memcmp(frames_buf[2], EOSW, 8) == 0, "frame2 eos bytes");

    for (u32 i = 0; i < nf; i++) free(frames_buf[i]);
    a_arrow_server_free(srv);
    close(cfd);
    free(fbuf);
    a_arrow_schema_free(fc.sch);
    a_db_close(db);
    a_env_free(env);
    SEC("flight-style server e2e");
}

/* ===================== blob test scaffolding ============================ */

typedef struct TBlob { AEnv* e; ADb* db; } TBlob;

static int tb_open(TBlob* t, u64 seed, const char* dir){
    t->e = a_env_sim_new(seed, 0x0B10ull);
    if (!t->e) return A_ERR_NOMEM;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 8;              /* bounded AS OF window: gc reclaims */
    cfg.ckpt_wal_bytes = 1ull << 18;      /* frequent cadence: bounded store */
    cfg.raft_mode = 0;
    t->db = a_db_open(t->e, dir, &cfg);
    if (!t->db) return A_ERR_NOMEM;
    return A_OK;
}

static void tb_close(TBlob* t){
    a_db_close(t->db);
    a_env_free(t->e);
}

/* id -> row keys (independent re-derivation, mirrors blob.c's layout) */
static u64 t_id64(const char* id){
    u8 dig[32];
    for (u32 i = 0; i < 32; i++){
        int hi = id[2*i] <= '9' ? id[2*i] - '0' : (id[2*i] | 32) - 'a' + 10;
        int lo = id[2*i+1] <= '9' ? id[2*i+1] - '0' : (id[2*i+1] | 32) - 'a' + 10;
        dig[i] = (u8)((hi << 4) | lo);
    }
    u64 v = 0;
    for (u32 i = 0; i < 8; i++) v = (v << 8) | dig[i];
    return v;
}
static u64 t_man_base(const char* id){
    return A_BLOB_BAND | (1ull << 55) | ((t_id64(id) >> 38) << 29);
}
static u64 t_chunk_key(const char* id, u64 w){
    u64 pfx = t_id64(id) >> 38;
    return A_BLOB_BAND | (pfx << 29) | (((w >> 13) & 0xFFFFull) << 13) |
           (w & 0x1FFFull);
}

typedef struct TGet {
    u8* buf;
    u64 off;
    u32 chunks;
    u64 last_off;
    u32 last_n;
    int rc;
} TGet;

static int tget_fn(void* ctx, u64 offset, const u8* chunk, u32 n){
    TGet* g = (TGet*)ctx;
    if (offset != g->off){ g->rc = -100; return 1; }
    memcpy(g->buf + g->off, chunk, n);
    g->off += n;
    g->last_off = offset;
    g->last_n = n;
    g->chunks++;
    return 0;
}

static void t_fill(u8* data, u64 len, u64 seed, u64 stream){
    ARng r = a_rng_seed(seed, stream);
    for (u64 i = 0; i < len; i++) data[i] = (u8)a_rng_below32(&r, 256);
}

static void t_sha_hex(const u8* data, u64 len, char out[65]){
    u8 dig[32];
    a_sha256(data, (size_t)len, dig);
    static const char HEX[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++){
        out[2*i] = HEX[dig[i] >> 4];
        out[2*i+1] = HEX[dig[i] & 15];
    }
    out[64] = '\0';
}

static int t_row_count(ADb* db, u64 lo, u64 hi_last, u64 window){
    /* windowed counting: the engine's a_tree_scan drops internal-node
     * children past a fixed 32-slot descent stack (reported; see the
     * blob.c file header), so monolithic wide scans undercount.
     * a_db_scan ranges are [lo, hi] INCLUSIVE: lo/hi_last are the first
     * and last keys of the range. */
    u32 total = 0;
    for (u64 wlo = lo; wlo <= hi_last; wlo += window){
        u64 whi = hi_last - wlo < window ? hi_last : wlo + window - 1;
        TScan sc;
        memset(&sc, 0, sizeof sc);
        if (a_db_scan(db, wlo, whi, 0, tscan_row, &sc) != A_OK) return -1;
        total += sc.n;
    }
    return (int)total;
}

/* ===================== 7. blob boundaries ================================ */

static int t_blob_boundary(void){
    static const u64 sizes[] = { 0, 1, 65535, 65536, 65537, 1ull << 20 };
    static const u64 want_chunks[] = { 0, 1, 1, 1, 2, 16 };
    TBlob t;
    CK(tb_open(&t, g_seed, "/ab-blob-b") == A_OK, "blob env open");
    ABlobStore* st = a_blob_open(t.db, NULL, NULL);
    CK(st != NULL, "blob open");

    u8* data = (u8*)malloc(1ull << 20);
    u8* back = (u8*)malloc(1ull << 20);
    CK(data && back, "big buffers");

    for (u32 si = 0; si < 6; si++){
        u64 len = sizes[si];
        t_fill(data, len, g_seed + si, 0xA0 + si);
        char id[65];
        int rc = a_blob_put(st, data, len, id);
        CK(rc == A_OK, "put %llu rc=%d", (unsigned long long)len, rc);

        char want[65];
        t_sha_hex(data, len, want);
        CK(strlen(id) == 64 && strcmp(id, want) == 0,
           "size %llu: id is the SHA-256 hex of the content", 
           (unsigned long long)len);

        u64 gotsz = 0;
        CK(a_blob_size(st, id, &gotsz) == A_OK && gotsz == len,
           "size %llu roundtrip", (unsigned long long)len);

        /* manifest fields: refcount 0, chunk count exactness */
        u64 mbase = t_man_base(id);
        u64 v1 = 0;
        CK(a_db_get(t.db, mbase + 1, &v1, 0) == A_OK, "manifest rc row");
        CK((u32)v1 == 0, "refcount starts at 0");
        CK((v1 >> 32) == want_chunks[si],
           "size %llu: n_chunks %llu want %llu", (unsigned long long)len,
           (unsigned long long)(v1 >> 32),
           (unsigned long long)want_chunks[si]);

        /* row-shape checks */
        u64 words = (len + 7) / 8;
        int rows = len ? t_row_count(t.db, t_chunk_key(id, 0),
                                      t_chunk_key(id, words - 1), 512)
                       : 0;
        CK(rows == (int)words, "size %llu: %d chunk rows want %llu",
           (unsigned long long)len, rows, (unsigned long long)words);
        if (len >= 8){
            u64 w0 = 0;
            CK(a_db_get(t.db, t_chunk_key(id, 0), &w0, 0) == A_OK,
               "word0 row exists");
            CK(memcmp(&w0, data, 8) == 0, "word0 value");
            u64 wl = 0;
            u64 lastw = (len - 1) / 8;
            CK(a_db_get(t.db, t_chunk_key(id, lastw), &wl, 0) == A_OK,
               "last word row exists");
            u32 take = (u32)(len - lastw * 8);
            u8 tail[8] = {0};
            memcpy(tail, data + lastw * 8, take);
            CK(memcmp(&wl, tail, 8) == 0, "last word value len %llu",
               (unsigned long long)len);
        }

        /* get: byte-exact reassembly + chunk count */
        memset(back, 0xAA, (size_t)len);
        TGet g;
        memset(&g, 0, sizeof g);
        g.buf = back;
        rc = a_blob_get(st, id, tget_fn, &g);
        CK(rc == A_OK, "size %llu: get rc=%d", (unsigned long long)len, rc);
        CK(g.off == len, "size %llu: streamed %llu", (unsigned long long)len,
           (unsigned long long)g.off);
        CK(len == 0 || memcmp(back, data, (size_t)len) == 0,
           "size %llu: bytes match", (unsigned long long)len);
        CK(g.chunks == want_chunks[si],
           "size %llu: %u chunk callbacks want %llu",
           (unsigned long long)len, g.chunks,
           (unsigned long long)want_chunks[si]);
        if (len > 65536){
            u64 last_idx = (len - 1) / 65536;
            u64 want_off = last_idx * 65536;
            u32 want_n = (u32)(len - want_off);
            CK(g.last_off == want_off && g.last_n == want_n,
               "final chunk off=%llu n=%u want off=%llu n=%u",
               (unsigned long long)g.last_off, g.last_n,
               (unsigned long long)want_off, want_n);
        }
        printf("    size %8llu: id ok, %llu chunks, %llu rows, get exact\n",
               (unsigned long long)len,
               (unsigned long long)want_chunks[si],
               (unsigned long long)words);
    }

    free(data);
    free(back);
    a_blob_close(st);
    tb_close(&t);
    SEC("blob boundaries");
}

/* ===================== 8. dedup + determinism ============================ */

static int t_blob_dedup(void){
    TBlob t;
    CK(tb_open(&t, g_seed, "/ab-blob-d") == A_OK, "dedup env");
    ABlobStore* st = a_blob_open(t.db, NULL, NULL);
    CK(st != NULL, "dedup store");

    u8 data[4096];
    t_fill(data, sizeof data, g_seed ^ 0xD, 1);
    char id1[65], id2[65];
    CK(a_blob_put(st, data, sizeof data, id1) == A_OK, "put 1");
    CK(a_blob_put(st, data, sizeof data, id2) == A_OK, "put 2 (dedup)");
    CK(strcmp(id1, id2) == 0, "same content -> same id");

    /* refcount accumulates via explicit refs; idempotent puts don't touch it */
    CK(a_blob_ref(st, id1) == A_OK, "ref 1");
    CK(a_blob_ref(st, id2) == A_OK, "ref 2");
    char id3[65];
    CK(a_blob_put(st, data, sizeof data, id3) == A_OK, "put 3 (idempotent)");
    CK(strcmp(id3, id1) == 0, "idempotent id");
    u64 v1 = 0;
    CK(a_db_get(t.db, t_man_base(id1) + 1, &v1, 0) == A_OK, "rc row");
    CK((u32)v1 == 2, "refcount 2 after two refs (%llu)",
       (unsigned long long)(u32)v1);

    /* determinism: same seed -> same content -> same id; the id is pure
     * content addressing so identical inputs collide by design */
    u8 again[4096];
    t_fill(again, sizeof again, g_seed ^ 0xD, 1);
    CK(memcmp(again, data, sizeof data) == 0, "rng determinism");
    char id4[65];
    t_sha_hex(again, sizeof again, id4);
    CK(strcmp(id4, id1) == 0, "id == sha256(content) is deterministic");
    CK(a_blob_put(st, again, sizeof again, id4) == A_OK, "put 4");
    CK(strcmp(id4, id1) == 0, "deterministic id");

    /* different content -> different id */
    u8 other[4096];
    t_fill(other, sizeof other, g_seed ^ 0xE, 2);
    char id5[65];
    CK(a_blob_put(st, other, sizeof other, id5) == A_OK, "put other");
    CK(strcmp(id5, id1) != 0, "different content different id");

    a_blob_close(st);
    tb_close(&t);
    SEC("blob dedup + determinism");
}

/* ===================== 9. ref/unref/gc =================================== */

static int t_blob_refgc(void){
    TBlob t;
    CK(tb_open(&t, g_seed, "/ab-blob-g") == A_OK, "gc env");
    ABlobStore* st = a_blob_open(t.db, NULL, NULL);
    CK(st != NULL, "gc store");

    u8 a_data[5000], b_data[300], c_data[77];
    t_fill(a_data, sizeof a_data, 1, 3);
    t_fill(b_data, sizeof b_data, 2, 4);
    t_fill(c_data, sizeof c_data, 3, 5);
    char ida[65], idb[65], idc[65];
    CK(a_blob_put(st, a_data, sizeof a_data, ida) == A_OK, "put A");
    CK(a_blob_put(st, b_data, sizeof b_data, idb) == A_OK, "put B");
    CK(a_blob_put(st, c_data, sizeof c_data, idc) == A_OK, "put C");

    CK(a_blob_ref(st, ida) == A_OK, "ref A");        /* A: refcount 1 */
    CK(a_blob_ref(st, idc) == A_OK, "ref C");        /* C: refcount 1 */
    CK(a_blob_unref(st, idc) == A_OK, "unref C");    /* C: -> 0, collectable */
    /* B never ref'd: rc 0, collectable on put-then-gc discipline */

    int n = a_blob_gc(st);
    CK(n >= 2, "gc collected B and C (n=%d)", n);

    /* B and C: manifest + chunk rows GONE (a_db_get NOTFOUND) */
    for (int ci = 0; ci < 2; ci++){
        const char* id = ci ? idc : idb;
        u64 v = 12345;
        CK(a_db_get(t.db, t_man_base(id) + 0, &v, 0) == A_ERR_NOTFOUND,
           "collected manifest row gone");
        CK(a_db_get(t.db, t_chunk_key(id, 0), &v, 0) == A_ERR_NOTFOUND,
           "collected chunk row gone");
        u64 sz = 0;
        CK(a_blob_size(st, id, &sz) == A_ERR_NOTFOUND, "size NOTFOUND");
        TGet g;
        memset(&g, 0, sizeof g);
        u8 sink[300];
        g.buf = sink;
        CK(a_blob_get(st, id, tget_fn, &g) == A_ERR_NOTFOUND, "get NOTFOUND");
        CK(g.chunks == 0, "no callbacks for collected blob");
    }

    /* A survives with byte-exact content */
    u64 sz = 0;
    CK(a_blob_size(st, ida, &sz) == A_OK && sz == sizeof a_data, "A size");
    u8 back[5000];
    TGet g;
    memset(&g, 0, sizeof g);
    g.buf = back;
    CK(a_blob_get(st, ida, tget_fn, &g) == A_OK, "A get");
    CK(g.off == sizeof a_data && memcmp(back, a_data, sizeof a_data) == 0,
       "A bytes intact after gc");

    /* drop A to zero and collect */
    CK(a_blob_unref(st, ida) == A_OK, "unref A -> 0");
    CK(a_blob_gc(st) >= 1, "gc collects A");
    u64 v = 0;
    CK(a_db_get(t.db, t_man_base(ida) + 0, &v, 0) == A_ERR_NOTFOUND,
       "A manifest gone");
    CK(a_db_get(t.db, t_chunk_key(ida, 0), &v, 0) == A_ERR_NOTFOUND,
       "A chunk row gone");
    CK(a_blob_size(st, ida, &sz) == A_ERR_NOTFOUND, "A size NOTFOUND");

    /* over-unref and missing-id refs are loud */
    u8 x[16];
    char idx[65];
    t_fill(x, sizeof x, 9, 6);
    CK(a_blob_put(st, x, sizeof x, idx) == A_OK, "put X");
    CK(a_blob_ref(st, idx) == A_OK, "ref X");
    CK(a_blob_unref(st, idx) == A_OK, "unref X -> 0");
    CK(a_blob_unref(st, idx) == A_ERR_CORRUPT, "over-unref is CORRUPT");
    char missing[65];
    memset(missing, '0', 64);
    missing[64] = '\0';
    CK(a_blob_ref(st, missing) == A_ERR_NOTFOUND, "ref missing NOTFOUND");
    CK(a_blob_unref(st, missing) == A_ERR_NOTFOUND, "unref missing NOTFOUND");

    a_blob_close(st);
    tb_close(&t);
    SEC("blob ref/unref/gc");
}

/* ===================== 10. crash-ish atomicity =========================== */

static int t_blob_atomic(void){
    TBlob t;
    CK(tb_open(&t, g_seed, "/ab-blob-a") == A_OK, "atomic env");
    ABlobStore* st = a_blob_open(t.db, NULL, NULL);
    CK(st != NULL, "atomic store");

    u8 data[100];                 /* 13 words, 1 chunk */
    t_fill(data, sizeof data, 7, 8);
    char id[65];
    CK(a_blob_put(st, data, sizeof data, id) == A_OK, "put 100B");
    CK(a_blob_ref(st, id) == A_OK, "ref (keep gc away)");

    /* tear: delete one middle chunk word row directly */
    AWalOp o;
    memset(&o, 0, sizeof o);
    o.op = AWAL_DEL;
    o.k = t_chunk_key(id, 6);
    u64 tx;
    CK(a_db_commit(t.db, 1, &o, &tx) == A_OK, "delete word 6");

    /* a manifest referencing missing chunks fails LOUDLY (A_ERR_CORRUPT),
     * never a silent partial stream */
    TGet g;
    memset(&g, 0, sizeof g);
    u8 sink[100];
    g.buf = sink;
    int rc = a_blob_get(st, id, tget_fn, &g);
    CK(rc == A_ERR_CORRUPT, "missing chunk: rc=%d (want CORRUPT, loud)", rc);
    CK(g.chunks == 0, "no chunk delivered on corrupt read");

    /* missing manifest = A_ERR_NOTFOUND */
    char missing[65];
    t_sha_hex((const u8*)"nope", 4, missing);
    CK(a_blob_get(st, missing, tget_fn, &g) == A_ERR_NOTFOUND,
       "missing manifest NOTFOUND");
    /* torn manifest: len row deleted under an intact witness */
    memset(&o, 0, sizeof o);
    o.op = AWAL_DEL;
    o.k = t_man_base(id) + 0;
    CK(a_db_commit(t.db, 1, &o, &tx) == A_OK, "delete manifest len row");
    CK(a_blob_get(st, id, tget_fn, &g) == A_ERR_NOTFOUND,
       "torn manifest reads as NOTFOUND");

    a_blob_close(st);
    tb_close(&t);
    SEC("blob atomicity (loud corruption)");
}

/* ===================== 11. interleaved puts =============================== */

static int t_blob_interleave(void){
    TBlob t;
    CK(tb_open(&t, g_seed, "/ab-blob-i") == A_OK, "interleave env");
    ABlobStore* s1 = a_blob_open(t.db, NULL, NULL);
    ABlobStore* s2 = a_blob_open(t.db, NULL, NULL);
    CK(s1 && s2, "two handles");

    u8 A1[100], B1[200], A2[7000], B2[300];
    t_fill(A1, sizeof A1, 11, 1);
    t_fill(B1, sizeof B1, 12, 2);
    t_fill(A2, sizeof A2, 13, 3);
    t_fill(B2, sizeof B2, 14, 4);
    char ia[65], ib[65], ic[65], idd[65];

    /* alternate stores and sizes: A1 via s1, B1 via s2, A2 via s2, B2 via s1 */
    CK(a_blob_put(s1, A1, sizeof A1, ia) == A_OK, "put A1");
    CK(a_blob_put(s2, B1, sizeof B1, ib) == A_OK, "put B1");
    CK(a_blob_put(s2, A2, sizeof A2, ic) == A_OK, "put A2");
    CK(a_blob_put(s1, B2, sizeof B2, idd) == A_OK, "put B2");
    CK(a_blob_ref(s1, ia) == A_OK && a_blob_ref(s2, ib) == A_OK &&
       a_blob_ref(s1, ic) == A_OK && a_blob_ref(s2, idd) == A_OK,
       "ref all four");

    /* cross-handle reads: each store serves every blob */
    struct { const char* id; const u8* d; u64 n; } cases[4] = {
        { ia, A1, sizeof A1 }, { ib, B1, sizeof B1 },
        { ic, A2, sizeof A2 }, { idd, B2, sizeof B2 },
    };
    u8 back[7000];
    for (u32 ci = 0; ci < 4; ci++){
        for (int handle = 0; handle < 2; handle++){
            ABlobStore* hs = handle ? s2 : s1;
            TGet g;
            memset(&g, 0, sizeof g);
            g.buf = back;
            int rc = a_blob_get(hs, cases[ci].id, tget_fn, &g);
            CK(rc == A_OK, "case %u handle %d rc=%d", ci, handle, rc);
            CK(g.off == cases[ci].n &&
               memcmp(back, cases[ci].d, (size_t)cases[ci].n) == 0,
               "case %u handle %d bytes", ci, handle);
        }
    }

    /* interleave gc pressure: drop A2, collect, others must survive */
    CK(a_blob_unref(s2, ic) == A_OK, "unref A2");
    CK(a_blob_gc(s1) >= 1, "gc via handle 1 collects A2");
    u64 sz = 0;
    CK(a_blob_size(s1, ic, &sz) == A_ERR_NOTFOUND, "A2 gone");
    for (u32 ci = 0; ci < 4; ci++){
        if (ci == 2) continue;
        CK(a_blob_size(s2, cases[ci].id, &sz) == A_OK,
           "survivor %u size", ci);
    }

    a_blob_close(s1);
    a_blob_close(s2);
    tb_close(&t);
    SEC("blob interleaved puts");
}

/* ===================== main ============================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0xB10Bull;

    if (t_builders()) goto done;
    if (t_golden()) goto done;
    if (t_ipc_roundtrip()) goto done;
    if (t_pyarrow()) goto done;
    if (t_cdata()) goto done;
    if (t_flight()) goto done;
    if (t_blob_boundary()) goto done;
    if (t_blob_dedup()) goto done;
    if (t_blob_refgc()) goto done;
    if (t_blob_atomic()) goto done;
    if (t_blob_interleave()) goto done;

done:
    printf("test_arrow_blob: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

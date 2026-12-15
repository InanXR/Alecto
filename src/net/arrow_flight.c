/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* arrow_flight.c — Apache Arrow columnar export: C Data Interface structs,
 * hand-built Arrow-IPC stream writer, and the minimal Flight-style TCP
 * endpoint over the env hooks (src/storage/env.c).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): a pure export
 * surface at the net layer's edge — the query fn pulls rows from the
 * wave-2 executor over the node db and this file never mutates
 * anything; the wire is read-only tickets in, IPC bytes out.
 *
 * =========================== IPC writer approach ===========================
 * The Arrow IPC encapsulated-message format is emitted by hand: a tiny
 * forward FlatBuffer builder (AFb below) constructs ONLY the tables,
 * vtables, vectors and strings pyarrow requires, with every offset
 * resolved through a fixup list:
 *
 *   stream    = schema-message | record-batch-message* | EOS
 *   message   = 0xFFFFFFFF | int32-le metadata_size | FlatBuffer Message
 *               padded to 8 | body
 *   EOS       = 0xFFFFFFFF | 0x00000000
 *   Message   = { version=V5(4), header_type (1=Schema, 3=RecordBatch),
 *                 header, bodyLength }
 *   Schema    = { endianness=Little(0), fields: [Field] }
 *   Field     = { name, nullable=0, type_type (2=Int, 3=FloatingPoint,
 *                 5=Utf8), type, children=[] }
 *   RecordBatch = { length, nodes: [FieldNode{rows,0}],
 *                 buffers: [Buffer{offset,length}] }
 *
 * Buffer padding rule (the 64-byte rule): every non-empty body buffer
 * starts at a 64-byte-aligned body offset and the body is zero-padded to
 * a 64-byte multiple; zero-length buffers alias the next buffer's offset.
 * Row values are little-endian, no compression, no dictionaries.
 *
 * The reader half of IPC (stream -> AArrowBatch) is wave-4 scope per the
 * frozen header; wave 3 ships the writer plus a reader-shaped decoder in
 * tests/test_arrow_blob.c that walks the FlatBuffer structure back.
 *
 * A_ARR_I64 columns are legal in schemas but the frozen header defines no
 * i64 batch filler, so I64 columns cannot be filled in wave 3; the batch
 * writer refuses unfilled columns loudly (A_ERR_CORRUPT). Documented.
 *
 * Sizing contract for the three ipc functions: buf==NULL or cap==0 is a
 * pure sizing call returning the required byte count; a non-NULL buf with
 * insufficient capacity returns (u32)A_ERR_TOOBIG.
 *
 * ======================= C Data Interface (wave-4 surface) =================
 * The ArrowSchema/ArrowArray ABI structs are defined verbatim below (the
 * 1.x C data interface layout, unchanged since Arrow 1.0) together with
 * the release-callback discipline. The export entry points
 * a_arrow_schema_export/a_arrow_batch_export are not in the frozen
 * header: they live here as the wave-4 surface and are exercised by the
 * wave-3 gate. Export produces OWNED COPIES (safe standalone lifetimes);
 * the parent of a record batch is a struct-typed schema/array
 * (format "+s", one child per column) as the stream convention requires.
 *
 * ============================ Flight endpoint =============================
 * Documented divergence from Arrow Flight proper (frozen arrow.h): no
 * gRPC, no TLS, no auth — Arrow-IPC-over-TCP with explicit framing.
 * Wire contract (little-endian):
 *   request : [u32 ticket_len][ticket bytes]               (one per conn)
 *   response: [u32 len][ipc message] * n, then [u32 4][i32 status]
 * A failed query (no schema producible) answers a BARE status frame with
 * the negative error code; success streams schema, batches, EOS, then
 * status 0. Sessions close after the response drains (one ticket per
 * connection; keep-alive is wave-4). The callback contract: the query fn
 * sets *schema_out before the first batch_fn call, and a nonzero return
 * from batch_fn stops iteration (server latches a serialization error).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1     /* clock_gettime/CLOCK_MONOTONIC under -std=c17;
                           * guarded like pgwire.c (the Makefile passes
                           * -D_GNU_SOURCE; bare cc must still compile) */
#endif

/* the frozen arrow.h declares `const f64*` but no frozen header defines
 * the f64 typedef (alecto.h stops at f32); supply it BEFORE the frozen
 * header so its declarations compile unmodified. */
typedef double f64;

#include "arrow.h"
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

/* ============================ C Data Interface ============================ */
/* Verbatim ArrowC.h 1.x layout (see file header). */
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

#define A_ARROW_FLAG_NULLABLE 2   /* columns are non-nullable in wave 3 */

/* format strings per the C data interface spec */
static const char A_ARR_FMT_STRUCT[] = "+s";
static const char A_ARR_FMT_U64[]    = "L";
static const char A_ARR_FMT_I64[]    = "l";
static const char A_ARR_FMT_F64[]    = "g";
static const char A_ARR_FMT_UTF8[]   = "u";

/* ============================ builders =================================== */

#define A_ARR_MAX_COLS    16      /* matches A_CAT_MAX_COLS */
#define A_ARR_MAX_ROWS    1024    /* the executor's native batch shape */
#define A_ARR_COLNAME_MAX 64
#define A_ARR_VALS_MAX    (4u<<20)  /* per-batch utf8 value ceiling */

struct AArrowSchema {
    struct ArrowSchema abi;    /* export view (wave-4); builder state below */
    char* name;               /* stream name (owned) */
    u32   ncols;
    AArrowType types[A_ARR_MAX_COLS];
    char* names[A_ARR_MAX_COLS];
};

struct AArrowBatch {
    const AArrowSchema* sch;      /* borrowed */
    u32   rows;
    u8    filled[A_ARR_MAX_COLS];
    u64*  num[A_ARR_MAX_COLS];    /* U64/I64 lanes, F64 bits (LE) */
    u32*  offs[A_ARR_MAX_COLS];   /* UTF8: rows+1 int32 offsets */
    u8*   vals[A_ARR_MAX_COLS];   /* UTF8 value bytes */
    u32   vals_len[A_ARR_MAX_COLS];
};

AArrowSchema* a_arrow_schema_new(const char* name){
    AArrowSchema* s = (AArrowSchema*)calloc(1, sizeof *s);
    if (!s) return NULL;
    const char* nm = name ? name : "";
    s->name = (char*)malloc(strlen(nm) + 1);
    if (!s->name){ free(s); return NULL; }
    strcpy(s->name, nm);
    return s;
}

int a_arrow_schema_add_col(AArrowSchema* s, const char* name, AArrowType t){
    if (!s || !name) return A_ERR_IO;
    if (t != A_ARR_U64 && t != A_ARR_I64 && t != A_ARR_F64 && t != A_ARR_UTF8)
        return A_ERR_CORRUPT;
    if (s->ncols >= A_ARR_MAX_COLS) return A_ERR_TOOBIG;
    size_t nl = strlen(name);
    if (nl == 0 || nl >= A_ARR_COLNAME_MAX) return A_ERR_TOOBIG;
    char* cp = (char*)malloc(nl + 1);
    if (!cp) return A_ERR_NOMEM;
    strcpy(cp, name);
    s->names[s->ncols] = cp;
    s->types[s->ncols] = t;
    s->ncols++;
    return A_OK;
}

void a_arrow_schema_free(AArrowSchema* s){
    if (!s) return;
    for (u32 i = 0; i < s->ncols; i++) free(s->names[i]);
    free(s->name);
    free(s);
}

AArrowBatch* a_arrow_batch_new(const AArrowSchema* s, u32 rows){
    if (!s || s->ncols == 0 || rows > A_ARR_MAX_ROWS) return NULL;
    AArrowBatch* b = (AArrowBatch*)calloc(1, sizeof *b);
    if (!b) return NULL;
    b->sch = s;
    b->rows = rows;
    for (u32 c = 0; c < s->ncols; c++){
        if (s->types[c] == A_ARR_UTF8) continue;
        b->num[c] = (u64*)calloc(rows ? rows : 1, sizeof(u64));
        if (!b->num[c]){ a_arrow_batch_free(b); return NULL; }
    }
    return b;
}

static int arr_col_type(const AArrowBatch* b, u32 col, AArrowType t){
    if (!b || col >= b->sch->ncols) return 0;
    return b->sch->types[col] == t;
}

int a_arrow_batch_col_u64(AArrowBatch* b, u32 col, const u64* v){
    if (!b || !arr_col_type(b, col, A_ARR_U64)) return A_ERR_CORRUPT;
    if (b->rows && !v) return A_ERR_IO;
    if (b->rows) memcpy(b->num[col], v, (size_t)b->rows * 8);
    b->filled[col] = 1;
    return A_OK;
}

int a_arrow_batch_col_f64(AArrowBatch* b, u32 col, const f64* v){
    if (!b || !arr_col_type(b, col, A_ARR_F64)) return A_ERR_CORRUPT;
    if (b->rows && !v) return A_ERR_IO;
    if (b->rows) memcpy(b->num[col], v, (size_t)b->rows * 8);
    b->filled[col] = 1;
    return A_OK;
}

int a_arrow_batch_col_str(AArrowBatch* b, u32 col, const char* const* v){
    if (!b || !arr_col_type(b, col, A_ARR_UTF8)) return A_ERR_CORRUPT;
    if (b->rows && !v) return A_ERR_IO;
    u64 total = 0;
    for (u32 r = 0; r < b->rows; r++) total += strlen(v[r] ? v[r] : "");
    if (total > A_ARR_VALS_MAX) return A_ERR_TOOBIG;
    u32* offs = (u32*)malloc(((size_t)b->rows + 1) * 4);
    u8* vals = (u8*)malloc(total ? (size_t)total : 1);
    if (!offs || !vals){ free(offs); free(vals); return A_ERR_NOMEM; }
    u32 o = 0;
    for (u32 r = 0; r < b->rows; r++){
        offs[r] = o;
        const char* sv = v[r] ? v[r] : "";
        size_t sl = strlen(sv);
        memcpy(vals + o, sv, sl);
        o += (u32)sl;
    }
    offs[b->rows] = o;
    free(b->offs[col]);
    free(b->vals[col]);
    b->offs[col] = offs;
    b->vals[col] = vals;
    b->vals_len[col] = (u32)total;
    b->filled[col] = 1;
    return A_OK;
}

/* 0.0.2 β-2 (item 36's Arrow amendment, G-2): the BINARY filler for
 * the UTF8 column — caller-supplied (ptr,len) rows, no strlen, NUL
 * bytes legal. The IPC layout is IDENTICAL to col_str (offsets +
 * value bytes); pyarrow's Utf8 validation is the documented caveat
 * (binary-in-utf8 is the alecto columnar export convention; the
 * alecto-side client decodes the frames directly). This is the
 * ADDITIVE export path the item-36 amendment authorizes on this
 * file: the packed FastLanes pages ride this. */
int a_arrow_batch_col_blob(AArrowBatch* b, u32 col,
                           const u8* const* data, const u32* lens){
    if (!b || !arr_col_type(b, col, A_ARR_UTF8)) return A_ERR_CORRUPT;
    if (b->rows && (!data || !lens)) return A_ERR_IO;
    u64 total = 0;
    for (u32 r = 0; r < b->rows; r++) total += lens[r];
    if (total > A_ARR_VALS_MAX) return A_ERR_TOOBIG;
    u32* offs = (u32*)malloc(((size_t)b->rows + 1) * 4);
    u8* vals = (u8*)malloc(total ? (size_t)total : 1);
    if (!offs || !vals){ free(offs); free(vals); return A_ERR_NOMEM; }
    u32 o = 0;
    for (u32 r = 0; r < b->rows; r++){
        offs[r] = o;
        if (lens[r]){
            memcpy(vals + o, data[r], lens[r]);
            o += lens[r];
        }
    }
    offs[b->rows] = o;
    free(b->offs[col]);
    free(b->vals[col]);
    b->offs[col] = offs;
    b->vals[col] = vals;
    b->vals_len[col] = (u32)total;
    b->filled[col] = 1;
    return A_OK;
}

void a_arrow_batch_free(AArrowBatch* b){
    if (!b) return;
    for (u32 c = 0; c < A_ARR_MAX_COLS; c++){
        free(b->num[c]);
        free(b->offs[c]);
        free(b->vals[c]);
    }
    free(b);
}

/* ==================== tiny forward FlatBuffer builder ==================== */
/* Positions are fb-relative (fb byte 0 = the root uoffset). All uoffsets
 * point forward (target written after the reference) so fixups resolve
 * with a plain subtract at the end. Alignment is computed fb-relative:
 * the fb lands at message offset 8, so fb-relative 8-alignment preserves
 * absolute alignment. */

#define A_ARR_FB_SCRATCH 4096
#define A_FB_TGT_MSG     0
#define A_FB_TGT_SCH     1
#define A_FB_TGT_FVEC    2
#define A_FB_TGT_RB      3
#define A_FB_TGT_NODES   4
#define A_FB_TGT_BUFS    5
#define A_FB_TGT_COL     8        /* 4 ids per column: FLD, NAME, TYPE, CH */
#define A_FB_MAX_TGT     (8 + 4 * A_ARR_MAX_COLS)

typedef struct AFb {
    u8*  p;
    u32  len;
    int  oom;
    u16  fix_pos[80];
    u8   fix_tgt[80];
    u32  nfix;
    u32  tgt[A_FB_MAX_TGT];
} AFb;

static void fb_byte(AFb* b, u8 v){
    if (b->len >= A_ARR_FB_SCRATCH){ b->oom = 1; return; }
    b->p[b->len++] = v;
}
static void fb_raw(AFb* b, const void* d, u32 n){
    if ((u64)b->len + n > A_ARR_FB_SCRATCH){ b->oom = 1; return; }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}
static void fb_u16(AFb* b, u16 v){ u8 t[2]; a_put_le16(t, v); fb_raw(b, t, 2); }
static void fb_u32(AFb* b, u32 v){ u8 t[4]; a_put_le32(t, v); fb_raw(b, t, 4); }
static void fb_i32(AFb* b, i32 v){ fb_u32(b, (u32)v); }
static void fb_i64(AFb* b, i64 v){ u8 t[8]; a_put_le64(t, (u64)v); fb_raw(b, t, 8); }
static void fb_align(AFb* b, u32 a){
    while (b->len % a) fb_byte(b, 0);
}
/* struct vector: pad so the elements (at +4 past the length) are aligned */
static void fb_align_vec(AFb* b, u32 elem_align){
    while ((b->len + 4) % elem_align) fb_byte(b, 0);
}
/* The fixup protocol: fb_fix plants a placeholder uoffset and remembers
 * where; fb_tgt marks where the target landed; fb_resolve rewrites every
 * placeholder as (target - position) — FlatBuffer uoffsets are forward
 * distances, so the builder writes references before targets and
 * resolves once at the end. */
static void fb_fix(AFb* b, u32 tgt){
    if (b->nfix >= 80 || b->len + 4 > A_ARR_FB_SCRATCH){ b->oom = 1; return; }
    b->fix_pos[b->nfix] = (u16)b->len;
    b->fix_tgt[b->nfix] = (u8)tgt;
    b->nfix++;
    memset(b->p + b->len, 0, 4);
    b->len += 4;
}
static void fb_tgt(AFb* b, u32 id){ b->tgt[id] = b->len; }
static void fb_resolve(AFb* b){
    for (u32 i = 0; i < b->nfix; i++)
        a_put_le32(b->p + b->fix_pos[i], b->tgt[b->fix_tgt[i]] - b->fix_pos[i]);
}

/* Message table: slots [version@4, header_type@6, header@8, bodyLength@16],
 * table size 24, vtable [12][24][4][6][8][16]. Writes root + vtable + table
 * (always at fb offsets 0..40). */
static void fb_message_head(AFb* b, u8 header_type, i64 body_len, u32 tgt_header){
    fb_fix(b, A_FB_TGT_MSG);              /* root uoffset at fb 0 */
    fb_align(b, 4);
    u32 vt = b->len;
    fb_u16(b, 12); fb_u16(b, 24);
    fb_u16(b, 4);  fb_u16(b, 6); fb_u16(b, 8); fb_u16(b, 16);
    fb_align(b, 4);
    fb_tgt(b, A_FB_TGT_MSG);               /* root target = Message table */
    u32 t = b->len;
    fb_i32(b, (i32)(t - vt));             /* table soffset */
    fb_u16(b, 4);                         /* MetadataVersion V5 */
    fb_byte(b, header_type);
    fb_align(b, 4);                       /* rel 7 -> 8 */
    fb_fix(b, tgt_header);                 /* header uoffset @rel 8 */
    fb_align(b, 8);                       /* rel 12 -> 16 */
    fb_i64(b, body_len);
}

static int arr_type_code(AArrowType t){
    switch (t){
        case A_ARR_U64:
        case A_ARR_I64:  return 2;   /* Int */
        case A_ARR_F64:  return 3;   /* FloatingPoint */
        default:         return 5;   /* Utf8 */
    }
}

static int fb_schema_build(const AArrowSchema* s, u8* scratch, u32* fb_len){
    AFb b = { scratch, 0, 0, {0}, {0}, 0, {0} };
    fb_message_head(&b, 1 /* Schema */, 0, A_FB_TGT_SCH);

    /* Schema table: slots [endianness@4, fields@8], size 12,
     * vtable [8][12][4][8] */
    fb_align(&b, 4);
    u32 svt = b.len;
    fb_u16(&b, 8); fb_u16(&b, 12); fb_u16(&b, 4); fb_u16(&b, 8);
    fb_align(&b, 4);
    fb_tgt(&b, A_FB_TGT_SCH);              /* header target = Schema table */
    u32 st = b.len;
    fb_i32(&b, (i32)(st - svt));
    fb_u16(&b, 0);                        /* endianness: Little */
    fb_align(&b, 4);                      /* rel 6 -> 8 */
    fb_fix(&b, A_FB_TGT_FVEC);            /* fields uoffset @rel 8 */

    /* fields vector of uoffsets (elements point forward to Field tables) */
    fb_align(&b, 4);
    fb_tgt(&b, A_FB_TGT_FVEC);
    fb_u32(&b, s->ncols);
    for (u32 i = 0; i < s->ncols; i++)
        fb_fix(&b, A_FB_TGT_COL + i * 4);

    /* Field tables: slots [name@4, nullable@8, type_type@9, type@12,
     * dictionary=0, children@16], size 20,
     * vtable [16][20][4][8][9][12][0][16] */
    for (u32 i = 0; i < s->ncols; i++){
        fb_align(&b, 4);
        u32 fvt = b.len;
        fb_u16(&b, 16); fb_u16(&b, 20);
        fb_u16(&b, 4);  fb_u16(&b, 8);  fb_u16(&b, 9);
        fb_u16(&b, 12); fb_u16(&b, 0);  fb_u16(&b, 16);
        fb_align(&b, 4);
        fb_tgt(&b, A_FB_TGT_COL + i * 4);
        u32 ft = b.len;
        fb_i32(&b, (i32)(ft - fvt));
        fb_fix(&b, A_FB_TGT_COL + i * 4 + 1);   /* name */
        fb_byte(&b, 0);                        /* nullable */
        fb_byte(&b, (u8)arr_type_code(s->types[i]));
        fb_align(&b, 4);                       /* rel 10 -> 12 */
        fb_fix(&b, A_FB_TGT_COL + i * 4 + 2);   /* type */
        fb_fix(&b, A_FB_TGT_COL + i * 4 + 3);   /* children */
    }

    /* leaves: children vectors, name strings, type tables */
    for (u32 i = 0; i < s->ncols; i++){
        fb_align(&b, 4);
        fb_tgt(&b, A_FB_TGT_COL + i * 4 + 3);
        fb_u32(&b, 0);                          /* children = [] */

        u32 nl = (u32)strlen(s->names[i]);
        fb_align(&b, 4);
        fb_tgt(&b, A_FB_TGT_COL + i * 4 + 1);
        fb_u32(&b, nl);
        fb_raw(&b, s->names[i], nl);
        fb_byte(&b, 0);                         /* flatbuffers NUL */

        switch (s->types[i]){
            case A_ARR_U64:
            case A_ARR_I64: {
                /* Int table: [bitWidth@4 i32, is_signed@8 u8], size 12,
                 * vtable [8][12][4][8] */
                fb_align(&b, 4);
                u32 ivt = b.len;
                fb_u16(&b, 8); fb_u16(&b, 12); fb_u16(&b, 4); fb_u16(&b, 8);
                fb_align(&b, 4);
                fb_tgt(&b, A_FB_TGT_COL + i * 4 + 2);
                u32 it = b.len;
                fb_i32(&b, (i32)(it - ivt));
                fb_u32(&b, 64);
                fb_byte(&b, s->types[i] == A_ARR_I64 ? 1 : 0);
                fb_align(&b, 4);
                break;
            }
            case A_ARR_F64: {
                /* FloatingPoint: [precision@4 i16], size 8,
                 * vtable [6][8][4]; precision DOUBLE = 2 */
                fb_align(&b, 4);
                u32 vvt = b.len;
                fb_u16(&b, 6); fb_u16(&b, 8); fb_u16(&b, 4);
                fb_align(&b, 4);
                fb_tgt(&b, A_FB_TGT_COL + i * 4 + 2);
                u32 vt2 = b.len;
                fb_i32(&b, (i32)(vt2 - vvt));
                fb_u16(&b, 2);
                fb_align(&b, 4);
                break;
            }
            default: {
                /* Utf8: empty table, vtable [4][4] */
                fb_align(&b, 4);
                u32 uvt = b.len;
                fb_u16(&b, 4); fb_u16(&b, 4);
                fb_align(&b, 4);
                fb_tgt(&b, A_FB_TGT_COL + i * 4 + 2);
                u32 ut = b.len;
                fb_i32(&b, (i32)(ut - uvt));
                break;
            }
        }
    }

    fb_resolve(&b);
    *fb_len = b.len;
    return b.oom ? A_ERR_TOOBIG : A_OK;
}

/* ---- record batch layout (body buffers per the 64-byte padding rule) ---- */
typedef struct AArrBuf { u64 off; u64 len; } AArrBuf;

static u64 arr_align64(u64 x){ return (x + 63) & ~(u64)63; }

/* Computes the buffer list + body length. nbufs <= 3 * ncols. */
static int arr_batch_layout(const AArrowBatch* b, AArrBuf* bufs, u32* nbufs,
                            u64* body_len){
    u32 nb = 0;
    u64 cur = 0;
    for (u32 c = 0; c < b->sch->ncols; c++){
        bufs[nb].off = cur; bufs[nb].len = 0; nb++;      /* validity */
        if (b->sch->types[c] == A_ARR_UTF8){
            u64 o = arr_align64(cur);
            bufs[nb].off = o; bufs[nb].len = (u64)(b->rows + 1) * 4; nb++;
            cur = o + bufs[nb - 1].len;
            u64 vd = arr_align64(cur);
            bufs[nb].off = vd; bufs[nb].len = b->vals_len[c]; nb++;
            cur = vd + b->vals_len[c];
        } else {
            u64 d = arr_align64(cur);
            bufs[nb].off = d; bufs[nb].len = (u64)b->rows * 8; nb++;
            cur = d + bufs[nb - 1].len;
        }
    }
    *nbufs = nb;
    *body_len = arr_align64(cur);
    return A_OK;
}

static int fb_batch_build(const AArrowBatch* b, const AArrBuf* bufs,
                          u32 nbufs, u64 body_len, u8* scratch, u32* fb_len){
    AFb bb = { scratch, 0, 0, {0}, {0}, 0, {0} };
    fb_message_head(&bb, 3 /* RecordBatch */, (i64)body_len, A_FB_TGT_RB);

    /* RecordBatch table: slots [length@8, nodes@16, buffers@20], size 24,
     * vtable [10][24][8][16][20]. Table start is 8-aligned (i64 at rel 8). */
    fb_align(&bb, 4);
    u32 rvt = bb.len;
    fb_u16(&bb, 10); fb_u16(&bb, 24);
    fb_u16(&bb, 8);  fb_u16(&bb, 16); fb_u16(&bb, 20);
    fb_align(&bb, 8);
    fb_tgt(&bb, A_FB_TGT_RB);
    u32 rt = bb.len;
    fb_i32(&bb, (i32)(rt - rvt));
    fb_align(&bb, 8);                       /* rel 4 -> 8 */
    fb_i64(&bb, (i64)b->rows);
    fb_fix(&bb, A_FB_TGT_NODES);            /* rel 16 */
    fb_fix(&bb, A_FB_TGT_BUFS);             /* rel 20 */

    /* nodes: vector of FieldNode structs {length i64, null_count i64} */
    fb_align_vec(&bb, 8);
    fb_tgt(&bb, A_FB_TGT_NODES);
    fb_u32(&bb, b->sch->ncols);
    for (u32 c = 0; c < b->sch->ncols; c++){
        fb_i64(&bb, (i64)b->rows);
        fb_i64(&bb, 0);
    }
    /* buffers: vector of Buffer structs {offset i64, length i64} */
    fb_align_vec(&bb, 8);
    fb_tgt(&bb, A_FB_TGT_BUFS);
    fb_u32(&bb, nbufs);
    for (u32 i = 0; i < nbufs; i++){
        fb_i64(&bb, (i64)bufs[i].off);
        fb_i64(&bb, (i64)bufs[i].len);
    }

    fb_resolve(&bb);
    *fb_len = bb.len;
    return bb.oom ? A_ERR_TOOBIG : A_OK;
}

/* ============================ IPC writers ================================ */

u32 a_arrow_ipc_schema(const AArrowSchema* s, u8* buf, u32 cap){
    if (!s || s->ncols == 0 || s->ncols > A_ARR_MAX_COLS)
        return (u32)A_ERR_CORRUPT;
    u8 scratch[A_ARR_FB_SCRATCH];
    u32 fb_len = 0;
    if (fb_schema_build(s, scratch, &fb_len) != A_OK) return (u32)A_ERR_TOOBIG;
    u32 meta = (fb_len + 7u) & ~7u;
    u32 total = 8 + meta;
    if (!buf || cap == 0) return total;         /* sizing mode */
    if (cap < total) return (u32)A_ERR_TOOBIG;
    memset(buf, 0, total);
    a_put_le32(buf, 0xFFFFFFFFu);
    a_put_le32(buf + 4, meta);
    memcpy(buf + 8, scratch, fb_len);
    return total;
}

u32 a_arrow_ipc_batch(const AArrowBatch* b, u8* buf, u32 cap){
    if (!b || !b->sch || b->sch->ncols == 0) return (u32)A_ERR_CORRUPT;
    for (u32 c = 0; c < b->sch->ncols; c++)
        if (!b->filled[c]) return (u32)A_ERR_CORRUPT;   /* unfilled: loud */
    AArrBuf bufs[A_ARR_MAX_COLS * 3];
    u32 nbufs = 0;
    u64 body_len = 0;
    arr_batch_layout(b, bufs, &nbufs, &body_len);
    if (body_len > A_ARR_VALS_MAX) return (u32)A_ERR_TOOBIG;

    u8 scratch[A_ARR_FB_SCRATCH];
    u32 fb_len = 0;
    if (fb_batch_build(b, bufs, nbufs, body_len, scratch, &fb_len) != A_OK)
        return (u32)A_ERR_TOOBIG;
    u32 meta = (fb_len + 7u) & ~7u;
    u64 total64 = 8ull + meta + body_len;
    if (total64 > 0xFFFFFFF0ull) return (u32)A_ERR_TOOBIG;
    u32 total = (u32)total64;
    if (!buf || cap == 0) return total;         /* sizing mode */
    if ((u64)cap < total64) return (u32)A_ERR_TOOBIG;

    memset(buf, 0, total);
    a_put_le32(buf, 0xFFFFFFFFu);
    a_put_le32(buf + 4, meta);
    memcpy(buf + 8, scratch, fb_len);
    u8* body = buf + 8 + meta;
    u32 nb = 0;
    for (u32 c = 0; c < b->sch->ncols; c++){
        nb++;                                   /* skip the validity buffer */
        if (b->sch->types[c] == A_ARR_UTF8){
            memcpy(body + bufs[nb].off, b->offs[c], (size_t)(b->rows + 1) * 4);
            nb++;
            if (b->vals_len[c])
                memcpy(body + bufs[nb].off, b->vals[c], b->vals_len[c]);
            nb++;
        } else {
            if (b->rows)
                memcpy(body + bufs[nb].off, b->num[c], (size_t)b->rows * 8);
            nb++;
        }
    }
    return total;
}

u32 a_arrow_ipc_eos(u8* buf, u32 cap){
    if (!buf || cap == 0) return 8;
    if (cap < 8) return (u32)A_ERR_TOOBIG;
    a_put_le32(buf, 0xFFFFFFFFu);
    a_put_le32(buf + 4, 0);
    return 8;
}

/* ==================== C Data Interface export (wave 4) =================== */

static void arr_schema_child_release(struct ArrowSchema* c){
    if (!c) return;
    free((void*)c->name);
    c->format = NULL;
    c->name = NULL;
    c->children = NULL;
    c->release = NULL;
    c->private_data = NULL;
}

static void arr_schema_parent_release(struct ArrowSchema* s){
    if (!s) return;
    if (s->children){
        for (int64_t i = 0; i < s->n_children; i++){
            struct ArrowSchema* c = s->children[i];
            if (c){
                if (c->release) c->release(c);
                free(c);
            }
        }
        free(s->children);
    }
    s->children = NULL;
    s->n_children = 0;
    s->release = NULL;
}

static const char* arr_fmt_of(AArrowType t){
    switch (t){
        case A_ARR_U64:  return A_ARR_FMT_U64;
        case A_ARR_I64:  return A_ARR_FMT_I64;
        case A_ARR_F64:  return A_ARR_FMT_F64;
        default:         return A_ARR_FMT_UTF8;
    }
}

/* stream convention: the exported schema is a struct-typed ArrowSchema
 * ("+s") with one child schema per column. Owned copies; release frees. */
int a_arrow_schema_export(const AArrowSchema* s, struct ArrowSchema* out){
    if (!s || !out || s->ncols == 0 || s->ncols > A_ARR_MAX_COLS)
        return A_ERR_IO;
    memset(out, 0, sizeof *out);
    struct ArrowSchema** kids =
        (struct ArrowSchema**)calloc(s->ncols, sizeof(struct ArrowSchema*));
    if (!kids) return A_ERR_NOMEM;
    for (u32 i = 0; i < s->ncols; i++){
        struct ArrowSchema* c = (struct ArrowSchema*)calloc(1, sizeof *c);
        if (!c){ goto oom; }
        kids[i] = c;
        char* nm = (char*)malloc(strlen(s->names[i]) + 1);
        if (!nm){ free(c); kids[i] = NULL; goto oom; }
        strcpy(nm, s->names[i]);
        c->format = arr_fmt_of(s->types[i]);
        c->name = nm;
        c->metadata = NULL;
        c->flags = 0;                     /* non-nullable wave-3 columns */
        c->n_children = 0;
        c->children = NULL;
        c->dictionary = NULL;
        c->release = arr_schema_child_release;
        c->private_data = NULL;
    }
    out->format = A_ARR_FMT_STRUCT;
    out->name = NULL;
    out->metadata = NULL;
    out->flags = 0;
    out->n_children = (int64_t)s->ncols;
    out->children = kids;
    out->dictionary = NULL;
    out->release = arr_schema_parent_release;
    out->private_data = NULL;
    return A_OK;
oom:
    for (u32 i = 0; i < s->ncols; i++){
        struct ArrowSchema* c = kids[i];
        if (c){ if (c->release) c->release(c); free(c); }
    }
    free(kids);
    return A_ERR_NOMEM;
}

typedef struct AArrOwner { void* p[2]; } AArrOwner;

static void arr_array_child_release(struct ArrowArray* a){
    if (!a) return;
    if (a->buffers){
        for (int64_t i = 1; i < a->n_buffers; i++)
            free((void*)a->buffers[i]);
        free((void*)a->buffers);
    }
    AArrOwner* o = (AArrOwner*)a->private_data;
    if (o) free(o);
    a->buffers = NULL;
    a->private_data = NULL;
    a->children = NULL;
    a->n_buffers = 0;
    a->release = NULL;
}

static void arr_array_parent_release(struct ArrowArray* a){
    if (!a) return;
    if (a->buffers) free((void*)a->buffers);
    if (a->children){
        for (int64_t i = 0; i < a->n_children; i++){
            struct ArrowArray* c = a->children[i];
            if (c){
                if (c->release) c->release(c);
                free(c);
            }
        }
        free(a->children);
    }
    a->buffers = NULL;
    a->children = NULL;
    a->n_children = 0;
    a->release = NULL;
}

static int arr_export_col(const AArrowBatch* b, u32 c, struct ArrowArray* out){
    memset(out, 0, sizeof *out);
    AArrOwner* o = (AArrOwner*)calloc(1, sizeof *o);
    if (!o) return A_ERR_NOMEM;
    const void** bufs = NULL;
    int nbuf = (b->sch->types[c] == A_ARR_UTF8) ? 3 : 2;
    bufs = (const void**)calloc((size_t)nbuf, sizeof(void*));
    if (!bufs){ free(o); return A_ERR_NOMEM; }
    bufs[0] = NULL;                                    /* validity */
    if (nbuf == 2){
        size_t nb = (size_t)b->rows * 8;
        u64* data = (u64*)malloc(nb ? nb : 1);
        if (!data){ free(bufs); free(o); return A_ERR_NOMEM; }
        if (b->rows) memcpy(data, b->num[c], (size_t)b->rows * 8);
        o->p[0] = data;
        bufs[1] = data;
    } else {
        u32* offs = (u32*)malloc((size_t)(b->rows + 1) * 4);
        u8* vals = (u8*)malloc(b->vals_len[c] ? b->vals_len[c] : 1);
        if (!offs || !vals){
            free(offs); free(vals); free(bufs); free(o);
            return A_ERR_NOMEM;
        }
        memcpy(offs, b->offs[c], (size_t)(b->rows + 1) * 4);
        if (b->vals_len[c]) memcpy(vals, b->vals[c], b->vals_len[c]);
        o->p[0] = offs;
        o->p[1] = vals;
        bufs[1] = offs;
        bufs[2] = vals;
    }
    out->length = (int64_t)b->rows;
    out->null_count = 0;
    out->offset = 0;
    out->n_buffers = nbuf;
    out->buffers = bufs;
    out->n_children = 0;
    out->children = NULL;
    out->dictionary = NULL;
    out->release = arr_array_child_release;
    out->private_data = o;
    return A_OK;
}

/* record batch as one struct array: [validity] + one child per column */
int a_arrow_batch_export(const AArrowBatch* b, struct ArrowArray* out){
    if (!b || !b->sch || !out || b->sch->ncols == 0) return A_ERR_IO;
    for (u32 c = 0; c < b->sch->ncols; c++)
        if (!b->filled[c]) return A_ERR_CORRUPT;
    memset(out, 0, sizeof *out);
    const void** bufs = (const void**)calloc(1, sizeof(void*));
    struct ArrowArray** kids =
        (struct ArrowArray**)calloc(b->sch->ncols, sizeof(struct ArrowArray*));
    if (!bufs || !kids){
        free((void*)bufs); free(kids);
        return A_ERR_NOMEM;
    }
    bufs[0] = NULL;                       /* struct validity */
    for (u32 c = 0; c < b->sch->ncols; c++){
        struct ArrowArray* k = (struct ArrowArray*)calloc(1, sizeof *k);
        if (!k){ goto oom; }
        kids[c] = k;
        if (arr_export_col(b, c, k) != A_OK){ kids[c] = NULL; free(k); goto oom; }
    }
    out->length = (int64_t)b->rows;
    out->null_count = 0;
    out->offset = 0;
    out->n_buffers = 1;
    out->buffers = bufs;
    out->n_children = (int64_t)b->sch->ncols;
    out->children = kids;
    out->dictionary = NULL;
    out->release = arr_array_parent_release;
    out->private_data = NULL;
    return A_OK;
oom:
    for (u32 c = 0; c < b->sch->ncols; c++){
        struct ArrowArray* k = kids[c];
        if (k){ if (k->release) k->release(k); free(k); }
    }
    free(kids);
    free((void*)bufs);
    return A_ERR_NOMEM;
}

/* ==================== Flight-style server (see header) =================== */

#define A_ARR_TKT_MAX    4096
#define A_ARR_STREAM_MAX (8u << 20)
#define A_ARR_MAX_SESS   16
#define A_ARR_OUT_FLUSH  (16u << 10)

enum { ARR_ST_TICKET = 0, ARR_ST_DRAIN, ARR_ST_DONE };

typedef struct AArrowSession {
    int   fd;
    int   state;
    int   dead;
    u8    in[4 + A_ARR_TKT_MAX];   /* length prefix + ticket bytes */
    u32   in_n;
    u8*   out;
    u32   out_n, out_cap;
} AArrowSession;

struct AArrowServer {
    AEnv* env;
    int   lfd;
    AArrowQueryFn query;
    void* qctx;
    AArrowSession sess[A_ARR_MAX_SESS];
    u32   nsess;
};

static u64 arr_mono_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

/* growable output queue (pgwire sess_out idiom, bounded by STREAM_MAX) */
static int sess_out(AArrowSession* q, const void* d, u32 n){
    if (q->dead) return A_ERR_CLOSED;
    if (n > A_ARR_STREAM_MAX || (u64)q->out_n + n > A_ARR_STREAM_MAX)
        return A_ERR_TOOBIG;
    if (q->out_n + n > q->out_cap){
        u32 nc = q->out_cap ? q->out_cap : 4096;
        while (nc < q->out_n + n) nc *= 2;
        u8* nb = (u8*)realloc(q->out, nc);
        if (!nb) return A_ERR_NOMEM;
        q->out = nb;
        q->out_cap = nc;
    }
    memcpy(q->out + q->out_n, d, n);
    q->out_n += n;
    return A_OK;
}

static int sess_frame(AArrowSession* q, const void* d, u32 n){
    u8 hdr[4];
    a_put_le32(hdr, n);
    int rc = sess_out(q, hdr, 4);
    if (rc != A_OK) return rc;
    return n ? sess_out(q, d, n) : A_OK;
}

static int sess_status(AArrowSession* q, i32 code){
    u8 p[4];
    a_put_le32(p, (u32)code);
    return sess_frame(q, p, 4);
}

/* staging buffer while the query callback delivers batches */
typedef struct AArrStg { u8* p; u32 len, cap; int oom; } AArrStg;

static int stg_put(AArrStg* t, const void* d, u32 n){
    if (t->oom) return A_ERR_TOOBIG;
    if ((u64)t->len + n > A_ARR_STREAM_MAX){ t->oom = 1; return A_ERR_TOOBIG; }
    if (t->len + n > t->cap){
        u32 nc = t->cap ? t->cap : 8192;
        while (nc < t->len + n) nc *= 2;
        u8* nb = (u8*)realloc(t->p, nc);
        if (!nb){ t->oom = 1; return A_ERR_NOMEM; }
        t->p = nb;
        t->cap = nc;
    }
    memcpy(t->p + t->len, d, n);
    t->len += n;
    return A_OK;
}

/* the query fn's batch_fn: serializes each batch message as a FRAMED
 * chunk into the staging buffer. The frozen callback signature carries
 * only one void* (the query ctx), so the staging pointer rides in a
 * file-static for the duration of the query call — http.c's g_cur_*
 * precedent; the server is single-threaded. The first batch's schema is
 * latched so the response assembly can verify the contract (*schema_out
 * set, and every batch built against it). */
static AArrStg* g_arr_stg;
static const AArrowSchema* g_arr_first_sch;
static u32 g_arr_nbatches;

static int arr_srv_batch_fn(void* ctx, const AArrowBatch* bt){
    (void)ctx;
    if (!g_arr_stg || !bt->sch) return 1;
    if (g_arr_nbatches == 0) g_arr_first_sch = bt->sch;
    else if (bt->sch != g_arr_first_sch) return 1;
    u32 need = a_arrow_ipc_batch(bt, NULL, 0);
    if (need == (u32)A_ERR_CORRUPT || need == (u32)A_ERR_TOOBIG) return 1;
    u8* msg = (u8*)malloc(need);
    if (!msg) return 1;
    u32 n = a_arrow_ipc_batch(bt, msg, need);
    if (n != need){ free(msg); return 1; }
    u8 hdr[4];
    a_put_le32(hdr, n);
    int rc = stg_put(g_arr_stg, hdr, 4);
    if (rc == A_OK) rc = stg_put(g_arr_stg, msg, n);
    free(msg);
    if (rc != A_OK) return 1;
    g_arr_nbatches++;
    return 0;
}

/* run one ticket: assemble the framed response into q->out:
 * success  = [schema frame][staged batch frames][eos frame][status 0]
 * failure  = [status frame with the negative code] (bare, documented) */
static int sess_run_query(AArrowServer* s, AArrowSession* q,
                          const u8* tkt, u32 tlen){
    AArrStg stg = { NULL, 0, 0, 0 };
    const AArrowSchema* sch = NULL;
    g_arr_stg = &stg;
    g_arr_first_sch = NULL;
    g_arr_nbatches = 0;
    int rc = s->query(s->qctx, (const char*)tkt, tlen, &sch,
                      arr_srv_batch_fn);
    g_arr_stg = NULL;
    u32 nb = g_arr_nbatches;
    const AArrowSchema* bsch = g_arr_first_sch;
    g_arr_first_sch = NULL;
    g_arr_nbatches = 0;

    /* contract: schema delivered, and identical to the batches' schema */
    if (rc != A_OK || !sch || (nb && sch != bsch) || stg.oom){
        free(stg.p);
        i32 code = (rc != A_OK) ? (i32)rc : (i32)A_ERR_CORRUPT;
        return sess_status(q, code);
    }

    u32 sneed = a_arrow_ipc_schema(sch, NULL, 0);
    if (sneed == (u32)A_ERR_CORRUPT || sneed == (u32)A_ERR_TOOBIG){
        free(stg.p);
        return sess_status(q, A_ERR_CORRUPT);
    }
    u8* smsg = (u8*)malloc(sneed);
    if (!smsg){ free(stg.p); return sess_status(q, A_ERR_NOMEM); }
    u32 sn = a_arrow_ipc_schema(sch, smsg, sneed);
    if (sn != sneed){
        free(smsg); free(stg.p);
        return sess_status(q, A_ERR_CORRUPT);
    }

    int rc2 = sess_frame(q, smsg, sn);
    free(smsg);
    if (rc2 == A_OK && stg.len)
        rc2 = sess_out(q, stg.p, stg.len);   /* already framed batches */
    free(stg.p);
    if (rc2 != A_OK) return rc2;
    u8 eos[8];
    if (a_arrow_ipc_eos(eos, sizeof eos) != 8) return A_ERR_CORRUPT;
    rc2 = sess_frame(q, eos, 8);
    if (rc2 != A_OK) return rc2;
    return sess_status(q, 0);
}

/* ticket read + one-shot query: exactly one ticket per connection (the
 * wire contract); over-long tickets answer a bare status and drain. */
static void sess_pump(AArrowServer* s, AArrowSession* q){
    if (q->dead || q->state != ARR_ST_TICKET) return;
    u8 rbuf[4096];
    for (int iter = 0; iter < 16 && !q->dead; iter++){
        struct pollfd pf = { q->fd, POLLIN | POLLHUP, 0 };
        if (poll(&pf, 1, 0) <= 0) return;
        int r = s->env->tcp_read(s->env, q->fd, rbuf, sizeof rbuf);
        if (r == 0){ q->dead = 1; return; }
        if (r < 0){
            struct pollfd p2 = { q->fd, POLLIN | POLLERR | POLLHUP, 0 };
            poll(&p2, 1, 0);
            if (p2.revents & (POLLERR | POLLHUP | POLLNVAL)) q->dead = 1;
            return;
        }
        u32 take = (u32)r;
        if (q->in_n + take > sizeof q->in){ q->dead = 1; return; }
        memcpy(q->in + q->in_n, rbuf, take);
        q->in_n += take;
        if (q->in_n < 4) continue;
        u32 tlen = a_get_le32(q->in);
        if (tlen > A_ARR_TKT_MAX){
            sess_status(q, A_ERR_TOOBIG);
            q->state = ARR_ST_DRAIN;
            return;
        }
        if (q->in_n < 4 + tlen) continue;
        int rc = sess_run_query(s, q, q->in + 4, tlen);
        if (rc < 0) q->dead = 1;
        else q->state = ARR_ST_DRAIN;
        return;
    }
}

/* v2.1.2 (bug-hunt net-query-29): chunked flush. env_tcp_write is
 * all-or-nothing by contract (a partial send loses the count), and this
 * loop used to hand the WHOLE backlog — up to A_ARR_STREAM_MAX of staged
 * schema+batches+EOS — to one send() on a nonblocking fd; any stream
 * bigger than the socket buffer short-wrote, came back A_ERR_IO, and
 * arr_sweep killed the session mid-response. Chunk like pgwire: never
 * offer more than the kernel can take (SO_SNDBUF - SIOCOUTQ - margin),
 * memmove the remainder, retry while writable. */
static u32 arr_snd_free(int fd){
    int sb = 0;
    socklen_t sl = sizeof sb;
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, &sl) != 0 || sb <= 0)
        return 4096;
    int q = 0;
    if (ioctl(fd, TIOCOUTQ, &q) != 0 || q < 0)
        return 4096;
    if (q + 64 >= sb) return 0;
    return (u32)(sb - q - 64);
}

static int sess_flush(AArrowServer* s, AArrowSession* q){
    while (q->out_n){
        struct pollfd pf = { q->fd, POLLOUT, 0 };
        int pr = poll(&pf, 1, 0);
        if (pr < 0) return A_ERR_IO;
        if (pr == 0) return A_OK;             /* not writable: keep backlog */
        if (pf.revents & (POLLERR | POLLNVAL | POLLHUP)) return A_ERR_IO;
        if (!(pf.revents & POLLOUT)) return A_OK;
        u32 chunk = q->out_n;
        u32 freeb = arr_snd_free(q->fd);
        if (freeb == 0) return A_OK;          /* full: retry next sweep */
        if (chunk > freeb) chunk = freeb;
        if (s->env->tcp_write(s->env, q->fd, q->out, chunk) != A_OK){
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return A_OK;                   /* raced full: keep backlog */
            return A_ERR_IO;
        }
        if (chunk < q->out_n)
            memmove(q->out, q->out + chunk, q->out_n - chunk);
        q->out_n -= chunk;
    }
    return A_OK;
}

static void sess_drop(AArrowServer* s, u32 idx){
    AArrowSession* q = &s->sess[idx];
    if (q->fd >= 0) s->env->tcp_close(s->env, q->fd);
    free(q->out);
    *q = s->sess[s->nsess - 1];
    s->nsess--;
}

static int arr_sweep(AArrowServer* s, int timeout_ms){
    struct pollfd pf[1 + A_ARR_MAX_SESS];
    u32 n = 0;
    pf[n].fd = s->lfd;
    pf[n].events = POLLIN;
    pf[n].revents = 0;
    n++;
    for (u32 i = 0; i < s->nsess; i++){
        pf[n].fd = s->sess[i].fd;
        pf[n].events = POLLIN | POLLHUP | (s->sess[i].out_n ? POLLOUT : 0);
        pf[n].revents = 0;
        n++;
    }
    int pr = poll(pf, (nfds_t)n, timeout_ms);
    if (pr < 0) return A_OK;              /* EINTR: next sweep retries */
    if (pr == 0) return A_OK;
    /* v2.1.2 (bug-hunt net-query-30): only the sessions polled above
     * have valid pf[] entries; the accept below appends beyond them. */
    u32 n_poll = n;

    if (pf[0].revents & POLLIN){
        /* accept ONE connection per readable event: the env listener fd
         * is blocking (pgwire's a_pgwire_serve idiom; http.c instead puts its
         * fds in O_NONBLOCK) — a for(;;) accept loop would block forever
         * on the second accept once the backlog is drained */
        int fd = s->env->tcp_accept(s->env, s->lfd);
        if (fd >= 0){
            if (s->nsess >= A_ARR_MAX_SESS){
                s->env->tcp_close(s->env, fd);
            } else {
                /* 0.0.2 β-2 (item 36's Arrow amendment, G-2): the
                 * columnar export's send sizing — big IPC bodies
                 * (500-page batches ~1.5MB) stall against the default
                 * ~208KB sndbuf (one flush quantum per poll wake);
                 * 1MB buffers let the flush stream. Additive, session-
                 * local, the wire format untouched. */
                int sb = 1 << 20;
                setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
                AArrowSession* q = &s->sess[s->nsess++];
                memset(q, 0, sizeof *q);
                q->fd = fd;
                q->state = ARR_ST_TICKET;
            }
        }
    }
    for (u32 i = 0; i < s->nsess && i + 1 < n_poll; i++){
        if (!s->sess[i].dead && (pf[i + 1].revents & (POLLIN | POLLHUP)))
            sess_pump(s, &s->sess[i]);
    }
    /* v2.1.2 (bug-hunt net-query-30): the old guard reduced to
     * `q->out_n` (a tautology that left the POLLOUT test dead code);
     * responses queued mid-sweep flush on the NEXT sweep, when their fd
     * has a polled revents entry. */
    for (u32 i = 0; i < s->nsess && i + 1 < n_poll; i++){
        AArrowSession* q = &s->sess[i];
        if (q->out_n && (pf[i + 1].revents & (POLLOUT | POLLERR | POLLHUP)))
            if (sess_flush(s, q) != A_OK) q->dead = 1;
    }
    for (u32 i = s->nsess; i > 0; i--){
        AArrowSession* q = &s->sess[i - 1];
        if (q->dead || (q->state != ARR_ST_TICKET && q->out_n == 0))
            sess_drop(s, i - 1);
    }
    return A_OK;
}

AArrowServer* a_arrow_serve(AEnv* env, u16 port, AArrowQueryFn query,
                           void* ctx){
    if (!env || !env->tcp_listen || !query) return NULL;
    int lfd = env->tcp_listen(env, port);
    if (lfd < 0) return NULL;
    AArrowServer* s = (AArrowServer*)calloc(1, sizeof *s);
    if (!s){ env->tcp_close(env, lfd); return NULL; }
    s->env = env;
    s->lfd = lfd;
    s->query = query;
    s->qctx = ctx;
    return s;
}

void a_arrow_server_free(AArrowServer* s){
    if (!s) return;
    for (u32 i = 0; i < s->nsess; i++){
        if (s->sess[i].fd >= 0) s->env->tcp_close(s->env, s->sess[i].fd);
        free(s->sess[i].out);
    }
    s->env->tcp_close(s->env, s->lfd);
    free(s);
}

/* The embedder's pump loop: bounded sweep slices (<= 25 ms) until the
 * deadline — the same cooperative shape as http.c's a_http_pump, so the
 * daemon interleaves every front door fairly. */
int a_arrow_pump(AArrowServer* s, u64 deadline_us){
    if (!s || s->lfd < 0) return A_ERR_IO;
    u64 t0 = arr_mono_us();
    for (;;){
        if (deadline_us){
            u64 el = arr_mono_us() - t0;
            if (el >= deadline_us) return A_OK;
            u64 slice = deadline_us - el;
            if (slice > 25000ull) slice = 25000ull;
            int ms = (int)((slice + 999) / 1000);
            int rc = arr_sweep(s, ms);
            if (rc != A_OK) return rc;
        } else {
            int rc = arr_sweep(s, 100);
            if (rc != A_OK) return rc;
        }
    }
}

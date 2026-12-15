/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_QLANG_H
#define A_QLANG_H
#include "alecto.h"

/* AlectoQL:
 *   SELECT SUM(v), COUNT(*) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)
 *   SELECT MIN(v), MAX(v), AVG(v) WHERE k >= 50 AND v < 9000
 *   SELECT * WHERE k == 42 LIMIT 10
 *   SELECT SUM(v) WHERE ... AS OF 77        (time travel)
 * Semantics: all arithmetic is unsigned 64-bit, wrapping; x/0 and x%0 = 0;
 * predicates evaluate per row (k,v); aggregations over matched rows. */

typedef enum { EX_NUM, EX_COL, EX_BIN, EX_NOT, EX_NEG, EX_BETWEEN } AExprType;
typedef enum {
    OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD,
    OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE,
    OP_AND, OP_OR
} AOpcode;
typedef enum { COL_K = 0, COL_V = 1 } ACol;

typedef struct AExpr {
    u8 type; u8 op; u8 col;
    struct AExpr *l, *r, *mid;    /* mid = BETWEEN upper */
    u64 num;
} AExpr;

typedef enum { AGG_SUM, AGG_COUNT, AGG_MIN, AGG_MAX, AGG_AVG } AAggKind;
typedef struct { u8 kind; u8 col; } AAggSel;

typedef struct AQuery {
    AExpr* where;                 /* NULL => match all */
    AAggSel aggs[8];
    u8  aggs_n;
    /* alpha-query-07: the row cap, now honored by the interpreter and
     * refused by the compiled kernels (they have no limit plumbing and
     * never tax the hot loop for it — a capped query compiles nowhere
     * and the caller falls back to a_interp_run). 0 = UNCAPPED (the
     * hand-built-query convention: a memset(0) AQuery scans everything,
     * as it always has); the parser writes A_U64_MAX when no LIMIT
     * clause is present and never produces 0. */
    u64 limit;                    /* SELECT * row cap (A_U64_MAX = none) */
    int star;
    u64 asof_tx; int has_asof;
} AQuery;

/* parse: returns 0 and fills *q, or returns error and sets errbuf */
int  a_qlang_parse(const char* text, AQuery* q, char* errbuf, size_t errlen);
void a_qlang_free(AQuery* q);
const char* a_qlang_err(int rc);

/* conservative key-range pruning from top-level k conjuncts.
 * returns 1 if any bound derived (lo/hi always valid as full range default) */
int  a_query_range(const AQuery* q, u64* lo, u64* hi);
void a_query_defaults(AQuery* q);

/* aggregate output */
typedef struct AQOut {
    u64 agg[8];
    u64 nmatch;
    /* SELECT * capture: caller supplies buffers; executor appends up to cap */
    u64* star_k; u64* star_v; u64 star_cap;
} AQOut;
static inline void a_qout_init(AQOut* o){ memset(o,0,sizeof *o); }
/* AVG is exposed as its SUM; divide by nmatch for the mean */

/* combine per-leaf kernel outputs into a whole-query output:
 * SUM/COUNT/AVG add; MIN/MAX fold (0 = empty so far) */
static inline void a_qout_merge(AQOut* dst, const AQOut* src, const AQuery* q){
    for (u8 a=0;a<q->aggs_n;a++){
        u64 s = src->agg[a];
        switch (q->aggs[a].kind){
            case AGG_MIN:
                if (src->nmatch) dst->agg[a] = (dst->nmatch==0 || s < dst->agg[a]) ? s : dst->agg[a];
                break;
            case AGG_MAX:
                if (src->nmatch) dst->agg[a] = (dst->nmatch==0 || s > dst->agg[a]) ? s : dst->agg[a];
                break;
            default:
                dst->agg[a] += s;
                break;
        }
    }
    dst->nmatch += src->nmatch;
}
#endif


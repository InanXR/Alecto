/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* plan.c — v2.1 cost-based planner: lowers a frozen ASqlStmt (SELECT) to an
 * APlan tree. The v2.0 planner chose between btree range scans, v1-JIT full
 * scans, ACORN vector search and BMW FTS; v2.1 additionally lowers everything
 * v2.0 rejected that the frozen (k,v) row vocabulary can carry honestly:
 *
 *   - window functions  row_number()/rank()/dense_rank() OVER
 *                       (PARTITION BY e [ORDER BY e [ASC|DESC]])
 *                       -> P_SORT on (partition, order) + P_WINDOW streaming
 *                          rank pass (O(n) after the sort). The window value
 *                          REPLACES the row's v (the P_AGG projection rule
 *                          generalized: k stays the row key, v becomes the
 *                          window result).
 *   - CTEs              every WITH body materializes at execution time into
 *                       an in-memory AExecRow buffer (P_SCAN_TEMP, capped at
 *                       A_EXEC_SORT_MAX rows) and is referenced by name from
 *                       the main FROM and from JOIN sides. Each reference
 *                       re-executes the CTE subplan into a fresh buffer:
 *                       MVCC snapshots are immutable, so re-execution is
 *                       byte-identical to sharing one buffer, and the plan
 *                       tree stays a pure tree (no shared kids -> no double
 *                       free under a_plan_free).
 *   - multi-column GROUP BY (2..4 keys) -> P_AGG_HASH: open-addressing hash
 *                       aggregation keyed on the full group tuple (exact
 *                       compare on probe), capped at A_EXEC_AGG_MAX groups
 *                       (spill fails A_ERR_TOOBIG). The emitted row is
 *                       (group_id, agg) where group_id is a splitmix64 fold
 *                       of the tuple: individual group columns are not
 *                       recoverable from the frozen 2-u64 row, so HAVING /
 *                       ORDER BY may reference only the aggregate.
 *   - multi-way joins   left-deep plans ordered by greedy min-intermediate
 *                       (see plan_join_order below). P_JOIN_HASH for key
 *                       equality, P_JOIN_NL otherwise (v2.0 rule, kept).
 *                       ALPHA A6: the greedy's per-side estimates come
 *                       from the D1 stats when analyzed — the equi hash
 *                       join contributes min(cur, rows(build side)) and
 *                       the NL cross explodes by the side's rows, so
 *                       the SMALLER analyzed table orders first and
 *                       becomes the hash BUILD side at its join
 *                       position. The build itself stays
 *                       kids[1]-materialized (the executor's frozen
 *                       contract): choosing the build side by SWAPPING
 *                       the two tables would move the composite's
 *                       (outer key, inner value) semantics — the
 *                       planner's own carry law — so the smaller-build
 *                       choice rides the ORDER (which table joins
 *                       first), not a side swap. OUTER joins: the
 *                       (k,v) model has no NULL rows; LEFT fills the
 *                       missing inner value with 0 and hash-joins like
 *                       INNER (documented semantics) — the A6 scope
 *                       added hash INNER only; the pre-existing
 *                       LEFT/SEMI/ANTI hash paths are v2.1 behavior,
 *                       differentially gated, not regressed. The
 *                       PARALLEL executor's contract: joins run serial
 *                       (shape_ok's chain is scan->filter->project->
 *                       agg; a join above the chain takes a_exec_run).
 *   - EXISTS / NOT EXISTS / IN (SELECT ...) — the parser desugars these into
 *                       synthetic CTEs + SEMI/ANTI joins (sql.c); the
 *                       planner lowers the semi form to P_JOIN_SEMI
 *                       (existence check only — no inner rows emitted).
 *   - LIKE [ESCAPE]     plain LIKE rides the scan cond and executes in the
 *                       Wave-2C expanded JIT kernels (a_jit_compile_sql in
 *                       exec.c; interpreted ev() mirrors them bit-for-bit
 *                       over the 8 LE value bytes). ESCAPE'd LIKEs have no
 *                       JIT spelling (like_compile has no escape notion), so
 *                       the planner routes them through an interpreted
 *                       P_FILTER above the scan — never into a kernel.
 *
 * ======================= physical row layout (wave-2D owned) =============
 * Rows are (u64,u64): logical key column + one logical value column. The
 * table_id is folded into the physical key through a_catalog_fold_key:
 *
 *   band(t)       = a_catalog_fold_key(t, NULL, 0) masked to its top 24 bits
 *   phys_key(t,k) = band(t) | k          (logical keys are 40-bit: k < 2^40)
 *   phys_val      = the value column
 *
 * The band is the top 24 key bits, so a table's rows live in one contiguous
 * physical range [band, band + 2^40) ordered by logical key — that is what
 * makes P_SCAN_BTREE range pushdown and ordered P_SCAN_JIT band scans
 * possible at all. Two tables whose folds share a top-24-bit prefix would
 * alias; the planner detects that loudly (A_ERR_TOOBIG) by checking the
 * resolved table's band against every other catalog table (O(n_tables),
 * the same order as the v1 catalog's own name lookup). Wave-3 re-bands
 * the catalog with explicit band allocation.
 *
 * Logical keys >= 2^40 make a conjunct's range empty (the planner emits
 * the empty physical range [1, 0] — scans then yield nothing, which is
 * exactly right since no row can carry such a key).
 *
 * ======================= plan node payload conventions ===================
 * The frozen struct has no per-kind unions, so non-generic fields are
 * re-purposed per kind:
 *   P_SCAN_BTREE / P_SCAN_JIT : table_id; lo/hi = PHYSICAL key range;
 *                               cond = residual resolved filter (may be
 *                               NULL); rls[] = injected policies.
 *   P_SCAN_TEMP               : kids[0] = the CTE subplan (materialized at
 *                               execution into an AExecRow buffer, cap
 *                               A_EXEC_SORT_MAX); table_id = the CTE index
 *                               (EXPLAIN only); cond = residual filter over
 *                               the buffered rows.
 *   P_SCAN_INDEX (alpha A4)   : table_id = the BASE table; lo/hi = the
 *                               index-bucket range in the index db's key
 *                               space (entry key = h24(value)<<40 | key,
 *                               entry value = the logical key); terms[0] =
 *                               the plan-owned index NAME (the index db is
 *                               "<base dir>.idx.<name>"); base_band = the
 *                               base band for row fetches; cond = the
 *                               MANDATORY recheck (the probed equality is
 *                               re-evaluated against the fetched row —
 *                               h24 collisions are legal false positives,
 *                               scope note 3); rls[] = the base table's
 *                               policies, per fetched row.
 *   P_DISTINCT (alpha D2)     : kids[0]; emits each distinct (k,v) input
 *                               row once, first-seen order (open-addressing
 *                               set over the mixed pair; cap
 *                               A_EXEC_SORT_MAX distinct rows, TOOBIG
 *                               beyond).
 *   P_SETOP (alpha D2)       : kids[0]/kids[1] = the two SELECT plans;
 *                               cond = SX_FUNC("union"/"intersect"/
 *                               "except", op bit0 = ALL). UNION ALL
 *                               concatenates; the dedup ops hash-set the
 *                               rows (same cap).
 *   P_SCAN_VECTOR             : table_id; qvec = plan-owned f32 vector or
 *                               NULL; qdim = dimension, or 0x80000000|n
 *                               when the query vector is the unbound $n
 *                               parameter (no bind channel exists in the
 *                               frozen plan/exec signatures — the executor
 *                               refuses those with A_ERR_BUSY); top_k.
 *   P_SCAN_FTS                : table_id; terms[]/n_terms = plan-owned
 *                               lowercased terms; top_k.
 *   P_FILTER                  : kids[0]; cond = resolved predicate.
 *   P_PROJECT                 : kids[0]; cond = SX_FUNC("proj", 2 args):
 *                               output row = (eval(args[0]), eval(args[1])).
 *   P_JOIN_NL / P_JOIN_HASH   : kids[0] = outer, kids[1] = inner;
 *                               cond = resolved join predicate over the
 *                               four-way tags 0k/0v/1k/1v; table_id =
 *                               the join kind byte (0=INNER 1=LEFT 2=SEMI
 *                               3=ANTI — matches the parser's JK_*).
 *   P_JOIN_SEMI               : same payload, lowered only from the
 *                               EXISTS/IN-subquery desugar; the executor
 *                               runs it with the same NL/hash machinery
 *                               (kind byte still selects SEMI/ANTI).
 *   P_AGG                     : kids[0]; cond = SX_FUNC(aggname,
 *                               args[0] = aggregated column tag ("k"/"v",
 *                               or "*" for COUNT(*)),
 *                               args[1] = group column tag when grouped).
 *   P_AGG_HASH                : kids[0]; cond = SX_FUNC(aggname,
 *                               args[0] = aggregated column tag,
 *                               args[1..nargs) = the resolved group-key
 *                               expressions (2..4 of them).
 *   P_SORT                    : kids[0]; cond = SX_FUNC("order", args =
 *                               per-key expressions, most significant
 *                               first; DESC keys arrive pre-negated with
 *                               SX_UNOP(SOP_SUB) — two's-complement
 *                               negation exactly reverses u64 order).
 *   P_WINDOW                  : kids[0] (a P_SORT on (partition, order) in
 *                               the canonical shape); cond = SX_FUNC(fnname,
 *                               args[0] = partition expr, args[1] = order
 *                               expr, each present only when the window
 *                               spec had it); emits (row key, rank).
 *   P_LIMIT                   : kids[0]; top_k = limit (<= 2^32-1);
 *                               lo = offset.
 *   P_FUSION                  : kids[0]/[1] + weights + top_k. The
 *                               planner never emits P_FUSION; the executor
 *                               implements it for forward compatibility.
 *
 * The plan root carries the session claims (copied from the caller; an
 * all-zero struct reads as "no session" and RLS fails closed).
 *
 * Column tags after resolution: "k"/"v" in single-row contexts,
 * "0k"/"0v"/"1k"/"1v" inside join predicates. They are static strings the
 * plan does not own. Join carry rule: a composite row is (outer key,
 * latest INNER/LEFT inner value); SEMI/ANTI joins pass the outer row
 * through. References to columns not carried by the composite are
 * rejected (A_ERR_TOOBIG) rather than mis-evaluated.
 *
 * ======================= what the planner lowers vs rejects ==============
 * Lowered (v2.0 set + v2.1 additions): single-table SELECT with WHERE
 * pushdown (point/range on the key column -> P_SCAN_BTREE, else
 * P_SCAN_JIT), LIKE [ESCAPE] predicates, INNER/LEFT/SEMI/ANTI joins
 * (hash join on a single col=col equality, nested loop otherwise), greedy
 * min-intermediate join ordering over the reorder-safe class, EXISTS /
 * NOT EXISTS / IN-subqueries (parser-desugared semi/anti joins), one
 * aggregate with GROUP BY on a single column (P_AGG, first-seen order) or
 * 2..4 expressions (P_AGG_HASH, first-seen order), HAVING (on the
 * projected aggregate), row_number/rank/dense_rank windows, ORDER BY
 * (<= 8 keys), LIMIT/OFFSET, projection of <= 2 expressions, WITH bodies
 * referenced by name from FROM and JOIN sides, vector / FTS top-k shapes,
 * RLS injection.
 *
 * Rejected with A_ERR_TOOBIG (an honest TOOBIG beats a wrong plan):
 * every non-SELECT statement; AS OF BRANCH (no branch field in APlan;
 * plain AS OF <tx> is the caller's asof_tx argument to a_exec_run); more
 * than one window item or window+aggregate/window+GROUP BY mixes; window
 * functions with arguments; a window spec whose partition/order does not
 * resolve; >4 GROUP BY keys; GROUP BY without an aggregate item; >1
 * aggregate; a non-column single GROUP BY key; HAVING without an
 * aggregate; multi-key HAVING/ORDER BY references to group columns (the
 * composite group id is not decomposable); variant paths (->>); string
 * literals and $n parameters outside LIKE patterns (no bind channel —
 * except the vector ORDER BY operand); LIKE with a non-literal pattern;
 * tables with ncols != 2 or nkeycols != 1 (except pure vector/fts
 * row-id scans); >8 ORDER BY keys; >2 select items; CTE bodies whose
 * output schema is not (k,v)-shaped; vector/FTS shapes without LIMIT; a
 * vector operand that is neither $n nor a literal vector; MATCH mixed
 * with other WHERE conjuncts; band collisions.
 * Unknown tables / unknown or ambiguous columns -> A_ERR_NOTFOUND.
 */

#include "plan.h"
#include "explain.h"   /* item 23: APlanAnalyze2 for the JSON renderer */

/* ---- row layout ---- */
#define A_SQL_KEY_BITS  40
#define A_SQL_KEY_MAX   ((1ull << A_SQL_KEY_BITS) - 1ull)
#define A_SQL_BAND_MASK (A_U64_MAX << A_SQL_KEY_BITS)
#define A_SQL_VEC_PARAM 0x80000000u     /* qdim marker: unbound $n */

/* uniform per-table row estimate for the greedy join order: the frozen
 * catalog meta vocabulary (TABLE/RLS/INDEX/LEDGER/VIEW) carries no row
 * counts and a_plan_build sees no ADb, so "stats if available" resolves
 * to a uniform prior for every side. */
#define A_PLAN_EST_ROWS 1024ull

/* join kinds (must match the parser's JK_*) */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3
/* amendment A13 (0.0.2): the outer-join pair. JK_RIGHT exists between
 * the parser and the planner (which lowers it to a swapped LEFT — it
 * never reaches the executor); JK_FULL reaches the executor's sweep */
#define JK_RIGHT 4
#define JK_FULL  5

/* v2.1 caps */
#define A_PL_CTE_MAX    8     /* ASqlStmt.ctes slots */
#define A_RECUR_DEPTH_DEF 64ull  /* item 18: the worklist depth cap; an
                                  * iteration that hits the cap with a
                                  * non-empty worklist fails TOOBIG
                                  * (loud, never a silent truncation) */
#define A_PL_GROUP_MAX  4     /* P_AGG_HASH group keys */

/* canonical column tags (plan-owned expressions only use these) */
static char TAG_K[]  = "k";
static char TAG_V[]  = "v";
static char TAG_0K[] = "0k";
static char TAG_0V[] = "0v";
static char TAG_1K[] = "1k";
static char TAG_1V[] = "1v";
static char TAG_STAR[] = "*";

static int tag_static(const char* s){
    return s==TAG_K || s==TAG_V || s==TAG_0K || s==TAG_0V ||
           s==TAG_1K || s==TAG_1V || s==TAG_STAR;
}

/* the table band: the fold's top 24 bits (public: the loader and tests
 * seed rows through the same mapping) */
u64 a_sql_band(u64 table_id){
    return a_catalog_fold_key(table_id, NULL, 0) & A_SQL_BAND_MASK;
}

/* ============================ plan nodes ================================ */

static APlan* pl_new(APlanKind kind){
    APlan* p = (APlan*)calloc(1, sizeof(APlan));
    if (p) p->kind = kind;
    return p;
}

/* ---- resolved expression copies (plan-owned) ---- */

static void sx_free(ASqlExpr* e){
    if (!e) return;
    sx_free(e->l);
    sx_free(e->r);
    for (u32 i = 0; i < e->nargs && i < 8; i++)
        sx_free(e->args[i]);
    for (u32 i = 0; i < 16 && e->list[i].name; i++)
        free(e->list[i].name);
    if (e->col && !tag_static(e->col)) free(e->col);
    if (e->str) free(e->str);
    if (e->path) free(e->path);
    free(e);
}

static char* sdup(const char* s){
    u32 n = (u32)strlen(s);
    char* p = (char*)malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static ASqlExpr* sx_col(const char* tag){
    ASqlExpr* e = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (e){ e->kind = SX_COL; e->col = (char*)tag; }
    return e;
}

static ASqlExpr* sx_num_new(u64 v){
    ASqlExpr* e = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (e){ e->kind = SX_NUM; e->num = v; }
    return e;
}

static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (e){ e->kind = SX_BINOP; e->op = op; e->l = l; e->r = r; }
    return e;
}

/* AND together an ordered conjunct list into one plan-owned tree */
static ASqlExpr* and_chain(ASqlExpr** list, u32 n){
    if (n == 0) return NULL;
    ASqlExpr* acc = list[0];
    for (u32 i = 1; i < n; i++){
        ASqlExpr* a = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!a){ sx_free(acc); return NULL; }
        a->kind = SX_BINOP; a->op = SOP_AND;
        a->l = acc; a->r = list[i];
        acc = a;
    }
    return acc;
}

/* DESC = bitwise complement: ~x == 0-(x+1) exactly reverses u64 order
 * (plain negation has the -0 == 0 fixed point) */
static ASqlExpr* negate_key(ASqlExpr* ke){
    ASqlExpr* one = sx_num_new(1);
    ASqlExpr* zero = one ? sx_num_new(0) : NULL;
    ASqlExpr* add = one ? sx_bin(SOP_ADD, ke, one) : NULL;
    ASqlExpr* neg = add ? sx_bin(SOP_SUB, zero, add) : NULL;
    if (!one || !zero || !add || !neg){
        /* alpha-query-11: ownership of ke was meant to transfer into
         * `add` (the caller cannot free it) — consume it on every
         * failed-transfer path or the resolved key expression leaks. */
        if (!add) sx_free(ke);
        sx_free(one); sx_free(zero); sx_free(add); sx_free(neg);
        return NULL;
    }
    return neg;
}

/* ========================= column resolution ============================ */

/* what is visible at a plan level: the composite row (k from the outer
 * chain's base table, v from the latest INNER/LEFT inner table) plus,
 * inside a join predicate, side-1's full (k,v) row. Side-1 may be a
 * catalog table or a materialized CTE (temp scan). */
typedef struct Res {
    const char* k_alias;        /* base alias (or name) owning the key */
    const char* k_col;          /* key column name */
    const char* v_alias;        /* NULL = no value column carried */
    const char* v_col;
    const ATableDef* d1;        /* join inner side: catalog (NULL if temp) */
    const char* t1_c0;          /* temp inner: output column names */
    const char* t1_c1;          /* NULL = 1-wide CTE (no value column) */
    const char* al1;            /* side-1 primary alias (table or CTE name) */
    const char* al1b;           /* side-1 secondary alias (CTE FROM alias) */
} Res;

enum { TAGID_K, TAGID_V, TAGID_1K, TAGID_1V };

static int side1_find(const Res* r, const char* col, int* tagid){
    if (r->d1){
        for (u32 i = 0; i < r->d1->ncols; i++){
            if (strcmp(col, r->d1->cols[i].name)==0){
                if (i >= 2) return A_ERR_TOOBIG;   /* no storage for col >= 2 */
                *tagid = i==0 ? TAGID_1K : TAGID_1V;
                return A_OK;
            }
        }
        return A_ERR_NOTFOUND;
    }
    if (r->t1_c0 && strcmp(col, r->t1_c0)==0){ *tagid = TAGID_1K; return A_OK; }
    if (r->t1_c1 && strcmp(col, r->t1_c1)==0){ *tagid = TAGID_1V; return A_OK; }
    return A_ERR_NOTFOUND;
}

static int res_lookup(const Res* r, const char* name, int* tagid){
    /* split "t.c" at the first dot */
    const char* dot = strchr(name, '.');
    char qup[A_NAME_MAX + 40];
    if (dot){
        u32 ql = (u32)(dot - name);
        if (ql >= sizeof qup) return A_ERR_TOOBIG;
        memcpy(qup, name, ql);
        qup[ql] = '\0';
    }
    const char* qual = dot ? qup : NULL;
    const char* col = dot ? dot + 1 : name;

    if (!qual){
        int hit_k = r->k_col && strcmp(col, r->k_col)==0;
        int hit_v = r->v_col && strcmp(col, r->v_col)==0;
        if (hit_k && hit_v) return A_ERR_NOTFOUND;    /* ambiguous */
        int hit1 = 0, tag1 = 0;
        if (r->d1 || r->t1_c0){
            int probe = side1_find(r, col, &tag1);
            if (probe == A_ERR_TOOBIG) return A_ERR_TOOBIG;
            hit1 = (probe == A_OK);
        }
        if (hit_k + hit_v + hit1 > 1) return A_ERR_NOTFOUND;
        if (hit_k){ *tagid = TAGID_K; return A_OK; }
        if (hit_v){ *tagid = TAGID_V; return A_OK; }
        if (hit1){ *tagid = tag1; return A_OK; }
        return A_ERR_NOTFOUND;
    }
    /* qualified */
    int qk = r->k_alias && strcmp(qual, r->k_alias)==0;
    int qv = r->v_alias && r->v_col && strcmp(qual, r->v_alias)==0;
    if (qk && r->k_col && strcmp(col, r->k_col)==0){
        /* the same table may own both composite slots (no joins yet) */
        if ((r->al1 && strcmp(qual, r->al1)==0) ||
            (r->al1b && strcmp(qual, r->al1b)==0))
            return A_ERR_NOTFOUND;
        *tagid = TAGID_K; return A_OK;
    }
    if (qv && strcmp(col, r->v_col)==0){
        *tagid = TAGID_V; return A_OK;
    }
    if (qk || qv)
        return A_ERR_TOOBIG;   /* qualified to a carried table, wrong column */
    if (r->d1){
        if ((r->al1 && strcmp(qual, r->al1)==0) || (r->al1b && strcmp(qual, r->al1b)==0) ||
            strcmp(qual, r->d1->name)==0)
            return side1_find(r, col, tagid);
    } else if (r->t1_c0){
        if ((r->al1 && strcmp(qual, r->al1)==0) ||
            (r->al1b && strcmp(qual, r->al1b)==0))
            return side1_find(r, col, tagid);
    }
    return A_ERR_NOTFOUND;
}

static int agg_name(const char* n){
    /* SQL keywords are case-insensitive; identifiers keep their case as
     * written, so aggregate names compare case-folded */
    if (!n) return 0;
    static const char* names[] = { "sum", "count", "min", "max", "avg" };
    for (u32 i = 0; i < 5; i++){
        u32 j = 0;
        int eq = 1;
        while (names[i][j] || n[j]){
            char a = names[i][j], b = n[j];
            if (a>='a'&&a<='z') a = (char)(a-'a'+'A');
            if (b>='a'&&b<='z') b = (char)(b-'a'+'A');
            if (a != b){ eq = 0; break; }
            j++;
        }
        if (eq) return 1;
    }
    return 0;
}

/* case-insensitive identifier equality (function names, match/vec) */
static int name_ieq(const char* a, const char* b){
    u32 i = 0;
    for (;;){
        char x = a[i], y = b[i];
        if (x>='a'&&x<='z') x = (char)(x-'a'+'A');
        if (y>='a'&&y<='z') y = (char)(y-'a'+'A');
        if (x != y) return 0;
        if (x == '\0') return 1;
        i++;
    }
}

static int window_name(const char* n){
    return n && (name_ieq(n, "row_number") || name_ieq(n, "rank") ||
                 name_ieq(n, "dense_rank"));
}

/* does this resolved expression contain a LIKE with an ESCAPE char?
 * (escaped LIKEs never ride a JIT-compiled scan cond) */
static int has_esc_like(const ASqlExpr* e){
    if (!e) return 0;
    if (e->kind == SX_BINOP && e->op == SOP_LIKE && e->list[0].name)
        return 1;
    if (has_esc_like(e->l) || has_esc_like(e->r)) return 1;
    for (u32 i = 0; i < e->nargs && i < 8; i++)
        if (has_esc_like(e->args[i])) return 1;
    return 0;
}

/* deep copy + resolve; returns A_OK / A_ERR_* ; *out set */
static int sx_resolve(const ASqlExpr* e, const Res* r, ASqlExpr** out){
    if (!e){ *out = NULL; return A_OK; }
    ASqlExpr* c = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (!c) return A_ERR_NOMEM;
    *out = c;
    c->kind = e->kind;
    c->op = e->op;
    c->num = e->num;
    int rc;
    switch (e->kind){
        case SX_NUM:
            return A_OK;
        case SX_COL: {
            if (e->col && strcmp(e->col, "*")==0){
                c->col = TAG_STAR;      /* COUNT(*) argument */
                return A_OK;
            }
            if (!e->col){ sx_free(c); *out = NULL; return A_ERR_TOOBIG; }
            int tagid;
            rc = res_lookup(r, e->col, &tagid);
            if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            /* side-0 tags depend on context: join predicates use the
             * four-way 0k/0v/1k/1v vocabulary; single-row contexts k/v */
            if (tagid == TAGID_K)      c->col = (r->d1 || r->t1_c0) ? TAG_0K : TAG_K;
            else if (tagid == TAGID_V) c->col = (r->d1 || r->t1_c0) ? TAG_0V : TAG_V;
            else if (tagid == TAGID_1K) c->col = TAG_1K;
            else                        c->col = TAG_1V;
            return A_OK;
        }
        case SX_BINOP:
        case SX_UNOP:
            if (e->op==SOP_COSINE || e->op==SOP_L2 || e->op==SOP_DOT){
                sx_free(c); *out = NULL;
                return A_ERR_TOOBIG;
            }
            rc = sx_resolve(e->l, r, &c->l);
            if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            if (e->kind == SX_BINOP){
                if (e->op == SOP_LIKE){
                    /* v2.1: LIKE lowers when the pattern is a literal;
                     * the optional ESCAPE char rides list[0] of the LIKE
                     * node itself (where ev() reads it) */
                    if (!e->r || e->r->kind != SX_STR || !e->r->str){
                        sx_free(c); *out = NULL; return A_ERR_TOOBIG;
                    }
                    ASqlExpr* p = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
                    if (!p){ sx_free(c); *out = NULL; return A_ERR_NOMEM; }
                    p->kind = SX_STR;
                    p->str = sdup(e->r->str);
                    p->str_len = e->r->str_len;
                    if (!p->str){ sx_free(p); sx_free(c); *out = NULL;
                                  return A_ERR_NOMEM; }
                    c->r = p;
                    if (e->list[0].name){
                        c->list[0].name = sdup(e->list[0].name);
                        if (!c->list[0].name){ sx_free(c); *out = NULL;
                                               return A_ERR_NOMEM; }
                        c->list[0].n = 1;
                    }
                } else {
                    rc = sx_resolve(e->r, r, &c->r);
                    if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
                }
                if (e->op == SOP_IN){
                    for (u32 i = 0; i < 16 && e->list[i].name; i++){
                        c->list[i].name = sdup(e->list[i].name);
                        if (!c->list[i].name){ sx_free(c); *out = NULL; return A_ERR_NOMEM; }
                        c->list[i].n = e->list[i].n;
                    }
                }
            }
            return A_OK;
        case SX_CASE:
            /* alpha-query-26: the copy advertises the FULL nargs but
             * resolves only 8 — ev()'s SX_CASE loop indexes args[i] on
             * faith and NULL-derefs at args[8]+ (pev likewise). The
             * shipped parser caps at 8 (p_case / p_func_args), but
             * sx_resolve is the resolver for EVERY hand-built or future
             * producer reaching a plan cond; fail loudly at the resolver
             * instead of arming the executor. */
            if (e->nargs > 8){ sx_free(c); *out = NULL; return A_ERR_TOOBIG; }
            c->nargs = e->nargs;
            for (u32 i = 0; i < e->nargs && i < 8; i++){
                rc = sx_resolve(e->args[i], r, &c->args[i]);
                if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            }
            return A_OK;
        case SX_FUNC:
            if (e->path){ sx_free(c); *out = NULL; return A_ERR_TOOBIG; } /* window */
            if (!e->col || !agg_name(e->col)){ sx_free(c); *out = NULL; return A_ERR_TOOBIG; }
            c->col = sdup(e->col);
            if (!c->col){ sx_free(c); *out = NULL; return A_ERR_NOMEM; }
            if (e->nargs > 8){ sx_free(c); *out = NULL; return A_ERR_TOOBIG; }
            c->nargs = e->nargs;
            for (u32 i = 0; i < e->nargs && i < 8; i++){
                rc = sx_resolve(e->args[i], r, &c->args[i]);
                if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            }
            return A_OK;
        default:
            /* SX_STR, SX_PARAM, SX_VARIANT_PATH: no storage / no bind
             * channel in the frozen signatures — honest reject */
            sx_free(c); *out = NULL;
            return A_ERR_TOOBIG;
    }
}

/* post-aggregate resolution: aggregate calls become the group row's value
 * ("v"), the group column becomes the group row's key ("k"). group_col ==
 * NULL means a bare whole-table aggregate (no column reference is
 * legal) — and, for P_AGG_HASH, that group columns are NOT recoverable
 * (the composite group id is not decomposable), so only the aggregate
 * itself resolves. agg_fn is the PROJECTED aggregate's name: a P_AGG /
 * P_AGG_HASH node carries exactly one aggregate value per row, so HAVING /
 * ORDER BY may reference only that same aggregate. */
static int sx_postagg(const ASqlExpr* e, const char* group_col,
                      const char* agg_fn, ASqlExpr** out){
    if (!e){ *out = NULL; return A_OK; }
    ASqlExpr* c = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (!c) return A_ERR_NOMEM;
    *out = c;
    c->kind = e->kind;
    c->op = e->op;
    c->num = e->num;
    int rc;
    switch (e->kind){
        case SX_NUM:
            return A_OK;
        case SX_COL:
            if (group_col && e->col && strcmp(e->col, group_col)==0){
                c->col = TAG_K;
                return A_OK;
            }
            sx_free(c); *out = NULL;
            return A_ERR_TOOBIG;
        case SX_BINOP:
        case SX_UNOP:
            rc = sx_postagg(e->l, group_col, agg_fn, &c->l);
            if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            if (e->kind == SX_BINOP){
                rc = sx_postagg(e->r, group_col, agg_fn, &c->r);
                if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
            }
            return A_OK;
        case SX_FUNC:
            if (e->col && agg_name(e->col) &&
                name_ieq(e->col, agg_fn ? agg_fn : "")){
                c->kind = SX_COL;
                c->col = TAG_V;
                return A_OK;
            }
            sx_free(c); *out = NULL;
            return A_ERR_TOOBIG;
        default:
            sx_free(c); *out = NULL;
            return A_ERR_TOOBIG;
    }
}

/* ============================ range extraction =========================== */

typedef struct Range {
    u64 lo, hi;         /* logical key bounds */
    int any;            /* at least one choosable conjunct */
    int empty;
} Range;

static void range_init(Range* rg){
    rg->lo = 0; rg->hi = A_SQL_KEY_MAX; rg->any = 0; rg->empty = 0;
}

static void range_note_empty(Range* rg){
    rg->empty = 1;
    rg->lo = 1; rg->hi = 0;
}

static int is_col_tag(const ASqlExpr* e, const char* tag){
    return e && e->kind==SX_COL && e->col==tag;
}

/* one conjunct: does it bound the key column ("k")? */
static void range_conjunct(const ASqlExpr* e, Range* rg){
    if (rg->empty) return;
    if (e->kind != SX_BINOP) return;
    ASqlOp op = e->op;
    int lcol = is_col_tag(e->l, TAG_K);
    int rcol = is_col_tag(e->r, TAG_K);
    int lnum = e->l && e->l->kind==SX_NUM;
    int rnum = e->r && e->r->kind==SX_NUM;
    if (lcol && rnum){
        u64 c = e->r->num;
        if (c > A_SQL_KEY_MAX){ range_note_empty(rg); return; }
        switch (op){
            case SOP_EQ: if (c > rg->lo) rg->lo = c; if (c < rg->hi) rg->hi = c; break;
            case SOP_GE: if (c > rg->lo) rg->lo = c; break;
            case SOP_GT: if (c >= A_SQL_KEY_MAX){ range_note_empty(rg); return; }
                         if (c+1 > rg->lo) rg->lo = c+1;
                         break;
            case SOP_LE: if (c < rg->hi) rg->hi = c; break;
            case SOP_LT: if (c == 0){ range_note_empty(rg); return; }
                         if (c-1 < rg->hi) rg->hi = c-1;
                         break;
            default: return;
        }
        rg->any = 1;
        if (rg->lo > rg->hi) range_note_empty(rg);
        return;
    }
    if (rcol && lnum){
        u64 c = e->l->num;
        if (c > A_SQL_KEY_MAX){ range_note_empty(rg); return; }
        switch (op){
            case SOP_EQ: if (c > rg->lo) rg->lo = c; if (c < rg->hi) rg->hi = c; break;
            case SOP_LE: if (c > rg->lo) rg->lo = c; break;    /* c <= k */
            case SOP_LT: if (c >= A_SQL_KEY_MAX){ range_note_empty(rg); return; }
                         if (c+1 > rg->lo) rg->lo = c+1;
                         break;   /* c < k */
            case SOP_GE: if (c < rg->hi) rg->hi = c; break;    /* c >= k */
            case SOP_GT: if (c == 0){ range_note_empty(rg); return; }
                         if (c-1 < rg->hi) rg->hi = c-1;
                         break;   /* c > k */
            default: return;
        }
        rg->any = 1;
        if (rg->lo > rg->hi) range_note_empty(rg);
    }
}

/* ============================== RLS ==================================== */

/* alpha-query-22: the reader's window and the writer's grid must be the
 * SAME constant. The catalog's meta grid accepts RLS policies at base
 * slots {0, 64, 128, ..., 4032} (catalog.c's meta-slot law: slot < 4096,
 * slot % 64 == 0), but this loop read only the first four — a 5th+
 * policy (or any writer starting at a different offset) was planned with
 * SILENTLY MISSING: rls_allows checked only the loaded subset and every
 * row the skipped policies would deny was served with A_OK, the worst
 * failure mode a row-level-security layer has. The full grid is walked
 * now, and the plan's 4-policy array limit is a LOUD A_ERR_TOOBIG (an
 * honest TOOBIG beats a served-without-a-policy plan). BROKERED NOTE:
 * the 4096/64 pair below restates catalog.c's own law; when the storage
 * wave exposes them as named constants, this block should use them. */
#define A_SQL_RLS_GRID_BYTES 4096u
#define A_SQL_RLS_STRIDE     64u

static int rls_load(ACatalog* cat, u64 table_id, APlan* scan){
    for (u32 slot = 0; slot < A_SQL_RLS_GRID_BYTES;
         slot += A_SQL_RLS_STRIDE){
        u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
        u32 len = 0;
        int rc = a_catalog_get_meta(cat, table_id, A_CAT_META_RLS,
                                    slot, buf, sizeof buf, &len);
        if (rc == A_ERR_NOTFOUND) continue;
        if (rc != A_OK) return rc;
        if (scan->n_rls >= 4) return A_ERR_TOOBIG;   /* loud, not silent */
        ARlsPolicy* pol = NULL;
        rc = a_rls_decode(buf, len, &pol);
        if (rc != A_OK) return rc;
        scan->rls[scan->n_rls++] = pol;
    }
    return A_OK;
}

static void rls_unload(APlan* scan){
    for (u32 i = 0; i < scan->n_rls && i < 4; i++){
        a_rls_free(scan->rls[i]);
        scan->rls[i] = NULL;
    }
    scan->n_rls = 0;
}

/* loud collision check: no other catalog table may share this band */
static int band_check(ACatalog* cat, u64 table_id){
    u64 band = a_sql_band(table_id);
    int total = a_catalog_count(cat);
    if (total <= 0) return A_OK;
    int seen = 0;
    for (u64 id = 1; id <= A_CAT_MAX_TABLES; id++){
        ATableDef d;
        if (a_catalog_get(cat, id, &d) != A_OK) continue;
        seen++;
        if (id != table_id && a_sql_band(id) == band) return A_ERR_TOOBIG;
        if (seen >= total) break;
    }
    return A_OK;
}

/* ============================ scan construction ========================= */

static int scan_build(ACatalog* cat, const ATableDef* def, APlan** out){
    int rc = band_check(cat, def->id);
    if (rc != A_OK) return rc;
    APlan* s = pl_new(P_SCAN_JIT);
    if (!s) return A_ERR_NOMEM;
    s->table_id = def->id;
    u64 band = a_sql_band(def->id);
    s->lo = band;
    s->hi = band | A_SQL_KEY_MAX;
    /* alpha D1: the row estimate — stats when analyzed, the uniform
     * prior otherwise (A_PLAN_EST_ROWS). Estimates are what EXPLAIN
     * publishes; execution never reads them. */
    ASqlStats st;
    s->est_rows = A_PLAN_EST_ROWS;
    if (a_sql_stats_get(cat, def->id, &st) == A_OK && st.nrows)
        s->est_rows = st.nrows;
    {
        u64 fb;   /* item 22: the observed count for this exact shape */
        if (a_plan_feedback_get(def->id, s->lo, s->hi, &fb) == A_OK)
            s->est_rows = fb;
    }
    rc = rls_load(cat, def->id, s);
    if (rc != A_OK){ rls_unload(s); free(s); return rc; }
    *out = s;
    return A_OK;
}

/* ============================ special shapes ============================ */

/* alpha-query-13: the planner used to keep a PRIVATE tokenizer copy
 * here, "mirroring fts.h's contract" — and it diverged from the real
 * tokenizer (fts.c) in two silently-wrong ways: it kept '_' as a token
 * character (the index splits foo_bar into [foo, bar], so MATCH
 * ('foo_bar') probed a term that exists in NO posting list), and it
 * truncated >63-byte runs to 63 bytes (the index CHUNKS long runs into
 * <=64-byte UTF-8-boundary pieces, so even the first chunk mismatched
 * and the tail chunks were unsearchable). Every MATCH containing '_' or
 * a long token returned a silent SUBSET of the correct answer.
 *
 * The real tokenizer is a public entry point (fts.h: "streaming
 * tokenizer shared with the SQL layer"). Plans bind it WEAKLY and probe
 * with dlsym — exec.c's module discipline (a PIE gives undefined weak
 * FUNCTIONS a non-NULL PLT stub, so the pointer test cannot detect
 * "module not linked"): without the 2B module, FTS shapes reject with
 * A_ERR_NOTFOUND at plan time, exactly what the executor's P_SCAN_FTS
 * would answer at run time. Case folding (A-Z -> a-z) is the consumer's
 * job per the contract — a_fts_put folds before indexing, the collector
 * below folds the same way. */
#include <dlfcn.h>
extern int a_fts_tokenize(const char* text, u32 len, AFtsTokenFn, void* ctx)
    __attribute__((weak));

static int fts_mod_present(void){
    return dlsym(RTLD_DEFAULT, "a_fts_tokenize") != NULL;
}

/* alpha-query-14: the old code filled p->terms[8] and silently DROPPED
 * the rest — a_fts_search ANDs the terms it is given, so dropping the
 * 9th+ made the query LESS selective (docs containing terms 1..8 but
 * lacking 9+ matched) with A_OK. The count is now validated loudly: the
 * collector stops the stream at the 9th term and try_fts rejects with
 * A_ERR_TOOBIG (an honest TOOBIG beats a silently narrowed query). */
typedef struct FTerms {
    char* t[8];
    u32 n;
    int over;      /* 9th term seen: the query exceeds the plan cap */
    int nomem;
} FTerms;

static int fts_term_cb(void* ctx, const char* tok, u32 len){
    FTerms* c = (FTerms*)ctx;
    if (c->n >= 8){ c->over = 1; return 1; }   /* stop the stream */
    char buf[A_FTS_MAX_TERM_BYTES + 1];
    if (len > A_FTS_MAX_TERM_BYTES){ c->over = 1; return 1; }
    for (u32 i = 0; i < len; i++){
        char ch = tok[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        buf[i] = ch;
    }
    buf[len] = '\0';
    c->t[c->n] = sdup(buf);
    if (!c->t[c->n]){ c->nomem = 1; return 1; }
    c->n++;
    return 0;
}

static int col_of_type(const ATableDef* d, const char* name, u8 type){
    for (u32 i = 0; i < d->ncols; i++)
        if (strcmp(d->cols[i].name, name)==0)
            return d->cols[i].type == type;
    return 0;
}

/* ORDER BY <vector-col> <=> $n|[...] LIMIT k  ->  P_SCAN_VECTOR */
static int try_vector(ACatalog* cat, const ASqlStmt* s, const ATableDef* d,
                      APlan** out){
    if (s->n_order != 1) return A_ERR_TOOBIG;
    if (s->limit == A_U64_MAX || s->limit == 0 ||
        s->limit > 0xFFFFFFFFull) return A_ERR_TOOBIG;
    if (s->n_items != 0 || s->n_group || s->having || s->where ||
        s->n_joins || s->n_ctes || s->offset)
        return A_ERR_TOOBIG;
    const ASqlExpr* e = s->order_by[0].e;
    if (!e || e->kind != SX_BINOP) return A_ERR_TOOBIG;
    if (e->op != SOP_COSINE && e->op != SOP_L2 && e->op != SOP_DOT)
        return A_ERR_TOOBIG;
    /* alpha-query-12: ORDER BY <similarity> DESC is a meaningful query
     * (pgvector semantics: the k MOST DISSIMILAR rows), the parser
     * accepts it — and the lowering dropped the direction on the floor,
     * so the DESC form silently returned the k CLOSEST rows: the
     * opposite end of the ranking, every row wrong, A_OK. a_vec_search
     * is an ascending top-k API (no farthest-k mode); an honest TOOBIG
     * beats a wrong plan (the wave-2 planner law). */
    if (s->order_by[0].desc) return A_ERR_TOOBIG;
    if (!e->l || e->l->kind != SX_COL || !e->r || !e->l->col)
        return A_ERR_TOOBIG;
    if (!col_of_type(d, e->l->col, A_COL_VECTOR)) return A_ERR_NOTFOUND;

    int rc = band_check(cat, d->id);
    if (rc != A_OK) return rc;
    APlan* p = pl_new(P_SCAN_VECTOR);
    if (!p) return A_ERR_NOMEM;
    p->table_id = d->id;
    p->top_k = (u32)s->limit;
    if (e->r->kind == SX_PARAM){
        p->qvec = NULL;
        p->qdim = A_SQL_VEC_PARAM | (u32)e->r->num;
    } else if (e->r->kind == SX_FUNC && e->r->col &&
               name_ieq(e->r->col, "vec") && e->r->nargs >= 1){
        f32* v = (f32*)malloc((size_t)e->r->nargs * sizeof(f32));
        if (!v){ free(p); return A_ERR_NOMEM; }
        for (u32 i = 0; i < e->r->nargs; i++){
            if (!e->r->args[i] || e->r->args[i]->kind != SX_NUM){
                free(v); free(p);
                return A_ERR_TOOBIG;   /* non-constant vector element */
            }
            /* alpha-query-23: u64->f32 directly — fully defined. The
             * old (f32)(i64) spelling routed literals in [2^63, 2^64)
             * through an implementation-defined u64->i64 conversion
             * and produced a NEGATIVE float where the unsigned domain
             * gives the positive one (num = 0xFFFF...FF: signed path
             * -1.0f, unsigned path 1.8e19f). */
            v[i] = (f32)e->r->args[i]->num;
        }
        p->qvec = v;
        p->qdim = e->r->nargs;
    } else {
        free(p);
        return A_ERR_TOOBIG;
    }
    rc = rls_load(cat, d->id, p);
    if (rc != A_OK){
        free(p->qvec);
        rls_unload(p);
        free(p);
        return rc;
    }
    *out = p;
    return A_OK;
}

/* WHERE MATCH(col) AGAINST('terms') LIMIT k  ->  P_SCAN_FTS */
static int try_fts(ACatalog* cat, const ASqlStmt* s, const ATableDef* d,
                   APlan** out){
    if (s->limit == A_U64_MAX || s->limit == 0 ||
        s->limit > 0xFFFFFFFFull) return A_ERR_TOOBIG;
    if (s->n_items != 0 || s->n_group || s->having || s->n_order ||
        s->n_joins || s->n_ctes || s->offset)
        return A_ERR_TOOBIG;
    if (!s->where) return A_ERR_TOOBIG;

    /* WHERE must be exactly one MATCH conjunct (top-k row-id search) */
    const ASqlExpr* m = s->where;
    if (m->kind != SX_FUNC || !m->col || !name_ieq(m->col, "match"))
        return A_ERR_TOOBIG;
    if (m->nargs != 2 || !m->args[0] || !m->args[1]) return A_ERR_TOOBIG;
    if (m->args[0]->kind != SX_COL || !m->args[0]->col)
        return A_ERR_TOOBIG;
    if (!col_of_type(d, m->args[0]->col, A_COL_STR)) return A_ERR_NOTFOUND;
    if (m->args[1]->kind != SX_STR || !m->args[1]->str) return A_ERR_TOOBIG;
    /* alpha-query-13: the module must be linked for the query side to
     * share the index's tokenizer (and for the executor to search). */
    if (!fts_mod_present()) return A_ERR_NOTFOUND;

    int rc = band_check(cat, d->id);
    if (rc != A_OK) return rc;
    APlan* p = pl_new(P_SCAN_FTS);
    if (!p) return A_ERR_NOMEM;
    p->table_id = d->id;
    p->top_k = (u32)s->limit;
    FTerms fc;
    memset(&fc, 0, sizeof fc);
    /* 0.0.2 item 26: a DOUBLE-QUOTED AGAINST argument is a phrase
     * query (positional + next-word). The whole argument must be
     * exactly one quoted span — mixed quoted/unquoted content is an
     * honest TOOBIG, never a silently narrowed query. The unquoted
     * path below is byte-identical to the pre-item-26 plan. */
    const char* mstr = m->args[1]->str;
    u32 mlen = m->args[1]->str_len;
    if (memchr(mstr, '"', mlen)){
        if (mlen < 2 || mstr[0] != '"' || mstr[mlen - 1] != '"' ||
            memchr(mstr + 1, '"', mlen - 2))
            return A_ERR_TOOBIG;
        p->phrase = 1;
        (void)a_fts_tokenize(mstr + 1, mlen - 2, fts_term_cb, &fc);
    } else {
        (void)a_fts_tokenize(mstr, mlen, fts_term_cb, &fc);
    }
    p->n_terms = fc.n;
    if (fc.nomem){
        for (u32 i = 0; i < fc.n; i++) free(fc.t[i]);
        free(p);
        return A_ERR_NOMEM;
    }
    if (fc.over || p->n_terms == 0){
        /* alpha-query-14: > 8 terms (or a term stream that produced
         * nothing) is an honest reject — never a silently narrowed AND */
        for (u32 i = 0; i < fc.n; i++) free(fc.t[i]);
        free(p);
        return A_ERR_TOOBIG;
    }
    for (u32 i = 0; i < p->n_terms; i++) p->terms[i] = fc.t[i];
    rc = rls_load(cat, d->id, p);
    if (rc != A_OK){
        for (u32 i = 0; i < p->n_terms; i++) free(p->terms[i]);
        rls_unload(p);
        free(p);
        return rc;
    }
    *out = p;
    return A_OK;
}

/* ============================== CTE context ============================= */

/* A CTE reference: name + body statement + output schema. The schema is
 * derived at plan time: SELECT * inherits the body FROM table's (k,v)
 * column names (through chained CTEs); SELECT a, b names them; anything
 * else is not (k,v)-shaped and rejects. */
typedef struct CteRef {
    const char*    name;
    const ASqlStmt* sub;
    char           c0[A_NAME_MAX + 8];
    char           c1[A_NAME_MAX + 8];   /* "" = 1-wide */
    int            two;
    int            recursive;   /* item 18: WITH RECURSIVE — the body is
                                * seed UNION ALL term; build_cte_plan
                                * lowers it to P_RECURSIVE */
    int            building;    /* set while THIS cte's plan is under
                                * construction: a self-reference lowers
                                * to the marked worklist scan instead of
                                * recursing into the builder forever */
} CteRef;

typedef struct CteCtx {
    CteRef ref[A_PL_CTE_MAX];
    u32    n;
} CteCtx;

static int find_cte(const CteCtx* ctx, const char* name){
    if (!ctx) return -1;
    for (u32 i = 0; i < ctx->n; i++)
        if (strcmp(ctx->ref[i].name, name)==0) return (int)i;
    return -1;
}

/* bounded schema-name copy (memcpy semantics: the restrict-qualified
 * snprintf cannot be proven non-overlapping once the CteCtx slots
 * inline into one object) */
static void name_copy(char* dst, u32 cap, const char* src){
    u32 i = 0;
    while (src[i] && i + 1 < cap){ dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

/* the bare output name of a select item ("t.k" -> "k") */
static void bare_name(char* dst, u32 cap, const char* col){
    const char* dot = strchr(col, '.');
    const char* b = dot ? dot + 1 : col;
    u32 i = 0;
    while (b[i] && i + 1 < cap){ dst[i] = b[i]; i++; }
    dst[i] = '\0';
}

static int cte_schema(ACatalog* cat, CteCtx* ctx, const ASqlStmt* sub,
                      CteRef* r){
    if (!sub || sub->kind != SQL_SELECT) return A_ERR_TOOBIG;
    /* alpha D2: a set-operation body is not a plain SELECT — its
     * schema is the compound's, which the (k,v) registration cannot
     * name; reject loudly (the desugar's __sq bodies land here) */
    if (sub->set_rhs) return A_ERR_TOOBIG;
    if (sub->distinct) return A_ERR_TOOBIG;   /* same law: DISTINCT
                                                * changes nothing about
                                                * the schema, but keep
                                                * the body plain */
    if (sub->n_items == 0){
        /* SELECT *: inherit the body FROM's column names, then follow
         * the join chain (alpha-query-16). */
        if (!sub->from_table || !sub->from_table->col) return A_ERR_TOOBIG;
        int c = find_cte(ctx, sub->from_table->col);
        if (c >= 0){
            name_copy(r->c0, sizeof r->c0, ctx->ref[c].c0);
            name_copy(r->c1, sizeof r->c1, ctx->ref[c].c1);
            r->two = ctx->ref[c].two;
        } else {
            ATableDef d;
            int rc = a_catalog_lookup(cat, sub->from_table->col, &d);
            if (rc != A_OK) return rc;
            if (d.ncols != 2 || d.nkeycols != 1) return A_ERR_TOOBIG;
            name_copy(r->c0, sizeof r->c0, d.cols[0].name);
            name_copy(r->c1, sizeof r->c1, d.cols[1].name);
            r->two = 1;
        }
        /* alpha-query-16: the executor's own carry rule (exec.c: "INNER/
         * LEFT emit (outer.k, inner.v)") — a CTE body with joins
         * materializes COMPOSITE rows, and the registered schema always
         * said the FROM table's (k,v) names: a query referencing the
         * base's value-column name received the LAST INNER/LEFT inner's
         * data under it, silently, while the actual column's name failed
         * NOTFOUND. The registered value-column name now follows the
         * LAST INNER/LEFT join side (SEMI/ANTI pass the outer row
         * through and do not touch the carry), exactly the Res the body
         * plan resolves against. */
        for (u32 j = 0; j < sub->n_joins; j++){
            if (sub->joins[j].join_kind != JK_INNER &&
                sub->joins[j].join_kind != JK_LEFT)
                continue;
            int cj = find_cte(ctx, sub->joins[j].table);
            if (cj >= 0){
                const CteRef* rr = &ctx->ref[cj];
                if (rr->two){
                    name_copy(r->c1, sizeof r->c1, rr->c1);
                    r->two = 1;
                } else {
                    r->c1[0] = '\0';
                    r->two = 0;
                }
            } else {
                ATableDef dj;
                int rc = a_catalog_lookup(cat, sub->joins[j].table, &dj);
                if (rc != A_OK) return rc;
                if (dj.ncols != 2 || dj.nkeycols != 1) return A_ERR_TOOBIG;
                name_copy(r->c1, sizeof r->c1, dj.cols[1].name);
                r->two = 1;
            }
        }
        return A_OK;
    }
    if (sub->n_items > 2) return A_ERR_TOOBIG;
    for (u32 i = 0; i < sub->n_items; i++){
        const ASqlExpr* e = sub->items[i].e;
        if (!e || e->kind != SX_COL || !e->col) return A_ERR_TOOBIG;
    }
    bare_name(r->c0, sizeof r->c0, sub->items[0].e->col);
    if (sub->n_items == 2){
        bare_name(r->c1, sizeof r->c1, sub->items[1].e->col);
        r->two = 1;
    } else {
        r->c1[0] = '\0';
        r->two = 0;
    }
    return A_OK;
}

/* amendment A13: swap the four-way join vocabulary in a resolved ON
 * tree — "0k"/"0v" (the accumulated FROM side) becomes "1k"/"1v" (the
 * join table) and back, a pure pointer exchange over this file's own
 * static tag strings (plan-owned expressions only; sx_resolve output) */
static void sx_swap_join_tags(ASqlExpr* e){
    if (!e) return;
    if (e->kind == SX_COL && e->col){
        if      (e->col == TAG_0K) e->col = TAG_1K;
        else if (e->col == TAG_1K) e->col = TAG_0K;
        else if (e->col == TAG_0V) e->col = TAG_1V;
        else if (e->col == TAG_1V) e->col = TAG_0V;
    }
    sx_swap_join_tags(e->l);
    sx_swap_join_tags(e->r);
    for (u32 i = 0; i < (u32)e->nargs && i < 8; i++)
        sx_swap_join_tags(e->args[i]);
}

/* ============================ join ordering ============================= */

/* Syntactic equi pre-check for estimation: cond is col=col with one side
 * qualified by the base alias/name and the other by this join's table. */
static int join_equi_pre(const ASqlStmt* s, u32 j, const char* b_al){
    const ASqlExpr* c = s->joins[j].cond;
    if (!c || c->kind != SX_BINOP || c->op != SOP_EQ) return 0;
    if (!c->l || !c->r || c->l->kind != SX_COL || c->r->kind != SX_COL) return 0;
    const char* cols[2] = { c->l->col, c->r->col };
    char qual[2][A_NAME_MAX + 40];
    for (u32 i = 0; i < 2; i++){
        const char* dot = strchr(cols[i], '.');
        if (!dot) return 0;     /* unqualified: too ambiguous to estimate */
        u32 ql = (u32)(dot - cols[i]);
        if (ql >= sizeof qual[0]) return 0;
        memcpy(qual[i], cols[i], ql);
        qual[i][ql] = '\0';
    }
    const char* jt = s->joins[j].alias ? s->joins[j].alias
                                       : s->joins[j].table;
    int base_side = -1;
    for (u32 i = 0; i < 2; i++){
        if (b_al && strcmp(qual[i], b_al)==0) base_side = (int)i;
    }
    if (base_side < 0) return 0;
    return strcmp(qual[1 - (u32)base_side], jt)==0;
}

/* alpha-query-15: an ON that references the composite VALUE column
 * unqualified binds POSITION-DEPENDENTLY — the carry rule mutates which
 * table's value column owns the composite slot as the join chain grows,
 * so under the greedy order a DIFFERENT table's value column may own the
 * slot at that point. The name still resolves when both tables share
 * the value-column name (the common all-"v" case), the syntactic-order
 * fallback never fires (it only catches resolution FAILURES), and the
 * predicate silently filters on the wrong table's data. The reorder's
 * own safety claim ("INNER/SEMI commute over the final row set") holds
 * only for ON conditions over the composite KEY. Skip the reorder when
 * any ON touches the carried value column; with uniform row estimates
 * the reorder's value never depended on these queries anyway. */
static int expr_has_unqualified_vref(const ASqlExpr* e, const char* vcol){
    if (!e || !vcol) return 0;
    if (e->kind == SX_COL){
        return e->col && !strchr(e->col, '.') &&
               strcmp(e->col, vcol) == 0;
    }
    if (expr_has_unqualified_vref(e->l, vcol)) return 1;
    if (expr_has_unqualified_vref(e->r, vcol)) return 1;
    for (u32 i = 0; i < (u32)e->nargs && i < 8; i++)
        if (expr_has_unqualified_vref(e->args[i], vcol)) return 1;
    return 0;
}

/* walk the chain syntactically: at each join, is the ON referencing the
 * composite value column the executor would carry at that position? */
static int joins_vref_composite(ACatalog* cat, CteCtx* ctx,
                                 const ASqlStmt* s){
    char cur[A_NAME_MAX + 8];
    const char* vcol = NULL;
    int bc = find_cte(ctx, s->from_table->col);
    if (bc >= 0){
        if (ctx->ref[bc].two){
            name_copy(cur, sizeof cur, ctx->ref[bc].c1);
            vcol = cur;
        }
    } else {
        ATableDef d;
        if (a_catalog_lookup(cat, s->from_table->col, &d) != A_OK)
            return 1;   /* unresolvable here: the builder fails loudly */
        if (d.ncols >= 2){
            name_copy(cur, sizeof cur, d.cols[1].name);
            vcol = cur;
        }
    }
    for (u32 j = 0; j < s->n_joins; j++){
        if (expr_has_unqualified_vref(s->joins[j].cond, vcol))
            return 1;
        if (s->joins[j].join_kind == JK_INNER ||
            s->joins[j].join_kind == JK_LEFT){
            int cj = find_cte(ctx, s->joins[j].table);
            if (cj >= 0){
                if (ctx->ref[cj].two){
                    name_copy(cur, sizeof cur, ctx->ref[cj].c1);
                    vcol = cur;
                } else {
                    vcol = NULL;
                }
            } else {
                ATableDef d;
                if (a_catalog_lookup(cat, s->joins[j].table, &d) != A_OK)
                    return 1;
                if (d.ncols >= 2){
                    name_copy(cur, sizeof cur, d.cols[1].name);
                    vcol = cur;
                } else {
                    vcol = NULL;
                }
            }
        }
    }
    return 0;
}

/* Greedy min-intermediate join order over the reorder-safe class.
 *
 * Safety rails (derived from the frozen composite-carry rule — the last
 * INNER/LEFT join owns the projected v, so nothing may cross it):
 *   - reorder only queries with no LEFT and no ANTI joins (their row
 *     sets / v-carry depend on position);
 *   - no ON may reference the composite value column unqualified
 *     (alpha-query-15 — such references re-bind silently under a
 *     different order);
 *   - the syntactically-last INNER stays last (the v-producer);
 *   - every other INNER/SEMI orders greedily before it. INNER/SEMI
 *     commute over the final row set: an equi INNER contributes
 *     min(cur, R) rows, an SEMI/ANTI pass filters, and a non-equi NL
 *     cross-explodes, so the greedy prefers pure filters, then equi
 *     keys, then cross products. Ties break by syntactic index, which
 *     makes the v2.0 plans (uniform estimates) come out unchanged.
 * If any ON then fails to resolve under the new order, the builder
 * falls back to the syntactic order (see build_select). */
static void plan_join_order(ACatalog* cat, CteCtx* ctx, const ASqlStmt* s,
                            const char* b_al, u32* order){
    u32 n = s->n_joins;
    for (u32 i = 0; i < n; i++) order[i] = i;
    if (n < 2) return;
    for (u32 i = 0; i < n; i++){
        u8 jk = s->joins[i].join_kind;
        if (jk == JK_LEFT || jk == JK_ANTI) return;   /* keep syntactic */
        if (jk == JK_RIGHT || jk == JK_FULL) return;  /* A13: outer pair */
    }
    if (joins_vref_composite(cat, ctx, s)) return;    /* alpha-query-15 */
    int pinned = -1;
    for (int i = (int)n - 1; i >= 0; i--)
        if (s->joins[i].join_kind == JK_INNER){ pinned = i; break; }
    u8 used[8];
    memset(used, 0, sizeof used);
    if (pinned >= 0) used[pinned] = 1;
    u64 cur = A_PLAN_EST_ROWS;      /* uniform: no catalog row stats */
    /* alpha A6: per-side row estimates from the D1 stats — the equi
     * hash join contributes min(cur, rows(build side)) and the NL cross
     * explodes by the side's rows, so the greedy now puts the SMALLER
     * analyzed table first (it becomes the hash BUILD side at its join
     * position). Unanalyzed tables keep the uniform prior and the
     * v2.1 orderings byte-for-byte. */
    u64 rows[8];
    for (u32 j = 0; j < n; j++){
        rows[j] = A_PLAN_EST_ROWS;
        if (find_cte(ctx, s->joins[j].table) >= 0) continue; /* CTE: no
                                                   catalog stats (alpha) */
        ATableDef d;
        if (a_catalog_lookup(cat, s->joins[j].table, &d) == A_OK){
            ASqlStats st;
            if (a_sql_stats_get(cat, d.id, &st) == A_OK && st.nrows)
                rows[j] = st.nrows;
        }
    }
    u32 pos = 0;
    for (;;){
        int best = -1;
        u64 bestv = 0;
        for (u32 j = 0; j < n; j++){
            if (used[j]) continue;
            u64 est;
            u8 jk = s->joins[j].join_kind;
            if (jk != JK_INNER)
                est = cur;                          /* SEMI: pure filter */
            else if (join_equi_pre(s, j, b_al))
                est = cur < rows[j] ? cur : rows[j];
            else
                est = cur * rows[j];                /* NL cross estimate */
            if (best < 0 || est < bestv){ best = (int)j; bestv = est; }
        }
        if (best < 0) break;
        used[best] = 1;
        order[pos++] = (u32)best;
        cur = bestv;
    }
    if (pinned >= 0) order[pos++] = (u32)pinned;
}

/* ============================== main builder ============================ */

static u32 split_and(const ASqlExpr* w, const ASqlExpr** conj, u32 max);

static int hashable_cond(const ASqlExpr* c){
    if (!c || c->kind!=SX_BINOP || c->op!=SOP_EQ) return 0;
    int l0 = is_col_tag(c->l, TAG_0K) || is_col_tag(c->l, TAG_0V);
    int r0 = is_col_tag(c->r, TAG_0K) || is_col_tag(c->r, TAG_0V);
    int l1 = is_col_tag(c->l, TAG_1K) || is_col_tag(c->l, TAG_1V);
    int r1 = is_col_tag(c->r, TAG_1K) || is_col_tag(c->r, TAG_1V);
    return (l0 && r1) || (l1 && r0);
}

/* the real builder; a_plan_build owns cleanup so every error path after
 * the first scan node exists still releases the whole partial tree */
static int build_select(ACatalog* cat, const ASqlStmt* stmt,
                        const ARlsClaims* claims, CteCtx* outer,
                        APlan** out);
/* item 18: the self-reference mark on a P_SCAN_TEMP's table_id — the
 * executor's worklist scan (the pair must be identical in exec.c) */
#define A_RECUR_MARK (1ull << 62)

static int build_cte_plan(ACatalog* cat, const ARlsClaims* claims,
                          CteCtx* ctx, u32 idx, APlan** out){
    if (!ctx->ref[idx].recursive){
        CteCtx sub;
        memset(&sub, 0, sizeof sub);
        memcpy(sub.ref, ctx->ref, sizeof sub.ref);
        sub.n = idx;        /* a CTE sees only CTEs defined before it */
        return build_select(cat, ctx->ref[idx].sub, claims, &sub, out);
    }
    /* ---- item 18: seed UNION ALL term -> P_RECURSIVE ----
     * The worklist driver: kids[0] = the SEED (the body minus its
     * set_rhs, the same mutate-and-restore idiom the set-op path
     * uses); kids[1] = the TERM, built with THIS cte marked building —
     * every self-reference inside it lowers to the marked worklist scan
     * (P_SCAN_TEMP + A_RECUR_MARK, kids NULL) instead of recursing
     * into this builder. lo carries the depth cap (the AS OF tx slot
     * is unused on CTE statements), hi bit0 the cycle guard. */
    const ASqlStmt* body = ctx->ref[idx].sub;
    ctx->ref[idx].building = 1;
    ASqlStmt* mut = (ASqlStmt*)body;
    ASqlStmt* saved_rhs = mut->set_rhs;
    u8 saved_op = mut->set_op;
    u8 saved_all = mut->set_all;
    mut->set_rhs = NULL; mut->set_op = 0; mut->set_all = 0;
    APlan* seed = NULL;
    int rc = build_select(cat, body, claims, ctx, &seed);
    mut->set_rhs = saved_rhs; mut->set_op = saved_op;
    mut->set_all = saved_all;
    if (rc != A_OK){ ctx->ref[idx].building = 0; return rc; }
    APlan* term = NULL;
    rc = build_select(cat, saved_rhs, claims, ctx, &term);
    ctx->ref[idx].building = 0;
    if (rc != A_OK){ a_plan_free(seed); return rc; }
    APlan* p = pl_new(P_RECURSIVE);
    if (!p){ a_plan_free(seed); a_plan_free(term); return A_ERR_NOMEM; }
    p->kids[0] = seed;
    p->kids[1] = term;
    p->table_id = idx;
    p->lo = A_RECUR_DEPTH_DEF;    /* the depth cap */
    p->hi = 1;                    /* bit0: the cycle guard is ON */
    if (claims) p->claims = *claims;
    *out = p;
    return A_OK;
}

/* resolve the WHERE conjuncts of a no-join query into (scan cond) +
 * (escaped-LIKE P_FILTER) over an already-built base node. Shared by the
 * catalog single-table path (range pushdown aside) and the temp-CTE base. */
/* v2.1.2 alpha (alpha-query-04): split_and's overflow sentinel — the
 * callers reject with A_ERR_TOOBIG instead of silently dropping */
#define SPLIT_AND_OVERFLOW 0xFFFFFFFFu

static int attach_single_where(ACatalog* cat, const ASqlStmt* stmt,
                               const Res* res, APlan** root_io){
    if (!stmt->where) return A_OK;
    const ASqlExpr* conj[32];
    u32 nc = split_and(stmt->where, conj, 32);
    if (nc == SPLIT_AND_OVERFLOW) return A_ERR_TOOBIG;  /* alpha-query-04: fail loud */
    ASqlExpr* residual[32];
    ASqlExpr* esc[8];
    u32 nres = 0, nesc = 0;
    for (u32 i = 0; i < nc; i++){
        ASqlExpr* c = NULL;
        int rc = sx_resolve(conj[i], res, &c);
        if (rc != A_OK) return rc;
        if (has_esc_like(c)){
            if (nesc >= 8){ sx_free(c); return A_ERR_TOOBIG; }
            esc[nesc++] = c;
        } else {
            if (nres >= 32){ sx_free(c); return A_ERR_TOOBIG; }
            residual[nres++] = c;
        }
    }
    if (nres > 0){
        ASqlExpr* and = and_chain(residual, nres);
        if (!and) return A_ERR_NOMEM;
        (*root_io)->cond = and;
    }
    if (nesc > 0){
        ASqlExpr* and = and_chain(esc, nesc);
        if (!and) return A_ERR_NOMEM;
        APlan* f = pl_new(P_FILTER);
        if (!f){ sx_free(and); return A_ERR_NOMEM; }
        f->kids[0] = *root_io;
        f->cond = and;
        *root_io = f;
    }
    return A_OK;
}

/* base scan + join chain + WHERE filter, in a given join order.
 * The base-side Res is derived here (it must be re-derived per attempt:
 * the carry rule mutates it); res_out receives the final composite view.
 * base_def / jd[] are CALLER-OWNED STORAGE: Res column-name pointers
 * point into them and must stay live for the rest of the build (the
 * v2.0 function-scoped-def contract — the names dangle otherwise).
 * *out tracks the live tree for the caller's cleanup. */
static int build_from_joins(ACatalog* cat, const ASqlStmt* stmt,
                             const ARlsClaims* claims, CteCtx* ctx,
                             const u32* order, Res* res_out,
                             ATableDef* base_def, ATableDef* jd,
                             APlan** out){
    APlan* root = NULL;
    Res res;
    memset(&res, 0, sizeof res);
    int rc;

    /* ---- base side ---- */
    int cte_base = find_cte(ctx, stmt->from_table->col);
    if (cte_base >= 0){
        const CteRef* r = &ctx->ref[cte_base];
        /* item 18: THE SELF-REFERENCE — the recursive term's FROM is
         * the CTE being built: the marked worklist scan (the rows come
         * from the P_RECURSIVE driver's current iteration buffer; no
         * sub-plan, kids NULL) */
        if (r->building){
            root = pl_new(P_SCAN_TEMP);
            if (!root) return A_ERR_NOMEM;
            root->table_id = (u64)cte_base | (u64)A_RECUR_MARK;
            root->kids[0] = NULL;
            *out = root;
            const char* a0 = stmt->from_table->str
                              ? stmt->from_table->str
                              : stmt->from_table->col;
            res.k_alias = a0;
            res.k_col = r->c0;
            res.v_alias = a0;
            res.v_col = r->two ? r->c1 : NULL;
            if (stmt->n_joins == 0){
                rc = attach_single_where(cat, stmt, &res, &root);
                if (rc != A_OK) return rc;
                *out = root;
                *res_out = res;
                return A_OK;
            }
            goto cte_base_done;   /* the join chain continues below */
        }
        APlan* sp = NULL;
        rc = build_cte_plan(cat, claims, ctx, (u32)cte_base, &sp);
        if (rc != A_OK) return rc;
        root = pl_new(P_SCAN_TEMP);
        if (!root){ a_plan_free(sp); return A_ERR_NOMEM; }
        root->kids[0] = sp;
        root->table_id = (u64)cte_base;
        *out = root;
        const char* a0 = stmt->from_table->str ? stmt->from_table->str
                                                : stmt->from_table->col;
        res.k_alias = a0;
        res.k_col = r->c0;
        res.v_alias = a0;
        res.v_col = r->two ? r->c1 : NULL;
        /* a CTE base has no key range to push down: every WHERE conjunct
         * rides the temp scan's interpreted cond (escaped LIKEs split
         * into a P_FILTER exactly like the catalog path) */
        if (stmt->n_joins == 0){
            rc = attach_single_where(cat, stmt, &res, &root);
            if (rc != A_OK) return rc;
            *out = root;
            *res_out = res;
            return A_OK;
        }
    } else {
        const ATableDef* def = base_def;   /* caller-owned storage: the
                                            * Res name pointers must
                                            * outlive this function */
        if (stmt->n_joins == 0){
            /* single table: push key conjuncts into the scan range */
            const char* a0 = stmt->from_table->str ? stmt->from_table->str
                                                    : stmt->from_table->col;
            res.k_alias = a0;
            res.k_col = def->cols[0].name;
            res.v_alias = a0;
            res.v_col = def->cols[1].name;
            Range rg;
            range_init(&rg);
            ASqlExpr* residual[32];
            ASqlExpr* esc[8];
            u32 nres = 0, nesc = 0;
            if (stmt->where){
                const ASqlExpr* conj[32];
                u32 nc = split_and(stmt->where, conj, 32);
                if (nc == SPLIT_AND_OVERFLOW) return A_ERR_TOOBIG;  /* alpha-query-04 */
                for (u32 i = 0; i < nc; i++){
                    ASqlExpr* c = NULL;
                    int r2 = sx_resolve(conj[i], &res, &c);
                    if (r2 != A_OK) return r2;
                    range_conjunct(c, &rg);
                    /* only RANGE-BOUNDING operators may be consumed into
                     * the scan range: v2.0 classified every k-vs-num
                     * binop as choosable and silently dropped k != n
                     * (the differential catches it); NE now rides the
                     * residual cond */
                    int choosable = c->kind==SX_BINOP &&
                        (c->op==SOP_EQ || c->op==SOP_GE || c->op==SOP_GT ||
                         c->op==SOP_LE || c->op==SOP_LT) &&
                        ((is_col_tag(c->l, TAG_K) && c->r && c->r->kind==SX_NUM) ||
                         (is_col_tag(c->r, TAG_K) && c->l && c->l->kind==SX_NUM));
                    if (choosable){
                        sx_free(c);
                    } else if (has_esc_like(c)){
                        /* ESCAPE'd LIKEs never enter a JIT-compiled scan
                         * cond — they ride an interpreted P_FILTER */
                        if (nesc >= 8){ sx_free(c); return A_ERR_TOOBIG; }
                        esc[nesc++] = c;
                    } else {
                        if (nres >= 32){ sx_free(c); return A_ERR_TOOBIG; }
                        residual[nres++] = c;
                    }
                }
            }
            rc = scan_build(cat, def, &root);
            if (rc != A_OK) return rc;
            *out = root;
            if (rg.empty){ root->lo = 1; root->hi = 0; }
            else if (rg.any){
                u64 band = a_sql_band(def->id);
                root->lo = band | rg.lo;
                root->hi = band | rg.hi;
            }
            root->kind = (rg.any || rg.empty) ? P_SCAN_BTREE : P_SCAN_JIT;
            /* ---- alpha A4: the secondary-index pick ----
             * A value-column equality (`v == const`) with an index on
             * the value column and NO key-range conjunct (the key
             * range is strictly more selective when present) probes
             * the index instead of scanning. The residual conjuncts —
             * INCLUDING the equality — ride the cond as the MANDATORY
             * recheck (scope note 3: hash collisions are legal false
             * positives; the answer is never index-only). Escaped
             * LIKEs keep their interpreted P_FILTER above the probe. */
            if (!rg.any && !rg.empty && nres > 0){
                int eq_ordinal = -1;
                u64 eq_const = 0;
                for (u32 i = 0; i < nres; i++){
                    ASqlExpr* c = residual[i];
                    if (c->kind != SX_BINOP || c->op != SOP_EQ) continue;
                    if (is_col_tag(c->l, TAG_V) && c->r &&
                        c->r->kind == SX_NUM){
                        eq_ordinal = (int)i; eq_const = c->r->num; break;
                    }
                    if (is_col_tag(c->r, TAG_V) && c->l &&
                        c->l->kind == SX_NUM){
                        eq_ordinal = (int)i; eq_const = c->l->num; break;
                    }
                }
                if (eq_ordinal >= 0){
                    for (u32 oi = 0; oi < a_sql_index_count(cat, def->id);
                         oi++){
                        ASqlIndexDef xd;
                        if (a_sql_index_get(cat, def->id, oi, &xd) != A_OK)
                            break;
                        if (xd.col_index != 1) continue;
                        u64 h24 = a_sql_index_entry_key(eq_const, 0)
                                  >> A_SQL_KEY_BITS;
                        APlan* ip = pl_new(P_SCAN_INDEX);
                        if (!ip) return A_ERR_NOMEM;
                        ip->table_id = def->id;
                        ip->base_band = a_sql_band(def->id);
                        ip->lo = h24 << A_SQL_KEY_BITS;
                        ip->hi = (h24 << A_SQL_KEY_BITS) | A_SQL_KEY_MAX;
                        ip->est_rows = 1;   /* D1: ~nrows/2^24 per probe */
                        ip->terms[0] = sdup(xd.name);
                        ip->n_terms = 1;
                        if (!ip->terms[0]){ free(ip); return A_ERR_NOMEM; }
                        rc = rls_load(cat, def->id, ip);
                        if (rc != A_OK){
                            rls_unload(ip);
                            free(ip->terms[0]);
                            free(ip);
                            return rc;
                        }
                        /* the recheck owns ALL the residual conjuncts */
                        ASqlExpr* and = and_chain(residual, nres);
                        if (!and){
                            rls_unload(ip);
                            free(ip->terms[0]);
                            free(ip);
                            return A_ERR_NOMEM;
                        }
                        ip->cond = and;
                        /* the probe REPLACES the base scan built above:
                         * free it (it has no cond/terms yet; the residual
                         * conjuncts now live on ip->cond) */
                        a_plan_free(root);
                        root = ip;
                        *out = root;
                        goto idx_done;
                    }
                }
            }
            root->kind = (rg.any || rg.empty) ? P_SCAN_BTREE : P_SCAN_JIT;
            /* alpha D1: a range scan's estimate scales the table's row
             * count by the key range's share of the key space (the
             * linear model; empty ranges stay at the scan's base est —
             * execution emits nothing and EXPLAIN says so in rows) */
            if (root->kind == P_SCAN_BTREE && root->est_rows){
                ASqlStats st;
                if (a_sql_stats_get(cat, def->id, &st) == A_OK &&
                    st.nrows && st.kmax > st.kmin){
                    u64 span = st.kmax - st.kmin + 1;
                    u64 frac = rg.hi - rg.lo + 1;
                    root->est_rows = (st.nrows * frac + span - 1) / span;
                }
            }
            /* item 22: the feedback override — an OBSERVED count for
             * exactly this (table, lo, hi) shape beats every model
             * (plan.h's key law; the store arms only through the
             * ANALYZE 2.0 channel, so the batteries' first-look EXPLAIN
             * bytes stay identical) */
            {
                u64 fb;
                if (a_plan_feedback_get(def->id, root->lo, root->hi,
                                        &fb) == A_OK)
                    root->est_rows = fb;
            }
            if (nres > 0){
                ASqlExpr* and = and_chain(residual, nres);
                if (!and) return A_ERR_NOMEM;
                root->cond = and;
            }
        idx_done:                      /* alpha A4: the pick jumped here */
            if (nesc > 0){
                ASqlExpr* and = and_chain(esc, nesc);
                if (!and) return A_ERR_NOMEM;
                APlan* f = pl_new(P_FILTER);
                if (!f){ sx_free(and); return A_ERR_NOMEM; }
                f->kids[0] = root;
                f->cond = and;
                root = f;
                *out = root;
            }
            *res_out = res;
            return A_OK;     /* single-table path complete */
        }
        const char* a0 = stmt->from_table->str ? stmt->from_table->str
                                                : stmt->from_table->col;
        res.k_alias = a0;
        res.k_col = def->cols[0].name;
        res.v_alias = a0;
        res.v_col = def->cols[1].name;
        rc = scan_build(cat, def, &root);
        if (rc != A_OK) return rc;
        *out = root;
    }
cte_base_done:   /* item 18: the marked self-reference scan joins the
                   * chain below like any base side */

    /* ---- amendment A13's single-join law: an outer pair (RIGHT/FULL)
     * chained past a first join needs the tuple row model's composite
     * bookkeeping — refused LOUDLY here, before any resolution can
     * answer a different (misleading) error class */
    if (stmt->n_joins > 1){
        for (u32 q = 0; q < stmt->n_joins; q++){
            u8 jkq = stmt->joins[q].join_kind;
            if (jkq == JK_RIGHT || jkq == JK_FULL) return A_ERR_TOOBIG;
        }
    }

    /* ---- join chain in the given order ---- */
    for (u32 q = 0; q < stmt->n_joins; q++){
        u32 j = order[q];
        Res jres = res;
        ASqlExpr* jc = NULL;
        APlan* inner = NULL;
        ATableDef* jd1 = NULL;

        int cj = find_cte(ctx, stmt->joins[j].table);
        if (cj >= 0){
            const CteRef* r = &ctx->ref[cj];
            /* item 18: a recursive self-reference as a JOIN side needs
             * the term to scan the worklist in a non-base position —
             * the tuple row model's bookkeeping, refused loudly (the
             * FROM-base self-reference is the supported shape) */
            if (r->building) return A_ERR_TOOBIG;
            jres.d1 = NULL;
            jres.t1_c0 = r->c0;
            jres.t1_c1 = r->two ? r->c1 : NULL;
            jres.al1 = stmt->joins[j].alias ? stmt->joins[j].alias
                                             : stmt->joins[j].table;
            jres.al1b = (r->sub && r->sub->from_table)
                          ? (r->sub->from_table->str
                               ? r->sub->from_table->str
                               : r->sub->from_table->col)
                          : NULL;
            int r2 = sx_resolve(stmt->joins[j].cond, &jres, &jc);
            if (r2 != A_OK) return r2;
            if (!jc){ sx_free(jc); return A_ERR_TOOBIG; }
            APlan* sp = NULL;
            r2 = build_cte_plan(cat, claims, ctx, (u32)cj, &sp);
            if (r2 != A_OK){ sx_free(jc); return r2; }
            inner = pl_new(P_SCAN_TEMP);
            if (!inner){ a_plan_free(sp); sx_free(jc); return A_ERR_NOMEM; }
            inner->kids[0] = sp;
            inner->table_id = (u64)cj;
        } else {
            jd1 = &jd[q];
            int r2 = a_catalog_lookup(cat, stmt->joins[j].table, jd1);
            if (r2 != A_OK) return r2;
            jres.d1 = jd1;
            jres.t1_c0 = NULL;
            jres.t1_c1 = NULL;
            jres.al1 = stmt->joins[j].alias ? stmt->joins[j].alias
                                             : stmt->joins[j].table;
            jres.al1b = NULL;
            r2 = sx_resolve(stmt->joins[j].cond, &jres, &jc);
            if (r2 != A_OK) return r2;
            if (!jc){ sx_free(jc); return A_ERR_TOOBIG; }   /* ON required */
            r2 = scan_build(cat, jd1, &inner);
            if (r2 != A_OK){ sx_free(jc); return r2; }
        }

        /* ---- amendment A13: the outer pair ----
         * RIGHT [OUTER] lowers to a LEFT join with the sides swapped:
         * the JOIN table becomes the outer side (kids[0]) and the
         * accumulated FROM side becomes the inner (kids[1]) — the ON
         * tags swap with them (a pure pointer exchange over the plan's
         * own static tag strings), so the executor runs the SAME
         * JK_LEFT machinery and emits (join.k, from.v) for matches and
         * (join.k, 0) for the join table's unmatched rows — RIGHT's
         * exact null-producing semantics. FULL [OUTER] keeps the sides
         * and reaches the executor as JK_FULL: LEFT's emission plus
         * the unmatched-inner sweep. Both are SINGLE-JOIN shapes this
         * wave (a chain with an outer pair past the first position
         * needs the composite bookkeeping of a tuple row model —
         * refused with A_ERR_TOOBIG, honestly, never guessed). */
        u8 jk = stmt->joins[j].join_kind;
        if ((jk == JK_RIGHT || jk == JK_FULL) && stmt->n_joins > 1)
            return A_ERR_TOOBIG;

        /* P_JOIN_SEMI is reserved for the EXISTS/IN-subquery desugar:
         * every other SEMI/ANTI join keeps its v2.0 kind pair. The
         * desugar marks its synthetic joins with alias == table == the
         * synthetic CTE name; detect that by name prefix. */
        int is_subq = stmt->joins[j].table == stmt->joins[j].alias &&
                      strncmp(stmt->joins[j].table, "__sq", 4)==0;
        APlanKind jk_kind = hashable_cond(jc) ? P_JOIN_HASH : P_JOIN_NL;
        if (is_subq && (stmt->joins[j].join_kind == JK_SEMI ||
                        stmt->joins[j].join_kind == JK_ANTI))
            jk_kind = P_JOIN_SEMI;
        APlan* join = pl_new(jk_kind);
        if (!join){ sx_free(jc); a_plan_free(inner); return A_ERR_NOMEM; }
        if (jk == JK_RIGHT){
            /* the swap: outer = the join table, inner = the FROM side;
             * the ON tags follow the sides */
            sx_swap_join_tags(jc);
            join->kids[0] = inner;
            join->kids[1] = root;
            join->cond = jc;
            join->table_id = JK_LEFT;   /* the executor sees a LEFT */
        } else {
            join->kids[0] = root;
            join->kids[1] = inner;
            join->cond = jc;
            join->table_id = jk;
        }
        root = join;
        *out = root;

        /* composite carry rule: INNER/LEFT adopt the new inner's value
         * column; SEMI/ANTI pass the outer row through untouched;
         * RIGHT adopts the SWAPPED inner's (the FROM side's) value;
         * FULL adopts the inner's like LEFT */
        if (jk == JK_INNER || jk == JK_LEFT || jk == JK_FULL){
            res.v_alias = jres.al1;
            res.v_col = (cj >= 0) ? (ctx->ref[cj].two ? ctx->ref[cj].c1 : NULL)
                                    : jd1->cols[1].name;
        } else if (jk == JK_RIGHT){
            /* the composite key is the JOIN table's key (it is the
             * outer side now); the composite value is the FROM side's */
            res.k_alias = jres.al1;
            res.k_col = (cj >= 0) ? ctx->ref[cj].c0 : jd1->cols[0].name;
            /* v_alias/v_col keep pointing at the FROM side's value
             * column (the swapped inner) — they already do */
        }
    }

    /* WHERE over a join rides as a filter above the join tree (carried-
     * column semantics only; interpreted ev() handles LIKE+ESCAPE there) */
    if (stmt->where && stmt->n_joins > 0){
        ASqlExpr* wc = NULL;
        rc = sx_resolve(stmt->where, &res, &wc);
        if (rc != A_OK) return rc;
        APlan* f = pl_new(P_FILTER);
        if (!f){ sx_free(wc); return A_ERR_NOMEM; }
        f->kids[0] = root;
        f->cond = wc;
        root = f;
        *out = root;
    }
    *res_out = res;
    return A_OK;
}

/* split a WHERE tree into top-level AND conjuncts (left-to-right) */
static u32 split_and(const ASqlExpr* w, const ASqlExpr** conj, u32 max){
    /* v2.1.2 (net-query-32) fixed the SILENT >32-conjunct drop in
     * sql.c's desugar_where — but that path only runs when a subquery
     * exists, so a plain 40-conjunct WHERE still reached the planner
     * and was truncated HERE (alpha-query-04): rows violating
     * conjuncts 33+ were returned as matches. The planner now fails
     * loud, same law as the desugar: return SPLIT_AND_OVERFLOW and the
     * callers reject with A_ERR_TOOBIG ("WHERE too complex"). */
    u32 nc = 0;
    const ASqlExpr* stack[64];
    u32 sp = 0;
    if (!w) return 0;
    stack[sp++] = w;
    while (sp){
        const ASqlExpr* e = stack[--sp];
        if (e->kind==SX_BINOP && e->op==SOP_AND){
            if (sp >= 63) return SPLIT_AND_OVERFLOW;   /* never drop subtrees */
            stack[sp++] = e->r;
            stack[sp++] = e->l;
            continue;
        }
        if (nc >= max) return SPLIT_AND_OVERFLOW;     /* never drop conjuncts */
        conj[nc++] = e;
    }
    return nc;
}

static int build_select(ACatalog* cat, const ASqlStmt* stmt,
                        const ARlsClaims* claims, CteCtx* outer,
                        APlan** out){
    if (!cat || !stmt || !out) return A_ERR_IO;
    if (stmt->kind != SQL_SELECT) return A_ERR_TOOBIG;
    if (stmt->as_of_branch) return A_ERR_TOOBIG;
    /* ---- alpha D2: the set operation (UNION/INTERSECT/EXCEPT) ---- */
    if (stmt->set_rhs){
        const ASqlStmt* sides[2] = { stmt, stmt->set_rhs };
        if (sides[1]->set_rhs) return A_ERR_TOOBIG;  /* one level; a
                                                        * chain would
                                                        * bind left-assoc
                                                        * and is honest
                                                        * to reject until
                                                        * then */
        for (int i = 0; i < 2; i++){
            if (sides[i]->n_order || sides[i]->offset ||
                sides[i]->limit != A_U64_MAX)
                return A_ERR_TOOBIG;   /* SQL binds ORDER/LIMIT to the
                                        * compound result; the clauses
                                        * parsed into the side — honest
                                        * reject, never the wrong
                                        * binding */
            if (sides[i]->distinct) return A_ERR_TOOBIG;
        }
        APlan* lhs = NULL;
        /* the LHS is THIS statement minus its set_rhs (the side's own
         * clauses); the const tree is mutated and restored in the same
         * expression — the recursive build must not re-enter the
         * set-op path */
        ASqlStmt* mut = (ASqlStmt*)stmt;
        ASqlStmt* saved_rhs = mut->set_rhs;
        mut->set_rhs = NULL;
        int rc = build_select(cat, stmt, claims, outer, &lhs);
        mut->set_rhs = saved_rhs;
        if (rc != A_OK) return rc;
        APlan* rhs = NULL;
        rc = build_select(cat, stmt->set_rhs, claims, outer, &rhs);
        if (rc != A_OK){ a_plan_free(lhs); return rc; }
        APlan* so = pl_new(P_SETOP);
        if (!so){ a_plan_free(lhs); a_plan_free(rhs); return A_ERR_NOMEM; }
        ASqlExpr* c = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!c){ a_plan_free(lhs); a_plan_free(rhs); free(so);
                  return A_ERR_NOMEM; }
        c->kind = SX_FUNC;
        c->col = sdup(stmt->set_op == 1 ? "union"
                    : stmt->set_op == 2 ? "intersect" : "except");
        if (!c->col){ free(c); a_plan_free(lhs); a_plan_free(rhs);
                      free(so); return A_ERR_NOMEM; }
        c->op = stmt->set_all;         /* bit0 = ALL */
        so->kids[0] = lhs;
        so->kids[1] = rhs;
        so->cond = c;
        if (claims) so->claims = *claims;
        *out = so;
        return A_OK;
    }
    if (stmt->n_ctes > A_PL_CTE_MAX) return A_ERR_TOOBIG;
    if (!stmt->from_table || stmt->from_table->kind != SX_COL ||
        !stmt->from_table->col)
        return A_ERR_TOOBIG;

    /* ---- CTE registration (v2.1: WITH bodies are lowerable) ---- */
    CteCtx storage;
    CteCtx* ctx = &storage;
    memset(&storage, 0, sizeof storage);
    if (outer) storage = *outer;
    if (stmt->n_ctes > 0){
        for (u32 i = 0; i < stmt->n_ctes; i++){
            if (ctx->n >= A_PL_CTE_MAX) return A_ERR_TOOBIG;
            CteRef* r = &ctx->ref[ctx->n];
            memset(r, 0, sizeof *r);
            r->name = stmt->ctes[i].name;
            r->sub = stmt->ctes[i].sub;
            r->recursive = stmt->ctes[i].recursive;   /* item 18 */
            /* item 18: a recursive body carries its UNION ALL — the
             * SCHEMA is the SEED's (the lhs), so strip the set-op for
             * the schema read the same way the builder strips it for
             * the seed plan (mutate-and-restore, one expression) */
            ASqlStmt* mut18 = (ASqlStmt*)r->sub;
            ASqlStmt* sv_rhs = mut18->set_rhs;
            u8 sv_op = mut18->set_op, sv_all = mut18->set_all;
            if (r->recursive){
                mut18->set_rhs = NULL; mut18->set_op = 0; mut18->set_all = 0;
            }
            int rc = cte_schema(cat, ctx, r->sub, r);
            if (r->recursive){
                mut18->set_rhs = sv_rhs; mut18->set_op = sv_op;
                mut18->set_all = sv_all;
            }
            if (rc != A_OK) return rc;
            ctx->n++;
        }
    }

    /* ---- base table def (for the special top-k shapes) ---- */
    /* function-scoped storage: Res column-name pointers into base_def
     * and jd[] must outlive build_from_joins (the v2.0 contract) */
    ATableDef base_def;
    ATableDef jd[8];
    int have_def = 0;
    int rc = A_OK;
    if (find_cte(ctx, stmt->from_table->col) < 0){
        rc = a_catalog_lookup(cat, stmt->from_table->col, &base_def);
        if (rc != A_OK) return rc;
        have_def = 1;
        ATableDef* def = &base_def;

        /* special top-k shapes first (unchanged from v2.0) */
        {
            APlan* sp = NULL;
            rc = try_vector(cat, stmt, def, &sp);
            if (rc == A_OK || rc == A_ERR_NOMEM){ *out = sp; return rc; }
            if (rc != A_ERR_TOOBIG) return rc;   /* NOTFOUND propagates */
        }
        {
            APlan* sp = NULL;
            rc = try_fts(cat, stmt, def, &sp);
            if (rc == A_OK || rc == A_ERR_NOMEM){ *out = sp; return rc; }
            if (rc != A_ERR_TOOBIG) return rc;
        }
        /* general path needs a 2-column (k, v) table with a 1-column key */
        if (base_def.ncols != 2 || base_def.nkeycols != 1) return A_ERR_TOOBIG;
    }
    (void)have_def;

    /* ---- base + joins (+WHERE), greedy order with syntactic fallback ---- */
    const char* b_al = stmt->from_table->str ? stmt->from_table->str
                                             : stmt->from_table->col;
    u32 order[8];
    u32 nid[8];
    plan_join_order(cat, ctx, stmt, b_al, order);
    APlan* root = NULL;
    Res res;
    memset(&res, 0, sizeof res);
    rc = build_from_joins(cat, stmt, claims, ctx, order, &res,
                          &base_def, jd, &root);
    if (rc != A_OK){
        a_plan_free(root);
        root = NULL;
        memset(&res, 0, sizeof res);
        if (stmt->n_joins >= 2){
            /* an ON that referenced a position-dependent composite column
             * may fail under the greedy order: retry syntactic */
            int same = 1;
            for (u32 i = 0; i < stmt->n_joins; i++){
                nid[i] = i;
                if (order[i] != i) same = 0;
            }
            if (!same)
                rc = build_from_joins(cat, stmt, claims, ctx, nid,
                                      &res, &base_def, jd, &root);
        }
        if (rc != A_OK){
            a_plan_free(root);
            *out = NULL;
            return rc;
        }
    }
    *out = root;

    /* ---- window detection (v2.1) ---- */
    int win_item = -1;
    u32 n_win = 0;
    for (u32 i = 0; i < stmt->n_items; i++){
        const ASqlExpr* e = stmt->items[i].e;
        if (e && e->kind==SX_FUNC && e->path && window_name(e->col)){
            win_item = (int)i;
            n_win++;
        }
    }
    int has_window = (win_item >= 0);
    if (n_win > 1) return A_ERR_TOOBIG;

    /* ---- aggregate detection (unchanged from v2.0) ---- */
    u32 agg_item = 0xFFFFFFFFu;
    u32 n_aggs = 0;
    for (u32 i = 0; i < stmt->n_items; i++){
        const ASqlExpr* e = stmt->items[i].e;
        if (e && e->kind==SX_FUNC && e->col && agg_name(e->col)){
            agg_item = i;
            n_aggs++;
        }
    }
    if (n_aggs > 1) return A_ERR_TOOBIG;
    const char* agg_fn_name = (n_aggs == 1)
        ? stmt->items[agg_item].e->col : NULL;
    int grouped = stmt->n_group > 0;
    if (grouped && n_aggs == 0) return A_ERR_TOOBIG;
    if (n_aggs == 0 && stmt->having) return A_ERR_TOOBIG;  /* HAVING needs the agg path */

    if (has_window){
        if (n_aggs || grouped || stmt->having)
            return A_ERR_TOOBIG;
        const ASqlExpr* we = stmt->items[win_item].e;
        /* window fns take no arguments of their own: args hold the spec */
        int has_p = (we->op & 1) != 0;
        int has_o = (we->op & 2) != 0;
        int desc   = (we->op & 4) != 0;
        if ((u32)(has_p + has_o) != (u32)we->nargs)
            return A_ERR_TOOBIG;   /* window fn with arguments */
        /* resolve the spec TWICE: the P_SORT cond and the P_WINDOW cond
         * each own a private copy (plan trees own their expressions) */
        ASqlExpr* pe = NULL;
        ASqlExpr* oe = NULL;
        ASqlExpr* pe2 = NULL;
        ASqlExpr* oe2 = NULL;
        if (has_p){
            rc = sx_resolve(we->args[0], &res, &pe);
            if (rc != A_OK) return rc;
            rc = sx_resolve(we->args[0], &res, &pe2);
            if (rc != A_OK){ sx_free(pe); return rc; }
        }
        if (has_o){
            rc = sx_resolve(we->args[has_p ? 1 : 0], &res, &oe);
            if (rc != A_OK){ sx_free(pe); sx_free(pe2); return rc; }
            rc = sx_resolve(we->args[has_p ? 1 : 0], &res, &oe2);
            if (rc != A_OK){ sx_free(pe); sx_free(pe2); sx_free(oe); return rc; }
        }
        /* items: the window alone, or (base key column, window) — the
         * projection is the identity (k, rank) either way */
        for (u32 i = 0; i < stmt->n_items; i++){
            if ((int)i == win_item) continue;
            const ASqlExpr* e = stmt->items[i].e;
            ASqlExpr* c = NULL;
            if (!e || e->kind != SX_COL || !e->col) return A_ERR_TOOBIG;
            rc = sx_resolve(e, &res, &c);
            if (rc != A_OK) return rc;
            int ok = c && c->kind==SX_COL && c->col==TAG_K;
            sx_free(c);
            if (!ok) return A_ERR_TOOBIG;
        }
        /* P_SORT on (partition, order) — most significant first */
        if (pe || oe){
            /* alpha-query-11: pe2/oe2 are owned by NO node until the
             * P_WINDOW cond attaches them (net-query-34 fixed this leak
             * class for the resolved-to-attached window; these paths were
             * missed). Every failure below frees all four locals. */
            ASqlExpr* oc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
            if (!oc){ sx_free(pe); sx_free(oe); sx_free(pe2); sx_free(oe2);
                      return A_ERR_NOMEM; }
            oc->kind = SX_FUNC;
            oc->col = sdup("order");
            if (!oc->col){ free(oc); sx_free(pe); sx_free(oe);
                           sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
            if (pe) oc->args[oc->nargs++] = pe;
            if (oe){
                if (desc){
                    ASqlExpr* neg = negate_key(oe);
                    if (!neg){ sx_free(oc); sx_free(pe2); sx_free(oe2);
                               return A_ERR_NOMEM; }
                    oc->args[oc->nargs++] = neg;
                } else {
                    oc->args[oc->nargs++] = oe;
                }
            }
            APlan* so = pl_new(P_SORT);
            if (!so){ sx_free(oc); sx_free(pe2); sx_free(oe2);
                      return A_ERR_NOMEM; }
            so->kids[0] = root;
            so->cond = oc;
            root = so;
            *out = root;
        } else {
            sx_free(pe);
            sx_free(oe);
            sx_free(pe2);
            sx_free(oe2);
        }
        /* P_WINDOW streaming rank pass (owns the second spec copies) */
        APlan* wp = pl_new(P_WINDOW);
        if (!wp){ sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
        ASqlExpr* wc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!wc){ free(wp); sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
        wc->kind = SX_FUNC;
        wc->col = sdup(we->col);
        if (!wc->col){ free(wc); free(wp); sx_free(pe2); sx_free(oe2);
                       return A_ERR_NOMEM; }
        /* spec flags ride the node (bit0 partition, bit1 order): with
         * only an ORDER spec, args[0] is the order expression */
        wc->op = (u8)((has_p ? 1 : 0) | (has_o ? 2 : 0));
        if (has_p) wc->args[wc->nargs++] = pe2;
        if (has_o) wc->args[wc->nargs++] = oe2;
        wp->kids[0] = root;
        wp->cond = wc;
        root = wp;
        *out = root;
    }

    /* ---- GROUP BY key resolution ---- */
    const char* group_col = NULL;      /* original text of the group column */
    const char* group_tag = NULL;
    ASqlExpr* gexpr[A_PL_GROUP_MAX];   /* multi-key group expressions */
    u32 ng = 0;
    if (grouped){
        if (stmt->n_group == 1){
            const ASqlExpr* g = stmt->group_by[0];
            if (!g || g->kind != SX_COL || !g->col) return A_ERR_TOOBIG;
            ASqlExpr* gc = NULL;
            rc = sx_resolve(g, &res, &gc);
            if (rc != A_OK) return rc;
            if (gc->kind != SX_COL){ free(gc); return A_ERR_TOOBIG; }
            group_tag = gc->col;           /* static tag */
            group_col = g->col;
            free(gc);
        } else {
            if (stmt->n_group > A_PL_GROUP_MAX) return A_ERR_TOOBIG;
            for (u32 i = 0; i < stmt->n_group; i++){
                ASqlExpr* ge = NULL;
                rc = sx_resolve(stmt->group_by[i], &res, &ge);
                if (rc != A_OK) return rc;
                if (!ge){ return A_ERR_TOOBIG; }
                gexpr[ng++] = ge;
            }
        }
    }

    /* ---- aggregate node ---- */
    if (n_aggs == 1 && !grouped){
        /* bare whole-table aggregate: v2.0 P_AGG path */
        for (u32 i = 0; i < stmt->n_items; i++){
            if (i == agg_item) continue;
            return A_ERR_TOOBIG;
        }
        const ASqlExpr* ae = stmt->items[agg_item].e;
        const ASqlExpr* arg = ae->nargs >= 1 ? ae->args[0] : NULL;
        const char* atag = NULL;
        if (!arg) return A_ERR_TOOBIG;
        if (arg->kind==SX_COL && arg->col && strcmp(arg->col,"*")==0){
            atag = TAG_STAR;
        } else {
            ASqlExpr* ac = NULL;
            rc = sx_resolve(arg, &res, &ac);
            if (rc != A_OK) return rc;
            if (ac->kind != SX_COL){ free(ac); return A_ERR_TOOBIG; }
            atag = ac->col;
            free(ac);
        }
        APlan* agg = pl_new(P_AGG);
        if (!agg) return A_ERR_NOMEM;
        ASqlExpr* fc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!fc){ free(agg); return A_ERR_NOMEM; }
        fc->kind = SX_FUNC;
        fc->col = sdup(ae->col);
        fc->args[0] = sx_col(atag);
        fc->nargs = 1;
        if (!fc->col || !fc->args[0]){
            sx_free(fc); free(agg); return A_ERR_NOMEM;
        }
        agg->kids[0] = root;
        agg->cond = fc;
        root = agg;
        *out = root;
    } else if (n_aggs == 1 && grouped && ng == 0){
        /* single-column GROUP BY: v2.0 P_AGG path (group column echoed) */
        for (u32 i = 0; i < stmt->n_items; i++){
            if (i == agg_item) continue;
            const ASqlExpr* e = stmt->items[i].e;
            if (e && e->kind==SX_COL && e->col &&
                strcmp(e->col, group_col)==0)
                continue;
            return A_ERR_TOOBIG;
        }
        const ASqlExpr* ae = stmt->items[agg_item].e;
        const ASqlExpr* arg = ae->nargs >= 1 ? ae->args[0] : NULL;
        const char* atag = NULL;
        if (!arg) return A_ERR_TOOBIG;
        if (arg->kind==SX_COL && arg->col && strcmp(arg->col,"*")==0){
            atag = TAG_STAR;
        } else {
            ASqlExpr* ac = NULL;
            rc = sx_resolve(arg, &res, &ac);
            if (rc != A_OK) return rc;
            if (ac->kind != SX_COL){ free(ac); return A_ERR_TOOBIG; }
            atag = ac->col;
            free(ac);
        }
        APlan* agg = pl_new(P_AGG);
        if (!agg) return A_ERR_NOMEM;
        ASqlExpr* fc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!fc){ free(agg); return A_ERR_NOMEM; }
        fc->kind = SX_FUNC;
        fc->col = sdup(ae->col);
        fc->args[0] = sx_col(atag);
        fc->args[1] = sx_col(group_tag);
        fc->nargs = 2;
        if (!fc->col || !fc->args[0] || !fc->args[1]){
            sx_free(fc); free(agg); return A_ERR_NOMEM;
        }
        agg->kids[0] = root;
        agg->cond = fc;
        root = agg;
        *out = root;
    } else if (n_aggs == 1 && grouped && ng >= 2){
        /* multi-column GROUP BY: P_AGG_HASH. Group columns are folded
         * into the output key and are NOT recoverable, so the items may
         * be the aggregate alone (no group-column echo). */
        for (u32 i = 0; i < stmt->n_items; i++){
            if (i == agg_item) continue;
            return A_ERR_TOOBIG;
        }
        const ASqlExpr* ae = stmt->items[agg_item].e;
        const ASqlExpr* arg = ae->nargs >= 1 ? ae->args[0] : NULL;
        const char* atag = NULL;
        if (!arg) return A_ERR_TOOBIG;
        if (arg->kind==SX_COL && arg->col && strcmp(arg->col,"*")==0){
            atag = TAG_STAR;
        } else {
            ASqlExpr* ac = NULL;
            rc = sx_resolve(arg, &res, &ac);
            if (rc != A_OK) return rc;
            if (ac->kind != SX_COL){ free(ac); return A_ERR_TOOBIG; }
            atag = ac->col;
            free(ac);
        }
        APlan* agg = pl_new(P_AGG_HASH);
        if (!agg) return A_ERR_NOMEM;
        ASqlExpr* fc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!fc){ free(agg); return A_ERR_NOMEM; }
        fc->kind = SX_FUNC;
        fc->col = sdup(ae->col);
        if (!fc->col){ free(fc); free(agg); return A_ERR_NOMEM; }
        fc->args[0] = sx_col(atag);
        if (!fc->args[0]){ sx_free(fc); free(agg); return A_ERR_NOMEM; }
        fc->nargs = 1;
        for (u32 i = 0; i < ng; i++){
            fc->args[fc->nargs++] = gexpr[i];
            if (fc->nargs > 8){ sx_free(fc); free(agg); return A_ERR_TOOBIG; }
        }
        agg->kids[0] = root;
        agg->cond = fc;
        root = agg;
        *out = root;
    }

    /* ---- HAVING (post-aggregate) ---- */
    if (stmt->having){
        ASqlExpr* hc = NULL;
        rc = sx_postagg(stmt->having, group_col, agg_fn_name, &hc);
        if (rc != A_OK) return rc;
        APlan* f = pl_new(P_FILTER);
        if (!f){ sx_free(hc); return A_ERR_NOMEM; }
        f->kids[0] = root;
        f->cond = hc;
        root = f;
        *out = root;
    }

    /* ---- ORDER BY ---- */
    if (stmt->n_order > 0){
        if (stmt->n_order > 8) return A_ERR_TOOBIG;
        ASqlExpr* oc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
        if (!oc) return A_ERR_NOMEM;
        oc->kind = SX_FUNC;
        oc->col = sdup("order");
        if (!oc->col){ free(oc); return A_ERR_NOMEM; }
        for (u32 i = 0; i < stmt->n_order; i++){
            ASqlExpr* ke = NULL;
            const ASqlExpr* oe = stmt->order_by[i].e;
            if (has_window){
                /* post-window: the projected window fn resolves to "v";
                 * anything else resolves over (k, window result) */
                if (oe && oe->kind==SX_FUNC && oe->path && window_name(oe->col)){
                    ke = sx_col(TAG_V);
                    if (!ke){ sx_free(oc); return A_ERR_NOMEM; }
                } else {
                    rc = sx_resolve(oe, &res, &ke);
                    if (rc != A_OK){ sx_free(oc); return rc; }
                }
            } else if (n_aggs == 1){
                rc = sx_postagg(oe, group_col, agg_fn_name, &ke);
                if (rc != A_OK){ sx_free(oc); return rc; }
            } else {
                rc = sx_resolve(oe, &res, &ke);
                if (rc != A_OK){ sx_free(oc); return rc; }
            }
            if (!ke){ sx_free(oc); return A_ERR_TOOBIG; }
            if (stmt->order_by[i].desc){
                ASqlExpr* neg = negate_key(ke);
                if (!neg){ sx_free(oc); return A_ERR_NOMEM; }
                ke = neg;
            }
            oc->args[oc->nargs++] = ke;
        }
        APlan* so = pl_new(P_SORT);
        if (!so){ sx_free(oc); return A_ERR_NOMEM; }
        so->kids[0] = root;
        so->cond = oc;
        root = so;
        *out = root;
    }

    /* ---- projection (non-aggregate, non-star, non-window) ---- */
    if (n_aggs == 0 && !has_window && stmt->n_items > 0){
        if (stmt->n_items > 2) return A_ERR_TOOBIG;
        ASqlExpr* e0 = NULL;
        ASqlExpr* e1 = NULL;
        rc = sx_resolve(stmt->items[0].e, &res, &e0);
        if (rc != A_OK) return rc;
        if (!e0){ sx_free(e0); return A_ERR_TOOBIG; }
        if (stmt->n_items == 2){
            rc = sx_resolve(stmt->items[1].e, &res, &e1);
            if (rc != A_OK){ sx_free(e0); return rc; }
        }
        int identity = (stmt->n_items == 2)
            ? (is_col_tag(e0, TAG_K) && is_col_tag(e1, TAG_V))
            : is_col_tag(e0, TAG_V);
        if (stmt->distinct && stmt->n_items == 1)
            identity = 0;   /* alpha D2: DISTINCT dedups the projected
                             * PAIR — the 1-item identity keeps every
                             * distinct key, so `SELECT DISTINCT v`
                             * would never dedup. Force the projection
                             * (expr, expr): the pair dedups by the
                             * expression, which IS the SQL answer */
        if (identity){
            sx_free(e0);
            sx_free(e1);
        } else {
            APlan* pj = pl_new(P_PROJECT);
            if (!pj){ sx_free(e0); sx_free(e1); return A_ERR_NOMEM; }
            ASqlExpr* pc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
            if (!pc){ free(pj); sx_free(e0); sx_free(e1); return A_ERR_NOMEM; }
            pc->kind = SX_FUNC;
            pc->col = sdup("proj");
            if (!pc->col){ free(pc); free(pj); sx_free(e0); sx_free(e1); return A_ERR_NOMEM; }
            if (stmt->n_items == 2){
                pc->args[0] = e0; pc->args[1] = e1; pc->nargs = 2;
            } else if (stmt->distinct){
                /* a SECOND resolved copy: args[0] and args[1] must be
                 * independent trees (plan_free walks both) */
                ASqlExpr* e0b = NULL;
                rc = sx_resolve(stmt->items[0].e, &res, &e0b);
                if (rc != A_OK){ sx_free(e0); sx_free(e1); free(pc->col);
                                 free(pc); free(pj); return rc; }
                pc->args[0] = e0; pc->args[1] = e0b; pc->nargs = 2;
            } else {
                ASqlExpr* kcol = sx_col(TAG_K);
                if (!kcol){ free(pc->col); free(pc); free(pj); sx_free(e0); return A_ERR_NOMEM; }
                pc->args[0] = kcol; pc->args[1] = e0; pc->nargs = 2;
            }
            pj->kids[0] = root;
            pj->cond = pc;
            root = pj;
            *out = root;
        }
    }

    /* ---- alpha D2: SELECT DISTINCT ----
     * Wraps the finished projection/aggregate shape: distinct applies
     * to the SELECT list's rows (group rows when aggregated — a no-op
     * there but kept uniform). First-seen order; the sort below (if
     * any) already ran under the side's ORDER BY keys. */
    if (stmt->distinct){
        APlan* d = pl_new(P_DISTINCT);
        if (!d) return A_ERR_NOMEM;
        d->kids[0] = root;
        root = d;
        *out = root;
    }

    /* ---- LIMIT / OFFSET (limit == A_U64_MAX means no LIMIT clause) ---- */
    if (stmt->limit != A_U64_MAX || stmt->offset != 0){
        if (stmt->limit != A_U64_MAX && stmt->limit > 0xFFFFFFFFull)
            return A_ERR_TOOBIG;
        APlan* li = pl_new(P_LIMIT);
        if (!li) return A_ERR_NOMEM;
        li->kids[0] = root;
        li->lo = stmt->offset;
        li->top_k = (stmt->limit == A_U64_MAX) ? 0xFFFFFFFFu : (u32)stmt->limit;
        root = li;
        *out = root;
    }

    /* ---- session claims (copied; all-zero reads as "no session") ---- */
    if (claims) root->claims = *claims;

    *out = root;
    return A_OK;
}

int a_plan_build(ACatalog* cat, const ASqlStmt* stmt, const ARlsClaims* claims,
                 APlan** out){
    if (!out) return A_ERR_IO;
    APlan* p = NULL;
    int rc = build_select(cat, stmt, claims, NULL, &p);
    if (rc != A_OK){
        a_plan_free(p);
        *out = NULL;
        return rc;
    }
    *out = p;
    return A_OK;
}

/* ============================== explain ================================= */

/* the bounded text renderer (item 21: public — exec.c's registry labels
 * and the ANALYZE renderer write through the same law; the private Ex
 * twin is retired). over=1 means the buffer filled; callers map it to
 * A_ERR_TOOBIG. */
void a_plan_text_printf(APlanText* x, const char* fmt, ...){
    if (x->over) return;
    va_list ap;
    va_start(ap, fmt);
    int wn = vsnprintf(x->p + x->n, x->cap - x->n, fmt, ap);
    va_end(ap);
    if (wn < 0){ x->over = 1; return; }
    if ((u32)wn >= x->cap - x->n){
        x->n = x->cap - 1;
        x->over = 1;
        return;
    }
    x->n += (u32)wn;
}

static void explain_rec(const APlan* p, APlanText* x, u32 depth){
    if (!p) return;
    for (u32 i = 0; i < depth; i++) a_plan_text_printf(x, "  ");
    /* item 21: the label comes from the plan-node registry — the same
     * function EXPLAIN ANALYZE renders through, so the two can no longer
     * drift (the masked-kind dispatch law rides the lookup itself; the
     * alpha-query-10 fix is now structural). An unregistered kind renders
     * an empty body, exactly the pre-registry switch behavior. */
    const APlanNodeOps* ops = a_plan_node_ops(p->kind);
    if (ops && ops->label) ops->label(p, x);
    a_plan_text_printf(x, "\n");
    explain_rec(p->kids[0], x, depth + 1);
    explain_rec(p->kids[1], x, depth + 1);
}

int a_plan_explain(const APlan* p, char* buf, u32 cap){
    if (!p || !buf || cap == 0) return A_ERR_IO;
    buf[0] = '\0';
    APlanText x = { buf, cap, 0, 0 };
    explain_rec(p, &x, 0);
    return x.over ? A_ERR_TOOBIG : A_OK;
}

/* ===================== item 22: the feedback store ========================
 * A fixed open-addressing table keyed (db_key, table_id, lo, hi) ->
 * observed rows, 64 slots, oldest-insert eviction. Process-global,
 * single-threaded by the wire loop's law. The planner's estimate step
 * reads it; the 2.0 analyze channel writes it. No decay, no inference:
 * an observation IS the count that scan emitted — the whole mechanism,
 * per the no-ML amendment (the plan's NO-list row: "feedback-corrected
 * estimates"). */
typedef struct AFbKey { u64 tid, lo, hi; } AFbKey;
typedef struct AFbSlot { AFbKey k; u64 rows; u8 used; u64 stamp; } AFbSlot;
static AFbSlot g_fb[64];
static u64 g_fb_clock;

static u64 fb_hash(const AFbKey* k){
    return a_hash_mix64(a_hash_mix64(k->tid) ^
                        a_hash_mix64(k->lo + 0x9E3779B97F4A7C15ull) ^
                        a_hash_mix64(k->hi + 0xD1B54A32D192ED03ull));
}

void a_plan_feedback_record(const APlan* root,
                            const APlanAnalyze2* observed){
    if (!observed) return;
    for (u32 i = 0; i < observed->n && i < A_PLAN_A2_MAX; i++){
        const APlan* p = observed->nodes[i].node;
        if (!p) continue;
        APlanKind kd = a_plan_kind(p);
        if (kd != P_SCAN_BTREE && kd != P_SCAN_JIT && kd != P_SCAN_INDEX)
            continue;
        AFbKey k = { p->table_id, p->lo, p->hi };
        u64 h = fb_hash(&k) & 63;
        AFbSlot* victim = NULL;
        u64 oldest = A_U64_MAX;
        for (u32 t = 0; t < 64; t++){
            AFbSlot* s = &g_fb[(h + t) & 63];
            if (!s->used){ victim = s; break; }
            if (s->k.tid == k.tid && s->k.lo == k.lo && s->k.hi == k.hi){
                s->rows = observed->nodes[i].rows;   /* refresh in place */
                s->stamp = ++g_fb_clock;
                victim = NULL;
                break;
            }
            if (s->stamp < oldest){ oldest = s->stamp; victim = s; }
        }
        if (victim){
            victim->k = k;
            victim->rows = observed->nodes[i].rows;
            victim->stamp = ++g_fb_clock;
            victim->used = 1;
        }
    }
}

int a_plan_feedback_get(u64 table_id, u64 lo, u64 hi, u64* est){
    AFbKey k = { table_id, lo, hi };
    u64 h = fb_hash(&k) & 63;
    for (u32 t = 0; t < 64; t++){
        AFbSlot* s = &g_fb[(h + t) & 63];
        if (!s->used) break;
        if (s->k.tid == k.tid && s->k.lo == k.lo && s->k.hi == k.hi){
            *est = s->rows;
            return A_OK;
        }
    }
    return A_ERR_NOTFOUND;
}

void a_plan_feedback_reset(void){
    memset(g_fb, 0, sizeof g_fb);
    g_fb_clock = 0;
}

/* ===================== item 23: the plan JSON renderers ==================
 * The tree as JSON — the registry's op names (item 21's one-source law:
 * the JSON's "op" and the text renderer's label cannot drift), the
 * planner's est on scans, and — in the analyze form — the measured
 * rows and the inclusive ns from a_plan_analyze2. Bounded renderers:
 * A_ERR_TOOBIG on overflow, NUL-terminated, never truncated mid-token
 * (the over flag discards the tail write). Node payloads are op names
 * and unsigned integers — no string escaping exists or is needed. */

static void json_rec(const APlan* p, const APlanAnalyze2* a,
                     APlanText* x, int* over_depth){
    if (!p) return;
    if (*over_depth > 64){ x->over = 1; return; }   /* cycle guard */
    (*over_depth)++;
    const APlanNodeOps* ops = a_plan_node_ops(p->kind);
    const char* op = ops && ops->name ? ops->name : "P_?";
    a_plan_text_printf(x, "{\"op\":\"%s\"", op);
    APlanKind kd = a_plan_kind(p);
    if (kd == P_SCAN_BTREE || kd == P_SCAN_JIT || kd == P_SCAN_INDEX){
        if (p->est_rows)
            a_plan_text_printf(x, ",\"est\":%llu",
                               (unsigned long long)p->est_rows);
    }
    if (kd == P_LIMIT)
        a_plan_text_printf(x, ",\"k\":%u,\"offset\":%llu", p->top_k,
                           (unsigned long long)p->lo);
    if (a){
        /* the analyzed form: find this node's pre-order slot (the same
         * census order a_plan_analyze2 indexed) */
        for (u32 i = 0; i < a->n; i++){
            if (a->nodes[i].node == p){
                a_plan_text_printf(x, ",\"rows\":%llu,\"ns\":%llu",
                                   (unsigned long long)a->nodes[i].rows,
                                   (unsigned long long)a->nodes[i].ns);
                break;
            }
        }
    }
    if (p->kids[0] || p->kids[1]){
        a_plan_text_printf(x, ",\"kids\":[");
        if (x->over) return;
        json_rec(p->kids[0], a, x, over_depth);
        if (p->kids[1]){
            if (!x->over) a_plan_text_printf(x, ",");
            json_rec(p->kids[1], a, x, over_depth);
        }
        if (!x->over) a_plan_text_printf(x, "]");
    }
    if (!x->over) a_plan_text_printf(x, "}");
}

static int plan_json_common(const APlan* p, const APlanAnalyze2* a,
                            char* buf, u32 cap){
    if (!p || !buf || cap == 0) return A_ERR_IO;
    buf[0] = '\0';
    APlanText x = { buf, cap, 0, 0 };
    int depth = 0;
    json_rec(p, a, &x, &depth);
    return x.over ? A_ERR_TOOBIG : A_OK;
}

int a_plan_json(const APlan* p, char* buf, u32 cap){
    return plan_json_common(p, NULL, buf, cap);
}

int a_plan_analyze_json(const APlan* p, const APlanAnalyze2* a,
                        char* buf, u32 cap){
    if (!a) return A_ERR_IO;
    return plan_json_common(p, a, buf, cap);
}

/* ================================ free ================================== */

void a_plan_free(APlan* p){
    if (!p) return;
    a_plan_free(p->kids[0]);
    a_plan_free(p->kids[1]);
    if (p->cond) sx_free(p->cond);
    for (u32 i = 0; i < p->n_rls && i < 4; i++)
        a_rls_free(p->rls[i]);
    for (u32 i = 0; i < p->n_terms && i < 8; i++)
        free(p->terms[i]);
    if (p->qvec) free(p->qvec);
    free(p);
}

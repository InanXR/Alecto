/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sql.c — SQL frontend: lexer + recursive-descent parser producing the
 * frozen ASqlStmt AST (include/sql.h). PostgreSQL-compatible dialect
 * (wave-2 scope) plus the multi-model extensions (<=> <-> <#>, MATCH
 * ... AGAINST, ->> variant paths).
 *
 * =========================== ownership / allocation ======================
 * One bump ARENA per top-level statement holds every token text (column
 * names, aliases, string literals, window specs, IN-list texts). AST nodes
 * (ASqlStmt blocks, ASqlExpr) are individual callocs registered in a
 * per-statement registry that lives in the block header, so a_sql_free is
 * a flat walk with no recursion over expression depth. The steady parse
 * loop does no malloc per token beyond the AST nodes themselves:
 * identifiers are copied into the arena with a bump pointer and keywords
 * are matched in place (case-insensitive) without copying.
 *
 * Each ASqlStmt is allocated with a small header:
 *   [ SHdr | ASqlStmt ]  - SHdr carries the arena pointer, the expression
 * registry and the arena-ownership flag. Chain members (statements
 * separated by ';') own their arena; CTE/VIEW sub-statements share their
 * parent's arena with owner=0. a_sql_free() frees the whole chain, every
 * registered expression, every sub-statement block, and each owned arena.
 *
 * =========================== conventions (documented) ====================
 * - ASqlStmt.items / n_items are reused for RETURNING lists on DML: an
 *   empty items array (n_items == 0) means `*` in both SELECT and RETURNING.
 * - SELECT * parses to n_items == 0 (the frozen struct has no star flag).
 * - from_table is an SX_COL node: col = table name, str = alias (or NULL).
 * - join_kind bytes: 0=INNER, 1=LEFT, 2=SEMI, 3=ANTI (JK_* below).
 * - AS OF <tx> stores into as_of_tx (0 = mainline head, per exec.h);
 *   AS OF BRANCH <name> stores into as_of_branch (the planner rejects it:
 *   the frozen plan shape has no branch field).
 * - CREATE TABLE: cols[i] = column names; items[i].e = SX_NUM with num =
 *   AColType (catalog.h) | 0x100 when PRIMARY KEY, op = 1 when NOT NULL;
 *   stmt->limit = number of PRIMARY KEY columns (ATableDef.nkeycols).
 * - CREATE VIEW / LIVE VIEW: view name in stmt->table, body SELECT in
 *   ctes[0].sub (name = view name), n_ctes = 1.
 * - CREATE INDEX idx ON t (c): table = index name, from_table->col = t,
 *   cols[0] = c.
 * - INSERT: n_cols = tuple arity (explicit column list, or inferred from
 *   the first VALUES tuple and recorded with empty column-name strings),
 *   rows[] = n_rows FLATTENED value expressions (row-major), n_rows =
 *   flattened count, stmt->limit = number of tuples.
 * - UPDATE: cols[i] = SET target column names (i < n_set), set_vals[i] =
 *   the assigned expression.
 * - BRANCH name FROM parent [AS OF tx]: table = name, target_branch =
 *   parent, as_of_tx = tx.
 * - TRANSFER amount FROM debit TO credit [FLAGS n]: items[0].e = amount
 *   expression, items[1].e = debit account, items[2].e = credit account,
 *   set_vals[0] = flags (n_set is 0 or 1).
 * - Qualified references parse into a single SX_COL with col = "t.c"
 *   (one dot; the planner splits on it).
 * - SOP_IN: list[] holds the decimal texts of an all-numeric IN list,
 *   terminated by a NULL name. Any non-numeric element lowers at parse
 *   time to an OR-chain of equality comparisons.
 * - BETWEEN lowers at parse time to (x >= lo AND x <= hi).
 * - Negative literals stay symbolic: -5 parses as SX_UNOP(SOP_SUB,
 *   SX_NUM) (per the wave contract; evaluation wraps mod 2^64).
 * - Errors: 1-based byte offset of the offending token + message. On
 *   error the caller gets no statement to free (everything is released).
 */

#include "sql.h"
#include "plancache.h"   /* item 13/A12: the schema-mutation epoch bumps */
#include "catalog.h"     /* A_COL_* type codes for CREATE TABLE / ALTER */
#include "error.h"       /* alpha wave-3: the structured-error slot wiring */
#include "db.h"          /* alpha triggers: the commit hook + trig reads */
#include "edge.h"        /* alpha triggers: a_edge_lookup / a_edge_call */
#include "wasm_vm.h"     /* alpha triggers: the host imports */

/* ---- join kinds (join_kind byte in ASqlStmt.joins) ---- */
#define JK_INNER 0
#define JK_LEFT  1
#define JK_SEMI  2
#define JK_ANTI  3
/* amendment A13 (0.0.2): the outer-join pair. JK_RIGHT exists between
 * the parser and the planner (which lowers it to a swapped LEFT — it
 * never reaches the executor); JK_FULL reaches the executor's sweep */
#define JK_RIGHT 4
#define JK_FULL  5

/* ================================ arena ================================= */

typedef struct AChunk { struct AChunk* next; u32 used, cap; } AChunk;
typedef struct Arena { AChunk* head; } Arena;

#define AR_CHUNK (16u*1024u)

static Arena* ar_new(void){
    Arena* a = (Arena*)calloc(1, sizeof *a);
    return a;
}
static void ar_free(Arena* a){
    if (!a) return;
    AChunk* c = a->head;
    while (c){ AChunk* n = c->next; free(c); c = n; }
    free(a);
}
static void* ar_alloc(Arena* a, u32 n){
    n = (n + 7u) & ~(u32)7u;
    if (!a->head || a->head->cap - a->head->used < n){
        u32 cap = n > AR_CHUNK ? n : AR_CHUNK;
        AChunk* c = (AChunk*)malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = a->head; c->used = 0; c->cap = cap;
        a->head = c;
    }
    AChunk* c = a->head;
    void* p = (char*)c + sizeof *c + c->used;
    c->used += n;
    memset(p, 0, n);
    return p;
}
static char* ar_strn(Arena* a, const char* s, u32 n){
    char* p = (char*)ar_alloc(a, n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

/* ============================ statement header =========================== */

typedef struct SHdr {
    Arena*  ar;
    ASqlExpr** ex;      /* expression registry: free is a flat walk */
    u32     nex, ex_cap;
    int     owner;      /* chain members own their arena; sub-stmts do not */
    /* v2.1: EXISTS / IN-subquery bodies pending desugar into this
     * statement's ctes[] + joins[] (p_select_core runs the desugar) */
    ASqlStmt* pend[8];
    u32     npend;
} SHdr;

#define HDR(s) (((SHdr*)(s)) - 1)

#define PS_MAX_EXPRS   8192
#define PS_MAX_DEPTH   512
#define PS_STR_MAX     1024

/* copy an identifier into a fixed-width name field; reject overlong */
static int name_fit(char* dst, u32 cap, const char* src, u32 srclen){
    if (srclen + 1 > cap) return 0;
    memcpy(dst, src, srclen);
    dst[srclen] = '\0';
    return 1;
}

/* ================================= lexer ================================= */

typedef enum {
    T_EOF, T_IDENT, T_NUM, T_STR, T_PARAM,
    T_LP, T_RP, T_COMMA, T_SEMI, T_DOT,
    T_PLUS, T_MINUS, T_STAR, T_SLASH, T_PCT,
    T_EQ, T_NE, T_LT, T_LE, T_GT, T_GE,
    T_COS, T_L2, T_HASH, T_DOTQ, T_LB, T_RB,
    T_BAD,                      /* lexical error (never silently EOF) */
} TKind;

typedef struct {
    const char* src; u32 len; u32 pos;
    TKind k;
    u32 tpos;                       /* byte offset of the token start */
    u64 num;
    char id[80];                     /* identifier text (NUL-terminated) */
    u8  quoted;                      /* BUG-S3: 1 when the ident arrived in
                                       * "quotes": case preserved, never a
                                       * keyword (kw() refuses it) */
    const char* s; u32 slen;         /* string literal RAW span (no quotes) */
} Lex;

static int is_blank(char c){
    return c==' '||c=='\t'||c=='\n'||c=='\r'||c=='\f'||c=='\v';
}
static int id_start(char c){
    return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_';
}
static int id_char(char c){
    return id_start(c)||(c>='0'&&c<='9');
}

/* returns 0 on a bad token (lx.k = T_EOF marks the error) */
static int lex_next(Lex* lx){
    while (lx->pos < lx->len && is_blank(lx->src[lx->pos])) lx->pos++;
    lx->tpos = lx->pos;
    lx->quoted = 0;
    if (lx->pos >= lx->len || lx->src[lx->pos]=='\0'){ lx->k = T_EOF; return 1; }
    const char* p = lx->src + lx->pos;
    u32 rem = lx->len - lx->pos;
    char c = p[0];

    if (c=='('){ lx->pos++; lx->k = T_LP; return 1; }
    if (c==')'){ lx->pos++; lx->k = T_RP; return 1; }
    if (c==','){ lx->pos++; lx->k = T_COMMA; return 1; }
    if (c==';'){ lx->pos++; lx->k = T_SEMI; return 1; }
    if (c=='.'){ lx->pos++; lx->k = T_DOT; return 1; }
    if (c=='['){ lx->pos++; lx->k = T_LB; return 1; }
    if (c==']'){ lx->pos++; lx->k = T_RB; return 1; }
    if (c=='+'){ lx->pos++; lx->k = T_PLUS; return 1; }
    if (c=='*'){ lx->pos++; lx->k = T_STAR; return 1; }
    if (c=='/'){ lx->pos++; lx->k = T_SLASH; return 1; }
    if (c=='%'){ lx->pos++; lx->k = T_PCT; return 1; }
    if (c=='-'){
        if (rem>=3 && p[1]=='>' && p[2]=='>'){ lx->pos+=3; lx->k = T_DOTQ; return 1; }
        lx->pos++; lx->k = T_MINUS; return 1;
    }
    if (c=='<'){
        if (rem>=3 && p[1]=='=' && p[2]=='>'){ lx->pos+=3; lx->k = T_COS; return 1; }
        if (rem>=3 && p[1]=='-' && p[2]=='>'){ lx->pos+=3; lx->k = T_L2; return 1; }
        if (rem>=3 && p[1]=='#' && p[2]=='>'){ lx->pos+=3; lx->k = T_HASH; return 1; }
        if (rem>=2 && p[1]=='='){ lx->pos+=2; lx->k = T_LE; return 1; }
        if (rem>=2 && p[1]=='>'){ lx->pos+=2; lx->k = T_NE; return 1; }
        lx->pos++; lx->k = T_LT; return 1;
    }
    if (c=='>'){
        if (rem>=2 && p[1]=='='){ lx->pos+=2; lx->k = T_GE; return 1; }
        lx->pos++; lx->k = T_GT; return 1;
    }
    if (c=='!'){
        if (rem>=2 && p[1]=='='){ lx->pos+=2; lx->k = T_NE; return 1; }
        lx->k = T_BAD; return 0;
    }
    if (c=='='){
        if (rem>=2 && p[1]=='='){ lx->pos+=2; }
        else lx->pos++;
        lx->k = T_EQ; return 1;
    }
    if (c=='$'){
        /* $n parameter, 1-based */
        if (!(rem>=2 && p[1]>='0' && p[1]<='9')){ lx->k = T_BAD; return 0; }
        u64 v = 0; u32 i = 1;
        while (i < rem && p[i]>='0' && p[i]<='9'){
            v = v*10 + (u64)(p[i]-'0');
            if (v > 1000000ull){ lx->k = T_BAD; return 0; }
            i++;
        }
        if (v == 0){ lx->k = T_BAD; return 0; }  /* BUG-S1: $0 is not a
                                                  * parameter — the system is
                                                  * 1-based. The parser's
                                                  * T_PARAM guard and pgwire's
                                                  * substitution rejected it
                                                  * already; the lexer now
                                                  * holds the contract at the
                                                  * token source so no future
                                                  * consumer can index 0. */
        lx->pos += i; lx->num = v; lx->k = T_PARAM; return 1;
    }
    if (c=='\''){
        /* string literal; '' escapes a quote; unterminated is an error */
        u32 i = 1;
        for (;;){
            if (i >= rem){ lx->k = T_BAD; return 0; }
            if (p[i]=='\''){
                if (i+1 < rem && p[i+1]=='\''){ i += 2; continue; }
                break;
            }
            i++;
        }
        lx->s = p + 1; lx->slen = i - 1;
        lx->pos += i + 1;
        lx->k = T_STR; return 1;
    }
    if (c=='"'){
        /* BUG-S3: quoted identifier — case preserved, "" escapes a quote,
         * never a keyword (kw() refuses quoted tokens). One v1 law is
         * load-bearing here: qualified references compose into a single
         * "t.c" string (p_ident_expr) and the planner splits on the
         * FIRST dot (plan.c res_lookup), so a '.' inside a quoted name
         * cannot round-trip — rejected loudly here rather than silently
         * mis-resolved downstream. Zero-length names are rejected too
         * (PostgreSQL's rule). Per-context length caps downstream
         * (31-byte column fields, 95-byte table field) are the existing
         * name_fit ones and fail loudly. */
        u32 i = 1, j = 0;
        for (;;){
            if (i >= rem){ lx->k = T_BAD; return 0; }   /* unterminated */
            char qc = p[i];
            if (qc=='"'){
                if (i+1 < rem && p[i+1]=='"'){          /* "" -> " */
                    if (j >= sizeof lx->id - 1){ lx->k = T_BAD; return 0; }
                    lx->id[j++] = '"';
                    i += 2;
                    continue;
                }
                i++;
                break;
            }
            if (qc=='.'){ lx->k = T_BAD; return 0; }    /* the one-dot law */
            if (j >= sizeof lx->id - 1){ lx->k = T_BAD; return 0; }
            lx->id[j++] = qc;
            i++;
        }
        if (j == 0){ lx->k = T_BAD; return 0; }         /* "" is not a name */
        lx->id[j] = '\0';
        lx->pos += i;
        lx->quoted = 1;
        lx->k = T_IDENT; return 1;
    }
    if (c>='0' && c<='9'){
        u64 v = 0;
        if (rem>=2 && p[0]=='0' && (p[1]=='x'||p[1]=='X')){
            u32 i = 2;
            for (;;){
                if (i >= rem) break;
                char h = p[i];
                u64 d;
                if (h>='0'&&h<='9') d = (u64)(h-'0');
                else if (h>='a'&&h<='f') d = (u64)(h-'a'+10);
                else if (h>='A'&&h<='F') d = (u64)(h-'A'+10);
                else break;
                if (v > (A_U64_MAX - d)/16ull){ lx->k = T_BAD; return 0; }
                v = v*16 + d; i++;
            }
            if (i == 2){ lx->k = T_BAD; return 0; }   /* bare 0x */
            lx->pos += i; lx->num = v; lx->k = T_NUM; return 1;
        }
        u32 i = 0;
        for (;;){
            if (i >= rem || p[i]<'0' || p[i]>'9') break;
            u64 d = (u64)(p[i]-'0');
            if (v > (A_U64_MAX - d)/10ull){ lx->k = T_BAD; return 0; }
            v = v*10 + d; i++;
        }
        lx->pos += i; lx->num = v; lx->k = T_NUM; return 1;
    }
    if (id_start(c)){
        u32 i = 0;
        while (i < rem && id_char(p[i])){
            if (i >= sizeof lx->id - 1){ lx->k = T_BAD; return 0; }
            char ch = p[i];
            /* unquoted identifiers fold to lowercase (PostgreSQL rule);
             * keywords and column/table names therefore compare plainly */
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            lx->id[i] = ch;
            i++;
        }
        lx->id[i] = '\0';
        lx->pos += i;
        lx->k = T_IDENT; return 1;
    }
    lx->k = T_BAD; return 0;
}

/* case-insensitive keyword match on the current ident token */
static int kw(const Lex* lx, const char* k){
    /* BUG-S3: a quoted identifier never matches a keyword — "select" is
     * a column name, "AS" in quotes is an alias, not the AS operator */
    if (lx->k != T_IDENT || lx->quoted) return 0;
    u32 i = 0;
    for (;;){
        char a = k[i], b = lx->id[i];
        if (a=='\0') return b=='\0';
        if (b=='\0') return 0;
        if (a>='a'&&a<='z') a = (char)(a-'a'+'A');
        if (b>='a'&&b<='z') b = (char)(b-'a'+'A');
        if (a != b) return 0;
        i++;
    }
}

/* ================================ parser ================================= */

typedef struct Ps {
    Lex    lx;
    char*  err; u32 errcap; u32 errpos;
    Arena* ar;
    SHdr*  cur;                    /* current statement header */
    ASqlStmt* first;
    ASqlStmt** tail;
    int    depth;
    int    in_where;               /* v2.1: EXISTS/IN-subquery context */
} Ps;

static int ps_fail(Ps* ps, u32 pos, const char* fmt, ...){
    if (ps->errcap){
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(ps->err, ps->errcap, fmt, ap);
        va_end(ap);
        ps->err[ps->errcap-1] = '\0';
    }
    ps->errpos = pos ? pos : (ps->lx.tpos + 1);
    /* alpha wave-3 (the error system): mirror the failure into the
     * structured slot — the 1-based byte position wired here (epos's
     * contract, unchanged on the a_sql_parse surface), the catalog id
     * chosen from the message family, and a keyword "did you mean"
     * when the failing token is a plain identifier. The message
     * literals are the grammar's (the reactive agent's regions);
     * ps_fail only reads the formatted text. */
    a_err_raise_parse(ps->errcap ? ps->err : "", ps->errpos,
                      ps->lx.k == T_IDENT && !ps->lx.quoted
                          ? ps->lx.id : NULL);
    return -1;
}

static ASqlStmt* stmt_alloc(Ps* ps){
    SHdr* h = (SHdr*)calloc(1, sizeof(SHdr) + sizeof(ASqlStmt));
    if (!h) return NULL;
    h->ar = ps->ar;
    h->owner = 1;
    return (ASqlStmt*)(h + 1);
}

static ASqlExpr* ex_new(Ps* ps){
    SHdr* h = ps->cur;
    if (h->nex >= PS_MAX_EXPRS) return NULL;
    if (h->ex_cap == h->nex){
        u32 nc = h->ex_cap ? h->ex_cap*2 : 64;
        ASqlExpr** ne = (ASqlExpr**)realloc(h->ex, (size_t)nc * sizeof(ASqlExpr*));
        if (!ne) return NULL;
        h->ex = ne; h->ex_cap = nc;
    }
    ASqlExpr* e = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
    if (!e) return NULL;
    h->ex[h->nex++] = e;
    return e;
}

static char* ps_strn(Ps* ps, const char* s, u32 n){
    return ar_strn(ps->ar, s, n);
}
static char* ps_id(Ps* ps){
    return ar_strn(ps->ar, ps->lx.id, (u32)strlen(ps->lx.id));
}

/* string-literal token -> unescaped arena copy */
static char* ps_unescape(Ps* ps, u32* out_len){
    const char* s = ps->lx.s; u32 n = ps->lx.slen;
    if (n >= PS_STR_MAX) return NULL;
    char buf[PS_STR_MAX];
    u32 j = 0;
    for (u32 i = 0; i < n; ){
        buf[j++] = s[i];
        if (s[i]=='\'' && i+1 < n && s[i+1]=='\'') i++;
        i++;
    }
    buf[j] = '\0';
    char* p = ar_strn(ps->ar, buf, j);
    if (!p) return NULL;
    if (out_len) *out_len = j;
    return p;
}

/* ---- forward decls ---- */
static int p_expr(Ps*, ASqlExpr**);
static int p_select_core(Ps*, ASqlStmt*);
static int p_select_items(Ps*, ASqlStmt*);
static void free_stmt(ASqlStmt*);
static int p_subselect(Ps*, ASqlStmt**);

#define EFAIL(msg) return ps_fail(ps, ps->lx.tpos+1, msg)

/* parse a parenthesized SELECT as a sub-statement sharing this arena
 * (own expression registry, owner=0 — the desugar moves it into the
 * parent's ctes[] so free_stmt frees it with the parent). Current token
 * is SELECT. */
static int p_subselect(Ps* ps, ASqlStmt** out){
    /* 0.0.2 β-3 (amendment A25, the stack-depth law): subquery nesting
     * is RECURSION — each EXISTS/IN body is its own statement with its
     * own pend[] registry, so the per-statement "too many subqueries"
     * cap never bounded the CHAIN. 200K-deep EXISTS(EXISTS(...)) used
     * to walk p_select_core → p_subselect → p_select_core unbounded
     * into a SIGSEGV. The depth counter is shared with expression
     * nesting (ps->depth, PS_MAX_DEPTH=512): a statement's combined
     * expr+subquery depth is what the stack sees, and the cap fires as
     * the cataloged 54001 class (E0032 via "too deep"), never a crash.
     * Additive: only statements exceeding 512 COMBINED depth change
     * behavior — the pathological class this law exists to refuse. */
    if (ps->depth++ > PS_MAX_DEPTH){
        ps->depth--;
        return ps_fail(ps, ps->lx.tpos+1, "subquery nesting too deep");
    }
    SHdr* h = (SHdr*)calloc(1, sizeof(SHdr) + sizeof(ASqlStmt));
    if (!h){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "out of memory"); }
    h->ar = ps->ar; h->owner = 0;
    ASqlStmt* sub = (ASqlStmt*)(h + 1);
    sub->limit = A_U64_MAX;      /* no-LIMIT sentinel (p_stmt sets it
                                  * only for top-level statements) */
    SHdr* save = ps->cur;
    ps->cur = h;
    int rc = p_select_core(ps, sub);
    ps->cur = save;
    if (rc){
        /* v2.1.2 (net-query-33): the sub's core parse may have registered
         * nested EXISTS/IN bodies on h->pend[] — free them or each
         * pending ASqlStmt block (with its own ex[] registry) leaks on
         * every failed subselect parse. */
        for (u32 i = 0; i < h->npend && i < 8; i++)
            if (h->pend[i]) free_stmt(h->pend[i]);
        for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
        free(h->ex);
        free(h);
        ps->depth--;
        return rc;
    }
    *out = sub;
    ps->depth--;
    return 0;
}

/* ---------------- primaries ---------------- */

static int p_func_args(Ps*, ASqlExpr* f);

static int p_case(Ps* ps, ASqlExpr** out){
    /* current token is CASE */
    lex_next(&ps->lx);
    ASqlExpr* e = ex_new(ps);
    if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    e->kind = SX_CASE;
    for (;;){
        if (!kw(&ps->lx, "WHEN")) break;
        lex_next(&ps->lx);
        if (e->nargs >= 7) EFAIL("CASE: too many branches");
        if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
        int rc = p_expr(ps, &e->args[e->nargs]);
        ps->depth--;
        if (rc) return rc;
        e->nargs++;
        if (!kw(&ps->lx, "THEN")) EFAIL("expected THEN");
        lex_next(&ps->lx);
        if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
        rc = p_expr(ps, &e->args[e->nargs]);
        ps->depth--;
        if (rc) return rc;
        e->nargs++;
    }
    if (e->nargs == 0) EFAIL("CASE needs at least one WHEN");
    if (e->nargs % 2) EFAIL("CASE: WHEN without THEN");
    if (kw(&ps->lx, "ELSE")){
        if (e->nargs >= 8) EFAIL("CASE: too many branches");
        lex_next(&ps->lx);
        if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
        int rc = p_expr(ps, &e->args[e->nargs]);
        ps->depth--;
        if (rc) return rc;
        e->nargs++;
    }
    if (!kw(&ps->lx, "END")) EFAIL("expected END after CASE");
    lex_next(&ps->lx);
    *out = e;
    return 0;
}

/* MATCH(col) AGAINST('terms') — the current token is '(' (MATCH consumed) */
static int p_match(Ps* ps, ASqlExpr** out){
    lex_next(&ps->lx);               /* past '(' */
    if (ps->lx.k != T_IDENT) EFAIL("expected column in MATCH");
    ASqlExpr* col = ex_new(ps);
    if (!col) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    col->kind = SX_COL;
    if (!(col->col = ps_id(ps))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    lex_next(&ps->lx);
    if (ps->lx.k != T_RP) EFAIL("expected ')' after MATCH column");
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "AGAINST")) EFAIL("expected AGAINST");
    lex_next(&ps->lx);
    if (ps->lx.k != T_LP) EFAIL("expected '(' after AGAINST");
    lex_next(&ps->lx);
    if (ps->lx.k != T_STR) EFAIL("expected string literal in AGAINST");
    ASqlExpr* s = ex_new(ps);
    if (!s) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    s->kind = SX_STR;
    if (!(s->str = ps_unescape(ps, &s->str_len)))
        return ps_fail(ps, ps->lx.tpos+1, "string literal too long");
    lex_next(&ps->lx);
    if (ps->lx.k != T_RP) EFAIL("expected ')' after AGAINST string");
    lex_next(&ps->lx);
    ASqlExpr* f = ex_new(ps);
    if (!f) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    f->kind = SX_FUNC;
    if (!(f->col = ps_strn(ps, "match", 5))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    f->args[0] = col; f->args[1] = s; f->nargs = 2;
    *out = f;
    return 0;
}

/* identifier / function call / qualified column / variant path */
static int p_ident_expr(Ps* ps, ASqlExpr** out){
    char name[80];
    u32 namelen = (u32)strlen(ps->lx.id);
    int quoted = ps->lx.quoted;   /* BUG-S3: a quoted "exists" is a column,
                                   * not the EXISTS subquery operator */
    memcpy(name, ps->lx.id, namelen + 1);
    u32 npos = ps->lx.tpos;
    lex_next(&ps->lx);
    if (ps->lx.k != T_LP){
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, npos+1, "out of memory");
        e->kind = SX_COL;
        e->col = ar_strn(ps->ar, name, namelen);
        if (!e->col) return ps_fail(ps, npos+1, "out of memory");
        if (ps->lx.k == T_DOT){
            lex_next(&ps->lx);
            if (ps->lx.k == T_STAR) EFAIL("qualified star is not supported");
            if (ps->lx.k != T_IDENT) EFAIL("expected column after '.'");
            char q[168];
            u32 ln = (u32)strlen(ps->lx.id);
            if (namelen + 1 + ln >= sizeof q) EFAIL("qualified name too long");
            memcpy(q, name, namelen);
            q[namelen] = '.';
            memcpy(q + namelen + 1, ps->lx.id, ln + 1);
            e->col = ar_strn(ps->ar, q, namelen + 1 + ln);
            if (!e->col) return ps_fail(ps, npos+1, "out of memory");
            lex_next(&ps->lx);
        }
        if (ps->lx.k == T_DOTQ){
            lex_next(&ps->lx);
            if (ps->lx.k != T_STR) EFAIL("expected path string after ->>");
            e->kind = SX_VARIANT_PATH;
            e->path = ps_unescape(ps, NULL);
            if (!e->path) return ps_fail(ps, npos+1, "string literal too long");
            lex_next(&ps->lx);
        }
        *out = e;
        return 0;
    }
    ASqlExpr* f = ex_new(ps);
    if (!f) return ps_fail(ps, npos+1, "out of memory");
    f->kind = SX_FUNC;
    f->col = ar_strn(ps->ar, name, namelen);
    if (!f->col) return ps_fail(ps, npos+1, "out of memory");
    /* v2.1: EXISTS (SELECT ...) — parses a sub-statement (shared arena,
     * own expression registry) and registers it on the CURRENT
     * statement's pending list; p_select_core desugars the WHERE
     * conjunct into a synthetic CTE + SEMI/ANTI join. Correlated
     * conjuncts (referencing the outer FROM) are hoisted into the join
     * ON at desugar time. */
    if (strcmp(name, "exists") == 0 && !quoted && ps->lx.k == T_LP){
        if (!ps->in_where)
            EFAIL("EXISTS subqueries are supported in WHERE conjuncts only");
        lex_next(&ps->lx);               /* past '(' */
        if (!kw(&ps->lx, "SELECT")) EFAIL("expected SELECT in EXISTS");
        ASqlStmt* sub = NULL;
        int rc = p_subselect(ps, &sub);
        if (rc) return rc;
        if (ps->lx.k != T_RP){ free_stmt(sub); EFAIL("expected ')' after EXISTS subquery"); }
        if (ps->cur->npend >= 8){
            free_stmt(sub);
            EFAIL("too many subqueries per statement");
        }
        lex_next(&ps->lx);               /* consume ')' */
        f->num = (u64)(ps->cur->npend + 1);   /* 1-based registry slot */
        ps->cur->pend[ps->cur->npend++] = sub;
        *out = f;
        return 0;
    }
    int rc = p_func_args(ps, f);
    if (rc) return rc;
    if (kw(&ps->lx, "OVER")){
        lex_next(&ps->lx);
        if (ps->lx.k != T_LP) EFAIL("expected '(' after OVER");
        lex_next(&ps->lx);
        u32 start = ps->lx.tpos;
        /* v2.1: the window spec parses STRUCTURED — args[base+0] = the
         * PARTITION BY expression, args[base+1] = the ORDER BY one
         * (base = the function's own arguments, zero for the ranking
         * fns); op flags record presence + direction:
         *   bit0 = partition present, bit1 = order present, bit2 = DESC
         * path keeps the verbatim spec text (diagnostics + tests). */
        u32 base = f->nargs;
        u32 has_p = 0, has_o = 0; int desc = 0;
        if (kw(&ps->lx, "PARTITION")){
            lex_next(&ps->lx);
            if (!kw(&ps->lx, "BY")) EFAIL("expected BY after PARTITION");
            lex_next(&ps->lx);
            if (base + has_p + has_o >= 8) EFAIL("window spec too complex");
            if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
            int prc = p_expr(ps, &f->args[base]);
            ps->depth--;
            if (prc) return prc;
            f->nargs++;
            has_p = 1;
        }
        if (kw(&ps->lx, "ORDER")){
            lex_next(&ps->lx);
            if (!kw(&ps->lx, "BY")) EFAIL("expected BY after ORDER");
            lex_next(&ps->lx);
            if (base + has_p + has_o >= 8) EFAIL("window spec too complex");
            if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
            int prc = p_expr(ps, &f->args[base + has_p]);
            ps->depth--;
            if (prc) return prc;
            f->nargs++;
            has_o = 1;
            if (kw(&ps->lx, "DESC")){ desc = 1; lex_next(&ps->lx); }
            else if (kw(&ps->lx, "ASC")) lex_next(&ps->lx);
        }
        if (ps->lx.k != T_RP) EFAIL("expected ')' after window spec");
        u32 end = ps->lx.tpos;      /* at the matching ')' */
        f->op = (u8)((has_p ? 1 : 0) | (has_o ? 2 : 0) | (desc ? 4 : 0));
        f->path = ar_strn(ps->ar, ps->lx.src + start, end - start);
        if (!f->path) return ps_fail(ps, npos+1, "out of memory");
        lex_next(&ps->lx);          /* consume ')' */
    }
    *out = f;
    return 0;
}

static int p_func_args(Ps* ps, ASqlExpr* f){
    lex_next(&ps->lx);               /* past '(' */
    if (ps->lx.k == T_STAR){          /* COUNT(*) */
        ASqlExpr* star = ex_new(ps);
        if (!star) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        star->kind = SX_COL;
        if (!(star->col = ps_strn(ps, "*", 1))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        f->args[0] = star; f->nargs = 1;
        lex_next(&ps->lx);
    } else if (ps->lx.k != T_RP){
        for (;;){
            if (f->nargs >= 8) EFAIL("too many function arguments");
            if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
            int rc = p_expr(ps, &f->args[f->nargs]);
            ps->depth--;
            if (rc) return rc;
            f->nargs++;
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
    }
    if (ps->lx.k != T_RP) EFAIL("expected ')' after arguments");
    lex_next(&ps->lx);
    return 0;
}

static int p_primary(Ps* ps, ASqlExpr** out){
    Lex* lx = &ps->lx;
    switch (lx->k){
        case T_NUM: {
            ASqlExpr* e = ex_new(ps);
            if (!e) return ps_fail(ps, lx->tpos+1, "out of memory");
            e->kind = SX_NUM; e->num = lx->num;
            lex_next(lx);
            *out = e;
            return 0;
        }
        case T_STR: {
            ASqlExpr* e = ex_new(ps);
            if (!e) return ps_fail(ps, lx->tpos+1, "out of memory");
            e->kind = SX_STR;
            if (!(e->str = ps_unescape(ps, &e->str_len)))
                return ps_fail(ps, lx->tpos+1, "string literal too long");
            lex_next(lx);
            *out = e;
            return 0;
        }
        case T_PARAM: {
            if (lx->num == 0) return ps_fail(ps, lx->tpos+1, "$0: parameters are 1-based");
            ASqlExpr* e = ex_new(ps);
            if (!e) return ps_fail(ps, lx->tpos+1, "out of memory");
            e->kind = SX_PARAM; e->num = lx->num;
            lex_next(lx);
            *out = e;
            return 0;
        }
        case T_LP: {
            lex_next(lx);
            if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, lx->tpos+1, "expression too deep"); }
            int rc = p_expr(ps, out);
            ps->depth--;
            if (rc) return rc;
            if (lx->k != T_RP) EFAIL("expected ')'");
            lex_next(lx);
            return 0;
        }
        case T_MINUS: {
            lex_next(lx);
            ASqlExpr* e = ex_new(ps);
            if (!e) return ps_fail(ps, lx->tpos+1, "out of memory");
            e->kind = SX_UNOP; e->op = SOP_SUB;
            if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, lx->tpos+1, "expression too deep"); }
            int rc = p_primary(ps, &e->l);   /* unary minus binds tightest */
            ps->depth--;
            if (rc) return rc;
            *out = e;
            return 0;
        }
        case T_PLUS: {
            lex_next(lx);
            return p_primary(ps, out);
        }
        case T_LB: {
            /* vector literal: [e1, e2, ...] -> SX_FUNC "vec" */
            lex_next(lx);
            ASqlExpr* f = ex_new(ps);
            if (!f) return ps_fail(ps, lx->tpos+1, "out of memory");
            f->kind = SX_FUNC;
            if (!(f->col = ps_strn(ps, "vec", 3))) return ps_fail(ps, lx->tpos+1, "out of memory");
            for (;;){
                if (f->nargs >= 8) EFAIL("vector literal: too many elements");
                ASqlExpr* el = NULL;
                if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, lx->tpos+1, "expression too deep"); }
                int rc = p_expr(ps, &el);
                ps->depth--;
                if (rc) return rc;
                f->args[f->nargs++] = el;
                if (lx->k == T_COMMA){ lex_next(lx); continue; }
                break;
            }
            if (lx->k != T_RB) EFAIL("expected ']' in vector literal");
            if (f->nargs == 0) EFAIL("empty vector literal");
            lex_next(lx);
            *out = f;
            return 0;
        }
        case T_IDENT: {
            if (kw(lx, "CASE")){
                if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, lx->tpos+1, "expression too deep"); }
                int rc = p_case(ps, out);
                ps->depth--;
                return rc;
            }
            if (kw(lx, "MATCH")){
                Lex save = *lx;
                lex_next(lx);
                if (lx->k == T_LP){
                    if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, lx->tpos+1, "expression too deep"); }
                    int rc = p_match(ps, out);
                    ps->depth--;
                    return rc;
                }
                *lx = save;    /* a column named "match" */
                return p_ident_expr(ps, out);
            }
            return p_ident_expr(ps, out);
        }
        default:
            EFAIL("expected expression");
    }
}

static int p_mul(Ps* ps, ASqlExpr** out){
    ASqlExpr* l;
    if (p_primary(ps, &l)) return -1;
    for (;;){
        TKind k = ps->lx.k;
        if (k != T_STAR && k != T_SLASH && k != T_PCT){ *out = l; return 0; }
        u8 op = k==T_STAR ? SOP_MUL : k==T_SLASH ? SOP_DIV : SOP_MOD;
        lex_next(&ps->lx);
        ASqlExpr* r;
        if (p_primary(ps, &r)) return -1;
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_BINOP; e->op = op; e->l = l; e->r = r;
        l = e;
    }
}

static int p_add(Ps* ps, ASqlExpr** out){
    ASqlExpr* l;
    if (p_mul(ps, &l)) return -1;
    for (;;){
        TKind k = ps->lx.k;
        if (k != T_PLUS && k != T_MINUS){ *out = l; return 0; }
        u8 op = k==T_PLUS ? SOP_ADD : SOP_SUB;
        lex_next(&ps->lx);
        ASqlExpr* r;
        if (p_mul(ps, &r)) return -1;
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_BINOP; e->op = op; e->l = l; e->r = r;
        l = e;
    }
}

static int p_pred(Ps* ps, ASqlExpr** out){
    ASqlExpr* l;
    if (p_add(ps, &l)) return -1;

    /* IS [NOT] NULL */
    if (kw(&ps->lx, "IS")){
        lex_next(&ps->lx);
        int negate = 0;
        if (kw(&ps->lx, "NOT")){ negate = 1; lex_next(&ps->lx); }
        if (!kw(&ps->lx, "NULL")) EFAIL("expected NULL after IS");
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_UNOP;
        e->op = negate ? SOP_IS_NOT_NULL : SOP_IS_NULL;
        e->l = l;
        lex_next(&ps->lx);
        *out = e;
        return 0;
    }
    int negate = 0;
    if (kw(&ps->lx, "NOT")){
        /* postfix NOT: only BETWEEN / IN / LIKE may follow */
        Lex save = ps->lx;
        lex_next(&ps->lx);
        if (kw(&ps->lx, "BETWEEN") || kw(&ps->lx, "IN") || kw(&ps->lx, "LIKE")){
            negate = 1;
        } else {
            ps->lx = save;    /* leading NOT is handled by p_not */
            *out = l;
            return 0;
        }
    }

    if (kw(&ps->lx, "BETWEEN")){
        lex_next(&ps->lx);
        ASqlExpr *lo, *hi;
        if (p_add(ps, &lo)) return -1;
        if (!kw(&ps->lx, "AND")) EFAIL("BETWEEN needs AND");
        lex_next(&ps->lx);
        if (p_add(ps, &hi)) return -1;
        ASqlExpr* ge = ex_new(ps);
        ASqlExpr* le = ex_new(ps);
        ASqlExpr* and = ex_new(ps);
        if (!ge || !le || !and) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        ge->kind = le->kind = and->kind = SX_BINOP;
        ge->op = SOP_GE; ge->l = l; ge->r = lo;
        le->op = SOP_LE; le->l = l; le->r = hi;
        and->op = SOP_AND; and->l = ge; and->r = le;
        if (negate){
            ASqlExpr* nt = ex_new(ps);
            if (!nt) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            nt->kind = SX_UNOP; nt->op = SOP_NOT; nt->l = and;
            and = nt;
        }
        *out = and;
        return 0;
    }
    if (kw(&ps->lx, "IN")){
        lex_next(&ps->lx);
        if (ps->lx.k != T_LP) EFAIL("expected '(' after IN");
        lex_next(&ps->lx);
        /* v2.1: x IN (SELECT col FROM ...) — a one-column uncorrelated
         * subquery; the desugar lowers it to a SEMI join against a
         * synthetic CTE with ON <x> = <col> (NOT IN -> ANTI). */
        if (kw(&ps->lx, "SELECT")){
            if (!ps->in_where)
                EFAIL("IN subqueries are supported in WHERE conjuncts only");
            ASqlStmt* sub = NULL;
            int src = p_subselect(ps, &sub);
            if (src) return src;
            if (sub->n_items != 1 || !sub->items[0].e ||
                sub->items[0].e->kind != SX_COL || !sub->items[0].e->col){
                free_stmt(sub);
                EFAIL("IN subquery must select a single column");
            }
            if (ps->cur->npend >= 8){
                free_stmt(sub);
                EFAIL("too many subqueries per statement");
            }
            ASqlExpr* e = ex_new(ps);
            if (!e){ free_stmt(sub); return ps_fail(ps, ps->lx.tpos+1, "out of memory"); }
            e->kind = SX_FUNC;
            e->col = ps_strn(ps, "__insq", 6);
            if (!e->col){ free_stmt(sub); return ps_fail(ps, ps->lx.tpos+1, "out of memory"); }
            e->l = l;
            e->num = (u64)(ps->cur->npend + 1);
            ps->cur->pend[ps->cur->npend++] = sub;
            if (ps->lx.k != T_RP){ free_stmt(sub); EFAIL("expected ')' after IN subquery"); }
            lex_next(&ps->lx);
            if (negate){
                ASqlExpr* nt = ex_new(ps);
                if (!nt) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
                nt->kind = SX_UNOP; nt->op = SOP_NOT; nt->l = e;
                e = nt;
            }
            *out = e;
            return 0;
        }
        ASqlExpr* elems[16];
        u32 n = 0;
        for (;;){
            if (n >= 16) EFAIL("IN list: too many elements");
            if (p_expr(ps, &elems[n])) return -1;
            n++;
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
        if (ps->lx.k != T_RP) EFAIL("expected ')' after IN list");
        lex_next(&ps->lx);
        /* v2.1.2 net-query-31 (docs/bug-hunt/net-query-31.md): the mixed
         * list used to collapse to its LAST equality (`cur = eq` before
         * the OR node was formed destroyed the accumulated chain —
         * x IN ('a','b','c') parsed as x='c'), silently dropping every
         * other element. The lowering now has two correct shapes:
         *
         *  (a) every element folds to a u64 — numbers as-is, string
         *      literals as their <=8 little-endian value bytes (the exact
         *      value domain ev()'s LIKE matcher documents: "the value is
         *      its 8 little-endian bytes", so `name IN ('a','b')` and
         *      `name LIKE 'a'`/`'b'` agree). These ride the existing
         *      SOP_IN slot machinery end to end (ev's strtoull
         *      membership, the expanded-JIT bitmap, pev, sx_to_v1).
         *  (b) anything else ($n params, >8-byte or embedded-NUL
         *      strings) builds a correct left-associative OR-chain of
         *      equalities; non-foldable literals keep their SX_STR/
         *      SX_PARAM kind and the planner's existing honest reject
         *      answers them (unchanged behavior for k IN (1, $2, 3)). */
        int all_num = 1;
        for (u32 i = 0; i < n; i++)
            if (elems[i]->kind != SX_NUM){ all_num = 0; break; }
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        if (all_num){
            e->kind = SX_BINOP; e->op = SOP_IN; e->l = l;
            for (u32 i = 0; i < n; i++){
                char buf[24];
                int wn = snprintf(buf, sizeof buf, "%llu",
                                  (unsigned long long)elems[i]->num);
                if (wn < 0) wn = 0;
                e->list[i].name = ps_strn(ps, buf, (u32)wn);
                if (!e->list[i].name) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
                e->list[i].n = (u32)wn;
            }
        } else {
            /* can every element fold to a u64 slot? */
            int all_fold = 1;
            for (u32 i = 0; i < n; i++){
                if (elems[i]->kind == SX_NUM) continue;
                if (elems[i]->kind == SX_STR && elems[i]->str &&
                    elems[i]->str_len <= 8 &&
                    !memchr(elems[i]->str, 0, elems[i]->str_len)) continue;
                all_fold = 0; break;
            }
            if (all_fold){
                e->kind = SX_BINOP; e->op = SOP_IN; e->l = l;
                for (u32 i = 0; i < n; i++){
                    char buf[24];
                    u64 x;
                    if (elems[i]->kind == SX_NUM){
                        x = elems[i]->num;
                    } else {   /* SX_STR, <= 8 bytes, no NUL: pack LE */
                        x = 0;
                        for (u32 q = 0; q < elems[i]->str_len; q++)
                            x |= (u64)(u8)elems[i]->str[q] << (8 * q);
                    }
                    int wn = snprintf(buf, sizeof buf, "%llu",
                                      (unsigned long long)x);
                    if (wn < 0) wn = 0;
                    e->list[i].name = ps_strn(ps, buf, (u32)wn);
                    if (!e->list[i].name)
                        return ps_fail(ps, ps->lx.tpos+1, "out of memory");
                    e->list[i].n = (u32)wn;
                }
            } else {
                /* correct left-associative OR-chain; non-foldable
                 * elements keep their kind (the planner's existing
                 * SX_STR/SX_PARAM honest reject owns them) */
                ASqlExpr* cur = NULL;
                for (u32 i = 0; i < n; i++){
                    ASqlExpr* eq = ex_new(ps);
                    if (!eq) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
                    eq->kind = SX_BINOP; eq->op = SOP_EQ; eq->l = l; eq->r = elems[i];
                    if (!cur){ cur = eq; continue; }
                    ASqlExpr* or = ex_new(ps);
                    if (!or) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
                    or->kind = SX_BINOP; or->op = SOP_OR; or->l = cur; or->r = eq;
                    cur = or;
                }
                e = cur;
            }
        }
        if (negate){
            ASqlExpr* nt = ex_new(ps);
            if (!nt) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            nt->kind = SX_UNOP; nt->op = SOP_NOT; nt->l = e;
            e = nt;
        }
        *out = e;
        return 0;
    }
    if (kw(&ps->lx, "LIKE")){
        lex_next(&ps->lx);
        ASqlExpr* r;
        if (p_add(ps, &r)) return -1;
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_BINOP; e->op = SOP_LIKE; e->l = l; e->r = r;
        /* v2.1: LIKE <pat> ESCAPE '<char>' — the escape char rides
         * list[0] (a 1-char arena string); NULL list[0] = no clause */
        if (kw(&ps->lx, "ESCAPE")){
            lex_next(&ps->lx);
            if (ps->lx.k != T_STR) EFAIL("expected string literal after ESCAPE");
            char* esc = ps_unescape(ps, NULL);
            if (!esc) return ps_fail(ps, ps->lx.tpos+1, "string literal too long");
            if (esc[0] == '\0' || esc[1] != '\0')
                EFAIL("ESCAPE must be a single character");
            e->list[0].name = esc;
            e->list[0].n = 1;
            lex_next(&ps->lx);
        }
        if (negate){
            ASqlExpr* nt = ex_new(ps);
            if (!nt) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            nt->kind = SX_UNOP; nt->op = SOP_NOT; nt->l = e;
            e = nt;
        }
        *out = e;
        return 0;
    }

    /* comparison operators (incl. the multi-model ops) */
    ASqlOp op;
    switch (ps->lx.k){
        case T_EQ:  op = SOP_EQ; break;
        case T_NE:  op = SOP_NE; break;
        case T_LT:  op = SOP_LT; break;
        case T_LE:  op = SOP_LE; break;
        case T_GT:  op = SOP_GT; break;
        case T_GE:  op = SOP_GE; break;
        case T_COS: op = SOP_COSINE; break;
        case T_L2:  op = SOP_L2; break;
        case T_HASH: op = SOP_DOT; break;
        default: *out = l; return 0;
    }
    lex_next(&ps->lx);
    ASqlExpr* r;
    if (p_add(ps, &r)) return -1;
    ASqlExpr* e = ex_new(ps);
    if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    e->kind = SX_BINOP; e->op = op; e->l = l; e->r = r;
    *out = e;
    return 0;
}

static int p_not(Ps* ps, ASqlExpr** out){
    if (kw(&ps->lx, "NOT")){
        lex_next(&ps->lx);
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_UNOP; e->op = SOP_NOT;
        if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
        int rc = p_not(ps, &e->l);
        ps->depth--;
        if (rc) return rc;
        *out = e;
        return 0;
    }
    return p_pred(ps, out);
}

static int p_and(Ps* ps, ASqlExpr** out){
    ASqlExpr* l;
    if (p_not(ps, &l)) return -1;
    while (kw(&ps->lx, "AND")){
        lex_next(&ps->lx);
        ASqlExpr* r;
        if (p_not(ps, &r)) return -1;
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_BINOP; e->op = SOP_AND; e->l = l; e->r = r;
        l = e;
    }
    *out = l;
    return 0;
}

static int p_expr(Ps* ps, ASqlExpr** out){
    ASqlExpr* l;
    if (p_and(ps, &l)) return -1;
    while (kw(&ps->lx, "OR")){
        lex_next(&ps->lx);
        ASqlExpr* r;
        if (p_and(ps, &r)) return -1;
        ASqlExpr* e = ex_new(ps);
        if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        e->kind = SX_BINOP; e->op = SOP_OR; e->l = l; e->r = r;
        l = e;
    }
    *out = l;
    return 0;
}

/* ---------------- shared clause helpers ---------------- */

/* reserved words that end a bare-alias position */
static int reserved_alias(const Lex* lx){
    static const char* rsv[] = {
        "FROM","WHERE","GROUP","HAVING","ORDER","LIMIT","OFFSET","AS","OF",
        "UNION","INTERSECT","EXCEPT","DISTINCT",
        "JOIN","INNER","LEFT","OUTER","SEMI","ANTI","ON","RETURNING",
        "AND","OR","NOT","BETWEEN","IN","IS","LIKE","CASE","WHEN","THEN",
        "ELSE","END","ASC","DESC","BY","BRANCH","INTO","VALUES","SET","WITH",
        "AGAINST","MATCH","OVER","SELECT","RIGHT","FULL","CROSS","USING",
        "NATURAL",
    };
    for (size_t i = 0; i < sizeof rsv/sizeof *rsv; i++)
        if (kw(lx, rsv[i])) return 1;
    return 0;
}

/* table ref: ident [AS ident | ident] -> SX_COL{col=name, str=alias} */
static int p_table_ref(Ps* ps, ASqlExpr** out){
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    ASqlExpr* e = ex_new(ps);
    if (!e) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    e->kind = SX_COL;
    if (!(e->col = ps_id(ps))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    lex_next(&ps->lx);
    if (kw(&ps->lx, "AS")){
        /* AS starts an alias — unless it is the AS OF time-travel clause */
        Lex save = ps->lx;
        lex_next(&ps->lx);
        if (kw(&ps->lx, "OF")){
            ps->lx = save;
        } else {
            if (ps->lx.k != T_IDENT) EFAIL("expected alias after AS");
            if (!(e->str = ps_id(ps))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        }
    } else if (ps->lx.k == T_IDENT && !reserved_alias(&ps->lx)){
        if (!(e->str = ps_id(ps))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        lex_next(&ps->lx);
    }
    *out = e;
    return 0;
}

/* select / returning items; n_items == 0 encodes `*` */
static int p_select_items(Ps* ps, ASqlStmt* s){
    if (ps->lx.k == T_STAR){
        lex_next(&ps->lx);
        return 0;
    }
    for (;;){
        if (s->n_items >= 32) EFAIL("too many select items");
        ASqlExpr* e = NULL;
        if (p_expr(ps, &e)) return -1;
        s->items[s->n_items].e = e;
        if (kw(&ps->lx, "AS")){
            lex_next(&ps->lx);
            if (ps->lx.k != T_IDENT) EFAIL("expected alias after AS");
            char* a = ps_id(ps);
            if (!a) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            s->items[s->n_items].alias[0] = a;
            lex_next(&ps->lx);
        } else if (ps->lx.k == T_IDENT && !reserved_alias(&ps->lx)){
            char* a = ps_id(ps);
            if (!a) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            s->items[s->n_items].alias[0] = a;
            lex_next(&ps->lx);
        }
        s->n_items++;
        if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
        break;
    }
    return 0;
}

static int p_join_clause(Ps* ps, ASqlStmt* s){
    for (;;){
        u8 kind = JK_INNER;
        if (kw(&ps->lx, "INNER")){
            lex_next(&ps->lx);
        } else if (kw(&ps->lx, "LEFT")){
            lex_next(&ps->lx);
            if (kw(&ps->lx, "OUTER")) lex_next(&ps->lx);
            kind = JK_LEFT;
        } else if (kw(&ps->lx, "RIGHT")){
            /* amendment A13: RIGHT [OUTER] JOIN — the planner lowers it
             * to a LEFT join with the sides swapped; JK_RIGHT reaches
             * the planner for the bookkeeping, never the executor */
            lex_next(&ps->lx);
            if (kw(&ps->lx, "OUTER")) lex_next(&ps->lx);
            kind = JK_RIGHT;
        } else if (kw(&ps->lx, "FULL")){
            /* amendment A13: FULL [OUTER] JOIN — LEFT + the unmatched-
             * inner sweep (the executor's JK_FULL) */
            lex_next(&ps->lx);
            if (kw(&ps->lx, "OUTER")) lex_next(&ps->lx);
            kind = JK_FULL;
        } else if (kw(&ps->lx, "SEMI")){
            lex_next(&ps->lx);
            kind = JK_SEMI;
        } else if (kw(&ps->lx, "ANTI")){
            lex_next(&ps->lx);
            kind = JK_ANTI;
        } else if (kw(&ps->lx, "CROSS")){
            EFAIL("CROSS joins are not supported");
        }
        if (!kw(&ps->lx, "JOIN")) return 0;   /* no more joins */
        if (s->n_joins >= 8) EFAIL("too many joins");
        lex_next(&ps->lx);
        u32 tpos = ps->lx.tpos;
        if (ps->lx.k != T_IDENT) EFAIL("expected table name after JOIN");
        u32 tn = (u32)strlen(ps->lx.id);
        char* tname = ps_id(ps);
        if (!tname) return ps_fail(ps, tpos+1, "out of memory");
        lex_next(&ps->lx);
        char* alias = NULL;
        if (kw(&ps->lx, "AS")){
            lex_next(&ps->lx);
            if (ps->lx.k != T_IDENT) EFAIL("expected alias after AS");
            alias = ps_id(ps);
            if (!alias) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        } else if (ps->lx.k == T_IDENT && !reserved_alias(&ps->lx)){
            alias = ps_id(ps);
            if (!alias) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        }
        (void)tn;
        if (!kw(&ps->lx, "ON")) EFAIL("JOIN requires ON");
        lex_next(&ps->lx);
        ASqlExpr* cond = NULL;
        if (ps->depth++ > PS_MAX_DEPTH){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "expression too deep"); }
        int rc = p_expr(ps, &cond);
        ps->depth--;
        if (rc) return rc;
        s->joins[s->n_joins].cond = cond;
        s->joins[s->n_joins].join_kind = kind;
        s->joins[s->n_joins].table = tname;
        s->joins[s->n_joins].alias = alias;
        s->n_joins++;
    }
}

/* ---------------- v2.1: EXISTS / IN-subquery desugar ---------------- */

/* does this (unresolved) expression reference a column qualified by the
 * outer FROM name or alias? (Correlation detection for hoisting.) */
static int outer_ref(const ASqlExpr* e, const char* oname, const char* oalias){
    if (!e) return 0;
    if (e->kind == SX_COL && e->col){
        const char* dot = strchr(e->col, '.');
        if (dot){
            u32 ql = (u32)(dot - e->col);
            int hit = 0;
            if (oname && strlen(oname) == ql && memcmp(e->col, oname, ql)==0)
                hit = 1;
            if (!hit && oalias && strlen(oalias) == ql &&
                memcmp(e->col, oalias, ql)==0)
                hit = 1;
            if (hit) return 1;
        }
    }
    if (outer_ref(e->l, oname, oalias) || outer_ref(e->r, oname, oalias))
        return 1;
    for (u32 i = 0; i < e->nargs && i < 8; i++)
        if (outer_ref(e->args[i], oname, oalias)) return 1;
    return 0;
}

/* the subquery desugar's markers: p_exists / the IN-subquery producer
 * register the body statement on the CURRENT header's pend[] and stamp
 * the 1-based registry slot into e->num — num > 0 is what separates a
 * REGISTERED subquery (p_select_core desugars it into ctes[]+joins[])
 * from a plain function call the planner would reject as unknown. */
static int is_exists_fn(const ASqlExpr* e){
    return e && e->kind == SX_FUNC && e->col &&
           strcmp(e->col, "exists") == 0 && e->num > 0;
}
static int is_insq_fn(const ASqlExpr* e){
    return e && e->kind == SX_FUNC && e->col &&
           strcmp(e->col, "__insq") == 0 && e->num > 0;
}

/* AND-chain of parser exprs (registry-owned; the planner re-resolves) */
static ASqlExpr* pand(Ps* ps, ASqlExpr** list, u32 n){
    if (n == 0) return NULL;
    ASqlExpr* acc = list[0];
    for (u32 i = 1; i < n; i++){
        ASqlExpr* a = ex_new(ps);
        if (!a) return NULL;
        a->kind = SX_BINOP; a->op = SOP_AND;
        a->l = acc; a->r = list[i];
        acc = a;
    }
    return acc;
}

/* Lower WHERE EXISTS(...) / WHERE x IN (SELECT ...) / NOT-forms into
 * synthetic CTEs + SEMI/ANTI joins on this statement:
 *
 *   WHERE EXISTS (SELECT ... FROM u WHERE <inner> AND <corr>)
 *     -> WITH __sq0 AS (SELECT ... FROM u WHERE <inner>)
 *        ... SEMI JOIN __sq0 ON <corr>
 *
 * Correlated conjuncts (referencing the outer FROM by name/alias) hoist
 * into the join ON; uncorrelated subqueries get "1 = 1". IN-subqueries
 * must be uncorrelated and select one column. */
static int desugar_where(Ps* ps, ASqlStmt* s){
    if (!ps->cur->npend) return 0;
    const ASqlExpr* conj[32];
    u32 nc = 0;
    const ASqlExpr* stack[64];
    u32 sp = 0;
    stack[sp++] = s->where;
    /* v2.1.2 (net-query-32): the old loop exited at nc==32 with the stack
     * still holding conjuncts (and the sp<63 guard dropped subtrees) —
     * a WHERE with >32 AND-conjuncts SILENTLY LOST the tail. Fail loud:
     * the parse refuses what it cannot rebuild. */
    while (sp){
        const ASqlExpr* e = stack[--sp];
        if (e->kind==SX_BINOP && e->op==SOP_AND){
            if (sp >= 63)
                return ps_fail(ps, ps->lx.tpos+1, "WHERE too wide (AND fan-in)");
            stack[sp++] = e->r;
            stack[sp++] = e->l;
            continue;
        }
        if (nc >= 32)
            return ps_fail(ps, ps->lx.tpos+1, "WHERE too complex (max 32 conjuncts)");
        conj[nc++] = e;
    }
    const ASqlExpr* keep[32];
    u32 nkeep = 0;
    int any_subq = 0;
    for (u32 i = 0; i < nc; i++){
        if (is_exists_fn(conj[i]) || is_insq_fn(conj[i]) ||
            (conj[i]->kind==SX_UNOP && conj[i]->op==SOP_NOT &&
             (is_exists_fn(conj[i]->l) || is_insq_fn(conj[i]->l))))
            any_subq = 1;
        else
            keep[nkeep++] = conj[i];
    }
    if (!any_subq){
        /* pends that never desugared (e.g. EXISTS inside an OR): free
         * here — the expression keeps the num mark, and the planner
         * rejects the shape honestly (A_ERR_TOOBIG) */
        for (u32 i = 0; i < ps->cur->npend; i++)
            if (ps->cur->pend[i]) free_stmt(ps->cur->pend[i]);
        ps->cur->npend = 0;
        return 0;
    }
    s->where = pand(ps, (ASqlExpr**)keep, nkeep);
    if (nkeep && !s->where) return ps_fail(ps, 1, "out of memory");

    const char* oname = s->from_table ? s->from_table->col : NULL;
    const char* oalias = (s->from_table && s->from_table->str)
                          ? s->from_table->str : NULL;

    for (u32 i = 0; i < nc; i++){
        const ASqlExpr* c = conj[i];
        int anti = 0;
        const ASqlExpr* f = NULL;
        if (is_exists_fn(c) || is_insq_fn(c)) f = c;
        else if (c->kind==SX_UNOP && c->op==SOP_NOT &&
                 (is_exists_fn(c->l) || is_insq_fn(c->l))){
            f = c->l; anti = 1;
        } else continue;

        ASqlStmt* sub = ps->cur->pend[f->num - 1];
        ps->cur->pend[f->num - 1] = NULL;
        if (s->n_ctes >= 8 || s->n_joins >= 8){
            free_stmt(sub);
            return ps_fail(ps, 1, "too many CTEs or joins after subquery desugar");
        }
        /* v2.1.2 alpha (alpha-query-05): the synthetic CTE name is
         * probed for FRESHNESS, not derived from the count — a user CTE
         * named __sqK (K == the count at desugar time) used to collide
         * and find_cte's first-seen-wins silently joined the USER's
         * relation instead of the IN-subquery's rows. Scan s->ctes
         * (user CTEs + any earlier synthetics — both live there) and
         * take the first free index; all 8 taken fails loud. */
        char name[16];
        u32 sq_i = 0;
        for (;;){
            if (sq_i >= 8){ free_stmt(sub); return ps_fail(ps, 1, "no free synthetic CTE name"); }
            int wn = snprintf(name, sizeof name, "__sq%u", (unsigned)sq_i);
            (void)wn;
            int taken = 0;
            for (u32 ci = 0; ci < s->n_ctes; ci++)
                if (strcmp(s->ctes[ci].name, name)==0){ taken = 1; break; }
            if (!taken) break;
            sq_i++;
        }
        char* nm = ar_strn(ps->ar, name, (u32)strlen(name));
        if (!nm){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }

        /* correlation hoisting (EXISTS only; inner FROM may not shadow
         * the outer name or the references are genuinely inner) */
        ASqlExpr* hoist[16];
        u32 nhoist = 0;
        if (sub->where){
            const char* iname = sub->from_table ? sub->from_table->col : NULL;
            const char* ialias = (sub->from_table && sub->from_table->str)
                                   ? sub->from_table->str : NULL;
            int shadow = (oname && iname && strcmp(oname, iname)==0) ||
                         (oalias && ialias && strcmp(oalias, ialias)==0);
            if (is_insq_fn(f) && !shadow &&
                outer_ref(sub->where, oname, oalias)){
                free_stmt(sub);
                return ps_fail(ps, 1, "correlated IN subqueries are not supported");
            }
            if (is_exists_fn(f) && !shadow){
                const ASqlExpr* sc[32];
                u32 nsc = 0;
                u32 ssp = 0;
                const ASqlExpr* sstack[64];
                sstack[ssp++] = sub->where;
                while (ssp && nsc < 32){
                    const ASqlExpr* e = sstack[--ssp];
                    if (e->kind==SX_BINOP && e->op==SOP_AND){
                        if (ssp < 63) sstack[ssp++] = e->r;
                        if (ssp < 63) sstack[ssp++] = e->l;
                        continue;
                    }
                    sc[nsc++] = e;
                }
                const ASqlExpr* skeep[32];
                u32 nskeep = 0;
                for (u32 q = 0; q < nsc; q++){
                    if (outer_ref(sc[q], oname, oalias)){
                        if (nhoist >= 16){ free_stmt(sub);
                            return ps_fail(ps, 1, "subquery too correlated"); }
                        hoist[nhoist++] = (ASqlExpr*)sc[q];
                    } else {
                        skeep[nskeep++] = sc[q];
                    }
                }
                ASqlExpr* rebuilt = pand(ps, (ASqlExpr**)skeep, nskeep);
                if (nskeep && !rebuilt){ free_stmt(sub);
                    return ps_fail(ps, 1, "out of memory"); }
                sub->where = rebuilt;
            }
        }

        /* join ON: the hoisted correlations, or "1 = 1" / x = __sqN.col */
        ASqlExpr* jc = NULL;
        if (is_insq_fn(f)){
            const char* icol = strchr(sub->items[0].e->col, '.');
            icol = icol ? icol + 1 : sub->items[0].e->col;
            char qcol[80];
            snprintf(qcol, sizeof qcol, "%s.%s", name, icol);
            ASqlExpr* rhs = ex_new(ps);
            if (!rhs){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
            rhs->kind = SX_COL;
            rhs->col = ar_strn(ps->ar, qcol, (u32)strlen(qcol));
            if (!rhs->col){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
            ASqlExpr* eq = ex_new(ps);
            if (!eq){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
            eq->kind = SX_BINOP; eq->op = SOP_EQ;
            eq->l = f->l; eq->r = rhs;
            jc = eq;
        } else {
            if (nhoist){
                jc = pand(ps, hoist, nhoist);
                if (!jc){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
            } else {
                ASqlExpr* one = ex_new(ps);
                ASqlExpr* one2 = ex_new(ps);
                if (!one || !one2){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
                one->kind = SX_NUM; one->num = 1;
                one2->kind = SX_NUM; one2->num = 1;
                ASqlExpr* eq = ex_new(ps);
                if (!eq){ free_stmt(sub); return ps_fail(ps, 1, "out of memory"); }
                eq->kind = SX_BINOP; eq->op = SOP_EQ;
                eq->l = one; eq->r = one2;
                jc = eq;
            }
        }

        s->ctes[s->n_ctes].name = nm;
        s->ctes[s->n_ctes].sub = sub;
        s->n_ctes++;
        s->joins[s->n_joins].cond = jc;
        s->joins[s->n_joins].join_kind = anti ? JK_ANTI : JK_SEMI;
        s->joins[s->n_joins].table = nm;
        s->joins[s->n_joins].alias = nm;    /* same pointer: the planner's
                                             * __sq marker relies on it */
        s->n_joins++;
    }
    /* every pend was moved into ctes[] or freed above */
    for (u32 i = 0; i < ps->cur->npend; i++)
        if (ps->cur->pend[i]) free_stmt(ps->cur->pend[i]);
    ps->cur->npend = 0;
    return 0;
}

/* ---------------- SELECT ---------------- */

static int p_select_core(Ps* ps, ASqlStmt* s){
    /* current token is SELECT */
    lex_next(&ps->lx);
    /* alpha D2: SELECT DISTINCT (the planner lowers it to P_DISTINCT
     * above the projection; DISTINCT + aggregates dedups group rows) */
    if (kw(&ps->lx, "DISTINCT")){ s->distinct = 1; lex_next(&ps->lx); }
    if (p_select_items(ps, s)) return -1;

    if (kw(&ps->lx, "FROM")){
        lex_next(&ps->lx);
        if (p_table_ref(ps, &s->from_table)) return -1;
        if (p_join_clause(ps, s)) return -1;
    }
    if (kw(&ps->lx, "WHERE")){
        lex_next(&ps->lx);
        ps->in_where++;
        int rc = p_expr(ps, &s->where);
        ps->in_where--;
        if (rc) return -1;
        if (desugar_where(ps, s)) return -1;
    }
    if (kw(&ps->lx, "GROUP")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "BY")) EFAIL("expected BY after GROUP");
        lex_next(&ps->lx);
        for (;;){
            if (s->n_group >= 16) EFAIL("too many GROUP BY keys");
            ASqlExpr* e = NULL;
            if (p_expr(ps, &e)) return -1;
            s->group_by[s->n_group++] = e;
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
    }
    if (kw(&ps->lx, "HAVING")){
        lex_next(&ps->lx);
        if (p_expr(ps, &s->having)) return -1;
    }
    if (kw(&ps->lx, "ORDER")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "BY")) EFAIL("expected BY after ORDER");
        lex_next(&ps->lx);
        for (;;){
            if (s->n_order >= 16) EFAIL("too many ORDER BY keys");
            ASqlExpr* e = NULL;
            if (p_expr(ps, &e)) return -1;
            s->order_by[s->n_order].e = e;
            s->order_by[s->n_order].desc = 0;
            if (kw(&ps->lx, "DESC")){ s->order_by[s->n_order].desc = 1; lex_next(&ps->lx); }
            else if (kw(&ps->lx, "ASC")){ lex_next(&ps->lx); }
            s->n_order++;
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
    }
    if (kw(&ps->lx, "LIMIT")){
        lex_next(&ps->lx);
        if (ps->lx.k != T_NUM) EFAIL("expected number after LIMIT");
        s->limit = ps->lx.num;
        lex_next(&ps->lx);
        if (kw(&ps->lx, "OFFSET")){
            lex_next(&ps->lx);
            if (ps->lx.k != T_NUM) EFAIL("expected number after OFFSET");
            s->offset = ps->lx.num;
            lex_next(&ps->lx);
        }
    }
    if (kw(&ps->lx, "AS")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "OF")) EFAIL("expected OF after AS");
        lex_next(&ps->lx);
        if (kw(&ps->lx, "BRANCH")){
            lex_next(&ps->lx);
            if (ps->lx.k != T_IDENT) EFAIL("expected branch name");
            if (!(s->as_of_branch = ps_id(ps)))
                return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        } else {
            if (ps->lx.k != T_NUM) EFAIL("expected tx id after AS OF");
            s->as_of_tx = ps->lx.num;
            lex_next(&ps->lx);
        }
    }
    /* ---- alpha D2: set operations ----
     * [UNION [ALL] | INTERSECT [ALL] | EXCEPT [ALL]] SELECT ...
     * The right-hand side parses as its own statement (p_subselect's
     * registry discipline) and hangs on set_rhs; chains (a UNION b
     * UNION c) recurse. The planner lowers ONE level and rejects sides
     * that carry ORDER BY / LIMIT / OFFSET (the clauses already parsed
     * into THIS side's core bind to it, not the compound — SQL binds
     * them to the compound result, so the shape is rejected loudly
     * rather than answered with the wrong binding). */
    if (kw(&ps->lx, "UNION") || kw(&ps->lx, "INTERSECT") ||
        kw(&ps->lx, "EXCEPT")){
        s->set_op = kw(&ps->lx, "UNION") ? 1
                  : kw(&ps->lx, "INTERSECT") ? 2 : 3;
        lex_next(&ps->lx);
        if (kw(&ps->lx, "ALL")){ s->set_all = 1; lex_next(&ps->lx); }
        if (!kw(&ps->lx, "SELECT"))
            EFAIL("expected SELECT after the set operation");
        ASqlStmt* rhs = NULL;
        if (p_subselect(ps, &rhs)) return -1;
        s->set_rhs = rhs;
    }
    return 0;
}

/* parse a CTE list: WITH name AS (SELECT ...), ... ; current token = WITH */
static int p_ctes(Ps* ps, ASqlStmt* target){
    lex_next(&ps->lx);            /* past WITH */
    /* item 18: WITH RECURSIVE — one recursive CTE per statement this
     * wave (the flag marks the slot; the planner's P_RECURSIVE takes
     * UNION ALL bodies only) */
    int recursive = 0;
    if (kw(&ps->lx, "RECURSIVE")){ recursive = 1; lex_next(&ps->lx); }
    for (;;){
        if (target->n_ctes >= 8) EFAIL("too many CTEs");
        if (recursive && target->n_ctes > 0)
            EFAIL("one recursive cte per statement this wave");
        if (ps->lx.k != T_IDENT) EFAIL("expected CTE name");
        char* name = ps_id(ps);
        if (!name) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "AS")) EFAIL("expected AS after CTE name");
        lex_next(&ps->lx);
        if (ps->lx.k != T_LP) EFAIL("expected '(' after CTE AS");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "SELECT")) EFAIL("expected SELECT in CTE body");
        /* 0.0.2 β-3 (A25): the WITH-inside-WITH chain is the CTE-body
         * twin of the subquery recursion p_subselect now caps — the
         * shared depth counter bounds combined nesting at PS_MAX_DEPTH,
         * firing the cataloged 54001 class instead of a stack walk. */
        if (ps->depth++ > PS_MAX_DEPTH){
            ps->depth--;
            EFAIL("subquery nesting too deep");
        }
        /* sub-statement shares the parent's arena (owner=0) */
        SHdr* h = (SHdr*)calloc(1, sizeof(SHdr) + sizeof(ASqlStmt));
        if (!h){ ps->depth--; return ps_fail(ps, ps->lx.tpos+1, "out of memory"); }
        h->ar = ps->ar; h->owner = 0;
        ASqlStmt* sub = (ASqlStmt*)(h + 1);
        sub->limit = A_U64_MAX;   /* v2.1: no-LIMIT sentinel on CTE bodies */
        SHdr* save = ps->cur;
        ps->cur = h;
        int rc = p_select_core(ps, sub);
        ps->cur = save;
        ps->depth--;   /* A25: the counter's scope is the recursion itself */
        if (rc){
            /* v2.1.2 (net-query-33): free the nested pend[] registry —
             * same leak class as the p_subselect failure path */
            for (u32 i = 0; i < h->npend && i < 8; i++)
                if (h->pend[i]) free_stmt(h->pend[i]);
            for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
            free(h->ex); free(h);
            return rc;
        }
        if (recursive){
            /* the body must be seed UNION ALL term (SQL's own law for
             * recursive CTEs; plain UNION dedup-iterations and the
             * reject class stay out of this wave's scope). The refused
             * body was allocated in this parser's arena-less SHdr chain
             * and is not yet in ctes[]: free_stmt it before the EFAIL
             * (the a_sql_free path only walks n_ctes entries). */
            if (sub->set_op != 1 || !sub->set_all || !sub->set_rhs){
                free_stmt(sub);
                return ps_fail(ps, ps->lx.tpos+1,
                               "a recursive cte body is seed UNION ALL term");
            }
            ASqlStmt* rh = sub->set_rhs;
            if (rh->set_op || rh->set_rhs || rh->n_ctes){
                free_stmt(sub);
                return ps_fail(ps, ps->lx.tpos+1,
                               "the recursive term is a plain SELECT");
            }
        }
        target->ctes[target->n_ctes].sub = sub;
        target->ctes[target->n_ctes].name = name;
        target->ctes[target->n_ctes].recursive = (u8)recursive;
        target->n_ctes++;
        if (ps->lx.k != T_RP) EFAIL("expected ')' after CTE body");
        lex_next(&ps->lx);
        if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
        break;
    }
    return 0;
}

/* ---------------- DML ---------------- */

static int p_insert(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);             /* past INSERT */
    if (!kw(&ps->lx, "INTO")) EFAIL("expected INTO");
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    if (ps->lx.k == T_LP){
        lex_next(&ps->lx);
        for (;;){
            if (s->n_cols >= 16) EFAIL("too many columns");
            if (ps->lx.k != T_IDENT) EFAIL("expected column name");
            if (!name_fit(s->cols[s->n_cols], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
                EFAIL("column name too long");
            s->n_cols++;
            lex_next(&ps->lx);
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
        if (ps->lx.k != T_RP) EFAIL("expected ')' after column list");
        lex_next(&ps->lx);
    }
    if (!kw(&ps->lx, "VALUES")) EFAIL("expected VALUES");
    lex_next(&ps->lx);
    u32 arity = s->n_cols;
    u64 nrows = 0;
    for (;;){
        if (ps->lx.k != T_LP) EFAIL("expected '(' to open a VALUES tuple");
        lex_next(&ps->lx);
        u32 got = 0;
        for (;;){
            if (s->n_rows >= 64) EFAIL("too many VALUES expressions");
            ASqlExpr* e = NULL;
            if (p_expr(ps, &e)) return -1;
            s->rows[s->n_rows++] = e;
            got++;
            if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
        if (ps->lx.k != T_RP) EFAIL("expected ')' after VALUES tuple");
        lex_next(&ps->lx);
        if (arity == 0) arity = got;
        if (got != arity) EFAIL("VALUES tuples must have equal arity");
        nrows++;
        if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
        break;
    }
    if (s->n_cols == 0) s->n_cols = (u8)arity;   /* positional arity */
    s->limit = nrows;                             /* tuple count */
    if (kw(&ps->lx, "RETURNING")){
        lex_next(&ps->lx);
        if (p_select_items(ps, s)) return -1;
    }
    return 0;
}

static int p_update(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "SET")) EFAIL("expected SET");
    lex_next(&ps->lx);
    for (;;){
        if (s->n_set >= 16) EFAIL("too many SET clauses");
        if (ps->lx.k != T_IDENT) EFAIL("expected column name in SET");
        if (!name_fit(s->cols[s->n_set], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("column name too long");
        lex_next(&ps->lx);
        if (ps->lx.k != T_EQ) EFAIL("expected '=' in SET");
        lex_next(&ps->lx);
        ASqlExpr* e = NULL;
        if (p_expr(ps, &e)) return -1;
        s->set_vals[s->n_set] = e;
        s->n_set++;
        if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
        break;
    }
    if (kw(&ps->lx, "WHERE")){
        lex_next(&ps->lx);
        if (p_expr(ps, &s->where)) return -1;
    }
    if (kw(&ps->lx, "RETURNING")){
        lex_next(&ps->lx);
        if (p_select_items(ps, s)) return -1;
    }
    return 0;
}

static int p_delete(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "FROM")) EFAIL("expected FROM");
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    if (kw(&ps->lx, "WHERE")){
        lex_next(&ps->lx);
        if (p_expr(ps, &s->where)) return -1;
    }
    if (kw(&ps->lx, "RETURNING")){
        lex_next(&ps->lx);
        if (p_select_items(ps, s)) return -1;
    }
    return 0;
}

/* ---------------- DDL / multi-model ---------------- */

static int coltype_of(const char* t, u8* out){
    static const struct { const char* n; u8 t; } map[] = {
        {"U64", A_COL_U64}, {"BIGINT", A_COL_I64}, {"INT", A_COL_I64},
        {"I64", A_COL_I64}, {"F64", A_COL_F64}, {"DOUBLE", A_COL_F64},
        {"STR", A_COL_STR}, {"TEXT", A_COL_STR},
        {"VARIANT", A_COL_VARIANT}, {"VECTOR", A_COL_VECTOR},
        {"TS", A_COL_TS}, {"TIMESTAMP", A_COL_TS}, {"BLOB_REF", A_COL_BLOB_REF},
    };
    for (size_t i = 0; i < sizeof map/sizeof *map; i++){
        u32 j = 0;
        int eq = 1;
        while (map[i].n[j] != '\0' || t[j] != '\0'){
            char a = map[i].n[j], b = t[j];
            if (a>='a'&&a<='z') a = (char)(a-'a'+'A');
            if (b>='a'&&b<='z') b = (char)(b-'a'+'A');
            if (a != b){ eq = 0; break; }
            j++;
        }
        if (eq){ *out = map[i].t; return 1; }
    }
    return 0;
}

static int p_create_table(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);   /* past TABLE */
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    if (ps->lx.k != T_LP) EFAIL("expected '(' after CREATE TABLE");
    lex_next(&ps->lx);
    for (;;){
        if (s->n_cols >= 16) EFAIL("too many columns");
        if (ps->lx.k != T_IDENT) EFAIL("expected column name");
        if (!name_fit(s->cols[s->n_cols], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("column name too long");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected column type");
        u8 ty;
        if (!coltype_of(ps->lx.id, &ty)) EFAIL("invalid column type");
        ASqlExpr* te = ex_new(ps);
        if (!te) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        te->kind = SX_NUM;
        te->num = ty;
        s->items[s->n_cols].e = te;
        lex_next(&ps->lx);
        for (;;){
            if (kw(&ps->lx, "PRIMARY")){
                lex_next(&ps->lx);
                if (!kw(&ps->lx, "KEY")) EFAIL("expected KEY after PRIMARY");
                te->num |= 0x100u;
                s->limit++;
                lex_next(&ps->lx);
                continue;
            }
            if (kw(&ps->lx, "NOT")){
                lex_next(&ps->lx);
                if (!kw(&ps->lx, "NULL")) EFAIL("expected NULL after NOT");
                te->op = 1;
                lex_next(&ps->lx);
                continue;
            }
            if (kw(&ps->lx, "NULL")){ te->op = 0; lex_next(&ps->lx); continue; }
            break;
        }
        s->n_cols++;
        if (ps->lx.k == T_COMMA){ lex_next(&ps->lx); continue; }
        break;
    }
    if (ps->lx.k != T_RP) EFAIL("expected ')' after column list");
    lex_next(&ps->lx);
    /* alpha TTL mission: CREATE TABLE … TTL <seconds> — table-level row
     * expiry (the catalog's ATableDef.ttl; 0 = absent = the pre-feature
     * statement shape, byte-identical parse). */
    if (kw(&ps->lx, "TTL")){
        lex_next(&ps->lx);
        if (ps->lx.k != T_NUM) EFAIL("expected ttl seconds");
        if (ps->lx.num > 0xFFFFFFFFull) EFAIL("ttl out of range");
        s->ttl = ps->lx.num;
        lex_next(&ps->lx);
    }
    return 0;
}

static int p_create(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);      /* past CREATE */
    if (kw(&ps->lx, "TABLE")){ s->kind = SQL_CREATE_TABLE; return p_create_table(ps, s); }
    if (kw(&ps->lx, "VIEW") || kw(&ps->lx, "LIVE")){
        int live = 0;
        if (kw(&ps->lx, "LIVE")){ live = 1; lex_next(&ps->lx); }
        if (!kw(&ps->lx, "VIEW")) EFAIL("expected VIEW");
        s->kind = live ? SQL_CREATE_LIVE_VIEW : SQL_CREATE_VIEW;
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected view name");
        if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("view name too long");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "AS")) EFAIL("expected AS after view name");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "SELECT")) EFAIL("expected SELECT in view body");
        SHdr* h = (SHdr*)calloc(1, sizeof(SHdr) + sizeof(ASqlStmt));
        if (!h) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        h->ar = ps->ar; h->owner = 0;
        ASqlStmt* sub = (ASqlStmt*)(h + 1);
        sub->limit = A_U64_MAX;   /* v2.1: no-LIMIT sentinel on view bodies */
        SHdr* save = ps->cur;
        ps->cur = h;
        int rc = p_select_core(ps, sub);
        ps->cur = save;
        if (rc){
            /* v2.1.2 (net-query-33): free the nested pend[] registry —
             * same leak class as the p_subselect failure path */
            for (u32 i = 0; i < h->npend && i < 8; i++)
                if (h->pend[i]) free_stmt(h->pend[i]);
            for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
            free(h->ex); free(h);
            return rc;
        }
        s->ctes[0].sub = sub;
        s->ctes[0].name = ps_strn(ps, s->table, (u32)strlen(s->table));
        if (!s->ctes[0].name) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        s->n_ctes = 1;
        return 0;
    }
    if (kw(&ps->lx, "INDEX")){
        s->kind = SQL_CREATE_INDEX;
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected index name");
        if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("index name too long");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "ON")) EFAIL("expected ON");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected table name");
        ASqlExpr* t = ex_new(ps);
        if (!t) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        t->kind = SX_COL;
        if (!(t->col = ps_id(ps))) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        s->from_table = t;
        lex_next(&ps->lx);
        if (ps->lx.k != T_LP) EFAIL("expected '(' after table name");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected column name");
        if (!name_fit(s->cols[0], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("column name too long");
        s->n_cols = 1;
        lex_next(&ps->lx);
        if (ps->lx.k != T_RP) EFAIL("expected ')'");
        lex_next(&ps->lx);
        return 0;
    }
    /* alpha triggers mission: CREATE TRIGGER name AFTER INSERT ON table
     * FOR EACH ROW EXECUTE edge_function 'fn' — the registry DDL
     * (AFTER INSERT is the alpha event scope; the engine + veto law
     * live in the trigger section at the file's tail). */
    if (kw(&ps->lx, "TRIGGER")){
        s->kind = SQL_CREATE_TRIGGER;
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected trigger name");
        if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("trigger name too long");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "AFTER"))
            EFAIL("expected after (alpha scope: after insert only)");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "INSERT"))
            EFAIL("expected insert (alpha scope: after insert only)");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "ON")) EFAIL("expected ON");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected table name");
        ASqlExpr* t = ex_new(ps);
        if (!t) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        t->kind = SX_COL;
        if (!(t->col = ps_id(ps)))
            return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        s->from_table = t;               /* the ON table (CREATE INDEX's shape) */
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "FOR")) EFAIL("expected for each row");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "EACH")) EFAIL("expected each after for");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "ROW")) EFAIL("expected row after each");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "EXECUTE")) EFAIL("expected EXECUTE");
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "edge_function"))
            EFAIL("expected edge_function after EXECUTE");
        lex_next(&ps->lx);
        if (ps->lx.k == T_STR){
            if (!(s->trig_fn = ps_unescape(ps, NULL)))
                return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        } else if (ps->lx.k == T_IDENT){
            if (!(s->trig_fn = ps_id(ps)))
                return ps_fail(ps, ps->lx.tpos+1, "out of memory");
            lex_next(&ps->lx);
        } else {
            EFAIL("expected edge function name");
        }
        return 0;
    }
    EFAIL("expected TABLE, VIEW, LIVE VIEW or INDEX after CREATE");
}

static int p_drop(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    /* alpha triggers mission: DROP TRIGGER name */
    if (kw(&ps->lx, "TRIGGER")){
        s->kind = SQL_DROP_TRIGGER;
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected trigger name");
        if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("trigger name too long");
        lex_next(&ps->lx);
        return 0;
    }
    if (!kw(&ps->lx, "TABLE")) EFAIL("expected TABLE after DROP");
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    return 0;
}

static int p_alter(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "TABLE")) EFAIL("expected TABLE after ALTER");
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected table name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("table name too long");
    lex_next(&ps->lx);
    /* alpha D2: ADD COLUMN (v2.1) + DROP COLUMN */
    if (kw(&ps->lx, "ADD")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "COLUMN")) EFAIL("expected COLUMN after ADD");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected column name");
        if (!name_fit(s->cols[0], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("column name too long");
        s->n_cols = 1;
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected column type");
        u8 ty;
        if (!coltype_of(ps->lx.id, &ty)) EFAIL("invalid column type");
        ASqlExpr* te = ex_new(ps);
        if (!te) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        te->kind = SX_NUM; te->num = ty;
        s->items[0].e = te;
        lex_next(&ps->lx);
        return 0;
    }
    if (kw(&ps->lx, "DROP")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "COLUMN")) EFAIL("expected COLUMN after DROP");
        lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected column name");
        if (!name_fit(s->cols[0], 32, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("column name too long");
        s->n_cols = 1;
        s->set_all = 1;      /* the DROP marker (ADD leaves it 0) */
        lex_next(&ps->lx);
        return 0;
    }
    EFAIL("expected ADD or DROP after ALTER TABLE");
}

static int p_branch(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected branch name");
    if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
        EFAIL("branch name too long");
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "FROM")) EFAIL("expected FROM");
    lex_next(&ps->lx);
    if (ps->lx.k != T_IDENT) EFAIL("expected parent branch name");
    if (!(s->target_branch = ps_id(ps)))
        return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    lex_next(&ps->lx);
    if (kw(&ps->lx, "AS")){
        lex_next(&ps->lx);
        if (!kw(&ps->lx, "OF")) EFAIL("expected OF after AS");
        lex_next(&ps->lx);
        if (ps->lx.k != T_NUM) EFAIL("expected tx id after AS OF");
        s->as_of_tx = ps->lx.num;
        lex_next(&ps->lx);
    }
    return 0;
}

/* TRANSFER amount FROM debit TO credit [FLAGS n] — the ledger
 * statement, parsed straight into the items/set_vals layout the file
 * header documents: amount may be any expression; the account ids must
 * be numeric literals. */
static int p_transfer(Ps* ps, ASqlStmt* s){
    lex_next(&ps->lx);
    ASqlExpr* amt = NULL;
    if (p_expr(ps, &amt)) return -1;
    s->items[0].e = amt; s->n_items = 1;
    if (!kw(&ps->lx, "FROM")) EFAIL("expected FROM");
    lex_next(&ps->lx);
    if (ps->lx.k != T_NUM) EFAIL("expected debit account id");
    ASqlExpr* d = ex_new(ps);
    if (!d) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    d->kind = SX_NUM; d->num = ps->lx.num;
    s->items[1].e = d; s->n_items = 2;
    lex_next(&ps->lx);
    if (!kw(&ps->lx, "TO")) EFAIL("expected TO");
    lex_next(&ps->lx);
    if (ps->lx.k != T_NUM) EFAIL("expected credit account id");
    ASqlExpr* c = ex_new(ps);
    if (!c) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
    c->kind = SX_NUM; c->num = ps->lx.num;
    s->items[2].e = c; s->n_items = 3;
    lex_next(&ps->lx);
    if (kw(&ps->lx, "FLAGS")){
        lex_next(&ps->lx);
        if (ps->lx.k != T_NUM) EFAIL("expected flags value");
        ASqlExpr* fl = ex_new(ps);
        if (!fl) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
        fl->kind = SX_NUM; fl->num = ps->lx.num;
        s->set_vals[0] = fl; s->n_set = 1;
        lex_next(&ps->lx);
    }
    return 0;
}

/* ---------------- statement dispatch ---------------- */

static int p_stmt(Ps* ps, ASqlStmt* s){
    if (kw(&ps->lx, "SELECT")){
        s->kind = SQL_SELECT;
        s->limit = A_U64_MAX;     /* sentinel: no LIMIT clause (LIMIT 0 stays 0) */
        return p_select_core(ps, s);
    }
    if (kw(&ps->lx, "WITH")){
        s->kind = SQL_SELECT;
        s->limit = A_U64_MAX;
        if (p_ctes(ps, s)) return -1;
        if (!kw(&ps->lx, "SELECT")) EFAIL("expected SELECT after CTEs");
        return p_select_core(ps, s);
    }
    if (kw(&ps->lx, "INSERT")){ s->kind = SQL_INSERT; return p_insert(ps, s); }
    if (kw(&ps->lx, "UPDATE")){ s->kind = SQL_UPDATE; return p_update(ps, s); }
    if (kw(&ps->lx, "DELETE")){ s->kind = SQL_DELETE; return p_delete(ps, s); }
    if (kw(&ps->lx, "CREATE")){ s->kind = SQL_CREATE_TABLE; return p_create(ps, s); }
    if (kw(&ps->lx, "DROP")){ s->kind = SQL_DROP_TABLE; return p_drop(ps, s); }
    if (kw(&ps->lx, "ALTER")){ s->kind = SQL_ALTER_TABLE; return p_alter(ps, s); }
    if (kw(&ps->lx, "TRUNCATE")){
        s->kind = SQL_TRUNCATE;
        lex_next(&ps->lx);
        if (kw(&ps->lx, "TABLE")) lex_next(&ps->lx);
        if (ps->lx.k != T_IDENT) EFAIL("expected table name");
        if (!name_fit(s->table, sizeof s->table, ps->lx.id, (u32)strlen(ps->lx.id)))
            EFAIL("table name too long");
        lex_next(&ps->lx);
        return 0;
    }
    if (kw(&ps->lx, "BRANCH")){ s->kind = SQL_BRANCH; return p_branch(ps, s); }
    if (kw(&ps->lx, "TRANSFER")){ s->kind = SQL_TRANSFER; return p_transfer(ps, s); }
    return ps_fail(ps, ps->lx.tpos+1, "expected statement");
}

/* ============================== free / parse ============================== */

static void free_stmt(ASqlStmt* s){
    if (!s) return;
    SHdr* h = HDR(s);
    /* sub-statements (CTEs / view bodies) have their own registries */
    for (u32 i = 0; i < s->n_ctes && i < 8; i++)
        if (s->ctes[i].sub) free_stmt(s->ctes[i].sub);
    /* alpha D2: the set-operation right-hand side (own registry) */
    if (s->set_rhs) free_stmt(s->set_rhs);
    /* v2.1: subquery bodies that never desugared into ctes[] */
    for (u32 i = 0; i < h->npend && i < 8; i++)
        if (h->pend[i]) free_stmt(h->pend[i]);
    for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
    free(h->ex);
    if (h->owner) ar_free(h->ar);
    free(h);
}

void a_sql_free(ASqlStmt* s){
    while (s){
        ASqlStmt* next = s->next;
        free_stmt(s);
        s = next;
    }
}

/* the public parse: one call, one ';'-separated statement chain.
 * THE POSITION CONTRACT (this file's invariant, restated where the
 * error paths live): *err_pos is the 1-based BYTE offset of the
 * offending token in the caller's string — every ps_fail site passes
 * tpos+1 because the lexer's tpos is 0-based — and 1 alone means
 * "before the first token" (empty input, early NOMEM). On failure the
 * caller holds NO statement: the chain under construction, the fresh
 * arena and the failing statement are all released here, *out stays
 * NULL, and a_sql_free is only ever called on success. */
int a_sql_parse(const char* sql, u32 len, ASqlStmt** out,
                char* err, u32 err_cap, u32* err_pos){
    if (err && err_cap) err[0] = '\0';
    if (err_pos) *err_pos = 0;
    if (!out) return A_ERR_IO;
    *out = NULL;
    if (!sql || len == 0){
        if (err && err_cap) snprintf(err, err_cap, "empty statement");
        if (err_pos) *err_pos = 1;
        /* 0.0.2 β-3 (A24, the OOM-path battery's finding): every
         * early-exit return path now carries the structured slot too —
         * the text buffer alone was never a cataloged error. */
        a_err_set_msg(A_EID_INVALID_SYNTAX, "empty statement");
        return A_ERR_CORRUPT;
    }

    Ps ps;
    memset(&ps, 0, sizeof ps);
    ps.lx.src = sql; ps.lx.len = len;
    ps.err = err; ps.errcap = err_cap;
    ps.first = NULL;
    ps.tail = &ps.first;

    if (!lex_next(&ps.lx)){
        if (err && err_cap) snprintf(err, err_cap, "bad character");
        if (err_pos) *err_pos = ps.lx.tpos + 1;
        a_err_set_msg(A_EID_INVALID_SYNTAX, "bad character");
        return A_ERR_CORRUPT;
    }

    ASqlStmt* built = NULL;    /* chain under construction, for cleanup */
    for (;;){
        if (ps.lx.k == T_EOF) break;
        Arena* ar = ar_new();
        if (!ar){
            if (err && err_cap) snprintf(err, err_cap, "out of memory");
            if (err_pos) *err_pos = 1;
            a_sql_free(built);
            /* A24: the parse-entry OOM paths raise E0016 — the
             * uncataloged-return class the injector's sweep caught. */
            a_err_set_msg(A_EID_OUT_OF_MEMORY, "out of memory");
            return A_ERR_NOMEM;
        }
        ps.ar = ar;
        ASqlStmt* s = stmt_alloc(&ps);
        if (!s){
            ar_free(ar); ps.ar = NULL;
            if (err && err_cap) snprintf(err, err_cap, "out of memory");
            if (err_pos) *err_pos = 1;
            a_sql_free(built);
            a_err_set_msg(A_EID_OUT_OF_MEMORY, "out of memory");
            return A_ERR_NOMEM;
        }
        SHdr* h = HDR(s);
        h->ar = ar;
        ps.cur = h;
        int rc = p_stmt(&ps, s);
        if (rc == 0 && ps.lx.k != T_EOF && ps.lx.k != T_SEMI)
            rc = ps_fail(&ps, ps.lx.tpos+1, "unexpected trailing tokens");
        if (rc != 0){
            free_stmt(s);          /* s owns the fresh arena (owner=1) */
            a_sql_free(built);
            int bare = !(err && err_cap && err[0] != 0);  /* no ps_fail
                * raised: this parse's slot is cold (a stale slot from a
                * PREVIOUS statement doesn't count — ps_fail is the only
                * raiser in this path and it always fills the text) */
            if (err && err_cap && err[0]=='\0')
                snprintf(err, err_cap, "parse error");
            if (err_pos) *err_pos = ps.errpos ? ps.errpos : 1;
            /* A24: the bare-error fallback (a non-ps_fail failure that
             * left the text empty) raises the generic syntax class —
             * the slot never stays cold on a parse refusal. */
            if (bare)
                a_err_set_msg(A_EID_INVALID_SYNTAX, "parse error");
            return A_ERR_CORRUPT;
        }
        *ps.tail = s;
        ps.tail = &s->next;
        built = built ? built : s;
        if (ps.lx.k == T_SEMI){ lex_next(&ps.lx); continue; }
        break;
    }

    *out = ps.first;
    return A_OK;
}

/* ===================== alpha wave-2 (A4): secondary indexes ============ */

static const u32 A_IDX_MAGIC_LIT = 0x58444941u;  /* 'AIDX' LE */
#define A_IDX_VER    1u
#define A_IDX_MAX    8                /* per table (the meta slot grid
                                       * allows 64; the alpha registry
                                       * caps at 8 — loud TOOBIG) */
#define A_IDX_KEY_BITS  40            /* logical keys (plan.c's law) */
#define A_IDX_KEY_MAX   ((1ull << A_IDX_KEY_BITS) - 1ull)
#define A_IDX_DIR_MAX   320

/* entry key = h24(value) << 40 | key — h24 collisions are legal false
 * positives (the recheck drops them); the key is never truncated, so
 * no false negatives are possible (the sql.h contract). */
u64 a_sql_index_entry_key(u64 value, u64 primary_key){
    u64 h24 = a_hash_mix64(value) >> A_IDX_KEY_BITS;
    return (h24 << A_IDX_KEY_BITS) | (primary_key & A_IDX_KEY_MAX);
}

/* ---- the index-db path: "<base dir>.idx.<name>" on the base env ---- */
static void idx_dir_of(char* out, u32 cap, const char* base_dir,
                       const char* name){
    snprintf(out, cap, "%s.idx.%s", base_dir, name);
}

/* bounded string copy (the catalog's name_copy is static; same law) */
static void name_copy_str(char* dst, u32 cap, const char* src){
    u32 i = 0;
    while (src[i] && i + 1 < cap){ dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

/* ---- registry blob codec (catalog meta kind A_CAT_META_INDEX) ----
 * layout: magic u32 | ver u32 | table_id u64 | column_fold u64 |
 * col_index u8 | name bytes + NUL. Fixed 80 bytes. */
#define A_IDX_BLOB_BYTES 80

static u32 idx_blob_encode(u8* buf, u32 cap, const ASqlIndexDef* d){
    if (cap < A_IDX_BLOB_BYTES) return 0;
    memset(buf, 0, A_IDX_BLOB_BYTES);
    u32 o = 0;
    memcpy(buf + o, &A_IDX_MAGIC_LIT, 4); o += 4;
    u32 ver = A_IDX_VER;
    memcpy(buf + o, &ver, 4); o += 4;
    memcpy(buf + o, &d->table_id, 8); o += 8;
    memcpy(buf + o, &d->column, 8); o += 8;
    buf[o++] = d->col_index;
    snprintf((char*)buf + o, cap - o, "%s", d->name);
    return A_IDX_BLOB_BYTES;
}

static int idx_blob_decode(const u8* buf, u32 len, ASqlIndexDef* d){
    u32 magic;
    if (len < 21) return A_ERR_CORRUPT;
    memcpy(&magic, buf, 4);
    if (magic != A_IDX_MAGIC_LIT) return A_ERR_CORRUPT;
    u32 ver;
    memcpy(&ver, buf + 4, 4);
    if (ver != A_IDX_VER) return A_ERR_CORRUPT;
    memset(d, 0, sizeof *d);
    memcpy(&d->table_id, buf + 8, 8);
    memcpy(&d->column, buf + 16, 8);
    d->col_index = buf[24];
    name_copy_str(d->name, sizeof d->name, (const char*)buf + 25);
    return A_OK;
}

/* ---- registry readers (the planner's lookup path) ---- */
static u32 idx_slot_of(u32 ordinal){ return ordinal * A_CAT_META_SLOT_GRID; }

u32 a_sql_index_count(ACatalog* cat, u64 table_id){
    if (!cat) return 0;
    u32 n = 0;
    for (; n < A_IDX_MAX; n++){
        u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
        u32 len = 0;
        int rc = a_catalog_get_meta(cat, table_id, A_CAT_META_INDEX,
                                    idx_slot_of(n), buf, sizeof buf, &len);
        if (rc != A_OK) break;
    }
    return n;
}

int a_sql_index_get(ACatalog* cat, u64 table_id, u32 ordinal,
                    ASqlIndexDef* out){
    if (!cat || !out || ordinal >= A_IDX_MAX) return A_ERR_IO;
    u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
    u32 len = 0;
    int rc = a_catalog_get_meta(cat, table_id, A_CAT_META_INDEX,
                                idx_slot_of(ordinal), buf, sizeof buf, &len);
    if (rc != A_OK) return rc;
    return idx_blob_decode(buf, len, out);
}

/* open the index's dedicated db (a fresh handle per call — no cached
 * global state; the alpha trade is documented in sql.h). The open ALSO
 * replays the index db's own WAL tail: a_db_open loads only the last
 * checkpoint, and the per-use open/close discipline below would
 * otherwise lose every commit since the last one (found by the A4
 * battery: 2000 built entries, 0 visible after the reopen). */
ADb* a_sql_index_db_open(ADb* base_db, const char* name){
    if (!base_db || !name || !*name) return NULL;
    const char* bdir = a_db_dir(base_db);
    if (!bdir) return NULL;
    char dir[A_IDX_DIR_MAX];
    idx_dir_of(dir, sizeof dir, bdir, name);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 128;
    cfg.retain_versions = 1u << 16;
    cfg.ckpt_wal_bytes = 1ull << 22;
    ADb* ix = a_db_open(a_db_env(base_db), dir, &cfg);
    if (!ix) return NULL;
    if (a_db_recover(ix) != A_OK){ a_db_close(ix); return NULL; }
    return ix;
}

/* ---- the build/wipe scans ---- */
typedef struct IdxBuild {
    ADb* ix;
    int rc;
} IdxBuild;

static int idx_put_row(void* c, u64 k, u64 v){
    IdxBuild* b = (IdxBuild*)c;
    /* k arrives PHYSICAL (band|logical): the entry value must carry the
     * LOGICAL key alone (the probe re-bands it at fetch time) */
    u64 logical = k & A_IDX_KEY_MAX;
    AWalOp op;
    memset(&op, 0, sizeof op);
    op.op = AWAL_PUT;
    op.k = a_sql_index_entry_key(v, logical);
    op.v = logical;
    u64 tx;
    if (a_db_commit(b->ix, 1, &op, &tx) != A_OK){ b->rc = A_ERR_IO; return 1; }
    return 0;
}

static int idx_del_row(void* c, u64 k, u64 v){
    (void)v;
    IdxBuild* b = (IdxBuild*)c;
    AWalOp op;
    memset(&op, 0, sizeof op);
    op.op = AWAL_DEL;
    op.k = k;
    u64 tx;
    if (a_db_commit(b->ix, 1, &op, &tx) != A_OK){ b->rc = A_ERR_IO; return 1; }
    return 0;
}

/* every key in the index db is an entry (no bands): the wipe is a
 * full-range scan + per-entry DEL */
static int idx_wipe(ADb* ix){
    IdxBuild b = { ix, 0 };
    int rc = a_db_scan(ix, 0, A_U64_MAX, 0, idx_del_row, &b);
    if (b.rc) return b.rc;
    return (rc == A_OK || rc == A_ERR_NOTFOUND) ? A_OK : rc;
}

int a_sql_create_index(ACatalog* cat, ADb* base_db, u64 table_id,
                       const char* name, const char* column){
    if (!cat || !base_db || !name || !column) return A_ERR_IO;
    /* A12: a new index changes how the NEXT plan is built (the planner
     * may pick the index probe) — the epoch bumps on the success path
     * (bottom of this function) */
    u32 nlen = (u32)strlen(name);
    if (!nlen || nlen >= A_NAME_MAX) return A_ERR_TOOBIG;
    ATableDef d;
    int rc = a_catalog_get(cat, table_id, &d);
    if (rc != A_OK) return rc;
    if (d.ncols != 2 || d.nkeycols != 1) return A_ERR_TOOBIG;
    if (strcmp(d.cols[1].name, column) != 0)
        return A_ERR_NOTFOUND;   /* alpha: the VALUE column only */

    u32 count = a_sql_index_count(cat, table_id);
    if (count >= A_IDX_MAX) return A_ERR_TOOBIG;
    for (u32 i = 0; i < count; i++){
        ASqlIndexDef old;
        if (a_sql_index_get(cat, table_id, i, &old) == A_OK &&
            strcmp(old.name, name) == 0)
            return A_ERR_TOOBIG;                     /* name in use */
    }

    ADb* ix = a_sql_index_db_open(base_db, name);
    if (!ix) return A_ERR_NOMEM;
    /* torn-create self-heal: wipe whatever a previous attempt left */
    rc = idx_wipe(ix);
    if (rc == A_OK){
        extern u64 a_sql_band(u64 table_id);
        u64 band = a_sql_band(table_id);
        IdxBuild b = { ix, 0 };
        int src = a_db_scan(base_db, band, band | A_IDX_KEY_MAX, 0,
                            idx_put_row, &b);
        if (b.rc) rc = b.rc;
        else if (src != A_OK && src != A_ERR_NOTFOUND) rc = src;
    }
    a_db_close(ix);
    if (rc != A_OK) return rc;

    ASqlIndexDef def;
    memset(&def, 0, sizeof def);
    name_copy_str(def.name, sizeof def.name, name);
    def.table_id = table_id;
    def.col_index = 1;
    def.column = a_catalog_fold_key(table_id, (const u8*)column,
                                    (u32)strlen(column));
    u8 blob[A_IDX_BLOB_BYTES];
    u32 blen = idx_blob_encode(blob, sizeof blob, &def);
    if (blen == 0) return A_ERR_TOOBIG;
    int rc2 = a_catalog_put_meta(cat, table_id, A_CAT_META_INDEX,
                                 idx_slot_of(count), blob, blen);
    if (rc2 == A_OK) a_plancache_note_ddl();   /* A12: plans may pick it */
    return rc2;
}

int a_sql_drop_index(ACatalog* cat, ADb* base_db, u64 table_id,
                     const char* name){
    if (!cat || !name) return A_ERR_IO;
    u32 count = a_sql_index_count(cat, table_id);
    int found = -1;
    for (u32 i = 0; i < count; i++){
        ASqlIndexDef d;
        if (a_sql_index_get(cat, table_id, i, &d) == A_OK &&
            strcmp(d.name, name) == 0){ found = (int)i; break; }
    }
    if (found < 0) return A_ERR_NOTFOUND;
    int rc = a_catalog_del_meta(cat, table_id, A_CAT_META_INDEX,
                                idx_slot_of((u32)found));
    if (rc != A_OK) return rc;
    if (base_db){
        ADb* ix = a_sql_index_db_open(base_db, name);
        if (ix){
            rc = idx_wipe(ix);
            a_db_close(ix);
        }
    }
    if (rc == A_OK) a_plancache_note_ddl();   /* A12: plans that chose it */
    return rc;
}

/* ---- write maintenance: the crash-safe phase choreography ---------- */
int a_sql_index_maint(ACatalog* cat, ADb* base_db, u64 table_id,
                      u32 n_ops, const AWalOp* ops){
    if (!cat || !base_db || (!ops && n_ops)) return A_ERR_IO;
    if (n_ops == 0) return A_OK;
    extern u64 a_sql_band(u64 table_id);
    u64 band = a_sql_band(table_id);

    u32 nidx = a_sql_index_count(cat, table_id);
    if (nidx == 0){
        /* pass-through: chunked plain commit, the session law */
        for (u32 off = 0; off < n_ops; off += A_MAX_OPS){
            u32 b = n_ops - off < A_MAX_OPS ? n_ops - off : A_MAX_OPS;
            u64 tx;
            if (a_db_commit(base_db, b, ops + off, &tx) != A_OK)
                return A_ERR_IO;
        }
        return A_OK;
    }

    ADb* ixdbs[A_IDX_MAX];
    u32 nopen = 0;
    int rc = A_OK;
    for (u32 i = 0; i < nidx; i++){
        ASqlIndexDef d;
        rc = a_sql_index_get(cat, table_id, i, &d);
        if (rc != A_OK) goto out;
        ADb* ix = a_sql_index_db_open(base_db, d.name);
        if (!ix){ rc = A_ERR_NOMEM; goto out; }
        ixdbs[nopen++] = ix;
    }

    /* phase 1: index-entry PUTs (an entry may exist without its row —
     * a stale entry is a false positive the recheck drops) */
    for (u32 i = 0; i < nopen && rc == A_OK; i++){
        for (u32 j = 0; j < n_ops && rc == A_OK; j++){
            if (ops[j].op != AWAL_PUT) continue;
            if ((ops[j].k & ~(A_IDX_KEY_MAX)) != band)
                continue;               /* not this table's band */
            AWalOp op;
            memset(&op, 0, sizeof op);
            op.op = AWAL_PUT;
            op.k = a_sql_index_entry_key(ops[j].v, ops[j].k & A_IDX_KEY_MAX);
            op.v = ops[j].k & A_IDX_KEY_MAX;
            u64 tx;
            if (a_db_commit(ixdbs[i], 1, &op, &tx) != A_OK) rc = A_ERR_IO;
        }
    }
    /* the base batch */
    for (u32 off = 0; off < n_ops && rc == A_OK; off += A_MAX_OPS){
        u32 b = n_ops - off < A_MAX_OPS ? n_ops - off : A_MAX_OPS;
        u64 tx;
        if (a_db_commit(base_db, b, ops + off, &tx) != A_OK) rc = A_ERR_IO;
    }
    /* phase 3: index-entry DELs — the OLD value's entry key, read from
     * the PRE-batch state (after the base commit it is too late) */
    for (u32 i = 0; i < nopen && rc == A_OK; i++){
        for (u32 j = 0; j < n_ops && rc == A_OK; j++){
            if (ops[j].op != AWAL_DEL) continue;
            if ((ops[j].k & ~(A_IDX_KEY_MAX)) != band) continue;
            u64 old_v = 0;
            /* NOTE: reads at HEAD — for ops later in the same batch the
             * earlier base chunks are already committed (the chunked
             * session law: chronological == op-by-op); a same-batch
             * PUT-then-DEL therefore reads the PUT's value and the
             * phase-1 entry is deleted exactly. A DEL-then-PUT reads
             * the pre-batch value; the fresh entry stays (benign). */
            if (a_db_get(base_db, ops[j].k, &old_v, 0) != A_OK)
                continue;               /* row absent: no entry to drop */
            AWalOp op;
            memset(&op, 0, sizeof op);
            op.op = AWAL_DEL;
            op.k = a_sql_index_entry_key(old_v, ops[j].k & A_IDX_KEY_MAX);
            u64 tx;
            if (a_db_commit(ixdbs[i], 1, &op, &tx) != A_OK) rc = A_ERR_IO;
        }
    }
out:
    for (u32 i = 0; i < nopen; i++) a_db_close(ixdbs[i]);
    return rc;
}

/* ===================== alpha wave-2 (D1): table statistics ============= */

#define A_STATS_MAGIC_LIT 0x41545341u   /* 'ASTA' LE */
#define A_STATS_VER   1u
#define A_STATS_BYTES 48

typedef struct StatsWalk {
    ASqlStats st;
    int rc;
} StatsWalk;

static u64 sig_bytes(u64 v){
    if (v == 0) return 0;
    u64 bits = 64;
    while (!(v >> 63)){ v <<= 1; bits--; }
    return (bits + 7) / 8;
}

static int stats_row(void* c, u64 k, u64 v){
    StatsWalk* w = (StatsWalk*)c;
    u64 logical = k & A_IDX_KEY_MAX;      /* the band mask law */
    if (w->st.nrows == 0){
        w->st.kmin = logical;
        w->st.kmax = logical;
    } else {
        if (logical < w->st.kmin) w->st.kmin = logical;
        if (logical > w->st.kmax) w->st.kmax = logical;
    }
    w->st.avg_width_q8 += sig_bytes(v) << 8;
    w->st.nrows++;
    return 0;
}

/* alpha D1: walk the table's whole band at HEAD and publish sql.h's
 * stats blob (magic|ver|nrows|kmin|kmax|avg_width_q8|taken_tx) into
 * the catalog meta grid — the numbers the planner's est_rows and
 * EXPLAIN read. kmin/kmax are LOGICAL keys (the band mask folded out);
 * avg_width_q8 is the value width in Q8 fixed point (sig_bytes<<8,
 * averaged over the rows). */
int a_sql_analyze(ACatalog* cat, ADb* db, u64 table_id){
    if (!cat || !db) return A_ERR_IO;
    ATableDef d;
    int rc = a_catalog_get(cat, table_id, &d);
    if (rc != A_OK) return rc;
    extern u64 a_sql_band(u64 table_id);
    u64 band = a_sql_band(table_id);
    StatsWalk w;
    memset(&w, 0, sizeof w);
    rc = a_db_scan(db, band, band | A_IDX_KEY_MAX, 0, stats_row, &w);
    if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
    if (w.st.nrows) w.st.avg_width_q8 /= w.st.nrows;
    w.st.taken_tx = a_db_latest_tx(db);
    u8 blob[A_STATS_BYTES];
    memset(blob, 0, sizeof blob);
    u32 o = 0;
    u32 smagic = A_STATS_MAGIC_LIT;
    memcpy(blob + o, &smagic, 4); o += 4;
    u32 ver = A_STATS_VER;
    memcpy(blob + o, &ver, 4); o += 4;
    memcpy(blob + o, &w.st.nrows, 8); o += 8;
    memcpy(blob + o, &w.st.kmin, 8); o += 8;
    memcpy(blob + o, &w.st.kmax, 8); o += 8;
    memcpy(blob + o, &w.st.avg_width_q8, 8); o += 8;
    memcpy(blob + o, &w.st.taken_tx, 8);
    return a_catalog_put_meta(cat, table_id, A_SQL_META_STATS, 0,
                              blob, sizeof blob);
}

int a_sql_stats_get(ACatalog* cat, u64 table_id, ASqlStats* out){
    if (!cat || !out) return A_ERR_IO;
    u8 blob[A_STATS_BYTES];
    u32 len = 0;
    int rc = a_catalog_get_meta(cat, table_id, A_SQL_META_STATS, 0,
                                blob, sizeof blob, &len);
    if (rc != A_OK) return rc;
    u32 magic;
    if (len < 12) return A_ERR_CORRUPT;
    memcpy(&magic, blob, 4);
    if (magic != A_STATS_MAGIC_LIT) return A_ERR_CORRUPT;
    u32 ver;
    memcpy(&ver, blob + 4, 4);
    if (ver != A_STATS_VER) return A_ERR_CORRUPT;
    memset(out, 0, sizeof *out);
    memcpy(&out->nrows, blob + 8, 8);
    memcpy(&out->kmin, blob + 16, 8);
    memcpy(&out->kmax, blob + 24, 8);
    memcpy(&out->avg_width_q8, blob + 32, 8);
    memcpy(&out->taken_tx, blob + 40, 8);
    return A_OK;
}

/* ===================== alpha wave-2 (D2): TRUNCATE + ALTER ============= */

static int trunc_del_row(void* c, u64 k, u64 v){
    (void)v;
    /* batch the deletes through the caller's buffer */
    struct { ADb* db; AWalOp ops[A_MAX_OPS]; u32 n; int rc; }* t = c;
    t->ops[t->n].op = AWAL_DEL;
    t->ops[t->n].k = k;
    t->ops[t->n].v = 0;
    t->n++;
    if (t->n == A_MAX_OPS){
        u64 tx;
        if (a_db_commit(t->db, t->n, t->ops, &tx) != A_OK){ t->rc = A_ERR_IO; return 1; }
        t->n = 0;
    }
    return 0;
}

/* TRUNCATE: one full-band scan, AWAL_DEL groups of A_MAX_OPS flushed
 * as they fill — each group is its own commit (sql.h's chunk law), so
 * the statement is not atomic past one record cap and a crash mid-scan
 * leaves the flushed groups deleted. Stale index entries are benign by
 * the probe-recheck contract (sql.h). */
int a_sql_truncate(ADb* db, u64 table_id){
    if (!db) return A_ERR_IO;
    extern u64 a_sql_band(u64 table_id);
    u64 band = a_sql_band(table_id);
    struct { ADb* db; AWalOp ops[A_MAX_OPS]; u32 n; int rc; } t;
    t.db = db; t.n = 0; t.rc = 0;
    int rc = a_db_scan(db, band, band | A_IDX_KEY_MAX, 0,
                       trunc_del_row, &t);
    if (t.rc) return t.rc;
    if (t.n){
        u64 tx;
        if (a_db_commit(db, t.n, t.ops, &tx) != A_OK) return A_ERR_IO;
    }
    return (rc == A_OK || rc == A_ERR_NOTFOUND) ? A_OK : rc;
}

int a_sql_alter_add_column(ACatalog* cat, u64 table_id,
                           const char* name, u8 col_type){
    if (!cat || !name || !*name) return A_ERR_IO;
    /* A12: the table's shape moves (the SELECT surface's ncols law) */
    ATableDef d;
    int rc = a_catalog_get(cat, table_id, &d);
    if (rc != A_OK) return rc;
    if (d.ncols >= A_CAT_MAX_COLS) return A_ERR_TOOBIG;
    for (u32 i = 0; i < d.ncols; i++)
        if (strcmp(d.cols[i].name, name) == 0) return A_ERR_TOOBIG;
    snprintf(d.cols[d.ncols].name, sizeof d.cols[0].name, "%s", name);
    d.cols[d.ncols].type = col_type;
    d.ncols++;
    rc = a_catalog_alter_table(cat, table_id, &d);
    if (rc == A_OK) a_plancache_note_ddl();   /* A12: the shape moved */
    return rc;
}

int a_sql_alter_drop_column(ACatalog* cat, u64 table_id,
                            const char* name){
    if (!cat || !name || !*name) return A_ERR_IO;
    /* A12: same law as add_column */
    ATableDef d;
    int rc = a_catalog_get(cat, table_id, &d);
    if (rc != A_OK) return rc;
    if (d.ncols <= d.nkeycols) return A_ERR_TOOBIG;  /* keep >= the key */
    u32 hit = 0xFFFFFFFFu;
    for (u32 i = 0; i < d.ncols; i++)
        if (strcmp(d.cols[i].name, name) == 0){ hit = i; break; }
    if (hit == 0xFFFFFFFFu) return A_ERR_NOTFOUND;
    if (hit < d.nkeycols) return A_ERR_TOOBIG;       /* never drop a key column */
    for (u32 i = hit; i + 1 < d.ncols; i++) d.cols[i] = d.cols[i + 1];
    d.ncols--;
    rc = a_catalog_alter_table(cat, table_id, &d);
    if (rc == A_OK) a_plancache_note_ddl();   /* A12: the shape moved */
    return rc;
}

/* ==================== alpha triggers mission: the engine ====================
 * THE REACTIVE-DATA REGION (the error-system agent owns ps_fail's wiring
 * above and the sysview region in catalog.c — this section is disjoint).
 *
 * The full law is sql.h's trigger block. Shape: catalog band rows at
 * (A_TRG_TABLE, A_CAT_META_TRIGGER, 64*i) — the edge registry's storage
 * pattern; the fire path is a_db_commit's ADbTrigHook (db.h), fired
 * after coalescing and before the first staged record; the engine below
 * resolves each op's table band, invokes the registered edge function
 * with (logical key, value), honors the verdict (0 allow / nonzero
 * VETO -> A_ERR_BUSY, nothing staged) and returns the function's
 * trig_write imports as extra ops that ride the SAME tx + barrier.
 *
 * plan.c's exported row-band function (declared the exec.c way). */
extern u64 a_sql_band(u64 table_id);

#define A_TRG_MAGIC      0x41545247u             /* 'ATRG' */
#define A_TRG_ENC_VER    1u
/* fixed row: magic | ver | event | table_id | fn[96] | name[96] */
#define A_TRG_ROW_BYTES  (4 + 4 + 4 + 8 + A_NAME_MAX + A_NAME_MAX)
/* the per-round write queue bound: db.c's A_WAL_GROUP_MAX (128) — the
 * extras a commit can absorb is bounded by the group knob anyway; the
 * queue is per-ROUND so a depth chain can carry up to this many ops
 * per level. */
#define A_TRG_Q_MAX      128u

/* ------------------------------ row codec -------------------------------- */

static void trg_row_encode(u8* buf, const ASqlTriggerDef* d){
    memset(buf, 0, A_TRG_ROW_BYTES);
    a_put_le32(buf + 0, A_TRG_MAGIC);
    a_put_le32(buf + 4, A_TRG_ENC_VER);
    a_put_le32(buf + 8, d->event);
    a_put_le64(buf + 12, d->table_id);
    memcpy(buf + 20, d->fn, A_NAME_MAX);
    memcpy(buf + 20 + A_NAME_MAX, d->name, A_NAME_MAX);
}

static int trg_row_decode(const u8* buf, u32 len, ASqlTriggerDef* d){
    if (len != A_TRG_ROW_BYTES) return A_ERR_CORRUPT;
    if (a_get_le32(buf) != A_TRG_MAGIC) return A_ERR_CORRUPT;
    if (a_get_le32(buf + 4) != A_TRG_ENC_VER) return A_ERR_CORRUPT;
    memset(d, 0, sizeof *d);
    d->event    = a_get_le32(buf + 8);
    d->table_id = a_get_le64(buf + 12);
    memcpy(d->fn, buf + 20, A_NAME_MAX);
    memcpy(d->name, buf + 20 + A_NAME_MAX, A_NAME_MAX);
    d->fn[A_NAME_MAX - 1] = 0;         /* belt+braces: encode zero-pads */
    d->name[A_NAME_MAX - 1] = 0;
    if (d->event != A_TRG_EVENT_AFTER_INSERT) return A_ERR_CORRUPT;
    if (d->table_id == 0 || d->table_id >= (1ull << 24)) return A_ERR_CORRUPT;
    if (!d->fn[0] || !d->name[0]) return A_ERR_CORRUPT;
    return A_OK;
}

/* --------------------- the process's registry mirror -----------------------
 * THE EDGE-REGISTRY LAW, verbatim (edge.c's edge_next_slot comment):
 * catalog rows apply ASYNC through raft, so allocating slots or checking
 * duplicate names by reading them back would see stale state — the
 * duplicate would silently overwrite its own row at a colliding slot.
 * The MIRROR is the process's authoritative registry view: synced from
 * the catalog rows ONCE per catalog (a fresh process sees whatever
 * applied), then maintained by create/drop in-memory while the catalog
 * rows carry durability for OTHER processes' syncs. ONE catalog per
 * process (the daemon's shape); a second catalog's DDL refuses loudly
 * rather than serving the wrong mirror. */

typedef struct ATrgEnt {
    ASqlTriggerDef d;
    u64            tband;     /* a_sql_band(d.table_id), precomputed */
} ATrgEnt;

static ATrgEnt g_trg_ddl[A_TRG_MAX];   /* the mirror */
static u32     g_trg_ddl_n;
static ACatalog* g_trg_synced;         /* the one catalog the mirror serves */

static int trg_mirror_sync(ACatalog* cat){
    if (g_trg_synced == cat) return A_OK;
    if (g_trg_synced) return A_ERR_BUSY;   /* one catalog per process */
    /* the first touch replays the catalog rows (the a_edge_open law:
     * scan the whole grid; torn/foreign rows skip loudly) */
    for (u32 i = 0; i < A_TRG_MAX; i++){
        u8 buf[A_TRG_ROW_BYTES + 8];
        u32 len = 0;
        if (a_catalog_get_meta(cat, A_TRG_TABLE, A_CAT_META_TRIGGER,
                               64*i, buf, sizeof buf, &len) != A_OK)
            continue;
        ASqlTriggerDef d;
        if (trg_row_decode(buf, len, &d) != A_OK) continue;
        int have = 0;
        for (u32 m = 0; m < g_trg_ddl_n; m++)
            if (g_trg_ddl[m].d.slot == d.slot){ have = 1; break; }
        if (have || g_trg_ddl_n >= A_TRG_MAX) continue;
        g_trg_ddl[g_trg_ddl_n].d = d;
        g_trg_ddl[g_trg_ddl_n].tband = a_sql_band(d.table_id);
        g_trg_ddl_n++;
    }
    g_trg_synced = cat;
    return A_OK;
}

typedef struct ATrgEng {
    ADb*        db;
    ACatalog*   cat;
    AEdge*      edge;
    AWasmHost*  host;          /* the dup-wire guard (imports are global) */
    AWalOp      q[A_TRG_Q_MAX];      /* this round's trig_write queue */
    u32         qn;
} ATrgEng;

/* the process's wired engines (the engine is single-threaded) */
#define A_TRG_ENG_MAX 4
static ATrgEng* g_trg[A_TRG_ENG_MAX];
static u32      g_trg_n;

/* ------------------------------ the imports ------------------------------- */

/* THE IMPORT MODEL: the trig_read/trig_write registrations are HOST-
 * GLOBAL and permanent for the process's ONE wired host (a_wasm_host_add
 * refuses duplicates, and an unwire must not leave dangling ctx pointers
 * behind). The callbacks read g_trg_cur — the CURRENT engine — at call
 * time: NULL after unwire (the imports go inert: reads 0, writes
 * refused), the fresh engine after a rewire. One host per process is
 * the documented law (the daemon wires one db; the second host refuses
 * A_ERR_BUSY). */

static ATrgEng*   g_trg_cur;        /* the imports' live engine */
static AWasmHost* g_trg_imp_host;   /* the ONE host carrying the imports */

/* ("alecto","trig_read") (table_id, key) -> value (0 absent).
 * Reads see the PRE-batch state (the hook fires before anything is
 * staged — the "AFTER INSERT" names the row event, not a post-apply
 * timing promise; the triggering row itself arrives as an argument).
 * An invalid table id reads as absent; real read errors flatten to 0 —
 * the import cannot veto, and the function's verdict is the only
 * channel (documented). */
static void trg_read_imp(void* ctx, const u64* args, u32 nargs,
                         u64* rets, u32 nrets){
    (void)ctx; (void)nargs; (void)nrets;   /* the live engine is g_trg_cur */
    ATrgEng* g = g_trg_cur;
    rets[0] = 0;
    if (!g) return;                     /* unwired: inert */
    u64 tid = args[0], key = args[1];
    if (tid == 0 || tid >= (1ull << 24)) return;
    u64 v = 0;
    if (a_db_get(g->db, a_sql_band(tid) | (key & 0xFFFFFFFFFFull),
                 &v, 0) == A_OK)
        rets[0] = v;
}

/* ("alecto","trig_write") (table_id, key, value) -> 0 queued / else the
 * refusal code (TOOBIG: the round queue is full; CORRUPT: invalid
 * table id). Queued writes ride the triggering commit's SAME tx — the
 * crash-atomicity law — and fire triggers in turn next round. */
static void trg_write_imp(void* ctx, const u64* args, u32 nargs,
                          u64* rets, u32 nrets){
    (void)ctx; (void)nargs; (void)nrets;
    ATrgEng* g = g_trg_cur;
    u64 tid = args[0], key = args[1], val = args[2];
    if (tid == 0 || tid >= (1ull << 24)){ rets[0] = (u64)A_ERR_CORRUPT; return; }
    if (!g){ rets[0] = (u64)A_ERR_BUSY; return; }   /* unwired: refused */
    if (g->qn >= A_TRG_Q_MAX){ rets[0] = (u64)A_ERR_TOOBIG; return; }
    AWalOp* o = &g->q[g->qn++];
    memset(o, 0, sizeof *o);
    o->op = AWAL_PUT;
    o->k = a_sql_band(tid) | (key & 0xFFFFFFFFFFull);
    o->v = val;
    rets[0] = 0;
}

/* ------------------------------ the hook --------------------------------- */

/* db.h's ADbTrigHook. THE FIRE PATH: scan the batch's PUTs against the
 * registry's bands, invoke per match, honor the verdict, expand the
 * batch with the queued trig_writes, repeat to the fixpoint under the
 * depth cap. Called ONCE per a_db_commit — the round loop below is
 * the recursion bound: trigger-produced writes fire triggers in turn
 * (rounds), the chain caps at A_TRG_DEPTH_MAX expansion rounds, and
 * past it the commit fails A_ERR_TOOBIG (the PostgreSQL max-stack-
 * depth analog: a trigger writing its own table loops to the cap,
 * never forever). A wasm error or a nonzero verdict fails the whole
 * commit BEFORE anything is staged — veto semantics, the caller's retry
 * is a clean re-entry. */
static int trg_hook(void* vctx, const AWalOp* ops, u32 n_ops,
                    AWalOp* extra, u32 cap, u32* n_extra){
    ATrgEng* g = (ATrgEng*)vctx;
    *n_extra = 0;
    g->qn = 0;   /* engine-57 (found building the wave-3 raft veto gate):
                  * the round queue is PER INVOCATION state — a veto,
                  * trap, or depth-cap return mid-round used to leave the
                  * round's queued trig_writes in g->q, and the NEXT
                  * commit appended them as extras: a vetoed batch's
                  * writes leaked into an unrelated later commit (on a
                  * raft db, REPLICATED). Clearing at entry makes every
                  * invocation self-contained; stray queues from
                  * out-of-commit a_wasm_calls drop here too (the same
                  * class). docs/bug-hunt/engine-57.md */
    if (n_ops > A_TRG_Q_MAX) return A_ERR_TOOBIG;   /* cannot happen: the
                                                     * group knob bounds it */
    if (!g_trg_ddl_n) return 0;                     /* empty registry */
    AWalOp work[A_TRG_Q_MAX * 2];
    memcpy(work, ops, (size_t)n_ops * sizeof(AWalOp));
    u32 nwork = n_ops;
    u32 scan_from = 0;
    u32 round = 0;
    for (;;){
        for (u32 i = scan_from; i < nwork; i++){
            if (work[i].op != AWAL_PUT) continue;   /* AFTER INSERT scope */
            u64 band = work[i].k & ~(u64)0xFFFFFFFFFFull;
            u64 k40  = work[i].k & 0xFFFFFFFFFFull;
            for (u32 t = 0; t < g_trg_ddl_n; t++){
                if (g_trg_ddl[t].tband != band) continue;
                u64 args[2] = { k40, work[i].v };
                u64 verdict = 0;
                int rc = a_edge_call(g->edge, g_trg_ddl[t].d.fn,
                                     args, 2, &verdict, 1);
                if (rc != A_OK) return rc;          /* wasm trap: fail loud */
                if (verdict != 0) return A_ERR_BUSY;/* THE VETO (sql.h) */
            }
        }
        scan_from = nwork;
        if (g->qn == 0) break;                      /* the fixpoint */
        if (round >= A_TRG_DEPTH_MAX) return A_ERR_TOOBIG;   /* the cap */
        if (nwork + g->qn > A_TRG_Q_MAX * 2) return A_ERR_TOOBIG;
        memcpy(work + nwork, g->q, (size_t)g->qn * sizeof(AWalOp));
        nwork += g->qn;
        g->qn = 0;
        round++;
    }
    u32 nx = nwork - n_ops;
    if (nx > cap) return A_ERR_TOOBIG;   /* the group-knob overflow: loud,
                                          * never a silent tail drop */
    if (nx) memcpy(extra, work + n_ops, (size_t)nx * sizeof(AWalOp));
    *n_extra = nx;
    return 0;
}

/* ------------------------------ wire / unwire ----------------------------- */

int a_sql_trigger_wire(ADb* db, ACatalog* cat, AEdge* edge, AWasmHost* host){
    if (!db || !cat || !edge || !host) return A_ERR_IO;
    /* ONE ENGINE PER HOST (and per db / edge): the trig imports are
     * host-global registrations and a second wire would point them at a
     * foreign ctx — refuse loudly. */
    for (u32 i = 0; i < g_trg_n; i++)
        if (g_trg[i]->db == db || g_trg[i]->edge == edge ||
            g_trg[i]->host == host)
            return A_ERR_BUSY;
    if (g_trg_n >= A_TRG_ENG_MAX) return A_ERR_TOOBIG;
    ATrgEng* g = (ATrgEng*)calloc(1, sizeof *g);
    if (!g) return A_ERR_NOMEM;
    g->db = db; g->cat = cat; g->edge = edge; g->host = host;
    int rc = trg_mirror_sync(cat);   /* the mirror IS the live registry */
    if (rc != A_OK){ free(g); return rc; }
    if (!g_trg_imp_host){
        /* the ONE-TIME host registration (a_wasm_host_add refuses dups;
         * the callbacks read g_trg_cur, so the registration outlives
         * unwire/rewire cycles on this host) */
        rc = a_wasm_host_add(host, "alecto", "trig_read", 2, 1,
                             trg_read_imp, NULL);
        if (rc == A_OK)
            rc = a_wasm_host_add(host, "alecto", "trig_write", 3, 1,
                                 trg_write_imp, NULL);
        if (rc != A_OK){ free(g); return rc; }
        g_trg_imp_host = host;
    } else if (g_trg_imp_host != host){
        free(g);
        return A_ERR_BUSY;   /* one host per process (documented above) */
    }
    rc = a_db_set_trigger_hook(db, trg_hook, g);
    if (rc != A_OK){ free(g); return rc; }
    g_trg_cur = g;
    g_trg[g_trg_n++] = g;
    return A_OK;
}

void a_sql_trigger_unwire(ADb* db){
    for (u32 i = 0; i < g_trg_n; i++){
        if (g_trg[i]->db != db) continue;
        a_db_set_trigger_hook(db, NULL, NULL);
        if (g_trg_cur == g_trg[i]) g_trg_cur = NULL;  /* imports go inert */
        free(g_trg[i]);
        g_trg[i] = g_trg[--g_trg_n];   /* swap-remove (one match per db) */
        return;
    }
}

/* ------------------------------ the DDL ----------------------------------- */

int a_sql_create_trigger(ACatalog* cat, AEdge* edge,
                         const char* name, const char* table,
                         const char* fn, u32 event){
    if (!cat || !edge || !name || !table || !fn) return A_ERR_IO;
    if (event != A_TRG_EVENT_AFTER_INSERT)
        return A_ERR_TOOBIG;             /* the alpha event scope */
    if (!name[0] || strlen(name) >= A_NAME_MAX) return A_ERR_TOOBIG;
    if (!fn[0]   || strlen(fn)   >= A_NAME_MAX) return A_ERR_TOOBIG;
    int rc = trg_mirror_sync(cat);
    if (rc != A_OK) return rc;
    ATableDef tdef;
    rc = a_catalog_lookup(cat, table, &tdef);
    if (rc != A_OK) return rc;           /* table does not exist */
    AEdgeFn info;                         /* the fn must exist and pin the
                                           * (k,v) -> verdict contract */
    rc = a_edge_lookup(edge, fn, &info);
    if (rc != A_OK) return rc;
    if (info.nargs != 2 || info.nrets != 1) return A_ERR_CORRUPT;

    /* unique name + slot allocation from the MIRROR (the edge_next_slot
     * law: single writer, holes are not reused, async rows never read
     * back for allocation) */
    u32 slot = 0;
    for (u32 i = 0; i < g_trg_ddl_n; i++){
        if (strcmp(g_trg_ddl[i].d.name, name) == 0)
            return A_ERR_BUSY;            /* duplicate name (the branch law) */
        if (g_trg_ddl[i].d.slot + 64u > slot) slot = g_trg_ddl[i].d.slot + 64u;
    }
    if (slot / 64u >= A_TRG_MAX) return A_ERR_TOOBIG;

    ASqlTriggerDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "%s", name);
    snprintf(d.fn,   sizeof d.fn,   "%s", fn);
    d.table_id = tdef.id;
    d.event    = event;
    d.slot     = slot;
    u8 row[A_TRG_ROW_BYTES];
    trg_row_encode(row, &d);
    rc = a_catalog_put_meta(cat, A_TRG_TABLE, A_CAT_META_TRIGGER, slot,
                            row, A_TRG_ROW_BYTES);
    if (rc != A_OK) return rc;
    if (g_trg_ddl_n >= A_TRG_MAX) return A_ERR_TOOBIG;  /* post-submit: the
        * row is durable but the mirror is full — loud, never a silent
        * registry that fires nothing */
    g_trg_ddl[g_trg_ddl_n].d = d;
    g_trg_ddl[g_trg_ddl_n].tband = a_sql_band(d.table_id);
    g_trg_ddl_n++;
    return A_OK;
}

/* the drop law: the async row-delete must see the APPLIED header (the
 * del-wipe reads it), so the caller pumps between a create and its drop
 * — the same async-DDL law every catalog reader obeys. */
int a_sql_drop_trigger(ACatalog* cat, const char* name){
    if (!cat || !name) return A_ERR_IO;
    int rc = trg_mirror_sync(cat);
    if (rc != A_OK) return rc;
    for (u32 i = 0; i < g_trg_ddl_n; i++){
        if (strcmp(g_trg_ddl[i].d.name, name) != 0) continue;
        rc = a_catalog_del_meta(cat, A_TRG_TABLE, A_CAT_META_TRIGGER,
                                g_trg_ddl[i].d.slot);
        if (rc != A_OK) return rc;
        g_trg_ddl[i] = g_trg_ddl[--g_trg_ddl_n];   /* swap-remove: the
            * mirror drops NOW (the async row-delete catches up behind);
            * a fresh process syncs from rows and never sees it again */
        return A_OK;
    }
    return A_ERR_NOTFOUND;
}

u32 a_sql_trigger_count(ACatalog* cat){
    if (!cat) return 0;
    if (trg_mirror_sync(cat) != A_OK) return 0;
    return g_trg_ddl_n;
}

int a_sql_trigger_get(ACatalog* cat, u32 ordinal, ASqlTriggerDef* out){
    if (!cat || !out) return A_ERR_IO;
    int rc = trg_mirror_sync(cat);
    if (rc != A_OK) return rc;
    if (ordinal >= g_trg_ddl_n) return A_ERR_NOTFOUND;
    *out = g_trg_ddl[ordinal].d;
    return A_OK;
}

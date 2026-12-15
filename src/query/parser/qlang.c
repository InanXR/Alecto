/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "qlang.h"
#include <ctype.h>

/* qlang.c — the v1 AlectoQL front end: lexer + precedence parser for
 * the tiny (k,v) query language (qlang.h: SELECT [aggs|*] [WHERE e]
 * [AS OF tx] [LIMIT n]). The query layer's FIRST door — sql.c/plan.c
 * is the second; both hand the same AQuery to the interpreter
 * (interp.c) and the JIT (jit.c), and the bit-identity differential
 * gates those answers to THIS parse's semantics: u64 wrapping
 * arithmetic, x/0 = x%0 = 0, unsigned comparisons (qlang.h's frozen
 * law — restated here because every evaluator in this directory
 * derives from it).
 *
 * Parse discipline: every node comes from ex_new's per-parse registry
 * (512-node cap, fails loud with a reason — sim-index-35),
 * u64-overflowing literals reject at the lexer (sim-index-33), and a
 * failed parse frees the registry and NULLs q->where (sim-index-32) so
 * the caller's a_qlang_free is safe on both paths. */

/* ---------------- lexer ---------------- */
typedef enum {
    T_EOF, T_IDENT, T_NUM,
    T_LP, T_RP, T_COMMA,
    T_EQ, T_NE, T_LE, T_GE, T_LT, T_GT,
    T_PLUS, T_MINUS, T_STAR, T_SLASH, T_PCT,
} TokKind;

typedef struct {
    const char* p;
    TokKind tk;
    u64 num;
    char ident[16];
    int ovf;      /* v2.1.2 (sim-index-33): a numeric literal exceeded u64 */
} Lex;


static void lex_next(Lex* lx){
    while (*lx->p && isspace((unsigned char)*lx->p)) lx->p++;
    if (!*lx->p){ lx->tk = T_EOF; return; }
    const char* s = lx->p;
    if (isalpha((unsigned char)*s) || *s=='_'){
        size_t i=0;
        while (*s && (isalnum((unsigned char)*s)||*s=='_') && i<15) lx->ident[i++]=*s++;
        /* v2.1.2 (sim-index-34): an ident longer than the 15-char token
         * buffer used to SPLIT into two tokens (a silent mis-parse);
         * the valid qlang vocabulary is k/v + keywords <= 6 chars, so
         * anything still running is a user error — reject it loudly. */
        if (i==15 && *s && (isalnum((unsigned char)*s)||*s=='_')) lx->tk=T_EOF;
        else { lx->tk=T_IDENT; }
        lx->ident[i]=0; lx->p=s; return;
    }
    if (isdigit((unsigned char)*s)){
        u64 v=0;
        if (s[0]=='0' && (s[1]=='x'||s[1]=='X')){
            s+=2;
            while (isxdigit((unsigned char)*s)){
                u8 d = (u8)(*s<='9'? *s-'0' : (*s|32)-'a'+10);
                /* v2.1.2 (sim-index-33): refuse to wrap silently */
                if (v > (0xFFFFFFFFFFFFFFFFull - d) / 16){ lx->ovf=1; break; }
                v = v*16 + d; s++;
            }
        } else {
            while (isdigit((unsigned char)*s)){
                u64 d = (u64)(*s - '0');
                if (v > (0xFFFFFFFFFFFFFFFFull - d) / 10){ lx->ovf=1; break; }
                v = v*10 + d; s++;
            }
        }
        lx->num=v; lx->p=s; lx->tk=T_NUM; return;
    }
    lx->p++;
    switch (*s){
        case '(': lx->tk=T_LP; return;
        case ')': lx->tk=T_RP; return;
        case ',': lx->tk=T_COMMA; return;
        case '+': lx->tk=T_PLUS; return;
        case '-': lx->tk=T_MINUS; return;
        case '*': lx->tk=T_STAR; return;
        case '/': lx->tk=T_SLASH; return;
        case '%': lx->tk=T_PCT; return;
        case '<':
            if (*lx->p=='='){ lx->p++; lx->tk=T_LE; } else lx->tk=T_LT;
            return;
        case '>':
            if (*lx->p=='='){ lx->p++; lx->tk=T_GE; } else lx->tk=T_GT;
            return;
        case '=':
            if (*lx->p=='='){ lx->p++; lx->tk=T_EQ; } else lx->tk=T_EQ;
            return;
        case '!':
            if (*lx->p=='='){ lx->p++; lx->tk=T_NE; return; }
            break;
    }
    lx->tk = T_EOF;   /* invalid char: force parse error */
}

static int is_kw(Lex* lx, const char* k){
    return lx->tk==T_IDENT && !strcmp(lx->ident, k);
}

/* ---------------- parser ----------------
 * precedence ladder (loosest -> tightest): OR, AND, NOT, comparison /
 * BETWEEN, + -, * / %, unary -, primary (paren / literal / k / v).
 * NOT sits between AND and comparison: parse_primary recurses into
 * parse_cmp for NOT's operand (so NOT a=1 binds as NOT(a=1), never
 * (NOT a)=1). */
typedef struct {
    Lex lx;
    char* err; size_t errlen;
    AExpr* exprs[512]; int nexpr;   /* arena of nodes for cleanup */
} Parse;

static AExpr* ex_new(Parse* ps, u8 type){
    /* v2.1.2 (sim-index-35): the failure reason lands in errbuf HERE —
     * every caller's bare `if (!e) return -1` used to leave it empty
     * (the caller saw rc=-1 with errbuf[0]==0). */
    if (ps->nexpr >= 512){
        snprintf(ps->err, ps->errlen, "expression arena exhausted (512 nodes)");
        return NULL;
    }
    AExpr* e = (AExpr*)calloc(1,sizeof(AExpr));
    if (!e) snprintf(ps->err, ps->errlen, "out of memory");
    if (!e) return NULL;
    e->type = type;
    ps->exprs[ps->nexpr++] = e;
    return e;
}

#define PSERR(msg) do{ snprintf(ps->err, ps->errlen, "%s (near '%.8s')", msg, ps->lx.p); return -1; }while(0)

static int parse_expr(Parse* ps, AExpr** out);
static int parse_add(Parse* ps, AExpr** out);
static int parse_cmp(Parse* ps, AExpr** out);

static int parse_primary(Parse* ps, AExpr** out){
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"NOT")){
        lex_next(&ps->lx);
        AExpr* in;
        /* NOT binds tighter than AND: parse a comparison */
        if (parse_cmp(ps, &in)!=0) return -1;
        AExpr* e = ex_new(ps, EX_NOT); if (!e) return -1;
        e->l = in;
        *out = e; return 0;
    }
    if (ps->lx.tk==T_NUM){
        if (ps->lx.ovf) PSERR("number too large (u64 overflow)");
        AExpr* e = ex_new(ps, EX_NUM); if (!e) return -1;
        e->num = ps->lx.num;
        lex_next(&ps->lx);
        *out = e; return 0;
    }
    if (ps->lx.tk==T_IDENT){
        if (is_kw(&ps->lx,"k") || is_kw(&ps->lx,"v")){
            AExpr* e = ex_new(ps, EX_COL); if (!e) return -1;
            e->col = ps->lx.ident[0]=='k' ? COL_K : COL_V;
            lex_next(&ps->lx);
            *out = e; return 0;
        }
        PSERR("expected 'k' or 'v'");
    }
    if (ps->lx.tk==T_MINUS){
        /* constant negative: -(2^64 - n) wrap; -(k) supported via EX_NEG */
        AExpr* e = ex_new(ps, EX_NEG); if (!e) return -1;
        lex_next(&ps->lx);
        AExpr* in;
        if (parse_primary(ps, &in)!=0) return -1;
        /* alpha-query-23: the old spelling folded through (i64)in->num —
         * an implementation-defined u64->i64 conversion when the literal
         * exceeds INT64_MAX (C17 6.3.1.3p3). The unsigned domain gives
         * the same two's-complement wrap with fully defined semantics
         * (the lexer already rejects u64-overflowing literals, so
         * in->num is always a valid u64). */
        if (in->type==EX_NUM){ e->type=EX_NUM; e->num = (u64)0 - in->num; }
        else e->l = in;
        *out = e; return 0;
    }
    if (ps->lx.tk==T_LP){
        lex_next(&ps->lx);
        AExpr* in;
        if (parse_expr(ps, &in)!=0) return -1;
        if (ps->lx.tk!=T_RP) PSERR("expected ')'");
        lex_next(&ps->lx);
        *out = in; return 0;
    }
    PSERR("expected expression");
}

static int parse_mul(Parse* ps, AExpr** out){
    AExpr* l;
    if (parse_primary(ps, &l)!=0) return -1;
    while (ps->lx.tk==T_STAR || ps->lx.tk==T_SLASH || ps->lx.tk==T_PCT){
        u8 op = ps->lx.tk==T_STAR ? OP_MUL : ps->lx.tk==T_SLASH ? OP_DIV : OP_MOD;
        lex_next(&ps->lx);
        AExpr* r;
        if (parse_primary(ps, &r)!=0) return -1;
        AExpr* e = ex_new(ps, EX_BIN); if(!e) return -1;
        e->op=op; e->l=l; e->r=r; l=e;
    }
    *out = l; return 0;
}

static int parse_add(Parse* ps, AExpr** out){
    AExpr* l;
    if (parse_mul(ps, &l)!=0) return -1;
    while (ps->lx.tk==T_PLUS || ps->lx.tk==T_MINUS){
        u8 op = ps->lx.tk==T_PLUS ? OP_ADD : OP_SUB;
        lex_next(&ps->lx);
        AExpr* r;
        if (parse_mul(ps, &r)!=0) return -1;
        AExpr* e = ex_new(ps, EX_BIN); if(!e) return -1;
        e->op=op; e->l=l; e->r=r; l=e;
    }
    *out = l; return 0;
}

static int parse_cmp(Parse* ps, AExpr** out){
    AExpr* l;
    if (parse_add(ps, &l)!=0) return -1;
    /* BETWEEN binds here, consuming its own AND */
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"BETWEEN")){
        lex_next(&ps->lx);
        AExpr* lo; AExpr* hi;
        if (parse_add(ps, &lo)!=0) return -1;
        if (!(ps->lx.tk==T_IDENT && is_kw(&ps->lx,"AND"))) PSERR("BETWEEN needs AND");
        lex_next(&ps->lx);
        if (parse_add(ps, &hi)!=0) return -1;
        AExpr* e = ex_new(ps, EX_BETWEEN); if(!e) return -1;
        e->l=l; e->mid=lo; e->r=hi;
        *out=e; return 0;
    }
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"NOT")){
        /* a NOT BETWEEN b AND c — lowered to NOT(a BETWEEN ...) */
        lex_next(&ps->lx);
        if (!(ps->lx.tk==T_IDENT && is_kw(&ps->lx,"BETWEEN"))) PSERR("expected BETWEEN after NOT");
        lex_next(&ps->lx);
        AExpr* lo; AExpr* hi;
        if (parse_add(ps, &lo)!=0) return -1;
        if (!(ps->lx.tk==T_IDENT && is_kw(&ps->lx,"AND"))) PSERR("BETWEEN needs AND");
        lex_next(&ps->lx);
        if (parse_add(ps, &hi)!=0) return -1;
        AExpr* bw = ex_new(ps, EX_BETWEEN); if(!bw) return -1;
        bw->l=l; bw->mid=lo; bw->r=hi;
        AExpr* nt = ex_new(ps, EX_NOT); if(!nt) return -1;
        nt->l = bw;
        *out=nt; return 0;
    }
    static const struct { TokKind t; u8 op; } cmps[] = {
        {T_EQ,OP_EQ},{T_NE,OP_NE},{T_LT,OP_LT},{T_LE,OP_LE},{T_GT,OP_GT},{T_GE,OP_GE}
    };
    for (size_t i=0;i<sizeof cmps/sizeof *cmps;i++){
        if (ps->lx.tk==cmps[i].t){
            lex_next(&ps->lx);
            AExpr* r;
            if (parse_add(ps, &r)!=0) return -1;
            AExpr* e = ex_new(ps, EX_BIN); if(!e) return -1;
            e->op=cmps[i].op; e->l=l; e->r=r;
            *out=e; return 0;
        }
    }
    *out = l; return 0;
}

static int parse_and(Parse* ps, AExpr** out){
    AExpr* l;
    if (parse_cmp(ps, &l)!=0) return -1;
    while (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"AND")){
        lex_next(&ps->lx);
        AExpr* r;
        if (parse_cmp(ps, &r)!=0) return -1;
        AExpr* e = ex_new(ps, EX_BIN); if(!e) return -1;
        e->op=OP_AND; e->l=l; e->r=r; l=e;
    }
    *out=l; return 0;
}

static int parse_expr(Parse* ps, AExpr** out){
    AExpr* l;
    if (parse_and(ps, &l)!=0) return -1;
    while (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"OR")){
        lex_next(&ps->lx);
        AExpr* r;
        if (parse_and(ps, &r)!=0) return -1;
        AExpr* e = ex_new(ps, EX_BIN); if(!e) return -1;
        e->op=OP_OR; e->l=l; e->r=r; l=e;
    }
    *out=l; return 0;
}

static int parse_agg(Parse* ps, AAggSel* sel){
    static const struct { const char* kw; AAggKind k; } aggs[] = {
        {"SUM",AGG_SUM},{"COUNT",AGG_COUNT},{"MIN",AGG_MIN},{"MAX",AGG_MAX},{"AVG",AGG_AVG}
    };
    for (size_t i=0;i<sizeof aggs/sizeof *aggs;i++){
        if (is_kw(&ps->lx, aggs[i].kw)){
            lex_next(&ps->lx);
            if (ps->lx.tk!=T_LP) PSERR("expected '(' after aggregate");
            lex_next(&ps->lx);
            if (ps->lx.tk==T_STAR){ sel->col=COL_V; lex_next(&ps->lx); }
            else if (ps->lx.tk==T_IDENT && (is_kw(&ps->lx,"k")||is_kw(&ps->lx,"v"))){
                sel->col = ps->lx.ident[0]=='k' ? COL_K : COL_V;
                lex_next(&ps->lx);
            } else PSERR("expected column in aggregate");
            if (ps->lx.tk!=T_RP) PSERR("expected ')'");
            lex_next(&ps->lx);
            sel->kind = (u8)aggs[i].k;
            return 0;
        }
    }
    PSERR("expected aggregate or *");
}

int a_qlang_parse(const char* text, AQuery* q, char* errbuf, size_t errlen){
    Parse* ps = (Parse*)calloc(1,sizeof(Parse));
    if (!ps) return -1;
    ps->lx.p = text;
    ps->err = errbuf; ps->errlen = errlen;
    memset(q, 0, sizeof *q);
    /* alpha-query-07: the documented "default 256" was dead API (no
     * engine read the field) and enforcing it now would silently cap
     * every parse-driven scan at 256 rows. The honest default is
     * UNCAPPED — a LIMIT clause is the only thing that caps, and the
     * interpreter/JIT now honor exactly what the query says. */
    q->limit = A_U64_MAX;
    errbuf[0]=0;

    lex_next(&ps->lx);
    if (!(ps->lx.tk==T_IDENT && is_kw(&ps->lx,"SELECT"))){ free(ps); snprintf(errbuf,errlen,"expected SELECT"); return -1; }
    lex_next(&ps->lx);

    if (ps->lx.tk==T_STAR){
        q->star = 1; lex_next(&ps->lx);
    } else {
        for (;;){
            AAggSel sel = {0};
            if (parse_agg(ps, &sel)!=0) goto fail;
            if (q->aggs_n>=8){ snprintf(errbuf,errlen,"too many aggregates"); goto fail; }
            q->aggs[q->aggs_n++] = sel;
            if (ps->lx.tk==T_COMMA){ lex_next(&ps->lx); continue; }
            break;
        }
    }
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"WHERE")){
        lex_next(&ps->lx);
        AExpr* w;
        if (parse_expr(ps, &w)!=0) goto fail;
        q->where = w;
    }
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"AS")){
        lex_next(&ps->lx);
        if (!(ps->lx.tk==T_IDENT && is_kw(&ps->lx,"OF"))){ snprintf(errbuf,errlen,"expected OF"); goto fail; }
        lex_next(&ps->lx);
        if (ps->lx.tk!=T_NUM){ snprintf(errbuf,errlen,"expected tx number after AS OF"); goto fail; }
        if (ps->lx.ovf){ snprintf(errbuf,errlen,"number too large (u64 overflow)"); goto fail; }
        q->asof_tx = ps->lx.num; q->has_asof=1;
        lex_next(&ps->lx);
    }
    if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"LIMIT")){
        lex_next(&ps->lx);
        if (ps->lx.tk!=T_NUM){ snprintf(errbuf,errlen,"expected number after LIMIT"); goto fail; }
        if (ps->lx.ovf){ snprintf(errbuf,errlen,"number too large (u64 overflow)"); goto fail; }
        q->limit = ps->lx.num;
        lex_next(&ps->lx);
    }
    if (ps->lx.tk!=T_EOF){ snprintf(errbuf,errlen,"unexpected trailing tokens"); goto fail; }
    free(ps);
    return 0;
fail:
    for (int i=0;i<ps->nexpr;i++) free(ps->exprs[i]);
    free(ps);
    /* v2.1.2 (sim-index-32): q->where points into the arena just freed —
     * NULL it or the caller's a_qlang_free double-frees. AQuery carries
     * no other expr pointers (aggs[] are by-value {kind,col}). */
    q->where = NULL;
    return -1;
}

void a_qlang_free(AQuery* q){
    /* v2.1.2 (sim-index-36): iterative free via an explicit stack. The
     * stack is sized to the parse arena's OWN cap (ex_new refuses past
     * 512 nodes), which bounds the worst-case tree (a 512-deep spine)
     * exactly; the old 128-slot stack silently DROPPED subtrees past
     * depth 128 and leaked them. Each node is pushed exactly once, so
     * occupancy can never exceed the arena cap. */
    AExpr* st[512]; int sp=0;
    if (q->where) st[sp++]=q->where;
    while (sp){
        AExpr* e = st[--sp];
        if (e->l && sp < (int)(sizeof st/sizeof st[0])) st[sp++]=e->l;
        if (e->r && sp < (int)(sizeof st/sizeof st[0])) st[sp++]=e->r;
        if (e->mid && sp < (int)(sizeof st/sizeof st[0])) st[sp++]=e->mid;
        free(e);
    }
    memset(q,0,sizeof *q);
}

void a_query_defaults(AQuery* q){
    /* deliberately empty: the documented "default 256" was dead API —
     * alpha-query-07 killed it (see a_qlang_parse); the entry point
     * stays for the frozen header's ABI. */
}

int a_query_range(const AQuery* q, u64* lo, u64* hi){
    *lo = 0; *hi = A_U64_MAX;
    if (!q->where) return 0;
    int found = 0;
    /* walk top-level AND conjuncts */
    AExpr* st[64]; int sp=0;
    st[sp++] = q->where;
    while (sp){
        AExpr* e = st[--sp];
        if (e->type==EX_BIN && e->op==OP_AND){
            if (sp<63) st[sp++]=e->r;
            if (sp<63) st[sp++]=e->l;
            continue;
        }
        if (e->type==EX_BETWEEN && e->l && e->l->type==EX_COL && e->l->col==COL_K
            && e->mid && e->mid->type==EX_NUM && e->r && e->r->type==EX_NUM){
            if (e->mid->num > *lo) *lo = e->mid->num;
            if (e->r->num < *hi) *hi = e->r->num;
            found = 1;
        } else if (e->type==EX_BIN && e->l && e->l->type==EX_COL && e->l->col==COL_K
                   && e->r && e->r->type==EX_NUM){
            switch (e->op){
                case OP_GE: if (e->r->num > *lo) *lo = e->r->num; found=1; break;
                case OP_GT: if (e->r->num >= A_U64_MAX) { *lo = A_U64_MAX; } else if (e->r->num+1 > *lo) *lo = e->r->num+1; found=1; break;
                case OP_LE: if (e->r->num < *hi) *hi = e->r->num; found=1; break;
                case OP_LT: if (e->r->num==0) *hi = 0; else if (e->r->num-1 < *hi) *hi = e->r->num-1; found=1; break;
                case OP_EQ: if (e->r->num > *lo) *lo = e->r->num; if (e->r->num < *hi) *hi = e->r->num; found=1; break;
                default: break;
            }
        } else if (e->type==EX_BIN && e->r && e->r->type==EX_COL && e->r->col==COL_K
                   && e->l && e->l->type==EX_NUM){
            switch (e->op){
                case OP_LE: if (e->l->num > *lo) *lo = e->l->num; found=1; break;   /* a <= k */
                case OP_LT: if (e->l->num >= A_U64_MAX){ *lo=A_U64_MAX; } else if (e->l->num+1 > *lo) *lo = e->l->num+1; found=1; break;
                case OP_GE: if (e->l->num < *hi) *hi = e->l->num; found=1; break;   /* a >= k */
                case OP_GT: if (e->l->num==0) *hi=0; else if (e->l->num-1 < *hi) *hi = e->l->num-1; found=1; break;
                default: break;
            }
        }
    }
    return found;
}

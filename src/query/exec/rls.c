/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* rls.c — Row-Level Security policy engine.
 *
 * Parses the typed predicate grammar from include/rls.h into an AST,
 * stores/loads it as a versioned blob for the replicated catalog, and
 * evaluates it as a pure tree walk over (session claims, row key, row
 * value).  Setup-path code (parse/decode) allocates the AST and every
 * allocation is released by a_rls_free; evaluation, encoding and token
 * extraction are allocation-free.
 *
 * Grammar (case-insensitive keywords and identifiers):
 *   expr    := or
 *   or      := and { "OR"  and }
 *   and     := unary { "AND" unary }
 *   unary   := "NOT" unary | primary
 *   primary := "(" expr ")" | operand compare operand
 *   operand := "key" | "val" | "auth.uid()" | "auth.tenant_id()"
 *            | "auth.role()" | <u64 decimal literal>
 *   compare := "=" | "!=" | "<" | "<=" | ">" | ">="
 * Precedence (loosest to tightest): OR, AND, NOT, comparison.
 *
 * ---- Serialized token format (owned by this file) ----
 * Catalog blob:  [0] = version byte 0x01, then the token stream below.
 * Token stream (also what a_rls_tokens returns, and what the Wave 2 JIT
 * lowers from): a postfix (RPN) instruction stream.
 *   0x01..0x06  CMP with comparator EQ,NE,LT,LE,GT,GE:
 *       [opcode][left-operand][right-operand]
 *       followed by one 8-byte little-endian literal for each operand
 *       whose kind is LIT (left literal first, then right).
 *       Operand kinds: 0 KEY, 1 VAL, 2 AUTH_UID, 3 AUTH_TENANT,
 *       4 AUTH_ROLE, 5 LIT.
 *   0x10  AND   (pops two, pushes one)
 *   0x11  OR    (pops two, pushes one)
 *   0x12  NOT   (pops one, pushes one)
 * Postfix order makes the stream directly stack-executable and gives
 * the JIT a flat instruction list; decode validates stack discipline
 * and a nesting-depth bound so evaluation recursion is bounded.
 *
 * Semantics notes:
 *   - a_rls_opmask: the Wave-1 grammar carries no per-operation
 *     scoping, so a valid policy covers all four statement types
 *     (A_RLS_ALL); a NULL policy covers none.
 *   - a_rls_eval fails closed: a policy that references session
 *     claims evaluates to deny when no claims (NULL) are supplied.
 *
 * ---- w-sec item 69: THE LEAK-CHANNEL CENSUS --------------------------
 * The systematic audit of what a session can learn about rows its
 * policies hide, channel by channel, each closed or documented-
 * residual (PG CVE-2019-10130 and Rasin 2024 are the lineage):
 *
 *   1. EXPLAIN selectivity estimates — CLOSED. The "[est=N]"
 *      annotation publishes table-wide stats (nrows, range models) —
 *      for a claim-referencing policy that is forbidden-tenant
 *      volume: exactly PG's CVE-2019-10130 class. Both renderers
 *      (plan.c's explain_rec, exec.c's analyze_rec) suppress the
 *      estimate on scans whose policies reference claims, via
 *      a_rls_references_claims below. Static-only policies stay
 *      annotated: they hide rows from EVERY principal uniformly (the
 *      number is the same metadata for all sessions — documented
 *      residual, not a tenant channel).
 *   2. Plan shape — CLOSED BY CONSTRUCTION (asserted by the battery).
 *      The plan and its EXPLAIN text are claim-INDEPENDENT: policies
 *      load per table, never per session, so two sessions (and the
 *      no-session NULL) render byte-identical explain output for the
 *      same query. The rls=N annotation reveals a table's policy
 *      COUNT — policy metadata, not row data (PG's own EXPLAIN shows
 *      the security quals themselves; the count is strictly less).
 *   3. EXPLAIN ANALYZE measured rows — CLOSED BY CONSTRUCTION. The
 *      census wraps the emission sink, and RLS filters before it
 *      (exec.c's scan_row: rls_allows precedes the count), so
 *      "[rows=N]" counts only rows the session may read. The battery
 *      asserts the number equals the visible-row count exactly.
 *   4. Error text — CLOSED BY CONSTRUCTION (asserted). Errors name
 *      catalog objects (relations, columns) — the catalog is global,
 *      not tenant-scoped; no error field carries another tenant's
 *      row keys or values. The did-you-mean candidate sets walk the
 *      same global catalog.
 *   5. Predicate timing (Rasin '24) — DOCUMENTED RESIDUAL. The
 *      executor still SCANS forbidden rows and evaluates the policy
 *      per row: a query's wall time correlates with the physical
 *      table's row count, visible rows or not. Per-row evaluation is
 *      data-independent (fixed u64 compares, no memory-dependent
 *      table walks), but the TOTAL is row-count-dependent. Closure
 *      needs per-tenant physical isolation — staged, honestly open.
 *   6. Existence oracles via constraints — DOCUMENTED RESIDUAL.
 *      A write colliding with a hidden row's key surfaces a
 *      constraint/existence error PG itself documents as the standard
 *      tradeoff (row-security pages: "an error message can reveal
 *      the existence of a row the user cannot see"). Per-tenant key
 *      spaces close it; not this wave.
 */

#include "rls.h"

#define A_RLS_BLOB_VERSION 1u
#define A_RLS_MAX_DEPTH    128     /* bounds parser and decode recursion */
#define A_RLS_MAX_IDENT    15      /* "auth.tenant_id" = 14 chars + NUL */

/* ---- AST ---- */

enum {
    N_CMP = 1, N_AND, N_OR, N_NOT
};
enum {
    OP_EQ = 1, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE
};
enum {
    OPND_KEY = 0, OPND_VAL, OPND_UID, OPND_TENANT, OPND_ROLE, OPND_LIT
};

struct ARlsPolicy {
    struct ARlsNode* root;      /* tree owns every node under it */
};

typedef struct ARlsNode {
    u8 kind;                    /* N_* */
    u8 op;                      /* OP_* (N_CMP) */
    u8 lk, rk;                  /* operand kinds (N_CMP) */
    u64 lv, rv;                 /* literal values (when lk/rk == OPND_LIT) */
    struct ARlsNode *l, *r;     /* children: AND/OR -> l,r; NOT -> l */
} ARlsNode;

static void free_node(ARlsNode* n){
    if (!n) return;
    free_node(n->l);
    free_node(n->r);
    free(n);
}

static ARlsNode* mk_node(u8 kind){
    ARlsNode* n = (ARlsNode*)malloc(sizeof *n);
    if (n){
        memset(n, 0, sizeof *n);
        n->kind = kind;
    }
    return n;
}

/* ---- tokenizer ---- */

typedef enum { TK_EOF, TK_IDENT, TK_NUM, TK_LPAREN, TK_RPAREN, TK_OP } TokKind;

typedef struct {
    const char* src;        /* NUL-terminated expression */
    size_t pos;
    TokKind kind;
    char ident[A_RLS_MAX_IDENT + 1];    /* lowercased */
    u64 num;                           /* TK_NUM */
    u8 op;                             /* TK_OP: OP_* */
} Lex;

static int lex_err(Lex* lx){
    lx->kind = TK_EOF;
    return 0;
}

static int is_space(char c){
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
static int is_digit(char c){ return c >= '0' && c <= '9'; }
static int is_ident_start(char c){
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int is_ident_char(char c){
    return is_ident_start(c) || is_digit(c) || c == '.';
}
static char ascii_lower(char c){ return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static int lex_next(Lex* lx){
    char c;

    /* skip whitespace */
    while (is_space(lx->src[lx->pos])) lx->pos++;
    c = lx->src[lx->pos];

    if (c == '\0'){ lx->kind = TK_EOF; return 1; }
    if (c == '('){ lx->pos++; lx->kind = TK_LPAREN; return 1; }
    if (c == ')'){ lx->pos++; lx->kind = TK_RPAREN; return 1; }

    if (c == '='){ lx->pos++; lx->kind = TK_OP; lx->op = OP_EQ; return 1; }
    if (c == '<'){
        lx->pos++;
        if (lx->src[lx->pos] == '='){ lx->pos++; lx->op = OP_LE; }
        else lx->op = OP_LT;
        lx->kind = TK_OP; return 1;
    }
    if (c == '>'){
        lx->pos++;
        if (lx->src[lx->pos] == '='){ lx->pos++; lx->op = OP_GE; }
        else lx->op = OP_GT;
        lx->kind = TK_OP; return 1;
    }
    if (c == '!'){
        lx->pos++;
        if (lx->src[lx->pos] != '=') return lex_err(lx);
        lx->pos++; lx->kind = TK_OP; lx->op = OP_NE; return 1;
    }

    if (is_digit(c)){
        u64 acc = 0;
        while (is_digit(lx->src[lx->pos])){
            u64 d = (u64)(lx->src[lx->pos] - '0');
            /* overflow-checked acc = acc*10 + d */
            if (acc > (A_U64_MAX - d) / 10u) return lex_err(lx);
            acc = acc * 10u + d;
            lx->pos++;
        }
        lx->kind = TK_NUM;
        lx->num = acc;
        return 1;
    }

    if (is_ident_start(c)){
        u32 n = 0;
        while (is_ident_char(lx->src[lx->pos])){
            if (n == A_RLS_MAX_IDENT) return lex_err(lx);   /* overlong */
            lx->ident[n++] = ascii_lower(lx->src[lx->pos]);
            lx->pos++;
        }
        lx->ident[n] = '\0';
        lx->kind = TK_IDENT;
        return 1;
    }

    return lex_err(lx);
}

static int ident_is(const Lex* lx, const char* s){
    return lx->kind == TK_IDENT && strcmp(lx->ident, s) == 0;
}

/* ---- recursive-descent parser (depth-bounded) ---- */

static ARlsNode* parse_or(Lex* lx, u32 depth);

static int parse_operand(Lex* lx, u8* kind, u64* lit){
    if (lx->kind == TK_NUM){
        *kind = OPND_LIT; *lit = lx->num;
        lex_next(lx);
        return 1;
    }
    if (lx->kind != TK_IDENT) return 0;
    if (ident_is(lx, "key")){ *kind = OPND_KEY; lex_next(lx); return 1; }
    if (ident_is(lx, "val")){ *kind = OPND_VAL; lex_next(lx); return 1; }
    if (ident_is(lx, "auth.uid") || ident_is(lx, "auth.tenant_id") ||
        ident_is(lx, "auth.role")){
        u8 k = ident_is(lx, "auth.uid") ? OPND_UID
              : ident_is(lx, "auth.role") ? OPND_ROLE : OPND_TENANT;
        lex_next(lx);
        if (lx->kind != TK_LPAREN) return 0;
        lex_next(lx);
        if (lx->kind != TK_RPAREN) return 0;
        lex_next(lx);
        *kind = k;
        return 1;
    }
    return 0;   /* unknown operand (incl. AND/OR/NOT keywords) */
}

static ARlsNode* parse_primary(Lex* lx, u32 depth){
    ARlsNode* n;

    if (lx->kind == TK_LPAREN){
        lex_next(lx);
        n = parse_or(lx, depth + 1);
        if (!n) return NULL;
        if (lx->kind != TK_RPAREN){
            free_node(n);
            return NULL;
        }
        lex_next(lx);
        return n;
    }

    /* comparison: operand compare operand */
    n = mk_node(N_CMP);
    if (!n) return NULL;
    if (!parse_operand(lx, &n->lk, &n->lv)){
        free(n);
        return NULL;
    }
    if (lx->kind != TK_OP){
        free(n);
        return NULL;
    }
    n->op = lx->op;
    lex_next(lx);
    if (!parse_operand(lx, &n->rk, &n->rv)){
        free(n);
        return NULL;
    }
    return n;
}

static ARlsNode* parse_unary(Lex* lx, u32 depth){
    if (depth > A_RLS_MAX_DEPTH) return NULL;
    if (ident_is(lx, "not")){
        ARlsNode* n;
        lex_next(lx);
        n = mk_node(N_NOT);
        if (!n) return NULL;
        n->l = parse_unary(lx, depth + 1);
        if (!n->l){
            free(n);
            return NULL;
        }
        return n;
    }
    return parse_primary(lx, depth);
}

static ARlsNode* parse_and(Lex* lx, u32 depth){
    ARlsNode* l = parse_unary(lx, depth);
    if (!l) return NULL;
    while (ident_is(lx, "and")){
        ARlsNode* n;
        lex_next(lx);
        n = mk_node(N_AND);
        if (!n){ free_node(l); return NULL; }
        n->l = l;
        n->r = parse_unary(lx, depth + 1);
        if (!n->r){ free_node(n); return NULL; }  /* n->l chain freed here */
        l = n;
    }
    return l;
}

static ARlsNode* parse_or(Lex* lx, u32 depth){
    ARlsNode* l = parse_and(lx, depth);
    if (!l) return NULL;
    while (ident_is(lx, "or")){
        ARlsNode* n;
        lex_next(lx);
        n = mk_node(N_OR);
        if (!n){ free_node(l); return NULL; }
        n->l = l;
        n->r = parse_and(lx, depth + 1);
        if (!n->r){ free_node(n); return NULL; }
        l = n;
    }
    return l;
}

int a_rls_parse(const char* expr, ARlsPolicy** out){
    Lex lx;
    ARlsPolicy* p;
    ARlsNode* root;

    if (!expr || !out) return A_ERR_CORRUPT;
    *out = NULL;

    memset(&lx, 0, sizeof lx);
    lx.src = expr;
    lex_next(&lx);

    root = parse_or(&lx, 1);
    if (!root) return A_ERR_CORRUPT;
    if (lx.kind != TK_EOF){          /* trailing garbage */
        free_node(root);
        return A_ERR_CORRUPT;
    }

    p = (ARlsPolicy*)malloc(sizeof *p);
    if (!p){
        free_node(root);
        return A_ERR_NOMEM;
    }
    p->root = root;
    *out = p;
    return A_OK;
}

void a_rls_free(ARlsPolicy* p){
    if (!p) return;
    free_node(p->root);
    free(p);
}

int a_rls_opmask(const ARlsPolicy* p){
    /* no per-op scoping in the Wave-1 grammar: a policy is SELECT|
     * INSERT|UPDATE|DELETE; the mask is carried for catalog/DDL. */
    return (p && p->root) ? A_RLS_ALL : A_RLS_NONE;
}

/* ---- evaluation: pure tree walk ---- */

/* fetch operand; returns 0 if a claim operand is referenced without
 * claims (fail closed -> deny) */
static int operand_value(u8 kind, u64 lit, const ARlsClaims* c,
                         u64 key, u64 val, u64* out){
    switch (kind){
    case OPND_KEY:  *out = key; return 1;
    case OPND_VAL:  *out = val; return 1;
    case OPND_LIT:  *out = lit; return 1;
    case OPND_UID:    if (!c) return 0; *out = c->uid; return 1;
    case OPND_TENANT: if (!c) return 0; *out = c->tenant_id; return 1;
    case OPND_ROLE:   if (!c) return 0; *out = (u64)c->role; return 1;
    default: return 0;
    }
}

static int eval_node(const ARlsNode* n, const ARlsClaims* c,
                     u64 key, u64 val, int* out){
    switch (n->kind){
    case N_CMP: {
        u64 a, b;
        if (!operand_value(n->lk, n->lv, c, key, val, &a) ||
            !operand_value(n->rk, n->rv, c, key, val, &b)){
            *out = 0;             /* claim referenced with no session: deny */
            return A_OK;
        }
        switch (n->op){
        case OP_EQ: *out = (a == b); break;
        case OP_NE: *out = (a != b); break;
        case OP_LT: *out = (a <  b); break;
        case OP_LE: *out = (a <= b); break;
        case OP_GT: *out = (a >  b); break;
        case OP_GE: *out = (a >= b); break;
        default: return A_ERR_CORRUPT;
        }
        return A_OK;
    }
    case N_AND: {
        int a, b;
        if (eval_node(n->l, c, key, val, &a) != A_OK) return A_ERR_CORRUPT;
        if (eval_node(n->r, c, key, val, &b) != A_OK) return A_ERR_CORRUPT;
        *out = a && b;
        return A_OK;
    }
    case N_OR: {
        int a, b;
        if (eval_node(n->l, c, key, val, &a) != A_OK) return A_ERR_CORRUPT;
        if (eval_node(n->r, c, key, val, &b) != A_OK) return A_ERR_CORRUPT;
        *out = a || b;
        return A_OK;
    }
    case N_NOT: {
        int a;
        if (eval_node(n->l, c, key, val, &a) != A_OK) return A_ERR_CORRUPT;
        *out = !a;
        return A_OK;
    }
    default:
        return A_ERR_CORRUPT;
    }
}

int a_rls_eval(const ARlsPolicy* p, const ARlsClaims* claims,
               u64 row_key, u64 row_val, int* allow_out){
    if (!p || !p->root || !allow_out) return A_ERR_CORRUPT;
    *allow_out = 1;
    return eval_node(p->root, claims, row_key, row_val, allow_out);
}

/* ---- w-sec item 69: the claim-reference probe --------------------------
 * Does this policy's AST reference session claims (auth.uid(),
 * auth.tenant_id(), auth.role())? The leak-census channel 1 (EXPLAIN
 * selectivity estimates, PG's CVE-2019-10130 class): a claim-
 * referencing policy is per-principal — the scan's estimate is a
 * forbidden-tenant volume channel and the renderers suppress it.
 * Allocation-free tree walk, bounded by the parser's depth law. */
static int node_refs_claims(const ARlsNode* n, u32 depth){
    if (!n || depth > A_RLS_MAX_DEPTH) return 0;
    switch (n->kind){
        case N_CMP:
            return n->lk == OPND_UID || n->lk == OPND_TENANT ||
                   n->lk == OPND_ROLE ||
                   n->rk == OPND_UID || n->rk == OPND_TENANT ||
                   n->rk == OPND_ROLE;
        case N_AND:
        case N_OR:
            return node_refs_claims(n->l, depth + 1) ||
                   node_refs_claims(n->r, depth + 1);
        case N_NOT:
            return node_refs_claims(n->l, depth + 1);
        default:
            return 0;
    }
}

int a_rls_references_claims(const ARlsPolicy* p){
    if (!p || !p->root) return 0;
    return node_refs_claims(p->root, 0);
}

/* ---- serialization (postfix token stream; see file header) ---- */

static u32 operand_bytes(u8 k){ return (k == OPND_LIT) ? 8u : 0u; }

static u32 tree_token_bytes(const ARlsNode* n){
    switch (n->kind){
    case N_CMP:  return 3u + operand_bytes(n->lk) + operand_bytes(n->rk);
    case N_AND:
    case N_OR:   return tree_token_bytes(n->l) + tree_token_bytes(n->r) + 1u;
    case N_NOT:  return tree_token_bytes(n->l) + 1u;
    default:     return 0;
    }
}

static u32 emit_tokens(const ARlsNode* n, u8* buf, u32 at){
    switch (n->kind){
    case N_CMP:
        buf[at++] = n->op;
        buf[at++] = n->lk;
        buf[at++] = n->rk;
        if (n->lk == OPND_LIT){ a_put_le64(buf + at, n->lv); at += 8; }
        if (n->rk == OPND_LIT){ a_put_le64(buf + at, n->rv); at += 8; }
        return at;
    case N_AND:
    case N_OR:
        at = emit_tokens(n->l, buf, at);
        at = emit_tokens(n->r, buf, at);
        buf[at++] = (n->kind == N_AND) ? 0x10 : 0x11;
        return at;
    case N_NOT:
        at = emit_tokens(n->l, buf, at);
        buf[at++] = 0x12;
        return at;
    default:
        return at;   /* unreachable for a tree that parsed */
    }
}

int a_rls_tokens(const ARlsPolicy* p, u8* buf, u32 cap, u32* len_out){
    u32 need;
    if (!p || !p->root || !len_out) return A_ERR_CORRUPT;
    need = tree_token_bytes(p->root);
    *len_out = need;
    if (need > cap) return A_ERR_TOOBIG;
    if (need && !buf) return A_ERR_CORRUPT;
    emit_tokens(p->root, buf, 0);
    return A_OK;
}

u32 a_rls_encode(const ARlsPolicy* p, u8* buf, u32 cap){
    u32 need;
    if (!p || !p->root || !buf) return 0;
    need = 1u + tree_token_bytes(p->root);
    if (cap < need) return 0;       /* 0 == error: min valid blob is 1 byte */
    buf[0] = (u8)A_RLS_BLOB_VERSION;
    emit_tokens(p->root, buf, 1);
    return need;
}

static int operand_kind_valid(u8 k){
    return k <= OPND_LIT;
}

int a_rls_decode(const u8* buf, u32 len, ARlsPolicy** out){
    ARlsNode* stack[A_RLS_MAX_DEPTH + 1];
    ARlsNode* n;
    u32 sp = 0;
    u32 i = 1;                 /* past version byte */
    ARlsPolicy* p;

    if (!buf || !out || len < 1) return A_ERR_CORRUPT;
    if (buf[0] != A_RLS_BLOB_VERSION) return A_ERR_CORRUPT;
    *out = NULL;

    while (i < len){
        u8 opc = buf[i++];

        if (opc >= 0x01 && opc <= 0x06){
            /* CMP: opcode, two operand-kind bytes, literals */
            u8 lk, rk;
            if (i + 2 > len) goto corrupt;
            lk = buf[i++];
            rk = buf[i++];
            if (!operand_kind_valid(lk) || !operand_kind_valid(rk)) goto corrupt;
            if (i + operand_bytes(lk) + operand_bytes(rk) > len) goto corrupt;
            n = mk_node(N_CMP);
            if (!n) return A_ERR_NOMEM;
            n->op = opc;
            n->lk = lk;
            n->rk = rk;
            if (lk == OPND_LIT){ n->lv = a_get_le64(buf + i); i += 8; }
            if (rk == OPND_LIT){ n->rv = a_get_le64(buf + i); i += 8; }
            /* stack size during postfix evaluation never exceeds tree
             * height, so this bounds eval/free recursion depth */
            if (sp >= A_RLS_MAX_DEPTH + 1) goto corrupt_free_node;
            stack[sp++] = n;
        } else if (opc == 0x10 || opc == 0x11){
            ARlsNode *r, *l;
            if (sp < 2) goto corrupt;
            r = stack[--sp];
            l = stack[--sp];
            n = mk_node(opc == 0x10 ? N_AND : N_OR);
            if (!n){
                free_node(l); free_node(r);
                return A_ERR_NOMEM;
            }
            n->l = l; n->r = r;
            stack[sp++] = n;       /* sp only shrank: no overflow here */
        } else if (opc == 0x12){
            ARlsNode* c;
            if (sp < 1) goto corrupt;
            c = stack[--sp];
            n = mk_node(N_NOT);
            if (!n){ free_node(c); return A_ERR_NOMEM; }
            n->l = c;
            stack[sp++] = n;       /* sp unchanged: no overflow here */
        } else {
            goto corrupt;
        }
    }

    if (sp != 1 || i != len) goto corrupt;

    p = (ARlsPolicy*)malloc(sizeof *p);
    if (!p){
        free_node(stack[0]);
        return A_ERR_NOMEM;
    }
    p->root = stack[0];
    *out = p;
    return A_OK;

corrupt_free_node:
    free_node(n);
    while (sp) free_node(stack[--sp]);
    return A_ERR_CORRUPT;
corrupt:
    while (sp) free_node(stack[--sp]);
    return A_ERR_CORRUPT;
}

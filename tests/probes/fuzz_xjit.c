/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* differential: a_jit_compile_sql vs reference ev() semantics over
 * random resolved-tag expression trees (k/v vocabulary) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "sql.h"
#include "jit.h"
#include "rng.h"

typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int a_jit_compile_sql(AJit*, const ASqlExpr*, u64, void*,
                             AJitVFetchFn, AJitMode, AJitFn*);

/* ---- reference matcher (like_glob semantics, hand-written) ---- */
static int ref_glob(const u8* v, u32 vlen, const char* p, u32 plen,
                    u32 pi, u32 vi, char esc){
    while (pi < plen){
        int lit = 0; char c = p[pi];
        if (esc && c == esc && pi + 1 < plen){ pi++; c = p[pi]; lit = 1; }
        if (!lit && c == '%'){
            while (pi < plen && p[pi] == '%') pi++;
            if (pi == plen) return 1;
            for (u32 t = vi; t <= vlen; t++)
                if (ref_glob(v, vlen, p, plen, pi, t, esc)) return 1;
            return 0;
        }
        if (!lit && c == '_'){ if (vi >= vlen) return 0; vi++; pi++; continue; }
        if (vi >= vlen || v[vi] != (u8)c) return 0;
        vi++; pi++;
    }
    return vi == vlen;
}

static u64 rev(const ASqlExpr* e, u64 k, u64 v){
    switch (e->kind){
    case SX_NUM: return e->num;
    case SX_COL:
        if (!e->col) return 0;
        if (e->col[1] == '\0') return e->col[0]=='k' ? k : v;
        return 0;
    case SX_UNOP:
        if (e->op == SOP_SUB)  return (u64)0 - rev(e->l,k,v);
        if (e->op == SOP_NOT)  return rev(e->l,k,v) ? 0 : 1;
        if (e->op == SOP_IS_NULL) return 0;
        if (e->op == SOP_IS_NOT_NULL) return 1;
        return 0;
    case SX_BINOP: {
        u64 a = rev(e->l,k,v);
        if (e->op == SOP_AND) return a ? (rev(e->r,k,v)?1:0) : 0;
        if (e->op == SOP_OR)  return a ? 1 : (rev(e->r,k,v)?1:0);
        if (e->op == SOP_IN){
            for (u32 i = 0; i < 16 && e->list[i].name; i++){
                u64 x = strtoull(e->list[i].name, NULL, 10);
                if (a == x) return 1;
            }
            return 0;
        }
        if (e->op == SOP_LIKE){
            if (!e->r || e->r->kind != SX_STR || !e->r->str) return 0;
            u64 x = rev(e->l,k,v);
            u8 vb[8];
            for (u32 q = 0; q < 8; q++) vb[q] = (u8)(x >> (8*q));
            char esc = (e->list[0].name && e->list[0].name[0])
                       ? e->list[0].name[0] : 0;
            return ref_glob(vb, 8, e->r->str, e->r->str_len, 0, 0, esc);
        }
        u64 b = rev(e->r,k,v);
        switch (e->op){
        case SOP_EQ: return a==b;  case SOP_NE: return a!=b;
        case SOP_LT: return a<b;   case SOP_LE: return a<=b;
        case SOP_GT: return a>b;   case SOP_GE: return a>=b;
        case SOP_ADD: return a+b;  case SOP_SUB: return a-b;
        case SOP_MUL: return a*b;
        case SOP_DIV: return b ? a/b : 0;
        case SOP_MOD: return b ? a%b : 0;
        default: return 0;
        }
    }
    case SX_CASE: {
        for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2)
            if (rev(e->args[i],k,v)) return rev(e->args[i+1],k,v);
        if (e->nargs & 1) return rev(e->args[e->nargs-1],k,v);
        return 0;
    }
    default: return 0;
    }
}

/* ---- random tree builder (plan-owned shapes) ---- */
static ASqlExpr* en(void){ return (ASqlExpr*)calloc(1, sizeof(ASqlExpr)); }
static ASqlExpr* mk_col(int k_){ ASqlExpr* e=en(); e->kind=SX_COL; e->col=strdup(k_?"k":"v"); return e; }
static ASqlExpr* mk_num(u64 x){ ASqlExpr* e=en(); e->kind=SX_NUM; e->num=x; return e; }
static ASqlExpr* mk_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=(ASqlOp)op; e->l=l; e->r=r; return e; }

static ASqlExpr* gen(ARng* r, int depth){
    if (depth <= 0 || (a_rng_next(r) % 5) == 0)
        return (a_rng_next(r)&1) ? mk_col((int)(a_rng_next(r)&1)) : mk_num(a_rng_next(r));
    int shape = (int)(a_rng_next(r) % 10);
    if (shape < 5){
        static const u8 ops[] = { SOP_ADD,SOP_SUB,SOP_MUL,SOP_DIV,SOP_MOD,
                                  SOP_EQ,SOP_NE,SOP_LT,SOP_LE,SOP_GT,SOP_GE,
                                  SOP_AND,SOP_OR };
        u8 op = ops[a_rng_below32(r,13)];
        return mk_bin(op, gen(r,depth-1), gen(r,depth-1));
    }
    if (shape == 5 || shape == 6){  /* CASE with 1-2 pairs */
        ASqlExpr* e = en(); e->kind = SX_CASE;
        int np = 1 + (int)(a_rng_next(r)&1);
        for (int i = 0; i < np; i++){
            e->args[e->nargs++] = gen(r, depth-1);
            e->args[e->nargs++] = gen(r, depth-1);
        }
        if (a_rng_next(r)&1) e->args[e->nargs++] = gen(r, depth-1);
        return e;
    }
    if (shape == 7){  /* IN list */
        ASqlExpr* e = en(); e->kind=SX_BINOP; e->op=SOP_IN;
        e->l = gen(r, depth-1);
        int n = 1 + (int)(a_rng_below32(r,8));
        for (int i = 0; i < n; i++){
            char buf[24];
            int wn = snprintf(buf, sizeof buf, "%llu",
                             (unsigned long long)(a_rng_next(r)%100000));
            e->list[i].name = strdup(buf); e->list[i].n = (u32)wn;
        }
        return e;
    }
    /* LIKE with a literal pattern */
    ASqlExpr* e = en(); e->kind=SX_BINOP; e->op=SOP_LIKE;
    e->l = gen(r, depth-1);
    ASqlExpr* p = en(); p->kind=SX_STR;
    static const char* pats[] = { "a%", "%b", "a_c", "abc", "%a%", "%%", "____",
                                  "a%b", "_bc", "a", "" };
    const char* s = pats[a_rng_below32(r,11)];
    p->str = strdup(s); p->str_len = (u32)strlen(s);
    e->r = p;
    return e;
}


static void dump(const ASqlExpr* e){
    if (!e){ printf("NULL"); return; }
    switch (e->kind){
    case SX_NUM: printf("%llu",(unsigned long long)e->num); return;
    case SX_COL: printf("%s", e->col); return;
    case SX_UNOP: printf("NOT("); dump(e->l); printf(")"); return;
    case SX_BINOP: {
        static const char* ops[] = {"AND","OR","NOT","==","!=","<","<=",">",">=",
                                    "+","-","*","/","%","LIKE","IN","ISN","!N"};
        if (e->op==SOP_IN){
            printf("(IN "); dump(e->l); printf(" {");
            for (u32 i=0;i<16&&e->list[i].name;i++) printf("%s,",e->list[i].name);
            printf("})"); return;
        }
        printf("("); dump(e->l); printf(" %s ", ops[e->op]); dump(e->r); printf(")");
        return;
    }
    case SX_CASE: {
        printf("CASE(");
        for (u32 i=0;i<e->nargs && i<8;i++){ dump(e->args[i]); if (i+1<e->nargs) printf(","); }
        printf(")"); return;
    }
    default: printf("?"); return;
    }
}

static u64 g_k0, g_v0;
static void free_tree(ASqlExpr* e){
    if (!e) return;
    free_tree(e->l); free_tree(e->r);
    for (u32 i = 0; i < 8 && e->args[i]; i++) free_tree(e->args[i]);
    for (u32 i = 0; i < 16 && e->list[i].name; i++) free(e->list[i].name);
    free(e->col); free(e->str); free(e);
}

int main(void){
    ARng r = a_rng_seed(1770, 13);
    u64 n = 512;
    u64* k = aligned_alloc(4096,(n+32)*8);
    u64* v = aligned_alloc(4096,(n+32)*8);
    AJit* jit = a_jit_new();
    int compiles = 0, fails = 0;
    for (int t = 0; t < 6000; t++){
        for (u64 i = 0; i < n; i++){
            k[i] = a_rng_next(&r);
            v[i] = a_rng_next(&r);
        }
        ASqlExpr* w = gen(&r, 4);
        g_k0 = k[0]; g_v0 = v[0];
        u64 reftotal = 0;
        for (u64 i = 0; i < n; i++) if (rev(w, k[i], v[i])) reftotal++;
        AJitFn f;
        if (a_jit_compile_sql(jit, w, 0, NULL, NULL, AJIT_AUTO, &f) != A_OK){
            free_tree(w); continue;
        }
        compiles++;
        AQOut o; a_qout_init(&o);
        u64 sk[512+8], sv[512+8];
        o.star_k = sk; o.star_v = sv; o.star_cap = 512;
        a_jit_call(&f, k, v, n, &o);
        if (o.nmatch != reftotal){
            fails++;
            printf("MISMATCH nmatch %llu vs ref %llu  expr=",
                   (unsigned long long)o.nmatch, (unsigned long long)reftotal);
            dump(w); printf("\n");
            if (fails >= 5){ free_tree(w); break; }
        }
        free_tree(w);
    }
    printf("xjit fuzz: %d compiled, %d mismatches\n", compiles, fails);
    a_jit_free(jit);
    return 0;
}

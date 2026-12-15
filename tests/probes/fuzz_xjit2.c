/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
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
    case SX_COL: if (!e->col) return 0;
        if (e->col[1]=='\0') return e->col[0]=='k' ? k : v; return 0;
    case SX_UNOP:
        if (e->op==SOP_SUB) return (u64)0-rev(e->l,k,v);
        if (e->op==SOP_NOT) return rev(e->l,k,v)?0:1;
        return 0;
    case SX_BINOP: {
        u64 a = rev(e->l,k,v);
        if (e->op==SOP_AND) return a ? (rev(e->r,k,v)?1:0) : 0;
        if (e->op==SOP_OR)  return a ? 1 : (rev(e->r,k,v)?1:0);
        if (e->op==SOP_IN){
            for (u32 i=0;i<16 && e->list[i].name;i++){
                u64 x = strtoull(e->list[i].name,NULL,10);
                if (a==x) return 1;
            } return 0;
        }
        if (e->op==SOP_LIKE){
            if (!e->r || e->r->kind!=SX_STR || !e->r->str) return 0;
            u64 x = rev(e->l,k,v);
            u8 vb[8];
            for (u32 q=0;q<8;q++) vb[q]=(u8)(x>>(8*q));
            char esc = (e->list[0].name && e->list[0].name[0]) ? e->list[0].name[0] : 0;
            return ref_glob(vb, 8, e->r->str, e->r->str_len, 0, 0, esc);
        }
        u64 b = rev(e->r,k,v);
        switch (e->op){
        case SOP_EQ:return a==b;case SOP_NE:return a!=b;case SOP_LT:return a<b;
        case SOP_LE:return a<=b;case SOP_GT:return a>b;case SOP_GE:return a>=b;
        case SOP_ADD:return a+b;case SOP_SUB:return a-b;case SOP_MUL:return a*b;
        case SOP_DIV:return b?a/b:0;case SOP_MOD:return b?a%b:0;default:return 0;
        }
    }
    case SX_CASE:{
        for (u32 i=0;i+1<(u32)e->nargs;i+=2)
            if (rev(e->args[i],k,v)) return rev(e->args[i+1],k,v);
        if (e->nargs&1) return rev(e->args[e->nargs-1],k,v);
        return 0;
    }
    default: return 0;
    }
}
static ASqlExpr* en(void){ return (ASqlExpr*)calloc(1,sizeof(ASqlExpr)); }
static ASqlExpr* mk_col(const char* c){ ASqlExpr* e=en(); e->kind=SX_COL; e->col=strdup(c); return e; }
static ASqlExpr* mk_num(u64 x){ ASqlExpr* e=en(); e->kind=SX_NUM; e->num=x; return e; }
static ASqlExpr* mk_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=(ASqlOp)op; e->l=l; e->r=r; return e; }

static void dump(const ASqlExpr* e){
    if (!e){ printf("NULL"); return; }
    switch (e->kind){
    case SX_NUM: printf("%llu", (unsigned long long)e->num); return;
    case SX_COL: printf("%s", e->col); return;
    case SX_BINOP:
        printf("("); dump(e->l);
        static const char* ops[] = {"AND","OR","NOT","==","!=","<","<=",">",">=",
                                    "+","-","*","/","%","LIKE","IN","ISNULL","!NULL"};
        printf(" %s ", ops[e->op]); dump(e->r); printf(")"); return;
    case SX_CASE:
        printf("CASE(");
        for (u32 i=0;i<e->nargs;i++){ dump(e->args[i]); if (i+1<e->nargs) printf(","); }
        printf(")"); return;
    default: printf("?"); return;
    }
}

static void run_one(const char* label, ASqlExpr* w, u64* k, u64* v, u64 n){
    u64 reftotal = 0;
    for (u64 i = 0; i < n; i++) if (rev(w,k[i],v[i])) reftotal++;
    AJit* jit = a_jit_new();
    AJitFn f;
    if (a_jit_compile_sql(jit, w, 0, NULL, NULL, AJIT_AUTO, &f) != A_OK){
        printf("%-22s : REJECTED\n", label); a_jit_free(jit); return;
    }
    AQOut o; a_qout_init(&o);
    static u64 sk[520], sv[520];
    o.star_k=sk; o.star_v=sv; o.star_cap=512;
    a_jit_call(&f, k, v, n, &o);
    int bad = o.nmatch != reftotal;
    printf("%-22s : jit=%llu ref=%llu %s   expr=", label,
           (unsigned long long)o.nmatch, (unsigned long long)reftotal,
           bad ? "<-- MISMATCH" : "");
    if (bad) dump(w);
    printf("\n");
    a_jit_free(jit);
}

int main(void){
    u64 n = 64;
    u64* k = aligned_alloc(4096,(n+32)*8);
    u64* v = aligned_alloc(4096,(n+32)*8);
    for (u64 i=0;i<n;i++){ k[i]=0x1000+i; v[i]=i*7+3; }

    /* candidate shapes: AND/OR with comparison/comparison */
    run_one("EQ-AND-EQ",
            mk_bin(SOP_AND, mk_bin(SOP_EQ, mk_col("v"), mk_num(3)),
                                  mk_bin(SOP_EQ, mk_col("k"), mk_num(0x1000))), k, v, n);
    run_one("LT-OR-GT",
            mk_bin(SOP_OR, mk_bin(SOP_LT, mk_col("v"), mk_num(10)),
                                 mk_bin(SOP_GT, mk_col("k"), mk_num(0x1030))), k, v, n);
    run_one("EQ-OR-EQ",
            mk_bin(SOP_OR, mk_bin(SOP_EQ, mk_col("v"), mk_num(3)),
                                mk_bin(SOP_EQ, mk_col("v"), mk_num(10))), k, v, n);
    run_one("arith-LT",
            mk_bin(SOP_LT, mk_bin(SOP_ADD, mk_col("k"), mk_num(5)), mk_col("v")), k, v, n);
    run_one("MOD-EQ",
            mk_bin(SOP_EQ, mk_bin(SOP_MOD, mk_col("v"), mk_num(7)), mk_num(3)), k, v, n);
    {   ASqlExpr* nt = en(); nt->kind=SX_UNOP; nt->op=SOP_NOT;
        nt->l = mk_bin(SOP_LT, mk_col("v"), mk_num(10));
        ASqlExpr* w = nt; run_one("NOT(v<10)", w, k, v, n); }
    {   ASqlExpr* c = en(); c->kind=SX_CASE; c->nargs=3;
        c->args[0]=mk_bin(SOP_LT,mk_col("v"),mk_num(10));
        c->args[1]=mk_num(1); c->args[2]=mk_num(0);
        run_one("CASE 1pair+else", c, k, v, n); }
    {   ASqlExpr* e = en(); e->kind=SX_BINOP; e->op=SOP_IN; e->l=mk_col("v");
        e->list[0].name=strdup("3"); e->list[1].name=strdup("10");
        run_one("IN(3,10)", e, k, v, n); }
    {   ASqlExpr* e = en(); e->kind=SX_BINOP; e->op=SOP_LIKE;
        e->l=mk_col("v"); ASqlExpr* p=en(); p->kind=SX_STR;
        p->str=strdup("%"); p->str_len=1; e->r=p;
        run_one("LIKE '%'(v)", e, k, v, n); }
    return 0;
}

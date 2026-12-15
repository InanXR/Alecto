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

typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int a_jit_compile_sql(AJit*, const ASqlExpr*, u64, void*,
                             AJitVFetchFn, AJitMode, AJitFn*);
static ASqlExpr* en(void){ return (ASqlExpr*)calloc(1,sizeof(ASqlExpr)); }
static ASqlExpr* mk_col(const char* c){ ASqlExpr* e=en(); e->kind=SX_COL; e->col=strdup(c); return e; }
static ASqlExpr* mk_num(u64 x){ ASqlExpr* e=en(); e->kind=SX_NUM; e->num=x; return e; }
static ASqlExpr* mk_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=(ASqlOp)op; e->l=l; e->r=r; return e; }
static ASqlExpr* mk_like(ASqlExpr* l, const char* pat){
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=SOP_LIKE; e->l=l;
    ASqlExpr* p=en(); p->kind=SX_STR; p->str=strdup(pat); p->str_len=(u32)strlen(pat);
    e->r=p; return e; }

/* ref like: 8 LE bytes, glob */
static int rg(const u8* v, const char* p, u32 plen, u32 pi, u32 vi){
    while (pi < plen){
        char c = p[pi];
        if (c == '%'){
            while (pi < plen && p[pi]=='%') pi++;
            if (pi == plen) return 1;
            for (u32 t = vi; t <= 8; t++) if (rg(v,p,plen,pi,t)) return 1;
            return 0;
        }
        if (c == '_'){ if (vi >= 8) return 0; vi++; pi++; continue; }
        if (vi >= 8 || v[vi] != (u8)c) return 0;
        vi++; pi++;
    }
    return vi == 8;
}
static u64 rv(const ASqlExpr* e, u64 k, u64 v){
    switch (e->kind){
    case SX_NUM: return e->num;
    case SX_COL: return e->col[0]=='k'?k:v;
    case SX_BINOP: {
        if (e->op==SOP_LIKE){
            u64 x = rv(e->l,k,v);
            u8 vb[8];
            for (u32 q=0;q<8;q++) vb[q]=(u8)(x>>(8*q));
            return rg(vb, e->r->str, e->r->str_len, 0, 0);
        }
        u64 a = rv(e->l,k,v);
        if (e->op==SOP_AND) return a ? (rv(e->r,k,v)?1:0) : 0;
        if (e->op==SOP_OR)  return a ? 1 : (rv(e->r,k,v)?1:0);
        u64 b = rv(e->r,k,v);
        switch (e->op){
        case SOP_EQ:return a==b;case SOP_NE:return a!=b;case SOP_LT:return a<b;
        case SOP_LE:return a<=b;case SOP_GT:return a>b;case SOP_GE:return a>=b;
        case SOP_ADD:return a+b;case SOP_SUB:return a-b;case SOP_MUL:return a*b;
        case SOP_DIV:return b?a/b:0;case SOP_MOD:return b?a%b:0;default:return 0;
        }
    }
    default: return 0;
    }
}

static void t(const char* label, ASqlExpr* w, u64* k, u64* v, u64 n){
    u64 ref = 0;
    for (u64 i=0;i<n;i++) if (rv(w,k[i],v[i])) ref++;
    AJit* jit = a_jit_new();
    AJitFn f;
    if (a_jit_compile_sql(jit, w, 0, NULL, NULL, AJIT_AUTO, &f) != A_OK){
        printf("%-28s REJECTED\n", label); a_jit_free(jit); return;
    }
    AQOut o; a_qout_init(&o);
    static u64 sk[600], sv[600];
    o.star_k=sk; o.star_v=sv; o.star_cap=512;
    a_jit_call(&f, k, v, n, &o);
    printf("%-28s jit=%-4llu ref=%-4llu %s\n", label,
           (unsigned long long)o.nmatch, (unsigned long long)ref,
           o.nmatch != ref ? "<-- MISMATCH" : "");
    a_jit_free(jit);
}

int main(void){
    u64 n = 256;
    u64* k = aligned_alloc(4096,(n+32)*8);
    u64* v = aligned_alloc(4096,(n+32)*8);
    for (u64 i=0;i<n;i++){ k[i]=i; v[i]=i*0x0101010101010101ull; } /* bytes = i low byte */

    t("v LIKE 'aa'", mk_like(mk_col("v"), "aa"), k, v, n);
    t("(v LIKE 'aa')+1 > 0", mk_bin(SOP_GT, mk_bin(SOP_ADD, mk_like(mk_col("v"),"aa"), mk_num(1)), mk_num(0)), k, v, n);
    t("(v LIKE 'aa') AND k<5", mk_bin(SOP_AND, mk_like(mk_col("v"),"aa"), mk_bin(SOP_LT,mk_col("k"),mk_num(5))), k, v, n);
    t("((v LIKE 'aa') + (v LIKE 'aa')) == 2", mk_bin(SOP_EQ, mk_bin(SOP_ADD, mk_like(mk_col("v"),"aa"), mk_like(mk_col("v"),"aa")), mk_num(2)), k, v, n);
    t("NOT(v LIKE 'aa')", ({ ASqlExpr* e=en(); e->kind=SX_UNOP; e->op=SOP_NOT; e->l=mk_like(mk_col("v"),"aa"); e; }), k, v, n);
    t("v LIKE '%aa%'", mk_like(mk_col("v"), "%aa%"), k, v, n);
    t("v LIKE '_a'", mk_like(mk_col("v"), "_a"), k, v, n);
    t("(v LIKE 'aa') == 1", mk_bin(SOP_EQ, mk_like(mk_col("v"),"aa"), mk_num(1)), k, v, n);
    t("(v LIKE 'aa') / (v LIKE 'aa')", mk_bin(SOP_DIV, mk_like(mk_col("v"),"aa"), mk_like(mk_col("v"),"aa")), k, v, n);
    t("CASE(v<5 -> LIKE) ", ({ ASqlExpr* c=en(); c->kind=SX_CASE; c->nargs=2;
        c->args[0]=mk_bin(SOP_LT,mk_col("k"),mk_num(5));
        c->args[1]=mk_like(mk_col("v"),"aa"); c; }), k, v, n);
    return 0;
}

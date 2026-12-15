/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* shrink failing expanded-JIT trees to a minimal shape */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "sql.h"
#include "jit.h"
#include "rng.h"

typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int a_jit_compile_sql(AJit*, const ASqlExpr*, u64, void*, AJitVFetchFn, AJitMode, AJitFn*);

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
    case SX_UNOP:
        if (e->op==SOP_SUB) return (u64)0-rv(e->l,k,v);
        if (e->op==SOP_NOT) return rv(e->l,k,v)?0:1;
        if (e->op==SOP_IS_NULL) return 0;
        return 1;
    case SX_BINOP: {
        u64 a = rv(e->l,k,v);
        if (e->op==SOP_AND) return a?(rv(e->r,k,v)?1:0):0;
        if (e->op==SOP_OR)  return a?1:(rv(e->r,k,v)?1:0);
        if (e->op==SOP_IN){
            for (u32 i=0;i<16&&e->list[i].name;i++)
                if (a == strtoull(e->list[i].name,NULL,10)) return 1;
            return 0;
        }
        if (e->op==SOP_LIKE){
            u64 x = rv(e->l,k,v);
            u8 vb[8];
            for (u32 q=0;q<8;q++) vb[q]=(u8)(x>>(8*q));
            return rg(vb, e->r->str, e->r->str_len, 0, 0);
        }
        u64 b = rv(e->r,k,v);
        switch (e->op){
        case SOP_EQ:return a==b;case SOP_NE:return a!=b;case SOP_LT:return a<b;
        case SOP_LE:return a<=b;case SOP_GT:return a>b;case SOP_GE:return a>=b;
        case SOP_ADD:return a+b;case SOP_SUB:return a-b;case SOP_MUL:return a*b;
        case SOP_DIV:return b?a/b:0;case SOP_MOD:return b?a%b:0;default:return 0;
        }
    }
    case SX_CASE:{
        for (u32 i=0;i+1<(u32)e->nargs;i+=2)
            if (rv(e->args[i],k,v)) return rv(e->args[i+1],k,v);
        if (e->nargs&1) return rv(e->args[e->nargs-1],k,v);
        return 0;
    }
    default: return 0;
    }
}

/* count nodes; substitution helpers */
static int ncount(const ASqlExpr* e){
    if (!e) return 0;
    int n = 1;
    n += ncount(e->l) + ncount(e->r);
    for (u32 i=0;i<8&&e->args[i];i++) n += ncount(e->args[i]);
    return n;
}
/* replace the nth node (pre-order) with a constant, in a CLONE */
static ASqlExpr* clone(const ASqlExpr* e){
    if (!e) return NULL;
    ASqlExpr* c = (ASqlExpr*)calloc(1,sizeof(ASqlExpr));
    *c = *e;
    if (e->col) c->col = strdup(e->col);
    if (e->str) c->str = strdup(e->str);
    c->l = clone(e->l); c->r = clone(e->r);
    for (u32 i=0;i<8&&e->args[i];i++) c->args[i] = clone(e->args[i]);
    for (u32 i=0;i<16&&e->list[i].name;i++){ c->list[i].name=strdup(e->list[i].name); c->list[i].n=e->list[i].n; }
    return c;
}
static ASqlExpr** nth_ptr(ASqlExpr** slot, int* idx){
    ASqlExpr* e = *slot;
    if (!e) return NULL;
    if (*idx == 0) return slot;
    (*idx)--;
    ASqlExpr** r = NULL;
    if ((r = nth_ptr(&e->l, idx))) return r;
    if ((r = nth_ptr(&e->r, idx))) return r;
    for (u32 i=0;i<8&&e->args[i];i++)
        if ((r = nth_ptr(&e->args[i], idx))) return r;
    return NULL;
}

static ASqlExpr* en(void){ return (ASqlExpr*)calloc(1,sizeof(ASqlExpr)); }
static ASqlExpr* mk_col(int kv){ ASqlExpr* e=en(); e->kind=SX_COL; e->col=strdup(kv?"k":"v"); return e; }
static ASqlExpr* mk_num(u64 x){ ASqlExpr* e=en(); e->kind=SX_NUM; e->num=x; return e; }
static ASqlExpr* mk_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=(ASqlOp)op; e->l=l; e->r=r; return e; }
static ASqlExpr* gen(ARng* r, int depth){
    if (depth <= 0 || (a_rng_next(r)%5)==0)
        return (a_rng_next(r)&1) ? mk_col((int)(a_rng_next(r)&1)) : mk_num(a_rng_next(r));
    int shape = (int)(a_rng_next(r)%10);
    if (shape < 5){
        static const u8 ops[] = { SOP_ADD,SOP_SUB,SOP_MUL,SOP_DIV,SOP_MOD,
                                  SOP_EQ,SOP_NE,SOP_LT,SOP_LE,SOP_GT,SOP_GE,SOP_AND,SOP_OR };
        return mk_bin(ops[a_rng_below32(r,13)], gen(r,depth-1), gen(r,depth-1));
    }
    if (shape==5||shape==6){
        ASqlExpr* e=en(); e->kind=SX_CASE;
        int np = 1+(int)(a_rng_next(r)&1);
        for (int i=0;i<np;i++){ e->args[e->nargs++]=gen(r,depth-1); e->args[e->nargs++]=gen(r,depth-1); }
        if (a_rng_next(r)&1) e->args[e->nargs++]=gen(r,depth-1);
        return e;
    }
    if (shape==7){
        ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=SOP_IN;
        e->l = gen(r,depth-1);
        int n = 1+(int)(a_rng_below32(r,8));
        for (int i=0;i<n;i++){
            char buf[24];
            int wn = snprintf(buf,sizeof buf,"%llu",(unsigned long long)(a_rng_next(r)%100000));
            e->list[i].name=strdup(buf); e->list[i].n=(u32)wn;
        }
        return e;
    }
    ASqlExpr* e=en(); e->kind=SX_BINOP; e->op=SOP_LIKE;
    e->l = gen(r,depth-1);
    ASqlExpr* p=en(); p->kind=SX_STR;
    static const char* pats[] = {"a%","%b","a_c","abc","%a%","%%","____","a%b","_bc","a",""};
    const char* s = pats[a_rng_below32(r,11)];
    p->str=strdup(s); p->str_len=(u32)strlen(s);
    e->r=p; return e;
}

static u64* gk; static u64* gv; static u64 gn;

static int check(const ASqlExpr* w){
    u64 ref = 0;
    for (u64 i=0;i<gn;i++) if (rv(w,gk[i],gv[i])) ref++;
    AJit* jit = a_jit_new();
    AJitFn f;
    if (a_jit_compile_sql(jit, w, 0, NULL, NULL, AJIT_AUTO, &f) != A_OK){ a_jit_free(jit); return -1; }
    AQOut o; a_qout_init(&o);
    static u64 sk[600], sv[600];
    o.star_k=sk; o.star_v=sv; o.star_cap=512;
    a_jit_call(&f, gk, gv, gn, &o);
    a_jit_free(jit);
    return o.nmatch != ref;
}

static void pdump(const ASqlExpr* e){
    if (!e){ printf("NULL"); return; }
    switch (e->kind){
    case SX_NUM: printf("%llu",(unsigned long long)e->num); return;
    case SX_COL: printf("%s", e->col); return;
    case SX_UNOP: printf("NOT("); pdump(e->l); printf(")"); return;
    case SX_BINOP:{
        static const char* ops[] = {"AND","OR","NOT","==","!=","<","<=",">",">=",
                                    "+","-","*","/","%","LIKE","IN","ISN","!N"};
        if (e->op==SOP_IN){ printf("(IN "); pdump(e->l); printf(" {");
            for (u32 i=0;i<16&&e->list[i].name;i++) printf("%s,",e->list[i].name);
            printf("})"); return; }
        printf("("); pdump(e->l); printf(" %s ", ops[e->op]); pdump(e->r); printf(")"); return; }
    case SX_CASE:{ printf("CASE(");
        for (u32 i=0;i<e->nargs&&i<8;i++){ pdump(e->args[i]); if (i+1<e->nargs) printf(","); }
        printf(")"); return; }
    case SX_STR: printf("'%s'", e->str); return;
    default: printf("?"); return;
    }
}

int main(void){
    u64 n = 256;
    u64* k = aligned_alloc(4096,(n+32)*8);
    u64* v = aligned_alloc(4096,(n+32)*8);
    for (u64 i=0;i<n;i++){ k[i]=i*0x0101010101010101ull; v[i]=i*0x0101010101010101ull; }
    gk=k; gv=v; gn=n;
    ARng r = a_rng_seed(strtoull(getenv("FZ")?getenv("FZ"):"777",0,10), 13);
    /* regenerate the failing trees with the same seed sequence */
    for (int t=0;t<400;t++){
        for (u64 i=0;i<n;i++){ k[i]=a_rng_next(&r); v[i]=a_rng_next(&r); }
        ASqlExpr* w = gen(&r, 4);
        if (check(w) == 1){
            /* shrink: try replacing each node with a constant */
            int improved = 1;
            while (improved){
                improved = 0;
                for (int idx = 0; idx < ncount(w); idx++){
                    ASqlExpr* cand = clone(w);
                    int i2 = idx;
                    ASqlExpr** slot = nth_ptr(&cand, &i2);
                    if (!slot) continue;
                    ASqlExpr* num = mk_num(0x6161);
                    *slot = num;
                    if (check(cand) == 1){ w = cand; improved = 1; break; }
                }
            }
            setvbuf(stdout,NULL,_IONBF,0); printf("MINIMAL FAILING TREE: "); pdump(w); printf("\n");
            return 0;
        }
    }
    printf("no failing tree found\n");
    return 0;
}

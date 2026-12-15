/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_JIT_IR_H
#define A_JIT_IR_H
/* Alecto JIT: the arch-independent IR core, extracted verbatim from
 * src/query/jit.c (the alpha ARM64 wave's architectural insight: the
 * expression trees, predicate lowering, register allocation and the
 * vectorization planner are arch-free; only the byte emitters are not).
 * Included by src/query/jit.c (x86-64) and src/query/jit_a64.c (ARM64).
 * Every function keeps internal linkage: each translation unit owns its
 * copy, exactly as before the extraction (x86 codegen unchanged). */

#include "jit.h"

enum {
    IR_LOADK, IR_COL, IR_ADD, IR_SUB, IR_MUL, IR_DIV, IR_MOD,
    IR_DIVC, IR_MODC,           /* const divisor in imm2 (pow2 flag in imm) */
    IR_EQ, IR_NE, IR_LT, IR_LE, IR_GT, IR_GE,
    IR_AND, IR_OR, IR_NOT
};
typedef struct IRIns {
    u8 op, dst, a, b, bcol, is_bool;
    u64 imm, imm2;
} IRIns;

#define IR_MAX 256
typedef struct IRCtx {
    IRIns ins[IR_MAX];
    int n;
    u8 boolv[200];
    int nv;
} IRCtx;

static inline int ir_newv(IRCtx* c){ return c->nv++; }

/* one IR instruction = one fresh vreg: dst is a new virtual register
 * index (SSA-style), operands reference earlier vregs, and boolv[]
 * records whether the value is a 0/1 comparison result — ir_expr's
 * AND/OR normalization reads it to decide whether an operand needs a
 * !=0 reduction before the boolean op consumes it. */
static inline int ir_emit(IRCtx* c, u8 op, int a, int b, u64 imm, u64 imm2, int is_bool){
    if (c->n >= IR_MAX || c->nv >= 200) return -1;
    IRIns* i = &c->ins[c->n];
    i->op=op; i->a=(u8)a; i->b=(u8)b; i->imm=imm; i->imm2=imm2; i->is_bool=(u8)is_bool;
    i->dst = (u8)ir_newv(c);
    c->boolv[i->dst] = (u8)is_bool;
    c->n++;
    return i->dst;
}

static inline int ir_const(IRCtx* c, u64 v){ return ir_emit(c, IR_LOADK, 0,0, v,0, 0); }
static inline int ir_col(IRCtx* c, int col){ return ir_emit(c, IR_COL, 0,0, (u64)col,0, 0); }

static inline int ir_expr(IRCtx* c, const AExpr* e){
    switch (e->type){
        case EX_NUM: return ir_const(c, e->num);
        case EX_COL: return ir_col(c, e->col);
        case EX_NEG: {
            int x = ir_expr(c, e->l);
            int z = ir_const(c, 0);
            return ir_emit(c, IR_SUB, z, x, 0,0, 0);
        }
        case EX_NOT: {
            int x = ir_expr(c, e->l);
            return ir_emit(c, IR_NOT, x, 0, 0,0, 1);
        }
        case EX_BETWEEN: {
            int x = ir_expr(c, e->l);
            int lo = ir_expr(c, e->mid);
            int hi = ir_expr(c, e->r);
            int g = ir_emit(c, IR_GE, x, lo, 0,0, 1);
            int l = ir_emit(c, IR_LE, x, hi, 0,0, 1);
            return ir_emit(c, IR_AND, g, l, 0,0, 1);
        }
        case EX_BIN: {
            if (e->op==OP_AND || e->op==OP_OR){
                int a = ir_expr(c, e->l);
                int b = ir_expr(c, e->r);
                if (a<0||b<0) return -1;
                /* normalize to 0/1 when an operand isn't a comparison result */
                if (!c->boolv[a]){
                    int z = ir_const(c, 0);
                    int eq = ir_emit(c, IR_EQ, a, z, 0,0, 1);
                    a = ir_emit(c, IR_NOT, eq, 0, 0,0, 1);
                }
                if (!c->boolv[b]){
                    int z = ir_const(c, 0);
                    int eq = ir_emit(c, IR_EQ, b, z, 0,0, 1);
                    b = ir_emit(c, IR_NOT, eq, 0, 0,0, 1);
                }
                return ir_emit(c, e->op==OP_AND?IR_AND:IR_OR, a, b, 0,0, 1);
            }
            if (e->op==OP_DIV || e->op==OP_MOD){
                if (e->r->type==EX_NUM && e->r->num==0)
                    return ir_const(c, 0);   /* x/0 = x%0 = 0 */
                int a = ir_expr(c, e->l);
                int b = ir_expr(c, e->r);
                if (e->r->type==EX_NUM){
                    u64 d = e->r->num;
                    if ((d & (d-1))==0 && d!=0){
                        u8 sh = 0; u64 t=d; while (t>>=1) sh++;
                        if (e->op==OP_DIV)
                            return ir_emit(c, IR_DIVC, a, 0, sh, d, 0);
                        /* MODC: mask = d-1 in imm (d=1 -> mask 0 -> always 0) */
                        return ir_emit(c, IR_MODC, a, 0, d-1, d, 0);
                    }
                    return ir_emit(c, e->op==OP_DIV?IR_DIV:IR_MOD, a, b, 0,0, 0);
                }
                return ir_emit(c, e->op==OP_DIV?IR_DIV:IR_MOD, a, b, 0,0, 0);
            }
            static const u8 map[] = {IR_ADD,IR_SUB,IR_MUL,IR_DIV,IR_MOD,
                                      IR_EQ,IR_NE,IR_LT,IR_LE,IR_GT,IR_GE,IR_AND,IR_OR};
            int a = ir_expr(c, e->l);
            int b = ir_expr(c, e->r);
            u8 op = map[e->op];
            int is_bool = (e->op>=OP_EQ && e->op<=OP_GE);
            return ir_emit(c, op, a, b, 0,0, is_bool);
        }
    }
    return -1;
}

typedef struct RegPool { const int* regs; int n; } RegPool;

static inline int regalloc(IRCtx* c, RegPool* pool, u8* phys /* vreg -> phys reg */){
    /* intervals: def = producing instruction index; end = last use index */
    int def[200], last[200];
    for (int v=0; v<c->nv; v++){ def[v]=-1; last[v]=-1; }
    for (int i=0;i<c->n;i++){
        IRIns* in = &c->ins[i];
        def[in->dst] = i;
        int uses_a = !(in->op==IR_LOADK || in->op==IR_COL);
        int uses_b = (in->op>=IR_ADD && in->op<=IR_MOD) ||
                     (in->op>=IR_EQ && in->op<=IR_GE) || in->op==IR_AND || in->op==IR_OR;
        if (uses_a && in->a<c->nv && last[in->a]<i) last[in->a]=i;
        if (uses_b && in->b<c->nv && last[in->b]<i) last[in->b]=i;
    }
    /* values are defined in order; linear scan */
    int active[64]; int nactive=0;
    int freeregs[32]; int nfree=0;
    for (int i=0;i<pool->n;i++) freeregs[nfree++] = pool->regs[i];
    for (int v=0; v<c->nv; v++){
        if (def[v]<0) continue;
        int k=0;
        for (int j=0;j<nactive;j++){
            int av = active[j];
            if (last[av] < def[v]) freeregs[nfree++] = phys[av];
            else active[k++] = av;
        }
        nactive = k;
        /* pool exhausted: the whole compile fails A_ERR_BUSY and the
         * caller falls back to the interpreter — never a wrong answer
         * (the pool_scalar law, both arches' emitters) */
        if (nfree==0) return A_ERR_BUSY;
        phys[v] = (u8)freeregs[--nfree];
        int j = nactive++;
        while (j>0 && last[active[j-1]] < last[v]){ active[j]=active[j-1]; j--; }
        active[j] = v;
    }
    return A_OK;
}

/* ================== vectorizable-conjunct analysis ================== */
static inline int expr_vec_ok(const AExpr* e){
    switch (e->type){
        case EX_NUM: case EX_COL: case EX_NOT: case EX_BETWEEN: return 1;
        case EX_NEG: return 0;
        case EX_BIN:
            if (e->op==OP_MUL || e->op==OP_DIV || e->op==OP_MOD) return 0;
            return expr_vec_ok(e->l) && expr_vec_ok(e->r);
    }
    return 0;
}

typedef struct VecPlan {
    int nvec, nsc;
    const AExpr* vec[16];
    const AExpr* sc[16];
    int split_ok;     /* 1 when top-level is an AND-chain (or empty) */
} VecPlan;

static inline void plan_split(const AExpr* e, VecPlan* p){
    if (e && e->type==EX_BIN && e->op==OP_AND){
        plan_split(e->l, p);
        plan_split(e->r, p);
        return;
    }
    if (!e) return;
    if (expr_vec_ok(e)){
        if (p->nvec<16) p->vec[p->nvec++] = e;
    } else {
        if (p->nsc<16) p->sc[p->nsc++] = e;
    }
}

static inline VecPlan make_plan(const AExpr* where){
    VecPlan p; memset(&p,0,sizeof p);
    p.split_ok = 1;
    if (!where) return p;
    if (!(where->type==EX_BIN && where->op==OP_AND)){
        /* single conjunct: vec-ok => fully vectorized, else scalar whole */
        if (expr_vec_ok(where)) p.vec[p.nvec++] = where;
        else p.sc[p.nsc++] = where;
        return p;
    }
    plan_split(where, &p);
    return p;
}

/* ================== A64 emitter entry (src/query/jit_a64.c) ==================
 * The ARM64 parallel of the x86 emitter cascade in jit.c's a_jit_compile:
 * lowers the same IR/planner output to A64 machine words (4 bytes per
 * instruction, fixed bit fields). Emitted on any host arch — the encoder
 * is pure arithmetic; on x86 it feeds the objdump encoding gate. */
int a64_compile_kernel(u8* buf, size_t cap_bytes, const AQuery* q,
                       AJitMode mode, int* used_simd, size_t* code_bytes);

#endif

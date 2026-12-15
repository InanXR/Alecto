/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto JIT: AST -> SSA IR -> linear-scan regalloc -> raw x86-64 opcode bytes.
 * x86-64 System V. AVX2 fast path with hand-encoded VEX. Strict W^X.
 *
 * Kernel ABI: void kernel(const u64* keys, const u64* vals, u64 n, AQOut* out)
 *   rdi=keys rsi=vals rdx=n rcx=out
 *
 * Register conventions inside emitted code:
 *   rbx=keys  r12=vals  r13=n  r14=out  r15=row-index(i)  rbp=nmatch
 *   rax/rcx/rdx = scratch   r10 = block row-index (hybrid)
 *   predicate vregs: linear scan over a caller-chosen pool
 *   AVX2: ymm0 = broadcast scratch; ymm1..ymm13 = expression stack;
 *         ymm14 = lane-const, ymm15 top-down = accumulators/constants
 * ARM64 (alpha ARM64 wave): the IR (lowering, regalloc, planner) is
 * shared via include/jit_ir.h; the parallel A64 word emitter lives in
 * src/query/jit_a64.c (same kernels, AAPCS64 ABI, a_jit_arch() to ask).
 * This file keeps the x86-64 emitter; its build is unchanged.
 *
 * BINDING LAWS:
 *  - the byte-identity / equivalence gate: a compiled kernel must
 *    answer bit-for-bit what interp.c's tree walk answers for the same
 *    (AQuery, rows) — test_jit_expand (120 shapes + 500 fuzz),
 *    test_qcorrect and test_parallel's serial-vs-sharded differential
 *    are the enforcement; a kernel that diverges is a bug in this
 *    file, never in the interpreter.
 *  - the 32-bytes-past-the-page contract is TRUE BY CONSTRUCTION
 *    (alpha-query-18, jit.h carries the full forensic): the vectorized
 *    kernels load 4 rows = 32 bytes at the row base, so a FULL leaf's
 *    last block reads up to 16 bytes past the vals array — the stray
 *    lanes are masked off (results correct) and the pool's per-slot
 *    jit_tail_pad owns the bytes on every page form, raw and decoded.
 *    exec.c's star buffers carry their own explicit +4-row pad for
 *    the same load.
 */
#include "jit.h"
#include "sql.h"
#include <sys/mman.h>
#include <unistd.h>   /* item 12: memfd/ftruncate/close — the dual-mapped
                     * arena's setup (sys/mman carries mmap/memfd_create) */
#include "jit_ir.h"
#if defined(__x86_64__)
/* ================== CPU features ================== */
static int g_avx2 = -1;
static void cpuid_init(void){
    unsigned int a,b,c,d, maxleaf;
    __asm__ volatile("cpuid":"=a"(maxleaf),"=b"(b),"=c"(c),"=d"(d):"a"(0));
    if (maxleaf < 7){ g_avx2 = 0; return; }
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(7),"c"(0));
    g_avx2 = (b>>5)&1;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1));
    if (!((c>>26)&1) || !((c>>27)&1) || !((c>>28)&1)) g_avx2 = 0;
    if (g_avx2){
        unsigned int xcr0;
        __asm__ volatile("xgetbv":"=a"(xcr0):"c"(0));
        if ((xcr0 & 6)!=6) g_avx2 = 0;
    }
}
int a_jit_has_avx2(void){ if (g_avx2<0) cpuid_init(); return g_avx2; }
#else
/* ARM64 (and any other arch): no AVX2. Real symbol — jit_vec.c and the
 * tests reference it on every arch; the A64 vector paths gate on the arch. */
int a_jit_has_avx2(void){ return 0; }
#endif
int a_jit_has_avx512(void){ return 0; }

AJitArch a_jit_arch(void){
#if defined(__x86_64__)
    return A_JIT_X86_64;
#elif defined(__aarch64__)
    return A_JIT_AARCH64;
#else
    return A_JIT_INTERPRETER;
#endif
}
#if defined(__x86_64__)
/* ================== emitter ================== */
typedef struct { u8* p; size_t len; } Em;

static inline void e8(Em* e, u8 b){ e->p[e->len++] = b; }
static inline void e32(Em* e, u32 b){ e8(e,(u8)b); e8(e,(u8)(b>>8)); e8(e,(u8)(b>>16)); e8(e,(u8)(b>>24)); }
static inline void e64(Em* e, u64 b){ e32(e,(u32)b); e32(e,(u32)(b>>32)); }

static inline u8 rex(int w,int r,int x,int b){ return (u8)(0x40 | (w?8:0) | (r?4:0) | (x?2:0) | (b?1:0)); }
#define LO3(r) ((r)&7)
#define HI(r)  ((r)>>3)

static void modrm_rr(Em* e, int reg, int rm){ e8(e,(u8)(0xC0 | (LO3(reg)<<3) | LO3(rm))); }
static void op_rm_r(Em* e, u8 op, int rm, int reg){    /* op r/m64, r64 */
    e8(e, rex(1, HI(reg), 0, HI(rm))); e8(e, op); modrm_rr(e, reg, rm);
}
static void op_r_rm(Em* e, u8 op, int dst, int src){    /* op r64, r/m64 */
    e8(e, rex(1, HI(dst), 0, HI(src))); e8(e, op); modrm_rr(e, dst, src);
}
static void op_rm_imm(Em* e, u8 op, u8 digit, int rm, i32 imm){
    e8(e, rex(1,0,0,HI(rm))); e8(e, op);
    e8(e,(u8)(0xC0 | (digit<<3) | LO3(rm))); e32(e,(u32)imm);
}
/* SIB memory: [base + idx*8 + disp] */
static void mem_operand(Em* e, int reg_field, int base, int idx, i32 disp){
    u8 mod = disp==0 ? 0 : ((disp>=-128 && disp<=127) ? 1 : 2);
    if (base==5 && disp==0) mod = 1;              /* rbp/r13 can't use mod=00 */
    e8(e,(u8)((mod<<6) | (LO3(reg_field)<<3) | 4));
    e8(e,(u8)(0xC0 | (LO3(idx)<<3) | LO3(base))); /* scale=3 => *8 */
    if (mod==1) e8(e,(u8)disp);
    else if (mod==2) e32(e,(u32)disp);
}
static void mov_r_mem(Em* e, int dst, int base, int idx, i32 disp){
    e8(e, rex(1, HI(dst), HI(idx), HI(base))); e8(e, 0x8B);
    mem_operand(e, dst, base, idx, disp);
}
static void mov_mem_r(Em* e, int base, int idx, i32 disp, int src){
    e8(e, rex(1, HI(src), HI(idx), HI(base))); e8(e, 0x89);
    mem_operand(e, src, base, idx, disp);
}
static void mov_rr(Em* e, int dst, int src){ if (dst!=src) op_r_rm(e, 0x8B, dst, src); }
static void mov_r_imm64(Em* e, int dst, u64 imm){
    e8(e, rex(1,0,0,HI(dst))); e8(e,(u8)(0xB8+LO3(dst))); e64(e, imm);
}
/* v2.1 fix: this emitted `B8+rd id` — in 64-bit mode that is mov
 * r32, imm32, which ZERO-extends: the constant 2^64-1 loaded as
 * 0xFFFFFFFF, and every huge-constant expression mis-evaluated (the
 * nested differential's row 69: 18446744073709551615 - (k - ...))
 * came out 4 billion short). REX.W C7 /0 id is mov r64, imm32
 * SIGN-extended — the encoding the (i64)-ranged callers always
 * intended. */
static void mov_r_imm32(Em* e, int dst, u32 imm){
    e8(e, rex(1,0,0,HI(dst)));
    e8(e, 0xC7);
    e8(e, (u8)(0xC0 + LO3(dst)));   /* /0 */
    e32(e, imm);
}
static void add_rr(Em* e, int d, int s){ op_rm_r(e,0x01,d,s); }
static void sub_rr(Em* e, int d, int s){ op_rm_r(e,0x29,d,s); }
static void and_rr(Em* e, int d, int s){ op_rm_r(e,0x21,d,s); }
static void or_rr(Em* e, int d, int s){ op_rm_r(e,0x09,d,s); }
static void xor_rr(Em* e, int d, int s){ op_rm_r(e,0x31,d,s); }
static void xor_zero(Em* e, int r){ op_rm_r(e,0x31,r,r); }
static void cmp_rr(Em* e, int a, int b){ op_rm_r(e,0x39,a,b); }
static void test_rr(Em* e, int a, int b){ op_rm_r(e,0x85,a,b); }
static void imul_rr(Em* e, int d, int s){
    e8(e, rex(1, HI(d), 0, HI(s))); e8(e,0x0F); e8(e,0xAF); modrm_rr(e,d,s);
}
static void shr_imm(Em* e, int r, u8 sh){
    e8(e, rex(1,0,0,HI(r))); e8(e,0xC1);
    e8(e,(u8)(0xC0|(5<<3)|LO3(r))); e8(e, sh);   /* C1 /5 ib */
}
static void and_imm(Em* e, int r, u32 m){ op_rm_imm(e,0x81,4,r,(i32)m); }
static void add_imm(Em* e, int r, i32 v){ op_rm_imm(e,0x81,0,r,v); }
static void setcc_r(Em* e, u8 cc, int r){
    /* byte-reg access for rsp..rdi (4-7) needs plain REX 0x40; r8+ needs 0x41 */
    if (r>=4) e8(e,(u8)(0x40|HI(r)));
    e8(e,0x0F); e8(e,(u8)(0x90+cc)); modrm_rr(e,0,r);
}
static void movzx_r8(Em* e, int dst, int src){
    /* REX.W for dst; rm 4-7 are sil/dil/bpl/spl with any REX (B=0 suffices) */
    e8(e, rex(1, HI(dst), 0, HI(src)));
    e8(e,0x0F); e8(e,0xB6); modrm_rr(e,dst,src);
}
static void cmovcc(Em* e, u8 cc, int dst, int src){
    e8(e, rex(1, HI(dst), 0, HI(src))); e8(e,0x0F); e8(e,(u8)(0x40+cc)); modrm_rr(e,dst,src);
}
static void push_r(Em* e, int r){ if (HI(r)) e8(e,0x41); e8(e,(u8)(0x50+LO3(r))); }
static void pop_r(Em* e, int r){ if (HI(r)) e8(e,0x41); e8(e,(u8)(0x58+LO3(r))); }

/* rel32 branch: emit, return patch site (offset of rel32 operand) */
static size_t jcc32(Em* e, u8 cc){ e8(e,0x0F); e8(e,(u8)(0x80+cc)); size_t s=e->len; e32(e,0); return s; }
static size_t jmp32(Em* e){ e8(e,0xE9); size_t s=e->len; e32(e,0); return s; }
static size_t jcc8(Em* e, u8 cc){ e8(e,(u8)(0x70+cc)); size_t s=e->len; e8(e,0); return s; }
static size_t jmp8(Em* e){ e8(e,0xEB); size_t s=e->len; e8(e,0); return s; }
static void patch(Em* e, size_t site, size_t target){
    i32 rel = (i32)((i64)target - (i64)(site+4));
    memcpy(e->p+site, &rel, 4);
}
static void patch8(Em* e, size_t site, size_t target){
    i8 rel = (i8)((i64)target - (i64)(site+1));
    e->p[site] = (u8)rel;
}

/* condition codes */
enum { CC_O=0,CC_NO=1,CC_B=2,CC_AE=3,CC_E=4,CC_NE=5,CC_BE=6,CC_A=7 };

/* ================== AVX2 VEX encoders (ymm, 256-bit) ==================
 * Byte encodings verified against GNU as on this host. */
static void vex_prefix(Em* e, int map /*0=0F,1=0F38,2=0F3A*/, int pp, int w, int l, int vvvv,
                       int dst, int rm){
    int R = !HI(dst), X = 1, B = !HI(rm);
    if (map==0 && w==0 && !HI(dst) && !HI(rm)){
        e8(e,0xC5); e8(e,(u8)((R<<7) | ((~vvvv&15)<<3) | (l<<2) | pp));
    } else {
        e8(e,0xC4); e8(e,(u8)((R<<7) | (X<<6) | (B<<5) | (map+1)));
        e8(e,(u8)((w<<7) | ((~vvvv&15)<<3) | (l<<2) | pp));
    }
}
/* 3-operand NDS: dst, src1(vvvv), src2(rm) */
static void y_nds(Em* e, int map, u8 op, int pp, int w, int l, int d, int s1, int s2){
    vex_prefix(e,map,pp,w,l,s1,d,s2); e8(e,op); modrm_rr(e,d,s2);
}
/* 2-operand (vvvv unused): dst, src(rm) */
static void y_2(Em* e, int map, u8 op, int pp, int w, int l, int d, int s2){
    vex_prefix(e,map,pp,w,l,0,d,s2); e8(e,op); modrm_rr(e,d,s2);
}
/* imm8 2-operand: dst, src(rm), imm */
/* pp: 0=none 1=66 2=F3 3=F2 */
static void vpxor(Em* e,int d,int a,int b){ y_nds(e,0,0xEF,1,0,1,d,a,b); }
static void vpor(Em* e,int d,int a,int b){ y_nds(e,0,0xEB,1,0,1,d,a,b); }
static void vpand(Em* e,int d,int a,int b){ y_nds(e,0,0xDB,1,0,1,d,a,b); }
static void vpaddq(Em* e,int d,int a,int b){ y_nds(e,0,0xD4,1,0,1,d,a,b); }
static void vpsubq(Em* e,int d,int a,int b){ y_nds(e,0,0xFB,1,0,1,d,a,b); }
static void vpcmpgtq(Em* e,int d,int a,int b){ y_nds(e,1,0x37,1,0,1,d,a,b); }  /* d = a>b */
static void vpcmpeqq(Em* e,int d,int a,int b){ y_nds(e,1,0x29,1,0,1,d,a,b); } /* d = a==b */
static void vpcmpeqd(Em* e,int d,int a,int b){ y_nds(e,0,0x76,1,0,1,d,a,b); }
static void vmovdqa(Em* e,int d,int s){ y_2(e,0,0x6F,1,0,1,d,s); }
static void vpbroadcastq(Em* e,int d,int xmm){ y_2(e,1,0x59,1,0,1,d,xmm); }
static void vmovmskpd(Em* e,int r32,int y){ y_2(e,0,0x50,1,0,1,r32,y); }
static void vextracti128(Em* e,int xmmd,int ymm,u8 half){
    /* Intel: VEXTRACTI128 xmm1/m128(dst=rm), ymm2(src=reg), imm8 */
    vex_prefix(e,2,1,0,1,0,ymm,xmmd);
    e8(e,0x39); modrm_rr(e, ymm, xmmd); e8(e, half);
}
static void vblendvpd(Em* e,int d,int s1,int s2,int sel){
    /* NDS: vvvv=src1; selector register in imm high nibble */
    vex_prefix(e,2,1,0,1,s1,d,s2);
    e8(e,0x4B); modrm_rr(e,d,s2); e8(e,(u8)((sel&15)<<4));
}
static void vmovq_rx(Em* e,int xmm,int r64){ y_2(e,0,0x6E,1,1,0,xmm,r64); }   /* xmm <- r64: xmm in reg, r64 in rm */
static void vmovq_xr(Em* e,int r64,int xmm){
    /* VMOVQ r64, xmm: r64 in RM, xmm in REG */
    vex_prefix(e,0,1,1,0,0,xmm,r64);
    e8(e,0x7E); modrm_rr(e, xmm, r64);
}
static void vpextrq(Em* e,int r64,int xmm,u8 lane){
    /* VPEXTRQ r64, xmm, imm: r64 in RM, xmm in REG */
    vex_prefix(e,2,1,1,0,0,xmm,r64);
    e8(e,0x16); modrm_rr(e, xmm, r64); e8(e, lane);
}

static void vload(Em* e, int dst, int base, int idx, i32 disp){
    /* vmovdqu ymm, [base+idx*8+disp] */
    int R = !HI(dst), X = !HI(idx), B = !HI(base);
    e8(e,0xC4);
    e8(e,(u8)((R<<7) | (X<<6) | (B<<5) | 1));
    e8(e,(u8)(0x78 | (1<<2) | 2));   /* W=0 vvvv=1111 L=1 pp=F3 */
    e8(e,0x6F);
    mem_operand(e, dst, base, idx, disp);
}

/* broadcast imm64 into ymm d (uses rax + xmm0) */
static void vbcast_imm(Em* e, int d, u64 imm){
    mov_r_imm64(e, 0 /*rax*/, imm);
    vmovq_rx(e, 0, 0);
    vpbroadcastq(e, d, 0);
}

#endif
/* (IR: lowering + linear-scan regalloc + vectorization planner live in
 * include/jit_ir.h since the alpha ARM64 wave — extracted verbatim; the
 * A64 emitter consumes the same IR.) */

#if defined(__x86_64__)
/* ================== scalar IR emission ==================
 * rowidx: register holding the current row index (r15 or r10)
 * colbase_k, colbase_v: base registers for keys/vals arrays
 * result lands in rax. */
static int emit_ir(Em* e, IRCtx* c, u8* phys, int rowidx, int colbase_k, int colbase_v){
    for (int i=0;i<c->n;i++){
        IRIns* in = &c->ins[i];
        int d = phys[in->dst], a = in->a<c->nv? phys[in->a]:0, b = in->b<c->nv? phys[in->b]:0;
        switch (in->op){
            case IR_LOADK:
                if ((i64)in->imm >= -2147483648ll && (i64)in->imm <= 2147483647ll)
                    mov_r_imm32(e, d, (u32)(i64)in->imm);
                else mov_r_imm64(e, d, in->imm);
                break;
            case IR_COL:
                mov_r_mem(e, d, (int)in->imm==COL_K?colbase_k:colbase_v, rowidx, 0);
                break;
            case IR_ADD: mov_rr(e,d,a); add_rr(e,d,b); break;
            case IR_SUB: mov_rr(e,d,a); sub_rr(e,d,b); break;
            case IR_MUL: mov_rr(e,d,a); imul_rr(e,d,b); break;
            case IR_DIV:
            case IR_MOD: {
                mov_rr(e, 0, a);              /* rax = a */
                xor_zero(e, 2);               /* rdx = 0 */
                mov_rr(e, 1, b);              /* rcx = b */
                test_rr(e, 1, 1);
                size_t jz = jcc8(e, CC_E);
                e8(e, rex(1,0,0,0)); e8(e,0xF7); e8(e,0xF1);  /* div rcx: F7 /6, rm=1 */
                if (in->op==IR_DIV) mov_rr(e, d, 0);
                else mov_rr(e, d, 2);
                size_t jmp = jmp8(e);
                patch8(e, jz, e->len);
                xor_zero(e, d);
                patch8(e, jmp, e->len);
                break;
            }
            case IR_DIVC:
                mov_rr(e,d,a);
                if (in->imm) shr_imm(e, d, (u8)in->imm);
                break;
            case IR_MODC:
                mov_rr(e,d,a);
                /* v2.1.2 net-query-35 (docs/bug-hunt/net-query-35.md):
                 * `AND r64, imm32` (REX.W 81 /4 id) SIGN-EXTENDS the
                 * immediate. A power-of-two modulus d >= 2^31 has
                 * mask = d-1 with high bits set; (u32)mask truncated and
                 * sign-extended turned the AND into an identity (d=2^32:
                 * mask 0xFFFFFFFF -> 0xFFFFFFFFFFFFFFFF) and the kernel
                 * returned x unchanged for x % 2^32. Masks that fit a
                 * POSITIVE imm32 keep the one-instruction form; bigger
                 * masks go through a full 64-bit constant in rax (the
                 * documented scratch of both scalar pools — rax is never
                 * a predicate vreg, same discipline as IR_DIV/IR_MOD). */
                if (in->imm <= 0x7FFFFFFFull){
                    and_imm(e, d, (u32)in->imm);   /* mask = d-1; AND 0 handles %1 */
                } else {
                    mov_r_imm64(e, 0, in->imm);
                    and_rr(e, d, 0);
                }
                break;
            case IR_EQ: cmp_rr(e,a,b); setcc_r(e,CC_E,d); movzx_r8(e,d,d); break;
            case IR_NE: cmp_rr(e,a,b); setcc_r(e,CC_NE,d); movzx_r8(e,d,d); break;
            case IR_LT: cmp_rr(e,a,b); setcc_r(e,CC_B,d); movzx_r8(e,d,d); break;
            case IR_LE: cmp_rr(e,a,b); setcc_r(e,CC_BE,d); movzx_r8(e,d,d); break;
            case IR_GT: cmp_rr(e,a,b); setcc_r(e,CC_A,d); movzx_r8(e,d,d); break;
            case IR_GE: cmp_rr(e,a,b); setcc_r(e,CC_AE,d); movzx_r8(e,d,d); break;
            case IR_AND: mov_rr(e,d,a); and_rr(e,d,b); break;
            case IR_OR:  mov_rr(e,d,a); or_rr(e,d,b); break;
            /* NOT tests its OPERAND (a==0), not the freshly allocated
             * dst — dst still holds a dead vreg's bytes here and the
             * old `test d,a` read them: e.g. NOT(k*2+v>=7000) emitted
             * `test <stale 7000>,r9b`, ZF stuck at 1, every row matched
             * (scalar-kernel only; the AVX2 hybrid/vec paths were
             * correct, which is why the v2.0 differentials never saw
             * it). Found by the wave-3 v1 regression battery. */
            case IR_NOT: test_rr(e,a,a); setcc_r(e,CC_E,d); movzx_r8(e,d,d); break;
        }
    }
    return A_OK;
}
#endif
#if defined(__x86_64__)
/* ================== vector expression emission ================== */
typedef struct VCtx {
    Em* e;
    int rowbase_k, rowbase_v, rowidx;
    int sp;             /* expression stack pointer */
    int limit;          /* v2.1.2 net-query-38: highest allocatable stack
                         * index (peak cap — see v_alloc) */
    int ysign;          /* ymm holding sign mask const */
    int yones;          /* all-ones */
    /* hoisted constant pool: constants broadcast once in the prologue */
    u64 cval[6];
    int creg[6];
    int nconst;
} VCtx;

/* assign constants to registers: called AFTER sign/ones/lanes are placed,
 * descending from `next` (caller adjusts). returns new next or -1 if none fit */
static int vconst_reserve(VCtx* v, int next, const AExpr* e){
    switch (e->type){
        case EX_NUM: {
            for (int i=0;i<v->nconst;i++) if (v->cval[i]==e->num) return next;
            if (v->nconst >= 6) return next;
            if (next < 1) return -1;
            v->cval[v->nconst] = e->num;
            v->creg[v->nconst] = next;
            v->nconst++;
            return next-1;
        }
        case EX_COL: case EX_NOT: return next;
        case EX_BETWEEN: {
            int n1 = vconst_reserve(v, next, e->l);
            if (n1 < 0) return -1;
            n1 = vconst_reserve(v, n1, e->mid);
            if (n1 < 0) return -1;
            return vconst_reserve(v, n1, e->r);
        }
        case EX_NEG:
            /* alpha-query-30: EX_NEG sets only e->l (qlang.c's producer)
             * — the shared EX_BIN arm below tail-recursed into
             * vconst_reserve(e->r == NULL) and dereferenced e->type on
             * the very first switch. The branch was dead only because
             * expr_vec_ok rejects EX_NEG; it stayed armed one refactor
             * away from a compile-thread segfault. Walk l, never r. */
            return vconst_reserve(v, next, e->l);
        case EX_BIN: {
            int n1 = vconst_reserve(v, next, e->l);
            if (n1 < 0) return -1;
            return vconst_reserve(v, n1, e->r);
        }
    }
    return next;
}

/* emit the broadcasts for the reserved constants (prologue) */
static void vconst_emit(VCtx* v, Em* e){
    for (int i=0;i<v->nconst;i++)
        vbcast_imm(e, v->creg[i], v->cval[i]);
}

/* v2.1.2 net-query-38 (docs/bug-hunt/net-query-38.md): the stack bound
 * is enforced on the PEAK, not the final depth. vec_eval allocates a
 * ymm per sub-expression before freeing on completion, so a right-deep
 * expression pushes monotonically down its spine; the old post-loop
 * `vc.sp-1 > vsp_max` check ran after every temporary was freed and
 * passed while the emitted instructions had already written ymm
 * registers belonging to the accumulators, the constant pool, or
 * (peak >= 16) the broadcast scratch — v_alloc indexes 16+ alias ymm0
 * through VEX register inversion. The cap moves INTO v_alloc: an
 * over-deep expression fails its first v_alloc, vec_eval propagates
 * -1, and the caller rejects the whole kernel (falling back to
 * hybrid/scalar — never a wrong answer). */
static int v_alloc(VCtx* v){
    if (v->sp > v->limit) return -1;
    return v->sp++;
}
static void v_free(VCtx* v){ v->sp--; }

static int vec_eval(VCtx* v, const AExpr* e);

static int vec_cmp(VCtx* v, const AExpr* el, const AExpr* er, u8 ccode){
    /* emits: dst = (l <cc> r) unsigned, via sign-bit trick */
    int a = vec_eval(v, el);
    if (a < 0) return -1;
    int b = vec_eval(v, er);
    if (b < 0) return -1;
    Em* e = v->e;
    vpxor(e, a, a, v->ysign);
    vpxor(e, b, b, v->ysign);
    /* a,b now biased-signed; unbiased relation l ? r:
       LT: b' >s a'; LE: !(a' >s b'); GT: a' >s b'; GE: !(b' >s a')
       EQ: vpcmpeqq(a,b); NE: xor ones */
    switch (ccode){
        case IR_LT: vpcmpgtq(e, a, b, a); break;
        case IR_LE: vpcmpgtq(e, a, a, b); vpxor(e, a, a, v->yones); break;
        case IR_GT: vpcmpgtq(e, a, a, b); break;
        case IR_GE: vpcmpgtq(e, a, b, a); vpxor(e, a, a, v->yones); break;
        case IR_EQ: vpcmpeqq(e, a, a, b); break;
        case IR_NE: vpcmpeqq(e, a, a, b); vpxor(e, a, a, v->yones); break;
    }
    v_free(v);  /* release b */
    return a;
}

static int vec_eval(VCtx* v, const AExpr* e){
    Em* em = v->e;
    switch (e->type){
        case EX_NUM: {
            for (int i=0;i<v->nconst;i++)
                if (v->cval[i]==e->num){
                    /* copy: downstream code (sign-bias in vec_cmp) mutates
                     * operand registers in place — pooled consts are read-only */
                    int d = v_alloc(v);
                    if (d < 0) return -1;
                    vmovdqa(em, d, v->creg[i]);
                    return d;
                }
            int d=v_alloc(v); if (d < 0) return -1;
            vbcast_imm(em, d, e->num); return d;
        }
        case EX_COL: {
            int d = v_alloc(v);
            if (d < 0) return -1;
            vload(em, d, e->col==COL_K? v->rowbase_k : v->rowbase_v, v->rowidx, 0);
            return d;
        }
        case EX_BIN: {
            switch (e->op){
                case OP_ADD: { int a=vec_eval(v,e->l); if (a<0) return -1;
                               int b=vec_eval(v,e->r); if (b<0) return -1;
                               vpaddq(em,a,a,b); v_free(v); return a; }
                case OP_SUB: { int a=vec_eval(v,e->l); if (a<0) return -1;
                               int b=vec_eval(v,e->r); if (b<0) return -1;
                               vpsubq(em,a,a,b); v_free(v); return a; }
                case OP_AND: { int a=vec_eval(v,e->l); if (a<0) return -1;
                               int b=vec_eval(v,e->r); if (b<0) return -1;
                               vpand(em,a,a,b); v_free(v); return a; }
                case OP_OR:  { int a=vec_eval(v,e->l); if (a<0) return -1;
                               int b=vec_eval(v,e->r); if (b<0) return -1;
                               vpor(em,a,a,b); v_free(v); return a; }
                case OP_EQ: case OP_NE: case OP_LT: case OP_LE: case OP_GT: case OP_GE: {
                    static const u8 ccw[6] = {IR_EQ,IR_NE,IR_LT,IR_LE,IR_GT,IR_GE};
                    u8 want = ccw[e->op-OP_EQ];
                    return vec_cmp(v, e->l, e->r, want);
                }
                default: return -1;   /* not vectorizable (analysis prevents) */
            }
        }
        case EX_NOT: {
            int a = vec_eval(v, e->l);
            if (a < 0) return -1;
            vpxor(em, a, a, v->yones);
            return a;
        }
        case EX_BETWEEN: {
            /* x >= lo AND x <= hi, evaluating x once */
            int x = vec_eval(v, e->l);
            if (x < 0) return -1;
            int lo = vec_eval(v, e->mid);
            if (lo < 0) return -1;
            int hi = vec_eval(v, e->r);
            if (hi < 0) return -1;
            /* m1 = x>=lo: !(lo >s x) after bias */
            vpxor(em, x, x, v->ysign);        /* x' (stays biased) */
            vpxor(em, lo, lo, v->ysign);
            vpcmpgtq(em, lo, lo, x);          /* lo > x */
            vpxor(em, lo, lo, v->yones);      /* x >= lo */
            vpxor(em, hi, hi, v->ysign);
            vpcmpgtq(em, x, x, hi);           /* x > hi */
            vpxor(em, x, x, v->yones);        /* x <= hi */
            vpand(em, x, x, lo);
            v_free(v); v_free(v);
            return x;
        }
    }
    return -1;
}

/* ================== shared frame helpers ================== */
/* AQOut layout: u64 agg[8] (0..63), u64 nmatch (64), u64* star_k (72),
 * u64* star_v (80), u64 star_cap (88) */

/* scalar agg + star update block.
 * regs: rowidx in `rowidx`; nmatch in rbp; accs at [rsp+8*i];
 * scratch rax, rdx, r8, r9, rdi. */
static void emit_agg_block(Em* e, const AQuery* q, int rowidx, int kb, int vb){
    e8(e, rex(1,0,0,0)); e8(e,0xFF); e8(e,0xC5);      /* inc rbp */
    for (u8 a=0;a<q->aggs_n;a++){
        int col = q->aggs[a].col==COL_K ? kb : vb;
        mov_r_mem(e, 0 /*rax*/, col, rowidx, 0);      /* val */
        switch (q->aggs[a].kind){
            case AGG_SUM: case AGG_AVG:
                e8(e, rex(1,0,0,0)); e8(e,0x01);        /* add [rsp+d8], rax */
                e8(e, 0x44); e8(e, 0x24); e8(e, (u8)(8*a));
                break;
            case AGG_COUNT:
                break;   /* == nmatch; epilogue stores it */
            case AGG_MIN:
            case AGG_MAX: {
                mov_r_imm32(e, 2, 1);
                cmp_rr(e, 5, 2);
                mov_r_mem(e, 2, 4, 4, 8*a);          /* rdx = acc */
                size_t j_first = jcc8(e, CC_E);
                cmp_rr(e, 0, 2);
                if (q->aggs[a].kind==AGG_MIN) cmovcc(e, CC_B, 2, 0);
                else                           cmovcc(e, CC_A, 2, 0);
                size_t j_end = jmp8(e);
                patch8(e, j_first, e->len);
                mov_rr(e, 2, 0);
                patch8(e, j_end, e->len);
                mov_mem_r(e, 4, 4, 8*a, 2);          /* acc = rdx */
                break;
            }
        }
    }
    if (q->star){
        /* if (out->star_k && out->star_v && nmatch <= out->star_cap) */
        /* v2.1.2 net-query-37 (docs/bug-hunt/net-query-37.md): mov does
         * not set flags — the first jcc below used to read ZF left over
         * from the last aggregate's `add [rsp+8a], rax` (ZF=1 exactly
         * when the running SUM crossed zero) or the inc/cmovcc residue,
         * silently dropping star rows, and a star_k==NULL / star_v!=NULL
         * pair fell through both guards into a near-NULL store. The second
         * guard already had the right idiom; the first one now matches. */
        mov_r_mem(e, 7 /*rdi*/, 14 /*r14=out*/, 4 /*rsp,idx none*/, 72);
        test_rr(e, 7, 7);
        size_t j_null = jcc8(e, CC_E);
        mov_r_mem(e, 0 /*rax*/, 14, 4, 80);
        test_rr(e, 0, 0);
        size_t j_null2 = jcc8(e, CC_E);
        mov_r_mem(e, 2 /*rdx*/, 14, 4, 88);          /* cap */
        cmp_rr(e, 5 /*rbp*/, 2);
        size_t j_cap = jcc8(e, CC_A);
        mov_r_mem(e, 8, kb, rowidx, 0);
        mov_r_mem(e, 9, vb, rowidx, 0);
        mov_mem_r(e, 7 /*rdi*/, 5 /*rbp*/, -8, 8);   /* star_k[n-1] = k */
        mov_mem_r(e, 0 /*rax*/, 5, -8, 9);           /* star_v[n-1] = v */
        size_t j_end = jmp8(e);
        patch8(e, j_null, e->len);
        patch8(e, j_null2, e->len);
        patch8(e, j_cap, e->len);
        patch8(e, j_end, e->len);
    }
}

/* epilogue: store stack accs + nmatch into out */
static void emit_store_out(Em* e, const AQuery* q){
    mov_mem_r(e, 14, 4, 64, 5);                      /* out->nmatch = rbp */
    for (u8 a=0;a<q->aggs_n;a++){
        if (q->aggs[a].kind==AGG_COUNT){
            mov_mem_r(e, 14, 4, 8*a, 5);             /* out->agg[a] = nmatch */
        } else {
            mov_r_mem(e, 0, 4, 4, 8*a);               /* rax = acc */
            mov_mem_r(e, 14, 4, 8*a, 0);
        }
    }
}

/* prologue: pushes + arg setup + sub rsp,framesz */
static void emit_prologue(Em* e, int framesz){
    push_r(e,3); push_r(e,5); push_r(e,12); push_r(e,13); push_r(e,14); push_r(e,15);
    mov_rr(e, 3, 7);    /* rbx = keys */
    mov_rr(e, 12, 6);   /* r12 = vals */
    mov_rr(e, 13, 2);   /* r13 = n */
    mov_rr(e, 14, 1);   /* r14 = out */
    xor_zero(e, 15);    /* i = 0 */
    xor_zero(e, 5);     /* nmatch = 0 */
    e8(e, rex(1,0,0,0)); e8(e,0x81); e8(e,0xEC); e32(e, (u32)framesz);
}
static void emit_zero_accs(Em* e){
    xor_zero(e, 0);
    for (u8 a=0;a<8;a++){
        e8(e, rex(1,0,0,0)); e8(e,0x89); e8(e,0x44); e8(e,0x24); e8(e,(u8)(8*a));
    }
}
static void emit_epilogue(Em* e, int framesz){
    e8(e, rex(1,0,0,0)); e8(e,0x81); e8(e,0xC4); e32(e, (u32)framesz);
    pop_r(e,15); pop_r(e,14); pop_r(e,13); pop_r(e,12); pop_r(e,5); pop_r(e,3);
    e8(e, 0xC3);
}

static void emit_vec_consts(Em* e, int ysign, int yones){
    vbcast_imm(e, ysign, 0x8000000000000000ull);
    vpcmpeqd(e, yones, yones, yones);
}

static void emit_lane_consts(Em* e, int ylanes, int stack_base){
    /* four 64-bit lane constants 0,1,2,3 at [rsp+stack_base .. +31] */
    xor_zero(e, 0);
    mov_mem_r(e, 4, 4, stack_base, 0);
    mov_r_imm32(e, 0, 1);  mov_mem_r(e, 4, 4, stack_base+8, 0);
    mov_r_imm32(e, 0, 2);  mov_mem_r(e, 4, 4, stack_base+16, 0);
    mov_r_imm32(e, 0, 3);  mov_mem_r(e, 4, 4, stack_base+24, 0);
    vload(e, ylanes, 4 /*rsp*/, 4, stack_base);
}

static void neg_r(Em* e, int r){
    e8(e, rex(1,0,0,HI(r))); e8(e,0xF7); e8(e,(u8)(0xD8+LO3(r)));
}

/* ================== kernels ================== */
/* rcx (1) is NOT allocatable in the scalar pool: the DIV/MOD sequence uses
 * rax:rdx as the implicit dividend pair and rcx as the divisor operand —
 * a value live across a non-pow2 division in rcx was silently clobbered
 * (repro: WHERE (k+v)%10=565 OR NOT(v<=2410) — jit 2000 vs interp 797).
 * Scratch set is rax/rcx/rdx, matching the hybrid kernel and the kernel
 * ABI comment above. Exhausting the 6-reg pool fails compile and the
 * caller falls back to the interpreter — never a wrong answer. */
static const int pool_scalar[] = {6,7,8,9,10,11};   /* rsi,rdi,r8-r11 */
static const int pool_hybrid[] = {6,7,9};             /* rsi,rdi,r9 — r10=rowidx,
                                                       * r11=iters, rax/rcx/rdx scratch */

static int emit_scalar_kernel(Em* e, const AQuery* q){
    IRCtx* c = (IRCtx*)calloc(1,sizeof(IRCtx));
    u8 phys[200];
    int root = -1;
    if (q->where){
        root = ir_expr(c, q->where);
        if (root<0){ free(c); return A_ERR_BUSY; }
        RegPool p = { pool_scalar, (int)(sizeof pool_scalar / sizeof pool_scalar[0]) };
        if (regalloc(c, &p, phys)!=A_OK){ free(c); return A_ERR_BUSY; }
    }
    emit_prologue(e, 72);
    emit_zero_accs(e);
    size_t loop_top = e->len;
    cmp_rr(e, 15, 13);
    size_t j_done = jcc32(e, CC_AE);
    if (root>=0){
        emit_ir(e, c, phys, 15, 3, 12);
        test_rr(e, phys[root], phys[root]);
        size_t j_next = jcc32(e, CC_E);
        emit_agg_block(e, q, 15, 3, 12);
        patch(e, j_next, e->len);
    } else {
        emit_agg_block(e, q, 15, 3, 12);
    }
    e8(e, rex(1,0,0,1)); e8(e,0xFF); e8(e,0xC7);       /* inc r15 (REX.B) */
    size_t jmp_back = jmp32(e);
    patch(e, jmp_back, loop_top);
    patch(e, j_done, e->len);
    emit_store_out(e, q);
    emit_epilogue(e, 72);
    free(c);
    return A_OK;
}

/* emit validity mask (idx = i+lane < n) into ymm v; clobbers rax, ymm0 */
static void emit_valid_mask(Em* e, int v, int ysign, int ylanes, int nreg, int ireg){
    mov_rr(e, 0, ireg);              /* rax = i */
    vmovq_rx(e, 0, 0);               /* xmm0 = i */
    vpbroadcastq(e, v, 0);           /* v = i broadcast */
    vpaddq(e, v, v, ylanes);         /* v = i + lane */
    vpxor(e, v, v, ysign);
    mov_rr(e, 0, nreg);
    vmovq_rx(e, 0, 0);
    int nb = v==0 ? 1 : 0;           /* avoid v==0 clash */
    vpbroadcastq(e, nb, 0);
    vpxor(e, nb, nb, ysign);
    vpcmpgtq(e, v, nb, v);           /* valid = n > idx */
}

/* horizontal: reduce ymm sum into rax */
static void reduce_sum(Em* e, int ymm, int outreg){
    vextracti128(e, 0, ymm, 1);      /* xmm0 = [l2,l3] */
    int tmp_xmm = 1;
    vextracti128(e, tmp_xmm, ymm, 0);/* xmm1 = [l0,l1] */
    vmovq_xr(e, outreg, tmp_xmm);    /* out = l0 */
    vpextrq(e, 2 /*rdx*/, tmp_xmm, 1); /* rdx = l1 */
    add_rr(e, outreg, 2);
    vpextrq(e, 2, 0, 0);             /* rdx = l2 */
    add_rr(e, outreg, 2);
    vpextrq(e, 2, 0, 1);             /* rdx = l3 */
    add_rr(e, outreg, 2);
}

static int emit_fullvec_kernel(Em* e, const AQuery* q, VecPlan* plan){
    /* requirements already checked: no star, no scalar conjuncts */
    int nacc = 0;
    int acc_ymm[8];
    for (u8 a=0;a<q->aggs_n;a++) acc_ymm[a] = -1;
    int count_ymm = -1;
    int next = 12;                     /* accs downward from ymm12 */
    for (u8 a=0;a<q->aggs_n;a++){
        if (q->aggs[a].kind==AGG_COUNT){ if (count_ymm<0){ count_ymm = next--; nacc++; } continue; }
        acc_ymm[a] = next--; nacc++;
    }
    if (count_ymm<0){ count_ymm = next--; nacc++; }     /* nmatch always */
    int ys1 = next--, ys2 = next--;                     /* agg scratch pair */
    /* hoisted predicate constants: fit up to 6 below the scratch pair,
     * keeping >= 3 ymm for the expression stack */
    VCtx vdecl = {0};
    VCtx* vp = &vdecl;
    for (int i=0;i<plan->nvec;i++){
        int nn = vconst_reserve(vp, next, plan->vec[i]);
        if (nn < 0){ memset(&vdecl, 0, sizeof vdecl); vp->nconst = 0; break; }
        next = nn;
    }
    if (next < 3){ memset(&vdecl, 0, sizeof vdecl); }   /* too tight: in-loop broadcasts */
    int ysign = 15, yones = 14, ylanes = 13;
    int vsp_max = next - 1;                             /* predicate stack: ymm1..next-1 */

    emit_prologue(e, 40);
    /* iters = (n+3)/4 in r11 */
    mov_rr(e, 0, 13);
    add_imm(e, 0, 3);
    e8(e, rex(1,0,0,0)); e8(e,0xC1); e8(e,0xE8); e8(e,2);  /* shr rax,2 */
    mov_rr(e, 11, 0);
    emit_vec_consts(e, ysign, yones);
    emit_lane_consts(e, ylanes, 0);
    vconst_emit(vp, e);
    /* init accs */
    for (u8 a=0;a<q->aggs_n;a++){
        if (acc_ymm[a]<0) continue;
        if (q->aggs[a].kind==AGG_MIN) vbcast_imm(e, acc_ymm[a], A_U64_MAX);
        else vpxor(e, acc_ymm[a], acc_ymm[a], acc_ymm[a]);
    }
    vpxor(e, count_ymm, count_ymm, count_ymm);

    size_t loop_top = e->len;
    test_rr(e, 11, 11);
    size_t j_done = jcc32(e, CC_E);
    e8(e, rex(1,0,0,HI(11))); e8(e,0xFF); e8(e,(u8)(0xC8+LO3(11)));  /* dec r11 */

    /* mask = AND of vector conjuncts (or all-ones if none) */
    int mask;
    if (plan->nvec==0){
        mask = 1;                        /* ymm1 */
        vpcmpeqd(e, mask, mask, mask);
    } else {
        VCtx vc = { e, .rowbase_k=3, .rowbase_v=12, .rowidx=15, .sp=1,
                    .limit=vsp_max, .ysign=ysign, .yones=yones };
        for (int i=0;i<vp->nconst;i++){ vc.cval[i]=vp->cval[i]; vc.creg[i]=vp->creg[i]; vc.nconst++; }
        mask = -1;
        for (int i=0;i<plan->nvec;i++){
            int m2 = vec_eval(&vc, plan->vec[i]);
            if (m2<0) return A_ERR_BUSY;
            if (mask<0) mask = m2;
            else { vpand(e, mask, mask, m2); vc.sp--; }
        }
        /* net-query-38: the peak-depth bound now lives in v_alloc; the
         * old post-loop `vc.sp-1 > vsp_max` check ran after every
         * temporary was freed and never saw the peak. */
    }
    int valid = (mask==1) ? 2 : mask+1;   /* predicate regs are dead post-AND */
    emit_valid_mask(e, valid, ysign, ylanes, 13, 15);
    vpand(e, mask, mask, valid);

    /* agg updates */
    for (u8 a=0;a<q->aggs_n;a++){
        int acc = acc_ymm[a];
        if (acc<0) continue;
        int col = q->aggs[a].col==COL_K ? 3 : 12;
        vload(e, ys1, col, 15, 0);
        switch (q->aggs[a].kind){
            case AGG_SUM: case AGG_AVG:
                vpand(e, ys1, ys1, mask);
                vpaddq(e, acc, acc, ys1);
                break;
            case AGG_MIN: {
                vblendvpd(e, ys1, yones, ys1, mask);   /* sel = mask ? val : ~0 */
                /* unsigned min via sign-bias + signed vpcmpgtq */
                vpxor(e, ys1, ys1, ysign);
                vpxor(e, ys2, acc, ysign);
                vpcmpgtq(e, ys2, ys2, ys1);            /* acc > sel (unsigned) */
                vpxor(e, ys1, ys1, ysign);             /* un-bias sel for blend src */
                vblendvpd(e, acc, acc, ys1, ys2);      /* acc>sel ? sel : acc */
                break;
            }
            case AGG_MAX: {
                vpand(e, ys1, ys1, mask);              /* 0 when false */
                vpxor(e, ys1, ys1, ysign);
                vpxor(e, ys2, acc, ysign);
                vpcmpgtq(e, ys2, ys1, ys2);            /* tmp > acc (unsigned) */
                vpxor(e, ys1, ys1, ysign);             /* un-bias tmp */
                vblendvpd(e, acc, acc, ys1, ys2);      /* tmp>acc ? tmp : acc */
                break;
            }
            case AGG_COUNT: break;
        }
    }
    vpaddq(e, count_ymm, count_ymm, mask);   /* count += mask (=-1 per match) */

    add_imm(e, 15, 4);
    size_t jmp_back = jmp32(e);
    patch(e, jmp_back, loop_top);
    patch(e, j_done, e->len);

    /* reduce */
    reduce_sum(e, count_ymm, 0);             /* rax = -(matches) */
    neg_r(e, 0);                             /* rax = nmatch */
    mov_rr(e, 8, 0);                         /* r8 = nmatch (survives reduces) */
    mov_mem_r(e, 14, 4, 64, 8);           /* out->nmatch = r8 */
    for (u8 a=0;a<q->aggs_n;a++){
        if (q->aggs[a].kind==AGG_COUNT){
            mov_mem_r(e, 14, 4, 8*a, 8);
            continue;
        }
        int acc = acc_ymm[a];
        if (q->aggs[a].kind==AGG_MIN || q->aggs[a].kind==AGG_MAX){
            /* 4-lane scalar reduce */
            vextracti128(e, 0, acc, 0);      /* xmm0 = [l0,l1] */
            vextracti128(e, 1, acc, 1);      /* xmm1 = [l2,l3] */
            vmovq_xr(e, 0, 0);               /* rax = l0 */
            vpextrq(e, 2, 0, 1);             /* rdx = l1 */
            vpextrq(e, 6, 1, 0);             /* rsi = l2 */
            vpextrq(e, 7, 1, 1);             /* rdi = l3 */
            if (q->aggs[a].kind==AGG_MIN){
                cmp_rr(e, 0, 2); cmovcc(e, CC_A, 0, 2);   /* rax=min(rax,rdx) */
                cmp_rr(e, 6, 7); cmovcc(e, CC_A, 6, 7);
                cmp_rr(e, 0, 6); cmovcc(e, CC_A, 0, 6);
            } else {
                cmp_rr(e, 0, 2); cmovcc(e, CC_B, 0, 2);
                cmp_rr(e, 6, 7); cmovcc(e, CC_B, 6, 7);
                cmp_rr(e, 0, 6); cmovcc(e, CC_B, 0, 6);
            }
            /* if nmatch==0 -> 0 */
            mov_r_mem(e, 2, 14, 4, 64);
            test_rr(e, 2, 2);
            size_t j_nz = jcc8(e, CC_NE);
            xor_zero(e, 0);
            patch8(e, j_nz, e->len);
            mov_mem_r(e, 14, 4, 8*a, 0);
        } else {
            reduce_sum(e, acc, 0);
            mov_mem_r(e, 14, 4, 8*a, 0);
        }
    }
    emit_epilogue(e, 40);
    return A_OK;
}

static int emit_hybrid2(Em* e, const AQuery* q, VecPlan* plan){
    /* vec conjuncts pre-filter; scalar conjuncts + agg in a shared block */
    IRCtx* c = (IRCtx*)calloc(1,sizeof(IRCtx));
    u8 phys[200];
    int root = -1;
    for (int i=0;i<plan->nsc;i++){
        int r = ir_expr(c, plan->sc[i]);
        if (r<0){ free(c); return A_ERR_BUSY; }
        if (root<0) root = r;
        else root = ir_emit(c, IR_AND, root, r, 0,0, 1);
        if (root<0){ free(c); return A_ERR_BUSY; }
    }
    if (root>=0){
        RegPool p = { pool_hybrid, 3 };
        if (regalloc(c, &p, phys)!=A_OK){ free(c); return A_ERR_BUSY; }
    }
    int ysign = 15, yones = 14, ylanes = 13;
    VCtx vdecl2 = {0};
    VCtx* vp2 = &vdecl2;
    int hybrid_vsp_max = 11;   /* no const pool: the full 1..11 stack */
    {
        int next = 12;   /* below lanes(13); consts 12.. — expression stack uses 1..~6 */
        for (int i=0;i<plan->nvec;i++){
            int nn = vconst_reserve(vp2, next, plan->vec[i]);
            if (nn < 0){ memset(&vdecl2, 0, sizeof vdecl2); next = 12; break; }
            next = nn;
        }
        if (next < 4){ memset(&vdecl2, 0, sizeof vdecl2); next = 12; }
        /* alpha-query-02: the hybrid2 stack limit is derived from the
         * const pool EXACTLY like fullvec's post-nq-38 law — the old
         * hardcoded limit=11 let deep vectorizable expressions climb
         * into the pooled-const registers (creg[1]=ymm11, creg[2]=ymm10)
         * and overwrite them mid-loop: every later const reference
         * copied row data instead (silent garbage). The window was
         * depth ~9-10 (2+ pooled consts) — the "fix one instance, miss
         * the sibling" pattern (BUG-R1's, now in the JIT). */
        hybrid_vsp_max = next - 1;
    }
    emit_prologue(e, 104);
    emit_zero_accs(e);
    mov_rr(e, 0, 13);
    add_imm(e, 0, 3);
    e8(e, rex(1,0,0,0)); e8(e,0xC1); e8(e,0xE8); e8(e,2);
    mov_rr(e, 11, 0);
    emit_vec_consts(e, ysign, yones);
    emit_lane_consts(e, ylanes, 64);
    vconst_emit(vp2, e);

    size_t loop_top = e->len;
    test_rr(e, 11, 11);
    size_t j_done = jcc32(e, CC_E);
    e8(e, rex(1,0,0,HI(11))); e8(e,0xFF); e8(e,(u8)(0xC8+LO3(11)));

    int mask;
    if (plan->nvec==0){
        mask = 1;
        vpcmpeqd(e, mask, mask, mask);
    } else {
        VCtx vc = { e, .rowbase_k=3, .rowbase_v=12, .rowidx=15, .sp=1,
                    .limit=hybrid_vsp_max, .ysign=ysign, .yones=yones };
        for (int i=0;i<vp2->nconst;i++){ vc.cval[i]=vp2->cval[i]; vc.creg[i]=vp2->creg[i]; vc.nconst++; }
        mask = -1;
        for (int i=0;i<plan->nvec;i++){
            int m2 = vec_eval(&vc, plan->vec[i]);
            if (m2<0){ free(c); return A_ERR_BUSY; }
            if (mask<0) mask = m2;
            else { vpand(e, mask, mask, m2); vc.sp--; }
        }
        /* net-query-38 + alpha-query-02: peak bound enforced in v_alloc
         * at the POOL-DERIVED limit — the old final-depth check never
         * saw the true peak, and the old hardcoded 11 aliased the pool. */
    }
    emit_valid_mask(e, 2, ysign, ylanes, 13, 15);
    vpand(e, mask, mask, 2);
    vmovmskpd(e, 0, mask);            /* eax bits 0..3 */
    mov_mem_r(e, 4, 4, 96, 0);         /* save mask bits: scalar blocks clobber rax */

    /* per-lane scalar blocks, unrolled: each falls through to the next */
    for (int lane=0; lane<4; lane++){
        mov_r_mem(e, 0, 4, 4, 96);    /* reload mask bits */
        e8(e, 0xA8); e8(e, (u8)(1<<lane));      /* test al, 1<<lane */
        size_t j_skip = jcc32(e, CC_E);
        mov_rr(e, 10, 15);
        if (lane) add_imm(e, 10, lane);
        if (root>=0){
            emit_ir(e, c, phys, 10, 3, 12);
            test_rr(e, phys[root], phys[root]);
            size_t j_no = jcc32(e, CC_E);
            emit_agg_block(e, q, 10, 3, 12);
            patch(e, j_no, e->len);
        } else {
            emit_agg_block(e, q, 10, 3, 12);
        }
        patch(e, j_skip, e->len);
    }

    add_imm(e, 15, 4);
    size_t jmp_back = jmp32(e);
    patch(e, jmp_back, loop_top);
    patch(e, j_done, e->len);
    emit_store_out(e, q);
    emit_epilogue(e, 104);
    free(c);
    return A_OK;
}
#endif
/* ================== arena / public API ================== */
static const size_t JIT_CAP = 4u<<20;
/* alpha-query-19: worst-case single-kernel emission budget — 4 lanes x
 * IR_MAX instructions x 32 bytes (the IR_DIV ceiling) + prologue/consts/
 * agg blocks/epilogue headroom. See a_jit_compile. */
#define A_JIT_RESERVE  (4096 + 4*(IR_MAX*32) + 4096)

#if defined(__x86_64__)
static void st_lib_init(AJit*);   /* item 12: the stencil library (below) */
#endif

AJit* a_jit_new(void){
    AJit* j = (AJit*)calloc(1,sizeof(AJit));
    if (!j) return NULL;
    /* item 12: THE DUAL-MAPPED ARENA — one memfd's pages mapped twice:
     * RW (wmap, emission) and RX (arena, execution). Strict W^X holds
     * with ZERO mprotect flips: the executable view was never writable,
     * and the flip tax (exec-range TLB/IPI flush, measured ~33us per
     * pair on this 8-core box) leaves the compile path — the ~5us
     * copy-and-patch class needs exactly this. Fallback: any failure
     * (old kernel, sandbox) keeps the pre-item-12 single-map + flip
     * discipline, wmap == arena, and everything still works. */
    int fd = memfd_create("alecto-jit", 0);
    if (fd >= 0){
        if (ftruncate(fd, (off_t)JIT_CAP) == 0){
            u8* w = (u8*)mmap(NULL, JIT_CAP, PROT_READ|PROT_WRITE,
                              MAP_SHARED, fd, 0);
            u8* x = (w == MAP_FAILED)
                  ? NULL
                  : (u8*)mmap(NULL, JIT_CAP, PROT_READ|PROT_EXEC,
                              MAP_SHARED, fd, 0);
            if (w != MAP_FAILED && x && x != MAP_FAILED){
                j->wmap = w;
                j->arena = x;
                j->dual = 1;
            } else {
                if (w != MAP_FAILED && w) munmap(w, JIT_CAP);
                if (x && x != MAP_FAILED) munmap(x, JIT_CAP);
            }
        }
        close(fd);
    }
    if (!j->dual){
        j->arena = (u8*)mmap(NULL, JIT_CAP, PROT_READ|PROT_WRITE,
                             MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (j->arena == MAP_FAILED){ free(j); return NULL; }
        j->wmap = j->arena;          /* the flip discipline */
    }
    j->cap = JIT_CAP;   /* alpha-query-19: the "exposed for tests" field
                         * was never set — tests read cap==0 */
#if defined(__x86_64__)
    st_lib_init(j);     /* item 12: the stencil library rides the fresh
                         * arena at offset 0, emitted through wmap (both
                         * disciplines); emission failure leaves
                         * st==NULL and the stencil tier off, the
                         * cascade intact */
#endif
    return j;
}
void a_jit_free(AJit* j){
    if (!j) return;
    if (j->dual){
        if (j->arena && j->arena != MAP_FAILED) munmap(j->arena, JIT_CAP);
        if (j->wmap && j->wmap != MAP_FAILED) munmap(j->wmap, JIT_CAP);
    } else if (j->arena && j->arena != MAP_FAILED){
        munmap(j->arena, JIT_CAP);
    }
    free(j->st);
    free(j);
}
void a_jit_pad_hint(size_t rows_bytes){ (void)rows_bytes; }

static int jit_seal(AJit* j){
#if defined(__aarch64__)
    /* alpha ARM64 wave item 4 — I-cache coherency: the freshly emitted
     * words are visible to the D-cache only; a core may execute STALE
     * instruction bytes with no fault. __clear_cache (IC IVAU + DSB)
     * after emit, BEFORE execution; the dual-map path keeps it (the
     * alias does not maintain the I-cache by itself), and the flip
     * path gets the ISB from mprotect's context switch. x86 is
     * coherent and unchanged. */
    __builtin___clear_cache((char*)j->arena, (char*)j->arena + JIT_CAP);
#endif
    if (j->dual) return A_OK;   /* the RX view was never writable */
    if (mprotect(j->arena, JIT_CAP, PROT_READ|PROT_EXEC)!=0) return A_ERR_IO;
    return A_OK;
}
static int jit_unseal(AJit* j){
    if (j->dual) return A_OK;   /* emission goes through wmap */
    if (mprotect(j->arena, JIT_CAP, PROT_READ|PROT_WRITE)!=0) return A_ERR_IO;
    return A_OK;
}

int a_jit_compile(AJit* j, const AQuery* q, AJitMode mode, AJitFn* out){
    if (!j || !q || !out) return A_ERR_IO;
    /* alpha-query-07: capped queries refuse — the kernels have no limit
     * plumbing (a per-row cap check taxes the hot scan loop the 1B
     * rows/s gate runs on, and the vectorized counters clamp mid-block);
     * the interpreter owns limit-carrying queries and every existing
     * caller (exec.c's scan path, the cluster scan) already falls back
     * to it on compile failure. 0 stays "uncapped": hand-built
     * memset(0) queries keep their historical full-scan behavior. */
    if (q->limit && q->limit != A_U64_MAX) return A_ERR_BUSY;
    /* alpha-query-19: the reserve must cover the WORST-CASE kernel the
     * emitters can produce, not a guess. emit_hybrid2 emits the IR body
     * four times (one per lane) and the fattest IR instruction (IR_DIV)
     * is ~25-32 bytes: 4 lanes x 256 IR x 32B = 32 KB, plus prologue /
     * const broadcasts / agg blocks / epilogue (~8 KB total). The old
     * fixed 8192 let a long-lived AJit (cluster.c's per-node instance)
     * pass the check in the window where `used` sat within 8 KB of the
     * 4 MB mmap and then write past the mapping mid-emission (Em has no
     * bounds check) — SIGSEGV / adjacent-mapping corruption. */
    if (j->used + A_JIT_RESERVE > JIT_CAP) return A_ERR_BUSY;
    if (jit_unseal(j)!=A_OK) return A_ERR_IO;

    int rc = A_ERR_BUSY;
    int used_simd = 0;
    size_t ncode = 0;
#if defined(__x86_64__)
    VecPlan plan = make_plan(q->where);
    Em em = { j->wmap + j->used, 0 };
    int want_simd = (mode==AJIT_AUTO || mode==AJIT_SIMD) && a_jit_has_avx2();

    if (want_simd && !q->star && plan.nsc==0){
        rc = emit_fullvec_kernel(&em, q, &plan);
        used_simd = (rc==A_OK);
    }
    if (rc!=A_OK && want_simd){
        em.len = 0;
        rc = emit_hybrid2(&em, q, &plan);
        used_simd = (rc==A_OK);
    }
    if (rc!=A_OK){
        em.len = 0;
        rc = emit_scalar_kernel(&em, q);
        used_simd = 0;
    }
    if (rc!=A_OK){ jit_seal(j); return rc; }
    ncode = em.len;
#elif defined(__aarch64__)
    rc = a64_compile_kernel(j->wmap + j->used, A_JIT_RESERVE, q,
                            mode, &used_simd, &ncode);
    if (rc!=A_OK){ jit_seal(j); return rc; }
#else
    /* any other arch: a_jit_arch()'s INTERPRETER row — no native
     * emission, the caller falls back to the interpreter (a negative
     * rc is the documented contract for exactly that). */
    (void)q; (void)mode; (void)used_simd; (void)ncode;
    jit_seal(j);
    return A_ERR_BUSY;
#endif

    out->entry = j->arena + j->used;
    out->code_bytes = ncode;
    out->emitted = used_simd ? AJIT_SIMD : AJIT_SCALAR;
    j->used += (ncode + 63) & ~(size_t)63;
    jit_seal(j);
    return A_OK;
}

/* ==================== 0.0.2 item 12: the copy-and-patch stencil JIT ========
 * THE DESIGN (jit.h carries the law block; this is the machinery): a
 * LIBRARY of precompiled operator pieces — head, conjunct templates,
 * aggregate folds, star capture, tail — is emitted ONCE per AJit at
 * construction through the same Em helpers the per-query kernels use
 * (every stencil byte is produced by this tree's C17; no LLVM, no
 * external templates). Per query, a_jit_compile_quick COPIES the pieces
 * into the arena and PATCHES the recorded holes — condition-code bytes,
 * 32/64-bit immediates, modrm digits, disp8 aggregate slots and the
 * cross-piece rel32 jumps — which is a handful of sub-100-byte memcpys
 * plus ~20 hole writes: the ~5µs compile class, no heat threshold.
 *
 * Layout of an assembled kernel (one row loop, scalar semantics — the
 * same answer interp.c gives, by the differential batteries):
 *
 *   [ HEAD    ] prologue | zero accs | cmp i,n | jae-->DONE (hole)
 *   [ conj*   ] per conjunct: loads | arith? | cmp | setcc(cc hole) |
 *               test | jz-->TAIL (hole)          (<= 4 conjuncts)
 *   [ INC     ] inc rbp                       (a matched row)
 *   [ agg*    ] sum/min/max folds into [rsp+8a] (disp8 holes)
 *   [ star?   ] the capture block
 *   [ TAIL    ] inc r15 | jmp-->LOOP_TOP (hole) | DONE: out->nmatch=rbp
 *   [ store*  ] out->agg[a] stores (disp8 holes) | epilogue
 *
 * The pieces are position-stable: every intra-piece branch targets a
 * fixed piece-local offset (patched at library-emission time); only
 * the three cross-piece jumps (jae/jz/jmp) and the per-query holes
 * are patched at copy time. */

#if defined(__x86_64__)

typedef struct AJitStencil {
    int ready;                     /* 0 = not emitted, 1 = live */
    u32 lib_end;
    struct { u32 off, len, cmp_off, h_jae; } head;
    struct { u32 off, len, h_cc, h_imm64, h_jz; } ck[2];   /* k/v CMP const */
    struct { u32 off, len, h_cc, h_jz; } cc[4];            /* kk,kv,vk,vv */
    struct { u32 off, len, h_cc, h_ia, h_ib, h_dig, h_jz; } ak[2]; /* k/v */
    struct { u32 off, len, h_cc, h_ia, h_ib, h_jz; } abk;  /* (k+v)&m CMP c */
    struct { u32 off, len; } inc;
    struct { u32 off, len, h_d; } agg_sum[2];              /* k/v */
    struct { u32 off, len, h_d1, h_d2; } agg_mm[2][2];     /* [min|max][k|v] */
    struct { u32 off, len; } star;
    struct { u32 off, len, h_jmp, done_rel; } tail;   /* inc r15 | jmp | [done] nmatch store */
    struct { u32 off, len, h_d; } st_cnt;   /* out->agg[a] = nmatch        */
    struct { u32 off, len, h_d1, h_d2; } st_val;  /* out->agg[a] = acc     */
    struct { u32 off, len; } epi;
} AJitStencil;

/* frame law: the hybrid kernel's 104 bytes (accs [rsp+0..64) + spare) */
#define A_ST_FRAME 104
#define A_ST_CONJ_MAX 4
/* the execution-tier ceiling: above this row count the vectorizing
 * cascade owns the scan (item 13's adaptive tiering; compile_quick
 * refuses so a blind caller cannot pick the scalar tier for a long
 * scan by accident). */
#define A_ST_ROWS_MAX (1ull << 22)

/* per-tier counters (a_jit_stencil_stat): 0 compiles, 1 fallbacks,
 * 2 bytes copied, 3 holes patched */
static u64 g_st_stat[4];
u64 a_jit_stencil_stat(u32 idx){
    return idx < 4 ? g_st_stat[idx] : 0;
}

/* ---- the library emission (once per AJit, at construction) ----
 *
 * HOLE-RECORD LAW: every hole recorded below is PIECE-RELATIVE (offset
 * from the piece's own start), because the copy loop places pieces at
 * arbitrary kernel positions. The byte-exact sites: setcc's cc byte
 * sits at len-2 of its 4-byte encoding (REX 0F 9x C2 — dst r10 needs
 * the 0x41 REX), every disp8 hole is forced to exist by emitting disp=1
 * (modrm mod=0 would omit the byte at disp=0 — the hole would alias
 * the SIB), and the 8/32-bit immediates trail their instructions. */

static void st_emit_head(Em* e, AJitStencil* s){
    s->head.off = (u32)e->len;
    emit_prologue(e, A_ST_FRAME);
    emit_zero_accs(e);
    s->head.cmp_off = (u32)e->len;      /* LOOP_TOP (piece-relative) */
    cmp_rr(e, 15, 13);
    s->head.h_jae = (u32)e->len + 2;    /* jcc32 rel32 site; head.off==0
                                        * so relative==absolute here */
    (void)jcc32(e, CC_AE);
    s->head.len = (u32)e->len - s->head.off;
}

static void st_emit_ck(Em* e, AJitStencil* s, int side){
    int base = side == 0 ? 3 : 12;      /* rbx | r12 */
    s->ck[side].off = (u32)e->len;
    mov_r_mem(e, 10, base, 15, 0);      /* r10 = col[i] */
    mov_r_imm64(e, 11, 0);              /* r11 = const (imm64 hole) */
    s->ck[side].h_imm64 = (u32)e->len - 8;
    cmp_rr(e, 10, 11);
    setcc_r(e, CC_E, 10);               /* 41 0F 9x C2 (cc hole) */
    s->ck[side].h_cc = (u32)e->len - 2;
    movzx_r8(e, 10, 10);
    test_rr(e, 10, 10);
    s->ck[side].h_jz = (u32)e->len + 2;
    (void)jcc32(e, CC_E);                /* jz -> TAIL (patched at copy) */
    s->ck[side].len = (u32)e->len - s->ck[side].off;
    s->ck[side].h_imm64 -= s->ck[side].off;
    s->ck[side].h_cc -= s->ck[side].off;
    s->ck[side].h_jz -= s->ck[side].off;
}

static void st_emit_cc(Em* e, AJitStencil* s, int idx){
    int ba = idx >> 1, bb = idx & 1;    /* kk,kv,vk,vv */
    s->cc[idx].off = (u32)e->len;
    mov_r_mem(e, 10, ba == 0 ? 3 : 12, 15, 0);
    mov_r_mem(e, 11, bb == 0 ? 3 : 12, 15, 0);
    cmp_rr(e, 10, 11);
    setcc_r(e, CC_E, 10);
    s->cc[idx].h_cc = (u32)e->len - 2;
    movzx_r8(e, 10, 10);
    test_rr(e, 10, 10);
    s->cc[idx].h_jz = (u32)e->len + 2;
    (void)jcc32(e, CC_E);
    s->cc[idx].len = (u32)e->len - s->cc[idx].off;
    s->cc[idx].h_cc -= s->cc[idx].off;
    s->cc[idx].h_jz -= s->cc[idx].off;
}

static void st_emit_ak(Em* e, AJitStencil* s, int side){
    int base = side == 0 ? 3 : 12;
    s->ak[side].off = (u32)e->len;
    mov_r_mem(e, 10, base, 15, 0);      /* r10 = col[i] */
    op_rm_imm(e, 0x81, 0, 10, 0);      /* add r10, c1 (digit + imm32 holes) */
    s->ak[side].h_dig = (u32)e->len - 5; /* the modrm byte: C0|(dig<<3)|2 */
    s->ak[side].h_ia = (u32)e->len - 4;
    mov_r_imm32(e, 11, 0);              /* r11 = c2 (imm32 hole) */
    s->ak[side].h_ib = (u32)e->len - 4;
    cmp_rr(e, 10, 11);
    setcc_r(e, CC_E, 10);
    s->ak[side].h_cc = (u32)e->len - 2;
    movzx_r8(e, 10, 10);
    test_rr(e, 10, 10);
    s->ak[side].h_jz = (u32)e->len + 2;
    (void)jcc32(e, CC_E);
    s->ak[side].len = (u32)e->len - s->ak[side].off;
    s->ak[side].h_dig -= s->ak[side].off;
    s->ak[side].h_ia -= s->ak[side].off;
    s->ak[side].h_ib -= s->ak[side].off;
    s->ak[side].h_cc -= s->ak[side].off;
    s->ak[side].h_jz -= s->ak[side].off;
}

static void st_emit_abk(Em* e, AJitStencil* s){
    s->abk.off = (u32)e->len;
    mov_r_mem(e, 10, 3, 15, 0);        /* r10 = k */
    mov_r_mem(e, 11, 12, 15, 0);        /* r11 = v */
    add_rr(e, 10, 11);                  /* r10 = k+v */
    and_imm(e, 10, 0);                  /* r10 &= mask (imm32 hole) */
    s->abk.h_ia = (u32)e->len - 4;
    mov_r_imm32(e, 11, 0);              /* r11 = c (imm32 hole) */
    s->abk.h_ib = (u32)e->len - 4;
    cmp_rr(e, 10, 11);
    setcc_r(e, CC_E, 10);
    s->abk.h_cc = (u32)e->len - 2;
    movzx_r8(e, 10, 10);
    test_rr(e, 10, 10);
    s->abk.h_jz = (u32)e->len + 2;
    (void)jcc32(e, CC_E);
    s->abk.len = (u32)e->len - s->abk.off;
    s->abk.h_ia -= s->abk.off;
    s->abk.h_ib -= s->abk.off;
    s->abk.h_cc -= s->abk.off;
    s->abk.h_jz -= s->abk.off;
}

static void st_emit_inc(Em* e, AJitStencil* s){
    s->inc.off = (u32)e->len;
    e8(e, rex(1,0,0,0)); e8(e,0xFF); e8(e,0xC5);   /* inc rbp */
    s->inc.len = (u32)e->len - s->inc.off;
}

static void st_emit_agg_sum(Em* e, AJitStencil* s, int side){
    s->agg_sum[side].off = (u32)e->len;
    mov_r_mem(e, 0, side == 0 ? 3 : 12, 15, 0);    /* rax = col[i] */
    e8(e, rex(1,0,0,0)); e8(e,0x01); e8(e,0x44); e8(e,0x24);  /* add [rsp+d8],rax */
    s->agg_sum[side].h_d = (u32)e->len;
    e8(e, 0);                          /* the disp8 hole */
    s->agg_sum[side].len = (u32)e->len - s->agg_sum[side].off;
    s->agg_sum[side].h_d -= s->agg_sum[side].off;
}

static void st_emit_agg_minmax(Em* e, AJitStencil* s, int mi, int side){
    /* mi is the SLOT index with the copy loop's law: 0 = MIN, 1 = MAX
     * (the cmov direction derives from it — the two must read the same
     * convention, the exact inversion this differential caught twice) */
    s->agg_mm[mi][side].off = (u32)e->len;
    int base = side == 0 ? 3 : 12;
    mov_r_mem(e, 0, base, 15, 0);         /* rax = col[i] — LOADED FIRST
        * (the first-row branch consumes it: rdx = rax below; the
         * original emit_agg_block loads before the nmatch==1 test and
         * this piece must answer the same) */
    mov_r_imm32(e, 2, 1);                 /* rdx = 1 */
    cmp_rr(e, 5, 2);                      /* nmatch == 1? */
    mov_r_mem(e, 2, 4, 4, 1);             /* rdx = acc (disp8 hole) */
    s->agg_mm[mi][side].h_d1 = (u32)e->len - 1;
    size_t j_first = jcc8(e, CC_E);
    cmp_rr(e, 0, 2);
    cmovcc(e, mi == 0 ? CC_B : CC_A, 2, 0);
    size_t j_end = jmp8(e);
    patch8(e, j_first, e->len);
    mov_rr(e, 2, 0);
    patch8(e, j_end, e->len);
    mov_mem_r(e, 4, 4, 1, 2);             /* acc = rdx (disp8 hole) */
    s->agg_mm[mi][side].h_d2 = (u32)e->len - 1;
    s->agg_mm[mi][side].len = (u32)e->len - s->agg_mm[mi][side].off;
    s->agg_mm[mi][side].h_d1 -= s->agg_mm[mi][side].off;
    s->agg_mm[mi][side].h_d2 -= s->agg_mm[mi][side].off;
}

static void st_emit_star(Em* e, AJitStencil* s){
    s->star.off = (u32)e->len;
    /* emit_agg_block's star capture, verbatim shape: the internal
     * branches are piece-local (fixed), only [r14] fields are read */
    mov_r_mem(e, 7 /*rdi*/, 14, 4, 72);
    test_rr(e, 7, 7);
    size_t j_null = jcc8(e, CC_E);
    mov_r_mem(e, 0 /*rax*/, 14, 4, 80);
    test_rr(e, 0, 0);
    size_t j_null2 = jcc8(e, CC_E);
    mov_r_mem(e, 2 /*rdx*/, 14, 4, 88);
    cmp_rr(e, 5 /*rbp*/, 2);
    size_t j_cap = jcc8(e, CC_A);
    mov_r_mem(e, 8, 3, 15, 0);
    mov_r_mem(e, 9, 12, 15, 0);
    mov_mem_r(e, 7, 5, -8, 8);
    mov_mem_r(e, 0, 5, -8, 9);
    size_t j_end = jmp8(e);
    patch8(e, j_null, e->len);
    patch8(e, j_null2, e->len);
    patch8(e, j_cap, e->len);
    patch8(e, j_end, e->len);
    s->star.len = (u32)e->len - s->star.off;
}

static void st_emit_tail(Em* e, AJitStencil* s){
    s->tail.off = (u32)e->len;
    e8(e, rex(1,0,0,1)); e8(e,0xFF); e8(e,0xC7);  /* inc r15 */
    s->tail.h_jmp = (u32)e->len + 1;
    (void)jmp32(e);                                  /* -> LOOP_TOP */
    s->tail.done_rel = (u32)e->len - s->tail.off;     /* the DONE label sits
        * right after inc r15 (3 bytes: 49 FF C7) + jmp32 (5) — recorded,
        * never recomputed, so the head's jae lands exactly on the
        * nmatch store (a wrong guess here is an infinite row loop) */
    mov_mem_r(e, 14, 4, 64, 5);                      /* out->nmatch = rbp */
    s->tail.len = (u32)e->len - s->tail.off;
    s->tail.h_jmp -= s->tail.off;
}

static void st_emit_stores(Em* e, AJitStencil* s){
    s->st_cnt.off = (u32)e->len;
    mov_mem_r(e, 14, 4, 1, 5);                      /* out->agg[a] = rbp */
    s->st_cnt.h_d = (u32)e->len - 1;
    s->st_cnt.len = (u32)e->len - s->st_cnt.off;
    s->st_cnt.h_d -= s->st_cnt.off;

    s->st_val.off = (u32)e->len;
    mov_r_mem(e, 0, 4, 4, 1);                       /* rax = acc (hole) */
    s->st_val.h_d1 = (u32)e->len - 1;
    mov_mem_r(e, 14, 4, 1, 0);                      /* out->agg[a] = rax (hole) */
    s->st_val.h_d2 = (u32)e->len - 1;
    s->st_val.len = (u32)e->len - s->st_val.off;
    s->st_val.h_d1 -= s->st_val.off;
    s->st_val.h_d2 -= s->st_val.off;
}

static void st_emit_epi(Em* e, AJitStencil* s){
    s->epi.off = (u32)e->len;
    emit_epilogue(e, A_ST_FRAME);
    s->epi.len = (u32)e->len - s->epi.off;
}

static void st_lib_init(AJit* j){
    AJitStencil* s = (AJitStencil*)calloc(1, sizeof(AJitStencil));
    if (!s) return;
    j->st = s;
    Em e = { j->wmap, 0 };
    st_emit_head(&e, s);
    for (int i = 0; i < 2; i++) st_emit_ck(&e, s, i);
    for (int i = 0; i < 4; i++) st_emit_cc(&e, s, i);
    for (int i = 0; i < 2; i++) st_emit_ak(&e, s, i);
    st_emit_abk(&e, s);
    st_emit_inc(&e, s);
    for (int i = 0; i < 2; i++) st_emit_agg_sum(&e, s, i);
    for (int m = 0; m < 2; m++)           /* m IS the slot: 0=MIN, 1=MAX */
        for (int i = 0; i < 2; i++) st_emit_agg_minmax(&e, s, m, i);
    st_emit_star(&e, s);
    st_emit_tail(&e, s);
    st_emit_stores(&e, s);
    st_emit_epi(&e, s);
    s->lib_end = ((u32)e.len + 63) & ~63u;
    j->used = s->lib_end;      /* per-query kernels start past the library */
    s->ready = 1;
}

/* ---- conjunct classification (the stencil grammar) ---- */

typedef enum { ST_CK, ST_CC, ST_AK, ST_ABK } StKind;

typedef struct StConj {
    StKind kind;
    int idx;          /* CK/AK: side 0=k 1=v; CC: 0..3 kk,kv,vk,vv */
    u8 cc;            /* patched setcc condition code */
    u64 imm64;        /* CK */
    u32 ia, ib;       /* AK/ABK: arith + cmp immediates */
    u8 dig;           /* AK: 0 add, 5 sub, 4 and */
} StConj;

/* swap the condition code (const CMP col -> col CMP const) */
static const u8 st_cc_rev[8] = { CC_O, CC_NO, CC_A, CC_BE, CC_E,
                                 CC_NE, CC_AE, CC_B };
static const u8 st_op2cc[6]  = { CC_E, CC_NE, CC_B, CC_BE, CC_A, CC_AE };

static int st_is_col(const AExpr* e, int* side){
    if (!e || e->type != EX_COL) return 0;
    *side = e->col == COL_K ? 0 : 1;
    return 1;
}

/* the (col ARITH const) / (col % pow2) operand, CMP a const32.
 * RANGE LAW (the sign-extension contract): the AK/ABK pieces patch
 * 32-bit immediates into `81 /r id` and `mov r, imm32` encodings that
 * SIGN-EXTEND — a constant is stenciled only when its 64-bit value
 * equals its sign-extended imm32 (value < 2^31; the exec.c band fold
 * subtracts 24-bit-shifted band constants, exactly the class this
 * guard routes to the full cascade). */
static int st_classify_ak(const AExpr* l, u8 cmpcc, StConj* c){
    if (!l || l->type != EX_BIN) return 0;
    int side;
    u32 arith = l->op;
    const AExpr* a = l->l;
    const AExpr* b = l->r;
    /* normalize to (col OP const) */
    if (!st_is_col(a, &side) && st_is_col(b, &side)){
        /* const OP col: commute when legal, refuse otherwise */
        if (arith != OP_ADD && arith != OP_MOD) return 0;
        const AExpr* t = a; a = b; b = t;
    }
    if (!st_is_col(a, &side) || !b || b->type != EX_NUM) return 0;
    u64 d = b->num;
    if (arith == OP_ADD){ if (d >> 31) return 0; c->dig = 0; c->ia = (u32)d; }
    else if (arith == OP_SUB){ if (d >> 31) return 0; c->dig = 5; c->ia = (u32)d; }
    else if (arith == OP_MOD){
        if (d == 0 || (d & (d - 1)) != 0) return 0;   /* pow2 only */
        if (((d - 1) >> 31) != 0) return 0;          /* mask < 2^31 */
        c->dig = 4; c->ia = (u32)(d - 1);
    } else return 0;
    c->kind = ST_AK;
    c->idx = side;
    c->cc = cmpcc;
    c->ib = 0;
    return 1;
}

static int st_classify(const AExpr* e, StConj* c){
    if (!e || e->type != EX_BIN) return 0;
    u8 op = e->op;
    if (op < OP_EQ || op > OP_GE) return 0;
    u8 cmpcc = st_op2cc[op - OP_EQ];
    const AExpr* l = e->l;
    const AExpr* r = e->r;
    if (!l || !r) return 0;

    /* (k+v) [&mask | %pow2] CMP const — only when BOTH sum operands are
     * columns; single-column arith falls through to the AK classifier */
    if (l->type == EX_BIN && (l->op == OP_ADD || l->op == OP_MOD)){
        const AExpr* sum = l;
        u32 mask = 0xFFFFFFFFu;               /* plain (k+v) CMP c */
        if (sum->op == OP_MOD){
            if (!sum->r || sum->r->type != EX_NUM || sum->r->num == 0 ||
                (sum->r->num & (sum->r->num - 1)) != 0) return 0;
            mask = (u32)(sum->r->num - 1);
            sum = sum->l;
        }
        int s1, s2;
        if (sum && sum->type == EX_BIN && sum->op == OP_ADD &&
            st_is_col(sum->l, &s1) && st_is_col(sum->r, &s2) &&
            s1 != s2 && r->type == EX_NUM && (r->num >> 31) == 0){
            /* sign-extension law (st_classify_ak's): mask 0xFFFFFFFF is
             * the deliberate identity (plain k+v CMP c); any real mask
             * must equal its sign-extended imm32 (< 2^31), and so must
             * the compare constant */
            if (mask != 0xFFFFFFFFu && (mask >> 31) != 0) return 0;
            c->kind = ST_ABK;
            c->cc = cmpcc;
            c->ia = mask;
            c->ib = (u32)r->num;
            return 1;
        }
        /* not the two-column shape: fall through (the AK/CK arms below
         * get their chance; nested shapes neither can take reject) */
    }

    /* (col ARITH const) CMP const32 */
    if (r->type == EX_NUM && (r->num >> 31) == 0 &&
        st_classify_ak(l, cmpcc, c)){
        c->ib = (u32)r->num;
        return 1;
    }

    /* col CMP col */
    int sl, sr;
    if (st_is_col(l, &sl) && st_is_col(r, &sr)){
        c->kind = ST_CC;
        c->idx = sl * 2 + sr;
        c->cc = cmpcc;
        return 1;
    }
    /* col CMP const (and const CMP col, cc-swapped) */
    int sc;
    if (st_is_col(l, &sc) && r->type == EX_NUM){
        c->kind = ST_CK;
        c->idx = sc;
        c->cc = cmpcc;
        c->imm64 = r->num;
        return 1;
    }
    if (st_is_col(r, &sc) && l->type == EX_NUM){
        c->kind = ST_CK;
        c->idx = sc;
        c->cc = st_cc_rev[cmpcc];
        c->imm64 = l->num;
        return 1;
    }
    return 0;
}

static int st_flatten(const AExpr* e, StConj* out, u32* n, u32 cap){
    if (!e) return 1;
    if (e->type == EX_BIN && e->op == OP_AND){
        if (!st_flatten(e->l, out, n, cap)) return 0;
        return st_flatten(e->r, out, n, cap);
    }
    if (*n >= cap) return 0;
    if (!st_classify(e, &out[*n])) return 0;
    (*n)++;
    return 1;
}

/* ---- the copy-and-patch compiler ---- */

static void st_p32(u8* code, u32 site, u32 target){
    i32 rel = (i32)((i64)target - (i64)(site + 4));
    memcpy(code + site, &rel, 4);
}

int a_jit_compile_quick(AJit* j, const AQuery* q, u64 n_hint,
                               AJitFn* out){
    if (!j || !q || !out) return A_ERR_IO;
    AJitStencil* s = (AJitStencil*)j->st;
    if (!s || !s->ready){ g_st_stat[1]++; return A_ERR_BUSY; }
    if (q->limit && q->limit != A_U64_MAX){ g_st_stat[1]++; return A_ERR_BUSY; }
    if (n_hint > A_ST_ROWS_MAX){ g_st_stat[1]++; return A_ERR_BUSY; }

    StConj conj[A_ST_CONJ_MAX];
    u32 nconj = 0;
    if (q->where && !st_flatten(q->where, conj, &nconj, A_ST_CONJ_MAX)){
        g_st_stat[1]++;
        return A_ERR_BUSY;
    }
    /* no conjuncts and no aggs and no star: nothing to compute */
    if (!nconj && !q->aggs_n && !q->star){ g_st_stat[1]++; return A_ERR_BUSY; }

    /* size the kernel from the piece table (all lens fixed) */
    u32 total = s->head.len + s->tail.len + s->epi.len;
    for (u32 i = 0; i < nconj; i++){
        switch (conj[i].kind){
            case ST_CK:  total += s->ck[conj[i].idx].len; break;
            case ST_CC:  total += s->cc[conj[i].idx].len; break;
            case ST_AK:  total += s->ak[conj[i].idx].len; break;
            case ST_ABK: total += s->abk.len; break;
        }
    }
    u32 nstore = 0;
    for (u8 a = 0; a < q->aggs_n; a++){
        if (q->aggs[a].kind == AGG_COUNT){ total += s->st_cnt.len; }
        else {
            total += (q->aggs[a].kind == AGG_SUM || q->aggs[a].kind == AGG_AVG)
                     ? s->agg_sum[q->aggs[a].col == COL_K ? 0 : 1].len
                     : s->agg_mm[q->aggs[a].kind == AGG_MIN ? 0 : 1]
                                [q->aggs[a].col == COL_K ? 0 : 1].len;
            total += s->st_val.len;
        }
        nstore++;
    }
    if (nconj || q->aggs_n) total += s->inc.len;
    if (q->star) total += s->star.len;

    if (j->used + total + 64 > JIT_CAP){ g_st_stat[1]++; return A_ERR_BUSY; }
    if (jit_unseal(j) != A_OK){ g_st_stat[1]++; return A_ERR_IO; }

    u8* wbase = j->wmap + j->used;   /* copy through the RW view */
    u8* base = wbase;
    u32 pos = 0, holes = 0;

    /* head */
    memcpy(base + pos, j->arena + s->head.off, s->head.len);
    pos += s->head.len;
    u32 loop_top = s->head.cmp_off;

    /* conjunct pieces */
    for (u32 i = 0; i < nconj; i++){
        const StConj* c = &conj[i];
        u32 off = 0, len = 0;
        const u32 *h_cc = NULL, *h_ia = NULL, *h_ib = NULL, *h_dig = NULL, *h_im = NULL;
        switch (c->kind){
            case ST_CK:
                off = s->ck[c->idx].off; len = s->ck[c->idx].len;
                h_cc = &s->ck[c->idx].h_cc; h_im = &s->ck[c->idx].h_imm64;
                break;
            case ST_CC:
                off = s->cc[c->idx].off; len = s->cc[c->idx].len;
                h_cc = &s->cc[c->idx].h_cc;                 break;
            case ST_AK:
                off = s->ak[c->idx].off; len = s->ak[c->idx].len;
                h_cc = &s->ak[c->idx].h_cc; h_ia = &s->ak[c->idx].h_ia;
                h_ib = &s->ak[c->idx].h_ib; h_dig = &s->ak[c->idx].h_dig;
                                break;
            case ST_ABK:
                off = s->abk.off; len = s->abk.len;
                h_cc = &s->abk.h_cc; h_ia = &s->abk.h_ia;
                h_ib = &s->abk.h_ib;                 break;
        }
        memcpy(base + pos, j->arena + off, len);
        if (h_cc){ base[pos + *h_cc] = (u8)(0x90 + c->cc); holes++; }
        if (h_im){ memcpy(base + pos + *h_im, &c->imm64, 8); holes++; }
        if (h_ia){ memcpy(base + pos + *h_ia, &c->ia, 4); holes++; }
        if (h_ib){ memcpy(base + pos + *h_ib, &c->ib, 4); holes++; }
        if (h_dig){ base[pos + *h_dig] = (u8)(0xC0 | (c->dig << 3) | 2); holes++; }
        /* the piece's jz -> TAIL is patched after the layout is final
         * (the tail position depends on every piece placed after it) */
        pos += len;
    }

    /* the real positions, now that the body size is known */
    u32 body_end = pos;
    if (nconj || q->aggs_n){
        memcpy(base + pos, j->arena + s->inc.off, s->inc.len);
        pos += s->inc.len;
    }
    for (u8 a = 0; a < q->aggs_n; a++){
        u8 k = q->aggs[a].kind;
        int col = q->aggs[a].col == COL_K ? 0 : 1;
        if (k == AGG_SUM || k == AGG_AVG){
            memcpy(base + pos, j->arena + s->agg_sum[col].off,
                   s->agg_sum[col].len);
            base[pos + s->agg_sum[col].h_d] = (u8)(8 * a); holes++;
            pos += s->agg_sum[col].len;
        } else if (k == AGG_MIN || k == AGG_MAX){
            int mi = k == AGG_MIN ? 0 : 1;
            memcpy(base + pos, j->arena + s->agg_mm[mi][col].off,
                   s->agg_mm[mi][col].len);
            base[pos + s->agg_mm[mi][col].h_d1] = (u8)(8 * a);
            base[pos + s->agg_mm[mi][col].h_d2] = (u8)(8 * a);
            holes += 2;
            pos += s->agg_mm[mi][col].len;
        }
    }
    if (q->star){
        memcpy(base + pos, j->arena + s->star.off, s->star.len);
        pos += s->star.len;
    }
    /* TAIL: inc r15 | jmp LOOP_TOP | out->nmatch */
    u32 tail0 = pos;
    memcpy(base + pos, j->arena + s->tail.off, s->tail.len);
    st_p32(base, pos + s->tail.h_jmp, loop_top); holes++;
    pos += s->tail.len;
    u32 done0 = tail0 + s->tail.done_rel;  /* the recorded DONE */
    /* per-agg stores */
    for (u8 a = 0; a < q->aggs_n; a++){
        if (q->aggs[a].kind == AGG_COUNT){
            memcpy(base + pos, j->arena + s->st_cnt.off, s->st_cnt.len);
            base[pos + s->st_cnt.h_d] = (u8)(8 * a); holes++;
            pos += s->st_cnt.len;
        } else {
            memcpy(base + pos, j->arena + s->st_val.off, s->st_val.len);
            base[pos + s->st_val.h_d1] = (u8)(8 * a);
            base[pos + s->st_val.h_d2] = (u8)(8 * a); holes += 2;
            pos += s->st_val.len;
        }
    }
    memcpy(base + pos, j->arena + s->epi.off, s->epi.len);
    pos += s->epi.len;

    /* cross-piece jumps now that every position is final */
    st_p32(base, s->head.h_jae, done0); holes++;
    for (u32 i = 0; i < nconj; i++){
        u32 h_jz;
        switch (conj[i].kind){
            case ST_CK:  h_jz = s->ck[conj[i].idx].h_jz; break;
            case ST_CC:  h_jz = s->cc[conj[i].idx].h_jz; break;
            case ST_AK:  h_jz = s->ak[conj[i].idx].h_jz; break;
            default:     h_jz = s->abk.h_jz; break;
        }
        /* walk back: piece i starts at head.len + sum of prior lens;
         * recompute its start from the layout order */
        u32 start = s->head.len;
        for (u32 k = 0; k < i; k++){
            switch (conj[k].kind){
                case ST_CK:  start += s->ck[conj[k].idx].len; break;
                case ST_CC:  start += s->cc[conj[k].idx].len; break;
                case ST_AK:  start += s->ak[conj[k].idx].len; break;
                default:     start += s->abk.len; break;
            }
        }
        st_p32(base, start + h_jz, tail0); holes++;
    }

    out->entry = j->arena + j->used;   /* execute from the RX view */
    out->code_bytes = pos;
    out->emitted = AJIT_SCALAR;
    j->used += (pos + 63) & ~(size_t)63;
    jit_seal(j);
    g_st_stat[0]++;
    g_st_stat[2] += pos;
    g_st_stat[3] += holes;
    (void)body_end; (void)nstore; (void)total;
    return A_OK;
}

#else /* !__x86_64__ */
/* any other arch: the stencil tier is absent this wave (the A64 stencil
 * library is the wave-2 follow-up); the caller tiers up to the existing
 * cascade, which stays correct everywhere. */
static u64 g_st_stat[4];
u64 a_jit_stencil_stat(u32 idx){
    return idx < 4 ? g_st_stat[idx] : 0;
}
int a_jit_compile_quick(AJit* j, const AQuery* q, u64 n, AJitFn* out){
    (void)j; (void)q; (void)n; (void)out;
    return A_ERR_BUSY;
}
#endif /* __x86_64__ */
/* variable-width resolver contract (the test / future exec.c provides it) */
typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);

/* per-feature counters (read via a_jit_xstat; indices documented below) */
enum {
    AJS_ATTEMPTS = 0, AJS_COMPILED, AJS_REJECTED,
    AJS_LIKE, AJS_IN_BM, AJS_IN_HASH, AJS_CASE, AJS_COALESCE,
    AJS_REJ_LIKE, AJS_REJ_NOREG, AJS_REJ_SHAPE,
    AJS_LIKE_VFETCH, AJS_LIKE_RAW,
    AJS__MAX
};
static u64 g_xstat[AJS__MAX];
u64 a_jit_xstat(u32 idx){
    return idx < AJS__MAX ? g_xstat[idx] : 0;
}
void a_jit_xstat_reset(void){ memset(g_xstat, 0, sizeof g_xstat); }
#if defined(__x86_64__)
#define SX_FRAMESZ   648          /* == 40*16+8: rsp stays 16-aligned at call sites */
#define SX_SPILL_OFF 64           /* 40 spill slots: [64 .. 384) */
#define SX_MAX_SPILL 40
#define SX_SAVE_OFF  384          /* per-held-register call saves: [384 .. 416) */
#define SX_AJV_OFF   448          /* AJitV resolver out-param: 24 bytes */
#define SX_RAW_OFF   480          /* raw-mode LIKE value buffer: 64B zero-padded */
#define SX_CODE_BUDGET 32768
#define SX_DATA_MAX   8192

/* expanded-pool registers: r8..r11. rsi/rdi are excluded (argument
 * registers of the resolver call); rcx stays out for the div sequence. */
static const int pool_x[4] = { 8, 9, 10, 11 };

typedef struct Sx {
    Em* e;
    u64 band;
    void* vctx;
    AJitVFetchFn vf;
    int rowidx, kb, vb;
    int nr, ns;                       /* register / spill stack depths */
    int avx2;
    u32 data_base;                    /* offset of the data blob in Em */
    u8  data[SX_DATA_MAX];
    u32 ndata;
    struct { size_t site; u32 item; } rip[64];
    int nrip;
    struct { u32 item; u32 offs[6]; u32 n; } jt[16];
    int njt;
    int ncall;                      /* resolver calls emitted (debug) */
} Sx;

/* =====================================================================
 * v2.1 wave-3: expanded expression lowering (SQL AST -> JIT kernels)
 * =====================================================================
 * The v1 lowering (sx_to_v1 in exec.c) admits only the flat (k,v)
 * arithmetic subset: CASE / LIKE / IN / non-pow2 DIV/MOD never reach
 * a_jit_compile and execute on the tree-walking interpreter. This
 * section adds a second front door, a_jit_compile_sql(), that lowers
 * the frozen ASqlExpr AST directly:
 *
 *   1. LIKE   — patterns split into literal segments at '%' boundaries;
 *               each segment compiles to a 32-byte AVX2 masked compare
 *               (vpcmpeqb + vpmovmskb OR wildmask AND lenmask); '_'
 *               positions fold into wildmask; middle segments compile
 *               to a leftmost masked-compare LOOP over the value bytes
 *               (the classic % -glob leftmost-fit, exact).
 *   2. IN     — <=16 values compile to an unrolled bitmap test
 *               (bit i = (x == v_i), result = bitmap != 0); >16 values
 *               build a compile-time open-addressing table and emit an
 *               a_hash_mix64 probe loop.
 *   3. CASE   — conditions fold into a one-hot bitmap; bsf extracts the
 *               first-true index and an indirect jmp through a branch
 *               table (one entry per WHEN + ELSE) selects the result
 *               block. Conditions are pure, so eager evaluation is
 *               expression-equal to the interpreter's short-circuit.
 *   4. nested arithmetic — the emitter is recursive with a spill
 *               capability: the four-register working set spills to
 *               frame slots, so any depth the frame budget allows
 *               compiles (the flat linear-scan kernel kept a 6-live
 *               ceiling). Non-pow2 DIV/MOD are fully supported here:
 *               the scalar pool below excludes rcx, so the div
 *               sequence (rax:rdx dividend, rcx divisor) can no longer
 *               clobber a live value — the hazard exec.c's guard froze.
 *   5. variable-width strings — a compile-time resolver callback is
 *               baked into the kernel; LIKE calls it per row to turn a
 *               leaf value cell (inline u64 or Wave-1 bit-63 vpage
 *               locator) into (ptr, len, total, trunc) bytes, then
 *               SIMD-compares. Truncated values (> resolver buffer)
 *               never match; the contract is documented in both sides
 *               of the differential.
 *
 * COALESCE folds to its first operand: (k,v) rows carry no NULLs, the
 * frozen semantics (exec.c ev: SOP_IS_NOT_NULL -> 1) make every
 * IS-NOT-NULL test true, so COALESCE(a,b,...) == a. alpha-query-20: the
 * fold is now bit-identical to ev()/pev() BY CONSTRUCTION — ev() and
 * pev() carry the same SX_FUNC/COALESCE case (previously they returned 0
 * for every SX_FUNC and the old comment's parity claim was false: the
 * moment a COALESCE reached both evaluators the compiled pre-filter and
 * the pev fallback answered differently for the same predicate).
 * SX_FUNC otherwise evaluates to 0 and SX_STR/PARAM/VARIANT to 0 —
 * bit-identical to ev().
 *
 * Emission is single-pass into a local buffer; the arena only receives
 * completed kernels (a mid-tree rejection discards bytes, never
 * half-compiled code). Rip-relative fixups point into a data blob
 * appended after the ret; CASE branch tables hold absolute addresses
 * patched once the arena copy lands. Strict W^X is unchanged.
 * ===================================================================== */

/* ---- frame layout of the expanded kernel (rsp-relative) ---- */
/* value location: register, spill slot, or compile-time constant */
enum { SL_REG = 0, SL_SLOT = 1, SL_CONST = 2 };
typedef struct SxLoc { u8 kind, r; u32 slot; u64 cval; } SxLoc;

/* ---- small emitters for the expanded path ---- */
static void mem_op_sc(Em* e, int reg_field, int base, int idx, i32 disp, int scale){
    u8 mod = disp==0 ? 0 : ((disp>=-128 && disp<=127) ? 1 : 2);
    if (LO3(base)==5 && disp==0) mod = 1;
    e8(e,(u8)((mod<<6) | (LO3(reg_field)<<3) | 4));
    e8(e,(u8)((scale<<6) | (LO3(idx)<<3) | LO3(base)));
    if (mod==1) e8(e,(u8)disp);
    else if (mod==2) e32(e,(u32)disp);
}
static void shl_imm(Em* e, int r, u8 sh){
    e8(e, rex(1,0,0,HI(r))); e8(e,0xC1);
    e8(e,(u8)(0xC0|(4<<3)|LO3(r))); e8(e,sh);
}
static void cmp_r_imm(Em* e, int r, u32 imm){
    e8(e, rex(1,0,0,HI(r))); e8(e,0x81);
    e8(e,(u8)(0xC0|(7<<3)|LO3(r))); e32(e,imm);
}
static void cmp_m32_imm(Em* e, int base, i32 disp, i32 imm){
    e8(e,0x81); mem_op_sc(e, 7, base, 4, disp, 0); e32(e,(u32)imm);
}
static void mov_r32_m(Em* e, int dst, int base, i32 disp){
    e8(e, rex(0,HI(dst),0,HI(base))); e8(e,0x8B);
    mem_op_sc(e, dst, base, 4, disp, 0);
}
static void lea_rsp(Em* e, int dst, i32 disp){
    e8(e, rex(1,HI(dst),0,0)); e8(e,0x8D);
    mem_op_sc(e, dst, 4, 4, disp, 0);
}
static void cmp_memv_r(Em* e, int base, int idx, i32 disp, int scale, int r){
    e8(e, rex(1,HI(r),HI(idx),HI(base))); e8(e,0x39);
    mem_op_sc(e, r, base, idx, disp, scale);
}
/* v2.1 fix: the resolver call must be position-independent with
 * UNLIMITED range: the jit arena (mmap'd) sits gigabytes away from the
 * PIE binary text, so no rel32 encoding can reach the C function — the
 * original lbuf-relative rel32 retargeted into the arena after the
 * copy (section-3 SIGSEGV), and even an arena-patched rel32 overflows
 * (measured: target 0x5763a5700ea0 vs site 0x7f4f6e400079). movabs
 * rax, imm64 + call rax is copy-invariant and range-free; rax is
 * outside pool_x and outside the resolver's argument registers. */
static int call_target(Sx* x, void* fn){
    Em* e = x->e;
    if (x->ncall >= 16) return -1;
    x->ncall++;                     /* count resolvers for stats/debug */
    e8(e, 0x48); e8(e, 0xB8); e64(e, (u64)(uintptr_t)fn);  /* movabs rax */
    e8(e, 0xFF); e8(e, 0xD0);                              /* call rax */
    return 0;
}
/* v2.1 fix: ModRM for [base + idx*8] is mod00 reg100 rm100 = 0x24
 * (SIB follows) — the old emission OR'ed base into the rm field
 * (0x20|base = jmp [base], no index) and emitted the SIB as a stray
 * opcode byte after the jump. The branch table therefore always
 * entered entry 0: every CASE WHEN picked the FIRST block's result
 * (case 1: jit=50 ref=75 — the THEN-20 rows evaluated as 10). */
static void jmp_ind_tbl(Em* e, int base, int idx){
    e8(e,0xFF); e8(e,0x24);
    e8(e,(u8)(0xC0 | (LO3(idx)<<3) | LO3(base)));   /* SIB: ss=11 (x8), idx, base */
}
static void vpcmpeqb(Em* e,int d,int a,int b){ y_nds(e,0,0x74,1,0,1,d,a,b); }
static void vpmovmskb(Em* e,int r32,int y){ y_2(e,0,0xD7,1,0,1,r32,y); }
static void vstore_y(Em* e,int src,int base,int idx,i32 disp){
    int R=!HI(src), X=!HI(idx), B=!HI(base);
    e8(e,0xC4); e8(e,(u8)((R<<7)|(X<<6)|(B<<5)|1));
    e8(e,(u8)(0x78|(1<<2)|2));      /* W=0 vvvv=1111 L=1 pp=F3 */
    e8(e,0x7F);
    mem_op_sc(e, src, base, idx, disp, 0);
}
/* lea dst, [rip+item] — disp32 patched once the data blob lands.
 * alpha-query-21: returns -1 when the fixup table is full — the old
 * overflow arm emitted the lea with displacement 0 AND no patch record
 * (a pointer into the middle of the emitted CODE, not the data blob),
 * the compile still returned A_OK, and the 65th segment/case read its
 * compare bytes from garbage. Legal inputs cross 64 (16 jt + 16 LIKEs
 * x 16 segments); every sibling cap (jf[48], jt[16], ncall[16])
 * rejects loudly — this one now does too, and the callers propagate. */
static int lea_rip_fix(Sx* x, int dst, u32 item){
    Em* e = x->e;
    if (x->nrip >= 64) return -1;   /* before any byte: the half-emitted
                                     * lea would corrupt the local buffer */
    e8(e, rex(1,HI(dst),0,0)); e8(e,0x8D);
    e8(e,(u8)((LO3(dst)<<3)|5));
    x->rip[x->nrip].site = e->len;
    x->rip[x->nrip].item = item;
    x->nrip++;
    e32(e,0);
    return 0;
}
static u32 sx_data_add(Sx* x, const void* bytes, u32 n){
    if (x->ndata + n > SX_DATA_MAX) return 0xFFFFFFFFu;
    u32 off = x->ndata;
    memcpy(x->data + off, bytes, n);
    x->ndata += n;
    return off;
}

/* ---- location helpers ---- */
static int sx_reserve(Sx* x, SxLoc* l){
    if (x->nr < 4){ l->kind = SL_REG; l->r = (u8)pool_x[x->nr++]; return 0; }
    if (x->ns < SX_MAX_SPILL){ l->kind = SL_SLOT; l->slot = (u32)x->ns++; return 0; }
    return -1;
}
static void sx_free(Sx* x, SxLoc l){
    if (l.kind == SL_REG) x->nr--;
    else if (l.kind == SL_SLOT) x->ns--;
}
static void sx_mov_r_loc(Em* e, int r, SxLoc a){
    if (a.kind == SL_REG) mov_rr(e, r, a.r);
    else if (a.kind == SL_SLOT) mov_r_mem(e, r, 4, 4, SX_SPILL_OFF + 8*(i32)a.slot);
    else {
        if ((i64)a.cval >= -2147483648ll && (i64)a.cval <= 2147483647ll)
            mov_r_imm32(e, r, (u32)(i64)a.cval);
        else mov_r_imm64(e, r, a.cval);
    }
}
static void sx_mov_loc_r(Em* e, SxLoc d, int r){
    if (d.kind == SL_REG) mov_rr(e, d.r, r);
    else mov_mem_r(e, 4, 4, SX_SPILL_OFF + 8*(i32)d.slot, r);
}
static void sx_mov_loc_loc(Em* e, SxLoc d, SxLoc s){
    if (d.kind == SL_REG) sx_mov_r_loc(e, d.r, s);
    else { sx_mov_r_loc(e, 0, s); sx_mov_loc_r(e, d, 0); }
}

/* ---- LIKE program ---- */
enum { LSEG_EXACT = 0, LSEG_HEAD, LSEG_SEARCH, LSEG_TAIL };
typedef struct LSeg { u8 b[32]; u8 len; u8 kind; u32 wild, lmask; } LSeg;

static int like_compile(const char* pat, u32 plen, LSeg* segs, int* nseg_out){
    int n = 0;
    u32 wild = 0;
    int cur = 0;                     /* current segment length */
    int any_pct = 0;
    /* pass 1: count */
    for (u32 i = 0; i < plen; i++) if (pat[i]=='%') any_pct = 1;
    if (!any_pct){
        if (plen > 32) return -1;
        segs[0].kind = LSEG_EXACT;
        segs[0].len = (u8)plen;
        memset(segs[0].b, 0, 32);
        wild = 0;
        for (u32 i = 0; i < plen; i++){
            segs[0].b[i] = (u8)(pat[i]=='_' ? 0 : pat[i]);
            if (pat[i]=='_') wild |= 1u << i;
        }
        segs[0].wild = wild;
        /* v2.1.2 net-query-40 (docs/bug-hunt/net-query-40.md): 1u<<32 is
         * UB (C17 6.5.7p3); on this target the shl masked the count to 5
         * bits, produced 1, and lmask wrapped to 0 — the emitted matcher
         * did `and eax,0 / cmp eax,0` and an exactly-32-byte pattern
         * matched EVERY row. Compute the mask in 64-bit. */
        segs[0].lmask = plen ? (u32)((1ull << plen) - 1u) : 0;
        *nseg_out = 1;
        return 0;
    }
    /* split on '%' */
    int idx = 0;                      /* 0=head, ..., last=tail */
    for (u32 i = 0; i <= plen; i++){
        if (i < plen && pat[i] != '%'){
            if (cur >= 32) return -1;
            if (pat[i] == '_'){ wild |= 1u << cur; segs[n].b[cur] = 0; }
            else segs[n].b[cur] = (u8)pat[i];
            cur++;
            continue;
        }
        /* segment boundary: flush segs[n] */
        if (n == 16) return -1;
        segs[n].len = (u8)cur;
        segs[n].wild = wild;
        /* net-query-40: same 1u<<cur UB — a segment flushed at exactly 32
         * bytes (the split path's `cur >= 32` guard rejects the NEXT
         * character, so cur==32 is reachable here) got lmask 0 and matched
         * unconditionally. */
        segs[n].lmask = cur ? (u32)((1ull << cur) - 1u) : 0;
        memset(segs[n].b + cur, 0, (size_t)(32 - cur));
        n++;
        cur = 0;
        wild = 0;
        idx++;
        if (i == plen) break;
    }
    if (n == 0){ *nseg_out = 0; return 0; }   /* pattern all '%' */
    /* classify: segs[0]=HEAD, segs[n-1]=TAIL, middles=SEARCH */
    segs[0].kind = LSEG_HEAD;
    segs[n-1].kind = (n >= 2) ? LSEG_TAIL : LSEG_HEAD;
    for (int s = 1; s < n-1; s++) segs[s].kind = LSEG_SEARCH;
    *nseg_out = n;
    (void)idx;
    return 0;
}

/* masked 32-byte AVX2 compare of the 32 bytes at [rdx] against segment g.
 * rdx = value address; rax = movemask result; *jne_site receives the
 * open not-equal rel32 (the caller decides: fail label or scan-continue).
 * Returns -1 only on data-blob overflow (the half-emitted kernel is
 * discarded by the local-buffer discipline). */
static int emit_seg_cmp(Sx* x, LSeg* g, size_t* jne_site){
    Em* e = x->e;
    u32 item = sx_data_add(x, g->b, 32);
    if (item == 0xFFFFFFFFu) return -1;
    vload(e, 1, 2, 4, 0);                 /* y1 = value bytes at [rdx] */
    if (lea_rip_fix(x, 2, item) != 0) return -1;   /* alpha-query-21 */
    vload(e, 2, 2, 4, 0);                  /* y2 = seg */
    vpcmpeqb(e, 1, 1, 2);
    vpmovmskb(e, 0, 1);                   /* eax = per-byte eq mask */
    if (g->wild){ e8(e,0x0D); e32(e, g->wild); }     /* or eax, wildmask */
    e8(e,0x25); e32(e, g->lmask);                     /* and eax, lenmask */
    e8(e,0x3D); e32(e, g->lmask);                     /* cmp eax, lenmask */
    *jne_site = jcc32(e, CC_NE);
    return 0;
}

/* emit the full matcher: segs[0..ns) over (p, len[, t]); stores 0/1 into
 * dst. jtrunc = open rel32 site of the trunc skip (0 = none). */
static int sx_like_match(Sx* x, LSeg* segs, int ns, int p, int len, int t,
                         SxLoc dst, size_t jtrunc)
{
    Em* em = x->e;
    /* v2.1 fix: the fail-jump budget was 10 with a 12-slot array; the
     * domain is 16 segments x up to 3 fail sites (bound guard +
     * segment mismatch + search exhaust) = 48. The guard runs BEFORE
     * each segment's adds — a post-add check let an entry at njf==22
     * write jf[24] and smash the patch-site locals (section-3 SIGSEGV:
     * mispatched jumps into the arena). */
    size_t jf[48]; int njf = 0;
    for (int s = 0; s < ns; s++){
        LSeg* g = &segs[s];
        size_t jne;
        /* guard BEFORE the adds: a segment contributes up to 3 fail
         * sites. 46 + 3 = 48 (16-segment domain) without overflow. */
        if (njf >= 46) return -1;
        switch (g->kind){
            case LSEG_EXACT:
                if (g->len){
                    cmp_r_imm(em, len, g->len);
                    jf[njf++] = jcc32(em, CC_NE);
                    mov_rr(em, 2, p);
                    if (emit_seg_cmp(x, g, &jne)) return -1;
                    jf[njf++] = jne;
                } else {
                    cmp_r_imm(em, len, 0);
                    jf[njf++] = jcc32(em, CC_NE);
                }
                break;
            case LSEG_HEAD:
                if (!g->len) break;
                cmp_r_imm(em, len, g->len);
                jf[njf++] = jcc32(em, CC_B);
                mov_rr(em, 2, p);
                if (emit_seg_cmp(x, g, &jne)) return -1;
                jf[njf++] = jne;
                add_imm(em, p, g->len);
                op_rm_imm(em, 0x81, 5, len, g->len);   /* len -= seglen */
                break;
            case LSEG_TAIL:
                if (!g->len) break;
                cmp_r_imm(em, len, g->len);
                jf[njf++] = jcc32(em, CC_B);
                mov_rr(em, 2, len);
                op_rm_imm(em, 0x81, 5, 2, g->len);     /* rdx = len - seglen */
                add_rr(em, 2, p);
                if (emit_seg_cmp(x, g, &jne)) return -1;
                jf[njf++] = jne;
                break;
            case LSEG_SEARCH: {
                if (!g->len) break;
                cmp_r_imm(em, len, g->len);
                jf[njf++] = jcc32(em, CC_B);
                /* v2.1 fix: this xor needs REX.R for the REG field too —
                 * the old emission (rex(W,0,0,HI(t))) zeroed rdx|t's low
                 * byte instead of t, so the search offset kept stale
                 * garbage from the previous row, failed its own bound
                 * check, and every %mid% pattern matched nothing (the
                 * '%%a%%' differential: jit=0 vs ref=4; all earlier
                 * %mid% "passes" were 0==0 vacuous). */
                e8(em, rex(1,HI(t),0,HI(t))); e8(em,0x31); modrm_rr(em, t, t); /* xor T,T */
                size_t loop = em->len;
                mov_rr(em, 1, len);
                op_rm_imm(em, 0x81, 5, 1, g->len);     /* rcx = len - seglen */
                cmp_rr(em, t, 1);
                jf[njf++] = jcc32(em, CC_A);
                mov_rr(em, 2, p);
                add_rr(em, 2, t);                       /* rdx = cand bytes */
                if (emit_seg_cmp(x, g, &jne)) return -1;
                /* found: p += T + seglen; len -= T + seglen */
                mov_rr(em, 0, t);
                add_imm(em, 0, g->len);
                add_rr(em, p, 0);
                sub_rr(em, len, 0);
                size_t jnext = jmp32(em);
                /* candidate mismatch: next offset */
                patch(em, jne, em->len);
                e8(em, rex(1,0,0,HI(t))); e8(em,0xFF); e8(em,(u8)(0xC0+LO3(t)));
                size_t back = jmp32(em);
                patch(em, back, loop);
                patch(em, jnext, em->len);
                break;
            }
        }
    }
    /* pass */
    if (dst.kind == SL_REG) mov_r_imm32(em, dst.r, 1);
    else { mov_r_imm32(em, 0, 1); sx_mov_loc_r(em, dst, 0); }
    size_t jpass = jmp32(em);
    size_t fail_off = em->len;
    for (int i = 0; i < njf; i++) patch(em, jf[i], fail_off);
    if (jtrunc) patch(em, jtrunc, fail_off);
    if (dst.kind == SL_REG) mov_r_imm32(em, dst.r, 0);
    else { xor_zero(em, 0); sx_mov_loc_r(em, dst, 0); }
    patch(em, jpass, em->len);
    return 0;
}

static int sx_emit(Sx* x, const ASqlExpr* e, SxLoc* out);

/* compile one SOP_LIKE into the segment program. The accepted shape is
 * narrow BY DESIGN — a bare-column subject (SX_COL: the vfetch resolves
 * cells, and only a bare column's value IS a cell — alpha-query-03),
 * a plain string-literal pattern, no ESCAPE (like_compile has no
 * escape notion; net-query-44/45), AVX2 present. Every other shape
 * rejects loudly with a stat bump and runs interpreted — pev/ev own
 * escaped and computed LIKE semantics outright. */
static int sx_like(Sx* x, const ASqlExpr* e, SxLoc* out){
    Em* em = x->e;
    if (!e->r || e->r->kind != SX_STR || !e->r->str || !x->avx2){
        g_xstat[AJS_REJ_LIKE]++; return -1;
    }
    /* alpha-query-03: a non-bare-column subject REJECTS (the computed-
     * subject class — the five recorded trees). pev/ev is the correct
     * fallback; correct results beat compiled coverage. */
    if (!e->l || e->l->kind != SX_COL){
        g_xstat[AJS_REJ_LIKE]++; return -1;
    }
    /* v2.1.2 (net-query-44/45 family): an ESCAPE'd LIKE must NOT compile.
     * like_compile has no escape notion — it would fold the escape byte
     * as a literal and the kernel would silently disagree with ev(),
     * which honors list[0] (the serial/parallel differential catches
     * exactly this class). Reject: the interpreted pev/ev path owns
     * escaped-LIKE semantics outright (exec.c's ev comment documents the
     * same routing rule for the serial door). */
    if (e->list[0].name && e->list[0].name[0]){
        g_xstat[AJS_REJ_LIKE]++; return -1;
    }    LSeg segs[16]; int ns = 0;
    if (like_compile(e->r->str, e->r->str_len, segs, &ns) != 0){
        g_xstat[AJS_REJ_LIKE]++; return -1;
    }
    int need_t = 0;
    for (int i = 0; i < ns; i++)
        if (segs[i].kind == LSEG_SEARCH && segs[i].len) need_t = 1;

    SxLoc v;
    if (sx_emit(x, e->l, &v) != 0) return -1;

    SxLoc p = {0}, len = {0}, t = {0};
    size_t jtrunc = 0;
    /* alpha-query-03: the vfetch resolves the subject as a CELL — only
     * correct for a bare column's cell. A COMPUTED subject (IN/CASE/
     * comparison/arith result, a constant) was resolved as if it were
     * a bit-63 locator: the fetch answered from garbage and the segment
     * match inverted whole row sets (the five recorded 512-vs-0 trees,
     * ~1.4% of compound shapes). Per the catalog's own suggested fix:
     * the class REJECTS — pev/ev is the correct fallback; the raw-path
     * routing was tried and the extended fuzz found the raw emitter
     * itself still mis-compiles compound LIKE shapes (alpha-query-03b). */
    if (x->vf && e->l && e->l->kind == SX_COL){
        /* save held registers across the C call: r8..r11 are caller-saved */
        for (int i = 0; i < x->nr; i++)
            mov_mem_r(em, 4, 4, SX_SAVE_OFF + 8*i, pool_x[i]);
        mov_r_imm64(em, 7, (u64)(uintptr_t)x->vctx);   /* rdi = ctx */
        sx_mov_r_loc(em, 6, v);                       /* rsi = cell */
        lea_rsp(em, 2, SX_AJV_OFF);                    /* rdx = &AJitV */
        if (call_target(x, (void*)(uintptr_t)x->vf) != 0){
            g_xstat[AJS_REJ_LIKE]++; return -1;
        }
        for (int i = 0; i < x->nr; i++)
            mov_r_mem(em, pool_x[i], 4, 4, SX_SAVE_OFF + 8*i);
        sx_free(x, v);
        /* p/len/t must be REGISTERS: the emitter dereferences their .r
         * directly, and a pool-exhausted spill slot leaves .r garbage
         * (the fuzz-depth hang: t aliased the compare-result register
         * rax and the search loop incremented the mask forever). */
        if (sx_reserve(x, &p) || sx_reserve(x, &len)
            || p.kind != SL_REG || len.kind != SL_REG){
            if (p.kind == SL_SLOT) sx_free(x, p);
            if (len.kind == SL_SLOT) sx_free(x, len);
            g_xstat[AJS_REJ_NOREG]++; return -1;
        }
        mov_r_mem(em, p.r, 4, 4, SX_AJV_OFF);
        mov_r32_m(em, len.r, 4, SX_AJV_OFF + 8);
        cmp_m32_imm(em, 4, SX_AJV_OFF + 16, 0);        /* truncated value */
        jtrunc = jcc32(em, CC_NE);
        g_xstat[AJS_LIKE_VFETCH]++;
    } else {
        /* raw mode: the u64's 8 LE bytes in the zero-padded frame buffer */
        sx_mov_r_loc(em, 0, v);
        mov_mem_r(em, 4, 4, SX_RAW_OFF, 0);
        sx_free(x, v);
        if (sx_reserve(x, &p) || sx_reserve(x, &len)
            || p.kind != SL_REG || len.kind != SL_REG){
            if (p.kind == SL_SLOT) sx_free(x, p);
            if (len.kind == SL_SLOT) sx_free(x, len);
            g_xstat[AJS_REJ_NOREG]++; return -1;
        }
        lea_rsp(em, p.r, SX_RAW_OFF);
        mov_r_imm32(em, len.r, 8);
        g_xstat[AJS_LIKE_RAW]++;
    }
    if (need_t){
        if (sx_reserve(x, &t) != 0 || t.kind != SL_REG){
            if (t.kind == SL_SLOT) sx_free(x, t);
            g_xstat[AJS_REJ_NOREG]++; return -1;
        }
    }
    SxLoc dst;
    if (sx_reserve(x, &dst)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
    if (sx_like_match(x, segs, ns, p.r, len.r, need_t ? t.r : 0, dst, jtrunc) != 0){
        g_xstat[AJS_REJ_LIKE]++; return -1;
    }
    /* internal temps die LIFO while dst stays live for the parent */
    if (need_t) sx_free(x, t);
    sx_free(x, len);
    sx_free(x, p);
    *out = dst;
    g_xstat[AJS_LIKE]++;
    return 0;
}

static int sx_col_is(const ASqlExpr* e, char c){
    return e->kind==SX_COL && e->col && e->col[0]==c && e->col[1]=='\0';
}

static int sx_emit(Sx* x, const ASqlExpr* e, SxLoc* out);

/* ---- IN membership ---- */
static int dict_build(const u64* vals, int n, u64* keys, u64* filled, u32 cap){
    for (u32 i = 0; i < cap; i++){ keys[i] = 0; filled[i] = 0; }
    for (int i = 0; i < n; i++){
        u32 h = (u32)(a_hash_mix64(vals[i]) & (cap - 1));
        while (filled[h] && keys[h] != vals[i]) h = (h + 1) & (cap - 1);
        if (filled[h]) continue;              /* duplicate */
        keys[h] = vals[i];
        filled[h] = 1;
    }
    return 0;
}

/* hash-probe emission: x in rcx; result 0/1 into dst */
static int sx_hash_probe(Sx* x, SxLoc dst, const u64* vals, int n){
    Em* em = x->e;
    u32 cap = 16;
    while (cap < (u32)n * 2u) cap <<= 1;
    u64 tbl[128 * 2];
    if (cap > 128) return -1;
    dict_build(vals, n, tbl, tbl + cap, cap);
    u32 item = sx_data_add(x, tbl, cap * 16);
    if (item == 0xFFFFFFFFu) return -1;
    /* rax = mix64(rcx) & mask ; rdx = table */
    mov_rr(em, 0, 1);
    mov_r_imm64(em, 2, 0x9e3779b97f4a7c15ull); add_rr(em, 0, 2);
    mov_rr(em, 2, 0); shr_imm(em, 0, 30); xor_rr(em, 0, 2);
    mov_r_imm64(em, 2, 0xbf58476d1ce4e5b9ull); imul_rr(em, 0, 2);
    mov_rr(em, 2, 0); shr_imm(em, 0, 27); xor_rr(em, 0, 2);
    mov_r_imm64(em, 2, 0x94d049bb133111ebull); imul_rr(em, 0, 2);
    mov_rr(em, 2, 0); shr_imm(em, 0, 31); xor_rr(em, 0, 2);
    and_imm(em, 0, cap - 1);
    if (lea_rip_fix(x, 2, item) != 0) return -1;   /* alpha-query-21 */
    size_t loop = em->len;
    /* v2.1 fix: gate on filled BEFORE comparing the key. The old order
     * (key cmp first) matched x==0 against any EMPTY slot's zeroed
     * key — one false positive per probe set containing 0 (or-chain
     * n=17: jit=15 ref=14). filled==0 is a definitive miss in open
     * addressing; only a filled slot's key may equal x. */
    e8(em, rex(1, 0, HI(0), HI(2))); e8(em, 0x83);
    mem_op_sc(em, 7, 2, 0, (i32)(cap * 8), 3); e8(em, 0);  /* cmp filled,0 */
    size_t jmiss = jcc32(em, CC_E);
    cmp_memv_r(em, 2, 0, 0, 3, 1);                     /* cmp [rdx+rax*8], rcx */
    size_t jhit = jcc32(em, CC_E);
    add_imm(em, 0, 1);
    and_imm(em, 0, cap - 1);
    size_t back = jmp32(em);
    patch(em, back, loop);
    patch(em, jhit, em->len);
    if (dst.kind == SL_REG) mov_r_imm32(em, dst.r, 1);
    else { mov_r_imm32(em, 0, 1); sx_mov_loc_r(em, dst, 0); }
    size_t jend = jmp32(em);
    patch(em, jmiss, em->len);
    if (dst.kind == SL_REG) mov_r_imm32(em, dst.r, 0);
    else { xor_zero(em, 0); sx_mov_loc_r(em, dst, 0); }
    patch(em, jend, em->len);
    return 0;
}

/* structural equality for OR-fold lhs matching */
static int eq_tree(const ASqlExpr* a, const ASqlExpr* b){
    if (!a || !b || a->kind != b->kind) return 0;
    switch (a->kind){
        case SX_NUM: return a->num == b->num;
        case SX_COL: return a->col && b->col && strcmp(a->col, b->col) == 0;
        case SX_STR: return a->str_len == b->str_len && a->str && b->str &&
                            memcmp(a->str, b->str, a->str_len) == 0;
        case SX_UNOP: return a->op == b->op && eq_tree(a->l, b->l);
        case SX_BINOP: return a->op == b->op && eq_tree(a->l, b->l) &&
                               eq_tree(a->r, b->r);
        default: return 0;
    }
}

/* collect `lhs == const` terms of a pure OR chain; 1 when whole tree folds */
static int or_collect(const ASqlExpr* e, const ASqlExpr** lhs, u64* vals,
                      int cap, int* n){
    if (e->kind == SX_BINOP && e->op == SOP_OR){
        if (!or_collect(e->l, lhs, vals, cap, n)) return 0;
        return or_collect(e->r, lhs, vals, cap, n);
    }
    if (e->kind == SX_BINOP && e->op == SOP_EQ &&
        e->r && e->r->kind == SX_NUM && *n < cap){
        if (*n == 0) *lhs = e->l;
        else if (!eq_tree(*lhs, e->l)) return 0;
        vals[(*n)++] = e->r->num;
        return 1;
    }
    return 0;
}

/* SOP_IN with the parser's all-numeric list: <=16 values -> bitmap test */
static int sx_in(Sx* x, const ASqlExpr* e, SxLoc* out){
    Em* em = x->e;
    SxLoc v;
    if (sx_emit(x, e->l, &v) != 0) return -1;
    u64 vals[16]; u32 n = 0;
    for (u32 i = 0; i < 16 && e->list[i].name; i++)
        vals[n++] = strtoull(e->list[i].name, NULL, 10);
    if (n == 0){ g_xstat[AJS_REJ_SHAPE]++; sx_free(x, v); return -1; }
    if (v.kind == SL_CONST){
        u64 hit = 0;
        for (u32 i = 0; i < n; i++) if (v.cval == vals[i]) hit = 1;
        sx_free(x, v);
        out->kind = SL_CONST; out->cval = hit;
        return 0;
    }
    sx_mov_r_loc(em, 1, v);                 /* rcx = x */
    sx_free(x, v);                          /* prefix: free before d */
    SxLoc d;
    if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
    xor_zero(em, 0);                        /* rax = bitmap */
    for (u32 i = 0; i < n; i++){
        if (vals[i] <= 0x7FFFFFFFull) cmp_r_imm(em, 1, (u32)vals[i]);
        else { mov_r_imm64(em, 2, vals[i]); cmp_rr(em, 1, 2); }
        setcc_r(em, CC_E, 2);
        movzx_r8(em, 2, 2);
        shl_imm(em, 2, (u8)i);
        or_rr(em, 0, 2);
    }
    test_rr(em, 0, 0);
    setcc_r(em, CC_NE, 1);
    movzx_r8(em, 0, 1);
    sx_mov_loc_r(em, d, 0);
    g_xstat[AJS_IN_BM]++;
    *out = d;
    return 0;
}

/* long OR chains of `x == const` (>16 terms) fold to a hash probe */
static int sx_or_fold(Sx* x, const ASqlExpr* e, SxLoc* out){
    Em* em = x->e;
    const ASqlExpr* lhs = NULL;
    u64 vals[64]; int n = 0;
    if (!or_collect(e, &lhs, vals, 64, &n)) return -1;
    if (n <= 16) return -1;                 /* short chain: plain OR */
    SxLoc v;
    if (sx_emit(x, lhs, &v) != 0) return -1;
    if (v.kind == SL_CONST){
        u64 hit = 0;
        for (int i = 0; i < n; i++) if (v.cval == vals[i]) hit = 1;
        sx_free(x, v);
        out->kind = SL_CONST; out->cval = hit;
        return 0;
    }
    sx_mov_r_loc(em, 1, v);
    sx_free(x, v);                          /* prefix: free before d */
    SxLoc d;
    if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
    if (sx_hash_probe(x, d, vals, n) != 0){
        g_xstat[AJS_REJ_NOREG]++; sx_free(x, d); return -1;
    }
    g_xstat[AJS_IN_HASH]++;
    *out = d;
    return 0;
}

/* ---- CASE: one-hot condition bitmap -> bsf -> branch table ---- */
static int sx_case(Sx* x, const ASqlExpr* e, SxLoc* out){
    Em* em = x->e;
    int odd = e->nargs & 1;
    int ncond = odd ? (e->nargs - 1) / 2 : e->nargs / 2;
    const ASqlExpr* els = odd ? e->args[e->nargs - 1] : NULL;
    if (ncond < 1 || ncond > 4 || x->njt >= 16){
        g_xstat[AJS_REJ_SHAPE]++; return -1;
    }
    SxLoc d;
    if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
    /* v2.1 fix: the one-hot bitmap held rax — but the condition subtrees
     * clobber rax as scratch (SX_COL k's band subtraction loads the
     * band into rax), so after the first condition the "bitmap" was
     * band|garbage: bsf picked a constant wrong branch and the
     * indirect jump ran past the table (case 1: the THEN-20 rows
     * vanished — jit=50 ref=75; shape 0 passed vacuously, both
     * branches > 0). The bitmap holds a POOL register, which no
     * sub-emission touches (they only borrow via sx_reserve). */
    SxLoc bm;
    {
        int brc = sx_reserve(x, &bm);
        if (brc != 0 || bm.kind != SL_REG){
            /* the bitmap must be a register — it is the or/shift target
             * across the condition loop. A spill slot (pool exhausted)
             * rejects; conditions may still spill independently. */
            if (brc == 0) sx_free(x, bm);
            sx_free(x, d); g_xstat[AJS_REJ_NOREG]++; return -1;
        }
    }
    xor_zero(em, bm.r);                     /* bitmap */
    for (int i = 0; i < ncond; i++){
        SxLoc c;
        if (sx_emit(x, e->args[2*i], &c) != 0){ sx_free(x, bm); sx_free(x, d); return -1; }
        sx_mov_r_loc(em, 2, c);              /* rdx = cond value */
        sx_free(x, c);
        test_rr(em, 2, 2);
        setcc_r(em, CC_NE, 1);
        movzx_r8(em, 1, 1);
        shl_imm(em, 1, (u8)i);
        or_rr(em, bm.r, 1);
    }
    test_rr(em, bm.r, bm.r);
    size_t jelse = jcc32(em, CC_E);
    /* bsf rax, bm */
    e8(em, rex(1, HI(0), 0, HI(bm.r))); e8(em, 0x0F); e8(em, 0xBC);
    modrm_rr(em, 0, bm.r);
    u32 item;
    /* allocate (ncond+1) absolute table entries */
    u8 zeros[40];
    memset(zeros, 0, sizeof zeros);
    item = sx_data_add(x, zeros, (u32)(ncond + 1) * 8);
    if (item == 0xFFFFFFFFu){ sx_free(x, bm); sx_free(x, d); g_xstat[AJS_REJ_SHAPE]++; return -1; }
    if (lea_rip_fix(x, 2, item) != 0){    /* alpha-query-21 */
        sx_free(x, bm); sx_free(x, d);
        g_xstat[AJS_REJ_SHAPE]++; return -1;
    }
    jmp_ind_tbl(em, 2, 0);                  /* jmp [rdx + rax*8] */
    sx_free(x, bm);                         /* the result blocks reuse the slot */
    int rec = x->njt++;
    x->jt[rec].item = item;
    x->jt[rec].n = (u32)ncond + 1;
    size_t jends[5];
    for (int i = 0; i < ncond; i++){
        x->jt[rec].offs[i] = (u32)em->len;
        SxLoc t;
        if (sx_emit(x, e->args[2*i + 1], &t) != 0){ sx_free(x, d); return -1; }
        sx_mov_loc_loc(em, d, t);
        sx_free(x, t);
        jends[i] = jmp32(em);
    }
    x->jt[rec].offs[ncond] = (u32)em->len;   /* ELSE block */
    patch(em, jelse, em->len);
    if (els){
        SxLoc t;
        if (sx_emit(x, els, &t) != 0){ sx_free(x, d); return -1; }
        sx_mov_loc_loc(em, d, t);
        sx_free(x, t);
    } else {
        if (d.kind == SL_REG) mov_r_imm32(em, d.r, 0);
        else { xor_zero(em, 0); sx_mov_loc_r(em, d, 0); }
    }
    for (int i = 0; i < ncond; i++) patch(em, jends[i], em->len);
    g_xstat[AJS_CASE]++;
    *out = d;
    return 0;
}

/* ---- the recursive emitter ---- */
static int sx_emit(Sx* x, const ASqlExpr* e, SxLoc* out){
    Em* em = x->e;
    if (!e || em->len > SX_CODE_BUDGET) return -1;
    switch (e->kind){
        case SX_NUM:
            out->kind = SL_CONST; out->cval = e->num; return 0;
        case SX_STR:
        case SX_PARAM:
        case SX_VARIANT_PATH:
            out->kind = SL_CONST; out->cval = 0; return 0;   /* ev parity */
        case SX_FUNC:
            if (e->col && e->nargs >= 1 &&
                e->col[0]=='c' && strcmp(e->col, "coalesce") == 0){
                g_xstat[AJS_COALESCE]++;
                return sx_emit(x, e->args[0], out);
            }
            out->kind = SL_CONST; out->cval = 0; return 0;   /* ev parity */
        case SX_COL: {
            int isk = sx_col_is(e, 'k'), isv = sx_col_is(e, 'v');
            if (!isk && !isv){ g_xstat[AJS_REJ_SHAPE]++; return -1; }
            SxLoc l;
            if (sx_reserve(x, &l)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
            int base = isk ? x->kb : x->vb;
            if (l.kind == SL_REG){
                mov_r_mem(em, l.r, base, x->rowidx, 0);
                if (isk && x->band){
                    mov_r_imm64(em, 0, x->band);
                    sub_rr(em, l.r, 0);
                }
            } else {
                mov_r_mem(em, 0, base, x->rowidx, 0);
                if (isk && x->band){
                    mov_r_imm64(em, 2, x->band);
                    sub_rr(em, 0, 2);
                }
                mov_mem_r(em, 4, 4, SX_SPILL_OFF + 8*(i32)l.slot, 0);
            }
            *out = l;
            return 0;
        }
        case SX_UNOP: {
            if (e->op == SOP_IS_NULL){ out->kind = SL_CONST; out->cval = 0; return 0; }
            if (e->op == SOP_IS_NOT_NULL){ out->kind = SL_CONST; out->cval = 1; return 0; }
            SxLoc a;
            if (sx_emit(x, e->l, &a) != 0) return -1;
            if (e->op == SOP_NOT){
                if (a.kind == SL_CONST){
                    out->kind = SL_CONST; out->cval = a.cval ? 0 : 1; return 0;
                }
                sx_mov_r_loc(em, 0, a);   /* value into scratch first */
                sx_free(x, a);             /* prefix: free before reserving d */
                SxLoc d;
                if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
                test_rr(em, 0, 0);
                setcc_r(em, CC_E, 1);
                movzx_r8(em, 0, 1);
                sx_mov_loc_r(em, d, 0);
                *out = d;
                return 0;
            }
            if (e->op == SOP_SUB){                 /* 0 - a */
                if (a.kind == SL_CONST){
                    out->kind = SL_CONST; out->cval = (u64)0 - a.cval; return 0;
                }
                sx_mov_r_loc(em, 0, a);   /* value into scratch first */
                sx_free(x, a);             /* prefix: free before reserving d */
                SxLoc d;
                if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
                neg_r(em, 0);
                sx_mov_loc_r(em, d, 0);
                /* v2.1.2 net-query-39 (docs/bug-hunt/net-query-39.md):
                 * this second sx_free(x, a) double-decremented the pool
                 * counters (a was already released above) — nr/ns went
                 * negative, the next sx_reserve read pool_x[-1] and baked
                 * adjacent rodata into VEX/REX bytes, and spill slots
                 * aliased live values. The SOP_NOT branch directly above
                 * is the correct free-once pattern. */
                *out = d;
                return 0;
            }
            g_xstat[AJS_REJ_SHAPE]++;
            return -1;
        }
        case SX_CASE:
            return sx_case(x, e, out);
        case SX_BINOP: {
            if (e->op == SOP_AND || e->op == SOP_OR){
                /* alpha-query-03b: a LIKE as the LEFT operand of OR
                 * mis-compiles — the minimization: (v LIKE 'p') OR
                 * (v BETWEEN a AND b) answers 300 where the correct
                 * union is 278 (the isolated parts both correct; the
                 * same OR with a simple >= right side correct). The
                 * class REJECTS until the emitter forensic lands. */
                if (e->op == SOP_OR && e->l && e->l->kind == SX_BINOP &&
                    e->l->op == SOP_LIKE){
                    g_xstat[AJS_REJ_LIKE]++; return -1;
                }
                if (e->op == SOP_OR && sx_or_fold(x, e, out) == 0) return 0;
                SxLoc a, b;
                if (sx_emit(x, e->l, &a) != 0) return -1;
                if (sx_emit(x, e->r, &b) != 0){ sx_free(x, a); return -1; }
                if (a.kind == SL_CONST && b.kind == SL_CONST){
                    u64 va = a.cval ? 1 : 0, vb = b.cval ? 1 : 0;
                    out->kind = SL_CONST;
                    out->cval = (e->op == SOP_AND) ? (u64)(va && vb)
                                                   : (u64)(va || vb);
                    return 0;
                }
                sx_mov_r_loc(em, 0, a);
                sx_mov_r_loc(em, 1, b);
                sx_free(x, b); sx_free(x, a);   /* prefix: frees before d */
                SxLoc d;
                if (sx_reserve(x, &d)){
                    g_xstat[AJS_REJ_NOREG]++;
                    return -1;
                }
                test_rr(em, 0, 0);
                setcc_r(em, CC_NE, 0);
                movzx_r8(em, 0, 0);
                test_rr(em, 1, 1);
                setcc_r(em, CC_NE, 1);
                movzx_r8(em, 1, 1);
                if (e->op == SOP_AND) and_rr(em, 0, 1); else or_rr(em, 0, 1);
                sx_mov_loc_r(em, d, 0);
                *out = d;
                return 0;
            }
            if (e->op == SOP_IN) return sx_in(x, e, out);
            if (e->op == SOP_LIKE) return sx_like(x, e, out);
            if (e->op == SOP_COSINE || e->op == SOP_L2 || e->op == SOP_DOT){
                out->kind = SL_CONST; out->cval = 0; return 0;   /* ev parity */
            }
            /* comparisons and arithmetic */
            SxLoc a, b;
            if (sx_emit(x, e->l, &a) != 0) return -1;
            if (sx_emit(x, e->r, &b) != 0){ sx_free(x, a); return -1; }
            if (a.kind == SL_CONST && b.kind == SL_CONST){
                u64 va = a.cval, vb = b.cval, r = 0;
                switch (e->op){
                    case SOP_EQ: r = va == vb; break;
                    case SOP_NE: r = va != vb; break;
                    case SOP_LT: r = va <  vb; break;
                    case SOP_LE: r = va <= vb; break;
                    case SOP_GT: r = va >  vb; break;
                    case SOP_GE: r = va >= vb; break;
                    case SOP_ADD: r = va + vb; break;
                    case SOP_SUB: r = va - vb; break;
                    case SOP_MUL: r = va * vb; break;
                    case SOP_DIV: r = vb ? va / vb : 0; break;
                    case SOP_MOD: r = vb ? va % vb : 0; break;
                    default: g_xstat[AJS_REJ_SHAPE]++; return -1;
                }
                out->kind = SL_CONST; out->cval = r;
                return 0;
            }
            SxLoc d;
            sx_mov_r_loc(em, 0, a);
            sx_mov_r_loc(em, 1, b);
            /* v2.1 fix: free the operands BEFORE reserving the result.
             * The pool is a prefix-stack: reserving d while a/b are
             * still held, then freeing a/b, left the returned result at
             * slot N+1 with the counter at N — the next sibling subtree
             * reserved the LIVE result's register and clobbered it
             * ((k%9)/(v%3): the divisor subtree reloaded v into the
             * register holding k%9; every right-deep expression
             * mis-evaluated). Operands live in the rax/rcx scratch
             * across the frees; the prefix invariant holds from here
             * on. */
            sx_free(x, b);
            sx_free(x, a);
            if (sx_reserve(x, &d)){
                g_xstat[AJS_REJ_NOREG]++;
                return -1;
            }
            if (e->op >= SOP_EQ && e->op <= SOP_GE){
                static const u8 scc[6] = { CC_E, CC_NE, CC_B, CC_BE, CC_A, CC_AE };
                cmp_rr(em, 0, 1);
                setcc_r(em, scc[e->op - SOP_EQ], 1);
                movzx_r8(em, 0, 1);
            } else if (e->op == SOP_ADD){ add_rr(em, 0, 1); }
            else if (e->op == SOP_SUB){ sub_rr(em, 0, 1); }
            else if (e->op == SOP_MUL){ imul_rr(em, 0, 1); }
            else if (e->op == SOP_DIV || e->op == SOP_MOD){
                xor_zero(em, 2);
                test_rr(em, 1, 1);
                size_t jz = jcc8(em, CC_E);
                e8(em, rex(1,0,0,0)); e8(em,0xF7); e8(em,0xF1);  /* div rcx */
                if (e->op == SOP_MOD) mov_rr(em, 0, 2);
                size_t jend = jmp8(em);
                patch8(em, jz, em->len);
                xor_zero(em, 0);
                patch8(em, jend, em->len);
            } else {
                g_xstat[AJS_REJ_SHAPE]++;
                sx_free(x, d);
                return -1;
            }
            sx_mov_loc_r(em, d, 0);
            *out = d;
            return 0;
        }
    }
    return -1;
}

/* pre-scan: does any LIKE run without a resolver (raw buffer zeroing)? */
static void sx_scan_like(const ASqlExpr* e, AJitVFetchFn vf, int* raw, int* any)
{
    if (!e) return;
    if (e->kind == SX_BINOP && e->op == SOP_LIKE){
        (*any)++;
        if (!vf) (*raw)++;
        return;
    }
    sx_scan_like(e->l, vf, raw, any);
    sx_scan_like(e->r, vf, raw, any);
    for (u8 i = 0; i < e->nargs && e->args[i]; i++)
        sx_scan_like(e->args[i], vf, raw, any);
}

/* ---- expanded kernel assembly (local buffer; arena on success only) ---- */
static int emit_xkernel(Em* e, Sx* x, const ASqlExpr* w, u64 band,
                        void* vctx, AJitVFetchFn vf)
{
    memset(x, 0, sizeof *x);
    x->e = e; x->band = band; x->vctx = vctx; x->vf = vf;
    x->rowidx = 15; x->kb = 3; x->vb = 12;
    x->avx2 = a_jit_has_avx2();
    int nraw = 0, nlike = 0;
    sx_scan_like(w, vf, &nraw, &nlike);

    AQuery q;
    memset(&q, 0, sizeof q);
    q.star = 1;

    emit_prologue(e, SX_FRAMESZ);
    emit_zero_accs(e);
    if (nraw){
        vpxor(e, 0, 0, 0);
        vstore_y(e, 0, 4, 4, SX_RAW_OFF);
        vstore_y(e, 0, 4, 4, SX_RAW_OFF + 32);
    }
    size_t loop_top = e->len;
    cmp_rr(e, 15, 13);
    size_t j_done = jcc32(e, CC_AE);
    if (w){
        SxLoc root;
        if (sx_emit(x, w, &root) != 0) return A_ERR_BUSY;
        if (root.kind == SL_REG) test_rr(e, root.r, root.r);
        else { sx_mov_r_loc(e, 0, root); test_rr(e, 0, 0); }
        size_t j_next = jcc32(e, CC_E);
        sx_free(x, root);
        emit_agg_block(e, &q, 15, 3, 12);
        patch(e, j_next, e->len);
    } else {
        emit_agg_block(e, &q, 15, 3, 12);
    }
    e8(e, rex(1,0,0,1)); e8(e,0xFF); e8(e,0xC7);       /* inc r15 */
    size_t back = jmp32(e);
    patch(e, back, loop_top);
    patch(e, j_done, e->len);
    emit_store_out(e, &q);
    emit_epilogue(e, SX_FRAMESZ);

    if (x->ndata){
        x->data_base = (u32)e->len;
        if (e->len + x->ndata > 49152) return A_ERR_BUSY;
        memcpy(e->p + e->len, x->data, x->ndata);
        e->len += x->ndata;
        for (int i = 0; i < x->nrip; i++){
            i32 rel = (i32)((i64)(x->data_base + x->rip[i].item) -
                            (i64)(x->rip[i].site + 4));
            memcpy(e->p + x->rip[i].site, &rel, 4);
        }
    }
    return A_OK;
}

int a_jit_compile_sql(AJit* j, const ASqlExpr* where, u64 band, void* vctx,
                      AJitVFetchFn vf, AJitMode mode, AJitFn* out)
{
    (void)mode;                     /* expanded kernels are scalar-row,
                                     * SIMD inner (documented above) */
    g_xstat[AJS_ATTEMPTS]++;
    if (!j || !out) return A_ERR_IO;
    if (j->used + 49152 > JIT_CAP){ g_xstat[AJS_REJECTED]++; return A_ERR_BUSY; }
    if (jit_unseal(j) != A_OK) return A_ERR_IO;
    u8* lbuf = (u8*)malloc(49152);
    if (!lbuf){ jit_seal(j); return A_ERR_NOMEM; }
    Em le = { lbuf, 0 };
    Sx x;
    int rc = emit_xkernel(&le, &x, where, band, vctx, vf);
    if (rc == A_OK){
        /* item 12: emission goes through the WRITABLE view; entries and
         * the jump-table addresses live in the EXECUTABLE view (one
         * memfd, two mappings — or the same address in the flip mode) */
        u8* wdst = j->wmap + j->used;
        u8* xdst = j->arena + j->used;
        memcpy(wdst, lbuf, le.len);
        for (int p = 0; p < x.njt; p++){
            for (u32 i = 0; i < x.jt[p].n; i++){
                u64 addr = (u64)(uintptr_t)(xdst + x.jt[p].offs[i]);
                memcpy(wdst + x.data_base + x.jt[p].item +
                       8*(size_t)i, &addr, 8);
            }
        }
        out->entry = j->arena + j->used;
        out->code_bytes = le.len;
        out->emitted = AJIT_SCALAR;
        j->used += (le.len + 63) & ~(size_t)63;
        g_xstat[AJS_COMPILED]++;
    } else {
        g_xstat[AJS_REJECTED]++;
    }
    free(lbuf);
    jit_seal(j);
    return rc;
}
#else
/* ARM64: the expanded SQL front door (LIKE/IN/CASE lowering) is x86-only
 * in this wave's scope; reject and let the interpreter own the query.
 * Callers already treat a compile refusal as the fallback (exec.c's
 * scan path, parallel.c's fold) — the contract is unchanged. */
int a_jit_compile_sql(AJit* j, const ASqlExpr* where, u64 band, void* vctx,
                      AJitVFetchFn vf, AJitMode mode, AJitFn* out)
{
    (void)j; (void)where; (void)band; (void)vctx; (void)vf; (void)mode;
    if (!out) return A_ERR_IO;
    return A_ERR_BUSY;
}
#endif

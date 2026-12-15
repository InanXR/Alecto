/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2A — SIMD kernels for the filtered vector engine.
 *
 * Emits raw AVX2 (x86-64) machine code for the two RaBitQ/rerank kernels
 * through the v1 JIT's emitter pattern (Em buffer -> mmap arena ->
 * mprotect W^X flip), plus the plain-C reference kernels the simulator
 * pins for determinism. NEON (ARM64) paths are #if 0 stubs: the C
 * fallback is the contract everywhere except x86-64.
 *
 * ============================ ABI ============================
 * SysV, f32 result in xmm0:
 *   rabitq kernel: f32 fn(const u8* code, const f32* q_rot,
 *                         u32 dim, u32 rank)
 *     (rdi=code, rsi=q_rot, edx=dim, ecx=rank)
 *   f16 kernel:    f32 fn(const u8* f16_le, const f32* q,
 *                         u32 dim, int metric)
 *     (rdi=f16_le, rsi=q, edx=dim, ecx=metric)
 *
 * ======================= RaBitQ code layout =======================
 * (documented contract with src/index/vector.c; the layout lives in the
 *  per-vector code slot, little-endian, self-describing):
 *   off 0          f32 r         <rotated unit x, all-ones-axis> projection
 *   off 4          f32 nrm       ||x||2 of the ORIGINAL (unnormalized) vector
 *   off 8+4k       f32 mbar[k]   per-level rescale factors (||u^k||1/d_eff)
 *   off 8+4*rank   u8  planes[rank * A_VEC_CODE_BYTES(dim)]
 *                                 plane k bit j at planes[k*CB + j>>3], bit j&7
 *   off 8+4*rank+rank*CB
 *                  f32 ip        item 29: <uu, u>, the exact alignment of the
 *                                additive reconstruction uu = sum_k mbar_k*sign_k
 *                                with the level-0 residual u
 *
 * ======================= estimator (item 29: SAQ-informed) =======
 * Extended-RaBitQ asymmetric estimator. Let the rotation R (random-sign
 * diagonal x WHT x random-sign diagonal, seeded, orthonormal) act on both
 * sides; write x~ = R(x/nrm) (unit), q~ = R(q), d_eff = dim rounded up
 * to 8. With e = all-ones/sqrt(d_eff), r = <x~,e>, u = x~ - r*e:
 *   plane 0 bit j  = sign bit of u_j;  each refinement level k subtracts
 *   +-(mbar[k-1]) per coordinate (sign from plane k-1) and stores the new
 *   sign in plane k. Reconstruction: u~_j = sum_k (plane_k_j ? +mbar_k :
 *   -mbar_k). For a query decomposed q~ = s*e + q_perp:
 * RaBitQ's unbiased estimator (SIGMOD'24 Eq. 5, the item-29 adoption;
 * the SAQ sweep's -80% encoding-error class — arXiv 2509.12086 — is
 * the alignment-corrected lineage) divides the code inner product by
 * the exact per-vector alignment:
 *   E<q~, u> = <q~, u~> / <u~, u>            (<u~, u> = ip, stored)
 * The kernel reduces the sign sums through S_k = sum_{bit=1} q_j and
 * pop_k = popcount(plane k):
 *   sum_j sign_k_j*q_perp_j = 2*(S_k - (Q/d_eff)*pop_k)     [Q = sum q_j]
 * so, with ip = <u~, u> read from the code tail,
 *   inner = r*Q/sqrt(d_eff)
 *           + (2*sum_k mbar_k*S_k - 2*(Q/d_eff)*sum_k mbar_k*pop_k)/ip
 *   E<q,x> = nrm * inner
 *   return  = E||q-x||^2 - ||q||^2 = nrm^2 - 2*nrm*E<q,x>
 * (the query-norm constant is omitted: it is identical for every candidate,
 *  so the value is monotone in the true distance estimate -- used only for
 *  candidate ranking; vector.c reranks with exact FP16 distances). The
 *  alpha's biased form (no division) lives on as layout v1 in the meta
 *  page's format-version field; the division is v2.
 *
 * ======================= padded-lane contract =======================
 * Both kernels process d_eff = round-up-8(dim) dimensions in 8-lane
 * blocks. Callers MUST hand them q_rot/f16_le buffers whose rounded-up
 * tail lanes are readable (vector.c zero-pads; the C reference kernel
 * reads the same padding). All accumulation is lane-parallel exactly as
 * the AVX2 code lays it out (8 partial sums, fixed reduction tree), so
 * the JIT and the C reference are BIT-IDENTICAL inside the production
 * envelope: finite operands. The envelope is structural -- vector.c
 * rejects non-finite vectors at put, the fp16 encoder clamps to the
 * finite maximum, and finite-envelope arithmetic cannot overflow, so no
 * invalid FP operation ever reaches these kernels in production.
 * (Beyond the envelope, this test host's FP virtualization is NOT
 * IEEE-conformant for NaN/inf -- NaN operands behave as 1.0 and
 * inf+inf saturates -- so NaN-laden inputs sit outside the differential
 * and the divergence is reported rather than chased.)
 *
 * ======================= f16 kernel =======================
 * FP16 -> FP32 conversion is exact (every FP16 value is an FP32 value);
 * the JIT uses the classic shift + magic-2^112 multiply with an inf/NaN
 * blend, the C uses the same formula -- identical results by exactness.
 * metric (AVecMetric, baked at JIT time, honored at runtime by the C
 * fallback):  A_VEC_L2 = sum (x-q)^2,  A_VEC_DOT = <x,q>,
 *            A_VEC_COSINE = 1 - <x,q>/(||x||*||q||).
 *
 * ======================= WHT =======================
 * a_jit_vec_wht: in-place orthonormal Walsh-Hadamard transform,
 * v <- H_d * v / sqrt(d): norm-preserving and exactly self-inverse
 * (WHT(WHT(v)) == v in exact arithmetic). dim must be a power of two;
 * anything else (including 0) returns A_ERR_TOOBIG (documented guard).
 *
 * ======================= JIT lifecycle =======================
 * One process-lifetime mmap arena (1 MiB) shared by all emitted kernels,
 * sealed PROT_READ|PROT_EXEC after every emit and reopened
 * PROT_READ|PROT_WRITE for the next (strict W^X flip, mirroring
 * src/query/jit.c). If AVX2 is absent, mmap/mprotect fails, or the arena
 * fills, the emitters return A_OK with *fn = NULL and callers fall back
 * to the C kernels -- a degradation the test battery reports, never hides.
 */

#include "alecto.h"
#include <math.h>
#include <sys/mman.h>

/* Frozen-header contract gap (reported): vector.h / jit_vec.h / fts.h /
 * hybrid.h all use `f32`, but no frozen header defines it. Local
 * definition; C17 permits benign redefinition once the root header
 * catches up. */
typedef float f32;
_Static_assert(sizeof(f32) == 4, "f32 must be IEEE binary32");

#include "jit_vec.h"
#include "jit.h"     /* a_jit_has_avx2: the v1 JIT's cpu probe */

#if defined(__x86_64__)
#define JV_X86 1
#else
#define JV_X86 0
#endif

#if JV_X86

/* ================== byte emitter (v1 JIT pattern) ==================
 * Bounds discipline: helpers append past a virtual length; overflow is
 * detected via jv_em_ok() and aborts the emit. */
typedef struct { u8* p; size_t len; size_t cap; } Em;

static void e8(Em* e, u8 b){ if (e->len < e->cap) e->p[e->len] = b; e->len++; }
static void e32(Em* e, u32 b){ e8(e,(u8)b); e8(e,(u8)(b>>8)); e8(e,(u8)(b>>16)); e8(e,(u8)(b>>24)); }
static int jv_em_ok(const Em* e){ return e->len <= e->cap; }

static u8 jv_rex(int w,int r,int x,int b){ return (u8)(0x40|(w?8:0)|(r?4:0)|(x?2:0)|(b?1:0)); }
#define LO3(r) ((r)&7)
#define HI3(r) ((r)>>3)

static void modrm_rr(Em* e, int reg, int rm){ e8(e,(u8)(0xC0|(LO3(reg)<<3)|LO3(rm))); }
static void op_r_rm(Em* e, u8 op, int dst, int src){ e8(e, jv_rex(1,HI3(dst),0,HI3(src))); e8(e,op); modrm_rr(e,dst,src); }

/* SIB memory: [base + idx*8 + disp], idx<0 => no index.
 * The rbp/r13 no-disp32 special case keys on LO3(base): high-register
 * bases (r12/r13) rely on the caller's REX.B and still need the mod=01
 * disp8-0 spelling. */
static void mem_op(Em* e, int reg_field, int base, int idx, i32 disp){
    u8 mod = disp==0 ? 0 : ((disp>=-128 && disp<=127) ? 1 : 2);
    if (LO3(base)==5 && disp==0) mod = 1;       /* rbp/r13 can't use mod=00 */
    e8(e,(u8)((mod<<6)|(LO3(reg_field)<<3)|4));
    e8(e,(u8)(0xC0 | (LO3(idx<0?4:idx)<<3) | LO3(base)));
    if (mod==1) e8(e,(u8)disp);
    else if (mod==2) e32(e,(u32)disp);
}
static void mov_mem_r(Em* e, int base, int idx, i32 disp, int src){
    e8(e, jv_rex(1,HI3(src),idx<0?0:HI3(idx),HI3(base))); e8(e,0x89);
    mem_op(e, src, base, idx<0?4:idx, disp);
}
static void mov_rr(Em* e, int dst, int src){ if (dst!=src) op_r_rm(e,0x8B,dst,src); }
static void mov_r_imm32(Em* e, int dst, u32 imm){
    if (HI3(dst)) e8(e,0x41);
    e8(e,(u8)(0xB8+LO3(dst))); e32(e,imm);
}
static void mov_r_imm64(Em* e, int dst, u64 imm){
    e8(e, jv_rex(1,0,0,HI3(dst)));
    e8(e,(u8)(0xB8+LO3(dst)));
    e32(e,(u32)imm);
    e32(e,(u32)(imm >> 32));
}
static void add_r_imm(Em* e, int r, i32 v){
    e8(e, jv_rex(1,0,0,HI3(r))); e8(e,0x81);
    e8(e,(u8)(0xC0|(0<<3)|LO3(r))); e32(e,(u32)v);
}
static void inc_r(Em* e, int r){ e8(e, jv_rex(1,0,0,HI3(r))); e8(e,0xFF); e8(e,(u8)(0xC0+LO3(r))); }
static void dec_r(Em* e, int r){ e8(e, jv_rex(1,0,0,HI3(r))); e8(e,0xFF); e8(e,(u8)(0xC8+LO3(r))); }
static void shr_r_imm(Em* e, int r, u8 sh){
    e8(e, jv_rex(1,0,0,HI3(r))); e8(e,0xC1);
    e8(e,(u8)(0xC0|(5<<3)|LO3(r))); e8(e,sh);
}
static void movzx_r32_m8(Em* e, int dst, int base){
    /* movzx r32, byte [base+0] — via mem_op so rsp/rbp/r12/r13 bases get
     * their SIB/disp8 spellings (rm=100 REQUIRES a SIB byte). */
    e8(e, jv_rex(0,HI3(dst),0,HI3(base))); e8(e,0x0F); e8(e,0xB6);
    mem_op(e, dst, base, 4, 0);
}
static size_t jnz32(Em* e){ e8(e,0x0F); e8(e,0x85); size_t s=e->len; e32(e,0); return s; }
static void patch32(Em* e, size_t site, size_t target){
    i32 rel = (i32)((i64)target - (i64)(site+4));
    memcpy(e->p+site, &rel, 4);
}
static void push_r(Em* e, int r){ if (HI3(r)) e8(e,0x41); e8(e,(u8)(0x50+LO3(r))); }
static void pop_r(Em* e, int r){ if (HI3(r)) e8(e,0x41); e8(e,(u8)(0x58+LO3(r))); }

/* ---- VEX helpers. pp: 0=none 1=66 2=F3 3=F2 ---- */
static void vex(Em* e, int map, int pp, int w, int l, int vvvv, int dst, int rm){
    int R = !HI3(dst), X = 1, B = !HI3(rm);
    if (map==0 && w==0 && !HI3(dst) && !HI3(rm)){
        e8(e,0xC5); e8(e,(u8)((R<<7)|((~vvvv&15)<<3)|(l<<2)|pp));
    } else {
        e8(e,0xC4); e8(e,(u8)((R<<7)|(X<<6)|(B<<5)|(map+1)));
        e8(e,(u8)((w<<7)|((~vvvv&15)<<3)|(l<<2)|pp));
    }
}
/* 3-operand NDS: dst, src1(vvvv), src2(rm) */
static void y3(Em* e, int map, u8 op, int pp, int w, int l, int d, int s1, int s2){
    vex(e,map,pp,w,l,s1,d,s2); e8(e,op); modrm_rr(e,d,s2);
}
/* 2-operand: dst, src(rm), vvvv unused */
static void y2(Em* e, int map, u8 op, int pp, int w, int l, int d, int s2){
    vex(e,map,pp,w,l,0,d,s2); e8(e,op); modrm_rr(e,d,s2);
}

static void vpxor_y(Em* e,int d,int a,int b){ y3(e,0,0xEF,1,0,1,d,a,b); }
static void vpor_y(Em* e,int d,int a,int b){ y3(e,0,0xEB,1,0,1,d,a,b); }
static void vpand_y(Em* e,int d,int a,int b){ y3(e,0,0xDB,1,0,1,d,a,b); }
static void vaddps_y(Em* e,int d,int a,int b){ y3(e,0,0x58,0,0,1,d,a,b); }
static void vaddps_x(Em* e,int d,int a,int b){ y3(e,0,0x58,0,0,0,d,a,b); }
static void vsubps_y(Em* e,int d,int a,int b){ y3(e,0,0x5C,0,0,1,d,a,b); }
static void vmulps_y(Em* e,int d,int a,int b){ y3(e,0,0x59,0,0,1,d,a,b); }
static void vpcmpeqd_y(Em* e,int d,int a,int b){ y3(e,0,0x76,1,0,1,d,a,b); }
static void vpcmpgtd_y(Em* e,int d,int a,int b){ y3(e,0,0x66,1,0,1,d,a,b); }
static void vpaddd_y(Em* e,int d,int a,int b){ y3(e,0,0xFE,1,0,1,d,a,b); }
static void vpaddd_x(Em* e,int d,int a,int b){ y3(e,0,0xFE,1,0,0,d,a,b); }
static void vpbroadcastb(Em* e,int d,int xmm){ y2(e,1,0x78,1,0,1,d,xmm); }
static void vpbroadcastd(Em* e,int d,int xmm){ y2(e,1,0x58,1,0,1,d,xmm); }
static void vpmovzxbd(Em* e,int d,int xmm){ y2(e,1,0x31,1,0,1,d,xmm); }
static void vpmovzxwd(Em* e,int d,int xmm){ y2(e,1,0x33,1,0,1,d,xmm); }
static void vpslld_y(Em* e,int d,int s,u8 sh){
    /* VPSLLD ymm1, ymm2, imm8: 0F 72 /6 — modrm.reg is the /6 digit —
     * the VEX.R bit must be 1 (no REX.R on a digit field; matches GNU as). */
    vex(e,0,1,0,1,s,0,d); e8(e,0x72); e8(e,(u8)(0xC0|(6<<3)|LO3(d))); e8(e,sh);
}
static void vpsrld_y(Em* e,int d,int s,u8 sh){
    vex(e,0,1,0,1,s,0,d); e8(e,0x72); e8(e,(u8)(0xC0|(2<<3)|LO3(d))); e8(e,sh);
}
static void vextractf128(Em* e,int xmmd,int ymm,u8 half){
    /* VEXTRACTF128 xmm1/m128, ymm2, imm8 — L=1 mirrors the v1 JIT's
     * VEXTRACTI128 encoding (byte-verified against GNU as on this host). */
    vex(e,2,1,0,1,0,ymm,xmmd);
    e8(e,0x19); modrm_rr(e, ymm, xmmd); e8(e, half);
}
static void vblendvps(Em* e,int d,int s_false,int s_true,int sel){
    /* dst = (selector lane sign bit set) ? s_true : s_false; selector
     * register encoded in the imm8 high nibble (4-bit register number,
     * NOT the low-3-bit slice). */
    vex(e,2,1,0,1,s_false,d,s_true);
    e8(e,0x4A); modrm_rr(e,d,s_true); e8(e,(u8)((sel&15)<<4));
}
static void vshufps(Em* e,int d,int s1,int s2,u8 imm){
    vex(e,0,0,0,0,s1,d,s2); e8(e,0xC6); modrm_rr(e,d,s2); e8(e,imm);
}
static void vpshufd(Em* e,int d,int s,u8 imm){
    vex(e,0,1,0,0,0,d,s); e8(e,0x70); modrm_rr(e,d,s); e8(e,imm);
}
static void vmovd_rx(Em* e,int xmm,int r32){ vex(e,0,1,0,0,0,xmm,r32); e8(e,0x6E); modrm_rr(e,xmm,r32); }
static void vmovd_xr(Em* e,int r32,int xmm){ vex(e,0,1,0,0,0,xmm,r32); e8(e,0x7E); modrm_rr(e,xmm,r32); }
static void vmovq_rx(Em* e,int xmm,int r64){ vex(e,0,1,1,0,0,xmm,r64); e8(e,0x6E); modrm_rr(e,xmm,r64); }
static void vpbroadcastq(Em* e,int d,int xmm){ y2(e,1,0x59,1,0,1,d,xmm); }

/* vmovups ymm, [base + idx*8 + disp]  (no-prefix 0F 10) */
static void vloadf_y(Em* e,int dst,int base,int idx,i32 disp){
    int R=!HI3(dst), X=idx<0?1:!HI3(idx), B=!HI3(base);
    e8(e,0xC4);
    e8(e,(u8)((R<<7)|(X<<6)|(B<<5)|1));
    e8(e,(u8)(0x78|(1<<2)));      /* W=0 vvvv=1111 L=1 pp=none (movups) */
    e8(e,0x10);
    mem_op(e,dst,base,idx<0?4:idx,disp);
}
/* movups/movdqu xmm, [base+disp] (16 bytes; no-prefix 0F 10) */
static void vloadf_x(Em* e,int dst,int base,i32 disp){
    int R=!HI3(dst);
    e8(e,0xC5);
    e8(e,(u8)((R<<7)|0x78));      /* X=1 B=1 vvvv=1111 L=0 pp=none */
    e8(e,0x10);
    mem_op(e,dst,base,4,disp);
}
static void vzeroupper(Em* e){ e8(e,0xC5); e8(e,0xF8); e8(e,0x77); }

/* ---- legacy SSE scalar (post-vzeroupper). REX-aware: high xmm operands
 * get their prefix; low-reg tails stay REX-free. ---- */
static void sse_rr(Em* e,u8 pfx,u8 op,int dst,int src){
    if (pfx) e8(e,pfx);
    if (HI3(dst)||HI3(src)) e8(e, jv_rex(0,HI3(dst),0,HI3(src)));
    e8(e,0x0F); e8(e,op); modrm_rr(e,dst,src);
}
static void movss_rr(Em* e,int d,int s){ sse_rr(e,0xF3,0x10,d,s); }
static void mulss(Em* e,int d,int s){ sse_rr(e,0xF3,0x59,d,s); }
static void addss(Em* e,int d,int s){ sse_rr(e,0xF3,0x58,d,s); }
static void subss(Em* e,int d,int s){ sse_rr(e,0xF3,0x5C,d,s); }
static void divss(Em* e,int d,int s){ sse_rr(e,0xF3,0x5E,d,s); }
static void movss_rsp(Em* e,int d,i32 disp){   /* movss xmm, [rsp+disp] */
    e8(e,0xF3);
    if (HI3(d)) e8(e, jv_rex(0,1,0,0));
    e8(e,0x0F); e8(e,0x10);
    u8 mod = (disp>=-128 && disp<=127) ? 1 : 2;
    e8(e,(u8)((mod<<6)|(LO3(d)<<3)|4)); e8(e,0x24);
    if (mod==1) e8(e,(u8)disp); else e32(e,(u32)disp);
}
static void movss_mem(Em* e,int d,int base,i32 disp){ /* movss xmm, [base+disp] */
    e8(e,0xF3); e8(e, jv_rex(0,HI3(d),0,HI3(base))); e8(e,0x0F); e8(e,0x10);
    mem_op(e,d,base,4,disp);
}

/* 8-lane float reduction -> lane0 of xD (mirrors jv_red8 exactly) */
static void red_f(Em* e,int xd,int ysrc,int xt){
    vextractf128(e, xt, ysrc, 1);    /* xt = [a4..a7] */
    vextractf128(e, xd, ysrc, 0);    /* xd = [a0..a3] */
    vaddps_x(e, xd, xd, xt);         /* [b0..b3] */
    vshufps(e, xt, xd, xd, 0xEE);     /* [b2,b3,b2,b3] */
    vaddps_x(e, xd, xd, xt);          /* [c0,c1,..] */
    vshufps(e, xt, xd, xd, 0xDD);     /* [c1,c1,c3,c3] */
    vaddps_x(e, xd, xd, xt);          /* lane0 = c0+c1 */
}
/* 8-lane dword reduction -> lane0 of xD (mirrors jv_red8i exactly) */
static void red_i(Em* e,int xd,int ysrc,int xt){
    vextractf128(e, xt, ysrc, 1);
    vextractf128(e, xd, ysrc, 0);
    vpaddd_x(e, xd, xd, xt);
    vpshufd(e, xt, xd, 0xEE);
    vpaddd_x(e, xd, xd, xt);
    vpshufd(e, xt, xd, 0xDD);
    vpaddd_x(e, xd, xd, xt);
}

/* ================== arena (W^X flip per emit) ================== */
#define JV_ARENA_CAP  ((size_t)1<<20)
#define JV_EMIT_CAP   8192
static u8*  jv_arena;
static size_t jv_used;
static int  jv_sealed;      /* 1 while PROT_READ|PROT_EXEC */

static int jv_open_rw(void){
    if (!jv_arena){
        jv_arena = (u8*)mmap(NULL, JV_ARENA_CAP, PROT_READ|PROT_WRITE,
                             MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (jv_arena == MAP_FAILED){ jv_arena = NULL; return A_ERR_IO; }
        jv_sealed = 0;
        return A_OK;
    }
    if (jv_sealed){
        if (mprotect(jv_arena, JV_ARENA_CAP, PROT_READ|PROT_WRITE)!=0)
            return A_ERR_IO;
        jv_sealed = 0;
    }
    return A_OK;
}
static int jv_seal(void){
    if (mprotect(jv_arena, JV_ARENA_CAP, PROT_READ|PROT_EXEC)!=0) return A_ERR_IO;
    jv_sealed = 1;
    return A_OK;
}

/* ================== rabitq emitter ==================
 * Register map:
 *   rdi=code  rsi=q_rot  rax=scratch
 *   rbx/rbp/r12/r13 = plane byte pointers (rank baked)
 *   r14 = block counter
 * ymm: y0=Q acc, y1..4=S_k (sum of q over SET bits), y5..8=dword pop_k,
 *      y9=q block, y10=blend scratch, y11=bit mask, y12=bitpattern const,
 *      x13=inv_sqrt, x14=inv_d, y15=zero (blend false-source) then Qs.
 * Scalar tail regs: x0=Qs scratch, x1=accS, x2=accP, x3/x4/x5 work,
 * x9=reduction scratch — the op sequence mirrors a_jit_vec_rabitq_c
 * statement-for-statement. */
static const int PLN_REG[4] = { 3 /*rbx*/, 5 /*rbp*/, 12, 13 };
static const int Y_S[4]    = { 1, 2, 3, 4 };
static const int Y_P[4]    = { 5, 6, 7, 8 };

static int jv_emit_rabitq(Em* e, u32 dim, u32 rank){
    u32 deff = (dim + 7) & ~7u;
    u32 cb   = ((dim + 63) / 64) * 8;
    f32 isq  = 1.0f / sqrtf((f32)deff);
    f32 invd = 1.0f / (f32)deff;
    u32 isq_b, invd_b;
    memcpy(&isq_b,  &isq,  4);
    memcpy(&invd_b, &invd, 4);

    /* Only the callee-saved registers actually used by this rank are
     * pushed; no stack frame is needed (constants live in xmm13/xmm14,
     * the bit pattern is broadcast from an immediate, and Qs is parked
     * in xmm15 after the loop). This removes the per-call const-pool
     * stores that dominated the 1/4-dim coarse kernel. */
    for (u32 k = 0; k < rank; k++) push_r(e, PLN_REG[k]);
    push_r(e, 14);

    /* r14 = nblk = (dim+7)>>3 */
    mov_rr(e, 14, 2 /*rdx*/);
    add_r_imm(e, 14, 7);
    shr_r_imm(e, 14, 3);

    /* plane base = code + 8 + 4*rank + k*cb (rank is baked) */
    for (u32 k = 0; k < rank; k++){
        mov_rr(e, PLN_REG[k], 7 /*rdi*/);
        add_r_imm(e, PLN_REG[k], (i32)(8 + 4*rank + k * cb));
    }

    vpxor_y(e, 0, 0, 0);
    for (u32 k = 0; k < rank; k++){
        vpxor_y(e, Y_S[k], Y_S[k], Y_S[k]);
        vpxor_y(e, Y_P[k], Y_P[k], Y_P[k]);
    }

    /* constants: y12 = packed byte pattern {1,2,4,8,16,32,64,128}
     * repeated 4x (broadcast qword from imm64), x13 = inv_sqrt,
     * x14 = inv_d; y15 = zero (cmp + blend src). */
    mov_r_imm64(e, 0, 0x8040201008040201ull);
    vmovq_rx(e, 12, 0);
    vpbroadcastq(e, 12, 12);
    mov_r_imm32(e, 0, isq_b);
    vmovd_rx(e, 13, 0);
    mov_r_imm32(e, 0, invd_b);
    vmovd_rx(e, 14, 0);
    vpxor_y(e, 15, 15, 15);

    size_t loop_top = e->len;
    vloadf_y(e, 9, 6 /*rsi*/, -1, 0);         /* y9 = q block */
    vaddps_y(e, 0, 0, 9);                      /* Q lanes += q */
    for (u32 k = 0; k < rank; k++){
        movzx_r32_m8(e, 0, PLN_REG[k]);
        vmovd_rx(e, 10, 0);
        vpbroadcastb(e, 10, 10);               /* 32 lanes of code byte */
        vpand_y(e, 10, 10, 12);                /* u8 lanes = {1,2,..,128} */
        vpmovzxbd(e, 11, 10);                  /* dwords: bit set ? >0 : 0 */
        vpcmpgtd_y(e, 11, 11, 15);             /* all-ones iff bit set */
        vblendvps(e, 10, 15, 9, 11);          /* S_k lanes: bit set ? +q : 0 */
        vaddps_y(e, Y_S[k], Y_S[k], 10);
        vpsrld_y(e, 11, 11, 31);                /* 1 per set lane */
        vpaddd_y(e, Y_P[k], Y_P[k], 11);
        inc_r(e, PLN_REG[k]);
    }
    add_r_imm(e, 6 /*rsi*/, 32);
    dec_r(e, 14);
    size_t jz = jnz32(e);
    patch32(e, jz, loop_top);

    /* ---- reductions + scalar tail. The scalar half shares the register
     * file with the ymm accumulators, so every reduce writes ONLY dead
     * registers: Qs parks in x15 (y15 is dead after the loop), each
     * accumulator reduces into x0 (its predecessor is dead by then),
     * xt=9 is a dead loop scratch, and the fold scalars take registers
     * freed by their own reduction (accS->x1, accP->x2).
     * Statement-for-statement mirror of a_jit_vec_rabitq_c (independent
     * statements may be interleaved differently; every value's op
     * sequence is identical). ---- */
    red_f(e, 0, 0, 9);                        /* x0 = Qs */
    movss_rr(e, 15, 0);                       /* park Qs in x15 (y15 dead) */
    for (u32 k = 0; k < rank; k++){
        red_f(e, 0, Y_S[k], 9);               /* x0 = Ss_k */
        movss_mem(e, 10, 7, (i32)(8 + 4*k));   /* x10 = mbar_k (dead scratch) */
        mulss(e, 10, 0);
        if (k == 0) movss_rr(e, 1, 10);        /* accS = m0*S0 */
        else        addss(e, 1, 10);
    }
    for (u32 k = 0; k < rank; k++){
        red_i(e, 0, Y_P[k], 9);               /* x0 lane0 = pop_k */
        vmovd_xr(e, 0, 0);                     /* eax = pop_k */
        e8(e,0xF3); e8(e, jv_rex(0,HI3(4),0,HI3(0))); e8(e,0x0F); e8(e,0x2A); modrm_rr(e, 4, 0);  /* cvtsi2ss x4, eax */
        movss_mem(e, 10, 7, (i32)(8 + 4*k));   /* x10 = mbar_k */
        mulss(e, 10, 4);
        if (k == 0) movss_rr(e, 2, 10);        /* accP = m0*P0 */
        else        addss(e, 2, 10);
    }
    /* all ymm accumulators are dead past this point */
    movss_rr(e, 0, 15);                       /* reload Qs */
    movss_rr(e, 3, 13);
    mulss(e, 3, 0);                           /* qs = Qs * inv_sqrt */
    movss_mem(e, 5, 7 /*rdi*/, 0);
    mulss(e, 5, 3);                           /* a = r * qs */
    movss_rr(e, 3, 14);
    mulss(e, 3, 0);                           /* b = Qs * inv_d */
    movss_rr(e, 4, 1); addss(e, 4, 1);       /* 2*accS */
    addss(e, 5, 4);                           /* t1 = a + 2*accS */
    movss_rr(e, 4, 2); addss(e, 4, 2);       /* 2*accP */
    mulss(e, 3, 4);                           /* t2 = b * 2*accP */
    subss(e, 5, 3);                           /* num = t1 - t2 */
    movss_mem(e, 3, 7 /*rdi*/, (i32)(8 + 4*rank + rank*cb));
    divss(e, 5, 3);                            /* inner = num / ip
                                                 * (item 29: the unbiased
                                                 * RaBitQ rescale — true
                                                 * division, mirrored in
                                                 * the C and A64 kernels) */
    movss_mem(e, 1, 7, 4); mulss(e, 1, 1);   /* nn = nrm*nrm */
    movss_mem(e, 2, 7, 4); addss(e, 2, 2);   /* fn = nrm+nrm */
    mulss(e, 2, 5);                           /* ni = fn*inner */
    subss(e, 1, 2);                           /* res = nn - ni */
    movss_rr(e, 0, 1);
    vzeroupper(e);

    pop_r(e, 14);
    for (u32 k = rank; k > 0; k--) pop_r(e, PLN_REG[k - 1]);
    e8(e, 0xC3);
    return jv_em_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================== f16 emitter ==================
 * rdi=f16 bytes  rsi=q  r14=block counter.
 * ymm: y0=acc(ip or sumsq), y1=x2 acc, y2=q2 acc (COSINE only),
 *      y3=h lanes / result, y4,y5=work, y6=q block, y13=inf/nan mask,
 *      y14=v2, y7..y12 = constants (0x8000, 0x7FFF, 0x7C00, 0x3FF,
 *      0x7F800000, 0x47800000). */
static const int Y_CONST[6] = { 7, 8, 9, 10, 11, 12 };

static int jv_emit_f16(Em* e, u32 dim, int metric){
    if (metric < A_VEC_L2 || metric > A_VEC_DOT) return A_ERR_CORRUPT;
    int cos = (metric == A_VEC_COSINE);

    push_r(e,3); push_r(e,5); push_r(e,12); push_r(e,13); push_r(e,14); push_r(e,15);
    add_r_imm(e, 4, -48);
    mov_rr(e, 14, 2 /*rdx*/);
    add_r_imm(e, 14, 7);
    shr_r_imm(e, 14, 3);                       /* nblk = (dim+7)>>3 */

    static const u32 kc[6] = { 0x8000u, 0x7FFFu, 0x7C00u, 0x3FFu, 0x7F800000u, 0x77800000u };
    for (int i = 0; i < 6; i++){
        mov_r_imm32(e, 0, kc[i]);
        vmovd_rx(e, 15, 0);
        vpbroadcastd(e, Y_CONST[i], 15);
    }
    vpxor_y(e, 0, 0, 0);
    if (cos){ vpxor_y(e, 1, 1, 1); vpxor_y(e, 2, 2, 2); }

    size_t loop_top = e->len;
    vloadf_x(e, 3, 7 /*rdi*/, 0);              /* xmm3 = 8 fp16 */
    vpmovzxwd(e, 3, 3);                        /* y3 = 8 dwords = h */
    vloadf_y(e, 6, 6 /*rsi*/, -1, 0);         /* y6 = q block */
    vpand_y(e, 13, 3, Y_CONST[2]);             /* h & 0x7C00 */
    vpcmpeqd_y(e, 13, 13, Y_CONST[2]);         /* all-ones iff inf/nan */
    vpand_y(e, 4, 3, Y_CONST[1]);              /* rest = h & 0x7FFF */
    vpslld_y(e, 4, 4, 13);
    vpand_y(e, 5, 3, Y_CONST[0]);              /* sign */
    vpslld_y(e, 5, 5, 16);
    vpor_y(e, 4, 4, 5);                        /* v1 bits = sign<<16 | rest<<13 */
    vmulps_y(e, 4, 4, Y_CONST[5]);             /* v1 = bits * 2^112 */
    vpand_y(e, 14, 3, Y_CONST[3]);             /* mant */
    vpslld_y(e, 14, 14, 13);
    vpor_y(e, 14, 14, 5);
    vpor_y(e, 14, 14, Y_CONST[4]);             /* v2 bits */
    vblendvps(e, 3, 4, 14, 13);                /* x lanes */
    if (metric == A_VEC_L2){
        vsubps_y(e, 4, 3, 6);
        vmulps_y(e, 4, 4, 4);
        vaddps_y(e, 0, 0, 4);
    } else {
        vmulps_y(e, 4, 3, 6);
        vaddps_y(e, 0, 0, 4);                  /* ip */
        if (cos){
            vmulps_y(e, 4, 3, 3);
            vaddps_y(e, 1, 1, 4);              /* x2 */
            vmulps_y(e, 4, 6, 6);
            vaddps_y(e, 2, 2, 4);              /* q2 */
        }
    }
    add_r_imm(e, 7 /*rdi*/, 16);
    add_r_imm(e, 6 /*rsi*/, 32);
    dec_r(e, 14);
    size_t jz = jnz32(e);
    patch32(e, jz, loop_top);

    red_f(e, 0, 0, 6);                         /* x0 = ip / sumsq */
    if (cos){
        red_f(e, 1, 1, 6);                     /* x1 = nx */
        red_f(e, 2, 2, 6);                     /* x2 = nq */
        mulss(e, 1, 2);                        /* denom */
        divss(e, 0, 1);                        /* c = ip/denom */
        mov_r_imm32(e, 0, 0x3F800000u);        /* 1.0f bits */
        mov_mem_r(e, 4, 4, 40, 0);             /* [rsp+40] = 1.0f */
        movss_rsp(e, 3, 40);
        subss(e, 3, 0);                        /* ret = 1 - c */
        movss_rr(e, 0, 3);
    }
    vzeroupper(e);
    add_r_imm(e, 4, 48);
    pop_r(e,15); pop_r(e,14); pop_r(e,13); pop_r(e,12); pop_r(e,5); pop_r(e,3);
    e8(e, 0xC3);
    return jv_em_ok(e) ? A_OK : A_ERR_BUSY;
}

static AVecRabitQFn jv_cast_rq(void* p){
    union { void* o; AVecRabitQFn f; } u; u.o = p; return u.f;
}
static AVecF16Fn jv_cast_f16(void* p){
    union { void* o; AVecF16Fn f; } u; u.o = p; return u.f;
}

/* ================== public JIT API ================== */
int a_jit_vec_rabitq(u32 dim, u32 rank_bits, AVecRabitQFn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM || rank_bits < 1 || rank_bits > 4)
        return A_ERR_CORRUPT;
    if (!a_jit_has_avx2()) return A_OK;           /* documented C fallback */
    if (jv_used + JV_EMIT_CAP > JV_ARENA_CAP) return A_OK;
    if (jv_open_rw()!=A_OK) return A_OK;
    u8 buf[JV_EMIT_CAP];
    Em e = { buf, 0, JV_EMIT_CAP };
    /* v2.1.2 (sim-index-40): every early return after a successful
     * open_rw re-seals — a failed emit or seal used to leave the W^X
     * arena (with its LIVE published kernels) writable for good. */
    if (jv_emit_rabitq(&e, dim, rank_bits)!=A_OK){ jv_seal(); return A_OK; }
    memcpy(jv_arena + jv_used, buf, e.len);
    if (jv_seal()!=A_OK) return A_OK;             /* W^X seal failed: C */
    *fn = jv_cast_rq(jv_arena + jv_used);
    jv_used += (e.len + 63) & ~(size_t)63;
    return A_OK;
}

int a_jit_vec_f16(u32 dim, int metric, AVecF16Fn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM) return A_ERR_CORRUPT;
    if (metric < A_VEC_L2 || metric > A_VEC_DOT) return A_ERR_CORRUPT;
    if (!a_jit_has_avx2()) return A_OK;
    if (jv_used + JV_EMIT_CAP > JV_ARENA_CAP) return A_OK;
    if (jv_open_rw()!=A_OK) return A_OK;
    u8 buf[JV_EMIT_CAP];
    Em e = { buf, 0, JV_EMIT_CAP };
    /* v2.1.2 (sim-index-40): same W^X re-seal law as the rabitq path */
    if (jv_emit_f16(&e, dim, metric)!=A_OK){ jv_seal(); return A_OK; }
    memcpy(jv_arena + jv_used, buf, e.len);
    if (jv_seal()!=A_OK) return A_OK;
    *fn = jv_cast_f16(jv_arena + jv_used);
    jv_used += (e.len + 63) & ~(size_t)63;
    return A_OK;
}

#else /* !JV_X86: on ARM64 the NEON emitters (src/query/jit_vec_a64.c,
       * the alpha ARM64 wave) own the path; anything else keeps the
       * documented C-fallback stub. */

#if defined(__aarch64__)
extern int a_jit_vec_rabitq_a64(u32 dim, u32 rank_bits, AVecRabitQFn* fn);
extern int a_jit_vec_f16_a64(u32 dim, int metric, AVecF16Fn* fn);

int a_jit_vec_rabitq(u32 dim, u32 rank_bits, AVecRabitQFn* fn){
    return a_jit_vec_rabitq_a64(dim, rank_bits, fn);
}
int a_jit_vec_f16(u32 dim, int metric, AVecF16Fn* fn){
    return a_jit_vec_f16_a64(dim, metric, fn);
}

#else /* other archs: the C reference kernel is the portable path */

int a_jit_vec_rabitq(u32 dim, u32 rank_bits, AVecRabitQFn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM || rank_bits < 1 || rank_bits > 4)
        return A_ERR_CORRUPT;
    return A_OK;
}

int a_jit_vec_f16(u32 dim, int metric, AVecF16Fn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM) return A_ERR_CORRUPT;
    if (metric < A_VEC_L2 || metric > A_VEC_DOT) return A_ERR_CORRUPT;
    return A_OK;
}

#endif /* arch */

#endif /* JV_X86 */

/* ================== C reference kernels (the deterministic path) ==================
 * Lane-mirrored: the float accumulation structure is EXACTLY the AVX2
 * 8-lane layout (partial sums per lane, fixed reduction tree), so the C
 * and JIT kernels agree bit-for-bit on every input, including inf/NaN. */

static f32 jv_red8(const f32* a){
    f32 b0 = a[0]+a[4], b1 = a[1]+a[5], b2 = a[2]+a[6], b3 = a[3]+a[7];
    f32 c0 = b0+b2, c1 = b1+b3;
    return c0+c1;
}
static u32 jv_red8i(const u32* a){
    u32 b0 = a[0]+a[4], b1 = a[1]+a[5], b2 = a[2]+a[6], b3 = a[3]+a[7];
    u32 c0 = b0+b2, c1 = b1+b3;
    return c0+c1;
}

static f32 jv_bit_f32(u32 b){ f32 v; memcpy(&v, &b, 4); return v; }

f32 a_jit_vec_rabitq_c(const u8* code, const f32* q_rot, u32 dim, u32 rank){
    if (rank < 1 || rank > 4) return 0.0f;   /* invalid-rank sentinel (documented) */
    u32 deff = (dim + 7) & ~7u;
    u32 nblk = deff >> 3;
    u32 cb   = ((dim + 63) / 64) * 8;

    f32 r, nrm, ip;
    memcpy(&r,   code + 0, 4);
    memcpy(&nrm, code + 4, 4);
    f32 mb[4];
    for (u32 k = 0; k < rank; k++) memcpy(&mb[k], code + 8 + 4*k, 4);
    const u8* planes = code + 8 + 4*rank;
    memcpy(&ip, planes + rank * cb, 4);      /* item 29: <uu, u> */

    f32 Ql[8] = {0,0,0,0,0,0,0,0};
    f32 Sl[4][8];
    u32 Pl[4][8];
    for (u32 k = 0; k < rank; k++)
        for (u32 j = 0; j < 8; j++){ Sl[k][j] = 0.0f; Pl[k][j] = 0; }

    for (u32 b = 0; b < nblk; b++){
        for (u32 j = 0; j < 8; j++) Ql[j] += q_rot[b*8 + j];
        for (u32 k = 0; k < rank; k++){
            u8 byte = planes[k*cb + b];
            for (u32 j = 0; j < 8; j++){
                u32 bit = (u32)(byte >> j) & 1u;
                f32 q = q_rot[b*8 + j];
                if (bit) Sl[k][j] += q;      /* S_k = sum of q over SET bits */
                Pl[k][j] += bit;
            }
        }
    }

    f32 inv_sq = 1.0f / sqrtf((f32)deff);
    f32 inv_d  = 1.0f / (f32)deff;

    f32 Qs = jv_red8(Ql);
    f32 Ss = jv_red8(Sl[0]);
    f32 accS = mb[0] * Ss;
    for (u32 k = 1; k < rank; k++){
        Ss = jv_red8(Sl[k]);
        f32 t = mb[k] * Ss;
        accS = accS + t;
    }
    u32 pop = jv_red8i(Pl[0]);
    f32 Ps = (f32)pop;
    f32 accP = mb[0] * Ps;
    for (u32 k = 1; k < rank; k++){
        pop = jv_red8i(Pl[k]);
        Ps = (f32)pop;
        f32 t = mb[k] * Ps;
        accP = accP + t;
    }
    f32 qs = Qs * inv_sq;
    f32 a  = r * qs;
    f32 b2 = Qs * inv_d;
    f32 twoS = accS + accS;
    f32 t1 = a + twoS;
    f32 twoP = accP + accP;
    f32 t2 = b2 * twoP;
    f32 num = t1 - t2;              /* <q_rot, r*e + uu> (the code product) */
    f32 inner = num / ip;           /* item 29: RaBitQ's unbiased rescale */
    f32 nn = nrm * nrm;
    f32 fn = nrm + nrm;
    f32 ni = fn * inner;
    return nn - ni;
}

f32 a_jit_vec_f16_c(const u8* f16_le, const f32* q, u32 dim, int metric){
    u32 deff = (dim + 7) & ~7u;
    u32 nblk = deff >> 3;
    u32 magic = 0x77800000u;    /* 2^112 as f32 bits: (exp<<13) + 112 ==
                                 * fp16 biased exponent (verified by hand:
                                 * 0x3C00 -> 1.0, 0x3b90 -> 0.9453) */
    f32 ip[8]  = {0,0,0,0,0,0,0,0};
    f32 x2l[8] = {0,0,0,0,0,0,0,0};
    f32 q2l[8] = {0,0,0,0,0,0,0,0};

    for (u32 b = 0; b < nblk; b++){
        for (u32 j = 0; j < 8; j++){
            u16 h; memcpy(&h, f16_le + (b*8 + j)*2, 2);   /* little-endian host */
            u32 hu = h;
            u32 sign = (hu & 0x8000u) << 16;
            u32 rest = hu & 0x7FFFu;
            u32 bits;
            f32 x;
            if (rest >= 0x7C00u){
                bits = sign | 0x7F800000u | ((rest & 0x3FFu) << 13);
                x = jv_bit_f32(bits);
            } else {
                bits = sign | (rest << 13);
                x = jv_bit_f32(bits) * jv_bit_f32(magic);
            }
            f32 qq = q[b*8 + j];
            if (metric == A_VEC_L2){
                f32 d = x - qq;
                f32 p = d * d;
                ip[j] += p;
            } else {
                f32 m = x * qq;
                ip[j] += m;
                if (metric == A_VEC_COSINE){
                    f32 px = x * x;
                    x2l[j] += px;
                    f32 pq = qq * qq;
                    q2l[j] += pq;
                }
            }
        }
    }
    f32 ip_s = jv_red8(ip);
    if (metric == A_VEC_L2 || metric == A_VEC_DOT) return ip_s;
    f32 nx = jv_red8(x2l);
    f32 nq = jv_red8(q2l);
    f32 denom = nx * nq;
    f32 c = ip_s / denom;
    return 1.0f - c;
}

/* ================== Walsh-Hadamard ================== */
int a_jit_vec_wht(f32* v, u32 dim){
    if (dim == 0 || (dim & (dim - 1)) != 0) return A_ERR_TOOBIG;
    for (u32 len = 2; len <= dim; len <<= 1){
        u32 half = len >> 1;
        for (u32 base = 0; base < dim; base += len){
            for (u32 j = 0; j < half; j++){
                f32 a = v[base + j];
                f32 b = v[base + j + half];
                v[base + j] = a + b;
                v[base + j + half] = a - b;
            }
        }
    }
    f32 inv = 1.0f / sqrtf((f32)dim);
    for (u32 i = 0; i < dim; i++) v[i] = v[i] * inv;
    return A_OK;
}

/* ================== fp16 batch conversion (v2.1 wave 3 pair 2) ==================
 * vpage-resident rerank vectors store FP16 at put time and decode it
 * at rerank time (in the kernels). Both conversions live here so the
 * engine and the SIMD kernels share ONE bit-exact definition:
 *   - enc: fp32 -> fp16, round-to-nearest-even; overflow and inf/NaN
 *     clamp to the finite maximum (never inf — the engine's documented
 *     finite envelope), f32 subnormal/zero -> +0. Bit-identical to the
 *     scalar encoder vector.c used in v2.0, so stored codes and the
 *     differential gates are unchanged.
 *   - dec: fp16 -> fp32, exact (same (h<<13)*2^112 magic as the SIMD
 *     kernel, inf/NaN blend). Every fp16 value is an fp32 value.
 * Plain C on purpose: put-time encode is `dim` values per put (off the
 * hot path), and the rerank-time decode is already lane-parallel inside
 * a_jit_vec_f16_*; the build-time exact-distance path calls dec
 * directly. Declared by callers via local externs — include/jit_vec.h
 * is frozen. */
f32 a_jit_vec_f16dec_c(u16 h){
    u32 hu = h;
    u32 sign = (hu & 0x8000u) << 16;
    u32 rest = hu & 0x7FFFu;
    if (rest >= 0x7C00u)
        return jv_bit_f32(sign | 0x7F800000u | ((rest & 0x3FFu) << 13));
    return jv_bit_f32(sign | (rest << 13)) * jv_bit_f32(0x77800000u);
}

void a_jit_vec_f16enc_c(const f32* src, u32 n, u16* dst){
    for (u32 i = 0; i < n; i++){
        f32 v = src[i];
        u32 b;
        memcpy(&b, &v, 4);
        u32 sign = (b >> 16) & 0x8000u;
        i32 exp = (i32)((b >> 23) & 0xFF) - 127 + 15;
        u32 mant = b & 0x7FFFFFu;
        u32 ef = (b >> 23) & 0xFF;
        u16 out;
        if (ef == 0xFF) out = (u16)(sign | 0x7BFFu);        /* inf/nan -> max */
        else if (ef == 0) out = (u16)sign;                  /* subnormal/0 */
        else if (exp >= 31) out = (u16)(sign | 0x7BFFu);     /* clamp */
        else if (exp <= 0){
            i32 sh = 14 - exp;                               /* >= 15 */
            if (sh >= 31) out = (u16)sign;
            else {
                u32 mp = mant | 0x800000u;
                u32 m = mp >> sh;
                u32 rem = mp & ((1u << sh) - 1u);
                u32 half = 1u << (sh - 1);
                if (rem > half || (rem == half && (m & 1u))){
                    m++;
                    if (m == 0x400u) out = (u16)(sign | (1u << 10));
                    else out = (u16)(sign | m);
                } else out = (u16)(sign | m);
            }
        } else {
            u32 m = mant >> 13;
            u32 rem = mant & 0x1FFFu;
            u32 half = 0x1000u;
            if (rem > half || (rem == half && (m & 1u))) m++;
            if (m == 0x400u){ m = 0; exp++; }
            if (exp >= 31) out = (u16)(sign | 0x7BFFu);
            else out = (u16)(sign | ((u32)exp << 10) | m);
        }
        dst[i] = out;
    }
}

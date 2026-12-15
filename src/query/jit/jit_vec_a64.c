/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2A — NEON (ARM64) kernels for the filtered vector
 * engine: the A64 parallel of src/query/jit_vec.c's AVX2 emitters
 * (alpha ARM64 wave). Emits raw A64/NEON machine words for the RaBitQ
 * asymmetric estimator and the FP16 rerank through jit_vec.c's arena
 * pattern (mmap -> emit -> __clear_cache -> mprotect W^X flip).
 *
 * ============================ ABI ============================
 * AAPCS64, f32 result in s0:
 *   rabitq kernel: f32 fn(const u8* code, const f32* q_rot,
 *                         u32 dim, u32 rank)     x0/x1/w2/w3
 *   f16 kernel:    f32 fn(const u8* f16_le, const f32* q,
 *                         u32 dim, int metric)    x0/x1/w2/w3
 * dim/rank/metric arrive in the W registers — the upper halves of
 * x2/x3 are UNDEFINED per AAPCS64; every load of them uses the
 * zero-extending 32-bit MOV (the A64 ABI trap the x86 emitter cannot
 * teach: rdx is full-width in SysV, edx-zero-extension is free).
 *
 * The code layout, the estimator math and the padded-lane contract are
 * jit_vec.c's, frozen — read that file's header; this one implements
 * the SAME lane-parallel accumulation structure so the A64 kernels
 * stay BIT-IDENTICAL to a_jit_vec_rabitq_c / a_jit_vec_f16_c exactly
 * as the AVX2 ones are:
 *
 *   rabitq: 8 f32 lanes per block = two 4S halves; Q/S accumulate
 *   per-lane across blocks (Ql[j]/Sl[k][j]); pop rides the CMTST lane
 *   masks (USHR #31 + ADD — integer, order-free, the total is the C
 *   reference's Pl[k] sum). THE PLAN'S VCNT MAPPING, evaluated and
 *   REJECTED with reason: CNT Vd.16B gives per-BYTE popcounts, but a
 *   u8 lane accumulating nblk blocks (A_VEC_MAX_DIM=1536 -> nblk<=192
 *   blocks x 8 bits) overflows (max 1536 > 255) and widening every
 *   block costs more than the mask-add it replaces. The CMTST mask-pop
 *   also matches the C reference's per-lane Pl[k][j] layout.
 *
 *   f16: FCVTL/FCVTL2 convert f16->f32 EXACTLY — one instruction where
 *   the x86 kernel needs the shift+2^112 magic + inf/nan blend; the
 *   conversion IS the C reference's formula bit-for-bit inside the
 *   production envelope (finite operands; vector.c rejects non-finite
 *   at put). THE PLAN'S native-fp16-arithmetic note (f16 FCMP, no f32
 *   conversion) is deliberately NOT taken: f16-native arithmetic
 *   rounds at f16 precision and would break the frozen bit-identity
 *   contract with the C reference — the plan's own byte-identical
 *   differential law wins. FCVTL is armv8.0 baseline: no +fp16
 *   hardware needed; the kernels run on any AArch64 (including the
 *   operator's future Hetzner box and this host's qemu).
 *
 * Register maps are documented at each emitter. All encodings were
 * derived from words measured with this box's aarch64-linux-gnu
 * binutils and are gated by tests/test_jit_a64.c's objdump suite
 * (probe a64vec_enc_case).
 */
#include "alecto.h"
#include "jit_vec.h"
#include "jit.h"
#include <math.h>
#include <string.h>
#include <sys/mman.h>

/* ================== emitter (jit_vec.c's bounded discipline) ================== */
typedef struct { u32* p; size_t n; size_t cap; } EmA;

static void v_w(EmA* e, u32 w){
    if (e->n < e->cap) e->p[e->n] = w;
    e->n++;
}
static int vem_ok(const EmA* e){ return e->n <= e->cap; }

/* ---- GPR core ---- */
static void v_movz(EmA* e, int d, u32 imm16, int hw){
    v_w(e, 0xD2800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
static void v_movn(EmA* e, int d, u32 imm16, int hw){
    v_w(e, 0x92800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
static void v_movk(EmA* e, int d, u32 imm16, int hw){
    v_w(e, 0xF2800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
static void v_mov_imm(EmA* e, int d, u64 val){
    u64 c = ~val;
    if (val == 0){ v_movz(e, d, 0, 0); return; }
    if (val == ~0ULL){ v_movn(e, d, 0, 0); return; }
    for (int hw = 0; hw < 4; hw++){
        u64 chunk = (val >> (16*hw)) & 0xFFFFull;
        if (chunk && (val & ~(0xFFFFull << (16*hw))) == 0){
            v_movz(e, d, (u32)chunk, hw); return;
        }
    }
    for (int hw = 0; hw < 4; hw++){
        u64 cchunk = (c >> (16*hw)) & 0xFFFFull;
        if (cchunk && (c & ~(0xFFFFull << (16*hw))) == 0){
            v_movn(e, d, (u32)cchunk, hw); return;
        }
    }
    int first = 1;
    for (int hw = 0; hw < 4; hw++){
        u32 chunk = (u32)((val >> (16*hw)) & 0xFFFFu);
        if (first){ v_movz(e, d, chunk, hw); first = 0; }
        else if (chunk) v_movk(e, d, chunk, hw);
    }
}
static void v_mov32(EmA* e, int d, int a){        /* mov wd,wa (zero-extend) */
    if (d != a) v_w(e, 0x2A0003E0u | ((u32)a<<16) | (u32)d);
}
static void v_mov(EmA* e, int d, int a){          /* mov xd,xa (64-bit) */
    if (d != a) v_w(e, 0xAA0003E0u | ((u32)a<<16) | (u32)d);
}
static void v_add(EmA* e, int d, int a, int b){
    v_w(e, 0x8B000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void v_add_imm(EmA* e, int d, int a, u32 imm12){
    v_w(e, 0x91000000u | (imm12<<10) | ((u32)a<<5) | (u32)d);
}
static void v_subs_imm(EmA* e, int d, int a, u32 imm12){
    v_w(e, 0xF1000000u | (imm12<<10) | ((u32)a<<5) | (u32)d);
}
static void v_lsr_imm(EmA* e, int d, int a, int sh){
    v_w(e, 0xD3400000u | ((u32)(sh & 63) << 16) | (63u<<10)
            | ((u32)a<<5) | (u32)d);
}
static size_t v_bcond(EmA* e, int cond){          /* 0=eq 1=ne ... */
    v_w(e, 0x54000000u | (u32)cond);
    return e->n - 1;
}
static void v_ret(EmA* e){ v_w(e, 0xD65F03C0u); }
static void v_patch_bcond(EmA* e, size_t site, size_t target){
    /* imm19 field — the 19-bit two's-complement of (target-site). The
     * first cut masked rel to 0x7FFF (15 bits): every loop back-patch
     * encoded a huge FORWARD branch into the zero-filled arena and the
     * kernel died on udf #0 (caught by the qemu differential, the first
     * rabitq run — b.ne -18 encoded as +32750). Measured law: the
     * suite's back-patch case pins negative rel forever. */
    i64 rel = (i64)target - (i64)site;
    /* 19-bit field: mask rel to 0x7FFFF (FIVE hex digits — the 05:49
     * fix typo'd 0x7FFFFF, letting bits 19-22 ride the <<5 into the
     * opcode (bits 27:24): b.ne -19 emitted 0x5FFFFDA1, SIGILL
     * undefined — caught by the encoding suite's regression case on
     * its first run, after the prior instance's qemu crashes). */
    e->p[site] = (e->p[site] & ~0x00FFFFE0u) | (u32)(((u64)rel & 0x7FFFFu) << 5);
}

/* ---- GPR memory ---- */
static void v_ldr_s(EmA* e, int t, int base, u32 imm12){   /* f32 */
    v_w(e, 0xBD400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void v_str_s(EmA* e, int t, int base, u32 imm12){
    v_w(e, 0xBD000000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void v_ldrb_post(EmA* e, int t, int base, i32 imm9){ /* ldrb wt,[xb],#i */
    /* post-index (writeback) form, base 0x38400400 — measured:
     * ldrb w5,[x19],#1 = 0x38401665 vs ldurb w5,[x19,#1] = 0x38401265.
     * The first-cut WIP encoded the LDURB no-writeback form: the
     * rabitq plane pointers would never advance (the x86 loop's
     * movzx+inc fused into one instruction is what this must be). */
    v_w(e, 0x38400400u | (((u32)imm9 & 0x1FF) << 12) | ((u32)base<<5) | (u32)t);
}
static void v_stp_pre(EmA* e, int t1, int t2, int base, i32 bytes){
    v_w(e, 0xA9800000u | ((((u32)(bytes/8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void v_stp_off(EmA* e, int t1, int t2, int base, u32 off){
    v_w(e, 0xA9000000u | (((u32)(off/8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void v_ldp_off(EmA* e, int t1, int t2, int base, u32 off){
    v_w(e, 0xA9400000u | (((u32)(off/8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void v_ldp_post(EmA* e, int t1, int t2, int base, i32 bytes){
    v_w(e, 0xA8C00000u | ((((u32)(bytes/8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void v_stp_d_off(EmA* e, int t1, int t2, int base, u32 off){
    /* stp dt1, dt2, [base, #off] — the SIMD&FP 64-bit pair form
     * (0x6D000000 base, imm7 scaled by 8; measured: stp d8,d9,[sp,#80]
     * = 0x6d0527e8). The AAPCS64 save of the callee-saved d8-d15 bank. */
    v_w(e, 0x6D000000u | ((((u32)(off/8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void v_ldp_d_off(EmA* e, int t1, int t2, int base, u32 off){
    v_w(e, 0x6D400000u | ((((u32)(off/8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}

/* ---- scalar float ---- */
static void v_fmov_s_w(EmA* e, int s, int w){      /* fmov sn,wn */
    v_w(e, 0x1E270000u | ((u32)w<<5) | (u32)s);
}
static void v_fmov_w_s(EmA* e, int w, int s){     /* fmov wn,sn */
    v_w(e, 0x1E260000u | ((u32)s<<5) | (u32)w);
}
static void v_fmov_ss(EmA* e, int d, int a){      /* fmov sd,sa */
    if (d != a) v_w(e, 0x1E204000u | ((u32)a<<5) | (u32)d);
}
static void v_fadd_s(EmA* e, int d, int a, int b){
    v_w(e, 0x1E202800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void v_fsub_s(EmA* e, int d, int a, int b){
    v_w(e, 0x1E203800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void v_fmul_s(EmA* e, int d, int a, int b){
    v_w(e, 0x1E200800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void v_fdiv_s(EmA* e, int d, int a, int b){
    v_w(e, 0x1E201800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void v_scvtf_s(EmA* e, int s, int w){       /* scvtf sn,wn */
    v_w(e, 0x1E220000u | ((u32)w<<5) | (u32)s);
}

/* ---- NEON ---- */
static void n_ldr_q_post(EmA* e, int t, int base, i32 imm9){
    v_w(e, 0x3CC00400u | (((u32)imm9 & 0x1FF) << 12) | ((u32)base<<5) | (u32)t);
}
static void n_ins_b0(EmA* e, int d, int wn){       /* mov vd.b[0],wn */
    v_w(e, 0x4E011C00u | ((u32)wn<<5) | (u32)d);
}
static void n_ins_d(EmA* e, int d, int idx, int xn){ /* mov vd.d[i],xn */
    v_w(e, 0x4E081C00u | (((u32)(8 | (idx << 4))) << 16) | ((u32)xn<<5) | (u32)d);
}
static void n_dup_b(EmA* e, int d, int vn){        /* dup vd.16b,vn.b[0] */
    v_w(e, 0x4E010400u | ((u32)vn<<5) | (u32)d);
}
static void n_movi0(EmA* e, int d){                /* movi vd.16b,#0 */
    v_w(e, 0x4F00E400u | (u32)d);
}
static void n_and(EmA* e, int d, int a, int b){    /* vd.16b */
    v_w(e, 0x4E201C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_add_s(EmA* e, int d, int a, int b){  /* vd.4s (integer) */
    v_w(e, 0x4EA08400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_addv_s(EmA* e, int d, int v){        /* addv sd,vn.4s */
    v_w(e, 0x4EB1B800u | ((u32)v<<5) | (u32)d);
}
static void n_cmtst_s(EmA* e, int d, int a, int b){/* (va&vb)!=0, .4s */
    v_w(e, 0x4EA08C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_ushr_s(EmA* e, int d, int a, int sh){/* ushr vd.4s,#sh */
    v_w(e, 0x6F000400u | (((u32)(64 - sh) & 0x7F) << 16) | ((u32)a<<5) | (u32)d);
}
static void n_fadd_s4(EmA* e, int d, int a, int b){ /* fadd vd.4s */
    v_w(e, 0x4E20D400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_fsub_s4(EmA* e, int d, int a, int b){
    v_w(e, 0x4EA0D400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_fmul_s4(EmA* e, int d, int a, int b){
    v_w(e, 0x6E20DC00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_faddp_s2(EmA* e, int d, int v){      /* faddp sd,vn.2s */
    v_w(e, 0x7E30D800u | ((u32)v<<5) | (u32)d);
}
static void n_ext(EmA* e, int d, int a, int b, u32 imm4){
    v_w(e, 0x6E000000u | ((u32)b<<16) | (imm4<<11) | ((u32)a<<5) | (u32)d);
}
static void n_fcvtl(EmA* e, int d, int a){         /* fcvtl vd.4s,vn.4h */
    v_w(e, 0x0E217800u | ((u32)a<<5) | (u32)d);
}
static void n_fcvtl2(EmA* e, int d, int a){        /* fcvtl2 vd.4s,vn.8h */
    v_w(e, 0x4E217800u | ((u32)a<<5) | (u32)d);
}

/* red_f over an 8-lane (lo,hi) 4S pair — the jv_red8 tree EXACTLY:
 * b_j = a_j + a_{j+4} (lane-wise FADD), c0=b0+b2/c1=b1+b3 (EXT+FADD),
 * result c0+c1 (scalar-pair FADDP). Emits into sd using vtmp/vtmp2. */
static void red_f8(EmA* e, int sd, int lo, int hi, int vtmp, int vtmp2){
    n_fadd_s4(e, vtmp, lo, hi);        /* [b0..b3] */
    n_ext(e, vtmp2, vtmp, vtmp, 8);     /* [b2,b3,b0,b1] */
    n_fadd_s4(e, vtmp, vtmp, vtmp2);    /* [c0,c1,..] */
    n_faddp_s2(e, sd, vtmp);            /* c0 + c1 */
}

/* ================== arena (jit_vec.c's W^X pattern + item 4's
 * I-cache law: clear_cache BEFORE mprotect(PROT_EXEC)) ================== */
#define JVA_ARENA_CAP  ((size_t)1<<20)
#define JVA_EMIT_CAP   16384
static u8*  jva_arena;
static size_t jva_used;
static int  jva_sealed;

static int jva_open_rw(void){
    if (!jva_arena){
        jva_arena = (u8*)mmap(NULL, JVA_ARENA_CAP, PROT_READ|PROT_WRITE,
                              MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (jva_arena == MAP_FAILED){ jva_arena = NULL; return A_ERR_IO; }
        jva_sealed = 0;
        return A_OK;
    }
    if (jva_sealed){
        if (mprotect(jva_arena, JVA_ARENA_CAP, PROT_READ|PROT_WRITE) != 0)
            return A_ERR_IO;
        jva_sealed = 0;
    }
    return A_OK;
}
static int jva_seal(void){
#if defined(__aarch64__)
    __builtin___clear_cache((char*)jva_arena, (char*)jva_arena + JVA_ARENA_CAP);
#endif
    if (mprotect(jva_arena, JVA_ARENA_CAP, PROT_READ|PROT_EXEC) != 0)
        return A_ERR_IO;
    jva_sealed = 1;
    return A_OK;
}

/* ================== rabitq emitter ==================
 * GPRs: x0=code, x1=q_rot (advances), x23=nblk counter, x19..x22 per-
 * rank plane byte pointers (callee-saved — the plan's four STP pairs;
 * frame 144: GPR pairs [0..63], Qs spill [64], isq [72], invd [76],
 * then the AAPCS64 d8-d15 callee-save pairs at [80..143] — the S/P
 * accumulators LIVE in v8-v15 (d8-d15) and the kernel must preserve
 * the caller's bank (the first differential run's phantom "c" values
 * were the test's own cbits cached in a smashed d-register — pop
 * counts read back as c=0x0000000a-class floats).
 * V: v0/v1 = Q acc halves; v2..v9 = S_k halves; v10..v17 = pop_k
 * halves (u32 lanes); v18/v19 = CMTST patterns ({1,2,4,8} / bit 4-7 of
 * the replicated byte as dword-lane bit 28-31 — the dup trick); v20
 * byte lane, v21 dup, v22/v23 masks, v24 temp, v25/v26 q-block halves.
 * Scalar tail: s0 work, s1 accS, s2 accP, s3/b, s4 pop-f32, s5 const,
 * s20 mbar (RQ_BYTE — dead past the loop; THE FIRST CUT USED s10,
 * which ALIASES v10 = P(0): the accS block's mb load smashed the pop
 * accumulator lane before the P-reduce read it, and addv then
 * float-summed mb's bits as the "pop" — mb=1.0f gave pop=0x3f800000.
 * x86 never sees this class: SysV keeps scalars in GPRs/xmm separate
 * from the ymm accumulator bank; AAPCS64's S-regs ARE V-reg lanes). */
#define RQ_NQ0   0
#define RQ_NQ1   1
#define RQ_S(k)  (2 + 2*(k))
#define RQ_P(k)  (10 + 2*(k))
#define RQ_PATL 18
#define RQ_PATH 19
#define RQ_BYTE 20
#define RQ_MBAR RQ_BYTE
#define RQ_DUP   21
#define RQ_ML    22
#define RQ_MH    23
#define RQ_TMP   24
#define RQ_QL    25
#define RQ_QH    26
#define RQ_FRAME 144

static int jva_emit_rabitq(EmA* e, u32 dim, u32 rank){
    u32 cb   = ((dim + 63) / 64) * 8;
    f32 isq  = 1.0f / sqrtf((f32)((dim + 7) & ~7u));
    f32 invd = 1.0f / (f32)((dim + 7) & ~7u);
    u32 isq_b, invd_b;
    memcpy(&isq_b,  &isq,  4);
    memcpy(&invd_b, &invd, 4);

    /* prologue: the plan's pair law + the AAPCS64 d8-d15 save (the S/P
     * accumulators squat the callee-saved bank; pairs at [80..143]) */
    v_stp_pre(e, 29, 30, 31, -RQ_FRAME);
    v_stp_off(e, 19, 20, 31, 16);
    v_stp_off(e, 21, 22, 31, 32);
    v_stp_off(e, 23, 24, 31, 48);
    v_stp_d_off(e, 8,  9,  31, 80);
    v_stp_d_off(e, 10, 11, 31, 96);
    v_stp_d_off(e, 12, 13, 31, 112);
    v_stp_d_off(e, 14, 15, 31, 128);
    /* x23 = nblk = (dim+7)>>3  (w2 zero-extended!) */
    v_mov32(e, 23, 2);
    v_add_imm(e, 23, 23, 7);
    v_lsr_imm(e, 23, 23, 3);
    /* plane pointers: x19+k = code + 8 + 4*rank + k*cb */
    v_mov_imm(e, 5, 8 + 4*(u64)rank);
    v_add(e, 5, 5, 0);
    for (int k = 0; (u32)k < rank; k++){
        v_add_imm(e, 19 + (int)k, 5, (u32)k * cb);
    }
    /* CMTST patterns */
    v_mov_imm(e, 5, 0x0000000200000001ull);
    n_ins_d(e, RQ_PATL, 0, 5);
    v_mov_imm(e, 5, 0x0000000800000004ull);
    n_ins_d(e, RQ_PATL, 1, 5);
    v_mov_imm(e, 5, 0x0020000000100000ull);
    n_ins_d(e, RQ_PATH, 0, 5);
    v_mov_imm(e, 5, 0x0080000000400000ull);
    n_ins_d(e, RQ_PATH, 1, 5);
    /* zero accumulators */
    n_movi0(e, RQ_NQ0); n_movi0(e, RQ_NQ1);
    for (int k = 0; (u32)k < rank; k++){
        n_movi0(e, RQ_S(k)); n_movi0(e, RQ_S(k)+1);
        n_movi0(e, RQ_P(k)); n_movi0(e, RQ_P(k)+1);
    }
    /* isq/invd consts into the frame */
    v_movz(e, 5, isq_b & 0xFFFF, 0);
    v_movk(e, 5, isq_b >> 16, 1);
    v_fmov_s_w(e, 5, 5);
    v_str_s(e, 5, 31, 72/4);
    v_movz(e, 5, invd_b & 0xFFFF, 0);
    v_movk(e, 5, invd_b >> 16, 1);
    v_fmov_s_w(e, 5, 5);
    v_str_s(e, 5, 31, 76/4);

    size_t loop_top = e->n;
    n_ldr_q_post(e, RQ_QL, 1, 16);
    n_ldr_q_post(e, RQ_QH, 1, 16);
    n_fadd_s4(e, RQ_NQ0, RQ_NQ0, RQ_QL);
    n_fadd_s4(e, RQ_NQ1, RQ_NQ1, RQ_QH);
    for (int k = 0; (u32)k < rank; k++){
        v_ldrb_post(e, 5, 19 + (int)k, 1);
        n_ins_b0(e, RQ_BYTE, 5);
        n_dup_b(e, RQ_DUP, RQ_BYTE);
        n_cmtst_s(e, RQ_ML, RQ_DUP, RQ_PATL);
        n_cmtst_s(e, RQ_MH, RQ_DUP, RQ_PATH);
        n_and(e, RQ_TMP, RQ_QL, RQ_ML);
        n_fadd_s4(e, RQ_S(k), RQ_S(k), RQ_TMP);
        n_and(e, RQ_TMP, RQ_QH, RQ_MH);
        n_fadd_s4(e, RQ_S(k)+1, RQ_S(k)+1, RQ_TMP);
        n_ushr_s(e, RQ_TMP, RQ_ML, 31);
        n_add_s(e, RQ_P(k), RQ_P(k), RQ_TMP);
        n_ushr_s(e, RQ_TMP, RQ_MH, 31);
        n_add_s(e, RQ_P(k)+1, RQ_P(k)+1, RQ_TMP);
    }
    v_subs_imm(e, 23, 23, 1);
    size_t back = v_bcond(e, 1);
    v_patch_bcond(e, back, loop_top);

    /* ---- reductions + scalar tail, the x86 statement order ---- */
    red_f8(e, 0, RQ_NQ0, RQ_NQ1, RQ_TMP, RQ_ML);   /* s0 = Qs */
    v_str_s(e, 0, 31, 64/4);
    for (int k = 0; (u32)k < rank; k++){
        red_f8(e, 0, RQ_S(k), RQ_S(k)+1, RQ_TMP, RQ_ML);
        v_ldr_s(e, RQ_MBAR, 0, (u32)(8 + 4*k)/4);        /* mbar_k */
        v_fmul_s(e, RQ_MBAR, RQ_MBAR, 0);
        if (k == 0) v_fmov_ss(e, 1, RQ_MBAR);
        else        v_fadd_s(e, 1, 1, RQ_MBAR);
    }
    for (int k = 0; (u32)k < rank; k++){
        n_add_s(e, RQ_TMP, RQ_P(k), RQ_P(k)+1);     /* lane sum (int) */
        n_addv_s(e, 0, RQ_TMP);                      /* total pop */
        v_fmov_w_s(e, 5, 0);
        v_scvtf_s(e, 4, 5);                          /* (f32)pop */
        v_ldr_s(e, RQ_MBAR, 0, (u32)(8 + 4*k)/4);
        v_fmul_s(e, RQ_MBAR, RQ_MBAR, 4);
        if (k == 0) v_fmov_ss(e, 2, RQ_MBAR);
        else        v_fadd_s(e, 2, 2, RQ_MBAR);
    }
    v_ldr_s(e, 0, 31, 64/4);                         /* Qs */
    v_ldr_s(e, 3, 31, 72/4);
    v_fmul_s(e, 3, 3, 0);                            /* qs = Qs*inv_sqrt */
    v_ldr_s(e, 5, 0, 0);                             /* r */
    v_fmul_s(e, 5, 5, 3);                            /* a = r*qs */
    v_ldr_s(e, 3, 31, 76/4);
    v_fmul_s(e, 3, 3, 0);                            /* b = Qs*inv_d */
    v_fmov_ss(e, 4, 1); v_fadd_s(e, 4, 4, 1);       /* 2*accS */
    v_fadd_s(e, 5, 5, 4);                            /* t1 */
    v_fmov_ss(e, 4, 2); v_fadd_s(e, 4, 4, 2);       /* 2*accP */
    v_fmul_s(e, 3, 3, 4);                            /* t2 */
    v_fsub_s(e, 5, 5, 3);                            /* num = t1 - t2 */
    v_ldr_s(e, 3, 0, (u32)(8 + 4*rank + rank*cb)/4); /* s3 = ip (item 29) */
    v_fdiv_s(e, 5, 5, 3);                            /* inner = num/ip */
    v_ldr_s(e, 1, 0, 1);                             /* nrm */
    v_fmul_s(e, 1, 1, 1);                            /* nn */
    v_ldr_s(e, 2, 0, 1);
    v_fadd_s(e, 2, 2, 2);                            /* fn */
    v_fmul_s(e, 2, 2, 5);                            /* ni */
    v_fsub_s(e, 1, 1, 2);                            /* res */
    v_fmov_ss(e, 0, 1);                              /* s0 = result */

    v_ldp_d_off(e, 14, 15, 31, 128);
    v_ldp_d_off(e, 12, 13, 31, 112);
    v_ldp_d_off(e, 10, 11, 31, 96);
    v_ldp_d_off(e, 8,  9,  31, 80);
    v_ldp_off(e, 23, 24, 31, 48);
    v_ldp_off(e, 21, 22, 31, 32);
    v_ldp_off(e, 19, 20, 31, 16);
    v_ldp_post(e, 29, 30, 31, RQ_FRAME);
    v_ret(e);
    return vem_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================== f16 emitter ==================
 * x0=f16 ptr, x1=q ptr (both advance), x4 = block counter (caller-
 * saved only — a zero-frame leaf, legal AAPCS64 because the register
 * map stays OUT of the callee-saved d8-d15 bank ENTIRELY: v0-v5 (the
 * accumulators, caller-saved) + v16-v21 (h block, converted x halves,
 * q block halves, temp — the top caller-saved bank). The first cut
 * used v6-v11 (trashing d8-d11 with no prologue — the rabitq ABI bug's
 * sibling, latent because the differential's caller kept no live FP
 * value across the call; a real rerank loop that does would corrupt).
 * V: v0/v1 ip acc halves; v2/v3 x2 acc; v4/v5 q2 acc; v16 h block;
 * v17/v18 converted x halves; v19/v20 q block halves; v21 temp. */
#define F16_H    16
#define F16_XL   17
#define F16_XH   18
#define F16_QL   19
#define F16_QH   20
#define F16_T    21

static int jva_emit_f16(EmA* e, u32 dim, int metric){
    if (metric < A_VEC_L2 || metric > A_VEC_DOT) return A_ERR_CORRUPT;
    int cos = (metric == A_VEC_COSINE);

    v_mov32(e, 4, 2);
    v_add_imm(e, 4, 4, 7);
    v_lsr_imm(e, 4, 4, 3);
    n_movi0(e, 0); n_movi0(e, 1);
    if (cos){ n_movi0(e, 2); n_movi0(e, 3); n_movi0(e, 4); n_movi0(e, 5); }

    size_t loop_top = e->n;
    n_ldr_q_post(e, F16_H, 0, 16);
    n_fcvtl(e, F16_XL, F16_H);
    n_fcvtl2(e, F16_XH, F16_H);
    n_ldr_q_post(e, F16_QL, 1, 16);
    n_ldr_q_post(e, F16_QH, 1, 16);
    if (metric == A_VEC_L2){
        n_fsub_s4(e, F16_T, F16_XL, F16_QL);
        n_fmul_s4(e, F16_T, F16_T, F16_T);
        n_fadd_s4(e, 0, 0, F16_T);
        n_fsub_s4(e, F16_T, F16_XH, F16_QH);
        n_fmul_s4(e, F16_T, F16_T, F16_T);
        n_fadd_s4(e, 1, 1, F16_T);
    } else {
        n_fmul_s4(e, F16_T, F16_XL, F16_QL);
        n_fadd_s4(e, 0, 0, F16_T);
        n_fmul_s4(e, F16_T, F16_XH, F16_QH);
        n_fadd_s4(e, 1, 1, F16_T);
        if (cos){
            n_fmul_s4(e, F16_T, F16_XL, F16_XL);
            n_fadd_s4(e, 2, 2, F16_T);
            n_fmul_s4(e, F16_T, F16_QL, F16_QL);
            n_fadd_s4(e, 4, 4, F16_T);
            n_fmul_s4(e, F16_T, F16_XH, F16_XH);
            n_fadd_s4(e, 3, 3, F16_T);
            n_fmul_s4(e, F16_T, F16_QH, F16_QH);
            n_fadd_s4(e, 5, 5, F16_T);
        }
    }
    v_subs_imm(e, 4, 4, 1);
    size_t back = v_bcond(e, 1);
    v_patch_bcond(e, back, loop_top);

    red_f8(e, 0, 0, 1, F16_T, F16_H);              /* s0 = ip/sumsq */
    if (cos){
        red_f8(e, 1, 2, 3, F16_T, F16_H);          /* s1 = nx */
        red_f8(e, 2, 4, 5, F16_T, F16_H);          /* s2 = nq */
        v_fmul_s(e, 1, 1, 2);                      /* denom */
        v_fdiv_s(e, 0, 0, 1);                      /* c = ip/denom */
        v_movz(e, 5, 0x3F80, 1);                   /* 1.0f bits */
        v_fmov_s_w(e, 3, 5);
        v_fsub_s(e, 0, 3, 0);                      /* 1 - c */
    }
    v_ret(e);
    return vem_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================== public entries ==================
 * a_jit_vec_rabitq/f16 on ARM64 route here (jit_vec.c's dispatch);
 * every failure mode returns A_OK with *fn = NULL — the C reference
 * fallback, the documented degradation. */
static AVecRabitQFn jva_cast_rq(void* p){
    union { void* o; AVecRabitQFn f; } u; u.o = p; return u.f;
}
static AVecF16Fn jva_cast_f16(void* p){
    union { void* o; AVecF16Fn f; } u; u.o = p; return u.f;
}

int a_jit_vec_rabitq_a64(u32 dim, u32 rank_bits, AVecRabitQFn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM || rank_bits < 1 || rank_bits > 4)
        return A_ERR_CORRUPT;
    if (jva_used + JVA_EMIT_CAP > JVA_ARENA_CAP) return A_OK;
    if (jva_open_rw() != A_OK) return A_OK;
    u8 buf[JVA_EMIT_CAP];
    EmA e = { (u32*)buf, 0, JVA_EMIT_CAP/4 };
    if (jva_emit_rabitq(&e, dim, rank_bits) != A_OK){ jva_seal(); return A_OK; }
    memcpy(jva_arena + jva_used, buf, e.n * 4);
    if (jva_seal() != A_OK) return A_OK;
    *fn = jva_cast_rq(jva_arena + jva_used);
    jva_used += (e.n*4 + 63) & ~(size_t)63;
    return A_OK;
}

int a_jit_vec_f16_a64(u32 dim, int metric, AVecF16Fn* fn){
    if (!fn) return A_ERR_CORRUPT;
    *fn = NULL;
    if (dim == 0 || dim > A_VEC_MAX_DIM) return A_ERR_CORRUPT;
    if (metric < A_VEC_L2 || metric > A_VEC_DOT) return A_ERR_CORRUPT;
    if (jva_used + JVA_EMIT_CAP > JVA_ARENA_CAP) return A_OK;
    if (jva_open_rw() != A_OK) return A_OK;
    u8 buf[JVA_EMIT_CAP];
    EmA e = { (u32*)buf, 0, JVA_EMIT_CAP/4 };
    if (jva_emit_f16(&e, dim, metric) != A_OK){ jva_seal(); return A_OK; }
    memcpy(jva_arena + jva_used, buf, e.n * 4);
    if (jva_seal() != A_OK) return A_OK;
    *fn = jva_cast_f16(jva_arena + jva_used);
    jva_used += (e.n*4 + 63) & ~(size_t)63;
    return A_OK;
}

/* ================== the encoding-suite probe ==================
 * Canned instances for tests/test_jit_a64.c's objdump gate. Ids are
 * the suite's contract; returns words written. */
size_t a64vec_enc_case(int id, u32* buf, size_t cap_words)
{
    EmA e = { buf, 0, cap_words };
    switch (id){
        case 0:  v_mov32(&e, 4, 2); break;
        case 1:  v_mov(&e, 3, 1); break;
        case 2:  v_add(&e, 3, 1, 2); break;
        case 3:  v_add_imm(&e, 23, 23, 7); break;
        case 4:  v_subs_imm(&e, 23, 23, 1); break;
        case 5:  v_lsr_imm(&e, 23, 23, 3); break;
        case 6:  v_mov_imm(&e, 5, 0x89ABCDEF01234567ull); break;
        case 7:  v_ldr_s(&e, 10, 0, 2); break;
        case 8:  v_str_s(&e, 5, 31, 16); break;
        case 9:  v_ldrb_post(&e, 5, 19, 1); break;
        case 10: v_stp_pre(&e, 29, 30, 31, -80); break;
        case 11: v_stp_off(&e, 19, 20, 31, 16); break;
        case 12: v_ldp_off(&e, 21, 22, 31, 32); break;
        case 13: v_ldp_post(&e, 29, 30, 31, 80); break;
        case 14: v_fmov_s_w(&e, 3, 3); break;
        case 15: v_fmov_w_s(&e, 3, 3); break;
        case 16: v_fmov_ss(&e, 1, 10); break;
        case 17: v_fadd_s(&e, 3, 1, 2); break;
        case 18: v_fsub_s(&e, 3, 1, 2); break;
        case 19: v_fmul_s(&e, 3, 1, 2); break;
        case 20: v_fdiv_s(&e, 3, 1, 2); break;
        case 21: v_scvtf_s(&e, 3, 3); break;
        case 22: { size_t s = v_bcond(&e, 1); v_patch_bcond(&e, s, e.n); } break;
        case 23: v_ret(&e); break;
        case 24: n_ldr_q_post(&e, 3, 1, 16); break;
        case 25: n_ins_b0(&e, 3, 3); break;
        case 26: n_ins_d(&e, 3, 1, 3); break;
        case 27: n_dup_b(&e, 3, 3); break;
        case 28: n_movi0(&e, 3); break;
        case 29: n_and(&e, 3, 1, 2); break;
        case 30: n_add_s(&e, 3, 1, 2); break;
        case 31: n_addv_s(&e, 3, 3); break;
        case 32: n_cmtst_s(&e, 3, 1, 2); break;
        case 33: n_ushr_s(&e, 3, 1, 31); break;
        case 34: n_fadd_s4(&e, 3, 1, 2); break;
        case 35: n_fsub_s4(&e, 3, 1, 2); break;
        case 36: n_fmul_s4(&e, 3, 1, 2); break;
        case 37: n_faddp_s2(&e, 3, 3); break;
        case 38: n_ext(&e, 3, 1, 1, 8); break;
        case 39: n_fcvtl(&e, 3, 1); break;
        case 40: n_fcvtl2(&e, 3, 1); break;
        case 41: red_f8(&e, 0, 1, 2, 11, 6); break;
        case 42: {  /* loop back-patch regression: negative rel must stay
                     * negative in the 19-bit field (the 0x7FFF-mask bug
                     * turned every back-branch into a +32K forward jump) */
            for (int i = 0; i < 19; i++) v_movz(&e, 3, 0x1234, 0);
            size_t s = v_bcond(&e, 1);
            v_patch_bcond(&e, s, 0); } break;
        case 43: jva_emit_rabitq(&e, 256, 1); break;   /* structural probe */
        case 44: jva_emit_f16(&e, 256, A_VEC_L2); break;
        case 45: v_stp_d_off(&e, 8, 9, 31, 80); break;
        case 46: v_ldp_d_off(&e, 14, 15, 31, 128); break;
        default: return 0;
    }
    return e.n;
}

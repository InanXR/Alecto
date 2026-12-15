/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto JIT, ARM64 (AArch64) emitter — the alpha ARM64 wave.
 *
 * A parallel emitter consuming the SAME IR as the x86-64 emitter in
 * jit.c (include/jit_ir.h: expression trees, linear-scan regalloc,
 * vectorization planner — arch-independent by construction). A64's
 * fixed 4-byte encoding has no VEX/REX/ModRM/SIB: the emitter pushes
 * u32 words with fixed bit fields. Every encoding below was derived
 * from words MEASURED with this box's aarch64-linux-gnu binutils; the
 * encoding suite (tests/test_jit_a64.c) asserts the disassembly of
 * every helper against the intended instruction — it is this file's
 * gate, selftest-grade, runnable on the x86 host.
 *
 * ============================ kernel ABI ============================
 * AAPCS64: void kernel(const u64* keys, const u64* vals, u64 n, AQOut* out)
 *   x0=keys x1=vals x2=n x3=out — the C ABI already lands the args in
 * the right registers; no x86 rdi->rbx dance. Copied to callee-saved:
 *
 *   x19=keys  x20=vals  x21=n  x22=out  x23=rowidx(i)  x24=nmatch
 *   scratch x0-x7      predicate vregs x8-x15      xzr=x31
 *   hybrid: x4=iters, x5/x7=mask lane bits, x6=block rowidx
 *   div/mod + big-const scratch: x0 (never a pool reg — the same law
 *   as x86's rax/rcx/rdx discipline, see jit.c's pool_scalar note)
 *
 * Prologue (item 5, the pair law): STP x29,x30 / x19,x20 / x21,x22 /
 * x23,x24 — four pair-saves, half x86's stack traffic; epilogue LDP
 * pairs + RET. Frame: [sp+0..63] the pairs, [sp+64..127] the eight
 * u64 aggregate accumulators (scalar/hybrid).
 *
 * DIV/MOD law: ev()'s x/0 = x%0 = 0 (exec.c) is NATIVE on A64 —
 * UDIV/SDIV do not trap on a zero divisor, they return 0. The
 * emitted IR_DIV is one UDIV. IR_MOD spells the law out:
 * cmp b,0; q=UDIV(a,b); m=MSUB(q,b,a); CSEL m,xzr,m,EQ — because
 * a%0 must be 0, not a-(0*b)=a. The emitted divide is UDIV
 * (unsigned): ev() and the x86 kernel divide unsigned (C u64 '/' and
 * DIV r/m64); SDIV would diverge on high-bit operands and break the
 * byte-identical differential. Both SDIV and UDIV share the no-trap
 * result-0 law — the plan's "a64_sdiv" item lands as UDIV, the doc
 * you are reading.
 *
 * ======================= the NEON vector paths =======================
 * 128-bit = 2xu64 lanes (vs AVX2's 4): the outer loop doubles, the
 * honest-gap law. The plan's mapping table, as landed:
 *   AND/ORR/EOR/ADD/SUB (2D) map 1:1. BSL for the blend.
 *   Unsigned compares are NATIVE (CMHI/CMHS) — the x86 emitter's
 *   sign-bias dance (ysign xor before vpcmpgtq) is unnecessary; masks
 *   are all-ones per true lane, identical downstream math.
 *   VMOVMSKPD has no NEON equivalent: the hybrid extracts each 64-bit
 *   lane to a GPR (MOV Xn, Vd.D[i]) and tests bit 0 — 2-3 A64
 *   instructions where AVX2 needs 1 (the plan's flagged hardest gap).
 *   RaBitQ popcount: CNT's u8-lane accumulation overflows (nblk up to
 *   192 blocks x 8 bits > 255) against A_VEC_MAX_DIM=1536 — pop rides
 *   the CMTST lane masks instead (jit_vec_a64.c, documented there).
 *
 * Branches patch with rel19 (b.cond) / rel26 (b) after emission,
 * mirroring jit.c's patch discipline. */
#include "jit_ir.h"
#include <string.h>

/* A64 condition codes; x86 CC_* map: CC_E->EQ CC_NE->NE CC_B->LO(CC)
 * CC_AE->HS(CS) CC_BE->LS CC_A->HI (jit.c's CC enum, unsigned law). */
enum {
    A64_EQ=0, A64_NE=1, A64_CS=2, A64_CC=3, A64_MI=4, A64_PL=5,
    A64_VS=6, A64_VC=7, A64_HI=8, A64_LS=9, A64_GE=10, A64_LT=11,
    A64_GT=12, A64_LE=13
};

/* ================== emitter ==================
 * EmA64 per the plan: u32 words; n/cap in words; overflow detected via
 * em64_ok (jit_vec.c's bounded discipline — the x86 Em relies on the
 * caller's A_JIT_RESERVE pre-check alone, A64 carries its own cap). */
typedef struct { u32* p; size_t n; size_t cap; } EmA64;

static void e_w(EmA64* e, u32 w){
    if (e->n < e->cap) e->p[e->n] = w;
    e->n++;
}
static int em64_ok(const EmA64* e){ return e->n <= e->cap; }

#define XZR 31
#define A64_RK 19   /* keys   */
#define A64_RV 20   /* vals   */
#define A64_RN 21   /* n      */
#define A64_RO 22   /* out    */
#define A64_RI 23   /* rowidx */
#define A64_RM 24   /* nmatch */

/* ================= scalar data-processing ================= */
static void a64_add(EmA64* e, int d, int a, int b){      /* add xd,xa,xb */
    e_w(e, 0x8B000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_add_sh(EmA64* e, int d, int a, int b, int st, int sh){
    /* add xd,xa,xb{,lsl|lsr|asr #sh} — the shift-as-operand form.
     * st: 0=lsl 1=lsr 2=asr (A64 has no ror operand for add). */
    e_w(e, 0x8B000000u | ((u32)st<<22) | ((u32)b<<16) | ((u32)sh<<10)
            | ((u32)a<<5) | (u32)d);
}
static void a64_add_imm(EmA64* e, int d, int a, u32 imm12){
    e_w(e, 0x91000000u | (imm12<<10) | ((u32)a<<5) | (u32)d);
}
static void a64_sub(EmA64* e, int d, int a, int b){
    e_w(e, 0xCB000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_sub_imm(EmA64* e, int d, int a, u32 imm12){
    e_w(e, 0xD1000000u | (imm12<<10) | ((u32)a<<5) | (u32)d);
}
static void a64_subs(EmA64* e, int d, int a, int b){     /* sets flags */
    e_w(e, 0xEB000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_subs_imm(EmA64* e, int d, int a, u32 imm12){
    e_w(e, 0xF1000000u | (imm12<<10) | ((u32)a<<5) | (u32)d);
}
static void a64_cmp(EmA64* e, int a, int b){            /* subs xzr,xa,xb */
    a64_subs(e, XZR, a, b);
}
static void a64_cmp_imm(EmA64* e, int a, u32 imm12){
    a64_subs_imm(e, XZR, a, imm12);
}
static void a64_and(EmA64* e, int d, int a, int b){
    e_w(e, 0x8A000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_orr(EmA64* e, int d, int a, int b){
    e_w(e, 0xAA000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_eor(EmA64* e, int d, int a, int b){
    e_w(e, 0xCA000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_tst(EmA64* e, int a, int b){            /* ands xzr,xa,xb */
    e_w(e, 0xEA000000u | ((u32)b<<16) | ((u32)a<<5) | (u32)XZR);
}
static void a64_mov(EmA64* e, int d, int a){            /* orr xd,xzr,xa */
    if (d != a) a64_orr(e, d, XZR, a);
}
static void a64_neg(EmA64* e, int d, int a){            /* sub xd,xzr,xa */
    a64_sub(e, d, XZR, a);
}

/* ================= wide immediates ================= */
static void a64_movz(EmA64* e, int d, u32 imm16, int hw){
    e_w(e, 0xD2800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
static void a64_movn(EmA64* e, int d, u32 imm16, int hw){
    e_w(e, 0x92800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
static void a64_movk(EmA64* e, int d, u32 imm16, int hw){
    e_w(e, 0xF2800000u | ((u32)hw<<21) | (imm16<<5) | (u32)d);
}
/* movz/movk expansion — the A64 mov_r_imm64. Fast paths: 0, ~0, a
 * single 16-bit chunk at any halfword (movz), or the inverse of one
 * (movn). Worst case movz + up to 3 movk. */
static void a64_mov_imm(EmA64* e, int d, u64 v){
    u64 c = ~v;
    if (v == 0){ a64_movz(e, d, 0, 0); return; }
    if (v == ~0ULL){ a64_movn(e, d, 0, 0); return; }
    for (int hw = 0; hw < 4; hw++){
        u64 chunk = (v >> (16*hw)) & 0xFFFFull;
        if (chunk && (v & ~(0xFFFFull << (16*hw))) == 0){
            a64_movz(e, d, (u32)chunk, hw); return;
        }
    }
    for (int hw = 0; hw < 4; hw++){
        u64 cchunk = (c >> (16*hw)) & 0xFFFFull;
        if (cchunk && (c & ~(0xFFFFull << (16*hw))) == 0){
            a64_movn(e, d, (u32)cchunk, hw); return;
        }
    }
    int first = 1;
    for (int hw = 0; hw < 4; hw++){
        u32 chunk = (u32)((v >> (16*hw)) & 0xFFFFu);
        if (first){ a64_movz(e, d, chunk, hw); first = 0; }
        else if (chunk) a64_movk(e, d, chunk, hw);
    }
}

/* ---- logical immediate (N:immr:imms) ----
 * Measured decoder: at N=1 the value is ROR((1<<w)-1, immr), a single
 * ones-run in a 64-bit element. Covers exactly the emitter's constant
 * class — the MODC masks (2^k-1), sign bits, single bits. Verified on
 * GNU as across 13 measured samples; the suite re-verifies the bits. */
static int a64_logimm(u64 v, u32* immr, u32* imms){
    if (v == 0 || v == ~0ULL) return 0;
    int t = __builtin_ctzll(v);
    u64 rot = t ? ((v >> t) | (v << (64 - t))) : v;
    int w = __builtin_ctzll(~rot);
    if (w <= 0 || w >= 64 || rot != ((1ULL << w) - 1ULL)) return 0;
    *immr = (u32)((64 - t) & 63);
    *imms = (u32)(w - 1);
    return 1;
}
static void a64_and_imm(EmA64* e, int d, int a, u64 v, int scratch){
    u32 immr, imms;
    if (a64_logimm(v, &immr, &imms)){
        e_w(e, 0x92000000u | (1u<<22) | (immr<<16) | (imms<<10)
                | ((u32)a<<5) | (u32)d);
        return;
    }
    /* not a bitmask pattern: movz/movk the mask into the scratch and
     * AND reg-reg — x86's big-mask path (jit.c IR_MODC) exactly. */
    if (d != a) a64_mov(e, d, a);
    a64_mov_imm(e, scratch, v);
    a64_and(e, d, d, scratch);
}

/* ================= multiply / divide ================= */
static void a64_madd(EmA64* e, int d, int a, int b, int c){ /* d=a*b+c */
    e_w(e, 0x9B000000u | ((u32)b<<16) | ((u32)c<<10) | ((u32)a<<5) | (u32)d);
}
static void a64_mul(EmA64* e, int d, int a, int b){      /* madd ..,xzr */
    a64_madd(e, d, a, b, XZR);
}
static void a64_msub(EmA64* e, int d, int a, int b, int c){ /* d=c-a*b */
    e_w(e, 0x9B008000u | ((u32)b<<16) | ((u32)c<<10) | ((u32)a<<5) | (u32)d);
}
static void a64_udiv(EmA64* e, int d, int a, int b){
    /* ARM divide: no div-by-zero trap, result 0 — ev()'s x/0=0 law is
     * native. UDIV (unsigned) to match ev()/x86 DIV (see header note). */
    e_w(e, 0x9AC00800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}

/* ================= shifts ================= */
static void a64_lslv(EmA64* e, int d, int a, int b){    /* lsl xd,xa,xb */
    e_w(e, 0x9AC02000u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_lsrv(EmA64* e, int d, int a, int b){
    e_w(e, 0x9AC02400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_lsl_imm(EmA64* e, int d, int a, int sh){ /* ubfm alias */
    /* lsl #sh = ubfm xd,xa,#(64-sh),#(63-sh) */
    e_w(e, 0xD3400000u | ((u32)((64 - sh) & 63) << 16)
            | ((u32)(63 - sh) << 10) | ((u32)a<<5) | (u32)d);
}
static void a64_lsr_imm(EmA64* e, int d, int a, int sh){
    e_w(e, 0xD3400000u | ((u32)(sh & 63) << 16) | ((u32)63 << 10)
            | ((u32)a<<5) | (u32)d);
}

/* ================= CSEL / CCMP (item 2) =================
 * The branchless predicate workhorse. CSEL: one instruction, no flags
 * side-effect. CCMP chains comparisons without branches. CSET (CSINC)
 * is the 0-or-1 the setcc+movzx pairs produce on x86 — one word here. */
static void a64_csel(EmA64* e, int d, int a, int b, int cond){
    e_w(e, 0x9A800000u | ((u32)b<<16) | ((u32)cond<<12) | ((u32)a<<5) | (u32)d);
}
static void a64_csinc(EmA64* e, int d, int a, int b, int cond){
    e_w(e, 0x9A800400u | ((u32)b<<16) | ((u32)cond<<12) | ((u32)a<<5) | (u32)d);
}
static void a64_cset(EmA64* e, int d, int cond){        /* csinc xd,xzr,xzr,!c */
    a64_csinc(e, d, XZR, XZR, cond ^ 1);
}
static void a64_csetm(EmA64* e, int d, int cond){      /* csinv xd,xzr,xzr,!c */
    e_w(e, 0xDA800000u | (XZR<<16) | ((u32)(cond^1)<<12) | (XZR<<5) | (u32)d);
}
static void a64_ccmp(EmA64* e, int a, int b, u32 nzcv, int cond){
    e_w(e, 0xFA400000u | ((u32)b<<16) | ((u32)cond<<12) | ((u32)a<<5) | nzcv);
}
static void a64_ccmp_imm(EmA64* e, int a, u32 imm5, u32 nzcv, int cond){
    e_w(e, 0xFA400800u | (imm5<<16) | ((u32)cond<<12) | ((u32)a<<5) | nzcv);
}

/* ================= loads / stores =================
 * imm12 forms are hardware-scaled (x:8, w/s:4, b:1). Register-offset
 * forms are NOT: plain [Xn,Xm] is a byte offset — measured
 * (ldr x3,[x1,x2] = 0xf8626823 vs ldr x3,[x1,x2,lsl #3] =
 * 0xf8627823; the S bit 12 is the scale-by-access-size switch).
 * keys[rowidx] needs element addressing, so the rr helpers emit the
 * lsl #3 form. (The first-cut WIP froze the unscaled spelling into
 * the suite — caught on adoption audit before any hardware run.) */
static void a64_ldr(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0xF9400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_rr(EmA64* e, int t, int base, int idx){ /* [base,idx*8] */
    e_w(e, 0xF8607800u | ((u32)idx<<16) | ((u32)base<<5) | (u32)t);
}
static void a64_str(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0xF9000000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_str_rr(EmA64* e, int t, int base, int idx){ /* [base,idx*8] */
    e_w(e, 0xF8207800u | ((u32)idx<<16) | ((u32)base<<5) | (u32)t);
}
static void a64_ldrb(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0x39400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_ldrb_rr(EmA64* e, int t, int base, int idx){
    e_w(e, 0x38606800u | ((u32)idx<<16) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr32(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0xB9400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_s(EmA64* e, int t, int base, u32 imm12){  /* f32 lane */
    e_w(e, 0xBD400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_str_s(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0xBD000000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_q(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0x3DC00000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_str_q(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0x3D800000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_q_rr(EmA64* e, int t, int base, int idx){
    e_w(e, 0x3CE06800u | ((u32)idx<<16) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_q_post(EmA64* e, int t, int base, i32 imm9){
    e_w(e, 0x3CC00400u | (((u32)imm9 & 0x1FF) << 12) | ((u32)base<<5) | (u32)t);
}
static void a64_ldr_d(EmA64* e, int t, int base, u32 imm12){
    e_w(e, 0xFD400000u | (imm12<<10) | ((u32)base<<5) | (u32)t);
}

/* ================= STP / LDP (the pair law) ================= */
static void a64_stp_pre(EmA64* e, int t1, int t2, int base, i32 imm7_8){
    /* stp t1,t2,[base,#imm]! — imm7_8: bytes/8, signed, pre-decrement */
    e_w(e, 0xA9800000u | ((((u32)(imm7_8 / 8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void a64_ldp_post(EmA64* e, int t1, int t2, int base, i32 imm7_8){
    e_w(e, 0xA8C00000u | ((((u32)(imm7_8 / 8)) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void a64_stp_off(EmA64* e, int t1, int t2, int base, u32 off){
    /* stp t1,t2,[base,#off] — off multiple of 8 */
    e_w(e, 0xA9000000u | (((u32)(off / 8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void a64_ldp_off(EmA64* e, int t1, int t2, int base, u32 off){
    e_w(e, 0xA9400000u | (((u32)(off / 8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void a64_stp_d_off(EmA64* e, int t1, int t2, int base, u32 off){
    /* stp dt1,dt2,[base,#off] — the SIMD&FP 64-bit pair form
     * (0x6D000000 base, imm7 scaled by 8: stp d8,d9,[sp,#80] =
     * 0x6d0527e8, measured). The AAPCS64 callee-save of d8-d15. */
    e_w(e, 0x6D000000u | (((u32)(off / 8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}
static void a64_ldp_d_off(EmA64* e, int t1, int t2, int base, u32 off){
    e_w(e, 0x6D400000u | (((u32)(off / 8) & 0x7F) << 15)
            | ((u32)t2<<10) | ((u32)base<<5) | (u32)t1);
}

/* ================= scalar float ================= */
static void a64_fmov_s_w(EmA64* e, int s, int w){        /* fmov sn,wn */
    e_w(e, 0x1E270000u | ((u32)w<<5) | (u32)s);
}
static void a64_fmov_w_s(EmA64* e, int w, int s){
    e_w(e, 0x1E260000u | ((u32)s<<5) | (u32)w);
}
static void a64_fmov_d_x(EmA64* e, int d, int x){       /* fmov dn,xn */
    e_w(e, 0x9E670000u | ((u32)x<<5) | (u32)d);
}
static void a64_fadd_s(EmA64* e, int d, int a, int b){
    e_w(e, 0x1E202800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_fsub_s(EmA64* e, int d, int a, int b){
    e_w(e, 0x1E203800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_fmul_s(EmA64* e, int d, int a, int b){
    e_w(e, 0x1E200800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_fdiv_s(EmA64* e, int d, int a, int b){
    e_w(e, 0x1E201800u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void a64_scvtf_s(EmA64* e, int s, int w){        /* scvtf sn,wn */
    e_w(e, 0x1E220000u | ((u32)w<<5) | (u32)s);
}

/* ================= branches ================= */
static size_t a64_b(EmA64* e){                          /* b .; site = word idx */
    e_w(e, 0x14000000u);
    return e->n - 1;
}
static size_t a64_bcond(EmA64* e, int cond){
    e_w(e, 0x54000000u | ((u32)cond << 0));
    return e->n - 1;
}
static size_t a64_bl(EmA64* e){
    e_w(e, 0x94000000u);
    return e->n - 1;
}
static size_t a64_cbz(EmA64* e, int t){
    e_w(e, 0xB4000000u | ((u32)t << 0));
    return e->n - 1;
}
static size_t a64_tbz(EmA64* e, int t, int bit){
    e_w(e, 0x36000000u | ((u32)(t >> 5) << 31) | ((u32)(bit & 31) << 19)
            | ((u32)t << 0));
    return e->n - 1;
}
static void a64_ret(EmA64* e){ e_w(e, 0xD65F03C0u); }
static void a64_br(EmA64* e, int n){ e_w(e, 0xD61F0000u | ((u32)n<<5)); }
/* patch: site is the WORD index of the branch; target the word index */
static void a64_patch_b(EmA64* e, size_t site, size_t target){
    i64 rel = (i64)target - (i64)site;
    e->p[site] = (e->p[site] & 0xFC000000u) | (u32)((rel) & 0x03FFFFFFu);
}
static void a64_patch_bcond(EmA64* e, size_t site, size_t target){
    i64 rel = (i64)target - (i64)site;
    e->p[site] = (e->p[site] & ~0x00FFFFE0u)
               | (u32)(((u64)(rel) & 0x7FFFFu) << 5);
}
static void a64_patch_cbz(EmA64* e, size_t site, size_t target){
    a64_patch_bcond(e, site, target);   /* same imm19 slot */
}
static void a64_patch_tbz(EmA64* e, size_t site, size_t target){
    i64 rel = (i64)target - (i64)site;
    e->p[site] = (e->p[site] & ~0x0007FFE0u)
               | (u32)(((u64)(rel) & 0x3FFFu) << 5);
}

/* ================= NEON encoders ================= */
static void n_movi_b(EmA64* e, int d, u32 imm8){        /* movi vd.16b,#i */
    /* 0x4F00E400 base: cmode=1110 (bits 15:12) + fixed 01 (bits 11:10);
     * imm8 split abc(18:16):defgh(9:5) — measured 0x4F00E423/#1,
     * 0x4F07E7E3/#0xff. */
    e_w(e, 0x4F00E400u | ((imm8 >> 5) << 16) | ((imm8 & 0x1F) << 5) | (u32)d);
}
static void n_ins_d(EmA64* e, int d, int idx, int xn){  /* mov vd.d[i],xn */
    e_w(e, 0x4E081C00u | (((u32)(8 | (idx << 4))) << 16) | ((u32)xn<<5) | (u32)d);
}
static void n_ins_b0(EmA64* e, int d, int wn){          /* mov vd.b[0],wn */
    e_w(e, 0x4E011C00u | ((u32)wn<<5) | (u32)d);
}
static void n_umov_d(EmA64* e, int xd, int v, int idx){ /* mov xd,vn.d[i] */
    e_w(e, 0x4E083C00u | (((u32)(8 | (idx << 4))) << 16) | ((u32)v<<5) | (u32)xd);
}
static void n_umov_s(EmA64* e, int wd, int v, int idx){ /* mov wd,vn.s[i] */
    e_w(e, 0x0E043C00u | (((u32)(4 | (idx << 3))) << 16) | ((u32)v<<5) | (u32)wd);
}
static void n_dup_d_gpr(EmA64* e, int d, int xn){       /* dup vd.2d,xn */
    e_w(e, 0x4E080C00u | ((u32)xn<<5) | (u32)d);
}
static void n_dup_b(EmA64* e, int d, int v){            /* dup vd.16b,vn.b[0] */
    e_w(e, 0x4E010400u | ((u32)v<<5) | (u32)d);
}
static void n_dup_d(EmA64* e, int d, int v, int idx){    /* dup vd.2d,vn.d[i] */
    e_w(e, 0x4E080400u | (((u32)(8 | (idx << 4))) << 16) | ((u32)v<<5) | (u32)d);
}
static void n_and(EmA64* e, int d, int a, int b){
    e_w(e, 0x4E201C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_orr(EmA64* e, int d, int a, int b){
    e_w(e, 0x4EA01C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_eor(EmA64* e, int d, int a, int b){
    e_w(e, 0x6E201C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_bsl(EmA64* e, int sel, int a, int b){     /* sel = sel?a:b */
    e_w(e, 0x6E601C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)sel);
}
static void n_add_d(EmA64* e, int d, int a, int b){
    e_w(e, 0x4EE08400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_sub_d(EmA64* e, int d, int a, int b){
    e_w(e, 0x6EE08400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_add_s(EmA64* e, int d, int a, int b){
    e_w(e, 0x4EA08400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_addv_s(EmA64* e, int d, int v){           /* addv sd,vn.4s */
    e_w(e, 0x4EB1B800u | ((u32)v<<5) | (u32)d);
}
static void n_cmeq_d(EmA64* e, int d, int a, int b){
    e_w(e, 0x6EE08C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_cmhi_d(EmA64* e, int d, int a, int b){    /* a > b unsigned */
    e_w(e, 0x6EE03400u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_cmhs_d(EmA64* e, int d, int a, int b){    /* a >= b unsigned */
    e_w(e, 0x6EE03C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_cmtst_s(EmA64* e, int d, int a, int b){   /* (a&b)!=0 */
    e_w(e, 0x4EA08C00u | ((u32)b<<16) | ((u32)a<<5) | (u32)d);
}
static void n_mvn(EmA64* e, int d, int a){              /* not vd.16b,vn */
    e_w(e, 0x6E205800u | ((u32)a<<5) | (u32)d);
}
static void n_ushr_d(EmA64* e, int d, int a, int sh){   /* ushr vd.2d,va,#sh */
    e_w(e, 0x6F000400u | (((u32)(128 - sh) & 0x7F) << 16) | ((u32)a<<5) | (u32)d);
}
static void n_ext(EmA64* e, int d, int a, int b, u32 imm4){
    e_w(e, 0x6E000000u | ((u32)b<<16) | (imm4<<11) | ((u32)a<<5) | (u32)d);
}
static void n_faddp_s2(EmA64* e, int d, int v){         /* faddp sd,vn.2s */
    e_w(e, 0x7E30D800u | ((u32)v<<5) | (u32)d);
}
static void n_cnt(EmA64* e, int d, int a){
    e_w(e, 0x4E205800u | ((u32)a<<5) | (u32)d);
}

/* ================= IR -> A64 words =================
 * The same lowering jit.c's emit_ir performs, one IR op at a time;
 * rowidx is a GPR number, colbase_k/colbase_v the column base regs.
 * Result lands in phys[root]. Pool regs x8-x15; scratch x0 (div/mod
 * + big masks — never a pool reg, the rax/rcx/rdx law carried over). */
static int emit_ir_a64(EmA64* e, IRCtx* c, u8* phys, int rowidx,
                       int colbase_k, int colbase_v)
{
    for (int i = 0; i < c->n; i++){
        IRIns* in = &c->ins[i];
        int d = phys[in->dst];
        int a = in->a < c->nv ? phys[in->a] : 0;
        int b = in->b < c->nv ? phys[in->b] : 0;
        switch (in->op){
            case IR_LOADK:
                a64_mov_imm(e, d, in->imm);
                break;
            case IR_COL:
                a64_ldr_rr(e, d, (int)in->imm == COL_K ? colbase_k : colbase_v,
                           rowidx);
                break;
            case IR_ADD: a64_add(e, d, a, b); break;
            case IR_SUB: a64_sub(e, d, a, b); break;
            case IR_MUL: a64_mul(e, d, a, b); break;
            case IR_DIV:
                /* UDIV: b==0 -> 0 natively — ev()'s x/0=0 law, no branch
                 * where x86 needs test/jz around DIV. */
                a64_udiv(e, d, a, b);
                break;
            case IR_MOD: {
                /* x%0 == 0 (ev law): native MSUB gives a-0*b = a, so the
                 * zero-divisor select is explicit. CSEL closes it
                 * branchless — flags from the leading CMP survive UDIV
                 * and MSUB (neither writes NZCV). */
                a64_cmp_imm(e, b, 0);
                a64_udiv(e, 0, a, b);          /* q = a/b (0 if b==0) */
                a64_msub(e, d, 0, b, a);       /* d = a - q*b */
                a64_csel(e, d, XZR, d, A64_EQ);/* b==0 -> 0 */
                break;
            }
            case IR_DIVC:
                if (d != a) a64_mov(e, d, a);
                if (in->imm) a64_lsr_imm(e, d, d, (int)in->imm);
                break;
            case IR_MODC:
                /* mask = d-1; AND #0 handles %1. 2^k-1 masks are
                 * logical immediates (one word); anything else rides
                 * the scratch — x86's imm32 sign-extension workaround
                 * does not exist on A64 (movz/movk has no sign trap). */
                if (in->imm == 0){
                    a64_movz(e, d, 0, 0);
                } else {
                    a64_and_imm(e, d, a, in->imm, 0);
                }
                break;
            case IR_EQ: a64_cmp(e, a, b); a64_cset(e, d, A64_EQ); break;
            case IR_NE: a64_cmp(e, a, b); a64_cset(e, d, A64_NE); break;
            case IR_LT: a64_cmp(e, a, b); a64_cset(e, d, A64_CC); break;
            case IR_LE: a64_cmp(e, a, b); a64_cset(e, d, A64_LS); break;
            case IR_GT: a64_cmp(e, a, b); a64_cset(e, d, A64_HI); break;
            case IR_GE: a64_cmp(e, a, b); a64_cset(e, d, A64_CS); break;
            case IR_AND: a64_and(e, d, a, b); break;
            case IR_OR:  a64_orr(e, d, a, b); break;
            case IR_NOT:
                /* NOT tests its OPERAND (a), never the dead dst — the
                 * x86 v2.0 lesson (jit.c's IR_NOT comment) holds here. */
                a64_cmp_imm(e, a, 0);
                a64_cset(e, d, A64_EQ);
                break;
        }
    }
    return A_OK;
}

/* ================= shared kernel frames ================= */
/* AQOut: agg[8] at 0..63, nmatch at 64, star_k 72, star_v 80, cap 88 */
/* Frame law (scalar/hybrid): [sp+0..63] GPR pairs, [sp+64..127] the
 * eight u64 aggregate accumulators, [sp+128..191] the AAPCS64 d8-d15
 * callee-save pairs. Fullvec keeps accs in V regs: 64-byte GPR pair
 * region + 64-byte d-save region = frame 128. */
#define A64_FRAMESZ   192
#define A64_ACC_OFF   64

static void a64_prologue(EmA64* e, int framesz){
    /* the plan's pair law: STP x29,x30 / x19,x20 / x21,x22 / x23,x24,
     * then the AAPCS64 callee-save of d8-d15 (the fullvec/hybrid
     * vector machinery — expression stack, masks, accumulators —
     * lives in v1..v31 and MUST NOT leak through d8-d15; the scalar
     * kernel saves them too for one uniform frame law: 4 GPR pairs +
     * 4 D pairs at [framesz-64 .. framesz-8]). */
    a64_stp_pre(e, 29, 30, 31, -framesz);
    a64_stp_off(e, 19, 20, 31, 16);
    a64_stp_off(e, 21, 22, 31, 32);
    a64_stp_off(e, 23, 24, 31, 48);
    a64_stp_d_off(e, 8,  9,  31, (u32)framesz - 64);
    a64_stp_d_off(e, 10, 11, 31, (u32)framesz - 48);
    a64_stp_d_off(e, 12, 13, 31, (u32)framesz - 32);
    a64_stp_d_off(e, 14, 15, 31, (u32)framesz - 16);
    a64_mov(e, A64_RK, 0);   /* keys */
    a64_mov(e, A64_RV, 1);   /* vals */
    a64_mov(e, A64_RN, 2);   /* n    */
    a64_mov(e, A64_RO, 3);   /* out  */
}
static void a64_epilogue(EmA64* e, int framesz){
    a64_ldp_d_off(e, 14, 15, 31, (u32)framesz - 16);
    a64_ldp_d_off(e, 12, 13, 31, (u32)framesz - 32);
    a64_ldp_d_off(e, 10, 11, 31, (u32)framesz - 48);
    a64_ldp_d_off(e, 8,  9,  31, (u32)framesz - 64);
    a64_ldp_off(e, 23, 24, 31, 48);
    a64_ldp_off(e, 21, 22, 31, 32);
    a64_ldp_off(e, 19, 20, 31, 16);
    a64_ldp_post(e, 29, 30, 31, framesz);
    a64_ret(e);
}
static void a64_zero_accs(EmA64* e){
    /* 8 u64 accs at [sp+64..127] — four STP xzr pairs (x86 needs nine
     * stores; the pair law pays again) */
    a64_stp_off(e, XZR, XZR, 31, A64_ACC_OFF);
    a64_stp_off(e, XZR, XZR, 31, A64_ACC_OFF + 16);
    a64_stp_off(e, XZR, XZR, 31, A64_ACC_OFF + 32);
    a64_stp_off(e, XZR, XZR, 31, A64_ACC_OFF + 48);
}

/* scalar agg + star block — mirrors jit.c's emit_agg_block statement
 * for statement (nmatch in x24; scratch x0..x3 + x8/x9 — IR values
 * are dead at this point in both the scalar and hybrid kernels). */
static void emit_agg_block_a64(EmA64* e, const AQuery* q, int rowidx,
                               int kb, int vb)
{
    a64_add_imm(e, A64_RM, A64_RM, 1);              /* nmatch++ */
    for (u8 a = 0; a < q->aggs_n; a++){
        int col = q->aggs[a].col == COL_K ? kb : vb;
        a64_ldr_rr(e, 0, col, rowidx);              /* x0 = val */
        switch (q->aggs[a].kind){
            case AGG_SUM: case AGG_AVG:
                a64_ldr(e, 1, 31, (u32)(A64_ACC_OFF/8 + a));
                a64_add(e, 1, 1, 0);
                a64_str(e, 1, 31, (u32)(A64_ACC_OFF/8 + a));
                break;
            case AGG_COUNT:
                break;   /* == nmatch; epilogue stores it */
            case AGG_MIN:
            case AGG_MAX: {
                a64_cmp_imm(e, A64_RM, 1);          /* first match? */
                a64_ldr(e, 1, 31, (u32)(A64_ACC_OFF/8 + a));  /* acc */
                size_t j_first = a64_bcond(e, A64_EQ);
                a64_cmp(e, 0, 1);                   /* cmp val, acc */
                if (q->aggs[a].kind == AGG_MIN)
                    a64_csel(e, 1, 0, 1, A64_CC);   /* val<acc ? val : acc */
                else
                    a64_csel(e, 1, 0, 1, A64_HI);   /* val>acc ? val : acc */
                size_t j_end = a64_b(e);
                a64_patch_bcond(e, j_first, e->n);
                a64_mov(e, 1, 0);
                a64_patch_b(e, j_end, e->n);
                a64_str(e, 1, 31, (u32)(A64_ACC_OFF/8 + a));
                break;
            }
        }
    }
    if (q->star){
        /* if (out->star_k && out->star_v && nmatch <= out->star_cap) */
        a64_ldr(e, 0, A64_RO, 72/8);
        size_t j_null = a64_cbz(e, 0);
        a64_ldr(e, 1, A64_RO, 80/8);
        size_t j_null2 = a64_cbz(e, 1);
        a64_ldr(e, 2, A64_RO, 88/8);                /* cap */
        a64_cmp(e, A64_RM, 2);
        size_t j_cap = a64_bcond(e, A64_HI);
        a64_ldr_rr(e, 8, kb, rowidx);               /* k */
        a64_ldr_rr(e, 9, vb, rowidx);               /* v */
        a64_sub_imm(e, 3, A64_RM, 1);               /* nmatch-1 (scaled) */
        a64_str_rr(e, 8, 0, 3);                     /* star_k[n-1] */
        a64_str_rr(e, 9, 1, 3);                     /* star_v[n-1] */
        size_t j_end = a64_b(e);
        a64_patch_cbz(e, j_null, e->n);
        a64_patch_cbz(e, j_null2, e->n);
        a64_patch_bcond(e, j_cap, e->n);
        a64_patch_b(e, j_end, e->n);
    }
}

static void emit_store_out_a64(EmA64* e, const AQuery* q){
    a64_str(e, A64_RM, A64_RO, 64/8);               /* out->nmatch */
    for (u8 a = 0; a < q->aggs_n; a++){
        if (q->aggs[a].kind == AGG_COUNT){
            a64_str(e, A64_RM, A64_RO, a);          /* out->agg[a] = nmatch */
        } else {
            a64_ldr(e, 0, 31, (u32)(A64_ACC_OFF/8 + a));
            a64_str(e, 0, A64_RO, a);
        }
    }
}

/* ================= the scalar kernel =================
 * pool: x8..x15 — eight predicate vregs (x86's pool_scalar has six;
 * the wider callee-saved bank is the plan's "linear scan gets the
 * wider set" win). */
static const int pool_scalar_a64[] = {8, 9, 10, 11, 12, 13, 14, 15};

static int emit_scalar_kernel_a64(EmA64* e, const AQuery* q){
    IRCtx* c = (IRCtx*)calloc(1, sizeof(IRCtx));
    u8 phys[200];
    int root = -1;
    if (q->where){
        root = ir_expr(c, q->where);
        if (root < 0){ free(c); return A_ERR_BUSY; }
        RegPool p = { pool_scalar_a64,
                      (int)(sizeof pool_scalar_a64 / sizeof pool_scalar_a64[0]) };
        if (regalloc(c, &p, phys) != A_OK){ free(c); return A_ERR_BUSY; }
    }
    a64_prologue(e, A64_FRAMESZ);
    a64_zero_accs(e);
    a64_movz(e, A64_RI, 0, 0);                    /* i = 0 */
    a64_movz(e, A64_RM, 0, 0);                    /* nmatch = 0 */
    size_t loop_top = e->n;
    a64_cmp(e, A64_RI, A64_RN);
    size_t j_done = a64_bcond(e, A64_CS);         /* i >= n -> done */
    if (root >= 0){
        emit_ir_a64(e, c, phys, A64_RI, A64_RK, A64_RV);
        a64_cmp_imm(e, phys[root], 0);
        size_t j_next = a64_bcond(e, A64_EQ);
        emit_agg_block_a64(e, q, A64_RI, A64_RK, A64_RV);
        a64_patch_bcond(e, j_next, e->n);
    } else {
        emit_agg_block_a64(e, q, A64_RI, A64_RK, A64_RV);
    }
    a64_add_imm(e, A64_RI, A64_RI, 1);
    size_t back = a64_b(e);
    a64_patch_b(e, back, loop_top);
    a64_patch_bcond(e, j_done, e->n);
    emit_store_out_a64(e, q);
    a64_epilogue(e, A64_FRAMESZ);
    free(c);
    return em64_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================= NEON vector expression emission =================
 * 2xu64 lanes. Masks are all-ones per true lane (the x86 contract);
 * unsigned compares native (CMHI/CMHS) — no sign-bias dance. */
typedef struct {
    EmA64* e;
    int rowbase_k, rowbase_v, rowidx;   /* GPR numbers */
    int addr_tmp;                       /* byte-address scratch (x2): Q
                                         * loads scale the index by 16 —
                                         * the row index must be turned
                                         * into base+rowidx*8 FIRST */
    int sp, limit;                      /* expression stack + peak cap */
    int nconst;
    u64 cval[6];
    int creg[6];
} VCtxA64;

/* const-pool reservation — jit.c's vconst_reserve discipline (the
 * net-query-38/alpha-query-02 laws: the stack cap derives from the
 * pool exactly, enforced in v_alloc at the PEAK). */
static int vconst_reserve_a64(VCtxA64* v, int next, const AExpr* e){
    switch (e->type){
        case EX_NUM: {
            for (int i = 0; i < v->nconst; i++) if (v->cval[i]==e->num) return next;
            if (v->nconst >= 6) return next;
            if (next < 1) return -1;
            v->cval[v->nconst] = e->num;
            v->creg[v->nconst] = next;
            v->nconst++;
            return next-1;
        }
        case EX_COL: case EX_NOT: return next;
        case EX_BETWEEN: {
            int n1 = vconst_reserve_a64(v, next, e->l);
            if (n1 < 0) return -1;
            n1 = vconst_reserve_a64(v, n1, e->mid);
            if (n1 < 0) return -1;
            return vconst_reserve_a64(v, n1, e->r);
        }
        case EX_NEG:
            /* qlang.c's producer sets only e->l — walk l, never r
             * (jit.c's alpha-query-30 note; expr_vec_ok rejects EX_NEG
             * anyway, the guard stays armed). */
            return vconst_reserve_a64(v, next, e->l);
        case EX_BIN: {
            int n1 = vconst_reserve_a64(v, next, e->l);
            if (n1 < 0) return -1;
            return vconst_reserve_a64(v, n1, e->r);
        }
    }
    return next;
}

static int v_alloc_a64(VCtxA64* v){
    if (v->sp > v->limit) return -1;    /* peak-depth law (net-query-38) */
    return v->sp++;
}
static void v_free_a64(VCtxA64* v){ v->sp--; }

static int vec_eval_a64(VCtxA64* v, const AExpr* e);

static int vec_cmp_a64(VCtxA64* v, const AExpr* el, const AExpr* er, u8 cc){
    int a = vec_eval_a64(v, el);
    if (a < 0) return -1;
    int b = vec_eval_a64(v, er);
    if (b < 0) return -1;
    EmA64* e = v->e;
    switch (cc){
        /* unbiased: a<b ⇔ b>a (CMHI), a<=b ⇔ b>=a (CMHS) */
        case IR_LT: n_cmhi_d(e, a, b, a); break;
        case IR_LE: n_cmhs_d(e, a, b, a); break;
        case IR_GT: n_cmhi_d(e, a, a, b); break;
        case IR_GE: n_cmhs_d(e, a, a, b); break;
        case IR_EQ: n_cmeq_d(e, a, a, b); break;
        case IR_NE: n_cmeq_d(e, a, a, b); n_mvn(e, a, a); break;
    }
    v_free_a64(v);
    return a;
}

static int vec_eval_a64(VCtxA64* v, const AExpr* e){
    EmA64* em = v->e;
    switch (e->type){
        case EX_NUM: {
            for (int i = 0; i < v->nconst; i++)
                if (v->cval[i] == e->num){
                    int d = v_alloc_a64(v);
                    if (d < 0) return -1;
                    n_orr(em, d, v->creg[i], v->creg[i]);   /* mov */
                    return d;
                }
            int d = v_alloc_a64(v);
            if (d < 0) return -1;
            a64_mov_imm(em, 1, e->num);          /* x1: vec broadcast scratch */
            n_dup_d_gpr(em, d, 1);
            return d;
        }
        case EX_COL: {
            int d = v_alloc_a64(v);
            if (d < 0) return -1;
            int base = e->col==COL_K ? v->rowbase_k : v->rowbase_v;
            a64_add_sh(em, v->addr_tmp, base, v->rowidx, 0, 3);
            a64_ldr_q(em, d, v->addr_tmp, 0);
            return d;
        }
        case EX_BIN: {
            switch (e->op){
                case OP_ADD: { int a=vec_eval_a64(v,e->l); if (a<0) return -1;
                               int b=vec_eval_a64(v,e->r); if (b<0) return -1;
                               n_add_d(em,a,a,b); v_free_a64(v); return a; }
                case OP_SUB: { int a=vec_eval_a64(v,e->l); if (a<0) return -1;
                               int b=vec_eval_a64(v,e->r); if (b<0) return -1;
                               n_sub_d(em,a,a,b); v_free_a64(v); return a; }
                case OP_AND: { int a=vec_eval_a64(v,e->l); if (a<0) return -1;
                               int b=vec_eval_a64(v,e->r); if (b<0) return -1;
                               n_and(em,a,a,b); v_free_a64(v); return a; }
                case OP_OR:  { int a=vec_eval_a64(v,e->l); if (a<0) return -1;
                               int b=vec_eval_a64(v,e->r); if (b<0) return -1;
                               n_orr(em,a,a,b); v_free_a64(v); return a; }
                case OP_EQ: case OP_NE: case OP_LT: case OP_LE:
                case OP_GT: case OP_GE: {
                    static const u8 ccw[6] = {IR_EQ,IR_NE,IR_LT,IR_LE,IR_GT,IR_GE};
                    return vec_cmp_a64(v, e->l, e->r, ccw[e->op-OP_EQ]);
                }
                default: return -1;   /* analysis prevents */
            }
        }
        case EX_NOT: {
            int a = vec_eval_a64(v, e->l);
            if (a < 0) return -1;
            n_mvn(em, a, a);
            return a;
        }
        case EX_BETWEEN: {
            /* x>=lo AND x<=hi, x evaluated once — the unbiased form is
             * three compares + AND (x86 needs six xors on top). */
            int x = vec_eval_a64(v, e->l);
            if (x < 0) return -1;
            int lo = vec_eval_a64(v, e->mid);
            if (lo < 0) return -1;
            int hi = vec_eval_a64(v, e->r);
            if (hi < 0) return -1;
            n_cmhs_d(em, lo, x, lo);     /* lo = (x>=lo);  lo dies here */
            n_cmhs_d(em, x, hi, x);       /* x  = (hi>=x) = x<=hi */
            n_and(em, x, x, lo);
            v_free_a64(v); v_free_a64(v);
            return x;
        }
    }
    return -1;
}

/* mask = AND of vector conjuncts (all-ones per true lane) */
static int vec_mask_a64(EmA64* e, VCtxA64* vc, const VecPlan* plan,
                        int vsp_max)
{
    int mask;
    if (plan->nvec == 0){
        mask = 1;
        n_cmeq_d(e, 1, 1, 1);            /* default all-ones */
    } else {
        vc->sp = 1; vc->limit = vsp_max;
        mask = -1;
        for (int i = 0; i < plan->nvec; i++){
            int m2 = vec_eval_a64(vc, plan->vec[i]);
            if (m2 < 0) return -1;
            if (mask < 0) mask = m2;
            else { n_and(e, mask, mask, m2); vc->sp--; }
        }
    }
    return mask;
}

/* valid = n > i+lane;  vn = broadcast reg, vlanes = {0,1}, vid = temp */
static void emit_valid_a64(EmA64* e, int vid, int vn, int vlanes){
    n_dup_d_gpr(e, vid, A64_RI);         /* [i,i] */
    n_add_d(e, vid, vid, vlanes);        /* [i,i+1] */
    n_cmhi_d(e, vid, vn, vid);           /* n > idx */
}

/* 2-lane block load at [colbase + rowidx*8] — the Q-load scale-16
 * law: the register offset of LDR Q is the ACCESS size, so the row
 * byte address rides the shift-as-operand ADD first. */
static void emit_vload2_a64(EmA64* e, int d, int colbase, int rowidx, int tmp){
    a64_add_sh(e, tmp, colbase, rowidx, 0, 3);
    a64_ldr_q(e, d, tmp, 0);
}

/* per-lane count/mask-bit extraction: A64's movemask (the plan's
 * hardest-mapping callout): two umov + tbz bits where AVX2 has one
 * vmovmskpd. */
static void emit_maskbits_a64(EmA64* e, int mreg, int hi_reg, int vmask){
    n_umov_d(e, mreg, vmask, 0);
    n_umov_d(e, hi_reg, vmask, 1);
}

/* ================= the fullvec kernel =================
 * No star, no scalar conjuncts (caller checked). V-reg map, top-down
 * from v31: ys1/ys2 scratch pair, count, agg accs, then the pooled
 * consts (vones, vlanes {0,1}, vn broadcast, predicate constants);
 * expression stack v1.. upward — 32 registers to x86's 16, the pool
 * floor that binds the stack cap lands far lower (the honest headroom
 * note: same law, more room). */
static int emit_fullvec_a64(EmA64* e, const AQuery* q, const VecPlan* plan){
    int nacc = 0;
    int acc_v[8];
    for (u8 a = 0; a < q->aggs_n; a++) acc_v[a] = -1;
    int count_v = -1;
    int next = 31;
    int ys1 = next--, ys2 = next--;
    for (u8 a = 0; a < q->aggs_n; a++){
        if (q->aggs[a].kind == AGG_COUNT){
            if (count_v < 0){ count_v = next--; nacc++; }
            continue;
        }
        acc_v[a] = next--; nacc++;
    }
    if (count_v < 0){ count_v = next--; nacc++; }      /* nmatch always */
    int vones = next--;                                /* all-ones blend src */
    int vlanes = next--;                               /* {0,1} */
    int vn_b = next--;                                 /* n broadcast */
    VCtxA64 vdecl = {0};
    VCtxA64* vp = &vdecl;
    for (int i = 0; i < plan->nvec; i++){
        int nn = vconst_reserve_a64(vp, next, plan->vec[i]);
        if (nn < 0){ memset(&vdecl, 0, sizeof vdecl); vp->nconst = 0; break; }
        next = nn;
    }
    if (next < 3){ memset(&vdecl, 0, sizeof vdecl); }  /* too tight */
    int vsp_max = next - 1;

    a64_prologue(e, 128);  /* GPR pairs + d8-d15 save; accs live in V regs */
    /* iters = (n+1)/2 in x4 */
    a64_add_imm(e, 4, A64_RN, 1);
    a64_lsr_imm(e, 4, 4, 1);
    /* consts */
    n_movi_b(e, vones, 0xFF);            /* all-ones */
    a64_movz(e, 5, 1, 0);
    n_movi_b(e, vlanes, 0);
    n_ins_d(e, vlanes, 1, 5);           /* {0,1} */
    n_ins_d(e, vn_b, 0, A64_RN);
    n_dup_d(e, vn_b, vn_b, 0);          /* [n,n] */
    for (int i = 0; i < vp->nconst; i++){
        a64_mov_imm(e, 5, vp->cval[i]);
        n_dup_d_gpr(e, vp->creg[i], 5);
    }
    /* init accs */
    for (u8 a = 0; a < q->aggs_n; a++){
        if (acc_v[a] < 0) continue;
        if (q->aggs[a].kind == AGG_MIN){
            a64_mov_imm(e, 5, A_U64_MAX);  /* MIN seeds U64_MAX */
            n_dup_d_gpr(e, acc_v[a], 5);
        } else {
            n_movi_b(e, acc_v[a], 0);
        }
    }
    n_movi_b(e, count_v, 0);
    a64_movz(e, A64_RI, 0, 0);           /* i = 0 */

    size_t loop_top = e->n;
    a64_cmp_imm(e, 4, 0);
    size_t j_done = a64_bcond(e, A64_EQ);
    a64_sub_imm(e, 4, 4, 1);

    int mask;
    {
        VCtxA64 vc = { e, .rowbase_k=A64_RK, .rowbase_v=A64_RV,
                       .rowidx=A64_RI, .addr_tmp=2, .sp=1, .limit=vsp_max };
        for (int i = 0; i < vp->nconst; i++){
            vc.cval[i] = vp->cval[i]; vc.creg[i] = vp->creg[i]; vc.nconst++;
        }
        mask = vec_mask_a64(e, &vc, plan, vsp_max);
        if (mask < 0) return A_ERR_BUSY;
    }
    int valid = (mask == 1) ? 2 : mask + 1;   /* dead predicate regs */
    emit_valid_a64(e, valid, vn_b, vlanes);
    n_and(e, mask, mask, valid);

    for (u8 a = 0; a < q->aggs_n; a++){
        int acc = acc_v[a];
        if (acc < 0) continue;
        int col = q->aggs[a].col == COL_K ? A64_RK : A64_RV;
        emit_vload2_a64(e, ys1, col, A64_RI, 2);
        switch (q->aggs[a].kind){
            case AGG_SUM: case AGG_AVG:
                n_and(e, ys1, ys1, mask);
                n_add_d(e, acc, acc, ys1);
                break;
            case AGG_MIN: {
                n_orr(e, ys2, mask, mask);          /* copy selector */
                n_bsl(e, ys2, ys1, vones);          /* sel = mask ? val : ~0 */
                n_cmhi_d(e, ys1, acc, ys2);         /* acc > sel ? */
                n_bsl(e, ys1, ys2, acc);            /* acc' = acc>sel ? sel : acc */
                n_orr(e, acc, ys1, ys1);            /* mov acc, result */
                break;
            }
            case AGG_MAX: {
                n_and(e, ys1, ys1, mask);           /* 0 when invalid */
                n_cmhi_d(e, ys2, ys1, acc);         /* val > acc ? */
                n_bsl(e, ys2, ys1, acc);            /* acc' = val>acc ? val : acc */
                n_orr(e, acc, ys2, ys2);
                break;
            }
            case AGG_COUNT: break;
        }
    }
    n_add_d(e, count_v, count_v, mask);   /* count += mask (-1/match) */

    a64_add_imm(e, A64_RI, A64_RI, 2);
    size_t back = a64_b(e);
    a64_patch_b(e, back, loop_top);
    a64_patch_bcond(e, j_done, e->n);

    /* reduce: count first (x8 = nmatch, survives the per-agg reduces) */
    n_umov_d(e, 0, count_v, 0);
    n_umov_d(e, 1, count_v, 1);
    a64_add(e, 0, 0, 1);
    a64_neg(e, 0, 0);                      /* nmatch = -(sum of -1s) */
    a64_mov(e, 8, 0);
    a64_str(e, 8, A64_RO, 64/8);           /* out->nmatch */
    for (u8 a = 0; a < q->aggs_n; a++){
        if (q->aggs[a].kind == AGG_COUNT){
            a64_str(e, 8, A64_RO, a);
            continue;
        }
        int acc = acc_v[a];
        if (q->aggs[a].kind == AGG_MIN || q->aggs[a].kind == AGG_MAX){
            n_umov_d(e, 0, acc, 0);
            n_umov_d(e, 1, acc, 1);
            a64_cmp(e, 0, 1);
            if (q->aggs[a].kind == AGG_MIN) a64_csel(e, 0, 0, 1, A64_LS);
            else                            a64_csel(e, 0, 0, 1, A64_HI);
            /* nmatch==0 -> 0 (branchless: the x86 branch arm) */
            a64_cmp_imm(e, 8, 0);
            a64_csel(e, 0, XZR, 0, A64_EQ);
            a64_str(e, 0, A64_RO, a);
        } else {
            n_umov_d(e, 0, acc, 0);
            n_umov_d(e, 1, acc, 1);
            a64_add(e, 0, 0, 1);
            a64_str(e, 0, A64_RO, a);
        }
    }
    a64_epilogue(e, 128);
    return em64_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================= the hybrid2 kernel =================
 * Vec conjuncts pre-filter (2 lanes); scalar conjuncts + agg in a
 * shared per-lane block. GPR scratch map: x4=iters, x5/x7=mask bits,
 * x6=block rowidx; IR pool x8..x10 (x86's pool_hybrid is three regs
 * too); accs on the stack like the scalar kernel. */
static const int pool_hybrid_a64[] = {8, 9, 10};

static int emit_hybrid2_a64(EmA64* e, const AQuery* q, const VecPlan* plan){
    IRCtx* c = (IRCtx*)calloc(1, sizeof(IRCtx));
    u8 phys[200];
    int root = -1;
    for (int i = 0; i < plan->nsc; i++){
        int r = ir_expr(c, plan->sc[i]);
        if (r < 0){ free(c); return A_ERR_BUSY; }
        if (root < 0) root = r;
        else root = ir_emit(c, IR_AND, root, r, 0, 0, 1);
        if (root < 0){ free(c); return A_ERR_BUSY; }
    }
    if (root >= 0){
        RegPool p = { pool_hybrid_a64, 3 };
        if (regalloc(c, &p, phys) != A_OK){ free(c); return A_ERR_BUSY; }
    }
    int vlanes = 26, vn_b = 25, vid = 24;
    VCtxA64 vdecl2 = {0};
    VCtxA64* vp2 = &vdecl2;
    int hybrid_vsp_max;
    {
        int next = 20;    /* consts top-down from v20 (stack v1.. upward) */
        for (int i = 0; i < plan->nvec; i++){
            int nn = vconst_reserve_a64(vp2, next, plan->vec[i]);
            if (nn < 0){ memset(&vdecl2, 0, sizeof vdecl2); next = 20; break; }
            next = nn;
        }
        if (next < 4){ memset(&vdecl2, 0, sizeof vdecl2); next = 20; }
        hybrid_vsp_max = next - 1;   /* pool-derived peak law (nq-38/aq-02) */
    }
    a64_prologue(e, A64_FRAMESZ);
    a64_zero_accs(e);
    a64_movz(e, A64_RI, 0, 0);
    a64_movz(e, A64_RM, 0, 0);
    a64_add_imm(e, 4, A64_RN, 1);         /* iters = (n+1)/2 */
    a64_lsr_imm(e, 4, 4, 1);
    a64_movz(e, 5, 1, 0);
    n_movi_b(e, vlanes, 0);
    n_ins_d(e, vlanes, 1, 5);
    n_ins_d(e, vn_b, 0, A64_RN);
    n_dup_d(e, vn_b, vn_b, 0);
    for (int i = 0; i < vp2->nconst; i++){
        a64_mov_imm(e, 5, vp2->cval[i]);
        n_dup_d_gpr(e, vp2->creg[i], 5);
    }

    size_t loop_top = e->n;
    a64_cmp_imm(e, 4, 0);
    size_t j_done = a64_bcond(e, A64_EQ);
    a64_sub_imm(e, 4, 4, 1);

    int mask;
    {
        VCtxA64 vc = { e, .rowbase_k=A64_RK, .rowbase_v=A64_RV,
                       .rowidx=A64_RI, .addr_tmp=2, .sp=1,
                       .limit=hybrid_vsp_max };
        for (int i = 0; i < vp2->nconst; i++){
            vc.cval[i] = vp2->cval[i]; vc.creg[i] = vp2->creg[i]; vc.nconst++;
        }
        mask = vec_mask_a64(e, &vc, plan, hybrid_vsp_max);
        if (mask < 0){ free(c); return A_ERR_BUSY; }
    }
    emit_valid_a64(e, vid, vn_b, vlanes);
    n_and(e, mask, mask, vid);
    emit_maskbits_a64(e, 5, 7, mask);     /* lane truth bits to GPRs */

    for (int lane = 0; lane < 2; lane++){
        int bits = lane ? 7 : 5;
        size_t j_skip = a64_tbz(e, bits, 0);
        a64_mov(e, 6, A64_RI);
        if (lane) a64_add_imm(e, 6, 6, 1);
        if (root >= 0){
            emit_ir_a64(e, c, phys, 6, A64_RK, A64_RV);
            a64_cmp_imm(e, phys[root], 0);
            size_t j_no = a64_bcond(e, A64_EQ);
            emit_agg_block_a64(e, q, 6, A64_RK, A64_RV);
            a64_patch_bcond(e, j_no, e->n);
        } else {
            emit_agg_block_a64(e, q, 6, A64_RK, A64_RV);
        }
        a64_patch_tbz(e, j_skip, e->n);
    }

    a64_add_imm(e, A64_RI, A64_RI, 2);
    size_t back = a64_b(e);
    a64_patch_b(e, back, loop_top);
    a64_patch_bcond(e, j_done, e->n);
    emit_store_out_a64(e, q);
    a64_epilogue(e, A64_FRAMESZ);
    free(c);
    return em64_ok(e) ? A_OK : A_ERR_BUSY;
}

/* ================= the compile cascade =================
 * Mirrors jit.c's: fullvec -> hybrid2 -> scalar, gated on mode and
 * (architecturally always present) NEON. */
int a64_compile_kernel(u8* buf, size_t cap_bytes, const AQuery* q,
                       AJitMode mode, int* used_simd, size_t* code_bytes)
{
    if (((size_t)buf & 3) != 0 || cap_bytes < 64) return A_ERR_IO;
    VecPlan plan = make_plan(q->where);
    EmA64 e = { (u32*)buf, 0, cap_bytes / 4 };
    int want_simd = (mode == AJIT_AUTO || mode == AJIT_SIMD);
    int rc = A_ERR_BUSY;
    *used_simd = 0;
    if (want_simd && !q->star && plan.nsc == 0){
        rc = emit_fullvec_a64(&e, q, &plan);
        *used_simd = (rc == A_OK);
    }
    if (rc != A_OK && want_simd){
        e.n = 0;
        rc = emit_hybrid2_a64(&e, q, &plan);
        *used_simd = (rc == A_OK);
    }
    if (rc != A_OK){
        e.n = 0;
        rc = emit_scalar_kernel_a64(&e, q);
        *used_simd = 0;
    }
    if (rc != A_OK) return rc;
    if (!em64_ok(&e)) return A_ERR_BUSY;
    *code_bytes = e.n * 4;
    return A_OK;
}

/* ================= the encoding-suite probe =================
 * One canned instance per helper, invoked by tests/test_jit_a64.c
 * through aarch64-linux-gnu-objdump: the gate that proves the emitted
 * words disassemble to the intended instructions. Ids are the suite's
 * contract; each case returns the words written. */
size_t a64_enc_case(int id, u32* buf, size_t cap_words)
{
    EmA64 e = { buf, 0, cap_words };
    switch (id){
        case 0:  a64_add(&e, 3, 1, 2); break;
        case 1:  a64_add_sh(&e, 3, 1, 2, 0, 3); break;
        case 2:  a64_add_sh(&e, 3, 1, 2, 1, 5); break;
        case 3:  a64_add_imm(&e, 3, 1, 4095); break;
        case 4:  a64_sub(&e, 20, 19, 23); break;
        case 5:  a64_sub_imm(&e, 23, 23, 128); break;
        case 6:  a64_subs(&e, 3, 1, 2); break;
        case 7:  a64_subs_imm(&e, 3, 1, 16); break;
        case 8:  a64_cmp(&e, 20, 23); break;
        case 9:  a64_cmp_imm(&e, 1, 64); break;
        case 10: a64_and(&e, 3, 1, 2); break;
        case 11: a64_orr(&e, 3, 1, 2); break;
        case 12: a64_eor(&e, 3, 1, 2); break;
        case 13: a64_tst(&e, 1, 2); break;
        case 14: a64_mov(&e, 24, 3); break;
        case 15: a64_neg(&e, 3, 1); break;
        case 16: a64_and_imm(&e, 3, 1, 0xFF, 0); break;
        case 17: a64_and_imm(&e, 3, 1, 0xFFFF, 0); break;
        case 18: a64_and_imm(&e, 3, 1, 0x100000000ull, 0); break;
        case 19: a64_movz(&e, 3, 1, 0); break;
        case 20: a64_movz(&e, 3, 1, 16); break;
        case 21: a64_movn(&e, 3, 1, 0); break;
        case 22: a64_movk(&e, 3, 0x1234, 3); break;
        case 23: a64_mov_imm(&e, 3, 1); break;
        case 24: a64_mov_imm(&e, 3, 0xFFFFFFFFFFFFFFFFull); break;
        case 25: a64_mov_imm(&e, 3, 0x89ABCDEF01234567ull); break;
        case 26: a64_mov_imm(&e, 3, 0x10000ull); break;
        case 27: a64_mov_imm(&e, 3, 0xFFFF0000FFFFull); break;
        case 28: a64_madd(&e, 3, 1, 2, 4); break;
        case 29: a64_mul(&e, 20, 19, 23); break;
        case 30: a64_msub(&e, 3, 1, 2, 4); break;
        case 31: a64_udiv(&e, 20, 19, 23); break;
        case 32: a64_lslv(&e, 3, 1, 2); break;
        case 33: a64_lsrv(&e, 3, 1, 2); break;
        case 34: a64_lsl_imm(&e, 3, 1, 5); break;
        case 35: a64_lsr_imm(&e, 3, 1, 5); break;
        case 36: a64_csel(&e, 3, 1, 2, A64_EQ); break;
        case 37: a64_csel(&e, 20, 19, 23, A64_HI); break;
        case 38: a64_cset(&e, 3, A64_NE); break;
        case 39: a64_csetm(&e, 3, A64_EQ); break;
        case 40: a64_ccmp(&e, 1, 2, 0, A64_EQ); break;
        case 41: a64_ccmp_imm(&e, 1, 5, 0, A64_NE); break;
        case 42: a64_ldr(&e, 3, 1, 8); break;
        case 43: a64_ldr_rr(&e, 3, 1, 2); break;
        case 44: a64_str(&e, 3, 1, 24); break;
        case 45: a64_str_rr(&e, 3, 1, 2); break;
        case 46: a64_ldrb(&e, 3, 1, 1); break;
        case 47: a64_ldr32(&e, 3, 1, 16); break;
        case 48: a64_ldr_s(&e, 3, 1, 8); break;
        case 49: a64_str_s(&e, 3, 1, 16); break;
        case 50: a64_ldr_q(&e, 3, 1, 16); break;
        case 51: a64_str_q(&e, 3, 1, 16); break;
        case 52: a64_ldr_q_rr(&e, 3, 1, 2); break;
        case 53: a64_ldr_q_post(&e, 3, 1, 16); break;
        case 54: a64_ldr_d(&e, 3, 1, 8); break;
        case 55: a64_stp_pre(&e, 29, 30, 31, -128); break;
        case 56: a64_ldp_post(&e, 29, 30, 31, 128); break;
        case 57: a64_stp_off(&e, 19, 20, 31, 16); break;
        case 58: a64_ldp_off(&e, 21, 22, 31, 32); break;
        case 59: a64_fmov_s_w(&e, 3, 3); break;
        case 60: a64_fmov_w_s(&e, 3, 3); break;
        case 61: a64_fmov_d_x(&e, 3, 3); break;
        case 62: a64_fadd_s(&e, 3, 1, 2); break;
        case 63: a64_fsub_s(&e, 3, 1, 2); break;
        case 64: a64_fmul_s(&e, 3, 1, 2); break;
        case 65: a64_fdiv_s(&e, 3, 1, 2); break;
        case 66: a64_scvtf_s(&e, 3, 3); break;
        case 67: a64_ret(&e); break;
        case 68: a64_br(&e, 3); break;
        case 69: { size_t s = a64_b(&e); a64_patch_b(&e, s, e.n); } break;
        case 70: { size_t s = a64_bcond(&e, A64_NE); a64_patch_bcond(&e, s, e.n + 4); } break;
        case 71: { size_t s = a64_cbz(&e, 3); a64_patch_cbz(&e, s, e.n + 2); } break;
        case 72: { size_t s = a64_tbz(&e, 3, 3); a64_patch_tbz(&e, s, e.n); } break;
        case 73: n_movi_b(&e, 3, 255); break;
        case 74: n_ins_d(&e, 3, 1, 3); break;
        case 75: n_ins_b0(&e, 3, 3); break;
        case 76: n_umov_d(&e, 3, 3, 1); break;
        case 77: n_umov_s(&e, 3, 3, 1); break;
        case 78: n_dup_d_gpr(&e, 3, 3); break;
        case 79: n_dup_b(&e, 3, 3); break;
        case 80: n_dup_d(&e, 3, 3, 0); break;
        case 81: n_and(&e, 3, 1, 2); break;
        case 82: n_orr(&e, 3, 1, 2); break;
        case 83: n_eor(&e, 3, 1, 2); break;
        case 84: n_bsl(&e, 3, 1, 2); break;
        case 85: n_add_d(&e, 3, 1, 2); break;
        case 86: n_sub_d(&e, 3, 1, 2); break;
        case 87: n_add_s(&e, 3, 1, 2); break;
        case 88: n_addv_s(&e, 3, 3); break;
        case 89: n_cmeq_d(&e, 3, 1, 2); break;
        case 90: n_cmhi_d(&e, 3, 1, 2); break;
        case 91: n_cmhs_d(&e, 3, 1, 2); break;
        case 92: n_cmtst_s(&e, 3, 1, 2); break;
        case 93: n_mvn(&e, 3, 1); break;
        case 94: n_ushr_d(&e, 3, 1, 1); break;
        case 95: n_ext(&e, 3, 1, 1, 8); break;
        case 96: n_faddp_s2(&e, 3, 3); break;
        case 97: n_cnt(&e, 3, 1); break;
        case 98: a64_bl(&e); break;
        case 99: a64_ldrb_rr(&e, 3, 1, 2); break;
        case 100: a64_stp_d_off(&e, 8, 9, 31, 80); break;
        case 101: a64_ldp_d_off(&e, 14, 15, 31, 128); break;
        default: return 0;
    }
    return e.n;
}

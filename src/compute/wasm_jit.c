/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2.1 wave 3D — WASM-to-x86-64 JIT for hot edge functions.
 *
 * Compiles leaf WASM 1.0 functions to native x86-64 via the same
 * emitter (Em) + mmap/mprotect W^X discipline the v1 SQL JIT uses
 * (src/query/jit.c): code is emitted into a private buffer, copied
 * into an RW arena, and the arena is sealed RX before any execution —
 * never W+X simultaneously. The interpreter (wasm_vm.c) remains the
 * reference and fuel-accounting oracle: every compiled instruction
 * charges exactly one fuel unit exactly where the interpreter decodes
 * one (marker instructions block/loop/if/else/end included, each at
 * the native position where wv_run executes it), so fuel-left is
 * bit-identical between the engines for the same workload — the
 * differential asserts it.
 *
 * =========================== lowering scheme =============================
 * WASM's stack machine maps to simple register/slot pinning:
 *   - WASM locals 0..3 are pinned in r8..r11 (callee-saved, pushed);
 *     locals >= 4 live in frame slots [rsp + 8*(i-4)].
 *   - the operand stack is fully static (WASM structured control keeps
 *     a known depth at every pc): slot d lives at
 *     [rsp + OPBASE + 8*d]; pushes are stores at compile-time constant
 *     offsets, pops are loads. The frame size derives from max depth.
 *   - r12 = AWasm* (memory/globals/fuel via field offsets), rbx = rets,
 *     r13 = fuel counter (written back at every exit), r14 = linear
 *     memory base, r15 = memory limit (pages<<16; memory.grow is a
 *     documented reject so the limit is stable in a compiled run).
 *   - each opcode emits its x86 equivalent: i32.add -> add eax,ecx;
 *     i32.mul -> imul; shifts/rotates use cl masking == wasm &31/&63;
 *     div/rem get explicit zero/overflow guards so idiv never faults;
 *     clz/ctz/popcnt lower to LZCNT/TZCNT/POPCNT (CPUID-gated).
 *   - control flow lowers to the v1 JIT's jump/branch pattern:
 *     block/loop/if/else/end and br/br_if/br_table become patched
 *     rel32 jumps against a compile-time label stack mirroring the
 *     interpreter's runtime label discipline (a br moves the kept
 *     value to the label's height slot exactly like wv_run does).
 *
 * =========================== rejects (loud) ==============================
 * Functions containing call/call_indirect (leaf-only JIT — the
 * interpreter executes calls), memory.grow (allocates), any float/f64
 * opcode (NaN canonicalization + wasm min/max semantics are the
 * interpreter's; direct SSE lowers different NaN bit patterns), or
 * clz/ctz/popcnt on hardware without LZCNT/TZCNT/POPCNT fail the
 * compile with A_ERR_BUSY and the caller falls back to the
 * interpreter. Compile cost is bounded: 128 KB emitted per function,
 * 4096-slot operand stack, 64 branch patches per label, 9000 total
 * rel32 sites per kind.
 *
 * ======================== frozen-struct mirror ===========================
 * wasm_vm.h is frozen and AWasm opaque in it; the JIT needs the
 * runtime state (mem base, page count, globals, fuel) of a loaded
 * instance to compile against. struct AWasm below is a verbatim copy
 * of wasm_vm.c's definition (frozen file, same TU flags) — the same
 * sibling-module mirror discipline exec.c uses for a_jit_compile_sql.
 * Drift is impossible while wasm_vm.c is frozen; if it ever changes,
 * this mirror changes with it or the differential fails loudly.
 *
 * Compile threshold: a_wjit_invoke() counts invocations per
 * (AWasm*, defined function) and compiles on the 3rd (constant
 * A_WJ_THRESHOLD, override via a_wjit_set_threshold). Counters ride
 * the tracked AWasm in this module's side table — the frozen AWasm
 * struct cannot grow a field. Compilation consumes no fuel; only
 * executed wasm instructions do.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wasm_vm.h"
#include <sys/mman.h>

/* ===================== AWasm mirror (verbatim from wasm_vm.c) ============ */

#define A_WV_MAX_TYPES      256u
#define A_WV_MAX_PARAMS     16u
#define A_WV_MAX_IMPORTS    64u
#define A_WV_MAX_DEFFUNCS   256u
#define A_WV_MAX_FUNCS      (A_WV_MAX_IMPORTS + A_WV_MAX_DEFFUNCS)
#define A_WV_MAX_GLOBALS    64u
#define A_WV_MAX_EXPORTS    64u
#define A_WV_MAX_TABLE      4096u
#define A_WV_PAGES_MAX      256u
#define A_WV_MAX_CODE       (1u << 20)
#define A_WV_MAX_BODY       (1u << 16)
#define A_WV_MAX_ELEMS      1024u
#define A_WV_MAX_NEST       1024u
#define A_WV_MAX_CTRL       4096u
#define A_WV_MAX_BR_TABLE   1024u
#define A_WV_OPSTACK        16384u
#define A_WV_MAX_DEPTH      256u
#define A_WV_MAX_LABELS     2048u
#define A_WV_LOCAL_ARENA    65536u
#define A_WV_STR_MAX        64u

typedef struct { u32 pc, body, els, end, arity; u8 kind; } WVCtrl;

struct AWasm {
    u32 ntypes;
    u8  np[A_WV_MAX_TYPES];
    u8  nr[A_WV_MAX_TYPES];
    u32 nimp, ndef;
    u8  ftype[A_WV_MAX_FUNCS];
    u32 hostf[A_WV_MAX_IMPORTS];
    AWasmHost* host;
    u8* mem;
    u32 mempages;
    u32 memcap_pages;
    int has_mem;
    u32 nglobals;
    u64 gval[A_WV_MAX_GLOBALS];
    u8  gmut[A_WV_MAX_GLOBALS];
    u32 tab[A_WV_MAX_TABLE];
    u32 tablen;
    u32 nex;
    struct { char name[A_WV_STR_MAX]; u8 kind; u32 idx; } ex[A_WV_MAX_EXPORTS];
    u8* code;
    u32 code_len;
    u32 foff[A_WV_MAX_DEFFUNCS], flen[A_WV_MAX_DEFFUNCS];
    u32 nloc[A_WV_MAX_DEFFUNCS];
    WVCtrl ctrl[A_WV_MAX_CTRL];
    u32 nctrl;
    u64 fuel;
    int running;
    u64 ops[A_WV_OPSTACK];
    u32 sp;
    struct { u32 fidx, ret_pc, loc_base, op_base, lab_base, nres; }
         fr[A_WV_MAX_DEPTH];
    u32 nfr;
    struct { u32 height, arity, target, endpc; u8 is_loop, is_func; }
         lab[A_WV_MAX_LABELS];
    u32 nlab;
    u64 locs[A_WV_LOCAL_ARENA];
    u32 nloc_used;
};

/* ===================== emitter (v1 jit.c Em pattern) ===================== */

typedef struct { u8* p; size_t len; } Em;

static inline void e8(Em* e, u8 b){ e->p[e->len++] = b; }
static inline void e32(Em* e, u32 b){ e8(e,(u8)b); e8(e,(u8)(b>>8)); e8(e,(u8)(b>>16)); e8(e,(u8)(b>>24)); }
static inline void e64(Em* e, u64 b){ e32(e,(u32)b); e32(e,(u32)(b>>32)); }
static inline u8 wj_rex(int w,int r,int x,int b){ return (u8)(0x40|(w?8:0)|(r?4:0)|(x?2:0)|(b?1:0)); }
#define LO3(r) ((r)&7)
#define HI(r)  ((r)>>3)

enum { RAX=0,RCX=1,RDX=2,RBX=3,RSP=4,RBP=5,RSI=6,RDI=7,
       R8=8,R9=9,R10=10,R11=11,R12=12,R13=13,R14=14,R15=15 };

enum { CC_O=0,CC_NO=1,CC_B=2,CC_AE=3,CC_E=4,CC_NE=5,CC_BE=6,CC_A=7,
       CC_S=8,CC_NS=9,CC_L=12,CC_GE=13,CC_LE=14,CC_G=15 };

static void wj_op_rm_r(Em* e, u8 op, int rm, int reg, int w){
    e8(e, wj_rex(w, HI(reg), 0, HI(rm))); e8(e, op);
    e8(e, (u8)(0xC0 | (LO3(reg)<<3) | LO3(rm)));
}
static void add_rr(Em* e,int d,int s,int w){ wj_op_rm_r(e,0x01,d,s,w); }
static void sub_rr(Em* e,int d,int s,int w){ wj_op_rm_r(e,0x29,d,s,w); }
static void and_rr(Em* e,int d,int s,int w){ wj_op_rm_r(e,0x21,d,s,w); }
static void or_rr (Em* e,int d,int s,int w){ wj_op_rm_r(e,0x09,d,s,w); }
static void xor_rr(Em* e,int d,int s,int w){ wj_op_rm_r(e,0x31,d,s,w); }
static void cmp_rr(Em* e,int a,int b,int w){ wj_op_rm_r(e,0x39,a,b,w); }
static void test_rr(Em* e,int a,int b,int w){ wj_op_rm_r(e,0x85,a,b,w); }

static void mov_rr(Em* e,int d,int s,int w){
    e8(e, wj_rex(w,HI(d),0,HI(s))); e8(e,0x8B);
    e8(e,(u8)(0xC0|(LO3(d)<<3)|LO3(s)));
}
static void mov_r_slot(Em* e, int reg, i32 disp, int w){
    e8(e, wj_rex(w,HI(reg),0,0)); e8(e,0x8B);
    e8(e,(u8)(0x84 | (LO3(reg)<<3))); e8(e,0x24); e32(e,(u32)disp);
}
static void mov_slot_r(Em* e, i32 disp, int reg, int w){
    e8(e, wj_rex(w,HI(reg),0,0)); e8(e,0x89);
    e8(e,(u8)(0x84 | (LO3(reg)<<3))); e8(e,0x24); e32(e,(u32)disp);
}
static void mov_r_arg(Em* e, int reg, u8 disp){
    e8(e, wj_rex(1,HI(reg),0,0)); e8(e,0x8B);
    e8(e,(u8)(0x46 | (LO3(reg)<<3))); e8(e,disp);
}
static void mov_r_wfield(Em* e, int reg, i32 disp, int w){
    e8(e, wj_rex(w,HI(reg),0,1)); e8(e,0x8B);
    e8(e,(u8)(0x84 | (LO3(reg)<<3))); e8(e,0x24); e32(e,(u32)disp);
}
static void mov_wfield_r(Em* e, i32 disp, int reg){
    e8(e, wj_rex(1,HI(reg),0,1)); e8(e,0x89);
    e8(e,(u8)(0x84 | (LO3(reg)<<3))); e8(e,0x24); e32(e,(u32)disp);
}
static void mov_r_memv(Em* e, int reg, int w){
    e8(e, wj_rex(w,HI(reg),0,1)); e8(e,0x8B);
    e8(e,(u8)(0x04 | (LO3(reg)<<3))); e8(e,0x06);
}
static void mov_memv_r(Em* e, int reg, int w, int word){
    if (word) e8(e,0x66);
    e8(e, wj_rex(w,HI(reg),0,1)); e8(e,0x89);
    e8(e,(u8)(0x04 | (LO3(reg)<<3))); e8(e,0x06);
}
static void movx_memv(Em* e, int reg, u8 op2, int sign64){
    if (sign64) e8(e, wj_rex(1,HI(reg),0,1));
    else        e8(e, wj_rex(0,HI(reg),0,1));
    e8(e,0x0F); e8(e,op2);
    e8(e,(u8)(0x04 | (LO3(reg)<<3))); e8(e,0x06);
}
static void mov_r_imm64(Em* e, int r, u64 imm){
    e8(e, wj_rex(0,0,0,HI(r))); e8(e,(u8)(0xB8+LO3(r))); e64(e,imm);
}
static void mov_r_imm32(Em* e, int r, u32 imm){
    if (HI(r)) e8(e,0x41);
    e8(e,(u8)(0xB8+LO3(r))); e32(e,imm);
}
static void cmp_r_imm8s(Em* e, int r, i8 imm, int w){
    e8(e, wj_rex(w,0,0,HI(r))); e8(e,0x83);
    e8(e,(u8)(0xF8 | LO3(r))); e8(e,(u8)imm);
}
static void shl_r_imm(Em* e, int r, u8 sh, int w){
    e8(e, wj_rex(w,0,0,HI(r))); e8(e,0xC1);
    e8(e,(u8)(0xC0|(4<<3)|LO3(r))); e8(e,sh);
}
static void shift_cl(Em* e, int r, int digit, int w){
    e8(e, wj_rex(w,0,0,HI(r))); e8(e,0xD3);
    e8(e,(u8)(0xC0|(digit<<3)|LO3(r)));
}
static void setcc_al(Em* e, u8 cc){ e8(e,0x0F); e8(e,(u8)(0x90+cc)); e8(e,0xC0); }
static void movzx_eax_al(Em* e){ e8(e,0x0F); e8(e,0xB6); e8(e,0xC0); }
static void cmovcc_rr(Em* e, u8 cc, int d, int s){
    e8(e, wj_rex(1,HI(d),0,HI(s))); e8(e,0x0F); e8(e,(u8)(0x40+cc));
    e8(e,(u8)(0xC0|(LO3(d)<<3)|LO3(s)));
}
static void push_r(Em* e,int r){ if (HI(r)) e8(e,0x41); e8(e,(u8)(0x50+LO3(r))); }
static void pop_r(Em* e,int r){ if (HI(r)) e8(e,0x41); e8(e,(u8)(0x58+LO3(r))); }
static void cdq_cqo(Em* e, int w){ if (w) e8(e,0x48); e8(e,0x99); }
static void group_f7(Em* e, int digit, int w){
    e8(e, wj_rex(w,0,0,0)); e8(e,0xF7);
    e8(e,(u8)(0xC0|(digit<<3)|LO3(RCX)));
}
static void popcnt_lzcnt(Em* e, int reg, u8 op2, int w){
    e8(e,0xF3); e8(e, wj_rex(w,HI(reg),0,0)); e8(e,0x0F); e8(e,op2);
    e8(e,(u8)(0xC0|(LO3(reg)<<3)));
}
static size_t jcc32(Em* e, u8 cc){ e8(e,0x0F); e8(e,(u8)(0x80+cc)); size_t s=e->len; e32(e,0); return s; }
static size_t jmp32(Em* e){ e8(e,0xE9); size_t s=e->len; e32(e,0); return s; }
static void wj_patch(Em* e, size_t site, size_t target){
    i32 rel = (i32)((i64)target - (i64)(site+4));
    memcpy(e->p+site, &rel, 4);
}

/* ============================ CPU feature gates ========================== */
static int wj_feat(void){
#if defined(__x86_64__)
    static int g_feat = -1;
    if (g_feat < 0){
        unsigned int a,b,c,d;
        __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
        int popcnt = (int)((c>>23)&1), lzcnt = (int)((c>>5)&1);
        __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(7),"c"(0));
        int bmi1 = (int)((b>>3)&1);
        g_feat = (popcnt && lzcnt && bmi1) ? 1 : 0;
    }
    return g_feat;
#else
    /* aarch64 (alpha ARM64 wave): this JIT emits x86-64 machine code;
     * off its home arch it reports no features. Inert in practice —
     * the only caller is sim_sec.c, a workload excluded from the lib
     * link set (the cross build never reaches an emit). */
    return 0;
#endif
}

/* ========================= lean module front-end ========================= */

typedef struct WjModule {
    u32 nimp, ntypes, ndef, nex;
    u8  np[A_WV_MAX_TYPES], nr[A_WV_MAX_TYPES];
    u8  ftype[A_WV_MAX_FUNCS];
    u32 foff[A_WV_MAX_DEFFUNCS], flen[A_WV_MAX_DEFFUNCS];
    struct { char name[A_WV_STR_MAX]; u32 fidx; } ex[A_WV_MAX_EXPORTS];
    const u8* src;      /* borrowed module bytes (caller keeps alive) */
    u32 src_len;
} WjModule;

typedef struct { const u8* p; u32 n; u32 i; } WR;

static int wrd(WR* r, u8* out){
    if (r->i >= r->n) return 0;
    *out = r->p[r->i++];
    return 1;
}
static int wru32(WR* r, u32* out){
    u32 v = 0;
    for (u32 k = 0; k < 5; k++){
        if (r->i >= r->n) return 0;
        u8 b = r->p[r->i++];
        if (k == 4 && (b & 0xF0)) return 0;
        v |= (u32)(b & 0x7F) << (7*k);
        if (!(b & 0x80)){ *out = v; return 1; }
    }
    return 0;
}
static int wrsleb(WR* r, u64* out){
    u64 v = 0; u32 shift = 0;
    for (u32 k = 0; k < 10; k++){
        if (r->i >= r->n) return 0;
        u8 b = r->p[r->i++];
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)){
            if ((b & 0x40) && shift < 64) v |= ~0ull << shift;
            *out = v;
            return 1;
        }
    }
    return 0;
}
static int wrstr(WR* r, char* out, u32 cap){
    u32 n;
    if (!wru32(r,&n) || n >= cap || r->i + n > r->n) return 0;
    memcpy(out, r->p + r->i, n); out[n] = 0; r->i += n;
    return 1;
}

static WjModule* wj_parse(const u8* bytes, u32 len){
    if (!bytes || len < 8) return NULL;
    if (memcmp(bytes, "\x00" "asm", 4) != 0) return NULL;
    WjModule* m = (WjModule*)calloc(1, sizeof *m);
    if (!m) return NULL;
    u32 pos = 8, last = 0, func_decl = 0;
    while (pos < len){
        WR rs = { bytes, len, pos };
        u8 id; u32 size;
        if (!wrd(&rs,&id) || !wru32(&rs,&size)) goto bad;
        if (rs.i + size > len || size > len) goto bad;
        if (id != 0){
            if (id <= last) goto bad;
            last = id;
        }
        WR rp = { bytes, len, rs.i };
        switch (id){
        case 1: {
            u32 n;
            if (!wru32(&rp,&n) || n > A_WV_MAX_TYPES) goto bad;
            for (u32 i = 0; i < n; i++){
                u8 tag, t; u32 np, nr;
                if (!wrd(&rp,&tag) || tag != 0x60) goto bad;
                if (!wru32(&rp,&np) || np > A_WV_MAX_PARAMS) goto bad;
                for (u32 k = 0; k < np; k++){ if (!wrd(&rp,&t)) goto bad; }
                if (!wru32(&rp,&nr) || nr > 1) goto bad;
                for (u32 k = 0; k < nr; k++){ if (!wrd(&rp,&t)) goto bad; }
                m->np[i] = (u8)np; m->nr[i] = (u8)nr;
            }
            m->ntypes = n;
            break;
        }
        case 2: {
            u32 n;
            if (!wru32(&rp,&n) || n > A_WV_MAX_IMPORTS) goto bad;
            for (u32 i = 0; i < n; i++){
                char s[A_WV_STR_MAX]; u8 kind; u32 t;
                if (!wrstr(&rp,s,sizeof s) || !wrstr(&rp,s,sizeof s)) goto bad;
                if (!wrd(&rp,&kind) || kind != 0 || !wru32(&rp,&t)) goto bad;
            }
            m->nimp = n;
            break;
        }
        case 3: {
            u32 n;
            if (!wru32(&rp,&n) || n > A_WV_MAX_DEFFUNCS) goto bad;
            for (u32 i = 0; i < n; i++){
                u32 t;
                if (!wru32(&rp,&t) || t >= m->ntypes) goto bad;
                m->ftype[m->nimp + i] = (u8)t;
            }
            func_decl = n;
            break;
        }
        case 7: {
            u32 n;
            if (!wru32(&rp,&n) || n > A_WV_MAX_EXPORTS) goto bad;
            for (u32 i = 0; i < n; i++){
                char name[A_WV_STR_MAX]; u8 kind; u32 idx;
                if (!wrstr(&rp,name,sizeof name) || !wrd(&rp,&kind)) goto bad;
                if (!wru32(&rp,&idx)) goto bad;
                if (kind != 0) continue;
                if (idx >= m->nimp + func_decl) goto bad;
                snprintf(m->ex[m->nex].name, A_WV_STR_MAX, "%s", name);
                m->ex[m->nex].fidx = idx;
                m->nex++;
            }
            break;
        }
        case 10: {
            u32 n;
            if (!wru32(&rp,&n) || n != func_decl) goto bad;
            for (u32 i = 0; i < n; i++){
                u32 sz;
                if (!wru32(&rp,&sz) || sz == 0 || sz > A_WV_MAX_BODY) goto bad;
                if (rp.i + sz > len) goto bad;
                m->foff[i] = rp.i; m->flen[i] = sz;
                rp.i += sz;
                m->ndef++;
            }
            break;
        }
        default: break;
        }
        pos = rs.i + size;
    }
    if (m->ndef != func_decl) goto bad;
    m->src = bytes; m->src_len = len;
    return m;
bad:
    free(m);
    return NULL;
}

static int wj_find_export(const WjModule* m, const char* func, u32* fidx){
    for (u32 i = 0; i < m->nex; i++)
        if (strcmp(m->ex[i].name, func) == 0){ *fidx = m->ex[i].fidx; return A_OK; }
    return A_ERR_NOTFOUND;
}

/* ============================ code generation ============================ */

#define A_WJ_THRESHOLD    3u
#define A_WJ_CODE_BUDGET  (128u<<10)
#define A_WJ_MAX_D        4096u
#define A_WJ_MAX_PATCH    64u
#define A_WJ_MAX_SITES    9000u
#define A_WJ_BUF          (160u<<10)
#define A_WJ_PROLOGUE     256u

enum { WJ_T_FUEL, WJ_T_OOB, WJ_T_DIV, WJ_T_UNR, WJ_T__N };

typedef struct WjLabel {
    u32    height, arity;
    int    is_loop, is_func, has_else;
    size_t body_pos;
    size_t if_jz;
    size_t patch[A_WJ_MAX_PATCH];
    u32    npatch;
} WjLabel;

typedef struct WjGen {
    Em       em;
    WjModule* m;
    u32      fidx, body_off, body_len;
    u32      nparams, nrets, nloc, opbase;
    u32      d, dmax;
    WjLabel  lab[A_WV_MAX_NEST + 1];
    u32      nlab;
    size_t   tsite[WJ_T__N][A_WJ_MAX_SITES];
    u32      nts[WJ_T__N];
    size_t   ok_site[A_WJ_MAX_SITES];   u32 nok;
    size_t   tail_site[A_WJ_MAX_SITES];  u32 ntail;
    size_t   fsub_site, fadd_site;
    int      rc;
    int      dead;      /* last op was an unconditional transfer: the
                         * fallthrough cannot reach the next merge   */
} WjGen;

static const int OFF_FUEL  = (int)(offsetof(struct AWasm, fuel));
static const int OFF_MEM   = (int)(offsetof(struct AWasm, mem));
static const int OFF_PAGES = (int)(offsetof(struct AWasm, mempages));
static const int OFF_GVAL  = (int)(offsetof(struct AWasm, gval));

static i32 wj_os(WjGen* g, u32 d){ return (i32)(g->opbase + 8*d); }
static i32 wj_local_slot(u32 i){ return (i32)(8*(i - 4)); }

static void wj_fuel(WjGen* g){
    e8(&g->em, wj_rex(1,0,0,1)); e8(&g->em,0x83); e8(&g->em,0xED); e8(&g->em,1);
    if (g->nts[WJ_T_FUEL] >= A_WJ_MAX_SITES){ g->rc = A_ERR_BUSY; return; }
    size_t s = jcc32(&g->em, CC_E);
    g->tsite[WJ_T_FUEL][g->nts[WJ_T_FUEL]++] = s;
}

static void wj_trap_jmp(WjGen* g, int kind){
    if (g->nts[kind] >= A_WJ_MAX_SITES){ g->rc = A_ERR_BUSY; return; }
    size_t s = jmp32(&g->em);
    g->tsite[kind][g->nts[kind]++] = s;
}

static void wj_trap_jcc(WjGen* g, int kind, u8 cc){
    if (g->nts[kind] >= A_WJ_MAX_SITES){ g->rc = A_ERR_BUSY; return; }
    size_t s = jcc32(&g->em, cc);
    g->tsite[kind][g->nts[kind]++] = s;
}

static void wj_push1(WjGen* g){
    if (g->d >= A_WJ_MAX_D){ g->rc = A_ERR_BUSY; return; }
    g->d++;
    if (g->d > g->dmax) g->dmax = g->d;
}

static void wj_ld(WjGen* g, int reg, u32 d){ mov_r_slot(&g->em, reg, wj_os(g,d), 1); }
static void wj_st(WjGen* g, u32 d, int reg){ mov_slot_r(&g->em, wj_os(g,d), reg, 1); }

static void wj_copy(WjGen* g, u32 dst, u32 src){
    if (dst == src) return;
    wj_ld(g, RAX, src);
    wj_st(g, dst, RAX);
}

static const u8 wj_load_size[14] = {4,8,4,8, 1,1,2,2, 1,1,2,2, 4,4};
static const u8 wj_store_size[9] = {4,8,4,8, 1,2, 1,2, 4};
static const u8 wj_cc_cmp[10] = {
    CC_E, CC_NE, CC_L, CC_B, CC_G, CC_A, CC_LE, CC_BE, CC_GE, CC_AE
};

static void wj_emit_binop(WjGen* g, u8 op){
    Em* e = &g->em;
    u32 d1 = g->d - 2;
    int w = (op >= 0x7C);
    mov_r_slot(e, RAX, wj_os(g,d1), w);
    mov_r_slot(e, RCX, wj_os(g,d1+1), w);
    switch (op){
    case 0x6A: case 0x7C: add_rr(e,RAX,RCX,w); break;
    case 0x6B: case 0x7D: sub_rr(e,RAX,RCX,w); break;
    case 0x6C: case 0x7E:
        e8(e, wj_rex(w,0,0,0)); e8(e,0x0F); e8(e,0xAF);
        e8(e,(u8)(0xC0|(LO3(RAX)<<3)|LO3(RCX)));
        break;
    case 0x71: case 0x83: and_rr(e,RAX,RCX,w); break;
    case 0x72: case 0x84: or_rr(e,RAX,RCX,w); break;
    case 0x73: case 0x85: xor_rr(e,RAX,RCX,w); break;
    case 0x74: case 0x86: shift_cl(e,RAX,4,w); break;
    case 0x75: case 0x87: shift_cl(e,RAX,7,w); break;
    case 0x76: case 0x88: shift_cl(e,RAX,5,w); break;
    case 0x77: case 0x89: shift_cl(e,RAX,0,w); break;
    case 0x78: case 0x8A: shift_cl(e,RAX,1,w); break;
    default: g->rc = A_ERR_BUSY; return;
    }
    /* 32-bit ops zero the upper half of the register, and the slot
     * invariant is the interpreter's zero-extended-u32-in-u64: always
     * store the full 64 bits. */
    mov_slot_r(e, wj_os(g,d1), RAX, 1);
    g->d = d1 + 1;
}

static void wj_emit_cmp(WjGen* g, u8 op){
    Em* e = &g->em;
    u32 d1 = g->d - 2;
    int w = (op >= 0x51);
    mov_r_slot(e, RAX, wj_os(g,d1), w);
    e8(e, wj_rex(w,0,0,0)); e8(e,0x3B);
    e8(e,(u8)(0x84 | (LO3(RAX)<<3))); e8(e,0x24); e32(e,(u32)wj_os(g,d1+1));
    setcc_al(e, wj_cc_cmp[op - (w ? 0x51 : 0x46)]);
    movzx_eax_al(e);
    mov_slot_r(e, wj_os(g,d1), RAX, 1);
    g->d = d1 + 1;
}

static void wj_emit_eqz(WjGen* g, u8 op){
    Em* e = &g->em;
    u32 d1 = g->d - 1;
    int w = (op == 0x50);
    mov_r_slot(e, RAX, wj_os(g,d1), w);
    test_rr(e,RAX,RAX,w);
    setcc_al(e, CC_E);
    movzx_eax_al(e);
    mov_slot_r(e, wj_os(g,d1), RAX, 1);
}

static void wj_emit_bitcnt(WjGen* g, u8 op){
    Em* e = &g->em;
    u32 d1 = g->d - 1;
    int w = (op >= 0x79);
    u8 op2 = (op == 0x67 || op == 0x79) ? 0xBD
           : (op == 0x68 || op == 0x7A) ? 0xBC : 0xB8;
    mov_r_slot(e, RAX, wj_os(g,d1), w);
    popcnt_lzcnt(e, RAX, op2, w);
    mov_slot_r(e, wj_os(g,d1), RAX, 1);
}

static void wj_emit_divmod(WjGen* g, u8 op){
    Em* e = &g->em;
    u32 d1 = g->d - 2;
    int w   = (op >= 0x7F);
    int sgn = (op == 0x6D || op == 0x6F || op == 0x7F || op == 0x81);
    int rem = (op == 0x6F || op == 0x70 || op == 0x81 || op == 0x82);
    mov_r_slot(e, RAX, wj_os(g,d1), w);
    mov_r_slot(e, RCX, wj_os(g,d1+1), w);
    test_rr(e,RCX,RCX,w);
    wj_trap_jcc(g, WJ_T_DIV, CC_E);
    if (sgn){
        cmp_r_imm8s(e, RCX, -1, w);
        size_t s_notm1 = jcc32(e, CC_NE);
        if (w){ mov_r_imm64(e, RDX, 0x8000000000000000ull); cmp_rr(e,RAX,RDX,1); }
        else   { e8(e,0x3D); e32(e,0x80000000u); }        /* cmp eax, imm32 */
        if (rem){
            size_t s_min = jcc32(e, CC_E);        /* INT_MIN % -1 == 0 */
            wj_patch(e, s_notm1, e->len);
            cdq_cqo(e, w); group_f7(e, 7, w);     /* idiv rcx */
            mov_slot_r(e, wj_os(g,d1), RDX, 1);  /* zero-extended (u32 for i32) */
            size_t s_done = jmp32(e);
            wj_patch(e, s_min, e->len);
            xor_rr(e,RAX,RAX,1);
            mov_slot_r(e, wj_os(g,d1), RAX, 1);
            wj_patch(e, s_done, e->len);
        } else {
            wj_trap_jcc(g, WJ_T_DIV, CC_E);       /* overflow -> DIV trap */
            wj_patch(e, s_notm1, e->len);
            cdq_cqo(e, w); group_f7(e, 7, w);
            mov_slot_r(e, wj_os(g,d1), RAX, 1);
        }
    } else {
        xor_rr(e,RDX,RDX,1);
        group_f7(e, 6, w);                       /* div rcx */
        mov_slot_r(e, wj_os(g,d1), rem ? RDX : RAX, 1);
    }
    g->d = d1 + 1;
}

static void wj_emit_load(WjGen* g, u8 op, u32 offset){
    Em* e = &g->em;
    u32 d1 = g->d - 1;
    u32 size = wj_load_size[op - 0x28];
    mov_r_slot(e, RAX, wj_os(g,d1), 0);           /* zext u32 address */
    if (offset){ mov_r_imm32(e, RCX, offset); add_rr(e,RAX,RCX,1); }
    e8(e, wj_rex(1,0,0,0)); e8(e,0x8D);           /* lea rcx, [rax+size] */
    e8(e,(u8)(0x40 | (LO3(RCX)<<3) | LO3(RAX))); e8(e,(u8)size);
    cmp_rr(e, RCX, R15, 1);
    wj_trap_jcc(g, WJ_T_OOB, CC_A);
    switch (op){
    case 0x28: mov_r_memv(e, RDX, 0); break;
    case 0x29: mov_r_memv(e, RDX, 1); break;
    case 0x2C: movx_memv(e, RDX, 0xBE, 0); break;
    case 0x2D: movx_memv(e, RDX, 0xB6, 0); break;
    case 0x2E: movx_memv(e, RDX, 0xBF, 0); break;
    case 0x2F: movx_memv(e, RDX, 0xB7, 0); break;
    case 0x30: movx_memv(e, RDX, 0xBE, 1); break;
    case 0x31: movx_memv(e, RDX, 0xB6, 1); break;
    case 0x32: movx_memv(e, RDX, 0xBF, 1); break;
    case 0x33: movx_memv(e, RDX, 0xB7, 1); break;
    case 0x34: e8(e, wj_rex(1,0,0,1)); e8(e,0x63);   /* movsxd rdx, dword */
               e8(e,(u8)(0x04|(LO3(RDX)<<3))); e8(e,0x06); break;
    case 0x35: mov_r_memv(e, RDX, 0); break;
    default: g->rc = A_ERR_BUSY; return;
    }
    mov_slot_r(e, wj_os(g,d1), RDX, 1);
}

static void wj_emit_store(WjGen* g, u8 op, u32 offset){
    Em* e = &g->em;
    u32 da = g->d - 2;                 /* address slot (pushed first)  */
    u32 d1 = g->d - 1;                 /* value slot (pushed second)   */
    u32 size = wj_store_size[op - 0x36];
    mov_r_slot(e, RDX, wj_os(g,d1), 1);            /* value (64-bit) */
    mov_r_slot(e, RAX, wj_os(g,da), 0);            /* zext u32 address */
    if (offset){ mov_r_imm32(e, RCX, offset); add_rr(e,RAX,RCX,1); }
    e8(e, wj_rex(1,0,0,0)); e8(e,0x8D);
    e8(e,(u8)(0x40 | (LO3(RCX)<<3) | LO3(RAX))); e8(e,(u8)size);
    cmp_rr(e, RCX, R15, 1);
    wj_trap_jcc(g, WJ_T_OOB, CC_A);
    switch (size){
    case 1: e8(e, wj_rex(0,0,0,1)); e8(e,0x88);
            e8(e,(u8)(0x04|(LO3(RDX)<<3))); e8(e,0x06); break;
    case 2: mov_memv_r(e, RDX, 1, 1); break;
    case 4: mov_memv_r(e, RDX, 0, 0); break;
    case 8: mov_memv_r(e, RDX, 1, 0); break;
    }
    g->d = da;      /* store consumes address + value */
}

static void wj_emit_local_get(WjGen* g, u32 i){
    wj_push1(g);
    if (g->rc != A_OK) return;
    if (i < 4){
        mov_slot_r(&g->em, wj_os(g,g->d-1), R8+(int)i, 1);
    } else {
        mov_r_slot(&g->em, RAX, wj_local_slot(i), 1);
        mov_slot_r(&g->em, wj_os(g,g->d-1), RAX, 1);
    }
}

static void wj_emit_local_set(WjGen* g, u32 i){
    u32 d1 = g->d - 1;
    if (i < 4){
        mov_r_slot(&g->em, R8+(int)i, wj_os(g,d1), 1);
    } else {
        mov_r_slot(&g->em, RAX, wj_os(g,d1), 1);
        mov_slot_r(&g->em, wj_local_slot(i), RAX, 1);
    }
    g->d = d1;
}

static void wj_emit_local_tee(WjGen* g, u32 i){
    u32 d1 = g->d - 1;
    if (i < 4){
        mov_r_slot(&g->em, R8+(int)i, wj_os(g,d1), 1);
    } else {
        mov_r_slot(&g->em, RAX, wj_os(g,d1), 1);
        mov_slot_r(&g->em, wj_local_slot(i), RAX, 1);
    }
    /* the slot keeps the value: net stack effect 0 */
}

static void wj_emit_br(WjGen* g, u32 depth){
    if (depth >= g->nlab){ g->rc = A_ERR_BUSY; return; }
    WjLabel* L = &g->lab[g->nlab - 1 - depth];
    if (L->is_func){
        if (g->nrets){
            if (g->d < 1){ g->rc = A_ERR_BUSY; return; }
            wj_copy(g, 0, g->d - 1);
        }
        if (g->nok >= A_WJ_MAX_SITES){ g->rc = A_ERR_BUSY; return; }
        g->ok_site[g->nok++] = jmp32(&g->em);
        return;
    }
    if (L->arity){
        if (g->d < L->height + 1){ g->rc = A_ERR_BUSY; return; }
        wj_copy(g, L->height, g->d - 1);
    }
    if (L->is_loop){
        size_t s = jmp32(&g->em);
        wj_patch(&g->em, s, L->body_pos);
    } else {
        if (L->npatch >= A_WJ_MAX_PATCH){ g->rc = A_ERR_BUSY; return; }
        L->patch[L->npatch++] = jmp32(&g->em);
    }
}

static void wj_label_push(WjGen* g, u32 height, u32 arity, int is_loop,
                          size_t body_pos){
    if (g->nlab >= A_WV_MAX_NEST + 1){ g->rc = A_ERR_BUSY; return; }
    WjLabel* L = &g->lab[g->nlab++];
    memset(L, 0, sizeof *L);
    L->height = height;
    L->arity = arity;
    L->is_loop = is_loop;
    L->body_pos = body_pos;
}

/* ------------------------ the body compiler ----------------------------- */

static int wj_compile_body(WjGen* g){
    Em* e = &g->em;
    WR r = { g->m->src, g->m->src_len, g->body_off };
    u32 body_end = g->body_off + g->body_len;

    u32 ngroups, nloc = g->nparams;
    if (!wru32(&r,&ngroups) || ngroups > 64) return A_ERR_BUSY;
    for (u32 i = 0; i < ngroups; i++){
        u32 cnt; u8 t;
        if (!wru32(&r,&cnt) || !wrd(&r,&t)) return A_ERR_BUSY;
        if (cnt > 1024 || nloc + cnt > 1024) return A_ERR_BUSY;
        nloc += cnt;
    }
    g->nloc = nloc;
    g->opbase = (nloc > 4) ? 8*(nloc - 4) : 0;

    g->nlab = 0;
    wj_label_push(g, 0, g->nrets, 0, 0);
    if (g->rc != A_OK) return g->rc;
    g->lab[0].is_func = 1;
    g->d = 0; g->dmax = 0;

    int done = 0;
    while (!done && g->rc == A_OK){
        if (e->len > A_WJ_CODE_BUDGET || r.i >= body_end) return A_ERR_BUSY;
        u8 op;
        if (!wrd(&r,&op)) return A_ERR_BUSY;

        switch (op){
        case 0x01: wj_fuel(g); g->dead = 0; break;               /* nop */
        case 0x00: wj_fuel(g); if (g->rc) break;             /* unreachable */
                    wj_trap_jmp(g, WJ_T_UNR); g->dead = 1; break;

        case 0x02: case 0x03: case 0x04: {                  /* block/loop/if */
            u8 bt;
            if (!wrd(&r,&bt)) return A_ERR_BUSY;
            if (bt != 0x40 && (bt < 0x7C || bt > 0x7F)) return A_ERR_BUSY;
            u32 arity = (bt == 0x40) ? 0 : 1;
            wj_fuel(g); if (g->rc) break;
            if (op == 0x04){
                if (g->d < 1) return A_ERR_BUSY;
                u32 dcond = g->d - 1;
                g->d = dcond;
                mov_r_slot(e, RAX, wj_os(g,dcond), 0);
                test_rr(e,RAX,RAX,0);
                wj_label_push(g, g->d, arity, 0, 0);
                if (g->rc) break;
                g->lab[g->nlab-1].if_jz = jcc32(e, CC_E);
            } else {
                wj_label_push(g, g->d, arity, op == 0x03, e->len);
                if (g->rc) break;
            }
            break;
        }

        case 0x05: {                                        /* else */
            wj_fuel(g); if (g->rc) break;
            if (g->nlab < 2 || g->lab[g->nlab-1].has_else ||
                !g->lab[g->nlab-1].if_jz) return A_ERR_BUSY;
            WjLabel* L = &g->lab[g->nlab-1];
            if (L->npatch >= A_WJ_MAX_PATCH) return A_ERR_BUSY;
            L->patch[L->npatch++] = jmp32(e);
            wj_patch(e, L->if_jz, e->len);
            L->has_else = 1;
            break;
        }

        case 0x0B: {                                        /* end */
            wj_fuel(g); if (g->rc) break;
            if (g->nlab == 1){
                /* dead fallthrough (unreachable/br/return) never lands
                 * here; live fallthrough must carry the result        */
                if (!g->dead && g->d != g->nrets) return A_ERR_BUSY;
                size_t ok_pos = e->len;
                for (u32 i = 0; i < g->nok; i++)
                    wj_patch(e, g->ok_site[i], ok_pos);
                if (g->nrets){
                    mov_r_slot(e, RDX, wj_os(g,0), 1);
                    e8(e, wj_rex(1,0,0,0)); e8(e,0x89);
                    e8(e,(u8)(0x03 | (LO3(RDX)<<3)));  /* mov [rbx], rdx */
                }
                xor_rr(e,RAX,RAX,1);
                if (g->ntail >= A_WJ_MAX_SITES) return A_ERR_BUSY;
                g->tail_site[g->ntail++] = jmp32(e);
                done = 1;
            } else {
                WjLabel* L = &g->lab[--g->nlab];
                if (g->d != L->height + L->arity) return A_ERR_BUSY;
                if (!L->has_else && L->if_jz){
                    if (L->npatch >= A_WJ_MAX_PATCH) return A_ERR_BUSY;
                    L->patch[L->npatch++] = L->if_jz;
                }
                for (u32 i = 0; i < L->npatch; i++)
                    wj_patch(e, L->patch[i], e->len);
            }
            break;
        }

        case 0x0C: {                                        /* br */
            u32 depth;
            if (!wru32(&r,&depth)) return A_ERR_BUSY;
            wj_fuel(g); if (g->rc) break;
            wj_emit_br(g, depth);
            if (g->rc != A_OK) return g->rc;
            g->dead = 1;
            break;
        }

        case 0x0D: {                                        /* br_if */
            u32 depth;
            if (!wru32(&r,&depth)) return A_ERR_BUSY;
            wj_fuel(g); if (g->rc) break;
            if (g->d < 1) return A_ERR_BUSY;
            u32 dcond = g->d - 1;
            g->d = dcond;
            mov_r_slot(e, RAX, wj_os(g,dcond), 0);
            test_rr(e,RAX,RAX,0);
            size_t j_no = jcc32(e, CC_E);
            wj_emit_br(g, depth);
            if (g->rc != A_OK) return g->rc;
            wj_patch(e, j_no, e->len);
            break;
        }

        case 0x0E: {                                        /* br_table */
            u32 n;
            if (!wru32(&r,&n) || n > A_WV_MAX_BR_TABLE) return A_ERR_BUSY;
            u32 vec[A_WV_MAX_BR_TABLE];
            for (u32 i = 0; i < n; i++)
                if (!wru32(&r,&vec[i])) return A_ERR_BUSY;
            u32 dflt;
            if (!wru32(&r,&dflt)) return A_ERR_BUSY;
            wj_fuel(g); if (g->rc) break;
            if (g->d < 1) return A_ERR_BUSY;
            /* v2.1.2 (bug-hunt engine-34): the budget check runs only at
             * loop TOPS — a maximal br_table emits everything inside ONE
             * iteration: 8 (mov) + 11*n (cmp+jcc) + 5 (default jmp) +
             * 21*(n+1) (per-target wj_emit_br worst: wj_copy 16 + jmp32
             * 5) = ~33 KB at n=1024, which crossed A_WJ_BUF from a
             * budget-legal e->len and wrote past the 160 KB heap buffer.
             * Account the whole opcode's worst case up front; the
             * A_ERR_BUSY fallback (interpreter) takes it. */
            {
                u64 worst = 8ull + 11ull*n + 5ull + 21ull*(u64)(n + 1);
                if ((u64)e->len + worst > A_WJ_BUF) return A_ERR_BUSY;
            }
            u32 didx = g->d - 1;
            g->d = didx;
            mov_r_slot(e, RAX, wj_os(g,didx), 0);
            size_t je[A_WV_MAX_BR_TABLE];
            for (u32 i = 0; i < n; i++){
                e8(e,0x3D); e32(e,i);                      /* cmp eax, i */
                je[i] = jcc32(e, CC_E);
            }
            size_t jd = jmp32(e);
            for (u32 i = 0; i <= n; i++){
                u32 depth = (i < n) ? vec[i] : dflt;
                wj_patch(e, (i < n) ? je[i] : jd, e->len);
                wj_emit_br(g, depth);
                if (g->rc != A_OK) return g->rc;
            }
            g->dead = 1;
            break;
        }

        case 0x0F: {                                        /* return */
            wj_fuel(g); if (g->rc) break;
            if (g->nrets){
                if (g->d < 1) return A_ERR_BUSY;
                wj_copy(g, 0, g->d - 1);
            }
            if (g->nok >= A_WJ_MAX_SITES) return A_ERR_BUSY;
            g->ok_site[g->nok++] = jmp32(e);
            g->dead = 1;
            break;
        }

        case 0x1A: wj_fuel(g); if (g->d) g->d--; break;    /* drop */

        case 0x1B: {                                        /* select */
            wj_fuel(g); if (g->rc) break;
            if (g->d < 3) return A_ERR_BUSY;
            mov_r_slot(e, RDX, wj_os(g,g->d-1), 0);  /* cond (u32) */
            mov_r_slot(e, RAX, wj_os(g,g->d-3), 1);   /* a */
            mov_r_slot(e, RCX, wj_os(g,g->d-2), 1);   /* b */
            test_rr(e,RDX,RDX,0);
            cmovcc_rr(e, CC_E, RAX, RCX);            /* c==0 -> b */
            mov_slot_r(e, wj_os(g,g->d-3), RAX, 1);
            g->d -= 2;
            break;
        }

        case 0x20: { u32 i; if (!wru32(&r,&i) || i >= g->nloc) return A_ERR_BUSY;
                     wj_fuel(g); wj_emit_local_get(g, i); break; }
        case 0x21: { u32 i; if (!wru32(&r,&i) || i >= g->nloc) return A_ERR_BUSY;
                     wj_fuel(g); wj_emit_local_set(g, i); break; }
        case 0x22: { u32 i; if (!wru32(&r,&i) || i >= g->nloc) return A_ERR_BUSY;
                     wj_fuel(g); wj_emit_local_tee(g, i); break; }

        case 0x23: { u32 i; wj_fuel(g); if (g->rc) break;
                     if (!wru32(&r,&i) || i >= A_WV_MAX_GLOBALS) return A_ERR_BUSY;
                     wj_push1(g); if (g->rc) break;
                     mov_r_wfield(e, RAX, OFF_GVAL + 8*(int)i, 1);
                     mov_slot_r(e, wj_os(g,g->d-1), RAX, 1);
                     break; }
        case 0x24: { u32 i; wj_fuel(g); if (g->rc) break;
                     if (!wru32(&r,&i) || i >= A_WV_MAX_GLOBALS) return A_ERR_BUSY;
                     mov_r_slot(e, RAX, wj_os(g,g->d-1), 1);
                     mov_wfield_r(e, OFF_GVAL + 8*(int)i, RAX);
                     g->d--;
                     break; }

        case 0x28: case 0x29: case 0x2C: case 0x2D:
        case 0x2E: case 0x2F: case 0x30: case 0x31:
        case 0x32: case 0x33: case 0x34: case 0x35: {
            u32 align_, offset;
            if (!wru32(&r,&align_) || !wru32(&r,&offset)) return A_ERR_BUSY;
            wj_fuel(g); if (g->rc) break;
            wj_emit_load(g, op, offset);
            break;
        }

        case 0x36: case 0x37: case 0x3A: case 0x3B:
        case 0x3C: case 0x3D: case 0x3E: {
            u32 align_, offset;
            if (!wru32(&r,&align_) || !wru32(&r,&offset)) return A_ERR_BUSY;
            wj_fuel(g); if (g->rc) break;
            wj_emit_store(g, op, offset);
            break;
        }

        case 0x3F: { u8 rb; if (!wrd(&r,&rb) || rb != 0) return A_ERR_BUSY;
                     wj_fuel(g); if (g->rc) break;
                     wj_push1(g); if (g->rc) break;
                     mov_r_wfield(e, RAX, OFF_PAGES, 0);
                     mov_slot_r(e, wj_os(g,g->d-1), RAX, 1);
                     break; }

        case 0x41: { u64 q; wj_fuel(g); if (g->rc) break;
                     if (!wrsleb(&r,&q)) return A_ERR_BUSY;
                     wj_push1(g); if (g->rc) break;
                     mov_r_imm32(e, RAX, (u32)q);
                     mov_slot_r(e, wj_os(g,g->d-1), RAX, 1);
                     break; }
        case 0x42: { u64 q; wj_fuel(g); if (g->rc) break;
                     if (!wrsleb(&r,&q)) return A_ERR_BUSY;
                     wj_push1(g); if (g->rc) break;
                     mov_r_imm64(e, RAX, q);
                     mov_slot_r(e, wj_os(g,g->d-1), RAX, 1);
                     break; }

        case 0x45: case 0x50: wj_fuel(g); wj_emit_eqz(g, op); break;

        case 0x46: case 0x47: case 0x48: case 0x49:
        case 0x4A: case 0x4B: case 0x4C: case 0x4D:
        case 0x4E: case 0x4F:
        case 0x51: case 0x52: case 0x53: case 0x54:
        case 0x55: case 0x56: case 0x57: case 0x58:
        case 0x59: case 0x5A:
            wj_fuel(g); wj_emit_cmp(g, op); break;

        case 0x67: case 0x68: case 0x69:
        case 0x79: case 0x7A: case 0x7B:
            if (!wj_feat()) return A_ERR_BUSY;
            wj_fuel(g); wj_emit_bitcnt(g, op); break;

        case 0x6A: case 0x6B: case 0x6C:
        case 0x71: case 0x72: case 0x73:
        case 0x74: case 0x75: case 0x76: case 0x77: case 0x78:
        case 0x7C: case 0x7D: case 0x7E:
        case 0x83: case 0x84: case 0x85:
        case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A:
            wj_fuel(g); wj_emit_binop(g, op); break;

        case 0x6D: case 0x6E: case 0x6F: case 0x70:
        case 0x7F: case 0x80: case 0x81: case 0x82:
            wj_fuel(g); wj_emit_divmod(g, op); break;

        case 0xA7: { u32 d1 = g->d - 1; wj_fuel(g); if (g->rc) break;
                     mov_r_slot(e, RAX, wj_os(g,d1), 0);
                     mov_slot_r(e, wj_os(g,d1), RAX, 1); break; }
        case 0xAC: { u32 d1 = g->d - 1; wj_fuel(g); if (g->rc) break;
                     e8(e, wj_rex(1,0,0,0)); e8(e,0x63);   /* movsxd rax, dword */
                     e8(e,(u8)(0x84|(LO3(RAX)<<3))); e8(e,0x24); e32(e,(u32)wj_os(g,d1));
                     mov_slot_r(e, wj_os(g,d1), RAX, 1); break; }
        case 0xAD: { u32 d1 = g->d - 1; wj_fuel(g); if (g->rc) break;
                     mov_r_slot(e, RAX, wj_os(g,d1), 0);
                     mov_slot_r(e, wj_os(g,d1), RAX, 1); break; }

        default:
            /* call/call_indirect, memory.grow, float/f64 ops and anything
             * outside the documented subset reject the compile — the
             * interpreter runs these functions. */
            return A_ERR_BUSY;
        }
    }
    if (g->rc != A_OK) return g->rc;
    if (!done) return A_ERR_BUSY;
    return A_OK;
}

/* ===================== prologue / stubs / assembly ======================= */

static void wj_emit_stub(WjGen* g, int kind, int code){
    Em* e = &g->em;
    size_t pos = e->len;
    for (u32 i = 0; i < g->nts[kind]; i++)
        wj_patch(e, g->tsite[kind][i], pos);
    mov_r_imm32(e, RAX, (u32)code);
    if (g->ntail >= A_WJ_MAX_SITES){ g->rc = A_ERR_BUSY; return; }
    g->tail_site[g->ntail++] = jmp32(e);
}

static int wj_finish(WjGen* g, u8* buf, u32* size_out){
    Em* e = &g->em;

    wj_emit_stub(g, WJ_T_FUEL, A_WASM_TRAP_FUEL);
    wj_emit_stub(g, WJ_T_OOB,   A_WASM_TRAP_OOB);
    wj_emit_stub(g, WJ_T_DIV,   A_WASM_TRAP_DIV);
    wj_emit_stub(g, WJ_T_UNR,   A_WASM_TRAP_UNREACH);
    if (g->rc != A_OK) return g->rc;

    size_t tail_pos = e->len;
    mov_wfield_r(e, OFF_FUEL, R13);
    e8(e, wj_rex(1,0,0,0)); e8(e,0x81); e8(e,0xC4);   /* add rsp, imm32 */
    g->fadd_site = e->len; e32(e,0);
    pop_r(e,R15); pop_r(e,R14); pop_r(e,R13); pop_r(e,R12);
    pop_r(e,R11); pop_r(e,R10); pop_r(e,R9); pop_r(e,R8);
    pop_r(e,RBX);
    e8(e,0xC3);

    u32 F = g->opbase + 8*g->dmax;
    F = (F + 15u) & ~15u;
    if (F == 0) F = 16;

    Em pe = { buf, 0 };
    push_r(&pe,RBX); push_r(&pe,R8); push_r(&pe,R9);
    push_r(&pe,R10); push_r(&pe,R11);
    push_r(&pe,R12); push_r(&pe,R13); push_r(&pe,R14); push_r(&pe,R15);
    mov_rr(&pe, R12, RDI, 1);
    mov_rr(&pe, RBX, RDX, 1);
    mov_r_wfield(&pe, R13, OFF_FUEL, 1);
    mov_r_wfield(&pe, R14, OFF_MEM, 1);
    mov_r_wfield(&pe, R15, OFF_PAGES, 0);
    shl_r_imm(&pe, R15, 16, 1);
    e8(&pe, wj_rex(1,0,0,0)); e8(&pe,0x81); e8(&pe,0xEC);  /* sub rsp, imm32 */
    g->fsub_site = pe.len; e32(&pe,0);
    for (u32 i = 0; i < g->nparams && i < 4; i++)
        mov_r_arg(&pe, R8+(int)i, (u8)(8*i));
    xor_rr(&pe, RAX, RAX, 1);
    for (u32 i = 4; i < g->nparams; i++){
        mov_r_arg(&pe, RAX, (u8)(8*i));
        mov_slot_r(&pe, wj_local_slot(i), RAX, 1);
    }
    for (u32 i = g->nparams; i < g->nloc; i++){
        if (i < 4) xor_rr(&pe, R8+(int)i, R8+(int)i, 1);
        else mov_slot_r(&pe, wj_local_slot(i), RAX, 1);
    }
    if (pe.len > A_WJ_PROLOGUE) return A_ERR_BUSY;
    while (pe.len < A_WJ_PROLOGUE) e8(&pe, 0x90);

    i32 Fi = (i32)F;
    memcpy(buf + g->fsub_site, &Fi, 4);
    memcpy(e->p + g->fadd_site, &Fi, 4);
    for (u32 i = 0; i < g->ntail; i++)
        wj_patch(e, g->tail_site[i], tail_pos);

    *size_out = (u32)e->len;
    return A_OK;
}

/* ========================= arena + public API =========================== */

typedef struct AWjitFn AWjitFn;
typedef struct AWjit   AWjit;

struct AWjitFn {
    u8* code;
    u32 size;                 /* emitted bytes                        */
    u32 nargs, nrets;
};

/* fn introspection: entry address + emitted size (diagnostics/stats) */
void a_wjit_fn_info(const AWjitFn* f, u64* addr, u32* size){
    if (addr) *addr = f ? (u64)(uintptr_t)f->code : 0;
    if (size) *size = f ? f->size : 0;
}

#define A_WJ_ARENA   (1u<<20)
#define A_WJ_TRACK   8

typedef struct AWjitTrack {
    AWasm*      w;
    WjModule*   m;
    u32         cnt[A_WV_MAX_DEFFUNCS];
    AWjitFn*    fn[A_WV_MAX_DEFFUNCS];   /* (AWjitFn*)1 = rejected */
} AWjitTrack;

struct AWjit {
    u8*   arena;
    size_t used, cap;
    u32   threshold;
    u64   stats[4];        /* compiles, rejects, jit_calls, interp_calls */
    AWjitTrack track[A_WJ_TRACK];
};

enum { WJS_COMPILES = 0, WJS_REJECTS, WJS_JIT, WJS_INTERP, WJS__MAX };

AWjit* a_wjit_new(void){
    AWjit* j = (AWjit*)calloc(1, sizeof *j);
    if (!j) return NULL;
    j->arena = (u8*)mmap(NULL, A_WJ_ARENA, PROT_READ|PROT_WRITE,
                        MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (j->arena == MAP_FAILED){ free(j); return NULL; }
    j->cap = A_WJ_ARENA;
    j->threshold = A_WJ_THRESHOLD;
    return j;
}

void a_wjit_fn_free(AWjitFn* f){ free(f); }

void a_wjit_free(AWjit* j){
    if (!j) return;
    for (u32 i = 0; i < A_WJ_TRACK; i++){
        if (j->track[i].w){
            for (u32 k = 0; k < A_WV_MAX_DEFFUNCS; k++){
                AWjitFn* f = j->track[i].fn[k];
                if (f && f != (AWjitFn*)1) free(f);
            }
            free(j->track[i].m);
        }
    }
    if (j->arena && j->arena != MAP_FAILED) munmap(j->arena, A_WJ_ARENA);
    free(j);
}

void a_wjit_set_threshold(AWjit* j, u32 thr){ if (j) j->threshold = thr; }
u64  a_wjit_stat(AWjit* j, u32 idx){
    return (j && idx < WJS__MAX) ? j->stats[idx] : 0;
}

static int wjit_seal(AWjit* j){
    return mprotect(j->arena, j->cap, PROT_READ|PROT_EXEC) == 0 ? A_OK : A_ERR_IO;
}
static int wjit_unseal(AWjit* j){
    return mprotect(j->arena, j->cap, PROT_READ|PROT_WRITE) == 0 ? A_OK : A_ERR_IO;
}

/* compile one defined function of a parsed module into an AWjitFn.
 * The emitted code is instance-agnostic: the AWasm arrives as the
 * first argument at run time, so one compilation serves any number
 * of fresh instances of the same module bytes (the edge registry
 * pairs per-invocation fuel budgets with a cached compiled fn). */
/* emit into the private scratch buffer, then copy into the shared RW
 * arena between unseal/seal — the W^X discipline from the header, with
 * the arena never observable as both writable and executing. The
 * per-function budget, stack and patch-site caps all fail A_ERR_BUSY
 * (the caller's interpreter fallback), never a partial artifact. */
static int wj_compile(AWjit* j, WjModule* m, u32 fidx, AWjitFn** out){
    if (!j || !m || !out) return A_ERR_IO;
    *out = NULL;
    if (fidx < m->nimp || fidx >= m->nimp + m->ndef) return A_ERR_CORRUPT;
    u32 tidx = m->ftype[fidx];
    u32 nparams = m->np[tidx], nrets = m->nr[tidx];
    if (nparams > A_WV_MAX_PARAMS || nrets > 1) return A_ERR_BUSY;

    u8* buf = (u8*)malloc(A_WJ_BUF);
    if (!buf) return A_ERR_NOMEM;
    memset(buf, 0x90, A_WJ_PROLOGUE);
    WjGen* g = (WjGen*)calloc(1, sizeof *g);
    if (!g){ free(buf); return A_ERR_NOMEM; }
    g->em.p = buf; g->em.len = A_WJ_PROLOGUE;
    g->m = m; g->fidx = fidx;
    g->body_off = m->foff[fidx - m->nimp];
    g->body_len = m->flen[fidx - m->nimp];
    g->nparams = nparams; g->nrets = nrets;
    g->rc = A_OK;

    int rc = wj_compile_body(g);
    u32 size = 0;
    if (rc == A_OK) rc = wj_finish(g, buf, &size);
    if (rc == A_OK){
        if (j->used + size + 64 > j->cap){
            rc = A_ERR_BUSY;
        } else if (wjit_unseal(j) != A_OK){
            rc = A_ERR_IO;
        } else {
            memcpy(j->arena + j->used, buf, size);
            AWjitFn* f = (AWjitFn*)malloc(sizeof *f);
            if (!f) rc = A_ERR_NOMEM;
            else {
                f->code = j->arena + j->used;
                f->size = size;
                f->nargs = nparams;
                f->nrets = nrets;
                j->used += (size + 63) & ~(size_t)63;
                *out = f;
            }
            if (wjit_seal(j) != A_OK && rc == A_OK) rc = A_ERR_IO;
        }
    }
    free(g);
    free(buf);
    return rc;
}

int a_wjit_compile(AWjit* j, const u8* bytes, u32 len, const char* func,
                   AWjitFn** out){
    if (!j || !bytes || !func || !out) return A_ERR_IO;
    *out = NULL;
    WjModule* m = wj_parse(bytes, len);
    if (!m) return A_ERR_BUSY;
    u32 fidx;
    int rc = wj_find_export(m, func, &fidx);
    if (rc != A_OK){ free(m); return rc; }
    rc = wj_compile(j, m, fidx, out);
    free(m);
    return rc;
}

/* run sealed native code against a live interpreter instance. The
 * emitted prologue/epilogue are the contract: args in, callee-saved
 * pushed, fuel loaded into r13 and written back at EVERY exit path
 * (tail + the four trap stubs), so the instance's fuel accounting
 * survives the call exactly as the interpreter left it. Trap stubs
 * return the same trap codes wv_run would. The fuel==0 pre-check
 * mirrors the interpreter's first decanted instruction; w->running
 * keeps a JIT frame from nesting inside itself. */
int a_wjit_run(AWjitFn* f, AWasm* w, const u64* args, u32 nargs,
               u64* rets, u32 nrets){
    if (!f || !w) return A_ERR_IO;
    if (nargs != f->nargs || nrets != f->nrets) return A_ERR_CORRUPT;
    if (w->fuel == 0) return A_WASM_TRAP_FUEL;
    if (w->running) return A_ERR_BUSY;
    u64 dummy = 0;
    u64* rp = nrets ? rets : &dummy;
    union { u8* code; int (*fn)(void*, const void*, void*); } ent;
    ent.code = f->code;
    int rc;
    w->running = 1;
    rc = ent.fn(w, args, rp);
    w->running = 0;
    return rc;
}

int a_wjit_track(AWjit* j, AWasm* w, const u8* bytes, u32 len){
    if (!j || !w || !bytes) return A_ERR_IO;
    AWjitTrack* free_slot = NULL;
    for (u32 i = 0; i < A_WJ_TRACK; i++){
        if (j->track[i].w == w) return A_OK;            /* already tracked */
        if (!j->track[i].w && !free_slot) free_slot = &j->track[i];
    }
    if (!free_slot) return A_ERR_BUSY;
    WjModule* m = wj_parse(bytes, len);
    if (!m) return A_ERR_BUSY;
    memset(free_slot, 0, sizeof *free_slot);
    free_slot->w = w;
    free_slot->m = m;
    return A_OK;
}

/* the tiering dispatcher (edge.c's hot path calls this): per
 * (instance, function) heat counts; at the threshold the function
 * compiles once and the slot caches the AWjitFn. The sentinel
 * (AWjitFn*)1 marks "compile rejected" — a leaf/float/grow body or a
 * feature-less CPU stays on the interpreter forever, never retrying.
 * Imports always interpret (only defined functions are compilable). */
int a_wjit_invoke(AWjit* j, AWasm* w, const char* func,
                  const u64* args, u32 nargs, u64* rets, u32 nrets){
    if (!j || !w || !func) return A_ERR_IO;
    AWjitTrack* t = NULL;
    for (u32 i = 0; i < A_WJ_TRACK; i++)
        if (j->track[i].w == w){ t = &j->track[i]; break; }
    if (!t) return A_ERR_NOTFOUND;
    u32 fidx;
    if (wj_find_export(t->m, func, &fidx) != A_OK) return A_ERR_NOTFOUND;
    if (fidx < t->m->nimp){
        j->stats[WJS_INTERP]++;
        return a_wasm_call(w, func, args, nargs, rets, nrets);
    }
    u32 idx = fidx - t->m->nimp;
    if (t->fn[idx] == NULL){
        t->cnt[idx]++;
        if (t->cnt[idx] >= j->threshold){
            AWjitFn* f = NULL;
            int rc = wj_compile(j, t->m, fidx, &f);
            if (rc == A_OK){ t->fn[idx] = f; j->stats[WJS_COMPILES]++; }
            else { t->fn[idx] = (AWjitFn*)1; j->stats[WJS_REJECTS]++; }
        }
    }
    if (t->fn[idx] != NULL && t->fn[idx] != (AWjitFn*)1){
        j->stats[WJS_JIT]++;
        return a_wjit_run(t->fn[idx], w, args, nargs, rets, nrets);
    }
    j->stats[WJS_INTERP]++;
    return a_wasm_call(w, func, args, nargs, rets, nrets);
}


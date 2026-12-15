/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 wave 3D — deterministic sandboxed WebAssembly 1.0 interpreter.
 *
 * Edge functions, pre-commit validators and UDFs run inside this VM:
 * zero host non-determinism — no wall clock, no RNG, no host I/O; the
 * ONLY capability surface is the imports the host registered (pure
 * functions). Fuel metering caps total instructions across the whole
 * instance lifetime; linear memory is a bounds-checked heap array
 * (16 MB ceiling); every trap is a negative return code, never a
 * process signal.
 *
 * =========================== load contract ==============================
 * a_wasm_load parses + validates + instantiates in one pass:
 *   - magic \0asm + binary version 1,
 *   - canonical section order (custom sections skippable): type(1),
 *     import(2), function(3), table(4), memory(5), global(6),
 *     export(7), element(9), code(10),
 *   - EVERY function body is fully decoded at load: opcode whitelist,
 *     immediates, label depths, call/local/global indices, memarg
 *     alignment, nesting balance, locals count (<= A_WASM_MAX_LOCALS).
 * REJECTED loudly at load with A_ERR_TOOBIG — never at run:
 *   SIMD (0xFD..), threads/atomics (0xFE.., shared-memory flags),
 *   reference types (0xD0..0xD2, typed element types, 0xFB GC ops),
 *   tail calls (0x12/0x13 + call_ref 0x14/0x15), multi-memory (>1
 *   memory, nonzero memory index bytes, memory-indexed memarg flags),
 *   exceptions (0x06 try / 0x07 catch / 0x08 rethrow legacy EH codes),
 *   multi-value (multi-result function types, typeidx block types),
 *   bulk-memory/data (0xFC 8.., data section), start section, table/
 *   memory/global imports, exported tables, multi-table, 0xFC
 *   saturating truncations — plus any unknown opcode, malformed
 *   immediate, bad magic/version, section truncation/disorder and
 *   every structural limit below.
 * Element segments (section 9) parse because call_indirect — required
 *   by the header's opcode subset with signature checking — cannot be
 *   exercised without a populated table (extension of the header's
 *   section list; reported).
 * Unresolved imports fail the load with A_ERR_NOTFOUND (loud at load;
 * distinct from feature rejects).
 *
 * v2.1.1 (wave-1 GAP-#2 closure): the load pass is structural AND
 * operand-stack DEPTH-TYPED. A shadow type-walk during validation
 * rejects any module whose execution could pop an empty operand stack
 * (the mutated-module class wave-4C found executing in both engines
 * with different trap taxonomies). Depth identity (i32 vs i64 slots)
 * stays the producer's contract — the runtime's u64 slots make width
 * mixing memory-safe and results remain garbage-in-garbage-out; only
 * the DEPTH law is enforced at admission. Fuel > A_WASM_MAX_FUEL is
 * rejected; fuel does NOT reset between calls (instance-lifetime
 * budget per the header).
 *
 * ======================= runtime + determinism ==========================
 * Representation: every operand is one u64 slot; i32 keeps its exact
 * u32 bit pattern zero-extended, f32 its u32 pattern zero-extended,
 * i64/f64 the full word. All arithmetic wraps in unsigned C (no UB);
 * shifts mask their counts; i32/i64 division traps DIV on /0 and on
 * the INT_MIN/-1 overflow case; rem_s(INT_MIN,-1) is 0 per spec;
 * clz/ctz/popcnt guard the zero inputs. Floating NaN results are
 * canonicalized to the standard quiet NaN (0x7FC00000 /
 * 0x7FF8000000000000) so payloads are reproducible; min/max implement
 * the wasm NaN/-0 rules explicitly. Out-of-range float->int
 * conversions trap A_WASM_TRAP_UNREACH (the "undefined result" trap —
 * the header pins no dedicated code; documented mapping).
 *
 * Limits (documented v1, all load-time TOOBIG): 256 types, 64 imports,
 * 256 defined functions, 64 globals, 64 exports, 1 table of <= 4096,
 * 1 memory of <= 256 pages (16 MB), 1 MB total bodies, <= 1024 locals
 * per function (header pin), call depth 256, operand stack 16 K slots,
 * locals arena 64 K slots, label stack 2048, 4096 control blocks,
 * br_table <= 1024 targets. memory.grow reallocates up to the declared
 * max (or 16 MB); an allocation failure lowers to the wasm-visible -1
 * (the only allocation in the run path; documented).
 *
 * The sqludf bridge: register ("alecto", "sqludf") with
 * a_wasm_host_add and the SQL layer calls a_wasm_call per row batch
 * (wired by the orchestrator at integration).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wasm_vm.h"
#include <math.h>

/* ------------------------------ limits --------------------------------- */

#define A_WV_MAX_TYPES      256u
#define A_WV_MAX_PARAMS     16u
#define A_WV_MAX_IMPORTS    64u
#define A_WV_MAX_DEFFUNCS   256u
#define A_WV_MAX_FUNCS      (A_WV_MAX_IMPORTS + A_WV_MAX_DEFFUNCS)
#define A_WV_MAX_GLOBALS    64u
#define A_WV_MAX_EXPORTS    64u
#define A_WV_MAX_TABLE      4096u
#define A_WV_PAGES_MAX      256u          /* 16 MB / 64 KiB              */
#define A_WV_MAX_CODE       (1u << 20)    /* 1 MB total bodies          */
#define A_WV_MAX_BODY       (1u << 16)
#define A_WV_MAX_ELEMS      1024u
#define A_WV_MAX_NEST       1024u         /* block nesting per body      */
#define A_WV_MAX_CTRL       4096u         /* control-flow map entries   */
#define A_WV_MAX_BR_TABLE   1024u
#define A_WV_OPSTACK        16384u        /* u64 operand slots           */
#define A_WV_MAX_DEPTH      256u         /* call frames (STACK trap)     */
#define A_WV_MAX_LABELS     2048u
#define A_WV_LOCAL_ARENA    65536u        /* u64 local slots              */
#define A_WV_STR_MAX        64u
#define A_WV_CANON_F32      0x7FC00000ull
#define A_WV_CANON_F64      0x7FF8000000000000ull
#define A_WV_TAB_NULL      0xFFFFFFFFu

/* wasm 1.0 valtypes / blocktypes */
#define VT_I32 0x7Fu
#define VT_I64 0x7Eu
#define VT_F32 0x7Du
#define VT_F64 0x7Cu
#define BT_VOID 0x40u

/* ------------------------------ host registry --------------------------- */

struct AWasmHost {
    struct {
        char module[A_WV_STR_MAX];
        char name[A_WV_STR_MAX];
        u32  nargs, nrets;
        AWasmHostFn fn;
        void* ctx;
    } f[64];
    u32 n;
};

AWasmHost* a_wasm_host_new(void){
    return (AWasmHost*)calloc(1, sizeof(AWasmHost));
}

void a_wasm_host_free(AWasmHost* h){ free(h); }

static u32 wv_strnlen(const char* s, u32 max){
    u32 n = 0;
    while (n < max && s[n]) n++;
    return n;
}

int a_wasm_host_add(AWasmHost* h, const char* module, const char* name,
                    u32 nargs, u32 nrets, AWasmHostFn fn, void* ctx){
    if (!h || !module || !name || !fn) return A_ERR_IO;
    if (wv_strnlen(module, A_WV_STR_MAX) >= A_WV_STR_MAX) return A_ERR_TOOBIG;
    if (wv_strnlen(name,   A_WV_STR_MAX) >= A_WV_STR_MAX) return A_ERR_TOOBIG;
    if (nargs > A_WV_MAX_PARAMS || nrets > 8) return A_ERR_TOOBIG;
    for (u32 i = 0; i < h->n; i++)
        if (strcmp(h->f[i].module, module) == 0 && strcmp(h->f[i].name, name) == 0)
            return A_ERR_CORRUPT;                       /* no dup names  */
    if (h->n >= 64) return A_ERR_TOOBIG;
    u32 i = h->n++;
    snprintf(h->f[i].module, sizeof h->f[i].module, "%s", module);
    snprintf(h->f[i].name,   sizeof h->f[i].name,   "%s", name);
    h->f[i].nargs = nargs;
    h->f[i].nrets = nrets;
    h->f[i].fn    = fn;
    h->f[i].ctx   = ctx;
    return A_OK;
}

/* ------------------------------ instance -------------------------------- */

typedef struct { u32 pc, body, els, end, arity; u8 kind; } WVCtrl;

struct AWasm {
    /* types */
    u32 ntypes;
    u8  np[A_WV_MAX_TYPES];
    u8  nr[A_WV_MAX_TYPES];
    /* functions: imports first */
    u32 nimp, ndef;
    u32 nfunc_decl;                   /* v2.1.2 (bug-hunt engine-32): the
                                       * code section's DECLARED function
                                       * count, known before any body is
                                       * validated — wv_insn bounds call
                                       * indices by this, not by the
                                       * running ndef (a call to a
                                       * later-defined function is legal
                                       * wasm; the old running-count bound
                                       * rejected forward calls and mutual
                                       * recursion at load) */
    u8  ftype[A_WV_MAX_FUNCS];
    u32 hostf[A_WV_MAX_IMPORTS];      /* registry index per import         */
    AWasmHost* host;                  /* registry imports resolved against */
    /* linear memory */
    u8* mem;
    u32 mempages;                     /* current size in 64 KiB pages      */
    u32 memcap_pages;                 /* declared max (or 256)             */
    int has_mem;
    /* globals */
    u32 nglobals;
    u64 gval[A_WV_MAX_GLOBALS];
    u8  gmut[A_WV_MAX_GLOBALS];
    /* call-indirect table */
    u32 tab[A_WV_MAX_TABLE];
    u32 tablen;
    /* exports */
    u32 nex;
    struct { char name[A_WV_STR_MAX]; u8 kind; u32 idx; } ex[A_WV_MAX_EXPORTS];
    /* code (defined funcs appended in order) */
    u8* code;
    u32 code_len;
    u32 foff[A_WV_MAX_DEFFUNCS], flen[A_WV_MAX_DEFFUNCS];
    u32 nloc[A_WV_MAX_DEFFUNCS];      /* params + declared locals          */
    /* control-flow map (sorted by pc; binary-searched at run) */
    WVCtrl ctrl[A_WV_MAX_CTRL];
    u32 nctrl;
    /* runtime state (reset per a_wasm_call) */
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

/* ------------------------------ byte reader ----------------------------- */

typedef struct { const u8* p; u32 n; u32 i; } RR;

static int rdb(RR* r, u8* out){
    if (r->i >= r->n) return A_ERR_TOOBIG;
    *out = r->p[r->i++];
    return A_OK;
}

static int rdu32(RR* r, u32* out){
    u32 v = 0;
    for (u32 k = 0; k < 5; k++){
        if (r->i >= r->n) return A_ERR_TOOBIG;
        u8 b = r->p[r->i++];
        if (k == 4 && (b & 0xF0)) return A_ERR_TOOBIG;   /* > 32 bits     */
        v |= (u32)(b & 0x7F) << (7 * k);
        if (!(b & 0x80)){ *out = v; return A_OK; }
    }
    return A_ERR_TOOBIG;                                  /* unterminated  */
}

static int rdsleb(RR* r, u64* out){
    u64 v = 0;
    u32 shift = 0;
    for (u32 k = 0; k < 10; k++){
        if (r->i >= r->n) return A_ERR_TOOBIG;
        u8 b = r->p[r->i++];
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)){
            if ((b & 0x40) && shift < 64) v |= ~0ull << shift;
            *out = v;
            return A_OK;
        }
    }
    return A_ERR_TOOBIG;
}

static int rdraw(RR* r, u32 n, u64* out){
    if (r->i + n > r->n) return A_ERR_TOOBIG;
    u64 v = 0;
    for (u32 k = 0; k < n; k++) v |= (u64)r->p[r->i + k] << (8 * k);
    r->i += n;
    *out = v;
    return A_OK;
}

static int rdstr(RR* r, char* out, u32 cap){
    u32 n;
    if (rdu32(r, &n) != A_OK) return A_ERR_TOOBIG;
    if (n >= cap || r->i + n > r->n) return A_ERR_TOOBIG;
    memcpy(out, r->p + r->i, n);
    out[n] = 0;
    r->i += n;
    return A_OK;
}

/* ------------------------- instruction decoder -------------------------- */

typedef struct {
    u8  op;
    u8  bt;        /* blocktype for control ops                       */
    u32 a, b, c;   /* imm: depth / fidx / typeidx / localidx / memarg */
    u32 vec;       /* br_table: code offset of the target vector      */
    u64 q;         /* i64/f64 const bits                              */
} WVIns;

typedef struct {
    AWasm* w;
    u32 nlocals;   /* params + locals of the executing function       */
    u32 depth;     /* labels visible here, incl. the function label   */
} WVCtx;

static int valtype_ok(u8 t){
    return t == VT_I32 || t == VT_I64 || t == VT_F32 || t == VT_F64;
}

/* natural alignment (log2) per memory access size */
static u32 align_max(u32 size){
    return size == 1 ? 0u : (size == 2 ? 1u : (size == 4 ? 2u : 3u));
}

/* decode one instruction into WVIns: immediates read, every index/
 * depth/alignment checked against the load-time context. This is the
 * load contract's teeth — anything not on the header's whitelist or
 * out of range is A_ERR_TOOBIG here, at admission, so wv_run can trust
 * its inputs for the life of the instance. */
static int wv_insn(RR* r, WVIns* in, const WVCtx* cx){
    memset(in, 0, sizeof *in);
    u8 op;
    if (rdb(r, &op) != A_OK) return A_ERR_TOOBIG;
    in->op = op;
    AWasm* w = cx->w;

    switch (op){
    case 0x00: case 0x01: case 0x05: case 0x0B: case 0x0F:
    case 0x1A: case 0x1B:
        return A_OK;

    case 0x02: case 0x03: case 0x04:{
        u8 bt;
        if (rdb(r, &bt) != A_OK) return A_ERR_TOOBIG;
        /* unknown blocktypes include typeidx forms = multi-value */
        if (bt != BT_VOID && !valtype_ok(bt)) return A_ERR_TOOBIG;
        in->bt = bt;
        return A_OK;
    }

    case 0x0C: case 0x0D:{
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
        if (in->a >= cx->depth) return A_ERR_TOOBIG;
        return A_OK;
    }

    case 0x0E:{
        in->vec = r->i;
        if (rdu32(r, &in->c) != A_OK) return A_ERR_TOOBIG;
        if (in->c > A_WV_MAX_BR_TABLE) return A_ERR_TOOBIG;
        for (u32 k = 0; k < in->c; k++){
            u32 d;
            if (rdu32(r, &d) != A_OK) return A_ERR_TOOBIG;
            if (d >= cx->depth) return A_ERR_TOOBIG;
        }
        if (rdu32(r, &in->b) != A_OK) return A_ERR_TOOBIG;      /* default */
        if (in->b >= cx->depth) return A_ERR_TOOBIG;
        return A_OK;
    }

    case 0x10:{
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
        /* v2.1.2 (bug-hunt engine-32): during body i's validation w->ndef
         * is only i+1 — the running count rejected calls to functions
         * defined LATER in the code section (forward calls, mutual
         * recursion: core wasm patterns toolchains emit everywhere)
         * and a_wasm_load refused fully valid modules. Bound by the
         * declared total instead; at runtime it equals ndef. */
        {
            u32 nf = w->nfunc_decl ? w->nfunc_decl : w->ndef;
            if (in->a >= w->nimp + nf) return A_ERR_TOOBIG;
        }
        return A_OK;
    }

    case 0x11:{
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;      /* typeidx */
        if (in->a >= w->ntypes) return A_ERR_TOOBIG;
        u8 tb;
        if (rdb(r, &tb) != A_OK) return A_ERR_TOOBIG;
        if (tb != 0) return A_ERR_TOOBIG;                       /* multi-table */
        if (w->tablen == 0) return A_ERR_TOOBIG;                /* no table */
        return A_OK;
    }

    case 0x20: case 0x21: case 0x22:{
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
        if (in->a >= cx->nlocals) return A_ERR_TOOBIG;
        return A_OK;
    }

    case 0x23: case 0x24:{
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
        if (in->a >= w->nglobals) return A_ERR_TOOBIG;
        if (op == 0x24 && !w->gmut[in->a]) return A_ERR_TOOBIG;  /* const  */
        return A_OK;
    }

    case 0x28: case 0x29: case 0x2A: case 0x2B:
    case 0x2C: case 0x2D: case 0x2E: case 0x2F:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:{
        if (!w->has_mem) return A_ERR_TOOBIG;
        if (rdu32(r, &in->b) != A_OK) return A_ERR_TOOBIG;      /* align   */
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;       /* offset  */
        static const u8 load_sz[14] = { 4,8,4,8, 1,1,2,2, 1,1,2,2, 4,4 };
        u32 size = load_sz[op - 0x28];
        if (in->b > align_max(size)) return A_ERR_TOOBIG;  /* > natural    */
        return A_OK;
    }

    case 0x36: case 0x37: case 0x38: case 0x39:
    case 0x3A: case 0x3B: case 0x3C: case 0x3D: case 0x3E:{
        if (!w->has_mem) return A_ERR_TOOBIG;
        if (rdu32(r, &in->b) != A_OK) return A_ERR_TOOBIG;
        if (rdu32(r, &in->a) != A_OK) return A_ERR_TOOBIG;
        static const u8 store_sz[9] = { 4,8,4,8, 1,2, 1,2, 4 };
        u32 size = store_sz[op - 0x36];
        if (in->b > align_max(size)) return A_ERR_TOOBIG;
        return A_OK;
    }

    case 0x3F: case 0x40:{                                     /* size/grow */
        if (!w->has_mem) return A_ERR_TOOBIG;
        u8 rb;
        if (rdb(r, &rb) != A_OK) return A_ERR_TOOBIG;
        if (rb != 0) return A_ERR_TOOBIG;                      /* multi-memory */
        return A_OK;
    }

    case 0x41:{
        if (rdsleb(r, &in->q) != A_OK) return A_ERR_TOOBIG;
        return A_OK;
    }
    case 0x42:{
        if (rdsleb(r, &in->q) != A_OK) return A_ERR_TOOBIG;
        return A_OK;
    }
    case 0x43:{
        if (rdraw(r, 4, &in->q) != A_OK) return A_ERR_TOOBIG;
        return A_OK;
    }
    case 0x44:{
        if (rdraw(r, 8, &in->q) != A_OK) return A_ERR_TOOBIG;
        return A_OK;
    }

    /* plain numeric ops: no immediates */
    case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A:
    case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F:
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55:
    case 0x56: case 0x57: case 0x58: case 0x59: case 0x5A:
    case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: case 0x60:
    case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66:
    case 0x67: case 0x68: case 0x69: case 0x6A: case 0x6B: case 0x6C:
    case 0x6D: case 0x6E: case 0x6F: case 0x70: case 0x71: case 0x72:
    case 0x73: case 0x74: case 0x75: case 0x76: case 0x77: case 0x78:
    case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E:
    case 0x7F: case 0x80: case 0x81: case 0x82: case 0x83: case 0x84:
    case 0x85: case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A:
    case 0x8B: case 0x8C: case 0x8D: case 0x8E: case 0x8F: case 0x90:
    case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96:
    case 0x97: case 0x98: case 0x99: case 0x9A: case 0x9B: case 0x9C:
    case 0x9D: case 0x9E: case 0x9F: case 0xA0: case 0xA1: case 0xA2:
    case 0xA3: case 0xA4: case 0xA5: case 0xA6:
    case 0xA7: case 0xA8: case 0xA9: case 0xAA: case 0xAB: case 0xAC:
    case 0xAD: case 0xAE: case 0xAF: case 0xB0: case 0xB1:
    case 0xB2: case 0xB3: case 0xB4: case 0xB5: case 0xB6: case 0xB7:
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD:
    case 0xBE: case 0xBF:
        return A_OK;

    default:
        /* everything not whitelisted above is a feature reject:
         * 0x06-0x0A (exceptions), 0x12-0x19 (tail calls / call_ref /
         * delegate), 0x1C-0x1F (reserved), 0xD0-0xD2 + 0xFB (reference
         * types/GC), 0xFD (SIMD), 0xFE (threads), 0xFC (sat truncation /
         * bulk memory), and any unknown byte. */
        return A_ERR_TOOBIG;
    }
}

/* ------------------------- control-flow map ----------------------------- */

static const WVCtrl* ctrl_find(AWasm* w, u32 pc){
    u32 lo = 0, hi = w->nctrl;
    while (lo < hi){
        u32 mid = lo + (hi - lo) / 2;
        if (w->ctrl[mid].pc < pc) lo = mid + 1;
        else                      hi = mid;
    }
    if (lo < w->nctrl && w->ctrl[lo].pc == pc) return &w->ctrl[lo];
    return NULL;                       /* impossible post-validation      */
}

/* --------------------------- body validation ---------------------------- */

/* walks one body: appends ctrl entries; the body must end exactly at
 * its final `end` with no leftover bytes. Load-time rejections only.
 * *entry receives the pc of the FIRST INSTRUCTION (after the locals
 * preamble) — the runtime never re-reads the locals bytes.            */
/* ---- v2.1.1: load-time operand-stack DEPTH typing (GAP #2) ----------
 * A shadow type-walk over the validated body. Types are not tracked —
 * only counts: the engine's u64 operand slots make width mixing
 * memory-safe, so the DEPTH law is the admission contract. Any opcode
 * that could pop below its frame base rejects the module at load; both
 * engines then see identical load rcs and the wave-4C trap-taxonomy
 * divergence class (interp STACK vs jit UNREACH on empty-stack pops)
 * cannot be reached by an admitted module. The walk mirrors the spec's
 * unreachable rule: code after an unconditional transfer (br / return /
 * unreachable) is exempt from depth checks until the enclosing frame's
 * else/end. */

typedef struct WVLabel {
    u32 base;       /* operand depth at frame entry               */
    u8  arity;      /* result values the frame leaves              */
    u8  kind;       /* 0x02 block / 0x03 loop / 0x04 if / 0 function */
} WVLabel;

/* pops/pushes per opcode for the non-control core space; [2] entries
 * are 1->1 (unary), absent entries in an otherwise-listed range are
 * 2->1 (binary) — see the switch that consumes this. */
/* the pop/push arity table the depth walk consumes: per opcode, how
 * many operand slots the instruction removes and adds. Kept in exact
 * lockstep with wv_run's interpretation — a mismatch here is a
 * validated-empty-stack bug, so the differential tests walk both. */
static void wv_effects(u8 op, u8* pops, u8* pushes){
    *pops = 0; *pushes = 0;
    if (op >= 0x45 && op <= 0xC4){
        if (op == 0x45 || op == 0x50){ *pops = 1; *pushes = 1; return; } /* eqz */
        if ((op >= 0x67 && op <= 0x69) || (op >= 0x79 && op <= 0x7B)){
            *pops = 1; *pushes = 1; return;                             /* clz/ctz/popcnt */
        }
        if ((op >= 0x8B && op <= 0x91) || (op >= 0x99 && op <= 0x9F)){
            *pops = 1; *pushes = 1; return;                             /* f32/f64 unary */
        }
        if (op >= 0xA7 && op <= 0xBF){ *pops = 1; *pushes = 1; return; }/* converts */
        *pops = 2; *pushes = 1; return;                                /* binary */
    }
    switch (op){
    case 0x1A: *pops = 1; return;                    /* drop            */
    case 0x1B: *pops = 3; *pushes = 1; return;        /* select          */
    case 0x21: *pops = 1; return;                    /* local.set       */
    case 0x22: *pops = 1; *pushes = 1; return;       /* local.tee       */
    case 0x24: *pops = 1; return;                    /* global.set      */
    case 0x28: case 0x29: case 0x2A: case 0x2B:      /* loads: pop addr */
    case 0x2C: case 0x2D: case 0x2E: case 0x2F:
    case 0x30: case 0x31: case 0x32: case 0x33:
    case 0x34: case 0x35:
        *pops = 1; *pushes = 1; return;
    case 0x36: case 0x37: case 0x38: case 0x39:      /* stores: pop 2   */
    case 0x3A: case 0x3B: case 0x3C: case 0x3D:
    case 0x3E:
        *pops = 2; return;
    case 0x3F: *pushes = 1; return;                  /* memory.size     */
    case 0x40: *pops = 1; *pushes = 1; return;       /* memory.grow     */
    case 0x41: case 0x42: *pushes = 1; return;       /* i32/i64.const   */
    case 0x20: case 0x23: *pushes = 1; return;       /* local/global get*/
    case 0x00: *pops = 0; return;                    /* unreachable     */
    default: return;                                  /* nop, control,
                                                        * calls: handled
                                                        * by the caller */
    }
}

/* the GAP-#2 shadow type-walk named in the header: fully decode a body
 * (via wv_insn) while tracking the operand-stack depth at every pc, so
 * a module whose execution could pop an empty stack is rejected at
 * load rather than trusted at run. Emits the body's flat decoded form
 * into the code buffer and returns its entry pc; unreachable code
 * after an unconditional transfer is skipped, not walked. */
static int wv_validate_body(AWasm* w, u32 fidx, u32 off, u32 blen, u32* entry){
    u32 tidx = w->ftype[fidx];
    u32 nparams = w->np[tidx];
    RR r = { w->code, w->code_len, off };
    u32 end = off + blen;

    u32 ngroups;
    if (rdu32(&r, &ngroups) != A_OK) return A_ERR_TOOBIG;
    if (ngroups > 64) return A_ERR_TOOBIG;
    u32 nloc = nparams;
    for (u32 g = 0; g < ngroups; g++){
        u32 cnt;
        if (rdu32(&r, &cnt) != A_OK) return A_ERR_TOOBIG;
        u8 t;
        if (rdb(&r, &t) != A_OK) return A_ERR_TOOBIG;
        if (!valtype_ok(t)) return A_ERR_TOOBIG;
        if (cnt > A_WASM_MAX_LOCALS) return A_ERR_TOOBIG;
        if (nloc + cnt > A_WASM_MAX_LOCALS) return A_ERR_TOOBIG;  /* header pin */
        nloc += cnt;
    }
    w->nloc[fidx - w->nimp] = nloc;
    *entry = r.i;

    struct { u32 ci; u8 is_if, has_else; } nest[A_WV_MAX_NEST];
    u32 nnest = 0;
    int done = 0;

    /* ---- v2.1.1 GAP-#2: the shadow depth walk (see wv_effects) ---- */
    u32 tidx_fn = w->ftype[fidx];
    WVLabel lab[A_WV_MAX_NEST + 1];
    lab[0].base  = 0;
    lab[0].arity = w->nr[tidx_fn];
    lab[0].kind  = 0;
    u32 depth = 0;                       /* params live in locals, not on
                                          * the operand stack (the shadow
                                          * walk starts empty; the caller
                                          * moves args off the stack into
                                          * locals before entry)           */
    u8  unreach = 0;                     /* after br/return/unreachable   */

    while (!done){
        u32 pc = r.i;
        WVCtx cx = { w, nloc, nnest + 1 };
        WVIns in;
        if (wv_insn(&r, &in, &cx) != A_OK) return A_ERR_TOOBIG;
        switch (in.op){
        case 0x02: case 0x03: case 0x04:
            if (nnest >= A_WV_MAX_NEST) return A_ERR_TOOBIG;
            if (w->nctrl >= A_WV_MAX_CTRL) return A_ERR_TOOBIG;
            /* depth law: `if` pops its i32 condition first (spec order);
             * block/loop/if take no operands off the current frame when
             * a result is declared — the result is produced at end. */
            if (in.op == 0x04 && !unreach){
                if (depth < lab[nnest].base + 1) return A_ERR_TOOBIG;
                depth--;
            }
            w->ctrl[w->nctrl].pc    = pc;
            w->ctrl[w->nctrl].body   = r.i;
            w->ctrl[w->nctrl].els    = 0;
            w->ctrl[w->nctrl].end    = 0;
            w->ctrl[w->nctrl].arity  = (in.bt == BT_VOID) ? 0 : 1;
            w->ctrl[w->nctrl].kind   = in.op;
            nest[nnest].ci       = w->nctrl++;
            nest[nnest].is_if    = (in.op == 0x04);
            nest[nnest].has_else = 0;
            /* loop arity is 0 (valtype-only blocktypes carry no params);
             * block/if arity is the blocktype's own result */
            lab[nnest + 1].base  = depth;
            lab[nnest + 1].arity = (in.op == 0x03) ? 0
                                   : ((in.bt == BT_VOID) ? 0 : 1);
            lab[nnest + 1].kind  = in.op;
            nnest++;
            unreach = 0;
            break;
        case 0x05:                                    /* else */
            if (nnest == 0 || !nest[nnest - 1].is_if || nest[nnest - 1].has_else)
                return A_ERR_TOOBIG;
            w->ctrl[nest[nnest - 1].ci].els = pc;
            nest[nnest - 1].has_else = 1;
            /* the then-branch is done: its result(s) must sit at
             * base+arity (unreachable-exempt); the else branch starts
             * from base. */
            if (!unreach && depth != lab[nnest].base + lab[nnest].arity)
                return A_ERR_TOOBIG;
            depth = lab[nnest].base;
            unreach = 0;
            break;
        case 0x0B:                                   /* end */
            if (nnest == 0){
                done = 1;                            /* the function end */
                if (!unreach &&
                    depth != lab[0].base + lab[0].arity)
                    return A_ERR_TOOBIG;              /* result count law */
            } else {
                WVCtrl* c = &w->ctrl[nest[nnest - 1].ci];
                if (c->arity != 0 && c->els == 0 && c->kind == 0x04)
                    return A_ERR_TOOBIG;  /* if-with-result requires else */
                c->end = pc;
                if (!unreach && depth != lab[nnest].base + lab[nnest].arity)
                    return A_ERR_TOOBIG;              /* frame result law */
                depth = lab[nnest].base + lab[nnest].arity;
                nnest--;
                unreach = 0;
            }
            break;
        case 0x00:                                    /* unreachable      */
        case 0x0C:                                   /* br               */
        case 0x0F:                                   /* return           */
            if (!unreach){
                u32 arity = 0;
                if (in.op == 0x0C){
                    u32 d = in.a;
                    if (d > nnest) return A_ERR_TOOBIG;
                    arity = lab[nnest - d].arity;
                    if (depth < lab[nnest - d].base + arity)
                        return A_ERR_TOOBIG;          /* branch operand law */
                } else if (in.op == 0x0F){
                    arity = lab[0].arity;
                    if (depth < lab[0].base + arity) return A_ERR_TOOBIG;
                }
            }
            unreach = 1;
            break;
        case 0x0D:                                   /* br_if            */
            if (!unreach){
                u32 d = in.a;
                if (d > nnest) return A_ERR_TOOBIG;
                u32 arity = lab[nnest - d].arity;
                /* condition + the branch's own operands must exist */
                if (depth < lab[nnest - d].base + arity + 1)
                    return A_ERR_TOOBIG;
                depth--;                             /* the condition   */
            }
            break;
        case 0x0E:                                   /* br_table         */
            if (!unreach){
                /* re-read the label vector from the recorded offset
                 * (in.vec = the count position; wv_insn already ate it) */
                RR br = { w->code, w->code_len, in.vec };
                u32 nvec;
                if (rdu32(&br, &nvec) != A_OK || nvec != in.c)
                    return A_ERR_TOOBIG;
                for (u32 k = 0; k <= in.c; k++){
                    u32 d;
                    if (rdu32(&br, &d) != A_OK) return A_ERR_TOOBIG;
                    if (d > nnest) return A_ERR_TOOBIG;
                    if (depth < lab[nnest - d].base + lab[nnest - d].arity + 1)
                        return A_ERR_TOOBIG;          /* target operands  */
                }
                depth--;                             /* the index operand */
                unreach = 1;
            }
            break;
        case 0x10:                                   /* call             */
            if (!unreach){
                u32 callee = in.a;
                /* engine-32: bound by the DECLARED total, not the running
                 * ndef (forward calls are legal at validation time) */
                u32 nf = w->nfunc_decl ? w->nfunc_decl : w->ndef;
                if (callee >= w->nimp + nf) return A_ERR_TOOBIG;
                u32 t = w->ftype[callee];
                if (depth < lab[nnest].base + w->np[t]) return A_ERR_TOOBIG;
                depth -= w->np[t];
                depth += w->nr[t];
            }
            break;
        case 0x11:                                   /* call_indirect     */
            if (!unreach){
                u32 t = in.a;
                if (t >= w->ntypes) return A_ERR_TOOBIG;
                if (depth < lab[nnest].base + w->np[t] + 1)
                    return A_ERR_TOOBIG;              /* params + elem idx */
                depth -= w->np[t] + 1;
                depth += w->nr[t];
            }
            break;
        default: {
            u8 pops, pushes;
            wv_effects(in.op, &pops, &pushes);
            if (!unreach){
                if (depth < lab[nnest].base + (u32)pops)
                    return A_ERR_TOOBIG;              /* THE GAP-#2 LAW  */
                depth -= (u32)pops;
                depth += (u32)pushes;
            }
            break;                                   /* checked in wv_insn */
        }
        }
        if (r.i > end) return A_ERR_TOOBIG;
    }
    if (r.i != end) return A_ERR_TOOBIG;             /* trailing bytes     */
    return A_OK;
}

/* ------------------------------ loader ----------------------------------- */

static int sec_type(AWasm* w, RR* r){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > A_WV_MAX_TYPES) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        u8 tag;
        if (rdb(r, &tag) != A_OK || tag != 0x60) return A_ERR_TOOBIG;
        u32 np;
        if (rdu32(r, &np) != A_OK || np > A_WV_MAX_PARAMS) return A_ERR_TOOBIG;
        for (u32 k = 0; k < np; k++){
            u8 t;
            if (rdb(r, &t) != A_OK || !valtype_ok(t)) return A_ERR_TOOBIG;
        }
        u32 nr;
        if (rdu32(r, &nr) != A_OK || nr > 1) return A_ERR_TOOBIG;  /* multi-value */
        for (u32 k = 0; k < nr; k++){
            u8 t;
            if (rdb(r, &t) != A_OK || !valtype_ok(t)) return A_ERR_TOOBIG;
        }
        w->np[i] = (u8)np;
        w->nr[i] = (u8)nr;
    }
    w->ntypes = n;
    return A_OK;
}

static int sec_import(AWasm* w, RR* r, AWasmHost* host){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > A_WV_MAX_IMPORTS) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        char mod[A_WV_STR_MAX], name[A_WV_STR_MAX];
        if (rdstr(r, mod, sizeof mod) != A_OK) return A_ERR_TOOBIG;
        if (rdstr(r, name, sizeof name) != A_OK) return A_ERR_TOOBIG;
        u8 kind;
        if (rdb(r, &kind) != A_OK) return A_ERR_TOOBIG;
        if (kind != 0x00) return A_ERR_TOOBIG;    /* imported table/mem/global */
        u32 tidx;
        if (rdu32(r, &tidx) != A_OK || tidx >= w->ntypes) return A_ERR_TOOBIG;
        if (!host) return A_ERR_NOTFOUND;
        u32 found = A_WV_TAB_NULL;
        for (u32 k = 0; k < host->n; k++)
            if (strcmp(host->f[k].module, mod) == 0 &&
                strcmp(host->f[k].name, name) == 0){ found = k; break; }
        if (found == A_WV_TAB_NULL) return A_ERR_NOTFOUND;
        if (host->f[found].nargs != w->np[tidx]) return A_ERR_TOOBIG;
        if (host->f[found].nrets != w->nr[tidx]) return A_ERR_TOOBIG;
        w->hostf[w->nimp] = found;
        w->ftype[w->nimp] = (u8)tidx;
        w->nimp++;
    }
    return A_OK;
}

static int sec_func(AWasm* w, RR* r, u32* n_out){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > A_WV_MAX_DEFFUNCS) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        u32 t;
        if (rdu32(r, &t) != A_OK || t >= w->ntypes) return A_ERR_TOOBIG;
        w->ftype[w->nimp + i] = (u8)t;
    }
    *n_out = n;
    return A_OK;
}

static int sec_table(AWasm* w, RR* r){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > 1) return A_ERR_TOOBIG;   /* multi-table */
    for (u32 i = 0; i < n; i++){
        u8 et;
        if (rdb(r, &et) != A_OK || et != 0x70) return A_ERR_TOOBIG;  /* anyfunc only */
        u8 flags;
        if (rdb(r, &flags) != A_OK || flags > 1) return A_ERR_TOOBIG;  /* 3 = threads */
        u32 mn;
        if (rdu32(r, &mn) != A_OK || mn > A_WV_MAX_TABLE) return A_ERR_TOOBIG;
        if (flags == 1){
            u32 mx;
            if (rdu32(r, &mx) != A_OK || mx < mn || mx > A_WV_MAX_TABLE)
                return A_ERR_TOOBIG;
        }
        w->tablen = mn;
    }
    return A_OK;
}

static int sec_memory(AWasm* w, RR* r){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > 1) return A_ERR_TOOBIG;   /* multi-memory */
    for (u32 i = 0; i < n; i++){
        u8 flags;
        if (rdb(r, &flags) != A_OK || flags > 1) return A_ERR_TOOBIG;  /* 3 = threads */
        u32 mn;
        if (rdu32(r, &mn) != A_OK || mn > A_WV_PAGES_MAX) return A_ERR_TOOBIG;
        w->memcap_pages = A_WV_PAGES_MAX;
        if (flags == 1){
            u32 mx;
            if (rdu32(r, &mx) != A_OK || mx < mn || mx > A_WV_PAGES_MAX)
                return A_ERR_TOOBIG;
            w->memcap_pages = mx;
        }
        w->mempages = mn;
        w->has_mem = 1;
    }
    return A_OK;
}

static int sec_global(AWasm* w, RR* r){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > A_WV_MAX_GLOBALS) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        u8 t, mut;
        if (rdb(r, &t) != A_OK || !valtype_ok(t)) return A_ERR_TOOBIG;
        if (rdb(r, &mut) != A_OK || mut > 1) return A_ERR_TOOBIG;
        /* init expr: exactly one const + end */
        WVIns in;
        WVCtx cx = { w, 0, 1 };
        if (wv_insn(r, &in, &cx) != A_OK) return A_ERR_TOOBIG;
        u64 v;
        switch (in.op){
        case 0x41: v = (u64)(u32)in.q; break;          /* zero-extended   */
        case 0x42: v = in.q; break;
        case 0x43: v = (u64)(u32)in.q; break;
        case 0x44: v = in.q; break;
        default:   return A_ERR_TOOBIG;                 /* non-const init  */
        }
        u8 e;
        if (rdb(r, &e) != A_OK || e != 0x0B) return A_ERR_TOOBIG;
        w->gmut[i] = mut;
        w->gval[i] = v;
    }
    w->nglobals = n;
    return A_OK;
}

static int sec_export(AWasm* w, RR* r, u32 nfunc_decl){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > A_WV_MAX_EXPORTS) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        char name[A_WV_STR_MAX];
        if (rdstr(r, name, sizeof name) != A_OK) return A_ERR_TOOBIG;
        u8 kind;
        u32 idx;
        if (rdb(r, &kind) != A_OK) return A_ERR_TOOBIG;
        if (rdu32(r, &idx) != A_OK) return A_ERR_TOOBIG;
        switch (kind){
        case 0x00:
            if (idx >= w->nimp + nfunc_decl) return A_ERR_TOOBIG;
            break;
        case 0x02:
            if (!w->has_mem || idx != 0) return A_ERR_TOOBIG;
            break;
        case 0x03:
            if (idx >= w->nglobals) return A_ERR_TOOBIG;
            break;
        default:
            return A_ERR_TOOBIG;          /* table exports not lowered      */
        }
        snprintf(w->ex[i].name, sizeof w->ex[i].name, "%s", name);
        w->ex[i].kind = kind;
        w->ex[i].idx  = idx;
    }
    w->nex = n;
    return A_OK;
}

static int sec_element(AWasm* w, RR* r, u32 nfunc_decl){
    u32 n;
    if (rdu32(r, &n) != A_OK || n > 8) return A_ERR_TOOBIG;
    for (u32 i = 0; i < n; i++){
        u32 tidx;
        if (rdu32(r, &tidx) != A_OK || tidx != 0) return A_ERR_TOOBIG;
        /* offset expr: i32.const N end */
        WVIns in;
        WVCtx cx = { w, 0, 1 };
        if (wv_insn(r, &in, &cx) != A_OK || in.op != 0x41) return A_ERR_TOOBIG;
        u8 e;
        if (rdb(r, &e) != A_OK || e != 0x0B) return A_ERR_TOOBIG;
        u8 ek;
        if (rdb(r, &ek) != A_OK || ek != 0x00) return A_ERR_TOOBIG;
        u32 cnt;
        if (rdu32(r, &cnt) != A_OK || cnt > A_WV_MAX_ELEMS) return A_ERR_TOOBIG;
        u64 off = (u64)(u32)in.q;                    /* i32 index as u32     */
        if (off + cnt > w->tablen) return A_ERR_TOOBIG;
        for (u32 k = 0; k < cnt; k++){
            u32 fidx;
            if (rdu32(r, &fidx) != A_OK || fidx >= w->nimp + nfunc_decl)
                return A_ERR_TOOBIG;
            w->tab[off + k] = fidx;
        }
    }
    return A_OK;
}

static int sec_code(AWasm* w, RR* r, u32 nfunc_decl){
    u32 n;
    if (rdu32(r, &n) != A_OK) return A_ERR_TOOBIG;
    if (n != nfunc_decl) return A_ERR_TOOBIG;       /* count agreement      */
    for (u32 i = 0; i < n; i++){
        u32 size;
        if (rdu32(r, &size) != A_OK) return A_ERR_TOOBIG;
        if (size == 0 || size > A_WV_MAX_BODY) return A_ERR_TOOBIG;
        if (r->i + size > r->n) return A_ERR_TOOBIG;
        if (w->code_len + size > A_WV_MAX_CODE) return A_ERR_TOOBIG;
        memcpy(w->code + w->code_len, r->p + r->i, size);
        u32 off = w->code_len;
        w->code_len += size;
        r->i += size;
        w->foff[i] = off;          /* entry: patched after validation     */
        w->flen[i] = size;
        w->ndef++;
        u32 ent = off;
        int rc = wv_validate_body(w, w->nimp + i, off, size, &ent);
        if (rc != A_OK) return rc;
        w->foff[i] = ent;          /* first instruction, past the locals  */
    }
    return A_OK;
}

/* one pass, per the load contract above: section-walk + validate +
 * instantiate; every reject is a NULL (the caller maps to its code).
 * The returned instance owns copies of everything it needs (flat code
 * buffer, tables, globals) — the input bytes are not retained. */
AWasm* a_wasm_load(AWasmHost* host, const u8* bytes, u32 len, u64 fuel){
    if (!bytes || len < 8) return NULL;
    if (fuel > A_WASM_MAX_FUEL) return NULL;
    if (memcmp(bytes, "\x00" "asm", 4) != 0) return NULL;   /* bad magic  */
    if (a_get_le32(bytes + 4) != 1) return NULL;            /* bad version */

    AWasm* w = (AWasm*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->fuel = fuel;
    w->host = host;
    w->code = (u8*)malloc(A_WV_MAX_CODE);
    if (!w->code){ free(w); return NULL; }
    for (u32 i = 0; i < A_WV_MAX_TABLE; i++) w->tab[i] = A_WV_TAB_NULL;

    u32 nfunc_decl = 0;
    u32 pos = 8, last_id = 0;
    int err = 0;

    while (pos < len){
        RR rs = { bytes, len, pos };
        u8 id;
        if (rdb(&rs, &id) != A_OK){ err = 1; break; }
        u32 size;
        if (rdu32(&rs, &size) != A_OK){ err = 1; break; }
        if (rs.i + size > len){ err = 1; break; }
        RR rp = { bytes, len, rs.i };
        if (id != 0){
            if (id <= last_id){ err = 1; break; }   /* dup or out of order */
            last_id = id;
        }
        switch (id){
        case 0:  break;                                     /* custom: skip */
        case 1:  err = sec_type(w, &rp)   != A_OK; break;
        case 2:  err = sec_import(w, &rp, host) != A_OK; break;
        case 3:  err = sec_func(w, &rp, &nfunc_decl) != A_OK;
                 w->nfunc_decl = nfunc_decl; break;   /* engine-32: the
                     declared total bounds call validation before any
                     body has been seen */
        case 4:  err = sec_table(w, &rp)  != A_OK; break;
        case 5:  err = sec_memory(w, &rp) != A_OK; break;
        case 6:  err = sec_global(w, &rp)  != A_OK; break;
        case 7:  err = sec_export(w, &rp, nfunc_decl) != A_OK; break;
        case 9:  err = sec_element(w, &rp, nfunc_decl) != A_OK; break;
        case 10: err = sec_code(w, &rp, nfunc_decl) != A_OK; break;
        default: err = 1; break;      /* start(8)/data(11)/datacount(12)/
                                        unknown: rejected loudly          */
        }
        if (err) break;
        if (rp.i != rs.i + size){ err = 1; break; }  /* section trailing  */
        pos = rs.i + size;
    }
    if (!err && w->ndef != nfunc_decl) err = 1;

    /* linear memory: the declared minimum, zero-filled */
    if (!err){
        u64 bytes_mem = (u64)w->mempages * 65536ull;
        if (bytes_mem == 0) bytes_mem = 1;          /* non-NULL sentinel   */
        w->mem = (u8*)calloc(1, (size_t)bytes_mem);
        if (!w->mem) err = 1;
    }
    if (err){
        a_wasm_free(w);
        return NULL;
    }
    return w;
}

void a_wasm_free(AWasm* w){
    if (!w) return;
    free(w->mem);
    free(w->code);
    free(w);
}

/* ------------------------------ runtime ---------------------------------- */

static u64 f32_bits_of(float f){ u32 b; memcpy(&b, &f, 4); return b; }
static float f32_of(u64 v){ float f; u32 b = (u32)v; memcpy(&f, &b, 4); return f; }
static u64 f64_bits_of(double d){ u64 b; memcpy(&b, &d, 8); return b; }
static double f64_of(u64 v){ double d; memcpy(&d, &v, 8); return d; }

static u64 f32_canon(float f){ return f != f ? A_WV_CANON_F32 : f32_bits_of(f); }
static u64 f64_canon(double d){ return d != d ? A_WV_CANON_F64 : f64_bits_of(d); }

/* wasm min/max: NaN -> canonical NaN; -0/+0 ordered explicitly */
static float wv_fmin(float a, float b){
    if (a != a || b != b) return f32_of(A_WV_CANON_F32);
    if (a < b) return a;
    if (b < a) return b;
    return (signbit(a) || signbit(b)) ? -0.0f : a;
}
static float wv_fmax(float a, float b){
    if (a != a || b != b) return f32_of(A_WV_CANON_F32);
    if (a > b) return a;
    if (b > a) return b;
    return (signbit(a) && signbit(b)) ? -0.0f : a;
}
static double wv_fmin64(double a, double b){
    if (a != a || b != b) return f64_of(A_WV_CANON_F64);
    if (a < b) return a;
    if (b < a) return b;
    return (signbit(a) || signbit(b)) ? -0.0 : a;
}
static double wv_fmax64(double a, double b){
    if (a != a || b != b) return f64_of(A_WV_CANON_F64);
    if (a > b) return a;
    if (b > a) return b;
    return (signbit(a) && signbit(b)) ? -0.0 : a;
}

static u32 wv_clz32(u32 x){ return x == 0 ? 32u : (u32)__builtin_clz(x); }
static u32 wv_ctz32(u32 x){ return x == 0 ? 32u : (u32)__builtin_ctz(x); }
static u32 wv_pop32(u32 x){ return (u32)__builtin_popcount(x); }
static u32 wv_clz64(u64 x){ return x == 0 ? 64u : (u32)__builtin_clzll(x); }
static u32 wv_ctz64(u64 x){ return x == 0 ? 64u : (u32)__builtin_ctzll(x); }
static u32 wv_pop64(u64 x){ return (u32)__builtin_popcountll(x); }

/* --------------------------- frame plumbing ------------------------------- */

static u32 wv_opbase(AWasm* w){
    return w->nfr ? w->fr[w->nfr - 1].op_base : 0;
}

/* enter a defined function: the caller's args come OFF the operand
 * stack and INTO the locals arena (the GAP-#2 depth walk starts each
 * body with an empty operand stack because of exactly this move);
 * declared locals zero-init per spec; the function's own implicit
 * label (br to it = return) is pushed on top of the frame's label
 * base. Both arenas are bump-allocated per frame and unwound only by
 * wv_do_return. */
static int wv_frame_push(AWasm* w, u32 fidx, u32 ret_pc){
    if (w->nfr >= A_WV_MAX_DEPTH) return A_WASM_TRAP_STACK;
    u32 tidx = w->ftype[fidx];
    u32 nargs = w->np[tidx];
    u32 nres = w->nr[tidx];
    u32 nloc = w->nloc[fidx - w->nimp];
    if (w->nloc_used + nloc > A_WV_LOCAL_ARENA) return A_WASM_TRAP_STACK;
    if (w->sp - wv_opbase(w) < nargs) return A_WASM_TRAP_STACK;

    u64* locs = &w->locs[w->nloc_used];
    for (u32 i = nargs; i > 0; i--){
        w->sp--;
        locs[i - 1] = w->ops[w->sp];
    }
    for (u32 i = nargs; i < nloc; i++) locs[i] = 0;

    w->fr[w->nfr].fidx     = fidx;
    w->fr[w->nfr].ret_pc   = ret_pc;
    w->fr[w->nfr].loc_base = w->nloc_used;
    w->fr[w->nfr].op_base  = w->sp;
    w->fr[w->nfr].lab_base = w->nlab;
    w->fr[w->nfr].nres     = nres;
    w->nfr++;
    w->nloc_used += nloc;

    /* the function's implicit label: br to depth == nesting -> return   */
    if (w->nlab >= A_WV_MAX_LABELS) return A_WASM_TRAP_STACK;
    w->lab[w->nlab].height  = w->sp;
    w->lab[w->nlab].arity   = nres;
    w->lab[w->nlab].target  = 0;
    w->lab[w->nlab].endpc   = 0;
    w->lab[w->nlab].is_loop = 0;
    w->lab[w->nlab].is_func = 1;
    w->nlab++;
    return A_OK;
}

/* shared return path: pop one frame, deliver results to the caller,
 * report the popped frame's resume pc                                 */
/* the frame-pop counterpart of wv_frame_push: the (up to one) return
 * value is lifted out, both per-frame arenas (operand region, locals)
 * are rewound by restoring the parent frame's bases, and control lands
 * at the caller's saved pc. This is the ONLY unwind path — traps tear
 * everything down at once in a_wasm_call instead of popping frames. */
static int wv_do_return(AWasm* w, u32* next_pc){
    u32 ret  = w->fr[w->nfr - 1].ret_pc;
    u32 nres = w->fr[w->nfr - 1].nres;
    u64 tmp = 0;
    if (nres){
        if (w->sp <= w->fr[w->nfr - 1].op_base) return A_WASM_TRAP_STACK;
        tmp = w->ops[w->sp - 1];
    }
    w->sp = w->fr[w->nfr - 1].op_base;
    if (nres){
        if (w->sp >= A_WV_OPSTACK) return A_WASM_TRAP_STACK;
        w->ops[w->sp++] = tmp;
    }
    w->nlab = w->fr[w->nfr - 1].lab_base;
    w->nloc_used = w->fr[w->nfr - 1].loc_base;
    w->nfr--;
    *next_pc = ret;
    return A_OK;
}

/* ------------------------------ interpreter ------------------------------- */

/* the dispatch loop: one instruction decoded and executed per fuel
 * unit. Every structural error was rejected at load, so the only exits
 * are the trap codes (fuel/stack/div/oob/badtype/unreach), a hard
 * A_ERR_TOOBIG for the impossible (corruption post-admission), and
 * A_OK when the outermost frame returns. Re-decoding per step is the
 * deliberate cost of zero code retention: bodies are validated once
 * and re-read from the flat code buffer at run speed. */
static int wv_run(AWasm* w, u32 start_pc){
    u32 pc = start_pc;

#define PUSH(v) do{ if (w->sp >= A_WV_OPSTACK) return A_WASM_TRAP_STACK; \
                    w->ops[w->sp++] = (v); }while(0)
#define POP(x)  do{ if (w->sp <= wv_opbase(w)) return A_WASM_TRAP_STACK; \
                    x = w->ops[--w->sp]; }while(0)
#define U32(x)  ((u32)(x))

    for (;;){
        if (w->fuel == 0) return A_WASM_TRAP_FUEL;
        w->fuel--;

        u32 fidx = w->fr[w->nfr - 1].fidx;
        WVCtx cx = { w, w->nloc[fidx - w->nimp],
                     w->nlab - w->fr[w->nfr - 1].lab_base };
        RR r = { w->code, w->code_len, pc };
        WVIns in;
        if (wv_insn(&r, &in, &cx) != A_OK) return A_ERR_TOOBIG;  /* validated at load */
        int jumped = 0;

        switch (in.op){
        /* ---------------- control ---------------- */
        case 0x00: return A_WASM_TRAP_UNREACH;
        case 0x01: break;

        case 0x02: case 0x03: case 0x04:{
            const WVCtrl* e = ctrl_find(w, pc);
            if (!e) return A_WASM_TRAP_UNREACH;     /* impossible post-load */
            u64 cond = 1;
            if (in.op == 0x04){ POP(cond); cond = U32(cond) != 0; }
            if (in.op != 0x04 || cond){
                if (w->nlab >= A_WV_MAX_LABELS) return A_WASM_TRAP_STACK;
                w->lab[w->nlab].height  = w->sp;
                w->lab[w->nlab].arity   = e->arity;
                /* a br to a LOOP label RESTARTS the body; a br to a
                 * block/if label jumps past the matching end            */
                w->lab[w->nlab].target  = (in.op == 0x03) ? e->body
                                                          : e->end + 1;
                w->lab[w->nlab].endpc   = e->end;
                w->lab[w->nlab].is_loop = (in.op == 0x03);
                w->lab[w->nlab].is_func = 0;
                w->nlab++;
                pc = e->body;
            } else if (e->els) {
                /* not taken WITH an else: jump into it; the if's end
                 * pops this label on the way out */
                if (w->nlab >= A_WV_MAX_LABELS) return A_WASM_TRAP_STACK;
                w->lab[w->nlab].height  = w->sp;
                w->lab[w->nlab].arity   = e->arity;
                w->lab[w->nlab].target  = e->end + 1;
                w->lab[w->nlab].endpc   = e->end;
                w->lab[w->nlab].is_loop = 0;
                w->lab[w->nlab].is_func = 0;
                w->nlab++;
                pc = e->els + 1;
            } else {
                /* not taken, NO else: the jump IS the block exit — no
                 * end will run, so no label to push. engine-56 (the
                 * reactive wave's gate found it): the pre-fix shape
                 * pushed the label anyway, the if's `end` byte never
                 * executed (pc went PAST it), the leaked label made
                 * the function's own end take the block path instead
                 * of returning, and execution ran off the body into
                 * A_ERR_TOOBIG on a spec-legal `if bt instr* end`
                 * module. docs/bug-hunt/engine-56.md carries the
                 * per-instruction trace */
                pc = e->end + 1;
            }
            jumped = 1;
            break;
        }

        case 0x05:{                                  /* else: then-branch done */
            if (w->nlab <= w->fr[w->nfr - 1].lab_base) return A_WASM_TRAP_STACK;
            pc = w->lab[w->nlab - 1].target;
            w->nlab--;
            jumped = 1;
            break;
        }

        case 0x0B:{                                  /* end */
            if (w->nlab == w->fr[w->nfr - 1].lab_base + 1){
                /* only the function label left: body end = return      */
                int rc = wv_do_return(w, &pc);
                if (rc != A_OK) return rc;
                if (w->nfr == 0) return A_OK;
                jumped = 1;
            } else {
                if (w->nlab <= w->fr[w->nfr - 1].lab_base) return A_WASM_TRAP_STACK;
                w->nlab--;
            }
            break;
        }

        case 0x0C: case 0x0D: case 0x0E:{            /* br family           */
            u32 depth;
            if (in.op == 0x0E){
                u64 idx;
                POP(idx);
                idx = U32(idx);
                u32 take = in.b;                     /* default            */
                if (idx < in.c){
                    RR rv = { w->code, w->code_len, in.vec };
                    u32 nvec;
                    if (rdu32(&rv, &nvec) != A_OK) return A_ERR_TOOBIG;
                    /* v2.1.2 (bug-hunt engine-55, found by the engine-34
                     * coverage gate): in.vec is the COUNT position — the
                     * old loop read 1+idx words and selected vec[idx-1],
                     * and for idx == 0 it selected the COUNT itself (a
                     * depth of 1024 -> TRAP_STACK on a fully valid
                     * module; the JIT and the validator read the vector
                     * correctly — the interpreter alone was off by one).
                     * vec[idx] is the idx+1'th word after the count. */
                    for (u32 k = 0; k <= idx; k++)
                        if (rdu32(&rv, &take) != A_OK) return A_ERR_TOOBIG;
                }
                depth = take;
            } else {
                depth = in.a;
                if (in.op == 0x0D){
                    u64 c;
                    POP(c);
                    if (U32(c) == 0) break;          /* not taken         */
                }
            }
            if (depth >= w->nlab - w->fr[w->nfr - 1].lab_base)
                return A_WASM_TRAP_STACK;            /* validated: cannot  */
            u32 li = w->nlab - 1 - depth;
            if (w->lab[li].is_func){
                int rc = wv_do_return(w, &pc);
                if (rc != A_OK) return rc;
                if (w->nfr == 0) return A_OK;
                jumped = 1;
                break;
            }
            u32 arity = w->lab[li].is_loop ? 0u : w->lab[li].arity;
            if (w->sp - w->lab[li].height < arity) return A_WASM_TRAP_STACK;
            u64 keep = 0;
            if (arity) keep = w->ops[w->sp - 1];
            w->sp = w->lab[li].height;
            if (arity) PUSH(keep);
            pc = w->lab[li].target;
            /* a br out of a block/if CONSUMES its label (the matching
             * `end` is skipped by the jump); a br to a loop label keeps
             * it — the next iteration still branches against it        */
            w->nlab = w->lab[li].is_loop ? li + 1 : li;
            jumped = 1;
            break;
        }

        case 0x0F:{                                  /* return             */
            int rc = wv_do_return(w, &pc);
            if (rc != A_OK) return rc;
            if (w->nfr == 0) return A_OK;
            jumped = 1;
            break;
        }

        case 0x10: case 0x11:{                       /* call / call_indirect */
            u32 f;
            if (in.op == 0x10){
                f = in.a;
            } else {
                u64 idx;
                POP(idx);
                idx = U32(idx);
                if (idx >= w->tablen) return A_WASM_TRAP_OOB;
                f = w->tab[idx];
                if (f == A_WV_TAB_NULL) return A_WASM_TRAP_OOB;
                if (w->ftype[f] != (u8)in.a) return A_WASM_TRAP_BADTYPE;
            }
            if (f < w->nimp){
                u32 tidx = w->ftype[f];
                u32 nargs = w->np[tidx], nrets = w->nr[tidx];
                if (!w->host || w->hostf[f] >= w->host->n) return A_ERR_CORRUPT;
                u64 hargs[A_WV_MAX_PARAMS], hrets[8];
                for (u32 i = nargs; i > 0; i--) POP(hargs[i - 1]);
                w->host->f[w->hostf[f]].fn(w->host->f[w->hostf[f]].ctx,
                                           hargs, nargs, hrets, nrets);
                for (u32 i = 0; i < nrets; i++) PUSH(hrets[i]);
            } else {
                int rc = wv_frame_push(w, f, r.i);
                if (rc != A_OK) return rc;
                pc = w->foff[f - w->nimp];
                jumped = 1;
            }
            break;
        }

        /* ---------------- parametric / variables -------------- */
        case 0x1A:{ if (w->sp <= wv_opbase(w)) return A_WASM_TRAP_STACK;
                    w->sp--; break; }
        case 0x1B:{
            u64 c, b2, a2;
            POP(c); POP(b2); POP(a2);
            PUSH(U32(c) != 0 ? a2 : b2);
            break;
        }
        case 0x20: PUSH(w->locs[w->fr[w->nfr - 1].loc_base + in.a]); break;
        case 0x21:{ u64 v; POP(v);
                    w->locs[w->fr[w->nfr - 1].loc_base + in.a] = v; break; }
        case 0x22:{ u64 v; POP(v);
                    w->locs[w->fr[w->nfr - 1].loc_base + in.a] = v;
                    PUSH(v); break; }
        case 0x23: PUSH(w->gval[in.a]); break;
        case 0x24:{ u64 v; POP(v); w->gval[in.a] = v; break; }

        /* ---------------- memory ---------------- */
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x2C: case 0x2D: case 0x2E: case 0x2F:
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:{
            u64 addr;
            POP(addr);
            u64 a = (u64)U32(addr) + in.a;
            static const u8 load_sz[14] = { 4,8,4,8, 1,1,2,2, 1,1,2,2, 4,4 };
            u32 size = load_sz[in.op - 0x28];
            if (a + size > (u64)w->mempages * 65536ull) return A_WASM_TRAP_OOB;
            u64 v = 0;
            for (u32 k = 0; k < size; k++) v |= (u64)w->mem[a + k] << (8 * k);
            switch (in.op){
            case 0x2C: PUSH((u64)U32((u32)(i32)(i8)(u8)v)); break;   /* i32.8_s  */
            case 0x2D: PUSH((u64)U32(v)); break;                     /* i32.8_u  */
            case 0x2E: PUSH((u64)U32((u32)(i32)(i16)(u16)v)); break; /* i32.16_s */
            case 0x2F: PUSH((u64)U32(v)); break;
            case 0x30: PUSH((u64)(i64)(i8)(u8)v); break;             /* i64.8_s  */
            case 0x31: PUSH(v); break;
            case 0x32: PUSH((u64)(i64)(i16)(u16)v); break;
            case 0x33: PUSH(v); break;
            case 0x34: PUSH((u64)(i64)(i32)(u32)v); break;
            case 0x35: PUSH(v); break;
            default:   PUSH(v); break;                                /* plain     */
            }
            break;
        }

        case 0x36: case 0x37: case 0x38: case 0x39:
        case 0x3A: case 0x3B: case 0x3C: case 0x3D: case 0x3E:{
            u64 v, addr;
            POP(v); POP(addr);
            u64 a = (u64)U32(addr) + in.a;
            static const u8 store_sz[9] = { 4,8,4,8, 1,2, 1,2, 4 };
            u32 size = store_sz[in.op - 0x36];
            if (a + size > (u64)w->mempages * 65536ull) return A_WASM_TRAP_OOB;
            for (u32 k = 0; k < size; k++)
                w->mem[a + k] = (u8)(v >> (8 * k));
            break;
        }

        case 0x3F: PUSH((u64)w->mempages); break;
        case 0x40:{                                  /* memory.grow        */
            u64 n;
            POP(n);
            /* v2.1.2 (bug-hunt engine-04): the u32 addition wraps for
             * n in [2^32 - mempages, 2^32 - 1] — want passed the cap
             * check, calloc'd 1 byte, then memcpy'd the whole current
             * linear memory (up to 16MiB) into it: a single wasm
             * instruction from any edge module was a controlled heap
             * overflow. Compute in u64 FIRST. */
            u64 want64 = (u64)w->mempages + U32(n);
            u64 old = w->mempages;
            if (want64 > w->memcap_pages){
                PUSH(0xFFFFFFFFull);                  /* i32 -1           */
            } else {
                u32 want = (u32)want64;
                u8* nm = (u8*)calloc(1, (size_t)(want64 * 65536ull) + 1);
                if (!nm){
                    PUSH(0xFFFFFFFFull);              /* documented -1    */
                } else {
                    memcpy(nm, w->mem, (size_t)((u64)w->mempages * 65536ull));
                    free(w->mem);
                    w->mem = nm;
                    w->mempages = want;
                    PUSH(old);
                }
            }
            break;
        }

        /* ---------------- numeric consts ---------------- */
        case 0x41: PUSH((u64)U32(in.q)); break;
        case 0x42: PUSH(in.q); break;
        case 0x43: PUSH((u64)(u32)in.q); break;
        case 0x44: PUSH(in.q); break;

        /* ---------------- i32 compare ---------------- */
        case 0x45:{ u64 x; POP(x); PUSH((u64)(u32)(U32(x) == 0)); break; }
        case 0x46: case 0x47: case 0x48: case 0x49:
        case 0x4A: case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F:{
            u64 x, y;
            POP(y); POP(x);
            u32 A = U32(x), B = U32(y);
            int res = 0;
            switch (in.op){
            case 0x46: res = A == B; break;
            case 0x47: res = A != B; break;
            case 0x48: res = (i32)A <  (i32)B; break;
            case 0x49: res = A <  B; break;
            case 0x4A: res = (i32)A >  (i32)B; break;
            case 0x4B: res = A >  B; break;
            case 0x4C: res = (i32)A <= (i32)B; break;
            case 0x4D: res = A <= B; break;
            case 0x4E: res = (i32)A >= (i32)B; break;
            case 0x4F: res = A >= B; break;
            }
            PUSH((u64)(u32)res);
            break;
        }

        /* ---------------- i64 compare ---------------- */
        case 0x50:{ u64 x; POP(x); PUSH((u64)(u32)(x == 0)); break; }
        case 0x51: case 0x52: case 0x53: case 0x54:
        case 0x55: case 0x56: case 0x57: case 0x58: case 0x59: case 0x5A:{
            u64 x, y;
            POP(y); POP(x);
            int res = 0;
            switch (in.op){
            case 0x51: res = x == y; break;
            case 0x52: res = x != y; break;
            case 0x53: res = (i64)x <  (i64)y; break;
            case 0x54: res = x <  y; break;
            case 0x55: res = (i64)x >  (i64)y; break;
            case 0x56: res = x >  y; break;
            case 0x57: res = (i64)x <= (i64)y; break;
            case 0x58: res = x <= y; break;
            case 0x59: res = (i64)x >= (i64)y; break;
            case 0x5A: res = x >= y; break;
            }
            PUSH((u64)(u32)res);
            break;
        }

        /* ---------------- f32/f64 compare ---------------- */
        case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: case 0x60:
        case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66:{
            u64 x, y;
            POP(y); POP(x);
            int res = 0;
            if (in.op < 0x61){
                float A = f32_of(x), B = f32_of(y);
                switch (in.op){
                case 0x5B: res = A == B; break;
                case 0x5C: res = A != B; break;
                case 0x5D: res = A <  B; break;
                case 0x5E: res = A >  B; break;
                case 0x5F: res = A <= B; break;
                case 0x60: res = A >= B; break;
                }
            } else {
                double A = f64_of(x), B = f64_of(y);
                switch (in.op){
                case 0x61: res = A == B; break;
                case 0x62: res = A != B; break;
                case 0x63: res = A <  B; break;
                case 0x64: res = A >  B; break;
                case 0x65: res = A <= B; break;
                case 0x66: res = A >= B; break;
                }
            }
            PUSH((u64)(u32)res);
            break;
        }

        /* ---------------- i32 arith ---------------- */
        case 0x67:{ u64 x; POP(x); PUSH((u64)wv_clz32(U32(x))); break; }
        case 0x68:{ u64 x; POP(x); PUSH((u64)wv_ctz32(U32(x))); break; }
        case 0x69:{ u64 x; POP(x); PUSH((u64)wv_pop32(U32(x))); break; }
        case 0x6A: case 0x6B: case 0x6C:{
            u64 x, y; POP(y); POP(x);
            u32 A = U32(x), B = U32(y);
            u32 R = in.op == 0x6A ? A + B : (in.op == 0x6B ? A - B : A * B);
            PUSH((u64)R);
            break;
        }
        case 0x6D: case 0x6E: case 0x6F: case 0x70:{
            u64 x, y; POP(y); POP(x);
            u32 A = U32(x), B = U32(y);
            if (B == 0) return A_WASM_TRAP_DIV;
            if (in.op == 0x6D || in.op == 0x6F){      /* div_s / rem_s      */
                if (A == 0x80000000u && B == 0xFFFFFFFFu){
                    if (in.op == 0x6D) return A_WASM_TRAP_DIV;  /* overflow */
                    PUSH(0); break;                    /* rem_s(INT_MIN,-1)=0 */
                }
                i64 R = in.op == 0x6D
                    ? (i64)(i32)A / (i64)(i32)B
                    : (i64)(i32)A % (i64)(i32)B;
                PUSH((u64)U32(R));
            } else {
                PUSH(in.op == 0x6E ? (u64)(A / B) : (u64)(A % B));
            }
            break;
        }
        case 0x71: case 0x72: case 0x73:{
            u64 x, y; POP(y); POP(x);
            u32 A = U32(x), B = U32(y);
            u32 R = in.op == 0x71 ? (A & B) : (in.op == 0x72 ? (A | B) : (A ^ B));
            PUSH((u64)R);
            break;
        }
        case 0x74: case 0x75: case 0x76:{
            u64 x, y; POP(y); POP(x);
            u32 A = U32(x), k = U32(y) & 31u;
            u32 R;
            if (in.op == 0x74)      R = A << k;
            else if (in.op == 0x75) R = (u32)((i32)A >> k);
            else                    R = A >> k;
            PUSH((u64)R);
            break;
        }
        case 0x77: case 0x78:{
            u64 x, y; POP(y); POP(x);
            u32 A = U32(x), k = U32(y) & 31u;
            u32 R = k == 0 ? A
                  : (in.op == 0x77) ? ((A << k) | (A >> (32 - k)))
                                    : ((A >> k) | (A << (32 - k)));
            PUSH((u64)R);
            break;
        }

        /* ---------------- i64 arith ---------------- */
        case 0x79:{ u64 x; POP(x); PUSH((u64)wv_clz64(x)); break; }
        case 0x7A:{ u64 x; POP(x); PUSH((u64)wv_ctz64(x)); break; }
        case 0x7B:{ u64 x; POP(x); PUSH((u64)wv_pop64(x)); break; }
        case 0x7C: case 0x7D: case 0x7E:{
            u64 x, y; POP(y); POP(x);
            u64 R = in.op == 0x7C ? x + y : (in.op == 0x7D ? x - y : x * y);
            PUSH(R);
            break;
        }
        case 0x7F: case 0x80: case 0x81: case 0x82:{
            u64 x, y; POP(y); POP(x);
            if (y == 0) return A_WASM_TRAP_DIV;
            if (in.op == 0x7F || in.op == 0x81){      /* div_s / rem_s      */
                if (x == 0x8000000000000000ull &&
                    y == 0xFFFFFFFFFFFFFFFFull){
                    if (in.op == 0x7F) return A_WASM_TRAP_DIV;
                    PUSH(0); break;                    /* rem_s(INT_MIN,-1)=0 */
                }
                i64 R = in.op == 0x7F ? (i64)x / (i64)y : (i64)x % (i64)y;
                PUSH((u64)R);
            } else {
                PUSH(in.op == 0x80 ? x / y : x % y);
            }
            break;
        }
        case 0x83: case 0x84: case 0x85:{
            u64 x, y; POP(y); POP(x);
            u64 R = in.op == 0x83 ? (x & y) : (in.op == 0x84 ? (x | y) : (x ^ y));
            PUSH(R);
            break;
        }
        case 0x86: case 0x87: case 0x88:{
            u64 x, y; POP(y); POP(x);
            u32 k = U32(y) & 63u;
            u64 R;
            if (in.op == 0x86)      R = x << k;
            else if (in.op == 0x87) R = (u64)((i64)x >> k);
            else                    R = x >> k;
            PUSH(R);
            break;
        }
        case 0x89: case 0x8A:{
            u64 x, y; POP(y); POP(x);
            u32 k = U32(y) & 63u;
            u64 R = k == 0 ? x
                  : (in.op == 0x89) ? ((x << k) | (x >> (64 - k)))
                                    : ((x >> k) | (x << (64 - k)));
            PUSH(R);
            break;
        }

        /* ---------------- f32 arith ---------------- */
        case 0x8B:{ u64 x; POP(x); PUSH((u64)(U32(x) & 0x7FFFFFFFu)); break; }
        case 0x8C:{ u64 x; POP(x); PUSH((u64)(U32(x) ^ 0x80000000u)); break; }
        case 0x8D: case 0x8E: case 0x8F: case 0x90: case 0x91:{
            u64 x; POP(x);
            float A = f32_of(x);
            float R = in.op == 0x8D ? ceilf(A)
                    : in.op == 0x8E ? floorf(A)
                    : in.op == 0x8F ? truncf(A)
                    : in.op == 0x90 ? nearbyintf(A)
                                    : sqrtf(A);
            PUSH(f32_canon(R));
            break;
        }
        case 0x92: case 0x93: case 0x94: case 0x95:{
            u64 x, y; POP(y); POP(x);
            float A = f32_of(x), B = f32_of(y);
            float R = in.op == 0x92 ? A + B
                    : in.op == 0x93 ? A - B
                    : in.op == 0x94 ? A * B
                                    : A / B;
            PUSH(f32_canon(R));
            break;
        }
        case 0x96: case 0x97: case 0x98:{
            u64 x, y; POP(y); POP(x);
            float A = f32_of(x), B = f32_of(y);
            if (in.op == 0x98){
                u32 sign = U32(f32_bits_of(B)) & 0x80000000u;
                u32 magn = U32(f32_bits_of(A)) & 0x7FFFFFFFu;
                PUSH((u64)(magn | sign));           /* copysign: bit op   */
            } else {
                float R = in.op == 0x96 ? wv_fmin(A, B) : wv_fmax(A, B);
                PUSH(f32_canon(R));
            }
            break;
        }

        /* ---------------- f64 arith ---------------- */
        case 0x99:{ u64 x; POP(x); PUSH(x & 0x7FFFFFFFFFFFFFFFull); break; }
        case 0x9A:{ u64 x; POP(x); PUSH(x ^ 0x8000000000000000ull); break; }
        case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F:{
            u64 x; POP(x);
            double A = f64_of(x);
            double R = in.op == 0x9B ? ceil(A)
                     : in.op == 0x9C ? floor(A)
                     : in.op == 0x9D ? trunc(A)
                     : in.op == 0x9E ? nearbyint(A)
                                     : sqrt(A);
            PUSH(f64_canon(R));
            break;
        }
        case 0xA0: case 0xA1: case 0xA2: case 0xA3:{
            u64 x, y; POP(y); POP(x);
            double A = f64_of(x), B = f64_of(y);
            double R = in.op == 0xA0 ? A + B
                     : in.op == 0xA1 ? A - B
                     : in.op == 0xA2 ? A * B
                                     : A / B;
            PUSH(f64_canon(R));
            break;
        }
        case 0xA4: case 0xA5: case 0xA6:{
            u64 x, y; POP(y); POP(x);
            double A = f64_of(x), B = f64_of(y);
            if (in.op == 0xA6){
                u64 sign = f64_bits_of(B) & 0x8000000000000000ull;
                u64 magn = f64_bits_of(A) & 0x7FFFFFFFFFFFFFFFull;
                PUSH(magn | sign);                  /* copysign: bit op   */
            } else {
                double R = in.op == 0xA4 ? wv_fmin64(A, B) : wv_fmax64(A, B);
                PUSH(f64_canon(R));
            }
            break;
        }

        /* ---------------- conversions ---------------- */
        case 0xA7:{ u64 x; POP(x); PUSH((u64)U32(x)); break; }        /* i32.wrap_i64    */
        case 0xA8: case 0xA9: case 0xAA: case 0xAB:{
            u64 x; POP(x);
            double d = (in.op == 0xA8 || in.op == 0xAA)
                     ? (double)f32_of(x) : f64_of(x);
            if (in.op == 0xA8 || in.op == 0xAA){                        /* -> i32 s */
                if (!(d >= -2147483648.0 && d < 2147483648.0))
                    return A_WASM_TRAP_UNREACH;                          /* OOR trap */
                PUSH((u64)U32((u32)(i32)d));
            } else {                                                      /* -> i32 u */
                if (!(d > -1.0 && d < 4294967296.0))
                    return A_WASM_TRAP_UNREACH;
                PUSH((u64)(u32)(i32)d);
            }
            break;
        }
        case 0xAC:{ u64 x; POP(x); PUSH((u64)(i64)(i32)U32(x)); break; }
        case 0xAD:{ u64 x; POP(x); PUSH((u64)U32(x)); break; }
        case 0xAE: case 0xAF: case 0xB0: case 0xB1:{
            u64 x; POP(x);
            double d = (in.op == 0xAE || in.op == 0xB0)
                     ? (double)f32_of(x) : f64_of(x);
            if (in.op == 0xAE || in.op == 0xB0){                        /* -> i64 s */
                if (!(d >= -9223372036854775808.0 && d < 9223372036854775808.0))
                    return A_WASM_TRAP_UNREACH;
                PUSH((u64)(i64)d);
            } else {                                                      /* -> i64 u */
                if (!(d > -1.0 && d < 18446744073709551616.0))
                    return A_WASM_TRAP_UNREACH;
                PUSH((u64)d);            /* in [0, 2^64): cast is exact   */
            }
            break;
        }
        case 0xB2:{ u64 x; POP(x); PUSH(f32_canon((float)(i32)U32(x))); break; }
        case 0xB3:{ u64 x; POP(x); PUSH(f32_canon((float)U32(x))); break; }
        case 0xB4:{ u64 x; POP(x); PUSH(f32_canon((float)(i64)x)); break; }
        case 0xB5:{ u64 x; POP(x); PUSH(f32_canon((float)x)); break; }
        case 0xB6:{ u64 x; POP(x); PUSH(f32_canon((float)f64_of(x))); break; }
        case 0xB7:{ u64 x; POP(x); PUSH(f64_canon((double)(i32)U32(x))); break; }
        case 0xB8:{ u64 x; POP(x); PUSH(f64_canon((double)U32(x))); break; }
        case 0xB9:{ u64 x; POP(x); PUSH(f64_canon((double)(i64)x)); break; }
        case 0xBA:{ u64 x; POP(x); PUSH(f64_canon((double)x)); break; }
        case 0xBB:{ u64 x; POP(x); PUSH(f64_canon((double)f32_of(x))); break; }
        case 0xBC:{ u64 x; POP(x); PUSH((u64)U32(x)); break; }          /* i32.reinterp    */
        case 0xBD:{ u64 x; POP(x); PUSH(x); break; }                     /* i64.reinterp    */
        case 0xBE:{ u64 x; POP(x); PUSH((u64)U32(x)); break; }          /* f32.reinterp    */
        case 0xBF:{ u64 x; POP(x); PUSH(x); break; }                     /* f64.reinterp    */

        default:
            /* unreachable: the load-time whitelist rejected everything
             * else; loud corruption                              */
            return A_ERR_TOOBIG;
        }
        if (!jumped) pc = r.i;
    }

#undef PUSH
#undef POP
#undef U32
}

/* ------------------------------ public API -------------------------------- */

/* public entry: call an exported function by name. One call at a time
 * (the instance is single-threaded state); args/results are checked
 * against the export's type BEFORE anything runs; an exported HOST
 * import dispatches directly (1 fuel). Traps propagate as their trap
 * codes with the instance reusable afterwards — but the fuel spent is
 * gone: fuel is the instance-lifetime budget and never resets. */
int a_wasm_call(AWasm* w, const char* func, const u64* args, u32 nargs,
                u64* rets, u32 nrets){
    if (!w || !func) return A_ERR_IO;
    if (w->running) return A_ERR_BUSY;      /* one call at a time          */
    u32 fidx = 0;
    int found = 0;
    for (u32 i = 0; i < w->nex; i++){
        if (w->ex[i].kind != 0x00) continue;
        if (strcmp(w->ex[i].name, func) == 0){ fidx = w->ex[i].idx; found = 1; break; }
    }
    if (!found) return A_ERR_NOTFOUND;
    u32 tidx = w->ftype[fidx];
    if (nargs != w->np[tidx]) return A_ERR_CORRUPT;
    if (nrets != w->nr[tidx]) return A_ERR_CORRUPT;
    if (w->fuel == 0) return A_WASM_TRAP_FUEL;

    if (fidx < w->nimp){
        /* exported host import: direct dispatch (1 fuel for the call)    */
        if (!w->host || w->hostf[fidx] >= w->host->n) return A_ERR_CORRUPT;
        w->fuel--;
        u64 hargs[A_WV_MAX_PARAMS], hrets[8];
        for (u32 i = 0; i < nargs; i++) hargs[i] = args[i];
        w->host->f[w->hostf[fidx]].fn(w->host->f[w->hostf[fidx]].ctx,
                                      hargs, nargs, hrets, nrets);
        for (u32 i = 0; i < nrets; i++) rets[i] = hrets[i];
        return A_OK;
    }

    w->sp = 0; w->nlab = 0; w->nloc_used = 0; w->nfr = 0;
    for (u32 i = 0; i < nargs; i++){
        if (w->sp >= A_WV_OPSTACK) return A_WASM_TRAP_STACK;
        w->ops[w->sp++] = args[i];
    }
    int rc = wv_frame_push(w, fidx, 0);
    if (rc != A_OK) return rc;
    w->running = 1;
    rc = wv_run(w, w->foff[fidx - w->nimp]);
    w->running = 0;
    if (rc != A_OK) return rc;
    for (u32 i = 0; i < nrets; i++) rets[i] = w->ops[i];
    return A_OK;
}

int a_wasm_mem_read(AWasm* w, u64 offset, void* out, u32 n){
    if (!w || !out) return A_ERR_IO;
    /* v2.1.2 (bug-hunt engine-33): offset + n wrapped in u64 — an
     * offset near 2^64 made the sum 0, the check passed, and the memcpy
     * touched mem + offset, a wild pointer. Subtractive form cannot
     * wrap. These are the host-side bridges (sqludf rows, edge
     * reactions) — the offset comes from host code, which routinely
     * computes it from wasm-returned values. */
    if (offset > (u64)w->mempages * 65536ull ||
        (u64)n > (u64)w->mempages * 65536ull - offset)
        return A_ERR_TOOBIG;
    memcpy(out, w->mem + offset, n);
    return A_OK;
}

int a_wasm_mem_write(AWasm* w, u64 offset, const void* in, u32 n){
    if (!w || !in) return A_ERR_IO;
    /* engine-33: same subtractive bound */
    if (offset > (u64)w->mempages * 65536ull ||
        (u64)n > (u64)w->mempages * 65536ull - offset)
        return A_ERR_TOOBIG;
    memcpy(w->mem + offset, in, n);
    return A_OK;
}

u64 a_wasm_fuel_left(const AWasm* w){
    return w ? w->fuel : 0;
}

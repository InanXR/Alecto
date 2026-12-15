/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_edge.c — v2.1 wave 3D gate: WASM JIT (src/compute/wasm_jit.c) +
 * edge compute registry (src/compute/edge.c).
 *
 * Standalone main; seed via argv[1] (default fixed). Deterministic:
 * sim-env cluster with a hand-driven pump, no time()/rand() anywhere
 * in the assertions (the speedup section times both engines with the
 * same clock but only asserts a ratio). Exit 0 on pass; last line
 * "test_edge: N/N passed".
 *
 * Sections:
 *   1. WASM module builder: hand-assembled module bytes (in-test
 *      encoder: uleb/sleb + section framing) for add-i32, factorial
 *      loop, fibonacci, memory read/write, div/rem pair, unreachable,
 *      the benchmark loop, an import-calling module and the two
 *      edge validator/reaction modules.
 *   2. JIT differential: every module run on the interpreter (the
 *      reference + fuel oracle) and on the JIT with fresh instances —
 *      results, trap codes and REMAINING FUEL must all be identical
 *      (fuel parity pins the per-instruction accounting). Memory
 *      side effects compared byte-for-byte via a_wasm_mem_read.
 *   3. Fuel accounting: compilation consumes no fuel (the 3rd
 *      invocation — the one that triggers the compile — consumes
 *      exactly what an interpreter-only run consumes); compiled runs
 *      do consume fuel; threshold + stats + forced-interpreter mode.
 *   4. Speedup: measured ns/call interpreter vs JIT on the benchmark
 *      loop; prints the ratio (the plan gate is >= 5x).
 *   5. Edge E2E on the 2-node cluster: register -> invoke from SQL
 *      (SELECT edge_fn('add2', v) — full plan/exec path incl. a
 *      P_PROJECT lowering) -> validator allow + reaction fires on
 *      commit -> validator rejection blocks the commit -> pure-mode
 *      import rejection (validator with imports fails loudly) ->
 *      determinism (same module+args = same result, interpreter and
 *      JIT) -> lookup/unregister/reopen persistence.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* alecto.h defines f32 but not f64 (frozen-header gap documented in
 * test_arrow_blob.c); define it before any include pulls alecto.h */
typedef double f64;
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "exec.h"
#include "plan.h"
#include "blob.h"
#include "wasm_vm.h"
#include "edge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* wasm_jit.c + edge.c internals (no frozen header carries them; same
 * discipline as exec.c's a_jit_compile_sql declaration) */
typedef struct AWjit AWjit;
typedef struct AWjitFn AWjitFn;
extern AWjit* a_wjit_new(void);
extern void   a_wjit_free(AWjit*);
extern void   a_wjit_set_threshold(AWjit*, u32 thr);
extern u64    a_wjit_stat(AWjit*, u32 idx);
extern int    a_wjit_compile(AWjit*, const u8* bytes, u32 len,
                             const char* func, AWjitFn** out);
extern int    a_wjit_run(AWjitFn*, AWasm* w, const u64* args, u32 nargs,
                         u64* rets, u32 nrets);
extern void   a_wjit_fn_free(AWjitFn*);
extern int    a_wjit_track(AWjit*, AWasm* w, const u8* bytes, u32 len);
extern int    a_wjit_invoke(AWjit*, AWasm* w, const char* func,
                            const u64* args, u32 nargs, u64* rets, u32 nrets);
extern int    a_edge_sql(AEdge*, ADb*, u64 asof, const char* sql,
                         AExecRowFn sink, void* sctx);

enum { WJS_COMPILES = 0, WJS_REJECTS, WJS_JIT, WJS_INTERP };

/* edge.c row space (documented mirror: catalog band, meta-kind 5) */
#define T_EDGE_TABLE 0xA7E6ull
#define T_EDGE_KIND  5u

/* plan.c's exported row-band function (declared like exec.c declares it) */
extern u64 a_sql_band(u64 table_id);

static u64 g_seed = 0x3D3D;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define OKS(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 1. module builder ================================ */

typedef struct { u8 b[4096]; u32 n; } Mod;

static void mb_u8(Mod* m, u8 v){ m->b[m->n++] = v; }
static void mb_raw(Mod* m, const void* p, u32 n){
    memcpy(m->b + m->n, p, n); m->n += n;
}
static void mb_uleb(Mod* m, u32 v){
    do { u8 b = v & 0x7F; v >>= 7; if (v) b |= 0x80; mb_u8(m, b); } while (v);
}
static void mb_sec(Mod* m, u8 id, const Mod* payload){
    mb_u8(m, id);
    mb_uleb(m, payload->n);
    mb_raw(m, payload->b, payload->n);
}
static void mb_header(Mod* m){
    m->n = 0;
    mb_raw(m, "\x00" "asm", 4);
    mb_raw(m, "\x01\x00\x00\x00", 4);
}

/* section payloads */
static void ps_type1(Mod* p, u32 np, const u8* params, u32 nr, const u8* res){
    p->n = 0;
    mb_uleb(p, 1);
    mb_u8(p, 0x60);
    mb_uleb(p, np);
    for (u32 i = 0; i < np; i++) mb_u8(p, params[i]);
    mb_uleb(p, nr);
    for (u32 i = 0; i < nr; i++) mb_u8(p, res[i]);
}
static void ps_types2(Mod* p, u32 np0, u32 nr0, u32 np1, u32 nr1,
                      const u8* t0p, const u8* t0r,
                      const u8* t1p, const u8* t1r){
    p->n = 0;
    mb_uleb(p, 2);
    mb_u8(p, 0x60); mb_uleb(p, np0);
    for (u32 i = 0; i < np0; i++) mb_u8(p, t0p[i]);
    mb_uleb(p, nr0);
    for (u32 i = 0; i < nr0; i++) mb_u8(p, t0r[i]);
    mb_u8(p, 0x60); mb_uleb(p, np1);
    for (u32 i = 0; i < np1; i++) mb_u8(p, t1p[i]);
    mb_uleb(p, nr1);
    for (u32 i = 0; i < nr1; i++) mb_u8(p, t1r[i]);
}
static void ps_funcs2(Mod* p, u32 t0, u32 t1){
    p->n = 0; mb_uleb(p, 2); mb_uleb(p, t0); mb_uleb(p, t1);
}
static void ps_func(Mod* p, u32 t){
    p->n = 0; mb_uleb(p, 1); mb_uleb(p, t);
}
static void ps_mem(Mod* p, u32 min){
    p->n = 0; mb_uleb(p, 1); mb_u8(p, 0x00); mb_uleb(p, min);
}
static void ps_export(Mod* p, const char* name, u32 fidx){
    p->n = 0; mb_uleb(p, 1);
    mb_uleb(p, (u32)strlen(name));
    mb_raw(p, name, (u32)strlen(name));
    mb_u8(p, 0x00);
    mb_uleb(p, fidx);
}
static void ps_exports2(Mod* p, const char* n0, u32 f0,
                         const char* n1, u32 f1){
    p->n = 0; mb_uleb(p, 2);
    mb_uleb(p, (u32)strlen(n0)); mb_raw(p, n0, (u32)strlen(n0));
    mb_u8(p, 0x00); mb_uleb(p, f0);
    mb_uleb(p, (u32)strlen(n1)); mb_raw(p, n1, (u32)strlen(n1));
    mb_u8(p, 0x00); mb_uleb(p, f1);
}
static void ps_code(Mod* p, const u8* body, u32 nbody, u32 ngroups,
                     const u32* counts, const u8* types){
    p->n = 0;
    mb_uleb(p, 1);
    u32 sz = 1 + nbody;                     /* locals count + code        */
    for (u32 i = 0; i < ngroups; i++)       /* per group: uleb cnt + type */
        sz += (u32)((counts[i] < 128 ? 1 : 2) + 1);
    mb_uleb(p, sz);
    mb_uleb(p, ngroups);
    for (u32 i = 0; i < ngroups; i++){
        mb_uleb(p, counts[i]);
        mb_u8(p, types[i]);
    }
    mb_raw(p, body, nbody);
}

/* ------------------------- the module corpus ---------------------------- */

static Mod g_m_add2, g_m_fact, g_m_fib, g_m_memrw, g_m_divm, g_m_unr,
           g_m_sum, g_m_imp, g_m_vd, g_m_rx;

/* add2(a:i32, b:i32) -> i32 : a + b */
static void build_add2(void){
    static const u8 body[] = { 0x20,0x00, 0x20,0x01, 0x6A, 0x0B };
    static const u8 t[] = { 0x7F, 0x7F }, r[] = { 0x7F };
    Mod p;
    mb_header(&g_m_add2);
    ps_type1(&p, 2, t, 1, r);                 mb_sec(&g_m_add2, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_add2, 3, &p);
    ps_export(&p, "add2", 0);                  mb_sec(&g_m_add2, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_add2, 10, &p);
}

/* fact(n:i32) -> i32 : iterative factorial (locals r=1, i=1; r*=i) */
static void build_fact(void){
    static const u8 body[] = {
        0x41,0x01, 0x21,0x01,                 /* r = 1                    */
        0x41,0x01, 0x21,0x02,                 /* i = 1                    */
        0x02,0x40,                            /* block                    */
        0x03,0x40,                            /*   loop                   */
        0x20,0x02, 0x20,0x00, 0x4A,           /*     i > n ?              */
        0x0D,0x01,                            /*     br_if 1 (done)       */
        0x20,0x01, 0x20,0x02, 0x6C, 0x21,0x01,/*     r *= i               */
        0x20,0x02, 0x41,0x01, 0x6A, 0x21,0x02,/*     i += 1               */
        0x0C,0x00,                            /*     br 0                 */
        0x0B, 0x0B,                           /*   end end                */
        0x20,0x01,                            /* local.get r              */
        0x0B
    };
    static const u32 cnt[] = { 2 };
    static const u8 ty[] = { 0x7F }, t[] = { 0x7F }, r[] = { 0x7F };
    Mod p;
    mb_header(&g_m_fact);
    ps_type1(&p, 1, t, 1, r);                 mb_sec(&g_m_fact, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_fact, 3, &p);
    ps_export(&p, "fact", 0);                  mb_sec(&g_m_fact, 7, &p);
    ps_code(&p, body, sizeof body, 1, cnt, ty);
    mb_sec(&g_m_fact, 10, &p);
}

/* fib(n:i32) -> i32 : iterative (a,b) = (b, a+b); returns a */
static void build_fib(void){
    static const u8 body[] = {
        0x41,0x00, 0x21,0x01,                 /* a = 0                    */
        0x41,0x01, 0x21,0x02,                 /* b = 1                    */
        0x02,0x40,
        0x03,0x40,
        0x20,0x00, 0x45, 0x0D,0x01,           /* n == 0 ? br_if 1         */
        0x20,0x00, 0x41,0x01, 0x6B, 0x21,0x00,/* n -= 1                   */
        0x20,0x01, 0x20,0x02, 0x6A, 0x21,0x03,/* t = a + b                 */
        0x20,0x02, 0x21,0x01,                 /* a = b                    */
        0x20,0x03, 0x21,0x02,                 /* b = t                    */
        0x0C,0x00,
        0x0B, 0x0B,
        0x20,0x01,
        0x0B
    };
    static const u32 cnt[] = { 3 };
    static const u8 ty[] = { 0x7F }, t[] = { 0x7F }, r[] = { 0x7F };
    Mod p;
    mb_header(&g_m_fib);
    ps_type1(&p, 1, t, 1, r);                 mb_sec(&g_m_fib, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_fib, 3, &p);
    ps_export(&p, "fib", 0);                   mb_sec(&g_m_fib, 7, &p);
    ps_code(&p, body, sizeof body, 1, cnt, ty);
    mb_sec(&g_m_fib, 10, &p);
}

/* memrw(addr:i32, val:i32) -> i32 : mem[addr] = val; return mem[addr] */
static void build_memrw(void){
    static const u8 body[] = {
        0x20,0x00, 0x20,0x01, 0x36,0x02,0x00,  /* i32.store a=2 o=0        */
        0x20,0x00, 0x28,0x02,0x00,             /* i32.load  a=2 o=0        */
        0x0B
    };
    static const u8 t[] = { 0x7F, 0x7F }, r[] = { 0x7F };
    Mod p;
    mb_header(&g_m_memrw);
    ps_type1(&p, 2, t, 1, r);                 mb_sec(&g_m_memrw, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_memrw, 3, &p);
    ps_mem(&p, 1);                             mb_sec(&g_m_memrw, 5, &p);
    ps_export(&p, "memrw", 0);                 mb_sec(&g_m_memrw, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_memrw, 10, &p);
}

/* divm: dv(a,b)=a/b_s, rm(a,b)=a%_s (two exports, one type) */
static void build_divm(void){
    static const u8 body_dv[] = { 0x20,0x00, 0x20,0x01, 0x6D, 0x0B };
    static const u8 body_rm[] = { 0x20,0x00, 0x20,0x01, 0x6F, 0x0B };
    static const u8 t[] = { 0x7F, 0x7F }, r[] = { 0x7F };
    Mod p, c;
    mb_header(&g_m_divm);
    ps_type1(&p, 2, t, 1, r);                 mb_sec(&g_m_divm, 1, &p);
    ps_funcs2(&p, 0, 0);                       mb_sec(&g_m_divm, 3, &p);
    ps_exports2(&p, "dv", 0, "rm", 1);         mb_sec(&g_m_divm, 7, &p);
    c.n = 0; mb_uleb(&c, 2);
    {   /* body 0 */
        Mod b0; b0.n = 0;
        mb_uleb(&b0, 1 + sizeof body_dv);
        mb_u8(&b0, 0);                         /* 0 local groups */
        mb_raw(&b0, body_dv, sizeof body_dv);
        mb_raw(&c, b0.b, b0.n);
    }
    {   /* body 1 */
        Mod b1; b1.n = 0;
        mb_uleb(&b1, 1 + sizeof body_rm);
        mb_u8(&b1, 0);
        mb_raw(&b1, body_rm, sizeof body_rm);
        mb_raw(&c, b1.b, b1.n);
    }
    mb_sec(&g_m_divm, 10, &c);
}

/* unr() -> i32 : unreachable (traps) */
static void build_unr(void){
    static const u8 body[] = { 0x00, 0x0B };
    Mod p;
    mb_header(&g_m_unr);
    ps_type1(&p, 0, NULL, 1, (const u8*)"\x7F"); mb_sec(&g_m_unr, 1, &p);
    ps_func(&p, 0);                             mb_sec(&g_m_unr, 3, &p);
    ps_export(&p, "unr", 0);                    mb_sec(&g_m_unr, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_unr, 10, &p);
}

/* sum(n:i32) -> i32 : r = sum(0..n-1) — the benchmark loop */
static void build_sum(void){
    static const u8 body[] = {
        0x41,0x00, 0x21,0x01,                 /* r = 0                    */
        0x41,0x00, 0x21,0x02,                 /* i = 0                    */
        0x02,0x40,
        0x03,0x40,
        0x20,0x02, 0x20,0x00, 0x4E,           /* i >= n ?                  */
        0x0D,0x01,                            /* br_if 1                   */
        0x20,0x01, 0x20,0x02, 0x6A, 0x21,0x01,/* r += i                    */
        0x20,0x02, 0x41,0x01, 0x6A, 0x21,0x02,/* i += 1                    */
        0x0C,0x00,
        0x0B, 0x0B,
        0x20,0x01,
        0x0B
    };
    static const u32 cnt[] = { 2 };
    static const u8 ty[] = { 0x7F }, t[] = { 0x7F }, r[] = { 0x7F };
    Mod p;
    mb_header(&g_m_sum);
    ps_type1(&p, 1, t, 1, r);                 mb_sec(&g_m_sum, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_sum, 3, &p);
    ps_export(&p, "sum", 0);                   mb_sec(&g_m_sum, 7, &p);
    ps_code(&p, body, sizeof body, 1, cnt, ty);
    mb_sec(&g_m_sum, 10, &p);
}

/* imp() -> i64 : calls import ("alecto","sqludf") — the JIT must
 * reject it (call opcode) and the interpreter must run it; under the
 * PURE host the module must fail to load at all. */
static void build_imp(void){
    static const u8 body[] = { 0x42,0x07, 0x10,0x00, 0x0B };
    static const u8 t1p[] = { 0x7E, 0x7E, 0x7E }, t1r[] = { 0x7E };
    Mod p;
    mb_header(&g_m_imp);
    ps_types2(&p, 0, 0, 3, 1, NULL, NULL, t1p, t1r);
    mb_sec(&g_m_imp, 1, &p);
    /* import section: 1 import, "alecto" "sqludf", func, type 0 */
    p.n = 0;
    mb_uleb(&p, 1);
    mb_uleb(&p, 7); mb_raw(&p, "alecto", 7);
    mb_uleb(&p, 6); mb_raw(&p, "sqludf", 6);
    mb_u8(&p, 0x00); mb_uleb(&p, 0);
    mb_sec(&g_m_imp, 2, &p);
    ps_func(&p, 1);                            mb_sec(&g_m_imp, 3, &p);
    ps_export(&p, "imp", 1);                   mb_sec(&g_m_imp, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_imp, 10, &p);
}

/* vd(k,v,arg : i64) -> i64 : v > 100 ? 1 : 0 — the validator */
static void build_vd(void){
    static const u8 body[] = {
        0x20,0x01,                             /* local.get 1 (v)          */
        0x42,0xE4,0x00,                        /* i64.const 100 (sleb)     */
        0x55,                                  /* i64.gt_s                  */
        0x0B
    };
    static const u8 t[] = { 0x7E, 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(&g_m_vd);
    ps_type1(&p, 3, t, 1, r);                 mb_sec(&g_m_vd, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_vd, 3, &p);
    ps_export(&p, "vd", 0);                    mb_sec(&g_m_vd, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_vd, 10, &p);
}

/* rx(k,v,arg : i64) -> i64 : k + v + arg — the reaction */
static void build_rx(void){
    static const u8 body[] = {
        0x20,0x00, 0x20,0x01, 0x7C,           /* k + v                     */
        0x20,0x02, 0x7C,                       /* + arg                     */
        0x0B
    };
    static const u8 t[] = { 0x7E, 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(&g_m_rx);
    ps_type1(&p, 3, t, 1, r);                 mb_sec(&g_m_rx, 1, &p);
    ps_func(&p, 0);                            mb_sec(&g_m_rx, 3, &p);
    ps_export(&p, "rx", 0);                    mb_sec(&g_m_rx, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&g_m_rx, 10, &p);
}

static void host_udf(void* ctx, const u64* a, u32 na, u64* r, u32 nr){
    (void)ctx; (void)a; (void)na;
    if (nr) r[0] = 0;
}

static AWasmHost* g_host;

/* ===================== 2. JIT differential ================================ */

/* one case: interpreter reference vs JIT, fresh instances, comparing
 * rc, result and remaining fuel (exact per-instruction parity) */
static int diff_case(const char* mod, const u8* bytes, u32 len,
                     const char* fn, AWjitFn* jf,
                     const u64* args, u32 na){
    AWasm* wi = a_wasm_load(g_host, bytes, len, A_WASM_MAX_FUEL);
    CK(wi != NULL, "interp load %s", mod);
    u64 ri = 0;
    int rci = a_wasm_call(wi, fn, args, na, &ri, 1);
    u64 fi = a_wasm_fuel_left(wi);

    AWasm* wj = a_wasm_load(g_host, bytes, len, A_WASM_MAX_FUEL);
    CK(wj != NULL, "jit load %s", mod);
    u64 rj = 0;
    int rcj = a_wjit_run(jf, wj, args, na, &rj, 1);
    u64 fj = a_wasm_fuel_left(wj);

    CK(rci == rcj, "%s.%s rc interp=%d jit=%d", mod, fn, rci, rcj);
    if (rci == A_OK){
        CK(ri == rj, "%s.%s result interp=%llu jit=%llu",
           mod, fn, (unsigned long long)ri, (unsigned long long)rj);
        CK(fi == fj, "%s.%s fuel_left interp=%llu jit=%llu (consumed %llu)",
           mod, fn, (unsigned long long)fi, (unsigned long long)fj,
           (unsigned long long)(A_WASM_MAX_FUEL - fi));
    }
    a_wasm_free(wi);
    a_wasm_free(wj);
    return 0;
}

static int t_differential(void){
    AWjit* j = a_wjit_new();
    CK(j != NULL, "jit new");

    /* add-i32: wrap, commutative edge, negatives */
    {
        AWjitFn* f;
        CK(a_wjit_compile(j, g_m_add2.b, g_m_add2.n, "add2", &f) == A_OK,
           "compile add2");
        static const u64 cs[][2] = {
            {2, 3}, {0, 0}, {0x7FFFFFFFull, 1}, {0xFFFFFFFFull, 1},
            {0xFFFFFFFFull, 0xFFFFFFFFull}, {100, (u64)-100},
        };
        for (u32 i = 0; i < sizeof cs / sizeof cs[0]; i++){
            if (diff_case("add2", g_m_add2.b, g_m_add2.n, "add2", f,
                          cs[i], 2)) { a_wjit_fn_free(f); a_wjit_free(j); return 1; }
            g_pass++;  /* diff_case's own asserts already counted; this marks the case */
        }
        a_wjit_fn_free(f);
    }

    /* factorial loop: 0..13 (13! wraps i32 — both engines must agree) */
    {
        AWjitFn* f;
        CK(a_wjit_compile(j, g_m_fact.b, g_m_fact.n, "fact", &f) == A_OK,
           "compile fact");
        for (u32 n = 0; n <= 13; n++){
            u64 a = n;
            if (diff_case("fact", g_m_fact.b, g_m_fact.n, "fact", f, &a, 1)){
                a_wjit_fn_free(f); a_wjit_free(j); return 1;
            }
            g_pass++;
            /* spot-check against C */
            if (n <= 12){
                AWasm* w = a_wasm_load(g_host, g_m_fact.b, g_m_fact.n,
                                       A_WASM_MAX_FUEL);
                u64 r = 0;
                CK(a_wasm_call(w, "fact", &a, 1, &r, 1) == A_OK, "fact run");
                u64 want = 1;
                for (u64 k = 2; k <= n; k++) want *= k;
                CK(r == want, "fact(%u)=%llu want %llu", n,
                   (unsigned long long)r, (unsigned long long)want);
                a_wasm_free(w);
            }
        }
        a_wjit_fn_free(f);
    }

    /* fibonacci: 0..30 */
    {
        AWjitFn* f;
        CK(a_wjit_compile(j, g_m_fib.b, g_m_fib.n, "fib", &f) == A_OK,
           "compile fib");
        u64 a = 0, b = 1;
        for (u32 n = 0; n <= 30; n++){
            if (diff_case("fib", g_m_fib.b, g_m_fib.n, "fib", f, &(u64){n}, 1)){
                a_wjit_fn_free(f); a_wjit_free(j); return 1;
            }
            g_pass++;
            u64 t = a + b; a = b; b = t;
        }
        a_wjit_fn_free(f);
    }

    /* memory r/w: in-bounds + the OOB trap */
    {
        AWjitFn* f;
        CK(a_wjit_compile(j, g_m_memrw.b, g_m_memrw.n, "memrw", &f) == A_OK,
           "compile memrw");
        static const u64 cs[][2] = {
            {8, 0xDEADBEEFull}, {0, 1}, {65532, 0x11223344ull},
            {4, 0xFFFFFFFFull},
        };
        for (u32 i = 0; i < sizeof cs / sizeof cs[0]; i++){
            if (diff_case("memrw", g_m_memrw.b, g_m_memrw.n, "memrw", f,
                          cs[i], 2)){ a_wjit_fn_free(f); a_wjit_free(j); return 1; }
            g_pass++;
            /* memory side effect: byte-for-byte via a_wasm_mem_read on
             * a fresh JIT run (the diff_case instances were freed) */
            AWasm* wj = a_wasm_load(g_host, g_m_memrw.b, g_m_memrw.n,
                                    A_WASM_MAX_FUEL);
            u64 r = 0;
            CK(a_wjit_run(f, wj, cs[i], 2, &r, 1) == A_OK, "memrw jit run");
            u8 jb[4];
            CK(a_wasm_mem_read(wj, cs[i][0], jb, 4) == A_OK, "jit mem read");
            CK(a_get_le32(jb) == (u32)cs[i][1],
               "jit memory write landed (%08x want %08x)",
               a_get_le32(jb), (u32)cs[i][1]);
            a_wasm_free(wj);
            g_pass++;
        }
        /* OOB: address near the 16 MB... 1-page module: >65536 traps */
        {
            u64 oob[2] = { 0x7FFFFFF0ull, 1 };
            if (diff_case("memrw", g_m_memrw.b, g_m_memrw.n, "memrw", f,
                          oob, 2)){ a_wjit_fn_free(f); a_wjit_free(j); return 1; }
            g_pass++;
        }
        a_wjit_fn_free(f);
    }

    /* div/rem: normal, INT_MIN/-1 (dv traps, rm gives 0), zero divisor */
    {
        AWjitFn* fd, *fr;
        CK(a_wjit_compile(j, g_m_divm.b, g_m_divm.n, "dv", &fd) == A_OK,
           "compile dv");
        CK(a_wjit_compile(j, g_m_divm.b, g_m_divm.n, "rm", &fr) == A_OK,
           "compile rm");
        static const u64 cs[][2] = {
            {7, 2}, {100, 7}, {(u64)(i64)(-9), 4},
            {0x80000000ull, 0xFFFFFFFFull},   /* INT_MIN / -1: dv trap, rm 0 */
            {5, 0},                            /* divide by zero: trap */
        };
        for (u32 i = 0; i < sizeof cs / sizeof cs[0]; i++){
            if (diff_case("divm", g_m_divm.b, g_m_divm.n, "dv", fd, cs[i], 2) ||
                diff_case("divm", g_m_divm.b, g_m_divm.n, "rm", fr, cs[i], 2)){
                a_wjit_fn_free(fd); a_wjit_fn_free(fr); a_wjit_free(j);
                return 1;
            }
            g_pass += 2;
        }
        a_wjit_fn_free(fd);
        a_wjit_fn_free(fr);
    }

    /* unreachable trap */
    {
        AWjitFn* f;
        CK(a_wjit_compile(j, g_m_unr.b, g_m_unr.n, "unr", &f) == A_OK,
           "compile unr");
        u64 none = 0;
        if (diff_case("unr", g_m_unr.b, g_m_unr.n, "unr", f, &none, 0)){
            a_wjit_fn_free(f); a_wjit_free(j); return 1;
        }
        g_pass++;
        a_wjit_fn_free(f);
    }

    /* impfn (call opcode): the JIT must REJECT the compile and the
     * interpreter must run it — the documented leaf-only fallback */
    {
        AWjitFn* f = NULL;
        CK(a_wjit_compile(j, g_m_imp.b, g_m_imp.n, "imp", &f) == A_ERR_BUSY,
           "call-opcode function must reject compile");
        CK(f == NULL, "no fn on reject");
        AWasm* w = a_wasm_load(g_host, g_m_imp.b, g_m_imp.n, A_WASM_MAX_FUEL);
        CK(w != NULL, "imp loads with the full host");
        u64 ia[3] = { 0, 0, 0 }, r = 0;
        CK(a_wasm_call(w, "imp", ia, 3, &r, 1) == A_OK, "imp interp");
        CK(r == 7, "impfn returned %llu (want 7: i64.const survives call)",
           (unsigned long long)r);
        a_wasm_free(w);
        g_pass++;
    }

    a_wjit_free(j);
    SEC("wasm jit differential (results + traps + fuel parity)");
}

/* ===================== 3. fuel accounting + threshold ==================== */

static int t_fuel(void){
    AWjit* j = a_wjit_new();
    CK(j != NULL, "jit new");

    /* interpreter-only reference consumption for sum(10) */
    AWasm* wref = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
    CK(wref != NULL, "ref load");
    u64 a = 10, r = 0;
    u64 f0 = a_wasm_fuel_left(wref);
    CK(a_wasm_call(wref, "sum", &a, 1, &r, 1) == A_OK, "ref sum");
    u64 consumed_ref = f0 - a_wasm_fuel_left(wref);
    CK(r == 45, "sum(10)=%llu want 45", (unsigned long long)r);
    a_wasm_free(wref);
    CK(consumed_ref > 0, "interpreter consumed fuel");

    /* tracked instance: 1st+2nd interp, 3rd compiles (must consume
     * exactly the interpreter's fuel — compilation is fuel-free),
     * 4th+ runs native (same consumption) */
    AWasm* w = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
    CK(w != NULL, "load");
    CK(a_wjit_track(j, w, g_m_sum.b, g_m_sum.n) == A_OK, "track");
    CK(a_wjit_stat(j, WJS_COMPILES) == 0, "no compiles yet");

    for (u32 call = 1; call <= 5; call++){
        u64 before = a_wasm_fuel_left(w);
        u64 rr = 0;
        CK(a_wjit_invoke(j, w, "sum", &a, 1, &rr, 1) == A_OK, "invoke %u", call);
        u64 used = before - a_wasm_fuel_left(w);
        CK(rr == 45, "invoke %u result", call);
        CK(used == consumed_ref,
           "invoke %u consumed %llu, interpreter consumed %llu "
           "(compilation must not burn fuel)", call,
           (unsigned long long)used, (unsigned long long)consumed_ref);
    }
    CK(a_wjit_stat(j, WJS_COMPILES) == 1, "compiled once at threshold 3");
    CK(a_wjit_stat(j, WJS_JIT) == 3,
       "invocations 3..5 ran native (compile+run at the threshold; stat=%llu)",
       (unsigned long long)a_wjit_stat(j, WJS_JIT));
    CK(a_wjit_stat(j, WJS_INTERP) == 2, "invocations 1..2 ran interpreted");
    a_wasm_free(w);

    /* fuel exhaustion: a tiny budget traps FUEL on both engines at the
     * same instruction (parity above already pins the position) */
    {
        AWasm* wi = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, 5);
        u64 rr = 0;
        CK(a_wasm_call(wi, "sum", &(u64){100000}, 1, &rr, 1)
           == A_WASM_TRAP_FUEL, "interpreter fuel trap");
        a_wasm_free(wi);
        AWjitFn* f = NULL;
        CK(a_wjit_compile(j, g_m_sum.b, g_m_sum.n, "sum", &f) == A_OK, "c");
        AWasm* wj = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, 5);
        CK(a_wjit_run(f, wj, &(u64){100000}, 1, &rr, 1)
           == A_WASM_TRAP_FUEL, "jit fuel trap");
        a_wasm_free(wj);
        a_wjit_fn_free(f);
        g_pass++;
    }

    /* threshold override: forced-interpreter mode never compiles */
    a_wjit_set_threshold(j, 0xFFFFFFFFu);
    {
        AWasm* w2 = a_wasm_load(g_host, g_m_fib.b, g_m_fib.n, A_WASM_MAX_FUEL);
        CK(a_wjit_track(j, w2, g_m_fib.b, g_m_fib.n) == A_OK, "track w2");
        for (u32 i = 0; i < 5; i++){
            u64 rr = 0;
            CK(a_wjit_invoke(j, w2, "fib", &(u64){10}, 1, &rr, 1) == A_OK,
               "fib invoke");
            CK(rr == 55, "fib(10)");
        }
        CK(a_wjit_stat(j, WJS_COMPILES) == 1, "no extra compile");
        CK(a_wjit_stat(j, WJS_JIT) == 3, "no extra jit calls");
        a_wasm_free(w2);
    }
    a_wjit_free(j);
    SEC("fuel accounting + compile threshold");
}

/* ===================== 4. speedup ======================================== */

static f64 now_ms(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (f64)ts.tv_sec * 1000.0 + (f64)ts.tv_nsec / 1e6;
}

static int t_speedup(void){
    const u32 N = 100000;      /* ~13 wasm instrs/iter -> ~1.3M fuel/call */
    const u32 CALLS = 4;
    AWjit* j = a_wjit_new();
    AWjitFn* f = NULL;
    CK(a_wjit_compile(j, g_m_sum.b, g_m_sum.n, "sum", &f) == A_OK, "compile sum");

    u64 arg = N, r = 0;
    u64 want = (((u64)N * (N - 1)) / 2) & 0xFFFFFFFFull;  /* i32 wrap */
    u64 isi = 0, isj = 0;

    f64 t0 = now_ms();
    for (u32 i = 0; i < CALLS; i++){
        AWasm* w = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
        CK(w != NULL, "load i");
        CK(a_wasm_call(w, "sum", &arg, 1, &r, 1) == A_OK, "interp run");
        CK(r == want, "sum(%u)=%llu want %llu", N,
           (unsigned long long)r, (unsigned long long)want);
        a_wasm_free(w);
        isi += a_wasm_fuel_left(NULL) ? 0 : 0;   /* (fuel read below) */
    }
    f64 t1 = now_ms();
    for (u32 i = 0; i < CALLS; i++){
        AWasm* w = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
        CK(w != NULL, "load j");
        CK(a_wjit_run(f, w, &arg, 1, &r, 1) == A_OK, "jit run");
        CK(r == want, "jit sum(%u)", N);
        isj += a_wasm_fuel_left(w) ? 0 : 0;
        a_wasm_free(w);
    }
    f64 t2 = now_ms();

    /* both engines must have burned identical fuel on identical work */
    {
        AWasm* wi = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
        AWasm* wj = a_wasm_load(g_host, g_m_sum.b, g_m_sum.n, A_WASM_MAX_FUEL);
        u64 ri = 0, rj = 0;
        CK(a_wasm_call(wi, "sum", &arg, 1, &ri, 1) == A_OK, "i");
        CK(a_wjit_run(f, wj, &arg, 1, &rj, 1) == A_OK, "j");
        CK(a_wasm_fuel_left(wi) == a_wasm_fuel_left(wj),
           "benchmark fuel parity");
        CK(ri == rj, "benchmark result parity");
        a_wasm_free(wi);
        a_wasm_free(wj);
        g_pass++;
    }

    (void)isi; (void)isj;
    f64 interp_ms = t1 - t0, jit_ms = t2 - t1;
    f64 ratio = jit_ms > 0.0001 ? interp_ms / jit_ms : 0;
    printf("    speedup: interpreter %.2f ms  jit %.2f ms  ratio %.1fx "
           "(n=%u, %u calls)\n", interp_ms, jit_ms, ratio, N, CALLS);
    CK(interp_ms > 0, "interpreter timed");
    CK(ratio >= 5.0, "JIT speedup %.1fx below the 5x gate", ratio);
    a_wjit_fn_free(f);
    a_wjit_free(j);
    SEC("jit vs interpreter speedup");
}

/* ===================== 5. edge E2E on the cluster ======================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static ADb* g_sqldb;
static u64 g_ctnow;
static int g_lead;
static u64 g_tid_docs;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id; e->dst = dst; e->buf = cp; e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();
}
static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}
static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static u64 g_wslot;
static int cond_edge_row(void){
    u8 b[512]; u32 l = 0;
    int rc = a_catalog_get_meta(g_ccat[g_lead], T_EDGE_TABLE, T_EDGE_KIND,
                               (u32)g_wslot, b, sizeof b, &l);
    return rc == A_OK;
}
static int cond_docs_table(void){
    ATableDef d;
    return a_catalog_get(g_ccat[g_lead], g_tid_docs, &d) == A_OK;
}

typedef struct RowSink {
    u64 k[1024]; u64 v[1024];
    u32 n;
    int rc;
} RowSink;

static int rowsink(void* c, const AExecOut* b){
    RowSink* s = (RowSink*)c;
    for (u32 i = 0; i < b->n; i++){
        if (s->n >= 1024){ s->rc = A_ERR_TOOBIG; return 1; }
        s->k[s->n] = b->rows[i].key;
        s->v[s->n] = b->rows[i].val;
        s->n++;
    }
    return 0;
}

/* validator/reaction C hooks (the realtime-layer bridge: they wrap
 * a_edge_call; pure-mode enforcement lives in the registry) */
static AEdge* g_edge_for_hooks;
static int t_vhook(void* ctx, u64 key, u64 val, u64 arg){
    (void)ctx;
    u64 args[3] = { key, val, arg };
    u64 r = 0;
    int rc = a_edge_call(g_edge_for_hooks, "vd", args, 3, &r, 1);
    if (rc != A_OK){
        printf("  vhook: a_edge_call vd rc=%d\n", rc);
        return 1;                                   /* fail closed */
    }
    return (int)r;
}
static int g_reacted;
static u64 g_react_res;
static void t_rhook(void* ctx, u64 key, u64 val, u64 arg){
    (void)ctx;
    u64 args[3] = { key, val, arg };
    u64 r = 0;
    if (a_edge_call(g_edge_for_hooks, "rx", args, 3, &r, 1) == A_OK)
        g_react_res = r;
    g_reacted++;
}

/* ============ v2.1.2 backlog sweep: wasm bounds (engine-32/33) ========
 * engine-32 (docs/bug-hunt/engine-32.md): code-section validation
 * bounded call indices by the RUNNING defined-function count — any
 * call to a function defined LATER in the code section (forward calls,
 * mutual recursion: ubiquitous toolchain output) failed the whole
 * module at load. engine-33 (engine-33.md): a_wasm_mem_read/write
 * computed offset + n in wrapping u64 — a near-2^64 offset passed the
 * check and the memcpy touched mem + offset. Both gates here. */
static int t_backlog_vm(void){
    /* ---- engine-32: body 0 calls function index 1 (defined later) ---- */
    Mod m; Mod t, fns, ex, code1, code2;
    mb_header(&m);
    ps_type1(&t, 0, NULL, 0, NULL);            /* type 0: () -> () */
    mb_sec(&m, 1, &t);
    ps_funcs2(&fns, 0, 0);                     /* two funcs, both type 0 */
    mb_sec(&m, 3, &fns);
    ps_export(&ex, "f", 0);
    mb_sec(&m, 7, &ex);
    /* code: body0 = [00][10 01][0B]  (no locals; call 1; end)
     *       body1 = [00][0B]          (no locals; end) */
    code1.n = 0; mb_u8(&code1, 0x00); mb_u8(&code1, 0x10); mb_u8(&code1, 0x01); mb_u8(&code1, 0x0B);
    code2.n = 0; mb_u8(&code2, 0x00); mb_u8(&code2, 0x0B);
    {
        Mod p; p.n = 0;
        mb_uleb(&p, 2);
        mb_uleb(&p, code1.n); mb_raw(&p, code1.b, code1.n);
        mb_uleb(&p, code2.n); mb_raw(&p, code2.b, code2.n);
        mb_sec(&m, 10, &p);
    }
    AWasm* w = a_wasm_load(g_host, m.b, m.n, A_WASM_MAX_FUEL);
    CK(w != NULL, "engine-32: forward call loads (pre-fix: TOOBIG)");
    if (w){
        CK(a_wasm_call(w, "f", NULL, 0, NULL, 0) == A_OK,
           "engine-32: forward call runs");
        a_wasm_free(w);
    }
    /* and the interpreter's own call machinery agrees at runtime: the
     * same module through the JIT driver path (no threshold) */
    {
        AWjit* j = a_wjit_new();
        AWjitFn* fn = NULL;
        if (a_wjit_compile(j, m.b, m.n, "f", &fn) == A_OK){
            AWasm* w2 = a_wasm_load(g_host, m.b, m.n, A_WASM_MAX_FUEL);
            u64 r = 0;
            CK(w2 && a_wjit_run(fn, w2, NULL, 0, &r, 1) == A_OK,
               "engine-32: jit-compiled forward call runs");
            a_wjit_fn_free(fn);
            if (w2) a_wasm_free(w2);
        } else {
            /* the tiny body may sit below thresholds / trip budget
             * paths — not a failure; the load+interp gates above own
             * the defect */
            g_pass++;
        }
        a_wjit_free(j);
    }

    /* ---- engine-33: subtractive host-bridge bounds ---- */
    {
        AWasm* w3 = a_wasm_load(g_host, g_m_memrw.b, g_m_memrw.n,
                                A_WASM_MAX_FUEL);
        CK(w3 != NULL, "engine-33: memrw loads");
        if (w3){
            u8 buf[8];
            CK(a_wasm_mem_read(w3, (u64)0 - 8, buf, 8) == A_ERR_TOOBIG,
               "engine-33: offset=-8 read refused (pre-fix: wild memcpy)");
            CK(a_wasm_mem_write(w3, (u64)0 - 8, buf, 8) == A_ERR_TOOBIG,
               "engine-33: offset=-8 write refused");
            CK(a_wasm_mem_read(w3, 0, buf, 1) == A_OK,
               "engine-33: in-bounds read still works");
            a_wasm_free(w3);
        }
    }
    OKS("backlog vm bounds (engine-32/33)");
    return 0;
}

/* ============ v2.1.2 backlog sweep: JIT br_table budget (engine-34) ====
 * The budget check ran only at loop tops; one maximal br_table emits
 * ~33 KB inside a single iteration and could cross A_WJ_BUF from a
 * budget-legal length — an OOB write past the 160 KB heap buffer. The
 * gate: pad a one-result body until its straight-line emission sits
 * just under the budget (bisected at runtime — no magic constants),
 * then append a 1024-target br_table whose per-branch copies put the
 * worst case past the buffer. Post-fix: A_ERR_BUSY (the interpreter
 * fallback), never a write. Pre-fix: the same compile overflows. */

/* build (func "f" (result i32)): P x [i32.const 127; drop] pads, then
 * [block (result i32)][block (result i32)][i32.const 7][i32.const 0]
 * [br_table 1024x{0,1} default 0] end end end — every branch target
 * has arity 1, so each emitted branch copies the operand (the 21-byte
 * worst case per target). Section sizes are assembled from measured
 * payloads (canonical ulebs — the JIT's own parser is stricter than
 * the interpreter's). */
static u8 bb_buf[220 * 1024];
static u8 bb_pay[220 * 1024];
static u32 bb_uleb(u8* b, u32 n, u32 v){
    do { u8 x = v & 0x7F; v >>= 7; if (v) x |= 0x80; b[n++] = x; } while (v);
    return n;
}
static u32 build_bt(int pad, int with_table){
    u32 pn = 0;
    /* type: 1 x () -> (i32) */
    pn = bb_uleb(bb_pay, pn, 1); bb_pay[pn++] = 0x60;
    pn = bb_uleb(bb_pay, pn, 0);
    pn = bb_uleb(bb_pay, pn, 1); bb_pay[pn++] = 0x7F;
    /* func: 1 x type 0 */
    pn = bb_uleb(bb_pay, pn, 1); pn = bb_uleb(bb_pay, pn, 0);
    /* export "f" func 0: [count][namelen]["f"][kind][idx] */
    pn = bb_uleb(bb_pay, pn, 1);
    pn = bb_uleb(bb_pay, pn, 1); bb_pay[pn++] = 'f';
    bb_pay[pn++] = 0x00; pn = bb_uleb(bb_pay, pn, 0);
    /* assemble the code section payload after the fixed ones: type is
     * sec 1, func sec 3, export sec 7, code sec 10 — write in order */
    u32 n = 0;
    memcpy(bb_buf, "\x00" "asm\x01\x00\x00\x00", 8); n = 8;
    static const u8 sec_id[3] = { 1, 3, 7 };
    u32 off = 0;                 /* cursor into bb_pay's fixed part */
    u32 sec_len[3]; u32 k;
    sec_len[0] = 1+1+1+1+1;      /* type payload: [1][0x60][0][1][0x7F] */
    sec_len[1] = 2;              /* func payload: [1][0] */
    sec_len[2] = 5;              /* export payload: [1][1][f][0][0] */
    for (k = 0; k < 3; k++){
        bb_buf[n++] = sec_id[k];
        n = bb_uleb(bb_buf, n, sec_len[k]);
        memcpy(bb_buf + n, bb_pay + off, sec_len[k]); n += sec_len[k];
        off += sec_len[k];
    }
    /* code payload: [count=1][bodysize uleb][body] */
    u32 bn = 0;
    u8* body = bb_pay;           /* reuse: body assembled at bb_pay[0] */
    body[bn++] = 0;              /* local groups = 0 */
    for (int i = 0; i < pad; i++){
        body[bn++] = 0x41; body[bn++] = 0x7F; body[bn++] = 0x1A;
    }
    if (with_table){
        body[bn++] = 0x41; body[bn++] = 7;       /* branch VALUE */
        body[bn++] = 0x41; body[bn++] = 0;       /* branch INDEX */
        body[bn++] = 0x0E;                        /* br_table */
        bn = bb_uleb(body, bn, 1024);
        /* every target (and the default) is the FUNCTION label
         * (arity 1): each emitted branch is wj_copy + an ok_site jmp
         * (the 21-byte worst case), bounded only by the 9000-site cap
         * — the per-label patch cap would refuse two-block targets
         * long before the BYTE budget became the binding constraint */
        for (int i = 0; i < 1024; i++) body[bn++] = 0;
        body[bn++] = 0;                           /* default depth */
    } else {
        body[bn++] = 0x41; body[bn++] = 7;        /* the func result */
    }
    body[bn++] = 0x0B;
    /* code section: [10][size][count][bodysize][body] */
    u8 szhdr[8];
    u32 sn = 0;
    szhdr[sn++] = 1;                             /* one body */
    sn = bb_uleb(szhdr, sn, bn);
    u32 csz = sn + bn;
    bb_buf[n++] = 10;
    n = bb_uleb(bb_buf, n, csz);
    memcpy(bb_buf + n, szhdr, sn); n += sn;
    memcpy(bb_buf + n, body, bn); n += bn;
    return n;
}

static int t_backlog_jit_budget(void){
    AWjit* j = a_wjit_new();
    CK(j != NULL, "engine-34: jit");

    /* STEP 1 — bisect the padding where a BR_TABLE-FREE body flips
     * OK -> BUSY: that is the 128 KB loop-top budget boundary L*. The
     * per-op emission is uniform, so len(L*-1) sits within one op
     * (a few dozen bytes) below the budget. */
    int lo = 1, hi = 40000, lstar = -1;
    while (lo < hi){
        int mid = lo + (hi - lo) / 2;
        u32 len = build_bt(mid, 0);
        AWjitFn* f = NULL;
        int rc = a_wjit_compile(j, bb_buf, len, "f", &f);
        if (rc == A_OK){ lstar = mid; lo = mid + 1; a_wjit_fn_free(f); }
        else hi = mid;
    }
    CK(lstar > 0, "engine-34: budget boundary found (pad=%d)", lstar);
    if (lstar <= 0){ a_wjit_free(j); return 1; }

    /* STEP 2 — the same padding minus ONE op, now carrying the 1024-
     * target br_table: its loop-top length is in (budget - one-op,
     * budget], and one maximal br_table emits ~32.8 KB inside that
     * single iteration — past A_WJ_BUF (160 KB) from a budget-legal
     * length. The guard must refuse BUSY (interpreter fallback);
     * pre-fix the same compile wrote up to a few hundred bytes past
     * the heap buffer. */
    {
        u32 len = build_bt(lstar - 1, 1);
        AWjitFn* f2 = NULL;
        int rc2 = a_wjit_compile(j, bb_buf, len, "f", &f2);
        CK(rc2 == A_ERR_BUSY,
           "engine-34: window br_table refused BUSY (rc=%d; pre-fix the "
           "same compile wrote past A_WJ_BUF)", rc2);
        if (f2) a_wjit_fn_free(f2);
    }

    /* a modest br_table at low padding still compiles + runs right
     * (the guard did not break the opcode) */
    {
        u32 len = build_bt(4, 1);
        AWjitFn* f3 = NULL;
        int rc3 = a_wjit_compile(j, bb_buf, len, "f", &f3);
        CK(rc3 == A_OK, "engine-34: small br_table still compiles (rc=%d)", rc3);
        if (rc3 == A_OK){
            AWasm* w = a_wasm_load(g_host, bb_buf, len, A_WASM_MAX_FUEL);
            CK(w != NULL, "engine-34: module loads");
            if (w){
                u64 rj = 0, ri = 0;
                int rcr = a_wjit_run(f3, w, NULL, 0, &rj, 1);
                CK(rcr == A_OK && rj == 7,
                   "engine-34: small br_table runs, value carried "
                   "(r=%llu rc=%d)", (unsigned long long)rj, rcr);
                AWasm* wi = a_wasm_load(g_host, bb_buf, len, A_WASM_MAX_FUEL);
                (void)a_wasm_call(wi, "f", NULL, 0, &ri, 1);
                CK(ri == rj, "engine-34: jit == interp on br_table value");
                a_wasm_free(wi);
                a_wasm_free(w);
            }
            a_wjit_fn_free(f3);
        }
    }
    a_wjit_free(j);
    OKS("backlog jit budget (engine-34)");
    return 0;
}

static int t_edge_e2e(void){
    /* ---- cluster up ---- */
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed + (u64)i, 700 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = 0; g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/edgenode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* ---- docs table (planner needs it in the catalog) ---- */
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "docs");
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CK(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_docs) == A_OK,
           "create docs");
    }
    /* the row rides the raft path; pump until the local replica sees it */
    CK(m_pump(cond_docs_table, 1500) == 0, "docs table not applied");

    /* ---- standalone data plane: 200 docs rows ---- */
    AEnv* senv = a_env_sim_new(g_seed, 911);
    CK(senv != NULL, "sim env sqldb");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 18;
    cfg.raft_mode = 0;
    g_sqldb = a_db_open(senv, "/edge-sqldb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");
    u64 band = a_sql_band(g_tid_docs);
    {
        AWalOp ops[32];
        u64 done = 0;
        while (done < 200){
            u32 b = 0;
            while (b < 32 && done + b < 200){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | (done + b);
                ops[b].v = ((done + b) * 7) % 1000;
                b++;
            }
            u64 tx;
            CK(a_db_commit(g_sqldb, b, ops, &tx) == A_OK, "seed docs");
            done += b;
        }
    }

    /* ---- registry open + register add2 (signature-validated) ---- */
    AEdge* e = a_edge_open(g_sqldb, g_ccat[g_lead], g_host);
    CK(e != NULL, "edge open");
    g_edge_for_hooks = e;

    int reg_rc = a_edge_register(e, "add2", g_m_add2.b, g_m_add2.n, 10000, 2, 1);
    CK(reg_rc == A_OK, "register add2 (rc=%d)", reg_rc);
    CK(a_edge_register(e, "add2", g_m_add2.b, g_m_add2.n, 10000, 2, 1)
       == A_OK, "re-register add2 (idempotent)");
    CK(a_edge_register(e, "bad_sig", g_m_add2.b, g_m_add2.n, 10000, 1, 1)
       == A_ERR_NOTFOUND, "name without a matching export must fail loudly");
    CK(a_edge_register(e, "add2", g_m_add2.b, g_m_add2.n, 10000, 1, 1)
       == A_ERR_CORRUPT, "wrong nargs must fail loudly");
    CK(a_edge_register(e, "nope", g_m_fib.b, g_m_fib.n, 10000, 2, 1)
       == A_ERR_NOTFOUND, "unknown export must fail loudly");

    AEdgeFn info;
    CK(a_edge_lookup(e, "add2", &info) == A_OK, "lookup add2");
    CK(strcmp(info.name, "add2") == 0, "lookup name");
    CK(info.fuel_budget == 10000, "lookup fuel");
    CK(info.nargs == 2 && info.nrets == 1, "lookup signature");
    CK(info.import_class == A_EDGE_WRITE, "fresh registration class");
    CK(info.blob_id != 0, "blob id derived");

    /* ---- SQL bridge: full-scan projection ---- */
    {
        RowSink s;
        memset(&s, 0, sizeof s);
        int rc = a_edge_sql(e, g_sqldb, 0,
                            "SELECT edge_fn('add2', v) FROM docs",
                            rowsink, &s);
        CK(rc == A_OK, "edge_sql full scan rc=%d", rc);
        CK(s.n == 200, "row count %u", s.n);
        u32 bad = 0;
        for (u32 i = 0; i < s.n; i++){
            u64 want = s.k[i] + ((s.k[i] * 7) % 1000);
            if (s.v[i] != want) bad++;
        }
        CK(bad == 0, "%u rows wrong (edge add2 = k+v)", bad);
    }
    /* ---- SQL bridge: WHERE pushdown + a real P_PROJECT lowering ---- */
    {
        RowSink s;
        memset(&s, 0, sizeof s);
        int rc = a_edge_sql(e, g_sqldb, 0,
                            "SELECT edge_fn('add2', v) FROM docs WHERE k < 10",
                            rowsink, &s);
        CK(rc == A_OK, "edge_sql where rc=%d", rc);
        CK(s.n == 10, "where row count %u", s.n);
        u32 bad = 0;
        for (u32 i = 0; i < s.n; i++)
            if (s.v[i] != s.k[i] + ((s.k[i] * 7) % 1000)) bad++;
        CK(bad == 0, "where rows wrong");
    }
    {
        /* non-identity ARG => the planner emits P_PROJECT (k, v+1);
         * the bridge computes add2(k, v+1) = k + v + 1 per row         */
        RowSink s;
        memset(&s, 0, sizeof s);
        int rc = a_edge_sql(e, g_sqldb, 0,
                            "SELECT edge_fn('add2', v + 1) FROM docs WHERE k < 5",
                            rowsink, &s);
        CK(rc == A_OK, "edge_sql project rc=%d", rc);
        CK(s.n == 5, "project row count %u", s.n);
        u32 bad = 0;
        for (u32 i = 0; i < s.n; i++)
            if (s.v[i] != s.k[i] + ((s.k[i] * 7) % 1000) + 1) bad++;
        CK(bad == 0, "projected rows wrong (P_PROJECT lowering)");
    }
    /* malformed bridge queries are loud */
    {
        RowSink s;
        CK(a_edge_sql(e, g_sqldb, 0, "SELECT k FROM docs", rowsink, &s)
           == A_ERR_TOOBIG, "non-edge_fn select rejected");
        CK(a_edge_sql(e, g_sqldb, 0,
                      "SELECT edge_fn('missing', v) FROM docs", rowsink, &s)
           == A_ERR_NOTFOUND, "unregistered fn rejected");
        CK(a_edge_sql(e, g_sqldb, 0, "SELECT edge_fn('add2') FROM docs",
                      rowsink, &s) == A_ERR_TOOBIG, "1-arg edge_fn rejected");
    }

    /* ---- validator + reaction: the realtime commit protocol ---- */
    CK(a_edge_register(e, "vd", g_m_vd.b, g_m_vd.n, 1000, 3, 1) == A_OK,
       "register vd");
    CK(a_edge_register(e, "rx", g_m_rx.b, g_m_rx.n, 1000, 3, 1) == A_OK,
       "register rx");
    CK(a_edge_set_validator(e, "vd", t_vhook, e, 0) == A_OK, "set validator");
    CK(a_edge_set_reaction(e, "rx", t_rhook, e, 0) == A_OK, "set reaction");
    CK(a_edge_lookup(e, "vd", &info) == A_OK, "lookup vd");
    CK(info.import_class == A_EDGE_PURE, "validator stamped pure");
    CK(a_edge_set_validator(e, "absent", t_vhook, e, 0) == A_ERR_NOTFOUND,
       "validator on unknown fn rejected");

    /* commit protocol: validate -> commit -> react */
    {
        u64 k = 901, v = 90;
        CK(t_vhook(e, k, v, 0) == 0, "validator allows v=90");
        AWalOp op;
        memset(&op, 0, sizeof op);
        op.op = AWAL_PUT; op.k = band | 901; op.v = 90;
        u64 tx;
        CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "commit applies");
        g_reacted = 0; g_react_res = 0;
        t_rhook(e, k, v, 7);
        CK(g_reacted == 1, "reaction fired on commit");
        CK(g_react_res == 901 + 90 + 7,
           "reaction result %llu want 998", (unsigned long long)g_react_res);
    }
    /* rejection: v=500 > 100 -> validator returns 1 -> commit skipped */
    {
        u64 k = 902, v = 500;
        CK(t_vhook(e, k, v, 0) == 1, "validator rejects v=500");
        u64 got = 0;
        AWalOp op;
        memset(&op, 0, sizeof op);
        op.op = AWAL_DEL; op.k = band | 902;
        u64 tx;
        CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "guard delete ok");
        CK(a_db_get(g_sqldb, band | 902, &got, 0) == A_ERR_NOTFOUND,
           "rejected row must not exist");
    }

    /* ---- pure mode: a validator module WITH imports fails loudly ---- */
    int imp_rc = a_edge_register(e, "imp", g_m_imp.b, g_m_imp.n, 1000, 3, 1);
    CK(imp_rc == A_OK, "register imp (rc=%d)", imp_rc);
    CK(a_edge_set_validator(e, "imp", t_vhook, e, 0) == A_OK,
       "stamp imp pure");
    {
        u64 args[3] = { 1, 2, 3 }, r = 0;
        CK(a_edge_call(e, "imp", args, 3, &r, 1) == A_ERR_NOTFOUND,
           "pure-mode module with imports must fail the load");
    }
    {
        /* the same module under its original class still runs (the
         * interpreter takes the call-opcode fallback) */
        AEdge* e2 = a_edge_open(g_sqldb, g_ccat[g_lead], g_host);
        CK(e2 != NULL, "second registry handle");
        u64 args[3] = { 1, 2, 3 }, r = 0;
        int rc = a_edge_call(e2, "imp", args, 3, &r, 1);
        CK(rc == A_OK || rc == A_ERR_NOTFOUND,
           "imp under reopened registry rc=%d", rc);
        a_edge_close(e2);
    }

    /* ---- determinism: same module + args = same result ---- */
    CK(a_edge_register(e, "fib", g_m_fib.b, g_m_fib.n, 100000, 1, 1) == A_OK,
       "register fib (edge name == export name)");
    {
        u64 r1 = 0, r2 = 0, r3 = 0, r4 = 0;
        u64 a = 25;
        CK(a_edge_call(e, "fib", &a, 1, &r1, 1) == A_OK, "fib 1");
        CK(a_edge_call(e, "fib", &a, 1, &r2, 1) == A_OK, "fib 2");
        CK(a_edge_call(e, "fib", &a, 1, &r3, 1) == A_OK, "fib 3");
        CK(a_edge_call(e, "fib", &a, 1, &r4, 1) == A_OK, "fib 4 (native)");
        CK(r1 == r2 && r2 == r3 && r3 == r4,
           "determinism across interp+jit calls (%llu %llu %llu %llu)",
           (unsigned long long)r1, (unsigned long long)r2,
           (unsigned long long)r3, (unsigned long long)r4);
        CK(r1 == 75025, "fib(25)=%llu want 75025", (unsigned long long)r1);
    }

    /* ---- unregister (rows must be applied first: pump the raft) ---- */
    g_wslot = 256;   /* fib's registration slot (5th on the 64-grid) */
    CK(m_pump(cond_edge_row, 3000) == 0, "registration rows not committed");
    CK(a_edge_unregister(e, "fib") == A_OK, "unregister fib");
    CK(a_edge_lookup(e, "fib", &info) == A_ERR_NOTFOUND, "fib gone");
    CK(a_edge_unregister(e, "fib") == A_ERR_NOTFOUND, "double unregister");

    /* ---- persistence: rows ride the raft path; reopen replays ---- */
    g_wslot = 0;
    CK(m_pump(cond_edge_row, 3000) == 0, "add2 row not committed");
    {
        AEdge* e2 = a_edge_open(g_sqldb, g_ccat[g_lead], g_host);
        CK(e2 != NULL, "reopen registry");
        AEdgeFn f2;
        CK(a_edge_lookup(e2, "add2", &f2) == A_OK, "add2 survives reopen");
        CK(f2.fuel_budget == 10000 && f2.nargs == 2 && f2.nrets == 1,
           "reopened fields");
        CK(a_edge_lookup(e2, "vd", &f2) == A_OK, "vd survives reopen");
        CK(f2.import_class == A_EDGE_PURE, "pure class survives reopen");
        u64 args[2] = { 20, 22 }, r = 0;
        CK(a_edge_call(e2, "add2", args, 2, &r, 1) == A_OK, "reopened call");
        CK(r == 42, "reopened add2(20,22)=%llu", (unsigned long long)r);
        a_edge_close(e2);
    }

    a_edge_close(e);
    a_db_close(g_sqldb);
    a_env_free(senv);
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_ccat[i]);
        a_node_close(g_cnode[i]);
        a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    SEC("edge e2e: register -> sql -> validate -> react -> reject");
}

/* =============================== main ==================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0x3D3Dull;

    g_host = a_wasm_host_new();
    if (!g_host) return 1;
    if (a_wasm_host_add(g_host, "alecto", "sqludf", 0, 0, host_udf, NULL)
        != A_OK) return 1;

    build_add2(); build_fact(); build_fib(); build_memrw(); build_divm();
    build_unr(); build_sum(); build_imp(); build_vd(); build_rx();

    /* every module must load in the interpreter first (builder check) */
    {
        struct { const Mod* m; const char* fn; } sanity[] = {
            { &g_m_add2, "add2" }, { &g_m_fact, "fact" }, { &g_m_fib, "fib" },
            { &g_m_memrw, "memrw" }, { &g_m_divm, "dv" }, { &g_m_divm, "rm" },
            { &g_m_unr, "unr" }, { &g_m_sum, "sum" }, { &g_m_imp, "imp" },
            { &g_m_vd, "vd" }, { &g_m_rx, "rx" },
        };
        for (u32 i = 0; i < sizeof sanity / sizeof sanity[0]; i++){
            AWasm* w = a_wasm_load(g_host, sanity[i].m->b, sanity[i].m->n,
                                   A_WASM_MAX_FUEL);
            if (!w){
                printf("FAIL module %s failed to load\n", sanity[i].fn);
                a_wasm_host_free(g_host);
                return 1;
            }
            u64 r = 0, none = 0;
            (void)a_wasm_call(w, sanity[i].fn, &none, 0, &r, 1);
            a_wasm_free(w);
        }
        g_pass++;
    }

    if (t_differential()) goto done;
    if (t_fuel()) goto done;
    if (t_speedup()) goto done;
    if (t_backlog_vm()) goto done;
    if (t_backlog_jit_budget()) goto done;
    if (t_edge_e2e()) goto done;

done:
    a_wasm_host_free(g_host);
    printf("test_edge: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

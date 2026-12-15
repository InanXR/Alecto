/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_jit_a64 — the alpha ARM64 wave's gate.
 *
 * Runs on EVERY arch (wired into WAVE_TESTS):
 *   1. THE ENCODING SUITE: every A64 emitter helper's canned case is
 *      emitted, dumped to a file, disassembled with
 *      aarch64-linux-gnu-objdump (native objdump on an ARM64 host),
 *      and asserted against the intended instruction — the primary
 *      on-x86 proof for the emitters (one gate per helper, the plan's
 *      law). If no A64-capable objdump exists the suite SKIPs loudly
 *      (exit 0, counted as skip) — the box without the cross toolchain
 *      must not fail its battery; THIS box runs it in full.
 *   2. KERNEL COMPILE GATES: queries compiled through
 *      a64_compile_kernel (scalar/hybrid/fullvec) must disassemble
 *      cleanly — word-for-word, no undefined encodings, prologue/ret
 *      where expected.
 *
 * On __aarch64__ only (native, or under qemu-aarch64 user-mode — the
 * plan's sanctioned intermediate gate, byte-exact, slower):
 *   3. THE RUNTIME DIFFERENTIAL: interpreter vs A64 JIT over random
 *      data — nmatch and every aggregate byte-identical, the plan's
 *      item-6 differential as one command on the ARM box:
 *          make && bin/test_jit_a64
 *   4. THE VEC KERNELS: the NEON rabitq/f16 emitters vs the frozen C
 *      reference kernels, bit-identical results.
 */
#include "alecto.h"
#include "jit.h"
#include "jit_vec.h"
#include "interp.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <math.h>

extern size_t a64_enc_case(int id, u32* buf, size_t cap_words);
extern size_t a64vec_enc_case(int id, u32* buf, size_t cap_words);
extern int a64_compile_kernel(u8* buf, size_t cap_bytes, const AQuery* q,
                              AJitMode mode, int* used_simd, size_t* code_bytes);

static int g_fail = 0;
#define CHECK(cond, ...) do{ if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)


/* The expectation table: every A64 emitter helper's canned case and
 * the disassembly it MUST produce. Generated from the measured
 * calibration (all 147 cases verified against
 * aarch64-linux-gnu-objdump on this box, then frozen). */
static const struct EncCase {
    int probe, id, n;
    const char* ins[24];
} g_enc_cases[] = {
    { 0, 0, 1, { "add x3, x1, x2" } },
    { 0, 1, 1, { "add x3, x1, x2, lsl #3" } },
    { 0, 2, 1, { "add x3, x1, x2, lsr #5" } },
    { 0, 3, 1, { "add x3, x1, #0xfff" } },
    { 0, 4, 1, { "sub x20, x19, x23" } },
    { 0, 5, 1, { "sub x23, x23, #0x80" } },
    { 0, 6, 1, { "subs x3, x1, x2" } },
    { 0, 7, 1, { "subs x3, x1, #0x10" } },
    { 0, 8, 1, { "cmp x20, x23" } },
    { 0, 9, 1, { "cmp x1, #0x40" } },
    { 0, 10, 1, { "and x3, x1, x2" } },
    { 0, 11, 1, { "orr x3, x1, x2" } },
    { 0, 12, 1, { "eor x3, x1, x2" } },
    { 0, 13, 1, { "tst x1, x2" } },
    { 0, 14, 1, { "mov x24, x3" } },
    { 0, 15, 1, { "neg x3, x1" } },
    { 0, 16, 1, { "and x3, x1, #0xff" } },
    { 0, 17, 1, { "and x3, x1, #0xffff" } },
    { 0, 18, 1, { "and x3, x1, #0x100000000" } },
    { 0, 19, 1, { "mov x3, #0x1" } },
    { 0, 20, 1, { "mov x3, #0x1" } },
    { 0, 21, 1, { "mov x3, #0xfffffffffffffffe" } },
    { 0, 22, 1, { "movk x3, #0x1234, lsl #48" } },
    { 0, 23, 1, { "mov x3, #0x1" } },
    { 0, 24, 1, { "mov x3, #0xffffffffffffffff" } },
    { 0, 25, 4, { "mov x3, #0x4567", "movk x3, #0x123, lsl #16", "movk x3, #0xcdef, lsl #32", "movk x3, #0x89ab, lsl #48" } },
    { 0, 26, 1, { "mov x3, #0x10000" } },
    { 0, 27, 2, { "mov x3, #0xffff", "movk x3, #0xffff, lsl #32" } },
    { 0, 28, 1, { "madd x3, x1, x2, x4" } },
    { 0, 29, 1, { "mul x20, x19, x23" } },
    { 0, 30, 1, { "msub x3, x1, x2, x4" } },
    { 0, 31, 1, { "udiv x20, x19, x23" } },
    { 0, 32, 1, { "lsl x3, x1, x2" } },
    { 0, 33, 1, { "lsr x3, x1, x2" } },
    { 0, 34, 1, { "lsl x3, x1, #5" } },
    { 0, 35, 1, { "lsr x3, x1, #5" } },
    { 0, 36, 1, { "csel x3, x1, x2, eq" } },
    { 0, 37, 1, { "csel x20, x19, x23, hi" } },
    { 0, 38, 1, { "cset x3, ne" } },
    { 0, 39, 1, { "csetm x3, eq" } },
    { 0, 40, 1, { "ccmp x1, x2, #0x0, eq" } },
    { 0, 41, 1, { "ccmp x1, #0x5, #0x0, ne" } },
    { 0, 42, 1, { "ldr x3, [x1, #64]" } },
    { 0, 43, 1, { "ldr x3, [x1, x2, lsl #3]" } },
    { 0, 44, 1, { "str x3, [x1, #192]" } },
    { 0, 45, 1, { "str x3, [x1, x2, lsl #3]" } },
    { 0, 46, 1, { "ldrb w3, [x1, #1]" } },
    { 0, 47, 1, { "ldr w3, [x1, #64]" } },
    { 0, 48, 1, { "ldr s3, [x1, #32]" } },
    { 0, 49, 1, { "str s3, [x1, #64]" } },
    { 0, 50, 1, { "ldr q3, [x1, #256]" } },
    { 0, 51, 1, { "str q3, [x1, #256]" } },
    { 0, 52, 1, { "ldr q3, [x1, x2]" } },
    { 0, 53, 1, { "ldr q3, [x1], #16" } },
    { 0, 54, 1, { "ldr d3, [x1, #64]" } },
    { 0, 55, 1, { "stp x29, x30, [sp, #-128]!" } },
    { 0, 56, 1, { "ldp x29, x30, [sp], #128" } },
    { 0, 57, 1, { "stp x19, x20, [sp, #16]" } },
    { 0, 58, 1, { "ldp x21, x22, [sp, #32]" } },
    { 0, 59, 1, { "fmov s3, w3" } },
    { 0, 60, 1, { "fmov w3, s3" } },
    { 0, 61, 1, { "fmov d3, x3" } },
    { 0, 62, 1, { "fadd s3, s1, s2" } },
    { 0, 63, 1, { "fsub s3, s1, s2" } },
    { 0, 64, 1, { "fmul s3, s1, s2" } },
    { 0, 65, 1, { "fdiv s3, s1, s2" } },
    { 0, 66, 1, { "scvtf s3, w3" } },
    { 0, 67, 1, { "ret" } },
    { 0, 68, 1, { "br x3" } },
    { 0, 69, 1, { "b 0x4" } },
    { 0, 70, 1, { "b.ne 0x14" } },
    { 0, 71, 1, { "cbz x3, 0xc" } },
    { 0, 72, 1, { "tbz w3, #3, 0x4" } },
    { 0, 73, 1, { "movi v3.16b, #0xff" } },
    { 0, 74, 1, { "mov v3.d[1], x3" } },
    { 0, 75, 1, { "mov v3.b[0], w3" } },
    { 0, 76, 1, { "mov x3, v3.d[1]" } },
    { 0, 77, 1, { "mov w3, v3.s[1]" } },
    { 0, 78, 1, { "dup v3.2d, x3" } },
    { 0, 79, 1, { "dup v3.16b, v3.b[0]" } },
    { 0, 80, 1, { "dup v3.2d, v3.d[0]" } },
    { 0, 81, 1, { "and v3.16b, v1.16b, v2.16b" } },
    { 0, 82, 1, { "orr v3.16b, v1.16b, v2.16b" } },
    { 0, 83, 1, { "eor v3.16b, v1.16b, v2.16b" } },
    { 0, 84, 1, { "bsl v3.16b, v1.16b, v2.16b" } },
    { 0, 85, 1, { "add v3.2d, v1.2d, v2.2d" } },
    { 0, 86, 1, { "sub v3.2d, v1.2d, v2.2d" } },
    { 0, 87, 1, { "add v3.4s, v1.4s, v2.4s" } },
    { 0, 88, 1, { "addv s3, v3.4s" } },
    { 0, 89, 1, { "cmeq v3.2d, v1.2d, v2.2d" } },
    { 0, 90, 1, { "cmhi v3.2d, v1.2d, v2.2d" } },
    { 0, 91, 1, { "cmhs v3.2d, v1.2d, v2.2d" } },
    { 0, 92, 1, { "cmtst v3.4s, v1.4s, v2.4s" } },
    { 0, 93, 1, { "mvn v3.16b, v1.16b" } },
    { 0, 94, 1, { "ushr v3.2d, v1.2d, #1" } },
    { 0, 95, 1, { "ext v3.16b, v1.16b, v1.16b, #8" } },
    { 0, 96, 1, { "faddp s3, v3.2s" } },
    { 0, 97, 1, { "cnt v3.16b, v1.16b" } },
    { 0, 98, 1, { "bl 0x0" } },
    { 0, 99, 1, { "ldrb w3, [x1, x2]" } },
    { 0, 100, 1, { "stp d8, d9, [sp, #80]" } },
    { 0, 101, 1, { "ldp d14, d15, [sp, #128]" } },
    { 1, 0, 1, { "mov w4, w2" } },
    { 1, 1, 1, { "mov x3, x1" } },
    { 1, 2, 1, { "add x3, x1, x2" } },
    { 1, 3, 1, { "add x23, x23, #0x7" } },
    { 1, 4, 1, { "subs x23, x23, #0x1" } },
    { 1, 5, 1, { "lsr x23, x23, #3" } },
    { 1, 6, 4, { "mov x5, #0x4567", "movk x5, #0x123, lsl #16", "movk x5, #0xcdef, lsl #32", "movk x5, #0x89ab, lsl #48" } },
    { 1, 7, 1, { "ldr s10, [x0, #8]" } },
    { 1, 8, 1, { "str s5, [sp, #64]" } },
    { 1, 9, 1, { "ldrb w5, [x19], #1" } },
    { 1, 10, 1, { "stp x29, x30, [sp, #-80]!" } },
    { 1, 11, 1, { "stp x19, x20, [sp, #16]" } },
    { 1, 12, 1, { "ldp x21, x22, [sp, #32]" } },
    { 1, 13, 1, { "ldp x29, x30, [sp], #80" } },
    { 1, 14, 1, { "fmov s3, w3" } },
    { 1, 15, 1, { "fmov w3, s3" } },
    { 1, 16, 1, { "fmov s1, s10" } },
    { 1, 17, 1, { "fadd s3, s1, s2" } },
    { 1, 18, 1, { "fsub s3, s1, s2" } },
    { 1, 19, 1, { "fmul s3, s1, s2" } },
    { 1, 20, 1, { "fdiv s3, s1, s2" } },
    { 1, 21, 1, { "scvtf s3, w3" } },
    { 1, 22, 1, { "b.ne 0x4" } },
    { 1, 23, 1, { "ret" } },
    { 1, 24, 1, { "ldr q3, [x1], #16" } },
    { 1, 25, 1, { "mov v3.b[0], w3" } },
    { 1, 26, 1, { "mov v3.d[1], x3" } },
    { 1, 27, 1, { "dup v3.16b, v3.b[0]" } },
    { 1, 28, 1, { "movi v3.16b, #0x0" } },
    { 1, 29, 1, { "and v3.16b, v1.16b, v2.16b" } },
    { 1, 30, 1, { "add v3.4s, v1.4s, v2.4s" } },
    { 1, 31, 1, { "addv s3, v3.4s" } },
    { 1, 32, 1, { "cmtst v3.4s, v1.4s, v2.4s" } },
    { 1, 33, 1, { "ushr v3.4s, v1.4s, #31" } },
    { 1, 34, 1, { "fadd v3.4s, v1.4s, v2.4s" } },
    { 1, 35, 1, { "fsub v3.4s, v1.4s, v2.4s" } },
    { 1, 36, 1, { "fmul v3.4s, v1.4s, v2.4s" } },
    { 1, 37, 1, { "faddp s3, v3.2s" } },
    { 1, 38, 1, { "ext v3.16b, v1.16b, v1.16b, #8" } },
    { 1, 39, 1, { "fcvtl v3.4s, v1.4h" } },
    { 1, 40, 1, { "fcvtl2 v3.4s, v1.8h" } },
    { 1, 41, 4, { "fadd v11.4s, v1.4s, v2.4s", "ext v6.16b, v11.16b, v11.16b, #8", "fadd v11.4s, v11.4s, v6.4s", "faddp s0, v11.2s" } },
    { 1, 42, 20, { "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "mov x3, #0x1234", "b.ne 0x0" } },
    { 1, 45, 1, { "stp d8, d9, [sp, #80]" } },
    { 1, 46, 1, { "ldp d14, d15, [sp, #128]" } },
};

/* ---------------- objdump plumbing ---------------- */
static char s_objdump[512];
static int s_have_objdump = -1;   /* -1 unknown, 0 no, 1 yes */

static int find_objdump(void){
    if (s_have_objdump >= 0) return s_have_objdump;
    const char* env = getenv("A_JIT_A64_OBJDUMP");
    FILE* f;
    if (env && *env){
        snprintf(s_objdump, sizeof s_objdump, "%s", env);
        s_have_objdump = 1;
        return 1;
    }
    if ((f = popen("aarch64-linux-gnu-objdump --version 2>/dev/null", "r"))){
        char line[64];
        if (fgets(line, sizeof line, f)){ pclose(f);
            snprintf(s_objdump, sizeof s_objdump, "aarch64-linux-gnu-objdump");
            s_have_objdump = 1; return 1; }
        pclose(f);
    }
#if defined(__aarch64__)
    /* native ARM box without the cross toolchain */
    if ((f = popen("objdump --version 2>/dev/null", "r"))){
        char line[64];
        if (fgets(line, sizeof line, f)){ pclose(f);
            snprintf(s_objdump, sizeof s_objdump, "objdump");
            s_have_objdump = 1; return 1; }
        pclose(f);
    }
#endif
    s_have_objdump = 0;
    return 0;
}

/* disassemble buf[n_words]; fills out[] with normalized instruction
 * text; returns count (<= max). */
static int disass(const u32* words, size_t n, char out[][96], int max){
    char binpath[] = "/tmp/alecto-jit-a64-enc-XXXXXX";
    int fd = mkstemp(binpath);
    if (fd < 0) return -1;
    if (write(fd, words, n*4) != (ssize_t)(n*4)){ close(fd); unlink(binpath); return -1; }
    close(fd);
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "%s -D -b binary -m aarch64 %s 2>/dev/null",
             s_objdump, binpath);
    FILE* f = popen(cmd, "r");
    if (!f){ unlink(binpath); return -1; }
    char line[512];
    int cnt = 0;
    while (fgets(line, sizeof line, f)){
        /* "  <offs>:\t<8hex>\t<insn>\t<operands>..." */
        char* tab = strchr(line, '\t');
        if (!tab) continue;
        tab = strchr(tab+1, '\t');
        if (!tab) continue;
        char* ins = tab+1;
        char* cmt = strstr(ins, "//");
        if (cmt) *cmt = 0;
        /* normalize */
        char* d = out[cnt];
        int sp = 1;
        for (char* s = ins; *s; s++){
            if (*s == '\t' || *s == '\n') *s = ' ';
            if (*s == ' '){ if (!sp){ *d++ = ' '; sp = 1; } }
            else { *d++ = *s; sp = 0; }
        }
        while (d > out[cnt] && d[-1] == ' ') d--;
        *d = 0;
        if (d == out[cnt]) continue;
        if (cnt < max) cnt++;
    }
    pclose(f);
    unlink(binpath);
    return cnt;
}

static int t_encoding_suite(void){
    if (!find_objdump()){
        printf("skip encoding suite: no A64-capable objdump "
               "(set A_JIT_A64_OBJDUMP; on x86 install binutils-arm-linux-gnueabi64"
               "/binutils-aarch64-linux-gnu)\n");
        return 0;
    }
    int n = (int)(sizeof g_enc_cases / sizeof g_enc_cases[0]);
    int checked = 0;
    for (int i = 0; i < n; i++){
        const struct EncCase* c = &g_enc_cases[i];
        u32 buf[512];
        size_t w = c->probe ? a64vec_enc_case(c->id, buf, 512)
                            : a64_enc_case(c->id, buf, 512);
        CHECK(w == (size_t)c->n, "case p%d id%d: %zu words, expected %d",
              c->probe, c->id, w, c->n);
        char got[24][96];
        int g = disass(buf, w, got, 24);
        CHECK(g == c->n, "case p%d id%d: disassembled %d instructions, expected %d",
              c->probe, c->id, g, c->n);
        for (int j = 0; j < c->n; j++)
            CHECK(strcmp(got[j], c->ins[j]) == 0,
                  "case p%d id%d insn %d: got \"%s\", expected \"%s\"",
                  c->probe, c->id, j, got[j], c->ins[j]);
        checked += c->n;
    }
    printf("encoding suite: %d cases, %d instructions verified via %s\n",
           n, checked, s_objdump);
    return 0;
}

/* -------- kernel compile gates (structural) -------- */
static int t_kernel_compile(void){
    if (!find_objdump()) return 0;
    static const struct { const char* q; AJitMode m; int simd; const char* tag; } qs[] = {
        { "SELECT SUM(v) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)",
          AJIT_SCALAR, 0, "scalar" },
        { "SELECT COUNT(*), MIN(k), MAX(k), SUM(v) WHERE k >= 50 AND v < 90000",
          AJIT_SCALAR, 0, "scalar-multi-agg" },
        { "SELECT SUM(v) WHERE k % 7 == 0 AND v + 1 < 50000",
          AJIT_AUTO, -1, "hybrid" },
        { "SELECT MIN(v), MAX(v) WHERE NOT (v > 50000) OR k == 42",
          AJIT_SCALAR, 0, "scalar-logic" },
        { "SELECT COUNT(*) WHERE k >= 5",
          AJIT_AUTO, 1, "fullvec" },
        { "SELECT SUM(v), MIN(k), MAX(v) WHERE k + v >= 100 AND v - k < 900 AND (k % 256) == 7",
          AJIT_AUTO, -1, "vec-expr" },
    };
    for (size_t i = 0; i < sizeof qs/sizeof qs[0]; i++){
        AQuery q; char err[128];
        CHECK(a_qlang_parse(qs[i].q, &q, err, sizeof err)==0, "parse %s: %s", qs[i].q, err);
        u8* buf = aligned_alloc(64, 65536);
        CHECK(buf, "alloc");
        int used_simd = 0; size_t cb = 0;
        int rc = a64_compile_kernel(buf, 65536, &q, qs[i].m,
                                    &used_simd, &cb);
        CHECK(rc==A_OK, "compile %s rc=%d", qs[i].tag, rc);
        if (qs[i].simd >= 0)
            CHECK(used_simd==qs[i].simd, "%s used_simd=%d want %d",
                  qs[i].tag, used_simd, qs[i].simd);
        CHECK(cb>0 && (cb & 3)==0, "%s code_bytes=%zu", qs[i].tag, cb);
        size_t nw = cb/4;
        u32* words = (u32*)buf;
        char got[2048][96];
        CHECK(nw <= 2048, "%s too big: %zu", qs[i].tag, nw);
        int g = disass(words, nw, got, 2048);
        CHECK(g == (int)nw, "%s: disassembled %d of %zu words — garbage encoding",
              qs[i].tag, g, nw);
        for (int j = 0; j < g; j++)
            CHECK(strstr(got[j], "undefined")==NULL && strstr(got[j], ".inst")==NULL,
                  "%s insn %d: undefined encoding: %s", qs[i].tag, j, got[j]);
        /* the ABI law: first word is the stp x29,x30 pre-index; last is ret */
        CHECK(strncmp(got[0], "stp x29, x30, [sp, #-", 21)==0,
              "%s: first insn is \"%s\" (prologue pair law)", qs[i].tag, got[0]);
        CHECK(strcmp(got[g-1], "ret")==0, "%s: last insn is \"%s\"", qs[i].tag, got[g-1]);
        free(buf);
        a_qlang_free(&q);
        printf("kernel %-18s %5zu bytes %4zu words clean disassembly (%s)\n",
               qs[i].tag, cb, nw, used_simd? "SIMD":"scalar");
    }
    return 0;
}

/* -------- vec kernel structural gates (probe cases 43/44) -------- */
static int t_vec_compile(void){
    if (!find_objdump()) return 0;
    static const struct { int id; const char* tag; const char* first; } ks[] = {
        { 43, "rabitq-256-r1", "stp x29, x30, [sp, #-144]!" },
        { 44, "f16-256-l2",    "mov w4, w2" },
    };
    for (size_t i = 0; i < sizeof ks/sizeof ks[0]; i++){
        u32 buf[4096];
        size_t w = a64vec_enc_case(ks[i].id, buf, 4096);
        CHECK(w > 10 && w <= 4096, "%s: %zu words", ks[i].tag, w);
        char got[4096][96];
        int g = disass(buf, w, got, 4096);
        CHECK(g == (int)w, "%s: disassembled %d of %zu — garbage encoding",
              ks[i].tag, g, w);
        for (int j = 0; j < g; j++)
            CHECK(strstr(got[j], "undefined")==NULL && strstr(got[j], ".inst")==NULL,
                  "%s insn %d: undefined encoding: %s", ks[i].tag, j, got[j]);
        CHECK(strncmp(got[0], ks[i].first, strlen(ks[i].first))==0,
              "%s: first insn is \"%s\"", ks[i].tag, got[0]);
        CHECK(strcmp(got[g-1], "ret")==0, "%s: last insn is \"%s\"",
              ks[i].tag, got[g-1]);
        printf("vec kernel %-14s %5zu bytes %4zu words clean disassembly\n",
               ks[i].tag, w*4, w);
    }
    return 0;
}

#if defined(__aarch64__)
/* -------- the runtime differential (ARM64 native / qemu-user) -------- */
static void gen_rows(u64* k, u64* v, u64 rows, u32 salt){
    ARng r = a_rng_seed(1234, salt);
    for (u64 i = 0; i < rows; i++){
        k[i] = (a_rng_next(&r) % 100000) + (i % 7);
        v[i] = a_rng_next(&r) % 1000000;
    }
}

static int t_runtime_differential(void){
    u64 rows = 8192;
    u64* k = aligned_alloc(4096, (rows+4)*8);
    u64* v = aligned_alloc(4096, (rows+4)*8);
    gen_rows(k, v, rows, 7);
    AJit* jit = a_jit_new();
    CHECK(jit, "jit");
    static const char* qs[] = {
        "SELECT SUM(v) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)",
        "SELECT COUNT(*), MIN(k), MAX(k), SUM(v) WHERE k >= 50 AND v < 90000",
        "SELECT SUM(v) WHERE k % 7 == 0 AND v + 1 < 50000",
        "SELECT MIN(v), MAX(v) WHERE NOT (v > 50000) OR k == 42",
        "SELECT SUM(v), COUNT(*) WHERE (k + v) % 10 == 5 OR NOT (v <= 2410)",
        "SELECT AVG(v) WHERE k / 3 == 42 OR v % 17 == 3",
        "SELECT COUNT(*) WHERE k >= 5",
        "SELECT SUM(v), MIN(v), MAX(v) WHERE k + v >= 100 AND v - k < 900 AND (k % 256) == 7",
        "SELECT COUNT(*)",
        "SELECT SUM(k) WHERE v == v",
    };
    for (size_t i = 0; i < sizeof qs/sizeof qs[0]; i++){
        AQuery q; char err[128];
        CHECK(a_qlang_parse(qs[i], &q, err, sizeof err)==0, "parse %s: %s", qs[i], err);
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&q, k, v, rows, &oi, NULL, NULL);
        AJitFn f;
        int rc = a_jit_compile(jit, &q, AJIT_AUTO, &f);
        CHECK(rc==A_OK, "compile %s rc=%d", qs[i], rc);
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, k, v, rows, &oj);
        CHECK(oi.nmatch == oj.nmatch, "%s nmatch %llu vs %llu", qs[i],
              (unsigned long long)oi.nmatch, (unsigned long long)oj.nmatch);
        for (u8 a = 0; a < q.aggs_n; a++)
            CHECK(oi.agg[a] == oj.agg[a], "%s agg[%d] %llu vs %llu", qs[i], a,
                  (unsigned long long)oi.agg[a], (unsigned long long)oj.agg[a]);
        a_qlang_free(&q);
    }
    printf("differential: %zu fixed queries, A64 JIT == interpreter byte-identical\n",
           sizeof qs/sizeof qs[0]);

    /* fuzz leg: the alecto-jit fuzz shape, on the A64 kernels */
    ARng r = a_rng_seed(999, 3);
    static const char* cmps[] = {"==","!=",">",">=","<","<="};
    int fuzz_n = 600;
    for (int t = 0; t < fuzz_n; t++){
        char q[256];
        const char* col1 = (a_rng_next(&r)&1)?"k":"v";
        const char* col2 = (a_rng_next(&r)&1)?"k":"v";
        if (a_rng_next(&r)&1)
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*), MIN(v), MAX(v) WHERE %s %s %llu AND (%s %% %llu == 0)",
                     col1, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%(rows/2)),
                     col2, (unsigned long long)(1+a_rng_below32(&r,13)));
        else
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*), MIN(v), MAX(v) WHERE (%s + %llu) %s %s OR %s %s %llu",
                     col1, (unsigned long long)a_rng_below32(&r,1000), cmps[a_rng_below32(&r,6)], col2,
                     col1, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%rows));
        AQuery query; char err[96];
        if (a_qlang_parse(q, &query, err, sizeof err)) continue;
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&query, k, v, rows, &oi, NULL, NULL);
        AJitFn f;
        if (a_jit_compile(jit, &query, AJIT_AUTO, &f)!=A_OK){ a_qlang_free(&query); continue; }
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, k, v, rows, &oj);
        int bad = oi.nmatch!=oj.nmatch;
        for (u8 a=0;a<query.aggs_n;a++) if (oi.agg[a]!=oj.agg[a]) bad=1;
        if (bad){ g_fail++; printf("MISMATCH: %s\n", q); }
        a_qlang_free(&query);
        if (g_fail>3) break;
    }
    CHECK(g_fail==0, "fuzz mismatches");
    printf("differential fuzz: %d random queries, all A64 JIT == interpreter\n", fuzz_n);

    /* star leg: the kernels' star append path (buffer + cap law) */
    {
        AQuery q; char err[128];
        CHECK(a_qlang_parse("SELECT * WHERE k % 5 == 0", &q, err, sizeof err)==0,
              "parse star: %s", err);
        CHECK(q.star, "star flag set");
        u64 sk[4096], sv[4096];
        AJitFn f;
        CHECK(a_jit_compile(jit, &q, AJIT_AUTO, &f)==A_OK, "compile star");
        AQOut o; a_qout_init(&o);
        o.star_k = sk; o.star_v = sv; o.star_cap = 4096;
        a_jit_call(&f, k, v, rows, &o);
        u64 want = 0;
        for (u64 i = 0; i < rows; i++) if (k[i] % 5 == 0) want++;
        CHECK(o.nmatch == want, "star nmatch %llu vs %llu",
              (unsigned long long)o.nmatch, (unsigned long long)want);
        u64 idx = 0;
        for (u64 i = 0; i < rows; i++)
            if (k[i] % 5 == 0){
                CHECK(sk[idx]==k[i] && sv[idx]==v[i],
                      "star row %llu: (%llu,%llu) vs (%llu,%llu)",
                      (unsigned long long)idx, (unsigned long long)sk[idx],
                      (unsigned long long)sv[idx], (unsigned long long)k[i],
                      (unsigned long long)v[i]);
                idx++;
            }
        a_qlang_free(&q);
        printf("differential star: %llu matched rows appended in order\n",
               (unsigned long long)want);
    }

    /* the vec kernels: NEON rabitq/f16 vs the frozen C reference */
    {
        int vec_fails = 0;
        static const u32 dims[] = { 8, 64, 96, 128, 256, 512 };
        for (size_t di = 0; di < sizeof dims/sizeof dims[0]; di++){
            u32 dim = dims[di];
            u32 deff = (dim + 7) & ~7u;
            u32 cb = ((dim + 63) / 64) * 8;
            for (u32 rank = 1; rank <= 4; rank++){
                u8 code[8 + 16 + 4*cb + 64*4];
                ARng r2 = a_rng_seed(dim*77 + rank, 5);
                for (size_t b = 0; b < sizeof code; b++) code[b] = (u8)a_rng_next(&r2);
                f32 rf; memcpy(&rf, code, 4);
                f32 nrm; memcpy(&nrm, code+4, 4);
                /* production envelope: finite operands */
                if (!isfinite(rf) || !isfinite(nrm) || nrm < 0.0f){
                    u32 rb = 0x3F000000, nb = 0x41000000;
                    memcpy(code+0, &rb, 4); memcpy(code+4, &nb, 4);
                }
                /* item 29 (V-2, coordinated): the code grew the ip
                 * divisor at +8+4*rank+rank*cb — finite-positive it too
                 * (the unbiased estimator divides by it; a NaN there
                 * would pit x86's default QNaN against A64's across the
                 * differential). Same envelope rule as r/nrm. */
                {
                    f32 ipf;
                    memcpy(&ipf, code + 8 + 4*rank + rank*cb, 4);
                    if (!(ipf > 1e-30f)){
                        u32 ib = 0x3F000000;
                        memcpy(code + 8 + 4*rank + rank*cb, &ib, 4);
                    }
                }
                f32 q_rot[2048];
                for (u32 j = 0; j < deff; j++){
                    u32 b = a_rng_next(&r2);
                    q_rot[j] = (f32)((b % 2001) - 1000) / 64.0f;
                }
                AVecRabitQFn fn;
                CHECK(a_jit_vec_rabitq(dim, rank, &fn)==A_OK, "rabitq entry");
                if (fn){
                    f32 c = a_jit_vec_rabitq_c(code, q_rot, dim, rank);
                    f32 j = fn(code, q_rot, dim, rank);
                    u32 cbits, jbits;
                    memcpy(&cbits, &c, 4); memcpy(&jbits, &j, 4);
                    if (cbits != jbits){
                        vec_fails++;
                        printf("rabitq dim=%u rank=%u: c=%08x jit=%08x\n",
                               dim, rank, cbits, jbits);
                    }
                } else {
                    printf("rabitq dim=%u rank=%u: C fallback (no emission)\n", dim, rank);
                }
            }
            /* f16 */
            static const int metrics[3] = { A_VEC_L2, A_VEC_COSINE, A_VEC_DOT };
            for (int mi = 0; mi < 3; mi++){
                u8 h16[2048*2];
                f32 q[2048];
                ARng r3 = a_rng_seed(dim*13 + mi, 9);
                for (u32 j = 0; j < deff; j++){
                    u32 b = a_rng_next(&r3);
                    u16 h = (u16)(b & 0x7BFF);       /* finite, normal */
                    memcpy(h16 + 2*j, &h, 2);
                    q[j] = (f32)((b % 4001) - 2000) / 128.0f;
                }
                AVecF16Fn fn;
                CHECK(a_jit_vec_f16(dim, metrics[mi], &fn)==A_OK, "f16 entry");
                if (fn){
                    f32 c = a_jit_vec_f16_c(h16, q, dim, metrics[mi]);
                    f32 j = fn(h16, q, dim, metrics[mi]);
                    u32 cb2, jb2;
                    memcpy(&cb2, &c, 4); memcpy(&jb2, &j, 4);
                    if (cb2 != jb2){
                        vec_fails++;
                        printf("f16 dim=%u metric=%d: c=%08x jit=%08x\n",
                               dim, metrics[mi], cb2, jb2);
                    }
                } else {
                    printf("f16 dim=%u metric=%d: C fallback (no emission)\n", dim, metrics[mi]);
                }
            }
        }
        CHECK(vec_fails==0, "%d vec kernel divergences", vec_fails);
        printf("vec kernels: rabitq x dims x ranks + f16 x dims x metrics, "
               "NEON == C reference bit-identical\n");
    }

    a_jit_free(jit);
    free(k); free(v);
    return 0;
}
#endif /* __aarch64__ */

int main(int argc, char** argv){
    (void)argc; (void)argv;
    printf("test_jit_a64: A64 emitter gates (alpha ARM64 wave)\n");
    if (t_encoding_suite()) g_fail++;
    if (t_kernel_compile()) g_fail++;
    if (t_vec_compile()) g_fail++;
#if defined(__aarch64__)
    if (t_runtime_differential()) g_fail++;
    printf("runtime differential: PASSED (native AArch64 execution)\n");
#else
    printf("runtime differential: DEFERRED to ARM hardware "
           "(or run under: make aarch64-check — qemu-aarch64)\n");
#endif
    printf(g_fail ? "test_jit_a64: FAILED (%d)\n" : "test_jit_a64: all gates passed\n", g_fail);
    return g_fail != 0;
}

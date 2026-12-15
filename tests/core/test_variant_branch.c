/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_variant_branch.c — standalone unit battery for src/storage/variant.c
 * (binary VARIANT + shredding) and src/storage/branch.c (MVCC branching).
 *
 * Pattern copied from tests/selftest.c: sim-env db, CHECK-macro asserts,
 * deterministic RNG (seed via argv[1], default fixed). Never touches the
 * chaos simulator or benchmarks.
 *
 * Scope notes: branch data writes are process-local in Wave 1 (raw tree
 * versions, not WAL records — see branch.c), so no crash/reopen round-trip
 * is asserted; instead every branch read is checked against the reference
 * model this test maintains. Do not run a_db_checkpoint / a_db_gc while
 * branches are live (v1 resolves the db head as the snap-list front,
 * which is a branch head once a branch has written — ORCHESTRATOR note in
 * branch.c).
 */
#include "alecto.h"
#include "variant.h"
#include "branch.h"
#include "db.h"
#include "btree.h"
#include "pool.h"
#include "blob.h"      /* A_BLOB_BAND (alpha-storage-14's guard gates) */
#include "catalog.h"   /* A_CAT_BAND */
#include "env.h"
#include "sim.h"
#include "rng.h"

/* ---------------- framework ---------------- */

static int g_fail;
#define CHECK(cond, ...) do{ if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); return 0; }while(0)

static void* test_alloc(void* ctx, size_t n){ (void)ctx; return malloc(n); }

/* one-shot encode; returns rc, fills a malloc'd buffer the caller frees */
static int enc1(const char* json, u8** out, u32* olen){
    AVarArena* ar = a_var_arena_new(test_alloc, NULL);
    if (!ar) return A_ERR_NOMEM;
    u8* buf = NULL;              /* fresh buffer per call: the out/cap_io
                                   * pair is caller-owned across calls */
    u32 cap = 0;
    int rc = a_variant_from_json(json, (u32)strlen(json), &buf, &cap, olen, ar);
    a_var_arena_free(ar);
    if (rc){ free(buf); buf = NULL; }
    *out = buf;
    return rc;
}

/* classify a scalar document via root navigation */
static int classify(const char* json, AVarType* t, u64* iv, double* dv){
    u8* out = NULL; u32 olen = 0;
    int rc = enc1(json, &out, &olen);
    if (rc) return rc;
    rc = a_variant_get(out, olen, "", t, iv, dv, NULL, NULL);
    free(out);
    return rc;
}

static void hexdump(const char* tag, const u8* b, u32 n){
    printf("%s (%u bytes):", tag, n);
    for (u32 i=0;i<n;i++) printf("%02x", b[i]);
    printf("\n");
}

static int hex2bin(const char* hex, u8* out, u32 cap){
    u32 n = (u32)strlen(hex);
    if (n & 1) return -1;
    n /= 2;
    if (n > cap) return -1;
    for (u32 i=0;i<n;i++){
        int hi, lo;
        char c = hex[2*i];
        if (c>='0'&&c<='9') hi=c-'0'; else if (c>='a'&&c<='f') hi=c-'a'+10;
        else if (c>='A'&&c<='F') hi=c-'A'+10; else return -1;
        c = hex[2*i+1];
        if (c>='0'&&c<='9') lo=c-'0'; else if (c>='a'&&c<='f') lo=c-'a'+10;
        else if (c>='A'&&c<='F') lo=c-'A'+10; else return -1;
        out[i] = (u8)((hi<<4)|lo);
    }
    return (int)n;
}

/* ================= 1. JSON parser: accept/reject ================= */

static int t_parser(void){
    static const char* accept[] = {
        "{\"a\":1}", "{\"a\":-0}", "[1,2,[\"x\"]]", "{\"n\":null,\"t\":true,\"f\":false}",
        "{\"s\":\"a\\\"A\"}", "{\"u\":\"\\u00e9\"}", " {\"a\" : 1} ",
        "1", "-0", "1e3", "0.5", "-1.5e-2", "9007199254740992", "-9007199254740992",
        "\"\\ud83d\\ude00\"", "\"\"", "{}", "[]",
    };
    for (size_t i=0;i<sizeof accept/sizeof accept[i];i++){
        u8* out = NULL; u32 olen = 0;
        int rc = enc1(accept[i], &out, &olen);
        CHECK(rc == A_OK, "accept[%zu] %s -> rc=%d", i, accept[i], rc);
        free(out);
    }
    static const char* reject[] = {
        "", "{", "{\"a\":1,}", "{\"a\" 1}", "{a:1}", "{'a':1}",
        "{\"a\":1}{\"b\":2}", "{\"a\":1}x", "[1,2,]", "[01]", "1.", ".5",
        "+1", "1e", "NaN", "Infinity", "-", "\"\\q\"", "\"\\u12\"",
        "\"\\ud800\"", "\"\\udc00\"", "{\"a\":1,\"a\":2}", "{\"a\":}",
        "[,1]", "1e999", "tru", "\"\xc3(\"", "{\"a\001\":1}",
        "{\"s\":\"unterminated",
    };
    for (size_t i=0;i<sizeof reject/sizeof reject[i];i++){
        u8* out = NULL; u32 olen = 0;
        int rc = enc1(reject[i], &out, &olen);
        CHECK(rc != A_OK, "reject[%zu] %s unexpectedly accepted (rc=%d)", i, reject[i], rc);
    }
    /* depth cap: 63 nested arrays parse; 64 rejected with TOOBIG */
    char deep[160];
    for (int d=63; d<=64; d++){
        memset(deep, '[', (size_t)d);
        deep[d] = '1';
        for (int q=0;q<d;q++) deep[d+1+q] = ']';
        deep[2*d+1] = 0;
        u8* out = NULL; u32 olen = 0;
        int rc = enc1(deep, &out, &olen);
        if (d == 63) CHECK(rc == A_OK, "depth 63 must parse, rc=%d", rc);
        else        CHECK(rc == A_ERR_TOOBIG, "depth 64 must be TOOBIG, rc=%d", rc);
        free(out);
    }
    /* number token cap: 5000 digits */
    {
        char* big = (char*)malloc(5001);
        CHECK(big, "oom");
        memset(big, '1', 5000);
        big[5000] = 0;
        u8* out = NULL; u32 olen = 0;
        CHECK(enc1(big, &out, &olen) == A_ERR_TOOBIG, "5000-digit number must be TOOBIG");
        free(big);
        free(out);
    }
    /* size cap: a 1.5 MB string cannot fit any variant */
    {
        u32 n = 1500000;
        char* big = (char*)malloc((size_t)n + 16);
        CHECK(big, "oom");
        memcpy(big, "{\"s\":\"", 6);
        memset(big+6, 'a', n);
        memcpy(big+6+n, "\"}", 2);
        big[8+n] = 0;
        u8* out = NULL; u32 olen = 0;
        CHECK(enc1(big, &out, &olen) == A_ERR_TOOBIG, "1.5MB string must be TOOBIG");
        free(big);
        free(out);
    }
    /* dictionary cap: 70000 distinct names > 65535 */
    {
        u32 n = 70000;
        size_t cap = (size_t)n * 12 + 8;
        char* big = (char*)malloc(cap);
        CHECK(big, "oom");
        char* p = big;
        *p++ = '{';
        for (u32 i=0;i<n;i++) p += snprintf(p, 16, "\"f%ux\":1,", i);
        p[-1] = '}';   /* trailing comma -> close */
        *p = 0;
        u8* out = NULL; u32 olen = 0;
        int rc = enc1(big, &out, &olen);
        CHECK(rc == A_ERR_TOOBIG, "70000 distinct names must be TOOBIG, rc=%d", rc);
        free(big);
        free(out);
    }
    OK("parser accept/reject + caps");
}

/* ================= 1b. number classification edges ================= */

static int t_numbers(void){
    AVarType t; u64 iv; double dv;
    CHECK(classify("1", &t, &iv, &dv) == A_OK && t == AVAR_I64 && iv == 1, "1 -> I64");
    CHECK(classify("-0", &t, &iv, &dv) == A_OK && t == AVAR_I64 && iv == 0, "-0 -> I64 0");
    CHECK(classify("1e3", &t, &iv, &dv) == A_OK && t == AVAR_F64 && dv == 1000.0, "1e3 -> F64");
    CHECK(classify("0.5", &t, &iv, &dv) == A_OK && t == AVAR_F64 && dv == 0.5, "0.5 -> F64");
    CHECK(classify("9007199254740993", &t, &iv, &dv) == A_OK && t == AVAR_F64,
          "2^53+1 -> F64 (got t=%d)", (int)t);
    CHECK(dv == 9007199254740992.0, "2^53+1 rounds to 2^53 in f64");
    CHECK(classify("9007199254740992", &t, &iv, &dv) == A_OK && t == AVAR_I64 &&
          iv == 9007199254740992ull, "2^53 -> I64 boundary");
    CHECK(classify("-9007199254740993", &t, &iv, &dv) == A_OK && t == AVAR_F64, "-2^53-1 -> F64");
    CHECK(classify("9223372036854775807", &t, &iv, &dv) == A_OK && t == AVAR_F64,
          "i64 max -> F64 (interchange bound)");
    CHECK(classify("1E+2", &t, &iv, &dv) == A_OK && t == AVAR_F64 && dv == 100.0, "1E+2 -> F64");
    CHECK(classify("true", &t, &iv, &dv) == A_OK && t == AVAR_BOOL && iv == 1, "true");
    CHECK(classify("false", &t, &iv, &dv) == A_OK && t == AVAR_BOOL && iv == 0, "false");
    CHECK(classify("null", &t, &iv, &dv) == A_OK && t == AVAR_NULL, "null");
    {
        const u8* s = NULL; u32 sl = 0;
        u8* out = NULL; u32 olen = 0;
        CHECK(enc1("\"xyz\"", &out, &olen) == A_OK, "str doc");
        CHECK(a_variant_get(out, olen, "", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_STR &&
              sl == 3 && memcmp(s, "xyz", 3) == 0, "string root");
        free(out);
    }
    OK("number classification edges");
}

/* ================= 2. encode -> navigate roundtrips ================= */

static const char* NAV_DOC =
    "{\"nullf\":null,\"boolf\":true,\"i64f\":-42,\"f64f\":3.5,"
    "\"strf\":\"h\xc3\xa9llo\",\"objf\":{\"x\":1,\"y\":{\"z\":\"deep\"}},"
    "\"arrf\":[10,{\"in\":2},\"s\",false]}";

static int t_navigate(void){
    u8* out = NULL; u32 olen = 0;
    CHECK(enc1(NAV_DOC, &out, &olen) == A_OK, "nav doc encodes");
    AVarType t; u64 iv; double dv; const u8* s = NULL; u32 sl = 0;

    CHECK(a_variant_get(out, olen, "nullf", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_NULL, "nullf");
    CHECK(a_variant_get(out, olen, "boolf", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_BOOL && iv == 1, "boolf");
    CHECK(a_variant_get(out, olen, "i64f", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_I64 &&
          (i64)iv == -42, "i64f");
    CHECK(a_variant_get(out, olen, "f64f", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_F64 && dv == 3.5, "f64f");
    CHECK(a_variant_get(out, olen, "strf", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_STR &&
          sl == 6 && memcmp(s, "h\xc3\xa9llo", 6) == 0, "strf utf8");
    CHECK(a_variant_get(out, olen, "objf.x", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_I64 && iv == 1, "objf.x");
    CHECK(a_variant_get(out, olen, "objf.y.z", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_STR &&
          sl == 4 && memcmp(s, "deep", 4) == 0, "objf.y.z");
    CHECK(a_variant_get(out, olen, "arrf[0]", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_I64 && iv == 10, "arrf[0]");
    CHECK(a_variant_get(out, olen, "arrf[1].in", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_I64 && iv == 2, "arrf[1].in");
    CHECK(a_variant_get(out, olen, "arrf[2]", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_STR &&
          sl == 1 && s[0] == 's', "arrf[2]");
    CHECK(a_variant_get(out, olen, "arrf[3]", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_BOOL && iv == 0, "arrf[3]");
    CHECK(a_variant_get(out, olen, "objf", &t, &iv, &dv, &s, &sl) == A_OK && t == AVAR_OBJ, "objf type only");

    CHECK(a_variant_get(out, olen, "nope", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "missing field");
    CHECK(a_variant_get(out, olen, "objf.nope", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "missing nested");
    CHECK(a_variant_get(out, olen, "arrf[4]", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "index OOB");
    CHECK(a_variant_get(out, olen, "arrf.x", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "name on array");
    CHECK(a_variant_get(out, olen, "i64f.x", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "path through scalar");
    CHECK(a_variant_get(out, olen, "arrf[1", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "unclosed index");
    CHECK(a_variant_get(out, olen, ".boolf", &t, &iv, &dv, &s, &sl) == A_ERR_NOTFOUND, "leading dot");
    CHECK(a_variant_get(NULL, 0, "a", &t, &iv, &dv, &s, &sl) == A_ERR_CORRUPT, "null variant");
    free(out);
    OK("navigate roundtrips");
}

/* hoisted fields callback (C17: no nested functions) */
typedef struct FCtx2 { char names[8][32]; AVarType types[8]; u32 lens[8]; int n; int cap_hit; } FCtx2;
static int fields_cb(void* ctx, const char* name, u32 nlen, AVarType ty, const u8* raw, u32 raw_len){
    (void)raw; (void)raw_len;
    FCtx2* f = (FCtx2*)ctx;
    if (f->n < 8){
        u32 n = nlen < 31 ? nlen : 31;
        memcpy(f->names[f->n], name, n);
        f->names[f->n][n] = 0;
        f->lens[f->n] = nlen;
        f->types[f->n] = ty;
    } else f->cap_hit = 1;
    f->n++;
    return 0;
}

static int t_fields(void){
    u8* out = NULL; u32 olen = 0;
    CHECK(enc1(NAV_DOC, &out, &olen) == A_OK, "nav doc encodes");
    FCtx2 fc; memset(&fc, 0, sizeof fc);
    CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_OK, "fields iterates");
    CHECK(fc.n == 7 && !fc.cap_hit, "7 top-level fields (got %d)", fc.n);
    static const char* sorted[] = { "arrf","boolf","f64f","i64f","nullf","objf","strf" };
    static const AVarType tys[] = { AVAR_ARR, AVAR_BOOL, AVAR_F64, AVAR_I64, AVAR_NULL, AVAR_OBJ, AVAR_STR };
    for (int i=0;i<7;i++){
        CHECK(strcmp(fc.names[i], sorted[i]) == 0, "field %d order: %s vs %s", i, fc.names[i], sorted[i]);
        CHECK(fc.types[i] == tys[i], "field %s type %d", sorted[i], (int)fc.types[i]);
        CHECK(fc.lens[i] == strlen(sorted[i]), "field %s len", sorted[i]);
    }
    CHECK(a_variant_fields(out, olen, NULL, NULL) == A_ERR_CORRUPT, "null cb rejected");
    free(out);
    /* non-object root refuses */
    u8* sdoc = NULL; u32 slen = 0;
    CHECK(enc1("[1]", &sdoc, &slen) == A_OK, "array doc");
    CHECK(a_variant_fields(sdoc, slen, fields_cb, &fc) == A_ERR_CORRUPT, "array root refused");
    free(sdoc);
    OK("field iteration");
}

/* ============ v2.1.2 backlog sweep: corrupt-blob navigation =============
 * engine-09/10 (docs/bug-hunt/engine-{09,10}.md): every field below is
 * a stable-storage bitflip away — the navigators must refuse corrupt
 * metadata loudly (CORRUPT/NOTFOUND), never read out of bounds. Each
 * probe is run twice: get (binary-search path) and fields (walk path). */
static int t_backlog_bounds(void){
    u8* out = NULL; u32 olen = 0;
    CHECK(enc1("{\"alpha\":1,\"beta\":2}", &out, &olen) == A_OK, "bb doc encodes");
    u32 meta = a_get_le16(out + 2);
    u8* vals = out + 4 + meta;
    FCtx2 fc; memset(&fc, 0, sizeof fc);
    AVarType t; u64 iv;
    const char* s; u32 sl;

    /* happy path first: the doc navigates and iterates cleanly */
    CHECK(a_variant_get(out, olen, "alpha", &t, &iv, NULL, NULL, NULL) == A_OK
          && t == AVAR_I64 && iv == 1, "bb happy get");
    CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_OK && fc.n == 2,
          "bb happy fields");
    CHECK(strcmp(fc.names[0], "alpha") == 0 && strcmp(fc.names[1], "beta") == 0,
          "bb happy field order");

    /* ---- engine-10: n_names past the section (the 16-GiB pointer) ---- */
    a_put_le32(out + 4, 0xFFFFFFF0u);
    CHECK(a_variant_get(out, olen, "alpha", &t, &iv, NULL, NULL, NULL)
          == A_ERR_NOTFOUND, "engine-10: huge n_names refused (get)");
    memset(&fc, 0, sizeof fc);
    CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_ERR_CORRUPT,
          "engine-10: huge n_names refused (fields)");
    a_put_le32(out + 4, 2);                       /* restore */

    /* ---- engine-10: a name offset pointing outside the meta area ---- */
    a_put_le32(out + 8, 0x7FFFFFF0u);
    CHECK(a_variant_get(out, olen, "alpha", &t, &iv, NULL, NULL, NULL)
          == A_ERR_NOTFOUND, "engine-10: wild name offset refused (get)");
    memset(&fc, 0, sizeof fc);
    CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_ERR_CORRUPT,
          "engine-10: wild name offset refused (fields)");
    a_put_le32(out + 8, 0);                       /* restore: name 0 */

    /* ---- engine-10: a name length running past the meta end ---- */
    {
        u32 nn = a_get_le32(out + 4);
        u32 off1 = a_get_le32(out + 12);            /* offsets[1] */
        u8* nm1 = out + 4 + 4 + 4ull*nn + off1;     /* name 1's [u16 len] */
        a_put_le16(nm1, 0xFFF0);
        CHECK(a_variant_get(out, olen, "beta", &t, &iv, NULL, NULL, NULL)
              == A_ERR_NOTFOUND, "engine-10: oversize name len refused (get)");
        memset(&fc, 0, sizeof fc);
        CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_ERR_CORRUPT,
              "engine-10: oversize name len refused (fields)");
    }

    /* ---- engine-09: the value-side fo + fl wrap. fo near u32 max with
     * a small fl used to wrap the u32 sum below vsz and the callback
     * received vals + fo (a pointer ~4 GiB out) with A_OK; the u64 sum
     * refuses CORRUPT now. Rebuild clean, corrupt one directory entry. */
    free(out); out = NULL; olen = 0;
    CHECK(enc1("{\"alpha\":1,\"beta\":2}", &out, &olen) == A_OK, "bb doc 2");
    meta = a_get_le16(out + 2);
    vals = out + 4 + meta;
    /* field 0's directory entry: [u16 id][u8 tag][u32 fo][u32 fl] at
     * vals+5 — set fo = 0xFFFFFFF0, leave fl small */
    a_put_le32(vals + 5 + 3, 0xFFFFFFF0u);
    memset(&fc, 0, sizeof fc);
    int rc9 = a_variant_fields(out, olen, fields_cb, &fc);
    CHECK(rc9 == A_ERR_CORRUPT,
          "engine-09: wrapped fo+fl refused CORRUPT (rc=%d, cb fired %d times)",
          rc9, fc.n);

    /* clean again: everything still green after the guards */
    free(out); out = NULL; olen = 0;
    CHECK(enc1("{\"alpha\":1,\"beta\":2}", &out, &olen) == A_OK, "bb doc 3");
    CHECK(a_variant_get(out, olen, "beta", &t, &iv, NULL, NULL, NULL) == A_OK
          && iv == 2, "bb clean get after guards");
    memset(&fc, 0, sizeof fc);
    CHECK(a_variant_fields(out, olen, fields_cb, &fc) == A_OK && fc.n == 2,
          "bb clean fields after guards");
    (void)s; (void)sl;
    free(out);
    OK("backlog bounds (engine-09/10)");
}

/* ================= 3. golden bytes ================= */

static int t_golden(void){
    /* {"a":1,"b":[true,null],"c":"x"} — layout per variant.c's header doc:
     * names sorted ("a","b","c" -> ids 0,1,2); metadata offsets are
     * relative to the entries area; directory lens are SUBTREE sizes. */
    static const char* GOLDEN =
        "01001900"
        "03000000" "00000000" "03000000" "06000000"
        "010061" "010062" "010063"
        "0600000300"
        "000002" "26000000" "09000000"
        "010007" "2F000000" "18000000"
        "020004" "47000000" "06000000"
        "02" "0100000000000000"
        "07" "02000000"
        "44000000" "02000000"
        "46000000" "01000000"
        "0101"
        "00"
        "04" "01000000" "78";
    u8 want[256];
    int n = hex2bin(GOLDEN, want, sizeof want);
    CHECK(n > 0, "golden hex malformed");
    u8* out = NULL; u32 olen = 0;
    CHECK(enc1("{\"a\":1,\"b\":[true,null],\"c\":\"x\"}", &out, &olen) == A_OK, "golden doc encodes");
    if (olen != (u32)n || memcmp(out, want, (u32)n) != 0){
        printf("GOLDEN MISMATCH\n");
        hexdump("  expected", want, (u32)n);
        hexdump("  actual  ", out, olen);
        free(out);
        g_fail++;
        return 1;
    }
    free(out);

    /* scalar root: "true" -> header + empty metadata (n_names=0) + BOOL */
    CHECK(enc1("true", &out, &olen) == A_OK, "true encodes");
    u8 want2[16];
    n = hex2bin("01000400000000000101", want2, sizeof want2);
    CHECK(n == 10 && olen == 10 && memcmp(out, want2, 10) == 0, "true golden (%u bytes)", olen);
    free(out);
    OK("golden bytes");
}

/* ================= 4. shredding ================= */

static int t_shred(void){
    AVarArena* ar = a_var_arena_new(test_alloc, NULL);
    CHECK(ar, "arena");
    AVarStats st;
    a_varstats_init(&st);

    /* 50 docs: "a" always i64, "b" in 40%, "c" always present but
     * type-unstable (17 i64 vs 33 f64 -> dominant 66% < 80%) */
    for (int i=0;i<50;i++){
        char doc[96];
        if (i % 5 < 2)
            snprintf(doc, sizeof doc, "{\"a\":%d,\"b\":%d,%s}", i, i,
                     (i % 3 == 0) ? "\"c\":7" : "\"c\":2.5");
        else
            snprintf(doc, sizeof doc, "{\"a\":%d,%s}", i,
                     (i % 3 == 0) ? "\"c\":7" : "\"c\":2.5");
        CHECK(a_varstats_observe_json(&st, ar, doc, (u32)strlen(doc)) == A_OK, "observe %d", i);
    }
    CHECK(st.n_docs == 50, "n_docs %u", st.n_docs);

    int ia = -1, ib = -1, ic = -1;
    for (u32 f=0; f<st.n_fields; f++){
        if (!strcmp(st.fields[f].name, "a")) ia = (int)f;
        if (!strcmp(st.fields[f].name, "b")) ib = (int)f;
        if (!strcmp(st.fields[f].name, "c")) ic = (int)f;
    }
    CHECK(ia >= 0 && ib >= 0 && ic >= 0, "fields tracked");
    AVarType dom;
    CHECK(a_varstats_shred_field(&st, (u32)ia, 0.5, 0.8, &dom) == 1 && dom == AVAR_I64,
          "a shreds (freq 1.0, stability 1.0)");
    CHECK(a_varstats_shred_field(&st, (u32)ib, 0.5, 0.8, &dom) == 0,
          "b does not shred (freq 0.4 < 0.5)");
    CHECK(a_varstats_shred_field(&st, (u32)ic, 0.5, 0.8, &dom) == 0,
          "c does not shred (stability 0.66 < 0.8)");
    CHECK(a_varstats_shred_field(&st, st.n_fields, 0.5, 0.8, &dom) == 0, "oob idx -> 0");
    CHECK(a_varstats_shred_field(&st, (u32)ib, 0.3, 0.8, &dom) == 1, "b shreds at min 0.3");
    CHECK(a_varstats_observe_json(&st, ar, "[1]", 3) == A_ERR_CORRUPT, "array doc rejected");

    /* eviction determinism: 33 distinct one-shot fields; the 33rd evicts
     * the lowest-count slot; ties -> lowest slot index (X01) */
    AVarStats ev;
    a_varstats_init(&ev);
    for (int i=1;i<=33;i++){
        char doc[32];
        snprintf(doc, sizeof doc, "{\"X%02d\":1}", i);
        CHECK(a_varstats_observe_json(&ev, ar, doc, (u32)strlen(doc)) == A_OK, "ev observe %d", i);
    }
    CHECK(ev.n_fields == 32, "eviction keeps 32 slots");
    CHECK(strcmp(ev.fields[0].name, "X33") == 0, "slot 0 replaced by X33 (got %s)", ev.fields[0].name);
    CHECK(strcmp(ev.fields[1].name, "X02") == 0, "X02 survived");
    int saw_x01 = 0;
    for (u32 f=0; f<ev.n_fields; f++)
        if (!strcmp(ev.fields[f].name, "X01")) saw_x01 = 1;
    CHECK(!saw_x01, "X01 evicted");

    /* shred output */
    AVarShredded sh;
    memset(&sh, 0, sizeof sh);
    int rc;
    {
        const char* d1 = "{\"a\":7,\"b\":1,\"c\":7}";
        rc = a_variant_shred(&st, ar, d1, (u32)strlen(d1), &sh);
        CHECK(rc == A_OK, "shred rc=%d", rc);
    }
    CHECK(sh.n_cols == 1 && sh.col_types[0] == AVAR_I64, "only 'a' shreds (n_cols=%u)", sh.n_cols);
    CHECK(sh.col_present_bits == 1 && sh.col_vals[0] == 7, "column populated");
    {
        u8* ref = NULL; u32 rlen = 0;
        CHECK(enc1("{\"a\":7,\"b\":1,\"c\":7}", &ref, &rlen) == A_OK, "ref encode");
        CHECK(sh.tail_len == rlen && memcmp(sh.tail, ref, rlen) == 0, "tail = full variant");
        AVarType t; u64 iv; double dv;
        CHECK(a_variant_get(sh.tail, sh.tail_len, "b", &t, &iv, &dv, NULL, NULL) == A_OK &&
              t == AVAR_I64 && iv == 1, "tail serves unshredded path");
        free(ref);
    }
    a_varshredded_free(&sh);

    {
        const char* d2 = "{\"b\":1}";
        rc = a_variant_shred(&st, ar, d2, (u32)strlen(d2), &sh);
        CHECK(rc == A_OK, "shred absent-field doc");
    }
    CHECK(sh.n_cols == 1 && sh.col_present_bits == 0, "present bit clear when absent");
    {
        u8* ref = NULL; u32 rlen = 0;
        CHECK(enc1("{\"b\":1}", &ref, &rlen) == A_OK, "ref encode 2");
        CHECK(sh.tail_len == rlen && memcmp(sh.tail, ref, rlen) == 0, "tail fallback intact");
        free(ref);
    }
    a_varshredded_free(&sh);

    /* present but type-drifted field: bit clear, tail serves */
    {
        const char* d3 = "{\"a\":\"sv\",\"b\":2}";
        rc = a_variant_shred(&st, ar, d3, (u32)strlen(d3), &sh);
        CHECK(rc == A_OK, "shred type-drift doc");
    }
    CHECK(sh.col_present_bits == 0, "type drift clears the bit");
    {
        AVarType t; const u8* sv = NULL; u32 sl = 0;
        CHECK(a_variant_get(sh.tail, sh.tail_len, "a", &t, NULL, NULL, &sv, &sl) == A_OK &&
              t == AVAR_STR && sl == 2 && memcmp(sv, "sv", 2) == 0, "tail serves drifted type");
    }
    a_varshredded_free(&sh);

    a_var_arena_free(ar);
    OK("shredding stats + decisions + output");
}

/* ================= 5. branching ================= */

typedef struct BEnv { AEnv* e; ADb* db; } BEnv;

static int btest_open(BEnv* be, u64 seed, u64 stream, const char* dir){
    be->e = a_env_sim_new(seed, stream);
    if (!be->e) return A_ERR_NOMEM;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u<<20;
    cfg.ckpt_wal_bytes = 1ull<<40;
    cfg.raft_mode = 0;
    be->db = a_db_open(be->e, dir, &cfg);
    if (!be->db) return A_ERR_NOMEM;
    return a_branch_init_mainline(be->db);
}

static void btest_close(BEnv* be){
    a_db_close(be->db);
    a_env_free(be->e);
}

/* hoisted list callback */
typedef struct LCtx { int n, saw_exp, saw_ml; } LCtx;
static int list_cb(void* ctx, const ABranchInfo* info){
    LCtx* l = (LCtx*)ctx;
    if (!strcmp(info->name, "exp")) l->saw_exp++;
    if (info->id == A_BRANCH_MAINLINE) l->saw_ml++;
    l->n++;
    return 0;
}

static int t_branch_basic(void){
    BEnv be;
    CHECK(btest_open(&be, 101, 20, "/b0") == A_OK, "open+init");
    CHECK(a_branch_init_mainline(be.db) == A_OK, "init idempotent");
    CHECK(a_branch_init_mainline(be.db) == A_OK, "init idempotent (again)");

    /* mainline descriptor lane 0 is durable (asof=0 is safe here: no
     * band snaps exist yet) and holds id=0/parent=0 in its first lane */
    {
        u64 v = 0xfeed;
        CHECK(a_db_get(be.db, A_BRANCH_BAND, &v, 0) == A_OK, "mainline lane row exists");
        CHECK(v == 0, "mainline lane 0 payload (id=0,parent=0)");
    }

    /* mainline writes through the branch API + one direct commit */
    CHECK(a_branch_put(be.db, 0, 1, 10) == A_OK, "ml put 1");
    CHECK(a_branch_put(be.db, 0, 2, 20) == A_OK, "ml put 2");
    CHECK(a_branch_put(be.db, 0, 3, 30) == A_OK, "ml put 3");
    {
        AWalOp op = {0};
        op.op = AWAL_PUT; op.k = 4; op.v = 40;
        u64 tx;
        CHECK(a_db_commit(be.db, 1, &op, &tx) == A_OK, "direct commit");
        u64 v = 0;
        CHECK(a_branch_get(be.db, 0, 4, &v) == A_OK && v == 40, "branch get sees direct commit");
    }

    ABranchInfo bi;
    memset(&bi, 0, sizeof bi);
    CHECK(a_branch_create(be.db, "exp", A_BRANCH_MAINLINE, 0, &bi) == A_OK, "create exp");
    u64 exp_id = bi.id;
    CHECK(exp_id >= 1 && exp_id < A_BRANCH_MAX, "exp id in range");
    CHECK(bi.parent_id == A_BRANCH_MAINLINE && strcmp(bi.name, "exp") == 0, "exp info");
    CHECK(a_branch_lookup(be.db, "exp", &bi) == A_OK && bi.id == exp_id, "lookup exp");

    CHECK(a_branch_create(be.db, "exp", 0, 0, NULL) == A_ERR_BUSY, "dup name refused");
    CHECK(a_branch_create(be.db, "orphan", 99, 0, NULL) == A_ERR_NOTFOUND, "unknown parent");
    CHECK(a_branch_lookup(be.db, "nope", &bi) == A_ERR_NOTFOUND, "lookup miss");
    CHECK(a_branch_create(be.db, "", 0, 0, NULL) == A_ERR_CORRUPT, "empty name refused");

    /* diverge */
    CHECK(a_branch_put(be.db, 0, 10, 100) == A_OK, "ml put 10");
    CHECK(a_branch_del(be.db, 0, 1) == A_OK, "ml del 1");
    CHECK(a_branch_put(be.db, exp_id, 20, 200) == A_OK, "exp put 20");
    CHECK(a_branch_del(be.db, exp_id, 2) == A_OK, "exp del 2");

    /* isolation both ways */
    u64 v = 0;
    CHECK(a_branch_get(be.db, 0, 1, &v) == A_ERR_NOTFOUND, "ml lost k1");
    CHECK(a_branch_get(be.db, exp_id, 1, &v) == A_OK && v == 10, "exp kept k1 (fork isolation)");
    CHECK(a_branch_get(be.db, 0, 2, &v) == A_OK && v == 20, "ml kept k2");
    CHECK(a_branch_get(be.db, exp_id, 2, &v) == A_ERR_NOTFOUND, "exp lost k2");
    CHECK(a_branch_get(be.db, 0, 10, &v) == A_OK && v == 100, "ml has 10");
    CHECK(a_branch_get(be.db, exp_id, 10, &v) == A_ERR_NOTFOUND, "exp lacks 10");
    CHECK(a_branch_get(be.db, exp_id, 20, &v) == A_OK && v == 200, "exp has 20");
    CHECK(a_branch_get(be.db, 0, 20, &v) == A_ERR_NOTFOUND, "ml lacks 20");

    /* head snapshot sanity: band tx, valid root/depth */
    u64 root = 0, tx = 0; u32 depth = 0;
    CHECK(a_branch_snap(be.db, exp_id, &root, &depth, &tx) == A_OK, "branch snap");
    CHECK(tx >= ((0x80ull|exp_id) << 56), "head tx in the branch band (%#llx)",
          (unsigned long long)tx);
    CHECK(root != 0 && depth >= 1, "root/depth sane");
    u64 mroot = 0, mtx = 0; u32 mdepth = 0;
    CHECK(a_branch_snap(be.db, 0, &mroot, &mdepth, &mtx) == A_OK, "mainline snap");
    CHECK(mtx < 0x8100000000000000ull, "mainline tx below the band floor");

    /* band keys are module-private */
    CHECK(a_branch_put(be.db, 0, A_BRANCH_BAND, 5) == A_ERR_TOOBIG, "band key put refused");
    CHECK(a_branch_put(be.db, exp_id, A_BRANCH_BAND^1, 5) == A_ERR_TOOBIG, "band key put refused (branch)");
    CHECK(a_branch_del(be.db, 0, A_BRANCH_BAND) == A_ERR_TOOBIG, "band key del refused");
    CHECK(a_branch_get(be.db, 0, A_BRANCH_BAND, &v) == A_ERR_TOOBIG, "band key get refused");

    /* absent-key del: NOTFOUND, no junk version */
    CHECK(a_branch_del(be.db, 0, 999) == A_ERR_NOTFOUND, "del absent -> NOTFOUND");
    CHECK(a_branch_del(be.db, exp_id, 999) == A_ERR_NOTFOUND, "del absent (branch) -> NOTFOUND");
    CHECK(a_branch_get(be.db, 99, 1, &v) == A_ERR_NOTFOUND, "unknown branch id");

    /* list: exactly mainline + exp */
    {
        LCtx lc; memset(&lc, 0, sizeof lc);
        CHECK(a_branch_list(be.db, list_cb, &lc) == A_OK, "list");
        CHECK(lc.n == 2 && lc.saw_exp == 1 && lc.saw_ml == 1, "list = {mainline, exp} (n=%d)", lc.n);
    }

    btest_close(&be);
    OK("branch basic: init/mainline/create/isolation/snap/list");
}

/* hoisted diff collection */
typedef struct DRow { u64 k; int ia, ib; u64 va, vb; } DRow;
typedef struct DCollect { DRow* rows; int n; int cap; } DCollect;
static int diff_cb(void* ctx, u64 k, int in_a, int in_b, u64 va, u64 vb){
    DCollect* c = (DCollect*)ctx;
    if (c->n < c->cap){
        c->rows[c->n].k = k;
        c->rows[c->n].ia = in_a;
        c->rows[c->n].ib = in_b;
        c->rows[c->n].va = va;
        c->rows[c->n].vb = vb;
    }
    c->n++;
    return 0;
}
static int diff_stop_cb(void* ctx, u64 k, int in_a, int in_b, u64 va, u64 vb){
    (void)ctx; (void)k; (void)in_a; (void)in_b; (void)va; (void)vb;
    return 42;
}

static int t_branch_diff(void){
    BEnv be;
    CHECK(btest_open(&be, 103, 21, "/bd") == A_OK, "open");
    for (u64 k=1;k<=5;k++) CHECK(a_branch_put(be.db, 0, k, k*10) == A_OK, "seed k%llu", (unsigned long long)k);
    ABranchInfo bi;
    CHECK(a_branch_create(be.db, "exp", 0, 0, &bi) == A_OK, "create exp");
    u64 expid = bi.id;
    CHECK(a_branch_del(be.db, 0, 1) == A_OK, "ml del 1");
    CHECK(a_branch_put(be.db, 0, 10, 100) == A_OK, "ml put 10");
    CHECK(a_branch_put(be.db, expid, 20, 200) == A_OK, "exp put 20");
    CHECK(a_branch_del(be.db, expid, 2) == A_OK, "exp del 2");
    CHECK(a_branch_put(be.db, expid, 3, 33) == A_OK, "exp put 3=33");

    DRow rows[16];
    DCollect c = { rows, 0, 16 };
    CHECK(a_branch_diff(be.db, 0, expid, diff_cb, &c) == A_OK, "diff 0->exp");
    static const DRow want[] = {
        { 1, 0, 1,   0, 10 },
        { 2, 1, 0,  20,  0 },
        { 3, 1, 1,  30, 33 },
        { 4, 1, 1,  40, 40 },
        { 5, 1, 1,  50, 50 },
        {10, 1, 0, 100,  0 },
        {20, 0, 1,   0,200 },
    };
    CHECK(c.n == 7, "diff row count %d", c.n);
    for (int i=0;i<7 && i<c.n;i++){
        CHECK(rows[i].k == want[i].k && rows[i].ia == want[i].ia && rows[i].ib == want[i].ib &&
              rows[i].va == want[i].va && rows[i].vb == want[i].vb,
              "row %d: k=%llu a=%d/%llu b=%d/%llu want k=%llu a=%d/%llu b=%d/%llu",
              i, (unsigned long long)rows[i].k, rows[i].ia, (unsigned long long)rows[i].va,
              rows[i].ib, (unsigned long long)rows[i].vb,
              (unsigned long long)want[i].k, want[i].ia, (unsigned long long)want[i].va,
              want[i].ib, (unsigned long long)want[i].vb);
    }

    DCollect c2 = { rows, 0, 16 };
    CHECK(a_branch_diff(be.db, expid, 0, diff_cb, &c2) == A_OK, "diff exp->0");
    CHECK(c2.n == 7, "mirror row count %d", c2.n);
    for (int i=0;i<7 && i<c2.n;i++){
        CHECK(rows[i].k == want[i].k && rows[i].ia == want[i].ib && rows[i].ib == want[i].ia &&
              rows[i].va == want[i].vb && rows[i].vb == want[i].va, "mirrored row %d", i);
    }

    CHECK(a_branch_diff(be.db, 0, expid, diff_stop_cb, NULL) == 42, "early stop propagates");
    CHECK(a_branch_diff(be.db, 0, 99, diff_cb, &c) == A_ERR_NOTFOUND, "unknown branch diff");

    btest_close(&be);
    OK("branch diff: exact divergent keyset both directions");
}

/* hoisted merge conflict capture */
typedef struct MCtx { int calls; u64 k, sv, dv; int ret; } MCtx;
static int conflict_cb(void* ctx, u64 k, u64 src_v, u64 dst_v){
    MCtx* m = (MCtx*)ctx;
    m->calls++;
    m->k = k; m->sv = src_v; m->dv = dst_v;
    return m->ret;
}

static int t_branch_merge(void){
    BEnv be;
    CHECK(btest_open(&be, 107, 22, "/bm") == A_OK, "open");
    for (u64 k=1;k<=5;k++) CHECK(a_branch_put(be.db, 0, k, k*10) == A_OK, "seed");
    ABranchInfo bi;
    CHECK(a_branch_create(be.db, "exp", 0, 0, &bi) == A_OK, "create exp");
    u64 expid = bi.id;

    CHECK(a_branch_put(be.db, expid, 6, 60) == A_OK, "exp put 6");
    CHECK(a_branch_del(be.db, expid, 2) == A_OK, "exp del 2");
    CHECK(a_branch_put(be.db, expid, 3, 33) == A_OK, "exp put 3=33");
    CHECK(a_branch_put(be.db, 0, 7, 70) == A_OK, "ml put 7");
    CHECK(a_branch_put(be.db, 0, 3, 31) == A_OK, "ml put 3=31");

    /* src-wins merge (NULL conflict): exp -> mainline */
    CHECK(a_branch_merge(be.db, expid, 0, NULL, NULL) == A_OK, "merge exp->0");
    u64 v = 0;
    CHECK(a_branch_get(be.db, 0, 1, &v) == A_OK && v == 10, "k1 kept (src unchanged)");
    CHECK(a_branch_get(be.db, 0, 2, &v) == A_ERR_NOTFOUND, "k2 deleted (src-only change)");
    CHECK(a_branch_get(be.db, 0, 3, &v) == A_OK && v == 33, "k3 src wins (both changed)");
    CHECK(a_branch_get(be.db, 0, 4, &v) == A_OK && v == 40, "k4 kept");
    CHECK(a_branch_get(be.db, 0, 5, &v) == A_OK && v == 50, "k5 kept");
    CHECK(a_branch_get(be.db, 0, 6, &v) == A_OK && v == 60, "k6 applied (src-only)");
    CHECK(a_branch_get(be.db, 0, 7, &v) == A_OK && v == 70, "k7 kept (dst-only change)");
    CHECK(a_branch_get(be.db, expid, 2, &v) == A_ERR_NOTFOUND, "src unchanged by merge");

    /* conflict callback sees both values; nonzero keeps dst */
    ABranchInfo c1i;
    CHECK(a_branch_create(be.db, "c1", 0, 0, &c1i) == A_OK, "create c1");
    u64 c1 = c1i.id;
    CHECK(a_branch_put(be.db, 0, 100, 1) == A_OK, "ml 100=1");
    CHECK(a_branch_put(be.db, c1, 100, 2) == A_OK, "c1 100=2");
    MCtx mc = { 0, 0, 0, 0, 1 };   /* ret=1: dst wins */
    CHECK(a_branch_merge(be.db, c1, 0, conflict_cb, &mc) == A_OK, "merge c1->0 (conflict)");
    CHECK(mc.calls >= 1 && mc.k == 100 && mc.sv == 2 && mc.dv == 1,
          "conflict cb saw k=100 src=2 dst=1 (calls=%d k=%llu sv=%llu dv=%llu)",
          mc.calls, (unsigned long long)mc.k, (unsigned long long)mc.sv, (unsigned long long)mc.dv);
    CHECK(a_branch_get(be.db, 0, 100, &v) == A_OK && v == 1, "dst kept after nonzero cb");

    /* ret=0: src wins */
    CHECK(a_branch_put(be.db, 0, 101, 1) == A_OK, "ml 101=1");
    CHECK(a_branch_put(be.db, c1, 101, 2) == A_OK, "c1 101=2");
    mc.calls = 0; mc.ret = 0;
    CHECK(a_branch_merge(be.db, c1, 0, conflict_cb, &mc) == A_OK, "merge c1->0 (src wins)");
    CHECK(a_branch_get(be.db, 0, 101, &v) == A_OK && v == 2, "src applied after zero cb");

    /* reverse direction: mainline -> child branch */
    CHECK(a_branch_put(be.db, 0, 200, 5) == A_OK, "ml 200=5");
    CHECK(a_branch_merge(be.db, 0, c1, NULL, NULL) == A_OK, "merge 0->c1");
    CHECK(a_branch_get(be.db, c1, 200, &v) == A_OK && v == 5, "src-only key applied to child");

    /* siblings share a base: the earlier fork is the referee */
    ABranchInfo s1i, s2i;
    CHECK(a_branch_create(be.db, "s1", 0, 0, &s1i) == A_OK, "create s1");
    CHECK(a_branch_put(be.db, 0, 300, 3) == A_OK, "ml 300=3 (fork divergence)");
    CHECK(a_branch_create(be.db, "s2", 0, 0, &s2i) == A_OK, "create s2");
    CHECK(a_branch_put(be.db, s1i.id, 400, 4) == A_OK, "s1 400=4");
    CHECK(a_branch_merge(be.db, s1i.id, s2i.id, NULL, NULL) == A_OK, "merge s1->s2");
    CHECK(a_branch_get(be.db, s2i.id, 400, &v) == A_OK && v == 4, "sibling merge applied");
    CHECK(a_branch_get(be.db, s2i.id, 300, &v) == A_OK && v == 3, "dst-side older change kept");

    CHECK(a_branch_merge(be.db, 0, 0, NULL, NULL) == A_OK, "self-merge identity");
    CHECK(a_branch_merge(be.db, 99, 0, NULL, NULL) == A_ERR_NOTFOUND, "unknown src");

    btest_close(&be);
    OK("branch merge: 3-way, conflicts, siblings, errors");
}

static int t_branch_drop(void){
    BEnv be;
    CHECK(btest_open(&be, 109, 23, "/bx") == A_OK, "open");
    for (u64 k=1;k<=3;k++) CHECK(a_branch_put(be.db, 0, k, k*10) == A_OK, "seed");
    ABranchInfo pi, ki;
    CHECK(a_branch_create(be.db, "p", 0, 0, &pi) == A_OK, "create p");
    CHECK(a_branch_create(be.db, "kid", pi.id, 0, &ki) == A_OK, "create kid from p");
    u64 p = pi.id, kid = ki.id;

    CHECK(a_branch_drop(be.db, 0) == A_ERR_BUSY, "mainline cannot be dropped");
    CHECK(a_branch_drop(be.db, p) == A_ERR_BUSY, "parent with children refused");
    CHECK(a_branch_put(be.db, kid, 5, 55) == A_OK, "kid write");
    CHECK(a_branch_drop(be.db, kid) == A_OK, "drop kid");
    CHECK(a_branch_drop(be.db, kid) == A_ERR_NOTFOUND, "double drop");
    CHECK(a_branch_drop(be.db, 99) == A_ERR_NOTFOUND, "drop unknown");
    CHECK(a_branch_drop(be.db, p) == A_OK, "drop p after child gone");

    /* re-create the same name: the band must have been stripped clean */
    ABranchInfo ki2;
    CHECK(a_branch_create(be.db, "kid", 0, 0, &ki2) == A_OK, "re-create kid");
    CHECK(strcmp(ki2.name, "kid") == 0, "same name back");
    u64 kid2 = ki2.id;
    ABranchInfo look;
    CHECK(a_branch_lookup(be.db, "kid", &look) == A_OK && look.id == kid2, "lookup new kid");
    CHECK(a_branch_put(be.db, kid2, 7, 77) == A_OK, "write to re-created branch");
    u64 v = 0;
    CHECK(a_branch_get(be.db, kid2, 7, &v) == A_OK && v == 77, "re-created branch reads own write");
    CHECK(a_branch_get(be.db, 0, 7, &v) == A_ERR_NOTFOUND, "mainline isolated from re-created branch");
    CHECK(a_branch_get(be.db, kid2, 5, &v) == A_ERR_NOTFOUND, "old branch content is gone");
    CHECK(a_branch_get(be.db, 0, 1, &v) == A_OK && v == 10, "mainline unaffected by drops");

    /* drop with a live child: refuse, then unwind */
    ABranchInfo qi, ci;
    CHECK(a_branch_create(be.db, "q", 0, 0, &qi) == A_OK, "create q");
    CHECK(a_branch_create(be.db, "child", qi.id, 0, &ci) == A_OK, "create child of q");
    CHECK(a_branch_drop(be.db, qi.id) == A_ERR_BUSY, "refuse drop with live child");
    CHECK(a_branch_drop(be.db, ci.id) == A_OK, "drop child");
    CHECK(a_branch_drop(be.db, qi.id) == A_OK, "drop q");

    btest_close(&be);
    OK("branch drop: refuses, unpins, band-clean re-create");
}

/* hoisted gc root collection */
typedef struct GCollect { struct { u64 root; u32 depth; } e[8]; int n; int stop_at; int stop_rc; } GCollect;
static int gc_cb(void* ctx, u64 root, u32 depth){
    GCollect* g = (GCollect*)ctx;
    if (g->stop_at && g->n + 1 == g->stop_at) return g->stop_rc;
    if (g->n < 8){ g->e[g->n].root = root; g->e[g->n].depth = depth; }
    g->n++;
    return 0;
}

static int t_branch_gc(void){
    BEnv be;
    CHECK(btest_open(&be, 113, 24, "/bg") == A_OK, "open");
    for (u64 k=1;k<=3;k++) CHECK(a_branch_put(be.db, 0, k, k*10) == A_OK, "seed");
    ABranchInfo ai, b2i, ci;
    CHECK(a_branch_create(be.db, "A", 0, 0, &ai) == A_OK, "create A");
    CHECK(a_branch_create(be.db, "B", ai.id, 0, &b2i) == A_OK, "create B from A");
    CHECK(a_branch_create(be.db, "C", 0, 0, &ci) == A_OK, "create C");
    /* give every branch a write so roots diverge */
    CHECK(a_branch_put(be.db, ai.id, 11, 1) == A_OK, "A write");
    CHECK(a_branch_put(be.db, b2i.id, 12, 2) == A_OK, "B write");
    CHECK(a_branch_put(be.db, ci.id, 13, 3) == A_OK, "C write");

    GCollect g; memset(&g, 0, sizeof g);
    CHECK(a_branch_gc_roots(be.db, gc_cb, &g) == A_OK, "gc roots");
    CHECK(g.n == 4, "gc roots: mainline + 3 branches (got %d)", g.n);

    /* each live head appears exactly once (multiset consume) */
    int taken[8] = {0};
    u64 ids[4] = { 0, ai.id, b2i.id, ci.id };
    for (int i=0;i<4;i++){
        u64 r = 0, tx = 0; u32 d = 0;
        CHECK(a_branch_snap(be.db, ids[i], &r, &d, &tx) == A_OK, "snap id %llu", (unsigned long long)ids[i]);
        int found = 0;
        for (int j=0;j<g.n;j++){
            if (!taken[j] && g.e[j].root == r && g.e[j].depth == d){ taken[j] = 1; found = 1; break; }
        }
        CHECK(found, "head of branch %llu among gc roots", (unsigned long long)ids[i]);
    }

    CHECK(a_branch_drop(be.db, ai.id) == A_ERR_BUSY, "A still has child B");
    CHECK(a_branch_drop(be.db, b2i.id) == A_OK, "drop B");
    CHECK(a_branch_drop(be.db, ai.id) == A_OK, "drop A");
    memset(&g, 0, sizeof g);
    CHECK(a_branch_gc_roots(be.db, gc_cb, &g) == A_OK, "gc roots 2");
    CHECK(g.n == 2, "live set is now {mainline, C} (got %d)", g.n);

    memset(&g, 0, sizeof g);
    g.stop_at = 1; g.stop_rc = 9;
    CHECK(a_branch_gc_roots(be.db, gc_cb, &g) == 9, "gc roots early stop");

    btest_close(&be);
    OK("branch gc_roots: exact live set enumeration");
}

/* ================= 5b. alpha storage-sweep: the round-3 branch findings === */

/* btest_open with a caller-chosen retention window */
static int btest_open_ret(BEnv* be, u64 seed, u64 stream, const char* dir,
                          u32 retain){
    be->e = a_env_sim_new(seed, stream);
    if (!be->e) return A_ERR_NOMEM;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = retain;
    cfg.ckpt_wal_bytes = 1ull<<40;
    cfg.raft_mode = 0;
    be->db = a_db_open(be->e, dir, &cfg);
    if (!be->db) return A_ERR_NOMEM;
    return a_branch_init_mainline(be->db);
}

static int t_branch_alpha(void){
    /* ---- alpha-storage-14: the reserved bands are not user keyspace -- */
    {
        BEnv be;
        CHECK(btest_open(&be, 127, 27, "/ba0") == A_OK, "open");
        ABranchInfo bi;
        CHECK(a_branch_create(be.db, "bnd", 0, 0, &bi) == A_OK, "create");
        u64 v = 0;
        CHECK(a_branch_put(be.db, bi.id, A_BLOB_BAND, 1) == A_ERR_TOOBIG,
              "14: blob-band put refused");
        CHECK(a_branch_put(be.db, bi.id, A_CAT_BAND, 1) == A_ERR_TOOBIG,
              "14: catalog-band put refused");
        CHECK(a_branch_put(be.db, bi.id, A_BRANCH_BAND, 1) == A_ERR_TOOBIG,
              "14: branch-band put refused");
        CHECK(a_branch_del(be.db, bi.id, A_CAT_BAND) == A_ERR_TOOBIG,
              "14: catalog-band del refused");
        CHECK(a_branch_get(be.db, bi.id, A_CAT_BAND, &v) == A_ERR_TOOBIG,
              "14: catalog-band get refused");
        CHECK(a_branch_put(be.db, 0, A_BLOB_BAND ^ 5, 1) == A_ERR_TOOBIG,
              "14: mainline blob-band put refused");
        btest_close(&be);
    }

    /* ---- alpha-storage-22: a failed create keeps the branch (the
     * engine-15 durability-unknown law) ---- */
    {
        BEnv be;
        CHECK(btest_open(&be, 131, 28, "/ba1") == A_OK, "open");
        setenv("A_BRANCH_TEST_CREATEFAIL", "1", 1);
        ABranchInfo bi;
        int crc = a_branch_create(be.db, "ghost", 0, 0, &bi);
        unsetenv("A_BRANCH_TEST_CREATEFAIL");
        CHECK(crc == A_ERR_IO, "22: create reports the failure (rc=%d)", crc);
        ABranchInfo got;
        CHECK(a_branch_lookup(be.db, "ghost", &got) == A_OK,
              "22: the branch exists after the unknown-durability failure");
        CHECK(strcmp(got.name, "ghost") == 0, "22: identity intact");
        u64 v = 0;
        CHECK(a_branch_put(be.db, got.id, 1, 11) == A_OK, "22: usable");
        CHECK(a_branch_get(be.db, got.id, 1, &v) == A_OK && v == 11,
              "22: read-back");
        CHECK(a_branch_create(be.db, "ghost", 0, 0, NULL) == A_ERR_BUSY,
              "22: same-name create refuses while the branch lives");
        CHECK(a_branch_drop(be.db, got.id) == A_OK, "22: clean drop");
        btest_close(&be);
    }

    /* ---- alpha-storage-13: a failed named merge unwinds to nothing -- */
    {
        BEnv be;
        CHECK(btest_open(&be, 137, 29, "/ba2") == A_OK, "open");
        for (u64 k=1;k<=5;k++)
            CHECK(a_branch_put(be.db, 0, k, k*10) == A_OK, "seed %llu",
                  (unsigned long long)k);
        ABranchInfo mgi, dsti;
        CHECK(a_branch_create(be.db, "mg", 0, 0, &mgi) == A_OK, "create mg");
        CHECK(a_branch_create(be.db, "dstb", 0, 0, &dsti) == A_OK, "create dstb");
        CHECK(a_branch_put(be.db, mgi.id, 3, 33) == A_OK, "mg 3=33");
        CHECK(a_branch_put(be.db, mgi.id, 6, 60) == A_OK, "mg 6=60");
        CHECK(a_branch_del(be.db, mgi.id, 2) == A_OK, "mg del 2");

        /* fail the 3rd applied op (np=2 then nd=1: the del) mid-batch */
        setenv("A_BRANCH_TEST_APPLYFAILN", "3", 1);
        int mrc = a_branch_merge(be.db, mgi.id, dsti.id, NULL, NULL);
        unsetenv("A_BRANCH_TEST_APPLYFAILN");
        CHECK(mrc == A_ERR_BUSY, "13: merge reports the failure (rc=%d)", mrc);
        u64 v = 0;
        CHECK(a_branch_get(be.db, dsti.id, 3, &v) == A_OK && v == 30,
              "13: dst head reads the pre-merge value (3)");
        CHECK(a_branch_get(be.db, dsti.id, 6, &v) == A_ERR_NOTFOUND,
              "13: dst head never saw the half-merge (6)");
        CHECK(a_branch_get(be.db, dsti.id, 2, &v) == A_OK && v == 20,
              "13: dst head never saw the half-merge (2)");
        /* the next write must chain from the PRE-merge state, never
         * from a partial batch: the merge keys stay absent after it */
        CHECK(a_branch_put(be.db, dsti.id, 7, 70) == A_OK, "13: post-fail put");
        CHECK(a_branch_get(be.db, dsti.id, 3, &v) == A_OK && v == 30,
              "13: partial batch did not become an ancestor (3)");
        CHECK(a_branch_get(be.db, dsti.id, 6, &v) == A_ERR_NOTFOUND,
              "13: partial batch did not become an ancestor (6)");
        /* the retry converges: full merge on the clean base */
        CHECK(a_branch_merge(be.db, mgi.id, dsti.id, NULL, NULL) == A_OK,
              "13: merge retry");
        CHECK(a_branch_get(be.db, dsti.id, 3, &v) == A_OK && v == 33,
              "13: retry applied 3=33");
        CHECK(a_branch_get(be.db, dsti.id, 6, &v) == A_OK && v == 60,
              "13: retry applied 6=60");
        CHECK(a_branch_get(be.db, dsti.id, 2, &v) == A_ERR_NOTFOUND,
              "13: retry applied the delete");
        btest_close(&be);
    }

    /* ---- alpha-storage-04: band versions age out per the contract -- */
    {
        BEnv be;
        CHECK(btest_open_ret(&be, 139, 30, "/ba3", 4) == A_OK, "open r=4");
        ABranchInfo bi;
        CHECK(a_branch_create(be.db, "hist", 0, 0, &bi) == A_OK, "create hist");
        for (u64 i=0;i<30;i++)
            CHECK(a_branch_put(be.db, bi.id, 100+i, i) == A_OK, "hist put %llu",
                  (unsigned long long)i);
        /* the band keeps base + head + at most `retain` unpinned snaps;
         * pre-fix every version ever written piled up forever */
        u32 ns = a_debug_nsnaps(be.db);
        CHECK(ns <= 16, "04: band history ages out (nsnaps=%u)", ns);
        /* and the aged versions are genuinely reclaimable */
        a_db_gc(be.db);
        CHECK(a_db_freelist_n(be.db) > 0, "04: dead band pages reclaimed");
        u64 v = 0;
        CHECK(a_branch_get(be.db, bi.id, 100, &v) == A_OK && v == 0,
              "04: head still reads its oldest key");
        CHECK(a_branch_get(be.db, bi.id, 129, &v) == A_OK && v == 29,
              "04: head still reads its newest key");
        btest_close(&be);
    }

    /* ---- alpha-storage-29: the mainline marker row is un-followable -- */
    {
        BEnv be;
        CHECK(btest_open(&be, 149, 31, "/ba4") == A_OK, "open");
        for (u64 k=1;k<=8;k++)
            CHECK(a_branch_put(be.db, 0, k, k) == A_OK, "ml %llu",
                  (unsigned long long)k);
        CHECK(a_db_checkpoint(be.db) == A_OK, "checkpoint");
        /* descriptor lane geometry: b_lane_key(0, j) = BAND | (j<<6) */
        u64 root = 0, btx = 0;
        CHECK(a_db_get(be.db, A_BRANCH_BAND | (3ull<<6), &root, 0) == A_OK,
              "29: root lane readable");
        CHECK(root == 0, "29: the marker's root lane is zero (%llu)",
              (unsigned long long)root);
        CHECK(a_db_get(be.db, A_BRANCH_BAND | (2ull<<6), &btx, 0) == A_OK,
              "29: base_tx lane readable");
        CHECK(btx == 0, "29: the marker's base_tx lane is zero (%llu)",
              (unsigned long long)btx);
        /* the registry still serves the LIVE mainline head, not the row */
        {
            u64 r = 0, tx = 0; u32 d = 0;
            CHECK(a_branch_snap(be.db, 0, &r, &d, &tx) == A_OK, "29: live snap");
            CHECK(r != 0 && d >= 1, "29: registry head carries a real root");
        }
        btest_close(&be);
    }

    /* ---- alpha-storage-24 gate: a >chunk multi-commit mainline merge -- */
    {
        BEnv be;
        CHECK(btest_open(&be, 151, 32, "/ba5") == A_OK, "open");
        ABranchInfo bi;
        CHECK(a_branch_create(be.db, "wide", 0, 0, &bi) == A_OK, "create wide");
        for (u64 k=1;k<=300;k++)
            CHECK(a_branch_put(be.db, bi.id, 1000+k, k) == A_OK, "wide %llu",
                  (unsigned long long)k);
        CHECK(a_branch_merge(be.db, bi.id, 0, NULL, NULL) == A_OK,
              "24: wide mainline merge (3 chunks at group_ops=128)");
        u64 v = 0;
        for (u64 k=1;k<=300;k++)
            CHECK(a_branch_get(be.db, 0, 1000+k, &v) == A_OK && v == k,
              "24: merged key %llu durable", (unsigned long long)k);
        btest_close(&be);
    }
    OK("branch alpha: bands, unknown-durability, merge atomicity, retention, marker");
}

/* ================= 6. property soak ================= */

#define SOAK_KEYS 200
#define SOAK_OPS  10000

typedef struct Model { u8 present[SOAK_KEYS]; u64 val[SOAK_KEYS]; } Model;

static int t_soak(u64 seed){
    BEnv be;
    CHECK(btest_open(&be, seed ^ 0x5a5a, 25, "/bs") == A_OK, "open");
    Model m[3];
    memset(m, 0, sizeof m);
    ABranchInfo b1i, b2i;
    CHECK(a_branch_create(be.db, "b1", 0, 0, &b1i) == A_OK, "create b1");
    CHECK(a_branch_put(be.db, 0, 1, 1) == A_OK, "mainline write before b2 fork");
    /* the mainline write is part of the reference model */
    m[0].present[1] = 1; m[0].val[1] = 1;
    CHECK(a_branch_create(be.db, "b2", b1i.id, 0, &b2i) == A_OK, "create b2 from b1");
    u64 ids[3] = { 0, b1i.id, b2i.id };

    DRow rows[SOAK_KEYS + 8];
    DCollect dc = { rows, 0, SOAK_KEYS + 8 };

    ARng rng = a_rng_seed(seed, 26);
    int ndiff = 0;
    for (int op=0; op<SOAK_OPS; op++){
        u32 br = a_rng_below32(&rng, 3);
        u64 k = a_rng_below32(&rng, SOAK_KEYS);
        u32 what = a_rng_below32(&rng, 4);   /* 0,1 put; 2 del; 3 get */
        if (what <= 1){
            u64 v = a_rng_below32(&rng, 1000) + 1;
            CHECK(a_branch_put(be.db, ids[br], k, v) == A_OK, "soak put op=%d br=%u", op, br);
            m[br].present[k] = 1; m[br].val[k] = v;
        } else if (what == 2){
            int rc = a_branch_del(be.db, ids[br], k);
            if (m[br].present[k]){
                CHECK(rc == A_OK, "soak del (present) op=%d rc=%d", op, rc);
                m[br].present[k] = 0;
            } else {
                CHECK(rc == A_ERR_NOTFOUND, "soak del (absent) op=%d rc=%d", op, rc);
            }
        } else {
            u64 v = 0;
            int rc = a_branch_get(be.db, ids[br], k, &v);
            if (m[br].present[k]){
                CHECK(rc == A_OK && v == m[br].val[k],
                      "soak get op=%d br=%u k=%llu: rc=%d v=%llu want %llu",
                      op, br, (unsigned long long)k, rc, (unsigned long long)v,
                      (unsigned long long)m[br].val[k]);
            } else {
                CHECK(rc == A_ERR_NOTFOUND, "soak get absent op=%d rc=%d", op, rc);
            }
        }
        /* periodic full-keyset diff verification against the model */
        if ((op & 63) == 63){
            u32 p2 = a_rng_below32(&rng, 3), q2 = a_rng_below32(&rng, 3);
            if (p2 == q2) continue;
            dc.n = 0;
            CHECK(a_branch_diff(be.db, ids[p2], ids[q2], diff_cb, &dc) == A_OK, "soak diff op=%d", op);
            int expect_n = 0;
            for (u64 kk=0; kk<SOAK_KEYS; kk++)
                if (m[p2].present[kk] || m[q2].present[kk]) expect_n++;
            if (dc.n != expect_n){
                printf("soak diff mismatch op=%d p=%u q=%u: diff=%d model=%d\n",
                       op, p2, q2, dc.n, expect_n);
                printf("  diff rows:");
                for (int ri=0; ri<dc.n && ri<SOAK_KEYS+8; ri++)
                    printf(" %llu(a%d=%llu,b%d=%llu)", (unsigned long long)rows[ri].k,
                           rows[ri].ia, (unsigned long long)rows[ri].va,
                           rows[ri].ib, (unsigned long long)rows[ri].vb);
                printf("\n  model rows:");
                for (u64 kk=0; kk<SOAK_KEYS; kk++)
                    if (m[p2].present[kk] || m[q2].present[kk])
                        printf(" %llu(a%d=%llu,b%d=%llu)", (unsigned long long)kk,
                               (int)m[p2].present[kk], (unsigned long long)m[p2].val[kk],
                               (int)m[q2].present[kk], (unsigned long long)m[q2].val[kk]);
                printf("\n");
                g_fail++;
                return 1;
            }
            int ri = 0;
            for (u64 kk=0; kk<SOAK_KEYS; kk++){
                int ia = m[p2].present[kk], ib = m[q2].present[kk];
                if (!ia && !ib) continue;
                CHECK(rows[ri].k == kk && rows[ri].ia == ia && rows[ri].ib == ib &&
                      rows[ri].va == (ia ? m[p2].val[kk] : 0) &&
                      rows[ri].vb == (ib ? m[q2].val[kk] : 0),
                      "soak diff row op=%d ri=%d k=%llu", op, ri, (unsigned long long)kk);
                ri++;
            }
            ndiff++;
        }
    }
    CHECK(ndiff >= 90, "executed %d verified diffs", ndiff);

    /* end-state full sweep: every branch read matches the model */
    for (u32 br=0; br<3; br++){
        for (u64 k=0; k<SOAK_KEYS; k++){
            u64 v = 0;
            int rc = a_branch_get(be.db, ids[br], k, &v);
            if (m[br].present[k])
                CHECK(rc == A_OK && v == m[br].val[k], "final sweep br=%u k=%llu", br, (unsigned long long)k);
            else
                CHECK(rc == A_ERR_NOTFOUND, "final sweep absent br=%u k=%llu", br, (unsigned long long)k);
        }
    }

    /* durable descriptor rows: readable as-of the mainline head's tx */
    u64 mh_root = 0, mh_tx = 0; u32 mh_depth = 0;
    CHECK(a_branch_snap(be.db, 0, &mh_root, &mh_depth, &mh_tx) == A_OK, "mainline snap");
    static const char* names[3] = { "", "b1", "b2" };
    u64 parents[3] = { 0, 0, b1i.id };
    for (int b=1; b<3; b++){
        u8 enc[136];
        for (u32 j=0; j<136/8; j++){
            u64 v = 0;
            CHECK(a_db_get(be.db, A_BRANCH_BAND | ((u64)j << 6) | ids[b], &v, mh_tx) == A_OK,
                  "desc lane %u of branch %llu readable as-of mainline head",
                  j, (unsigned long long)ids[b]);
            a_put_le64(enc + 8ull*j, v);
        }
        ABranchInfo bi;
        CHECK(a_branch_decode(enc, 136, &bi) == A_OK, "descriptor decodes (branch %d)", b);
        CHECK(bi.id == ids[b] && strcmp(bi.name, names[b]) == 0 && bi.parent_id == parents[b],
              "descriptor content (branch %d)", b);
        /* base_tx is either a mainline tx (forked from branch 0) or a
         * parent branch's band tx (forked from a named branch) */
        CHECK(bi.root != 0 && bi.depth >= 1 && bi.base_tx != 0 &&
              (bi.base_tx <= mh_tx || bi.base_tx >= 0x8100000000000000ull),
              "descriptor triple sane (branch %d base_tx=%#llx)", b, (unsigned long long)bi.base_tx);
    }

    CHECK(a_debug_nsnaps(be.db) > 1000, "versions accumulated (%llu)",
          (unsigned long long)a_debug_nsnaps(be.db));

    btest_close(&be);
    OK("soak: 10k seeded ops across 3 branches vs reference model");
}

/* ================= main ================= */

typedef int (*TFn0)(void);
int main(int argc, char** argv){
    u64 seed = argc > 1 ? strtoull(argv[1], NULL, 10) : 0xA11EC7ull;
    printf("test_variant_branch: seed=%llu\n", (unsigned long long)seed);

    int total = 0, pass = 0;
    struct { const char* name; TFn0 fn; } tests[] = {
        { "parser",       t_parser },
        { "numbers",      t_numbers },
        { "navigate",     t_navigate },
        { "fields",      t_fields },
        { "backlog_bounds", t_backlog_bounds },
        { "golden",      t_golden },
        { "shred",       t_shred },
        { "branch_basic", t_branch_basic },
        { "branch_diff",  t_branch_diff },
        { "branch_merge", t_branch_merge },
        { "branch_drop",  t_branch_drop },
        { "branch_gc",    t_branch_gc },
        { "branch_alpha", t_branch_alpha },
    };
    for (size_t i=0;i<sizeof tests/sizeof tests[i];i++){
        total++;
        g_fail = 0;
        printf("== %s\n", tests[i].name);
        tests[i].fn();
        if (g_fail){ printf("** %s FAILED (%d)\n", tests[i].name, g_fail); }
        else { pass++; printf("-- %s passed\n", tests[i].name); }
    }
    total++; g_fail = 0;
    printf("== soak\n");
    t_soak(seed);
    if (g_fail){ printf("** soak FAILED (%d)\n", g_fail); }
    else { pass++; printf("-- soak passed\n"); }

    printf("test_variant_branch: %d/%d passed\n", pass, total);
    return pass == total ? 0 : 1;
}

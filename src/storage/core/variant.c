/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* variant.c — Alecto binary VARIANT (Apache Iceberg v3 / Parquet-style)
 * + adaptive shredding. See include/variant.h for the contract.
 *
 * ============================ VARIANT BINARY LAYOUT (version 1) ============================
 *
 *   [byte 0]      version      = 0x01
 *   [byte 1]      flags        = 0x00 (reserved; decode rejects != 0)
 *   [bytes 2..3]  u16 LE  metadata_len
 *   [4 .. 4+meta)             METADATA  (name dictionary)
 *   [4+meta .. end)           VALUE SECTION (all offsets below are relative
 *                             to the START of the value section)
 *
 * METADATA (name dictionary) — the only thing in the metadata section:
 *   u32 LE n_names
 *   u32 LE name_off[n_names]        offset (from the entries area, below) of
 *                                   entry i's name bytes
 *   then the entries area: per name, u16 LE name_len followed by name_len
 *   raw bytes (no NUL terminator).
 * Entries are DISTINCT and sorted byte-lexicographically (memcmp order,
 * shorter-prefix-first). FIELD ID of a name = its 0-based index in this
 * dictionary. Ids are therefore assigned per name deterministically and
 * ORDER-PRESERVING (name_a < name_b <=> id_a < id_b): the same document
 * always encodes to the same ids, and two documents sharing a name set
 * share its id numbering — which is what makes shredding columns line
 * up across documents. n_names is capped at 65535 (ids are u16) and a
 * larger dictionary is A_ERR_TOOBIG.
 *
 * VALUE SECTION — every value is [1-byte type tag][payload]; the tag is
 * the AVarType enum value:
 *   0x00 AVAR_NULL   no payload
 *   0x01 AVAR_BOOL   payload: 1 byte (0=false, 1=true)
 *   0x02 AVAR_I64    payload: 8 bytes LE two's complement
 *   0x03 AVAR_F64    payload: 8 bytes IEEE-754 LE bit pattern
 *   0x04 AVAR_STR    payload: u32 LE len, then len raw UTF-8 bytes
 *   0x05 AVAR_BIN    payload: u32 LE len, then len raw bytes (never
 *                    produced by the JSON parser; kept for binary
 *                    producers)
 *   0x06 AVAR_OBJ    payload: u16 LE base_id (= id of the first entry),
 *                    u16 LE count, then count directory entries of
 *                    11 bytes each: u16 LE field_id (ABSOLUTE, sorted
 *                    strictly ascending), u8 tag (the field value's
 *                    type), u32 LE off, u32 LE len — off/len locate the
 *                    field's value bytes in the value section. Entries
 *                    are sorted by field id so lookup is binary search.
 *   0x07 AVAR_ARR    payload: u32 LE count, then count entries of 8
 *                    bytes each: u32 LE off, u32 LE len, in array order.
 *
 * Emission order is depth-first: a node's directory precedes its
 * children, children follow in id (objects) / index (arrays) order.
 * The whole encoding is a pure function of the parsed document: golden
 * bytes are stable.
 *
 * ================================ JSON PARSER ================================
 * Strict RFC 8259 subset (objects, arrays, strings, numbers, the three
 * literals). Rejections (A_ERR_CORRUPT): trailing garbage, trailing
 * commas, duplicate object keys, leading zeros ("01"), bare "+1"/".5"/
 * "1.", unescaped control chars, invalid escapes, lone UTF-16 surrogates,
 * invalid UTF-8, non-finite number results ("1e999"). Caps
 * (A_ERR_TOOBIG): nesting depth > 64, number token > 4096 bytes,
 * encoded size > A_VAR_MAX_BYTES, dictionary > 65535 names.
 *
 * Number classification (documented contract): only pure-integer TOKENS
 * (optional '-', digits, no fraction, no exponent) are candidates for
 * AVAR_I64; a candidate becomes I64 only when it also survives the IEEE
 * interchange boundary |v| <= 2^53 (9007199254740992) — beyond that a
 * u64 column could not be re-read through double without loss, so the
 * value is stored as AVAR_F64 instead. Everything else — fractions,
 * exponents ("1e3" is F64 even though its value is integral), out-of-
 * range integers — is AVAR_F64 via strtod (the process never calls
 * setlocale, so strtod stays in the "C" locale: '.' is the decimal
 * point; no other locale state is consulted anywhere here).
 *
 * Memory discipline: parse-time allocations (tree nodes, unescaped
 * strings, scratch arrays) all bump from the caller's AVarArena; the
 * output buffer is the caller's (*out grows by libc realloc ONLY when
 * the caller under-sized it — hot callers pre-size and never malloc).
 * No per-document heap traffic on a pre-sized path.
 */

#include "variant.h"
#include <math.h>

/* ============================== bump arena ============================== */

typedef struct AVarBlk {
    struct AVarBlk* next;
    size_t used;            /* bytes handed out in this block */
    size_t cap;             /* payload bytes in this block   */
} AVarBlk;

struct AVarArena {
    void* (*alloc)(void* ctx, size_t n);
    void*  ctx;
    AVarBlk* head;          /* most-recent block first */
    size_t   next_cap;
};

/* Block sizes double from 4 KB up to 1 MB so a stream of small documents
 * settles into O(1) allocations per block, while a single large request
 * is served exactly without over-reserving. */
AVarArena* a_var_arena_new(void* (*alloc)(void* ctx, size_t n), void* ctx){
    if (!alloc) return NULL;
    AVarArena* a = (AVarArena*)malloc(sizeof *a);
    if (!a) return NULL;
    a->alloc = alloc; a->ctx = ctx; a->head = NULL; a->next_cap = 4096;
    return a;
}

void a_var_arena_free(AVarArena* a){
    if (!a) return;
    while (a->head){
        AVarBlk* b = a->head;
        a->head = b->next;
        free(b);   /* blocks came from the caller's allocator: it must
                    * return free()-compatible pointers (malloc family) */
    }
    free(a);
}

void* a_var_arena_bytes(AVarArena* a, size_t n){
    if (!a) return NULL;
    n = (n + 7) & ~(size_t)7;
    if (a->head && a->head->cap - a->head->used >= n){
        void* p = (u8*)(a->head + 1) + a->head->used;
        a->head->used += n;
        return p;
    }
    /* growth ceiling applies to the POLICY size only; a single request
     * above it must still get a block that fits it exactly */
    size_t cap = a->next_cap;
    if (cap > (1u<<20)) cap = (1u<<20);
    if (cap < n) cap = n;
    AVarBlk* b = (AVarBlk*)a->alloc(a->ctx, sizeof *b + cap);
    if (!b) return NULL;
    b->next = a->head; b->used = n; b->cap = cap;
    a->head = b;
    if (a->next_cap < (1u<<20)) a->next_cap <<= 1;
    return (u8*)(b + 1);
}

/* ============================ JSON parse tree ============================ */

typedef struct JVal JVal;
struct JVal {
    u8        type;            /* AVarType */
    u32       n;               /* object field count / array element count */
    const u8* sb;              /* string payload bytes (input or arena) */
    u32       slen;
    i64       i;               /* I64 */
    double    d;               /* F64 */
    JVal**    kids;            /* children (array order / object order) */
    const u8** names;          /* object only: field names parallel to kids */
    u32*      nlens;
};

typedef struct JName { const u8* s; u32 len; } JName;

typedef struct JP {
    const u8*   p;
    const u8*   end;
    AVarArena*  ar;
    int         depth;
} JP;

static void* jalloc(AVarArena* ar, size_t n){ return a_var_arena_bytes(ar, n); }

static JVal* jnew(AVarArena* ar, u8 type){
    JVal* v = (JVal*)jalloc(ar, sizeof *v);
    if (!v) return NULL;
    memset(v, 0, sizeof *v);
    v->type = type;
    return v;
}

static void jskip_ws(JP* jp){
    while (jp->p < jp->end){
        u8 c = *jp->p;
        if (c==' '||c=='\t'||c=='\n'||c=='\r') jp->p++;
        else break;   /* RFC 8259: exactly these four are whitespace */
    }
}

/* --- strings --- */

/* decode one \uXXXX; hex must be exactly 4 hex digits */
static int jhex4(const u8* p, u32* out){
    u32 v = 0;
    for (int i=0;i<4;i++){
        u8 c = p[i];
        v <<= 4;
        if (c>='0'&&c<='9') v |= (u32)(c-'0');
        else if (c>='a'&&c<='f') v |= (u32)(c-'a'+10);
        else if (c>='A'&&c<='F') v |= (u32)(c-'A'+10);
        else return A_ERR_CORRUPT;
    }
    *out = v;
    return A_OK;
}

static void utf8_put(u8* dst, u32* at, u32 cp){
    /* v2.1.2 (BUG-V2, documented-invariant per the file's own suggested
     * fix): SAFETY CONTRACT — no explicit cap check by design. The only
     * caller (the JSON string unescape) guarantees the unescaped output
     * is NEVER longer than the escaped input consumed for it: \uXXXX = 6
     * input bytes -> <=4 output; surrogate pairs = 12 -> 4; every other
     * escape = 2 -> 1; raw runs pass utf8_check first (byte-identical
     * length). dst is sized from the ESCAPED length by the caller; any
     * new caller must preserve this invariant or add its own bound. */
    u8* q = dst + *at;
    if (cp < 0x80){ q[0]=(u8)cp; *at += 1; }
    else if (cp < 0x800){ q[0]=(u8)(0xC0|(cp>>6)); q[1]=(u8)(0x80|(cp&0x3F)); *at += 2; }
    else if (cp < 0x10000){ q[0]=(u8)(0xE0|(cp>>12)); q[1]=(u8)(0x80|((cp>>6)&0x3F)); q[2]=(u8)(0x80|(cp&0x3F)); *at += 3; }
    else { q[0]=(u8)(0xF0|(cp>>18)); q[1]=(u8)(0x80|((cp>>12)&0x3F)); q[2]=(u8)(0x80|((cp>>6)&0x3F)); q[3]=(u8)(0x80|(cp&0x3F)); *at += 4; }
}

/* strict UTF-8 validation of a raw (non-escaped) run: minimal encodings
 * only; surrogates and > U+10FFFF rejected; truncated rejected */
static int utf8_check(const u8* p, u32 n){
    u32 i = 0;
    while (i < n){
        u8 c = p[i];
        u32 need; u32 cp_min;
        if (c < 0x80){ i++; continue; }
        else if ((c & 0xE0)==0xC0){ need=1; cp_min=0x80; }
        else if ((c & 0xF0)==0xE0){ need=2; cp_min=0x800; }
        else if ((c & 0xF8)==0xF0){ need=3; cp_min=0x10000; }
        else return A_ERR_CORRUPT;
        if (i + need >= n) return A_ERR_CORRUPT;   /* truncated sequence */
        u32 cp = (u32)(c & (u8)(0x7F >> need));
        for (u32 k=1;k<=need;k++){
            u8 cc = p[i+k];
            if ((cc & 0xC0)!=0x80) return A_ERR_CORRUPT;
            cp = (cp<<6) | (u32)(cc & 0x3F);
        }
        if (cp < cp_min) return A_ERR_CORRUPT;              /* overlong */
        if (cp >= 0xD800 && cp <= 0xDFFF) return A_ERR_CORRUPT;
        if (cp > 0x10FFFF) return A_ERR_CORRUPT;
        i += need + 1;
    }
    return A_OK;
}

/* parse a JSON string starting at the opening quote. On success *out
 * points at the unescaped bytes (zero-copy when no escapes are present)
 * and *olen is their length. */
static int jstring(JP* jp, const u8** out, u32* olen){
    if (jp->p >= jp->end || *jp->p != '"') return A_ERR_CORRUPT;
    jp->p++;
    const u8* s = jp->p;
    int esc = 0;
    while (jp->p < jp->end){
        u8 c = *jp->p;
        if (c=='"') break;
        if (c=='\\'){ esc = 1; jp->p++; if (jp->p >= jp->end) return A_ERR_CORRUPT; jp->p++; continue; }
        if (c < 0x20) return A_ERR_CORRUPT;   /* raw control char */
        jp->p++;
    }
    if (jp->p >= jp->end) return A_ERR_CORRUPT;   /* unterminated */
    u32 rawlen = (u32)(jp->p - s);
    if (rawlen > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;   /* can't fit any variant */
    if (!esc){
        int rc = utf8_check(s, rawlen);
        if (rc) return rc;
        jp->p++;               /* closing quote */
        *out = s; *olen = rawlen;
        return A_OK;
    }
    /* escaped: unescape into the arena (bounds: decoded <= rawlen*3) */
    size_t cap = (size_t)rawlen*3 + 1;
    u8* dst = (u8*)jalloc(jp->ar, cap);
    if (!dst) return A_ERR_NOMEM;
    u32 at = 0;
    const u8* q = s;
    const u8* send = s + rawlen;
    while (q < send){
        if (*q != '\\'){ dst[at++] = *q++; continue; }
        q++;
        if (q >= send) return A_ERR_CORRUPT;
        u8 e = *q++;
        switch (e){
            case '"':  dst[at++]='"';  break;
            case '\\': dst[at++]='\\'; break;
            case '/':  dst[at++]='/';  break;
            case 'b':  dst[at++]='\b'; break;
            case 'f':  dst[at++]='\f'; break;
            case 'n':  dst[at++]='\n'; break;
            case 'r':  dst[at++]='\r'; break;
            case 't':  dst[at++]='\t'; break;
            case 'u': {
                if (q + 4 > send) return A_ERR_CORRUPT;
                u32 cp;
                int rc = jhex4(q, &cp);
                if (rc) return rc;
                q += 4;
                if (cp >= 0xDC00 && cp <= 0xDFFF) return A_ERR_CORRUPT; /* lone low */
                if (cp >= 0xD800 && cp <= 0xDBFF){
                    /* must be followed by \uDC00..\uDFFF */
                    if (q + 6 > send || q[0]!='\\' || q[1]!='u') return A_ERR_CORRUPT;
                    u32 lo;
                    rc = jhex4(q+2, &lo);
                    if (rc) return rc;
                    if (lo < 0xDC00 || lo > 0xDFFF) return A_ERR_CORRUPT;
                    q += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                utf8_put(dst, &at, cp);
                break;
            }
            default: return A_ERR_CORRUPT;
        }
    }
    jp->p++;               /* closing quote */
    int rc = utf8_check(dst, at);
    if (rc) return rc;
    *out = dst; *olen = at;
    return A_OK;
}

/* --- numbers --- */

/* strict JSON number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)? */
static int jnum(JP* jp, JVal* v){
    const u8* s = jp->p;
    const u8* q = s;
    if (q < jp->end && *q=='-') q++;
    if (q >= jp->end || !(*q>='0'&&*q<='9')) return A_ERR_CORRUPT;
    int pure_int = 1;
    if (*q=='0'){
        q++;
        if (q < jp->end && (*q>='0'&&*q<='9')) return A_ERR_CORRUPT;  /* leading zero */
    } else {
        while (q < jp->end && *q>='0'&&*q<='9') q++;
    }
    if (q < jp->end && *q=='.'){
        pure_int = 0; q++;
        if (q >= jp->end || !(*q>='0'&&*q<='9')) return A_ERR_CORRUPT;
        while (q < jp->end && *q>='0'&&*q<='9') q++;
    }
    if (q < jp->end && (*q=='e'||*q=='E')){
        pure_int = 0; q++;
        if (q < jp->end && (*q=='+'||*q=='-')) q++;
        if (q >= jp->end || !(*q>='0'&&*q<='9')) return A_ERR_CORRUPT;
        while (q < jp->end && *q>='0'&&*q<='9') q++;
    }
    u32 tlen = (u32)(q - s);
    int neg = (s[0]=='-');

    if (pure_int){
        /* accumulate the digit run into u64 with overflow detection */
        const u8* d = s + (neg ? 1 : 0);
        const u8* dend = s + tlen;
        u64 acc = 0;
        int ovf = 0;
        while (d < dend){
            u64 dig = (u64)(*d - '0');
            if (acc > (A_U64_MAX - dig) / 10) { ovf = 1; break; }
            acc = acc*10 + dig;
            d++;
        }
        if (!ovf){
            /* value fits u64; check the i64 range, then the IEEE
             * interchange boundary |v| <= 2^53 */
            i64 iv = 0;
            int fits = 1;
            if (neg){
                if (acc > 0x8000000000000000ull) fits = 0;
                else { u64 uv = 0 - acc; memcpy(&iv, &uv, 8); } /* handles i64 min */
            } else {
                if (acc > 0x7FFFFFFFFFFFFFFFull) fits = 0;
                else iv = (i64)acc;
            }
            if (fits && iv >= -9007199254740992LL && iv <= 9007199254740992LL){
                v->type = AVAR_I64; v->i = iv;
                jp->p = q;
                return A_OK;
            }
            /* else: fall through to the f64 path via strtod on the token */
        }
    }

    /* f64 path: strtod on an arena-copied NUL-terminated token. The
     * process never calls setlocale, so this stays "C" locale. */
    if (tlen > 4096) return A_ERR_TOOBIG;
    char* tok = (char*)jalloc(jp->ar, tlen + 1);
    if (!tok) return A_ERR_NOMEM;
    memcpy(tok, s, tlen);
    tok[tlen] = 0;
    char* endp = NULL;
    double dv = strtod(tok, &endp);
    if (endp != tok + tlen) return A_ERR_CORRUPT;
    if (!isfinite(dv)) return A_ERR_CORRUPT;   /* 1e999 etc.: finite only */
    v->type = AVAR_F64; v->d = dv;
    jp->p = q;
    return A_OK;
}

/* --- values --- */

static int jvalue(JP* jp, JVal** out);

static int jarray(JP* jp, JVal* v){
    jp->p++;   /* '[' */
    jskip_ws(jp);
    if (jp->p < jp->end && *jp->p==']'){ jp->p++; return A_OK; }
    u32 cap = 8;
    JVal** kids = (JVal**)jalloc(jp->ar, cap * sizeof *kids);
    if (!kids) return A_ERR_NOMEM;
    u32 n = 0;
    for (;;){
        jskip_ws(jp);
        JVal* kid = NULL;
        int rc = jvalue(jp, &kid);
        if (rc) return rc;
        if (n == cap){
            cap *= 2;
            JVal** nk = (JVal**)jalloc(jp->ar, cap * sizeof *nk);
            if (!nk) return A_ERR_NOMEM;
            memcpy(nk, kids, n * sizeof *nk);
            kids = nk;
        }
        kids[n++] = kid;
        if (n > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;   /* fan-out cap: every
                                                          * element costs >= 8
                                                          * output bytes */
        jskip_ws(jp);
        if (jp->p >= jp->end) return A_ERR_CORRUPT;
        if (*jp->p == ','){ jp->p++; continue; }
        if (*jp->p == ']'){ jp->p++; break; }
        return A_ERR_CORRUPT;   /* trailing garbage inside array */
    }
    v->kids = kids; v->n = n;
    return A_OK;
}

static int jobject(JP* jp, JVal* v){
    jp->p++;   /* '{' */
    jskip_ws(jp);
    if (jp->p < jp->end && *jp->p=='}'){ jp->p++; return A_OK; }
    u32 cap = 8;
    JVal** kids = (JVal**)jalloc(jp->ar, cap * sizeof *kids);
    const u8** names = (const u8**)jalloc(jp->ar, cap * sizeof *names);
    u32* nlens = (u32*)jalloc(jp->ar, cap * sizeof *nlens);
    if (!kids || !names || !nlens) return A_ERR_NOMEM;
    u32 n = 0;
    for (;;){
        jskip_ws(jp);
        const u8* nm = NULL; u32 nlen = 0;
        int rc = jstring(jp, &nm, &nlen);
        if (rc) return rc;
        jskip_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') return A_ERR_CORRUPT;
        jp->p++;
        jskip_ws(jp);
        JVal* kid = NULL;
        rc = jvalue(jp, &kid);
        if (rc) return rc;
        if (n == cap){
            cap *= 2;
            JVal** nk = (JVal**)jalloc(jp->ar, cap * sizeof *nk);
            const u8** nn = (const u8**)jalloc(jp->ar, cap * sizeof *nn);
            u32* nl = (u32*)jalloc(jp->ar, cap * sizeof *nl);
            if (!nk || !nn || !nl) return A_ERR_NOMEM;
            memcpy(nk, kids, n * sizeof *nk);
            memcpy(nn, names, n * sizeof *nn);
            memcpy(nl, nlens, n * sizeof *nl);
            kids = nk; names = nn; nlens = nl;
        }
        /* duplicate keys: strict parser rejects (RFC: names SHOULD be
         * unique; silent last-wins would make shredding stats lie) */
        for (u32 i=0;i<n;i++){
            if (nlens[i]==nlen && memcmp(names[i], nm, nlen)==0)
                return A_ERR_CORRUPT;
        }
        kids[n] = kid; names[n] = nm; nlens[n] = nlen; n++;
        if (n > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;   /* fan-out cap (see jarray) */
        jskip_ws(jp);
        if (jp->p >= jp->end) return A_ERR_CORRUPT;
        if (*jp->p == ','){ jp->p++; continue; }
        if (*jp->p == '}'){ jp->p++; break; }
        return A_ERR_CORRUPT;   /* trailing comma / garbage */
    }
    v->kids = kids; v->names = names; v->nlens = nlens; v->n = n;
    return A_OK;
}

static int jvalue(JP* jp, JVal** out){
    jskip_ws(jp);
    if (jp->p >= jp->end) return A_ERR_CORRUPT;
    if (jp->depth >= 64) return A_ERR_TOOBIG;   /* nesting cap */
    u8 c = *jp->p;
    int rc = A_OK;
    if (c=='{'){
        JVal* v = jnew(jp->ar, AVAR_OBJ);
        if (!v) return A_ERR_NOMEM;
        jp->depth++;
        rc = jobject(jp, v);
        jp->depth--;
        *out = v;
        return rc;
    }
    if (c=='['){
        JVal* v = jnew(jp->ar, AVAR_ARR);
        if (!v) return A_ERR_NOMEM;
        jp->depth++;
        rc = jarray(jp, v);
        jp->depth--;
        *out = v;
        return rc;
    }
    if (c=='"'){
        JVal* v = jnew(jp->ar, AVAR_STR);
        if (!v) return A_ERR_NOMEM;
        rc = jstring(jp, &v->sb, &v->slen);
        *out = v;
        return rc;
    }
    if (c=='t' && jp->end - jp->p >= 4 && memcmp(jp->p,"true",4)==0){
        JVal* v = jnew(jp->ar, AVAR_BOOL);
        if (!v) return A_ERR_NOMEM;
        v->i = 1; jp->p += 4; *out = v;
        return A_OK;
    }
    if (c=='f' && jp->end - jp->p >= 5 && memcmp(jp->p,"false",5)==0){
        JVal* v = jnew(jp->ar, AVAR_BOOL);
        if (!v) return A_ERR_NOMEM;
        v->i = 0; jp->p += 5; *out = v;
        return A_OK;
    }
    if (c=='n' && jp->end - jp->p >= 4 && memcmp(jp->p,"null",4)==0){
        JVal* v = jnew(jp->ar, AVAR_NULL);
        if (!v) return A_ERR_NOMEM;
        jp->p += 4; *out = v;
        return A_OK;
    }
    if (c=='-' || (c>='0'&&c<='9')){
        JVal* v = jnew(jp->ar, AVAR_F64);
        if (!v) return A_ERR_NOMEM;
        rc = jnum(jp, v);
        *out = v;
        return rc;
    }
    return A_ERR_CORRUPT;
}

static int jparse(const char* json, u32 len, AVarArena* ar, JVal** root){
    if (!json || len==0) return A_ERR_CORRUPT;
    JP jp = { (const u8*)json, (const u8*)json + len, ar, 0 };
    jskip_ws(&jp);
    int rc = jvalue(&jp, root);
    if (rc) return rc;
    jskip_ws(&jp);
    if (jp.p != jp.end) return A_ERR_CORRUPT;   /* trailing garbage */
    return A_OK;
}

/* ============================== encoding ============================== */

static int jname_cmp(const void* a, const void* b){
    const JName* x = (const JName*)a;
    const JName* y = (const JName*)b;
    u32 m = a_min_u32(x->len, y->len);
    int c = memcmp(x->s, y->s, m);
    if (c) return c;
    return x->len < y->len ? -1 : x->len > y->len ? 1 : 0;
}

static int jname_eq(const JName* x, const JName* y){
    return x->len==y->len && memcmp(x->s, y->s, x->len)==0;
}

/* collect every object-field name in the document (dups allowed here) */
static int names_collect(const JVal* v, AVarArena* ar, JName** arr, u32* n, u32* cap){
    if (v->type==AVAR_OBJ){
        for (u32 i=0;i<v->n;i++){
            if (*n == *cap){
                u32 nc = *cap ? *cap*2 : 16;
                JName* na = (JName*)jalloc(ar, nc * sizeof *na);
                if (!na) return A_ERR_NOMEM;
                if (*n) memcpy(na, *arr, *n * sizeof *na);   /* NULL,0 on first */
                *arr = na; *cap = nc;
            }
            (*arr)[*n].s = v->names[i];
            (*arr)[*n].len = v->nlens[i];
            (*n)++;
        }
        for (u32 i=0;i<v->n;i++){
            int rc = names_collect(v->kids[i], ar, arr, n, cap);
            if (rc) return rc;
        }
    } else if (v->type==AVAR_ARR){
        for (u32 i=0;i<v->n;i++){
            int rc = names_collect(v->kids[i], ar, arr, n, cap);
            if (rc) return rc;
        }
    }
    return A_OK;
}

typedef struct Enc {
    JName* names;      /* sorted, unique */
    u32    n_names;
} Enc;

static int name_id(const Enc* e, const u8* s, u32 len, u32* id_out){
    u32 lo = 0, hi = e->n_names;
    while (lo < hi){
        u32 mid = (lo+hi)/2;
        u32 m = a_min_u32(e->names[mid].len, len);
        int c = memcmp(e->names[mid].s, s, m);
        if (c==0) c = e->names[mid].len < len ? -1 : e->names[mid].len > len ? 1 : 0;
        if (c < 0) lo = mid+1;
        else if (c > 0) hi = mid;
        else { *id_out = mid; return A_OK; }
    }
    return A_ERR_NOTFOUND;   /* unreachable for self-produced encodings */
}

static u64 vsize(const JVal* v){
    /* v2.1.2 (bug-hunt engine-08): the per-node (u32) cast truncated any
     * subtree whose encoded size crossed 4 GiB — the root's vsize wrapped
     * small, `total` passed the A_VAR_MAX_BYTES cap, the buffer was
     * realloc'd to the wrapped size and vemit wrote the real gigabytes
     * into it (the drift check ran only after the writes). u64 end to
     * end: the cap check now sees the true size and refuses TOOBIG. */
    switch (v->type){
        case AVAR_NULL: return 1;
        case AVAR_BOOL: return 2;
        case AVAR_I64:  return 9;
        case AVAR_F64:  return 9;
        case AVAR_STR:  return 5 + (u64)v->slen;
        case AVAR_BIN:  return 5 + (u64)v->slen;
        case AVAR_OBJ: {
            u64 s = 5 + 11ull * v->n;
            for (u32 i=0;i<v->n;i++) s += vsize(v->kids[i]);
            return s;
        }
        case AVAR_ARR: {
            u64 s = 5 + 8ull * v->n;
            for (u32 i=0;i<v->n;i++) s += vsize(v->kids[i]);
            return s;
        }
    }
    return 0;
}

typedef struct OFE { u16 id; u8 tag; u32 idx; } OFE;   /* object field entry */

static int ofe_cmp(const void* a, const void* b){
    const OFE* x = (const OFE*)a;
    const OFE* y = (const OFE*)b;
    return x->id < y->id ? -1 : x->id > y->id ? 1 : (x->idx < y->idx ? -1 : 1);
}

static int vemit(const Enc* e, const JVal* v, u8* vals0, u8** cur, AVarArena* ar);

static int vemit_obj(const Enc* e, const JVal* v, u8* vals0, u8** cur, AVarArena* ar){
    u8* h = *cur;
    *cur += 5 + 11ull * v->n;              /* reserve header + directory */
    OFE* ofe = NULL;
    if (v->n){
        ofe = (OFE*)jalloc(ar, v->n * sizeof *ofe);
        if (!ofe) return A_ERR_NOMEM;
        for (u32 i=0;i<v->n;i++){
            u32 id;
            int rc = name_id(e, v->names[i], v->nlens[i], &id);
            if (rc) return rc;
            if (id > 0xFFFF) return A_ERR_TOOBIG;
            ofe[i].id = (u16)id;
            ofe[i].tag = v->kids[i]->type;
            ofe[i].idx = i;
        }
        qsort(ofe, v->n, sizeof *ofe, ofe_cmp);
        for (u32 i=1;i<v->n;i++)
            if (ofe[i].id == ofe[i-1].id) return A_ERR_CORRUPT; /* dup name */
    }
    u16 base = v->n ? ofe[0].id : 0;
    h[0] = AVAR_OBJ;
    a_put_le16(h+1, base);
    a_put_le16(h+3, (u16)v->n);
    for (u32 i=0;i<v->n;i++){
        u8* ent = h + 5 + 11ull*i;
        u64 off = (u64)(*cur - vals0);
        u64 vlen = vsize(v->kids[ofe[i].idx]);
        if (off + vlen > 0xFFFFFFFFull) return A_ERR_TOOBIG;
        a_put_le16(ent, ofe[i].id);
        ent[2] = ofe[i].tag;
        a_put_le32(ent+3, (u32)off);
        a_put_le32(ent+7, (u32)vlen);
        int rc = vemit(e, v->kids[ofe[i].idx], vals0, cur, ar);
        if (rc) return rc;
    }
    return A_OK;
}

static int vemit_arr(const Enc* e, const JVal* v, u8* vals0, u8** cur, AVarArena* ar){
    u8* h = *cur;
    *cur += 5 + 8ull * v->n;
    h[0] = AVAR_ARR;
    a_put_le32(h+1, v->n);
    for (u32 i=0;i<v->n;i++){
        u8* ent = h + 5 + 8ull*i;
        u64 off = (u64)(*cur - vals0);
        u64 vlen = vsize(v->kids[i]);
        if (off + vlen > 0xFFFFFFFFull) return A_ERR_TOOBIG;
        a_put_le32(ent,   (u32)off);
        a_put_le32(ent+4, (u32)vlen);
        int rc = vemit(e, v->kids[i], vals0, cur, ar);
        if (rc) return rc;
    }
    return A_OK;
}

static int vemit(const Enc* e, const JVal* v, u8* vals0, u8** cur, AVarArena* ar){
    switch (v->type){
        case AVAR_NULL: (*cur)[0]=AVAR_NULL; (*cur)++; return A_OK;
        case AVAR_BOOL: (*cur)[0]=AVAR_BOOL; (*cur)[1]=(u8)(v->i?1:0); (*cur)+=2; return A_OK;
        case AVAR_I64: {
            (*cur)[0]=AVAR_I64;
            u64 uv; memcpy(&uv, &v->i, 8);
            a_put_le64(*cur+1, uv);
            *cur += 9;
            return A_OK;
        }
        case AVAR_F64: {
            (*cur)[0]=AVAR_F64;
            u64 uv; memcpy(&uv, &v->d, 8);
            a_put_le64(*cur+1, uv);
            *cur += 9;
            return A_OK;
        }
        case AVAR_STR:
        case AVAR_BIN: {
            (*cur)[0]=v->type;
            a_put_le32(*cur+1, v->slen);
            if (v->slen) memcpy(*cur+5, v->sb, v->slen);
            *cur += 5 + (size_t)v->slen;
            return A_OK;
        }
        case AVAR_OBJ: return vemit_obj(e, v, vals0, cur, ar);
        case AVAR_ARR: return vemit_arr(e, v, vals0, cur, ar);
    }
    return A_ERR_CORRUPT;
}

/* build the sorted unique name dictionary + metadata size */
static int enc_prepare(JVal* root, AVarArena* ar, Enc* e, u32* meta_size){
    JName* arr = NULL; u32 n = 0, cap = 0;
    int rc = names_collect(root, ar, &arr, &n, &cap);
    if (rc) return rc;
    if (n == 0){
        e->names = NULL; e->n_names = 0;
        *meta_size = 4;
        return A_OK;
    }
    qsort(arr, n, sizeof *arr, jname_cmp);
    /* in-place unique */
    u32 u = 0;
    for (u32 i=0;i<n;i++){
        if (u==0 || !jname_eq(&arr[u-1], &arr[i]))
            arr[u++] = arr[i];
    }
    if (u > 0xFFFF) return A_ERR_TOOBIG;   /* field ids are u16 */
    e->names = arr; e->n_names = u;
    u32 sz = 4 + 4*u;
    for (u32 i=0;i<u;i++) sz += 2 + arr[i].len;
    *meta_size = sz;
    return A_OK;
}

int a_variant_from_json(const char* json, u32 len,
                        u8** out, u32* cap_io, u32* out_len, AVarArena* ar){
    if (!json || !out || !cap_io || !out_len || !ar) return A_ERR_CORRUPT;
    JVal* root = NULL;
    int rc = jparse(json, len, ar, &root);
    if (rc) return rc;
    Enc e; u32 meta_size = 0;
    rc = enc_prepare(root, ar, &e, &meta_size);
    if (rc) return rc;
    u64 total = 4ull + meta_size + vsize(root);
    if (meta_size > 0xFFFF) return A_ERR_TOOBIG;
    if (total > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;
    if (!*out || *cap_io < (u32)total){
        u8* nb = (u8*)realloc(*out, (size_t)total);
        if (!nb) return A_ERR_NOMEM;
        *out = nb;
        *cap_io = (u32)total;
    }
    u8* buf = *out;
    buf[0] = 0x01;                       /* version */
    buf[1] = 0x00;                       /* flags */
    a_put_le16(buf+2, (u16)meta_size);

    /* metadata: u32 n, u32 offsets[n] (relative to the entries area),
     * then per name u16 len + bytes */
    u8* mp = buf + 4;
    a_put_le32(mp, e.n_names);
    u8* ents = mp + 4 + 4ull*e.n_names;
    u8* ep = ents;
    for (u32 i=0;i<e.n_names;i++){
        a_put_le32(mp + 4 + 4ull*i, (u32)(ep - ents));
        a_put_le16(ep, (u16)e.names[i].len);
        ep += 2;
        memcpy(ep, e.names[i].s, e.names[i].len);
        ep += e.names[i].len;
    }

    u8* vals0 = buf + 4 + meta_size;
    u8* cur = vals0;
    rc = vemit(&e, root, vals0, &cur, ar);
    if (rc) return rc;
    if ((u64)(cur - buf) != total) return A_ERR_CORRUPT;   /* size walk vs emit drift */
    *out_len = (u32)total;
    return A_OK;
}

/* ============================ binary navigation ============================ */

static int vhdr(const u8* var, u32 len, const u8** vals, u32* vals_len){
    if (!var || len < 4) return A_ERR_CORRUPT;
    if (var[0] != 0x01 || var[1] != 0x00) return A_ERR_CORRUPT;
    u32 meta = a_get_le16(var+2);
    if (len < 4 + meta) return A_ERR_CORRUPT;
    *vals = var + 4 + meta;
    *vals_len = len - 4 - meta;
    return A_OK;
}

/* v2.1.2 (bug-hunt engine-10): the metadata section is stable-storage
 * bytes (the chaos bitflip model) and peer-writable through replicated
 * writes — vhdr checked only that the section FIT; the directory inside
 * (n_names, per-name offsets, name lengths) was trusted blindly, so a
 * corrupt n computed pointers 16 GiB past the buffer and every consumer
 * read OOB. meta_name_ok validates one directory probe against the
 * ACTUAL buffer end in O(1); both navigators route through it. */
static int meta_hdr_ok(const u8* var, u32 len, u32* n_out){
    if (len < 8) return 0;
    u32 meta = a_get_le16(var+2);      /* section length; spans [4, 4+meta) */
    if (meta < 4) return 0;            /* holds at least the n_names word */
    if ((u64)4 + meta > (u64)len) return 0;
    u32 n = a_get_le32(var+4);
    if (4ull + 4ull*n > (u64)meta) return 0;   /* offsets table fits */
    *n_out = n;
    return 1;
}

static int meta_name_ok(const u8* var, u32 len, u32 id,
                        const u8** s, u32* slen){
    u32 n;
    if (!meta_hdr_ok(var, len, &n) || id >= n) return 0;
    u32 meta = a_get_le16(var+2);
    u32 off = a_get_le32(var + 8 + 4ull*id);
    u64 pos = 4ull + 4ull + 4ull*n + (u64)off;  /* absolute name position */
    if (pos + 2 > 4ull + (u64)meta) return 0;
    u32 l = a_get_le16(var + pos);
    if (pos + 2 + (u64)l > 4ull + (u64)meta) return 0;
    *s = var + pos + 2;
    *slen = l;
    return 1;
}

/* name i's bytes (points into the variant buffer) */
static int meta_name_at(const u8* var, u32 len, u32 id, const u8** s, u32* slen){
    if (!meta_name_ok(var, len, id, s, slen)) return A_ERR_CORRUPT;
    return A_OK;
}

/* binary search: name -> field id (O(log k) probes) */
static int meta_name_id(const u8* var, u32 len, const u8* s, u32 slen, u32* id_out){
    u32 n;
    if (!meta_hdr_ok(var, len, &n)) return A_ERR_CORRUPT;
    u32 lo = 0, hi = n;
    while (lo < hi){
        u32 mid = (lo+hi)/2;
        const u8* p; u32 ml;
        if (!meta_name_ok(var, len, mid, &p, &ml)) return A_ERR_CORRUPT;
        u32 m = a_min_u32(ml, slen);
        int c = memcmp(p, s, m);
        if (c==0) c = ml < slen ? -1 : ml > slen ? 1 : 0;
        if (c < 0) lo = mid+1;
        else if (c > 0) hi = mid;
        else { *id_out = mid; return A_OK; }
    }
    return A_ERR_NOTFOUND;
}

int a_variant_get(const u8* var, u32 len, const char* path,
                  AVarType* type_out,
                  u64* int_out, double* dbl_out,
                  const u8** str_out, u32* str_len){
    if (!var || !path) return A_ERR_CORRUPT;
    const u8* vals; u32 vsz;
    int rc = vhdr(var, len, &vals, &vsz);
    if (rc) return rc;
    u64 off = 0;            /* current node: offset within the value section */
    u64 vlen = vsz;
    const char* p = path;
    int first = 1;
    for (;;){
        if (vlen < 1 || off + vlen > vsz) return A_ERR_CORRUPT;
        u8 tag = vals[off];
        /* parse one path segment: `name` or `[digits]`; a '.' separator
         * may precede any segment but the first */
        if (*p == 0) break;
        if (*p == '.'){
            if (first) return A_ERR_NOTFOUND;          /* leading dot */
            p++;
            if (*p == 0 || *p == '.') return A_ERR_NOTFOUND;  /* "a." / "a..b" */
        }
        first = 0;
        u64 noff = 0;                 /* child offset */
        u64 nlen = 0;
        if (*p == '['){
            p++;
            if (!(*p >= '0' && *p <= '9')) return A_ERR_NOTFOUND;
            u64 idx = 0;
            while (*p >= '0' && *p <= '9'){
                if (idx > (A_U64_MAX - (u64)(*p-'0')) / 10) return A_ERR_NOTFOUND;
                idx = idx*10 + (u64)(*p - '0');
                p++;
            }
            if (*p != ']') return A_ERR_NOTFOUND;
            p++;
            if (tag != AVAR_ARR) return A_ERR_NOTFOUND;
            if (5 + 8ull*(idx+1) > vlen) return A_ERR_NOTFOUND;
            u32 cnt = a_get_le32(vals+off+1);
            if (idx >= cnt) return A_ERR_NOTFOUND;
            const u8* ent = vals + off + 5 + 8ull*idx;
            noff = a_get_le32(ent);
            nlen = a_get_le32(ent+4);
        } else {
            const char* s = p;
            while (*p && *p != '.' && *p != '[') p++;
            u32 slen = (u32)(p - s);
            if (slen == 0) return A_ERR_NOTFOUND;   /* "" segment or ".." */
            if (tag != AVAR_OBJ) return A_ERR_NOTFOUND;
            u32 id;
            if (meta_name_id(var, len, (const u8*)s, slen, &id) != A_OK) return A_ERR_NOTFOUND;
            if (5 > vlen) return A_ERR_CORRUPT;
            u32 cnt = a_get_le16(vals+off+3);
            if (5 + 11ull*cnt > vlen) return A_ERR_CORRUPT;
            /* binary search directory by absolute id */
            u32 lo = 0, hi = cnt;
            int found = 0;
            u64 fo = 0, fl = 0; u8 ftag = 0;
            while (lo < hi){
                u32 mid = (lo+hi)/2;
                const u8* ent = vals + off + 5 + 11ull*mid;
                u32 fid = a_get_le16(ent);
                if (fid < id) lo = mid+1;
                else if (fid > id) hi = mid;
                else {
                    ftag = ent[2];
                    fo = a_get_le32(ent+3);
                    fl = a_get_le32(ent+7);
                    found = 1;
                    break;
                }
            }
            if (!found) return A_ERR_NOTFOUND;
            noff = fo; nlen = fl; (void)ftag;
        }
        if (noff + nlen > vsz) return A_ERR_CORRUPT;
        off = noff; vlen = nlen;
    }
    /* leaf: report type + value */
    if (vlen < 1 || off + vlen > vsz) return A_ERR_CORRUPT;
    u8 tag = vals[off];
    if (type_out) *type_out = (AVarType)tag;
    switch (tag){
        case AVAR_NULL: return A_OK;
        case AVAR_BOOL:
            if (vlen < 2) return A_ERR_CORRUPT;
            if (int_out) *int_out = vals[off+1] ? 1 : 0;
            return A_OK;
        case AVAR_I64: {
            if (vlen < 9) return A_ERR_CORRUPT;
            u64 uv = a_get_le64(vals+off+1);
            i64 iv; memcpy(&iv, &uv, 8);
            if (int_out) *int_out = (u64)iv;
            return A_OK;
        }
        case AVAR_F64: {
            if (vlen < 9) return A_ERR_CORRUPT;
            u64 uv = a_get_le64(vals+off+1);
            double dv; memcpy(&dv, &uv, 8);
            if (dbl_out) *dbl_out = dv;
            return A_OK;
        }
        case AVAR_STR:
        case AVAR_BIN: {
            if (vlen < 5) return A_ERR_CORRUPT;
            u32 sl = a_get_le32(vals+off+1);
            if (5ull + sl > vlen) return A_ERR_CORRUPT;
            if (str_out) *str_out = vals + off + 5;
            if (str_len) *str_len = sl;
            return A_OK;
        }
        case AVAR_OBJ:
        case AVAR_ARR:
            return A_OK;   /* containers: type only */
    }
    return A_ERR_CORRUPT;
}

int a_variant_fields(const u8* var, u32 len, AVarFieldFn fn, void* ctx){
    if (!var || !fn) return A_ERR_CORRUPT;
    const u8* vals; u32 vsz;
    int rc = vhdr(var, len, &vals, &vsz);
    if (rc) return rc;
    if (vsz < 1 || vals[0] != AVAR_OBJ) return A_ERR_CORRUPT;
    u64 off = 0, vlen = vsz;
    u32 cnt = a_get_le16(vals+3);
    if (5 + 11ull*cnt > vsz) return A_ERR_CORRUPT;
    for (u32 i=0;i<cnt;i++){
        const u8* ent = vals + 5 + 11ull*i;
        u32 id = a_get_le16(ent);
        u8 tag = ent[2];
        u32 fo = a_get_le32(ent+3);
        u32 fl = a_get_le32(ent+7);
        const u8* nm; u32 nml;
        if (meta_name_at(var, len, id, &nm, &nml) != A_OK) return A_ERR_CORRUPT;
        /* v2.1.2 (bug-hunt engine-09): fo + fl was u32 arithmetic — a
         * near-u32-max fo wrapped the sum below vsz and the callback
         * received vals + fo, a pointer up to 4 GiB past the buffer.
         * The sibling navigator (a_variant_get) holds its offsets in
         * u64 locals; this one now does too. */
        if ((u64)fo + fl > vsz) return A_ERR_CORRUPT;
        int r = fn(ctx, (const char*)nm, nml, (AVarType)tag, vals + fo, fl);
        if (r) return r;
    }
    (void)off; (void)vlen;
    return A_OK;
}

/* ============================ shredding stats ============================ */

void a_varstats_init(AVarStats* st){
    if (st) memset(st, 0, sizeof *st);
}

/* stats keep the first 31 bytes of a name (AVarFieldStat.name[32] is
 * NUL-terminated, zero-padded so 32-byte compares are total); the
 * advisory match below compares that key */
static void stat_key(const char* name, u32 nlen, char out[32]){
    memset(out, 0, 32);
    u32 n = nlen < 31 ? nlen : 31;
    memcpy(out, name, n);
}

static void stat_bump(AVarStats* st, const char* name, u32 nlen, AVarType t){
    char key[32];
    stat_key(name, nlen, key);
    u32 slot = st->n_fields;
    for (u32 i=0;i<st->n_fields;i++){
        if (memcmp(st->fields[i].name, key, sizeof st->fields[i].name)==0){ slot = i; break; }
    }
    if (slot == st->n_fields){
        if (st->n_fields < 32){
            slot = st->n_fields++;
        } else {
            /* eviction: replace the LOWEST-count field; ties resolve to
             * the lowest slot index — fully deterministic */
            u32 victim = 0;
            for (u32 i=1;i<32;i++)
                if (st->fields[i].count < st->fields[victim].count) victim = i;
            slot = victim;
        }
        memset(&st->fields[slot], 0, sizeof st->fields[slot]);
        memcpy(st->fields[slot].name, key, sizeof st->fields[slot].name);
    }
    st->fields[slot].count++;
    st->fields[slot].type_counts[(u32)t < 8 ? (u32)t : 0]++;
}

int a_varstats_observe_json(AVarStats* st, AVarArena* ar, const char* json, u32 len){
    if (!st || !ar) return A_ERR_CORRUPT;
    JVal* root = NULL;
    int rc = jparse(json, len, ar, &root);
    if (rc) return rc;
    if (root->type != AVAR_OBJ) return A_ERR_CORRUPT;   /* shredding input = documents */
    for (u32 i=0;i<root->n;i++)
        stat_bump(st, (const char*)root->names[i], root->nlens[i], (AVarType)root->kids[i]->type);
    st->n_docs++;
    return A_OK;
}

int a_varstats_shred_field(const AVarStats* st, u32 field_idx,
                           double shred_min_frac, double type_stability_frac,
                           AVarType* dominant_out){
    if (!st || field_idx >= st->n_fields || st->n_docs == 0){
        if (dominant_out) *dominant_out = AVAR_NULL;
        return 0;
    }
    const AVarFieldStat* f = &st->fields[field_idx];
    /* dominant type: highest observation count; ties -> lowest enum */
    u32 best = 0;
    for (u32 t=1;t<8;t++)
        if (f->type_counts[t] > f->type_counts[best]) best = t;
    if (dominant_out) *dominant_out = (AVarType)best;
    double freq = (double)f->count / (double)st->n_docs;
    double stab = f->count ? (double)f->type_counts[best] / (double)f->count : 0.0;
    return freq >= shred_min_frac && stab >= type_stability_frac;
}

/* ============================ shredding ============================ */

/* module defaults for a_variant_shred (its signature has no thresholds) */
#define A_SHRED_MIN_FREQ   0.5
#define A_SHRED_TYPE_STAB  0.8

typedef struct ShredCol { u32 field_idx; AVarType dom; u32 count; } ShredCol;

int a_variant_shred(const AVarStats* st, AVarArena* ar,
                    const char* json, u32 len, AVarShredded* out){
    if (!st || !ar || !json || !out) return A_ERR_CORRUPT;
    memset(out, 0, sizeof *out);
    JVal* root = NULL;
    int rc = jparse(json, len, ar, &root);
    if (rc) return rc;
    if (root->type != AVAR_OBJ) return A_ERR_CORRUPT;

    /* pick up to 16 shred-eligible fields, ranked by observation count
     * descending, then by stats index ascending (deterministic order) */
    ShredCol cols[32]; u32 ncols = 0;
    for (u32 i=0;i<st->n_fields;i++){
        AVarType dom;
        if (!a_varstats_shred_field(st, i, A_SHRED_MIN_FREQ, A_SHRED_TYPE_STAB, &dom))
            continue;
        if (dom != AVAR_I64 && dom != AVAR_F64 && dom != AVAR_BOOL)
            continue;   /* only fixed-width columns shred; strings stay tail */
        cols[ncols].field_idx = i;
        cols[ncols].dom = dom;
        cols[ncols].count = st->fields[i].count;
        ncols++;
    }
    /* insertion sort by (count desc, idx asc) — n <= 32 */
    for (u32 i=1;i<ncols;i++){
        ShredCol c = cols[i];
        u32 j = i;
        while (j > 0 && (cols[j-1].count < c.count ||
                        (cols[j-1].count == c.count && cols[j-1].field_idx > c.field_idx))){
            cols[j] = cols[j-1];
            j--;
        }
        cols[j] = c;
    }
    if (ncols > 16) ncols = 16;

    out->n_cols = ncols;
    for (u32 i=0;i<ncols;i++) out->col_types[i] = cols[i].dom;

    /* fill columns from this document's top-level fields */
    for (u32 f=0; f<root->n; f++){
        const char* nm = (const char*)root->names[f];
        u32 nml = root->nlens[f];
        JVal* kid = root->kids[f];
        for (u32 c=0;c<ncols;c++){
            u32 fi = cols[c].field_idx;
            char key[32];
            stat_key(nm, nml, key);
            if (memcmp(st->fields[fi].name, key, sizeof key) != 0) continue;
            if ((AVarType)kid->type != cols[c].dom) continue;   /* type drift: tail serves */
            u64 bits = 0;
            if (kid->type == AVAR_I64){ u64 uv; memcpy(&uv, &kid->i, 8); bits = uv; }
            else if (kid->type == AVAR_BOOL) bits = kid->i ? 1 : 0;
            else if (kid->type == AVAR_F64){ memcpy(&bits, &kid->d, 8); }
            out->col_vals[c] = bits;
            out->col_present_bits |= (1u << c);
            break;
        }
    }

    /* tail: the full variant (readers consult columns first, then fall
     * back into the tail). Exact-size two-pass encode: no realloc on the
     * arena buffer. */
    Enc e; u32 meta_size = 0;
    rc = enc_prepare(root, ar, &e, &meta_size);
    if (rc) return rc;
    u64 total = 4ull + meta_size + vsize(root);
    if (meta_size > 0xFFFF || total > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;
    u8* tail = (u8*)a_var_arena_bytes(ar, (size_t)total);
    if (!tail) return A_ERR_NOMEM;
    tail[0] = 0x01; tail[1] = 0x00;
    a_put_le16(tail+2, (u16)meta_size);
    u8* mp = tail + 4;
    a_put_le32(mp, e.n_names);
    u8* ents = mp + 4 + 4ull*e.n_names;
    u8* ep = ents;
    for (u32 i=0;i<e.n_names;i++){
        a_put_le32(mp + 4 + 4ull*i, (u32)(ep - ents));
        a_put_le16(ep, (u16)e.names[i].len);
        ep += 2;
        memcpy(ep, e.names[i].s, e.names[i].len);
        ep += e.names[i].len;
    }
    u8* vals0 = tail + 4 + meta_size;
    u8* cur = vals0;
    rc = vemit(&e, root, vals0, &cur, ar);
    if (rc) return rc;
    if ((u64)(cur - tail) != total) return A_ERR_CORRUPT;
    out->tail = tail;
    out->tail_len = (u32)total;
    return A_OK;
}

void a_varshredded_free(AVarShredded* s){
    /* tail memory is arena-backed: it dies with the arena. Reset the
     * struct so stale pointers can't be used. */
    if (s) memset(s, 0, sizeof *s);
}

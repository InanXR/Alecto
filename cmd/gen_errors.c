/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* gen_errors.c — the catalog's generator (0.0.2 item-58 Δ5, the pillar).
 *
 * PostgreSQL's errcodes.txt pattern, zero-dep C17: tools/errors.src is
 * the single source; this binary emits the three artifacts —
 *   1. src/util/error_catalog.inc  (the g_cat table error.c includes)
 *   2. errors.json                 (the client-embeddable registry)
 *   3. docs/reference/ERRORS.md's  (the generated catalog table block,
 *      between the gen-errors markers; the prose is hand territory)
 * so the doc/catalog bidirectional gate is structurally true and the
 * never-renamed law has one point of enforcement.
 *
 * LAWS EMBEDDED HERE (a bad errors.src row fails the generation, not a
 * test three waves later):
 *   - ids strictly ascending 1..N, no gaps, no duplicates (A_EID_MAX,
 *     passed via --max from the live header, must equal N+1 — enum vs
 *     table drift is a generation error);
 *   - sqlstate is exactly 5 chars of [0-9A-Z] with a legal class letter;
 *   - severity is ERROR|FATAL|PANIC; legacy_retry is the frozen triple;
 *   - retry_class is one of the five; the legacy pair matches the
 *     documented derivation (never/correct_state->false, retry_same->
 *     true, wait->after_backoff, probe->false);
 *   - the wait class carries a nonzero after_ms, the others zero;
 *   - fix_action is one of the five kinds; probe rows carry the full
 *     probe payload (a SELECT template + both arms + the rationale)
 *     and the probe retry class; non-probe rows carry no probe fields;
 *   - fault_class is one of the three.
 *
 * Usage: gen_errors <errors.src> <out.inc> <out.json> <out.errors.md>
 *                   [--max A_EID_MAX_value]
 * Exit 0 on a clean generation; nonzero (loud stderr) on any violation.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int u32;

#define MAX_ROWS 256
#define FIELD_CAP 1024
#define NFIELDS  17

/* one parsed row; fields point into the row's OWN copy of its line
 * (the read loop reuses one fgets buffer — dangling pointers into it
 * are the classic generator bug; each row owns its text) */
typedef struct Row {
    u32  id;
    u32  cmt_before;        /* g_ncmt when this row parsed: its own
                             * comment block flows in front of it */
    char text[FIELD_CAP];   /* the owned line; f[] slices into it */
    char* f[NFIELDS];       /* the 17 fields, in errors.src's order */
} Row;

static Row g_rows[MAX_ROWS];
static u32 g_nrows;
static char (*g_cmt)[FIELD_CAP];
static u32 g_ncmt;
static int g_saw_sentinel;

static void die(const char* fmt, ...){
    va_list ap;
    fprintf(stderr, "gen_errors: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    exit(1);
}

static void* xmalloc(size_t n){
    void* p = malloc(n);
    if (!p) die("out of memory");
    return p;
}

/* strict field splitter on '|'; returns the field count */
static u32 split(char* line, char** f, u32 cap){
    u32 n = 1;
    f[0] = line;
    for (char* p = line; *p; p++){
        if (*p == '|'){
            *p = '\0';
            if (n >= cap) die("too many fields (max %u)", cap);
            f[n++] = p + 1;
        }
    }
    return n;
}

static int is_5code(const char* s){
    if (!s || strlen(s) != 5) return 0;
    for (int i = 0; i < 5; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'A' && s[i] <= 'Z'))) return 0;
    char cl = s[0];
    return (cl >= '0' && cl <= '9') || cl == 'H' || cl == 'S' ||
           cl == 'W' || cl == 'X';
}

static const char* sev_enum(const char* s){
    if (!strcmp(s, "ERROR")) return "A_ERRSEV_ERROR";
    if (!strcmp(s, "FATAL")) return "A_ERRSEV_FATAL";
    if (!strcmp(s, "PANIC")) return "A_ERRSEV_PANIC";
    return NULL;
}

static const char* retry_class_enum(const char* s){
    if (!strcmp(s, "never"))         return "A_RETRY_NEVER";
    if (!strcmp(s, "retry_same"))    return "A_RETRY_SAME";
    if (!strcmp(s, "wait"))          return "A_RETRY_WAIT";
    if (!strcmp(s, "correct_state")) return "A_RETRY_CORRECT_STATE";
    if (!strcmp(s, "probe"))         return "A_RETRY_PROBE";
    return NULL;
}

static const char* fix_action_enum(const char* s){
    if (!strcmp(s, "none"))       return "A_FIX_NONE";
    if (!strcmp(s, "rewrite"))    return "A_FIX_REWRITE";
    if (!strcmp(s, "retry_with")) return "A_FIX_RETRY_WITH";
    if (!strcmp(s, "param"))     return "A_FIX_PARAM";
    if (!strcmp(s, "probe"))     return "A_FIX_PROBE";
    return NULL;
}

static const char* fault_enum(const char* s){
    if (!strcmp(s, "client")) return "A_FAULT_CLIENT";
    if (!strcmp(s, "server")) return "A_FAULT_SERVER";
    if (!strcmp(s, "mixed"))  return "A_FAULT_MIXED";
    return NULL;
}

static const char* legacy_of(const char* cls, u32 after){
    if (!strcmp(cls, "retry_same")) return after ? "after_backoff" : "true";
    if (!strcmp(cls, "wait"))       return "after_backoff";
    return "false";         /* never, correct_state, probe */
}

/* Δ2's UPGRADE SET: the rows whose frozen legacy string deliberately
 * diverges from the class derivation (the taxonomy changed the
 * published advice). A row here is reviewed; a mismatch anywhere
 * else is a generation error. */
static int in_upgrade_set(u32 id){
    return id == 22 ||       /* E0022: "false" (alpha) -> wait (Δ2) */
           id == 37;         /* E0037: "false" -> wait (A30, item 55) */
}

/* C string escape; out must be comfortably larger than in */
static void c_escape(const char* in, char* out, u32 cap){
    u32 o = 0;
    for (const char* p = in; *p; p++){
        const char* rep;
        char one[2] = { *p, 0 };
        if (*p == '"') rep = "\\\"";
        else if (*p == '\\') rep = "\\\\";
        else if (*p == '\n') rep = "\\n";
        else rep = one;
        u32 rl = (u32)strlen(rep);
        if (o + rl + 1 >= cap) die("escape overflow");
        memcpy(out + o, rep, rl);
        o += rl;
    }
    out[o] = '\0';
}

/* JSON string escape; returns 0 on cap miss */
static u32 j_escape(const char* in, char* out, u32 cap){
    u32 o = 0;
    for (const char* p = in; *p; p++){
        char tmp[8];
        u32 rl = 0;
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\'){ tmp[0]='\\'; tmp[1]=(char)c; rl=2; }
        else if (c == '\n'){ tmp[0]='\\'; tmp[1]='n'; rl=2; }
        else if (c < 0x20){ rl = (u32)snprintf(tmp, sizeof tmp, "\\u%04x", c); }
        else { tmp[0] = (char)c; rl = 1; }
        if (o + rl + 1 >= cap) return 0;
        memcpy(out + o, tmp, rl);
        o += rl;
    }
    out[o] = '\0';
    return o;
}

int main(int argc, char** argv){
    const char* in = NULL, *out_inc = NULL, *out_json = NULL, *out_md = NULL;
    u32 want_max = 0;
    for (int i = 1; i < argc; i++){
        if (!strcmp(argv[i], "--max") && i + 1 < argc)
            want_max = (u32)strtoul(argv[++i], NULL, 0);
        else if (!in) in = argv[i];
        else if (!out_inc) out_inc = argv[i];
        else if (!out_json) out_json = argv[i];
        else if (!out_md) out_md = argv[i];
    }
    if (!in || !out_inc || !out_json || !out_md){
        fprintf(stderr,
            "usage: gen_errors <errors.src> <out.inc> <out.json> "
            "<out.errors.md> [--max N]\n");
        return 2;
    }
    g_cmt = (char(*)[FIELD_CAP])xmalloc(MAX_ROWS * FIELD_CAP);

    FILE* f = fopen(in, "r");
    if (!f) die("cannot open %s", in);
    char line[FIELD_CAP];
    while (fgets(line, sizeof line, f)){
        u32 len = (u32)strlen(line);
        while (len && (line[len-1] == '\n' || line[len-1] == '\r'))
            line[--len] = '\0';
        if (!len) continue;
        if (line[0] == '#'){
            /* the @rows sentinel: file-doc above, provenance below */
            if (strstr(line, "@rows")){ g_ncmt = 0; g_saw_sentinel = 1; }
            else if (g_saw_sentinel){
                if (g_ncmt >= MAX_ROWS) die("too many comment lines");
                snprintf(g_cmt[g_ncmt], FIELD_CAP, "%s", line + 1);
                g_ncmt++;
            }
            continue;
        }
        Row* r = &g_rows[g_nrows++];
        snprintf(r->text, sizeof r->text, "%s", line);
        char* fld[NFIELDS];
        u32 n = split(r->text, fld, NFIELDS);
        if (n != NFIELDS)
            die("row %u: %u fields, want %u", g_nrows, n, NFIELDS);
        r->id = (u32)strtoul(fld[0], NULL, 10);
        r->cmt_before = g_ncmt;
        for (u32 i = 0; i < NFIELDS; i++) r->f[i] = fld[i];
        /* ---- the embedded laws (a bad row dies here) ---- */
        if (g_nrows >= 2 && r->id != g_rows[g_nrows-2].id + 1)
            die("id %u: ids must ascend by 1 with no gaps", r->id);
        if (g_nrows == 1 && r->id != 1)
            die("first id must be 1 (got %u)", r->id);
        if (strncmp(r->f[1], "A_EID_", 6) != 0)
            die("id %u: enum name %s", r->id, r->f[1]);
        if (!is_5code(r->f[2]))
            die("id %u: sqlstate %s", r->id, r->f[2]);
        if (!sev_enum(r->f[3]))
            die("id %u: severity %s", r->id, r->f[3]);
        /* hint (f[5]): empty or text; fix (f[6]) must be present */
        if (!r->f[6][0]) die("id %u: empty fix", r->id);
        if (strcmp(r->f[7], "false") && strcmp(r->f[7], "true") &&
            strcmp(r->f[7], "after_backoff"))
            die("id %u: legacy retry %s", r->id, r->f[7]);
        if (!retry_class_enum(r->f[9]))
            die("id %u: retry class %s", r->id, r->f[9]);
        u32 after = (u32)strtoul(r->f[10], NULL, 10);
        if (!strcmp(r->f[9], "wait") && !after)
            die("id %u: the wait class needs after_ms", r->id);
        if (strcmp(r->f[9], "wait") && strcmp(r->f[9], "retry_same") && after)
            die("id %u: after_ms on a %s row", r->id, r->f[9]);
        if (strcmp(legacy_of(r->f[9], after), r->f[7]) != 0 &&
            !in_upgrade_set(r->id))
            die("id %u: legacy %s does not derive from class %s/%u "
                "(and the row is not in the upgrade set)",
                r->id, r->f[7], r->f[9], after);
        if (!fix_action_enum(r->f[11]))
            die("id %u: fix action %s", r->id, r->f[11]);
        int is_probe = !strcmp(r->f[11], "probe");
        if (is_probe && strcmp(r->f[9], "probe") != 0)
            die("id %u: probe action on a %s row", r->id, r->f[9]);
        if (!is_probe && (r->f[12][0] != '-' || r->f[12][1] ||
                          r->f[13][0] != '-' || r->f[13][1] ||
                          r->f[14][0] != '-' || r->f[14][1]))
            die("id %u: probe fields on a non-probe row", r->id);
        if (is_probe){
            if (strncmp(r->f[12], "SELECT", 6) != 0)
                die("id %u: the probe must be a SELECT", r->id);
            if (r->f[13][0] == '-' || r->f[14][0] == '-' ||
                r->f[15][0] == '-')
                die("id %u: incomplete probe payload", r->id);
        }
        if (!fault_enum(r->f[16]))
            die("id %u: fault class %s", r->id, r->f[16]);
    }
    fclose(f);
    if (!g_nrows) die("no rows in %s", in);
    if (want_max && g_nrows + 1 != want_max)
        die("A_EID_MAX mismatch: table implies %u, header says %u",
            g_nrows + 1, want_max);

    /* ---- artifact 1: src/util/error_catalog.inc ---------------------- */
    FILE* fi = fopen(out_inc, "w");
    if (!fi) die("cannot write %s", out_inc);
    fprintf(fi,
"/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating\n"
" * under trade license issued by Netrakona Municipality, Bangladesh.\n"
" * Licensed under the Business Source License 1.1 with the Alecto\n"
" * Additional Use Grant — see LICENSE in the repository root.\n"
" * Change License: Apache-2.0; Change Date: 2030-12-31.\n"
" */\n"
"/* GENERATED by cmd/gen_errors.c from tools/errors.src — 0.0.2 item-58\n"
" * Δ5 (the pillar). DO NOT EDIT: tools/errors.src is the single source;\n"
" * `make gen-check` regenerates and diffs the committed artifacts.\n"
" * Field order is include/error.h's AErrCat (positional, per the table\n"
" * head there); designated initializers pin each row to its enum slot.\n"
" */\n");
    u32 ci = 0;
    for (u32 i = 0; i < g_nrows; i++){
        Row* r = &g_rows[i];
        while (ci < r->cmt_before){
            fprintf(fi, "/*%s */\n", g_cmt[ci]);
            ci++;
        }
        char msg[FIELD_CAP], hint[FIELD_CAP], fix[FIELD_CAP];
        char hintlit[FIELD_CAP + 4];
        c_escape(r->f[4], msg, sizeof msg);
        c_escape(r->f[5], hint, sizeof hint);
        c_escape(r->f[6], fix, sizeof fix);
        if (r->f[5][0])
            snprintf(hintlit, sizeof hintlit, "\"%s\"", hint);
        else
            snprintf(hintlit, sizeof hintlit, "NULL");
        int is_probe = !strcmp(r->f[11], "probe");
        fprintf(fi,
            "    [%s] = { %s, \"%s\",\n"
            "        \"%s\",\n"
            "        %s,\n"
            "        \"%s\",\n"
            "        \"%s\", %s, %s,\n"
            "        %s, %s, %s,\n",
            r->f[1], r->f[1], r->f[2], msg, hintlit, fix, r->f[7],
            sev_enum(r->f[3]),
            (r->f[8][0] == '-' && !r->f[8][1]) ? "0" : r->f[8],
            retry_class_enum(r->f[9]), r->f[10],
            fix_action_enum(r->f[11]));
        if (is_probe){
            char probe[FIELD_CAP], ia[FIELD_CAP], ina[FIELD_CAP], rat[FIELD_CAP];
            c_escape(r->f[12], probe, sizeof probe);
            c_escape(r->f[13], ia, sizeof ia);
            c_escape(r->f[14], ina, sizeof ina);
            c_escape(r->f[15], rat, sizeof rat);
            fprintf(fi,
                "        \"%s\",\n"
                "        \"%s\", \"%s\",\n"
                "        \"%s\", %s },\n",
                probe, ia, ina, rat, fault_enum(r->f[16]));
        } else {
            fprintf(fi, "        NULL, NULL, NULL, NULL, %s },\n",
                    fault_enum(r->f[16]));
        }
    }
    fprintf(fi, "\n/* end of the generated catalog (tools/errors.src) */\n");
    fclose(fi);

    /* ---- artifact 2: errors.json --------------------------------------- */
    FILE* fj = fopen(out_json, "w");
    if (!fj) die("cannot write %s", out_json);
    fprintf(fj,
"{\n"
"  \"generated_from\": \"tools/errors.src\",\n"
"  \"contract\": \"ids are stable and never renumbered; primary messages "
"are never renamed\",\n"
"  \"rows\": [\n");
    for (u32 i = 0; i < g_nrows; i++){
        Row* r = &g_rows[i];
        char e[FIELD_CAP * 2];
        int is_probe = !strcmp(r->f[11], "probe");
        fprintf(fj, "    {\n      \"id\": \"ALECTO-E%04u\",\n", r->id);
        if (!j_escape(r->f[2], e, sizeof e)) die("json escape sqlstate id %u", r->id);
        fprintf(fj, "      \"sqlstate\": \"%s\",\n", e);
        if (!j_escape(r->f[4], e, sizeof e)) die("json escape message id %u", r->id);
        fprintf(fj, "      \"message\": \"%s\",\n", e);
        if (r->f[5][0]){
            if (!j_escape(r->f[5], e, sizeof e)) die("json escape");
            fprintf(fj, "      \"hint\": \"%s\",\n", e);
        }
        if (!j_escape(r->f[6], e, sizeof e)) die("json escape");
        fprintf(fj, "      \"fix\": \"%s\",\n", e);
        fprintf(fj, "      \"severity\": \"%s\",\n", r->f[3]);
        fprintf(fj, "      \"retry\": {\"class\": \"%s\", \"after_ms\": %s},\n",
                r->f[9], r->f[10]);
        fprintf(fj, "      \"fix_action\": \"%s\"", r->f[11]);
        if (is_probe){
            if (!j_escape(r->f[12], e, sizeof e)) die("json escape");
            fprintf(fj, ",\n      \"probe\": \"%s\"", e);
            if (!j_escape(r->f[13], e, sizeof e)) die("json escape");
            fprintf(fj, ",\n      \"if_applied\": \"%s\"", e);
            if (!j_escape(r->f[14], e, sizeof e)) die("json escape");
            fprintf(fj, ",\n      \"if_not_applied\": \"%s\"", e);
            if (!j_escape(r->f[15], e, sizeof e)) die("json escape");
            fprintf(fj, ",\n      \"rationale\": \"%s\"", e);
        }
        fprintf(fj, ",\n      \"fault_class\": \"%s\"\n", r->f[16]);
        fprintf(fj, "    }%s\n", i + 1 < g_nrows ? "," : "");
    }
    fprintf(fj, "  ]\n}\n");
    fclose(fj);

    /* ---- artifact 3: the ERRORS.md table block ------------------------- */
    FILE* fm = fopen(out_md, "w");
    if (!fm) die("cannot write %s", out_md);
    fprintf(fm,
"<!-- GENERATED by cmd/gen_errors.c from tools/errors.src (item-58 Δ5).\n"
"     The hand-written prose lives outside the markers. Do not edit\n"
"     inside. -->\n");
    fprintf(fm,
        "| ID | SQLSTATE | Primary message | Severity | Retry class |\n"
        "|----|----------|-----------------|----------|-------------|\n");
    for (u32 i = 0; i < g_nrows; i++){
        Row* r = &g_rows[i];
        /* markdown: backticks fence the message; no '|' is legal in a
         * field (the generator would have to refuse it — the row laws
         * above make a stray pipe a field-count failure instead) */
        fprintf(fm, "| ALECTO-E%04u | %s | `%s` | %s | %s |\n",
                r->id, r->f[2], r->f[4], r->f[3], r->f[9]);
    }
    fclose(fm);

    printf("gen_errors: %u rows -> %s, %s, %s\n",
           g_nrows, out_inc, out_json, out_md);
    return 0;
}

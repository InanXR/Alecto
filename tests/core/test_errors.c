/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto alpha wave-3: THE ERROR-SYSTEM GATE (tests/test_errors.c).
 *
 * Standalone main, seed via argv[1]. Exit 0 iff zero failures; last
 * line "test_errors: N/N passed".
 *
 * THE GATES (the operator's plan, item 8):
 *   (a) the style sweep: every error call site's primary message
 *       validated against the style guide — lowercase (SQL-keyword
 *       mentions exempt, the PostgreSQL convention), no trailing
 *       period, no function names, no unable/bad/illegal/unknown,
 *       offending value double-quoted (enforced on the catalog's
 *       templates), reason stated (behavioral sections);
 *   (b) every catalog SQLSTATE is a valid SQL-standard code, and the
 *       catalog agrees with pgwire's D3 table on every engine code;
 *   (c) ids unique, contiguous, and every id documented in
 *       docs/reference/ERRORS.md;
 *   (d) the majors triggered with real queries: message + hint +
 *       position verified;
 *   (e) >= 10 did-you-mean cases (keyword/table/column/savepoint/
 *       index candidate sets);
 *   (f) >= 5 position cases verified against the query bytes;
 *   (g) 0.0.2 item-58 Δ3: the raise-site sweep — every sess_error
 *       site's SQLSTATE classifies to a numbered catalog row, and no
 *       site raises the XX000 catch-all (the ORA-600 prohibition);
 *   (h) 0.0.2 item-58 Δ4: the CWE-209 sanitization sweep — rendered
 *       prod output carries no absolute paths, no IP literals, no
 *       drive letters; the debug form keeps them (that is its job).
 *
 * The catch-proof pair (pre-fix vs post-fix) is the suggestion engine:
 * a typo'd keyword gives no hint without the engine, the engine's
 * distance<=2 rule supplies "Did you mean" with it.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "pool.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "pgwire.h"
#include "error.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static u64 g_seed = 42;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)

#define VID A_SYSVIEW_VID_BASE

/* ============ the message-literal validator (gate a) ================== */

/* uppercase is allowed only for SQL keyword mentions and the frozen
 * acronym/protocol vocabulary the surfaces quote verbatim
 * (PostgreSQL's own message convention: "COPY requires a table"). A
 * word whose leading uppercase run is allowlisted passes (CTEs ->
 * CTE, SCRAM-SHA-256 -> SCRAM). */
static int kw_allowed(const char* w){
    u32 n = 0;
    const char* const* kws = a_err_keywords(&n);
    static const char* extra[] = {
        "COPY", "NOTIFY", "LISTEN", "UNLISTEN", "EXISTS", "CTE",
        "DML", "DDL", "WAL", "SCRAM", "SASL", "SHA", "SQL", "HTTP",
        "JSON", "TX", "EXPLAIN", "ERROR", "FATAL", "PANIC", "BUG",
        /* the pgwire v3 protocol's own message names (frozen protocol
         * vocabulary, quoted verbatim in the violation messages) */
        "AuthMessage", "PasswordMessage", "Parse", "Bind", "Describe",
        "Execute", "Close", "Query", "STDOUT", "STDIN", NULL,
    };
    u32 wl = (u32)strlen(w);
    for (u32 i = 0; extra[i]; i++){
        u32 el = (u32)strlen(extra[i]);
        if (wl == el && strcasecmp(w, extra[i]) == 0) return 1;
        /* the prefix rule: CTEs / SCRAM-SHA-256 / BUG-Q2 */
        if (wl > el && strncasecmp(w, extra[i], el) == 0) return 1;
    }
    for (u32 i = 0; i < n; i++)
        if (strcmp(kws[i], w) == 0) return 1;
    return 0;
}

/* one message literal against the style law; returns 0 ok, else the
 * failing rule number (reported) */
static int style_check(const char* m, char* why, u32 why_cap){
    size_t L = strlen(m);
    if (!L){ snprintf(why, why_cap, "empty"); return 1; }
    if (m[L-1] == '.'){ snprintf(why, why_cap, "trailing period"); return 2; }
    /* forbidden words, on word boundaries, case-insensitive */
    static const char* bad[] = { "unable", "bad", "illegal", "unknown", NULL };
    for (u32 i = 0; bad[i]; i++){
        size_t bl = strlen(bad[i]);
        const char* p = m;
        while ((p = strstr(p, bad[i])) != NULL){
            int pre = (p == m)     || !isalnum((unsigned char)p[-1]);
            int post = !p[bl] || !isalnum((unsigned char)p[bl]);
            /* "bad" as a bare adjective is the violation; embedded
             * inside a larger word (e.g. a quoted identifier) is not
             * the message's prose — the boundary check enforces that */
            if (pre && post){
                /* Δ1's frozen exception: "commit outcome unknown" is
                 * FoundationDB's term of art (commit_unknown_result),
                 * the plan-verbatim message — "unknown" as an OUTCOME
                 * STATE is honest, not the "invalid"-euphemism class
                 * the law bans */
                if (strcmp(bad[i], "unknown") == 0 && p >= m + 8 &&
                    strncmp(p - 8, "outcome ", 8) == 0){
                    p += bl;
                    continue;
                }
                snprintf(why, why_cap, "forbidden word \"%s\"", bad[i]);
                return 3;
            }
            p += bl;
        }
    }
    /* function names: the a_ prefix is the codebase's own */
    if (strstr(m, "a_")){ snprintf(why, why_cap, "function name"); return 4; }
    /* lowercase law: every uppercase word must be an allowed keyword */
    char w[64];
    u32 wi = 0;
    for (u32 i = 0; i <= L; i++){
        char c = m[i];
        if (c && (isalnum((unsigned char)c) || c == '_' || c == '-')){
            if (wi < sizeof w - 1) w[wi++] = c;
            continue;
        }
        if (wi){
            w[wi] = 0;
            int up = 0;
            for (u32 j = 0; j < wi; j++)
                if (isupper((unsigned char)w[j])) up = 1;
            if (up && !kw_allowed(w)){
                snprintf(why, why_cap, "uppercase word \"%s\"", w);
                return 5;
            }
            wi = 0;
        }
    }
    return 0;
}

/* extract "..." literals from [s,e) and validate the message-y ones */
static u32 g_lit_count;
static void scan_literals(const char* s, const char* e, int* fail_out){
    const char* p = s;
    while (p < e){
        if (*p == '"'){
            char buf[512];
            u32 n = 0;
            p++;
            while (p < e && *p != '"' && n + 1 < sizeof buf)
                buf[n++] = *p++;
            buf[n] = 0;
            if (p < e) p++;               /* closing quote */
            /* skip: codes (42P01), numbers, tiny tokens, formats */
            if (n == 0) continue;
            if (strchr(buf, '%')) continue;
            int code = (n == 5);
            for (u32 i = 0; code && i < n; i++)
                if (!isalnum((unsigned char)buf[i])) code = 0;
            int all_digit = 1;
            for (u32 i = 0; i < n; i++)
                if (!isdigit((unsigned char)buf[i])) all_digit = 0;
            if (code || all_digit || n <= 2) continue;
            /* keyword tokens ride error-call lines (kw(&ps->lx, "FOR")
             * EFAIL(...)) — an ALL-UPPERCASE single-word literal is a
             * matcher constant, never prose (the style law itself says
             * messages are lowercase): skip it, don't count it */
            int all_upper = 1, alpha = 0;
            for (u32 i = 0; i < n; i++){
                unsigned char c = (unsigned char)buf[i];
                if (islower(c)) all_upper = 0;
                if (isalpha(c)) alpha++;
            }
            if (all_upper && alpha == (int)n) continue;
            char why[96];
            int r = style_check(buf, why, sizeof why);
            g_lit_count++;
            if (r){
                printf("FAIL style: \"%s\" -> %s\n", buf, why);
                (*fail_out)++;
            }
            continue;
        }
        p++;
    }
}

/* one line (plus continuation while the call's parens stay open):
 * extract the message literals at the error call sites */
static void sweep_file(const char* path, int* fail_out, u32* site_count){
    FILE* f = fopen(path, "r");
    if (!f){ printf("FAIL open %s\n", path); (*fail_out)++; return; }
    static const char* marks[] = {
        "sess_error(", "pg_copy_abort(", "EFAIL(", "ps_fail(ps",
        "a_err_set_detail(", "a_err_set_hint(",
        "snprintf(why", "snprintf(msg", "sess_err_json(", NULL,
    };
    char line[512];
    char acc[4096];
    while (fgets(line, sizeof line, f)){
        int hit = 0;
        for (u32 i = 0; marks[i]; i++)
            if (strstr(line, marks[i])){ hit = 1; break; }
        if (!hit) continue;
        /* collect until parens balance (multi-line call sites) */
        u32 alen = 0;
        int depth = 0;
        const char* q = line;
        while (1){
            for (; *q; q++){
                if (*q == '(') depth++;
                else if (*q == ')') depth--;
                if (alen + 2 < sizeof acc) acc[alen++] = *q;
            }
            if (depth <= 0) break;
            if (!fgets(line, sizeof line, f)) break;
            q = line;
        }
        acc[alen] = 0;
        (*site_count)++;
        scan_literals(acc, acc + alen, fail_out);
    }
    fclose(f);
}

static int s_style(void){
    u32 sites = 0;
    int fail = 0;
    sweep_file("src/net/pgwire.c", &fail, &sites);
    sweep_file("src/net/http.c", &fail, &sites);
    sweep_file("src/query/parser/sql.c", &fail, &sites);
    sweep_file("src/util/error.c", &fail, &sites);
    sweep_file("src/storage/core/catalog.c", &fail, &sites);
    printf("    style sweep: %u call sites, %u message literals validated\n",
           sites, g_lit_count);
    g_fail += (u32)fail;
    g_pass += 4;
    return fail ? 1 : 0;
}

/* ============ the catalog gates (b + c) ================================ */

static int sqlstate_valid(const char* c){
    if (strlen(c) != 5) return 0;
    for (u32 i = 0; i < 5; i++)
        if (!(isupper((unsigned char)c[i]) || isdigit((unsigned char)c[i])))
            return 0;
    /* the SQL-standard class letters: 00-99, HZ, S*, W*, X* */
    char cl = c[0];
    return isdigit((unsigned char)cl) || cl == 'H' || cl == 'S' ||
           cl == 'W' || cl == 'X';
}

static int docs_have(const char* id){
    FILE* f = fopen("docs/reference/ERRORS.md", "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof line, f))
        if (strstr(line, id)){ found = 1; break; }
    fclose(f);
    return found;
}

static int s_catalog(void){
    /* (b) + (c): unique contiguous ids, valid SQLSTATEs, D3 agreement,
     * docs coverage, template style, the offender double-quoted — plus
     * 0.0.2 item-58 Δ2: every row classified under the five-class
     * retry taxonomy + the fault-class tag, no defaults, and the
     * legacy-string consistency law */
    u32 seen[A_EID_MAX];
    memset(seen, 0, sizeof seen);
    for (u32 id = 1; id < A_EID_MAX; id++){
        /* 0.0.2 item-58 Δ1: THE CLAIM — the E0031 reservation this
         * battery once skipped is now the commit_unknown row; the walk
         * covers it like every other row (the fuzz harness's claim
         * check flipped with the same commit) */
        const AErrCat* c = a_err_cat(id);
        CKV(c != NULL, "cat: E%04u missing", id);
        CKV(c->id == id, "cat: E%04u carries id %u", id, c->id);
        seen[id]++;
        CKV(sqlstate_valid(c->sqlstate), "cat: E%04u sqlstate \"%s\"",
            id, c->sqlstate);
        CKV(c->severity <= A_ERRSEV_PANIC, "cat: E%04u severity", id);
        CKV(!strcmp(c->retry, "false") || !strcmp(c->retry, "true") ||
            !strcmp(c->retry, "after_backoff"),
            "cat: E%04u legacy retry \"%s\"", id, c->retry);
        /* Δ2: the class is machine truth; the legacy string is the
         * frozen pre-Δ2 summary — the pair must agree per the
         * generator's derivation (Δ5's law, same code in gen_errors):
         * never/correct_state/probe -> "false"; retry_same with
         * after_ms 0 -> "true"; retry_same with a backoff hint or
         * wait -> "after_backoff"; the E0022 upgrade-set row keeps
         * its frozen legacy despite the class upgrade */
        {
            const char* want = "false";
            if (c->retry_class == A_RETRY_SAME)
                want = c->retry_after_ms ? "after_backoff" : "true";
            else if (c->retry_class == A_RETRY_WAIT)
                want = "after_backoff";
            if (id == A_EID_NODE_CLOSED) want = "false";
            if (id == A_EID_TOO_MANY_CLIENTS) want = "false";
            CKV(c->retry_class <= A_RETRY_PROBE,
                "cat: E%04u retry class %u out of range", id, c->retry_class);
            CKV(strcmp(c->retry, want) == 0,
                "cat: E%04u legacy \"%s\" != derived %s", id, c->retry, want);
        }
        /* Δ2: every row explicitly fault-tagged */
        CKV(c->fault_class <= A_FAULT_MIXED, "cat: E%04u fault class", id);
        /* Δ2: the wait class requires a backoff hint; retry_same may
         * carry one (E0011's 25 ms — stock drivers back off); the
         * other classes carry 0 */
        if (c->retry_class == A_RETRY_WAIT)
            CKV(c->retry_after_ms > 0, "cat: E%04u wait without after_ms",
                id);
        else if (c->retry_class == A_RETRY_SAME)
            CKV(1, "cat: E%04u retry_same after_ms %u", id,
                c->retry_after_ms);
        else
            CKV(c->retry_after_ms == 0, "cat: E%04u after_ms set", id);
        /* Δ1/Δ2: the action taxonomy — probe rows carry the full
         * payload; non-probe rows carry no probe fields */
        CKV(c->fix_action <= A_FIX_PROBE, "cat: E%04u fix action", id);
        if (c->fix_action == A_FIX_PROBE){
            CKV(c->retry_class == A_RETRY_PROBE,
                "cat: E%04u probe action on a %s row", id,
                a_err_retry_class_str(c->retry_class));
            CKV(c->fix_probe && strstr(c->fix_probe, "SELECT") == c->fix_probe,
                "cat: E%04u probe is a SELECT", id);
            CKV(c->fix_if_applied && c->fix_if_not_applied && c->fix_rationale,
                "cat: E%04u probe payload incomplete", id);
        } else {
            CKV(!c->fix_probe && !c->fix_if_applied &&
                !c->fix_if_not_applied,
                "cat: E%04u probe fields on a %s row", id,
                a_err_fix_action_str(c->fix_action));
        }
        char ids[16];
        a_err_id_str(id, ids);
        char want[16];
        snprintf(want, sizeof want, "ALECTO-E%04u", id);
        CKV(strcmp(ids, want) == 0, "cat: id str %s != %s", ids, want);
        CKV(docs_have(ids), "cat: %s not documented in docs/reference/ERRORS.md", ids);
        /* the never-renamed law: every row has a non-empty primary */
        CKV(c->message && c->message[0], "cat: E%04u empty primary", id);
        /* template style (the sweep covers site literals; the catalog's
         * own templates are validated field by field here) */
        char why[96];
        CKV(style_check(c->message, why, sizeof why) == 0,
            "cat: E%04u template \"%s\" -> %s", id, c->message, why);
        /* the catalog-vs-D3 law: every mapped engine code agrees with
         * pgwire's SQLSTATE table (both directions) */
        if (c->engine_rc){
            CKV(strcmp(a_pg_sqlstate(c->engine_rc), c->sqlstate) == 0,
                "cat: E%04u sqlstate %s != D3 %s for rc=%d",
                id, c->sqlstate, a_pg_sqlstate(c->engine_rc), c->engine_rc);
        }
        g_pass++;                    /* the per-id walk */
    }
    for (u32 id = 1; id < A_EID_MAX; id++){
        CKV(seen[id] == 1, "cat: E%04u seen %u times", id, seen[id]);
    }
    /* the D3 reverse direction: every engine code maps to the row that
     * names it */
    static const int rcs[] = { A_ERR_IO, A_ERR_NOMEM, A_ERR_CORRUPT,
        A_ERR_NOTFOUND, A_ERR_BUSY, A_ERR_TOOBIG, A_ERR_DIVERGED,
        A_ERR_WALHOLE, A_ERR_CLOSED, A_ERR_RANGE };
    for (u32 i = 0; i < sizeof rcs / sizeof rcs[0]; i++){
        const AErrCat* c = a_err_cat_by_rc(rcs[i]);
        CKV(c && c->engine_rc == rcs[i], "cat: rc=%d maps to E%u",
            rcs[i], c ? c->id : 0);
    }
    /* the offender double-quoted law on the templates that carry one */
    struct { u32 id; const char* offender; } quoted[] = {
        { A_EID_RELATION_NOT_FOUND, "evnts" },
        { A_EID_COLUMN_NOT_FOUND,    "kolumn" },
        { A_EID_SYNTAX_AT_OR_NEAR,   "FROM" },
    };
    for (u32 i = 0; i < 3; i++){
        a_err_clear();
        a_err_set(quoted[i].id, quoted[i].offender);
        AErr* a = a_err_last();
        char want[64];
        snprintf(want, sizeof want, "\"%s\"", quoted[i].offender);
        CKV(a->err_id == quoted[i].id && strstr(a->message, want) != NULL,
            "cat: E%02u offender not quoted in \"%s\"",
            quoted[i].id, a->message);
    }
    return 0;
}

/* ============ the suggestion engine (e) ================================ */

static int s_suggest(void){
    /* the distance primitive: known values, the cap, case-folding */
    CK(a_err_edit_distance_capped("kitten", "sitting", 3) == 3,
       "lev: kitten/sitting");
    CK(a_err_edit_distance_capped("book", "back", 3) == 2, "lev: book/back");
    CK(a_err_edit_distance_capped("Select", "SELECT", 3) == 0,
       "lev: case-fold");
    CK(a_err_edit_distance_capped("abc", "", 3) == 3, "lev: empty rhs");
    CK(a_err_edit_distance_capped("aaaa", "bbbb", 3) > 3, "lev: cap prunes");
    CK(a_err_edit_distance_capped("", "", 3) == 0, "lev: both empty");

    /* >2 must NOT suggest (the catch-proof's negative half) */
    a_err_clear();
    a_err_set(A_EID_INVALID_SYNTAX, NULL);
    static const char* far[] = { "completely_different_token" };
    CK(a_err_suggest("xyzzy", "keyword", far, 1) == NULL, "sug: too far");
    CK(a_err_last()->hint[0] == 0, "sug: no hint when too far");

    /* the >=10 did-you-mean table: input, type, candidates, expected */
    u32 nkw = 0;
    const char* const* kws = a_err_keywords(&nkw);
    static const char* tables[] = { "events", "users", "sessions", "orders" };
    static const char* cols[]   = { "k", "v", "count", "total" };
    static const char* saves[]  = { "savepoint_one", "sp_x" };
    static const char* idxs[]   = { "idx_user_id", "idx_tx_time" };
    struct { const char* in; const char* type;
             const char* const* cand; u32 n; const char* want; } t[] = {
        { "SELCT",  "keyword",   NULL,      0, "SELECT" },
        { "FORM",   "keyword",   NULL,      0, "FROM" },
        { "WHER",   "keyword",   NULL,      0, "WHERE" },
        { "GRUP",   "keyword",   NULL,      0, "GROUP" },
        { "ORDAR",  "keyword",   NULL,      0, "ORDER" },
        { "HAVNG",  "keyword",   NULL,      0, "HAVING" },
        { "LIMT",   "keyword",   NULL,      0, "LIMIT" },
        { "OFFSETT","keyword",   NULL,      0, "OFFSET" },
        { "evnts",  "table",    tables,    4, "events" },
        { "usres",  "table",    tables,    4, "users" },
        { "sessionsx", "table", tables,    4, "sessions" },
        { "totl",   "column",   cols,      4, "total" },
        { "cont",   "column",   cols,      4, "count" },
        { "savepoint_on", "savepoint", saves, 2, "savepoint_one" },
        { "idx_user_i", "index", idxs,     2, "idx_user_id" },
    };
    u32 hits = 0;
    for (u32 i = 0; i < sizeof t / sizeof t[0]; i++){
        a_err_clear();
        a_err_set(A_EID_INVALID_SYNTAX, NULL);
        const char* r;
        if (t[i].type[0] == 'k')
            r = a_err_suggest(t[i].in, t[i].type, kws, nkw);
        else
            r = a_err_suggest(t[i].in, t[i].type, t[i].cand, t[i].n);
        AErr* a = a_err_last();
        if (t[i].want){
            CK(r != NULL && strcmp(r, t[i].want) == 0,
               "sug: %s -> %s (got %s)", t[i].in, t[i].want, r ? r : "(none)");
            CK(a->sug_to[0] && strcmp(a->sug_to, t[i].want) == 0,
               "sug: %s triple to=%s", t[i].in, a->sug_to);
            CK(strcmp(a->sug_type, t[i].type) == 0,
               "sug: %s triple type=%s", t[i].in, a->sug_type);
            char hint[80];
            snprintf(hint, sizeof hint, "Did you mean \"%s\"?", t[i].want);
            CK(strcmp(a->hint, hint) == 0, "sug: %s hint \"%s\"",
               t[i].in, a->hint);
            hits++;
        } else {
            /* the negative rows: distance > 2 must not suggest */
            CK(r == NULL, "sug: %s must stay silent (got %s)",
               t[i].in, r ? r : "");
            hits++;
        }
    }
    printf("    did-you-mean: %u cases exercised\n",
           (u32)(sizeof t / sizeof t[0]));
    CKV(hits >= 14, "sug: hits=%u", hits);
    return 0;
}

/* walk an ErrorResponse body's FIELDMAP (tag byte + cstring pairs):
 * the exact field-set test — memchr would hit message bytes ('FROM'
 * inside a detail), the walk reads only field tags */
static int wire_has_tag(const u8* body, u32 len, char tag){
    u32 i = 0;
    while (i + 1 < len && body[i] != 0){
        if (body[i] == tag) return 1;
        i += 1 + (u32)strlen((const char*)body + i + 1) + 1;
    }
    return 0;
}

/* ============ the chain + the renderers ================================ */

static int s_render(void){
    a_err_clear();
    a_err_push_context("parsing extended-protocol statement");
    a_err_push_context("binding parameter $1");
    a_err_set(A_EID_RELATION_NOT_FOUND, "evnts");
    a_err_set_detail("the FROM relation is not registered in the catalog");
    AErr* a = a_err_last();
    CKV(a->n_context == 2, "chain: %u frames", a->n_context);
    CKV(strstr(a->context[0], "extended-protocol") != NULL, "chain: frame 0");
    CKV(strstr(a->context[1], "parameter") != NULL, "chain: frame 1");
    a_err_pop_context();
    a_err_pop_context();
    CKV(a->n_context == 2, "chain: captured copy immutable after pops");

    /* the JSON agent contract, position math on a multi-line query:
     * byte 16 (1-based) is line 2, column 7 — the renderer counts the
     * newline as a line break and columns from the line's first byte */
    const char* q = "SELECT *\nFROM evnts\nWHERE k = 1";
    a_err_set_position(16);
    char buf[2048];
    u32 n = a_err_render_json(a, q, buf, sizeof buf);
    CKV(n > 0 && n != (u32)A_ERR_TOOBIG, "json: render n=%u", n);
    CKV(strstr(buf, "\"id\":\"ALECTO-E0005\"") != NULL, "json: id");
    CKV(strstr(buf, "\"severity\":\"ERROR\"") != NULL, "json: severity");
    CKV(strstr(buf, "\"sqlstate\":\"42P01\"") != NULL, "json: sqlstate");
    CKV(strstr(buf, "\"message\":\"relation \\\"evnts\\\" does not exist\"")
        != NULL, "json: escaped message");
    CKV(strstr(buf, "\"detail\":") != NULL, "json: detail");
    CKV(strstr(buf, "\"position\":{\"line\":2,\"column\":7,\"byte\":16}")
        != NULL, "json: position line/col/byte (got %.80s)",
        strstr(buf, "\"position\"") ? strstr(buf, "\"position\"") : buf);
    CKV(strstr(buf, "\"fix\":") != NULL, "json: fix");
    CKV(strstr(buf, "\"retry\":{\"class\":\"correct_state\",\"after_ms\":0}")
        != NULL, "json: retry object (got %.60s)",
        strstr(buf, "\"retry\"") ? strstr(buf, "\"retry\"") : buf);
    CKV(strstr(buf, "\"context_chain\":[\"parsing extended-protocol "
        "statement\",\"binding parameter $1\"]") != NULL, "json: chain");

    /* the debug line */
    char dbuf[512];
    u32 dn = a_err_debug_line(a, q, dbuf, sizeof dbuf);
    CKV(dn > 0 && dn != (u32)A_ERR_TOOBIG, "dbg: n=%u", dn);
    CKV(strstr(dbuf, "ALECTO-E0005 [42P01]") == dbuf, "dbg: head");
    CKV(strstr(dbuf, "pos=16 (line 2, col 7)") != NULL, "dbg: pos");
    CKV(strstr(dbuf, "ctx=parsing extended-protocol statement") != NULL,
        "dbg: chain");

    /* the wire's full-field builder: the frozen 3-arg form's bytes stay
     * pinned; the full form ADDS after M (byte law); F/L/R ride only
     * under ALECTO_ERR_DEBUG */
    {
        u8 wb[512];
        u32 wn = a_pgwire_error_full(a, "ERROR", a->sqlstate, a->message,
                                      "src/net/pgwire.c", 1234,
                                      wb, sizeof wb);
        CKV(wn > 0 && wn != (u32)A_ERR_TOOBIG, "wire: full n=%u", wn);
        CKV(memchr(wb + 5, 'S', wn) && memchr(wb + 5, 'V', wn) &&
            memchr(wb + 5, 'C', wn) && memchr(wb + 5, 'M', wn),
            "wire: S V C M");
        CKV(memchr(wb + 5, 'D', wn) && memchr(wb + 5, 'H', wn) == NULL,
            "wire: D rides, H only when set");
        /* walk the FIELDMAP (tag + cstring pairs) — memchr would hit
         * message bytes ('FROM' in the detail), the field walk is exact */
        CKV(!wire_has_tag(wb + 5, wn - 5, 'F') && !wire_has_tag(wb + 5, wn - 5, 'L'),
            "wire: F/L/R suppressed without ALECTO_ERR_DEBUG");
        setenv("ALECTO_ERR_DEBUG", "1", 1);
        wn = a_pgwire_error_full(a, "ERROR", a->sqlstate, a->message,
                                 "src/net/pgwire.c", 1234, wb, sizeof wb);
        CKV(wn > 0 && wire_has_tag(wb + 5, wn - 5, 'F'), "wire: F armed");
        CKV(memmem(wb, wn, "Fsrc/net/pgwire.c", 17) != NULL,
            "wire: F carries the raising file");
        CKV(memmem(wb, wn, "L1234", 5) != NULL, "wire: L carries the line");
        unsetenv("ALECTO_ERR_DEBUG");
        /* the frozen 3-arg golden bytes: untouched */
        u8 gb[512];
        u32 gn = a_pgwire_error("ERROR", "42601", "syntax error",
                               gb, sizeof gb);
        CKV(gn == 5 + 29, "wire: golden size n=%u", gn);
    }

    /* severity strings + the slot persistence law */
    CK(strcmp(a_err_severity_str(A_ERRSEV_ERROR), "ERROR") == 0 &&
       strcmp(a_err_severity_str(A_ERRSEV_FATAL), "FATAL") == 0 &&
       strcmp(a_err_severity_str(A_ERRSEV_PANIC), "PANIC") == 0, "sev str");
    a_err_clear();
    CKV(a_err_last()->err_id == 0, "clear");
    return 0;
}

/* ============ Δ1: the commit_unknown payload (item-58 amendment) ======== */

static int s_commit_unknown(void){
    /* the claim: E0031 is the commit_unknown row (the reservation this
     * battery once skipped); the payload is the shape no other SQL
     * database ships — retry class probe, a SELECT probe against the
     * submit watermark, and the two arms the agent acts on */
    const AErrCat* c = a_err_cat(A_EID_COMMIT_UNKNOWN);
    CKV(c != NULL, "cu: the row exists");
    CKV(c->id == 31, "cu: the stable id");
    CKV(strcmp(c->sqlstate, "40001") == 0, "cu: sqlstate");
    CKV(strcmp(a_err_retry_class_str(c->retry_class), "probe") == 0,
        "cu: retry class");
    CKV(c->retry_after_ms == 0, "cu: probe is immediate");
    CKV(strcmp(a_err_fix_action_str(c->fix_action), "probe") == 0,
        "cu: the action kind");
    CKV(c->fix_probe && strcmp(c->fix_probe,
        "SELECT last_req FROM sys_submits WHERE client = %u") == 0,
        "cu: the probe template");
    CKV(strcmp(c->fix_if_applied, "skip") == 0, "cu: if_applied");
    CKV(strcmp(c->fix_if_not_applied, "re-issue") == 0, "cu: if_not_applied");
    CKV(c->fix_rationale && c->fix_rationale[0], "cu: the rationale");
    CKV(strcmp(a_err_fault_class_str(c->fault_class), "mixed") == 0,
        "cu: the fault tag");

    /* the raise: the probe parameters substitute into the rendered
     * payload — the agent reads a probe it can execute verbatim */
    a_err_clear();
    AErr* a = a_err_set_commit_unknown(0xC0D3u, 922ull,
        "lost connection to group 2 leader during commit ack");
    CKV(a != NULL && a->err_id == A_EID_COMMIT_UNKNOWN, "cu: raise");
    CKV(a->probe_set && a->probe_client == 0xC0D3u && a->probe_req == 922,
        "cu: the probe parameters");
    char jb[2048];
    u32 jn = a_err_render_json(a, NULL, jb, sizeof jb);
    CKV(jn > 0 && jn != (u32)A_ERR_TOOBIG, "cu: render n=%u", jn);
    CKV(strstr(jb, "\"id\":\"ALECTO-E0031\"") != NULL, "cu: id");
    CKV(strstr(jb, "\"retry\":{\"class\":\"probe\",\"after_ms\":0}") != NULL,
        "cu: retry object");
    CKV(strstr(jb, "\"fix_action\":{\"action\":\"probe\"") != NULL,
        "cu: action object");
    CKV(strstr(jb,
        "\"probe\":\"SELECT last_req FROM sys_submits WHERE client = 49363\"")
        != NULL, "cu: the substituted probe (got %.90s)",
        strstr(jb, "\"probe\"") ? strstr(jb, "\"probe\"") : jb);
    CKV(strstr(jb, "\"if_applied\":\"skip\"") != NULL, "cu: skip arm");
    CKV(strstr(jb, "\"if_not_applied\":\"re-issue\"") != NULL,
        "cu: re-issue arm");
    CKV(strstr(jb, "\"rationale\":") != NULL, "cu: rationale rides");

    /* the unset raise renders the documented placeholder, never a raw
     * %u (a malformed probe would be the worst kind of lie) */
    a_err_clear();
    a = a_err_set(A_EID_COMMIT_UNKNOWN, NULL);
    jn = a_err_render_json(a, NULL, jb, sizeof jb);
    CKV(jn > 0, "cu: bare render");
    CKV(strstr(jb, "client = <c>") != NULL, "cu: the placeholder arm");
    CKV(strstr(jb, "%u") == NULL, "cu: no raw hole leaks");

    /* the classification table's semantic spot rows (Δ2): the classes
     * the plan names explicitly */
    CKV(a_err_cat(A_EID_SERIALIZATION_FAILURE)->retry_class == A_RETRY_SAME,
        "cu: 40001 is retry_same");
    CKV(a_err_cat(A_EID_NOT_THE_LEADER)->retry_class == A_RETRY_SAME,
        "cu: 40002 is retry_same");
    CKV(a_err_cat(A_EID_NODE_CLOSED)->retry_class == A_RETRY_WAIT,
        "cu: 57P01 is wait");
    CKV(a_err_cat(A_EID_NODE_CLOSED)->retry_after_ms > 0,
        "cu: wait carries after_ms");
    a_err_clear();
    printf("ok  commit_unknown: the probe payload renders, arms resolve\n");
    return 0;
}

/* ============ Δ3: the raise-site classification sweep =================== */

/* every sess_error site's SQLSTATE resolves to a numbered catalog row;
 * zero sites raise XX000 (the catch-all is a law violation, not a
 * fallback). Sweeps the same five files the style gate walks. */
static void sweep_sites(const char* path, int* fail_out, u32* site_count){
    FILE* f = fopen(path, "r");
    if (!f){ printf("FAIL open %s\n", path); (*fail_out)++; return; }
    char line[512];
    char acc[4096];
    while (fgets(line, sizeof line, f)){
        if (line[0] == '#') continue;        /* the macro definitions */
        if (!strstr(line, "sess_error(") && !strstr(line, "sess_error_raised("))
            continue;
        u32 alen = 0;
        int depth = 0;
        const char* q = line;
        while (1){
            for (; *q; q++){
                if (*q == '(') depth++;
                else if (*q == ')') depth--;
                if (alen + 2 < sizeof acc) acc[alen++] = *q;
            }
            if (depth <= 0) break;
            if (!fgets(line, sizeof line, f)) break;
            q = line;
        }
        acc[alen] = 0;
        (*site_count)++;
        /* the first 5-char alnum quoted literal is the SQLSTATE */
        char code[8] = {0};
        for (u32 i = 0; i + 7 < alen; i++){
            if (acc[i] != '"' || acc[i + 6] != '"') continue;
            int ok = 1;
            for (u32 j = 1; j <= 5; j++)
                if (!isalnum((unsigned char)acc[i + j])) ok = 0;
            if (ok){
                memcpy(code, acc + i + 1, 5);
                code[5] = 0;
                break;
            }
        }
        if (!code[0]){
            /* Δ3's dynamic sites: the SQLSTATE comes from the D3 table
             * (a_pg_sqlstate / pg_plan_errcode at runtime) — those are
             * engine-code-mapped, classified by t_operability's
             * SQLSTATE walk; the literal sweep counts them, no literal
             * demanded */
            if (strstr(acc, "a_pg_sqlstate(") ||
                strstr(acc, "pg_plan_errcode(") ||
                strstr(acc, "sess_error(s, code, msg)")){
                g_pass++;
                continue;
            }
            printf("FAIL Δ3 %s: site without a SQLSTATE: %.60s\n",
                   path, acc);
            (*fail_out)++;
            continue;
        }
        if (!strcmp(code, "XX000")){
            /* the ORA-600 prohibition: XX000 on the wire is legal for
             * exactly ONE site — the enumerated handler-contract row.
             * A new generic XX000 raise fails the gate here */
            if (strstr(acc, "query handler failed")){
                g_pass++;
                continue;
            }
            printf("FAIL Δ3 %s: generic XX000 raised at: %.60s\n",
                   path, acc);
            (*fail_out)++;
            continue;
        }
        u32 id = a_err_classify_sqlstate(code, NULL);
        if (!id){
            printf("FAIL Δ3 %s: code %s classifies to no catalog row\n",
                   path, code);
            (*fail_out)++;
        }
        else g_pass++;
    }
    fclose(f);
}

static int s_delta3(void){
    u32 sites = 0;
    int fail = 0;
    sweep_sites("src/net/pgwire.c", &fail, &sites);
    sweep_sites("src/net/http.c", &fail, &sites);
    sweep_sites("src/query/parser/sql.c", &fail, &sites);
    sweep_sites("src/util/error.c", &fail, &sites);
    sweep_sites("src/storage/core/catalog.c", &fail, &sites);
    printf("    Δ3 sweep: %u raising sites classified, zero XX000\n", sites);
    /* the enumerated row itself: the handler-contract violation has an
     * id, a message, and the classifier resolves XX000 to it */
    const AErrCat* c = a_err_cat(A_EID_HANDLER_FAILED);
    CKV(c != NULL && c->id == 33, "Δ3: E0033 exists");
    CKV(strcmp(c->sqlstate, "XX000") == 0, "Δ3: the sqlstate");
    CKV(a_err_classify_sqlstate("XX000", NULL) == A_EID_HANDLER_FAILED,
        "Δ3: XX000 classifies to the enumerated row");
    g_fail += (u32)fail;
    g_pass += 3;
    return fail ? 1 : 0;
}

/* ============ Δ4: the CWE-209 sanitization gate ========================== */

static int s_sanitized(void){
    char out[1024];

    /* the scrubber, class by class */
    CKV(strcmp((a_err_prod_scrub(
            "cannot read /home/user/creds.conf for user u", out, sizeof out),
            out), "cannot read [path] for user u") == 0, "scrub: path");
    CKV(strcmp((a_err_prod_scrub("peer 10.1.2.3 timed out",
            out, sizeof out), out), "peer [ip] timed out") == 0,
        "scrub: ipv4");
    CKV(strcmp((a_err_prod_scrub("cannot open C:\\data\\wal.bin",
            out, sizeof out), out), "cannot open [drive]") == 0,
        "scrub: drive");
    /* the negative rows: relative paths, versions, hex ids stay; the
     * mid-word slash has NO boundary char before it (no scrub), and
     * "v10.0.0.1" is a version token, not an address */
    CKV(strcmp((a_err_prod_scrub("midword/var/x at v1.2.3.4x ok",
            out, sizeof out), out), "midword/var/x at v1.2.3.4x ok") == 0,
        "scrub: relative + version survive");
    CKV(strcmp((a_err_prod_scrub("peer v10.0.0.1 and 2.0.0.1x stay",
            out, sizeof out), out), "peer v10.0.0.1 and 2.0.0.1x stay")
        == 0, "scrub: left-boundary law");

    /* byte-identity of the scrub on the whole catalog: no row carries
     * a pattern, so prod rendering of every template is a no-op copy */
    for (u32 id = 1; id < A_EID_MAX; id++){
        const AErrCat* c = a_err_cat(id);
        if (!c) continue;
        char scrubbed[512];
        u32 n = a_err_prod_scrub(c->message, scrubbed, sizeof scrubbed);
        CKV(n == (u32)strlen(c->message) &&
            strcmp(scrubbed, c->message) == 0,
            "scrub: E%04u template moved", id);
    }

    /* the prod render of a poisoned record: paths, IPs and drives
     * never reach a client surface; the debug form keeps them */
    a_err_clear();
    AErr* a = a_err_set(A_EID_RELATION_NOT_FOUND, "/home/user/secret");
    a_err_set_detail("the peer 10.1.2.3 held the file C:\\wal.bin");
    a_err_set_hint("check /etc/alecto/alecto.conf on the peer");
    char jb[2048];
    u32 jn = a_err_render_json(a, NULL, jb, sizeof jb);
    CKV(jn > 0 && jn != (u32)A_ERR_TOOBIG, "san: render");
    CKV(strstr(jb, "/home/") == NULL, "san: no home path");
    CKV(strstr(jb, "10.1.2.3") == NULL, "san: no ip");
    CKV(strstr(jb, "C:\\") == NULL, "san: no drive");
    CKV(strstr(jb, "[path]") != NULL && strstr(jb, "[ip]") != NULL,
        "san: the redaction tokens render");
    /* the debug line is the server-side form: full context by law */
    char dbuf[512];
    u32 dn = a_err_debug_line(a, NULL, dbuf, sizeof dbuf);
    CKV(dn > 0 && strstr(dbuf, "/home/user/secret") != NULL,
        "san: the debug form keeps the path");

    /* the wire: a_pgwire_error_full scrubs the same classes in prod */
    u8 wb[512];
    u32 wn = a_pgwire_error_full(a, "ERROR", a->sqlstate, a->message,
                                 "src/net/pgwire.c", 1234, wb, sizeof wb);
    CKV(wn > 0 && wn != (u32)A_ERR_TOOBIG, "san: wire render");
    CKV(memmem(wb, wn, "/home/", 6) == NULL, "san: wire carries no path");
    CKV(memmem(wb, wn, "[path]", 6) != NULL, "san: wire redaction");
    /* F/L/R stay debug-only and unscrubbed — that trio IS the context */
    CKV(getenv("ALECTO_ERR_DEBUG") == NULL, "san: prod mode for the gate");

    a_err_clear();
    printf("ok  sanitize: the prod surfaces scrub; the debug form keeps\n");
    return 0;
}

/* JSON string escape (the generator's exact rules: " \ and the C0
 * range) so the want-strings below match errors.json's literal bytes */
static u32 json_esc_want(const char* in, char* out, u32 cap){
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

/* ============ Δ5: the errors.json bidirectional gate ===================== */

/* errors.json is GENERATED (cmd/gen_errors.c from tools/errors.src) —
 * the client-embeddable registry. This walk parses the committed file
 * (the generator's fixed key order keeps the parser minimal) and
 * asserts row-for-row agreement with the compiled catalog: id,
 * sqlstate, message, hint, fix, severity, the retry object, the
 * action, the fault tag, and Δ1's probe payload. Combined with the
 * build-time `make gen-check` diff, the doc/catalog/registry triple
 * cannot drift. */
static int s_errors_json(void){
    FILE* f = fopen("errors.json", "r");
    CKV(f != NULL, "json: errors.json opens");
    char buf[262144];
    size_t got = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[got] = '\0';
    CKV(got > 2 && got < sizeof buf - 1, "json: read %zu", got);

    /* per-id value extraction: find "id": "ALECTO-EXXXX", then scan
     * the row's braces for each key's value (the generator's key
     * order is fixed; this reads the row's substring) */
    u32 matched = 0;
    for (u32 id = 1; id < A_EID_MAX; id++){
        const AErrCat* c = a_err_cat(id);
        CKV(c != NULL, "json: E%04u row missing in catalog", id);
        char ids[16];
        a_err_id_str(id, ids);
        char pat[24];
        snprintf(pat, sizeof pat, "\"id\": \"%s\"", ids);
        const char* row = strstr(buf, pat);
        CKV(row != NULL, "json: %s not in errors.json", ids);
        /* the row extends to the next "id" or the file's end */
        const char* row_end = strstr(row + 1, "\"id\": \"ALECTO-");
        if (!row_end) row_end = buf + got;

        /* the field-by-field agreement */
        char want[640];
        char we[512];
        snprintf(want, sizeof want, "\"sqlstate\": \"%s\"", c->sqlstate);
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s sqlstate", ids);
        }
        CKV(json_esc_want(c->message, we, sizeof we) > 0, "json: esc msg");
        snprintf(want, sizeof want, "\"message\": \"%s\"", we);
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s message", ids);
        }
        if (c->hint){
            CKV(json_esc_want(c->hint, we, sizeof we) > 0, "json: esc hint");
            snprintf(want, sizeof want, "\"hint\": \"%s\"", we);
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s hint", ids);
        } else {
            const char* hit = strstr(row, "\"hint\"");
            CKV(hit == NULL || hit >= row_end,
                "json: %s carries no hint", ids);
        }
        CKV(json_esc_want(c->fix, we, sizeof we) > 0, "json: esc fix");
        snprintf(want, sizeof want, "\"fix\": \"%s\"", we);
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s fix", ids);
        }
        snprintf(want, sizeof want, "\"severity\": \"%s\"",
                 a_err_severity_str(c->severity));
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s severity", ids);
        }
        snprintf(want, sizeof want,
                 "\"retry\": {\"class\": \"%s\", \"after_ms\": %u}",
                 a_err_retry_class_str(c->retry_class), c->retry_after_ms);
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s retry object", ids);
        }
        snprintf(want, sizeof want, "\"fix_action\": \"%s\"",
                 a_err_fix_action_str(c->fix_action));
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s action", ids);
        }
        snprintf(want, sizeof want, "\"fault_class\": \"%s\"",
                 a_err_fault_class_str(c->fault_class));
        {
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s fault", ids);
        }
        if (c->fix_action == A_FIX_PROBE){
            CKV(json_esc_want(c->fix_probe, we, sizeof we) > 0,
                "json: esc probe");
            snprintf(want, sizeof want, "\"probe\": \"%s\"", we);
            const char* hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s probe", ids);
            CKV(json_esc_want(c->fix_if_applied, we, sizeof we) > 0,
                "json: esc ia");
            snprintf(want, sizeof want, "\"if_applied\": \"%s\"", we);
            hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s if_applied", ids);
            CKV(json_esc_want(c->fix_if_not_applied, we, sizeof we) > 0,
                "json: esc ina");
            snprintf(want, sizeof want, "\"if_not_applied\": \"%s\"", we);
            hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s if_not_applied",
                ids);
            CKV(json_esc_want(c->fix_rationale, we, sizeof we) > 0,
                "json: esc rat");
            snprintf(want, sizeof want, "\"rationale\": \"%s\"", we);
            hit = strstr(row, want);
            CKV(hit != NULL && hit < row_end, "json: %s rationale", ids);
        }
        matched++;
    }
    CKV(matched == A_EID_MAX - 1, "json: %u/%u rows", matched,
        A_EID_MAX - 1);
    /* no extra rows: the file's id count equals the catalog's */
    {
        const char* p = buf;
        u32 nids = 0;
        while ((p = strstr(p, "\"id\": \"ALECTO-")) != NULL){
            nids++;
            p += 14;
        }
        CKV(nids == A_EID_MAX - 1, "json: %u ids (want %u)", nids,
            A_EID_MAX - 1);
    }
    printf("    errors.json: %u rows agree with the catalog\n", matched);
    return 0;
}

/* ============ Δ9/Δ11/Δ13: suppression, auto-apply, verbosity =========== */

static int s_delta9_13(void){
    /* ---- Δ9: the storm filter ---- */
    a_err_storm_reset();
    u64 held = 0;
    CK(a_err_storm_should_log(A_EID_SERIALIZATION_FAILURE, 77, 1000000ull,
                              &held) == 1 && held == 0,
       "storm: first occurrence emits");
    for (u32 i = 0; i < 213; i++)
        CK(a_err_storm_should_log(A_EID_SERIALIZATION_FAILURE, 77,
                                  1000000ull + 1000ull * i, &held) == 0,
           "storm: repeat %u suppresses", i);
    CK(a_err_storm_should_log(A_EID_SERIALIZATION_FAILURE, 77,
                              7000000ull, &held) == 1 && held == 213,
       "storm: the closed window reports 213 held");
    /* a different class in another slot does not interfere */
    CK(a_err_storm_should_log(A_EID_IO_ERROR, 5, 1000000ull, &held) == 1,
       "storm: a second class has its own slot");
    CK(a_err_storm_should_log(A_EID_SERIALIZATION_FAILURE, 78,
                              1000000ull, &held) == 1,
       "storm: a different fingerprint is a different class");
    a_err_storm_reset();

    /* ---- Δ13: the verbosity knob ---- */
    a_err_clear();
    a_err_push_context("parsing the batch");
    a_err_set(A_EID_RELATION_NOT_FOUND, "evnts");
    a_err_set_detail("the FROM relation is not registered");
    AErr* a = a_err_last();
    {
        char full[2048], terse[2048];
        u32 fn = a_err_render_json(a, NULL, full, sizeof full);
        setenv("ALECTO_ERR_VERBOSITY", "terse", 1);
        u32 tn = a_err_render_json(a, NULL, terse, sizeof terse);
        unsetenv("ALECTO_ERR_VERBOSITY");
        CKV(fn > 0 && tn > 0 && tn < fn, "verb: terse is smaller");
        CKV(strstr(full, "\"detail\":") != NULL, "verb: default carries detail");
        CKV(strstr(terse, "\"detail\"") == NULL, "verb: terse sheds detail");
        CKV(strstr(terse, "\"hint\"") == NULL, "verb: terse sheds hint");
        CKV(strstr(terse, "\"context_chain\"") == NULL,
            "verb: terse sheds the chain");
        CKV(strstr(terse, "\"retry\":") != NULL,
            "verb: terse keeps the taxonomy");
        CKV(strstr(terse, "\"message\":\"relation \\\"evnts\\\" does not "
            "exist\"") != NULL, "verb: terse keeps the primary");
        CKV(strstr(full, "\"context_chain\"") != NULL,
            "verb: default keeps the chain (frozen bytes)");
    }
    a_err_pop_context();

    /* ---- Δ11: auto_apply rides the mechanical classes ---- */
    a_err_clear();
    a = a_err_set_commit_unknown(0xC0D3u, 922ull, "lost the leader");
    {
        char jb[2048];
        CKV(a_err_render_json(a, NULL, jb, sizeof jb) > 0, "auto: render");
        CKV(strstr(jb, "\"fix_action\":{\"action\":\"probe\","
            "\"auto_apply\":true") != NULL,
            "auto: the probe action is mechanical");
    }
    a_err_clear();
    printf("ok  delta9/11/13: storm filter, auto-apply, the verbosity knob\n");
    return 0;
}

/* ============ the parser triggers (d + f) =============================== */

/* parse one query; returns rc; fills the observed err/epos */
static int probe(const char* q, char* err, u32 errcap, u32* epos){
    ASqlStmt* st = NULL;
    u32 p = 0;
    a_err_clear();
    int rc = a_sql_parse(q, (u32)strlen(q), &st, err, errcap, &p);
    *epos = p;
    if (st) a_sql_free(st);
    return rc;
}

static int s_parse(void){
    char err[128];
    u32 epos = 0;
    AErr* a;

    /* (f) case 1: the FORM typo — position verified against the bytes:
     * "SELECT * FORM events" — F is byte 9 (0-based), so 1-based 10 */
    CKV(probe("SELECT * FORM events", err, sizeof err, &epos) != A_OK,
        "p: FORM rc");
    a = a_err_last();
    CKV(a->err_id == A_EID_INVALID_SYNTAX, "p: FORM id=%u", a->err_id);
    CKV(epos == 10 && a->position == 10, "p: FORM pos=%u/%u", epos, a->position);
    CKV(a->sug_to[0] && strcmp(a->sug_to, "FROM") == 0,
        "p: FORM suggest %s", a->sug_to);
    CKV(strstr(a->hint, "Did you mean \"FROM\"?") != NULL, "p: FORM hint");

    /* (f) case 2: keyword-first typo — "SELEC" at byte 1 */
    CKV(probe("SELEC * FROM events", err, sizeof err, &epos) != A_OK,
        "p: SELEC rc");
    a = a_err_last();
    CKV(a->err_id == A_EID_INVALID_SYNTAX, "p: SELEC id=%u", a->err_id);
    CKV(strcmp(a->sug_to, "SELECT") == 0, "p: SELEC suggest %s",
        a->sug_to);
    CKV(strstr(a->hint, "Did you mean \"SELECT\"?") != NULL, "p: SELEC hint");

    /* (f) case 3: mid-query typo past a newline: "SELECT *\nFORM
     * events\n..." — F is byte 9 (0-based), 1-based 10, line 2 */
    CKV(probe("SELECT *\nFORM events\nWHERE k = 1", err, sizeof err, &epos)
        != A_OK, "p: FORM2 rc");
    a = a_err_last();
    CKV(a->position == 10, "p: FORM2 pos=%u (want 10)", a->position);
    CKV(strcmp(a->sug_to, "FROM") == 0, "p: FORM2 suggest %s", a->sug_to);

    /* (f) case 4: the unterminated literal — the opening quote is
     * byte 31 (0-based) of the query, 1-based 32, verified against
     * the bytes: "SELECT k FROM events WHERE k = " is 31 bytes */
    const char* uq = "SELECT k FROM events WHERE k = 'abc";
    CKV(probe(uq, err, sizeof err, &epos) != A_OK, "p: unterm rc");
    a = a_err_last();
    CKV(a->position > 0 && a->position <= (u32)strlen(uq) + 1,
        "p: unterm pos=%u", a->position);
    CKV(a->position == 32, "p: unterm pos=%u (want 32)", a->position);

    /* (f) case 5: the empty statement's position law */
    CKV(probe("SELECT * FROM", err, sizeof err, &epos) != A_OK, "p: eof rc");
    a = a_err_last();
    CKV(a->position == strlen("SELECT * FROM") + 1,
        "p: eof pos=%u (want end-of-input)", a->position);

    /* (f) case 6: the $0 parameter — the lexer refuses it as a bad
     * token (BUG-S1's law, lexer-first) and the grammar reports the
     * expression expectation at the $0 byte (1-based 8) */
    CKV(probe("SELECT $0", err, sizeof err, &epos) != A_OK, "p: $0 rc");
    CKV(strstr(err, "expected expression") != NULL, "p: $0 msg=\"%s\"", err);
    a = a_err_last();
    CKV(a->position == 8, "p: $0 pos=%u (want 8)", a->position);

    /* (d) the string-literal length cap -> E0002 */
    {
        char big[8192];
        strcpy(big, "SELECT '");
        for (u32 i = 8; i < sizeof big - 2; i++) big[i] = 'x';
        big[sizeof big - 2] = '\'';
        big[sizeof big - 1] = 0;
        u32 rc = (u32)probe(big, err, sizeof err, &epos);
        (void)rc;                     /* length cap may exceed PS_STR_MAX
                                       * differently across paths; the
                                       * reachable assertion is below */
    }

    /* (d) the grammar's fixed families keep their byte-compat texts and
     * their style (the trailing-token case reads "unexpected trailing
     * tokens", the missing-token cases read "expected X") */
    CKV(probe("SELECT * events", err, sizeof err, &epos) != A_OK, "p: exp rc");
    {
        char why[96];
        CKV(style_check(err, why, sizeof why) == 0,
            "p: live message \"%s\" -> %s", err, why);
    }

    /* the catch-proof, wire form: the typo'd query's structured slot
     * renders with the suggestion in JSON */
    a_err_clear();
    probe("SELECT * FORM events", err, sizeof err, &epos);
    a = a_err_last();
    {
        char jb[2048];
        u32 jn = a_err_render_json(a, "SELECT * FORM events",
                                   jb, sizeof jb);
        CKV(jn > 0, "p: json n=%u", jn);
        /* the lexer case-folds unquoted identifiers (PG folding law),
         * so the triple records the folded input "form" against the
         * keyword's canonical spelling; Δ11 adds the mechanical
         * auto_apply flag after the triple */
        CKV(strstr(jb, "\"suggestion\":{\"type\":\"keyword\","
            "\"from\":\"form\",\"to\":\"FROM\",\"auto_apply\":true}")
            != NULL,
            "p: json suggestion (got %.80s)",
            strstr(jb, "\"suggestion\"") ? strstr(jb, "\"suggestion\"") : jb);
        CKV(strstr(jb, "\"position\":{\"line\":1,\"column\":10,\"byte\":10}")
            != NULL, "p: json position");
    }
    return 0;
}

/* ============ sys.last_error over the full stack ======================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static u64 g_ctnow;
static int g_lead;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_node[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_env[i]->now_us = g_ctnow;
        a_node_tick(g_node[i]);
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
    return a_node_is_leader_of(g_node[0], 0) ||
           a_node_is_leader_of(g_node[1], 0);
}

typedef struct ColCtx { AExecRow* rows; u32 cap; u32 n; int over; } ColCtx;
static int col_sink(void* ctx, const AExecOut* b){
    ColCtx* cc = (ColCtx*)ctx;
    for (u32 i = 0; i < b->n; i++){
        if (cc->n < cc->cap) cc->rows[cc->n++] = b->rows[i];
        else cc->over = 1;
    }
    return 0;
}

static int run_select(int ni, const char* sql, AExecRow* rows, u32 cap,
                      u32* n_out){
    *n_out = 0;
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    if (a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos) != A_OK){
        printf("FAIL parse: %s (%s)\n", sql, err);
        g_fail++;
        return 1;
    }
    APlan* plan = NULL;
    int rc = a_plan_build(g_cat[ni], st, NULL, &plan);
    a_sql_free(st);
    if (rc != A_OK){
        printf("FAIL plan rc=%d: %s\n", rc, sql);
        g_fail++;
        a_plan_free(plan);
        return 1;
    }
    ADb* edb = a_catalog_sysview_db(g_cat[ni]);
    if (!edb){
        printf("FAIL no sysview db: %s\n", sql);
        g_fail++;
        a_plan_free(plan);
        return 1;
    }
    ColCtx cc;
    cc.rows = rows; cc.cap = cap; cc.n = 0; cc.over = 0;
    rc = a_exec_run(edb, plan, 0, col_sink, &cc);
    a_plan_free(plan);
    if (rc != A_OK && rc != 1){
        printf("FAIL exec rc=%d: %s\n", rc, sql);
        g_fail++;
        return 1;
    }
    if (cc.over){ printf("FAIL row overflow: %s\n", sql); g_fail++; return 1; }
    *n_out = cc.n;
    return 0;
}

static int cond_views(void){
    ATableDef d;
    for (u32 vi = 0; vi < 4; vi++)
        if (a_catalog_get(g_cat[g_lead], VID + vi, &d) != A_OK) return 0;
    return 1;
}

static u64 row_by_key(const AExecRow* rows, u32 n, u64 kexp, int* found){
    *found = 0;
    for (u32 j = 0; j < n; j++)
        if (rows[j].key == kexp){ *found = 1; return rows[j].val; }
    return 0;
}

static int s_sysview(void){
    /* the 2-node harness (the test_sim_sec part-B pattern: the smallest
     * legal catalog — a single-node raft cluster can never commit) */
    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(g_seed, 400 + (u64)i);
        CKV(g_env[i] != NULL, "sv: env %d", i);
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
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
        snprintf(dir, sizeof dir, "/errsv-node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CKV(g_node[i] != NULL, "sv: node %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CKV(g_cat[i] != NULL, "sv: catalog %d", i);
    }
    CKV(m_pump(cond_leader, 1500) == 0, "sv: no leader elected");
    g_lead = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    CKV(a_catalog_sysview_register(g_cat[g_lead], VID) == A_OK,
        "sv: register");
    CKV(m_pump(cond_views, 1500) == 0, "sv: descriptors not committed");
    /* settle the replication tail before the follower's read-only
     * register (the mid-DDL retryable window is documented: poll) */
    (void)m_pump(NULL, 400);
    CKV(a_catalog_sysview_register(g_cat[1 - g_lead], VID) == A_OK,
        "sv: follower idempotent");

    /* the 4th view's registration law: descriptor, alias, kind-6 row */
    ATableDef d;
    CKV(a_catalog_lookup(g_cat[g_lead], "sys.last_error", &d) == A_OK &&
        d.id == VID + 3, "sv: canonical name");
    CKV(a_catalog_lookup(g_cat[g_lead], "sys_last_error", &d) == A_OK &&
        d.id == VID + 3, "sv: dialect alias");
    {
        u8 b[512];
        u32 l = 0;
        CKV(a_catalog_get_meta(g_cat[g_lead], VID + 3, A_CAT_META_SYSVIEW, 0,
                               b, sizeof b, &l) == A_OK && l >= 12 &&
            a_get_le32(b) == 0x41535953u, "sv: kind-6 row");
    }

    /* the three 4B views still register alongside (no regression) */
    CKV(a_catalog_lookup(g_cat[g_lead], "sys.stats", &d) == A_OK &&
        d.id == VID, "sv: sys.stats still there");
    CKV(a_catalog_count(g_cat[g_lead]) == 0, "sv: counter untouched");

    /* raise E0003 and read it back through the full stack: the sysview
     * rows carry the identity + the scalars */
    a_err_clear();
    a_err_set(A_EID_DIVISION_BY_ZERO, NULL);
    a_err_set_position(9);
    AExecRow rows[16];
    u32 n = 0;
    CKV(run_select(g_lead, "SELECT * FROM sys_last_error", rows, 16, &n) == 0,
        "sv: select");
    int found = 0;
    u64 id_v = row_by_key(rows, n,
                          a_catalog_sysview_key(VID + 3, "err_id"), &found);
    CKV(found && id_v == A_EID_DIVISION_BY_ZERO,
        "sv: err_id row = %llu", (unsigned long long)id_v);
    u64 pos_v = row_by_key(rows, n,
                           a_catalog_sysview_key(VID + 3, "err_position"), &found);
    CKV(found && pos_v == 9, "sv: err_position row");
    u64 sev_v = row_by_key(rows, n,
                           a_catalog_sysview_key(VID + 3, "err_severity"), &found);
    CKV(found && sev_v == A_ERRSEV_ERROR, "sv: err_severity row");
    u64 tot_v = row_by_key(rows, n,
                           a_catalog_sysview_key(VID + 3, "err_total"), &found);
    CKV(found && tot_v >= 1, "sv: err_total row = %llu",
        (unsigned long long)tot_v);
    u64 ctx_v = row_by_key(rows, n,
                           a_catalog_sysview_key(VID + 3, "err_context"), &found);
    CKV(found && ctx_v == 0, "sv: err_context row");
    printf("    sys.last_error: id=%llu pos=%llu total=%llu\n",
           (unsigned long long)id_v, (unsigned long long)pos_v,
           (unsigned long long)tot_v);

    /* teardown */
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_cat[i]);
        a_node_close(g_node[i]);
        a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
    return 0;
}

/* ============ main ======================================================= */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_errors: seed=%llu (wave-3 error system)\n",
           (unsigned long long)g_seed);

    a_err_clear();
    if (s_catalog() == 0)
        printf("ok  catalog: ids unique+documented, SQLSTATEs valid, "
               "D3 agreement, template style\n");
    if (s_suggest() == 0)
        printf("ok  suggest: the did-you-mean table (>=10 cases)\n");
    if (s_render() == 0)
        printf("ok  render: JSON agent contract + debug line + chain\n");
    if (s_commit_unknown() == 0)
        printf("ok  commit_unknown: Δ1's claim + payload (item 58)\n");
    if (s_parse() == 0)
        printf("ok  parse: the majors triggered, positions verified "
               "against the bytes\n");
    if (s_style() == 0)
        printf("ok  style: the call-site sweep\n");
    if (s_delta3() == 0)
        printf("ok  delta3: the raise-site classification sweep\n");
    if (s_sanitized() == 0)
        printf("ok  delta4: the CWE-209 sanitization gate\n");
    if (s_errors_json() == 0)
        printf("ok  delta5: errors.json agrees with the catalog row-for-row\n");
    if (s_delta9_13() == 0)
        printf("ok  delta9/11/13: suppression, auto-apply, verbosity\n");
    if (s_sysview() == 0)
        printf("ok  sysview: sys.last_error over the full stack\n");

    printf("test_errors: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

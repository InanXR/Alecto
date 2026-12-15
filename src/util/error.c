/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto alpha wave-3: the error system core (include/error.h is the
 * contract). Everything here is process-local, allocation-free and
 * deterministic: the catalog is a static table, the slot a static
 * struct, the chain a static frame stack, the suggestion engine a
 * capped Levenshtein over caller-supplied candidate sets.
 *
 * THE CATALOG (never-renamed primaries). Rows E0001..E0032 plus 0.0.2
 * item-58 Δ1's claim: E0031 = commit_unknown (FoundationDB's
 * commit_unknown_result for a Raft database — the probe fix class).
 * E0027..E0030 are the w-sec amendment's (the auth doctrine, the
 * credential-file refusal, the agent statement-class wall); the mapped
 * engine codes (E0016..E0023) are the D3 table's source of identity —
 * pgwire.c's SQLSTATE strings and this table must agree (test_errors
 * walks both and asserts the agreement). Site literals keep their wire
 * bytes; the id classifies the family. Δ2: every row also carries the
 * five-class retry taxonomy, the fault-class tag, and (where the fix is
 * mechanical) the typed action — the classification walk gates them.
 *
 * SINGLE-THREAD LAW: the slot, the chain and the counters follow the
 * codebase's cooperative single-threaded serving law (pgwire.c's
 * g_pg_copy_req precedent). No lock exists on purpose. */

#include "error.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* ---- the catalog -------------------------------------------------------- */

/* Primary-message style law (tests/test_errors.c enforces):
 *   - lowercase, one line, no trailing period
 *   - no function names; the offending value double-quoted
 *   - "cannot" not "unable"; "invalid" not "illegal"/"unknown"
 *   - the reason always stated
 * At most one %s per template (the offending token).
 *
 * 0.0.2 item-58 amendment Δ5 (the pillar): the table itself is
 * GENERATED — tools/errors.src is the single source; cmd/gen_errors.c
 * emits src/util/error_catalog.inc (included below), errors.json (the
 * client-embeddable registry), and the ERRORS.md catalog block, and
 * `make gen-check` regenerates + diffs the committed artifacts, so
 * the doc/catalog bidirectional gate is structurally true and the
 * never-renamed law has one point of enforcement. The generator embeds
 * the row laws (ascending ids, SQLSTATE shape, the five-class taxonomy,
 * the legacy/class derivation with the E0022 upgrade-set exception, the
 * probe payload's completeness) — a bad errors.src row dies at
 * generation, not three waves later in a battery.
 *
 * Δ1+Δ2 (the contract) ride the same rows: every row carries the
 * five-class retry taxonomy and the fault-class tag EXPLICITLY (no
 * defaults; the walk gates it); the typed-fix fields land with them;
 * the legacy `retry` string stays FROZEN row-by-row (the pre-Δ2 wire
 * contract; the class is the machine truth). */
static const AErrCat g_cat[A_EID_MAX] = {
#include "error_catalog.inc"
};

const AErrCat* a_err_cat(u32 id){
    if (id == 0 || id >= A_EID_MAX) return NULL;
    return &g_cat[id];
}

const AErrCat* a_err_cat_by_rc(int rc){
    for (u32 i = 1; i < A_EID_MAX; i++)
        if (g_cat[i].engine_rc == rc) return &g_cat[i];
    return &g_cat[A_EID_CORRUPT];      /* XX000-equivalent fallback */
}

void a_err_id_str(u32 id, char out[16]){
    /* the catalog's id space is E0001..E0255 (the plan's cap); the
     * modulo keeps -Werror=format-truncation= honest about the bound
     * without widening the buffer past the documented 16 bytes */
    snprintf(out, 16, "ALECTO-E%04u", id % 10000u);
}

/* ---- Δ2/Δ1: the taxonomy renderers -------------------------------------- */

const char* a_err_retry_class_str(u8 cls){
    switch (cls){
        case A_RETRY_SAME:          return "retry_same";
        case A_RETRY_WAIT:          return "wait";
        case A_RETRY_CORRECT_STATE: return "correct_state";
        case A_RETRY_PROBE:         return "probe";
        default:                    return "never";
    }
}

const char* a_err_fix_action_str(u8 act){
    switch (act){
        case A_FIX_REWRITE:    return "rewrite";
        case A_FIX_RETRY_WITH: return "retry_with";
        case A_FIX_PARAM:      return "param";
        case A_FIX_PROBE:      return "probe";
        default:               return "none";
    }
}

const char* a_err_fault_class_str(u8 fc){
    switch (fc){
        case A_FAULT_SERVER: return "server";
        case A_FAULT_MIXED:  return "mixed";
        default:             return "client";
    }
}

/* ---- Δ3: the SQLSTATE-first classifier -----------------------------------
 * Moved from pgwire.c's static pg_err_id (the classification belongs
 * to the catalog; the sweep and the boundary share one law). The map
 * is total over every SQLSTATE the raising sites use; XX000 resolves
 * to Δ3's enumerated handler row instead of falling into a syntax
 * family. Message refinement only where the code alone is ambiguous. */
u32 a_err_classify_sqlstate(const char* code, const char* msg){
    if (code){
        if (!strcmp(code, "42P01")) return A_EID_RELATION_NOT_FOUND;
        if (!strcmp(code, "42703")) return A_EID_COLUMN_NOT_FOUND;
        if (!strcmp(code, "42P02")) return A_EID_UNDEFINED_PARAMETER;
        if (!strcmp(code, "08P01")) return A_EID_PROTOCOL_VIOLATION;
        /* w-sec item 68: the statement wall's class — 42501 is shared
         * with the table denial below, the message discriminates */
        if (!strcmp(code, "42501")){
            if (msg && strstr(msg, "forbidden"))
                return A_EID_TABLE_FORBIDDEN;
            if (msg && strstr(msg, "credential file"))
                return A_EID_CRED_FILE_REFUSED;
            return A_EID_STMT_CLASS_DENIED;
        }
        if (!strcmp(code, "0A000")) return A_EID_FEATURE_NOT_SUPPORTED;
        if (!strcmp(code, "40001")) return A_EID_SERIALIZATION_FAILURE;
        if (!strcmp(code, "40002")) return A_EID_NOT_THE_LEADER;
        if (!strcmp(code, "22003")) return A_EID_OUT_OF_RANGE;
        if (!strcmp(code, "22P02")) return A_EID_INVALID_TEXT;
        if (!strcmp(code, "57014")) return A_EID_QUERY_CANCELED;
        if (!strcmp(code, "22001")) return A_EID_VALUE_TOO_LONG;
        if (!strcmp(code, "02000")) return A_EID_NO_DATA;
        if (!strcmp(code, "57P01")) return A_EID_NODE_CLOSED;
        if (!strcmp(code, "28P01")) return A_EID_AUTH_FAILED;
        if (!strcmp(code, "28000")){
            if (msg && strstr(msg, "role does not exist"))
                return A_EID_ROLE_ABSENT;
            if (msg && strstr(msg, "non-loopback"))
                return A_EID_NO_USERS_REMOTE;
            return A_EID_NO_USERS_REMOTE;
        }
        if (!strcmp(code, "26000")) return A_EID_STMT_ABSENT;
        if (!strcmp(code, "34000")) return A_EID_PORTAL_ABSENT;
        if (!strcmp(code, "XX000")) return A_EID_HANDLER_FAILED;
        if (!strcmp(code, "XX001")){
            if (msg && strstr(msg, "diverged")) return A_EID_DIVERGED;
            if (msg && strstr(msg, "flushed"))  return A_EID_WAL_HOLE;
            return A_EID_CORRUPT;
        }
        if (!strcmp(code, "58030")){
            if (msg && strstr(msg, "write-ahead")) return A_EID_WAL_WRITE_IO;
            return A_EID_IO_ERROR;
        }
        if (!strcmp(code, "54000")){
            if (msg && msg[0] && strstr(msg, "not leader"))
                return A_EID_NOT_THE_LEADER;
            if (msg && strstr(msg, "out of memory"))
                return A_EID_OUT_OF_MEMORY;
            return A_EID_INSUFFICIENT_RESOURCES;
        }
        if (!strcmp(code, "54001")) return A_EID_STATEMENT_TOO_COMPLEX;
        if (!strcmp(code, "53300")) return A_EID_INSUFFICIENT_RESOURCES;
                                    /* A30's too-many-clients lands with
                                     * its own row when the site ships;
                                     * until then the resources family
                                     * classifies it (no unnumbered id) */
        if (!strcmp(code, "42601")){
            if (msg && strstr(msg, "unterminated")) return A_EID_UNTERMINATED_STRING;
            /* Δ15's gate caught the Δ3 regression here: this arm used
             * to be terminal, so "string literal too long" classified
             * E0004 instead of E0002 — the parser-family fallback the
             * old pg_err_id always ran must stay reachable under the
             * syntax code */
            if (msg && strstr(msg, "string literal too long"))
                return A_EID_VALUE_TOO_LONG;
            return A_EID_INVALID_SYNTAX;
        }
    }
    return a_err_classify_parser(msg);
}

/* ---- Δ4 (CWE-209): the production scrubber --------------------------------
 * In-place-pattern redaction of the leak classes user-facing fields
 * must never carry: absolute paths under the known roots, IPv4
 * literals, drive-letter paths. One pass, no allocation, deterministic.
 * The token law: a path token starts at a root prefix and runs to the
 * next byte in " \t\n\r\"'()[]{}<>;,:=" or NUL; an IPv4 is 4 dot-
 * separated 1-3 digit runs with the same right boundary. Redactions:
 * "[path]", "[ip]", "[drive]". Everything else copies verbatim — on
 * the existing catalog (no matches) the copy is byte-identical. */
static const char* const g_scrub_roots[] = {
    "/home/", "/root/", "/Users/", "/var/", "/etc/", "/tmp/",
    "/opt/",  "/srv/",  "/usr/",   "/var/", "/proc/", "/dev/",
    "/run/",  "/data/",
};

static int scrub_path_at(const char* s, u32 i, u32 len, u32* tok_len){
    /* left boundary: a root must start a token ("foo/var/x" is a
     * relative path inside a word, not a leak) */
    if (i && !strchr(" \t\n\r\"'()[]{}<>;,:=", s[i - 1]) && s[i - 1])
        return 0;
    for (u32 r = 0; r < sizeof g_scrub_roots / sizeof g_scrub_roots[0]; r++){
        u32 rl = (u32)strlen(g_scrub_roots[r]);
        if (i + rl > len) continue;
        if (memcmp(s + i, g_scrub_roots[r], rl) != 0) continue;
        u32 j = i + rl;
        while (j < len && !strchr(" \t\n\r\"'()[]{}<>;,:=", s[j]) && s[j])
            j++;
        *tok_len = j - i;
        return 1;
    }
    return 0;
}

static int scrub_ipv4_at(const char* s, u32 i, u32 len, u32* tok_len){
    if (i && !strchr(" \t\n\r\"'()[]{}<>;,:=", s[i - 1]) && s[i - 1])
        return 0;                      /* "v1.2.3.4" is not an address */
    u32 j = i;
    for (int oct_ = 0; oct_ < 4; oct_++){
        u32 digits = 0;
        while (j < len && s[j] >= '0' && s[j] <= '9' && digits < 3){ j++; digits++; }
        if (!digits) return 0;
        if (oct_ < 3){
            if (j >= len || s[j] != '.') return 0;
            j++;
        }
    }
    /* the token must END at a boundary (an IPv4 inside a longer word
     * like 10.0.0.1x is not an address — copy verbatim) */
    if (j < len && s[j] && !strchr(" \t\n\r\"'()[]{}<>;,:=", s[j]))
        return 0;
    *tok_len = j - i;
    return 1;
}

u32 a_err_prod_scrub(const char* in, char* out, u32 cap){
    if (!in || !out || cap == 0) return 0;
    u32 len = (u32)strlen(in);
    u32 i = 0, o = 0;
    while (i < len){
        u32 tok = 0;
        const char* rep = NULL;
        u32 rlen = 0;
        if (scrub_path_at(in, i, len, &tok)){ rep = "[path]"; rlen = 6; }
        else if (scrub_ipv4_at(in, i, len, &tok)){ rep = "[ip]"; rlen = 4; }
        else if (len - i > 3 && ((in[i] >= 'A' && in[i] <= 'Z') ||
                                 (in[i] >= 'a' && in[i] <= 'z')) &&
                 in[i + 1] == ':' && (in[i + 2] == '\\' || in[i + 2] == '/')){
            rep = "[drive]"; rlen = 7;
            tok = 3;
            while (i + tok < len && !strchr(" \t\n\r\"'()[]{}<>;,:=", in[i + tok])
                   && in[i + tok])
                tok++;
        }
        if (rep){
            if (o + rlen >= cap) return 0;          /* no room: refuse */
            memcpy(out + o, rep, rlen);
            o += rlen;
            i += tok;
            continue;
        }
        if (o + 1 >= cap) return 0;
        out[o++] = in[i++];
    }
    out[o] = '\0';
    return o;
}

/* ---- the slot + the context chain --------------------------------------- */

static AErr g_err;
static u64  g_count;
static char g_ctx[A_ERR_CTX_MAX][A_ERR_CTX_FRAME_MAX];
static u32  g_ctx_n;

AErr* a_err_last(void){ return &g_err; }

void a_err_clear(void){
    memset(&g_err, 0, sizeof g_err);
}

/* copy the template's primary into dst, substituting the (at most one)
 * %s with the offender — done by hand so no non-literal format ever
 * reaches the printf family (the -Werror discipline) */
static void cat_expand(char* dst, u32 cap, const char* tmpl,
                       const char* offender){
    const char* pc = strstr(tmpl, "%s");
    if (!pc || !offender){
        snprintf(dst, cap, "%s", tmpl);
        return;
    }
    u32 pre = (u32)(pc - tmpl);
    u32 n = 0;
    if (pre >= cap - 1) pre = cap - 1;
    memcpy(dst, tmpl, pre);
    n = pre;
    u32 ol = (u32)strlen(offender);
    if (ol > cap - 1 - n) ol = cap - 1 - n;
    memcpy(dst + n, offender, ol);
    n += ol;
    const char* post = pc + 2;
    u32 pl = (u32)strlen(post);
    if (pl > cap - 1 - n) pl = cap - 1 - n;
    memcpy(dst + n, post, pl);
    n += pl;
    dst[n] = '\0';
}

/* the raise core: slot := catalog row (site primary overrides) + the
 * live context chain captured */
static AErr* err_raise(u32 id, const char* primary, const char* offender){
    const AErrCat* c = a_err_cat(id);
    if (!c) return NULL;
    AErr* e = &g_err;
    memset(e, 0, sizeof *e);
    e->err_id  = id;
    e->severity = c->severity;
    snprintf(e->sqlstate, sizeof e->sqlstate, "%s", c->sqlstate);
    if (primary) snprintf(e->message, sizeof e->message, "%s", primary);
    else         cat_expand(e->message, sizeof e->message, c->message, offender);
    if (c->hint) snprintf(e->hint, sizeof e->hint, "%s", c->hint);
    e->n_context = g_ctx_n < A_ERR_CTX_MAX ? g_ctx_n : A_ERR_CTX_MAX;
    for (u32 i = 0; i < e->n_context; i++){
        snprintf(e->context[i], A_ERR_CTX_FRAME_MAX, "%s", g_ctx[i]);
    }
    g_count++;
    return e;
}

AErr* a_err_set(u32 id, const char* offender){
    return err_raise(id, NULL, offender);
}

AErr* a_err_set_msg(u32 id, const char* fmt, ...){
    char primary[A_ERR_MESSAGE_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(primary, sizeof primary, fmt, ap);
    va_end(ap);
    return err_raise(id, primary, NULL);
}

AErr* a_err_set_commit_unknown(u32 client_id, u64 req_id,
                               const char* fmt, ...){
    char primary[A_ERR_MESSAGE_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(primary, sizeof primary, fmt, ap);
    va_end(ap);
    AErr* e = err_raise(A_EID_COMMIT_UNKNOWN, primary, NULL);
    if (!e) return NULL;
    e->probe_client = client_id;
    e->probe_req    = req_id;
    e->probe_set    = 1;
    return e;
}

/* ---- Δ6: the query fingerprint + the error_stats registry ------------- */

u64 a_err_query_fingerprint(const char* sql, u32 len){
    if (!sql || !len) return 0;
    /* normalized-SQL hash (pg_stat_statements' queryId lineage):
     * case-fold + whitespace runs collapse to ONE space, leading and
     * trailing runs trim entirely, then FNV-1a 64 — the same transform
     * any future statement-stats view must reuse so the error record
     * and the statement row agree. The pending-space fold emits the
     * separator only when real content follows (a trailing \n must
     * not change the shape). */
    u64 h = 1469598103934665603ull;
    int pending_space = 0;
    int emitted = 0;
    for (u32 i = 0; i < len; i++){
        char c = sql[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r'){
            if (emitted) pending_space = 1;
            continue;
        }
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (pending_space){
            h ^= (u8)' ';
            h *= 1099511628211ull;
            pending_space = 0;
        }
        h ^= (u8)c;
        h *= 1099511628211ull;
        emitted = 1;
    }
    /* a final mixing step keeps distinct texts that differ only in
     * whitespace from colliding trivially (the hash is an identity
     * bucket, not a security primitive) */
    h ^= h >> 33;
    return h ? h : 1;                   /* 0 = unset sentinel */
}

void a_err_set_fingerprint(u64 fp){
    if (!g_err.err_id) return;
    g_err.fingerprint = fp;
    g_err.fingerprint_set = 1;
}

/* the registry: fixed slots, (id, fp) key, count-desc hot; the walk
 * reads a sorted copy. Single-thread law: no locks, statics. */
static AErrStat g_stats[A_ERR_STATS_CAP];
static u32 g_stats_n;
static u64 g_stats_by_id[A_EID_MAX];

void a_err_stats_note(u32 id, u64 fp, u64 now_us){
    if (!id || id >= A_EID_MAX) return;
    /* Δ14 (OTel error.type): the fold is the single error-event
     * emitter — the ring's error rows carry the stable id in the
     * semantic convention's attribute shape */
    a_err_event_note(now_us, id, fp,
                     g_err.session_id, g_err.request_seq, 1);
    g_stats_by_id[id]++;
    for (u32 i = 0; i < g_stats_n; i++){
        if (g_stats[i].id == id && g_stats[i].fingerprint == fp){
            g_stats[i].count++;
            g_stats[i].last_us = now_us;
            return;
        }
    }
    if (g_stats_n < A_ERR_STATS_CAP){
        g_stats[g_stats_n].id = id;
        g_stats[g_stats_n].fingerprint = fp;
        g_stats[g_stats_n].count = 1;
        g_stats[g_stats_n].first_us = now_us;
        g_stats[g_stats_n].last_us = now_us;
        g_stats_n++;
        return;
    }
    /* full: evict the least-counted, oldest-touched slot — the busiest
     * failure shapes stay queryable forever */
    u32 worst = 0;
    for (u32 i = 1; i < A_ERR_STATS_CAP; i++){
        if (g_stats[i].count < g_stats[worst].count ||
            (g_stats[i].count == g_stats[worst].count &&
             g_stats[i].last_us < g_stats[worst].last_us))
            worst = i;
    }
    g_stats[worst].id = id;
    g_stats[worst].fingerprint = fp;
    g_stats[worst].count = 1;
    g_stats[worst].first_us = now_us;
    g_stats[worst].last_us = now_us;
}

u32 a_err_stats_rows(AErrStat* out, u32 cap){
    u32 n = g_stats_n < cap ? g_stats_n : cap;
    if (out) memcpy(out, g_stats, n * sizeof *out);
    /* insertion sort by count desc (stable, deterministic; the
     * registry is bounded at 256 so O(n^2) is honest here) */
    for (u32 i = 1; out && i < n; i++){
        AErrStat key = out[i];
        u32 j = i;
        while (j > 0 && out[j-1].count < key.count){
            out[j] = out[j-1];
            j--;
        }
        out[j] = key;
    }
    return n;
}

u64 a_err_stats_total(u32 id){
    return id < A_EID_MAX ? g_stats_by_id[id] : 0;
}

/* ---- Δ8: correlation ids ----------------------------------------------- */

void a_err_set_correlation(u64 session_id, u64 request_seq){
    if (!g_err.err_id) return;
    g_err.session_id = session_id;
    g_err.request_seq = request_seq;
}

void a_err_set_request_id(const char* id){
    if (!g_err.err_id || !id || !id[0]) return;
    snprintf(g_err.request_id, sizeof g_err.request_id, "%s", id);
    g_err.request_id_set = 1;
}

/* ---- Δ9: error-storm suppression (SRE cascading-failure practice) ----
 * The daemon's per-raise log/event paths ask the filter before emitting:
 * the first occurrence of an (id, fingerprint) class logs; repeats
 * within the 5s window suppress silently; the first occurrence AFTER
 * the window closes also reports how many were held ("repeated N
 * times in 5s" — the readable-log law under cascade). Bounded state
 * (4 class slots), no allocation, deterministic. The client-facing
 * surfaces NEVER filter — the agent contract always answers; this
 * guards the operator's log volume. */
#define A_ERR_STORM_SLOTS 4
#define A_ERR_STORM_WINDOW_US (5ull * 1000000ull)
static struct {
    u32 id;
    u64 fp;
    u64 first_us;
    u64 suppressed;         /* repeats held inside the window */
    u8  active;
} g_storm[A_ERR_STORM_SLOTS];

/* returns 1 = emit this raise (with *suppressed_out = the repeats the
 * closed window held, 0 when none), 0 = suppress (a repeat inside the
 * window). a_err_storm_reset: the test battery's control. */
int a_err_storm_should_log(u32 id, u64 fp, u64 now_us, u64* suppressed_out){
    u32 slot = (id * 2654435761u) ^ (u32)(fp >> 32);
    slot %= A_ERR_STORM_SLOTS;
    u64 held = 0;
    int emit;
    if (g_storm[slot].active && g_storm[slot].id == id &&
        g_storm[slot].fp == fp){
        if (now_us - g_storm[slot].first_us < A_ERR_STORM_WINDOW_US){
            g_storm[slot].suppressed++;
            if (suppressed_out) *suppressed_out = 0;
            return 0;                       /* suppressed */
        }
        held = g_storm[slot].suppressed;    /* the closed window's count */
        emit = 1;
    } else {
        emit = 1;
    }
    g_storm[slot].id = id;
    g_storm[slot].fp = fp;
    g_storm[slot].first_us = now_us;
    g_storm[slot].suppressed = 0;
    g_storm[slot].active = 1;
    if (suppressed_out) *suppressed_out = held;
    return emit;
}

void a_err_storm_reset(void){
    memset(g_storm, 0, sizeof g_storm);
}

/* ---- 0.0.2 item 57 + Δ14: the OTel-semantic event ring ---------------
 * A bounded in-process ring of structured events (JSON lines, the OTel
 * semantic-convention attribute names). Δ14's law: every error event
 * carries error.type = "ALECTO-EXXXX" per the convention; the fold
 * point (a_err_stats_note) is the single emitter, so every boundary —
 * pgwire, http — lands in the ring for free. The surfaces read the
 * ring: /events (JSON lines) on http; the daemon's structured log can
 * mirror it. Deterministic: the caller supplies the clock. */
#define A_ERR_EV_RING 64
static AErrEvent g_evring[A_ERR_EV_RING];
static u32 g_evring_head;      /* next write slot; count = min(written, CAP) */
static u64 g_evring_written;

void a_err_event_note(u64 now_us, u32 id, u64 fp, u64 session_id,
                      u64 request_seq, int is_error){
    AErrEvent* e = &g_evring[g_evring_head % A_ERR_EV_RING];
    e->now_us = now_us;
    e->id = id;
    e->fingerprint = fp;
    e->session_id = session_id;
    e->request_seq = request_seq;
    snprintf(e->request_id, sizeof e->request_id, "%s",
             g_err.request_id_set ? g_err.request_id : "");
    e->is_error = is_error ? 1 : 0;
    g_evring_head++;
    g_evring_written++;
}

u32 a_err_events(AErrEvent* out, u32 cap){
    u64 n = g_evring_written < A_ERR_EV_RING ? g_evring_written
                                              : A_ERR_EV_RING;
    if (n > cap) n = cap;
    /* newest-first: the operator wants the latest event at the top */
    for (u64 i = 0; i < n; i++){
        u64 src = g_evring_head - 1 - i;   /* head is the next WRITE */
        out[i] = g_evring[src % A_ERR_EV_RING];
    }
    return (u32)n;
}

u64 a_err_events_total(void){ return g_evring_written; }

void a_err_set_detail(const char* fmt, ...){
    if (!g_err.err_id) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err.detail, sizeof g_err.detail, fmt, ap);
    va_end(ap);
}

void a_err_set_hint(const char* fmt, ...){
    if (!g_err.err_id) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err.hint, sizeof g_err.hint, fmt, ap);
    va_end(ap);
}

void a_err_set_position(u32 pos){
    if (g_err.err_id) g_err.position = pos;
}

void a_err_set_internal(u32 pos, const char* wrapped_query){
    if (!g_err.err_id) return;
    g_err.internal_position = pos;
    if (wrapped_query)
        snprintf(g_err.internal_query, sizeof g_err.internal_query,
                 "%s", wrapped_query);
}

void a_err_set_object(const char* schema, const char* table,
                      const char* column, const char* datatype,
                      const char* constraint){
    if (!g_err.err_id) return;
    if (schema)    snprintf(g_err.schema,    sizeof g_err.schema,    "%s", schema);
    if (table)     snprintf(g_err.table,     sizeof g_err.table,     "%s", table);
    if (column)    snprintf(g_err.column,    sizeof g_err.column,    "%s", column);
    if (datatype)  snprintf(g_err.datatype,  sizeof g_err.datatype,  "%s", datatype);
    if (constraint) snprintf(g_err.constraint, sizeof g_err.constraint, "%s", constraint);
}

void a_err_push_context(const char* fmt, ...){
    if (g_ctx_n >= A_ERR_CTX_MAX) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ctx[g_ctx_n], A_ERR_CTX_FRAME_MAX, fmt, ap);
    va_end(ap);
    g_ctx[g_ctx_n][A_ERR_CTX_FRAME_MAX - 1] = '\0';
    g_ctx_n++;
}

void a_err_pop_context(void){
    if (g_ctx_n) g_ctx_n--;
}

/* ---- the parser classification (ps_fail's one-call raise) ---------------- */

/* the grammar's literal families -> catalog ids. The literals belong to
 * the grammar (the reactive agent's sql.c regions); this reads only the
 * formatted text, so the mapping survives literal edits that stay in
 * the family vocabulary. */
u32 a_err_classify_parser(const char* m){
    if (!m || !m[0]) return A_EID_INVALID_SYNTAX;
    if (!strncmp(m, "out of memory", 13)) return A_EID_OUT_OF_MEMORY;
    if (strstr(m, "unterminated")) return A_EID_UNTERMINATED_STRING;
    if (strstr(m, "string literal too long")) return A_EID_VALUE_TOO_LONG;
    /* 0.0.2 β-3 (A25): the depth family moves to its own PG-conformant
     * row — 54001 statement_too_complex (E0032). "too deep" is the
     * parser's depth-cap message; the stackguard converts genuine stack
     * exhaustion to the same class. The remaining width family ("too
     * many", "too long", "too large") stays E0010/54000. */
    if (strstr(m, "too deep") || strstr(m, "too complex") ||
        strstr(m, "depth limit"))
        return A_EID_STATEMENT_TOO_COMPLEX;
    if (strstr(m, "too long") || strstr(m, "too many") ||
        strstr(m, "too large"))
        return A_EID_INSUFFICIENT_RESOURCES;
    if (strstr(m, "does not exist")){
        if (strstr(m, "column")) return A_EID_COLUMN_NOT_FOUND;
        return A_EID_RELATION_NOT_FOUND;
    }
    if (strstr(m, "not supported")) return A_EID_FEATURE_NOT_SUPPORTED;
    return A_EID_INVALID_SYNTAX;
}

AErr* a_err_raise_parse(const char* message, u32 pos, const char* token){
    u32 id = a_err_classify_parser(message);
    AErr* e = err_raise(id, message, NULL);
    if (!e) return NULL;
    e->position = pos;
    /* the catch-proof: only an identifier token against the keyword
     * set — the grammar's "expected X" family is where typos land */
    if (token && token[0] &&
        (id == A_EID_INVALID_SYNTAX || id == A_EID_SYNTAX_AT_OR_NEAR)){
        u32 n = 0;
        const char* const* kw = a_err_keywords(&n);
        (void)a_err_suggest(token, "keyword", kw, n);
    }
    return e;
}

/* ---- the suggestion engine ------------------------------------------------ */

static char fold(char c){
    if (c >= 'A' && c <= 'Z') return (char)(c - 'A' + 'a');
    return c;
}

int a_err_edit_distance_capped(const char* a, const char* b, u32 cap){
    if (!a || !b) return (int)cap + 1;
    u32 la = (u32)strlen(a), lb = (u32)strlen(b);
    if (la > A_ERR_TOKEN_MAX || lb > A_ERR_TOKEN_MAX) return (int)cap + 1;
    if (la == 0) return lb <= cap ? (int)lb : (int)cap + 1;
    if (lb == 0) return la <= cap ? (int)la : (int)cap + 1;
    u32 prev[A_ERR_TOKEN_MAX + 1];
    u32 row[A_ERR_TOKEN_MAX + 1];
    for (u32 j = 0; j <= lb; j++) prev[j] = j;
    for (u32 i = 1; i <= la; i++){
        row[0] = i;
        u32 row_min = i;
        for (u32 j = 1; j <= lb; j++){
            u32 cost = fold(a[i-1]) == fold(b[j-1]) ? 0u : 1u;
            u32 v = prev[j-1] + cost;
            if (prev[j] + 1 < v) v = prev[j] + 1;
            if (row[j-1] + 1 < v) v = row[j-1] + 1;
            row[j] = v;
            if (v < row_min) row_min = v;
        }
        if (row_min > cap) return (int)cap + 1;   /* the band prune */
        memcpy(prev, row, (size_t)(lb + 1) * sizeof(u32));
    }
    return prev[lb] <= cap ? (int)prev[lb] : (int)cap + 1;
}

const char* a_err_suggest(const char* input, const char* type,
                          const char* const* candidates, u32 n){
    if (!input || !input[0] || !candidates || !n) return NULL;
    const char* best = NULL;
    int best_d = A_ERR_SUGGEST_MAX_DIST + 1;
    int best_prefix = 0;
    for (u32 i = 0; i < n; i++){
        if (!candidates[i]) continue;
        int d = a_err_edit_distance_capped(input, candidates[i],
                                           A_ERR_SUGGEST_CAP);
        if (d > A_ERR_SUGGEST_MAX_DIST) continue;
        /* the tie-break: at equal distance, the candidate that has the
         * input as a prefix wins (WHER -> WHERE, not WHEN — both are
         * distance 1, the prefix carries the intent); otherwise the
         * first listed candidate wins (deterministic) */
        int prefix = (u32)strlen(candidates[i]) > (u32)strlen(input) &&
                     strncasecmp(candidates[i], input, strlen(input)) == 0;
        if (d < best_d || (d == best_d && prefix && !best_prefix)){
            best_d = d;
            best = candidates[i];
            best_prefix = prefix;
        }
    }
    if (!best) return NULL;
    if (g_err.err_id){
        snprintf(g_err.sug_type, sizeof g_err.sug_type, "%s",
                 type ? type : "other");
        snprintf(g_err.sug_from, sizeof g_err.sug_from, "%s", input);
        snprintf(g_err.sug_to, sizeof g_err.sug_to, "%s", best);
        if (!g_err.hint[0])
            snprintf(g_err.hint, sizeof g_err.hint,
                     "Did you mean \"%s\"?", best);
    }
    return best;
}

/* sql.c's kw() vocabulary (the grep of the grammar), alphabetical */
static const char* const g_keywords[] = {
    "ADD", "AGAINST", "ALL", "ALTER", "AND", "ANTI", "AS", "ASC",
    "BETWEEN", "BRANCH", "BY", "CASE", "COLUMN", "CREATE", "CROSS",
    "DELETE", "DESC", "DISTINCT", "DROP", "ELSE", "END", "ESCAPE",
    "EXCEPT", "FLAGS", "FROM", "FULL", "GROUP", "HAVING", "IN", "INDEX",
    "INNER", "INSERT", "INTERSECT", "INTO", "IS", "JOIN", "KEY", "LEFT",
    "LIKE", "LIMIT", "LIVE", "MATCH", "NOT", "NULL", "OF", "OFFSET",
    "ON", "OR", "ORDER", "OUTER", "OVER", "PARTITION", "PRIMARY",
    "RETURNING", "RIGHT", "SELECT", "SEMI", "SET", "TABLE", "THEN",
    "TO", "TRANSFER", "TRUNCATE", "UNION", "UPDATE", "VALUES", "VIEW",
    "WHEN", "WHERE", "WITH",
};

const char* const* a_err_keywords(u32* n_out){
    if (n_out) *n_out = (u32)(sizeof g_keywords / sizeof g_keywords[0]);
    return g_keywords;
}

/* ---- renderers ------------------------------------------------------------- */

const char* a_err_severity_str(u8 sev){
    switch (sev){
        case A_ERRSEV_FATAL: return "FATAL";
        case A_ERRSEV_PANIC: return "PANIC";
        default:             return "ERROR";
    }
}

/* line/column from a 1-based byte position: bytes are ASCII in the
 * grammar's world, so byte == character; the column is the 1-based
 * offset from the line's last '\n' (or the string start) */
static void pos_line_col(const char* q, u32 pos, u32* line, u32* col){
    u32 l = 1, c = 1;
    if (q && pos){
        u32 upto = pos - 1;
        for (u32 i = 0; i < upto && q[i]; i++){
            if (q[i] == '\n'){ l++; c = 1; }
            else c++;
        }
    }
    *line = l; *col = c;
}

u32 a_err_debug_line(const AErr* e, const char* query, char* buf, u32 cap){
    if (!e || !buf || cap < 32u) return (u32)A_ERR_TOOBIG;
    char id[16];
    a_err_id_str(e->err_id, id);
    int n = snprintf(buf, cap, "%s [%s] %s", id, e->sqlstate, e->message);
    if (n < 0) return (u32)A_ERR_IO;
    u32 off = (u32)n;
    if (e->position && off < cap){
        u32 line, col;
        pos_line_col(query, e->position, &line, &col);
        n = snprintf(buf + off, cap - off, " | pos=%u (line %u, col %u)",
                     e->position, line, col);
        if (n < 0) return (u32)A_ERR_IO;
        off += (u32)n;
        if (off > cap) off = cap;
    }
    for (u32 i = 0; i < e->n_context && off < cap; i++){
        n = snprintf(buf + off, cap - off, "%s%s",
                     i ? "; " : " | ctx=", e->context[i]);
        if (n < 0) return (u32)A_ERR_IO;
        off += (u32)n;
        if (off > cap) off = cap;
    }
    if (off < cap) buf[off++] = '\n';
    return off;
}

/* JSON string escape: " \ and the C0 range; UTF-8 passes through
 * untouched (the grammar's identifiers are ASCII; message bytes are
 * whatever the site put there) */
static u32 json_escape(char* dst, u32 cap, const char* src){
    u32 n = 0;
    if (!src) return 0;
    for (const char* p = src; *p; p++){
        char tmp[8];
        const char* rep = NULL;
        u32 rl = 0;
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\'){
            tmp[0] = '\\'; tmp[1] = (char)c; rl = 2;
        } else if (c == '\n'){ tmp[0]='\\'; tmp[1]='n'; rl = 2; }
        else if (c == '\r'){ tmp[0]='\\'; tmp[1]='r'; rl = 2; }
        else if (c == '\t'){ tmp[0]='\\'; tmp[1]='t'; rl = 2; }
        else if (c < 0x20){
            rl = (u32)snprintf(tmp, sizeof tmp, "\\u%04x", c);
        } else {
            tmp[0] = (char)c; rl = 1;
        }
        rep = tmp;
        if (n + rl + 1 >= cap) return 0;       /* caller checks cap */
        if (rep){ memcpy(dst + n, rep, rl); n += rl; }
    }
    dst[n] = '\0';
    return n;
}

/* append a "key":"escaped-value" pair; *off advances; 0 ok, 1 no room.
 * Δ4: in production the value scrubs first (CWE-209 — no paths, no IP
 * literals, no drive letters on client surfaces); ALECTO_ERR_DEBUG
 * renders raw (the server-side debug form keeps full context).
 * esc sizing: the largest rendered field is detail (512), every byte
 * of which can expand to 6 (\u00XX) — but the C0 expansion only hits
 * control bytes; quotes/backslashes double. 2x the detail cap covers
 * both worst cases the surfaces can produce. */
static int json_pair(char* buf, u32 cap, u32* off,
                     const char* key, const char* val, int comma){
    char esc[A_ERR_DETAIL_MAX * 2];
    if (val && val[0]){
        char scrub[A_ERR_DETAIL_MAX * 2];
        const char* src = val;
        if (!getenv("ALECTO_ERR_DEBUG")){
            u32 n = a_err_prod_scrub(val, scrub, (u32)sizeof scrub);
            if (!n && val[0]) return 1;       /* no room */
            src = scrub;
        }
        if (!json_escape(esc, sizeof esc, src)) return 1;  /* no room */
    } else {
        esc[0] = '\0';
    }
    int n = snprintf(buf + *off, cap - *off, "%s\"%s\":\"%s\"",
                     comma ? "," : "", key, esc);
    if (n < 0 || (u32)n >= cap - *off) return 1;
    *off += (u32)n;
    return 0;
}

/* append a bare "escaped" array element; 0 ok, 1 no room */
static int json_elem(char* buf, u32 cap, u32* off,
                      const char* val, int comma){
    char esc[A_ERR_CTX_FRAME_MAX * 6];
    if (!json_escape(esc, sizeof esc, val)) return 1;
    int n = snprintf(buf + *off, cap - *off, "%s\"%s\"",
                     comma ? "," : "", esc);
    if (n < 0 || (u32)n >= cap - *off) return 1;
    *off += (u32)n;
    return 0;
}

u32 a_err_render_json(const AErr* e, const char* query, char* buf, u32 cap){
    if (!e || !e->err_id || !buf || cap < 64u) return (u32)A_ERR_TOOBIG;
    /* Δ13 (PG's own knob, honored on the surfaces Alecto renders):
     * ALECTO_ERR_VERBOSITY=terse answers {id, severity, sqlstate,
     * message, retry} — the token-economy form for tight loops;
     * default and verbose render the full agent contract (the wire
     * always carries every field; psql's own \set VERBOSITY governs
     * its display independently — zero new protocol). Unset = default
     * = the frozen bytes. */
    int terse = 0;
    {
        const char* v = getenv("ALECTO_ERR_VERBOSITY");
        if (v && strcmp(v, "terse") == 0) terse = 1;
    }
    char id[16];
    a_err_id_str(e->err_id, id);
    u32 off = 0;
    int n = snprintf(buf, cap, "{\"error\":{\"id\":\"%s\"", id);
    if (n < 0) return (u32)A_ERR_IO;
    off = (u32)n;
    if (json_pair(buf, cap, &off, "severity",
                  a_err_severity_str(e->severity), 1)) return (u32)A_ERR_TOOBIG;
    if (json_pair(buf, cap, &off, "sqlstate", e->sqlstate, 1)) return (u32)A_ERR_TOOBIG;
    if (json_pair(buf, cap, &off, "message", e->message, 1)) return (u32)A_ERR_TOOBIG;
    if (terse) goto terse_tail;
    if (e->detail[0] && json_pair(buf, cap, &off, "detail", e->detail, 1))
        return (u32)A_ERR_TOOBIG;
    if (e->hint[0] && json_pair(buf, cap, &off, "hint", e->hint, 1))
        return (u32)A_ERR_TOOBIG;
    if (e->position){
        u32 line, col;
        pos_line_col(query, e->position, &line, &col);
        n = snprintf(buf + off, cap - off,
                     ",\"position\":{\"line\":%u,\"column\":%u,\"byte\":%u}",
                     line, col, e->position);
        if (n < 0 || (u32)n >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)n;
    }
    if (e->sug_to[0]){
        /* Δ11 (rustc's machine_applicable, ported to SQL): every
         * suggestion the engine emits is a mechanical keyword/identifier
         * rewrite — auto-apply true; advisory fixes (create-index
         * prose) live in the catalog's fix text, which never carries
         * the flag */
        n = snprintf(buf + off, cap - off,
                     ",\"suggestion\":{\"type\":\"%s\",\"from\":\"%s\","
                     "\"to\":\"%s\",\"auto_apply\":true}",
                     e->sug_type, e->sug_from, e->sug_to);
        if (n < 0 || (u32)n >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)n;
    }
    /* Δ6: the fingerprint rides when the surface set it */
    if (e->fingerprint_set && e->fingerprint){
        int fn2 = snprintf(buf + off, cap - off,
                           ",\"fingerprint\":%llu",
                           (unsigned long long)e->fingerprint);
        if (fn2 < 0 || (u32)fn2 >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)fn2;
    }
    /* Δ8: correlation ids — client logs join server logs join metrics */
    if (e->session_id || e->request_seq || e->request_id_set){
        int fn3 = snprintf(buf + off, cap - off, ",\"correlation\":{");
        if (fn3 < 0 || (u32)fn3 >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)fn3;
        int first = 1;
        if (e->session_id){
            fn3 = snprintf(buf + off, cap - off, "%s\"session\":%llu",
                           first ? "" : ",",
                           (unsigned long long)e->session_id);
            if (fn3 < 0 || (u32)fn3 >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)fn3;
            first = 0;
        }
        if (e->request_seq){
            fn3 = snprintf(buf + off, cap - off, "%s\"seq\":%llu",
                           first ? "" : ",",
                           (unsigned long long)e->request_seq);
            if (fn3 < 0 || (u32)fn3 >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)fn3;
            first = 0;
        }
        if (e->request_id_set){
            char esc[128];
            if (!json_escape(esc, sizeof esc, e->request_id))
                return (u32)A_ERR_TOOBIG;
            fn3 = snprintf(buf + off, cap - off, "%s\"request_id\":\"%s\"",
                           first ? "" : ",", esc);
            if (fn3 < 0 || (u32)fn3 >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)fn3;
            first = 0;
        }
        fn3 = snprintf(buf + off, cap - off, "}");
        if (fn3 < 0 || (u32)fn3 >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)fn3;
    }
    if (e->n_context){
        n = snprintf(buf + off, cap - off, ",\"context_chain\":[");
        if (n < 0 || (u32)n >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)n;
        for (u32 i = 0; i < e->n_context; i++){
            if (json_elem(buf, cap, &off, e->context[i], i != 0))
                return (u32)A_ERR_TOOBIG;
        }
        n = snprintf(buf + off, cap - off, "]");
        if (n < 0 || (u32)n >= cap - off) return (u32)A_ERR_TOOBIG;
        off += (u32)n;
    }
terse_tail:
    /* the shared tail: fix + retry (+fix_action) — the machine
     * contract; terse keeps them (the taxonomy IS the terse form;
     * the human-readable extras are what it sheds). */
    {
        const AErrCat* c = a_err_cat(e->err_id);
        if (c && json_pair(buf, cap, &off, "fix", c->fix, 1))
            return (u32)A_ERR_TOOBIG;
        /* Δ2: the five-class machine contract replaces the legacy
         * string; errors.json + the docs carry both spellings */
        if (c){
            int rn = snprintf(buf + off, cap - off,
                             ",\"retry\":{\"class\":\"%s\",\"after_ms\":%u}",
                             a_err_retry_class_str(c->retry_class),
                             c->retry_after_ms);
            if (rn < 0 || (u32)rn >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)rn;
        }
        /* Δ1: the typed fix payload — only rows that carry a mechanical
         * action render the object; the probe's parameters substitute
         * from the slot (unset -> the template verbatim). The %u hole
         * is spliced BY HAND (the -Werror non-literal-format law) */
        if (c && c->fix_action != A_FIX_NONE){
            char probe[A_ERR_QUERY_MAX];
            probe[0] = '\0';
            if (c->fix_action == A_FIX_PROBE && c->fix_probe){
                const char* hole = strstr(c->fix_probe, "%u");
                u32 o = 0;
                u32 pre = hole ? (u32)(hole - c->fix_probe)
                               : (u32)strlen(c->fix_probe);
                if (pre >= sizeof probe) pre = sizeof probe - 1;
                memcpy(probe, c->fix_probe, pre);
                o = pre;
                if (hole && e->probe_set){
                    u32 wl = (u32)snprintf(probe + o, sizeof probe - o,
                                           "%u", e->probe_client);
                    if (wl >= sizeof probe - o) return (u32)A_ERR_TOOBIG;
                    o += wl;
                } else if (hole){
                    if (o + 2 >= sizeof probe) return (u32)A_ERR_TOOBIG;
                    probe[o++] = '<'; probe[o++] = 'c'; probe[o++] = '>';
                }
                const char* post = hole ? hole + 2 : "";
                u32 pl = (u32)strlen(post);
                if (pl >= sizeof probe - o) pl = sizeof probe - o - 1;
                memcpy(probe + o, post, pl);
                probe[o + pl] = '\0';
            }
            char esc[A_ERR_QUERY_MAX * 2];
            if (probe[0] && !json_escape(esc, sizeof esc, probe))
                return (u32)A_ERR_TOOBIG;
            int fn_ = snprintf(buf + off, cap - off,
                             ",\"fix_action\":{\"action\":\"%s\","
                             "\"auto_apply\":true",
                             a_err_fix_action_str(c->fix_action));
            if (fn_ < 0 || (u32)fn_ >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)fn_;
            if (probe[0]){
                fn_ = snprintf(buf + off, cap - off,
                             ",\"probe\":\"%s\"", esc);
                if (fn_ < 0 || (u32)fn_ >= cap - off) return (u32)A_ERR_TOOBIG;
                off += (u32)fn_;
            }
            if (c->fix_if_applied && c->fix_if_applied[0] &&
                json_pair(buf, cap, &off, "if_applied",
                          c->fix_if_applied, 1))
                return (u32)A_ERR_TOOBIG;
            if (c->fix_if_not_applied && c->fix_if_not_applied[0] &&
                json_pair(buf, cap, &off, "if_not_applied",
                          c->fix_if_not_applied, 1))
                return (u32)A_ERR_TOOBIG;
            if (c->fix_rationale && c->fix_rationale[0] &&
                json_pair(buf, cap, &off, "rationale",
                          c->fix_rationale, 1))
                return (u32)A_ERR_TOOBIG;
            fn_ = snprintf(buf + off, cap - off, "}");
            if (fn_ < 0 || (u32)fn_ >= cap - off) return (u32)A_ERR_TOOBIG;
            off += (u32)fn_;
        }
    }
    n = snprintf(buf + off, cap - off, "}}");
    if (n < 0 || (u32)n >= cap - off) return (u32)A_ERR_TOOBIG;
    off += (u32)n;
    return off;
}

/* ---- sys.last_error readers ------------------------------------------------- */

u64 a_err_last_id(void){ return g_err.err_id; }
u64 a_err_last_position(void){ return g_err.position; }
u64 a_err_last_severity(void){ return g_err.severity; }
u64 a_err_last_context(void){ return g_err.n_context; }
u64 a_err_count(void){ return g_count; }

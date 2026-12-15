/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_ERROR_H
#define A_ERROR_H
#include "alecto.h"

/* Alecto alpha wave-3: the error system (the operator's plan, frozen).
 *
 * THE MODEL. AErr is PostgreSQL's ErrorResponse 5-tuple (severity,
 * sqlstate, primary, detail, hint) plus Rust-style stability extras: a
 * never-renamed catalog id (ALECTO-E0001..E0030), the 1-based parse
 * position, internal position/query for wrapped statements, the
 * schema/table/column/datatype/constraint object fields, and a context
 * chain captured at raise time.
 *
 * THE PROCESS SLOT. One AErr per process (g_* inside error.c) follows
 * the codebase's single-threaded serving law (pgwire.c's g_pg_copy_req
 * is the precedent): every server loop is cooperative single-threaded,
 * so a slot + explicit clear/set is race-free by construction. The
 * boundaries RAISE (a_err_set*, capture the context chain), the
 * surfaces RENDER (pgwire ErrorResponse fields, the HTTP JSON form,
 * sys.last_error, the debug log).
 *
 * THE CATALOG is the source of identity: stable ids, stable primary
 * templates (at most one %s — the offending token), SQLSTATEs, the
 * retry class, and the one-line fix. Primary messages are STYLE-GUIDED
 * (tests/test_errors.c is the gate): lowercase, no trailing period, no
 * function names, "cannot" not "unable", "invalid" not "illegal"/
 * "unknown", the offending value double-quoted, the reason stated,
 * one line. Site literals may differ from the catalog template (the
 * site's message wins on the wire); the ID classifies the family.
 *
 * THE SUGGESTION ENGINE: capped Levenshtein (cap 3) over candidate
 * sets; distance <= 2 yields a "Did you mean" hint plus the structured
 * suggestion triple (type/from/to) the HTTP JSON contract exposes.
 * Candidate kinds today: keyword (the parser), table and column (the
 * pgwire planner boundary); savepoint and index candidate sets are
 * engine-supported types awaiting their statement surfaces. */

/* ---- severity (the wire's S/V field) ---------------------------------- */
enum { A_ERRSEV_ERROR = 0, A_ERRSEV_FATAL = 1, A_ERRSEV_PANIC = 2 };

/* ---- 0.0.2 item-58 amendment Δ2: the five-class retry taxonomy --------
 * The three-value retry contract (false/true/after_backoff) is SUPERSEDED
 * by a classification every catalog row carries explicitly — no defaults.
 * The class is machine truth; a_err_retry_class_str() renders it.
 *   never          fix first; a re-issue repeats the failure
 *   retry-same     idempotent: safe to re-issue as-is (40001/40002 class)
 *   wait           retry after retry_after_ms (+ jitter; HTTP Retry-After)
 *   correct-state  the fix names the state change, then re-issue
 *   probe-then-retry  Δ1's class: probe the outcome, then skip/re-issue */
enum {
    A_RETRY_NEVER          = 0,
    A_RETRY_SAME           = 1,
    A_RETRY_WAIT           = 2,
    A_RETRY_CORRECT_STATE  = 3,
    A_RETRY_PROBE          = 4,
};

/* ---- 0.0.2 item 58: the typed fix action (fix-payload schema v2) ------ */
enum {
    A_FIX_NONE        = 0,   /* the fix string is advisory prose */
    A_FIX_REWRITE     = 1,   /* apply the suggestion / corrected text */
    A_FIX_RETRY_WITH  = 2,   /* re-issue with the corrected input */
    A_FIX_PARAM       = 3,   /* bind the named parameter, re-execute */
    A_FIX_PROBE       = 4,   /* Δ1: read-before-retry (commit_unknown) */
};

/* ---- 0.0.2 item-58 amendment Δ7: the fault-class attribution ----------
 * client = the user's input did it (typos don't burn the reliability
 * budget); server = the node did it; mixed = the outcome depends on
 * cluster state (the probe class lives here). */
enum {
    A_FAULT_CLIENT = 0,
    A_FAULT_SERVER = 1,
    A_FAULT_MIXED  = 2,
};

/* ---- the stable catalog ids (ALECTO-E%04u; never renumbered) ---------- */
enum {
    A_EID_NONE                    = 0,
    A_EID_DUPLICATE_KEY           = 1,  /* E0001 23505 */
    A_EID_VALUE_TOO_LONG          = 2,  /* E0002 22001 */
    A_EID_DIVISION_BY_ZERO        = 3,  /* E0003 22012 */
    A_EID_INVALID_SYNTAX          = 4,  /* E0004 42601 */
    A_EID_RELATION_NOT_FOUND      = 5,  /* E0005 42P01 */
    A_EID_COLUMN_NOT_FOUND        = 6,  /* E0006 42703 */
    A_EID_UNTERMINATED_STRING     = 7,  /* E0007 42601 */
    A_EID_SYNTAX_AT_OR_NEAR       = 8,  /* E0008 42601 */
    A_EID_FEATURE_NOT_SUPPORTED   = 9,  /* E0009 0A000 */
    A_EID_INSUFFICIENT_RESOURCES  = 10, /* E0010 54000 */
    A_EID_SERIALIZATION_FAILURE   = 11, /* E0011 40001 retry */
    A_EID_PROTOCOL_VIOLATION      = 12, /* E0012 08P01 */
    A_EID_UNDEFINED_PARAMETER     = 13, /* E0013 42P02 */
    A_EID_NOT_THE_LEADER          = 14, /* E0014 40002 retry */
    A_EID_WAL_WRITE_IO            = 15, /* E0015 58030 */
    A_EID_OUT_OF_MEMORY           = 16, /* E0016 54000 <- A_ERR_NOMEM */
    A_EID_IO_ERROR                = 17, /* E0017 58030 <- A_ERR_IO */
    A_EID_CORRUPT                 = 18, /* E0018 XX001 <- A_ERR_CORRUPT */
    A_EID_NO_DATA                 = 19, /* E0019 02000 <- A_ERR_NOTFOUND */
    A_EID_DIVERGED                = 20, /* E0020 XX001 <- A_ERR_DIVERGED */
    A_EID_WAL_HOLE                = 21, /* E0021 XX001 <- A_ERR_WALHOLE */
    A_EID_NODE_CLOSED             = 22, /* E0022 57P01 <- A_ERR_CLOSED */
    A_EID_OUT_OF_RANGE            = 23, /* E0023 22003 <- A_ERR_RANGE */
    A_EID_INVALID_TEXT            = 24, /* E0024 22P02 */
    A_EID_QUERY_CANCELED          = 25, /* E0025 57014 */
    A_EID_AUTH_FAILED             = 26, /* E0026 28P01 */
    /* ---- w-sec amendment (items 67/68): auth-required-by-default and
     * the agent statement wall. E0027..E0030 fill the range up to the
     * error-changelog's frozen reservation: delta-1 pins ALECTO-E0031
     * as commit_unknown (O-2's item-58 wave) — this wave must not
     * cross it. */
    A_EID_NO_USERS_REMOTE         = 27, /* E0027 28000 FATAL (67) */
    A_EID_CRED_FILE_REFUSED       = 28, /* E0028 42501 FATAL (67+75) */
    A_EID_STMT_CLASS_DENIED       = 29, /* E0029 42501      (68) */
    A_EID_TABLE_FORBIDDEN         = 30, /* E0030 42501      (68) */
    /* ---- 0.0.2 item-58 amendment Δ1 (the operator's plan, frozen):
     * FoundationDB's commit_unknown_result ported to a Raft database.
     * The leader was lost after submit; the commit may or may not be
     * in the log. The fix teaches read-before-retry MECHANICALLY: probe
     * the submit watermark (the replicated session row — it commits in
     * the SAME raft entry as the write, so post-settle it is
     * authoritative), then skip if applied, re-issue if not. The probe
     * surface is sys.submits (this wave's item-60 introspection); the
     * safety rides the client-dedup durability contract (amendment A5,
     * C-2's seam — the watermark row is the dedup window's durable
     * half). THE CLAIM: this wave claims the reservation; the fuzz
     * harness's reservation check flips to the claim law with it. */
    A_EID_COMMIT_UNKNOWN          = 31, /* E0031 40001 retry:probe (Δ1) */
    /* 0.0.2 β-3 (amendment A25) took the NEXT id: */
    A_EID_STATEMENT_TOO_COMPLEX    = 32, /* E0032 54001 (A25: the stack-depth law) */
    /* ---- 0.0.2 item-58 Δ3 (the ORA-600 prohibition): the handler-
     * contract violation gets its OWN enumerated id — an embedder's
     * query/route function that returns failure without raising a
     * record. Before Δ3 this class surfaced as the bare catch-all
     * (the XX000 query-handler site on pgwire, the literal string
     * {"error":{"message":"internal error"}} on HTTP) — Oracle's
     * most-hated pattern. The id diagnoses the contract violation;
     * the internal context (file/line) rides only the debug form. */
    A_EID_HANDLER_FAILED           = 33, /* E0033 XX000      (Δ3) */
    /* ---- 0.0.2 item-58 Δ3's enumeration sweep: three site families
     * that rode borrowed identities before (the classifier mapped them
     * into neighboring families whose fix text misled — the no_data
     * fix told agents to "insert the row" for a statement-name miss).
     * Each gets its own row; the site literals keep their exact wire
     * bytes (the D3 law: the site's message is the wire authority). */
    A_EID_STMT_ABSENT              = 34, /* E0034 26000: unknown stmt name */
    A_EID_PORTAL_ABSENT            = 35, /* E0035 34000: unknown portal    */
    A_EID_ROLE_ABSENT              = 36, /* E0036 28000: unknown role      */
    /* ---- item 55 + A30: the pgwire 2.0 surface rows ---- */
    A_EID_TOO_MANY_CLIENTS         = 37, /* E0037 53300 (A30: clean refusal) */
    A_EID_TXN_IN_PROGRESS          = 38, /* E0038 25001 (the BEGIN guard)   */
    A_EID_NO_TXN                   = 39, /* E0039 25P01 (the COMMIT guard)   */
    A_EID_MAX                      = 40  /* one past the catalog's end */
};

/* ---- the error record ------------------------------------------------- */
#define A_ERR_MESSAGE_MAX  256
#define A_ERR_DETAIL_MAX   512
#define A_ERR_HINT_MAX     512
#define A_ERR_QUERY_MAX    256
#define A_ERR_OBJ_MAX      64
#define A_ERR_CTX_MAX      8       /* context chain frames */
#define A_ERR_CTX_FRAME_MAX 96
#define A_ERR_SUG_MAX       64

typedef struct AErr {
    u32  err_id;                        /* A_EID_*; 0 = nothing raised */
    u8   severity;                      /* A_ERRSEV_* */
    char sqlstate[6];                   /* "XXXXX" + NUL */
    char message[A_ERR_MESSAGE_MAX];    /* primary: one line, style-guide */
    char detail[A_ERR_DETAIL_MAX];      /* complete sentences */
    char hint[A_ERR_HINT_MAX];          /* actionable, exact syntax */
    u32  position;                      /* 1-based byte offset in the query */
    u32  internal_position;             /* wrapped statement's offset */
    char internal_query[A_ERR_QUERY_MAX];
    char schema[A_ERR_OBJ_MAX];
    char table[A_ERR_OBJ_MAX];
    char column[A_ERR_OBJ_MAX];
    char datatype[A_ERR_OBJ_MAX];
    char constraint[A_ERR_OBJ_MAX];
    /* the suggestion triple (JSON's {"type","from","to"}); empty = none */
    char sug_type[16];                  /* keyword|table|column|savepoint|index */
    char sug_from[A_ERR_SUG_MAX];
    char sug_to[A_ERR_SUG_MAX];
    /* the context chain captured at raise (suppressed in the default
     * text display; present in JSON, the debug log and sys.last_error) */
    u32  n_context;
    char context[A_ERR_CTX_MAX][A_ERR_CTX_FRAME_MAX];
    /* ---- 0.0.2 item-58 Δ1: the commit_unknown probe parameters. The
     * raise site knows the submit identity (client id, request id); the
     * renderer substitutes them into the catalog's probe template so
     * the agent reads a probe it can execute verbatim. */
    u32  probe_client;                /* 0 = unset: placeholders render */
    u64  probe_req;
    u8   probe_set;
    /* ---- Δ6: the query fingerprint (pg_stat_statements' queryId
     * lineage): the normalized-SQL hash rides the record; failure
     * shapes become queryable per (id x fingerprint) ---- */
    u64  fingerprint;                 /* 0 = unset */
    u8   fingerprint_set;
    /* ---- Δ8: correlation ids end-to-end — client logs join server
     * logs join metrics. pgwire sets (session, seq); HTTP echoes the
     * request id. Rendered only when set (byte-identity law). ---- */
    u64  session_id;
    u64  request_seq;
    char request_id[48];
    u8   request_id_set;
} AErr;

/* ---- the catalog ------------------------------------------------------ */
typedef struct AErrCat {
    u32         id;                     /* A_EID_* */
    const char* sqlstate;
    const char* message;                /* template, <=1 %s (the offender) */
    const char* hint;                   /* static hint, NULL when site-set */
    const char* fix;                    /* one-line remediation (HTTP "fix") */
    const char* retry;                 /* legacy summary, kept frozen: the
                                        * pre-Δ2 wire/docs contract ("false"
                                        * |"true"|"after_backoff"); the class
                                        * below is the machine truth */
    u8          severity;              /* A_ERRSEV_* */
    int         engine_rc;              /* the A_ERR_* mapped; 0 when none */
    /* ---- Δ2: the five-class retry taxonomy (every row classified) -- */
    u8          retry_class;           /* A_RETRY_* */
    u32         retry_after_ms;        /* the wait class's backoff hint */
    /* ---- Δ1: the typed fix action (fix-payload schema v2) ------------ */
    u8          fix_action;            /* A_FIX_* */
    const char* fix_probe;             /* the probe template (probe class) */
    const char* fix_if_applied;        /* "skip" — the probe's applied arm */
    const char* fix_if_not_applied;    /* "re-issue" — the absent arm */
    const char* fix_rationale;         /* one line: why the outcome is open */
    /* ---- Δ7 (the field lands with the contract; the attribution sweep
     * tags every row in its own delta) ---- */
    u8          fault_class;           /* A_FAULT_* */
} AErrCat;

/* the complete catalog, A_EID 1..A_EID_MAX-1, NULL when out of range */
const AErrCat* a_err_cat(u32 id);
/* the catalog row an engine return code maps to (XX000 fallback) */
const AErrCat* a_err_cat_by_rc(int rc);
/* "ALECTO-E0005" into out (16 bytes always suffices) */
void a_err_id_str(u32 id, char out[16]);

/* ---- Δ2: the taxonomy renderers (machine strings for errors.json,
 * the docs table, and the agent contract) ---- */
const char* a_err_retry_class_str(u8 cls);   /* never|retry_same|wait|
                                                correct_state|probe */
const char* a_err_fix_action_str(u8 act);     /* none|rewrite|retry_with|
                                                param|probe */
const char* a_err_fault_class_str(u8 fc);     /* client|server|mixed */

/* ---- Δ3: the SQLSTATE-first classifier. Maps a raising site's
 * (SQLSTATE, message) pair to the stable catalog id — the sweep's
 * proof that every site is numbered. Site literals own the code; this
 * restores the identity. Returns A_EID_NONE only for a code no catalog
 * row and no site family uses (the sweep asserts zero such sites). */
u32 a_err_classify_sqlstate(const char* code, const char* msg);

/* ---- Δ4 (CWE-209): the production sanitization pass. Copies `in` to
 * `out` redacting what user-facing fields must never carry: absolute
 * filesystem paths (/home/... , /var/... — the known-root list), IPv4
 * literals, and drive-letter paths. Returns the copied length. The
 * debug renderer (a_err_debug_line) and the ALECTO_ERR_DEBUG surfaces
 * bypass it — full context is the server-side form's contract; every
 * client-facing render scrubs. A no-op (byte-identical copy) on text
 * that carries none of the patterns — the whole existing catalog. */
u32 a_err_prod_scrub(const char* in, char* out, u32 cap);

/* ---- the process slot -------------------------------------------------- */
AErr* a_err_last(void);                 /* &the slot; fields zeroed pre-raise */
void  a_err_clear(void);                /* slot := empty (id 0) */

/* raise: catalog template as primary (the one %s <- offender; may be
 * NULL when the template has none), severity + sqlstate + retry + fix
 * from the row, the current context chain captured. Re-raise overwrites. */
AErr* a_err_set(u32 id, const char* offender);
/* raise with a site primary (fmt is a literal; the site's message wins
 * on the wire, the id still classifies the family) */
AErr* a_err_set_msg(u32 id, const char* fmt, ...);
/* ---- Δ1: the commit_unknown raise. Installs E0031 with the probe
 * parameters (client id, request id) the renderer substitutes into the
 * catalog's probe template; detail names what was lost. The agent
 * reads the payload, probes sys.submits, and skips/re-issues — zero
 * double-applies by construction (the watermark row commits in the same
 * raft entry as the write). */
AErr* a_err_set_commit_unknown(u32 client_id, u64 req_id,
                               const char* fmt, ...);

/* ---- Δ6: the query fingerprint (pg_stat_statements' queryId). The
 * normalized-SQL hash: lowercase, runs of whitespace collapsed to one
 * space, FNV-1a 64 over the result. Deterministic, no allocation. */
u64  a_err_query_fingerprint(const char* sql, u32 len);
/* attach the fingerprint to the current record (no-op pre-raise) and
 * fold the raise into sys.error_stats under (id x fingerprint) */
void a_err_set_fingerprint(u64 fp);

/* ---- Δ6: the sys.error_stats registry — per (alecto_id x
 * fingerprint): count, first/last seen (µs). Bounded at
 * A_ERR_STATS_CAP slots; the busiest shapes win (LRU-by-count). The
 * surfaces note at their error boundary (the single chokepoint —
 * err_raise does not auto-count). */
#define A_ERR_STATS_CAP 256
typedef struct AErrStat {
    u32 id;
    u64 fingerprint;
    u64 count;
    u64 first_us;
    u64 last_us;
} AErrStat;
void a_err_stats_note(u32 id, u64 fp, u64 now_us);
u32  a_err_stats_rows(AErrStat* out, u32 cap);   /* count-desc copy */
u64  a_err_stats_total(u32 id);                  /* per-id raise count */

/* ---- Δ7: the fault-class attribution is per catalog row (Δ2 landed
 * the tag); the per-id totals above feed
 * alecto_errors_total{id=, fault_class=} on /metrics ---- */

/* ---- Δ8: correlation ids — set at the raising boundary so client
 * logs join server logs join metrics; rendered when set ---- */
void a_err_set_correlation(u64 session_id, u64 request_seq);
void a_err_set_request_id(const char* id);

/* ---- Δ9: error-storm suppression — the daemon's per-raise log/event
 * paths ask the filter before emitting; repeats of an (id,
 * fingerprint) class inside the 5s window suppress, and the first
 * occurrence after the window reports how many were held. The
 * client-facing surfaces never filter (the agent contract always
 * answers); this is the operator-log volume guard. */
int  a_err_storm_should_log(u32 id, u64 fp, u64 now_us,
                            u64* suppressed_out);
void a_err_storm_reset(void);

/* ---- 0.0.2 item 57 + Δ14: the OTel-semantic event ring — a bounded
 * in-process history of structured events. Every error fold lands in
 * the ring (Δ14: the error rows carry error.type = ALECTO-EXXXX);
 * embedders may add non-error lifecycle events. The surfaces render
 * /events (JSON lines, newest first). */
typedef struct AErrEvent {
    u64 now_us;
    u32 id;                    /* 0 = a non-error event */
    u64 fingerprint;
    u64 session_id;            /* the pgwire surface's correlation */
    u64 request_seq;
    char request_id[48];       /* the HTTP surface's X-Request-Id echo */
    u8  is_error;
} AErrEvent;
void a_err_event_note(u64 now_us, u32 id, u64 fp, u64 session_id,
                      u64 request_seq, int is_error);
u32  a_err_events(AErrEvent* out, u32 cap);   /* newest-first copy */
u64  a_err_events_total(void);
/* per-raise field setters (operate on the slot; no-ops pre-raise) */
void  a_err_set_detail(const char* fmt, ...);
void  a_err_set_hint(const char* fmt, ...);
void  a_err_set_position(u32 pos_1based);
void  a_err_set_internal(u32 pos_1based, const char* wrapped_query);
void  a_err_set_object(const char* schema, const char* table,
                       const char* column, const char* datatype,
                       const char* constraint);

/* the parser-boundary classification: a grammar message family -> the
 * catalog id (public so the pgwire boundary can classify site texts) */
u32  a_err_classify_parser(const char* message);

/* the parser boundary's one-call raise: classifies the grammar's
 * message family into a catalog id, installs it with the position,
 * and — when the failing token is an identifier and the family is
 * syntactic — consults the keyword candidate set for a "Did you mean" */
AErr* a_err_raise_parse(const char* message, u32 pos_1based,
                        const char* token);

/* ---- the suggestion engine -------------------------------------------- */
/* case-insensitive byte Levenshtein; never explores past cap: returns
 * a value > cap when the true distance exceeds it (or a string is
 * longer than A_ERR_TOKEN_MAX). Deterministic, no allocation. */
#define A_ERR_TOKEN_MAX 64
#define A_ERR_SUGGEST_CAP 3        /* the computation cap */
#define A_ERR_SUGGEST_MAX_DIST 2   /* the hint threshold */
int  a_err_edit_distance_capped(const char* a, const char* b, u32 cap);

/* best candidate within distance 2 (ties: first listed) or NULL; on a
 * hit the slot gains the suggestion triple and the "Did you mean"
 * hint (when its id is set and the hint is still empty) */
const char* a_err_suggest(const char* input, const char* type,
                          const char* const* candidates, u32 n);

/* the parser keyword set (sql.c's kw() vocabulary, alphabetical) */
const char* const* a_err_keywords(u32* n_out);

/* ---- the context chain ------------------------------------------------- */
/* push/pop around the operation that may fail; the raise captures the
 * live frames. Balanced push/pop is the caller's discipline (the plan
 * doc's a_err_push_context contract) */
void a_err_push_context(const char* fmt, ...);
void a_err_pop_context(void);

/* ---- renderers ---------------------------------------------------------- */
const char* a_err_severity_str(u8 sev);   /* "ERROR"|"FATAL"|"PANIC" */
/* one-line debug-log form:
 *   ALECTO-E0005 [42P01] relation "x" does not exist | pos=7 | ctx=a; b
 * (query may be NULL; then line/column are omitted) */
u32  a_err_debug_line(const AErr* e, const char* query, char* buf, u32 cap);
/* the HTTP agent contract:
 * {"error":{"id":..,"severity":..,"sqlstate":..,"message":..,"detail":..,
 *   "hint":..,"position":{"line":L,"column":C,"byte":B}?,
 *   "suggestion":{"type":..,"from":..,"to":..}?,
 *   "fix":..,"retry":{"class":..,"after_ms":N},
 *   "fix_action":{"action":..,"probe":..,"if_applied":..,
 *                 "if_not_applied":..,"rationale":..}?,
 *   "context_chain":[..]}}  — empty fields omitted; fix_action renders
 * only on rows carrying a mechanical action (Δ1's probe class is the
 * first). query may be NULL (no position object then). */
u32  a_err_render_json(const AErr* e, const char* query, char* buf, u32 cap);

/* ---- sys.last_error readers (the sysview metric grid is u64-only) ----- */
u64 a_err_last_id(void);          /* the stable id, 0 when nothing raised */
u64 a_err_last_position(void);    /* the last raise's 1-based position */
u64 a_err_last_severity(void);    /* A_ERRSEV_* of the last raise */
u64 a_err_last_context(void);     /* context frames at the last raise */
u64 a_err_count(void);            /* monotonically rising raise count */

#endif

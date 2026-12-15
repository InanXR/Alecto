/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_LOG_H
#define A_LOG_H
#include "alecto.h"
#include "env.h"

/* Alecto alpha C1 — structured logging (zero-dep, hand-rolled).
 *
 * One line = ISO-8601 UTC timestamp (ms) + level + module tag + message
 * with structured key=value fields. Two renderings:
 *
 *   text (default)
 *     2026-12-12T18:03:22.481Z INFO daemon: alectod up id=0 port=7300
 *   JSON-lines (--log-json / a_log_open(..., json=1))
 *     {"ts":"2026-12-12T18:03:22.481Z","level":"INFO","module":"daemon",
 *      "msg":"alectod up","id":"0","port":"7300"}
 *
 * Every field value renders as a JSON STRING in JSON mode (u64 values
 * lose integer exactness past 2^53 as JSON numbers — the same law that
 * made http.c serialize row ids as decimal strings).
 *
 * SINK PRECEDENCE (a_log_open):
 *   path[0]  -> the logger owns a FILE* (append); SIGHUP semantics live
 *               here (a_log_reopen: fflush + freopen — C4's logrotate
 *               handshake, no rotation daemon).
 *   env != NULL (path empty) -> every line goes through env->log_line:
 *               the raw env hook IS the sink (the migration contract —
 *               legacy a_env_logf callers keep their exact behavior and
 *               new structured lines join the same stream).
 *   neither -> stderr.
 * a_log_open_sink installs a caller sink (tests capture lines in memory;
 * the INI/health batteries parse them back).
 *
 * With a file sink the daemon ALSO swaps env->log_line to
 * a_log_env_hook: legacy engine lines (a_env_logf from raft/storage)
 * then land in the same file as INFO/module=engine lines, so --log-path
 * captures the whole process, not just the daemon shell.
 *
 * Single-threaded like the rest of the engine (pgwire's channel-registry
 * law): no locks, not re-entrant. Levels filter at emit time; the level
 * set is config-driven (C3: log-level/log-json/log-path).
 */

enum {
    A_LOG_DEBUG = 0,
    A_LOG_INFO  = 1,
    A_LOG_WARN  = 2,
    A_LOG_ERROR = 3,
    A_LOG_FATAL = 4,
};
#define A_LOG_LEVEL_MIN A_LOG_DEBUG
#define A_LOG_LEVEL_MAX A_LOG_FATAL

/* longest fully-rendered line (msg + fields); longer messages truncate */
#define A_LOG_LINE_MAX 2048u

typedef struct ALog ALog;
typedef void (*ALogSinkFn)(void* ctx, const char* line, u32 len);

ALog* a_log_open(AEnv* env, const char* path, int min_level, int json);
ALog* a_log_open_sink(ALogSinkFn fn, void* ctx, int min_level, int json);
void  a_log_close(ALog*);
int   a_log_reopen(ALog*);                 /* SIGHUP: file mode only */
void  a_log_flush(ALog*);

int         a_log_set_level(ALog*, int min_level);   /* clamps */
int         a_log_get_level(const ALog*);
const char* a_log_level_name(int lvl);     /* "DEBUG".."FATAL" */
int         a_log_level_parse(const char* s); /* -1 bad; case-insensitive */
int         a_log_is_json(const ALog*);

/* emit — message only (fields may be embedded in the expansion) */
#if defined(__GNUC__)
void a_log_msg(ALog*, int lvl, const char* module,
               const char* fmt, ...) __attribute__((format(printf, 4, 5)));
#else
void a_log_msg(ALog*, int lvl, const char* module, const char* fmt, ...);
#endif

/* emit — message + separate structured fields:
 * text:  "<ts> <LVL> <module>: <msg> k1=v1 k2=v2"
 * json:  {"ts":..,"level":..,"module":..,"msg":..,"k1":"v1","k2":"v2"} */
void  a_log_kv(ALog*, int lvl, const char* module, const char* msg,
               u32 nkv, const char* const* keys, const char* const* vals);

/* u64 field-value helper (decimal string into caller storage) */
const char* a_log_u64(u64 v, char out[24]);

u64   a_log_lines(const ALog*);            /* lines emitted (all levels) */

/* the process logger (daemon registers one; NULL until then) */
ALog* a_log_default(void);
void  a_log_set_default(ALog*);
/* env->log_line shim: route legacy a_env_logf lines into the default
 * logger as INFO/engine lines (used only when the sink is a file) */
void  a_log_env_hook(AEnv*, const char* line);

#endif

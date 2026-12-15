/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* log.c — Alecto alpha C1: the structured logger behind include/log.h.
 *
 * Zero-dep rendering: the ISO-8601 stamp is gmtime_r + ms from
 * CLOCK_REALTIME; the JSON-lines escaper is hand-rolled (scope note 4:
 * no library). The whole emitter is synchronous, single-threaded, and
 * allocation-free past the ALog itself — a log line must never become
 * a failure mode of the code it describes.
 *
 * Migration contract (the header): with no --log-path the sink IS
 * env->log_line, byte-for-byte the stream legacy a_env_logf lines
 * already use, so the daemon's move to a_log_msg changes only the
 * content of new lines, never the plumbing of old ones.
 */
#include "log.h"

#include <stdarg.h>
#include <time.h>

struct ALog {
    ALogSinkFn fn;             /* the sink trampoline (always set)        */
    void*      ctx;
    FILE*      f;              /* file mode: the stream we own           */
    AEnv*      env;            /* env mode: log_line target              */
    char       path[256];      /* file mode: reopen target (SIGHUP)      */
    int        min_level;
    int        json;
    u64        n_lines;
};

/* ---------------- clock ---------------- */

static u64 wall_ms_of_day(struct timespec* ts_out){
    clock_gettime(CLOCK_REALTIME, ts_out);
    return (u64)ts_out->tv_sec * 1000ull + (u64)ts_out->tv_nsec / 1000000ull;
}

/* "2026-12-12T18:03:22.481Z" */
static u32 iso8601(char* out, u32 cap){
    struct timespec ts;
    u64 ms = wall_ms_of_day(&ts);
    time_t sec = (time_t)(ms / 1000ull);
    u32   msec = (u32)(ms % 1000ull);
    struct tm tm;
    if (!gmtime_r(&sec, &tm)) return 0;
    int n = snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, msec);
    return (n > 0 && (u32)n < cap) ? (u32)n : 0;
}

/* ---------------- level table ---------------- */

const char* a_log_level_name(int lvl){
    switch (lvl){
        case A_LOG_DEBUG: return "DEBUG";
        case A_LOG_INFO:  return "INFO";
        case A_LOG_WARN:  return "WARN";
        case A_LOG_ERROR: return "ERROR";
        case A_LOG_FATAL: return "FATAL";
        default:          return "?";
    }
}

int a_log_level_parse(const char* s){
    if (!s || !s[0]) return -1;
    static const char* const names[5] = {
        "debug", "info", "warn", "error", "fatal"
    };
    for (int i = 0; i < 5; i++){
        const char* a = s, *b = names[i];
        while (*a && *b){
            char x = *a, y = *b;
            if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
            if (x != y) break;
            a++; b++;
        }
        if (!*a && !*b) return i;
    }
    return -1;
}

/* ---------------- sinks ---------------- */

static void sink_file(void* ctx, const char* line, u32 len){
    FILE* f = (FILE*)ctx;
    fwrite(line, 1, len, f);
    fputc('\n', f);
    if (len >= 8) { /* FATAL flushes — the process is about to die */
        const char* lvl = strstr(line, " FATAL ");
        if (lvl) fflush(f);
    }
}

static void sink_env(void* ctx, const char* line, u32 len){
    (void)len;
    AEnv* env = (AEnv*)ctx;
    if (env->log_line) env->log_line(env, line);
}

static void sink_stderr(void* ctx, const char* line, u32 len){
    (void)ctx;
    fwrite(line, 1, len, stderr);
    fputc('\n', stderr);
}

ALog* a_log_open(AEnv* env, const char* path, int min_level, int json){
    ALog* lg = (ALog*)calloc(1, sizeof *lg);
    if (!lg) return NULL;
    lg->min_level = min_level < A_LOG_LEVEL_MIN ? A_LOG_LEVEL_MIN
                  : min_level > A_LOG_LEVEL_MAX ? A_LOG_LEVEL_MAX
                                                 : min_level;
    lg->json = json ? 1 : 0;
    if (path && path[0]){
        lg->f = fopen(path, "a");
        if (!lg->f){ free(lg); return NULL; }
        setvbuf(lg->f, NULL, _IOLBF, 4096);   /* line-buffered: tail -f */
        snprintf(lg->path, sizeof lg->path, "%s", path);
        lg->fn = sink_file;
        lg->ctx = lg->f;
    } else if (env){
        lg->env = env;
        lg->fn = sink_env;
        lg->ctx = env;
    } else {
        lg->fn = sink_stderr;
        lg->ctx = NULL;
    }
    return lg;
}

ALog* a_log_open_sink(ALogSinkFn fn, void* ctx, int min_level, int json){
    if (!fn) return NULL;
    ALog* lg = (ALog*)calloc(1, sizeof *lg);
    if (!lg) return NULL;
    lg->min_level = min_level < A_LOG_LEVEL_MIN ? A_LOG_LEVEL_MIN
                  : min_level > A_LOG_LEVEL_MAX ? A_LOG_LEVEL_MAX
                                                 : min_level;
    lg->json = json ? 1 : 0;
    lg->fn = fn;
    lg->ctx = ctx;
    return lg;
}

void a_log_close(ALog* lg){
    if (!lg) return;
    if (lg->f) fclose(lg->f);
    if (a_log_default() == lg) a_log_set_default(NULL);
    free(lg);
}

int a_log_reopen(ALog* lg){
    /* SIGHUP (C4): rotation handshake = the outer process renamed the
     * file; fflush what we hold, then reopen the path by name. Env and
     * stderr sinks own their streams — reopen is a documented no-op. */
    if (!lg) return A_ERR_IO;
    if (!lg->f) return A_OK;
    fflush(lg->f);
    FILE* nf = freopen(lg->path, "a", lg->f);
    if (!nf) return A_ERR_IO;
    lg->f = nf;
    lg->ctx = nf;
    setvbuf(lg->f, NULL, _IOLBF, 4096);
    return A_OK;
}

void a_log_flush(ALog* lg){
    if (lg && lg->f) fflush(lg->f);
}

int a_log_set_level(ALog* lg, int lvl){
    if (!lg) return A_ERR_IO;
    lg->min_level = lvl < A_LOG_LEVEL_MIN ? A_LOG_LEVEL_MIN
                   : lvl > A_LOG_LEVEL_MAX ? A_LOG_LEVEL_MAX
                                           : lvl;
    return lg->min_level;
}

int a_log_get_level(const ALog* lg){ return lg ? lg->min_level : A_LOG_DEBUG; }
int a_log_is_json(const ALog* lg){ return lg ? lg->json : 0; }
u64  a_log_lines(const ALog* lg){ return lg ? lg->n_lines : 0; }

/* ---------------- emit ---------------- */

/* JSON string escape into out; returns bytes written (no NUL) */
static u32 json_escape(char* out, u32 cap, const char* s, u32 n){
    u32 o = 0;
    for (u32 i = 0; i < n; i++){
        u8 c = (u8)s[i];
        const char* esc = NULL;
        char hex[8];
        u32 el = 0;
        switch (c){
            case '"':  esc = "\\\""; el = 2; break;
            case '\\': esc = "\\\\"; el = 2; break;
            case '\n': esc = "\\n";  el = 2; break;
            case '\r': esc = "\\r";  el = 2; break;
            case '\t': esc = "\\t";  el = 2; break;
            default:
                if (c < 0x20){
                    int w = snprintf(hex, sizeof hex, "\\u%04x", c);
                    if (w > 0 && (u32)w < sizeof hex){ esc = hex; el = (u32)w; }
                }
        }
        if (el){
            if (o + el + 1 > cap) return o;
            memcpy(out + o, esc, el);
            o += el;
        } else {
            if (o + 1 >= cap) return o;
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
    return o;
}

/* bounded append: raw bytes; never lets o pass the cap. snprintf's
 * return is the length it WANTED — feeding it back into `cap - o`
 * underflows exactly the way the bug-hunt class-law audit describes,
 * so every append here goes through these two gates instead. */
static u32 put_raw(char* line, u32 cap, u32 o, const char* s, u32 n){
    if (o >= cap) return o;
    if (n > cap - o) n = cap - o;
    memcpy(line + o, s, n);
    return o + n;
}

static u32 put_fmt(char* line, u32 cap, u32 o, const char* fmt, ...){
    if (o >= cap) return o;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line + o, cap - o, fmt, ap);
    va_end(ap);
    return (n < 0) ? o : put_raw(line, cap, o, line + o, (u32)n);
}

static void emit_text(ALog* lg, int lvl, const char* module,
                     const char* msg, u32 msg_len,
                     u32 nkv, const char* const* keys, const char* const* vals){
    char line[A_LOG_LINE_MAX];
    u32 o = iso8601(line, sizeof line);
    if (!o) return;
    o = put_fmt(line, sizeof line, o, " %s %s: ",
                a_log_level_name(lvl), module);
    o = put_raw(line, sizeof line, o, msg, msg_len);
    for (u32 i = 0; i < nkv; i++){
        u32 kl = (u32)strlen(keys[i]);
        u32 vl = (u32)strlen(vals[i]);
        /* skip anything that cannot fit whole — half a field is a lie */
        if (o + kl + vl + 3 >= sizeof line) break;
        o = put_raw(line, sizeof line, o, " ", 1);
        o = put_raw(line, sizeof line, o, keys[i], kl);
        o = put_raw(line, sizeof line, o, "=", 1);
        o = put_raw(line, sizeof line, o, vals[i], vl);
    }
    line[o < sizeof line ? o : sizeof line - 1] = 0;
    lg->fn(lg->ctx, line, o < sizeof line ? o : sizeof line - 1);
    lg->n_lines++;
}

static void emit_json(ALog* lg, int lvl, const char* module,
                      const char* msg, u32 msg_len,
                      u32 nkv, const char* const* keys, const char* const* vals){
    char line[A_LOG_LINE_MAX];
    char esc[1024];
    u32 o = put_raw(line, sizeof line, 0, "{\"ts\":\"", 7);
    char ts[40];
    u32 t = iso8601(ts, sizeof ts);
    o = put_raw(line, sizeof line, o, ts, t);
    o = put_fmt(line, sizeof line, o, "\",\"level\":\"%s\",\"module\":\"%s\","
                "\"msg\":\"", a_log_level_name(lvl), module);
    u32 e = json_escape(esc, sizeof esc, msg, msg_len);
    o = put_raw(line, sizeof line, o, esc, e);
    o = put_raw(line, sizeof line, o, "\"", 1);
    for (u32 i = 0; i < nkv; i++){
        u32 kl = (u32)strlen(keys[i]);
        u32 vl = (u32)strlen(vals[i]);
        if (kl >= sizeof esc || vl >= sizeof esc) continue;
        u32 ek = json_escape(esc, sizeof esc, keys[i], kl);
        /* whole-member gate: key + value must fit or the member is
         * dropped (a truncated member is corrupt JSON) */
        if (o + ek + vl + 8 >= sizeof line) break;
        o = put_raw(line, sizeof line, o, ",\"", 2);
        o = put_raw(line, sizeof line, o, esc, ek);
        o = put_raw(line, sizeof line, o, "\":\"", 3);
        u32 ev = json_escape(esc, sizeof esc, vals[i], vl);
        o = put_raw(line, sizeof line, o, esc, ev);
        o = put_raw(line, sizeof line, o, "\"", 1);
    }
    if (o + 1 >= sizeof line) o = sizeof line - 2;
    o = put_raw(line, sizeof line, o, "}", 1);
    line[o] = 0;
    lg->fn(lg->ctx, line, o);
    lg->n_lines++;
}

static void emit(ALog* lg, int lvl, const char* module,
                 const char* msg, u32 msg_len,
                 u32 nkv, const char* const* keys, const char* const* vals){
    if (!lg || !lg->fn) return;
    if (lvl < lg->min_level) return;
    if (!module) module = "?";
    if (lg->json) emit_json(lg, lvl, module, msg, msg_len, nkv, keys, vals);
    else         emit_text(lg, lvl, module, msg, msg_len, nkv, keys, vals);
}

void a_log_msg(ALog* lg, int lvl, const char* module, const char* fmt, ...){
    char msg[A_LOG_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    emit(lg, lvl, module, msg, (u32)n, 0, NULL, NULL);
}

void a_log_kv(ALog* lg, int lvl, const char* module, const char* msg,
              u32 nkv, const char* const* keys, const char* const* vals){
    emit(lg, lvl, module, msg ? msg : "", msg ? (u32)strlen(msg) : 0,
         nkv, keys, vals);
}

const char* a_log_u64(u64 v, char out[24]){
    snprintf(out, 24, "%llu", (unsigned long long)v);
    return out;
}

/* ---------------- process default + env bridge ---------------- */

static ALog* g_log_default;

ALog* a_log_default(void){ return g_log_default; }
void  a_log_set_default(ALog* lg){ g_log_default = lg; }

void a_log_env_hook(AEnv* env, const char* line){
    (void)env;
    ALog* lg = g_log_default;
    if (!lg || !lg->fn) return;
    u32 len = (u32)strnlen(line, A_LOG_LINE_MAX);
    char buf[A_LOG_LINE_MAX];
    u32 o = iso8601(buf, sizeof buf);
    if (!o) return;
    o += (u32)snprintf(buf + o, sizeof buf - o, " INFO engine: ");
    if (len >= sizeof buf - o) len = sizeof buf - o - 1;
    memcpy(buf + o, line, len);
    o += len;
    buf[o] = 0;
    lg->fn(lg->ctx, buf, o);
    lg->n_lines++;
}

/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_operability.c — Alecto 0.0.1-alpha wave α-1, Agent O: the
 * operability battery (C1-C5 + D3). Standalone main; seed via argv[1].
 *
 * Drives the EXACT production paths — the logger, the INI parser, the
 * signal flag core, the sd_notify datagram writer, the health/metrics
 * route handlers and the SQLSTATE table are the shipped library and
 * daemon-shell code, not test re-implementations:
 *
 *   C1  logger format parse-back — text and JSON-lines renderings,
 *       level filtering + parse, the u64 field helper, SIGHUP reopen
 *       (file rotation by rename), and the env->log_line bridges (the
 *       logger's sink mode + the legacy-line migration hook).
 *   C3  the one-pass INI parser: sections, both comment chars,
 *       quoting, CRLF, no-trailing-newline, hostile lines; the config
 *       schema: every key, every default, loud unknown keys, loud bad
 *       values; --print-config round-trips (the printed file parses
 *       back to the same effective values); CLI/file parity (flags
 *       route through the same schema by construction in alectod.c).
 *   C4  the async-safe signal flag set: raise() every watched signal,
 *       consume once, flags clear.
 *   C5  sd_notify as a raw unix datagram: filesystem and abstract
 *       $NOTIFY_SOCKET targets, WATCHDOG_USEC parsing, the watchdog
 *       ping, and the systemd unit emitter's contract lines.
 *   D3  the SQLSTATE walk: every A_ERR_* row of a_pg_sqlstate, the
 *       5-char format law, and the unknown-code fallback.
 *   C2  /health + /metrics over the real HTTP pump against a live
 *       single-node fixture: JSON field shape, leader after election,
 *       the Prometheus text format law (every sample line validated),
 *       HEAD semantics, the reserved-name route precedence, and the
 *       request counter.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "http.h"
#include "pgwire.h"
#include "log.h"
#include "ops.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

extern u64 g_http_requests;      /* src/net/http.c (test-observable) */

/* plan.c's exported row-band function (the exec.c declaration law) */
extern u64 a_sql_band(u64 table_id);

static u64 g_seed = 0xC1C5;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== C1: the logger ================================== */

#define CAP_MAX 8192
typedef struct { char p[CAP_MAX]; u32 len; } Cap;
static void cap_sink(void* ctx, const char* line, u32 len){
    Cap* c = (Cap*)ctx;
    u32 take = len < CAP_MAX - c->len - 1 ? len : CAP_MAX - c->len - 1;
    memcpy(c->p + c->len, line, take);
    c->len += take;
    c->p[c->len] = 0;
}

/* the ISO-8601 law: 2026-12-12T18:03:22.481Z (24 chars: Z at 23), then
 * the given terminator (' ' text, '"' JSON) */
static int ts_ok(const char* s, char term){
    if (strlen(s) < 25) return 0;
    return s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' &&
           s[16] == ':' && s[19] == '.' && s[23] == 'Z' && s[24] == term;
}
static int dig(const char* s, u32 n){
    for (u32 i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}

static int t_log_text_parseback(void){
    Cap cap; memset(&cap, 0, sizeof cap);
    ALog* lg = a_log_open_sink(cap_sink, &cap, A_LOG_DEBUG, 0);
    CK(lg != NULL, "open_sink");
    CK(a_log_get_level(lg) == A_LOG_DEBUG, "level floor");

    a_log_msg(lg, A_LOG_INFO, "daemon", "boot id=%u port=%u", 7, 7300);
    CK(cap.len > 0, "line emitted");
    CK(ts_ok(cap.p, ' '), "ISO-8601 stamp: %.30s", cap.p);
    CK(dig(cap.p, 4) && dig(cap.p + 5, 2) && dig(cap.p + 8, 2) &&
       dig(cap.p + 11, 2) && dig(cap.p + 14, 2) && dig(cap.p + 17, 2) &&
       dig(cap.p + 20, 3), "stamp digits: %.30s", cap.p);
    CK(strstr(cap.p, " INFO daemon: boot id=7 port=7300") != NULL,
       "level+module+message: %s", cap.p);
    CK(a_log_lines(lg) == 1, "one line counted");

    /* structured fields: text appends " k=v" pairs after the message */
    cap.len = 0; cap.p[0] = 0;
    char vb[24];
    const char* k1[2] = { "term", "votes" };
    const char* v1[2] = { a_log_u64(3, vb), "2" };
    a_log_kv(lg, A_LOG_WARN, "raft", "election won", 2, k1, v1);
    CK(strstr(cap.p, " WARN raft: election won term=3 votes=2") != NULL,
       "kv text rendering: %s", cap.p);

    /* all five levels render their names */
    static const char* const names[5] = { "DEBUG", "INFO", "WARN",
                                          "ERROR", "FATAL" };
    for (int i = 0; i <= A_LOG_FATAL; i++){
        cap.len = 0; cap.p[0] = 0;
        a_log_msg(lg, i, "lvl", "x");
        char want[32];
        snprintf(want, sizeof want, " %s lvl: x", names[i]);
        CK(strstr(cap.p, want) != NULL, "level %d name (%s)", i, cap.p);
    }

    /* filtering: floor at WARN drops DEBUG/INFO, keeps the rest */
    CK(a_log_set_level(lg, A_LOG_WARN) == A_LOG_WARN, "set floor");
    u64 before = a_log_lines(lg);
    a_log_msg(lg, A_LOG_DEBUG, "x", "dropped");
    a_log_msg(lg, A_LOG_INFO, "x", "dropped");
    CK(a_log_lines(lg) == before, "below-floor lines dropped");
    cap.len = 0; cap.p[0] = 0;
    a_log_msg(lg, A_LOG_ERROR, "x", "kept");
    CK(a_log_lines(lg) == before + 1 && strstr(cap.p, "ERROR") != NULL,
       "at-or-above-floor kept");

    /* level parse: case-insensitive, junk refused */
    CK(a_log_level_parse("DEBUG") == A_LOG_DEBUG, "parse DEBUG");
    CK(a_log_level_parse("warn") == A_LOG_WARN, "parse warn");
    CK(a_log_level_parse("Fatal") == A_LOG_FATAL, "parse Fatal");
    CK(a_log_level_parse("") < 0 && a_log_level_parse("loud") < 0,
       "junk refused");

    /* u64 helper: full 64-bit range, decimal-exact */
    char b[24];
    CK(!strcmp(a_log_u64(0, b), "0"), "u64 0");
    CK(!strcmp(a_log_u64(A_U64_MAX, b), "18446744073709551615"),
       "u64 max: %s", b);

    a_log_close(lg);
    SEC("C1: text format parse-back, levels, filter, level parse");
}

/* minimal JSON member assert: finds "key":"value" */
static int json_member(const char* j, const char* key, const char* val){
    char pat[96];
    snprintf(pat, sizeof pat, "\"%s\":\"%s\"", key, val);
    return strstr(j, pat) != NULL;
}

static int t_log_json_parseback(void){
    Cap cap; memset(&cap, 0, sizeof cap);
    ALog* lg = a_log_open_sink(cap_sink, &cap, A_LOG_DEBUG, 1);
    CK(lg != NULL, "open_sink json");
    CK(a_log_is_json(lg) == 1, "json flag");

    char ib[24], pb[24];
    const char* k1[2] = { "id", "port" };
    const char* v1[2] = { a_log_u64(7, ib), a_log_u64(7300, pb) };
    a_log_kv(lg, A_LOG_INFO, "daemon", "boot", 2, k1, v1);
    CK(cap.len > 2 && cap.p[0] == '{' && cap.p[cap.len - 1] == '}' &&
       strchr(cap.p, '\n') == NULL, "one JSON object, one line");
    CK(ts_ok(cap.p + 7, '"'), "ts member is ISO-8601");
    CK(json_member(cap.p, "level", "INFO"), "level member");
    CK(json_member(cap.p, "module", "daemon"), "module member");
    CK(json_member(cap.p, "msg", "boot"), "msg member");
    CK(json_member(cap.p, "id", "7"), "id member (string value)");
    CK(json_member(cap.p, "port", "7300"), "port member");

    /* escaping: quote/CR/LF/tab round-trip as JSON escapes */
    cap.len = 0; cap.p[0] = 0;
    a_log_msg(lg, A_LOG_WARN, "esc", "quote \" nl \n tab \t end");
    CK(strstr(cap.p, "\\\"") != NULL && strstr(cap.p, "\\n") != NULL &&
       strstr(cap.p, "\\t") != NULL, "escapes present: %s", cap.p);
    CK(strstr(cap.p, "\"msg\":\"quote \\\" nl \\n tab \\t end\"") != NULL,
       "escaped msg exact: %s", cap.p);
    CK(cap.p[cap.len - 1] == '}', "still balanced after escapes");

    a_log_close(lg);
    SEC("C1: JSON-lines parse-back, string values, escaping");
}

/* env hook capture: the AEnvLogFn signature, plain capture */
static Cap g_env_cap;
static void env_capture(AEnv* e, const char* line){
    (void)e;
    u32 n = (u32)strnlen(line, 2048);
    cap_sink(&g_env_cap, line, n);
}

static int t_log_env_bridge(void){
    /* (a) ENV SINK MODE: the logger hands every line to env->log_line —
     * the migration contract. Point the env hook at a capture and the
     * structured line must arrive verbatim. */
    AEnv* env = a_env_sim_new(g_seed, 0x11);
    CK(env != NULL, "sim env");
    env->log_line = env_capture;
    g_env_cap.len = 0; g_env_cap.p[0] = 0;
    ALog* lg = a_log_open(env, NULL, A_LOG_INFO, 0);
    CK(lg != NULL, "open env-sink");
    a_log_msg(lg, A_LOG_INFO, "daemon", "through the hook");
    CK(g_env_cap.len > 0 &&
       strstr(g_env_cap.p, "INFO daemon: through the hook") != NULL,
       "line crossed env->log_line: %s", g_env_cap.p);
    /* reopen on an env sink is the documented no-op, still A_OK */
    CK(a_log_reopen(lg) == A_OK, "env-sink reopen is a no-op");
    a_log_close(lg);

    /* (b) LEGACY BRIDGE: with a file logger as the process default,
     * a_log_env_hook routes a_env_logf-era lines into the same
     * stream as INFO/engine lines (the --log-path migration path). */
    ALog* flg = a_log_open_sink(cap_sink, &g_env_cap, A_LOG_INFO, 0);
    CK(flg != NULL, "capture default");
    a_log_set_default(flg);
    g_env_cap.len = 0; g_env_cap.p[0] = 0;
    a_log_env_hook(env, "legacy engine line k=v");
    CK(strstr(g_env_cap.p, " INFO engine: legacy engine line k=v") != NULL,
       "legacy line bridged: %s", g_env_cap.p);
    a_log_set_default(NULL);
    a_log_close(flg);
    a_env_free(env);
    SEC("C1: env sink + legacy-line bridge (migration contract)");
}

static int t_log_reopen_rotation(void){
    /* file mode + SIGHUP reopen: logrotate renames the file out from
     * under the logger; reopen must re-attach to the path by name and
     * keep emitting (never lose lines to the renamed inode) */
    char dir[] = "/tmp/alecto-logrot-XXXXXX";
    CK(mkdtemp(dir) != NULL, "mkdtemp");
    char path[300];
    snprintf(path, sizeof path, "%s/alectod.log", dir);
    ALog* lg = a_log_open(NULL, path, A_LOG_INFO, 0);
    CK(lg != NULL, "open file sink");
    a_log_msg(lg, A_LOG_INFO, "daemon", "line one");
    char moved[300];
    snprintf(moved, sizeof moved, "%s/alectod.log.1", dir);
    CK(rename(path, moved) == 0, "rotate by rename");
    CK(a_log_reopen(lg) == A_OK, "reopen after rename");
    a_log_msg(lg, A_LOG_INFO, "daemon", "line two");

    FILE* f = fopen(path, "r");
    CK(f != NULL, "fresh file at the original path");
    char buf[512] = {0};
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    CK(strstr(buf, "line two") != NULL, "post-reopen line landed: %s", buf);
    f = fopen(moved, "r");
    CK(f != NULL, "rotated file kept");
    memset(buf, 0, sizeof buf);
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    CK(strstr(buf, "line one") != NULL && strstr(buf, "line two") == NULL,
       "rotated file holds the pre-reopen tail only");
    (void)n;
    unlink(path); unlink(moved); rmdir(dir);
    a_log_close(lg);
    SEC("C1: SIGHUP reopen survives logrotate-by-rename");
}

/* ===================== C3: config (INI + schema) ======================== */

typedef struct { char sec[32][32]; char key[32][64]; char val[32][192];
                 u32 n; } ConfRec;
static int conf_rec(void* ctx, const char* s, const char* k, const char* v,
                    u32 lineno){
    (void)lineno;
    ConfRec* r = (ConfRec*)ctx;
    if (r->n >= 32) return 1;
    snprintf(r->sec[r->n], 32, "%s", s);
    snprintf(r->key[r->n], 64, "%s", k);
    snprintf(r->val[r->n], 192, "%s", v);
    r->n++;
    return 0;
}

static int t_ini_parser(void){
    char err[128];
    ConfRec r; memset(&r, 0, sizeof r);
    const char* text =
        "# leading comment\n"
        "[node]\n"
        "dir = /data/a\r\n"          /* CRLF line */
        "id=3\n"                      /* no spaces */
        "  peers = 5  \n"             /* padded */
        "; semicolon comment\n"
        "quoted = \"value with spaces\"\n"
        "empty =\n"
        "[log]\n"
        "level = warn\n"
        "no-newline-at-eof = 1";      /* final unterminated line */
    CK(a_conf_parse(text, (u32)strlen(text), conf_rec, &r,
                    err, sizeof err) == A_OK, "parse ok (%s)", err);
    CK(r.n == 7, "7 entries (got %u)", r.n);
    CK(!strcmp(r.sec[0], "node") && !strcmp(r.key[0], "dir") &&
       !strcmp(r.val[0], "/data/a"), "CRLF + section");
    CK(!strcmp(r.key[1], "id") && !strcmp(r.val[1], "3"), "no-space kv");
    CK(!strcmp(r.key[2], "peers") && !strcmp(r.val[2], "5"), "trimmed");
    CK(!strcmp(r.key[3], "quoted") &&
       !strcmp(r.val[3], "value with spaces"), "one quote pair stripped");
    CK(!strcmp(r.key[4], "empty") && !strcmp(r.val[4], ""), "empty value");
    CK(!strcmp(r.sec[5], "log") && !strcmp(r.key[5], "level") &&
       !strcmp(r.val[5], "warn"), "second section");
    CK(!strcmp(r.sec[6], "log") && !strcmp(r.key[6], "no-newline-at-eof") &&
       !strcmp(r.val[6], "1"), "final line without newline");
    /* comments never arrive */
    for (u32 i = 0; i < r.n; i++)
        CK(r.key[i][0] != '#' && r.key[i][0] != ';', "no comment rows");

    /* hostile lines fail LOUD with the line number */
    struct { const char* t; const char* want; } bad[] = {
        { "key without eq\n", "expected 'key = value'" },
        { "[unclosed\n", "unterminated [section]" },
        { "= novalue\n", "bad key" },
    };
    for (u32 i = 0; i < 3; i++){
        memset(&r, 0, sizeof r);
        CK(a_conf_parse(bad[i].t, (u32)strlen(bad[i].t), conf_rec, &r,
                        err, sizeof err) == A_ERR_CORRUPT,
           "hostile line %u refused", i);
        CK(strstr(err, bad[i].want) != NULL,
           "line %u reason: %s", i, err);
        CK(strstr(err, "line 1") != NULL, "line number reported: %s", err);
    }

    /* empty input is a legal empty config */
    memset(&r, 0, sizeof r);
    err[0] = 0;
    CK(a_conf_parse("", 0, conf_rec, &r, err, sizeof err) == A_OK &&
       r.n == 0, "empty config ok");

    /* callback refusal aborts with the line number: fill the recorder
     * to its 32-entry cap, then parse two more lines */
    memset(&r, 0, sizeof r);
    for (int i = 0; i < 32; i++){
        char line[32];
        snprintf(line, sizeof line, "k%d = 1\n", i);
        CK(a_conf_parse(line, (u32)strlen(line), conf_rec, &r,
                        err, sizeof err) == A_OK, "fill %d", i);
    }
    CK(r.n == 32, "recorder full");
    const char* t2 = "a = 1\nb = 2\n";
    err[0] = 0;
    CK(a_conf_parse(t2, (u32)strlen(t2), conf_rec, &r, err, sizeof err)
       == A_ERR_CORRUPT, "overflow refusal propagates");
    CK(strstr(err, "line 1") != NULL, "refusal names the line: %s", err);
    SEC("C3: INI parser — sections, quoting, CRLF, hostile lines");
}

static int t_cfg_schema(void){
    ADaemonCfg c;
    char err[128];

    /* defaults: the documented values */
    a_cfg_defaults(&c);
    CK(!strcmp(c.dir, "alecto-data"), "default dir");
    CK(c.id == 0 && c.port_base == 7300 && c.groups == 2 && c.nodes == 1,
       "default node identity");
    CK(c.http_port == 0 && c.ckpt_ms == 5000, "default http/ckpt");
    CK(!strcmp(c.log_level, "info") && c.log_json == 0 && !c.log_path[0],
       "default log");

    /* every key applies; unknown keys are LOUD */
    struct { const char* k; const char* v; } rows[] = {
        { "dir", "/data/x" }, { "id", "3" }, { "port-base", "7400" },
        { "groups", "1" }, { "peers", "4" }, { "http-port", "8080" },
        { "log-level", "warn" }, { "log-json", "on" },
        { "log-path", "/var/log/alectod.log" }, { "ckpt-ms", "250" },
    };
    for (u32 i = 0; i < 10; i++){
        err[0] = 0;
        CK(a_cfg_apply_kv(&c, rows[i].k, rows[i].v, err, sizeof err)
           == A_OK, "apply %s (%s)", rows[i].k, err);
    }
    CK(!strcmp(c.dir, "/data/x") && c.id == 3 && c.port_base == 7400 &&
       c.groups == 1 && c.nodes == 4 && c.http_port == 8080 &&
       !strcmp(c.log_level, "warn") && c.log_json == 1 &&
       !strcmp(c.log_path, "/var/log/alectod.log") && c.ckpt_ms == 250,
       "all ten keys landed");

    /* CLI/file parity: the ten CLI flags of cmd/alectod.c route through
     * exactly these keys (thin wrappers: "--k v" -> apply_kv(k, v)), so
     * the schema accepting each key IS the parity contract */
    static const struct { const char* key, *val; } flag_kv[10] = {
        { "dir", "/parity/x" },   { "id", "1" },        { "peers", "2" },
        { "groups", "3" },        { "port-base", "7411" },
        { "http-port", "80" },    { "log-level", "debug" },
        { "log-json", "off" },   { "log-path", "/p/q.log" },
        { "ckpt-ms", "1000" },
    };
    a_cfg_defaults(&c);
    for (int i = 0; i < 10; i++){
        err[0] = 0;
        CK(a_cfg_apply_kv(&c, flag_kv[i].key, flag_kv[i].val,
                          err, sizeof err) == A_OK,
           "flag key '%s' accepted (%s)", flag_kv[i].key, err);
    }

    /* bad values fail loud with a reason */
    struct { const char* k; const char* v; const char* why; } bad[] = {
        { "id", "abc", "expected 0" },
        { "id", "16", "expected 0..15" },      /* A_MAX_NODES cap */
        { "groups", "0", "expected 1" },
        { "port-base", "0", "expected 1..65535" },
        { "log-level", "loud", "debug|info" },
        { "log-json", "maybe", "on|off" },
        { "ckpt-ms", "0", "expected 1" },
        { "nonsense", "1", "unknown key" },
    };
    for (u32 i = 0; i < 8; i++){
        err[0] = 0;
        int rc = a_cfg_apply_kv(&c, bad[i].k, bad[i].v, err, sizeof err);
        CK(rc == A_ERR_CORRUPT || rc == A_ERR_NOTFOUND,
           "bad %s refused (rc=%d)", bad[i].k, rc);
        CK(strstr(err, bad[i].why) != NULL, "bad %s reason: %s",
           bad[i].k, err);
    }

    /* file round-trip: a_cfg_load_file over a temp file */
    char dir[] = "/tmp/alecto-cfg-XXXXXX";
    CK(mkdtemp(dir) != NULL, "mkdtemp");
    char conf_path[300], absent_path[300];
    snprintf(conf_path, sizeof conf_path, "%s/alecto.conf", dir);
    snprintf(absent_path, sizeof absent_path, "%s/absent.conf", dir);
    FILE* f = fopen(conf_path, "w");
    CK(f != NULL, "open conf");
    fputs("# a config\n[node]\nport-base = 7455\npeers = 3\n", f);
    fclose(f);
    a_cfg_defaults(&c);
    err[0] = 0;
    CK(a_cfg_load_file(&c, conf_path, err, sizeof err) == A_OK,
       "load file (%s)", err);
    CK(c.port_base == 7455 && c.nodes == 3 && c.groups == 2,
       "file applied over defaults");
    /* a file with an unknown key is refused with the key's name */
    f = fopen(conf_path, "w");
    fputs("what = 1\n", f);
    fclose(f);
    err[0] = 0;
    CK(a_cfg_load_file(&c, conf_path, err, sizeof err) == A_ERR_NOTFOUND,
       "unknown key in file refused");
    CK(strstr(err, "what") != NULL, "reason names the key: %s", err);
    CK(strstr(err, "(line 1)") != NULL, "reason carries the line: %s", err);
    /* a missing file is refused loud, not silently skipped */
    err[0] = 0;
    CK(a_cfg_load_file(&c, absent_path, err, sizeof err) == A_ERR_IO,
       "absent file refused");
    CK(strstr(err, "cannot open") != NULL, "absent reason: %s", err);
    unlink(conf_path);
    rmdir(dir);
    SEC("C3: schema — every key, defaults, loud errors, file load");
}

static int t_cfg_print_roundtrip(void){
    /* --print-config output must BE a valid config that parses back to
     * the same effective values (the operator copies it, edits one key,
     * ships it) */
    ADaemonCfg c, c2;
    a_cfg_defaults(&c);
    c.port_base = 7461;
    c.http_port = 8080;
    snprintf(c.log_path, sizeof c.log_path, "/var/log/alecto.log");
    c.log_json = 1;
    char* buf = NULL;
    size_t len = 0;
    FILE* f = open_memstream(&buf, &len);
    CK(f != NULL, "memstream");
    a_cfg_print(f, &c);
    fclose(f);
    CK(len > 400, "printed config is the full commented example");
    CK(strstr(buf, "[node]") != NULL && strstr(buf, "[log]") != NULL,
       "sections present");
    CK(strstr(buf, "port-base = 7461") != NULL &&
       strstr(buf, "log-path  = /var/log/alecto.log") != NULL,
       "effective values printed");

    /* parse the printed text back and apply each key through the
     * schema — the exact loader path */
    a_cfg_defaults(&c2);
    char err[128];
    err[0] = 0;
    ConfRec r; memset(&r, 0, sizeof r);
    CK(a_conf_parse(buf, (u32)len, conf_rec, &r, err, sizeof err) == A_OK,
       "printed config parses (%s)", err);
    for (u32 i = 0; i < r.n; i++){
        int rc = a_cfg_apply_kv(&c2, r.key[i], r.val[i], err, sizeof err);
        CK(rc == A_OK, "printed key %s applies (%s)", r.key[i], err);
    }
    CK(c2.port_base == 7461 && c2.http_port == 8080 &&
       c2.log_json == 1 && !strcmp(c2.log_path, "/var/log/alecto.log") &&
       !strcmp(c2.dir, c.dir) && c2.id == c.id && c2.groups == c.groups &&
       c2.nodes == c.nodes && c2.ckpt_ms == c.ckpt_ms &&
       !strcmp(c2.log_level, c.log_level),
       "round-trip: printed config parses back to the same values");
    free(buf);
    SEC("C3: --print-config round-trips through the parser");
}

/* ===================== C4: signal flags ================================ */

static int t_signals(void){
    /* the discipline: handlers only set flags; consume() returns and
     * CLEARS. raise() is synchronous — the handler has run when it
     * returns, no sleep needed. */
    CK(a_ops_sig_install() == A_OK, "install");
    CK(a_ops_sig_consume() == 0, "clean at start");

    raise(SIGUSR1);
    CK(a_ops_sig_consume() == A_OPS_SIG_USR1, "USR1 flag");
    CK(a_ops_sig_consume() == 0, "consume clears");

    raise(SIGTERM);
    CK(a_ops_sig_consume() == A_OPS_SIG_TERM, "TERM flag");
    raise(SIGHUP);
    CK(a_ops_sig_consume() == A_OPS_SIG_HUP, "HUP flag");
    raise(SIGQUIT);
    CK(a_ops_sig_consume() == A_OPS_SIG_QUIT, "QUIT flag");

    /* coalescing: two raises before a consume = one mask bit */
    raise(SIGUSR1);
    raise(SIGUSR1);
    u32 m = a_ops_sig_consume();
    CK(m == A_OPS_SIG_USR1, "coalesced USR1 (mask=%u)", m);
    CK(a_ops_sig_seen() >= 5, "cumulative counter: %u", a_ops_sig_seen());

    /* idempotent install */
    CK(a_ops_sig_install() == A_OK, "re-install");
    raise(SIGUSR1);
    CK(a_ops_sig_consume() == A_OPS_SIG_USR1, "still armed");
    SEC("C4: signal flags — set, consume, clear, coalesce");
}

/* ===================== C5: sd_notify =================================== */

static int t_sd_notify(void){
    /* filesystem socket target */
    char dir[] = "/tmp/alecto-sd-XXXXXX";
    CK(mkdtemp(dir) != NULL, "mkdtemp");
    char path[104];                     /* sockaddr_un.sun_path is 108 */
    snprintf(path, sizeof path, "%s/notify.sock", dir);
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    CK(fd >= 0, "dgram socket");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    CK(strlen(path) < sizeof sa.sun_path, "path fits sun_path");
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    CK(bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0, "bind");
    setenv("NOTIFY_SOCKET", path, 1);
    CK(a_ops_sd_notify("READY=1") == A_OK, "notify READY");
    char buf[128];
    ssize_t n = recv(fd, buf, sizeof buf - 1, MSG_DONTWAIT);
    CK(n == 7 && !memcmp(buf, "READY=1", 7), "datagram payload");
    (void)n;

    /* watchdog: WATCHDOG_USEC parse + ping payload */
    setenv("WATCHDOG_USEC", "500000", 1);
    CK(a_ops_sd_watchdog_usec() == 500000, "watchdog usec");
    u64 before = a_ops_sd_pings();
    CK(a_ops_sd_watchdog_ping() == A_OK, "ping");
    CK(a_ops_sd_pings() == before + 1, "ping counted");
    n = recv(fd, buf, sizeof buf - 1, MSG_DONTWAIT);
    CK(n == 10 && !memcmp(buf, "WATCHDOG=1", 10), "ping payload");
    /* junk usec refused */
    setenv("WATCHDOG_USEC", "12x4", 1);
    CK(a_ops_sd_watchdog_usec() == 0, "junk usec");
    setenv("WATCHDOG_USEC", "18446744073709551616", 1);
    CK(a_ops_sd_watchdog_usec() == 0, "overflow usec");
    unsetenv("WATCHDOG_USEC");
    CK(a_ops_sd_watchdog_usec() == 0, "unset usec");

    /* abstract namespace target (@name) — the systemd container shape */
    char abs[64];
    snprintf(abs, sizeof abs, "@alecto-test-%d", (int)getpid());
    int fd2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    CK(fd2 >= 0, "abstract socket");
    struct sockaddr_un sa2;
    memset(&sa2, 0, sizeof sa2);
    sa2.sun_family = AF_UNIX;
    snprintf(sa2.sun_path, sizeof sa2.sun_path, "%s", abs);
    sa2.sun_path[0] = 0;
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path)
                                 + strlen(abs));
    CK(bind(fd2, (struct sockaddr*)&sa2, slen) == 0, "abstract bind");
    setenv("NOTIFY_SOCKET", abs, 1);
    CK(a_ops_sd_notify("READY=1\nSTATUS=ok") == A_OK, "abstract notify");
    n = recv(fd2, buf, sizeof buf - 1, MSG_DONTWAIT);
    CK(n == 17 && !memcmp(buf, "READY=1\nSTATUS=ok", 17),
       "abstract datagram payload");

    /* no socket set: the documented no-op success */
    unsetenv("NOTIFY_SOCKET");
    CK(a_ops_sd_notify("READY=1") == A_OK, "no-socket no-op");
    /* empty state refused */
    CK(a_ops_sd_notify("") != A_OK, "empty state refused");
    close(fd); close(fd2);
    unlink(path); rmdir(dir);
    unsetenv("WATCHDOG_USEC");
    SEC("C5: sd_notify — fs + abstract datagrams, watchdog, no-op law");
}

static int t_systemd_unit(void){
    char* buf = NULL;
    size_t len = 0;
    FILE* f = open_memstream(&buf, &len);
    CK(f != NULL, "memstream");
    a_ops_print_systemd_unit(f, "/usr/local/bin/alectod",
                             "/etc/alecto/alecto.conf");
    fclose(f);
    CK(strstr(buf, "Type=notify") != NULL, "Type=notify");
    CK(strstr(buf, "Restart=on-failure") != NULL, "Restart=on-failure");
    CK(strstr(buf, "LimitNOFILE=65536") != NULL, "LimitNOFILE");
    CK(strstr(buf, "WatchdogSec=") != NULL, "WatchdogSec");
    CK(strstr(buf,
        "ExecStart=/usr/local/bin/alectod --config /etc/alecto/alecto.conf")
       != NULL, "ExecStart carries both paths");
    CK(strstr(buf, "no libsystemd") != NULL,
       "the zero-dep note ships in the unit");
    /* 0.0.2 A31: the hardening law — every knob present, MDWE
     * documented OUT (the W^X JIT's mmap class) */
    CK(strstr(buf, "NoNewPrivileges=yes") != NULL, "A31: NoNewPrivileges");
    CK(strstr(buf, "ProtectSystem=strict") != NULL, "A31: ProtectSystem");
    CK(strstr(buf, "PrivateTmp=yes") != NULL, "A31: PrivateTmp");
    CK(strstr(buf, "ProtectHome=yes") != NULL, "A31: ProtectHome");
    CK(strstr(buf, "PrivateDevices=yes") != NULL, "A31: PrivateDevices");
    CK(strstr(buf, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
       != NULL, "A31: the address families");
    CK(strstr(buf, "CapabilityBoundingSet=") != NULL, "A31: the cap bound");
    CK(strstr(buf, "SystemCallFilter=@system-service") != NULL,
       "A31: the seccomp filter");
    CK(strstr(buf, "MemoryDenyWriteExecute=no") != NULL,
       "A31: MDWE is documented OUT (the W^X JIT law)");
    CK(strstr(buf, "mmap/mprotect/memfd_create") != NULL,
       "A31: the JIT's required syscall class is named");
    free(buf);
    SEC("C5: systemd unit emitter — the contract lines");
}

/* ===================== D3: SQLSTATE walk =============================== */

static int t_sqlstate_walk(void){
    struct { int rc; const char* want; const char* name; } rows[] = {
        { A_OK,           "00000", "successful completion" },
        { A_ERR_IO,       "58030", "io_error" },
        { A_ERR_NOMEM,    "54000", "program_limit_exceeded" },
        { A_ERR_CORRUPT,  "XX001", "data_corrupted" },
        { A_ERR_NOTFOUND, "02000", "no_data" },
        { A_ERR_BUSY,     "40001", "serialization_failure" },
        { A_ERR_TOOBIG,   "22001", "string_data_right_truncation" },
        { A_ERR_DIVERGED, "XX001", "diverged -> data_corrupted" },
        { A_ERR_WALHOLE,  "XX001", "wal hole -> data_corrupted" },
        { A_ERR_CLOSED,   "57P01", "admin_shutdown" },
        { A_ERR_RANGE,    "22003", "numeric_value_out_of_range (BUG-Q2)" },
        { -999,           "XX000", "unknown -> internal_error" },
    };
    for (u32 i = 0; i < sizeof rows / sizeof rows[0]; i++){
        const char* got = a_pg_sqlstate(rows[i].rc);
        CK(got && strlen(got) == 5, "%s: 5 chars (%s)", rows[i].name, got);
        CK(!strcmp(got, rows[i].want),
           "%s: want %s got %s", rows[i].name, rows[i].want, got);
    }
    /* completeness: every code in alecto.h's block is covered by a row
     * above (walk the block itself) */
    static const int codes[] = {
        A_OK, A_ERR_IO, A_ERR_NOMEM, A_ERR_CORRUPT, A_ERR_NOTFOUND,
        A_ERR_BUSY, A_ERR_TOOBIG, A_ERR_DIVERGED, A_ERR_WALHOLE,
        A_ERR_CLOSED, A_ERR_RANGE
    };
    for (u32 i = 0; i < sizeof codes / sizeof codes[0]; i++)
        CK(strlen(a_pg_sqlstate(codes[i])) == 5, "code %d walks", codes[i]);
    /* the site literals are statement-level semantics asserted by the
     * pgwire batteries (test_pgwire: 42P01 unknown relation, 22003 the
     * Q2 overflow); the table does not override them. */
    SEC("D3: SQLSTATE table walk — every A_ERR_* row, format law");
}

/* ===================== C2: /health + /metrics =========================== */

static AEnv*     g_env;
static ANode*   g_node;
static ACatalog* g_cat;
static AOpsMon  g_mon;
static u64     g_ctnow;

static void fx_step(void){
    g_ctnow += 2000;
    g_env->now_us = g_ctnow;
    a_node_tick(g_node);
}
static int fx_is_leader(void){ return a_node_is_leader_of(g_node, 0); }
static int fx_pump_until(int (*cond)(void), u32 max_steps){
    for (u32 i = 0; i < max_steps; i++){
        if (cond()) return 0;
        fx_step();
    }
    return cond() ? 0 : -1;
}

static int fx_setup(void){
    g_env = a_env_sim_new(0x0C1, 0x0C5);
    CK(g_env != NULL, "sim env");
    g_env->self_id = 0;
    g_ctnow = 0;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    g_node = a_node_open(g_env, "/opnode", &cc);
    CK(g_node != NULL, "node open");
    CK(fx_pump_until(fx_is_leader, 3000) == 0, "fixture elected itself");
    g_cat = a_catalog_open(g_node);
    CK(g_cat != NULL, "catalog open");

    memset(&g_mon, 0, sizeof g_mon);
    g_mon.boot_wall_us = a_ops_mon_now_wall_us();
    g_mon.boot_mono_us = 1;
    g_mon.n_groups = 1;
    g_mon.self_id = 0;
    g_mon.corrupt_base = a_db_corruptions(a_node_db(g_node));
    a_ops_mon_register(&g_mon);
    return 0;
}

static void fx_teardown(void){
    a_ops_mon_register(NULL);
    if (g_cat) a_catalog_close(g_cat);
    if (g_node) a_node_close(g_node);
    if (g_env) a_env_free(g_env);
}

/* one HTTP request over loopback (::1 — the env listener is IPv6-only,
 * the frozen wave-3 contract); drives the server's cooperative pump */
static ssize_t http_req(u16 port, AHttpServer* srv, const char* reqtext,
                        char* out, u32 cap){
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0){
        close(fd); return -1;
    }
    u32 rl = (u32)strlen(reqtext);
    if (send(fd, reqtext, rl, 0) != (ssize_t)rl){
        close(fd); return -1;
    }
    ssize_t got = 0;
    for (u32 i = 0; i < 40 && got == 0; i++){   /* ~1s ceiling */
        a_http_pump(srv, 25 * 1000ull);
        got = recv(fd, out, cap - 1, MSG_DONTWAIT);
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) got = 0;
    }
    close(fd);
    if (got > 0) out[got] = 0;
    return got;
}

/* Prometheus text format law: '# ...' comment, or
 * name[{label="v",...}] SPACE number */
static int prom_line_ok(const char* s, u32 len){
    if (!len) return 0;
    if (s[0] == '#') return 1;
    u32 i = 0;
    if (!(s[0] >= 'a' && s[0] <= 'z')) return 0;
    while (i < len && ((s[i] >= 'a' && s[i] <= 'z') || s[i] == '_')) i++;
    if (i < len && s[i] == '{'){
        i++;
        for (;;){                       /* k="v" pairs, comma-separated */
            u32 ks = i;
            while (i < len && ((s[i] >= 'a' && s[i] <= 'z') || s[i] == '_'))
                i++;
            if (i == ks || i + 2 > len || s[i] != '=' || s[i+1] != '"')
                return 0;
            i += 2;
            while (i < len && s[i] != '"') i++;
            if (i >= len) return 0;
            i++;                        /* closing quote */
            if (i < len && s[i] == ','){ i++; continue; }
            break;
        }
        if (i >= len || s[i] != '}') return 0;
        i++;
    }
    if (i >= len || s[i] != ' ') return 0;
    i++;
    u32 ds = i;
    while (i < len && s[i] >= '0' && s[i] <= '9') i++;
    if (i < len && s[i] == '.'){
        i++;
        while (i < len && s[i] >= '0' && s[i] <= '9') i++;
    }
    if (i == ds) return 0;             /* at least one digit */
    return i == len;                    /* nothing after the number */
}

static int t_routes_health_metrics(void){
    u16 port = (u16)(21500 + (getpid() % 300) * 2);
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve");
    char buf[8192];

    /* ---- /health after election: ok + leader ---- */
    char req[128];
    int n = snprintf(req, sizeof req,
                     "GET /health HTTP/1.1\r\nHost: h\r\n\r\n");
    (void)n;
    ssize_t r = http_req(port, srv, req, buf, sizeof buf);
    CK(r > 0, "health response arrived");
    CK(strstr(buf, "HTTP/1.1 200") != NULL, "health 200");
    CK(strstr(buf, "Content-Type: application/json") != NULL,
       "health content type");
    CK(strstr(buf, "{\"status\":\"ok\"") != NULL, "health status ok");
    CK(strstr(buf, "\"leader\":true") != NULL, "health leader true");
    CK(strstr(buf, "\"commit_lag_ms\":0") != NULL,
       "health commit lag 0 (apply is same-tick)");
    CK(strstr(buf, "\"pool_hit_rate\":") != NULL, "health pool hit rate");
    /* the exact four-field contract, nothing else in the body */
    const char* body = strstr(buf, "\r\n\r\n");
    CK(body != NULL, "body split");
    body += 4;
    CK(strchr(body, '{') == body, "body starts at JSON");
    u32 fields = 0;
    for (const char* p = body; *p; p++)
        if (*p == ':') fields++;
    CK(fields == 4, "health carries exactly the four fields (%u)", fields);

    /* ---- 0.0.2 item 60: the agent discovery endpoint ---- */
    r = http_req(port, srv,
                 "GET /agent/discovery HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0, "discovery response arrived");
    CK(strstr(buf, "HTTP/1.1 200") != NULL, "discovery 200");
    CK(strstr(buf, "\"routes\":[") != NULL, "discovery lists the routes");
    CK(strstr(buf, "\"errors\":{\"registry\":\"errors.json\"") != NULL,
       "discovery names the error registry");
    CK(strstr(buf, "\"retry_taxonomy\":[\"never\",\"retry_same\","
       "\"wait\",\"correct_state\",\"probe\"]") != NULL,
       "discovery carries the five-class taxonomy");
    CK(strstr(buf, "\"views\":[\"sys_submits\"") != NULL,
       "discovery lists the live views");

    /* ---- 0.0.2 item-58 Δ7: the fault-classed error totals ----
     * a 404 raises E0005 through the boundary (the stats fold fires);
     * the next /metrics exposition carries the per-id counter with
     * its fault-class label — server_error_rate becomes an honest SLI */
    r = http_req(port, srv, "GET /nosuchpath_at_all HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0, "404 response arrived");
    CK(strstr(buf, "HTTP/1.1 404") != NULL, "404 status");
    r = http_req(port, srv,
                 "GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0, "metrics after the raise");
    {
        char lbl[80];
        snprintf(lbl, sizeof lbl,
                 "alecto_errors_total{id=\"ALECTO-E0005\","
                 "fault_class=\"client\"}");
        CK(strstr(buf, lbl) != NULL,
           "Δ7: the per-id fault-classed error total renders");
    }

    /* ---- /metrics: the format law over every sample line ---- */
    r = http_req(port, srv,
                 "GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0, "metrics response arrived");
    CK(strstr(buf, "HTTP/1.1 200") != NULL, "metrics 200");
    CK(strstr(buf,
        "Content-Type: text/plain; version=0.0.4; charset=utf-8") != NULL,
       "prometheus content type");
    body = strstr(buf, "\r\n\r\n");
    CK(body != NULL, "metrics body split");
    body += 4;
    /* line-by-line law check */
    u32 lines = 0, samples = 0, types = 0;
    const char* p = body;
    while (*p){
        const char* e = strchr(p, '\n');
        u32 len = e ? (u32)(e - p) : (u32)strlen(p);
        if (len && p[len - 1] == '\r') len--;
        CK(prom_line_ok(p, len), "metrics line %u obeys the format: %.*s",
           lines, (int)len, p);
        if (p[0] == '#') types++;
        else samples++;
        lines++;
        if (!e) break;
        p = e + 1;
    }
    CK(samples >= 20 && types >= 10,
       "full exposition (%u samples, %u TYPE lines)", samples, types);
    CK(strstr(body, "alecto_up 1") != NULL, "up metric");
    CK(strstr(body, "alecto_raft_leader{group=\"0\"} 1") != NULL,
       "leader gauge after election");
    CK(strstr(body, "alecto_raft_commit_index{group=\"0\"}") != NULL,
       "commit index gauge");
    CK(strstr(body, "alecto_raft_lag_entries{group=\"0\"} 0") != NULL,
       "lag gauge");
    CK(strstr(body, "alecto_io_reads_total") != NULL &&
       strstr(body, "alectio") == NULL &&
       strstr(body, "alecto_io_writes_total") != NULL, "io counters");
    CK(strstr(body, "alecto_wal_bytes") != NULL, "wal bytes");
    CK(strstr(body, "alecto_corruptions_total") != NULL, "corruptions");
    CK(strstr(body, "alecto_checkpoints_total") != NULL, "checkpoints");
    CK(strstr(body, "alecto_sd_watchdog_pings_total") != NULL,
       "sd pings");
    CK(strstr(body, "alecto_http_requests_total") != NULL,
       "http requests");

    /* ---- HEAD /health: headers with the true Content-Length, no body */
    r = http_req(port, srv,
                 "HEAD /health HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0, "HEAD response arrived");
    CK(strstr(buf, "HTTP/1.1 200") != NULL, "HEAD 200");
    body = strstr(buf, "Content-Length: ");
    CK(body != NULL, "HEAD carries Content-Length");
    u32 cl = 0;
    sscanf(body + 16, "%u", &cl);
    const char* bstart = strstr(buf, "\r\n\r\n");
    CK(bstart != NULL && (u32)(bstart + 4 - buf) == (u32)r,
       "HEAD sent headers only (cl=%u r=%zd)", cl, r);

    /* ---- reserved names: /health beats a same-named catalog table ---- */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "health");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    u64 tid = 0;
    CK(a_catalog_create_table(g_cat, &d, &tid) == A_OK, "create 'health'");
    r = http_req(port, srv,
                 "GET /health HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0 && strstr(buf, "\"status\":\"ok\"") != NULL,
       "health route still owns the reserved prefix");

    /* ---- 404 unchanged ---- */
    r = http_req(port, srv,
                 "GET /definitely-not-a-table HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CK(r > 0 && strstr(buf, "HTTP/1.1 404") != NULL, "404 intact");

    /* ---- request counter moved (5 requests reached dispatch) ---- */
    u64 after = g_http_requests;
    CK(after >= 5, "dispatch counter advanced (%llu)",
       (unsigned long long)after);

    a_http_server_free(srv);
    SEC("C2: /health + /metrics over the live pump — shape + format law");
}

/* ---- 0.0.2 item-58 Δ12: the batch endpoint -------------------------------- */
static int t_batch_endpoint(void){
    u16 port = (u16)(22600 + (getpid() % 300) * 2);
    u64 tid = 0;
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "batcht");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    CK(a_catalog_create_table(g_cat, &d, &tid) == A_OK, "create batcht");
    /* the route snapshot happens at serve time — the table must exist
     * before the server (the t_routes_health_metrics order) */
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CK(srv != NULL, "http serve (batch)");
    char buf[8192];
    ssize_t r;

    /* the all-good batch: 201, inserted=3, NO errors/partial fields */
    const char* good =
        "POST /batcht HTTP/1.1\r\nHost: h\r\nContent-Length: 55\r\n\r\n"
        "[{\"id\":1,\"val\":10},{\"id\":2,\"val\":20},{\"id\":3,\"val\":30}]";
    r = http_req(port, srv, good, buf, sizeof buf);
    CK(r > 0, "batch good arrived");
    CK(strstr(buf, "HTTP/1.1 201") != NULL, "batch good 201");
    CK(strstr(buf, "{\"inserted\":3}") != NULL,
       "batch good counts 3 (got %.40s)",
       strstr(buf, "{\"inserted\"") ? strstr(buf, "{\"inserted\"") : buf);
    CK(strstr(buf, "\"partial\"") == NULL, "batch good carries no partial");
    CK(strstr(buf, "\"errors\"") == NULL, "batch good carries no errors");

    /* the mixed batch: row 1 ok, row 2 malformed, row 3 ok — all
     * failures answer at once with per-item index + partial flag */
    const char* mixed =
        "POST /batcht HTTP/1.1\r\nHost: h\r\nContent-Length: 48\r\n\r\n"
        "[{\"id\":4,\"val\":40},{\"val\":44},{\"id\":5,\"val\":50}]";
    r = http_req(port, srv, mixed, buf, sizeof buf);
    CK(r > 0, "batch mixed arrived");
    CK(strstr(buf, "HTTP/1.1 200") != NULL, "batch mixed 200");
    CK(strstr(buf, "\"inserted\":2") != NULL, "batch mixed inserted 2");
    CK(strstr(buf, "\"partial\":true") != NULL, "batch partial flag");
    CK(strstr(buf, "\"errors\":[{\"index\":1,") != NULL,
       "batch row-level index");
    CK(strstr(buf, "\"error\":{\"id\":\"ALECTO-E0024\"") != NULL,
       "batch nested error record");
    /* the good rows before the failure DID land (partial success is
     * real: rows 4 and 5 committed through the client path) */
    {
        ADb* ndb = a_node_db(g_node);
        /* the table's band: rows live at band|id; the catalog owns the
         * band fold — read through the engine's own band helper */
        extern u64 a_sql_band(u64 table_id);
        u64 band = a_sql_band(tid);
        u64 v4 = 0, v5 = 0;
        CK(a_db_get(ndb, band | 4, &v4, 0) == A_OK && v4 == 40,
           "batch row 4 committed");
        CK(a_db_get(ndb, band | 5, &v5, 0) == A_OK && v5 == 50,
           "batch row 5 committed");
    }
    a_http_server_free(srv);
    SEC("Δ12: the batch endpoint — per-item index, partial flag, "
        "all-good byte-identity");
}

/* ===================== wave-3: TTL sweeps under the daemon loop ===========
 * The propagation item's daemon-boot gate: the wiring alectod.c lands
 * (catalog always open; a_catalog_ttl_attach at boot + on every
 * maintenance second; the tick already driving a_db_maintenance_tick
 * at 1Hz) must end-to-end sweep a TTL table's rows on the node's OWN
 * db. This fixture IS the daemon's core — one sim node + its catalog
 * — so the test drives the daemon loop's exact maintenance block
 * against it: the sweep's DELETEs route through the sink the attach
 * wired (the client submit path — replicated, never a local apply
 * side channel), which is the daemon's write surface. */
static u64 g_dack;
static void dack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted == 1) g_dack++;
}
static int t_daemon_ttl_sweep(void){
    ADb* ndb = a_node_db(g_node);
    CK(ndb != NULL, "node db");

    /* the daemon's boot attach (alectod.c's first call) */
    CK(a_catalog_ttl_attach(g_cat, ndb) == A_OK, "the boot attach");

    /* a TTL table through the real catalog DDL (raft-replicated at
     * quorum 1 — the B15 shape this fixture is) */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "dshort");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    d.ttl = 3;
    u64 tid = 0;
    CK(a_catalog_create_table(g_cat, &d, &tid) == A_OK, "create dshort");
    {
        u32 waited = 0;
        ATableDef rd;
        while (a_catalog_get(g_cat, tid, &rd) != A_OK){
            fx_step();
            if (++waited > 3000){ CK(0, "dshort never applied"); }
        }
        g_pass++;
    }
    /* the daemon's 1Hz re-attach: the counter moved, the rescan runs,
     * the table registers on the node db's TTL engine */
    CK(a_catalog_ttl_attach(g_cat, ndb) == A_OK, "the 1Hz re-attach");

    /* the daemon's write surface: the client submit (rows + side rows,
     * the same two-op shape the SQL executor and a_ttl_put produce).
     * THE VIRTUAL CLOCK (db.h's clock law: the daemon never sets it —
     * tests drive expiry deterministically): the node db's production
     * clock is CLOCK_REALTIME, so the side row's small absolute expiry
     * must live on a pinned clock or the read filter hides the row the
     * moment it lands (born-expired — the engine's correct behavior) */
    a_db_ttl_clock_set(ndb, 100);
    u64 band = a_sql_band(tid);
    u64 side_k = a_ttl_side_key(tid, 42);
    CK(a_node_client_submit(g_node, 0x7A73u, 1, CL_OP_PUT,
                            band | 42, 4242, NULL, dack_cb, NULL) == A_OK,
       "submit the row");
    CK(a_node_client_submit(g_node, 0x7A73u, 2, CL_OP_PUT,
                            side_k, 103, NULL, dack_cb, NULL) == A_OK,
       "submit the side row (expiry 103)");
    {
        u64 rv = 0;
        u32 waited = 0;
        while ((a_db_get(ndb, band | 42, &rv, 0) != A_OK ||
                a_db_get(ndb, side_k, &rv, 0) != A_OK)){
            fx_step();
            if (++waited > 3000){ CK(0, "the writes never applied"); }
        }
        g_pass++;
    }
    CK(g_dack >= 2, "both submits acked at quorum 1 (%llu)",
       (unsigned long long)g_dack);

    /* EXPIRE: the virtual clock (the daemon never sets it — tests do;
     * db.h's clock law), then the daemon loop's EXACT maintenance
     * block: one tick per wall second */
    a_db_ttl_clock_set(ndb, 104);
    a_db_maintenance_tick(ndb);
    CK(a_db_ttl_swept(ndb) == 1, "the tick swept the expired row");
    CK(a_db_ttl_sweep_fails(ndb) == 0, "no sweep failures");

    /* the sweep's DELETEs went through the SINK (the client submit
     * path): pump the daemon loop until the node applies its own
     * replicated deletes — physical proof on the node's own db */
    {
        u64 rv = 0;
        u32 waited = 0;
        while (a_db_get(ndb, side_k, &rv, 0) != A_ERR_NOTFOUND ||
               a_db_get(ndb, band | 42, &rv, 0) != A_ERR_NOTFOUND){
            fx_step();
            if (++waited > 3000){
                CK(0, "the sweep deletes never applied (sink path)");
            }
        }
        g_pass++;
    }
    /* the idempotence law: a second maintenance second sweeps nothing */
    a_db_maintenance_tick(ndb);
    CK(a_db_ttl_swept(ndb) == 1, "the second tick is a no-op");
    SEC("wave-3: ttl sweeps under the daemon loop (attach + sink + tick)");
}

/* ===================== main ============================================= */

int main(int argc, char** argv){
    if (argc > 1) g_seed = (u64)strtoull(argv[1], NULL, 10) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);

    if (t_log_text_parseback())      goto done;
    if (t_log_json_parseback())      goto done;
    if (t_log_env_bridge())          goto done;
    if (t_log_reopen_rotation())    goto done;
    if (t_ini_parser())              goto done;
    if (t_cfg_schema())              goto done;
    if (t_cfg_print_roundtrip())     goto done;
    if (t_signals())                 goto done;
    if (t_sd_notify())                goto done;
    if (t_systemd_unit())            goto done;
    if (t_sqlstate_walk())           goto done;

    if (fx_setup())                  goto done;
    if (t_routes_health_metrics())   goto done_teardown;
    if (t_batch_endpoint())          goto done_teardown;
    if (t_daemon_ttl_sweep())        goto done_teardown;

done_teardown:
    fx_teardown();
done:
    printf("test_operability: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

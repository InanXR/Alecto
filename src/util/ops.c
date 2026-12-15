/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* ops.c — Alecto alpha C3/C4/C5: config (INI + schema), the async-safe
 * signal flags, sd_notify over a raw unix datagram, the systemd unit
 * emitter, and the daemon monitor. Zero deps; C17; -Werror clean.
 *
 * One design note per law:
 *   - the INI parser is one pass with no lookahead and no allocation
 *     (a config file is a few KB; the parse-back battery feeds it
 *     hostile inputs);
 *   - the signal handlers write sig_atomic_t and return — every real
 *     action (checkpoint, log reopen, diagnostics dump) happens in the
 *     main loop after a_ops_sig_consume();
 *   - sd_notify is sendto(2) on AF_UNIX/SOCK_DGRAM per sd_notify(3) —
 *     the "no libsystemd" scope note is about the LINK, and this code
 *     also avoids the header: the socket path grammar (@-prefixed
 *     abstract namespace) is the whole protocol surface we need.
 */
#include "ops.h"
#include "cluster.h"

#include <signal.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* ===================== C3: the config schema ===================== */

void a_cfg_defaults(ADaemonCfg* c){
    memset(c, 0, sizeof *c);
    snprintf(c->dir, sizeof c->dir, "alecto-data");
    c->id        = 0;
    c->port_base = 7300;
    c->groups    = 2;
    c->nodes     = 1;
    c->http_port = 0;
    snprintf(c->log_level, sizeof c->log_level, "info");
    c->log_json  = 0;
    c->log_path[0] = 0;
    c->ckpt_ms   = 5000;
}

/* the booleans accepted for on/off keys */
static int parse_bool(const char* v, int* out){
    static const char* const on[]  = { "on", "yes", "true",  "1" };
    static const char* const off[] = { "off", "no", "false", "0" };
    for (int i = 0; i < 4; i++){
        if (!strcasecmp(v, on[i])) { *out = 1; return A_OK; }
        if (!strcasecmp(v, off[i])){ *out = 0; return A_OK; }
    }
    return A_ERR_CORRUPT;
}

/* bounded decimal: explicit cap, no silent-0 parses ("abc" -> 0 is the
 * bug-hunt cmd-01 class — every digit is checked and the cap is loud) */
static int parse_u64(const char* v, u64 cap, u64* out){
    if (!v[0]) return A_ERR_CORRUPT;
    u64 x = 0;
    for (const char* p = v; *p; p++){
        if (*p < '0' || *p > '9') return A_ERR_CORRUPT;
        u64 d = (u64)(*p - '0');
        if (x > (A_U64_MAX - d) / 10) return A_ERR_CORRUPT;
        x = x * 10 + d;
        if (x > cap) return A_ERR_CORRUPT;
    }
    *out = x;
    return A_OK;
}

int a_cfg_apply_kv(ADaemonCfg* c, const char* key, const char* value,
                   char* err, u32 errcap){
    u64 u;
    int b;
    if (!strcmp(key, "dir")){
        if (!value[0]){ snprintf(err, errcap, "dir: empty path"); return A_ERR_CORRUPT; }
        snprintf(c->dir, sizeof c->dir, "%s", value);
        return A_OK;
    }
    if (!strcmp(key, "id")){
        if (parse_u64(value, A_MAX_NODES - 1, &u) != A_OK){
            snprintf(err, errcap, "id: expected 0..%u", A_MAX_NODES - 1); return A_ERR_CORRUPT; }
        c->id = (u32)u; return A_OK;
    }
    if (!strcmp(key, "port-base")){
        if (parse_u64(value, 65535, &u) != A_OK || !u){
            snprintf(err, errcap, "port-base: expected 1..65535"); return A_ERR_CORRUPT; }
        c->port_base = (u32)u; return A_OK;
    }
    if (!strcmp(key, "groups")){
        if (parse_u64(value, A_MAX_GROUPS, &u) != A_OK || !u){
            snprintf(err, errcap, "groups: expected 1..%u", A_MAX_GROUPS); return A_ERR_CORRUPT; }
        c->groups = (u32)u; return A_OK;
    }
    if (!strcmp(key, "peers")){
        if (parse_u64(value, A_MAX_NODES, &u) != A_OK || !u){
            snprintf(err, errcap, "peers: expected 1..%u", A_MAX_NODES); return A_ERR_CORRUPT; }
        c->nodes = (u32)u; return A_OK;
    }
    if (!strcmp(key, "http-port")){
        if (parse_u64(value, 65535, &u) != A_OK){
            snprintf(err, errcap, "http-port: expected 0..65535"); return A_ERR_CORRUPT; }
        c->http_port = (u32)u; return A_OK;
    }
    if (!strcmp(key, "log-level")){
        int lvl = a_log_level_parse(value);
        if (lvl < 0){
            snprintf(err, errcap, "log-level: debug|info|warn|error|fatal"); return A_ERR_CORRUPT; }
        snprintf(c->log_level, sizeof c->log_level, "%s", value);
        return A_OK;
    }
    if (!strcmp(key, "log-json")){
        if (parse_bool(value, &b) != A_OK){
            snprintf(err, errcap, "log-json: on|off"); return A_ERR_CORRUPT; }
        c->log_json = b; return A_OK;
    }
    if (!strcmp(key, "log-path")){
        snprintf(c->log_path, sizeof c->log_path, "%s", value);
        return A_OK;
    }
    if (!strcmp(key, "ckpt-ms")){
        if (parse_u64(value, 3600000ull, &u) != A_OK || !u){
            snprintf(err, errcap, "ckpt-ms: expected 1..3600000"); return A_ERR_CORRUPT; }
        c->ckpt_ms = u; return A_OK;
    }
    /* ---- 0.0.2 w-sec (item 65): the Noise transport keys ---- */
    if (!strcmp(key, "cluster-static-key")){
        size_t n = strlen(value);
        if (n != 64){
            snprintf(err, errcap,
                     "cluster-static-key: expected 64 hex chars (32-byte X25519 scalar)");
            return A_ERR_CORRUPT;
        }
        for (size_t i = 0; i < n; i++){
            char h = value[i];
            if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                  (h >= 'A' && h <= 'F'))){
                snprintf(err, errcap, "cluster-static-key: hex only");
                return A_ERR_CORRUPT;
            }
        }
        snprintf(c->cluster_static_key, sizeof c->cluster_static_key,
                 "%s", value);
        return A_OK;
    }
    if (!strncmp(key, "cluster-peer-key-", 17) && key[17]){
        /* cluster-peer-key-<id> = 64 hex chars: peer id's pinned
         * static PUBLIC key */
        u64 peer = 0;
        const char* p = key + 17;
        for (; *p; p++){
            if (*p < '0' || *p > '9'){
                snprintf(err, errcap, "cluster-peer-key-<id>: digits only");
                return A_ERR_CORRUPT;
            }
            peer = peer * 10 + (u64)(*p - '0');
            if (peer >= A_MAX_NODES){
                snprintf(err, errcap, "cluster-peer-key-<id>: id < %u",
                         A_MAX_NODES);
                return A_ERR_CORRUPT;
            }
        }
        size_t n = strlen(value);
        if (n != 64){
            snprintf(err, errcap,
                     "cluster-peer-key-%llu: expected 64 hex chars",
                     (unsigned long long)peer);
            return A_ERR_CORRUPT;
        }
        for (size_t i = 0; i < n; i++){
            char h = value[i];
            if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                  (h >= 'A' && h <= 'F'))){
                snprintf(err, errcap, "cluster-peer-key: hex only");
                return A_ERR_CORRUPT;
            }
        }
        for (size_t i = 0; i < 32; i++){
            unsigned byte;
            char hex2[3] = { value[2*i], value[2*i+1], 0 };
            byte = (unsigned)strtoul(hex2, NULL, 16);
            c->cluster_peer_keys[peer][i] = (u8)byte;
        }
        c->cluster_peer_key_set[peer] = 1;
        return A_OK;
    }
    snprintf(err, errcap, "unknown key '%s'", key);
    return A_ERR_NOTFOUND;
}

/* ===================== C3: the INI parser ===================== */

/* next line: payload span [p, p+*len) without the terminator; returns
 * bytes consumed including the '\n' (0 = this is the final line) */
static u32 conf_line(const char* p, u32 n, u32* len_out){
    u32 i = 0;
    while (i < n && p[i] != '\n') i++;
    u32 end = i;
    if (end && p[end - 1] == '\r') end--;
    *len_out = end;
    return i < n ? i + 1 : 0;
}

int a_conf_parse(const char* buf, u32 len, AConfFn fn, void* ctx,
                 char* err, u32 errcap){
    char section[32] = "";
    char key[64];
    char value[256];
    u32 off = 0, lineno = 0;
    while (off < len){
        u32 rlen;
        u32 consumed = conf_line(buf + off, len - off, &rlen);
        const char* p = buf + off;
        if (consumed) off += consumed;
        else          off  = len;          /* final unterminated line */
        lineno++;
        u32 n = rlen;
        /* trim */
        while (n && (p[0] == ' ' || p[0] == '\t')) { p++; n--; }
        while (n && (p[n-1] == ' ' || p[n-1] == '\t')) n--;
        if (!n || p[0] == '#' || p[0] == ';') continue;
        if (p[0] == '['){
            if (n < 2 || p[n-1] != ']'){
                snprintf(err, errcap, "line %u: unterminated [section]", lineno);
                return A_ERR_CORRUPT;
            }
            u32 sl = n - 2;
            if (sl >= sizeof section){
                snprintf(err, errcap, "line %u: section name too long", lineno);
                return A_ERR_CORRUPT;
            }
            memcpy(section, p + 1, sl);
            section[sl] = 0;
            continue;
        }
        /* key = value */
        u32 eq = 0;
        while (eq < n && p[eq] != '=') eq++;
        if (eq == n){
            snprintf(err, errcap, "line %u: expected 'key = value'", lineno);
            return A_ERR_CORRUPT;
        }
        u32 kl = eq;
        while (kl && (p[kl-1] == ' ' || p[kl-1] == '\t')) kl--;
        u32 vs = eq + 1;
        while (vs < n && (p[vs] == ' ' || p[vs] == '\t')) vs++;
        u32 vl = n - vs;
        while (vl && (p[vs+vl-1] == ' ' || p[vs+vl-1] == '\t')) vl--;
        if (!kl || kl >= sizeof key){
            snprintf(err, errcap, "line %u: bad key", lineno);
            return A_ERR_CORRUPT;
        }
        if (vl >= sizeof value){
            snprintf(err, errcap, "line %u: value too long", lineno);
            return A_ERR_CORRUPT;
        }
        memcpy(key, p, kl); key[kl] = 0;
        memcpy(value, p + vs, vl); value[vl] = 0;
        /* one optional surrounding quote pair */
        if (vl >= 2 && value[0] == '"' && value[vl-1] == '"'){
            value[vl-1] = 0;
            memmove(value, value + 1, vl - 1);
        }
        if (fn && fn(ctx, section, key, value, lineno) != 0){
            /* refused: the callback's error text wins (the schema's
             * reason); the line number only when nobody wrote one */
            if (!err[0])
                snprintf(err, errcap, "line %u: rejected by handler",
                         lineno);
            return A_ERR_CORRUPT;
        }
    }
    return A_OK;
}

int a_conf_parse_file(const char* path, AConfFn fn, void* ctx,
                      char* err, u32 errcap){
    FILE* f = fopen(path, "rb");
    if (!f){
        snprintf(err, errcap, "cannot open %s", path);
        return A_ERR_IO;
    }
    /* cap: a config file past 64 KiB is not a config file */
    char* buf = (char*)malloc(65536);
    if (!buf){ fclose(f); return A_ERR_NOMEM; }
    size_t n = fread(buf, 1, 65536, f);
    int bad = ferror(f) ? 1 : 0;
    fclose(f);
    if (bad){ free(buf); snprintf(err, errcap, "read error on %s", path);
              return A_ERR_IO; }
    if (n == 65536){
        free(buf);
        snprintf(err, errcap, "%s: past the 64 KiB config cap", path);
        return A_ERR_TOOBIG;
    }
    int rc = a_conf_parse(buf, (u32)n, fn, ctx, err, errcap);
    free(buf);
    return rc;
}

/* the schema's apply callback (file -> ADaemonCfg). The file carries
 * NO [section] meaning — keys are global; sections are accepted as
 * documentation (the example groups keys under [node]/[log]). */
typedef struct { ADaemonCfg* c; char* err; u32 errcap; int bad; int rc; }
    CfgCb;
static int cfg_file_cb(void* ctx, const char* section, const char* key,
                       const char* value, u32 lineno){
    (void)section;
    CfgCb* cb = (CfgCb*)ctx;
    int rc = a_cfg_apply_kv(cb->c, key, value, cb->err, cb->errcap);
    if (rc != A_OK){
        cb->bad = 1;
        cb->rc = rc;
        /* append the line to the schema's own message (bounded) */
        u32 l = (u32)strnlen(cb->err, cb->errcap);
        if (l + 16 < cb->errcap)
            snprintf(cb->err + l, cb->errcap - l, " (line %u)", lineno);
        return 1;
    }
    return 0;
}

int a_cfg_load_file(ADaemonCfg* c, const char* path, char* err, u32 errcap){
    CfgCb cb = { c, err, errcap, 0, 0 };
    err[0] = 0;
    int rc = a_conf_parse_file(path, cfg_file_cb, &cb, err, errcap);
    if (cb.bad)
        return cb.rc;   /* the schema's own rc + message (with line);
                        * the parser's CORRUPT is a syntax fact, not a
                        * schema verdict, and cb.bad distinguishes them */
    return rc;
}

void a_cfg_print(FILE* out, const ADaemonCfg* c){
    fprintf(out,
        "# alecto.conf — alectod configuration\n"
        "# INI grammar: [section] (documentation only), key = value,\n"
        "# '#'/';' comments. Every key has a CLI flag; the CLI wins.\n"
        "# This output IS a valid config: it parses back to these values.\n"
        "\n"
        "[node]\n"
        "dir       = %s\n"
        "id        = %u\n"
        "peers     = %u\n"
        "groups    = %u\n"
        "port-base = %u\n"
        "http-port = %u\n"
        "ckpt-ms   = %llu\n"
        "\n"
        "[log]\n"
        "log-level = %s\n"
        "log-json  = %s\n"
        "log-path  = %s\n"
        "\n"
        "# log-level: debug|info|warn|error|fatal (filter floor)\n"
        "# log-json:  on = JSON-lines for aggregation, off = text\n"
        "# log-path:  empty = the env log hook (stderr); a path owns a\n"
        "#            file sink and SIGHUP reopens it (rotation by rename)\n"
        "# http-port: 0 = no HTTP server (no /health, /metrics, REST)\n"
        "# ckpt-ms:   checkpoint cadence in milliseconds\n"
        "\n"
        "[cluster-encryption]\n"
        "# 0.0.2 w-sec item 65: Noise_ik-encrypted cluster links.\n"
        "# cluster-static-key: THIS node's X25519 private scalar, 64 hex\n"
        "#            chars. EMPTY = encryption off (the opt-in law).\n"
        "# cluster-peer-key-<id>: peer <id>'s pinned static PUBLIC key.\n"
        "#            The lower id initiates the handshake; a wrong pin\n"
        "#            fails closed (no session, no payload flow).\n"
        "# SECURITY: this file holds key material — 0600 it.\n"
        "#            The material NEVER prints: the key lines below are\n"
        "#            comments (set them by hand or via the config file).\n"
        "# cluster-static-key = %s\n",
        c->dir, c->id, c->nodes, c->groups, c->port_base, c->http_port,
        (unsigned long long)c->ckpt_ms,
        c->log_level, c->log_json ? "on" : "off", c->log_path,
        c->cluster_static_key[0] ? "<set: 64-hex redacted>"
                                 : "(unset — encryption off)");
    for (u32 i = 0; i < A_MAX_NODES; i++){
        if (c->cluster_peer_key_set[i])
            fprintf(out, "# cluster-peer-key-%u = <set: 64-hex redacted>\n", i);
    }
}

/* ===================== C4: signal flags ===================== */

static volatile sig_atomic_t g_sig_term, g_sig_usr1, g_sig_hup, g_sig_quit;
static u32 g_sig_seen;

static void sig_handler(int sig){
    /* async-signal-safe: a write to sig_atomic_t, nothing else */
    switch (sig){
        case SIGTERM: g_sig_term = 1; break;
        case SIGUSR1: g_sig_usr1 = 1; break;
        case SIGHUP:  g_sig_hup  = 1; break;
        case SIGQUIT: g_sig_quit = 1; break;
        default: break;
    }
}

int a_ops_sig_install(void){
    static const int sigs[4] = { SIGTERM, SIGUSR1, SIGHUP, SIGQUIT };
    for (int i = 0; i < 4; i++){
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = sig_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;   /* the loop polls flags; no EINTR games */
        if (sigaction(sigs[i], &sa, NULL) != 0) return A_ERR_IO;
    }
    return A_OK;
}

u32 a_ops_sig_consume(void){
    u32 m = 0;
    if (g_sig_term){ m |= A_OPS_SIG_TERM; g_sig_term = 0; }
    if (g_sig_usr1){ m |= A_OPS_SIG_USR1; g_sig_usr1 = 0; }
    if (g_sig_hup ){ m |= A_OPS_SIG_HUP;  g_sig_hup  = 0; }
    if (g_sig_quit){ m |= A_OPS_SIG_QUIT; g_sig_quit = 0; }
    g_sig_seen += m ? 1 : 0;
    return m;
}

u32 a_ops_sig_seen(void){ return g_sig_seen; }

/* ===================== C5: sd_notify ===================== */

int a_ops_sd_notify(const char* state){
    if (!state || !state[0]) return A_ERR_IO;
    const char* ns = getenv("NOTIFY_SOCKET");
    if (!ns || !ns[0]) return A_OK;         /* not under systemd: no-op */
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return A_ERR_IO;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    size_t pl = strlen(ns);
    if (pl >= sizeof sa.sun_path){ close(fd); return A_ERR_TOOBIG; }
    memcpy(sa.sun_path, ns, pl + 1);
    socklen_t salen = (socklen_t)sizeof sa;
    if (ns[0] == '@'){                      /* abstract namespace */
        sa.sun_path[0] = 0;
        salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + pl);
    }
    ssize_t r = sendto(fd, state, strlen(state), 0,
                       (struct sockaddr*)&sa, salen);
    int rc = (r == (ssize_t)strlen(state)) ? A_OK : A_ERR_IO;
    close(fd);
    return rc;
}

u64 a_ops_sd_watchdog_usec(void){
    const char* w = getenv("WATCHDOG_USEC");
    if (!w || !w[0]) return 0;
    u64 x = 0;
    for (const char* p = w; *p; p++){
        if (*p < '0' || *p > '9') return 0;
        u64 d = (u64)(*p - '0');
        if (x > (A_U64_MAX - d) / 10) return 0;
        x = x * 10 + d;
    }
    return x;
}

static u64 g_sd_pings;

int a_ops_sd_watchdog_ping(void){
    int rc = a_ops_sd_notify("WATCHDOG=1");
    if (rc == A_OK) g_sd_pings++;
    return rc;
}

u64 a_ops_sd_pings(void){ return g_sd_pings; }

void a_ops_print_systemd_unit(FILE* out, const char* exec_path,
                              const char* config_path){
    /* 0.0.2 A31 (item 55's amendment): the hardening audit. THE LAW:
     * MemoryDenyWriteExecute is ILLEGAL for alectod — the JIT's dual-
     * mapped arena is strict W^X at every instant but the PROCESS must
     * map both a writable alias and an executable alias (jit.c's
     * design; CFI/MDWE kill exactly that pattern), so the knob is
     * absent ON PURPOSE and the docs' hardening table says so. Every
     * other hardening knob ships: read-only FS with the data dir
     * writable, private /tmp, no new privileges, the seccomp filter
     * MINUS the JIT's mmap/mprotect/memfd_create class, restricted
     * address families (unix/inet/inet6 — the UDP cluster + the
     * TCP/UDS listeners), capability bounding to nothing, and the
     * device/proc/home shields. */
    fprintf(out,
        "# alectod systemd unit (--print-systemd-unit)\n"
        "# Install to /etc/systemd/system/alectod.service. Type=notify:\n"
        "# the daemon speaks sd_notify(3) itself — a unix-datagram write\n"
        "# to $NOTIFY_SOCKET, no libsystemd linked (scope note 4).\n"
        "#\n"
        "# 0.0.2 A31 — the hardening law, stated where the next operator\n"
        "# will read it: MemoryDenyWriteExecute is deliberately ABSENT.\n"
        "# The JIT's dual-mapped arena is strict W^X at every instant but\n"
        "# needs mmap/mprotect/memfd_create for its two aliases — MDWE\n"
        "# kills that class and with it the JIT. Every other knob ships.\n"
        "[Unit]\n"
        "Description=Alecto distributed key-value database\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=notify\n"
        "ExecStart=%s --config %s\n"
        "Restart=on-failure\n"
        "RestartSec=1s\n"
        "LimitNOFILE=65536\n"
        "WatchdogSec=30\n"
        "# ---- 0.0.2 A31: the hardening set (MDWE documented out) ----\n"
        "NoNewPrivileges=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        "PrivateTmp=yes\n"
        "PrivateDevices=yes\n"
        "ProtectProc=invisible\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
        "RestrictRealtime=yes\n"
        "RestrictSUIDSGID=yes\n"
        "LockPersonality=yes\n"
        "MemoryDenyWriteExecute=no\n"
        "CapabilityBoundingSet=\n"
        "AmbientCapabilities=\n"
        "SystemCallFilter=@system-service\n"
        "SystemCallFilter=~@obsolete\n"
        "# the JIT's arena class is REQUIRED — the filter must not drop\n"
        "# mmap/mprotect/memfd_create (the W^X pair's syscalls)\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        exec_path ? exec_path : "/usr/local/bin/alectod",
        config_path ? config_path : "/etc/alecto/alecto.conf");
}

/* ===================== the daemon monitor ===================== */

static AOpsMon* g_mon;

void a_ops_mon_register(AOpsMon* m){ g_mon = m; }
AOpsMon* a_ops_mon(void){ return g_mon; }

u64 a_ops_mon_now_wall_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

void a_ops_mon_tick(AOpsMon* m, struct ANode* node){
    if (!m || !node || !m->n_groups) return;
    if (m->n_groups > A_MAX_GROUPS) return;
    u64 now = a_ops_mon_now_wall_us();
    for (u32 g = 0; g < m->n_groups; g++){
        u64 c = a_node_group_commit((ANode*)node, g);
        if (c != m->commit_prev[g]){
            m->commit_prev[g] = c;
            m->last_commit_us[g] = now;
        }
    }
}

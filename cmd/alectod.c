/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* alectod: the Alecto daemon — single-node default, cluster over UDP.
 *   alectod [--config alecto.conf] [--dir D] [--id N] [--peers N]
 *           [--port-base P] [--groups G] [--http-port P]
 *           [--log-level L] [--log-json on|off] [--log-path F]
 *           [--ckpt-ms N] [--print-config] [--print-systemd-unit]
 *
 * ALPHA (wave α-1, items C1-C5) — the operability shell:
 *
 *   C3  every flag has an INI key (both route through a_cfg_apply_kv,
 *       so file and CLI share ONE validation table; CLI parses last and
 *       wins). --print-config prints the effective values as a valid,
 *       commented alecto.conf.
 *   C1  all daemon lines flow through the structured logger (src/util/
 *       log.c). Without --log-path the sink is the env log_line hook —
 *       the exact stream the engine's a_env_logf lines already use — so
 *       the migration changes new lines' content, never old plumbing.
 *       With --log-path the logger owns the file, env->log_line is
 *       re-pointed at a_log_env_hook, and legacy engine lines join the
 *       same file as INFO/engine lines.
 *   C4  signals: handlers set sig_atomic_t flags only (src/util/ops.c);
 *       the main loop acts — SIGTERM = checkpoint + close + exit 0
 *       ("shutdown complete" logged), SIGQUIT = fast exit (crash-safe:
 *       the durable log replays at boot; documented), SIGUSR1 =
 *       diagnostics dump, SIGHUP = reopen the log sink (logrotate by
 *       rename). Step-down is the raft way: the loop stops ticking
 *       before exit, so followers' election timeout deposes the leader
 *       and the cluster re-elects without any bespoke depose API.
 *   C5  sd_notify(3) spoken directly: unix-datagram writes to
 *       $NOTIFY_SOCKET, no libsystemd (scope note 4). READY=1 once
 *       serving; WATCHDOG=1 every main-loop pass at half of
 *       $WATCHDOG_USEC. --print-systemd-unit emits the matching unit
 *       (Type=notify, Restart=on-failure, LimitNOFILE=65536,
 *       WatchdogSec).
 *   C2  --http-port serves the HTTP surface (auto-CRUD + /health +
 *       /metrics, registered by a_http_serve on every server).
 */
#include "alecto.h"
#include "env.h"
#include "cluster.h"
#include "catalog.h"
#include "db.h"
#include "sql.h"       /* the trigger engine's wire/unwire (wave-3) */
#include "edge.h"     /* the edge engine the triggers invoke */
#include "wasm_vm.h"  /* the host that carries the trigger imports */
#include "http.h"
#include "proto.h"
#include "crypto.h"   /* w-sec 65: a_ct_zero; w-sec 73: the boot self-test */
#include "error.h"    /* w-sec 73: the cataloged refusal row */
#include "log.h"
#include "audit.h"    /* 0.0.2 broker fix: the daemon's audit store at boot */
#include "profile.h"   /* 0.0.2 item 59: the sampling profiler */
#include "ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

static ALog*    g_lg;
static ANode*   g_node;
static AAudit*  g_audit_store;   /* 0.0.2: the daemon's default-store seam */
static AEnv*    g_env;
static AHttpServer* g_http;
static ACatalog*    g_cat;
static AOpsMon  g_mon;
static AEnvLogFn g_env_log_orig;    /* the hook we replaced (file mode) */
static AWasmHost*   g_whost;        /* wave-3: the trigger engine's host */
static AEdge*       g_wedge;        /* wave-3: the edge engine on the node db */

static void fail_usage(const char* fmt, ...){
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fprintf(stderr,
        "usage: alectod [--config FILE] [--dir D] [--id N] [--peers N] "
        "[--port-base P] [--groups G] [--http-port P]\n"
        "               [--log-level debug|info|warn|error|fatal] "
        "[--log-json on|off] [--log-path F] [--ckpt-ms N]\n"
        "               [--print-config] [--print-systemd-unit]\n");
}

/* CLI and the INI file share the schema table: both funnel through
 * a_cfg_apply_kv, so a flag can never drift from its config key. */
static void apply_flag(ADaemonCfg* cfg, const char* key, const char* val,
                       const char* flagname){
    char err[128];
    if (a_cfg_apply_kv(cfg, key, val, err, sizeof err) != A_OK){
        fail_usage("alectod: %s: %s", flagname, err);
        exit(2);
    }
}

/* C4: SIGUSR1 diagnostics — leadership, commit/applied, pool, WAL. */
static void diag_dump(void){
    ADb* db = a_node_db(g_node);
    APool* pool = a_db_tree(db)->pool;
    u64 hits = a_pool_stat_ra_hits(pool), loads = a_pool_stat_load(pool);
    u64 tot = hits + loads;
    char idb[24], grb[24], pctb[24], hb[24], loab[24], evb[24], walb[24];
    char ltx[24];
    int leader_all = 1;
    for (u32 g = 0; g < g_mon.n_groups && g < A_MAX_GROUPS; g++)
        if (!a_node_is_leader_of(g_node, g)) leader_all = 0;
    a_log_kv(g_lg, A_LOG_INFO, "diag", "SIGUSR1 diagnostics dump", 9,
        (const char* const[9]){
            "id", "groups", "leader_all", "hit_pct", "ra_hits",
            "loads", "evictions", "wal_bytes", "last_tx" },
        (const char* const[9]){
            a_log_u64(g_mon.self_id, idb), a_log_u64(g_mon.n_groups, grb),
            leader_all ? "true" : "false",
            a_log_u64(tot ? hits * 100 / tot : 0, pctb),
            a_log_u64(hits, hb), a_log_u64(loads, loab),
            a_log_u64(a_pool_stat_evict(pool), evb),
            a_log_u64(a_db_wal_bytes(db), walb),
            a_log_u64(a_db_latest_tx(db), ltx) });
    /* per-group frontier */
    for (u32 g = 0; g < g_mon.n_groups && g < A_MAX_GROUPS; g++){
        char gb[24], tb[24], cb[24], ab[24], lb[24];
        u64 c = a_node_group_commit(g_node, g);
        u64 a = a_node_group_applied(g_node, g);
        a_log_kv(g_lg, A_LOG_INFO, "diag", "group frontier", 5,
            (const char* const[5]){ "group", "term", "commit", "applied",
                                    "lag_entries" },
            (const char* const[5]){
                a_log_u64(g, gb), a_log_u64(a_node_group_term(g_node, g), tb),
                a_log_u64(c, cb), a_log_u64(a, ab),
                a_log_u64(c > a ? c - a : 0, lb) });
    }
}

/* C4: the two shutdown paths. `fast` skips the checkpoint — every
 * acked raft entry was flushed at persist time, so the durable log
 * replays a correct prefix at boot (the crash-recovery contract, used
 * as the feature here). Both: stop serving, stop ticking (the depose
 * path), close, log "shutdown complete", exit 0. */
static void shutdown_node(int fast){
    a_profile_stop();               /* item 59: disarm before the exit */
    if (g_http){ a_http_server_free(g_http); g_http = NULL; }
    /* 0.0.2 broker fix: the audit store closes LAST-in-first-out with
     * the boot order — the default seam detaches first so no emission
     * races a closing store, then the store seals its tail */
    a_audit_set_default(NULL);
    if (g_audit_store){
        a_audit_close(g_audit_store);
        g_audit_store = NULL;
    }
    /* wave-3 reactive-data: the trigger engine unwires BEFORE its db
     * and edge die — the engine ctx names both (sql.h's unwire law).
     * The daemon never unwires mid-run; this is the boot-to-exit
     * pairing. */
    if (g_node) a_sql_trigger_unwire(a_node_db(g_node));
    if (g_wedge){ a_edge_close(g_wedge); g_wedge = NULL; }
    if (g_whost){ a_wasm_host_free(g_whost); g_whost = NULL; }
    if (g_cat){ a_catalog_close(g_cat); g_cat = NULL; }
    if (!fast && g_env){
        a_env_time_real(g_env);
        a_node_checkpoint(g_node);
        g_mon.n_ckpt++;
    }
    a_node_close(g_node);
    g_node = NULL;
    a_log_msg(g_lg, A_LOG_INFO, "daemon", "shutdown complete fast=%d", fast);
    if (g_env && g_env->log_line == a_log_env_hook)
        g_env->log_line = g_env_log_orig;   /* restore before env teardown */
    a_log_flush(g_lg);
    a_env_free(g_env);
    a_log_close(g_lg);
    exit(0);
}

/* a_env_real_new's mkdir is single-level — a fresh --dir whose parent
 * doesn't exist yet ("alecto-data" on first boot) left the node dir
 * uncreated and a_node_open ENOENT'd ("node open failed", an empty
 * data dir, exit 3). Found by the alpha lifecycle smoke: the v2.1.2
 * B15 gate drove a hand-rolled driver, so the binary's own first-boot
 * path had zero coverage. mkpath walks the components. */
static void mkpath(const char* p){
    char tmp[256];
    u32 n = (u32)snprintf(tmp, sizeof tmp, "%s", p);
    if (n >= sizeof tmp) return;
    for (u32 i = 1; i < n; i++){
        if (tmp[i] == '/'){
            tmp[i] = 0;
            mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    mkdir(tmp, 0755);
}

int main(int argc, char** argv){
    ADaemonCfg cfg;
    a_cfg_defaults(&cfg);

    /* ---- C3: defaults -> file -> CLI (the CLI wins) ------------------
     * 0.0.2 broker fix (SEC-4's runnable-code catch): the CLI flags
     * used to apply INSIDE this loop and the config FILE loaded after,
     * so a file value silently beat the command line — the exact
     * inverse of the documented contract. Two passes now: collect the
     * flags first (they still parse and reject bad values up front),
     * load the file, THEN apply the CLI over it. */
    const char* config_path = NULL;
    int want_print_cfg = 0, want_unit = 0;
    struct { const char* key; const char* val; const char* flag; } cli[24];
    int ncli = 0;
    for (int i = 1; i < argc; i++){
        if (!strcmp(argv[i], "--config") && i + 1 < argc)
            config_path = argv[++i];
        else if (!strcmp(argv[i], "--print-config")) want_print_cfg = 1;
        else if (!strcmp(argv[i], "--print-systemd-unit")) want_unit = 1;
        else {
            /* the (flag, key, takes-value) table */
            const char* key = NULL;
            int takes = 0;
            if (!strcmp(argv[i], "--dir"))        { key = "dir";        takes = 1; }
            else if (!strcmp(argv[i], "--id"))     { key = "id";         takes = 1; }
            else if (!strcmp(argv[i], "--peers")) { key = "peers";      takes = 1; }
            else if (!strcmp(argv[i], "--groups")){ key = "groups";     takes = 1; }
            else if (!strcmp(argv[i], "--port-base")){ key = "port-base"; takes = 1; }
            else if (!strcmp(argv[i], "--http-port")){ key = "http-port"; takes = 1; }
            else if (!strcmp(argv[i], "--log-level")){ key = "log-level"; takes = 1; }
            else if (!strcmp(argv[i], "--log-json")) { key = "log-json";  takes = 1; }
            else if (!strcmp(argv[i], "--log-path")) { key = "log-path";  takes = 1; }
            else if (!strcmp(argv[i], "--ckpt-ms"))  { key = "ckpt-ms";   takes = 1; }
            else {
                fail_usage("alectod: unknown or incomplete flag '%s'", argv[i]);
                return 2;
            }
            if (!takes || i + 1 >= argc){
                fail_usage("alectod: flag '%s' needs a value", argv[i]);
                return 2;
            }
            if (ncli >= (int)(sizeof cli / sizeof cli[0])){
                fail_usage("alectod: too many flags");
                return 2;
            }
            cli[ncli].key  = key;
            cli[ncli].val  = argv[++i];
            cli[ncli].flag = argv[i - 1];
            ncli++;
        }
    }
    if (config_path){
        char err[192];
        if (a_cfg_load_file(&cfg, config_path, err, sizeof err) != A_OK){
            fprintf(stderr, "alectod: %s: %s\n", config_path, err);
            return 2;
        }
    }
    /* pass 2: the CLI over the file — the documented precedence, now
     * the real one (the broker fix's second half) */
    for (int i = 0; i < ncli; i++)
        apply_flag(&cfg, cli[i].key, cli[i].val, cli[i].flag);
    if (want_unit){ a_ops_print_systemd_unit(stdout, argc ? argv[0] : NULL,
                                              config_path); return 0; }
    if (want_print_cfg){ a_cfg_print(stdout, &cfg); return 0; }

    /* ---- door law (unchanged semantics, now schema-driven values) ---- */
    if (!cfg.groups || cfg.groups > A_MAX_GROUPS){
        fprintf(stderr, "alectod: --groups must be 1..%u (got %u)\n",
                A_MAX_GROUPS, cfg.groups);
        return 2;
    }
    if (!cfg.nodes || cfg.nodes > A_MAX_NODES){
        fprintf(stderr, "alectod: --peers must be 1..%u (got %u)\n",
                A_MAX_NODES, cfg.nodes);
        return 2;
    }
    if (cfg.id >= cfg.nodes || cfg.id >= A_MAX_NODES){
        fprintf(stderr, "alectod: --id must be < --peers and < %u (got %u, peers %u)\n",
                A_MAX_NODES, cfg.id, cfg.nodes);
        return 2;
    }
    if (!cfg.port_base){
        fprintf(stderr, "alectod: --port-base must be 1..65535 (got %u)\n",
                cfg.port_base);
        return 2;
    }
    if (cfg.port_base + cfg.id > 65535u){
        fprintf(stderr, "alectod: --port-base %u + --id %u exceeds 65535\n",
                cfg.port_base, cfg.id);
        return 2;
    }
    if (cfg.http_port && cfg.http_port < 1024 && geteuid() != 0){
        fprintf(stderr, "alectod: --http-port %u needs root (<1024)\n",
                cfg.http_port);
        return 2;
    }
    char path[256];
    if (snprintf(path, sizeof path, "%s/node-%u", cfg.dir, cfg.id)
        >= (int)sizeof path){
        fprintf(stderr, "alectod: --dir too long (path truncated)\n");
        return 2;
    }

    /* ---- 0.0.2 w-sec item 73: the power-on crypto self-test ----
     * Every primitive's KAT at boot, from the SAME single-source
     * vector set the battery checks (crypto_kat.h). A broken build,
     * broken compiler, or broken CPU refuses service BEFORE the
     * env/node/logs exist — the cataloged refusal (E0018's corrupt
     * row), never a silently-wrong cipher. ~ms at boot. The
     * ALECTO_SELFTEST_BREAK knob makes this path itself provable
     * (the smoke gate's phase 3); unset = release behavior. */
    {
        const char* bad = NULL;
        if (a_crypto_selftest(&bad) != A_OK){
            const AErrCat* row = a_err_cat(A_EID_CORRUPT);
            fprintf(stderr,
                    "alectod: crypto self-test FAILED at %s "
                    "(ALECTO-E%04u %s) — refusing to serve: this build "
                    "or this CPU computes wrong cryptography\n",
                    bad ? bad : "?", row->id, row->sqlstate);
            return 3;
        }
    }

    /* ---- C1: the logger (level/json from the merged config) ----
     * Order matters: the env exists first so the logger can adopt the
     * env hook as its sink (the migration contract — no --log-path
     * means the raw env->log_line stream, byte-for-byte what legacy
     * a_env_logf lines already use). --log-path instead owns a file and
     * re-points env->log_line at a_log_env_hook so engine lines join
     * the same file as INFO/engine lines. */
    mkpath(path);
    g_env = a_env_real_new(path, cfg.id, cfg.port_base);
    if (!g_env){ fprintf(stderr, "env init failed\n"); return 3; }
    int level = a_log_level_parse(cfg.log_level);
    if (level < 0) level = A_LOG_INFO;
    g_lg = a_log_open(cfg.log_path[0] ? NULL : g_env,
                      cfg.log_path[0] ? cfg.log_path : NULL,
                      level, cfg.log_json);
    if (!g_lg){ fprintf(stderr, "alectod: log open failed\n"); return 3; }
    a_log_set_default(g_lg);
    if (cfg.log_path[0]){
        g_env_log_orig = g_env->log_line;
        g_env->log_line = a_log_env_hook;
    }

    AClusterCfg ccfg = { .self_id = cfg.id, .n_nodes = cfg.nodes,
                         .n_groups = cfg.groups,
                         .election_us = 150000, .heartbeat_us = 40000,
                         .snap_threshold = 2000,
                         .db = { .pool_pages = 16384, .retain_versions = 256,
                                 .ckpt_wal_bytes = 16ull<<20 } };
    g_node = a_node_open(g_env, path, &ccfg);
    if (!g_node){ fprintf(stderr, "node open failed\n"); return 3; }

    /* ---- 0.0.2 w-sec (item 65): arm the Noise-encrypted transport.
     * Opt-in: an empty cluster-static-key keeps the plaintext cluster
     * byte-identical (the opt-in law). Key material is decoded into a
     * stack scratch, used, and scrubbed (a_ct_zero) — it never logs. */
    if (cfg.cluster_static_key[0]){
        u8 sk[32];
        int bad = 0;
        for (int i = 0; i < 32; i++){
            char hex2[3] = { cfg.cluster_static_key[2*i],
                             cfg.cluster_static_key[2*i+1], 0 };
            char* end = NULL;
            unsigned long b = strtoul(hex2, &end, 16);
            if (end != hex2 + 2){ bad = 1; break; }
            sk[i] = (u8)b;
        }
        if (bad){
            fprintf(stderr, "alectod: cluster-static-key is not hex\n");
            return 2;
        }
        int rc = a_node_arm_noise(g_node, sk);
        a_ct_zero(sk, sizeof sk);
        if (rc != A_OK){
            fprintf(stderr, "alectod: noise arm refused (rc=%d)\n", rc);
            return 3;
        }
        u32 pins = 0;
        for (u32 i = 0; i < cfg.nodes && i < A_MAX_NODES; i++){
            if (i == cfg.id || !cfg.cluster_peer_key_set[i]) continue;
            if (a_node_pin_noise(g_node, i, cfg.cluster_peer_keys[i]) == A_OK)
                pins++;
        }
        a_log_msg(g_lg, A_LOG_INFO, "noise",
                  "cluster encryption armed: %u peer pin(s) — "
                  "wrong pins fail closed", pins);
    }

    /* ---- wave-3 reactive-data: the brokered wiring at boot ----
     * The catalog is the TTL/trigger surface's backbone, so it opens
     * ALWAYS now (the HTTP layer shares it when --http-port is set).
     * THE TTL ENGINE: a_catalog_ttl_attach registers every catalog
     * table with ttl > 0 on the node db and wires the raft sweep sink
     * (sweep DELETEs ride the client submit path — replicated, never a
     * local side channel). The boot call is the FIRST attach; the 1Hz
     * maintenance block re-attaches (idempotent + counter-gated, so
     * the steady-state cost is one counter read per second, and a
     * CREATE TABLE with a TTL registers on the next tick).
     * THE TRIGGER ENGINE: one wasm host + one edge engine on the node
     * db + a_sql_trigger_wire — the registry starts empty (triggers
     * arrive by catalog DDL), and the wired-but-empty engine is inert
     * by construction (sql.h: the hook scans the mirror, an empty
     * mirror expands nothing). With the wire landed, the LEADER's
     * submit path expands trigger writes into the same raft entry
     * (cluster.c's leader_expand_put — the raft fire path).
     * BLOB BOUNDARY (documented, the alpha scope): a_edge_register
     * writes its module bytes through the blob store, and the blob
     * store commits via a_db_commit — standalone-only this wave. The
     * daemon's node-db edge OPENs and REPLAYS the raft-replicated
     * registry rows, but a registration THROUGH this edge refuses at
     * the blob put; functions register against a standalone edge (the
     * catalog rows replicate to every node, and an engine's db and
     * its edge's blob db are independent — the raft-side edge
     * registry rides the client submit, the TTL sink's pattern, as
     * the next consensus+storage item).
     * DEFERRED with reason (the broker item named the vec/fts watches
     * too): the daemon holds NO vector/FTS index handles at boot and
     * the catalog carries no vector/FTS index metadata (no dim/kind
     * rows this wave), so there is nothing to hand a_vec_ttl_watch /
     * a_fts_ttl_watch. The watch adapters live with the index owners
     * (vector.c/fts.c call them at open); the daemon-side wiring
     * lands when the catalog grows index metadata (the beta item). */
    g_cat = a_catalog_open(g_node);
    if (!g_cat){
        fprintf(stderr, "catalog open failed\n");
        return 3;
    }
    /* 0.0.2 broker fix (SEC-4's runnable-code catch): the daemon now
     * OPENS the audit store at boot — before this, every perimeter
     * emission through the default seam (pgwire auth outcomes, DDL,
     * scope grants, the denial paths) was a silent no-op and
     * sys.audit_digest had nothing to read. The store roots at
     * <dir>/audit (the append-only segment law, audit.h); refusal to
     * open (an unwritable dir) is fatal at boot — an audit sink that
     * cannot write is a security posture lie, not a degraded mode.
     * ALECTO_AUDIT_OFF=1 disarms explicitly (the dev/single-box
     * escape hatch, documented in config.md). */
    if (!getenv("ALECTO_AUDIT_OFF")){
        char adir[512];
        snprintf(adir, sizeof adir, "%s/audit", cfg.dir);
        g_audit_store = a_audit_open(adir);
        if (!g_audit_store){
            fprintf(stderr,
                "audit store open failed at %s (the directory must be "
                "writable; set ALECTO_AUDIT_OFF=1 only for dev boxes)\n",
                adir);
            return 3;
        }
        a_audit_set_default(g_audit_store);
        a_log_kv(g_lg, A_LOG_INFO, "audit",
                 "hash-chained audit store opened", 2,
            (const char* const[2]){ "dir", "audit_off" },
            (const char* const[2]){ adir, "0" });
    }
    {
        ADb* ndb = a_node_db(g_node);
        int rc = a_catalog_ttl_attach(g_cat, ndb);
        if (rc != A_OK)
            a_log_msg(g_lg, A_LOG_ERROR, "ttl",
                      "ttl attach at boot refused (rc=%d); the next "
                      "maintenance second retries", rc);
        g_whost = a_wasm_host_new();
        if (g_whost){
            g_wedge = a_edge_open(ndb, g_cat, g_whost);
            if (g_wedge)
                rc = a_sql_trigger_wire(ndb, g_cat, g_wedge, g_whost);
            else
                rc = A_ERR_NOMEM;
        } else {
            rc = A_ERR_NOMEM;
        }
        if (rc != A_OK){
            /* the daemon keeps serving; the operator sees the one
             * line and restarts to retry — a silently-unwired daemon
             * would be the lying shape */
            if (g_wedge){ a_edge_close(g_wedge); g_wedge = NULL; }
            if (g_whost){ a_wasm_host_free(g_whost); g_whost = NULL; }
            a_log_msg(g_lg, A_LOG_ERROR, "triggers",
                      "trigger engine wire at boot refused (rc=%d); the "
                      "daemon serves without triggers — restart to retry",
                      rc);
        }
    }

    /* ---- C2: the HTTP surface (opt-in via --http-port) ---- */
    if (cfg.http_port){
        g_http = a_http_serve(g_node, g_cat, g_env, (u16)cfg.http_port, 64);
        /* 0.0.2 item 59: /debug/profile — the folded histogram; the
         * GET consumes it (samples accumulate between reads) */
        if (g_http){
            extern int alectod_route_profile(void*, const AHttpReq*, u32);
            extern int a_http_route_add(AHttpServer*, const char*,
                                       int (*)(void*, const AHttpReq*, u32),
                                       void*);
            a_http_route_add(g_http, "/debug/profile",
                             alectod_route_profile, g_env);
        }
        if (!g_http){
            fprintf(stderr, "http listen failed on port %u\n", cfg.http_port);
            return 3;
        }
    }

    /* ---- the monitor the routes read ---- */
    memset(&g_mon, 0, sizeof g_mon);
    g_mon.boot_wall_us = a_ops_mon_now_wall_us();
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        g_mon.boot_mono_us = (u64)ts.tv_sec * 1000000ull
                           + (u64)ts.tv_nsec / 1000ull;
    }
    g_mon.n_groups = cfg.groups;
    g_mon.self_id  = cfg.id;
    g_mon.corrupt_base = a_db_corruptions(a_node_db(g_node));
    a_ops_mon_register(&g_mon);

    /* ---- C4 + C5 ---- */
    if (a_ops_sig_install() != A_OK){
        fprintf(stderr, "alectod: signal install failed\n");
        return 3;
    }
    u64 wd_usec = a_ops_sd_watchdog_usec();
    u64 wd_last = 0;

    {   /* C1: the boot line, structured */
        char idb[24], grb[24], peb[24], prb[24], hb[24];
        a_log_kv(g_lg, A_LOG_INFO, "daemon", "alectod up", 7,
            (const char* const[7]){ "id", "groups", "peers", "port",
                                     "http_port", "dir", "log_level" },
            (const char* const[7]){
                a_log_u64(cfg.id, idb), a_log_u64(cfg.groups, grb),
                a_log_u64(cfg.nodes, peb),
                a_log_u64(cfg.port_base + cfg.id, prb),
                a_log_u64(cfg.http_port, hb), path, cfg.log_level });
    }
    /* C5: READY when the loop is about to serve (election may still be
     * in flight — readiness is "serving", not "leader"; leadership is
     * a /health fact, not a boot fact) */
    a_ops_sd_notify("READY=1\nSTATUS=serving");
    if (wd_usec){
        a_ops_sd_watchdog_ping();
        wd_last = g_mon.boot_mono_us;
    }

    u8 buf[65536];
    u64 last_ckpt = 0;
    {   int one = 1;
        setsockopt(g_env->udp_fd, SOL_SOCKET, SO_RXQ_OVFL, &one, sizeof one);
    }
    for (;;){
        a_env_time_real(g_env);
        /* drain socket */
        for (;;){
            struct sockaddr_in6 sa; socklen_t sl = sizeof sa;
            char ctrl[128];
            struct iovec iov = { .iov_base = buf, .iov_len = sizeof buf };
            struct msghdr mh;
            memset(&mh, 0, sizeof mh);
            mh.msg_name = &sa; mh.msg_namelen = sl;
            mh.msg_iov = &iov; mh.msg_iovlen = 1;
            mh.msg_control = ctrl; mh.msg_controllen = sizeof ctrl;
            ssize_t n = recvmsg(g_env->udp_fd, &mh, MSG_DONTWAIT);
            if (n == 0) continue;            /* zero-length datagram */
            if (n < 0) break;
            for (struct cmsghdr* c = CMSG_FIRSTHDR(&mh); c;
                 c = CMSG_NXTHDR(&mh, c))
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_RXQ_OVFL)
                    g_mon.kernel_drops += *(u32*)CMSG_DATA(c);
            AFrame f;
            if (a_frame_decode(buf, (u32)n, &f)==A_OK)
                a_node_input(g_node, f.src, buf, (u32)n);
        }
        a_env_time_real(g_env);
        a_node_tick(g_node);
        if (a_node_poisoned(g_node)){
            char kdb[24];
            a_log_kv(g_lg, A_LOG_FATAL, "raft",
                     "local state diverged from the raft log — failing stop",
                     1, (const char* const[1]){ "udp_kernel_drops" },
                     (const char* const[1]){
                         a_log_u64(g_mon.kernel_drops, kdb) });
            a_log_flush(g_lg);
            a_node_close(g_node);
            exit(1);   /* supervisor restart resyncs from healthy peers */
        }

        a_ops_mon_tick(&g_mon, g_node);

        /* A2 (alpha wave-1) + wave-3 reactive-data: the background MVCC
         * vacuum + the TTL re-attach — once per wall second. The tick
         * is self-gated (a no-op unless nsnaps crossed gc_next; the
         * commit-side trigger remains the fast path); this cadence is
         * the quiescent-key safety net the retention window needs
         * between commits. gc_ticks counts MAINTENANCE SECONDS. The
         * attach is idempotent + counter-gated (one counter read at
         * rest): a CREATE TABLE with a TTL registers here, and the
         * sweep the tick drives routes its DELETEs through the client
         * submit path (replicated — the sink the boot attach wired). */
        {
            static u64 last_maint_sec;
            u64 now_sec = g_env->now_us / 1000000ull;
            if (now_sec != last_maint_sec){
                last_maint_sec = now_sec;
                a_db_maintenance_tick(a_node_db(g_node));
                {
                    int arc = a_catalog_ttl_attach(g_cat, a_node_db(g_node));
                    if (arc != A_OK)
                        a_log_msg(g_lg, A_LOG_ERROR, "ttl",
                                  "ttl re-attach refused (rc=%d); the "
                                  "next maintenance second retries", arc);
                }
            }
        }

        /* 0.0.2 item 59: ALECTO_PROF_HZ arms the sampler once, before
         * the first serving pass */
        {
            static int prof_once;
            if (!prof_once){
                prof_once = 1;
                const char* hzs = getenv("ALECTO_PROF_HZ");
                if (hzs && hzs[0]){
                    u32 hz = (u32)strtoul(hzs, NULL, 10);
                    if (hz && a_profile_start(hz) == A_OK)
                        a_log_msg(g_lg, A_LOG_INFO, "profiler",
                                  "sampling profiler armed hz=%s", hzs);
                }
            }
        }
        /* C2: serve HTTP a bounded slice per loop pass */
        if (g_http) a_http_pump(g_http, 1000);

        /* C4: consume flags — the loop acts, the handler never did */
        u32 sigs = a_ops_sig_consume();
        if (sigs & A_OPS_SIG_TERM) shutdown_node(0);
        if (sigs & A_OPS_SIG_QUIT) shutdown_node(1);
        if (sigs & A_OPS_SIG_USR1){ g_mon.n_diag_dumps++; diag_dump(); }
        if (sigs & A_OPS_SIG_HUP){
            g_mon.n_log_reopens++;
            if (a_log_reopen(g_lg) != A_OK)
                a_log_msg(g_lg, A_LOG_ERROR, "daemon",
                          "SIGHUP: log reopen failed");
            else
                a_log_msg(g_lg, A_LOG_INFO, "daemon",
                          "SIGHUP: log sink reopened");
        }

        a_env_time_real(g_env);
        if (g_env->now_us - last_ckpt > cfg.ckpt_ms * 1000ull){
            a_node_checkpoint(g_node);
            g_mon.n_ckpt++;
            last_ckpt = g_env->now_us;
        }

        /* C5: watchdog at half the negotiated interval */
        if (wd_usec){
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            u64 now = (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
            if (now - wd_last >= wd_usec / 2){
                a_ops_sd_watchdog_ping();
                wd_last = now;
            }
        }

        /* sleep until next timer (bounded by the 20ms poll) */
        u64 next = a_node_next_event(g_node);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000 };  /* 20ms */
        if (next){
            a_env_time_real(g_env);
            if (next > g_env->now_us){
                u64 d = next - g_env->now_us;
                if (d < 20000000ull) ts.tv_nsec = (long)d;
            }
        }
        nanosleep(&ts, NULL);
    }
}

/* ---- 0.0.2 item 59: the /debug/profile route ----------------------------
 * The folded-stack histogram; a GET consumes it (the next GET starts
 * from an empty histogram while sampling continues). Plain text —
 * flamegraph tooling eats it directly. */
int alectod_route_profile(void* ctx, const AHttpReq* req, u32 fd){
    (void)ctx; (void)req;
    static char body[1 << 17];
    u32 n = a_profile_dump(body, (u32)sizeof body);
    if (n == (u32)A_ERR_TOOBIG || !n)
        n = (u32)snprintf(body, sizeof body,
                          "# alecto profile: not armed\n");
    /* the minimal HTTP head + the body, one bounded blocking send loop
     * (the route contract: the fd speaks; close after) */
    static u8 out[1 << 18];
    int hn = snprintf((char*)out, sizeof out,
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: text/plain\r\n"
                      "Content-Length: %u\r\n"
                      "Connection: close\r\n\r\n", n);
    if (hn < 0 || (u32)hn + n >= sizeof out) return -1;
    memcpy(out + hn, body, n);
    ssize_t off = 0;
    while (off < hn + (int)n){
        ssize_t w = send((int)fd, out + off, (size_t)(hn + (int)n - off),
                         MSG_NOSIGNAL);
        if (w <= 0) return -1;
        off += w;
    }
    return 0;
}

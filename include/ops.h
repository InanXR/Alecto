/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_OPS_H
#define A_OPS_H
#include "alecto.h"
#include "env.h"
#include "log.h"

/* Alecto alpha C3/C4/C5 — the daemon's operability core, in the library
 * so the operability battery drives the exact production code paths
 * (cmd/alectod.c stays a thin shell over these).
 *
 *   C3  ADaemonCfg + the INI parser (one pass, hand-rolled) + the
 *       config schema table that makes CLI and file one surface
 *       (every CLI flag has a key; CLI applies last so it wins).
 *   C4  the async-safe signal flag set (TERM/USR1/HUP/QUIT): handlers
 *       write sig_atomic_t flags and NOTHING else; the main loop
 *       consumes them (a_ops_sig_consume).
 *   C5  sd_notify as a direct unix-datagram write to $NOTIFY_SOCKET —
 *       no libsystemd, ever (scope note 4) — plus the systemd unit
 *       emitter for --print-systemd-unit.
 *
 * Also here: AOpsMon — the daemon-loop monitor (boot wall time, commit
 * frontier clocks, daemon-side counters) that the /health + /metrics
 * routes read. The daemon registers exactly one; embedders/tests may
 * register their own or run with NULL (the routes degrade honestly).
 */

/* ===================== C3: configuration ===================== */

typedef struct ADaemonCfg {
    char dir[256];
    u32  id;
    u32  port_base;
    u32  groups;
    u32  nodes;              /* --peers */
    u32  http_port;          /* 0 = no HTTP server */
    char log_level[12];      /* debug|info|warn|error|fatal */
    int  log_json;           /* 0/1 */
    char log_path[256];      /* empty = the env log hook */
    u64  ckpt_ms;            /* checkpoint cadence (ms) */
    /* 0.0.2 w-sec (item 65): the Noise-encrypted cluster transport.
     * cluster_static_key: this node's X25519 private scalar as 64 hex
     * chars; EMPTY (default) = encryption off — the opt-in law, every
     * existing deployment byte-identical. cluster_peer_keys[i]: the
     * pinned static PUBLIC key of peer i (the zero-dep SPIFFE
     * equivalent — identity = key possession); pin at least the peers
     * you expect encrypted links with; the lower id initiates.
     * Secret-hygiene law: the key MATERIAL never prints (a_cfg_print
     * shows set/unset fingerprints only) and never reaches a log. */
    char cluster_static_key[65];
    u8   cluster_peer_keys[A_MAX_NODES][32];
    u8   cluster_peer_key_set[A_MAX_NODES];
} ADaemonCfg;

/* fill the documented defaults (the same values --print-config shows) */
void a_cfg_defaults(ADaemonCfg* c);

/* apply one "key = value" (INI section already stripped by the parser).
 * Unknown key / bad value -> A_ERR_NOTFOUND / A_ERR_CORRUPT with a
 * human reason in err — a misconfigured daemon must never limp. */
int  a_cfg_apply_kv(ADaemonCfg* c, const char* key, const char* value,
                    char* err, u32 errcap);

/* load + apply a whole file. Returns A_OK or fills err and returns the
 * offending A_ERR_*. */
int  a_cfg_load_file(ADaemonCfg* c, const char* path, char* err, u32 errcap);

/* the full commented example with the EFFECTIVE values (defaults +
 * file + CLI merged) — --print-config */
void a_cfg_print(FILE* out, const ADaemonCfg* c);

/* ---- the one-pass INI parser (pure; also the battery's parse-back
 * target). cb returns nonzero to abort with A_ERR_CORRUPT. Grammar:
 *   [section] / key = value / '#' or ';' comments / blank lines.
 * Values are trimmed; one optional pair of surrounding double quotes
 * is stripped. No escaping, no multi-line, no duplicates-merge
 * semantics (last wins — the schema table applies in order).
 * ERROR CONTRACT: syntax errors fill err with "line N: <reason>".
 * A REFUSED callback keeps ITS OWN error text (apply_kv's message);
 * the parser only fills err when the callback left it empty. The
 * callback receives the 1-based line number for that message. */
typedef int (*AConfFn)(void* ctx, const char* section, const char* key,
                      const char* value, u32 lineno);
int a_conf_parse(const char* buf, u32 len, AConfFn fn, void* ctx,
                 char* err, u32 errcap);
int a_conf_parse_file(const char* path, AConfFn fn, void* ctx,
                      char* err, u32 errcap);

/* ===================== C4: signal flags ===================== */

#define A_OPS_SIG_TERM (1u << 0)
#define A_OPS_SIG_USR1 (1u << 1)
#define A_OPS_SIG_HUP  (1u << 2)
#define A_OPS_SIG_QUIT (1u << 3)

/* sigaction the four handlers (SA_RESTART: the loop notices flags on
 * its own cadence, <= one 20ms tick later). Idempotent. */
int  a_ops_sig_install(void);
/* bitmask of arrived-but-unconsumed signals; CLEARS them (main loop
 * acts on the return, never inside a handler) */
u32  a_ops_sig_consume(void);
u32  a_ops_sig_seen(void);      /* cumulative count, diagnostics only */

/* ===================== C5: systemd ===================== */

/* write one sd_notify(3) state line ("READY=1", "WATCHDOG=1", ...) as a
 * unix datagram to $NOTIFY_SOCKET (abstract "@name" or filesystem
 * path). A_OK when sent or no socket is set (not under systemd);
 * A_ERR_* on a real failure. Zero libsystemd (scope note 4). */
int  a_ops_sd_notify(const char* state);
u64  a_ops_sd_watchdog_usec(void);   /* $WATCHDOG_USEC, 0 when unset */
int  a_ops_sd_watchdog_ping(void);   /* a_ops_sd_notify("WATCHDOG=1") */
u64  a_ops_sd_pings(void);           /* successful pings (metrics) */

/* the --print-systemd-unit emitter (Type=notify, Restart=on-failure,
 * LimitNOFILE=65536, WatchdogSec) */
void a_ops_print_systemd_unit(FILE* out, const char* exec_path,
                              const char* config_path);

/* ===================== the daemon monitor ===================== */

typedef struct AOpsMon {
    u64 boot_wall_us;         /* CLOCK_REALTIME at boot (uptime + JSON ts) */
    u64 boot_mono_us;         /* CLOCK_MONOTONIC at boot */
    u32 n_groups;             /* the node's group count (commit-lag walk) */
    u32 self_id;
    u64 last_commit_us[A_MAX_GROUPS];  /* wall time each group's commit
                                        * index last advanced (lag clock) */
    u64 commit_prev[A_MAX_GROUPS];
    u64 n_ckpt;               /* checkpoints taken */
    u64 n_diag_dumps;         /* SIGUSR1 diagnostics served */
    u64 n_log_reopens;        /* SIGHUPs handled */
    u64 kernel_drops;         /* UDP SO_RXQ_OVFL drops (the daemon loop) */
    u64 corrupt_base;         /* a_db_corruptions at boot: a FRESH node's
                               * blank meta slots read as 2 CRC misses by
                               * design — the baseline makes "degraded"
                               * mean RISING corruption, not first boot */
} AOpsMon;

void  a_ops_mon_register(AOpsMon*);   /* NULL clears */
AOpsMon* a_ops_mon(void);

struct ANode;   /* cluster.h's ANode — fwd decl keeps ops.h leaf-light */

/* refresh per-group commit clocks; the DAEMON calls this every loop
 * iteration BEFORE consuming signals (cheap: n_groups reads) */
void a_ops_mon_tick(AOpsMon*, struct ANode* node);
u64  a_ops_mon_now_wall_us(void);     /* CLOCK_REALTIME, µs */

#endif

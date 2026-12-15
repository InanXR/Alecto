/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_realtime — Alecto v2.1.1 realtime push benchmark (real env).
 *
 * One process: the full v2 stack wired exactly like the gauntlet driver
 * (virtual node clocks +2ms/loop-pass, manual UDP drain, apply-observer
 * -> CDC -> sync -> ws), with real TCP ws clients on loopback threads.
 *
 * Modes:
 *   lat    1 subscriber, N sequential single-op durable commits;
 *          reports e2e submit->delta-received and submit->ack latency.
 *   fanout S subscribers, continuous 32-op commit batches for --secs;
 *          reports ops/s, aggregate delta rows/s, per-subscriber rate.
 *   rooms  S clients join a room; client 0 publishes for --secs;
 *          reports publishes sent vs broadcast deliveries received.
 *
 * usage: bench_realtime <dir> <port> lat|fanout|rooms
 *                 [--secs N] [--clients N] [--commits N]
 *
 * The dir decides the durability story: tmpfs dir isolates the ws/sync
 * layer (free fsync), a real-disk dir makes every commit pay the WAL
 * fsync — label which one you ran.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "raft.h"
#include "sql.h"
#include "sync.h"
#include "cdc.h"
#include "http.h"
#include "ws_realtime.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>

extern u64 a_sql_band(u64);          /* query/plan.c */

/* ---------------- knobs ---------------- */
static const char* g_dir;
static u16 g_port_http;
static const char* g_mode;
static double g_secs = 10;
static int g_clients = 8;
static int g_commits = 300;

static AEnv* g_env;
static ANode* g_node;
static ACatalog* g_cat;
static AHttpServer* g_http;
static ARealtimeServer* g_wss;
static ACdc* g_cdc;
static u64 g_band;
static volatile int g_stop;
static u64 g_vnow;

static void die(const char* m){ fprintf(stderr, "bench: %s\n", m); exit(1); }
static u64 wall_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000; }
static double wall_sec(void){ return wall_us()/1e6; }

/* ---------------- apply observer -> cdc (the daemon's wiring) ------- */
static struct { u32 group; u64 index; AWalOp ops[32]; u32 n; int open; } g_ob;
static void obs_flush(void){
    if (!g_ob.open || !g_ob.n){ g_ob.open = 0; return; }
    if (g_cdc) (void)a_cdc_apply_batch(g_cdc, g_ob.group, g_ob.index,
                                       g_ob.ops, g_ob.n);
    g_ob.n = 0; g_ob.open = 0;
}
static void obs_fn(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v){
    (void)ctx;
    if (!g_ob.open || g_ob.group != group || g_ob.index != index || g_ob.n >= 32){
        obs_flush();
        g_ob.group = group; g_ob.index = index; g_ob.open = 1;
    }
    g_ob.ops[g_ob.n].op = op; g_ob.ops[g_ob.n].k = k; g_ob.ops[g_ob.n].v = v;
    g_ob.ops[g_ob.n].client = 0; g_ob.ops[g_ob.n].req = 0;
    g_ob.n++;
}

/* ---------------- pump loop ---------------- */
static void drain_udp(void){
    u8 buf[65536];
    for (;;){
        struct sockaddr_in6 sa; socklen_t sl = sizeof sa;
        ssize_t n = recvfrom(g_env->udp_fd, buf, sizeof buf, MSG_DONTWAIT,
                             (struct sockaddr*)&sa, &sl);
        if (n <= 0) break;
        AFrame f;
        if (a_frame_decode(buf, (u32)n, &f) == A_OK)
            a_node_input(g_node, f.src, buf, (u32)n);
    }
}
/* one loop pass: virtual tick + drain + http/ws io pump */
static void pump_pass(void){
    g_vnow += 2000;
    g_env->now_us = g_vnow;
    a_node_tick(g_node);
    drain_udp();
    a_http_pump(g_http, 120);
}

/* ---------------- commit path ---------------- */
static volatile u64 g_acked;
static _Atomic u64 ack_us_ring[65536];
static void submit_cb(void* ctx, const ARMsg* rsp){
    (void)rsp;
    atomic_store_explicit(&ack_us_ring[(uintptr_t)ctx & 65535], wall_us(),
                          memory_order_seq_cst);
    g_acked++;
}
static void submit_put(u64 req, u64 k, u64 v){
    int rc = a_node_client_submit(g_node, 7, req, AWAL_PUT, k, v, NULL,
                                  submit_cb, (void*)(uintptr_t)req);
    if (rc) { fprintf(stderr, "bench: submit rc=%d (poisoned=%d)\n",
                      rc, a_node_poisoned(g_node)); exit(1); }
}

/* ---------------- minimal masked ws client ---------------- */
typedef struct {
    int fd;
    int id;
    int ready;                     /* subscribe/join acked */
    _Atomic u64 rows;               /* delta rows seen (lat/fanout) */
    _Atomic u64 frames;            /* room broadcasts seen (rooms) */
    _Atomic u64 sends;              /* publisher sends (rooms) */
    _Atomic u64 last_delta_us;
    _Atomic u64 dseq;               /* delta frames seen (monotonic) */
    _Atomic u64 dring[4096];        /* stamp of delta frame #n at dring[n%4096] */
    _Atomic u64 rawframes;          /* raw delta frames seen (fanout diag) */
    pthread_t th;
} WC;

static int tcp_connect(u16 port){
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in6 sa; memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6; sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0){ close(fd); return -1; }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}
static int wsend(int fd, const void* p, u32 n){
    const u8* b = p; while (n){ ssize_t w = send(fd, b, n, 0);
        if (w <= 0) return -1; b += w; n -= (u32)w; }
    return 0;
}
static int ws_send_text(int fd, const char* s){
    u32 n = (u32)strlen(s);
    u8 hdr[14]; u32 hl = 0;
    hdr[hl++] = 0x81;
    if (n < 126){ hdr[hl++] = (u8)(0x80 | n); }
    else { hdr[hl++] = 0x80 | 126; hdr[hl++] = (u8)(n >> 8); hdr[hl++] = (u8)n; }
    u32 mask = (u32)wall_us(); if (!mask) mask = 0x1234567;
    hdr[hl++] = (u8)mask; hdr[hl++] = (u8)(mask>>8); hdr[hl++] = (u8)(mask>>16); hdr[hl++] = (u8)(mask>>24);
    if (wsend(fd, hdr, hl)) return -1;
    u8* m = malloc(n ? n : 1);
    for (u32 i = 0; i < n; i++) m[i] = ((const u8*)s)[i] ^ ((u8*)&mask)[i & 3];
    int rc = wsend(fd, m, n);
    free(m);
    return rc;
}
/* read one server (unmasked) frame; returns payload len or -1 */
static int ws_read_frame(int fd, u8* buf, u32 cap, u8* op_out){
    u8 h[2];
    const u8* rp; ssize_t got = 0;
    /* read 2 header bytes byte-at-a-time via blocking recv */
    for (u32 i = 0; i < 2; i++){
        ssize_t r = recv(fd, &h[i], 1, 0);
        if (r != 1) return -1;
    }
    u8 op = h[0] & 0x0F; u64 len = h[1] & 0x7F; int masked = (h[1] & 0x80) != 0;
    if (len == 126){ u8 e[2]; if (recv(fd, e, 2, MSG_WAITALL) != 2) return -1;
        len = ((u64)e[0]<<8) | e[1]; }
    else if (len == 127){ u8 e[8]; if (recv(fd, e, 8, MSG_WAITALL) != 8) return -1;
        len = 0; for (int i = 0; i < 8; i++) len = (len<<8) | e[i]; }
    u8 mv[4] = {0,0,0,0};
    if (masked && recv(fd, mv, 4, MSG_WAITALL) != 4) return -1;
    (void)got; (void)rp;
    if (len > cap) return -1;
    if (len && recv(fd, buf, (size_t)len, MSG_WAITALL) != (ssize_t)len) return -1;
    if (masked) for (u64 i = 0; i < len; i++) buf[i] ^= mv[i & 3];
    *op_out = op;
    if (op == 0x9){ ws_send_text(fd, ""); }  /* ping -> pong (empty, masked) */
    return (int)len;
}
static int ws_connect_upgrade(u16 port){
    int fd = tcp_connect(port);
    if (fd < 0) return -1;
    char req[256];
    int n = snprintf(req, sizeof req,
        "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n");
    if (wsend(fd, req, (u32)n)){ close(fd); return -1; }
    /* wait for 101 + \r\n\r\n (the main pump advances the server side) */
    u8 b[1024]; u32 got = 0;
    for (int spin = 0; spin < 20000; spin++){
        ssize_t r = recv(fd, b + got, sizeof b - got, MSG_DONTWAIT);
        if (r > 0){ got += (u32)r;
            for (u32 i = 0; i + 3 < got; i++)
                if (b[i]=='\r'&&b[i+1]=='\n'&&b[i+2]=='\r'&&b[i+3]=='\n'){
                    if (strncmp((char*)b, "HTTP/1.1 101", 12) == 0) return fd;
                    goto no101;
                }
            if (got >= sizeof b) break;
        } else if (r == 0){ break; }
        else usleep(500);
    }
no101:
    close(fd);
    return -1;
}

/* ---------------- client threads ---------------- */
static int g_wide;   /* fanout: distinct-key keyspace (no overwrites) */
static int g_every;  /* fanout: submit one batch per N pump passes (throttle) */
static const char* SUB_SQL =
    "{\"op\":\"subscribe\",\"sql\":"
    "\"SELECT * FROM events WHERE key & 0xFFFFFFFFFFFFFF00 = 0\"}";
static const char* SUB_SQL_WIDE =
    "{\"op\":\"subscribe\",\"sql\":"
    "\"SELECT * FROM events WHERE key & 0xFFFFFFFFFF000000 = 0\"}";
static const char* JOIN_ROOM =
    "{\"op\":\"join\",\"room\":\"r\"}";

static void* client_main(void* arg){
    WC* c = arg;
    c->fd = ws_connect_upgrade(g_port_http);
    if (c->fd < 0){ fprintf(stderr, "client %d: upgrade failed\n", c->id); return NULL; }
    if (ws_send_text(c->fd, strcmp(g_mode, "rooms") ? (g_wide ? SUB_SQL_WIDE : SUB_SQL) : JOIN_ROOM)){
        fprintf(stderr, "client %d: send failed\n", c->id); return NULL;
    }
    u8 buf[65536];
    u8 op;
    /* wait for the subscribe/join ack */
    for (int spin = 0; spin < 40000; spin++){
        int n = ws_read_frame(c->fd, buf, sizeof buf - 1, &op);
        if (n > 0){
            buf[n] = 0;
            if (strstr((char*)buf, "\"ok\":1")){ c->ready = 1; break; }
            if (strstr((char*)buf, "\"err\"")){
                fprintf(stderr, "client %d: refused: %s\n", c->id, (char*)buf);
                return NULL;
            }
        } else if (n < 0 && !g_stop){
            if (errno == EAGAIN){ usleep(300); continue; }
            return NULL;
        }
    }
    if (!c->ready){ fprintf(stderr, "client %d: no ack\n", c->id); return NULL; }

    if (strcmp(g_mode, "rooms") == 0 && c->id == 0){
        /* publisher */
        char msg[128];
        u64 seq = 0;
        while (!g_stop){
            snprintf(msg, sizeof msg,
                     "{\"op\":\"publish\",\"room\":\"r\",\"data\":\"m%llu\"}",
                     (unsigned long long)seq++);
            if (ws_send_text(c->fd, msg)) break;
            atomic_fetch_add_explicit(&c->sends, 1, memory_order_relaxed);
            usleep(200);   /* server pumps on the main loop; don't flood */
        }
        return NULL;
    }
    /* subscriber read loop */
    while (!g_stop){
        int n = ws_read_frame(c->fd, buf, sizeof buf - 1, &op);
        if (n > 0){
            buf[n] = 0;
            if (strstr((char*)buf, "\"delta\"")){
                u64 rows = 0;
                for (const char* p = (char*)buf; (p = strstr(p, "\"k\":")); p += 4) rows++;
                atomic_store_explicit(&c->last_delta_us, wall_us(), memory_order_seq_cst);
                atomic_fetch_add_explicit(&c->rows, rows, memory_order_seq_cst);
                u64 s = atomic_load_explicit(&c->dseq, memory_order_seq_cst) + 1;
                atomic_store_explicit(&c->dring[s & 4095], wall_us(), memory_order_seq_cst);
                atomic_store_explicit(&c->dseq, s, memory_order_seq_cst);
                atomic_fetch_add_explicit(&c->rawframes, 1, memory_order_seq_cst);
            } else if (strstr((char*)buf, "\"room\":")){
                atomic_store_explicit(&c->last_delta_us, wall_us(), memory_order_seq_cst);
                atomic_fetch_add_explicit(&c->frames, 1, memory_order_seq_cst);
            }
        } else if (n < 0){
            if (errno == EAGAIN) continue;
            break;
        }
    }
    return NULL;
}

/* ---------------- main ---------------- */
int main(int argc, char** argv){
    if (argc < 4){ fprintf(stderr,
        "usage: bench_realtime <dir> <port> lat|fanout|rooms [--secs N] "
        "[--clients N] [--commits N]\n"); return 1; }
    g_dir = argv[1];
    g_port_http = (u16)strtoul(argv[2], 0, 10);
    g_mode = argv[3];
    for (int i = 4; i < argc; i++){
        if (!strcmp(argv[i], "--secs") && i+1 < argc) g_secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--clients") && i+1 < argc) g_clients = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--commits") && i+1 < argc) g_commits = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--wide")) g_wide = 1;
        else if (!strcmp(argv[i], "--every") && i+1 < argc) g_every = atoi(argv[++i]);
    }
    int rooms = !strcmp(g_mode, "rooms");
    int fanout = !strcmp(g_mode, "fanout");
    if (fanout && g_clients < 1) die("clients");
    if (rooms && g_clients < 2) g_clients = 2;

    /* stack: single node, one group, alectod's configuration */
    {
        AEnv* e = a_env_real_new(g_dir, 0, g_port_http - 101);
        if (!e) die("env real new");
        g_env = e;
        int sz = 1 << 20;
        setsockopt(e->udp_fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
        AClusterCfg cc; memset(&cc, 0, sizeof cc);
        cc.self_id = 0; cc.n_nodes = 1; cc.n_groups = 1;
        cc.election_us = 150000; cc.heartbeat_us = 40000;
        cc.snap_threshold = 1u << 20;    /* throughput bench: don't snapshot-storm */
        cc.db.pool_pages = 8192; cc.db.retain_versions = 256;
        cc.db.ckpt_wal_bytes = 64ull << 20;
        g_node = a_node_open(e, g_dir, &cc);
        if (!g_node) die("node open");
        g_cat = a_catalog_open(g_node);
        if (!g_cat) die("catalog open");
    }
    /* leader (single voter) */
    {
        u64 end = wall_us() + 30000000ull;
        u64 last_dbg = 0;
        while (wall_us() < end){
            pump_pass();
            if (a_node_is_leader_of(g_node, 0)) break;
            if (getenv("RTDBG") && wall_us() - last_dbg > 2000000ull){
                last_dbg = wall_us();
                u64 retx, sent, acked; a_node_stats(g_node, &retx, &sent, &acked);
                fprintf(stderr, "[dbg] vnow=%llu term=%llu commit=%llu applied=%llu "
                    "leader_hint=%u poisoned=%d retx=%llu sent=%llu acked=%llu\n",
                    (unsigned long long)g_vnow,
                    (unsigned long long)a_node_group_term(g_node, 0),
                    (unsigned long long)a_node_group_commit(g_node, 0),
                    (unsigned long long)a_node_group_applied(g_node, 0),
                    a_node_leader_hint(g_node, 0),
                    a_node_poisoned(g_node),
                    (unsigned long long)retx, (unsigned long long)sent,
                    (unsigned long long)acked);
            }
            usleep(200);
        }
        if (!a_node_is_leader_of(g_node, 0)) die("no leader elected");
    }
    /* events table */
    {
        ATableDef d; memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "events");
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
        u64 tid = 0;
        int crc = a_catalog_create_table(g_cat, &d, &tid);
        if (getenv("RTDBG")) fprintf(stderr, "[dbg] create rc=%d tid=%llu\n", crc, (unsigned long long)tid);
        u64 end = wall_us() + 20000000ull; u32 pass = 0;
        while (wall_us() < end){
            pump_pass();
            ATableDef chk;
            int lrc = a_catalog_lookup(g_cat, "events", &chk);
            if (lrc == A_OK){ g_band = a_sql_band(chk.id); break; }
            if (getenv("RTDBG") && (++pass & 1023) == 0)
                fprintf(stderr, "[dbg] tbl poll pass=%u commit=%llu applied=%llu lrc=%d\n",
                    pass, (unsigned long long)a_node_group_commit(g_node,0),
                    (unsigned long long)a_node_group_applied(g_node,0), lrc);
            if ((++pass & 127) == 0) (void)a_catalog_create_table(g_cat, &d, &tid);
            usleep(500);
        }
        fprintf(stderr, "[dbg] tbl loop exit: pass=%u g_band=0x%016llx\n",
                pass, (unsigned long long)g_band);
        if (!g_band) die("events table not committed");
    }
    /* sync shape + cdc + view + observer + servers */
    {
        ASyncShape sh; memset(&sh, 0, sizeof sh);
        sh.table_id = 1;
        sh.key_mask = g_wide ? 0xFFFFFFFFFF000000ull : 0xFFFFFFFFFFFFFF00ull;
        sh.key_match = 0;
        sh.branch_id = 0;
        snprintf(sh.name, sizeof sh.name, "bench_sub");
        u64 sid = 0;
        (void)a_sync_shape_register(g_cat, &sh, &sid);
        u64 end = wall_us() + 20000000ull; u32 pass = 0;
        while (wall_us() < end){
            pump_pass();
            if (a_sync_shape_lookup(g_cat, 1, &sh) == A_OK) break;
            if ((++pass & 127) == 0) (void)a_sync_shape_register(g_cat, &sh, &sid);
            usleep(500);
        }
        if (a_sync_shape_lookup(g_cat, 1, &sh) != A_OK) die("shape not committed");
    }
    g_cdc = a_cdc_open(g_node, g_cat);
    if (!g_cdc) die("cdc open");
    {
        AViewDef vd; memset(&vd, 0, sizeof vd);
        vd.view_id = 1;
        snprintf(vd.name, sizeof vd.name, "bench_view");
        vd.source_table_id = 1;
        vd.n_ops = 0;
        u64 cu = 0;
        if (a_cdc_register_view(g_cdc, &vd, &cu) != A_OK) die("view register");
    }
    a_node_set_observer(g_node, NULL, obs_fn);
    g_http = a_http_serve(g_node, g_cat, g_env, g_port_http, 16);
    if (!g_http) die("http serve");
    g_wss = a_realtime_attach(g_http, g_cdc, g_node);
    if (!g_wss) die("ws attach");

    /* clients */
    int ncli = fanout ? g_clients : (rooms ? g_clients : 1);
    WC* wcs = calloc((size_t)ncli, sizeof(WC));
    for (int i = 0; i < ncli; i++){ wcs[i].id = i; wcs[i].fd = -1;
        if (pthread_create(&wcs[i].th, NULL, client_main, &wcs[i])) die("pthread"); }
    {
        u64 end = wall_us() + 15000000ull;
        while (wall_us() < end){
            pump_pass();
            int rdy = 0;
            for (int i = 0; i < ncli; i++) rdy += wcs[i].ready;
            if (rdy == ncli) break;
            usleep(500);
        }
        for (int i = 0; i < ncli; i++) if (!wcs[i].ready) die("client not ready");
    }
    usleep(20000);
    for (int i = 0; i < 50; i++) pump_pass();   /* drain ack residue */

    /* ---- phases ---- */
    if (!fanout && !rooms){
        /* lat: sequential single-op durable commits */
        u64* lat = malloc((size_t)g_commits * sizeof(u64));
        u64* acklat = malloc((size_t)g_commits * sizeof(u64));
        u64 base_rows = 0;   /* unused now; seq-ring replaces counter alignment */
        for (int i = 0; i < g_commits; i++){
            u64 t0 = wall_us();
            u64 acked_before = g_acked;
            u64 seq_before = atomic_load(&wcs[0].dseq);
            submit_put((u64)i + 1, g_band | (u64)(i & 0xFF), (u64)i * 2654435761ull);
            for (;;){ pump_pass();
                if (g_acked > acked_before) break;
                if (wall_us() - t0 > 100000000ull) die("ack timeout"); }
            u64 t_ack = atomic_load(&ack_us_ring[(u64)i + 1]);
            acklat[i] = t_ack - t0;
            for (int j = 0; j < 3; j++) pump_pass();  /* apply settles */
            obs_flush();   /* sequential stream: no next entry to flush it */
            u64 want_seq = seq_before + 1;
            for (;;){ pump_pass();
                u64 s = atomic_load(&wcs[0].dseq);
                if (s >= want_seq){
                    u64 t1 = atomic_load(&wcs[0].dring[s & 4095]);
                    lat[i] = t1 - t0;
                    break;
                }
                if (wall_us() - t0 > 100000000ull) die("lat timeout"); }
            if ((i & 31) == 0){ usleep(100); }
        }
        int cmp64(const void* a, const void* b);
        /* sort for percentiles */
        int qcmp(const void* a, const void* b){
            u64 x = *(const u64*)a, y = *(const u64*)b; return x < y ? -1 : x > y;
        }
        qsort(lat, (size_t)g_commits, sizeof(u64), qcmp);
        qsort(acklat, (size_t)g_commits, sizeof(u64), qcmp);
        printf("lat mode: %d sequential single-op durable commits, 1 subscriber\n",
               g_commits);
        printf("  submit->ack (raft commit+durable): p50=%llu us p99=%llu us max=%llu us\n",
            (unsigned long long)acklat[g_commits/2],
            (unsigned long long)acklat[(g_commits*99)/100],
            (unsigned long long)acklat[g_commits-1]);
        printf("  frames seen: %llu delta frames for %d commits (%.2f frames/commit)\n",
            (unsigned long long)atomic_load(&wcs[0].dseq), g_commits,
            (double)atomic_load(&wcs[0].dseq)/g_commits);
        printf("  e2e submit->delta at client: p50=%llu us p99=%llu us max=%llu us\n",
            (unsigned long long)lat[g_commits/2],
            (unsigned long long)lat[(g_commits*99)/100],
            (unsigned long long)lat[g_commits-1]);
    } else if (fanout){
        double t0 = wall_sec(), dl = t0 + g_secs;
        u64 ops_sub = 0, req = 1, key_seq = 0;
        ARng rng = a_rng_seed(0xBEEF, 3);
        u64 acked_before = g_acked;
        u64 inflight = 0, pass_tick = 0;
        while (wall_sec() < dl){
            pump_pass();
            if (g_every && (++pass_tick % (u64)g_every) != 0) { usleep(50); continue; }
            if (inflight < 64){
                for (u32 j = 0; j < 32; j++){
                    u64 k = g_wide ? (key_seq++ & 0xFFFFFFull)   /* distinct keys */
                                   : (a_rng_below32(&rng, 256));  /* hot 256 */
                    submit_put(req++, g_band | k, a_rng_next(&rng));
                    ops_sub++; inflight++;
                }
            }
            u64 a = g_acked;
            if (a > acked_before){ inflight -= (a - acked_before); acked_before = a; }
            usleep(100);
        }
        obs_flush();   /* drain the tail batch */
        double dt = wall_sec() - t0;
        u64 total_rows = 0;
        for (int i = 0; i < ncli; i++)
            total_rows += atomic_load(&wcs[i].rows);
        printf("fanout mode: %d subscribers, %.2fs, 32-op durable batches\n",
               ncli, dt);
        printf("  commits acked: %llu ops (%.0f ops/s committed)\n",
            (unsigned long long)(g_acked), (g_acked)/dt);
        printf("  delta rows delivered: %llu total (%.0f rows/s aggregate, %.0f rows/s per subscriber)\n",
            (unsigned long long)total_rows, total_rows/dt, total_rows/dt/ncli);
        {   u64 tf = 0; for (int i = 0; i < ncli; i++)
                tf += atomic_load(&wcs[i].rawframes);
            printf("  delta frames: %llu (%.0f frames/s per subscriber, %.1f rows/frame avg)\n",
                (unsigned long long)tf, (double)tf/dt/ncli,
                tf ? (double)total_rows/(double)tf : 0.0); }
        printf("  fanout multiplier: %.1fx (delivered/committed)\n",
            g_acked ? (double)total_rows/(double)g_acked : 0.0);
    } else {
        /* rooms broadcast */
        double t0 = wall_sec(), dl = t0 + g_secs;
        while (wall_sec() < dl){
            pump_pass();
            usleep(100);
        }
        double dt = wall_sec() - t0;
        u64 sent = atomic_load(&wcs[0].sends);
        u64 got = 0;
        for (int i = 1; i < ncli; i++) got += atomic_load(&wcs[i].frames);
        printf("rooms mode: %d members (1 publisher), %.2fs\n", ncli, dt);
        printf("  publishes sent:      %llu (%.0f/s)\n",
            (unsigned long long)sent, sent/dt);
        printf("  broadcasts delivered: %llu (%.0f/s aggregate over %d receivers, %.0f/s each)\n",
            (unsigned long long)got, got/dt, ncli-1,
            (ncli > 1) ? got/dt/(ncli-1) : 0.0);
    }

    g_stop = 1;
    for (int i = 0; i < ncli; i++) pthread_join(wcs[i].th, NULL);
    printf("done.\n");
    return 0;
}

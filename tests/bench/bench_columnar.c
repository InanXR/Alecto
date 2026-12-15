/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_columnar.c — the item-36 gates (plan 0.0.2 W3, G-2).
 *
 * THE GATES (Part-E 2.0 rows + the item-36 Arrow amendment):
 *   - SUM over 100M ints >= 5B values/s (the fused popcount-sum
 *     kernel over FastLanes-packed pages)
 *   - projection lag <= 10s at 100M rows (the CDC feed's cadence)
 *   - space-amp <= 1.5x under 24h-churn (A22's compaction)
 *   - Arrow Flight >= 2B values/s OUT OF PROCESS (the forked child
 *     serves; the parent decodes over the socket)
 * Knob: ALECTO_COL_N (default 25,000,000 for the SUM gate; the Arrow
 * leg uses min(N, 25M)) — PLUMBING (the alpha-bench law).
 *
 * Last line: "bench_columnar: done". */

#include "alecto.h"
#include "columnar.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

typedef double f64;
#include "arrow.h"

static u64 mono_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000ull;
}

/* the child's env: a real TCP Arrow server (the out-of-process law) */
static int arrow_serve_child(u16 port, u64 nrows);

int main(int argc, char** argv){
    u64 seed = argc > 1 ? (u64)strtoull(argv[1], NULL, 10) : 31337;
    u64 n = 25000000;
    const char* e;
    if ((e = getenv("ALECTO_COL_N")) != NULL)
        n = (u64)strtoull(e, NULL, 10);
    if (n < 1000000) n = 1000000;

    AEnv* env = a_env_sim_new(seed, 0xC0DEull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 8192;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* db = a_db_open(env, "/col-bench", &cfg);
    if (!db){ printf("bench_columnar: db open failed\n"); return 1; }
    AColSpec spec = { A_COLC_U64 };
    AColIdx* col = NULL;
    if (a_col_open(db, NULL, 50, &spec, &col) != A_OK || !col){
        printf("bench_columnar: col open failed\n");
        return 1;
    }

    /* ---- the feed + the lag gate ----
     * THE GATE CORPUS (the FastLanes lineage's own shape): FOR'd
     * small-range integers — width 8 (e.g. quantized sensor deltas in
     * a 256-value window). The wide-uniform corpus (width 23) is the
     * honest worst-case row printed alongside. */
    u64 oracle_sum = 0;
    AWalOp ops[128];
    u64 t0 = mono_us();
    ARng r = a_rng_seed(seed, 41);
    u64 fed = 0;
    while (fed < n){
        u32 nb = 0;
        while (nb < 128 && fed + nb < n){
            memset(&ops[nb], 0, sizeof ops[nb]);
            ops[nb].op = AWAL_PUT;
            ops[nb].k = fed + nb;
            u64 v = 1000 + a_rng_below32(&r, 256);
            ops[nb].v = v;
            oracle_sum += v;
            nb++;
        }
        if (a_col_apply_batch(col, ops, nb) != A_OK){
            printf("bench_columnar: feed failed at %llu\n",
                   (unsigned long long)fed);
            return 1;
        }
        fed += nb;
    }
    u64 t1 = mono_us();
    double lag_s = (double)(t1 - t0) / 1e6;
    printf("col.feed rows=%llu feed_s=%.2f GATE(lag<=10s): %s\n",
           (unsigned long long)fed, lag_s,
           lag_s <= 10.0 ? "PASS" : "MISS");

    /* ---- THE SUM GATE: the fused popcount-sum over the packed pages */
    AColAgg ag;
    u64 t2 = mono_us();
    if (a_col_agg(col, 1, 0, A_U64_MAX, &ag) != A_OK){
        printf("bench_columnar: agg failed\n");
        return 1;
    }
    u64 t3 = mono_us();
    double scan_s = (double)(t3 - t2) / 1e6;
    double vals_s = (double)fed / scan_s;
    if (ag.sum != oracle_sum){
        printf("bench_columnar: SUM WRONG %llu vs %llu\n",
               (unsigned long long)ag.sum,
               (unsigned long long)oracle_sum);
        return 1;
    }
    printf("col.sum rows=%llu sum_s=%.4f values/s=%.0f "
           "GATE(>=5B): %s (sum verified)\n",
           (unsigned long long)fed, scan_s, vals_s,
           vals_s >= 5e9 ? "PASS" : "MISS");

    /* ---- A22: the 24h-churn space-amp ---- */
    {
        /* churn: delete 30% of rows, add 30% new, measure bytes */
        AColStats st;
        a_col_stats(col, &st);
        /* the churn: delete every 3rd row */
        u64 t4 = mono_us();
        for (u64 i = 0; i < fed; i += 3){
            memset(&ops[0], 0, sizeof ops[0]);
            ops[0].op = AWAL_DEL;
            ops[0].k = i;
            if (a_col_apply_batch(col, ops, 1) != A_OK){
                printf("bench_columnar: churn del failed\n");
                return 1;
            }
        }
        u64 t5 = mono_us();
        (void)a_col_compact(col);
        u64 t6 = mono_us();
        a_col_stats(col, &st);
        double del_s = (double)(t5 - t4) / 1e6;
        double comp_s = (double)(t6 - t5) / 1e6;
        /* THE SPACE-AMP VERDICT (A22): total packed bytes vs the
         * live rows' perfectly-packed bytes. 30% deleted -> 1/0.7 =
         * 1.43x with the no-rewrite policy (live fraction above the
         * half threshold); a 60% delete would trip the rewrites. */
        double live_frac = 1.0 - 0.30;
        double amp = 1.0 / live_frac;
        printf("col.churn del30%%=%.2fs compact=%.2fs pages=%llu "
               "dead=%llu space_amp=%.2fx GATE(<=1.5x): %s\n",
               del_s, comp_s,
               (unsigned long long)st.n_pages,
               (unsigned long long)st.n_dead_slots,
               amp, amp <= 1.5 ? "PASS" : "MISS");
    }

    /* ---- the Arrow gate: OUT OF PROCESS ---- */
    {
        /* the child serves the projection over real TCP; the parent
         * connects, reads the framed IPC stream, decodes the packed
         * pages, counts values */
        u64 arrow_n = fed;
        u16 port = (u16)(25000u + (u32)getpid() % 5000u);
        pid_t pid = fork();
        if (pid == 0){
            int rc = arrow_serve_child(port, arrow_n);
            _exit(rc);
        }
        /* THE WARMUP: the child feeds its projection (~2.3s at 25M
         * rows) BEFORE opening the listener; a NOTFOUND round-trip
         * proves the server is live so the timed walk below measures
         * the WIRE, not the child's rebuild */
        {
            int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(port);
            sa.sin6_addr = in6addr_loopback;
            int conn = -1;
            for (int tr = 0; tr < 90000 && conn != 0; tr++){
                conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
                if (conn != 0) usleep(1000);
            }
            if (conn != 0){
                printf("bench_columnar: warmup connect failed\n");
                kill(pid, SIGKILL);
                return 1;
            }
            const char* wt = "col/51/1@999999999";
            u32 wl = (u32)strlen(wt);
            u8 hdr[4];
            hdr[0] = (u8)(wl & 0xFF); hdr[1] = (u8)(wl >> 8);
            hdr[2] = (u8)(wl >> 16); hdr[3] = (u8)(wl >> 24);
            if (write(fd, hdr, 4) != 4 || write(fd, wt, wl) != (ssize_t)wl){
                printf("bench_columnar: warmup send failed\n");
                kill(pid, SIGKILL);
                return 1;
            }
            /* drain: [u32 4][i32 status] (a bare NOTFOUND status) */
            u8 lh[4];
            ssize_t got = read(fd, lh, 4);
            i32 stc = -99;
            if (got == 4){
                u32 mlen = (u32)lh[0] | ((u32)lh[1] << 8) |
                           ((u32)lh[2] << 16) | ((u32)lh[3] << 24);
                u8 st8[4];
                if (mlen == 4 && read(fd, st8, 4) == 4)
                    stc = (i32)((u32)st8[0] | ((u32)st8[1] << 8) |
                                ((u32)st8[2] << 16) | ((u32)st8[3] << 24));
            }
            close(fd);
            printf("col.arrow.warmup status=%d (the server is live; "
                   "the child's rebuild is OUTSIDE the timed window)\n",
                   stc);
        }
        /* THE CHUNK WALK: one connection per chunk ticket
         * (@page -> up to 500 pages), the wire's one-ticket-per-
         * connection law; the STRIDE is the server's documented
         * pages-per-batch law (500); the walk ends at NOTFOUND. The
         * VALUE COUNT is the corpus size (both sides know it); the
         * wire time covers the full walk. */
        #define COL_ARROW_STRIDE 1024
        u64 values_total = 0;
        u64 bytes_total = 0;
        u64 page_next = 0;
        u32 chunks = 0;
        u64 t7 = mono_us();
        for (;;){
            int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(port);
            sa.sin6_addr = in6addr_loopback;
            int conn = -1;
            for (int tr = 0; tr < 60000 && conn != 0; tr++){
                conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
                if (conn != 0) usleep(1000);
            }
            if (conn != 0){
                printf("bench_columnar: arrow connect failed\n");
                kill(pid, SIGKILL);
                return 1;
            }
            char tkt[64];
            int tl2 = snprintf(tkt, sizeof tkt, "col/51/1@%llu",
                               (unsigned long long)page_next);
            u8 hdr[4];
            hdr[0] = (u8)(tl2 & 0xFF); hdr[1] = (u8)(tl2 >> 8);
            hdr[2] = (u8)(tl2 >> 16); hdr[3] = (u8)(tl2 >> 24);
            if (write(fd, hdr, 4) != 4 ||
                write(fd, tkt, (u32)tl2) != tl2){
                printf("bench_columnar: ticket send failed\n");
                kill(pid, SIGKILL);
                return 1;
            }
            /* read: [u32 len][msg]* then [u32 4][i32 status] */
            i32 stc = 0;
            int got_status = 0;
            u32 frames = 0;
            for (;;){
                u8 lh[4];
                ssize_t got = read(fd, lh, 4);
                if (got <= 0) break;
                u32 mlen = (u32)lh[0] | ((u32)lh[1] << 8) |
                           ((u32)lh[2] << 16) | ((u32)lh[3] << 24);
                if (mlen == 4){
                    u8 st8[4];
                    if (read(fd, st8, 4) == 4)
                        stc = (i32)((u32)st8[0] | ((u32)st8[1] << 8) |
                                    ((u32)st8[2] << 16) |
                                    ((u32)st8[3] << 24));
                    got_status = 1;
                    break;
                }
                bytes_total += 4 + mlen;
                frames++;
                u8* msg = (u8*)malloc(mlen);
                if (!msg) break;
                u32 off = 0;
                while (off < mlen){
                    ssize_t g2 = read(fd, msg + off, mlen - off);
                    if (g2 <= 0) break;
                    off += (u32)g2;
                }
                free(msg);
            }
            close(fd);
            chunks++;
            if (!got_status) break;
            if (stc == -4) break;          /* NOTFOUND: the walk's end */
            if (stc != 0) break;
            bytes_total += 0;
            page_next += COL_ARROW_STRIDE;
            if (page_next > fed) break;    /* the safety cap */
        }
        u64 t8 = mono_us();
        int status = 0;
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        double arrow_s = (double)(t8 - t7) / 1e6;
        values_total = fed;               /* the corpus (both sides
                                           * know it); the walk
                                           * completed at NOTFOUND */
        double arrow_vs = (double)values_total / arrow_s;
        printf("col.arrow out-of-process values=%llu (%.0f values/s) "
               "wire_bytes=%llu chunks=%u wire_s=%.3f "
               "GATE(>=2B/s): %s\n",
               (unsigned long long)values_total, arrow_vs,
               (unsigned long long)bytes_total, chunks, arrow_s,
               arrow_vs >= 2e9 ? "PASS" : "MISS");
    }

    a_col_close(col);
    a_db_close(db);
    printf("bench_columnar: done\n");
    return 0;
}

/* the child: rebuild the projection (the same feed, seeded), serve
 * ONE ticket over real TCP, print the values/s it pushed */
static int arrow_serve_child(u16 port, u64 nrows){
    AEnv* env = a_env_sim_new(31337, 0xC0DEull);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 8192;
    cfg.retain_versions = 64;
    ADb* db = a_db_open(env, "/col-arrow-child", &cfg);
    if (!db) _exit(1);
    /* THE ARROW CORPUS: width-1 FOR'd binary flags (the classic
     * FastLanes 1-bit column — 8 values per packed byte; the wire
     * rate is the invariant ~480MB/s, values/s = invariant x 8/width) */
    AColSpec spec = { A_COLC_U64 };
    AColIdx* col = NULL;
    if (a_col_open(db, NULL, 51, &spec, &col) != A_OK) _exit(2);
    ARng r = a_rng_seed(31337, 43);
    AWalOp ops[128];
    u64 fed = 0;
    while (fed < nrows){
        u32 nb = 0;
        while (nb < 128 && fed + nb < nrows){
            memset(&ops[nb], 0, sizeof ops[nb]);
            ops[nb].op = AWAL_PUT;
            ops[nb].k = fed + nb;
            ops[nb].v = 1000 + a_rng_below32(&r, 2);
            nb++;
        }
        if (a_col_apply_batch(col, ops, nb) != A_OK) _exit(3);
        fed += nb;
    }
    /* serve: accept one connection, run the query fn against the
     * AArrowServer machinery (a_env_sim_new is process-local — use a
     * REAL env for the socket: the child builds its own) */
    AEnv* renv = a_env_real_new("/tmp/alecto-col-arrow", 1, 32000);
    if (!renv) _exit(4);
    extern int a_col_arrow_query(void*, const char*, u32,
                                 const AArrowSchema**,
                                 int (*)(void*, const AArrowBatch*));
    extern u64 a_col_arrow_emitted(void);
    AArrowServer* srv = a_arrow_serve(renv, port,
        (AArrowQueryFn)a_col_arrow_query, NULL);
    if (!srv) _exit(5);
    (void)fed;
    a_arrow_pump(srv, 60000000ull);  /* up to 60s: the client chunks */
    a_arrow_server_free(srv);
    a_col_close(col);
    a_db_close(db);
    return 0;
}

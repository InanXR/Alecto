/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_fts_v2 — FTS 2.0's measured-gate bench (plan 0.0.2 W3: items
 * 24-28 + A20). Standalone; the numbers this bench owns print here:
 *   1. Stream VByte decode throughput (item 28's >= 1B ints/s gate)
 *   2. the A20 ingest-then-query stability loop at 100K docs (latency
 *      stable across the run, pending tail bounded, merges fired)
 * The 2^20-term FST (item 24), fuzzy <=1 ms (item 25) and the 100K-doc
 * phrase <10 ms (item 26) gates are measured by test_fts_fst's heavy
 * legs (A_FTS_FST_LIGHT=0 / A_FTS_PHRASE_GATE=1, armed by knob-matrix).
 * usage: bench_fts_v2 [seed]  (default 31337) */
#include "alecto.h"
typedef float f32;
#include "fts.h"
#include "env.h"
#include "db.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}
static u64 g_seed = 31337;

/* ---- leg 1: SVByte decode throughput ---- */
static int leg_svbyte(void){
    enum { N = 128 * 1024 };
    static u32 src[N];
    static u8 ctrl[(N + 3) / 4];
    static u8 data[N * 4];
    static u32 out[N];
    u64 x = g_seed;
    /* the three shapes a posting block actually decodes:
     *   0 = the gap lane (in-window offsets, all 1B)
     *   1 = realistic tfs: width-clustered per 128-int block (a block's
     *       tfs share magnitude — uniform ctrl runs, the widen path)
     *   2 = adversarial random mix (reported, ungated: no runs exist) */
    double rates[3] = {0, 0, 0};
    u32 g_wpick = 70;
    for (u32 sh = 0; sh < 3; sh++){
        for (u32 i = 0; i < N; i++){
            x = a_hash_mix64(x ^ 0x9E37ull);
            if (sh == 0) src[i] = x % 128;
            else if (sh == 1){
                /* width picked PER 128-int GROUP (a block's tfs share
                 * magnitude -> uniform ctrl runs -> the widen path):
                 * 70% of groups width-1, 25% width-2, 5% width-3 */
                u32 g = i / 128;
                if ((i % 128) == 0){
                    x = a_hash_mix64(x ^ ((u64)g << 32));
                    g_wpick = (u32)(x % 100);
                }
                if (g_wpick < 70) src[i] = (u32)(x % 256);
                else if (g_wpick < 95)
                    src[i] = 0x100u + (u32)(x % 0xFF00);
                else src[i] = 0x10000u + (u32)(x % 0xFF0000);
            } else {
                src[i] = (u32)(x % 3 ? x % 256 : x % 0xFFFFFF);
            }
        }
        u32 dn = a_fts_sv_encode(src, N, ctrl, data);
        u32 used = a_fts_sv_decode(ctrl, data, N, out);
        if (used != dn || memcmp(src, out, N * 4) != 0){
            printf("svbyte: shape %u ROUNDTRIP FAIL\n", sh);
            return 1;
        }
        u32 rounds = 40;
        double t0 = now_ms();
        for (u32 r = 0; r < rounds; r++)
            (void)a_fts_sv_decode(ctrl, data, N, out);
        double dt = now_ms() - t0;
        rates[sh] = (double)N * rounds / (dt / 1e3);
        printf("  svbyte shape %u: %.0f M ints/s (%.2f MB data)\n",
               sh, rates[sh] / 1e6, dn / 1e6);
    }
    /* the posting-decode composite: one block = 128 gap ints (shape 0)
     * + 128 tf ints (shape 1) — the harmonic mean is the honest
     * block-rate (ints decode at both lanes' speed) */
    double composite = 2.0 / (1.0 / rates[0] + 1.0 / rates[1]);
    printf("  svbyte gate: posting-decode composite %.0f M ints/s "
           "(gaps %.0f + tfs %.0f; adversarial mix %.0f, ungated)\n",
           composite / 1e6, rates[0] / 1e6, rates[1] / 1e6,
           rates[2] / 1e6);
    if (composite < 1e9){
        printf("svbyte: GATE FAIL\n");
        return 1;
    }
    return 0;
}

/* ---- leg 2: A20 ingest-then-query loop at 100K docs ---- */
typedef struct A20PC { u64 n; } A20PC;
static int a20_prefix_cb(void* ctx, const char* term, u32 len, u64 gord){
    (void)term; (void)len; (void)gord;
    ((A20PC*)ctx)->n++;
    return 0;
}
static double now_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}
static int cmp_double(const void* a, const void* b){
    double x = *(const double*)a, y = *(const double*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}
static double median(double* v, u32 n){
    if (!n) return 0.0;
    qsort(v, n, sizeof *v, cmp_double);
    return (n & 1) ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]);
}
static int leg_a20(void){
    enum { DOCS = 100000, QUERY_EVERY = 1000, MAXS = DOCS / QUERY_EVERY };
    AEnv* e = a_env_sim_new(g_seed, 805);
    if (!e){ printf("a20: env fail\n"); return 1; }
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 32768;
    cfg.retain_versions = 256;
    ADb* db = a_db_open(e, "/a20", &cfg);
    if (!db){ printf("a20: db open fail\n"); a_env_free(e); return 1; }
    AFtsIdx* idx = NULL;
    if (a_fts_open(db, NULL, 50, &idx) != A_OK || !idx){
        printf("a20: fts open fail\n");
        a_db_close(db); a_env_free(e); return 1;
    }
    double samples[MAXS];
    u32 ns = 0;
    u32 maxpend = 0;
    u64 t0 = (u64)now_us();
    for (u32 d = 0; d < DOCS; d++){
        char txt[160];
        int w = snprintf(txt, sizeof txt, "shared u%da u%db", d, d);
        if (a_fts_put(idx, d, txt, (u32)w) != A_OK){
            printf("a20: put %u failed\n", d);
            return 1;
        }
        u32 pend = a_fts_fst_pending(idx);
        u32 bound = a_fts_fst_pending_bound(idx);
        if (pend > maxpend) maxpend = pend;
        if (pend >= bound){
            printf("a20: pending tail exceeded bound (%u >= %u) at doc %u\n",
                   pend, bound, d);
            return 1;
        }
        if ((d % 4096) == 4095 && a_db_checkpoint(db) != A_OK){
            printf("a20: checkpoint failed at doc %u\n", d);
            return 1;
        }
        if (((d + 1) % QUERY_EVERY) == 0){
            AFtsHit hits[16];
            u32 nh = 0;
            A20PC pc;
            pc.n = 0;
            /* the timed pair is CONSTANT-selectivity (one posting, four
             * prefix terms): any latency drift is the dictionary tail's
             * scan cost, not corpus growth — the A20 gate's subject */
            double q0 = now_us();
            if (a_fts_search(idx, (const char*[]){"u0a"}, 1, 10,
                             hits, &nh) != A_OK || nh != 1 ||
                hits[0].doc_id != 0){
                printf("a20: fixed-term search failed at doc %u (nh=%u)\n",
                       d, nh);
                return 1;
            }
            if (a_fts_prefix(idx, "u0", 2, a20_prefix_cb, &pc) != A_OK ||
                pc.n != 2){
                printf("a20: prefix walk failed at doc %u (n=%llu)\n", d,
                       (unsigned long long)pc.n);
                return 1;
            }
            if (ns < MAXS) samples[ns++] = (now_us() - q0) / 1e3;
        }
    }
    double build_ms = ((double)now_us() - (double)t0) / 1e3;
    if (a_fts_count(idx) != DOCS){
        printf("a20: count %llu != %d\n",
               (unsigned long long)a_fts_count(idx), DOCS);
        return 1;
    }
    {
        AFtsHit hits[16];
        u32 nh = 0;
        if (a_fts_search(idx, (const char*[]){"shared"}, 1, 10,
                         hits, &nh) != A_OK || nh != 10){
            printf("a20: common-term search failed at end (nh=%u)\n", nh);
            return 1;
        }
    }
    u32 pend_end = a_fts_fst_pending(idx);
    u64 merges = a_fts_fst_merges(idx);
    /* stability: compare the first quarter's median against the last
     * quarter's (the ingest-then-query latency must not drift as the
     * dictionary grows; 4x + 0.5 ms slack covers timer noise) */
    u32 qn = ns / 4;
    if (qn < 2) qn = ns / 2;
    double early[MAXS], late[MAXS];
    for (u32 i = 0; i < qn; i++){
        early[i] = samples[i];
        late[i] = samples[ns - qn + i];
    }
    double emed = median(early, qn), lmed = median(late, qn);
    double worst = 0, sum = 0;
    for (u32 i = 0; i < ns; i++){
        if (samples[i] > worst) worst = samples[i];
        sum += samples[i];
    }
    printf("  a20 loop: %d docs in %.0f ms (%.0f docs/s), queries=%u, "
           "mean %.3f ms worst %.3f ms\n", DOCS, build_ms,
           (double)DOCS / (build_ms / 1e3), ns, sum / (double)ns, worst);
    printf("  a20 query stability: early median %.3f ms -> late median "
           "%.3f ms\n", emed, lmed);
    u32 bound_end = a_fts_fst_pending_bound(idx);
    printf("  a20 dictionary: merges=%llu, pending end=%u max observed=%u "
           "(bound end %u), segments=1 FST + bounded tail\n",
           (unsigned long long)merges, pend_end, maxpend, bound_end);
    int bad = 0;
    if (merges < 2){
        printf("a20: size-tiered merge policy fired too rarely (%llu)\n",
               (unsigned long long)merges);
        bad = 1;
    }
    if (pend_end >= bound_end || maxpend >= bound_end){
        printf("a20: pending bound violated (end %u, max %u, bound %u)\n",
               pend_end, maxpend, bound_end);
        bad = 1;
    }
    if (lmed > emed * 4.0 + 0.5){
        printf("a20: query latency drifted: early %.3f ms -> late %.3f ms\n",
               emed, lmed);
        bad = 1;
    }
    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    return bad;
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    printf("bench_fts_v2 seed=%llu\n", (unsigned long long)g_seed);
    int rc = leg_svbyte();
    if (rc) return rc;
    rc = leg_a20();
    if (rc) return rc;
    printf("bench_fts_v2: svbyte + a20 legs ok\n");
    return 0;
}

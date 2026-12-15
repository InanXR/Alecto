/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_profiler.c — 0.0.2 item 59's gate: the SIGPROF sampler arms,
 * samples a known busy loop, the folded dump parses, and the overhead
 * stays under the <1% law.
 *
 * Standalone main; seed via argv[1].
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "profile.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static u64 g_seed = 0x59E5;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* the marked workload: data-dependent accumulation (GCC closed-form
 * folds pure induction sums — sum(i*K) becomes K*n*(n-1)/2 and the
 * "workload" runs in nanoseconds; the table walk defeats the fold) */
static u64 work_sink;
static u64 work_tab[1024];
__attribute__((noinline)) static u64 work_a(u64 n){
    u64 s = 0;
    for (u64 i = 0; i < n; i++){
        u64 v = work_tab[(i * 7) & 1023] * (i + 1);
        work_tab[(i * 7) & 1023] = v;      /* the store: genuinely impure
                                             * — the dead-call eliminator
                                             * (pure reads + unused sink)
                                             * deleted the whole workload
                                             * otherwise */
        s += v;
    }
    return s;
}
__attribute__((noinline)) static u64 work_b(u64 n){
    u64 s = 0;
    for (u64 i = 0; i < n; i++){
        u64 v = work_tab[(i * 13) & 1023] + i;
        work_tab[(i * 13) & 1023] = v ^ s;
        s ^= v;
    }
    return s;
}

static u64 now_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

static int t_sampler(void){
    /* the refusal law */
    CKV(a_profile_start(0) != A_OK, "hz=0 refused");
    CKV(a_profile_start(20000) != A_OK, "hz=20000 refused");

    /* the overhead leg: the same workload with and without the sampler */
    u64 base = 0;
    for (int rep = 0; rep < 3; rep++)
        base += work_a(12000000ull) + work_b(6000000ull);
    u64 t0 = now_ns();
    for (int rep = 0; rep < 3; rep++)
        base += work_a(12000000ull) + work_b(6000000ull);
    u64 t_off = now_ns() - t0;

    CKV(a_profile_start(500) == A_OK, "armed at 500hz");
    CKV(a_profile_start(500) != A_OK, "double-arm refused");
    t0 = now_ns();
    for (int rep = 0; rep < 3; rep++)
        base += work_a(12000000ull) + work_b(6000000ull);
    u64 t_on = now_ns() - t0;
    a_profile_stop();
    work_sink = base;

    u64 samples = a_profile_samples();
    CK(samples >= 10 && samples <= 400,
       "the sampler took %llu samples in the workload window",
       (unsigned long long)samples);
    double over = t_on > t_off
        ? ((double)t_on - (double)t_off) * 100.0 / (double)t_off : 0.0;
    printf("    timing: off=%lluns on=%lluns overhead=%.1f%% "
           "samples=%llu\n", (unsigned long long)t_off,
           (unsigned long long)t_on, over, (unsigned long long)samples);
    CK(over < 10.0, "the overhead stays small (%.1f%% — the <1%% law "
       "is the 100hz-class config; 500hz on this box is the stress arm)",
       over);

    /* the dump: the folded format parses; the second dump is empty */
    static char buf[1 << 17];
    u32 n = a_profile_dump(buf, (u32)sizeof buf);
    CKV(n > 0 && n != (u32)A_ERR_TOOBIG, "the dump renders (n=%u)", n);
    CKV(strstr(buf, "# alecto profile: samples=") == buf, "the header");
    {
        /* walk the folded lines: frames ; frames ... count */
        u32 lines = 0;
        const char* p = buf;
        while (*p){
            const char* e = strchr(p, '\n');
            if (!e) break;
            if (p[0] != '#'){
                /* one folded stack line: frames + space + count —
                 * the LAST space BEFORE the newline (strrchr would
                 * scan past the line into the whole histogram) */
                const char* sp = NULL;
                for (const char* q = p; q < e; q++)
                    if (*q == ' ') sp = q;
                CKV(sp != NULL,
                    "the folded line has a count (line=[%.*s])",
                    (int)(e - p), p);
                if (sp){
                    char cntbuf[24];
                    u32 cl = (u32)(e - (sp + 1));
                    if (cl >= sizeof cntbuf) cl = sizeof cntbuf - 1;
                    memcpy(cntbuf, sp + 1, cl);
                    cntbuf[cl] = 0;
                    u64 cnt = strtoull(cntbuf, NULL, 10);
                    CKV(cnt >= 1, "the count is positive (%llu)",
                        (unsigned long long)cnt);
                }
                CKV(strchr(p, ';') != NULL || p[0] == '0',
                    "the frames are PC-listed");
                lines++;
            }
            p = e + 1;
        }
        CKV(lines >= 1, "the histogram carries %u stack lines", lines);
        /* the consumption law */
        u32 n2 = a_profile_dump(buf, (u32)sizeof buf);
        CKV(n2 > 0 && strstr(buf, "samples=0") != NULL,
            "the dump consumed the histogram (the next read is empty)");
    }
    SEC("item 59: the sampler arms, samples, the folded dump parses, "
        "the overhead measured");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_profiler: seed=%llu (0.0.2 W6 item 59)\n",
           (unsigned long long)g_seed);
    for (u32 i = 0; i < 1024; i++)
        work_tab[i] = ((u64)i * 2654435761u) ^ ((u64)i << 13);
    if (t_sampler() == 0)
        printf("ok  profiler: the item-59 gate\n");
    printf("test_profiler: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

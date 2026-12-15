/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* gen_vectors — clustered-cosine corpus + query + exact ground-truth generator
 * for the Alecto vector benchmark day. One profile = one media-format class:
 *   image-512 (CLIP-class), text-768, audio-1024 (CLAP/HuBERT-class), llm-1536
 * Distribution: clustered Gaussians (1024 centers + noise), L2-normalized —
 * the shape the Alecto sim tests use and closer to real embedding manifolds
 * than uniform noise. Ground truth = exact cosine top-10 by brute force.
 *
 * 0.0.2 item 29 (the fair-row discipline): after writing, the GT is
 * VERIFIED — the files are re-read, the top-10 recomputed INDEPENDENTLY
 * by both metrics (max cosine and min L2), and the three orders (file,
 * cosine, L2) must agree as SETS before the tool reports success. On
 * unit vectors L2^2 = 2 - 2*cos, so the two orders must be identical;
 * the check exists because every recall claim downstream (the engine
 * returns L2 distances) rides on it. A mismatch aborts with rc=4.
 *
 * usage: gen_vectors <dir> <dim> <N> <Q> <seed>
 * writes: <dir>/v<Dim>.f32, <dir>/q<Dim>.f32, <dir>/gt<Dim>.i64
 */
#include "alecto.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

static double now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (double)ts.tv_sec*1e3 + (double)ts.tv_nsec/1e6; }

static void normalize(f32* v, u32 dim){
    f32 s = 0; for (u32 i = 0; i < dim; i++) s += v[i]*v[i];
    s = sqrtf(s); if (s > 0) for (u32 i = 0; i < dim; i++) v[i] /= s;
}

int main(int argc, char** argv){
    if (argc != 6){ fprintf(stderr,
        "usage: gen_vectors <dir> <dim> <N> <Q> <seed>\n"); return 1; }
    const char* dir = argv[1];
    u32 dim = (u32)strtoul(argv[2], 0, 10);
    u64 N = strtoull(argv[3], 0, 10);
    u64 Q = strtoull(argv[4], 0, 10);
    u64 seed = strtoull(argv[5], 0, 10);

    u32 ctr = 1024;
    f32* centers = malloc((size_t)ctr * dim * sizeof(f32));
    ARng rc = a_rng_seed(seed, 0xC7E5);
    for (u32 i = 0; i < ctr * dim; i++)
        centers[i] = (f32)(a_rng_unit(&rc) * 2.0 - 1.0);

    char path[256];
    /* corpus */
    f32* v = malloc((size_t)dim * sizeof(f32));
    snprintf(path, sizeof path, "%s/v%u.f32", dir, dim);
    FILE* f = fopen(path, "wb");
    if (!f){ perror("corpus open"); return 2; }
    ARng rp = a_rng_seed(seed, 0xDA7A);
    for (u64 i = 0; i < N; i++){
        const f32* c = centers + (u32)(i % ctr) * dim;
        for (u32 d = 0; d < dim; d++)
            v[d] = c[d] + (f32)(a_rng_unit(&rp) * 0.7 - 0.35);
        normalize(v, dim);
        fwrite(v, sizeof(f32), dim, f);
    }
    fclose(f);

    /* queries: same manifold */
    snprintf(path, sizeof path, "%s/q%u.f32", dir, dim);
    f = fopen(path, "wb");
    ARng rq = a_rng_seed(seed, 0x9E44);
    ARng rq2 = a_rng_seed(seed, 0x51D3);
    for (u64 i = 0; i < Q; i++){
        u32 c = (u32)(a_rng_next(&rq2) % ctr);
        const f32* cc = centers + c * dim;
        for (u32 d = 0; d < dim; d++)
            v[d] = cc[d] + (f32)(a_rng_unit(&rq) * 0.7 - 0.35);
        normalize(v, dim);
        fwrite(v, sizeof(f32), dim, f);
    }
    fclose(f);
    free(centers);

    /* ground truth: exact cosine top-10 (dot on normalized) */
    double t0 = now_ms();
    snprintf(path, sizeof path, "%s/gt%u.i64", dir, dim);
    FILE* gf = fopen(path, "wb");
    snprintf(path, sizeof path, "%s/q%u.f32", dir, dim);
    FILE* qf = fopen(path, "rb");
    snprintf(path, sizeof path, "%s/v%u.f32", dir, dim);
    FILE* vf = fopen(path, "rb");
    f32* chunk = malloc((size_t)4096 * dim * sizeof(f32));
    u64* gt = malloc(10 * sizeof(u64));
    for (u64 qi = 0; qi < Q; qi++){
        f32 q[4096];
        if (fread(q, sizeof(f32), dim, qf) != dim) return 3;
        f32 best[10]; u64 bidi[10];
        for (int k = 0; k < 10; k++){ best[k] = -1e30f; bidi[k] = 0; }
        u64 base = 0;
        rewind(vf);
        for (u64 done = 0; done < N; done += 4096, base += 4096){
            u32 n = (u32)fread(chunk, sizeof(f32) * dim, 4096, vf);
            if (!n) break;
            for (u32 i = 0; i < n; i++){
                const f32* x = chunk + (size_t)i * dim;
                f32 dot = 0; for (u32 d = 0; d < dim; d++) dot += q[d]*x[d];
                if (dot > best[9]){
                    int k = 9;
                    while (k > 0 && best[k-1] < dot){
                        best[k] = best[k-1]; bidi[k] = bidi[k-1]; k--;
                    }
                    best[k] = dot; bidi[k] = base + i;
                }
            }
        }
        for (int k = 0; k < 10; k++) gt[k] = bidi[k];
        fwrite(gt, sizeof(u64), 10, gf);
    }
    fclose(gf); fclose(qf); fclose(vf);

    /* ---- 0.0.2 item 29: the GT verification pass (fair-row discipline).
     * Re-read the written files; recompute each query's top-10 by BOTH
     * cosine (max dot) and L2 (min dist) independently of the generator
     * loop above; the file's rows, the cosine rows and the L2 rows must
     * agree as SETS. On unit vectors the orders are mathematically
     * identical (L2^2 = 2 - 2*dot) — a mismatch means a convention bug
     * somewhere, and every downstream recall number would be a lie. */
    {
        char p2[256];
        snprintf(p2, sizeof p2, "%s/gt%u.i64", dir, dim);
        FILE* gfr = fopen(p2, "rb");
        snprintf(p2, sizeof p2, "%s/q%u.f32", dir, dim);
        FILE* qfr = fopen(p2, "rb");
        snprintf(p2, sizeof p2, "%s/v%u.f32", dir, dim);
        FILE* vfr = fopen(p2, "rb");
        if (!gfr || !qfr || !vfr){ fprintf(stderr, "gt verify open\n"); return 4; }
        f32* chunk2 = malloc((size_t)4096 * dim * sizeof(f32));
        if (!chunk2){ fprintf(stderr, "oom\n"); return 4; }
        u64 mism = 0;
        for (u64 qi = 0; qi < Q; qi++){
            f32 qv[4096]; u64 filerow[10];
            if (fread(qv, sizeof(f32), dim, qfr) != dim ||
                fread(filerow, 8, 10, gfr) != 10){ fprintf(stderr,"vw\n"); return 4; }
            u64 cosrow[10]; u64 l2row[10];
            f32 cosbest[10]; f32 l2best[10];
            for (int k = 0; k < 10; k++){ cosbest[k] = -2e30f; l2best[k] = 2e30f; cosrow[k] = l2row[k] = 0; }
            u64 base = 0;
            rewind(vfr);
            for (u64 done = 0; done < N; done += 4096, base += 4096){
                u32 n = (u32)fread(chunk2, sizeof(f32) * dim, 4096, vfr);
                if (!n) break;
                for (u32 i = 0; i < n; i++){
                    const f32* x = chunk2 + (size_t)i * dim;
                    f32 dot = 0, d2 = 0;
                    for (u32 d = 0; d < dim; d++){
                        f32 t = qv[d]*x[d];
                        dot += t;
                        f32 df = qv[d]-x[d];
                        d2 += df*df;
                    }
                    if (dot > cosbest[9]){
                        int k = 9;
                        while (k > 0 && cosbest[k-1] < dot){
                            cosbest[k] = cosbest[k-1]; cosrow[k] = cosrow[k-1]; k--;
                        }
                        cosbest[k] = dot; cosrow[k] = base + i;
                    }
                    if (d2 < l2best[9]){
                        int k = 9;
                        while (k > 0 && l2best[k-1] > d2){
                            l2best[k] = l2best[k-1]; l2row[k] = l2row[k-1]; k--;
                        }
                        l2best[k] = d2; l2row[k] = base + i;
                    }
                }
            }
            for (int k = 0; k < 10; k++){
                int in_cos = 0, in_l2 = 0;
                for (int j = 0; j < 10; j++){
                    if (cosrow[j] == filerow[k]) in_cos = 1;
                    if (l2row[j] == filerow[k]) in_l2 = 1;
                }
                if (!in_cos || !in_l2) mism++;
            }
        }
        free(chunk2);
        fclose(gfr); fclose(qfr); fclose(vfr);
        if (mism){
            fprintf(stderr, "gt verify: %llu rows disagree between "
                    "file/cosine/L2 top-10 — CONVENTION BREAK\n",
                    (unsigned long long)mism);
            return 4;
        }
        printf("gt verified: file == cosine == L2 top-10 over %llu queries\n",
               (unsigned long long)Q);
    }

    printf("dim=%u N=%llu Q=%llu gen+gt in %.1f s\n", dim,
           (unsigned long long)N, (unsigned long long)Q, (now_ms()-t0)/1e3);
    return 0;
}

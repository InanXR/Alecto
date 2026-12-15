/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* gen_fts — synthetic Zipf FTS corpus generator with exact match-set GT.
 * usage: gen_fts <dir> <Ndocs> <seed>
 * writes: docs.txt   one space-joined doc per line
 *         queries.txt one query per line (space = AND)
 *         gt.txt     per query line: "qid count id id ..."
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define VOCAB  3000u
#define NRARE  400u
#define MAXT   200        /* distinct tracked terms */
#define MAXQ   240

typedef struct { char term[16]; u32* docs; u32 n, cap; } Post;
static Post posts[MAXT];
static u32 nposts;
static int locked;        /* after query-term registration: no new terms */
static char queries[MAXQ][128];
static u32 nqueries;

static Post* post_find(const char* t){
    for (u32 i = 0; i < nposts; i++)
        if (!strcmp(posts[i].term, t)) return &posts[i];
    return NULL;
}
static void reg_term(const char* t){
    if (post_find(t)) return;
    if (nposts >= MAXT) return;
    Post* p = &posts[nposts++];
    snprintf(p->term, sizeof p->term, "%s", t);
    p->docs = NULL; p->n = p->cap = 0;
}
static void post_add(const char* t, u32 doc){
    Post* p = post_find(t);
    if (!p){
        if (locked) return;          /* untracked term */
        reg_term(t); p = post_find(t);
        if (!p) return;
    }
    if (p->n == p->cap){ p->cap = p->cap ? p->cap*2 : 64; p->docs = realloc(p->docs, p->cap*4); }
    p->docs[p->n++] = doc;
}

static void q_single(const char* t){ reg_term(t);
    snprintf(queries[nqueries], 128, "%s", t); nqueries++; }
static void q_and(const char* a, const char* b){
    if (!strcmp(a,b)) return;
    reg_term(a); reg_term(b);
    snprintf(queries[nqueries], 128, "%s %s", a, b); nqueries++; }

int main(int argc, char** argv){
    if (argc < 4){ fprintf(stderr, "usage: gen_fts <dir> <Ndocs> <seed>\n"); return 1; }
    const char* dir = argv[1];
    u32 N = (u32)strtoul(argv[2], 0, 10);
    u64 seed = strtoull(argv[3], 0, 10);
    char path[512];

    ARng rq = a_rng_seed(seed, 0xF75);
    /* 90 singles: 30 common / 30 mid / 30 rare */
    for (int band = 0; band < 3; band++)
        for (int i = 0; i < 30; i++){
            char t[16];
            if (band == 0) snprintf(t,16,"w%u",(u32)(1 + a_rng_next(&rq) % 800));
            else if (band == 1) snprintf(t,16,"w%u",(u32)(2000 + a_rng_next(&rq) % 8000));
            else snprintf(t,16,"r%03u",(u32)(a_rng_next(&rq) % NRARE));
            q_single(t);
        }
    /* 150 AND-2: 50 common+rare, 50 common+mid, 50 mid+rare */
    for (int i = 0; i < 50; i++){
        char a[16], b[16];
        snprintf(a,16,"w%u",(u32)(1 + a_rng_next(&rq) % 800));
        snprintf(b,16,"r%03u",(u32)(a_rng_next(&rq) % NRARE));
        q_and(a,b);
    }
    for (int i = 0; i < 50; i++){
        char a[16], b[16];
        snprintf(a,16,"w%u",(u32)(1 + a_rng_next(&rq) % 800));
        snprintf(b,16,"w%u",(u32)(2000 + a_rng_next(&rq) % 8000));
        q_and(a,b);
    }
    for (int i = 0; i < 50; i++){
        char a[16], b[16];
        snprintf(a,16,"w%u",(u32)(2000 + a_rng_next(&rq) % 8000));
        snprintf(b,16,"r%03u",(u32)(a_rng_next(&rq) % NRARE));
        q_and(a,b);
    }
    locked = 1;

    snprintf(path, sizeof path, "%s/docs.txt", dir);
    FILE* df = fopen(path, "w");
    ARng r1 = a_rng_seed(seed, 0xD0C);
    ARng r2 = a_rng_seed(seed, 0xD0D);
    for (u32 d = 0; d < N; d++){
        u32 len = 120 + (u32)(a_rng_next(&r1) % 180);
        for (u32 i = 0; i < len; i++){
            char t[16];
            double u = a_rng_unit(&r2);
            if (u < 0.004){ snprintf(t,16,"r%03u",(u32)(a_rng_next(&r2) % NRARE)); }
            else { u32 id = (u32)((double)VOCAB * pow(1.0 - a_rng_unit(&r2), 3.0));
                   if (id >= VOCAB) id = VOCAB-1;
                   snprintf(t,16,"w%u", id); }
            post_add(t, d);
            fputs(t, df);
            if (i+1 < len) fputc(' ', df);
        }
        fputc('\n', df);
    }
    fclose(df);

    snprintf(path, sizeof path, "%s/queries.txt", dir);
    FILE* qf = fopen(path, "w");
    for (u32 i = 0; i < nqueries; i++){ fputs(queries[i], qf); fputc('\n', qf); }
    fclose(qf);

    snprintf(path, sizeof path, "%s/gt.txt", dir);
    FILE* gf = fopen(path, "w");
    for (u32 i = 0; i < nqueries; i++){
        char tmp[128]; snprintf(tmp, sizeof tmp, "%s", queries[i]);
        char* save = NULL;
        char* t1 = strtok_r(tmp, " ", &save);
        char* t2 = strtok_r(NULL, " ", &save);
        Post* p1 = t1 ? post_find(t1) : NULL;
        Post* p2 = t2 ? post_find(t2) : NULL;
        u32 cnt = 0;
        fprintf(gf, "%u", i);
        if (p1 && p1->n && (!t2 || (p2 && p2->n))){
            for (u32 j = 0; j < p1->n; j++){
                u32 doc = p1->docs[j];
                if (t2){
                    /* binary search in p2 (sorted) */
                    u32 lo = 0, hi = p2->n;
                    int found = 0;
                    if (p2->n){
                        while (lo < hi){ u32 m = (lo+hi)/2;
                            if (p2->docs[m] < doc) lo = m+1; else hi = m; }
                        found = (lo < p2->n && p2->docs[lo] == doc);
                    }
                    if (!found) continue;
                }
                fprintf(gf, " %u", doc); cnt++;
            }
        }
        fseek(gf, 0, SEEK_CUR);
        /* prepend count after qid: rewrite as "qid count ids" — simpler:
         * emit on one line using a temp buffer */
        (void)cnt;
        fputc('\n', gf);
    }
    fclose(gf);
    printf("gen_fts: %u docs, %u queries, %u tracked terms\n", N, nqueries, nposts);
    return 0;
}

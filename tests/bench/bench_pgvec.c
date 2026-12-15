/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_pgvec — pgvector hnsw benchmark over the shared corpus files.
 * usage: bench_pgvec <datadir> <dim> <N> <Q> [unlogged]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <libpq-fe.h>
typedef uint64_t u64;

static double now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec*1e3 + ts.tv_nsec/1e6; }
static u64 now_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000; }

typedef struct { u64* v; size_t n, cap; } Lat;
static void lat_add(Lat* l, u64 us){
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1024; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = us;
}
static int cmp64(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b; return x < y ? -1 : x > y ? 1 : 0;
}
static u64 pct(Lat* l, double p){
    if (!l->n) return 0; qsort(l->v, l->n, 8, cmp64);
    return l->v[(size_t)(p*(l->n-1))];
}

static float* load_f32(const char* path, size_t n, size_t dim){
    FILE* f = fopen(path, "rb");
    if (!f){ perror(path); exit(2); }
    float* v = malloc(n * dim * sizeof(float));
    if (fread(v, sizeof(float) * dim, n, f) != n){ fprintf(stderr, "short read %s\n", path); exit(2); }
    fclose(f);
    return v;
}

int main(int argc, char** argv){
    if (argc < 5){ fprintf(stderr,
        "usage: bench_pgvec <datadir> <dim> <N> <Q> [unlogged]\n"); return 1; }
    const char* dd = argv[1];
    size_t dim = strtoul(argv[2], 0, 10);
    size_t N = strtoull(argv[3], 0, 10);
    size_t Q = strtoull(argv[4], 0, 10);
    int unlogged = argc > 5;
    const char* tbs = argc > 6 ? argv[6] : NULL;

    char p[512];
    snprintf(p, sizeof p, "%s/v%zu.f32", dd, dim); float* vecs = load_f32(p, N, dim);
    snprintf(p, sizeof p, "%s/q%zu.f32", dd, dim); float* qs   = load_f32(p, Q, dim);
    snprintf(p, sizeof p, "%s/gt%zu.i64", dd, dim);
    long long* gt = malloc(Q * 10 * sizeof(long long));
    { FILE* f = fopen(p, "rb"); if (!f){ perror(p); return 2; }
      if (fread(gt, 8, Q*10, f) != Q*10){ fprintf(stderr, "gt short\n"); return 2; }
      fclose(f); }

    PGconn* c = PQconnectdb("host=127.0.0.1 port=5432 dbname=benchdb user=bench password=bench");
    if (PQstatus(c) != CONNECTION_OK){ fprintf(stderr, "pg: %s\n", PQerrorMessage(c)); return 2; }
    PGresult* r;

    r = PQexec(c, "DROP TABLE IF EXISTS items;");
    PQclear(r);
    char sql[512];
    snprintf(sql, sizeof sql,
        "CREATE %sTABLE items (id bigint, payload text, emb vector(%zu))%s%s;",
        unlogged ? "UNLOGGED " : "", dim,
        tbs ? " TABLESPACE " : "", tbs ? tbs : "");
    r = PQexec(c, sql);
    if (PQresultStatus(r) != PGRES_COMMAND_OK){ fprintf(stderr, "create: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);

    /* bulk load via COPY with vector-literal text */
    double t0 = now_ms();
    r = PQexec(c, "COPY items FROM STDIN WITH (FORMAT text);");
    if (PQresultStatus(r) != PGRES_COPY_IN){ fprintf(stderr, "copy: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    char* line = malloc(dim * 16 + 256);
    size_t batch = 0;
    for (size_t i = 0; i < N; i++){
        int off = 0;
        off += sprintf(line + off, "%zu\tmedia-%04zu\t[", i, i & 0xFFF);
        const float* v = vecs + i * dim;
        for (size_t d = 0; d < dim; d++)
            off += sprintf(line + off, d ? ",%.7g" : "%.7g", v[d]);
        off += sprintf(line + off, "]\n");
        if (PQputCopyData(c, line, off) != 1){ fprintf(stderr, "copydata\n"); return 2; }
        batch++;
        if (batch >= 2000){
            if (PQputCopyEnd(c, NULL) != 1){ fprintf(stderr, "copyend\n"); return 2; }
            PQclear(PQgetResult(c));   /* COPY command result */
            r = PQexec(c, "COPY items FROM STDIN WITH (FORMAT text);");
            if (PQresultStatus(r) != PGRES_COPY_IN){ fprintf(stderr, "copy2: %s", PQerrorMessage(c)); return 2; }
            PQclear(r);
            batch = 0;
        }
    }
    if (batch){
        PQputCopyEnd(c, NULL);
        PQclear(PQgetResult(c));
    }
    double load_ms = now_ms() - t0;

    /* hnsw index + analyze */
    t0 = now_ms();
    r = PQexec(c, "SET maintenance_work_mem = '512MB'; SET max_parallel_maintenance_workers = 4;");
    PQclear(r);
    r = PQexec(c, "CREATE INDEX ON items USING hnsw (emb vector_cosine_ops);");
    if (PQresultStatus(r) != PGRES_COMMAND_OK){ fprintf(stderr, "index: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    r = PQexec(c, "ANALYZE items;");
    PQclear(r);
    double index_ms = now_ms() - t0;

    /* size */
    double db_mb = 0;
    r = PQexec(c, "SELECT pg_total_relation_size('items');");
    if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r))
        db_mb = atof(PQgetvalue(r, 0, 0)) / 1048576.0;
    PQclear(r);

    /* prepared query */
    r = PQexec(c, "SET hnsw.ef_search = 40;");
    PQclear(r);
    r = PQexec(c, "PREPARE q(text) AS SELECT id FROM items ORDER BY emb <=> $1::vector LIMIT 10;");
    if (PQresultStatus(r) != PGRES_COMMAND_OK){ fprintf(stderr, "prepare: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);

    char* qtxt = malloc(dim * 16 + 64);
    Lat l = {0};
    double recall = 0;
    double ts0 = now_ms();
    size_t nq = 0;
    for (size_t qi = 0; qi < Q; qi++){
        int off = 0;
        off += sprintf(qtxt + off, "[");
        const float* q = qs + qi * dim;
        for (size_t d = 0; d < dim; d++)
            off += sprintf(qtxt + off, d ? ",%.7g" : "%.7g", q[d]);
        off += sprintf(qtxt + off, "]");
        const char* pv[1] = { qtxt };
        u64 t1 = now_us();
        r = PQexecPrepared(c, "q", 1, pv, NULL, NULL, 0);
        u64 t2 = now_us();
        if (PQresultStatus(r) != PGRES_TUPLES_OK){ fprintf(stderr, "query: %s", PQerrorMessage(c)); return 2; }
        lat_add(&l, t2 - t1);
        int inter = 0;
        for (int i = 0; i < PQntuples(r); i++){
            long long id = atoll(PQgetvalue(r, i, 0));
            for (int k = 0; k < 10; k++)
                if (id == gt[qi*10 + k]){ inter++; break; }
        }
        recall += inter / 10.0;
        nq++;
        PQclear(r);
    }
    double search_ms = now_ms() - ts0;
    u64 p50 = pct(&l, 0.50), p99 = pct(&l, 0.99), mx = l.v[l.n-1];

    printf("pgvector dim=%zu N=%zu Q=%zu (%s, hnsw f32, ef_search=40)\n", dim, N, Q,
           unlogged ? "unlogged" : "logged");
    printf("  load: %.0f ms | index: %.0f ms | total build: %.0f ms\n",
           load_ms, index_ms, load_ms + index_ms);
    printf("  size: %.1f MB (table+index)\n", db_mb);
    printf("  search: %.0f QPS, latency p50=%llu us p99=%llu us max=%llu us\n",
           nq/(search_ms/1e3),
           (unsigned long long)p50, (unsigned long long)p99,
           (unsigned long long)mx);
    printf("  recall@10: %.4f\n", recall/(double)nq);
    r = PQexec(c, "DROP TABLE IF EXISTS items;");
    PQclear(r);
    PQfinish(c);
    return 0;
}

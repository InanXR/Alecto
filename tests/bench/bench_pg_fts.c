/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_pg_fts — PostgreSQL full-text (tsvector + GIN) over the shared corpus.
 * usage: bench_pg_fts <corpusdir> [tablespace]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <libpq-fe.h>
typedef uint64_t u64;
typedef uint32_t u32;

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
static u64 pct(Lat* l, double p){ if (!l->n) return 0;
    qsort(l->v, l->n, 8, cmp64); return l->v[(size_t)(p*(l->n-1))]; }

#define MAXQ 512
typedef struct { u32 qid; u64 ids[10]; u32 n; } Got;
static Got got_all[MAXQ]; static u32 ngot;

int main(int argc, char** argv){
    if (argc < 2){ fprintf(stderr, "usage: bench_pg_fts <corpusdir> [tablespace]\n"); return 1; }
    const char* cd = argv[1];
    const char* tbs = argc > 2 ? argv[2] : NULL;
    char path[512], sql[1024];

    PGconn* c = PQconnectdb("host=127.0.0.1 port=5432 dbname=benchdb user=bench password=bench");
    if (PQstatus(c) != CONNECTION_OK){ fprintf(stderr, "pg: %s\n", PQerrorMessage(c)); return 2; }
    PGresult* r = PQexec(c, "DROP TABLE IF EXISTS ftdocs; DROP TABLE IF EXISTS ftgt;");
    PQclear(r);

    snprintf(sql, sizeof sql,
        "CREATE UNLOGGED TABLE ftdocs (id bigint, body text, tsv tsvector "
        "GENERATED ALWAYS AS (to_tsvector('simple', body)) STORED)%s%s;",
        tbs ? " TABLESPACE " : "", tbs ? tbs : "");
    r = PQexec(c, sql);
    if (PQresultStatus(r) != PGRES_COMMAND_OK){ fprintf(stderr, "create: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    r = PQexec(c, "CREATE TABLE ftgt (qid int, doc bigint);");
    PQclear(r);

    snprintf(path, sizeof path, "%s/docs.txt", cd);
    FILE* df = fopen(path, "r");
    if (!df){ perror(path); return 2; }
    double t0 = now_ms();
    r = PQexec(c, "COPY ftdocs (id, body) FROM STDIN WITH (FORMAT csv, DELIMITER E'\\t');");
    if (PQresultStatus(r) != PGRES_COPY_IN){ fprintf(stderr, "copy: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    static char line[700000];
    u64 ndocs = 0;
    while (fgets(line, sizeof line, df)){
        u32 len = (u32)strlen(line);
        while (len && line[len-1] == '\n') line[--len] = 0;
        static char row[8192];
        u32 rl = 0;
        rl += (u32)snprintf(row+rl, 32, "%llu\t\"", (unsigned long long)ndocs);
        for (u32 i = 0; i < len; i++){
            if (line[i] == '"' || line[i] == '\\') row[rl++] = '"';
            row[rl++] = line[i];
        }
        rl += (u32)snprintf(row+rl, 8, "\"\n");
        if (PQputCopyData(c, row, rl) != 1){ fprintf(stderr, "copydata\n"); return 2; }
        ndocs++;
        if (ndocs % 20000 == 0){
            PQputCopyEnd(c, NULL);
            PQclear(PQgetResult(c));
            r = PQexec(c, "COPY ftdocs (id, body) FROM STDIN WITH (FORMAT csv, DELIMITER E'\\t');");
            if (PQresultStatus(r) != PGRES_COPY_IN){ fprintf(stderr, "copy2: %s", PQerrorMessage(c)); return 2; }
            PQclear(r);
        }
    }
    fclose(df);
    PQputCopyEnd(c, NULL);
    PQclear(PQgetResult(c));
    double load_ms = now_ms() - t0;

    t0 = now_ms();
    r = PQexec(c, "SET maintenance_work_mem = '512MB';");
    PQclear(r);
    r = PQexec(c, "CREATE INDEX ON ftdocs USING gin (tsv);");
    if (PQresultStatus(r) != PGRES_COMMAND_OK){ fprintf(stderr, "gin: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    r = PQexec(c, "ANALYZE ftdocs;");
    PQclear(r);
    double index_ms = now_ms() - t0;

    /* GT */
    snprintf(path, sizeof path, "%s/gt.txt", cd);
    FILE* gf = fopen(path, "r");
    r = PQexec(c, "COPY ftgt (qid, doc) FROM STDIN WITH (FORMAT text);");
    if (PQresultStatus(r) != PGRES_COPY_IN){ fprintf(stderr, "gtcopy: %s", PQerrorMessage(c)); return 2; }
    PQclear(r);
    while (fgets(line, sizeof line, gf)){
        char* p = line; char* e;
        u32 qid2 = (u32)strtoul(p, &e, 10); p = e;
        while (*p == ' '){
            u64 d = strtoull(p+1, &e, 10);
            char row[64];
            int rl = snprintf(row, sizeof row, "%u\t%llu\n", qid2, (unsigned long long)d);
            if (PQputCopyData(c, row, rl) != 1) break;
            p = e;
        }
    }
    fclose(gf);
    PQputCopyEnd(c, NULL);
    PQclear(PQgetResult(c));

    double db_mb = 0;
    r = PQexec(c, "SELECT pg_total_relation_size('ftdocs')/1048576.0;");
    if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r)) db_mb = atof(PQgetvalue(r,0,0));
    PQclear(r);

    /* queries — timed section contains ONLY the search */
    snprintf(path, sizeof path, "%s/queries.txt", cd);
    FILE* qf = fopen(path, "r");
    Lat l = {0};
    u64 nq = 0, empty_q = 0;
    static char qline[256];
    ngot = 0;
    double ts0 = now_ms();
    u32 qid = 0;
    while (fgets(qline, sizeof qline, qf)){
        qline[strcspn(qline, "\n")] = 0;
        char tq[256]; u32 tl = 0;
        char* save = NULL;
        for (char* t = strtok_r(qline, " ", &save); t; t = strtok_r(NULL, " ", &save)){
            if (tl) tl += (u32)snprintf(tq+tl, 8, " & ");
            tl += (u32)snprintf(tq+tl, 64, "%s", t);
        }
        const char* pvals[1] = { tq };
        u64 t1 = now_us();
        r = PQexecParams(c,
            "SELECT f.id FROM ftdocs f, to_tsquery('simple', $1::text) q "
            "WHERE f.tsv @@ q ORDER BY ts_rank(f.tsv, q) DESC LIMIT 10",
            1, NULL, pvals, NULL, NULL, 0);
        u64 t2 = now_us();
        if (PQresultStatus(r) != PGRES_TUPLES_OK){ fprintf(stderr, "q: %s", PQerrorMessage(c)); return 2; }
        lat_add(&l, t2 - t1);
        Got* g = &got_all[ngot++]; g->qid = qid; g->n = 0;
        for (int i = 0; i < PQntuples(r) && g->n < 10; i++)
            g->ids[g->n++] = (u64)atoll(PQgetvalue(r, i, 0));
        if (!g->n) empty_q++;
        PQclear(r);
        nq++; qid++;
    }
    double search_ms = now_ms() - ts0;

    /* verify GT after the timed loop */
    u64 scored = 0; double precision = 0;
    for (u32 i = 0; i < ngot; i++){
        Got* g = &got_all[i];
        if (!g->n) continue;
        /* GT non-empty for this qid? */
        char gchk[96];
        snprintf(gchk, sizeof gchk, "SELECT 1 FROM ftgt WHERE qid=%u LIMIT 1", g->qid);
        PGresult* ge = PQexec(c, gchk);
        int gt_ok = (PQresultStatus(ge) == PGRES_TUPLES_OK && PQntuples(ge));
        PQclear(ge);
        if (!gt_ok) continue;
        u32 good = 0;
        for (u32 j = 0; j < g->n; j++){
            char chk[128];
            snprintf(chk, sizeof chk,
                "SELECT 1 FROM ftgt WHERE qid=%u AND doc=%llu", g->qid,
                (unsigned long long)g->ids[j]);
            PGresult* gr = PQexec(c, chk);
            if (PQresultStatus(gr) == PGRES_TUPLES_OK && PQntuples(gr)) good++;
            PQclear(gr);
        }
        precision += (double)good / g->n; scored++;
    }

    u64 p50 = pct(&l, 0.50), p99 = pct(&l, 0.99), mx = l.v[l.n-1];
    printf("pg-ftsearch N=%llu Q=%llu (tsvector+GIN, ts_rank)\n",
           (unsigned long long)ndocs, (unsigned long long)nq);
    printf("  load: %.0f ms | gin index: %.0f ms | size: %.1f MB\n",
           load_ms, index_ms, db_mb);
    printf("  search: %.0f QPS, p50=%llu us p99=%llu us max=%llu us\n",
           nq/(search_ms/1e3), (unsigned long long)p50, (unsigned long long)p99,
           (unsigned long long)mx);
    printf("  precision@10: %.4f | empty-result queries: %llu\n",
           precision/(double)(scored ? scored : 1), (unsigned long long)empty_q);
    /* keep tables for inspection */
    PQfinish(c);
    return 0;
}

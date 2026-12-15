/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_blob — content-addressed blob store comparison: Alecto vs SQLite vs raw fs.
 * usage: bench_blob alecto <dbdir> | sqlite <dbpath> | fs <dir> <size_bytes> <count>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "catalog.h"
#include "blob.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>

static double now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec*1e3 + ts.tv_nsec/1e6; }

static u64 rseed = 0x5EEDB10B;
static u64 rnd(void){ rseed ^= rseed<<13; rseed ^= rseed>>7; rseed ^= rseed<<17; return rseed; }

static int chunk_add(void* ctx, u64 off, const u8* c, u32 n){
    (void)ctx; (void)off; (void)c; (void)n; return 0;
}

int main(int argc, char** argv){
    if (argc < 5){ fprintf(stderr,
        "usage: bench_blob alecto <dbdir>|sqlite <db>|fs <dir> <size> <count>\n");
        return 1; }
    const char* mode = argv[1], *dst = argv[2];
    u64 size = strtoull(argv[3], 0, 10);
    u32 count = (u32)strtoul(argv[4], 0, 10);
    u8* buf = malloc(size);
    char (*ids)[65] = malloc((size_t)count * 65);
    for (u64 i = 0; i < size; i += 8) *(u64*)(buf+i) = rnd();

    if (!strcmp(mode, "alecto")){
        AEnv* e = a_env_real_new(dst, 0, 0);
        if (!e) return 2;
        ADbCfg cfg = { .pool_pages = 32768, .retain_versions = 8, .ckpt_wal_bytes = 64ull<<20 };
        ADb* db = a_db_open(e, dst, &cfg);
        if (!db){ fprintf(stderr, "db open\n"); return 2; }
        if (a_db_recover(db)) return 2;
        ABlobStore* st = a_blob_open(db, NULL, NULL);
        if (!st){ fprintf(stderr, "blob open\n"); return 2; }
        double t0 = now_ms();
        for (u32 i = 0; i < count; i++){
            int prc = a_blob_put(st, buf, size, ids[i]);
            if (prc != 0){ fprintf(stderr, "put %u rc=%d size=%llu\n", i, prc, (unsigned long long)size); return 2; }
        }
        for (u32 i = 0; i < count; i++)
            if (a_blob_ref(st, ids[i]) != 0){ fprintf(stderr, "ref %u\n", i); return 2; }
        if (a_blob_gc(st)) {}
        double put_ms = now_ms() - t0;
        t0 = now_ms();
        for (u32 i = 0; i < count; i++){
            if (a_blob_get(st, ids[i], chunk_add, NULL) != 0){ fprintf(stderr, "get %u\n", i); return 2; }
        }
        double get_ms = now_ms() - t0;
        printf("alecto-blob size=%llu n=%u: put %.0f ms (%.0f MB/s) | get %.0f ms (%.0f MB/s)\n",
               (unsigned long long)size, count,
               put_ms, count*size/1048576.0/(put_ms/1e3),
               get_ms, count*size/1048576.0/(get_ms/1e3));
    }
    else if (!strcmp(mode, "fs")){
        char p[512];
        double t0 = now_ms();
        for (u32 i = 0; i < count; i++){
            snprintf(p, sizeof p, "%s/b%u", dst, i);
            int fd = open(p, O_WRONLY|O_CREAT|O_TRUNC, 0644);
            if (fd < 0) return 2;
            u64 off = 0;
            while (off < size){ ssize_t w = write(fd, buf+off, size-off); if (w <= 0) return 2; off += w; }
            close(fd);
        }
        double put_ms = now_ms() - t0;
        t0 = now_ms();
        for (u32 i = 0; i < count; i++){
            snprintf(p, sizeof p, "%s/b%u", dst, i);
            int fd = open(p, O_RDONLY); if (fd < 0) return 2;
            u64 off = 0; static char rb[1<<20];
            while (off < size){ ssize_t rr = read(fd, rb, sizeof rb); if (rr <= 0) break; off += rr; }
            close(fd);
        }
        double get_ms = now_ms() - t0;
        printf("fs-raw      size=%llu n=%u: put %.0f ms (%.0f MB/s) | get %.0f ms (%.0f MB/s)\n",
               (unsigned long long)size, count,
               put_ms, count*size/1048576.0/(put_ms/1e3),
               get_ms, count*size/1048576.0/(get_ms/1e3));
    }
    else if (!strcmp(mode, "sqlite")){
        sqlite3* con;
        if (sqlite3_open(dst, &con) != SQLITE_OK) return 2;
        sqlite3_exec(con, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", 0,0,0);
        sqlite3_exec(con, "CREATE TABLE b(id INTEGER PRIMARY KEY, data BLOB);", 0,0,0);
        sqlite3_stmt* ins; sqlite3_prepare_v2(con, "INSERT INTO b VALUES(?,?)", -1, &ins, 0);
        double t0 = now_ms();
        sqlite3_exec(con, "BEGIN", 0,0,0);
        for (u32 i = 0; i < count; i++){
            sqlite3_reset(ins);
            sqlite3_bind_int(ins, 1, (sqlite3_int64)i);
            sqlite3_bind_blob(ins, 2, buf, (int)size, SQLITE_STATIC);
            if (sqlite3_step(ins) != SQLITE_DONE) return 2;
        }
        sqlite3_exec(con, "COMMIT", 0,0,0);
        double put_ms = now_ms() - t0;
        sqlite3_stmt* sel; sqlite3_prepare_v2(con, "SELECT data FROM b WHERE id=?", -1, &sel, 0);
        t0 = now_ms();
        for (u32 i = 0; i < count; i++){
            sqlite3_reset(sel);
            sqlite3_bind_int(sel, 1, (sqlite3_int64)i);
            if (sqlite3_step(sel) != SQLITE_ROW) return 2;
        }
        double get_ms = now_ms() - t0;
        printf("sqlite-blob size=%llu n=%u: put %.0f ms (%.0f MB/s) | get %.0f ms (%.0f MB/s)\n",
               (unsigned long long)size, count,
               put_ms, count*size/1048576.0/(put_ms/1e3),
               get_ms, count*size/1048576.0/(get_ms/1e3));
        sqlite3_close(con);
    }
    return 0;
}

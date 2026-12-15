/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* alecto-bench: real-hardware performance gate.
 *   alecto-bench disk --secs N   single-node durable writes + point reads on real disk
 *     (O_DIRECT storage engine, group commit, p50/p99 latencies)
 *   alecto-bench mixed --secs N  50/50 read/write mixed load, tail latency
 *
 * w-sec item 74: the release-signing surface (minisign-shaped, Ed25519
 * from the in-tree crypto — the plan's "in-tree verify already exists"):
 *   alecto-bench keygen <hex-seed> <name>     write <name>.key + <name>.pub
 *   alecto-bench sign <file> <secret.key>     write <file>.minisig
 *   alecto-bench verify <file> <sig> <pub>    rc 0 = valid, rc 1 = invalid
 *   alecto-bench fingerprint <pub>            the key fingerprint (docs)
 *
 * THE CONTAINER (minisign's file layout; the field widths follow
 * jedisct1/minisign): the .pub's single line decodes to [sig_alg "Ed"
 * 2B][key_id 2B][pk 32B]; the .sig's first line decodes to [sig_alg
 * 2B][key_id 2B][signature 64B], followed by a trusted-comment line and
 * a global signature line decoding to 64B — Ed25519 over (trusted
 * comment bytes || the 64B signature). The key_id is the first two
 * bytes of SHA-256(pk) — Alecto's documented variant: minisign derives
 * it with BLAKE2b, which is not in-tree (the zero-dep law); the
 * signature itself is exact RFC 8032 and verifies under the standard
 * minisign math. */
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "jit.h"
#include "rng.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static AEnv* mk_env(const char* dir){
    AEnv* e = a_env_real_new(dir, 0, 0);
    a_env_time_real(e);
    return e;
}

typedef struct Lat { u64* v; size_t n, cap; } Lat;
static void lat_add(Lat* l, u64 us){
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1<<20; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = us;
}
static int u64cmp(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b;
    return x<y ? -1 : x>y ? 1 : 0;
}
static u64 lat_pct(Lat* l, double p){
    qsort(l->v, l->n, 8, u64cmp);
    size_t i = (size_t)(p/100.0 * (double)l->n);
    if (i >= l->n) i = l->n-1;
    return l->v[i];
}

static double now_sec(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec/1e9;
}
static u64 now_us(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}

/* closed-loop worker pool simulated in one thread: each worker has a pending
 * op; the engine processes ops in batches (natural group commit) */
typedef struct W { u64 k, v; u8 is_write; u64 t_start; } W;

static int run_bench(int argc, char** argv, int mixed){
    double secs = 10;
    u64 keyspace = 1<<20;
    int workers = 128;
    const char* dir = "/tmp/alecto-bench";
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i],"--secs") && i+1<argc) secs = atof(argv[++i]);
        else if (!strcmp(argv[i],"--keys") && i+1<argc) keyspace = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i],"--workers") && i+1<argc) workers = atoi(argv[++i]);
        else if (!strcmp(argv[i],"--dir") && i+1<argc) dir = argv[++i];
    }
    char cmd[256];
    snprintf(cmd,sizeof cmd,"rm -rf %s && mkdir -p %s", dir, dir);
    if (system(cmd)) {}

    AEnv* e = mk_env(dir);
    ADbCfg cfg = { .pool_pages = 16384, .retain_versions = 8, .ckpt_wal_bytes = 8ull<<20 };
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ fprintf(stderr,"db open failed (dir %s)\n", dir); return 3; }
    if (a_db_recover(db)!=A_OK){ fprintf(stderr,"recover failed\n"); return 3; }

    W* ws = calloc((size_t)workers, sizeof(W));
    ARng rng = a_rng_seed(0xC0FFEE, 1);
    for (int i=0;i<workers;i++){ ws[i].k = a_rng_next(&rng)%keyspace; ws[i].is_write = 0; }

    Lat lr = {0}, lw = {0};
    u64 g_commit_us = 0, g_commits = 0;
    u64 reads = 0, writes = 0;
    double t0 = now_sec();
    double deadline = t0 + secs;
    u64 next_chk = (u64)(t0*1e6) + 2000000;
    int write_pct = mixed ? 50 : 100;

    while (now_sec() < deadline){
        /* submit a batch: every worker re-issues when done; we model a
         * closed loop by treating all workers as ready every iteration */
        for (int i=0;i<workers;i++){
            u8 is_write = (a_rng_below32(&rng,100) < (u32)write_pct);
            ws[i].is_write = is_write;
            ws[i].k = a_rng_next(&rng)%keyspace;
            ws[i].t_start = now_us();
        }
        /* engine: process the batch as one group — group commit: the
         * writes drained in this iteration share one WAL record and one
         * fdatasync per A_MAX_OPS-chunk (the same batching a real server's
         * request drain performs). */
        AWalOp gops[A_MAX_OPS]; u32 gn = 0;
        u64 gstart[A_MAX_OPS];
        for (int i=0;i<workers;i++){
            u64 dt = now_us() - ws[i].t_start;
            if (ws[i].is_write){
                gops[gn].op = AWAL_PUT; gops[gn].k = ws[i].k;
                gops[gn].v = ws[i].k*2654435761ull;
                gstart[gn] = ws[i].t_start;
                gn++;
                if (gn==A_MAX_OPS){
                    u64 tx;
                    u64 c0 = now_us();
                    int crc = a_db_commit(db, gn, gops, &tx);
                    u64 c1 = now_us();
                    g_commit_us += c1-c0; g_commits++;
                    if (crc==A_OK)
                        for (u32 j=0;j<gn;j++){ writes++; lat_add(&lw, now_us()-gstart[j]); }
                    gn = 0;
                }
            } else {
                u64 v;
                { int g = a_db_get(db, ws[i].k, &v, 0); (void)g; reads++; lat_add(&lr, dt); }
            }
        }
        if (gn){
            u64 tx;
            u64 c0 = now_us();
            int crc = a_db_commit(db, gn, gops, &tx);
            u64 c1 = now_us();
            g_commit_us += c1-c0; g_commits++;
            if (crc==A_OK)
                for (u32 j=0;j<gn;j++){ writes++; lat_add(&lw, now_us()-gstart[j]); }
        }
        if (now_us() > next_chk){
            a_db_checkpoint(db);
            next_chk = now_us() + 2000000;
        }
    }
    double dt = now_sec() - t0;
    double wr = (double)writes/dt, rr = (double)reads/dt;
    printf("storage: O_DIRECT preferred (fallback: buffered)\n");
    if (g_commits)
        printf("group commit: %llu commits, %llu us total, %.1f us/commit, %.2f ops/commit\n",
            (unsigned long long)g_commits, (unsigned long long)g_commit_us,
            (double)g_commit_us/(double)g_commits, (double)writes/(double)g_commits);
    if (getenv("BENCHPROF")){
        u64 a,f,l; a_db_prof(&a,&f,&l);
        printf("commit phases: append=%llu us flush=%llu us apply=%llu us\n",
            (unsigned long long)a, (unsigned long long)f, (unsigned long long)l);
    }
    printf("%s load, %.2fs, keyspace %llu, %d closed-loop workers\n",
           mixed?"50/50 mixed":"100% writes", dt, (unsigned long long)keyspace, workers);
    printf("durable writes: %llu  (%.0f/s)\n", (unsigned long long)writes, wr);
    if (reads) printf("point reads:    %llu  (%.0f/s)\n", (unsigned long long)reads, rr);
    if (lw.n) printf("write latency: p50=%lluus p99=%lluus max=%lluus\n",
        (unsigned long long)lat_pct(&lw,50), (unsigned long long)lat_pct(&lw,99), (unsigned long long)lw.v[lw.n-1]);
    if (lr.n) printf("read  latency: p50=%lluus p99=%lluus max=%lluus\n",
        (unsigned long long)lat_pct(&lr,50), (unsigned long long)lat_pct(&lr,99), (unsigned long long)lr.v[lr.n-1]);
    if (mixed){
        int read_gate = (lat_pct(&lr,99) < 2000);
        printf("gate: p99 read %.2f ms (< 2ms required): %s\n", (double)lat_pct(&lr,99)/1000.0, read_gate?"PASS":"FAIL");
    }
    a_db_close(db);
    a_env_free(e);
    free(ws); free(lr.v); free(lw.v);
    return 0;
}

/* ================= w-sec item 74: the release-signing surface ============= */

static const char RS_B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
#define RS_ED_ALG "\x45\x44"      /* "Ed" — minisign's Ed25519 algorithm tag */

static void rs_b64e(const u8* in, u32 n, char* out){
    u32 v = 0, bits = 0, o = 0;
    for (u32 i = 0; i < n; i++){
        v = (v << 8) | in[i];
        bits += 8;
        while (bits >= 6){ bits -= 6; out[o++] = RS_B64[(v >> bits) & 63]; }
    }
    if (bits) out[o++] = RS_B64[(v << (6 - bits)) & 63];
    while (o % 4) out[o++] = '=';
    out[o] = 0;
}
static int rs_b64d(const char* s, u32 n, u8* out, u32 cap, u32* ol){
    static i32 T[128];
    static int init;
    if (!init){
        for (int i = 0; i < 128; i++) T[i] = -1;
        for (int i = 0; i < 64; i++) T[(u8)RS_B64[i]] = i;
        init = 1;
    }
    u32 v = 0, bits = 0, o = 0;
    for (u32 i = 0; i < n; i++){
        if (s[i] == '=') break;
        i32 d = T[(u8)s[i]];
        if (d < 0) return 0;
        v = (v << 6) | (u32)d;
        bits += 6;
        if (bits >= 8){
            if (o >= cap) return 0;
            bits -= 8;
            out[o++] = (u8)(v >> bits);
        }
    }
    *ol = o;
    return 1;
}

static void rs_key_id(const u8 pk[32], u8 id[2]){
    u8 h[32];
    a_sha256(pk, 32, h);
    id[0] = h[0]; id[1] = h[1];
}

/* the minisign container line: "untrusted comment: <c>\n<b64>\n" */
static int rs_write_container(const char* path, const char* comment,
                              const u8* blob, u32 blob_len){
    char b64[256];
    if (blob_len * 4 / 3 + 4 >= sizeof b64) return 1;
    rs_b64e(blob, blob_len, b64);
    FILE* f = fopen(path, "wb");
    if (!f) return 1;
    fprintf(f, "untrusted comment: %s\n%s\n", comment, b64);
    fclose(f);
    return 0;
}

/* read one container: returns the decoded blob length or 0 on any
 * malformed shape (the comment line is skipped; the b64 line is the
 * payload). */
static u32 rs_read_container(const char* path, u8* out, u32 cap,
                             char* comment_out, u32 cc){
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    char line[512];
    if (!fgets(line, sizeof line, f)){ fclose(f); return 0; }
    if (strncmp(line, "untrusted comment: ", 19) != 0){ fclose(f); return 0; }
    if (comment_out){
        u32 l = (u32)strlen(line);
        if (l > 19 + cc - 1) l = 19 + cc - 1;
        memcpy(comment_out, line + 19, l - 19);
        comment_out[l - 19] = 0;
        char* nl = strchr(comment_out, '\n');
        if (nl) *nl = 0;
    }
    if (!fgets(line, sizeof line, f)){ fclose(f); return 0; }
    fclose(f);
    u32 n = (u32)strlen(line);
    while (n && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = 0;
    u32 ol = 0;
    if (!rs_b64d(line, n, out, cap, &ol)) return 0;
    return ol;
}

static int rs_slurp(const char* path, u8** out, u32* n_out){
    FILE* f = fopen(path, "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0){ fclose(f); return 1; }
    u8* b = (u8*)malloc((size_t)sz + 1);
    if (!b){ fclose(f); return 1; }
    if (sz && fread(b, 1, (size_t)sz, f) != (size_t)sz){
        fclose(f); free(b); return 1;
    }
    fclose(f);
    *out = b; *n_out = (u32)sz;
    return 0;
}

static int hex_nib(char c){
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int rs_fingerprint(const char* pubpath){
    u8 pub_blob[64];
    u32 pn = rs_read_container(pubpath, pub_blob, sizeof pub_blob, NULL, 0);
    if (pn != 36){ fprintf(stderr, "fingerprint: malformed public key\n"); return 2; }
    u8 h[32];
    a_sha256(pub_blob + 4, 32, h);
    char hex[65];
    static const char H[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++){
        hex[2*i] = H[h[i] >> 4]; hex[2*i+1] = H[h[i] & 15];
    }
    hex[64] = 0;
    char b64[256];
    rs_b64e(pub_blob, pn, b64);
    printf("fingerprint: sha256:%s\n", hex);
    printf("key line: %s\n", b64);
    return 0;
}

static int rs_keygen(const char* hex_seed, const char* name){
    u8 seed[32];
    if (strlen(hex_seed) != 64){
        fprintf(stderr, "keygen: the seed is 64 hex chars\n");
        return 2;
    }
    for (u32 i = 0; i < 32; i++){
        int hi = hex_nib(hex_seed[2*i]), lo = hex_nib(hex_seed[2*i+1]);
        if (hi < 0 || lo < 0){
            fprintf(stderr, "keygen: invalid hex seed\n");
            return 2;
        }
        seed[i] = (u8)((hi << 4) | lo);
    }
    u8 pk[32];
    if (a_ed25519_keypair(seed, pk) != A_OK){
        fprintf(stderr, "keygen: keypair derivation failed\n");
        return 1;
    }
    u8 id[2];
    rs_key_id(pk, id);
    u8 sec_blob[36], pub_blob[36];
    memcpy(sec_blob, RS_ED_ALG, 2);
    memcpy(sec_blob + 2, id, 2);
    memcpy(sec_blob + 4, seed, 32);
    memcpy(pub_blob, RS_ED_ALG, 2);
    memcpy(pub_blob + 2, id, 2);
    memcpy(pub_blob + 4, pk, 32);
    char path[512];
    snprintf(path, sizeof path, "%s.key", name);
    if (rs_write_container(path, "alecto secret key (keep private)", sec_blob, 36))
        { fprintf(stderr, "keygen: cannot write %s\n", path); return 1; }
    snprintf(path, sizeof path, "%s.pub", name);
    if (rs_write_container(path, "alecto public key (pin the fingerprint)", pub_blob, 36))
        { fprintf(stderr, "keygen: cannot write %s\n", path); return 1; }
    char b64[256];
    rs_b64e(pub_blob, 36, b64);
    printf("keygen: wrote %s.key + %s.pub\n", name, name);
    printf("public key: %s\n", b64);
    rs_fingerprint(path);
    /* zero the seed copy in memory before return */
    memset(seed, 0, sizeof seed);
    return 0;
}

static int rs_load_secret(const char* path, u8 seed[32], u8 pk[32]){
    u8 blob[64];
    u32 n = rs_read_container(path, blob, sizeof blob, NULL, 0);
    if (n != 36 || memcmp(blob, RS_ED_ALG, 2) != 0) return 1;
    u8 spk[32];
    memcpy(seed, blob + 4, 32);
    if (a_ed25519_keypair(seed, spk) != A_OK) return 1;
    u8 id[2];
    rs_key_id(spk, id);
    if (memcmp(id, blob + 2, 2) != 0) return 1;
    if (pk) memcpy(pk, spk, 32);
    return 0;
}

static int rs_sign(const char* file, const char* keypath){
    u8 seed[32], pk[32], sig[64];
    if (rs_load_secret(keypath, seed, pk)){
        fprintf(stderr, "sign: malformed secret key %s\n", keypath);
        return 2;
    }
    u8* msg; u32 mlen;
    if (rs_slurp(file, &msg, &mlen))
        { fprintf(stderr, "sign: cannot read %s\n", file); return 2; }
    if (a_ed25519_sign(seed, pk, msg, mlen, sig) != A_OK){
        free(msg);
        fprintf(stderr, "sign: the signature failed\n");
        return 1;
    }
    u8 id[2];
    rs_key_id(pk, id);
    u8 sig_blob[68];
    memcpy(sig_blob, RS_ED_ALG, 2);
    memcpy(sig_blob + 2, id, 2);
    memcpy(sig_blob + 4, sig, 64);

    char tcomment[160];
    snprintf(tcomment, sizeof tcomment,
             "alecto release signature: %s (%u bytes, ed25519)",
             file, mlen);
    /* the global signature: Ed25519 over (trusted comment || sig 64B) */
    u8 gbuf[160 + 64];
    u32 gl = (u32)strlen(tcomment);
    memcpy(gbuf, tcomment, gl);
    memcpy(gbuf + gl, sig, 64);
    u8 gsig[64];
    if (a_ed25519_sign(seed, pk, gbuf, gl + 64, gsig) != A_OK){
        free(msg);
        return 1;
    }
    char spath[512];
    snprintf(spath, sizeof spath, "%s.minisig", file);
    char b64[256], gb64[128];
    rs_b64e(sig_blob, 68, b64);
    rs_b64e(gsig, 64, gb64);
    FILE* f = fopen(spath, "wb");
    if (!f){ free(msg); fprintf(stderr, "sign: cannot write %s\n", spath); return 1; }
    fprintf(f, "untrusted comment: signature from alecto secret key\n%s\n", b64);
    fprintf(f, "trusted comment: %s\n%s\n", tcomment, gb64);
    fclose(f);
    free(msg);
    memset(seed, 0, sizeof seed);
    printf("sign: wrote %s (ed25519, key id %02x%02x)\n", spath, id[0], id[1]);
    return 0;
}

static int rs_verify(const char* file, const char* sigpath, const char* pubpath){
    u8 pub_blob[64];
    u32 pn = rs_read_container(pubpath, pub_blob, sizeof pub_blob, NULL, 0);
    if (pn != 36 || memcmp(pub_blob, RS_ED_ALG, 2) != 0){
        fprintf(stderr, "verify: malformed public key\n");
        return 1;
    }
    u8 pk[32], kid[2];
    memcpy(kid, pub_blob + 2, 2);
    memcpy(pk, pub_blob + 4, 32);
    u8 chk[2];
    rs_key_id(pk, chk);
    if (memcmp(chk, kid, 2) != 0){
        fprintf(stderr, "verify: the public key's id does not match the key\n");
        return 1;
    }
    u8 sig_blob[128];
    u32 sn = rs_read_container(sigpath, sig_blob, sizeof sig_blob, NULL, 0);
    if (sn != 68 || memcmp(sig_blob, RS_ED_ALG, 2) != 0 ||
        memcmp(sig_blob + 2, kid, 2) != 0){
        fprintf(stderr, "verify: malformed signature container\n");
        return 1;
    }
    /* the container's remaining lines: [sig b64][trusted comment][global b64] */
    FILE* f = fopen(sigpath, "rb");
    if (!f) return 1;
    char l1[512], l2[512], l3[512], l4[512];
    if (!fgets(l1, sizeof l1, f) || !fgets(l2, sizeof l2, f) ||
        !fgets(l3, sizeof l3, f) || !fgets(l4, sizeof l4, f)){
        fclose(f); return 1;
    }
    fclose(f);
    if (strncmp(l3, "trusted comment: ", 17) != 0) return 1;
    u8* msg; u32 mlen;
    if (rs_slurp(file, &msg, &mlen)){ fprintf(stderr, "verify: no file\n"); return 1; }
    if (a_ed25519_verify(pk, msg, mlen, sig_blob + 4) != A_OK){
        free(msg);
        fprintf(stderr, "verify: the signature does not match the file\n");
        return 1;
    }
    free(msg);
    /* the global signature covers (trusted comment text || the 64B sig),
     * the text being the line's payload after "trusted comment: " */
    u32 tl = (u32)strlen(l3);
    while (tl && (l3[tl-1] == '\n' || l3[tl-1] == '\r')) l3[--tl] = 0;
    if (tl <= 17) return 1;
    u32 cl = tl - 17;
    u8 gbuf[512 + 64];
    if (cl > 512) cl = 512;
    memcpy(gbuf, l3 + 17, cl);
    memcpy(gbuf + cl, sig_blob + 4, 64);
    u8 gd[64], gsig[64];
    u32 gl2 = (u32)strlen(l4), gol = 0;
    while (gl2 && (l4[gl2-1] == '\n' || l4[gl2-1] == '\r')) l4[--gl2] = 0;
    if (!rs_b64d(l4, gl2, gd, sizeof gd, &gol) || gol != 64) return 1;
    memcpy(gsig, gd, 64);
    if (a_ed25519_verify(pk, gbuf, cl + 64, gsig) != A_OK){
        fprintf(stderr, "verify: the trusted comment's signature failed\n");
        return 1;
    }
    return 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc>=2){
        if (!strcmp(argv[1],"disk"))  return run_bench(argc,argv,0);
        if (!strcmp(argv[1],"mixed")) return run_bench(argc,argv,1);
        if (!strcmp(argv[1],"keygen") && argc>=4)  return rs_keygen(argv[2], argv[3]);
        if (!strcmp(argv[1],"sign") && argc>=4)    return rs_sign(argv[2], argv[3]);
        if (!strcmp(argv[1],"verify") && argc>=5)   return rs_verify(argv[2], argv[3], argv[4]);
        if (!strcmp(argv[1],"fingerprint") && argc>=3) return rs_fingerprint(argv[2]);
    }
    fprintf(stderr,
        "Alecto real-hardware benchmarks + release signing\n"
        "usage:\n"
        "  alecto-bench disk  --secs 10 [--keys N] [--workers N] [--dir D]\n"
        "  alecto-bench mixed --secs 10 [...]\n"
        "  alecto-bench keygen <hex-seed-64> <name>   (writes <name>.key/.pub)\n"
        "  alecto-bench sign <file> <secret.key>      (writes <file>.minisig)\n"
        "  alecto-bench verify <file> <sig> <pub>     (rc 0 valid / 1 invalid)\n"
        "  alecto-bench fingerprint <pub>\n");
    return 2;
}

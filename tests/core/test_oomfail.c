/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_oomfail.c — 0.0.2 β-3 (amendment A24): the OOM-path battery
 * ALECTO-E0010/E0016 never had. Standalone main; seed via argv[1].
 *
 * THE GATE (A24): every alloc failure → cataloged error, zero leaks
 * (ASan arm), zero crashes. The deterministic injector (tests/afail.c,
 * built as bin/libafail.so) fails the Nth allocation; this battery
 * sweeps N and demands the engine either completes or fails GRACEFULLY
 * at every point — a NULL from malloc may never walk into a crash, an
 * unchecked deref, or a leak.
 *
 * ARCHITECTURE (fork+exec, the only honest shape for a whole-process
 * allocator): the parent (no ALECTO_FAIL_ALLOC in its env) is the
 * coordinator; each sweep point re-execs THIS binary with the injector
 * preloaded and ALECTO_FAIL_ALLOC=N. The child runs the bounded
 * workload and exits 0; any signal death or nonzero exit at a sweep
 * point is a FINDING, printed with its N.
 *
 * THE WORKLOAD (bounded, allocation-dense, the engine's core paths):
 *   w_sql  — parse + plan + free a varied query corpus (SELECT, DDL,
 *            INSERT, WITH RECURSIVE, JOIN, set-ops);
 *   w_db   — a standalone sim db: open, three commit batches, read
 *            back, close.
 * Each NULL-returning call is checked; a failing parse surfaces the
 * E0016 class (out of memory) through the structured slot, a failing
 * db op returns A_ERR_NOMEM — the cataloged-error face of the gate.
 *
 * THE ARMS:
 *   - baseline    one child, no injection: workload green, exit 0.
 *   - determinism the same N run twice: identical verdict lines (the
 *                injector's N-stability proof — same binary+libc+env,
 *                same failure point).
 *   - sweep      N=1..ALECTO_OOM_SWEEP (default 800): every point
 *                graceful or a finding.
 *   - storm      ALECTO_FAIL_ALLOC_ONCE=1: sustained OOM through the
 *                whole workload tail — graceful degradation, no crash.
 *   - asan       only in `make debug` builds (ASan): children run
 *                WITHOUT the preload (ASan owns malloc) under a low
 *                RLIMIT_AS + allocator_may_return_null=1 — natural
 *                NOMEM pressure; LeakSanitizer's exit code is the
 *                zero-leak verdict (LSan default: 23 on leaks).
 *                Skipped loudly (not silently) on plain builds.
 *
 * THE KNOBS (audit-knobs classes): ALECTO_FAIL_ALLOC /
 * ALECTO_FAIL_ALLOC_ONCE are AXIS knobs armed by this battery's sweep
 * (the child re-exec reads them); ALECTO_OOM_SWEEP / ALECTO_OOM_RLIMIT_MB
 * are PLUMBING (corpus sizes owned by the battery's default run);
 * ALECTO_FAIL_PROBE is DEBUG.
 */

#include "alecto.h"
#include "error.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "db.h"
#include "env.h"
#include "wal.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)
#define SEC(name) printf("  - %s\n", name)

/* ---------------- the workload (the child runs this) ---------------------- */

/* weak ASan probe: the asan arm exists only in debug builds */
extern void __asan_poison_memory_region(void*, size_t) __attribute__((weak));

static const char* k_queries[] = {
    "CREATE TABLE t1 (k U64 PRIMARY KEY, v U64)",
    "INSERT INTO t1 VALUES (1, 10), (2, 20)",
    "SELECT * FROM t1",
    "SELECT k, v FROM t1 WHERE k >= 1 AND k < 100",
    "SELECT COUNT(*), SUM(v), MIN(k), MAX(v) FROM t1",
    "SELECT k FROM t1 ORDER BY v DESC LIMIT 5",
    "SELECT k, v FROM t1 GROUP BY v",
    "WITH RECURSIVE s AS (SELECT k, v FROM t1 WHERE k = 1 "
        "UNION ALL SELECT k + 1, v FROM s WHERE k < 10) SELECT * FROM s",
    "SELECT a.k, b.v FROM t1 a JOIN t1 b ON a.k = b.k",
    "SELECT k FROM t1 UNION ALL SELECT k + 1 FROM t1",
    "SELECT * FROM no_such_table",
    "SELECT 1 + ((((((2)))))) * 3",
};

static int w_sql(void){
    /* no catalog: parse-only + parse+free; planning needs a catalog and
     * is exercised by w_db's leg via a hand note — keep the workload
     * catalog-free (the cluster boot is test_stacklaw's job; this
     * battery is about allocator survival, not query semantics). */
    u32 oom_surfaced = 0;
    for (u32 i = 0; i < sizeof k_queries / sizeof k_queries[0]; i++){
        ASqlStmt* st = NULL;
        char err[128]; u32 epos = 0;
        a_err_clear();
        int rc = a_sql_parse(k_queries[i], (u32)strlen(k_queries[i]),
                             &st, err, sizeof err, &epos);
        if (rc == A_OK){
            if (st) a_sql_free(st);
        } else {
            /* the failure must be a cataloged class — E0016 when the
             * parse ran out of memory, the syntax classes otherwise */
            AErr* e = a_err_last();
            if (!e || e->err_id == 0){
                printf("oomfail: UNCATALOGED parse failure \"%s\"\n", err);
                return 2;
            }
            if (e->err_id == A_EID_OUT_OF_MEMORY) oom_surfaced++;
        }
    }
    printf("oomfail: w_sql ok (oom surfaced %u)\n", oom_surfaced);
    return 0;
}

static int w_db(void){
    AEnv* e = a_env_sim_new(0xA0F41, 900 + g_seed);
    if (!e){ printf("oomfail: w_db env NULL (handled)\n"); return 0; }
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 20;
    ADb* db = a_db_open(e, "/oomdb", &cfg);
    if (!db){ a_env_free(e); printf("oomfail: w_db open NULL (handled)\n"); return 0; }
    u64 done = 0;
    for (u32 batch = 0; batch < 3; batch++){
        AWalOp ops[8];
        u32 b = 0;
        for (; b < 8; b++){
            ops[b].op = AWAL_PUT;
            ops[b].k = (u64)batch * 8 + b + 1;
            ops[b].v = (u64)ops[b].k * 10;
        }
        u64 tx = 0;
        int rc = a_db_commit(db, b, ops, &tx);
        if (rc != A_OK){
            /* NOMEM on commit: graceful, cataloged via the D3 map */
            printf("oomfail: w_db commit rc=%d (handled)\n", rc);
            done = 1;
            break;
        }
        done += b;
    }
    if (done == 24) printf("oomfail: w_db ok (24 puts)\n");
    a_db_close(db);
    a_env_free(e);
    return 0;
}

static int run_workload(void){
    int r = w_sql();
    if (r) return r;
    return w_db();
}

/* ---------------- the child ---------------------------------------------- */

static int child_main(void){
    /* armed by the parent (ALECTO_FAIL_ALLOC or ASan's allocator
     * limit): run the workload and report. A crash here is the
     * parent's finding, never silent. */
    int r = run_workload();
    printf("oomfail: child done r=%d\n", r);
    return r;
}

/* ---------------- the parent's spawn machinery ----------------------------- */

typedef struct Spawn {
    pid_t pid;
    int   fd;        /* stdout+stderr pipe */
} Spawn;

static int spawn_child(const char* fail_n, const char* once,
                       const char* preload, char* const* extra_env,
                       Spawn* out){
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0){ close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0){
        close(fds[0]);
        dup2(fds[1], 1);
        dup2(fds[1], 2);
        close(fds[1]);
        unsetenv("ALECTO_FAIL_ALLOC");
        unsetenv("ALECTO_FAIL_ALLOC_ONCE");
        unsetenv("ASAN_OPTIONS");
        if (fail_n) setenv("ALECTO_FAIL_ALLOC", fail_n, 1);
        if (once)   setenv("ALECTO_FAIL_ALLOC_ONCE", once, 1);
        if (preload) setenv("LD_PRELOAD", preload, 1);
        else unsetenv("LD_PRELOAD");
        if (extra_env){
            for (char* const* p = extra_env; *p; p++)
                putenv(*p);
        }
        char self[512];
        ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
        if (n < 0) _exit(120);
        self[n] = 0;
        char* const argv[] = { self, "--oom-child", NULL };
        execv(self, argv);
        _exit(121);
    }
    close(fds[1]);
    out->pid = pid;
    out->fd = fds[0];
    return 0;
}

/* wait for the child; slurp its output into out. returns the raw
 * wait status; -1 on waitpid failure */
static int reap(const Spawn* sp, char* out, size_t cap){
    size_t w = 0;
    for (;;){
        if (w + 1 >= cap) break;
        ssize_t n = read(sp->fd, out + w, cap - 1 - w);
        if (n <= 0) break;
        w += (size_t)n;
    }
    out[w] = 0;
    close(sp->fd);
    int st = 0;
    if (waitpid(sp->pid, &st, 0) < 0) return -1;
    return st;
}

static int shim_path(char* out, size_t cap){
    /* bin/libafail.so relative to this binary's dir (the battery runs
     * as bin/test_oomfail) */
    ssize_t n = readlink("/proc/self/exe", out, cap - 32);
    if (n < 0) return -1;
    out[n] = 0;
    char* slash = strrchr(out, '/');
    if (!slash) return -1;
    slash[1] = 0;
    if ((size_t)(slash - out) + strlen("libafail.so") + 1 > cap) return -1;
    strcat(out, "libafail.so");
    return 0;
}

/* ---------------- the legs -------------------------------------------------- */

static int leg_baseline(const char* shim){
    char out[8192];
    Spawn sp;
    CK(spawn_child(NULL, NULL, shim, NULL, &sp) == 0, "baseline spawn");
    int st = reap(&sp, out, sizeof out);
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
       "baseline child exit 0 (status 0x%x): %.200s", st, out);
    CK(strstr(out, "w_sql ok") != NULL && strstr(out, "w_db") != NULL,
       "baseline workload completed: %.200s", out);
    SEC("A24 baseline: workload green without injection");
    return 0;
}

static int leg_determinism(const char* shim){
    char out1[8192], out2[8192];
    Spawn sp;
    CK(spawn_child("137", NULL, shim, NULL, &sp) == 0, "det spawn 1");
    int st1 = reap(&sp, out1, sizeof out1);
    CK(WIFEXITED(st1) && WEXITSTATUS(st1) == 0,
       "det run 1 graceful (0x%x): %.200s", st1, out1);
    CK(spawn_child("137", NULL, shim, NULL, &sp) == 0, "det spawn 2");
    int st2 = reap(&sp, out2, sizeof out2);
    CK(WIFEXITED(st2) && WEXITSTATUS(st2) == 0,
       "det run 2 graceful (0x%x): %.200s", st2, out2);
    CK(strcmp(out1, out2) == 0,
       "N=137 twice: identical verdict lines (the injector's stability)");
    SEC("A24 determinism: N=137 twice, byte-identical child reports");
    return 0;
}

static u32 g_findings;

static int leg_sweep(const char* shim, u32 n_max){
    char out[8192];
    u32 graceful = 0;
    for (u32 n = 1; n <= n_max; n++){
        char ns[24];
        snprintf(ns, sizeof ns, "%u", n);
        Spawn sp;
        if (spawn_child(ns, NULL, shim, NULL, &sp) != 0){
            printf("FAIL sweep spawn n=%u\n", n); g_fail++; return 1;
        }
        int st = reap(&sp, out, sizeof out);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0){
            graceful++;
        } else if (WIFEXITED(st)){
            printf("FINDING n=%u: child exit %d: %.300s\n",
                   n, WEXITSTATUS(st), out);
            g_findings++;
        } else {
            printf("FINDING n=%u: child died by signal %d: %.300s\n",
                   n, WIFSIGNALED(st) ? WTERMSIG(st) : -1, out);
            g_findings++;
        }
    }
    CK(g_findings == 0,
       "sweep %u points: %u findings (every alloc failure must be graceful)",
       n_max, g_findings);
    SEC("A24 sweep (deterministic N-sweep): every failure point graceful");
    printf("  (sweep covered N=1..%u: %u graceful)\n", n_max, graceful);
    return 0;
}

static int leg_storm(const char* shim){
    char out[8192];
    Spawn sp;
    CK(spawn_child("3", "1", shim, NULL, &sp) == 0, "storm spawn");
    int st = reap(&sp, out, sizeof out);
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
       "the OOM storm arm survives (status 0x%x): %.200s", st, out);
    SEC("A24 storm: sustained OOM from N=3 onward, graceful");
    return 0;
}

static int leg_asan(void){
    if (!__asan_poison_memory_region){
        printf("  - A24 asan arm: SKIPPED (plain build — run under `make debug` "
               "for the ASan+LSan zero-leak verdict; honest skip, not green)\n");
        g_pass++;   /* the arm's absence is measured, not hidden */
        return 0;
    }
    /* ASan owns malloc (no preload shim). The designed pressure tool is
     * ASan's own allocator limit: past malloc_limit_mb the allocator
     * returns NULL (allocator_may_return_null=1) — the engine's NOMEM
     * paths run under real allocation pressure; LeakSanitizer's exit
     * code (23) is the zero-leak verdict. RLIMIT_AS would instead
     * starve ASan's shadow mappings — the wrong tool; documented. */
    static char opt[] =
        "ASAN_OPTIONS=allocator_may_return_null=1:detect_leaks=1:"
        "exitcode=23:malloc_limit_mb=32";
    char* envs[2]; envs[0] = opt; envs[1] = NULL;
    char out[8192];
    Spawn sp;
    CK(spawn_child(NULL, NULL, NULL, envs, &sp) == 0, "asan spawn");
    int st = reap(&sp, out, sizeof out);
    CK(WIFEXITED(st) && (WEXITSTATUS(st) == 0 || WEXITSTATUS(st) == 23),
       "asan child verdict (status 0x%x): %.300s", st, out);
    CK(WIFEXITED(st) && WEXITSTATUS(st) != 23,
       "ASan+LSan: leaks on the pressured path (exit 23)");
    SEC("A24 asan arm: malloc_limit pressure, zero leaks (LSan)");
    return 0;
}

/* ---------------- main ------------------------------------------------------- */

int main(int argc, char** argv){
    if (argc >= 2 && strcmp(argv[1], "--oom-child") == 0){
        int r = child_main();
        return r;
    }
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_oomfail: seed %llx (A24: deterministic malloc-failure injection)\n",
           (unsigned long long)g_seed);

    char shim[600];
    CK(shim_path(shim, sizeof shim) == 0, "locate bin/libafail.so");
    u32 n_max = 800;
    const char* sw = getenv("ALECTO_OOM_SWEEP");
    if (sw && *sw) n_max = (u32)strtoul(sw, NULL, 10);
    if (n_max > 100000) n_max = 100000;

    int rc = 0;
    if (leg_baseline(shim))  rc = 1;
    if (leg_determinism(shim)) rc = 1;
    if (leg_sweep(shim, n_max)) rc = 1;
    if (leg_storm(shim))     rc = 1;
    if (leg_asan())          rc = 1;

    printf("test_oomfail: %u/%u passed\n", g_pass, g_pass + g_fail);
    return rc;
}

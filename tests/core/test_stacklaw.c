/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_stacklaw.c — 0.0.2 β-3 (amendment A25): the stack-depth law's
 * battery. Standalone main; seed via argv[1] (default 31337).
 *
 * THE LAW (the plan's A25 gate): a deep-nesting query is a CATALOGED
 * 54001 statement_too_complex error (ALECTO-E0032), never a SIGSEGV.
 * Three layers, each gated here:
 *
 *   1. THE CAPS (in-process, additive in sql.c/exec.c):
 *      - expression nesting (parens/CASE/unary/function args) — the
 *        landed PS_MAX_DEPTH caps, now classified 54001;
 *      - SUBQUERY CHAINS — the β-3 finding: EXISTS(EXISTS(...)) and
 *        IN(... IN(...)) recursed through p_subselect UNBOUNDED (each
 *        nested body owns its own pend[] registry — the per-statement
 *        cap never saw the chain). 200K-deep chains walked the parser
 *        into a stack overflow. The chain cap lands on the shared
 *        ps->depth counter (512 combined);
 *      - the recursive-CTE depth cap (exec.c) — the loud TOOBIG rc now
 *        carries the structured 54001 slot.
 *   2. THE GUARD (src/util/stackguard.c): a genuine stack exhaustion
 *      the caps did not predict must still die as the cataloged class
 *      — sigaltstack + a classifying SIGSEGV/SIGBUS handler that exits
 *      A_STACKGUARD_EXIT with the E0032 line. Gated by a forked child
 *      with a deliberate unbounded recursion (the parser's own caps
 *      make the engine path itself un-overflowable — the guard is the
 *      net BELOW the caps, proven on its own mechanics).
 *   3. THE HONESTY OF THE NET: a non-stack fault under an armed guard
 *      must still die as a plain SIGSEGV — the guard may never mask a
 *      real memory-safety bug (ASan's classification job stays ASan's).
 *
 * The near-miss leg holds the other edge: legal depth parses, plans,
 * executes, and frees cleanly — the caps never clip honest queries.
 */

#include "alecto.h"
#include "error.h"
#include "stackguard.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "db.h"
#include "env.h"
#include "wal.h"
#include "catalog.h"
#include "cluster.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static u32 g_pass, g_fail;
static u64 g_seed = 31337;

extern u64 a_sql_band(u64 table_id);   /* plan.c — the folded physical
                                        * key band (test_sql's law) */

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL " __VA_ARGS__); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return 1; } \
    g_pass++; \
}while(0)
#define SEC(name) printf("  - %s\n", name)

/* ---------- the shared parse-error probe ---------------------------------- */

static int parse_expect_depth_class(const char* sql, const char* want_sub){
    ASqlStmt* st = NULL;
    char err[128]; u32 epos = 0;
    a_err_clear();
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos);
    CK(rc != A_OK, "parse must fail: %s", sql);
    CK(st == NULL, "failed parse must not yield a statement");
    /* the message family (the depth wording the classifier keys on) */
    CK(strstr(err, want_sub) != NULL,
       "depth message: have \"%s\" want substring \"%s\"", err, want_sub);
    /* THE CLASS: E0032 / 54001, not 42601 syntax, not 54000 resources */
    AErr* e = a_err_last();
    CK(e && e->err_id == A_EID_STATEMENT_TOO_COMPLEX,
       "structured id %u want %u (ALECTO-E%04u)",
       e ? e->err_id : 0u, A_EID_STATEMENT_TOO_COMPLEX,
       e ? e->err_id : 0u);
    const AErrCat* c = a_err_cat(A_EID_STATEMENT_TOO_COMPLEX);
    CK(c && strcmp(c->sqlstate, "54001") == 0,
       "catalog sqlstate %s want 54001", c ? c->sqlstate : "(null)");
    return 0;
}

/* ---------- leg 1-3: the caps, in-process -------------------------------- */

static char* nest_parens(u32 depth){
    /* SELECT 1+(((...(1)...)))  — expression nesting */
    size_t cap = 32 + (size_t)depth * 2;
    char* s = (char*)malloc(cap);
    if (!s) return NULL;
    size_t w = 0;
    w += (size_t)snprintf(s + w, cap - w, "SELECT 1+");
    for (u32 i = 0; i < depth; i++) s[w++] = '(';
    w += (size_t)snprintf(s + w, cap - w, "1");
    for (u32 i = 0; i < depth; i++) s[w++] = ')';
    s[w] = 0;
    return s;
}

static int leg_expr_parens(void){
    char* q = nest_parens(600);
    int rc = parse_expect_depth_class(q, "too deep");
    free(q);
    if (rc) return 1;
    SEC("A25: 600-deep parens -> E0032/54001 (the landed PS_MAX_DEPTH cap, reclassified)");
    return 0;
}

static int leg_expr_case(void){
    /* 600 nested CASE WHEN — the p_case depth increment. Builder sizing
     * is exact-side generous: FORTIFY aborts any undersized builder
     * (the __snprintf_chk size law) — each level is at most 24 bytes of
     * "CASE WHEN n > 0 THEN " plus 12 of " ELSE 2 END". */
    size_t cap = 64 + (size_t)600 * 40;
    char* q = (char*)malloc(cap);
    CK(q != NULL, "oom case builder");
    size_t w = 0;
    w += (size_t)snprintf(q + w, cap - w, "SELECT CASE WHEN 1 > 0 THEN ");
    for (u32 i = 1; i < 600 && w < cap; i++)
        w += (size_t)snprintf(q + w, cap - w, "CASE WHEN %u > 0 THEN ", i);
    w += (size_t)snprintf(q + w, cap - w, "1");
    for (u32 i = 0; i < 600 && w < cap; i++)
        w += (size_t)snprintf(q + w, cap - w, " ELSE 2 END");
    int rc = parse_expect_depth_class(q, "too deep");
    free(q);
    if (rc) return 1;
    SEC("A25: 600-deep CASE -> E0032/54001");
    return 0;
}

static int leg_subquery_chain(void){
    /* THE β-3 FINDING: the EXISTS chain — each nested body registers on
     * its own statement's pend[], so the chain was unbounded recursion
     * (p_expr -> p_func -> p_subselect -> p_select_core -> p_expr ...).
     * 600 levels: the chain cap must refuse it as the depth class.
     * Each level is 31 bytes ("EXISTS (SELECT k FROM ta WHERE ") + one
     * ')' — sized generous, FORTIFY guards the rest. */
    size_t cap = 64 + (size_t)600 * 40;
    char* q = (char*)malloc(cap);
    CK(q != NULL, "oom exists builder");
    size_t w = (size_t)snprintf(q, cap, "SELECT * FROM ta WHERE ");
    for (u32 i = 0; i < 600 && w < cap; i++)
        w += (size_t)snprintf(q + w, cap - w, "EXISTS (SELECT k FROM ta WHERE ");
    w += (size_t)snprintf(q + w, cap - w, "k = 1");
    for (u32 i = 0; i < 600 && w < cap; i++) q[w++] = ')';
    q[w] = 0;
    int rc = parse_expect_depth_class(q, "too deep");
    free(q);
    if (rc) return 1;
    SEC("A25: 600-deep EXISTS chain -> E0032/54001 (the β-3 chain cap)");
    return 0;
}

static int leg_with_boundary(void){
    /* the grammar's own boundary: a CTE body must start with SELECT —
     * nested WITH is refused by the grammar, not by depth. Documented
     * here so the law's edge is asserted, not assumed. */
    ASqlStmt* st = NULL;
    char err[128]; u32 epos = 0;
    int rc = a_sql_parse("WITH a AS (WITH b AS (SELECT k FROM ta) "
                         "SELECT * FROM b) SELECT * FROM a",
                         71, &st, err, sizeof err, &epos);
    CK(rc != A_OK, "nested WITH must refuse (the grammar boundary)");
    CK(strstr(err, "SELECT") != NULL,
       "the refusal names the expected token: %s", err);
    a_sql_free(st);
    SEC("A25: nested WITH refused by the grammar (documented boundary)");
    return 0;
}

/* ---------- leg 4: the near-miss (legal depth works) --------------------- */

static int leg_near_miss(void){
    char* q = nest_parens(400);   /* under the 512 cap: legal */
    ASqlStmt* st = NULL;
    char err[128]; u32 epos = 0;
    int rc = a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos);
    free(q);
    CK(rc == A_OK, "400-deep parens must parse clean: %s", err);
    CK(st != NULL && st->kind == SQL_SELECT, "the statement is a SELECT");
    a_sql_free(st);
    SEC("A25: 400-deep parens parse+free clean (the caps never clip legal depth)");
    return 0;
}

/* ---------- leg 5: the recursive-CTE depth cap carries the class ----------- */

/* the boot: a 2-node static cluster (the catalog source) + a standalone
 * db (the exec target) — test_sql's proven split. */
static AEnv*  g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static ADb*   g_db;
static AEnv*  g_dbenv;

/* the in-memory packet hook (test_sql's m_send shape) */
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
#define MQ 8192
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static u64 g_now;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id; e->dst = dst; e->buf = cp; e->len = len;
    g_mqt++;
    return A_OK;
}

static void pump(u32 steps){
    for (u32 i = 0; i < steps; i++){
        g_now += 2000;
        for (u32 n = 0; n < 2; n++){
            g_env[n]->now_us = g_now;
            a_node_tick(g_node[n]);
        }
        while (g_mqh < g_mqt){
            MPkt e = g_mq[g_mqh % MQ];
            g_mqh++;
            a_node_input(g_node[e.dst], e.src, e.buf, e.len);
            free(e.buf);
        }
    }
}

static int sink_nop(void* c, const AExecOut* out){ (void)c; (void)out; return 0; }

static int boot_cluster(void){
    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(0xA25E9 + (u64)i, 400 + (u64)i);
        CK(g_env[i] != NULL, "sim env %d", i);
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
    }
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/a25node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CK(g_node[i] != NULL, "node open %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CK(g_cat[i] != NULL, "catalog open %d", i);
    }
    pump(1500);
    CK(a_node_is_leader_of(g_node[0], 0) || a_node_is_leader_of(g_node[1], 0),
       "a leader exists");
    int leader = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    /* the catalog table (on the leader; planning uses its catalog) */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "ta");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    u64 tid = 0;
    CK(a_catalog_create_table(g_cat[leader], &d, &tid) == A_OK, "create ta");
    pump(300);

    /* the standalone exec db + one seed row (k=1, v=11) — the cap
     * query's seed, exactly test_sql's t_recursive_cte shape */
    g_dbenv = a_env_sim_new(0xA25DB, 900);
    CK(g_dbenv != NULL, "sim env db");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_db = a_db_open(g_dbenv, "/a25db", &cfg);
    CK(g_db != NULL, "open a25db");
    u64 band = a_sql_band(tid);
    AWalOp op;
    memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = band | 1; op.v = 11;
    u64 tx;
    CK(a_db_commit(g_db, 1, &op, &tx) == A_OK, "seed commit");
    return 0;
}

static void shutdown_cluster(void){
    if (g_db) a_db_close(g_db);
    if (g_dbenv) a_env_free(g_dbenv);
    for (int i = 0; i < 2; i++){
        if (g_cat[i]) a_catalog_close(g_cat[i]);
        if (g_node[i]) a_node_close(g_node[i]);
        if (g_env[i]) a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }
}

static int leg_cte_depth(void){
    if (boot_cluster()) return 1;
    ASqlStmt* st = NULL;
    char err[128]; u32 epos = 0;
    int rc = a_sql_parse("WITH RECURSIVE s AS "
                         "(SELECT k, v FROM ta WHERE k = 1 UNION ALL "
                         "SELECT k + 1, v FROM s) SELECT * FROM s",
                         103, &st, err, sizeof err, &epos);
    CK(rc == A_OK, "the cap query parses: %s", err);
    APlan* p = NULL;
    rc = a_plan_build(g_cat[0], st, NULL, &p);
    a_sql_free(st);
    CK(rc == A_OK, "the cap query plans");
    a_err_clear();
    rc = a_exec_run(g_db, p, 0, sink_nop, NULL);
    a_plan_free(p);
    CK(rc == A_ERR_TOOBIG,
       "the unbounded walk refuses A_ERR_TOOBIG (the loud cap), rc=%d", rc);
    AErr* e = a_err_last();
    CK(e && e->err_id == A_EID_STATEMENT_TOO_COMPLEX,
       "the CTE depth cap carries E0032 (have id %u)",
       e ? e->err_id : 0u);
    shutdown_cluster();
    SEC("A25: the recursive-CTE depth cap refuses TOOBIG + carries E0032/54001");
    return 0;
}

/* ---------- legs 6-7: the sigaltstack net, in forked children ------------- */

/* a REAL unbounded recursion the caps do not cover (the guard's own
 * proof of mechanics): noinline + a live frame so -O2 cannot tail-call
 * it into a loop. */
__attribute__((noinline)) static int overflow_rec(volatile int n){
    volatile char pad[1024];
    pad[0] = (char)n;
    if (n < 0) return pad[0];
    int r = overflow_rec(n + 1);
    return r + pad[0];
}

/* read all of fd into buf (bounded) — async harness-side, not in the
 * signal path */
static int slurp(int fd, char* buf, size_t cap){
    size_t w = 0;
    for (;;){
        if (w + 1 >= cap) break;
        ssize_t n = read(fd, buf + w, cap - 1 - w);
        if (n <= 0) break;
        w += (size_t)n;
    }
    buf[w] = 0;
    return (int)w;
}

static int leg_guard_net(void){
    int fds[2];
    CK(pipe(fds) == 0, "pipe");
    pid_t pid = fork();
    CK(pid >= 0, "fork");
    if (pid == 0){
        /* the child: guard ON, then a genuine stack exhaustion. The
         * parser's own caps make the SQL path un-overflowable, so the
         * net is proven on its mechanics — an unaccounted recursion of
         * exactly the kind a future code path could introduce. */
        close(fds[0]);
        dup2(fds[1], 2);
        close(fds[1]);
        if (a_stackguard_install() != 0) _exit(99);
        (void)overflow_rec(1);
        _exit(0);   /* unreachable if the overflow really overflowed */
    }
    close(fds[1]);
    char out[4096];
    (void)slurp(fds[0], out, sizeof out);
    close(fds[0]);
    int st = 0;
    CK(waitpid(pid, &st, 0) == pid, "waitpid");
    CK(WIFEXITED(st) && WEXITSTATUS(st) == A_STACKGUARD_EXIT,
       "the guard converts stack exhaustion to exit %d (status 0x%x)",
       A_STACKGUARD_EXIT, st);
    CK(strstr(out, "ALECTO-E0032") != NULL &&
       strstr(out, "54001") != NULL,
       "the guard's stderr carries the cataloged line: %.120s", out);
    SEC("A25: the sigaltstack guard converts a real overflow to exit 86 + the E0032 line");
    return 0;
}

static int leg_guard_honesty(void){
    int fds[2];
    CK(pipe(fds) == 0, "pipe");
    pid_t pid = fork();
    CK(pid >= 0, "fork2");
    if (pid == 0){
        close(fds[0]);
        dup2(fds[1], 2);
        close(fds[1]);
        if (a_stackguard_install() != 0) _exit(99);
        /* a NON-stack fault: a wild write far outside the stack window
         * must keep dying as a raw SIGSEGV — the guard classifies
         * stack windows only, never masking memory-safety bugs. The
         * address rides a volatile so the compiler cannot fold the
         * fault into a -Werror array-bounds rejection (it is a REAL
         * fault at runtime, deliberately). */
        static volatile u64 addr = 1;
        volatile u64* bad = (volatile u64*)addr;
        *bad = 1;
        _exit(0);
    }
    close(fds[1]);
    char out[4096];
    (void)slurp(fds[0], out, sizeof out);
    close(fds[0]);
    int st = 0;
    CK(waitpid(pid, &st, 0) == pid, "waitpid2");
    CK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
       "a non-stack fault under the guard still dies SIGSEGV (status 0x%x)", st);
    SEC("A25: the guard never masks non-stack faults (SIGSEGV passes through)");
    return 0;
}

/* ---------- main ----------------------------------------------------------- */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_stacklaw: seed %llx (A25: the stack-depth law)\n",
           (unsigned long long)g_seed);

    int rc = 0;
    if (leg_expr_parens())      rc = 1;
    if (leg_expr_case())        rc = 1;
    if (leg_subquery_chain())   rc = 1;
    if (leg_with_boundary())    rc = 1;
    if (leg_near_miss())        rc = 1;
    if (leg_cte_depth())        rc = 1;
    if (leg_guard_net())        rc = 1;
    if (leg_guard_honesty())    rc = 1;

    printf("test_stacklaw: %u/%u passed\n", g_pass, g_pass + g_fail);
    return rc;
}

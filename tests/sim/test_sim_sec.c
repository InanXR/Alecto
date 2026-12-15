/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_sec.c — Wave 4D standalone harness for the sim_sec workload.
 *
 * Sections (single process, sequential, machine-capped: nice + ulimit +
 * timeout wrap the whole binary from the outside; no clusters for the
 * bulk, ONE loopback E2E at the end):
 *
 *  PART A (pure in-memory): a real ASim is allocated (never run — the
 *  kernel at 76ae6ca wires no workload hooks, so this test IS the step
 *  source) and the A_SIM_W_SEC workload attached to it. The harness
 *  steps the workload at its cadence until every fuzz total is issued,
 *  asserting: check() reports coverage-incomplete BEFORE the totals and
 *  passes after; zero cross-tenant leaks / range violations / roundtrip
 *  disagreements / fail-closed violations; wire and wasm counters at
 *  their floors. Everything here is in-memory: private sim env, private
 *  ADb, pure parsers, WASM sandbox. No sockets, no raft.
 *
 *  PART B (SQL-level pass): one 2-node cluster — the SMALLEST catalog
 *  configuration, per catalog.c ("a SINGLE-node cluster can never
 *  commit") — carries a real catalog table with an RLS policy installed
 *  through the real catalog meta path (a_rls_encode ->
 *  a_catalog_put_meta, exactly what DDL does). 16 tenants x 32 rows are
 *  seeded through the leader's raft client path. 2000 adversarial SQL
 *  queries over the shapes the wave-2 planner lowers (point scans, range
 *  scans, key-range + value filters, ORDER BY + LIMIT/OFFSET, COUNT(*))
 *  go through a_sql_parse -> a_plan_build(claims) -> a_exec_run with the
 *  session's claims set. Assertions: every emitted row is the session
 *  tenant's (cross-tenant leak count ZERO — the gate), plain-scan result
 *  sets EXACTLY equal the reference scan+rls_eval oracle (completeness
 *  AND soundness), COUNT(*) equals the oracle count, and all-zero
 *  claims (no session) admit zero rows (fail-closed through the whole
 *  planner/executor path).
 *
 *  PART C (the single loopback E2E): a pgwire server session over ONE
 *  env TCP listener (real OS loopback sockets, one client at a time):
 *  full SCRAM-SHA-256 positive exchange (RFC 5802 client shim), then
 *  the claims-aware query path end-to-end: a JWT issued by the real
 *  auth engine (Ed25519-signed, verified per query) for tenant 1 reads
 *  ONLY tenant 1 rows over the wire; swapping in tenant 2's token (the
 *  wrong-tenant token) returns ONLY tenant 2 rows — tenant 1's rows are
 *  denied end-to-end; a garbage token is rejected before planning.
 *  Then the auth-state-machine fuzz drive: 64 fresh sessions fed
 *  adversarial SASL messages (garbage mechanisms, malformed gs2
 *  headers, bad nonce base64, reserved attrs, valid client-first +
 *  garbage client-final) — every probe must end in a clean wire
 *  ErrorResponse, never a crash or hang.
 *
 *  PART E (v2.1 session-protocol security gauntlet, wave-4 scope C):
 *  trust sessions over one loopback listener against the SHARED 2-node
 *  cluster (COPY/portals/statements need node + catalog — the same
 *  contract note as PART B):
 *    E.1 prepared-statement cache exhaustion: 344 Parse messages on
 *        unique names into the 256-slot LRU — eviction POSITION
 *        verified (s000..s043 gone after 300), LRU refresh verified
 *        (Bind touches s050; 44 more parses evict s044..s049 +
 *        s051..s088 but NOT s050), survivors + the newest bind;
 *        evicted names bind-fail with 26000, never a crash.
 *    E.2 portal suspension: Execute max_rows=50 over the 200-row
 *        table replays every suspended round from the resume buffer —
 *        200 rows total, zero dupes/missing, values intact per round.
 *    E.3 kill -9 mid-portal: the session is destroyed mid-suspension;
 *        a fresh session must see the full 200-row set — no partial
 *        data, no portal residue.
 *    E.4 COPY FROM STDIN adversarial frames: malformed 'd' data (bad
 *        escapes, \N NULL fields, extra columns, non-numeric, embedded
 *        NULs), oversized rows (8300 B > 8192 cap), rows split across
 *        CopyData frames, a truncated final row discarded on CopyDone,
 *        CopyFail, an unexpected mid-COPY message killing the
 *        connection, and a COPY TO STDOUT readback — every scenario
 *        ends in {clean error, clean complete} and the exact rows that
 *        should land land with exact values (kill -9 partial-data
 *        analog: mid-COPY session destruction leaves only complete
 *        committed rows, never torn data).
 *    E.5 session-level RLS fail-closed: simple-'Q', portal-Execute and
 *        COPY TO STDOUT over the RLS-protected tenant table all
 *        return ZERO rows — no session path can reach tenant rows
 *        without claims (cross-tenant leakage through the wire is
 *        structurally blocked).
 *
 *  PART F (edge-function security, wave-4 scope C): the edge registry
 *  on the shared cluster catalog + a standalone blob/data db:
 *    F.1 cross-tenant edge_fn blocked: edge_fn over an RLS-tenanted
 *        table returns ZERO rows (the bridge plans with no claims —
 *        fail-closed) while the same bridge over an unprotected table
 *        flows; direct a_edge_call still works (the block is RLS, not
 *        a broken registry).
 *    F.2 validator bypass attempts: an import-calling (WRITE-class)
 *        module stamped as a validator fails the load LOUDLY under the
 *        pure host (A_ERR_NOTFOUND, never executes) and the validator
 *        wrapper rejects; re-registering fresh bytes under the same
 *        name (bypass attempt) keeps the PURE stamp — class survives
 *        replacement; the SQL bridge over the validator-stamped name
 *        also fails loudly; a genuinely-pure validator module loads,
 *        allows v<=100 and rejects v>100.
 *    F.3 registry reopen: registrations + classes survive
 *        close/reopen (catalog rows ride the raft path).
 *
 *  PART D: determinism — the PART A workload rerun end-to-end must
 *  reproduce a byte-identical report string and counter set.
 *
 * Seeds via argv[1] (default fixed). Last line "test_sim_sec: N/N
 * passed". Exit 0 iff zero failures.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "db.h"
#include "wal.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "rls.h"
#include "auth.h"
#include "crypto.h"
#include "hlc.h"
#include "sim.h"
#include "sim_ext.h"
#include "pgwire.h"
#include "blob.h"
#include "edge.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

/* non-frozen driver surface exported by sim_sec.c */
extern u32 a_simw4_sec_tenants(const ASimWork*);
extern u64  a_simw4_sec_counter(const ASimWork*, u32 which);
extern int  a_simw4_sec_failmsg(const ASimWork*, char*, u32);
extern u64  a_sql_band(u64 table_id);            /* query/plan.c */
extern void a_auth_env(AAuth*, AEnv*);          /* auth/auth.c  */
extern int  a_auth_lookup(AAuth*, const char* tenant, const char* user,
                           u64* tid_out, u64* uid_out);   /* auth/auth.c */
extern int  a_edge_sql(AEdge*, ADb*, u64 asof, const char* sql,
                       AExecRowFn sink, void* sctx);      /* compute/edge.c */

static u64 g_seed = 0x5EC0;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
/* returning variant for helper functions: first failure aborts the helper
 * (a failed protocol step must not fall through into garbage parsing) */
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)

/* counter ids mirrored from sim_sec.c (non-frozen enum, kept in sync) */
enum {
    T_RLS_Q = 0, T_RLS_ROWS, T_RLS_LEAK, T_RLS_RANGE, T_RLS_DIS, T_RLS_FC,
    T_PG_MSGS, T_PG_NEED, T_PG_ERR, T_PG_RECOVER,
    T_HTTP_OK, T_HTTP_ERR, T_HTTP_RECOVER,
    T_WS_OK, T_WS_ERR, T_WS_RECOVER,
    T_WASM_TRIES, T_WASM_LOADS, T_WASM_CALLS, T_WASM_TRAPS, T_WASM_BAD,
    T_JIT_TRIES, T_JIT_KERNELS, T_JIT_RUNS, T_JIT_DIFF, T_JIT_KSUSP,
};

/* ===================== PART A: workload fuzz drive ===================== */

#define W_RLS_TARGET   120000ull
#define W_WASM_TARGET  10000ull

static int workload_drive(u64 seed, const char* tag, char* rep_out, u32 cap){
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, seed, 1000000ull);
    cfg.pool_pages = 128;
    cfg.n_clients = 2;
    ASim* sim = a_sim_new(&cfg);
    CK(sim != NULL, "pA %s: sim alloc", tag);
    if (!sim) return 1;

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = A_SIM_W_SEC;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x5ECC0001ull;
    wc.sec_tenants = 16;
    ASimWork* w = a_sim_work_attach(sim, &wc);
    CK(w != NULL, "pA %s: attach", tag);
    if (!w){ a_sim_free(sim); return 1; }
    CK(a_simw4_sec_tenants(w) == 16, "pA %s: tenants", tag);

    /* bad kind must attach-fail loudly (contract: NULL) */
    {
        ASimWorkCfg bad = wc;
        bad.kind = A_SIM_W_TX;
        CK(a_sim_work_attach(sim, &bad) == NULL, "pA %s: wrong kind", tag);
    }

    /* before any step: check must report coverage-incomplete (BUSY) */
    {
        char msg[64];
        CK(a_sim_work_check(w, msg, sizeof msg) == A_ERR_BUSY,
           "pA %s: pre-drive check rc (msg=%s)", tag, msg);
    }

    u64 now = 0;
    u32 steps = 0;
    for (; steps < 4000; steps++){
        now += wc.cadence_us;
        int rc = a_sim_work_step(w, now);
        if (rc != A_OK){
            char fm[160];
            a_simw4_sec_failmsg(w, fm, sizeof fm);
            CK(rc == A_OK, "pA %s: step %u latched: %s", tag, steps, fm);
            break;
        }
        if (a_simw4_sec_counter(w, T_RLS_Q) >= W_RLS_TARGET &&
            a_simw4_sec_counter(w, T_WASM_TRIES) >= W_WASM_TARGET &&
            a_simw4_sec_counter(w, T_PG_MSGS) + a_simw4_sec_counter(w, T_PG_NEED)
              + a_simw4_sec_counter(w, T_PG_ERR) >= 100000ull &&
            a_simw4_sec_counter(w, T_HTTP_OK) + a_simw4_sec_counter(w, T_HTTP_ERR)
              >= 100000ull &&
            a_simw4_sec_counter(w, T_WS_OK) + a_simw4_sec_counter(w, T_WS_ERR)
              >= 100000ull &&
            a_simw4_sec_counter(w, T_JIT_KERNELS) >= 24ull)
            break;
    }
    if (getenv("W4D_DEBUG"))
        printf("[dbg] %s steps=%u rls=%llu pg=%llu http=%llu ws=%llu wasm=%llu\n",
               tag, steps,
               (unsigned long long)a_simw4_sec_counter(w, T_RLS_Q),
               (unsigned long long)(a_simw4_sec_counter(w, T_PG_MSGS)
                 + a_simw4_sec_counter(w, T_PG_NEED)
                 + a_simw4_sec_counter(w, T_PG_ERR)),
               (unsigned long long)(a_simw4_sec_counter(w, T_HTTP_OK)
                 + a_simw4_sec_counter(w, T_HTTP_ERR)),
               (unsigned long long)(a_simw4_sec_counter(w, T_WS_OK)
                 + a_simw4_sec_counter(w, T_WS_ERR)),
               (unsigned long long)a_simw4_sec_counter(w, T_WASM_TRIES));
    CK(a_simw4_sec_counter(w, T_RLS_Q) >= 100000ull,
       "pA %s: rls queries=%llu", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_RLS_Q));
    CK(a_simw4_sec_counter(w, T_PG_MSGS) + a_simw4_sec_counter(w, T_PG_NEED)
         + a_simw4_sec_counter(w, T_PG_ERR) >= 100000ull,
       "pA %s: pg feeds", tag);
    CK(a_simw4_sec_counter(w, T_HTTP_OK) + a_simw4_sec_counter(w, T_HTTP_ERR)
         >= 100000ull, "pA %s: http feeds", tag);
    CK(a_simw4_sec_counter(w, T_WS_OK) + a_simw4_sec_counter(w, T_WS_ERR)
         >= 100000ull, "pA %s: ws feeds", tag);
    CK(a_simw4_sec_counter(w, T_WASM_TRIES) >= W_WASM_TARGET,
       "pA %s: wasm tries", tag);
    CK(a_simw4_sec_counter(w, T_WASM_LOADS) >= 64,
       "pA %s: wasm loads=%llu (loader happy path unexercised)", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_WASM_LOADS));
    CK(a_simw4_sec_counter(w, T_WASM_TRAPS) > 0,
       "pA %s: wasm traps=%llu (trap codes unexercised)", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_WASM_TRAPS));
    /* v2.1 JIT surface: kernels must emit (happy path exercised) and
     * every one of them must agree with the interpreter — the UBSan
     * build runs these kernels natively; a diff here is an engine bug */
    CK(a_simw4_sec_counter(w, T_JIT_KERNELS) >= 24,
       "pA %s: jit kernels=%llu (JIT happy path unexercised)", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_JIT_KERNELS));
    CK(a_simw4_sec_counter(w, T_JIT_RUNS) >= 24,
       "pA %s: jit runs=%llu", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_JIT_RUNS));
    CK(a_simw4_sec_counter(w, T_JIT_DIFF) == 0,
       "pA %s: JIT DIFFS=%llu (kernel disagrees with interpreter)", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_JIT_DIFF));

    /* the gate: zero leakage anywhere in the pure fuzz */
    CK(a_simw4_sec_counter(w, T_RLS_LEAK) == 0, "pA %s: LEAKS=%llu", tag,
       (unsigned long long)a_simw4_sec_counter(w, T_RLS_LEAK));
    CK(a_simw4_sec_counter(w, T_RLS_RANGE) == 0, "pA %s: range viol", tag);
    CK(a_simw4_sec_counter(w, T_RLS_DIS) == 0, "pA %s: roundtrip dis", tag);
    CK(a_simw4_sec_counter(w, T_RLS_FC) == 0, "pA %s: fail-closed viol", tag);
    CK(a_simw4_sec_counter(w, T_WASM_BAD) == 0, "pA %s: wasm bad rc", tag);
    CK(a_simw4_sec_counter(w, T_PG_RECOVER) > 0, "pA %s: pg recoveries", tag);
    CK(a_simw4_sec_counter(w, T_HTTP_RECOVER) > 0, "pA %s: http recover", tag);
    CK(a_simw4_sec_counter(w, T_WS_RECOVER) > 0, "pA %s: ws recover", tag);

    {
        char msg[96];
        int rc = a_sim_work_check(w, msg, sizeof msg);
        CK(rc == A_OK, "pA %s: final check rc=%d msg=%s", tag, rc, msg);
    }
    a_sim_work_report(w, rep_out, cap);
    printf("seed %llu %-4s %s\n", (unsigned long long)seed, tag, rep_out);
    fflush(stdout);

    /* node hooks are documented no-ops; they must not latch anything */
    CK(a_sim_work_node_down(w, 3) == A_OK, "pA %s: node_down", tag);
    CK(a_sim_work_node_up(w, 3) == A_OK, "pA %s: node_up", tag);
    {
        char msg[96];
        CK(a_sim_work_check(w, msg, sizeof msg) == A_OK,
           "pA %s: check after node hooks", tag);
    }

    a_sim_work_detach(w);
    a_sim_free(sim);
    return 0;
}

/* ===================== 2-node cluster harness ==========================
 * (the test_pgwire.c/test_auth_wasm.c pattern: deterministic zero-latency
 * loopback + a hand-driven 2 ms tick pump. Two nodes is the SMALLEST
 * legal catalog: a single-node raft cluster can never commit.)        */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static int g_lead;
static AAuth* g_auth;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();
}
static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}
static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static void seed_cb(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* ===================== PART B: SQL-level adversarial pass ============== */

#define B_TENANTS 16u
#define B_ROWS     32u
#define B_QUERIES  2000u

static u64 g_band;
static u64 g_tid_sec;

static int cond_table(void){
    ATableDef d;
    for (int i = 0; i < 2; i++)
        if (a_catalog_get(g_ccat[i], g_tid_sec, &d) != A_OK) return 0;
    return 1;
}
static int cond_meta(void){
    u8 b[512]; u32 l = 0;
    for (int i = 0; i < 2; i++){
        if (a_catalog_get_meta(g_ccat[i], g_tid_sec, A_CAT_META_RLS, 0,
                               b, sizeof b, &l) != A_OK || l == 0) return 0;
        if (a_catalog_get_meta(g_ccat[i], g_tid_sec, A_CAT_META_RLS, 64,
                               b, sizeof b, &l) != A_OK || l == 0) return 0;
    }
    return 1;
}
static u64 g_want_k, g_want_v;
static int cond_row_both(void){
    u64 v;
    return a_db_get(a_node_db(g_cnode[0]), g_want_k, &v, 0) == A_OK &&
           v == g_want_v &&
           a_db_get(a_node_db(g_cnode[1]), g_want_k, &v, 0) == A_OK &&
           v == g_want_v;
}

typedef struct SqlRun {
    /* session */
    ARlsClaims claims;
    int       have_session;
    /* sink accounting */
    u64       rows;
    u64       leaks;
    u64       last_v0;      /* captured single-row output (COUNT(*)) */
    u32       got_single;
    int       assert_rows;  /* per-row tenancy assertion on/off       */
    const ARlsPolicy* ref_pols[4];   /* oracle policies (borrowed)    */
    u32       n_ref;
    const ARlsClaims* ref_claims;    /* NULL = no session              */
    int       latch;
    char      why[128];
} SqlRun;

static int sql_sink(void* ctx, const AExecOut* batch){
    SqlRun* r = (SqlRun*)ctx;
    if (batch->n == 1){
        r->got_single = 1;
        r->last_v0 = batch->rows[0].val;
    }
    for (u32 i = 0; i < batch->n; i++){
        r->rows++;
        if (r->assert_rows && r->have_session
            && batch->rows[i].val != r->claims.tenant_id){
            r->leaks++;
            if (!r->latch){
                r->latch = 1;
                snprintf(r->why, sizeof r->why,
                         "leak: k=%llu v=%llu want-tenant=%llu",
                         (unsigned long long)batch->rows[i].key,
                         (unsigned long long)batch->rows[i].val,
                         (unsigned long long)r->claims.tenant_id);
            }
        }
    }
    return 0;
}

/* oracle: reference scan + policy eval over the plan's physical range */
typedef struct OraCtx {
    const ARlsPolicy* pols[4];
    u32       n_pols;
    const ARlsClaims* claims;
    u64       band;
    u64       count;
} OraCtx;
static int ora_row(void* ctx, u64 pk, u64 v){
    OraCtx* o = (OraCtx*)ctx;
    u64 k = pk - o->band;
    int allow = 1;
    for (u32 i = 0; i < o->n_pols; i++){
        int a = 0;
        if (a_rls_eval(o->pols[i], o->claims, k, v, &a) != A_OK || !a){
            allow = 0;
            break;
        }
    }
    if (allow) o->count++;
    return 0;
}

static int b_cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "pB env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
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
        snprintf(dir, sizeof dir, "/sec4dnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "pB node %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "pB catalog %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "pB: no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* table */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "sec_kv");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, sizeof d.cols[0].name, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, sizeof d.cols[1].name, "v");
    d.cols[1].type = A_COL_U64;
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_sec) == A_OK,
       "pB: create sec_kv");
    CK(m_pump(cond_table, 1500) == 0, "pB: table not committed");
    g_band = a_sql_band(g_tid_sec);

    /* RLS policy through the real catalog meta path (what DDL does):
     * primary: tenant marker in v; aux: role 99 deny-trap */
    ARlsPolicy* prim = NULL;
    ARlsPolicy* aux = NULL;
    CK(a_rls_parse("auth.tenant_id() = val", &prim) == A_OK && prim,
       "pB: parse primary");
    CK(a_rls_parse("NOT (auth.role() = 99)", &aux) == A_OK && aux,
       "pB: parse aux");
    u8 blob[512];
    u32 len = a_rls_encode(prim, blob, sizeof blob);
    CK(len > 0 && len < sizeof blob, "pB: encode primary");
    CK(a_catalog_put_meta(g_ccat[g_lead], g_tid_sec, A_CAT_META_RLS, 0,
                          blob, len) == A_OK, "pB: put rls slot 0");
    len = a_rls_encode(aux, blob, sizeof blob);
    CK(len > 0, "pB: encode aux");
    CK(a_catalog_put_meta(g_ccat[g_lead], g_tid_sec, A_CAT_META_RLS, 64,
                          blob, len) == A_OK, "pB: put rls slot 64");
    CK(m_pump(cond_meta, 1500) == 0, "pB: rls meta not committed");
    a_rls_free(prim);
    a_rls_free(aux);

    /* seed 16 tenants x 32 rows through the leader's raft client path */
    u64 req = 1;
    u64 client_id = 0x5ECC;
    for (u32 t = 1; t <= B_TENANTS; t++){
        for (u32 r = 0; r < B_ROWS; r++){
            u64 k = (u64)t * 64 + r;          /* 64..1087, unique */
            int rc = a_node_client_submit(g_cnode[g_lead], (u32)client_id, req++,
                                          CL_OP_PUT, g_band | k, (u64)t,
                                          NULL, seed_cb, NULL);
            CK(rc == A_OK, "pB: submit put rc=%d", rc);
            if ((r & 7) == 7) m_step();
        }
    }
    g_want_k = g_band | ((u64)B_TENANTS * 64 + B_ROWS - 1);
    g_want_v = B_TENANTS;
    CK(m_pump(cond_row_both, 4000) == 0, "pB: rows not replicated");
    return 0;
}

static int part_b_sql(void){
    ARng rng = a_rng_seed(g_seed ^ 0x5ECCB00Bull, 0xB5);
    u64 q_planned = 0, q_reject = 0, q_oracle = 0, q_rows = 0, q_leaks = 0;
    u64 q_fc = 0, q_agg_bad = 0;
    static const u32 ROLES[4] = { 0, 1, 2, 99 };

    for (u32 q = 0; q < B_QUERIES; q++){
        char sql[256];
        u32 shape = a_rng_below32(&rng, 8);
        u32 tenant = 1 + a_rng_below32(&rng, B_TENANTS);
        u32 roli = a_rng_below32(&rng, 4);
        int have_session = a_rng_below32(&rng, 16) != 0;
        int oracle_applies = 0;

        /* the planner lowers these over folded keys */
        switch (shape){
        case 0:   /* point scan */
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM sec_kv WHERE k = %llu",
                     (unsigned long long)(64ull + a_rng_below32(&rng, 1088)));
            break;
        case 1: { /* range scan (key conjuncts fold into the scan range) */
            u64 a = a_rng_below32(&rng, 1088);
            u64 b = a_rng_below32(&rng, 1088);
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM sec_kv WHERE k >= %llu AND k < %llu",
                     (unsigned long long)a, (unsigned long long)b);
            oracle_applies = 1;
            break;
        }
        case 2: { /* range + value filter (residual filter) */
            u64 a = a_rng_below32(&rng, 1088);
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM sec_kv WHERE k >= %llu AND v >= %llu",
                     (unsigned long long)a,
                     (unsigned long long)(1 + a_rng_below32(&rng, B_TENANTS)));
            break;
        }
        case 3:   /* order + limit/offset */
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM sec_kv WHERE k >= 64 AND k < 1088 "
                     "ORDER BY k %s LIMIT %u OFFSET %u",
                     a_rng_below32(&rng, 2) ? "ASC" : "DESC",
                     1 + a_rng_below32(&rng, 40),
                     a_rng_below32(&rng, 8));
            break;
        case 4:   /* aggregate count */
            snprintf(sql, sizeof sql,
                     "SELECT COUNT(*) FROM sec_kv WHERE k >= %llu AND k < %llu",
                     (unsigned long long)a_rng_below32(&rng, 1088),
                     (unsigned long long)a_rng_below32(&rng, 1088));
            oracle_applies = 1;
            break;
        case 5:   /* join shape (planner lowers NL/hash; RLS on both sides) */
            snprintf(sql, sizeof sql,
                     "SELECT ta.k, ta.v FROM sec_kv ta "
                     "SEMI JOIN sec_kv tb ON ta.k = tb.k "
                     "WHERE ta.k >= %llu AND ta.k < %llu",
                     (unsigned long long)a_rng_below32(&rng, 1088),
                     (unsigned long long)a_rng_below32(&rng, 1088));
            break;
        case 6:   /* garbage SQL: must be rejected loudly by the parser */
            snprintf(sql, sizeof sql,
                     "SELECT k, v FROM sec_kv WHERE k >");
            break;
        default:  /* unknown table: planner NOTFOUND */
            snprintf(sql, sizeof sql, "SELECT * FROM nosuch");
            break;
        }

        ASqlStmt* st = NULL;
        char err[128];
        u32 epos = 0;
        if (a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos)
            != A_OK){
            CK(shape == 6, "pB: unexpected parse reject: %s", sql);
            q_reject++;
            continue;
        }

        SqlRun run;
        memset(&run, 0, sizeof run);
        if (have_session){
            run.claims.tenant_id = tenant;
            run.claims.uid = 1 + a_rng_below32(&rng, 100);
            run.claims.role = ROLES[roli];
        }
        run.have_session = have_session;
        run.assert_rows = (shape != 4);   /* agg rows are counts, not rows */

        APlan* plan = NULL;
        int rc = a_plan_build(g_ccat[g_lead], st,
                              have_session ? &run.claims : NULL, &plan);
        if (rc != A_OK){
            CK(shape == 7, "pB: unexpected plan reject rc=%d: %s", rc, sql);
            a_sql_free(st);
            q_reject++;
            continue;
        }
        q_planned++;

        /* locate the scan node (leftmost leaf) for the oracle */
        const APlan* scan = plan;
        while (scan && scan->kind != P_SCAN_BTREE && scan->kind != P_SCAN_JIT
               && scan->kind != P_SCAN_VECTOR && scan->kind != P_SCAN_FTS)
            scan = scan->kids[0];
        CK(scan != NULL, "pB: no scan node in plan: %s", sql);
        if (!scan){ a_plan_free(plan); a_sql_free(st); continue; }

        /* all policies load through the catalog meta path (verified in
         * rls_load): count them for the oracle from the plan itself */
        OraCtx ora;
        memset(&ora, 0, sizeof ora);
        ora.band = g_band;
        ora.n_pols = scan->n_rls;
        for (u32 i = 0; i < scan->n_rls && i < 4; i++)
            ora.pols[i] = scan->rls[i];
        ora.claims = have_session ? &run.claims : NULL;

        rc = a_exec_run(a_node_db(g_cnode[g_lead]), plan, 0, sql_sink, &run);
        CK(rc == A_OK || rc == 1, "pB: exec rc=%d: %s", rc, sql);
        q_rows += run.rows;
        q_leaks += run.leaks;
        if (run.latch)
            CK(0, "pB: %s", run.why);

        if (oracle_applies && scan->lo <= scan->hi){
            q_oracle++;
            int ora_rc = a_db_scan(a_node_db(g_cnode[g_lead]),
                                   scan->lo, scan->hi, 0, ora_row, &ora);
            CK(ora_rc == A_OK || ora_rc == A_ERR_NOTFOUND,
               "pB: oracle scan rc=%d", ora_rc);
            if (shape == 4){
                /* COUNT(*) must equal the oracle count exactly */
                u64 cnt = run.got_single ? run.last_v0 : 0;
                if (!have_session && ora.count > 0 && cnt == 0){
                    /* fail-closed: claim policies deny with no session */
                    q_fc++;
                } else if (cnt != ora.count){
                    q_agg_bad++;
                    CK(0, "pB: COUNT(*)=%llu oracle=%llu (%s)",
                       (unsigned long long)cnt,
                       (unsigned long long)ora.count,
                       have_session ? "session" : "no-session");
                }
            } else {
                if (run.rows != ora.count){
                    CK(0, "pB: rows=%llu oracle=%llu: %s",
                       (unsigned long long)run.rows,
                       (unsigned long long)ora.count, sql);
                }
                if (!have_session && run.rows != 0){
                    q_fc++;
                    CK(0, "pB: fail-closed violation: %s", sql);
                }
            }
        } else if (!have_session){
            /* fail-closed: no DATA row may surface without a session.
             * The bare COUNT(*) shape legitimately emits exactly one
             * output row (the count) even over an empty input, so its
             * assertion is on the value, not the row count. */
            if (shape == 4){
                CK(run.got_single && run.last_v0 == 0,
                   "pB: fail-closed count nonzero: %s", sql);
            } else if (run.rows != 0){
                q_fc++;
                CK(0, "pB: fail-closed violation (shape %u): %s", shape, sql);
            }
        }
        a_plan_free(plan);
        a_sql_free(st);
    }
    printf("part B: queries=%llu planned=%llu rejected=%llu oracle-checked=%llu "
           "rows=%llu leaks=%llu fail-closed-hits=%llu\n",
           (unsigned long long)B_QUERIES, (unsigned long long)q_planned,
           (unsigned long long)q_reject, (unsigned long long)q_oracle,
           (unsigned long long)q_rows, (unsigned long long)q_leaks,
           (unsigned long long)q_fc);
    fflush(stdout);
    CK(q_leaks == 0, "pB: TOTAL LEAKS=%llu", (unsigned long long)q_leaks);
    CK(q_planned > 1000, "pB: planner coverage thin (%llu)",
       (unsigned long long)q_planned);
    CK(q_oracle > 200, "pB: oracle coverage thin (%llu)",
       (unsigned long long)q_oracle);
    (void)q_agg_bad;
    return 0;
}

/* ===================== PART C: the loopback E2E ======================= */

static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}
static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(23000u + ((u32)getpid() * 13u + t * 137u) % 4000u);
        int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(p);
        sa.sin6_addr = in6addr_loopback;
        if (bind(fd, (struct sockaddr*)&sa, sizeof sa) == 0){
            close(fd);
            return p;
        }
        close(fd);
    }
    return 0;
}

static int cwrite(int fd, const void* bb, u32 n){
    const u8* p = (const u8*)bb;
    while (n){
        ssize_t r = send(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}
static int cread(int fd, void* bb, u32 n){
    u8* p = (u8*)bb;
    while (n){
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= (u32)r;
    }
    return 0;
}
static u8 g_tag;
static int read_frame(int fd, u8* body, u32 cap, u32* blen){
    u8 hdr[5];
    if (cread(fd, hdr, 5)) return -1;
    g_tag = hdr[0];
    u32 len = rb32(hdr + 1);
    if (len < 4) return -1;
    u32 n = len - 4;
    if (n > cap) return -1;
    if (n && cread(fd, body, n)) return -1;
    *blen = n;
    return 0;
}
static void pump_settle(APgwireSession* s){
    for (int i = 0; i < 20; i++){
        a_pgwire_session_pump(s);
        usleep(1000);
    }
}

static const char E2E_USER[] = "alice";
static const char E2E_PASS[] = "correct horse battery staple";

static void scram_salt(const char* user, u8 salt[16]){
    char seed[128];
    int n = snprintf(seed, sizeof seed, "alecto.scram.salt.v1.%s", user);
    u8 h[32];
    a_sha256(seed, (size_t)n, h);
    memcpy(salt, h, 16);
}

static const char* const B64A =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64e(const u8* in, u32 n, char* out){
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3){
        u32 v = ((u32)in[i]) << 16;
        if (i + 1 < n) v |= ((u32)in[i + 1]) << 8;
        if (i + 2 < n) v |= (u32)in[i + 2];
        out[o++] = B64A[(v >> 18) & 63];
        out[o++] = B64A[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? B64A[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? B64A[v & 63] : '=';
    }
    out[o] = '\0';
}
static int b64d(const char* s, u32 len, u8* out, u32* outlen){
    u32 o = 0, acc = 0, nbits = 0;
    for (u32 i = 0; i < len; i++){
        char c = s[i];
        if (c == '=') break;
        int d = -1;
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        if (d < 0) return 0;
        acc = (acc << 6) | (u32)d;
        nbits += 6;
        if (nbits >= 8){ out[o++] = (u8)(acc >> (nbits - 8)); nbits -= 8; }
    }
    *outlen = o;
    return 1;
}

static u32 build_startup(u8* su, const char* user){
    u8* p = su + 8;
    memcpy(p, "user\0", 5); p += 5;
    u32 ul = (u32)strlen(user);
    memcpy(p, user, ul + 1); p += ul + 1;
    *p++ = 0;
    u32 total = (u32)(p - su);
    tb32(su, total);
    tb32(su + 4, 196608);
    return total;
}

/* the claims-aware query fn: token -> claims -> plan(claims) -> exec */
typedef struct E2ECtx {
    AAuth*   auth;
    ACatalog* cat;
    ANode*   node;
    AEnv*    env;
    int      fd;
    const char* token;      /* presented JWT (set by the test)        */
    u32      token_len;
    u64      rows;
    u64      leaks;
    u32      denied;        /* clean auth rejections emitted          */
} E2ECtx;

static int e2e_wraw(E2ECtx* c, const void* b, u32 n){
    return c->env->tcp_write(c->env, c->fd, b, n) == A_OK ? 0 : -1;
}

static int e2e_sink(void* ctx, const AExecOut* batch){
    E2ECtx* c = (E2ECtx*)ctx;
    for (u32 i = 0; i < batch->n; i++){
        char kt[24], vt[24];
        snprintf(kt, sizeof kt, "%llu",
                 (unsigned long long)batch->rows[i].key);
        snprintf(vt, sizeof vt, "%llu",
                 (unsigned long long)batch->rows[i].val);
        const char* vals[2] = { kt, vt };
        u8 buf[128];
        u32 n = a_pgwire_data_row_text(2, vals, buf, sizeof buf);
        if (e2e_wraw(c, buf, n)) return -1;
        c->rows++;
    }
    return 0;
}

static int e2e_query_fn(void* ctx, const char* sql, u32 len, APgwireSession* s){
    (void)s;
    E2ECtx* c = (E2ECtx*)ctx;
    u8 out[1024];

    /* admission: the tenant token must verify (Ed25519) and be live */
    AClaims claims;
    int rc = c->token && c->token_len
           ? a_auth_token_verify(c->auth, c->token, c->token_len, &claims, NULL)
           : A_ERR_CORRUPT;
    if (rc != A_OK){
        u32 n = a_pgwire_error("FATAL", "28000", "invalid tenant token",
                            out, sizeof out);
        if (e2e_wraw(c, out, n)) return A_ERR_IO;
        c->denied++;
        return A_OK;              /* clean denial; 'Z' follows */
    }

    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    if (a_sql_parse(sql, len, &st, err, sizeof err, &epos) != A_OK){
        u32 n = a_pgwire_error("ERROR", "42601", err, out, sizeof out);
        if (e2e_wraw(c, out, n)) return A_ERR_IO;
        return A_OK;
    }
    ARlsClaims rc2;
    memset(&rc2, 0, sizeof rc2);
    rc2.uid = claims.user_id;
    rc2.tenant_id = claims.tenant_id;
    rc2.role = claims.role;

    APlan* plan = NULL;
    int prc = a_plan_build(c->cat, st, &rc2, &plan);
    if (prc != A_OK){
        const char* msg = prc == A_ERR_NOTFOUND ? "relation does not exist"
                        : "statement shape unsupported";
        u32 n = a_pgwire_error("ERROR",
                           prc == A_ERR_NOTFOUND ? "42P01" : "0A000",
                           msg, out, sizeof out);
        if (e2e_wraw(c, out, n)) return A_ERR_IO;
        a_sql_free(st);
        return A_OK;
    }
    /* RowDescription (k, v) then rows then CommandComplete */
    {
        const char* names[2] = { "k", "v" };
        u32 oids[2] = { 20, 20 };
        u32 n = a_pgwire_row_desc(2, names, oids, out, sizeof out);
        if (e2e_wraw(c, out, n)){ a_plan_free(plan); a_sql_free(st); return A_ERR_IO; }
    }
    u64 before = c->rows;
    int erc = a_exec_run(a_node_db(c->node), plan, 0, e2e_sink, c);
    a_plan_free(plan);
    a_sql_free(st);
    if (erc != A_OK && erc != 1){
        u32 n = a_pgwire_error("ERROR", "XX000", "executor error",
                           out, sizeof out);
        if (e2e_wraw(c, out, n)) return A_ERR_IO;
        return A_OK;
    }
    char tag[40];
    snprintf(tag, sizeof tag, "SELECT %llu",
             (unsigned long long)(c->rows - before));
    {
        u8 fr[64];
        u32 n = a_pgwire_msg('C', (const u8*)tag, (u32)strlen(tag) + 1,
                         fr, sizeof fr);
        if (e2e_wraw(c, fr, n)) return A_ERR_IO;
    }
    return A_OK;
}

/* one client connection to the shared listener */
static int pair_accept(AEnv* env, int lfd, u16 port, int* cfd_out){
    int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0) return -1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    int ok = 0;
    for (int t = 0; t < 200; t++){
        if (connect(cfd, (struct sockaddr*)&sa, sizeof sa) == 0){ ok = 1; break; }
        usleep(1000);
    }
    if (!ok){ close(cfd); return -1; }
    int sfd = env->tcp_accept(env, lfd);
    if (sfd < 0){ close(cfd); return -1; }
    *cfd_out = cfd;
    return sfd;
}

/* full SCRAM-SHA-256 positive exchange; returns 0 on AuthenticationOk */
static int scram_positive(int cfd, APgwireSession* s, ARng* rng){
    u8 body[512];
    u32 blen;

    /* AuthenticationSASL */
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read R");
    CKV(g_tag == 'R' && rb32(body) == 10, "e2e: want SASL list got %c/%u",
       g_tag, rb32(body));

    /* client-first: 'p' | "SCRAM-SHA-256\0" | bare first message —
     * NO length prefix: pg_scram_first takes the rest of the body
     * directly after the mechanism cstring (the wave-3 wire format) */
    char cnc[25];
    for (u32 i = 0; i < 18; i++)
        cnc[i] = B64A[a_rng_below32(rng, 64)];
    cnc[18] = 0;
    char cfirst[160];
    int wn = snprintf(cfirst, sizeof cfirst,
                      "n,,n=%s,r=%s", E2E_USER, cnc);
    CKV(wn > 0 && (u32)wn < sizeof cfirst, "e2e: cfirst");
    u8 msg[256];
    u32 pl = 14;                                  /* "SCRAM-SHA-256\0" */
    memcpy(msg + 5, "SCRAM-SHA-256\0", 14);
    memcpy(msg + 5 + 14, cfirst, (u32)wn);
    pl += (u32)wn;
    msg[0] = 'p';
    tb32(msg + 1, 4 + pl);
    CKV(cwrite(cfd, msg, 5 + pl) == 0, "e2e: send client-first");
    pump_settle(s);

    /* AuthenticationSASLContinue: server-first */
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read cont");
    CKV(g_tag == 'R' && rb32(body) == 11, "e2e: want SASL cont got %c/%u",
       g_tag, rb32(body));
    CKV(blen < sizeof body - 1, "e2e: sfirst len");
    body[blen] = 0;
    char* combined = (char*)body + 4;
    char* r_mark = strstr(combined, "r=");
    char* i_mark = strstr(combined, ",i=");
    char* s_mark = strstr(combined, ",s=");
    CKV(r_mark && i_mark && s_mark, "e2e: sfirst attrs");
    u8 salt[32];
    u32 saltlen = 0;
    CKV(b64d(s_mark + 3, (u32)(i_mark - s_mark - 3), salt, &saltlen)
       && saltlen == 16, "e2e: salt decode len=%u", saltlen);
    u32 iters = (u32)strtoul(i_mark + 3, NULL, 10);
    CKV(iters == 4096, "e2e: iters %u", iters);
    char* r_end = strchr(combined + 2, ',');
    CKV(r_end, "e2e: sfirst r end");
    u32 cnlen = (u32)(r_end - (combined + 2));
    char cnbuf[96];
    memcpy(cnbuf, combined + 2, cnlen);
    cnbuf[cnlen] = 0;
    CKV(cnlen >= 18 && strncmp(cnbuf, cnc, 18) == 0, "e2e: cnonce prefix");

    u8 salted[32], ckey[32];
    a_scram_salted_password((const u8*)E2E_PASS, strlen(E2E_PASS),
                            salt, iters, salted);
    a_scram_client_key(salted, ckey);
    char cfinal[256];
    snprintf(cfinal, sizeof cfinal, "c=biws,r=%s", cnbuf);
    char authmsg[768];
    wn = snprintf(authmsg, sizeof authmsg, "%s,%s,%s",
                  cfirst + 3, combined, cfinal);
    CKV(wn > 0 && (u32)wn < sizeof authmsg, "e2e: authmsg");
    u8 proof[32];
    a_scram_client_proof(ckey, authmsg, (size_t)wn, proof);
    char pb64[64];
    b64e(proof, 32, pb64);
    strcat(cfinal, ",p=");
    strcat(cfinal, pb64);
    u32 cfl = (u32)strlen(cfinal);
    msg[0] = 'p';
    tb32(msg + 1, 4 + cfl);
    memcpy(msg + 5, cfinal, cfl);
    CKV(cwrite(cfd, msg, 5 + cfl) == 0, "e2e: send client-final");
    pump_settle(s);

    /* SASLFinal + Ok */
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read saslfinal");
    CKV(g_tag == 'R' && rb32(body) == 12, "e2e: sasl final code=%u", rb32(body));
    {
        char* vsig = (char*)body + 4;
        CKV(strncmp(vsig, "v=", 2) == 0, "e2e: v= marker");
        u8 sig[32];
        u32 siglen = 0;
        CKV(b64d(vsig + 2, (u32)strlen(vsig + 2), sig, &siglen) && siglen == 32,
           "e2e: sig decode %u", siglen);
        CKV(a_scram_client_verify_server_sig(salted, authmsg, (size_t)wn, sig)
           == 1, "e2e: server signature verify");
    }
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read ok");
    CKV(g_tag == 'R' && blen == 4 && rb32(body) == 0, "e2e: auth ok");
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read ready");
    CKV(g_tag == 'Z' && blen == 1 && body[0] == 'I', "e2e: ready after auth");
    return 0;
}

static int send_simple(int cfd, APgwireSession* s, const char* sql){
    u8 msg[1152];
    u32 ql = (u32)strlen(sql) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, sql, ql);
    if (cwrite(cfd, msg, 5 + ql)) return -1;
    pump_settle(s);
    return A_OK;
}

    /* read a full row-bearing SELECT result; asserts every row's v == want_v
 * when assert_v; returns the row count */
static int e2e_read_rows(int cfd, u64 want_v, int assert_v, u64* nrows){
    u8 body[4096];
    u32 blen;
    u64 n = 0;
    u64 wrong = 0;
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read T");
    CKV(g_tag == 'T', "e2e: want T got %c", g_tag);
    for (;;){
        CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read D/C");
        if (g_tag == 'C') break;
        CKV(g_tag == 'D', "e2e: want D got %c", g_tag);
        /* int16 ncols | per col: int32 len + bytes */
        CKV(blen >= 6 && body[0] == 0 && body[1] == 2, "e2e: D ncols");
        u32 off = 2;
        u32 kl = rb32(body + off);
        CKV(kl <= blen, "e2e: D klen");
        off += 4 + kl;
        CKV(off + 4 <= blen, "e2e: D vlen pos");
        u32 vl = rb32(body + off);
        CKV(vl <= blen, "e2e: D vlen");
        u64 v = 0;
        for (u32 i = 0; i < vl && i < 20; i++)
            v = v * 10 + (u64)(body[off + 4 + i] - '0');
        n++;
        if (assert_v && v != want_v) wrong++;
    }
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read Z");
    CKV(g_tag == 'Z' && blen == 1 && body[0] == 'I', "e2e: ready 'I'");
    *nrows = n;
    CKV(wrong == 0, "e2e: %llu rows with wrong tenant v", (unsigned long long)wrong);
    return 0;
}

static int part_c_e2e(void){
    AEnv* env = a_env_sim_new(g_seed, 991);
    CKV(env != NULL, "e2e: env");
    u16 port = pick_port();
    CKV(port != 0, "e2e: port");
    int lfd = env->tcp_listen(env, port);
    CKV(lfd >= 0, "e2e: listen");

    /* auth engine on the leader (rows ride the raft catalog path) */
    g_auth = a_auth_open(g_cnode[g_lead], g_ccat[g_lead]);
    CKV(g_auth != NULL, "e2e: auth open");
    a_auth_env(g_auth, g_cenv[g_lead]);
    u8 seed_a[32];
    CKV(a_auth_bootstrap(g_auth, "acme", "alice", "pw-e2e-a", seed_a) == A_OK,
       "e2e: bootstrap acme/alice");
    /* catalog discipline: the second bootstrap reads the id counters, so
     * the first bootstrap's rows must be APPLIED before it runs (poll
     * the counter between creates — the documented DDL rule) */
    {
        u64 ta, ua;
        u32 tries = 0;
        int ok = 0;
        for (; tries < 1500; tries++){
            if (a_auth_lookup(g_auth, "acme", "alice", &ta, &ua) == A_OK &&
                ta == 1 && ua == 1){ ok = 1; break; }
            m_step();
        }
        CKV(ok, "e2e: acme rows not committed (%u tries)", tries);
    }
    u8 seed_b[32];
    CKV(a_auth_bootstrap(g_auth, "globex", "bob", "pw-e2e-b", seed_b) == A_OK,
       "e2e: bootstrap globex/bob");
    {
        u64 ta, ua, tb, ub;
        u32 tries = 0;
        int ok = 0;
        for (; tries < 1500; tries++){
            if (a_auth_lookup(g_auth, "acme", "alice", &ta, &ua) == A_OK &&
                ta == 1 && ua == 1 &&
                a_auth_lookup(g_auth, "globex", "bob", &tb, &ub) == A_OK &&
                tb == 2 && ub == 2){ ok = 1; break; }
            m_step();
        }
        CKV(ok, "e2e: auth rows not committed (%u tries)", tries);
        /* the signing seed row submits AFTER its user row: drain the
         * FIFO before issuing tokens so seed_load cannot race the tail */
        m_pump(NULL, 200);
    }

    char tok_a[512], tok_b[512];
    u32 tlen_a = 0, tlen_b = 0;
    CKV(a_auth_token_issue(g_auth, 1, 1, 1, 3600ull * 1000ull,
                          tok_a, sizeof tok_a, &tlen_a) == A_OK,
       "e2e: issue alice token");
    CKV(a_auth_token_issue(g_auth, 2, 2, 1, 3600ull * 1000ull,
                          tok_b, sizeof tok_b, &tlen_b) == A_OK,
       "e2e: issue bob token");

    E2ECtx qctx;
    memset(&qctx, 0, sizeof qctx);
    qctx.auth = g_auth;
    qctx.cat  = g_ccat[g_lead];
    qctx.node = g_cnode[g_lead];
    qctx.env  = env;

    /* ---- session 1: SCRAM positive + tenant-token queries ---- */
    int cfd = -1;
    int sfd = pair_accept(env, lfd, port, &cfd);
    CKV(sfd >= 0 && cfd >= 0, "e2e: pair 1");
    APgwireSession* s = a_pgwire_session_new(g_cnode[g_lead], g_ccat[g_lead], env,
                                     sfd, e2e_query_fn, &qctx);
    CKV(s != NULL, "e2e: session 1");
    u8 salted[32], salt[16];
    scram_salt(E2E_USER, salt);
    a_scram_salted_password((const u8*)E2E_PASS, strlen(E2E_PASS),
                            salt, 4096, salted);
    CKV(a_pgwire_session_authenticate(s, E2E_USER, salted) == A_OK,
       "e2e: install verifier");
    qctx.fd = sfd;

    {
        u8 su[64];
        u32 n = build_startup(su, E2E_USER);
        CKV(cwrite(cfd, su, n) == 0, "e2e: send startup");
        pump_settle(s);
    }
    {
        ARng rng = a_rng_seed(g_seed ^ 0xE2E5, 31);
        CKV(scram_positive(cfd, s, &rng) == 0, "e2e: scram positive");
    }

    /* alice's token: sees ONLY tenant-1 rows end-to-end */
    qctx.token = tok_a; qctx.token_len = tlen_a;
    {
        u64 rows = 0;
        CKV(send_simple(cfd, s,
             "SELECT k, v FROM sec_kv WHERE k >= 0 AND k < 2000") == A_OK,
           "e2e: alice query");
        CKV(e2e_read_rows(cfd, 1, 1, &rows) == 0, "e2e: alice rows");
        CKV(rows == B_ROWS, "e2e: alice rows=%llu want %u",
           (unsigned long long)rows, B_ROWS);
    }
    /* point-scan a tenant-2 row with alice's token: RLS denies it */
    {
        u64 rows = 0;
        char sql[96];
        snprintf(sql, sizeof sql,
                 "SELECT k, v FROM sec_kv WHERE k = %llu",
                 (unsigned long long)(2 * 64 + 3));   /* tenant 2's row */
        CKV(send_simple(cfd, s, sql) == A_OK, "e2e: alice point query");
        CKV(e2e_read_rows(cfd, 0, 0, &rows) == 0, "e2e: alice point rows");
        CKV(rows == 0, "e2e: alice saw tenant-2 row (%llu rows)",
           (unsigned long long)rows);
    }
    /* the WRONG-TENANT token: bob (tenant 2) querying tenant-1 space */
    qctx.token = tok_b; qctx.token_len = tlen_b;
    {
        u64 rows = 0;
        CKV(send_simple(cfd, s,
             "SELECT k, v FROM sec_kv WHERE k >= 0 AND k < 2000") == A_OK,
           "e2e: bob query");
        CKV(e2e_read_rows(cfd, 2, 1, &rows) == 0, "e2e: bob rows");
        CKV(rows == B_ROWS, "e2e: bob rows=%llu want %u",
           (unsigned long long)rows, B_ROWS);
    }
    {
        u64 rows = 0;
        char sql[96];
        snprintf(sql, sizeof sql,
                 "SELECT k, v FROM sec_kv WHERE k = %llu",
                 (unsigned long long)(1 * 64 + 3));   /* tenant 1's row */
        CKV(send_simple(cfd, s, sql) == A_OK, "e2e: bob point query");
        CKV(e2e_read_rows(cfd, 0, 0, &rows) == 0, "e2e: bob point rows");
        CKV(rows == 0, "e2e: bob saw tenant-1 row (%llu rows)",
           (unsigned long long)rows);
    }
    /* garbage token: clean wire-level denial before planning */
    {
        u64 before_denied = qctx.denied;
        u8 body[512];
        u32 blen;
        qctx.token = "not.a.jwt";
        qctx.token_len = (u32)strlen(qctx.token);
        CKV(send_simple(cfd, s, "SELECT k, v FROM sec_kv WHERE k = 67") == A_OK,
           "e2e: garbage-token query");
        CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read E");
        CKV(g_tag == 'E', "e2e: want E got %c", g_tag);
        CKV(memmem(body, blen, "28000", 5) != NULL, "e2e: denial code");
        CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "e2e: read Z");
        CKV(g_tag == 'Z', "e2e: ready after denial");
        CKV(qctx.denied == before_denied + 1, "e2e: denial counted");
    }
    CKV(qctx.leaks == 0, "e2e: leaks=%llu", (unsigned long long)qctx.leaks);
    a_pgwire_session_free(s);           /* closes sfd */
    close(cfd);

    /* ---- sessions 2..N: garbage SASL auth-state-machine drive ---- */
    {
        ARng rng = a_rng_seed(g_seed ^ 0x6A6A, 41);
        u32 clean_errs = 0;
        for (u32 probe = 0; probe < 64; probe++){
            int cfd2 = -1;
            int sfd2 = pair_accept(env, lfd, port, &cfd2);
            CKV(sfd2 >= 0 && cfd2 >= 0, "e2e: sasl pair %u", probe);
            if (sfd2 < 0) break;
            APgwireSession* s2 = a_pgwire_session_new(NULL, NULL, env, sfd2,
                                              e2e_query_fn, &qctx);
            CKV(s2 != NULL, "e2e: sasl session %u", probe);
            u8 salted2[32];
            a_scram_salted_password((const u8*)E2E_PASS, strlen(E2E_PASS),
                                    salt, 4096, salted2);
            CKV(a_pgwire_session_authenticate(s2, E2E_USER, salted2) == A_OK,
               "e2e: sasl verifier %u", probe);
            {
                u8 su[64];
                u32 n = build_startup(su, E2E_USER);
                CKV(cwrite(cfd2, su, n) == 0, "e2e: sasl startup %u", probe);
                pump_settle(s2);
            }
            /* read the SASL mechanism advertisement */
            u8 body[512];
            u32 blen;
            CKV(read_frame(cfd2, body, sizeof body, &blen) == 0,
               "e2e: sasl R %u", probe);
            CKV(g_tag == 'R' && rb32(body) == 10,
               "e2e: sasl R code %u probe %u", rb32(body), probe);

            /* build the garbage probe */
            u8 msg[300];
            u32 n = 0;
            u32 shape = a_rng_below32(&rng, 6);
            if (probe & 1){
                /* garbage client-first: SASLResponse with random payload */
                msg[0] = 'p';
                u32 pl = 14 + 1 + a_rng_below32(&rng, 200);
                tb32(msg + 1, 4 + pl);
                memcpy(msg + 5, "SCRAM-SHA-256\0", 14);
                for (u32 i = 0; i + 14 < pl; i++)
                    msg[19 + i] = (u8)(1 + a_rng_next(&rng));
                n = 5 + pl;
            } else {
                /* valid client-first, garbage client-final */
                char cnc[25];
                for (u32 i = 0; i < 18; i++)
                    cnc[i] = B64A[a_rng_below32(&rng, 64)];
                cnc[18] = 0;
                char cfirst[96];
                int wn = snprintf(cfirst, sizeof cfirst, "n,,n=%s,r=%s",
                                  E2E_USER, cnc);
                u32 pl = 14 + (u32)wn;
                msg[0] = 'p';
                tb32(msg + 1, 4 + pl);
                memcpy(msg + 5, "SCRAM-SHA-256\0", 14);
                memcpy(msg + 19, cfirst, (u32)wn);
                n = 5 + pl;
                CKV(cwrite(cfd2, msg, n) == 0, "e2e: sasl cfirst %u", probe);
                pump_settle(s2);
                CKV(read_frame(cfd2, body, sizeof body, &blen) == 0,
                   "e2e: sasl cont %u", probe);
                CKV(g_tag == 'R' && rb32(body) == 11,
                   "e2e: sasl cont code %u probe %u", rb32(body), probe);
                /* garbage final: random attrs, bad base64, wrong nonce */
                char fin[200];
                u32 fl = 0;
                switch (shape){
                case 0:
                    fl = (u32)snprintf(fin, sizeof fin, "c=biws,r=WRONG,p=%s",
                                        "!!!!not-base64!!!!");
                    break;
                case 1:
                    fl = (u32)snprintf(fin, sizeof fin, "m=xyz,c=biws,r=x");
                    break;
                case 2: {   /* truncated proof */
                    for (u32 i = 0; i < 60; i++)
                        fin[i] = B64A[a_rng_below32(&rng, 64)];
                    fin[60] = 0;
                    fl = (u32)snprintf(fin, sizeof fin, "c=biws,r=%s,p=%s",
                                       cnc, "AAAA");
                    break;
                }
                default: {  /* pure random message bytes */
                    for (u32 i = 0; i < 40; i++)
                        fin[i] = (char)(u8)(1 + a_rng_next(&rng));
                    fl = 40;
                    break;
                }
                }
                msg[0] = 'p';
                tb32(msg + 1, 4 + fl);
                memcpy(msg + 5, fin, fl);
                n = 5 + fl;
            }
            CKV(cwrite(cfd2, msg, n) == 0, "e2e: sasl garbage %u", probe);
            pump_settle(s2);
            /* every probe must end in a clean wire ErrorResponse */
            CKV(read_frame(cfd2, body, sizeof body, &blen) == 0,
               "e2e: sasl err read %u", probe);
            CKV(g_tag == 'E', "e2e: sasl want E got %c (probe %u)",
               g_tag, probe);
            CKV(memmem(body, blen, "28", 2) != NULL,
               "e2e: sasl err code (probe %u)", probe);
            clean_errs++;
            a_pgwire_session_free(s2);
            close(cfd2);
        }
        CKV(clean_errs == 64, "e2e: sasl probes=%u", clean_errs);
    }

    env->tcp_close(env, lfd);
    a_auth_close(g_auth);
    g_auth = NULL;
    a_env_free(env);
    printf("part C: e2e rows=%llu leaks=%llu denials=%llu sasl-probes-clean=64\n",
           (unsigned long long)qctx.rows, (unsigned long long)qctx.leaks,
           (unsigned long long)qctx.denied);
    fflush(stdout);
    return 0;
}

/* ===================== PART E: v2.1 session-protocol security ============ */

/* the shared 2-node cluster (parts B/C) is live here; COPY/portals/
 * statements need node + catalog, so this section reuses it per the
 * file's contract note. */

/* v2.1 production counters (test-observable; not in frozen headers) */
extern u64 g_pgwire_exec_runs, g_pgwire_portal_replays;

static u64 g_tid_bulk;         /* sec_bulk: 200 rows, NO rls            */
static u64 g_band_bulk;

static void e_tb16(u8* p, u16 v){ p[0] = (u8)(v >> 8); p[1] = (u8)v; }

static int cond_bulk_table(void){
    ATableDef d;
    for (int i = 0; i < 2; i++)
        if (a_catalog_get(g_ccat[i], g_tid_bulk, &d) != A_OK) return 0;
    return 1;
}

/* cluster steps + session pump in one cadence (rows ride the raft) */
static void e_pump(APgwireSession* s, int iters){
    for (int i = 0; i < iters; i++){
        m_step();
        if (s) (void)a_pgwire_session_pump(s);
    }
}

/* trust session (no verifier installed): startup -> AuthenticationOk */
static int e_trust(AEnv* env, int lfd, u16 port, int* cfd_out,
                   APgwireSession** s_out){
    int cfd = -1;
    int sfd = pair_accept(env, lfd, port, &cfd);
    if (getenv("W4D_DEBUG"))
        fprintf(stderr, "[dbg] e_trust: pair_accept sfd=%d cfd=%d\n", sfd, cfd);
    CKV(sfd >= 0 && cfd >= 0, "pE: trust pair");
    if (sfd < 0) return 1;
    APgwireSession* s = a_pgwire_session_new(g_cnode[g_lead], g_ccat[g_lead],
                                       env, sfd, a_pgwire_default_query_fn,
                                       NULL);
    if (getenv("W4D_DEBUG"))
        fprintf(stderr, "[dbg] e_trust: session=%p\n", (void*)s);
    CKV(s != NULL, "pE: trust session");
    if (!s){ close(cfd); return 1; }
    u8 su[64];
    u32 n = build_startup(su, "gauntlet");
    CKV(cwrite(cfd, su, n) == 0, "pE: trust startup send");
    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] e_trust: startup sent\n");
    e_pump(s, 4);
    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] e_trust: pumped\n");
    u8 body[256];
    u32 blen;
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "pE: trust R");
    CKV(g_tag == 'R' && blen == 4 && rb32(body) == 0,
       "pE: trust auth ok tag=%c code=%u", g_tag, rb32(body));
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "pE: trust Z");
    CKV(g_tag == 'Z' && blen == 1 && body[0] == 'I', "pE: trust ready");
    /* bounded failure: a regression must PRINT, never hang the harness;
     * TCP_NODELAY: CopyData frames are small back-to-back writes — with
     * Nagle they stall behind delayed ACKs and the read hangs (found via
     * strace: 239 bytes parked seconds in the send queue) */
    {
        struct timeval tv = { 3, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        int nd = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof nd);
    }
    *cfd_out = cfd;
    *s_out = s;
    return 0;
}

/* ---- extended-protocol senders (msg build; pump is caller's) ---- */

static int e_send_parse(int cfd, const char* name, const char* sql){
    u8 msg[256];
    u32 o = 5;
    msg[0] = 'P';
    u32 nl = (u32)strlen(name);
    memcpy(msg + o, name, nl + 1); o += nl + 1;
    u32 ql = (u32)strlen(sql);
    memcpy(msg + o, sql, ql + 1); o += ql + 1;
    e_tb16(msg + o, 0); o += 2;               /* zero params */
    tb32(msg + 1, o - 1);
    return cwrite(cfd, msg, o);
}
static int e_send_bind(int cfd, const char* portal, const char* stmt){
    u8 msg[160];
    u32 o = 5;
    msg[0] = 'B';
    u32 pl = (u32)strlen(portal);
    memcpy(msg + o, portal, pl + 1); o += pl + 1;
    u32 sl = (u32)strlen(stmt);
    memcpy(msg + o, stmt, sl + 1); o += sl + 1;
    e_tb16(msg + o, 0); o += 2;               /* zero param formats  */
    tb32(msg + o, 0);  o += 4;                /* zero param values   */
    e_tb16(msg + o, 0); o += 2;               /* zero result formats */
    tb32(msg + 1, o - 1);
    return cwrite(cfd, msg, o);
}
static int e_send_exec(int cfd, const char* portal, u32 max_rows){
    u8 msg[96];
    u32 o = 5;
    msg[0] = 'E';
    u32 pl = (u32)strlen(portal);
    memcpy(msg + o, portal, pl + 1); o += pl + 1;
    tb32(msg + o, max_rows); o += 4;
    tb32(msg + 1, o - 1);
    return cwrite(cfd, msg, o);
}
static int e_send_sync(int cfd){
    u8 msg[5] = { 'S', 0, 0, 0, 4 };
    return cwrite(cfd, msg, 5);
}
/* one CopyData ('d') / CopyDone ('c') / CopyFail ('f') frame */
static int e_send_copydata(int cfd, const void* b, u32 n){
    u8 hdr[5];
    hdr[0] = 'd';
    tb32(hdr + 1, 4 + n);
    if (cwrite(cfd, hdr, 5)) return -1;
    return n ? cwrite(cfd, b, n) : 0;
}
static int e_send_copydone(int cfd){
    u8 msg[5] = { 'c', 0, 0, 0, 4 };
    return cwrite(cfd, msg, 5);
}
static int e_send_copyfail(int cfd, const char* reason){
    u8 msg[160];
    u32 rl = (u32)strlen(reason) + 1;
    msg[0] = 'f';
    tb32(msg + 1, 4 + rl);
    memcpy(msg + 5, reason, rl);
    return cwrite(cfd, msg, 5 + rl);
}

/* parse a text DataRow (2 cols) into (k,v) */
static int e_d_row(const u8* body, u32 blen, u64* k, u64* v){
    if (blen < 6 || body[0] != 0 || body[1] != 2) return -1;
    u32 kl = rb32(body + 2);
    if (kl > blen || 10 + kl > blen) return -1;
    u64 a = 0, b = 0;
    for (u32 i = 0; i < kl; i++)
        a = a * 10 + (u64)(body[6 + i] - '0');
    u32 vl = rb32(body + 6 + kl);
    if (6 + kl + 4 + vl > blen) return -1;
    for (u32 i = 0; i < vl; i++)
        b = b * 10 + (u64)(body[10 + kl + i] - '0');
    *k = a; *v = b;
    return 0;
}

/* probe one prepared statement by name: '2' BindComplete or 'E' 26000 */
static int e_bind_probe(int cfd, APgwireSession* s, const char* stmt,
                        int* ok_out, u32* err_code_hits){
    CKV(e_send_bind(cfd, "pv", stmt) == 0, "pE: probe bind send");
    e_pump(s, 3);
    u8 body[512];
    u32 blen;
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "pE: probe read");
    if (g_tag == '2'){
        *ok_out = 1;
    } else {
        CKV(g_tag == 'E', "pE: probe want 2/E got %c", g_tag);
        CKV(memmem(body, blen, "26000", 5) != NULL,
           "pE: probe error code (stmt %s)", stmt);
        (*err_code_hits)++;
        *ok_out = 0;
    }
    CKV(e_send_sync(cfd) == 0, "pE: probe sync");
    e_pump(s, 3);
    CKV(read_frame(cfd, body, sizeof body, &blen) == 0, "pE: probe Z");
    CKV(g_tag == 'Z', "pE: probe ready tag=%c", g_tag);
    return 0;
}

static int part_e_protocol(void){
    AEnv* env = a_env_sim_new(g_seed, 995);
    CKV(env != NULL, "pE: env");
    u16 port = pick_port();
    CKV(port != 0, "pE: port");
    int lfd = env->tcp_listen(env, port);
    CKV(lfd >= 0, "pE: listen");
    if (getenv("W4D_DEBUG")) { fprintf(stderr, "[dbg] pE: env+listen ok\n"); }

    /* E.0 the unprotected bulk table + 200 rows via the raft client path */
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "sec_bulk");
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CKV(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_bulk) == A_OK,
           "pE: create sec_bulk");
    }
    CKV(m_pump(cond_bulk_table, 2000) == 0, "pE: sec_bulk not committed");
    g_band_bulk = a_sql_band(g_tid_bulk);
    {
        u64 req = 1;
        for (u32 k = 0; k < 200; k++){
            int rc = a_node_client_submit(g_cnode[g_lead], 0x5EC5, req++,
                                          CL_OP_PUT, g_band_bulk | k,
                                          0x5ECB0000ull + k, NULL,
                                          seed_cb, NULL);
            CKV(rc == A_OK, "pE: bulk submit rc=%d", rc);
            if ((k & 15) == 15) m_step();
        }
        g_want_k = g_band_bulk | 199;
        g_want_v = 0x5ECB0000ull + 199;
        CKV(m_pump(cond_row_both, 4000) == 0, "pE: bulk rows not replicated");
    }
    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE.0 setup done\n");

    u8 body[8300];
    u32 blen;
    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE entering E.1\n");

    /* ---- E.1 prepared-statement cache exhaustion (LRU, 256 slots) ---- */
    {
        int cfd = -1;
        APgwireSession* s = NULL;
        CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: stmt session");
        if (s){
            u32 parses = 0, evicted = 0;
            /* 344 unique names: 300 fill + evict 44, then 44 more after
             * an LRU touch of s050 — eviction POSITION is the assertion */
            char name[16], sql[96];
            for (u32 batch = 0; batch < 344; batch += 43){
                for (u32 i = 0; i < 43 && batch + i < 344; i++){
                    snprintf(name, sizeof name, "s%03u", batch + i);
                    snprintf(sql, sizeof sql,
                             "SELECT k, v FROM sec_bulk WHERE k = %u",
                             (batch + i) % 20);
                    CKV(e_send_parse(cfd, name, sql) == 0,
                       "pE: parse send %u", batch + i);
                }
                e_pump(s, 4);
                for (u32 i = 0; i < 43 && batch + i < 344; i++){
                    CKV(read_frame(cfd, body, 512, &blen) == 0,
                       "pE: parse ack %u", batch + i);
                    if (g_tag != '1'){
                        CKV(0, "pE: parse ack tag=%c", g_tag);
                        return 1;
                    }
                    parses++;
                }
                if (batch == 258){     /* after s000..s301: touch s050 */
                    int ok = 0;
                    u32 hits = 0;
                    CKV(e_bind_probe(cfd, s, "s050", &ok, &hits) == 0,
                       "pE: touch s050");
                    CKV(ok, "pE: s050 resident at touch");
                }
            }
            CKV(parses == 344, "pE: parses=%u", parses);
            /* after 300: s000..s044 evicted (45 = 301-256); s045..s301
             * resident; the batch-258 touch refreshed s050's stamp, so
             * the final 43 parses evict s045..s049 + s051..s088 but
             * NOT s050 — eviction POSITION is the LRU proof */
            int ok = 0;
            u32 hits = 0;
            CKV(e_bind_probe(cfd, s, "s000", &ok, &hits) == 0, "pE: b s000");
            CKV(!ok, "pE: s000 must be evicted");
            CKV(e_bind_probe(cfd, s, "s043", &ok, &hits) == 0, "pE: b s043");
            CKV(!ok, "pE: s043 must be evicted");
            CKV(e_bind_probe(cfd, s, "s044", &ok, &hits) == 0, "pE: b s044");
            CKV(!ok, "pE: s044 must be evicted (first wave went past 43)");
            /* after the touch + 43 more parses: s050 survived (refresh),
             * s045..s049 + s051..s088 evicted, s089 + newest resident */
            CKV(e_bind_probe(cfd, s, "s045", &ok, &hits) == 0, "pE: b s045");
            CKV(!ok, "pE: s045 must be evicted post-refresh");
            CKV(e_bind_probe(cfd, s, "s050", &ok, &hits) == 0, "pE: b s050");
            CKV(ok, "pE: s050 survived the LRU refresh");
            CKV(e_bind_probe(cfd, s, "s051", &ok, &hits) == 0, "pE: b s051");
            CKV(!ok, "pE: s051 must be evicted post-refresh");
            CKV(e_bind_probe(cfd, s, "s088", &ok, &hits) == 0, "pE: b s088");
            CKV(!ok, "pE: s088 must be evicted post-refresh");
            CKV(e_bind_probe(cfd, s, "s089", &ok, &hits) == 0, "pE: b s089");
            CKV(ok, "pE: s089 resident post-refresh");
            CKV(e_bind_probe(cfd, s, "s343", &ok, &hits) == 0, "pE: b s343");
            CKV(ok, "pE: newest s343 resident");
            evicted = hits;
            CKV(evicted == 6, "pE: evicted probes=%u want 6", evicted);
            a_pgwire_session_free(s);
            close(cfd);
            printf("    pE.1: stmt cache: 344 parses, 6 evicted probes, "
                   "LRU refresh held\n");
            g_pass++;
        }
    }

    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE entering E.2\n");
    /* ---- E.2 portal suspension (resume-buffer replay) ---- */
    {
        int cfd = -1;
        APgwireSession* s = NULL;
        CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: portal session");
        if (s){
            CKV(e_send_parse(cfd, "ps",
                "SELECT k, v FROM sec_bulk WHERE k >= 0 AND k < 2048") == 0,
               "pE: portal parse send");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: parse ack");
            CKV(g_tag == '1', "pE: parse ack tag=%c", g_tag);
            CKV(e_send_bind(cfd, "pp", "ps") == 0, "pE: bind send");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: bind ack");
            CKV(g_tag == '2', "pE: bind ack tag=%c", g_tag);

            u8 seen[256];
            memset(seen, 0, sizeof seen);
            u64 rows = 0;
            int rounds = 0;
            int done = 0;
            u64 replays0 = g_pgwire_portal_replays;
            u64 runs0 = g_pgwire_exec_runs;
            for (int r = 0; r < 12 && !done; r++){
                CKV(e_send_exec(cfd, "pp", 50) == 0, "pE: exec send %d", r);
                e_pump(s, 6);
                for (int i = 0; i < 50; i++){
                    CKV(read_frame(cfd, body, 512, &blen) == 0,
                       "pE: D r%d.%d", r, i);
                    if (g_tag != 'D'){
                        CKV(g_tag == 'C' || g_tag == 's',
                           "pE: row terminator tag=%c", g_tag);
                        done = 1;
                        break;
                    }
                    u64 k = 0, v = 0;
                    CKV(e_d_row(body, blen, &k, &v) == 0, "pE: D parse");
                    CKV(k < 200, "pE: D key %llu", (unsigned long long)k);
                    CKV(!seen[k], "pE: D DUPLICATE key %llu",
                       (unsigned long long)k);
                    CKV(v == 0x5ECB0000ull + k,
                       "pE: D torn value k=%llu v=%llu",
                       (unsigned long long)k, (unsigned long long)v);
                    seen[k] = 1;
                    rows++;
                }
                if (done) break;
                rounds++;
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: s/C");
                if (g_tag == 'C'){ done = 1; break; }
                CKV(g_tag == 's' && blen == 0, "pE: suspend tag=%c", g_tag);
            }
            CKV(rows == 200, "pE: portal rows=%llu want 200",
               (unsigned long long)rows);
            for (u32 k = 0; k < 200; k++)
                if (!seen[k]){ CKV(0, "pE: portal MISSING key %u", k); break; }
            CKV(g_pgwire_exec_runs == runs0 + 1,
               "pE: portal re-executed (runs %llu)",
               (unsigned long long)g_pgwire_exec_runs);
            CKV(g_pgwire_portal_replays > replays0,
               "pE: no replay-buffer replays");
            a_pgwire_session_free(s);
            close(cfd);
            printf("    pE.2: portal: 200 rows over %d suspend rounds, "
                   "no dupes/missing\n", rounds);
            g_pass++;
        }
    }

    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE entering E.3\n");
    /* ---- E.3 kill -9 mid-portal: destroy the session mid-suspension ---- */
    {
        int cfd = -1;
        APgwireSession* s = NULL;
        CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: kill session");
        if (s){
            CKV(e_send_parse(cfd, "ps",
                "SELECT k, v FROM sec_bulk WHERE k >= 0 AND k < 2048") == 0,
               "pE: kill parse");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill ack");
            CKV(g_tag == '1', "pE: kill parse ack");
            CKV(e_send_bind(cfd, "pp", "ps") == 0, "pE: kill bind");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill b ack");
            CKV(g_tag == '2', "pE: kill bind ack");
            CKV(e_send_exec(cfd, "pp", 50) == 0, "pE: kill exec");
            e_pump(s, 6);
            for (int i = 0; i < 50; i++){
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill D");
                CKV(g_tag == 'D', "pE: kill D tag=%c", g_tag);
            }
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill s");
            CKV(g_tag == 's', "pE: kill suspended tag=%c", g_tag);
            /* KILL -9 the connection mid-suspension */
            a_pgwire_session_free(s);
            close(cfd);
            m_pump(NULL, 200);

            /* fresh session: the full 200-row set must be intact */
            int c2 = -1;
            APgwireSession* s2 = NULL;
            CKV(e_trust(env, lfd, port, &c2, &s2) == 0, "pE: post-kill sess");
            if (s2){
                CKV(send_simple(c2, s2,
                    "SELECT k, v FROM sec_bulk WHERE k >= 0 AND k < 2048")
                   == A_OK, "pE: post-kill query");
                e_pump(s2, 6);
                u8 seen[256];
                memset(seen, 0, sizeof seen);
                u64 rows = 0;
                CKV(read_frame(c2, body, 512, &blen) == 0, "pE: pk T");
                CKV(g_tag == 'T', "pE: pk rowdesc tag=%c", g_tag);
                for (;;){
                    CKV(read_frame(c2, body, 512, &blen) == 0,
                       "pE: post-kill frame");
                    if (g_tag == 'C') break;
                    CKV(g_tag == 'D', "pE: post-kill D tag=%c", g_tag);
                    u64 k = 0, v = 0;
                    CKV(e_d_row(body, blen, &k, &v) == 0, "pE: pk parse");
                    CKV(k < 200 && !seen[k], "pE: post-kill dup/oor %llu",
                       (unsigned long long)k);
                    CKV(v == 0x5ECB0000ull + k, "pE: post-kill torn v");
                    seen[k] = 1;
                    rows++;
                }
                CKV(read_frame(c2, body, 512, &blen) == 0, "pE: pk Z");
                CKV(g_tag == 'Z', "pE: pk ready");
                CKV(rows == 200, "pE: post-kill rows=%llu (partial data)",
                   (unsigned long long)rows);
                a_pgwire_session_free(s2);
                close(c2);
                printf("    pE.3: kill -9 mid-portal: 200 rows intact, "
                       "no partial data\n");
                g_pass++;
            }
        }
    }

    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE entering E.4\n");
    /* ---- E.4 COPY FROM STDIN: adversarial frames ---- */
    {
        int cfd = -1;
        APgwireSession* s = NULL;
        CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: copy session");
        if (s){
            u64 happy = 0, aborts = 0, dframes = 0;
            char tsv[256];

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4a\n");
            /* (a) happy path: 20 rows across 3 CopyData frames */
            if (getenv("W4D_DEBUG"))
                fprintf(stderr, "[dbg] pE E.4a: sending copy start\n");
            CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
               "pE: copy start");
            if (getenv("W4D_DEBUG"))
                fprintf(stderr, "[dbg] pE E.4a: start sent, pumping\n");
            e_pump(s, 3);
            if (getenv("W4D_DEBUG"))
                fprintf(stderr, "[dbg] pE E.4a: pumped, reading G\n");
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: read G");
            CKV(g_tag == 'G' && blen == 7 && body[0] == 0,
               "pE: CopyInResponse tag=%c blen=%u", g_tag, blen);
            CKV(((u8)body[1] << 8 | body[2]) == 2, "pE: copy ncols");
            for (u32 b = 0; b < 3; b++){
                u32 n = 0;
                for (u32 i = 0; i < 7; i++){
                    u64 k = 1000 + b * 7 + i;
                    n += (u32)snprintf(tsv + n, sizeof tsv - n,
                                      "%llu\t%llu\n",
                                      (unsigned long long)k,
                                      (unsigned long long)(0xC0FFEE00ull + k));
                }
                CKV(e_send_copydata(cfd, tsv, n) == 0, "pE: cd %u", b);
                e_pump(s, 4);
            }
            CKV(e_send_copydone(cfd) == 0, "pE: copydone");
            e_pump(s, 4);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: copy C");
            CKV(g_tag == 'C' && blen == 8 && memcmp(body, "COPY 21", 7) == 0,
               "pE: copy complete tag=%c blen=%u", g_tag, blen);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: copy Z");
            CKV(g_tag == 'Z', "pE: copy ready");
            happy += 21;
            g_want_k = g_band_bulk | 1019;
            g_want_v = 0xC0FFEE00ull + 1019;
            CKV(m_pump(cond_row_both, 4000) == 0,
               "pE: copy rows not committed");

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4b\n");
            /* (b) malformed battery: each starts a fresh copy, must end
             * in a clean 22P02/54000 ErrorResponse + usable session */
            static const char* bad_rows[] = {
                "12\txyz\n",       /* non-numeric value                */
                "\\N\t5\n",         /* NULL key (\N)                    */
                "1\t2\t3\n",        /* extra data after last column     */
                "1\t2\\q\n",        /* bad escape                       */
                "5\t6\0 7\n",      /* embedded NUL in field            */
                "\t9\n",            /* empty key field                  */
            };
            for (u32 sc = 0; sc < 6; sc++){
                CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
                   "pE: bad copy start %u", sc);
                e_pump(s, 3);
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: bad G");
                CKV(g_tag == 'G', "pE: bad G tag=%c", g_tag);
                if (sc < 4){
                    /* a VALID row first (accepted rows stay, documented) */
                    int n = snprintf(tsv, sizeof tsv, "%llu\t%llu\n",
                                     (unsigned long long)(1200 + sc),
                                     (unsigned long long)(0xAB0D0000ull + sc));
                    CKV(e_send_copydata(cfd, tsv, (u32)n) == 0,
                       "pE: good row %u", sc);
                    e_pump(s, 3);
                }
                u32 n;
                if (sc == 4){
                    u8 raw[16];
                    n = 0;
                    raw[n++] = '5'; raw[n++] = '\t';
                    raw[n++] = '6'; raw[n++] = 0;
                    raw[n++] = ' '; raw[n++] = '7';
                    raw[n++] = '\n';
                    CKV(e_send_copydata(cfd, raw, n) == 0, "pE: nul row");
                } else {
                    n = (u32)snprintf(tsv, sizeof tsv, "%s", bad_rows[sc]);
                    CKV(e_send_copydata(cfd, tsv, n) == 0, "pE: bad row %u", sc);
                }
                e_pump(s, 4);
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: bad E");
                CKV(g_tag == 'E', "pE: bad err tag=%c (sc %u)", g_tag, sc);
                CKV(memmem(body, blen, "22P02", 5) != NULL,
                   "pE: bad code sc=%u", sc);
                CKV(e_send_copydone(cfd) == 0, "pE: bad done %u", sc);
                e_pump(s, 3);
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: bad Z");
                CKV(g_tag == 'Z', "pE: bad ready tag=%c sc=%u", g_tag, sc);
                aborts++;
            }
            /* the good rows before each abort landed with exact values */
            for (u32 sc = 0; sc < 4; sc++){
                u64 v = 0;
                u64 k = g_band_bulk | (1200 + sc);
                CKV(a_db_get(a_node_db(g_cnode[0]), k, &v, 0) == A_OK
                 && v == 0xAB0D0000ull + sc,
                   "pE: pre-abort row %u torn", sc);
            }

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4c\n");
            /* (c) oversized row: 8300 bytes with no newline -> 54000 */
            CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
               "pE: big copy start");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: big G");
            memset(body, '7', 8300);
            CKV(e_send_copydata(cfd, body, 8300) == 0, "pE: big row send");
            e_pump(s, 5);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: big E");
            CKV(g_tag == 'E' && memmem(body, blen, "54000", 5) != NULL,
               "pE: row too long tag=%c", g_tag);
            CKV(e_send_copydone(cfd) == 0, "pE: big done");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: big Z");
            CKV(g_tag == 'Z', "pE: big ready");
            aborts++;

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4d\n");
            /* (d) truncated TSV: row split across frames + a final
             * unterminated row that CopyDone must DISCARD */
            CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
               "pE: split copy start");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: split G");
            CKV(e_send_copydata(cfd, "700\t", 4) == 0, "pE: split half1");
            e_pump(s, 3);
            CKV(e_send_copydata(cfd, "800\n", 4) == 0, "pE: split half2");
            e_pump(s, 3);
            CKV(e_send_copydata(cfd, "2003\t8", 7) == 0, "pE: unterminated");
            e_pump(s, 3);
            CKV(e_send_copydone(cfd) == 0, "pE: split done");
            e_pump(s, 4);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: split C");
            CKV(g_tag == 'C' && blen == 7 && memcmp(body, "COPY 1", 5) == 0,
               "pE: split count tag=%c blen=%u", g_tag, blen);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: split Z");
            happy++;
            {
                u64 v = 0;
                g_want_k = g_band_bulk | 700;
                g_want_v = 800;
                CKV(m_pump(cond_row_both, 3000) == 0, "pE: split row commit");
                CKV(a_db_get(a_node_db(g_cnode[0]), g_band_bulk | 2003,
                             &v, 0) == A_ERR_NOTFOUND,
                   "pE: unterminated row must be discarded");
            }

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4e\n");
            /* (e) CopyFail: clean 57014, then a Sync produces the 'Z' (the
             * engine sends only the ErrorResponse for CopyFail; the next
             * Sync returns the session to idle) */
            CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
               "pE: fail copy start");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: fail G");
            CKV(e_send_copyfail(cfd, "client changed its mind") == 0,
               "pE: copyfail send");
            e_pump(s, 4);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: fail E");
            CKV(g_tag == 'E' && memmem(body, blen, "57014", 5) != NULL,
               "pE: copyfail code tag=%c", g_tag);
            CKV(e_send_sync(cfd) == 0, "pE: copyfail sync");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: fail Z");
            CKV(g_tag == 'Z', "pE: copyfail ready");

            /* (e2) unexpected mid-COPY message: the backend kills the
             * connection exactly like the PG reference — clean error,
             * dead session, never a crash */
            CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
               "pE: kill2 start");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill2 G");
            CKV(g_tag == 'G', "pE: kill2 G tag=%c", g_tag);
            CKV(e_send_copydata(cfd, "1\t2\n", 5) == 0, "pE: kill2 row");
            e_pump(s, 3);
            {
                u8 qmsg[8] = { 'Q', 0, 0, 0, 5, 0 };
                CKV(cwrite(cfd, qmsg, 6) == 0, "pE: kill2 Q send");
            }
            e_pump(s, 4);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kill2 E");
            CKV(g_tag == 'E' && memmem(body, blen, "08P01", 5) != NULL,
               "pE: kill2 code tag=%c", g_tag);
            CKV(a_pgwire_session_pump(s) == A_ERR_CLOSED,
               "pE: kill2 session must be dead");
            a_pgwire_session_free(s);
            close(cfd);
            s = NULL;
            cfd = -1;
            /* fresh session for the readback */
            CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: kill2 re-trust");
            if (!s) return 1;
            aborts++;

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4f\n");
            /* (f) COPY TO STDOUT readback of the (a) rows */
            CKV(send_simple(cfd, s,
                "COPY (SELECT k, v FROM sec_bulk WHERE k >= 1000"
                " AND k < 1021) TO STDOUT") == A_OK, "pE: copyout start");
            e_pump(s, 6);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: out H");
            CKV(g_tag == 'H' && blen >= 5, "pE: CopyOutResponse tag=%c",
               g_tag);
            u8 seen[32];
            memset(seen, 0, sizeof seen);
            for (;;){
                CKV(read_frame(cfd, body, 8300, &blen) == 0, "pE: out frame");
                if (g_tag == 'c') break;
                CKV(g_tag == 'd', "pE: out d tag=%c", g_tag);
                dframes++;
                /* TSV rows: k\tv\n — verify every line's integrity */
                u32 off = 0;
                while (off < blen){
                    u64 k = 0, v = 0;
                    int nf = 0;
                    while (off < blen && body[off] != '\n'){
                        u64* dst = (nf == 0) ? &k : &v;
                        *dst = 0;
                        while (off < blen && body[off] != '\t'
                              && body[off] != '\n'){
                            *dst = *dst * 10
                                 + (u64)(body[off] - '0');
                            off++;
                        }
                        nf++;
                        if (off < blen && body[off] == '\t') off++;
                    }
                    off++;                      /* newline */
                    CKV(nf == 2, "pE: out fields=%d", nf);
                    CKV(k >= 1000 && k < 1021 && !seen[k - 1000],
                       "pE: out dup/oor k=%llu", (unsigned long long)k);
                    CKV(v == 0xC0FFEE00ull + k, "pE: out torn v");
                    if (k >= 1000 && k < 1021) seen[k - 1000] = 1;
                    happy++;
                }
            }
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: out C");
            CKV(g_tag == 'C' && blen == 8 && memcmp(body, "COPY 21", 7) == 0,
               "pE: out complete tag=%c", g_tag);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: out Z");
            CKV(g_tag == 'Z', "pE: out ready tag=%c", g_tag);
            for (u32 i = 0; i < 21; i++)
                if (!seen[i]){ CKV(0, "pE: out missing %u", i); break; }

            if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE at E.4g\n");
            /* (g) kill -9 mid-COPY: rows committed before the kill are
             * complete and exact; the rest never landed */
            {
                CKV(send_simple(cfd, s, "COPY sec_bulk FROM STDIN") == A_OK,
                   "pE: killcopy start");
                e_pump(s, 3);
                CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: kc G");
                CKV(g_tag == 'G', "pE: kc G tag=%c", g_tag);
                for (u32 i = 0; i < 5; i++){
                    int nlen = snprintf(tsv, sizeof tsv, "%llu\t%llu\n",
                                     (unsigned long long)(1100 + i),
                                     (unsigned long long)(0x5EC11D00ull + i));
                    CKV(e_send_copydata(cfd, tsv, (u32)nlen) == 0,
                       "pE: kc row %u", i);
                    e_pump(s, 8);       /* let each submit commit */
                }
                /* KILL -9 the connection mid-copy */
                a_pgwire_session_free(s);
                close(cfd);
                cfd = -1;
                s = NULL;
                m_pump(NULL, 400);
                u32 landed = 0;
                for (u32 i = 0; i < 5; i++){
                    u64 v0 = 0, v1 = 0;
                    int r0 = a_db_get(a_node_db(g_cnode[0]),
                                      g_band_bulk | (1100 + i), &v0, 0);
                    int r1 = a_db_get(a_node_db(g_cnode[1]),
                                      g_band_bulk | (1100 + i), &v1, 0);
                    CKV(r0 == r1, "pE: killcopy split-brain key %u", i);
                    if (r0 == A_OK){
                        CKV(v0 == 0x5EC11D00ull + i && v0 == v1,
                           "pE: killcopy TORN row %u (v=%llu)", i,
                           (unsigned long long)v0);
                        landed++;
                    }
                }
                CKV(landed <= 5, "pE: killcopy landed=%u", landed);
                printf("    pE.4: COPY frames: %llu rows in, %llu clean "
                       "aborts, %llu d-frames out, kill -9 mid-copy left "
                       "%u/5 complete rows\n",
                       (unsigned long long)happy,
                       (unsigned long long)aborts,
                       (unsigned long long)dframes, landed);
                g_pass++;
            }
        }
        if (s){ a_pgwire_session_free(s); }
        if (cfd >= 0) close(cfd);
    }

    if (getenv("W4D_DEBUG")) fprintf(stderr, "[dbg] pE entering E.5\n");
    /* ---- E.5 session-level RLS fail-closed (wire paths) ---- */
    {
        int cfd = -1;
        APgwireSession* s = NULL;
        CKV(e_trust(env, lfd, port, &cfd, &s) == 0, "pE: rls session");
        if (s){
            /* simple 'Q' over the RLS tenant table: zero rows */
            CKV(send_simple(cfd, s,
                "SELECT k, v FROM sec_kv WHERE k >= 0 AND k < 2000") == A_OK,
               "pE: rls Q");
            e_pump(s, 5);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls T");
            CKV(g_tag == 'T', "pE: rls rowdesc tag=%c", g_tag);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls C");
            CKV(g_tag == 'C' && memcmp(body, "SELECT 0", 7) == 0,
               "pE: rls simple leak: %.8s", (char*)body);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls Z");
            /* portal Execute path: zero rows too */
            CKV(e_send_parse(cfd, "pr",
                "SELECT k, v FROM sec_kv WHERE k >= 0 AND k < 2000") == 0,
               "pE: rls parse");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls p1");
            CKV(g_tag == '1', "pE: rls parse ack");
            CKV(e_send_bind(cfd, "pz", "pr") == 0, "pE: rls bind");
            e_pump(s, 3);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls p2");
            CKV(g_tag == '2', "pE: rls bind ack");
            CKV(e_send_exec(cfd, "pz", 1000) == 0, "pE: rls exec");
            e_pump(s, 6);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls pC");
            CKV(g_tag == 'C' && memcmp(body, "SELECT 0", 7) == 0,
               "pE: rls portal leak: %.8s", (char*)body);
            /* COPY TO STDOUT cannot bypass RLS either */
            CKV(send_simple(cfd, s,
                "COPY (SELECT k, v FROM sec_kv) TO STDOUT") == A_OK,
               "pE: rls copyout");
            e_pump(s, 6);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls H");
            CKV(g_tag == 'H', "pE: rls copyout H tag=%c", g_tag);
            CKV(read_frame(cfd, body, 8300, &blen) == 0, "pE: rls c");
            CKV(g_tag == 'c', "pE: rls copyout done tag=%c", g_tag);
            CKV(read_frame(cfd, body, 512, &blen) == 0, "pE: rls CC");
            CKV(g_tag == 'C' && memcmp(body, "COPY 0", 5) == 0,
               "pE: rls copyout leak: %.7s", (char*)body);
            a_pgwire_session_free(s);
            close(cfd);
            printf("    pE.5: RLS through the wire: simple/portal/COPY-OUT "
                   "all zero rows (cross-tenant blocked)\n");
            g_pass++;
        }
    }

    env->tcp_close(env, lfd);
    a_env_free(env);
    return 0;
}

/* ===================== PART F: edge-function security ==================== */

/* minimal module builder (the test_edge.c assembler pattern) */
typedef struct { u8 b[512]; u32 n; } FMod;
static void fmb8(FMod* m, u8 v){ if (m->n < sizeof m->b) m->b[m->n++] = v; }
static void fmbraw(FMod* m, const void* p, u32 n){
    if (m->n + n > sizeof m->b) n = sizeof m->b - m->n;
    memcpy(m->b + m->n, p, n);
    m->n += n;
}
static void fmbuleb(FMod* m, u32 v){
    do { u8 x = (u8)(v & 0x7F); v >>= 7; if (v) x |= 0x80; fmb8(m, x);
    } while (v);
}
static void fmbsec(FMod* m, u8 id, const FMod* body){
    fmb8(m, id);
    fmbuleb(m, body->n);
    fmbraw(m, body->b, body->n);
}
static void fmbtype(FMod* m, u32 np, const u8* params, u32 nr){
    FMod t;
    memset(&t, 0, sizeof t);
    fmbuleb(&t, 1);
    fmb8(&t, 0x60);
    fmbuleb(&t, np);
    for (u32 i = 0; i < np; i++) fmb8(&t, params[i]);
    fmbuleb(&t, nr);
    for (u32 i = 0; i < nr; i++) fmb8(&t, params[0 + np + i]);
    fmbsec(m, 1, &t);
}

/* (i64)->i64 identity: export "ret1" — the RLS-block test vehicle */
static void f_build_ret1(FMod* m, u8 constval){
    FMod s;
    u8 sig[2] = { 0x7E, 0x7E };
    memset(m, 0, sizeof *m);
    fmbraw(m, "\x00" "asm\x01\x00\x00\x00", 8);
    fmbtype(m, 1, sig, 1);
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmb8(&s, 0); fmbsec(m, 3, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmbuleb(&s, 4);
      fmbraw(&s, "ret1", 4);
      fmb8(&s, 0); fmb8(&s, 0); fmbsec(m, 7, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1);
      { FMod b; memset(&b, 0, sizeof b);
        fmb8(&b, 0);                     /* 0 local groups */
        fmb8(&b, 0x20); fmb8(&b, 0);     /* local.get 0    */
        if (constval){                    /* optional retouch for new bytes */
            fmb8(&b, 0x42); fmb8(&b, 0); /* i64.const 0    */
            fmb8(&b, 0x7C);              /* i64.add        */
        }
        fmb8(&b, 0x0B);
        fmbuleb(&s, b.n); fmbraw(&s, b.b, b.n); }
      fmbsec(m, 10, &s); }
}

/* 3-arg import caller (the WRITE-class smuggler): import "alecto"."sqludf"
 * declared ()->() , defined (i64,i64,i64)->i64, export "imp" fidx 1 */
static void f_build_imp(FMod* m, u8 constval){
    FMod s;
    u8 sig3[3] = { 0x7E, 0x7E, 0x7E };
    memset(m, 0, sizeof *m);
    fmbraw(m, "\x00" "asm\x01\x00\x00\x00", 8);
    { memset(&s, 0, sizeof s); fmbuleb(&s, 2);   /* 2 types            */
      fmb8(&s, 0x60); fmbuleb(&s, 0); fmbuleb(&s, 0);   /* t0: ()->()  */
      fmb8(&s, 0x60); fmbuleb(&s, 3);
      fmbraw(&s, sig3, 3); fmbuleb(&s, 1); fmb8(&s, 0x7E); /* t1:(eee)->e */
      fmbsec(m, 1, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1);   /* 1 import            */
      fmbuleb(&s, 7); fmbraw(&s, "alecto", 7);
      fmbuleb(&s, 6); fmbraw(&s, "sqludf", 6);
      fmb8(&s, 0); fmbuleb(&s, 0);
      fmbsec(m, 2, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmbuleb(&s, 1);
      fmbsec(m, 3, &s); }                        /* func0: type 1       */
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmbuleb(&s, 3);
      fmbraw(&s, "imp", 3); fmb8(&s, 0); fmb8(&s, 1); fmbsec(m, 7, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1);
      { FMod b; memset(&b, 0, sizeof b);
        fmb8(&b, 0);                            /* 0 local groups       */
        fmb8(&b, 0x42); fmb8(&b, constval);    /* i64.const <constval> */
        fmb8(&b, 0x10); fmb8(&b, 0);           /* call 0 (the import)  */
        fmb8(&b, 0x0B);
        fmbuleb(&s, b.n); fmbraw(&s, b.b, b.n); }
      fmbsec(m, 10, &s); }
}

/* (k,v,arg : i64) -> i64 : v > 100 ? 1 : 0 — the pure validator */
static void f_build_vd(FMod* m){
    FMod s;
    u8 sig[4] = { 0x7E, 0x7E, 0x7E, 0x7E };
    memset(m, 0, sizeof *m);
    fmbraw(m, "\x00" "asm\x01\x00\x00\x00", 8);
    fmbtype(m, 3, sig, 1);
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmb8(&s, 0); fmbsec(m, 3, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1); fmbuleb(&s, 2);
      fmbraw(&s, "vd", 2); fmb8(&s, 0); fmb8(&s, 0); fmbsec(m, 7, &s); }
    { memset(&s, 0, sizeof s); fmbuleb(&s, 1);
      { FMod b; memset(&b, 0, sizeof b);
        fmb8(&b, 0);
        fmb8(&b, 0x20); fmb8(&b, 1);            /* local.get 1 (v)      */
        fmb8(&b, 0x42); fmb8(&b, 0xE4); fmb8(&b, 0x00);  /* i64.const 100 */
        fmb8(&b, 0x55);                         /* i64.gt_s             */
        fmb8(&b, 0x0B);
        fmbuleb(&s, b.n); fmbraw(&s, b.b, b.n); }
      fmbsec(m, 10, &s); }
}

static void f_host_noop(void* ctx, const u64* args, u32 nargs,
                        u64* rets, u32 nrets){
    (void)ctx;
    u64 acc = 0;
    for (u32 i = 0; i < nargs; i++) acc += args[i] + 1;
    if (nrets) rets[0] = acc;
}

typedef struct FSink {
    u64 k[64], v[64];
    u32 n;
} FSink;
static int f_sink(void* c, const AExecOut* b){
    FSink* s = (FSink*)c;
    for (u32 i = 0; i < b->n; i++){
        if (s->n < 64){ s->k[s->n] = b->rows[i].key;
                        s->v[s->n] = b->rows[i].val; s->n++; }
    }
    return 0;
}

/* the validator hook: a_edge_call failure = REJECT (fail-closed loudly) */
static AEdge* f_edge;
static int f_vhook(void* ctx, u64 key, u64 val, u64 arg){
    (void)ctx;
    u64 args[3] = { key, val, arg };
    u64 r = 0;
    int rc = a_edge_call(f_edge, (const char*)ctx, args, 3, &r, 1);
    if (rc != A_OK) return 1;          /* loud reject, never silent allow */
    return (int)r;
}

static u64 g_tid_els, g_tid_elr;     /* edge_open / edge_rls table ids */

static int part_f_edge(void){
    /* data plane: a standalone db (the blob store's wave-3 write path);
     * registry: the shared cluster catalog (rows ride the raft) */
    AEnv* senv = a_env_sim_new(g_seed, 997);
    CKV(senv != NULL, "pF: env");
    ADbCfg dcfg;
    memset(&dcfg, 0, sizeof dcfg);
    dcfg.pool_pages = 512;
    dcfg.retain_versions = 8;
    dcfg.ckpt_wal_bytes = 1ull << 24;
    dcfg.raft_mode = 0;
    ADb* db = a_db_open(senv, "/sec-edge-db", &dcfg);
    CKV(db != NULL, "pF: standalone db");

    AWasmHost* host = a_wasm_host_new();
    CKV(host != NULL, "pF: host");
    /* the imp module declares its import as type ()->() — the registry
     * entry must match the declared arity (wasm_vm.c checks at load) */
    CKV(a_wasm_host_add(host, "alecto", "sqludf", 0, 0,
                        f_host_noop, NULL) == A_OK, "pF: host import");

    /* catalog tables: edge_open (no policy) + edge_rls (tenancy policy).
     * CATALOG DISCIPLINE (the documented auth-bootstrap rule): a create
     * reads the id counter, and the counter row applies ASYNC through
     * raft — a second create before the first's rows are applied reads
     * the SAME counter and both tables land on the same id (observed:
     * tid 3 twice, the second clobbering the first). Poll the counter
     * via the planner's own resolution path (lookup-by-name) between
     * creates. */
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "edge_open");
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CKV(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_els) == A_OK,
           "pF: create edge_open");
        {
            ATableDef chk;
            u32 tries = 0;
            int ok = 0;
            for (; tries < 2000; tries++){
                if (a_catalog_lookup(g_ccat[g_lead], "edge_open", &chk)
                        == A_OK){ ok = 1; break; }
                m_step();
            }
            CKV(ok, "pF: edge_open not committed (%u tries)", tries);
        }
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "edge_rls");
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CKV(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_elr) == A_OK,
           "pF: create edge_rls");
        {
            ATableDef chk;
            u32 tries = 0;
            int ok = 0;
            for (; tries < 2000; tries++){
                if (a_catalog_lookup(g_ccat[g_lead], "edge_rls", &chk)
                        == A_OK){ ok = 1; break; }
                m_step();
            }
            CKV(ok, "pF: edge_rls not committed (%u tries)", tries);
        }
        /* RLS tenancy policy on edge_rls (the catalog meta path) */
        ARlsPolicy* p = NULL;
        CKV(a_rls_parse("auth.tenant_id() = val", &p) == A_OK && p,
           "pF: parse policy");
        u8 blob[512];
        u32 len = a_rls_encode(p, blob, sizeof blob);
        CKV(len > 0, "pF: encode policy");
        CKV(a_catalog_put_meta(g_ccat[g_lead], g_tid_elr, A_CAT_META_RLS, 0,
                               blob, len) == A_OK, "pF: install policy");
        a_rls_free(p);
        {
            u32 tries = 0;
            int ok = 0;
            for (; tries < 2000; tries++){
                u8 b[512]; u32 l = 0;
                if (a_catalog_get_meta(g_ccat[g_lead], g_tid_elr,
                                      A_CAT_META_RLS, 0,
                                      b, sizeof b, &l) == A_OK && l){
                    ok = 1; break;
                }
                m_step();
            }
            CKV(ok, "pF: edge tables/policy not committed");
        }
    }

    /* seed the data plane: 8 rows per table at their bands */
    u64 band_open = a_sql_band(g_tid_els);
    u64 band_rls = a_sql_band(g_tid_elr);
    {
        AWalOp ops[16];
        for (u32 i = 0; i < 8; i++){
            ops[i].op = AWAL_PUT;
            ops[i].k = band_open | i;
            ops[i].v = 1000 + i;
            ops[i].client = 0;
            ops[i].req = 0;
        }
        u64 tx;
        CKV(a_db_commit(db, 8, ops, &tx) == A_OK, "pF: seed edge_open");
        for (u32 i = 0; i < 8; i++){
            ops[i].op = AWAL_PUT;
            ops[i].k = band_rls | i;
            ops[i].v = 1 + (i & 1);        /* tenants 1 and 2 */
            ops[i].client = 0;
            ops[i].req = 0;
        }
        CKV(a_db_commit(db, 8, ops, &tx) == A_OK, "pF: seed edge_rls");
    }

    FMod m_ret1, m_imp, m_imp2, m_vd;
    f_build_ret1(&m_ret1, 0);
    f_build_imp(&m_imp, 7);
    f_build_imp(&m_imp2, 9);          /* different bytes: fresh blob id */
    f_build_vd(&m_vd);

    AEdge* e = a_edge_open(db, g_ccat[g_lead], host);
    CKV(e != NULL, "pF: edge open");
    f_edge = e;

    if (getenv("W4D_DEBUG")){
        /* registry sanity when triaging: modules must load standalone */
        AWasm* dbg = a_wasm_load(host, m_ret1.b, m_ret1.n, 10000);
        printf("pF dbg: ret1 load=%s\n", dbg ? "OK" : "FAIL");
        if (dbg) a_wasm_free(dbg);
    }

    {
        int r1 = a_edge_register(e, "ret1", m_ret1.b, m_ret1.n, 10000, 1, 1);
        int rv = a_edge_register(e, "vd", m_vd.b, m_vd.n, 10000, 3, 1);
        int ri = a_edge_register(e, "imp", m_imp.b, m_imp.n, 10000, 3, 1);
        CKV(r1 == A_OK, "pF: register ret1 rc=%d", r1);
        CKV(rv == A_OK, "pF: register vd rc=%d", rv);
        CKV(ri == A_OK, "pF: register imp (WRITE class) rc=%d", ri);
    }

    /* ---- F.1 cross-tenant edge_fn blocked ---- */
    {
        AEdgeFn info;
        CKV(a_edge_lookup(e, "ret1", &info) == A_OK, "pF: lookup ret1");
        CKV(info.import_class == A_EDGE_WRITE, "pF: fresh class");
        /* the bridge flows over the UNPROTECTED table */
        {
            u64 pa = 5, pr = 0;
            int drc = a_edge_call(e, "ret1", &pa, 1, &pr, 1);
            if (getenv("W4D_DEBUG"))
                printf("pF dbg: direct ret1 call rc=%d r=%llu\n",
                       drc, (unsigned long long)pr);
        }
        FSink s;
        memset(&s, 0, sizeof s);
        int rc = a_edge_sql(e, db, 0, "SELECT edge_fn('ret1', v) FROM edge_open",
                            f_sink, &s);
        CKV(rc == A_OK, "pF: edge_sql open rc=%d", rc);
        CKV(s.n == 8, "pF: edge_open rows=%u want 8", s.n);
        u32 bad = 0;
        for (u32 i = 0; i < s.n; i++)
            if (s.v[i] != 1000 + s.k[i]) bad++;
        CKV(bad == 0, "pF: edge_open values wrong (%u)", bad);
        /* the RLS-tenanted table: ZERO rows through the bridge — no
         * session claims exist on this path, so cross-tenant rows are
         * unreachable (fail-closed), never leaked */
        memset(&s, 0, sizeof s);
        rc = a_edge_sql(e, db, 0, "SELECT edge_fn('ret1', v) FROM edge_rls",
                        f_sink, &s);
        CKV(rc == A_OK, "pF: edge_sql rls rc=%d", rc);
        CKV(s.n == 0, "pF: RLS BYPASS via edge_fn: %u rows leaked", s.n);
        /* the registry itself is healthy: direct calls still work */
        u64 a = 77, r = 0;
        CKV(a_edge_call(e, "ret1", &a, 1, &r, 1) == A_OK && r == 77,
           "pF: direct ret1 call r=%llu", (unsigned long long)r);
        printf("    pF.1: edge_fn over RLS table: 0 rows (blocked); "
               "unprotected: 8 rows\n");
        g_pass++;
    }

    /* ---- F.2 pure-mode enforcement + validator bypass attempts ---- */
    {
        AEdgeFn info;
        /* the WRITE-class module with imports runs under the full host */
        u64 args[3] = { 1, 2, 3 }, r = 0;
        CKV(a_edge_call(e, "imp", args, 3, &r, 1) == A_OK,
           "pF: imp runs under WRITE class");
        /* stamp it as a validator: class flips PURE */
        CKV(a_edge_set_validator(e, "imp", f_vhook, (void*)"imp", 0) == A_OK,
           "pF: stamp imp pure");
        CKV(a_edge_lookup(e, "imp", &info) == A_OK, "pF: lookup imp");
        CKV(info.import_class == A_EDGE_PURE, "pF: imp not stamped pure");
        /* pure-mode enforcement: the import is unresolvable under the
         * empty host — the load fails LOUDLY, never executes */
        r = 0;
        CKV(a_edge_call(e, "imp", args, 3, &r, 1) == A_ERR_NOTFOUND,
           "pF: WRITE-class import in a validator must fail loudly");
        /* the validator wrapper rejects (fail-closed), never allows */
        CKV(f_vhook((void*)"imp", 1, 50, 0) != 0,
           "pF: validator must reject when the module cannot run");
        /* BYPASS ATTEMPT 1: re-register fresh bytes under the name —
         * the PURE stamp must survive replacement */
        CKV(a_edge_register(e, "imp", m_imp2.b, m_imp2.n, 10000, 3, 1)
           == A_OK, "pF: imp re-register");
        CKV(a_edge_lookup(e, "imp", &info) == A_OK, "pF: relookup imp");
        CKV(info.import_class == A_EDGE_PURE,
           "pF: BYPASS: re-registration flipped the class back");
        r = 0;
        CKV(a_edge_call(e, "imp", args, 3, &r, 1) == A_ERR_NOTFOUND,
           "pF: BYPASS: re-registered imp still runs");
        CKV(f_vhook((void*)"imp", 1, 50, 0) != 0,
           "pF: BYPASS: validator still rejects");
        /* BYPASS ATTEMPT 2: through the SQL bridge — the bridge's
         * signature gate rejects 3-arg functions (not SQL-callable,
         * documented) before any invocation — even louder than a
         * pure-host load failure */
        FSink s;
        memset(&s, 0, sizeof s);
        CKV(a_edge_sql(e, db, 0, "SELECT edge_fn('imp', v) FROM edge_open",
                       f_sink, &s) == A_ERR_TOOBIG,
           "pF: BYPASS: SQL bridge over imp must fail loudly");
        /* the genuinely-pure validator: loads, allows v<=100, rejects */
        CKV(a_edge_set_validator(e, "vd", f_vhook, (void*)"vd", 0) == A_OK,
           "pF: set vd validator");
        CKV(a_edge_lookup(e, "vd", &info) == A_OK, "pF: lookup vd");
        CKV(info.import_class == A_EDGE_PURE, "pF: vd pure");
        CKV(f_vhook((void*)"vd", 5, 90, 0) == 0, "pF: vd allows v=90");
        CKV(f_vhook((void*)"vd", 5, 500, 0) == 1, "pF: vd rejects v=500");
        printf("    pF.2: validator bypass: re-register keeps PURE; pure "
               "module allow/reject correct\n");
        g_pass++;
    }

    /* ---- F.3 registry reopen (registrations ride the raft path) ---- */
    {
        m_pump(NULL, 600);
        a_edge_close(e);
        AEdge* e2 = a_edge_open(db, g_ccat[g_lead], host);
        CKV(e2 != NULL, "pF: reopen registry");
        if (e2){
            AEdgeFn info;
            CKV(a_edge_lookup(e2, "ret1", &info) == A_OK,
               "pF: ret1 survives reopen");
            CKV(a_edge_lookup(e2, "vd", &info) == A_OK,
               "pF: vd survives reopen");
            CKV(info.import_class == A_EDGE_PURE,
               "pF: vd class survives reopen");
            CKV(a_edge_lookup(e2, "imp", &info) == A_OK,
               "pF: imp survives reopen");
            CKV(info.import_class == A_EDGE_PURE,
               "pF: imp class survives reopen");
            u64 a = 42, r = 0;
            CKV(a_edge_call(e2, "ret1", &a, 1, &r, 1) == A_OK && r == 42,
               "pF: reopened call");
            a_edge_close(e2);
        }
        /* e is dangling-closed above; keep f_edge pointed at nothing */
        f_edge = NULL;
        printf("    pF.3: registry reopen: names + classes persisted\n");
        g_pass++;
    }
    a_wasm_host_free(host);
    a_db_close(db);
    a_env_free(senv);
    return 0;
}

/* ===================== main ===================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);   /* pipe-friendly: section markers */

    printf("test_sim_sec: seed=%llu (wave 4D)\n",
           (unsigned long long)g_seed);

    /* PART A: pure in-memory fuzz (bulk) */
    char rep1[224], rep2[224];
    if (workload_drive(g_seed, "A", rep1, sizeof rep1) != 0){
        printf("test_sim_sec: %u/%u passed\n", g_pass, g_pass + g_fail);
        return g_fail ? 1 : 0;
    }
    printf("ok  part A: workload fuzz (rls+pg+http+ws+wasm)\n"); g_pass++;

    /* PART B + C share one cluster */
    if (b_cluster_setup() != 0){
        printf("test_sim_sec: %u/%u passed\n", g_pass, g_pass + g_fail);
        return g_fail ? 1 : 0;
    }
    if (part_b_sql() != 0){
        /* failures already counted; fall through to teardown+report */
    } else {
        printf("ok  part B: SQL-level RLS pass (planner+executor+claims)\n");
        g_pass++;
    }
    if (part_c_e2e() != 0){
    } else {
        printf("ok  part C: loopback E2E (SCRAM + tenant-token RLS denial)\n");
        g_pass++;
    }

    /* v2.1 wave-4 surfaces on the same shared cluster */
    if (part_e_protocol() != 0){
        /* failures already counted; fall through to teardown+report */
    } else {
        printf("ok  part E: v2.1 protocol security (stmt LRU, portals, "
               "COPY frames, kill -9, wire RLS)\n");
        g_pass++;
    }
    if (part_f_edge() != 0){
    } else {
        printf("ok  part F: edge security (RLS-blocked edge_fn, validator "
               "bypass, pure mode)\n");
        g_pass++;
    }

    /* cluster teardown */
    a_auth_close(g_auth);           /* NULL-safe if C failed early */
    for (int i = 0; i < 2; i++){
        if (g_ccat[i]) a_catalog_close(g_ccat[i]);
        if (g_cnode[i]) a_node_close(g_cnode[i]);
        if (g_cenv[i]) a_env_free(g_cenv[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh].buf); g_mqh++; }

    /* PART D: determinism — byte-identical report on a full rerun */
    if (workload_drive(g_seed, "D", rep2, sizeof rep2) != 0){
        printf("test_sim_sec: %u/%u passed\n", g_pass, g_pass + g_fail);
        return g_fail ? 1 : 0;
    }
    CK(strcmp(rep1, rep2) == 0, "part D: report drift\n  A: %s\n  D: %s",
       rep1, rep2);
    printf("ok  part D: determinism (identical reports)\n"); g_pass++;

    printf("test_sim_sec: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

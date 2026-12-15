/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_triggers.c — alpha wave-3 WASM-trigger gate (the reactive-data
 * mission's P2 battery).
 *
 * The mission law under test (sql.h's trigger block):
 *   - DDL: CREATE TRIGGER name AFTER INSERT ON table FOR EACH ROW
 *     EXECUTE edge_function 'fn' / DROP TRIGGER name (the parse + the
 *     registry);
 *   - THE FIRE PATH: on the standalone commit path, every PUT to a
 *     trigger-registered table's band invokes the registered edge
 *     function with (logical key, value) via the UNTOUCHED VM
 *     (a_wasm_call — only call-site glue);
 *   - the function may READ (trig_read: pre-batch state) and WRITE
 *     (trig_write) through the SAME a_db_commit — SAME TRANSACTION,
 *     SAME ATOMICITY (the 17/17 law extended: the trigger's writes are
 *     crash-atomic with the triggering batch);
 *   - the function may VETO (nonzero return -> A_ERR_BUSY, NOTHING
 *     staged, the caller's retry is clean);
 *   - THE RECURSION BOUND: trigger-produced writes fire triggers in
 *     turn; the chain caps at A_TRG_DEPTH_MAX rounds and fails
 *     A_ERR_TOOBIG past it — a trigger writing its own table loops to
 *     the cap, never forever;
 *   - the DDL lifecycle (create fires, drop stops, recreate fires).
 *
 * Sections:
 *   1. parse gate (the grammar + pre-feature shapes)
 *   2. module corpus (hand-assembled WASM, the test_edge builder law)
 *   3. registry DDL (validation, count/get, duplicate refusal, drop)
 *   4. fire-on-insert + read/write through the same tx
 *   5. the atomicity (17/17 extension: AS OF visibility + recovery)
 *   6. the veto (A_ERR_BUSY, nothing staged, clean retry)
 *   7. the recursion cap (unbounded self-write -> TOOBIG; bounded
 *      cascade terminates inside the cap)
 *   8. the DDL lifecycle + unwire
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "sql.h"
#include "cluster.h"
#include "edge.h"
#include "wasm_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* plan.c's exported row-band function (the exec.c declaration law) */
extern u64 a_sql_band(u64 table_id);

static u64 g_seed = 0x7A61;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)

/* ===================== 1. the parse gate ================================ */

static int t_parse(void){
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;

    const char* q =
        "CREATE TRIGGER tcopy AFTER INSERT ON docs "
        "FOR EACH ROW EXECUTE edge_function 'copyz'";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "trigger parse: %s", err);
    CK(st->kind == SQL_CREATE_TRIGGER, "kind");
    CK(strcmp(st->table, "tcopy") == 0, "trigger name in s->table");
    CK(st->from_table && st->from_table->col &&
       strcmp(st->from_table->col, "docs") == 0, "ON table in from_table");
    CK(st->trig_fn && strcmp(st->trig_fn, "copyz") == 0, "fn name");
    a_sql_free(st); st = NULL;

    /* the unquoted fn spelling is legal too */
    q = "CREATE TRIGGER t1 AFTER INSERT ON docs "
        "FOR EACH ROW EXECUTE edge_function copyz";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "unquoted fn: %s", err);
    a_sql_free(st); st = NULL;

    /* DROP TRIGGER */
    q = "DROP TRIGGER tcopy";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "drop parse: %s", err);
    CK(st->kind == SQL_DROP_TRIGGER && strcmp(st->table, "tcopy") == 0,
       "drop shape");
    a_sql_free(st); st = NULL;

    /* DROP TABLE still parses as itself (the p_drop fork) */
    q = "DROP TABLE docs";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "drop table parse: %s", err);
    CK(st->kind == SQL_DROP_TABLE, "drop table kind");
    a_sql_free(st); st = NULL;

    /* the alpha event scope: BEFORE/UPDATE/DELETE refuse at the clause */
    q = "CREATE TRIGGER x BEFORE INSERT ON docs "
        "FOR EACH ROW EXECUTE edge_function 'f'";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "BEFORE must fail");
    q = "CREATE TRIGGER x AFTER DELETE ON docs "
        "FOR EACH ROW EXECUTE edge_function 'f'";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "AFTER DELETE must fail");
    q = "CREATE TRIGGER x AFTER INSERT ON docs EXECUTE edge_function 'f'";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "missing FOR EACH ROW must fail");
    q = "CREATE TRIGGER x AFTER INSERT ON docs FOR EACH ROW EXECUTE 'f'";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "missing edge_function must fail");
    printf("ok  trigger parse\n");
    return 0;
}

/* ===================== 2. the module corpus ============================= */
/* the test_edge module-builder law: hand-assembled WASM bytes. */

typedef struct { u8 b[4096]; u32 n; } Mod;

static void mb_u8(Mod* m, u8 v){ m->b[m->n++] = v; }
static void mb_raw(Mod* m, const void* p, u32 n){
    memcpy(m->b + m->n, p, n); m->n += n;
}
static void mb_uleb(Mod* m, u32 v){
    do { u8 b = v & 0x7F; v >>= 7; if (v) b |= 0x80; mb_u8(m, b); } while (v);
}
static void mb_sec(Mod* m, u8 id, const Mod* payload){
    mb_u8(m, id);
    mb_uleb(m, payload->n);
    mb_raw(m, payload->b, payload->n);
}
static void mb_header(Mod* m){
    m->n = 0;
    mb_raw(m, "\x00" "asm", 4);
    mb_raw(m, "\x01\x00\x00\x00", 4);
}

static void ps_type1(Mod* p, u32 np, const u8* params, u32 nr, const u8* res){
    p->n = 0;
    mb_uleb(p, 1);
    mb_u8(p, 0x60);
    mb_uleb(p, np);
    for (u32 i = 0; i < np; i++) mb_u8(p, params[i]);
    mb_uleb(p, nr);
    for (u32 i = 0; i < nr; i++) mb_u8(p, res[i]);
}
/* 3 types: trig_read (i64,i64)->i64 | trig_write (i64,i64,i64)->i64 |
 * the export (i64,i64)->i64 */
static void ps_types3(Mod* p){
    static const u8 t2p[] = { 0x7E, 0x7E }, t3p[] = { 0x7E, 0x7E, 0x7E },
                    r1[] = { 0x7E };
    p->n = 0;
    mb_uleb(p, 3);
    mb_u8(p, 0x60); mb_uleb(p, 2);
    mb_raw(p, t2p, 2); mb_uleb(p, 1); mb_raw(p, r1, 1);
    mb_u8(p, 0x60); mb_uleb(p, 3);
    mb_raw(p, t3p, 3); mb_uleb(p, 1); mb_raw(p, r1, 1);
    mb_u8(p, 0x60); mb_uleb(p, 2);
    mb_raw(p, t2p, 2); mb_uleb(p, 1); mb_raw(p, r1, 1);
}
static void ps_func(Mod* p, u32 t){
    p->n = 0; mb_uleb(p, 1); mb_uleb(p, t);
}
static void ps_export(Mod* p, const char* name, u32 fidx){
    p->n = 0; mb_uleb(p, 1);
    mb_uleb(p, (u32)strlen(name));
    mb_raw(p, name, (u32)strlen(name));
    mb_u8(p, 0x00);
    mb_uleb(p, fidx);
}
/* 2 imports: "alecto" "trig_read" (type 0), "alecto" "trig_write" (type 1) */
static void ps_imports2(Mod* p){
    p->n = 0;
    mb_uleb(p, 2);
    mb_uleb(p, 7); mb_raw(p, "alecto", 7);
    mb_uleb(p, 9); mb_raw(p, "trig_read", 9);
    mb_u8(p, 0x00); mb_uleb(p, 0);
    mb_uleb(p, 7); mb_raw(p, "alecto", 7);
    mb_uleb(p, 10); mb_raw(p, "trig_write", 10);
    mb_u8(p, 0x00); mb_uleb(p, 1);
}
static void ps_code(Mod* p, const u8* body, u32 nbody, u32 ngroups,
                     const u32* counts, const u8* types){
    p->n = 0;
    mb_uleb(p, 1);
    u32 sz = 1 + nbody;
    for (u32 i = 0; i < ngroups; i++)
        sz += (u32)((counts[i] < 128 ? 1 : 2) + 1);
    mb_uleb(p, sz);
    mb_uleb(p, ngroups);
    for (u32 i = 0; i < ngroups; i++){
        mb_uleb(p, counts[i]);
        mb_u8(p, types[i]);
    }
    mb_raw(p, body, nbody);
}

static Mod m_allow, m_veto, m_trap, m_copyz, m_selfr, m_chain;

/* allow(k,v) -> 0 */
static void build_allow(void){
    static const u8 body[] = { 0x42,0x00, 0x0B };
    static const u8 t[] = { 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(&m_allow);
    ps_type1(&p, 2, t, 1, r);   mb_sec(&m_allow, 1, &p);
    ps_func(&p, 0);             mb_sec(&m_allow, 3, &p);
    ps_export(&p, "allow", 0);  mb_sec(&m_allow, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&m_allow, 10, &p);
}
/* veto(k,v) -> 1 (the verdict) */
static void build_veto(void){
    static const u8 body[] = { 0x42,0x01, 0x0B };
    static const u8 t[] = { 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(&m_veto);
    ps_type1(&p, 2, t, 1, r);   mb_sec(&m_veto, 1, &p);
    ps_func(&p, 0);              mb_sec(&m_veto, 3, &p);
    ps_export(&p, "veto", 0);    mb_sec(&m_veto, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&m_veto, 10, &p);
}
/* trap(k,v): unreachable — the wasm-error veto path */
static void build_trap(void){
    static const u8 body[] = { 0x00, 0x0B };
    static const u8 t[] = { 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(&m_trap);
    ps_type1(&p, 2, t, 1, r);   mb_sec(&m_trap, 1, &p);
    ps_func(&p, 0);              mb_sec(&m_trap, 3, &p);
    ps_export(&p, "trap", 0);   mb_sec(&m_trap, 7, &p);
    ps_code(&p, body, sizeof body, 0, NULL, NULL);
    mb_sec(&m_trap, 10, &p);
}
/* copyz(k,v): r = trig_read(TB, k); if r == 0 -> trig_write(TB, k, v+1);
 * -> 0. TB is patched at build time (the second table's id). */
static void build_copyz(u64 tb){
    /* i64.const TB (sleb, small ids stay 1 byte) */
    u8 body[64];
    u32 n = 0;
    body[n++] = 0x42; body[n++] = (u8)tb;         /* i64.const TB       */
    body[n++] = 0x20; body[n++] = 0x00;           /* local.get 0 (k)    */
    body[n++] = 0x10; body[n++] = 0x00;           /* call trig_read     */
    body[n++] = 0x21; body[n++] = 0x02;           /* local.set 2        */
    body[n++] = 0x20; body[n++] = 0x02;           /* local.get 2        */
    body[n++] = 0x50;                            /* i64.eqz            */
    body[n++] = 0x04; body[n++] = 0x40;           /* if (void)          */
    body[n++] = 0x42; body[n++] = (u8)tb;         /* i64.const TB       */
    body[n++] = 0x20; body[n++] = 0x00;           /* local.get 0        */
    body[n++] = 0x20; body[n++] = 0x01;           /* local.get 1 (v)    */
    body[n++] = 0x42; body[n++] = 0x01;           /* i64.const 1        */
    body[n++] = 0x7C;                            /* i64.add            */
    body[n++] = 0x10; body[n++] = 0x01;           /* call trig_write    */
    body[n++] = 0x1A;                            /* drop               */
    body[n++] = 0x05;                            /* else (EMPTY — the
                                                  * engine-56 note: the
                                                  * no-else false path
                                                  * leaks its label in
                                                  * the current VM; the
                                                  * if/else spelling is
                                                  * spec-identical and
                                                  * sound on both paths) */
    body[n++] = 0x0B;                            /* end (if)           */
    body[n++] = 0x42; body[n++] = 0x00;           /* i64.const 0        */
    body[n++] = 0x0B;                            /* end (func)         */
    static const u32 cnt[] = { 1 };
    static const u8 lty[] = { 0x7E };            /* one i64 local      */
    Mod p;
    mb_header(&m_copyz);
    ps_types3(&p);               mb_sec(&m_copyz, 1, &p);
    ps_imports2(&p);             mb_sec(&m_copyz, 2, &p);
    ps_func(&p, 2);              mb_sec(&m_copyz, 3, &p);
    ps_export(&p, "copyz", 2);   mb_sec(&m_copyz, 7, &p);
    ps_code(&p, body, n, 1, cnt, lty);
    mb_sec(&m_copyz, 10, &p);
}
/* selfr(k,v): trig_write(own, k, v+1) unconditionally -> 0. The
 * unconditional self-writer: loops to the depth cap, vetoes TOOBIG. */
static void build_selfr(u64 t){
    u8 body[32];
    u32 n = 0;
    body[n++] = 0x42; body[n++] = (u8)t;
    body[n++] = 0x20; body[n++] = 0x00;
    body[n++] = 0x20; body[n++] = 0x01;
    body[n++] = 0x42; body[n++] = 0x01;
    body[n++] = 0x7C;
    body[n++] = 0x10; body[n++] = 0x01;           /* call trig_write    */
    body[n++] = 0x1A;
    body[n++] = 0x42; body[n++] = 0x00;
    body[n++] = 0x0B;
    Mod p;
    mb_header(&m_selfr);
    ps_types3(&p);               mb_sec(&m_selfr, 1, &p);
    ps_imports2(&p);             mb_sec(&m_selfr, 2, &p);
    ps_func(&p, 2);              mb_sec(&m_selfr, 3, &p);
    ps_export(&p, "selfr", 2);  mb_sec(&m_selfr, 7, &p);
    ps_code(&p, body, n, 0, NULL, NULL);
    mb_sec(&m_selfr, 10, &p);
}
/* chain(k,v): if v < 5 -> trig_write(own, k, v+1) -> 0. The bounded
 * cascade: terminates inside the depth cap by its own logic (4
 * expansion rounds, well under A_TRG_DEPTH_MAX). */
static void build_chain(u64 t){
    u8 body[48];
    u32 n = 0;
    body[n++] = 0x20; body[n++] = 0x01;           /* local.get 1 (v)    */
    body[n++] = 0x42; body[n++] = 0x05;           /* i64.const 5        */
    body[n++] = 0x53;                            /* i64.lt_s           */
    body[n++] = 0x04; body[n++] = 0x40;           /* if (void)          */
    body[n++] = 0x42; body[n++] = (u8)t;
    body[n++] = 0x20; body[n++] = 0x00;
    body[n++] = 0x20; body[n++] = 0x01;
    body[n++] = 0x42; body[n++] = 0x01;
    body[n++] = 0x7C;
    body[n++] = 0x10; body[n++] = 0x01;           /* call trig_write    */
    body[n++] = 0x1A;
    body[n++] = 0x05;                            /* else (EMPTY, engine-56) */
    body[n++] = 0x0B;
    body[n++] = 0x42; body[n++] = 0x00;
    body[n++] = 0x0B;
    Mod p;
    mb_header(&m_chain);
    ps_types3(&p);               mb_sec(&m_chain, 1, &p);
    ps_imports2(&p);             mb_sec(&m_chain, 2, &p);
    ps_func(&p, 2);              mb_sec(&m_chain, 3, &p);
    ps_export(&p, "chain", 2);   mb_sec(&m_chain, 7, &p);
    ps_code(&p, body, n, 0, NULL, NULL);
    mb_sec(&m_chain, 10, &p);
}

/* ===================== 2b. the engine-56 corpus pin ===================== */
/* docs/bug-hunt/engine-56.md names the pin: once the VM fix lands, the
 * corpus must carry the untaken else-less IF — `if bt instr* end` is
 * spec-legal, and the pre-fix interpreter leaked the label, the
 * function's own end took the block path, and execution ran off the
 * body (A_ERR_TOOBIG from the per-instruction decoder). NO imports:
 * the pin exercises the VM's control stack alone. cond 0 = the exact
 * untaken shape (the bug), cond 1 = the taken twin (the fix must not
 * have broken the path that always worked). */
static Mod m_ifne_f, m_ifne_t;
static void build_ifne(Mod* m, const char* name, u8 cond){
    u8 body[16];
    u32 n = 0;
    body[n++] = 0x42; body[n++] = cond;   /* i64.const cond              */
    body[n++] = 0x04; body[n++] = 0x40;   /* if (void)                   */
    body[n++] = 0x42; body[n++] = 0x01;   /*   i64.const 1 (then body)   */
    body[n++] = 0x1A;                     /*   drop                      */
    body[n++] = 0x0B;                     /* end (if) — NO else: the pin */
    body[n++] = 0x42; body[n++] = 0x00;   /* i64.const 0 (the result)    */
    body[n++] = 0x0B;                     /* end (func)                  */
    static const u8 t[] = { 0x7E, 0x7E }, r[] = { 0x7E };
    Mod p;
    mb_header(m);
    ps_type1(&p, 2, t, 1, r);   mb_sec(m, 1, &p);
    ps_func(&p, 0);            mb_sec(m, 3, &p);
    ps_export(&p, name, 0);    mb_sec(m, 7, &p);
    ps_code(&p, body, n, 0, NULL, NULL);
    mb_sec(m, 10, &p);
}

/* ===================== the cluster + data-plane scaffold ================ */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u64 g_mqh, g_mqt, g_ctnow;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static int g_lead;
static ADb* g_sqldb;
static AEnv* g_senv;            /* the dataplane env — the sim env's file
                                 * store is per-env, so the reopen/recovery
                                 * axes MUST reuse it (test_tx's law) */
static AEdge* g_edge;
static AWasmHost* g_host;
static u64 g_tid_docs, g_tid_aux;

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
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        /* THE HARNESS LAW (test_cluster_vals / test_ttl): deliver only
         * frames addressed to a real node id — client-reply mirrors
         * (dst == client_id) are the CLIENT's, never a node's. */
        if (e.dst < 2 && g_cnode[e.dst])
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
static u64 g_wait_tid;
static int cond_table(void){
    ATableDef d;
    return a_catalog_get(g_ccat[g_lead], g_wait_tid, &d) == A_OK;
}
/* the async-DDL law: catalog rows apply through raft, so a row written
 * moments ago must be pumped into the local replica before a reader
 * (a drop's del-wipe reads the header) can see it — the same law
 * test_edge obeys around a_edge_register. */
static int pump_ddl(void){
    for (u32 i = 0; i < 400; i++) m_step();
    return 0;
}

static int up_cluster(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed + (u64)i, 760 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = g_mqh = g_mqt = 0;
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
        snprintf(dir, sizeof dir, "/trignode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    return 0;
}

static int up_tables(void){
    /* docs (the trigger table) + aux (copyz's target) through the real
     * catalog path */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "docs");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_docs) == A_OK,
       "create docs");
    g_wait_tid = g_tid_docs;
    CK(m_pump(cond_table, 1500) == 0, "docs not applied");
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "aux");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_aux) == A_OK,
       "create aux");
    g_wait_tid = g_tid_aux;
    CK(m_pump(cond_table, 1500) == 0, "aux not applied");
    return 0;
}

static int up_dataplane(void){
    AEnv* senv = a_env_sim_new(g_seed, 913);
    CK(senv != NULL, "sim env sqldb");
    g_senv = senv;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 18;
    cfg.raft_mode = 0;
    g_sqldb = a_db_open(senv, "/trig-sqldb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");
    g_host = a_wasm_host_new();
    CK(g_host != NULL, "host new");
    g_edge = a_edge_open(g_sqldb, g_ccat[g_lead], g_host);
    CK(g_edge != NULL, "edge open");
    return 0;
}

static int reg_fn(const Mod* m, const char* name){
    int rc = a_edge_register(g_edge, name, m->b, m->n, 100000, 2, 1);
    CK(rc == A_OK, "register %s (rc=%d)", name, rc);
    return 0;
}

static int up_fns(void){
    build_allow(); build_veto(); build_trap();
    build_copyz(g_tid_aux); build_selfr(g_tid_docs); build_chain(g_tid_docs);
    /* builder sanity: every module must load and answer a probe */
    struct { const Mod* m; const char* fn; } sanity[] = {
        { &m_allow, "allow" }, { &m_veto, "veto" }, { &m_trap, "trap" },
        { &m_copyz, "copyz" }, { &m_selfr, "selfr" }, { &m_chain, "chain" },
    };
    for (u32 i = 0; i < sizeof sanity / sizeof sanity[0]; i++){
        AWasm* w = a_wasm_load(g_host, sanity[i].m->b, sanity[i].m->n,
                               A_WASM_MAX_FUEL);
        CK(w != NULL, "module %s loads", sanity[i].fn);
        u64 r = 0, none = 0;
        (void)a_wasm_call(w, sanity[i].fn, &none, 0, &r, 1);
        a_wasm_free(w);
    }
    g_pass++;
    if (reg_fn(&m_allow, "allow")) return 1;
    if (reg_fn(&m_veto,  "veto"))  return 1;
    if (reg_fn(&m_trap,  "trap"))  return 1;
    if (reg_fn(&m_copyz, "copyz")) return 1;
    if (reg_fn(&m_selfr, "selfr")) return 1;
    if (reg_fn(&m_chain, "chain")) return 1;
    return 0;
}

/* ===================== 3. the registry DDL ============================== */

static int t_ddl(void){
    /* validation: unknown table, unknown fn, wrong signature */
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "t1", "nope",
                             "allow", A_TRG_EVENT_AFTER_INSERT)
       == A_ERR_NOTFOUND, "unknown table refuses");
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "t1", "docs",
                             "nofn", A_TRG_EVENT_AFTER_INSERT)
       == A_ERR_NOTFOUND, "unknown fn refuses");
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "t1", "docs",
                             "allow", 99u) == A_ERR_TOOBIG,
       "unsupported event refuses");

    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tcopy", "docs",
                             "copyz", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create tcopy");
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tcopy", "docs",
                             "copyz", A_TRG_EVENT_AFTER_INSERT)
       == A_ERR_BUSY, "duplicate name refuses");
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tallow", "docs",
                             "allow", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create tallow");
    CK(a_sql_trigger_count(g_ccat[g_lead]) == 2, "count 2 (got %u)",
       a_sql_trigger_count(g_ccat[g_lead]));

    ASqlTriggerDef d;
    CK(a_sql_trigger_get(g_ccat[g_lead], 0, &d) == A_OK, "get 0");
    CK(strcmp(d.name, "tcopy") == 0 && strcmp(d.fn, "copyz") == 0 &&
       d.table_id == g_tid_docs && d.event == A_TRG_EVENT_AFTER_INSERT,
       "get 0 fields");
    CK(d.slot % 64 == 0, "slot on the grid");
    CK(a_sql_trigger_get(g_ccat[g_lead], 1, &d) == A_OK &&
       strcmp(d.name, "tallow") == 0, "get 1");
    CK(a_sql_trigger_get(g_ccat[g_lead], 5, &d) == A_ERR_NOTFOUND,
       "get 5 absent");

    /* DROP TRIGGER that doesn't exist */
    CK(a_sql_drop_trigger(g_ccat[g_lead], "ghost") == A_ERR_NOTFOUND,
       "drop ghost refuses");
    /* drop tallow (recreated later in the lifecycle section) */
    pump_ddl();                     /* the create's row must apply first:
                                     * the del-wipe reads the header */
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tallow") == A_OK, "drop tallow");
    CK(a_sql_trigger_count(g_ccat[g_lead]) == 1, "count 1 after drop");
    printf("ok  trigger registry DDL\n");
    return 0;
}

/* ===================== 4-7. the engine (fire/veto/atomicity/cap) ======== */

static int t_wire(void){
    /* the wire precedes fn registration: a_edge_register validates by
     * loading the module WITH the host, and the import modules resolve
     * trig_read/trig_write only once the engine installed them */
    CK(a_sql_trigger_wire(g_sqldb, g_ccat[g_lead], g_edge, g_host) == A_OK,
       "wire");
    CK(a_sql_trigger_wire(g_sqldb, g_ccat[g_lead], g_edge, g_host)
       == A_ERR_BUSY, "double wire refuses");
    printf("ok  trigger wire\n");
    return 0;
}

static int t_fire(void){
    u64 band = a_sql_band(g_tid_docs);
    u64 aux  = a_sql_band(g_tid_aux);

    /* ---- 4. fire-on-insert + read/write through the same tx ---- */
    u64 t0 = a_db_latest_tx(g_sqldb);
    AWalOp op;
    memset(&op, 0, sizeof op);
    op.op = AWAL_PUT;
    op.k = band | 7;
    op.v = 700;
    u64 tx = 0;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "fire commit");
    u64 t1 = a_db_latest_tx(g_sqldb);
    CK(t1 == t0 + 1, "ONE tx for the batch + trigger effects");
    u64 v = 0;
    CK(a_db_get(g_sqldb, band | 7, &v, 0) == A_OK && v == 700,
       "triggering row applied");
    /* the trigger's write: aux row 7 = 701 (copyz wrote v+1) */
    CK(a_db_get(g_sqldb, aux | 7, &v, 0) == A_OK && v == 701,
       "trigger write applied (same tx)");
    /* trig_read saw the PRE-batch state: aux row 8 was absent when the
     * trigger for row 8 ran — the second fire writes aux 8, the first
     * already wrote aux 7 within the SAME commit... the reads happen
     * per-fire, pre-batch. Prove the read path: re-fire the same key —
     * copyz sees aux 7 PRESENT now and does not re-write. */
    op.k = band | 7; op.v = 702;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "re-fire commit");
    CK(a_db_get(g_sqldb, aux | 7, &v, 0) == A_OK && v == 701,
       "trig_read pre-batch law: the second fire saw aux 7 live, no rewrite");
    /* the idempotence of copyz's materialization is the read law made
     * visible: aux 7 keeps its FIRST materialization (701), never 703. */
    printf("ok  trigger fire + read/write (same tx, pre-batch reads)\n");

    /* ---- 5. the atomicity (the 17/17 law extension) ---- */
    /* everything the commit touched is visible at its OWN tx and
     * nothing before it: batch row + trigger write are ONE record. */
    u64 t_pre = a_db_latest_tx(g_sqldb);
    op.k = band | 21; op.v = 2100;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "atomicity commit");
    u64 t_post = a_db_latest_tx(g_sqldb);
    CK(t_post == t_pre + 1, "one tx");
    CK(a_db_get(g_sqldb, band | 21, &v, t_post) == A_OK,
       "row visible at its tx");
    CK(a_db_get(g_sqldb, aux | 21, &v, t_post) == A_OK && v == 2101,
       "trigger write visible at the SAME tx");
    CK(a_db_get(g_sqldb, band | 21, &v, t_pre) == A_ERR_NOTFOUND,
       "row invisible before the tx");
    CK(a_db_get(g_sqldb, aux | 21, &v, t_pre) == A_ERR_NOTFOUND,
       "trigger write invisible before the tx (atomic pair)");
    /* crash-atomic: reopen + recover keeps BOTH (one WAL record) */
    a_sql_trigger_unwire(g_sqldb);
    a_db_close(g_sqldb);
    {
        /* SAME env: the sim file store is per-env — the recovery axis
         * reopens the SAME "disk" (test_tx's law) */
        ADbCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.pool_pages = 1024; cfg.retain_versions = 8;
        cfg.ckpt_wal_bytes = 1ull << 18;
        g_sqldb = a_db_open(g_senv, "/trig-sqldb", &cfg);
        CK(g_sqldb != NULL, "reopen sqldb");
        (void)a_db_recover(g_sqldb);
        CK(a_db_get(g_sqldb, band | 21, &v, 0) == A_OK && v == 2100,
           "row survives recovery");
        CK(a_db_get(g_sqldb, aux | 21, &v, 0) == A_OK && v == 2101,
           "trigger write survives recovery (crash-atomic pair)");
        /* the registry row was DURABLE through the catalog too: rewire
         * sees tcopy again */
        g_edge = a_edge_open(g_sqldb, g_ccat[g_lead], g_host);
        CK(g_edge != NULL, "edge reopen");
        /* re-register the modules on the fresh edge (blob-cached) */
        if (up_fns()) return 1;
        CK(a_sql_trigger_wire(g_sqldb, g_ccat[g_lead], g_edge, g_host)
           == A_OK, "rewire");
        op.k = band | 22; op.v = 2200;
        CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "post-recovery fire");
        CK(a_db_get(g_sqldb, aux | 22, &v, 0) == A_OK && v == 2201,
           "trigger fires after rewire");
    }
    printf("ok  trigger atomicity: same-tx visibility + recovery\n");

    /* ---- 6. the veto ---- */
    u64 t_v0 = a_db_latest_tx(g_sqldb);
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tveto", "docs",
                            "veto", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create tveto");
    memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = band | 31; op.v = 3100;
    int rc = a_db_commit(g_sqldb, 1, &op, &tx);
    CK(rc == A_ERR_BUSY, "veto commit fails A_ERR_BUSY (got %d)", rc);
    CK(a_db_latest_tx(g_sqldb) == t_v0, "veto staged NOTHING (tx unmoved)");
    u64 vv;
    CK(a_db_get(g_sqldb, band | 31, &vv, 0) == A_ERR_NOTFOUND,
       "vetoed row absent");
    /* the retry is a clean re-entry: drop the veto trigger, resubmit */
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tveto") == A_OK, "drop tveto");
    op.k = band | 31; op.v = 3101;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "clean retry");
    CK(a_db_get(g_sqldb, band | 31, &vv, 0) == A_OK && vv == 3101,
       "retry lands");

    /* the wasm-error path: a trapping fn fails the commit with the
     * trap code, nothing staged */
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "ttrap", "docs",
                            "trap", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create ttrap");
    u64 t_t0 = a_db_latest_tx(g_sqldb);
    op.k = band | 32; op.v = 3200;
    rc = a_db_commit(g_sqldb, 1, &op, &tx);
    CK(rc == A_WASM_TRAP_UNREACH,
       "trap propagates (got %d, want %d)", rc, A_WASM_TRAP_UNREACH);
    CK(a_db_latest_tx(g_sqldb) == t_t0, "trap staged nothing");
    CK(a_db_get(g_sqldb, band | 32, &vv, 0) == A_ERR_NOTFOUND,
       "trapped row absent");
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "ttrap") == A_OK, "drop ttrap");
    printf("ok  trigger veto + trap (nothing staged, clean retry)\n");

    /* ---- 7. the recursion cap ---- */
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tself", "docs",
                            "selfr", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create tself");
    u64 t_s0 = a_db_latest_tx(g_sqldb);
    op.k = band | 41; op.v = 4100;
    rc = a_db_commit(g_sqldb, 1, &op, &tx);
    CK(rc == A_ERR_TOOBIG, "unbounded self-write hits the cap (got %d)", rc);
    CK(a_db_latest_tx(g_sqldb) == t_s0, "capped commit staged nothing");
    CK(a_db_get(g_sqldb, band | 41, &vv, 0) == A_ERR_NOTFOUND,
       "capped row absent");
    CK(a_db_get(g_sqldb, band | (41 + 8 * 1000), &vv, 0)
       == A_ERR_NOTFOUND, "no chain residue");
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tself") == A_OK, "drop tself");

    /* the bounded cascade: chain writes own-table v+1 while v < 5 —
     * the fixpoint lands inside the cap, all in ONE commit */
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tchain", "docs",
                            "chain", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create tchain");
    op.k = band | 51; op.v = 1;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "bounded cascade commit");
    /* rounds: (51,1) -> (51,2) -> ... -> (51,5) — the last write has
     * v=5, the gate closes. All versions share the triggering tx. */
    CK(a_db_get(g_sqldb, band | 51, &vv, 0) == A_OK && vv == 5,
       "cascade ran to its fixpoint (v=%llu)", (unsigned long long)vv);
    u64 t_c0 = a_db_latest_tx(g_sqldb);
    op.k = band | 52; op.v = 200;       /* already >= 5: no writes */
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "no-op cascade");
    CK(a_db_latest_tx(g_sqldb) == t_c0 + 1, "no-op cascade is one tx");
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tchain") == A_OK, "drop tchain");
    printf("ok  trigger recursion cap (TOOBIG) + bounded cascade\n");

    /* ---- 8. the DDL lifecycle ---- */
    /* tcopy is the only survivor; the lifecycle walks it: drop (no
     * fire) -> recreate (fires) -> drop -> recreate -> unwire */
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tcopy") == A_OK, "drop tcopy");
    op.k = band | 61; op.v = 610;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "post-drop commit");
    CK(a_db_get(g_sqldb, aux | 61, &v, 0) == A_ERR_NOTFOUND,
       "dropped trigger does not fire");
    /* recreate: fires again (the lifecycle loop) */
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tcopy", "docs",
                             "copyz", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "recreate tcopy");
    op.k = band | 62; op.v = 620;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "post-recreate commit");
    CK(a_db_get(g_sqldb, aux | 62, &v, 0) == A_OK && v == 621,
       "recreated trigger fires");
    /* the full loop once more */
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "tcopy") == A_OK, "re-drop tcopy");
    op.k = band | 63; op.v = 630;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "second post-drop");
    CK(a_db_get(g_sqldb, aux | 63, &v, 0) == A_ERR_NOTFOUND,
       "re-dropped trigger does not fire");
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "tcopy", "docs",
                             "copyz", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "re-recreate tcopy");
    op.k = band | 64; op.v = 640;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "re-recreate commit");
    CK(a_db_get(g_sqldb, aux | 64, &v, 0) == A_OK && v == 641,
       "re-recreated trigger fires");
    /* unwire: the hook is gone — commits are the pre-feature shape */
    a_sql_trigger_unwire(g_sqldb);
    op.k = band | 65; op.v = 650;
    CK(a_db_commit(g_sqldb, 1, &op, &tx) == A_OK, "post-unwire commit");
    CK(a_db_get(g_sqldb, aux | 65, &v, 0) == A_ERR_NOTFOUND,
       "unwired db does not fire");
    printf("ok  trigger DDL lifecycle + unwire\n");
    return 0;
}

/* ===================== 9. the engine-56 corpus pin ====================== */
/* The reactive wave's gate module tripped the interpreter's untaken
 * else-less IF (docs/bug-hunt/engine-56.md; the fix landed with this
 * wave's VM item). The pin exercises BOTH paths of the no-else shape
 * through the raw VM — no engine, no imports, no db: the control stack
 * alone. Pre-fix, the false-path module returned A_ERR_TOOBIG (the
 * leaked label ran the function's end off the body). */
static int t_engine56(void){
    build_ifne(&m_ifne_f, "ifne_f", 0);
    build_ifne(&m_ifne_t, "ifne_t", 1);
    u64 args[2] = { 1, 2 };
    u64 r = 0xEEEE;
    AWasm* w = a_wasm_load(g_host, m_ifne_f.b, m_ifne_f.n, A_WASM_MAX_FUEL);
    CK(w != NULL, "no-else module loads (spec-legal)");
    int rc = a_wasm_call(w, "ifne_f", args, 2, &r, 1);
    CK(rc == A_OK, "untaken else-less if returns cleanly (rc=%d, the "
       "engine-56 shape)", rc);
    CK(r == 0, "the untaken path's result (r=%llu)",
       (unsigned long long)r);
    a_wasm_free(w);
    w = a_wasm_load(g_host, m_ifne_t.b, m_ifne_t.n, A_WASM_MAX_FUEL);
    CK(w != NULL, "taken twin loads");
    r = 0xEEEE;
    rc = a_wasm_call(w, "ifne_t", args, 2, &r, 1);
    CK(rc == A_OK && r == 0, "taken twin still returns (the fix broke "
       "nothing on the taken path)");
    a_wasm_free(w);
    /* the read-conditional trigger module that FOUND it (copyz) fires
       twice through the real engine in the raft section below — the
       second fire IS the untaken path end-to-end */
    printf("ok  engine-56 pin: the untaken else-less if\n");
    return 0;
}

/* ================ 10. the raft fire path (the propagation item) ==========
 * The brokered cluster half of sql.h's scope note: raft dbs never call
 * a_db_commit, so the hook never fired on the apply path. The wave's
 * design (cluster.c's leader_expand_put): the LEADER expands at submit
 * — the engine fires on the proposed PUT (the same pre-batch
 * trig_read window, the same depth cap, the same veto), the engine's
 * trig_write ops join the SAME raft entry, every applier (leader +
 * follower) applies them as one crash-atomic unit. The follower never
 * runs wasm; a veto can never diverge the cluster.
 *
 * THE ENGINE SHAPE (the honest alpha boundary): the engine's db is the
 * NODE db (trig_read/trig_write target the raft replica — that is the
 * whole point), but the EDGE stays blob-backed and the blob store
 * writes through a_db_commit — standalone-only this wave (a_edge_open
 * on a raft db succeeds, but a_edge_register's blob put refuses).
 * Nothing binds the engine's db to its edge's blob db, so the
 * standalone edge (its registry row raft-replicated through the
 * catalog, its module bytes in the standalone db's blob band) serves
 * the functions while the engine reads and writes the node db. A
 * raft-side edge registry (blob writes riding the client submit, the
 * TTL sink's pattern) is the next consensus+storage item — the same
 * brokered class as A4's index-db raft replication. */
static int t_raft(void){
    ADb* ndb = a_node_db(g_cnode[g_lead]);
    CK(ndb != NULL, "leader node db");
    u64 band = a_sql_band(g_tid_docs);
    u64 aux  = a_sql_band(g_tid_aux);

    /* the engine on the node db through the BLOB-BACKED edge — the
     * daemon's own boot wiring (alectod.c) minus the blob boundary.
     * The standalone engine is unwired (t_fire's tail); the host
     * singleton is reused (sql.h: one host per process); g_edge still
     * carries the whole corpus from up_fns. */
    CK(a_sql_trigger_wire(ndb, g_ccat[g_lead], g_edge, g_host) == A_OK,
       "wire the node-db engine through the blob-backed edge");

    /* tcopy is STILL in the durable registry (t_fire's lifecycle
     * re-created it) — the wire's mirror sync carries it, and the
     * engine fires it through g_edge's copyz. The read-conditional
     * second fire (engine-56's exact trigger shape) rides this
     * section's second submit. */

    /* ---- fire 1: aux absent on the NODE db -> the taken path ---- */
    u64 k = 81, v = 8100;
    CK(a_node_client_submit(g_cnode[g_lead], 0x7A72u, 1, CL_OP_PUT,
                            band | k, v, NULL, NULL, NULL) == A_OK,
       "raft submit 1 (the leader expands)");
    /* the atomicity catch-proof: at the FIRST pump step the row shows
     * on the follower, the trigger's write is ALREADY there — one
     * entry, one apply. A separate-entry trigger write would show a
     * step with the row but not the aux (the torn state). */
    ADb* fdb = a_node_db(g_cnode[g_lead ^ 1]);
    int seen = 0, torn = 0;
    for (u32 i = 0; i < 1500 && !seen; i++){
        u64 rv, av;
        int hr = a_db_get(fdb, band | k, &rv, 0) == A_OK;
        int ha = a_db_get(fdb, aux | k, &av, 0) == A_OK;
        if (hr && !ha) torn = 1;
        if (hr && ha){ seen = 1; break; }
        m_step();
    }
    CK(seen, "the follower applied the raft-applied insert");
    CK(!torn, "row + trigger write were never torn on the follower "
       "(they ride ONE entry — crash-atomic)");
    {
        u64 av = 0;
        CK(a_db_get(fdb, aux | k, &av, 0) == A_OK && av == v + 1,
           "the trigger's write replicated to the follower (v+1)");
        u64 lv = 0;
        CK(a_db_get(ndb, aux | k, &lv, 0) == A_OK && lv == v + 1,
           "the leader's own apply carries the write");
    }

    /* ---- fire 2 (engine-56's exact repro): aux PRESENT -> the
     * untaken path — pre-fix VM this vetoed the write with a bogus
     * TOOBIG; the VM fix + the raft path must both hold ---- */
    CK(a_node_client_submit(g_cnode[g_lead], 0x7A72u, 2, CL_OP_PUT,
                            band | k, v + 1, NULL, NULL, NULL) == A_OK,
       "raft submit 2 (the read-conditional re-fire)");
    {
        int ok = 0;
        for (u32 i = 0; i < 1500 && !ok; i++){
            u64 rv;
            if (a_db_get(fdb, band | k, &rv, 0) == A_OK && rv == v + 1)
                ok = 1;
            else m_step();
        }
        CK(ok, "the re-fire's row replicated (the untaken path holds)");
        u64 av = 0;
        CK(a_db_get(fdb, aux | k, &av, 0) == A_OK && av == v + 1,
           "copyz's pre-batch read saw aux live: no re-write (the "
           "trig_read law through raft)");
    }

    /* ---- the veto through raft ---- */
    pump_ddl();
    CK(a_sql_create_trigger(g_ccat[g_lead], g_edge, "rveto", "docs",
                            "veto", A_TRG_EVENT_AFTER_INSERT) == A_OK,
       "create rveto");
    u64 k2 = 82;
    int rc = a_node_client_submit(g_cnode[g_lead], 0x7A72u, 3, CL_OP_PUT,
                                  band | k2, 8200, NULL, NULL, NULL);
    CK(rc == A_ERR_BUSY, "the raft veto refuses the submit (rc=%d)", rc);
    {
        u64 rv;
        int leaked = 0;
        for (u32 i = 0; i < 300; i++){
            if (a_db_get(fdb, band | k2, &rv, 0) == A_OK ||
                a_db_get(ndb, band | k2, &rv, 0) == A_OK){ leaked = 1; break; }
            m_step();
        }
        CK(!leaked, "the vetoed row never proposed (nothing staged)");
    }
    /* THE STALE-QUEUE PIN (engine-57, found building this gate): the
     * vetoed round had already QUEUED copyz's write for k2 when the
     * veto tripped; the hook must drop that queue at its next entry —
     * a leak would ride the retry's entry as a replicated write for a
     * row that never committed. The retry uses a DIFFERENT key so the
     * leak is observable, not masked by coalescing. */
    pump_ddl();
    CK(a_sql_drop_trigger(g_ccat[g_lead], "rveto") == A_OK, "drop rveto");
    u64 k3 = 83;
    CK(a_node_client_submit(g_cnode[g_lead], 0x7A72u, 4, CL_OP_PUT,
                            band | k3, 8301, NULL, NULL, NULL) == A_OK,
       "clean retry submits (a different key)");
    {
        int ok = 0;
        for (u32 i = 0; i < 1500 && !ok; i++){
            u64 rv, av;
            if (a_db_get(fdb, band | k3, &rv, 0) == A_OK && rv == 8301 &&
                a_db_get(fdb, aux | k3, &av, 0) == A_OK && av == 8302)
                ok = 1;
            else m_step();
        }
        CK(ok, "the retry lands row + trigger write (clean re-entry)");
        /* the leak, if present, rides the retry's OWN entry (the hook
         * appends at the next commit — this one), so its visibility is
         * simultaneous with k3's aux: assert directly, no extra pump */
        u64 av = 0;
        CK(a_db_get(fdb, aux | k2, &av, 0) == A_ERR_NOTFOUND,
           "the vetoed round's queued write never leaked (engine-57)");
        CK(a_db_get(ndb, aux | k2, &av, 0) == A_ERR_NOTFOUND,
           "no leak on the leader either");
    }

    /* teardown: the node engine unwires before its db dies (the edge
     * is the standalone edge — main's teardown owns it) */
    a_sql_trigger_unwire(ndb);
    printf("ok  trigger raft fire: one entry, applier-atomic, the veto\n");
    return 0;
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0x7A61ull;

    if (t_parse()) goto done;
    if (up_cluster()) goto done;
    if (up_tables()) goto done;
    if (up_dataplane()) goto done;
    if (t_wire()) goto done;
    if (up_fns()) goto done;
    if (t_ddl()) goto done;
    if (t_fire()) goto done;
    if (t_engine56()) goto done;
    if (t_raft()) goto done;

done:
    if (g_sqldb) a_db_close(g_sqldb);
    if (g_edge) a_edge_close(g_edge);
    if (g_host) a_wasm_host_free(g_host);
    for (int i = 0; i < 2; i++){
        if (g_ccat[i]) a_catalog_close(g_ccat[i]);
        if (g_cnode[i]) a_node_close(g_cnode[i]);
        if (g_cenv[i]) a_env_free(g_cenv[i]);
    }
    printf("test_triggers: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

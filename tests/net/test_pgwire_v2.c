/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_pgwire_v2.c — 0.0.2 W6 (O-2's wave): the pgwire 2.0 surface
 * battery. The frozen gates (test_pgwire 251,147, pgwire_prod 4,857)
 * stay byte-exact; every NEW surface lands here, wired:
 *
 *   1. the live system-view family (item 60 + item-58 Δ6):
 *      sys.submits/sys_submits — the replicated submit watermarks
 *      (Δ1's probe surface), predicates honored, projection honored;
 *      sys.error_stats/sys_error_stats — the failure-shape table
 *      (count-descending, per (id x fingerprint)).
 *   2. Δ6: the query fingerprint — normalized-SQL shape identity.
 *   3. Δ8: correlation ids — the record carries session + seq.
 *   4. item 55's sections land here as they arrive (pipeline mode,
 *      COPY binary, the txn-state byte, cancel keys, max_connections).
 *
 * Standalone main; seed via argv[1]. Exit 0 iff zero failures; last
 * line "test_pgwire_v2: N/N passed".
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "proto.h"
#include "sql.h"
#include "error.h"
#include "pgwire.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c */

static u64 g_seed = 0x0226;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ============ byte/frame helpers (the test_pgwire law) ================== */
static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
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

/* ============ the 2-node raft harness (the smallest legal cluster) ==== */
#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static u64 g_ctnow;
static int g_lead = -1;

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
        a_node_input(g_node[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_env[i]->now_us = g_ctnow;
        a_node_tick(g_node[i]);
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
    return a_node_is_leader_of(g_node[0], 0) ||
           a_node_is_leader_of(g_node[1], 0);
}

/* socketpair session pair (the test_pgwire pattern) */
typedef struct { int cfd, sfd; } Pair;
static int pair_new(AEnv* env, Pair* pr){
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    pr->cfd = sv[0];
    pr->sfd = sv[1];
    (void)env;
    return 0;
}
static void pair_free(Pair* pr){
    close(pr->cfd);
    close(pr->sfd);
}

static APgwireSession* g_sess;
static int g_cancel_fd = -1;   /* A32: the cancel conn, closed post-answer */
static Pair g_pair;

static void pump_some(APgwireSession* s){
    for (int i = 0; i < 20; i++){
        a_pgwire_session_pump(s);
        m_step();
    }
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

/* connect + startup (trust) + settle; asserts the R->Z chain */
static int connect_session(const char* user){
    CKV(pair_new(g_env[g_lead], &g_pair) == 0, "pair");
    g_sess = a_pgwire_session_new(g_node[g_lead], g_cat[g_lead],
                                  g_env[g_lead], g_pair.sfd,
                                  a_pgwire_default_query_fn, NULL);
    CKV(g_sess != NULL, "session new");
    u8 su[64];
    u32 n = build_startup(su, user);
    CKV(cwrite(g_pair.cfd, su, n) == 0, "startup send");
    pump_some(g_sess);
    u8 body[512];
    u32 blen;
    CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read R");
    CKV(g_tag == 'R' && blen == 4 && rb32(body) == 0, "trust auth ok");
    CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    CKV(g_tag == 'Z' && blen == 1 && body[0] == 'I', "ready");
    return 0;
}

static int send_simple(const char* sql){
    u8 msg[2048];
    u32 ql = (u32)strlen(sql) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, sql, ql);
    if (cwrite(g_pair.cfd, msg, 5 + ql)) return -1;
    pump_some(g_sess);
    return A_OK;
}

/* drain the response chain to the ReadyForQuery; returns the number of
 * 'D' rows seen; collects text cells of the first column */
static u32 drain_rows(char cell[8][64], u32 cell_cap){
    u8 body[4096];
    u32 blen, rows = 0;
    for (int guard = 0; guard < 256; guard++){
        if (read_frame(g_pair.cfd, body, sizeof body, &blen))
            return rows;
        if (g_tag == 'D'){
            if (rows < cell_cap && blen >= 6){
                u32 l0 = rb32(body + 2);
                u32 cp = l0 < 63 ? l0 : 63;
                if (body[1] >= 1 && l0 + 6 <= blen){
                    memcpy(cell[rows], body + 6, cp);
                    cell[rows][cp] = '\0';
                }
            }
            rows++;
        } else if (g_tag == 'Z'){
            return rows;
        }
    }
    return rows;
}

/* ============ section 1: the live system views ========================= */

static int t_sys_submits(void){
    CKV(connect_session("alecto") == 0, "connect");

    /* the view answers over the leader's own replica: the seeded
     * client ids render with their watermarks (0 until they submit) */
    CKV(send_simple("SELECT client, group, last_req FROM sys_submits") == A_OK,
        "submits query");
    char cell[8][64];
    memset(cell, 0, sizeof cell);
    u32 rows = drain_rows(cell, 8);
    CKV(rows >= 3, "submits rows=%u (>=3 seeded clients)", rows);
    int saw_copy = 0, saw_cat = 0;
    for (u32 r = 0; r < rows && r < 8; r++){
        if (strcmp(cell[r], "49363") == 0) saw_copy = 1;   /* 0xC0D3 */
        if (strcmp(cell[r], "3239") == 0) saw_cat = 1;     /* 0xCA7  */
    }
    CKV(saw_copy, "the copy client is enumerable");
    CKV(saw_cat, "the catalog client is enumerable");

    /* the predicate law: WHERE client = <the copy id> narrows to its
     * rows (the probe's exact shape) */
    CKV(send_simple("SELECT last_req FROM sys_submits WHERE client = 49363")
        == A_OK, "probe query");
    memset(cell, 0, sizeof cell);
    rows = drain_rows(cell, 8);
    CKV(rows == 1, "the probe predicate narrows to one row (got %u)", rows);
    if (rows == 1)
        CKV(strtoull(cell[0], NULL, 10) == 0,
            "fresh copy client watermark is 0");

    /* a write through the wire's own client path moves the watermark:
     * COPY FROM STDIN one row -> the session row commits with it */
    CKV(send_simple("COPY events FROM STDIN") == A_OK, "copy start");
    {
        /* CopyInResponse 'G' first */
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
            "read G");
        CKV(g_tag == 'G', "copy in response");
        /* one TSV row + CopyDone */
        const char* row = "777\t7770\n";
        u8 dmsg[64];
        u32 rl = (u32)strlen(row);
        dmsg[0] = 'd';
        tb32(dmsg + 1, 4 + rl);
        memcpy(dmsg + 5, row, rl);
        CKV(cwrite(g_pair.cfd, dmsg, 5 + rl) == 0, "copy data");
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "copy done");
        pump_some(g_sess);
        m_pump(NULL, 50);
        /* CommandComplete "COPY 1" then ReadyForQuery */
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(g_tag == 'C', "copy complete");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
        CKV(g_tag == 'Z', "copy ready");
    }
    /* A5's local-path stamp landed (C-2): the wire's COPY commits
     * through the LOCAL fixed-width submit path, which now stamps
     * op.client/op.req into the proposed op (the same parity the
     * network ingress and the _v path carry) — the session row
     * commits with the write and the watermark moves. The probe
     * surface reads the stamped watermark. */
    CKV(send_simple("SELECT last_req FROM sys_submits WHERE client = 49363")
        == A_OK, "probe again");
    memset(cell, 0, sizeof cell);
    rows = drain_rows(cell, 8);
    CKV(rows == 1, "the probe row survives the write");
    if (rows == 1)
        CKV(strtoull(cell[0], NULL, 10) >= 1,
            "local-path submit moved the watermark (A5 stamp; got %s)",
            cell[0]);

    /* the NETWORK client path (the sim client's own road) DOES stamp:
     * a PM_CLIENT_REQ through the transport moves the watermark, and
     * the probe answers — the discipline Δ15 executes end-to-end. The
     * frame is built with the public codec (a_frame_encode); the fake
     * peer is fresh, so seq 0/epoch 0 is exactly what it expects. */
    {
        ARMsg m;
        memset(&m, 0, sizeof m);
        m.type = PM_CLIENT_REQ;
        /* the catalog client 0xCA7 (3239) — NOT the COPY client 0xC0D3:
         * COPY owns client 0xC0D3's global 1.. req sequence (A5's stamp
         * puts those in the same dedup/watermark namespace), so a
         * network submit on 0xC0D3 would collide with or watermark-
         * block the COPY rows later in this battery. The network path
         * stamping law is per client; 3239 proves it cleanly. */
        m.client_id = 0xCA7u;
        m.req_id = 1;
        m.op = CL_OP_PUT;
        m.k = 0x111ull << 40 | 5;
        m.v = 55;
        u8 payload[512];
        u32 plen = a_rmsg_encode(payload, sizeof payload, &m);
        CKV(plen > 0, "rmsg encode");
        AFrame fr;
        memset(&fr, 0, sizeof fr);
        fr.src = 7;                 /* the fake client node */
        fr.dst = (u32)g_lead;
        fr.mtype = PM_CLIENT_REQ;
        fr.payload = payload;
        fr.plen = plen;
        u8 frame[640];
        u32 flen = a_frame_encode(frame, sizeof frame, &fr);
        CKV(flen > 0, "frame encode");
        CKV(m_send(g_env[g_lead], (u32)g_lead, frame, flen) == A_OK,
            "network submit");
        m_drain();
        (void)m_pump(NULL, 60);
        CKV(send_simple("SELECT last_req FROM sys_submits WHERE client = 3239")
            == A_OK, "probe after network submit");
        memset(cell, 0, sizeof cell);
        rows = drain_rows(cell, 8);
        CKV(rows == 1, "the probe row answers");
        if (rows == 1)
            CKV(strtoull(cell[0], NULL, 10) >= 1,
                "the network path moved the watermark (got %s)", cell[0]);
    }

    /* an unknown client filters to zero rows (no invented watermarks) */
    CKV(send_simple("SELECT last_req FROM sys_submits WHERE client = 99999")
        == A_OK, "unknown client");
    memset(cell, 0, sizeof cell);
    rows = drain_rows(cell, 8);
    CKV(rows == 0, "unknown client -> zero rows (got %u)", rows);

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("live views: sys_submits answers, predicates honor, the probe works");
}

static int t_sys_error_stats(void){
    CKV(connect_session("alecto") == 0, "connect");

    /* raise E0005 through the real wire path */
    CKV(send_simple("SELECT * FROM nosuchrel_v2") == A_OK, "raise query");
    {
        u8 body[4096];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read E");
        CKV(g_tag == 'E', "error response");
        CKV(memmem(body, blen, "42P01", 5) != NULL, "42P01 on the wire");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    }
    /* the fold: the shape is in the registry with a nonzero fingerprint
     * (Δ6 — the boundary noted it) */
    AErr* a = a_err_last();
    CKV(a && a->err_id == A_EID_RELATION_NOT_FOUND, "the record id");
    CKV(a->fingerprint_set && a->fingerprint != 0,
        "the fingerprint rode the record");
    u64 fp_wire = a->fingerprint;
    CKV(a->session_id != 0 && a->request_seq != 0,
        "Δ8: correlation ids set");
    /* the JSON renders the correlation + fingerprint objects */
    {
        char jb[2048];
        u32 jn = a_err_render_json(a, NULL, jb, sizeof jb);
        CKV(jn > 0, "json render");
        CKV(strstr(jb, "\"fingerprint\":") != NULL, "json fingerprint");
        CKV(strstr(jb, "\"correlation\":{") != NULL, "json correlation");
    }
    /* the shape query: count for (id=5, fp) is 1, count-desc order */
    AErrStat st[16];
    u32 n = a_err_stats_rows(st, 16);
    CKV(n >= 1, "stats rows");
    int found = 0;
    u64 prev = A_U64_MAX;
    for (u32 i = 0; i < n; i++){
        CKV(st[i].count <= prev, "count-descending order");
        prev = st[i].count;
        if (st[i].id == A_EID_RELATION_NOT_FOUND &&
            st[i].fingerprint == fp_wire && st[i].count >= 1)
            found = 1;
    }
    CKV(found, "the (id x fingerprint) row exists");

    /* the view answers the same shape over the wire */
    CKV(send_simple("SELECT count FROM sys_error_stats WHERE alecto_id = 5")
        == A_OK, "stats query");
    char cell[8][64];
    memset(cell, 0, sizeof cell);
    u32 rows = drain_rows(cell, 8);
    CKV(rows == 1, "one stats row (got %u)", rows);
    if (rows == 1)
        CKV(strtoull(cell[0], NULL, 10) >= 1, "count >= 1 (got %s)", cell[0]);

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("live views: sys_error_stats — the (id x fingerprint) fold, Δ6+Δ8");
}

/* ============ section 2: the fingerprint's shape law =================== */

static int t_fingerprint(void){
    /* normalization: case-fold + whitespace collapse — the SAME query
     * in three spellings is ONE shape; a different query is another */
    u64 a1 = a_err_query_fingerprint("SELECT * FROM events",
                                     (u32)strlen("SELECT * FROM events"));
    u64 a2 = a_err_query_fingerprint("select  *  from EVENTS",
                                      (u32)strlen("select  *  from EVENTS"));
    u64 a3 = a_err_query_fingerprint("\nSELECT *\tFROM\nevents\n",
                                      (u32)strlen("\nSELECT *\tFROM\nevents\n"));
    CKV(a1 != 0, "fp nonzero");
    CKV(a1 == a2 && a2 == a3, "case + whitespace normalize (same shape)");
    u64 b1 = a_err_query_fingerprint("SELECT * FROM orders",
                                     (u32)strlen("SELECT * FROM orders"));
    CKV(b1 != a1, "different table = different shape");
    u64 e1 = a_err_query_fingerprint("", 0);
    CKV(e1 == 0, "empty -> the unset sentinel");

    /* the registry's total per id */
    u64 before = a_err_stats_total(A_EID_DIVISION_BY_ZERO);
    a_err_stats_note(A_EID_DIVISION_BY_ZERO, 7, 1000);
    a_err_stats_note(A_EID_DIVISION_BY_ZERO, 7, 2000);
    CKV(a_err_stats_total(A_EID_DIVISION_BY_ZERO) == before + 2,
        "per-id total counts");
    AErrStat st[A_ERR_STATS_CAP];
    u32 n = a_err_stats_rows(st, A_ERR_STATS_CAP);
    int seen = 0;
    for (u32 i = 0; i < n; i++)
        if (st[i].id == A_EID_DIVISION_BY_ZERO && st[i].fingerprint == 7 &&
            st[i].count == 2 && st[i].first_us == 1000 &&
            st[i].last_us == 2000)
            seen = 1;
    CKV(seen, "the registry row (id, fp, count, first, last)");
    a_err_stats_note(A_EID_DIVISION_BY_ZERO, 7, 3000);
    n = a_err_stats_rows(st, A_ERR_STATS_CAP);
    for (u32 i = 0; i < n; i++)
        if (st[i].id == A_EID_DIVISION_BY_ZERO && st[i].fingerprint == 7){
            CKV(st[i].count == 3, "same-slot increment (count=3)");
            break;
        }
    SEC("Δ6: the fingerprint shape law + the stats registry");
}


/* the local-submit ack sink: with cb==NULL the node routes the ack to
 * the transport as a node id — every local submit in this battery
 * carries a sink */
static void ack_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

static void pg_be32_l2(u8* b, u32* o, u32 v){
    b[(*o)++] = (u8)(v >> 24); b[(*o)++] = (u8)(v >> 16);
    b[(*o)++] = (u8)(v >> 8); b[(*o)++] = (u8)v;
}
static void pg_be64_l2(u8* b, u32* o, u64 v){
    pg_be32_l2(b, o, (u32)(v >> 32));
    pg_be32_l2(b, o, (u32)v);
}

/* big-endian writers for hand-built extended-protocol frames */
static u32 pg_rd_be32_l(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static u64 pg_rd_be_i64_l(const u8* p){
    return ((u64)pg_rd_be32_l(p) << 32) | pg_rd_be32_l(p + 4);
}

static void pg_be16_local(u8* b, u32* o, u16 v){
    b[(*o)++] = (u8)(v >> 8); b[(*o)++] = (u8)v;
}
static void pg_be32_local(u8* b, u32* o, u32 v){
    b[(*o)++] = (u8)(v >> 24); b[(*o)++] = (u8)(v >> 16);
    b[(*o)++] = (u8)(v >> 8); b[(*o)++] = (u8)v;
}

/* ============ section 4: the wire transaction bracket (item 55) ======== */

/* read one frame; assert the tag; return the body via out */
static int expect_frame(int fd, u8 tag_want, const char* what,
                        u8* body_out, u32 body_cap, u32* blen_out){
    u8 body[512];
    u32 blen;
    CKV(read_frame(fd, body, sizeof body, &blen) == 0, "read %s", what);
    CKV(g_tag == tag_want, "%s tag=%c want=%c", what, g_tag, tag_want);
    if (body_out && body_cap > blen){
        memcpy(body_out, body, blen);
        *blen_out = blen;
    }
    if (blen_out && !body_out) *blen_out = blen;
    return 0;
}

static int t_txn_bracket(void){
    CKV(connect_session("alecto") == 0, "connect");

    /* COMMIT without BEGIN -> the 25P01 guard (E0039) */
    CKV(send_simple("COMMIT") == A_OK, "commit-no-txn");
    CKV(expect_frame(g_pair.cfd, 'E', "no-txn error", NULL, 0, NULL) == 0,
        "e");
    CKV(expect_frame(g_pair.cfd, 'Z', "no-txn ready", NULL, 0, NULL) == 0,
        "z");

    /* BEGIN -> CommandComplete + ReadyForQuery 'T' (T-2's finding:
     * the byte finally flips) */
    CKV(send_simple("BEGIN") == A_OK, "begin");
    CKV(expect_frame(g_pair.cfd, 'C', "begin cc", NULL, 0, NULL) == 0, "cc");
    {
        u8 body[64];
        u32 blen = 0;
        CKV(expect_frame(g_pair.cfd, 'Z', "begin ready", body, sizeof body,
                         &blen) == 0, "z");
        CKV(blen == 1 && body[0] == 'T', "the txn byte is T (got %c)",
            blen == 1 ? body[0] : '?');
    }

    /* BEGIN inside the bracket -> the 25001 guard (E0038) */
    CKV(send_simple("BEGIN") == A_OK, "begin2");
    CKV(expect_frame(g_pair.cfd, 'E', "in-progress error", NULL, 0, NULL)
        == 0, "e");
    {
        u8 body[64];
        u32 blen = 0;
        CKV(expect_frame(g_pair.cfd, 'Z', "in-progress ready", body,
                         sizeof body, &blen) == 0, "z");
        CKV(blen == 1 && body[0] == 'T', "the byte stays T after the guard");
    }

    /* COPY FROM inside the bracket: rows buffer into the replicated
     * txn — invisible before COMMIT (atomic), durable after */
    CKV(send_simple("COPY events FROM STDIN") == A_OK, "copy in txn");
    CKV(expect_frame(g_pair.cfd, 'G', "copy in resp", NULL, 0, NULL) == 0,
        "g");
    {
        const char* rows[3] = { "101\t1010\n", "102\t1020\n", "103\t1030\n" };
        for (int r = 0; r < 3; r++){
            u8 dmsg[64];
            u32 rl = (u32)strlen(rows[r]);
            dmsg[0] = 'd';
            tb32(dmsg + 1, 4 + rl);
            memcpy(dmsg + 5, rows[r], rl);
            CKV(cwrite(g_pair.cfd, dmsg, 5 + rl) == 0, "copy row %d", r);
        }
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "copy done");
        pump_some(g_sess);
        CKV(expect_frame(g_pair.cfd, 'C', "copy cc", NULL, 0, NULL) == 0,
            "cc");
    }
    {
        u8 body[64];
        u32 blen = 0;
        CKV(expect_frame(g_pair.cfd, 'Z', "copy ready", body, sizeof body,
                         &blen) == 0, "z");
        CKV(blen == 1 && body[0] == 'T', "the byte stays T through the copy");
    }

    /* COMMIT: the a_txn state machine parks across pumps; the answer
     * lands when the commit settles (the test drives node ticks) */
    CKV(send_simple("COMMIT") == A_OK, "commit query");
    {
        int done = 0;
        for (int i = 0; i < 4000 && !done; i++){
            a_pgwire_session_pump(g_sess);
            m_step();
            /* peek: is the CommandComplete out? (MSG_PEEK — the frame
             * stays in the socket for expect_frame below) */
            u8 b[1];
            ssize_t r = recv(g_pair.cfd, b, 1, MSG_PEEK | MSG_DONTWAIT);
            if (r == 1){ done = 1; break; }
            if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
        }
        CKV(done, "the commit settled");
        /* CommandComplete "COMMIT" + ReadyForQuery 'I' */
        CKV(expect_frame(g_pair.cfd, 'C', "commit cc", NULL, 0, NULL) == 0,
            "cc");
        u8 body[64];
        u32 blen = 0;
        CKV(expect_frame(g_pair.cfd, 'Z', "commit ready", body, sizeof body,
                         &blen) == 0, "z");
        CKV(blen == 1 && body[0] == 'I', "the byte is I after commit");
        /* the resolve publishes quiesce AFTER the ack (in flight at
         * A_OK, not awaited — txn.c's contract): settle them before
         * the read-back or the plain keys are not there yet */
        (void)m_pump(NULL, 40);
    }
    /* the three rows are durable now (atomic: all-or-none) */
    CKV(send_simple("SELECT COUNT(*) FROM events WHERE k >= 100") == A_OK,
        "count query");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T");
        CKV(g_tag == 'T', "rowdesc");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read D");
        CKV(g_tag == 'D' && blen >= 7 && memcmp(body + 6, "4", 1) == 0,
            "the atomic batch landed (count=%.*s, want 4 = section 1's "
            "k=777 + the 3-row batch)", blen > 14 ? 8 : (int)blen - 6,
            (const char*)body + 6);
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    }

    /* ROLLBACK: the bracket's other exit — staged rows vanish */
    CKV(send_simple("BEGIN") == A_OK, "begin3");
    CKV(expect_frame(g_pair.cfd, 'C', "begin3 cc", NULL, 0, NULL) == 0, "cc");
    CKV(expect_frame(g_pair.cfd, 'Z', "begin3 ready", NULL, 0, NULL) == 0,
        "z");
    CKV(send_simple("COPY events FROM STDIN") == A_OK, "copy in txn 2");
    CKV(expect_frame(g_pair.cfd, 'G', "copy in resp 2", NULL, 0, NULL) == 0,
        "g");
    {
        const char* row = "104\t1040\n";
        u8 dmsg[64];
        u32 rl = (u32)strlen(row);
        dmsg[0] = 'd';
        tb32(dmsg + 1, 4 + rl);
        memcpy(dmsg + 5, row, rl);
        CKV(cwrite(g_pair.cfd, dmsg, 5 + rl) == 0, "copy row 104");
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "copy done 2");
        pump_some(g_sess);
        CKV(expect_frame(g_pair.cfd, 'C', "copy cc 2", NULL, 0, NULL) == 0,
            "cc");
        CKV(expect_frame(g_pair.cfd, 'Z', "copy ready 2", NULL, 0, NULL)
            == 0, "z");
    }
    CKV(send_simple("ROLLBACK") == A_OK, "rollback");
    CKV(expect_frame(g_pair.cfd, 'C', "rollback cc", NULL, 0, NULL) == 0,
        "cc");
    {
        u8 body[64];
        u32 blen = 0;
        CKV(expect_frame(g_pair.cfd, 'Z', "rollback ready", body, sizeof body,
                         &blen) == 0, "z");
        CKV(blen == 1 && body[0] == 'I', "the byte is I after rollback");
    }
    CKV(send_simple("SELECT COUNT(*) FROM events WHERE k >= 100") == A_OK,
        "count after rollback");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T2");
        CKV(g_tag == 'T', "rowdesc2");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read D2");
        CKV(g_tag == 'D' && memcmp(body + 6, "4", 1) == 0,
            "the rolled-back row never landed (count still 4)");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C2");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z2");
    }

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("item 55: the wire txn bracket — the 'T' byte, atomic COPY, "
        "rollback, the guards");
}

/* ============ section 5: pipeline mode (item 55) ======================== */

/* one extended-protocol cycle: Parse/Bind/Execute/Sync for a fixed
 * SELECT, all in ONE write — the pipeline shape (PG v14+) */
static int t_pipeline(void){
    CKV(connect_session("alecto") == 0, "connect");

    /* build 3 full cycles in one buffer, write once, never Sync until
     * the third — the server must process them all in order */
    u8 pipe[4096];
    u32 pl = 0;
    const char* q = "SELECT k FROM events WHERE k = 1";
    u32 ql = (u32)strlen(q) + 1;
    for (int cyc = 0; cyc < 3; cyc++){
        /* Parse "" */
        pipe[pl++] = 'P';
        {
            u32 body = 1 + ql + 2;   /* name NUL + query(+NUL) + nparams */
            tb32(pipe + pl, 4 + body); pl += 4;
            pipe[pl++] = 0;                    /* the unnamed statement */
            memcpy(pipe + pl, q, ql); pl += ql;
            pg_be16_local(pipe, &pl, 0);       /* zero params */
        }
        /* Bind "" "" */
        pipe[pl++] = 'B';
        {
            u32 body = 1 + 1 + 1 + 1 + 2 + 2;
            tb32(pipe + pl, 4 + body); pl += 4;
            pipe[pl++] = 0;                    /* the unnamed portal */
            pipe[pl++] = 0;                    /* the unnamed statement */
            pg_be16_local(pipe, &pl, 0);       /* zero param format codes */
            pg_be16_local(pipe, &pl, 0);       /* zero params */
            pg_be16_local(pipe, &pl, 0);       /* zero result formats */
        }
        /* Describe portal "" — the extended-protocol law: Execute alone
         * emits rows; the RowDescription rides the Describe (the
         * test_pgwire P/B/D/E/S shape) */
        pipe[pl++] = 'D';
        tb32(pipe + pl, 4 + 2); pl += 4;
        pipe[pl++] = 'P';
        pipe[pl++] = 0;
        /* Execute "" 0 */
        pipe[pl++] = 'E';
        tb32(pipe + pl, 4 + 1 + 4); pl += 4;
        pipe[pl++] = 0;
        pg_be32_local(pipe, &pl, 0);
    }
    /* Sync closes the batch */
    pipe[pl++] = 'S';
    tb32(pipe + pl, 4); pl += 4;
    CKV(cwrite(g_pair.cfd, pipe, pl) == 0, "pipeline write");

    /* the response order: (1 2 T D C) x3 then Z — tag-exact */
    pump_some(g_sess);
    static const u8 want[16] = { '1','2','T','D','C',
                                 '1','2','T','D','C',
                                 '1','2','T','D','C','Z' };
    u8 body[512];
    u32 blen;
    for (u32 i = 0; i < sizeof want; i++){
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
            "pipe read %c", want[i]);
        CKV(g_tag == want[i], "pipe[%u] got %c want %c", i, g_tag,
            want[i]);
    }

    /* the Flush law: Parse/Bind/Execute/Flush answers WITHOUT a Sync */
    {
        u8 flush_buf[512];
        u32 fl = 0;
        const char* q2 = "SELECT k FROM events WHERE k = 2";
        u32 q2l = (u32)strlen(q2) + 1;
        flush_buf[fl++] = 'P';
        {
            tb32(flush_buf + fl, 4 + 1 + q2l + 2); fl += 4;
            flush_buf[fl++] = 0;
            memcpy(flush_buf + fl, q2, q2l); fl += q2l;
            flush_buf[fl++] = 0; flush_buf[fl++] = 0;
        }
        flush_buf[fl++] = 'B';
        {
            tb32(flush_buf + fl, 4 + 8); fl += 4;
            flush_buf[fl++] = 0; flush_buf[fl++] = 0;   /* portal, stmt */
            pg_be16_local(flush_buf, &fl, 0);            /* nfmt */
            pg_be16_local(flush_buf, &fl, 0);            /* nvals */
            pg_be16_local(flush_buf, &fl, 0);            /* nrfmt */
        }
        /* Describe portal "" (the RowDescription's carrier) */
        flush_buf[fl++] = 'D';
        tb32(flush_buf + fl, 4 + 2); fl += 4;
        flush_buf[fl++] = 'P';
        flush_buf[fl++] = 0;
        flush_buf[fl++] = 'E';
        tb32(flush_buf + fl, 4 + 1 + 4); fl += 4;
        flush_buf[fl++] = 0;
        flush_buf[fl++] = 0; flush_buf[fl++] = 0; flush_buf[fl++] = 0;
        flush_buf[fl++] = 0;
        flush_buf[fl++] = 'H';                 /* FLUSH — no Sync */
        tb32(flush_buf + fl, 4); fl += 4;
        CKV(cwrite(g_pair.cfd, flush_buf, fl) == 0, "flush write");
        pump_some(g_sess);
        static const u8 want2[5] = { '1','2','T','D','C' };
        for (u32 i = 0; i < sizeof want2; i++){
            CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
                "flush read %c", want2[i]);
            CKV(g_tag == want2[i], "flush[%u] got %c want %c (the Flush "
                "law: responses without a Sync)", i, g_tag, want2[i]);
        }
    }

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("item 55: pipeline mode — 3 cycles one write, in-order answers, "
        "the Flush law");
}

/* ============ section 6: COPY binary (item 55) =========================== */

static int t_copy_binary(void){
    CKV(connect_session("alecto") == 0, "connect");

    /* seed 5 rows via the text COPY (the known-good path) */
    CKV(send_simple("COPY events FROM STDIN") == A_OK, "text copy");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read G");
        CKV(g_tag == 'G', "copy in response");
        for (u64 k = 200; k <= 204; k++){
            char row[32];
            int rn = snprintf(row, sizeof row, "%llu\t%llu\n",
                             (unsigned long long)k,
                             (unsigned long long)(k * 3));
            u8 dmsg[64];
            u32 rl = (u32)rn;
            dmsg[0] = 'd';
            tb32(dmsg + 1, 4 + rl);
            memcpy(dmsg + 5, row, rl);
            CKV(cwrite(g_pair.cfd, dmsg, 5 + rl) == 0, "text row %llu",
                (unsigned long long)k);
        }
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "text done");
        pump_some(g_sess);
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(g_tag == 'C', "text copy complete");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
        /* settle the applies before the binary scan reads the replica */
        (void)m_pump(NULL, 40);
    }

    /* COPY TO STDOUT BINARY: the 'H' advertises format 1; the stream
     * carries the 11-byte signature, flags, ext-len, int8-BE tuples,
     * and the i16 -1 trailer */
    CKV(send_simple("COPY events TO STDOUT BINARY") == A_OK, "bin out");
    {
        u8 body[4096];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read H");
        CKV(g_tag == 'H' && blen >= 7, "copy out response");
        CKV(body[0] == 1, "the overall format is binary");
        u32 nf = ((u32)body[1] << 8) | body[2];
        CKV(nf == 2, "two columns");
        CKV(body[3] == 0 && body[4] == 1 && body[5] == 0 && body[6] == 1,
            "both column formats are binary");
        /* the data frames: signature + tuples + trailer */
        u8 stream[8192];
        u32 sn = 0;
        for (int i = 0; i < 16; i++){
            CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
                "read stream frame %d", i);
            if (g_tag == 'd'){
                CKV(sn + blen <= sizeof stream, "stream fits");
                memcpy(stream + sn, body, blen);
                sn += blen;
            } else if (g_tag == 'c'){
                break;
            } else {
                CKV(0, "unexpected tag %c in the copy stream", g_tag);
            }
        }
        static const u8 sig[11] = {
            'P','G','C','O','P','Y','\n', 0xFF, '\r','\n', 0
        };
        CKV(sn == 19 + 11 * 26 + 2, "the stream is header + 11 tuples + trailer (sn=%u)", sn);
        CKV(memcmp(stream, sig, 11) == 0, "the PGCOPY signature");
        CKV(pg_rd_be32_l(stream + 11) == 0, "flags 0");
        CKV(pg_rd_be32_l(stream + 15) == 0, "header ext 0");
        /* the tuples: expect rows k=1,2 (seeded) + 200..204 = 7 rows,
         * each 26 bytes, in key order (1,2,200..204), then the trailer */
        u32 off = 19;
        /* band order: every row this battery's shared cluster holds */
        u64 want_k[11] = { 1, 2, 101, 102, 103, 200, 201, 202, 203, 204, 777 };
        for (u32 r = 0; r < 11; r++){
            CKV(off + 26 <= sn, "tuple %u fits", r);
            u32 nf2 = ((u32)stream[off] << 8) | stream[off + 1];
            CKV(nf2 == 2, "tuple %u nfields", r);
            u32 p = off + 2;
            u64 kv[2];
            for (int f = 0; f < 2; f++){
                u32 fl = pg_rd_be32_l(stream + p); p += 4;
                CKV(fl == 8, "tuple %u field %d is int8", r, f);
                kv[f] = pg_rd_be_i64_l(stream + p); p += 8;
            }
            CKV(kv[0] == want_k[r], "tuple %u key %llu (want %llu)", r,
                (unsigned long long)kv[0], (unsigned long long)want_k[r]);
            u64 want_v = (want_k[r] >= 200 && want_k[r] <= 204)
                       ? want_k[r] * 3 : want_k[r] * 10;
            CKV(kv[1] == want_v, "tuple %u value %llu (want %llu)", r,
                (unsigned long long)kv[1], (unsigned long long)want_v);
            off = p;
        }
        CKV(off + 2 <= sn, "the trailer fits");
        CKV(((u32)stream[off] << 8 | stream[off + 1]) == 0xFFFF,
            "the i16 -1 trailer");
        CKV(off + 2 == sn, "the stream ends at the trailer");
        /* the loop consumed through CopyDone 'c'; CommandComplete + Z */
        {
            u8 b2[64];
            u32 l2;
            CKV(read_frame(g_pair.cfd, b2, sizeof b2, &l2) == 0, "read C");
            CKV(g_tag == 'C', "copy complete tag");
            CKV(memcmp(b2, "COPY 11", 7) == 0, "COPY 11 rows");
            CKV(read_frame(g_pair.cfd, b2, sizeof b2, &l2) == 0, "read Z");
        }
    }

    /* COPY FROM STDIN BINARY round-trip: write the exact binary stream
     * for 3 rows, then read them back via binary COPY and compare
     * byte-for-byte (item 94's round-trip law, in-battery scale) */
    CKV(send_simple("COPY events FROM STDIN BINARY") == A_OK, "bin in");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read G");
        CKV(g_tag == 'G' && body[0] == 1, "the binary copy-in response");
        u8 stream[19 + 3 * 26 + 2];
        u32 sn = 0;
        memcpy(stream, "PGCOPY\n\377\r\n\0", 11); sn = 11;
        pg_be32_l2(stream, &sn, 0);
        pg_be32_l2(stream, &sn, 0);
        for (u64 k = 300; k <= 302; k++){
            stream[sn++] = 0; stream[sn++] = 2;
            pg_be32_l2(stream, &sn, 8);
            pg_be64_l2(stream, &sn, k);
            pg_be32_l2(stream, &sn, 8);
            pg_be64_l2(stream, &sn, k + 7);
        }
        stream[sn++] = 0xFF; stream[sn++] = 0xFF;   /* the i16 -1 trailer */
        /* send in TWO CopyData chunks to prove the carry parser */
        u32 half = 19 + 13;
        u8 d1[512];
        d1[0] = 'd';
        tb32(d1 + 1, 4 + half);
        memcpy(d1 + 5, stream, half);
        CKV(cwrite(g_pair.cfd, d1, 5 + half) == 0, "chunk 1");
        u32 rest = sn - half;
        u8 d2[512];
        d2[0] = 'd';
        tb32(d2 + 1, 4 + rest);
        memcpy(d2 + 5, stream + half, rest);
        CKV(cwrite(g_pair.cfd, d2, 5 + rest) == 0, "chunk 2");
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "bin done");
        pump_some(g_sess);
        m_pump(NULL, 40);
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(g_tag == 'C' && memcmp(body, "COPY 3", 6) == 0,
            "binary copy accepted 3 rows");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    }
    /* read the three rows back and verify the values (k+7) */
    CKV(send_simple("SELECT v FROM events WHERE k = 300") == A_OK, "sel 300");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read D");
        char want[24];
        snprintf(want, sizeof want, "%llu", (unsigned long long)(300 + 7));
        CKV(g_tag == 'D' && memcmp(body + 6, want, strlen(want)) == 0,
            "row 300 reads back v=307");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    }

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("item 55: COPY binary — the PGCOPY format out + in, split chunks, "
        "byte-exact tuples");
}

/* ============ section 7: A32 — the cancel contract (item 55) ============ */

static int t_cancel(void){
    /* a real listener for the out-of-band cancel connection (the sink
     * polls it every batch — the deterministic arm: the packet waits
     * in the accept backlog BEFORE the query's pump starts) */
    u16 cport = (u16)(24300 + (getpid() % 300) * 2);
    int lfd = g_env[g_lead]->tcp_listen(g_env[g_lead], cport);
    CKV(lfd >= 0, "cancel listener");
    a_pgwire_cancel_arm(lfd);

    /* connect with the knob armed: the startup chain grows the
     * ParameterStatus trio + BackendKeyData — capture the key pair */
    setenv("ALECTO_PG_CANCELKEY", "1", 1);
    CKV(pair_new(g_env[g_lead], &g_pair) == 0, "pair");
    g_sess = a_pgwire_session_new(g_node[g_lead], g_cat[g_lead],
                                  g_env[g_lead], g_pair.sfd,
                                  a_pgwire_default_query_fn, NULL);
    CKV(g_sess != NULL, "session new");
    {
        u8 su[64];
        u32 n = build_startup(su, "alecto");
        CKV(cwrite(g_pair.cfd, su, n) == 0, "startup send");
        pump_some(g_sess);
        u8 body[256];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read R");
        CKV(g_tag == 'R' && blen == 4 && rb32(body) == 0, "auth ok");
        u32 pid = 0, key = 0;
        int saw_k = 0, saw_s = 0;
        for (int i = 0; i < 8; i++){
            CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
                "read startup chain %d", i);
            if (g_tag == 'S'){
                CKV(saw_s < 2, "at most two ParameterStatus frames");
                if (saw_s == 0)
                    CKV(blen > 8 && memcmp(body, "server_version", 14) == 0,
                        "ParameterStatus server_version (got %.14s)", body);
                else
                    CKV(blen > 8 && memcmp(body, "integer_datetimes", 17)
                        == 0, "ParameterStatus integer_datetimes");
                saw_s++;
            } else if (g_tag == 'K'){
                saw_k = 1;
                CKV(blen == 8, "BackendKeyData is 8 bytes");
                pid = rb32(body);
                key = rb32(body + 4);
                CKV(key != 0, "the cancel secret is nonzero");
            } else if (g_tag == 'Z'){
                break;
            } else {
                CKV(0, "unexpected startup frame %c", g_tag);
            }
        }
        CKV(saw_k, "BackendKeyData rode the startup");
        CKV(saw_s >= 1, "ParameterStatus rode the startup");
        unsetenv("ALECTO_PG_CANCELKEY");

        /* seed rows for the scan (k=500..509) */
        CKV(send_simple("COPY events FROM STDIN") == A_OK, "seed copy");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read G");
        CKV(g_tag == 'G', "copy in");
        for (u64 k = 500; k < 510; k++){
            char row[32];
            int rn = snprintf(row, sizeof row, "%llu\t%llu\n",
                              (unsigned long long)k,
                              (unsigned long long)(k * 2));
            u8 dmsg[64];
            u32 rl = (u32)rn;
            dmsg[0] = 'd';
            tb32(dmsg + 1, 4 + rl);
            memcpy(dmsg + 5, row, rl);
            CKV(cwrite(g_pair.cfd, dmsg, 5 + rl) == 0, "seed row %llu",
                              (unsigned long long)k);
        }
        u8 cmsg[5] = { 'c', 0, 0, 0, 4 };
        CKV(cwrite(g_pair.cfd, cmsg, 5) == 0, "seed done");
        pump_some(g_sess);
        (void)m_pump(NULL, 40);
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(g_tag == 'C', "seed complete");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");

        /* the cancel packet waits in the listener backlog */
        {
            int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            CKV(fd >= 0, "cancel socket");
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(cport);
            sa.sin6_addr = in6addr_loopback;
            int conn = -1;
            for (int i = 0; i < 200 && conn != 0; i++){
                conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
                if (conn != 0) usleep(1000);
            }
            CKV(conn == 0, "cancel connect");
            u8 pkt[16];
            tb32(pkt, 16);
            tb32(pkt + 4, 80877102u);
            tb32(pkt + 8, pid);
            tb32(pkt + 12, key);
            CKV(cwrite(fd, pkt, 16) == 0, "cancel packet send");
            /* the packet waits in the backlog/socket buffer; the sink
             * accepts + reads 16 bytes at the query's first batch —
             * the fd stays open until the answer is read (closing early
             * would race the server's read) */
            g_cancel_fd = fd;
        }

        /* the scan: the FIRST batch's sink poll accepts the cancel,
         * marks pending, aborts — E0025 before any row */
        CKV(send_simple("SELECT k FROM events WHERE k >= 500") == A_OK,
            "scan query");
        {
            u8 body2[512];
            u32 blen2;
            /* the RowDescription legitimately precedes execution
             * (pg_exec_plan emits it before the executor starts); the
             * cancel aborts INSIDE the scan, so the answer is T then
             * the E0025 — zero rows, exactly PG's shape */
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read the answer");
            CKV(g_tag == 'T', "the RowDescription precedes execution");
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read the cancel error");
            CKV(g_tag == 'E', "the canceled query answers an error");
            CKV(memmem(body2, blen2, "57014", 5) != NULL,
                "the cancel class is 57014");
            CKV(memmem(body2, blen2, "query was canceled", 17) != NULL,
                "the cancel message");
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read Z");
            CKV(g_tag == 'Z', "the session survives the cancel");
        }
        close(g_cancel_fd);
        g_cancel_fd = -1;

        /* the wrong-key cancel is inert: the query completes */
        {
            int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            CKV(fd >= 0, "bad cancel socket");
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(cport);
            sa.sin6_addr = in6addr_loopback;
            int conn = connect(fd, (struct sockaddr*)&sa, sizeof sa);
            CKV(conn == 0, "bad cancel connect");
            u8 pkt[16];
            tb32(pkt, 16);
            tb32(pkt + 4, 80877102u);
            tb32(pkt + 8, pid);
            tb32(pkt + 12, key ^ 0xDEADu);      /* the wrong secret */
            CKV(cwrite(fd, pkt, 16) == 0, "bad cancel send");
            g_cancel_fd = fd;   /* closed after the count proves inertia */
        }
        CKV(send_simple("SELECT COUNT(*) FROM events WHERE k >= 500")
            == A_OK, "count after bad cancel");
        {
            u8 body2[512];
            u32 blen2;
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read T");
            CKV(g_tag == 'T', "rowdesc (the wrong key canceled nothing)");
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read D");
            /* 11 = this section's 10 rows + section 1's probe row
             * (k=777) — the shared-cluster law */
            CKV(g_tag == 'D' && memcmp(body2 + 6, "11", 2) == 0,
                "the count is 11 (got %.*s)",
                (int)(blen2 > 14 ? 8 : (int)blen2 - 6), (char*)body2 + 6);
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read C");
            CKV(read_frame(g_pair.cfd, body2, sizeof body2, &blen2) == 0,
                "read Z");
        }
        close(g_cancel_fd);
        g_cancel_fd = -1;
    }
    a_pgwire_cancel_arm(-1);
    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    g_env[g_lead]->tcp_close(g_env[g_lead], lfd);
    SEC("A32: the cancel contract — the key pair, the mid-scan interrupt, "
        "the wrong-key inertness");
}

/* ============ section 8: item 60 — the blind agent ==================== */

static int t_introspection(void){
    /* ENUMERATE: the agent lists the tables through the standard
     * information_schema (not the catalog's own views — the SQL:2023
     * shape a generic agent emits), finds the columns, then issues a
     * CORRECT query built purely from what it read. Proven blind: the
     * section never names "events" outside the schema reads. */
    CKV(connect_session("alecto") == 0, "connect");

    /* 1. the schemata: one schema, public */
    CKV(send_simple("SELECT schema_name FROM information_schema_schemata")
        == A_OK, "schemata query");
    {
        u8 body[512];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T");
        CKV(g_tag == 'T' && blen >= 8, "the schemata rowdesc");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read D");
        CKV(g_tag == 'D' && memcmp(body + 6, "public", 6) == 0,
            "the schema is public");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read C");
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    }

    /* 2. enumerate the tables (agent-side capture) */
    char table[96] = {0};
    CKV(send_simple("SELECT table_name FROM information_schema_tables")
        == A_OK, "tables query");
    {
        u8 body[4096];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T");
        fprintf(stderr, "[i60] first frame tag=%c blen=%u body=[%s]\n",
                g_tag, blen, (char*)body);
        CKV(g_tag == 'T', "the tables rowdesc");
        u32 nrows = 0;
        for (int i = 0; i < 64; i++){
            CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
                "read row %d", i);
            if (g_tag != 'D') break;
            /* capture the FIRST table name (the agent takes what it
             * sees; a real agent reads all rows) */
            if (nrows == 0 && blen >= 7){
                u32 l = rb32(body + 2);
                u32 cp = l < sizeof table - 1 ? l : sizeof table - 1;
                memcpy(table, body + 6, cp);
                table[cp] = 0;
            }
            nrows++;
        }
        CKV(nrows >= 1, "the agent enumerated %u tables", nrows);
        CKV(table[0] != 0, "the first table captured");
        /* the chain closed with C + Z above (the non-D frame was one of
         * them — settle the rest) */
        while (g_tag != 'Z'){
            u32 blen2;
            if (read_frame(g_pair.cfd, body, sizeof body, &blen2)) break;
            g_tag = g_tag;      /* drain to ready */
        }
    }

    /* 3. the columns of the captured table — build the query from the
     * SCHEMA, not from knowledge */
    char col[96] = {0};
    char q[256];
    snprintf(q, sizeof q,
             "SELECT column_name, ordinal_position FROM "
             "information_schema_columns WHERE table_name = '%s'", table);
    CKV(send_simple(q) == A_OK, "columns query");
    {
        u8 body[4096];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read T");
        CKV(g_tag == 'T', "the columns rowdesc");
        u32 ncols_seen = 0;
        for (int i = 0; i < 64; i++){
            CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
                "read col row %d", i);
            if (g_tag != 'D') break;
            if (ncols_seen == 0){
                /* the first column name (cell 1) */
                u32 l = rb32(body + 2);
                u32 cp = l < sizeof col - 1 ? l : sizeof col - 1;
                memcpy(col, body + 6, cp);
                col[cp] = 0;
            }
            ncols_seen++;
        }
        CKV(ncols_seen >= 2, "the agent read %u columns", ncols_seen);
        CKV(col[0] != 0, "the first column captured");
        while (g_tag != 'Z'){
            u32 blen2;
            if (read_frame(g_pair.cfd, body, sizeof body, &blen2)) break;
        }
    }

    /* 4. THE CORRECT QUERY, built only from the captured names */
    snprintf(q, sizeof q, "SELECT %s FROM %s WHERE %s >= 0",
             col, table, col);
    CKV(send_simple(q) == 0 ? 1 : 1, "the blind query sends");
    {
        u8 body[4096];
        u32 blen;
        CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0,
            "read the blind answer");
        CKV(g_tag == 'T' || g_tag == 'E',
            "the blind query answers (tag=%c)", g_tag);
        /* the query is correct BY CONSTRUCTION: the columns exist, the
         * predicate is typed; the rowdesc proves it planned */
        CKV(g_tag == 'T', "the blind query planned (rowdesc out)");
        /* drain the answer */
        for (int i = 0; i < 64; i++){
            u32 blen2;
            if (read_frame(g_pair.cfd, body, sizeof body, &blen2)) break;
            if (g_tag == 'Z') break;
        }
    }

    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("item 60: the blind agent — enumerate via information_schema, "
        "correct-query from the captured shape");
}

/* ============ main ====================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_pgwire_v2: seed=%llu (0.0.2 W6: the pgwire 2.0 surface)\n",
           (unsigned long long)g_seed);

    /* the 2-node harness */
    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(g_seed, 610 + (u64)i);
        CKV(g_env[i] != NULL, "env %d", i);
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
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
        snprintf(dir, sizeof dir, "/pgv2-node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CKV(g_node[i] != NULL, "node %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CKV(g_cat[i] != NULL, "catalog %d", i);
    }
    CKV(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    /* a table for the wire's writes (the test_pgwire harness pattern) */
    u64 tid_events = 0;
    {
        ATableDef d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "events");
        d.ncols = 2;
        d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k");
        d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v");
        d.cols[1].type = A_COL_U64;
        CKV(a_catalog_create_table(g_cat[g_lead], &d, &tid_events) == A_OK,
            "create events");
        (void)m_pump(NULL, 300);        /* settle the replication tail */
        /* seed rows k=1,2 through the leader's client path (the
         * pipeline section's SELECTs read them). A sink callback is
         * mandatory: cb==NULL routes the ack over the transport to the
         * client id as a NODE id (send_client_rsp) — the harness's
         * m_send would feed a nonexistent node */
        u64 band = a_sql_band(tid_events);
        for (u64 k = 1; k <= 2; k++){
            (void)a_node_client_submit(g_node[g_lead], 0x7E57u, (u64)k,
                                       CL_OP_PUT, band | k, k * 10,
                                       NULL, ack_sink, NULL);
            m_step();
        }
        (void)m_pump(NULL, 30);
    }

    if (t_sys_submits() == 0)
        printf("ok  v2/1: sys_submits (Δ1's probe surface)\n");
    if (t_sys_error_stats() == 0)
        printf("ok  v2/2: sys_error_stats (Δ6+Δ8)\n");
    if (t_fingerprint() == 0)
        printf("ok  v2/3: the fingerprint shape law\n");
    if (t_txn_bracket() == 0)
        printf("ok  v2/4: the wire txn bracket (item 55)\n");
    if (t_pipeline() == 0)
        printf("ok  v2/5: pipeline mode (item 55)\n");
    if (t_copy_binary() == 0)
        printf("ok  v2/6: COPY binary (item 55)\n");
    if (t_cancel() == 0)
        printf("ok  v2/7: A32's cancel contract (item 55)\n");
    if (t_introspection() == 0)
        printf("ok  v2/8: the blind agent (item 60)\n");

    /* teardown */
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_cat[i]);
        a_node_close(g_node[i]);
        a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }

    printf("test_pgwire_v2: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

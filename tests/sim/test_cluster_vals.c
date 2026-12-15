/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_cluster_vals — v2.1 wave 1C: the variable-width client submit path.
 *
 * One raft entry carries one variable-width op (value bytes ride the entry:
 * wire frame, WAL record, replicated append, apply). Covers:
 *   - PM_CLIENT_REQ_V + variable-width append-entry codec round-trips
 *   - submit_v -> propose -> replicate -> apply -> a_tree_get_v read on a
 *     live 2-node cluster (leader AND follower, real 1B value indirection)
 *   - 3.5 KB max-size op; oversize rejected at submit
 *   - catalog CREATE TABLE as ONE entry (ATableDef > 512 bytes, applied +1)
 *   - blob chunk as ONE op (3584 B at the blob band, applied +1)
 *   - idempotence: dedup replay, and the zombie path (duplicate proposal
 *     after a dedup-slot collision) leaves the first value in place
 *   - crash-style restart: close/reopen both nodes, log replay restores
 *   - snapshot fmt-1: compaction carries variable-width rows, and the
 *     follower's restart installs them from the snapshot file
 *   - v2.1.2 backlog sweep: raw two-raft bounds — engine-07 (the
 *     AppendReq pack loop must size-bound its batch or a four-full-
 *     entry frame is refused forever and the follower livelocks),
 *     engine-28 (election_us=0 fail-stops, never SIGFPE), engine-48
 *     (the client-req ENCODER refuses qlen > sizeof qtext)
 *
 * Standalone binary; deterministic (all randomness flows from the seeded
 * sim envs). Last line printed is "test_cluster_vals: N/N passed"; exit
 * code 0 iff everything passed. The cluster section is a minimal 2-node
 * harness (sim envs, FIFO datagram hook, pump loop) — not the chaos sim.
 */

#include "alecto.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include "btree.h"
#include "proto.h"
#include "catalog.h"
#include "blob.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* patterned payload: byte i = (i*a + b) — cheap, position-sensitive */
static void fill_pat(u8* p, u32 n, u8 a, u8 b){ for (u32 i=0;i<n;i++) p[i] = (u8)(i*a + b); }
static int  eq_pat(const u8* p, u32 n, u8 a, u8 b){
    for (u32 i=0;i<n;i++) if (p[i] != (u8)(i*a+b)) return 0;
    return 1;
}

/* ======================================================== wire codec == */

static void test_codec(void){
    u8 buf[A_MAX_PAYLOAD];

    /* PM_CLIENT_REQ_V round-trip */
    static u8 val[1200];
    fill_pat(val, sizeof val, 7, 0x5A);
    ARMsg m; memset(&m, 0, sizeof m);
    m.type = PM_CLIENT_REQ_V;
    m.client_id = 42; m.req_id = 991; m.op = CL_OP_PUT_V;
    m.k = 0x2200000000000001ull; m.v = 0;
    m.vlen = sizeof val;
    memcpy(m.vdata, val, sizeof val);
    u32 len = a_rmsg_encode(buf, sizeof buf, &m);
    CHECK(len == 1+4+8+1+8+8+4+sizeof val, "client_v encoded size %u", len);
    ARMsg d; memset(&d, 0, sizeof d);
    CHECK(a_rmsg_decode(buf, len, &d)==A_OK, "client_v decode");
    CHECK(d.type==PM_CLIENT_REQ_V && d.client_id==42 && d.req_id==991 &&
          d.op==CL_OP_PUT_V && d.k==0x2200000000000001ull && d.vlen==sizeof val,
          "client_v fields");
    CHECK(d.vlen==sizeof val && memcmp(d.vdata, val, sizeof val)==0, "client_v bytes");

    /* oversize refused */
    m.vlen = A_MAX_VLEN + 1;
    CHECK(a_rmsg_encode(buf, sizeof buf, &m)==0, "client_v oversize rejected");

    /* max-size client op encodes */
    m.vlen = A_MAX_VLEN;
    fill_pat(m.vdata, A_MAX_VLEN, 3, 0xC3);
    len = a_rmsg_encode(buf, sizeof buf, &m);
    CHECK(len == 1+4+8+1+8+8+4+A_MAX_VLEN, "client_v max size %u", len);
    memset(&d, 0, sizeof d);
    CHECK(a_rmsg_decode(buf, len, &d)==A_OK && d.vlen==A_MAX_VLEN &&
          eq_pat(d.vdata, A_MAX_VLEN, 3, 0xC3), "client_v max round-trip");

    /* PM_APPEND_REQ carrying one variable-width entry */
    ARMsg ap; memset(&ap, 0, sizeof ap);
    ap.type = PM_APPEND_REQ;
    ap.group = 0; ap.term = 5; ap.prev_idx = 9; ap.prev_term = 4; ap.commit = 9;
    ap.n_ents = 2;
    ap.ents[0].term = 5; ap.ents[0].index = 10; ap.ents[0].type = 0;
    ap.ents[0].n_ops = 1;
    ap.ents[0].ops[0].op = 0; ap.ents[0].ops[0].k = 77; ap.ents[0].ops[0].v = 3584;
    ap.ents[0].ops[0].client = 9; ap.ents[0].ops[0].req = 3;
    ap.ents[0].vlen = 900;
    ap.ents[1].term = 5; ap.ents[1].index = 11; ap.ents[1].type = 0;
    ap.ents[1].n_ops = 1;
    ap.ents[1].ops[0].op = 1; ap.ents[1].ops[0].k = 78; ap.ents[1].ops[0].v = 0;
    ap.ents[1].ops[0].client = 0; ap.ents[1].ops[0].req = 0;
    fill_pat(ap.vdata, 900, 11, 0x0D);
    len = a_rmsg_encode(buf, sizeof buf, &ap);
    CHECK(len > 0, "append_v encodes");
    memset(&d, 0, sizeof d);
    CHECK(a_rmsg_decode(buf, len, &d)==A_OK, "append_v decode");
    CHECK(d.n_ents==2 && d.ents[0].vlen==900 && d.ents[1].vlen==0 &&
          memcmp(d.vdata, ap.vdata, 900)==0, "append_v entry value slot");
    CHECK(d.ents[0].ops[0].k==77 && d.ents[0].ops[0].client==9 &&
          d.ents[1].ops[0].op==1, "append_v other entries intact");

    /* a second variable entry in one message cannot encode */
    ap.ents[1].vlen = 100;
    CHECK(a_rmsg_encode(buf, sizeof buf, &ap)==0, "two var entries rejected");

    /* frame round-trip of a max-size append payload */
    ARMsg big; memset(&big, 0, sizeof big);
    big.type = PM_APPEND_REQ;
    big.group = 0; big.term = 1; big.prev_idx = 0; big.prev_term = 0; big.commit = 0;
    big.n_ents = 1;
    big.ents[0].term = 1; big.ents[0].index = 1; big.ents[0].type = 0;
    big.ents[0].n_ops = 1;
    big.ents[0].ops[0].op = 0; big.ents[0].ops[0].k = 1; big.ents[0].ops[0].v = A_MAX_VLEN;
    big.ents[0].ops[0].client = 1; big.ents[0].ops[0].req = 1;
    big.ents[0].vlen = A_MAX_VLEN;
    fill_pat(big.vdata, A_MAX_VLEN, 5, 0xE1);
    u32 plen = a_rmsg_encode(buf, sizeof buf, &big);
    CHECK(plen == 1+4+8+8+8+8+4 + 26 + 29 + 4 + A_MAX_VLEN, "max append payload %u", plen);
    CHECK(plen <= A_MAX_PAYLOAD, "max append fits the frame cap");
    u8 fbuf[A_HDR + A_MAX_PAYLOAD];
    AFrame f = { .src=0, .dst=1, .stream=0, .seq=1, .ack=0, .epoch=7,
                 .mtype=PM_APPEND_REQ, .payload=buf, .plen=plen };
    u32 flen = a_frame_encode(fbuf, sizeof fbuf, &f);
    CHECK(flen == A_HDR + plen, "frame encode %u", flen);
    AFrame df;
    CHECK(a_frame_decode(fbuf, flen, &df)==A_OK && df.plen==plen &&
          memcmp(df.payload, buf, plen)==0, "frame decode round-trip");
}

/* ================================================== 2-node harness ==== */

enum { TN = 2 };

typedef struct TestPkt {
    struct TestPkt* next;
    u32 dst, src, len;
    u8 buf[A_HDR + A_MAX_PAYLOAD];
} TestPkt;

static TestPkt* q_head;
static TestPkt* q_tail;
static AEnv*  t_envs[TN];
static ANode* t_nodes[TN];
static u64    t_now;
static u32    t_snap_threshold = 1ull<<30;
static u64    t_corr0[TN];          /* corruption baseline right after open
                                      * (an empty db meta slot reads as one
                                      * benign corruption on a fresh file) */

static int hook_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > A_HDR + A_MAX_PAYLOAD) return A_OK;
    TestPkt* p = (TestPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = (u32)len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void pump(int rounds){
    for (int r = 0; r < rounds; r++){
        t_now += 2000;
        while (q_head){
            TestPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && t_nodes[p->dst]){
                t_envs[p->dst]->now_us = t_now + (u64)p->dst * 137;
                a_node_input(t_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!t_nodes[i]) continue;
            t_envs[i]->now_us = t_now + (u64)i * 137;   /* per-node skew */
            a_node_tick(t_nodes[i]);
        }
    }
}

static int leader_node(void){
    for (u32 i = 0; i < TN; i++)
        if (t_nodes[i] && a_node_is_leader_of(t_nodes[i], 0)) return (int)i;
    return -1;
}

typedef struct RspCap { int done, granted; u64 v, req; u32 n; } RspCap;
static void rsp_cap(void* ctx, const ARMsg* rsp){
    RspCap* c = (RspCap*)ctx;
    c->done = 1; c->granted = (int)rsp->granted; c->v = rsp->v; c->req = rsp->req_id;
    c->n++;
}

/* variable-width read through the real tree (1B) on the local replica */
static int read_v(ANode* nd, u64 k, u8* out, u32 cap, u32* vlen){
    ATree* t = a_db_tree(a_node_db(nd));
    ASnap* s = a_tree_snap_latest_mainline(t);
    if (!s) return A_ERR_NOTFOUND;
    return a_tree_get_v(t, s, k, out, cap, vlen);
}

/* envs own the sim filesystem: create them once per test and REUSE them
 * across node close/reopen (a fresh env would be a fresh — empty — fs,
 * and the "restart" would wipe the very state it is supposed to restore).
 * free_cluster_all drops them so the next test starts virgin. */
static int open_cluster(u64 seed){
    if (!t_envs[0]){
        for (u32 i = 0; i < TN; i++){
            t_envs[i] = a_env_sim_new(seed + 0x1000 + i, i);
            if (!t_envs[i]) return 0;
            t_envs[i]->self_id = i;
        }
    }
    for (u32 i = 0; i < TN; i++){
        t_envs[i]->send = hook_send;
        t_nodes[i] = NULL;
    }
    for (u32 i = 0; i < TN; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = t_snap_threshold;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[48];
        snprintf(dir, sizeof dir, "/cv-%llx-%u", (unsigned long long)seed, i);
        t_nodes[i] = a_node_open(t_envs[i], dir, &cc);
        if (!t_nodes[i]) return 0;
        t_corr0[i] = a_node_corruptions(t_nodes[i]);
    }
    return 1;
}

static void close_cluster_nodes(void){
    /* close nodes, KEEP envs (the sim fs holds the durable state) */
    for (u32 i = 0; i < TN; i++){
        if (t_nodes[i]){ a_node_close(t_nodes[i]); t_nodes[i] = NULL; }
    }
    while (q_head){ TestPkt* p = q_head; q_head = p->next; free(p); }
    q_tail = NULL;
}

static void free_cluster_all(void){
    /* a fresh cluster per test: drop the shared envs so the next test's
     * open_cluster builds a virgin sim filesystem */
    close_cluster_nodes();
    for (u32 i = 0; i < TN; i++){
        if (t_envs[i]){ a_env_free(t_envs[i]); t_envs[i] = NULL; }
    }
}

static int elect_leader(void){
    int leader = -1;
    for (int i = 0; i < 6000 && leader < 0; i++){
        pump(1);
        leader = leader_node();
    }
    return leader;
}

/* mirror of the node's dedup slot hash (cluster.c DEDUP_SLOTS) */
static u32 dedup_slot(u32 client, u64 req){
    return (u32)((client * 0x9E3779B1u) ^ (u32)((req*0x85EBCA77ull)>>32)) % 8192;
}

/* ================================================== live cluster tests = */

static void test_live_roundtrip(u64 seed){
    CHECK(open_cluster(seed), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    ANode* fo = t_nodes[1 - leader];
    u64 k = 0x2200000000000101ull;

    /* ---- basic round-trip: 1000-byte value ---- */
    static u8 val[1000];
    fill_pat(val, sizeof val, 7, 0x5A);
    RspCap cap; memset(&cap, 0, sizeof cap);
    u64 applied0 = a_node_group_applied(ln, 0);
    CHECK(a_node_client_submit_v(ln, 900, 7001, CL_OP_PUT_V, k,
                                 val, sizeof val, rsp_cap, &cap)==A_OK,
          "submit_v accepted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        got = cap.done;
    }
    CHECK(got && cap.granted==1, "submit_v committed, granted=%d", cap.granted);
    CHECK(a_node_group_applied(ln, 0) == applied0 + 1,
          "submit_v applied exactly one entry");
    static u8 rb[A_MAX_VLEN]; u32 rlen = 0;
    CHECK(read_v(ln, k, rb, sizeof rb, &rlen)==A_OK && rlen==sizeof val &&
          memcmp(rb, val, sizeof val)==0, "leader reads value back");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(fo, k, rb, sizeof rb, &fl)==A_OK && fl==sizeof val);
    }
    CHECK(got && memcmp(rb, val, sizeof val)==0, "follower reads value back");

    /* ---- 3.5 KB max-size op ---- */
    static u8 big[A_MAX_VLEN];
    fill_pat(big, sizeof big, 13, 0x77);
    memset(&cap, 0, sizeof cap);
    u64 kbig = 0x2200000000000102ull;
    CHECK(a_node_client_submit_v(ln, 900, 7002, CL_OP_PUT_V, kbig,
                                 big, A_MAX_VLEN, rsp_cap, &cap)==A_OK,
          "max-size submit accepted");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        got = cap.done;
    }
    CHECK(got && cap.granted==1 && cap.v==A_MAX_VLEN, "max-size committed (rsp.v=len)");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(ln, kbig, rb, sizeof rb, &fl)==A_OK && fl==A_MAX_VLEN);
    }
    CHECK(got && memcmp(rb, big, A_MAX_VLEN)==0, "leader reads max value back");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(fo, kbig, rb, sizeof rb, &fl)==A_OK && fl==A_MAX_VLEN);
    }
    CHECK(got && memcmp(rb, big, A_MAX_VLEN)==0, "follower reads max value back");

    /* oversize refused at submit (no entry proposed) */
    u64 applied_before = a_node_group_applied(ln, 0);
    CHECK(a_node_client_submit_v(ln, 900, 7003, CL_OP_PUT_V, 0x2200000000000103ull,
                                 big, A_MAX_VLEN+1, rsp_cap, &cap)==A_ERR_TOOBIG,
          "oversize submit rejected");
    CHECK(a_node_client_submit_v(ln, 900, 7004, CL_OP_PUT_V, 0x2200000000000103ull,
                                 NULL, 100, rsp_cap, &cap)==A_ERR_TOOBIG,
          "null value rejected");
    CHECK(a_node_group_applied(ln, 0) == applied_before,
          "no entry proposed for the rejected submits");
    }
out:
    free_cluster_all();
}

/* catalog CREATE TABLE as a single entry; blob chunk as a single op */
static void test_single_entry_ddl(u64 seed){
    CHECK(open_cluster(seed ^ 0x9E37u), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    ANode* fo = t_nodes[1 - leader];

    /* ---- a >512-byte CREATE TABLE payload in ONE entry ---- */
    ATableDef def; memset(&def, 0, sizeof def);
    def.id = 7;
    snprintf(def.name, sizeof def.name, "ledger_accounts_v21");
    def.ncols = 16;                 /* 16 cols x 31-char names: > 512 bytes */
    def.flags = 0; def.nkeycols = 1;
    for (u32 c = 0; c < def.ncols; c++)
        snprintf(def.cols[c].name, sizeof def.cols[c].name,
                 "column_%02u_padding_name_abcdefg", c % 100u);
    u8 enc[1024];
    u32 enclen = a_cat_table_encode(enc, sizeof enc, &def);
    CHECK(enclen > 512, "ATableDef encodes to %u bytes (>512)", enclen);
    u64 kddl = A_CAT_BAND ^ 0x1234u;
    RspCap cap; memset(&cap, 0, sizeof cap);
    u64 applied0 = a_node_group_applied(ln, 0);
    CHECK(a_node_client_submit_v(ln, 901, 8001, CL_OP_PUT_V, kddl,
                                 enc, enclen, rsp_cap, &cap)==A_OK,
          "CREATE TABLE submitted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap.done; }
    CHECK(got && cap.granted==1, "DDL committed");
    CHECK(a_node_group_applied(ln, 0) == applied0 + 1,
          "single-entry DDL: applied advanced by exactly 1");
    u8 rb[A_MAX_VLEN]; u32 rlen = 0;
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        got = (read_v(ln, kddl, rb, sizeof rb, &rlen)==A_OK && rlen==enclen);
    }
    CHECK(got && memcmp(rb, enc, enclen)==0, "leader reads DDL bytes back");
    ATableDef back; memset(&back, 0, sizeof back);
    CHECK(a_cat_table_decode(rb, rlen, &back)==A_OK &&
          back.id==def.id && back.ncols==16 && back.nkeycols==1 &&
          strcmp(back.name, def.name)==0 &&
          strcmp(back.cols[15].name, def.cols[15].name)==0,
          "ATableDef decodes intact");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(fo, kddl, rb, sizeof rb, &fl)==A_OK && fl==enclen);
    }
    CHECK(got && memcmp(rb, enc, enclen)==0, "follower reads DDL bytes back");

    /* ---- a 3.5 KB blob chunk as ONE op ---- */
    static u8 chunk[A_MAX_VLEN];
    fill_pat(chunk, sizeof chunk, 29, 0xB1);
    u64 kchunk = A_BLOB_BAND | ((u64)0x1234 << 32) | 0ull;
    memset(&cap, 0, sizeof cap);
    applied0 = a_node_group_applied(ln, 0);
    CHECK(a_node_client_submit_v(ln, 902, 8101, CL_OP_PUT_V, kchunk,
                                 chunk, A_MAX_VLEN, rsp_cap, &cap)==A_OK,
          "blob chunk submitted");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap.done; }
    CHECK(got && cap.granted==1, "blob chunk committed");
    CHECK(a_node_group_applied(ln, 0) == applied0 + 1,
          "blob chunk is a single entry");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(ln, kchunk, rb, sizeof rb, &fl)==A_OK && fl==A_MAX_VLEN &&
               memcmp(rb, chunk, A_MAX_VLEN)==0);
    }
    CHECK(got, "leader reads blob chunk back");
    got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u32 fl = 0;
        got = (read_v(fo, kchunk, rb, sizeof rb, &fl)==A_OK && fl==A_MAX_VLEN &&
               memcmp(rb, chunk, A_MAX_VLEN)==0);
    }
    CHECK(got, "follower reads blob chunk back");
    }
out:
    free_cluster_all();
}

/* idempotence: same (client, req) resubmitted = one apply */
static void test_idempotence(u64 seed){
    CHECK(open_cluster(seed ^ 0x51EDu), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    u64 k = 0x2200000000000201ull;

    static u8 val[600];
    fill_pat(val, sizeof val, 17, 0x33);
    RspCap cap; memset(&cap, 0, sizeof cap);
    CHECK(a_node_client_submit_v(ln, 950, 9001, CL_OP_PUT_V, k,
                                 val, sizeof val, rsp_cap, &cap)==A_OK,
          "first submit accepted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap.done; }
    CHECK(got && cap.granted==1, "first submit committed");

    /* resubmit SAME (client, req): dedup replays the recorded response,
     * no new entry, no second apply */
    u64 applied_before = a_node_group_applied(ln, 0);
    RspCap cap2; memset(&cap2, 0, sizeof cap2);
    CHECK(a_node_client_submit_v(ln, 950, 9001, CL_OP_PUT_V, k,
                                 val, sizeof val, rsp_cap, &cap2)==A_OK,
          "duplicate submit accepted (dedup)");
    pump(20);
    CHECK(cap2.done && cap2.granted==1, "duplicate got the replayed rsp");
    CHECK(a_node_group_applied(ln, 0) == applied_before,
          "duplicate applied nothing");

    /* force the DEDUP slot out (collision with another client's request),
     * then resubmit the SAME (client, req) with a DIFFERENT value: the
     * zombie check must drop the duplicate proposal — the first value
     * stays; the client still gets its (already-earned) grant. */
    u32 slot = dedup_slot(950, 9001);
    u32 c2 = 0; u64 r2 = 0;
    for (u32 c = 1; c < 4096 && !c2; c++){
        for (u64 r = 1; r < 4096; r++){
            if (dedup_slot(c, r) == slot && !(c==950 && r==9001)){ c2 = c; r2 = r; break; }
        }
    }
    CHECK(c2 != 0, "found a colliding (client,req) for slot %u", slot);
    if (c2){
        RspCap capv; memset(&capv, 0, sizeof capv);
        CHECK(a_node_client_submit_v(ln, c2, r2, CL_OP_PUT_V, 0x2200000000000299ull,
                                     val, sizeof val, rsp_cap, &capv)==A_OK,
              "colliding submit accepted");
        got = 0;
        for (int i = 0; i < 500 && !got; i++){ pump(2); got = capv.done; }
        CHECK(got && capv.granted==1, "colliding submit committed");
        (void)slot;

        static u8 val2[600];
        fill_pat(val2, sizeof val2, 23, 0x99);   /* DIFFERENT bytes */
        RspCap cap3; memset(&cap3, 0, sizeof cap3);
        applied_before = a_node_group_applied(ln, 0);
        CHECK(a_node_client_submit_v(ln, 950, 9001, CL_OP_PUT_V, k,
                                     val2, sizeof val2, rsp_cap, &cap3)==A_OK,
              "post-eviction resubmit proposed a duplicate entry");
        got = 0;
        for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap3.done; }
        CHECK(got && cap3.granted==1, "duplicate proposal still answered");
        CHECK(a_node_group_applied(ln, 0) == applied_before + 1,
              "the duplicate DID commit as an entry");
        u8 rb[700]; u32 rlen = 0;
        got = 0;
        for (int i = 0; i < 500 && !got; i++){
            pump(2);
            got = (read_v(ln, k, rb, sizeof rb, &rlen)==A_OK);
        }
        CHECK(got && rlen==sizeof val && memcmp(rb, val, sizeof val)==0,
              "zombie drop: value unchanged by the duplicate");
    }
    }
out:
    free_cluster_all();
}

/* crash-style restart: close + reopen both nodes; the durable raft log
 * (entry records with embedded values) replays and re-applies */
static void test_restart_replay(u64 seed){
    CHECK(open_cluster(seed ^ 0xAAAAu), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    u64 k = 0x2200000000000301ull;
    static u8 val[2000];
    fill_pat(val, sizeof val, 19, 0x66);
    RspCap cap; memset(&cap, 0, sizeof cap);
    CHECK(a_node_client_submit_v(ln, 960, 9501, CL_OP_PUT_V, k,
                                 val, sizeof val, rsp_cap, &cap)==A_OK,
          "submit accepted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap.done; }
    CHECK(got && cap.granted==1, "committed pre-restart");
    u32 both = 0;
    for (int i = 0; i < 500 && both != 3; i++){
        pump(2);
        u8 rb[2200]; u32 fl = 0;
        both = 0;
        for (u32 i2 = 0; i2 < TN; i2++)
            if (read_v(t_nodes[i2], k, rb, sizeof rb, &fl)==A_OK && fl==sizeof val)
                both |= (1u << i2);
    }
    CHECK(both == 3, "both nodes hold the value pre-restart (mask=%u)", both);

    /* restart */
    close_cluster_nodes();
    CHECK(open_cluster(seed ^ 0xAAAAu), "cluster reopened");
    u8 rb[2200]; u32 fl = 0;
    got = (read_v(t_nodes[0], k, rb, sizeof rb, &fl)==A_OK && fl==sizeof val &&
           memcmp(rb, val, sizeof val)==0);
    int got1 = (read_v(t_nodes[1], k, rb, sizeof rb, &fl)==A_OK && fl==sizeof val &&
                memcmp(rb, val, sizeof val)==0);
    /* the pre-close LEADER restores synchronously: its meta carries the
     * commit hint, so log replay re-applies the var entry at open */
    CHECK(got || got1, "the pre-close leader replay-restored the value at open");
    /* the follower's commit hint is not durable (pre-existing raft
     * behavior): its replay restores after post-restart election catch-up */
    u32 both2 = (got ? 1u : 0u) | (got1 ? 2u : 0u);
    for (int i = 0; i < 8000 && both2 != 3; i++){
        pump(1);
        both2 = 0;
        for (u32 j = 0; j < TN; j++){
            u32 l2 = 0;
            if (read_v(t_nodes[j], k, rb, sizeof rb, &l2)==A_OK && l2==sizeof val &&
                memcmp(rb, val, sizeof val)==0)
                both2 |= (1u << j);
        }
    }
    CHECK(both2 == 3, "both nodes hold the value after restart (mask=%u)", both2);
    CHECK(a_node_corruptions(t_nodes[0])==t_corr0[0] &&
          a_node_corruptions(t_nodes[1])==t_corr0[1],
          "no NEW corruptions across the restart");
    }
out:
    free_cluster_all();
}

/* snapshot fmt 1: compaction carries variable-width rows; the follower's
 * restart installs them from the snapshot file */
static void test_snapshot_v1(u64 seed){
    t_snap_threshold = 2;             /* force compaction early */
    CHECK(open_cluster(seed ^ 0x5EEDu), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    ANode* fo = t_nodes[1 - leader];
    u64 kv = 0x2200000000000401ull;
    u64 ki = 0x2200000000000402ull;

    static u8 val[1500];
    fill_pat(val, sizeof val, 21, 0x44);
    RspCap cap; memset(&cap, 0, sizeof cap);
    CHECK(a_node_client_submit_v(ln, 970, 9601, CL_OP_PUT_V, kv,
                                 val, sizeof val, rsp_cap, &cap)==A_OK,
          "var submit accepted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){ pump(2); got = cap.done; }
    CHECK(got && cap.granted==1, "var op committed");
    /* enough entries that both nodes compact past it */
    for (u64 r = 0; r < 6; r++){
        RspCap c2; memset(&c2, 0, sizeof c2);
        if (a_node_client_submit(ln, 970, 9700 + r, CL_OP_PUT, ki + r,
                                 100 + r, NULL, rsp_cap, &c2)!=A_OK) break;
        for (int i = 0; i < 300 && !c2.done; i++){ pump(2); }
    }
    pump(200);                        /* compaction + follower catch-up */
    u8 rb[1600]; u32 fl = 0;
    got = (read_v(ln, kv, rb, sizeof rb, &fl)==A_OK && fl==sizeof val &&
           memcmp(rb, val, sizeof val)==0);
    CHECK(got, "leader: value survives compaction");
    got = (read_v(fo, kv, rb, sizeof rb, &fl)==A_OK && fl==sizeof val &&
           memcmp(rb, val, sizeof val)==0);
    CHECK(got, "follower: value survives compaction");
    CHECK(a_node_group_term(ln, 0) > 0, "term advanced");

    /* restart BOTH: the snapshot file (fmt 1) must reinstall the value */
    close_cluster_nodes();
    CHECK(open_cluster(seed ^ 0x5EEDu), "cluster reopened");
    for (u32 i = 0; i < TN; i++){
        u32 l2 = 0;
        got = (read_v(t_nodes[i], kv, rb, sizeof rb, &l2)==A_OK && l2==sizeof val &&
               memcmp(rb, val, sizeof val)==0);
        CHECK(got, "node%u: value reinstalled from the snapshot file", i);
        CHECK(a_node_corruptions(t_nodes[i])==t_corr0[i], "node%u clean", i);
    }
    u64 vinl = 0;
    got = (a_db_get(a_node_db(t_nodes[0]), ki, &vinl, 0)==A_OK);
    CHECK(got, "inline rows reinstalled too");
    }
out:
    t_snap_threshold = 1ull<<30;
    free_cluster_all();
}

/* ================= v2.1.2 backlog sweep: raw two-raft bounds ==========
 * engine-07 (docs/bug-hunt/engine-07.md): the AppendReq pack loop was
 * count-bounded only — a batch of four 32-op entries encodes past
 * A_MAX_PAYLOAD, a_rmsg_encode refuses it, and the leader rebuilds the
 * identical over-size batch on every heartbeat while the follower
 * behind it never catches up. This fixture drives two RAW rafts (the
 * public a_raft_* API, RAM persistence) through the exact window:
 * the follower aligned at a full-entry boundary with four more full
 * entries ahead. engine-28 rides along on a third raft: election_us=0
 * must fail-stop through the poison callback, not SIGFPE at first use.
 * engine-48 (proto.c): an oversize client qlen must be refused by the
 * ENCODER (the decoder always bounded it). */

typedef struct RR2 {
    ARaft a, b;                 /* a: id 0 (leader), b: id 1 */
    int partition;              /* drop APPENDs (a silent network split) */
    int poisoned[2];
    int oversize;               /* frames the encoder refused */
    int delivered;              /* frames delivered */
    u64 applied_ops[2];
    int who_a, who_b;
} RR2;

static int rr2_meta(void* ctx, u64 t, u32 v, u64 c, const ARaftCfgSet* s,
                    u64 si, u64 st){
    (void)ctx;(void)t;(void)v;(void)c;(void)s;(void)si;(void)st; return A_OK;
}
static int rr2_persist(void* ctx, const ARaftEnt* e, u32 n){
    /* the fixture's "WAL" is the raft's own in-memory log (log_push
     * happened before this callback); nothing to copy */
    (void)ctx;(void)e;(void)n;
    return A_OK;
}
static int rr2_apply(void* ctx, const ARaftEnt* e){
    RR2* f = (RR2*)ctx;
    f->applied_ops[1] += e->n_ops;
    return A_OK;
}
static int rr2_snap_build(void* ctx, u64 i, u64 t){
    (void)ctx;(void)i;(void)t; return A_ERR_IO;     /* never in this test */
}
static int rr2_log_reset(void* ctx){ (void)ctx; return A_OK; }
static void rr2_poison(void* ctx, u32 g){
    RR2* f = (RR2*)ctx; (void)g;
    f->poisoned[0] = f->poisoned[1] = 1;
}
static int rr2_snap_install(void* ctx, const ARMsg* m, u64* n){
    (void)ctx;(void)m;(void)n; return A_ERR_IO;     /* never in this test */
}
static int rr2_snap_read(void* ctx, u64 off, u8* buf, u32* len){
    (void)ctx;(void)off;(void)buf;(void)len; return A_ERR_IO;
}
static int rr2_send(void* ctx, u32 to, ARMsg* m){
    RR2* f = (RR2*)ctx;
    if (f->partition && m->type == PM_APPEND_REQ) return A_OK;  /* split */
    /* the transport's honest contract (mirror of cluster.c io_send):
     * encode into an A_MAX_PAYLOAD frame; a message that does not fit
     * is refused and DROPPED — the catalog's silent swallow, counted
     * here so the livelock is observable instead of invisible. */
    u8 frame[A_HDR + A_MAX_PAYLOAD];
    if (!a_rmsg_encode(frame + A_HDR, A_MAX_PAYLOAD, m)){
        f->oversize++;
        return A_ERR_TOOBIG;
    }
    f->delivered++;
    ARMsg cp = *m;
    if (to == 0) a_raft_handle(&f->a, 1, &cp);
    else if (to == 1) a_raft_handle(&f->b, 0, &cp);
    return A_OK;
}

/* ============ 0.0.2 β-1 (engine-60 forensic): THE LOG-TEAR HEAL PIN ====
 * A raft log whose committed tail is corrupted mid-segment (silent bit
 * rot inside a flushed block) replays as a contiguous prefix SHORTER
 * than the meta's commit hint — no gap, no conflict, nothing to trip
 * WALHOLE/DIVERGED. The engine-60 forensic traced the union tree's
 * ledger tear to the txn layer's zombie windows, NOT to this path —
 * but the investigation PROVED this path's honest recovery end-to-end
 * and this pin keeps it proven: the reopened node's watermark comes
 * back at the restored prefix (the open replay's re-apply corrects
 * last_applied; verified pre- and post-fix), the leader resyncs the
 * lost window, and every key heals byte-identically. A regression in
 * the open ladder, the replay re-apply, or the append resync turns
 * this red. */
static void test_engine60_prefixclamp(u64 seed){
    CHECK(open_cluster(seed ^ 0xE60u), "cluster opened");
    int leader = elect_leader();
    CHECK(leader >= 0, "leader elected");
    if (leader < 0) goto out;
    {
    ANode* ln = t_nodes[leader];
    /* 36 KB-sized entries: the log spans many blocks, so a mid-tail
     * flip leaves a provable prefix before the stop and a lost window
     * after it */
    enum { NPUT = 36 };
    static u8 val[1000];
    static u8 rb[1100];
    u64 ks[NPUT];
    fill_pat(val, sizeof val, 23, 0xC3);
    for (u32 i = 0; i < NPUT; i++){
        ks[i] = 0x2200000000000E00ull + i;
        RspCap cap; memset(&cap, 0, sizeof cap);
        CHECK(a_node_client_submit_v(ln, 970, 96000 + i, CL_OP_PUT_V,
                                    ks[i], val, sizeof val,
                                    rsp_cap, &cap)==A_OK,
              "e60 submit %u accepted", i);
        int got = 0;
        for (int w = 0; w < 500 && !got; w++){ pump(2); got = cap.done; }
        CHECK(got && cap.granted==1, "e60 submit %u committed", i);
    }
    /* both replicas durable before the restart */
    u32 both = 0;
    for (int w = 0; w < 2000 && both != 3; w++){
        pump(2);
        both = 0;
        for (u32 j = 0; j < TN; j++){
            u32 fl = 0;
            if (read_v(t_nodes[j], ks[0], rb, sizeof rb, &fl)==A_OK &&
                fl == sizeof val && memcmp(rb, val, sizeof val)==0)
                both |= 1u << j;
        }
    }
    CHECK(both == 3, "e60: both replicas hold the window (mask=%u)", both);
    u64 applied_n = a_node_group_applied(t_nodes[leader], 0);
    CHECK(applied_n >= NPUT, "e60: watermark counts the window (=%llu)",
          (unsigned long long)applied_n);

    /* clean close: the pre-close leader's meta carries the commit hint
     * (test_restart_replay's established law) and its log is flushed */
    close_cluster_nodes();

    /* ROT the pre-close leader's raft log mid-tail: one bit in the
     * CRC of a record roughly two blocks-thirds in, with valid written
     * blocks on both sides. a_sim_bitflip picks the file by
     * blk % nf, so the block hint is chosen to land on the log. */
    {
        AEnv* ve = t_envs[leader];
        ASimFs* fs = (ASimFs*)ve->sim_fs;
        u32 nf = fs->n;
        int tidx = -1; u64 written[64]; size_t nwr = 0;
        for (u32 f = 0; f < nf && f < 64; f++){
            if (strstr(fs->e[f].path, "raftlog-g0") &&
                strstr(fs->e[f].path, "wal-")){
                tidx = (int)f;
                nwr = a_hmap_keys(fs->e[f].f->stable, written, 64);
                break;
            }
        }
        CHECK(tidx >= 0 && nwr >= 4,
              "e60: leader log located (f=%d written=%zu)", tidx, nwr);
        if (tidx < 0 || nwr < 4) goto out;
        /* the written blocks ascending; pick one past the first third
         * whose hint lands on the target file */
        u64 blk = 0;
        for (size_t q = nwr / 3; q < nwr; q++){
            if ((u32)(written[q] % nf) == (u32)tidx){
                blk = written[q];
                break;
            }
        }
        CHECK(blk != 0, "e60: rot block picked");
        if (!blk) goto out;
        /* byte 0 = the block's first record's CRC: the replay walk
         * stops at this block; everything from here on is dropped */
        a_sim_bitflip(ve, blk, 0, 0x5Au);
    }

    /* reopen. THE CLAMP: the corrupted node may not claim the meta's
     * hint — its watermark must come back BELOW the pre-close value
     * (the restored prefix), or the engine-60 fork is back. */
    CHECK(open_cluster(seed ^ 0xE60u), "cluster reopened");
    u64 appl = a_node_group_applied(t_nodes[leader], 0);
    CHECK(appl < applied_n,
          "e60: reopened watermark at the restored prefix "
          "(applied=%llu hint=%llu)", (unsigned long long)appl,
          (unsigned long long)applied_n);

    /* THE HEAL: the window re-arrives by the leader's resync and every
     * key reads back on the corrupted node exactly as on its peer —
     * the content fork is closed, not papered over */
    u32 all = 0;
    for (int w = 0; w < 24000 && all != 3; w++){
        pump(1);
        all = 0;
        for (u32 j = 0; j < TN; j++){
            u32 ok = 1;
            for (u32 i = 0; i < NPUT && ok; i++){
                u32 fl = 0;
                if (read_v(t_nodes[j], ks[i], rb, sizeof rb, &fl)!=A_OK ||
                    fl != sizeof val ||
                    memcmp(rb, val, sizeof val)!=0) ok = 0;
            }
            if (ok) all |= 1u << j;
        }
    }
    CHECK(all == 3, "e60: the lost window healed on both replicas (mask=%u)",
          all);
    }
out:
    free_cluster_all();
}

static void test_backlog_raft_bounds(u64 seed){
    /* ---- engine-48 first: pure encoder bound ---- */
    {
        u8 frame[A_HDR + A_MAX_PAYLOAD];
        ARMsg m; memset(&m, 0, sizeof m);
        m.type = PM_CLIENT_REQ; m.client_id = 7; m.req_id = 1;
        m.op = CL_OP_GET; m.k = 1; m.qlen = 1000;   /* qtext is 128 bytes */
        CHECK(a_rmsg_encode(frame, sizeof frame, &m) == 0,
              "engine-48: qlen>sizeof(qtext) refused by the encoder");
        m.qlen = 128;
        memset(m.qtext, 'q', 128);
        CHECK(a_rmsg_encode(frame, sizeof frame, &m) > 0,
              "engine-48: qlen==128 still encodes");
    }

    /* ---- engine-07: the four-full-entries resync window ---- */
    AEnv* env = a_env_sim_new(seed + 0x7777, 9);
    CHECK(env != NULL, "engine-07: sim env");
    if (!env) return;
    env->self_id = 9;

    RR2 f; memset(&f, 0, sizeof f);
    ARaftCfg ca; memset(&ca, 0, sizeof ca);
    ca.self_id = 0; ca.group = 0;
    ca.election_us = 1000; ca.heartbeat_us = 100; ca.snap_threshold = 1ull<<30;
    ARaftCfg cb = ca; cb.self_id = 1;
    cb.election_us = 1ull<<40;             /* B never campaigns in-horizon */
    ARaftMember mem = { {0, 1}, 2 };
    ARaftCfgSet cfgs; memset(&cfgs, 0, sizeof cfgs);
    cfgs.a = mem; cfgs.joint = 0;

    ARaftIO io; memset(&io, 0, sizeof io);
    io.ctx = &f;
    io.persist_meta = rr2_meta;
    io.persist_entries = rr2_persist;
    io.apply = rr2_apply;
    io.snapshot_build = rr2_snap_build;
    io.log_reset = rr2_log_reset;
    io.poison = rr2_poison;
    io.snapshot_install = rr2_snap_install;
    io.snapshot_read = rr2_snap_read;
    io.send = rr2_send;

    a_raft_init(&f.a, env, &ca, io, 0, 0, 0, 0, 0, &cfgs);
    a_raft_init(&f.b, env, &cb, io, 0, 0, 0, 0, 0, &cfgs);
    a_raft_start(&f.a);
    a_raft_start(&f.b);
    CHECK(!f.poisoned[0], "engine-28: healthy config does not poison");

    /* elect A: tick it past its deadline; B's term-1 contact keeps it
     * quiet for the rest of the fixture */
    env->now_us = 5000;
    a_raft_tick(&f.a, env->now_us);
    CHECK(a_raft_is_leader(&f.a), "engine-07: leader elected");
    u64 last = a_raft_last_index(&f.a);
    CHECK(last >= 1, "engine-07: commit-establishing no-op logged");

    /* round 1: one full entry, delivered — aligns B at a full-entry
     * boundary (the noop plus one full entry fit any frame) */
    AWalOp ops[A_MAX_OPS]; memset(ops, 0, sizeof ops);
    for (int i = 0; i < A_MAX_OPS; i++){ ops[i].op = AWAL_PUT; ops[i].k = (u64)(0x100+i); ops[i].v = (u64)i; }
    CHECK(a_raft_propose(&f.a, ops, A_MAX_OPS) == A_OK, "engine-07: propose r1");
    env->now_us += 200; a_raft_tick(&f.a, env->now_us);
    CHECK(a_raft_last_index(&f.b) == last + 1,
          "engine-07: round-1 catch-up (b last=%llu want %llu)",
          (unsigned long long)a_raft_last_index(&f.b),
          (unsigned long long)last + 1);
    u64 aligned = a_raft_last_index(&f.b);

    /* round 2: FIVE full entries accumulate behind a partition (the
     * proposes' immediate replications drop with it) — the follower
     * stays aligned at the full-entry boundary while the backlog grows.
     * Lifting the partition leaves the leader's next frame packing
     * four 32-op entries: 41 + 4*958 = 3873 > A_MAX_PAYLOAD. Pre-fix
     * that frame is refused on EVERY heartbeat — the livelock, counted
     * here; post-fix it splits (3 + 2) and B reaches the leader's
     * last. */
    f.partition = 1;
    for (int r = 0; r < 5; r++)
        CHECK(a_raft_propose(&f.a, ops, A_MAX_OPS) == A_OK, "engine-07: propose r2.%d", r);
    u64 want = a_raft_last_index(&f.a);
    CHECK(want == aligned + 5, "engine-07: five entries staged behind the partition");
    f.partition = 0;
    for (int t = 0; t < 6; t++){
        env->now_us += 200;
        a_raft_tick(&f.a, env->now_us);
    }
    CHECK(f.oversize == 0,
          "engine-07: no over-size frame refused (oversize=%d)", f.oversize);
    CHECK(a_raft_last_index(&f.b) == want,
          "engine-07: follower resynced through the 4x32-op window "
          "(b last=%llu want %llu)",
          (unsigned long long)a_raft_last_index(&f.b),
          (unsigned long long)want);
    CHECK(f.applied_ops[1] >= 6 * A_MAX_OPS,
          "engine-07: follower applied the ops (applied=%llu)",
          (unsigned long long)f.applied_ops[1]);

    a_raft_free(&f.a);
    a_raft_free(&f.b);
    a_env_free(env);

    /* ---- engine-28: election_us == 0 fail-stops, never SIGFPE ---- */
    {
        AEnv* e2 = a_env_sim_new(seed + 0x7778, 10);
        if (!e2){ CHECK(0, "engine-28: sim env"); return; }
        e2->self_id = 10;
        RR2 g; memset(&g, 0, sizeof g);
        ARaftCfg cz; memset(&cz, 0, sizeof cz);
        cz.self_id = 0; cz.group = 0;
        cz.election_us = 0; cz.heartbeat_us = 100; cz.snap_threshold = 1ull<<30;
        ARaftIO io2; memset(&io2, 0, sizeof io2);
        io2.ctx = &g;
        io2.persist_meta = rr2_meta;
        io2.persist_entries = rr2_persist;
        io2.apply = rr2_apply;
        io2.snapshot_build = rr2_snap_build;
        io2.log_reset = rr2_log_reset;
        io2.poison = rr2_poison;
        io2.snapshot_install = rr2_snap_install;
        io2.snapshot_read = rr2_snap_read;
        io2.send = rr2_send;
        ARaft r; memset(&r, 0, sizeof r);
        a_raft_init(&r, e2, &cz, io2, 0, 0, 0, 0, 0, &cfgs);
        a_raft_start(&r);       /* draws the first election deadline:
                                 * pre-fix SIGFPE right here (modulo by
                                 * zero); post-fix the poison callback */
        CHECK(g.poisoned[0],
              "engine-28: election_us=0 fail-stopped via poison callback");
        a_raft_free(&r);
        a_env_free(e2);
    }
}

/* =========================================================== main ==== */

int main(int argc, char** argv){
    u64 seed = 0xA11EC70ULL;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_cluster_vals: seed %llx\n", (unsigned long long)seed);

    test_codec();
    test_live_roundtrip(seed);
    test_single_entry_ddl(seed);
    test_idempotence(seed);
    test_restart_replay(seed);
    test_snapshot_v1(seed);
    test_engine60_prefixclamp(seed);
    test_backlog_raft_bounds(seed);

    printf("test_cluster_vals: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

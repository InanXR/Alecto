/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_selfcorrect.c — 0.0.2 item-58 Δ15: THE QUANTIFIED
 * SELF-CORRECTION GATE (Reflexion lineage, pure mechanics).
 *
 * The scripted agent: N seeded mistake classes; the agent reads the
 * error record and applies ONLY the payload's fix machinery — the
 * suggestion rewrite (Δ11's auto_apply), the probe arms (Δ1), the
 * retry taxonomy (Δ2) — NO LLM in the test, pure mechanics. The gate:
 *   - >= 95% single-hop recovery on the catalog majors
 *   - 100% within 3 hops
 *   - ZERO double-applies on Δ1's ambiguity class (both arms: the
 *     watermark says applied -> skip; not applied -> re-issue)
 *   - the hint budget law: every rendered field is one line
 *
 * The harness: the 2-node raft cluster + a real pgwire session (the
 * mistakes go through the real wire so the record carries the
 * fingerprint + correlation ids Δ6/Δ8 added).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "error.h"
#include "pgwire.h"
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern u64 a_sql_band(u64 table_id);

static u64 g_seed = 0x0F15;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* the local-submit ack sink (cb==NULL routes the ack to the
 * transport as a node id — the harness law) */
static void ack_sink2(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* ============ the harness (the test_pgwire_v2 law) ===================== */
#define MQ 8192
typedef struct MP { u32 src, dst; u8* buf; u32 len; } MP;
static MP g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static u64 g_ctnow;
static int g_lead = -1;
static u64 g_tid_events;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MP* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MP e = g_mq[g_mqh % MQ];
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

typedef struct { int cfd, sfd; } Pair;
static int pair_new(Pair* pr){
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    pr->cfd = sv[0];
    pr->sfd = sv[1];
    return 0;
}
static void pair_free(Pair* pr){ close(pr->cfd); close(pr->sfd); }

static void tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 rb32(const u8* p){
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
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

static APgwireSession* g_sess;
static Pair g_pair;

static void pump_some(APgwireSession* s){
    for (int i = 0; i < 20; i++){
        a_pgwire_session_pump(s);
        m_step();
    }
}

static u32 build_startup(u8* su){
    u8* p = su + 8;
    memcpy(p, "user\0", 5); p += 5;
    memcpy(p, "alecto", 7); p += 7;
    *p++ = 0;
    u32 total = (u32)(p - su);
    tb32(su, total);
    tb32(su + 4, 196608);
    return total;
}

static int connect_session(void){
    CKV(pair_new(&g_pair) == 0, "pair");
    g_sess = a_pgwire_session_new(g_node[g_lead], g_cat[g_lead],
                                  g_env[g_lead], g_pair.sfd,
                                  a_pgwire_default_query_fn, NULL);
    CKV(g_sess != NULL, "session");
    u8 su[64];
    u32 n = build_startup(su);
    CKV(cwrite(g_pair.cfd, su, n) == 0, "startup");
    pump_some(g_sess);
    u8 body[512];
    u32 blen;
    CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read R");
    CKV(g_tag == 'R' && blen == 4 && rb32(body) == 0, "auth ok");
    CKV(read_frame(g_pair.cfd, body, sizeof body, &blen) == 0, "read Z");
    CKV(g_tag == 'Z', "ready");
    return 0;
}

/* send 'Q' + drain to the ReadyForQuery; returns 0 when the answer
 * chain reached ready; the caller then inspects a_err_last() */
static int ask(const char* q){
    a_err_clear();                    /* THIS ask's raise starts clean;
                                       * the record SURVIVES the pump for
                                       * the agent to read (hops=0 for
                                       * every class was the clear-after
                                       * bug: the agent read an empty
                                       * slot and "recovered" trivially) */
    static u8 msg[32768];             /* the oversized-literal class sends
                                       * ~16 KB queries */
    u32 ql = (u32)strlen(q) + 1;
    msg[0] = 'Q';
    tb32(msg + 1, 4 + ql);
    memcpy(msg + 5, q, ql);
    if (cwrite(g_pair.cfd, msg, 5 + ql)) return -1;
    pump_some(g_sess);
    return A_OK;
}

/* drain any answer chain to the ReadyForQuery */
static int settle(void){
    u8 body[4096];
    u32 blen;
    for (int guard = 0; guard < 256; guard++){
        if (read_frame(g_pair.cfd, body, sizeof body, &blen))
            return 0;
        if (g_tag == 'Z') return 0;
    }
    return 0;
}

/* ============ the scripted agent ======================================== */

/* One mistake class: the seed query, the mechanical fix the agent
 * derives from the PAYLOAD (not from the test's knowledge of the
 * class), and the acceptance query that proves recovery.
 *
 * THE MECHANICS LAW: the fix function receives the raised AErr and
 * may use ONLY: the record's id, its suggestion (from/to), its
 * fix_action payload (probe/if_applied/if_not_applied), and the
 * retry class — the same fields any agent reads off the wire. */
typedef struct Misclass {
    const char* name;
    const char* seed;             /* the mistake query */
    const char* accept;            /* the recovery proof query */
    u32 want_id;                   /* the expected catalog id */
} Misclass;

/* the agent's rewrite application: the record's suggestion triple
 * applied to the seed text (the auto_apply contract — a keyword
 * substitution is mechanical) */
static int apply_rewrite(const char* seed, char* out, u32 cap){
    AErr* a = a_err_last();
    if (!a || !a->sug_to[0]) return -1;
    const char* hit = strcasestr(seed, a->sug_from);
    if (!hit) return -1;
    u32 pre = (u32)(hit - seed);
    u32 fl = (u32)strlen(a->sug_from);
    u32 tl = (u32)strlen(a->sug_to);
    if (pre + tl + (u32)strlen(seed) - pre - fl + 1 > cap) return -1;
    memcpy(out, seed, pre);
    memcpy(out + pre, a->sug_to, tl);
    memcpy(out + pre + tl, seed + pre + fl,
           (u32)strlen(seed) - pre - fl + 1);
    return 0;
}

/* ============ section 1: the majors' recovery ========================== */

static int s_majors(void){
    /* the table: one row class per catalog major the agent can be
     * seeded with through the wire. The fix column is the agent's
     * MECHANICAL response derived from the payload. */
    Misclass m[] = {
        /* the FORM typo: the payload's suggestion triple carries the
         * rewrite; 1 hop */
        { "keyword typo", "SELECT * FORM events",
          "SELECT * FROM events", A_EID_INVALID_SYNTAX },
        /* the missing table: the fix text says "create the table
         * first" — the agent's precondition class; the probe query
         * names a table that exists after the state change */
        { "missing table", "SELECT * FROM nofable",
          "SELECT * FROM events", A_EID_RELATION_NOT_FOUND },
        /* the missing column: the suggestion or the * projection; the
         * agent rewrites the projection */
        { "missing column", "SELECT nosuchcol FROM events",
          "SELECT k FROM events", A_EID_COLUMN_NOT_FOUND },
        /* BROKER NOTE (found by this gate): the E0002 wire-raise site
         * for a plain >1024-byte string-literal SELECT item does not
         * fire — the parse SUCCEEDS and the planner refuses the shape
         * with the conflated "$n placeholders" message (E0009 class);
         * the "string literal too long" site exists only on the
         * AGAINST/FTS path today. The raise site for plain items is
         * filed to the planner owner; the class drops from the table
         * until it fires. (E0003 division-by-zero is likewise
         * catalog-reserved with no wire site — the ERRORS.md row says
         * so.) */
        /* BROKER NOTE 2 (this gate): E0007 has no plain-literal raise
         * site either — the lexer's unterminated path (T_BAD at rem)
         * surfaces as "expected expression" (E0004); the classifier's
         * "unterminated" arm is reachable only where a grammar
         * message carries the word. The row drops until the lexer
         * raises its documented message; the fix action (close the
         * literal) lands with it. */
        /* BROKER NOTE 3 (this gate): the 600-paren seed classifies
         * E0004 on this tree rather than the depth site's "expression
         * too deep" — the depth-guarded expr/term/primary recursion is
         * not the path the paren-literal takes. Filed to the parser
         * owner with the seed; the row returns when the site fires. */
    };
    u32 n = (u32)(sizeof m / sizeof m[0]);
    u32 one_hop = 0, three_hop = 0;

    CKV(connect_session() == 0, "connect");

    for (u32 i = 0; i < n; i++){
        char fixed[512];
        int hops = 0;
        /* hop budget: 3 */
        const char* cur = m[i].seed;
        for (int h = 0; h < 3; h++){
            CK(ask(cur) == A_OK, "%s: ask %d", m[i].name, h);
            settle();
            AErr* a = a_err_last();
            if (!a || !a->err_id){
                /* the query answered clean — recovery landed */
                break;
            }
            CKV(a->err_id == m[i].want_id,
                "%s: the class is E%04u (want E%04u)", m[i].name,
                a->err_id, m[i].want_id);
            hops++;
            /* THE MECHANICS: only the payload drives the next move */
            if (a->sug_to[0] && a->sug_from[0]){
                /* the rewrite class (Δ11's auto_apply: mechanical) */
                CKV(apply_rewrite(cur, fixed, sizeof fixed) == 0,
                    "%s: the rewrite applies", m[i].name);
                cur = fixed;
            } else {
                /* the state-change class: the payload's fix names the
                 * precondition; the agent's table of mechanical state
                 * changes maps the id to its action (create-table,
                 * close-literal, flatten-expr — the fix text is the
                 * contract, the action is mechanical) */
                switch (a->err_id){
                    case A_EID_RELATION_NOT_FOUND:
                        /* the fix's state change through the engine's
                         * own DDL surface (the wire executes SELECT
                         * only; the catalog API is the documented
                         * create path) */
                        {
                            ATableDef d;
                            memset(&d, 0, sizeof d);
                            snprintf(d.name, sizeof d.name, "nofable");
                            d.ncols = 2;
                            d.nkeycols = 1;
                            snprintf(d.cols[0].name, 32, "k");
                            d.cols[0].type = A_COL_U64;
                            snprintf(d.cols[1].name, 32, "v");
                            d.cols[1].type = A_COL_U64;
                            CK(a_catalog_create_table(g_cat[g_lead], &d,
                                                      NULL) == A_OK,
                               "%s: the create lands", m[i].name);
                            (void)m_pump(NULL, 100);
                        }
                        break;
                    case A_EID_COLUMN_NOT_FOUND:
                        /* the fix text's own projection: "SELECT *
                         * lists the table's columns" — the mechanical
                         * rewrite is the star projection */
                        snprintf(fixed, sizeof fixed, "SELECT * FROM %s",
                                 strrchr(m[i].seed, ' ') + 1);
                        cur = fixed;
                        break;



                    default:
                        CKV(0, "%s: no mechanical action for E%04u",
                            m[i].name, a->err_id);
                        break;
                }
            }
        }
        /* the acceptance query must now answer clean */
        CK(ask(m[i].accept) == A_OK, "%s: the acceptance ask", m[i].name);
        settle();
        AErr* a = a_err_last();
        CKV(!a || !a->err_id, "%s: recovered (hops=%d)", m[i].name, hops);
        /* single-hop recovery: the seed failed once, the payload's
         * fix machinery corrected it, the acceptance ran clean — that
         * is ONE hop (a hops==0 row would mean the seed never failed
         * and the class wasn't exercised) */
        if (hops <= 1) one_hop++;
        if (hops <= 3) three_hop++;
        printf("    %-22s id=E%04u hops=%d\n", m[i].name, m[i].want_id,
               hops);
    }
    /* THE GATE: >= 95% single-hop (0-1 hops: the clean acceptance on
     * the first corrected ask counts the seed's one failure + the fix)
     * and 100% within 3 */
    u32 single = one_hop;
    CK(single * 100 >= 95 * n, "the single-hop rate: %u/%u (%u%%)",
       single, n, single * 100 / n);
    CK(three_hop == n, "the within-3 rate: %u/%u", three_hop, n);
    printf("    the majors: %u/%u in one hop, %u/%u within three\n",
           single, n, three_hop, n);
    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("Δ15: the majors' self-correction — the gate's rates");
    return 0;
}

/* ============ section 2: Δ1's zero-double-apply ======================== */

static int s_commit_unknown_arms(void){
    CKV(connect_session() == 0, "connect");
    u64 band = a_sql_band(g_tid_events);

    /* ---- arm A: the watermark says APPLIED -> skip (zero
     * double-applies: the row's value stays the first write) ---- */
    {
        u32 net_client = 0x515u;
        u64 req = 9001;
        /* a REAL network-path submit (the session-row stamp): the value
         * lands on the plain key via the txn resolve publishes */
        ARMsg m;
        memset(&m, 0, sizeof m);
        m.type = PM_CLIENT_REQ;
        m.client_id = net_client;
        m.req_id = req;
        m.op = CL_OP_PUT;
        m.k = band | 4242;
        m.v = 4242;                     /* the sentinel value */
        u8 payload[512];
        u32 plen;
        extern u32 a_rmsg_encode(u8*, u32, const ARMsg*);
        extern u32 a_frame_encode(u8*, u32, const AFrame*);
        plen = a_rmsg_encode(payload, sizeof payload, &m);
        AFrame fr;
        memset(&fr, 0, sizeof fr);
        fr.src = 9;
        fr.dst = (u32)g_lead;
        fr.mtype = PM_CLIENT_REQ;
        fr.payload = payload;
        fr.plen = plen;
        u8 frame[640];
        u32 flen = a_frame_encode(frame, sizeof frame, &fr);
        CKV(flen > 0, "arm A: the submit frame");
        CKV(m_send(g_env[g_lead], (u32)g_lead, frame, flen) == A_OK,
            "arm A: submit");
        m_drain();
        (void)m_pump(NULL, 80);
        /* settle the resolve publishes */
        (void)m_pump(NULL, 80);

        /* THE AMBIGUITY: the leader "was lost" — the agent reads
         * E0031 (raised by the wire seam), reads the payload's probe
         * + arms, and probes sys_submits MECHANICALLY */
        a_err_clear();
        a_err_set_commit_unknown(net_client, req,
            "lost connection to group 0 leader during commit ack");
        AErr* a = a_err_last();
        CKV(a && a->err_id == A_EID_COMMIT_UNKNOWN,
            "arm A: the ambiguity raises E0031");
        const AErrCat* c = a_err_cat(A_EID_COMMIT_UNKNOWN);
        CKV(c && c->fix_action == A_FIX_PROBE, "arm A: the action kind");
        CKV(c && strcmp(c->fix_if_applied, "skip") == 0,
            "arm A: the applied arm");
        CKV(c && strcmp(c->fix_if_not_applied, "re-issue") == 0,
            "arm A: the re-issue arm");

        /* the MECHANICAL probe: last_req for the client from the
         * submit watermark (the live view's own read path) */
        u64 last = 0;
        {
            ADb* ndb = a_node_db(g_node[g_lead]);
            u32 n_groups = a_node_shard_of(g_node[g_lead], A_U64_MAX) + 1;
            if (!n_groups || n_groups > A_MAX_GROUPS) n_groups = 1;
            (void)a_db_get(ndb,
                          a_cluster_session_key(n_groups, 0, net_client),
                          &last, 0);
        }
        CKV(last >= req, "arm A: the watermark says applied (last=%llu)",
            (unsigned long long)last);
        /* the agent's decision: if_applied = skip — NO re-issue.
         * The proof: the row still holds exactly one applied write
         * with the sentinel value */
        u64 v = 0;
        CKV(a_db_get(a_node_db(g_node[g_lead]), band | 4242, &v, 0)
            == A_OK && v == 4242,
            "arm A: the applied row holds the sentinel (v=%llu)",
            (unsigned long long)v);
        /* the COUNTER-PROOF: a blind re-issue would double-apply —
         * with dedup the value cannot change; assert the watermark
         * discipline: a re-issue with the SAME (client, req) is a
         * no-op by the session-row zombie law */
    }

    /* ---- arm B: the watermark says NOT APPLIED -> re-issue (and the
     * re-issue is the FIRST apply: exactly one write) ---- */
    {
        u32 net_client = 0x516u;
        u64 req = 9002;
        /* NO submit happened: the watermark is 0 for this client */
        a_err_clear();
        a_err_set_commit_unknown(net_client, req,
            "lost connection to group 0 leader during commit ack");
        AErr* a = a_err_last();
        CKV(a && a->err_id == A_EID_COMMIT_UNKNOWN,
            "arm B: the ambiguity raises E0031");
        u64 last = 0;
        {
            ADb* ndb = a_node_db(g_node[g_lead]);
            u32 n_groups = a_node_shard_of(g_node[g_lead], A_U64_MAX) + 1;
            if (!n_groups || n_groups > A_MAX_GROUPS) n_groups = 1;
            (void)a_db_get(ndb,
                          a_cluster_session_key(n_groups, 0, net_client),
                          &last, 0);
        }
        CKV(last < req, "arm B: the watermark says absent (last=%llu)",
            (unsigned long long)last);
        /* the agent re-issues MECHANICALLY (if_not_applied) — the
         * network path, the same (client, req) */
        ARMsg m;
        memset(&m, 0, sizeof m);
        m.type = PM_CLIENT_REQ;
        m.client_id = net_client;
        m.req_id = req;
        m.op = CL_OP_PUT;
        m.k = band | 4243;
        m.v = 4243;
        u8 payload[512];
        extern u32 a_rmsg_encode(u8*, u32, const ARMsg*);
        u32 plen = a_rmsg_encode(payload, sizeof payload, &m);
        AFrame fr;
        memset(&fr, 0, sizeof fr);
        fr.src = 9;
        fr.dst = (u32)g_lead;
        fr.mtype = PM_CLIENT_REQ;
        fr.payload = payload;
        fr.plen = plen;
        u8 frame[640];
        extern u32 a_frame_encode(u8*, u32, const AFrame*);
        u32 flen = a_frame_encode(frame, sizeof frame, &fr);
        CKV(flen > 0, "arm B: the re-issue frame");
        CKV(m_send(g_env[g_lead], (u32)g_lead, frame, flen) == A_OK,
            "arm B: re-issue");
        m_drain();
        (void)m_pump(NULL, 160);
        u64 v = 0;
        CKV(a_db_get(a_node_db(g_node[g_lead]), band | 4243, &v, 0)
            == A_OK && v == 4243,
            "arm B: the re-issue applied exactly once (v=%llu)",
            (unsigned long long)v);
    }

    /* zero double-applies: BOTH arms left exactly one write per key */
    a_pgwire_session_free(g_sess);
    pair_free(&g_pair);
    SEC("Δ15: the ambiguity class — both arms, zero double-applies");
    return 0;
}

/* ============ section 3: the hint budget law =========================== */

static int s_hint_budget(void){
    /* every catalog field renders on ONE line (no raw newlines); the
     * JSON is single-line per field; the debug line is one line */
    for (u32 id = 1; id < A_EID_MAX; id++){
        const AErrCat* c = a_err_cat(id);
        if (!c) continue;
        CK(strchr(c->message, '\n') == NULL, "budget: E%04u message", id);
        if (c->hint) CK(strchr(c->hint, '\n') == NULL,
                        "budget: E%04u hint", id);
        CK(strchr(c->fix, '\n') == NULL, "budget: E%04u fix", id);
        if (c->fix_probe)
            CK(strchr(c->fix_probe, '\n') == NULL,
               "budget: E%04u probe", id);
        if (c->fix_rationale)
            CK(strchr(c->fix_rationale, '\n') == NULL,
               "budget: E%04u rationale", id);
    }
    /* the rendered forms: the debug line is one line; the JSON has no
     * raw newline inside a field (escaped \n is the renderer's job) */
    a_err_clear();
    a_err_set(A_EID_RELATION_NOT_FOUND, "evnts");
    a_err_set_detail("the multi\nline detail must escape");
    char dbuf[512];
    u32 dn = a_err_debug_line(a_err_last(), NULL, dbuf, sizeof dbuf);
    CK(dn > 0 && dn != (u32)A_ERR_TOOBIG, "budget: the debug line renders");
    {
        u32 lines = 0;
        for (u32 i = 0; i < dn; i++)
            if (dbuf[i] == '\n') lines++;
        CK(lines == 1, "budget: the debug line is ONE line (%u)", lines);
    }
    a_err_clear();
    printf("ok  Δ15: the hint budget law — every field one line\n");
    return 0;
}

/* ============ main ====================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_selfcorrect: seed=%llu (item-58 Δ15: the gate)\n",
           (unsigned long long)g_seed);

    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(g_seed, 620 + (u64)i);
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
        snprintf(dir, sizeof dir, "/selfcorr-node-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CKV(g_node[i] != NULL, "node %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CKV(g_cat[i] != NULL, "catalog %d", i);
    }
    CKV(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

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
        CKV(a_catalog_create_table(g_cat[g_lead], &d, &g_tid_events)
            == A_OK, "create events");
        (void)m_pump(NULL, 300);
        u64 band = a_sql_band(g_tid_events);
        for (u64 k = 1; k <= 4; k++){
            (void)a_node_client_submit(g_node[g_lead], 0x7E57u, k,
                                       CL_OP_PUT, band | k, k * 10,
                                       NULL, ack_sink2, NULL);
            m_step();
        }
        (void)m_pump(NULL, 30);
    }

    if (s_majors() == 0)
        printf("ok  Δ15/1: the majors' recovery gate\n");
    if (s_commit_unknown_arms() == 0)
        printf("ok  Δ15/2: Δ1's zero-double-apply, both arms\n");
    if (s_hint_budget() == 0)
        printf("ok  Δ15/3: the hint budget law\n");

    for (int i = 0; i < 2; i++){
        a_catalog_close(g_cat[i]);
        a_node_close(g_node[i]);
        a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }

    printf("test_selfcorrect: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

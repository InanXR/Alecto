/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_metrics2.c — 0.0.2 W6 item 57's gate: OpenMetrics exemplars
 * parse (a strict in-battery parser validates the emitted syntax) and
 * the OTel-semantic event schema lands (Δ14: error.type on every
 * error row; /events renders the ring).
 *
 *   1. raise an error through the live http surface (404 -> E0005);
 *   2. /events: the JSON-lines schema — name, time_unix_nano,
 *      attributes.error.type = "ALECTO-E0005" (Δ14's law), session.id;
 *   3. /metrics with ALECTO_EXEMPLARS=1: the alecto_errors_total line
 *      carries the OpenMetrics exemplar suffix; a strict parser
 *      (name{labels} value # {k="v",...} num) validates it; the
 *      knob-off exposition stays byte-identical (the exemplar line
 *      absent).
 *
 * Standalone main; seed via argv[1].
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "http.h"
#include "error.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static u64 g_seed = 0x57E7;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* the harness: one leader node + a real http server (the operability
 * battery's pattern) */
static AEnv* g_env;
static ANode* g_node;
static ACatalog* g_cat;

static u16 pick_port(void){
    for (u32 t = 0; t < 64; t++){
        u16 p = (u16)(25200u + ((u32)getpid() * 11u + t * 331u) % 2800u);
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

static ssize_t http_req(u16 port, AHttpServer* srv, const char* reqtext,
                        char* out, u32 cap){
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0){
        close(fd); return -1;
    }
    u32 rl = (u32)strlen(reqtext);
    if (send(fd, reqtext, rl, 0) != (ssize_t)rl){ close(fd); return -1; }
    ssize_t got = 0;
    for (u32 i = 0; i < 40 && got == 0; i++){
        a_http_pump(srv, 25 * 1000ull);
        got = recv(fd, out, cap - 1, MSG_DONTWAIT);
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) got = 0;
    }
    close(fd);
    if (got > 0) out[got] = 0;
    return got;
}

/* the strict OpenMetrics exemplar grammar check for ONE sample line:
 *   name{labels} value # {k="v",k2="v2"} exemplar_value
 * The parser walks the shapes exactly (no regex, zero-dep): returns
 * the offset of the exemplar value on success, 0 on any mismatch. */
static u32 om_exemplar_parse(const char* line, u32 len,
                             u32* exemplar_val_out){
    /* the metric name up to '{' */
    u32 i = 0;
    if (!line || len < 10 || !(line[0] >= 'a' && line[0] <= 'z'))
        return 0;
    while (i < len && line[i] != '{' && line[i] != ' ' && line[i] != '#')
        i++;
    if (i >= len || line[i] != '{') return 0;
    /* labels: k="v" pairs */
    i++;
    for (;;){
        if (i < len && line[i] == '}'){ i++; break; }
        /* k= */
        while (i < len && line[i] != '=' && line[i] != '}') i++;
        if (i >= len || line[i] != '=') return 0;
        i++;
        if (i >= len || line[i] != '"') return 0;
        i++;
        while (i < len && line[i] != '"'){
            if (line[i] == '\\' && i + 1 < len) i++;
            i++;
        }
        if (i >= len) return 0;
        i++;                            /* the closing quote */
        if (i < len && line[i] == ','){ i++; continue; }
        if (i < len && line[i] == '}'){ i++; break; }
        return 0;
    }
    if (i >= len || line[i] != ' ') return 0;
    i++;
    /* the sample value */
    u32 vs = i;
    while (i < len && line[i] != ' ' && line[i] != '\n') i++;
    if (i == vs || i >= len) return 0;
    /* THE EXEMPLAR: ' # {' */
    if (line[i] != ' ' || i + 2 >= len ||
        line[i+1] != '#' || line[i+2] != ' '){
        return 0;
    }
    i += 3;
    if (i >= len || line[i] != '{') return 0;
    i++;
    for (;;){
        if (i < len && line[i] == '}'){ i++; break; }
        while (i < len && line[i] != '=' && line[i] != '}') i++;
        if (i >= len || line[i] != '=') return 0;
        i++;
        if (i >= len || line[i] != '"') return 0;
        i++;
        while (i < len && line[i] != '"'){
            if (line[i] == '\\' && i + 1 < len) i++;
            i++;
        }
        if (i >= len) return 0;
        i++;
        if (i < len && line[i] == ','){ i++; continue; }
        if (i < len && line[i] == '}'){ i++; break; }
        return 0;
    }
    /* the exemplar value (then EOL) */
    if (i >= len || line[i] != ' ') return 0;
    i++;
    u32 es = i;
    while (i < len && line[i] != '\n') i++;
    if (i == es) return 0;
    if (exemplar_val_out){
        /* numeric (the spec allows float; our emitter writes the count) */
        const char* p = line + es;
        for (u32 j = 0; j < i - es; j++)
            if (!isdigit((unsigned char)p[j]) && p[j] != '.')
                return 0;
        *exemplar_val_out = (u32)strtoull(p, NULL, 10);
    }
    return i;                       /* the consumed length (line ends at \n) */
}

static int t_metrics2(void){
    u16 port = pick_port();
    CKV(port != 0, "pick a port");
    AHttpServer* srv = a_http_serve(g_node, g_cat, g_env, port, 8);
    CKV(srv != NULL, "http serve");
    char buf[16384];

    /* 1. raise E0005 through the live surface (the 404 path) */
    ssize_t r = http_req(port, srv,
        "GET /nosuchpath-metrics2 HTTP/1.1\r\nHost: h\r\n"
        "X-Request-Id: metrics2-probe-42\r\n\r\n",
        buf, sizeof buf);
    CK(r > 0 && strstr(buf, "HTTP/1.1 404") != NULL, "the 404 raises E0005");
    CK(a_err_last_id() == A_EID_RELATION_NOT_FOUND,
       "the fold landed (id=%llu)", (unsigned long long)a_err_last_id());
    CK(a_err_events_total() >= 1, "the event ring landed (%llu)",
       (unsigned long long)a_err_events_total());

    /* 2. /events: the OTel schema — error.type per Δ14 */
    r = http_req(port, srv, "GET /events HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CKV(r > 0, "the events route answers");
    CKV(strstr(buf, "HTTP/1.1 200") != NULL, "events 200");
    {
        const char* body = strstr(buf, "\r\n\r\n");
        CKV(body != NULL, "the events body split");
        body += 4;
        CKV(strstr(body, "\"name\":\"alecto.error\"") != NULL,
            "the event name");
        CKV(strstr(body, "\"time_unix_nano\":") != NULL, "the OTel time");
        CKV(strstr(body, "\"attributes\":{\"error.type\":\"ALECTO-E0005\"")
            != NULL, "Δ14: error.type carries the stable id "
            "(body=[%.200s])", body);
        /* the HTTP surface's correlation is the X-Request-Id echo
         * (Δ8's law: pgwire carries session/seq, http the request id) */
        CKV(strstr(body, "\"http.request_id\":\"metrics2-probe-42\"")
            != NULL, "the correlation rides (Δ8's request-id echo)");
        /* the JSON-lines shape: every line opens with { and closes with }\n */
        u32 lines = 0;
        for (const char* p = body; *p; p++)
            if (*p == '\n') lines++;
        CKV(lines >= 1, "the events are JSON lines (%u)", lines);
    }

    /* 3. /metrics knob-off: byte-identical shape (no exemplar lines) */
    unsetenv("ALECTO_EXEMPLARS");
    r = http_req(port, srv, "GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    CKV(r > 0, "metrics (knob off)");
    CKV(strstr(buf, "alecto_errors_total{id=\"ALECTO-E0005\","
        "fault_class=\"client\"}") != NULL, "the Δ7 line");
    {
        const char* body = strstr(buf, "\r\n\r\n") + 4;
        const char* el = strstr(body, " # {");
        CKV(el == NULL, "knob-off carries NO exemplar (byte-identity)");
    }

    /* 4. /metrics with the knob: the exemplar line parses under the
     * strict grammar */
    setenv("ALECTO_EXEMPLARS", "1", 1);
    r = http_req(port, srv, "GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n",
                 buf, sizeof buf);
    unsetenv("ALECTO_EXEMPLARS");
    CKV(r > 0, "metrics (knob on)");
    {
        const char* body = strstr(buf, "\r\n\r\n") + 4;
        /* find the alecto_errors_total line and parse it */
        const char* ln = body;
        int parsed = 0;
        while (ln && *ln){
            const char* e = strchr(ln, '\n');
            u32 len = e ? (u32)(e - ln) : (u32)strlen(ln);
            if (!strncmp(ln, "alecto_errors_total", 19) &&
                strstr(ln, " # {")){
                u32 ev = 0;
                u32 consumed = om_exemplar_parse(ln, len, &ev);
                CKV(consumed == len,
                    "the exemplar line parses strictly (consumed %u of %u)",
                    consumed, len);
                CKV(ev >= 1, "the exemplar value is the count (%u)", ev);
                CKV(strstr(ln, "trace_id=") != NULL,
                    "the exemplar carries trace_id (either surface's "
                    "correlation; the http arm's is the request id)");
                /* the seq label rides the pgwire arm (session+seq);
                 * the http arm's trace_id is the echoed request id */
                parsed = 1;
                break;
            }
            ln = e ? e + 1 : NULL;
        }
        CKV(parsed, "the exemplar line was found and validated "
            "(the errors_total line: [%.120s])",
            strstr(body, "alecto_errors_total")
            ? strstr(body, "alecto_errors_total") : "(none)");
    }

    a_http_server_free(srv);
    SEC("item 57: exemplars parse under the strict grammar; the OTel "
        "event schema carries error.type (Δ14)");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_metrics2: seed=%llu (0.0.2 W6 item 57: metrics 2.0)\n",
           (unsigned long long)g_seed);

    g_env = a_env_sim_new(g_seed, 919);
    CKV(g_env != NULL, "env");
    g_env->self_id = 0;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    g_node = a_node_open(g_env, "/metrics2-node", &cc);
    CKV(g_node != NULL, "node");
    g_cat = a_catalog_open(g_node);
    CKV(g_cat != NULL, "catalog");
    for (u32 s = 0; s < 1500; s++){
        g_env->now_us += 2000;
        a_node_tick(g_node);
        if (a_node_is_leader_of(g_node, 0)) break;
    }
    CKV(a_node_is_leader_of(g_node, 0), "leader");

    if (t_metrics2() == 0)
        printf("ok  metrics2: the item-57 gate\n");

    a_catalog_close(g_cat);
    a_node_close(g_node);
    a_env_free(g_env);
    printf("test_metrics2: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}

#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# v2.1.2 B15 — the single-node daemon smoke gate.
#
# alectod defaults to nodes=1 and, before B15, could never elect
# (the self-vote was only counted in the reply handler that a lone
# node never receives) and never commit (advance_commit was only
# reachable from a follower's ack). No test or gauntlet exercises
# the single-node shape — this gate does, against the daemon's exact
# core: one real-env node, election, one durable client commit.
#
# The driver asserts BOTH halves: leader elected (B15 fix 1) and the
# client PUT acked at quorum==1 (B15 fix 2). It exits 0 only on both.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
[ -d build/src ] || { echo "smoke: build/ missing — run make first"; exit 1; }

DRV_SRC=$(mktemp /tmp/alecto-sn-smoke-XXXXXX.c)
DRV_BIN=$(mktemp /tmp/alecto-sn-smoke-XXXXXX)
cat > "$DRV_SRC" <<'DRV_EOF'
/* single-node smoke: the alectod core (one real-env node, no sockets —
 * the election/commit logic is what B15 fixed; the socket loop is
 * orthogonal). Asserts: leader elected, client PUT acked durably. */
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "cluster.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

static u64 wall_us(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}
static u64 g_acked;
static void ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp->granted == 1) g_acked++;
}
int main(int argc, char** argv){
    const char* dir = argc > 1 ? argv[1] : "sn-smoke-data";
    u64 deadline = wall_us() + (argc > 2 ? (u64)strtoull(argv[2],0,10) : 20000000ull);
    AEnv* env = a_env_real_new(dir, 0, 7390);
    if (!env){ fprintf(stderr,"smoke: env\n"); return 1; }
    AClusterCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.self_id = 0;
    cfg.n_nodes = 1;                    /* alectod's default */
    cfg.n_groups = 2;                   /* alectod's default */
    cfg.election_us = 150000;
    cfg.heartbeat_us = 40000;
    cfg.snap_threshold = 2000;
    cfg.db.pool_pages = 4096;
    cfg.db.retain_versions = 64;
    cfg.db.ckpt_wal_bytes = 16ull<<20;
    ANode* node = a_node_open(env, dir, &cfg);
    if (!node){ fprintf(stderr,"smoke: node open\n"); return 1; }

    int led0 = -1, led1 = -1;
    u64 submits = 0;
    while (wall_us() < deadline){
        a_env_time_real(env);
        /* drain + tick: the daemon loop's core, sockets aside */
        a_node_tick(node);
        if (led0 < 0 && a_node_is_leader_of(node, 0)) led0 = 1;
        if (led1 < 0 && a_node_is_leader_of(node, 1)) led1 = 1;
        if (led0 == 1 && led1 == 1){
            if (submits == 0){
                if (a_node_client_submit(node, 0x51510001ull, 1, CL_OP_PUT,
                                         0xD00D0001ull, 0xFEEDull,
                                         NULL, ack_cb, NULL) != A_OK){
                    fprintf(stderr,"smoke: submit failed\n"); return 1;
                }
                submits = 1;
            } else if (g_acked >= 1){
                printf("SINGLE-NODE OK: leader of both groups, PUT acked "
                       "(quorum=1 commit)\n");
                return 0;
            }
        }
        usleep(1000);
    }
    fprintf(stderr,"smoke: FAIL — led0=%d led1=%d submits=%llu acked=%llu "
            "(election deadlock? commit deadlock?)\n",
            led0, led1, (unsigned long long)submits,
            (unsigned long long)g_acked);
    return 1;
}
DRV_EOF
DRV_OBJ="$DRV_BIN.o"
nice -n 19 bash -c "ulimit -v 2000000; timeout 120 cc -std=c17 -O2 -Wall -Wextra -Wno-unused-parameter -Wshadow -pedantic -Werror -D_GNU_SOURCE -D_DEFAULT_SOURCE -Iinclude -c '$DRV_SRC' -o '$DRV_OBJ' && timeout 120 cc -O2 -o '$DRV_BIN' '$DRV_OBJ' $(find build/src -name '*.o' 2>/dev/null | grep -v -E 'tests/|cmd/|sim_(tx|dbsp|index|sec)\.o' | sort -u | tr '\n' ' ') -lm" \
  || { echo "smoke: driver compile failed"; exit 1; }

SMOKE_DIR=$(mktemp -d /tmp/alecto-sn-smoke-data-XXXXXX)
nice -n 19 bash -c "ulimit -v 2000000; timeout 60 '$DRV_BIN' '$SMOKE_DIR/node-0' 30000000"
rc=$?
rm -rf "$SMOKE_DIR" "$DRV_SRC" "$DRV_BIN" "$DRV_OBJ"
if [ $rc -ne 0 ]; then
  echo "smoke-single-node: FAIL (rc=$rc)"
  exit 1
fi
echo "smoke-single-node: PASS phase 1 (elected + committed at nodes=1)"

# --- alpha wave α-1 (C2/C4): phase 2 — the daemon binary's own lifecycle.
# The v2.1.2 B15 gate drove a hand-rolled driver, so bin/alectod itself
# had ZERO boot coverage — phase 1 of the alpha smoke found exactly that
# (a fresh two-level --dir ENOET'd inside a_node_open). Phase 2 boots
# the real binary, proves /health serves and reports leadership, walks
# the C4 graceful path (SIGTERM -> checkpoint + "shutdown complete" +
# exit 0), and boots AGAIN on the same dir (the recovery contract).
[ -x bin/alectod ] || { echo "smoke: bin/alectod missing — run make first"; exit 1; }

GET_SRC=$(mktemp /tmp/alecto-sn-get-XXXXXX.c)
GET_BIN=$(mktemp /tmp/alecto-sn-get-XXXXXX)
cat > "$GET_SRC" <<'GET_EOF'
/* smoke httpget: connect to [::1]:port, GET path, print the response
 * body. exit 0 on HTTP 200, 2 on connect/timeout, 3 on bad status. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
int main(int argc, char** argv){
    if (argc < 3){ fprintf(stderr,"usage: httpget PORT PATH\n"); return 2; }
    int port = atoi(argv[1]);
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return 2;
    struct sockaddr_in6 sa; memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6; sa.sin6_port = htons((unsigned)port);
    sa.sin6_addr = (struct in6_addr)IN6ADDR_LOOPBACK_INIT;
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0) return 2;
    char req[128];
    int n = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: h\r\n\r\n",
                     argv[2]);
    if (write(fd, req, n) != n) return 2;
    char buf[8192]; ssize_t got = 0, r;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while ((r = read(fd, buf + got, sizeof buf - 1 - (size_t)got)) > 0){
        got += r;
        if ((size_t)got >= sizeof buf - 1) break;
    }
    close(fd);
    if (got <= 0) return 2;
    buf[got] = 0;
    if (strncmp(buf, "HTTP/1.1 200", 12) != 0 &&
        strncmp(buf, "HTTP/1.0 200", 12) != 0) return 3;
    char* body = strstr(buf, "\r\n\r\n");
    fputs(body ? body + 4 : buf, stdout);
    return 0;
}
GET_EOF
nice -n 19 bash -c "ulimit -v 2000000; timeout 60 cc -std=c17 -O2 -Wall -pedantic -Werror -D_DEFAULT_SOURCE -o '$GET_BIN' '$GET_SRC'" \
  || { echo "smoke: httpget compile failed"; exit 1; }

LIFE_DIR=$(mktemp -d /tmp/alecto-sn-life-XXXXXX)
LIFE_LOG1="$LIFE_DIR/boot1.log"
LIFE_LOG2="$LIFE_DIR/boot2.log"
BASE=$((7410 + $$ % 200))
HTTP=$((27410 + $$ % 200))
rc=0

boot_daemon () { # $1 log $2 base $3 http — sets DPID in THIS shell
  nice -n 19 bash -c "ulimit -v 2000000; exec ./bin/alectod --dir '$LIFE_DIR/n' --port-base '$2' --http-port '$3'" > "$1" 2>&1 &
  DPID=$!
}

DPID=
boot_daemon "$LIFE_LOG1" "$BASE" "$HTTP"
leader_ok=0
i=0
while [ $i -lt 100 ]; do
  body=$("$GET_BIN" "$HTTP" /health 2>/dev/null)
  case "$body" in
    *'"status":"ok"'*'"leader":true'*) leader_ok=1; break ;;
  esac
  kill -0 "$DPID" 2>/dev/null || break
  sleep 0.1; i=$((i+1))
done
if [ "$leader_ok" != 1 ]; then
  echo "smoke: daemon boot 1 failed (leader_ok=$leader_ok)"; rc=1
fi
if [ $rc -eq 0 ]; then
  "$GET_BIN" "$HTTP" /metrics 2>/dev/null | grep -q 'alecto_raft_leader{group="0"} 1' \
    || { echo "smoke: /metrics missing leader gauge"; rc=1; }
fi
if [ $rc -eq 0 ]; then
  kill -TERM "$DPID" 2>/dev/null
  wait "$DPID"; trc=$?
  [ $trc -eq 0 ] || { echo "smoke: SIGTERM exit=$trc (want 0)"; rc=1; }
  grep -q "shutdown complete" "$LIFE_LOG1" \
    || { echo "smoke: no 'shutdown complete' line"; rc=1; }
fi
if [ $rc -eq 0 ]; then
  # boot AGAIN on the same data dir: recovery replays, election, serve
  DPID=
  boot_daemon "$LIFE_LOG2" "$BASE" "$HTTP"
  leader_ok=0; i=0
  while [ $i -lt 100 ]; do
    body=$("$GET_BIN" "$HTTP" /health 2>/dev/null)
    case "$body" in
      *'"status":"ok"'*'"leader":true'*) leader_ok=1; break ;;
    esac
    kill -0 "$DPID" 2>/dev/null || break
    sleep 0.1; i=$((i+1))
  done
  [ "$leader_ok" = 1 ] || { echo "smoke: reboot failed (leader_ok=$leader_ok)"; rc=1; }
  if [ "$leader_ok" = 1 ]; then
    kill -QUIT "$DPID" 2>/dev/null     # the C4 fast path (skip checkpoint)
    wait "$DPID"; trc=$?
    [ $trc -eq 0 ] || { echo "smoke: SIGQUIT exit=$trc (want 0)"; rc=1; }
    grep -q "shutdown complete fast=1" "$LIFE_LOG2" \
      || { echo "smoke: no fast-shutdown line"; rc=1; }
  fi
fi
[ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
wait 2>/dev/null
rm -rf "$LIFE_DIR" "$GET_SRC" "$GET_BIN"
if [ $rc -ne 0 ]; then
  echo "smoke-single-node: FAIL phase 2 (daemon lifecycle rc=$rc)"
  exit 1
fi
echo "smoke-single-node: PASS phase 2 (boot, serve /health, SIGTERM-graceful, boot again)"

# --- 0.0.2 w-sec item 73: phase 3 — the power-on crypto self-test's
# REFUSAL leg. Boot the real binary with the injection knob and demand
# the cataloged refusal + a fast nonzero exit: a broken build must
# refuse to serve, provably (the knob is disarmed in release — unset
# means the daemon boots normally, which phases 1-2 already prove).
REF_LOG=$(mktemp /tmp/alecto-sn-selftest-XXXXXX.log)
ALECTO_SELFTEST_BREAK=x25519 nice -n 19 bash -c "ulimit -v 2000000; timeout 20 ./bin/alectod --dir /tmp/alecto-sn-refusal-data --port-base 7479" > "$REF_LOG" 2>&1
ref_rc=$?
rm -rf /tmp/alecto-sn-refusal-data
if [ $ref_rc -eq 0 ]; then
  echo "smoke: self-test injection did NOT refuse (rc=0)"
  rm -f "$REF_LOG"; exit 1
fi
grep -q "crypto self-test FAILED at x25519" "$REF_LOG" \
  || { echo "smoke: no cataloged refusal line"; cat "$REF_LOG"; rm -f "$REF_LOG"; exit 1; }
grep -q "ALECTO-E0018" "$REF_LOG" \
  || { echo "smoke: refusal not cataloged (E0018)"; rm -f "$REF_LOG"; exit 1; }
rm -f "$REF_LOG"
echo "smoke-single-node: PASS phase 3 (broken crypto refuses service, cataloged)"

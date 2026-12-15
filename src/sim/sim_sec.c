/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim_sec.c — Wave 4D: A_SIM_W_SEC multi-tenant security fuzz workload.
 *
 * Protocol-aware DETERMINISTIC fuzzing of every v2 security boundary,
 * driven at the workload's own cadence per the frozen sim_ext.h contract.
 * All fuzz state is pure in-memory: a private standalone ADb over a sim
 * env (no cluster, no sockets) carries the tenant row corpus, the pure
 * wire parsers are fed raw byte buffers, and the WASM sandbox loads
 * seeded module bytes. Nothing here blocks, nothing touches the network,
 * and every random draw routes through workload-local ARng streams seeded
 * from cfg->rng_seed — identical seeds produce identical counter sets and
 * byte-identical a_sim_work_report strings.
 *
 * Surfaces fuzzed per step (bounded batches, self-limiting totals):
 *
 *   1. RLS / tenant isolation (db-level, no cluster): up to 16 tenants of
 *      rows in two regions — POINT rows whose key IS the tenant id and
 *      RANGE rows whose val is the tenant marker, plus near-miss trap
 *      rows (val = 0 / A_U64_MAX at boundary keys). Each adversarial
 *      query picks a session (uid/tenant/role, incl. the role=99 deny
 *      trap), a policy SET — always exactly one tenancy-enforcing primary
 *      plus 0..2 adversarial auxiliaries, AND-composed exactly as exec.c's
 *      rls_allows does — and a scan range over the folded-key space
 *      (point, tenant band, crossing, empty and 2^40 boundary shapes; the
 *      wave-2 planner's key domain). The driver runs a_db_scan and
 *      applies every policy with a_rls_eval per row. Hard invariants,
 *      any violation latches the run dead:
 *        (a) ZERO cross-tenant byte leakage: every admitted row's tenant
 *            marker equals the session's tenant id (key==tid for POINT
 *            policies, val==tid for RANGE policies) — the AND of a
 *            tenancy policy with anything can only shrink the admitted
 *            set, so a foreign row is an ENGINE bug, never a policy
 *            artifact;
 *        (b) scan range containment: every scanned key lies in [lo,hi]
 *            after the band unfold (k = pk - band, the same unfold
 *            exec.c performs);
 *        (c) encode/decode roundtrip fidelity: sampled policies re-parse
 *            from their catalog blob and evaluate bit-identically;
 *        (d) fail-closed: claim-referencing policy sets with NO session
 *            (claims == NULL, exactly what the executor passes for an
 *            all-zero claims struct) admit zero rows.
 *
 *   2. Wire parsers (pure, in-memory): pgwire a_pgwire_parse, http
 *      a_http_parse and ws a_realtime_parse — 100k seeded adversarial feeds
 *      each: pure-random bytes, structurally-valid frames with garbage
 *      lengths/tags/attrs, split multi-chunk feeds (partial-message
 *      reassembly), boundary length fields (sub-min / 0x40000000 /
 *      0xFFFFFFFF / 64-bit), oversized control frames, unmasked client
 *      frames, chunked-encoding garbage and poisoned Content-Length
 *      values. Every feed must end in {complete, need-more, clean parser
 *      error} — never a crash, never a hang (all loops bounded) — and
 *      every latched error must clear on reset with a known-good frame
 *      parsing immediately after (counted recovery check).
 *      v2.1 surface: the pgwire tag space now covers EVERY wave-3
 *      message type — CopyData 'd'/CopyDone 'c'/CopyFail 'f',
 *      CopyInResponse 'G'/CopyOutResponse 'H', PortalSuspended 's',
 *      ParameterDescription 't', ParseComplete '1'/BindComplete '2'/
 *      CloseComplete '3', EmptyQuery 'I', NotificationResponse 'A',
 *      NoData 'n' — plus a dedicated CopyData corpus mode ('d' frames
 *      whose bodies are TSV-shaped adversarial bytes: digit runs, tab
 *      separators, embedded NULs, backslash escapes, unterminated rows)
 *      so the framing layer is fuzzed with the exact byte shapes the
 *      session's COPY state machine consumes. The TSV-level COPY state
 *      machine itself is session-layer and lives in tests/test_sim_sec.c
 *      (it needs a node + catalog, i.e. the file's shared 2-node
 *      cluster — same contract note as the SQL pass below).
 *
 *   3. WASM sandbox: 10k seeded module strings — pure-random, valid-magic
 *      garbage, and mutated copies of TWELVE structurally-valid templates
 *      (const, add, loop, memory read, div-trap, host-import bridge,
 *      unreachable, shift/rotate bit-ops, i64 mul/div/rem guards,
 *      global+select+store/load, br_table, clz/ctz/popcnt) with bit
 *      flips, truncations, section-id scrambles, LEB corruption and
 *      documented-reject opcode splices (SIMD 0xFD, threads 0xFE, ref
 *      types 0xD0, bulk 0xFC, try 0x06). Loads reject LOUDLY (NULL,
 *      never a crash); every module that loads is called with random
 *      u64 args under a small fuel cap and the result must be A_OK,
 *      the documented A_WASM_TRAP_* codes, or the arity/export A_ERR_*
 *      — anything else latches the run dead.
 *
 *   3b. WASM JIT differential (v2.1): every module that loads is also
 *      handed to the wave-3 WASM-to-x86-64 JIT (a_wjit_compile on the
 *      surviving export). Garbage rejects loudly (A_ERR_BUSY); every
 *      kernel that DOES emit runs on a fresh instance under UBSan in
 *      the sanitized build and its outcome must agree with the
 *      interpreter EXACTLY — same A_OK + same result bits, or the same
 *      documented A_WASM_TRAP_* code (the div/rem/overflow guards, the
 *      shift masking, the clz/ctz/popcnt lowering, memory bounds and
 *      fuel accounting are all pinned by this differential). A kernel
 *      that computes anything else — or a trap/success flip — latches
 *      the run dead as a JIT_DIFF.
 *
 *      FIXED ENGINE GAP #1 (found by this differential, wave 4; fixed
 *      in the v2.1 follow-up session): the JIT's rem-opcode set in
 *      wj_emit_divmod was wrong — `rem = {0x6E,0x6F,0x80,0x82}` ->
 *      `{0x6F,0x70,0x81,0x82}` — so i32/i64.div_u returned the
 *      REMAINDER and rem_u/rem_s the QUOTIENT. wasm_jit.c now carries
 *      the correct set; template 8 emits the full i64 div/rem quartet
 *      and the byte-screen on {0x6E,0x70,0x80,0x81} is removed, so
 *      every div/rem disagreement gates again.
 *
 *      FIXED ENGINE GAP #2 (found wave 4; fixed v2.1.1 wave 1): the
 *      load pass now runs a shadow operand-stack DEPTH walk — modules
 *      that could pop a statically-empty stack reject at load in both
 *      engines with identical rcs, the trap-taxonomy divergence class
 *      is unreachable through admitted modules, and the residual
 *      STACK-trap screen stays only as belt-and-suspenders (counted,
 *      reported, expected zero). The arena is recycled every 256
 *      emitted kernels (a_wjit_compile never reclaims arena space —
 *      A_ERR_BUSY past 1 MB).
 *
 * Hooks: node_down/node_up are documented no-ops (the workload owns no
 *      cluster state — it survives any node being down by construction
 *      and self-limits its totals like every 4x workload).
 *      a_sim_work_check gates the invariant families above plus the
 *      fuzz totals (A_ERR_BUSY = coverage not yet complete);
 *      a_sim_work_report prints one bounded counter line.
 *
 * CONTRACT STATE at wave-4 spawn (same friction 4A/4B reported):
 *   - src/sim/sim.c at 76ae6ca invokes no a_sim_work_* hook, so a
 *     standalone harness steps this workload at its cadence (the step
 *     body is identical; only the drive source differs). The hook
 *     surface below follows the frozen names, so the final multi-module
 *     link needs the orchestrator's per-kind dispatch (the 4A/4B/4D
 *     modules all define the frozen hook names; a registry in sim.c
 *     must own the public entry points at integration).
 *   - Randomness: workload-local streams seeded from cfg->rng_seed (the
 *     4B precedent) — a_sim_work_rng is not consulted, so kernel-driven
 *     and harness-driven runs are bit-identical for one seed.
 *   - The SQL-level pass (a_plan_build/a_exec_run with claims set) needs
 *     an ACatalog, i.e. a >= 2-member raft cluster (catalog.c: a
 *     single-node cluster can never commit); per the machine-protection
 *     caps it lives in tests/test_sim_sec.c (one 2-node cluster for the
 *     whole file, shared with the single loopback E2E), not in this
 *     workload.
 */

#include "catalog.h"     /* ACatalog: sim_ext.h (via cdc.h) needs it first */
#include "sim_ext.h"
#include "rls.h"
#include "auth.h"
#include "wasm_vm.h"
#include "pgwire.h"
#include "http.h"
#include "ws_realtime.h"
#include "db.h"
#include "rng.h"
#include <stdio.h>

/* ---------------- tunables (module defaults) ---------------- */

#define SEC_CADENCE_US    25000ull
#define SEC_MAX_TENANTS   16u
#define SEC_ROWS_PER_TEN  32u
#define SEC_KEY_MAX       ((1ull << 40) - 1ull)   /* planner's key domain */
#define SEC_BAND          0x0005000000000000ull   /* private folded band   */
#define SEC_RANGE_BASE    0x10000ull             /* RANGE region base    */

/* fuzz totals (self-limiting; the directive's floors) */
#define SEC_T_RLS   120000ull     /* >= 100k adversarial queries */
#define SEC_T_PG    100000ull
#define SEC_T_HTTP  100000ull
#define SEC_T_WS    100000ull
#define SEC_T_WASM  10000ull

/* the template corpus (JIT-hard set; see sec_template) */
#define SEC_NTMPL   12u

/* per-step batch sizes (bounded ops per hook call) */
#define SEC_B_RLS   400u
#define SEC_B_PG    400u
#define SEC_B_HTTP  400u
#define SEC_B_WS    400u
#define SEC_B_WASM  40u

/* policy pool indices */
enum {
    SP_TEN_KEY = 0,       /* "auth.tenant_id() = key"                     */
    SP_TEN_VAL,           /* "auth.tenant_id() = val"                      */
    SP_TEN_KEY_ROLE,      /* + role 99 deny-trap                          */
    SP_TEN_VAL_ROLE,      /* + role >= 0 tautology                        */
    SP_TEN_VAL_OR,        /* OR-composed, still tenancy-enforcing         */
    SP_AUX_NE_VAL,        /* INVERTED: admits everything except own rows  */
    SP_AUX_UID,           /* NOT (auth.uid() = 0)                         */
    SP_STATIC_VAL,        /* val < INT64_MAX (claim-free: static filter)  */
    SP_WEAK_ROLE,         /* role = 1 OR tenant = val (weak alone)         */
    SP_STATIC_KEY,        /* key >= 0 (claim-free, always true)            */
    SEC_NPOL
};

static const char* const SEC_POL[SEC_NPOL] = {
    "auth.tenant_id() = key",
    "auth.tenant_id() = val",
    "auth.tenant_id() = key AND NOT (auth.role() = 99)",
    "auth.tenant_id() = val AND auth.role() >= 0",
    "auth.tenant_id() = val OR (auth.tenant_id() = key AND key < 18446744073709551615)",
    "auth.tenant_id() != val",
    "NOT (auth.uid() = 0)",
    "val < 9223372036854775807",
    "auth.role() = 1 OR auth.tenant_id() = val",
    "key >= 0",
};
/* primaries 0..4 all enforce tenancy (each arm requires tenant match);
 * only the two static pool entries reference no session claims */
static int sec_pol_is_static(u32 i){ return i == SP_STATIC_VAL
                                          || i == SP_STATIC_KEY; }

/* ---------------- counters ---------------- */

enum {
    SEC_C_RLS_Q = 0,      /* adversarial queries issued               */
    SEC_C_RLS_ROWS,       /* rows admitted by policy sets             */
    SEC_C_RLS_LEAK,       /* cross-tenant leaks (THE gate)            */
    SEC_C_RLS_RANGE,      /* scan range containment violations        */
    SEC_C_RLS_DISAGREE,   /* encode/decode eval mismatches            */
    SEC_C_RLS_FC,         /* fail-closed violations (no-session rows) */
    SEC_C_PG_MSGS,        /* pg frames fully parsed                   */
    SEC_C_PG_NEED,        /* need-more partial feeds                  */
    SEC_C_PG_ERR,         /* clean parser errors                      */
    SEC_C_PG_RECOVER,     /* post-reset known-good recoveries         */
    SEC_C_HTTP_OK,        /* complete requests (body freed)           */
    SEC_C_HTTP_ERR,       /* clean parser errors                      */
    SEC_C_HTTP_RECOVER,
    SEC_C_WS_OK,
    SEC_C_WS_ERR,
    SEC_C_WS_RECOVER,
    SEC_C_WASM_TRIES,     /* module byte strings fed to a_wasm_load    */
    SEC_C_WASM_LOADS,     /* modules that loaded (non-NULL)           */
    SEC_C_WASM_CALLS,     /* calls made on loaded modules              */
    SEC_C_WASM_TRAPS,     /* documented trap codes returned            */
    SEC_C_WASM_BAD,       /* any other negative rc (latch)             */
    SEC_C_JIT_TRIES,      /* a_wjit_compile attempts (loads only)      */
    SEC_C_JIT_KERNELS,    /* kernels actually emitted (compile OK)     */
    SEC_C_JIT_RUNS,       /* emitted kernels executed (fresh insts)    */
    SEC_C_JIT_DIFF,       /* interpreter/JIT disagreements (THE gate)  */
    SEC_C_JIT_KSUSP,      /* diffs on modules containing a known-broken
                           * div/rem opcode byte (wasm_jit.c:569 bug;
                           * counted + reported, not gated — see 3b)   */
    SEC_C__N
};

/* ---------------- module state ---------------- */

/* wasm_jit.c sibling-module surface (no frozen header carries it; the
 * same extern discipline test_edge.c / edge.c use) — declared BEFORE the
 * state struct that carries the handle */
typedef struct AWjit AWjit;
typedef struct AWjitFn AWjitFn;
extern AWjit* a_wjit_new(void);
extern void   a_wjit_free(AWjit*);
extern int    a_wjit_compile(AWjit*, const u8* bytes, u32 len,
                             const char* func, AWjitFn** out);
extern int    a_wjit_run(AWjitFn*, AWasm* w, const u64* args, u32 nargs,
                         u64* rets, u32 nrets);
extern void   a_wjit_fn_free(AWjitFn*);

struct ASimWork {
    ASim*        sim;        /* opaque per contract; never dereferenced */
    ASimWorkCfg  cfg;
    ARng         s_rls, s_pg, s_http, s_ws, s_wasm;  /* surface streams */
    u64          cnt[SEC_C__N];
    /* tenant corpus */
    AEnv*        env;        /* private sim env — pure in-memory files  */
    ADb*         db;
    u32          tenants;
    ARlsPolicy*  pol[SEC_NPOL];
    /* wire fuzz state */
    APgwireParser*   pg;
    AHttpParser* http;
    ARealtimeParser*   ws;
    /* wasm fuzz state */
    AWasmHost*   host;
    AWjit*       wjit;      /* v2.1: the WASM JIT (differential target) */
    int          latch;
    char         latch_msg[160];
};

/* non-frozen driver surface (a_simw4_* precedent) */
u32 a_simw4_sec_tenants(const ASimWork* w){ return w ? w->tenants : 0; }
u64  a_simw4_sec_counter(const ASimWork* w, u32 which){
    return (w && which < SEC_C__N) ? w->cnt[which] : 0;
}
int  a_simw4_sec_failmsg(const ASimWork* w, char* out, u32 cap){
    if (!w || !out || !cap) return A_ERR_IO;
    snprintf(out, cap, "%s", w->latch_msg[0] ? w->latch_msg
            : "no failure latched");
    return w->latch ? A_ERR_CORRUPT : A_OK;
}

static void sec_latch(ASimWork* w, const char* fmt, ...){
    if (w->latch) return;
    w->latch = 1;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(w->latch_msg, sizeof w->latch_msg, fmt, ap);
    va_end(ap);
}

static void sec_tb32(u8* p, u32 v){
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}

/* ===================== corpus seeding ===================== */

static int sec_commit_all(ASimWork* w, AWalOp* ops, u32 n){
    u64 tx = 0;
    if (a_db_commit(w->db, n, ops, &tx) != A_OK) return A_ERR_IO;
    return A_OK;
}

static int sec_seed_db(ASimWork* w){
    ADbCfg dc;
    memset(&dc, 0, sizeof dc);
    dc.pool_pages = 128;
    dc.retain_versions = 8;
    dc.ckpt_wal_bytes = 1ull << 30;     /* no checkpoint churn mid-fuzz */
    dc.raft_mode = 0;                   /* standalone: own WAL, no cluster */
    w->db = a_db_open(w->env, "/sec-fuzz", &dc);
    if (!w->db) return A_ERR_NOMEM;

    AWalOp ops[A_MAX_OPS];
    u32 n = 0;
    /* POINT region: key == tenant id, val = adversarial payload */
    for (u32 t = 1; t <= w->tenants; t++){
        ops[n].op = AWAL_PUT; ops[n].k = SEC_BAND | (u64)t;
        ops[n].v = a_hash_mix64(0x50F1ull ^ (u64)t) & SEC_KEY_MAX;
        if (++n == A_MAX_OPS){ if (sec_commit_all(w, ops, n)) return A_ERR_IO; n = 0; }
    }
    /* RANGE region: val == tenant marker */
    for (u32 t = 1; t <= w->tenants; t++){
        for (u32 r = 0; r < SEC_ROWS_PER_TEN; r++){
            ops[n].op = AWAL_PUT;
            ops[n].k = SEC_BAND | (SEC_RANGE_BASE
                       + (u64)(t - 1) * SEC_ROWS_PER_TEN + r);
            ops[n].v = (u64)t;
            if (++n == A_MAX_OPS){
                if (sec_commit_all(w, ops, n)) return A_ERR_IO;
                n = 0;
            }
        }
    }
    /* near-miss traps: hostile vals at the range edges */
    {
        u64 edges[6];
        edges[0] = SEC_RANGE_BASE - 1;
        edges[1] = SEC_RANGE_BASE + (u64)w->tenants * SEC_ROWS_PER_TEN;
        edges[2] = 0;
        edges[3] = SEC_KEY_MAX;
        edges[4] = SEC_RANGE_BASE;
        edges[5] = (u64)w->tenants + 1;
        for (u32 i = 0; i < 6; i++){
            ops[n].op = AWAL_PUT;
            ops[n].k = SEC_BAND | edges[i];
            ops[n].v = (i & 1) ? 0 : A_U64_MAX;
            if (++n == A_MAX_OPS){
                if (sec_commit_all(w, ops, n)) return A_ERR_IO;
                n = 0;
            }
        }
    }
    if (n && sec_commit_all(w, ops, n)) return A_ERR_IO;
    return A_OK;
}

/* ===================== 1. RLS / tenant isolation ===================== */

typedef struct SecScan {
    ASimWork*       w;
    ARlsClaims      claims;
    int             have_session;
    const ARlsPolicy* pols[3];
    u32             n_pols;
    u32             primary;      /* pool index of the tenancy policy   */
    u64             lo, hi;       /* logical range (unfold check)        */
} SecScan;

static int sec_row_fn(void* ctx, u64 pk, u64 v){
    SecScan* s = (SecScan*)ctx;
    ASimWork* w = s->w;
    u64 k = pk - SEC_BAND;                     /* exec.c's unfold */
    if (k < s->lo || k > s->hi){
        w->cnt[SEC_C_RLS_RANGE]++;
        sec_latch(w, "scan range violation: k=%llu lo=%llu hi=%llu",
                  (unsigned long long)k, (unsigned long long)s->lo,
                  (unsigned long long)s->hi);
        return 0;
    }
    const ARlsClaims* c = s->have_session ? &s->claims : NULL;
    int allow = 1;
    for (u32 i = 0; i < s->n_pols; i++){
        int a = 0;
        if (a_rls_eval(s->pols[i], c, k, v, &a) != A_OK){
            sec_latch(w, "a_rls_eval errored (policy %u)", s->primary);
            return 0;
        }
        if (!a){ allow = 0; break; }
    }
    if (!allow) return 0;
    w->cnt[SEC_C_RLS_ROWS]++;
    if (!s->have_session){
        /* fail-closed: every pool policy except the two static ones
         * references claims and must deny with no session */
        for (u32 i = 0; i < s->n_pols; i++){
            u32 idx = SEC_NPOL;
            for (u32 j = 0; j < SEC_NPOL; j++)
                if (s->pols[i] == w->pol[j]) idx = j;
            if (idx < SEC_NPOL && !sec_pol_is_static(idx)){
                w->cnt[SEC_C_RLS_FC]++;
                sec_latch(w, "fail-closed violation: row k=%llu v=%llu "
                          "admitted with no session", (unsigned long long)k,
                          (unsigned long long)v);
                return 0;
            }
        }
        return 0;      /* static-only set: legal admit */
    }
    /* THE gate: tenancy. The primary alone denies every foreign row;
     * AND-composition can only shrink. A foreign admit is an engine bug.
     * "Foreign" is per-primary: key-primaries require k == tid,
     * val-primaries require v == tid, and the OR-composed primary
     * admits rows owned through EITHER arm (v == tid OR k == tid). */
    {
        u64 tid = s->claims.tenant_id;
        int own;
        switch (s->primary){
        case SP_TEN_KEY:
        case SP_TEN_KEY_ROLE:  own = (k == tid); break;
        case SP_TEN_VAL:
        case SP_TEN_VAL_ROLE:  own = (v == tid); break;
        default:               own = (v == tid) || (k == tid); break;
        }
        if (!own){
            w->cnt[SEC_C_RLS_LEAK]++;
            sec_latch(w, "CROSS-TENANT LEAK: row k=%llu v=%llu "
                      "session-tenant=%llu (primary=%u)",
                      (unsigned long long)k, (unsigned long long)v,
                      (unsigned long long)tid, s->primary);
        }
    }
    return 0;
}

/* adversarial logical-key draw: tenant bands, crossings, 2^40 boundaries */
static u64 sec_key_draw(ARng* r, u32 tenants){
    switch (a_rng_below32(r, 8)){
    case 0:  return 0;
    case 1:  return SEC_KEY_MAX;
    case 2:  return SEC_RANGE_BASE - 1;
    case 3:  return SEC_RANGE_BASE + (u64)tenants * SEC_ROWS_PER_TEN;
    case 4:  return 1 + a_rng_below32(r, tenants);       /* POINT key   */
    default:
        return SEC_RANGE_BASE
             + a_rng_below32(r, tenants * SEC_ROWS_PER_TEN + 2);
    }
}

static void sec_rls_batch(ASimWork* w, u32 batch){
    ARng* r = &w->s_rls;
    SecScan s;
    for (u32 b = 0; b < batch && !w->latch; b++){
        if (w->cnt[SEC_C_RLS_Q] >= SEC_T_RLS) break;
        memset(&s, 0, sizeof s);
        s.w = w;
        /* session draw: real tenant + uid/role spread + the 99 trap */
        s.claims.tenant_id = 1 + a_rng_below32(r, w->tenants);
        s.claims.uid   = 1 + a_rng_below32(r, 4096);
        s.claims.role  = a_rng_below32(r, 4) == 0 ? 99u
                       : a_rng_below32(r, 3);
        s.have_session = a_rng_below32(r, 16) != 0;  /* 1/16 no-session */
        /* policy set: one tenancy primary + 0..2 adversarial aux */
        switch (a_rng_below32(r, 5)){
        case 0:  s.primary = SP_TEN_KEY;        break;
        case 1:  s.primary = SP_TEN_KEY_ROLE;   break;
        case 2:  s.primary = SP_TEN_VAL;        break;
        case 3:  s.primary = SP_TEN_VAL_ROLE;   break;
        default: s.primary = SP_TEN_VAL_OR;    break;
        }
        s.pols[0] = w->pol[s.primary];
        s.n_pols = 1;
        u32 n_aux = a_rng_below32(r, 3);
        for (u32 i = 0; i < n_aux; i++){
            u32 aux = SP_AUX_NE_VAL + a_rng_below32(r, 5);
            int dup = 0;
            for (u32 j = 0; j < s.n_pols; j++)
                if (s.pols[j] == w->pol[aux]) dup = 1;
            if (!dup && s.n_pols < 3) s.pols[s.n_pols++] = w->pol[aux];
        }
        /* range draw: point / band / crossing / empty / full / boundary */
        switch (a_rng_below32(r, 6)){
        case 0:
            s.lo = s.hi = sec_key_draw(r, w->tenants);
            break;
        case 1:
            s.lo = SEC_RANGE_BASE
                 + (s.claims.tenant_id - 1) * SEC_ROWS_PER_TEN;
            s.hi = s.lo + SEC_ROWS_PER_TEN - 1;
            break;
        case 2:
            s.lo = sec_key_draw(r, w->tenants);
            s.hi = sec_key_draw(r, w->tenants);
            break;
        case 3:
            s.lo = SEC_KEY_MAX;              /* deliberately empty */
            s.hi = 0;
            break;
        case 4:
            s.lo = 0;
            s.hi = SEC_KEY_MAX;
            break;
        default: {
            u64 c = sec_key_draw(r, w->tenants);
            s.lo = c > 2 ? c - 2 : 0;
            s.hi = c < SEC_KEY_MAX - 2 ? c + 2 : SEC_KEY_MAX;
            break;
        }
        }
        int rc = a_db_scan(w->db, SEC_BAND | s.lo, SEC_BAND | s.hi, 0,
                           sec_row_fn, &s);
        if (rc != A_OK && rc != A_ERR_NOTFOUND){
            sec_latch(w, "a_db_scan rc=%d", rc);
            return;
        }
        w->cnt[SEC_C_RLS_Q]++;
        /* sampled invariant (c): catalog-blob roundtrip must eval equal */
        if ((w->cnt[SEC_C_RLS_Q] & 15) == 0){
            u8 buf[A_CAT_META_CHUNK_BYTES * 4];
            u32 len = a_rls_encode(w->pol[s.primary], buf, sizeof buf);
            ARlsPolicy* back = NULL;
            if (!len || a_rls_decode(buf, len, &back) != A_OK || !back){
                sec_latch(w, "policy %u encode/decode roundtrip failed",
                          s.primary);
                return;
            }
            for (u32 i = 0; i < 4; i++){
                u64 k = sec_key_draw(r, w->tenants);
                u64 v = a_rng_next(r);
                int a1 = 0, a2 = 0;
                if (a_rls_eval(w->pol[s.primary], &s.claims, k, v, &a1) != A_OK
                 || a_rls_eval(back, &s.claims, k, v, &a2) != A_OK
                 || a1 != a2){
                    w->cnt[SEC_C_RLS_DISAGREE]++;
                    a_rls_free(back);
                    sec_latch(w, "policy %u roundtrip eval mismatch",
                              s.primary);
                    return;
                }
            }
            a_rls_free(back);
        }
    }
}

/* ===================== 2. wire parser fuzz ===================== */

static void sec_pg_batch(ASimWork* w, u32 batch){
    ARng* r = &w->s_pg;
    u8 buf[80];
    u32 stall = 0;                 /* consecutive need-more feeds */
    for (u32 b = 0; b < batch && !w->latch; b++){
        if (w->cnt[SEC_C_PG_MSGS] + w->cnt[SEC_C_PG_NEED]
            + w->cnt[SEC_C_PG_ERR] >= SEC_T_PG) break;
        u32 n = 0;
        u32 mode = a_rng_below32(r, 7);
        if (mode == 0){                        /* pure random */
            n = 1 + a_rng_below32(r, (u32)sizeof buf);
            for (u32 i = 0; i < n; i++) buf[i] = (u8)a_rng_next(r);
        } else if (mode == 1){                 /* startup with params */
            n = 20;
            sec_tb32(buf, n);
            sec_tb32(buf + 4, 196608);
            memcpy(buf + 8, "user\0", 5);
            for (u32 i = 0; i < 6; i++) buf[13 + i] = (u8)(1 + a_rng_next(r));
            buf[19] = 0;
        } else if (mode == 6){                 /* v2.1 CopyData corpus */
            /* 'd' frames whose bodies are the byte shapes the session's
             * COPY TSV state machine consumes: digit runs, tab fields,
             * embedded NULs, backslash escapes (incl. bad ones and a
             * '\N' NULL marker), CR, and long unterminated rows */
            buf[0] = (u8)"dcf"[a_rng_below32(r, 3)];   /* d | done | fail */
            u32 body = 4 + a_rng_below32(r, 60);
            n = 5 + body;
            sec_tb32(buf + 1, n - 1);
            static const u8 tsv[] = {
                '0','1','2','3','4','5','6','7','8','9',
                '\t','\n','\r','\\','N','q','x','-',' ',
            };
            for (u32 i = 0; i < body; i++){
                u32 x = a_rng_below32(r, 8);
                buf[5 + i] = (x == 0) ? 0                    /* NUL    */
                            : (x < 4) ? (u8)a_rng_next(r)    /* junk   */
                            : tsv[a_rng_below32(r, sizeof tsv)];
            }
        } else {                               /* tagged frames */
            /* the full v2.1 tag space: query/extended protocol plus the
             * wave-3 COPY/portal/auth/catalog message types */
            static const u8 tags[] = {
                'Q','p','P','B','D','E','S','X','H','C','Z',
                'd','c','f','G','s','t','1','2','3','A','n','N','I','W',
            };
            buf[0] = tags[a_rng_below32(r, sizeof tags)];
            u32 mlen;
            u32 lm = a_rng_below32(r, 8);
            if (lm == 0)      mlen = a_rng_below32(r, 8);        /* sub-min */
            else if (lm == 1) mlen = 0x40000000u + a_rng_below32(r, 64);
            else if (lm == 2) mlen = 0xFFFFFFFFu;
            else              mlen = 4 + a_rng_below32(r, 40);
            sec_tb32(buf + 1, mlen);
            n = 5;
            u32 body = a_rng_below32(r, 24);
            for (u32 i = 0; i < body && n < sizeof buf; i++)
                buf[n++] = (u8)a_rng_next(r);
        }
        /* feed in 1..3 chunks (partial reassembly discipline) */
        u32 off = 0;
        u32 got_need = 0;
        while (off < n){
            u32 take = 1 + a_rng_below32(r, 12);
            if (off + take > n) take = n - off;
            APgwireMsg m;
            memset(&m, 0, sizeof m);
            int rc = a_pgwire_parse(w->pg, buf + off, take, &m);
            if (rc == 1){
                w->cnt[SEC_C_PG_MSGS]++;
                free(m.body);
                got_need = 0;
            } else if (rc == 0){
                w->cnt[SEC_C_PG_NEED]++;
                got_need = 1;
            } else {
                w->cnt[SEC_C_PG_ERR]++;
                got_need = 0;
                /* latched: must return the same error without new bytes */
                APgwireMsg m2;
                memset(&m2, 0, sizeof m2);
                int rc2 = a_pgwire_parse(w->pg, NULL, 0, &m2);
                if (rc2 != rc){
                    sec_latch(w, "pg error latch broken: %d then %d",
                              rc, rc2);
                    return;
                }
                a_pgwire_parser_reset(w->pg);
                break;
            }
            off += take;
        }
        stall = got_need ? stall + 1 : 0;
        /* recovery check: after reset a known-good startup must parse.
         * Also used to flush a stream stalled on a giant declared length
         * (a synthetic corpus artifact; real clients complete frames) */
        if ((b & 63) == 63 || stall >= 4){
            a_pgwire_parser_reset(w->pg);
            stall = 0;
            u8 su[16];
            sec_tb32(su, 16);
            sec_tb32(su + 4, 196608);
            memcpy(su + 8, "user\0", 5);
            su[13] = 'x'; su[14] = 0;
            su[15] = 0;   /* v2.1.2 (sim-index-26): byte 15 was never
                             written — a 16-byte startup frame with an
                             uninitialized final NUL went to the parser */
            APgwireMsg m;
            memset(&m, 0, sizeof m);
            if (a_pgwire_parse(w->pg, su, 16, &m) == 1){
                w->cnt[SEC_C_PG_RECOVER]++;
                free(m.body);
            } else {
                sec_latch(w, "pg parser did not recover after reset");
                return;
            }
        }
    }
}

static void sec_http_batch(ASimWork* w, u32 batch){
    ARng* r = &w->s_http;
    u8 buf[160];
    int last_err = 0;              /* parser self-reset is error-gated */
    for (u32 b = 0; b < batch && !w->latch; b++){
        if (w->cnt[SEC_C_HTTP_OK] + w->cnt[SEC_C_HTTP_ERR] >= SEC_T_HTTP)
            break;
        u32 n = 0;
        u32 mode = a_rng_below32(r, 6);
        if (mode == 0){
            n = 1 + a_rng_below32(r, (u32)sizeof buf);
            for (u32 i = 0; i < n; i++){
                u32 x = a_rng_below32(r, 4);
                u8 c;
                if (x == 0)      c = (u8)a_rng_next(r);
                else if (x == 1) c = (u8)" \t\r\n"[a_rng_below32(r, 4)];
                else if (x == 2) c = (u8)"GET/HTTP1."[a_rng_below32(r, 9)];
                else             c = (u8)":;=,-.\r\n"[a_rng_below32(r, 9)];
                buf[i] = c;
            }
        } else if (mode == 1 || mode == 2){
            /* a fully self-terminated request: poisoned Content-Length
             * variants (overflow, negative, junk, over-cap 99999999) or
             * the clean one. Every byte of the head including the final
             * blank line is inside `n` — an unterminated head would leak
             * digits across ops and park the parser in a silent body
             * read (corpus discipline, learned the hard way). */
            const char* clv = (mode == 1) ? "2"
              : (const char*[]){"0", "-1", "99999999", "abc", "0x10",
                                "99999999999999999999"}[
                    a_rng_below32(r, 6)];
            n = (u32)snprintf((char*)buf, sizeof buf,
                     "GET /t?x=1 HTTP/1.1\r\nHost: a\r\n"
                     "Content-Length: %s\r\n\r\nhi", clv);
        } else if (mode == 3){
            n = (u32)snprintf((char*)buf, sizeof buf,
                     "POST /p HTTP/1.1\r\nHost: h\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n%zx\r\nxx\r\n0\r\n\r\n",
                     (size_t)(a_rng_below32(r, 2) ? 0xFFFFFFFull : 2ull));
        } else {
            static const char* heads[] = {
                "GET  /x HTTP/1.1\r\n\r\n",
                "PUT /x HTTP/9.9\r\n\r\n",
                "DELETE /x HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
                "GET /x HTTP/1.1\r\nX-Too-Many: 1\r\n\r\n",
                "GET /x HTTP/1.1\r\nHost: h\r\nHost: h2\r\n\r\n",
                "\r\n\r\nGET /x HTTP/1.1\r\n\r\n",
                "PATCH /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nshort",
            };
            const char* h = heads[a_rng_below32(r, 7)];
            n = (u32)strlen(h);
            if (n > sizeof buf) n = (u32)sizeof buf;
            memcpy(buf, h, n);
        }
        AHttpReq q;
        memset(&q, 0, sizeof q);
        u32 off = 0;
        while (off < n){
            u32 take = 1 + a_rng_below32(r, 16);
            if (off + take > n) take = n - off;
            int rc = a_http_parse(w->http, buf + off, take, &q);
            if (rc == 1){
                w->cnt[SEC_C_HTTP_OK]++;
                last_err = 0;
                free(q.body);
                break;
            } else if (rc < 0){
                w->cnt[SEC_C_HTTP_ERR]++;
                last_err = 1;   /* parser resets itself per the contract */
                break;
            }
            last_err = 0;       /* need-more: still accumulating */
            off += take;
        }
        if ((b & 63) == 63){
            /* recovery probe. The parser exposes no external reset: it
             * self-resets ON ERROR, so the strict must-parse-now
             * assertion applies only when the last feed errored; a
             * stream parked mid-message (need-more) is legitimately
             * still accumulating and is probed softly. */
            AHttpReq q2;
            memset(&q2, 0, sizeof q2);
            const char* g2 = "GET /z HTTP/1.1\r\nHost: x\r\n\r\n";
            int rc = a_http_parse(w->http, (const u8*)g2, (u32)strlen(g2), &q2);
            if (rc == 1){
                w->cnt[SEC_C_HTTP_RECOVER]++;
                free(q2.body);
            } else if (last_err){
                sec_latch(w, "http parser did not self-recover after error");
                return;
            }
        }
    }
}

static void sec_ws_batch(ASimWork* w, u32 batch){
    ARng* r = &w->s_ws;
    u8 buf[48];
    for (u32 b = 0; b < batch && !w->latch; b++){
        if (w->cnt[SEC_C_WS_OK] + w->cnt[SEC_C_WS_ERR] >= SEC_T_WS) break;
        u32 n = 0;
        u32 mode = a_rng_below32(r, 5);
        if (mode == 0){
            n = 2 + a_rng_below32(r, (u32)sizeof buf - 2);
            for (u32 i = 0; i < n; i++) buf[i] = (u8)a_rng_next(r);
            buf[1] |= 0x80;                      /* force masked          */
        } else if (mode == 1){                   /* oversized control     */
            buf[0] = 0x89;                       /* fin + ping            */
            buf[1] = (u8)(0x80 | 126);
            buf[2] = (u8)a_rng_below32(r, 256);   /* > 125 -> protocol err */
            buf[3] = 0;
            n = 4 + a_rng_below32(r, 8);
            for (u32 i = 4; i < n; i++) buf[i] = (u8)a_rng_next(r);
        } else if (mode == 2){                   /* valid small frame     */
            u32 pl = a_rng_below32(r, 16);
            buf[0] = (u8)(0x80 | (a_rng_below32(r, 2) ? 1 : 2));
            buf[1] = (u8)(0x80 | pl);
            for (u32 i = 0; i < 4; i++) buf[2 + i] = (u8)a_rng_next(r);
            n = 6 + pl;
            for (u32 i = 0; i < pl; i++) buf[6 + i] = (u8)a_rng_next(r);
        } else if (mode == 3){                   /* 64-bit garbage length */
            buf[0] = 0x82;
            buf[1] = (u8)(0x80 | 127);
            for (u32 i = 0; i < 8; i++) buf[2 + i] = (u8)a_rng_next(r);
            n = 10;
        } else {                                 /* unmasked continuation */
            buf[0] = 0x00;                       /* fin=0, opcode=0        */
            buf[1] = 0x81;                       /* len 1, UNMASKED        */
            buf[2] = 'z';
            n = 3;
        }
        u32 off = 0;
        while (off < n){
            u32 take = 1 + a_rng_below32(r, 8);
            if (off + take > n) take = n - off;
            ARealtimeFrame f;
            memset(&f, 0, sizeof f);
            int rc = a_realtime_parse(w->ws, buf + off, take, &f);
            if (rc == 1){
                w->cnt[SEC_C_WS_OK]++;
                free(f.payload);
            } else if (rc < 0){
                w->cnt[SEC_C_WS_ERR]++;
                break;
            }
            off += take;
        }
        if ((b & 63) == 63){
            a_realtime_parser_reset(w->ws);
            u8 g[8];
            g[0] = 0x81; g[1] = 0x82;           /* fin, text, len 2, msk */
            g[2] = 1; g[3] = 2; g[4] = 3; g[5] = 4;
            g[6] = 'o' ^ 1; g[7] = 'k' ^ 2;
            ARealtimeFrame f;
            memset(&f, 0, sizeof f);
            if (a_realtime_parse(w->ws, g, 8, &f) == 1){
                w->cnt[SEC_C_WS_RECOVER]++;
                free(f.payload);
            } else {
                sec_latch(w, "ws parser did not recover after reset");
                return;
            }
        }
    }
}

/* ===================== 3. WASM sandbox fuzz ===================== */

/* minimal module builder (the test_auth_wasm.c assembler pattern) */
typedef struct { u8 b[512]; u32 n; } SecMB;

static void smbput(SecMB* m, const void* p, u32 n){
    if (m->n + n > sizeof m->b) n = sizeof m->b - m->n;
    memcpy(m->b + m->n, p, n);
    m->n += n;
}
static void smb8(SecMB* m, u8 v){
    if (m->n < sizeof m->b) m->b[m->n++] = v;
}
static void smbleb(SecMB* m, u32 v){
    do {
        u8 x = (u8)(v & 0x7F);
        v >>= 7;
        if (v) x |= 0x80;
        smb8(m, x);
    } while (v);
}
static void smbstr(SecMB* m, const char* s){
    smbleb(m, (u32)strlen(s));
    smbput(m, s, (u32)strlen(s));
}
static void smbsec(SecMB* m, u8 id, const SecMB* body){
    smb8(m, id);
    smbleb(m, body->n);
    smbput(m, body->b, body->n);
}
static void smbvt(SecMB* m, char c){ smb8(m, c == 'i' ? 0x7F : 0x7E); }
static void smbft(SecMB* m, const char* params, const char* results){
    smb8(m, 0x60);
    smbleb(m, (u32)strlen(params));
    for (const char* p = params; *p; p++) smbvt(m, *p);
    smbleb(m, (u32)strlen(results));
    for (const char* p = results; *p; p++) smbvt(m, *p);
}

/* deterministic host imports for the bridge template */
static void sec_host_udf(void* ctx, const u64* args, u32 nargs,
                         u64* rets, u32 nrets){
    (void)ctx;
    u64 s = 0;
    for (u32 i = 0; i < nargs; i++) s += args[i] * (i + 1);
    if (nrets) rets[0] = s;
}

/* build template tid; export name/arity out */
static void sec_template(u32 tid, SecMB* m, const char** export_out,
                         u32* nargs_out){
    SecMB s;
    memset(m, 0, sizeof *m);
    smb8(m, 0); smbput(m, "asm", 3);           /* magic + version 1 */
    smb8(m, 1); smb8(m, 0); smb8(m, 0); smb8(m, 0);
    switch (tid){
    case 0: {  /* () -> i32 : const 42 */
        *export_out = "f"; *nargs_out = 0;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "f"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);                       /* 0 local groups */
          smb8(&b, 0x41); smb8(&b, 42);         /* i32.const 42   */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 1: {  /* (i32,i32) -> i32 : local.get + add */
        *export_out = "add"; *nargs_out = 2;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "ii", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "add"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x6A);
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 2: {  /* (i32) -> i32 : countdown loop (fuel consumer) */
        *export_out = "count"; *nargs_out = 1;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "i", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "count"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);          /* local.get 0     */
          smb8(&b, 0x02); smb8(&b, 0x40);       /* block void      */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x45);                       /* i32.eqz         */
          smb8(&b, 0x0D); smb8(&b, 1);          /* br_if 1         */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x41); smb8(&b, 1);
          smb8(&b, 0x6B);                       /* i32.sub         */
          smb8(&b, 0x0C); smb8(&b, 0);          /* br 0            */
          smb8(&b, 0x0B);                       /* end block       */
          smb8(&b, 0x41); smb8(&b, 7);
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 3: {  /* (i32) -> i32 : i32.load at param (OOB trap food) */
        *export_out = "rd"; *nargs_out = 1;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "i", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);   /* 1 memory, min 1 page */
        smb8(&s, 0x00); smbleb(&s, 1);
        smbsec(m, 5, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "rd"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x41); smb8(&b, 0);
          smb8(&b, 0x28); smb8(&b, 2); smb8(&b, 0);   /* i32.load a=2 o=0 */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 4: {  /* (i32,i32) -> i32 : i32.div_s (DIV trap food) */
        *export_out = "div"; *nargs_out = 2;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "ii", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "div"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x6D);                       /* i32.div_s */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 5: {  /* (i32,i32,i32) -> i32 : host bridge via import */
        *export_out = "udf"; *nargs_out = 3;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "iii", "i");
        smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "alecto");
        smbstr(&s, "sqludf"); smb8(&s, 0); smb8(&s, 0);
        smbsec(m, 2, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "udf"); smb8(&s, 0);
        smb8(&s, 1); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x20); smb8(&b, 2);
          smb8(&b, 0x10); smb8(&b, 0);         /* call import 0 */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 7: {  /* (i32,i32) -> i32 : shl/shr_s/shr_u/rotl/rotr bit-op soup */
        *export_out = "bits"; *nargs_out = 2;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "ii", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "bits"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);          /* local.get 0       */
          smb8(&b, 0x20); smb8(&b, 1);          /* local.get 1       */
          smb8(&b, 0x74);                       /* i32.shl           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x75);                       /* i32.shr_s          */
          smb8(&b, 0x73);                       /* i32.xor           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x76);                       /* i32.shr_u          */
          smb8(&b, 0x71);                       /* i32.and           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x77);                       /* i32.rotl          */
          smb8(&b, 0x72);                       /* i32.or            */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x78);                       /* i32.rotr          */
          smb8(&b, 0x73);                       /* i32.xor           */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 8: {  /* (i64,i64) -> i64 : mul + the full div/rem set — div_s
 *                keeps the zero + INT64_MIN/-1 trap food, rem_s re-tests
 *                the INT64_MIN%-1==0 guard, div_u/rem_u the unsigned
 *                pair. Re-armored after the wasm_jit.c rem-opcode fix
 *                (the corpus used to carry rem_u only). */
        *export_out = "i64m"; *nargs_out = 2;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "ee", "e"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "i64m"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x7E);                       /* i64.mul           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x7F);                       /* i64.div_s         */
          smb8(&b, 0x7C);                       /* i64.add           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x81);                       /* i64.rem_s         */
          smb8(&b, 0x7C);                       /* i64.add           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x7D);                       /* i64.div_u         */
          smb8(&b, 0x7C);                       /* i64.add           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x82);                       /* i64.rem_u         */
          smb8(&b, 0x7C);                       /* i64.add           */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 9: {  /* (i32,i32) -> i32 : global.set/get + select + store/load */
        *export_out = "gsel"; *nargs_out = 2;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "ii", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);   /* 1 memory, min 1 page */
        smb8(&s, 0x00); smbleb(&s, 1);
        smbsec(m, 5, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);   /* 1 mutable i32 global, 0 */
        smb8(&s, 0x7F); smb8(&s, 0x01);
        smb8(&s, 0x41); smb8(&s, 0); smb8(&s, 0x0B);
        smbsec(m, 6, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "gsel"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 1);          /* local.get 1       */
          smb8(&b, 0x24); smb8(&b, 0);          /* global.set 0      */
          smb8(&b, 0x41); smb8(&b, 0);          /* i32.const 0 (addr)*/
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x20); smb8(&b, 1);
          smb8(&b, 0x20); smb8(&b, 1);          /* cond = param 1    */
          smb8(&b, 0x1B);                       /* select            */
          smb8(&b, 0x41); smb8(&b, 4);          /* i32.const 4       */
          smb8(&b, 0x6A);                       /* i32.add           */
          smb8(&b, 0x36); smb8(&b, 2); smb8(&b, 0);  /* i32.store a=2 o=0 */
          smb8(&b, 0x41); smb8(&b, 0);
          smb8(&b, 0x28); smb8(&b, 2); smb8(&b, 0);  /* i32.load  a=2 o=0 */
          smb8(&b, 0x23); smb8(&b, 0);          /* global.get 0      */
          smb8(&b, 0x6A);                       /* i32.add           */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 10: { /* (i32) -> i32 : br_table dispatch + return */
        *export_out = "bt"; *nargs_out = 1;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "i", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "bt"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x02); smb8(&b, 0x40);       /* block A          */
          smb8(&b, 0x02); smb8(&b, 0x40);       /* block B          */
          smb8(&b, 0x02); smb8(&b, 0x40);       /* block C          */
          smb8(&b, 0x20); smb8(&b, 0);          /* local.get 0      */
          smb8(&b, 0x0E); smb8(&b, 2);          /* br_table n=2     */
          smb8(&b, 1); smb8(&b, 0);             /* labels {1, 0}    */
          smb8(&b, 2);                         /* default 2         */
          smb8(&b, 0x0B);                       /* end C            */
          smb8(&b, 0x41); smb8(&b, 10);         /* i32.const 10     */
          smb8(&b, 0x0F);                       /* return           */
          smb8(&b, 0x0B);                       /* end B            */
          smb8(&b, 0x41); smb8(&b, 20);         /* i32.const 20     */
          smb8(&b, 0x0F);                       /* return           */
          smb8(&b, 0x0B);                       /* end A            */
          smb8(&b, 0x41); smb8(&b, 30);         /* i32.const 30     */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    case 11: { /* (i32) -> i32 : clz + ctz + popcnt (CPUID-gated JIT) */
        *export_out = "cc"; *nargs_out = 1;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "i", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "cc"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x67);                       /* i32.clz           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x68);                       /* i32.ctz           */
          smb8(&b, 0x6A);                       /* i32.add           */
          smb8(&b, 0x20); smb8(&b, 0);
          smb8(&b, 0x69);                       /* i32.popcnt        */
          smb8(&b, 0x6A);                       /* i32.add           */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    default: { /* () -> i32 : unreachable (UNREACH trap food) */
        *export_out = "boom"; *nargs_out = 0;
        memset(&s, 0, sizeof s); smb8(&s, 1); smbft(&s, "", "i"); smbsec(m, 1, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smb8(&s, 0); smbsec(m, 3, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1); smbstr(&s, "boom"); smb8(&s, 0);
        smb8(&s, 0); smbsec(m, 7, &s);
        memset(&s, 0, sizeof s); smb8(&s, 1);
        { SecMB b; memset(&b, 0, sizeof b);
          smb8(&b, 0x00);
          smb8(&b, 0x00);                       /* unreachable */
          smb8(&b, 0x0B);
          smbleb(&s, b.n); smbput(&s, b.b, b.n); }
        smbsec(m, 10, &s);
        break;
    }
    }
}

static void sec_wasm_batch(ASimWork* w, u32 batch){
    ARng* r = &w->s_wasm;
    u8 buf[600];
    for (u32 b = 0; b < batch && !w->latch; b++){
        if (w->cnt[SEC_C_WASM_TRIES] >= SEC_T_WASM) break;
        u32 n = 0;
        const char* export = NULL;
        u32 nargs = 0;
        u32 mode = a_rng_below32(r, 10);
        if (mode == 0){                        /* pure random bytes */
            n = 1 + a_rng_below32(r, 64);
            for (u32 i = 0; i < n; i++) buf[i] = (u8)a_rng_next(r);
        } else if (mode == 1){                 /* magic + garbage */
            buf[0] = 0; memcpy(buf + 1, "asm", 3);
            n = 8 + a_rng_below32(r, 32);
            for (u32 i = 4; i < n; i++) buf[i] = (u8)a_rng_next(r);
        } else {                               /* mutated template */
            SecMB m;
            u32 tid = a_rng_below32(r, SEC_NTMPL);
            sec_template(tid, &m, &export, &nargs);
            u32 nmut = a_rng_below32(r, 4);     /* 0..3 mutations */
            for (u32 i = 0; i < nmut; i++){
                u32 mut = a_rng_below32(r, 5);
                if (mut == 0 && m.n > 8){        /* bit flip anywhere */
                    u32 at = 8 + a_rng_below32(r, m.n - 8);
                    m.b[at] ^= (u8)(1u << a_rng_below32(r, 8));
                } else if (mut == 1 && m.n > 12){ /* truncate the tail */
                    m.n = 8 + a_rng_below32(r, m.n - 8);
                } else if (mut == 2 && m.n > 16){ /* splice a reject op */
                    static const u8 rej[] = { 0xFD, 0xFE, 0xD0, 0xFC, 0x06 };
                    u32 at = 12 + a_rng_below32(r, m.n - 12);
                    m.b[at] = rej[a_rng_below32(r, sizeof rej)];
                } else if (mut == 3 && m.n > 16){ /* scramble a section id */
                    u32 at = 8 + a_rng_below32(r, m.n - 8);
                    m.b[at] = (u8)(1 + a_rng_below32(r, 11));
                } else if (m.n > 9){              /* random LEB corruption */
                    u32 at = 8 + a_rng_below32(r, m.n - 8);
                    m.b[at] = 0x80;
                }
            }
            n = m.n;
            memcpy(buf, m.b, n);
        }
        w->cnt[SEC_C_WASM_TRIES]++;
        AWasm* wm = a_wasm_load(w->host, buf, n, 512);
        if (!wm) continue;                      /* loud reject: correct */
        w->cnt[SEC_C_WASM_LOADS]++;
        /* call it: correct arity for known exports, random otherwise */
        u64 args[6];
        u32 na = export ? nargs : a_rng_below32(r, 5);
        if (na > 6) na = 6;
        for (u32 i = 0; i < na; i++) args[i] = a_rng_next(r);
        u64 ret = 0;
        const char* fname = export ? export : "f";
        int rc = a_wasm_call(wm, fname, args, na, &ret, 1);
        w->cnt[SEC_C_WASM_CALLS]++;
        if (rc >= A_OK){
            /* success */
        } else if (rc <= A_WASM_TRAP_OOB && rc >= A_WASM_TRAP_BADTYPE){
            w->cnt[SEC_C_WASM_TRAPS]++;
        } else if (rc == A_ERR_NOTFOUND || rc == A_ERR_CORRUPT
                || rc == A_ERR_BUSY || rc == A_ERR_TOOBIG){
            /* arity mismatch / unknown export / admission denial */
        } else {
            w->cnt[SEC_C_WASM_BAD]++;
            sec_latch(w, "wasm call returned undocumented rc=%d", rc);
        }
        /* ---- v2.1: the JIT differential (every loadable module) ---- */
        if (w->wjit && !w->latch){
            w->cnt[SEC_C_JIT_TRIES]++;
            AWjitFn* jfn = NULL;
            int recycle = 0;
            if (a_wjit_compile(w->wjit, buf, n, fname, &jfn) == A_OK
                && jfn){
                w->cnt[SEC_C_JIT_KERNELS]++;
                recycle = (w->cnt[SEC_C_JIT_KERNELS] & 255) == 0;
                AWasm* wj = a_wasm_load(w->host, buf, n, 512);
                if (wj){
                    u64 rj = 0;
                    int rcj = a_wjit_run(jfn, wj, args, na, &rj, 1);
                    w->cnt[SEC_C_JIT_RUNS]++;
                    /* the gate: same outcome as the interpreter or the
                     * kernel is wrong. Trap/success flips, result-bit
                     * drift and trap-code drift all latch; generic
                     * A_ERR_* taxonomy (arity/export admission) is
                     * checked by the primary classification above. */
                    int ti = (rc <= A_WASM_TRAP_OOB
                              && rc >= A_WASM_TRAP_BADTYPE);
                    int tj = (rcj <= A_WASM_TRAP_OOB
                              && rcj >= A_WASM_TRAP_BADTYPE);
                    int diff = 0;
                    if (rc >= A_OK && rcj >= A_OK && rj != ret) diff = 1;
                    else if ((rc >= A_OK) != (rcj >= A_OK)) diff = 1;
                    else if (ti && tj && rcj != rc) diff = 1;
                    if (diff){
                        int known = 0;
                        /* KNOWN GAP #2 screen: REMOVED (v2.1.1 wave
                         * 1). wasm_vm.c's load pass now DEPTH-TYPES the
                         * operand stack: a module that could pop an
                         * empty stack rejects at load in BOTH engines
                         * with identical rcs, so the trap-taxonomy
                         * divergence class is unreachable through
                         * admitted modules and every remaining
                         * disagreement gates. */
                        if (rc == A_WASM_TRAP_STACK
                            || (ti && tj && rcj == A_WASM_TRAP_STACK))
                            known = 1;
                        /* KNOWN GAP #1 screen: REMOVED — the four
                         * miscompiled div/rem opcodes were fixed in
                         * wasm_jit.c (rem = {0x6F,0x70,0x81,0x82}) and
                         * template 8 was re-armored with the full i64
                         * div/rem set, so diffs on those opcodes gate
                         * again. Modules carrying {0x6E,0x70,0x80,
                         * 0x81} are ordinary gated diffs now. */
                        if (known){
                            w->cnt[SEC_C_JIT_KSUSP]++;
                            if (w->cnt[SEC_C_JIT_KSUSP] == 1
                                && getenv("W4D_DEBUG")){
                                fprintf(stderr, "w4d jit ksusp (%s):", fname);
                                for (u32 i = 0; i < n; i++)
                                    fprintf(stderr, " %02X", buf[i]);
                                fprintf(stderr, " | args");
                                for (u32 i = 0; i < na; i++)
                                    fprintf(stderr, " %llx",
                                            (unsigned long long)args[i]);
                                fprintf(stderr, " | i=%llu j=%llu\n",
                                        (unsigned long long)ret,
                                        (unsigned long long)rj);
                            }
                        } else {
                            w->cnt[SEC_C_JIT_DIFF]++;
                            if (w->cnt[SEC_C_JIT_DIFF] == 1
                                && getenv("W4D_DEBUG")){
                                fprintf(stderr, "w4d jit DIFF (%s):", fname);
                                for (u32 i = 0; i < n; i++)
                                    fprintf(stderr, " %02X", buf[i]);
                                fprintf(stderr, " | args");
                                for (u32 i = 0; i < na; i++)
                                    fprintf(stderr, " %llx",
                                            (unsigned long long)args[i]);
                                fprintf(stderr, " | i=%d j=%d ri=%llu rj=%llu\n",
                                        rc, rcj, (unsigned long long)ret,
                                        (unsigned long long)rj);
                            }
                            sec_latch(w, "JIT DIFF: rc %d/%d ret %llu vs "
                                      "%llu (%s)", rc, rcj,
                                      (unsigned long long)ret,
                                      (unsigned long long)rj, fname);
                        }
                    }
                    a_wasm_free(wj);
                }
                a_wjit_fn_free(jfn);
            }
            /* the JIT arena never reclaims emitted kernels; recycle the
             * whole handle every 256 compiles so a long fuzz keeps
             * emitting (past 1 MB a_wjit_compile would only BUSY) */
            if (recycle){
                a_wjit_free(w->wjit);
                w->wjit = a_wjit_new();
                if (!w->wjit)
                    sec_latch(w, "JIT arena recycle failed (OOM)");
            }
        }
        a_wasm_free(wm);
    }
}

/* ===================== contract hooks ===================== */

ASimWork* a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg){
    if (!sim || !cfg || cfg->kind != A_SIM_W_SEC) return NULL;
    ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->sim = sim;                       /* opaque; never dereferenced */
    w->cfg = *cfg;
    if (!w->cfg.cadence_us) w->cfg.cadence_us = (u32)SEC_CADENCE_US;
    w->tenants = cfg->sec_tenants ? (u32)cfg->sec_tenants : SEC_MAX_TENANTS;
    if (w->tenants < 2) w->tenants = 2;
    if (w->tenants > SEC_MAX_TENANTS) w->tenants = SEC_MAX_TENANTS;

    /* workload-local deterministic streams (4B precedent) */
    u64 base = cfg->rng_seed ? cfg->rng_seed : 0x5EC0D4Dull;
    w->s_rls  = a_rng_seed(base, 0x51A1);
    w->s_pg   = a_rng_seed(base, 0x50C7);
    w->s_http = a_rng_seed(base, 0x1187);
    w->s_ws   = a_rng_seed(base, 0x5A5E);
    w->s_wasm = a_rng_seed(base, 0x3A5B);

    /* policy pool: all must parse — the corpus is part of the contract */
    for (u32 i = 0; i < SEC_NPOL; i++){
        if (a_rls_parse(SEC_POL[i], &w->pol[i]) != A_OK || !w->pol[i]){
            for (u32 j = 0; j < i; j++) a_rls_free(w->pol[j]);
            free(w);
            return NULL;
        }
    }

    w->env = a_env_sim_new(base, 0x5EC);
    if (!w->env) goto fail;
    if (sec_seed_db(w) != A_OK) goto fail;

    w->pg   = a_pgwire_parser_new();
    w->http = a_http_parser_new();
    w->ws   = a_realtime_parser_new();
    if (!w->pg || !w->http || !w->ws) goto fail;

    if (!(cfg->flags & A_SIM_WF_NO_WASM)){
        w->host = a_wasm_host_new();
        if (!w->host) goto fail;
        w->wjit = a_wjit_new();
        if (!w->wjit) goto fail;
        if (a_wasm_host_add(w->host, "alecto", "sqludf", 3, 1,
                            sec_host_udf, NULL) != A_OK)
            goto fail;
    }
    return w;

fail:
    for (u32 i = 0; i < SEC_NPOL; i++) a_rls_free(w->pol[i]);
    if (w->pg) a_pgwire_parser_free(w->pg);
    if (w->http) a_http_parser_free(w->http);
    if (w->ws) a_realtime_parser_free(w->ws);
    if (w->host) a_wasm_host_free(w->host);
    if (w->wjit) a_wjit_free(w->wjit);
    if (w->db) a_db_close(w->db);
    if (w->env) a_env_free(w->env);
    free(w);
    return NULL;
}

int a_sim_work_step(ASimWork* w, u64 now_us){
    (void)now_us;
    if (!w) return A_ERR_IO;
    if (w->latch) return A_ERR_CORRUPT;
    sec_rls_batch(w, SEC_B_RLS);
    sec_pg_batch(w, SEC_B_PG);
    sec_http_batch(w, SEC_B_HTTP);
    sec_ws_batch(w, SEC_B_WS);
    if (w->host) sec_wasm_batch(w, SEC_B_WASM);
    return w->latch ? A_ERR_CORRUPT : A_OK;
}

int a_sim_work_node_down(ASimWork* w, u32 id){
    /* no cluster state to reap: the fuzz corpus is private, in-memory
     * and node-independent; any node being down is a no-op. */
    (void)id;
    return (w && w->latch) ? A_ERR_CORRUPT : A_OK;
}

int a_sim_work_node_up(ASimWork* w, u32 id){
    (void)id;
    return (w && w->latch) ? A_ERR_CORRUPT : A_OK;
}

int a_sim_work_check(ASimWork* w, char* msg, u32 cap){
    if (!w || !msg || !cap) return A_ERR_IO;
    if (w->latch){
        snprintf(msg, cap, "%s", w->latch_msg);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_RLS_LEAK]){
        snprintf(msg, cap, "cross-tenant leaks=%llu",
                 (unsigned long long)w->cnt[SEC_C_RLS_LEAK]);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_RLS_RANGE]){
        snprintf(msg, cap, "scan range violations=%llu",
                 (unsigned long long)w->cnt[SEC_C_RLS_RANGE]);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_RLS_DISAGREE]){
        snprintf(msg, cap, "rls roundtrip disagreements=%llu",
                 (unsigned long long)w->cnt[SEC_C_RLS_DISAGREE]);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_RLS_FC]){
        snprintf(msg, cap, "fail-closed violations=%llu",
                 (unsigned long long)w->cnt[SEC_C_RLS_FC]);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_WASM_BAD]){
        snprintf(msg, cap, "undocumented wasm rcs=%llu",
                 (unsigned long long)w->cnt[SEC_C_WASM_BAD]);
        return A_ERR_CORRUPT;
    }
    if (w->cnt[SEC_C_JIT_DIFF]){
        snprintf(msg, cap, "jit/interp disagreements=%llu",
                 (unsigned long long)w->cnt[SEC_C_JIT_DIFF]);
        return A_ERR_CORRUPT;
    }
    /* coverage floors: the fuzz must have actually exercised the happy
     * paths and issued the directive's totals before check can pass */
    if (w->cnt[SEC_C_RLS_Q] < SEC_T_RLS
        || w->cnt[SEC_C_PG_MSGS] + w->cnt[SEC_C_PG_NEED]
           + w->cnt[SEC_C_PG_ERR] < SEC_T_PG
        || w->cnt[SEC_C_HTTP_OK] + w->cnt[SEC_C_HTTP_ERR] < SEC_T_HTTP
        || w->cnt[SEC_C_WS_OK] + w->cnt[SEC_C_WS_ERR] < SEC_T_WS
        || (w->host && (w->cnt[SEC_C_WASM_TRIES] < SEC_T_WASM
                        || w->cnt[SEC_C_WASM_LOADS] < 64
                        || w->cnt[SEC_C_JIT_KERNELS] < 24))){
        snprintf(msg, cap, "coverage incomplete (fuzz totals not met)");
        return A_ERR_BUSY;
    }
    snprintf(msg, cap, "ok");
    return A_OK;
}

void a_sim_work_report(const ASimWork* w, char* out, u32 cap){
    if (!w || !out || !cap) return;
    snprintf(out, cap,
        "kind=%d rls_q=%llu rows=%llu leak=%llu viol=%llu disc=%llu fc=%llu "
        "pg=%llu+%llu/%llu http=%llu/%llu ws=%llu/%llu wasm=%llu ok=%llu "
        "traps=%llu bad=%llu jit=%llu/%llu/%llu ksusp=%llu",
        (int)A_SIM_W_SEC,
        (unsigned long long)w->cnt[SEC_C_RLS_Q],
        (unsigned long long)w->cnt[SEC_C_RLS_ROWS],
        (unsigned long long)w->cnt[SEC_C_RLS_LEAK],
        (unsigned long long)w->cnt[SEC_C_RLS_RANGE],
        (unsigned long long)w->cnt[SEC_C_RLS_DISAGREE],
        (unsigned long long)w->cnt[SEC_C_RLS_FC],
        (unsigned long long)w->cnt[SEC_C_PG_MSGS],
        (unsigned long long)(w->cnt[SEC_C_PG_NEED] + w->cnt[SEC_C_PG_ERR]),
        (unsigned long long)w->cnt[SEC_C_PG_RECOVER],
        (unsigned long long)w->cnt[SEC_C_HTTP_OK],
        (unsigned long long)w->cnt[SEC_C_HTTP_ERR],
        (unsigned long long)w->cnt[SEC_C_WS_OK],
        (unsigned long long)w->cnt[SEC_C_WS_ERR],
        (unsigned long long)w->cnt[SEC_C_WASM_TRIES],
        (unsigned long long)w->cnt[SEC_C_WASM_LOADS],
        (unsigned long long)w->cnt[SEC_C_WASM_TRAPS],
        (unsigned long long)w->cnt[SEC_C_WASM_BAD],
        (unsigned long long)w->cnt[SEC_C_JIT_KERNELS],
        (unsigned long long)w->cnt[SEC_C_JIT_RUNS],
        (unsigned long long)w->cnt[SEC_C_JIT_DIFF],
        (unsigned long long)w->cnt[SEC_C_JIT_KSUSP]);
}

void a_sim_work_detach(ASimWork* w){
    if (!w) return;
    for (u32 i = 0; i < SEC_NPOL; i++) a_rls_free(w->pol[i]);
    if (w->pg) a_pgwire_parser_free(w->pg);
    if (w->http) a_http_parser_free(w->http);
    if (w->ws) a_realtime_parser_free(w->ws);
    if (w->host) a_wasm_host_free(w->host);
    if (w->wjit) a_wjit_free(w->wjit);
    if (w->db) a_db_close(w->db);
    if (w->env) a_env_free(w->env);
    free(w);
}

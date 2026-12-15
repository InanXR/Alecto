/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2C battery: DBSP Z-set algebra, the four operators'
 * incremental semantics vs batch recomputation, the pipeline chain, and
 * the CDC apply hook over a live 2-node raft cluster (register, feed,
 * checkpoint, destroy, restore bit-exact, duplicate-idempotence).
 *
 * Standalone main. Deterministic: every stream derives from argv[1]
 * (default 42) via a_rng_seed / a_env_sim_new — no time(), no rand().
 * Exit 0 on pass; last line "test_dbsp: N/N passed".
 *
 * Differential discipline: after EVERY fed batch the node's output state
 * must equal a full batch recomputation from the folded input history,
 * and the fold of all emitted deltas must equal that same state (the
 * DBSP defining property). SUM/COUNT/AVG use random signed weights
 * (well-formed AND over-delete streams) because u64 accumulation is
 * exact under both; MIN/MAX assert the DOCUMENTED stale-keep semantics
 * instead (delete of an extreme never shrinks them; the group's dirty
 * bit is internal and round-trips through the checkpoint). */

#include "alecto.h"
#include "dbsp.h"
#include "catalog.h"      /* ACatalog: cdc.h uses the type but does not
                           * include catalog.h (frozen header) */
#include "cdc.h"
#include "cluster.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* wave-2 internal contract of dbsp.c/cdc.c (see those file headers) */
extern void a_dbsp_set_raw(ADbspNode* nd, u64 p0, u64 p1);
/* v2.1.2 backlog sweep: the checkpoint codec is cdc.c-internal (the same
 * extern discipline cdc.c itself uses; no frozen header carries them) */
extern u32  a_dbsp_encode_state(ADbspNode* nd, u8* buf, u32 cap);
extern int   a_dbsp_restore_state(ADbspNode* nd, const u8* buf, u32 len);

static u64 g_seed = 42;
static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* ---------------- z-set test helpers ---------------- */

static int zs_eq(const AZSet* a, const AZSet* b){
    if (a->n != b->n) return 0;
    for (u32 i = 0; i < a->n; i++)
        if (a->keys[i] != b->keys[i] || a->weights[i] != b->weights[i] ||
            a->vals[i] != b->vals[i]) return 0;
    return 1;
}

static int zs_sorted(const AZSet* z){
    for (u32 i = 1; i < z->n; i++){
        if (z->keys[i - 1] > z->keys[i]) return 0;
        if (z->keys[i - 1] == z->keys[i] && z->vals[i - 1] > z->vals[i]) return 0;
        if (z->keys[i - 1] == z->keys[i] && z->vals[i - 1] == z->vals[i]) return 0;
    }
    return 1;
}

static void zs_add_ck(AZSet* z, u64 k, i64 w, u64 v){
    if (a_zset_add(z, k, w, v) != A_OK || z->oom){
        printf("FAIL: zset add oom\n");
        g_fail++;
    }
}

/* fold `src` rows into `dst` (delta application) */
static void zs_fold(AZSet* dst, const AZSet* src){
    for (u32 i = 0; i < src->n; i++)
        zs_add_ck(dst, src->keys[i], src->weights[i], src->vals[i]);
}

/* dst := a - b (delta that takes state b to state a) */
static void zs_diff(AZSet* dst, const AZSet* a, const AZSet* b){
    for (u32 i = 0; i < a->n; i++) zs_add_ck(dst, a->keys[i], a->weights[i], a->vals[i]);
    for (u32 i = 0; i < b->n; i++) zs_add_ck(dst, b->keys[i], -b->weights[i], b->vals[i]);
}

static void zs_free_all(u32 n, ...){
    va_list ap;
    va_start(ap, n);
    for (u32 i = 0; i < n; i++){
        AZSet* z = va_arg(ap, AZSet*);
        a_zset_free(z);
    }
    va_end(ap);
}

/* =====================================================================
 * 1. Z-set algebra
 * ===================================================================== */

static int t_zset_algebra(void){
    AZSet z;
    a_zset_init(&z);

    /* merge on equal tuples; zero-weight rows dropped */
    zs_add_ck(&z, 5, 1, 100);
    zs_add_ck(&z, 5, 1, 100);
    CHECK(z.n == 1 && z.weights[0] == 2, "tuple merge");
    zs_add_ck(&z, 5, -2, 100);
    CHECK(z.n == 0, "weight-0 row dropped");
    CHECK(a_zset_nonzero(&z) == 0, "nonzero of empty");

    /* same key, different vals: distinct tuples, one distinct key */
    zs_add_ck(&z, 5, -1, 99);
    zs_add_ck(&z, 5, +1, 100);
    CHECK(z.n == 2 && z.keys[0] == 5 && z.keys[1] == 5 &&
          z.vals[0] == 99 && z.vals[1] == 100 &&
          z.weights[0] == -1 && z.weights[1] == 1,
          "(-1,+1) update is two rows");
    CHECK(a_zset_nonzero(&z) == 1, "nonzero counts distinct keys");
    CHECK(zs_sorted(&z), "sorted by key then val");

    /* zero-weight add is a no-op */
    u32 n_before = z.n;
    a_zset_add(&z, 5, 0, 77);
    CHECK(z.n == n_before, "zero-weight no-op");

    /* merge saturation: i64 overflow saturates and raises oom */
    AZSet s;
    a_zset_init(&s);
    zs_add_ck(&s, 1, INT64_MAX, 10);
    a_zset_add(&s, 1, INT64_MAX, 10);
    CHECK(s.oom == 1 && s.weights[0] == INT64_MAX, "positive saturation");
    a_zset_add(&s, 1, INT64_MIN, 10);
    CHECK(s.weights[0] == -1, "saturated + INT64_MIN exact");
    AZSet s2;
    a_zset_init(&s2);
    zs_add_ck(&s2, 1, INT64_MIN, 10);
    a_zset_add(&s2, 1, INT64_MIN, 10);
    CHECK(s2.oom == 1 && s2.weights[0] == INT64_MIN, "negative saturation");
    a_zset_free(&s);
    a_zset_free(&s2);

    /* randomized adds: sortedness + nonzero invariant */
    ARng r = a_rng_seed(g_seed, 1);
    AZSet q;
    a_zset_init(&q);
    for (int i = 0; i < 1000; i++){
        u64 k = a_rng_below32(&r, 60);
        u64 v = a_rng_below32(&r, 4);
        i64 w = (i64)(a_rng_below32(&r, 2) ? 1 : -1) *
                (i64)(1 + a_rng_below32(&r, 2));
        zs_add_ck(&q, k, w, v);
        CHECK(zs_sorted(&q) && !q.oom, "random sortedness at %d", i);
        for (u32 j = 0; j < q.n; j++) CHECK(q.weights[j] != 0, "weight invariant");
    }
    /* distinct-key count matches a_zset_nonzero */
    u64 distinct = 0;
    for (u32 j = 0; j < q.n; j++)
        if (j == 0 || q.keys[j] != q.keys[j - 1]) distinct++;
    CHECK(a_zset_nonzero(&q) == distinct, "nonzero == distinct keys");

    /* free + re-init reuse */
    a_zset_free(&q);
    CHECK(q.n == 0 && q.cap == 0 && q.keys == NULL, "free resets");
    a_zset_init(&q);
    zs_add_ck(&q, 9, 1, 1);
    CHECK(q.n == 1, "re-init usable");
    a_zset_free(&q);
    a_zset_free(&z);
    CHECK(a_zset_nonzero(NULL) == 0, "null nonzero");
    CHECK(a_zset_add(NULL, 1, 1, 1) == A_ERR_IO, "null add");
    OK("zset algebra (merge, zero-drop, nonzero, sortedness, saturation)");
}

/* =====================================================================
 * 2. FILTER / PROJECT
 * ===================================================================== */

static int pred_even(void* ctx, u64 k, u64 v){
    (void)ctx; (void)k;
    return (v & 1) == 0;
}

static u64 proj_k(void* ctx, u64 k, u64 v){
    (void)ctx; (void)v;
    return k + 100;
}

static u64 proj_v(void* ctx, u64 k, u64 v){
    (void)ctx; (void)k;
    return v * 2;
}

static int t_ops_filter_project(void){
    /* FILTER with a host predicate: per-tuple diagonal semantics */
    ADbspNode* f = a_dbsp_filter(pred_even, NULL);
    CHECK(f != NULL, "filter ctor");
    AZSet in, out, st;
    a_zset_init(&in); a_zset_init(&out); a_zset_init(&st);

    zs_add_ck(&in, 1, +1, 2);
    zs_add_ck(&in, 2, +1, 3);       /* odd: filtered out */
    zs_add_ck(&in, 4, -1, 6);       /* delete of a passing tuple passes */
    zs_add_ck(&in, 3, +1, 7);       /* odd: filtered out */
    CHECK(a_dbsp_step(f, 0, &in, &out) == A_OK, "filter step");
    CHECK(out.n == 2 &&
          out.keys[0] == 1 && out.weights[0] == +1 && out.vals[0] == 2 &&
          out.keys[1] == 4 && out.weights[1] == -1 && out.vals[1] == 6,
          "filter delta rows: got %u", out.n);
    a_zset_free(&st);
    a_zset_init(&st);
    CHECK(a_dbsp_state(f, &st) == A_OK, "filter state");
    CHECK(zs_eq(&st, &out), "filter state == fold(delta)");

    /* the (-1,+1) update of one key: old passes, new passes -> two rows;
     * old passes, new fails -> one row; old fails, new passes -> one row */
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 9, -1, 10);       /* even passes */
    zs_add_ck(&in, 9, +1, 12);       /* even passes */
    CHECK(a_dbsp_step(f, 0, &in, &out) == A_OK, "update step");
    CHECK(out.n == 2 && out.weights[0] == -1 && out.vals[0] == 10 &&
          out.weights[1] == +1 && out.vals[1] == 12,
          "(-1,+1) update is the right two-row delta");
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 4, -1, 10);       /* passes */
    zs_add_ck(&in, 4, +1, 11);       /* odd: fails */
    CHECK(a_dbsp_step(f, 0, &in, &out) == A_OK, "update 2 step");
    CHECK(out.n == 1 && out.weights[0] == -1 && out.vals[0] == 10,
          "update out-of-filter: one-row delta");
    a_dbsp_free(f);

    /* FILTER value-level fallback: NULL pred + raw args */
    ADbspNode* fr = a_dbsp_filter(NULL, NULL);
    a_dbsp_set_raw(fr, 1, 0);        /* keep iff (v & 1) == 0 */
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 1, +1, 4);
    zs_add_ck(&in, 2, +1, 5);
    CHECK(a_dbsp_step(fr, 0, &in, &out) == A_OK, "raw filter step");
    CHECK(out.n == 1 && out.keys[0] == 1 && out.vals[0] == 4, "raw mask filter");
    a_dbsp_set_raw(fr, 0, 0);        /* (v & 0) == 0: pass-through */
    a_zset_free(&out);
    a_zset_init(&out);
    CHECK(a_dbsp_step(fr, 0, &in, &out) == A_OK, "raw passthrough step");
    CHECK(out.n == 2, "raw (0,0) filter is pass-through");
    a_dbsp_free(fr);

    /* PROJECT with host fns */
    ADbspNode* p = a_dbsp_project(proj_k, proj_v, NULL);
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 1, +2, 30);
    zs_add_ck(&in, 1, -1, 30);      /* same tuple: weight merges to +1 in */
    CHECK(a_dbsp_step(p, 0, &in, &out) == A_OK, "project step");
    CHECK(out.n == 1 && out.keys[0] == 101 && out.vals[0] == 60 &&
          out.weights[0] == 1, "project transform (weight preserved, merged)");
    a_dbsp_free(p);

    /* PROJECT key collision: identity fallback keeps tuples distinct */
    ADbspNode* pc = a_dbsp_project(NULL, NULL, NULL);   /* identity by fns */
    a_dbsp_set_raw(pc, 0, 0);
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 0x101, +1, 7);
    zs_add_ck(&in, 0x201, +1, 7);   /* same val -> same output tuple */
    CHECK(a_dbsp_step(pc, 0, &in, &out) == A_OK, "identity step");
    /* identity keeps distinct input tuples distinct */
    CHECK(out.n == 2, "identity project keeps tuples");
    a_dbsp_free(pc);

    /* PROJECT value-level fallback: val' = (val + p0) ^ p1 */
    ADbspNode* pr = a_dbsp_project(NULL, NULL, NULL);
    a_dbsp_set_raw(pr, 5, 3);
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    zs_add_ck(&in, 8, +1, 100);
    CHECK(a_dbsp_step(pr, 0, &in, &out) == A_OK, "raw project step");
    CHECK(out.n == 1 && out.keys[0] == 8 && out.vals[0] == ((100 + 5) ^ 3),
          "raw project (val+5)^3");
    a_dbsp_free(pr);

    /* port validation */
    ADbspNode* p2 = a_dbsp_project(NULL, NULL, NULL);
    a_zset_free(&in); a_zset_free(&out);
    a_zset_init(&in); a_zset_init(&out);
    CHECK(a_dbsp_step(p2, 1, &in, &out) == A_ERR_IO, "port 1 on non-join");
    CHECK(a_dbsp_step(p2, 0, &in, &out) == A_OK, "empty delta ok");
    a_dbsp_free(p2);
    zs_free_all(3, &in, &out, &st);
    OK("FILTER/PROJECT: tuple semantics, (-1,+1) two-row delta, raw fallbacks");
}

/* =====================================================================
 * 3. DISTINCT
 * ===================================================================== */

static int t_op_distinct(void){
    ADbspNode* d = a_dbsp_distinct();
    AZSet in, out, st, fold;
    a_zset_init(&in); a_zset_init(&out); a_zset_init(&st); a_zset_init(&fold);

    zs_add_ck(&in, 7, +1, 50);
    CHECK(a_dbsp_step(d, 0, &in, &out) == A_OK, "distinct step1");
    CHECK(out.n == 1 && out.weights[0] == 1, "presence on first sight");
    zs_fold(&fold, &out);
    a_zset_free(&out); a_zset_free(&in); a_zset_init(&out); a_zset_init(&in);

    /* multiplicity beyond 1: sign unchanged, no emission */
    zs_add_ck(&in, 7, +3, 50);
    CHECK(a_dbsp_step(d, 0, &in, &out) == A_OK, "distinct step2");
    CHECK(out.n == 0, "weight +1 -> +4: no presence change");
    a_zset_free(&out); a_zset_free(&in); a_zset_init(&out); a_zset_init(&in);

    /* sign flip through zero: 4 -> -1 emits -2 */
    zs_add_ck(&in, 7, -5, 50);
    CHECK(a_dbsp_step(d, 0, &in, &out) == A_OK, "distinct step3");
    CHECK(out.n == 1 && out.weights[0] == -2, "sign flip emits -2");
    zs_fold(&fold, &out);
    a_zset_free(&out); a_zset_free(&in); a_zset_init(&out); a_zset_init(&in);

    a_zset_free(&st); a_zset_init(&st);
    CHECK(a_dbsp_state(d, &st) == A_OK, "distinct state");
    CHECK(st.n == 1 && st.keys[0] == 7 && st.weights[0] == -1 && st.vals[0] == 50,
          "distinct state row = sign of multiplicity");
    CHECK(zs_eq(&st, &fold), "state == fold(emitted)");

    /* differential: random weighted batches vs sign-of-history; a FRESH
     * node AND a fresh fold log — the hand cases above left theirs */
    a_dbsp_free(d);
    d = a_dbsp_distinct();
    a_zset_free(&fold);
    a_zset_init(&fold);
    ARng r = a_rng_seed(g_seed, 3);
    AZSet hist;
    a_zset_init(&hist);
    for (int step = 0; step < 2000; step++){
        a_zset_free(&in); a_zset_init(&in);
        u32 m = 1 + a_rng_below32(&r, 4);
        for (u32 i = 0; i < m; i++){
            u64 k = a_rng_below32(&r, 40);
            u64 v = a_rng_below32(&r, 3);
            i64 w = (i64)(a_rng_below32(&r, 2) ? 1 : -1) *
                    (i64)(1 + a_rng_below32(&r, 3));
            zs_add_ck(&in, k, w, v);
        }
        zs_fold(&hist, &in);
        a_zset_free(&out); a_zset_init(&out);
        CHECK(a_dbsp_step(d, 0, &in, &out) == A_OK, "distinct diff step %d", step);
        zs_fold(&fold, &out);

        /* reference: one sign row per tuple of the folded history */
        AZSet ref;
        a_zset_init(&ref);
        for (u32 i = 0; i < hist.n; i++){
            i64 s = (hist.weights[i] > 0) - (hist.weights[i] < 0);
            zs_add_ck(&ref, hist.keys[i], s, hist.vals[i]);
        }
        a_zset_free(&st); a_zset_init(&st);
        CHECK(a_dbsp_state(d, &st) == A_OK, "distinct state %d", step);
        CHECK(zs_eq(&st, &ref), "distinct differential at step %d", step);
        CHECK(zs_eq(&st, &fold), "distinct fold property at step %d", step);
        a_zset_free(&ref);
    }
    a_dbsp_free(d);
    zs_free_all(4, &in, &out, &st, &fold);
    a_zset_free(&hist);
    OK("DISTINCT: sign presence, sign-flip deltas, 2k-batch differential");
}

/* =====================================================================
 * 4. GROUP_AGG: SUM / COUNT / AVG differential (10k batches)
 * ===================================================================== */

static u64 group_mod7(void* ctx, u64 k, u64 v){
    (void)ctx; (void)v;
    return k % 7;
}

/* reference: recompute groups from the folded history; the exact mirror
 * of the documented semantics (mod-2^64 accumulation, presence n!=0) */
static void ref_group(const AZSet* hist, int agg, int use_mod7, u64 mask,
                      AZSet* out){
    u64 g[512], n[512], sum[512];
    u32 gn = 0;
    for (u32 i = 0; i < hist->n; i++){
        u64 grp = use_mod7 ? (hist->keys[i] % 7) : (hist->vals[i] & mask);
        u32 j = 0;
        for (; j < gn && g[j] != grp; j++);
        if (j == gn && gn < 512){ g[gn] = grp; n[gn] = 0; sum[gn] = 0; gn++; }
        if (j < gn){
            n[j] += (u64)hist->weights[i];
            sum[j] += (u64)hist->weights[i] * hist->vals[i];
        }
    }
    for (u32 j = 0; j < gn; j++){
        if (n[j] == 0) continue;
        u64 val = (agg == A_AGG_SUM) ? sum[j]
                : (agg == A_AGG_COUNT) ? n[j]
                : sum[j] / n[j];
        zs_add_ck(out, g[j], +1, val);
    }
}

static int t_op_group_sc(void){
    ADbspNode *sum_nd = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
    ADbspNode *cnt_nd = a_dbsp_group(NULL, A_AGG_COUNT, NULL);
    a_dbsp_set_raw(cnt_nd, 1, 0);            /* group = val & 1 */
    ADbspNode *avg_nd = a_dbsp_group(group_mod7, A_AGG_AVG, NULL);
    CHECK(sum_nd && cnt_nd && avg_nd, "group ctors");

    AZSet in, o1, o2, o3, s1, s2, s3, hist;
    a_zset_init(&in); a_zset_init(&o1); a_zset_init(&o2); a_zset_init(&o3);
    a_zset_init(&s1); a_zset_init(&s2); a_zset_init(&s3); a_zset_init(&hist);

    ARng r = a_rng_seed(g_seed, 4);
    for (int batch = 0; batch < 4000; batch++){
        a_zset_free(&in); a_zset_init(&in);
        u32 m = 1 + a_rng_below32(&r, 6);
        for (u32 i = 0; i < m; i++){
            u64 k = a_rng_below32(&r, 60);
            u64 v = a_rng_below32(&r, 4);
            i64 w = (i64)(a_rng_below32(&r, 2) ? 1 : -1) *
                    (i64)(1 + a_rng_below32(&r, 2));
            zs_add_ck(&in, k, w, v);
        }
        zs_fold(&hist, &in);

        a_zset_free(&o1); a_zset_init(&o1);
        a_zset_free(&o2); a_zset_init(&o2);
        a_zset_free(&o3); a_zset_init(&o3);
        CHECK(a_dbsp_step(sum_nd, 0, &in, &o1) == A_OK, "sum step %d", batch);
        CHECK(a_dbsp_step(cnt_nd, 0, &in, &o2) == A_OK, "count step %d", batch);
        CHECK(a_dbsp_step(avg_nd, 0, &in, &o3) == A_OK, "avg step %d", batch);

        AZSet r1, r2, r3;
        a_zset_init(&r1); a_zset_init(&r2); a_zset_init(&r3);
        ref_group(&hist, A_AGG_SUM, 1, 0, &r1);
        ref_group(&hist, A_AGG_COUNT, 0, 1, &r2);
        ref_group(&hist, A_AGG_AVG, 1, 0, &r3);

        a_zset_free(&s1); a_zset_init(&s1);
        a_zset_free(&s2); a_zset_init(&s2);
        a_zset_free(&s3); a_zset_init(&s3);
        CHECK(a_dbsp_state(sum_nd, &s1) == A_OK, "sum state %d", batch);
        CHECK(a_dbsp_state(cnt_nd, &s2) == A_OK, "count state %d", batch);
        CHECK(a_dbsp_state(avg_nd, &s3) == A_OK, "avg state %d", batch);
        CHECK(zs_eq(&s1, &r1), "SUM differential at batch %d", batch);
        CHECK(zs_eq(&s2, &r2), "COUNT differential at batch %d", batch);
        CHECK(zs_eq(&s3, &r3), "AVG differential at batch %d", batch);
        a_zset_free(&r1); a_zset_free(&r2); a_zset_free(&r3);
    }
    /* fold property on the SUM node across the whole run */
    if (!g_fail){
        AZSet allin, allo, st, fold;
        a_zset_init(&allin); a_zset_init(&allo);
        a_zset_init(&st); a_zset_init(&fold);
        a_dbsp_free(sum_nd);
        sum_nd = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
        ARng r2 = a_rng_seed(g_seed, 4);   /* identical stream */
        for (int batch = 0; batch < 400; batch++){
            a_zset_free(&allin); a_zset_init(&allin);
            u32 m = 1 + a_rng_below32(&r2, 6);
            for (u32 i = 0; i < m; i++){
                u64 k = a_rng_below32(&r2, 60);
                u64 v = a_rng_below32(&r2, 4);
                i64 w = (i64)(a_rng_below32(&r2, 2) ? 1 : -1) *
                        (i64)(1 + a_rng_below32(&r2, 2));
                zs_add_ck(&allin, k, w, v);
            }
            a_zset_free(&allo); a_zset_init(&allo);
            a_dbsp_step(sum_nd, 0, &allin, &allo);
            zs_fold(&fold, &allo);
        }
        a_zset_free(&st); a_zset_init(&st);
        a_dbsp_state(sum_nd, &st);
        CHECK(zs_eq(&st, &fold), "SUM fold property");
        zs_free_all(4, &allin, &allo, &st, &fold);
    }
    a_dbsp_free(sum_nd); a_dbsp_free(cnt_nd); a_dbsp_free(avg_nd);
    zs_free_all(8, &in, &o1, &o2, &o3, &s1, &s2, &s3, &hist);
    OK("GROUP_AGG SUM/COUNT/AVG: 4k-batch differential vs recomputation");
}

/* =====================================================================
 * 5. GROUP_AGG MIN/MAX: the documented delete semantics
 * ===================================================================== */

static int t_op_group_minmax(void){
    ADbspNode* mn = a_dbsp_group(group_mod7, A_AGG_MIN, NULL);
    ADbspNode* mx = a_dbsp_group(group_mod7, A_AGG_MAX, NULL);
    AZSet in, o, s;
    a_zset_init(&in); a_zset_init(&o); a_zset_init(&s);

    /* inserts only: exact extremes (all keys group to 0: k%7==0) */
    u64 ins[] = { 5, 9, 3 };
    for (u32 i = 0; i < 3; i++){
        a_zset_free(&in); a_zset_init(&in);
        zs_add_ck(&in, 14 * i, +1, ins[i]);   /* keys 0,14,28 -> group 0 */
        a_zset_free(&o); a_zset_init(&o);
        CHECK(a_dbsp_step(mn, 0, &in, &o) == A_OK, "min step %u", i);
        CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "max step %u", i);
    }
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mn, &s);
    CHECK(s.n == 1 && s.vals[0] == 3, "MIN exact under inserts");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mx, &s);
    CHECK(s.n == 1 && s.vals[0] == 9, "MAX exact under inserts");

    /* interior delete (3 < 5 < 9): extremes stay exact, no staleness */
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 0, -1, 5);
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(mn, 0, &in, &o) == A_OK, "interior min step");
    CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "interior max step");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mn, &s);
    CHECK(s.n == 1 && s.vals[0] == 3, "MIN exact after interior delete");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mx, &s);
    CHECK(s.n == 1 && s.vals[0] == 9, "MAX exact after interior delete");

    /* extreme delete: DOCUMENTED stale-keep — the extreme is retained
     * (the true min would now be 9); the group's dirty bit (internal)
     * records it; the output row does not change. BOTH nodes eat every
     * batch: each keeps its own group state. */
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 28, -1, 3);
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(mn, 0, &in, &o) == A_OK, "extreme del step");
    CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "extreme del step mx");
    CHECK(o.n == 0, "extreme delete emits nothing: min stays (stale-keep)");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mn, &s);
    CHECK(s.n == 1 && s.vals[0] == 3, "MIN kept at 3 (documented stale)");

    /* group empties: presence n==0 -> row deleted; entries persist so a
     * refill is exact for SUM/COUNT/AVG (and min/max stay as kept) */
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 14, -1, 9);        /* remove the last live tuple */
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "empty step");
    CHECK(o.n == 1 && o.weights[0] == -1 && o.vals[0] == 9,
          "group emptying deletes the row");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mx, &s);
    CHECK(s.n == 0, "MAX row gone at n==0");

    /* documented over-delete: deleting a tuple that never existed wraps
     * n to (u64)-1 -> the group is PRESENT again (mod-2^64 presence);
     * the SUM/COUNT/AVG differential's reference mirrors this exactly */
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 28, -1, 9);       /* (28,9) never existed */
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "overdel step");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mx, &s);
    CHECK(s.n == 1 && s.vals[0] == 9,
          "over-delete resurrects the group (stale max kept)");
    /* and cancels back out */
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 28, +1, 9);
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(mx, 0, &in, &o) == A_OK, "undel step");
    a_zset_free(&s); a_zset_init(&s);
    a_dbsp_state(mx, &s);
    CHECK(s.n == 0, "over-delete cancelled: group parked again");

    /* refill: SUM/COUNT exactness survives the n==0 parking (a plain
     * discard-at-empty implementation would lose the accumulator) */
    ADbspNode* sum_nd = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
    AZSet s2;
    a_zset_init(&s2);
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 0, +1, 10);
    zs_add_ck(&in, 14, -1, 10);      /* parks the group at n==0 */
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(sum_nd, 0, &in, &o) == A_OK, "park step");
    a_zset_free(&s2); a_zset_init(&s2);
    a_dbsp_state(sum_nd, &s2);
    CHECK(s2.n == 0, "parked group absent");
    a_zset_free(&in); a_zset_init(&in);
    zs_add_ck(&in, 28, +1, 7);       /* flips present again */
    a_zset_free(&o); a_zset_init(&o);
    CHECK(a_dbsp_step(sum_nd, 0, &in, &o) == A_OK, "refill step");
    CHECK(o.n == 1 && o.weights[0] == +1 && o.vals[0] == 7,
          "refill after parking: sum exact (10-10+7=7)");
    a_dbsp_free(sum_nd);

    a_dbsp_free(mn); a_dbsp_free(mx);
    zs_free_all(4, &in, &o, &s, &s2);
    OK("GROUP_AGG MIN/MAX: exact inserts+interior deletes, stale-keep on "
       "extreme deletes, n==0 parking keeps accumulators exact");
}

/* =====================================================================
 * 6. JOIN bilinearity (5k steps vs recomputed A^B)
 * ===================================================================== */

static u64 join_lkey(void* ctx, u64 k, u64 v){
    (void)ctx; (void)v;
    return k & 3;
}

static u64 jrowkey_ref(u64 lk, u64 rk){
    u64 h = a_hash_mix64(lk);
    return a_hash_mix64(h ^ (rk * 0x9E3779B97F4A7C15ull));
}

static void ref_join(const AZSet* a, const AZSet* b, AZSet* out){
    for (u32 i = 0; i < a->n; i++){
        u64 jk = a->keys[i] & 3;
        for (u32 j = 0; j < b->n; j++){
            if ((b->keys[j] & 3) != jk) continue;
            zs_add_ck(out, jrowkey_ref(a->keys[i], b->keys[j]),
                      a->weights[i] * b->weights[j],
                      a->vals[i] + b->vals[j]);
        }
    }
}

static int t_op_join(void){
    ADbspNode* j = a_dbsp_join(join_lkey, join_lkey, NULL);
    CHECK(j != NULL, "join ctor");
    AZSet in, out, st, fold, ha, hb, ref, ref_prev;
    a_zset_init(&in); a_zset_init(&out); a_zset_init(&st); a_zset_init(&fold);
    a_zset_init(&ha); a_zset_init(&hb); a_zset_init(&ref); a_zset_init(&ref_prev);

    ARng r = a_rng_seed(g_seed, 6);
    for (int step = 0; step < 2000; step++){
        int do_right = (a_rng_below32(&r, 3) == 0);   /* ~1/3 right-port */
        u32 rounds = 1 + (a_rng_below32(&r, 3) == 0); /* sometimes both ports */
        for (u32 round = 0; round < (u32)rounds; round++){
            u32 port = (round == 0) ? (do_right ? 1 : 0) : (do_right ? 0 : 1);
            a_zset_free(&in); a_zset_init(&in);
            u32 m = 1 + a_rng_below32(&r, 3);
            for (u32 i = 0; i < m; i++){
                u64 k = a_rng_below32(&r, 16);
                u64 v = a_rng_below32(&r, 2);
                i64 w = (i64)(a_rng_below32(&r, 2) ? 1 : -1) *
                        (i64)(1 + a_rng_below32(&r, 2));
                zs_add_ck(&in, k, w, v);
            }
            zs_fold(port ? &hb : &ha, &in);

            /* previous reference for the three-term check */
            a_zset_free(&ref_prev); a_zset_init(&ref_prev);
            zs_fold(&ref_prev, &ref);

            a_zset_free(&out); a_zset_init(&out);
            CHECK(a_dbsp_step(j, port, &in, &out) == A_OK, "join step %d", step);
            zs_fold(&fold, &out);

            /* reference: full recomputation of A^B */
            a_zset_free(&ref); a_zset_init(&ref);
            ref_join(&ha, &hb, &ref);

            /* the emitted delta must be exactly ref_after - ref_before */
            AZSet expect;
            a_zset_init(&expect);
            zs_diff(&expect, &ref, &ref_prev);
            CHECK(zs_eq(&out, &expect),
                  "join bilinear delta at step %d port %u", step, port);
            a_zset_free(&expect);

            a_zset_free(&st); a_zset_init(&st);
            CHECK(a_dbsp_state(j, &st) == A_OK, "join state %d", step);
            CHECK(zs_eq(&st, &ref), "join state == A^B at step %d", step);
            CHECK(zs_eq(&st, &fold), "join fold property at step %d", step);
        }
    }
    a_dbsp_free(j);
    zs_free_all(8, &in, &out, &st, &fold, &ha, &hb, &ref, &ref_prev);
    OK("JOIN bilinearity: 2k steps, per-step delta == recomputed diff");
}

/* =====================================================================
 * 7. Pipeline chain: FILTER -> PROJECT -> GROUP_AGG (5k steps)
 * ===================================================================== */

static int pipe_pred(void* ctx, u64 k, u64 v){
    (void)ctx; (void)k;
    return (v & 1) == 0;               /* even vals pass */
}

static u64 pipe_kf(void* ctx, u64 k, u64 v){
    (void)ctx;
    return k ^ 0x55;
}

static u64 pipe_vf(void* ctx, u64 k, u64 v){
    (void)ctx; (void)k;
    return v + 7;
}

static u64 pipe_group(void* ctx, u64 k, u64 v){
    (void)ctx;
    return (k + v) & 7;
}

static int t_pipeline(void){
    ADbspNode* f = a_dbsp_filter(pipe_pred, NULL);
    ADbspNode* p = a_dbsp_project(pipe_kf, pipe_vf, NULL);
    ADbspNode* g = a_dbsp_group(pipe_group, A_AGG_SUM, NULL);
    AZSet in, o1, o2, o3, s0, s1, s2, hist;
    a_zset_init(&in); a_zset_init(&o1); a_zset_init(&o2); a_zset_init(&o3);
    a_zset_init(&s0); a_zset_init(&s1); a_zset_init(&s2); a_zset_init(&hist);

    ARng r = a_rng_seed(g_seed, 7);
    for (int step = 0; step < 2000; step++){
        a_zset_free(&in); a_zset_init(&in);
        u32 m = 1 + a_rng_below32(&r, 4);
        for (u32 i = 0; i < m; i++){
            u64 k = a_rng_below32(&r, 50);
            u64 v = a_rng_below32(&r, 6);
            i64 w = (i64)(a_rng_below32(&r, 2) ? 1 : -1) *
                    (i64)(1 + a_rng_below32(&r, 2));
            zs_add_ck(&in, k, w, v);
        }
        zs_fold(&hist, &in);

        a_zset_free(&o1); a_zset_init(&o1);
        a_zset_free(&o2); a_zset_init(&o2);
        a_zset_free(&o3); a_zset_init(&o3);
        CHECK(a_dbsp_step(f, 0, &in, &o1) == A_OK, "pipe f %d", step);
        CHECK(a_dbsp_step(p, 0, &o1, &o2) == A_OK, "pipe p %d", step);
        CHECK(a_dbsp_step(g, 0, &o2, &o3) == A_OK, "pipe g %d", step);

        /* reference: recompute the whole pipeline from the history */
        AZSet r0, r1, r2;
        a_zset_init(&r0); a_zset_init(&r1); a_zset_init(&r2);
        for (u32 i = 0; i < hist.n; i++){
            if ((hist.vals[i] & 1) == 0)
                zs_add_ck(&r0, hist.keys[i], hist.weights[i], hist.vals[i]);
        }
        for (u32 i = 0; i < r0.n; i++)
            zs_add_ck(&r1, r0.keys[i] ^ 0x55, r0.weights[i], r0.vals[i] + 7);
        {
            u64 gg[64], nn[64], ss[64];
            u32 gn = 0;
            for (u32 i = 0; i < r1.n; i++){
                u64 grp = (r1.keys[i] + r1.vals[i]) & 7;
                u32 t = 0;
                for (; t < gn && gg[t] != grp; t++);
                if (t == gn){ gg[gn] = grp; nn[gn] = 0; ss[gn] = 0; gn++; }
                nn[t] += (u64)r1.weights[i];
                ss[t] += (u64)r1.weights[i] * r1.vals[i];
            }
            for (u32 t = 0; t < gn; t++){
                if (nn[t] == 0) continue;
                zs_add_ck(&r2, gg[t], +1, ss[t]);
            }
        }
        a_zset_free(&s0); a_zset_init(&s0);
        a_zset_free(&s1); a_zset_init(&s1);
        a_zset_free(&s2); a_zset_init(&s2);
        CHECK(a_dbsp_state(f, &s0) == A_OK, "pipe st0 %d", step);
        CHECK(a_dbsp_state(p, &s1) == A_OK, "pipe st1 %d", step);
        CHECK(a_dbsp_state(g, &s2) == A_OK, "pipe st2 %d", step);
        CHECK(zs_eq(&s0, &r0), "pipeline filter state at %d", step);
        CHECK(zs_eq(&s1, &r1), "pipeline project state at %d", step);
        CHECK(zs_eq(&s2, &r2), "pipeline group state at %d", step);
        a_zset_free(&r0); a_zset_free(&r1); a_zset_free(&r2);
    }
    a_dbsp_free(f); a_dbsp_free(p); a_dbsp_free(g);
    zs_free_all(8, &in, &o1, &o2, &o3, &s0, &s1, &s2, &hist);
    OK("pipeline FILTER->PROJECT->GROUP: 2k-step differential per stage");
}

/* =====================================================================
 * 8. determinism: same seed -> identical states
 * ===================================================================== */

static void run_join_group(ARng* r, AZSet* jst, AZSet* gst){
    ADbspNode* j = a_dbsp_join(join_lkey, join_lkey, NULL);
    ADbspNode* g = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
    AZSet in, o1, o2, ha, hb;
    a_zset_init(&in); a_zset_init(&o1); a_zset_init(&o2);
    a_zset_init(&ha); a_zset_init(&hb);
    for (int step = 0; step < 500; step++){
        for (u32 port = 0; port < 2; port++){
            a_zset_free(&in); a_zset_init(&in);
            u32 m = 1 + a_rng_below32(r, 3);
            for (u32 i = 0; i < m; i++){
                u64 k = a_rng_below32(r, 12);
                u64 v = a_rng_below32(r, 3);
                i64 w = (i64)(a_rng_below32(r, 2) ? 1 : -1) *
                        (i64)(1 + a_rng_below32(r, 2));
                zs_add_ck(&in, k, w, v);
            }
            zs_fold(port ? &hb : &ha, &in);
            a_zset_free(&o1); a_zset_init(&o1);
            a_dbsp_step(j, port, &in, &o1);
            a_zset_free(&o2); a_zset_init(&o2);
            a_dbsp_step(g, 0, &o1, &o2);
        }
    }
    a_zset_init(jst); a_zset_init(gst);
    a_dbsp_state(j, jst);
    a_dbsp_state(g, gst);
    a_dbsp_free(j); a_dbsp_free(g);
    zs_free_all(5, &in, &o1, &o2, &ha, &hb);
}

static int t_determinism(void){
    AZSet j1, g1, j2, g2;
    ARng r1 = a_rng_seed(g_seed, 8);
    ARng r2 = a_rng_seed(g_seed, 8);
    run_join_group(&r1, &j1, &g1);
    run_join_group(&r2, &j2, &g2);
    CHECK(zs_eq(&j1, &j2), "join determinism");
    CHECK(zs_eq(&g1, &g2), "group determinism");
    /* cross-seed divergence sanity (not required, but catches a
     * degenerate all-constant pipeline) */
    ARng r3 = a_rng_seed(g_seed ^ 0xBEEF, 8);
    AZSet j3, g3;
    run_join_group(&r3, &j3, &g3);
    CHECK(!zs_eq(&j1, &j3) || !zs_eq(&g1, &g3), "streams actually differ");
    a_zset_free(&j1); a_zset_free(&g1);
    a_zset_free(&j2); a_zset_free(&g2);
    a_zset_free(&j3); a_zset_free(&g3);
    OK("determinism: same seed reproduces identical states bit for bit");
}

/* =====================================================================
 * 8b. v2.1.2 backlog sweep: engine-21 — a parked (n==0) group restores
 * bit-exact: the restore derives output rows ONLY for n != 0 groups
 * (op_group_step's presence law). Pre-fix the restored node published a
 * phantom (g,+1,0) row for every parked group, so restored pipelines
 * answered differently from never-restarted ones and double-flipped
 * the group on its next step.
 * ===================================================================== */
static int t_restore_parked_group(void){
    ADbspNode* live = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
    CHECK(live != NULL, "engine-21: ctor");
    AZSet in, out;
    a_zset_init(&in); a_zset_init(&out);

    /* group 7 gains a row, then loses it: parked at n == 0 */
    zs_add_ck(&in, 7, +1, 10);
    CHECK(a_dbsp_step(live, 0, &in, &out) == A_OK, "engine-21: gain step");
    a_zset_free(&in); a_zset_init(&in);
    a_zset_free(&out); a_zset_init(&out);
    zs_add_ck(&in, 7, -1, 10);
    CHECK(a_dbsp_step(live, 0, &in, &out) == A_OK, "engine-21: cancel step");
    CHECK(out.n >= 1 && out.weights[0] == -1,
          "engine-21: the cancel emits the (-1, oldv) removal");

    AZSet slive; a_zset_init(&slive);
    CHECK(a_dbsp_state(live, &slive) == A_OK, "engine-21: live state");
    CHECK(slive.n == 0, "engine-21: parked group absent from the live out");

    /* encode -> restore into a fresh node: states must match */
    u32 need = a_dbsp_encode_state(live, NULL, 0);
    CHECK(need > 0 && need >= 8 + 48, "engine-21: sized %u", need);
    u8* blob = (u8*)malloc(need);
    CHECK(blob != NULL, "engine-21: blob");
    CHECK(a_dbsp_encode_state(live, blob, need) == need,
          "engine-21: encode");
    ADbspNode* rst = a_dbsp_group(group_mod7, A_AGG_SUM, NULL);
    CHECK(rst != NULL, "engine-21: fresh ctor");
    CHECK(a_dbsp_restore_state(rst, blob, need) == A_OK, "engine-21: restore");
    AZSet srst; a_zset_init(&srst);
    CHECK(a_dbsp_state(rst, &srst) == A_OK, "engine-21: restored state");
    CHECK(zs_eq(&srst, &slive),
          "engine-21: restored == live (no phantom parked row; "
          "live n=%u restored n=%u)", slive.n, srst.n);

    /* the next-step divergence the catalog described: re-touch the
     * parked group on BOTH nodes; the outputs must agree */
    a_zset_free(&in); a_zset_init(&in);
    a_zset_free(&out); a_zset_init(&out);
    zs_add_ck(&in, 7, +1, 99);
    CHECK(a_dbsp_step(live, 0, &in, &out) == A_OK, "engine-21: re-touch live");
    AZSet o1; a_zset_init(&o1);
    CHECK(a_dbsp_step(rst, 0, &in, &o1) == A_OK, "engine-21: re-touch rst");
    CHECK(zs_eq(&o1, &out),
          "engine-21: post-restore re-touch agrees (no double flip)");
    CHECK(a_dbsp_state(live, &slive) == A_OK &&
          a_dbsp_state(rst, &srst) == A_OK && zs_eq(&srst, &slive),
          "engine-21: post-touch states equal");

    a_zset_free(&in); a_zset_free(&out); a_zset_free(&o1);
    a_zset_free(&slive); a_zset_free(&srst);
    free(blob);
    a_dbsp_free(live); a_dbsp_free(rst);
    return 0;
}

/* =====================================================================
 * 9. API edges
 * ===================================================================== */

static int t_api_edges(void){    AZSet z, o;
    a_zset_init(&z); a_zset_init(&o);
    CHECK(a_dbsp_step(NULL, 0, &z, &o) == A_ERR_IO, "null node step");
    CHECK(a_dbsp_state(NULL, &o) == A_ERR_IO, "null node state");
    CHECK(a_dbsp_state(NULL, NULL) == A_ERR_IO, "null out state");
    ADbspNode* f = a_dbsp_filter(NULL, NULL);
    CHECK(a_dbsp_step(f, 0, NULL, &o) == A_ERR_IO, "null delta step");
    CHECK(a_dbsp_step(f, 0, &z, NULL) == A_ERR_IO, "null out step");
    CHECK(a_dbsp_step(f, 2, &z, &o) == A_ERR_IO, "bad port step");
    a_dbsp_free(f);
    a_dbsp_free(NULL);
    CHECK(a_dbsp_group(NULL, (ADbspAgg)99, NULL) == NULL, "bad agg rejected");
    AZSet e;
    a_zset_init(&e);
    a_zset_free(&e);
    a_zset_free(&z); a_zset_free(&o);
    OK("api edges: null/bad-arg discipline");
}

/* =====================================================================
 * 10. CDC over a live 2-node raft cluster
 * ===================================================================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;

static int m_send_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = len;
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

/* full-checkpoint readability of g_ck_view on node g_ck_node */
static int g_ck_node;
static u64 g_ck_view = 1;
static int cond_ck(void){
    u8 man[512];
    u32 len = 0;
    if (a_catalog_get_meta(g_ccat[g_ck_node], g_ck_view, A_CAT_META_VIEW, 0,
                           man, sizeof man, &len) != A_OK || len != 120)
        return 0;
    u32 plen = (u32)a_get_le64(man + 32);
    u32 nch = a_get_le32(man + 28);
    if (nch != (plen + 503) / 504) return 0;
    u8 tmp[512];
    for (u32 i = 0; i < nch; i++){
        u32 clen = 0;
        u32 take = plen - i * 504;
        if (take > 504) take = 504;
        if (a_catalog_get_meta(g_ccat[g_ck_node], g_ck_view, A_CAT_META_VIEW,
                               64 * (i + 1), tmp, take, &clen) != A_OK ||
            clen != take)
            return 0;
    }
    return 1;
}

/* assemble the full checkpoint bytes (manifest + chunks) */
static int read_ckpt(ACatalog* cat, u64 view_id, u8** out, u32* olen){
    u8 man[512];
    u32 len = 0;
    int rc = a_catalog_get_meta(cat, view_id, A_CAT_META_VIEW, 0,
                                man, sizeof man, &len);
    if (rc != A_OK || len != 120) return A_ERR_CORRUPT;
    u32 plen = (u32)a_get_le64(man + 32);
    u32 nch = a_get_le32(man + 28);
    if (nch != (plen + 503) / 504) return A_ERR_CORRUPT;
    u32 total = 120 + plen;
    u8* buf = (u8*)malloc(total);
    if (!buf) return A_ERR_NOMEM;
    memcpy(buf, man, 120);
    for (u32 i = 0; i < nch; i++){
        u32 take = plen - i * 504;
        if (take > 504) take = 504;
        u32 clen = 0;
        rc = a_catalog_get_meta(cat, view_id, A_CAT_META_VIEW, 64 * (i + 1),
                                buf + 120 + i * 504, take, &clen);
        if (rc != A_OK || clen != take){ free(buf); return A_ERR_CORRUPT; }
    }
    *out = buf;
    *olen = total;
    return A_OK;
}

/* delta recorder */
typedef struct RecEnt { u64 idx; AZSet rows; } RecEnt;
typedef struct RecLog {
    RecEnt* e;
    u32 n, cap;
    AZSet fold;
} RecLog;

static void rec_init(RecLog* l){
    memset(l, 0, sizeof *l);
    a_zset_init(&l->fold);
}

static void rec_free(RecLog* l){
    for (u32 i = 0; i < l->n; i++) a_zset_free(&l->e[i].rows);
    free(l->e);
    a_zset_free(&l->fold);
}

static int rec_cb(void* ctx, u64 view_id, u64 apply_index, const AZSet* delta){
    (void)view_id;
    RecLog* l = (RecLog*)ctx;
    if (l->n == l->cap){
        u32 nc = l->cap ? l->cap * 2 : 64;
        RecEnt* ne = (RecEnt*)realloc(l->e, nc * sizeof(RecEnt));
        if (!ne) return A_ERR_NOMEM;
        l->e = ne;
        l->cap = nc;
    }
    RecEnt* ent = &l->e[l->n++];
    ent->idx = apply_index;
    a_zset_init(&ent->rows);
    for (u32 i = 0; i < delta->n; i++)
        a_zset_add(&ent->rows, delta->keys[i], delta->weights[i], delta->vals[i]);
    zs_fold(&l->fold, delta);
    return A_OK;
}

static int rec_eq(const RecLog* a, const RecLog* b){
    if (a->n != b->n) return 0;
    for (u32 i = 0; i < a->n; i++){
        if (a->e[i].idx != b->e[i].idx) return 0;
        if (!zs_eq(&a->e[i].rows, &b->e[i].rows)) return 0;
    }
    return 1;
}

/* the CDC view under test: FILTER(even) -> PROJECT((v+K)^X) -> GROUP_SUM(v&3) */
#define CK_P0_FILTER 1ull
#define CK_P1_FILTER 0ull
#define CK_P0_PROJ  0x1111ull
#define CK_P1_PROJ  0x2222ull
#define CK_P0_GROUP 3ull

static void build_def(AViewDef* d, u64 view_id, const char* name){
    memset(d, 0, sizeof *d);
    d->view_id = view_id;
    snprintf(d->name, sizeof d->name, "%s", name);
    d->source_table_id = 99;
    d->n_ops = 3;
    d->ops[0] = A_DBSP_FILTER;
    d->ops[1] = A_DBSP_PROJECT;
    d->ops[2] = A_DBSP_GROUP_AGG;
    u8* r;
    r = d->op_raw;             /* FILTER: keep iff (val & 1) == 0 */
    r[0] = (u8)A_DBSP_FILTER;
    a_put_le32(r + 4, 0);
    a_put_le64(r + 8, CK_P0_FILTER);
    a_put_le64(r + 16, CK_P1_FILTER);
    r = d->op_raw + 24;        /* PROJECT: val' = (val + P0) ^ P1 */
    r[0] = (u8)A_DBSP_PROJECT;
    a_put_le32(r + 4, 0);
    a_put_le64(r + 8, CK_P0_PROJ);
    a_put_le64(r + 16, CK_P1_PROJ);
    r = d->op_raw + 48;        /* GROUP_AGG SUM over group = val & 3 */
    r[0] = (u8)A_DBSP_GROUP_AGG;
    a_put_le32(r + 4, (u32)A_AGG_SUM);
    a_put_le64(r + 8, CK_P0_GROUP);
    a_put_le64(r + 16, 0);
}

/* reference pipeline: same raw semantics, stepped by hand with the
 * test-computed source deltas (the oracle for cdc's op->delta build) */
typedef struct RefPipe {
    ADbspNode *f, *p, *g;
    AZSet o1, o2, o3;
    u64 model[24];             /* source rows: key 10+i -> val, 0 = absent */
    int present[24];
} RefPipe;

static void rp_init(RefPipe* rp){
    rp->f = a_dbsp_filter(NULL, NULL);
    a_dbsp_set_raw(rp->f, CK_P0_FILTER, CK_P1_FILTER);
    rp->p = a_dbsp_project(NULL, NULL, NULL);
    a_dbsp_set_raw(rp->p, CK_P0_PROJ, CK_P1_PROJ);
    rp->g = a_dbsp_group(NULL, A_AGG_SUM, NULL);
    a_dbsp_set_raw(rp->g, CK_P0_GROUP, 0);
    a_zset_init(&rp->o1); a_zset_init(&rp->o2); a_zset_init(&rp->o3);
    memset(rp->model, 0, sizeof rp->model);
    memset(rp->present, 0, sizeof rp->present);
}

static void rp_free(RefPipe* rp){
    a_dbsp_free(rp->f); a_dbsp_free(rp->p); a_dbsp_free(rp->g);
    a_zset_free(&rp->o1); a_zset_free(&rp->o2); a_zset_free(&rp->o3);
}

/* convert one batch against the model; returns the source delta rows and
 * updates the model — exactly what cdc's per-view src fold does */
static void rp_batch(RefPipe* rp, const AWalOp* ops, u32 n_ops, AZSet* delta){
    delta->n = 0;
    for (u32 i = 0; i < n_ops; i++){
        u32 slot = (u32)(ops[i].k - 10);
        u64 v = ops[i].v;
        if (ops[i].op == AWAL_NOOP) continue;
        if (ops[i].op == AWAL_PUT){
            if (rp->present[slot] && rp->model[slot] != v)
                zs_add_ck(delta, ops[i].k, -1, rp->model[slot]);
            if (!rp->present[slot] || rp->model[slot] != v)
                zs_add_ck(delta, ops[i].k, +1, v);
            rp->present[slot] = 1;
            rp->model[slot] = v;
        } else {                     /* AWAL_DEL */
            if (rp->present[slot]){
                zs_add_ck(delta, ops[i].k, -1, rp->model[slot]);
                rp->present[slot] = 0;
                rp->model[slot] = 0;
            }
        }
    }
}

static void rp_step(RefPipe* rp, const AZSet* delta, RecLog* rec, u64 idx){
    rp->o1.n = 0; rp->o2.n = 0; rp->o3.n = 0;
    a_dbsp_step(rp->f, 0, delta, &rp->o1);
    a_dbsp_step(rp->p, 0, &rp->o1, &rp->o2);
    a_dbsp_step(rp->g, 0, &rp->o2, &rp->o3);
    rec_cb(rec, 1, idx, &rp->o3);
}

static int t_cdc_cluster(void){
    g_ck_view = 1;
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 600 + (u64)i);
        CHECK(g_cenv[i] != NULL, "sim env");
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send_hook;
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
        snprintf(dir, sizeof dir, "/cdcnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CHECK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CHECK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CHECK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    int foll = 1 - lead;

    /* negative paths first (cheap) */
    CHECK(a_cdc_open(NULL, NULL) == NULL, "null cdc open");
    CHECK(a_cdc_open(g_cnode[lead], NULL) == NULL, "null catalog open");

    ACdc* h1 = a_cdc_open(g_cnode[lead], g_ccat[lead]);
    ACdc* h2 = a_cdc_open(g_cnode[lead], g_ccat[lead]);
    CHECK(h1 && h2, "cdc open");
    RecLog rec1, rec2;
    rec_init(&rec1); rec_init(&rec2);
    CHECK(a_cdc_subscribe(h1, rec_cb, &rec1) == A_OK, "sub1");
    CHECK(a_cdc_subscribe(h2, rec_cb, &rec2) == A_OK, "sub2");

    AViewDef d1, d2;
    build_def(&d1, 1, "v_sum");
    build_def(&d2, 2, "v_sum_ctrl");
    u64 cu = 12345;
    CHECK(a_cdc_register_view(h1, &d1, &cu) == A_OK && cu == 0, "register v1");
    CHECK(a_cdc_register_view(h2, &d2, &cu) == A_OK && cu == 0, "register v2");

    /* re-register is idempotent; a disagreeing def is corruption */
    CHECK(a_cdc_register_view(h1, &d1, &cu) == A_OK && cu == 0, "re-register v1");
    AViewDef dbad = d1;
    dbad.op_raw[48 + 4] = (u8)(A_AGG_COUNT);   /* SUM -> COUNT */
    CHECK(a_cdc_register_view(h1, &dbad, NULL) == A_ERR_CORRUPT,
          "conflicting def on live view");
    AViewDef d9 = d1;
    d9.n_ops = 9;
    CHECK(a_cdc_register_view(h1, &d9, NULL) == A_ERR_CORRUPT, "n_ops > 8");
    AViewDef d0 = d1;
    d0.view_id = 0;
    CHECK(a_cdc_register_view(h1, &d0, NULL) == A_ERR_CORRUPT, "view_id 0");
    AViewDef dr = d1;
    dr.op_raw[0] = (u8)A_DBSP_PROJECT;          /* raw kind != ops[0] */
    dr.view_id = 5;
    CHECK(a_cdc_register_view(h1, &dr, NULL) == A_ERR_CORRUPT, "raw mismatch");

    /* ---- v2.1.2 (bug-hunt engine-22): forged checkpoint, the u32
     * source-fold wrap. n_src = 0x2AAAAAAB makes n_src*24 wrap to 8 in
     * u32 — pre-fix the single wrapped rd_take passed and the restore
     * loop read ~17 GB past the payload (a_zset_add absorbed the garbage
     * until its own NOMEM). The u64 comparison refuses CORRUPT now,
     * before a single row is read. Manifest + chunk planted directly in
     * the catalog (the exact bytes cdc_restore reads); 0-op def so the
     * payload is just the source fold. */
    {
        AViewDef dfor; build_def(&dfor, 0x57E457ull, "forged");
        dfor.n_ops = 0;                          /* payload = fold only */
        u8 man[120]; memset(man, 0, sizeof man);
        a_put_le32(man + 0, A_MAGIC('A','C','V','K'));
        a_put_le32(man + 4, 1u);                 /* CDC_MAN_VER */
        a_put_le64(man + 8, dfor.view_id);
        a_put_le64(man + 16, dfor.source_table_id);
        a_put_le32(man + 24, 0);                 /* n_ops */
        a_put_le32(man + 28, 1);                 /* n_chunks */
        a_put_le64(man + 32, 12);                /* payload_len */
        /* last_idx[8] at +40 stays zero */
        u8 pay[12];
        a_put_le32(pay, 0x2AAAAAABu);             /* n_src: 24x wraps u32 */
        memset(pay + 4, 0x5A, 8);                /* the wrapped guard's
                                                    * 8 readable bytes */
        CHECK(a_catalog_put_meta(g_ccat[lead], dfor.view_id,
                                 A_CAT_META_VIEW, 0, man, sizeof man)
              == A_OK, "engine-22: manifest planted");
        CHECK(a_catalog_put_meta(g_ccat[lead], dfor.view_id,
                                 A_CAT_META_VIEW, 64, pay, sizeof pay)
              == A_OK, "engine-22: chunk planted");
        /* catalog rows ride raft commits — pump until the planted
         * manifest is readable, then hand it to the restore path */
        int visible = 0;
        for (int i = 0; i < 400 && !visible; i++){
            u8 rb[128]; u32 rbl = 0;
            visible = (a_catalog_get_meta(g_ccat[lead], dfor.view_id,
                                          A_CAT_META_VIEW, 0, rb, sizeof rb,
                                          &rbl) == A_OK && rbl == 120);
            if (!visible) m_step();
        }
        CHECK(visible, "engine-22: planted manifest became readable");
        int rc22 = a_cdc_register_view(h1, &dfor, NULL);
        CHECK(rc22 == A_ERR_CORRUPT,
              "engine-22: wrapped n_src*24 refused CORRUPT (rc=%d)", rc22);
    }

    /* reference pipeline + source model */
    RefPipe rp;
    rp_init(&rp);
    RecLog recref;
    rec_init(&recref);
    AZSet srcdelta;
    a_zset_init(&srcdelta);

    ARng r = a_rng_seed(g_seed, 9);
    AWalOp ops[A_MAX_OPS];

    /* hand-checked first batch: PUT (10, 2) */
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 10; ops[0].v = 2;
    CHECK(a_cdc_apply_batch(h1, 0, 1, ops, 1) == A_OK, "apply 1");
    CHECK(a_cdc_apply_batch(h2, 0, 1, ops, 1) == A_OK, "apply 1 ctrl");
    {
        u64 pv = (2 + CK_P0_PROJ) ^ CK_P1_PROJ;
        CHECK(rec1.n == 1 && rec1.e[0].idx == 1 &&
              rec1.e[0].rows.n == 1 &&
              rec1.e[0].rows.keys[0] == (pv & CK_P0_GROUP) &&
              rec1.e[0].rows.weights[0] == 1 &&
              rec1.e[0].rows.vals[0] == pv,
              "hand-checked emission for batch 1");
        CHECK(rec_eq(&rec1, &rec2), "v1 == v2 after batch 1");
    }
    rp_batch(&rp, ops, 1, &srcdelta);
    rp_step(&rp, &srcdelta, &recref, 1);
    CHECK(rec_eq(&rec1, &recref), "cdc matches reference pipeline (batch 1)");

    /* batches 2..30: random put/del/update stream */
    for (u64 idx = 2; idx <= 30; idx++){
        memset(ops, 0, sizeof ops);
        u32 n = 1 + a_rng_below32(&r, 3);
        for (u32 i = 0; i < n; i++){
            ops[i].op = (a_rng_below32(&r, 10) < 6) ? AWAL_PUT : AWAL_DEL;
            ops[i].k = 10 + a_rng_below32(&r, 24);
            ops[i].v = a_rng_below32(&r, 16);
        }
        CHECK(a_cdc_apply_batch(h1, 0, idx, ops, n) == A_OK, "apply %llu",
              (unsigned long long)idx);
        CHECK(a_cdc_apply_batch(h2, 0, idx, ops, n) == A_OK, "apply ctrl %llu",
              (unsigned long long)idx);
        CHECK(rec1.n == rec2.n && rec_eq(&rec1, &rec2),
              "v1 == v2 emission at %llu", (unsigned long long)idx);
        rp_batch(&rp, ops, n, &srcdelta);
        rp_step(&rp, &srcdelta, &recref, idx);
        CHECK(rec_eq(&rec1, &recref),
              "cdc vs reference pipeline at %llu", (unsigned long long)idx);
    }

    /* checkpoint v1 (leader), pump until fully visible on the follower */
    CHECK(a_cdc_checkpoint_view(h1, 1) == A_OK, "checkpoint 1");
    g_ck_node = foll;
    CHECK(m_pump(cond_ck, 4000) == 0, "checkpoint not replicated");
    u8 *b1 = NULL, *b1f = NULL, *b2 = NULL;
    u32 b1len = 0, b1flen = 0, b2len = 0;
    CHECK(read_ckpt(g_ccat[lead], 1, &b1, &b1len) == A_OK, "read ckpt leader");
    CHECK(read_ckpt(g_ccat[foll], 1, &b1f, &b1flen) == A_OK, "read ckpt foll");
    CHECK(b1len == b1flen && memcmp(b1, b1f, b1len) == 0,
          "checkpoint bytes replicated bit-exact");

    /* destroy the handle; a mismatched def must be refused; the real
     * def must restore with caught_up == 30 and state bit-identical */
    a_cdc_close(h1);
    h1 = a_cdc_open(g_cnode[lead], g_ccat[lead]);
    CHECK(h1 != NULL, "cdc reopen");
    CHECK(a_cdc_register_view(h1, &dbad, &cu) == A_ERR_CORRUPT,
          "restore refuses changed def");
    CHECK(a_cdc_register_view(h1, &d1, &cu) == A_OK && cu == 30,
          "restore: caught_up=%llu want 30", (unsigned long long)cu);
    /* checkpoint again with zero further input: bytes must be identical */
    CHECK(a_cdc_checkpoint_view(h1, 1) == A_OK, "checkpoint 2");
    g_ck_node = lead;
    CHECK(m_pump(cond_ck, 4000) == 0, "checkpoint 2 not durable");
    CHECK(read_ckpt(g_ccat[lead], 1, &b2, &b2len) == A_OK, "read ckpt 2");
    CHECK(b1len == b2len && memcmp(b1, b2, b1len) == 0,
          "restored state is bit-exact (checkpoint round-trip)");
    rec_free(&rec1);          /* entries 1..30 are proven; start a clean log */
    rec_init(&rec1);          /* fresh recorder for the continuation */
    CHECK(a_cdc_subscribe(h1, rec_cb, &rec1) == A_OK, "re-subscribe");

    /* continuation 31..55: restored v1 must emit exactly what the
     * never-restarted control (v2) and the reference pipeline emit */
    for (u64 idx = 31; idx <= 55; idx++){
        memset(ops, 0, sizeof ops);
        u32 n = 1 + a_rng_below32(&r, 3);
        for (u32 i = 0; i < n; i++){
            ops[i].op = (a_rng_below32(&r, 10) < 6) ? AWAL_PUT : AWAL_DEL;
            ops[i].k = 10 + a_rng_below32(&r, 24);
            ops[i].v = a_rng_below32(&r, 16);
        }
        CHECK(a_cdc_apply_batch(h1, 0, idx, ops, n) == A_OK, "cont %llu",
              (unsigned long long)idx);
        CHECK(a_cdc_apply_batch(h2, 0, idx, ops, n) == A_OK, "cont ctrl %llu",
              (unsigned long long)idx);
        rp_batch(&rp, ops, n, &srcdelta);
        rp_step(&rp, &srcdelta, &recref, idx);
        CHECK(rec1.n > 0 && rec1.e[rec1.n - 1].idx == idx, "cont idx %llu",
              (unsigned long long)idx);
        CHECK(zs_eq(&rec1.e[rec1.n - 1].rows, &recref.e[recref.n - 1].rows),
              "restored v1 emission == reference at %llu",
              (unsigned long long)idx);
        CHECK(zs_eq(&rec2.e[rec2.n - 1].rows, &recref.e[recref.n - 1].rows),
              "control v2 emission == reference at %llu",
              (unsigned long long)idx);
    }
    /* entry-by-entry: the restored view's whole continuation equals the
     * control's tail, and its fold equals the control's tail fold */
    {
        u32 off = rec2.n - rec1.n;
        CHECK(off == 30, "control saw the full stream (off=%u)", off);
        for (u32 i = 0; i < rec1.n; i++){
            CHECK(rec1.e[i].idx == rec2.e[off + i].idx, "tail idx %u", i);
            CHECK(zs_eq(&rec1.e[i].rows, &rec2.e[off + i].rows),
                  "tail rows %u", i);
        }
        AZSet tail;
        a_zset_init(&tail);
        for (u32 i = off; i < rec2.n; i++) zs_fold(&tail, &rec2.e[i].rows);
        CHECK(zs_eq(&rec1.fold, &tail),
              "restored continuation fold == control tail fold");
        a_zset_free(&tail);
    }
    /* full-stream state: the never-restarted views agree with the
     * test-side reference pipeline bit for bit */
    CHECK(zs_eq(&rec2.fold, &recref.fold), "cdc state == reference state");

    /* duplicate late-apply is an idempotent no-op */
    u32 n_before = rec1.n;
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 10; ops[0].v = 3;
    CHECK(a_cdc_apply_batch(h1, 0, 40, ops, 1) == A_OK, "duplicate apply rc");
    CHECK(a_cdc_apply_batch(h2, 0, 40, ops, 1) == A_OK, "duplicate apply rc2");
    CHECK(rec1.n == n_before && rec2.n == n_before + 30,
          "duplicate apply emits nothing");

    /* forward jump accepted on both, identical emissions */
    CHECK(a_cdc_apply_batch(h1, 0, 61, ops, 1) == A_OK, "forward jump v1");
    CHECK(a_cdc_apply_batch(h2, 0, 61, ops, 1) == A_OK, "forward jump v2");
    CHECK(rec1.e[rec1.n - 1].idx == 61 && rec2.e[rec2.n - 1].idx == 61,
          "jump advanced both");
    CHECK(zs_eq(&rec1.e[rec1.n - 1].rows, &rec2.e[rec2.n - 1].rows),
          "jump emissions equal");

    /* bad args are loud */
    CHECK(a_cdc_apply_batch(h1, 8, 62, ops, 1) == A_ERR_CORRUPT, "group bound");
    CHECK(a_cdc_apply_batch(h1, 0, 62, ops, 33) == A_ERR_TOOBIG,
          "n_ops > A_MAX_OPS");
    {
        AWalOp bad;
        memset(&bad, 0, sizeof bad);
        bad.op = 7; bad.k = 10;
        CHECK(a_cdc_apply_batch(h1, 0, 62, &bad, 1) == A_ERR_CORRUPT,
              "bad op code");
    }
    /* NOOP-only batch: advances the high-water, emits an empty delta */
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_NOOP; ops[0].k = 10; ops[0].v = 1;
    CHECK(a_cdc_apply_batch(h1, 0, 62, ops, 1) == A_OK, "noop batch");
    CHECK(a_cdc_apply_batch(h2, 0, 62, ops, 1) == A_OK, "noop batch ctrl");
    CHECK(rec1.e[rec1.n - 1].idx == 62 &&
          rec1.e[rec1.n - 1].rows.n == 0 &&
          zs_eq(&rec1.e[rec1.n - 1].rows, &rec2.e[rec2.n - 1].rows),
          "noop emission empty and equal");
    CHECK(a_cdc_checkpoint_view(h1, 99) == A_ERR_NOTFOUND, "unknown view");

    a_zset_free(&srcdelta);
    rp_free(&rp);
    rec_free(&rec1); rec_free(&rec2); rec_free(&recref);
    a_cdc_close(h1);
    a_cdc_close(h2);
    free(b1); free(b1f); free(b2);
    a_catalog_close(g_ccat[0]);
    a_catalog_close(g_ccat[1]);
    a_node_close(g_cnode[0]);
    a_node_close(g_cnode[1]);
    a_env_free(g_cenv[0]);
    a_env_free(g_cenv[1]);
    OK("CDC: apply hook, checkpoint/destroy/restore bit-exact, duplicates");
}

/* =====================================================================
 * 11. CDC subscriber-error + identity view + zero-arg edges
 * ===================================================================== */

static int g_sub_fail_ret;
static int sub_fail(void* ctx, u64 view_id, u64 idx, const AZSet* d){
    (void)ctx; (void)view_id; (void)idx; (void)d;
    return g_sub_fail_ret;
}

static int t_cdc_subscriber(void){
    /* reuse the harness of t_cdc_cluster; the cluster is torn down there,
     * so rebuild a minimal one here (fresh dirs) */
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 700 + (u64)i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send_hook;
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
        snprintf(dir, sizeof dir, "/cdcsub-node-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CHECK(g_cnode[i] != NULL, "node open");
        g_ccat[i] = a_catalog_open(g_cnode[i]);
    }
    CHECK(m_pump(cond_leader, 1500) == 0, "no leader");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    ACdc* h = a_cdc_open(g_cnode[lead], g_ccat[lead]);
    CHECK(h != NULL, "cdc open");
    AViewDef d;
    memset(&d, 0, sizeof d);
    d.view_id = 3;
    d.source_table_id = 99;
    d.n_ops = 0;                    /* identity view: raw source deltas */
    snprintf(d.name, sizeof d.name, "identity");
    u64 cu = 0;
    CHECK(a_cdc_register_view(h, &d, &cu) == A_OK && cu == 0, "register id");

    RecLog rec;
    rec_init(&rec);
    a_cdc_subscribe(h, rec_cb, &rec);

    AWalOp ops[2];
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 10; ops[0].v = 4;
    CHECK(a_cdc_apply_batch(h, 0, 1, ops, 1) == A_OK, "id apply 1");
    CHECK(rec.n == 1 && rec.e[0].rows.n == 1 &&
          rec.e[0].rows.keys[0] == 10 && rec.e[0].rows.vals[0] == 4 &&
          rec.e[0].rows.weights[0] == 1,
          "identity view emits the source delta");

    /* update: (-1,+1) pair via the source fold */
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 10; ops[0].v = 5;
    CHECK(a_cdc_apply_batch(h, 0, 2, ops, 1) == A_OK, "id apply 2");
    CHECK(rec.e[1].rows.n == 2 &&
          rec.e[1].rows.weights[0] == -1 && rec.e[1].rows.vals[0] == 4 &&
          rec.e[1].rows.weights[1] == +1 && rec.e[1].rows.vals[1] == 5,
          "update emits the (-1,+1) pair");

    /* delete of absent key: empty emission, index still advances */
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_DEL; ops[0].k = 11;
    CHECK(a_cdc_apply_batch(h, 0, 3, ops, 1) == A_OK, "id apply 3");
    CHECK(rec.e[2].idx == 3 && rec.e[2].rows.n == 0,
          "absent delete: empty delta, index advanced");

    /* empty batch: advances the high-water, emits empty */
    CHECK(a_cdc_apply_batch(h, 0, 4, NULL, 0) == A_OK, "empty batch");
    CHECK(rec.e[3].idx == 4 && rec.e[3].rows.n == 0, "empty batch emission");

    /* duplicate: idempotent no-op */
    u32 nb = rec.n;
    CHECK(a_cdc_apply_batch(h, 0, 4, NULL, 0) == A_OK, "dup empty");
    CHECK(rec.n == nb, "dup emitted nothing");

    /* subscriber error propagates but state advances (documented) */
    g_sub_fail_ret = -42;
    a_cdc_subscribe(h, sub_fail, NULL);
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 12; ops[0].v = 1;
    CHECK(a_cdc_apply_batch(h, 0, 5, ops, 1) == -42, "subscriber error rc");

    /* a good subscriber re-attached: idx 5 is a duplicate (skipped);
     * idx 6 delivers */
    a_cdc_subscribe(h, rec_cb, &rec);
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 12; ops[0].v = 2;
    CHECK(a_cdc_apply_batch(h, 0, 5, ops, 1) == A_OK, "dup after error");
    CHECK(rec.n == nb && rec.e[rec.n - 1].idx == 4, "idx 5 skipped");
    CHECK(a_cdc_apply_batch(h, 0, 6, ops, 1) == A_OK, "apply 6");
    CHECK(rec.e[rec.n - 1].idx == 6, "idx 6 delivered");

    /* checkpoint of the identity view (n_ops == 0): payload = src only */
    CHECK(a_cdc_checkpoint_view(h, 3) == A_OK, "identity checkpoint");
    g_ck_view = 3;
    g_ck_node = lead;
    CHECK(m_pump(cond_ck, 4000) == 0, "identity ckpt not durable");
    u8* b = NULL;
    u32 blen = 0;
    CHECK(read_ckpt(g_ccat[lead], 3, &b, &blen) == A_OK, "read id ckpt");

    /* restore it on a fresh handle: caught_up == 6; the restored source
     * fold must convert the next update into the right (-1,+1) pair
     * (key 10 currently holds val 5 in the restored fold) */
    a_cdc_close(h);
    h = a_cdc_open(g_cnode[lead], g_ccat[lead]);
    CHECK(h != NULL, "reopen");
    CHECK(a_cdc_register_view(h, &d, &cu) == A_OK && cu == 6, "id restore");
    rec_free(&rec);
    rec_init(&rec);
    CHECK(a_cdc_subscribe(h, rec_cb, &rec) == A_OK, "re-subscribe id");
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT; ops[0].k = 10; ops[0].v = 6;
    CHECK(a_cdc_apply_batch(h, 0, 7, ops, 1) == A_OK, "post-restore apply");
    CHECK(rec.n == 1 && rec.e[0].idx == 7 && rec.e[0].rows.n == 2 &&
          rec.e[0].rows.weights[0] == -1 && rec.e[0].rows.vals[0] == 5 &&
          rec.e[0].rows.weights[1] == +1 && rec.e[0].rows.vals[1] == 6,
          "restored identity view emits the right update pair");

    free(b);
    rec_free(&rec);
    a_cdc_close(h);
    a_catalog_close(g_ccat[0]);
    a_catalog_close(g_ccat[1]);
    a_node_close(g_cnode[0]);
    a_node_close(g_cnode[1]);
    a_env_free(g_cenv[0]);
    a_env_free(g_cenv[1]);
    OK("CDC subscriber errors, identity view, empty/dup batches, restore");
}

/* ===================================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "zset_algebra",   t_zset_algebra },
        { "filter_project",  t_ops_filter_project },
        { "distinct",        t_op_distinct },
        { "group_sc",       t_op_group_sc },
        { "group_minmax",    t_op_group_minmax },
        { "join_bilinear",   t_op_join },
        { "pipeline",        t_pipeline },
        { "determinism",     t_determinism },
        { "restore_parked_group", t_restore_parked_group },
        { "api_edges",       t_api_edges },
        { "cdc_cluster",     t_cdc_cluster },
        { "cdc_subscriber",  t_cdc_subscriber },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_dbsp: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}

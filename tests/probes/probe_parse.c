/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* probes D & E:
 *  D — a 40-conjunct AND chain parses fine (no loud reject), and plan.c's
 *      split_and(.., 32) silently keeps only the first 32 (replicated
 *      here with the exact algorithm).
 *  E — WITH __sq1 AS (...) + an IN-subquery: the desugar names its
 *      synthetic CTE "__sq%u" % n_ctes = "__sq1" — the SAME name as the
 *      user's CTE, and plan.c's find_cte resolves first-seen.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "sql.h"

static u32 count_split(const ASqlExpr* w, const ASqlExpr** conj, u32 max){
    /* plan.c split_and, verbatim semantics */
    u32 nc = 0;
    const ASqlExpr* stack[64];
    u32 sp = 0;
    if (!w) return 0;
    stack[sp++] = w;
    while (sp && nc < max){
        const ASqlExpr* e = stack[--sp];
        if (e->kind==SX_BINOP && e->op==SOP_AND){
            if (sp < 63) stack[sp++] = e->r;
            if (sp < 63) stack[sp++] = e->l;
            continue;
        }
        conj[nc++] = e;
    }
    return nc;
}

static u32 count_all(const ASqlExpr* w){
    if (!w) return 0;
    if (w->kind==SX_BINOP && w->op==SOP_AND)
        return count_all(w->l) + count_all(w->r);
    return 1;
}

int main(void){
    /* ---- D: 40 conjuncts ---- */
    char sql[2048];
    int off = snprintf(sql, sizeof sql, "SELECT k, v FROM events WHERE");
    for (int i = 1; i <= 40; i++)
        off += snprintf(sql + off, sizeof sql - (size_t)off, " v > %d%s", i,
                        i < 40 ? " AND" : "");
    ASqlStmt* st = NULL; char err[128]; u32 pos = 0;
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &pos);
    printf("D: parse 40-conjunct WHERE: rc=%d (err='%s')\n", rc, err);
    if (rc == A_OK){
        const ASqlExpr* conj[32];
        u32 nc = count_split(st->where, conj, 32);
        printf("D: conjuncts in tree = %u, split_and(., 32) returns = %u"
               " -> %u conjuncts SILENTLY DROPPED from the plan's filter\n",
               count_all(st->where), nc, count_all(st->where) - nc);
        a_sql_free(st);
    }

    /* ---- E: CTE __sq1 collision ---- */
    const char* sql2 =
        "WITH __sq1 AS (SELECT k FROM u) "
        "SELECT * FROM t WHERE v IN (SELECT k FROM u2)";
    ASqlStmt* st2 = NULL;
    rc = a_sql_parse(sql2, (u32)strlen(sql2), &st2, err, sizeof err, &pos);
    printf("E: parse WITH __sq1 + IN-subquery: rc=%d (err='%s')\n", rc, err);
    if (rc == A_OK){
        printf("E: n_ctes=%u:", st2->n_ctes);
        for (u32 i = 0; i < st2->n_ctes; i++)
            printf(" [%u]='%s'", i, st2->ctes[i].name);
        printf("  joins=%u:", st2->n_joins);
        for (u32 i = 0; i < st2->n_joins; i++)
            printf(" [%u] table='%s'", i, st2->joins[i].table);
        printf("\n");
        if (st2->n_ctes >= 2){
            int collision = strcmp(st2->ctes[0].name, st2->ctes[1].name) == 0;
            printf("E: user CTE '%s' vs synthetic CTE '%s' -> %s\n",
                   st2->ctes[0].name, st2->ctes[1].name,
                   collision ? "NAME COLLISION — plan.c find_cte() "
                              "resolves the join's '__sq1' to the USER's "
                              "CTE (first-seen), silently joining the "
                              "wrong relation"
                             : "no collision");
        }
        a_sql_free(st2);
    }
    return 0;
}
